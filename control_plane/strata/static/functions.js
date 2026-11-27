/* Strata dashboard: Functions (AWS Lambda in the project's own AWS account).
   Loaded before app.js, which calls window.StrataFunctions(K) with its helpers (h, mount, cp, ...).
   Every piece of untrusted data (code, results, log lines) reaches the DOM through textContent
   (via K.h), never as markup. */
(function () {
  'use strict';

  window.StrataFunctions = function (K) {
    const h = K.h, mount = K.mount, icon = K.icon, cp = K.cp, busy = K.busy, toast = K.toast;
    const errorBox = K.errorBox, loading = K.loading, copyBtn = K.copyBtn, codeBlock = K.codeBlock;
    const fmtAgo = K.fmtAgo, enc = K.enc, Halt = K.Halt, confirmBox = K.confirmBox, sleep = K.sleep, local = K.local;

    const STATUS = { active: ['ok', 'Active'], deploying: ['info', 'Deploying'], pending: ['info', 'Pending'],
      failed: ['danger', 'Failed'], deleting: ['warn', 'Deleting'] };
    const URL_AUTH = [['', 'No URL'], ['AWS_IAM', 'URL, signed requests only (AWS_IAM)'], ['NONE', 'Public URL, anyone can call it (NONE)']];
    const SAMPLE = { hello: '{\n  "name": "Ada"\n}', rest: '{\n  "jwt": ""\n}', webhook: '{\n  "type": "test.event"\n}', scheduled: '{}' };

    function badge(s) { const b = STATUS[s] || ['', s]; return h('span', { class: 'badge ' + b[0], text: b[1] }); }
    function needsStack(text) { return /update your stack/i.test(String(text || '')); }

    // A code editor without dependencies: a monospace textarea with a line-number gutter.
    function editor(value, label) {
      const gutter = h('pre', { class: 'fn-gutter', 'aria-hidden': 'true' });
      const ta = h('textarea', { class: 'fn-code', spellcheck: 'false', autocomplete: 'off', autocapitalize: 'off', wrap: 'off', 'aria-label': label || 'Function code' });
      ta.value = value || '';
      let escaped = false;
      function lines() {
        const n = ta.value.split('\n').length;
        const out = [];
        for (let i = 1; i <= n; i++) out.push(String(i));
        gutter.textContent = out.join('\n') + '\n';
        gutter.scrollTop = ta.scrollTop;
      }
      ta.addEventListener('input', lines);
      ta.addEventListener('scroll', function () { gutter.scrollTop = ta.scrollTop; });
      ta.addEventListener('keydown', function (e) {
        // Tab indents; Escape then Tab moves focus on (keyboard users aren't trapped).
        if (e.key === 'Escape') { escaped = true; return; }
        if (e.key === 'Tab' && !e.shiftKey && !escaped) {
          e.preventDefault();
          const s = ta.selectionStart, end = ta.selectionEnd;
          ta.value = ta.value.slice(0, s) + '  ' + ta.value.slice(end);
          ta.selectionStart = ta.selectionEnd = s + 2;
          lines();
        }
        escaped = false;
      });
      lines();
      return { el: h('div', { class: 'fn-editor' }, gutter, ta), get: function () { return ta.value; }, set: function (v) { ta.value = v; lines(); }, ta: ta };
    }

    // Name = value rows; a stored value comes back as the mask and is kept unless changed.
    function envEditor(env, mask, disabled) {
      const rows = h('div', { class: 'fn-env' });
      function row(k, v) {
        const name = h('input', { type: 'text', value: k || '', placeholder: 'NAME', 'aria-label': 'Variable name', spellcheck: 'false', autocomplete: 'off', disabled: disabled });
        const val = h('input', { type: v === mask ? 'password' : 'text', value: v || '', placeholder: 'value', 'aria-label': 'Variable value', spellcheck: 'false', autocomplete: 'off', disabled: disabled });
        if (v === mask) val.addEventListener('focus', function () { if (val.value === mask) { val.value = ''; val.type = 'text'; val.dataset.cleared = '1'; } });
        val.addEventListener('blur', function () { if (val.dataset.cleared && !val.value) { val.value = mask; val.type = 'password'; delete val.dataset.cleared; } });
        const rm = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', 'aria-label': 'Remove variable', disabled: disabled, onclick: function () { r.remove(); } }, icon('x'));
        const r = h('div', { class: 'fn-env-row' }, name, val, rm);
        rows.appendChild(r);
      }
      Object.keys(env || {}).forEach(function (k) { row(k, env[k]); });
      const addBtn = h('button', { class: 'btn btn-sm', type: 'button', disabled: disabled, onclick: function () { row('', ''); } }, icon('plus'), h('span', { text: 'Add variable' }));
      return {
        el: h('div', null, rows, addBtn),
        get: function () {
          const out = {};
          Array.prototype.forEach.call(rows.children, function (r) {
            const i = r.querySelectorAll('input');
            if (i[0].value.trim()) out[i[0].value.trim()] = i[1].value;
          });
          return out;
        }
      };
    }

    function opNotice(op, ctx) {
      if (!op || op.state === 'succeeded') return null;
      if (op.state === 'failed') {
        const f = op.failure || {};
        const stack = needsStack(f.next_step) ? h('a', { class: 'btn btn-sm', href: ctx.base + '/settings#aws' }, icon('cloud'), h('span', { text: 'Open the AWS settings' })) : null;
        return h('div', { class: 'notice danger', role: 'alert' }, h('strong', { text: 'The last ' + (op.type === 'strata.function.delete' ? 'delete' : 'deploy') + ' failed' }),
          h('p', { class: 'small', text: f.reason || '' }), f.next_step ? h('p', { class: 'small', text: f.next_step }) : null,
          h('div', { class: 'row wrap' }, stack, h('a', { class: 'btn btn-sm btn-ghost', href: ctx.base + '/operations' }, icon('ops'), h('span', { text: 'Operations (retry)' }))));
      }
      return h('div', { class: 'notice' }, h('strong', { text: 'Operation ' + op.state }), h('p', { class: 'small', text: (op.steps || []).map(function (s) { return s.name + ': ' + s.state; }).join(' · ') }));
    }

    async function render(ctx, el, my) {
      const base = '/strata/v1/projects/' + enc(ctx.pid) + '/functions';
      mount(el, loading());
      const st = await cp(ctx.orgId, base);
      if (!el.isConnected) return;
      const view = { st: st, mode: 'list', name: null, tab: 'code' };
      const body = h('div');
      const aws = st.aws || {};
      const ready = aws.configured && aws.connected && aws.status === 'verified';
      const newBtn = h('button', { class: 'btn btn-primary', type: 'button', disabled: !ready, onclick: function () { showNew(); } }, icon('plus'), h('span', { text: 'New function' }));
      mount(el,
        h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Functions' }),
          h('p', { class: 'muted', text: 'Server-side code for your app, in Node.js or Python: webhooks, scheduled jobs, API endpoints.' })), newBtn),
        body);

      async function reload(name, tab) {
        try { view.st = await cp(ctx.orgId, base); }
        catch (e) { if (e instanceof Halt) throw e; toast(e.message || 'Reload failed', 'error'); }
        if (!el.isConnected) return;
        if (name) showFn(name, tab); else showList();
      }

      function firstRun() {
        const s = view.st, a = s.aws || {};
        const fns = s.functions || [];
        const done = [a.status === 'verified' && a.functions_enabled, fns.length > 0, fns.some(function (f) { return !!f.last_invoked_at; })];
        const n = done.filter(Boolean).length;
        if (n === 3 && local.get('strata.fn.intro.' + ctx.pid) === 'done') return null;
        if (n === 3) local.set('strata.fn.intro.' + ctx.pid, 'done');
        let awsText;
        if (!a.configured) awsText = 'AWS isn\'t set up on this server yet: an operator sets CP_AWS_TRUST_PRINCIPAL_ARN.';
        else if (!a.connected) awsText = 'Not connected. In Settings, AWS, pick the Functions permissions, create the CloudFormation stack (one click to upload) and paste the role ARN.';
        else if (a.status !== 'verified') awsText = 'Connected, but the role isn\'t verified yet: open the AWS settings and verify it.';
        else if (!a.functions_enabled) awsText = 'Connected to account ' + (a.account_id || '') + '. Turn on the Functions permissions there and update your CloudFormation stack, so Strata may create ' + (a.prefix || 'strata-') + '* functions.';
        else awsText = 'Connected to account ' + (a.account_id || '') + ', with the Functions permissions.';
        const step = function (i, title, text, action) {
          return h('div', { class: 'aws-step' + (done[i] ? ' fn-done' : '') }, h('div', { class: 'aws-step-n' }, done[i] ? icon('check') : String(i + 1)),
            h('div', { class: 'aws-step-body' }, h('h3', { text: title }), h('p', { class: 'small muted', text: text }), action));
        };
        const first = fns[0];
        return h('div', { class: 'card fn-intro' },
          h('div', { class: 'row between' }, h('h2', { text: 'Get started' }), h('span', { class: 'small muted', text: n + ' of 3 done' })),
          h('div', { class: 'progress fn-progress', role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '3', 'aria-valuenow': String(n), 'aria-label': 'Getting started' },
            h('div', { class: 'progress-bar', style: { width: Math.max(5, Math.round(n * 100 / 3)) + '%' } })),
          step(0, 'Connect AWS', awsText, h('a', { class: 'btn btn-sm' + (done[0] ? '' : ' btn-primary'), href: ctx.base + '/settings#aws' }, icon('cloud'), h('span', { text: done[0] ? 'AWS settings' : 'Connect AWS' }))),
          step(1, 'Create your first function from a template', 'Hello, Query my database via REST, Webhook receiver or Scheduled job, in Node.js 22 or Python 3.13. Strata zips it and deploys it to Lambda.',
            h('button', { class: 'btn btn-sm' + (done[0] && !done[1] ? ' btn-primary' : ''), type: 'button', disabled: !ready, onclick: function () { showNew(); } }, icon('plus'), h('span', { text: 'Create from a template' }))),
          step(2, 'Invoke it', 'Send it a JSON payload with Test: you see its answer, its log lines and what the run cost (duration, billed time, memory).',
            h('button', { class: 'btn btn-sm' + (done[1] && !done[2] ? ' btn-primary' : ''), type: 'button', disabled: !first, onclick: function () { if (first) showFn(first.name, 'test'); } }, icon('play'), h('span', { text: 'Test it' }))));
      }

      function showList() {
        view.mode = 'list';
        const s = view.st, a = s.aws || {};
        const fns = s.functions || [];
        const parts = [firstRun()];
        if (!a.configured) parts.push(h('div', { class: 'notice' }, h('strong', { text: 'AWS isn\'t set up on this server' }), h('p', { class: 'small', text: 'Functions need the AWS integration: an operator sets CP_AWS_TRUST_PRINCIPAL_ARN (deploy/aws/README.md).' })));
        if (!fns.length) {
          parts.push(h('div', { class: 'empty' }, h('div', { class: 'big-icon' }, icon('bolt')), h('h2', { text: 'No functions yet' }),
            h('p', { class: 'muted', text: 'Functions run in your AWS account as Lambda, with your project\'s URL and keys injected.' }),
            h('button', { class: 'btn btn-primary', type: 'button', disabled: !ready, onclick: function () { showNew(); } }, icon('plus'), h('span', { text: 'Create a function' }))));
        } else {
          parts.push(h('div', { class: 'card fn-list' }, h('h2', { text: 'Your functions' }),
            h('ul', { class: 'fn-items' }, fns.map(function (f) {
              return h('li', null,
                h('button', { class: 'fn-item', type: 'button', onclick: function () { showFn(f.name); } },
                  h('span', { class: 'fn-item-main' }, icon('bolt'), h('strong', { text: f.name }), badge(f.status)),
                  h('span', { class: 'small muted fn-item-meta', text: [f.runtime_label, f.region, f.schedule ? 'scheduled ' + f.schedule : null, f.url ? 'URL ' + (f.url_auth_live || '') : null, 'updated ' + fmtAgo(f.updated_at)].filter(Boolean).join(' · ') })));
            }))));
        }
        mount(body, parts);
      }

      function sourceFor(tpl, rt) {
        const t = (view.st.templates || []).find(function (x) { return x.id === tpl; });
        return t ? t.sources[rt] : '';
      }

      function showNew() {
        view.mode = 'new';
        const s = view.st;
        const err = h('div', { class: 'form-error' });
        const name = h('input', { type: 'text', id: 'fn-name', value: (s.functions || []).length ? '' : 'hello', placeholder: 'hello', autocomplete: 'off', spellcheck: 'false', maxlength: '40' });
        const tpl = h('select', { id: 'fn-template' }, (s.templates || []).map(function (t) { return h('option', { value: t.id, text: t.name }); }));
        const tplDesc = h('p', { class: 'small muted' });
        const rt = h('select', { id: 'fn-runtime' }, (s.runtimes || []).map(function (r) { return h('option', { value: r.id, text: r.label }); }));
        const ed = editor(sourceFor(tpl.value, rt.value), 'Function code');
        let edited = false;
        ed.ta.addEventListener('input', function () { edited = true; });
        const urlSel = h('select', { id: 'fn-url' }, URL_AUTH.map(function (u) { return h('option', { value: u[0], text: u[1], disabled: u[0] === 'NONE' && !s.can_own }); }));
        const urlWarn = h('div', { class: 'notice warn small', hidden: true }, h('strong', { text: 'Anyone with the URL can call this function.' }), h('p', { class: 'small', text: 'Only choose a public URL for code that checks who is calling (the REST template passes the caller\'s JWT to your API, so row-level security still applies). Calls cost money in your AWS account.' }));
        urlSel.addEventListener('change', function () { urlWarn.hidden = urlSel.value !== 'NONE'; });
        const sched = h('input', { type: 'text', id: 'fn-schedule', placeholder: 'rate(1 hour) or cron(0 9 * * ? *)', autocomplete: 'off', spellcheck: 'false' });
        const schedField = h('div', { class: 'field' }, h('label', { for: 'fn-schedule', text: 'Schedule (EventBridge)' }), sched, h('div', { class: 'hint', text: 'rate(15 minutes), rate(1 day), or cron(minutes hours day month weekday year) in UTC. Empty: no schedule.' }));
        const sr = h('input', { type: 'checkbox', id: 'fn-sr', disabled: !s.can_own });
        const env = envEditor({}, s.mask, false);
        function sync() {
          const t = (s.templates || []).find(function (x) { return x.id === tpl.value; });
          tplDesc.textContent = t ? t.description : '';
          if (!edited) ed.set(sourceFor(tpl.value, rt.value));
          if (tpl.value === 'scheduled' && !sched.value) sched.value = 'rate(1 hour)';
          if (tpl.value !== 'scheduled' && sched.value === 'rate(1 hour)') sched.value = '';
          if ((tpl.value === 'rest' || tpl.value === 'webhook') && !urlSel.value) urlSel.value = 'AWS_IAM';
          if (!name.dataset.touched && !(s.functions || []).length) name.value = tpl.value;
        }
        name.addEventListener('input', function () { name.dataset.touched = '1'; });
        let lastTpl = tpl.value;
        tpl.addEventListener('change', async function () {
          if (edited) {
            const ok = await confirmBox({ title: 'Replace your code?', confirmText: 'Use the template', message: 'Your edits are replaced with the ' + tpl.options[tpl.selectedIndex].text + ' template\'s code.' });
            if (!ok) { tpl.value = lastTpl; return; }
          }
          lastTpl = tpl.value; edited = false; sync();
        });
        rt.addEventListener('change', function () { edited = false; sync(); });
        sync();
        const deployBtn = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Deploying…' }, icon('bolt'), h('span', { text: 'Create and deploy' }));
        deployBtn.addEventListener('click', function () {
          busy(deployBtn, async function () {
            const r = await cp(ctx.orgId, base, { method: 'POST', body: { name: name.value.trim(), template: tpl.value, runtime: rt.value, source: ed.get(),
              url_auth: urlSel.value || null, schedule: sched.value.trim() || null, service_role: sr.checked, env: env.get() } });
            await settle(r, deployBtn);
          }, err);
        });
        mount(body,
          h('div', { class: 'row' }, h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: function () { showList(); } }, h('span', { text: '← All functions' }))),
          h('div', { class: 'card' }, h('h2', { text: 'New function' }),
            h('div', { class: 'form-grid' },
              h('div', { class: 'field' }, h('label', { for: 'fn-name', text: 'Name' }), name, h('div', { class: 'hint', text: 'In AWS: ' + (s.aws.prefix || 'strata-') + '<name>' })),
              h('div', { class: 'field' }, h('label', { for: 'fn-template', text: 'Template' }), tpl),
              h('div', { class: 'field' }, h('label', { for: 'fn-runtime', text: 'Runtime' }), rt)),
            tplDesc,
            h('div', { class: 'field' }, h('label', { text: 'Code' }), ed.el),
            h('details', { class: 'fn-more' }, h('summary', { text: 'URL, schedule, keys and environment' }),
              h('div', { class: 'form-grid two mt-s' },
                h('div', { class: 'field' }, h('label', { for: 'fn-url', text: 'Function URL' }), urlSel),
                schedField),
              urlWarn,
              h('div', { class: 'field' }, h('label', { class: 'check', for: 'fn-sr' }, sr, h('span', { text: 'Give it the service_role key (from your AWS Secrets Manager, read at run time)' })),
                h('div', { class: 'hint', text: s.can_own ? 'The key bypasses row-level security: only for trusted server-side jobs. It\'s stored as the secret strata/<project>/service_role in your account, never as a plain environment variable.' : 'Only an owner can turn this on.' })),
              h('div', { class: 'field' }, h('label', { text: 'Environment variables' }), h('div', { class: 'hint', text: 'STRATA_URL and STRATA_ANON_KEY are set for you. Values are stored encrypted and never shown again.' }), env.el)),
            err, h('div', { class: 'row mt' }, deployBtn)));
        name.focus();
      }

      async function settle(r, btn) {
        let fn = r.function, op = r.operation;
        for (let i = 0; i < 30 && op && ['succeeded', 'failed', 'cancelled'].indexOf(op.state) < 0 && el.isConnected; i++) {
          await sleep(2000);
          const st2 = await cp(ctx.orgId, base);
          view.st = st2;
          const f2 = (st2.functions || []).find(function (x) { return fn && x.id === fn.id; });
          if (f2) { fn = f2; op = f2.operation; } else break;
        }
        if (op && op.state === 'succeeded') toast(op.type === 'strata.function.delete' ? 'Function deleted' : 'Deployed ' + (fn ? fn.name : ''));
        else if (op && op.state === 'failed') toast('The operation failed: see the details', 'error');
        await reload(fn && op && op.type !== 'strata.function.delete' ? fn.name : null);
      }

      async function showFn(fname, tab) {
        view.mode = 'fn'; view.name = fname; view.tab = tab || view.tab || 'code';
        mount(body, loading());
        let fn;
        try { fn = await cp(ctx.orgId, base + '/' + enc(fname)); }
        catch (e) { if (e instanceof Halt) throw e; mount(body, errorBox(e)); return; }
        if (!el.isConnected) return;
        const path = base + '/' + enc(fn.name);
        const err = h('div', { class: 'form-error' });
        const redeploy = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Deploying…' }, icon('refresh'), h('span', { text: 'Deploy again' }));
        redeploy.addEventListener('click', function () { busy(redeploy, async function () { await settle(await cp(ctx.orgId, path + ':deploy', { method: 'POST' }), redeploy); }, err); });
        const del = h('button', { class: 'btn btn-sm btn-ghost danger-text', type: 'button', 'data-busy': 'Deleting…' }, icon('trash'), h('span', { text: 'Delete' }));
        del.addEventListener('click', async function () {
          const ok = await confirmBox({ title: 'Delete ' + fn.name + '?', danger: true, confirmText: 'Delete function', requireText: fn.name,
            message: 'The Lambda function ' + fn.aws_name + ' is deleted in your AWS account, with its URL and schedule. Its CloudWatch logs stay.' });
          if (!ok) return;
          busy(del, async function () { await settle(await cp(ctx.orgId, path, { method: 'DELETE' }), del); }, err);
        });
        const info = h('div', { class: 'kv-list' },
          kv('Lambda function', h('code', { class: 'mono small', text: fn.aws_name })),
          kv('Runtime', fn.runtime_label + ' · ' + fn.memory_mb + ' MB · ' + fn.timeout_s + ' s · ' + fn.region),
          kv('URL', fn.url ? h('span', { class: 'row wrap' }, h('code', { class: 'mono small fn-url', text: fn.url }), copyBtn(fn.url, 'Function URL', 'btn-xs'), h('span', { class: 'badge ' + (fn.url_auth_live === 'NONE' ? 'warn' : 'plain'), text: fn.url_auth_live === 'NONE' ? 'public' : 'AWS_IAM' })) : h('span', { class: 'muted', text: 'none (Settings tab)' })),
          kv('Schedule', fn.schedule ? fn.schedule + (fn.schedule_active ? '' : ' (not active yet)') : 'none'),
          kv('Logs', h('code', { class: 'mono small', text: fn.log_group })));
        const statusNote = fn.status === 'failed' && fn.status_detail ? h('div', { class: 'notice danger' }, h('strong', { text: 'Not deployed' }), h('p', { class: 'small', text: fn.status_detail }),
          needsStack(fn.status_detail) ? h('a', { class: 'btn btn-sm', href: ctx.base + '/settings#aws' }, icon('cloud'), h('span', { text: 'Update your stack (AWS settings)' })) : null) : opNotice(fn.operation, ctx);
        const tabs = [['code', 'Code'], ['test', 'Test'], ['logs', 'Logs'], ['settings', 'Settings']];
        const bar = h('div', { class: 'seg', role: 'tablist' });
        const pane = h('div', { class: 'fn-pane' });
        function pick(t) {
          view.tab = t;
          Array.prototype.forEach.call(bar.children, function (b) { const on = b.dataset.tab === t; b.classList.toggle('active', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); });
          if (t === 'code') codeTab(fn, path, pane);
          else if (t === 'test') testTab(fn, path, pane);
          else if (t === 'logs') logsTab(fn, path, pane);
          else settingsTab(fn, path, pane);
        }
        tabs.forEach(function (t) { bar.appendChild(h('button', { type: 'button', role: 'tab', dataset: { tab: t[0] }, text: t[1], onclick: function () { pick(t[0]); } })); });
        mount(body,
          h('div', { class: 'row' }, h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: function () { reload(); } }, h('span', { text: '← All functions' }))),
          h('div', { class: 'card' },
            h('div', { class: 'row between wrap' }, h('h2', { class: 'row' }, icon('bolt', 'h-ic'), h('span', { text: fn.name }), badge(fn.status)), h('div', { class: 'row wrap' }, redeploy, del)),
            statusNote, info, err),
          h('div', { class: 'card' }, h('div', { class: 'seg-scroll' }, bar), pane));
        pick(view.tab);
      }

      function kv(k, v) { return h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: k }), h('div', { class: 'kv-v' }, typeof v === 'string' ? h('span', { text: v }) : v)); }

      function codeTab(fn, path, pane) {
        const ed = editor(fn.source, 'Code of ' + fn.name);
        const err = h('div', { class: 'form-error' });
        const save = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Deploying…' }, icon('bolt'), h('span', { text: 'Save and deploy' }));
        save.addEventListener('click', function () { busy(save, async function () { await settle(await cp(ctx.orgId, path, { method: 'PATCH', body: { source: ed.get() } }), save); }, err); });
        mount(pane, h('p', { class: 'small muted' }, 'Handler ', h('code', { text: fn.handler }), '. Deploying zips this file and updates the Lambda function (only if the code changed).'), ed.el, err, h('div', { class: 'row mt-s' }, save));
      }

      function testTab(fn, path, pane) {
        const payload = h('textarea', { class: 'fn-code fn-payload', rows: '6', spellcheck: 'false', 'aria-label': 'Test payload (JSON)' });
        payload.value = SAMPLE[fn.template] || '{}';
        const out = h('div', { class: 'fn-result' });
        const err = h('div', { class: 'form-error' });
        const run = h('button', { class: 'btn btn-primary', type: 'button', disabled: !fn.deployed, 'data-busy': 'Running…' }, icon('play'), h('span', { text: 'Test' }));
        run.addEventListener('click', function () {
          let p;
          try { p = JSON.parse(payload.value || '{}'); }
          catch (e) { mount(err, errorBox({ message: 'The payload isn\'t valid JSON', next_step: String(e.message || '') })); return; }
          busy(run, async function () {
            const r = await cp(ctx.orgId, path + ':invoke', { method: 'POST', body: { payload: p } });
            const fig = [['Status', String(r.status_code) + (r.function_error ? ' (' + r.function_error + ')' : '')], ['Duration', r.duration_ms != null ? r.duration_ms + ' ms' : '—'],
              ['Billed', r.billed_ms != null ? r.billed_ms + ' ms' : '—'], ['Memory', r.max_memory_used_mb != null ? r.max_memory_used_mb + ' of ' + r.memory_mb + ' MB' : '—']];
            mount(out,
              h('div', { class: 'stats fn-stats' }, fig.map(function (f) { return h('div', { class: 'stat' }, h('div', { class: 'stat-label', text: f[0] }), h('div', { class: 'stat-value', text: f[1] })); })),
              h('h3', { text: 'Response' + (r.truncated ? ' (cut at 1 MB)' : '') }),
              codeBlock(typeof r.result === 'string' ? r.result : JSON.stringify(r.result, null, 2), 'Response'),
              h('h3', { text: 'Log tail' }), h('pre', { class: 'fn-logs', text: r.logs || '(no log output)' }));
          }, err);
        });
        mount(pane,
          fn.deployed ? null : h('div', { class: 'notice warn' }, h('strong', { text: 'Not deployed yet' }), h('p', { class: 'small', text: 'Deploy it first, then test it.' })),
          h('div', { class: 'field' }, h('label', { text: 'Payload (JSON, up to 256 KB): the event your handler gets' }), payload),
          err, h('div', { class: 'row' }, run), out);
      }

      function logsTab(fn, path, pane) {
        const minutes = h('select', { 'aria-label': 'Time range' }, [[15, 'Last 15 minutes'], [60, 'Last hour'], [360, 'Last 6 hours'], [1440, 'Last 24 hours']].map(function (m) { return h('option', { value: String(m[0]), text: m[1], selected: m[0] === 60 }); }));
        const list = h('pre', { class: 'fn-logs fn-logs-tall', text: '' });
        const err = h('div', { class: 'form-error' });
        let next = null;
        const more = h('button', { class: 'btn btn-sm', type: 'button', hidden: true, 'data-busy': 'Loading…' }, h('span', { text: 'Load more' }));
        const refresh = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Loading…' }, icon('refresh'), h('span', { text: 'Refresh' }));
        async function load(append) {
          const q = '?minutes=' + enc(minutes.value) + '&limit=200' + (append && next ? '&next_token=' + enc(next) : '');
          const r = await cp(ctx.orgId, path + '/logs' + q);
          next = r.next_token || null;
          more.hidden = !next;
          const text = (r.events || []).map(function (e) { return e.timestamp.slice(0, 19).replace('T', ' ') + '  ' + e.message; }).join('\n');
          if (append) list.textContent += (list.textContent && text ? '\n' : '') + text;
          else list.textContent = text || r.note || 'No log events in this time range.';
        }
        refresh.addEventListener('click', function () { busy(refresh, function () { return load(false); }, err); });
        more.addEventListener('click', function () { busy(more, function () { return load(true); }, err); });
        minutes.addEventListener('change', function () { busy(refresh, function () { return load(false); }, err); });
        mount(pane, h('div', { class: 'row wrap' }, minutes, refresh, h('span', { class: 'small muted', text: 'CloudWatch Logs, ' + fn.log_group })), err, list, h('div', { class: 'row mt-s' }, more));
        if (fn.deployed) busy(refresh, function () { return load(false); }, err); else list.textContent = 'Deploy the function to see its logs.';
      }

      function settingsTab(fn, path, pane) {
        const s = view.st;
        const err = h('div', { class: 'form-error' });
        const mem = h('input', { type: 'number', id: 'fn-mem', min: '128', max: '10240', step: '64', value: String(fn.memory_mb) });
        const to = h('input', { type: 'number', id: 'fn-to', min: '1', max: '900', value: String(fn.timeout_s) });
        const urlSel = h('select', { id: 'fn-url-e' }, URL_AUTH.map(function (u) { return h('option', { value: u[0], text: u[1], disabled: u[0] === 'NONE' && !s.can_own && fn.url_auth !== 'NONE' }); }));
        urlSel.value = fn.url_auth || '';
        const urlWarn = h('div', { class: 'notice warn small', hidden: urlSel.value !== 'NONE' }, h('strong', { text: 'Anyone with the URL can call this function.' }), h('p', { class: 'small', text: 'Make sure the code checks who is calling. Every call is billed to your AWS account.' }));
        urlSel.addEventListener('change', function () { urlWarn.hidden = urlSel.value !== 'NONE'; });
        const sched = h('input', { type: 'text', id: 'fn-sched-e', value: fn.schedule || '', placeholder: 'rate(1 hour)', autocomplete: 'off', spellcheck: 'false' });
        const sr = h('input', { type: 'checkbox', id: 'fn-sr-e', checked: !!fn.service_role, disabled: !s.can_own && !fn.service_role });
        const env = envEditor(fn.env, s.mask, false);
        const save = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Deploying…' }, icon('check'), h('span', { text: 'Save and deploy' }));
        save.addEventListener('click', function () {
          busy(save, async function () {
            const b = { memory_mb: parseInt(mem.value, 10), timeout_s: parseInt(to.value, 10), url_auth: urlSel.value || null,
              schedule: sched.value.trim() || null, service_role: sr.checked, env: env.get() };
            await settle(await cp(ctx.orgId, path, { method: 'PATCH', body: b }), save);
          }, err);
        });
        const call = fn.url ? codeBlock("// In your app, as the signed-in user: their JWT goes to the function,\n// which passes it on to your Strata API (row-level security applies).\nconst res = await fetch('" + fn.url + "', {\n  method: 'POST',\n  headers: { Authorization: `Bearer ${session.access_token}`, 'Content-Type': 'application/json' },\n  body: JSON.stringify({ hello: 'world' }),\n});\nconst data = await res.json();", 'Snippet') : null;
        mount(pane,
          h('div', { class: 'form-grid two' },
            h('div', { class: 'field' }, h('label', { for: 'fn-mem', text: 'Memory (MB)' }), mem),
            h('div', { class: 'field' }, h('label', { for: 'fn-to', text: 'Timeout (seconds)' }), to),
            h('div', { class: 'field' }, h('label', { for: 'fn-url-e', text: 'Function URL' }), urlSel),
            h('div', { class: 'field' }, h('label', { for: 'fn-sched-e', text: 'Schedule (EventBridge)' }), sched)),
          urlWarn,
          h('p', { class: 'small muted', text: 'AWS_IAM URLs only answer requests signed with AWS credentials (another AWS service, or API Gateway in front with your own auth). For a browser app, use a public URL and let the function check the user\'s JWT, as the REST template does.' }),
          h('div', { class: 'field' }, h('label', { class: 'check', for: 'fn-sr-e' }, sr, h('span', { text: 'Give it the service_role key (Secrets Manager: ' + 'strata/' + ctx.pid + '/service_role)' })),
            h('div', { class: 'hint', text: s.can_own ? 'Owners only. The function reads it at run time; it is never a plain environment variable.' : 'Only an owner can turn this on.' })),
          h('div', { class: 'field' }, h('label', { text: 'Environment variables' }), h('div', { class: 'hint', text: 'Stored values are hidden: leave them as they are to keep them, or type a new value.' }), env.el),
          err, h('div', { class: 'row mt-s' }, save),
          call ? h('h3', { class: 'mt', text: 'Call it from your app' }) : null, call);
      }

      showList();
      void my;
    }

    return { render: render };
  };
})();
