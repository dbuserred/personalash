/* Strata dashboard: Organization, Access (AWS IAM-style policies, guardrails, IAM trust bindings, the
   policy simulator), and the AWS card's guardrails. Loaded before app.js, which passes its helpers in.
   Every piece of data reaches the DOM through textContent (h()), never innerHTML. */
(function () {
  'use strict';

  window.StrataIam = function (d) {
    const h = d.h, mount = d.mount, icon = d.icon, cp = d.cp, busy = d.busy, toast = d.toast, modal = d.modal;
    const confirmBox = d.confirmBox, errorBox = d.errorBox, loading = d.loading, codeBlock = d.codeBlock;
    const fmtAgo = d.fmtAgo, enc = d.enc, Halt = d.Halt;
    const TABS = [['policies', 'Policies'], ['guardrails', 'Guardrails'], ['bindings', 'IAM trust bindings'],
      ['simulator', 'Policy simulator'], ['activity', 'Activity']];
    const PURPOSES = { member: ['identity', 'boundary'], agent: ['identity', 'boundary'], binding: ['identity', 'boundary'], oauth_client: ['cap'] };
    const TARGET_NAMES = { member: 'Member', agent: 'Agent token', binding: 'IAM trust binding', oauth_client: 'OAuth app', org: 'Organization (guardrail)' };
    const EXAMPLES = {
      'Read-only for one project': function (ov) {
        const p = (ov.projects[0] || { id: '<project-id>' }).id;
        return { Version: '2012-10-17', Statement: [{ Sid: 'ReadOnlyProject', Effect: 'Allow', Action: ['strata:Get*', 'strata:List*', 'strata:Describe*'], Resource: 'arn:strata:*:' + ov.org + ':project/' + p }] };
      },
      'No deletes outside business hours': function () {
        return { Version: '2012-10-17', Statement: [
          { Sid: 'NoDeletesBefore9', Effect: 'Deny', Action: 'strata:Delete*', Resource: '*', Condition: { NumericLessThan: { 'strata:CurrentHour': '9' } } },
          { Sid: 'NoDeletesFrom18', Effect: 'Deny', Action: 'strata:Delete*', Resource: '*', Condition: { NumericGreaterThanEquals: { 'strata:CurrentHour': '18' } } },
          { Sid: 'NoDeletesAtWeekends', Effect: 'Deny', Action: 'strata:Delete*', Resource: '*', Condition: { StringEquals: { 'strata:DayOfWeek': ['Sat', 'Sun'] } } }] };
      },
      'Require MFA to reveal keys': function () {
        return { Version: '2012-10-17', Statement: [{ Sid: 'KeysNeedMfa', Effect: 'Deny', Action: 'strata:RevealKeys', Resource: '*', Condition: { BoolIfExists: { 'aws:MultiFactorAuthPresent': 'false' } } }] };
      },
      'Only from the office network': function () {
        return { Version: '2012-10-17', Statement: [{ Sid: 'OfficeOnly', Effect: 'Deny', Action: '*', Resource: '*', Condition: { NotIpAddress: { 'aws:SourceIp': ['203.0.113.0/24'] } } }] };
      }
    };
    const GUARDRAIL_EXAMPLES = {
      'Allow everything except deleting projects and organizations': { Version: '2012-10-17', Statement: [
        { Sid: 'Everything', Effect: 'Allow', Action: 'strata:*', Resource: '*' },
        { Sid: 'NoDeletes', Effect: 'Deny', Action: ['strata:DeleteProject', 'strata:DeleteOrganization'], Resource: '*' }] },
      'Keys only with two-factor sign-in, everyone': { Version: '2012-10-17', Statement: [
        { Sid: 'Everything', Effect: 'Allow', Action: 'strata:*', Resource: '*' },
        { Sid: 'KeysNeedMfa', Effect: 'Deny', Action: 'strata:RevealKeys', Resource: '*', Condition: { BoolIfExists: { 'aws:MultiFactorAuthPresent': 'false' } } }] },
      'Agents and AWS identities: read-only SQL, no migrations': { Version: '2012-10-17', Statement: [
        { Sid: 'Everything', Effect: 'Allow', Action: 'strata:*', Resource: '*' },
        { Sid: 'NoMachineMigrations', Effect: 'Deny', Action: ['strata:ApplyMigration', 'strata:ExecuteTeradataStatement'], Resource: '*', Condition: { StringEquals: { 'strata:PrincipalType': ['agent', 'iam'] } } }] }
    };

    function api(orgId, path, o) { return cp(orgId, '/strata/v1/orgs/' + enc(orgId) + '/iam' + path, o); }
    function badge(kind, text) { return h('span', { class: 'badge ' + kind, text: text }); }
    function json(v) { return JSON.stringify(v, null, 2); }

    // ---------------------------------------------------------------- the JSON editor, with line numbers
    function editor(value, opts) {
      opts = opts || {};
      const gutter = h('div', { class: 'iam-gutter', 'aria-hidden': 'true' });
      const ta = h('textarea', { class: 'iam-code mono', spellcheck: 'false', rows: String(opts.rows || 16), 'aria-label': opts.label || 'Policy JSON', id: opts.id || null, readOnly: !!opts.readOnly });
      ta.value = value || '';
      const wrap = h('div', { class: 'iam-editor' }, gutter, ta);
      let marks = {};
      function paint() {
        const n = Math.max(1, ta.value.split('\n').length);
        const kids = [];
        for (let i = 1; i <= n; i++) kids.push(h('div', { class: marks[i] ? 'ln ' + marks[i] : 'ln', text: String(i) }));
        gutter.replaceChildren.apply(gutter, kids);
        gutter.scrollTop = ta.scrollTop;
      }
      ta.addEventListener('input', function () { marks = {}; paint(); });
      ta.addEventListener('scroll', function () { gutter.scrollTop = ta.scrollTop; });
      paint();
      return {
        el: wrap, ta: ta,
        value: function () { return ta.value; },
        set: function (v) { ta.value = v; marks = {}; paint(); },
        mark: function (findings) { marks = {}; (findings || []).forEach(function (f) { if (f.line) marks[f.line] = f.severity === 'error' ? 'err' : (marks[f.line] || 'warn'); }); paint(); },
        goto: function (line) {
          const lines = ta.value.split('\n');
          let pos = 0;
          for (let i = 0; i < Math.min(line - 1, lines.length); i++) pos += lines[i].length + 1;
          ta.focus(); ta.setSelectionRange(pos, pos + (lines[line - 1] || '').length);
          ta.scrollTop = Math.max(0, (line - 4) * 19);
        }
      };
    }
    function findingsList(findings, ed) {
      if (!findings || !findings.length) return null;
      return h('ul', { class: 'iam-findings', 'aria-label': 'Validation findings' }, findings.map(function (f) {
        const where = f.line ? 'Line ' + f.line + (f.column ? ':' + f.column : '') : '';
        return h('li', { class: f.severity },
          badge(f.severity === 'error' ? 'danger' : 'warn', f.severity === 'error' ? 'Error' : 'Warning'),
          where && ed ? h('button', { class: 'btn btn-ghost btn-xs mono', type: 'button', text: where, onclick: function () { ed.goto(f.line); } }) : (where ? h('span', { class: 'mono small', text: where }) : null),
          h('span', { class: 'grow wrap-any', text: f.message }),
          f.path ? h('code', { class: 'small muted', text: f.path }) : null);
      }));
    }

    // ---------------------------------------------------------------- the page
    async function page(host, ctx) {
      const orgId = ctx.org.id;
      const tab = TABS.some(function (t) { return t[0] === ctx.tab; }) ? ctx.tab : 'policies';
      const nav = h('div', { class: 'seg-scroll' }, h('div', { class: 'seg', role: 'tablist', 'aria-label': 'Access' }, TABS.map(function (t) {
        return h('a', { class: 'seg-link' + (t[0] === tab ? ' active' : ''), role: 'tab', 'aria-selected': t[0] === tab ? 'true' : 'false', href: '/dashboard/org/' + enc(orgId) + '/access/' + t[0], text: t[1] });
      })));
      const body = h('div', { class: 'iam-body' }, loading());
      mount(host, h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Access' }),
        h('p', { class: 'muted', text: 'Who may do what in ' + ctx.org.name + ': AWS IAM-style policies, guardrails, and signing in with AWS IAM roles.' }))), nav, body);
      let ov;
      try { ov = await api(orgId, ''); }
      catch (e) { if (e instanceof Halt) throw e; mount(body, errorBox(e, "We couldn't load the organization's access policies")); return; }
      if (!body.isConnected) return;
      ov.org = orgId;
      ov.owner = ctx.org.role === 'owner';
      const reload = function () { page(host, ctx); };
      const status = h('div', { class: 'notice ' + (ov.in_force ? 'ok' : 'info') + ' mb' },
        h('strong', { text: ov.in_force ? 'Policies are in force' : 'Only roles decide access today' }),
        h('p', { class: 'small', text: ov.in_force
          ? 'Every request is decided as AWS IAM does: an explicit Deny wins, guardrails and boundaries cap, and each role counts as its managed policy. Changes apply to the next request.'
          : 'No policy is attached yet: members, agents and keys work exactly as their roles say. Attach a policy, a guardrail or add an IAM trust binding to start.' }));
      const view = { policies: policiesTab, guardrails: guardrailsTab, bindings: bindingsTab, simulator: simulatorTab, activity: activityTab }[tab];
      mount(body, status, await view(ov, reload));
    }

    function targetOptions(ov, type) {
      if (type === 'member') return ov.members.filter(function (m) { return m.id !== ov.me; }).map(function (m) { return [m.id, m.name + (m.role ? ' (' + m.role + ')' : '')]; });
      if (type === 'agent') return ov.agents.map(function (a) { return [a.id, a.name + ' · ' + a.mode + (a.active ? '' : ' · inactive')]; });
      if (type === 'binding') return ov.bindings.map(function (b) { return [b.id, b.name + ' (' + b.account_id + ')']; });
      if (type === 'oauth_client') return ov.oauth_clients.map(function (c) { return [c.id, c.name]; });
      return [];
    }
    function nameOf(ov, type, id) {
      if (type === 'org') return 'the organization';
      const o = targetOptions(ov, type).find(function (x) { return x[0] === id; });
      if (o) return o[1];
      if (type === 'member' && id === ov.me) return 'you';
      return id;
    }
    function sel(id, options, value) {
      const s = h('select', { id: id });
      options.forEach(function (o) { s.appendChild(h('option', { value: o[0], text: o[1], selected: o[0] === value })); });
      return s;
    }

    // ---------------------------------------------------------------- policies
    async function policiesTab(ov, reload) {
      const err = h('div', { class: 'form-error' });
      const newBtn = h('button', { class: 'btn btn-primary', type: 'button', disabled: !ov.owner }, icon('plus'), h('span', { text: 'Create policy' }));
      newBtn.addEventListener('click', function () { editPolicy(ov, null, reload); });
      const importBtn = h('button', { class: 'btn', type: 'button', disabled: !ov.owner }, icon('upload'), h('span', { text: 'Import an AWS IAM policy' }));
      importBtn.addEventListener('click', function () { importPolicy(ov, reload); });
      const rows = ov.policies.map(function (p) { return policyRow(ov, p, reload, err); });
      return h('div', null,
        h('div', { class: 'card' },
          h('div', { class: 'row between wrap' }, h('h2', { text: 'Your policies' }), h('div', { class: 'row wrap' }, importBtn, newBtn)),
          h('p', { class: 'small muted', text: 'The AWS IAM policy language: Version, Statement, Effect, Action (strata:…), Resource (arn:strata:…), Condition. At most ' + ov.limits.policy_chars + ' characters, ' + ov.limits.attached_per_identity + ' attached per identity.' }),
          !ov.owner ? h('p', { class: 'small', text: 'Only organization owners can change policies.' }) : null,
          rows.length ? h('ul', { class: 'iam-list' }, rows) : h('p', { class: 'empty muted small', text: 'No policies yet. Start from an example, or import one you use in AWS.' }),
          err),
        h('div', { class: 'card mt' }, h('h2', { text: 'Managed policies' }),
          h('p', { class: 'small muted', text: "Strata's built-in roles, as policies. A role decides exactly as before; attach these as a boundary or a cap to limit someone to a role's actions." }),
          h('ul', { class: 'iam-list' }, ov.managed_policies.map(function (p) { return policyRow(ov, p, reload, err); }))));
    }
    function policyRow(ov, p, reload, err) {
      const atts = p.attachments || [];
      const view = h('button', { class: 'btn btn-sm', type: 'button' }, icon(p.managed ? 'eye' : 'edit'), h('span', { text: p.managed ? 'View' : 'Edit' }));
      view.addEventListener('click', function () { if (p.managed) showPolicy(p); else editPolicy(ov, p, reload); });
      const att = h('button', { class: 'btn btn-sm', type: 'button', disabled: !ov.owner }, icon('link'), h('span', { text: 'Attach' }));
      att.addEventListener('click', function () { attachDialog(ov, p, reload); });
      const del = p.managed ? null : h('button', { class: 'btn btn-ghost btn-xs icon-btn danger-text', type: 'button', disabled: !ov.owner, 'aria-label': 'Delete ' + p.name, 'data-busy': '…' }, icon('trash'));
      if (del) del.addEventListener('click', async function () {
        const ok = await confirmBox({ title: 'Delete ' + p.name + '?', danger: true, confirmText: 'Delete', message: atts.length ? 'Detach it everywhere first.' : 'The policy is removed. This can\'t be undone.' });
        if (ok) busy(del, async function () { await api(ov.org, '/policies/' + enc(p.id), { method: 'DELETE' }); toast('Policy deleted'); reload(); }, err);
      });
      return h('li', { class: 'iam-item' },
        h('div', { class: 'grow' },
          h('div', { class: 'row wrap' }, h('strong', { class: 'wrap-any', text: p.name }), p.managed ? badge('plain', 'managed') : null,
            atts.length ? badge('ok', atts.length + ' attached') : badge('plain', 'not attached')),
          p.description ? h('p', { class: 'small muted', text: p.description }) : null,
          atts.length ? h('ul', { class: 'iam-atts' }, atts.map(function (a) {
            const x = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', disabled: !ov.owner || (a.target_type === 'member' && a.target_id === ov.me), 'aria-label': 'Detach', 'data-busy': '…' }, icon('x'), h('span', { text: 'Detach' }));
            x.addEventListener('click', function () { busy(x, async function () { await api(ov.org, '/attachments/' + enc(a.id), { method: 'DELETE' }); toast('Detached'); reload(); }, err); });
            return h('li', { class: 'small' }, badge('plain', a.purpose), h('span', { class: 'wrap-any', text: (TARGET_NAMES[a.target_type] || a.target_type) + ': ' + nameOf(ov, a.target_type, a.target_id) }), x);
          })) : null),
        h('div', { class: 'row-actions' }, view, p.managed && !ov.owner ? null : att, del));
    }
    function showPolicy(p) {
      modal({ title: p.name, wide: true, body: h('div', { class: 'stack' }, h('p', { class: 'small muted', text: p.description || '' }), codeBlock(json(p.document), p.name)) });
    }
    function editPolicy(ov, p, reload) {
      const name = h('input', { type: 'text', id: 'iam-name', maxlength: '128', value: p ? p.name : '', disabled: !!p, placeholder: 'ReadOnlyShop', autocomplete: 'off' });
      const desc = h('input', { type: 'text', id: 'iam-desc', maxlength: '500', value: p ? (p.description || '') : '', placeholder: 'What it is for' });
      const ed = editor(p ? json(p.document) : json(EXAMPLES['Read-only for one project'](ov)), { id: 'iam-doc' });
      const out = h('div', { class: 'iam-out' });
      const ex = h('select', { 'aria-label': 'Start from an example' }, h('option', { value: '', text: 'Start from an example…' }),
        Object.keys(EXAMPLES).map(function (k) { return h('option', { value: k, text: k }); }));
      ex.addEventListener('change', function () { if (ex.value) { ed.set(json(EXAMPLES[ex.value](ov))); ex.value = ''; } });
      const err = h('div', { class: 'form-error' });
      async function check() {
        const r = await api(ov.org, '/validate', { method: 'POST', body: { document: ed.value() } });
        ed.mark(r.findings);
        mount(out, r.valid ? h('div', { class: 'notice ok small' }, icon('check'), h('span', { text: 'Valid' + (r.chars ? ' · ' + r.chars + ' of ' + ov.limits.policy_chars + ' characters' : '') + (r.findings.length ? ' · ' + r.findings.length + ' warning(s)' : '') })) : null, findingsList(r.findings, ed));
        return r.valid;
      }
      const validate = h('button', { class: 'btn', type: 'button', 'data-busy': 'Checking…' }, icon('check'), h('span', { text: 'Validate' }));
      validate.addEventListener('click', function () { busy(validate, check, err); });
      const save = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Saving…' }, h('span', { text: p ? 'Save' : 'Create policy' }));
      const m = modal({ title: p ? 'Edit ' + p.name : 'Create policy', wide: true, body: h('div', null,
        h('div', { class: 'form-grid two' }, h('div', { class: 'field' }, h('label', { for: 'iam-name', text: 'Name' }), name), h('div', { class: 'field' }, h('label', { for: 'iam-desc', text: 'Description' }), desc)),
        h('div', { class: 'row between wrap mb' }, h('label', { for: 'iam-doc', class: 'strong', text: 'Policy document (JSON)' }), ex),
        ed.el, out, err), foot: [validate, save] });
      save.addEventListener('click', function () {
        busy(save, async function () {
          try {
            if (p) await api(ov.org, '/policies/' + enc(p.id), { method: 'PATCH', body: { description: desc.value, document: ed.value() } });
            else await api(ov.org, '/policies', { method: 'POST', body: { name: name.value.trim(), description: desc.value || null, document: ed.value() } });
          } catch (e) {
            const f = e.details && e.details.findings;
            if (f) { ed.mark(f); mount(out, findingsList(f, ed)); }
            throw e;
          }
          m.close(); toast(p ? 'Policy saved: it applies to the next request' : 'Policy created'); reload();
        }, err);
      });
    }
    function attachDialog(ov, p, reload) {
      const types = Object.keys(PURPOSES).filter(function (t) { return !p.managed || t !== 'oauth_client' || true; });
      const type = sel('iam-att-type', types.map(function (t) { return [t, TARGET_NAMES[t]]; }), 'member');
      const target = h('select', { id: 'iam-att-target' });
      const purpose = h('select', { id: 'iam-att-purpose' });
      const hint = h('p', { class: 'small muted' });
      function fill() {
        const opts = targetOptions(ov, type.value);
        target.replaceChildren.apply(target, opts.length ? opts.map(function (o) { return h('option', { value: o[0], text: o[1] }); }) : [h('option', { value: '', text: 'None in this organization' })]);
        const ps = PURPOSES[type.value];
        purpose.replaceChildren.apply(purpose, ps.map(function (x) { return h('option', { value: x, text: { identity: 'Permissions (identity policy)', boundary: 'Permissions boundary (a cap)', cap: 'Cap: its tokens may do at most this' }[x] }); }));
        hint.textContent = type.value === 'member' ? 'You can\'t attach to yourself: another owner does that. For a rule that binds everyone, use a guardrail.'
          : type.value === 'agent' ? 'For an agent token, permissions act as a cap: it never gets more than the person who made it.'
            : type.value === 'oauth_client' ? 'An OAuth app\'s tokens (REST API, storage, MCP) must be allowed by this policy: strata:CallDataApi, strata:CallMcpServer.' : '';
      }
      type.addEventListener('change', fill); fill();
      const err = h('div', { class: 'form-error' });
      const go = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Attaching…' }, h('span', { text: 'Attach' }));
      const m = modal({ title: 'Attach ' + p.name, body: h('div', null,
        h('div', { class: 'field' }, h('label', { for: 'iam-att-type', text: 'Attach to' }), type),
        h('div', { class: 'field' }, h('label', { for: 'iam-att-target', text: 'Which' }), target),
        h('div', { class: 'field' }, h('label', { for: 'iam-att-purpose', text: 'As' }), purpose), hint, err), foot: [go] });
      go.addEventListener('click', function () {
        busy(go, async function () {
          await api(ov.org, '/attachments', { method: 'POST', body: { policy_id: p.id, target_type: type.value, target_id: target.value, purpose: purpose.value } });
          m.close(); toast('Attached: it applies to the next request'); reload();
        }, err);
      });
    }
    function importPolicy(ov, reload) {
      const ed = editor('{\n  "Version": "2012-10-17",\n  "Statement": []\n}', { id: 'iam-import', rows: 12, label: 'AWS IAM policy JSON' });
      const out = h('div', { class: 'iam-out' });
      const err = h('div', { class: 'form-error' });
      let converted = null;
      const check = h('button', { class: 'btn', type: 'button', 'data-busy': 'Checking…' }, h('span', { text: 'Check what applies' }));
      const use = h('button', { class: 'btn btn-primary', type: 'button', disabled: true }, h('span', { text: 'Use the Strata statements' }));
      check.addEventListener('click', function () {
        busy(check, async function () {
          const r = await api(ov.org, '/validate', { method: 'POST', body: { document: ed.value(), mode: 'import' } });
          ed.mark(r.findings);
          converted = r.strata_policy; use.disabled = !converted;
          mount(out, h('ul', { class: 'iam-list' }, (r.statements || []).map(function (s) {
            return h('li', { class: 'iam-item' }, h('div', { class: 'grow' },
              h('div', { class: 'row wrap' }, h('strong', { text: s.sid || ('Statement ' + (s.index + 1)) }), s.applies ? badge('ok', 'applies to Strata') : badge('plain', 'AWS only: ignored')),
              s.strata_actions.length ? h('p', { class: 'small' }, 'Strata actions: ', h('code', { text: s.strata_actions.join(', ') }), s.expands_to.length ? h('span', { class: 'muted', text: ' (' + s.expands_to.length + ' actions)' }) : null) : null,
              s.ignored_actions.length ? h('p', { class: 'small muted' }, 'Ignored: ', h('code', { text: s.ignored_actions.join(', ') })) : null));
          })), findingsList(r.findings, ed));
        }, err);
      });
      const m = modal({ title: 'Import an AWS IAM policy', wide: true, body: h('div', null,
        h('p', { class: 'small muted', text: 'Paste a policy you use in AWS. Statements with strata: actions apply to Strata; AWS actions (s3:, ec2:, …) never do, and are listed as warnings.' }), ed.el, out, err), foot: [check, use] });
      use.addEventListener('click', function () { m.close(); editPolicy(ov, null, reload); setTimeout(function () { const ta = document.getElementById('iam-doc'); if (ta && converted) { ta.value = json(converted); ta.dispatchEvent(new Event('input')); } }, 0); });
    }

    // ---------------------------------------------------------------- guardrails
    async function guardrailsTab(ov, reload) {
      const err = h('div', { class: 'form-error' });
      const byId = {}; ov.policies.concat(ov.managed_policies).forEach(function (p) { byId[p.id] = p; });
      const list = ov.guardrails.map(function (g) {
        const p = byId[g.policy_id] || { name: g.policy_id };
        const x = h('button', { class: 'btn btn-sm', type: 'button', disabled: !ov.owner, 'data-busy': '…' }, icon('x'), h('span', { text: 'Turn off' }));
        x.addEventListener('click', function () { busy(x, async function () { await api(ov.org, '/attachments/' + enc(g.id), { method: 'DELETE' }); toast('Guardrail off'); reload(); }, err); });
        return h('li', { class: 'iam-item' }, h('div', { class: 'grow' }, h('strong', { text: p.name }), p.description ? h('p', { class: 'small muted', text: p.description }) : null), x);
      });
      const pick = sel('iam-g-pick', ov.policies.map(function (p) { return [p.id, p.name]; }), null);
      const on = h('button', { class: 'btn btn-primary', type: 'button', disabled: !ov.owner || !ov.policies.length, 'data-busy': 'Turning on…' }, icon('lock'), h('span', { text: 'Use as a guardrail' }));
      on.addEventListener('click', async function () {
        const ok = await confirmBox({ title: 'Turn on this guardrail?', confirmText: 'Turn on', message: 'From the next request, nothing in the organization can do more than this policy allows: owners, members, agents, AWS identities and OAuth apps alike. Owners can always turn guardrails off again.' });
        if (ok) busy(on, async function () { await api(ov.org, '/attachments', { method: 'POST', body: { policy_id: pick.value, target_type: 'org', target_id: ov.org, purpose: 'guardrail' } }); toast('Guardrail on'); reload(); }, err);
      });
      const examples = Object.keys(GUARDRAIL_EXAMPLES).map(function (k) {
        const b = h('button', { class: 'btn btn-sm', type: 'button', disabled: !ov.owner, 'data-busy': 'Creating…' }, icon('plus'), h('span', { text: k }));
        b.addEventListener('click', function () {
          busy(b, async function () {
            await api(ov.org, '/policies', { method: 'POST', body: { name: 'Guardrail-' + k.replace(/[^A-Za-z0-9]+/g, '-').slice(0, 40) + '-' + Math.random().toString(36).slice(2, 6), description: k, document: json(GUARDRAIL_EXAMPLES[k]) } });
            toast('Policy created: pick it below to turn it on'); reload();
          }, err);
        });
        return b;
      });
      return h('div', null, h('div', { class: 'card' },
        h('h2', { text: 'Guardrails' }),
        h('p', { class: 'small muted', text: 'Like AWS Organizations service control policies: a guardrail sets the most anyone in the organization can do, whatever their role or policies. It grants nothing by itself, so a guardrail must Allow what should stay possible (start from "strata:*" and Deny the rest).' }),
        list.length ? h('ul', { class: 'iam-list' }, list) : h('p', { class: 'empty muted small', text: 'No guardrails: roles and policies decide alone.' }),
        h('div', { class: 'row wrap mt' }, h('div', { class: 'field grow', style: { minWidth: '200px', margin: 0 } }, h('label', { for: 'iam-g-pick', class: 'sr-only', text: 'Policy' }), pick), on),
        h('h3', { class: 'mt', text: 'Examples' }), h('div', { class: 'row wrap iam-examples' }, examples), err));
    }

    // ---------------------------------------------------------------- IAM trust bindings
    async function bindingsTab(ov, reload) {
      const err = h('div', { class: 'form-error' });
      const items = ov.bindings.map(function (b) {
        const tog = h('button', { class: 'btn btn-sm', type: 'button', disabled: !ov.owner, 'data-busy': '…' }, h('span', { text: b.enabled ? 'Disable' : 'Enable' }));
        tog.addEventListener('click', function () { busy(tog, async function () { await api(ov.org, '/bindings/' + enc(b.id), { method: 'PATCH', body: { enabled: !b.enabled } }); reload(); }, err); });
        const del = h('button', { class: 'btn btn-ghost btn-xs icon-btn danger-text', type: 'button', disabled: !ov.owner, 'aria-label': 'Delete ' + b.name, 'data-busy': '…' }, icon('trash'));
        del.addEventListener('click', async function () {
          if (await confirmBox({ title: 'Delete ' + b.name + '?', danger: true, confirmText: 'Delete', message: 'Its AWS principals can no longer sign in, and their current sessions end now.' }))
            busy(del, async function () { await api(ov.org, '/bindings/' + enc(b.id), { method: 'DELETE' }); toast('Binding deleted'); reload(); }, err);
        });
        const proj = b.project_id ? (ov.projects.find(function (p) { return p.id === b.project_id; }) || { name: b.project_id }).name : 'every project in the default workspace';
        return h('li', { class: 'iam-item' }, h('div', { class: 'grow' },
          h('div', { class: 'row wrap' }, h('strong', { text: b.name }), badge(b.enabled ? 'ok' : 'warn', b.enabled ? 'enabled' : 'disabled'), badge('plain', 'AWS ' + b.account_id)),
          h('ul', { class: 'iam-atts' }, b.principal_patterns.map(function (p) { return h('li', null, h('code', { class: 'small wrap-any', text: p })); })),
          h('p', { class: 'small muted', text: 'Signs in as a Strata identity with ' + (b.role === 'none' ? 'no role (policies only)' : b.role + ' access') + ' on ' + proj + ' · sessions up to ' + Math.round(b.max_session_s / 60) + ' min' + (b.allow_users ? ' · IAM users allowed' : ''),
          }), Object.keys(b.conditions || {}).length ? h('p', { class: 'small' }, 'Conditions: ', h('code', { class: 'wrap-any', text: JSON.stringify(b.conditions) })) : null),
        h('div', { class: 'row-actions' }, tog, del));
      });
      const name = h('input', { type: 'text', id: 'iam-b-name', maxlength: '64', placeholder: 'ci-deploy' });
      const acct = h('input', { type: 'text', id: 'iam-b-acct', inputmode: 'numeric', maxlength: '12', placeholder: '123456789012' });
      const pats = h('textarea', { id: 'iam-b-pats', class: 'mono', rows: '2', spellcheck: 'false', placeholder: 'arn:aws:iam::123456789012:role/StrataDeploy' });
      const role = sel('iam-b-role', [['viewer', 'Viewer'], ['editor', 'Editor'], ['owner', 'Owner'], ['none', 'No role: policies only']], 'viewer');
      const proj = sel('iam-b-proj', [['', 'Every project (default workspace)']].concat(ov.projects.map(function (p) { return [p.id, p.name]; })), '');
      const max = sel('iam-b-max', [['3600', '1 hour'], ['1800', '30 minutes'], ['900', '15 minutes']], '3600');
      const users = h('input', { type: 'checkbox', id: 'iam-b-users' });
      const cond = h('textarea', { id: 'iam-b-cond', class: 'mono', rows: '2', spellcheck: 'false', placeholder: '{"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}' });
      const add = h('button', { class: 'btn btn-primary', type: 'button', disabled: !ov.owner, 'data-busy': 'Adding…' }, icon('plus'), h('span', { text: 'Add binding' }));
      add.addEventListener('click', function () {
        busy(add, async function () {
          let c = {};
          if (cond.value.trim()) { try { c = JSON.parse(cond.value); } catch (e) { throw { message: 'The conditions aren\'t valid JSON' }; } }
          await api(ov.org, '/bindings', { method: 'POST', body: { name: name.value.trim(), account_id: acct.value.trim(), principal_patterns: pats.value.split(/\s+/).filter(Boolean), role: role.value, project_id: proj.value || null, max_session_s: Number(max.value), allow_users: users.checked, conditions: c } });
          toast('Binding added'); reload();
        }, err);
      });
      const org = ov.org;
      return h('div', null,
        h('div', { class: 'card' }, h('h2', { text: 'Sign in with AWS IAM' }),
          h('ol', { class: 'small iam-steps' },
            h('li', null, 'Add a binding below: your AWS account and the role(s) that may sign in.'),
            h('li', null, 'Where those AWS credentials live (CI, a laptop with ', h('code', { text: 'aws sso login' }), ', an EC2 or Lambda role), run:'),
            h('li', null, 'Use the token it prints (or saves) with the Strata API, the CLI, or a project\'s MCP server. It lasts at most an hour.')),
          codeBlock('cpctl --url ' + location.origin + ' iam login --org ' + org, 'Command'),
          h('p', { class: 'small muted', text: 'Strata never sees your AWS keys: the CLI signs an sts:GetCallerIdentity request with them, Strata sends it to AWS STS, and STS says who signed it. Strata gives no more than the binding and your policies allow.' })),
        h('div', { class: 'card mt' }, h('h2', { text: 'IAM trust bindings' }),
          items.length ? h('ul', { class: 'iam-list' }, items) : h('p', { class: 'empty muted small', text: 'No bindings: no AWS identity can sign in.' }), err),
        ov.owner ? h('div', { class: 'card mt' }, h('h2', { text: 'Add a binding' }),
          h('div', { class: 'form-grid two' },
            h('div', { class: 'field' }, h('label', { for: 'iam-b-name', text: 'Name' }), name),
            h('div', { class: 'field' }, h('label', { for: 'iam-b-acct', text: 'AWS account ID' }), acct)),
          h('div', { class: 'field' }, h('label', { for: 'iam-b-pats', text: 'Role ARNs (one per line; * and ? allowed in the name)' }), pats,
            h('div', { class: 'hint', text: 'Assumed-role sessions match their role: arn:aws:iam::<account>:role/<name>, without a path.' })),
          h('div', { class: 'form-grid two' },
            h('div', { class: 'field' }, h('label', { for: 'iam-b-role', text: 'Access' }), role),
            h('div', { class: 'field' }, h('label', { for: 'iam-b-proj', text: 'On' }), proj),
            h('div', { class: 'field' }, h('label', { for: 'iam-b-max', text: 'Longest session' }), max),
            h('div', { class: 'field' }, h('label', { class: 'check', for: 'iam-b-users' }, users, h('span', { text: 'Also allow IAM users (long-lived keys)' })))),
          h('details', { class: 'small mb' }, h('summary', { text: 'Conditions on signing in (optional)' }),
            h('p', { class: 'muted', text: 'An IAM Condition block on aws:PrincipalArn, aws:PrincipalAccount, aws:userid, aws:username, aws:SourceIp or aws:CurrentTime. GetCallerIdentity doesn\'t return session tags, so tag conditions aren\'t possible here: set Strata tags on the binding instead.' }), cond),
          h('div', { class: 'row' }, add)) : null);
    }

    // ---------------------------------------------------------------- the simulator
    async function simulatorTab(ov) {
      let catalog;
      try { catalog = await cp(ov.org, '/strata/v1/iam/actions'); } catch (e) { if (e instanceof Halt) throw e; return errorBox(e); }
      const ptype = sel('sim-ptype', [['member', 'Member'], ['agent', 'Agent token'], ['binding', 'IAM trust binding']], 'member');
      const who = h('select', { id: 'sim-who' });
      function fillWho() {
        const opts = ptype.value === 'member' ? ov.members.map(function (m) { return [m.id, m.name + (m.id === ov.me ? ' (you)' : '')]; }) : targetOptions(ov, ptype.value);
        who.replaceChildren.apply(who, opts.length ? opts.map(function (o) { return h('option', { value: o[0], text: o[1] }); }) : [h('option', { value: '', text: 'None' })]);
      }
      ptype.addEventListener('change', fillWho); fillWho();
      const action = h('select', { id: 'sim-action' }, catalog.actions.map(function (a) { return h('option', { value: a.action, text: a.action, selected: a.action === 'strata:DeleteProject' }); }));
      const resOpts = [['arn:strata:' + ov.region + ':' + ov.org + ':organization/' + ov.org, 'The organization']].concat(ov.projects.map(function (p) { return ['arn:strata:' + p.region + ':' + ov.org + ':project/' + p.id, 'Project ' + p.name]; }));
      const resource = sel('sim-res', resOpts, (resOpts[1] || resOpts[0])[0]);
      const keys = catalog.condition_keys.map(function (k) { return k.key; });
      const ctxRows = h('div', { class: 'stack' });
      function ctxRow(k, v) {
        const key = h('select', { 'aria-label': 'Condition key' }, keys.map(function (x) { return h('option', { value: x, text: x, selected: x === k }); }));
        const val = h('input', { type: 'text', 'aria-label': 'Value', value: v || '', placeholder: 'value' });
        const x = h('button', { class: 'btn btn-ghost btn-xs icon-btn', type: 'button', 'aria-label': 'Remove' }, icon('x'));
        const row = h('div', { class: 'row sim-ctx' }, key, val, x);
        x.addEventListener('click', function () { row.remove(); });
        ctxRows.appendChild(row);
      }
      const addCtx = h('button', { class: 'btn btn-sm', type: 'button' }, icon('plus'), h('span', { text: 'Add a context key' }));
      addCtx.addEventListener('click', function () { ctxRow('aws:SourceIp', ''); });
      ctxRow('aws:MultiFactorAuthPresent', 'true');
      const draft = editor('', { id: 'sim-draft', rows: 6, label: 'Draft policy (optional)' });
      const result = h('div', { class: 'sim-result', 'aria-live': 'polite' });
      const err = h('div', { class: 'form-error' });
      const go = h('button', { class: 'btn btn-primary', type: 'button', id: 'sim-run', 'data-busy': 'Simulating…' }, icon('play'), h('span', { text: 'Simulate' }));
      go.addEventListener('click', function () {
        busy(go, async function () {
          const context = {};
          ctxRows.querySelectorAll('.sim-ctx').forEach(function (r) { const s = r.querySelector('select'), i = r.querySelector('input'); if (i.value.trim()) context[s.value] = i.value.trim(); });
          const r = await api(ov.org, '/simulate', { method: 'POST', body: { principal_type: ptype.value, principal_id: who.value, action: action.value, resource: resource.value, context: context, draft: draft.value().trim() || null } });
          const ds = r.deciding_statement;
          mount(result, h('div', { class: 'card sim-card ' + (r.decision === 'Allow' ? 'allow' : 'deny') },
            h('div', { class: 'row wrap' }, h('span', { class: 'sim-verdict', text: r.decision === 'Allow' ? 'Allowed' : 'Denied' }), h('code', { class: 'small wrap-any', text: r.action + ' on ' + r.resource })),
            h('p', { class: 'small', text: ds ? ('Decided by ' + ds.policy + (ds.sid ? ' / ' + ds.sid : ' (statement ' + (ds.statement + 1) + ')') + ' (' + ds.type + ', ' + ds.effect + ')')
              : ({ 'no-identity-allow': 'Implicitly denied: no policy (or role) allows it.', 'guardrail-implicit-deny': 'Implicitly denied: the guardrails don\'t allow it.', 'boundary-implicit-deny': 'Implicitly denied: outside the permissions boundary.', 'cap-implicit-deny': 'Implicitly denied: the token\'s cap doesn\'t allow it.' }[r.reason] || r.reason) }),
            h('p', { class: 'small muted', text: 'Role: ' + (r.role_allows ? 'allows it (' + r.managed_policy + ')' : 'doesn\'t allow it') + (r.in_force ? '' : ' · policies aren\'t in force yet: today only the role decides') }),
            r.matched_statements.length ? h('div', { class: 'grid-wrap' }, h('table', { class: 'grid compact' },
              h('thead', null, h('tr', null, ['Policy', 'Type', 'Sid', 'Effect'].map(function (t) { return h('th', { text: t }); }))),
              h('tbody', null, r.matched_statements.map(function (m) { return h('tr', null, h('td', { class: 'wrap-any', text: m.policy }), h('td', { text: m.type }), h('td', { text: m.sid || '#' + (m.statement + 1) }), h('td', null, badge(m.effect === 'Allow' ? 'ok' : 'danger', m.effect))); })))) : null));
        }, err);
      });
      return h('div', { class: 'sim' },
        h('div', { class: 'card' }, h('h2', { text: 'Policy simulator' }),
          h('p', { class: 'small muted', text: 'Pick who, what and where, and the request\'s context: Strata answers as it would for a real request, with the statement that decided (like the AWS IAM policy simulator).' }),
          h('div', { class: 'form-grid two' },
            h('div', { class: 'field' }, h('label', { for: 'sim-ptype', text: 'Principal type' }), ptype),
            h('div', { class: 'field' }, h('label', { for: 'sim-who', text: 'Principal' }), who),
            h('div', { class: 'field' }, h('label', { for: 'sim-action', text: 'Action' }), action),
            h('div', { class: 'field' }, h('label', { for: 'sim-res', text: 'Resource' }), resource)),
          h('h3', { class: 'mt-s', text: 'Context' }), ctxRows, h('div', { class: 'row mt-s' }, addCtx),
          h('details', { class: 'mt small' }, h('summary', { text: 'Try a draft policy, as if attached to the principal' }), draft.el),
          h('div', { class: 'row mt' }, go), err),
        result);
    }

    // ---------------------------------------------------------------- activity
    async function activityTab(ov) {
      let r;
      try { r = await api(ov.org, '/decisions'); } catch (e) { if (e instanceof Halt) throw e; return errorBox(e); }
      return h('div', { class: 'card' }, h('h2', { text: 'Recent decisions and changes' }),
        h('p', { class: 'small muted', text: 'Denials name the deciding policy and statement (iam:explicit-deny:<policy>/<Sid>). The full audit log has every request.' }),
        r.items.length ? h('div', { class: 'grid-wrap' }, h('table', { class: 'grid compact' },
          h('thead', null, h('tr', null, ['When', 'Action', 'Decision', 'Policy'].map(function (t) { return h('th', { text: t }); }))),
          h('tbody', null, r.items.map(function (e) {
            return h('tr', null, h('td', { class: 'nowrap', text: fmtAgo(e.at) }), h('td', null, h('code', { class: 'small', text: e.action })),
              h('td', null, badge(e.decision === 'deny' ? 'danger' : 'ok', e.decision)), h('td', { class: 'wrap-any small', text: e.policy || '' }));
          })))) : h('p', { class: 'empty muted small', text: 'Nothing yet.' }));
    }

    // ---------------------------------------------------------------- the AWS card: guardrails on Strata in your account
    function awsGuardrails(ctx, c, owner) {
      const host = h('div', { class: 'aws-guard mt' }, h('h3', { text: 'What bounds Strata in your AWS account' }), loading());
      (async function () {
        let g;
        try { g = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/aws/guardrails'); }
        catch (e) { if (e instanceof Halt) return; mount(host, h('h3', { text: 'What bounds Strata in your AWS account' }), errorBox(e)); return; }
        const err = h('div', { class: 'form-error' });
        const roleOut = h('div');
        const inspect = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Reading…' }, icon('eye'), h('span', { text: 'Read the role\'s policies' }));
        inspect.addEventListener('click', function () {
          busy(inspect, async function () {
            const r = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/aws/role:inspect', { method: 'POST' });
            mount(roleOut, r.permitted ? h('div', { class: 'kv-list mt-s' },
              h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Attached' }), h('div', { class: 'kv-v wrap-any', text: (r.attached || []).map(function (p) { return p.name; }).join(', ') || 'none' })),
              h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Inline' }), h('div', { class: 'kv-v wrap-any', text: (r.inline || []).join(', ') || 'none' })),
              h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Permissions boundary' }), h('div', { class: 'kv-v wrap-any', text: r.boundary || 'none' })))
              : h('p', { class: 'small muted', text: 'The role may not read its own IAM configuration (' + (r.error || 'denied') + '). That is fine: Strata only needs what you allow.' }));
          }, err);
        });
        const sp = h('textarea', { class: 'mono', rows: '5', spellcheck: 'false', id: 'aws-sp-check', 'aria-label': 'Session policy to check', disabled: !owner });
        sp.value = g.session_policy ? JSON.stringify(g.session_policy, null, 2) : '';
        const out = h('div');
        const check = h('button', { class: 'btn btn-sm', type: 'button', disabled: !owner, 'data-busy': 'Checking…' }, icon('check'), h('span', { text: 'Validate as AWS IAM JSON' }));
        check.addEventListener('click', function () {
          busy(check, async function () {
            const r = await cp(ctx.orgId, '/strata/v1/iam/validate-aws-session-policy', { method: 'POST', body: { document: sp.value } });
            mount(out, r.valid ? h('p', { class: 'small', text: 'Valid · ' + r.chars + ' of ' + r.limit + ' characters. Paste it in step 3 and save.' }) : null, findingsList(r.findings, null));
          }, err);
        });
        mount(host, h('h3', { text: 'What bounds Strata in your AWS account' }),
          h('p', { class: 'small', text: g.effective }),
          h('div', { class: 'kv-list' },
            h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Session policy Strata passes' }), h('div', { class: 'kv-v' }, g.session_policy ? codeBlock(JSON.stringify(g.session_policy, null, 2), 'Session policy') : h('span', { class: 'small muted', text: 'None: the role\'s own policies apply (as capped below).' }))),
            h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Each AssumeRole' }), h('div', { class: 'kv-v small', text: '15 minutes, this project\'s external ID, session tags strata-project and strata-user' + (g.session_policy ? ', the session policy' : '') }))),
          h('ul', { class: 'small iam-steps' },
            h('li', null, h('strong', { text: 'Permissions boundary: ' }), 'the CloudFormation template takes your own boundary policy ARN (parameter PermissionsBoundary).'),
            h('li', null, h('strong', { text: 'SCPs and RCPs: ' }), 'AWS Organizations policies on the account cap the role too (example below, matching roles named StrataAccess-*).'),
            h('li', null, h('strong', { text: 'IAM Access Analyzer: ' }), 'see what the role can reach from outside your account. ', /^https:\/\//.test(g.access_analyzer_url) ? h('a', { href: g.access_analyzer_url, target: '_blank', rel: 'noopener noreferrer', text: 'Open findings' }) : null)),
          h('details', { class: 'small' }, h('summary', { text: 'Example SCP: Strata may only read' }), codeBlock(JSON.stringify(g.scp_example, null, 2), 'SCP')),
          h('details', { class: 'small mt-s' }, h('summary', { text: 'Check a stricter session policy (at most 2048 characters)' }), sp, h('div', { class: 'row mt-s' }, check), out),
          h('div', { class: 'row wrap mt-s' }, inspect), roleOut, err);
      })();
      return host;
    }

    return { page: page, awsGuardrails: awsGuardrails };
  };
})();
