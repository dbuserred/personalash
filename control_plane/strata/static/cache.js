/* Strata dashboard: Cache (Strata Cache, a Redis-compatible cache on Valkey; docs/strata.md, "Cache").
   Loaded before app.js, which calls window.StrataCache(K) with its helpers (h, mount, cp, dp, ...).
   Keys, values and every message from the cache reach the DOM through textContent (via K.h), never
   as markup. The key browser calls the project's own HTTP API (/p/<ref>/cache/v1) with the
   service_role key, like the Table editor calls the REST API. */
(function () {
  'use strict';

  window.StrataCache = function (K) {
    const h = K.h, mount = K.mount, icon = K.icon, cp = K.cp, dp = K.dp, busy = K.busy, toast = K.toast;
    const modal = K.modal, confirmBox = K.confirmBox, errorBox = K.errorBox, loading = K.loading;
    const copyBtn = K.copyBtn, codeBlock = K.codeBlock, fmtAgo = K.fmtAgo, fmtBytes = K.fmtBytes;
    const enc = K.enc, Halt = K.Halt, trackOp = K.trackOp, session = K.session;

    const BUSY_STATES = ['creating', 'provisioning', 'pending', 'deleting', 'booting', 'updating'];
    const PAGE = 50;

    function stat(label, value, sub) {
      return h('div', { class: 'stat' }, h('div', { class: 'stat-label', text: label }),
        h('div', { class: 'stat-value', text: value }), sub ? h('div', { class: 'stat-sub', text: sub }) : null);
    }
    function kv(k, v) { return h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: k }), h('div', { class: 'kv-v' }, v)); }
    function mono(text) { return h('code', { class: 'mono small', style: { overflowWrap: 'anywhere' }, text: text }); }
    // The HTTP API answers {"error": "..."} (Upstash's format), not the control plane's {"error": {...}}.
    function cacheErr(e) {
      if (e && e.body && typeof e.body.error === 'string') {
        e.message = e.body.error;
        if (e.body.next_step) e.next_step = e.body.next_step;
      }
      return e;
    }
    function pct(n) { return Math.max(0, Math.min(100, n)); }

    async function render(ctx, el) {
      const base = '/strata/v1/projects/' + enc(ctx.pid) + '/cache';
      const opHost = h('div', { class: 'op-host' });
      let c = null;
      const followed = [];

      async function load() {
        try { c = await cp(ctx.orgId, base); }
        catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(el, errorBox(e, "We couldn't load the cache")); return; }
        if (el.isConnected) draw();
      }
      function intro() {
        return h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Cache' }),
          h('p', { class: 'muted', text: 'A Redis-compatible key-value cache for this project: an HTTP API for your servers and functions, and Redis connections over TLS.' })));
      }
      function limitsLine(l) {
        return l.plan + ' plan: ' + fmtBytes(l.memory_bytes) + ' of memory, ' + l.ops_per_s.toLocaleString() + ' commands a second, ' +
          l.connections.toLocaleString() + ' connections, requests up to ' + fmtBytes(l.request_bytes) + '.';
      }
      function draw() {
        if (!c.offered) {
          mount(el, intro(), h('div', { class: 'notice info' }, h('strong', { text: 'Cache isn’t offered in this region yet' }),
            h('span', { class: 'small', text: 'Strata Cache is being rolled out region by region.' })));
          return;
        }
        if (!c.enabled) { mount(el, intro(), offCard(), opHost); return; }
        if (BUSY_STATES.indexOf(c.state) >= 0 || c.state === 'failed') {
          mount(el, intro(), h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', { text: 'Cache is ' + (c.state === 'failed' ? 'not ready' : c.state) }),
            h('span', { class: 'badge ' + (c.state === 'failed' ? 'danger' : 'info'), text: c.state })), opHost));
          if (c.operation_id && followed.indexOf(c.operation_id) < 0) follow(c.operation_id, c.state === 'deleting' ? 'Disabling Cache' : 'Enabling Cache');
          else if (c.state !== 'failed') setTimeout(function () { if (el.isConnected) load(); }, 3000);
          return;
        }
        mount(el, intro(), opHost, usageCard(), httpCard(), c.direct_offered ? directCard() : null, browserCard(), manageCard());
      }

      // ---- off: enable ----
      function offCard() {
        const btn = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Enabling…' }, icon('bolt'), h('span', { text: 'Enable Cache' }));
        btn.addEventListener('click', function () {
          busy(btn, async function () {
            const r = await cp(ctx.orgId, '/v1/projects/' + enc(ctx.pid) + '/services', { method: 'POST', body: { service: 'cache' } });
            session.set('strata.svcop.' + r.operation.id, 'cache');
            await follow(r.operation.id, 'Enabling Cache');
          });
        });
        return h('div', { class: 'card' }, h('h2', { text: 'Cache is off' }),
          h('p', { class: 'muted', text: 'Each project gets its own key space and its own Redis user. Keys you set here are visible only to this project.' }),
          h('p', { class: 'small muted', text: limitsLine(c.limits) }),
          h('div', { class: 'row' }, btn));
      }
      async function follow(opId, title) {
        followed.push(opId);
        const op = await trackOp(ctx, opId, opHost, title, function () { return load(); });
        if (op.state === 'succeeded') toast(/^Enabl/.test(title) ? 'Cache is enabled' : 'Cache is disabled');
        if (el.isConnected) await load();
        return op;
      }

      // ---- usage against the plan ----
      function usageCard() {
        const l = c.limits, u = c.usage || { used_bytes: 0, keys: 0, percent: 0 };
        const bar = h('div', { class: 'progress-bar' + (u.over_quota ? ' over' : '') });
        bar.style.width = pct(u.percent) + '%';
        return h('div', { class: 'card' },
          h('div', { class: 'row between' }, h('h2', { text: 'Usage' }), h('span', { class: 'badge ' + (u.over_quota ? 'danger' : c.access === 'on' ? 'ok' : 'warn'),
            text: u.over_quota ? 'Full: reads and deletes only' : c.access === 'on' ? 'Ready' : (c.access || 'starting') })),
          h('div', { class: 'cache-meter' }, h('div', { class: 'progress', role: 'progressbar', 'aria-label': 'Memory used', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(pct(u.percent)) }, bar),
            h('div', { class: 'small muted', text: fmtBytes(u.used_bytes) + ' of ' + fmtBytes(l.memory_bytes) + ' (' + u.percent + '%)' + (u.measured_at ? ' · measured ' + fmtAgo(u.measured_at) : ' · not measured yet') })),
          h('div', { class: 'stats cache-stats' },
            stat('Keys', Number(u.keys || 0).toLocaleString()),
            stat('Commands a second', l.ops_per_s.toLocaleString(), 'plan limit'),
            stat('Connections', l.connections.toLocaleString(), 'plan limit'),
            stat('Request size', fmtBytes(l.request_bytes), 'plan limit')),
          u.over_quota ? h('div', { class: 'notice danger small', text: 'This project’s cache is over its ' + fmtBytes(l.memory_bytes) + ' quota. Writes are refused until keys are deleted or expire; reads and deletes still work.' }) : null,
          c.last_error ? h('div', { class: 'notice warn small', text: 'The cache didn’t take the last change yet; Strata retries it.' }) : null,
          h('p', { class: 'small muted', text: limitsLine(l) }));
      }

      // ---- the HTTP API ----
      function httpCard() {
        const curl = "curl " + c.http.url + " \\\n  -H \"Authorization: Bearer $SERVICE_ROLE_KEY\" \\\n  -d '[\"SET\", \"greeting\", \"hello\", \"EX\", \"60\"]'";
        const upstash = "import { Redis } from '@upstash/redis'\n\nconst redis = new Redis({\n  url: '" + c.http.url + "',\n  token: process.env.SERVICE_ROLE_KEY,\n})\nawait redis.set('greeting', 'hello', { ex: 60 })";
        return h('div', { class: 'card' }, h('h2', { text: 'HTTP API' }),
          h('p', { class: 'small muted', text: 'Send commands as JSON arrays with the project’s service_role key, from your server or functions only. The anon key and your users’ access tokens are refused.' }),
          h('div', { class: 'kv-list' },
            kv('URL', [mono(c.http.url), copyBtn(c.http.url, 'URL', 'btn-xs')]),
            kv('Pipeline', mono(c.http.pipeline)),
            kv('Transaction', mono(c.http.multi_exec)),
            kv('Key', h('span', { class: 'small', text: 'service_role (Settings, API)' }))),
          h('h3', { class: 'mt', text: 'curl' }), codeBlock(curl, 'curl example'),
          h('h3', { class: 'mt', text: '@upstash/redis' }), codeBlock(upstash, 'Example'));
      }

      // ---- direct Redis connections over TLS ----
      function directCard() {
        const d = c.direct || {};
        const toggle = h('button', { class: 'btn btn-sm' + (d.enabled ? '' : ' btn-primary'), type: 'button', 'data-busy': d.enabled ? 'Turning off…' : 'Turning on…' },
          icon(d.enabled ? 'lock' : 'unlock'), h('span', { text: d.enabled ? 'Turn off direct access' : 'Turn on direct access' }));
        toggle.addEventListener('click', async function () {
          if (d.enabled && !(await confirmBox({ title: 'Turn off direct access?', danger: true, confirmText: 'Turn off',
            message: 'Every Redis connection to this project closes now. The HTTP API keeps working.' }))) return;
          busy(toggle, async function () {
            c = await cp(ctx.orgId, base + '/direct:' + (d.enabled ? 'disable' : 'enable'), { method: 'POST' });
            toast(d.enabled ? 'Direct access is off' : 'Direct access is on');
            draw();
          });
        });
        const head = h('div', { class: 'row between' }, h('h2', { text: 'Redis over TLS' }), h('span', { class: 'badge ' + (d.enabled ? 'ok' : 'plain'), text: d.enabled ? 'On' : 'Off' }));
        if (!d.enabled) {
          return h('div', { class: 'card' }, head,
            h('p', { class: 'small muted', text: 'Connect with any Redis client (ioredis, redis-py, redis-cli) over TLS, from the addresses you allow. Off until you turn it on; nothing can connect while it is off.' }),
            h('div', { class: 'row' }, toggle));
        }
        const reveal = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Showing…', disabled: !d.password_pending_reveal,
          title: d.password_pending_reveal ? null : 'Shown once already; rotate for a new password' }, icon('eye'), h('span', { text: 'Show password' }));
        reveal.addEventListener('click', function () {
          busy(reveal, async function () {
            const r = await cp(ctx.orgId, base + '/direct/password:reveal', { method: 'POST' });
            showPassword(r);
            await load();
          });
        });
        const rotate = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Rotating…' }, icon('refresh'), h('span', { text: 'Rotate password' }));
        rotate.addEventListener('click', async function () {
          if (!(await confirmBox({ title: 'Rotate the password?', danger: true, confirmText: 'Rotate',
            message: 'Connections using the current password close now and it stops working. You can show the new one once.' }))) return;
          busy(rotate, async function () {
            c = await cp(ctx.orgId, base + '/direct:rotate', { method: 'POST' });
            toast('Password rotated: show it once to copy it');
            draw();
          });
        });
        const uri = d.uri || '';
        return h('div', { class: 'card' }, head,
          h('div', { class: 'kv-list' },
            kv('Host', d.host ? [mono(d.host), copyBtn(d.host, 'Host', 'btn-xs')] : h('span', { class: 'small muted', text: 'Assigned when the load balancer is ready' })),
            kv('Port', mono(String(d.port))),
            kv('TLS', h('span', { class: 'small', text: 'Required (TLS 1.2 or later)' })),
            kv('Username', [mono(d.username), copyBtn(d.username, 'Username', 'btn-xs')]),
            kv('Password', [h('span', { class: 'small muted', text: d.password_pending_reveal ? 'Ready to show once' : d.revealed_at ? 'Shown ' + fmtAgo(d.revealed_at) + '; not kept' : 'Not shown' }), reveal, rotate]),
            uri ? kv('URL', mono(uri)) : null,
            d.ca_pem ? kv('CA certificate', [h('span', { class: 'small muted', text: 'Trust this CA in your client' }), copyBtn(d.ca_pem, 'CA certificate', 'btn-xs')]) : null),
          allowList(d),
          h('div', { class: 'row mt' }, toggle));
      }
      function showPassword(r) {
        const pw = h('input', { type: 'text', readonly: true, class: 'mono', 'aria-label': 'Password', value: r.password });
        const m = modal({ title: 'Cache password', body: h('div', { class: 'stack' },
          h('div', { class: 'notice warn small', text: r.note }),
          h('div', { class: 'field' }, h('label', { text: 'Username' }), mono(r.username)),
          h('div', { class: 'field' }, h('label', { text: 'Password' }), h('div', { class: 'row' }, pw, copyBtn(function () { return r.password; }, 'Password', 'btn-xs'))),
          r.uri ? h('div', { class: 'field' }, h('label', { text: 'URL' }), h('div', { class: 'row' }, h('span', { class: 'small muted', text: 'rediss:// with the password in it' }), copyBtn(function () { return r.uri; }, 'URL', 'btn-xs'))) : null),
          foot: [h('button', { class: 'btn btn-primary', type: 'button', text: 'I’ve stored it', onclick: function () { m.close(); } })] });
      }
      function allowList(d) {
        const rows = h('div', { class: 'cache-cidrs' });
        function row(cidr, label) {
          const a = h('input', { type: 'text', value: cidr || '', placeholder: '203.0.113.0/24', 'aria-label': 'Address or range', spellcheck: 'false', autocomplete: 'off' });
          const b = h('input', { type: 'text', value: label || '', placeholder: 'Label (optional)', 'aria-label': 'Label', autocomplete: 'off' });
          const rm = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', 'aria-label': 'Remove address' }, icon('x'));
          const r = h('div', { class: 'cache-cidr' }, a, b, rm);
          rm.addEventListener('click', function () { r.remove(); });
          rows.appendChild(r);
        }
        (d.cidrs || []).forEach(function (x) { row(x.cidr, x.label); });
        const add = h('button', { class: 'btn btn-sm', type: 'button' }, icon('plus'), h('span', { text: 'Add address' }));
        add.addEventListener('click', function () { row('', ''); });
        const save = h('button', { class: 'btn btn-sm btn-primary', type: 'button', 'data-busy': 'Saving…' }, icon('check'), h('span', { text: 'Save allow-list' }));
        save.addEventListener('click', function () {
          const cidrs = Array.prototype.map.call(rows.querySelectorAll('.cache-cidr'), function (r) {
            const i = r.querySelectorAll('input');
            return { cidr: i[0].value.trim(), label: i[1].value.trim() || null };
          }).filter(function (x) { return x.cidr; });
          busy(save, async function () {
            c = await cp(ctx.orgId, base + '/direct/allow-list', { method: 'PUT', body: { cidrs: cidrs } });
            toast('Allow-list saved');
            draw();
          });
        });
        return h('div', { class: 'stack mt' }, h('h3', { text: 'Allowed addresses' }),
          h('p', { class: 'small muted', text: (d.cidrs || []).length ? 'Only these addresses can connect. Removing one closes its connections.' : 'No address is allowed yet, so nothing can connect. Add your servers’ public addresses or ranges.' }),
          rows, h('div', { class: 'row' }, add, save));
      }

      // ---- the key browser (GET, SET, DEL through the HTTP API) ----
      function browserCard() {
        const match = h('input', { type: 'search', placeholder: 'Pattern, like user:*', 'aria-label': 'Key pattern', spellcheck: 'false', autocomplete: 'off' });
        const list = h('div', { class: 'cache-keys' });
        const more = h('button', { class: 'btn btn-sm', type: 'button', hidden: true, 'data-busy': 'Loading…' }, h('span', { text: 'More keys' }));
        const detail = h('div', { class: 'cache-detail' });
        let cursor = '0', seen = 0;
        async function run(cmd) {
          try { return (await dp(ctx, '/cache/v1', { method: 'POST', body: cmd })).result; }
          catch (e) { throw cacheErr(e); }
        }
        async function scan(reset) {
          if (reset) { cursor = '0'; seen = 0; list.replaceChildren(); detail.replaceChildren(); }
          let found = [];
          // A SCAN step can come back empty with more to go: keep stepping until a page fills or the end.
          for (let i = 0; i < 20 && found.length < PAGE; i++) {
            const r = await run(['SCAN', cursor, 'MATCH', match.value.trim() || '*', 'COUNT', '200']);
            cursor = String(r[0]);
            found = found.concat(r[1] || []);
            if (cursor === '0') break;
          }
          seen += found.length;
          found.forEach(function (k) {
            const b = h('button', { class: 'cache-key mono small', type: 'button', text: k, title: k });
            b.addEventListener('click', function () { open(k); });
            list.appendChild(b);
          });
          if (!seen) mount(list, h('p', { class: 'small muted', text: match.value.trim() ? 'No keys match.' : 'No keys yet. Set one below or from your code.' }));
          more.hidden = cursor === '0';
        }
        async function open(k) {
          mount(detail, loading());
          try {
            const t = await run(['TYPE', k]);
            const ttl = await run(['TTL', k]);
            let value;
            if (t === 'string') value = await run(['GET', k]);
            else if (t === 'none') { mount(detail, h('p', { class: 'small muted', text: 'This key no longer exists.' })); return; }
            else value = null;
            const del = h('button', { class: 'btn btn-sm btn-danger', type: 'button', 'data-busy': 'Deleting…' }, icon('trash'), h('span', { text: 'Delete' }));
            del.addEventListener('click', async function () {
              if (!(await confirmBox({ title: 'Delete this key?', danger: true, confirmText: 'Delete', message: h('p', null, 'Delete ', h('code', { text: k }), '? This can’t be undone.') }))) return;
              busy(del, async function () { await run(['DEL', k]); toast('Key deleted'); scan(true); });
            });
            mount(detail, h('div', { class: 'stack' },
              h('div', { class: 'kv-list' }, kv('Key', mono(k)), kv('Type', h('span', { class: 'small', text: t })),
                kv('Expires', h('span', { class: 'small', text: ttl < 0 ? 'Never' : 'In ' + ttl + ' s' }))),
              value !== null ? h('pre', { class: 'cache-value' }, h('code', { text: value })) : h('p', { class: 'small muted', text: 'The browser shows string values; read a ' + t + ' from your code.' }),
              h('div', { class: 'row' }, del, value !== null ? copyBtn(function () { return value; }, 'Value', 'btn-sm') : null)));
          } catch (e) { if (e instanceof Halt) throw e; mount(detail, errorBox(e)); }
        }
        const sk = h('input', { type: 'text', placeholder: 'Key', 'aria-label': 'New key', spellcheck: 'false', autocomplete: 'off' });
        const sv = h('textarea', { rows: 3, placeholder: 'Value', 'aria-label': 'Value', spellcheck: 'false' });
        const sttl = h('input', { type: 'number', min: '1', placeholder: 'Expire after (s)', 'aria-label': 'Expire after, in seconds' });
        const set = h('button', { class: 'btn btn-sm btn-primary', type: 'button', 'data-busy': 'Setting…' }, icon('plus'), h('span', { text: 'Set key' }));
        set.addEventListener('click', function () {
          const k = sk.value;
          if (!k) { toast('Enter a key', 'error'); return; }
          busy(set, async function () {
            const cmd = ['SET', k, sv.value];
            if (sttl.value && Number(sttl.value) > 0) cmd.push('EX', String(Math.floor(Number(sttl.value))));
            await run(cmd);
            toast('Key set');
            sk.value = ''; sv.value = ''; sttl.value = '';
            await scan(true);
            open(k);
          });
        });
        const find = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Searching…' }, icon('refresh'), h('span', { text: 'Search' }));
        find.addEventListener('click', function () { busy(find, function () { return scan(true); }); });
        match.addEventListener('keydown', function (e) { if (e.key === 'Enter') find.click(); });
        more.addEventListener('click', function () { busy(more, function () { return scan(false); }); });
        const card = h('div', { class: 'card' }, h('h2', { text: 'Keys' }),
          h('p', { class: 'small muted', text: 'Browse and change this project’s keys through the HTTP API. Only this project’s keys are visible.' }),
          h('div', { class: 'row' }, match, find),
          h('div', { class: 'cache-browser' }, h('div', { class: 'stack' }, list, more), detail),
          h('h3', { class: 'mt', text: 'Set a key' }),
          h('div', { class: 'cache-set' }, sk, sv, sttl, set));
        busy(find, function () { return scan(true); });
        return card;
      }

      // ---- disable ----
      function manageCard() {
        const btn = h('button', { class: 'btn btn-sm btn-danger', type: 'button', 'data-busy': 'Disabling…' }, icon('pause'), h('span', { text: 'Disable Cache' }));
        btn.addEventListener('click', async function () {
          if (!(await confirmBox({ title: 'Disable Cache?', danger: true, confirmText: 'Disable', requireText: ctx.project.name,
            message: 'Every key in this project’s cache is deleted, its Redis user is removed and connections close. This can’t be undone.' }))) return;
          busy(btn, async function () {
            const r = await cp(ctx.orgId, '/v1/projects/' + enc(ctx.pid) + '/services/cache?confirm=true', { method: 'DELETE' });
            session.set('strata.svcop.' + r.operation.id, 'cache');
            await follow(r.operation.id, 'Disabling Cache');
          });
        });
        return h('div', { class: 'card' }, h('h2', { text: 'Disable' }),
          h('p', { class: 'small muted', text: 'Turning Cache off deletes its keys. You can enable it again later, empty.' }),
          h('div', { class: 'row' }, btn));
      }

      mount(el, loading('Loading the cache…'));
      await load();
    }

    return { render: render };
  };
})();
