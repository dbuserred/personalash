/* Strata dashboard: Transformations (dbt). Loaded before app.js, which calls
   window.StrataTransformations(K) with its helpers (h, mount, cp, ...) and renders K's page.
   Every piece of untrusted data (model names, SQL, logs) reaches the DOM through textContent
   (via K.h, or createTextNode for SVG labels), never innerHTML. The lineage DAG is inline SVG. */
(function () {
  'use strict';

  window.StrataTransformations = function (K) {
    const h = K.h, mount = K.mount, icon = K.icon, enc = K.enc;
    const SVG_NS = 'http://www.w3.org/2000/svg';
    const RUN_STATUS = { succeeded: ['ok', 'Succeeded'], failed: ['danger', 'Failed'], running: ['info', 'Running'],
      queued: ['info', 'Queued'], skipped: ['', 'Skipped'], cancelled: ['', 'Cancelled'], paused: ['warn', 'Paused'] };
    const NODE_STATUS = { success: 'ok', pass: 'ok', error: 'danger', fail: 'danger', warn: 'warn', skipped: '', 'no-op': '' };
    const KIND_LABEL = { source: 'Source', seed: 'Seed', snapshot: 'Snapshot', model: 'Model', exposure: 'Exposure', analysis: 'Analysis' };
    const SCHEDULES = [['off', 'Manual only'], ['hourly', 'Hourly'], ['daily', 'Daily (03:00 UTC)'], ['cron', 'Custom (cron, UTC)']];
    const TRIGGER = { manual: 'By hand', schedule: 'Schedule', pr: 'Pull request', terminal: 'Terminal', assistant: 'Assistant' };

    function badge(map, s) { const b = map[s] || ['', K.cap(s || 'unknown')]; return h('span', { class: 'badge ' + b[0], text: b[1] }); }
    function base(ctx, rest) { return '/strata/v1/projects/' + enc(ctx.pid) + '/dbt' + (rest || ''); }
    function api(ctx, rest, o) { return K.cp(ctx.orgId, base(ctx, rest), o); }
    function dur(r) {
      const a = K.parseDate(r.started_at), b = K.parseDate(r.finished_at);
      if (!a) return '—';
      const s = Math.max(0, Math.round(((b || new Date()) - a) / 1000));
      return s < 60 ? s + ' s' : Math.floor(s / 60) + ' min ' + (s % 60) + ' s';
    }
    function scheduleText(s) {
      const hit = SCHEDULES.find(function (x) { return x[0] === s; });
      return hit ? hit[1] : 'Cron: ' + s;
    }

    // ------------------------------------------------------------ the page
    async function render(ctx, el) {
      mount(el, K.loading('Loading transformations…'));
      const st = await api(ctx);
      if (!el.isConnected) return;
      const owner = ctx.org.role === 'owner';
      const view = new URLSearchParams(location.search).get('view') || (st.config.source === 'none' ? 'setup' : 'runs');
      const views = [['runs', 'Runs'], ['jobs', 'Jobs'], ['lineage', 'Lineage'], ['setup', 'Set-up'], ['cloud', 'dbt Cloud']];
      const body = h('div', { class: 'tx-body' });
      const seg = h('div', { class: 'seg', role: 'tablist' }, views.map(function (v) {
        return h('button', { type: 'button', role: 'tab', class: v[0] === view ? 'active' : null, 'aria-selected': v[0] === view ? 'true' : 'false',
          text: v[1], onclick: function () { K.go(ctx.base + '/transformations?view=' + v[0]); } });
      }));
      const runBtn = h('button', { class: 'btn btn-primary', type: 'button', id: 'tx-run', disabled: st.config.source === 'none', 'data-busy': 'Starting…' }, icon('play'), h('span', { text: 'Run dbt build' }));
      runBtn.addEventListener('click', function () { runDialog(ctx, st, null); });
      const head = h('div', { class: 'page-head' },
        h('div', null, h('h1', { text: 'Transformations' }),
          h('p', { class: 'muted', text: 'Turn the tables your app writes into clean, tested tables for analysis with dbt. Models build in the analytics schema of your own database; Dashboards and SQL read them like any table.' })),
        h('div', { class: 'row' }, runBtn));
      const notes = [];
      if (!st.runtime.dbt_installed) notes.push(h('div', { class: 'notice warn' }, h('strong', { text: "dbt isn't installed on this server" }), h('p', { class: 'small', text: 'An operator installs the control plane with its dbt extra. You can still set up jobs, or use dbt Cloud.' })));
      else if (st.runtime.isolation === 'process') notes.push(h('p', { class: 'small muted', text: 'dbt runs in separate processes with resource limits and no inherited secrets (this server doesn\'t allow network namespaces).' }));
      mount(el, head, notes, h('div', { class: 'seg-scroll' }, seg), body);
      const fns = { runs: runsView, jobs: jobsView, lineage: lineageView, setup: setupView, cloud: cloudView };
      await (fns[view] || runsView)(ctx, body, st, owner);
    }

    // ------------------------------------------------------------ runs
    function runsTable(ctx, runs, onOpen) {
      if (!runs.length) return h('p', { class: 'muted small pad', text: 'No runs yet.' });
      return h('div', { class: 'grid-wrap' }, h('table', { class: 'grid tx-runs' },
        h('thead', null, h('tr', null, ['Status', 'Commands', 'Where', 'Trigger', 'Started', 'Took'].map(function (t) { return h('th', { text: t }); }))),
        h('tbody', null, runs.map(function (r) {
          return h('tr', { class: 'clickable', tabindex: '0', onclick: function () { onOpen(r); }, onkeydown: function (e) { if (e.key === 'Enter') onOpen(r); } },
            h('td', null, badge(RUN_STATUS, r.status)),
            h('td', null, h('span', { class: 'cell', title: r.commands.join('; '), text: r.commands.join('; ') })),
            h('td', null, h('span', { class: 'cell', text: r.target === 'main' ? 'main' : r.target })),
            h('td', { text: TRIGGER[r.trigger] || r.trigger }),
            h('td', { text: K.fmtAgo(r.started_at || r.created_at) }),
            h('td', { text: dur(r) }));
        }))));
    }

    async function runsView(ctx, host, st) {
      const list = h('div');
      function draw(runs) { mount(list, runsTable(ctx, runs, function (r) { runDetail(ctx, r.id, refresh); })); }
      async function refresh() {
        try { const r = await api(ctx, '/runs?limit=30'); if (list.isConnected) draw(r.items); }
        catch (e) { if (!(e instanceof K.Halt) && list.isConnected) mount(list, K.errorBox(e)); }
      }
      draw(st.runs);
      mount(host, h('div', { class: 'card flush' }, h('div', { class: 'card-pad row between' }, h('h2', { text: 'Recent runs' }),
        h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: refresh }, icon('refresh'), h('span', { text: 'Refresh' }))), list));
      const timer = setInterval(function () {
        if (!list.isConnected) { clearInterval(timer); return; }
        if (list.querySelector('.badge.info')) refresh();
      }, 3000);
    }

    function runDialog(ctx, st, job) {
      const err = h('div', { class: 'form-error' });
      const cmd = h('input', { type: 'text', id: 'tx-cmd', class: 'mono', value: job ? '' : 'dbt build', placeholder: 'dbt build --select tag:daily', autocomplete: 'off', spellcheck: 'false' });
      const sel = h('input', { type: 'text', id: 'tx-sel', class: 'mono', placeholder: 'orders+ (optional)', autocomplete: 'off', spellcheck: 'false' });
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
      const ok = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Starting…' }, icon('play'), h('span', { text: 'Run' }));
      const m = K.modal({ title: job ? 'Run job ' + job.name : 'Run dbt', foot: [cancel, ok], body: h('div', null,
        job ? h('p', { class: 'small muted', text: job.commands.join(' → ') }) :
          h('div', { class: 'field' }, h('label', { for: 'tx-cmd', text: 'Command' }), cmd, h('div', { class: 'hint', text: 'build, run, test, seed, snapshot, compile or docs generate, with --select, --exclude, --full-refresh…' })),
        h('div', { class: 'field' }, h('label', { for: 'tx-sel', text: 'Only these models' }), sel, h('div', { class: 'hint', text: 'A dbt selector, added as --select.' })),
        err) });
      cancel.addEventListener('click', function () { m.close(); });
      ok.addEventListener('click', function () {
        K.busy(ok, async function () {
          const body = job ? { job: job.id } : { commands: [cmd.value.trim()] };
          if (sel.value.trim()) body.select = sel.value.trim();
          const r = await api(ctx, '/runs', { method: 'POST', body: body });
          m.close();
          K.toast('dbt run queued');
          runDetail(ctx, r.id);
        }, err);
      });
    }

    async function runDetail(ctx, id, onChange) {
      const bodyHost = h('div', { class: 'tx-run' }, K.loading());
      const cancelBtn = h('button', { class: 'btn btn-ghost danger-text', type: 'button', hidden: true, 'data-busy': 'Cancelling…', text: 'Cancel run' });
      const close = h('button', { class: 'btn', type: 'button', text: 'Close' });
      const m = K.modal({ title: 'dbt run', wide: true, body: bodyHost, foot: [cancelBtn, close], onClose: function () { if (onChange) onChange(); } });
      close.addEventListener('click', function () { m.close(); });
      cancelBtn.addEventListener('click', function () { K.busy(cancelBtn, async function () { await api(ctx, '/runs/' + enc(id) + ':cancel', { method: 'POST' }); }); });
      let logPre = null, stick = true;
      async function load() {
        let r;
        try { r = await api(ctx, '/runs/' + enc(id)); }
        catch (e) { if (!(e instanceof K.Halt) && bodyHost.isConnected) mount(bodyHost, K.errorBox(e)); return null; }
        if (!bodyHost.isConnected) return null;
        cancelBtn.hidden = !(r.status === 'queued' || r.status === 'running');
        const counts = Object.keys(r.counts || {}).filter(function (k) { return r.counts[k]; }).map(function (k) { return r.counts[k] + ' ' + k; }).join(' · ');
        if (logPre) stick = logPre.scrollTop + logPre.clientHeight >= logPre.scrollHeight - 20;
        logPre = h('pre', { class: 'tx-log mono', text: r.log || (r.status === 'queued' ? 'Waiting to start…' : '(no output)') });
        const failed = (r.results || []).filter(function (x) { return x.status === 'error' || x.status === 'fail' || x.status === 'warn'; });
        mount(bodyHost,
          h('div', { class: 'row wrap tx-run-head' }, badge(RUN_STATUS, r.status), h('span', { class: 'mono small', text: r.commands.join('; ') }),
            h('span', { class: 'small muted', text: (r.target === 'main' ? 'main' : 'preview branch ' + r.target) + ' · schema ' + r.target_schema + ' · ' + dur(r) })),
          r.summary ? h('p', { class: 'small', text: r.summary }) : null,
          counts && !r.summary ? h('p', { class: 'small muted', text: counts }) : null,
          r.source && r.source.repository ? h('p', { class: 'small muted', text: 'From ' + r.source.repository + ' @ ' + String(r.source.commit || '').slice(0, 7) + ' (' + r.source.directory + '/)' }) : null,
          failed.length ? h('div', { class: 'notice danger' }, h('strong', { text: failed.length + ' model' + (failed.length === 1 ? '' : 's') + ' or test' + (failed.length === 1 ? '' : 's') + ' need attention' }),
            h('ul', { class: 'tx-fails' }, failed.slice(0, 20).map(function (x) { return h('li', null, h('span', { class: 'mono', text: x.unique_id }), h('span', { class: 'small', text: ': ' + (x.message || x.status) })); }))) : null,
          (r.results || []).length ? h('details', { class: 'tx-results' }, h('summary', { class: 'small', text: 'Every model and test (' + r.results.length + ')' }),
            h('div', { class: 'grid-wrap' }, h('table', { class: 'grid compact' }, h('thead', null, h('tr', null, h('th', { text: 'Node' }), h('th', { text: 'Status' }), h('th', { text: 'Time' }))),
              h('tbody', null, r.results.map(function (x) { return h('tr', null, h('td', null, h('span', { class: 'cell', text: x.unique_id })), h('td', null, h('span', { class: 'badge plain tiny ' + (NODE_STATUS[x.status] || ''), text: x.status })), h('td', { text: (x.execution_time || 0).toFixed(2) + ' s' })); }))))) : null,
          h('div', { class: 'code-label', text: 'Log' }), logPre);
        if (stick) logPre.scrollTop = logPre.scrollHeight;
        return r;
      }
      for (;;) {
        const r = await load();
        if (!r || !bodyHost.isConnected || ['succeeded', 'failed', 'skipped', 'cancelled'].indexOf(r.status) >= 0) break;
        await K.sleep(2000);
      }
    }

    // ------------------------------------------------------------ jobs
    async function jobsView(ctx, host, st) {
      const add = h('button', { class: 'btn btn-primary btn-sm', type: 'button', disabled: st.config.source === 'none' }, icon('plus'), h('span', { text: 'New job' }));
      add.addEventListener('click', function () { jobDialog(ctx, null, reload); });
      async function reload() { K.go(ctx.base + '/transformations?view=jobs', true); }
      const items = st.jobs;
      mount(host, h('div', { class: 'row between mb' }, h('p', { class: 'small muted', text: 'A job is a list of dbt commands, run by hand or on a schedule (UTC). One run at a time per project; a scheduled run never wakes a sleeping database.' }), add),
        items.length ? h('div', { class: 'tx-jobs' }, items.map(function (j) {
          const run = h('button', { class: 'btn btn-sm', type: 'button' }, icon('play'), h('span', { text: 'Run' }));
          run.addEventListener('click', function () { runDialog(ctx, st, j); });
          const edit = h('button', { class: 'btn btn-ghost btn-sm', type: 'button', 'aria-label': 'Edit ' + j.name }, icon('edit'));
          edit.addEventListener('click', function () { jobDialog(ctx, j, reload); });
          const del = h('button', { class: 'btn btn-ghost btn-sm danger-text', type: 'button', 'aria-label': 'Delete ' + j.name }, icon('trash'));
          del.addEventListener('click', async function () {
            if (!(await K.confirmBox({ title: 'Delete job ' + j.name + '?', message: 'Its schedule stops. Runs already made stay in the history.', confirmText: 'Delete', danger: true }))) return;
            K.busy(del, async function () { await api(ctx, '/jobs/' + enc(j.id), { method: 'DELETE' }); K.toast('Job deleted'); reload(); });
          });
          return h('div', { class: 'card tx-job' },
            h('div', { class: 'row between' }, h('h2', { class: 'ellipsis', text: j.name }), j.last_status ? badge(RUN_STATUS, j.last_status) : h('span', { class: 'badge', text: 'Never run' })),
            h('div', { class: 'tx-cmds' }, j.commands.map(function (c) { return h('code', { class: 'mono small', text: c }); })),
            h('div', { class: 'small muted', text: scheduleText(j.schedule) + (j.next_run_at ? ' · next ' + K.fmtDate(j.next_run_at, true) : '') }),
            h('div', { class: 'row' }, run, edit, del));
        })) : h('div', { class: 'empty' }, h('div', { class: 'big-icon' }, icon('flow')), h('h2', { text: 'No jobs yet' }),
          h('p', { class: 'muted', text: 'Make one to rebuild your models every day, or every hour.' }), h('div', { class: 'row center-row' }, add)));
    }

    function jobDialog(ctx, j, done) {
      const err = h('div', { class: 'form-error' });
      const name = h('input', { type: 'text', id: 'tj-name', maxlength: '64', value: j ? j.name : '', placeholder: 'daily' });
      const cmds = h('textarea', { id: 'tj-cmds', class: 'mono', rows: '4', spellcheck: 'false' });
      cmds.value = j ? j.commands.join('\n') : 'dbt build';
      const known = j && ['off', 'hourly', 'daily'].indexOf(j.schedule) >= 0;
      const sched = h('select', { id: 'tj-sched' }, SCHEDULES.map(function (s) { return h('option', { value: s[0], text: s[1] }); }));
      sched.value = !j ? 'daily' : (known ? j.schedule : 'cron');
      const cron = h('input', { type: 'text', id: 'tj-cron', class: 'mono', placeholder: '30 6 * * 1-5', value: j && !known ? j.schedule : '', hidden: sched.value !== 'cron' });
      sched.addEventListener('change', function () { cron.hidden = sched.value !== 'cron'; });
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
      const ok = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Saving…', text: j ? 'Save' : 'Create job' });
      const m = K.modal({ title: j ? 'Edit job' : 'New dbt job', foot: [cancel, ok], body: h('div', null,
        h('div', { class: 'field' }, h('label', { for: 'tj-name', text: 'Name' }), name),
        h('div', { class: 'field' }, h('label', { for: 'tj-cmds', text: 'Commands, one per line' }), cmds, h('div', { class: 'hint', text: 'Run in order; the job stops at the first that fails.' })),
        h('div', { class: 'field' }, h('label', { for: 'tj-sched', text: 'Schedule' }), sched, cron, h('div', { class: 'hint', text: 'Cron has five fields (minute hour day month weekday), in UTC, at most every 15 minutes.' })),
        err) });
      cancel.addEventListener('click', function () { m.close(); });
      ok.addEventListener('click', function () {
        K.busy(ok, async function () {
          const body = { name: name.value.trim(), commands: cmds.value.split('\n').map(function (s) { return s.trim(); }).filter(Boolean),
            schedule: sched.value === 'cron' ? cron.value.trim() : sched.value };
          await api(ctx, j ? '/jobs/' + enc(j.id) : '/jobs', { method: j ? 'PATCH' : 'POST', body: body });
          m.close(); K.toast(j ? 'Job saved' : 'Job created'); done();
        }, err);
      });
    }

    // ------------------------------------------------------------ lineage
    function svg(tag, attrs, kids) {
      const el = document.createElementNS(SVG_NS, tag);
      Object.keys(attrs || {}).forEach(function (k) { if (attrs[k] != null) el.setAttribute(k, String(attrs[k])); });
      (kids || []).forEach(function (c) { el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
      return el;
    }

    async function lineageView(ctx, host) {
      mount(host, K.loading('Loading lineage…'));
      const g = await api(ctx, '/lineage');
      if (!host.isConnected) return;
      if (!g.nodes.length) {
        mount(host, h('div', { class: 'empty' }, h('div', { class: 'big-icon' }, icon('flow')), h('h2', { text: 'No lineage yet' }),
          h('p', { class: 'muted', text: 'Run your dbt project once: the graph of sources, models and exposures appears here, with each model\'s SQL, columns and tests.' })));
        return;
      }
      const W = 188, Hn = 40, GX = 64, GY = 14, PAD = 16;
      const pos = {};
      let maxLayer = 0, maxRow = 0;
      g.nodes.forEach(function (n) {
        pos[n.id] = { x: PAD + n.layer * (W + GX), y: PAD + n.row * (Hn + GY) };
        maxLayer = Math.max(maxLayer, n.layer); maxRow = Math.max(maxRow, n.row);
      });
      const width = PAD * 2 + (maxLayer + 1) * W + maxLayer * GX, height = PAD * 2 + (maxRow + 1) * Hn + maxRow * GY;
      const detail = h('div', { class: 'tx-node card' }, h('p', { class: 'muted small', text: 'Choose a node to see its SQL, columns and tests.' }));
      const edges = g.edges.filter(function (e) { return pos[e[0]] && pos[e[1]]; }).map(function (e) {
        const a = pos[e[0]], b = pos[e[1]];
        const x1 = a.x + W, y1 = a.y + Hn / 2, x2 = b.x, y2 = b.y + Hn / 2, mx = (x1 + x2) / 2;
        return svg('path', { class: 'tx-edge', d: 'M' + x1 + ',' + y1 + ' C' + mx + ',' + y1 + ' ' + mx + ',' + y2 + ' ' + x2 + ',' + y2, 'data-from': e[0], 'data-to': e[1] });
      });
      let selected = null;
      const nodes = g.nodes.map(function (n) {
        const p = pos[n.id];
        const st = NODE_STATUS[n.status] || 'none';
        const label = (n.kind === 'source' && n.source_name ? n.source_name + '.' : '') + n.name;
        const short = label.length > 24 ? label.slice(0, 23) + '…' : label;
        const grp = svg('g', { class: 'tx-n tx-k-' + n.kind, transform: 'translate(' + p.x + ',' + p.y + ')', tabindex: '0', role: 'button', 'aria-label': (KIND_LABEL[n.kind] || n.kind) + ' ' + label }, [
          svg('title', {}, [label + (n.status ? ' (' + n.status + ')' : '')]),
          svg('rect', { width: W, height: Hn, rx: 8, class: 'tx-box' }),
          svg('rect', { width: 5, height: Hn, rx: 2, class: 'tx-bar' }),
          svg('text', { x: 14, y: 17, class: 'tx-kind' }, [(KIND_LABEL[n.kind] || n.kind) + (n.materialized && n.kind === 'model' ? ' · ' + n.materialized : '')]),
          svg('text', { x: 14, y: 32, class: 'tx-name' }, [short]),
          svg('circle', { cx: W - 12, cy: 12, r: 5, class: 'tx-dot s-' + st })]);
        function pick() {
          if (selected) selected.classList.remove('sel');
          selected = grp; grp.classList.add('sel');
          edges.forEach(function (ed) { ed.classList.toggle('hl', ed.getAttribute('data-from') === n.id || ed.getAttribute('data-to') === n.id); });
          showNode(ctx, detail, n, g);
        }
        grp.addEventListener('click', pick);
        grp.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
        return grp;
      });
      const pic = svg('svg', { class: 'tx-dag', width: width, height: height, viewBox: '0 0 ' + width + ' ' + height, role: 'group', 'aria-label': 'dbt lineage: ' + g.nodes.length + ' nodes' }, edges.concat(nodes));
      const legend = h('div', { class: 'row wrap small muted tx-legend' }, ['source', 'seed', 'model', 'snapshot', 'exposure'].map(function (k) { return h('span', { class: 'tx-leg tx-k-' + k }, h('i'), h('span', { text: KIND_LABEL[k] })); }));
      mount(host,
        h('p', { class: 'small muted', text: 'From run ' + g.run.id + ' (' + K.fmtAgo(g.run.finished_at || g.run.created_at) + '). Sources on the left, what is built from them to the right.' + (g.truncated ? ' Only the first 600 nodes are shown.' : '') }),
        legend, h('div', { class: 'tx-dag-wrap card flush' }, pic), detail);
    }

    function showNode(ctx, host, n, g) {
      const byId = {};
      g.nodes.forEach(function (x) { byId[x.id] = x; });
      const ups = g.edges.filter(function (e) { return e[1] === n.id && byId[e[0]]; }).map(function (e) { return byId[e[0]].name; });
      const downs = g.edges.filter(function (e) { return e[0] === n.id && byId[e[1]]; }).map(function (e) { return byId[e[1]].name; });
      // The table as people write it (schema.table), without the database's internal name.
      const rel = n.relation ? n.relation.replace(/"/g, '').split('.').slice(-2).join('.') : null;
      const openSql = h('button', { class: 'btn btn-sm', type: 'button', disabled: !rel || n.kind === 'exposure' }, icon('sql'), h('span', { text: 'Query it in the SQL editor' }));
      openSql.addEventListener('click', function () {
        const parts = (rel || '').split('.');
        const tbl = parts.slice(-2).map(function (p) { return K.qi(p); }).join('.');
        K.local.set('strata.sql.' + ctx.pid, 'select * from ' + tbl + ' limit 100;');
        K.go(ctx.base + '/sql');
      });
      const openTable = n.schema === 'public' && n.kind === 'source' ? h('button', { class: 'btn btn-sm btn-ghost', type: 'button', onclick: function () { K.session.set('strata.table.' + ctx.pid, n.name); K.go(ctx.base + '/tables'); } }, icon('table'), h('span', { text: 'Open in the Table editor' })) : null;
      mount(host,
        h('div', { class: 'row between wrap' }, h('div', null, h('div', { class: 'small muted', text: (KIND_LABEL[n.kind] || n.kind) + (n.materialized ? ' · ' + n.materialized : '') }), h('h2', { class: 'mono tx-node-name', text: n.name })),
          n.status ? h('span', { class: 'badge ' + (NODE_STATUS[n.status] || ''), text: n.status }) : null),
        rel ? h('p', { class: 'small' }, 'Table ', h('code', { text: rel })) : null,
        n.description ? h('p', { class: 'small', text: n.description }) : null,
        n.message && n.status !== 'success' && n.status !== 'pass' ? h('div', { class: 'notice danger small', text: n.message }) : null,
        h('div', { class: 'row wrap' }, openSql, openTable),
        ups.length || downs.length ? h('p', { class: 'small muted', text: (ups.length ? 'Reads from ' + ups.join(', ') + '. ' : '') + (downs.length ? 'Read by ' + downs.join(', ') + '.' : '') }) : null,
        n.columns && n.columns.length ? h('div', null, h('div', { class: 'code-label', text: 'Columns' }),
          h('div', { class: 'grid-wrap' }, h('table', { class: 'grid compact' }, h('tbody', null, n.columns.map(function (c) { return h('tr', null, h('td', { class: 'mono', text: c.name }), h('td', { class: 'small muted', text: c.type || '' }), h('td', { class: 'small', text: c.description || '' })); }))))) : null,
        n.tests && n.tests.length ? h('div', null, h('div', { class: 'code-label', text: 'Tests' }),
          h('ul', { class: 'tx-tests' }, n.tests.map(function (t) { return h('li', null, h('span', { class: 'badge plain tiny ' + (NODE_STATUS[t.status] || ''), text: t.status || 'not run' }), h('span', { class: 'mono small', text: ' ' + t.name + (t.column ? ' (' + t.column + ')' : '') })); }))) : null,
        n.sql ? h('div', null, h('div', { class: 'code-label', text: n.compiled ? 'Compiled SQL' : 'SQL (not compiled in this run)' }), K.codeBlock(n.sql, 'SQL')) : null);
      if (window.matchMedia && window.matchMedia('(max-width: 900px)').matches) host.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }

    // ------------------------------------------------------------ set-up
    async function setupView(ctx, host, st, owner) {
      const c = st.config;
      const err = h('div', { class: 'form-error' });
      const choice = c.source === 'none' ? (st.github.connected ? 'github' : 'starter') : c.source;
      function radio(v, title, text, disabled) {
        return h('label', { class: 'tx-choice card' + (disabled ? ' disabled' : '') },
          h('input', { type: 'radio', name: 'tx-src', value: v, checked: choice === v, disabled: disabled || !owner }),
          h('span', null, h('strong', { text: title }), h('span', { class: 'small muted', text: text })));
      }
      const srcs = h('div', { class: 'tx-choices' },
        radio('github', 'Your GitHub repository', st.github.connected ? 'The ' + c.directory + '/ folder of ' + st.github.repository + ' at ' + st.github.production_branch + '.' : 'Connect a repository in Settings first.', !st.github.connected),
        radio('upload', 'Upload a .zip', c.source === 'upload' && c.archive ? c.archive.name + ' (' + K.fmtBytes(c.archive.bytes) + ')' : 'Your dbt project folder, zipped (5 MB at most).'),
        radio('starter', 'Starter project', c.source === 'starter' ? 'Generated: staging views and marts over your tables.' : 'Strata writes a small project over your tables: a staging view each, and marts.'));
      const dir = h('input', { type: 'text', id: 'tx-dir', value: c.directory, disabled: !owner, autocomplete: 'off', spellcheck: 'false' });
      const target = h('input', { type: 'text', id: 'tx-target', value: c.target_schema, disabled: !owner, autocomplete: 'off', spellcheck: 'false' });
      const sources = h('input', { type: 'text', id: 'tx-sources', value: c.source_schemas.join(', '), disabled: !owner, autocomplete: 'off', spellcheck: 'false' });
      const threads = h('input', { type: 'number', id: 'tx-threads', min: '1', max: '8', value: String(c.threads), disabled: !owner });
      const prb = h('input', { type: 'checkbox', id: 'tx-pr', checked: c.pr_builds, disabled: !owner || !st.github.connected });
      const prf = h('input', { type: 'checkbox', id: 'tx-prf', checked: c.pr_forks, disabled: !owner || !st.github.connected });
      const file = h('input', { type: 'file', id: 'tx-zip', accept: '.zip,application/zip', disabled: !owner });
      const upBtn = h('button', { class: 'btn btn-sm', type: 'button', disabled: !owner, 'data-busy': 'Uploading…' }, icon('upload'), h('span', { text: 'Upload' }));
      const genBtn = h('button', { class: 'btn btn-sm', type: 'button', disabled: !owner, 'data-busy': 'Generating…' }, icon('sparkle'), h('span', { text: c.source === 'starter' ? 'Generate again' : 'Generate the starter' }));
      const dlBtn = c.archive ? h('button', { class: 'btn btn-sm btn-ghost', type: 'button', 'data-busy': 'Downloading…' }, icon('download'), h('span', { text: 'Download the .zip' })) : null;
      const save = h('button', { class: 'btn btn-primary', type: 'button', disabled: !owner, 'data-busy': 'Saving…' }, icon('check'), h('span', { text: 'Save' }));
      upBtn.addEventListener('click', function () {
        K.busy(upBtn, async function () {
          const f = file.files && file.files[0];
          if (!f) throw new Error('choose a .zip first');
          await api(ctx, '/upload', { method: 'POST', body: f, headers: { 'Content-Type': 'application/zip', 'X-Filename': f.name.slice(0, 100) } });
          K.toast('dbt project uploaded'); K.go(ctx.base + '/transformations?view=setup', true);
        }, err);
      });
      genBtn.addEventListener('click', function () {
        K.busy(genBtn, async function () {
          const r = await api(ctx, '/starter', { method: 'POST' });
          K.toast('Starter project generated (' + r.files.length + ' files' + (r.tables.length ? ', over ' + r.tables.join(', ') : '') + ')');
          K.go(ctx.base + '/transformations?view=setup', true);
        }, err);
      });
      if (dlBtn) dlBtn.addEventListener('click', function () {
        K.busy(dlBtn, async function () {
          const res = await api(ctx, '/archive', { raw: true });
          const url = URL.createObjectURL(await res.blob());
          const a = h('a', { href: url, download: c.archive.name || 'dbt-project.zip' });
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
        }, err);
      });
      save.addEventListener('click', function () {
        K.busy(save, async function () {
          const picked = srcs.querySelector('input[name="tx-src"]:checked');
          const body = { directory: dir.value.trim(), target_schema: target.value.trim(), threads: Number(threads.value) || 4,
            source_schemas: sources.value.split(',').map(function (s) { return s.trim(); }).filter(Boolean), pr_builds: prb.checked, pr_forks: prf.checked };
          if (picked) body.source = picked.value;
          await api(ctx, '', { method: 'PUT', body: body });
          K.toast('Transformations settings saved'); K.go(ctx.base + '/transformations?view=setup', true);
        }, err);
      });
      const rlsHost = h('div', { class: 'card' }, h('h2', { text: 'Row-level security on your sources' }), K.loading());
      mount(host,
        owner ? null : h('p', { class: 'small muted', text: 'Only organization owners change where the dbt project comes from and which schemas it uses.' }),
        h('div', { class: 'card' }, h('h2', { text: 'Where your dbt project comes from' }), srcs,
          h('div', { class: 'row wrap mt-s' }, file, upBtn, genBtn, dlBtn),
          h('div', { class: 'form-grid mt' },
            h('div', { class: 'field' }, h('label', { for: 'tx-dir', text: 'Folder in the repository' }), dir, h('div', { class: 'hint' }, 'Holds ', h('code', { text: 'dbt_project.yml' }), '.')),
            h('div', { class: 'field' }, h('label', { for: 'tx-target', text: 'Target schema' }), target, h('div', { class: 'hint', text: 'Models build here (and in target_<name> for custom schemas).' })),
            h('div', { class: 'field' }, h('label', { for: 'tx-sources', text: 'Source schemas' }), sources, h('div', { class: 'hint', text: 'What dbt may read, comma separated. Never auth, storage or strata.' })),
            h('div', { class: 'field' }, h('label', { for: 'tx-threads', text: 'Threads' }), threads)),
          h('div', { class: 'field' }, h('label', { class: 'check', for: 'tx-pr' }, prb, h('span', { text: 'Build pull requests: dbt build on each pull request\'s preview branch, reported as a GitHub check' }))),
          h('div', { class: 'field' }, h('label', { class: 'check', for: 'tx-prf' }, prf, h('span', { text: 'Also for pull requests from forks' })),
            h('div', { class: 'hint', text: 'Off by default: a fork\'s macros would run against a copy of your production data.' })),
          err, h('div', { class: 'row' }, save)),
        rlsHost,
        h('div', { class: 'card' }, h('h2', { text: 'How dbt runs here' }),
          h('ul', { class: 'small tx-facts' },
            h('li', { text: 'As its own database role, with read access to the source schemas and its own target schemas only. Never auth, storage, strata or the platform\'s schemas; never a superuser.' }),
            h('li', { text: 'In a separate process with no network but the database, no secrets in its environment (env_var() sees only what Strata sets), limits on memory, CPU and time, and a password that only works for this run.' }),
            h('li', { text: 'Packages: dbt doesn\'t download anything. Commit your packages (dbt_packages/) or use local packages.' }),
            h('li', { text: 'Python models aren\'t supported (Postgres builds SQL models).' }))));
      rlsCard(ctx, rlsHost, owner);
    }

    async function rlsCard(ctx, host, owner) {
      let r;
      try { r = await api(ctx, '/rls'); }
      catch (e) { if (!(e instanceof K.Halt) && host.isConnected) mount(host, h('h2', { text: 'Row-level security on your sources' }), K.errorBox(e)); return; }
      if (!host.isConnected) return;
      const intro = h('p', { class: 'small muted', text: 'dbt reads as its own role, so row-level security applies to it: a table with RLS on shows dbt only the rows a policy lets its role see, which is none until you allow it. Allowing adds a visible policy, ' + r.policy + ', on that table for the dbt role only (read, every row). Your app\'s users are unaffected.' });
      if (!r.tables.length) { mount(host, h('h2', { text: 'Row-level security on your sources' }), intro, h('p', { class: 'small', text: 'None of the source tables has row-level security on: dbt reads all their rows.' })); return; }
      mount(host, h('h2', { text: 'Row-level security on your sources' }), intro,
        h('ul', { class: 'tx-rls' }, r.tables.map(function (t) {
          const name = t.schema + '.' + t.table;
          const btn = h('button', { class: 'btn btn-xs' + (t.dbt_reads_all_rows ? ' btn-ghost' : ''), type: 'button', disabled: !owner, 'data-busy': '…', text: t.dbt_reads_all_rows ? 'Remove' : 'Allow dbt to read all rows' });
          btn.addEventListener('click', function () {
            K.busy(btn, async function () {
              if (t.dbt_reads_all_rows) await api(ctx, '/rls?table=' + enc(name), { method: 'DELETE' });
              else await api(ctx, '/rls', { method: 'POST', body: { tables: [name] } });
              rlsCard(ctx, host, owner);
            });
          });
          return h('li', null, h('span', { class: 'mono tx-rls-name', text: name }), t.dbt_reads_all_rows ? h('span', { class: 'badge ok', text: 'dbt reads all rows' }) : h('span', { class: 'badge warn', text: 'dbt sees no rows' }), btn);
        })));
    }

    // ------------------------------------------------------------ dbt Cloud
    async function cloudView(ctx, host, st, owner) {
      const err = h('div', { class: 'form-error' });
      const cl = st.cloud;
      const hostIn = h('input', { type: 'text', id: 'tc-host', placeholder: 'ab123.us1.dbt.com', value: cl ? cl.host : '', disabled: !owner, autocomplete: 'off', spellcheck: 'false' });
      const acct = h('input', { type: 'text', id: 'tc-acct', inputmode: 'numeric', placeholder: '12345', value: cl ? cl.account_id : '', disabled: !owner, autocomplete: 'off' });
      const tok = h('input', { type: 'password', id: 'tc-token', placeholder: cl ? 'Saved (leave empty to keep it)' : 'dbtc_…', disabled: !owner, autocomplete: 'new-password' });
      const save = h('button', { class: 'btn btn-primary', type: 'button', disabled: !owner, 'data-busy': 'Checking…' }, icon('check'), h('span', { text: cl ? 'Save' : 'Connect' }));
      save.addEventListener('click', function () {
        K.busy(save, async function () {
          await api(ctx, '/cloud', { method: 'PUT', body: { host: hostIn.value.trim(), account_id: acct.value.trim(), token: tok.value.trim() || null } });
          tok.value = ''; K.toast('dbt Cloud connected'); K.go(ctx.base + '/transformations?view=cloud', true);
        }, err);
      });
      const disc = cl ? h('button', { class: 'btn btn-ghost danger-text', type: 'button', disabled: !owner, 'data-busy': 'Disconnecting…' }, icon('x'), h('span', { text: 'Disconnect' })) : null;
      if (disc) disc.addEventListener('click', function () { K.busy(disc, async function () { await api(ctx, '/cloud', { method: 'DELETE' }); K.go(ctx.base + '/transformations?view=cloud', true); }, err); });
      const jobsHost = h('div');
      mount(host,
        h('div', { class: 'card' }, h('h2', { text: 'dbt Cloud' }),
          h('p', { class: 'small muted', text: 'Already run dbt in dbt Cloud? Connect the account to see its jobs, start a run and follow it from here. Use a service token with Job Admin (or Job Runner and Job Viewer) permissions: it is stored encrypted and never shown again.' }),
          h('div', { class: 'form-grid' },
            h('div', { class: 'field' }, h('label', { for: 'tc-host', text: 'Access URL' }), hostIn, h('div', { class: 'hint', text: 'From Account settings in dbt Cloud, or cloud.getdbt.com.' })),
            h('div', { class: 'field' }, h('label', { for: 'tc-acct', text: 'Account ID' }), acct),
            h('div', { class: 'field' }, h('label', { for: 'tc-token', text: 'Service token' }), tok)),
          err, h('div', { class: 'row' }, save, disc)),
        cl ? jobsHost : null);
      if (!cl) return;
      mount(jobsHost, K.loading('Loading dbt Cloud jobs…'));
      try {
        const [jobs, runs] = await Promise.all([api(ctx, '/cloud/jobs'), api(ctx, '/cloud/runs?limit=10')]);
        if (!jobsHost.isConnected) return;
        mount(jobsHost, h('div', { class: 'card flush' }, h('div', { class: 'card-pad' }, h('h2', { text: 'Jobs' })),
          jobs.items.length ? h('div', { class: 'grid-wrap borderless' }, h('table', { class: 'grid' }, h('tbody', null, jobs.items.map(function (j) {
            const b = h('button', { class: 'btn btn-xs', type: 'button', 'data-busy': 'Starting…' }, icon('play'), h('span', { text: 'Run' }));
            b.addEventListener('click', function () { K.busy(b, async function () { const r = await api(ctx, '/cloud/jobs/' + enc(j.id) + ':run', { method: 'POST' }); K.toast('dbt Cloud run ' + r.id + ' ' + (r.status || 'queued')); }); });
            return h('tr', null, h('td', null, h('strong', { text: j.name })), h('td', null, h('span', { class: 'cell mono small', text: (j.steps || []).join('; ') })), h('td', null, b));
          })))) : h('p', { class: 'muted small pad', text: 'No jobs in this account.' })),
        h('div', { class: 'card flush mt' }, h('div', { class: 'card-pad' }, h('h2', { text: 'Recent runs' })),
          runs.items.length ? h('div', { class: 'grid-wrap borderless' }, h('table', { class: 'grid' }, h('tbody', null, runs.items.map(function (r) {
            return h('tr', null, h('td', { class: 'mono small', text: '#' + r.id }), h('td', null, h('span', { class: 'badge ' + ({ success: 'ok', error: 'danger', running: 'info', queued: 'info', starting: 'info' }[r.status] || ''), text: r.status_humanized || r.status })),
              h('td', { class: 'small', text: r.duration || '' }), h('td', null, r.href ? h('a', { href: r.href, target: '_blank', rel: 'noopener noreferrer', text: 'Open in dbt Cloud' }) : null));
          })))) : h('p', { class: 'muted small pad', text: 'No runs yet.' })));
      } catch (e) { if (!(e instanceof K.Halt) && jobsHost.isConnected) mount(jobsHost, K.errorBox(e, "We couldn't reach dbt Cloud")); }
    }

    return { render: render };
  };
})();
