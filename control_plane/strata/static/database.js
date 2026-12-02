/* Strata dashboard: the Database pages (schema visualizer, functions, triggers, types, extensions,
   indexes, publications, policies, roles, settings, migrations) over /strata/v1/projects/{id}/dbadmin.
   Loaded before app.js, which calls window.StrataDatabase(K) with its helpers (h, mount, cp, ...).
   Every piece of untrusted data reaches the DOM through textContent (via K.h, or createTextNode in
   the SVG diagram), never innerHTML. The server builds every statement; this page only sends
   names, choices and expressions, and shows the SQL it got back. */
(function () {
  'use strict';

  const SVG_NS = 'http://www.w3.org/2000/svg';

  window.StrataDatabase = function (K) {
    const h = K.h, mount = K.mount, icon = K.icon, enc = K.enc;

    // [key, label] or ['-', section]; `href` pages live elsewhere in the dashboard.
    const PAGES = [
      ['-', 'Database management'],
      ['schema', 'Schema Visualizer'], ['tables', 'Tables', 'tables'], ['functions', 'Functions'], ['triggers', 'Triggers'],
      ['types', 'Enumerated Types'], ['extensions', 'Extensions'], ['indexes', 'Indexes'], ['publications', 'Publications'],
      ['-', 'Access control'], ['policies', 'Policies'], ['roles', 'Roles'],
      ['-', 'Configuration'], ['settings', 'Settings'],
      ['-', 'Platform'], ['pipelines', 'Pipelines'], ['backups', 'Backups', 'backups'], ['migrations', 'Migrations']
    ];
    const PAGE_FN = {};

    function api(ctx, path, o) { return K.cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/dbadmin' + path, o); }
    function post(ctx, path, body) { return api(ctx, path, { method: 'POST', body: body }); }
    function sqlBox(sql) { return sql ? K.codeBlock(sql, 'SQL') : null; }

    // ---- layout: the second-level sidebar ----------------------------------------------------------
    function render(ctx, el, sub, my) {
      sub = sub || 'schema';
      if (!PAGE_FN[sub]) sub = 'schema';
      const cur = PAGES.find(function (p) { return p[0] === sub; });
      const toggle = h('button', { class: 'btn btn-sm db-nav-toggle', type: 'button', 'aria-expanded': 'false', 'aria-controls': 'db-nav' },
        icon('menu'), h('span', { class: 'grow ellipsis', text: 'Database: ' + cur[1] }), icon('chevron'));
      const nav = h('nav', { class: 'db-nav', id: 'db-nav', 'aria-label': 'Database' }, PAGES.map(function (p) {
        if (p[0] === '-') return h('div', { class: 'db-nav-section', role: 'presentation', text: p[1] });
        const href = ctx.base + '/' + (p[2] || 'database/' + p[0]);
        const a = h('a', { class: 'db-nav-link' + (p[0] === sub ? ' active' : ''), href: href }, h('span', { class: 'grow', text: p[1] }), p[2] ? icon('ext', 'db-nav-ext') : null);
        if (p[0] === sub) a.setAttribute('aria-current', 'page');
        return a;
      }));
      toggle.addEventListener('click', function () {
        const open = !nav.classList.contains('open');
        nav.classList.toggle('open', open);
        toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      });
      const main = h('div', { class: 'db-main' });
      mount(el, h('div', { class: 'db-layout' }, h('aside', { class: 'db-side' }, toggle, nav), main));
      document.title = cur[1] + ' · Database · ' + ctx.project.name + ' | Strata';
      return PAGE_FN[sub](ctx, main, my);
    }

    function head(title, desc, actions) {
      return h('div', { class: 'db-head' },
        h('div', { class: 'grow' }, h('h1', { text: title }), desc ? h('p', { class: 'muted small', text: desc }) : null),
        actions ? h('div', { class: 'row' }, actions) : null);
    }
    function btn(text, ic, onclick, cls) {
      return h('button', { class: 'btn btn-sm ' + (cls || ''), type: 'button', onclick: onclick }, ic ? icon(ic) : null, h('span', { text: text }));
    }
    function grid(cols, rows, empty) {
      if (!rows.length) return h('p', { class: 'muted small pad', text: empty || 'Nothing here yet.' });
      return h('div', { class: 'grid-wrap db-grid' }, h('table', { class: 'grid compact' },
        h('thead', null, h('tr', null, cols.map(function (c) { return h('th', { class: c.num ? 'num' : null, text: c.label }); }))),
        h('tbody', null, rows.map(function (r) {
          return h('tr', null, cols.map(function (c) { const v = c.get(r); return h('td', { class: c.num ? 'num' : null, 'data-label': c.label }, v); }));
        }))));
    }
    function badge(text, kind, title) { return h('span', { class: 'badge plain ' + (kind || ''), title: title || null, text: text }); }
    function truncNote(d) { return d && d.truncated ? h('div', { class: 'notice info mt-s' }, h('span', { text: 'Showing the first items only: this list is capped so very large schemas stay fast.' })) : null; }
    function field(label, input, hint) {
      if (!input.id) input.id = 'db-f-' + Math.random().toString(36).slice(2, 9);
      return h('div', { class: 'field' }, h('label', { for: input.id, text: label }), input, hint ? h('div', { class: 'hint', text: hint }) : null);
    }
    function input(value, o) { return h('input', Object.assign({ type: 'text', value: value == null ? '' : String(value), autocomplete: 'off', spellcheck: 'false' }, o || {})); }
    function select(options, value, o) {
      return h('select', o || null, options.map(function (x) {
        const v = Array.isArray(x) ? x[0] : x, l = Array.isArray(x) ? x[1] : x;
        return h('option', { value: v, text: l, selected: String(v) === String(value) });
      }));
    }
    function check(label, checked, o) {
      const c = h('input', Object.assign({ type: 'checkbox', checked: !!checked }, o || {}));
      return { input: c, el: h('label', { class: 'check' }, c, h('span', { text: label })) };
    }
    function load(host, fn, text) {
      mount(host, K.loading(text));
      return Promise.resolve().then(fn).catch(function (e) {
        if (e instanceof K.Halt) throw e;
        if (host.isConnected) mount(host, K.errorBox(e, "This page couldn't load"));
      });
    }

    // A form in a modal: `save(preview)` returns the server's reply; Preview shows the SQL only.
    function formModal(title, body, save, o) {
      o = o || {};
      const err = h('div', { class: 'form-error' });
      const out = h('div');
      const go = h('button', { class: 'btn ' + (o.danger ? 'btn-danger' : 'btn-primary'), type: 'button', text: o.confirm || 'Save', 'data-busy': 'Saving…' });
      const pv = o.noPreview ? null : h('button', { class: 'btn', type: 'button', text: 'Preview SQL', 'data-busy': 'Building…' });
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
      const m = K.modal({ title: title, wide: !!o.wide, body: h('div', null, body, err, out), foot: [cancel, pv, go] });
      cancel.addEventListener('click', function () { m.close(); });
      if (pv) pv.addEventListener('click', function () { K.busy(pv, async function () { const r = await save(true); mount(out, h('p', { class: 'small muted', text: 'This SQL will run, as one audited migration:' }), sqlBox(r.sql)); }, err); });
      go.addEventListener('click', function () {
        K.busy(go, async function () {
          const r = await save(false);
          m.close();
          K.toast(o.done || 'Saved');
          if (o.after) o.after(r);
        }, err);
      });
      return m;
    }
    async function dropConfirm(what, message, fn, after) {
      const ok = await K.confirmBox({ title: 'Delete ' + what + '?', danger: true, confirmText: 'Delete', message: message });
      if (!ok) return;
      try { await fn(); K.toast(cap(what) + ' deleted'); if (after) after(); }
      catch (e) { if (!(e instanceof K.Halt)) K.toast(e.message || String(e), 'error'); }
    }
    function cap(s) { s = String(s); return s.charAt(0).toUpperCase() + s.slice(1); }

    // Schemas: cached per project for this page view.
    const schemaCache = {};
    async function schemas(ctx) {
      if (!schemaCache[ctx.pid]) schemaCache[ctx.pid] = api(ctx, '/schemas').then(function (r) { return r.schemas; });
      try { return await schemaCache[ctx.pid]; } catch (e) { delete schemaCache[ctx.pid]; throw e; }
    }
    function schemaKey(ctx) { return 'strata.db.schema.' + ctx.pid; }
    function currentSchema(ctx) { return K.session.get(schemaKey(ctx)) || 'public'; }
    async function schemaPicker(ctx, onChange) {
      const list = await schemas(ctx);
      const cur = currentSchema(ctx);
      const sel = select(list.map(function (s) { return [s.name, s.name + (s.platform ? ' (platform, read-only)' : '')]; }), cur, { 'aria-label': 'Schema', class: 'db-schema' });
      sel.addEventListener('change', function () { K.session.set(schemaKey(ctx), sel.value); onChange(sel.value); });
      return h('label', { class: 'row db-schema-wrap' }, h('span', { class: 'small muted', text: 'Schema' }), sel);
    }
    function editableSchemas(list) { return list.filter(function (s) { return s.editable; }).map(function (s) { return s.name; }); }

    // ---- Schema Visualizer ---------------------------------------------------------------------------
    PAGE_FN.schema = async function (ctx, el) {
      const host = h('div', { class: 'erd-host' });
      const picker = await schemaPicker(ctx, function () { draw(); });
      mount(el, head('Schema Visualizer', 'Your tables, their columns and how they reference each other. Drag a table to move it; scroll or use the buttons to zoom; drag the background to pan. Click a table to open it in the Table editor.', [picker]), host);
      function draw() { return load(host, async function () { const g = await api(ctx, '/graph?schema=' + enc(currentSchema(ctx))); if (host.isConnected) diagram(ctx, host, g); }, 'Reading the schema…'); }
      await draw();
    };

    function svg(tag, attrs, text) {
      const e = document.createElementNS(SVG_NS, tag);
      if (attrs) Object.keys(attrs).forEach(function (k) { if (attrs[k] != null) e.setAttribute(k, String(attrs[k])); });
      if (text != null) e.appendChild(document.createTextNode(String(text)));
      return e;
    }

    const NODE_W = 240, HEAD_H = 30, ROW_H = 22, MAX_ROWS = 16, GAP_X = 90, GAP_Y = 36;
    function nodeHeight(t) { return HEAD_H + Math.min(t.columns.length, MAX_ROWS) * ROW_H + (t.columns.length > MAX_ROWS ? ROW_H : 0) + 6; }

    // Layered layout: a table that references nothing is in column 0; one that references others
    // sits one column right of the furthest of them. Columns too tall wrap into the next row band.
    function layout(g) {
      const byName = {}; g.tables.forEach(function (t) { byName[t.name] = t; });
      const out = {}; g.foreign_keys.forEach(function (f) { if (f.to_schema === g.schema && byName[f.to] && f.to !== f.from) (out[f.from] = out[f.from] || []).push(f.to); });
      const layer = {}, visiting = {};
      function L(n, depth) {
        if (layer[n] != null) return layer[n];
        if (visiting[n] || depth > 50) return 0;
        visiting[n] = true;
        let v = 0; (out[n] || []).forEach(function (m) { v = Math.max(v, L(m, depth + 1) + 1); });
        visiting[n] = false; layer[n] = v; return v;
      }
      g.tables.forEach(function (t) { L(t.name, 0); });
      const cols = {}; g.tables.forEach(function (t) { (cols[layer[t.name]] = cols[layer[t.name]] || []).push(t); });
      const pos = {}; const maxH = 1400; let bandY = 0, x = 0, bandMax = 0;
      Object.keys(cols).map(Number).sort(function (a, b) { return a - b; }).forEach(function (c) {
        let y = bandY;
        cols[c].forEach(function (t) {
          const hgt = nodeHeight(t);
          if (y > bandY && y + hgt - bandY > maxH) { x += NODE_W + GAP_X; y = bandY; }
          pos[t.name] = { x: x, y: y }; y += hgt + GAP_Y; bandMax = Math.max(bandMax, y);
        });
        x += NODE_W + GAP_X;
        if (x > (NODE_W + GAP_X) * 6) { x = 0; bandY = bandMax + GAP_Y; }
      });
      return pos;
    }

    function diagram(ctx, host, g) {
      if (!g.tables.length) {
        mount(host, h('div', { class: 'empty card' }, h('h2', { text: 'No tables in ' + g.schema }), h('p', { class: 'muted', text: 'Create a table in the Table editor or the SQL editor, and it appears here.' }),
          h('a', { class: 'btn btn-primary', href: ctx.base + '/tables', text: 'Open the Table editor' })));
        return;
      }
      const key = 'strata.erd.' + ctx.pid + '.' + g.schema;
      const saved = K.local.json(key) || {};
      const auto = layout(g);
      const pos = {}; g.tables.forEach(function (t) { pos[t.name] = saved[t.name] && isFinite(saved[t.name].x) ? { x: +saved[t.name].x, y: +saved[t.name].y } : auto[t.name]; });
      function persist() { try { K.local.set(key, JSON.stringify(pos)); } catch (e) { /* storage unavailable */ } }

      const root = svg('svg', { class: 'erd', role: 'img', 'aria-label': 'Diagram of the tables in schema ' + g.schema });
      const view = svg('g'); root.appendChild(view);
      const edgesG = svg('g', { class: 'erd-edges' }); view.appendChild(edgesG);
      const nodesG = svg('g'); view.appendChild(nodesG);
      const tr = { x: 20, y: 20, k: 1 };
      function apply() { view.setAttribute('transform', 'translate(' + tr.x + ' ' + tr.y + ') scale(' + tr.k + ')'); }
      const byName = {}; g.tables.forEach(function (t) { byName[t.name] = t; });

      function rowY(t, col) {
        const i = t.columns.findIndex(function (c) { return c.name === col; });
        const idx = i < 0 ? 0 : Math.min(i, MAX_ROWS);
        return pos[t.name].y + HEAD_H + idx * ROW_H + ROW_H / 2;
      }
      function drawEdges() {
        edgesG.replaceChildren();
        g.foreign_keys.forEach(function (f) {
          const a = byName[f.from], b = f.to_schema === g.schema ? byName[f.to] : null;
          if (!a || !b) return;
          const y1 = rowY(a, f.columns[0]), y2 = rowY(b, f.to_columns[0]);
          const aR = pos[a.name].x + NODE_W, bR = pos[b.name].x + NODE_W;
          let x1, x2, c1, c2;
          if (a === b) { x1 = aR; x2 = aR; c1 = aR + 50; c2 = aR + 50; }
          else if (pos[a.name].x >= bR) { x1 = pos[a.name].x; x2 = bR; c1 = x1 - 60; c2 = x2 + 60; }
          else if (aR <= pos[b.name].x) { x1 = aR; x2 = pos[b.name].x; c1 = x1 + 60; c2 = x2 - 60; }
          else { x1 = aR; x2 = bR; c1 = aR + 60; c2 = bR + 60; }
          const p = svg('path', { class: 'erd-edge', d: 'M' + x1 + ' ' + y1 + ' C' + c1 + ' ' + y1 + ' ' + c2 + ' ' + y2 + ' ' + x2 + ' ' + y2 });
          p.appendChild(svg('title', null, f.from + '.' + f.columns.join(', ') + ' → ' + f.to + '.' + f.to_columns.join(', ')));
          edgesG.appendChild(p);
          edgesG.appendChild(svg('circle', { class: 'erd-dot', cx: x2, cy: y2, r: 3.5 }));
        });
        // Foreign keys to other schemas: a short labelled stub.
        g.foreign_keys.forEach(function (f) {
          const a = byName[f.from];
          if (!a || f.to_schema === g.schema) return;
          const y = rowY(a, f.columns[0]), x = pos[a.name].x + NODE_W;
          edgesG.appendChild(svg('path', { class: 'erd-edge ext', d: 'M' + x + ' ' + y + ' h28' }));
          edgesG.appendChild(svg('text', { class: 'erd-ext', x: x + 32, y: y + 4 }, f.to_schema + '.' + f.to));
        });
      }
      const nodeEls = {};
      g.tables.forEach(function (t) {
        const gEl = svg('g', { class: 'erd-node', tabindex: '0', role: 'button', 'aria-label': 'Table ' + t.name + (g.schema === 'public' ? ': open in the Table editor' : '') });
        const hgt = nodeHeight(t);
        gEl.appendChild(svg('rect', { class: 'erd-box', width: NODE_W, height: hgt, rx: 8 }));
        gEl.appendChild(svg('rect', { class: 'erd-headbg', width: NODE_W, height: HEAD_H, rx: 8 }));
        gEl.appendChild(svg('rect', { class: 'erd-headbg', y: HEAD_H - 8, width: NODE_W, height: 8 }));
        gEl.appendChild(svg('text', { class: 'erd-title', x: 12, y: 20 }, clip(t.name, 24)));
        gEl.appendChild(svg('text', { class: 'erd-kind', x: NODE_W - 10, y: 20, 'text-anchor': 'end' }, t.kind === 'table' ? (t.rls ? 'RLS' : '') : t.kind));
        t.columns.slice(0, MAX_ROWS).forEach(function (c, i) {
          const y = HEAD_H + i * ROW_H + 15;
          if (c.pk || c.fk) gEl.appendChild(svg('text', { class: 'erd-key ' + (c.pk ? 'pk' : 'fk'), x: 10, y: y }, c.pk ? 'PK' : 'FK'));
          gEl.appendChild(svg('text', { class: 'erd-col' + (c.nullable ? '' : ' notnull'), x: 34, y: y }, clip(c.name, 16)));
          gEl.appendChild(svg('text', { class: 'erd-type', x: NODE_W - 10, y: y, 'text-anchor': 'end' }, clip(c.type, 14) + (c.nullable ? '' : ' *')));
        });
        if (t.columns.length > MAX_ROWS) gEl.appendChild(svg('text', { class: 'erd-type', x: 34, y: HEAD_H + MAX_ROWS * ROW_H + 15 }, '+ ' + (t.columns.length - MAX_ROWS) + ' more columns'));
        gEl.appendChild(svg('title', null, t.name + ' (' + t.columns.length + ' columns)'));
        nodesG.appendChild(gEl);
        nodeEls[t.name] = gEl;
        place(t.name);
        drag(gEl, t);
        gEl.addEventListener('keydown', function (e) { if (e.key === 'Enter') openTable(t); });
      });
      function place(n) { nodeEls[n].setAttribute('transform', 'translate(' + pos[n].x + ' ' + pos[n].y + ')'); }
      function openTable(t) {
        if (g.schema !== 'public') { K.toast('The Table editor shows tables in public'); return; }
        K.session.set('strata.table.' + ctx.pid, t.name);
        K.go(ctx.base + '/tables');
      }
      function drag(gEl, t) {
        let start = null, moved = false;
        gEl.addEventListener('pointerdown', function (e) {
          if (e.button !== 0) return;
          e.stopPropagation();
          start = { x: e.clientX, y: e.clientY, px: pos[t.name].x, py: pos[t.name].y }; moved = false;
          try { gEl.setPointerCapture(e.pointerId); } catch (x) { /* older browsers */ }
        });
        gEl.addEventListener('pointermove', function (e) {
          if (!start) return;
          const dx = (e.clientX - start.x) / tr.k, dy = (e.clientY - start.y) / tr.k;
          if (Math.abs(dx) + Math.abs(dy) > 3) moved = true;
          if (!moved) return;
          pos[t.name] = { x: Math.round(start.px + dx), y: Math.round(start.py + dy) };
          place(t.name); drawEdges();
        });
        gEl.addEventListener('pointerup', function () {
          if (!start) return;
          start = null;
          if (moved) persist(); else openTable(t);
        });
      }
      // Pan and zoom.
      let pan = null;
      root.addEventListener('pointerdown', function (e) { if (e.button !== 0) return; pan = { x: e.clientX, y: e.clientY, tx: tr.x, ty: tr.y }; try { root.setPointerCapture(e.pointerId); } catch (x) { /* ignore */ } });
      root.addEventListener('pointermove', function (e) { if (!pan) return; tr.x = pan.tx + e.clientX - pan.x; tr.y = pan.ty + e.clientY - pan.y; apply(); });
      root.addEventListener('pointerup', function () { pan = null; });
      root.addEventListener('wheel', function (e) {
        e.preventDefault();
        const r = root.getBoundingClientRect();
        zoomAt(e.deltaY < 0 ? 1.12 : 1 / 1.12, e.clientX - r.left, e.clientY - r.top);
      }, { passive: false });
      function zoomAt(f, cx, cy) {
        const k = Math.max(0.2, Math.min(2.5, tr.k * f));
        tr.x = cx - (cx - tr.x) * (k / tr.k); tr.y = cy - (cy - tr.y) * (k / tr.k); tr.k = k; apply();
      }
      function fit() {
        let maxX = 0, maxY = 0;
        g.tables.forEach(function (t) { maxX = Math.max(maxX, pos[t.name].x + NODE_W); maxY = Math.max(maxY, pos[t.name].y + nodeHeight(t)); });
        const r = root.getBoundingClientRect();
        const k = Math.max(0.2, Math.min(1, (r.width - 40) / (maxX || 1), (r.height - 76) / (maxY || 1)));
        tr.k = k; tr.x = 20; tr.y = 56; apply();  // below the zoom buttons
      }
      const tools = h('div', { class: 'erd-tools' },
        btn('', 'plus', function () { const r = root.getBoundingClientRect(); zoomAt(1.2, r.width / 2, r.height / 2); }, 'icon-btn'),
        h('button', { class: 'btn btn-sm', type: 'button', 'aria-label': 'Zoom out', title: 'Zoom out', onclick: function () { const r = root.getBoundingClientRect(); zoomAt(1 / 1.2, r.width / 2, r.height / 2); }, text: '−' }),
        btn('Fit', null, fit),
        btn('Auto layout', 'refresh', function () { Object.keys(auto).forEach(function (n) { pos[n] = { x: auto[n].x, y: auto[n].y }; place(n); }); drawEdges(); K.local.del(key); fit(); }));
      tools.firstChild.setAttribute('aria-label', 'Zoom in'); tools.firstChild.title = 'Zoom in';
      const legend = h('p', { class: 'small muted erd-legend' }, h('span', { class: 'erd-k pk', text: 'PK' }), ' primary key  ', h('span', { class: 'erd-k fk', text: 'FK' }), ' foreign key  ', h('span', { text: '* not null' }),
        g.truncated ? ' · Showing the first ' + g.limits.tables + ' tables.' : '');
      mount(host, h('div', { class: 'erd-wrap card flush' }, tools, root), legend);
      drawEdges(); apply();
      requestAnimationFrame(function () { if (root.isConnected) fit(); });
    }
    function clip(s, n) { s = String(s); return s.length > n ? s.slice(0, n - 1) + '…' : s; }

    // ---- Functions -----------------------------------------------------------------------------------
    PAGE_FN.functions = async function (ctx, el) {
      const host = h('div');
      const q = h('input', { type: 'search', placeholder: 'Search functions', 'aria-label': 'Search functions', class: 'db-search' });
      const picker = await schemaPicker(ctx, function () { draw(); });
      mount(el, head('Functions', 'Database functions you can call from SQL, policies, triggers, or the REST API (/rest/v1/rpc/<name>).',
        [picker, q, btn('New function', 'plus', function () { functionForm(ctx, null, draw); }, 'btn-primary')]), host);
      let timer = null;
      q.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(draw, 250); });
      function draw() {
        return load(host, async function () {
          const d = await api(ctx, '/functions?schema=' + enc(currentSchema(ctx)) + '&q=' + enc(q.value.trim()) + '&limit=200');
          if (!host.isConnected) return;
          mount(host, grid([
            { label: 'Name', get: function (f) { return h('span', { class: 'mono', text: f.name }); } },
            { label: 'Arguments', get: function (f) { return h('span', { class: 'mono small', text: f.arguments || '—' }); } },
            { label: 'Returns', get: function (f) { return h('span', { class: 'mono small', text: f.returns }); } },
            { label: 'Language', get: function (f) { return f.language; } },
            { label: 'Security', get: function (f) { return f.security_definer ? badge('SECURITY DEFINER', 'warn', 'Runs with its owner\'s rights, past row-level security') : badge('invoker'); } },
            { label: 'Volatility', get: function (f) { return f.volatility; } },
            { label: '', get: function (f) {
              return h('div', { class: 'row nowrap-row' },
                btn('View', 'eye', function () { viewFunction(ctx, f); }),
                f.editable ? btn('Edit', 'edit', function () { api(ctx, '/functions/' + f.oid).then(function (d) { if (!d.form_editable) { K.toast('Edit this one in the SQL editor', 'error'); return; } functionForm(ctx, d, draw); }, function (e) { K.toast(e.message, 'error'); }); }) : badge(f.extension ? 'extension' : 'read-only'),
                f.editable ? btn('Delete', 'trash', function () { dropConfirm('function', 'Drop ' + f.schema + '.' + f.name + '(' + f.arguments + ')? Anything that calls it will fail.', function () { return post(ctx, '/functions:drop', { oid: f.oid }); }, draw); }, 'btn-ghost') : null);
            } }
          ], d.functions, 'No functions in this schema.'), truncNote(d));
        });
      }
      await draw();
    };
    function viewFunction(ctx, f) {
      const body = h('div', null, K.loading());
      K.modal({ title: f.schema + '.' + f.name, wide: true, body: body });
      api(ctx, '/functions/' + f.oid).then(function (d) { mount(body, d.security_definer ? h('div', { class: 'notice warn mb' }, h('strong', { text: 'SECURITY DEFINER' }), h('span', { text: 'This function runs with its owner\'s rights and bypasses row-level security.' })) : null, sqlBox(d.definition)); },
        function (e) { mount(body, K.errorBox(e)); });
    }
    async function functionForm(ctx, d, after) {
      const list = editableSchemas(await schemas(ctx));
      const sch = select(list, d ? d.schema : (list.indexOf(currentSchema(ctx)) >= 0 ? currentSchema(ctx) : 'public'), { disabled: !!d });
      const name = input(d ? d.name : '', { placeholder: 'get_profile', readOnly: !!d });
      const argsHost = h('div', { class: 'db-args' });
      const args = (d ? d.args : []).map(function (a) { return { name: a.name, type: a.type }; });
      function drawArgs() {
        mount(argsHost, args.map(function (a, i) {
          const n = input(a.name, { placeholder: 'name', 'aria-label': 'Argument ' + (i + 1) + ' name' });
          const t = input(a.type, { placeholder: 'type, e.g. uuid', 'aria-label': 'Argument ' + (i + 1) + ' type' });
          n.addEventListener('input', function () { a.name = n.value; });
          t.addEventListener('input', function () { a.type = t.value; });
          return h('div', { class: 'db-arg-row' }, n, t, h('button', { class: 'btn btn-ghost btn-sm icon-btn', type: 'button', 'aria-label': 'Remove argument', onclick: function () { args.splice(i, 1); drawArgs(); } }, icon('x')));
        }), h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { args.push({ name: '', type: '' }); drawArgs(); } }, icon('plus'), h('span', { text: 'Add argument' })));
      }
      drawArgs();
      const returns = input(d ? d.returns.toLowerCase() : 'void', { placeholder: 'void, integer, setof public.todos, trigger' });
      const lang = select([['plpgsql', 'plpgsql'], ['sql', 'sql']], d ? d.language : 'plpgsql');
      const vol = select(['volatile', 'stable', 'immutable'], d ? d.volatility : 'volatile');
      const definer = check('SECURITY DEFINER: run with the owner\'s rights', d && d.security_definer);
      const sp = input(d && d.search_path.length ? d.search_path.join(', ') : 'public', { placeholder: 'public' });
      const anon = check('Let anon (not signed in) call it too', false);
      const warn = h('div', { class: 'notice warn' }, h('strong', { text: 'This function will bypass row-level security' }),
        h('p', { class: 'small', text: 'It runs as the database owner, so it can read and change every row. Check every argument inside it. Strata fixes its search_path (pg_temp last) and lets only signed-in users execute it unless you allow anon.' }),
        field('search_path (required)', sp, 'Schemas the function may use without qualifying names, comma-separated. Leave empty to require fully qualified names.'), anon.el);
      const body = h('textarea', { class: 'mono', rows: '10', spellcheck: 'false', 'aria-label': 'Function body' });
      body.value = d ? d.body : 'begin\n  -- your code here\nend;';
      function sync() { warn.hidden = !definer.input.checked; }
      definer.input.addEventListener('change', sync); sync();
      lang.addEventListener('change', function () { if (!d && lang.value === 'sql' && /^begin\b/.test(body.value.trim())) body.value = 'select 1'; });
      formModal(d ? 'Edit function' : 'New function', h('div', null,
        h('div', { class: 'form-grid two' }, field('Schema', sch), field('Name', name)),
        h('div', { class: 'field' }, h('label', { text: 'Arguments' }), argsHost),
        h('div', { class: 'form-grid two' }, field('Returns', returns), field('Language', lang)),
        field('Volatility', vol, 'stable or immutable lets Postgres cache results within a query; use volatile if it changes data.'),
        definer.el, warn,
        field('Definition', body, lang.value === 'plpgsql' ? 'The body between AS $$ … $$: begin … end; for plpgsql, a query for sql.' : null)),
      function (preview) {
        return post(ctx, '/functions', { preview: preview, schema: sch.value, name: name.value.trim(), args: args.filter(function (a) { return a.type.trim(); }).map(function (a) { return { name: a.name.trim(), type: a.type.trim() }; }),
          returns: returns.value.trim(), language: lang.value, volatility: vol.value, body: body.value, security_definer: definer.input.checked,
          search_path: definer.input.checked ? sp.value.split(',').map(function (s) { return s.trim(); }).filter(Boolean) : null, allow_anon: anon.input.checked, replace: !!d, oid: d ? d.oid : null });
      }, { wide: true, done: d ? 'Function updated' : 'Function created', after: after });
    }

    // ---- Triggers ------------------------------------------------------------------------------------
    PAGE_FN.triggers = async function (ctx, el) {
      const host = h('div');
      let data = null;
      const picker = await schemaPicker(ctx, function () { draw(); });
      mount(el, head('Triggers', 'Run a function automatically when rows are inserted, updated or deleted.', [picker, btn('New trigger', 'plus', function () { if (data) triggerForm(ctx, data, draw); }, 'btn-primary')]), host);
      function draw() {
        return load(host, async function () {
          data = await api(ctx, '/triggers?schema=' + enc(currentSchema(ctx)));
          if (!host.isConnected) return;
          mount(host, grid([
            { label: 'Table', get: function (t) { return h('span', { class: 'mono', text: t.table }); } },
            { label: 'Name', get: function (t) { return h('span', null, h('span', { class: 'mono', text: t.name }), t.platform ? [' ', badge('platform', 'info', 'Point-in-time restore\'s journal: managed by Strata')] : null); } },
            { label: 'When', get: function (t) { return t.timing + ' ' + t.events.join(' / '); } },
            { label: 'For each', get: function (t) { return t.level.toLowerCase(); } },
            { label: 'Function', get: function (t) { return h('span', { class: 'mono small', text: t.function + '()' }); } },
            { label: 'Enabled', get: function (t) { return t.enabled ? badge('on', 'ok') : badge('off', 'warn'); } },
            { label: '', get: function (t) {
              if (t.platform) return null;
              return h('div', { class: 'row nowrap-row' },
                h('button', { class: 'btn btn-sm', type: 'button', text: t.enabled ? 'Disable' : 'Enable', onclick: function (ev) { const b = ev.currentTarget; K.busy(b, async function () { await post(ctx, '/triggers:toggle', { schema: currentSchema(ctx), table: t.table, name: t.name, enabled: !t.enabled }); K.toast('Trigger ' + (t.enabled ? 'disabled' : 'enabled')); draw(); }); } }),
                btn('Delete', 'trash', function () { dropConfirm('trigger', 'Drop trigger ' + t.name + ' on ' + t.table + '?', function () { return post(ctx, '/triggers:drop', { schema: currentSchema(ctx), table: t.table, name: t.name }); }, draw); }, 'btn-ghost'));
            } }
          ], data.triggers, 'No triggers in this schema.'), truncNote(data));
        });
      }
      await draw();
    };
    function triggerForm(ctx, data, after) {
      if (!data.tables.length) { K.toast('Create a table first', 'error'); return; }
      const fns = data.functions;
      const table = select(data.tables.map(function (t) { return [t.name, t.name + (t.kind === 'view' ? ' (view)' : '')]; }), data.tables[0].name);
      const name = input('', { placeholder: 'set_updated_at' });
      const timing = select(['BEFORE', 'AFTER', 'INSTEAD OF'], 'BEFORE');
      const ev = ['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE'].map(function (e) { return { e: e, c: check(e, e === 'INSERT' || e === 'UPDATE') }; });
      const level = select([['ROW', 'Each row'], ['STATEMENT', 'Each statement']], 'ROW');
      const fn = select(fns.length ? fns.map(function (f) { return [f.oid, f.schema + '.' + f.name + '()']; }) : [['', 'No trigger functions yet']], fns.length ? fns[0].oid : '');
      formModal('New trigger', h('div', null,
        h('div', { class: 'form-grid two' }, field('Table', table), field('Name', name)),
        h('div', { class: 'form-grid two' }, field('Timing', timing), field('For each', level)),
        h('div', { class: 'field' }, h('label', { text: 'Events' }), h('div', { class: 'row' }, ev.map(function (x) { return x.c.el; }))),
        field('Function', fn, fns.length ? 'Functions that return trigger. Create one on the Functions page (returns: trigger, language plpgsql).' : 'Create a function that returns trigger on the Functions page first.')),
      function (preview) {
        return post(ctx, '/triggers', { preview: preview, schema: currentSchema(ctx), table: table.value, name: name.value.trim(), timing: timing.value,
          events: ev.filter(function (x) { return x.c.input.checked; }).map(function (x) { return x.e; }), level: level.value, function_oid: Number(fn.value) || 0 });
      }, { done: 'Trigger created', after: after });
    }

    // ---- Enumerated types ----------------------------------------------------------------------------
    PAGE_FN.types = async function (ctx, el) {
      const host = h('div');
      const picker = await schemaPicker(ctx, function () { draw(); });
      mount(el, head('Enumerated Types', 'A column type with a fixed list of values, such as an order status.', [picker, btn('New type', 'plus', function () { enumForm(ctx, draw); }, 'btn-primary')]), host);
      function draw() {
        return load(host, async function () {
          const d = await api(ctx, '/types?schema=' + enc(currentSchema(ctx)));
          if (!host.isConnected) return;
          mount(host, grid([
            { label: 'Name', get: function (t) { return h('span', { class: 'mono', text: t.name }); } },
            { label: 'Values', get: function (t) { return h('div', { class: 'db-chips' }, t.values.map(function (v) { return h('span', { class: 'badge plain', text: v }); })); } },
            { label: 'Used by', num: true, get: function (t) { return String(t.used_by); } },
            { label: '', get: function (t) {
              if (!t.editable) return badge('read-only');
              return h('div', { class: 'row nowrap-row' },
                btn('Add value', 'plus', function () { enumAdd(ctx, t, draw); }),
                btn('Rename value', 'edit', function () { enumRename(ctx, t, draw); }),
                btn('Delete', 'trash', function () { dropConfirm('type', 'Drop type ' + t.name + '? This fails while a column or function uses it.', function () { return post(ctx, '/types:drop', { oid: t.oid }); }, draw); }, 'btn-ghost'));
            } }
          ], d.types, 'No enumerated types in this schema.'), truncNote(d));
        });
      }
      await draw();
    };
    async function enumForm(ctx, after) {
      const list = editableSchemas(await schemas(ctx));
      const sch = select(list, list.indexOf(currentSchema(ctx)) >= 0 ? currentSchema(ctx) : 'public');
      const name = input('', { placeholder: 'order_status' });
      const vals = h('textarea', { rows: '5', placeholder: 'pending\npaid\nshipped', 'aria-label': 'Values' });
      formModal('New enumerated type', h('div', null, h('div', { class: 'form-grid two' }, field('Schema', sch), field('Name', name)), field('Values', vals, 'One per line, in order.')),
        function (preview) { return post(ctx, '/types', { preview: preview, schema: sch.value, name: name.value.trim(), values: vals.value.split('\n').map(function (s) { return s.trim(); }).filter(Boolean) }); },
        { done: 'Type created', after: after });
    }
    function enumAdd(ctx, t, after) {
      const v = input('', { placeholder: 'refunded' });
      const posSel = select([['', 'At the end']].concat(t.values.map(function (x) { return ['after:' + x, 'After ' + x]; })).concat(t.values.length ? [['before:' + t.values[0], 'At the start']] : []), '');
      formModal('Add a value to ' + t.name, h('div', null, field('Value', v), field('Position', posSel, 'Values can be added and renamed, but not removed.')),
        function (preview) {
          const pv = posSel.value; const b = { preview: preview, oid: t.oid, value: v.value };
          if (pv.indexOf('after:') === 0) b.after = pv.slice(6); else if (pv.indexOf('before:') === 0) b.before = pv.slice(7);
          return post(ctx, '/types:add-value', b);
        }, { done: 'Value added', after: after });
    }
    function enumRename(ctx, t, after) {
      const from = select(t.values, t.values[0]);
      const to = input('', { placeholder: 'New name' });
      formModal('Rename a value of ' + t.name, h('div', null, field('Value', from), field('New name', to, 'Rows that hold the value keep it, under its new name.')),
        function (preview) { return post(ctx, '/types:rename-value', { preview: preview, oid: t.oid, from: from.value, to: to.value }); }, { done: 'Value renamed', after: after });
    }

    // ---- Extensions ----------------------------------------------------------------------------------
    PAGE_FN.extensions = async function (ctx, el) {
      const host = h('div');
      const q = h('input', { type: 'search', placeholder: 'Search extensions', 'aria-label': 'Search extensions', class: 'db-search' });
      mount(el, head('Extensions', 'Add features to Postgres. Strata offers extensions that are safe on a shared server; they are installed into the extensions schema (call them as extensions.<function>).', [q]), host);
      let all = [];
      q.addEventListener('input', paint);
      function paint() {
        const term = q.value.trim().toLowerCase();
        const rows = all.filter(function (e) { return !term || e.name.indexOf(term) >= 0 || e.comment.toLowerCase().indexOf(term) >= 0; });
        rows.sort(function (a, b) { return (b.installed_version ? 1 : 0) - (a.installed_version ? 1 : 0) || (a.status === 'blocked') - (b.status === 'blocked') || a.name.localeCompare(b.name); });
        mount(host, grid([
          { label: 'Name', get: function (e) { return h('span', { class: 'mono', text: e.name }); } },
          { label: 'Description', get: function (e) { return h('span', { class: 'small', text: e.comment }); } },
          { label: 'Status', get: function (e) {
            if (e.installed_version) return h('span', null, badge('on · ' + e.installed_version + (e.schema ? ' · ' + e.schema : ''), 'ok'), e.status === 'managed' ? [' ', badge('managed', 'info', e.note)] : null);
            return e.status === 'available' ? badge('available') : e.status === 'managed' ? badge('managed', 'info', e.note) : badge('not allowed', 'danger', e.note);
          } },
          { label: '', get: function (e) {
            if (e.status === 'managed') return h('span', { class: 'small muted', text: e.note });
            if (e.status !== 'available') return h('span', { class: 'small muted', text: e.note });
            return h('button', { class: 'btn btn-sm ' + (e.installed_version ? '' : 'btn-primary'), type: 'button', text: e.installed_version ? 'Disable' : 'Enable', onclick: function (ev) {
              const b = ev.currentTarget;
              K.busy(b, async function () {
                if (e.installed_version && !(await K.confirmBox({ title: 'Disable ' + e.name + '?', danger: true, confirmText: 'Disable', message: 'Its functions and types go with it. This fails while a column, index or function uses them.' }))) return;
                await post(ctx, '/extensions', { name: e.name, enabled: !e.installed_version });
                K.toast(e.name + (e.installed_version ? ' disabled' : ' enabled')); draw();
              });
            } });
          } }
        ], rows, 'No extensions match.'));
      }
      function draw() { return load(host, async function () { all = (await api(ctx, '/extensions')).extensions; if (host.isConnected) paint(); }); }
      await draw();
    };

    // ---- Indexes -------------------------------------------------------------------------------------
    PAGE_FN.indexes = async function (ctx, el) {
      const host = h('div');
      let data = null;
      const picker = await schemaPicker(ctx, function () { draw(); });
      mount(el, head('Indexes', 'Indexes make lookups fast. Unused and duplicate indexes cost space and slow writes; scans are counted since the statistics were last reset.', [picker, btn('New index', 'plus', function () { if (data) indexForm(ctx, data, null, draw); }, 'btn-primary')]), host);
      function draw() {
        return load(host, async function () {
          data = await api(ctx, '/indexes?schema=' + enc(currentSchema(ctx)));
          if (!host.isConnected) return;
          const sugg = data.suggestions.length ? h('div', { class: 'card db-advice' }, h('h2', { text: 'Suggestions' }), h('ul', { class: 'db-advice-list' }, data.suggestions.map(function (s) {
            const m = /^create index on (?:public\.)?([A-Za-z_][A-Za-z0-9_]*) (?:using (hnsw) )?\(([A-Za-z_][A-Za-z0-9_]*)(?: (vector_\w+))?\);$/.exec(s.fix || '');
            return h('li', null, h('div', { class: 'grow' }, h('strong', { text: s.title }), h('p', { class: 'small muted', text: s.detail }), h('code', { class: 'small', text: s.fix })),
              m ? btn('Create', 'plus', function () { indexForm(ctx, data, { table: m[1], column: m[3], method: m[2] || 'btree', opclass: m[4] || '' }, draw); }) : null);
          }))) : null;
          mount(host, sugg, grid([
            { label: 'Table', get: function (i) { return h('span', { class: 'mono', text: i.table }); } },
            { label: 'Name', get: function (i) { return h('span', { class: 'mono', text: i.name }); } },
            { label: 'Definition', get: function (i) { return h('span', { class: 'mono small', text: i.definition.replace(/^CREATE (UNIQUE )?INDEX \S+ ON /, '') }); } },
            { label: 'Size', num: true, get: function (i) { return K.fmtBytes(i.size_bytes); } },
            { label: 'Scans', num: true, get: function (i) { return String(i.scans); } },
            { label: 'Notes', get: function (i) {
              return h('div', { class: 'db-chips' }, i.primary ? badge('primary key', 'info') : i.unique ? badge('unique', 'info') : null,
                !i.valid ? badge('invalid', 'danger', 'An unfinished build: Postgres does not use it. Drop it and build it again.') : null,
                i.unused ? badge('unused', 'warn', 'No scans since statistics were reset') : null,
                i.duplicate_of.length ? badge('duplicate of ' + i.duplicate_of.join(', '), 'warn') : null);
            } },
            { label: '', get: function (i) {
              if (i.platform || i.constraint) return null;
              return btn('Delete', 'trash', function () { dropConfirm('index', 'Drop ' + i.name + '? It is dropped CONCURRENTLY, so reads and writes on ' + i.table + ' carry on.', function () { return post(ctx, '/indexes:drop', { oid: i.oid, concurrently: true }); }, draw); }, 'btn-ghost');
            } }
          ], data.indexes, 'No indexes in this schema.'), truncNote(data));
        });
      }
      await draw();
    };
    function indexForm(ctx, data, pre, after) {
      if (!data.tables.length) { K.toast('Create a table first', 'error'); return; }
      pre = pre || {};
      const table = select(data.tables.filter(function (t) { return t.kind === 'table'; }).map(function (t) { return t.name; }), pre.table || data.tables[0].name);
      const colsHost = h('div', { class: 'row db-cols' }, K.loading());
      let colChecks = [];
      const methods = ['btree', 'hash', 'gin', 'gist', 'brin'].concat(data.vector ? ['hnsw', 'ivfflat'] : []);
      const method = select(methods, pre.method || 'btree');
      const opclass = select([['', 'Default'], ['vector_cosine_ops', 'Cosine distance (vector_cosine_ops)'], ['vector_l2_ops', 'Euclidean (vector_l2_ops)'], ['vector_ip_ops', 'Inner product (vector_ip_ops)']], pre.opclass || '');
      const opField = field('Distance', opclass, 'For hnsw and ivfflat: the distance your queries use.');
      const unique = check('Unique: no two rows may have the same values', false);
      const where = input('', { placeholder: 'status = \'active\'', class: 'mono' });
      const name = input('', { placeholder: 'Automatic' });
      const conc = check('Build CONCURRENTLY (recommended): reads and writes go on while it builds', true);
      function syncMethod() { opField.hidden = ['hnsw', 'ivfflat'].indexOf(method.value) < 0; unique.el.hidden = method.value !== 'btree'; }
      method.addEventListener('change', syncMethod); syncMethod();
      async function loadCols() {
        mount(colsHost, K.loading());
        try {
          const d = await api(ctx, '/columns?schema=' + enc(currentSchema(ctx)) + '&table=' + enc(table.value));
          colChecks = d.columns.map(function (c) { return { c: c, k: check(c.name + ' · ' + c.type, c.name === pre.column) }; });
          mount(colsHost, colChecks.map(function (x) { return x.k.el; }));
        } catch (e) { mount(colsHost, K.errorBox(e)); }
      }
      table.addEventListener('change', function () { pre.column = null; loadCols(); });
      loadCols();
      formModal('New index', h('div', null,
        h('div', { class: 'form-grid two' }, field('Table', table), field('Method', method, 'btree for equality and ranges; gin for jsonb, arrays and full text; hnsw for vector search.')),
        h('div', { class: 'field' }, h('label', { text: 'Columns' }), colsHost), opField, unique.el,
        field('Only rows where (optional)', where, 'A partial index: one expression on the table\'s columns, checked by Postgres before anything runs.'),
        field('Name', name), conc.el),
      function (preview) {
        return post(ctx, '/indexes', { preview: preview, schema: currentSchema(ctx), table: table.value, columns: colChecks.filter(function (x) { return x.k.input.checked; }).map(function (x) { return x.c.name; }),
          method: method.value, opclass: opclass.value || null, unique: unique.input.checked && method.value === 'btree', where: where.value.trim() || null, name: name.value.trim() || null, concurrently: conc.input.checked });
      }, { wide: true, done: 'Index created', after: after });
    }

    // ---- Publications --------------------------------------------------------------------------------
    PAGE_FN.publications = async function (ctx, el) {
      const host = h('div');
      let data = null;
      mount(el, head('Publications', 'A publication lists the tables whose changes are streamed out by logical replication (Pipelines use them).', [btn('New publication', 'plus', function () { if (data) pubForm(ctx, data, null, draw); }, 'btn-primary')]), host);
      function draw() {
        return load(host, async function () {
          data = await api(ctx, '/publications');
          if (!host.isConnected) return;
          mount(host, data.wal_level !== 'logical' ? h('div', { class: 'notice info mb' }, h('strong', { text: 'Logical replication is not on for this server (wal_level = ' + data.wal_level + ')' }), h('span', { text: 'You can define publications now; changes stream once the platform turns it on.' })) : null,
            grid([
              { label: 'Name', get: function (p) { return h('span', null, h('span', { class: 'mono', text: p.name }), p.platform ? [' ', badge('platform', 'info')] : null); } },
              { label: 'Operations', get: function (p) { return p.operations.join(', '); } },
              { label: 'Tables', get: function (p) { return p.all_tables ? 'All tables' : h('div', { class: 'db-chips' }, p.tables.map(function (t) { return h('span', { class: 'badge plain mono', text: t.schema + '.' + t.table }); })); } },
              { label: '', get: function (p) {
                if (p.platform) return h('span', { class: 'small muted', text: 'Managed by Strata' });
                return h('div', { class: 'row nowrap-row' }, btn('Edit', 'edit', function () { pubForm(ctx, data, p, draw); }),
                  btn('Delete', 'trash', function () { dropConfirm('publication', 'Drop publication ' + p.name + '? Subscribers stop receiving changes.', function () { return post(ctx, '/publications:drop', { name: p.name }); }, draw); }, 'btn-ghost'));
              } }
            ], data.publications, 'No publications yet.'));
        });
      }
      await draw();
    };
    function pubForm(ctx, data, p, after) {
      const name = input(p ? p.name : '', { placeholder: 'orders_changes', readOnly: !!p });
      const inPub = {}; (p ? p.tables : []).forEach(function (t) { inPub[t.schema + '.' + t.table] = true; });
      const tables = data.tables.filter(function (t) { return t.kind === 'table'; }).map(function (t) { return { t: t, k: check('public.' + t.name, inPub['public.' + t.name]) }; });
      const ops = ['insert', 'update', 'delete', 'truncate'].map(function (o) { return { o: o, k: check(o, !p || p.operations.indexOf(o) >= 0) }; });
      formModal(p ? 'Edit publication' : 'New publication', h('div', null, field('Name', name),
        h('div', { class: 'field' }, h('label', { text: 'Tables' }), tables.length ? h('div', { class: 'db-cols' }, tables.map(function (x) { return x.k.el; })) : h('p', { class: 'muted small', text: 'No tables in public yet.' })),
        h('div', { class: 'field' }, h('label', { text: 'Operations' }), h('div', { class: 'row' }, ops.map(function (x) { return x.k.el; })))),
      function (preview) {
        return post(ctx, p ? '/publications:update' : '/publications', { preview: preview, name: name.value.trim(), tables: tables.filter(function (x) { return x.k.input.checked; }).map(function (x) { return { schema: 'public', table: x.t.name }; }),
          operations: ops.filter(function (x) { return x.k.input.checked; }).map(function (x) { return x.o; }) });
      }, { done: p ? 'Publication updated' : 'Publication created', after: after });
    }

    // ---- Policies ------------------------------------------------------------------------------------
    PAGE_FN.policies = async function (ctx, el) {
      const host = h('div');
      const picker = await schemaPicker(ctx, function () { draw(); });
      mount(el, head('Policies', 'Row-level security decides which rows each request can see and change. With RLS on, a table answers nothing to anon or signed-in users until a policy allows it; the service key is not affected.', [picker]), host);
      function draw() {
        return load(host, async function () {
          const d = await api(ctx, '/policies?schema=' + enc(currentSchema(ctx)));
          if (!host.isConnected) return;
          const adv = d.advisors.length ? h('div', { class: 'card db-advice' }, h('h2', { text: 'Security advisor' }), h('ul', { class: 'db-advice-list' }, d.advisors.map(function (a) {
            return h('li', null, h('span', { class: 'badge plain ' + (a.level === 'error' ? 'danger' : a.level === 'warn' ? 'warn' : 'info'), text: a.level }), h('div', { class: 'grow' }, h('strong', { text: a.title + (a.table ? ' · ' + a.table : a.function ? ' · ' + a.function : '') }), h('p', { class: 'small muted', text: a.detail })));
          }))) : null;
          mount(host, adv, d.tables.length ? d.tables.map(function (t) { return policyCard(ctx, d, t, draw); }) : h('p', { class: 'muted pad', text: 'No tables in this schema.' }), truncNote(d));
        });
      }
      await draw();
    };
    function policyCard(ctx, d, t, redraw) {
      const schema = d.schema;
      const toggle = d.editable ? h('button', { class: 'btn btn-sm', type: 'button', text: t.rls ? 'Disable RLS' : 'Enable RLS', onclick: async function (ev) {
        const b = ev.currentTarget;
        const ok = await K.confirmBox(t.rls ? { title: 'Disable row-level security on ' + t.table + '?', danger: true, confirmText: 'Disable RLS', message: 'Anyone with your anon key will be able to read and change every row.' }
          : { title: 'Enable row-level security on ' + t.table + '?', confirmText: 'Enable RLS', message: 'Requests with the anon key or a user token see no rows until a policy allows them.' });
        if (!ok) return;
        K.busy(b, async function () { await post(ctx, '/policies:rls', { schema: schema, table: t.table, enabled: !t.rls }); K.toast('Row-level security ' + (t.rls ? 'disabled' : 'enabled')); redraw(); });
      } }) : null;
      const add = d.editable ? btn('New policy', 'plus', function () { policyForm(ctx, d, t, null, redraw); }, 'btn-primary') : null;
      return h('div', { class: 'card db-pol-card' },
        h('div', { class: 'row between' }, h('div', { class: 'row' }, h('h2', { class: 'mono', text: t.table }), t.rls ? badge('RLS on', 'ok') : badge('RLS off', 'warn'), t.force_rls ? badge('forced', 'info') : null), h('div', { class: 'row' }, toggle, add)),
        t.policies.length ? h('div', { class: 'db-pols' }, t.policies.map(function (p) {
          return h('div', { class: 'db-pol' },
            h('div', { class: 'row between' }, h('div', { class: 'row' }, h('strong', { text: p.name }), badge(p.command, 'info'), p.permissive ? null : badge('restrictive', 'warn'), h('span', { class: 'small muted', text: 'to ' + p.roles.join(', ') })),
              d.editable ? h('div', { class: 'row nowrap-row' }, btn('Edit', 'edit', function () { policyForm(ctx, d, t, p, redraw); }),
                btn('Delete', 'trash', function () { dropConfirm('policy', 'Drop policy "' + p.name + '" on ' + t.table + '?', function () { return post(ctx, '/policies:drop', { schema: schema, table: t.table, name: p.name }); }, redraw); }, 'btn-ghost')) : null),
            p.using ? h('div', { class: 'small' }, h('span', { class: 'muted', text: 'using ' }), h('code', { text: p.using })) : null,
            p.check ? h('div', { class: 'small' }, h('span', { class: 'muted', text: 'with check ' }), h('code', { text: p.check })) : null);
        })) : h('p', { class: 'small muted', text: t.rls ? 'No policies: only the service key can reach this table.' : 'No policies.' }));
    }
    async function policyForm(ctx, d, t, p, after) {
      let cols = [];
      try { cols = (await api(ctx, '/columns?schema=' + enc(d.schema) + '&table=' + enc(t.table))).columns; } catch (e) { cols = []; }
      const ownerCol = (cols.find(function (c) { return c.type === 'uuid' && /^(user_id|owner_id|owner|created_by|author_id)$/.test(c.name); }) || cols.find(function (c) { return c.type === 'uuid' && c.name !== 'id'; }) || { name: 'user_id' }).name;
      const templates = [['', 'Start from a template…'],
        ['owner', 'Users can only reach their own rows (auth.uid())'], ['authread', 'Signed-in users can read'], ['publicread', 'Everyone can read, including anon'],
        ['aal2', 'Require two-factor sign-in (aal2) for changes']].concat(d.helpers.has_scope ? [['scope', 'An OAuth app needs a scope to read']] : []);
      const tpl = select(templates, '');
      const name = input(p ? p.name : '', { placeholder: 'Users read their own rows' });
      const cmd = select(['ALL', 'SELECT', 'INSERT', 'UPDATE', 'DELETE'], p ? p.command : 'ALL');
      const restrictive = check('Restrictive: must pass as well as a permissive policy', p && !p.permissive);
      const roleChecks = ['public', 'anon', 'authenticated'].concat(d.roles.filter(function (r) { return r !== 'anon' && r !== 'authenticated'; }))
        .map(function (r) { return { r: r, k: check(r === 'public' ? 'public (everyone)' : r, p ? p.roles.indexOf(r) >= 0 : r === 'authenticated') }; });
      const using = h('textarea', { class: 'mono', rows: '3', spellcheck: 'false', 'aria-label': 'USING expression', placeholder: '(select auth.uid()) = user_id' });
      const wcheck = h('textarea', { class: 'mono', rows: '3', spellcheck: 'false', 'aria-label': 'WITH CHECK expression' });
      using.value = p && p.using || ''; wcheck.value = p && p.check || '';
      const usingF = field('USING: which existing rows it can see, update or delete', using);
      const checkF = field('WITH CHECK: which new or changed rows it may write', wcheck);
      function setRoles(list) { roleChecks.forEach(function (x) { x.k.input.checked = list.indexOf(x.r) >= 0; }); }
      function syncCmd() { usingF.hidden = cmd.value === 'INSERT'; checkF.hidden = cmd.value === 'SELECT' || cmd.value === 'DELETE'; }
      cmd.addEventListener('change', syncCmd); syncCmd();
      tpl.addEventListener('change', function () {
        const own = '(select auth.uid()) = ' + ownerCol;
        const T = {
          owner: ['Users reach their own rows', 'ALL', ['authenticated'], own, own, false],
          authread: ['Signed-in users can read', 'SELECT', ['authenticated'], 'true', '', false],
          publicread: ['Everyone can read', 'SELECT', ['anon', 'authenticated'], 'true', '', false],
          aal2: ['Changes need two-factor sign-in', 'ALL', ['authenticated'], 'auth.aal() = \'aal2\'', 'auth.aal() = \'aal2\'', true],
          scope: ['Apps need the read scope', 'SELECT', ['authenticated'], 'auth.has_scope(\'' + t.table + ':read\')', '', false]
        }[tpl.value];
        if (!T) return;
        if (!p) name.value = T[0];
        cmd.value = T[1]; setRoles(T[2]); using.value = T[3]; wcheck.value = T[4]; restrictive.input.checked = T[5]; syncCmd();
      });
      formModal((p ? 'Edit policy on ' : 'New policy on ') + t.table, h('div', null,
        field('Template', tpl, ownerCol === 'user_id' && !cols.some(function (c) { return c.name === 'user_id'; }) ? 'The owner template uses a uuid column user_id: add one (default auth.uid()) first.' : null),
        h('div', { class: 'form-grid two' }, field('Name', name), field('Command', cmd)),
        h('div', { class: 'field' }, h('label', { text: 'Applies to' }), h('div', { class: 'row' }, roleChecks.map(function (x) { return x.k.el; }))),
        restrictive.el, usingF, checkF,
        h('p', { class: 'small muted', text: 'auth.uid() is the signed-in user\'s ID, auth.jwt() their token\'s claims, auth.aal() aal1 or aal2. Each expression is checked by Postgres before anything runs.' })),
      function (preview) {
        return post(ctx, '/policies', { preview: preview, schema: d.schema, table: t.table, name: name.value.trim(), command: cmd.value, permissive: !restrictive.input.checked,
          roles: roleChecks.filter(function (x) { return x.k.input.checked; }).map(function (x) { return x.r; }),
          using: usingF.hidden ? null : (using.value.trim() || null), check: checkF.hidden ? null : (wcheck.value.trim() || null), replace: p ? p.name : null });
      }, { wide: true, done: p ? 'Policy updated' : 'Policy created', after: after });
    }

    // ---- Roles ---------------------------------------------------------------------------------------
    PAGE_FN.roles = async function (ctx, el) {
      const host = h('div');
      mount(el, head('Roles', 'The Postgres roles your API runs as. Custom roles let a policy target a group: grant a role to authenticated, then write policies "to" it.', [btn('New role', 'plus', function () { roleForm(ctx, draw); }, 'btn-primary')]), host);
      const ABOUT = { service_role: 'The database owner: the service key and the SQL editor. Bypasses row-level security.', anon: 'Requests with only the anon key.', authenticated: 'Requests from a signed-in user.', readonly: 'AI tools\' read-only role: reads every row, writes nothing.' };
      function draw() {
        return load(host, async function () {
          const d = await api(ctx, '/roles');
          if (!host.isConnected) return;
          mount(host, grid([
            { label: 'Role', get: function (r) { return h('div', null, h('span', { class: 'mono strong', text: r.name }), ABOUT[r.name] ? h('div', { class: 'small muted', text: ABOUT[r.name] }) : null); } },
            { label: 'Kind', get: function (r) { return r.custom ? badge('custom', 'accent') : badge('platform', 'info'); } },
            { label: 'Attributes', get: function (r) { const a = Object.keys(r.attributes).filter(function (k) { return r.attributes[k]; }); return a.length ? h('div', { class: 'db-chips' }, a.map(function (k) { return badge(k.toUpperCase()); })) : h('span', { class: 'muted small', text: 'none' }); } },
            { label: 'Member of', get: function (r) { return r.member_of.join(', ') || '—'; } },
            { label: 'Members', get: function (r) { return r.members.join(', ') || '—'; } },
            { label: '', get: function (r) { return r.custom ? btn('Delete', 'trash', function () { dropConfirm('role', 'Drop role ' + r.name + '? Remove the policies and grants that name it first.', function () { return post(ctx, '/roles:drop', { name: r.name }); }, draw); }, 'btn-ghost') : null; } }
          ], d.roles), h('div', { class: 'notice info mt' }, h('strong', { text: 'Using a custom role' }),
            h('p', { class: 'small' }, 'Give it table rights in the ', h('a', { href: ctx.base + '/sql', text: 'SQL editor' }), ' (', h('code', { text: 'grant select on public.reports to <role>' }), ') and add policies to it on the Policies page. Platform roles\' passwords and attributes are never shown or changed here.')));
        });
      }
      await draw();
    };
    function roleForm(ctx, after) {
      const name = input('', { placeholder: 'editors' });
      const toAuth = check('authenticated (every signed-in user)', true);
      const toAnon = check('anon (requests without a user)', false);
      formModal('New custom role', h('div', null, field('Name', name, 'NOLOGIN, with no attributes: it can never sign in or bypass row-level security.'),
        h('div', { class: 'field' }, h('label', { text: 'Grant it to' }), toAuth.el, toAnon.el)),
      function (preview) { return post(ctx, '/roles', { preview: preview, name: name.value.trim(), grant_to: [toAuth.input.checked ? 'authenticated' : null, toAnon.input.checked ? 'anon' : null].filter(Boolean) }); },
      { done: 'Role created', after: after });
    }

    // ---- Settings ------------------------------------------------------------------------------------
    PAGE_FN.settings = async function (ctx, el) {
      const host = h('div');
      mount(el, head('Database settings', 'Limits that protect your API, within your plan\'s caps, and how to reach the database.'), host);
      await load(host, async function () {
        const d = await api(ctx, '/settings');
        if (!host.isConnected) return;
        const f = d.facts, c = d.connection, s = d.settings, capv = d.caps;
        function num(v, ph) { return h('input', { type: 'number', min: '0', step: '1', value: v == null ? '' : String(v), placeholder: ph }); }
        const anonT = num(s.anon_statement_timeout_ms, 'Default (15000)');
        const authT = num(s.authenticated_statement_timeout_ms, 'Default (15000)');
        const idle = num(s.idle_in_transaction_ms, 'Default (off)');
        const wm = num(s.work_mem_mb, 'Default');
        const err = h('div', { class: 'form-error' });
        const save = h('button', { class: 'btn btn-primary', type: 'button', text: 'Save settings', 'data-busy': 'Saving…' });
        const out = h('div');
        save.addEventListener('click', function () {
          K.busy(save, async function () {
            const body = {};
            [['anon_statement_timeout_ms', anonT, s.anon_statement_timeout_ms], ['authenticated_statement_timeout_ms', authT, s.authenticated_statement_timeout_ms],
              ['idle_in_transaction_ms', idle, s.idle_in_transaction_ms], ['work_mem_mb', wm, s.work_mem_mb]].forEach(function (x) {
              const v = x[1].value.trim() === '' ? null : Number(x[1].value);
              if (v !== x[2]) body[x[0]] = v;
            });
            if (!Object.keys(body).length) { K.toast('Nothing changed'); return; }
            const r = await api(ctx, '/settings', { method: 'PATCH', body: body });
            Object.keys(body).forEach(function (k) { s[k] = body[k]; });
            mount(out, h('p', { class: 'small muted', text: 'Applied:' }), sqlBox(r.sql));
            K.toast('Settings saved');
          }, err);
        });
        function kv(k, v, copy) { return h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: k }), h('div', { class: 'kv-v' }, h('span', { class: 'mono', text: v == null ? '—' : String(v) }), copy && v ? K.copyBtn(String(v), k) : null)); }
        mount(host,
          h('div', { class: 'card' }, h('h2', { text: 'Database' }), h('div', { class: 'kv-list' },
            kv('Postgres version', f.version), kv('Size', K.fmtBytes(f.size_bytes)), kv('Connections', f.connections + ' open (server max ' + f.max_connections + ')'),
            kv('Replication (wal_level)', f.wal_level), kv('Plan', cap(d.plan)))),
          h('div', { class: 'card' }, h('h2', { text: 'Connection' }), h('div', { class: 'kv-list' },
            kv('API URL', c.api_url, true), kv('Host', c.host, true), kv('Port', c.port, true), kv('Database', c.database, true), kv('User', c.user, true), kv('Endpoint', c.endpoint)),
            h('p', { class: 'small muted mt-s', text: 'The password is never shown here. Reveal or rotate endpoint credentials from the project\'s resources (Settings).' })),
          h('div', { class: 'card' }, h('h2', { text: 'Limits' }),
            h('p', { class: 'small muted', text: 'Empty means the default. Each value is checked against your plan\'s cap; the API\'s own 20 second deadline always applies.' }),
            h('div', { class: 'form-grid two' },
              field('Statement timeout for anon (ms)', anonT, 'At most ' + capv.statement_timeout_ms + ' ms. A lower limit stops slow public queries early.'),
              field('Statement timeout for authenticated (ms)', authT, 'At most ' + capv.statement_timeout_ms + ' ms.'),
              field('Idle in transaction timeout (ms)', idle, 'At most ' + capv.idle_in_transaction_ms + ' ms. Ends sessions left open inside a transaction.'),
              field('Default work_mem (MB)', wm, 'At most ' + capv.work_mem_mb + ' MB on your plan. Memory per sort or hash before it spills to disk.')),
            err, h('div', { class: 'form-actions' }, save), out));
      });
    };

    // ---- Migrations ----------------------------------------------------------------------------------
    PAGE_FN.migrations = async function (ctx, el) {
      const host = h('div');
      mount(el, head('Migrations', 'Every schema change Strata applied: from these Database pages, AI agents, the assistant and GitHub. Each is checked against the audit trail, which keeps a SHA-256 of its SQL.'), host);
      await load(host, async function () {
        const d = await api(ctx, '/migrations');
        if (!host.isConnected) return;
        mount(host, grid([
          { label: 'When', get: function (m) { return h('span', { class: 'nowrap', title: K.fmtDate(m.at, true), text: K.fmtAgo(m.at) }); } },
          { label: 'Name', get: function (m) { return h('span', { class: 'mono small', text: m.name || m.version || '—' }); } },
          { label: 'Source', get: function (m) { return badge(m.source, m.source === 'GitHub' ? 'info' : 'accent'); } },
          { label: 'By', get: function (m) { return h('span', { class: 'small', text: m.author || '—' }); } },
          { label: 'Audit', get: function (m) { return m.audited ? badge('audited', 'ok', 'SHA-256 ' + m.sha256) : badge('not in the audit trail', 'warn', 'Made before auditing, or added to the table by hand'); } },
          { label: 'Status', get: function (m) { return m.status === 'applied' || m.status === 'ok' ? badge('applied', 'ok') : badge(m.status, m.status === 'failed' ? 'danger' : 'warn'); } },
          { label: '', get: function (m) { return btn('View SQL', 'eye', function () { viewMigration(m); }); } }
        ], d.entries, 'No migrations yet. Changes you make on these pages, through AI agents or from GitHub appear here.'), truncNote(d));
      });
    };
    function viewMigration(m) {
      K.modal({ title: m.name || m.version || 'Migration', wide: true, body: h('div', null,
        h('div', { class: 'kv-list' },
          h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'SHA-256' }), h('div', { class: 'kv-v mono small', text: m.sha256 })),
          m.commit ? h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Commit' }), h('div', { class: 'kv-v mono small', text: m.commit })) : null,
          h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Version' }), h('div', { class: 'kv-v mono small', text: m.version || '—' }))),
        m.sql ? sqlBox(m.sql) : m.excerpt ? h('div', null, h('p', { class: 'small muted mt', text: 'The audit trail keeps the first 200 characters:' }), sqlBox(m.excerpt + (m.bytes && m.bytes > 200 ? '\n…' : ''))) : h('p', { class: 'muted mt', text: 'The SQL is in the repository\'s migration file.' })) });
    }

    // ---- Pipelines (built separately: a nav slot until its module is loaded) -------------------------
    PAGE_FN.pipelines = function (ctx, el, my) {
      if (K.hasTab && K.hasTab('pipelines')) { K.go(ctx.base + '/pipelines', true); return; }
      if (window.StrataPipelines) {
        const m = window.StrataPipelines(K);
        if (m && typeof m.render === 'function') return m.render(ctx, el, my);
      }
      mount(el, head('Pipelines'), h('div', { class: 'card center-text' }, h('div', { class: 'big-icon' }, icon('ops')),
        h('h2', { text: 'Coming soon' }), h('p', { class: 'muted', text: 'Stream changes from your tables to other systems. Pipelines build on Publications, which you can set up now.' }),
        h('a', { class: 'btn', href: ctx.base + '/database/publications', text: 'Open Publications' })));
    };
    // Tables and Backups are the existing pages; their nav entries link there.
    PAGE_FN.tables = function (ctx) { K.go(ctx.base + '/tables', true); };
    PAGE_FN.backups = function (ctx) { K.go(ctx.base + '/backups', true); };

    return { render: render, pages: PAGES };
  };
})();
