/* Strata dashboard: Notebooks (strata/notebooks.py). Loaded before app.js, which calls
   window.StrataNotebooks(K) with its helpers (h, mount, cp, resultGrid, widgetBody, ...) and
   renders K's page.
   Cells are SQL (Postgres), Analytics (DuckDB), Teradata or Markdown. There is no Python cell:
   Strata has no sandbox to run arbitrary code safely, so notebooks run queries only.
   Every piece of untrusted data (titles, SQL, results, Markdown) reaches the DOM through
   textContent (via K.h), never innerHTML. Markdown is parsed here into plain blocks and inline
   nodes (markdown.parse, testable without a DOM) and built with K.h: HTML in it stays text, and
   links are kept only when they are absolute http(s) URLs (markdown.safeHref). */
(function () {
  'use strict';

  // ------------------------------------------------------------------ Markdown, without HTML
  function safeHref(u) {
    const s = String(u == null ? '' : u).trim();
    if (!/^https?:\/\//i.test(s)) return null;
    let url;
    try { url = new URL(s); } catch (e) { return null; }
    if ((url.protocol !== 'http:' && url.protocol !== 'https:') || url.username || url.password) return null;
    return url.href;
  }
  const INLINE = /`([^`\n]+)`|\[([^\]\n]+)\]\(([^)\s]+)\)|\*\*([^*\n]+)\*\*|__([^_\n]+)__|\*([^*\s][^*\n]*)\*|(?:^|(?<=\W))_([^_\s][^_\n]*)_(?=\W|$)/;
  function inline(text) {
    const out = [];
    let rest = String(text);
    while (rest) {
      const m = INLINE.exec(rest);
      if (!m) { out.push({ t: 'text', v: rest }); break; }
      if (m.index > 0) out.push({ t: 'text', v: rest.slice(0, m.index) });
      if (m[1] != null) out.push({ t: 'code', v: m[1] });
      else if (m[2] != null) {
        const href = safeHref(m[3]);
        if (href) out.push({ t: 'a', href: href, c: inline(m[2]) });
        else out.push({ t: 'text', v: m[0] }); // not http(s): shown as the text it is
      } else if (m[4] != null || m[5] != null) out.push({ t: 'b', c: inline(m[4] != null ? m[4] : m[5]) });
      else out.push({ t: 'i', c: inline(m[6] != null ? m[6] : m[7]) });
      rest = rest.slice(m.index + m[0].length);
    }
    return out;
  }
  // Blocks: h (level), p, ul / ol (items), pre (v), quote, hr.
  function parse(src) {
    const lines = String(src || '').replace(/\r\n?/g, '\n').split('\n');
    const out = [];
    const startsBlock = function (l) { return /^\s*(```|~~~)/.test(l) || /^\s{0,3}#{1,6}\s/.test(l) || /^\s*>/.test(l) || /^\s*([-*+]|\d+[.)])\s+/.test(l) || /^\s*([-*_])(\s*\1){2,}\s*$/.test(l); };
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const fence = line.match(/^\s*(```|~~~)/);
      if (fence) {
        const code = [];
        for (i++; i < lines.length && lines[i].trim().indexOf(fence[1]) !== 0; i++) code.push(lines[i]);
        out.push({ t: 'pre', v: code.join('\n') });
        continue;
      }
      if (!line.trim()) continue;
      const head = line.match(/^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/);
      if (head) { out.push({ t: 'h', level: head[1].length, c: inline(head[2]) }); continue; }
      if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) { out.push({ t: 'hr' }); continue; }
      if (/^\s*>/.test(line)) {
        const q = [];
        for (; i < lines.length && /^\s*>/.test(lines[i]); i++) q.push(lines[i].replace(/^\s*>\s?/, ''));
        i--;
        out.push({ t: 'quote', c: inline(q.join(' ')) });
        continue;
      }
      const item = line.match(/^\s*([-*+]|\d+[.)])\s+(.*)$/);
      if (item) {
        const ordered = /\d/.test(item[1]);
        const items = [];
        for (; i < lines.length; i++) {
          const m = lines[i].match(/^\s*([-*+]|\d+[.)])\s+(.*)$/);
          if (m && /\d/.test(m[1]) === ordered) { items.push(m[2]); continue; }
          if (items.length && /^\s{2,}\S/.test(lines[i])) { items[items.length - 1] += ' ' + lines[i].trim(); continue; }
          break;
        }
        i--;
        out.push({ t: ordered ? 'ol' : 'ul', items: items.map(inline) });
        continue;
      }
      const para = [];
      for (; i < lines.length && lines[i].trim() && (!para.length || !startsBlock(lines[i])); i++) para.push(lines[i].trim());
      i--;
      out.push({ t: 'p', c: inline(para.join(' ')) });
    }
    return out;
  }

  window.StrataNotebooks = function (K) {
    const h = K.h, mount = K.mount, icon = K.icon, enc = K.enc;
    const KINDS = [['sql', 'SQL (Postgres)'], ['analytics', 'Analytics (DuckDB)'], ['teradata', 'Teradata'], ['markdown', 'Markdown']];
    const KIND_NAME = { sql: 'SQL', analytics: 'Analytics', teradata: 'Teradata', markdown: 'Markdown' };
    const RUNNABLE = { sql: true, analytics: true, teradata: true };
    const PARAM_TYPES = [['text', 'Text'], ['number', 'Number'], ['date', 'Date']];
    const PLACEHOLDER = /\{\{\s*([A-Za-z_][A-Za-z0-9_]{0,62})\s*\}\}/g;
    const SCOPE_NOTE = 'Cells are SQL (Postgres), Analytics (DuckDB), Teradata or Markdown. There are no Python cells: Strata has no sandbox to run code safely, so notebooks run queries only.';

    function path(ctx, rest) { return '/strata/v1/projects/' + enc(ctx.pid) + '/notebooks' + (rest || ''); }
    function api(ctx, rest, o) { return K.cp(ctx.orgId, path(ctx, rest), o); }

    function renderInline(nodes) {
      return nodes.map(function (n) {
        if (n.t === 'text') return n.v;
        if (n.t === 'code') return h('code', { text: n.v });
        if (n.t === 'b') return h('strong', null, renderInline(n.c));
        if (n.t === 'i') return h('em', null, renderInline(n.c));
        if (n.t === 'a') return h('a', { href: n.href, target: '_blank', rel: 'noopener noreferrer nofollow' }, renderInline(n.c));
        return null;
      });
    }
    function renderMarkdown(src) {
      const blocks = parse(src);
      if (!blocks.length) return [h('p', { class: 'muted small', text: 'Empty note.' })];
      return blocks.map(function (b) {
        if (b.t === 'h') return h('h' + Math.min(6, b.level + 1), { class: 'nb-md-h' }, renderInline(b.c));
        if (b.t === 'p') return h('p', null, renderInline(b.c));
        if (b.t === 'ul' || b.t === 'ol') return h(b.t, null, b.items.map(function (it) { return h('li', null, renderInline(it)); }));
        if (b.t === 'pre') return h('pre', { class: 'nb-md-pre mono', text: b.v });
        if (b.t === 'quote') return h('blockquote', null, renderInline(b.c));
        if (b.t === 'hr') return h('hr');
        return null;
      });
    }
    function names(src) {
      const out = []; let m;
      PLACEHOLDER.lastIndex = 0;
      while ((m = PLACEHOLDER.exec(src || ''))) if (out.indexOf(m[1]) < 0) out.push(m[1]);
      return out;
    }
    function rowsText(n) { return n + ' row' + (n === 1 ? '' : 's'); }
    function msText(ms) { return typeof ms === 'number' ? (ms < 1000 ? ms.toFixed(1) + ' ms' : (ms / 1000).toFixed(2) + ' s') : ''; }
    function download(name, blob) {
      const url = URL.createObjectURL(blob);
      const a = h('a', { href: url, download: name });
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    }
    function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

    // ------------------------------------------------------------ the list
    async function renderList(ctx, el) {
      mount(el, K.loading('Loading notebooks…'));
      const r = await api(ctx);
      if (!el.isConnected) return;
      const items = (r && r.items) || [];
      const canEdit = !!(r && r.can_edit);
      const fileInput = h('input', { type: 'file', accept: '.ipynb,application/x-ipynb+json,application/json', hidden: true });
      fileInput.addEventListener('change', function () { const f = fileInput.files && fileInput.files[0]; fileInput.value = ''; if (f) importFile(ctx, f, (r && r.limits) || {}); });
      const actions = canEdit ? h('div', { class: 'row' },
        h('button', { class: 'btn', type: 'button', onclick: function () { fileInput.click(); } }, icon('upload'), h('span', { text: 'Import .ipynb' })),
        h('button', { class: 'btn btn-primary', type: 'button', id: 'nb-new', onclick: function () { newDialog(ctx); } }, icon('plus'), h('span', { text: 'New notebook' })), fileInput) : null;
      const head = h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Notebooks' }),
        h('p', { class: 'muted', text: 'Queries and notes in one place, run cell by cell or all at once, with {{parameters}} and charts. ' + SCOPE_NOTE })), items.length ? actions : null);
      if (!items.length) {
        mount(el, head, h('div', { class: 'empty' }, h('div', { class: 'big-icon' }, icon('docs')),
          h('h2', { text: 'No notebooks yet' }),
          h('p', { class: 'muted', text: 'A notebook mixes SQL (Postgres), Analytics (DuckDB, with the NYC taxi and TPC sample datasets), Teradata and Markdown cells. Results can be saved with it, charted, and sent to a dashboard.' }),
          canEdit ? h('div', { class: 'row center-row' }, actions) : h('p', { class: 'small muted', text: 'Editors create notebooks; you can open and run them.' })));
        return;
      }
      mount(el, head, h('div', { class: 'dash-list nb-list' }, items.map(function (nb) {
        const open = ctx.base + '/notebooks?n=' + enc(nb.id);
        const tools = canEdit ? h('div', { class: 'row nb-item-tools' },
          h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Duplicate', 'aria-label': 'Duplicate ' + nb.title, onclick: function (e) { e.preventDefault(); duplicate(ctx, nb); } }, icon('copy')),
          h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Delete', 'aria-label': 'Delete ' + nb.title, onclick: function (e) { e.preventDefault(); remove(ctx, nb, function () { renderList(ctx, el); }); } }, icon('trash'))) : null;
        return h('div', { class: 'card dash-item nb-item' },
          h('div', { class: 'row between dash-item-head' }, h('h2', { class: 'ellipsis' }, h('a', { class: 'nb-item-link', href: open, text: nb.title })), tools),
          h('div', { class: 'small muted' }, rowsText(nb.cell_count).replace('row', 'cell') + (nb.kinds && nb.kinds.length ? ' · ' + nb.kinds.map(function (k) { return KIND_NAME[k] || k; }).join(', ') : '')),
          h('div', { class: 'small muted', text: 'Edited ' + K.fmtAgo(nb.updated_at) }));
      })));
    }

    function newDialog(ctx) {
      const title = h('input', { type: 'text', id: 'nb-title-new', maxlength: '200', placeholder: 'Weekly orders' });
      const err = h('div');
      const go = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Creating…', text: 'Create' });
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
      const m = K.modal({ title: 'New notebook', body: h('div', null, h('div', { class: 'field' }, h('label', { for: 'nb-title-new', text: 'Title' }), title), err), foot: [cancel, go] });
      cancel.addEventListener('click', function () { m.close(); });
      title.addEventListener('keydown', function (e) { if (e.key === 'Enter') go.click(); });
      go.addEventListener('click', function () {
        K.busy(go, async function () {
          const t = title.value.trim() || 'Untitled notebook';
          const nb = await api(ctx, '', { method: 'POST', body: { title: t, cells: [
            { kind: 'markdown', source: '# ' + t + '\nWhat this notebook is for. Use {{name}} parameters, defined above, in any query.' },
            { kind: 'sql', source: "select table_name\nfrom information_schema.tables\nwhere table_schema = 'public'\norder by 1;" }] } });
          m.close();
          K.go(ctx.base + '/notebooks?n=' + enc(nb.id));
        }, err);
      });
    }
    async function importFile(ctx, f, limits) {
      const max = limits.import_bytes || 2 * 1024 * 1024;
      if (f.size > max) { K.toast('That file is larger than ' + Math.round(max / 1048576) + ' MB, the most a notebook import takes', 'error'); return; }
      try {
        const nb = await api(ctx, ':import?title=' + enc(f.name.replace(/\.ipynb$/i, '').slice(0, 200)), { method: 'POST', body: f });
        const st = nb.import || {};
        K.toast('Imported ' + rowsText(st.imported || 0).replace('row', 'cell') + (st.ignored ? '; ' + st.ignored + ' ignored' : '') + (st.converted ? '; ' + st.converted + ' code cell' + (st.converted === 1 ? '' : 's') + ' kept as Markdown (not run)' : ''));
        K.go(ctx.base + '/notebooks?n=' + enc(nb.id));
      } catch (e) {
        if (e instanceof K.Halt) throw e;
        K.toast((e.message || 'The import failed') + (e.next_step ? ' ' + e.next_step : ''), 'error');
      }
    }
    async function duplicate(ctx, nb) {
      try {
        const d = await api(ctx, '/' + enc(nb.id) + ':duplicate', { method: 'POST' });
        K.toast('Duplicated as “' + d.title + '”');
        K.go(ctx.base + '/notebooks?n=' + enc(d.id));
      } catch (e) { if (e instanceof K.Halt) throw e; K.toast(e.message, 'error'); }
    }
    async function remove(ctx, nb, then) {
      const ok = await K.confirmBox({ title: 'Delete “' + nb.title + '”?', message: 'Its cells and saved results are deleted. This can’t be undone.', confirmText: 'Delete notebook', danger: true });
      if (!ok) return;
      try { await api(ctx, '/' + enc(nb.id), { method: 'DELETE' }); K.toast('Notebook deleted'); then(); }
      catch (e) { if (e instanceof K.Halt) throw e; K.toast(e.message, 'error'); }
    }

    // ------------------------------------------------------------ one notebook
    async function renderNotebook(ctx, el, id) {
      mount(el, K.loading('Loading notebook…'));
      let nb;
      try { nb = await api(ctx, '/' + enc(id)); }
      catch (e) {
        if (e instanceof K.Halt) throw e;
        if (e.status === 404) { mount(el, h('div', { class: 'empty' }, h('h2', { text: 'Notebook not found' }), h('p', { class: 'muted', text: 'It may have been deleted, or it belongs to another project.' }), h('a', { class: 'btn', href: ctx.base + '/notebooks', text: 'All notebooks' }))); return; }
        throw e;
      }
      if (!el.isConnected) return;
      const perm = nb.permissions || {};
      const canEdit = !!perm.edit;
      let version = nb.version, dirty = false, saving = null, pending = false, conflict = null, timer = null, keySeq = 0;
      let running = null; // { abort, cancelled }
      const valuesKey = 'strata.nb.values.' + nb.id;
      let values = {};
      try { values = JSON.parse(K.session.get(valuesKey) || '{}') || {}; } catch (e) { values = {}; }
      let params = (nb.params || []).map(function (p) { return Object.assign({}, p); });
      let cells = (nb.cells || []).map(fromServer);
      let sessions = [], teradataOn = false;
      function fromServer(c) { return { key: ++keySeq, id: c.id, kind: c.kind, source: c.source, options: Object.assign({}, c.options || {}), output: c.output, output_at: c.output_at, output_ms: c.output_ms, output_error: c.output_error, live: null, error: null, editing: false }; }
      K.setTitle(nb.title + ' · ' + ctx.project.name);

      // ---- header
      const titleEl = canEdit ? h('input', { type: 'text', class: 'nb-title', value: nb.title, maxlength: '200', 'aria-label': 'Notebook title' })
        : h('h1', { class: 'nb-title', text: nb.title });
      if (canEdit) titleEl.addEventListener('input', changed);
      const saveState = h('span', { class: 'small muted nb-save', 'aria-live': 'polite' });
      const conflictHost = h('div');
      const runAllBtn = h('button', { class: 'btn btn-primary btn-sm', type: 'button', id: 'nb-run-all' }, icon('play'), h('span', { text: 'Run all' }));
      const cancelBtn = h('button', { class: 'btn btn-sm', type: 'button', hidden: true }, icon('x'), h('span', { text: 'Cancel' }));
      const progress = h('span', { class: 'small muted', 'aria-live': 'polite' });
      const keep = h('input', { type: 'checkbox', id: 'nb-keep', checked: !!nb.save_outputs, disabled: !canEdit });
      keep.addEventListener('change', changed);
      const menu = h('div', { class: 'row nb-tools' },
        canEdit ? h('button', { class: 'btn btn-sm', type: 'button', title: 'Remove every saved result', onclick: clearOutputs }, icon('trash'), h('span', { text: 'Clear outputs' })) : null,
        h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { exportAs('ipynb'); } }, icon('download'), h('span', { text: '.ipynb' })),
        h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { exportAs('sql'); } }, icon('download'), h('span', { text: '.sql' })),
        canEdit ? h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { duplicate(ctx, nb); } }, icon('copy'), h('span', { text: 'Duplicate' })) : null,
        canEdit ? h('button', { class: 'btn btn-sm btn-ghost', type: 'button', 'aria-label': 'Delete notebook', title: 'Delete notebook', onclick: function () { remove(ctx, nb, function () { K.go(ctx.base + '/notebooks'); }); } }, icon('trash')) : null);
      const head = h('div', { class: 'page-head nb-head' },
        h('div', { class: 'grow' }, h('a', { class: 'small nb-back', href: ctx.base + '/notebooks', text: '← All notebooks' }), titleEl,
          h('div', { class: 'row small muted nb-meta' }, saveState,
            h('label', { class: 'check small', for: 'nb-keep' }, keep, h('span', { text: 'Save results with the notebook' })))),
        h('div', { class: 'row nb-actions' }, runAllBtn, cancelBtn, progress));
      const note = h('p', { class: 'small muted nb-scope', text: SCOPE_NOTE + (canEdit ? '' : ' You can run read-only SQL; editors change notebooks and run Analytics, Teradata and cells that allow changes.') });
      const paramsHost = h('div', { class: 'card nb-params' });
      const cellsHost = h('div', { class: 'nb-cells' });
      mount(el, head, menu, conflictHost, note, paramsHost, cellsHost);
      drawSave(); drawParams(); drawCells();
      runAllBtn.addEventListener('click', runAll);
      cancelBtn.addEventListener('click', cancel);
      window.addEventListener('beforeunload', function (e) { if (dirty && el.isConnected) { e.preventDefault(); e.returnValue = ''; } });

      // Analytics sessions and the Teradata system (optional extras: failures just hide them).
      Promise.resolve().then(async function () {
        try {
          const r = await K.cp(ctx.orgId, '/v1/projects/' + enc(ctx.pid) + '/resources');
          sessions = ((r && r.items) || []).filter(function (x) { return x.service === 'analytics' && x.kind === 'session' && !x.deleted_at && x.state !== 'deleted'; });
        } catch (e) { sessions = []; }
        try { const t = await K.cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/ec/teradata'); teradataOn = !!(t && t.tools === 'on'); } catch (e) { teradataOn = false; }
        if (el.isConnected) drawCells();
      });

      // ---- saving (optimistic: every save names the version it was made from)
      function drawSave() {
        if (conflict) saveState.textContent = 'Not saved: changed elsewhere';
        else if (saving) saveState.textContent = 'Saving…';
        else if (dirty) saveState.textContent = 'Unsaved changes';
        else saveState.textContent = canEdit ? 'Saved · version ' + version : 'Read-only for you · version ' + version;
      }
      function changed() {
        if (!canEdit) return;
        dirty = true; drawSave();
        clearTimeout(timer);
        timer = setTimeout(function () { if (el.isConnected) save().catch(function () { /* shown */ }); }, 1200);
      }
      function doc() {
        return { version: version, title: (titleEl.value || '').trim() || nb.title, save_outputs: keep.checked,
          params: params.map(function (p) { return { name: p.name, type: p.type || 'text', default: p.default === '' || p.default == null ? null : p.default }; }),
          cells: cells.map(function (c) { return { id: c.id || null, kind: c.kind, source: c.source, options: c.options }; }) };
      }
      async function save(force) {
        if (!canEdit || (conflict && !force)) return;
        if (saving) { pending = true; return saving; }
        clearTimeout(timer);
        const sent = cells.slice();
        saving = (async function () {
          drawSave();
          try {
            const r = await api(ctx, '/' + enc(nb.id), { method: 'PUT', body: doc() });
            version = r.version; nb.title = r.title; conflict = null; conflictHost.replaceChildren();
            (r.cells || []).forEach(function (sc, i) {
              const c = sent[i]; if (!c) return;
              c.id = sc.id;
              c.output = sc.output; c.output_at = sc.output_at; c.output_ms = sc.output_ms; c.output_error = sc.output_error;
            });
            dirty = pending;
            K.setTitle(nb.title + ' · ' + ctx.project.name);
          } catch (e) {
            if (e instanceof K.Halt) throw e;
            if (e.status === 409) { conflict = e.details || {}; showConflict(e); }
            else K.toast('Not saved: ' + e.message, 'error');
            throw e;
          } finally {
            saving = null; drawSave();
          }
        })();
        try { await saving; } finally {
          if (pending && !conflict) { pending = false; save().catch(function () { /* shown */ }); }
        }
      }
      function showConflict(e) {
        const load = h('button', { class: 'btn btn-sm', type: 'button', text: 'Load the latest' });
        const mine = h('button', { class: 'btn btn-sm btn-primary', type: 'button', text: 'Save mine over it' });
        load.addEventListener('click', function () { dirty = false; renderNotebook(ctx, el, nb.id); });
        mine.addEventListener('click', function () {
          version = (conflict && conflict.current_version) || version;
          conflict = null; conflictHost.replaceChildren();
          save(true).then(function () { K.toast('Saved your version'); }, function () { /* shown */ });
        });
        mount(conflictHost, h('div', { class: 'notice warn nb-conflict', role: 'alert' },
          h('strong', { text: 'This notebook changed since you opened it' }),
          h('p', { class: 'small', text: (conflict.current_version ? 'Another tab, or someone else, saved version ' + conflict.current_version + '; your edits started from version ' + conflict.your_version + '. ' : 'Another tab, or someone else, saved it first. ') + 'Your changes are kept in this tab until you choose.' }),
          h('div', { class: 'row' }, load, mine)));
        drawSave();
      }
      async function flush() {
        if (!canEdit) return;
        if (saving) { try { await saving; } catch (e) { /* shown */ } }
        if (dirty || cells.some(function (c) { return !c.id; })) await save();
      }

      // ---- parameters
      function drawParams() {
        const rows = params.map(function (p, i) {
          const value = h('input', { type: p.type === 'date' ? 'date' : 'text', class: 'mono', value: values[p.name] != null ? values[p.name] : '', placeholder: p.default != null && p.default !== '' ? p.default : 'Value', 'aria-label': 'Value of ' + p.name + ' for runs in this tab (empty: the default)', inputmode: p.type === 'number' ? 'decimal' : null, maxlength: '10000' });
          value.addEventListener('input', function () { values[p.name] = value.value; K.session.set(valuesKey, JSON.stringify(values)); });
          if (!canEdit) return h('div', { class: 'nb-param' }, h('code', { text: '{{' + p.name + '}}' }), h('span', { class: 'small muted', text: p.type || 'text' }), value);
          const name = h('input', { type: 'text', class: 'mono', value: p.name, maxlength: '63', 'aria-label': 'Parameter name', pattern: '[A-Za-z_][A-Za-z0-9_]*' });
          const type = h('select', { 'aria-label': 'Type of ' + p.name }, PARAM_TYPES.map(function (t) { return h('option', { value: t[0], text: t[1], selected: (p.type || 'text') === t[0] }); }));
          const dflt = h('input', { type: p.type === 'date' ? 'date' : 'text', class: 'mono', value: p.default || '', placeholder: 'Default', 'aria-label': 'Default of ' + p.name, maxlength: '10000' });
          name.addEventListener('change', function () { const v = name.value.trim(); if (!/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(v)) { K.toast('Name parameters with letters, digits and _', 'error'); name.value = p.name; return; } p.name = v; changed(); drawParams(); });
          type.addEventListener('change', function () { p.type = type.value; changed(); drawParams(); });
          dflt.addEventListener('change', function () { p.default = dflt.value; changed(); value.placeholder = dflt.value || 'Value'; });
          const del = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', 'aria-label': 'Remove ' + p.name, title: 'Remove' }, icon('x'));
          del.addEventListener('click', function () { params.splice(i, 1); changed(); drawParams(); });
          return h('div', { class: 'nb-param' }, h('span', { class: 'nb-brace mono', text: '{{' }), name, h('span', { class: 'nb-brace mono', text: '}}' }), type, dflt, h('span', { class: 'small muted', text: 'Run with' }), value, del);
        });
        const addBtn = canEdit ? h('button', { class: 'btn btn-xs', type: 'button', disabled: params.length >= 50 }, icon('plus'), h('span', { text: 'Add parameter' })) : null;
        if (addBtn) addBtn.addEventListener('click', function () {
          let n = 1; while (params.some(function (p) { return p.name === 'param' + n; })) n++;
          params.push({ name: 'param' + n, type: 'text', default: null }); changed(); drawParams();
        });
        mount(paramsHost, h('div', { class: 'row between' }, h('h2', { text: 'Parameters' }), addBtn),
          rows.length ? h('div', { class: 'nb-param-list' }, rows) : h('p', { class: 'small muted', text: canEdit ? 'None yet. Add one, then use it in a query as {{name}}.' : 'This notebook has no parameters.' }),
          h('p', { class: 'small muted', text: 'Values are sent to the database as query parameters, never pasted into the SQL. A {{name}} inside quotes isn’t a parameter: write city = {{city}}, not city = \'{{city}}\'.' }));
      }

      // ---- cells
      function addBar(at) {
        if (!canEdit) return null;
        const kinds = KINDS.filter(function (k) { return k[0] !== 'teradata' || teradataOn; });
        return h('div', { class: 'nb-add', role: 'group', 'aria-label': 'Add a cell' }, kinds.map(function (k) {
          return h('button', { class: 'btn btn-ghost btn-xs', type: 'button', disabled: cells.length >= 200, onclick: function () {
            const c = { key: ++keySeq, id: null, kind: k[0], source: '', options: k[0] === 'analytics' && sessions[0] ? { session_id: sessions[0].id } : {}, output: null, live: null, editing: k[0] === 'markdown' };
            cells.splice(at, 0, c); changed(); drawCells();
            const ta = cellsHost.querySelector('[data-key="' + c.key + '"] textarea'); if (ta) ta.focus();
          } }, icon('plus'), h('span', { text: KIND_NAME[k[0]] }));
        }));
      }
      function drawCells() {
        const kids = [addBar(0)];
        cells.forEach(function (c, i) { kids.push(cellCard(c, i)); kids.push(addBar(i + 1)); });
        if (!cells.length) kids.push(h('div', { class: 'empty small-empty' }, h('p', { class: 'muted', text: canEdit ? 'No cells yet. Add a SQL cell or a note above.' : 'This notebook has no cells yet.' })));
        mount(cellsHost, kids);
      }
      function cellCard(c, i) {
        const card = h('div', { class: 'card flush nb-cell nb-' + c.kind, 'data-key': String(c.key) });
        const outHost = h('div', { class: 'nb-out' });
        const head = h('div', { class: 'nb-cell-head' });
        const label = h('span', { class: 'nb-index small muted mono', text: '[' + (i + 1) + ']' });
        let kindEl;
        if (canEdit) {
          kindEl = h('select', { class: 'nb-kind', 'aria-label': 'Cell type' }, KINDS.filter(function (k) { return k[0] !== 'teradata' || teradataOn || c.kind === 'teradata'; }).map(function (k) { return h('option', { value: k[0], text: k[1], selected: c.kind === k[0] }); }));
          kindEl.addEventListener('change', function () { c.kind = kindEl.value; c.options = {}; c.live = null; c.error = null; c.editing = c.kind === 'markdown'; changed(); drawCells(); });
        } else kindEl = h('span', { class: 'badge plain', text: (KINDS.find(function (k) { return k[0] === c.kind; }) || [0, c.kind])[1] });
        add(head, [label, kindEl]);
        if (RUNNABLE[c.kind]) {
          if (c.kind === 'analytics') {
            const sel = h('select', { class: 'nb-session', 'aria-label': 'Analytics session', disabled: !canEdit },
              h('option', { value: '', text: sessions.length ? 'Latest session' : 'No session yet' }),
              sessions.map(function (s) { return h('option', { value: s.id, text: s.name + (s.state === 'suspended' ? ' (parked)' : ''), selected: c.options.session_id === s.id }); }));
            sel.addEventListener('change', function () { if (sel.value) c.options.session_id = sel.value; else delete c.options.session_id; changed(); });
            add(head, sel);
          }
          if (canEdit) {
            const w = h('input', { type: 'checkbox', checked: !!c.options.writes });
            w.addEventListener('change', function () { if (w.checked) c.options.writes = true; else delete c.options.writes; changed(); });
            add(head, h('label', { class: 'check small nb-writes', title: c.kind === 'sql' ? 'Runs as the project’s owner, like the SQL editor' : 'Allows statements that change data' }, w, h('span', { text: 'Allow changes' })));
          } else if (c.options.writes) add(head, h('span', { class: 'badge warn', text: 'Changes data (editors)' }));
        }
        add(head, h('span', { class: 'grow' }));
        if (RUNNABLE[c.kind]) {
          const runBtn = h('button', { class: 'btn btn-sm nb-run', type: 'button', title: 'Run (Ctrl+Enter)' }, icon('play'), h('span', { text: 'Run' }));
          runBtn.addEventListener('click', function () { runOne(c).catch(function () { /* shown in the cell */ }); });
          add(head, runBtn);
        } else if (canEdit) {
          add(head, h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { c.editing = !c.editing; drawCells(); } }, icon(c.editing ? 'eye' : 'edit'), h('span', { text: c.editing ? 'Preview' : 'Edit' })));
        }
        if (canEdit) {
          add(head, [
            h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Move up', 'aria-label': 'Move cell up', disabled: i === 0, onclick: function () { cells.splice(i - 1, 0, cells.splice(i, 1)[0]); changed(); drawCells(); } }, h('span', { 'aria-hidden': 'true', text: '↑' })),
            h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Move down', 'aria-label': 'Move cell down', disabled: i === cells.length - 1, onclick: function () { cells.splice(i + 1, 0, cells.splice(i, 1)[0]); changed(); drawCells(); } }, h('span', { 'aria-hidden': 'true', text: '↓' })),
            h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Delete cell', 'aria-label': 'Delete cell', onclick: function () { cells.splice(i, 1); changed(); drawCells(); } }, icon('trash'))]);
        }
        add(card, head);
        if (c.kind === 'markdown' && !c.editing) {
          const view = h('div', { class: 'nb-md' }, renderMarkdown(c.source));
          if (canEdit) view.addEventListener('dblclick', function () { c.editing = true; drawCells(); });
          add(card, view);
          return card;
        }
        const ta = h('textarea', { class: 'sql-input mono nb-src', spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off', readOnly: !canEdit,
          rows: String(Math.min(18, Math.max(c.kind === 'markdown' ? 4 : 3, (c.source.match(/\n/g) || []).length + 2))), 'aria-label': 'Cell ' + (i + 1) + ' (' + KIND_NAME[c.kind] + ')',
          placeholder: c.kind === 'markdown' ? '# A heading\nNotes, **bold**, *italic*, `code`, [links](https://example.com)…' : c.kind === 'analytics' ? 'select count(*) from nyc_taxi.trips' : c.kind === 'teradata' ? 'SELECT * FROM DBC.DBCInfoV' : 'select * from public.orders where city = {{city}}' });
        ta.value = c.source;
        ta.addEventListener('input', function () { c.source = ta.value; changed(); });
        ta.addEventListener('keydown', function (e) {
          if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && RUNNABLE[c.kind]) { e.preventDefault(); runOne(c).catch(function () { /* shown */ }); }
          if (e.key === 'Tab' && !e.shiftKey && canEdit) { e.preventDefault(); const s = ta.selectionStart, en = ta.selectionEnd; ta.setRangeText('  ', s, en, 'end'); c.source = ta.value; changed(); }
        });
        add(card, ta);
        if (RUNNABLE[c.kind]) { add(card, outHost); c.outHost = outHost; drawOutput(c); }
        return card;
      }
      function add(el, kid) { K.add(el, kid); }

      function drawOutput(c) {
        const host = c.outHost;
        if (!host) return;
        if (c.running) { mount(host, h('div', { class: 'nb-out-status small muted' }, h('span', { class: 'spinner' }), h('span', { text: ' Running…' }))); return; }
        const err = c.error || (c.live ? null : c.output_error ? { message: c.output_error, saved: true } : null);
        if (err) {
          mount(host, h('div', { class: 'notice danger nb-err', role: 'alert' }, h('strong', { text: err.cancelled ? 'Cancelled' : 'Error' }), h('pre', { class: 'err-pre', text: err.message }),
            err.details && err.details.pg_code ? h('div', { class: 'small muted', text: 'SQLSTATE ' + err.details.pg_code }) : null,
            err.details && err.details.td_code ? h('div', { class: 'small muted', text: 'Teradata error ' + err.details.td_code }) : null,
            err.next_step ? h('div', { class: 'small', text: err.next_step }) : null,
            err.saved && c.output_at ? h('div', { class: 'small muted', text: 'Saved ' + K.fmtAgo(c.output_at) }) : null));
          return;
        }
        const res = c.live || c.output;
        if (!res) { mount(host, h('p', { class: 'small muted nb-out-status', text: 'Not run yet.' })); return; }
        const n = typeof res.row_count === 'number' ? res.row_count : (res.rows || []).length;
        const parts = [];
        if (res.columns && res.columns.length) parts.push(rowsText(n) + (res.truncated ? ' (truncated)' : ''));
        else parts.push((res.command || 'OK') + (typeof res.rowcount === 'number' && res.rowcount >= 0 ? ' · ' + rowsText(res.rowcount) + ' affected' : ''));
        const ms = c.live ? c.live.elapsed_ms : c.output_ms;
        if (ms != null) parts.push(msText(ms));
        if (res.cells_truncated) parts.push('long values cut');
        if (c.live) parts.push(c.live.saved ? 'saved with the notebook' : canEdit && keep.checked ? 'not saved (unsaved edits)' : 'not saved');
        else if (c.output_at) parts.push('results saved ' + K.fmtAgo(c.output_at) + (res.saved_rows != null && res.saved_rows < n ? ' (first ' + res.saved_rows + ' rows kept)' : ''));
        const status = h('div', { class: 'nb-out-status small muted', text: parts.join(' · ') });
        if (!(res.columns && res.columns.length)) { mount(host, status); return; }
        const chart = c.options.chart || 'table';
        const seg = h('div', { class: 'seg nb-seg', role: 'tablist', 'aria-label': 'Show as' }, [['table', 'Table'], ['line', 'Line'], ['bar', 'Bar']].map(function (x) {
          return h('button', { type: 'button', role: 'tab', class: chart === x[0] ? 'active' : null, 'aria-selected': chart === x[0] ? 'true' : 'false', text: x[1], onclick: function () {
            if (x[0] === 'table') { delete c.options.chart; delete c.options.x; delete c.options.y; } else c.options.chart = x[0];
            changed(); drawOutput(c);
          } });
        }));
        const tools = h('div', { class: 'row nb-out-tools' }, seg);
        if (chart !== 'table') {
          ['x', 'y'].forEach(function (axis) {
            const s = h('select', { class: 'nb-axis', 'aria-label': axis === 'x' ? 'X axis column' : 'Value column' }, h('option', { value: '', text: axis === 'x' ? 'X: first column' : 'Y: first number' }),
              res.columns.map(function (col) { return h('option', { value: col, text: (axis === 'x' ? 'X: ' : 'Y: ') + col, selected: c.options[axis] === col }); }));
            s.addEventListener('change', function () { if (s.value) c.options[axis] = s.value; else delete c.options[axis]; changed(); drawOutput(c); });
            add(tools, s);
          });
        }
        add(tools, h('span', { class: 'grow' }));
        if (canEdit && (c.kind === 'sql' || c.kind === 'analytics')) {
          add(tools, h('button', { class: 'btn btn-xs', type: 'button', title: 'A dashboard with this query as its widget', onclick: function (e) { toDashboard(c, e.currentTarget); } }, icon('grid'), h('span', { text: 'Add to dashboard' })));
        }
        const body = chart === 'table' ? K.resultGrid(res) : K.widgetBody({ chart: chart, x: c.options.x || null, y: c.options.y || null, title: nb.title, options: {}, result: res });
        mount(host, status, tools, h('div', { class: 'nb-out-body' + (chart === 'table' ? '' : ' nb-chart') }, body));
      }

      // ---- running
      function setRunning(on, text) {
        runAllBtn.disabled = !!on; cancelBtn.hidden = !on; progress.textContent = text || '';
        Array.prototype.forEach.call(cellsHost.querySelectorAll('.nb-run'), function (b) { b.disabled = !!on; });
      }
      async function runOne(c, inAll) {
        if (!(c.source || '').trim()) { c.error = { message: 'The cell is empty.', next_step: 'Write a query first.' }; c.live = null; drawOutput(c); throw new Error('empty'); }
        const mine = inAll ? running : (running = { cancelled: false, ctl: null });
        if (!inAll) setRunning(true, 'Running…');
        try {
          if (canEdit) { try { await flush(); } catch (e) { if (!conflict) throw e; } }
          if (!c.id) throw Object.assign(new Error('Save the notebook before running this cell.'), { next_step: 'Resolve the conflict above first.' });
          c.running = true; c.error = null; drawOutput(c);
          const body = { params: currentValues() };
          if (!canEdit || conflict) { body.source = c.source; body.kind = c.kind; body.options = c.options; }
          let r, tries = 0;
          for (;;) {
            if (mine.cancelled) throw { cancelled: true, message: 'Cancelled before it ran.' };
            mine.ctl = window.AbortController ? new AbortController() : null;
            try { r = await api(ctx, '/' + enc(nb.id) + '/cells/' + enc(c.id) + ':run', { method: 'POST', body: body, signal: mine.ctl ? mine.ctl.signal : undefined }); break; }
            catch (e) {
              if (mine.cancelled) throw { cancelled: true, message: 'Cancelled. A query already sent to the database still finishes there, within its time limit.' };
              // A parked analytics session (or a database waking up) answers 503: wait and retry.
              if (e.status === 503 && tries < 6) { tries++; progress.textContent = 'Waiting for ' + (c.kind === 'analytics' ? 'the analytics session' : 'the database') + ' to wake…'; await sleep(Math.min(Math.max(e.retryAfter || 2, 1), 5) * 1000); continue; }
              throw e;
            }
          }
          c.live = r; c.error = null;
          if (r.saved) { c.output = null; c.output_at = r.saved_at; c.output_error = null; }
          return r;
        } catch (e) {
          if (e instanceof K.Halt) throw e;
          c.error = e && e.cancelled ? e : { message: (e && e.message) || String(e), next_step: e && e.next_step, details: e && e.details };
          c.live = null;
          throw e;
        } finally {
          c.running = false;
          if (el.isConnected) drawOutput(c);
          if (!inAll) { running = null; setRunning(false); }
        }
      }
      function currentValues() {
        const out = {};
        params.forEach(function (p) { if (values[p.name] != null && values[p.name] !== '') out[p.name] = values[p.name]; });
        return out;
      }
      async function runAll() {
        const todo = cells.filter(function (c) { return RUNNABLE[c.kind]; });
        if (!todo.length) { K.toast('No cells to run: add a SQL cell first', 'error'); return; }
        running = { cancelled: false, ctl: null };
        setRunning(true, 'Running 1 of ' + todo.length + '…');
        let done = 0;
        try {
          for (const c of todo) {
            if (running.cancelled) break;
            progress.textContent = 'Running ' + (done + 1) + ' of ' + todo.length + '…';
            try { await runOne(c, true); done++; }
            catch (e) {
              if (e instanceof K.Halt) throw e;
              if (!(e && e.cancelled)) {
                const at = cells.indexOf(c) + 1;
                K.toast('Stopped at cell ' + at + ': ' + ((e && e.message) || 'it failed'), 'error');
                const card = cellsHost.querySelector('[data-key="' + c.key + '"]'); if (card && card.scrollIntoView) card.scrollIntoView({ block: 'center', behavior: 'smooth' });
              }
              break;
            }
          }
          if (done === todo.length) K.toast('Ran ' + done + ' cell' + (done === 1 ? '' : 's'));
        } finally { running = null; setRunning(false); }
      }
      function cancel() {
        if (!running) return;
        running.cancelled = true;
        if (running.ctl) try { running.ctl.abort(); } catch (e) { /* already done */ }
        progress.textContent = 'Cancelled';
      }

      // ---- the rest
      async function clearOutputs() {
        const ok = await K.confirmBox({ title: 'Clear every saved result?', message: 'The results saved with this notebook are removed for everyone. The cells stay.', confirmText: 'Clear outputs', danger: true });
        if (!ok) return;
        try {
          const r = await api(ctx, '/' + enc(nb.id) + ':clear-outputs', { method: 'POST' });
          const byId = {}; (r.cells || []).forEach(function (x) { byId[x.id] = x; });
          cells.forEach(function (c) { c.output = null; c.output_at = null; c.output_error = null; c.output_ms = null; c.live = null; c.error = null; });
          drawCells(); K.toast('Saved results cleared');
        } catch (e) { if (e instanceof K.Halt) throw e; K.toast(e.message, 'error'); }
      }
      async function exportAs(fmt) {
        try {
          await flush().catch(function () { /* export what is saved */ });
          const res = await api(ctx, '/' + enc(nb.id) + '/export?format=' + fmt, { raw: true });
          const blob = await res.blob();
          const m = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') || '');
          download(m ? m[1] : 'notebook.' + fmt, blob);
        } catch (e) { if (e instanceof K.Halt) throw e; K.toast(e.message, 'error'); }
      }
      async function toDashboard(c, btn) {
        const ps = names(c.source);
        if (ps.length) { K.toast('Dashboards don’t take parameters: replace {{' + ps[0] + '}} with a value in a copy of this query first', 'error'); return; }
        const i = cells.indexOf(c) + 1;
        btn.dataset.busy = 'Adding…';
        await K.busy(btn, async function () {
          const body = { title: (nb.title + ' · cell ' + i).slice(0, 200), query: c.source, source: c.kind === 'analytics' ? 'analytics' : 'postgres',
            chart: c.options.chart || 'auto', x: c.options.x || null, y: c.options.y || null };
          if (c.kind === 'analytics') body.session_id = c.options.session_id || (sessions[0] && sessions[0].id) || null;
          const d = await K.cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/dashboards:from-query', { method: 'POST', body: body });
          K.toast('Dashboard “' + d.title + '” created');
          K.go(ctx.base + '/dashboards?d=' + enc(d.id));
        });
      }
    }

    async function render(ctx, el) {
      const id = new URLSearchParams(location.search).get('n');
      if (id) return renderNotebook(ctx, el, id);
      return renderList(ctx, el);
    }

    return { render: render, renderList: renderList, renderNotebook: renderNotebook, renderMarkdown: renderMarkdown };
  };
  window.StrataNotebooks.markdown = { parse: parse, inline: inline, safeHref: safeHref };
})();
