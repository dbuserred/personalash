/* Strata dashboard: a vanilla single-page app over /strata/v1, /v1 and /p/{project}.
   Every piece of untrusted data reaches the DOM through textContent (via h()), never innerHTML. */
(function () {
  'use strict';

  // ---------------------------------------------------------------- DOM helpers
  function h(tag, props) {
    const el = document.createElement(tag);
    if (props) {
      for (const k of Object.keys(props)) {
        const v = props[k];
        if (v == null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = String(v);
        else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
        else if (k === 'dataset') Object.assign(el.dataset, v);
        else if (k.slice(0, 2) === 'on' && typeof v === 'function') el.addEventListener(k.slice(2), v);
        else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'selected' || k === 'hidden' || k === 'readOnly' || k === 'multiple') el[k] = v;
        else if (k === 'innerHTML') throw new Error('innerHTML is not allowed');
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    for (let i = 2; i < arguments.length; i++) add(el, arguments[i]);
    return el;
  }
  function add(el, kid) {
    if (kid == null || kid === false) return;
    if (Array.isArray(kid)) { kid.forEach(function (k) { add(el, k); }); return; }
    el.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  function mount(el) { const kids = Array.prototype.slice.call(arguments, 1); el.replaceChildren(); add(el, kids); return el; }

  // Static, trusted SVG icons (constants only: never built from data).
  const ICONS = {
    home: '<path d="M4 11 12 4l8 7v8.5a1 1 0 0 1-1 1h-4.5v-6h-5v6H5a1 1 0 0 1-1-1z"/>',
    table: '<rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="M3.5 9.5h17M3.5 14.5h17M9.5 9.5v10"/>',
    sql: '<path d="m7 8-4 4 4 4M17 8l4 4-4 4M14 5l-4 14"/>',
    users: '<circle cx="9" cy="8.5" r="3.5"/><path d="M2.5 19.5c.6-3.3 3.2-5 6.5-5s5.9 1.7 6.5 5M16 5.2a3.5 3.5 0 0 1 0 6.6M18 14.8c2 .7 3.2 2.3 3.5 4.7"/>',
    storage: '<path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>',
    docs: '<path d="M6 3.5h8.5L19 8v12.5H6z"/><path d="M14 3.5V8h5M9 12.5h7M9 16h7"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M12 2.8v2.6M12 18.6v2.6M21.2 12h-2.6M5.4 12H2.8M18.5 5.5l-1.8 1.8M7.3 16.7l-1.8 1.8M18.5 18.5l-1.8-1.8M7.3 7.3 5.5 5.5"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    refresh: '<path d="M20 11a8 8 0 0 0-14.3-4.9L4 8M4 13a8 8 0 0 0 14.3 4.9L20 16M4 4v4h4M20 20v-4h-4"/>',
    copy: '<rect x="8.5" y="8.5" width="12" height="12" rx="2"/><path d="M15.5 8.5V5.5a2 2 0 0 0-2-2h-8a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h3"/>',
    trash: '<path d="M4.5 6.5h15M9.5 6.5V4.5h5v2M6.5 6.5l1 13h9l1-13"/>',
    edit: '<path d="M4.5 19.5h4l10-10-4-4-10 10zM13.5 6.5l4 4"/>',
    eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
    lock: '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5v-3a4 4 0 0 1 8 0v3"/>',
    unlock: '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5v-3a4 4 0 0 1 7.6-1.7"/>',
    key: '<circle cx="8" cy="12" r="3.5"/><path d="M11.5 12h9M17.5 12v3M20.5 12v2"/>',
    download: '<path d="M12 4v11M7 10.5l5 5 5-5M4.5 19.5h15"/>',
    upload: '<path d="M12 15.5V4.5M7 9l5-5 5 5M4.5 19.5h15"/>',
    link: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3A4 4 0 0 0 13 5.3l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3A4 4 0 0 0 11 18.7l1-1"/>',
    chevron: '<path d="m7 10 5 5 5-5"/>',
    check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
    x: '<path d="M6 6l12 12M18 6 6 18"/>',
    play: '<path d="M7 5v14l12-7z"/>',
    menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
    bolt: '<path d="M13 3 5 13.5h6L10 21l8-10.5h-6z"/>',
    pause: '<path d="M8.5 5v14M15.5 5v14"/>',
    ext: '<path d="M13.5 4.5h6v6M19.5 4.5l-9 9M17.5 13.5v6h-13v-13h6"/>',
    folder: '<path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>',
    file: '<path d="M6 3.5h8.5L19 8v12.5H6z"/><path d="M14 3.5V8h5"/>',
    mail: '<rect x="3.5" y="5.5" width="17" height="13" rx="2"/><path d="m4 7 8 6 8-6"/>',
    globe: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.5 2.6 3.5 5.4 3.5 8.5s-1 5.9-3.5 8.5c-2.5-2.6-3.5-5.4-3.5-8.5s1-5.9 3.5-8.5z"/>',
    sparkle: '<path d="M11 3.5 12.8 9 18.5 11l-5.7 2-1.8 5.5L9.2 13 3.5 11l5.7-2z"/><path d="M18.5 3.5v4M16.5 5.5h4M18 16.5v3M16.5 18h3"/>',
    agent: '<rect x="4.5" y="7.5" width="15" height="12" rx="3"/><path d="M12 7.5v-3M9.5 12.5v1.5M14.5 12.5v1.5M2.5 12.5v3M21.5 12.5v3"/><circle cx="12" cy="3.8" r=".6"/>',
    send: '<path d="M4 12h15M13 6l6 6-6 6"/>',
    branch: '<circle cx="6.5" cy="5.5" r="2"/><circle cx="6.5" cy="18.5" r="2"/><circle cx="17.5" cy="7.5" r="2"/><path d="M6.5 7.5v9M17.5 9.5c0 4.5-5.5 3.5-9.6 7.3"/>',
    backup: '<path d="M3.8 12.5A8.3 8.3 0 1 0 6.3 6.3L3.8 8.8"/><path d="M3.8 4.3v4.5h4.5M12 7.8V12l3 2"/>',
    chart: '<path d="M4 20h16M7 16.5V12M12 16.5V7M17 16.5v-6.5"/>',
    engine: '<rect x="6.5" y="6.5" width="11" height="11" rx="2"/><path d="M9.5 3.5v3M14.5 3.5v3M9.5 17.5v3M14.5 17.5v3M3.5 9.5h3M3.5 14.5h3M17.5 9.5h3M17.5 14.5h3"/><rect x="10" y="10" width="4" height="4" rx=".5"/>',
    clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
    list: '<path d="M9 6.5h11M9 12h11M9 17.5h11M4.5 6.5h.01M4.5 12h.01M4.5 17.5h.01"/>',
    gauge: '<path d="M4 19.5h16M6.5 16l3.5-5 3.5 3 4.5-7"/>',
    bell: '<path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 2h-15zM10 20.5a2 2 0 0 0 4 0"/>',
    ops: '<path d="M3.5 12h4l2.5-6 4 12 2.5-6h4"/>',
    github: '<path d="M9 19c-4.3 1.4-4.3-2.5-6-3M15 21v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V21"/>',
    terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="m7 9.5 3 2.5-3 2.5M12.5 15H17"/>',
    vercel: '<path d="M12 4.5 20.5 19h-17z"/>',
    cloud: '<path d="M7 18.5h10.5a4 4 0 0 0 .6-7.95A6 6 0 0 0 6.6 9.1 4.75 4.75 0 0 0 7 18.5z"/>',
    database: '<ellipse cx="12" cy="6" rx="7.5" ry="2.8"/><path d="M4.5 6v12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V6M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8"/>',
    pipe: '<circle cx="5.5" cy="12" r="2.5"/><circle cx="18.5" cy="6" r="2.5"/><circle cx="18.5" cy="18" r="2.5"/><path d="M8 12h3.5c1.5 0 2-1 2.5-2.2L15 7.6M11.5 12c1.5 0 2 1 2.5 2.2l1 2.2"/>',
    flow: '<rect x="2.5" y="4" width="6" height="5" rx="1.2"/><rect x="2.5" y="15" width="6" height="5" rx="1.2"/><rect x="15.5" y="9.5" width="6" height="5" rx="1.2"/><path d="M8.5 6.5h2.5a2 2 0 0 1 2 2V10a2 2 0 0 0 2 2h.5M8.5 17.5h2.5a2 2 0 0 0 2-2V14a2 2 0 0 1 2-2"/>',
    grid: '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="4" rx="1.5"/><rect x="13.5" y="10.5" width="7" height="10" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/>'
  };
  function icon(name, cls) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.8');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('class', 'ic' + (cls ? ' ' + cls : ''));
    // nosemgrep: insecure-document-method, insecure-innerhtml -- constant SVG markup from the ICONS table above, looked up by a name the code passes
    svg.innerHTML = ICONS[name] || ''; // constant markup from ICONS only
    return svg;
  }
  function logoMark() {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 32 32');
    svg.setAttribute('aria-hidden', 'true');
    svg.innerHTML = '<rect class="l3" x="2" y="20" width="21" height="7" rx="2"/><rect class="l2" x="6" y="12.5" width="21" height="7" rx="2"/><rect class="l1" x="10" y="5" width="20" height="7" rx="2"/>';
    return svg;
  }
  function logo(href) { return h('a', { class: 'logo', href: href || '/dashboard', 'aria-label': 'Strata dashboard' }, logoMark(), h('span', { class: 'logo-word', text: 'Strata' })); }

  // ---------------------------------------------------------------- small utils
  const sleep = function (ms) { return new Promise(function (r) { setTimeout(r, ms); }); };
  const enc = encodeURIComponent;
  function encPath(p) { return String(p).split('/').map(enc).join('/'); }
  function cap(s) { s = String(s || ''); return s ? s.charAt(0).toUpperCase() + s.slice(1) : s; }
  function parseDate(s) {
    if (!s) return null;
    const d = new Date(String(s).replace(' ', 'T').replace(/(\.\d{3})\d+/, '$1'));
    return isNaN(d) ? null : d;
  }
  function fmtDate(s, withTime) {
    const d = parseDate(s);
    if (!d) return s ? String(s) : '—';
    return withTime ? d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
      : d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
  }
  function fmtAgo(s) {
    const d = parseDate(s); if (!d) return 'Never';
    const sec = Math.round((Date.now() - d.getTime()) / 1000);
    if (sec < 45) return 'just now';
    if (sec < 3600) return Math.round(sec / 60) + ' min ago';
    if (sec < 86400) return Math.round(sec / 3600) + ' h ago';
    if (sec < 86400 * 30) return Math.round(sec / 86400) + ' d ago';
    return fmtDate(s);
  }
  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    const u = ['KB', 'MB', 'GB', 'TB']; let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return (n < 10 ? n.toFixed(1) : Math.round(n)) + ' ' + u[i];
  }
  function cellText(v) {
    if (v === null || v === undefined) return null;
    if (typeof v === 'object') return JSON.stringify(v);
    return String(v);
  }
  function slugify(s) {
    return String(s || '').toLowerCase().normalize('NFKD').replace(/[̀-ͯ]/g, '')
      .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 63).replace(/-+$/g, '');
  }
  const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;
  function qi(name) { return '"' + String(name).replace(/"/g, '""') + '"'; }
  function shq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }
  function store(kind) {
    return {
      get: function (k) { try { return window[kind].getItem(k); } catch (e) { return null; } },
      set: function (k, v) { try { window[kind].setItem(k, v); } catch (e) { /* storage unavailable */ } },
      del: function (k) { try { window[kind].removeItem(k); } catch (e) { /* storage unavailable */ } },
      json: function (k) { try { return JSON.parse(window[kind].getItem(k) || 'null'); } catch (e) { return null; } }
    };
  }
  const local = store('localStorage');
  const session = store('sessionStorage');

  // ---------------------------------------------------------------- toasts, modals, banners
  const toastHost = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' });
  function toast(msg, kind) {
    const t = h('div', { class: 'toast ' + (kind || 'ok') }, icon(kind === 'error' ? 'x' : 'check'), h('span', { text: msg }));
    toastHost.appendChild(t);
    while (toastHost.children.length > 3) toastHost.firstChild.remove();
    setTimeout(function () { t.classList.add('out'); setTimeout(function () { t.remove(); }, 300); }, kind === 'error' ? 6000 : 3200);
  }
  const wakeBanner = h('div', { class: 'wake-banner', hidden: true, role: 'status' }, h('span', { class: 'spinner' }), h('span', { text: 'Waking up your database…' }));
  let wakeCount = 0;
  function waking(on) { wakeCount = Math.max(0, wakeCount + (on ? 1 : -1)); wakeBanner.hidden = wakeCount === 0; }

  function modal(opts) {
    const prev = document.activeElement;
    const closeBtn = h('button', { class: 'btn btn-ghost btn-sm icon-btn', type: 'button', 'aria-label': 'Close' }, icon('x'));
    const box = h('div', { class: 'modal' + (opts.wide ? ' wide' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': opts.title },
      h('div', { class: 'modal-head' }, h('h2', { text: opts.title }), closeBtn),
      h('div', { class: 'modal-body' }, opts.body),
      opts.foot ? h('div', { class: 'modal-foot' }, opts.foot) : null);
    const overlay = h('div', { class: 'overlay' }, box);
    let closed = false;
    function close() {
      if (closed) return; closed = true;
      overlay.remove(); document.removeEventListener('keydown', onKey);
      document.body.classList.toggle('modal-open', !!document.querySelector('.overlay'));
      if (opts.onClose) opts.onClose();
      if (prev && prev.focus && prev.isConnected) prev.focus();
    }
    function onKey(e) { if (e.key === 'Escape') close(); }
    closeBtn.addEventListener('click', close);
    overlay.addEventListener('mousedown', function (e) { if (e.target === overlay) close(); });
    document.addEventListener('keydown', onKey);
    document.body.appendChild(overlay);
    document.body.classList.add('modal-open');
    setTimeout(function () {
      const f = box.querySelector('[autofocus]') || box.querySelector('.modal-body input, .modal-body select, .modal-body textarea') || box.querySelector('.modal-foot .btn-primary, .modal-foot .btn-danger');
      if (f) f.focus();
    }, 0);
    return { close: close, box: box };
  }

  function confirmBox(o) {
    return new Promise(function (resolve) {
      let ok = false;
      const input = o.requireText ? h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Type to confirm' }) : null;
      const go = h('button', { class: 'btn ' + (o.danger ? 'btn-danger' : 'btn-primary'), type: 'button', text: o.confirmText || 'Confirm', disabled: !!o.requireText });
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
      const body = h('div', { class: 'stack' },
        o.message ? (o.message instanceof Node ? o.message : h('p', { text: o.message })) : null,
        input ? h('div', { class: 'field' }, h('label', null, 'Type ', h('code', { text: o.requireText }), ' to confirm'), input) : null);
      const m = modal({ title: o.title, body: body, foot: [cancel, go], onClose: function () { resolve(ok); } });
      if (input) {
        input.addEventListener('input', function () { go.disabled = input.value !== o.requireText; });
        input.addEventListener('keydown', function (e) { if (e.key === 'Enter' && !go.disabled) go.click(); });
        setTimeout(function () { input.focus(); }, 0);
      }
      cancel.addEventListener('click', function () { m.close(); });
      go.addEventListener('click', function () { ok = true; m.close(); });
    });
  }

  // Run an async action from a button: disable it, show a spinner, report errors.
  async function busy(btn, fn, errorHost) {
    if (btn.disabled) return;
    const kids = Array.prototype.slice.call(btn.childNodes);
    btn.disabled = true;
    btn.replaceChildren(h('span', { class: 'spinner' }), h('span', { text: btn.dataset.busy || btn.textContent }));
    if (errorHost) errorHost.replaceChildren();
    try { return await fn(); }
    catch (e) {
      if (e instanceof Halt) return;
      if (errorHost) mount(errorHost, errorBox(e)); else toast(errText(e), 'error');
    } finally {
      if (btn.isConnected) { btn.replaceChildren.apply(btn, kids); btn.disabled = false; }
    }
  }

  function errText(e) { return cap(e && e.message ? e.message : String(e)); }
  // The email banner on pages that send mail, from the server's mail mode (control_plane/mail.py):
// none = no relay (a warning), capture = caught for testing (an info note), delivered = nothing.
function mailNotice(mode) {
  if (mode === 'capture') {
    return h('div', { class: 'notice info mb' }, h('strong', { text: 'Email is captured for testing (not delivered)' }),
      h('p', { class: 'small', text: 'This server sends every email to a test inbox only its administrator can open, never to the recipient. Confirmation links are also shown in the API reply here.' }));
  }
  if (mode === 'none') {
    return h('div', { class: 'notice warn mb' }, h('strong', { text: "This server can't send email yet" }),
      h('p', { class: 'small', text: 'With no mail relay configured, confirmation links are only shown in the API reply in demo mode. Ask your administrator to set up outbound mail before relying on this.' }));
  }
  return null;
}

function errorBox(e, title) {
    const next = e && e.next_step;
    return h('div', { class: 'notice danger', role: 'alert' },
      h('strong', { text: title || errText(e) }),
      title ? h('p', { text: errText(e) }) : null,
      next ? h('p', { class: 'small', text: next }) : null);
  }
  function loading(text) { return h('div', { class: 'loading' }, h('span', { class: 'spinner' }), h('span', { text: text || 'Loading…' })); }
  // Passkeys, phone sign-in and enterprise SSO (auth-methods.js, loaded before this file).
  let axModule = null;
  function AX() {
    if (!axModule && window.StrataAuthMethods) {
      axModule = window.StrataAuthMethods({ h: h, mount: mount, icon: icon, cp: cp, acct: acct, request: request, busy: busy, toast: toast, modal: modal,
        confirmBox: confirmBox, errorBox: errorBox, loading: loading, copyBtn: copyBtn, codeBlock: codeBlock, fmtDate: fmtDate, fmtAgo: fmtAgo,
        setSession: setSession, go: go, enc: enc, pwField: pwField, Halt: Halt });
    }
    return axModule;
  }

  // The Vercel integration (vercel.js, loaded before this file).
  let vxModule = null;
  function VX() {
    if (!vxModule && window.StrataVercel) {
      vxModule = window.StrataVercel({ h: h, mount: mount, icon: icon, enc: enc, cap: cap, cp: cp, acct: acct, busy: busy, toast: toast,
        modal: modal, confirmBox: confirmBox, errorBox: errorBox, loading: loading, fmtDate: fmtDate, fmtAgo: fmtAgo, sleep: sleep,
        local: local, S: S, ApiError: ApiError, Halt: Halt, setTitle: setTitle, authLayout: authLayout, alive: alive, go: go });
    }
    return vxModule;
  }

  // Functions: AWS Lambda in the project's own AWS account (functions.js, loaded before this file).
  let fnModule = null;
  function FNS() {
    if (!fnModule && window.StrataFunctions) {
      fnModule = window.StrataFunctions({ h: h, mount: mount, icon: icon, cp: cp, busy: busy, toast: toast, confirmBox: confirmBox,
        errorBox: errorBox, loading: loading, copyBtn: copyBtn, codeBlock: codeBlock, fmtAgo: fmtAgo, enc: enc, Halt: Halt,
        sleep: sleep, local: local });
    }
    return fnModule;
  }

  // The Database pages (database.js, loaded before this file).
  let dbModule = null;
  function DBM() {
    if (!dbModule && window.StrataDatabase) {
      dbModule = window.StrataDatabase({ h: h, mount: mount, icon: icon, cp: cp, busy: busy, toast: toast, modal: modal, confirmBox: confirmBox,
        errorBox: errorBox, loading: loading, copyBtn: copyBtn, codeBlock: codeBlock, fmtDate: fmtDate, fmtAgo: fmtAgo, fmtBytes: fmtBytes,
        enc: enc, go: go, local: local, session: session, Halt: Halt, hasTab: function (k) { return !!TAB_FN[k]; } });
    }
    return dbModule;
  }

  // Cache: Strata Cache, the project's Redis-compatible cache (cache.js, loaded before this file).
  let cacheModule = null;
  function CACHEX() {
    if (!cacheModule && window.StrataCache) {
      cacheModule = window.StrataCache({ h: h, mount: mount, icon: icon, cp: cp, dp: dp, busy: busy, toast: toast, modal: modal,
        confirmBox: confirmBox, errorBox: errorBox, loading: loading, copyBtn: copyBtn, codeBlock: codeBlock, fmtAgo: fmtAgo,
        fmtBytes: fmtBytes, enc: enc, Halt: Halt, trackOp: trackOp, session: session });
    }
    return cacheModule;
  }

  // Organization, Access: IAM policies, guardrails, trust bindings, the simulator (iam.js).
  let iamModule = null;
  function IAMX() {
    if (!iamModule && window.StrataIam) {
      iamModule = window.StrataIam({ h: h, mount: mount, icon: icon, cp: cp, busy: busy, toast: toast, modal: modal, confirmBox: confirmBox,
        errorBox: errorBox, loading: loading, codeBlock: codeBlock, fmtAgo: fmtAgo, enc: enc, Halt: Halt });
    }
    return iamModule;
  }

  function copyText(text, label) {
    const done = function () { toast((label || 'Value') + ' copied to clipboard'); };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text) ? done() : toast('Copy failed: select the text and copy it manually', 'error'); });
    } else if (fallbackCopy(text)) done(); else toast('Copy failed: select the text and copy it manually', 'error');
  }
  function fallbackCopy(text) {
    const ta = h('textarea', { style: { position: 'fixed', top: '-1000px', opacity: '0' } });
    ta.value = text; document.body.appendChild(ta); ta.select();
    let ok = false; try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    ta.remove(); return ok;
  }
  function copyBtn(getText, label, cls) {
    return h('button', { class: 'btn btn-sm ' + (cls || ''), type: 'button', title: 'Copy', onclick: function () { copyText(typeof getText === 'function' ? getText() : getText, label); } }, icon('copy'), h('span', { text: 'Copy' }));
  }
  function codeBlock(text, label) {
    return h('div', { class: 'code' }, h('pre', null, h('code', { text: text })), copyBtn(text, label || 'Snippet', 'copy btn-xs'));
  }

  // ---------------------------------------------------------------- API layer
  function ApiError(status, body, headers) {
    const err = (body && typeof body === 'object' && body.error) || {};
    let message = err.message;
    if (!message && body && Array.isArray(body.detail)) message = body.detail.map(function (d) { return (d.loc ? d.loc.slice(-1)[0] + ': ' : '') + d.msg; }).join('; ');
    if (!message && body && typeof body.detail === 'string') message = body.detail;
    if (!message) message = status === 0 ? "Couldn't reach the server" : 'Request failed (' + status + ')';
    this.name = 'ApiError';
    this.message = message;
    this.status = status;
    this.code = err.code || null;
    this.next_step = err.next_step || (status === 0 ? 'Check your connection and try again.' : null);
    this.details = err.details || {};
    this.body = body;
    const ra = headers && headers.get && headers.get('Retry-After');
    this.retryAfter = ra ? Number(ra) : (err.retry_after || null);
  }
  ApiError.prototype = Object.create(Error.prototype);
  function Halt() { this.name = 'Halt'; }
  Halt.prototype = Object.create(Error.prototype);

  async function request(path, o) {
    o = o || {};
    const headers = Object.assign({}, o.headers || {});
    if (o.token) headers.Authorization = 'Bearer ' + o.token;
    const init = { method: o.method || 'GET', headers: headers, credentials: 'same-origin' };
    if (o.signal) init.signal = o.signal; // a notebook's Cancel stops waiting for the answer
    if (o.body !== undefined) {
      if (o.body instanceof Blob || o.body instanceof ArrayBuffer) init.body = o.body;
      else { init.body = JSON.stringify(o.body); headers['Content-Type'] = 'application/json'; }
    }
    let res;
    try { res = await fetch(path, init); }
    catch (e) { throw new ApiError(0, null); }
    if (!res.ok) {
      let body = null;
      try { const t = await res.text(); body = t ? JSON.parse(t) : null; } catch (e) { body = null; }
      throw new ApiError(res.status, body, res.headers);
    }
    if (o.raw) return res;
    if (res.status === 204) return null;
    const text = await res.text();
    if (!text) return null;
    try { return o.exact ? exactRows(text) : JSON.parse(text); } catch (e) { return text; }
  }
  // A REST answer's rows ([{column: value}, ...]) with every integer column value JavaScript can't
  // hold exactly (a bigint beyond 2^53) kept as its text: JSON.parse would round 9007199254740993
  // to ...992, and the table editor's ?id=eq. filter would then edit or delete another row. Only
  // a row's own values (depth 2) change; numbers inside a json column's document stay numbers.
  function exactRows(text) {
    if (!/\d{16}/.test(text)) return JSON.parse(text);
    let out = '', last = 0, depth = 0, i = 0;
    const n = text.length;
    while (i < n) {
      const ch = text.charCodeAt(i);
      if (ch === 34) { // a string: skip it, escapes included
        i++;
        while (i < n && text.charCodeAt(i) !== 34) i += text.charCodeAt(i) === 92 ? 2 : 1;
        i++;
      } else if (ch === 123 || ch === 91) { depth++; i++; }
      else if (ch === 125 || ch === 93) { depth--; i++; }
      else if (ch === 45 || (ch >= 48 && ch <= 57)) {
        let j = i + 1;
        while (j < n && /[0-9.eE+-]/.test(text[j])) j++;
        const num = text.slice(i, j);
        if (depth === 2 && /^-?\d+$/.test(num) && !Number.isSafeInteger(Number(num))) {
          out += text.slice(last, i) + '"' + num + '"';
          last = j;
        }
        i = j;
      } else i++;
    }
    return JSON.parse(out + text.slice(last));
  }

  // Account (Strata session).
  const S = { token: local.get('strata.session'), me: null };
  function setSession(tok, account) {
    S.token = tok; S.me = account || null;
    if (tok) local.set('strata.session', tok); else local.del('strata.session');
  }
  function clearAll() {
    setSession(null);
    try { Object.keys(sessionStorage).forEach(function (k) { if (k.indexOf('strata.') === 0) sessionStorage.removeItem(k); }); } catch (e) { /* ignore */ }
    keyCache.clear(); projCache.clear(); aiConvos.clear();
  }
  function signedOut(msg) {
    clearAll();
    if (msg) session.set('strata.flash', msg);
    const here = location.pathname + location.search;
    const next = /^\/dashboard\/(org|new-org)/.test(location.pathname) ? '?next=' + enc(here) : '';
    go('/dashboard/sign-in' + next, true);
  }
  async function acct(path, o) {
    o = o || {};
    try { return await request('/strata/v1' + path, Object.assign({}, o, { token: S.token })); }
    catch (e) {
      if (e.status === 401 && !o.public) { signedOut('Your session has ended. Sign in again to continue.'); throw new Halt(); }
      throw e;
    }
  }
  async function loadMe(force) {
    if (!S.token) { signedOut(); throw new Halt(); }
    if (!S.me || force) S.me = await acct('/me');
    return S.me;
  }

  // Organization tokens: one per org, cached in sessionStorage, refreshed before expiry or on 401.
  const tokenInflight = new Map();
  async function orgToken(orgId, force) {
    const key = 'strata.orgtoken.' + orgId;
    const t = session.json(key);
    if (!force && t && t.exp - Date.now() > 120000) return t;
    if (tokenInflight.has(orgId)) return tokenInflight.get(orgId);
    const p = (async function () {
      let r;
      try { r = await acct('/orgs/' + enc(orgId) + '/token', { method: 'POST' }); }
      catch (e) {
        // The organization requires two-factor authentication and this account hasn't turned it
        // on (or just turned it off): show the enrol screen instead of an error.
        if (e.status === 403 && e.details && e.details.mfa_enrollment_required) { S.me = null; setTimeout(render, 0); throw new Halt(); }
        throw e;
      }
      const v = { token: r.token, exp: Date.now() + (r.expires_in_s || 3600) * 1000, workspace_id: r.workspace_id, tenant_id: r.tenant_id };
      session.set(key, JSON.stringify(v));
      return v;
    })();
    tokenInflight.set(orgId, p);
    try { return await p; } finally { tokenInflight.delete(orgId); }
  }
  async function cp(orgId, path, o) {
    o = o || {};
    let t = await orgToken(orgId);
    try { return await request(path, Object.assign({}, o, { token: t.token })); }
    catch (e) {
      if (e.status !== 401) throw e;
      t = await orgToken(orgId, true);
      return await request(path, Object.assign({}, o, { token: t.token }));
    }
  }

  // Project API keys (memory only) and data-plane calls with the service key.
  const keyCache = new Map();
  async function projectApi(ctx, force) {
    if (!force && keyCache.has(ctx.pid)) return keyCache.get(ctx.pid);
    const a = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/api');
    setKeys(ctx.pid, a);
    return keyCache.get(ctx.pid);
  }
  function setKeys(pid, a) {
    let path;
    try { path = new URL(a.url, location.origin).pathname.replace(/\/+$/, ''); } catch (e) { path = '/p/' + pid; }
    keyCache.set(pid, Object.assign({}, a, { path: path }));
  }
  async function dp(ctx, path, o) {
    o = o || {};
    let api = await projectApi(ctx);
    const deadline = Date.now() + 30000;
    let reauthed = false, woke = false;
    try {
      for (;;) {
        try {
          const headers = Object.assign({ apikey: api.service_role_key }, o.headers || {});
          return await request(api.path + path, Object.assign({}, o, { headers: headers }));
        } catch (e) {
          if (e.status === 503 && Date.now() < deadline) {
            if (!woke) { woke = true; waking(true); }
            await sleep(Math.min(Math.max(e.retryAfter || 2, 1), 5) * 1000);
            continue;
          }
          if (e.status === 401 && !reauthed) { reauthed = true; api = await projectApi(ctx, true); continue; }
          if (e.status === 503) { e.message = "Your database is taking longer than usual to wake up"; e.next_step = 'Wait a few seconds and try again.'; }
          throw e;
        }
      }
    } finally { if (woke) waking(false); }
  }
  // branch: a database branch name; omitted or 'main' runs on the main branch.
  function branchQs(branch) { return branch && branch !== 'main' ? '?branch=' + enc(branch) : ''; }
  async function query(ctx, sql, branch) { return dp(ctx, '/pg/v1/query' + branchQs(branch), { method: 'POST', body: { query: sql } }); }

  // Projects (short-lived memory cache).
  const projCache = new Map();
  async function getProject(ctx, force) {
    const c = projCache.get(ctx.pid);
    if (!force && c && Date.now() - c.at < 15000) return c.p;
    const p = await cp(ctx.orgId, '/v1/projects/' + enc(ctx.pid));
    projCache.set(ctx.pid, { p: p, at: Date.now() });
    return p;
  }

  // ---------------------------------------------------------------- router
  let gen = 0;
  let shell = null; // the mounted project shell, reused across tab switches
  function dropShell() { if (shell && shell.term) shell.term.dispose(); shell = null; }
  const app = document.getElementById('app');

  function go(path, replace) {
    if (replace) history.replaceState(null, '', path); else history.pushState(null, '', path);
    render();
  }
  window.addEventListener('popstate', render);
  document.addEventListener('click', function (e) {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = e.target.closest && e.target.closest('a[href]');
    if (!a || a.target || a.hasAttribute('download')) return;
    const url = new URL(a.href, location.href);
    if (url.origin !== location.origin || !/^\/dashboard(\/|$)/.test(url.pathname)) return;
    e.preventDefault();
    closeMenus();
    if (url.pathname + url.search !== location.pathname + location.search) go(url.pathname + url.search + url.hash);
    else if (url.hash) location.hash = url.hash;
  });

  const routes = [
    [/^\/dashboard\/?$/, rHome],
    [/^\/dashboard\/sign-in\/?$/, rSignIn],
    [/^\/dashboard\/sign-up\/?$/, rSignUp],
    [/^\/dashboard\/verify\/?$/, rVerify],
    [/^\/dashboard\/forgot-password\/?$/, rForgotPassword],
    [/^\/dashboard\/reset-password\/?$/, rResetPassword],
    [/^\/dashboard\/github\/(callback|setup)\/?$/, rGitHub],
    [/^\/dashboard\/google\/callback\/?$/, rGoogle],
    [/^\/dashboard\/vercel\/callback\/?$/, function (my) { return VX().callback(my); }],
    [/^\/dashboard\/new-org\/?$/, rNewOrg],
    [/^\/dashboard\/account\/security\/?$/, rSecurity],
    [/^\/dashboard\/org\/([^/]+)\/?$/, rOrg],
    [/^\/dashboard\/org\/([^/]+)\/settings\/?$/, rOrgSettings],
    [/^\/dashboard\/org\/([^/]+)\/team\/?$/, rTeam],
    [/^\/dashboard\/invite\/?$/, rInvite],
    [/^\/dashboard\/org\/([^/]+)\/access(?:\/([a-z-]+))?\/?$/, rAccess],
    [/^\/dashboard\/org\/([^/]+)\/new-project\/?$/, rNewProject],
    [/^\/dashboard\/org\/([^/]+)\/project\/([^/]+)\/database\/([a-z-]+)\/?$/, function (orgId, pid, sub, my) { return rProject(orgId, pid, 'database', my); }],
    [/^\/dashboard\/org\/([^/]+)\/project\/([^/]+)(?:\/([a-z-]+))?\/?$/, rProject]
  ];

  async function render() {
    const my = ++gen;
    closeMenus();
    document.querySelectorAll('.overlay').forEach(function (o) { o.remove(); });
    document.body.classList.remove('modal-open', 'side-open');
    const path = location.pathname;
    for (const r of routes) {
      const m = path.match(r[0]);
      if (!m) continue;
      const args = m.slice(1).map(function (x) { return x === undefined ? undefined : decodeURIComponent(x); });
      try { await r[1].apply(null, args.concat([my])); }
      catch (e) {
        if (e instanceof Halt || my !== gen) return;
        dropShell();
        mount(app, pageError(e));
      }
      return;
    }
    dropShell();
    mount(app, h('div', { class: 'center-page' }, h('div', { class: 'card narrow' },
      logo(), h('h1', { class: 'mt', text: 'Page not found' }),
      h('p', { class: 'muted', text: "There's nothing at this address in the dashboard." }),
      h('a', { class: 'btn btn-primary', href: '/dashboard', text: 'Go to the dashboard' }))));
  }
  function alive(my) { return my === gen; }
  function setTitle(t) { document.title = t ? t + ' | Strata' : 'Strata dashboard'; }

  function pageError(e) {
    return h('div', { class: 'center-page' }, h('div', { class: 'card narrow' }, logo(),
      h('h1', { class: 'mt', text: 'Something went wrong' }), errorBox(e),
      h('div', { class: 'row mt' },
        h('button', { class: 'btn btn-primary', type: 'button', text: 'Try again', onclick: render }),
        h('a', { class: 'btn', href: '/dashboard', text: 'Back to the dashboard' }))));
  }

  // ---------------------------------------------------------------- menus
  function closeMenus(except) {
    document.querySelectorAll('.menu.open').forEach(function (m) { if (m !== except) { m.classList.remove('open'); const b = m.previousSibling; if (b && b.setAttribute) b.setAttribute('aria-expanded', 'false'); } });
  }
  document.addEventListener('click', function (e) { if (!e.target.closest || !e.target.closest('.menu-wrap')) closeMenus(); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeMenus(); });
  function dropdown(button, items, alignRight) {
    const menu = h('div', { class: 'menu' + (alignRight ? ' right' : ''), role: 'menu' }, items);
    button.setAttribute('aria-haspopup', 'true');
    button.setAttribute('aria-expanded', 'false');
    button.addEventListener('click', function () {
      const open = !menu.classList.contains('open');
      closeMenus(menu);
      menu.classList.toggle('open', open);
      button.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
    return h('div', { class: 'menu-wrap' }, button, menu);
  }

  // ---------------------------------------------------------------- app chrome
  function topbar(me, org, crumbs, extra) {
    const orgs = (me && me.organizations) || [];
    const left = [logo()];
    if (orgs.length) {
      const btn = h('button', { class: 'crumb-btn', type: 'button' },
        h('span', { class: 'crumb-name', text: org ? org.name : 'Organizations' }),
        org ? planBadge(org.plan) : null, icon('chevron', 'chev'));
      const items = orgs.map(function (o) {
        return h('a', { class: 'menu-item' + (org && o.id === org.id ? ' active' : ''), role: 'menuitem', href: '/dashboard/org/' + enc(o.id) },
          h('span', { class: 'grow ellipsis', text: o.name }), planBadge(o.plan), org && o.id === org.id ? icon('check') : null);
      });
      items.push(h('div', { class: 'menu-sep' }));
      items.push(h('a', { class: 'menu-item', role: 'menuitem', href: '/dashboard/new-org' }, icon('plus'), h('span', { text: 'New organization' })));
      left.push(h('span', { class: 'crumb-sep', text: '/' }), dropdown(btn, [h('div', { class: 'menu-label', text: 'Organizations' }), items]));
    }
    (crumbs || []).forEach(function (c) { left.push(h('span', { class: 'crumb-sep', text: '/' }), c); });

    const email = me ? me.email : '';
    const avatar = h('button', { class: 'avatar', type: 'button', 'aria-label': 'Account menu', text: (email || '?').charAt(0).toUpperCase() });
    const acctMenu = dropdown(avatar, [
      h('div', { class: 'menu-label', text: 'Signed in as' }),
      h('div', { class: 'menu-email', text: email }),
      h('div', { class: 'menu-sep' }),
      h('a', { class: 'menu-item', role: 'menuitem', href: '/dashboard' }, icon('home'), h('span', { text: 'All organizations' })),
      h('a', { class: 'menu-item', role: 'menuitem', href: '/dashboard/account/security' }, icon('lock'), h('span', { text: 'Settings: Security' })),
      h('a', { class: 'menu-item', role: 'menuitem', href: '/docs', target: '_blank', rel: 'noopener' }, icon('docs'), h('span', { text: 'API reference' })),
      h('div', { class: 'menu-sep' }),
      h('button', { class: 'menu-item', role: 'menuitem', type: 'button', onclick: signOut }, icon('ext'), h('span', { text: 'Sign out' }))
    ], true);
    return h('header', { class: 'topbar' },
      h('div', { class: 'topbar-left' }, left),
      h('div', { class: 'topbar-right' }, extra || null, h('a', { class: 'btn btn-ghost btn-sm hide-sm', href: '/docs', target: '_blank', rel: 'noopener', text: 'Docs' }), acctMenu));
  }
  async function signOut() {
    closeMenus();
    try { await request('/strata/v1/signout', { method: 'POST', token: S.token }); } catch (e) { /* signing out locally either way */ }
    clearAll();
    session.set('strata.flash', 'You have been signed out.');
    go('/dashboard/sign-in');
  }
  function planBadge(plan) { return h('span', { class: 'badge plain ' + (plan === 'pro' ? 'accent' : ''), text: plan === 'pro' ? 'Pro' : 'Free' }); }
  const STATE_KIND = { ready: 'ok', creating: 'info', resuming: 'info', updating: 'info', scaling: 'info', onboarding: 'info', suspending: 'warn', suspended: 'warn', degraded: 'warn', unavailable: 'danger', deleting: 'danger', failed: 'danger' };
  const STATE_LABEL = { ready: 'Active', suspended: 'Paused', suspending: 'Pausing', creating: 'Setting up', resuming: 'Waking up', onboarding: 'Setting up' };
  function stateBadge(state) { return h('span', { class: 'badge ' + (STATE_KIND[state] || ''), text: STATE_LABEL[state] || cap(state || 'unknown') }); }
  // A project's badge: a suspended project is its Postgres database asleep (scale to zero), which
  // wakes on the next request; "Paused" read as if nothing worked, analytics included. null: the
  // usual state badge.
  // ap: the project's auto_pause (inactive Free projects are paused). A project paused for inactivity
  // doesn't wake on a request (unlike a sleeping one): it says so, and how to get it back.
  function projectStateInfo(state, analyticsActive, ap) {
    const st = ap && ap.state;
    if (st === 'expired') return { label: 'Paused · can\'t be restored', title: 'Paused for inactivity and past its restore window: download your data', kind: 'danger' };
    if (st === 'restoring') return { label: 'Restoring', title: 'Coming back from a pause for inactivity', kind: 'info' };
    if (st === 'paused' || st === 'pausing') return { label: 'Paused (inactive)', title: 'Paused for inactivity: restore it to use it again', kind: 'warn' };
    if (state !== 'suspended') return null;
    return { label: 'Database sleeping' + (analyticsActive ? ' · Analytics active' : ''), title: 'Wakes on the next request', kind: 'info' };
  }
  function projectBadge(state, analyticsActive, ap) {
    const s = projectStateInfo(state, analyticsActive, ap);
    return s ? h('span', { class: 'badge ' + s.kind, title: s.title, text: s.label }) : stateBadge(state);
  }
  function autoPaused(ap) { return !!ap && ['pausing', 'paused', 'restoring', 'expired'].indexOf(ap.state) >= 0; }

  function appPage(me, org, crumbs, body) {
    dropShell();
    mount(app, h('div', { class: 'app' }, topbar(me, org, crumbs), h('main', { class: 'page' }, body)));
  }

  function findOrg(me, orgId) { return (me.organizations || []).find(function (o) { return o.id === orgId; }); }
  async function requireOrg(orgId) {
    let me = await loadMe();
    let org = findOrg(me, orgId);
    if (!org) { me = await loadMe(true); org = findOrg(me, orgId); }
    if (!org) {
      const e = new ApiError(404, { error: { message: "We couldn't find that organization", next_step: 'It may have been removed, or you may not be a member.' } });
      throw e;
    }
    if (org.mfa_blocked) { mfaRequiredPage(me, org); throw new Halt(); }
    return { me: me, org: org };
  }
  // A member without two-factor authentication, in an organization that requires it, can sign in
  // but sees only this until they turn it on.
  function mfaRequiredPage(me, org) {
    setTitle('Two-factor authentication required');
    const here = location.pathname + location.search;
    appPage(me, org, null, h('div', { class: 'narrow-page' }, h('div', { class: 'card center-text' },
      h('div', { class: 'big-icon' }, icon('lock')),
      h('h1', { text: 'Turn on two-factor authentication' }),
      h('p', null, h('strong', { text: org.name }), ' requires every member to sign in with a second factor. Add an authenticator app to your account to open its projects.'),
      h('div', { class: 'row center-row mt' },
        h('a', { class: 'btn btn-primary', href: '/dashboard/account/security?next=' + enc(here) }, icon('lock'), h('span', { text: 'Set up two-factor authentication' })),
        h('a', { class: 'btn', href: '/dashboard', text: 'All organizations' })))));
  }

  // ---------------------------------------------------------------- auth pages
  function authLayout(card) {
    dropShell();
    const side = h('aside', { class: 'auth-side' },
      logo('/'),
      h('div', { class: 'auth-pitch' },
        h('h2', { text: 'Postgres, an API, sign-in and storage. Ready when you are.' }),
        h('ul', { class: 'ticks' },
          h('li', { text: 'A full Postgres database for every project' }),
          h('li', { text: 'A REST API generated from your tables' }),
          h('li', { text: 'User sign-in with row-level security' }),
          h('li', { text: 'File storage with public or private buckets' }))),
      h('p', { class: 'small muted', text: 'Free plan includes 2 projects. No card required.' }));
    mount(app, h('div', { class: 'auth' }, side, h('main', { class: 'auth-main' }, h('div', { class: 'auth-mobile-logo' }, logo('/')), card)));
  }
  function flash() {
    const f = session.get('strata.flash');
    if (!f) return null;
    session.del('strata.flash');
    return h('div', { class: 'notice info mb' }, h('span', { text: f }));
  }
  function demoBox(delivery, what) {
    if (!delivery) return null;
    what = what || 'confirmation link';
    if (delivery.link) {
      let url = null;
      try { url = new URL(delivery.link, location.origin); } catch (e) { url = null; }
      if (!url || (url.protocol !== 'http:' && url.protocol !== 'https:')) return null;
      return h('div', { class: 'notice demo' },
        h('strong', { text: "Demo mode: email isn't configured on this server" }),
        h('p', { class: 'small', text: 'This server can\'t send email, so the ' + what + ' that would normally arrive in your inbox is shown here instead.' }),
        h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: function () {
          if (url.origin === location.origin) go(url.pathname + url.search); else location.assign(url.href);
        } }, h('span', { text: 'Open ' + what })));
    }
    if (delivery.reason) return h('div', { class: 'notice warn' }, h('strong', { text: "We couldn't send the email" }), h('p', { class: 'small', text: cap(delivery.reason) }));
    return null;
  }
  function pwField(id, autocomplete) {
    const input = h('input', { type: 'password', id: id, name: 'password', required: true, minlength: '8', autocomplete: autocomplete });
    const toggle = h('button', { class: 'btn btn-ghost btn-xs pw-toggle', type: 'button', text: 'Show', onclick: function () {
      const show = input.type === 'password'; input.type = show ? 'text' : 'password'; toggle.textContent = show ? 'Hide' : 'Show';
    } });
    return { input: input, el: h('div', { class: 'pw-wrap' }, input, toggle) };
  }

  async function rSignUp() {
    setTitle('Sign up');
    if (S.token) { go('/dashboard', true); return; }
    const email = h('input', { type: 'email', id: 'su-email', name: 'email', required: true, autocomplete: 'email', placeholder: 'you@example.com', autofocus: true });
    const pw = pwField('su-pw', 'new-password');
    const err = h('div', { class: 'form-error' });
    const btn = h('button', { class: 'btn btn-primary btn-block', type: 'submit', text: 'Create account', 'data-busy': 'Creating account…' });
    const card = h('div', { class: 'auth-card' });
    const form = h('form', { novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'su-email', text: 'Email' }), email),
      h('div', { class: 'field' }, h('label', { for: 'su-pw', text: 'Password' }), pw.el, h('div', { class: 'hint', text: 'At least 8 characters.' })),
      err, btn);
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      err.replaceChildren();
      const em = email.value.trim();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)) { mount(err, errorBox({ message: 'Enter a valid email address' })); email.focus(); return; }
      if (pw.input.value.length < 8) { mount(err, errorBox({ message: 'Your password needs at least 8 characters' })); pw.input.focus(); return; }
      busy(btn, async function () {
        const r = await request('/strata/v1/signup', { method: 'POST', body: { email: em, password: pw.input.value } });
        checkEmail(card, em, r);
      }, err);
    });
    mount(card, h('h1', { text: 'Create your account' }), h('p', { class: 'muted', text: 'Start building on Strata in a couple of minutes.' }), form,
      githubSignIn('', err),
      googleSignIn('', err),
      h('p', { class: 'auth-alt' }, 'Already have an account? ', h('a', { href: '/dashboard/sign-in', text: 'Sign in' })));
    authLayout(card);
  }
  function checkEmail(card, email, r) {
    setTitle('Check your email');
    mount(card,
      h('div', { class: 'big-icon' }, icon('mail')),
      h('h1', { text: 'Check your email' }),
      h('p', null, 'We sent a confirmation link to ', h('strong', { text: email }), '. Open it to finish creating your account.'),
      r && r.message ? h('p', { class: 'muted small', text: r.message }) : null,
      demoBox(r && r.delivery),
      h('p', { class: 'auth-alt' }, 'Wrong address? ', h('a', { href: '/dashboard/sign-up', text: 'Sign up again' }), ' · ', h('a', { href: '/dashboard/sign-in', text: 'Back to sign in' })));
  }

  async function rSignIn() {
    setTitle('Sign in');
    const params = new URLSearchParams(location.search);
    let next = params.get('next') || '';
    if (!/^\/dashboard\/[A-Za-z0-9/_\-.?=&%]*$/.test(next) || next.indexOf('//') >= 0) next = '';
    if (S.token) { go(next || '/dashboard', true); return; }
    const email = h('input', { type: 'email', id: 'si-email', name: 'email', required: true, autocomplete: 'email', placeholder: 'you@example.com', autofocus: true });
    if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(params.get('email') || '')) email.value = params.get('email'); // from an invitation
    const pw = pwField('si-pw', 'current-password');
    const err = h('div', { class: 'form-error' });
    const btn = h('button', { class: 'btn btn-primary btn-block', type: 'submit', text: 'Sign in', 'data-busy': 'Signing in…' });
    // Carries the address typed so far to the next page (this tab's storage, never the URL).
    const forgot = h('a', { class: 'label-link', href: '/dashboard/forgot-password', id: 'si-forgot', text: 'Forgot password?', onclick: function () {
      if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email.value.trim())) session.set(FORGOT_EMAIL_KEY, email.value.trim()); else session.del(FORGOT_EMAIL_KEY);
    } });
    const form = h('form', { novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'si-email', text: 'Email' }), email),
      h('div', { class: 'field' }, h('div', { class: 'label-row' }, h('label', { for: 'si-pw', text: 'Password' }), forgot), pw.el),
      err, btn);
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      err.replaceChildren();
      if (!email.value.trim() || !pw.input.value) { mount(err, errorBox({ message: 'Enter your email and password' })); return; }
      busy(btn, async function () {
        try {
          const r = await request('/strata/v1/signin', { method: 'POST', body: { email: email.value.trim(), password: pw.input.value } });
          if (r.mfa_required) { mfaStep(card, r.challenge, next, r.methods); return; }
          setSession(r.session, r.account);
          go(next || '/dashboard', true);
        } catch (e) {
          if (e.status === 403) {
            mount(err, h('div', { class: 'stack' }, h('div', { class: 'notice warn', role: 'alert' }, h('strong', { text: 'Your email address isn\'t confirmed yet' }),
              h('p', { class: 'small', text: cap(e.message) + (e.next_step ? '. ' + e.next_step : '') })), demoBox(e.details && e.details.delivery)));
            return;
          }
          if (e.status === 429) { mount(err, errorBox(e, 'Too many attempts')); return; }
          throw e;
        }
      }, err);
    });
    const card = h('div', { class: 'auth-card' },
      flash(),
      h('h1', { text: 'Welcome back' }), h('p', { class: 'muted', text: 'Sign in to your Strata account.' }), form,
      githubSignIn(next, err),
      googleSignIn(next, err),
      AX() ? AX().signInButton(next, err) : null,
      h('p', { class: 'auth-alt' }, "Don't have an account? ", h('a', { href: '/dashboard/sign-up', text: 'Sign up' })));
    authLayout(card);
  }

  // The second step of signing in, when two-factor authentication is on: a code from the
  // authenticator app, or a recovery code, for the challenge the password step returned.
  function otpInput(id) {
    return h('input', { type: 'text', id: id, class: 'otp-input mono', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '6', pattern: '[0-9]*', placeholder: '123456', spellcheck: 'false', autocapitalize: 'off' });
  }
  function mfaStep(card, challenge, next, methods) {
    methods = methods || ['totp', 'recovery_code'];
    const pkOnly = methods.indexOf('totp') < 0 && methods.indexOf('webauthn') >= 0;
    setTitle('Two-factor authentication');
    let recovery = false;
    const code = otpInput('mfa-code');
    const label = h('label', { for: 'mfa-code', text: 'Authentication code' });
    const hint = h('div', { class: 'hint', text: 'Open your authenticator app and enter the 6-digit code it shows for Strata.' });
    const err = h('div', { class: 'form-error' });
    const btn = h('button', { class: 'btn btn-primary btn-block', type: 'submit', text: 'Verify', 'data-busy': 'Verifying…' });
    const swap = h('button', { class: 'btn btn-ghost btn-sm', type: 'button', text: 'Use a recovery code instead' });
    swap.addEventListener('click', function () {
      recovery = !recovery;
      code.value = '';
      label.textContent = recovery ? 'Recovery code' : 'Authentication code';
      hint.textContent = recovery ? 'One of the ten codes you saved when you turned on two-factor authentication, like abcde-12345. Each works once.' : 'Open your authenticator app and enter the 6-digit code it shows for Strata.';
      swap.textContent = recovery ? 'Use your authenticator app instead' : 'Use a recovery code instead';
      if (recovery) { code.removeAttribute('maxlength'); code.removeAttribute('pattern'); code.setAttribute('inputmode', 'text'); code.setAttribute('placeholder', 'abcde-12345'); code.setAttribute('autocomplete', 'off'); }
      else { code.setAttribute('maxlength', '6'); code.setAttribute('pattern', '[0-9]*'); code.setAttribute('inputmode', 'numeric'); code.setAttribute('placeholder', '123456'); code.setAttribute('autocomplete', 'one-time-code'); }
      code.focus();
    });
    const form = h('form', { novalidate: true }, h('div', { class: 'field' }, label, code, hint), err, btn);
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      err.replaceChildren();
      const v = code.value.trim();
      if (!v) { mount(err, errorBox({ message: recovery ? 'Enter a recovery code' : 'Enter the 6-digit code from your app' })); code.focus(); return; }
      busy(btn, async function () {
        try {
          const r = await request('/strata/v1/signin/mfa', { method: 'POST', body: { challenge: challenge, code: v } });
          setSession(r.session, r.account);
          if (typeof r.recovery_codes_left === 'number') toast('Recovery code used. ' + r.recovery_codes_left + ' left: make new ones in Settings, Security.');
          go(next || '/dashboard', true);
        } catch (e) {
          code.select();
          if (e.status === 401 && /expired/.test(e.message)) {
            mount(err, h('div', { class: 'notice warn', role: 'alert' }, h('strong', { text: 'This sign-in has expired' }), h('p', { class: 'small', text: 'For your security, the second step must be finished within 5 minutes.' }),
              h('button', { class: 'btn btn-sm', type: 'button', text: 'Sign in again', onclick: function () { render(); } })));
            return;
          }
          throw e;
        }
      }, err);
    });
    mount(card,
      h('div', { class: 'big-icon' }, icon('lock')),
      h('h1', { text: 'Two-factor authentication' }),
      h('p', { class: 'muted', text: 'Your password was right. Now confirm it is you with your second factor.' }),
      pkOnly ? null : form,
      methods.indexOf('webauthn') >= 0 && AX() ? h('div', { class: 'mt-s' }, AX().secondStepButton(challenge, next, err, pkOnly), pkOnly ? err : null) : null,
      pkOnly ? null : h('div', { class: 'row mt-s center-row' }, swap),
      h('p', { class: 'auth-alt' }, h('button', { class: 'btn btn-ghost btn-sm', type: 'button', text: 'Back to sign in', onclick: function () { render(); } })));
    if (!pkOnly) setTimeout(function () { code.focus(); }, 0);
  }

  // A forgotten password. The reply to "send me a link" is the same for every address, so the page
  // says only what might have happened. The emailed link (/dashboard/reset-password?token=...)
  // moves its token out of the address bar into this tab's storage at once, as invitations do.
  const FORGOT_EMAIL_KEY = 'strata.forgotEmail';
  const RESET_KEY = 'strataReset'; // not "strata.": signing in or out (clearAll) keeps it
  const FORGOT_SENT = "If an account exists for that address, we've emailed a link. It expires in 30 minutes.";
  async function rForgotPassword() {
    setTitle('Reset your password');
    const email = h('input', { type: 'email', id: 'fp-email', name: 'email', required: true, autocomplete: 'email', placeholder: 'you@example.com', autofocus: true });
    email.value = session.get(FORGOT_EMAIL_KEY) || '';
    session.del(FORGOT_EMAIL_KEY);
    const err = h('div', { class: 'form-error' });
    const btn = h('button', { class: 'btn btn-primary btn-block', type: 'submit', id: 'fp-send', text: 'Send reset link', 'data-busy': 'Sending…' });
    const card = h('div', { class: 'auth-card' });
    const form = h('form', { novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'fp-email', text: 'Email' }), email), err, btn);
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      err.replaceChildren();
      const em = email.value.trim();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)) { mount(err, errorBox({ message: 'Enter a valid email address' })); email.focus(); return; }
      busy(btn, async function () {
        const r = await request('/strata/v1/password/forgot', { method: 'POST', body: { email: em } });
        setTitle('Check your email');
        const notice = r.notice ? h('div', { class: 'notice demo' }, h('strong', { text: "Demo mode: email isn't configured on this server" }),
          h('p', { class: 'small', text: 'The email that would be sent: ' + r.notice.text })) : null;
        mount(card,
          h('div', { class: 'big-icon' }, icon('mail')),
          h('h1', { text: 'Check your email' }),
          h('p', { id: 'fp-sent', text: FORGOT_SENT }),
          h('p', { class: 'muted small', text: "Signed up with Google or GitHub? There's no password to reset: the email says how to sign in. Nothing there? Check your spam folder, or try again in a few minutes." }),
          demoBox(r.delivery, 'password reset link'), notice,
          h('p', { class: 'auth-alt' }, h('a', { href: '/dashboard/sign-in', text: 'Back to sign in' }), ' · ',
            h('button', { class: 'btn btn-ghost btn-sm', type: 'button', text: 'Use another address', onclick: function () { render(); } })));
      }, err);
    });
    mount(card,
      h('div', { class: 'big-icon' }, icon('lock')),
      h('h1', { text: 'Forgot your password?' }),
      h('p', { class: 'muted', text: "Enter the email you sign in with. We'll send you a link to choose a new password." }),
      form,
      h('p', { class: 'auth-alt' }, 'Remembered it? ', h('a', { href: '/dashboard/sign-in', text: 'Back to sign in' })));
    authLayout(card);
  }

  async function rResetPassword() {
    setTitle('Choose a new password');
    const p = new URLSearchParams(location.search);
    if (p.get('token')) { session.set(RESET_KEY, p.get('token')); history.replaceState(null, '', '/dashboard/reset-password'); }
    const token = session.get(RESET_KEY);
    const card = h('div', { class: 'auth-card' });
    authLayout(card);
    function newLink(title, e) {
      mount(card, h('div', { class: 'big-icon' }, icon('lock')), h('h1', { text: title }),
        e ? errorBox(e) : h('p', { class: 'muted', text: 'The reset link is missing its token. Open the full link from your email, or ask for a new one.' }),
        h('div', { class: 'row mt' }, h('a', { class: 'btn btn-primary', href: '/dashboard/forgot-password', text: 'Request a new link' }), h('a', { class: 'btn', href: '/dashboard/sign-in', text: 'Back to sign in' })));
    }
    if (!token) { newLink('This link is incomplete'); return; }
    const pw = pwField('rp-pw', 'new-password');
    const pw2 = pwField('rp-pw2', 'new-password');
    pw2.input.name = 'password-confirm';
    const code = h('input', { type: 'text', id: 'rp-code', class: 'mono', autocomplete: 'one-time-code', spellcheck: 'false', autocapitalize: 'off', placeholder: '123456 or a recovery code' });
    const codeExtra = h('div');
    const codeField = h('div', { class: 'field', hidden: true },
      h('label', { for: 'rp-code', text: 'Authentication code' }), code,
      h('div', { class: 'hint', text: 'Two-factor authentication is on for this account: the 6-digit code from your authenticator app, or one of your recovery codes.' }),
      codeExtra);
    const err = h('div', { class: 'form-error' });
    const btn = h('button', { class: 'btn btn-primary btn-block', type: 'submit', id: 'rp-save', text: 'Set new password', 'data-busy': 'Saving…' });
    const form = h('form', { novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'rp-pw', text: 'New password' }), pw.el, h('div', { class: 'hint', text: 'At least 8 characters.' })),
      h('div', { class: 'field' }, h('label', { for: 'rp-pw2', text: 'Confirm new password' }), pw2.el),
      codeField, err, btn);
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      err.replaceChildren();
      if (pw.input.value.length < 8) { mount(err, errorBox({ message: 'Your password needs at least 8 characters' })); pw.input.focus(); return; }
      if (pw.input.value !== pw2.input.value) { mount(err, errorBox({ message: "The passwords don't match" })); pw2.input.focus(); return; }
      if (!codeField.hidden && !code.value.trim()) { mount(err, errorBox({ message: 'Enter a code from your authenticator app, or a recovery code' })); code.focus(); return; }
      busy(btn, async function () {
        let r;
        try {
          r = await request('/strata/v1/password/reset', { method: 'POST', body: { token: token, password: pw.input.value, code: codeField.hidden ? '' : code.value.trim() } });
        } catch (e) {
          if (e.status === 403 && e.details && e.details.mfa_required) {
            const methods = e.details.methods || ['totp', 'recovery_code'];
            const wasHidden = codeField.hidden;
            codeField.hidden = false;
            // A passkey can stand in for the code once you're signed in with it (a passkey alone
            // signs in: no password needed).
            if (methods.indexOf('webauthn') >= 0 && AX()) {
              mount(codeExtra, S.token ? AX().codeButton(code)
                : h('p', { class: 'small muted mt-s' }, 'Using a passkey? ', h('a', { href: '/dashboard/sign-in?next=' + enc('/dashboard/reset-password'), text: 'Sign in with it' }), ' first (it needs no password), then come back to this page.'));
            }
            if (wasHidden) mount(err, h('div', { class: 'notice info', role: 'alert' }, h('strong', { text: 'Enter your second factor' }), h('p', { class: 'small', text: 'Your email link alone isn\'t enough to reset the password of an account with two-factor authentication.' })));
            else { mount(err, errorBox(e)); code.select(); }
            code.focus();
            return;
          }
          if (e.details && e.details.link_invalid) { session.del(RESET_KEY); newLink("This link can't be used", e); return; }
          throw e;
        }
        session.del(RESET_KEY);
        clearAll(); // every session ended on the server: this tab's too
        setTitle('Password changed');
        mount(card,
          h('div', { class: 'big-icon' }, icon('check')),
          h('h1', { text: 'Your password was changed' }),
          h('p', { class: 'muted', id: 'rp-done', text: "You've been signed out on every device. Sign in with your new password." }),
          r.notice ? h('div', { class: 'notice demo' }, h('strong', { text: "Demo mode: email isn't configured on this server" }), h('p', { class: 'small', text: 'We would also email you: ' + r.notice.subject + '.' })) : null,
          h('a', { class: 'btn btn-primary btn-block mt', href: '/dashboard/sign-in', id: 'rp-signin', text: 'Sign in' }));
      }, err);
    });
    mount(card,
      h('div', { class: 'big-icon' }, icon('lock')),
      h('h1', { text: 'Choose a new password' }),
      h('p', { class: 'muted', text: 'Resetting your password signs you out on every device.' }),
      form,
      h('p', { class: 'auth-alt' }, h('a', { href: '/dashboard/sign-in', text: 'Back to sign in' })));
    setTimeout(function () { pw.input.focus(); }, 0);
  }

  // Sign in with GitHub: shown only when this server has it set up (GET /strata/v1/github/config).
  let ghConfig = null;
  async function githubConfig() {
    if (ghConfig) return ghConfig;
    try { ghConfig = await request('/strata/v1/github/config'); } catch (e) { return { signin: false, connect: false }; }
    return ghConfig;
  }
  function safeNext(next) {
    return next && /^\/dashboard\/[A-Za-z0-9/_\-.?=&%#]*$/.test(next) && next.indexOf('//') < 0 ? next : '';
  }
  function githubSignIn(next, err) {
    const host = h('div', { class: 'gh-signin', hidden: true });
    githubConfig().then(function (c) {
      if (!c.signin) return;
      const btn = h('button', { class: 'btn btn-block', type: 'button', id: 'gh-signin', 'data-busy': 'Opening GitHub…' }, icon('github'), h('span', { text: 'Continue with GitHub' }));
      btn.addEventListener('click', function () {
        busy(btn, async function () {
          const r = await request('/strata/v1/github/signin', { method: 'POST' });
          if (!/^https?:\/\//.test(r.authorization_url || '')) throw new Error("GitHub sign-in isn't available");
          if (safeNext(next)) session.set('strata.github.next', next); else session.del('strata.github.next');
          location.assign(r.authorization_url);
          await sleep(5000); // leaving the page
        }, err);
      });
      mount(host, h('div', { class: 'or-line', role: 'presentation' }, h('span', { text: 'or' })), btn);
      host.hidden = false;
    });
    return host;
  }

  // Continue with Google: shown only when the operator set CP_GOOGLE_CLIENT_ID/SECRET
  // (GET /strata/v1/google/config). The same rules as GitHub: MFA still applies.
  let gConfig = null;
  async function googleConfig() {
    if (gConfig) return gConfig;
    try { gConfig = await request('/strata/v1/google/config'); } catch (e) { return { signin: false }; }
    return gConfig;
  }
  function googleSignIn(next, err) {
    const host = h('div', { class: 'gh-signin', hidden: true });
    Promise.all([googleConfig(), githubConfig()]).then(function (c) {
      if (!c[0].signin) return;
      const btn = h('button', { class: 'btn btn-block', type: 'button', id: 'google-signin', 'data-busy': 'Opening Google…' }, icon('globe'), h('span', { text: 'Continue with Google' }));
      btn.addEventListener('click', function () {
        busy(btn, async function () {
          const r = await request('/strata/v1/google/signin', { method: 'POST' });
          if (!/^https:\/\//.test(r.authorization_url || '')) throw new Error("Google sign-in isn't available");
          if (safeNext(next)) session.set('strata.google.next', next); else session.del('strata.google.next');
          location.assign(r.authorization_url);
          await sleep(5000); // leaving the page
        }, err);
      });
      mount(host, c[1].signin ? null : h('div', { class: 'or-line', role: 'presentation' }, h('span', { text: 'or' })), btn);
      host.hidden = false;
    });
    return host;
  }
  async function rGoogle(my) {
    setTitle('Google');
    const p = new URLSearchParams(location.search);
    const card = h('div', { class: 'auth-card' }, loading('Finishing with Google…'));
    authLayout(card);
    const state = p.get('state');
    const back = h('div', { class: 'row' }, h('a', { class: 'btn btn-primary', href: '/dashboard/sign-in', text: 'Back to sign in' }));
    if (p.get('error') || !state) {
      mount(card, h('h1', { text: "Google didn't finish" }), h('p', { class: 'muted', text: p.get('error') === 'access_denied' ? 'The sign-in was cancelled on Google.' : 'This link is incomplete. Start again from Strata.' }), back);
      return;
    }
    const body = { state: state, code: p.get('code') || undefined };
    history.replaceState(null, '', '/dashboard/google/callback');
    const next = safeNext(session.get('strata.google.next'));
    session.del('strata.google.next');
    try {
      const r = await request('/strata/v1/google/callback', { method: 'POST', body: body });
      if (!alive(my)) return;
      if (r && r.session) { clearAll(); setSession(r.session, r.account); toast('Signed in with Google'); go(next || '/dashboard', true); return; }
      if (r && r.mfa_required && r.challenge) { mfaStep(card, r.challenge, next || '/dashboard'); return; }
      throw new ApiError(500, { error: { message: 'Unexpected reply from the server' } });
    } catch (e) {
      if (e instanceof Halt || !alive(my)) return;
      mount(card, h('h1', { text: "We couldn't finish with Google" }), errorBox(e), back);
    }
  }

  // Back from GitHub: a sign-in, or a project connecting its repository (installing the app, then
  // authorizing it). The code and state go to the server once and are removed from the address bar.
  async function rGitHub(kind, my) {
    setTitle('GitHub');
    const p = new URLSearchParams(location.search);
    const card = h('div', { class: 'auth-card' }, loading('Finishing with GitHub…'));
    authLayout(card);
    const state = p.get('state');
    const back = h('div', { class: 'row' }, h('a', { class: 'btn btn-primary', href: '/dashboard', text: 'Back to the dashboard' }), S.token ? null : h('a', { class: 'btn', href: '/dashboard/sign-in', text: 'Sign in' }));
    if (p.get('error') || !state) {
      mount(card, h('h1', { text: "GitHub didn't finish" }),
        h('p', { class: 'muted', text: p.get('error') === 'access_denied' ? 'The request was cancelled on GitHub.' : state ? (p.get('error_description') || 'GitHub sent no authorization.') : 'This link is incomplete. Start again from Strata.' }), back);
      return;
    }
    const body = { state: state };
    ['code', 'installation_id', 'setup_action'].forEach(function (k) { if (p.get(k)) body[k] = p.get(k); });
    history.replaceState(null, '', '/dashboard/github/' + kind);
    try {
      const r = await request('/strata/v1/github/callback', { method: 'POST', body: body, token: S.token || undefined });
      if (!alive(my)) return;
      if (r && r.session) {
        clearAll();
        setSession(r.session, r.account);
        const next = safeNext(session.get('strata.github.next'));
        session.del('strata.github.next');
        toast('Signed in with GitHub');
        go(next || '/dashboard', true);
        return;
      }
      if (r && r.mfa_required && r.challenge) {
        // GitHub was the first factor; the second is the same as after a password.
        const next = safeNext(session.get('strata.github.next'));
        session.del('strata.github.next');
        mfaStep(card, r.challenge, next || '/dashboard');
        return;
      }
      if (r && r.status === 'authorize' && /^https?:\/\//.test(r.authorize_url || '')) {
        mount(card, loading('Asking GitHub for your authorization…'));
        location.assign(r.authorize_url);
        return;
      }
      if (r && (r.status === 'connected' || r.status === 'requested')) {
        toast(r.status === 'connected' ? 'GitHub connected. Choose the repository.' : (r.message || 'Waiting for the installation to be approved'));
        go('/dashboard/org/' + enc(r.organization_id) + '/project/' + enc(r.project_id) + '/settings#github', true);
        return;
      }
      throw new ApiError(500, { error: { message: 'Unexpected reply from the server' } });
    } catch (e) {
      if (e instanceof Halt || !alive(my)) return;
      mount(card, h('h1', { text: "We couldn't finish with GitHub" }), errorBox(e), back);
    }
  }

  async function rVerify(my) {
    setTitle('Confirm your email');
    const token = new URLSearchParams(location.search).get('token');
    const card = h('div', { class: 'auth-card' }, loading('Opening your link…'));
    authLayout(card);
    if (!token) {
      mount(card, h('h1', { text: 'This link is incomplete' }), h('p', { class: 'muted', text: 'The confirmation link is missing its token. Open the full link from your email, or sign up again to get a new one.' }),
        h('div', { class: 'row' }, h('a', { class: 'btn btn-primary', href: '/dashboard/sign-up', text: 'Sign up' }), h('a', { class: 'btn', href: '/dashboard/sign-in', text: 'Sign in' })));
      return;
    }
    if (S.token) {
      // Already signed in: a confirmation link signs in to whichever account it was made for, and
      // that may be someone else's (a link sent to you to work inside their account). Ask first.
      let who = null, ended = false;
      try { who = (await acct('/me', { public: true })).email; } catch (e) { ended = e.status === 401; }
      if (!alive(my)) return;
      const ok = ended || await confirmBox({
        title: 'Switch accounts?',
        message: (who ? 'You are signed in as ' + who + '. ' : 'You are already signed in. ') +
          'Opening this confirmation link signs you out and into the account it confirms, which may not be yours. Only continue if you just signed up with another email.',
        confirmText: 'Sign out and continue'
      });
      if (!alive(my)) return;
      if (!ok) { go('/dashboard', true); return; }
    }
    // The link proves you own the mailbox; your password proves you are the person who signed up
    // (or asked for the change). Someone else's sign-up with your address can't be confirmed.
    const pw = pwField('vf-pw', 'current-password');
    const err = h('div', { class: 'form-error' });
    const btn = h('button', { class: 'btn btn-primary btn-block', type: 'submit', text: 'Confirm email', 'data-busy': 'Confirming…' });
    const form = h('form', { novalidate: true },
      h('div', { class: 'field' }, h('label', { for: 'vf-pw', text: 'Password' }), pw.el,
        h('div', { class: 'hint', text: 'The password you chose when you signed up (or your current password, for a change of email).' })),
      err, btn);
    function failed(e) {
      mount(card, h('h1', { text: "We couldn't confirm your email" }), errorBox(e),
        h('p', { class: 'muted small mt', text: 'Signing in with your email and password sends a fresh confirmation link.' }),
        h('div', { class: 'row' }, h('a', { class: 'btn btn-primary', href: '/dashboard/sign-in', text: 'Sign in' }), h('a', { class: 'btn', href: '/dashboard/sign-up', text: 'Sign up' })));
    }
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      err.replaceChildren();
      if (!pw.input.value) { mount(err, errorBox({ message: 'Enter your password' })); pw.input.focus(); return; }
      busy(btn, async function () {
        let r;
        try { r = await request('/strata/v1/verify', { method: 'POST', body: { token: token, password: pw.input.value } }); }
        catch (e) {
          if (e.status === 403) { mount(err, errorBox(e)); pw.input.select(); return; }
          if (!alive(my)) return;
          failed(e);
          return;
        }
        if (!alive(my)) return;
        clearAll();
        if (!r.session) {
          session.set('strata.flash', (r.purpose === 'email_change' ? 'Your new email is confirmed.' : 'Your email is confirmed.') + ' Sign in to continue.');
          go('/dashboard/sign-in', true);
          return;
        }
        setSession(r.session, r.account);
        toast(r.purpose === 'email_change' ? 'Your email is now ' + r.account.email : 'Email confirmed. Welcome to Strata!');
        go('/dashboard', true);
      }, err);
    });
    mount(card,
      h('div', { class: 'big-icon' }, icon('mail')),
      h('h1', { text: 'Confirm your email' }),
      h('p', { class: 'muted', text: 'Enter your password to finish. This makes sure the account is yours, even if someone else used your address first.' }),
      form);
    setTimeout(function () { pw.input.focus(); }, 0);
  }

  async function rHome(my) {
    setTitle('');
    if (!S.token) { go('/dashboard/sign-in', true); return; }
    mount(app, h('div', { class: 'center-page' }, loading('Loading your account…')));
    const me = await loadMe(true);
    if (!alive(my)) return;
    const orgs = me.organizations || [];
    if (!orgs.length) go('/dashboard/new-org', true);
    else {
      const last = local.get('strata.lastOrg');
      const pick = orgs.find(function (o) { return o.id === last; }) || orgs[0];
      go('/dashboard/org/' + enc(pick.id), true);
    }
  }

  // ---------------------------------------------------------------- Settings: Security (account)
  function safeNext(raw) {
    const next = raw || '';
    return /^\/dashboard\/[A-Za-z0-9/_\-.?=&%]*$/.test(next) && next.indexOf('//') < 0 ? next : '';
  }
  function recoveryCodesView(email, codes) {
    const text = 'Strata recovery codes for ' + email + '\nCreated ' + new Date().toISOString().slice(0, 10) +
      '\nEach code works once. Keep them somewhere safe, apart from your phone.\n\n' + codes.join('\n') + '\n';
    const download = h('button', { class: 'btn btn-sm', type: 'button', onclick: function () {
      const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
      const a = h('a', { href: url, download: 'strata-recovery-codes.txt' });
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    } }, icon('download'), h('span', { text: 'Download' }));
    return h('div', { class: 'stack' },
      h('div', { class: 'notice warn' }, h('strong', { text: 'Save these recovery codes now' }),
        h('p', { class: 'small', text: "If you lose your phone, a recovery code lets you sign in. Each one works once, and they won't be shown again." })),
      h('ul', { class: 'recovery-codes mono', 'aria-label': 'Recovery codes' }, codes.map(function (c) { return h('li', { text: c }); })),
      h('div', { class: 'row' }, copyBtn(codes.join('\n'), 'Recovery codes'), download));
  }
  function codeField(id, mfaOn, allowRecovery, passkeys) {
    if (!mfaOn) return { el: null, input: { value: '' } };
    const input = h('input', { type: 'text', id: id, class: 'mono', autocomplete: 'one-time-code', spellcheck: 'false', autocapitalize: 'off', placeholder: allowRecovery ? '123456 or a recovery code' : '123456' });
    return { input: input, el: h('div', { class: 'field' }, h('label', { for: id, text: 'Authentication code' }), input,
      h('div', { class: 'hint', text: allowRecovery ? 'The 6-digit code from your authenticator app, or a recovery code.' : 'The 6-digit code from your authenticator app.' }),
      passkeys && AX() ? AX().codeButton(input) : null) };
  }

  async function rSecurity(my) {
    if (!S.token) { signedOut(); return; }
    setTitle('Security');
    const next = safeNext(new URLSearchParams(location.search).get('next'));
    mount(app, h('div', { class: 'center-page' }, loading('Loading your account…')));
    const me = await loadMe(true);
    if (!alive(my)) return;
    const mfaCard = h('div', { class: 'card' }, loading());
    const pwCard = h('div', { class: 'card' });
    const emCard = h('div', { class: 'card' });
    const pkCard = h('div', { class: 'card', id: 'passkeys-card' }, loading());
    const blocked = (me.organizations || []).filter(function (o) { return o.mfa_blocked; });
    appPage(me, null, [h('span', { class: 'crumb-name', text: 'Security' })], h('div', { class: 'narrow-page security-page' },
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Security' }), h('p', { class: 'muted', text: 'Two-factor authentication, password and email for ' + me.email + '.' }))),
      blocked.length ? h('div', { class: 'notice info mb' }, h('strong', { text: 'Two-factor authentication is required' }),
        h('p', { class: 'small', text: blocked.map(function (o) { return o.name; }).join(', ') + (blocked.length === 1 ? ' requires' : ' require') + ' it of every member. Set it up below to open ' + (blocked.length === 1 ? 'its' : 'their') + ' projects.' })) : null,
      mfaCard, AX() ? pkCard : null, pwCard, emCard));

    async function refresh() {
      S.me = await acct('/me');
      if (!mfaCard.isConnected) return;
      const st = await acct('/mfa');
      if (!mfaCard.isConnected) return;
      const pk = (st.methods || []).indexOf('webauthn') >= 0;
      showMfa(st, pk);
      showPassword(st.enabled || pk, pk);
      showEmail(st.enabled || pk, pk);
      if (AX()) AX().accountCard(pkCard, st, refresh);
    }
    function showMfa(st, pk) {
      if (!st.enabled) {
        const start = h('button', { class: 'btn btn-primary', type: 'button' }, icon('lock'), h('span', { text: 'Set up authenticator app' }));
        start.addEventListener('click', function () { enrolStep1(pk); });
        mount(mfaCard, h('div', { class: 'row between' }, h('h2', { text: 'Two-factor authentication' }), h('span', { class: 'badge', text: 'Off' })),
          h('p', { class: 'small', text: 'Sign in with your password and a 6-digit code from an app on your phone, so a stolen password alone is not enough. Any authenticator app works: Google Authenticator, Microsoft Authenticator, 1Password, Authy, Bitwarden and others.' }),
          start);
        return;
      }
      const regen = h('button', { class: 'btn', type: 'button' }, icon('refresh'), h('span', { text: 'New recovery codes' }));
      const off = h('button', { class: 'btn btn-danger', type: 'button' }, h('span', { text: 'Turn off' }));
      regen.addEventListener('click', regenerate);
      off.addEventListener('click', turnOff);
      mount(mfaCard, h('div', { class: 'row between' }, h('h2', { text: 'Two-factor authentication' }), h('span', { class: 'badge ok', text: 'On' })),
        h('div', { class: 'kv-list' },
          h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Method' }), h('div', { class: 'kv-v', text: 'Authenticator app (TOTP)' })),
          h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Turned on' }), h('div', { class: 'kv-v', text: fmtDate(st.enabled_at, true) })),
          h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Recovery codes left' }), h('div', { class: 'kv-v' },
            h('span', { class: st.recovery_codes_left <= 2 ? 'danger-text strong' : '', text: String(st.recovery_codes_left) + ' of 10' })))),
        h('div', { class: 'row mt' }, regen, off));
    }
    function enrolStep1(pk) {
      const pw = pwField('mfa-pw', 'current-password');
      // An account made with Google or GitHub has no password: a recent sign-in stands in for it.
      const via = (S.me || me).has_password === false ? ((S.me || me).signin_provider || 'Google or GitHub') : null;
      // A passkey already protects the account: adding an app needs it too (a passkey confirmation).
      const f = codeField('mfa-code', pk, false, pk);
      const err = h('div', { class: 'form-error' });
      const btn = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Continue', 'data-busy': 'Checking…' });
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: refresh });
      const form = h('form', { novalidate: true },
        via ? h('p', { class: 'small muted', text: 'You sign in with ' + via + '. Sign in again with ' + via + ' if this was a while ago.' })
          : h('div', { class: 'field' }, h('label', { for: 'mfa-pw', text: 'Your password' }), pw.el, h('div', { class: 'hint', text: 'To make sure it is you before adding a second factor.' })),
        f.el, err, h('div', { class: 'row' }, btn, cancel));
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        busy(btn, async function () {
          const r = await acct('/mfa/totp', { method: 'POST', body: { password: pw.input.value, code: f.input.value.trim() } });
          enrolStep2(r);
        }, err);
      });
      mount(mfaCard, h('h2', { text: 'Set up two-factor authentication' }), h('p', { class: 'small muted', text: 'Step 1 of 3' }), form);
      if (!via) setTimeout(function () { pw.input.focus(); }, 0);
    }
    function enrolStep2(r) {
      const code = otpInput('mfa-confirm');
      const err = h('div', { class: 'form-error' });
      const btn = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Turn on', 'data-busy': 'Checking…' });
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: refresh });
      const grouped = (r.secret.match(/.{1,4}/g) || []).join(' ');
      const form = h('form', { novalidate: true },
        h('div', { class: 'field' }, h('label', { for: 'mfa-confirm', text: '3. Enter the 6-digit code the app shows' }), code), err, h('div', { class: 'row' }, btn, cancel));
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        busy(btn, async function () {
          const out = await acct('/mfa/totp/confirm', { method: 'POST', body: { code: code.value.trim() } });
          enrolStep3(out.recovery_codes);
        }, err);
      });
      mount(mfaCard, h('h2', { text: 'Set up two-factor authentication' }), h('p', { class: 'small muted', text: 'Step 2 of 3' }),
        h('p', { class: 'small', text: '1. Open your authenticator app and add an account (often a + button, then "Scan a QR code").' }),
        h('div', { class: 'qr-row' },
          h('img', { class: 'qr', src: 'data:image/svg+xml;base64,' + btoa(r.qr_svg), alt: 'QR code to scan with your authenticator app', width: '180', height: '180' }),
          h('div', { class: 'stack grow' },
            h('p', { class: 'small', text: '2. Scan this QR code with the app.' }),
            h('p', { class: 'small muted', text: "Can't scan it? Choose \"Enter a setup key\" in the app, and type this key (time-based):" }),
            h('div', { class: 'row' }, h('code', { class: 'secret-key', text: grouped }), copyBtn(r.secret, 'Setup key', 'btn-xs')))),
        form);
      setTimeout(function () { code.focus(); }, 0);
    }
    function enrolStep3(codes) {
      const saved = h('input', { type: 'checkbox', id: 'mfa-saved' });
      const done = h('button', { class: 'btn btn-primary', type: 'button', text: 'Done', disabled: true });
      saved.addEventListener('change', function () { done.disabled = !saved.checked; });
      done.addEventListener('click', async function () {
        toast('Two-factor authentication is on. Other devices were signed out.');
        await refresh();
        if (next) go(next, true);
      });
      mount(mfaCard, h('h2', { text: 'Two-factor authentication is on' }), h('p', { class: 'small muted', text: 'Step 3 of 3' }),
        recoveryCodesView(me.email, codes),
        h('label', { class: 'check mt', for: 'mfa-saved' }, saved, h('span', { text: 'I saved my recovery codes' })),
        h('div', { class: 'row mt' }, done));
    }
    function regenerate() {
      const f = codeField('rc-code', true, false);
      const err = h('div', { class: 'form-error' });
      const go2 = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Make new codes', 'data-busy': 'Making…' });
      const body = h('form', { novalidate: true }, h('p', { class: 'small', text: 'Your current recovery codes stop working, and ten new ones are shown once.' }), f.el, err);
      const m = modal({ title: 'New recovery codes', body: body, foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), go2] });
      function submit(e) {
        if (e) e.preventDefault();
        busy(go2, async function () {
          const r = await acct('/mfa/recovery-codes', { method: 'POST', body: { code: f.input.value.trim() } });
          mount(m.box.querySelector('.modal-body'), recoveryCodesView(me.email, r.recovery_codes));
          mount(m.box.querySelector('.modal-foot'), h('button', { class: 'btn btn-primary', type: 'button', text: 'Done', onclick: function () { m.close(); refresh(); } }));
        }, err);
      }
      body.addEventListener('submit', submit);
      go2.addEventListener('click', submit);
    }
    function turnOff() {
      const pw = pwField('off-pw', 'current-password');
      const f = codeField('off-code', true, true);
      const err = h('div', { class: 'form-error' });
      const go2 = h('button', { class: 'btn btn-danger', type: 'submit', text: 'Turn off', 'data-busy': 'Turning off…' });
      const body = h('form', { novalidate: true },
        h('p', { class: 'small', text: 'Signing in will need only your password. We will email you that it was turned off. Organizations that require two-factor authentication will stop letting you in.' }),
        h('div', { class: 'field' }, h('label', { for: 'off-pw', text: 'Password' }), pw.el), f.el, err);
      const m = modal({ title: 'Turn off two-factor authentication?', body: body, foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), go2] });
      function submit(e) {
        if (e) e.preventDefault();
        busy(go2, async function () {
          await acct('/mfa/disable', { method: 'POST', body: { password: pw.input.value, code: f.input.value.trim() } });
          m.close(); toast('Two-factor authentication is off'); refresh();
        }, err);
      }
      body.addEventListener('submit', submit);
      go2.addEventListener('click', submit);
    }
    function showPassword(mfaOn, passkeys) {
      const cur = pwField('cp-cur', 'current-password');
      const nw = pwField('cp-new', 'new-password');
      const f = codeField('cp-code', mfaOn, true, passkeys);
      const err = h('div', { class: 'form-error' });
      const btn = h('button', { class: 'btn', type: 'submit', text: 'Change password', 'data-busy': 'Saving…' });
      const form = h('form', { novalidate: true },
        h('div', { class: 'field' }, h('label', { for: 'cp-cur', text: 'Current password' }), cur.el),
        h('div', { class: 'field' }, h('label', { for: 'cp-new', text: 'New password' }), nw.el, h('div', { class: 'hint', text: 'At least 8 characters.' })),
        f.el, err, btn);
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        if (nw.input.value.length < 8) { mount(err, errorBox({ message: 'Your new password needs at least 8 characters' })); return; }
        busy(btn, async function () {
          await acct('/account/password', { method: 'POST', body: { current_password: cur.input.value, new_password: nw.input.value, code: f.input.value.trim() } });
          toast('Password changed. Other devices were signed out.');
          refresh();
        }, err);
      });
      mount(pwCard, h('h2', { text: 'Password' }), form);
    }
    function showEmail(mfaOn, passkeys) {
      const em = h('input', { type: 'email', id: 'ce-email', autocomplete: 'email', placeholder: 'new@example.com' });
      const pw = pwField('ce-pw', 'current-password');
      const f = codeField('ce-code', mfaOn, true, passkeys);
      const err = h('div', { class: 'form-error' });
      const out = h('div');
      const btn = h('button', { class: 'btn', type: 'submit', text: 'Change email', 'data-busy': 'Sending link…' });
      const form = h('form', { novalidate: true },
        h('p', { class: 'small', text: 'We send a link to the new address; your email changes when you open it. Your current address gets a notice.' }),
        h('div', { class: 'field' }, h('label', { for: 'ce-email', text: 'New email' }), em),
        h('div', { class: 'field' }, h('label', { for: 'ce-pw', text: 'Password' }), pw.el),
        f.el, err, btn, out);
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        const v = em.value.trim();
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v)) { mount(err, errorBox({ message: 'Enter a valid email address' })); return; }
        busy(btn, async function () {
          const r = await acct('/account/email', { method: 'POST', body: { email: v, password: pw.input.value, code: f.input.value.trim() } });
          mount(out, h('div', { class: 'notice info mt' }, h('strong', { text: 'Check ' + v }), h('p', { class: 'small', text: r.message || 'Open the link we sent to finish the change.' })), demoBox(r.delivery));
        }, err);
      });
      mount(emCard, h('h2', { text: 'Email' }), h('p', { class: 'small' }, 'Signed in as ', h('strong', { text: S.me ? S.me.email : me.email }), '.'), form);
    }
    try { await refresh(); } catch (e) { if (e instanceof Halt) throw e; mount(mfaCard, errorBox(e)); }
  }

  async function rOrgSettings(orgId, my) {
    if (!S.token) { signedOut(); return; }
    const r = await requireOrg(orgId);
    if (!alive(my)) return;
    const me = r.me, org = r.org;
    setTitle('Settings · ' + org.name);
    const host = h('div', { class: 'card' }, loading());
    appPage(me, org, [h('span', { class: 'crumb-name', text: 'Settings' })], h('div', { class: 'narrow-page' },
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Organization settings' }), h('p', { class: 'muted', text: org.name + ' · ' + (org.plan === 'pro' ? 'Pro plan' : 'Free plan') + ' · ' + org.region }))),
      host, VX() ? VX().orgCard(org) : null));
    const st = await acct('/orgs/' + enc(org.id) + '/settings');
    if (!alive(my)) return;
    const owner = st.role === 'owner';
    const box = h('input', { type: 'checkbox', id: 'org-mfa', checked: !!st.require_mfa, disabled: !owner || (!st.require_mfa && !(me.mfa && me.mfa.enabled)) });
    const err = h('div', { class: 'form-error' });
    box.addEventListener('change', async function () {
      err.replaceChildren();
      box.disabled = true;
      try {
        const out = await acct('/orgs/' + enc(org.id) + '/settings', { method: 'PATCH', body: { require_mfa: box.checked } });
        box.checked = !!out.require_mfa;
        S.me = null;
        toast(out.require_mfa ? 'Members now need two-factor authentication' : 'Two-factor authentication is optional for members');
      } catch (e) { if (e instanceof Halt) throw e; box.checked = !box.checked; mount(err, errorBox(e)); }
      finally { box.disabled = !owner; }
    });
    mount(host, h('h2', { text: 'Security' }),
      h('label', { class: 'check', for: 'org-mfa' }, box, h('span', { text: 'Require two-factor authentication for members' })),
      h('p', { class: 'small muted mt-s', text: 'Members without it can still sign in, but cannot open this organization, its projects, keys or AI agent tokens until they add an authenticator app. Turning this on signs such members out of the organization at once.' }),
      !owner ? h('p', { class: 'small', text: 'Only an owner can change this.' }) : null,
      owner && !(me.mfa && me.mfa.enabled) && !st.require_mfa ? h('div', { class: 'notice info mt-s' }, h('span', { class: 'small' }, 'Turn on two-factor authentication for your own account first, in ',
        h('a', { href: '/dashboard/account/security?next=' + enc(location.pathname), text: 'Settings: Security' }), '.')) : null,
      err,
      h('h2', { class: 'mt-l', text: 'Access' }),
      h('p', { class: 'small muted', text: 'AWS IAM-style policies on what members, agents, AWS identities and OAuth apps may do; guardrails for the whole organization; signing in with AWS IAM roles; and a policy simulator.' }),
      h('a', { class: 'btn', href: '/dashboard/org/' + enc(org.id) + '/access', id: 'org-access-link' }, icon('lock'), h('span', { text: 'Open Access' })));
  }

  async function rAccess(orgId, tab, my) {
    if (!S.token) { signedOut(); return; }
    const r = await requireOrg(orgId);
    if (!alive(my)) return;
    setTitle('Access · ' + r.org.name);
    const host = h('div', { class: 'container iam-page' }, loading());
    appPage(r.me, r.org, [h('a', { class: 'crumb-name', href: '/dashboard/org/' + enc(orgId) + '/settings', text: 'Settings' }), h('span', { class: 'crumb-name', text: 'Access' })], host);
    if (!IAMX()) { mount(host, errorBox({ message: "The access pages didn't load" })); return; }
    await IAMX().page(host, { org: r.org, tab: tab });
  }

  // ---------------------------------------------------------------- Team: members, roles, invitations
  // GET/PATCH/DELETE /strata/v1/orgs/{id}/members, /invitations, /leave (strata/team.py). The server
  // decides who may do what; the page only hides what would be refused.
  const ROLE_NAMES = { owner: 'Owner', admin: 'Administrator', developer: 'Developer', read_only: 'Read-only' };
  const ROLE_HELP = [
    ['owner', 'Everything, including the organization\'s settings, deleting it, and managing owners.'],
    ['admin', 'Owner-level access to every project, billing, and inviting, changing or removing members. Never anything about owners.'],
    ['developer', 'Create and work on projects: SQL, tables, storage, API keys, AI agent tokens. Can\'t delete projects or manage the team.'],
    ['read_only', 'See projects and their data. Changes nothing.']];
  function orgManager(org) { return !!org && (org.role === 'owner' || org.role === 'admin'); }
  function teamDocs() {
    modal({ title: 'Team members and invitations', wide: true, body: h('div', { class: 'stack' },
      h('p', { text: 'Invite people by email. Each invitation is a link that works once, for 7 days, and only for the address it was sent to: the person signs in (or creates an account) with that email to join.' }),
      h('div', { class: 'grid-wrap borderless' }, h('table', { class: 'grid compact' },
        h('thead', null, h('tr', null, h('th', { scope: 'col', text: 'Role' }), h('th', { scope: 'col', text: 'What it can do' }))),
        h('tbody', null, ROLE_HELP.map(function (r) { return h('tr', null, h('td', null, h('strong', { text: ROLE_NAMES[r[0]] })), h('td', { text: r[1] })); })))),
      h('p', { class: 'small', text: 'Every organization keeps at least one owner. Removing a member ends their access at once: their organization tokens, and the AI agent tokens they made for its projects, stop working. Project API keys they saw keep working until you rotate them.' }),
      h('p', { class: 'small muted' }, 'More in the Strata guide, ', h('code', { text: 'docs/strata.md' }), ', section "Team members and invitations".')) });
  }
  function avatarInitial(email) { return h('span', { class: 'team-avatar', 'aria-hidden': 'true', text: (email || '?').charAt(0).toUpperCase() }); }

  async function rTeam(orgId, my) {
    if (!S.token) { signedOut(); return; }
    const r = await requireOrg(orgId);
    if (!alive(my)) return;
    const me = r.me, org = r.org;
    setTitle('Team · ' + org.name);
    const base = '/orgs/' + enc(org.id);
    const q = h('input', { type: 'search', id: 'team-filter', placeholder: 'Filter members', 'aria-label': 'Filter members', autocomplete: 'off' });
    const mfaSel = selectEl('team-mfa', [['enabled', 'MFA enabled'], ['disabled', 'MFA disabled']], 'All MFA status');
    mfaSel.setAttribute('aria-label', 'MFA status');
    const roleSel = selectEl('team-role', ROLE_HELP.map(function (x) { return [x[0], ROLE_NAMES[x[0]]]; }), 'All roles');
    roleSel.setAttribute('aria-label', 'Roles');
    const inviteBtn = h('button', { class: 'btn btn-primary', type: 'button', id: 'team-invite', hidden: true }, icon('plus'), h('span', { text: 'Invite members' }));
    const leaveBtn = h('button', { class: 'btn', type: 'button', id: 'team-leave', 'data-busy': 'Leaving…' }, icon('ext'), h('span', { text: 'Leave team' }));
    const docsBtn = h('button', { class: 'btn', type: 'button', id: 'team-docs', onclick: teamDocs }, icon('docs'), h('span', { text: 'Docs' }));
    const err = h('div', { class: 'form-error' });
    const listHost = h('div', null, loading('Loading members…'));
    const foot = h('p', { class: 'muted small mt-s', id: 'team-count' });
    const invHost = h('div');
    appPage(me, org, [h('span', { class: 'crumb-name', text: 'Team' })],
      h('div', { class: 'container team-page' },
        h('div', { class: 'page-head' },
          h('div', null, h('h1', { text: 'Team' }), h('p', { class: 'muted', text: 'Who is in ' + org.name + ', and what they can do.' })),
          h('div', { class: 'row' }, docsBtn, leaveBtn, inviteBtn)),
        h('div', { class: 'row team-filters mb' }, q, mfaSel, roleSel),
        err, listHost, foot, invHost));
    let data = null;
    function shown() {
      const t = q.value.trim().toLowerCase();
      return data.items.filter(function (m) {
        return (!t || m.email.toLowerCase().indexOf(t) >= 0 || (ROLE_NAMES[m.role] || m.role).toLowerCase().indexOf(t) >= 0) &&
          (!mfaSel.value || (mfaSel.value === 'enabled') === !!m.mfa) && (!roleSel.value || m.role === roleSel.value);
      });
    }
    function canChange(m) {
      if (!data.can_manage) return false;
      if (data.role !== 'owner' && m.role === 'owner') return false;
      if (m.role === 'owner' && data.items.filter(function (x) { return x.role === 'owner'; }).length <= 1) return false; // the last owner stays
      return true;
    }
    function roleCell(m) {
      if (!canChange(m)) return h('span', { class: 'badge plain', text: ROLE_NAMES[m.role] || m.role });
      const opts = (data.grantable_roles || []).slice();
      if (opts.indexOf(m.role) < 0) opts.unshift(m.role);
      const s = h('select', { class: 'team-role-select', 'aria-label': 'Role of ' + m.email },
        opts.map(function (x) { return h('option', { value: x, text: ROLE_NAMES[x] || x, selected: x === m.role }); }));
      s.addEventListener('change', async function () {
        err.replaceChildren();
        const to = s.value;
        if (m.you && (to === 'developer' || to === 'read_only')) {
          const ok = await confirmBox({ title: 'Change your own role?', message: 'You will become ' + ROLE_NAMES[to] + ' and can no longer manage the team.', confirmText: 'Change my role', danger: true });
          if (!ok) { s.value = m.role; return; }
        }
        s.disabled = true;
        try {
          await acct(base + '/members/' + enc(m.account_id), { method: 'PATCH', body: { role: to } });
          toast(m.email + ' is now ' + (ROLE_NAMES[to] || to));
          if (m.you) { S.me = null; session.del('strata.orgtoken.' + org.id); render(); return; }
          await load();
        } catch (e) { if (e instanceof Halt) throw e; s.value = m.role; mount(err, errorBox(e)); }
        finally { if (s.isConnected) s.disabled = false; }
      });
      return s;
    }
    function actionsCell(m) {
      if (m.you || !canChange(m)) return null;
      const b = h('button', { class: 'btn btn-xs btn-ghost', type: 'button', 'data-busy': 'Removing…', 'aria-label': 'Remove ' + m.email, title: 'Remove from team' }, icon('trash'), h('span', { text: 'Remove' }));
      b.addEventListener('click', async function () {
        const ok = await confirmBox({ title: 'Remove ' + m.email + '?', danger: true, confirmText: 'Remove member',
          message: 'They lose access to ' + org.name + ' and its projects at once. AI agent tokens they made for its projects stop working. Project API keys they have seen keep working until you rotate them.' });
        if (!ok) return;
        busy(b, async function () {
          await acct(base + '/members/' + enc(m.account_id), { method: 'DELETE' });
          toast(m.email + ' was removed');
          await load();
        }, err);
      });
      return b;
    }
    function drawMembers() {
      const items = shown();
      const n = data.items.length;
      foot.textContent = (items.length !== n ? items.length + ' of ' : '') + n + (n === 1 ? ' member' : ' members');
      if (!items.length) { mount(listHost, h('div', { class: 'empty small-empty' }, h('p', { class: 'muted', text: 'No members match these filters.' }))); return; }
      mount(listHost, h('div', { class: 'grid-wrap team-wrap' }, h('table', { class: 'grid team-table', id: 'team-table' },
        h('thead', null, h('tr', null, ['Member', 'MFA', 'Role'].concat(data.can_manage ? [''] : []).map(function (c) { return h('th', { scope: 'col' }, h('span', { class: 'th-name', text: c })); }))),
        h('tbody', null, items.map(function (m) {
          return h('tr', { dataset: { email: m.email } },
            h('td', { 'data-label': 'Member', class: 'team-member' }, h('div', { class: 'row nowrap-row' }, avatarInitial(m.email),
              h('span', { class: 'ellipsis', text: m.email }), m.you ? h('span', { class: 'badge accent plain team-you', text: 'YOU' }) : null)),
            h('td', { 'data-label': 'MFA', class: 'team-mfa' }, h('span', { class: 'team-mfa-ic ' + (m.mfa ? 'on' : 'off'), title: m.mfa ? 'Two-factor authentication on' : 'Two-factor authentication off', 'aria-label': m.mfa ? 'MFA enabled' : 'MFA disabled', role: 'img' }, icon(m.mfa ? 'check' : 'x'))),
            h('td', { 'data-label': 'Role' }, roleCell(m)),
            data.can_manage ? h('td', { class: 'actions-col' }, actionsCell(m)) : null);
        })))));
    }
    function inviteLinks(results) {
      const shownLinks = results.filter(function (x) { return x.delivery && x.delivery.link; });
      if (!shownLinks.length) return null;
      return h('div', { class: 'notice demo' },
        h('strong', { text: "Demo mode: email isn't configured on this server" }),
        h('p', { class: 'small', text: 'These invitation links would normally arrive by email. Send each one to the person it is for: it works once, for that address only.' }),
        h('ul', { class: 'team-links' }, shownLinks.map(function (x) {
          return h('li', null, h('span', { class: 'small ellipsis', text: x.email }), copyBtn(x.delivery.link, 'Invitation link', 'btn-xs'));
        })));
    }
    async function loadInvites() {
      if (!data.can_manage) { invHost.replaceChildren(); return; }
      let inv;
      try { inv = await acct(base + '/invitations'); }
      catch (e) { if (e instanceof Halt) throw e; mount(invHost, h('div', { class: 'mt-l' }, errorBox(e, "We couldn't load the invitations"))); return; }
      if (!invHost.isConnected) return;
      const items = inv.items || [];
      const ierr = h('div', { class: 'form-error' });
      const body = !items.length ? h('p', { class: 'muted small', text: 'No pending invitations.' }) :
        h('div', { class: 'grid-wrap team-wrap' }, h('table', { class: 'grid team-table', id: 'team-invites' },
          h('thead', null, h('tr', null, ['Email', 'Role', 'Invited', 'Expires', ''].map(function (c) { return h('th', { scope: 'col' }, h('span', { class: 'th-name', text: c })); }))),
          h('tbody', null, items.map(function (i) {
            const mayAct = data.role === 'owner' || i.role !== 'owner';
            const again = h('button', { class: 'btn btn-xs', type: 'button', 'data-busy': 'Sending…', disabled: !mayAct }, icon('mail'), h('span', { text: 'Resend' }));
            const rev = h('button', { class: 'btn btn-xs btn-ghost', type: 'button', 'data-busy': 'Revoking…', disabled: !mayAct }, icon('x'), h('span', { text: 'Revoke' }));
            again.addEventListener('click', function () {
              busy(again, async function () {
                const out = await acct(base + '/invitations/' + enc(i.id) + '/resend', { method: 'POST' });
                toast('Invitation sent again to ' + i.email);
                await loadInvites();
                if (out.delivery) { const l = inviteLinks([{ email: i.email, delivery: out.delivery }]); if (l) invHost.appendChild(l); }
              }, ierr);
            });
            rev.addEventListener('click', async function () {
              const ok = await confirmBox({ title: 'Revoke the invitation?', message: 'The link sent to ' + i.email + ' stops working.', confirmText: 'Revoke', danger: true });
              if (!ok) return;
              busy(rev, async function () { await acct(base + '/invitations/' + enc(i.id), { method: 'DELETE' }); toast('Invitation revoked'); await loadInvites(); }, ierr);
            });
            return h('tr', { dataset: { email: i.email } },
              h('td', { 'data-label': 'Email' }, h('div', { class: 'row nowrap-row' }, avatarInitial(i.email), h('span', { class: 'ellipsis', text: i.email }))),
              h('td', { 'data-label': 'Role', text: ROLE_NAMES[i.role] || i.role }),
              h('td', { 'data-label': 'Invited', text: fmtAgo(i.last_sent_at) + (i.invited_by ? ' by ' + i.invited_by : '') }),
              h('td', { 'data-label': 'Expires' }, i.state === 'expired' ? h('span', { class: 'badge warn', text: 'Expired' }) : h('span', { text: fmtDate(i.expires_at) })),
              h('td', { class: 'actions-col' }, h('div', { class: 'row row-actions' }, again, rev)));
          }))));
      mount(invHost, h('section', { class: 'mt-l', id: 'team-pending' }, h('h2', { text: 'Pending invitations' }), ierr, body));
    }
    function inviteDialog() {
      const emails = h('textarea', { id: 'invite-emails', rows: '4', placeholder: 'ada@example.com, grace@example.com', autocomplete: 'off', spellcheck: 'false' });
      const role = h('select', { id: 'invite-role' }, (data.grantable_roles || []).map(function (x) { return h('option', { value: x, text: ROLE_NAMES[x], selected: x === 'developer' }); }));
      const help = h('div', { class: 'hint' });
      function upd() { const f = ROLE_HELP.find(function (x) { return x[0] === role.value; }); help.textContent = f ? f[1] : ''; }
      role.addEventListener('change', upd); upd();
      const derr = h('div', { class: 'form-error' });
      const send = h('button', { class: 'btn btn-primary', type: 'button', id: 'invite-send', text: 'Send invitations', 'data-busy': 'Sending…' });
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Close' });
      const out = h('div', { id: 'invite-out' });
      const m = modal({ title: 'Invite members', body: h('div', { class: 'stack' },
        h('div', { class: 'field' }, h('label', { for: 'invite-emails', text: 'Email addresses' }), emails, h('div', { class: 'hint', text: 'Separate addresses with commas or new lines. Up to 50 at a time.' })),
        h('div', { class: 'field' }, h('label', { for: 'invite-role', text: 'Role' }), role, help), derr, out), foot: [cancel, send] });
      cancel.addEventListener('click', function () { m.close(); });
      send.addEventListener('click', function () {
        derr.replaceChildren();
        const list = emails.value.split(/[,;\s]+/).map(function (x) { return x.trim(); }).filter(Boolean);
        if (!list.length) { mount(derr, errorBox({ message: 'Enter at least one email address' })); emails.focus(); return; }
        if (list.length > 50) { mount(derr, errorBox({ message: 'At most 50 addresses at a time' })); return; }
        busy(send, async function () {
          const res = await acct(base + '/invitations', { method: 'POST', body: { emails: emails.value, role: role.value } });
          const rs = res.results || [];
          const sent = rs.filter(function (x) { return x.status === 'invited'; }).length;
          const already = rs.filter(function (x) { return x.status === 'already_member'; }).map(function (x) { return x.email; });
          const waiting = rs.filter(function (x) { return x.status === 'already_invited'; }).map(function (x) { return x.email; });
          toast(sent ? (sent === 1 ? 'Invitation sent' : sent + ' invitations sent') : 'No new invitations sent');
          await loadInvites();
          const links = inviteLinks(rs);
          if (!links && !already.length && !waiting.length) { m.close(); return; }
          emails.value = '';
          mount(out, links,
            already.length ? h('div', { class: 'notice info mt-s' }, h('span', { class: 'small', text: 'Already members: ' + already.join(', ') })) : null,
            waiting.length ? h('div', { class: 'notice info mt-s' }, h('span', { class: 'small', text: 'Invited a moment ago, not sent again: ' + waiting.join(', ') })) : null);
        }, derr);
      });
    }
    inviteBtn.addEventListener('click', function () { if (data) inviteDialog(); });
    leaveBtn.addEventListener('click', async function () {
      const ok = await confirmBox({ title: 'Leave ' + org.name + '?', danger: true, confirmText: 'Leave team', requireText: org.name,
        message: 'You lose access to its projects at once. To come back, someone has to invite you again.' });
      if (!ok) return;
      busy(leaveBtn, async function () {
        await acct(base + '/leave', { method: 'POST' });
        session.del('strata.orgtoken.' + org.id);
        if (local.get('strata.lastOrg') === org.id) local.del('strata.lastOrg');
        S.me = null;
        toast('You left ' + org.name);
        go('/dashboard', true);
      }, err);
    });
    [q, mfaSel, roleSel].forEach(function (el) { el.addEventListener(el === q ? 'input' : 'change', function () { if (data) drawMembers(); }); });
    async function load() {
      const d = await acct(base + '/members');
      if (!alive(my)) return;
      data = d;
      inviteBtn.hidden = !d.can_manage;
      const owners = d.items.filter(function (m) { return m.role === 'owner'; }).length;
      const lastOwner = d.role === 'owner' && owners <= 1;
      leaveBtn.disabled = lastOwner;
      leaveBtn.title = lastOwner ? 'You are the only owner: make someone else an owner first' : '';
      drawMembers();
    }
    try { await load(); } catch (e) { if (e instanceof Halt) throw e; mount(listHost, errorBox(e, "We couldn't load the team")); return; }
    if (alive(my)) await loadInvites();
  }

  // An invitation link (/dashboard/invite?token=...). The token moves out of the address bar into
  // this tab's storage at once. Joining needs the invited email: signed in as someone else, the
  // page says so and offers to switch; it never switches accounts by itself (as verify links ask).
  const INVITE_KEY = 'strataInvite'; // not "strata.": signing in or out (clearAll) keeps it
  async function rInvite(my) {
    setTitle('Invitation');
    const p = new URLSearchParams(location.search);
    if (p.get('token')) { session.set(INVITE_KEY, p.get('token')); history.replaceState(null, '', '/dashboard/invite'); }
    const token = session.get(INVITE_KEY);
    const card = h('div', { class: 'auth-card' }, loading('Opening your invitation…'));
    authLayout(card);
    if (!token) {
      mount(card, h('h1', { text: 'This link is incomplete' }), h('p', { class: 'muted', text: 'Open the full invitation link from your email.' }),
        h('div', { class: 'row' }, h('a', { class: 'btn btn-primary', href: '/dashboard', text: 'Go to the dashboard' })));
      return;
    }
    let inv;
    try { inv = await request('/strata/v1/invitations/lookup', { method: 'POST', body: { token: token }, token: S.token || undefined }); }
    catch (e) {
      if (!alive(my)) return;
      session.del(INVITE_KEY);
      mount(card, h('div', { class: 'big-icon' }, icon('mail')), h('h1', { text: "This invitation can't be used" }), errorBox(e),
        h('div', { class: 'row' }, h('a', { class: 'btn btn-primary', href: '/dashboard', text: 'Go to the dashboard' })));
      return;
    }
    if (!alive(my)) return;
    const err = h('div', { class: 'form-error' });
    const head = [h('div', { class: 'big-icon' }, icon('users')),
      h('h1', null, 'Join ', h('span', { text: inv.organization.name })),
      h('p', { class: 'muted' }, inv.invited_by ? h('span', { text: inv.invited_by + ' invited ' }) : 'You were invited as ',
        h('strong', { text: inv.email }), inv.invited_by ? ' to join as ' : ', as ', h('strong', { text: inv.role_label || ROLE_NAMES[inv.role] }), '.')];
    function joined(r) {
      session.del(INVITE_KEY);
      S.me = r.account || null;
      toast('You joined ' + inv.organization.name);
      go('/dashboard/org/' + enc(inv.organization.id), true);
    }
    if (S.token && inv.signed_in_as && inv.email_matches) {
      const btn = h('button', { class: 'btn btn-primary btn-block', type: 'button', id: 'invite-accept', text: 'Accept invitation', 'data-busy': 'Joining…' });
      btn.addEventListener('click', function () {
        busy(btn, async function () { joined(await acct('/invitations/accept', { method: 'POST', body: { token: token } })); }, err);
      });
      mount(card, head, h('p', { class: 'small' }, 'Signed in as ', h('strong', { text: inv.signed_in_as }), '.'), err, btn,
        h('p', { class: 'auth-alt' }, h('a', { href: '/dashboard', text: 'Not now' })));
      return;
    }
    if (S.token && inv.signed_in_as) {
      const sw = h('button', { class: 'btn btn-primary', type: 'button', id: 'invite-switch', text: 'Sign out and continue', 'data-busy': 'Signing out…' });
      sw.addEventListener('click', function () {
        busy(sw, async function () {
          try { await request('/strata/v1/signout', { method: 'POST', token: S.token }); } catch (e) { /* signing out locally either way */ }
          clearAll();
          render();
        }, err);
      });
      mount(card, head,
        h('div', { class: 'notice warn', role: 'alert', id: 'invite-mismatch' }, h('strong', null, 'You are signed in as ', h('span', { text: inv.signed_in_as })),
          h('p', { class: 'small' }, 'This invitation is for ', h('span', { style: { fontWeight: '600' }, text: inv.email }), '. To accept it, sign out, then sign in or create an account with that address.')),
        err, h('div', { class: 'row mt' }, sw, h('a', { class: 'btn', href: '/dashboard', text: 'Stay signed in' })));
      return;
    }
    if (S.token) clearAll(); // the session had ended
    // Not signed in: create the account here (the link proves the address), or sign in.
    const pw = pwField('inv-pw', 'new-password');
    const btn = h('button', { class: 'btn btn-primary btn-block', type: 'submit', text: 'Create account and join', 'data-busy': 'Creating account…' });
    const form = h('form', { novalidate: true, id: 'invite-signup' },
      h('div', { class: 'field' }, h('label', { for: 'inv-email', text: 'Email' }), h('input', { type: 'email', id: 'inv-email', value: inv.email, readOnly: true, autocomplete: 'username' })),
      h('div', { class: 'field' }, h('label', { for: 'inv-pw', text: 'Choose a password' }), pw.el, h('div', { class: 'hint', text: 'At least 8 characters.' })),
      err, btn);
    const signinHref = '/dashboard/sign-in?next=' + enc('/dashboard/invite') + '&email=' + enc(inv.email);
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      err.replaceChildren();
      if (pw.input.value.length < 8) { mount(err, errorBox({ message: 'Your password needs at least 8 characters' })); pw.input.focus(); return; }
      busy(btn, async function () {
        let r;
        try { r = await request('/strata/v1/invitations/signup', { method: 'POST', body: { token: token, password: pw.input.value } }); }
        catch (e) {
          if (e.status === 409 && e.details && e.details.signin_required) {
            mount(err, h('div', { class: 'notice info', role: 'alert' }, h('strong', { text: 'You already have a Strata account' }),
              h('p', { class: 'small' }, 'Sign in as ', h('span', { style: { fontWeight: '600' }, text: inv.email }), ' to accept.'), h('a', { class: 'btn btn-sm btn-primary', href: signinHref, text: 'Sign in' })));
            return;
          }
          throw e;
        }
        clearAll();
        setSession(r.session, r.account);
        joined(r);
      }, err);
    });
    mount(card, head, h('h2', { class: 'mt', text: 'New to Strata?' }), form,
      h('p', { class: 'auth-alt' }, 'Already have an account? ', h('a', { href: signinHref, id: 'invite-signin', text: 'Sign in as ' + inv.email }),
        h('br'), h('span', { class: 'small muted', text: 'GitHub, Google and passkeys work too, if their email is ' + inv.email + '.' })));
  }

  // ---------------------------------------------------------------- organizations
  const AUDIENCE =[['personal', 'Personal'], ['company', 'Company'], ['agency', 'Agency'], ['education', 'Education'], ['other', 'Other']];
  const BUILDING = [['ai-agent', 'AI agent or assistant'], ['saas', 'SaaS application'], ['internal-tool', 'Internal tool'], ['mobile-web-app', 'Mobile or web app'],
    ['ecommerce', 'Online store or marketplace'], ['data-analytics', 'Data pipeline or analytics'], ['api-backend', 'API for an existing product'],
    ['game', 'Game or interactive app'], ['iot', 'IoT or device backend'], ['learning', 'Learning or a side project'], ['other', 'Other'], ['prefer-not', 'Prefer not to say']];
  const CODING = [['yes', 'Yes'], ['learning', "I'm learning"], ['no', 'No']];
  function selectEl(id, options, placeholder, value) {
    const s = h('select', { id: id });
    if (placeholder) s.appendChild(h('option', { value: '', text: placeholder }));
    options.forEach(function (o) { s.appendChild(h('option', { value: o[0], text: o[1], selected: o[0] === value })); });
    return s;
  }

  async function rNewOrg(my) {
    setTitle('New organization');
    if (!S.token) { go('/dashboard/sign-in', true); return; }
    const me = await loadMe();
    if (!alive(my)) return;
    const local_ = (me.email || '').split('@')[0] || 'My';
    const name = h('input', { type: 'text', id: 'org-name', maxlength: '100', required: true, value: local_ + "'s Org", autofocus: true });
    const plan = selectEl('org-plan', [['free', 'Free – $0/month'], ['pro', 'Pro – pay as you go']], null, 'free');
    const planHint = h('div', { class: 'hint' });
    // An account may hold a limited number of Free organizations it created (CP_MAX_FREE_ORGS_PER_ACCOUNT);
    // the server refuses one more (403, limit_reached) and the form shows its message.
    const fo = me.free_organizations || {};
    const freeFull = !!fo.limit && fo.used >= fo.limit;
    const freeNote = h('div', { class: 'notice warn small mt', role: 'status', hidden: true },
      h('strong', { text: "You've reached the limit of " + fo.limit + ' Free organizations' }),
      h('p', { text: 'Delete an unused Free organization, or upgrade one to a paid plan. Or choose Pro for this one.' }));
    function updHint() {
      planHint.textContent = plan.value === 'pro'
        ? 'Usage-based compute and storage with no monthly minimum. Up to 100 projects, 100 GB of storage, and databases that don\'t have to pause when idle.'
        : '2 projects and 1 GB of storage. Databases pause when idle and wake on the next request.'
          + (fo.limit ? ' An account can create up to ' + fo.limit + ' Free organizations.' : '');
      freeNote.hidden = !(freeFull && plan.value === 'free');
    }
    plan.addEventListener('change', updHint); updHint();
    const aud = selectEl('org-aud', AUDIENCE, 'Choose one');
    const bld = selectEl('org-bld', BUILDING, 'Choose one');
    const cod = selectEl('org-cod', CODING, 'Choose one');
    const err = h('div', { class: 'form-error' });
    const btn = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Create organization', 'data-busy': 'Creating…' });
    const cancelHref = (me.organizations && me.organizations.length) ? '/dashboard' : null;
    const body = h('div', { class: 'narrow-page' });
    const form = h('form', { class: 'card', novalidate: true },
      h('h1', { text: 'Create a new organization' }),
      h('p', { class: 'muted', text: 'Organizations hold your projects and your plan. You can create more later, for example one per client or team.' }),
      h('div', { class: 'field' }, h('label', { for: 'org-name', text: 'Name' }), name, h('div', { class: 'hint', text: "Your company, team or project name. You can change it later." })),
      h('div', { class: 'field' }, h('label', { for: 'org-plan', text: 'Plan' }), plan, planHint, freeNote),
      h('details', { class: 'survey' },
        h('summary', null, h('span', { text: 'Help us improve Strata' }), h('span', { class: 'muted small', text: ' (optional)' })),
        h('div', { class: 'survey-body' },
          h('div', { class: 'field' }, h('label', { for: 'org-aud', text: 'Who is this organization for?' }), aud),
          h('div', { class: 'field' }, h('label', { for: 'org-bld', text: 'What are you building?' }), bld),
          h('div', { class: 'field' }, h('label', { for: 'org-cod', text: 'Do you know how to code?' }), cod))),
      err,
      h('div', { class: 'form-actions' },
        cancelHref ? h('a', { class: 'btn', href: cancelHref, text: 'Cancel' }) : h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: signOut, title: 'Sign out' }),
        btn));
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      const n = name.value.trim();
      if (!n) { mount(err, errorBox({ message: 'Give your organization a name' })); name.focus(); return; }
      busy(btn, async function () {
        const payload = { name: n, plan: plan.value };
        if (aud.value) payload.audience = aud.value;
        if (bld.value) payload.building = bld.value;
        if (cod.value) payload.coding = cod.value;
        const org = await acct('/orgs', { method: 'POST', body: payload });
        S.me = null;
        await waitOrgReady(org, body);
        if (!alive(my)) return;
        toast('Organization created');
        go('/dashboard/org/' + enc(org.id));
      }, err);
    });
    mount(body, form);
    appPage(me, null, [h('span', { class: 'crumb-name', text: 'New organization' })], body);
  }

  async function waitOrgReady(org, host) {
    const status = h('p', { class: 'muted', text: 'Setting up billing, quotas and permissions…' });
    mount(host, h('div', { class: 'card center-text' }, h('div', { class: 'spinner big' }), h('h2', { class: 'mt', text: 'Preparing ' + org.name }), status));
    const deadline = Date.now() + 90000;
    while (Date.now() < deadline) {
      try {
        const t = await cp(org.id, '/v1/tenants/' + enc(org.id));
        if (t.state === 'ready') return t;
        if (t.state === 'failed' || t.state === 'suspended') throw new ApiError(500, { error: { message: 'Organization setup stopped: ' + (t.state_reason || t.state), next_step: 'Contact support with the organization ID ' + org.id + '.' } });
        const checks = t.onboarding_checks || {};
        const done = Object.keys(checks).filter(function (k) { return checks[k] === 'pass'; }).length;
        const total = Object.keys(checks).length;
        status.textContent = total ? 'Running setup checks: ' + done + ' of ' + total + ' done…' : 'Setting up billing, quotas and permissions…';
      } catch (e) { if (e instanceof Halt || e.status === 500) throw e; }
      await sleep(1200);
    }
    throw new ApiError(504, { error: { message: 'Your organization is taking longer than expected to set up', next_step: 'Reload the page in a minute.' } });
  }

  async function rOrg(orgId, my) {
    if (!S.token) { signedOut(); return; }
    const r = await requireOrg(orgId);
    if (!alive(my)) return;
    const me = r.me, org = r.org;
    local.set('strata.lastOrg', org.id);
    setTitle(org.name);
    const newBtn = h('a', { class: 'btn btn-primary', href: '/dashboard/org/' + enc(org.id) + '/new-project' }, icon('plus'), h('span', { text: 'New project' }));
    const list = h('div', null, loading('Loading projects…'));
    const body = h('div', { class: 'container' },
      h('div', { class: 'page-head' },
        h('div', null, h('h1', { text: 'Projects' }), h('p', { class: 'muted', text: org.name + ' · ' + (org.plan === 'pro' ? 'Pro plan (pay as you go)' : 'Free plan') + ' · ' + org.region })),
        h('div', { class: 'row' }, h('a', { class: 'btn', href: '/dashboard/org/' + enc(org.id) + '/team', id: 'org-team' }, icon('users'), h('span', { text: 'Team' })),
          h('a', { class: 'btn', href: '/dashboard/org/' + enc(org.id) + '/settings' }, icon('settings'), h('span', { text: 'Settings' })), newBtn)),
      list);
    appPage(me, org, null, body);

    // A new organization finishes onboarding before it can hold projects.
    let tenant = null;
    try { tenant = await cp(org.id, '/v1/tenants/' + enc(org.id)); } catch (e) { if (e instanceof Halt) throw e; }
    if (tenant && tenant.state !== 'ready') {
      newBtn.setAttribute('aria-disabled', 'true'); newBtn.style.pointerEvents = 'none';
      await waitOrgReady(Object.assign({}, org, { name: org.name }), list);
      if (!alive(my)) return;
      newBtn.removeAttribute('aria-disabled'); newBtn.style.pointerEvents = '';
    }
    await loadProjects(org, list, my);
  }

  async function loadProjects(org, list, my) {
    let data;
    try { data = await cp(org.id, '/v1/projects'); }
    catch (e) { if (e instanceof Halt) throw e; mount(list, errorBox(e, "We couldn't load your projects"), h('button', { class: 'btn mt', type: 'button', text: 'Try again', onclick: function () { mount(list, loading()); loadProjects(org, list, my); } })); return; }
    if (!alive(my)) return;
    const items = ((data && (data.items || data.projects)) || (Array.isArray(data) ? data : [])).filter(function (p) { return p.state !== 'deleted'; });
    if (!items.length) {
      mount(list, h('div', { class: 'empty' },
        h('div', { class: 'big-icon' }, logoMark()),
        h('h2', { text: 'Start your first project' }),
        h('p', { class: 'muted', text: 'Each project comes with its own Postgres database, REST API, user sign-in and file storage.' }),
        h('a', { class: 'btn btn-primary', href: '/dashboard/org/' + enc(org.id) + '/new-project' }, icon('plus'), h('span', { text: 'New project' }))));
      return;
    }
    items.sort(function (a, b) { return String(b.created_at).localeCompare(String(a.created_at)); });
    const grid = h('div', { class: 'project-grid' }, items.map(function (p) {
      return h('a', { class: 'project-card', href: '/dashboard/org/' + enc(org.id) + '/project/' + enc(p.id) },
        h('div', { class: 'row between nowrap-row' }, h('h3', { class: 'ellipsis', text: p.name }), projectBadge(p.state, false, p.auto_pause)),
        h('div', { class: 'project-meta' },
          h('span', null, icon('globe'), h('span', { text: p.region || org.region })),
          h('span', { text: 'Created ' + fmtDate(p.created_at) })),
        h('div', { class: 'mono small muted ellipsis', text: p.id }));
    }));
    const limit = org.plan === 'pro' ? 100 : 2;
    mount(list, grid, h('p', { class: 'muted small mt', text: items.length + ' of ' + limit + ' projects used on the ' + (org.plan === 'pro' ? 'Pro' : 'Free') + ' plan.' }));
    // Keep provisioning or deleting cards fresh.
    if (items.some(function (p) { return ['creating', 'deleting', 'suspending', 'resuming'].indexOf(p.state) >= 0; })) {
      await sleep(2500);
      if (alive(my) && list.isConnected) loadProjects(org, list, my);
    }
  }

  async function rNewProject(orgId, my) {
    if (!S.token) { signedOut(); return; }
    const r = await requireOrg(orgId);
    if (!alive(my)) return;
    const me = r.me, org = r.org;
    setTitle('New project');
    const name = h('input', { type: 'text', id: 'p-name', maxlength: '80', autocomplete: 'off', spellcheck: 'false', placeholder: 'my-app', autofocus: true });
    const slug = h('code', { text: '…' });
    const slugLine = h('div', { class: 'hint' }, 'Your project will be named ', slug, '. Lowercase letters, digits and hyphens, up to 63 characters.');
    function upd() { const s = slugify(name.value); slug.textContent = s || '…'; }
    name.addEventListener('input', upd);
    const err = h('div', { class: 'form-error' });
    const usage = h('div');
    const btn = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Create project', 'data-busy': 'Creating…' });
    const planNote = org.plan === 'pro'
      ? h('div', { class: 'notice' }, h('strong', { text: 'Pro plan (pay as you go)' }), h('span', { class: 'small', text: 'Compute and storage are billed by usage. Up to 100 projects; databases do not have to pause when idle.' }))
      : h('div', { class: 'notice' }, h('strong', { text: 'Free plan' }), h('span', { class: 'small', text: 'Up to 2 projects and 1 GB of storage. The database pauses after a period of inactivity and wakes on the next request.' }));
    const form = h('form', { class: 'card', novalidate: true },
      h('h1', { text: 'Create a new project' }),
      h('p', { class: 'muted' }, 'Your project gets its own Postgres database with an API, auth and storage in ', h('strong', { text: org.name }), '.'),
      h('div', { class: 'field' }, h('label', { for: 'p-name', text: 'Project name' }), name, slugLine),
      h('div', { class: 'field' }, h('label', { for: 'p-region', text: 'Region' }), h('input', { type: 'text', id: 'p-region', readOnly: true, value: org.region || 'Default region' }),
        h('div', { class: 'hint', text: "Projects run in your organization's home region." })),
      planNote, usage, err,
      h('div', { class: 'form-actions' }, h('a', { class: 'btn', href: '/dashboard/org/' + enc(org.id), text: 'Cancel' }), btn));
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      const s = slugify(name.value);
      if (!s) { mount(err, errorBox({ message: 'Enter a project name', next_step: 'Use letters, digits or hyphens.' })); name.focus(); return; }
      busy(btn, async function () {
        const tok = await orgToken(org.id);
        try {
          const res = await cp(org.id, '/v1/projects', { method: 'POST', body: { workspace_id: tok.workspace_id, name: s } });
          const pid = (res.project && res.project.id) || (res.operation && res.operation.project_id);
          if (!pid) throw new ApiError(500, { error: { message: 'The project was accepted but no ID came back', next_step: 'Check your project list in a moment.' } });
          if (res.operation && res.operation.id) session.set('strata.op.' + pid, res.operation.id);
          go('/dashboard/org/' + enc(org.id) + '/project/' + enc(pid));
        } catch (e) {
          if (e.code === 'quota_exceeded') {
            mount(err, h('div', { class: 'notice warn', role: 'alert' }, h('strong', { text: "You've reached your plan's project limit" }),
              h('p', { class: 'small', text: cap(e.message) + '. ' + (e.next_step || '') }),
              h('p', { class: 'small', text: 'Delete a project you no longer need from its Settings tab, or create a Pro organization for up to 100 projects.' }),
              h('div', { class: 'row' }, h('a', { class: 'btn btn-sm', href: '/dashboard/org/' + enc(org.id), text: 'View projects' }), h('a', { class: 'btn btn-sm', href: '/dashboard/new-org', text: 'New organization' }))));
            return;
          }
          throw e;
        }
      }, err);
    });
    const body = h('div', { class: 'narrow-page' }, form);
    appPage(me, org, [h('span', { class: 'crumb-name', text: 'New project' })], body);
    try {
      const data = await cp(org.id, '/v1/projects');
      const n = ((data && data.items) || []).filter(function (p) { return p.state !== 'deleted'; }).length;
      const limit = org.plan === 'pro' ? 100 : 2;
      if (alive(my)) mount(usage, h('p', { class: 'small muted mt-s', text: 'You are using ' + n + ' of ' + limit + ' projects.' }));
    } catch (e) { /* only informational */ }
  }

  // ---------------------------------------------------------------- project shell
  // [key, label, icon]; an entry without an icon is a section heading.
  const TABS = [
    ['overview', 'Overview', 'home'], ['engines', 'Engines', 'engine'], ['analytics', 'Analytics', 'chart'], ['dashboards', 'Dashboards', 'grid'], ['pipelines', 'Pipelines', 'pipe'], ['transformations', 'Transformations', 'flow'], ['agents', 'AI agents', 'agent'],
    ['tables', 'Table editor', 'table'], ['sql', 'SQL editor', 'sql'], ['notebooks', 'Notebooks', 'docs'], ['database', 'Database', 'database'], ['terminal', 'Terminal', 'terminal'], ['teradata', 'Teradata SQL', 'sql'], ['branches', 'Branches', 'branch'], ['backups', 'Backups', 'backup'],
    ['auth', 'Authentication', 'users'], ['storage', 'Storage', 'storage'], ['functions', 'Functions', 'bolt'], ['cache', 'Cache', 'gauge'], ['docs', 'API docs', 'docs'],
    ['-obs', 'Observability'], ['logs', 'Logs', 'list'], ['reports', 'Reports', 'gauge'], ['alerts', 'Alerts', 'bell'], ['operations', 'Operations', 'ops'],
    ['-end', ''], ['settings', 'Settings', 'settings']
  ];
  const TAB_FN = {};
  const USABLE = ['ready', 'suspended', 'suspending', 'resuming', 'updating', 'scaling', 'degraded', 'unavailable'];

  async function rProject(orgId, pid, tab, my) {
    if (!S.token) { signedOut(); return; }
    tab = tab || 'overview';
    if (!TAB_FN[tab]) { go('/dashboard/org/' + enc(orgId) + '/project/' + enc(pid), true); return; }
    const key = orgId + '/' + pid;
    if (shell && shell.key === key && shell.root.isConnected) { showTab(tab, my); return; }
    dropShell();
    const r = await requireOrg(orgId);
    if (!alive(my)) return;
    const ctx = { orgId: orgId, pid: pid, org: r.org, me: r.me };
    mount(app, h('div', { class: 'app' }, topbar(r.me, r.org, null), h('main', { class: 'page' }, loading('Loading project…'))));
    let p;
    try { p = await getProject(ctx, true); }
    catch (e) {
      if (e instanceof Halt) throw e;
      if (e.status === 404) {
        appPage(r.me, r.org, null, h('div', { class: 'narrow-page' }, h('div', { class: 'card' }, h('h1', { text: 'Project not found' }),
          h('p', { class: 'muted', text: 'This project does not exist in ' + r.org.name + ', or it has been deleted.' }),
          h('a', { class: 'btn btn-primary', href: '/dashboard/org/' + enc(orgId), text: 'Back to projects' }))));
        return;
      }
      throw e;
    }
    if (!alive(my)) return;
    ctx.project = p;
    setTitle(p.name);
    if (USABLE.indexOf(p.state) < 0) { await provisioning(ctx, my); return; }
    buildShell(ctx);
    showTab(tab, my);
  }

  function buildShell(ctx) {
    const p = ctx.project;
    const base = '/dashboard/org/' + enc(ctx.orgId) + '/project/' + enc(ctx.pid);
    const links = {};
    const nav = h('nav', { class: 'side-nav', 'aria-label': 'Project' }, TABS.map(function (t) {
      if (!t[2]) return t[1] ? h('div', { class: 'side-section', role: 'presentation', text: t[1] }) : h('div', { class: 'side-sep', role: 'presentation' });
      const a = h('a', { href: base + (t[0] === 'overview' ? '' : '/' + t[0]), class: 'side-link' }, icon(t[2]), h('span', { text: t[1] }));
      links[t[0]] = a; return a;
    }));
    const badgeHost = h('span', null, projectBadge(p.state, false, p.auto_pause));
    const content = h('section', { class: 'content' });
    const pauseHost = h('div', { class: 'pause-banner' });
    const projCrumb = h('span', { class: 'crumb-project' }, h('span', { class: 'crumb-name', text: p.name }), badgeHost);
    const menuBtn = h('button', { class: 'btn btn-sm side-toggle', type: 'button', 'aria-label': 'Project menu', onclick: function () { document.body.classList.toggle('side-open'); } }, icon('menu'), h('span', { class: 'side-toggle-label', text: 'Menu' }));
    const ai = assistantDrawer(ctx);
    const root = h('div', { class: 'app' });
    const panel = termPanel(root);
    mount(root,
      topbar(ctx.me, ctx.org, [projCrumb], [panel.button, ai.button]),
      h('div', { class: 'project-layout' },
        h('aside', { class: 'sidebar' }, h('div', { class: 'side-head' }, h('div', { class: 'side-title ellipsis', text: p.name }), h('div', { class: 'mono small muted ellipsis', text: p.id })), nav),
        h('div', { class: 'main-col' }, h('div', { class: 'mobile-tabbar' }, menuBtn, h('span', { class: 'mobile-tab-name' })), pauseHost, content, panel.el)),
      ai.scrim, ai.el);
    ai.root = root;
    mount(app, root);
    shell = { key: ctx.orgId + '/' + ctx.pid, root: root, content: content, links: links, ctx: ctx, badgeHost: badgeHost, pauseHost: pauseHost, base: base, tabName: root.querySelector('.mobile-tab-name'), ai: ai, panel: panel, term: null };
    ctx.base = base;
    // The header badge also says when the database sleeps while an analytics session runs.
    let headerSeq = 0;
    ctx.refreshBadge = function () {
      const my = ++headerSeq, state = ctx.project.state, ap = ctx.project.auto_pause;
      mount(pauseHost, pauseBanner(ctx));
      if (autoPaused(ap)) { mount(badgeHost, projectBadge(state, false, ap)); return; }
      mount(badgeHost, projectBadge(state, ctx.analyticsActive));
      listResources(ctx).then(function (items) {
        if (my !== headerSeq || !badgeHost.isConnected) return;
        const main = items.find(function (r) { return r.service === 'mercury' && r.kind === 'endpoint' && r.name === 'main-rw'; });
        ctx.analyticsActive = items.some(function (r) { return r.service === 'analytics' && r.kind === 'session' && r.state === 'ready'; });
        const sleeping = state === 'suspended' || (state === 'ready' && main && main.state === 'suspended');
        mount(badgeHost, projectBadge(sleeping ? 'suspended' : state, ctx.analyticsActive));
      }, function () { /* the plain state badge stays */ });
    };
    ctx.setState = function (state, ap) { ctx.project.state = state; if (ap) ctx.project.auto_pause = ap; ctx.refreshBadge(); };
    ctx.refreshBadge();
  }

  function showTab(tab, my) {
    const t = TABS.find(function (x) { return x[0] === tab; });
    Object.keys(shell.links).forEach(function (k) { shell.links[k].classList.toggle('active', k === tab); if (k === tab) shell.links[k].setAttribute('aria-current', 'page'); else shell.links[k].removeAttribute('aria-current'); });
    shell.tabName.textContent = t[1];
    shell.tab = tab;
    document.body.classList.remove('side-open');
    setTitle(t[1] + ' · ' + shell.ctx.project.name);
    const el = h('div', { class: 'tab tab-' + tab });
    mount(shell.content, el);
    shell.content.scrollTop = 0;
    // Paused for inactivity: pages that need the database show how to restore it instead.
    const fn = autoPaused(shell.ctx.project.auto_pause) && PAUSE_SAFE_TABS.indexOf(tab) < 0 ? pausedPage : TAB_FN[tab];
    Promise.resolve().then(function () { return fn(shell.ctx, el, my); }).catch(function (e) {
      if (e instanceof Halt || !el.isConnected) return;
      mount(el, errorBox(e, "This page couldn't load"), h('button', { class: 'btn mt', type: 'button', text: 'Try again', onclick: function () { showTab(tab, my); } }));
    });
  }

  // ---------------------------------------------------------------- inactive Free projects are paused
  // Tabs that work without the database: everything else shows the paused page while paused.
  const PAUSE_SAFE_TABS = ['settings', 'backups', 'logs', 'reports', 'alerts', 'operations'];
  function canRestore(ctx) { return ['owner', 'admin', 'developer'].indexOf(ctx.org.role) >= 0; }
  function apDays(n) { n = Number(n); return n + (n === 1 ? ' day' : ' days'); }
  async function downloadPauseBackup(ctx, b, btn) {
    return busy(btn, async function () {
      const res = await cp(ctx.orgId, '/v1/projects/' + enc(ctx.pid) + '/backups/' + enc(b.id) + '/download', { raw: true });
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = h('a', { href: url, download: ctx.project.name + '-' + (b.branch || 'main') + '-' + b.id + '.dump', hidden: true });
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
      toast('Backup downloaded (' + fmtBytes(blob.size) + ')');
    });
  }
  function pauseDownloads(ctx, ap, primary) {
    return (ap.backups || []).map(function (b) {
      const btn = h('button', { class: 'btn' + (primary ? ' btn-primary' : ''), type: 'button', 'data-busy': 'Downloading…' }, icon('download'),
        h('span', { text: 'Download ' + (b.branch && b.branch !== 'main' ? b.branch : 'your data') + ' (' + fmtBytes(b.size_bytes) + ')' }));
      btn.addEventListener('click', function () { downloadPauseBackup(ctx, b, btn); });
      return btn;
    });
  }
  async function restoreProject(ctx, btn) {
    return busy(btn, async function () {
      const r = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + ':restore', { method: 'POST' });
      toast('Restoring ' + ctx.project.name + '. This takes a few seconds.');
      ctx.project.auto_pause = r.auto_pause || Object.assign({}, ctx.project.auto_pause, { state: 'restoring' });
      ctx.refreshBadge();
      for (let i = 0; i < 90; i++) {
        await sleep(1500);
        const q = await getProject(ctx, true);
        ctx.project = q;
        ctx.refreshBadge();
        if (!autoPaused(q.auto_pause)) { toast(q.name + ' is restored'); dropShell(); render(); return; }
        if (q.auto_pause.state === 'paused') throw new Error((q.auto_pause.last_error || 'The restore did not finish') + '. See Operations for details.');
      }
    });
  }
  // The banner above every page: a warning before the pause, or the paused state with Restore.
  function pauseBanner(ctx) {
    const ap = ctx.project.auto_pause;
    if (!ap || (!ap.eligible && !autoPaused(ap))) return null;
    if (ap.state === 'warned') {
      return h('div', { class: 'notice warn', role: 'status' },
        h('strong', { text: 'This project will be paused on ' + fmtDate(ap.pause_at, true) + ' if it stays inactive' }),
        h('p', { class: 'small', text: 'It has had no activity since ' + fmtDate(ap.last_activity_at, true) + '. Free projects with no activity for ' + apDays(ap.pause_after_days) +
          ' are paused: the database stops, and its API and connections are refused until someone restores it. To keep it active, use it: call its API, connect to its database, or run a query in the SQL editor. Pro projects are never paused.' }),
        h('div', { class: 'row' }, h('a', { class: 'btn btn-sm', href: ctx.base + '/sql' }, icon('sql'), h('span', { text: 'Open the SQL editor' }))));
    }
    if (ap.state === 'expired') {
      return h('div', { class: 'notice danger', role: 'status' },
        h('strong', { text: 'This project can no longer be restored — download your data' }),
        h('p', { class: 'small', text: 'It was paused for inactivity on ' + fmtDate(ap.paused_at) + ' and not restored by ' + fmtDate(ap.restore_until) + ', so its database was deleted. The backup taken before the pause is kept.' }),
        h('div', { class: 'row' }, pauseDownloads(ctx, ap, false)));
    }
    if (ap.state === 'restoring') {
      return h('div', { class: 'notice info', role: 'status' }, h('strong', null, h('span', { class: 'spinner' }), ' Restoring this project…'),
        h('p', { class: 'small', text: 'Its database is starting again. This takes a few seconds; the page reloads when it is ready.' }));
    }
    if (ap.state === 'paused' || ap.state === 'pausing') {
      const btn = h('button', { class: 'btn btn-sm btn-primary', type: 'button', disabled: !canRestore(ctx), 'data-busy': 'Restoring…', title: canRestore(ctx) ? '' : 'Owners, administrators and developers can restore it' }, icon('refresh'), h('span', { text: 'Restore project' }));
      btn.addEventListener('click', function () { restoreProject(ctx, btn); });
      return h('div', { class: 'notice warn', role: 'status' },
        h('strong', { text: ap.state === 'pausing' ? 'This project is being paused for inactivity' : 'This project is paused for inactivity' }),
        h('p', { class: 'small', text: (ap.paused_at ? 'Paused on ' + fmtDate(ap.paused_at) + '. ' : '') + 'Its API and database connections are refused, and it doesn\'t wake up on its own.' +
          (ap.restore_until ? ' Restore it by ' + fmtDate(ap.restore_until) + '.' : ' Restore it to use it again.') }),
        ap.state === 'paused' ? h('div', { class: 'row' }, btn) : null);
    }
    return null;
  }
  // In place of a page that needs the database, while the project is paused for inactivity.
  async function pausedPage(ctx, el) {
    const ap = ctx.project.auto_pause || {};
    const expired = ap.state === 'expired';
    const btn = h('button', { class: 'btn btn-primary', type: 'button', disabled: !canRestore(ctx) || ap.state !== 'paused', 'data-busy': 'Restoring…' }, icon('refresh'), h('span', { text: 'Restore project' }));
    btn.addEventListener('click', function () { restoreProject(ctx, btn); });
    const facts = [['Last activity', fmtDate(ap.last_activity_at, true)], ['Paused on', fmtDate(ap.paused_at, true)]];
    if (ap.restore_until) facts.push([expired ? 'Restore window ended' : 'Restore by', fmtDate(ap.restore_until, true)]);
    mount(el, h('div', { class: 'narrow-page' }, h('div', { class: 'card center-text paused-card' },
      h('div', { class: 'big-icon' }, icon(expired ? 'backup' : 'pause')),
      h('h1', { text: expired ? ctx.project.name + ' can no longer be restored' : ctx.project.name + ' is paused' }),
      h('p', { class: 'muted', text: expired
        ? 'It was paused for inactivity and wasn\'t restored within ' + apDays(ap.restore_days) + ', so its database was deleted. Download the backup taken just before the pause: a pg_dump file you can restore into any Postgres.'
        : 'Free projects with no activity for ' + apDays(ap.pause_after_days) + ' are paused. Its database is stopped, and its API and connections are refused until it is restored. Your data, keys and settings are kept, and a backup was taken just before the pause.' }),
      h('div', { class: 'kv-list paused-facts' }, facts.map(function (f) { return h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: f[0] }), h('div', { class: 'kv-v', text: f[1] })); })),
      h('div', { class: 'row center-row mt' }, expired ? null : btn, pauseDownloads(ctx, ap, expired)),
      !expired && !canRestore(ctx) ? h('p', { class: 'small muted mt-s', text: 'Owners, administrators and developers of ' + ctx.org.name + ' can restore it.' }) : null,
      !expired ? h('p', { class: 'small muted mt-s', text: 'Restoring takes a few seconds. Pro projects are never paused.' }) : null)));
  }

  async function provisioning(ctx, my) {
    const p = ctx.project;
    const steps = h('ol', { class: 'steps' });
    const status = h('p', { class: 'muted' });
    const bar = h('div', { class: 'progress-bar' });
    const box = h('div', { class: 'card center-text provisioning' },
      h('div', { class: 'big-icon pulse' }, logoMark()),
      h('h1', { text: p.state === 'deleting' ? 'Deleting ' + p.name : 'Setting up ' + p.name }),
      status, h('div', { class: 'progress' }, bar), steps);
    appPage(ctx.me, ctx.org, [h('span', { class: 'crumb-name', text: p.name })], h('div', { class: 'narrow-page' }, box));
    const STEP_LABEL = { place: 'Choosing a home for your database', enable_mercury: 'Enabling the database engine', create_database: 'Creating your Postgres database',
      create_branch: 'Creating the main branch', create_endpoint: 'Starting a compute endpoint', apply_template: 'Setting up the API, auth and storage', ready: 'Final checks',
      delete_resources: 'Removing database resources', finalize: 'Finishing up' };
    const started = Date.now();
    const opId = session.get('strata.op.' + ctx.pid);
    while (alive(my)) {
      let proj;
      try { proj = await getProject(ctx, true); }
      catch (e) {
        if (e instanceof Halt) throw e;
        if (e.status === 404) { toast('Project deleted'); go('/dashboard/org/' + enc(ctx.orgId), true); return; }
        await sleep(2000); continue;
      }
      if (!alive(my)) return;
      ctx.project = proj;
      if (USABLE.indexOf(proj.state) >= 0) {
        session.del('strata.op.' + ctx.pid);
        if (Date.now() - started > 1500) toast('Your project is ready');
        render(); return;
      }
      if (proj.state === 'failed') {
        mount(box, h('h1', { text: 'Project setup failed' }), errorBox({ message: proj.state_reason || 'The project could not be created', next_step: 'Delete it and try again, or contact support with the project ID ' + proj.id + '.' }),
          h('div', { class: 'row mt center-row' }, h('a', { class: 'btn', href: '/dashboard/org/' + enc(ctx.orgId), text: 'Back to projects' }),
            h('button', { class: 'btn btn-danger', type: 'button', text: 'Delete project', onclick: async function (ev) {
              const b = ev.currentTarget;
              busy(b, async function () { await cp(ctx.orgId, '/v1/projects/' + enc(ctx.pid), { method: 'DELETE' }); toast('Project deleted'); go('/dashboard/org/' + enc(ctx.orgId)); });
            } })));
        return;
      }
      const secs = Math.round((Date.now() - started) / 1000);
      status.textContent = proj.state === 'deleting' ? 'Removing the database and its files…' : 'This usually takes 5 to 20 seconds. Elapsed: ' + secs + ' s';
      if (opId) {
        try {
          const op = await cp(ctx.orgId, '/v1/operations/' + enc(opId));
          const list = op.steps || [];
          if (typeof op.progress === 'number') bar.style.width = Math.max(5, Math.min(100, op.progress <= 1 ? op.progress * 100 : op.progress)) + '%';
          mount(steps, list.map(function (s) {
            const st = s.state === 'succeeded' || s.state === 'done' || s.state === 'skipped' ? 'done' : (s.state === 'running' || s.name === op.pending_step ? 'active' : (s.state === 'failed' ? 'failed' : ''));
            return h('li', { class: st }, st === 'done' ? icon('check') : st === 'active' ? h('span', { class: 'spinner' }) : h('span', { class: 'dot' }), h('span', { text: STEP_LABEL[s.name] || cap(String(s.name).replace(/_/g, ' ')) }));
          }));
        } catch (e) { if (e instanceof Halt) throw e; }
      } else {
        bar.style.width = Math.min(95, 8 + secs * 5) + '%';
      }
      await sleep(1200);
    }
  }

  // The session's own tables, without the platform's _control_plane bookkeeping table.
  const SHOW_TABLES = "select table_name, estimated_size as rows, column_count from duckdb_tables() where table_name <> '_control_plane' order by table_name;";

  // ---------------------------------------------------------------- AI assistant drawer
  // Model text is rendered by md() below as DOM nodes (textContent only), never as HTML.
  function mdInline(text) {
    const out = [];
    const re = /(`[^`\n]+`|\*\*[^*\n]+\*\*|__[^_\n]+__)/g;
    let last = 0, m;
    while ((m = re.exec(text))) {
      if (m.index > last) out.push(text.slice(last, m.index));
      const t = m[0];
      if (t.charAt(0) === '`') out.push(h('code', { text: t.slice(1, -1) }));
      else out.push(h('strong', { text: t.slice(2, -2) }));
      last = m.index + t.length;
    }
    if (last < text.length) out.push(text.slice(last));
    return out;
  }
  function md(text) {
    const lines = String(text || '').replace(/\r\n?/g, '\n').split('\n');
    const out = [];
    let para = [], list = null;
    function flushPara() { if (para.length) { out.push(h('p', null, mdInline(para.join(' ')))); para = []; } }
    function flushList() { if (list) { out.push(list); list = null; } }
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const fence = line.match(/^\s*```\s*([\w+-]*)\s*$/);
      if (fence) {
        flushPara(); flushList();
        const code = [];
        for (i++; i < lines.length && !/^\s*```\s*$/.test(lines[i]); i++) code.push(lines[i]);
        out.push(codeBlock(code.join('\n'), fence[1] === 'sql' ? 'SQL' : 'Code'));
        continue;
      }
      if (/^\s*\|.*\|\s*$/.test(line)) {
        // A markdown table: consecutive |-delimited lines; the |---| separator row is dropped.
        flushPara(); flushList();
        const rows = [];
        for (; i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i]); i++) {
          const cells = lines[i].trim().slice(1, -1).split('|').map(function (c) { return c.trim(); });
          if (cells.every(function (c) { return /^:?-{2,}:?$/.test(c); })) continue;
          rows.push(cells);
        }
        i--;
        const head = rows.shift() || [];
        out.push(h('div', { class: 'ai-table' }, h('table', null,
          h('thead', null, h('tr', null, head.map(function (c) { return h('th', null, mdInline(c)); }))),
          h('tbody', null, rows.map(function (r) { return h('tr', null, r.map(function (c) { return h('td', null, mdInline(c)); })); })))));
        continue;
      }
      const bullet = line.match(/^\s*(?:[-*+]|(\d+)[.)])\s+(.*)$/);
      if (bullet) {
        flushPara();
        const tag = bullet[1] ? 'ol' : 'ul';
        if (!list || list.tagName.toLowerCase() !== tag) { flushList(); list = h(tag); }
        list.appendChild(h('li', null, mdInline(bullet[2])));
        continue;
      }
      const head = line.match(/^\s*#{1,6}\s+(.*)$/);
      if (head) { flushPara(); flushList(); out.push(h('p', { class: 'ai-h' }, mdInline(head[1]))); continue; }
      if (!line.trim()) { flushPara(); flushList(); continue; }
      if (list && /^\s{2,}\S/.test(line)) { add(list.lastChild, [' ', mdInline(line.trim())]); continue; }
      flushList();
      para.push(line.trim());
    }
    flushPara(); flushList();
    return out;
  }
  function fmtK(n) {
    n = Number(n) || 0;
    if (n < 1000) return String(n);
    return (n < 10000 ? (n / 1000).toFixed(1).replace(/\.0$/, '') : String(Math.round(n / 1000))) + 'k';
  }

  const AI_STARTERS = [
    "Which tables don't have row-level security?",
    'Write a query for the 10 newest rows in my largest table',
    'Create a table for todos where each user sees only their own'
  ];
  const aiConvos = new Map();
  let aiStatusP = null;
  function aiStatus() {
    if (!aiStatusP) aiStatusP = request('/strata/v1/assistant').catch(function (e) { aiStatusP = null; throw e; });
    return aiStatusP;
  }
  // Conversations are kept on the server (they resume on any device); this browser only
  // remembers which one was open, per project.
  function aiConvo(pid) {
    if (!aiConvos.has(pid)) {
      const id = local.get('strata.ai.current.' + pid);
      aiConvos.set(pid, { id: id || null, items: [], loaded: !id, pending: false, view: 'chat' });
    }
    return aiConvos.get(pid);
  }
  function aiSave(pid) {
    const c = aiConvos.get(pid);
    if (!c) return;
    if (c.id) local.set('strata.ai.current.' + pid, c.id); else local.del('strata.ai.current.' + pid);
  }
  const wideAi = function () { return window.matchMedia('(min-width: 1101px)').matches; };

  function assistantDrawer(ctx) {
    const pid = ctx.pid;
    const api = '/strata/v1/projects/' + enc(pid) + '/assistant';
    const ai = { root: null, isOpen: false, drawn: false };
    const button = h('button', { class: 'btn btn-sm ai-btn', type: 'button', 'aria-expanded': 'false', 'aria-controls': 'ai-drawer', title: 'Ask the AI assistant about this project' },
      icon('sparkle'), h('span', { class: 'ai-btn-label', text: 'Ask AI' }));
    const transcript = h('div', { class: 'ai-transcript', 'aria-live': 'polite' });
    const ta = h('textarea', { class: 'ai-input', rows: '2', placeholder: 'Ask about your schema, data or SQL…', 'aria-label': 'Message the assistant' });
    const send = h('button', { class: 'btn btn-primary btn-sm ai-send', type: 'button', 'aria-label': 'Send' }, icon('send'), h('span', { text: 'Send' }));
    const composer = h('div', { class: 'ai-composer' }, ta, h('div', { class: 'ai-composer-bar' },
      h('span', { class: 'tiny-hint muted hide-sm' }, h('kbd', { text: 'Enter' }), ' to send · ', h('kbd', { text: 'Shift' }), ' + ', h('kbd', { text: 'Enter' }), ' for a new line'),
      h('span', { class: 'grow' }), send));
    const historyBtn = h('button', { class: 'btn btn-ghost btn-sm icon-btn', type: 'button', title: 'Past conversations', 'aria-label': 'Past conversations', 'aria-pressed': 'false' }, icon('clock'));
    const newBtn = h('button', { class: 'btn btn-ghost btn-sm', type: 'button', title: 'Start a new conversation' }, icon('plus'), h('span', { class: 'ai-new-label', text: 'New' }));
    const closeBtn = h('button', { class: 'btn btn-ghost btn-sm icon-btn', type: 'button', 'aria-label': 'Close assistant' }, icon('x'));
    const model = h('span', { class: 'ai-model muted' });
    const titleEl = h('strong', { class: 'ellipsis', text: 'Assistant' });
    const el = h('aside', { class: 'ai-drawer', id: 'ai-drawer', role: 'dialog', 'aria-label': 'AI assistant', 'aria-hidden': 'true' },
      h('div', { class: 'ai-head' }, h('div', { class: 'ai-title' }, h('span', { class: 'ai-mark' }, icon('sparkle')), h('div', { class: 'grow', style: { minWidth: '0' } }, titleEl, model)), historyBtn, newBtn, closeBtn),
      transcript, composer);
    const scrim = h('div', { class: 'ai-scrim', onclick: close });

    function open() {
      if (!ai.root) return;
      ai.isOpen = true;
      ai.root.classList.add('ai-open');
      el.setAttribute('aria-hidden', 'false');
      button.setAttribute('aria-expanded', 'true');
      document.body.classList.remove('side-open');
      if (!ai.drawn) { ai.drawn = true; draw(); }
      setTimeout(function () { if (!ta.disabled && composer.isConnected && !composer.hidden) ta.focus(); }, 30);
    }
    function close() {
      if (!ai.root) return;
      ai.isOpen = false;
      ai.root.classList.remove('ai-open');
      el.setAttribute('aria-hidden', 'true');
      button.setAttribute('aria-expanded', 'false');
    }
    button.addEventListener('click', function () { if (ai.isOpen) close(); else open(); });
    closeBtn.addEventListener('click', function () { close(); button.focus(); });
    function startNew() {
      const c = aiConvo(pid);
      if (c.pending) return;
      c.id = null; c.items = []; c.loaded = true; c.view = 'chat'; c.title = '';
      aiSave(pid);
      draw();
      ta.focus();
    }
    newBtn.addEventListener('click', startNew);
    historyBtn.addEventListener('click', function () {
      const c = aiConvo(pid);
      if (c.pending) return;
      c.view = c.view === 'history' ? 'chat' : 'history';
      draw();
    });
    ta.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); ask(ta.value); }
    });
    send.addEventListener('click', function () { ask(ta.value); });

    function setBusy(on) {
      ta.disabled = on; send.disabled = on; newBtn.disabled = on; historyBtn.disabled = on;
    }
    function scrollDown() { transcript.scrollTop = transcript.scrollHeight; }

    // The open conversation, from the server (another device may have added to it).
    async function load(c) {
      if (c.loaded || !c.id) { c.loaded = true; return; }
      try {
        const r = await cp(ctx.orgId, api + '/conversations/' + enc(c.id));
        apply(c, r);
      } catch (e) {
        if (e instanceof Halt) throw e;
        if (e.status === 404) { c.id = null; c.items = []; aiSave(pid); }
        else throw e;
      }
      c.loaded = true;
    }
    function apply(c, r) {
      c.id = r.id; c.items = r.items || []; c.title = r.title || ''; c.state = r.state;
      aiSave(pid);
    }

    async function draw() {
      const c = aiConvo(pid);
      let st;
      try { st = await aiStatus(); }
      catch (e) { mount(transcript, errorBox(e, "We couldn't check the assistant")); composer.hidden = true; return; }
      model.textContent = st.model || '';
      if (!st.enabled) {
        composer.hidden = true; newBtn.hidden = true; historyBtn.hidden = true;
        mount(transcript, h('div', { class: 'ai-empty' },
          h('div', { class: 'big-icon' }, icon('sparkle')),
          h('h3', { text: "The assistant isn't set up on this server" }),
          h('p', { class: 'small muted' }, 'It needs an Anthropic API key. An operator adds one by running ', h('code', { text: 'deploy/aws/deploy.sh assistant-key' }), ', and the assistant appears here for every project.'),
          h('p', { class: 'small muted' }, 'Meanwhile you can connect your own AI tools to this project from ', h('a', { href: ctx.base + '/agents', text: 'AI agents' }), '.')));
        return;
      }
      composer.hidden = false; newBtn.hidden = false; historyBtn.hidden = false;
      historyBtn.setAttribute('aria-pressed', c.view === 'history' ? 'true' : 'false');
      historyBtn.classList.toggle('active', c.view === 'history');
      if (c.view === 'history') { composer.hidden = true; titleEl.textContent = 'Conversations'; return drawHistory(); }
      titleEl.textContent = c.title || 'Assistant';
      if (!c.loaded) {
        mount(transcript, loading('Loading the conversation…'));
        try { await load(c); }
        catch (e) { mount(transcript, errorBox(e, "We couldn't load this conversation")); return; }
        titleEl.textContent = c.title || 'Assistant';
      }
      setBusy(c.pending);
      const waiting = c.state === 'awaiting_approval' && !c.pending;
      if (waiting) { ta.disabled = true; send.disabled = true; }
      ta.placeholder = waiting ? 'Approve or reject the proposed change to continue…' : 'Ask about your schema, data or SQL…';
      if (!c.items.length && !c.pending) {
        mount(transcript, h('div', { class: 'ai-empty' },
          h('div', { class: 'big-icon' }, icon('sparkle')),
          h('h3', { text: 'Ask about ' + ctx.project.name }),
          h('p', { class: 'small muted', text: 'The assistant looks at your schema and data before it answers. It never changes anything on its own: a change it proposes waits here until you approve it.' }),
          h('p', { class: 'small muted', text: 'Conversations are saved to your account: find them again under the clock icon, on any device.' }),
          h('div', { class: 'ai-starters' }, AI_STARTERS.map(function (q) {
            return h('button', { class: 'ai-starter', type: 'button', onclick: function () { ask(q); } }, icon('sparkle'), h('span', { text: q }));
          }))));
        return;
      }
      mount(transcript, c.items.map(function (it, i) { return drawItem(it, i); }),
        c.pending ? h('div', { class: 'ai-msg bot' }, h('div', { class: 'ai-thinking' }, h('span', { class: 'spinner' }), h('span', { text: 'Thinking…' }))) : null);
      scrollDown();
    }

    async function drawHistory() {
      mount(transcript, loading('Loading conversations…'));
      let r;
      try { r = await cp(ctx.orgId, api + '/conversations'); }
      catch (e) { if (e instanceof Halt) throw e; mount(transcript, errorBox(e, "We couldn't list your conversations")); return; }
      const c = aiConvo(pid);
      if (c.view !== 'history') return;
      const items = r.items || [];
      if (!items.length) {
        mount(transcript, h('div', { class: 'ai-empty' }, h('div', { class: 'big-icon' }, icon('clock')),
          h('h3', { text: 'No conversations yet' }),
          h('p', { class: 'small muted', text: 'Your conversations with the assistant about this project are saved here.' }),
          h('button', { class: 'btn btn-sm', type: 'button', onclick: startNew }, icon('plus'), h('span', { text: 'Start one' }))));
        return;
      }
      mount(transcript, h('ul', { class: 'ai-history', 'aria-label': 'Past conversations' }, items.map(function (it) {
        const del = h('button', { class: 'btn btn-ghost btn-xs icon-btn', type: 'button', 'aria-label': 'Delete conversation ' + it.title, title: 'Delete' }, icon('trash'));
        del.addEventListener('click', async function (e) {
          e.stopPropagation();
          const ok = await confirmBox({ title: 'Delete this conversation?', danger: true, confirmText: 'Delete', message: 'It is removed from your account on every device. Memories the assistant saved stay until you delete them in Settings.' });
          if (!ok) return;
          busy(del, async function () {
            await cp(ctx.orgId, api + '/conversations/' + enc(it.id), { method: 'DELETE' });
            if (c.id === it.id) { c.id = null; c.items = []; c.title = ''; aiSave(pid); }
            drawHistory();
          });
        });
        const openBtn = h('button', { class: 'ai-history-open', type: 'button', 'aria-current': c.id === it.id ? 'true' : null },
          h('span', { class: 'ai-history-title ellipsis', text: it.title }),
          h('span', { class: 'ai-history-meta muted' }, h('span', { text: fmtAgo(it.updated_at) }),
            it.state === 'awaiting_approval' ? h('span', { class: 'badge plain warn tiny', text: 'Waiting for you' }) : null));
        openBtn.addEventListener('click', function () {
          c.id = it.id; c.loaded = false; c.items = []; c.view = 'chat'; c.title = it.title;
          aiSave(pid); draw();
        });
        return h('li', { class: 'ai-history-item' }, openBtn, del);
      })));
    }

    function drawItem(it) {
      if (it.role === 'user') return h('div', { class: 'ai-msg user' }, h('div', { class: 'ai-bubble', text: it.text }));
      if (it.role === 'error') {
        return h('div', { class: 'ai-msg bot' }, h('div', { class: 'notice danger small', role: 'alert' }, h('strong', { text: it.message }), it.next_step ? h('span', { text: it.next_step }) : null));
      }
      const looked = (it.steps || []).filter(function (s) { return s.tool !== 'propose_sql' && !s.action; });
      const steps = looked.length ? h('details', { class: 'ai-steps' },
        h('summary', null, h('span', { text: 'Looked at: ' }), looked.map(function (s, i) {
          return [i ? ', ' : '', h('span', { class: 'mono' + (s.ok ? '' : ' danger-text'), text: s.tool + (s.ok ? '' : ' ✕') })];
        })),
        h('ul', null, looked.map(function (s) {
          const inp = s.input && Object.keys(s.input).length ? JSON.stringify(s.input) : '';
          return h('li', null, h('span', { class: 'mono', text: s.tool }), s.ok ? null : h('span', { class: 'badge danger plain tiny', text: 'failed' }),
            inp ? h('code', { class: 'ai-step-input', text: inp.length > 400 ? inp.slice(0, 400) + '…' : inp }) : null);
        }))) : null;
      const u = it.usage || {};
      const usage = it.usage ? h('div', { class: 'ai-usage', title: 'Tokens used for this answer' },
        fmtK(u.input_tokens) + ' in · ' + fmtK(u.output_tokens) + ' out' + (u.cache_read_input_tokens ? ' · ' + fmtK(u.cache_read_input_tokens) + ' cached' : '')) : null;
      return h('div', { class: 'ai-msg bot' }, steps,
        it.reply ? h('div', { class: 'ai-md' }, md(it.reply)) : null,
        (it.actions || []).map(function (a) { return actionCard(a); }),
        (it.proposals || []).map(function (p) { return proposalCard(p); }),
        usage);
    }

    function proposalCard(p) {
      const result = h('div', { class: 'ai-run-result' });
      const badge = h('span', { class: 'badge plain ' + (p.ran ? 'ok' : ''), text: p.ran ? 'Ran' : 'Not run' });
      const run = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Running…' }, icon('play'), h('span', { text: 'Run' }));
      run.addEventListener('click', async function () {
        const ok = await confirmBox({ title: 'Run this SQL?', confirmText: 'Run SQL', message: h('div', { class: 'stack' },
          h('p', { class: 'small', text: 'It runs on your database as the owner, so row-level security does not apply. Review it before you run it.' }),
          h('div', { class: 'code' }, h('pre', null, h('code', { text: p.sql })))) });
        if (!ok) return;
        busy(run, async function () {
          result.replaceChildren();
          try {
            const r = await query(ctx, p.sql);
            mount(result, runResult(r));
            p.ran = true;
            badge.className = 'badge plain ok'; badge.textContent = 'Ran';
            toast('SQL ran: ' + (r && r.command ? r.command : 'OK'));
            if (/\b(create|alter|drop|comment)\b/i.test(p.sql)) { ctx.tablesCache = null; if (ctx.reloadTables) ctx.reloadTables(); }
          } catch (e) {
            if (e instanceof Halt) throw e;
            mount(result, h('div', { class: 'notice danger', role: 'alert' }, h('strong', { text: 'Error' }), h('pre', { class: 'err-pre', text: e.message }),
              e.details && e.details.pg_code ? h('div', { class: 'small muted', text: 'SQLSTATE ' + e.details.pg_code }) : null));
          }
        });
      });
      return h('div', { class: 'ai-proposal' },
        h('div', { class: 'ai-proposal-head' }, h('strong', { class: 'grow', text: p.title || 'Proposed SQL' }), badge),
        h('div', { class: 'code' }, h('pre', null, h('code', { text: p.sql }))),
        h('div', { class: 'ai-proposal-actions' },
          copyBtn(p.sql, 'SQL'),
          h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { openInEditor(p.sql); } }, icon('sql'), h('span', { text: 'Open in SQL editor' })),
          run),
        result);
    }
    function runResult(r) {
      r = r || {};
      if (r.columns && r.columns.length) {
        const rows = (r.rows || []).slice(0, 20);
        return h('div', null, h('div', { class: 'small muted mt-s', text: (r.rows || []).length + ' row' + ((r.rows || []).length === 1 ? '' : 's') + ((r.rows || []).length > 20 ? ', first 20 shown' : '') }),
          h('div', { class: 'grid-wrap ai-grid' }, h('table', { class: 'grid compact' },
            h('thead', null, h('tr', null, r.columns.map(function (c) { return h('th', { scope: 'col' }, h('span', { class: 'th-name', text: c })); }))),
            h('tbody', null, rows.map(function (row) {
              return h('tr', null, row.map(function (v) { const s = cellText(v); return h('td', null, s === null ? h('span', { class: 'null', text: 'NULL' }) : h('span', { class: 'cell', text: s.length > 200 ? s.slice(0, 200) + '…' : s })); }));
            })))));
      }
      return h('div', { class: 'notice ok small mt-s' }, h('strong', { text: 'Success' }),
        h('span', { text: (r.command || 'Statement') + (typeof r.rowcount === 'number' && r.rowcount >= 0 ? ' · ' + r.rowcount + ' row' + (r.rowcount === 1 ? '' : 's') + ' affected' : '') }));
    }
    function openInEditor(sql) {
      local.set('strata.sql.' + pid, sql);
      if (!wideAi()) close();
      const target = ctx.base + '/sql';
      go(target, location.pathname === target);
      toast('SQL loaded into the editor. Review it, then run it.');
    }

    // The conversation as the server has it now (answers, and the state of proposed changes).
    async function refresh(c) {
      if (!c.id) return false;
      try { apply(c, await cp(ctx.orgId, api + '/conversations/' + enc(c.id))); c.loaded = true; return true; }
      catch (e) { if (e instanceof Halt) throw e; return false; }
    }

    const ACTION_STATE = { awaiting_approval: ['Waiting for you', 'warn'], approved: ['Approved', 'info'], running: ['Running', 'info'],
      done: ['Done', 'ok'], failed: ['Failed', 'danger'], rejected: ['Rejected', ''], expired: ['Expired', ''], interrupted: ['Interrupted', 'danger'] };
    function actionCard(a) {
      const st = ACTION_STATE[a.state] || [a.state, ''];
      const head = h('div', { class: 'ai-proposal-head' }, icon(a.kind === 'memory' ? 'file' : 'bolt'), h('strong', { class: 'grow', text: a.title || 'Proposed change' }),
        h('span', { class: 'badge plain ' + st[1], text: st[0] }));
      const body = h('div', { class: 'code' }, h('pre', null, h('code', { text: a.detail || '' })));
      let actions = null;
      if (a.state === 'awaiting_approval') {
        const approve = h('button', { class: 'btn btn-primary btn-sm', type: 'button', 'data-busy': 'Running…' }, icon('check'), h('span', { text: a.kind === 'memory' ? 'Save it' : 'Approve and run' }));
        const reject = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Rejecting…' }, icon('x'), h('span', { text: a.kind === 'memory' ? "Don't save" : 'Reject' }));
        approve.addEventListener('click', async function () {
          if (a.kind !== 'memory') {
            const ok = await confirmBox({ title: 'Run this change?', confirmText: 'Approve and run', message: h('div', { class: 'stack' },
              h('p', { class: 'small', text: a.tool === 'teradata_execute_statement' ? 'It runs on your Teradata system and is committed.' : 'It runs on your database as the owner, so row-level security does not apply. Review it before you approve it.' }),
              h('div', { class: 'code' }, h('pre', null, h('code', { text: a.detail || '' })))) });
            if (!ok) return;
          }
          decideAction(a, 'approve');
        });
        reject.addEventListener('click', function () { decideAction(a, 'reject'); });
        actions = h('div', { class: 'ai-proposal-actions' }, approve, reject);
      }
      const outcome = a.outcome && a.state !== 'awaiting_approval' ? h('details', { class: 'ai-steps' }, h('summary', null, h('span', { text: 'Result' })),
        h('pre', { class: 'err-pre small', text: a.outcome })) : null;
      return h('div', { class: 'ai-proposal ai-action' + (a.state === 'awaiting_approval' ? ' waiting' : '') }, head, body,
        a.state === 'awaiting_approval' ? h('p', { class: 'small muted', text: (a.kind === 'memory' ? 'The assistant wants to remember this. ' : 'Nothing has run yet. ') + 'You can decide now or later, from any device.' }) : null,
        actions, outcome);
    }
    async function decideAction(a, decision) {
      const c = aiConvo(pid);
      if (c.pending) return;
      c.pending = true;
      draw();
      let err = null;
      try {
        await cp(ctx.orgId, api + '/conversations/' + enc(c.id) + '/actions/' + enc(a.id) + '/decision',
          { method: 'POST', body: { decision: decision, input_sha256: decision === 'approve' ? a.input_sha256 : undefined } });
        toast(decision === 'approve' ? (a.kind === 'memory' ? 'Saved to memory' : 'Change approved') : (a.kind === 'memory' ? 'Not saved' : 'Change rejected'));
      } catch (e) {
        if (e instanceof Halt) { c.pending = false; return; }
        err = e;
      }
      c.pending = false;
      await refresh(c);
      if (err) failed(c, err);
      if (el.isConnected) draw();
    }

    function failed(c, e) {
      let message = errText(e), next = e.next_step;
      if (e.status === 429) next = next || 'Try again in a few minutes.';
      if (e.status === 403 || e.status === 404) { message = 'Only project editors can use the assistant'; next = errText(e); }
      if (e.status === 503 && e.code === 'unavailable' && /set up/i.test(e.message)) { aiStatusP = null; }
      c.items.push({ role: 'error', message: message, next_step: next || null });
    }

    async function ask(text) {
      const prompt = String(text || '').trim();
      const c = aiConvo(pid);
      if (!prompt || c.pending) return;
      c.pending = true;
      c.items.push({ role: 'user', text: prompt });
      ta.value = '';
      draw();
      try {
        const r = await cp(ctx.orgId, api, { method: 'POST', body: { prompt: prompt, conversation_id: c.id || undefined } });
        c.id = r.conversation_id || c.id; c.title = r.title || c.title; c.state = r.state;
        if (!(await refresh(c))) c.items.push({ role: 'assistant', reply: r.reply || '', proposals: r.proposals || [], steps: r.steps || [], actions: r.actions || [], usage: r.usage || null });
      } catch (e) {
        if (e instanceof Halt) { c.pending = false; return; }
        failed(c, e);
      } finally {
        c.pending = false;
        aiSave(pid);
      }
      if (el.isConnected) {
        draw();
        if (ai.isOpen && !ta.disabled) ta.focus();
      }
    }

    ai.el = el; ai.button = button; ai.scrim = scrim; ai.open = open; ai.close = close;
    return ai;
  }
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape' || !shell || !shell.ai || !shell.ai.isOpen || document.querySelector('.overlay')) return;
    if (document.querySelector('.menu.open')) return;
    shell.ai.close(); shell.ai.button.focus();
  });

  // ---------------------------------------------------------------- tab: overview
  function secretField(value, label, opts) {
    opts = opts || {};
    let shown = !opts.secret;
    const text = h('code', { class: 'secret-value' });
    function upd() { text.textContent = shown ? value : '•'.repeat(32); revealBtn && (revealBtn.lastChild.textContent = shown ? 'Hide' : 'Reveal'); }
    const revealBtn = opts.secret ? h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { shown = !shown; upd(); } }, icon('eye'), h('span', { text: 'Reveal' })) : null;
    upd();
    return h('div', { class: 'secret' }, h('div', { class: 'secret-box' }, text), h('div', { class: 'secret-actions' }, revealBtn, copyBtn(function () { return value; }, label)));
  }
  function keyRows(api) {
    return [
      h('div', { class: 'field' }, h('label', { text: 'Project URL' }), secretField(api.url, 'Project URL'),
        h('div', { class: 'hint', text: 'The base address for the REST, auth and storage APIs.' })),
      h('div', { class: 'field' }, h('label', null, 'anon key ', h('span', { class: 'badge plain ok', text: 'public' })), secretField(api.anon_key, 'anon key'),
        h('div', { class: 'hint', text: 'Safe to use in a browser or mobile app, as long as row-level security is enabled on your tables.' })),
      h('div', { class: 'field' }, h('label', null, 'service_role key ', h('span', { class: 'badge plain danger', text: 'secret' })), secretField(api.service_role_key, 'service_role key', { secret: true }),
        h('div', { class: 'notice danger small mt-s' }, h('strong', { text: 'Never put this key in a browser or app.' }),
          h('span', { text: 'It bypasses row-level security and can read and change everything in your project. Keep it on your server and treat it like a password.' })))
    ];
  }
  function quickStart(api) {
    const curl = 'curl "' + api.url + '/rest/v1/todos?select=*" \\\n  -H "apikey: ' + api.anon_key + '"';
    const js = "const STRATA_URL = '" + api.url + "';\nconst STRATA_ANON_KEY = '" + api.anon_key + "';\n\n" +
      "const res = await fetch(`${STRATA_URL}/rest/v1/todos?select=*`, {\n  headers: { apikey: STRATA_ANON_KEY },\n});\nconst todos = await res.json();";
    return codeTabs([['curl', curl], ['JavaScript', js]]);
  }
  let codeLang = local.get('strata.codeLang') || 'curl';
  function codeTabs(pairs) {
    const wrap = h('div', { class: 'code-tabs' });
    const bar = h('div', { class: 'seg', role: 'tablist' });
    const pane = h('div');
    function show(lang) {
      const pair = pairs.find(function (p) { return p[0] === lang; }) || pairs[0];
      Array.prototype.forEach.call(bar.children, function (b) { b.classList.toggle('active', b.dataset.lang === pair[0]); b.setAttribute('aria-selected', b.dataset.lang === pair[0] ? 'true' : 'false'); });
      mount(pane, codeBlock(pair[1], pair[0] + ' snippet'));
    }
    pairs.forEach(function (p) {
      bar.appendChild(h('button', { type: 'button', role: 'tab', dataset: { lang: p[0] }, text: p[0], onclick: function () {
        codeLang = p[0]; local.set('strata.codeLang', codeLang);
        document.querySelectorAll('.code-tabs').forEach(function (w) { if (w._show) w._show(codeLang); });
      } }));
    });
    wrap._show = show;
    add(wrap, [bar, pane]);
    show(codeLang);
    return wrap;
  }

  // ---------------------------------------------------------------- sample datasets and the getting-started gallery
  // The shared, read-only catalog (NYC taxi, TPC-H, TPC-DS) and the curated queries, from the API
  // (control_plane/strata/datasets.py; tests run every query in the gallery).
  const samplesCache = new Map();
  async function samples(ctx) {
    if (samplesCache.has(ctx.pid)) return samplesCache.get(ctx.pid);
    const r = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/datasets');
    samplesCache.set(ctx.pid, r);
    return r;
  }
  async function samplesQuiet(ctx) {
    try { return await samples(ctx); } catch (e) { if (e instanceof Halt) throw e; return null; }
  }
  const DATASET_LABEL = { nyc_taxi: 'NYC taxi', tpch: 'TPC-H', tpcds: 'TPC-DS' };
  const INTRO_KEY = 'strata.samples.intro.dismissed';
  function fmtCount(n) { return typeof n === 'number' ? n.toLocaleString() : '?'; }
  function duckGallery(cat) { return ((cat && cat.gallery) || []).filter(function (g) { return g.engine === 'duckdb'; }); }
  function pgGallery(cat) { return ((cat && cat.gallery) || []).filter(function (g) { return g.engine === 'postgres'; }); }
  // First-visit panel: what the sample data is. Dismissed once, remembered in this browser.
  function samplesIntro(cat) {
    if (!cat || !cat.available || local.get(INTRO_KEY) === '1') return null;
    const box = h('div', { class: 'notice info samples-intro', role: 'note' });
    const close = h('button', { class: 'btn btn-ghost btn-xs icon-btn', type: 'button', 'aria-label': 'Dismiss', title: 'Got it, hide this' }, icon('x'));
    close.addEventListener('click', function () { local.set(INTRO_KEY, '1'); box.remove(); });
    add(box, [
      h('div', { class: 'row between' }, h('strong', { text: 'New here? Start with the sample data' }), close),
      h('p', { class: 'small' }, 'Every project can query a shared catalog of public datasets, with nothing to import or set up. They are read-only and the same for everyone:'),
      h('ul', { class: 'small samples-list' }, cat.datasets.map(function (d) {
        return h('li', null, h('strong', { text: d.title }), ' (', h('code', { text: d.name }), '): ' + d.description + ' ' + fmtCount(d.rows) + ' rows, ' + fmtBytes(d.bytes) + '.' +
          (d.generator === 'synthetic' ? ' On this deployment it is a small synthetic stand-in.' : ''));
      })),
      h('p', { class: 'small' }, 'Pick a query below: Open puts it in the editor, Run also shows the answer. Name tables like ', h('code', { text: 'tpch.lineitem' }), ' or ', h('code', { text: 'nyc_taxi.yellow_trips' }),
        '. Nothing you run can change the samples. To make one your own, create a table from it in your session, or copy it into your Postgres.')]);
    return box;
  }
  function galleryGrid(items, onOpen, onRun) {
    return h('div', { class: 'gallery' }, items.map(function (g) {
      const runBtn = onRun ? h('button', { class: 'btn btn-xs btn-primary', type: 'button', onclick: function () { onRun(g); } }, icon('play'), h('span', { text: 'Run' })) : null;
      return h('div', { class: 'gallery-item' },
        h('div', { class: 'gallery-tag', text: g.engine === 'postgres' ? 'Postgres · your data' : (DATASET_LABEL[g.dataset] || g.dataset) }),
        h('h3', { text: g.title }),
        h('p', { class: 'small muted', text: g.description }),
        h('div', { class: 'row' }, h('button', { class: 'btn btn-xs', type: 'button', onclick: function () { onOpen(g); } }, icon('edit'), h('span', { text: 'Open' })), runBtn));
    }));
  }
  // Postgres can't read the catalog: copy up to copy_max_rows rows into a new RLS-enabled table.
  function copySampleDialog(ctx, cat) {
    const tables = [];
    cat.datasets.forEach(function (d) { d.tables.forEach(function (t) { tables.push({ id: d.name + '.' + t.name, label: (DATASET_LABEL[d.name] || d.name) + ' · ' + t.name + ' (' + fmtCount(t.rows) + ' rows)' }); }); });
    const max = cat.copy_max_rows || 100000;
    const sel = h('select', { id: 'cs-table' }, tables.map(function (t) { return h('option', { value: t.id, text: t.label, selected: t.id === 'tpch.customer' }); }));
    const rows = h('input', { type: 'number', id: 'cs-rows', min: '1', max: String(max), step: '1', value: '10000' });
    const name = h('input', { type: 'text', id: 'cs-name', maxlength: '63', autocomplete: 'off', spellcheck: 'false' });
    function defName() { name.placeholder = sel.value.replace('.', '_'); }
    sel.addEventListener('change', defName); defName();
    const err = h('div', { class: 'form-error' });
    const done = h('div');
    const go_ = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Copying…' }, icon('download'), h('span', { text: 'Copy into Postgres' }));
    const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
    const m = modal({ title: 'Copy a sample into your Postgres', body: h('div', null,
      h('p', { class: 'small muted', text: "Postgres can't read the shared catalog directly, so this copies rows into a new table in your public schema. Row-level security is on with no policies: only you and the service_role key can read it until you add a policy." }),
      h('div', { class: 'field' }, h('label', { for: 'cs-table', text: 'Sample table' }), sel),
      h('div', { class: 'field' }, h('label', { for: 'cs-rows', text: 'Rows' }), rows, h('div', { class: 'hint', text: 'Up to ' + fmtCount(max) + ' rows, from the start of the table.' })),
      h('div', { class: 'field' }, h('label', { for: 'cs-name', text: 'New table name (optional)' }), name),
      err, done), foot: [cancel, go_] });
    cancel.addEventListener('click', function () { m.close(); });
    go_.addEventListener('click', function () {
      const n = Number(rows.value);
      const as = name.value.trim();
      if (!Number.isInteger(n) || n < 1 || n > max) { mount(err, errorBox({ message: 'Enter a number of rows from 1 to ' + fmtCount(max) })); rows.focus(); return; }
      if (as && !IDENT.test(as)) { mount(err, errorBox({ message: 'Use letters, digits and underscores for the name', next_step: 'Start with a letter or underscore, up to 63 characters.' })); name.focus(); return; }
      busy(go_, async function () {
        const body = { table: sel.value, rows: n };
        if (as) body.as_name = as;
        const r = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/datasets/copy', { method: 'POST', body: body });
        ctx.tablesCache = null;
        toast('Copied ' + fmtCount(r.rows) + ' rows into public.' + r.table);
        err.replaceChildren();
        mount(done, h('div', { class: 'notice ok small' }, h('strong', { text: 'public.' + r.table + ' is ready (' + fmtCount(r.rows) + ' rows)' }),
          h('span', { text: 'Row-level security is on. To let anyone read it, run in the SQL editor: ' }), h('code', { text: 'create policy "read" on public.' + qi(r.table) + ' for select using (true);' }),
          h('div', { class: 'row mt-s' }, h('a', { class: 'btn btn-sm', href: ctx.base + '/tables', text: 'Open in the table editor' }))));
        go_.disabled = true;
      }, err);
    });
  }

  TAB_FN.overview = async function (ctx, el) {
    mount(el, loading('Loading project…'));
    const p = await getProject(ctx);
    const api = await projectApi(ctx);
    if (!el.isConnected) return;
    ctx.setState(p.state);
    const tabLink = function (tab, title, desc, ic) {
      return h('a', { class: 'link-card', href: ctx.base + '/' + tab }, h('div', { class: 'link-icon' }, icon(ic)), h('div', null, h('h3', { text: title }), h('p', { class: 'muted small', text: desc })));
    };
    // "Try it": a few gallery queries, one click from an answer (they open, and run, on the Analytics page).
    const tryIt = h('div', { class: 'card try-it', hidden: true });
    samplesQuiet(ctx).then(function (cat) {
      if (!cat || !el.isConnected) return;
      const duck = duckGallery(cat).slice(0, 4), pg = pgGallery(cat).slice(0, 3);
      if (!duck.length && !pg.length) return;
      tryIt.hidden = false;
      mount(tryIt, h('h2', { text: 'Try it' }),
        duck.length ? h('p', { class: 'muted small', text: 'Ask a question of the shared sample data (NYC taxi trips, TPC-H, TPC-DS). One click runs it in an analytics session.' }) : null,
        duck.length ? galleryGrid(duck, function (g) { local.set('strata.duck.' + ctx.pid, g.sql); go(ctx.base + '/analytics'); },
          function (g) { local.set('strata.duck.' + ctx.pid, g.sql); session.set('strata.duck.autorun.' + ctx.pid, '1'); go(ctx.base + '/analytics'); }) : null,
        h('p', { class: 'muted small mt-s', text: 'Or start on your own Postgres data:' }),
        h('div', { class: 'row' }, pg.map(function (g) {
          return h('button', { class: 'btn btn-xs', type: 'button', onclick: function () { local.set('strata.sql.' + ctx.pid, g.sql); go(ctx.base + '/sql'); } }, icon('sql'), h('span', { text: g.title }));
        })));
    });
    const pausedNote = p.state === 'suspended'
      ? h('div', { class: 'notice info' }, h('strong', { text: 'This project is paused' }), h('span', { class: 'small', text: 'Its database is asleep to save resources. The next request wakes it up, which takes a few seconds.' }))
      : null;
    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: p.name }), h('p', { class: 'muted', text: 'Everything you need to connect an app to this project.' }))),
      pausedNote,
      h('div', { class: 'stats' },
        stat('Status', projectBadge(p.state)), stat('Region', p.region || ctx.org.region), stat('Plan', p.plan === 'pro' || ctx.org.plan === 'pro' ? 'Pro' : 'Free'), stat('Created', fmtDate(p.created_at))),
      h('div', { class: 'card' }, h('h2', { text: 'Connect to your project' }), h('p', { class: 'muted small', text: 'Use the project URL and the anon key in your app. Row-level security decides what each request can see.' }), keyRows(api)),
      tryIt,
      h('div', { class: 'card' }, h('h2', { text: 'Quick start' }),
        h('p', { class: 'muted small' }, 'Read rows from a table named ', h('code', { text: 'todos' }), '. Create one in the ', h('a', { href: ctx.base + '/tables', text: 'Table editor' }), ' first, or swap in one of your own tables.'),
        quickStart(api)),
      h('h2', { class: 'mt-l', text: 'Explore your project' }),
      h('div', { class: 'link-grid' },
        tabLink('engines', 'Engines', 'Turn on the services your project runs on: vector search, analytics and more.', 'engine'),
        tabLink('analytics', 'Analytics', 'Query copies of your tables with DuckDB, without loading Postgres.', 'chart'),
        tabLink('agents', 'AI agents', 'Connect Claude, Cursor or a script to your project over MCP.', 'agent'),
        tabLink('tables', 'Table editor', 'Create tables and browse, add or edit rows.', 'table'),
        tabLink('sql', 'SQL editor', 'Run any SQL against your Postgres database.', 'sql'),
        tabLink('auth', 'Authentication', 'Manage the users who sign in to your app.', 'users'),
        tabLink('storage', 'Storage', 'Upload and serve files from buckets.', 'storage'),
        tabLink('docs', 'API docs', 'Examples generated from your own tables.', 'docs'),
        tabLink('logs', 'Logs and reports', 'Every API request, error rates and latency, and alerts.', 'list')));
  };
  function stat(label, value) { return h('div', { class: 'stat' }, h('div', { class: 'stat-label', text: label }), h('div', { class: 'stat-value' }, value)); }

  // ---------------------------------------------------------------- tab: table editor
  const COL_TYPES = ['bigint', 'int', 'text', 'boolean', 'timestamptz', 'uuid', 'jsonb', 'numeric', 'date'];
  function typeKind(t) {
    t = String(t || '').toLowerCase();
    if (t === 'boolean' || t === 'bool') return 'bool';
    if (t === 'json' || t === 'jsonb') return 'json';
    if (/int|serial/.test(t) || t === 'numeric' || t === 'real' || t === 'double precision' || t.indexOf('numeric') === 0) return 'num';
    if (t.indexOf('[]') >= 0 || t === 'array') return 'json';
    return 'text';
  }
  function shortType(t) {
    return String(t || '').replace('timestamp with time zone', 'timestamptz').replace('timestamp without time zone', 'timestamp').replace('character varying', 'varchar').replace('double precision', 'float8');
  }
  function parseInput(col, raw) {
    const k = typeKind(col.type);
    if (k === 'json') {
      try { return JSON.parse(raw); } catch (e) { throw new Error(col.name + ': enter valid JSON, for example {"key": "value"}'); }
    }
    if (k === 'bool') {
      if (raw === 'true') return true; if (raw === 'false') return false;
      throw new Error(col.name + ': choose true or false');
    }
    return raw;
  }

  TAB_FN.tables = async function (ctx, el) {
    const state = { tables: [], current: null, page: 0, order: null };
    const listHost = h('div', { class: 'table-list' }, loading());
    const main = h('div', { class: 'table-main' });
    const newBtn = h('button', { class: 'btn btn-primary btn-sm btn-block', type: 'button', onclick: function () { newTableDialog(ctx, function (name) { loadTables(name); }); } }, icon('plus'), h('span', { text: 'New table' }));
    mount(el, h('div', { class: 'split-pane' },
      h('div', { class: 'pane-left' }, h('div', { class: 'pane-title' }, h('span', { text: 'Tables' }), h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Refresh tables', 'aria-label': 'Refresh tables', onclick: function () { loadTables(state.current && state.current.name); } }, icon('refresh'))), newBtn, listHost),
      main));
    ctx.reloadTables = function () { if (el.isConnected) loadTables(state.current && state.current.name); };

    async function loadTables(select) {
      mount(listHost, loading());
      let data;
      try { data = await dp(ctx, '/pg/v1/tables'); }
      catch (e) { if (e instanceof Halt) throw e; mount(listHost, errorBox(e)); return; }
      if (!el.isConnected) return;
      state.tables = (data && data.tables) || [];
      state.tables.sort(function (a, b) { return a.name.localeCompare(b.name); });
      ctx.tablesCache = state.tables;
      const want = select || (state.current && state.current.name) || session.get('strata.table.' + ctx.pid);
      const t = state.tables.find(function (x) { return x.name === want; }) || state.tables[0] || null;
      drawList();
      if (t) openTable(t, t !== state.current || !!select); else emptyMain();
    }
    function drawList() {
      if (!state.tables.length) { mount(listHost, h('p', { class: 'muted small pad', text: 'No tables yet.' })); return; }
      mount(listHost, state.tables.map(function (t) {
        return h('button', { type: 'button', class: 'table-item' + (state.current && state.current.name === t.name ? ' active' : ''), title: t.name, onclick: function () { openTable(t, true); } },
          icon('table'), h('span', { class: 'grow ellipsis', text: t.name }),
          t.rls_enabled ? h('span', { class: 'rls on', title: 'Row-level security on' }, icon('lock')) : h('span', { class: 'rls off', title: 'Row-level security off' }, icon('unlock')));
      }));
    }
    function emptyMain() {
      state.current = null;
      mount(main, h('div', { class: 'empty' },
        h('div', { class: 'big-icon' }, icon('table')),
        h('h2', { text: 'Create your first table' }),
        h('p', { class: 'muted', text: 'Tables hold your app\'s data. Each one gets REST endpoints automatically.' }),
        h('button', { class: 'btn btn-primary', type: 'button', onclick: function () { newTableDialog(ctx, function (n) { loadTables(n); }); } }, icon('plus'), h('span', { text: 'New table' }))));
    }
    function openTable(t, reset) {
      if (reset) { state.page = 0; state.order = null; }
      state.current = t;
      session.set('strata.table.' + ctx.pid, t.name);
      drawList();
      drawTable();
    }
    function pkCols(t) { return t.columns.filter(function (c) { return c.primary_key; }); }
    function pkFilter(t, row) {
      return pkCols(t).map(function (c) { return enc(c.name) + '=eq.' + enc(row[c.name] === null ? '' : typeof row[c.name] === 'object' ? JSON.stringify(row[c.name]) : String(row[c.name])); }).join('&');
    }

    async function drawTable() {
      const t = state.current;
      const pks = pkCols(t);
      const rowsHost = h('div', { class: 'grid-wrap' }, loading('Loading rows…'));
      const pager = h('div', { class: 'pager' });
      const rlsHost = h('div', { class: 'rls-host' });
      if (!t.rls_enabled) {
        mount(rlsHost, h('div', { class: 'notice warn' },
          h('strong', { text: 'Row-level security is off for this table' }),
          h('p', { class: 'small', text: 'Anyone with your anon key can read, insert, update and delete every row in "' + t.name + '". Enable RLS and add policies before you ship.' }),
          h('button', { class: 'btn btn-sm', type: 'button', onclick: async function (ev) {
            const b = ev.currentTarget;
            const ok = await confirmBox({ title: 'Enable row-level security?', message: 'Once RLS is on, requests with the anon key see no rows until you add a policy (the service key is not affected). You can add policies in the SQL editor.', confirmText: 'Enable RLS' });
            if (!ok) return;
            busy(b, async function () { await query(ctx, 'alter table public.' + qi(t.name) + ' enable row level security;'); toast('Row-level security enabled on ' + t.name); loadTables(t.name); });
          } }, icon('lock'), h('span', { text: 'Enable RLS' }))));
      } else if (!t.policies) {
        mount(rlsHost, h('div', { class: 'notice info' }, h('strong', { text: 'RLS is on, with no policies yet' }),
          h('p', { class: 'small' }, 'Requests with the anon key or a user token can\'t see any rows. Add a policy in the ', h('a', { href: ctx.base + '/sql', text: 'SQL editor' }), ', for example one using ', h('code', { text: 'auth.uid()' }), '.')));
      }
      const head = h('div', { class: 'table-head' },
        h('div', { class: 'grow' }, h('h2', { class: 'ellipsis', text: t.name }),
          h('div', { class: 'row small muted' },
            t.rls_enabled ? h('span', { class: 'badge ok', text: 'RLS on' + (t.policies ? ' · ' + t.policies + ' polic' + (t.policies === 1 ? 'y' : 'ies') : '') }) : h('span', { class: 'badge warn', text: 'RLS off' }),
            h('span', { text: t.columns.length + ' columns' }),
            pks.length ? null : h('span', { class: 'badge danger plain', text: 'No primary key: rows are read-only here' }))),
        h('div', { class: 'row' },
          h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { loadRows(); } }, icon('refresh'), h('span', { text: 'Refresh' })),
          h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: function () { rowDialog(t, null); } }, icon('plus'), h('span', { text: 'Insert row' }))));
      mount(main, head, rlsHost, rowsHost, pager);

      const PAGE = 50;
      async function loadRows() {
        const params = ['select=*', 'limit=' + PAGE, 'offset=' + state.page * PAGE];
        const ord = state.order || (pks.length ? { col: pks[0].name, dir: 'asc' } : null);
        if (ord) params.push('order=' + enc(ord.col) + '.' + ord.dir);
        let res, rows;
        try {
          res = await dp(ctx, '/rest/v1/' + enc(t.name) + '?' + params.join('&'), { raw: true, headers: { Prefer: 'count=exact' } });
          rows = exactRows(await res.text());
        } catch (e) { if (e instanceof Halt) throw e; if (rowsHost.isConnected) mount(rowsHost, errorBox(e, "We couldn't load the rows")); return; }
        if (!rowsHost.isConnected) return;
        const cr = res.headers.get('Content-Range') || '';
        const total = Number((cr.split('/')[1] || '').trim());
        const knownTotal = isFinite(total) && cr.indexOf('/') >= 0 ? total : null;
        if (!rows.length && state.page > 0 && knownTotal !== null && knownTotal > 0) { state.page = Math.max(0, Math.ceil(knownTotal / PAGE) - 1); return loadRows(); }
        drawRows(rows, ord);
        const from = rows.length ? state.page * PAGE + 1 : 0, to = state.page * PAGE + rows.length;
        const last = knownTotal !== null ? to >= knownTotal : rows.length < PAGE;
        mount(pager,
          h('span', { class: 'small muted', text: rows.length ? 'Rows ' + from + '–' + to + (knownTotal !== null ? ' of ' + knownTotal : '') : (knownTotal !== null ? knownTotal + ' rows' : 'No rows') }),
          h('div', { class: 'row' },
            h('button', { class: 'btn btn-sm', type: 'button', text: 'Previous', disabled: state.page === 0, onclick: function () { state.page--; loadRows(); } }),
            h('button', { class: 'btn btn-sm', type: 'button', text: 'Next', disabled: last, onclick: function () { state.page++; loadRows(); } })));
      }
      ctx.reloadRows = loadRows;

      function drawRows(rows, ord) {
        const cols = t.columns;
        const thead = h('thead', null, h('tr', null,
          cols.map(function (c) {
            const sorted = ord && ord.col === c.name;
            return h('th', { scope: 'col', class: typeKind(c.type) === 'num' ? 'num' : null }, h('button', { type: 'button', class: 'th-btn', title: 'Sort by ' + c.name, onclick: function () {
              state.order = { col: c.name, dir: sorted && ord.dir === 'asc' ? 'desc' : 'asc' }; state.page = 0; loadRows();
            } }, c.primary_key ? icon('key', 'pk') : null, h('span', { class: 'th-name', text: c.name }), h('span', { class: 'th-type', text: shortType(c.type) }), sorted ? h('span', { class: 'sort', text: ord.dir === 'asc' ? '↑' : '↓' }) : null));
          }),
          h('th', { class: 'actions-col', scope: 'col' }, h('span', { class: 'sr-only', text: 'Actions' }))));
        const tbody = h('tbody');
        if (!rows.length) {
          tbody.appendChild(h('tr', null, h('td', { colspan: String(cols.length + 1), class: 'empty-cell' },
            h('span', { class: 'muted', text: state.page ? 'No more rows.' : 'This table is empty. ' }),
            state.page ? null : h('button', { class: 'btn btn-sm', type: 'button', text: 'Insert a row', onclick: function () { rowDialog(t, null); } }))));
        }
        rows.forEach(function (row) {
          const tr = h('tr');
          cols.forEach(function (c) {
            const v = row[c.name];
            const td = h('td', { title: pks.length ? 'Double-click to edit' : null, class: typeKind(c.type) === 'num' ? 'num' : null });
            fillCell(td, v);
            if (pks.length) td.addEventListener('dblclick', function () { editCell(td, row, c); });
            tr.appendChild(td);
          });
          tr.appendChild(h('td', { class: 'actions-col' }, h('div', { class: 'row-actions' },
            h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: pks.length ? 'Edit row' : 'Editing needs a primary key', 'aria-label': 'Edit row', disabled: !pks.length, onclick: function () { rowDialog(t, row); } }, icon('edit')),
            h('button', { class: 'btn btn-ghost btn-xs danger-text', type: 'button', title: pks.length ? 'Delete row' : 'Deleting needs a primary key', 'aria-label': 'Delete row', disabled: !pks.length, onclick: function () { deleteRow(row); } }, icon('trash')))));
          tbody.appendChild(tr);
        });
        mount(rowsHost, h('table', { class: 'grid' }, thead, tbody));
      }
      function fillCell(td, v) {
        const s = cellText(v);
        if (s === null) mount(td, h('span', { class: 'null', text: 'NULL' }));
        else mount(td, h('span', { class: 'cell', text: s.length > 300 ? s.slice(0, 300) + '…' : s }));
      }
      function editCell(td, row, c) {
        if (td.querySelector('input,select')) return;
        const k = typeKind(c.type);
        const cur = row[c.name];
        let input;
        if (k === 'bool') {
          input = h('select', { class: 'cell-input' }, h('option', { value: 'true', text: 'true', selected: cur === true }), h('option', { value: 'false', text: 'false', selected: cur === false }), c.nullable ? h('option', { value: '__null', text: 'NULL', selected: cur === null }) : null);
        } else {
          input = h('input', { type: 'text', class: 'cell-input', value: cur === null || cur === undefined ? '' : (typeof cur === 'object' ? JSON.stringify(cur) : String(cur)), placeholder: c.nullable ? 'NULL' : '' });
        }
        mount(td, input);
        input.focus(); if (input.select) input.select();
        let done = false;
        async function save() {
          if (done) return; done = true;
          let val;
          try {
            if (input.value === '__null' || (input.value === '' && c.nullable && k !== 'text')) val = null;
            else if (input.value === '' && c.nullable && k === 'text' && cur === null) val = null;
            else val = parseInput(c, input.value);
          } catch (e) { toast(e.message, 'error'); done = false; input.focus(); return; }
          if (JSON.stringify(val) === JSON.stringify(cur)) { fillCell(td, cur); return; }
          mount(td, h('span', { class: 'spinner' }));
          try {
            const body = {}; body[c.name] = val;
            const out = await dp(ctx, '/rest/v1/' + enc(t.name) + '?' + pkFilter(t, row), { method: 'PATCH', body: body, exact: true, headers: { Prefer: 'return=representation' } });
            const updated = Array.isArray(out) && out[0] ? out[0] : Object.assign({}, row, body);
            Object.assign(row, updated);
            fillCell(td, row[c.name]);
            toast('Row updated');
          } catch (e) { if (e instanceof Halt) return; fillCell(td, cur); toast(errText(e) + (e.next_step ? '. ' + e.next_step : ''), 'error'); }
        }
        input.addEventListener('keydown', function (e) {
          if (e.key === 'Enter') { e.preventDefault(); save(); }
          if (e.key === 'Escape') { e.stopPropagation(); done = true; fillCell(td, cur); }
        });
        input.addEventListener('blur', function () { if (!done) save(); });
        if (k === 'bool') input.addEventListener('change', save);
      }
      async function deleteRow(row) {
        const desc = pkCols(t).map(function (c) { return c.name + ' = ' + cellText(row[c.name]); }).join(', ');
        const ok = await confirmBox({ title: 'Delete this row?', message: 'The row where ' + desc + ' will be permanently deleted from "' + t.name + '".', confirmText: 'Delete row', danger: true });
        if (!ok) return;
        try {
          await dp(ctx, '/rest/v1/' + enc(t.name) + '?' + pkFilter(t, row), { method: 'DELETE' });
          toast('Row deleted');
          loadRows();
        } catch (e) { if (!(e instanceof Halt)) toast(errText(e), 'error'); }
      }
      function rowDialog(t, row) {
        const editing = !!row;
        const fields = t.columns.map(function (c) { return rowField(c, editing ? row[c.name] : undefined, editing); });
        const err = h('div', { class: 'form-error' });
        const save = h('button', { class: 'btn btn-primary', type: 'button', text: editing ? 'Save changes' : 'Insert row', 'data-busy': 'Saving…' });
        const m = modal({ title: (editing ? 'Edit row in ' : 'Insert a row into ') + t.name, wide: true,
          body: h('div', null, !editing ? h('p', { class: 'muted small', text: 'Leave a field empty to use its default value (or NULL). Identity and default columns fill themselves in.' }) : null,
            h('div', { class: 'row-form' }, fields.map(function (f) { return f.el; })), err),
          foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), save] });
        save.addEventListener('click', function () {
          busy(save, async function () {
            const body = {};
            fields.forEach(function (f) { const v = f.get(); if (v.skip) return; body[f.col.name] = v.value; });
            if (!Object.keys(body).length) {
              if (editing) { m.close(); toast('Nothing changed'); return; }
              throw new ApiError(400, { error: { message: 'Fill in at least one column', next_step: 'Columns with defaults can be left empty, but the row needs at least one value.' } });
            }
            if (editing) await dp(ctx, '/rest/v1/' + enc(t.name) + '?' + pkFilter(t, row), { method: 'PATCH', body: body, headers: { Prefer: 'return=representation' } });
            else await dp(ctx, '/rest/v1/' + enc(t.name), { method: 'POST', body: body, headers: { Prefer: 'return=representation' } });
            m.close();
            toast(editing ? 'Row updated' : 'Row inserted');
            loadRows();
          }, err);
        });
      }
      loadRows();
    }
    loadTables();
  };

  function rowField(c, current, editing) {
    const k = typeKind(c.type);
    const id = 'f-' + Math.random().toString(36).slice(2);
    let input;
    const orig = current === undefined ? undefined : current;
    if (k === 'bool') {
      input = h('select', { id: id }, h('option', { value: '', text: editing ? '' : (c.default ? 'Default (' + c.default + ')' : 'Not set') }), h('option', { value: 'true', text: 'true' }), h('option', { value: 'false', text: 'false' }));
      if (orig === true) input.value = 'true'; else if (orig === false) input.value = 'false';
    } else if (k === 'json') {
      input = h('textarea', { id: id, rows: '3', class: 'mono', spellcheck: 'false' });
      if (orig !== undefined && orig !== null) input.value = JSON.stringify(orig, null, 2);
    } else {
      input = h('input', { id: id, type: 'text', spellcheck: 'false', autocomplete: 'off' });
      if (orig !== undefined && orig !== null) input.value = String(orig);
    }
    let placeholder = '';
    if (!editing) {
      if (c.identity) placeholder = 'Generated automatically';
      else if (c.default) placeholder = 'Default: ' + c.default;
      else if (c.nullable) placeholder = 'NULL';
      else placeholder = 'Required';
    }
    if (input.tagName !== 'SELECT') input.placeholder = placeholder;
    const nullBox = c.nullable ? h('input', { type: 'checkbox', checked: editing && orig === null }) : null;
    if (nullBox) {
      const sync = function () { input.disabled = nullBox.checked; };
      nullBox.addEventListener('change', sync); sync();
    }
    const el = h('div', { class: 'field row-field' },
      h('label', { for: id }, h('span', { text: c.name }), ' ', h('span', { class: 'type-tag', text: shortType(c.type) }), c.primary_key ? h('span', { class: 'badge plain accent tiny', text: 'primary key' }) : null),
      input,
      nullBox ? h('label', { class: 'check small null-check' }, nullBox, h('span', { text: 'Set to NULL' })) : null);
    function same(a, b) {
      if (b === null || b === undefined) return a === null;
      if (k === 'json') return JSON.stringify(a) === JSON.stringify(b);
      return a !== null && String(a) === String(b);
    }
    function get() {
      if (nullBox && nullBox.checked) return editing && orig === null ? { skip: true } : { value: null };
      const raw = input.value;
      if (!editing) return raw === '' ? { skip: true } : { value: parseInput(c, raw) };
      if (raw === '' && k !== 'text') return { skip: true };
      const val = raw === '' ? '' : parseInput(c, raw);
      return same(val, orig) ? { skip: true } : { value: val };
    }
    return { el: el, get: get, col: c };
  }

  function newTableDialog(ctx, onCreated) {
    const name = h('input', { type: 'text', id: 'nt-name', placeholder: 'todos', spellcheck: 'false', autocomplete: 'off', autofocus: true });
    const rls = h('input', { type: 'checkbox', checked: true });
    const colsHost = h('div', { class: 'cols-editor' });
    const sqlPre = h('code');
    const err = h('div', { class: 'form-error' });
    const cols = [];
    function addCol(c) {
      const r = {
        name: h('input', { type: 'text', value: c.name || '', placeholder: 'column_name', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Column name' }),
        type: h('select', { 'aria-label': 'Type' }, COL_TYPES.map(function (t) { return h('option', { value: t, text: t, selected: t === (c.type || 'text') }); })),
        def: h('input', { type: 'text', value: c.def || '', placeholder: 'No default', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Default value', list: 'nt-defaults' }),
        pk: h('input', { type: 'checkbox', checked: !!c.pk, 'aria-label': 'Primary key' }),
        nullable: h('input', { type: 'checkbox', checked: c.nullable !== false, 'aria-label': 'Nullable' })
      };
      const rm = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Remove column', 'aria-label': 'Remove column' }, icon('x'));
      r.el = h('div', { class: 'col-row' }, r.name, r.type, r.def,
        h('label', { class: 'check small' }, r.pk, h('span', { text: 'Primary' })),
        h('label', { class: 'check small' }, r.nullable, h('span', { text: 'Nullable' })), rm);
      rm.addEventListener('click', function () { cols.splice(cols.indexOf(r), 1); r.el.remove(); upd(); });
      [r.name, r.type, r.def, r.pk, r.nullable].forEach(function (x) { x.addEventListener('input', upd); x.addEventListener('change', upd); });
      cols.push(r); colsHost.appendChild(r.el); upd();
    }
    function build() {
      const n = name.value.trim();
      const problems = [];
      if (!n) problems.push('Give the table a name.');
      else if (!IDENT.test(n)) problems.push('Table names start with a letter or underscore and use only letters, digits and underscores (up to 63).');
      const seen = {};
      const lines = [], pkNames = [];
      cols.forEach(function (r) {
        const cn = r.name.value.trim();
        const pk = r.pk.checked;
        r.nullable.disabled = pk;
        if (!cn) { problems.push('Every column needs a name.'); return; }
        if (!IDENT.test(cn)) { problems.push('"' + cn + '" is not a valid column name.'); return; }
        if (seen[cn.toLowerCase()]) { problems.push('Column "' + cn + '" appears twice.'); return; }
        seen[cn.toLowerCase()] = true;
        const type = r.type.value;
        let line = '  ' + qi(cn) + ' ' + type;
        const d = r.def.value.trim();
        if (/^identity$/i.test(d)) {
          if (type !== 'bigint' && type !== 'int') problems.push('Identity columns must be bigint or int ("' + cn + '").');
          line += ' generated by default as identity';
        } else if (d) line += ' default ' + d;
        if (pk) pkNames.push(cn);
        else if (!r.nullable.checked) line += ' not null';
        lines.push({ line: line, name: cn });
      });
      if (!cols.length) problems.push('Add at least one column.');
      let body = lines.map(function (l) { return l.line + (pkNames.length === 1 && l.name === pkNames[0] ? ' primary key' : ''); });
      if (pkNames.length > 1) body.push('  primary key (' + pkNames.map(qi).join(', ') + ')');
      const tn = 'public.' + qi(n || 'table_name');
      let sql = 'create table ' + tn + ' (\n' + body.join(',\n') + '\n);';
      if (rls.checked) sql += '\nalter table ' + tn + ' enable row level security;';
      return { sql: sql, problems: problems, name: n };
    }
    function upd() { const b = build(); sqlPre.textContent = b.sql; }
    name.addEventListener('input', upd);
    rls.addEventListener('change', upd);
    addCol({ name: 'id', type: 'bigint', def: 'identity', pk: true, nullable: false });
    addCol({ name: 'created_at', type: 'timestamptz', def: 'now()', nullable: true });
    const create = h('button', { class: 'btn btn-primary', type: 'button', text: 'Create table', 'data-busy': 'Creating…' });
    const m = modal({ title: 'Create a new table', wide: true, body: h('div', null,
      h('datalist', { id: 'nt-defaults' }, ['identity', 'now()', 'gen_random_uuid()', 'auth.uid()', "''", 'false', 'true', '0', "'{}'::jsonb", 'current_date'].map(function (v) { return h('option', { value: v }); })),
      h('div', { class: 'field' }, h('label', { for: 'nt-name', text: 'Table name' }), name, h('div', { class: 'hint', text: 'Letters, digits and underscores. Lowercase names are easiest to use in the API.' })),
      h('div', { class: 'field' }, h('label', { text: 'Columns' }),
        h('div', { class: 'col-row col-head small muted' }, h('span', { text: 'Name' }), h('span', { text: 'Type' }), h('span', { text: 'Default' }), h('span'), h('span'), h('span')),
        colsHost,
        h('button', { class: 'btn btn-sm mt-s', type: 'button', onclick: function () { addCol({ type: 'text' }); colsHost.lastChild.querySelector('input').focus(); } }, icon('plus'), h('span', { text: 'Add column' })),
        h('div', { class: 'hint', text: 'Default is a SQL expression, such as now(), gen_random_uuid(), auth.uid() or \'text\'. Use "identity" for an auto-incrementing number.' })),
      h('div', { class: 'field' }, h('label', { class: 'check' }, rls, h('span', { text: 'Enable row-level security (recommended)' })),
        h('div', { class: 'hint', text: 'With RLS on, the anon key can only reach rows your policies allow. Without it, anyone with the anon key can read and write the table.' })),
      h('div', { class: 'code-label', text: 'SQL that will run' }),
      h('div', { class: 'code' }, h('pre', null, sqlPre)),
      err),
    foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), create] });
    upd();
    create.addEventListener('click', function () {
      const b = build();
      if (b.problems.length) { mount(err, h('div', { class: 'notice danger', role: 'alert' }, h('strong', { text: 'Fix these first' }), h('ul', { class: 'small' }, b.problems.map(function (p) { return h('li', { text: p }); })))); return; }
      busy(create, async function () {
        await query(ctx, b.sql);
        m.close();
        toast('Table ' + b.name + ' created');
        onCreated(b.name);
      }, err);
    });
  }

  // ---------------------------------------------------------------- tab: SQL editor
  const SNIPPETS = [
    ['Create a table', "-- A to-do list where each row belongs to a signed-in user\ncreate table public.todos (\n  id bigint generated by default as identity primary key,\n  user_id uuid not null default auth.uid(),\n  title text not null,\n  done boolean not null default false,\n  created_at timestamptz not null default now()\n);"],
    ['RLS: own rows', "-- Turn on row-level security and let users see and change only their own rows\nalter table public.todos enable row level security;\n\ncreate policy \"own rows\" on public.todos\n  for all\n  using (user_id = auth.uid())\n  with check (user_id = auth.uid());"],
    ['Select rows', "select *\nfrom public.todos\norder by created_at desc\nlimit 20;"],
    ['List tables', "select table_name, (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from public.%I', table_name), false, true, '')))[1]::text::int as rows\nfrom information_schema.tables\nwhere table_schema = 'public'\norder by table_name;"],
    ['Vector search', "-- Similarity search with pgvector. Turn on Vector search in Engines first.\n-- Use your embedding model's size instead of 3 (for example 1536); the Free plan allows up to 1536.\n-- Safe to run again: it creates what is missing and adds the sample rows once.\ncreate table if not exists public.documents (\n  id bigint generated by default as identity primary key,\n  content text not null,\n  embedding vector(3)\n);\nalter table public.documents enable row level security;\ndrop policy if exists \"read documents\" on public.documents;\ncreate policy \"read documents\" on public.documents for select using (true);\n\ninsert into public.documents (content, embedding)\nselect v.content, v.embedding::vector(3)\nfrom (values\n  ('cats purr', '[1, 0, 0]'),\n  ('kittens play', '[0.9, 0.1, 0]'),\n  ('cars drive', '[0, 0, 1]')\n) as v (content, embedding)\nwhere not exists (select 1 from public.documents);\n\ncreate index if not exists documents_embedding_idx on public.documents using hnsw (embedding vector_cosine_ops);\n\n-- For the REST API: POST /rest/v1/rpc/match_documents {\"query\": [1,0,0], \"k\": 2}\ncreate or replace function public.match_documents(query vector(3), k int default 5)\nreturns table (id bigint, content text, distance float8)\nlanguage sql stable as $$\n  select id, content, embedding <=> query as distance\n  from public.documents order by embedding <=> query limit k\n$$;\n\n-- The 2 closest to a query vector (<=> is cosine distance: smaller is closer)\nselect * from public.match_documents('[1, 0, 0]', 2);"],
    ['Policies', "select tablename, policyname, cmd, qual, with_check\nfrom pg_policies\nwhere schemaname = 'public'\norder by tablename;"]
  ];
  // Database: schema visualizer, functions, triggers, types, extensions, indexes, publications,
  // policies, roles, settings and migrations (database.js); /database/<page> picks the page.
  TAB_FN.database = function (ctx, el, my) {
    const m = DBM();
    if (!m) { mount(el, errorBox({ message: "The Database pages didn't load", next_step: 'Reload the page.' })); return; }
    const sub = (location.pathname.match(/\/database\/([a-z-]+)\/?$/) || [])[1];
    return m.render(ctx, el, sub, my);
  };

  TAB_FN.sql = async function (ctx, el) {
    const key = 'strata.sql.' + ctx.pid;
    const ta = h('textarea', { class: 'sql-input mono', spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off', 'aria-label': 'SQL query', rows: '12' });
    const fresh = !local.get(key);
    ta.value = local.get(key) || SNIPPETS[2][1];
    // An editor that has never been used starts with the getting-started queries (dismissible).
    const startHost = h('div');
    const STARTERS_KEY = 'strata.sql.starters.dismissed';
    if (fresh && local.get(STARTERS_KEY) !== '1') {
      samplesQuiet(ctx).then(function (cat) {
        const pg = pgGallery(cat);
        if (!pg.length || !el.isConnected) return;
        const close = h('button', { class: 'btn btn-ghost btn-xs icon-btn', type: 'button', 'aria-label': 'Dismiss', title: 'Hide the starter queries' }, icon('x'));
        close.addEventListener('click', function () { local.set(STARTERS_KEY, '1'); startHost.replaceChildren(); });
        mount(startHost, h('div', { class: 'card' },
          h('div', { class: 'row between' }, h('h2', { text: 'Getting started' }), close),
          h('p', { class: 'muted small' }, 'New to SQL on Strata? Run these in order: list your tables, create one protected by row-level security, add rows and read them back. ',
            cat && cat.available ? h('span', null, 'For bigger sample data (NYC taxi trips, TPC-H, TPC-DS), use the ', h('a', { href: ctx.base + '/analytics', text: 'Analytics' }), ' page.') : null),
          galleryGrid(pg, function (g) { ta.value = g.sql; local.set(key, ta.value); ta.focus(); },
            function (g) { ta.value = g.sql; local.set(key, ta.value); run.click(); })));
      });
    }
    const run = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Running…' }, icon('play'), h('span', { text: 'Run' }));
    const status = h('span', { class: 'small muted' });
    const results = h('div', { class: 'sql-results' }, h('p', { class: 'muted small pad', text: 'Run a query to see results here.' }));
    // Branch selector: remembered per project for this browser tab; main unless chosen.
    const bkey = 'strata.branch.' + ctx.pid;
    let branch = session.get(bkey) || 'main';
    let tree = null;
    const bsel = h('select', { id: 'sql-branch', class: 'branch-select' }, h('option', { value: branch, text: branch }));
    const bnote = h('span', { class: 'branch-note' });
    const resultsHead = h('h2', { class: 'mt-l', text: 'Results' });
    const card = h('div', { class: 'card flush sql-card' });
    function setBranch(b) {
      branch = b || 'main';
      if (branch === 'main') session.del(bkey); else session.set(bkey, branch);
      bsel.value = branch;
      card.classList.toggle('on-branch', branch !== 'main');
      mount(bnote, branch === 'main'
        ? h('span', { class: 'small muted', text: 'Your main database' })
        : [h('span', { class: 'badge warn', text: 'Branch: ' + branch }), h('span', { class: 'small muted hide-sm', text: 'Changes here do not touch main' })]);
      resultsHead.textContent = branch === 'main' ? 'Results' : 'Results on branch ' + branch;
    }
    bsel.addEventListener('change', function () { setBranch(bsel.value); results.replaceChildren(h('p', { class: 'muted small pad', text: 'Run a query to see results from ' + (branch === 'main' ? 'main' : 'branch ' + branch) + '.' })); status.textContent = ''; });
    setBranch(branch);
    listResources(ctx).then(function (items) {
      if (!el.isConnected) return;
      tree = mercury(items);
      const names = tree.branches.map(function (b) { return b.name; });
      if (names.indexOf('main') < 0) names.unshift('main');
      mount(bsel, names.map(function (n) { return h('option', { value: n, text: n === 'main' ? 'main (primary)' : n }); }));
      if (names.indexOf(branch) < 0) { toast('Branch ' + branch + " doesn't exist any more. Showing main.", 'error'); setBranch('main'); }
      else setBranch(branch);
    }, function (e) { if (!(e instanceof Halt)) mount(bsel, h('option', { value: branch, text: branch })); });
    ta.addEventListener('input', function () { local.set(key, ta.value); });
    ta.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); run.click(); return; }
      if (e.key === 'Tab' && !e.shiftKey) {
        e.preventDefault();
        const s = ta.selectionStart, en = ta.selectionEnd;
        ta.setRangeText('  ', s, en, 'end'); local.set(key, ta.value);
      }
    });
    run.addEventListener('click', function () {
      let sql = ta.value;
      if (ta.selectionStart !== ta.selectionEnd) sql = ta.value.slice(ta.selectionStart, ta.selectionEnd);
      if (!sql.trim()) { toast('Write a query first', 'error'); return; }
      status.textContent = '';
      const on = branch;
      busy(run, async function () {
        const t0 = performance.now();
        try {
          const r = await query(ctx, sql, on);
          if (!el.isConnected) return;
          showResult(r, performance.now() - t0);
          if (on === 'main' && /\b(create|alter|drop)\b/i.test(sql)) ctx.tablesCache = null;
        } catch (e) {
          if (e instanceof Halt) throw e;
          status.textContent = '';
          const noEndpoint = e.status === 409 && on !== 'main' && /endpoint/i.test(e.message);
          const fix = noEndpoint ? h('div', { class: 'row mt-s' }) : null;
          if (fix) {
            const br = tree && tree.branches.find(function (b) { return b.name === on; });
            const prog = h('div', { class: 'op-host' });
            if (br) {
              const addBtn = h('button', { class: 'btn btn-sm btn-primary', type: 'button', 'data-busy': 'Adding…' }, icon('plus'), h('span', { text: 'Add a read-write endpoint' }));
              addBtn.addEventListener('click', function () {
                busy(addBtn, async function () {
                  const op = await addEndpoint(ctx, br, prog);
                  if (op.state === 'succeeded') { toast('Endpoint ready. Running your query on ' + on + '.'); run.click(); }
                });
              });
              add(fix, addBtn);
            }
            add(fix, [h('a', { class: 'btn btn-sm', href: ctx.base + '/branches', text: 'Manage branches' }), prog]);
          }
          mount(results, h('div', { class: 'notice danger', role: 'alert' }, h('strong', { text: noEndpoint ? 'Branch ' + on + ' has no read-write endpoint' : 'Error' }), h('pre', { class: 'err-pre', text: e.message }),
            e.details && e.details.pg_code ? h('div', { class: 'small muted', text: 'SQLSTATE ' + e.details.pg_code }) : null,
            !noEndpoint && e.next_step ? h('div', { class: 'small', text: e.next_step }) : null,
            noEndpoint ? h('div', { class: 'small', text: 'A branch needs a compute endpoint before it can run SQL.' }) : null, fix));
        }
      });
    });
    function showResult(r, ms) {
      const time = (typeof r.elapsed_ms === 'number' ? r.elapsed_ms : ms).toFixed(1) + ' ms';
      if (r.columns && r.columns.length) {
        const rows = r.rows || [];
        status.textContent = rows.length + ' row' + (rows.length === 1 ? '' : 's') + (r.truncated ? ' (truncated)' : '') + ' · ' + time + (branch === 'main' ? '' : ' · ' + branch);
        mount(results, r.truncated ? h('div', { class: 'notice warn small' }, h('span', { text: 'Only the first ' + rows.length + ' rows are shown. Add a limit to see a specific range.' })) : null, resultGrid(r));
      } else {
        status.textContent = (r.command || 'OK') + ' · ' + time + (branch === 'main' ? '' : ' · ' + branch);
        mount(results, h('div', { class: 'notice ok' }, h('strong', { text: 'Success' }),
          h('span', { class: 'small', text: (r.command || 'Statement') + (typeof r.rowcount === 'number' && r.rowcount >= 0 ? ' · ' + r.rowcount + ' row' + (r.rowcount === 1 ? '' : 's') + ' affected' : '') + '. No rows returned.' })));
      }
    }
    const snippetBar = h('div', { class: 'snippets' }, h('span', { class: 'small muted', text: 'Snippets:' }), SNIPPETS.map(function (s) {
      return h('button', { class: 'btn btn-xs', type: 'button', text: s[0], onclick: function () { ta.value = s[1]; local.set(key, ta.value); ta.focus(); } });
    }));
    add(card, [h('div', { class: 'branch-bar' }, h('label', { for: 'sql-branch', class: 'branch-label' }, icon('branch'), h('span', { text: 'Branch' })), bsel, bnote,
          h('span', { class: 'grow' }), h('a', { class: 'small hide-sm', href: ctx.base + '/branches', text: 'Manage branches' })),
        snippetBar, ta,
        h('div', { class: 'sql-bar' }, run, h('span', { class: 'small muted hide-sm' }, h('kbd', { text: navigator.platform.indexOf('Mac') >= 0 ? '⌘' : 'Ctrl' }), ' + ', h('kbd', { text: 'Enter' }), ' to run · select text to run part of it'), h('span', { class: 'grow' }), status)]);
    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'SQL editor' }), h('p', { class: 'muted', text: 'Run SQL directly on your database as the owner. Several statements can run at once; the last result is shown.' }))),
      startHost,
      card,
      resultsHead,
      results);
    ta.focus();
  };

  // ---------------------------------------------------------------- tab: teradata sql
  // Teradata SQL on the project's Elastic Compute, when a Teradata Database system is attached.
  // Read-only unless "Allow changes" is ticked; results are capped like the SQL editor's.
  TAB_FN.teradata = async function (ctx, el) {
    const base = '/strata/v1/projects/' + enc(ctx.pid) + '/ec/teradata';
    mount(el, loading('Checking Elastic Compute…'));
    let st;
    try { st = await cp(ctx.orgId, base); }
    catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(el, errorBox(e, "We couldn't load Elastic Compute")); return; }
    if (!el.isConnected) return;
    const head = h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Teradata SQL' }),
      h('p', { class: 'muted', text: "Run Teradata SQL on your project's Elastic Compute: the Teradata Database system attached to it. Queries are read-only unless you allow changes." })));
    if (st.tools !== 'on') {
      mount(el, head, h('div', { class: 'card' }, h('h2', { text: 'No Teradata system yet' }),
        h('p', { class: 'muted', text: st.teradata ? 'Enable Elastic Compute to use the Teradata system you connected.' : 'Connect a Teradata Database system to Elastic Compute first. A free ClearScape Analytics Experience environment works.' }),
        h('div', { class: 'row' }, h('a', { class: 'btn btn-primary', href: ctx.base + '/engines' }, icon('engine'), h('span', { text: 'Go to Engines' })))));
      return;
    }
    const key = 'strata.td.' + ctx.pid;
    const ta = h('textarea', { class: 'sql-input mono', spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off', 'aria-label': 'Teradata SQL', rows: '10' });
    ta.value = local.get(key) || st.starter_query || 'SELECT * FROM DBC.DBCInfoV';
    const write = h('input', { type: 'checkbox', id: 'td-write' });
    const run = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Running…' }, icon('play'), h('span', { text: 'Run' }));
    const status = h('span', { class: 'small muted' });
    const results = h('div', { class: 'sql-results' }, h('p', { class: 'muted small pad', text: 'Run a query to see results here.' }));
    const t = st.teradata;
    ta.addEventListener('input', function () { local.set(key, ta.value); });
    ta.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); run.click(); }
    });
    run.addEventListener('click', function () {
      let sql = ta.value;
      if (ta.selectionStart !== ta.selectionEnd) sql = ta.value.slice(ta.selectionStart, ta.selectionEnd);
      if (!sql.trim()) { toast('Write a query first', 'error'); return; }
      status.textContent = '';
      busy(run, async function () {
        try {
          const r = await cp(ctx.orgId, base + '/query', { method: 'POST', body: { query: sql, mode: write.checked ? 'statement' : 'query' } });
          if (!el.isConnected) return;
          const time = (r.elapsed_ms || 0).toFixed(1) + ' ms';
          if (r.columns && r.columns.length) {
            const rows = r.rows || [];
            status.textContent = rows.length + ' row' + (rows.length === 1 ? '' : 's') + (r.truncated ? ' (truncated)' : '') + ' · ' + time;
            mount(results, r.truncated ? h('div', { class: 'notice warn small' }, h('span', { text: 'Only the first ' + rows.length + ' rows are shown. Add TOP n or SAMPLE to see a specific set.' })) : null, resultGrid(r));
          } else {
            status.textContent = 'OK · ' + time;
            mount(results, h('div', { class: 'notice ok' }, h('strong', { text: 'Success' }),
              h('span', { class: 'small', text: (typeof r.rowcount === 'number' && r.rowcount >= 0 ? r.rowcount + ' row' + (r.rowcount === 1 ? '' : 's') + ' affected. ' : '') + 'No rows returned.' })));
          }
        } catch (e) {
          if (e instanceof Halt) throw e;
          const envName = e.details && e.details.td_environment;
          let startBtn = null;
          if (envName && e.details.start_path) {
            startBtn = h('button', { class: 'btn btn-sm btn-primary', type: 'button', 'data-busy': 'Starting…' }, icon('play'), h('span', { text: 'Start ' + envName }));
            const opHost = h('div', { class: 'op-host' });
            startBtn.addEventListener('click', function () {
              busy(startBtn, async function () {
                const r = await cp(ctx.orgId, base + '/cloud/environments/' + enc(envName) + ':start', { method: 'POST' });
                mount(results, opHost);
                const op = await trackOp(ctx, r.operation.id, opHost, 'Starting ' + envName, null);
                if (op.state === 'succeeded') { toast(envName + ' is running. Run the query again.'); }
              });
            });
          }
          mount(results, h('div', { class: 'notice ' + (envName ? 'warn' : 'danger'), role: 'alert' }, h('strong', { text: envName ? 'The Teradata environment is not running' : 'Error' }), h('pre', { class: 'err-pre', text: e.message }),
            e.details && e.details.td_code ? h('div', { class: 'small muted', text: 'Teradata error ' + e.details.td_code }) : null,
            e.next_step ? h('div', { class: 'small', text: e.next_step }) : null,
            startBtn ? h('div', { class: 'row' }, startBtn) : null));
        }
      });
    });
    const starters = [['Version', 'SELECT * FROM DBC.DBCInfoV'], ['Databases', 'SELECT DatabaseName, CommentString FROM DBC.DatabasesV ORDER BY 1'],
      ['Tables', "SELECT TableName, TableKind FROM DBC.TablesV WHERE DatabaseName = DATABASE ORDER BY 1"], ['Current user', 'SELECT USER, DATABASE, SESSION']];
    const snippetBar = h('div', { class: 'snippets' }, h('span', { class: 'small muted', text: 'Snippets:' }), starters.map(function (x) {
      return h('button', { class: 'btn btn-xs', type: 'button', text: x[0], onclick: function () { ta.value = x[1]; local.set(key, ta.value); ta.focus(); } });
    }));
    const card = h('div', { class: 'card flush sql-card' },
      h('div', { class: 'branch-bar' }, h('span', { class: 'branch-label' }, icon('engine'), h('span', { text: 'Teradata' })),
        h('span', { class: 'mono small', style: { overflowWrap: 'anywhere' }, text: t.user + '@' + t.host + (t.database ? ' · ' + t.database : '') + (t.method === 'query_service' ? ' · Query Service' : '') + (t.cloud_environment ? ' · ' + t.cloud_environment : '') }),
        h('span', { class: 'grow' }), h('a', { class: 'small hide-sm', href: ctx.base + '/engines', text: 'Connection' })),
      snippetBar, ta,
      h('div', { class: 'sql-bar' }, run, h('label', { class: 'row small', for: 'td-write' }, write, h('span', { text: 'Allow changes (INSERT, CREATE, CALL…)' })), h('span', { class: 'grow' }), status));
    mount(el, head, card, h('h2', { class: 'mt-l', text: 'Results' }), results);
    ta.focus();
  };

  // ---------------------------------------------------------------- tab: authentication
  TAB_FN.auth = async function (ctx, el) {
    const list = h('div', null, loading('Loading users…'));
    const pager = h('div', { class: 'pager' });
    const settingsHost = h('div', { class: 'card' }, loading('Loading sign-up settings…'));
    const providersHost = h('div', { class: 'card', id: 'providers' }, loading('Loading sign-in providers…'));
    const oauthHost = h('div', { class: 'card', id: 'oauth-apps' }, loading('Loading OAuth apps…'));
    const originsHost = h('div', { class: 'card', id: 'allowed-origins' }, loading('Loading allowed origins…'));
    let page = 1;
    const PER = 50;
    mount(el,
      h('div', { class: 'page-head' },
        h('div', null, h('h1', { text: 'Authentication' }), h('p', { class: 'muted', text: 'The people who sign in to your app. They sign up with the auth API, or you can add them here.' })),
        h('div', { class: 'row' },
          h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { load(); } }, icon('refresh'), h('span', { text: 'Refresh' })),
          h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: addUser }, icon('plus'), h('span', { text: 'Add user' })))),
      h('div', { class: 'card flush' }, list, pager),
      settingsHost,
      providersHost,
      AX() ? AX().authPageSections(ctx) : null,
      oauthHost,
      originsHost,
      h('div', { class: 'card' },
        h('h2', { text: 'Protect data with policies' }),
        h('p', { class: 'small' }, 'When a signed-in user calls your API, their access token identifies them, and ', h('code', { text: 'auth.uid()' }),
          ' returns their user ID inside Postgres. Write row-level security policies with it so each user only reaches their own rows:'),
        codeBlock("alter table public.todos enable row level security;\n\ncreate policy \"own rows\" on public.todos\n  for all\n  using (user_id = auth.uid())\n  with check (user_id = auth.uid());", 'Policy SQL'),
        h('p', { class: 'small muted mt-s' }, 'Requests made with only the anon key run as the ', h('code', { text: 'anon' }), ' role, where ', h('code', { text: 'auth.uid()' }), ' is NULL. See the ', h('a', { href: ctx.base + '/docs#auth', text: 'API docs' }), ' for sign-up and sign-in examples.'),
        h('p', { class: 'small mt' }, 'To require a second factor (users who verified an authenticator app), use ', h('code', { text: "auth.aal() = 'aal2'" }), ':'),
        codeBlock("create policy \"own rows, with MFA\" on public.todos\n  for all\n  using (user_id = auth.uid() and auth.aal() = 'aal2')\n  with check (user_id = auth.uid() and auth.aal() = 'aal2');", 'Policy SQL')));

    async function loadSettings() {
      let st;
      try { st = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/auth/settings'); }
      catch (e) { if (e instanceof Halt) throw e; mount(settingsHost, h('h2', { text: 'Sign-up settings' }), errorBox(e)); return; }
      if (!el.isConnected) return;
      const confirm = h('input', { type: 'checkbox', id: 'as-confirm', checked: !!st.confirm_email });
      const site = h('input', { type: 'text', inputmode: 'url', id: 'as-site', placeholder: 'https://app.example.com', value: st.site_url || '', autocomplete: 'off', spellcheck: 'false' });
      const urls = h('textarea', { id: 'as-urls', rows: '3', class: 'mono', placeholder: 'http://localhost:3000\nhttps://preview.example.com', spellcheck: 'false', autocapitalize: 'off' });
      urls.value = (st.redirect_urls || []).join('\n');
      const err = h('div', { class: 'form-error' });
      const save = h('button', { class: 'btn btn-primary btn-sm', type: 'submit', text: 'Save settings', 'data-busy': 'Saving…' });
      const form = h('form', { novalidate: true },
        h('label', { class: 'check', for: 'as-confirm' }, confirm, h('span', { text: 'Confirm email' })),
        h('p', { class: 'small muted mt-s mb', text: 'New users must open a link we email them before they can sign in. Sign-up then answers the same for every address, so it never reveals who already has an account.' }),
        mailNotice(st.mail_mode || (st.mail_configured ? 'delivered' : 'none')),
        h('div', { class: 'field' }, h('label', { for: 'as-site', text: 'Site URL' }), site, h('div', { class: 'hint', text: 'Where a confirmed user is sent by default. Its origin is always allowed as a redirect.' })),
        h('div', { class: 'field' }, h('label', { for: 'as-urls', text: 'Redirect allow-list' }), urls,
          h('div', { class: 'hint', text: 'Other origins your app may pass as redirect_to, one per line (scheme, host and port must match exactly). Anything else is refused.' })),
        err, save);
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        busy(save, async function () {
          const list2 = urls.value.split(/[\s,]+/).map(function (x) { return x.trim(); }).filter(Boolean);
          const out = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/auth/settings', { method: 'PATCH', body: { confirm_email: confirm.checked, site_url: site.value.trim(), redirect_urls: list2 } });
          urls.value = (out.redirect_urls || []).join('\n');
          toast('Sign-up settings saved');
        }, err);
      });
      mount(settingsHost, h('h2', { text: 'Sign-up settings' }), form);
    }
    loadSettings();
    providersCard(ctx, providersHost);
    oauthCard(ctx, oauthHost, originsHost);

    async function load() {
      mount(list, loading('Loading users…'));
      let data;
      try { data = await dp(ctx, '/auth/v1/admin/users?page=' + page + '&per_page=' + PER); }
      catch (e) { if (e instanceof Halt) throw e; mount(list, h('div', { class: 'pad' }, errorBox(e))); return; }
      if (!el.isConnected) return;
      const users = (data && data.users) || [];
      const total = data && typeof data.total === 'number' ? data.total : users.length;
      if (!users.length && page === 1) {
        mount(list, h('div', { class: 'empty' }, h('div', { class: 'big-icon' }, icon('users')), h('h2', { text: 'No users yet' }),
          h('p', { class: 'muted', text: 'Users appear here when they sign up through your app, or when you add one.' }),
          h('button', { class: 'btn btn-primary', type: 'button', onclick: addUser }, icon('plus'), h('span', { text: 'Add user' }))));
        pager.replaceChildren();
        return;
      }
      mount(list, h('div', { class: 'grid-wrap borderless' }, h('table', { class: 'grid' },
        h('thead', null, h('tr', null, h('th', { text: 'Email' }), h('th', { text: 'Signs in with' }), h('th', { text: 'User ID' }), h('th', { text: 'Confirmed' }), h('th', { text: 'MFA' }), h('th', { text: 'Created' }), h('th', { text: 'Last sign-in' }), h('th', { class: 'actions-col' }, h('span', { class: 'sr-only', text: 'Actions' })))),
        h('tbody', null, users.map(function (u) {
          return h('tr', null,
            h('td', null, h('span', { class: 'cell strong', text: u.email || '—' })),
            h('td', null, h('span', { class: 'cell prov-badges' }, (u.identities || []).length ? u.identities.map(function (i) { return h('span', { class: 'badge plain', title: i.last_sign_in_at ? 'Last sign-in ' + fmtDate(i.last_sign_in_at, true) : '', text: i.provider }); }) : h('span', { class: 'small muted', text: 'email' }))),
            h('td', null, h('span', { class: 'cell mono small muted', text: u.id })),
            h('td', { title: u.email_confirmed_at ? fmtDate(u.email_confirmed_at, true) : 'Waiting for the user to open the confirmation link' },
              u.email_confirmed_at ? h('span', { class: 'badge ok', text: 'Confirmed' }) : h('span', { class: 'badge warn', text: 'Waiting' })),
            h('td', null, u.mfa_enabled ? h('span', { class: 'badge ok', text: 'On' }) : h('span', { class: 'cell small muted', text: 'Off' })),
            h('td', { title: fmtDate(u.created_at, true) }, h('span', { class: 'cell', text: fmtDate(u.created_at) })),
            h('td', { title: u.last_sign_in_at ? fmtDate(u.last_sign_in_at, true) : '' }, h('span', { class: 'cell', text: u.last_sign_in_at ? fmtAgo(u.last_sign_in_at) : 'Never' })),
            h('td', { class: 'actions-col' }, h('div', { class: 'row-actions' },
              h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Copy user ID', 'aria-label': 'Copy user ID', onclick: function () { copyText(u.id, 'User ID'); } }, icon('copy')),
              h('button', { class: 'btn btn-ghost btn-xs danger-text', type: 'button', title: 'Delete user', 'aria-label': 'Delete user', onclick: function () { delUser(u); } }, icon('trash')))));
        })))));
      const pages = Math.max(1, Math.ceil(total / PER));
      mount(pager, h('span', { class: 'small muted', text: total + ' user' + (total === 1 ? '' : 's') }),
        pages > 1 ? h('div', { class: 'row' },
          h('button', { class: 'btn btn-sm', type: 'button', text: 'Previous', disabled: page <= 1, onclick: function () { page--; load(); } }),
          h('span', { class: 'small', text: 'Page ' + page + ' of ' + pages }),
          h('button', { class: 'btn btn-sm', type: 'button', text: 'Next', disabled: page >= pages, onclick: function () { page++; load(); } })) : null);
    }
    function addUser() {
      const email = h('input', { type: 'email', id: 'au-email', autocomplete: 'off', placeholder: 'user@example.com', autofocus: true });
      const pw = h('input', { type: 'text', id: 'au-pw', autocomplete: 'new-password', placeholder: 'At least 6 characters', spellcheck: 'false' });
      const err = h('div', { class: 'form-error' });
      const save = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Add user', 'data-busy': 'Adding…' });
      const form = h('form', { novalidate: true },
        h('div', { class: 'field' }, h('label', { for: 'au-email', text: 'Email' }), email),
        h('div', { class: 'field' }, h('label', { for: 'au-pw', text: 'Password' }), pw, h('div', { class: 'hint', text: 'Share it with the user securely. They can sign in right away; no confirmation email is sent.' })),
        err);
      const m = modal({ title: 'Add a user', body: form, foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), save] });
      function submit(e) {
        if (e) e.preventDefault();
        busy(save, async function () {
          await dp(ctx, '/auth/v1/admin/users', { method: 'POST', body: { email: email.value.trim(), password: pw.value } });
          m.close(); toast('User ' + email.value.trim() + ' added'); load();
        }, err);
      }
      form.addEventListener('submit', submit);
      save.addEventListener('click', submit);
    }
    async function delUser(u) {
      const ok = await confirmBox({ title: 'Delete this user?', message: h('p', null, h('strong', { text: u.email }), ' will be removed and signed out everywhere. Rows they own stay in your tables unless your foreign keys cascade.'), confirmText: 'Delete user', danger: true });
      if (!ok) return;
      try { await dp(ctx, '/auth/v1/admin/users/' + enc(u.id), { method: 'DELETE' }); toast('User deleted'); load(); }
      catch (e) { if (!(e instanceof Halt)) toast(errText(e), 'error'); }
    }
    load();
  };

  // ---------------------------------------------------------------- authentication: OAuth apps and allowed origins
  // The project as an OAuth 2.1 authorization server: apps (and MCP clients) that ask the project's users
  // to sign in. A client secret is shown once, when it is made or rotated; the server keeps only its hash.
  // Allowed origins: who may call the project's API from a browser (CORS).
  async function oauthCard(ctx, host, originsHost) {
    const path = '/strata/v1/projects/' + enc(ctx.pid) + '/oauth';
    let v;
    try { v = await cp(ctx.orgId, path); }
    catch (e) {
      if (e instanceof Halt) throw e;
      if (host.isConnected) { mount(host, h('h2', { text: 'OAuth apps' }), errorBox(e)); mount(originsHost, h('h2', { text: 'Allowed origins' }), errorBox(e)); }
      return;
    }
    if (!host.isConnected) return;
    draw(v);

    async function save(body, msg) {
      try { draw(await cp(ctx.orgId, path, { method: 'PATCH', body: body })); toast(msg || 'Saved'); }
      catch (e) { if (e instanceof Halt) return; toast(errText(e), 'error'); draw(v); }
    }
    function urlLine(id, label, value) {
      return h('div', { class: 'field' }, h('label', { for: id, text: label }),
        h('div', { class: 'copy-line' }, h('input', { type: 'text', id: id, class: 'mono', readOnly: true, value: value, spellcheck: 'false' }), copyBtn(value, label)));
    }
    function showSecret(c, title) {
      const m = modal({ title: title, body: h('div', null,
        h('p', { class: 'small', text: 'Copy the client secret now: it is shown once. Keep it on your server, never in a browser or mobile app. If you lose it, rotate it.' }),
        urlLine('oc-new-id', 'Client ID', c.client_id),
        h('div', { class: 'secret' }, h('div', { class: 'secret-box' }, h('code', { text: c.client_secret })), h('div', { class: 'secret-actions' }, copyBtn(c.client_secret, 'Client secret')))),
      foot: [h('button', { class: 'btn btn-primary', type: 'button', text: 'I saved it', onclick: function () { m.close(); } })] });
    }
    function keyRow(k) {
      const remove = async function () {
        const ok = await confirmBox({ title: 'Remove this key?', message: 'Tokens it signed stop working at once.', confirmText: 'Remove key', danger: true });
        if (!ok) return;
        try { draw(await cp(ctx.orgId, path + '/keys/' + enc(k.kid), { method: 'DELETE' })); toast('Key removed'); }
        catch (e) { if (!(e instanceof Halt)) toast(errText(e), 'error'); }
      };
      return h('div', { class: 'prov-row', role: 'listitem' },
        h('div', { class: 'prov-name' }, h('strong', { class: 'mono', text: k.kid }), h('span', { class: 'small muted', text: k.alg + ' · ' + fmtDate(k.created_at) })),
        h('span', { class: 'badge ' + (k.status === 'active' ? 'ok' : 'plain'), text: k.status === 'active' ? 'Active' : 'Retired' }),
        k.status === 'retired' ? h('button', { class: 'btn btn-sm danger-text', type: 'button', text: 'Remove', onclick: remove }) : h('span'));
    }
    async function rotateKey() {
      try { draw(await cp(ctx.orgId, path + '/keys/rotate', { method: 'POST' })); toast('New signing key'); }
      catch (e) { if (!(e instanceof Halt)) toast(errText(e), 'error'); }
    }
    function draw(nv) {
      v = nv;
      const lim = v.client_limit || {};
      const full = lim.limit != null && lim.used >= lim.limit;
      const on = h('input', { type: 'checkbox', id: 'oauth-enabled', checked: !!v.enabled });
      on.addEventListener('change', function () { save({ enabled: on.checked }, on.checked ? 'OAuth server on' : 'OAuth server off'); });
      const dcr = h('input', { type: 'checkbox', id: 'oauth-dcr', checked: !!v.dynamic_registration });
      dcr.addEventListener('change', function () { save({ dynamic_registration: dcr.checked }); });
      const login = h('input', { type: 'text', inputmode: 'url', id: 'oauth-login', value: v.login_url || '', placeholder: 'https://app.example.com/oauth/consent (optional)', autocomplete: 'off', spellcheck: 'false' });
      const scopes = h('textarea', { id: 'oauth-scopes', rows: '3', class: 'mono', placeholder: 'notes:read Read your notes\nnotes:write Add and change your notes', spellcheck: 'false', autocapitalize: 'off' });
      scopes.value = (v.custom_scopes || []).map(function (s) { return s.name + ' ' + (s.description || ''); }).join('\n');
      const err = h('div', { class: 'form-error' });
      const saveBtn = h('button', { class: 'btn btn-primary btn-sm', type: 'submit', text: 'Save', 'data-busy': 'Saving…' });
      const form = h('form', { novalidate: true },
        h('div', { class: 'field' }, h('label', { for: 'oauth-login', text: 'Sign-in page' }), login,
          h('div', { class: 'hint', text: 'Leave empty to use Strata\'s hosted sign-in and consent page. Or send users to your own page (on your site URL or the redirect allow-list): it gets ?authorization_id= and answers with the user\'s session.' })),
        h('div', { class: 'field' }, h('label', { for: 'oauth-scopes', text: 'Custom scopes' }), scopes,
          h('div', { class: 'hint', text: 'One per line: the name, a space, and what users see on the consent screen. Check them in policies with auth.has_scope(\'notes:read\').' })),
        err, saveBtn);
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        busy(saveBtn, async function () {
          const list = scopes.value.split('\n').map(function (l) { return l.trim(); }).filter(Boolean).map(function (l) {
            const i = l.search(/\s/);
            return i < 0 ? { name: l, description: '' } : { name: l.slice(0, i), description: l.slice(i + 1).trim() };
          });
          draw(await cp(ctx.orgId, path, { method: 'PATCH', body: { login_url: login.value.trim(), custom_scopes: list } }));
          toast('OAuth settings saved');
        }, err);
      });
      mount(host,
        h('h2', { text: 'OAuth apps' }),
        h('p', { class: 'small muted', text: 'Let other apps and AI agents (MCP clients) sign your users in with this project, with their consent. Apps get tokens that work with your API and row-level security, like your own app\'s.' }),
        h('label', { class: 'check', for: 'oauth-enabled' }, on, h('span', { text: 'Turn on the OAuth server' })),
        v.enabled ? h('div', { class: 'stack mt' },
          urlLine('oauth-authorize', 'Authorize URL', v.urls.authorize),
          urlLine('oauth-token', 'Token URL', v.urls.token),
          urlLine('oauth-metadata', 'Discovery URL', v.urls.metadata)) : null,
        h('h3', { class: 'mt', text: 'Apps' }),
        h('p', { class: 'small muted', text: lim.limit != null ? lim.used + ' of ' + lim.limit + ' apps used on the ' + lim.plan + ' plan' + (full ? ': upgrade to Pro for more.' : '.') : 'Unlimited apps on your plan.' }),
        v.clients.length ? h('div', { class: 'prov-list', role: 'list', 'aria-label': 'OAuth apps' }, v.clients.map(row)) : h('p', { class: 'small muted', text: 'No apps yet.' }),
        h('button', { class: 'btn btn-sm', type: 'button', id: 'oauth-add', disabled: full, onclick: function () { editor(null); } }, icon('plus'), h('span', { text: 'Register an app' })),
        h('h3', { class: 'mt', text: 'Settings' }),
        h('label', { class: 'check', for: 'oauth-dcr' }, dcr, h('span', { text: 'Allow dynamic client registration' })),
        h('p', { class: 'small muted mt-s mb', text: 'Off by default. On: MCP clients and other apps can register themselves (public clients with PKCE, built-in scopes only, rate-limited). They show here as Dynamic and Unverified until you review them, and users see a warning on the consent screen.' }),
        form,
        h('h3', { class: 'mt', text: 'Signing keys' }),
        h('p', { class: 'small muted', text: 'Tokens for apps are signed with an ES256 key, published at the JWKS URL. Rotate to start a new key; the old one keeps verifying until you remove it.' }),
        (v.keys || []).length ? h('div', { class: 'prov-list', role: 'list', 'aria-label': 'Signing keys' }, v.keys.map(keyRow)) : h('p', { class: 'small muted', text: 'Made when the first token is signed.' }),
        h('button', { class: 'btn btn-sm mt-s', type: 'button', onclick: rotateKey }, icon('refresh'), h('span', { text: 'Rotate signing key' })));
      drawOrigins();
    }
    function row(c) {
      return h('div', { class: 'prov-row', role: 'listitem' },
        h('div', { class: 'prov-name' }, h('strong', { text: c.name }), h('span', { class: 'small muted mono', text: c.client_id })),
        h('span', { class: 'row' },
          h('span', { class: 'badge plain', text: c.client_type === 'public' ? 'Public' : 'Confidential' }),
          c.dynamic ? h('span', { class: 'badge warn', text: 'Dynamic' }) : null,
          c.verified ? null : h('span', { class: 'badge warn', text: 'Unverified' })),
        h('button', { class: 'btn btn-sm', type: 'button', 'aria-label': 'Edit ' + c.name, text: 'Edit', onclick: function () { editor(c); } }));
    }
    function editor(c) {
      const isNew = !c;
      const err = h('div', { class: 'form-error' });
      const name = h('input', { type: 'text', id: 'oc-name', value: c ? c.name : '', maxlength: '100', autocomplete: 'off' });
      const logo = h('input', { type: 'text', inputmode: 'url', id: 'oc-logo', value: (c && c.logo_url) || '', placeholder: 'https://app.example.com/logo.png', autocomplete: 'off', spellcheck: 'false' });
      const type = h('select', { id: 'oc-type', disabled: !isNew },
        h('option', { value: 'confidential', text: 'Confidential: a server that can keep a secret', selected: !c || c.client_type === 'confidential' }),
        h('option', { value: 'public', text: 'Public: a browser, mobile or desktop app (PKCE, no secret)', selected: !!c && c.client_type === 'public' }));
      const uris = h('textarea', { id: 'oc-uris', rows: '3', class: 'mono', placeholder: 'https://app.example.com/oauth/callback', spellcheck: 'false', autocapitalize: 'off' });
      uris.value = c ? c.redirect_uris.join('\n') : '';
      const chosen = new Set(c ? c.scopes : ['openid', 'email', 'profile']);
      const boxes = v.scopes.map(function (s) {
        const b = h('input', { type: 'checkbox', id: 'oc-sc-' + s.name.replace(/[^a-z0-9]/g, '-'), checked: chosen.has(s.name) });
        return { s: s, b: b, el: h('label', { class: 'check', for: b.id }, b, h('span', null, h('code', { text: s.name }), ' ', h('span', { class: 'small muted', text: s.description }))) };
      });
      const access = h('input', { type: 'number', id: 'oc-access', min: '300', max: '86400', value: String(c ? c.access_ttl_s : 3600) });
      const refresh = h('input', { type: 'number', id: 'oc-refresh', min: '3600', max: '31536000', value: String(c ? c.refresh_ttl_s : 2592000) });
      const verified = c && !c.verified ? h('input', { type: 'checkbox', id: 'oc-verified' }) : null;
      const saveBtn = h('button', { class: 'btn btn-primary', type: 'submit', text: isNew ? 'Register app' : 'Save', 'data-busy': 'Saving…' });
      const del = c ? h('button', { class: 'btn btn-ghost danger-text', type: 'button', text: 'Remove' }) : null;
      const rotate = c && c.client_type === 'confidential' ? h('button', { class: 'btn', type: 'button', text: 'Rotate secret' }) : null;
      const form = h('form', { novalidate: true, class: 'stack' },
        c ? urlLine('oc-id', 'Client ID', c.client_id) : null,
        c && c.dynamic ? h('div', { class: 'notice warn' }, h('strong', { text: 'This app registered itself' }), h('p', { class: 'small', text: 'Users see it as unverified. Check its name and redirect URIs before marking it reviewed.' })) : null,
        h('div', { class: 'field' }, h('label', { for: 'oc-name', text: 'Name' }), name, h('div', { class: 'hint', text: 'Shown to users on the consent screen.' })),
        h('div', { class: 'field' }, h('label', { for: 'oc-logo', text: 'Logo URL (optional)' }), logo, h('div', { class: 'hint', text: 'An https image, shown on the consent screen for verified apps.' })),
        h('div', { class: 'field' }, h('label', { for: 'oc-type', text: 'Type' }), type),
        h('div', { class: 'field' }, h('label', { for: 'oc-uris', text: 'Redirect URIs' }), uris, h('div', { class: 'hint', text: 'One per line, matched exactly. https, http://localhost for development, or an app scheme like com.example.app:/callback.' })),
        h('fieldset', { class: 'field' }, h('legend', { text: 'Scopes the app may ask for' }), boxes.map(function (x) { return x.el; })),
        h('div', { class: 'field' }, h('label', { for: 'oc-access', text: 'Access token lifetime (seconds)' }), access),
        h('div', { class: 'field' }, h('label', { for: 'oc-refresh', text: 'Refresh token lifetime (seconds)' }), refresh),
        verified ? h('label', { class: 'check', for: 'oc-verified' }, verified, h('span', { text: 'Reviewed: show it as verified' })) : null,
        err);
      const m = modal({ title: isNew ? 'Register an OAuth app' : c.name, body: form, wide: true,
        foot: [del, rotate, h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), saveBtn] });
      async function submit(e) {
        if (e) e.preventDefault();
        busy(saveBtn, async function () {
          const body = { name: name.value.trim(), logo_url: logo.value.trim(),
            redirect_uris: uris.value.split(/\s+/).map(function (x) { return x.trim(); }).filter(Boolean),
            scopes: boxes.filter(function (x) { return x.b.checked; }).map(function (x) { return x.s.name; }),
            access_ttl_s: parseInt(access.value, 10), refresh_ttl_s: parseInt(refresh.value, 10) };
          if (isNew) body.client_type = type.value;
          if (verified && verified.checked) body.verified = true;
          const out = await cp(ctx.orgId, path + '/clients' + (isNew ? '' : '/' + enc(c.client_id)), { method: isNew ? 'POST' : 'PATCH', body: body });
          m.close();
          if (out.client_secret) showSecret(out, 'App registered'); else toast(isNew ? 'App registered' : 'App saved');
          draw(await cp(ctx.orgId, path));
        }, err);
      }
      form.addEventListener('submit', submit);
      saveBtn.addEventListener('click', submit);
      if (rotate) rotate.addEventListener('click', async function () {
        const ok = await confirmBox({ title: 'Rotate the client secret?', message: 'The current secret stops working at once. Update your server with the new one.', confirmText: 'Rotate secret', danger: true });
        if (!ok) return;
        try { const out = await cp(ctx.orgId, path + '/clients/' + enc(c.client_id) + '/secret', { method: 'POST' }); m.close(); showSecret(out, 'New client secret'); }
        catch (e2) { if (!(e2 instanceof Halt)) toast(errText(e2), 'error'); }
      });
      if (del) del.addEventListener('click', async function () {
        const ok = await confirmBox({ title: 'Remove ' + c.name + '?', message: 'Its tokens stop working and every user\'s grant to it is revoked.', confirmText: 'Remove app', danger: true });
        if (!ok) return;
        try { await cp(ctx.orgId, path + '/clients/' + enc(c.client_id), { method: 'DELETE' }); m.close(); toast('App removed'); draw(await cp(ctx.orgId, path)); }
        catch (e2) { if (!(e2 instanceof Halt)) toast(errText(e2), 'error'); }
      });
    }
    function drawOrigins() {
      if (!originsHost.isConnected) return;
      const extra = h('textarea', { id: 'cors-origins', rows: '3', class: 'mono', placeholder: 'https://partner.example.org', spellcheck: 'false', autocapitalize: 'off' });
      extra.value = (v.cors_origins || []).join('\n');
      const pub = h('input', { type: 'checkbox', id: 'cors-public', checked: !!v.cors_public_read });
      const err = h('div', { class: 'form-error' });
      const saveBtn = h('button', { class: 'btn btn-primary btn-sm', type: 'submit', text: 'Save origins', 'data-busy': 'Saving…' });
      const form = h('form', { novalidate: true },
        h('div', { class: 'field' }, h('label', { for: 'cors-origins', text: 'Extra allowed origins' }), extra,
          h('div', { class: 'hint', text: 'Your site URL and redirect allow-list are always allowed. Add other origins here, one per line (scheme, host and port must match exactly).' })),
        h('label', { class: 'check', for: 'cors-public' }, pub, h('span', { text: 'Allow any origin for public reads' })),
        h('p', { class: 'small muted mt-s mb', text: 'Only GET requests to the REST API and public storage files, made with the anon key and no user token, get Access-Control-Allow-Origin: *. Never the service_role key, never writes. Leave it off unless the data is meant to be public.' }),
        err, saveBtn);
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        busy(saveBtn, async function () {
          const list = extra.value.split(/[\s,]+/).map(function (x) { return x.trim(); }).filter(Boolean);
          draw(await cp(ctx.orgId, path, { method: 'PATCH', body: { cors_origins: list, cors_public_read: pub.checked } }));
          toast('Allowed origins saved');
        }, err);
      });
      mount(originsHost,
        h('h2', { text: 'Allowed origins' }),
        h('p', { class: 'small muted', text: 'Browsers on these origins may call your project\'s API (CORS). Requests use the apikey and Authorization headers, never cookies. The SQL endpoint (/pg) is never open to browsers.' }),
        h('div', { class: 'prov-badges mb' }, (v.cors_allowed || []).length ? v.cors_allowed.map(function (o) { return h('span', { class: 'badge plain mono', text: o }); }) : h('span', { class: 'small muted', text: 'None yet: set a site URL above.' })),
        form);
    }
  }

  // ---------------------------------------------------------------- authentication: sign-in providers
  // Built-in providers (with setup help from the server), custom OAuth 2.0 / OIDC providers, and the
  // implicit-flow switch. Client secrets are write-only: the server only says whether one is set.
  async function providersCard(ctx, host) {
    const path = '/strata/v1/projects/' + enc(ctx.pid) + '/auth/providers';
    let v;
    try { v = await cp(ctx.orgId, path); }
    catch (e) { if (e instanceof Halt) throw e; if (host.isConnected) mount(host, h('h2', { text: 'Sign-in providers' }), errorBox(e)); return; }
    if (!host.isConnected) return;
    draw(v);

    function callbackField(id) {
      return h('div', { class: 'field' }, h('label', { for: id, text: 'Callback URL' }),
        h('div', { class: 'copy-line' }, h('input', { type: 'text', id: id, class: 'mono', readOnly: true, value: v.callback_url, spellcheck: 'false' }), copyBtn(v.callback_url, 'Callback URL')),
        h('div', { class: 'hint', text: 'Paste this where the provider asks for the redirect (or callback) URL.' }));
    }
    function draw(nv) {
      v = nv;
      const lim = v.custom_limit || {};
      const full = lim.limit != null && lim.used >= lim.limit;
      const implicit = h('input', { type: 'checkbox', id: 'prov-implicit', checked: !!v.allow_implicit_flow });
      implicit.addEventListener('change', async function () {
        try { draw(await cp(ctx.orgId, path, { method: 'PATCH', body: { allow_implicit_flow: implicit.checked } })); toast('Saved'); }
        catch (e) { if (e instanceof Halt) return; implicit.checked = !implicit.checked; toast(errText(e), 'error'); }
      });
      mount(host,
        h('h2', { text: 'Sign-in providers' }),
        h('p', { class: 'small muted', text: 'Let your users sign in with an account they already have. Create an app at the provider, paste the Callback URL there, then enter its client ID and secret here. Your app sends users to /auth/v1/authorize?provider=… (see the API docs).' }),
        callbackField('prov-callback'),
        h('div', { class: 'prov-list', role: 'list', 'aria-label': 'Built-in providers' }, v.providers.map(function (p) { return row(p, false); })),
        h('h3', { class: 'mt', text: 'Custom providers' }),
        h('p', { class: 'small muted', text: 'Any OAuth 2.0 or OpenID Connect provider. ' + (lim.limit != null ? lim.used + ' of ' + lim.limit + ' used on the ' + lim.plan + ' plan' + (full ? ': upgrade to Pro for more.' : '.') : 'Unlimited on your plan.') }),
        v.custom.length ? h('div', { class: 'prov-list', role: 'list', 'aria-label': 'Custom providers' }, v.custom.map(function (p) { return row(p, true); })) : null,
        h('button', { class: 'btn btn-sm', type: 'button', id: 'prov-add-custom', disabled: full, onclick: function () { editor(null, true); } }, icon('plus'), h('span', { text: 'Add a custom provider' })),
        h('label', { class: 'check mt', for: 'prov-implicit' }, implicit, h('span', { text: 'Allow the implicit flow' })),
        h('p', { class: 'small muted mt-s', text: 'Off: apps get a one-time code they exchange with their PKCE verifier (recommended). On: apps that ask without a code_challenge get tokens in the URL fragment.' }));
    }
    function row(p, custom) {
      const status = p.enabled ? h('span', { class: 'badge ok', text: 'On' }) : p.configured ? h('span', { class: 'badge', text: 'Off' }) : h('span', { class: 'badge plain', text: 'Not set up' });
      return h('div', { class: 'prov-row', role: 'listitem' },
        h('div', { class: 'prov-name' }, h('strong', { text: p.name }), h('span', { class: 'small muted mono', text: p.provider })),
        status,
        h('button', { class: 'btn btn-sm', type: 'button', 'aria-label': (p.configured ? 'Edit ' : 'Set up ') + p.name, text: p.configured ? 'Edit' : 'Set up', onclick: function () { editor(p, custom); } }));
    }
    function input(f, id, cur) {
      if (f.kind === 'bool') return h('input', { type: 'checkbox', id: id, checked: cur == null ? !!f.default : !!cur });
      if (f.kind === 'select') return h('select', { id: id }, f.options.map(function (o) { return h('option', { value: o[0], text: o[1], selected: (cur == null ? f.default : cur) === o[0] }); }));
      return h('input', { type: 'text', id: id, inputmode: f.kind === 'url' ? 'url' : null, value: cur == null ? '' : String(cur), placeholder: f.placeholder || '', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off' });
    }
    function fieldEl(f, id, el) {
      if (f.kind === 'bool') return h('div', { class: 'field' }, h('label', { class: 'check', for: id }, el, h('span', { text: f.label })), f.help ? h('div', { class: 'hint', text: f.help }) : null);
      return h('div', { class: 'field' }, h('label', { for: id, text: f.label + (f.required ? '' : ' (optional)') }), el, f.help ? h('div', { class: 'hint', text: f.help }) : null);
    }
    function editor(p, custom) {
      const isNew = !p;
      const spec = custom ? { fields: v.custom_catalog.fields, steps: v.custom_catalog.steps, client_id_label: 'Client ID', secret_label: 'Client secret', secret_help: '' } : p;
      const cfg = (p && p.config) || {};
      const err = h('div', { class: 'form-error' });
      const slug = custom && isNew ? h('input', { type: 'text', id: 'pe-slug', placeholder: 'acme', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off' }) : null;
      const enabled = h('input', { type: 'checkbox', id: 'pe-enabled', checked: p ? (p.enabled || !p.configured) : true });
      const cid = h('input', { type: 'text', id: 'pe-client-id', value: (p && p.client_id) || '', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off' });
      const secretProps = { id: 'pe-secret', autocomplete: 'new-password', spellcheck: 'false', autocapitalize: 'off', placeholder: p && p.secret_set ? 'Saved. Leave blank to keep it.' : '' };
      const secret = spec.secret_multiline ? h('textarea', Object.assign({ rows: '4', class: 'mono' }, secretProps)) : h('input', Object.assign({ type: 'password' }, secretProps));
      const inputs = {};
      const fieldEls = spec.fields.map(function (f) { inputs[f.name] = input(f, 'pe-f-' + f.name, cfg[f.name]); return { f: f, el: fieldEl(f, 'pe-f-' + f.name, inputs[f.name]) }; });
      const advanced = function (n) { return custom && /^map_|^token_auth$|^pkce$|^scopes$/.test(n); };
      function sync() { // custom: show the URLs that apply to the chosen type
        if (!custom) return;
        const t = inputs.type.value;
        fieldEls.forEach(function (x) {
          const n = x.f.name;
          x.el.hidden = (t === 'oidc' && /^(authorization|token|userinfo)_url$/.test(n)) || (t === 'oauth2' && n === 'issuer');
        });
      }
      if (custom) inputs.type.addEventListener('change', sync);
      const main = fieldEls.filter(function (x) { return !advanced(x.f.name); }).map(function (x) { return x.el; });
      const adv = custom ? h('details', { class: 'prov-adv' }, h('summary', { text: 'Scopes, PKCE and attribute mapping' }),
        fieldEls.filter(function (x) { return advanced(x.f.name); }).map(function (x) { return x.el; })) : null;
      sync();
      const save = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Save', 'data-busy': 'Saving…' });
      const remove = p && (p.configured || custom) ? h('button', { class: 'btn btn-ghost danger-text', type: 'button', text: 'Remove' }) : null;
      const form = h('form', { novalidate: true, class: 'stack' },
        h('div', { class: 'notice' }, h('strong', { text: custom ? 'Register Strata with your provider' : 'Where to create the app' }),
          custom ? null : h('p', { class: 'small', text: p.console }), h('p', { class: 'small', text: spec.steps })),
        callbackField('pe-callback'),
        slug ? h('div', { class: 'field' }, h('label', { for: 'pe-slug', text: 'Identifier' }), slug, h('div', { class: 'hint', text: 'Lowercase letters, digits and dashes. Your app signs in with provider=custom:<identifier>.' })) : null,
        h('label', { class: 'check', for: 'pe-enabled' }, enabled, h('span', { text: 'Enabled' })),
        h('div', { class: 'field' }, h('label', { for: 'pe-client-id', text: spec.client_id_label || 'Client ID' }), cid),
        h('div', { class: 'field' }, h('label', { for: 'pe-secret', text: spec.secret_label || 'Client secret' }), secret,
          h('div', { class: 'hint', text: (spec.secret_help ? spec.secret_help + ' ' : '') + 'Stored encrypted and never shown again.' })),
        main, adv, err);
      const m = modal({ title: (custom ? (isNew ? 'Add a custom provider' : p.name) : p.name) + (custom && isNew ? '' : ' sign-in'), body: form, wide: true,
        foot: [remove, h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), save] });
      async function submit(e) {
        if (e) e.preventDefault();
        busy(save, async function () {
          let name = p ? p.provider : '';
          if (slug) {
            const s = slug.value.trim().toLowerCase();
            if (!/^[a-z0-9][a-z0-9-]{0,39}$/.test(s)) throw new ApiError(422, { error: { message: 'Choose an identifier: lowercase letters, digits and dashes' } });
            name = 'custom:' + s;
          }
          const config = {};
          spec.fields.forEach(function (f) { const el = inputs[f.name]; config[f.name] = f.kind === 'bool' ? el.checked : el.value.trim(); });
          const body = { enabled: enabled.checked, client_id: cid.value.trim(), config: config };
          if (secret.value.trim()) body.client_secret = secret.value;
          const out = await cp(ctx.orgId, path + '/' + enc(name), { method: 'PUT', body: body });
          secret.value = '';
          m.close(); toast((p ? p.name : config.name || 'Provider') + ' saved'); draw(out);
        }, err);
      }
      form.addEventListener('submit', submit);
      save.addEventListener('click', submit);
      if (remove) remove.addEventListener('click', async function () {
        const ok = await confirmBox({ title: 'Remove ' + p.name + '?', danger: true, confirmText: 'Remove', message: 'Users can no longer sign in with it, and its client secret is deleted. Users who signed in with it keep their accounts.' });
        if (!ok) return;
        try { draw(await cp(ctx.orgId, path + '/' + enc(p.provider), { method: 'DELETE' })); m.close(); toast(p.name + ' removed'); }
        catch (e2) { if (!(e2 instanceof Halt)) mount(err, errorBox(e2)); }
      });
    }
  }

  // ---------------------------------------------------------------- tab: storage
  TAB_FN.functions = async function (ctx, el, my) {
    const m = FNS();
    if (!m) { mount(el, errorBox({ message: "The Functions page didn't load", next_step: 'Reload the page.' })); return; }
    await m.render(ctx, el, my);
  };

  TAB_FN.cache = async function (ctx, el, my) {
    const m = CACHEX();
    if (!m) { mount(el, errorBox({ message: "The Cache page didn't load", next_step: 'Reload the page.' })); return; }
    await m.render(ctx, el, my);
  };

  TAB_FN.storage = async function (ctx, el) {
    const api = await projectApi(ctx);
    let buckets = [], current = null;
    const bucketList = h('div', { class: 'table-list' }, loading());
    const main = h('div', { class: 'table-main' });
    mount(el, h('div', { class: 'split-pane' },
      h('div', { class: 'pane-left' }, h('div', { class: 'pane-title' }, h('span', { text: 'Buckets' }), h('button', { class: 'btn btn-ghost btn-xs', type: 'button', 'aria-label': 'Refresh buckets', title: 'Refresh buckets', onclick: function () { loadBuckets(current && current.name); } }, icon('refresh'))),
        h('button', { class: 'btn btn-primary btn-sm btn-block', type: 'button', onclick: newBucket }, icon('plus'), h('span', { text: 'New bucket' })), bucketList),
      main));

    async function loadBuckets(select) {
      mount(bucketList, loading());
      try { buckets = (await dp(ctx, '/storage/v1/bucket')) || []; }
      catch (e) { if (e instanceof Halt) throw e; mount(bucketList, errorBox(e)); return; }
      if (!el.isConnected) return;
      buckets.sort(function (a, b) { return String(a.name).localeCompare(String(b.name)); });
      const want = select || (current && current.name) || session.get('strata.bucket.' + ctx.pid);
      current = buckets.find(function (b) { return b.name === want; }) || buckets[0] || null;
      drawBuckets();
      if (current) openBucket(current); else mount(main, h('div', { class: 'empty' }, h('div', { class: 'big-icon' }, icon('folder')), h('h2', { text: 'Create a bucket' }),
        h('p', { class: 'muted', text: 'Buckets hold files. Private buckets need an API key to read; public buckets serve files to anyone with the link.' }),
        h('button', { class: 'btn btn-primary', type: 'button', onclick: newBucket }, icon('plus'), h('span', { text: 'New bucket' }))));
    }
    function drawBuckets() {
      if (!buckets.length) { mount(bucketList, h('p', { class: 'muted small pad', text: 'No buckets yet.' })); return; }
      mount(bucketList, buckets.map(function (b) {
        return h('button', { type: 'button', class: 'table-item' + (current && current.name === b.name ? ' active' : ''), title: b.name, onclick: function () { current = b; drawBuckets(); openBucket(b); } },
          icon('folder'), h('span', { class: 'grow ellipsis', text: b.name }), b.public ? h('span', { class: 'badge plain accent tiny', text: 'Public' }) : h('span', { class: 'rls on', title: 'Private' }, icon('lock')));
      }));
    }
    function newBucket() {
      const name = h('input', { type: 'text', id: 'nb-name', placeholder: 'avatars', autocomplete: 'off', spellcheck: 'false', autofocus: true });
      const pub = h('input', { type: 'checkbox' });
      const err = h('div', { class: 'form-error' });
      const save = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Create bucket', 'data-busy': 'Creating…' });
      const form = h('form', { novalidate: true },
        h('div', { class: 'field' }, h('label', { for: 'nb-name', text: 'Bucket name' }), name, h('div', { class: 'hint', text: 'Lowercase letters, digits, - and _ (up to 63 characters).' })),
        h('div', { class: 'field' }, h('label', { class: 'check' }, pub, h('span', { text: 'Public bucket' })),
          h('div', { class: 'hint', text: 'Anyone with a file\'s link can download it without a key. Uploads and deletes still need a key. Use this for images and other assets you would put on a website.' })),
        err);
      const m = modal({ title: 'Create a bucket', body: form, foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), save] });
      function submit(e) {
        if (e) e.preventDefault();
        const n = name.value.trim();
        if (!/^[a-z0-9][a-z0-9_-]{0,62}$/.test(n)) { mount(err, errorBox({ message: 'Use 1-63 lowercase letters, digits, - and _, starting with a letter or digit' })); return; }
        busy(save, async function () {
          await dp(ctx, '/storage/v1/bucket', { method: 'POST', body: { name: n, public: pub.checked } });
          m.close(); toast('Bucket ' + n + ' created'); loadBuckets(n);
        }, err);
      }
      form.addEventListener('submit', submit); save.addEventListener('click', submit);
    }

    function openBucket(b) {
      session.set('strata.bucket.' + ctx.pid, b.name);
      const files = h('div', null, loading('Loading files…'));
      const meta = h('span', { text: (b.objects || 0) + ' files · ' + fmtBytes(b.size) });
      const fileInput = h('input', { type: 'file', multiple: true, class: 'sr-only', id: 'up-' + b.name });
      const folder = h('input', { type: 'text', placeholder: 'Folder (optional), e.g. avatars/2026', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Folder' });
      const overwrite = h('input', { type: 'checkbox' });
      const uploadBtn = h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: function () { fileInput.click(); } }, icon('upload'), h('span', { text: 'Upload files' }));
      const progress = h('div', { class: 'upload-progress' });
      fileInput.addEventListener('change', function () { upload(Array.prototype.slice.call(fileInput.files)); fileInput.value = ''; });
      const drop = h('div', { class: 'dropzone' },
        h('div', { class: 'row' }, uploadBtn, fileInput, folder, h('label', { class: 'check small' }, overwrite, h('span', { text: 'Overwrite existing' }))),
        h('div', { class: 'small muted', text: 'Or drag and drop files here.' }), progress);
      ['dragenter', 'dragover'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add('over'); }); });
      ['dragleave', 'drop'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove('over'); }); });
      drop.addEventListener('drop', function (e) { if (e.dataTransfer && e.dataTransfer.files.length) upload(Array.prototype.slice.call(e.dataTransfer.files)); });

      mount(main,
        h('div', { class: 'table-head' },
          h('div', { class: 'grow' }, h('h2', { class: 'ellipsis', text: b.name }),
            h('div', { class: 'row small muted' }, b.public ? h('span', { class: 'badge accent', text: 'Public' }) : h('span', { class: 'badge', text: 'Private' }),
              meta, h('span', { text: 'Created ' + fmtDate(b.created_at) }))),
          h('div', { class: 'row' },
            h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { loadFiles(); } }, icon('refresh'), h('span', { text: 'Refresh' })),
            h('button', { class: 'btn btn-sm danger-text', type: 'button', onclick: function (ev) { delBucket(ev.currentTarget); } }, icon('trash'), h('span', { text: 'Delete bucket' })))),
        drop, files);

      async function loadFiles() {
        mount(files, loading('Loading files…'));
        let items;
        try { items = (await dp(ctx, '/storage/v1/object/list/' + enc(b.name), { method: 'POST', body: { prefix: '', limit: 1000, recursive: true } })) || []; }
        catch (e) { if (e instanceof Halt) throw e; mount(files, errorBox(e)); return; }
        if (!files.isConnected) return;
        b.objects = items.length;
        b.size = items.reduce(function (n, f) { return n + (Number(f.size) || 0); }, 0);
        meta.textContent = b.objects + (b.objects === 1 ? ' file · ' : ' files · ') + fmtBytes(b.size);
        if (!items.length) { mount(files, h('div', { class: 'empty small-empty' }, h('p', { class: 'muted', text: 'This bucket is empty. Upload a file to get started.' }))); return; }
        mount(files, h('div', { class: 'grid-wrap' }, h('table', { class: 'grid' },
          h('thead', null, h('tr', null, h('th', { text: 'Name' }), h('th', { text: 'Size' }), h('th', { text: 'Type' }), h('th', { text: 'Updated' }), h('th', { class: 'actions-col' }, h('span', { class: 'sr-only', text: 'Actions' })))),
          h('tbody', null, items.map(function (f) {
            const pubUrl = api.url + '/storage/v1/object/public/' + encPath(b.name) + '/' + encPath(f.name);
            return h('tr', null,
              h('td', null, h('span', { class: 'cell file-name' }, icon('file'), h('span', { text: f.name }))),
              h('td', null, h('span', { class: 'cell nowrap', text: fmtBytes(f.size) })),
              h('td', null, h('span', { class: 'cell muted', text: f.content_type || '—' })),
              h('td', { title: fmtDate(f.updated_at, true) }, h('span', { class: 'cell nowrap', text: fmtAgo(f.updated_at) })),
              h('td', { class: 'actions-col' }, h('div', { class: 'row-actions' },
                h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Download', 'aria-label': 'Download ' + f.name, onclick: function (ev) { download(f, ev.currentTarget); } }, icon('download')),
                b.public ? h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Copy public URL', 'aria-label': 'Copy public URL', onclick: function () { copyText(pubUrl, 'Public URL'); } }, icon('link')) : null,
                h('button', { class: 'btn btn-ghost btn-xs danger-text', type: 'button', title: 'Delete file', 'aria-label': 'Delete ' + f.name, onclick: function () { delFile(f); } }, icon('trash')))));
          })))));
      }
      async function upload(list) {
        if (!list.length) return;
        let prefix = folder.value.trim().replace(/^\/+|\/+$/g, '');
        if (prefix && /(^|\/)\.\.?(\/|$)/.test(prefix)) { toast('Folder names can\'t contain . or .. segments', 'error'); return; }
        let ok = 0;
        uploadBtn.disabled = true;
        for (let i = 0; i < list.length; i++) {
          const f = list[i];
          const path = (prefix ? prefix + '/' : '') + f.name;
          mount(progress, h('span', { class: 'spinner' }), h('span', { class: 'small', text: ' Uploading ' + f.name + ' (' + (i + 1) + ' of ' + list.length + ')…' }));
          try {
            const headers = { 'Content-Type': f.type || 'application/octet-stream' };
            if (overwrite.checked) headers['x-upsert'] = 'true';
            await dp(ctx, '/storage/v1/object/' + enc(b.name) + '/' + encPath(path), { method: 'POST', body: f, headers: headers });
            ok++;
          } catch (e) {
            if (e instanceof Halt) return;
            toast(f.name + ': ' + errText(e) + (e.status === 409 ? '. Tick "Overwrite existing" to replace it.' : ''), 'error');
          }
        }
        uploadBtn.disabled = false;
        progress.replaceChildren();
        if (ok) toast(ok === 1 ? 'File uploaded' : ok + ' files uploaded');
        loadFiles();
      }
      async function download(f, btn) {
        busy(btn, async function () {
          const res = await dp(ctx, '/storage/v1/object/' + enc(b.name) + '/' + encPath(f.name), { raw: true });
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const a = h('a', { href: url, download: f.name.split('/').pop() || 'download' });
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(function () { URL.revokeObjectURL(url); }, 30000);
        });
      }
      async function delFile(f) {
        const ok = await confirmBox({ title: 'Delete this file?', message: h('p', null, h('strong', { text: f.name }), ' will be permanently deleted from ', h('strong', { text: b.name }), '.'), confirmText: 'Delete file', danger: true });
        if (!ok) return;
        try { await dp(ctx, '/storage/v1/object/' + enc(b.name) + '/' + encPath(f.name), { method: 'DELETE' }); toast('File deleted'); loadFiles(); }
        catch (e) { if (!(e instanceof Halt)) toast(errText(e), 'error'); }
      }
      async function delBucket(btn) {
        const ok = await confirmBox({ title: 'Delete bucket ' + b.name + '?', message: 'Only empty buckets can be deleted. Delete its files first if it still has any.', confirmText: 'Delete bucket', danger: true });
        if (!ok) return;
        busy(btn, async function () {
          try { await dp(ctx, '/storage/v1/bucket/' + enc(b.name), { method: 'DELETE' }); }
          catch (e) {
            if (e.status === 409) throw new ApiError(409, { error: { message: 'This bucket still has files', next_step: 'Delete its files first, then delete the bucket.' } });
            throw e;
          }
          toast('Bucket deleted'); current = null; session.del('strata.bucket.' + ctx.pid); loadBuckets();
        });
      }
      loadFiles();
    }
    loadBuckets();
  };

  // ---------------------------------------------------------------- tab: API docs
  function sampleValue(c) {
    const t = String(c.type).toLowerCase();
    const n = c.name.toLowerCase();
    if (typeKind(t) === 'bool') return true;
    if (typeKind(t) === 'json') return { key: 'value' };
    if (typeKind(t) === 'num') return 1;
    if (t === 'uuid') return '00000000-0000-0000-0000-000000000000';
    if (t.indexOf('timestamp') === 0) return '2026-01-01T12:00:00Z';
    if (t === 'date') return '2026-01-01';
    if (n.indexOf('email') >= 0) return 'someone@example.com';
    if (n === 'name' || n === 'title') return 'Example ' + n;
    return 'example';
  }
  function isAuto(c) { return !!c.identity || !!c.default; }

  TAB_FN.docs = async function (ctx, el) {
    mount(el, loading('Generating docs from your tables…'));
    const api = await projectApi(ctx);
    let tables = [];
    try { tables = ((await dp(ctx, '/pg/v1/tables')) || {}).tables || []; }
    catch (e) { if (e instanceof Halt) throw e; tables = null; var tablesErr = e; }
    if (!el.isConnected) return;
    const U = api.url, K = api.anon_key;
    const curlH = '  -H "apikey: ' + K + '"';
    const jsHead = "const STRATA_URL = '" + U + "';\nconst STRATA_ANON_KEY = '" + K + "';\n";
    const toc = h('nav', { class: 'docs-toc', 'aria-label': 'On this page' });
    const sections = [];
    function section(id, title, kids) {
      sections.push([id, title]);
      return h('section', { class: 'docs-section', id: 'doc-' + id }, h('h2', { text: title }), kids);
    }
    function example(title, desc, curl, js) {
      return h('div', { class: 'doc-example' }, h('h4', { text: title }), desc ? h('p', { class: 'small muted', text: desc }) : null, codeTabs([['curl', curl], ['JavaScript', js]]));
    }

    const intro = section('intro', 'Introduction', [
      h('p', null, 'Every table in the ', h('code', { text: 'public' }), ' schema of this project has a REST endpoint. These examples are generated from your tables and use your real project URL and anon key.'),
      h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Project URL' }), h('div', { class: 'kv-v' }, h('code', { text: U }), copyBtn(U, 'Project URL', 'btn-xs'))),
      h('h3', { class: 'mt', text: 'API keys' }),
      h('ul', { class: 'small doc-list' },
        h('li', null, h('strong', { text: 'anon key' }), ': public. Put it in your web or mobile app. Every request runs as the ', h('code', { text: 'anon' }), ' role (or as ', h('code', { text: 'authenticated' }), ' when a signed-in user\'s access token is also sent), so row-level security decides what it can see.'),
        h('li', null, h('strong', { text: 'service_role key' }), ': secret. It bypasses row-level security entirely. Use it only on your own servers, never in a browser. Find it on the ', h('a', { href: ctx.base, text: 'Overview' }), ' page.')),
      h('p', { class: 'small' }, 'Send the key in the ', h('code', { text: 'apikey' }), ' header on every request. For a signed-in user, also send ', h('code', { text: 'Authorization: Bearer <access_token>' }), '.'),
      h('h3', { class: 'mt', text: 'Row-level security' }),
      h('p', { class: 'small' }, 'Tables created in this project are readable and writable by the anon key until you enable row-level security (RLS). With RLS on, a request only reaches the rows a policy allows. Inside a policy, ', h('code', { text: 'auth.uid()' }), ' is the signed-in user\'s ID:'),
      codeBlock("alter table public.todos enable row level security;\ncreate policy \"own rows\" on public.todos for all\n  using (user_id = auth.uid()) with check (user_id = auth.uid());", 'Policy SQL'),
      h('h3', { class: 'mt', text: 'Filters' }),
      h('p', { class: 'small' }, 'Filter with query parameters of the form ', h('code', { text: 'column=operator.value' }), '. Operators: ',
        ['eq', 'neq', 'gt', 'gte', 'lt', 'lte', 'like', 'ilike', 'is', 'in'].map(function (o, i) { return [i ? ', ' : '', h('code', { text: o })]; }),
        '. For example ', h('code', { text: '?status=eq.open&created_at=gte.2026-01-01' }), ', ', h('code', { text: '?id=in.(1,2,3)' }), ' or ', h('code', { text: '?deleted_at=is.null' }), '. Sort with ', h('code', { text: 'order=column.desc' }), ' and page with ', h('code', { text: 'limit' }), ' and ', h('code', { text: 'offset' }), '. Send ', h('code', { text: 'Prefer: count=exact' }), ' to get the total in the ', h('code', { text: 'Content-Range' }), ' header.')
    ]);

    const tableSecs = [];
    if (tables === null) {
      tableSecs.push(section('tables', 'Tables', [errorBox(tablesErr, "We couldn't read your tables")]));
    } else if (!tables.length) {
      tableSecs.push(section('tables', 'Tables', [h('p', { class: 'muted' }, 'You have no tables yet. Create one in the ', h('a', { href: ctx.base + '/tables', text: 'Table editor' }), ' and its API appears here.')]));
    } else {
      tables.slice().sort(function (a, b) { return a.name.localeCompare(b.name); }).forEach(function (t) {
        const path = '/rest/v1/' + enc(t.name);
        const pk = t.columns.find(function (c) { return c.primary_key; }) || t.columns[0];
        const sample = {};
        t.columns.filter(function (c) { return !isAuto(c); }).forEach(function (c) { sample[c.name] = sampleValue(c); });
        if (!Object.keys(sample).length && t.columns[0]) sample[t.columns[t.columns.length - 1].name] = sampleValue(t.columns[t.columns.length - 1]);
        const upd = {};
        const updCol = t.columns.find(function (c) { return !c.primary_key && !isAuto(c); }) || t.columns.find(function (c) { return !c.primary_key; });
        if (updCol) upd[updCol.name] = sampleValue(updCol);
        const json = JSON.stringify(sample, null, 2);
        const updJson = JSON.stringify(upd);
        const pkParam = pk ? enc(pk.name) + '=eq.1' : 'id=eq.1';
        const pkJs = pk ? pk.name : 'id';
        const colsTable = h('div', { class: 'grid-wrap' }, h('table', { class: 'grid compact' },
          h('thead', null, h('tr', null, h('th', { text: 'Column' }), h('th', { text: 'Type' }), h('th', { text: 'Required' }), h('th', { text: 'Default' }))),
          h('tbody', null, t.columns.map(function (c) {
            return h('tr', null, h('td', null, h('span', { class: 'cell mono' }, c.primary_key ? icon('key', 'pk') : null, h('span', { text: c.name }))), h('td', null, h('span', { class: 'cell mono muted', text: shortType(c.type) })),
              h('td', null, h('span', { class: 'cell', text: !c.nullable && !isAuto(c) ? 'Yes' : 'No' })), h('td', null, h('span', { class: 'cell mono small', text: c.identity ? 'identity' : (c.default || '—') })));
          }))));
        tableSecs.push(section('t-' + t.name, t.name, [
          h('div', { class: 'row small' }, h('code', { text: 'GET POST PATCH DELETE ' + path }),
            t.rls_enabled ? h('span', { class: 'badge ok', text: 'RLS on' }) : h('span', { class: 'badge warn', text: 'RLS off: open to the anon key' })),
          colsTable,
          example('Read rows', 'Select columns, filter, sort and paginate.',
            'curl "' + U + path + '?select=*&order=' + enc(pkJs) + '.asc&limit=10" \\\n' + curlH,
            jsHead + "\nconst res = await fetch(`${STRATA_URL}" + path + "?select=*&order=" + enc(pkJs) + ".asc&limit=10`, {\n  headers: { apikey: STRATA_ANON_KEY },\n});\nconst rows = await res.json();"),
          example('Insert rows', 'Send one object or an array. Prefer: return=representation returns the new rows.',
            'curl -X POST "' + U + path + '" \\\n' + curlH + ' \\\n  -H "Content-Type: application/json" \\\n  -H "Prefer: return=representation" \\\n  -d ' + shq(JSON.stringify(sample)),
            jsHead + "\nconst res = await fetch(`${STRATA_URL}" + path + "`, {\n  method: 'POST',\n  headers: {\n    apikey: STRATA_ANON_KEY,\n    'Content-Type': 'application/json',\n    Prefer: 'return=representation',\n  },\n  body: JSON.stringify(" + json.replace(/\n/g, '\n  ') + "),\n});\nconst [row] = await res.json();"),
          example('Update rows', 'A filter is required, so you never update a whole table by accident.',
            'curl -X PATCH "' + U + path + '?' + pkParam + '" \\\n' + curlH + ' \\\n  -H "Content-Type: application/json" \\\n  -d ' + shq(updJson),
            jsHead + "\nawait fetch(`${STRATA_URL}" + path + "?" + pkParam + "`, {\n  method: 'PATCH',\n  headers: { apikey: STRATA_ANON_KEY, 'Content-Type': 'application/json' },\n  body: JSON.stringify(" + updJson + "),\n});"),
          example('Delete rows', 'A filter is required here too.',
            'curl -X DELETE "' + U + path + '?' + pkParam + '" \\\n' + curlH,
            jsHead + "\nawait fetch(`${STRATA_URL}" + path + "?" + pkParam + "`, {\n  method: 'DELETE',\n  headers: { apikey: STRATA_ANON_KEY },\n});")
        ]));
      });
    }

    const authSec = section('auth', 'Authentication', [
      h('p', { class: 'small' }, 'Users sign up and sign in with email and password. Sign-in returns an ', h('code', { text: 'access_token' }), ' to send as ', h('code', { text: 'Authorization: Bearer' }), ' with the anon key, so requests run as that user and ', h('code', { text: 'auth.uid()' }), ' returns their ID.'),
      example('Sign up', 'Creates the user. With "Confirm email" on (Authentication page), the reply has no session: the user opens the emailed link first. Pass ?redirect_to= an allowed origin to send them back to your app.',
        'curl -X POST "' + U + '/auth/v1/signup" \\\n' + curlH + ' \\\n  -H "Content-Type: application/json" \\\n  -d \'{"email": "someone@example.com", "password": "a-strong-password"}\'',
        jsHead + "\nconst res = await fetch(`${STRATA_URL}/auth/v1/signup`, {\n  method: 'POST',\n  headers: { apikey: STRATA_ANON_KEY, 'Content-Type': 'application/json' },\n  body: JSON.stringify({ email: 'someone@example.com', password: 'a-strong-password' }),\n});\nconst { access_token, refresh_token, user } = await res.json();"),
      example('Sign in', 'Exchange an email and password for an access token.',
        'curl -X POST "' + U + '/auth/v1/token?grant_type=password" \\\n' + curlH + ' \\\n  -H "Content-Type: application/json" \\\n  -d \'{"email": "someone@example.com", "password": "a-strong-password"}\'',
        jsHead + "\nconst res = await fetch(`${STRATA_URL}/auth/v1/token?grant_type=password`, {\n  method: 'POST',\n  headers: { apikey: STRATA_ANON_KEY, 'Content-Type': 'application/json' },\n  body: JSON.stringify({ email: 'someone@example.com', password: 'a-strong-password' }),\n});\nconst session = await res.json(); // { access_token, refresh_token, user, ... }"),
      example('Sign in with a provider (Google, GitHub, …)', 'Turn the provider on under Authentication → Sign-in providers. Send the user to /authorize with a PKCE challenge; they come back to redirect_to with ?code=, which you exchange with the verifier you kept.',
        '# 1. Open in the browser (CHALLENGE = base64url(sha256(VERIFIER))):\n# ' + U + '/auth/v1/authorize?provider=google&redirect_to=http://localhost:3000&code_challenge=$CHALLENGE&code_challenge_method=S256\n# 2. Exchange the ?code= you land with:\ncurl -X POST "' + U + '/auth/v1/token?grant_type=pkce" \\\n' + curlH + ' \\\n  -H "Content-Type: application/json" \\\n  -d \'{"auth_code": "\'$CODE\'", "code_verifier": "\'$VERIFIER\'"}\'',
        jsHead + "\n// Before: location.assign(`${STRATA_URL}/auth/v1/authorize?provider=google&redirect_to=${encodeURIComponent(location.origin + '/auth/callback')}&code_challenge=${challenge}&code_challenge_method=S256`)\n// On /auth/callback:\nconst code = new URLSearchParams(location.search).get('code');\nconst res = await fetch(`${STRATA_URL}/auth/v1/token?grant_type=pkce`, {\n  method: 'POST',\n  headers: { apikey: STRATA_ANON_KEY, 'Content-Type': 'application/json' },\n  body: JSON.stringify({ auth_code: code, code_verifier: sessionStorage.getItem('pkce_verifier') }),\n});\nconst session = await res.json();"),
      example('Magic link or one-time code', 'Emails a sign-in link and a 6-digit code (the same reply for every address). Verify the code the user types:',
        'curl -X POST "' + U + '/auth/v1/otp" \\\n' + curlH + ' \\\n  -H "Content-Type: application/json" \\\n  -d \'{"email": "someone@example.com"}\'\n\ncurl -X POST "' + U + '/auth/v1/verify" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"type": "email", "email": "someone@example.com", "token": "123456"}\'',
        jsHead + "\nawait fetch(`${STRATA_URL}/auth/v1/otp`, {\n  method: 'POST',\n  headers: { apikey: STRATA_ANON_KEY, 'Content-Type': 'application/json' },\n  body: JSON.stringify({ email: 'someone@example.com' }),\n});\nconst res = await fetch(`${STRATA_URL}/auth/v1/verify`, {\n  method: 'POST',\n  headers: { 'Content-Type': 'application/json' },\n  body: JSON.stringify({ type: 'email', email: 'someone@example.com', token: '123456' }),\n});\nconst session = await res.json();"),
      example('Get the signed-in user', null,
        'curl "' + U + '/auth/v1/user" \\\n' + curlH + ' \\\n  -H "Authorization: Bearer $ACCESS_TOKEN"',
        jsHead + "\nconst res = await fetch(`${STRATA_URL}/auth/v1/user`, {\n  headers: { apikey: STRATA_ANON_KEY, Authorization: `Bearer ${session.access_token}` },\n});\nconst user = await res.json();"),
      example('Sign out', 'Revokes the user\'s refresh tokens.',
        'curl -X POST "' + U + '/auth/v1/logout" \\\n' + curlH + ' \\\n  -H "Authorization: Bearer $ACCESS_TOKEN"',
        jsHead + "\nawait fetch(`${STRATA_URL}/auth/v1/logout`, {\n  method: 'POST',\n  headers: { apikey: STRATA_ANON_KEY, Authorization: `Bearer ${session.access_token}` },\n});")
    ]);

    const storageSec = section('storage', 'Storage', [
      h('p', { class: 'small' }, 'Files live in buckets. Create buckets in the ', h('a', { href: ctx.base + '/storage', text: 'Storage' }), ' tab. Replace ', h('code', { text: 'avatars' }), ' with your bucket name.'),
      example('Upload a file', 'Send the raw bytes with their Content-Type. Add x-upsert: true to overwrite.',
        'curl -X POST "' + U + '/storage/v1/object/avatars/me.png" \\\n' + curlH + ' \\\n  -H "Content-Type: image/png" \\\n  --data-binary @me.png',
        jsHead + "\n// file comes from an <input type=\"file\">\nawait fetch(`${STRATA_URL}/storage/v1/object/avatars/${encodeURIComponent(file.name)}`, {\n  method: 'POST',\n  headers: { apikey: STRATA_ANON_KEY, 'Content-Type': file.type },\n  body: file,\n});"),
      example('Download a file', 'Private buckets need a key.',
        'curl "' + U + '/storage/v1/object/avatars/me.png" \\\n' + curlH + ' \\\n  -o me.png',
        jsHead + "\nconst res = await fetch(`${STRATA_URL}/storage/v1/object/avatars/me.png`, {\n  headers: { apikey: STRATA_ANON_KEY },\n});\nconst blob = await res.blob();"),
      example('Public link', 'Files in a public bucket can be fetched by anyone, with no key.',
        'curl "' + U + '/storage/v1/object/public/avatars/me.png" -o me.png',
        "const url = '" + U + "/storage/v1/object/public/avatars/me.png';\ndocument.querySelector('img').src = url;"),
      example('List files', null,
        'curl -X POST "' + U + '/storage/v1/object/list/avatars" \\\n' + curlH + ' \\\n  -H "Content-Type: application/json" \\\n  -d \'{"prefix": "", "limit": 100}\'',
        jsHead + "\nconst res = await fetch(`${STRATA_URL}/storage/v1/object/list/avatars`, {\n  method: 'POST',\n  headers: { apikey: STRATA_ANON_KEY, 'Content-Type': 'application/json' },\n  body: JSON.stringify({ prefix: '', limit: 100 }),\n});\nconst files = await res.json();"),
      example('Delete a file', null,
        'curl -X DELETE "' + U + '/storage/v1/object/avatars/me.png" \\\n' + curlH,
        jsHead + "\nawait fetch(`${STRATA_URL}/storage/v1/object/avatars/me.png`, {\n  method: 'DELETE',\n  headers: { apikey: STRATA_ANON_KEY },\n});")
    ]);

    mount(toc, h('div', { class: 'toc-title', text: 'On this page' }), sections.map(function (s) {
      return h('a', { href: '#doc-' + s[0], class: s[0].indexOf('t-') === 0 ? 'toc-sub' : '', text: s[0].indexOf('t-') === 0 ? s[1] : s[1], onclick: function (e) {
        e.preventDefault(); const t = document.getElementById('doc-' + s[0]); if (t) t.scrollIntoView({ behavior: 'smooth', block: 'start' });
      } });
    }));
    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'API docs' }), h('p', { class: 'muted' }, 'Generated from this project\'s tables. The full platform reference lives at ', h('a', { href: '/docs', target: '_blank', rel: 'noopener', text: '/docs' }), '.'))),
      h('div', { class: 'docs-layout' }, toc, h('div', { class: 'docs-body' }, intro, tableSecs, authSec, storageSec)));
    if (location.hash === '#auth') { const t = document.getElementById('doc-auth'); if (t) t.scrollIntoView(); }
  };

  // ---------------------------------------------------------------- tab: AI agents (MCP)
  const AGENT_TOOLS = [
    ['list_tables', 'Tables in the public schema, with their columns, row-level security and policies.'],
    ['execute_sql', 'Run one read-only SQL statement (SELECT, EXPLAIN, SHOW) and get up to 200 rows.'],
    ['list_migrations', 'The migrations applied to this project, oldest first.'],
    ['get_advisors', 'Security and performance findings, such as tables without RLS, each with a suggested fix.'],
    ['get_logs', 'Recent API request, connection and operation logs, newest first.'],
    ['get_project_info', 'The project name, region, state, API URL and anon key.'],
    ['list_storage_buckets', 'Storage buckets, whether each is public, and how many files it holds.'],
    ['generate_typescript_types', 'TypeScript types for your tables, for a typed client.'],
    ['apply_migration', 'Apply a schema or data change in one transaction, recorded as a named migration.', true]
  ];
  const AGENT_STATE = { active: ['ok', 'Active'], revoked: ['danger', 'Revoked'], expired: ['warn', 'Expired'] };
  function accessBadge(mode) {
    return mode === 'read_write' ? h('span', { class: 'badge plain warn', text: 'Read-write' }) : h('span', { class: 'badge plain info', text: 'Read-only' });
  }
  function agentSnippets(name, url, token) {
    const server = 'strata-' + (slugify(name) || 'project');
    const json = JSON.stringify({ mcpServers: { [server]: { type: 'http', url: url, headers: { Authorization: 'Bearer ' + token } } } }, null, 2);
    return [
      ['Claude Code', 'claude mcp add --transport http ' + server + ' ' + url + ' --header "Authorization: Bearer ' + token + '"'],
      ['Claude Desktop / Cursor', json],
      ['curl', 'curl -s ' + url + ' \\\n  -H "Authorization: Bearer ' + token + '" \\\n  -H \'Content-Type: application/json\' \\\n  -d \'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\'']
    ];
  }
  function snippetTabs(pairs) {
    const bar = h('div', { class: 'seg', role: 'tablist' });
    const pane = h('div');
    function show(i) {
      Array.prototype.forEach.call(bar.children, function (b, j) { b.classList.toggle('active', i === j); b.setAttribute('aria-selected', i === j ? 'true' : 'false'); });
      mount(pane, codeBlock(pairs[i][1], pairs[i][0] + ' config'));
    }
    pairs.forEach(function (p, i) { bar.appendChild(h('button', { type: 'button', role: 'tab', text: p[0], onclick: function () { show(i); } })); });
    show(0);
    return h('div', { class: 'code-tabs' }, h('div', { class: 'seg-scroll' }, bar), pane);
  }

  TAB_FN.agents = async function (ctx, el) {
    const path = '/strata/v1/projects/' + enc(ctx.pid) + '/agents';
    const listHost = h('div', null, loading('Loading agent tokens…'));
    const revealHost = h('div');
    const err = h('div', { class: 'form-error' });
    const name = h('input', { type: 'text', id: 'ag-name', maxlength: '80', autocomplete: 'off', placeholder: 'e.g. Claude Code on my laptop' });
    const modeOpt = function (value, title, desc, checked) {
      return h('label', { class: 'choice' }, h('input', { type: 'radio', name: 'ag-mode', value: value, checked: checked }),
        h('span', null, h('span', { class: 'choice-title', text: title }), h('span', { class: 'choice-desc', text: desc })));
    };
    const modes = h('div', { class: 'choices', role: 'radiogroup', 'aria-label': 'Access' },
      modeOpt('read_only', 'Read-only', 'Inspect the schema, run read-only SQL, read logs and advisors, generate TypeScript types.', true),
      modeOpt('read_write', 'Read-write', 'Everything above, and apply recorded migrations that change the schema or data.', false));
    const expiry = h('select', { id: 'ag-exp' }, [7, 30, 90, 365].map(function (d) { return h('option', { value: String(d), selected: d === 30, text: d === 365 ? '1 year' : d + ' days' }); }));
    const btn = h('button', { class: 'btn btn-primary', type: 'submit', 'data-busy': 'Creating…' }, icon('plus'), h('span', { text: 'Create agent token' }));
    const form = h('form', { class: 'card', novalidate: true },
      h('h2', { text: 'Create agent token' }),
      h('div', { class: 'field' }, h('label', { for: 'ag-name', text: 'Name' }), name, h('div', { class: 'hint', text: 'Which agent or machine will use it, so you can tell tokens apart later.' })),
      h('div', { class: 'field' }, h('label', { text: 'Access' }), modes),
      h('div', { class: 'field ag-exp' }, h('label', { for: 'ag-exp', text: 'Expires after' }), expiry),
      err,
      h('div', { class: 'row' }, btn));
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      const n = name.value.trim();
      if (!n) { mount(err, errorBox({ message: 'Enter a name for the agent', next_step: 'For example "Claude Code on my laptop".' })); name.focus(); return; }
      const mode = (form.querySelector('input[name="ag-mode"]:checked') || {}).value || 'read_only';
      busy(btn, async function () {
        const r = await cp(ctx.orgId, path, { method: 'POST', body: { name: n, mode: mode, expires_in_days: Number(expiry.value) } });
        if (!el.isConnected) return;
        name.value = '';
        mount(revealHost, reveal(r));
        revealHost.scrollIntoView({ behavior: 'smooth', block: 'start' });
        toast('Agent token created');
        loadList();
      }, err);
    });

    function reveal(r) {
      const box = h('div', { class: 'card ag-reveal' },
        h('div', { class: 'row between' }, h('h2', { text: 'Token for ' + r.name }), h('div', { class: 'row' }, accessBadge(r.mode))),
        h('div', { class: 'notice warn' }, h('strong', { text: "Copy this token now. It won't be shown again." }),
          h('span', { class: 'small', text: 'Anyone with it can use this project with ' + (r.mode === 'read_write' ? 'read-write' : 'read-only') + ' access until it expires or you revoke it. Store it like a password.' })),
        h('div', { class: 'field mt' }, h('label', { text: 'Agent token' }), secretField(r.token, 'Agent token')),
        h('div', { class: 'field' }, h('label', { text: 'MCP server URL' }), secretField(r.mcp_url, 'MCP URL')),
        h('div', { class: 'code-label', text: 'Connect your client' }),
        snippetTabs(agentSnippets(ctx.project.name, r.mcp_url, r.token)),
        h('div', { class: 'row mt' }, h('button', { class: 'btn btn-sm', type: 'button', text: "Done, I've saved it", onclick: function () { revealHost.replaceChildren(); } })));
      return box;
    }

    async function loadList() {
      let data;
      try { data = await cp(ctx.orgId, path); }
      catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(listHost, errorBox(e, "We couldn't load the agent tokens")); return; }
      if (!el.isConnected) return;
      const items = (data && data.items) || [];
      if (!items.length) { mount(listHost, h('p', { class: 'muted small pad', text: 'No agent tokens yet. Create one above to connect an agent.' })); return; }
      mount(listHost, h('div', { class: 'grid-wrap' }, h('table', { class: 'grid compact ag-table' },
        h('thead', null, h('tr', null, ['Name', 'Access', 'State', 'Created', 'Expires', 'Last used', 'Calls', ''].map(function (c) { return h('th', { scope: 'col' }, h('span', { class: 'th-name', text: c })); }))),
        h('tbody', null, items.map(function (t) {
          const st = AGENT_STATE[t.state] || ['', cap(t.state)];
          const revoke = t.state === 'active' ? h('button', { class: 'btn btn-xs', type: 'button', 'data-busy': 'Revoking…' }, icon('x'), h('span', { text: 'Revoke' })) : null;
          if (revoke) revoke.addEventListener('click', async function () {
            const ok = await confirmBox({ title: 'Revoke ' + t.name + '?', danger: true, confirmText: 'Revoke token',
              message: 'The agent\'s next call is refused and its delegated access ends. This cannot be undone: create a new token to reconnect it.' });
            if (!ok) return;
            busy(revoke, async function () { await cp(ctx.orgId, path + '/' + enc(t.id), { method: 'DELETE' }); toast('Token ' + t.name + ' revoked'); loadList(); });
          });
          return h('tr', { class: t.state === 'active' ? '' : 'dim' },
            h('td', null, h('span', { class: 'cell strong', text: t.name })),
            h('td', null, accessBadge(t.mode)),
            h('td', null, h('span', { class: 'badge ' + st[0], text: st[1] })),
            h('td', null, h('span', { class: 'cell nowrap', text: fmtDate(t.created_at) })),
            h('td', null, h('span', { class: 'cell nowrap', text: fmtDate(t.expires_at) })),
            h('td', null, h('span', { class: 'cell nowrap', text: fmtAgo(t.last_used_at) })),
            h('td', null, h('span', { class: 'cell', text: String(t.calls || 0) })),
            h('td', null, revoke));
        })))));
    }

    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'AI agents' }),
        h('p', { class: 'muted', text: 'Connect Claude Code, Claude Desktop, Cursor or any MCP client to this project. Each token is a separate agent identity with delegated, revocable access, and every call it makes is audited.' }))),
      revealHost,
      form,
      h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', { text: 'Agent tokens' }),
        h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Refresh', 'aria-label': 'Refresh agent tokens', onclick: function () { loadList(); } }, icon('refresh'))), listHost),
      h('div', { class: 'card' }, h('h2', { text: 'Tools an agent gets' }),
        h('p', { class: 'small muted', text: 'The MCP server offers these tools. Read-only tokens can look but not change anything; SQL runs in a read-only transaction.' }),
        h('ul', { class: 'ag-tools' }, AGENT_TOOLS.map(function (t) {
          return h('li', null, h('div', { class: 'row' }, h('code', { text: t[0] }), t[2] ? h('span', { class: 'badge plain warn', text: 'Read-write only' }) : null), h('div', { class: 'small muted', text: t[1] }));
        }))));
    await loadList();
  };

  // ---------------------------------------------------------------- database: resources and operations
  function projPath(ctx, rest) { return '/v1/projects/' + enc(ctx.pid) + (rest || ''); }
  async function listResources(ctx) {
    const d = await cp(ctx.orgId, projPath(ctx, '/resources'));
    return ((d && d.items) || []).filter(function (r) { return !r.deleted_at && r.state !== 'deleted'; });
  }
  async function getResource(ctx, rid) { return cp(ctx.orgId, projPath(ctx, '/resources/' + enc(rid))); }
  // The Postgres (mercury) tree: database "main" -> branches -> endpoints.
  function mercury(items) {
    const ms = items.filter(function (r) { return r.service === 'mercury'; });
    const db = ms.find(function (r) { return r.kind === 'database' && r.name === 'main'; }) || ms.find(function (r) { return r.kind === 'database'; }) || null;
    const byId = {};
    ms.forEach(function (r) { byId[r.id] = r; });
    const branches = ms.filter(function (r) { return r.kind === 'branch' && (!db || r.parent_id === db.id); });
    branches.sort(function (a, b) { return a.name === 'main' ? -1 : b.name === 'main' ? 1 : String(a.created_at).localeCompare(String(b.created_at)); });
    const endpoints = {};
    ms.forEach(function (r) { if (r.kind === 'endpoint') (endpoints[r.parent_id] = endpoints[r.parent_id] || []).push(r); });
    return { db: db, branches: branches, endpoints: endpoints, byId: byId, main: branches.find(function (b) { return b.name === 'main'; }) || branches[0] || null };
  }
  function rwEndpoint(tree, br) {
    return (tree.endpoints[br.id] || []).find(function (e) { return ((e.requested || {}).mode || (e.outputs || {}).mode || 'read_write') === 'read_write'; }) || null;
  }
  function branchSlug(s) { return slugify(s).slice(0, 60).replace(/-+$/, ''); }
  function fmtDur(s) {
    s = Number(s) || 0;
    if (s >= 86400 && s % 86400 === 0) return (s / 86400) + (s === 86400 ? ' day' : ' days');
    if (s >= 3600) { const n = Math.round(s / 360) / 10; return n + (n === 1 ? ' hour' : ' hours'); }
    if (s >= 60) return Math.round(s / 60) + ' min';
    return s + ' s';
  }
  function fmtIn(s) {
    const d = parseDate(s); if (!d) return '—';
    const sec = Math.round((d.getTime() - Date.now()) / 1000);
    if (sec <= 0) return 'expired';
    if (sec < 3540) return 'in ' + Math.max(1, Math.round(sec / 60)) + ' min';
    if (sec < 86400 * 2) return 'in ' + Math.round(sec / 3600) + ' h';
    return 'in ' + Math.round(sec / 86400) + ' d';
  }
  function pad2(n) { return (n < 10 ? '0' : '') + n; }
  function localInput(d) { return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + 'T' + pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds()); }
  function stamp(d) { d = d || new Date(); return d.getFullYear() + pad2(d.getMonth() + 1) + pad2(d.getDate()) + '-' + pad2(d.getHours()) + pad2(d.getMinutes()); }

  // Operations: poll until done and show the durable workflow's steps as they progress.
  const OP_DONE = ['succeeded', 'failed', 'cancelled'];
  async function waitOperation(ctx, opId, onProgress) {
    const deadline = Date.now() + 180000;
    let delay = 400;
    for (;;) {
      let op = null;
      try { op = await cp(ctx.orgId, '/v1/operations/' + enc(opId)); }
      catch (e) { if (e instanceof Halt || (e.status && e.status < 500 && e.status !== 429)) throw e; }
      if (op) {
        if (onProgress) onProgress(op);
        if (OP_DONE.indexOf(op.state) >= 0) return op;
      }
      if (Date.now() > deadline) throw new ApiError(504, { error: { message: 'This is taking longer than expected', next_step: 'It keeps running in the background. Refresh this page in a minute.' } });
      await sleep(delay);
      delay = Math.min(1500, delay + 200);
    }
  }
  const OP_STATE = { accepted: ['info', 'Queued'], awaiting_approval: ['warn', 'Awaiting approval'], running: ['info', 'Running'], waiting: ['warn', 'Waiting'],
    succeeded: ['ok', 'Done'], failed: ['danger', 'Failed'], cancelled: ['', 'Cancelled'] };
  const STEP_STATE = { pending: ['', 'Pending'], running: ['info', 'Running'], waiting: ['warn', 'Waiting'], retrying: ['warn', 'Retrying'], error: ['danger', 'Error'],
    done: ['ok', 'Done'], succeeded: ['ok', 'Done'], skipped: ['', 'Skipped'], failed: ['danger', 'Failed'] };
  const OP_STEP_LABEL = { create: 'Create', finish: 'Final checks', snapshot: 'Take a snapshot', restore: 'Restore the data', delete: 'Remove' };
  function opBadge(state) { const s = OP_STATE[state] || ['', cap(state)]; return h('span', { class: 'badge ' + s[0], text: s[1] }); }
  function stepBadge(state) { const s = STEP_STATE[state] || ['', cap(state)]; return h('span', { class: 'badge plain tiny ' + s[0], text: s[1] }); }
  function opStepsList(op) {
    const done = OP_DONE.indexOf(op.state) >= 0;
    return h('ol', { class: 'op-steps' }, (op.steps || []).map(function (s) {
      const st = s.state;
      const current = s.name === op.pending_step;
      const bad = st === 'failed' || st === 'error' || (op.state === 'failed' && current);
      const mark = bad ? icon('x', 'op-bad')
        : (st === 'done' || st === 'succeeded' || st === 'skipped') ? icon('check', 'op-ok')
        : st === 'waiting' ? icon('pause', 'op-wait')
        : (st === 'running' || st === 'retrying' || (current && !done)) ? h('span', { class: 'spinner' })
        : h('span', { class: 'dot' });
      return h('li', { class: 'op-step' + (current && !done ? ' current' : '') + (bad ? ' bad' : '') }, mark,
        h('div', { class: 'op-step-body' },
          h('div', { class: 'op-step-line' }, h('span', { class: 'op-step-name', text: OP_STEP_LABEL[s.name] || s.name }), stepBadge(bad && st !== 'error' ? 'failed' : st),
            s.attempts > 1 ? h('span', { class: 'small muted', text: s.attempts + ' attempts' }) : null,
            current && !done ? h('span', { class: 'small muted', text: 'current step' }) : null),
          s.waiting_for ? h('div', { class: 'small muted', text: 'Waiting for ' + cellText(s.waiting_for) }) : null,
          s.last_error ? h('pre', { class: 'err-pre op-err', text: cellText(s.last_error) }) : null));
    }));
  }
  function opTimeline(ctx, opId) {
    const list = h('div', { class: 'op-events' });
    const d = h('details', { class: 'op-timeline' }, h('summary', { text: 'Timeline' }), list);
    d.addEventListener('toggle', async function () {
      if (!d.open) return;
      mount(list, loading('Loading timeline…'));
      try {
        const r = await cp(ctx.orgId, '/v1/operations/' + enc(opId) + '/events');
        const evs = (r && r.events) || [];
        if (!evs.length) { mount(list, h('p', { class: 'small muted', text: 'No events yet.' })); return; }
        mount(list, h('ol', { class: 'op-event-list' }, evs.map(function (e) {
          const extra = Object.keys(e).filter(function (k) { return k !== 'step' && k !== 'at' && k !== 'event' && e[k] != null && e[k] !== ''; })
            .map(function (k) { return k.replace(/_/g, ' ') + ': ' + cellText(e[k]); }).join(' · ');
          const d2 = parseDate(e.at);
          return h('li', null, h('span', { class: 'mono small muted op-ev-time', text: d2 ? d2.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '' }),
            h('span', { class: 'op-ev-text' }, h('code', { text: e.step || 'operation' }), ' ', h('span', { text: String(e.event || '').replace(/_/g, ' ') }),
              extra ? h('span', { class: 'small muted', text: ' · ' + extra }) : null));
        })));
      } catch (e) { if (e instanceof Halt) return; mount(list, errorBox(e)); }
    });
    return d;
  }
  function opPanel(ctx, title) {
    const el = h('div', { class: 'op-panel', role: 'status', 'aria-live': 'polite' });
    let shownId = null, tl = null;
    function render(op, extra) {
      if (op.id !== shownId) { shownId = op.id; tl = opTimeline(ctx, op.id); }
      mount(el, h('div', { class: 'op-head' }, h('strong', { class: 'grow', text: title }), opBadge(op.state)),
        opStepsList(op),
        op.failure ? h('div', { class: 'notice danger small' }, h('strong', { text: cap(op.failure.reason || 'The operation failed') }), op.failure.next_step ? h('span', { text: op.failure.next_step }) : null) : null,
        extra || null,
        h('div', { class: 'op-foot' }, h('span', { class: 'mono small muted ellipsis', text: op.id }), tl));
    }
    return { el: el, render: render };
  }
  // Show an operation in host until it ends. A failed one gets a Retry button (POST :retry); when a
  // retry succeeds, onRetried(op) runs so the caller can carry on.
  async function trackOp(ctx, opId, host, title, onRetried) {
    const panel = opPanel(ctx, title);
    mount(host, panel.el);
    const op = await waitOperation(ctx, opId, function (o) { if (!host.isConnected) throw new Halt(); panel.render(o); });
    if (op.state === 'failed') {
      const retry = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Retrying…' }, icon('refresh'), h('span', { text: 'Retry from the failed step' }));
      retry.addEventListener('click', function () {
        busy(retry, async function () {
          await cp(ctx.orgId, '/v1/operations/' + enc(op.id) + ':retry', { method: 'POST' });
          const again = await trackOp(ctx, op.id, host, title, onRetried);
          if (again.state === 'succeeded' && onRetried) await onRetried(again);
        });
      });
      panel.render(op, h('div', { class: 'row' }, retry));
    }
    return op;
  }
  async function addEndpoint(ctx, br, host) {
    const r = await cp(ctx.orgId, projPath(ctx, '/resources'), { method: 'POST', body: { service: 'mercury', kind: 'endpoint', name: br.name.slice(0, 60).replace(/-+$/, '') + '-rw', parent_id: br.id,
      spec: { mode: 'read_write', min_cu: 0, max_cu: 1, suspend_when_idle: true } } });
    return trackOp(ctx, r.operation.id, host, 'Starting a read-write endpoint for ' + br.name, null);
  }
  function openBranchInSql(ctx, name) {
    if (name && name !== 'main') session.set('strata.branch.' + ctx.pid, name); else session.del('strata.branch.' + ctx.pid);
    go(ctx.base + '/sql');
  }
  function branchLinks(ctx, name) {
    return h('div', { class: 'row' },
      h('a', { class: 'btn btn-sm', href: ctx.base + '/branches#br-' + name }, icon('branch'), h('span', { text: 'View branch ' + name })),
      h('button', { class: 'btn btn-sm btn-primary', type: 'button', onclick: function () { openBranchInSql(ctx, name); } }, icon('sql'), h('span', { text: 'Open in SQL editor' })));
  }
  // A restore produced a new branch: give it a read-write endpoint so it can be queried.
  async function finishRestoredBranch(ctx, op, host) {
    const rid = (op.result && op.result.restored_into) || op.resource_id;
    const br = await getResource(ctx, rid);
    const epHost = h('div');
    const doneHost = h('div');
    add(host, [epHost, doneHost]);
    const op2 = await addEndpoint(ctx, br, epHost);
    if (op2.state !== 'succeeded') return;
    toast('Branch ' + br.name + ' is ready');
    mount(doneHost, h('div', { class: 'notice ok' }, h('strong', { text: 'Restored into branch ' + br.name }),
      h('span', { class: 'small', text: 'main is unchanged. Check the data on the new branch, then copy what you need back.' }), branchLinks(ctx, br.name)));
  }
  function promptBox(o) {
    return new Promise(function (resolve) {
      let value = null;
      const input = h('input', { type: 'text', id: 'prompt-input', autocomplete: 'off', spellcheck: 'false', value: o.value || '', maxlength: '60' });
      const hint = h('div', { class: 'hint' });
      const err = h('div', { class: 'form-error' });
      const go_ = h('button', { class: 'btn btn-primary', type: 'button', text: o.confirmText || 'OK' });
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
      function upd() { const s = branchSlug(input.value); hint.textContent = (o.hint || 'Lowercase letters, digits and hyphens.') + (s && s !== input.value ? ' It will be named ' + s + '.' : ''); }
      input.addEventListener('input', upd); upd();
      const m = modal({ title: o.title, body: h('div', null, o.message ? h('p', { class: 'small', text: o.message }) : null,
        h('div', { class: 'field' }, h('label', { for: 'prompt-input', text: o.label || 'Name' }), input, hint), err), foot: [cancel, go_], onClose: function () { resolve(value); } });
      function submit() {
        const s = branchSlug(input.value);
        if (!s) { mount(err, errorBox({ message: 'Enter a name', next_step: 'Use lowercase letters, digits or hyphens.' })); input.focus(); return; }
        value = s; m.close();
      }
      input.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); submit(); } });
      cancel.addEventListener('click', function () { m.close(); });
      go_.addEventListener('click', submit);
      setTimeout(function () { input.focus(); input.select(); }, 0);
    });
  }
  function branchOptions(tree, sel, opts) {
    opts = opts || {};
    mount(sel, tree.branches.filter(function (b) { return !opts.ready || b.state === 'ready'; }).map(function (b) {
      return h('option', { value: b.id, text: b.name === 'main' ? 'main (primary)' : b.name, selected: b.id === opts.value });
    }));
  }

  // ---------------------------------------------------------------- tab: branches
  TAB_FN.branches = async function (ctx, el) {
    const listHost = h('div', { class: 'br-list' }, loading('Loading branches…'));
    const progress = h('div', { class: 'op-host' });
    const name = h('input', { type: 'text', id: 'br-name', maxlength: '60', autocomplete: 'off', spellcheck: 'false', placeholder: 'dev' });
    const slug = h('code', { text: 'dev' });
    name.addEventListener('input', function () { slug.textContent = branchSlug(name.value) || 'dev'; });
    const from = h('select', { id: 'br-from' }, h('option', { value: '', text: 'main (primary)' }));
    // The Free plan deletes a branch after 7 days at most (plans.py branch_max_ttl_s); paid plans can keep one.
    const freePlan = (ctx.project && ctx.project.plan || ctx.org.plan) !== 'pro' && ctx.org.plan !== 'pro';
    const ttl = h('input', { type: 'number', id: 'br-ttl', min: '1', max: freePlan ? '168' : '720', step: '1', placeholder: freePlan ? '168 (7 days)' : 'Never', inputmode: 'numeric' });
    const err = h('div', { class: 'form-error' });
    const btn = h('button', { class: 'btn btn-primary', type: 'submit', 'data-busy': 'Creating…' }, icon('plus'), h('span', { text: 'Create branch' }));
    const form = h('form', { class: 'card', novalidate: true },
      h('h2', { text: 'Create a branch' }),
      h('div', { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', { for: 'br-name', text: 'Name' }), name, h('div', { class: 'hint' }, 'Lowercase letters, digits and hyphens. It will be named ', slug, '.')),
        h('div', { class: 'field' }, h('label', { for: 'br-from', text: 'Copy from' }), from, h('div', { class: 'hint', text: 'Schema and data at this moment.' })),
        h('div', { class: 'field' }, h('label', { for: 'br-ttl', text: 'Expires after (hours)' }), ttl, h('div', { class: 'hint', text: freePlan ? 'Deleted automatically, after 7 days at most on the Free plan.' : 'Optional. Deleted automatically.' }))),
      err, h('div', { class: 'row' }, btn));
    let tree = null, timer = null, pulls = {};

    async function load() {
      clearTimeout(timer);
      let items;
      // Preview branches made for GitHub pull requests (pr-<number>) link to their pull request.
      cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/github').then(function (g) {
        const m = {};
        ((g && g.pulls) || []).forEach(function (p) { m[p.branch] = p; });
        pulls = m;
        if (tree && el.isConnected) draw();
      }, function () { /* the integration is optional */ });
      try { items = await listResources(ctx); }
      catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(listHost, errorBox(e, "We couldn't load your branches")); return; }
      if (!el.isConnected) return;
      tree = mercury(items);
      const keep = from.value;
      branchOptions(tree, from, { ready: true, value: keep || (tree.main && tree.main.id) });
      draw();
      const busyStates = ['creating', 'deleting', 'resuming', 'suspending', 'updating'];
      if (items.some(function (r) { return r.service === 'mercury' && busyStates.indexOf(r.state) >= 0; })) timer = setTimeout(function () { if (el.isConnected) load(); }, 2000);
    }
    function draw() {
      if (!tree.branches.length) { mount(listHost, h('p', { class: 'muted small pad', text: 'No branches found.' })); return; }
      mount(listHost, tree.branches.map(function (br) {
        const ep = rwEndpoint(tree, br);
        const isMain = br.name === 'main';
        const obs = br.observed || {}, req = br.requested || {};
        const parent = obs.parent_branch && tree.byId[obs.parent_branch];
        const fromText = isMain ? 'Primary branch' : (req.restore_from_backup || obs.restored_from) ? 'Restored from a backup'
          : obs.restored_to ? 'Main as of ' + fmtDate(obs.restored_to, true) : parent ? 'From ' + parent.name
          : (obs.parent_branch || req.from_branch) ? 'From a deleted branch' : 'Empty branch';
        const actions = [];
        if (ep) actions.push(h('button', { class: 'btn btn-sm', type: 'button', disabled: br.state !== 'ready', onclick: function () { openBranchInSql(ctx, br.name); } }, icon('sql'), h('span', { text: 'Open in SQL editor' })));
        else if (br.state === 'ready') {
          const addBtn = h('button', { class: 'btn btn-sm btn-primary', type: 'button', 'data-busy': 'Adding…' }, icon('plus'), h('span', { text: 'Add endpoint' }));
          addBtn.addEventListener('click', function () {
            busy(addBtn, async function () {
              const op = await addEndpoint(ctx, br, progress);
              if (op.state === 'succeeded') toast('Endpoint for ' + br.name + ' is ready');
              load();
            });
          });
          actions.push(addBtn);
        }
        if (!isMain) {
          const del = h('button', { class: 'btn btn-sm btn-ghost danger-text', type: 'button', 'data-busy': 'Deleting…', disabled: br.state === 'deleting' }, icon('trash'), h('span', { text: 'Delete' }));
          del.addEventListener('click', async function () {
            const ok = await confirmBox({ title: 'Delete branch ' + br.name + '?', danger: true, confirmText: 'Delete branch', requireText: br.name,
              message: h('div', { class: 'notice danger' }, h('strong', { text: 'This cannot be undone.' }), h('span', { class: 'small', text: 'The branch, its data and its endpoints are deleted. main and other branches are not affected.' })) });
            if (!ok) return;
            busy(del, async function () {
              const r = await cp(ctx.orgId, projPath(ctx, '/resources/' + enc(br.id)), { method: 'DELETE' });
              if (session.get('strata.branch.' + ctx.pid) === br.name) session.del('strata.branch.' + ctx.pid);
              load();
              const op = await trackOp(ctx, r.operation.id, progress, 'Deleting branch ' + br.name, function () { load(); });
              if (op.state === 'succeeded') { toast('Branch ' + br.name + ' deleted'); progress.replaceChildren(); }
              load();
            });
          });
          actions.push(del);
        }
        const pr = pulls[br.name];
        const meta = [pr ? 'Preview of pull request #' + pr.number : fromText, 'Created ' + fmtAgo(br.created_at)];
        if (typeof obs.size_bytes === 'number') meta.push(fmtBytes(obs.size_bytes));
        if (br.expires_at) meta.push('Expires ' + fmtIn(br.expires_at));
        return h('div', { class: 'br-item' + (isMain ? ' main' : ''), id: 'br-' + br.name },
          h('div', { class: 'br-info' },
            h('div', { class: 'br-title' }, icon('branch'), h('strong', { class: 'ellipsis', text: br.name }), isMain ? h('span', { class: 'badge plain accent', text: 'Primary' }) : null, stateBadge(br.state)),
            h('div', { class: 'br-meta small muted', text: meta.join(' · ') }),
            pr ? h('div', { class: 'br-pr small' }, icon('github', 'inline-ic'),
              /^https:\/\//.test(pr.url || '') ? h('a', { href: pr.url, target: '_blank', rel: 'noopener noreferrer', text: 'PR #' + pr.number }) : h('span', { text: 'PR #' + pr.number }),
              pr.title ? h('span', { class: 'ellipsis muted', text: pr.title }) : null,
              pr.status ? h('span', { class: 'badge plain ' + (GH_STATUS[pr.status] || ['', ''])[0], text: (GH_STATUS[pr.status] || ['', cap(pr.status)])[1] }) : null) : null,
            h('div', { class: 'br-ep small' }, ep
              ? [h('span', { class: 'muted', text: 'Endpoint ' }), h('code', { text: ep.name }), ' ', stateBadge(ep.state)]
              : h('span', { class: 'badge warn plain', text: br.state === 'ready' ? 'No endpoint: add one to run SQL' : 'No endpoint yet' }))),
          h('div', { class: 'br-actions' }, actions));
      }));
      const target = location.hash && location.hash.indexOf('#br-') === 0 ? document.getElementById(decodeURIComponent(location.hash.slice(1))) : null;
      if (target && listHost.contains(target) && !target.dataset.seen) {
        target.dataset.seen = '1';
        target.classList.add('flash');
        target.scrollIntoView({ block: 'center' });
      }
    }

    form.addEventListener('submit', function (e) {
      e.preventDefault();
      err.replaceChildren();
      const n = branchSlug(name.value);
      if (!n) { mount(err, errorBox({ message: 'Enter a branch name', next_step: 'Use lowercase letters, digits or hyphens, for example dev.' })); name.focus(); return; }
      if (!tree || !tree.db) { mount(err, errorBox({ message: "Your database isn't ready yet", next_step: 'Wait a moment and try again.' })); return; }
      if (tree.branches.some(function (b) { return b.name === n; })) { mount(err, errorBox({ message: 'A branch named ' + n + ' already exists', next_step: 'Choose another name.' })); name.focus(); return; }
      const hours = ttl.value.trim() ? Number(ttl.value) : 0;
      const maxHours = freePlan ? 168 : 720;
      if (ttl.value.trim() && (!(hours > 0) || hours > maxHours)) { mount(err, errorBox({ message: 'Expiry must be between 1 and ' + maxHours + ' hours', next_step: freePlan ? 'The Free plan keeps a branch 7 days at most.' : 'Or leave it empty to keep the branch.' })); ttl.focus(); return; }
      const src = tree.byId[from.value] || tree.main;
      busy(btn, async function () {
        const spec = { from_branch: src.id };
        if (hours) spec.ttl_s = Math.round(hours * 3600);
        const r = await cp(ctx.orgId, projPath(ctx, '/resources'), { method: 'POST', body: { service: 'mercury', kind: 'branch', name: n, parent_id: tree.db.id, spec: spec } });
        name.value = ''; ttl.value = ''; slug.textContent = 'dev';
        const h1 = h('div'), h2 = h('div'), h3 = h('div');
        mount(progress, h1, h2, h3);
        load();
        async function withEndpoint() {
          const br = await getResource(ctx, r.operation.resource_id || (r.resource && r.resource.id));
          const op2 = await addEndpoint(ctx, br, h2);
          load();
          if (op2.state !== 'succeeded') return;
          toast('Branch ' + n + ' is ready');
          mount(h3, h('div', { class: 'notice ok' }, h('strong', { text: 'Branch ' + n + ' is ready' }),
            h('span', { class: 'small', text: 'It is a copy of ' + src.name + '. Changes you make on it stay on it.' }),
            h('div', { class: 'row' }, h('button', { class: 'btn btn-sm btn-primary', type: 'button', onclick: function () { openBranchInSql(ctx, n); } }, icon('sql'), h('span', { text: 'Open in SQL editor' })),
              h('button', { class: 'btn btn-sm btn-ghost', type: 'button', text: 'Dismiss', onclick: function () { progress.replaceChildren(); } }))));
        }
        const op = await trackOp(ctx, r.operation.id, h1, 'Creating branch ' + n + ' from ' + src.name, withEndpoint);
        if (op.state !== 'succeeded') { load(); return; }
        await withEndpoint();
      }, err);
    });

    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Branches' }),
        h('p', { class: 'muted', text: 'A branch is an isolated copy of your database for trying changes: migrations, test data, experiments. main is untouched, and you can delete a branch when you are done.' }))),
      form,
      progress,
      h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', { text: 'Your branches' }),
        h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Refresh', 'aria-label': 'Refresh branches', onclick: function () { load(); } }, icon('refresh'))),
        listHost));
    await load();
  };

  // ---------------------------------------------------------------- tab: backups
  TAB_FN.backups = async function (ctx, el) {
    const coverageHost = h('div', null, loading());
    const listHost = h('div', null, loading('Loading backups…'));
    const opHost = h('div', { class: 'op-host' });
    const pitrHost = h('div', null, loading());
    const pitrOp = h('div', { class: 'op-host' });
    const branchSel = h('select', { id: 'bk-branch', 'aria-label': 'Branch to back up' });
    const nowBtn = h('button', { class: 'btn btn-primary btn-sm', type: 'button', 'data-busy': 'Backing up…' }, icon('backup'), h('span', { text: 'Back up now' }));
    let tree = null;

    nowBtn.addEventListener('click', function () {
      const br = tree && (tree.byId[branchSel.value] || tree.main);
      if (!br) return;
      busy(nowBtn, async function () {
        const r = await cp(ctx.orgId, projPath(ctx, '/backups'), { method: 'POST', body: { resource_id: br.id } });
        const op = await trackOp(ctx, r.operation.id, opHost, 'Backing up ' + br.name, function () { loadList(); });
        if (op.state === 'succeeded') { toast('Backup of ' + br.name + ' is ready'); loadList(); loadPitr(); }
      });
    });

    async function loadCoverage() {
      try {
        const c = await cp(ctx.orgId, projPath(ctx, '/backup-coverage'));
        if (!el.isConnected) return;
        const items = (c && c.items) || [];
        const m = items.find(function (i) { return i.service === 'mercury'; }) || items[0];
        if (!m) { mount(coverageHost, h('p', { class: 'small muted', text: 'No automatic backups are configured for this project.' })); return; }
        mount(coverageHost, h('div', { class: 'stats' },
          stat('Automatic backups', m.interval_s ? 'Every ' + fmtDur(m.interval_s) : 'Off'),
          stat('Kept for', m.retention_s ? fmtDur(m.retention_s) : '—'),
          stat('Point-in-time restore', m.point_in_time_window_s ? 'Last ' + fmtDur(m.point_in_time_window_s) : 'Not on your plan'),
          stat('Covers', (m.covers || []).join(', ') || '—')));
      } catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(coverageHost, errorBox(e, "We couldn't load backup coverage")); }
    }

    async function loadList() {
      let data;
      try {
        const both = await Promise.all([cp(ctx.orgId, projPath(ctx, '/backups')), listResources(ctx)]);
        data = both[0]; tree = mercury(both[1]);
      } catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(listHost, errorBox(e, "We couldn't load your backups")); return; }
      if (!el.isConnected) return;
      branchOptions(tree, branchSel, { ready: true, value: branchSel.value || (tree.main && tree.main.id) });
      const items = ((data && data.items) || []).filter(function (b) { return !b.deleted_at; });
      items.sort(function (a, b) { return String(b.created_at).localeCompare(String(a.created_at)); });
      if (!items.length) { mount(listHost, h('div', { class: 'empty small-empty' }, h('p', { class: 'muted', text: 'No backups yet. Automatic backups run on a schedule, or back up now.' }))); return; }
      mount(listHost, h('div', { class: 'grid-wrap bk-wrap' }, h('table', { class: 'grid compact bk-table' },
        h('thead', null, h('tr', null, ['Created', 'Branch', 'Type', 'Size', 'State', 'Kept until', ''].map(function (c) { return h('th', { scope: 'col' }, h('span', { class: 'th-name', text: c })); }))),
        h('tbody', null, items.map(function (b) {
          const br = tree.byId[b.resource_id];
          const ready = b.state === 'ready';
          const restore = h('button', { class: 'btn btn-xs', type: 'button', disabled: !ready || !br || br.kind !== 'branch', 'data-busy': 'Restoring…', title: 'Restore this backup into a new branch' }, icon('branch'), h('span', { text: 'Restore to new branch' }));
          restore.addEventListener('click', async function () {
            const n = await promptBox({ title: 'Restore into a new branch', label: 'New branch name', value: 'restore-' + stamp(parseDate(b.created_at) || new Date()), confirmText: 'Restore',
              message: 'The backup from ' + fmtDate(b.created_at, true) + ' is restored into a new branch. ' + (br ? br.name : 'The source') + ' is not changed.' });
            if (!n) return;
            if (tree.branches.some(function (x) { return x.name === n; })) { toast('A branch named ' + n + ' already exists', 'error'); return; }
            busy(restore, async function () {
              const r = await cp(ctx.orgId, projPath(ctx, '/backups/' + enc(b.id) + ':restore'), { method: 'POST', body: { target: 'new_branch', name: n } });
              const host1 = h('div');
              mount(opHost, host1);
              const op = await trackOp(ctx, r.operation.id, host1, 'Restoring into new branch ' + n, function (o) { return finishRestoredBranch(ctx, o, opHost); });
              if (op.state === 'succeeded') await finishRestoredBranch(ctx, op, opHost);
              loadList();
            });
          });
          const dl = h('button', { class: 'btn btn-xs btn-ghost icon-btn', type: 'button', disabled: !ready, 'data-busy': '', title: 'Download as a pg_dump archive', 'aria-label': 'Download' }, icon('download'));
          dl.addEventListener('click', function () {
            busy(dl, async function () {
              const res = await cp(ctx.orgId, projPath(ctx, '/backups/' + enc(b.id) + '/download'), { raw: true });
              const blob = await res.blob();
              const cd = res.headers.get('Content-Disposition') || '';
              const m = cd.match(/filename="?([A-Za-z0-9._-]+)"?/);
              const url = URL.createObjectURL(blob);
              const a = h('a', { href: url, download: m ? m[1] : b.id + '.dump', hidden: true });
              document.body.appendChild(a); a.click(); a.remove();
              setTimeout(function () { URL.revokeObjectURL(url); }, 10000);
              toast('Backup downloaded (' + fmtBytes(blob.size) + ')');
            });
          });
          const over = h('button', { class: 'btn btn-xs btn-ghost danger-text', type: 'button', disabled: !ready || !br, 'data-busy': 'Restoring…', title: 'Replace the branch with this backup' }, icon('refresh'), h('span', { text: 'Overwrite' }));
          over.addEventListener('click', async function () {
            const ok = await confirmBox({ title: 'Overwrite ' + br.name + ' with this backup?', danger: true, confirmText: 'Overwrite ' + br.name, requireText: br.name,
              message: h('div', { class: 'stack' },
                h('div', { class: 'notice danger' }, h('strong', { text: 'Everything in ' + br.name + ' is replaced.' }),
                  h('span', { class: 'small', text: 'Its data goes back to ' + fmtDate(b.created_at, true) + '. Every change made since then is lost, and apps using ' + br.name + ' see the old data straight away. This cannot be undone.' })),
                h('p', { class: 'small', text: 'Not sure? Restore into a new branch instead and compare first.' })) });
            if (!ok) return;
            busy(over, async function () {
              const r = await cp(ctx.orgId, projPath(ctx, '/backups/' + enc(b.id) + ':restore'), { method: 'POST', body: { target: 'overwrite', confirm: true } });
              const op = await trackOp(ctx, r.operation.id, opHost, 'Overwriting ' + br.name + ' from backup', null);
              if (op.state === 'succeeded') toast(br.name + ' restored from the backup of ' + fmtDate(b.created_at, true));
              loadList();
            });
          });
          return h('tr', null,
            h('td', { 'data-label': 'Created' }, h('span', { class: 'cell nowrap strong', text: fmtDate(b.created_at, true) })),
            h('td', { 'data-label': 'Branch' }, h('span', { class: 'cell', text: br ? br.name : 'deleted branch' })),
            h('td', { 'data-label': 'Type' }, h('span', { class: 'badge plain', text: b.kind === 'automatic' ? 'Automatic' : cap(b.kind || 'manual') })),
            h('td', { 'data-label': 'Size' }, h('span', { class: 'cell nowrap', text: fmtBytes(b.size_bytes) })),
            h('td', { 'data-label': 'State' }, stateBadge(b.state)),
            h('td', { 'data-label': 'Kept until' }, h('span', { class: 'cell nowrap', text: fmtDate(b.expires_at) })),
            h('td', { class: 'actions-col' }, h('div', { class: 'row-actions' }, restore, dl, over)));
        })))));
    }

    async function loadPitr() {
      if (!tree || !tree.main) { try { tree = mercury(await listResources(ctx)); } catch (e) { if (e instanceof Halt) throw e; } }
      const main = tree && tree.main;
      if (!main) { mount(pitrHost, h('p', { class: 'small muted', text: 'No database branch found.' })); return; }
      let w;
      try { w = await cp(ctx.orgId, projPath(ctx, '/resources/' + enc(main.id) + '/recovery-window')); }
      catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(pitrHost, errorBox(e, "We couldn't load the recovery window")); return; }
      if (!el.isConnected) return;
      if (!w.window_s) {
        mount(pitrHost, h('div', { class: 'notice info' }, h('strong', { text: 'Point-in-time restore is not included in the ' + (w.plan === 'free' ? 'Free' : cap(w.plan)) + ' plan' }),
          h('span', { class: 'small', text: 'Pro organizations can restore main to any second in the last 7 days. You can still restore from the backups above.' }),
          h('div', { class: 'row' }, h('a', { class: 'btn btn-sm', href: '/dashboard/new-org', text: 'Create a Pro organization' }))));
        return;
      }
      const earliest = parseDate(w.earliest);
      if (!earliest) {
        mount(pitrHost, h('div', { class: 'notice info' }, h('strong', { text: 'No restore point yet' }),
          h('span', { class: 'small', text: 'Journaling has started. The window opens with the first backup of main: back up now, or wait for the next automatic backup.' })));
        return;
      }
      const at = h('input', { type: 'datetime-local', id: 'pitr-at', step: '1' });
      const nm = h('input', { type: 'text', id: 'pitr-name', maxlength: '60', autocomplete: 'off', spellcheck: 'false', value: 'pitr-' + stamp() });
      const err = h('div', { class: 'form-error' });
      const range = h('span');
      function bounds() {
        const lo = new Date(Math.ceil(earliest.getTime() / 1000) * 1000);
        const hi = new Date(Math.floor(Date.now() / 1000) * 1000);
        at.min = localInput(lo); at.max = localInput(hi);
        range.textContent = fmtDate(lo.toISOString(), true) + ' and now';
        return { lo: lo, hi: hi };
      }
      const b0 = bounds();
      at.value = localInput(new Date(Math.max(b0.lo.getTime(), b0.hi.getTime() - 60000)));
      const go_ = h('button', { class: 'btn btn-primary', type: 'submit', 'data-busy': 'Restoring…' }, icon('clock'), h('span', { text: 'Restore to a new branch' }));
      const form = h('form', { novalidate: true },
        h('p', { class: 'small' }, 'Restore main as it was at any second between ', h('strong', null, range), '. ', h('span', { class: 'muted', text: 'Times are in your local time zone (' + (Intl.DateTimeFormat().resolvedOptions().timeZone || 'local') + ').' })),
        h('div', { class: 'form-grid two' },
          h('div', { class: 'field' }, h('label', { for: 'pitr-at', text: 'Restore point' }), at),
          h('div', { class: 'field' }, h('label', { for: 'pitr-name', text: 'New branch name' }), nm)),
        err, h('div', { class: 'row' }, go_));
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        err.replaceChildren();
        const bb = bounds();
        const d = at.value ? new Date(at.value) : null;
        if (!d || isNaN(d)) { mount(err, errorBox({ message: 'Choose a date and time' })); at.focus(); return; }
        if (d < bb.lo || d.getTime() > Date.now()) { mount(err, errorBox({ message: 'Choose a time inside the recovery window', next_step: 'Between ' + fmtDate(bb.lo.toISOString(), true) + ' and now.' })); at.focus(); return; }
        const n = branchSlug(nm.value);
        if (!n) { mount(err, errorBox({ message: 'Enter a name for the new branch' })); nm.focus(); return; }
        if (tree.branches.some(function (x) { return x.name === n; })) { mount(err, errorBox({ message: 'A branch named ' + n + ' already exists', next_step: 'Choose another name.' })); nm.focus(); return; }
        busy(go_, async function () {
          const r = await cp(ctx.orgId, projPath(ctx, '/resources/' + enc(main.id) + ':restore-to-point'), { method: 'POST', body: { at: d.toISOString(), name: n } });
          const host1 = h('div');
          mount(pitrOp, host1);
          const op = await trackOp(ctx, r.operation.id, host1, 'Restoring main as of ' + fmtDate(d.toISOString(), true) + ' into ' + n, function (o) { return finishRestoredBranch(ctx, o, pitrOp); });
          if (op.state === 'succeeded') await finishRestoredBranch(ctx, op, pitrOp);
          nm.value = 'pitr-' + stamp();
          tree = mercury(await listResources(ctx));
        }, err);
      });
      mount(pitrHost, form);
    }

    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Backups' }),
        h('p', { class: 'muted', text: 'Snapshots of your database you can restore into a new branch, download, or use to roll a branch back.' }))),
      coverageHost,
      h('div', { class: 'card' },
        h('div', { class: 'row between bk-head' }, h('h2', { text: 'Backups' }),
          h('div', { class: 'row' }, branchSel, nowBtn, h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Refresh', 'aria-label': 'Refresh backups', onclick: function () { loadList(); } }, icon('refresh')))),
        opHost, listHost),
      h('div', { class: 'card' }, h('h2', null, icon('clock', 'h-ic'), ' Point-in-time restore'), pitrHost, pitrOp));
    await Promise.all([loadCoverage(), loadList()]);
    await loadPitr();
  };

  // ---------------------------------------------------------------- tab: analytics (DuckDB)
  async function an(ctx, sid, path, o) {
    const url = '/strata/v1/projects/' + enc(ctx.pid) + '/analytics/' + enc(sid) + path;
    const deadline = Date.now() + 30000;
    let woke = false;
    try {
      for (;;) {
        try { return await cp(ctx.orgId, url, o); }
        catch (e) {
          if (e.status === 503 && Date.now() < deadline) {
            if (!woke) { woke = true; waking(true); }
            await sleep(Math.min(Math.max(e.retryAfter || 2, 1), 5) * 1000);
            continue;
          }
          if (e.status === 503) { e.message = 'The analytics session is taking longer than usual to wake up'; e.next_step = 'Wait a few seconds and try again.'; }
          throw e;
        }
      }
    } finally { if (woke) waking(false); }
  }
  // Numbers right-aligned: by the column's type when the server says it (Postgres or DuckDB names),
  // else when every value in the column is a JSON number.
  const NUM_TYPE = /^(int2|int4|int8|numeric|float4|float8|money|oid|smallint|integer|bigint|real|double precision|decimal.*|double|float|hugeint|uhugeint|tinyint|utinyint|usmallint|uinteger|ubigint)$/i;
  function numericColumns(r) {
    const rows = r.rows || [];
    return (r.columns || []).map(function (_, i) {
      const t = r.types && r.types[i];
      if (t) return NUM_TYPE.test(String(t).trim());
      let seen = false;
      for (const row of rows) { const v = row[i]; if (v === null || v === undefined) continue; if (typeof v !== 'number') return false; seen = true; }
      return seen;
    });
  }
  function resultGrid(r, limit) {
    const rows = r.rows || [];
    const num = numericColumns(r);
    return h('div', { class: 'grid-wrap' }, h('table', { class: 'grid' },
      h('thead', null, h('tr', null, (r.columns || []).map(function (c, i) { return h('th', { scope: 'col', class: num[i] ? 'num' : null }, h('span', { class: 'th-name', text: c })); }))),
      h('tbody', null, rows.length ? rows.slice(0, limit || 1000).map(function (row) {
        return h('tr', null, row.map(function (v, i) { const s = cellText(v); return h('td', { class: num[i] ? 'num' : null }, s === null ? h('span', { class: 'null', text: 'NULL' }) : h('span', { class: 'cell', text: s.length > 500 ? s.slice(0, 500) + '…' : s })); }));
      }) : h('tr', null, h('td', { colspan: String((r.columns || []).length || 1), class: 'empty-cell muted', text: 'No rows returned.' })))));
  }
  const SESSION_LIVE = ['ready', 'suspended', 'suspending', 'resuming', 'creating', 'updating'];

  TAB_FN.analytics = async function (ctx, el) {
    mount(el, loading('Loading analytics…'));
    const svc = await cp(ctx.orgId, projPath(ctx, '/services'));
    if (!el.isConnected) return;
    const cat = ((svc && svc.catalog) || []).find(function (c) { return c.service === 'analytics'; });
    const res = ((svc && svc.items) || []).find(function (r) { return r.service === 'analytics' && r.kind === 'service'; });
    const head = h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Analytics' }),
      h('p', { class: 'muted', text: 'Copy tables from Postgres into a short-lived DuckDB session and run fast analytical SQL on them, without putting load on your database.' })));
    if (!res || res.state === 'deleting') {
      const opHost = h('div', { class: 'op-host' });
      const enableBtn = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Enabling…', disabled: !cat || !cat.entitled }, icon('bolt'), h('span', { text: 'Enable analytics' }));
      enableBtn.addEventListener('click', function () {
        busy(enableBtn, async function () {
          const r = await cp(ctx.orgId, projPath(ctx, '/services'), { method: 'POST', body: { service: 'analytics' } });
          session.set('strata.svcop.' + r.operation.id, 'analytics');
          const op = await trackOp(ctx, r.operation.id, opHost, 'Enabling analytics', function () { return TAB_FN.analytics(ctx, el); });
          if (op.state === 'succeeded') { toast('Analytics is enabled'); await TAB_FN.analytics(ctx, el); }
        });
      });
      mount(el, head, h('div', { class: 'empty' },
        h('div', { class: 'big-icon' }, icon('chart')),
        h('h2', { text: res ? 'Analytics is being turned off' : 'Analytics is off for this project' }),
        h('p', { class: 'muted', text: 'Enable it to start DuckDB sessions. Each session is an isolated, temporary database that expires on its own; you pay only while it runs.' }),
        cat && !cat.entitled ? h('p', { class: 'small danger-text', text: "Analytics isn't included in your organization's plan." }) : null,
        enableBtn), opHost);
      return;
    }
    if (res.state !== 'ready') {
      mount(el, head, h('div', { class: 'card' }, loading('Analytics is ' + (STATE_LABEL[res.state] || res.state).toLowerCase() + '…')));
      await sleep(2000);
      if (el.isConnected) return TAB_FN.analytics(ctx, el);
      return;
    }

    const skey = 'strata.duck.session.' + ctx.pid;
    const qkey = 'strata.duck.' + ctx.pid;
    const akey = 'strata.duck.autorun.' + ctx.pid;  // set by the Overview's "Try it" Run
    const samplesCat = await samplesQuiet(ctx);
    if (!el.isConnected) return;
    const gallery = duckGallery(samplesCat);
    const listHost = h('div', { class: 'table-list' }, loading());
    const main = h('div', { class: 'table-main' });
    const newBtn = h('button', { class: 'btn btn-primary btn-sm btn-block', type: 'button' }, icon('plus'), h('span', { text: 'New session' }));
    newBtn.addEventListener('click', newSessionDialog);
    let sessions = [], current = null, timer = null;

    async function loadSessions(select) {
      clearTimeout(timer);
      let items;
      try { items = await listResources(ctx); }
      catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(listHost, errorBox(e)); return; }
      if (!el.isConnected) return;
      sessions = items.filter(function (r) { return r.service === 'analytics' && r.kind === 'session' && SESSION_LIVE.indexOf(r.state) >= 0; });
      sessions.sort(function (a, b) { return String(b.created_at).localeCompare(String(a.created_at)); });
      const want = select || (current && current.id) || session.get(skey);
      const pick = sessions.find(function (s) { return s.id === want; }) || sessions[0] || null;
      drawSessions(pick);
      if (pick && (!current || current.id !== pick.id || select)) openSession(pick);
      else if (pick) { current = pick; drawSessionHead(); }
      else { current = null; emptyMain(); }
      if (sessions.some(function (s) { return s.state !== 'ready' && s.state !== 'suspended'; })) timer = setTimeout(function () { if (el.isConnected) loadSessions(); }, 2000);
    }
    function drawSessions(active) {
      if (!sessions.length) { mount(listHost, h('p', { class: 'muted small pad', text: 'No sessions yet.' })); return; }
      mount(listHost, sessions.map(function (s) {
        return h('button', { type: 'button', class: 'table-item session-item' + (active && active.id === s.id ? ' active' : ''), title: s.name, onclick: function () { openSession(s); drawSessions(s); } },
          icon('chart'), h('span', { class: 'grow' }, h('span', { class: 'ellipsis session-name', text: s.name }), h('span', { class: 'session-sub', text: s.expires_at ? 'Expires ' + fmtIn(s.expires_at) : '' })),
          stateBadge(s.state));
      }));
    }
    function emptyMain() {
      mount(main, h('div', { class: 'empty' },
        h('div', { class: 'big-icon' }, icon('chart')),
        h('h2', { text: 'Start an analytics session' }),
        h('p', { class: 'muted', text: 'A session is a private DuckDB database that lasts an hour or a few. Query the shared sample data right away, or import tables from Postgres.' }),
        h('button', { class: 'btn btn-primary', type: 'button', onclick: newSessionDialog }, icon('plus'), h('span', { text: 'New session' }))),
        gallery.length ? h('div', { class: 'card mt' }, h('h2', { text: 'Example queries on the sample data' }), samplesIntro(samplesCat),
          h('p', { class: 'muted small', text: 'Pick one: a session starts, and the query runs as soon as it is ready.' }),
          galleryGrid(gallery, function (g) { local.set(qkey, g.sql); ta.value = g.sql; session.set(akey, '1'); newSessionDialog(); })) : null);
    }
    function samplesCard() {
      if (!gallery.length) {
        return h('p', { class: 'small muted', text: "Sample datasets aren't installed on this deployment yet. Import tables from Postgres to start." });
      }
      const copyBtn = h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { copySampleDialog(ctx, samplesCat); } }, icon('download'), h('span', { text: 'Copy a sample into Postgres' }));
      // Open the first time, and until a query of your own has been saved.
      const det = h('details', { class: 'card samples-card', open: !usedBefore || local.get(INTRO_KEY) !== '1' },
        h('summary', null, h('span', { class: 'samples-summary' }, icon('sparkle', 'inline-ic'), ' Sample data: ' + gallery.length + ' example queries')),
        samplesIntro(samplesCat),
        h('div', { class: 'row between mt-s' }, h('span', { class: 'small muted' }, 'Tables: ', samplesCat.datasets.map(function (d) { return d.name; }).join(', '), ' (read-only, shared by every project)'), copyBtn),
        galleryGrid(gallery, function (g) { setQuery(g.sql); }, function (g) { setQuery(g.sql); run.click(); }));
      return det;
    }

    function newSessionDialog() {
      const nm = h('input', { type: 'text', id: 'as-name', maxlength: '60', autocomplete: 'off', spellcheck: 'false', value: 'session-' + stamp() });
      const dur = h('select', { id: 'as-dur' }, h('option', { value: '3600', text: '1 hour', selected: true }), h('option', { value: '14400', text: '4 hours' }));
      const err = h('div', { class: 'form-error' });
      const prog = h('div', { class: 'op-host' });
      const go_ = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Starting…' }, icon('play'), h('span', { text: 'Start session' }));
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
      const m = modal({ title: 'New analytics session', body: h('div', null,
        h('div', { class: 'field' }, h('label', { for: 'as-name', text: 'Name' }), nm, h('div', { class: 'hint', text: 'Lowercase letters, digits and hyphens.' })),
        h('div', { class: 'field' }, h('label', { for: 'as-dur', text: 'Duration' }), dur, h('div', { class: 'hint', text: 'The session and everything in it is deleted when it expires.' })),
        err, prog), foot: [cancel, go_] });
      cancel.addEventListener('click', function () { m.close(); });
      nm.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); go_.click(); } });
      go_.addEventListener('click', function () {
        const n = branchSlug(nm.value);
        if (!n) { mount(err, errorBox({ message: 'Enter a session name' })); nm.focus(); return; }
        busy(go_, async function () {
          const r = await cp(ctx.orgId, projPath(ctx, '/resources'), { method: 'POST', body: { service: 'analytics', kind: 'session', name: n, parent_id: res.id, spec: { ttl_s: Number(dur.value) } } });
          const sid = r.operation.resource_id || (r.resource && r.resource.id);
          const op = await trackOp(ctx, r.operation.id, prog, 'Starting session ' + n, function () { m.close(); return loadSessions(sid); });
          if (op.state !== 'succeeded') return;
          m.close();
          toast('Session ' + n + ' is ready');
          await loadSessions(sid);
        }, err);
      });
    }

    // Selected session
    let tables = [];
    const sHead = h('div', { class: 'table-head' });
    const tablesHost = h('div', null);
    const importHost = h('div', { class: 'import-host' });
    const ta = h('textarea', { class: 'sql-input mono', spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off', 'aria-label': 'DuckDB query', rows: '8' });
    const usedBefore = !!local.get(qkey);
    ta.value = local.get(qkey) || (gallery[0] ? gallery[0].sql : SHOW_TABLES);
    ta.addEventListener('input', function () { local.set(qkey, ta.value); });
    const run = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Running…' }, icon('play'), h('span', { text: 'Run' }));
    const status = h('span', { class: 'small muted' });
    const results = h('div', { class: 'sql-results' }, h('p', { class: 'muted small pad', text: 'Run a query to see results here.' }));
    const snippetBar = h('div', { class: 'snippets' });
    ta.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); run.click(); return; }
      if (e.key === 'Tab' && !e.shiftKey) { e.preventDefault(); ta.setRangeText('  ', ta.selectionStart, ta.selectionEnd, 'end'); local.set(qkey, ta.value); }
    });
    function setQuery(q) { ta.value = q; local.set(qkey, q); ta.focus(); }
    run.addEventListener('click', function () {
      if (!current) return;
      let q = ta.value;
      if (ta.selectionStart !== ta.selectionEnd) q = ta.value.slice(ta.selectionStart, ta.selectionEnd);
      if (!q.trim()) { toast('Write a query first', 'error'); return; }
      status.textContent = '';
      const sid = current.id;
      busy(run, async function () {
        try {
          const r = await an(ctx, sid, '/query', { method: 'POST', body: { query: q } });
          if (!el.isConnected) return;
          const rows = r.rows || [];
          status.textContent = rows.length + ' row' + (rows.length === 1 ? '' : 's') + (r.truncated ? ' (truncated)' : '') + ' · ' + (Number(r.elapsed_ms) || 0).toFixed(1) + ' ms';
          if (r.columns && r.columns.length) mount(results, r.truncated ? h('div', { class: 'notice warn small' }, h('span', { text: 'Only the first ' + rows.length + ' rows are shown.' })) : null, resultGrid(r));
          else mount(results, h('div', { class: 'notice ok' }, h('strong', { text: 'Success' }), h('span', { class: 'small', text: 'The statement ran. No rows returned.' })));
          if (/\b(create|drop|alter|insert|attach)\b/i.test(q)) loadTables();
        } catch (e) {
          if (e instanceof Halt) throw e;
          status.textContent = '';
          const sandbox = /disabled by configuration|permission error|not allowed|network/i.test(e.message);
          mount(results, h('div', { class: 'notice danger', role: 'alert' }, h('strong', { text: e.status === 422 ? (sandbox ? 'Blocked by the sandbox' : 'DuckDB error') : 'Error' }),
            h('pre', { class: 'err-pre', text: e.message }),
            sandbox ? h('div', { class: 'small', text: 'Analytics sessions cannot reach the network or read files, except the read-only sample datasets (tpch, tpcds, nyc_taxi). Import tables from Postgres instead.' }) : (e.next_step ? h('div', { class: 'small', text: e.next_step }) : null),
            // Postgres-only syntax pasted here by mistake: point to the Postgres SQL editor.
            !sandbox && /\b(row level security|policy|generated\s+(always|by default)\s+as\s+identity|serial|auth\.uid|timestamptz|generate_series)\b/i.test(q)
              ? h('p', { class: 'small' }, 'This box runs DuckDB on the session\'s copy of your data. To change your Postgres database, use the ', h('a', { href: ctx.base + '/sql', text: 'SQL editor' }), ', then import the table here.') : null));
        }
      });
    });

    function drawSnippets() {
      const t = tables[0] && tables[0].table_name;
      const items = [['Show tables', function () { setQuery(SHOW_TABLES); }]];
      if (gallery.length) items.push(['Sample: ' + gallery[0].title, function () { setQuery(gallery[0].sql); }]);
      if (t) {
        items.push(['Summarize ' + t, function () { setQuery('summarize ' + qi(t) + ';'); }]);
        items.push(['Group by', async function (ev) {
          const b = ev.currentTarget;
          busy(b, async function () {
            const d = await an(ctx, current.id, '/query', { method: 'POST', body: { query: 'describe ' + qi(t) } });
            const cols = (d.rows || []).map(function (r) { return { name: String(r[0]), type: String(r[1] || '').toUpperCase() }; });
            const dim = cols.find(function (c) { return /CHAR|TEXT|BOOL|DATE|UUID|ENUM/.test(c.type); }) || cols[0];
            const num = cols.find(function (c) { return c !== dim && /INT|DECIMAL|NUMERIC|DOUBLE|FLOAT|REAL|HUGEINT/.test(c.type) && !/^id$|_id$/.test(c.name); });
            setQuery('-- Rows per ' + dim.name + (num ? ', with the total ' + num.name : '') + '\nselect ' + qi(dim.name) + ', count(*) as rows' + (num ? ', sum(' + qi(num.name) + ') as total' : '') +
              '\nfrom ' + qi(t) + '\ngroup by all\norder by rows desc;');
          });
        }]);
        items.push(['Top rows', function () { setQuery('select *\nfrom ' + qi(t) + '\nlimit 100;'); }]);
      }
      mount(snippetBar, h('span', { class: 'small muted', text: 'Snippets:' }), items.map(function (s) { return h('button', { class: 'btn btn-xs', type: 'button', text: s[0], onclick: s[1] }); }),
        t ? null : h('span', { class: 'small muted', text: 'Import a table to get more.' }));
    }

    async function loadTables() {
      if (!current) return;
      const sid = current.id;
      mount(tablesHost, loading('Loading tables…'));
      let r;
      try { r = await an(ctx, sid, '/tables'); }
      catch (e) { if (e instanceof Halt) throw e; if (el.isConnected && current && current.id === sid) mount(tablesHost, errorBox(e, "We couldn't list this session's tables")); return; }
      if (!el.isConnected || !current || current.id !== sid) return;
      tables = (r && r.tables) || [];
      drawSnippets();
      if (!tables.length) { mount(tablesHost, h('p', { class: 'muted small', text: 'No tables in this session yet. Import one from Postgres to start.' })); return; }
      mount(tablesHost, h('div', { class: 'grid-wrap' }, h('table', { class: 'grid compact' },
        h('thead', null, h('tr', null, ['Table', 'Rows', 'Columns', ''].map(function (c) { return h('th', { scope: 'col' }, h('span', { class: 'th-name', text: c })); }))),
        h('tbody', null, tables.map(function (t) {
          return h('tr', null, h('td', null, h('span', { class: 'cell strong', text: t.table_name })), h('td', null, h('span', { class: 'cell', text: String(t.rows) })),
            h('td', null, h('span', { class: 'cell', text: String(t.column_count) })),
            h('td', { class: 'actions-col' }, h('button', { class: 'btn btn-xs', type: 'button', onclick: function () { setQuery('select *\nfrom ' + qi(t.table_name) + '\nlimit 100;'); run.click(); } }, icon('play'), h('span', { text: 'Query' }))));
        })))));
    }

    function importDialog() {
      const sid = current.id;
      const brSel = h('select', { id: 'imp-branch' }, h('option', { value: 'main', text: 'main (primary)' }));
      const tblSel = h('select', { id: 'imp-table', disabled: true }, h('option', { value: '', text: 'Loading tables…' }));
      const asName = h('input', { type: 'text', id: 'imp-as', maxlength: '63', autocomplete: 'off', spellcheck: 'false', placeholder: 'Same as the table' });
      const err = h('div', { class: 'form-error' });
      const go_ = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Importing…', disabled: true }, icon('download'), h('span', { text: 'Import' }));
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
      const m = modal({ title: 'Import from Postgres', body: h('div', null,
        h('p', { class: 'small muted', text: 'Copies a public table into this session. Later changes in Postgres are not synced; import again to refresh.' }),
        h('div', { class: 'field' }, h('label', { for: 'imp-branch', text: 'Branch' }), brSel),
        h('div', { class: 'field' }, h('label', { for: 'imp-table', text: 'Table' }), tblSel),
        h('div', { class: 'field' }, h('label', { for: 'imp-as', text: 'Name in DuckDB (optional)' }), asName),
        err), foot: [cancel, go_] });
      cancel.addEventListener('click', function () { m.close(); });
      async function loadPg() {
        tblSel.disabled = true; go_.disabled = true;
        mount(tblSel, h('option', { value: '', text: 'Loading tables…' }));
        err.replaceChildren();
        try {
          const d = await dp(ctx, '/pg/v1/tables' + branchQs(brSel.value));
          const ts = ((d && d.tables) || []).map(function (t) { return t.name; }).sort();
          if (!ts.length) { mount(tblSel, h('option', { value: '', text: 'No tables on this branch' })); return; }
          mount(tblSel, ts.map(function (n) { return h('option', { value: n, text: n }); }));
          tblSel.disabled = false; go_.disabled = false;
        } catch (e) { if (e instanceof Halt) throw e; mount(tblSel, h('option', { value: '', text: 'Unavailable' })); mount(err, errorBox(e)); }
      }
      brSel.addEventListener('change', loadPg);
      listResources(ctx).then(function (items) {
        const tr = mercury(items);
        mount(brSel, tr.branches.filter(function (b) { return b.state === 'ready' && rwEndpoint(tr, b); }).map(function (b) { return h('option', { value: b.name, text: b.name === 'main' ? 'main (primary)' : b.name }); }));
        if (!brSel.options.length) add(brSel, h('option', { value: 'main', text: 'main (primary)' }));
      }, function () { /* keep main only */ });
      loadPg();
      go_.addEventListener('click', function () {
        const t = tblSel.value;
        const as = asName.value.trim();
        if (!t) return;
        if (as && !IDENT.test(as)) { mount(err, errorBox({ message: 'Use letters, digits and underscores for the name', next_step: 'Start with a letter or underscore, up to 63 characters.' })); asName.focus(); return; }
        busy(go_, async function () {
          const body = { table: t };
          if (as) body.as_name = as;
          if (brSel.value && brSel.value !== 'main') body.branch = brSel.value;
          const r = await an(ctx, sid, '/import', { method: 'POST', body: body });
          m.close();
          const n = Number(r.rows) || 0;
          const cut = r.truncated ? ' (cut at the ' + (Number(r.row_cap) || n).toLocaleString() + '-row import cap)' : '';
          toast('Imported ' + n + ' row' + (n === 1 ? '' : 's') + ' into ' + r.table + cut);
          if (el.isConnected && current && current.id === sid) {
            mount(importHost, h('div', { class: 'notice ' + (r.truncated ? 'warn' : 'ok') + ' small' }, h('strong', { text: 'Imported ' + n + ' row' + (n === 1 ? '' : 's') + ' into ' + r.table + cut }),
              h('span', { text: 'From ' + t + (body.branch ? ' on branch ' + body.branch : ' on main') + '.'
                + (r.truncated ? ' The table has more rows than an import copies; the rest were left out.' : '') })));
            await loadTables();
            setQuery('summarize ' + qi(r.table) + ';');
          }
        }, err);
      });
    }

    function drawSessionHead() {
      const s = current;
      const del = h('button', { class: 'btn btn-sm btn-ghost danger-text', type: 'button', 'data-busy': 'Ending…' }, icon('trash'), h('span', { text: 'End session' }));
      del.addEventListener('click', async function () {
        const ok = await confirmBox({ title: 'End session ' + s.name + '?', danger: true, confirmText: 'End session', message: 'The session and every table in it are deleted. Your Postgres data is not affected.' });
        if (!ok) return;
        busy(del, async function () {
          const r = await cp(ctx.orgId, projPath(ctx, '/resources/' + enc(s.id)), { method: 'DELETE' });
          await waitOperation(ctx, r.operation.id, function () { if (!el.isConnected) throw new Halt(); });
          toast('Session ' + s.name + ' ended');
          if (session.get(skey) === s.id) session.del(skey);
          current = null;
          loadSessions();
        });
      });
      mount(sHead, h('div', { class: 'grow' }, h('h2', { class: 'ellipsis', text: s.name }),
        h('div', { class: 'row small muted' }, stateBadge(s.state), h('span', { text: s.expires_at ? 'Expires ' + fmtIn(s.expires_at) + ' (' + fmtDate(s.expires_at, true) + ')' : 'No expiry' }),
          (s.outputs && s.outputs.duckdb_version) ? h('span', { text: 'DuckDB ' + s.outputs.duckdb_version }) : null)), del);
    }
    function openSession(s) {
      current = s;
      session.set(skey, s.id);
      tables = [];
      importHost.replaceChildren();
      drawSessionHead();
      drawSnippets();
      results.replaceChildren(h('p', { class: 'muted small pad', text: 'Run a query to see results here.' }));
      status.textContent = '';
      const impBtn = h('button', { class: 'btn btn-sm', type: 'button', onclick: importDialog, disabled: s.state !== 'ready' && s.state !== 'suspended' }, icon('download'), h('span', { text: 'Import from Postgres' }));
      mount(main, sHead,
        samplesCard(),
        h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', { text: 'Tables' }), impBtn), importHost, tablesHost),
        h('div', { class: 'card flush mt' }, snippetBar, ta,
          h('div', { class: 'sql-bar' }, run, h('span', { class: 'small muted hide-sm' }, h('kbd', { text: navigator.platform.indexOf('Mac') >= 0 ? '⌘' : 'Ctrl' }), ' + ', h('kbd', { text: 'Enter' }), ' to run'), h('span', { class: 'grow' }), status)),
        h('p', { class: 'small muted mt-s' }, icon('lock', 'inline-ic'), ' Queries run in an isolated DuckDB sandbox with no network access and no files but the read-only sample data, and stop after 30 seconds.'),
        h('h2', { class: 'mt', text: 'Results' }),
        results);
      if (s.state === 'ready' || s.state === 'suspended') {
        loadTables();
        if (session.get(akey)) { session.del(akey); run.click(); }
      } else mount(tablesHost, loading('Session is ' + (STATE_LABEL[s.state] || s.state).toLowerCase() + '…'));
    }

    mount(el, head, h('div', { class: 'split-pane' },
      h('div', { class: 'pane-left' }, h('div', { class: 'pane-title' }, h('span', { text: 'Sessions' }),
        h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Refresh sessions', 'aria-label': 'Refresh sessions', onclick: function () { loadSessions(); } }, icon('refresh'))), newBtn, listHost),
      main));
    await loadSessions();
  };

  // ---------------------------------------------------------------- tab: engines
  const CORE_ENGINES = ['mercury'];
  // Strata's own REST, Storage and Auth are part of every project (strata/dataplane.py), not
  // platform engines to enable: their generic cards say so instead of offering Enable or Disable.
  // How Elastic Compute reaches Teradata: the three ways the Engines page offers.
  const CONNECT_WITH = [['native', 'Native driver (teradatasql)'], ['query_service', 'Query Service (HTTPS REST)'], ['emcp', 'Teradata Enterprise MCP']];
  const BUILT_IN_ENGINES = {
    data_api: 'Powers your project\'s REST API (/rest/v1): every table, with row-level security.',
    storage: 'Powers file buckets and uploads (/storage/v1), public or behind your policies.',
    auth: 'Powers sign-up, sign-in and user sessions for your app (/auth/v1).'
  };
  function fmtLimit(k, v) {
    const label = k.replace(/_s$/, '').replace(/_bytes$/, '').replace(/_/g, ' ');
    if (/_bytes$/.test(k)) return v ? label + ': ' + fmtBytes(v) : null;
    if (/_s$/.test(k)) return label + ': ' + fmtDur(v);
    return label + ': ' + (typeof v === 'number' ? v.toLocaleString() : cellText(v));
  }
  TAB_FN.engines = async function (ctx, el) {
    const grid = h('div', { class: 'engine-grid' }, loading('Loading engines…'));
    const live = h('div', { class: 'op-host' });
    const history = h('div', { class: 'op-history' }, loading());
    const tdHost = h('div');
    const tdPath = '/strata/v1/projects/' + enc(ctx.pid) + '/ec/teradata';
    const emPath = '/strata/v1/projects/' + enc(ctx.pid) + '/ec/emcp';
    let data = null, liveId = null, td = null, tdc = null, em = null;
    const nameOf = function (s) { const c = data && (data.catalog || []).find(function (x) { return x.service === s; }); return c ? c.display_name : s; };
    const depName = function (s) { return s.length <= 3 ? s.toUpperCase() : nameOf(s); };

    async function load() {
      try { data = await cp(ctx.orgId, projPath(ctx, '/services')); }
      catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(grid, errorBox(e, "We couldn't load the engines")); return; }
      try { td = await cp(ctx.orgId, tdPath); }
      catch (e) { if (e instanceof Halt) throw e; td = null; }
      try { em = await cp(ctx.orgId, emPath); }
      catch (e) { if (e instanceof Halt) throw e; em = null; }
      try { tdc = await cp(ctx.orgId, tdPath + '/cloud'); }
      catch (e) { if (e instanceof Halt) throw e; tdc = null; }
      if (!el.isConnected) return;
      draw();
      loadHistory();
    }
    function draw() {
      const enabled = {};
      (data.items || []).forEach(function (r) { if (r.kind === 'service') enabled[r.service] = r; });
      const catalog = data.catalog || [];
      mount(grid, catalog.map(function (c) {
        const res = enabled[c.service];
        const usedBy = catalog.filter(function (o) { return (o.dependencies || []).indexOf(c.service) >= 0 && enabled[o.service]; }).map(function (o) { return o.display_name; });
        const transitional = res && res.state !== 'ready' && res.state !== 'failed' && res.state !== 'degraded';
        let action;
        const builtIn = BUILT_IN_ENGINES[c.service];
        if (builtIn) {
          return h('div', { class: 'engine-card on' },
            h('div', { class: 'engine-top' }, h('div', { class: 'link-icon' }, icon(c.service === 'storage' ? 'storage' : c.service === 'auth' ? 'users' : 'table')),
              h('div', { class: 'grow', style: { minWidth: '0' } }, h('h3', { text: c.display_name }), h('div', { class: 'mono small muted', text: c.service }))),
            h('div', { class: 'engine-tags' }, h('span', { class: 'badge ok', text: 'Built in — always on' })),
            h('p', { class: 'small muted', text: builtIn }));
        }
        if (CORE_ENGINES.indexOf(c.service) >= 0) action = h('span', { class: 'small muted', text: 'Always on: your project database runs here.' });
        else if (res) {
          action = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Disabling…', disabled: transitional || usedBy.length > 0, title: usedBy.length ? 'Disable ' + usedBy.join(', ') + ' first' : null }, icon('pause'), h('span', { text: 'Disable' }));
          action.addEventListener('click', function () { disable(c, action); });
        } else {
          action = h('button', { class: 'btn btn-sm btn-primary', type: 'button', 'data-busy': 'Enabling…', disabled: !c.entitled }, icon('bolt'), h('span', { text: 'Enable' }));
          action.addEventListener('click', function () { enable(c, action); });
        }
        const limits = Object.keys(c.limits || {}).map(function (k) { return fmtLimit(k, c.limits[k]); }).filter(Boolean);
        return h('div', { class: 'engine-card' + (res ? ' on' : '') + (!c.entitled ? ' locked' : '') },
          h('div', { class: 'engine-top' }, h('div', { class: 'link-icon' }, icon(c.service === 'analytics' ? 'chart' : c.service === 'mercury' ? 'table' : c.service === 'storage' ? 'storage' : c.service === 'auth' ? 'users' : c.service === 'vector' ? 'sparkle' : c.service === 'cache' ? 'gauge' : 'engine')),
            h('div', { class: 'grow', style: { minWidth: '0' } }, h('h3', { text: c.service === 'ec' ? c.display_name + ' — Teradata' : c.display_name }), h('div', { class: 'mono small muted', text: c.service === 'ec' ? 'ec · a Strata engine' : c.service })),
            res ? stateBadge(res.state) : h('span', { class: 'badge plain', text: 'Off' })),
          c.service === 'ec' ? h('p', { class: 'small muted', text: "Strata's engine for your Teradata Database: Teradata SQL, and Teradata's tools for AI agents. Not the same as Teradata's own Elastic Compute (the compute clusters formerly called Compute Engine)." }) : null,
          h('div', { class: 'engine-tags' },
            c.entitled ? h('span', { class: 'badge plain ok', text: 'On your plan' }) : h('span', { class: 'badge plain warn', text: 'Not on your plan' }),
            (c.dependencies || []).map(function (d) { return h('span', { class: 'badge plain' + (enabled[d] || BUILT_IN_ENGINES[d] ? '' : ' info'), text: 'Needs ' + depName(d) }); }),
            usedBy.length ? h('span', { class: 'badge plain', text: 'Used by ' + usedBy.join(', ') }) : null),
          limits.length ? h('div', { class: 'small muted engine-limits', text: limits.join(' · ') }) : null,
          c.service === 'ec' ? tdSummary(c, res) : null,
          h('div', { class: 'engine-actions' }, action,
            c.service === 'vector' && res && res.state === 'ready' ? h('button', { class: 'btn btn-sm', type: 'button', onclick: function () {
              local.set('strata.sql.' + ctx.pid, (SNIPPETS.find(function (x) { return x[0] === 'Vector search'; }) || [])[1] || '');
              go(ctx.base + '/sql');
              toast('A vector search example is in the editor. Review it, then run it.');
            } }, icon('sql'), h('span', { text: 'Try it in the SQL editor' })) : null));
      }));
    }
    // Elastic Compute's Teradata Database system and its Enterprise MCP server: their status on the
    // card, and the forms to connect them.
    function tdSummary(c, res) {
      return h('div', { class: 'stack' }, tdConn(c, res), emSummary(c, res));
    }
    // Teradata Enterprise MCP (strata/teradata/emcp.py): the server, its version and its tools.
    function emSummary(c, res) {
      const e = em && em.emcp;
      const open = h('button', { class: 'btn btn-sm', type: 'button', disabled: !c.entitled }, icon(e ? 'settings' : 'plus'), h('span', { text: e ? 'Change Enterprise MCP' : 'Connect Enterprise MCP' }));
      open.addEventListener('click', function () { emcpForm(c, res); });
      if (!e) {
        return h('div', { class: 'stack emcp-summary' }, h('p', { class: 'small muted', text: "Or connect Teradata Enterprise MCP: Teradata's own MCP server, whose tools your AI agents, the assistant and the terminal then use through Strata." }),
          h('div', { class: 'row' }, open));
      }
      const kind = e.status === 'ok' ? 'ok' : e.status === 'error' ? 'danger' : 'warn';
      const test = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Testing…' }, icon('refresh'), h('span', { text: 'Test connection' }));
      const tools = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Listing…', disabled: !em.available, title: em.available ? null : 'Enable Elastic Compute first' }, icon('list'), h('span', { text: 'Tools' }));
      const list = h('div', { class: 'emcp-tools' });
      test.addEventListener('click', function () {
        busy(test, async function () {
          const r = await cp(ctx.orgId, emPath + ':check', { method: 'POST' });
          em = r;
          if (r.ok) toast('Enterprise MCP ' + ((r.summary.server || {}).version || '') + ' answered: ' + r.summary.tool_count + ' tools (' + r.summary.read_only_count + ' read-only)');
          else toast(r.error || 'The test failed', 'error');
          if (el.isConnected) draw();
        });
      });
      tools.addEventListener('click', function () {
        busy(tools, async function () {
          const r = await cp(ctx.orgId, emPath + '/tools?refresh=true');
          mount(list, (r.items || []).length ? h('ul', { class: 'emcp-tool-list' }, r.items.map(function (t) {
            return h('li', null, h('span', { class: 'mono small', style: { overflowWrap: 'anywhere' }, text: t.name }),
              h('span', { class: 'badge plain' + (t.read_only ? ' ok' : ' warn'), text: t.read_only ? (t.why === 'allow-list' ? 'read-only (your list)' : 'read-only') : 'changes things' }),
              t.description ? h('div', { class: 'small muted', text: t.description }) : null);
          })) : h('p', { class: 'small muted', text: 'This server lists no tools for this token.' }));
        });
      });
      const srv = e.server || {};
      return h('div', { class: 'stack emcp-summary' },
        h('div', { class: 'row' }, h('span', { class: 'badge ' + kind, text: e.status === 'ok' ? 'Enterprise MCP connected' : e.status === 'error' ? 'Enterprise MCP test failed' : 'Enterprise MCP not tested yet' }),
          h('span', { class: 'mono small', style: { overflowWrap: 'anywhere' }, text: e.endpoint })),
        h('div', { class: 'small muted', text: 'Teradata Enterprise MCP ' + e.version + (srv.version ? ' · server ' + srv.version : '') + (e.tool_count != null ? ' · ' + e.tool_count + ' tools, ' + e.read_only_count + ' read-only' : '') + (e.connection_id ? ' · connection ' + (e.connection_name || e.connection_id) : e.namespace ? ' · namespace ' + e.namespace : '') + (e.app_users ? ' · offered to app users' : '') + (e.checked_at ? ' · tested ' + fmtAgo(e.checked_at) : '') }),
        e.status === 'error' && e.status_detail ? h('div', { class: 'notice danger small', text: e.status_detail }) : null,
        h('div', { class: 'row' }, test, tools, open), list);
    }
    function tdConn(c, res) {
      const t = td && td.teradata;
      const connect = h('button', { class: 'btn btn-sm' + (t ? '' : ' btn-primary'), type: 'button', disabled: !c.entitled }, icon(t ? 'settings' : 'plus'), h('span', { text: t ? 'Change connection' : 'Connect Teradata' }));
      connect.addEventListener('click', function () { tdForm(c, res); });
      if (!t) {
        return h('div', { class: 'stack' }, h('p', { class: 'small muted', text: (res ? 'Running as a compute allocation. ' : '') + 'Connect a Teradata Database system to run Teradata SQL here and from AI agents' + (res ? '.' : ', when you enable it or later.') }),
          h('div', { class: 'row' }, connect, cloudButton(c, res)));
      }
      const kind = t.status === 'ok' ? 'ok' : t.status === 'error' ? 'danger' : 'warn';
      const check = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Checking…' }, icon('refresh'), h('span', { text: 'Check now' }));
      check.addEventListener('click', function () {
        busy(check, async function () {
          const r = await cp(ctx.orgId, tdPath + ':check', { method: 'POST' });
          td = r;
          if (r.ok) toast('Teradata answered SELECT 1'); else toast(r.error || 'The check failed', 'error');
          if (el.isConnected) draw();
        });
      });
      const qs = t.method === 'query_service';
      return h('div', { class: 'stack' },
        h('div', { class: 'row' }, h('span', { class: 'badge ' + kind, text: t.status === 'ok' ? 'Teradata connected' : t.status === 'error' ? 'Teradata check failed' : 'Teradata not checked yet' }),
          h('span', { class: 'mono small', style: { overflowWrap: 'anywhere' }, text: qs ? t.base_url + ' · ' + t.system : t.host + ':' + t.port })),
        h('div', { class: 'small muted', text: (qs ? 'Query Service (HTTPS) · ' + ({ basic: 'password', bearer: 'token', lake: 'VantageCloud Lake key' }[t.auth] || t.auth) + ' · ' : 'Native driver · ') + 'User ' + t.user + (t.database ? ' · database ' + t.database : '') + (t.cloud_environment ? ' · environment ' + t.cloud_environment : '') + (t.checked_at ? ' · checked ' + fmtAgo(t.checked_at) : '') }),
        qs && t.tls === 'unverified' ? h('div', { class: 'notice warn small', text: "Encrypted, but the server's certificate isn't verified." }) : null,
        t.status === 'error' && t.status_detail ? h('div', { class: 'notice danger small', text: t.status_detail }) : null,
        h('div', { class: 'row' }, check, connect, cloudButton(c, res),
          res && res.state === 'ready' ? h('a', { class: 'btn btn-sm', href: ctx.base + '/teradata' }, icon('sql'), h('span', { text: 'Teradata SQL' })) : null));
    }
    // The project's Teradata cloud account (ClearScape Analytics Experience) and its environments.
    function cloudButton(c, res) {
      const a = tdc && tdc.account;
      const b = h('button', { class: 'btn btn-sm', type: 'button', disabled: !c.entitled }, icon(a ? 'engine' : 'plus'), h('span', { text: a ? 'Teradata cloud' : 'Connect Teradata cloud' }));
      b.addEventListener('click', function () { if (a) cloudPanel(c, res); else cloudConnect(c, res); });
      return b;
    }
    function cloudConnect(c, res) {
      const tok = h('input', { id: 'tdc-token', type: 'password', autocomplete: 'off', spellcheck: 'false', maxlength: '4096', placeholder: 'Paste the API token' });
      const auto = h('input', { type: 'checkbox', id: 'tdc-auto' });
      const err = h('div', { class: 'form-error' });
      const save = h('button', { class: 'btn btn-primary', type: 'submit', 'data-busy': 'Connecting…' }, icon('bolt'), h('span', { text: 'Connect' }));
      const form = h('form', { class: 'card mt', novalidate: true },
        h('h2', { text: 'Connect Teradata cloud' }),
        h('p', { class: 'small muted', text: 'Strata lists, starts and stops your ClearScape Analytics Experience environments with its API token, and can attach one to Elastic Compute. The token is checked, kept in the secret store and never shown again. It works only for this project.' }),
        h('div', { class: 'field' }, h('label', { for: 'tdc-token', text: 'ClearScape Analytics Experience API token' }), tok,
          h('div', { class: 'hint', text: 'Sign in to ClearScape Analytics Experience and copy your API token (docs: Teradata cloud).' })),
        h('div', { class: 'field' }, h('label', { class: 'row', for: 'tdc-auto' }, auto, h('span', { text: 'Start the attached environment when a query finds it stopped (auto-start)' }))),
        err, h('div', { class: 'row' }, save, h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { tdHost.replaceChildren(); } })));
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        if (!tok.value.trim()) { mount(err, errorBox({ message: 'Paste the API token' })); return; }
        busy(save, async function () {
          tdc = await cp(ctx.orgId, tdPath + '/cloud', { method: 'PUT', body: { token: tok.value.trim(), auto_start: auto.checked } });
          tok.value = '';
          if (!el.isConnected) return;
          toast('Teradata cloud connected');
          draw();
          await cloudPanel(c, res, tdc.environments);
        }, err);
      });
      mount(tdHost, form);
      form.scrollIntoView({ behavior: 'smooth', block: 'start' });
      tok.focus();
    }
    async function cloudPanel(c, res, preloaded) {
      const list = h('div', { class: 'stack' }, loading('Loading environments…'));
      const opHost = h('div', { class: 'op-host' });
      const formHost = h('div');
      const err = h('div', { class: 'form-error' });
      const a = (tdc && tdc.account) || {};
      const auto = h('input', { type: 'checkbox', id: 'tdc-auto2', checked: !!a.auto_start });
      auto.addEventListener('change', async function () {
        try {
          tdc = await cp(ctx.orgId, tdPath + '/cloud', { method: 'PATCH', body: { auto_start: auto.checked } });
          toast(auto.checked ? 'Auto-start is on' : 'Auto-start is off');
        } catch (e) { if (e instanceof Halt) throw e; auto.checked = !auto.checked; mount(err, errorBox(e)); }
      });
      const refresh = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Refreshing…' }, icon('refresh'), h('span', { text: 'Refresh' }));
      refresh.addEventListener('click', function () { busy(refresh, function () { return fill(); }, err); });
      const create = h('button', { class: 'btn btn-sm', type: 'button' }, icon('plus'), h('span', { text: 'Create environment' }));
      create.addEventListener('click', function () { createForm(); });
      const disconnect = h('button', { class: 'btn btn-sm btn-danger', type: 'button', 'data-busy': 'Disconnecting…', text: 'Disconnect' });
      disconnect.addEventListener('click', function () {
        busy(disconnect, async function () {
          const ok = await confirmBox({ title: 'Disconnect Teradata cloud?', danger: true, confirmText: 'Disconnect',
            message: 'Strata forgets the API token. Your environments keep running or stay stopped, and an attached environment stays attached.' });
          if (!ok) return;
          tdc = await cp(ctx.orgId, tdPath + '/cloud', { method: 'DELETE' });
          tdHost.replaceChildren();
          toast('Teradata cloud disconnected');
          draw();
        }, err);
      });
      const card = h('div', { class: 'card mt' },
        h('div', { class: 'row' }, h('h2', { class: 'grow', text: 'Teradata cloud environments' }), refresh),
        h('p', { class: 'small muted', text: 'Your ClearScape Analytics Experience environments. Start and Stop run as operations (see Operations). Use attaches one to Elastic Compute after Strata signs in with SELECT 1.' }),
        h('div', { class: 'field' }, h('label', { class: 'row', for: 'tdc-auto2' }, auto, h('span', { text: 'Auto-start: a query that finds the attached environment stopped starts it and waits' }))),
        opHost, list, formHost, err,
        h('div', { class: 'row' }, create, h('span', { class: 'grow' }), disconnect, h('button', { class: 'btn btn-sm', type: 'button', text: 'Close', onclick: function () { tdHost.replaceChildren(); } })));
      mount(tdHost, card);
      card.scrollIntoView({ behavior: 'smooth', block: 'start' });
      async function fill(items) {
        if (!items) {
          try {
            const r = await cp(ctx.orgId, tdPath + '/cloud/environments');
            items = r.items || [];
            tdc = Object.assign({}, tdc, { attached_environment: r.attached_environment });
          } catch (e) { if (e instanceof Halt) throw e; mount(list, errorBox(e, "We couldn't list the environments")); return; }
        }
        if (!el.isConnected) return;
        if (!items.length) { mount(list, h('p', { class: 'small muted', text: 'No environments in this account yet. Create one here or in ClearScape Analytics Experience.' })); return; }
        mount(list, items.map(envRow));
      }
      function envRow(e) {
        const kind = e.ready ? 'ok' : e.stopped ? 'plain' : 'warn';
        const attached = tdc && tdc.attached_environment === e.name;
        const act = function (verb) {
          const b = h('button', { class: 'btn btn-sm' + (verb === 'start' ? ' btn-primary' : ''), type: 'button', 'data-busy': verb === 'start' ? 'Starting…' : 'Stopping…' }, icon(verb === 'start' ? 'play' : 'pause'), h('span', { text: verb === 'start' ? 'Start' : 'Stop' }));
          b.addEventListener('click', function () {
            busy(b, async function () {
              const r = await cp(ctx.orgId, tdPath + '/cloud/environments/' + enc(e.name) + ':' + verb, { method: 'POST' });
              const op = await trackOp(ctx, r.operation.id, opHost, (verb === 'start' ? 'Starting ' : 'Stopping ') + e.name, function () { return fill(); });
              if (op.state === 'succeeded') toast(e.name + (verb === 'start' ? ' is running' : ' is stopped'));
              await fill();
            }, err);
          });
          return b;
        };
        const use = h('button', { class: 'btn btn-sm', type: 'button', disabled: !e.ready || !e.host, title: !e.ready ? 'Start it first' : !e.host ? 'No usable host' : null }, icon('bolt'), h('span', { text: attached ? 'Attach again' : 'Use this environment' }));
        use.addEventListener('click', function () { useForm(e); });
        return h('div', { class: 'td-env' },
          h('div', { class: 'row' }, h('strong', { style: { overflowWrap: 'anywhere' }, text: e.name }), h('span', { class: 'badge ' + kind, text: e.state }), attached ? h('span', { class: 'badge info', text: 'Attached' }) : null,
            e.region ? h('span', { class: 'small muted', text: e.region }) : null),
          h('div', { class: 'mono small muted', style: { overflowWrap: 'anywhere' }, text: e.host || 'no host yet' }),
          h('div', { class: 'row' }, e.ready ? act('stop') : act('start'), use));
      }
      function useForm(e) {
        const user = h('input', { id: 'tdu-user', type: 'text', value: 'demo_user', maxlength: '128', autocomplete: 'off', spellcheck: 'false' });
        const pw = h('input', { id: 'tdu-pw', type: 'password', autocomplete: 'new-password', maxlength: '1024', placeholder: td && td.teradata ? 'Empty: keep the saved password' : 'The password chosen for the environment' });
        const method = h('select', { id: 'tdu-method' }, h('option', { value: 'native', text: 'Native driver (teradatasql)' }), h('option', { value: 'query_service', text: 'Query Service (HTTPS REST)' }));
        const ferr = h('div', { class: 'form-error' });
        const go_ = h('button', { class: 'btn btn-primary', type: 'submit', 'data-busy': 'Connecting…' }, icon('bolt'), h('span', { text: res ? 'Check and attach' : 'Check, attach and enable Elastic Compute' }));
        const f = h('form', { class: 'card mt', novalidate: true }, h('h3', { text: 'Use ' + e.name }),
          h('p', { class: 'small muted', style: { overflowWrap: 'anywhere' }, text: 'Host ' + e.host + '. The password is the database password chosen when the environment was created (it is dbc\'s and demo_user\'s).' }),
          h('div', { class: 'form-grid' }, h('div', { class: 'field' }, h('label', { for: 'tdu-user', text: 'User' }), user),
            h('div', { class: 'field' }, h('label', { for: 'tdu-pw', text: 'Password' }), pw),
            h('div', { class: 'field' }, h('label', { for: 'tdu-method', text: 'Connect with' }), method)),
          ferr, h('div', { class: 'row' }, go_, h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { formHost.replaceChildren(); } })));
        f.addEventListener('submit', function (ev) {
          ev.preventDefault();
          busy(go_, async function () {
            const body = { user: user.value.trim() || 'demo_user', method: method.value };
            if (pw.value) body.password = pw.value;
            const r = await cp(ctx.orgId, tdPath + '/cloud/environments/' + enc(e.name) + ':use', { method: 'POST', body: body });
            pw.value = '';
            td = r; tdc = r.cloud;
            formHost.replaceChildren();
            toast(e.name + ' is attached. Teradata answered SELECT 1.');
            if (!res) await doEnable(c); else { draw(); await fill(); }
          }, ferr);
        });
        mount(formHost, f);
        user.focus();
      }
      function createForm() {
        const name = h('input', { id: 'tdn-name', type: 'text', maxlength: '64', autocomplete: 'off', spellcheck: 'false', placeholder: 'demo' });
        const region = h('input', { id: 'tdn-region', type: 'text', maxlength: '32', value: (tdc && tdc.default_region) || 'us-central', autocomplete: 'off', spellcheck: 'false' });
        const pw = h('input', { id: 'tdn-pw', type: 'password', autocomplete: 'new-password', maxlength: '128' });
        const ferr = h('div', { class: 'form-error' });
        const go_ = h('button', { class: 'btn btn-primary', type: 'submit', 'data-busy': 'Creating…' }, icon('plus'), h('span', { text: 'Create' }));
        const f = h('form', { class: 'card mt', novalidate: true }, h('h3', { text: 'Create an environment' }),
          h('p', { class: 'small muted', text: 'It is created in your ClearScape Analytics Experience account, within its limits. Note the password: it becomes the password of dbc and demo_user. Strata keeps it only if you use the environment.' }),
          h('div', { class: 'form-grid' }, h('div', { class: 'field' }, h('label', { for: 'tdn-name', text: 'Name' }), name, h('div', { class: 'hint', text: 'Letters, digits, - and _.' })),
            h('div', { class: 'field' }, h('label', { for: 'tdn-region', text: 'Region' }), region),
            h('div', { class: 'field' }, h('label', { for: 'tdn-pw', text: 'Database password' }), pw, h('div', { class: 'hint', text: 'At least 8 characters.' }))),
          ferr, h('div', { class: 'row' }, go_, h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { formHost.replaceChildren(); } })));
        f.addEventListener('submit', function (ev) {
          ev.preventDefault();
          if (!name.value.trim() || pw.value.length < 8) { mount(ferr, errorBox({ message: 'Enter a name and a password of at least 8 characters' })); return; }
          busy(go_, async function () {
            await cp(ctx.orgId, tdPath + '/cloud/environments', { method: 'POST', body: { name: name.value.trim(), region: region.value.trim(), password: pw.value } });
            pw.value = '';
            formHost.replaceChildren();
            toast('Creating ' + name.value.trim() + '. It takes a few minutes: Refresh to see it running.');
            await fill();
          }, ferr);
        });
        mount(formHost, f);
        name.focus();
      }
      await fill(preloaded);
    }

    function tdForm(c, res, want) {
      const t = (td && td.teradata) || null;
      const tqs = !!(t && t.method === 'query_service');
      const start = want || (tqs ? 'query_service' : 'native');
      const inp = function (id, type, value, extra) { return h('input', Object.assign({ id: id, type: type, value: value == null ? '' : String(value), autocomplete: 'off', spellcheck: 'false' }, extra || {})); };
      const sel = function (id, opts, cur) { return h('select', { id: id }, opts.map(function (o) { const v = Array.isArray(o) ? o[0] : o; return h('option', { value: v, selected: v === cur, text: Array.isArray(o) ? o[1] : o }); })); };
      const method = sel('td-method', CONNECT_WITH, start);
      method.addEventListener('change', function () { if (method.value === 'emcp') emcpForm(c, res); });
      const host = inp('td-host', 'text', t && !tqs ? t.host : '', { placeholder: 'myenv-abc123.env.clearscape.teradata.com', maxlength: '253' });
      const port = inp('td-port', 'number', t && !tqs ? t.port : 1025, { min: '1', max: '65535' });
      const user = inp('td-user', 'text', t ? t.user : '', { placeholder: 'demo_user', maxlength: '128' });
      const pw = inp('td-pw', 'password', '', { autocomplete: 'new-password', maxlength: '1024', placeholder: t ? 'Leave empty to keep the saved password' : '' });
      const dbn = inp('td-db', 'text', t ? (t.database || '') : '', { placeholder: 'Optional, e.g. demo_user', maxlength: '128' });
      const logmech = sel('td-logmech', ['TD2', 'LDAP'], t && t.logmech !== 'JWT' ? t.logmech : 'TD2');
      const sslmode = sel('td-ssl', ['PREFER', 'REQUIRE', 'VERIFY-CA', 'VERIFY-FULL', 'ALLOW', 'DISABLE'], t && !tqs ? t.sslmode : 'PREFER');
      const encrypt = h('input', { type: 'checkbox', id: 'td-enc', checked: t && !tqs ? t.encryptdata : true });
      // Query Service
      const baseUrl = inp('td-base', 'text', tqs ? t.base_url : '', { inputmode: 'url', placeholder: 'https://myenv-abc123.env.clearscape.teradata.com:1443', maxlength: '300' });
      const system = inp('td-system', 'text', tqs ? t.system : 'local', { maxlength: '64' });
      const auth = sel('td-auth', [['basic', 'User and password'], ['bearer', 'Bearer token (JWT)'], ['lake', 'VantageCloud Lake access token and key']], tqs ? t.auth : 'basic');
      const token = inp('td-token', 'password', '', { maxlength: '8192', placeholder: tqs && t.auth === 'bearer' ? 'Leave empty to keep the saved token' : 'eyJ…' });
      const orgId = inp('td-org', 'text', tqs ? (t.org_id || '') : '', { maxlength: '64', placeholder: 'Organization ID from the Lake Console' });
      const keyId = inp('td-kid', 'text', tqs ? (t.key_id || '') : '', { maxlength: '64', placeholder: 'primary' });
      const pat = inp('td-pat', 'password', '', { maxlength: '2000', placeholder: tqs && t.auth === 'lake' ? 'Leave empty to keep the saved one' : '' });
      const pkey = h('textarea', { id: 'td-pkey', class: 'mono small', rows: '4', spellcheck: 'false', autocomplete: 'off', maxlength: '10000', placeholder: '-----BEGIN PRIVATE KEY-----' });
      const tls = sel('td-tls', [['verify', 'Verify the certificate (recommended)'], ['ca', 'Verify against my CA certificate'], ['unverified', 'Encrypt, but don\'t verify the certificate']], tqs ? t.tls : 'verify');
      const caPem = h('textarea', { id: 'td-ca', class: 'mono small', rows: '4', spellcheck: 'false', autocomplete: 'off', maxlength: '20000', placeholder: '-----BEGIN CERTIFICATE-----' });
      const err = h('div', { class: 'form-error' });
      const save = h('button', { class: 'btn btn-primary', type: 'submit', 'data-busy': 'Connecting…' }, icon('bolt'), h('span', { text: res ? 'Check and save' : 'Check, save and enable Elastic Compute' }));
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { tdHost.replaceChildren(); } });
      const remove = t ? h('button', { class: 'btn btn-danger', type: 'button', 'data-busy': 'Removing…', text: 'Remove connection' }) : null;
      const field = function (label, id, input, hint) { return h('div', { class: 'field' }, h('label', { for: id, text: label }), input, hint ? h('div', { class: 'hint', text: hint }) : null); };
      const nativeBox = h('div', null,
        h('div', { class: 'form-grid' }, field('Host', 'td-host', host, 'A public host name or address; private addresses are refused.'), field('Port', 'td-port', port, '1025 unless your system says otherwise.'), field('Logon mechanism', 'td-logmech', logmech)),
        h('div', { class: 'form-grid two' }, field('TLS', 'td-ssl', sslmode, 'PREFER uses TLS when the system offers it. VERIFY-FULL also checks the certificate against the host name.'),
          h('div', { class: 'field' }, h('label', { class: 'row', for: 'td-enc' }, encrypt, h('span', { text: 'Encrypt data in transit (encryptdata)' })))));
      const caField = field('CA certificate (PEM)', 'td-ca', caPem, tqs && t.ca_set ? 'Leave empty to keep the saved certificate.' : null);
      const tokenField = field('Token', 'td-token', token, 'Sent as Authorization: Bearer. A token that expires stops working.');
      const lakeBox = h('div', { class: 'form-grid' }, field('Organization ID', 'td-org', orgId), field('Key name (kid)', 'td-kid', keyId),
        field('Access token (PAT)', 'td-pat', pat), field('Private key (PEM)', 'td-pkey', pkey, 'The .pem the Lake Console downloads. Strata signs a one-hour token per request; the key stays in the secret store.'));
      const qsBox = h('div', null,
        h('div', { class: 'form-grid' }, field('Query Service URL', 'td-base', baseUrl, 'https only. ClearScape: https://<host>:1443. VantageCloud Lake: https://<site>/api/tdrest.'),
          field('System', 'td-system', system, 'ClearScape: local. Lake: the environment name.'), field('Sign in with', 'td-auth', auth)),
        tokenField, lakeBox, field('TLS', 'td-tls', tls), caField);
      const pwField = field('Password', 'td-pw', pw);
      function sync() {
        const q = method.value === 'query_service';
        nativeBox.hidden = q; qsBox.hidden = !q;
        const a = auth.value;
        tokenField.hidden = !q || a !== 'bearer';
        lakeBox.hidden = !q || a !== 'lake';
        pwField.hidden = q && a !== 'basic';
        caField.hidden = !q || tls.value !== 'ca';
      }
      [method, auth, tls].forEach(function (x) { x.addEventListener('change', sync); });
      const form = h('form', { class: 'card mt', novalidate: true },
        h('h2', { text: t ? 'Teradata connection' : 'Connect Teradata to Elastic Compute' }),
        h('p', { class: 'small muted', text: 'Strata signs in and runs SELECT 1 before it saves anything. Passwords, tokens and keys are kept in the secret store and never shown again. No Teradata system? A free ClearScape Analytics Experience environment works: use its host, user demo_user and the password you chose for it, or connect Teradata cloud.' }),
        h('div', { class: 'form-grid' }, field('Connect with', 'td-method', method, 'The driver and Query Service run the same teradata_* tools; Query Service needs no driver on this server. Enterprise MCP brings Teradata’s own tools.'), field('User', 'td-user', user), field('Default database', 'td-db', dbn)),
        pwField, nativeBox, qsBox,
        err,
        h('div', { class: 'row' }, save, cancel, h('span', { class: 'grow' }), remove));
      sync();
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        const q = method.value === 'query_service';
        const a = auth.value;
        const same = t && (t.method || 'native') === method.value && (!q || t.auth === a);
        if (q ? !baseUrl.value.trim() : !host.value.trim()) { mount(err, errorBox({ message: q ? 'Enter the Query Service URL' : 'Enter the host', next_step: 'They come from your Teradata system (on ClearScape: the environment page).' })); return; }
        if ((!q || a !== 'bearer') && !user.value.trim()) { mount(err, errorBox({ message: 'Enter the user' })); return; }
        if (!same && ((!q || a === 'basic') ? !pw.value : a === 'bearer' ? !token.value : !(pat.value && pkey.value))) { mount(err, errorBox({ message: a === 'lake' && q ? 'Enter the access token and the private key' : a === 'bearer' && q ? 'Enter the token' : 'Enter the password' })); return; }
        busy(save, async function () {
          let body;
          if (q) {
            body = { method: 'query_service', base_url: baseUrl.value.trim(), system: system.value.trim() || 'local', auth: a, tls: tls.value, user: user.value.trim() || null, database: dbn.value.trim() || null, logmech: logmech.value };
            if (tls.value === 'ca') body.ca_pem = caPem.value.trim() || null;
            if (a === 'basic' && pw.value) body.password = pw.value;
            if (a === 'bearer' && token.value) body.token = token.value;
            if (a === 'lake') { body.org_id = orgId.value.trim(); body.key_id = keyId.value.trim(); if (pat.value) body.pat = pat.value; if (pkey.value) body.private_key = pkey.value; }
          } else {
            body = { host: host.value.trim(), port: Number(port.value) || 1025, user: user.value.trim(), database: dbn.value.trim() || null,
              logmech: logmech.value, sslmode: sslmode.value, encryptdata: encrypt.checked };
            if (pw.value) body.password = pw.value;
          }
          td = await cp(ctx.orgId, tdPath, { method: 'PUT', body: body });
          pw.value = ''; token.value = ''; pat.value = ''; pkey.value = '';
          if (!el.isConnected) return;
          tdHost.replaceChildren();
          toast('Teradata answered SELECT 1. The connection is saved.');
          if (!res) await doEnable(c); else load();
        }, err);
      });
      if (remove) remove.addEventListener('click', function () {
        busy(remove, async function () {
          const ok = await confirmBox({ title: 'Remove the Teradata connection?', danger: true, confirmText: 'Remove',
            message: 'Elastic Compute goes back to a plain compute allocation, and the teradata_* tools leave your agents and the assistant. Nothing in the Teradata system changes.' });
          if (!ok) return;
          td = await cp(ctx.orgId, tdPath, { method: 'DELETE' });
          tdHost.replaceChildren();
          toast('Teradata connection removed');
          load();
        }, err);
      });
      mount(tdHost, form);
      form.scrollIntoView({ behavior: 'smooth', block: 'start' });
      (start === 'query_service' ? baseUrl : host).focus();
    }
    // Teradata Enterprise MCP: the third way next to the driver and Query Service. Strata lists its
    // tools before it saves anything; the token is write-only.
    function emcpForm(c, res) {
      const e = (em && em.emcp) || null;
      const inp = function (id, type, value, extra) { return h('input', Object.assign({ id: id, type: type, value: value == null ? '' : String(value), autocomplete: 'off', spellcheck: 'false' }, extra || {})); };
      const sel = function (id, opts, cur) { return h('select', { id: id }, opts.map(function (o) { return h('option', { value: o[0], selected: o[0] === cur, text: o[1] }); })); };
      const field = function (label, id, input, hint) { return h('div', { class: 'field' }, h('label', { for: id, text: label }), input, hint ? h('div', { class: 'hint', text: hint }) : null); };
      const method = sel('em-method', CONNECT_WITH, 'emcp');
      method.addEventListener('change', function () { if (method.value !== 'emcp') tdForm(c, res, method.value); });
      const baseUrl = inp('em-base', 'text', e ? e.base_url : '', { inputmode: 'url', placeholder: 'https://mcp.example.com', maxlength: '300' });
      const version = sel('em-version', [['4.0.0', '4.0.0 — Teradata AI Studio 1.4'], ['3.0.0', '3.0.0 — Enterprise MCP Software, or on TMS'], ['detect', 'Detect from the server']], e ? e.version : '4.0.0');
      const token = inp('em-token', 'password', '', { maxlength: '8192', placeholder: e ? 'Leave empty to keep the saved token' : 'eyJ…' });
      const target = sel('em-target', [['none', 'The server’s own default'], ['existing', 'A connection saved in Enterprise MCP'], ['create', 'Create a connection now']], e && e.connection_id ? 'existing' : 'none');
      const ns = inp('em-ns', 'text', e ? (e.namespace || '') : '', { maxlength: '64', placeholder: 'Optional, e.g. teradata-base' });
      const cid = inp('em-cid', 'text', e ? (e.connection_id || '') : '', { maxlength: '128', placeholder: 'The connection’s ID' });
      const cName = inp('em-cname', 'text', '', { maxlength: '100', placeholder: 'sales-prod' });
      const cHost = inp('em-chost', 'text', '', { maxlength: '253', placeholder: 'sales.example.com' });
      const cMech = sel('em-cmech', [['td2', 'TD2'], ['ldap', 'LDAP']], 'td2');
      const cUser = inp('em-cuser', 'text', '', { maxlength: '128', placeholder: 'svc_sales' });
      const cPw = inp('em-cpw', 'password', '', { autocomplete: 'new-password', maxlength: '1024' });
      const cPats = inp('em-cpats', 'text', 'teradata-base', { maxlength: '400', placeholder: 'teradata-base, teradata-dba' });
      const cAdmin = inp('em-cadmin', 'password', '', { maxlength: '8192', placeholder: 'Optional: an admin JWT, if the token above can’t create connections' });
      const allow = inp('em-allow', 'text', e ? (e.read_only_tools || []).join(', ') : '', { maxlength: '4000', placeholder: 'Optional, e.g. qlty_*, base_columnDescription' });
      const appUsers = h('input', { type: 'checkbox', id: 'em-app', checked: !!(e && e.app_users) });
      const err = h('div', { class: 'form-error' });
      const save = h('button', { class: 'btn btn-primary', type: 'submit', 'data-busy': 'Connecting…' }, icon('bolt'), h('span', { text: res ? 'Test and save' : 'Test, save and enable Elastic Compute' }));
      const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { tdHost.replaceChildren(); } });
      const remove = e ? h('button', { class: 'btn btn-danger', type: 'button', 'data-busy': 'Removing…', text: 'Remove Enterprise MCP' }) : null;
      const targetField = field('Target system', 'em-target', target, 'A connection binds every request to a system saved in Enterprise MCP, so no database credentials pass through agents.');
      const nsField = field('Namespace (tool group)', 'em-ns', ns, 'Limits the tools to one functional group. Empty: the standard endpoint.');
      const cidField = field('Connection ID', 'em-cid', cid);
      const createBox = h('div', { class: 'stack' },
        h('p', { class: 'small muted', text: 'Strata asks Enterprise MCP to create the connection (POST /connections), tests it, and keeps only its ID. The password goes to Enterprise MCP once and is never stored by Strata: change it in Enterprise MCP later.' }),
        h('div', { class: 'form-grid' }, field('Connection name', 'em-cname', cName), field('Teradata Database host', 'em-chost', cHost), field('Logon mechanism', 'em-cmech', cMech)),
        h('div', { class: 'form-grid' }, field('User', 'em-cuser', cUser), field('Password', 'em-cpw', cPw), field('Allowed tool groups', 'em-cpats', cPats, 'Comma-separated, e.g. teradata-base, teradata-dba.')),
        field('Admin token (optional)', 'em-cadmin', cAdmin, 'A public connection needs admin access. Used once, not kept.'));
      function sync() {
        const four = version.value !== '3.0.0';
        targetField.hidden = !four;
        if (!four) target.value = 'none';
        cidField.hidden = target.value !== 'existing';
        createBox.hidden = target.value !== 'create';
        nsField.hidden = target.value !== 'none';
      }
      [version, target].forEach(function (x) { x.addEventListener('change', sync); });
      const form = h('form', { class: 'card mt', novalidate: true },
        h('h2', { text: e ? 'Teradata Enterprise MCP' : 'Connect Teradata Enterprise MCP' }),
        h('p', { class: 'small muted', text: 'Strata connects as an MCP client, lists the server’s tools, and offers them as tdmcp_* to your agents, the assistant and the terminal. Tools the server marks read-only run for read-only callers; anything else needs a read-write agent token or your approval. The token is kept in the secret store and never shown again; Enterprise MCP’s own access rules still apply.' }),
        h('div', { class: 'form-grid' }, field('Connect with', 'em-method', method), field('Server address', 'em-base', baseUrl, 'https only. Strata adds /mcp and the rest.'), field('Version', 'em-version', version, 'Which Enterprise MCP you run: the endpoints differ.')),
        field('Access token', 'em-token', token, 'The JWT or bearer token Enterprise MCP gave you. Sent as Authorization: Bearer, only to this server.'),
        h('div', { class: 'form-grid two' }, targetField, nsField, cidField),
        createBox,
        field('Also read-only', 'em-allow', allow, 'Tools the server doesn’t mark read-only that only read, by name (or a prefix ending in *). Read-only callers then get them too.'),
        h('div', { class: 'field' }, h('label', { class: 'row', for: 'em-app' }, appUsers, h('span', { text: 'Offer the read-only tools to your app’s signed-in users (OAuth MCP clients). They run with this project’s token, not as the user.' }))),
        err,
        h('div', { class: 'row' }, save, cancel, h('span', { class: 'grow' }), remove));
      sync();
      const list = function (s) { return s.split(',').map(function (x) { return x.trim(); }).filter(Boolean); };
      form.addEventListener('submit', function (ev) {
        ev.preventDefault();
        if (!baseUrl.value.trim()) { mount(err, errorBox({ message: 'Enter the server address', next_step: 'It is the https address of your Enterprise MCP server.' })); return; }
        if (!e && !token.value.trim()) { mount(err, errorBox({ message: 'Enter the access token' })); return; }
        if (target.value === 'existing' && !cid.value.trim()) { mount(err, errorBox({ message: 'Enter the connection ID' })); return; }
        if (target.value === 'create' && !(cName.value.trim() && cHost.value.trim() && cUser.value.trim() && cPw.value)) { mount(err, errorBox({ message: 'Enter the connection’s name, host, user and password' })); return; }
        busy(save, async function () {
          const body = { base_url: baseUrl.value.trim(), version: version.value, read_only_tools: list(allow.value), app_users: appUsers.checked };
          if (token.value.trim()) body.token = token.value.trim();
          if (target.value === 'none' && ns.value.trim()) body.namespace = ns.value.trim();
          if (target.value === 'existing') body.connection_id = cid.value.trim();
          if (target.value === 'create') {
            body.create_connection = { connection_name: cName.value.trim(), system_hostname: cHost.value.trim(), log_mech: cMech.value, username: cUser.value.trim(), password: cPw.value, allowed_tool_patterns: list(cPats.value) };
            if (cAdmin.value.trim()) body.create_connection.admin_token = cAdmin.value.trim();
          }
          const r = await cp(ctx.orgId, emPath, { method: 'PUT', body: body });
          token.value = ''; cPw.value = ''; cAdmin.value = '';
          em = r;
          if (!el.isConnected) return;
          tdHost.replaceChildren();
          toast('Enterprise MCP answered: ' + r.summary.tool_count + ' tools (' + r.summary.read_only_count + ' read-only). Saved.');
          if (!res) await doEnable(c); else load();
        }, err);
      });
      if (remove) remove.addEventListener('click', function () {
        busy(remove, async function () {
          const ok = await confirmBox({ title: 'Remove Enterprise MCP?', danger: true, confirmText: 'Remove',
            message: 'The tdmcp_* tools leave your agents, the assistant and the terminal, and Strata forgets the token. Nothing changes in Enterprise MCP (a connection Strata created stays there).' });
          if (!ok) return;
          em = await cp(ctx.orgId, emPath, { method: 'DELETE' });
          tdHost.replaceChildren();
          toast('Enterprise MCP removed');
          load();
        }, err);
      });
      mount(tdHost, form);
      form.scrollIntoView({ behavior: 'smooth', block: 'start' });
      baseUrl.focus();
    }
    async function follow(opId, title) {
      liveId = opId;
      const op = await trackOp(ctx, opId, live, title, function () { load(); });
      load();
      return op;
    }
    async function doEnable(c) {
      const r = await cp(ctx.orgId, projPath(ctx, '/services'), { method: 'POST', body: { service: c.service } });
      session.set('strata.svcop.' + r.operation.id, c.service);
      const deps = (c.dependencies || []).filter(function (d) { return !(data.items || []).some(function (x) { return x.kind === 'service' && x.service === d; }); });
      load();
      const op = await follow(r.operation.id, 'Enabling ' + c.display_name + (deps.length ? ' (and ' + deps.map(depName).join(', ') + ')' : ''));
      if (op.state === 'succeeded') toast(c.display_name + ' is enabled');
    }
    function enable(c, btn) {
      busy(btn, function () { return doEnable(c); });
    }
    function disable(c, btn) {
      busy(btn, async function () {
        const path = projPath(ctx, '/services/' + enc(c.service));
        let impact = null;
        try {
          const r0 = await cp(ctx.orgId, path, { method: 'DELETE' });
          session.set('strata.svcop.' + r0.operation.id, c.service);
          await follow(r0.operation.id, 'Disabling ' + c.display_name);
          return;
        } catch (e) {
          if (!(e.status === 409 && e.body && e.body.confirm_required)) throw e;
          impact = e.body.impact || {};
        }
        const ents = impact.entities || [];
        const ok = await confirmBox({ title: 'Disable ' + c.display_name + '?', danger: true, confirmText: 'Disable',
          message: h('div', { class: 'stack' },
            h('div', { class: 'notice warn' }, h('strong', { text: 'What happens to the data' }), h('span', { class: 'small', text: impact.data_retention || 'Data held by this engine may be deleted.' })),
            ents.length ? h('p', { class: 'small' }, 'These are removed too: ', ents.map(function (x, i) { return [i ? ', ' : '', h('code', { text: x.name }), ' (' + x.kind + ')']; })) : null) });
        if (!ok) return;
        const r = await cp(ctx.orgId, path + '?confirm=true', { method: 'DELETE' });
        session.set('strata.svcop.' + r.operation.id, c.service);
        const op = await follow(r.operation.id, 'Disabling ' + c.display_name);
        if (op.state === 'succeeded') toast(c.display_name + ' is disabled');
      });
    }
    async function loadHistory() {
      let ops;
      try { ops = ((await cp(ctx.orgId, projPath(ctx, '/operations?limit=100'))) || {}).items || []; }
      catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(history, errorBox(e, "We couldn't load recent changes")); return; }
      if (!el.isConnected) return;
      ops = ops.filter(function (o) { return /^service\./.test(o.type); }).slice(0, 15);
      const byRes = {};
      (data.items || []).forEach(function (r) { byRes[r.id] = r.service; });
      const svcOf = function (o) { return session.get('strata.svcop.' + o.id) || byRes[o.resource_id] || ((o.result && o.result.ready) || []).slice(-1)[0] || null; };
      const running = ops.find(function (o) { return OP_DONE.indexOf(o.state) < 0; });
      if (running && running.id !== liveId) { const s = svcOf(running); follow(running.id, (running.type === 'service.disable' ? 'Disabling ' : 'Enabling ') + (s ? nameOf(s) : 'an engine')).catch(function (e) { if (!(e instanceof Halt) && el.isConnected) mount(live, errorBox(e)); }); }
      if (!ops.length) { mount(history, h('p', { class: 'muted small', text: 'No engine changes yet.' })); return; }
      mount(history, ops.map(function (o) {
        const s = svcOf(o);
        const body = h('div', { class: 'op-item-body' });
        const d = h('details', { class: 'op-item' },
          h('summary', null, h('span', { class: 'op-item-title' }, h('strong', { text: (o.type === 'service.disable' ? 'Disable ' : 'Enable ') + (s ? nameOf(s) : 'engine') }),
            h('span', { class: 'small muted', text: ' · ' + fmtAgo(o.created_at) })), opBadge(o.state)),
          body);
        d.addEventListener('toggle', function () {
          if (!d.open || body.childNodes.length) return;
          const p = opPanel(ctx, (o.steps || []).length + ' step' + ((o.steps || []).length === 1 ? '' : 's'));
          let extra = null;
          if (o.state === 'failed') {
            const retry = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Retrying…' }, icon('refresh'), h('span', { text: 'Retry from the failed step' }));
            retry.addEventListener('click', function () {
              busy(retry, async function () {
                await cp(ctx.orgId, '/v1/operations/' + enc(o.id) + ':retry', { method: 'POST' });
                await follow(o.id, 'Retrying: ' + (s ? nameOf(s) : 'engine change'));
              });
            });
            extra = h('div', { class: 'row' }, retry);
          }
          p.render(o, extra);
          mount(body, p.el);
        });
        return d;
      }));
    }

    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Engines' }),
        h('p', { class: 'muted', text: 'Engines are the services your project runs on. Turning one on starts it, and anything it depends on, as one durable workflow you can follow step by step.' }))),
      live,
      grid,
      tdHost,
      h('div', { class: 'card mt' }, h('div', { class: 'row between' }, h('h2', { text: 'Recent engine changes' }),
        h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Refresh', 'aria-label': 'Refresh engine changes', onclick: function () { load(); } }, icon('refresh'))), history));
    await load();
  };

  // ---------------------------------------------------------------- observability: shared
  // Data-plane sources as the control plane files them (service strata-<source>, strata/obs.py).
  const OBS_SOURCES = [['rest', 'REST'], ['auth', 'Auth'], ['storage', 'Storage'], ['sql', 'SQL'], ['mcp', 'MCP'], ['assistant', 'Assistant'], ['analytics', 'Analytics'], ['ec', 'Elastic Compute']];
  const OBS_SOURCE_NAME = {};
  // Logs also carry dashboard refreshes (background work: not counted as API requests in Reports).
  const LOG_SOURCES = OBS_SOURCES.concat([['dashboard', 'Dashboards'], ['github', 'GitHub'], ['dbt', 'Transformations']]);
  LOG_SOURCES.forEach(function (s) { OBS_SOURCE_NAME['strata-' + s[0]] = s[1]; });
  OBS_SOURCE_NAME['management-api'] = 'Management';
  OBS_SOURCE_NAME.mercury = 'Database';
  const DATA_SERVICES = LOG_SOURCES.map(function (s) { return 'strata-' + s[0]; }).join(',');
  function svgEl(tag, attrs, kids) {
    const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
    Object.keys(attrs || {}).forEach(function (k) { if (attrs[k] != null) e.setAttribute(k, String(attrs[k])); });
    (kids || []).forEach(function (k) { if (k) e.appendChild(typeof k === 'string' ? document.createTextNode(k) : k); });
    return e;
  }
  function fmtNum(n, digits) {
    if (n == null || isNaN(n)) return '—';
    const a = Math.abs(n);
    if (a >= 1e6) return (n / 1e6).toFixed(1).replace(/\.0$/, '') + 'M';
    if (a >= 1e4) return (n / 1e3).toFixed(1).replace(/\.0$/, '') + 'k';
    return a >= 100 || digits === 0 ? String(Math.round(n)) : String(Number(n.toFixed(digits == null ? 1 : digits)));
  }
  function fmtMs(n) { return n == null ? '—' : n >= 1000 ? (n / 1000).toFixed(n >= 10000 ? 0 : 1) + ' s' : fmtNum(n, n < 10 ? 1 : 0) + ' ms'; }
  // A gridline step of 1, 2 or 5 times a power of ten, at least `raw`; a whole number when `integral`.
  function niceStep(raw, integral) {
    if (!(raw > 0)) return 1;
    const p = Math.pow(10, Math.floor(Math.log10(raw))), m = raw / p;
    const step = (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
    return integral ? Math.max(1, Math.round(step)) : step;
  }
  // The y axis: 0 to a nice top at or above `top` (and at least 1), in at most five ticks that
  // never repeat (whole numbers for whole-number data), and the decimals their labels need.
  // `fixed`: a preferred top, kept while the data fits under it.
  function niceTicks(top, integral, fixed) {
    const range = Math.max(fixed != null && top <= fixed ? fixed : top, 1);
    const step = niceStep(range / 4, integral);
    const max = Math.ceil(range / step - 1e-9) * step;
    const ticks = [];
    for (let i = 0; i * step <= max + step / 1e6 && ticks.length < 5; i++) ticks.push(Number((i * step).toPrecision(12)));
    const digits = integral ? 0 : Math.max(0, -Math.floor(Math.log10(step) + 1e-9));
    return { max: ticks[ticks.length - 1], ticks: ticks, digits: digits };
  }
  // A chart drawn in real pixels for its container (so text stays readable at any width), redrawn
  // when the container resizes. series: [{ name, cls, values: [number|null] }]; times: [Date].
  function lineChart(o) {
    const host = h('div', { class: 'chart', role: 'img', 'aria-label': o.label });
    let lastW = 0;
    function draw() {
      const W = Math.max(260, Math.floor(host.clientWidth || 600));
      if (W === lastW && host.firstChild) return;
      lastW = W;
      const H = o.height || 170, L = 44, R = 10, T = 10, B = 24;
      const iw = W - L - R, ih = H - T - B, n = o.times.length;
      const all = [];
      o.series.forEach(function (s) { s.values.forEach(function (v) { if (v != null) all.push(v); }); });
      const top = Math.max.apply(null, all.concat([0]));
      const integral = all.every(function (v) { return Math.round(v) === v; });
      const axis = niceTicks(top, integral, o.max);
      const max = axis.max;
      let labels = axis.ticks.map(function (v) { return o.fmt ? o.fmt(v) : fmtNum(v, axis.digits); });
      if (new Set(labels).size < labels.length) labels = axis.ticks.map(function (v) { return fmtNum(v, axis.digits); });
      const x = function (i) { return L + (n <= 1 ? iw / 2 : (i + (o.bars ? 0.5 : 0)) * iw / (o.bars ? n : n - 1)); };
      const y = function (v) { return T + ih - (v / max) * ih; };
      const kids = [];
      axis.ticks.forEach(function (v, g) {
        const yy = y(v);
        kids.push(svgEl('line', { x1: L, x2: W - R, y1: yy, y2: yy, class: 'chart-grid' }));
        kids.push(svgEl('text', { x: L - 6, y: yy + 4, 'text-anchor': 'end', class: 'chart-axis' }, [labels[g]]));
      });
      const ticks = Math.min(n, Math.max(2, Math.floor(iw / 90)));
      for (let k = 0; k < ticks && n; k++) {
        const i = ticks === 1 ? 0 : Math.round(k * (n - 1) / (ticks - 1));
        kids.push(svgEl('text', { x: x(i), y: H - 6, 'text-anchor': k === 0 ? 'start' : k === ticks - 1 ? 'end' : 'middle', class: 'chart-axis' }, [o.tick(o.times[i])]));
      }
      o.series.forEach(function (s) {
        if (o.bars) {
          const bw = Math.max(1, iw / n - (n > 60 ? 1 : 3));
          s.values.forEach(function (v, i) { if (v) kids.push(svgEl('rect', { x: x(i) - bw / 2, y: y(v), width: bw, height: Math.max(1, T + ih - y(v)), class: 'chart-bar ' + s.cls, rx: bw > 4 ? 2 : 0 })); });
          return;
        }
        let d = '', pen = false;
        s.values.forEach(function (v, i) {
          if (v == null) { pen = false; return; }
          d += (pen ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(v).toFixed(1);
          pen = true;
        });
        if (d) kids.push(svgEl('path', { d: d, class: 'chart-line ' + s.cls }));
        s.values.forEach(function (v, i) {
          if (v == null) return;
          const prev = s.values[i - 1], next = s.values[i + 1];
          if (prev == null && next == null) kids.push(svgEl('circle', { cx: x(i), cy: y(v), r: 2.5, class: 'chart-dot ' + s.cls }));
        });
      });
      // Hover targets: one column per bucket, with a native tooltip of every series' value.
      const cw = iw / Math.max(1, o.bars ? n : n - 1);
      o.times.forEach(function (t, i) {
        const text = o.tip(t) + '\n' + o.series.map(function (s) { return s.name + ': ' + (s.values[i] == null ? '—' : (o.fmt ? o.fmt(s.values[i]) : fmtNum(s.values[i]))); }).join('\n');
        kids.push(svgEl('rect', { x: x(i) - cw / 2, y: T, width: cw, height: ih, class: 'chart-hit' }, [svgEl('title', null, [text])]));
      });
      host.replaceChildren(svgEl('svg', { width: W, height: H, viewBox: '0 0 ' + W + ' ' + H, class: 'chart-svg' }, kids));
    }
    if (window.ResizeObserver) new ResizeObserver(function () { if (host.isConnected) draw(); }).observe(host);
    requestAnimationFrame(draw);
    return h('div', null, host, o.series.length > 1 || o.legend ? h('div', { class: 'chart-legend' }, o.series.map(function (s) { return h('span', { class: 'chart-key' }, h('span', { class: 'chart-swatch ' + s.cls }), h('span', { text: s.name })); })) : null);
  }
  function statusBadge(code) {
    const c = Number(code) || 0;
    return h('span', { class: 'badge plain mono ' + (c >= 500 ? 'danger' : c >= 400 ? 'warn' : c >= 200 ? 'ok' : ''), text: c ? String(c) : '—' });
  }

  // ---------------------------------------------------------------- tab: logs
  const LOG_RANGES = [['15m', 'Last 15 minutes', 15], ['1h', 'Last hour', 60], ['24h', 'Last 24 hours', 1440], ['7d', 'Last 7 days', 10080]];
  TAB_FN.logs = async function (ctx, el) {
    const pref = session.json('strata.logs.' + ctx.pid) || {};
    const source = h('select', { id: 'lg-source', 'aria-label': 'Source' },
      h('option', { value: '', text: 'All API sources' }),
      LOG_SOURCES.map(function (s) { return h('option', { value: 'strata-' + s[0], text: s[1] }); }),
      h('option', { value: 'management-api', text: 'Management API' }), h('option', { value: 'mercury', text: 'Database' }));
    const status = h('select', { id: 'lg-status', 'aria-label': 'Status' },
      h('option', { value: '', text: 'Any status' }), h('option', { value: 'info', text: '2xx and 3xx' }), h('option', { value: 'warn', text: '4xx client errors' }), h('option', { value: 'error', text: '5xx server errors' }),
      h('option', { value: 'waking', text: 'Waiting for the database to wake' }));
    const range = h('select', { id: 'lg-range', 'aria-label': 'Time range' }, LOG_RANGES.map(function (r) { return h('option', { value: r[0], text: r[1] }); }));
    const q = h('input', { type: 'search', id: 'lg-q', placeholder: 'Search path or error', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Search' });
    const auto = h('input', { type: 'checkbox', id: 'lg-auto' });
    source.value = pref.source || ''; status.value = pref.status || ''; range.value = pref.range || '1h'; q.value = pref.q || ''; auto.checked = !!pref.auto;
    const listHost = h('div', null, loading('Loading logs…'));
    const meta = h('span', { class: 'small muted' });
    let timer = null, seq = 0, debounce = null;

    function save() { session.set('strata.logs.' + ctx.pid, JSON.stringify({ source: source.value, status: status.value, range: range.value, q: q.value, auto: auto.checked })); }
    async function load() {
      clearTimeout(timer);
      const my = ++seq;
      const mins = (LOG_RANGES.find(function (r) { return r[0] === range.value; }) || LOG_RANGES[1])[2];
      const params = ['limit=200', 'service=' + enc(source.value || DATA_SERVICES), 'since=' + enc(new Date(Date.now() - mins * 60000).toISOString())];
      if (status.value) params.push('level=' + enc(status.value));
      if (q.value.trim()) params.push('q=' + enc(q.value.trim()));
      let r;
      try { r = await cp(ctx.orgId, projPath(ctx, '/logs?' + params.join('&'))); }
      catch (e) { if (e instanceof Halt) throw e; if (el.isConnected && my === seq) mount(listHost, errorBox(e, "We couldn't load the logs")); return; }
      if (!el.isConnected || my !== seq) return;
      draw((r && r.items) || []);
      meta.textContent = 'Updated ' + new Date().toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      if (auto.checked) timer = setTimeout(function () { if (el.isConnected) load(); }, 5000);
    }
    function filtered() { return source.value || status.value || q.value.trim(); }
    function draw(items) {
      if (!items.length) {
        const url = location.origin + '/p/' + ctx.pid;
        mount(listHost, filtered()
          ? h('div', { class: 'empty' }, h('div', { class: 'big-icon' }, icon('list')), h('h2', { text: 'No matching requests' }),
            h('p', { class: 'muted', text: 'Nothing in this time range matches these filters. Widen the time range or clear the filters.' }),
            h('button', { class: 'btn', type: 'button', text: 'Clear filters', onclick: function () { source.value = ''; status.value = ''; q.value = ''; save(); load(); } }))
          : h('div', { class: 'empty' }, h('div', { class: 'big-icon' }, icon('list')), h('h2', { text: 'No requests yet' }),
            h('p', { class: 'muted', text: 'Every call to your project\'s REST, auth, storage and SQL APIs, and from AI agents over MCP, shows up here within a few seconds. Make one to see it:' }),
            h('div', { class: 'log-empty-code' }, codeBlock("curl '" + url + "/rest/v1/' \\\n  -H \"apikey: $ANON_KEY\"", 'Command')),
            h('div', { class: 'row center-row mt' }, h('a', { class: 'btn btn-primary', href: ctx.base + '/sql' }, icon('sql'), h('span', { text: 'Run a query' })), h('a', { class: 'btn', href: ctx.base + '/docs' }, icon('docs'), h('span', { text: 'API docs' })))));
        return;
      }
      mount(listHost, h('div', { class: 'grid-wrap log-wrap' }, h('table', { class: 'grid log-table' },
        h('thead', null, h('tr', null, ['Time', 'Source', 'Request', 'Status', 'Latency', 'Role'].map(function (c, i) { return h('th', { scope: 'col', class: i === 4 ? 'num' : (i === 5 ? 'hide-sm' : null) }, h('span', { class: 'th-name', text: c })); }))),
        h('tbody', null, items.map(function (e) {
          const a = e.attrs || {};
          const d = parseDate(e.at);
          const req = a.path ? (a.method || '') + ' ' + a.path.replace('/p/' + ctx.pid, '') : e.message;
          const waking = e.level === 'waking' || a.outcome === 'waking';
          const tr = h('tr', { class: 'log-row lvl-' + e.level, tabindex: '0', role: 'button', 'aria-label': 'Details for ' + req },
            h('td', { class: 'nowrap mono small', title: d ? d.toLocaleString() : '' , text: d ? d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' }) + (Date.now() - d.getTime() > 86400000 ? ' · ' + d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) : '') : '' }),
            h('td', null, h('span', { class: 'type-tag', text: OBS_SOURCE_NAME[e.service] || e.service })),
            h('td', { class: 'log-req' }, h('span', { class: 'mono small', text: req + (a.tool ? ' · ' + a.tool : '') }), a.error ? h('div', { class: 'small log-err ' + (waking ? 'muted' : 'danger-text'), text: waking ? 'The database was asleep; the client retries once it is awake.' : a.error }) : null),
            h('td', null, waking ? h('span', { class: 'badge plain', title: a.status + ' while the database woke up (scale to zero). Not counted as an error.', text: 'Waking' })
              : a.status ? statusBadge(a.status) : h('span', { class: 'badge plain ' + (e.level === 'error' ? 'danger' : e.level === 'warn' ? 'warn' : ''), text: e.level })),
            h('td', { class: 'num mono small nowrap', text: a.latency_ms != null ? fmtMs(a.latency_ms) : '—' }),
            h('td', { class: 'hide-sm small', text: a.role || '—' }));
          const open = function () { logDetail(ctx, e); };
          tr.addEventListener('click', open);
          tr.addEventListener('keydown', function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); open(); } });
          return tr;
        })))),
      items.length >= 200 ? h('p', { class: 'small muted mt-s', text: 'Showing the latest 200. Narrow the time range or filters to see older entries.' }) : null);
    }
    [source, status, range].forEach(function (s) { s.addEventListener('change', function () { save(); load(); }); });
    q.addEventListener('input', function () { clearTimeout(debounce); debounce = setTimeout(function () { save(); load(); }, 350); });
    auto.addEventListener('change', function () { save(); load(); });
    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Logs' }),
        h('p', { class: 'muted', text: 'Requests to your project\'s APIs: who called, what, how it ended and how long it took. API keys, tokens, passwords and request bodies are never recorded.' }))),
      h('div', { class: 'card' },
        h('div', { class: 'filter-bar' },
          h('div', { class: 'field' }, h('label', { for: 'lg-source', text: 'Source' }), source),
          h('div', { class: 'field' }, h('label', { for: 'lg-status', text: 'Status' }), status),
          h('div', { class: 'field' }, h('label', { for: 'lg-range', text: 'Time range' }), range),
          h('div', { class: 'field grow-field' }, h('label', { for: 'lg-q', text: 'Search' }), q)),
        h('div', { class: 'row between filter-foot' },
          h('label', { class: 'check small' }, auto, h('span', { text: 'Refresh every 5 seconds' })),
          h('div', { class: 'row' }, meta, h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Refresh', 'aria-label': 'Refresh logs', onclick: function () { load(); } }, icon('refresh')))),
        listHost));
    await load();
  };
  function logDetail(ctx, e) {
    const a = e.attrs || {};
    const rows = [['Time', fmtDate(e.at, true) + ' (' + e.at + ')'], ['Source', OBS_SOURCE_NAME[e.service] || e.service], ['Level', e.level]];
    ['method', 'path', 'status', 'latency_ms', 'role', 'tool', 'error'].forEach(function (k) { if (a[k] != null && a[k] !== '') rows.push([k === 'latency_ms' ? 'Latency' : cap(k), k === 'latency_ms' ? fmtMs(a[k]) : String(a[k])]); });
    Object.keys(a).forEach(function (k) { if (['source', 'method', 'path', 'status', 'latency_ms', 'role', 'tool', 'error'].indexOf(k) < 0 && a[k] != null) rows.push([k.replace(/_/g, ' '), cellText(a[k])]); });
    if (e.request_id) rows.push(['Request ID', e.request_id]);
    const m = modal({ title: 'Request details', body: h('div', null,
      h('div', { class: 'kv-list' }, rows.map(function (r) { return h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: r[0] }), h('div', { class: 'kv-v' }, h('span', { class: r[0] === 'Path' || r[0] === 'Request ID' ? 'mono small' : null, text: r[1] }))); })),
      h('div', { class: 'code-label mt', text: 'Message' }), h('div', { class: 'code' }, h('pre', null, h('code', { text: e.message })))),
    foot: [copyBtn(JSON.stringify(e, null, 2), 'Log entry'), h('button', { class: 'btn btn-primary', type: 'button', text: 'Close', onclick: function () { m.close(); } })] });
  }

  // ---------------------------------------------------------------- tab: reports
  const REPORT_WINDOWS = [['1h', 'Last hour', 60, 60], ['6h', 'Last 6 hours', 360, 300], ['24h', 'Last 24 hours', 1440, 1800], ['7d', 'Last 7 days', 10080, 3600 * 6]];
  TAB_FN.reports = async function (ctx, el) {
    const win = h('select', { id: 'rp-window', 'aria-label': 'Time window' }, REPORT_WINDOWS.map(function (w) { return h('option', { value: w[0], text: w[1] }); }));
    win.value = session.get('strata.reports.' + ctx.pid) || '24h';
    const dbVal = h('span', null, h('span', { class: 'muted', text: '…' }));
    const statsHost = h('div', { class: 'stats' }, ['Requests', 'Error rate (5xx)', 'p95 latency'].map(function (l) { return stat(l, h('span', { class: 'muted', text: '…' })); }), stat('Database size', dbVal));
    const chartsHost = h('div', { class: 'report-grid' }, loading('Loading reports…'));
    const sourcesHost = h('div');
    const dbHost = h('div', null, loading());
    let seq = 0;
    const series = function (metric, w, step) { return cp(ctx.orgId, projPath(ctx, '/metrics/series?metric=' + enc(metric) + '&minutes=' + w[2] + '&step_s=' + step)).then(function (r) { return (r && r.points) || []; }); };

    async function load() {
      const my = ++seq;
      const w = REPORT_WINDOWS.find(function (x) { return x[0] === win.value; }) || REPORT_WINDOWS[2];
      const step = w[3];
      let total, whole, per, wakes;
      try {
        const res = await Promise.all([series('strata.requests', w, step), series('strata.requests', w, w[2] * 60 + 60), series('strata.waking', w, w[2] * 60 + 60)].concat(OBS_SOURCES.map(function (s) { return series('strata.' + s[0], w, w[2] * 60 + 60); })));
        total = res[0]; whole = res[1][0] || null; wakes = res[2][0] ? res[2][0].count : 0; per = res.slice(3);
      } catch (e) { if (e instanceof Halt) throw e; if (el.isConnected && my === seq) mount(chartsHost, errorBox(e, "We couldn't load the reports")); return; }
      if (!el.isConnected || my !== seq) return;
      // Buckets as the server makes them: from the window's first minute, step by step.
      const origin = Math.floor((Date.now() - w[2] * 60000) / 60000) * 60000;
      const n = Math.floor((Date.now() - origin) / (step * 1000)) + 1;
      const times = [], byT = {};
      for (let i = 0; i < n; i++) times.push(new Date(origin + i * step * 1000));
      total.forEach(function (p) { const d = parseDate(p.t); if (d) byT[Math.round((d.getTime() - origin) / (step * 1000))] = p; });
      const pick = function (f) { return times.map(function (_, i) { const p = byT[i]; return p ? f(p) : null; }); };
      const counts = pick(function (p) { return p.count; }).map(function (v) { return v || 0; });
      const unit = step >= 3600 ? 'hour' : step > 60 ? (step / 60) + ' min' : 'minute';
      const tick = w[2] > 1440 ? function (t) { return t.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric' }); } : function (t) { return t.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); };
      const tip = function (t) { return t.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }); };
      const reqs = whole ? whole.count : 0, errs = whole ? whole.errors : 0;
      mount(statsHost,
        stat('Requests', h('span', null, fmtNum(reqs, 0), h('span', { class: 'stat-sub', text: ' · ' + w[1].toLowerCase() }))),
        stat('Error rate (5xx)', h('span', null, h('span', { class: errs ? 'danger-text' : null, text: reqs ? fmtNum(100 * errs / reqs, 2) + '%' : '—' }),
          wakes ? h('span', { class: 'stat-sub', title: 'Requests answered "waking up" while the database resumed from scale to zero. They are retried, and not counted as errors or requests.', text: ' · ' + fmtNum(wakes, 0) + ' wake wait' + (wakes === 1 ? '' : 's') + ' excluded' }) : null)),
        stat('p95 latency', fmtMs(whole && whole.p95_ms)),
        stat('Database size', dbVal));
      const empty = !reqs;
      mount(chartsHost,
        h('div', { class: 'card report-card' }, h('div', { class: 'report-head' }, h('h2', { text: 'Requests' }), h('span', { class: 'small muted', text: 'per ' + unit })),
          lineChart({ label: 'Requests per ' + unit, bars: true, times: times, tick: tick, tip: tip, fmt: function (v) { return fmtNum(v, 0); }, series: [{ name: 'Requests', cls: 's-accent', values: counts }] }),
          empty ? h('p', { class: 'small muted chart-empty', text: 'No requests in this window yet. Calls to the REST, auth, storage and SQL APIs appear here.' }) : null),
        h('div', { class: 'card report-card' }, h('div', { class: 'report-head' }, h('h2', { text: 'Error rate' }), h('span', { class: 'small muted', text: '5xx answers, % of requests' })),
          lineChart({ label: 'Error rate per ' + unit, times: times, tick: tick, tip: tip, max: 2, fmt: function (v) { return fmtNum(v, 1) + '%'; },
            series: [{ name: 'Error rate', cls: 's-danger', values: pick(function (p) { return p.count ? 100 * p.errors / p.count : null; }) }] })),
        h('div', { class: 'card report-card' }, h('div', { class: 'report-head' }, h('h2', { text: 'Latency' }), h('span', { class: 'small muted', text: 'p50 and p95, ms' })),
          lineChart({ label: 'Latency percentiles per ' + unit, times: times, tick: tick, tip: tip, legend: true, fmt: function (v) { return fmtMs(v); },
            series: [{ name: 'p50', cls: 's-info', values: pick(function (p) { return p.p50_ms; }) }, { name: 'p95', cls: 's-accent', values: pick(function (p) { return p.p95_ms; }) }] })));
      const rows = OBS_SOURCES.map(function (s, i) { const p = per[i][0]; return { s: s, count: p ? p.count : 0, errors: p ? p.errors : 0, p95: p ? p.p95_ms : null, p50: p ? p.p50_ms : null }; });
      const max = Math.max.apply(null, rows.map(function (r) { return r.count; }).concat([1]));
      mount(sourcesHost, h('div', { class: 'card mt' }, h('div', { class: 'report-head' }, h('h2', { text: 'By source' }), h('span', { class: 'small muted', text: w[1] })),
        h('div', { class: 'grid-wrap borderless' }, h('table', { class: 'grid compact src-table' },
          h('thead', null, h('tr', null, h('th', { scope: 'col' }, h('span', { class: 'th-name', text: 'Source' })), h('th', { scope: 'col', class: 'hide-sm' }, h('span', { class: 'th-name', text: 'Share' })),
            ['Requests', 'Errors', 'p50', 'p95'].map(function (c) { return h('th', { scope: 'col', class: 'num' + (c === 'p50' ? ' hide-sm' : '') }, h('span', { class: 'th-name', text: c })); }))),
          h('tbody', null, rows.map(function (r) {
            return h('tr', { class: r.count ? null : 'dim' }, h('td', null, h('span', { class: 'type-tag', text: r.s[1] })),
              h('td', { class: 'hide-sm share-col' }, h('div', { class: 'share' }, h('span', { style: { width: (100 * r.count / max).toFixed(1) + '%' } }))),
              h('td', { class: 'num mono', text: fmtNum(r.count, 0) }),
              h('td', { class: 'num mono' + (r.errors ? ' danger-text' : '') }, r.count ? [fmtNum(r.errors, 0), h('span', { class: 'hide-sm', text: ' (' + fmtNum(100 * r.errors / r.count, 1) + '%)' })] : '—'),
              h('td', { class: 'num mono hide-sm', text: fmtMs(r.p50) }), h('td', { class: 'num mono', text: fmtMs(r.p95) }));
          }))))));
    }
    async function loadDb() {
      let d;
      try { d = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/database'); }
      catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(dbHost, errorBox(e, "We couldn't read the database's size")); return; }
      if (!el.isConnected) return;
      const brs = d.branches || [];
      const size = brs.reduce(function (a, b) { return a + (b.size_bytes || 0); }, 0);
      const conns = brs.reduce(function (a, b) { return a + (b.connections || 0); }, 0);
      mount(dbVal, fmtBytes(size), h('span', { class: 'stat-sub', text: ' · ' + conns + ' conn.' }));
      const maxSize = Math.max.apply(null, brs.map(function (b) { return b.size_bytes || 0; }).concat([1]));
      mount(dbHost, brs.length ? h('div', { class: 'db-bars' }, brs.map(function (b) {
        return h('div', { class: 'db-bar-row' },
          h('div', { class: 'db-bar-name' }, icon('branch'), h('strong', { class: 'ellipsis', text: b.name })),
          h('div', { class: 'share big' }, h('span', { style: { width: Math.max(1, 100 * (b.size_bytes || 0) / maxSize).toFixed(1) + '%' } })),
          h('div', { class: 'db-bar-val mono small', text: (b.size_bytes == null ? '—' : fmtBytes(b.size_bytes)) + ' · ' + (b.connections == null ? '—' : b.connections) + ' conn.' }));
      })) : h('p', { class: 'small muted', text: 'No branches yet.' }),
      h('p', { class: 'small muted mt-s', text: (d.live ? 'Measured now' : 'As last observed') + '. Connections include the API\'s own while it answers a request. Set an alert on database size from the Alerts page.' }));
    }
    win.addEventListener('change', function () { session.set('strata.reports.' + ctx.pid, win.value); load(); });
    mount(el,
      h('div', { class: 'page-head row between' }, h('div', null, h('h1', { text: 'Reports' }),
        h('p', { class: 'muted', text: 'Traffic, errors and latency across your project\'s APIs, and the size of your database.' })),
        h('div', { class: 'row rp-controls' }, h('label', { for: 'rp-window', class: 'sr-only', text: 'Time window' }), win,
          h('button', { class: 'btn btn-sm', type: 'button', 'aria-label': 'Refresh reports', onclick: function () { load(); loadDb(); } }, icon('refresh')))),
      statsHost, chartsHost, sourcesHost,
      h('div', { class: 'card mt' }, h('div', { class: 'report-head' }, h('h2', { text: 'Database' }), h('span', { class: 'small muted', text: 'size and open connections per branch' })), dbHost));
    loadDb();
    await load();
  };

  // ---------------------------------------------------------------- tab: transformations (dbt)
  // transformations.js (loaded before this file): jobs, runs, lineage, set-up and dbt Cloud.
  let txModule = null;
  TAB_FN.transformations = async function (ctx, el) {
    if (!txModule && window.StrataTransformations) {
      txModule = window.StrataTransformations({ h: h, mount: mount, icon: icon, enc: enc, cap: cap, cp: cp, parseDate: parseDate,
        loading: loading, errorBox: errorBox, Halt: Halt, go: go, modal: modal, busy: busy, toast: toast, confirmBox: confirmBox,
        fmtAgo: fmtAgo, fmtDate: fmtDate, fmtBytes: fmtBytes, sleep: sleep, qi: qi, local: local, session: session, codeBlock: codeBlock });
    }
    if (!txModule) { mount(el, errorBox({ message: "The Transformations page didn't load" }, 'Reload the page')); return; }
    return txModule.render(ctx, el);
  };

  // ---------------------------------------------------------------- tab: notebooks
  // notebooks.js (loaded before this file): SQL, Analytics, Teradata and Markdown cells, with
  // {{parameters}}; results use the SQL editor's grid and the dashboards' charts (widgetBody).
  let nbModule = null;
  TAB_FN.notebooks = async function (ctx, el) {
    if (!nbModule && window.StrataNotebooks) {
      nbModule = window.StrataNotebooks({ h: h, mount: mount, add: add, icon: icon, enc: enc, cp: cp, busy: busy, toast: toast,
        modal: modal, confirmBox: confirmBox, errorBox: errorBox, loading: loading, fmtAgo: fmtAgo, fmtDate: fmtDate,
        parseDate: parseDate, go: go, local: local, session: session, Halt: Halt, setTitle: setTitle,
        resultGrid: resultGrid, widgetBody: widgetBody, cellText: cellText });
    }
    if (!nbModule) { mount(el, errorBox({ message: "The Notebooks page didn't load", next_step: 'Reload the page.' })); return; }
    return nbModule.render(ctx, el);
  };

  // ---------------------------------------------------------------- tab: dashboards
  // Widgets over the project's database (or an analytics session), refreshed on a schedule by the
  // control plane (strata/dashboards.py). Charts reuse the Reports page's lineChart.
  const DASH_SCHEDULES = [['off', 'Manual only'], ['5m', 'Every 5 minutes'], ['15m', 'Every 15 minutes'], ['hourly', 'Hourly'], ['daily', 'Daily']];
  const DASH_CHARTS = [['auto', 'Pick from the result'], ['number', 'Number'], ['line', 'Line (time series)'], ['bar', 'Bar'], ['table', 'Table']];
  const CHART_NAME = { number: 'Number', line: 'Line', bar: 'Bar', table: 'Table', auto: 'Auto' };
  const SERIES_CLS = ['s-c1', 's-c2', 's-c3', 's-c4'];
  function dashPath(ctx, rest) { return '/strata/v1/projects/' + enc(ctx.pid) + '/dashboards' + (rest || ''); }
  function scheduleName(k) { const s = DASH_SCHEDULES.find(function (x) { return x[0] === k; }); return s ? s[1] : k; }
  function dashStatus(d) {
    if (d.refreshing) return h('span', { class: 'badge info', text: 'Refreshing' });
    if (d.status === 'paused') return h('span', { class: 'badge warn', text: 'Paused' });
    if (d.status === 'error') return h('span', { class: 'badge danger', text: 'Failed' });
    if (d.status === 'partial') return h('span', { class: 'badge warn', text: 'Some widgets failed' });
    if (d.status === 'ok') return h('span', { class: 'badge ok', text: 'Up to date' });
    return h('span', { class: 'badge', text: 'Not refreshed yet' });
  }
  function scheduleSelect(id, value) {
    const s = h('select', { id: id }, DASH_SCHEDULES.map(function (x) { return h('option', { value: x[0], text: x[1] }); }));
    s.value = value || 'off';
    return s;
  }

  TAB_FN.dashboards = async function (ctx, el) {
    const id = new URLSearchParams(location.search).get('d');
    if (id) return dashboardView(ctx, el, id);
    mount(el, loading('Loading dashboards…'));
    const r = await cp(ctx.orgId, dashPath(ctx));
    if (!el.isConnected) return;
    const items = (r && r.items) || [];
    const actions = h('div', { class: 'row' },
      h('button', { class: 'btn', type: 'button', onclick: function () { fromQueryDialog(ctx); } }, icon('sql'), h('span', { text: 'From a query' })),
      h('button', { class: 'btn btn-primary', type: 'button', onclick: function () { fromTableWizard(ctx); } }, icon('table'), h('span', { text: 'Create from table' })));
    const head = h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Dashboards' }),
      h('p', { class: 'muted', text: 'Charts and numbers from your database, refreshed on a schedule. Start from a table and Strata proposes the widgets.' })), items.length ? actions : null);
    if (!items.length) {
      mount(el, head, h('div', { class: 'empty' }, h('div', { class: 'big-icon' }, icon('grid')),
        h('h2', { text: 'No dashboards yet' }),
        h('p', { class: 'muted', text: 'Pick a table: Strata profiles it and proposes a row count, activity over time, top values and distributions. You review them before anything is saved.' }),
        h('div', { class: 'row center-row' }, actions)));
      return;
    }
    mount(el, head, h('div', { class: 'dash-list' }, items.map(function (d) {
      return h('a', { class: 'card dash-item', href: ctx.base + '/dashboards?d=' + enc(d.id) },
        h('div', { class: 'row between dash-item-head' }, h('h2', { class: 'ellipsis', text: d.title }), dashStatus(d)),
        h('div', { class: 'small muted' }, d.widget_count + ' widget' + (d.widget_count === 1 ? '' : 's') + ' · ' + scheduleName(d.refresh) + (d.source.kind === 'analytics' ? ' · analytics session' : '')),
        h('div', { class: 'small muted' }, d.last_refreshed_at ? 'Refreshed ' + fmtAgo(d.last_refreshed_at) : 'Never refreshed'));
    })));
  };

  async function pickTables(ctx) {
    const d = await dp(ctx, '/pg/v1/tables');
    return ((d && d.tables) || []).map(function (t) { return t.name; }).sort();
  }

  async function fromTableWizard(ctx) {
    const errHost = h('div');
    const table = h('select', { id: 'dw-table' }, h('option', { value: '', text: 'Loading tables…' }));
    const title = h('input', { type: 'text', id: 'dw-title', placeholder: 'Orders overview', maxlength: '200' });
    const sched = scheduleSelect('dw-refresh', 'hourly');
    const aiBox = h('input', { type: 'checkbox', id: 'dw-ai' });
    const aiField = h('label', { class: 'check small', hidden: true }, aiBox, h('span', { text: 'Also ask the AI assistant for a few more ideas' }));
    const preview = h('div', { class: 'dw-preview' });
    const back = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
    const next = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Profiling…', text: 'Preview widgets' });
    const form = h('div', null,
      h('div', { class: 'dw-grid' },
        h('div', { class: 'field' }, h('label', { for: 'dw-table', text: 'Table' }), table),
        h('div', { class: 'field' }, h('label', { for: 'dw-refresh', text: 'Refresh' }), sched)),
      h('div', { class: 'field' }, h('label', { for: 'dw-title', text: 'Title' }), title, h('div', { class: 'hint', text: 'Leave empty to name it after the table.' })),
      aiField, errHost, preview);
    const m = modal({ title: 'Create a dashboard from a table', wide: true, body: form, foot: [back, next] });
    let proposal = null;
    back.addEventListener('click', function () { m.close(); });
    aiStatus().then(function (s) { if (s && s.enabled) aiField.hidden = false; }).catch(function () { /* optional */ });
    try {
      const names = await pickTables(ctx);
      mount(table, names.length ? names.map(function (n) { return h('option', { value: n, text: n }); }) : h('option', { value: '', text: 'No tables yet' }));
      const last = session.get('strata.table.' + ctx.pid);
      if (last && names.indexOf(last) >= 0) table.value = last;
      if (!names.length) mount(errHost, h('div', { class: 'notice' }, h('strong', { text: 'This project has no tables yet' }), h('p', { class: 'small', text: 'Create one in the Table editor or the SQL editor first.' })));
    } catch (e) { if (e instanceof Halt) return; mount(errHost, errorBox(e, "We couldn't list the tables")); }
    table.addEventListener('change', function () { proposal = null; mount(preview); next.textContent = 'Preview widgets'; });
    next.addEventListener('click', function () {
      busy(next, async function () {
        if (!table.value) throw new Error('pick a table');
        if (!proposal) {
          const r = await cp(ctx.orgId, dashPath(ctx, ':from-table'), { method: 'POST', body: { table: table.value, preview: true, ai: aiBox.checked } });
          proposal = r;
          if (!title.value.trim()) title.placeholder = r.title;
          drawProposal(r);
          next.dataset.busy = 'Creating…';
          next.textContent = 'Create dashboard';
          return;
        }
        const keep = proposal.widgets.filter(function (w) { return w._keep !== false; }).map(function (w) { const c = Object.assign({}, w); delete c._keep; return c; });
        if (!keep.length) throw new Error('keep at least one widget');
        const d = await cp(ctx.orgId, dashPath(ctx, ':from-table'), { method: 'POST', body: { table: table.value, title: title.value.trim() || proposal.title, refresh: sched.value, widgets: keep } });
        m.close();
        toast('Dashboard created');
        go(ctx.base + '/dashboards?d=' + enc(d.id));
      }, errHost);
    });
    function drawProposal(r) {
      const p = r.profile;
      const kinds = { time: 'time', number: 'number', text: 'text', bool: 'boolean', id: 'identifier', other: 'other' };
      mount(preview,
        h('div', { class: 'dw-profile' },
          h('div', { class: 'small muted' }, h('strong', { text: fmtNum(p.rows, 0) + (p.rows_estimated ? ' rows (estimated)' : ' rows') }), ' · ' + p.columns.length + ' columns' + (p.sampled ? ' · column stats from the first ' + fmtNum(p.sampled_rows, 0) + ' rows' : '')),
          h('div', { class: 'dw-cols' }, p.columns.map(function (c) {
            return h('span', { class: 'dw-col', title: c.type + (c.distinct != null ? ' · ' + c.distinct + ' distinct' : '') + (c.nulls_pct ? ' · ' + c.nulls_pct + '% empty' : '') },
              h('span', { class: 'mono', text: c.name }), h('span', { class: 'type-tag', text: kinds[c.kind] || c.kind }));
          }))),
        r.ai_note && aiBox.checked ? h('p', { class: 'small muted', text: 'AI suggestions: ' + r.ai_note }) : null,
        h('div', { class: 'code-label', text: 'Proposed widgets (' + r.widgets.length + ')' }),
        h('ul', { class: 'dw-list' }, r.widgets.map(function (w) {
          const cb = h('input', { type: 'checkbox', checked: true, 'aria-label': 'Keep ' + w.title });
          cb.addEventListener('change', function () { w._keep = cb.checked; });
          return h('li', null,
            h('label', { class: 'check dw-row' }, cb, h('span', { class: 'grow ellipsis', text: w.title }),
              w.options && w.options.ai ? h('span', { class: 'badge accent plain', text: 'AI' }) : null,
              h('span', { class: 'badge plain', text: CHART_NAME[w.chart] || w.chart })),
            h('details', { class: 'dw-sql' }, h('summary', { class: 'small muted', text: 'SQL' }), h('pre', { class: 'mono small', text: w.query })));
        })));
    }
  }

  function fromQueryDialog(ctx) {
    const errHost = h('div');
    const title = h('input', { type: 'text', id: 'dq-title', maxlength: '200', placeholder: 'Signups per day' });
    const q = h('textarea', { id: 'dq-sql', rows: '6', class: 'mono', spellcheck: 'false', placeholder: "select date_trunc('day', created_at) as day, count(*) as n\nfrom orders group by 1 order by 1" });
    const chart = h('select', { id: 'dq-chart' }, DASH_CHARTS.map(function (c) { return h('option', { value: c[0], text: c[1] }); }));
    const sched = scheduleSelect('dq-refresh', 'off');
    const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
    const ok = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Creating…', text: 'Create dashboard' });
    const m = modal({ title: 'Create a dashboard from a query', wide: true, foot: [cancel, ok], body: h('div', null,
      h('div', { class: 'field' }, h('label', { for: 'dq-title', text: 'Title' }), title),
      h('div', { class: 'field' }, h('label', { for: 'dq-sql', text: 'SQL' }), q, h('div', { class: 'hint', text: 'One read-only statement. It runs as a read-only role, so it can\'t change anything.' })),
      h('div', { class: 'dw-grid' }, h('div', { class: 'field' }, h('label', { for: 'dq-chart', text: 'Chart' }), chart), h('div', { class: 'field' }, h('label', { for: 'dq-refresh', text: 'Refresh' }), sched)),
      errHost) });
    cancel.addEventListener('click', function () { m.close(); });
    ok.addEventListener('click', function () {
      busy(ok, async function () {
        const d = await cp(ctx.orgId, dashPath(ctx, ':from-query'), { method: 'POST', body: { title: title.value.trim() || 'Untitled', query: q.value, chart: chart.value, refresh: sched.value } });
        m.close(); toast('Dashboard created');
        go(ctx.base + '/dashboards?d=' + enc(d.id));
      }, errHost);
    });
  }

  function widgetDialog(ctx, d, w, onSaved) {
    const errHost = h('div');
    const cols = (w && w.result && w.result.columns) || [];
    const title = h('input', { type: 'text', id: 'wd-title', maxlength: '200', value: w ? w.title : '' });
    const q = h('textarea', { id: 'wd-sql', rows: '7', class: 'mono', spellcheck: 'false' });
    q.value = w ? w.query : '';
    const chart = h('select', { id: 'wd-chart' }, DASH_CHARTS.map(function (c) { return h('option', { value: c[0], text: c[1] }); }));
    chart.value = w ? w.chart : 'auto';
    function colSel(id, value, none) {
      const s = h('select', { id: id }, h('option', { value: '', text: none }), cols.map(function (c) { return h('option', { value: c, text: c }); }));
      if (value && cols.indexOf(value) < 0) s.appendChild(h('option', { value: value, text: value }));
      s.value = value || '';
      return s;
    }
    const x = colSel('wd-x', w && w.x, 'First column'), y = colSel('wd-y', w && w.y, 'First number'), g = colSel('wd-g', w && w.group_by, 'None');
    const wide = h('input', { type: 'checkbox', id: 'wd-wide', checked: !!(w && w.options && w.options.wide) });
    const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
    const ok = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Saving…', text: w ? 'Save and run' : 'Add widget' });
    const m = modal({ title: w ? 'Edit widget' : 'Add a widget', wide: true, foot: [cancel, ok], body: h('div', null,
      h('div', { class: 'field' }, h('label', { for: 'wd-title', text: 'Title' }), title),
      h('div', { class: 'field' }, h('label', { for: 'wd-sql', text: 'SQL' }), q, h('div', { class: 'hint', text: 'One read-only statement; results keep up to 2,000 rows (1 MB).' })),
      h('div', { class: 'dw-grid' }, h('div', { class: 'field' }, h('label', { for: 'wd-chart', text: 'Chart' }), chart),
        h('div', { class: 'field' }, h('label', { for: 'wd-x', text: 'X axis / label' }), x)),
      h('div', { class: 'dw-grid' }, h('div', { class: 'field' }, h('label', { for: 'wd-y', text: 'Value' }), y),
        h('div', { class: 'field' }, h('label', { for: 'wd-g', text: 'Group by (line)' }), g)),
      cols.length ? null : h('p', { class: 'small muted', text: 'Column choices appear once the widget has run.' }),
      h('label', { class: 'check small' }, wide, h('span', { text: 'Full width' })), errHost) });
    cancel.addEventListener('click', function () { m.close(); });
    ok.addEventListener('click', function () {
      busy(ok, async function () {
        const body = { title: title.value.trim() || 'Untitled', query: q.value, chart: chart.value, x: x.value || null, y: y.value || null, group_by: g.value || null,
          options: Object.assign({}, (w && w.options) || {}, { wide: wide.checked }) };
        const out = w ? await cp(ctx.orgId, dashPath(ctx, '/' + enc(d.id) + '/widgets/' + enc(w.id)), { method: 'PATCH', body: body })
          : await cp(ctx.orgId, dashPath(ctx, '/' + enc(d.id) + '/widgets'), { method: 'POST', body: body });
        m.close();
        if (out && out.error) toast('Saved, but the widget failed: ' + out.error, 'error'); else toast(w ? 'Widget saved' : 'Widget added');
        onSaved();
      }, errHost);
    });
  }

  // ---- drawing widgets
  function numVal(v) { if (v == null || v === '') return null; const n = typeof v === 'number' ? v : Number(v); return isNaN(n) ? null : n; }
  function colIndex(res, name, pred) {
    const cols = res.columns || [];
    if (name) { const i = cols.indexOf(name); if (i >= 0) return i; }
    if (pred) { for (let i = 0; i < cols.length; i++) if (pred(i)) return i; }
    return -1;
  }
  function isNumCol(res, i) {
    const t = String((res.types || [])[i] || '').toLowerCase();
    if (/^(int|numeric|float|money|tinyint|smallint|integer|bigint|hugeint|double|real|decimal|u?(big|small|tiny)?int)/.test(t)) return true;
    return (res.rows || []).slice(0, 20).some(function (r) { return typeof r[i] === 'number'; });
  }
  function fmtCell(v) {
    if (typeof v === 'number') return v.toLocaleString(undefined, { maximumFractionDigits: 4 });
    const n = typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v) ? Number(v) : null;
    if (n != null && !isNaN(n) && Math.abs(n) < 1e15) return n.toLocaleString(undefined, { maximumFractionDigits: 4 });
    return cellText(v);
  }
  function fmtBig(v) {
    const n = numVal(v);
    if (n == null) return v == null ? '—' : String(v);
    if (Math.abs(n) >= 1e6) return fmtNum(n);
    return n.toLocaleString(undefined, { maximumFractionDigits: Math.abs(n) < 100 ? 2 : 0 });
  }
  function widgetBody(w) {
    const res = w.result;
    if (!res) return w.error ? null : h('div', { class: 'dash-empty small muted', text: 'Not refreshed yet.' });
    const rows = res.rows || [];
    const chart = w.chart === 'auto' ? 'table' : w.chart;
    if (!rows.length && chart !== 'table') return h('div', { class: 'dash-empty small muted', text: 'The query returned no rows.' });
    if (chart === 'number') {
      const i = colIndex(res, w.y, function (k) { return isNumCol(res, k); });
      const v = rows[0][i < 0 ? 0 : i];
      return h('div', { class: 'dash-number' }, h('span', { class: 'dash-big', title: cellText(v) || '', text: fmtBig(v) }),
        res.columns.length > 1 ? h('span', { class: 'small muted', text: res.columns[i < 0 ? 0 : i] }) : null);
    }
    if (chart === 'line') return lineWidget(w, res);
    if (chart === 'bar') return barWidget(w, res);
    return tableWidget(res);
  }
  function lineWidget(w, res) {
    const xi = colIndex(res, w.x, null) >= 0 ? colIndex(res, w.x, null) : 0;
    const yi = colIndex(res, w.y, function (k) { return k !== xi && isNumCol(res, k); });
    const gi = w.group_by ? colIndex(res, w.group_by, null) : -1;
    if (yi < 0) return h('p', { class: 'small muted', text: 'Pick a numeric column for the value.' });
    const keys = [], byKey = {};
    const dated = res.rows.every(function (r) { return r[xi] == null || parseDate(r[xi]); });
    res.rows.forEach(function (r) {
      const k = dated ? (parseDate(r[xi]) || new Date(0)).getTime() : String(r[xi]);
      if (!(k in byKey)) { byKey[k] = {}; keys.push(k); }
      const g = gi >= 0 ? String(r[gi] == null ? '(empty)' : r[gi]) : '';
      byKey[k][g] = (byKey[k][g] || 0) + (numVal(r[yi]) || 0);
    });
    if (dated) keys.sort(function (a, b) { return a - b; });
    // Series: one per group, the four largest by total; the rest fold into "Other".
    const totals = {};
    keys.forEach(function (k) { Object.keys(byKey[k]).forEach(function (g) { totals[g] = (totals[g] || 0) + byKey[k][g]; }); });
    let groups = Object.keys(totals).sort(function (a, b) { return totals[b] - totals[a]; });
    const other = groups.length > 4 ? groups.slice(4) : [];
    groups = groups.slice(0, 4);
    const series = groups.map(function (g, i) { return { name: g || res.columns[yi], cls: SERIES_CLS[i], values: keys.map(function (k) { return byKey[k][g] == null ? null : byKey[k][g]; }) }; });
    if (other.length) series.push({ name: 'Other', cls: 's-other', values: keys.map(function (k) { let s = 0, any = false; other.forEach(function (g) { if (byKey[k][g] != null) { s += byKey[k][g]; any = true; } }); return any ? s : null; }) });
    const times = keys.map(function (k) { return dated ? new Date(k) : k; });
    const span = dated && keys.length > 1 ? keys[keys.length - 1] - keys[0] : 0;
    const allMidnight = dated && keys.every(function (k) { const d = new Date(k); return d.getUTCHours() === 0 && d.getUTCMinutes() === 0; });
    const tick = !dated ? function (t) { return String(t).slice(0, 12); }
      : allMidnight || span > 3 * 86400000 ? function (t) { return t.toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: allMidnight ? 'UTC' : undefined }); }
        : function (t) { return t.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); };
    const tip = !dated ? function (t) { return String(t); } : function (t) { return allMidnight ? t.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC' }) : t.toLocaleString(); };
    return lineChart({ label: w.title, times: times, tick: tick, tip: tip, legend: series.length > 1, series: series, height: 190 });
  }
  function barWidget(w, res) {
    const xi = colIndex(res, w.x, null) >= 0 ? colIndex(res, w.x, null) : 0;
    const yi = colIndex(res, w.y, function (k) { return k !== xi && isNumCol(res, k); });
    if (yi < 0) return h('p', { class: 'small muted', text: 'Pick a numeric column for the value.' });
    const rows = res.rows.slice(0, 50);
    if (w.options && w.options.histogram) {
      return lineChart({ label: w.title, bars: true, times: rows.map(function (r) { return r[xi]; }), height: 190,
        tick: function (t) { return fmtNum(numVal(t)); }, tip: function (t) { return res.columns[xi] + ' ≥ ' + fmtCell(t); },
        fmt: function (v) { return fmtNum(v, 0); }, series: [{ name: res.columns[yi], cls: 's-c1', values: rows.map(function (r) { return numVal(r[yi]); }) }] });
    }
    const max = Math.max.apply(null, rows.map(function (r) { return numVal(r[yi]) || 0; }).concat([1]));
    return h('div', { class: 'hbars', role: 'list' }, rows.map(function (r) {
      const v = numVal(r[yi]) || 0, label = r[xi] == null ? '(empty)' : cellText(r[xi]);
      return h('div', { class: 'hbar', role: 'listitem', title: label + ': ' + fmtCell(r[yi]) },
        h('span', { class: 'hbar-label ellipsis', text: label }),
        h('div', { class: 'share big' }, h('span', { style: { width: Math.max(0.5, 100 * Math.max(0, v) / max).toFixed(1) + '%' } })),
        h('span', { class: 'hbar-val mono small', text: fmtCell(r[yi]) }));
    }), res.rows.length > 50 ? h('p', { class: 'small muted', text: 'Showing the first 50 of ' + res.rows.length + '.' }) : null);
  }
  function tableWidget(res) {
    const cols = res.columns || [], rows = (res.rows || []).slice(0, 100);
    const num = cols.map(function (_, i) { return isNumCol(res, i); });
    return h('div', null, h('div', { class: 'grid-wrap dash-table' }, h('table', { class: 'grid compact' },
      h('thead', null, h('tr', null, cols.map(function (c, i) { return h('th', { scope: 'col', class: num[i] ? 'num' : null }, h('span', { class: 'th-name', text: c })); }))),
      h('tbody', null, rows.map(function (r) { return h('tr', null, r.map(function (v, i) { return h('td', { class: (num[i] ? 'num mono' : '') + (v == null ? ' null' : ''), text: v == null ? 'NULL' : cellText(v) }); })); })))),
    (res.rows || []).length > 100 || res.truncated ? h('p', { class: 'small muted mt-s', text: 'Showing ' + rows.length + ' of ' + res.rows.length + (res.truncated ? '+ (the result was cut to fit)' : '') + ' rows.' }) : null);
  }

  async function dashboardView(ctx, el, id) {
    let d = null, editing = false, timer = null, ticker = null, skew = 0;
    const listUrl = ctx.base + '/dashboards';
    const titleEl = h('h1', { class: 'dash-title' });
    const meta = h('div', { class: 'dash-meta small muted', 'aria-live': 'polite' });
    const statusHost = h('span');
    const noteHost = h('div');
    const grid = h('div', { class: 'dash-grid' });
    const sched = scheduleSelect('dv-refresh', 'off');
    sched.setAttribute('aria-label', 'Refresh schedule');
    const refreshBtn = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Refreshing…' }, icon('refresh'), h('span', { text: 'Refresh now' }));
    const editBtn = h('button', { class: 'btn btn-sm', type: 'button' }, icon('edit'), h('span', { text: 'Edit' }));
    const editBar = h('div', { class: 'dash-editbar', hidden: true });
    mount(el, loading('Loading dashboard…'));

    function now() { return Date.now() - skew; }
    function ago(s) { const t = parseDate(s); if (!t) return null; const sec = Math.max(0, Math.round((now() - t.getTime()) / 1000)); return sec < 45 ? 'just now' : sec < 3600 ? Math.round(sec / 60) + ' min ago' : sec < 86400 ? Math.round(sec / 3600) + ' h ago' : fmtDate(s, true); }
    function inT(s) { const t = parseDate(s); if (!t) return null; const sec = Math.round((t.getTime() - now()) / 1000); return sec <= 30 ? 'any moment' : sec < 3600 ? 'in ' + Math.max(1, Math.round(sec / 60)) + ' min' : sec < 86400 * 2 ? 'in ' + Math.round(sec / 3600) + ' h' : 'in ' + Math.round(sec / 86400) + ' d'; }
    function drawMeta() {
      if (!d) return;
      const parts = [d.last_refreshed_at ? 'Refreshed ' + ago(d.last_refreshed_at) : 'Never refreshed'];
      if (d.status === 'paused') parts.push('paused while the database sleeps');
      else if (d.next_refresh_at) parts.push('next ' + inT(d.next_refresh_at));
      else parts.push('refreshes when you ask');
      meta.textContent = parts.join(' · ');
      mount(statusHost, dashStatus(d));
    }
    async function load(quiet) {
      clearTimeout(timer);
      let r;
      try { r = await cp(ctx.orgId, dashPath(ctx, '/' + enc(id))); }
      catch (e) {
        if (e instanceof Halt) throw e;
        if (!el.isConnected) return;
        if (e.status === 404) { mount(el, h('div', { class: 'empty' }, h('h2', { text: 'Dashboard not found' }), h('p', { class: 'muted', text: 'It may have been deleted.' }), h('a', { class: 'btn', href: listUrl, text: 'All dashboards' }))); return; }
        if (quiet) { schedule(30000); return; }
        throw e;
      }
      if (!el.isConnected) return;
      const sd = parseDate(r.server_time); if (sd) skew = Date.now() - sd.getTime();
      d = r;
      draw();
    }
    // Follow the schedule: shortly after the next refresh is due, fetch what the controller stored.
    function schedule(ms) {
      clearTimeout(timer);
      timer = setTimeout(function () { if (el.isConnected) load(true); }, ms);
    }
    function plan() {
      if (!d) return;
      if (d.refreshing) { schedule(4000); return; }
      if (!d.next_refresh_at) return;
      const due = parseDate(d.next_refresh_at).getTime() - now();
      schedule(Math.max(15000, Math.min(due + 8000, 30 * 60000)));
    }
    function draw() {
      titleEl.textContent = d.title;
      setTitle(d.title + ' · ' + ctx.project.name);
      sched.value = d.refresh;
      drawMeta();
      mount(noteHost, d.status === 'paused' ? h('div', { class: 'notice warn' }, h('strong', { text: 'Paused while the database sleeps' }),
        h('p', { class: 'small', text: 'Scheduled refreshes don\'t wake a database that has scaled to zero, so it can stay asleep. They resume when it wakes; Refresh now wakes it.' }))
        : d.source.kind === 'analytics' ? h('p', { class: 'small muted', text: 'Source: an analytics session (DuckDB). It stops refreshing when the session expires.' }) : null);
      editBar.hidden = !editing;
      editBtn.replaceChildren(icon(editing ? 'check' : 'edit'), h('span', { text: editing ? 'Done' : 'Edit' }));
      const ws = d.widgets || [];
      mount(grid, ws.map(function (w, i) { return card(w, i, ws); }),
        editing || !ws.length ? h('button', { class: 'dash-card dash-add', type: 'button', onclick: function () { widgetDialog(ctx, d, null, function () { load(); }); } }, icon('plus'), h('span', { text: 'Add a widget' })) : null);
      plan();
    }
    function card(w, i, ws) {
      const chart = w.chart === 'auto' ? 'table' : w.chart;
      const wide = (w.options && w.options.wide) || chart === 'table' && (w.result && (w.result.columns || []).length > 3);
      const rbtn = h('button', { class: 'btn btn-ghost btn-xs icon-btn', type: 'button', title: 'Refresh this widget', 'aria-label': 'Refresh ' + w.title }, icon('refresh'));
      rbtn.addEventListener('click', function () {
        busy(rbtn, async function () {
          const out = await cp(ctx.orgId, dashPath(ctx, '/' + enc(d.id) + '/widgets/' + enc(w.id) + ':refresh'), { method: 'POST' });
          const k = d.widgets.findIndex(function (x) { return x.id === w.id; });
          if (k >= 0) d.widgets[k] = out;
          draw();
          if (out.error) toast(out.error, 'error');
        });
      });
      const tools = editing ? [
        h('button', { class: 'btn btn-ghost btn-xs icon-btn', type: 'button', title: 'Move earlier', 'aria-label': 'Move ' + w.title + ' earlier', disabled: i === 0, onclick: function () { move(i, -1); } }, h('span', { 'aria-hidden': 'true', text: '↑' })),
        h('button', { class: 'btn btn-ghost btn-xs icon-btn', type: 'button', title: 'Move later', 'aria-label': 'Move ' + w.title + ' later', disabled: i === ws.length - 1, onclick: function () { move(i, 1); } }, h('span', { 'aria-hidden': 'true', text: '↓' })),
        h('button', { class: 'btn btn-ghost btn-xs icon-btn', type: 'button', title: 'Edit', 'aria-label': 'Edit ' + w.title, onclick: function () { widgetDialog(ctx, d, w, function () { load(); }); } }, icon('edit')),
        h('button', { class: 'btn btn-ghost btn-xs icon-btn danger-text', type: 'button', title: 'Remove', 'aria-label': 'Remove ' + w.title, onclick: function () { removeWidget(w); } }, icon('trash'))] : [rbtn];
      return h('section', { class: 'dash-card card-' + chart + (wide ? ' wide' : '') + (w.error ? ' has-error' : ''), 'aria-label': w.title },
        h('div', { class: 'dash-card-head' }, h('h2', { class: 'ellipsis', title: w.title, text: w.title }), h('div', { class: 'dash-tools' }, tools)),
        w.error ? h('div', { class: 'notice danger dash-err' }, h('strong', { text: 'This widget failed' }), h('p', { class: 'small mono', text: w.error })) : null,
        h('div', { class: 'dash-body' }, widgetBody(w)),
        h('div', { class: 'dash-foot small muted' }, h('span', { text: CHART_NAME[w.chart] || w.chart }),
          w.refreshed_at ? h('span', { text: (w.duration_ms != null ? fmtMs(w.duration_ms) + ' · ' : '') + ago(w.refreshed_at) }) : null));
    }
    async function move(i, delta) {
      const ids = d.widgets.map(function (w) { return w.id; });
      const j = i + delta; if (j < 0 || j >= ids.length) return;
      const t = ids[i]; ids[i] = ids[j]; ids[j] = t;
      try { d = await cp(ctx.orgId, dashPath(ctx, '/' + enc(d.id)), { method: 'PATCH', body: { order: ids } }); draw(); }
      catch (e) { if (!(e instanceof Halt)) toast(errText(e), 'error'); }
    }
    async function removeWidget(w) {
      if (!await confirmBox({ title: 'Remove widget', message: 'Remove “' + w.title + '” from this dashboard?', confirmText: 'Remove', danger: true })) return;
      try { await cp(ctx.orgId, dashPath(ctx, '/' + enc(d.id) + '/widgets/' + enc(w.id)), { method: 'DELETE' }); toast('Widget removed'); await load(); }
      catch (e) { if (!(e instanceof Halt)) toast(errText(e), 'error'); }
    }
    refreshBtn.addEventListener('click', function () {
      busy(refreshBtn, async function () {
        d = await cp(ctx.orgId, dashPath(ctx, '/' + enc(id) + ':refresh'), { method: 'POST' });
        draw();
        toast(d.status === 'ok' ? 'Dashboard refreshed' : d.note || 'Refreshed with errors', d.status === 'ok' ? 'ok' : 'error');
      });
    });
    editBtn.addEventListener('click', function () { editing = !editing; draw(); });
    sched.addEventListener('change', async function () {
      try { d = await cp(ctx.orgId, dashPath(ctx, '/' + enc(id)), { method: 'PATCH', body: { refresh: sched.value } }); draw(); toast('Refresh: ' + scheduleName(d.refresh)); }
      catch (e) { if (e instanceof Halt) return; toast(errText(e), 'error'); sched.value = d.refresh; }
    });
    const renameBtn = h('button', { class: 'btn btn-sm', type: 'button' }, icon('edit'), h('span', { text: 'Rename' }));
    renameBtn.addEventListener('click', function () {
      const input = h('input', { type: 'text', id: 'dv-name', maxlength: '200', value: d.title });
      const errHost = h('div');
      const ok = h('button', { class: 'btn btn-primary', type: 'button', text: 'Save' });
      const m = modal({ title: 'Rename dashboard', body: h('div', null, h('div', { class: 'field' }, h('label', { for: 'dv-name', text: 'Title' }), input), errHost),
        foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), ok] });
      ok.addEventListener('click', function () { busy(ok, async function () { d = await cp(ctx.orgId, dashPath(ctx, '/' + enc(id)), { method: 'PATCH', body: { title: input.value.trim() } }); m.close(); draw(); }, errHost); });
    });
    const delBtn = h('button', { class: 'btn btn-sm btn-danger', type: 'button' }, icon('trash'), h('span', { text: 'Delete dashboard' }));
    delBtn.addEventListener('click', async function () {
      if (!await confirmBox({ title: 'Delete dashboard', message: 'Delete “' + d.title + '” and its widgets? Your data isn\'t touched.', confirmText: 'Delete', danger: true })) return;
      try { await cp(ctx.orgId, dashPath(ctx, '/' + enc(id)), { method: 'DELETE' }); toast('Dashboard deleted'); go(listUrl); }
      catch (e) { if (!(e instanceof Halt)) toast(errText(e), 'error'); }
    });
    mount(editBar, h('span', { class: 'small muted grow', text: 'Edit mode: reorder, edit or remove widgets, or add new ones.' }), renameBtn,
      h('button', { class: 'btn btn-sm', type: 'button', onclick: function () { widgetDialog(ctx, d, null, function () { load(); }); } }, icon('plus'), h('span', { text: 'Add widget' })), delBtn);
    await load();
    if (!el.isConnected || !d) return;
    mount(el,
      h('a', { class: 'small back-link', href: listUrl, text: '← All dashboards' }),
      h('div', { class: 'page-head dash-head' }, h('div', { class: 'dash-head-main' }, h('div', { class: 'row dash-title-row' }, titleEl, statusHost), meta),
        h('div', { class: 'row dash-actions' }, sched, refreshBtn, editBtn)),
      editBar, noteHost, grid);
    // Keep "3 min ago / next in 12 min" current while the page is open.
    ticker = setInterval(function () { if (!el.isConnected) { clearInterval(ticker); clearTimeout(timer); return; } drawMeta(); }, 30000);
  }

  // ---------------------------------------------------------------- tab: alerts
  // The rule kinds offered first; any other metric the control plane publishes is under "More".
  const RULE_KINDS = [
    ['error_rate_pct', 'Error rate', '%', 5, true], ['p95_latency_ms', 'p95 latency', 'ms', 1000, true],
    ['database_size_mb', 'Database size', 'MB', 400, false], ['data_requests', 'Request volume', 'requests', 10000, true]
  ];
  function ruleText(r) {
    const k = RULE_KINDS.find(function (x) { return x[0] === r.metric; });
    return (k ? k[1] : r.metric) + ' ' + r.comparator + ' ' + fmtNum(r.threshold, 2) + (k ? (k[2] === '%' ? '%' : ' ' + k[2]) : '') + (r.window_minutes ? ' over ' + r.window_minutes + ' min' : '');
  }
  // ---------------------------------------------------------------- pipelines, the Postgres endpoint, Fivetran
  const PIPE_SCHEDULES = [['off', 'Manual only'], ['15m', 'Every 15 minutes'], ['hourly', 'Hourly'], ['daily', 'Daily']];
  const PIPE_STATUS = { succeeded: ['ok', 'Succeeded'], failed: ['danger', 'Failed'], running: ['info', 'Running'], queued: ['info', 'Queued'],
    skipped: ['warn', 'Skipped'], paused: ['warn', 'Paused'] };
  function pipePath(ctx, rest) { return '/strata/v1/projects/' + enc(ctx.pid) + '/pipelines' + (rest || ''); }
  function epPath(ctx, rest) { return '/strata/v1/projects/' + enc(ctx.pid) + '/pg-endpoint' + (rest || ''); }
  function ftPath(ctx, rest) { return '/strata/v1/projects/' + enc(ctx.pid) + '/fivetran' + (rest || ''); }
  function pipeSchedule(k) { const s = PIPE_SCHEDULES.find(function (x) { return x[0] === k; }); return s ? s[1] : k; }
  // A country's flag from its ISO code (regional indicator letters), or nothing.
  function flagOf(cc) {
    if (!/^[A-Z]{2}$/.test(cc || '')) return null;
    return h('span', { class: 'flag', role: 'img', 'aria-label': cc, text: String.fromCodePoint(0x1F1E6 + cc.charCodeAt(0) - 65, 0x1F1E6 + cc.charCodeAt(1) - 65) });
  }
  function pipeBadge(p) {
    if (p.running) return h('span', { class: 'badge info', text: 'Running' });
    if (p.state === 'paused') return h('span', { class: 'badge warn', text: 'Paused' });
    const s = PIPE_STATUS[p.last_status];
    return s ? h('span', { class: 'badge ' + s[0], text: s[1] }) : h('span', { class: 'badge', text: 'Not run yet' });
  }
  function destLabel(p) {
    const d = p.destination || {};
    if (p.destination_kind === 's3') return 'S3 · ' + (d.format === 'iceberg' ? 'Iceberg' : 'Parquet') + ' · s3://' + d.bucket + '/' + d.prefix;
    if (p.destination_kind === 'local') return 'Folder · ' + (d.format === 'iceberg' ? 'Iceberg' : 'Parquet') + ' · ' + d.path;
    if (p.destination_kind === 'fivetran') return 'Fivetran · connection ' + d.connection_id;
    return p.destination_kind;
  }
  function destIcon(kind) { return kind === 'fivetran' ? 'bolt' : kind === 's3' ? 'cloud' : 'folder'; }

  TAB_FN.pipelines = async function (ctx, el) {
    mount(el, loading('Loading pipelines…'));
    const st = await cp(ctx.orgId, pipePath(ctx));
    if (!el.isConnected) return;
    const owner = ctx.org.role === 'owner';
    const reload = function () { return TAB_FN.pipelines(ctx, el); };
    const connectBtn = h('button', { class: 'btn', type: 'button', id: 'pg-connect-open', onclick: function () { connectDialog(ctx, reload); } }, icon('link'), h('span', { text: 'Connect' }));
    const addBtn = h('button', { class: 'btn btn-primary', type: 'button', id: 'pipe-add', disabled: !owner, title: owner ? null : 'Only organization owners add pipelines',
      onclick: function () { addPipelineWizard(ctx, st, reload); } }, icon('plus'), h('span', { text: 'Add pipeline' }));
    const head = h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Pipelines' }),
      h('p', { class: 'muted', text: 'Send tables to an external destination for analytics workloads.' })), h('div', { class: 'row' }, connectBtn, addBtn));
    const items = st.items || [];
    const search = h('input', { type: 'search', id: 'pipe-search', placeholder: 'Search pipelines', 'aria-label': 'Search pipelines', autocomplete: 'off' });
    const listHost = h('div', { class: 'pipe-list' });
    const canvasHost = h('div');
    function draw() {
      const q = search.value.trim().toLowerCase();
      const shown = items.filter(function (p) { return !q || (p.name + ' ' + destLabel(p) + ' ' + p.tables.map(function (t) { return t.schema + '.' + t.name; }).join(' ')).toLowerCase().indexOf(q) >= 0; });
      mount(canvasHost, pipeCanvas(ctx, st, shown, reload, addBtn));
      if (!items.length) { mount(listHost); return; }
      if (!shown.length) { mount(listHost, h('p', { class: 'small muted', text: 'No pipeline matches “' + search.value + '”.' })); return; }
      mount(listHost, h('div', { class: 'card flush' }, h('div', { class: 'grid-wrap' }, h('table', { class: 'grid compact pipe-table' },
        h('thead', null, h('tr', null, ['Name', 'Destination', 'Tables', 'Schedule', 'Status', 'Last run', ''].map(function (t) { return h('th', { text: t }); }))),
        h('tbody', null, shown.map(function (p) {
          return h('tr', null,
            h('td', null, h('button', { class: 'linklike', type: 'button', text: p.name, onclick: function () { pipelineDialog(ctx, p.id, reload); } })),
            h('td', { class: 'small ellipsis pipe-dest', title: destLabel(p), text: destLabel(p) }),
            h('td', { class: 'small', text: p.tables.length + (p.mode === 'incremental' ? ' · incremental' : ' · full') }),
            h('td', { class: 'small', text: p.destination_kind === 'fivetran' ? pipeSchedule(p.schedule) + ' (Fivetran)' : pipeSchedule(p.schedule) }),
            h('td', null, pipeBadge(p)),
            h('td', { class: 'small muted', text: p.last_run_at ? fmtAgo(p.last_run_at) : '—' }),
            h('td', null, runButton(ctx, p, reload)));
        }))))));
    }
    search.addEventListener('input', draw);
    mount(el, head,
      canvasHost,
      items.length ? h('div', { class: 'row between pipe-toolbar' }, h('div', { class: 'search-box' }, icon('list'), search), h('span', { class: 'small muted', text: items.length + ' of ' + st.limits.pipelines + ' pipeline' + (st.limits.pipelines === 1 ? '' : 's') + ' on the ' + (st.limits.plan === 'free' ? 'Free' : 'Pro') + ' plan' })) : null,
      listHost,
      fivetranCard(ctx, st, reload));
    draw();
  };

  function runButton(ctx, p, reload) {
    const b = h('button', { class: 'btn btn-sm', type: 'button', disabled: p.running, 'data-busy': 'Starting…' }, icon(p.destination_kind === 'fivetran' ? 'refresh' : 'play'), h('span', { text: p.destination_kind === 'fivetran' ? 'Sync now' : 'Run now' }));
    b.addEventListener('click', function () {
      busy(b, async function () {
        await cp(ctx.orgId, pipePath(ctx, '/' + enc(p.id) + ':run'), { method: 'POST' });
        toast(p.destination_kind === 'fivetran' ? 'Fivetran is syncing' : 'Run started');
        await reload();
      });
    });
    return b;
  }

  function pipeCanvas(ctx, st, items, reload, addBtn) {
    const pr = st.primary || {};
    const region = pr.region || {};
    const ep = st.endpoint || {};
    const primary = h('div', { class: 'pipe-node primary' },
      h('div', { class: 'pipe-node-head' }, h('span', { class: 'pipe-node-ic' }, icon('engine')), h('div', null, h('div', { class: 'pipe-node-title', text: 'Primary Database' }), h('div', { class: 'small muted ellipsis', text: pr.name || '' }))),
      h('div', { class: 'pipe-region' }, flagOf(region.country), h('span', { text: region.label || region.id || '' }), region.label && region.label !== region.id ? h('span', { class: 'mono small muted', text: region.id }) : null),
      h('div', { class: 'small muted' }, ep.enabled ? h('span', { class: 'badge ok', text: 'Direct connections on' }) : h('span', { class: 'badge', text: 'Direct connections off' })));
    const nodes = items.length ? items.map(function (p) {
      const last = p.last_run;
      return h('div', { class: 'pipe-branch' }, h('div', { class: 'pipe-edge', 'aria-hidden': 'true' }),
        h('button', { class: 'pipe-node dest', type: 'button', onclick: function () { pipelineDialog(ctx, p.id, reload); }, 'aria-label': 'Pipeline ' + p.name },
          h('div', { class: 'pipe-node-head' }, h('span', { class: 'pipe-node-ic' }, icon(destIcon(p.destination_kind))), h('div', { class: 'min0' }, h('div', { class: 'pipe-node-title ellipsis', text: p.name }), h('div', { class: 'small muted ellipsis', text: destLabel(p) }))),
          h('div', { class: 'row between small' }, pipeBadge(p), h('span', { class: 'muted', text: p.destination_kind === 'fivetran' ? fivetranLine(st) : (last ? last.rows + ' rows · ' + fmtAgo(last.finished_at || last.created_at) : pipeSchedule(p.schedule)) }))));
    }) : [h('div', { class: 'pipe-branch' }, h('div', { class: 'pipe-edge dashed', 'aria-hidden': 'true' }),
      h('div', { class: 'pipe-node placeholder' }, h('div', { class: 'pipe-node-head' }, h('span', { class: 'pipe-node-ic' }, icon('send')), h('div', { class: 'pipe-node-title', text: 'No destinations yet' })),
        h('p', { class: 'small muted', text: 'Send tables to an external destination for analytics workloads.' }),
        h('button', { class: 'btn btn-primary btn-sm', type: 'button', disabled: addBtn.disabled, onclick: function () { addBtn.click(); } }, icon('plus'), h('span', { text: 'Add pipeline' }))))];
    return h('div', { class: 'pipe-canvas card', role: 'group', 'aria-label': 'Pipelines canvas' }, h('div', { class: 'pipe-canvas-inner' }, h('div', { class: 'pipe-src' }, primary), h('div', { class: 'pipe-dests' }, nodes)));
  }
  function fivetranLine(st) {
    const s = ((st.fivetran || {}).source || {}).status || {};
    if (s.sync_state === 'syncing') return 'syncing';
    if (s.succeeded_at) return 'last sync ' + fmtAgo(s.succeeded_at);
    return s.setup_state ? 'setup: ' + s.setup_state : 'waiting for Fivetran';
  }

  // ---- the Connect dialog
  async function connectDialog(ctx, onChange) {
    const owner = ctx.org.role === 'owner';
    const body = h('div', { class: 'stack connect-dialog' }, loading());
    const m = modal({ title: 'Connect to your project', body: body, wide: true, onClose: function () { if (changed && onChange) onChange(); } });
    let changed = false;
    async function load() {
      let st;
      try { st = await cp(ctx.orgId, epPath(ctx)); } catch (e) { if (e instanceof Halt) throw e; mount(body, errorBox(e)); return; }
      render(st);
    }
    function field(label, value) {
      return h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: label }), h('div', { class: 'kv-v row' }, h('code', { class: 'mono ellipsis', text: String(value) }), copyBtn(String(value), label, 'btn-xs')));
    }
    function render(st) {
      const err = h('div', { class: 'form-error' });
      if (!st.available) {
        mount(body, h('div', { class: 'notice' }, h('strong', { text: "Direct connections aren't offered on this server" }), h('p', { class: 'small', text: 'An operator turns them on (deploy/aws/README.md, "Postgres endpoint"). Your app can still use the project API.' })));
        return;
      }
      if (!st.enabled) {
        const on = h('button', { class: 'btn btn-primary', type: 'button', id: 'pg-enable', disabled: !owner, 'data-busy': 'Turning on…' }, icon('unlock'), h('span', { text: 'Turn on direct connections' }));
        on.addEventListener('click', function () { busy(on, async function () { const s = await cp(ctx.orgId, epPath(ctx, ':enable'), { method: 'POST' }); changed = true; render(s); }, err); });
        mount(body, h('p', { text: 'Connect with psql, a BI tool, an ORM or Fivetran: a Postgres login for this project only, through Strata\'s connection pooler, over TLS.' }),
          h('ul', { class: 'small ticks' }, h('li', { text: 'Closed until you add the IP addresses that may connect.' }), h('li', { text: 'The password is shown once; rotate it any time.' }), h('li', { text: 'Connections per login are limited by your plan.' })),
          owner ? null : h('p', { class: 'small muted', text: 'Only organization owners can turn this on.' }), err, h('div', { class: 'row' }, on));
        return;
      }
      const c = st.connection || {};
      const modeSel = h('div', { class: 'seg', role: 'tablist' });
      const detail = h('div');
      let mode = 'transaction';
      function showMode() {
        modeSel.querySelectorAll('button').forEach(function (b) { b.classList.toggle('active', b.dataset.mode === mode); b.setAttribute('aria-selected', String(b.dataset.mode === mode)); });
        const x = c[mode] || {};
        mount(detail,
          mode === 'read' ? readNote(x) : h('p', { class: 'small muted', text: mode === 'transaction' ? 'Transaction pooler: best for apps and serverless functions that open many short connections. Session features (prepared statements across transactions, LISTEN, advisory locks held across statements) aren\'t kept between transactions.' : 'Session pooler: one server connection per client connection, for tools that need a whole session (migrations, psql, BI tools, Fivetran).' }),
          h('div', { class: 'kv-list' }, field('Host', x.host), field('Port', x.port), field('Database', c.database), field('User', c.user), field('SSL mode', c.sslmode)),
          h('div', { class: 'field mt-s' }, h('label', { text: 'Connection string' }), codeBlock(x.uri, 'Connection string')),
          mode === 'session' ? h('div', { class: 'field' }, h('label', { text: 'psql' }), codeBlock(c.psql, 'psql command')) : null,
          !c.pooled ? h('p', { class: 'small muted', text: 'This server connects you to the engine directly (development mode): the allow-list below is recorded but not enforced here.' }) : null);
      }
      // The read-only string (replicas): offered only where the deployment runs the read pooler,
      // and only ever added; the other two never change.
      function readNote(x) {
        const lag = x.replicas === 0 ? h('span', { class: 'badge warn', text: 'No healthy replica: unavailable right now' })
          : (x.replicas ? h('span', { class: 'badge ok', text: x.replicas + (x.replicas === 1 ? ' replica' : ' replicas') + (x.lag_s === null || x.lag_s === undefined ? '' : ' · ' + (x.lag_s < 1 ? 'under 1 s' : x.lag_s.toFixed(1) + ' s') + ' behind') }) : null);
        return h('div', { class: 'stack-s' },
          h('p', { class: 'small muted', text: 'Read-only (replicas, same region): reads go to this region\'s replicas, never the primary, so they don\'t compete with your writes. Eventually consistent: typically less than a second behind, so a row you just wrote may not be there yet. Writes are refused ("cannot execute INSERT in a read-only transaction"). Use it for dashboards, reports and BI tools; keep writes and read-after-write on the other two.' }),
          lag);
      }
      const modes = [['transaction', 'Transaction pooler'], ['session', 'Session pooler']];
      if (c.read) modes.push(['read', 'Read-only (replicas, same region)']);
      modes.forEach(function (x) { modeSel.appendChild(h('button', { type: 'button', role: 'tab', 'data-mode': x[0], text: x[1], onclick: function () { mode = x[0]; showMode(); } })); });
      showMode();
      // Password: revealed once, then only rotation.
      const pwHost = h('div');
      function pwView(state) {
        const rev = h('button', { class: 'btn btn-primary btn-sm', type: 'button', id: 'pg-reveal', disabled: !owner || !state.password_available, 'data-busy': 'Revealing…' }, icon('eye'), h('span', { text: 'Reveal password' }));
        rev.addEventListener('click', function () {
          busy(rev, async function () {
            const r = await cp(ctx.orgId, epPath(ctx, '/password:reveal'), { method: 'POST' });
            mount(pwHost, h('div', { class: 'notice warn' }, h('strong', { text: 'Copy it now: it is shown once' }),
              h('div', { class: 'kv-list' }, field('Password', r.password)),
              h('div', { class: 'field mt-s' }, h('label', { text: 'Connection string with the password' }), codeBlock(r[mode + '_uri'] || r.session_uri, 'Connection string')),
              h('p', { class: 'small', text: r.note })));
          }, err);
        });
        const rot = h('button', { class: 'btn btn-sm', type: 'button', id: 'pg-rotate', disabled: !owner, 'data-busy': 'Rotating…' }, icon('refresh'), h('span', { text: 'Rotate password' }));
        rot.addEventListener('click', async function () {
          if (!await confirmBox({ title: 'Rotate the password?', message: 'Connections using the current password are closed, and the new password is shown once.', confirmText: 'Rotate' })) return;
          busy(rot, async function () { const s = await cp(ctx.orgId, epPath(ctx, ':rotate'), { method: 'POST' }); mount(pwHost, pwView(s)); }, err);
        });
        return h('div', { class: 'row wrap' }, rev, rot, h('span', { class: 'small muted', text: state.password_available ? 'A new password is waiting to be revealed.' : 'Shown ' + (state.revealed_at ? fmtAgo(state.revealed_at) : 'already') + '. Strata doesn\'t keep it: rotate for a new one.' }));
      }
      mount(pwHost, pwView(st));
      const off = h('button', { class: 'btn btn-danger btn-sm', type: 'button', disabled: !owner, 'data-busy': 'Turning off…' }, h('span', { text: 'Turn off' }));
      off.addEventListener('click', async function () {
        if (!await confirmBox({ title: 'Turn off direct connections?', message: 'The login is removed and every direct connection (Fivetran\'s too) is closed. Your data stays.', confirmText: 'Turn off', danger: true })) return;
        busy(off, async function () { const s = await cp(ctx.orgId, epPath(ctx, ':disable'), { method: 'POST' }); changed = true; render(s); }, err);
      });
      mount(body, h('div', { class: 'row between' }, modeSel, st.open ? h('span', { class: 'badge ok', text: 'Open to your allow-list' }) : h('span', { class: 'badge warn', text: 'Closed: no addresses allowed yet' })),
        detail, h('h3', { class: 'mt', text: 'Password' }), pwHost, h('h3', { class: 'mt', text: 'Who may connect' }), allowListEditor(ctx, st, owner, function (s) { changed = true; render(s); }), err,
        h('div', { class: 'row between mt' }, h('span', { class: 'small muted', text: 'Login ' + c.user + ' · up to ' + st.connection_limit + ' connections' }), off));
    }
    load();
    return m;
  }

  function allowListEditor(ctx, st, owner, done) {
    const al = st.allow_list || { cidrs: [], presets: [] };
    let cidrs = al.cidrs.slice();
    const presets = new Set(al.presets);
    const err = h('div', { class: 'form-error' });
    const chips = h('div', { class: 'chips' });
    function drawChips() {
      mount(chips, cidrs.length ? cidrs.map(function (c, i) {
        return h('span', { class: 'chip' }, h('code', { text: c.cidr }), c.label ? h('span', { class: 'muted', text: c.label }) : null,
          owner ? h('button', { class: 'chip-x', type: 'button', 'aria-label': 'Remove ' + c.cidr, onclick: function () { cidrs.splice(i, 1); drawChips(); } }, icon('x')) : null);
      }) : h('span', { class: 'small muted', text: 'No addresses: nothing can connect.' }));
    }
    drawChips();
    const cidr = h('input', { type: 'text', id: 'pg-cidr', placeholder: '203.0.113.7 or 203.0.113.0/24', autocomplete: 'off', spellcheck: 'false', disabled: !owner });
    const label = h('input', { type: 'text', id: 'pg-cidr-label', placeholder: 'Label (optional)', maxlength: '64', disabled: !owner });
    const addB = h('button', { class: 'btn btn-sm', type: 'button', disabled: !owner, onclick: function () {
      const v = cidr.value.trim();
      if (!v) return;
      cidrs.push({ cidr: v, label: label.value.trim() }); cidr.value = ''; label.value = ''; drawChips();
    } }, icon('plus'), h('span', { text: 'Add' }));
    const presetBoxes = (st.presets || []).map(function (p) {
      const box = h('input', { type: 'checkbox', checked: presets.has(p.id), disabled: !owner, onchange: function () { if (box.checked) presets.add(p.id); else presets.delete(p.id); } });
      return h('label', { class: 'check small preset' }, box, h('span', null, h('strong', { text: p.label }), ' ', h('code', { class: 'mono', text: p.cidrs.join(', ') }),
        p.verified ? null : h('span', { class: 'muted' }, ' · check against ', h('a', { href: p.source, target: '_blank', rel: 'noopener noreferrer', text: 'the source' }), ' (and your Fivetran connection page)')));
    });
    const save = h('button', { class: 'btn btn-primary btn-sm', type: 'button', id: 'pg-allow-save', disabled: !owner, 'data-busy': 'Saving…' }, icon('check'), h('span', { text: 'Save allow-list' }));
    save.addEventListener('click', function () {
      busy(save, async function () {
        const s = await cp(ctx.orgId, epPath(ctx, '/allow-list'), { method: 'PUT', body: { cidrs: cidrs, presets: Array.from(presets) } });
        toast('Allow-list saved'); done(s);
      }, err);
    });
    return h('div', { class: 'stack' }, h('p', { class: 'small muted', text: 'Only these addresses reach the pooler; everyone else is refused before a password is tried. 0.0.0.0/0 is never accepted.' }),
      chips, h('div', { class: 'row wrap allow-add' }, cidr, label, addB),
      presetBoxes.length ? h('div', { class: 'stack-s' }, h('div', { class: 'small strong', text: 'Presets' }), presetBoxes) : null, err, h('div', { class: 'row' }, save));
  }

  // ---- Add pipeline
  async function addPipelineWizard(ctx, st, done) {
    const dests = st.destinations || {};
    const err = h('div', { class: 'form-error' });
    const step = h('div', { class: 'wizard-body' });
    const back = h('button', { class: 'btn', type: 'button', text: 'Back' });
    const next = h('button', { class: 'btn btn-primary', type: 'button', id: 'pipe-next', text: 'Next', 'data-busy': 'Creating…' });
    const m = modal({ title: 'Add pipeline', body: h('div', null, h('ol', { class: 'wizard-steps small' }, h('li', { text: 'Destination' }), h('li', { text: 'Tables' }), h('li', { text: 'Schedule' })), step, err), foot: [back, next], wide: true });
    const S = { kind: dests.s3 && dests.s3.available ? 's3' : (dests.local && dests.local.available ? 'local' : 's3'), format: 'iceberg', bucket: (dests.s3 && dests.s3.buckets || [])[0] || '', prefix: '', path: 'lake',
      tables: {}, cursors: {}, mode: 'full', schedule: st.limits && st.limits.plan === 'free' ? 'daily' : 'hourly', name: '' };
    let at = 0, tableList = null;
    function kindCard(kind, title, text, ok, why) {
      const r = h('input', { type: 'radio', name: 'pipe-kind', value: kind, checked: S.kind === kind, disabled: !ok, onchange: function () { S.kind = kind; draw(); } });
      return h('label', { class: 'kind-card' + (ok ? '' : ' disabled') }, r, h('span', { class: 'pipe-node-ic' }, icon(destIcon(kind))), h('span', null, h('strong', { text: title }), h('span', { class: 'small muted block', text: ok ? text : why })));
    }
    async function draw() {
      mount(err);
      m.box.querySelectorAll('.wizard-steps li').forEach(function (li, i) { li.classList.toggle('active', i === at); li.classList.toggle('done', i < at); });
      back.hidden = at === 0; next.textContent = at === 2 ? 'Create pipeline' : 'Next';
      if (at === 0) {
        const kinds = h('div', { class: 'kind-grid' },
          kindCard('s3', 'Amazon S3', 'Iceberg tables or Parquet files in your bucket, written with your project\'s AWS role.', dests.s3 && dests.s3.available, 'Connect your AWS account and link a bucket first (Settings, Integrations, AWS).'),
          dests.local && dests.local.available ? kindCard('local', 'Local folder', 'A folder on this server (development only).', true, '') : null,
          kindCard('fivetran', 'Fivetran', 'Replicate to your warehouse through Fivetran: set it up in the Fivetran section below.', false, 'Use the Fivetran section on this page: it creates the pipeline.'),
          h('div', { class: 'kind-card disabled' }, h('span', { class: 'pipe-node-ic' }, icon('send')), h('span', null, h('strong', { text: 'Webhook or Kafka' }), h('span', { class: 'small muted block', text: 'Not offered yet.' }))));
        const fmt = h('select', { id: 'pipe-format' }, h('option', { value: 'iceberg', text: 'Apache Iceberg tables' }), h('option', { value: 'parquet', text: 'Parquet files' }));
        fmt.value = S.format; fmt.addEventListener('change', function () { S.format = fmt.value; });
        let where;
        if (S.kind === 's3') {
          const b = h('select', { id: 'pipe-bucket' }, (dests.s3.buckets || []).map(function (x) { return h('option', { value: x, text: x }); }));
          b.value = S.bucket; b.addEventListener('change', function () { S.bucket = b.value; });
          const pre = h('input', { type: 'text', id: 'pipe-prefix', placeholder: 'strata/' + ctx.pid + '/…', value: S.prefix, oninput: function () { S.prefix = pre.value; } });
          where = h('div', { class: 'form-grid' }, h('div', { class: 'field' }, h('label', { for: 'pipe-bucket', text: 'Bucket' }), b), h('div', { class: 'field' }, h('label', { for: 'pipe-prefix', text: 'Prefix (optional)' }), pre));
        } else {
          const p = h('input', { type: 'text', id: 'pipe-path', value: S.path, oninput: function () { S.path = p.value; } });
          where = h('div', { class: 'field' }, h('label', { for: 'pipe-path', text: 'Folder' }), p);
        }
        mount(step, kinds, h('div', { class: 'form-grid mt' }, h('div', { class: 'field' }, h('label', { for: 'pipe-format', text: 'Format' }), fmt)), where);
      } else if (at === 1) {
        mount(step, loading('Loading tables…'));
        if (!tableList) {
          try { tableList = (await cp(ctx.orgId, pipePath(ctx, '/tables'))).items || []; } catch (e) { if (e instanceof Halt) throw e; mount(step, errorBox(e)); return; }
        }
        const modeSel = h('select', { id: 'pipe-mode' }, h('option', { value: 'full', text: 'Full refresh: every row, every run' }), h('option', { value: 'incremental', text: 'Incremental: new and changed rows by a cursor column' }));
        modeSel.value = S.mode;
        const rows = h('div', { class: 'pipe-tables' });
        function drawRows() {
          mount(rows, tableList.length ? tableList.map(function (t) {
            const k = t.schema + '.' + t.name;
            const ok = t.key.length > 0;
            const box = h('input', { type: 'checkbox', checked: !!S.tables[k], disabled: !ok, onchange: function () { if (box.checked) S.tables[k] = t; else delete S.tables[k]; } });
            let cur = null;
            if (S.mode === 'incremental') {
              cur = h('select', { 'aria-label': 'Cursor column of ' + k, disabled: !ok || !t.cursor_candidates.length }, h('option', { value: '', text: t.cursor_candidates.length ? 'Cursor column…' : 'No timestamp or integer column' }),
                t.cursor_candidates.map(function (c) { return h('option', { value: c, text: c }); }));
              cur.value = S.cursors[k] || (t.cursor_candidates.indexOf('updated_at') >= 0 ? 'updated_at' : '');
              S.cursors[k] = cur.value;
              cur.addEventListener('change', function () { S.cursors[k] = cur.value; });
            }
            return h('div', { class: 'pipe-table-row' + (ok ? '' : ' muted') }, h('label', { class: 'check' }, box, h('span', null, h('code', { text: k }), h('span', { class: 'small muted', text: ok ? ' · key ' + t.key.join(', ') + (t.estimated_rows > 0 ? ' · ~' + t.estimated_rows + ' rows' : '') : ' · no primary key' }))), cur);
          }) : h('p', { class: 'small muted', text: 'No tables yet: create one in the Table editor first.' }));
        }
        modeSel.addEventListener('change', function () { S.mode = modeSel.value; drawRows(); });
        drawRows();
        mount(step, h('div', { class: 'field' }, h('label', { for: 'pipe-mode', text: 'Mode' }), modeSel), h('p', { class: 'small muted', text: 'Tables need a primary key. Incremental runs send rows whose cursor moved past the last run (inserts and updates; deletes need a full refresh).' }), rows);
      } else {
        const name = h('input', { type: 'text', id: 'pipe-name', maxlength: '100', value: S.name || (S.kind === 's3' ? 'To ' + S.bucket : 'To ' + S.path), oninput: function () { S.name = name.value; } });
        S.name = name.value;
        const sched = h('select', { id: 'pipe-schedule' }, PIPE_SCHEDULES.map(function (x) {
          const tooOften = st.limits && st.limits.min_interval_s > 900 && (x[0] === '15m' || x[0] === 'hourly');
          return h('option', { value: x[0], text: x[1] + (tooOften ? ' (Pro plan)' : ''), disabled: tooOften });
        }));
        sched.value = S.schedule; sched.addEventListener('change', function () { S.schedule = sched.value; });
        mount(step, h('div', { class: 'form-grid' }, h('div', { class: 'field' }, h('label', { for: 'pipe-name', text: 'Name' }), name), h('div', { class: 'field' }, h('label', { for: 'pipe-schedule', text: 'Schedule' }), sched)),
          h('p', { class: 'small muted', text: 'Scheduled runs never wake a sleeping database: they wait until it is awake. Run now always works.' }),
          h('div', { class: 'kv-list' }, h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Destination' }), h('div', { class: 'kv-v', text: S.kind === 's3' ? 's3://' + S.bucket + '/' + (S.prefix || '(default prefix)') + ' · ' + S.format : S.path + ' · ' + S.format })),
            h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Tables' }), h('div', { class: 'kv-v', text: Object.keys(S.tables).join(', ') || '—' }))));
      }
    }
    back.addEventListener('click', function () { if (at > 0) { at--; draw(); } });
    next.addEventListener('click', function () {
      if (at === 0) {
        if (S.kind === 's3' && !S.bucket) { mount(err, errorBox({ message: 'Choose a bucket', next_step: 'Link one in Settings, Integrations, AWS.' })); return; }
        at = 1; draw(); return;
      }
      if (at === 1) {
        const ks = Object.keys(S.tables);
        if (!ks.length) { mount(err, errorBox({ message: 'Choose at least one table' })); return; }
        if (S.mode === 'incremental' && ks.some(function (k) { return !S.cursors[k]; })) { mount(err, errorBox({ message: 'Choose the cursor column of every table' })); return; }
        at = 2; draw(); return;
      }
      busy(next, async function () {
        const dest = S.kind === 's3' ? { bucket: S.bucket, prefix: S.prefix || undefined, format: S.format } : { path: S.path, format: S.format };
        const tables = Object.keys(S.tables).map(function (k) { const t = S.tables[k]; return { schema: t.schema, name: t.name, cursor: S.mode === 'incremental' ? S.cursors[k] : null }; });
        await cp(ctx.orgId, pipePath(ctx), { method: 'POST', body: { name: S.name, destination_kind: S.kind, destination: dest, tables: tables, mode: S.mode, schedule: S.schedule } });
        toast('Pipeline created'); m.close(); done();
      }, err);
    });
    draw();
  }

  // ---- one pipeline: details and history
  async function pipelineDialog(ctx, id, done) {
    const owner = ctx.org.role === 'owner';
    const body = h('div', null, loading());
    const m = modal({ title: 'Pipeline', body: body, wide: true, onClose: function () { if (changed) done(); } });
    let changed = false;
    async function load() {
      let r;
      try { r = await cp(ctx.orgId, pipePath(ctx, '/' + enc(id))); } catch (e) { if (e instanceof Halt) throw e; mount(body, errorBox(e)); return; }
      const p = r.pipeline;
      m.box.querySelector('.modal-head h2').textContent = p.name;
      const err = h('div', { class: 'form-error' });
      const pause = h('button', { class: 'btn btn-sm', type: 'button', disabled: !owner, 'data-busy': 'Saving…' }, icon(p.state === 'paused' ? 'play' : 'pause'), h('span', { text: p.state === 'paused' ? 'Resume' : 'Pause' }));
      pause.addEventListener('click', function () { busy(pause, async function () { await cp(ctx.orgId, pipePath(ctx, '/' + enc(id)), { method: 'PATCH', body: { state: p.state === 'paused' ? 'active' : 'paused' } }); changed = true; await load(); }, err); });
      const del = p.destination_kind === 'fivetran' ? null : h('button', { class: 'btn btn-danger btn-sm', type: 'button', disabled: !owner, 'data-busy': 'Deleting…' }, icon('trash'), h('span', { text: 'Delete' }));
      if (del) del.addEventListener('click', async function () {
        if (!await confirmBox({ title: 'Delete ' + p.name + '?', message: 'Runs stop and the history goes. What it already wrote stays in the destination.', confirmText: 'Delete', danger: true })) return;
        busy(del, async function () { await cp(ctx.orgId, pipePath(ctx, '/' + enc(id)), { method: 'DELETE' }); toast('Pipeline deleted'); changed = true; m.close(); }, err);
      });
      const refresh = h('button', { class: 'btn btn-sm', type: 'button', onclick: load }, icon('refresh'), h('span', { text: 'Refresh' }));
      mount(body,
        h('div', { class: 'row between' }, pipeBadge(p), h('div', { class: 'row' }, refresh, runButton(ctx, p, async function () { changed = true; await load(); }), pause, del)),
        h('div', { class: 'kv-list mt-s' },
          h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Destination' }), h('div', { class: 'kv-v small', text: destLabel(p) })),
          h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Tables' }), h('div', { class: 'kv-v small' }, p.tables.map(function (t) { return h('code', { class: 'tag', text: t.schema + '.' + t.name + (t.cursor ? ' (' + t.cursor + ')' : '') }); }))),
          h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Mode · schedule' }), h('div', { class: 'kv-v small', text: (p.mode === 'incremental' ? 'Incremental' : 'Full refresh') + ' · ' + pipeSchedule(p.schedule) + (p.next_run_at ? ' · next ' + fmtDate(p.next_run_at, true) : '') })),
          p.last_note ? h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'Last note' }), h('div', { class: 'kv-v small', text: p.last_note })) : null),
        err, h('h3', { class: 'mt', text: 'Runs' }),
        r.runs.length ? h('div', { class: 'grid-wrap' }, h('table', { class: 'grid compact' },
          h('thead', null, h('tr', null, ['Started', 'Trigger', 'Status', 'Rows', 'Size', 'Tables', 'Detail'].map(function (t) { return h('th', { text: t }); }))),
          h('tbody', null, r.runs.map(function (x) {
            const s = PIPE_STATUS[x.status] || ['', cap(x.status)];
            return h('tr', null, h('td', { class: 'small', text: fmtDate(x.started_at || x.created_at, true) }), h('td', { class: 'small', text: x.trigger }),
              h('td', null, h('span', { class: 'badge ' + s[0], text: s[1] })), h('td', { class: 'small', text: String(x.rows) }), h('td', { class: 'small', text: fmtBytes(x.bytes) }),
              h('td', { class: 'small', text: x.tables_done + ' / ' + x.tables }), h('td', { class: 'small wrap-any', text: x.error || x.note || '' }));
          })))) : h('p', { class: 'small muted', text: 'No runs yet.' }));
    }
    load();
  }

  // ---- Fivetran
  function fivetranCard(ctx, st, reload) {
    const owner = ctx.org.role === 'owner';
    const acct = st.fivetran;
    const host = h('div', { class: 'card mt', id: 'fivetran-card' });
    const err = h('div', { class: 'form-error' });
    const title = h('div', { class: 'row between' }, h('h2', { class: 'row' }, icon('bolt', 'h-ic'), h('span', { text: 'Fivetran' })),
      acct ? h('span', { class: 'badge ' + (acct.status === 'ok' ? 'ok' : 'danger'), text: acct.status === 'ok' ? 'Connected · key …' + acct.api_key_hint : 'Key refused' }) : null);
    const intro = h('p', { class: 'small muted', text: 'Load data from hundreds of SaaS apps into this project, or replicate its tables to your warehouse. Fivetran connects through the Postgres endpoint (Connect), from Fivetran\'s published addresses.' });
    if (!acct) {
      const key = h('input', { type: 'text', id: 'ft-key', autocomplete: 'off', spellcheck: 'false', disabled: !owner });
      const sec = h('input', { type: 'password', id: 'ft-secret', autocomplete: 'off', disabled: !owner });
      const go_ = h('button', { class: 'btn btn-primary', type: 'button', disabled: !owner, 'data-busy': 'Checking…' }, icon('check'), h('span', { text: 'Connect Fivetran' }));
      go_.addEventListener('click', function () { busy(go_, async function () { await cp(ctx.orgId, ftPath(ctx), { method: 'PUT', body: { api_key: key.value.trim(), api_secret: sec.value.trim() } }); toast('Fivetran connected'); reload(); }, err); });
      mount(host, title, intro, h('div', { class: 'form-grid' }, h('div', { class: 'field' }, h('label', { for: 'ft-key', text: 'API key' }), key), h('div', { class: 'field' }, h('label', { for: 'ft-secret', text: 'API secret' }), sec)),
        h('p', { class: 'small muted', text: 'In Fivetran: Settings, API Config. Strata keeps them write-only and calls only api.fivetran.com.' }), err, h('div', { class: 'row' }, go_));
      return host;
    }
    const parts = [title, intro];
    // Destination: SaaS data into Strata
    const d = acct.destination;
    const dBox = h('div', { class: 'ft-part' }, h('h3', { text: 'Load data into Strata' }));
    if (d && d.destination_id) {
      add(dBox, h('p', { class: 'small' }, 'Fivetran destination ', h('code', { text: d.destination_id }), ' writes as ', h('code', { text: d.role }), ' (it can create schemas of its own, nothing else).'), testsList(d.setup_tests));
      const t = h('button', { class: 'btn btn-sm', type: 'button', disabled: !owner, 'data-busy': 'Testing…' }, icon('refresh'), h('span', { text: 'Run setup tests' }));
      t.addEventListener('click', function () { busy(t, async function () { await cp(ctx.orgId, ftPath(ctx, '/destination:test'), { method: 'POST' }); reload(); }, err); });
      const rm = h('button', { class: 'btn btn-sm btn-danger', type: 'button', disabled: !owner, 'data-busy': 'Removing…' }, h('span', { text: 'Remove' }));
      rm.addEventListener('click', async function () { if (!await confirmBox({ title: 'Remove the Fivetran destination?', message: 'Fivetran stops loading into this project; the data it loaded stays.', confirmText: 'Remove', danger: true })) return; busy(rm, async function () { await cp(ctx.orgId, ftPath(ctx, '/destination'), { method: 'DELETE' }); reload(); }, err); });
      add(dBox, h('div', { class: 'row' }, t, rm));
    } else {
      const go_ = h('button', { class: 'btn btn-sm btn-primary', type: 'button', id: 'ft-dest', disabled: !owner, 'data-busy': 'Setting up…' }, icon('plus'), h('span', { text: 'Use Strata as a Fivetran destination' }));
      go_.addEventListener('click', function () { busy(go_, async function () { await cp(ctx.orgId, ftPath(ctx, '/destination'), { method: 'POST', body: {} }); toast('Fivetran destination ready'); reload(); }, err); });
      add(dBox, h('p', { class: 'small muted', text: 'Creates a loader login and a Fivetran PostgreSQL destination pointing at this project, adds Fivetran\'s addresses to the allow-list, and runs Fivetran\'s setup tests.' }), h('div', { class: 'row' }, go_));
    }
    // Source: Strata into a warehouse
    const s = acct.source;
    const sBox = h('div', { class: 'ft-part' }, h('h3', { text: 'Replicate to your warehouse' }));
    if (s && s.connection_id) {
      const stt = s.status || {};
      add(sBox, h('p', { class: 'small' }, 'Fivetran connection ', h('code', { text: s.connection_id }), ' reads as ', h('code', { text: s.role }), ' (query-based: new and changed rows by xmin).'),
        h('div', { class: 'small muted', text: 'Setup: ' + (stt.setup_state || '—') + ' · sync: ' + (stt.sync_state || '—') + (stt.succeeded_at ? ' · last success ' + fmtAgo(stt.succeeded_at) : '') + (stt.failed_at ? ' · last failure ' + fmtAgo(stt.failed_at) : '') }));
      const sync = h('button', { class: 'btn btn-sm btn-primary', type: 'button', 'data-busy': 'Starting…' }, icon('refresh'), h('span', { text: 'Sync now' }));
      sync.addEventListener('click', function () { busy(sync, async function () { await cp(ctx.orgId, ftPath(ctx, '/source:sync'), { method: 'POST' }); toast('Fivetran is syncing'); reload(); }, err); });
      const rm = h('button', { class: 'btn btn-sm btn-danger', type: 'button', disabled: !owner, 'data-busy': 'Removing…' }, h('span', { text: 'Remove replication' }));
      rm.addEventListener('click', async function () { if (!await confirmBox({ title: 'Remove replication?', message: 'The Fivetran connection is deleted and its login removed. Data already in your warehouse stays.', confirmText: 'Remove', danger: true })) return; busy(rm, async function () { await cp(ctx.orgId, ftPath(ctx, '/source'), { method: 'DELETE' }); reload(); }, err); });
      add(sBox, h('div', { class: 'row' }, sync, rm));
    } else {
      const go_ = h('button', { class: 'btn btn-sm btn-primary', type: 'button', id: 'ft-src', disabled: !owner }, icon('plus'), h('span', { text: 'Replicate tables with Fivetran' }));
      go_.addEventListener('click', function () { fivetranSourceDialog(ctx, st, reload); });
      add(sBox, h('p', { class: 'small muted', text: 'Choose a Fivetran destination (your warehouse) and tables: Strata creates a read-only login for exactly those tables and the Fivetran connection.' }), h('div', { class: 'row' }, go_));
    }
    parts.push(h('div', { class: 'ft-parts' }, dBox, sBox), err);
    const forget = h('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: !owner, 'data-busy': 'Disconnecting…' }, h('span', { text: 'Disconnect Fivetran' }));
    forget.addEventListener('click', function () { busy(forget, async function () { await cp(ctx.orgId, ftPath(ctx), { method: 'DELETE' }); reload(); }, err); });
    parts.push(h('div', { class: 'row end' }, forget));
    mount(host, parts);
    return host;
  }
  function testsList(tests) {
    if (!tests || !tests.length) return null;
    return h('ul', { class: 'ft-tests small' }, tests.map(function (t) {
      const ok = /^(PASSED|SKIPPED|WARNING)$/i.test(t.status);
      return h('li', { class: ok ? 'ok' : 'bad' }, icon(ok ? 'check' : 'x'), h('span', { text: t.title + (t.message ? ': ' + t.message : '') }));
    }));
  }
  async function fivetranSourceDialog(ctx, st, done) {
    const err = h('div', { class: 'form-error' });
    const body = h('div', null, loading());
    const go_ = h('button', { class: 'btn btn-primary', type: 'button', text: 'Create the Fivetran connection', 'data-busy': 'Creating…', disabled: true });
    const m = modal({ title: 'Replicate to your warehouse', body: h('div', null, body, err), foot: [go_], wide: true });
    let groups, tables;
    try {
      const r = await Promise.all([cp(ctx.orgId, ftPath(ctx, '/groups')), cp(ctx.orgId, pipePath(ctx, '/tables'))]);
      groups = r[0].items || []; tables = r[1].items || [];
    } catch (e) { if (e instanceof Halt) throw e; mount(body, errorBox(e)); return; }
    const g = h('select', { id: 'ft-group' }, groups.map(function (x) { return h('option', { value: x.id, text: x.name + ' (' + x.id + ')' }); }));
    const sched = h('select', { id: 'ft-schedule' }, PIPE_SCHEDULES.filter(function (x) { return x[0] !== 'off'; }).map(function (x) {
      const tooOften = st.limits && st.limits.min_interval_s > 900 && x[0] !== 'daily';
      return h('option', { value: x[0], text: x[1] + (tooOften ? ' (Pro plan)' : ''), disabled: tooOften });
    }));
    sched.value = 'daily';
    const chosen = new Set();
    const list = h('div', { class: 'pipe-tables' }, tables.map(function (t) {
      const k = t.schema + '.' + t.name;
      const b = h('input', { type: 'checkbox', onchange: function () { if (b.checked) chosen.add(k); else chosen.delete(k); go_.disabled = !chosen.size || !groups.length; } });
      return h('label', { class: 'check pipe-table-row' }, b, h('code', { text: k }));
    }));
    mount(body, groups.length ? null : h('div', { class: 'notice warn' }, h('strong', { text: 'Your Fivetran account has no destinations yet' }), h('p', { class: 'small', text: 'Add your warehouse as a destination in Fivetran first, then come back.' })),
      h('div', { class: 'form-grid' }, h('div', { class: 'field' }, h('label', { for: 'ft-group', text: 'Fivetran destination (group)' }), g), h('div', { class: 'field' }, h('label', { for: 'ft-schedule', text: 'Sync' }), sched)),
      h('p', { class: 'small muted', text: 'Fivetran reads new and changed rows with queries (xmin), not logical replication: nothing on the shared engine holds WAL for it.' }), list);
    go_.addEventListener('click', function () {
      busy(go_, async function () {
        await cp(ctx.orgId, ftPath(ctx, '/source'), { method: 'POST', body: { group_id: g.value, schedule: sched.value, tables: Array.from(chosen).map(function (k) { const i = k.indexOf('.'); return { schema: k.slice(0, i), name: k.slice(i + 1) }; }) } });
        toast('Fivetran connection created'); m.close(); done();
      }, err);
    });
  }

  TAB_FN.alerts = async function (ctx, el) {
    const rulesHost = h('div', null, loading('Loading rules…'));
    const histHost = h('div', null, loading('Loading alerts…'));
    const histTotals = h('span', { class: 'small muted' });
    const chanHost = h('div', null, loading());
    let metrics = {};

    // -- create a rule
    const name = h('input', { type: 'text', id: 'ar-name', maxlength: '100', autocomplete: 'off', placeholder: 'API errors' });
    const metric = h('select', { id: 'ar-metric' });
    const cmp = h('select', { id: 'ar-cmp', 'aria-label': 'Comparison' }, ['>', '>=', '<', '<='].map(function (c) { return h('option', { value: c, text: c === '>' ? 'above' : c === '>=' ? 'at or above' : c === '<' ? 'below' : 'at or below' }); }));
    const threshold = h('input', { type: 'number', id: 'ar-threshold', step: 'any', inputmode: 'decimal' });
    const unit = h('span', { class: 'input-unit small muted' });
    const windowMin = h('input', { type: 'number', id: 'ar-window', min: '1', max: '1440', step: '1', value: '5', inputmode: 'numeric' });
    const windowField = h('div', { class: 'field' }, h('label', { for: 'ar-window', text: 'For the last (minutes)' }), windowMin, h('div', { class: 'hint', text: 'Measured over this window, every few seconds.' }));
    const sev = h('select', { id: 'ar-sev' }, [['warning', 'Warning'], ['critical', 'Critical'], ['info', 'Info']].map(function (s) { return h('option', { value: s[0], text: s[1] }); }));
    const err = h('div', { class: 'form-error' });
    const btn = h('button', { class: 'btn btn-primary', type: 'submit', 'data-busy': 'Creating…' }, icon('plus'), h('span', { text: 'Create rule' }));
    function onMetric() {
      const k = RULE_KINDS.find(function (x) { return x[0] === metric.value; });
      unit.textContent = k ? k[2] : '';
      windowField.hidden = !(k && k[4]);
      if (k && !threshold.value) threshold.placeholder = String(k[3]);
      if (!name.value || name.dataset.auto) { name.value = k ? k[1] : metric.value.replace(/_/g, ' '); name.dataset.auto = '1'; }
    }
    name.addEventListener('input', function () { delete name.dataset.auto; });
    metric.addEventListener('change', onMetric);
    const form = h('form', { class: 'card', novalidate: true }, h('h2', { text: 'New alert rule' }),
      h('div', { class: 'form-grid rule-grid' },
        h('div', { class: 'field' }, h('label', { for: 'ar-metric', text: 'When' }), metric),
        h('div', { class: 'field' }, h('label', { for: 'ar-threshold', text: 'Is' }), h('div', { class: 'input-row' }, cmp, threshold, unit)),
        windowField,
        h('div', { class: 'field' }, h('label', { for: 'ar-name', text: 'Name' }), name),
        h('div', { class: 'field' }, h('label', { for: 'ar-sev', text: 'Severity' }), sev)),
      err, h('div', { class: 'row' }, btn, h('span', { class: 'small muted', text: 'Alerts go to the delivery channels below, and stay listed under History.' })));
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      err.replaceChildren();
      const t = Number(threshold.value);
      if (threshold.value.trim() === '' || !isFinite(t)) { mount(err, errorBox({ message: 'Enter a threshold', next_step: 'A number, such as ' + (threshold.placeholder || '5') + '.' })); threshold.focus(); return; }
      const body = { name: name.value.trim() || metric.value, metric: metric.value, comparator: cmp.value, threshold: t, severity: sev.value };
      if (!windowField.hidden) {
        const wm = Number(windowMin.value);
        if (!(wm >= 1 && wm <= 1440)) { mount(err, errorBox({ message: 'The window is 1 to 1440 minutes' })); windowMin.focus(); return; }
        body.window_minutes = Math.round(wm);
      }
      busy(btn, async function () {
        await cp(ctx.orgId, projPath(ctx, '/alert-rules'), { method: 'POST', body: body });
        toast('Rule ' + body.name + ' created');
        threshold.value = ''; delete name.dataset.auto; name.value = ''; onMetric();
        loadRules();
      }, err);
    });

    async function loadRules() {
      let r;
      try { r = await cp(ctx.orgId, projPath(ctx, '/alert-rules')); }
      catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(rulesHost, errorBox(e, "We couldn't load the alert rules")); return; }
      if (!el.isConnected) return;
      if (!Object.keys(metrics).length) {
        metrics = r.metrics || {};
        const known = RULE_KINDS.filter(function (k) { return metrics[k[0]]; });
        const more = Object.keys(metrics).filter(function (m) { return !RULE_KINDS.some(function (k) { return k[0] === m; }); });
        mount(metric, known.map(function (k) { return h('option', { value: k[0], text: k[1] + ' (' + k[2] + ')' }); }),
          more.length ? h('optgroup', { label: 'More' }, more.map(function (m) { return h('option', { value: m, text: metrics[m] }); })) : null);
        onMetric();
      }
      const items = r.items || [];
      if (!items.length) { mount(rulesHost, h('p', { class: 'small muted', text: 'No rules yet. Create one above, for example an error rate above 5% for 5 minutes.' })); return; }
      mount(rulesHost, h('div', { class: 'grid-wrap borderless bk-wrap' }, h('table', { class: 'grid compact rule-table bk-table' },
        h('thead', null, h('tr', null, ['Rule', 'Condition', 'Now', 'State', ''].map(function (c, i) { return h('th', { scope: 'col', class: i === 2 ? 'num' : i === 4 ? 'actions-col' : null }, h('span', { class: 'th-name', text: c })); }))),
        h('tbody', null, items.map(function (x) {
          const del = h('button', { class: 'btn btn-ghost btn-xs danger-text', type: 'button', 'aria-label': 'Delete rule ' + x.name, 'data-busy': '…' }, icon('trash'));
          del.addEventListener('click', async function () {
            const ok = await confirmBox({ title: 'Delete rule ' + x.name + '?', danger: true, confirmText: 'Delete rule', message: 'Alerts it already raised stay in the history.' });
            if (!ok) return;
            busy(del, async function () { await cp(ctx.orgId, projPath(ctx, '/alert-rules/' + enc(x.id)), { method: 'DELETE' }); toast('Rule deleted'); loadRules(); });
          });
          const k = RULE_KINDS.find(function (y) { return y[0] === x.metric; });
          return h('tr', null,
            h('td', { 'data-label': 'Rule' }, h('strong', { text: x.name }), ' ', h('span', { class: 'badge plain tiny ' + (x.severity === 'critical' ? 'danger' : x.severity === 'warning' ? 'warn' : ''), text: x.severity })),
            h('td', { class: 'small', 'data-label': 'Condition', text: ruleText(x) }),
            h('td', { class: 'num mono small', 'data-label': 'Now', text: x.last_value == null ? '—' : fmtNum(x.last_value, 2) + (k ? (k[2] === '%' ? '%' : ' ' + k[2]) : '') }),
            h('td', { 'data-label': 'State' }, x.state === 'firing' ? h('span', { class: 'badge danger', title: (x.open_alerts || []).length ? (x.open_alerts.length === 1 ? 'Its alert is open in History' : x.open_alerts.length + ' of its alerts are open in History') : 'Over the threshold', text: 'Firing' }) : h('span', { class: 'badge ok plain', text: 'OK' })),
            h('td', { class: 'actions-col' }, del));
        })))));
    }

    // -- delivery channels (organization-wide, managed by its owners)
    // Each kind: its fields (where each goes: target, config, or write-only secrets) and short help.
    // Slack and ServiceNow have variants (how to connect / how to authenticate).
    const F = function (key, label, where, opts) { return Object.assign({ key: key, label: label, where: where }, opts || {}); };
    const CH_KINDS = [
      { kind: 'email', label: 'Email', icon: 'mail', help: 'An address that receives every alert as an email.',
        fields: [F('target', 'Email address', 'target', { placeholder: 'ops@example.com', type: 'email' })] },
      { kind: 'webhook', label: 'Webhook', icon: 'link', help: 'Your endpoint receives a JSON POST signed with X-CP-Signature (HMAC-SHA256). The signing secret is shown once.',
        fields: [F('target', 'URL', 'target', { placeholder: 'https://example.com/hooks/strata' })] },
      { kind: 'slack', label: 'Slack', icon: 'send', help: 'Posts a Block Kit message when an alert fires, and again when it resolves.',
        variants: [
          { kind: 'slack', label: 'Incoming webhook', help: 'In api.slack.com/apps: your app > Incoming Webhooks > Add New Webhook to Workspace, pick the channel, copy the URL.',
            fields: [F('url', 'Webhook URL', 'secrets', { placeholder: 'https://hooks.slack.com/services/T…/B…/…', secret: true })] },
          { kind: 'slack_bot', label: 'Bot token', help: 'Needs the chat:write scope; invite the app to the channel (/invite @your-app). Resolutions are posted in the alert\'s thread.',
            fields: [F('token', 'Bot User OAuth Token', 'secrets', { placeholder: 'xoxb-…', secret: true }),
              F('channel', 'Channel ID', 'config', { placeholder: 'C0123456789', hint: 'Channel details > About: the ID is at the bottom.' })] }
        ] },
      { kind: 'teams', label: 'Microsoft Teams', icon: 'send', help: 'In Teams: the channel\'s ⋯ > Workflows > "Post to a channel when a webhook request is received", then copy the URL. Older Incoming Webhook connector URLs (…webhook.office.com) work too. Posts an Adaptive Card.',
        fields: [F('url', 'Workflow URL', 'secrets', { placeholder: 'https://….logic.azure.com/workflows/…', secret: true })] },
      { kind: 'servicenow', label: 'ServiceNow', icon: 'list', help: 'Opens an incident when an alert fires (urgency and impact from its severity), adds work notes when it is acknowledged, and resolves it when the alert resolves. Use an integration user with the itil role.',
        variants: [
          { kind: 'servicenow', auth: 'basic', label: 'Username and password', fields: [
            F('instance', 'Instance', 'config', { placeholder: 'acme.service-now.com' }),
            F('username', 'Username', 'config', { placeholder: 'strata.integration' }),
            F('password', 'Password', 'secrets', { secret: true })] },
          { kind: 'servicenow', auth: 'bearer', label: 'OAuth access token', fields: [
            F('instance', 'Instance', 'config', { placeholder: 'acme.service-now.com' }),
            F('token', 'Access token', 'secrets', { secret: true })] }
        ],
        extra: [F('assignment_group', 'Assignment group (optional)', 'config', { placeholder: 'Database On-Call', optional: true })] },
      { kind: 'freshservice', label: 'Freshservice', icon: 'list', help: 'Opens a ticket (priority from the alert\'s severity), adds private notes on updates, and sets it to Resolved when the alert resolves. The API key is under Profile settings > Your API Key.',
        fields: [F('domain', 'Domain', 'config', { placeholder: 'acme.freshservice.com' }),
          F('api_key', 'API key', 'secrets', { secret: true }),
          F('requester_email', 'Requester email', 'config', { placeholder: 'ops@example.com', type: 'email', hint: 'Tickets are raised on behalf of this address.' })] },
      { kind: 'jira', label: 'Jira Service Management', icon: 'list', help: 'Creates an issue, comments on updates, and moves it through the Resolve (or Done) transition when the alert resolves. Create an API token at id.atlassian.com > Security; the account needs permission to create and transition issues.',
        fields: [F('site', 'Site', 'config', { placeholder: 'acme.atlassian.net' }),
          F('email', 'Account email', 'config', { placeholder: 'bot@example.com', type: 'email' }),
          F('api_token', 'API token', 'secrets', { secret: true }),
          F('project_key', 'Project key', 'config', { placeholder: 'OPS' }),
          F('issue_type', 'Issue type', 'config', { placeholder: '[System] Incident', hint: 'Its exact name in the project.' })] },
      { kind: 'github_issues', label: 'GitHub Issues', icon: 'github', help: 'Opens an issue in the repository, comments when the alert is acknowledged or assigned, and closes it when the alert resolves. Use a fine-grained personal access token with Issues: read and write on this repository only.',
        fields: [F('repository', 'Repository', 'config', { placeholder: 'acme/ops' }),
          F('token', 'Token', 'secrets', { secret: true })] }
    ];
    const KIND_LABEL = { email: 'Email', webhook: 'Webhook', slack: 'Slack', slack_bot: 'Slack', teams: 'Microsoft Teams', servicenow: 'ServiceNow', freshservice: 'Freshservice', jira: 'Jira' };
    const chKind = h('select', { id: 'ch-kind', 'aria-label': 'Channel type' }, CH_KINDS.map(function (k) { return h('option', { value: k.kind, text: k.label }); }));
    const chVariant = h('select', { id: 'ch-variant', 'aria-label': 'How to connect' });
    const chVariantField = h('div', { class: 'field' }, h('label', { for: 'ch-variant', text: 'Connect with' }), chVariant);
    const chHelp = h('p', { class: 'small muted' });
    const chFields = h('div', { class: 'form-grid two' });
    const chOnly = h('input', { type: 'checkbox', id: 'ch-only', checked: true });
    const chErr = h('div', { class: 'form-error' });
    const chBtn = h('button', { class: 'btn btn-sm', type: 'submit', 'data-busy': 'Adding…' }, icon('plus'), h('span', { text: 'Add channel' }));
    let chInputs = []; // [{ def, input }]
    function chSpec() {
      const k = CH_KINDS.find(function (x) { return x.kind === chKind.value; });
      const v = k.variants ? k.variants[Number(chVariant.value) || 0] : null;
      return { k: k, v: v, kind: v ? v.kind : k.kind, fields: (v ? v.fields : k.fields).concat(k.extra || []) };
    }
    function chRender() {
      const s = chSpec();
      chHelp.textContent = s.k.help + (s.v && s.v.help ? ' ' + s.v.help : '');
      chFields.replaceChildren();
      chInputs = s.fields.map(function (f) {
        const id = 'ch-f-' + f.key;
        const input = h('input', { id: id, type: f.secret ? 'password' : (f.type || 'text'), autocomplete: f.secret ? 'new-password' : 'off', spellcheck: 'false', placeholder: f.placeholder || '' });
        chFields.appendChild(h('div', { class: 'field' }, h('label', { for: id, text: f.label }), input,
          f.secret ? h('div', { class: 'hint', text: 'Write-only: stored encrypted, never shown again.' }) : f.hint ? h('div', { class: 'hint', text: f.hint }) : null));
        return { def: f, input: input };
      });
    }
    chKind.addEventListener('change', function () {
      const k = CH_KINDS.find(function (x) { return x.kind === chKind.value; });
      mount(chVariant, (k.variants || []).map(function (v, i) { return h('option', { value: String(i), text: v.label }); }));
      chVariantField.hidden = !k.variants;
      chRender();
    });
    chVariant.addEventListener('change', chRender);
    const chForm = h('form', { class: 'channel-form', novalidate: true },
      h('div', { class: 'form-grid two' }, h('div', { class: 'field' }, h('label', { for: 'ch-kind', text: 'Send alerts to' }), chKind), chVariantField),
      chHelp, chFields,
      h('div', { class: 'row' }, chBtn, h('label', { class: 'check small' }, chOnly, h('span', { text: 'Only alerts from this project' }))), chErr);
    chKind.dispatchEvent(new Event('change'));
    chForm.addEventListener('submit', function (e) {
      e.preventDefault();
      chErr.replaceChildren();
      const s = chSpec();
      const body = { kind: s.kind, project_id: chOnly.checked ? ctx.pid : null, config: {}, secrets: {} };
      if (s.v && s.v.auth) body.config.auth = s.v.auth;
      for (const it of chInputs) {
        const val = it.input.value.trim();
        if (!val && !it.def.optional) { mount(chErr, errorBox({ message: 'Enter the ' + it.def.label.toLowerCase() })); it.input.focus(); return; }
        if (!val) continue;
        if (it.def.where === 'target') body.target = val; else body[it.def.where][it.def.key] = val;
      }
      busy(chBtn, async function () {
        const r = await cp(ctx.orgId, '/v1/tenants/' + enc(ctx.orgId) + '/notification-channels', { method: 'POST', body: body });
        chInputs.forEach(function (it) { it.input.value = ''; });
        toast((KIND_LABEL[r.kind] || 'Channel') + ' channel added. Send a test to check it.');
        if (r.signing_secret) {
          const m = modal({ title: 'Webhook signing secret', body: h('div', null,
            h('p', { class: 'small', text: 'Each delivery carries X-CP-Signature: sha256=HMAC-SHA256(secret, X-CP-Timestamp + "." + body). Verify it to reject forgeries. This secret is shown once.' }),
            h('div', { class: 'secret' }, h('div', { class: 'secret-box' }, h('code', { text: r.signing_secret })), h('div', { class: 'secret-actions' }, copyBtn(r.signing_secret, 'Signing secret')))),
          foot: [h('button', { class: 'btn btn-primary', type: 'button', text: 'I saved it', onclick: function () { m.close(); } })] });
        }
        loadChannels();
      }, chErr);
    });
    async function loadChannels() {
      let r;
      try { r = await cp(ctx.orgId, '/v1/tenants/' + enc(ctx.orgId) + '/notification-channels'); }
      catch (e) {
        if (e instanceof Halt) throw e;
        if (!el.isConnected) return;
        if (e.status === 403 || e.status === 404) { mount(chanHost, h('p', { class: 'small muted', text: 'Delivery channels belong to the organization: its owners add and remove them.' })); return; }
        mount(chanHost, errorBox(e, "We couldn't load the delivery channels")); return;
      }
      if (!el.isConnected) return;
      const items = ((r && r.items) || []).filter(function (c) { return !c.project_id || c.project_id === ctx.pid; });
      mount(chanHost, items.length ? h('ul', { class: 'channel-list' }, items.map(function (c) {
        const k = CH_KINDS.find(function (x) { return x.kind === c.kind || (x.variants || []).some(function (v) { return v.kind === c.kind; }); });
        const name = c.label || KIND_LABEL[c.kind] || c.kind;
        const test = h('button', { class: 'btn btn-xs', type: 'button', 'data-busy': 'Sending…', text: 'Send a test' });
        test.addEventListener('click', function () { busy(test, async function () { await cp(ctx.orgId, '/v1/tenants/' + enc(ctx.orgId) + '/notification-channels/' + enc(c.id) + ':test', { method: 'POST' }); toast(c.ticketing ? 'Test sent: a test ticket is opened, then resolved' : 'Test sent: it is delivered within seconds, then resolves itself'); loadHistory(); setTimeout(function () { if (el.isConnected) loadHistory(); }, 5000); }); });
        const del = h('button', { class: 'btn btn-ghost btn-xs danger-text', type: 'button', 'aria-label': 'Remove channel ' + name, 'data-busy': '…' }, icon('trash'));
        del.addEventListener('click', async function () {
          const ok = await confirmBox({ title: 'Remove this ' + name + ' channel?', danger: true, confirmText: 'Remove channel', message: 'Alerts stop going to ' + c.target + '. Its stored credentials are deleted; tickets it already opened stay open in ' + name + '.' });
          if (!ok) return;
          busy(del, async function () { await cp(ctx.orgId, '/v1/tenants/' + enc(ctx.orgId) + '/notification-channels/' + enc(c.id), { method: 'DELETE' }); toast('Channel removed'); loadChannels(); });
        });
        return h('li', null, icon(k ? k.icon : 'link'), h('span', { class: 'badge plain tiny', text: name }), h('span', { class: 'grow ellipsis', title: c.target, text: c.target }),
          h('span', { class: 'badge plain tiny', text: c.project_id ? 'This project' : 'All projects' }), c.signed ? h('span', { class: 'badge plain tiny hide-sm', text: 'Signed' }) : null,
          c.ticketing ? h('span', { class: 'badge plain tiny hide-sm', text: 'Tickets' }) : null, test, del);
      })) : h('p', { class: 'small muted', text: 'No channels yet: alerts are only listed under History. Add email, a webhook, Slack, Microsoft Teams or a ticketing system to be told when one fires.' }), chForm);
    }

    // Ticket links (only https links the server built from the vendor's own host).
    function ticketLinks(tickets) {
      return (tickets || []).filter(function (t) { return /^https:\/\//.test(t.url || ''); }).map(function (t) {
        return h('a', { class: 'badge plain tiny', href: t.url, target: '_blank', rel: 'noopener noreferrer', title: 'Open in ' + t.label, text: (t.key || t.label) + (t.state === 'resolved' ? ' · resolved' : '') });
      });
    }
    function deliveryList(deliveries) {
      if (!(deliveries || []).length) return h('p', { class: 'small muted mt-s', text: 'Not sent anywhere: no delivery channel matched.' });
      return h('ul', { class: 'small muted mt-s delivery-list' }, deliveries.map(function (n) {
        const where = (KIND_LABEL[n.channel_kind] || n.channel_kind || 'Removed channel') + (n.channel_target ? ' (' + n.channel_target + ')' : '');
        return h('li', null, h('span', { class: 'badge plain tiny ' + (n.state === 'delivered' ? 'ok' : n.state === 'failed' ? 'danger' : n.state === 'pending' ? 'warn' : ''), text: n.state }), ' ',
          h('span', { text: where + ' · ' + n.event + ' · ' + n.attempts + ' attempt' + (n.attempts === 1 ? '' : 's') + (n.last_status ? ' · HTTP ' + n.last_status : '') + (n.last_error ? ' · ' + n.last_error : '') }));
      }));
    }

    // -- history
    async function loadHistory() {
      let r;
      try { r = await cp(ctx.orgId, '/v1/tenants/' + enc(ctx.orgId) + '/alerts?project_id=' + enc(ctx.pid)); }
      catch (e) { if (e instanceof Halt) throw e; if (el.isConnected) mount(histHost, errorBox(e, "We couldn't load the alert history")); return; }
      if (!el.isConnected) return;
      const items = ((r && r.items) || []).slice().reverse().slice(0, 100);
      const t = (r && r.totals) || {};
      mount(histTotals, items.length ? (t.open || 0) + ' open · ' + (t.acknowledged ? t.acknowledged + ' acknowledged · ' : '') + (t.resolved || 0) + ' resolved' + (r.tests ? ' · tests not counted' : '') : '');
      if (!items.length) { mount(histHost, h('p', { class: 'small muted', text: 'No alerts have fired for this project.' })); return; }
      mount(histHost, h('div', { class: 'op-history' }, items.map(function (a) {
        const body = h('div', { class: 'op-item-body' });
        const stateB = h('span', { class: 'badge ' + (a.state === 'open' ? 'danger' : a.state === 'acknowledged' ? 'warn' : 'ok plain'), title: a.resolved_at ? 'Resolved ' + fmtDate(a.resolved_at, true) : null,
          text: cap(a.state) + (a.resolved_at ? ' · ' + fmtAgo(a.resolved_at) : '') });
        const d = h('details', { class: 'op-item' + (a.test ? ' op-item-test' : '') },
          h('summary', null, h('span', { class: 'op-item-title' }, a.test ? h('span', { class: 'badge plain tiny', text: 'Test' }) : h('span', { class: 'badge plain tiny ' + (a.severity === 'critical' ? 'danger' : a.severity === 'warning' ? 'warn' : ''), text: a.severity }), ' ',
            h('strong', { text: a.reason }), h('span', { class: 'small muted', text: ' · ' + fmtAgo(a.created_at) }), ' ', ticketLinks(a.tickets)), stateB), body);
        d.addEventListener('toggle', async function () {
          if (!d.open) return;
          mount(body, loading());
          let full;
          try { full = await cp(ctx.orgId, '/v1/alerts/' + enc(a.id)); } catch (e) { if (!(e instanceof Halt)) mount(body, errorBox(e)); return; }
          const acts = [];
          ['acknowledge', 'resolve'].forEach(function (act) {
            if (full.state === 'resolved' || (act === 'acknowledge' && full.state !== 'open')) return;
            const b = h('button', { class: 'btn btn-sm' + (act === 'resolve' ? ' btn-primary' : ''), type: 'button', 'data-busy': '…', text: act === 'resolve' ? 'Resolve' : 'Acknowledge' });
            b.addEventListener('click', function () { busy(b, async function () { await cp(ctx.orgId, '/v1/alerts/' + enc(a.id) + '/actions', { method: 'POST', body: { action: act } }); toast(act === 'resolve' ? 'Alert resolved' : 'Alert acknowledged'); loadHistory(); loadRules(); }); });
            acts.push(b);
          });
          mount(body,
            full.action_required ? h('p', { class: 'small', text: full.action_required }) : null,
            h('ol', { class: 'op-event-list' }, (full.history || []).map(function (ev) {
              return h('li', null, h('span', { class: 'mono small muted op-ev-time', text: fmtDate(ev.at, true) }), h('span', { class: 'op-ev-text small', text: cap(ev.event) + (ev.kind ? ' by ' + ev.kind : '') + (ev.by && ev.by !== 'system' ? ' · ' + ev.by : '') + (ev.note ? ' · ' + ev.note : '') }));
            })),
            (full.tickets || []).length ? h('p', { class: 'small mt-s' }, h('span', { text: 'Tickets: ' }), ticketLinks(full.tickets)) : null,
            deliveryList(full.deliveries),
            acts.length ? h('div', { class: 'row mt-s' }, acts) : null);
        });
        return d;
      })));
    }

    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Alerts' }),
        h('p', { class: 'muted', text: 'Rules watch your project\'s error rate, latency and database size, and raise an alert when they cross a line. Alerts clear themselves when the metric recovers.' }))),
      form,
      h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', { text: 'Rules' }), h('button', { class: 'btn btn-ghost btn-xs', type: 'button', 'aria-label': 'Refresh rules', onclick: function () { loadRules(); } }, icon('refresh'))), rulesHost),
      h('div', { class: 'card' }, h('h2', { text: 'Delivery' }), h('p', { class: 'small muted', text: 'Where alerts are sent: email, a signed webhook, Slack, Microsoft Teams, or a ticket in ServiceNow, Freshservice or Jira Service Management. Failed deliveries are retried with backoff; each channel takes at most 30 messages a minute.' }), chanHost),
      h('div', { class: 'card' }, h('div', { class: 'row between' }, h('div', { class: 'row' }, h('h2', { text: 'History' }), histTotals), h('button', { class: 'btn btn-ghost btn-xs', type: 'button', 'aria-label': 'Refresh alert history', onclick: function () { loadHistory(); } }, icon('refresh'))), histHost));
    loadChannels();
    loadHistory();
    await loadRules();
  };

  // ---------------------------------------------------------------- tab: operations
  const OP_VERB = { create: 'Create', delete: 'Delete', update: 'Update', suspend: 'Pause', resume: 'Resume', recover: 'Recover', enable: 'Enable', disable: 'Disable', restore: 'Restore', restore_to_point: 'Restore to a point in time', rotate: 'Rotate', run: 'Run' };
  function opTitle(o, names) {
    const parts = String(o.type || '').split('.');
    const what = parts[0], verb = OP_VERB[parts[1]] || cap(String(parts[1] || '').replace(/_/g, ' '));
    const res = o.resource_id && names[o.resource_id];
    if (what === 'service') return verb + ' engine' + (res ? ' ' + res : '');
    if (what === 'backup') return (parts[1] === 'create' ? 'Back up' : verb) + (res ? ' ' + res : '');
    if (what === 'project') return verb + ' project';
    if (what === 'credentials') return 'Rotate credentials' + (res ? ' of ' + res : '');
    return verb + ' ' + (res || what);
  }
  TAB_FN.operations = async function (ctx, el) {
    const stateSel = h('select', { id: 'op-state', 'aria-label': 'State' }, [['', 'Any state'], ['accepted,running,waiting,awaiting_approval', 'In progress'], ['failed', 'Failed'], ['succeeded', 'Succeeded'], ['cancelled', 'Cancelled']].map(function (s) { return h('option', { value: s[0], text: s[1] }); }));
    const typeSel = h('select', { id: 'op-type', 'aria-label': 'Type' }, h('option', { value: '', text: 'Any type' }));
    const listHost = h('div', { class: 'op-history' }, loading('Loading operations…'));
    const live = h('div', { class: 'op-host' });
    // Scale to zero pauses an idle database and wakes it on the next request, each time as an
    // operation: hidden unless asked for, with a count of what is hidden.
    const showAuto = h('input', { type: 'checkbox', id: 'op-auto' });
    showAuto.checked = session.get('strata.ops.auto.' + ctx.pid) === '1';
    const autoNote = h('span', { class: 'small muted', 'aria-live': 'polite' });
    const open = {};
    let names = {}, timer = null, seq = 0, sig = '';

    async function load(force) {
      clearTimeout(timer);
      const my = ++seq;
      const params = ['limit=200'];
      if (stateSel.value) params.push('state=' + enc(stateSel.value));
      if (typeSel.value) params.push('type=' + enc(typeSel.value));
      if (!showAuto.checked) params.push('automatic=false');
      let ops, hiddenAuto = 0;
      try {
        const res = await Promise.all([cp(ctx.orgId, projPath(ctx, '/operations?' + params.join('&'))), Object.keys(names).length ? null : listResources(ctx).catch(function () { return []; })]);
        ops = (res[0] && res[0].items) || [];
        hiddenAuto = (res[0] && res[0].automatic_hidden) || 0;
        if (res[1]) res[1].forEach(function (r) { names[r.id] = r.name; });
      } catch (e) { if (e instanceof Halt) throw e; if (el.isConnected && my === seq) mount(listHost, errorBox(e, "We couldn't load the operations")); return; }
      if (!el.isConnected || my !== seq) return;
      autoNote.textContent = !showAuto.checked && hiddenAuto ? hiddenAuto + ' automatic hidden' : '';
      if (!stateSel.value && !typeSel.value) {
        const keep = typeSel.value;
        const types = Array.from(new Set(ops.map(function (o) { return o.type; }))).sort();
        mount(typeSel, h('option', { value: '', text: 'Any type' }), types.map(function (t) { return h('option', { value: t, text: t }); }));
        typeSel.value = keep;
      }
      const s = ops.map(function (o) { return o.id + o.state + o.updated_at; }).join('|');
      if (force || s !== sig) { sig = s; draw(ops); }
      if (ops.some(function (o) { return OP_DONE.indexOf(o.state) < 0; })) timer = setTimeout(function () { if (el.isConnected) load(); }, 3000);
    }
    function draw(ops) {
      if (!ops.length) { mount(listHost, h('p', { class: 'small muted', text: stateSel.value || typeSel.value ? 'No operations match these filters.' : autoNote.textContent ? 'Only automatic pauses and wake-ups so far. Turn on Show automatic to see them.' : 'No operations yet. Creating a branch, a backup or enabling an engine starts one.' })); return; }
      mount(listHost, ops.map(function (o) {
        const body = h('div', { class: 'op-item-body' });
        const d = h('details', { class: 'op-item', open: !!open[o.id] },
          h('summary', null, h('span', { class: 'op-item-title' }, h('strong', { text: opTitle(o, names) }),
            h('span', { class: 'small muted' }, ' · ', h('code', { text: o.type }), ' · ' + fmtAgo(o.created_at) + (o.automatic ? ' · automatic' : o.client ? ' · via ' + o.client : ''))), opBadge(o.state)),
          body);
        function fill() {
          const p = opPanel(ctx, (o.steps || []).length + ' step' + ((o.steps || []).length === 1 ? '' : 's') + (o.finished_at ? ' · finished ' + fmtDate(o.finished_at, true) : ''));
          const acts = [];
          if (o.state === 'failed') {
            const retry = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Retrying…' }, icon('refresh'), h('span', { text: 'Retry from the failed step' }));
            retry.addEventListener('click', function () {
              busy(retry, async function () {
                await cp(ctx.orgId, '/v1/operations/' + enc(o.id) + ':retry', { method: 'POST' });
                const host = h('div'); live.prepend(host);
                const op = await trackOp(ctx, o.id, host, 'Retrying: ' + opTitle(o, names), function () { load(true); });
                if (op.state === 'succeeded') toast('Operation succeeded');
                load(true);
              });
            });
            acts.push(retry);
          }
          if (OP_DONE.indexOf(o.state) < 0) {
            const cancel = h('button', { class: 'btn btn-sm btn-ghost danger-text', type: 'button', 'data-busy': 'Cancelling…' }, icon('x'), h('span', { text: 'Cancel' }));
            cancel.addEventListener('click', async function () {
              const ok = await confirmBox({ title: 'Cancel this operation?', confirmText: 'Cancel operation', danger: true, message: 'It stops at the next safe point. Steps that already finished are kept; some steps cannot be cancelled once started.' });
              if (!ok) return;
              busy(cancel, async function () { const r = await cp(ctx.orgId, '/v1/operations/' + enc(o.id) + ':cancel', { method: 'POST' }); toast(r.state === 'cancelled' ? 'Operation cancelled' : 'Cancelling at the next safe point'); load(true); });
            });
            acts.push(cancel);
          }
          p.render(o, acts.length ? h('div', { class: 'row' }, acts) : null);
          mount(body, p.el);
        }
        if (open[o.id]) fill();
        d.addEventListener('toggle', function () { open[o.id] = d.open; if (d.open && !body.childNodes.length) fill(); });
        return d;
      }));
    }
    [stateSel, typeSel].forEach(function (s) { s.addEventListener('change', function () { load(true); }); });
    showAuto.addEventListener('change', function () { session.set('strata.ops.auto.' + ctx.pid, showAuto.checked ? '1' : '0'); load(true); });
    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Operations' }),
        h('p', { class: 'muted', text: 'Every change to this project runs as a durable operation: branches, backups and restores, engines, endpoints. Open one to see its steps and timeline; retry a failed one from the step that failed.' }))),
      live,
      h('div', { class: 'card' },
        h('div', { class: 'filter-bar' },
          h('div', { class: 'field' }, h('label', { for: 'op-state', text: 'State' }), stateSel),
          h('div', { class: 'field' }, h('label', { for: 'op-type', text: 'Type' }), typeSel),
          h('div', { class: 'field filter-end' }, h('button', { class: 'btn btn-sm', type: 'button', 'aria-label': 'Refresh operations', onclick: function () { load(true); } }, icon('refresh'), h('span', { text: 'Refresh' })))),
        h('div', { class: 'row between filter-foot' },
          h('label', { class: 'check small', title: 'Pauses of an idle database and wake-ups on a request, started by the platform (scale to zero)' }, showAuto, h('span', { text: 'Show automatic' })), autoNote),
        listHost));
    await load(true);
  };

  // ---------------------------------------------------------------- settings: GitHub
  const GH_STATUS = { succeeded: ['ok', 'Succeeded'], failed: ['danger', 'Failed'], running: ['info', 'Running'], queued: ['info', 'Queued'],
    limited: ['warn', 'Branch limit'], skipped: ['', 'Skipped'], superseded: ['', 'Replaced'] };
  const GH_CONN = { active: ['ok', 'Connected'], choose_repo: ['warn', 'Choose a repository'], suspended: ['warn', 'Suspended on GitHub'], removed: ['danger', 'Removed on GitHub'] };
  function ghBadge(map, s) { const b = map[s] || ['', cap(s)]; return h('span', { class: 'badge ' + b[0], text: b[1] }); }
  function ghRunTitle(r) {
    if (r.kind === 'push') return 'Push to ' + (r.ref || 'the production branch');
    return 'Pull request #' + r.pr_number + (r.kind === 'close' ? ' closed' : '');
  }
  async function githubCard(ctx, host) {
    const path = '/strata/v1/projects/' + enc(ctx.pid) + '/github';
    let st;
    try { st = await cp(ctx.orgId, path); }
    catch (e) { if (e instanceof Halt) throw e; if (host.isConnected) mount(host, h('h2', { text: 'Integrations · GitHub' }), errorBox(e, "We couldn't load the GitHub integration")); return; }
    if (!host.isConnected) return;
    const owner = orgManager(ctx.org);
    const conn = st.connection;
    const reload = function () { mount(host, h('h2', { text: 'Integrations · GitHub' }), loading()); githubCard(ctx, host); };
    const head = h('div', { class: 'row between' }, h('h2', { class: 'row' }, icon('github', 'h-ic'), h('span', { text: 'Integrations · GitHub' })), conn ? ghBadge(GH_CONN, conn.status) : null);
    const intro = h('p', { class: 'small muted', text: 'Connect a repository: the SQL files in its migrations folder run on your main database when you push to the production branch, and every pull request gets a preview branch of its own.' });
    if (!st.configured || !st.configured.connect) {
      mount(host, head, intro, h('div', { class: 'notice' }, h('strong', { text: "GitHub isn't set up on this server" }), h('p', { class: 'small', text: 'An operator configures the platform\'s GitHub App first (docs/strata.md, "GitHub integration").' })));
      return;
    }
    const err = h('div', { class: 'form-error' });
    function startConnect(btn, which) {
      busy(btn, async function () {
        const r = await cp(ctx.orgId, path + ':connect', { method: 'POST' });
        const url = which === 'authorize' ? r.authorize_url : r.install_url;
        if (!/^https?:\/\//.test(url || '')) throw new ApiError(500, { error: { message: 'The server returned no GitHub link' } });
        location.assign(url);
        await sleep(5000);
      }, err);
    }
    const connectBtn = h('button', { class: 'btn' + (conn && conn.status === 'active' ? '' : ' btn-primary'), type: 'button', id: 'gh-connect', disabled: !owner, 'data-busy': 'Opening GitHub…' }, icon('github'), h('span', { text: conn ? 'Change access on GitHub' : 'Connect GitHub' }));
    connectBtn.addEventListener('click', function () { startConnect(connectBtn, 'install'); });
    const authBtn = h('button', { class: 'btn btn-ghost', type: 'button', disabled: !owner, 'data-busy': 'Opening GitHub…', text: 'Already installed? Authorize' });
    authBtn.addEventListener('click', function () { startConnect(authBtn, 'authorize'); });
    const parts = [head, intro];
    if (!owner) parts.push(h('p', { class: 'small muted', text: 'Only organization owners can connect, change or disconnect the repository.' }));
    if (conn && (conn.status === 'removed' || conn.status === 'suspended')) {
      parts.push(h('div', { class: 'notice warn' }, h('strong', { text: conn.status === 'removed' ? 'The app no longer has access to this repository' : 'The installation is suspended on GitHub' }),
        h('p', { class: 'small', text: 'Nothing runs until it is connected again.' })));
    }
    if (!conn || conn.status !== 'active' && conn.status !== 'choose_repo') {
      parts.push(h('div', { class: 'row wrap' }, connectBtn, authBtn), err);
    } else {
      const repos = conn.repositories || [];
      const repo = h('select', { id: 'gh-repo', disabled: !owner },
        conn.repository_id ? null : h('option', { value: '', text: repos.length ? 'Choose a repository…' : 'No repositories: give the app access on GitHub' }),
        repos.map(function (r) { return h('option', { value: r.id, text: r.full_name + (r.private ? ' (private)' : ''), selected: r.id === conn.repository_id }); }));
      const dir = h('input', { type: 'text', id: 'gh-dir', value: conn.directory || 'strata', maxlength: '200', autocomplete: 'off', spellcheck: 'false', disabled: !owner });
      const branch = h('input', { type: 'text', id: 'gh-branch', value: conn.production_branch || 'main', maxlength: '200', autocomplete: 'off', spellcheck: 'false', disabled: !owner });
      const forks = h('input', { type: 'checkbox', id: 'gh-forks', checked: !!conn.allow_forks, disabled: !owner });
      repo.addEventListener('change', function () {
        const r = repos.find(function (x) { return x.id === repo.value; });
        if (r && !conn.repository_id) branch.value = r.default_branch || 'main';
      });
      const save = h('button', { class: 'btn btn-primary', type: 'submit', disabled: !owner, 'data-busy': 'Saving…' }, icon('check'), h('span', { text: 'Save' }));
      const form = h('form', { class: 'gh-form', novalidate: true },
        h('div', { class: 'form-grid' },
          h('div', { class: 'field' }, h('label', { for: 'gh-repo', text: 'Repository' }), repo, h('div', { class: 'hint', text: conn.authorized_by ? 'Repositories ' + conn.authorized_by + ' gave the app access to.' : 'Repositories the app can reach.' })),
          h('div', { class: 'field' }, h('label', { for: 'gh-dir', text: 'Directory' }), dir, h('div', { class: 'hint' }, 'Holds ', h('code', { text: 'migrations/' }), ' and ', h('code', { text: 'seed.sql' }), '.')),
          h('div', { class: 'field' }, h('label', { for: 'gh-branch', text: 'Production branch' }), branch, h('div', { class: 'hint', text: 'Pushes here run migrations on main.' }))),
        h('div', { class: 'field' }, h('label', { class: 'check', for: 'gh-forks' }, forks, h('span', { text: 'Preview branches for pull requests from forks' })),
          h('div', { class: 'hint', text: 'Off by default: anyone can open a pull request from a fork of a public repository, and its SQL would run on a copy of your production data.' })),
        err, h('div', { class: 'row wrap' }, save, connectBtn,
          h('button', { class: 'btn btn-ghost danger-text', type: 'button', disabled: !owner, 'data-busy': 'Disconnecting…', onclick: function (e) { disconnect(e.currentTarget); } }, icon('x'), h('span', { text: 'Disconnect' }))));
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        if (!repo.value) { mount(err, errorBox({ message: 'Choose a repository', next_step: 'Or give the app access to one on GitHub.' })); return; }
        busy(save, async function () {
          await cp(ctx.orgId, path, { method: 'PUT', body: { repository_id: repo.value, directory: dir.value.trim(), production_branch: branch.value.trim(), allow_forks: forks.checked } });
          toast('GitHub settings saved');
          reload();
        }, err);
      });
      if (conn.repository_url && /^https:\/\//.test(conn.repository_url)) parts.push(h('p', { class: 'small' }, 'Connected to ', h('a', { href: conn.repository_url, target: '_blank', rel: 'noopener noreferrer', text: conn.repository }), conn.account ? ' (installed on ' + conn.account + ')' : ''));
      parts.push(form);
    }
    async function disconnect(btn) {
      const ok = await confirmBox({ title: 'Disconnect GitHub?', danger: true, confirmText: 'Disconnect', message: 'Pushes and pull requests stop running migrations and making preview branches. Existing branches are kept until they expire or you delete them. The app stays installed on GitHub: uninstall it there if you no longer need it.' });
      if (!ok) return;
      busy(btn, async function () { await cp(ctx.orgId, path, { method: 'DELETE' }); toast('GitHub disconnected'); reload(); }, err);
    }
    if (conn && conn.status !== 'active' && conn.status !== 'choose_repo') parts.push(h('div', { class: 'row' }, h('button', { class: 'btn btn-ghost danger-text', type: 'button', disabled: !owner, 'data-busy': 'Disconnecting…', onclick: function (e) { disconnect(e.currentTarget); } }, icon('x'), h('span', { text: 'Disconnect' }))));
    const runs = st.runs || [];
    parts.push(h('div', { class: 'row between mt' }, h('h3', { text: 'Recent runs' }), h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Refresh', 'aria-label': 'Refresh GitHub runs', onclick: reload }, icon('refresh'))));
    parts.push(runs.length ? h('div', { class: 'gh-runs' }, runs.map(function (r) {
      const results = (r.results || []).map(function (x) {
        return h('li', null, h('code', { text: x.file }), ' ', h('span', { class: 'muted', text: x.status === 'skipped' ? 'already applied' : x.status }), x.error ? h('div', { class: 'small danger-text', text: x.error }) : null);
      });
      return h('div', { class: 'gh-run' },
        h('div', { class: 'gh-run-head' }, ghBadge(GH_STATUS, r.status), h('strong', { class: 'ellipsis', text: ghRunTitle(r) }),
          r.commit ? h('code', { class: 'small', text: r.commit.slice(0, 7) }) : null, h('span', { class: 'small muted', text: fmtAgo(r.created_at) })),
        r.summary ? h('div', { class: 'small gh-run-summary', text: r.summary }) : null,
        results.length ? h('details', { class: 'small' }, h('summary', { text: results.length + ' file' + (results.length === 1 ? '' : 's') }), h('ul', { class: 'gh-files' }, results)) : null,
        r.operation_id ? h('a', { class: 'small', href: ctx.base + '/operations', text: 'Operation ' + r.operation_id }) : null);
    })) : h('p', { class: 'small muted', text: conn && conn.status === 'active' ? 'Nothing yet. Push to ' + conn.production_branch + ' or open a pull request.' : 'Runs appear here once a repository is connected.' }));
    const dels = st.deliveries || [];
    if (dels.length) {
      parts.push(h('details', { class: 'mt small' }, h('summary', { text: 'Recent webhook deliveries (' + dels.length + ')' }),
        h('ul', { class: 'gh-deliveries' }, dels.map(function (d) {
          return h('li', null, h('code', { text: d.event }), ' ', h('span', { text: d.outcome }), ' ', h('span', { class: 'muted', text: fmtAgo(d.received_at) }));
        }))));
    }
    mount(host, parts);
    if (location.hash === '#github' && !host.dataset.seen) { host.dataset.seen = '1'; host.scrollIntoView({ block: 'start' }); }
  }

  // ---------------------------------------------------------------- settings: the assistant's memory
  function memoryCard(ctx) {
    const api = '/strata/v1/projects/' + enc(ctx.pid) + '/assistant';
    const host = h('div', null, loading('Loading memories…'));
    const exportBtn = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Exporting…' }, icon('download'), h('span', { text: 'Export' }));
    exportBtn.addEventListener('click', function () {
      busy(exportBtn, async function () {
        const data = await cp(ctx.orgId, api + '/export');
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const a = h('a', { href: URL.createObjectURL(blob), download: 'assistant-memory-' + ctx.pid + '.json' });
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
      });
    });
    function provenance(m) {
      const p = m.provenance || {};
      const how = p.updated_source === 'person' ? 'Edited by hand' : (p.source === 'person' ? 'Written by hand' : 'Saved by the assistant');
      return how + ' · ' + fmtAgo(m.updated_at) + (p.conversation_id ? ' · from a conversation' : '');
    }
    function row(m, reload) {
      const edit = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', 'aria-label': 'Edit ' + m.path }, icon('edit'), h('span', { text: 'Edit' }));
      const del = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', 'aria-label': 'Delete ' + m.path }, icon('trash'), h('span', { text: 'Delete' }));
      edit.addEventListener('click', function () {
        const ta = h('textarea', { rows: '8', class: 'mono small', 'aria-label': 'Memory text', maxlength: '4000' });
        ta.value = m.content;
        const err = h('div');
        const save = h('button', { class: 'btn btn-primary', type: 'button', text: 'Save', 'data-busy': 'Saving…' });
        const cancel = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
        const md_ = modal({ title: 'Edit ' + m.path, wide: true, body: h('div', { class: 'stack' },
          h('p', { class: 'small muted', text: 'The assistant reads this in later conversations. Never put keys, passwords or connection strings here: they are refused.' }), ta, err), foot: [cancel, save] });
        cancel.addEventListener('click', function () { md_.close(); });
        save.addEventListener('click', function () {
          busy(save, async function () {
            await cp(ctx.orgId, api + '/memory/' + enc(m.id), { method: 'PUT', body: { content: ta.value } });
            md_.close(); toast('Memory saved'); reload();
          }, err);
        });
      });
      del.addEventListener('click', async function () {
        const ok = await confirmBox({ title: 'Delete this memory?', danger: true, confirmText: 'Delete', message: 'The assistant forgets ' + m.path + '. This cannot be undone.' });
        if (!ok) return;
        busy(del, async function () { await cp(ctx.orgId, api + '/memory/' + enc(m.id), { method: 'DELETE' }); toast('Memory deleted'); reload(); });
      });
      return h('li', { class: 'mem-item' },
        h('div', { class: 'mem-head' }, h('code', { class: 'mem-path', text: m.path }), h('span', { class: 'grow' }), edit, del),
        h('pre', { class: 'mem-text', text: m.content.length > 600 ? m.content.slice(0, 600) + '…' : m.content }),
        h('div', { class: 'tiny-hint muted', text: provenance(m) }));
    }
    function section(title, hint, items, scope, reload) {
      const clear = items.length ? h('button', { class: 'btn btn-ghost btn-xs', type: 'button' }, icon('trash'), h('span', { text: scope === 'me' ? 'Forget all of mine' : 'Clear all' })) : null;
      if (clear) clear.addEventListener('click', async function () {
        const ok = await confirmBox({ title: scope === 'me' ? 'Forget everything about you?' : "Clear the project's memory?", danger: true, confirmText: 'Delete all',
          message: scope === 'me' ? 'Every private memory the assistant keeps for you on this project is deleted.' : 'Every shared memory on this project is deleted, for everyone.' });
        if (!ok) return;
        busy(clear, async function () { await cp(ctx.orgId, api + '/memory?scope=' + scope, { method: 'DELETE' }); toast('Deleted'); reload(); });
      });
      return h('div', { class: 'mem-section' },
        h('div', { class: 'row' }, h('h3', { class: 'grow', text: title }), clear),
        h('p', { class: 'small muted', text: hint }),
        items.length ? h('ul', { class: 'mem-list' }, items.map(function (m) { return row(m, reload); }))
          : h('p', { class: 'small muted empty-note', text: 'Nothing yet.' }));
    }
    function eventsSection(items, reload) {
      const clear = items.length ? h('button', { class: 'btn btn-ghost btn-xs', type: 'button' }, icon('trash'), h('span', { text: 'Forget these' })) : null;
      if (clear) clear.addEventListener('click', async function () {
        const ok = await confirmBox({ title: 'Forget what it noted from your conversations?', danger: true, confirmText: 'Delete all',
          message: 'The short records the assistant keeps of what you created, changed and decided are deleted. Your conversations and notes stay.' });
        if (!ok) return;
        busy(clear, async function () { await cp(ctx.orgId, api + '/events', { method: 'DELETE' }); toast('Deleted'); reload(); });
      });
      return h('div', { class: 'mem-section' },
        h('div', { class: 'row' }, h('h3', { class: 'grow', text: 'From your conversations' }), clear),
        h('p', { class: 'small muted', text: 'After a conversation goes quiet, the assistant writes down in a line or two what was created, changed or decided, so a new conversation can pick up from there. Only you get these.' }),
        items.length ? h('ul', { class: 'mem-list' }, items.map(function (e) {
          const del = h('button', { class: 'btn btn-ghost btn-xs icon-btn', type: 'button', 'aria-label': 'Delete this record', title: 'Delete' }, icon('trash'));
          del.addEventListener('click', function () {
            busy(del, async function () { await cp(ctx.orgId, api + '/events?event_id=' + enc(e.id), { method: 'DELETE' }); reload(); });
          });
          return h('li', { class: 'mem-item mem-event' }, h('span', { class: 'badge plain', text: e.kind }),
            h('span', { class: 'grow mem-event-text', text: e.text }), h('span', { class: 'tiny-hint muted nowrap', text: fmtDate(e.created_at) }), del);
        })) : h('p', { class: 'small muted empty-note', text: 'Nothing yet.' }));
    }
    async function load() {
      let r;
      try { r = await cp(ctx.orgId, api + '/memory'); }
      catch (e) {
        if (e instanceof Halt) throw e;
        mount(host, e.status === 403 ? h('p', { class: 'small muted', text: 'Only project editors with access to production can see the assistant\'s memory.' }) : errorBox(e, "We couldn't load the assistant's memory"));
        exportBtn.hidden = true;
        return;
      }
      if (!host.isConnected && host.parentNode) return;
      mount(host,
        section('Shared with this project', 'Notes every editor\'s assistant reads: what tables are for, decisions, conventions.', r.project || [], 'project', load),
        section('Only you', 'Your preferences. Other people on the project never see these.', r.me || [], 'me', load),
        eventsSection(r.events || [], load));
    }
    load();
    return h('div', { class: 'card' },
      h('div', { class: 'row' }, h('h2', { class: 'grow', text: 'Assistant memory' }), exportBtn),
      h('p', { class: 'small muted', text: 'What the AI assistant remembers between conversations. It saves notes when you tell it something worth keeping; a note it wants to save after reading your data waits for you to confirm it. Memories never hold passwords or keys, and ones unused for 180 days are deleted.' }),
      host);
  }

  // ---------------------------------------------------------------- terminal
  // A line-based terminal: output lines are DOM text (textContent via h()), never HTML; the input is
  // a real <input>, so copy, paste, IME and phone keyboards work as everywhere else. Commands run on
  // the server (/strata/v1/projects/{id}/terminal), over a WebSocket authenticated in its first
  // message, or one POST per command where a WebSocket can't connect.
  const TERM_THEMES = ['auto', 'light', 'dark'];
  const TERM_FILE_MAX = 5 * 1024 * 1024;
  function termNeedsFile(line) {
    const w = line.trim().split(/\s+/);
    return (w[0] === 'storage' && w[1] === 'put') || (w[0] === 'run' && w[1] === '--file') || (w[0] === 'aws' && w[1] === 's3' && w[2] === 'put-object');
  }
  function b64ToBlob(b64, type) {
    const bin = atob(b64); const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new Blob([bytes], { type: type || 'application/octet-stream' });
  }
  function fileToB64(file) {
    return new Promise(function (resolve, reject) {
      const r = new FileReader();
      r.onload = function () { const s = String(r.result || ''); resolve(s.slice(s.indexOf(',') + 1)); };
      r.onerror = function () { reject(new Error('The file could not be read')); };
      r.readAsDataURL(file);
    });
  }

  function makeTerminal(ctx) {
    const T = { ws: null, mode: 'connecting', ready: false, running: null, seq: 0, hist: [], hpos: -1, draft: '', token: null, sqlBuf: null, queue: [], state: { branch: null, expanded: false }, prompt: '$ ', pending: {} };
    const out = h('div', { class: 'term-out', role: 'log', 'aria-live': 'polite', 'aria-label': 'Terminal output', tabindex: '0' });
    const promptEl = h('span', { class: 'term-prompt', text: '$ ' });
    const input = h('input', { class: 'term-input', type: 'text', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', 'aria-label': 'Terminal command', enterkeyhint: 'send' });
    const inRow = h('div', { class: 'term-in' }, promptEl, input);
    const dot = h('span', { class: 'term-dot', title: 'Connecting' });
    const status = h('span', { class: 'term-status small', text: 'Connecting…' });
    const themeBtn = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Theme' });
    const clearBtn = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Clear (Ctrl+L)', text: 'Clear' });
    const stopBtn = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Stop the running command (Ctrl+C)', text: 'Stop', disabled: true });
    const reconnectBtn = h('button', { class: 'btn btn-xs', type: 'button', text: 'Reconnect', hidden: true });
    const closeBtn = h('button', { class: 'btn btn-ghost btn-xs icon-btn term-close', type: 'button', 'aria-label': 'Close the terminal panel', hidden: true }, icon('x'));
    const fileInput = h('input', { type: 'file', hidden: true, 'aria-hidden': 'true', tabindex: '-1' });
    const bar = h('div', { class: 'term-bar' }, dot, h('strong', { class: 'term-title', text: 'Terminal' }), status, h('span', { class: 'grow' }), reconnectBtn, stopBtn, clearBtn, themeBtn, closeBtn);
    const el = h('div', { class: 'term', 'data-term-theme': local.get('strata.term.theme') || 'auto' }, bar, out, inRow, fileInput);

    function setTheme(t) { el.dataset.termTheme = t; local.set('strata.term.theme', t); themeBtn.textContent = 'Theme: ' + t; }
    setTheme(TERM_THEMES.indexOf(el.dataset.termTheme) >= 0 ? el.dataset.termTheme : 'auto');
    themeBtn.addEventListener('click', function () { setTheme(TERM_THEMES[(TERM_THEMES.indexOf(el.dataset.termTheme) + 1) % TERM_THEMES.length]); input.focus(); });
    clearBtn.addEventListener('click', function () { out.replaceChildren(); input.focus(); });
    stopBtn.addEventListener('click', function () { cancel(); input.focus(); });
    reconnectBtn.addEventListener('click', function () { connect(); });
    out.addEventListener('mouseup', function () { if (!String(window.getSelection() || '')) input.focus(); });

    function setStatus(kind, text) { dot.className = 'term-dot ' + kind; dot.title = text; status.textContent = text; }
    function nearBottom() { return out.scrollHeight - out.scrollTop - out.clientHeight < 40; }
    function line(text, style) {
      const stick = nearBottom();
      const pre = h('pre', { class: 'term-line' + (style ? ' t-' + style : ''), text: text });
      out.appendChild(pre);
      while (out.childElementCount > 5000) out.firstChild.remove();
      if (stick) out.scrollTop = out.scrollHeight;
      return pre;
    }
    function echo(text) { line(promptEl.textContent + text, 'cmd'); }
    function setPrompt(p) { T.prompt = p || T.prompt; promptEl.textContent = T.sqlBuf !== null ? (T.sqlBuf ? '   -> ' : 'sql> ') : T.prompt; }

    function onEvent(ev) {
      if (ev.type === 'out') line(ev.text, ev.style);
      else if (ev.type === 'clear') out.replaceChildren();
      else if (ev.type === 'download') {
        const blob = b64ToBlob(ev.b64, ev.content_type);
        const url = URL.createObjectURL(blob);
        const a = h('a', { href: url, download: String(ev.name || 'download').replace(/[\\/]/g, '_') });
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 30000);
      } else if (ev.type === 'link') {
        // A sign-in link is a credential: shown as a link to click (a new tab, no referrer), never as text.
        if (!/^https:\/\//.test(ev.url || '')) return;
        const stick = nearBottom();
        out.appendChild(h('div', { class: 'term-line t-ok' }, h('a', { href: ev.url, target: '_blank', rel: 'noopener noreferrer', text: ev.text || 'Open' }, ), ' ', icon('ext')));
        if (stick) out.scrollTop = out.scrollHeight;
      } else if (ev.type === 'edit') editScript(ev.name, ev.body);
      else if (ev.type === 'close') { if (T.panel) T.panel.close(); }
    }
    function finished(ev) {
      if (ev.prompt) T.prompt = ev.prompt;
      if (ev.cancelled) line('^C', 'dim');
      T.running = null; stopBtn.disabled = true; input.disabled = false;
      setPrompt();
      if (T.queue.length) { const next = T.queue.shift(); setTimeout(function () { submit(next); }, 0); }
      else if (el.isConnected) input.focus();
    }

    async function connect() {
      reconnectBtn.hidden = true;
      if (T.ws) { try { T.ws.close(); } catch (e) { /* closing */ } }
      T.ready = false; T.mode = 'connecting'; setStatus('wait', 'Connecting…');
      let tok;
      try { tok = await orgToken(ctx.orgId); } catch (e) { if (e instanceof Halt) return; setStatus('bad', errText(e)); reconnectBtn.hidden = false; return; }
      let opened = false;
      let ws;
      // nosemgrep: detect-insecure-websocket -- ws:// only when the page itself came over http (local development); https pages use wss://
      try { ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/strata/v1/projects/' + enc(ctx.pid) + '/terminal'); }
      catch (e) { fallback(); return; }
      T.ws = ws;
      ws.onopen = function () { opened = true; T.token = tok.token; ws.send(JSON.stringify({ type: 'auth', token: tok.token })); };
      ws.onmessage = function (m) {
        let ev; try { ev = JSON.parse(m.data); } catch (e) { return; }
        if (ev.type === 'ready') {
          T.ready = true; T.mode = 'ws'; setStatus('ok', 'Connected');
          mergeHistory(ev.history || []);
          if (!out.childElementCount) line('Strata terminal for ' + (ev.project || ctx.project.name) + '. Type help to see the commands. Not a shell: commands run on the server through the project\'s API, as you.', 'dim');
          setPrompt(ev.prompt);
          input.disabled = false;
          if (T.queue.length) submit(T.queue.shift());
        } else if (ev.type === 'done') finished(ev);
        else if (ev.type === 'completions') { const p = T.pending[ev.id]; delete T.pending[ev.id]; if (p) p(ev); }
        else if (ev.type === 'error') line('Terminal: ' + ev.message, 'err');
        else onEvent(ev);
      };
      ws.onclose = function (e) {
        if (T.ws !== ws) return;
        T.ws = null; T.ready = false;
        if (!opened || (e.code === 1006 && !T.everReady)) { fallback(); return; }
        if (T.running) finished({ ok: false });
        setStatus('bad', e.code === 4408 ? 'Closed after 15 idle minutes' : 'Disconnected');
        reconnectBtn.hidden = false; T.mode = 'closed';
      };
      ws.addEventListener('message', function once() { T.everReady = true; ws.removeEventListener('message', once); });
    }
    function fallback() {
      // No WebSocket (a proxy that doesn't pass upgrades): one POST per command. Ctrl+C only stops waiting.
      T.mode = 'post'; T.ready = true; setStatus('warn', 'Connected (without a live connection: Ctrl+C stops waiting only)');
      input.disabled = false;
      if (!out.childElementCount) line('Strata terminal for ' + ctx.project.name + '. Type help to see the commands.', 'dim');
      cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/terminal/history').then(function (r) { mergeHistory(r.items || []); }, function () { /* optional */ });
      setPrompt(ctx.project.name + '$ ');
      if (T.queue.length) submit(T.queue.shift());
    }
    function mergeHistory(items) { T.hist = items.slice(-500); T.hpos = -1; }

    async function send(line, file) {
      const id = ++T.seq;
      T.running = id; stopBtn.disabled = false;
      if (T.mode === 'ws' && T.ws && T.ws.readyState === 1) {
        try {
          const tok = await orgToken(ctx.orgId);
          if (tok.token !== T.token) { T.token = tok.token; T.ws.send(JSON.stringify({ type: 'auth', token: tok.token })); }
        } catch (e) { if (!(e instanceof Halt)) line(errText(e), 'err'); finished({ ok: false }); return; }
        T.ws.send(JSON.stringify({ type: 'exec', id: id, line: line, file: file || undefined }));
        return;
      }
      if (T.mode !== 'post') { line('Not connected. Reconnect, then try again.', 'err'); finished({ ok: false }); return; }
      try {
        const r = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/terminal/exec', { method: 'POST', body: { line: line, file: file || undefined, state: T.state } });
        if (T.running !== id) return; // stopped with Ctrl+C
        (r.events || []).forEach(onEvent);
        T.state = r.state || T.state;
        finished({ ok: r.ok, prompt: r.prompt });
      } catch (e) {
        if (e instanceof Halt || T.running !== id) return;
        line('error: ' + errText(e), 'err'); if (e.next_step) line(e.next_step, 'dim');
        finished({ ok: false });
      }
    }
    function cancel() {
      if (!T.running) return;
      T.queue = [];
      if (T.mode === 'ws' && T.ws && T.ws.readyState === 1) T.ws.send(JSON.stringify({ type: 'cancel', id: T.running }));
      else finished({ ok: false, cancelled: true });
    }
    function pickFile() {
      return new Promise(function (resolve) {
        fileInput.value = '';
        let done = false;
        fileInput.onchange = function () { done = true; resolve(fileInput.files && fileInput.files[0] || null); };
        window.addEventListener('focus', function f() { window.removeEventListener('focus', f); setTimeout(function () { if (!done) resolve(null); }, 600); });
        fileInput.click();
      });
    }

    async function submit(text) {
      if (T.running || !T.ready) { T.queue.push(text); return; }
      const raw = String(text);
      // sql alone: multi-line mode, ended by a line ending with ";" (\q leaves it).
      if (T.sqlBuf !== null) {
        echo(raw);
        if (raw.trim() === '\\q') { T.sqlBuf = null; setPrompt(); return; }
        T.sqlBuf += (T.sqlBuf ? '\n' : '') + raw;
        if (!/;\s*$/.test(raw) && raw.trim() !== '\\x') { setPrompt(); return; }
        const sqlText = T.sqlBuf; T.sqlBuf = null; setPrompt();
        addHistory('sql ' + sqlText.replace(/\n/g, ' '));
        return send('sql ' + sqlText);
      }
      echo(raw);
      const trimmed = raw.trim();
      if (!trimmed) return;
      addHistory(raw);
      if (trimmed === 'clear') { out.replaceChildren(); return; }
      if (trimmed === 'sql') { T.sqlBuf = ''; line('Multi-line SQL: end a statement with ;  (\\q to leave, \\x for expanded display)', 'dim'); setPrompt(); return; }
      let file = null;
      if (termNeedsFile(trimmed)) {
        const f = await pickFile();
        if (!f) { line('No file chosen.', 'dim'); return; }
        if (f.size > TERM_FILE_MAX) { line('error: files up to 5 MB in the terminal', 'err'); return; }
        file = { name: f.name, type: f.type || 'application/octet-stream', b64: await fileToB64(f) };
        line('Uploading ' + f.name + ' (' + fmtBytes(f.size) + ')…', 'dim');
      }
      input.disabled = T.mode !== 'ws';
      return send(raw, file);
    }
    function addHistory(cmd) {
      if (!cmd.trim()) return;
      if (cmd.charAt(0) !== ' ' && T.hist[T.hist.length - 1] !== cmd) T.hist.push(cmd);
      if (T.hist.length > 500) T.hist.shift();
      T.hpos = -1;
    }

    const LOCAL_COMMANDS = ['help', 'whoami', 'project', 'branch', 'sql', 'tables', 'describe', 'rest', 'auth', 'storage', 'logs', 'ops', 'analytics', 'teradata', 'tdmcp', 'dashboards', 'dbt', 'ai', 'keys', 'aws', 'functions', 'script', 'run', 'var', 'env', 'echo', 'sleep', 'history', 'clear'];
    function commonPrefix(items) {
      if (!items.length) return '';
      let p = items[0];
      items.forEach(function (s) { while (s.indexOf(p) !== 0) p = p.slice(0, -1); });
      return p;
    }
    async function complete() {
      const v = input.value.slice(0, input.selectionStart || input.value.length);
      let r;
      if (!/\s/.test(v)) r = { start: 0, items: LOCAL_COMMANDS.filter(function (c) { return c.indexOf(v) === 0; }) };
      else if (T.mode === 'ws' && T.ws && T.ws.readyState === 1) {
        const id = ++T.seq;
        r = await new Promise(function (resolve) {
          T.pending[id] = resolve;
          T.ws.send(JSON.stringify({ type: 'complete', id: id, line: v }));
          setTimeout(function () { if (T.pending[id]) { delete T.pending[id]; resolve({ start: 0, items: [] }); } }, 3000);
        });
      } else {
        try { r = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/terminal/complete', { method: 'POST', body: { line: v, state: T.state } }); }
        catch (e) { r = { start: 0, items: [] }; }
      }
      const items = r.items || [];
      if (!items.length) return;
      const word = v.slice(r.start);
      const pre = items.length === 1 ? items[0] + ' ' : commonPrefix(items);
      if (pre.length > word.length) {
        input.value = v.slice(0, r.start) + pre + input.value.slice(v.length);
        const pos = r.start + pre.length; input.setSelectionRange(pos, pos);
      } else if (items.length > 1) {
        echo(input.value); line(items.join('   '), 'dim');
      }
    }

    input.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && !e.isComposing) { e.preventDefault(); const v = input.value; input.value = ''; submit(v); return; }
      if (e.key === 'Tab') { e.preventDefault(); complete(); return; }
      if (e.ctrlKey && (e.key === 'c' || e.key === 'C') && !e.shiftKey) {
        if (input.selectionStart !== input.selectionEnd) return; // copying the selection
        e.preventDefault();
        if (T.running) cancel();
        else { echo(input.value + '^C'); input.value = ''; if (T.sqlBuf !== null) { T.sqlBuf = null; setPrompt(); } }
        return;
      }
      if (e.ctrlKey && (e.key === 'l' || e.key === 'L')) { e.preventDefault(); out.replaceChildren(); return; }
      if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
        if (!T.hist.length) return;
        e.preventDefault();
        if (T.hpos === -1) { if (e.key === 'ArrowDown') return; T.draft = input.value; T.hpos = T.hist.length; }
        T.hpos += e.key === 'ArrowUp' ? -1 : 1;
        if (T.hpos < 0) T.hpos = 0;
        if (T.hpos >= T.hist.length) { T.hpos = -1; input.value = T.draft; return; }
        input.value = T.hist[T.hpos];
        setTimeout(function () { input.setSelectionRange(input.value.length, input.value.length); }, 0);
      }
    });
    input.addEventListener('paste', function (e) {
      const text = (e.clipboardData || window.clipboardData).getData('text');
      if (!/\n/.test(text)) return;
      // Several lines pasted: run them one after another, like a terminal does.
      e.preventDefault();
      const lines = (input.value + text).replace(/\r\n?/g, '\n').split('\n');
      input.value = lines.pop();
      lines.forEach(function (l) { submit(l); });
    });
    // Ctrl+C with output selected copies it (the browser's own copy); elsewhere in the panel it stops the command.
    el.addEventListener('keydown', function (e) {
      if (e.target === input) return;
      if (e.ctrlKey && (e.key === 'c' || e.key === 'C') && !String(window.getSelection() || '') && T.running) { e.preventDefault(); cancel(); }
    });

    async function editScript(name, body) {
      const ta = h('textarea', { class: 'mono term-editor', rows: '14', spellcheck: 'false', 'aria-label': 'Script' });
      ta.value = body || '# One command per line. # starts a comment.\n# set +e keeps going after an error; ${NAME} is a script variable.\n';
      const err = h('div', { class: 'form-error' });
      const save = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Saving…' }, icon('check'), h('span', { text: 'Save' }));
      const cancelB = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
      const m = modal({ title: 'Script ' + name, wide: true, body: h('div', { class: 'stack' }, h('p', { class: 'small muted' }, 'Run it with ', h('code', { text: 'run ' + name }), '. Up to 64 KB.'), ta, err), foot: [cancelB, save], onClose: function () { input.focus(); } });
      cancelB.addEventListener('click', function () { m.close(); });
      save.addEventListener('click', function () {
        busy(save, async function () {
          await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/terminal/scripts/' + enc(name), { method: 'PUT', body: { body: ta.value } });
          line('Saved script ' + name + '.', 'ok');
          m.close();
        }, err);
      });
    }

    T.el = el; T.input = input; T.closeBtn = closeBtn;
    T.focus = function () { if (!T.started) { T.started = true; input.disabled = true; connect(); } setTimeout(function () { if (!input.disabled) input.focus(); }, 0); };
    T.dispose = function () { if (T.ws) { const w = T.ws; T.ws = null; try { w.close(); } catch (e) { /* closing */ } } };
    T.run = function (cmd) { T.focus(); submit(cmd); };
    return T;
  }
  function shellTerminal() {
    if (!shell.term) shell.term = makeTerminal(shell.ctx);
    return shell.term;
  }
  function termPanel(root) {
    const p = { open: false, el: h('div', { class: 'term-panel', hidden: true, role: 'region', 'aria-label': 'Terminal panel' }) };
    const grip = h('div', { class: 'term-grip', role: 'separator', 'aria-orientation': 'horizontal', 'aria-label': 'Resize the terminal panel', tabindex: '0' });
    p.el.appendChild(grip);
    const saved = Number(local.get('strata.term.h')) || 0;
    function setH(px) { px = Math.max(160, Math.min(px, window.innerHeight - 120)); root.style.setProperty('--term-h', px + 'px'); local.set('strata.term.h', String(Math.round(px))); }
    if (saved) setH(saved);
    grip.addEventListener('pointerdown', function (e) {
      e.preventDefault(); grip.setPointerCapture(e.pointerId);
      function move(ev) { setH(window.innerHeight - ev.clientY); }
      function up() { grip.removeEventListener('pointermove', move); grip.removeEventListener('pointerup', up); }
      grip.addEventListener('pointermove', move); grip.addEventListener('pointerup', up);
    });
    grip.addEventListener('keydown', function (e) {
      const cur = p.el.getBoundingClientRect().height;
      if (e.key === 'ArrowUp') { e.preventDefault(); setH(cur + 40); } else if (e.key === 'ArrowDown') { e.preventDefault(); setH(cur - 40); }
    });
    p.show = function () {
      if (!shell) return;
      const t = shellTerminal();
      if (shell.tab === 'terminal') { t.focus(); return; }
      p.open = true; p.el.hidden = false; root.classList.add('term-open');
      if (t.el.parentNode !== p.el) p.el.appendChild(t.el);
      t.closeBtn.hidden = false; t.panel = p;
      p.button.setAttribute('aria-expanded', 'true');
      t.focus();
    };
    p.close = function () {
      p.open = false; p.el.hidden = true; root.classList.remove('term-open');
      p.button.setAttribute('aria-expanded', 'false');
    };
    p.toggle = function () { if (p.open) p.close(); else p.show(); };
    p.button = h('button', { class: 'btn btn-sm term-btn hide-sm', type: 'button', title: 'Terminal (Ctrl+`)', 'aria-expanded': 'false', onclick: function () { p.toggle(); } }, icon('terminal'), h('span', { class: 'term-btn-label', text: 'Terminal' }));
    return p;
  }
  document.addEventListener('keydown', function (e) {
    if (e.ctrlKey && (e.key === '`' || e.code === 'Backquote') && shell && shell.panel) { e.preventDefault(); shell.panel.toggle(); }
  });

  TAB_FN.terminal = async function (ctx, el) {
    const t = shellTerminal();
    if (shell.panel && shell.panel.open) shell.panel.close();
    t.closeBtn.hidden = true; t.panel = null;
    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Terminal' }),
        h('p', { class: 'muted' }, 'Commands for your project: SQL, the REST API, branches, storage, logs, AWS and more, as you, with your permissions. Type ', h('code', { text: 'help' }), '. Open it on any page with ', h('kbd', { text: 'Ctrl' }), ' + ', h('kbd', { text: '`' }), '.'))),
      h('div', { class: 'term-page' }, t.el));
    t.focus();
  };

  // ---------------------------------------------------------------- settings: AWS integration
  const AWS_STATUS = { verified: ['ok', 'Verified'], pending: ['warn', 'Not verified yet'], error: ['danger', 'Verification failed'] };
  async function awsCard(ctx, host) {
    const path = '/strata/v1/projects/' + enc(ctx.pid) + '/aws';
    const title = function () { return h('h2', { class: 'row' }, icon('cloud', 'h-ic'), h('span', { text: 'Integrations · AWS' })); };
    let st;
    try { st = await cp(ctx.orgId, path); }
    catch (e) { if (e instanceof Halt) throw e; if (host.isConnected) mount(host, title(), errorBox(e, "We couldn't load the AWS integration")); return; }
    if (!host.isConnected) return;
    const owner = orgManager(ctx.org);
    const c = st.connection;
    const reload = function () { mount(host, title(), loading()); awsCard(ctx, host); };
    const head = h('div', { class: 'row between' }, title(), c ? ghBadge(AWS_STATUS, c.status) : null);
    const intro = h('p', { class: 'small muted', text: 'Connect your own AWS account: Strata assumes a role you create in it, for 15 minutes at a time, with an external ID only this project has. No AWS keys are stored. Then use aws commands in the terminal, link S3 buckets and import files into tables.' });
    if (!st.configured) {
      mount(host, head, intro, h('div', { class: 'notice' }, h('strong', { text: "AWS isn't set up on this server" }), h('p', { class: 'small', text: 'An operator sets CP_AWS_TRUST_PRINCIPAL_ARN first (deploy/aws/README.md).' })));
      return;
    }
    const err = h('div', { class: 'form-error' });
    const parts = [head, intro];
    if (!owner) parts.push(h('p', { class: 'small muted', text: 'Only organization owners can connect, change or disconnect the AWS account.' }));
    const regionSel = function (id, value) {
      return h('select', { id: id, disabled: !owner }, (st.regions || []).map(function (r) { return h('option', { value: r, text: r, selected: r === value }); }));
    };
    const preset = h('select', { id: 'aws-preset', disabled: !owner },
      h('option', { value: 'readonly', text: 'Read-only (AWS ReadOnlyAccess)' }), h('option', { value: 'functions', text: 'Functions (read-only, plus Strata functions)' }), h('option', { value: 'poweruser', text: 'Power user (AWS PowerUserAccess)' }), h('option', { value: 'custom', text: 'Custom policy (JSON)' }));
    preset.value = (c && c.preset) || 'readonly';
    // Functions (strata/functions): the template also makes an execution role and lets the role manage this project's strata-* Lambda functions.
    const fnBox = h('input', { type: 'checkbox', id: 'aws-functions', checked: !!(c && c.functions), disabled: !owner });
    const fnField = h('div', { class: 'field' }, h('label', { class: 'check', for: 'aws-functions' }, fnBox, h('span', { text: 'Allow Functions (AWS Lambda): this project\'s strata-* functions only' })),
      h('div', { class: 'hint', text: 'Adds a least-privilege execution role and permissions on this project\'s functions, their logs and schedules. Already connected? Update your CloudFormation stack with the new template.' }));
    preset.addEventListener('change', function () { if (preset.value === 'functions') fnBox.checked = true; });
    const custom = h('textarea', { id: 'aws-custom', class: 'mono', rows: '6', spellcheck: 'false', disabled: !owner, placeholder: '{"Version": "2012-10-17", "Statement": [...]}' });
    custom.value = (c && c.custom_policy) || '';
    const customField = h('div', { class: 'field', hidden: preset.value !== 'custom' }, h('label', { for: 'aws-custom', text: 'Permissions policy' }), custom);
    preset.addEventListener('change', function () { customField.hidden = preset.value !== 'custom'; });
    const region = regionSel('aws-region', (c && c.default_region) || 'us-east-1');
    const setupBtn = h('button', { class: 'btn' + (c ? '' : ' btn-primary'), type: 'button', disabled: !owner, 'data-busy': 'Saving…' }, icon('check'), h('span', { text: c ? 'Update the template' : 'Start connecting' }));
    setupBtn.addEventListener('click', function () {
      busy(setupBtn, async function () {
        await cp(ctx.orgId, path + ':setup', { method: 'POST', body: { preset: preset.value, custom_policy: preset.value === 'custom' ? custom.value : null, default_region: region.value, functions: fnBox.checked || preset.value === 'functions' } });
        toast(c ? 'Template updated: create or update the stack with it' : 'Now create the role in your AWS account');
        reload();
      }, err);
    });
    const step = function (n, label, body) { return h('div', { class: 'aws-step' }, h('div', { class: 'aws-step-n', text: String(n) }), h('div', { class: 'aws-step-body' }, h('h3', { text: label }), body)); };
    parts.push(step(1, 'Choose what Strata may do', h('div', null,
      h('div', { class: 'form-grid' }, h('div', { class: 'field' }, h('label', { for: 'aws-preset', text: 'Permissions for the role' }), preset), h('div', { class: 'field' }, h('label', { for: 'aws-region', text: 'Default region' }), region)),
      customField, fnField, h('div', { class: 'row' }, setupBtn))));
    if (c) {
      const dl = h('button', { class: 'btn btn-primary', type: 'button', disabled: !owner, 'data-busy': 'Downloading…' }, icon('download'), h('span', { text: 'Download the CloudFormation template' }));
      dl.addEventListener('click', function () {
        busy(dl, async function () {
          const t = await orgToken(ctx.orgId);
          const res = await request(c.template_path, { token: t.token, raw: true });
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const a = h('a', { href: url, download: 'strata-aws-' + ctx.pid + '.json' });
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(function () { URL.revokeObjectURL(url); }, 30000);
        }, err);
      });
      const cfn = /^https:\/\//.test(c.cloudformation_url || '') ? h('a', { class: 'btn', href: c.cloudformation_url, target: '_blank', rel: 'noopener noreferrer' }, icon('ext'), h('span', { text: 'Open CloudFormation' })) : null;
      parts.push(step(2, 'Create the role in your AWS account', h('div', null,
        h('p', { class: 'small' }, 'In CloudFormation choose ', h('strong', { text: 'Create stack' }), ', ', h('strong', { text: 'Upload a template file' }), ', pick the downloaded template and create the stack (tick the IAM acknowledgement). It makes a role named ', h('code', { text: (c.role_name_prefix || 'StrataAccess-') + '…' }), ' that trusts only Strata, only with this project\'s external ID.'),
        h('div', { class: 'row wrap' }, dl, cfn),
        h('div', { class: 'kv-list mt-s' },
          h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: 'External ID' }), h('div', { class: 'kv-v' }, h('code', { class: 'mono', text: c.external_id }), copyBtn(c.external_id, 'External ID', 'btn-xs'))),
          h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: "Strata's role" }), h('div', { class: 'kv-v' }, h('code', { class: 'mono small', text: st.principal || '' })))),
        h('details', { class: 'small mt-s' }, h('summary', { text: 'Or create the role yourself: the trust policy' }), codeBlock(JSON.stringify(c.trust_policy, null, 2), 'Trust policy')))));
      const arn = h('input', { type: 'text', id: 'aws-arn', value: c.role_arn || '', placeholder: 'arn:aws:iam::123456789012:role/StrataAccess-…', autocomplete: 'off', spellcheck: 'false', disabled: !owner });
      const widen = h('input', { type: 'checkbox', id: 'aws-widen', checked: !!c.widened, disabled: !owner });
      const sp = h('textarea', { id: 'aws-sp', class: 'mono', rows: '4', spellcheck: 'false', disabled: !owner, placeholder: 'Optional: a session policy (JSON) that narrows what the role may do from Strata' });
      sp.value = c.session_policy || '';
      const connectBtn = h('button', { class: 'btn btn-primary', type: 'button', id: 'aws-connect', disabled: !owner, 'data-busy': 'Verifying…' }, icon('check'), h('span', { text: c.role_arn ? 'Save and verify' : 'Connect' }));
      connectBtn.addEventListener('click', function () {
        if (!arn.value.trim()) { mount(err, errorBox({ message: 'Paste the role ARN', next_step: 'The CloudFormation stack shows it under Outputs, RoleArn.' })); return; }
        busy(connectBtn, async function () {
          await cp(ctx.orgId, path, { method: 'PUT', body: { role_arn: arn.value.trim(), session_policy: sp.value, widened: widen.checked } });
          toast('AWS account connected and verified');
          reload();
        }, err);
      });
      parts.push(step(3, 'Paste the role ARN', h('div', null,
        h('div', { class: 'field' }, h('label', { for: 'aws-arn', text: 'Role ARN (the stack\'s RoleArn output)' }), arn),
        h('div', { class: 'field' }, h('label', { class: 'check', for: 'aws-widen' }, widen, h('span', { text: 'Allow any operation the role permits' })),
          h('div', { class: 'hint', text: 'Off: the terminal\'s aws command offers a read-mostly list (describe, list, get; S3 objects; Lambda invoke). On: any operation the role allows, for every editor. Audited either way.' })),
        h('details', { class: 'small mb' }, h('summary', { text: 'Session policy (optional): it can only narrow what the role may do' }), sp),
        h('div', { class: 'row wrap' }, connectBtn))));
      if (c.status === 'error' && c.status_detail) parts.splice(2, 0, h('div', { class: 'notice warn' }, h('strong', { text: 'The last verification failed' }), h('p', { class: 'small', text: c.status_detail })));
      if (c.status === 'verified') {
        const verify = h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Verifying…' }, icon('refresh'), h('span', { text: 'Verify again' }));
        verify.addEventListener('click', function () { busy(verify, async function () { await cp(ctx.orgId, path + ':verify', { method: 'POST' }); toast('Verified'); reload(); }, err); });
        const consoleHost = h('span');
        const consoleBtn = h('button', { class: 'btn btn-sm', type: 'button', disabled: !owner, 'data-busy': 'Signing in…' }, icon('ext'), h('span', { text: 'Open in AWS console' }));
        consoleBtn.addEventListener('click', function () {
          busy(consoleBtn, async function () {
            const r = await cp(ctx.orgId, path + '/console', { method: 'POST', body: { page: 'home' } });
            if (!/^https:\/\//.test(r.url || '')) throw new ApiError(500, { error: { message: 'No sign-in link came back' } });
            // The link is a credential for 15 minutes: offered as a link (new tab, no referrer), never stored.
            mount(consoleHost, h('a', { class: 'btn btn-sm btn-primary', href: r.url, target: '_blank', rel: 'noopener noreferrer', onclick: function () { setTimeout(function () { consoleHost.replaceChildren(); }, 0); } }, icon('ext'), h('span', { text: 'Open the AWS console (15 min)' })));
          }, err);
        });
        parts.push(h('div', { class: 'notice ok' }, h('strong', { text: 'Connected to AWS account ' + (c.account_id || '') }),
          h('p', { class: 'small' }, 'Try it in the terminal: ', h('code', { text: 'aws sts get-caller-identity' }), '. Verified ' + fmtAgo(c.verified_at) + '.'),
          h('div', { class: 'row wrap' }, verify, consoleBtn, consoleHost)));
        if (IAMX()) parts.push(IAMX().awsGuardrails(ctx, c, owner));
        // Linked resources
        const res = st.resources || [];
        const linkIn = h('input', { type: 'text', id: 'aws-link', placeholder: 'arn:aws:s3:::my-bucket', autocomplete: 'off', spellcheck: 'false' });
        const linkBtn = h('button', { class: 'btn', type: 'button', 'data-busy': 'Linking…' }, icon('link'), h('span', { text: 'Link' }));
        linkBtn.addEventListener('click', function () {
          if (!linkIn.value.trim()) return;
          busy(linkBtn, async function () { await cp(ctx.orgId, path + '/resources', { method: 'POST', body: { arn: linkIn.value.trim() } }); toast('Linked'); reload(); }, err);
        });
        parts.push(h('h3', { class: 'mt', text: 'Linked resources' }),
          h('p', { class: 'small muted' }, 'S3 buckets, Secrets Manager secrets, Lambda functions and RDS instances, by ARN. A linked bucket works with ', h('code', { text: 'storage ls s3://bucket/' }), ' and ', h('code', { text: 'sql import s3://bucket/file.csv into table' }), '.'),
          res.length ? h('ul', { class: 'aws-res' }, res.map(function (r) {
            const un = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', 'aria-label': 'Unlink ' + r.name, 'data-busy': '…' }, icon('x'));
            un.addEventListener('click', function () { busy(un, async function () { await cp(ctx.orgId, path + '/resources/' + enc(r.id), { method: 'DELETE' }); reload(); }, err); });
            return h('li', null, h('span', { class: 'badge plain', text: r.kind }), h('code', { class: 'ellipsis small', text: r.arn }), r.region ? h('span', { class: 'small muted', text: r.region }) : null, un);
          })) : h('p', { class: 'small muted', text: 'Nothing linked yet.' }),
          h('div', { class: 'row wrap' }, h('div', { class: 'grow', style: { minWidth: '220px' } }, linkIn), linkBtn));
      }
      const disc = h('button', { class: 'btn btn-ghost danger-text', type: 'button', disabled: !owner, 'data-busy': 'Disconnecting…' }, icon('x'), h('span', { text: 'Disconnect' }));
      disc.addEventListener('click', async function () {
        const ok = await confirmBox({ title: 'Disconnect AWS?', danger: true, confirmText: 'Disconnect', message: 'Strata stops assuming the role, and linked resources are removed from the project. The role stays in your AWS account: delete the CloudFormation stack to remove it. Connecting again makes a new external ID.' });
        if (!ok) return;
        busy(disc, async function () { await cp(ctx.orgId, path, { method: 'DELETE' }); toast('AWS disconnected'); reload(); }, err);
      });
      parts.push(h('div', { class: 'row mt' }, disc));
    }
    parts.push(err);
    mount(host, parts);
    if (location.hash === '#aws' && !host.dataset.seen) { host.dataset.seen = '1'; host.scrollIntoView({ block: 'start' }); }
  }

  // ---------------------------------------------------------------- tab: settings
  TAB_FN.settings = async function (ctx, el, my) {
    mount(el, loading());
    const p = await getProject(ctx, true);
    const api = await projectApi(ctx);
    if (!el.isConnected) return;
    ctx.setState(p.state, p.auto_pause);
    const keysHost = h('div', null, keyRows(api));
    const rotateBtn = h('button', { class: 'btn', type: 'button', 'data-busy': 'Rotating…' }, icon('refresh'), h('span', { text: 'Rotate API keys' }));
    rotateBtn.addEventListener('click', async function () {
      const ok = await confirmBox({ title: 'Rotate API keys?', danger: true, confirmText: 'Rotate keys',
        message: h('div', { class: 'stack' }, h('p', { text: 'New anon and service_role keys are issued right away. The current keys stop working immediately, so any app or server using them will get errors until you update it.' }),
          h('p', { text: 'Signed-in users\' access tokens are signed with the same secret, so every user session ends and people will need to sign in again.' })) });
      if (!ok) return;
      busy(rotateBtn, async function () {
        const a = await cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/api:rotate', { method: 'POST' });
        setKeys(ctx.pid, a);
        mount(keysHost, keyRows(keyCache.get(ctx.pid)));
        toast('API keys rotated. Update your apps with the new keys.');
      });
    });
    const pauseBtn = h('button', { class: 'btn', type: 'button', disabled: p.state !== 'ready', 'data-busy': 'Pausing…' }, icon('pause'), h('span', { text: p.state === 'suspended' ? 'Paused' : 'Pause project' }));
    pauseBtn.addEventListener('click', async function () {
      const ok = await confirmBox({ title: 'Pause this project?', confirmText: 'Pause project', message: 'The database shuts down and stops using compute. Your data, keys and settings are kept. The next API request wakes it up again, which takes a few seconds.' });
      if (!ok) return;
      busy(pauseBtn, async function () {
        await cp(ctx.orgId, '/v1/projects/' + enc(ctx.pid) + ':suspend', { method: 'POST' });
        toast('Project pausing. It wakes up on the next request.');
        for (let i = 0; i < 20 && el.isConnected; i++) {
          await sleep(1000);
          const q = await getProject(ctx, true);
          ctx.setState(q.state);
          if (q.state === 'suspended') break;
        }
        if (el.isConnected) showTab('settings', my);
      });
    });
    const delBtn = h('button', { class: 'btn btn-danger', type: 'button', 'data-busy': 'Deleting…' }, icon('trash'), h('span', { text: 'Delete project' }));
    delBtn.addEventListener('click', async function () {
      const ok = await confirmBox({ title: 'Delete ' + p.name + '?', danger: true, confirmText: 'Delete this project', requireText: p.name,
        message: h('div', { class: 'notice danger' }, h('strong', { text: 'This cannot be undone.' }), h('span', { class: 'small', text: 'The database, its tables and rows, all users, every stored file and the API keys are permanently deleted.' })) });
      if (!ok) return;
      busy(delBtn, async function () {
        await cp(ctx.orgId, '/v1/projects/' + enc(ctx.pid), { method: 'DELETE' });
        keyCache.delete(ctx.pid); projCache.delete(ctx.pid);
        local.del('strata.sql.' + ctx.pid); local.del('strata.ai.current.' + ctx.pid);
        toast('Project ' + p.name + ' is being deleted');
        go('/dashboard/org/' + enc(ctx.orgId));
      });
    });
    const ghHost = h('div', { class: 'card', id: 'github' }, h('h2', { text: 'Integrations · GitHub' }), loading());
    githubCard(ctx, ghHost);
    const awsHost = h('div', { class: 'card', id: 'aws' }, h('h2', { text: 'Integrations · AWS' }), loading());
    awsCard(ctx, awsHost);
    const vcHost = h('div', { class: 'card', id: 'vercel', hidden: true });
    if (VX()) VX().projectCard(ctx, vcHost);
    const info = [['Name', p.name], ['Project ID', p.id], ['Organization', ctx.org.name], ['Region', p.region || ctx.org.region], ['Plan', (p.plan || ctx.org.plan) === 'pro' ? 'Pro (pay as you go)' : 'Free'], ['Created', fmtDate(p.created_at, true)], ['Status', null]];
    mount(el,
      h('div', { class: 'page-head' }, h('div', null, h('h1', { text: 'Settings' }), h('p', { class: 'muted', text: 'Project details, integrations, API keys, the assistant\'s memory and lifecycle.' }))),
      h('div', { class: 'card' }, h('h2', { text: 'General' }), h('div', { class: 'kv-list' }, info.map(function (r) {
        return h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: r[0] }), h('div', { class: 'kv-v' }, r[1] === null ? projectBadge(p.state, false, p.auto_pause) : h('span', { class: r[0] === 'Project ID' ? 'mono' : '', text: r[1] }),
          r[0] === 'Project ID' ? copyBtn(p.id, 'Project ID', 'btn-xs') : null));
      })), p.state_reason ? h('p', { class: 'small muted mt-s', text: cap(p.state_reason) }) : null),
      ghHost, awsHost, vcHost,
      h('div', { class: 'card' }, h('h2', { text: 'API keys' }),
        h('p', { class: 'small muted' }, 'Key generation ', h('strong', { text: String(api.generation || 1) }), '. Rotate the keys if the service_role key may have leaked.'),
        keysHost, h('div', { class: 'row' }, rotateBtn)),
      memoryCard(ctx),
      autoPaused(p.auto_pause)
        ? h('div', { class: 'card' }, h('h2', { text: 'Paused for inactivity' }), pauseBanner(ctx))
        : h('div', { class: 'card' }, h('h2', { text: 'Pause project' }),
          h('p', { class: 'small', text: p.state === 'suspended'
            ? 'This project is paused. It wakes automatically on the next request to its API, or open the Table editor to wake it now.'
            : 'Pausing shuts the database down until the next request. Free projects also pause on their own when idle.' }),
          p.auto_pause && p.auto_pause.eligible ? h('p', { class: 'small muted', text: 'Separately, Free projects with no activity for ' + apDays(p.auto_pause.pause_after_days) + ' are paused for inactivity: those don\'t wake on a request, and are restored from this page within ' + apDays(p.auto_pause.restore_days) + '. Last activity: ' + fmtDate(p.auto_pause.last_activity_at, true) + '.' }) : null,
          pauseBtn),
      h('div', { class: 'card danger-zone' }, h('h2', { text: 'Delete project' }),
        h('p', { class: 'small', text: 'Permanently delete this project, its database, users, files and keys. You will be asked to type the project name.' }),
        delBtn));
  };

  // ---------------------------------------------------------------- boot
  document.body.appendChild(toastHost);
  document.body.appendChild(wakeBanner);
  window.addEventListener('storage', function (e) {
    if (e.key === 'strata.session' && !e.newValue && S.token) { S.token = null; S.me = null; go('/dashboard/sign-in', true); }
  });
  render();
})();
