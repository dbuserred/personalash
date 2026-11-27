/* Strata dashboard: passkeys, phone sign-in and enterprise SSO (SAML).
   Loaded before app.js, which calls window.StrataAuthMethods(K) with its helpers (h, mount, cp, ...).
   Every piece of untrusted data reaches the DOM through textContent (via K.h), never innerHTML. */
(function () {
  'use strict';

  // ---- WebAuthn: JSON options <-> the browser's ArrayBuffers -------------------------------------
  function b64uToBuf(s) {
    s = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }
  function bufToB64u(buf) {
    const b = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function creationOptions(o) {
    const pk = Object.assign({}, o, { challenge: b64uToBuf(o.challenge), user: Object.assign({}, o.user, { id: b64uToBuf(o.user.id) }) });
    pk.excludeCredentials = (o.excludeCredentials || []).map(function (c) { return Object.assign({}, c, { id: b64uToBuf(c.id) }); });
    return { publicKey: pk };
  }
  function requestOptions(o) {
    const pk = Object.assign({}, o, { challenge: b64uToBuf(o.challenge) });
    pk.allowCredentials = (o.allowCredentials || []).map(function (c) { return Object.assign({}, c, { id: b64uToBuf(c.id) }); });
    return { publicKey: pk };
  }
  function credentialJSON(c) {
    if (c && typeof c.toJSON === 'function') { try { return c.toJSON(); } catch (e) { /* fall through */ } }
    const r = c.response, out = { id: c.id, rawId: bufToB64u(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {}, response: { clientDataJSON: bufToB64u(r.clientDataJSON) } };
    if (r.attestationObject) { out.response.attestationObject = bufToB64u(r.attestationObject); out.response.transports = r.getTransports ? r.getTransports() : []; }
    if (r.authenticatorData) { out.response.authenticatorData = bufToB64u(r.authenticatorData); out.response.signature = bufToB64u(r.signature); if (r.userHandle) out.response.userHandle = bufToB64u(r.userHandle); }
    return out;
  }
  function supported() { return !!(window.PublicKeyCredential && navigator.credentials); }
  async function create(options) {
    if (!supported()) throw Object.assign(new Error("This browser doesn't support passkeys"), { next_step: 'Use a recent Chrome, Safari, Edge or Firefox.' });
    try { return credentialJSON(await navigator.credentials.create(creationOptions(options))); }
    catch (e) { throw cancelled(e); }
  }
  async function get(options) {
    if (!supported()) throw Object.assign(new Error("This browser doesn't support passkeys"), { next_step: 'Use a recent Chrome, Safari, Edge or Firefox.' });
    try { return credentialJSON(await navigator.credentials.get(requestOptions(options))); }
    catch (e) { throw cancelled(e); }
  }
  function cancelled(e) {
    if (e && (e.name === 'NotAllowedError' || e.name === 'AbortError')) return Object.assign(new Error('The passkey prompt was closed'), { next_step: 'Try again, and choose a passkey when your browser asks.' });
    if (e && e.name === 'InvalidStateError') return Object.assign(new Error('This passkey is already registered'), { next_step: 'Use another authenticator, or keep the one you have.' });
    return e;
  }

  window.StrataAuthMethods = function (K) {
    const h = K.h, mount = K.mount, icon = K.icon;

    // ---- console sign-in ------------------------------------------------------------------------
    function signInButton(next, err) {
      if (!supported()) return null;
      const btn = h('button', { class: 'btn btn-block', type: 'button', id: 'pk-signin', 'data-busy': 'Waiting for your passkey…' }, icon('key'), h('span', { text: 'Sign in with a passkey' }));
      btn.addEventListener('click', function () {
        K.busy(btn, async function () {
          const opts = await K.request('/strata/v1/signin/passkey/options', { method: 'POST', body: {} });
          const cred = await get(opts);
          const r = await K.request('/strata/v1/signin/passkey', { method: 'POST', body: { credential: cred } });
          K.setSession(r.session, r.account);
          K.go(next || '/dashboard', true);
        }, err);
      });
      return h('div', { class: 'pk-signin' }, h('div', { class: 'or-line', role: 'presentation' }, h('span', { text: 'or' })), btn);
    }
    // The second step of a password sign-in, with a passkey.
    function secondStepButton(challenge, next, err, primary) {
      const btn = h('button', { class: 'btn ' + (primary ? 'btn-primary btn-block' : 'btn-block'), type: 'button', id: 'pk-second', 'data-busy': 'Waiting for your passkey…' }, icon('key'), h('span', { text: 'Use a passkey' }));
      btn.addEventListener('click', function () {
        K.busy(btn, async function () {
          const opts = await K.request('/strata/v1/signin/passkey/options', { method: 'POST', body: { challenge: challenge } });
          const cred = await get(opts);
          const r = await K.request('/strata/v1/signin/passkey', { method: 'POST', body: { credential: cred, challenge: challenge } });
          K.setSession(r.session, r.account);
          K.go(next || '/dashboard', true);
        }, err);
      });
      return btn;
    }
    // A `pkr_` code for a re-authenticated change, from one of the account's passkeys.
    async function reauthCode() {
      const opts = await K.acct('/account/passkeys/reauth/options', { method: 'POST' });
      const cred = await get(opts);
      return (await K.acct('/account/passkeys/reauth', { method: 'POST', body: { credential: cred } })).code;
    }
    // Next to a second-factor code field: fill it by confirming with a passkey.
    function codeButton(input) {
      const btn = h('button', { class: 'btn btn-sm mt-s', type: 'button', 'data-busy': 'Waiting for your passkey…' }, icon('key'), h('span', { text: 'Use a passkey instead' }));
      btn.addEventListener('click', function () {
        K.busy(btn, async function () { input.value = await reauthCode(); K.toast('Passkey confirmed. You have 5 minutes to finish.'); });
      });
      return btn;
    }

    // ---- Settings, Security: the account's passkeys ------------------------------------------
    async function accountCard(card, st, onChange) {
      let data;
      try { data = await K.acct('/account/passkeys'); } catch (e) { if (e instanceof K.Halt) throw e; mount(card, h('h2', { text: 'Passkeys' }), K.errorBox(e)); return; }
      if (!card.isConnected) return;
      const twoFactor = !!(st && (st.enabled || (st.methods || []).indexOf('webauthn') >= 0));
      const keys = data.passkeys || [];
      const add = h('button', { class: 'btn btn-primary', type: 'button', id: 'pk-add' }, icon('plus'), h('span', { text: 'Add a passkey' }));
      add.addEventListener('click', function () { addForm(); });
      mount(card,
        h('div', { class: 'row between' }, h('h2', { text: 'Passkeys' }), h('span', { class: 'badge' + (keys.length ? ' ok' : ''), text: keys.length ? keys.length + (keys.length === 1 ? ' passkey' : ' passkeys') : 'None' })),
        h('p', { class: 'small', text: 'Sign in with your fingerprint, face or device PIN instead of a password, on this device or your phone. A passkey counts as two-factor authentication, also for organizations that require it.' }),
        keys.length ? h('ul', { class: 'pk-list' }, keys.map(function (p) {
          const rename = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', 'aria-label': 'Rename ' + p.name, title: 'Rename' }, icon('edit'));
          const del = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', 'aria-label': 'Remove ' + p.name, title: 'Remove' }, icon('trash'));
          rename.addEventListener('click', function () { renameKey(p); });
          del.addEventListener('click', function () { removeKey(p); });
          return h('li', { class: 'pk-item' }, h('span', { class: 'pk-icon' }, icon('key')),
            h('div', { class: 'grow' }, h('div', { class: 'strong', text: p.name }),
              h('div', { class: 'small muted', text: 'Added ' + K.fmtDate(p.created_at) + (p.last_used_at ? ' · last used ' + K.fmtAgo(p.last_used_at) : ' · not used yet') + (p.backed_up ? ' · synced' : '') })),
            h('div', { class: 'row-actions' }, rename, del));
        })) : null,
        supported() ? add : h('div', { class: 'notice info' }, h('p', { class: 'small', text: "This browser doesn't support passkeys." })));

      function reauthFields(prefix) {
        const pw = K.pwField(prefix + '-pw', 'current-password');
        const code = h('input', { type: 'text', id: prefix + '-code', class: 'mono', autocomplete: 'one-time-code', spellcheck: 'false', autocapitalize: 'off', placeholder: '123456' });
        const els = [h('div', { class: 'field' }, h('label', { for: prefix + '-pw', text: 'Your password' }), pw.el)];
        if (twoFactor) {
          els.push(h('div', { class: 'field' }, h('label', { for: prefix + '-code', text: 'Second factor' }), code,
            h('div', { class: 'hint', text: st.enabled ? 'A code from your authenticator app, or confirm with a passkey.' : 'Confirm with one of your passkeys.' }),
            keys.length ? codeButton(code) : null));
        }
        return { els: els, password: function () { return pw.input.value; }, code: function () { return code.value.trim(); }, focus: function () { pw.input.focus(); } };
      }
      function addForm() {
        const f = reauthFields('pka');
        const name = h('input', { type: 'text', id: 'pka-name', maxlength: '100', placeholder: 'MacBook Touch ID', value: guessName() });
        const err = h('div', { class: 'form-error' });
        const go2 = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Continue', 'data-busy': 'Waiting for your passkey…' });
        const form = h('form', { novalidate: true }, f.els, h('div', { class: 'field' }, h('label', { for: 'pka-name', text: 'Name' }), name, h('div', { class: 'hint', text: 'To tell your passkeys apart.' })), err);
        const m = K.modal({ title: 'Add a passkey', body: form, foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), go2] });
        function submit(e) {
          if (e) e.preventDefault();
          K.busy(go2, async function () {
            const opts = await K.acct('/account/passkeys/options', { method: 'POST', body: { password: f.password(), code: f.code() } });
            const cred = await create(opts);
            await K.acct('/account/passkeys', { method: 'POST', body: { credential: cred, name: name.value.trim() } });
            m.close();
            K.toast(twoFactor ? 'Passkey added' : 'Passkey added. Two-factor authentication is on; other devices were signed out.');
            onChange();
          }, err);
        }
        form.addEventListener('submit', submit);
        go2.addEventListener('click', submit);
      }
      function renameKey(p) {
        const name = h('input', { type: 'text', id: 'pkr-name', maxlength: '100', value: p.name });
        const err = h('div', { class: 'form-error' });
        const go2 = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Save', 'data-busy': 'Saving…' });
        const form = h('form', { novalidate: true }, h('div', { class: 'field' }, h('label', { for: 'pkr-name', text: 'Name' }), name), err);
        const m = K.modal({ title: 'Rename passkey', body: form, foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), go2] });
        function submit(e) {
          if (e) e.preventDefault();
          K.busy(go2, async function () { await K.acct('/account/passkeys/' + K.enc(p.id), { method: 'PATCH', body: { name: name.value.trim() } }); m.close(); onChange(); }, err);
        }
        form.addEventListener('submit', submit);
        go2.addEventListener('click', submit);
      }
      function removeKey(p) {
        const f = reauthFields('pkd');
        const err = h('div', { class: 'form-error' });
        const go2 = h('button', { class: 'btn btn-danger', type: 'submit', text: 'Remove', 'data-busy': 'Removing…' });
        const form = h('form', { novalidate: true }, h('p', { class: 'small' }, 'You will no longer be able to sign in with ', h('strong', { text: p.name }), '. Remove it from the device too.'), f.els, err);
        const m = K.modal({ title: 'Remove this passkey?', body: form, foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), go2] });
        function submit(e) {
          if (e) e.preventDefault();
          K.busy(go2, async function () { await K.acct('/account/passkeys/' + K.enc(p.id), { method: 'DELETE', body: { password: f.password(), code: f.code() } }); m.close(); K.toast('Passkey removed'); onChange(); }, err);
        }
        form.addEventListener('submit', submit);
        go2.addEventListener('click', submit);
      }
    }
    function guessName() {
      const ua = navigator.userAgent || '';
      if (/iPhone|iPad/.test(ua)) return 'iPhone or iPad';
      if (/Android/.test(ua)) return 'Android phone';
      if (/Mac/.test(ua)) return 'Mac';
      if (/Windows/.test(ua)) return 'Windows Hello';
      return 'Passkey';
    }

    // ---- the project's Authentication page ---------------------------------------------------
    const APP_HELPER = [
      "// passkeys.js: sign in with a passkey from your app (no library needed).",
      "const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');",
      "const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));",
      "",
      "async function auth(path, body, accessToken) {",
      "  const res = await fetch(`${STRATA_URL}/auth/v1${path}`, { method: 'POST',",
      "    headers: { apikey: ANON_KEY, 'Content-Type': 'application/json',",
      "               ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}) },",
      "    body: JSON.stringify(body || {}) });",
      "  if (!res.ok) throw new Error((await res.json()).error.message);",
      "  return res.json();",
      "}",
      "",
      "// A signed-in user adds a passkey.",
      "export async function addPasskey(accessToken) {",
      "  const o = await auth('/passkeys/register/options', {}, accessToken);",
      "  o.challenge = unb64u(o.challenge); o.user.id = unb64u(o.user.id);",
      "  o.excludeCredentials = (o.excludeCredentials || []).map((c) => ({ ...c, id: unb64u(c.id) }));",
      "  const cred = await navigator.credentials.create({ publicKey: o });",
      "  return auth('/passkeys/register/verify', { credential: cred.toJSON() }, accessToken);",
      "}",
      "",
      "// Sign in: the browser offers the user's passkeys (no email needed).",
      "export async function signInWithPasskey() {",
      "  const o = await auth('/passkeys/authenticate/options');",
      "  o.challenge = unb64u(o.challenge);",
      "  const cred = await navigator.credentials.get({ publicKey: o });",
      "  return auth('/passkeys/authenticate/verify', { credential: cred.toJSON() }); // { access_token, refresh_token, user }",
      "}"].join('\n');

    function authPageSections(ctx) {
      const base = '/strata/v1/projects/' + K.enc(ctx.pid) + '/auth';
      const pkCard = h('div', { class: 'card', id: 'auth-passkeys' }, K.loading('Loading passkey settings…'));
      const phCard = h('div', { class: 'card', id: 'auth-phone' }, K.loading('Loading phone settings…'));
      const ssoCard = h('div', { class: 'card', id: 'auth-sso' }, K.loading('Loading enterprise SSO…'));
      async function load() {
        let m;
        try { m = await K.cp(ctx.orgId, base + '/methods'); }
        catch (e) { if (e instanceof K.Halt) throw e; [pkCard, phCard, ssoCard].forEach(function (c) { mount(c, K.errorBox(e)); }); return; }
        if (!pkCard.isConnected) return;
        passkeys(m);
        phone(m);
        sso(m);
      }
      async function patch(body) { return K.cp(ctx.orgId, base + '/methods', { method: 'PATCH', body: body }); }

      function passkeys(m) {
        const st = m.passkeys;
        const on = h('input', { type: 'checkbox', id: 'pk-on', checked: !!st.enabled });
        const rp = h('input', { type: 'text', id: 'pk-rp', placeholder: st.suggested_rp_id || 'example.com', value: st.rp_id || st.suggested_rp_id || '', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off' });
        const err = h('div', { class: 'form-error' });
        const save = h('button', { class: 'btn btn-primary btn-sm', type: 'submit', text: 'Save passkey settings', 'data-busy': 'Saving…' });
        const form = h('form', { novalidate: true },
          h('label', { class: 'check', for: 'pk-on' }, on, h('span', { text: 'Let users sign in with passkeys' })),
          h('div', { class: 'field mt' }, h('label', { for: 'pk-rp', text: 'Passkey domain (RP ID)' }), rp,
            h('div', { class: 'hint', text: "Your app's domain, or a parent domain of it: passkeys made for example.com work on app.example.com too. It must match the site URL or an origin on the redirect allow-list above. Changing it later makes existing passkeys stop working." })),
          st.origins && st.origins.length ? h('p', { class: 'small muted' }, 'Accepted from: ', st.origins.join(', ')) : null,
          err, save);
        form.addEventListener('submit', function (e) {
          e.preventDefault();
          K.busy(save, async function () { const out = await patch({ passkeys: { enabled: on.checked, rp_id: rp.value.trim() } }); passkeys(out); K.toast('Passkey settings saved'); }, err);
        });
        mount(pkCard, h('div', { class: 'row between' }, h('h2', { text: 'Passkeys' }), h('span', { class: 'badge' + (st.enabled ? ' ok' : ''), text: st.enabled ? 'On' : 'Off' })),
          h('p', { class: 'small', text: 'Users sign in with Face ID, Touch ID, Windows Hello or a security key: no password to phish. A passkey with user verification (a PIN or biometrics) gives the session aal2, like a second factor.' }),
          form,
          h('details', { class: 'mt' }, h('summary', { text: 'Add passkeys to your app (JavaScript)' }),
            h('p', { class: 'small muted', text: 'Set STRATA_URL to your project URL and ANON_KEY to its anon key (API page).' }), K.codeBlock(APP_HELPER, 'Passkey helper')));
      }

      function phone(m) {
        const st = m.phone;
        const providers = st.providers || [];
        const on = h('input', { type: 'checkbox', id: 'ph-on', checked: !!st.enabled });
        const sel = h('select', { id: 'ph-provider' }, h('option', { value: '', text: 'Choose a provider…' }), providers.map(function (p) { return h('option', { value: p.kind, text: p.label, selected: p.kind === st.provider }); }));
        const fields = h('div', { class: 'stack' });
        const countries = h('input', { type: 'text', id: 'ph-countries', placeholder: 'All countries (or e.g. +1, +44)', value: (st.countries || []).join(', '), autocomplete: 'off', spellcheck: 'false' });
        const inputs = {};
        const LABELS = { account_sid: 'Account SID', from: 'Sender (number or name)', messaging_service_sid: 'Messaging Service SID (instead of a sender)', verify_service_sid: 'Verify Service SID', api_key: 'API key', originator: 'Originator', region: 'AWS region', auth_token: 'Auth token', api_secret: 'API secret', access_key: 'Access key' };
        function drawFields() {
          const p = providers.find(function (x) { return x.kind === sel.value; });
          Object.keys(inputs).forEach(function (k) { delete inputs[k]; });
          if (!p) { fields.replaceChildren(); return; }
          const same = p.kind === st.provider;
          mount(fields,
            p.config_fields.map(function (f) {
              const i = h('input', { type: 'text', id: 'ph-' + f, value: same ? (st.config[f] || '') : '', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off' });
              inputs[f] = i;
              return h('div', { class: 'field' }, h('label', { for: 'ph-' + f, text: LABELS[f] || f }), i);
            }),
            p.secret_fields.map(function (f) {
              const i = h('input', { type: 'password', id: 'ph-' + f, autocomplete: 'new-password', placeholder: same && st.credentials_set ? 'Saved: leave empty to keep it' : '' });
              inputs['secret:' + f] = i;
              return h('div', { class: 'field' }, h('label', { for: 'ph-' + f, text: LABELS[f] || f }), i, h('div', { class: 'hint', text: 'Write-only: stored encrypted, never shown again.' }));
            }),
            p.kind === 'aws_sns' ? h('p', { class: 'small muted', text: "Sent through this project's AWS connection (Settings, Integrations, AWS): its role needs sns:Publish." }) : null,
            p.kind === 'test' ? h('div', { class: 'notice warn' }, h('p', { class: 'small', text: 'Sends nothing: codes are shown in the API reply. Only on servers in demo mode.' })) : null);
        }
        sel.addEventListener('change', drawFields);
        drawFields();
        const err = h('div', { class: 'form-error' });
        const save = h('button', { class: 'btn btn-primary btn-sm', type: 'submit', text: 'Save phone settings', 'data-busy': 'Saving…' });
        const form = h('form', { novalidate: true },
          h('label', { class: 'check', for: 'ph-on' }, on, h('span', { text: 'Let users sign in with a code sent by SMS' })),
          h('div', { class: 'field mt' }, h('label', { for: 'ph-provider', text: 'SMS provider' }), sel), fields,
          h('div', { class: 'field' }, h('label', { for: 'ph-countries', text: 'Countries allowed' }), countries,
            h('div', { class: 'hint', text: 'Calling codes, comma-separated. Limiting them is the best defence against SMS pumping (fraudsters requesting codes to premium numbers you pay for). Empty allows all.' })),
          h('p', { class: 'small muted', text: 'This plan sends up to ' + st.daily_limit + ' SMS a day. Each number gets at most one code a minute and five an hour.' }),
          err, save);
        form.addEventListener('submit', function (e) {
          e.preventDefault();
          K.busy(save, async function () {
            const config = {}, credentials = {};
            Object.keys(inputs).forEach(function (k) { const v = inputs[k].value.trim(); if (k.indexOf('secret:') === 0) { if (v) credentials[k.slice(7)] = v; } else if (v) config[k] = v; });
            const body = { countries: countries.value.split(/[\s,]+/).filter(Boolean) };
            if (sel.value) { body.provider = sel.value; body.config = config; body.credentials = credentials; }
            body.enabled = on.checked;
            const out = await patch({ phone: body });
            phone(out); K.toast('Phone settings saved');
          }, err);
        });
        const testNum = h('input', { type: 'tel', id: 'ph-test', placeholder: '+14155550123', autocomplete: 'tel' });
        const testErr = h('div', { class: 'form-error' });
        const testBtn = h('button', { class: 'btn btn-sm', type: 'submit', text: 'Send a test SMS', 'data-busy': 'Sending…' });
        const testForm = h('form', { novalidate: true, class: 'mt' }, h('div', { class: 'field' }, h('label', { for: 'ph-test', text: 'Test the provider' }), h('div', { class: 'row' }, testNum, testBtn)), testErr);
        testForm.addEventListener('submit', function (e) {
          e.preventDefault();
          K.busy(testBtn, async function () { await K.cp(ctx.orgId, base + '/phone/test', { method: 'POST', body: { phone: testNum.value.trim() } }); K.toast('Test message sent'); }, testErr);
        });
        mount(phCard, h('div', { class: 'row between' }, h('h2', { text: 'Phone' }), h('span', { class: 'badge' + (st.enabled ? ' ok' : ''), text: st.enabled ? 'On' : 'Off' })),
          h('p', { class: 'small', text: 'Users enter their phone number, get a 6-digit code by SMS, and are signed in. A code is one factor (SIM cards can be swapped), so sessions are aal1.' }),
          form, st.provider ? testForm : null);
      }

      async function sso(m) {
        const st = m.saml;
        const copyRow = function (label, value, id) {
          return h('div', { class: 'kv' }, h('div', { class: 'kv-k', text: label }), h('div', { class: 'kv-v row' }, h('code', { class: 'small wrap-any', id: id, text: value }), K.copyBtn(value, label, 'btn-xs')));
        };
        const head = h('div', { class: 'row between' }, h('h2', { text: 'Enterprise SSO (SAML)' }), h('span', { class: 'badge', text: st.available ? 'Pro' : 'Pro plan' }));
        const intro = h('p', { class: 'small', text: "Let companies sign their people in with Okta, Microsoft Entra ID, Google Workspace or any SAML 2.0 identity provider. Users whose email is on a company's domains are sent to its identity provider." });
        if (!st.available) {
          mount(ssoCard, head, intro, h('div', { class: 'notice info' }, h('strong', { text: 'Upgrade to Pro to use enterprise SSO' }),
            h('p', { class: 'small', text: 'SAML single sign-on is part of the Pro plan. An owner can upgrade the organization in its settings.' })));
          return;
        }
        let data;
        try { data = await K.cp(ctx.orgId, base + '/sso/providers'); } catch (e) { if (e instanceof K.Halt) throw e; mount(ssoCard, head, K.errorBox(e)); return; }
        if (!ssoCard.isConnected) return;
        const idpInit = h('input', { type: 'checkbox', id: 'sso-idp-init', checked: !!st.idp_initiated });
        idpInit.addEventListener('change', function () {
          patch({ saml: { idp_initiated: idpInit.checked } }).then(function () { K.toast(idpInit.checked ? 'Sign-in from the identity provider is allowed' : 'Sign-in from the identity provider is off'); }, function (e) { idpInit.checked = !idpInit.checked; K.toast(e.message, 'error'); });
        });
        const add = h('button', { class: 'btn btn-primary btn-sm', type: 'button', id: 'sso-add' }, icon('plus'), h('span', { text: 'Add identity provider' }));
        add.addEventListener('click', function () { providerForm(null); });
        mount(ssoCard, head, intro,
          h('h3', { class: 'mt', text: 'Give these to the identity provider' }),
          h('div', { class: 'kv-list' },
            copyRow('ACS URL (Reply URL)', data.sp.acs_url, 'sso-acs'),
            copyRow('Entity ID (Audience URI)', data.sp.entity_id, 'sso-entity'),
            copyRow('SP metadata URL', data.sp.metadata_url, 'sso-meta')),
          h('p', { class: 'small muted', text: 'Name ID: the user\'s email (or a persistent ID). Attributes: email, and optionally name (displayName or firstName and lastName). Sign the response or the assertion with SHA-256.' }),
          h('div', { class: 'row between mt' }, h('h3', { text: 'Identity providers' }), add),
          data.providers.length ? h('ul', { class: 'sso-list' }, data.providers.map(function (p) {
            const cert = p.certificates[0];
            const edit = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Edit', 'aria-label': 'Edit ' + p.name }, icon('edit'));
            const refresh = p.metadata_url ? h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Refresh metadata (certificate rotation)', 'aria-label': 'Refresh metadata of ' + p.name, 'data-busy': '…' }, icon('refresh')) : null;
            const del = h('button', { class: 'btn btn-ghost btn-xs', type: 'button', title: 'Remove', 'aria-label': 'Remove ' + p.name }, icon('trash'));
            edit.addEventListener('click', function () { providerForm(p); });
            if (refresh) refresh.addEventListener('click', function () { K.busy(refresh, async function () { await K.cp(ctx.orgId, base + '/sso/providers/' + K.enc(p.id), { method: 'PATCH', body: { refresh_metadata: true } }); K.toast('Metadata refreshed'); sso(m); }); });
            del.addEventListener('click', async function () {
              if (!(await K.confirmBox({ title: 'Remove ' + p.name + '?', message: 'People from ' + (p.domains.join(', ') || 'its domains') + ' will no longer be able to sign in with it.', confirmText: 'Remove', danger: true }))) return;
              try { await K.cp(ctx.orgId, base + '/sso/providers/' + K.enc(p.id), { method: 'DELETE' }); K.toast('Identity provider removed'); sso(m); } catch (e) { K.toast(e.message, 'error'); }
            });
            return h('li', { class: 'sso-item' },
              h('div', { class: 'grow' }, h('div', { class: 'strong', text: p.name }), h('div', { class: 'small muted wrap-any', text: p.entity_id }),
                h('div', { class: 'small' }, 'Domains: ', p.domains.length ? p.domains.join(', ') : h('span', { class: 'muted', text: 'none (no one is routed here)' })),
                cert ? h('div', { class: 'small muted', text: 'Certificate valid until ' + K.fmtDate(cert.not_after) }) : null),
              h('div', { class: 'row-actions' }, edit, refresh, del));
          })) : h('p', { class: 'small muted', text: 'None yet.' }),
          h('label', { class: 'check mt', for: 'sso-idp-init' }, idpInit, h('span', { text: 'Allow sign-in started at the identity provider (IdP-initiated)' })),
          h('p', { class: 'small muted', text: 'Off by default: unsolicited responses can be used to sign someone into the wrong account (login CSRF). Turn it on only if people start from the Okta or Microsoft dashboard.' }));

        function providerForm(p) {
          const name = h('input', { type: 'text', id: 'sso-name', maxlength: '100', value: p ? p.name : '', placeholder: 'Acme (Okta)' });
          const url = h('input', { type: 'text', inputmode: 'url', id: 'sso-url', value: p && p.metadata_url ? p.metadata_url : '', placeholder: 'https://acme.okta.com/app/…/sso/saml/metadata', spellcheck: 'false' });
          const xml = h('textarea', { id: 'sso-xml', rows: '4', class: 'mono', placeholder: '<EntityDescriptor …>', spellcheck: 'false' });
          const file = h('input', { type: 'file', id: 'sso-file', accept: '.xml,application/xml,text/xml' });
          file.addEventListener('change', function () { const f = file.files && file.files[0]; if (f) f.text().then(function (t) { xml.value = t; }); });
          const domains = h('input', { type: 'text', id: 'sso-domains', value: p ? p.domains.join(', ') : '', placeholder: 'acme.com, acme.co.uk', spellcheck: 'false', autocapitalize: 'off' });
          const err = h('div', { class: 'form-error' });
          const go2 = h('button', { class: 'btn btn-primary', type: 'submit', text: p ? 'Save' : 'Add', 'data-busy': 'Checking metadata…' });
          const form = h('form', { novalidate: true },
            h('div', { class: 'field' }, h('label', { for: 'sso-name', text: 'Name' }), name),
            h('div', { class: 'field' }, h('label', { for: 'sso-url', text: 'Metadata URL' }), url, h('div', { class: 'hint', text: p ? 'Leave as is to keep the current metadata.' : 'https, from the identity provider. Or paste or upload the metadata XML below.' })),
            h('div', { class: 'field' }, h('label', { for: 'sso-xml', text: 'Metadata XML' }), xml, file),
            h('div', { class: 'field' }, h('label', { for: 'sso-domains', text: 'Email domains' }), domains, h('div', { class: 'hint', text: 'People with these email domains sign in here. A domain can belong to one identity provider.' })),
            err);
          const mm = K.modal({ title: p ? 'Edit ' + p.name : 'Add identity provider', body: form, wide: true, foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { mm.close(); } }), go2] });
          function submit(e) {
            if (e) e.preventDefault();
            K.busy(go2, async function () {
              const body = { name: name.value.trim(), domains: domains.value.split(/[\s,]+/).filter(Boolean) };
              if (xml.value.trim()) body.metadata_xml = xml.value.trim();
              else if (url.value.trim() && (!p || url.value.trim() !== p.metadata_url)) body.metadata_url = url.value.trim();
              if (p) await K.cp(ctx.orgId, base + '/sso/providers/' + K.enc(p.id), { method: 'PATCH', body: body });
              else await K.cp(ctx.orgId, base + '/sso/providers', { method: 'POST', body: body });
              mm.close(); K.toast(p ? 'Identity provider saved' : 'Identity provider added'); sso(m);
            }, err);
          }
          form.addEventListener('submit', submit);
          go2.addEventListener('click', submit);
        }
      }

      load();
      return [pkCard, phCard, ssoCard];
    }

    return { supported: supported, create: create, get: get, signInButton: signInButton, secondStepButton: secondStepButton,
             codeButton: codeButton, accountCard: accountCard, authPageSections: authPageSections };
  };
})();
