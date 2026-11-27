/* Strata dashboard: the Vercel integration (strata/vercel). Loaded before app.js, which calls
   window.StrataVercel(K) with its helpers (h, mount, cp, acct, ...). Three pieces:
     orgCard(org)            Organization settings, "Integrations · Vercel": install, list, uninstall
     projectCard(ctx, host)  Project settings: link Vercel projects, their status, sync, unlink
     callback(my)            /dashboard/vercel/callback: back from Vercel's install flow
   Every piece of untrusted data reaches the DOM through textContent (via K.h), never innerHTML. */
(function () {
  'use strict';

  window.StrataVercel = function (K) {
    const h = K.h, mount = K.mount, icon = K.icon, enc = K.enc;
    const PENDING = 'strata.vercel.install';  // {state, org, at}: the install in flight (this browser)
    const INTRO = 'Connect your Vercel teams to this organization. Strata keeps environment variables up to date in each connected project. You can also link multiple Vercel projects to the same Strata project.';
    const LINK = { synced: ['ok', 'Synced'], pending: ['info', 'Syncing'], failed: ['danger', 'Failed'], removing: ['info', 'Unlinking'], removed: ['warn', 'Removed on Vercel'] };
    const INST = { active: ['ok', 'Connected'], confirm: ['warn', 'Needs confirmation'], removed: ['', 'Removed'] };
    function badge(map, s) { const b = map[s] || ['', K.cap(s)]; return h('span', { class: 'badge ' + b[0], text: b[1] }); }
    function head(extra) { return h('div', { class: 'row between' }, h('h2', { class: 'row' }, icon('vercel', 'h-ic'), h('span', { text: 'Integrations · Vercel' })), extra || null); }
    function teamName(i) { return i.team_name || (i.scope === 'personal' ? 'Personal account' : i.team_id || 'Vercel team'); }

    // ---- organization settings ------------------------------------------------------------------
    function orgCard(org) {
      const host = h('div', { class: 'card', id: 'vercel' }, head(), K.loading());
      const base = '/strata/v1/orgs/' + enc(org.id) + '/vercel';
      const owner = org.role === 'owner';
      async function load() {
        let st;
        try { st = await K.cp(org.id, base); }
        catch (e) { if (e instanceof K.Halt) return; mount(host, head(), K.errorBox(e, "We couldn't load the Vercel integration")); return; }
        if (!st.configured) { host.hidden = true; return; }  // not set up on this server: nothing to show
        host.hidden = false;
        const err = h('div', { class: 'form-error' });
        const install = h('button', { class: 'btn btn-primary', type: 'button', id: 'vc-install', disabled: !owner, 'data-busy': 'Opening Vercel…' }, icon('vercel'), h('span', { text: 'Install Vercel integration' }));
        install.addEventListener('click', function () {
          K.busy(install, async function () {
            const r = await K.cp(org.id, base + ':install', { method: 'POST' });
            if (!/^https:\/\/vercel\.com\//.test(r.install_url || '')) throw new K.ApiError(500, { error: { message: 'The server returned no Vercel link' } });
            K.local.set(PENDING, JSON.stringify({ state: r.state, org: org.id, at: Date.now() }));
            location.assign(r.install_url);
            await K.sleep(5000);
          }, err);
        });
        const items = st.installations || [];
        const list = items.length ? h('ul', { class: 'vc-list' }, items.map(function (i) {
          const acts = [];
          if (owner && i.status === 'confirm') {
            acts.push(h('button', { class: 'btn btn-sm btn-primary', type: 'button', 'data-busy': 'Confirming…', onclick: function (e) {
              const b = e.currentTarget;
              K.busy(b, async function () { await K.cp(org.id, base + '/installations/' + enc(i.id) + ':confirm', { method: 'POST' }); K.toast('Vercel team connected'); load(); }, err);
            } }, icon('check'), h('span', { text: 'Confirm' })));
          }
          if (owner) {
            acts.push(h('button', { class: 'btn btn-sm btn-ghost danger-text', type: 'button', 'data-busy': 'Uninstalling…', onclick: async function (e) {
              const b = e.currentTarget;
              const ok = await K.confirmBox({ title: 'Uninstall from ' + teamName(i) + '?', danger: true, confirmText: 'Uninstall',
                message: 'Strata stops syncing every project linked through this team, and asks Vercel to remove the integration (Vercel then removes the environment variables Strata created). Variables you created yourself are not touched.' });
              if (!ok) return;
              K.busy(b, async function () {
                const r = await K.cp(org.id, base + '/installations/' + enc(i.id), { method: 'DELETE' });
                K.toast(r.warning ? r.warning : 'Vercel integration uninstalled', r.warning ? 'error' : undefined);
                load();
              }, err);
            } }, icon('x'), h('span', { text: 'Uninstall' })));
          }
          return h('li', { class: 'vc-item' },
            h('div', { class: 'grow' },
              h('div', { class: 'row wrap' }, h('strong', { class: 'wrap-any', text: teamName(i) }), badge(INST, i.status)),
              h('div', { class: 'small muted wrap-any', text: (i.scope === 'team' ? 'Team' : 'Personal account') + ' · ' + i.links + ' linked project' + (i.links === 1 ? '' : 's') + ' · installed ' + K.fmtDate(i.created_at) }),
              i.status === 'confirm' ? h('p', { class: 'small', text: 'Vercel didn\'t confirm this installation came from Strata. If ' + teamName(i) + ' is your team, confirm it.' }) : null),
            acts.length ? h('div', { class: 'row vc-acts' }, acts) : null);
        })) : h('p', { class: 'small muted', text: 'No Vercel teams connected yet.' });
        mount(host, head(), h('p', { class: 'small muted', text: INTRO }),
          owner ? null : h('p', { class: 'small', text: 'Only organization owners can install or uninstall the integration.' }),
          list, err, h('div', { class: 'row wrap' }, install),
          h('p', { class: 'small muted mt-s' }, 'Then link a Vercel project from a Strata project\'s ', h('strong', { text: 'Settings' }), '.'));
        if (location.hash === '#vercel' && !host.dataset.seen) { host.dataset.seen = '1'; host.scrollIntoView({ block: 'start' }); }
      }
      load();
      return host;
    }

    // ---- back from Vercel ------------------------------------------------------------------------
    async function callback(my) {
      K.setTitle('Vercel');
      const p = new URLSearchParams(location.search);
      const card = h('div', { class: 'auth-card' }, K.loading('Finishing with Vercel…'));
      K.authLayout(card);
      const pending = K.local.json(PENDING);
      const fromUrl = p.get('state');
      const state = fromUrl || (pending && Date.now() - pending.at < 10 * 60 * 1000 ? pending.state : null);
      const code = p.get('code'), cfg = p.get('configurationId');
      const back = h('div', { class: 'row' }, h('a', { class: 'btn btn-primary', href: pending && pending.org ? '/dashboard/org/' + enc(pending.org) + '/settings#vercel' : '/dashboard', text: 'Back to Strata' }));
      if (!code || !cfg || !state) {
        mount(card, h('h1', { text: "Vercel didn't finish" }),
          h('p', { class: 'muted', text: !state ? 'Install the integration from Strata: Organization settings, Integrations, Install Vercel integration. This link is not one Strata started.' : 'Vercel sent no installation. Start again from Strata.' }), back);
        return;
      }
      if (!K.S.token) {
        mount(card, h('h1', { text: 'Sign in to finish' }), h('p', { class: 'muted', text: 'Sign in to Strata in this browser, then install the integration again from Organization settings.' }),
          h('a', { class: 'btn btn-primary', href: '/dashboard/sign-in', text: 'Sign in' }));
        return;
      }
      const body = { state: state, state_from_redirect: !!fromUrl, code: code, configuration_id: cfg };
      if (p.get('teamId')) body.team_id = p.get('teamId');
      if (p.get('next')) body.next = p.get('next');
      history.replaceState(null, '', '/dashboard/vercel/callback');
      K.local.del(PENDING);
      try {
        const r = await K.acct('/vercel/callback', { method: 'POST', body: body });
        if (!K.alive(my)) return;
        const settings = '/dashboard/org/' + enc(r.organization_id) + '/settings#vercel';
        const done = function () {
          K.toast('Vercel connected: ' + teamName(r.installation));
          if (window.opener && r.next) { location.assign(r.next); return; }  // Vercel's popup: hand back to Vercel
          K.go(settings, true);
        };
        if (r.status === 'confirm') {
          const err = h('div', { class: 'form-error' });
          const yes = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Connecting…' }, icon('check'), h('span', { text: 'Connect ' + teamName(r.installation) }));
          yes.addEventListener('click', function () {
            K.busy(yes, async function () {
              await K.cp(r.organization_id, '/strata/v1/orgs/' + enc(r.organization_id) + '/vercel/installations/' + enc(r.installation.id) + ':confirm', { method: 'POST' });
              done();
            }, err);
          });
          mount(card, h('h1', { text: 'Connect this Vercel team?' }),
            h('p', null, 'Vercel installed the integration on ', h('strong', { text: teamName(r.installation) }), '. Connect it to your Strata organization only if you just installed it yourself.'),
            err, h('div', { class: 'row wrap' }, yes, h('a', { class: 'btn', href: settings, text: 'Not now' })));
          return;
        }
        done();
      } catch (e) {
        if (e instanceof K.Halt || !K.alive(my)) return;
        mount(card, h('h1', { text: "We couldn't finish with Vercel" }), K.errorBox(e), back);
      }
    }

    // ---- a project's links -----------------------------------------------------------------------
    const NAMES = [['strata', 'Strata names', 'NEXT_PUBLIC_STRATA_URL, NEXT_PUBLIC_STRATA_ANON_KEY, STRATA_URL, STRATA_ANON_KEY'],
      ['supabase', 'Supabase names (for supabase-js)', 'NEXT_PUBLIC_SUPABASE_URL, NEXT_PUBLIC_SUPABASE_ANON_KEY, SUPABASE_URL, SUPABASE_ANON_KEY']];
    const TARGETS = [['production', 'Production'], ['preview', 'Preview'], ['development', 'Development']];

    async function projectCard(ctx, host) {
      const path = '/strata/v1/projects/' + enc(ctx.pid) + '/vercel';
      let st;
      try { st = await K.cp(ctx.orgId, path); }
      catch (e) { if (e instanceof K.Halt) throw e; if (host.isConnected) mount(host, head(), K.errorBox(e, "We couldn't load the Vercel integration")); return; }
      if (!host.isConnected) return;
      if (!st.configured) { host.hidden = true; return; }
      host.hidden = false;
      const owner = ctx.org.role === 'owner';
      const reload = function () { projectCard(ctx, host); };
      const err = h('div', { class: 'form-error' });
      const parts = [head(), h('p', { class: 'small muted', text: 'Strata sets your project\'s URL and anon key as environment variables in the Vercel projects you link, and updates them when the keys rotate or the URL changes. Your Next.js app reads them at build and run time.' })];
      const insts = st.installations || [];
      if (!insts.length) {
        parts.push(h('div', { class: 'notice info' }, h('span', { class: 'small' }, 'Install the Vercel integration first, in ',
          h('a', { href: '/dashboard/org/' + enc(ctx.orgId) + '/settings#vercel', text: 'Organization settings' }), '.')));
      }
      if (!owner) parts.push(h('p', { class: 'small muted', text: 'Only organization owners can link or unlink Vercel projects.' }));
      const links = st.links || [];
      if (links.length) {
        parts.push(h('ul', { class: 'vc-list' }, links.map(function (l) {
          const acts = [];
          if (owner && l.status !== 'removing' && l.status !== 'removed') {
            acts.push(h('button', { class: 'btn btn-sm', type: 'button', 'data-busy': 'Syncing…', onclick: function (e) {
              const b = e.currentTarget;
              K.busy(b, async function () { await K.cp(ctx.orgId, path + '/links/' + enc(l.id) + ':sync', { method: 'POST' }); K.toast('Sync started'); await K.sleep(1500); reload(); }, err);
            } }, icon('refresh'), h('span', { text: 'Sync now' })));
          }
          if (owner && l.status !== 'removing') {
            acts.push(h('button', { class: 'btn btn-sm btn-ghost danger-text', type: 'button', 'data-busy': 'Unlinking…', onclick: async function (e) {
              const b = e.currentTarget;
              const ok = await K.confirmBox({ title: 'Unlink ' + (l.vercel_project_name || 'this project') + '?', danger: true, confirmText: 'Unlink',
                message: 'Strata removes the environment variables it created in this Vercel project (' + l.keys.join(', ') + '). Variables you set yourself stay. Redeploy on Vercel for the change to reach your app.' });
              if (!ok) return;
              K.busy(b, async function () { await K.cp(ctx.orgId, path + '/links/' + enc(l.id), { method: 'DELETE' }); K.toast('Unlinking ' + (l.vercel_project_name || '')); await K.sleep(1200); reload(); }, err);
            } }, icon('x'), h('span', { text: 'Unlink' })));
          }
          const where = l.targets.map(K.cap).join(', ') + (l.git_branch ? ' · git branch ' + l.git_branch : '') + (l.strata_branch ? ' → Strata branch ' + l.strata_branch : '');
          const name = l.vercel_url && /^https:\/\/vercel\.com\//.test(l.vercel_url)
            ? h('a', { href: l.vercel_url, target: '_blank', rel: 'noopener noreferrer', class: 'wrap-any', text: l.vercel_project_name || l.vercel_project_id })
            : h('strong', { class: 'wrap-any', text: l.vercel_project_name || l.vercel_project_id });
          return h('li', { class: 'vc-item' },
            h('div', { class: 'grow' },
              h('div', { class: 'row wrap' }, name, badge(LINK, l.status), l.service_role ? h('span', { class: 'badge warn', text: 'service_role' }) : null, l.database_url ? h('span', { class: 'badge warn', text: 'database URL' }) : null),
              h('div', { class: 'small muted wrap-any', text: (l.team_name ? l.team_name + ' · ' : '') + where + ' · ' + (l.synced_at ? 'synced ' + K.fmtAgo(l.synced_at) : 'not synced yet') }),
              l.last_error ? h('div', { class: 'small danger-text wrap-any', text: l.last_error }) : null,
              h('details', { class: 'small' }, h('summary', { text: l.keys.length + ' variables' }), h('div', { class: 'vc-keys' }, l.keys.map(function (k) { return h('code', { text: k }); }))),
              l.operation_id ? h('a', { class: 'small', href: ctx.base + '/operations', text: 'Operation ' + l.operation_id }) : null),
            acts.length ? h('div', { class: 'row vc-acts' }, acts) : null);
        })));
      } else if (insts.length) {
        parts.push(h('p', { class: 'small muted', text: 'No Vercel projects linked yet.' }));
      }
      if (insts.length) {
        const add = h('button', { class: 'btn' + (links.length ? '' : ' btn-primary'), type: 'button', id: 'vc-link', disabled: !owner }, icon('plus'), h('span', { text: 'Link Vercel project' }));
        add.addEventListener('click', function () { linkDialog(ctx, st, reload); });
        parts.push(err, h('div', { class: 'row wrap' }, add));
      }
      if (!st.public_url) parts.push(h('p', { class: 'small muted', text: 'This server has no public URL set (CP_PUBLIC_URL): the URL Vercel gets is the address you opened the dashboard at.' }));
      mount(host, parts);
      if (location.hash === '#vercel' && !host.dataset.seen) { host.dataset.seen = '1'; host.scrollIntoView({ block: 'start' }); }
    }

    function check(id, label, checked, hint) {
      const box = h('input', { type: 'checkbox', id: id, checked: !!checked });
      return { box: box, el: h('div', { class: 'field' }, h('label', { class: 'check', for: id }, box, h('span', { text: label })), hint ? h('div', { class: 'hint', text: hint }) : null) };
    }

    function linkDialog(ctx, st, reload) {
      const insts = st.installations;
      const inst = h('select', { id: 'vc-inst' }, insts.map(function (i) { return h('option', { value: i.id, text: teamName(i) }); }));
      const search = h('input', { type: 'search', id: 'vc-search', placeholder: 'Search Vercel projects', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Search Vercel projects' });
      const results = h('div', { class: 'vc-results', role: 'group', 'aria-label': 'Vercel projects' }, K.loading('Loading projects…'));
      const chosen = new Map();
      let seq = 0, timer = null;
      async function find() {
        const my = ++seq;
        mount(results, K.loading('Loading projects…'));
        try {
          const q = search.value.trim();
          const r = await K.cp(ctx.orgId, '/strata/v1/orgs/' + enc(ctx.orgId) + '/vercel/installations/' + enc(inst.value) + '/projects' + (q ? '?search=' + enc(q) : ''));
          if (my !== seq) return;
          const items = r.items || [];
          mount(results, items.length ? items.map(function (p) {
            const box = h('input', { type: 'checkbox', id: 'vp-' + p.id, checked: chosen.has(p.id) });
            box.addEventListener('change', function () { if (box.checked) chosen.set(p.id, p.name); else chosen.delete(p.id); preview(); });
            return h('label', { class: 'check vc-proj', for: 'vp-' + p.id }, box, h('span', { class: 'wrap-any', text: p.name }), p.framework ? h('span', { class: 'small muted', text: p.framework }) : null);
          }) : h('p', { class: 'small muted', text: q ? 'No project matches.' : 'This team has no projects the integration can see.' }));
        } catch (e) { if (my === seq) mount(results, K.errorBox(e)); }
      }
      search.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(find, 300); });
      inst.addEventListener('change', function () { chosen.clear(); find(); preview(); });
      const targets = TARGETS.map(function (t) { return check('vc-t-' + t[0], t[1], true); });
      const names = NAMES.map(function (n, i) { return check('vc-n-' + n[0], n[1], i === 0, n[2]); });
      const role = check('vc-sr', 'Also share the service_role key', false, 'It bypasses row-level security: only for server code. Sent as a sensitive variable (STRATA_SERVICE_ROLE_KEY, or SUPABASE_SERVICE_ROLE_KEY) to production and preview only, never with a NEXT_PUBLIC_ name. Recorded in the audit log.');
      const dburl = check('vc-db', 'Also share the database URL', false, 'A Postgres connection string with the password (STRATA_DATABASE_URL, or POSTGRES_URL): sensitive, production and preview only.');
      const branch = h('input', { type: 'text', id: 'vc-branch', maxlength: '200', autocomplete: 'off', spellcheck: 'false', placeholder: 'e.g. feature/login' });
      const sbranch = h('input', { type: 'text', id: 'vc-sbranch', maxlength: '63', autocomplete: 'off', spellcheck: 'false', placeholder: 'e.g. pr-123' });
      const prev = h('div', { class: 'vc-keys small' });
      function preview() {
        const keys = [];
        NAMES.forEach(function (n, i) {
          if (!names[i].box.checked) return;
          n[2].split(', ').forEach(function (k) { keys.push(k); });
          if (role.box.checked) keys.push(n[0] === 'strata' ? 'STRATA_SERVICE_ROLE_KEY' : 'SUPABASE_SERVICE_ROLE_KEY');
          if (dburl.box.checked) keys.push(n[0] === 'strata' ? 'STRATA_DATABASE_URL' : 'POSTGRES_URL');
        });
        if (sbranch.value.trim()) keys.push('STRATA_BRANCH');
        mount(prev, keys.length ? keys.map(function (k) { return h('code', { text: k }); }) : h('span', { class: 'muted', text: 'Choose at least one set of names.' }));
      }
      [role, dburl].concat(names).forEach(function (c) { c.box.addEventListener('change', preview); });
      sbranch.addEventListener('input', preview);
      const err = h('div', { class: 'form-error' });
      const go = h('button', { class: 'btn btn-primary', type: 'button', 'data-busy': 'Linking…' }, icon('check'), h('span', { text: 'Link' }));
      const body = h('div', { class: 'stack' },
        insts.length > 1 ? h('div', { class: 'field' }, h('label', { for: 'vc-inst', text: 'Vercel team' }), inst) : h('p', { class: 'small' }, 'Vercel team: ', h('strong', { text: teamName(insts[0]) })),
        h('div', { class: 'field' }, h('label', { for: 'vc-search', text: 'Vercel projects' }), search, results, h('div', { class: 'hint', text: 'Choose one or more. Each gets the same variables.' })),
        h('fieldset', { class: 'vc-fs' }, h('legend', { text: 'Environments' }), h('div', { class: 'row wrap' }, targets.map(function (t) { return t.el; }))),
        h('fieldset', { class: 'vc-fs' }, h('legend', { text: 'Variable names' }), names.map(function (n) { return n.el; })),
        h('fieldset', { class: 'vc-fs' }, h('legend', { text: 'Secrets (optional)' }), role.el, dburl.el),
        h('details', null, h('summary', { text: 'Preview deployments of one git branch' }),
          h('div', { class: 'form-grid mt-s' },
            h('div', { class: 'field' }, h('label', { for: 'vc-branch', text: 'Git branch' }), branch, h('div', { class: 'hint', text: 'Only that branch\'s preview deployments get these variables.' })),
            h('div', { class: 'field' }, h('label', { for: 'vc-sbranch', text: 'Strata branch (optional)' }), sbranch, h('div', { class: 'hint', text: 'Sets STRATA_BRANCH, and the database URL is that branch\'s.' })))),
        h('div', { class: 'field' }, h('div', { class: 'label', text: 'Variables Strata will set' }), prev),
        err);
      const m = K.modal({ title: 'Link Vercel project', body: body, wide: true, foot: [h('button', { class: 'btn', type: 'button', text: 'Cancel', onclick: function () { m.close(); } }), go] });
      go.addEventListener('click', function () {
        const pick = Array.from(chosen.keys());
        if (!pick.length) { mount(err, K.errorBox({ message: 'Choose at least one Vercel project' })); return; }
        const tg = TARGETS.filter(function (t, i) { return targets[i].box.checked; }).map(function (t) { return t[0]; });
        const nm = NAMES.filter(function (n, i) { return names[i].box.checked; }).map(function (n) { return n[0]; });
        if (!tg.length && !branch.value.trim()) { mount(err, K.errorBox({ message: 'Choose at least one environment' })); return; }
        if (!nm.length) { mount(err, K.errorBox({ message: 'Choose at least one set of names' })); return; }
        K.busy(go, async function () {
          const r = await K.cp(ctx.orgId, '/strata/v1/projects/' + enc(ctx.pid) + '/vercel/links', { method: 'POST', body: {
            installation_id: inst.value, projects: pick.map(function (id) { return { id: id }; }), targets: tg.length ? tg : ['preview'], names: nm,
            service_role: role.box.checked, database_url: dburl.box.checked, git_branch: branch.value.trim() || null, strata_branch: sbranch.value.trim() || null } });
          m.close();
          K.toast((r.links || []).length + ' Vercel project' + ((r.links || []).length === 1 ? '' : 's') + ' linked: syncing');
          await K.sleep(1500);
          reload();
        }, err);
      });
      preview();
      find();
    }

    return { orgCard: orgCard, projectCard: projectCard, callback: callback };
  };
})();
