const $ = (id) => document.getElementById(id);
let token = sessionStorage.getItem("cp-token") || "";
let me = null, current = null, tab = "projects", timer = null, busy = false, errUntil = 0;
let openDrill = null, runningDrill = null, drillJson = false;  // shown in detail; being run; raw details open

// crypto.randomUUID exists only on https and localhost pages; the console is also opened over plain
// http (a staging demo at an instance's address), where getRandomValues still works.
function newKey() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map(x => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
function showErr(msg) { $("err").textContent = msg; errUntil = Date.now() + 15000; }

async function api(method, path, body) {
  const headers = {"Authorization": "Bearer " + token, "X-Client": "console"};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") headers["Idempotency-Key"] = newKey();
  const r = await fetch(path, {method, headers, body: body === undefined ? undefined : JSON.stringify(body)});
  const data = (r.headers.get("content-type") || "").includes("json") ? await r.json() : null;
  if (!r.ok) {
    const e = (data && data.error) || {};
    const err = new Error(`${e.message || r.status}${e.next_step ? "\nNext step: " + e.next_step : ""}`);
    err.status = r.status; err.code = e.code;
    throw err;
  }
  return data;
}
const text = (v) => (v === null || v === undefined) ? "" : String(v);
const el = (tag, props = {}, ...kids) => { const e = document.createElement(tag); Object.assign(e, props);
  kids.forEach(k => e.append(k instanceof Node ? k : text(k))); return e; };
const badge = (s) => el("span", {className: "badge s-" + text(s)}, text(s));
function cell(tr, v, cls) { const td = el("td", cls ? {className: cls} : {}); td.append(v instanceof Node ? v : text(v)); tr.appendChild(td); return td; }
const ago = (iso) => { if (!iso) return ""; const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  return s < 60 ? `${Math.round(s)}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`; };
const bytes = (n) => n == null ? "" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
const money = (n) => `$${Number(n || 0).toFixed(2)}`;
function usageRows(tbody, u) {
  const rows = (u.lines || []).map(l => { const tr = el("tr"); cell(tr, `${l.service} ${l.unit}`, "small");
    cell(tr, Number(l.quantity).toLocaleString(undefined, {maximumFractionDigits: 1}), "mono"); cell(tr, money(l.amount), "mono"); return tr; });
  const total = el("tr"); cell(total, "total", "muted"); cell(total, ""); cell(total, money(u.total), "mono");
  tbody.replaceChildren(...rows, total);
}

// ---- sign-in and tabs
async function load() {
  $("err").textContent = "";
  me = await api("GET", "/v1/whoami");
  $("who").textContent = me.kind === "platform" ? "platform operator" : `${me.kind} ${me.principal_id}`;
  $("signin").hidden = true; $("app").hidden = false; $("signout").hidden = false;
  $("tabs").hidden = false; $("livebox").hidden = false;
  const h = await (await fetch("/healthz")).json();
  $("region").textContent = `${h.region} · ${h.role}`; $("region").hidden = false;
  document.querySelector('[data-tab="platform"]').hidden = me.kind !== "platform";
  document.querySelector('[data-tab="tenant"]').hidden = !me.tenant_id;
  document.querySelector('[data-tab="projects"]').hidden = me.kind === "platform";
  if (me.kind === "platform") { schedule(); show("platform"); return; }
  const ws = await api("GET", "/v1/workspaces");
  $("workspace").replaceChildren(...ws.items.map(w => el("option", {value: w.id}, w.name)));
  const tpl = await api("GET", "/v1/templates");
  const latest = {};
  tpl.items.forEach(t => latest[t.name] = t);
  $("template").replaceChildren($("template").options[0],
    ...Object.values(latest).map(t => el("option", {value: t.name}, `${t.name} v${t.version}`)));
  await projects();
  schedule();
}
function show(name) {
  tab = name;
  document.querySelectorAll("#tabs button").forEach(b => b.classList.toggle("on", b.dataset.tab === name));
  ["projects", "tenant", "platform"].forEach(t => $("view-" + t).hidden = t !== name);
  refresh();
}
function schedule() { clearInterval(timer); timer = setInterval(() => { if ($("live").checked) refresh(); }, 3000); }
async function refresh() {
  if (busy) return; busy = true;
  try {
    if (tab === "projects") { await projects(); if (current) await detail(current, true); }
    else if (tab === "tenant") await tenantView();
    else if (tab === "platform") await platformView();
    if (Date.now() > errUntil) $("err").textContent = "";  // an action's error stays readable
  } catch (e) { $("err").textContent = e.message; } finally { busy = false; }
}

// ---- recovery drills: the latest run of one scenario, measured against its targets
const label = (k) => k.replace(/_s$/, " (s)").replace(/_/g, " ");
const shown = (v) => v === null || v === undefined ? "" : typeof v === "number" ? (Number.isInteger(v) ? String(v) : v.toFixed(3))
  : typeof v === "object" ? JSON.stringify(v) : String(v);
function drillDetail(name, runs) {
  const box = el("div", {className: "drill"});
  const r = runs[0];
  if (!r) { box.append(el("p", {className: "muted small"}, "No run recorded yet: click its Run button.")); return box; }
  box.append(el("p", {className: "small"}, el("strong", {className: r.passed ? "s-ready" : "s-failed"}, r.passed ? "passed" : "FAILED"),
    ` · ran ${ago(r.started_at)} · took ${Number(r.duration_s).toFixed(2)} s · in a sandbox built from this release`));
  const keys = [...new Set([...Object.keys(r.measured || {}), ...Object.keys(r.targets || {})])];
  if (keys.length) {
    const body = el("tbody", {}, el("tr", {}, el("td", {className: "muted small"}, "measure"),
      el("td", {className: "muted small"}, "measured"), el("td", {className: "muted small"}, "target")));
    keys.forEach(k => { const tr = el("tr"); cell(tr, label(k), "small"); cell(tr, shown((r.measured || {})[k]), "mono");
      cell(tr, shown((r.targets || {})[k]), "mono muted"); body.append(tr); });
    box.append(el("table", {}, body));
  }
  if (runs.length > 1)
    box.append(el("p", {className: "muted small"}, "earlier runs: " + runs.slice(1, 6).map(x =>
      `${ago(x.started_at)} ${x.passed ? "pass" : "FAIL"} (${Number(x.duration_s).toFixed(2)} s)`).join(" · ")));
  if (r.details && Object.keys(r.details).length) {
    const d = el("details"); d.open = drillJson; d.ontoggle = () => { drillJson = d.open; };
    d.append(el("summary", {className: "small muted"}, "details"),
      el("pre", {className: "mono"}, JSON.stringify(r.details, null, 2)));
    box.append(d);
  }
  return box;
}

// ---- projects
// The API returns projects a page at a time (100); "Show more" fetches the next page.
function projectRow(p) {
  const tr = el("tr"); tr.dataset.id = p.id;
  cell(tr, p.name); cell(tr, p.region); cell(tr, p.plan); cell(tr, p.template ? p.template.name : "", "muted");
  cell(tr, badge(p.state));
  cell(tr, el("button", {className: "ghost", onclick: guard(() => detail(p.id))}, "Open"));
  return tr;
}
function moreRow(cursor) {
  const tr = el("tr"); tr.id = "projectsmore";
  const td = el("td"); td.colSpan = 6;
  td.append(el("button", {className: "ghost", onclick: guard(async () => {
    const ps = await api("GET", "/v1/projects?cursor=" + encodeURIComponent(cursor));
    tr.replaceWith(...ps.items.map(projectRow), ...(ps.next_cursor ? [moreRow(ps.next_cursor)] : []));
  })}, "Show more"));
  tr.append(td);
  return tr;
}
async function projects() {
  const ps = await api("GET", "/v1/projects");
  $("noprojects").hidden = ps.items.length > 0;
  $("projects").replaceChildren(...ps.items.map(projectRow), ...(ps.next_cursor ? [moreRow(ps.next_cursor)] : []));
}
async function detail(pid, quiet) {
  if (current !== pid) { $("conn").hidden = true; }
  current = pid;
  const [p, rs, envs, usage, backups, ops, logs, series] = await Promise.all([
    api("GET", `/v1/projects/${pid}`), api("GET", `/v1/projects/${pid}/resources`),
    api("GET", `/v1/projects/${pid}/environments`), api("GET", `/v1/projects/${pid}/usage`),
    api("GET", `/v1/projects/${pid}/backups`), api("GET", `/v1/projects/${pid}/operations?limit=8`),
    api("GET", `/v1/projects/${pid}/logs?limit=60`),
    api("GET", `/v1/projects/${pid}/metrics/series`).catch(() => ({points: []}))]);
  $("detail").hidden = false;
  $("dtitle").textContent = p.name;
  $("dstate").className = "badge s-" + p.state; $("dstate").textContent = p.state;
  $("dmeta").textContent = `${p.id} · ${p.region} · ${p.plan} · ${p.isolation}`;
  $("dcommit").textContent = p.availability_commitment || "";
  // environments
  $("envs").replaceChildren(...envs.items.map(e => el("div", {style: "margin-bottom:8px"},
    el("div", {className: "row"}, el("strong", {}, e.name), badge(e.state), el("span", {className: "muted small"}, e.tier)),
    el("div", {className: "mono muted"}, e.endpoint || ""))));
  // resources
  $("resources").replaceChildren(...rs.items.map(r => {
    const tr = el("tr");
    cell(tr, r.kind); cell(tr, r.name); cell(tr, r.service, "muted"); cell(tr, badge(r.state));
    cell(tr, r.outputs.host || "", "mono muted");
    const actions = cell(tr, "");
    if (r.kind === "endpoint") {
      actions.append(el("button", {className: "ghost", onclick: guard(() => reveal(pid, r.id))}, "Connect"), " ");
      if (["ready", "running", "available"].includes(r.state))
        actions.append(el("button", {className: "ghost", onclick: guard(() => act(pid, r.id, "suspend"))}, "Suspend"));
      else if (r.state === "suspended")
        actions.append(el("button", {className: "ghost", onclick: guard(() => act(pid, r.id, "resume"))}, "Resume"));
    }
    return tr;
  }));
  usageRows($("usage"), usage);
  // backups
  $("backups").replaceChildren(...backups.items.slice(0, 8).map(b => { const tr = el("tr");
    cell(tr, ago(b.created_at), "small"); cell(tr, b.kind, "muted small"); cell(tr, bytes(b.size_bytes), "mono");
    cell(tr, b.encrypted ? "encrypted" : "", "muted small"); cell(tr, badge(b.state)); return tr; }));
  if (!backups.items.length) $("backups").replaceChildren(el("tr", {}, el("td", {className: "muted"}, "No backups yet.")));
  // operations
  $("ops").replaceChildren(...ops.items.map(o => { const tr = el("tr");
    cell(tr, ago(o.created_at), "small"); cell(tr, o.type, "mono");
    cell(tr, el("div", {className: "steps"}, ...o.steps.map(s => el("span", {className: "s-" + s.state}, s.name))));
    cell(tr, badge(o.state)); return tr; }));
  // logs (the console's own polling would fill them, so reads are hidden unless asked for)
  const showReads = $("showreads").checked;
  const items = logs.items.filter(e => showReads || !(e.attrs && e.attrs.method === "GET")).slice(0, 25);
  $("logs").replaceChildren(...items.map(e => { const tr = el("tr");
    cell(tr, e.at.slice(11, 19), "mono small"); cell(tr, badge(e.level)); cell(tr, e.service, "muted small");
    cell(tr, e.message, "small"); return tr; }));
  spark(series.points || []);
}
function spark(points) {
  const box = $("spark");
  if (!points.length) { box.replaceChildren(el("p", {className: "muted small"}, "No requests yet.")); return; }
  const ns = "http://www.w3.org/2000/svg", W = 300, H = 60;
  const ys = points.map(p => p.p95_ms || 0), max = Math.max(...ys, 1);
  const x = (i) => points.length === 1 ? W / 2 : (i / (points.length - 1)) * (W - 4) + 2;
  const svg = document.createElementNS(ns, "svg"); svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.setAttribute("class", "spark");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", ys.map((y, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${(H - 14 - (y / max) * (H - 20)).toFixed(1)}`).join(" "));
  svg.append(path);
  const last = points[points.length - 1];
  const label = document.createElementNS(ns, "text"); label.setAttribute("x", 2); label.setAttribute("y", H - 2);
  label.textContent = `p95 ${last.p95_ms ?? "–"} ms · p99 ${last.p99_ms ?? "–"} ms · ${last.count} req/min · ${last.errors} errors`;
  svg.append(label);
  box.replaceChildren(svg);
}
async function reveal(pid, rid) {
  const c = await api("POST", `/v1/projects/${pid}/resources/${rid}/credentials:reveal`);
  $("connstr").textContent = c.connection_uri ? `psql "${c.connection_uri}"` : `user ${c.user} · password ${c.password}`;
  $("conn").hidden = false;
}
async function act(pid, rid, action) {
  const out = await api("POST", `/v1/projects/${pid}/resources/${rid}:${action}`);
  $("op").textContent = `${action}: operation ${out.operation.id} ${out.operation.state}`;
  await detail(pid, true);
}
async function backupNow() {
  const branch = (await api("GET", `/v1/projects/${current}/resources`)).items.find(r => r.kind === "branch" && r.name === "main");
  if (!branch) throw new Error("this project has no main branch");
  await api("POST", `/v1/projects/${current}/backups`, {resource_id: branch.id});
  await detail(current, true);
}
async function create() {
  const body = {workspace_id: $("workspace").value, name: $("pname").value.trim()};
  if ($("template").value) body.template = $("template").value;
  const out = await api("POST", "/v1/projects", body);
  const id = out.operation.id;
  for (;;) {
    const op = await api("GET", `/v1/operations/${id}`);
    $("op").textContent = `Operation ${id}: ${op.state} (${op.progress}%)` +
      (op.failure ? ` — ${op.failure.reason}. ${op.failure.next_step || ""}` : "");
    $("op").className = "small s-" + op.state + " state-" + op.state;
    if (["succeeded", "failed", "cancelled"].includes(op.state)) break;
    await new Promise(r => setTimeout(r, 500));
  }
  await projects();
}

// ---- tenant
async function tenantView() {
  const t = await api("GET", `/v1/tenants/${me.tenant_id}`);
  const kv = [["Name", t.name], ["Slug", t.slug], ["Plan", t.effective_plan], ["Home region", t.home_region],
              ["State", badge(t.state)], ["Verified", t.verified ? "yes" : "no — restricted egress until verified"],
              ["Commitment", t.availability_commitment]];
  $("tinfo").replaceChildren(...kv.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
  try {
    const k = await api("GET", `/v1/tenants/${me.tenant_id}/keys`);
    $("tkey").className = "";
    $("tkey").replaceChildren(
      el("div", {className: "row"}, el("span", {className: "big s-" + k.state}, k.state), el("span", {className: "mono muted"}, k.key_name)),
      el("div", {className: "muted small"}, `${k.provider} at ${k.address} · checked every ${k.published.check_interval_s}s · last ok ${ago(k.last_ok_at)}`),
      el("div", {className: "small", style: "margin-top:6px"}, k.state_reason || ""),
      el("table", {}, el("tbody", {}, ...k.history.slice(-6).reverse().map(h => { const tr = el("tr");
        cell(tr, ago(h.at), "small"); cell(tr, h.event, "small"); return tr; }))));
  } catch (e) { if (e.status !== 404 && e.status !== 403) throw e; }
  usageRows($("tusage"), await api("GET", `/v1/tenants/${me.tenant_id}/usage`));
  const audit = await api("GET", `/v1/tenants/${me.tenant_id}/audit?limit=500`);
  $("audit").replaceChildren(...audit.items.slice(-25).reverse().map(a => { const tr = el("tr");
    cell(tr, ago(a.created_at), "small"); cell(tr, a.action, "mono");
    cell(tr, [a.requester_id, a.actor_id ? `via agent ${a.actor_id}` : ""].filter(Boolean).join(" "), "small muted");
    cell(tr, a.decision, "small"); cell(tr, a.result, "small"); return tr; }));
}

// ---- platform (operators)
async function platformView() {
  const [av, rec, ts] = await Promise.all([api("GET", "/v1/platform/availability"),
    api("GET", "/v1/platform/recovery-tests"),
    // Active tenants, newest first; offboarded ones (a canary's, earlier demo tours') on request.
    api("GET", $("showgone").checked ? "/v1/tenants?newest=true&limit=200" : "/v1/tenants?active=true&newest=true&limit=500")]);
  $("avail").replaceChildren(...Object.entries(av.classes).map(([cls, v]) => el("div", {style: "margin-bottom:10px"},
    el("div", {className: "row"}, el("span", {className: "big " + (v.met ? "s-ready" : "s-failed")}, `${(v.availability * 100).toFixed(3)}%`),
      el("span", {className: "muted"}, `${cls} · target ${(v.target * 100).toFixed(1)}%`)),
    el("div", {className: "muted small"}, `${v.requests} requests · error budget ${v.error_budget_remaining_minutes.toFixed(0)} of ${v.error_budget_minutes.toFixed(0)} min left`))),
    el("p", {className: "muted small"}, av.note || ""));
  const sc = rec.record.scenarios;
  // Each drill opens to show its latest run: what it measured against its targets, and its history.
  const rows = [];
  Object.entries(sc).forEach(([name, s]) => {
    const tr = el("tr", {className: "click", title: "Show what this drill measured"});
    tr.dataset.drill = name;
    tr.onclick = () => { openDrill = openDrill === name ? null : name; platformView(); };
    cell(tr, (openDrill === name ? "▾ " : "▸ ") + name, "mono");
    cell(tr, runningDrill === name ? "running…" : s.last_pass ? `passed ${ago(s.last_pass)}` : "not run", "small");
    cell(tr, badge(runningDrill === name ? "running" : s.current ? "pass" : "pending"));
    rows.push(tr);
    if (openDrill === name) {
      const detail = el("tr"), td = el("td", {colSpan: 3});
      td.append(drillDetail(name, rec.items.filter(r => r.scenario === name)));
      detail.append(td); rows.push(detail);
    }
  });
  $("drills").replaceChildren(el("table", {}, el("tbody", {}, ...rows)),
    el("p", {className: "small " + (rec.record.launch_ready ? "s-ready" : "muted")},
      rec.record.launch_ready ? "Launch ready: every drill current." : "Launch readiness needs every drill current."),
    el("p", {className: "muted small"}, "Click a drill to see what it measured."));
  if (!$("drillbtns").children.length)
    $("drillbtns").replaceChildren(...Object.keys(sc).map(name => {
      const b = el("button", {className: "ghost"}, `Run ${name}`);
      b.onclick = guard(async () => {
        document.querySelectorAll("#drillbtns button").forEach(x => x.disabled = true);
        runningDrill = name; openDrill = name; b.textContent = `Running ${name}…`;
        await platformView();
        try { await api("POST", "/v1/platform/drills", {scenario: name}); }
        finally {
          runningDrill = null; b.textContent = `Run ${name}`;
          document.querySelectorAll("#drillbtns button").forEach(x => x.disabled = false);
          await platformView();
        }
      });
      return b;
    }));
  if (ts.counts) $("tcount").textContent = `${ts.counts.active} active · ${ts.counts.offboarded} offboarded`;
  if (!ts.items.length) $("tenants").replaceChildren(el("tr", {}, el("td", {colSpan: 6, className: "muted"}, "No active tenants.")));
  else $("tenants").replaceChildren(...ts.items.map(t => { const tr = el("tr");
    cell(tr, t.name); cell(tr, t.slug, "mono muted"); cell(tr, t.effective_plan); cell(tr, t.home_region); cell(tr, t.verified ? "yes" : "no", "small");
    cell(tr, badge(t.state)); return tr; }));
}

const guard = (f) => async () => { try { await f(); } catch (e) { showErr(e.message); } };
$("go").onclick = async () => {
  token = $("token").value.trim();
  try { await load(); sessionStorage.setItem("cp-token", token); }
  catch (e) {
    sessionStorage.removeItem("cp-token");
    showErr(e.status === 401
      ? "This token isn't valid (any more). A demo tour's tokens stop working when the next tour starts: use the latest one."
      : e.message);
  }
};
$("token").addEventListener("keydown", (e) => { if (e.key === "Enter") $("go").click(); });
$("create").onclick = guard(create);
$("backup").onclick = guard(backupNow);
$("copy").onclick = () => navigator.clipboard && navigator.clipboard.writeText($("connstr").textContent.replace(/^psql "|"$/g, ""));
$("showgone").onchange = () => tab === "platform" && refresh();
$("showreads").onchange = () => current && guard(() => detail(current, true))();
document.querySelectorAll("#tabs button").forEach(b => b.onclick = () => show(b.dataset.tab));
$("signout").onclick = () => { sessionStorage.removeItem("cp-token"); location.reload(); };
if (token) guard(load)();
