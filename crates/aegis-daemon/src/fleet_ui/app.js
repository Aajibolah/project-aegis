"use strict";
// Everything from the server is put on the page with textContent, never as
// HTML, because alert text comes from machines.
const $ = (id) => document.getElementById(id);
const KEY = "aegis-fleet-token";
const ONLINE = 180;       // seconds: checks in once a minute
const QUIET = 900;
let token = sessionStorage.getItem(KEY) || "";
let machines = [];
let notices = [];
let timer = null;

function headers() { return token ? { Authorization: "Bearer " + token } : {}; }

async function api(path, options) {
  // The extra header is what lets a signed-in browser change anything.
  const r = await fetch(path, { ...(options || {}), headers: { "X-Aegis-Fleet": "1", ...headers(), ...((options && options.headers) || {}) } });
  if (r.status === 401) throw Object.assign(new Error("Sign in"), { auth: true });
  return r;
}

function ago(secs) {
  const s = Math.max(0, Math.floor(Date.now() / 1000) - secs);
  if (s < 90) return "just now";
  if (s < 5400) return Math.round(s / 60) + " min ago";
  if (s < 172800) return Math.round(s / 3600) + " h ago";
  return Math.round(s / 86400) + " days ago";
}

function cell(row, text, cls) {
  const td = document.createElement("td");
  if (cls) td.className = cls;
  td.textContent = text;
  row.appendChild(td);
  return td;
}

function pill(text, kind) {
  const s = document.createElement("span");
  s.className = "pill " + kind;
  s.textContent = text;
  return s;
}

const TIERS = ["info", "alert", "network block", "suspend"];
const TIER_KIND = ["good", "warn", "bad", "bad"];

function renderMachines() {
  const body = $("machines");
  body.replaceChildren();
  const now = Math.floor(Date.now() / 1000);
  let online = 0, quiet = 0;
  for (const m of machines) {
    const age = now - m.last_seen;
    const state = age <= ONLINE ? ["online", "good"] : age <= QUIET ? ["slow", "warn"] : ["quiet", "bad"];
    if (state[1] === "good") online++;
    if (state[1] === "bad") quiet++;
    const tr = document.createElement("tr");
    cell(tr, m.name);
    cell(tr, "").appendChild(pill(state[0], state[1]));
    cell(tr, ago(m.last_seen));
    cell(tr, m.version);
    cell(tr, m.policy_version ? "v" + m.policy_version : "none");
    cell(tr, String(m.notices));
    body.appendChild(tr);
  }
  $("n-machines").textContent = machines.length;
  $("n-online").textContent = online;
  $("n-quiet").textContent = quiet;
  $("no-machines").hidden = machines.length > 0;
  const sel = $("f-machine");
  const keep = sel.value;
  sel.replaceChildren(new Option("all", ""));
  for (const m of machines) sel.appendChild(new Option(m.name, m.name));
  sel.value = keep;
}

function renderNotices() {
  const machine = $("f-machine").value;
  const tier = Number($("f-tier").value);
  const text = $("f-text").value.trim().toLowerCase();
  const body = $("notices");
  body.replaceChildren();
  let shown = 0;
  const day = Math.floor(Date.now() / 1000) - 86400;
  $("n-alerts").textContent = notices.filter((n) => n.notice.tier >= 1 && n.received_at >= day).length;
  for (const n of notices) {
    const x = n.notice;
    if (machine && n.machine !== machine) continue;
    if (x.tier < tier) continue;
    if (text && !(x.binary + " " + x.summary + " " + x.kind).toLowerCase().includes(text)) continue;
    if (++shown > 200) break;
    const tr = document.createElement("tr");
    const when = cell(tr, ago(n.received_at));
    when.title = new Date(n.received_at * 1000).toLocaleString();
    cell(tr, n.machine);
    cell(tr, "").appendChild(pill(TIERS[x.tier] || "level " + x.tier, TIER_KIND[x.tier] || "bad"));
    cell(tr, x.kind);
    cell(tr, x.binary, "wrap");
    cell(tr, x.summary, "wrap");
    body.appendChild(tr);
  }
  $("no-notices").hidden = shown > 0;
}

async function renderPolicy(role) {
  const p = $("policy");
  try {
    const r = await api("/fleet/policy");
    if (r.status === 404) {
      p.textContent = "No policy has been published. Machines run their own rules.";
    } else {
      const doc = await r.json();
      const body = JSON.parse(doc.payload);
      p.textContent = "Version " + body.version + " is published (issued " + new Date(body.issued_at * 1000).toLocaleString() + "). Each machine checks the signature itself; this page only reads the version.";
    }
  } catch (e) {
    p.textContent = "Could not read the policy.";
  }
  $("publish").hidden = role !== "admin";
}

async function refresh() {
  $("error").textContent = "";
  try {
    const [m, n] = await Promise.all([api("/fleet/machines"), api("/fleet/notices")]);
    if (m.status === 403 || n.status === 403) throw new Error("This token cannot read the fleet. Use a viewer or admin token.");
    machines = await m.json();
    notices = await n.json();
    $("login").hidden = true;
    $("app").hidden = false;
    $("signout").hidden = false;
    renderMachines();
    renderNotices();
  } catch (e) {
    if (e.auth) return showLogin(token ? "That token was not accepted." : "");
    $("error").textContent = e.message;
  }
}

async function offerSso() {
  try {
    const r = await fetch("/auth/status");
    $("sso").hidden = !(r.ok && (await r.json()).oidc);
  } catch (e) {
    $("sso").hidden = true;
  }
}

function showLogin(message) {
  clearInterval(timer);
  token = "";
  offerSso();
  sessionStorage.removeItem(KEY);
  $("app").hidden = true;
  $("login").hidden = false;
  $("signout").hidden = true;
  $("login-error").textContent = message || "";
}

async function start() {
  await refresh();
  if (!$("app").hidden) {
    const me = await whoami();
    $("who").textContent = me.name ? me.name + " (" + me.role + ")" : "";
    await renderPolicy(me.role);
    clearInterval(timer);
    timer = setInterval(refresh, 15000);
  }
}

// Who the server says we are, for the header line and for showing the
// publish box only to admins.
async function whoami() {
  try {
    const r = await api("/fleet/whoami");
    return r.ok ? await r.json() : { name: "", role: "viewer" };
  } catch (e) {
    return { name: "", role: "viewer" };
  }
}

$("login-form").addEventListener("submit", (e) => {
  e.preventDefault();
  token = $("token").value.trim();
  $("token").value = "";
  sessionStorage.setItem(KEY, token);
  start();
});
$("signout").addEventListener("click", async () => {
  // Ends a single sign-on session too; a token sign-in has nothing to end.
  try { await api("/auth/logout", { method: "POST" }); } catch (e) { /* not signed in that way */ }
  showLogin("");
});
for (const id of ["f-machine", "f-tier"]) $(id).addEventListener("change", renderNotices);
$("f-text").addEventListener("input", renderNotices);
$("policy-send").addEventListener("click", async () => {
  const msg = $("policy-msg");
  const file = $("policy-file").files[0];
  if (!file) { msg.textContent = "Choose a policy.json first."; return; }
  const r = await api("/fleet/policy", { method: "PUT", headers: { "Content-Type": "application/json" }, body: await file.text() });
  const out = await r.json().catch(() => ({}));
  msg.textContent = r.ok ? "Published version " + out.version + "." : (out.error || "Refused.");
  if (r.ok) renderPolicy("admin");
});

start();
