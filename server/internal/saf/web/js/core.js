/* SENTINEL-AGENTIC-FIM — console core. © Optimium Nexus LLC. */
"use strict";
const SAF = (window.SAF = { pages: {}, state: { me: null, brand: null, openAlerts: 0, live: false, hosts: [] }, listeners: new Set() });

/* ---------- helpers ---------- */
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => Array.from(el.querySelectorAll(s));
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
SAF.esc = esc;
const fmtN = (n) => new Intl.NumberFormat("fr-FR").format(n || 0);
const pad = (n) => String(n).padStart(2, "0");
function fmtDate(s, withSec) {
  if (!s || s.startsWith("0001")) return "—";
  const d = new Date(s);
  return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}${withSec ? ":" + pad(d.getSeconds()) : ""}`;
}
function ago(s) {
  if (!s || s.startsWith("0001")) return "jamais";
  const sec = Math.max(0, (Date.now() - new Date(s).getTime()) / 1000);
  if (sec < 60) return `il y a ${Math.floor(sec)} s`;
  if (sec < 3600) return `il y a ${Math.floor(sec / 60)} min`;
  if (sec < 86400) return `il y a ${Math.floor(sec / 3600)} h`;
  return `il y a ${Math.floor(sec / 86400)} j`;
}
function fmtMin(m) {
  if (!m) return "—";
  if (m < 60) return `${Math.round(m)} min`;
  return `${(m / 60).toFixed(1)} h`;
}
Object.assign(SAF, { $, $$, fmtN, fmtDate, ago, fmtMin });

const SEV_FR = { critical: "Critique", high: "Élevée", medium: "Moyenne", low: "Faible" };
const ST_FR = { new: "Nouvelle", acknowledged: "Prise en charge", investigating: "En investigation", resolved: "Résolue", false_positive: "Faux positif", authorized: "Autorisée" };
const ACT_FR = { created: "Création", modified: "Modification", deleted: "Suppression", attributes: "Attributs", moved: "Déplacement", read: "Lecture", truncated: "Troncature" };
const VERDICT_FR = { malicious: "Malveillance probable", suspicious: "Suspect", needs_review: "À qualifier", likely_benign: "Probablement légitime" };
const ROLE_FR = { admin: "Administrateur", analyst: "Analyste SOC", auditor: "Auditeur" };
const SRC_FR = { osquery: "Inventaire", ntfs: "Journal NTFS", audit: "Audit noyau", ebpf: "eBPF temps réel", registry: "Registre", baseline: "Référence" };
Object.assign(SAF, { SEV_FR, ST_FR, ACT_FR, VERDICT_FR, ROLE_FR, SRC_FR });

SAF.sev = (s) => `<span class="sev ${esc(s)}">${esc(SEV_FR[s] || s)}</span>`;
SAF.st = (s) => `<span class="st ${esc(s)}">${esc(ST_FR[s] || s)}</span>`;
SAF.act = (a) => `<span class="act ${esc(a)}">${esc(ACT_FR[a] || a)}</span>`;
SAF.riskColor = (r) => (r >= 80 ? "var(--crit)" : r >= 60 ? "var(--hi)" : r >= 40 ? "var(--warn)" : "var(--low)");
SAF.risk = (r) => `<span class="row" style="gap:8px;flex-wrap:nowrap"><span class="riskbar"><i style="width:${Math.max(4, r)}%;background:${SAF.riskColor(r)};box-shadow:0 0 8px ${SAF.riskColor(r)}"></i></span><b class="mono">${r}</b></span>`;
SAF.mitre = (l) => (l || []).map((m) => `<a class="chip mitre" href="https://attack.mitre.org/techniques/${esc(m.replace(".", "/"))}/" target="_blank" rel="noopener noreferrer">${esc(m)}</a>`).join(" ");
SAF.src = (s) => (s || "").split("+").map((x) => `<span class="chip">${esc(SRC_FR[x] || x)}</span>`).join(" ");

/* ---------- icons (inline, no external assets) ---------- */
const I = (p, vb = "0 0 24 24") => `<svg viewBox="${vb}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;
SAF.icon = {
  dash: I('<path d="M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z"/>'),
  alert: I('<path d="M12 9v4m0 4h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>'),
  events: I('<path d="M4 6h16M4 12h16M4 18h10"/>'),
  hosts: I('<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>'),
  profile: I('<path d="M4 4h6l2 2h8v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z"/><path d="M9 13l2 2 4-4"/>'),
  rules: I('<path d="M4 7h10M4 12h16M4 17h7"/><circle cx="18" cy="7" r="2"/><circle cx="14" cy="17" r="2"/>'),
  change: I('<path d="M17 3l4 4-4 4"/><path d="M21 7H9a5 5 0 0 0 0 10h1"/><path d="M7 21l-4-4 4-4"/><path d="M3 17h12a5 5 0 0 0 0-10h-1" opacity=".0"/>'),
  baseline: I('<path d="M12 2l8 4v6c0 5-3.4 8.6-8 10-4.6-1.4-8-5-8-10V6z"/><path d="M9 12l2 2 4-4"/>'),
  query: I('<path d="M4 17l6-6-6-6M12 19h8"/>'),
  report: I('<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>'),
  audit: I('<path d="M9 12l2 2 4-4"/><path d="M5 7h14M5 7v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7M9 3h6"/>'),
  deploy: I('<path d="M12 3v12m0 0l-4-4m4 4l4-4"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/>'),
  settings: I('<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>'),
  users: I('<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8"/>'),
  search: I('<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>'),
  close: I('<path d="M18 6L6 18M6 6l12 12"/>'),
  menu: I('<path d="M3 6h18M3 12h18M3 18h18"/>'),
  logout: I('<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>'),
  copy: I('<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>'),
  bolt: I('<path d="M13 2L3 14h9l-1 8 10-12h-9z"/>'),
  brain: I('<path d="M9.5 2A2.5 2.5 0 0 0 7 4.5v.3A3 3 0 0 0 4.5 8 3 3 0 0 0 3 10.6a3 3 0 0 0 1.4 4.6A3 3 0 0 0 7 19.5 2.5 2.5 0 0 0 9.5 22h0a2.5 2.5 0 0 0 2.5-2.5v-15A2.5 2.5 0 0 0 9.5 2zM14.5 2A2.5 2.5 0 0 1 17 4.5v.3A3 3 0 0 1 19.5 8a3 3 0 0 1 1.5 2.6 3 3 0 0 1-1.4 4.6 3 3 0 0 1-2.6 4.3 2.5 2.5 0 0 1-2.5 2.5h0a2.5 2.5 0 0 1-2.5-2.5"/>'),
  eye: I('<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8S1 12 1 12z"/><circle cx="12" cy="12" r="3"/>'),
  plus: I('<path d="M12 5v14M5 12h14"/>'),
  trash: I('<path d="M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2m3 0v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/>'),
  edit: I('<path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>'),
  check: I('<path d="M20 6L9 17l-5-5"/>'),
  download: I('<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/>'),
  play: I('<path d="M5 3l14 9-14 9z"/>'),
  lock: I('<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>'),
  file: I('<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/>'),
  shield: I('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'),
  radar: I('<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l6-6"/>'),
  linux: I('<path d="M12 2c-2 0-3 2-3 4.5S8 11 7 13s-3 4-2 6 3 1 4 2 2 1 3 1 2 0 3-1 3 0 4-2-1-4-2-6-2-4-2-6.5S14 2 12 2z"/><circle cx="10.5" cy="7" r=".6"/><circle cx="13.5" cy="7" r=".6"/>'),
  windows: I('<path d="M3 5.5l7.5-1v7H3zM12 4.3L21 3v8.5h-9zM3 12.5h7.5v7L3 18.5zM12 12.5h9V21l-9-1.3z"/>'),
  apple: I('<path d="M16.5 13c0-2.6 2.1-3.4 2.2-3.5-1.2-1.8-3.1-2-3.8-2-1.6-.2-3.1.9-3.9.9s-2-.9-3.4-.9C5.8 7.6 4 8.8 4 12.5c0 3.4 2.4 8 4.6 8 1.1 0 1.6-.7 3-.7s1.8.7 3 .7c2 0 3.4-3.6 3.8-4.8-2.2-.9-1.9-2.7-1.9-2.7zM14.3 5.6c.6-.8 1-1.8.9-2.8-.9 0-2 .6-2.6 1.4-.6.7-1 1.7-.9 2.7 1 .1 2-.5 2.6-1.3z"/>'),
};
SAF.logo = () => `<svg viewBox="0 0 64 64"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="var(--pri)"/><stop offset="1" stop-color="var(--sec)"/></linearGradient></defs><path d="M32 3 56 13v18c0 15-10 25-24 30C18 56 8 46 8 31V13z" fill="rgba(6,10,20,.9)" stroke="url(#lg)" stroke-width="3.5"/><circle cx="32" cy="31" r="10" fill="none" stroke="url(#lg)" stroke-width="3"/><circle cx="32" cy="31" r="3.4" fill="var(--pri)"><animate attributeName="r" values="3.4;5;3.4" dur="2.4s" repeatCount="indefinite"/></circle><path d="M32 13v6M32 43v6M14 31h6M44 31h6" stroke="url(#lg)" stroke-width="2.5" stroke-linecap="round"/></svg>`;
SAF.plat = (p) => `<span class="plat">${SAF.icon[p === "windows" ? "windows" : p === "darwin" ? "apple" : "linux"]}${esc(p === "windows" ? "Windows" : p === "darwin" ? "macOS" : "Linux")}</span>`;

/* ---------- API ---------- */
SAF.api = async function (method, url, body) {
  const opt = { method, headers: { "X-SAF-Request": "1" }, credentials: "same-origin" };
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(url, opt);
  let data = null;
  const ct = r.headers.get("content-type") || "";
  if (ct.includes("json")) data = await r.json();
  else data = await r.text();
  if (r.status === 401 && !url.endsWith("/auth/login")) {
    SAF.state.me = null;
    SAF.renderLogin();
    throw new Error("Session expirée");
  }
  if (r.status === 403 && data && data.must_change) {
    SAF.mustChange();
    throw new Error(data.error);
  }
  if (!r.ok) throw new Error((data && data.error) || `Erreur ${r.status}`);
  return data;
};
SAF.get = (u) => SAF.api("GET", u);
SAF.post = (u, b) => SAF.api("POST", u, b || {});
SAF.put = (u, b) => SAF.api("PUT", u, b || {});
SAF.del = (u) => SAF.api("DELETE", u);
SAF.can = (role) => ({ auditor: 1, analyst: 2, admin: 3 }[SAF.state.me?.role] || 0) >= ({ auditor: 1, analyst: 2, admin: 3 }[role] || 9);

/* ---------- toasts ---------- */
SAF.toast = function (title, body, kind = "", onclick) {
  const t = document.createElement("div");
  t.className = "toast " + kind;
  t.innerHTML = `<b>${esc(title)}</b>${body ? `<div class="dim">${esc(body)}</div>` : ""}`;
  t.addEventListener("click", () => {
    if (onclick) onclick();
    t.remove();
  });
  $("#toasts").appendChild(t);
  setTimeout(() => t.remove(), kind === "crit" ? 9000 : 4500);
};
SAF.err = (e) => SAF.toast("Erreur", e.message || String(e), "err");

/* ---------- modal & drawer ---------- */
SAF.modal = function ({ title, body, actions = [], wide }) {
  const root = $("#modal-root");
  root.innerHTML = `<div class="overlay" data-close></div><div class="modal" style="${wide ? "width:min(880px,94vw)" : ""}"><div class="mh">${esc(title)}</div><div class="mb">${body}</div><div class="mf"></div></div>`;
  const mf = $(".mf", root);
  const close = () => (root.innerHTML = "");
  actions.forEach((a) => {
    const b = document.createElement("button");
    b.className = "btn " + (a.cls || "");
    b.innerHTML = a.label;
    b.addEventListener("click", async () => {
      if (a.run) {
        b.disabled = true;
        try {
          const keep = await a.run($(".modal", root));
          if (keep !== false) close();
        } catch (e) {
          SAF.err(e);
        }
        b.disabled = false;
      } else close();
    });
    mf.appendChild(b);
  });
  $("[data-close]", root).addEventListener("click", close);
  const first = $("input,select,textarea", root);
  if (first) first.focus();
  return { el: $(".modal", root), close };
};
SAF.confirm = (title, text, label = "Confirmer", cls = "danger") =>
  new Promise((res) => {
    SAF.modal({ title, body: `<p class="dim" style="margin:0">${esc(text)}</p>`, actions: [{ label: "Annuler", run: () => res(false) }, { label, cls, run: () => res(true) }] });
  });

SAF.drawer = function (title, html, footer = "") {
  const root = $("#modal-root");
  root.innerHTML = `<div class="overlay" data-close></div><div class="drawer"><div class="dh"><h2>${title}</h2><button class="icon-btn" data-close style="margin-left:auto">${SAF.icon.close}</button></div><div class="db">${html}</div>${footer ? `<div class="df">${footer}</div>` : ""}</div>`;
  $$("[data-close]", root).forEach((b) => b.addEventListener("click", () => (root.innerHTML = "")));
  return $(".drawer", root);
};
SAF.closeOverlay = () => ($("#modal-root").innerHTML = "");
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    SAF.closeOverlay();
    $(".palette")?.remove();
    $(".pal-ov")?.remove();
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    if (SAF.state.me) SAF.palette();
  }
});

/* copy buttons (delegated) */
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  const txt = b.getAttribute("data-copy") || b.closest(".copy")?.innerText || "";
  navigator.clipboard?.writeText(txt.trim()).then(() => SAF.toast("Copié dans le presse-papiers", "", "ok"));
});

/* ---------- navigation ---------- */
SAF.nav = [
  { sect: "Opérations" },
  { id: "dashboard", label: "Centre de commande", icon: "dash" },
  { id: "alertes", label: "Alertes", icon: "alert", badge: true },
  { id: "evenements", label: "Événements", icon: "events" },
  { id: "parc", label: "Parc surveillé", icon: "hosts" },
  { id: "requetes", label: "Investigation live", icon: "query", role: "analyst" },
  { sect: "Gouvernance" },
  { id: "changements", label: "Changements", icon: "change" },
  { id: "references", label: "Références signées", icon: "baseline" },
  { id: "conformite", label: "Conformité", icon: "report" },
  { id: "audit", label: "Journal d'audit", icon: "audit" },
  { sect: "Configuration" },
  { id: "profils", label: "Profils FIM", icon: "profile" },
  { id: "regles", label: "Règles de détection", icon: "rules" },
  { id: "deploiement", label: "Déploiement", icon: "deploy", role: "analyst" },
  { id: "parametres", label: "Paramètres", icon: "settings", role: "admin" },
];

SAF.go = (h) => (location.hash = h);
SAF.route = function () {
  if (!SAF.state.me) return;
  const [id, ...rest] = location.hash.replace(/^#\/?/, "").split("/");
  const page = SAF.pages[id] ? id : "dashboard";
  const item = SAF.nav.find((n) => n.id === page) || {};
  $$(".nav a").forEach((a) => a.classList.toggle("on", a.dataset.id === page));
  $("#ptitle").textContent = item.label || "";
  $("#pcrumb").textContent = SAF.state.brand?.short || "";
  SAF.listeners.clear();
  ["_al", "_rt", "_ad", "_bl"].forEach((k) => clearTimeout(SAF[k]));
  const c = $("#content");
  c.innerHTML = `<div class="loading"><span class="spin"></span>Chargement…</div>`;
  c.scrollTop = 0;
  Promise.resolve(SAF.pages[page](c, rest)).catch((e) => {
    c.innerHTML = `<div class="panel"><div class="empty">${esc(e.message)}</div></div>`;
  });
};
window.addEventListener("hashchange", SAF.route);
SAF.on = (fn) => SAF.listeners.add(fn);

SAF.renderShell = function () {
  const me = SAF.state.me,
    b = SAF.state.brand;
  const nav = SAF.nav
    .filter((n) => !n.role || SAF.can(n.role))
    .map((n) => (n.sect ? `<div class="sect">${esc(n.sect)}</div>` : `<a href="#/${n.id}" data-id="${n.id}" title="${esc(n.label)}">${SAF.icon[n.icon]}<span class="lbl">${esc(n.label)}</span>${n.badge ? `<span class="badge" id="nav-badge" hidden></span>` : ""}</a>`))
    .join("");
  const initials = (me.name || me.username).split(/\s+/).map((x) => x[0]).join("").slice(0, 2).toUpperCase();
  $("#root").innerHTML = `<div class="app" id="app">
    <aside class="side"><div class="logo">${SAF.logo()}<div class="wm">${esc(b.short)}<small>AGENTIC · FIM</small></div></div>
      <nav class="nav">${nav}</nav>
      <div class="side-foot"><button class="icon-btn" id="collapse" title="Réduire le menu">${SAF.icon.menu}</button><span class="lbl hint">v${esc(b.version)}</span></div></aside>
    <main class="main"><header class="top"><div><h1 id="ptitle"></h1><div class="crumb" id="pcrumb"></div></div>
      <div class="search" id="open-palette">${SAF.icon.search}<span>Rechercher un hôte, une alerte, une page…</span><kbd>Ctrl K</kbd></div>
      <div class="live off" id="live"><i></i><span>FLUX</span></div>
      <div class="user" id="usermenu"><div class="avatar">${esc(initials)}</div><div class="nm">${esc(me.name || me.username)}<small>${esc(ROLE_FR[me.role] || me.role)}</small></div></div>
    </header><div class="content" id="content"></div></main></div>`;
  $("#collapse").addEventListener("click", () => {
    $("#app").classList.toggle("collapsed");
    try { localStorage.setItem("saf.collapsed", $("#app").classList.contains("collapsed") ? "1" : ""); } catch (e) {}
  });
  try { if (localStorage.getItem("saf.collapsed")) $("#app").classList.add("collapsed"); } catch (e) {}
  $("#open-palette").addEventListener("click", () => SAF.palette());
  $("#usermenu").addEventListener("click", () => SAF.userMenu());
  SAF.connectStream();
  SAF.refreshBadge();
  SAF.route();
};

SAF.refreshBadge = async function () {
  try {
    const d = await SAF.get("/api/alerts?status=open");
    SAF.state.openAlerts = d.length;
    const b = $("#nav-badge");
    if (b) {
      b.hidden = d.length === 0;
      b.textContent = d.length > 99 ? "99+" : d.length;
    }
  } catch (e) {}
};

SAF.userMenu = function () {
  const me = SAF.state.me;
  SAF.modal({
    title: "Mon compte",
    body: `<dl class="kv"><dt>Identifiant</dt><dd>${esc(me.username)}</dd><dt>Rôle</dt><dd>${esc(ROLE_FR[me.role])}</dd><dt>Dernière connexion</dt><dd>${fmtDate(me.last_login)}</dd></dl>`,
    actions: [
      { label: "Changer le mot de passe", run: () => (SAF.mustChange(true), false) },
      { label: `${SAF.icon.logout} Se déconnecter`, cls: "danger", run: async () => { await SAF.post("/api/auth/logout"); location.hash = ""; location.reload(); } },
    ],
  });
};

/* ---------- live stream (SSE) ---------- */
SAF.connectStream = function () {
  if (SAF.es) SAF.es.close();
  const es = new EventSource("/api/stream");
  SAF.es = es;
  const live = () => $("#live");
  es.onopen = () => { live()?.classList.remove("off"); };
  es.onerror = () => { live()?.classList.add("off"); };
  es.onmessage = (m) => {
    let msg;
    try { msg = JSON.parse(m.data); } catch (e) { return; }
    if (msg.type === "alert" && msg.data.count === 1 && msg.data.status === "new" && Date.now() - new Date(msg.data.created_at).getTime() < 15000) {
      const a = msg.data;
      SAF.toast(`${SEV_FR[a.severity]} · ${a.title}`, `${a.hostname} — ${a.path}`, a.severity === "critical" ? "crit" : "", () => SAF.go(`#/alertes/${a.id}`));
      SAF.refreshBadge();
    } else if (msg.type === "alert") {
      clearTimeout(SAF._bt);
      SAF._bt = setTimeout(SAF.refreshBadge, 1500);
    }
    SAF.listeners.forEach((fn) => { try { fn(msg); } catch (e) { console.error(e); } });
  };
};

/* ---------- command palette ---------- */
SAF.palette = async function () {
  if ($(".palette")) return;
  const ov = document.createElement("div");
  ov.className = "overlay pal-ov";
  const p = document.createElement("div");
  p.className = "palette";
  p.innerHTML = `<input placeholder="Aller à… hôte, alerte (#n°), chemin, page" autocomplete="off"><div class="res"></div>`;
  document.body.append(ov, p);
  const close = () => { p.remove(); ov.remove(); };
  ov.addEventListener("click", close);
  const input = $("input", p), res = $(".res", p);
  let hosts = [], alerts = [];
  try { [hosts, alerts] = await Promise.all([SAF.get("/api/hosts"), SAF.get("/api/alerts?status=open")]); } catch (e) {}
  let sel = 0, items = [];
  const draw = () => {
    const q = input.value.toLowerCase().trim();
    const pages = SAF.nav.filter((n) => n.id && (!n.role || SAF.can(n.role))).map((n) => ({ ic: n.icon, t: n.label, s: "Page", h: `#/${n.id}` }));
    const hs = hosts.map((h) => ({ ic: "hosts", t: h.hostname, s: `${h.group} · ${h.platform}`, h: `#/parc/${h.id}` }));
    const as = alerts.map((a) => ({ ic: "alert", t: `#${a.seq} ${a.title}`, s: `${a.hostname} · ${a.path}`, h: `#/alertes/${a.id}` }));
    items = [...pages, ...as, ...hs].filter((i) => !q || (i.t + " " + i.s).toLowerCase().includes(q)).slice(0, 40);
    sel = Math.min(sel, Math.max(0, items.length - 1));
    res.innerHTML = items.map((i, k) => `<div class="o ${k === sel ? "on" : ""}" data-k="${k}">${SAF.icon[i.ic] || ""}<span>${esc(i.t)}</span><small>${esc(i.s)}</small></div>`).join("") || `<div class="empty">Aucun résultat</div>`;
  };
  res.addEventListener("click", (e) => {
    const o = e.target.closest(".o");
    if (o) { SAF.go(items[+o.dataset.k].h); close(); }
  });
  input.addEventListener("input", () => { sel = 0; draw(); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { sel = Math.min(items.length - 1, sel + 1); draw(); e.preventDefault(); }
    if (e.key === "ArrowUp") { sel = Math.max(0, sel - 1); draw(); e.preventDefault(); }
    if (e.key === "Enter" && items[sel]) { SAF.go(items[sel].h); close(); }
  });
  draw();
  input.focus();
};

/* ---------- login ---------- */
SAF.renderLogin = function () {
  if (SAF.es) SAF.es.close();
  const b = SAF.state.brand || {};
  $("#modal-root").innerHTML = "";
  $("#root").innerHTML = `<div class="login"><div class="panel card">
    <div class="rings"><span></span><span></span><span></span>${SAF.logo()}</div>
    <h1>${esc(b.name || "")}</h1><div class="tag">${esc(b.tagline || "")}</div>
    <form id="lf"><label class="f">Identifiant<input class="input" name="u" autocomplete="username" required></label>
    <label class="f">Mot de passe<input class="input" type="password" name="p" autocomplete="current-password" required></label>
    <div class="err" id="lerr"></div><button class="btn pri" style="justify-content:center;padding:11px">${SAF.icon.lock} Connexion sécurisée</button></form>
    <div class="foot">${esc(b.vendor || "")} · v${esc(b.version || "")}</div></div></div>`;
  $("#lf").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    $("#lerr").textContent = "";
    try {
      SAF.state.me = await SAF.api("POST", "/api/auth/login", { username: f.u.value, password: f.p.value });
      if (SAF.state.me.must_change) return SAF.mustChange();
      SAF.renderShell();
    } catch (err) {
      $("#lerr").textContent = err.message;
    }
  });
  $("input", $("#lf")).focus();
};

SAF.mustChange = function (voluntary) {
  SAF.modal({
    title: voluntary ? "Changer mon mot de passe" : "Changement de mot de passe obligatoire",
    body: `<div class="form"><p class="hint" style="margin:0">12 caractères minimum, au moins trois types parmi majuscules, minuscules, chiffres et symboles.</p>
      <label class="f">Mot de passe actuel<input class="input" type="password" id="pc" autocomplete="current-password"></label>
      <label class="f">Nouveau mot de passe<input class="input" type="password" id="pn" autocomplete="new-password"></label>
      <label class="f">Confirmation<input class="input" type="password" id="pn2" autocomplete="new-password"></label></div>`,
    actions: [
      ...(voluntary ? [{ label: "Annuler" }] : []),
      {
        label: "Enregistrer", cls: "pri",
        run: async (m) => {
          if ($("#pn", m).value !== $("#pn2", m).value) throw new Error("La confirmation ne correspond pas");
          await SAF.post("/api/auth/password", { current: $("#pc", m).value, new: $("#pn", m).value });
          SAF.toast("Mot de passe modifié", "", "ok");
          SAF.state.me = await SAF.get("/api/auth/me");
          if (!voluntary) SAF.renderShell();
        },
      },
    ],
  });
};

/* ---------- table helper ---------- */
SAF.table = function (cols, rows, opts = {}) {
  if (!rows.length) return `<div class="empty">${SAF.icon.radar}<div>${esc(opts.empty || "Aucune donnée")}</div></div>`;
  return `<div class="tbl-wrap" style="${opts.max ? `max-height:${opts.max}px` : ""}"><table class="tbl"><thead><tr>${cols.map((c) => `<th style="${c.w ? `width:${c.w}` : ""}">${c.h}</th>`).join("")}</tr></thead><tbody>${rows
    .map((r, i) => `<tr class="${opts.click ? "clk" : ""}" ${opts.click ? `data-i="${i}"` : ""}>${cols.map((c) => `<td>${c.f(r)}</td>`).join("")}</tr>`)
    .join("")}</tbody></table></div>`;
};
SAF.bindRows = function (el, rows, fn) {
  $$("tr[data-i]", el).forEach((tr) => tr.addEventListener("click", (e) => { if (!e.target.closest("a,button,input")) fn(rows[+tr.dataset.i]); }));
};
SAF.debounce = (fn, ms = 250) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
