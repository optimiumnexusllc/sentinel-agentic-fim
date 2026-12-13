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
const ACT_FR = { created: "Création", modified: "Modification", deleted: "Suppression", attributes: "Attributs", moved: "Déplacement", read: "Lecture", truncated: "Troncature", ransomware: "Rançongiciel", blocked: "Écriture bloquée", unexpected: "Fichier inattendu", missing: "Fichier requis absent" };
const VERDICT_FR = { malicious: "Malveillance probable", suspicious: "Suspect", needs_review: "À qualifier", likely_benign: "Probablement légitime" };
const ROLE_FR = { admin: "Administrateur", analyst: "Analyste SOC", auditor: "Auditeur" };
const SRC_FR = { osquery: "Inventaire", ntfs: "Journal NTFS", audit: "Audit noyau", ebpf: "eBPF temps réel", registry: "Registre", baseline: "Référence", web: "Page de paiement", csp: "Navigateur (CSP)", intel: "Renseignement" };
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
  brush: I('<path d="M9.06 11.9 17.2 3.8a2.1 2.1 0 0 1 3 3l-8.13 8.12"/><path d="M7.07 14.94c-1.66 0-3 1.35-3 3.02 0 1.33-2.5 1.52-2 2.02 1.08 1.1 2.49 2.02 4 2.02 2.2 0 4-1.8 4-4.04a3.01 3.01 0 0 0-3-3.02z"/>'),
  shield: I('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'),
  radar: I('<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l6-6"/>'),
  linux: I('<path d="M12 2c-2 0-3 2-3 4.5S8 11 7 13s-3 4-2 6 3 1 4 2 2 1 3 1 2 0 3-1 3 0 4-2-1-4-2-6-2-4-2-6.5S14 2 12 2z"/><circle cx="10.5" cy="7" r=".6"/><circle cx="13.5" cy="7" r=".6"/>'),
  windows: I('<path d="M3 5.5l7.5-1v7H3zM12 4.3L21 3v8.5h-9zM3 12.5h7.5v7L3 18.5zM12 12.5h9V21l-9-1.3z"/>'),
  inbox: I('<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.5 5.1 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.5-6.9A2 2 0 0 0 16.8 4H7.2a2 2 0 0 0-1.7 1.1z"/>'),
  card: I('<rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20M6 15h4"/>'),
  fingerprint: I('<path d="M12 11c0 3.5-1 6.5-3 9M8 6.8A6 6 0 0 1 18 11c0 1.4-.1 2.8-.4 4.1M6 10a6 6 0 0 1 .6-2.6M16 19.5c.4-1 .8-2.2 1-3.5M12 11a2 2 0 0 0-4 0c0 2.6-.6 5-1.8 7M3.5 15c.6-1.2 1-2.6 1-4a7.5 7.5 0 0 1 12-6"/>'),
  git: I('<circle cx="6" cy="6" r="2.5"/><circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="9" r="2.5"/><path d="M6 8.5v7M18 11.5c0 3-4 3.5-9.5 5"/>'),
  diff: I('<path d="M12 3v18M5 8h4M7 6v4M15 16h4"/><rect x="2" y="3" width="20" height="18" rx="2"/>'),
  clock: I('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'),
  apple: I('<path d="M16.5 13c0-2.6 2.1-3.4 2.2-3.5-1.2-1.8-3.1-2-3.8-2-1.6-.2-3.1.9-3.9.9s-2-.9-3.4-.9C5.8 7.6 4 8.8 4 12.5c0 3.4 2.4 8 4.6 8 1.1 0 1.6-.7 3-.7s1.8.7 3 .7c2 0 3.4-3.6 3.8-4.8-2.2-.9-1.9-2.7-1.9-2.7zM14.3 5.6c.6-.8 1-1.8.9-2.8-.9 0-2 .6-2.6 1.4-.6.7-1 1.7-.9 2.7 1 .1 2-.5 2.6-1.3z"/>'),
};
SAF.shield = () => `<svg viewBox="0 0 64 64"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="var(--pri)"/><stop offset="1" stop-color="var(--sec)"/></linearGradient></defs><path d="M32 3 56 13v18c0 15-10 25-24 30C18 56 8 46 8 31V13z" fill="rgba(var(--shade-rgb),.9)" stroke="url(#lg)" stroke-width="3.5"/><circle cx="32" cy="31" r="10" fill="none" stroke="url(#lg)" stroke-width="3"/><circle cx="32" cy="31" r="3.4" fill="var(--pri)"><animate attributeName="r" values="3.4;5;3.4" dur="2.4s" repeatCount="indefinite"/></circle><path d="M32 13v6M32 43v6M14 31h6M44 31h6" stroke="url(#lg)" stroke-width="2.5" stroke-linecap="round"/></svg>`;
SAF.logo = () => {
  const u = SAF.state.brand?.asset_urls?.logo;
  if (u) return `<img class="brand-logo" src="${esc(u)}" alt="">`;
  if (SAF.state.brand?.logo_svg) return `<span class="brand-logo">${SAF.state.brand.logo_svg}</span>`;
  return SAF.shield();
};
/* ---------- white label: apply a brand to the page ---------- */
SAF.applyBrand = function (b) {
  SAF.state.brand = b;
  const d = document.documentElement;
  const theme = b.theme === "auto" ? (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark") : b.theme || "dark";
  d.dataset.theme = theme;
  d.dataset.density = b.density || "comfortable";
  d.dataset.backdrop = b.backdrop || "animated";
  d.dataset.motion = b.no_motion ? "off" : "on";
  const fav = document.querySelector('link[rel=icon]');
  if (fav) fav.href = "/brand/favicon?r=" + (b.rev || 0);
  SAF.nav.forEach((n) => {
    if (!n.id) return;
    if (n.label0 === undefined) n.label0 = n.label;
    n.label = (b.nav_labels && b.nav_labels[n.id]) || n.label0;
  });
  SAF.setTitle();
};
SAF.setTitle = function (page) {
  const b = SAF.state.brand || {};
  if (page !== undefined) SAF._page = page;
  const fmt = b.window_title || "{page} · {name}";
  document.title = SAF._page ? fmt.replace("{page}", SAF._page).replace("{name}", b.name || "").replace("{short}", b.short || "").replace(/^\s*·\s*|\s*·\s*$/g, "") : b.name || "";
};
SAF.cssVar = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim() || "#22d3ee";
SAF.brandLinks = function (b) {
  const l = [];
  if (b.support_url) l.push(`<a href="${esc(b.support_url)}" target="_blank" rel="noopener">Assistance</a>`);
  if (b.help_url) l.push(`<a href="${esc(b.help_url)}" target="_blank" rel="noopener">Aide</a>`);
  if (b.privacy_url) l.push(`<a href="${esc(b.privacy_url)}" target="_blank" rel="noopener">Confidentialité</a>`);
  if (b.terms_url) l.push(`<a href="${esc(b.terms_url)}" target="_blank" rel="noopener">Conditions</a>`);
  return l.join(" · ");
};
SAF.plat = (p) => `<span class="plat">${SAF.icon[p === "windows" ? "windows" : p === "darwin" ? "apple" : p === "web" ? "card" : "linux"]}${esc(p === "windows" ? "Windows" : p === "darwin" ? "macOS" : p === "web" ? "Page web" : "Linux")}</span>`;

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
  if (r.status === 403 && data && data.mfa_setup) {
    SAF.mfaSetup(true);
    const e = new Error(data.error);
    e.silent = true;
    throw e;
  }
  if (r.status === 202 && data && data.approval_required) {
    SAF.toast("Validation requise (quatre yeux)", data.message, "");
    SAF.refreshApprovals && SAF.refreshApprovals();
    const e = new Error(data.message);
    e.silent = true;
    throw e;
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
SAF.toasted = new Set();
SAF.toast = function (title, body, kind = "", onclick) {
  const t = document.createElement("div");
  t.className = "toast " + kind;
  t.innerHTML = `<b>${esc(title)}</b>${body ? `<div class="dim">${esc(body)}</div>` : ""}`;
  t.addEventListener("click", () => {
    if (onclick) onclick();
    t.remove();
  });
  const box = $("#toasts");
  box.appendChild(t);
  while (box.children.length > 4) box.firstElementChild.remove(); // a burst never covers the screen
  setTimeout(() => t.remove(), kind === "crit" ? 9000 : 4500);
};
SAF.err = (e) => {
  if (e && e.silent) return SAF.closeOverlay && SAF.closeOverlay();
  SAF.toast("Erreur", e.message || String(e), "err");
};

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
  root.innerHTML = `<div class="overlay" data-close></div><div class="drawer"><div class="dh"><h2>${title}</h2><button class="icon-btn" data-close aria-label="Fermer" title="Fermer" style="margin-left:auto">${SAF.icon.close}</button></div><div class="db">${html}</div>${footer ? `<div class="df">${footer}</div>` : ""}</div>`;
  $$("[data-close]", root).forEach((b) => b.addEventListener("click", () => (root.innerHTML = "")));
  return $(".drawer", root);
};
SAF.closeOverlay = () => ($("#modal-root").innerHTML = "");

/* Dialogs and drawers (WCAG 2.4.3, 2.1.2, 4.1.2): announced as modal dialogs,
   focus moved inside on open, kept inside with Tab, returned to the control
   that opened them on close. One observer covers every SAF.modal and SAF.drawer. */
(() => {
  const root = document.getElementById("modal-root");
  if (!root) return;
  let opener = null, lastOutside = null;
  document.addEventListener("focusin", (e) => { if (!root.contains(e.target)) lastOutside = e.target; });
  const focusables = (el) => [...el.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]):not([type="hidden"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')].filter((x) => x.offsetParent !== null || x === document.activeElement);
  new MutationObserver(() => {
    const box = root.querySelector(".modal,.drawer");
    if (!box) {
      if (opener && document.contains(opener)) opener.focus();
      opener = null;
      return;
    }
    if (box.getAttribute("role") === "dialog") return;
    if (!opener) opener = lastOutside;
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-modal", "true");
    const t = box.querySelector(".mh,.dh h2");
    if (t) {
      t.id = t.id || "dlg-title";
      box.setAttribute("aria-labelledby", t.id);
    }
    if (!box.contains(document.activeElement)) {
      const f = focusables(box);
      (f.find((x) => x.matches("input,select,textarea")) || f[0] || box).focus();
      if (!f.length) box.tabIndex = -1;
    }
  }).observe(root, { childList: true });
  root.addEventListener("keydown", (e) => {
    if (e.key !== "Tab") return;
    const box = root.querySelector(".modal,.drawer");
    if (!box) return;
    const f = focusables(box);
    if (!f.length) return e.preventDefault();
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });
})();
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
  // the copy button must never stay silent: an install command not copied
  // and pasted anyway would run an older one from the clipboard
  const fail = () => SAF.toast("Copie impossible", "Sélectionnez le texte et copiez-le manuellement (Ctrl+C).", "err");
  if (!navigator.clipboard) return fail();
  navigator.clipboard.writeText(txt.trim()).then(() => SAF.toast("Copié dans le presse-papiers", "", "ok"), fail);
});

/* ---------- navigation ---------- */
SAF.nav = [
  { sect: "Opérations" },
  { id: "dashboard", label: "Centre de commande", icon: "dash" },
  { id: "alertes", label: "Alertes", icon: "alert", badge: true },
  { id: "evenements", label: "Événements", icon: "events" },
  { id: "campagnes", label: "Campagnes de changement", icon: "radar" },
  { id: "parc", label: "Parc surveillé", icon: "hosts" },
  { id: "requetes", label: "Investigation live", icon: "query", role: "analyst" },
  { id: "paiement", label: "Pages de paiement", icon: "card" },
  { id: "reseau", label: "Équipements réseau", icon: "radar" },
  { sect: "Gouvernance" },
  { id: "approbations", label: "Approbations", icon: "inbox", badge2: true },
  { id: "changements", label: "Changements", icon: "change" },
  { id: "references", label: "Références signées", icon: "baseline" },
  { id: "git", label: "Dérive Git", icon: "git" },
  { id: "empreintes", label: "Réputation des empreintes", icon: "fingerprint" },
  { id: "conformite", label: "Conformité", icon: "report" },
  { id: "durcissement", label: "Durcissement (CIS)", icon: "shield" },
  { id: "audit", label: "Journal d'audit", icon: "audit" },
  { sect: "Configuration" },
  { id: "profils", label: "Profils FIM", icon: "profile" },
  { id: "regles", label: "Règles de détection", icon: "rules" },
  { id: "bruit", label: "Réduction du bruit", icon: "brain" },
  { id: "deploiement", label: "Déploiement", icon: "deploy", role: "analyst" },
  { id: "marque", label: "Marque blanche", icon: "brush", role: "admin" },
  { id: "parametres", label: "Paramètres", icon: "settings", role: "admin" },
];

SAF.go = (h) => (location.hash = h);
// tenant accounts (MSSP): alerts, events and hosts of their groups only
SAF.TENANT_PAGES = new Set(["alertes", "evenements", "parc"]);
SAF.tenant = () => ((SAF.state.me && SAF.state.me.scope) || []).length > 0;
SAF.navAllowed = (n) => !n.id ? !SAF.tenant() || n.sect === "Opérations" : !SAF.tenant() || SAF.TENANT_PAGES.has(n.id);
SAF.route = function () {
  if (!SAF.state.me) return;
  if (SAF._lastHash !== location.hash && $("#modal-root")) $("#modal-root").innerHTML = ""; // a drawer or dialog never outlives its page
  SAF._lastHash = location.hash;
  const [route, query] = location.hash.replace(/^#\/?/, "").split("?");
  SAF.routeQuery = new URLSearchParams(query || "");
  const [id, ...rest] = route.split("/");
  let page = SAF.pages[id] ? id : SAF.tenant() ? "alertes" : "dashboard";
  if (SAF.tenant() && !SAF.TENANT_PAGES.has(page)) page = "alertes";
  const item = SAF.nav.find((n) => n.id === page) || {};
  $$(".nav a").forEach((a) => a.classList.toggle("on", a.dataset.id === page));
  $("#ptitle").textContent = item.label || "";
  SAF.setTitle(item.label || "");
  $("#pcrumb").textContent = SAF.state.brand?.short || "";
  SAF.listeners.clear();
  ["_al", "_rt", "_ad", "_bl", "_scm"].forEach((k) => clearTimeout(SAF[k]));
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
    .filter((n) => (!n.role || SAF.can(n.role)) && SAF.navAllowed(n))
    .map((n) => (n.sect ? `<div class="sect">${esc(n.sect)}</div>` : `<a href="#/${n.id}" data-id="${n.id}" title="${esc(n.label)}">${SAF.icon[n.icon]}<span class="lbl">${esc(n.label)}</span>${n.badge ? `<span class="badge" id="nav-badge" hidden></span>` : ""}${n.badge2 ? `<span class="badge" id="nav-badge2" style="background:var(--sec);box-shadow:0 0 12px rgba(var(--sec-rgb),.6)" hidden></span>` : ""}</a>`))
    .join("");
  const initials = ((me.name || me.username).match(/\p{L}+/gu) || ["?"]).map((x) => x[0]).join("").slice(0, 2).toUpperCase();
  $("#root").innerHTML = `<div class="app" id="app">
    <aside class="side"><div class="logo">${b.asset_urls?.logo_wide ? `<img class="brand-wide" src="${esc(b.asset_urls.logo_wide)}" alt="${esc(b.name)}">` : `${SAF.logo()}<div class="wm">${esc(b.short)}${b.suffix ? `<small>${esc(b.suffix)}</small>` : ""}</div>`}</div>
      <nav class="nav">${nav}</nav>
      <div class="side-foot"><button class="icon-btn" id="collapse" title="Réduire le menu">${SAF.icon.menu}</button><span class="lbl hint">${b.footer ? esc(b.footer) + " · " : ""}${b.hide_version ? "" : "v" + esc(b.version)}${b.support_end_label ? ` · <a href="/security/policy" target="_blank" rel="noopener" class="${b.support_ended || b.support_soon ? "crit" : ""}" title="Période de support (règlement (UE) 2024/2847) : correctifs de sécurité gratuits jusqu'à cette date">${b.support_ended ? "support terminé" : "support " + esc(b.support_end_label)}</a>` : ""}</span></div></aside>
    <main class="main"><header class="top"><div><h1 id="ptitle"></h1><div class="crumb" id="pcrumb"></div></div>
      <div class="search" id="open-palette">${SAF.icon.search}<span>Rechercher un hôte, une alerte, une page…</span><kbd>Ctrl K</kbd></div>
      ${b.classification ? `<div class="classif" title="Classification">${esc(b.classification)}</div>` : ""}
      <div class="live off" id="live"><i></i><span>FLUX</span></div>
      <div class="user" id="usermenu"><div class="avatar">${esc(initials)}</div><div class="nm">${esc(me.name || me.username)}<small>${esc(ROLE_FR[me.role] || me.role)}</small></div></div>
    </header>${b.banner ? `<div class="brand-banner ${esc(b.banner_level || "info")}">${SAF.icon[b.banner_level === "crit" ? "alert" : "shield"] || ""}<span>${esc(b.banner)}</span></div>` : ""}<div class="content" id="content"></div></main></div>`;
  $("#collapse").addEventListener("click", () => {
    $("#app").classList.toggle("collapsed");
    try { localStorage.setItem("saf.collapsed", $("#app").classList.contains("collapsed") ? "1" : ""); } catch (e) {}
  });
  try { if (localStorage.getItem("saf.collapsed")) $("#app").classList.add("collapsed"); } catch (e) {}
  $("#open-palette").addEventListener("click", () => SAF.palette());
  $("#usermenu").addEventListener("click", () => SAF.userMenu());
  if (SAF.preview) {
    location.hash = "#/dashboard";
    return SAF.route();
  }
  SAF.connectStream();
  SAF.refreshBadge();
  SAF.refreshApprovals();
  SAF.route();
};

SAF.refreshApprovals = async function () {
  try {
    const d = await SAF.get("/api/approvals");
    const n = d.filter((x) => x.status === "pending").length;
    const b = $("#nav-badge2");
    if (b) { b.hidden = n === 0; b.textContent = n; }
  } catch (e) {}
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
    body: `<dl class="kv"><dt>Identifiant</dt><dd>${esc(me.username)}</dd><dt>Rôle</dt><dd>${esc(ROLE_FR[me.role])}</dd><dt>Dernière connexion</dt><dd>${fmtDate(me.last_login)}</dd><dt>Connexion</dt><dd>${me.auth_method === "sso" ? `SSO OIDC${me.session_mfa ? " · MFA attesté par le fournisseur" : ""}` : me.auth_method === "directory" ? `Annuaire AD / LDAP${me.session_mfa ? " + TOTP" : ""}` : "Mot de passe"}</dd>${me.sso ? `<dt>Groupes</dt><dd>${(me.sso_groups || []).map((g) => `<span class="chip">${esc(g)}</span>`).join(" ") || "—"}</dd>` : `<dt>Double authentification</dt><dd>${me.mfa_enabled ? "Active (TOTP)" : "Inactive"}</dd><dt>Mot de passe changé</dt><dd>${fmtDate(me.password_changed_at)}</dd>`}</dl>`,
    actions: [
      ...(me.mfa_enabled ? [] : [{ label: `${SAF.icon.shield} Activer le MFA`, run: () => (SAF.mfaSetup(false), false) }]),
      { label: "Changer le mot de passe", run: () => (SAF.mustChange(true), false) },
      { label: SAF.lang === "en" ? "Français" : "English", run: () => SAF.setLang(SAF.lang === "en" ? "fr" : "en") },
      { label: `${SAF.icon.logout} Se déconnecter`, cls: "danger", run: async () => { const r = await SAF.post("/api/auth/logout"); if (r && r.sso_logout) { location.href = r.sso_logout; return; } location.hash = ""; location.reload(); } },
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
    if (msg.type === "alert" && msg.data.count === 1 && msg.data.status === "new" && Date.now() - new Date(msg.data.created_at).getTime() < 15000 && !SAF.toasted.has(msg.data.id)) {
      const a = msg.data;
      SAF.toasted.add(a.id); // an alert is republished as its analysis completes: one toast only
      SAF.toast(`${SEV_FR[a.severity]} · ${a.title}`, `${a.hostname} — ${a.path}`, a.severity === "critical" ? "crit" : "", () => SAF.go(`#/alertes/${a.id}`));
      SAF.refreshBadge();
    } else if (msg.type === "approval") {
      SAF.refreshApprovals();
      if (msg.data.status === "pending" && msg.data.requested_by !== SAF.state.me.username && SAF.can("admin"))
        SAF.toast("Demande d'approbation", `${msg.data.requested_by} : ${msg.data.summary}`, "", () => SAF.go("#/approbations"));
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
  p.innerHTML = `<input aria-label="Aller à un hôte, une alerte, un chemin ou une page" placeholder="Aller à… hôte, alerte (#n°), chemin, page" autocomplete="off"><div class="res"></div>`;
  document.body.append(ov, p);
  const close = () => { p.remove(); ov.remove(); };
  ov.addEventListener("click", close);
  const input = $("input", p), res = $(".res", p);
  let hosts = [], alerts = [];
  try { [hosts, alerts] = await Promise.all([SAF.get("/api/hosts"), SAF.get("/api/alerts?status=open")]); } catch (e) {}
  let sel = 0, items = [];
  const draw = () => {
    const q = input.value.toLowerCase().trim();
    const pages = SAF.nav.filter((n) => n.id && (!n.role || SAF.can(n.role)) && SAF.navAllowed(n)).map((n) => ({ ic: n.icon, t: n.label, s: "Page", h: `#/${n.id}` }));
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
SAF.loginHTML = function (b, preview) {
  const foot = [b.hide_vendor ? "" : esc(b.vendor || ""), b.hide_version ? "" : "v" + esc(b.version || ""), esc(b.copyright || "")].filter(Boolean).join(" · ");
  const links = SAF.brandLinks(b);
  const card = `<div class="panel card">
    ${b.login_layout === "split" ? "" : `<div class="rings"><span></span><span></span><span></span>${SAF.logo()}</div>`}
    <h1>${esc(b.login_title || b.name || "")}</h1><div class="tag">${esc(b.login_subtitle || b.tagline || "")}</div>
    <form id="${preview ? "lfp" : "lf"}"><label class="f">Identifiant<input class="input" name="u" autocomplete="username" ${preview ? "disabled" : "required"}></label>
    <label class="f">Mot de passe<input class="input" type="password" name="p" autocomplete="current-password" ${preview ? "disabled" : "required"}></label>
    ${b.login_notice ? `<div class="login-notice">${esc(b.login_notice)}</div>${b.login_notice_ack ? `<label class="ack"><input type="checkbox" ${preview ? "" : 'id="lack"'}> J'ai lu et j'accepte ces conditions d'accès</label>` : ""}` : ""}
    <div class="err" id="${preview ? "lerrp" : "lerr"}"></div><button class="btn pri" style="justify-content:center;padding:11px" ${preview ? 'type="button"' : ""}>${SAF.icon.lock} ${esc(b.login_button || "Connexion sécurisée")}</button></form>
    ${preview ? "" : `<div id="ssob" hidden><div class="sso-sep"><span>ou</span></div><a class="btn sso" href="/api/auth/sso/login" style="justify-content:center;padding:11px;width:100%">${SAF.icon.shield} <span id="ssol"></span></a></div>`}
    <div class="foot">${foot}${links ? `<div class="links">${links}</div>` : ""}${preview ? "" : `<div class="links"><a href="?lang=${SAF.lang === "en" ? "fr" : "en"}" data-noi18n>${SAF.lang === "en" ? "Français" : "English"}</a></div>`}</div></div>`;
  if (b.login_layout === "split")
    return `<div class="login split"><div class="login-hero"><div class="hero-logo">${b.asset_urls?.logo_wide ? `<img src="${esc(b.asset_urls.logo_wide)}" alt="">` : SAF.logo()}</div>
      <div class="hero-name">${esc(b.short || b.name || "")}</div>${b.suffix ? `<div class="hero-suffix">${esc(b.suffix)}</div>` : ""}<p>${esc(b.tagline || "")}</p>
      ${b.classification ? `<div class="classif">${esc(b.classification)}</div>` : ""}</div>${card}</div>`;
  return `<div class="login">${card}</div>`;
};

SAF.renderLogin = function () {
  if (SAF.es) SAF.es.close();
  const b = SAF.state.brand || {};
  $("#modal-root").innerHTML = "";
  $("#root").innerHTML = SAF.loginHTML(b);
  const ack = $("#lack");
  if (ack) {
    const btn = $("#lf button.pri");
    const sync = () => (btn.disabled = !ack.checked);
    ack.addEventListener("change", sync);
    sync();
  }
  $("#lf").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = e.target;
    $("#lerr").textContent = "";
    if ($("#lack") && !$("#lack").checked) return;
    try {
      const r = await SAF.api("POST", "/api/auth/login", { username: f.u.value, password: f.p.value });
      if (r.mfa_required) return SAF.mfaStep(r.mfa_token);
      SAF.state.me = r;
      SAF.afterLogin();
    } catch (err) {
      $("#lerr").textContent = err.message;
    }
  });
  $("input", $("#lf")).focus();
  const qs = new URLSearchParams(location.hash.split("?")[1] || "");
  if (qs.get("sso_error")) { $("#lerr").textContent = "Connexion d'entreprise refusée : " + qs.get("sso_error"); history.replaceState(null, "", location.pathname); }
  fetch("/api/auth/sso").then((r) => r.json()).then((s) => {
    if (!s.enabled || !$("#ssob") || !$("#ssob").hidden) return;
    $("#ssol").textContent = s.label;
    $("#ssob").hidden = false;
    if (s.enforce) { $("#lf").classList.add("breakglass"); $("#lf").insertAdjacentHTML("afterbegin", `<p class="hint" style="margin:0">Identifiant et mot de passe réservés aux comptes de secours.</p>`); $("#lf").before($("#ssob")); $("#ssob .sso-sep").remove(); $("#ssob").insertAdjacentHTML("beforeend", `<div class="sso-sep"><span>secours</span></div>`); }
  }).catch(() => {});
};

SAF.afterLogin = function () {
  const me = SAF.state.me;
  if (me.must_change) return SAF.mustChange();
  if (me.mfa_setup_required) return SAF.mfaSetup(true);
  SAF.renderShell();
};

SAF.mfaStep = function (token) {
  const old = $(".login .card form");
  const card = old.cloneNode(false); // drop the password-step listener
  old.replaceWith(card);
  card.innerHTML = `<p class="dim" style="margin:0">Saisissez le code à 6 chiffres de votre application d'authentification.</p>
    <label class="f">Code à usage unique<input class="input mono" name="c" inputmode="numeric" autocomplete="one-time-code" maxlength="6" style="font-size:22px;letter-spacing:.4em;text-align:center" required></label>
    <div class="err" id="lerr"></div><button class="btn pri" style="justify-content:center;padding:11px">${SAF.icon.shield} Vérifier</button>`;
  const f = card;
  $("input", f).focus();
  f.onsubmit = async (e) => {
    e.preventDefault();
    try {
      SAF.state.me = await SAF.api("POST", "/api/auth/mfa", { mfa_token: token, code: f.c.value });
      SAF.afterLogin();
    } catch (err) {
      $("#lerr").textContent = err.message;
      if (/expirée/.test(err.message)) setTimeout(() => location.reload(), 1500);
    }
  };
};

SAF.mfaSetup = async function (forced) {
  let d;
  try { d = await SAF.post("/api/auth/mfa/setup"); } catch (e) { return SAF.err(e); }
  const grp = d.secret.match(/.{1,4}/g).join(" ");
  SAF.modal({
    title: forced ? "Authentification à deux facteurs obligatoire" : "Activer l'authentification à deux facteurs",
    body: `<div class="form"><p class="hint" style="margin:0">PCI DSS 8.4.2 impose une authentification multifacteur. Scannez ce code avec votre application (Microsoft Authenticator, Google Authenticator, FreeOTP, Okta Verify…).</p>
      ${d.qr_svg ? `<div style="display:grid;place-items:center"><div style="background:#fff;padding:10px;border-radius:14px;box-shadow:0 0 30px rgba(var(--pri-rgb),.25)">${d.qr_svg}</div></div>` : ""}
      <p class="hint" style="margin:0">Impossible de scanner ? Choisissez « Saisir une clé de configuration » et entrez :</p>
      <div class="copy" style="font-size:16px;letter-spacing:.12em;text-align:center">${esc(grp)}<button class="icon-btn" data-copy="${esc(d.secret)}">${SAF.icon.copy}</button></div>
      <div class="hint">Type : basé sur le temps · 6 chiffres · 30 secondes · compte : ${esc(SAF.state.me?.username || "")}. <a href="${esc(d.uri)}">Ouvrir dans l'application</a> (mobile).</div>
      <label class="f">Code affiché par l'application<input class="input mono" id="mc" inputmode="numeric" maxlength="6" style="font-size:20px;letter-spacing:.4em;text-align:center"></label></div>`,
    actions: [
      ...(forced ? [{ label: "Se déconnecter", run: async () => { await SAF.post("/api/auth/logout").catch(() => {}); location.reload(); } }] : [{ label: "Annuler" }]),
      { label: "Activer", cls: "pri", run: async (m) => {
        SAF.state.me = await SAF.post("/api/auth/mfa/enable", { code: $("#mc", m).value });
        SAF.toast("Double authentification activée", "", "ok");
        if (forced) SAF.afterLogin();
      } },
    ],
  });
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
          if (!voluntary) SAF.afterLogin();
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
