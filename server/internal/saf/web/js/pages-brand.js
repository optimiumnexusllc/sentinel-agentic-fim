/* SENTINEL-AGENTIC-FIM — white-label editor. © Optimium Nexus LLC. */
"use strict";
(function () {
  const { esc, $, $$, icon } = SAF;

  /* ---------- field schema, by tab ---------- */
  const F = (k, label, type = "text", o = {}) => ({ k, label, type, ...o });
  const TABS = [
    { id: "identite", label: "Identité", fields: [
      F("name", "Nom du produit", "text", { ph: "VIGIE-FIM", hint: "Titre de la console, rapports, notifications, PKI, SIEM." }),
      F("short", "Nom court", "text", { ph: "VIGIE", hint: "Menu, application MFA, invite du shell." }),
      F("suffix", "Sous-titre du nom", "text", { ph: "AGENTIC · FIM", hint: "Affiché sous le nom court (menu, démarrage)." }),
      F("tagline", "Accroche", "text", { full: true }),
      F("vendor", "Éditeur affiché", "text"), F("legal_name", "Raison sociale"),
      F("address", "Adresse", "text", { full: true }),
      F("website", "Site web", "url", { ph: "https://" }), F("support_url", "Lien d'assistance", "url", { ph: "https:// ou mailto:" }),
      F("support_mail", "Adresse d'assistance", "email"), F("support_phone", "Téléphone d'assistance"),
      F("copyright", "Mention de copyright", "text", { ph: "© 2026 Banque A" }), F("help_url", "Documentation / aide", "url"),
      F("privacy_url", "Politique de confidentialité", "url"), F("terms_url", "Conditions d'utilisation", "url"),
      F("default_org", "Organisation par défaut"), F("agent_name", "Nom de l'agent affiché", "text", { hint: "Libellé seulement : les services installés gardent leur nom technique." }),
    ] },
    { id: "visuels", label: "Logos et images", custom: "assets" },
    { id: "couleurs", label: "Couleurs et thème", custom: "colors" },
    { id: "connexion", label: "Page de connexion", fields: [
      F("login_layout", "Mise en page", "seg", { opts: [["centered", "Centrée"], ["split", "Deux panneaux"]] }),
      F("login_button", "Texte du bouton", "text", { ph: "Connexion sécurisée" }),
      F("login_title", "Titre", "text", { ph: "(nom du produit)" }), F("login_subtitle", "Sous-titre", "text", { ph: "(accroche)" }),
      F("login_notice", "Mention légale sous le formulaire", "textarea", { full: true, ph: "Accès réservé aux personnes habilitées. Toute connexion est journalisée…" }),
      F("login_notice_ack", "Acceptation obligatoire de la mention avant connexion", "switch", { full: true }),
      F("hide_version", "Masquer le numéro de version", "switch"), F("hide_vendor", "Masquer le nom de l'éditeur", "switch"),
    ] },
    { id: "console", label: "Console", custom: "console", fields: [
      F("window_title", "Titre de l'onglet", "text", { ph: "{page} · {name}", hint: "Variables : {page}, {name}, {short}." }),
      F("footer", "Pied du menu", "text", { ph: "Direction de la sécurité" }),
      F("classification", "Classification affichée", "text", { ph: "C2 — Diffusion restreinte", hint: "Bandeau de la console et des rapports." }),
      F("classification_color", "Couleur de la classification", "color"),
      F("banner", "Bandeau d'information", "text", { full: true, ph: "Maintenance planifiée samedi 22 h – 23 h" }),
      F("banner_level", "Niveau du bandeau", "seg", { opts: [["info", "Information"], ["warn", "Attention"], ["crit", "Critique"]] }),
    ] },
    { id: "comms", label: "Communications et rapports", fields: [
      F("notify_prefix", "Nom dans les notifications", "text", { ph: "(nom du produit)", hint: "Teams, Slack, webhooks." }),
      F("mfa_issuer", "Émetteur MFA (application d'authentification)", "text", { ph: "(nom court)" }),
      F("email_signature", "Signature des notifications", "textarea", { full: true, ph: "SOC Banque A — 01 23 45 67 89" }),
      F("cef_vendor", "SIEM : éditeur (CEF)", "text", { ph: "(éditeur)" }), F("cef_product", "SIEM : produit (CEF)", "text", { ph: "(nom du produit)" }),
      F("report_title", "Sous-titre des rapports", "text", { ph: "Rapport de conformité — intégrité des fichiers" }),
      F("report_watermark", "Filigrane des rapports", "text", { ph: "CONFIDENTIEL" }),
      F("report_footer", "Pied des rapports", "textarea", { full: true }),
    ] },
    { id: "systeme", label: "Système de l'appliance", custom: "system", fields: [
      F("os_product", "Nom au démarrage (GRUB)", "text", { ph: "(nom du produit)" }),
      F("prompt_label", "Étiquette de l'invite du shell", "text", { ph: "(nom court)" }),
      F("os_welcome", "Description (accueil, bannière)", "text", { full: true }),
      F("os_notice", "Mention légale avant connexion (console et SSH)", "textarea", { full: true }),
    ] },
    { id: "profils", label: "Profils, domaines, historique", custom: "profiles" },
  ];
  const PRESETS = [
    ["Nuit cyan (défaut)", { primary: "#22d3ee", secondary: "#a78bfa", danger: "#f43f5e", success: "#34d399", warning: "#fbbf24", info: "#60a5fa", theme: "dark" }],
    ["Bleu institutionnel", { primary: "#3b82f6", secondary: "#1e3a8a", danger: "#dc2626", success: "#16a34a", warning: "#d97706", info: "#0ea5e9", theme: "light" }],
    ["Émeraude", { primary: "#10b981", secondary: "#0ea5e9", danger: "#ef4444", success: "#22c55e", warning: "#f59e0b", info: "#38bdf8", theme: "dark" }],
    ["Bordeaux", { primary: "#be123c", secondary: "#9f1239", danger: "#e11d48", success: "#15803d", warning: "#b45309", info: "#2563eb", theme: "light" }],
    ["Or et ardoise", { primary: "#eab308", secondary: "#94a3b8", danger: "#f43f5e", success: "#4ade80", warning: "#fb923c", info: "#60a5fa", theme: "dark" }],
    ["Monochrome", { primary: "#e5e7eb", secondary: "#9ca3af", danger: "#f87171", success: "#86efac", warning: "#fde68a", info: "#93c5fd", theme: "dark" }],
  ];
  const COLORS = [["primary", "Principale"], ["secondary", "Secondaire"], ["danger", "Critique"], ["success", "Succès"], ["warning", "Avertissement"], ["info", "Information"]];
  const NAV_FR = () => Object.fromEntries(SAF.nav.filter((n) => n.id).map((n) => [n.id, n.label0 || n.label]));

  /* ---------- boot images, drawn in the browser (canvas) ---------- */
  const loadImg = (src) => new Promise((ok, ko) => { const i = new Image(); i.onload = () => ok(i); i.onerror = () => ko(new Error("image illisible")); i.src = src; });
  const shieldData = (b) => "data:image/svg+xml;charset=utf-8," + encodeURIComponent(SAF.shield()
    .replace(/var\(--pri\)/g, b.primary || "#22d3ee").replace(/var\(--sec\)/g, b.secondary || "#a78bfa")
    .replace(/rgba\(var\(--shade-rgb\),\.9\)/g, "rgba(6,10,20,.92)").replace(/<animate[^>]*\/>/g, "")
    .replace("<svg ", '<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" '));
  async function logoImage(b) {
    const f = b.assets?.logo;
    try {
      if (!f) return await loadImg(shieldData(b));
      if (!f.endsWith(".svg")) return await loadImg("/brand/a/" + f);
      // an SVG with a viewBox only has no intrinsic size: give it one for the canvas
      let svg = await fetch("/brand/a/" + f).then((r) => r.text());
      if (!/<svg[^>]*\swidth=/.test(svg)) svg = svg.replace("<svg", '<svg width="512" height="512"');
      return await loadImg("data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg));
    } catch (e) {
      return loadImg(shieldData(b));
    }
  }
  const fontStack = (b) => (b.font === "custom" && b.assets?.font ? '"BrandFont",' : "") + '"Segoe UI","DejaVu Sans","Noto Sans",system-ui,Arial,sans-serif';
  async function ensureFont(b) {
    if (b.font !== "custom" || !b.assets?.font) return;
    try {
      const f = new FontFace("BrandFont", `url(/brand/a/${b.assets.font})`);
      await f.load();
      document.fonts.add(f);
    } catch (e) {}
  }
  function fit(ctx, img, x, y, w, h) {
    const iw = img.naturalWidth || img.width || w, ih = img.naturalHeight || img.height || h;
    const r = Math.min(w / iw, h / ih);
    ctx.drawImage(img, x + (w - iw * r) / 2, y + (h - ih * r) / 2, iw * r, ih * r);
  }
  function spaced(ctx, text, x, y, sp) {
    if ("letterSpacing" in ctx) { ctx.letterSpacing = sp + "px"; ctx.fillText(text, x, y); ctx.letterSpacing = "0px"; return; }
    for (const ch of text) { ctx.fillText(ch, x, y); x += ctx.measureText(ch).width + sp; }
  }
  function wrap(ctx, text, max) {
    const out = []; let line = "";
    for (const w of (text || "").split(/\s+/)) { const t = line ? line + " " + w : w; if (ctx.measureText(t).width > max && line) { out.push(line); line = w; } else line = t; }
    if (line) out.push(line);
    return out;
  }
  const hexA = (h, a) => { const n = parseInt((h || "#22d3ee").slice(1), 16); return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`; };
  SAF.bootArt = {
    async grub(b) {
      await ensureFont(b);
      const c = document.createElement("canvas"); c.width = 1920; c.height = 1080;
      const x = c.getContext("2d"), font = fontStack(b);
      const base = b.theme !== "light" && b.background ? b.background : "#05080f";
      x.fillStyle = base; x.fillRect(0, 0, 1920, 1080);
      for (const [cx, cy, r, col, a] of [[420, 160, 1000, b.primary, 0.32], [1700, 1080, 900, b.secondary, 0.3]]) {
        const g = x.createRadialGradient(cx, cy, 0, cx, cy, r); g.addColorStop(0, hexA(col, a)); g.addColorStop(1, hexA(col, 0));
        x.fillStyle = g; x.fillRect(0, 0, 1920, 1080);
      }
      x.strokeStyle = "rgba(120,160,255,.045)"; x.lineWidth = 1;
      for (let i = 0; i <= 1920; i += 60) { x.beginPath(); x.moveTo(i + 0.5, 0); x.lineTo(i + 0.5, 1080); x.stroke(); }
      for (let i = 0; i <= 1080; i += 60) { x.beginPath(); x.moveTo(0, i + 0.5); x.lineTo(1920, i + 0.5); x.stroke(); }
      fit(x, await logoImage(b), 150, 300, 220, 230);
      x.textBaseline = "alphabetic"; x.fillStyle = "#eef3ff";
      let size = 70; x.font = `800 ${size}px ${font}`;
      const short = (b.short || b.name || "").toUpperCase();
      while (size > 30 && x.measureText(short).width + short.length * 16 > 680) { size -= 4; x.font = `800 ${size}px ${font}`; }
      spaced(x, short, 152, 628, Math.round(size * 0.24));
      if (b.suffix) {
        const g = x.createLinearGradient(152, 0, 620, 0); g.addColorStop(0, b.primary); g.addColorStop(1, b.secondary);
        x.fillStyle = g; x.font = `800 34px ${font}`; spaced(x, b.suffix.toUpperCase(), 156, 690, 9);
      }
      x.font = `400 21px ${font}`; x.fillStyle = "rgba(220,230,250,.88)";
      let y = 742;
      for (const l of wrap(x, b.os_welcome || b.tagline || "", 640).slice(0, 2)) { x.fillText(l, 155, y); y += 32; }
      x.fillStyle = "rgba(190,205,235,.62)"; x.fillText(b.vendor || "", 155, y);
      x.font = `400 16px ${font}`; x.fillStyle = "rgba(170,185,215,.55)";
      x.fillText(b.classification ? b.classification + "  ·  Démarrage contrôlé" : "Démarrage contrôlé  ·  PCI DSS 4.0.1  ·  DORA  ·  ISO 27001  ·  SWIFT CSP", 153, 1013);
      // menu panel: GRUB draws the entries inside (theme.txt: 48 %, 33 %, 42 % × 31 %)
      const px = 902, py = 272, pw = 864, ph = 516;
      x.save(); x.beginPath(); x.roundRect(px, py, pw, ph, 18); x.fillStyle = "rgba(5,8,15,.84)"; x.fill();
      x.strokeStyle = "rgba(120,160,255,.22)"; x.lineWidth = 2; x.stroke(); x.restore();
      const ag = x.createLinearGradient(px, 0, px + pw, 0); ag.addColorStop(0, b.primary); ag.addColorStop(1, b.secondary);
      x.fillStyle = ag; x.fillRect(px, py - 2, pw, 4);
      x.font = `700 17px ${font}`; x.fillStyle = "rgba(200,215,240,.82)"; spaced(x, "DÉMARRAGE DU SYSTÈME", 936, 318, 4);
      return c;
    },
    async wordmark(b) {
      await ensureFont(b);
      const c = document.createElement("canvas"), x = c.getContext("2d"), font = fontStack(b);
      const short = (b.short || b.name || "").toUpperCase(), suf = (b.suffix || "").toUpperCase();
      x.font = `800 60px ${font}`; const w1 = x.measureText(short).width + short.length * 15;
      x.font = `800 26px ${font}`; const w2 = suf ? x.measureText(suf).width + suf.length * 7 : 0;
      c.width = Math.min(1200, Math.ceil(Math.max(w1, w2) + 20)); c.height = suf ? 118 : 78;
      x.textBaseline = "alphabetic"; x.fillStyle = "#eef3ff"; x.font = `800 60px ${font}`;
      spaced(x, short, (c.width - w1) / 2 + 7, 62, 15);
      if (suf) {
        const g = x.createLinearGradient(0, 0, c.width, 0); g.addColorStop(0, b.primary); g.addColorStop(1, b.secondary);
        x.fillStyle = g; x.font = `800 26px ${font}`; spaced(x, suf, (c.width - w2) / 2 + 3, 108, 7);
      }
      return c;
    },
    async logo(b) {
      const c = document.createElement("canvas"); c.width = c.height = 220;
      fit(c.getContext("2d"), await logoImage(b), 4, 4, 212, 212);
      return c;
    },
  };

  /* ---------- page ---------- */
  SAF.pages.marque = async function (c) {
    const S = { data: null, sel: null, cur: null, label: "", hosts: [], dirty: false, tab: "identite", view: "shell", check: null, css: "" };
    const load = async (keep) => {
      S.data = await SAF.get("/api/branding");
      if (!keep || (S.sel && !S.data.profiles.find((p) => p.id === S.sel))) S.sel = S.data.active || (S.data.profiles[0]?.id ?? "");
      pick(S.sel);
    };
    const prof = () => S.data.profiles.find((p) => p.id === S.sel);
    const pick = (id) => {
      S.sel = id;
      const p = prof();
      S.cur = JSON.parse(JSON.stringify(p ? p.brand : S.data.base));
      S.cur.assets = S.cur.assets || {};
      S.cur.nav_labels = S.cur.nav_labels || {};
      S.label = p ? p.label : "Charte de base";
      S.hosts = p ? (p.hosts || []).slice() : [];
      S.dirty = false;
    };
    const readOnly = () => !prof();
    const locked = (k) => (S.data.locked || []).includes(k);
    const publicView = () => ({ ...S.cur, asset_urls: Object.fromEntries(Object.entries(S.cur.assets || {}).map(([k, f]) => [k, "/brand/a/" + f])), rev: prof()?.rev || 0, version: S.data.base.version });

    c.innerHTML = `<div class="page wl">
      <div class="panel wl-bar"><div class="bd row" style="gap:12px;align-items:center">
        <label class="f" style="min-width:260px">Profil de marque<select class="input" id="wlsel"></select></label>
        <div id="wlstate" class="row" style="gap:8px"></div>
        <div class="sp row" style="gap:8px;margin-left:auto">
          <button class="btn sm" id="wlnew">${icon.plus} Nouveau profil</button>
          <button class="btn sm" id="wlimp">Importer un pack</button>
          <button class="btn sm" id="wlexp">Exporter</button>
          <button class="btn sm" id="wlact">Activer</button>
          <button class="btn sm danger" id="wldel">Supprimer</button>
          <button class="btn pri" id="wlsave">Enregistrer</button>
        </div></div></div>
      <div class="wl-grid">
        <div class="wl-edit"><div class="tabs" id="wltabs">${TABS.map((t) => `<button data-t="${t.id}">${esc(t.label)}</button>`).join("")}</div><div id="wlbody"></div></div>
        <div class="wl-side"><div class="panel"><div class="hd"><h3>Aperçu en direct</h3><div class="sp seg" id="wlview">
          <button data-v="shell">Console</button><button data-v="login">Connexion</button><button data-v="grub">GRUB</button><button data-v="boot">Démarrage</button><button data-v="term">Terminal</button></div></div>
          <div class="bd"><div id="wlprev" class="wl-prev"></div><div id="wlcheck" class="mt"></div></div></div></div>
      </div></div>`;
    const input = document.createElement("input");
    input.type = "file";

    const renderBar = () => {
      $("#wlsel").innerHTML = `<option value="">Charte de base${S.data.active ? "" : " — active"}</option>` +
        S.data.profiles.map((p) => `<option value="${esc(p.id)}" ${p.id === S.sel ? "selected" : ""}>${esc(p.label)}${p.active ? " — active" : ""}</option>`).join("");
      $("#wlsel").value = S.sel;
      const p = prof();
      $("#wlstate").innerHTML = (p ? `${p.active ? '<span class="st resolved">Active</span>' : '<span class="st false_positive">Inactive</span>'}
        <span class="hint">révision ${p.rev} · ${fmtDate(p.updated)} · ${esc(p.updated_by)}</span>${(p.hosts || []).length ? `<span class="chip">${esc(p.hosts.join(", "))}</span>` : ""}`
        : `<span class="st ${S.data.active ? "false_positive" : "resolved"}">${S.data.active ? "Inactive" : "Active"}</span><span class="hint">fichier de l'éditeur, non modifiable ici</span>`) +
        (S.dirty ? '<span class="st acknowledged">Modifications non enregistrées</span>' : "");
      $("#wlact").disabled = p ? p.active : !S.data.active;
      $("#wldel").disabled = !p || p.active;
      $("#wlsave").disabled = !p || !S.dirty;
    };

    const fieldHTML = (f) => {
      const v = S.cur[f.k], dis = readOnly() || locked(f.k) ? "disabled" : "", lk = locked(f.k) ? ` <span class="chip" title="Verrouillé par l'éditeur">${icon.lock} verrouillé</span>` : "";
      const hint = f.hint ? `<span class="hint">${esc(f.hint)}</span>` : "";
      const cls = f.full ? "f full" : "f";
      switch (f.type) {
        case "textarea": return `<label class="${cls}">${esc(f.label)}${lk}<textarea class="input" data-k="${f.k}" rows="3" placeholder="${esc(f.ph || "")}" ${dis}>${esc(v || "")}</textarea>${hint}</label>`;
        case "switch": return `<div class="${cls}"><label class="sw"><input type="checkbox" data-k="${f.k}" ${v ? "checked" : ""} ${dis}> ${esc(f.label)}</label>${lk}${hint}</div>`;
        case "seg": return `<div class="${cls}"><span>${esc(f.label)}${lk}</span><div class="seg" data-seg="${f.k}">${f.opts.map(([o, l]) => `<button type="button" data-o="${o}" class="${(v || f.opts[0][0]) === o ? "on" : ""}" ${dis}>${esc(l)}</button>`).join("")}</div>${hint}</div>`;
        case "color": return `<label class="${cls}">${esc(f.label)}${lk}<div class="row" style="gap:8px;flex-wrap:nowrap"><input type="color" class="wl-color" data-k="${f.k}" value="${esc(v || "#b45309")}" ${dis}><input class="input mono" data-k="${f.k}" value="${esc(v || "")}" placeholder="#RRGGBB" ${dis}></div>${hint}</label>`;
        default: return `<label class="${cls}">${esc(f.label)}${lk}<input class="input" type="${f.type === "email" ? "email" : "text"}" data-k="${f.k}" value="${esc(v || "")}" placeholder="${esc(f.ph || "")}" ${dis}>${hint}</label>`;
      }
    };
    const form = (fields) => `<div class="form c2">${fields.map(fieldHTML).join("")}</div>`;

    const CUSTOM = {
      assets: () => `<p class="hint" style="margin-top:0">Fichiers contrôlés à la réception : type réel, taille, dimensions. Les SVG sont assainis (aucun script, aucun lien externe). Chaque fichier est conservé sous son empreinte SHA-256.</p>
        <div class="wl-assets">${["logo", "logo_wide", "favicon", "login_bg", "report_logo", "font", "font_bold", "grub_bg", "boot_logo", "boot_wordmark"].filter((k) => S.data.kinds[k]).map((k) => [k, S.data.kinds[k]]).map(([k, d]) => {
          const f = S.cur.assets[k], url = f ? "/brand/a/" + f : "";
          const prev = !f ? `<span class="hint">aucun</span>` : k.startsWith("font") ? `<span class="wl-font" style="font-family:'wl-${k}'">Aa Éé 0123</span>` : `<img src="${esc(url)}" alt="">`;
          return `<div class="wl-asset"><div class="wl-thumb ${k === "grub_bg" || k === "login_bg" ? "wide" : ""}">${prev}</div><div><b>${esc(d.label)}</b>${locked("assets") ? ` <span class="chip">${icon.lock}</span>` : ""}
            <div class="hint">${esc(d.hint)}</div><div class="hint mono">${esc(d.types.join(", "))} · ${d.max_kb} Ko max${d.exact_w ? ` · ${d.exact_w} × ${d.exact_h}` : d.max_w ? ` · ${d.max_w} × ${d.max_h} max` : ""}</div>
            <div class="row mt" style="gap:6px"><button class="btn sm" data-up="${k}" ${readOnly() || locked("assets") ? "disabled" : ""}>Déposer</button>${f ? `<button class="btn sm" data-rm="${k}" ${readOnly() || locked("assets") ? "disabled" : ""}>Retirer</button>` : ""}</div></div></div>`;
        }).join("")}</div>`,
      colors: () => `<div class="panel"><div class="hd"><h3>Palettes prêtes à l'emploi</h3></div><div class="bd row" style="gap:8px">${PRESETS.map(([n, p], i) => `<button class="btn sm wl-preset" data-p="${i}" ${readOnly() ? "disabled" : ""}><i style="background:linear-gradient(135deg,${p.primary},${p.secondary})"></i>${esc(n)}</button>`).join("")}</div></div>
        <div class="panel mt"><div class="hd"><h3>Couleurs</h3></div><div class="bd form c2">${COLORS.map(([k, l]) => fieldHTML(F(k, l, "color"))).join("")}</div></div>
        <div class="panel mt"><div class="hd"><h3>Thème et typographie</h3></div><div class="bd">${form([
          F("theme", "Thème", "seg", { opts: [["dark", "Sombre"], ["light", "Clair"], ["auto", "Selon le poste"]] }),
          F("density", "Densité", "seg", { opts: [["comfortable", "Confortable"], ["compact", "Compacte"]] }),
          F("font", "Police", "seg", { full: true, opts: [["system", "Système"], ["humanist", "Humaniste"], ["geometric", "Géométrique"], ["serif", "Avec empattements"], ["mono", "Chasse fixe"], ["custom", "Fichier déposé"]] }),
          F("backdrop", "Arrière-plan", "seg", { opts: [["animated", "Animé"], ["grid", "Grille"], ["gradient", "Dégradé"], ["plain", "Uni"]] }),
          F("no_motion", "Aucune animation (accessibilité, postes à distance)", "switch"),
          F("background", "Fond de page (facultatif)", "color"), F("surface", "Fond des panneaux (facultatif)", "color"),
        ])}
        <label class="f mt">Arrondi des angles : <b id="wlrad">${S.cur.radius || 14} px</b><input type="range" min="2" max="28" data-k="radius" value="${S.cur.radius || 14}" ${readOnly() || locked("radius") ? "disabled" : ""}></label></div></div>`,
      console: () => `<div class="panel mt"><div class="hd"><h3>Libellés du menu</h3></div><div class="bd form c2">${Object.entries(NAV_FR()).map(([id, l]) =>
          `<label class="f">${esc(l)}<input class="input" data-nav="${id}" value="${esc(S.cur.nav_labels[id] || "")}" placeholder="${esc(l)}" ${readOnly() || locked("nav_labels") ? "disabled" : ""}></label>`).join("")}</div></div>
        <div class="panel mt"><div class="hd"><h3>CSS personnalisé</h3></div><div class="bd"><p class="hint" style="margin-top:0">Ajouté après le thème. Interdits : @import, expression(), javascript:, url() hors des éléments de la marque (<span class="mono">/brand/a/…</span>). Variables utiles : <span class="mono">--pri --sec --crit --bg --panel --tx --r --sans</span>.</p>
        <textarea aria-label="CSS personnalisée" class="input mono" data-k="custom_css" rows="8" placeholder=".top h1{letter-spacing:.02em}" ${readOnly() || locked("custom_css") ? "disabled" : ""}>${esc(S.cur.custom_css || "")}</textarea></div></div>`,
      system: () => `<div class="panel mt"><div class="hd"><h3>Visuels de démarrage</h3><div class="sp"><button class="btn sm pri" id="wlgen" ${readOnly() ? "disabled" : ""}>Générer depuis la marque</button></div></div><div class="bd">
        <p class="hint" style="margin-top:0">Fond du menu GRUB (1920 × 1080), logo et nom de l'écran de démarrage, dessinés avec le logo, les couleurs et la police de la marque. Vous pouvez aussi déposer vos propres images (onglet Logos et images).</p>
        <div class="row" style="gap:10px">${["grub_bg", "boot_logo", "boot_wordmark"].map((k) => `<div class="wl-thumb ${k === "grub_bg" ? "wide" : ""}" title="${esc(S.data.kinds[k].label)}">${S.cur.assets[k] ? `<img src="/brand/a/${esc(S.cur.assets[k])}" alt="">` : `<span class="hint">${esc(S.data.kinds[k].label)} : aucun</span>`}</div>`).join("")}</div>
        <div class="callout mt">${icon.info || ""} Le profil <b>actif</b> est publié pour le système de l'appliance. Si l'habillage du système est installé (<span class="mono">sentinel-fim-server-setup branding apply</span>), le service <span class="mono">sentinel-fim-branding-sync</span> l'applique seul : menu GRUB, écran de démarrage, bannières, accueil et invite du shell. Rien n'est modifié sur les postes des agents.</div></div></div>`,
      profiles: () => {
        const p = prof();
        const hist = (S.data.history || []).filter((h) => !p || h.profile === p.id);
        return `${p ? `<div class="panel"><div class="hd"><h3>Profil</h3></div><div class="bd form c2">
          <label class="f">Libellé<input class="input" id="wllabel" value="${esc(S.label)}"></label>
          <label class="f">Identifiant<input class="input mono" value="${esc(p.id)}" disabled></label>
          <label class="f full">Noms d'hôte servis avec cette marque (un par ligne)<textarea class="input mono" id="wlhosts" rows="3" placeholder="fim.banque-a.example">${esc(S.hosts.join("\n"))}</textarea>
          <span class="hint">Un même serveur peut présenter une marque par nom d'accès (filiales, clients). Les autres noms reçoivent la marque active. Ajoutez ces noms au certificat (--public-host).</span></label></div></div>` :
          `<div class="callout">La charte de base vient du fichier de l'éditeur (<span class="mono">--brand</span>). Créez un profil pour la personnaliser.</div>`}
          <div class="panel mt"><div class="hd"><h3>Historique ${p ? "du profil" : "des marques"}</h3><span class="hint">${S.data.history.length} révision(s) conservée(s), signées dans le journal d'audit</span></div><div class="bd">
          ${hist.length ? `<table class="tbl"><thead><tr><th>Révision</th><th>Date</th><th>Auteur</th><th>Action</th><th>Profil</th><th></th></tr></thead><tbody>${hist.map((h) => `<tr><td class="mono">${h.rev}</td><td>${fmtDate(h.at)}</td><td>${esc(h.by)}</td><td>${esc(h.action)}</td><td>${esc(h.label)}</td>
            <td>${h.action !== "activation" ? `<button class="btn sm" data-rb="${h.rev}">Restaurer</button>` : ""}</td></tr>`).join("")}</tbody></table>` : `<div class="empty">Aucune révision</div>`}</div></div>
          ${S.data.locked?.length ? `<div class="callout mt">${icon.lock} Champs verrouillés par l'éditeur : <span class="mono">${esc(S.data.locked.join(", "))}</span></div>` : ""}`;
      },
    };

    const renderBody = () => {
      $$("#wltabs button").forEach((b) => b.classList.toggle("on", b.dataset.t === S.tab));
      const t = TABS.find((x) => x.id === S.tab);
      let h = readOnly() && t.id !== "profils" ? `<div class="callout">${icon.lock} Charte de base : lecture seule. <button class="btn sm pri" id="wlfork">Personnaliser (créer un profil)</button></div>` : "";
      if (t.fields) h += `<div class="panel ${h ? "mt" : ""}"><div class="bd">${form(t.fields)}</div></div>`;
      if (t.custom) h += CUSTOM[t.custom]();
      $("#wlbody").innerHTML = h;
      $$('#wlbody [data-k^="font"], #wlbody .wl-font').length && Object.entries(S.cur.assets).forEach(([k, f]) => {
        if (k.startsWith("font")) new FontFace("wl-" + k, `url(/brand/a/${f})`).load().then((ff) => document.fonts.add(ff)).catch(() => {});
      });
      bindBody();
    };

    const set = (k, v) => {
      if (S.cur[k] === v) return;
      if (v === "" || v === false || v === null) delete S.cur[k];
      else S.cur[k] = v;
      changed();
    };
    let tmr;
    const changed = () => {
      S.dirty = true;
      renderBar();
      clearTimeout(tmr);
      tmr = setTimeout(refresh, 250);
    };

    function bindBody() {
      $$("#wlbody [data-k]").forEach((el) => {
        const k = el.dataset.k;
        const ev = el.type === "checkbox" || el.type === "color" || el.type === "range" ? "input" : "input";
        el.addEventListener(ev, () => {
          if (el.type === "checkbox") return set(k, el.checked);
          if (el.type === "range") { $("#wlrad").textContent = el.value + " px"; return set(k, +el.value === 14 ? 0 : +el.value); }
          if (el.type === "color") { $$(`#wlbody input.input[data-k="${k}"]`).forEach((t) => (t.value = el.value)); return set(k, el.value); }
          if (el.classList.contains("mono") && /^#/.test(el.value)) { const cp = $(`#wlbody input[type=color][data-k="${k}"]`); if (cp && /^#[0-9a-f]{6}$/i.test(el.value)) cp.value = el.value; }
          set(k, el.value.trim() === "" ? "" : el.tagName === "TEXTAREA" ? el.value : el.value);
        });
      });
      $$("#wlbody [data-seg]").forEach((sg) => sg.addEventListener("click", (e) => {
        const b = e.target.closest("button[data-o]");
        if (!b || b.disabled) return;
        $$("button", sg).forEach((x) => x.classList.toggle("on", x === b));
        set(sg.dataset.seg, b.dataset.o);
      }));
      $$("#wlbody [data-nav]").forEach((el) => el.addEventListener("input", () => {
        const v = el.value.trim();
        if (v) S.cur.nav_labels[el.dataset.nav] = v;
        else delete S.cur.nav_labels[el.dataset.nav];
        changed();
      }));
      $$("#wlbody .wl-preset").forEach((b) => b.addEventListener("click", () => {
        Object.assign(S.cur, PRESETS[+b.dataset.p][1]);
        changed();
        renderBody();
      }));
      $$("#wlbody [data-up]").forEach((b) => b.addEventListener("click", () => upload(b.dataset.up)));
      $$("#wlbody [data-rm]").forEach((b) => b.addEventListener("click", () => { delete S.cur.assets[b.dataset.rm]; changed(); renderBody(); }));
      $$("#wlbody [data-rb]").forEach((b) => b.addEventListener("click", async () => {
        if (!(await SAF.confirm("Restaurer cette révision ?", "Le profil reprend le contenu de la révision " + b.dataset.rb + " (une nouvelle révision est créée).", "Restaurer", "pri"))) return;
        try { await SAF.post("/api/branding/rollback", { rev: +b.dataset.rb }); SAF.toast("Révision restaurée", "", "ok"); await load(true); full(); afterSave(); } catch (e) { SAF.err(e); }
      }));
      const fk = $("#wlfork");
      if (fk) fk.addEventListener("click", () => newProfile(""));
      const lb = $("#wllabel");
      if (lb) lb.addEventListener("input", () => { S.label = lb.value; changed(); });
      const hs = $("#wlhosts");
      if (hs) hs.addEventListener("input", () => { S.hosts = hs.value.split(/[\s,]+/).filter(Boolean); changed(); });
      const gen = $("#wlgen");
      if (gen) gen.addEventListener("click", generateBoot);
    }

    async function upload(kind) {
      input.accept = S.data.kinds[kind].types.map((t) => "." + t + (t === "jpg" ? ",.jpeg" : "")).join(",");
      input.value = "";
      input.onchange = () => {
        const file = input.files[0];
        if (!file) return;
        const rd = new FileReader();
        rd.onload = async () => {
          try {
            const r = await SAF.post("/api/branding/assets", { kind, name: file.name, data: rd.result });
            S.cur.assets[kind] = r.file;
            (r.warnings || []).forEach((w) => SAF.toast("Fichier accepté", w, "warn"));
            changed();
            renderBody();
          } catch (e) { SAF.err(e); }
        };
        rd.readAsDataURL(file);
      };
      input.click();
    }

    const BOOT = [["grub_bg", "grub"], ["boot_logo", "logo"], ["boot_wordmark", "wordmark"]];
    async function drawBoot(only) {
      for (const [kind, fn] of BOOT) {
        if (only && S.cur.assets[kind]) continue;
        const cv = await SAF.bootArt[fn](S.cur);
        const r = await SAF.post("/api/branding/assets", { kind, name: kind + ".png", data: cv.toDataURL("image/png") });
        S.cur.assets[kind] = r.file;
      }
    }
    async function generateBoot() {
      const btn = $("#wlgen");
      btn.disabled = true;
      try {
        await drawBoot(false);
        SAF.toast("Visuels de démarrage générés", "Enregistrez le profil pour les conserver.", "ok");
        changed();
        renderBody();
        if (S.view === "grub" || S.view === "boot") preview();
      } catch (e) { SAF.err(e); }
      btn.disabled = false;
    }

    /* ---------- preview ---------- */
    let frame = null, frameReady = false;
    async function refresh() {
      try {
        const r = await SAF.post("/api/branding/validate", publicView());
        S.check = r.check;
        S.css = r.css;
      } catch (e) {}
      renderCheck();
      preview();
    }
    function renderCheck() {
      const k = S.check;
      if (!k) return ($("#wlcheck").innerHTML = "");
      const rows = Object.entries(k.contrast || {}).map(([n, v]) => `<tr><td>${esc(n)}</td><td class="mono">${v.toFixed(2)} : 1</td><td>${v >= 4.5 ? '<span class="st resolved">AA</span>' : v >= 3 ? '<span class="st acknowledged">AA grand texte</span>' : '<span class="st new">Insuffisant</span>'}</td></tr>`).join("");
      $("#wlcheck").innerHTML = `${(k.errors || []).map((e) => `<div class="callout crit">${esc(e)}</div>`).join("")}
        ${(k.warnings || []).map((e) => `<div class="callout warn">${esc(e)}</div>`).join("")}
        <details class="mt"><summary class="hint">Lisibilité (WCAG 2.1)</summary><table class="tbl mt"><tbody>${rows}</tbody></table></details>`;
    }
    async function preview() {
      const box = $("#wlprev");
      if (!box) return;
      const b = publicView();
      if (S.view === "shell" || S.view === "login") {
        if (!frame || !box.contains(frame)) {
          box.innerHTML = `<div class="wl-frame"><iframe id="wlframe" src="/?wlpreview=1" title="Aperçu"></iframe></div>`;
          frame = $("#wlframe");
          frameReady = false;
        }
        if (frameReady) frame.contentWindow.postMessage({ type: "saf-brand-preview", brand: b, css: S.css, view: S.view }, location.origin);
        return;
      }
      frame = null;
      if (S.view === "grub") {
        const cv = S.cur.assets.grub_bg ? await loadImg("/brand/a/" + S.cur.assets.grub_bg).catch(() => null) : null;
        const can = cv ? (() => { const c2 = document.createElement("canvas"); c2.width = 1920; c2.height = 1080; c2.getContext("2d").drawImage(cv, 0, 0); return c2; })() : await SAF.bootArt.grub(b);
        const x = can.getContext("2d");
        x.font = '700 22px "DejaVu Sans",sans-serif'; x.fillStyle = b.primary; x.fillText(`${b.os_product || b.name} (Ubuntu 24.04) GNU/Linux`, 935, 400);
        x.font = '400 22px "DejaVu Sans",sans-serif'; x.fillStyle = "#c8d3ea"; x.fillText(`Advanced options for ${b.os_product || b.name}`, 935, 444);
        x.font = '400 15px "DejaVu Sans",sans-serif'; x.fillStyle = "#7f8fb0"; x.fillText("Démarrage automatique dans 5 s", 921, 728);
        x.fillStyle = "#56627d"; x.fillText("↑ ↓ choisir   ·   Entrée démarrer   ·   e modifier   ·   c console", 921, 762);
        box.innerHTML = `<img class="wl-shot" src="${can.toDataURL("image/png")}" alt="">${S.cur.assets.grub_bg ? "" : '<p class="hint">Fond non encore généré : aperçu calculé. Onglet Système → « Générer depuis la marque ».</p>'}`;
      } else if (S.view === "boot") {
        const c2 = document.createElement("canvas"); c2.width = 1920; c2.height = 1080;
        const x = c2.getContext("2d");
        const g = x.createLinearGradient(0, 0, 0, 1080); g.addColorStop(0, "#0b1222"); g.addColorStop(1, "#05080f");
        x.fillStyle = g; x.fillRect(0, 0, 1920, 1080);
        const lg = S.cur.assets.boot_logo ? await loadImg("/brand/a/" + S.cur.assets.boot_logo) : await SAF.bootArt.logo(b);
        x.drawImage(lg, 960 - 110, 432 - 110, 220, 220);
        const wm = S.cur.assets.boot_wordmark ? await loadImg("/brand/a/" + S.cur.assets.boot_wordmark) : await SAF.bootArt.wordmark(b);
        x.drawImage(wm, 960 - wm.width / 2, 432 + 110 + 30);
        x.fillStyle = "#1c2840"; x.beginPath(); x.roundRect(750, 702, 420, 6, 3); x.fill();
        x.fillStyle = b.primary; x.beginPath(); x.roundRect(750, 702, 170, 6, 3); x.fill();
        x.font = '400 17px "DejaVu Sans",sans-serif'; x.fillStyle = "#8ea0c4"; x.textAlign = "center"; x.fillText("Démarrage contrôlé · surveillance d'intégrité active", 960, 745);
        box.innerHTML = `<img class="wl-shot" src="${c2.toDataURL("image/png")}" alt="">`;
      } else if (S.view === "term") {
        const short = (b.short || "").toUpperCase().split("").join(" ");
        box.innerHTML = `<pre class="wl-term"><span style="color:${esc(b.primary)}">  ▄▄████▄▄  </span>  <b>${esc(short)}</b>   <span style="color:${esc(b.primary)}">${esc(b.suffix || "")}</span>
<span style="color:${esc(b.primary)}">██▀▀    ▀▀██</span>  <span class="d">${esc(b.os_welcome || b.tagline || "")} · v${esc(b.version || "")}</span>
<span style="color:${esc(b.secondary)}">██  ▄██▄  ██</span>
<span style="color:${esc(b.secondary)}">██  ▀██▀  ██</span>  <span class="d">Hôte</span>     appliance  ·  10.0.2.15
<span style="color:${esc(b.secondary)}"> ▀██▄  ▄██▀ </span>  <span class="d">Console</span>  https://appliance:8443

<span class="w">${esc(b.os_notice || "")}</span>

appliance login: operateur
<span class="p" style="background:${esc(b.primary)};color:${esc(b.primary ? (SAF.lum(b.primary) > 0.35 ? "#03111b" : "#fff") : "#000")}"> ✱ ${esc(b.prompt_label || b.short || "")} </span> <b>PRODUCTION</b>  <span style="color:#7ee787">operateur@appliance</span>:~
<span style="color:${esc(b.primary)}">›</span> <span class="cur">▌</span></pre>`;
      }
    }
    SAF.lum = (h) => { const n = parseInt(h.slice(1), 16), c = [n >> 16 & 255, n >> 8 & 255, n & 255].map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); }); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
    const onMsg = (e) => {
      if (e.origin === location.origin && e.data?.type === "saf-brand-preview-ready" && frame && e.source === frame.contentWindow) { frameReady = true; preview(); }
    };
    window.addEventListener("message", onMsg);
    SAF.on(() => window.removeEventListener("message", onMsg));

    /* ---------- actions ---------- */
    async function newProfile(from) {
      SAF.modal({ title: "Nouveau profil de marque", body: `<div class="form"><label class="f">Libellé<input class="input" id="npl" placeholder="Banque A — filiale"></label>
        <label class="f">Identifiant (minuscules, chiffres, tirets)<input class="input mono" id="npi" placeholder="banque-a"></label>
        <label class="f">À partir de<select class="input" id="npf"><option value="">Charte de base</option>${S.data.profiles.map((p) => `<option value="${esc(p.id)}" ${p.id === from ? "selected" : ""}>${esc(p.label)}</option>`).join("")}</select></label></div>`,
        actions: [{ label: "Annuler" }, { label: "Créer", cls: "pri", run: async (m) => {
          const label = $("#npl", m).value.trim();
          const id = $("#npi", m).value.trim() || label.toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40);
          const p = await SAF.post("/api/branding/profiles", { id, label, from: $("#npf", m).value });
          await load();
          S.sel = p.id; pick(p.id); full();
        } }] });
      setTimeout(() => { const l = $("#npl"), i = $("#npi"); if (l) l.addEventListener("input", () => (i.placeholder = l.value.toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "banque-a")); }, 0);
    }
    async function afterSave() {
      // the console itself follows the brand it is served with
      const b = await fetch("/api/brand").then((r) => r.json());
      const link = document.querySelector('link[href^="/brand/theme.css"]');
      if (link) link.href = "/brand/theme.css?" + Date.now();
      if (JSON.stringify(b) !== JSON.stringify(SAF.state.brand)) {
        SAF.applyBrand(b);
        SAF.renderShell();
      }
    }
    $("#wlsave").addEventListener("click", async () => {
      const p = prof();
      if (!p) return;
      try {
        // boot images missing: drawn from the brand, so that the system never
        // shows the name of another brand at start-up
        if (BOOT.some(([k]) => !S.cur.assets[k])) await drawBoot(true).catch(() => {});
        const body = { label: S.label, hosts: S.hosts, brand: { ...S.cur } };
        const r = await SAF.put("/api/branding/profiles/" + encodeURIComponent(p.id), body);
        (r.check?.warnings || []).filter((w) => !/verrouill/.test(w)).forEach((w) => SAF.toast("À vérifier", w, "warn"));
        SAF.toast("Profil enregistré", `révision ${r.profile.rev}${p.active ? " — appliqué" : ""}`, "ok");
        await load(true);
        full();
        afterSave();
      } catch (e) { SAF.err(e); }
    });
    $("#wlsel").addEventListener("change", async (e) => {
      if (S.dirty && !(await SAF.confirm("Abandonner les modifications ?", "Les changements non enregistrés de ce profil seront perdus.", "Abandonner"))) return ($("#wlsel").value = S.sel);
      pick(e.target.value);
      full();
    });
    $("#wlnew").addEventListener("click", () => newProfile(S.sel));
    $("#wlact").addEventListener("click", async () => {
      if (S.dirty) return SAF.toast("Enregistrez d'abord", "Le profil a des modifications non enregistrées.", "warn");
      const label = prof()?.label || "la charte de base";
      if (!(await SAF.confirm("Activer « " + label + " » ?", "La console, les rapports, les notifications et le système de l'appliance prennent cette marque (sauf noms d'hôte attribués à un autre profil).", "Activer", "pri"))) return;
      try { await SAF.post("/api/branding/activate", { id: S.sel || "base" }); SAF.toast("Marque activée", label, "ok"); await load(true); full(); afterSave(); } catch (e) { SAF.err(e); }
    });
    $("#wldel").addEventListener("click", async () => {
      const p = prof();
      if (!p || !(await SAF.confirm("Supprimer « " + p.label + " » ?", "Le profil est retiré (son historique reste dans le journal d'audit)."))) return;
      try { await SAF.del("/api/branding/profiles/" + encodeURIComponent(p.id)); await load(); full(); } catch (e) { SAF.err(e); }
    });
    $("#wlexp").addEventListener("click", async () => {
      try {
        const pack = await SAF.get("/api/branding/export?id=" + encodeURIComponent(S.sel || "base"));
        const a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([JSON.stringify(pack, null, 1)], { type: "application/json" }));
        a.download = `marque-${S.sel || "base"}.json`;
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      } catch (e) { SAF.err(e); }
    });
    $("#wlimp").addEventListener("click", () => {
      input.accept = ".json,application/json";
      input.value = "";
      input.onchange = () => {
        const file = input.files[0];
        if (!file) return;
        file.text().then((txt) => {
          let pack;
          try { pack = JSON.parse(txt); } catch (e) { return SAF.toast("Pack illisible", "JSON invalide", "crit"); }
          SAF.modal({ title: "Importer un pack de marque", body: `<p class="dim" style="margin-top:0"><b>${esc(pack.profile?.label || "?")}</b> — ${esc(pack.profile?.brand?.name || "")}<br><span class="hint">exporté le ${esc(fmtDate(pack.exported_at))} par ${esc(pack.exported_by || "?")} · ${Object.keys(pack.assets || {}).length} fichier(s) · ${pack.signature ? "signé" : "non signé"}</span></p>
            <div class="form"><label class="f">Identifiant du profil<input class="input mono" id="ipi" value="${esc(pack.profile?.id === "base" ? "" : pack.profile?.id || "")}"></label>
            <label class="sw"><input type="checkbox" id="ipa"> Activer après l'import</label></div>`,
            actions: [{ label: "Annuler" }, { label: "Importer", cls: "pri", run: async (m) => {
              const r = await SAF.post("/api/branding/import", { pack, id: $("#ipi", m).value.trim(), activate: $("#ipa", m).checked });
              (r.notes || []).forEach((n) => SAF.toast("Import", n, /refus|non repris|absent/.test(n) ? "warn" : ""));
              await load();
              pick(r.profile.id);
              full();
              afterSave();
            } }] });
        });
      };
      input.click();
    });
    $("#wltabs").addEventListener("click", (e) => { const b = e.target.closest("button[data-t]"); if (b) { S.tab = b.dataset.t; renderBody(); } });
    $("#wlview").addEventListener("click", (e) => {
      const b = e.target.closest("button[data-v]");
      if (!b) return;
      S.view = b.dataset.v;
      $$("#wlview button").forEach((x) => x.classList.toggle("on", x === b));
      preview();
    });
    const full = () => { renderBar(); renderBody(); refresh(); };
    await load();
    $$("#wlview button").forEach((x) => x.classList.toggle("on", x.dataset.v === S.view));
    full();
  };
})();
