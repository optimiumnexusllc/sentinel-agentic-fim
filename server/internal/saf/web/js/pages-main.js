/* SENTINEL-AGENTIC-FIM — dashboard, alerts, events. © Optimium Nexus LLC. */
"use strict";
(function () {
  const { esc, $, $$, icon } = SAF;

  /* ================= DASHBOARD ================= */
  SAF.pages.dashboard = async function (c) {
    const d = await SAF.get("/api/dashboard");
    const k = d.kpi;
    const tl = d.timeline;
    const sparkU = tl.map((b) => b.unauthorized), sparkA = tl.map((b) => b.authorized);
    c.innerHTML = `<div class="page">
      <div class="grid g-kpi">
        ${kpi("Posture de sécurité", `<span data-n="${k.posture}">0</span><small>/100</small>`, `Couverture ${k.coverage_pct}% · Références ${k.baseline_coverage_pct}%`, "shield", k.posture >= 70 ? "ok" : "")}
        ${kpi("Alertes ouvertes", `<span data-n="${k.alerts_open}">0</span>`, `${k.alerts_by_severity.critical} critique(s) · ${k.alerts_by_severity.high} élevée(s)`, "alert", k.alerts_by_severity.critical ? "crit" : "")}
        ${kpi("Non autorisées 24 h", `<span data-n="${k.unauthorized_24h}">0</span>`, `${k.authorized_24h} couvertes par un changement`, "bolt", "", SAF.spark(sparkU, "var(--crit)"))}
        ${kpi("Événements 24 h", `<span data-n="${k.events_24h}">0</span>`, `${k.blocked_24h} écriture(s) bloquée(s) par le noyau`, "events", "vio", SAF.spark(tl.map((b) => b.authorized + b.unauthorized), "var(--sec)"))}
        ${kpi("Actifs surveillés", `<span data-n="${k.online}">0</span><small>/ ${k.hosts}</small>`, `${k.realtime} capteur(s) eBPF temps réel`, "hosts", "ok")}
        ${kpi("Prise en charge", esc(SAF.fmtMin(k.mtta_min)), `SLA respecté : ${k.sla_pct}% · Résolution ${SAF.fmtMin(k.mttr_min)}`, "radar")}
      </div>
      <div class="grid g-dash mt">
        <div class="panel"><div class="hd"><h3>Activité d'intégrité · 24 h</h3><div class="sp legend"><span><i style="background:var(--crit)"></i>Non autorisée</span><span><i style="background:var(--pri)"></i>Autorisée</span></div></div><div class="bd"><div id="area"></div></div></div>
        <div class="panel"><div class="hd"><h3>Posture</h3><div class="sp"><span class="chip">${k.audit_ok ? `<span class="dot on"></span> Journal d'audit intègre` : `<span class="dot" style="background:var(--crit)"></span> Journal d'audit rompu`}</span></div></div>
          <div class="bd gauge-wrap">${SAF.gauge(k.posture, "POSTURE")}
            <div class="gauge-legend" style="flex:1">
              <div class="l"><span class="dim">Agents en ligne</span><b>${k.coverage_pct}%</b></div>
              <div class="l"><span class="dim">Actifs avec référence signée</span><b>${k.baseline_coverage_pct}%</b></div>
              <div class="l"><span class="dim">Alertes traitées dans le SLA</span><b>${k.sla_pct}%</b></div>
              <div class="l"><span class="dim">Changements actifs</span><b>${k.changes_active}</b></div>
              <div class="l"><span class="dim">Écarts de référence</span><b style="color:${k.drift ? "var(--hi)" : "inherit"}">${k.drift}</b></div>
            </div></div>
          <div class="bd" style="padding-top:0">${SAF.sevStack(k.alerts_by_severity)}</div></div>
      </div>
      <div class="grid g-dash mt">
        <div class="panel"><div class="hd"><h3>Gouvernance & conformité continue</h3></div><div class="bd"><div class="gov">
          <a href="#/approbations"><b style="color:${k.pending_approvals ? "var(--sec)" : "inherit"}">${k.pending_approvals}</b><span>Approbations en attente</span></a>
          <a href="#/alertes"><b style="color:${k.health_open ? "var(--crit)" : "var(--ok)"}">${k.health_open}</b><span>Capteurs défaillants (10.7.2)</span></a>
          <a href="#/paiement"><b style="color:${k.pending_scripts ? "var(--hi)" : "inherit"}">${k.pending_scripts}</b><span>Scripts de paiement à autoriser</span></a>
          <a href="#/evenements"><b>${SAF.fmtN(k.versions)}</b><span>Versions de contenu</span></a></div></div></div>
        <div class="panel"><div class="hd"><h3>Échéances réglementaires DORA</h3></div><div class="bd">${(d.deadlines || []).length ? d.deadlines.map((x) => `<a class="deadline" href="#/alertes/${esc(x.alert_id)}" style="color:inherit"><span><b>#${x.seq}</b> ${esc(x.stage)}<div class="hint trunc" style="max-width:300px">${esc(x.title)}</div></span><span>${SAF.countdown(x.due)}</span></a>`).join("") : `<div class="hint">Aucun incident majeur en cours de notification.</div>`}</div></div>
      </div>
      <div class="grid g-dash mt">
        <div class="panel"><div class="hd"><h3>Flux temps réel</h3><div class="sp"><a class="btn sm ghost" href="#/evenements">Tout voir</a></div></div><div class="bd"><div class="feed" id="feed"><div class="empty">En attente d'événements…</div></div></div></div>
        <div class="panel"><div class="hd"><h3>Dernières alertes</h3><div class="sp"><a class="btn sm ghost" href="#/alertes">Tout voir</a></div></div><div class="bd" id="recent"></div></div>
      </div>
      <div class="grid g3 mt">
        <div class="panel"><div class="hd"><h3>Techniques MITRE ATT&amp;CK · 7 j</h3></div><div class="bd">${SAF.bars(d.mitre, (x) => `<span class="chip mitre">${esc(x)}</span>`)}</div></div>
        <div class="panel"><div class="hd"><h3>Fichiers les plus modifiés sans autorisation</h3></div><div class="bd">${SAF.bars(d.top_paths, (x) => `<span class="path">${esc(x)}</span>`)}</div></div>
        <div class="panel"><div class="hd"><h3>Actifs les plus exposés</h3></div><div class="bd">${SAF.bars(d.top_hosts, (x) => esc(x))}</div></div>
      </div>
      <div class="grid g2 mt">
        <div class="panel"><div class="hd"><h3>Carte de chaleur · catégorie × criticité</h3></div><div class="bd">${SAF.heatmap(d.heatmap)}</div></div>
        <div class="panel"><div class="hd"><h3>Sources de détection · 24 h</h3></div><div class="bd">${SAF.bars(Object.entries(d.sources).map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count), (x) => esc(SAF.SRC_FR[x] || x))}</div></div>
      </div></div>`;
    $$("[data-n]", c).forEach((el) => SAF.countUp(el, +el.dataset.n));
    SAF.area($("#area", c), tl, [{ key: "unauthorized", label: "Non autorisées", color: SAF.cssVar("--crit") }, { key: "authorized", label: "Autorisées", color: SAF.cssVar("--pri") }]);
    const recent = $("#recent", c);
    const drawRecent = (list) => {
      recent.innerHTML = list.length ? list.map((a) => `<a class="feed it" style="display:grid;grid-template-columns:auto 1fr auto;gap:10px;align-items:center;padding:9px 4px;border-bottom:1px dashed rgba(var(--line-rgb),.09);color:inherit" href="#/alertes/${esc(a.id)}">${SAF.sev(a.severity)}<div style="min-width:0"><div class="trunc"><b>#${a.seq}</b> ${esc(a.title)}</div><div class="m muted trunc">${esc(a.hostname)} · <span class="mono">${esc(a.path)}</span></div></div>${SAF.st(a.status)}</a>`).join("") : `<div class="empty">Aucune alerte — tout est calme.</div>`;
    };
    drawRecent(d.recent_alerts || []);
    const feed = $("#feed", c);
    try {
      const evs = await SAF.get("/api/events?limit=25");
      if (evs.length) feed.innerHTML = evs.map(feedItem).join("");
    } catch (e) {}
    SAF.on((m) => {
      if (m.type === "event") {
        if (feed.querySelector(".empty")) feed.innerHTML = "";
        const prev = feed.querySelector(`[data-ev="${CSS.escape(m.data.id)}"]`);
        if (prev) { prev.outerHTML = feedItem(m.data); return; }
        feed.insertAdjacentHTML("afterbegin", feedItem(m.data));
        while (feed.children.length > 60) feed.lastChild.remove();
      }
      if (m.type === "alert") {
        clearTimeout(SAF._rt);
        SAF._rt = setTimeout(async () => { try { const x = await SAF.get("/api/dashboard"); drawRecent(x.recent_alerts || []); } catch (e) {} }, 1200);
      }
    });
  };
  function kpi(label, val, sub, ic, cls = "", spark = "") {
    return `<div class="panel kpi ${cls}"><div class="ic">${icon[ic]}</div><div class="lb">${esc(label)}</div><div class="v">${val}</div><div class="sub">${esc(sub)}</div>${spark}</div>`;
  }
  function feedItem(e) {
    const t = new Date(e.ts);
    return `<div class="it" data-ev="${esc(e.id)}">${SAF.sev(e.severity)}<div style="min-width:0"><div class="p" title="${esc(e.path)}">${esc(e.path)}</div><div class="m">${esc(e.hostname)} · ${SAF.ACT_FR[e.action] || esc(e.action)}${e.process ? " · " + esc(e.process.split("/").pop()) : ""}${e.authorized ? ` · <span style="color:var(--pri)">${esc(e.change_ref)}</span>` : ""}${e.blocked ? ' · <b style="color:var(--ok)">BLOQUÉ</b>' : ""}</div></div><span class="t">${String(t.getHours()).padStart(2, "0")}:${String(t.getMinutes()).padStart(2, "0")}:${String(t.getSeconds()).padStart(2, "0")}</span></div>`;
  }
  document.addEventListener("click", (e) => {
    const it = e.target.closest("[data-ev]");
    if (it) SAF.showEvent(it.dataset.ev);
  });

  /* ================= ALERTS ================= */
  SAF.pages.alertes = async function (c, rest) {
    if (rest[0]) return alertDetail(c, rest[0]);
    const f = SAF.state.alertFilter || (SAF.state.alertFilter = { status: "open", severity: "", q: "" });
    c.innerHTML = `<div class="page"><div class="panel"><div class="hd"><h3>File de triage</h3>
      <div class="sp"><div class="seg" id="fst">${[["open", "Ouvertes"], ["new", "Nouvelles"], ["investigating", "En cours"], ["closed", "Closes"], ["", "Toutes"]].map(([v, l]) => `<button data-v="${v}" class="${f.status === v ? "on" : ""}">${l}</button>`).join("")}</div>
      <select aria-label="Sévérité" class="input" id="fsev"><option value="">Toutes sévérités</option>${["critical", "high", "medium", "low"].map((s) => `<option value="${s}" ${f.severity === s ? "selected" : ""}>${SAF.SEV_FR[s]}</option>`).join("")}</select>
      <input aria-label="Rechercher" class="input" id="fq" placeholder="Rechercher…" value="${esc(f.q)}" style="width:220px"></div></div>
      <div class="bd"><div class="row mb" id="bulk" hidden><span class="dim" id="bulkn"></span>
        ${SAF.can("analyst") ? `<button class="btn sm" data-b="acknowledged">Prendre en charge</button><button class="btn sm ok" data-b="resolved">Résoudre</button><button class="btn sm" data-b="false_positive">Faux positif</button>` : ""}</div>
        <div id="list"></div></div></div></div>`;
    const load = async () => {
      const rows = await SAF.get(`/api/alerts?status=${encodeURIComponent(f.status)}&severity=${encodeURIComponent(f.severity)}&q=${encodeURIComponent(f.q)}`);
      const list = $("#list", c);
      const arch = rows.filter((e) => e.archived).length;
      list.innerHTML = (arch ? `<div class="hint" style="margin-bottom:8px">${icon.clock || ""} ${arch} événement(s) lu(s) dans l'archive (segments scellés et compressés)</div>` : "") + SAF.table(
        [
          { h: `<input aria-label="Tout sélectionner" type="checkbox" id="all">`, w: "34px", f: (a) => `<input aria-label="Sélectionner l'alerte" type="checkbox" class="sel" value="${esc(a.id)}">` },
          { h: "Sévérité", w: "110px", f: (a) => SAF.sev(a.severity) },
          { h: "Alerte", f: (a) => `<div><b class="mono muted">#${a.seq}</b> <b>${esc(a.title)}</b></div><div class="path trunc" style="max-width:520px">${esc(a.path)}</div>` },
          { h: "Actif", f: (a) => `${esc(a.hostname)}<div class="muted" style="font-size:12px">${esc(a.group)}</div>` },
          { h: "Risque", w: "120px", f: (a) => SAF.risk(a.risk) },
          { h: "Agent IA", f: (a) => (a.analysis ? `<span class="verdict ${esc(a.analysis.verdict)}">${esc(SAF.VERDICT_FR[a.analysis.verdict])}</span>` : "") },
          { h: "MITRE", f: (a) => SAF.mitre(a.mitre) },
          { h: "Év.", w: "50px", f: (a) => `<span class="mono">${a.count}</span>` },
          { h: "Statut", f: (a) => SAF.st(a.status) + (a.assignee ? `<div class="muted" style="font-size:11.5px">→ ${esc(a.assignee)}</div>` : "") },
          { h: "Mise à jour", f: (a) => `<span class="muted" title="${SAF.fmtDate(a.updated_at)}">${SAF.ago(a.updated_at)}</span>` },
        ],
        rows,
        { click: true, empty: "Aucune alerte pour ces critères." }
      );
      SAF.bindRows(list, rows, (a) => SAF.go(`#/alertes/${a.id}`));
      const sync = () => {
        const n = $$(".sel:checked", list).length;
        $("#bulk", c).hidden = n === 0;
        $("#bulkn", c).textContent = `${n} sélectionnée(s)`;
      };
      $$(".sel", list).forEach((x) => x.addEventListener("change", sync));
      $("#all", list)?.addEventListener("change", (e) => { $$(".sel", list).forEach((x) => (x.checked = e.target.checked)); sync(); });
    };
    $$("#fst button", c).forEach((b) => b.addEventListener("click", () => { f.status = b.dataset.v; $$("#fst button", c).forEach((x) => x.classList.toggle("on", x === b)); load(); }));
    $("#fsev", c).addEventListener("change", (e) => { f.severity = e.target.value; load(); });
    $("#fq", c).addEventListener("input", SAF.debounce((e) => { f.q = e.target.value; load(); }));
    $$("[data-b]", c).forEach((b) => b.addEventListener("click", async () => {
      const ids = $$(".sel:checked", c).map((x) => x.value);
      try { await SAF.post("/api/alerts/bulk", { ids, status: b.dataset.b, resolution: "Traitement groupé" }); SAF.toast(`${ids.length} alerte(s) mise(s) à jour`, "", "ok"); load(); SAF.refreshBadge(); } catch (e) { SAF.err(e); }
    }));
    await load();
    SAF.on((m) => { if (m.type === "alert") { clearTimeout(SAF._al); SAF._al = setTimeout(load, 1000); } });
  };

  async function alertDetail(c, id) {
    const d = await SAF.get(`/api/alerts/${encodeURIComponent(id)}`);
    const a = d.alert, an = a.analysis || {}, h = d.host || {};
    const canA = SAF.can("analyst");
    const closed = ["resolved", "false_positive", "authorized"].includes(a.status);
    c.innerHTML = `<div class="page">
      <div class="row mb"><a class="btn ghost sm" href="#/alertes">← File de triage</a></div>
      <div class="panel"><div class="bd ahead">
        <div>${SAF.gauge(a.risk, "RISQUE", 128)}</div>
        <div style="min-width:0"><div class="row">${SAF.sev(a.severity)} ${SAF.st(a.status)} <span class="mono muted">#${a.seq}</span> ${SAF.mitre(a.mitre)}</div>
          <h2 style="margin:8px 0 4px;font-size:20px">${esc(a.title)}</h2>
          <div class="path" style="font-size:13.5px">${esc(a.path)}</div>
          <div class="muted mt" style="margin-top:6px">${esc(a.hostname)} · ${esc(a.group)} · ${esc(a.category)} · ouverte ${SAF.ago(a.created_at)} · ${a.count} événement(s)${a.assignee ? " · assignée à " + esc(a.assignee) : ""}${a.ticket_ref ? " · ticket " + esc(a.ticket_ref) : ""}</div></div>
        <div class="row" style="flex-direction:column;align-items:stretch;gap:8px">${canA && !closed ? `
          ${a.status === "new" ? `<button class="btn pri" data-st="acknowledged">${icon.check} Prendre en charge</button>` : ""}
          ${a.status !== "investigating" ? `<button class="btn" data-st="investigating">${icon.eye} Investiguer</button>` : ""}
          <button class="btn ok" data-res="resolved">Résoudre</button>
          <button class="btn" data-res="false_positive">Faux positif</button>
          <button class="btn" data-res="authorized">Changement légitime</button>
          ${a.kind ? "" : `<button class="btn" id="promote">${icon.baseline} Accepter dans la référence</button>`}` : canA ? `<button class="btn" data-st="new">Rouvrir</button>` : ""}</div>
      </div></div>
      <div class="grid g-dash mt">
        <div>
          <div class="agent"><div class="tt">${icon.brain} Analyse de l'agent <span class="verdict ${esc(an.verdict)}" style="margin-left:auto">${esc(SAF.VERDICT_FR[an.verdict] || "—")} · ${an.confidence || 0}%</span></div>
            <p>${esc(an.summary || "Analyse en cours…")}</p>
            ${an.ai_disagreement ? `<div class="callout mt" style="border-color:rgba(var(--warn-rgb),.45)">${icon.alert} ${esc(an.ai_disagreement)}</div>` : ""}
            ${an.ai_error ? `<div class="callout bad mt">IA on-premise indisponible : ${esc(an.ai_error)} — analyse du système expert affichée.</div>` : ""}
            ${(an.evidence || []).length ? `<div class="mt"><div class="hint">Faits établis par l'enquête</div><ul class="clean">${an.evidence.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : ""}
            <div class="row" style="margin-top:10px;gap:8px"><span class="hint">Produit par ${esc(an.generated_by || "agent")} · ${SAF.fmtDate(an.generated_at)}${an.ai_model ? ` · ${(an.ai_trace || []).length} outil(s) · ${((an.ai_ms || 0) / 1000).toFixed(1)} s` : ""}</span>
              <span style="margin-left:auto" class="row">${(an.ai_trace || []).length ? `<button class="btn sm ghost" id="trace">${icon.eye} Enquête de l'IA</button>` : ""}${canA && d.ai ? `<button class="btn sm" id="aiinv">${icon.brain} ${an.ai_model ? "Relancer l'enquête IA" : "Enquête IA"}</button>` : ""}</span></div></div>
          ${canA && d.ai ? `<div class="panel mt"><div class="hd"><h3>${icon.brain.replace("<svg", '<svg width="15" height="15" style="vertical-align:-2px;margin-right:6px"')}Interroger l'IA on-premise</h3></div><div class="bd"><div class="row"><input aria-label="Question à l’IA sur cette alerte" class="input" id="ask" placeholder="Ex. : ce processus a-t-il déjà modifié ce fichier ? un changement couvre-t-il cette intervention ?" style="flex:1"><button class="btn pri" id="askb">Demander</button></div><div id="askr" class="mt"></div></div></div>` : ""}
          <div class="grid g2 mt">
            <div class="panel"><div class="hd"><h3>Hypothèses</h3></div><div class="bd"><ul class="clean v">${(an.hypotheses || []).map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div></div>
            <div class="panel"><div class="hd"><h3>Actions recommandées</h3></div><div class="bd"><ul class="clean g">${(an.actions || []).map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div></div>
          </div>
          <div class="panel mt"><div class="hd"><h3>Contexte collecté automatiquement</h3><div class="sp">${canA ? `${h.virtual ? "" : `<button class="btn sm" id="inv">${icon.radar} Relancer la collecte</button><button class="btn sm" id="collect">${icon.download} Collecter le fichier</button>`}<button class="btn sm" id="rean">${icon.brain} Réanalyser</button>` : ""}</div></div>
            <div class="bd">${(an.context || []).length ? `<ul class="clean">${an.context.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : `<div class="hint">${h.virtual ? "Page surveillée à distance : consultez l'inventaire des scripts depuis la rubrique Pages de paiement." : "La collecte démarre automatiquement pour les alertes élevées et critiques dès que l'agent de l'hôte répond."}</div>`}
            ${(d.investigations || []).length ? `<div class="mt">${d.investigations.map((q) => `<button class="btn sm ghost" data-q="${esc(q.id)}">${esc(q.label)} · ${esc(q.status)}</button>`).join(" ")}</div>` : ""}
            ${(d.carves || []).length ? `<div class="mt">${d.carves.map((cv) => cv.status === "complete" ? `<a class="btn sm ok" href="/api/carves/${esc(cv.id)}/download">${icon.download} Fichier collecté (${esc(cv.sha256.slice(0, 12))}…)</a>` : `<span class="chip">Collecte ${esc(cv.status)}</span>`).join(" ")}</div>` : ""}</div></div>
          ${(() => { const ve = d.events.find((e) => e.version_id); return ve ? `<div class="panel mt"><div class="hd"><h3>Différence de contenu</h3><div class="sp"><button class="btn sm" id="fullv">${icon.diff} Ouvrir le visualiseur</button></div></div><div class="bd" id="vdiff" data-v="${esc(ve.version_id)}"><span class="spin"></span></div></div>` : ""; })()}
          <div id="incp"></div>
          <div class="panel mt"><div class="hd"><h3>Chronologie des événements</h3></div><div class="bd"><div class="tl">${d.events.map((e) => `<div class="e" data-ev="${esc(e.id)}" style="cursor:pointer"><div class="row" style="gap:8px">${SAF.act(e.action)} <span class="mono muted">${SAF.fmtDate(e.ts, true)}</span> ${SAF.src(e.source)} ${e.blocked ? '<span class="chip" style="color:var(--ok)">bloqué</span>' : ""}</div>
            <div class="dim" style="margin-top:4px">${e.process ? `Processus <span class="mono">${esc(e.process)}</span>${e.pid ? ` (pid ${e.pid})` : ""} · ` : ""}${e.identity ? `${SAF.whoShort(e)} · ` : e.user ? `compte ${esc(e.user)} · ` : ""}${e.sha256 ? `SHA-256 <span class="mono">${esc(e.sha256.slice(0, 16))}…</span>` : ""}</div></div>`).join("")}</div></div></div>
        </div>
        <div>
          <div class="panel"><div class="hd"><h3>Actif</h3><div class="sp"><a class="btn sm ghost" href="#/parc/${esc(h.id || "")}">Fiche</a></div></div><div class="bd"><dl class="kv">
            <dt>Hôte</dt><dd>${esc(h.hostname)}</dd><dt>Plateforme</dt><dd>${SAF.plat(h.platform)} ${esc(h.os_name || "")} ${esc(h.os_version || "")}</dd>
            <dt>Groupe</dt><dd>${esc(h.group)}</dd><dt>Criticité métier</dt><dd>${"●".repeat(h.criticality || 0)}${"○".repeat(4 - (h.criticality || 0))}</dd>
            <dt>Propriétaire</dt><dd>${esc(h.owner || "—")}</dd><dt>Adresse IP</dt><dd class="mono">${esc(h.ip || "—")}</dd>
            <dt>Capteur temps réel</dt><dd>${h.realtime_sensor ? `<span class="dot on"></span> eBPF ${esc(h.realtime_version || "")}` : "—"}</dd></dl></div></div>
          ${canA ? `<div class="panel mt"><div class="hd"><h3>Assignation</h3></div><div class="bd row"><input aria-label="Analyste" class="input" id="asg" placeholder="Analyste" value="${esc(a.assignee || "")}" style="flex:1"><button class="btn" id="asgb">Assigner</button><button class="btn ghost" id="asgme">Moi</button></div></div>` : ""}
          <div class="panel mt"><div class="hd"><h3>Notes & historique</h3></div><div class="bd">
            ${canA ? `<div class="row mb"><input aria-label="Ajouter une note d'investigation" class="input" id="note" placeholder="Ajouter une note d'investigation…" style="flex:1"><button class="btn" id="noteb">Ajouter</button></div>` : ""}
            <div class="tl">${(a.notes || []).slice().reverse().map((n) => `<div class="e n"><div class="muted" style="font-size:11.5px">${SAF.fmtDate(n.ts)} · <b>${esc(n.author)}</b></div><div>${esc(n.text)}</div></div>`).join("") || `<div class="hint">Aucune note.</div>`}</div></div></div>
        </div>
      </div></div>`;
    const reload = () => alertDetail(c, id);
    const setStatus = async (status, resolution = "", ticket = "") => {
      try { await SAF.post(`/api/alerts/${id}/status`, { status, resolution, ticket }); SAF.toast("Alerte mise à jour", "", "ok"); SAF.refreshBadge(); reload(); } catch (e) { SAF.err(e); }
    };
    $$("[data-st]", c).forEach((b) => b.addEventListener("click", () => setStatus(b.dataset.st)));
    $$("[data-res]", c).forEach((b) => b.addEventListener("click", () => {
      const st = b.dataset.res;
      SAF.modal({
        title: { resolved: "Résoudre l'alerte", false_positive: "Classer en faux positif", authorized: "Déclarer un changement légitime" }[st],
        body: `<div class="form"><label class="f">Justification (tracée dans le journal d'audit)<textarea class="input" id="why" style="font-family:var(--sans)" required></textarea></label>${st === "authorized" ? `<label class="f">Référence du ticket de changement<input class="input" id="tk" placeholder="CHG0012345"></label>` : ""}</div>`,
        actions: [{ label: "Annuler" }, { label: "Valider", cls: "pri", run: async (m) => { const why = $("#why", m).value.trim(); if (!why) throw new Error("Justification obligatoire"); await setStatus(st, why, $("#tk", m)?.value || ""); } }],
      });
    }));
    $("#asgb", c)?.addEventListener("click", async () => { try { await SAF.post(`/api/alerts/${id}/assign`, { assignee: $("#asg", c).value }); reload(); } catch (e) { SAF.err(e); } });
    $("#asgme", c)?.addEventListener("click", async () => { try { await SAF.post(`/api/alerts/${id}/assign`, { assignee: SAF.state.me.username }); reload(); } catch (e) { SAF.err(e); } });
    $("#noteb", c)?.addEventListener("click", async () => { try { await SAF.post(`/api/alerts/${id}/note`, { text: $("#note", c).value }); reload(); } catch (e) { SAF.err(e); } });
    $("#inv", c)?.addEventListener("click", async () => { try { await SAF.post(`/api/alerts/${id}/investigate`); SAF.toast("Collecte lancée", "Les résultats apparaîtront dès la réponse de l'agent.", "ok"); } catch (e) { SAF.err(e); } });
    $("#trace", c)?.addEventListener("click", () => SAF.drawer("Enquête de l'IA on-premise", `<p class="hint">Modèle ${esc(an.ai_model)} · ${SAF.fmtDate(an.ai_at)} · chaque étape est un outil en lecture seule exécuté par la plateforme ; les résultats sont masqués (secrets) avant envoi au modèle.</p><div class="tl">${(an.ai_trace || []).map((s, i) => `<div class="e"><div class="row" style="gap:8px"><span class="chip">${i + 1}</span><b class="mono">${esc(s.tool)}</b>${s.args ? `<span class="mono muted">${esc(s.args)}</span>` : ""}<span class="muted" style="margin-left:auto">${s.ms} ms · ${s.bytes} o</span></div>${s.error ? `<div style="color:#ff8fa3">${esc(s.error)}</div>` : `<div class="mono muted" style="font-size:11.5px;word-break:break-all">${esc(s.result)}</div>`}</div>`).join("")}</div>`));
    $("#aiinv", c)?.addEventListener("click", async (e) => {
      e.target.disabled = true;
      SAF.toast("Enquête IA lancée", "Le modèle interroge les outils de la plateforme…", "info");
      try { await SAF.post(`/api/alerts/${id}/ai`); SAF.toast("Enquête IA terminée", "", "ok"); reload(); } catch (err) { SAF.err(err); e.target.disabled = false; }
    });
    const ask = async () => {
      const q = $("#ask", c).value.trim();
      if (!q) return;
      const out = $("#askr", c);
      out.innerHTML = `<div class="row"><span class="spin"></span><span class="hint">L'IA enquête…</span></div>`;
      try {
        const r = await SAF.post(`/api/alerts/${id}/ask`, { question: q });
        out.innerHTML = `<div class="agent" style="margin:0"><p style="white-space:pre-wrap">${esc(r.answer)}</p><div class="hint">${esc(r.model)} · ${(r.trace || []).map((s) => esc(s.tool)).join(" → ") || "sans outil"}</div></div>`;
      } catch (err) { out.innerHTML = `<div class="callout bad">${esc(err.message)}</div>`; }
    };
    $("#askb", c)?.addEventListener("click", ask);
    $("#ask", c)?.addEventListener("keydown", (e) => { if (e.key === "Enter") ask(); });
    $("#rean", c)?.addEventListener("click", async () => { try { await SAF.post(`/api/alerts/${id}/reanalyze`); reload(); } catch (e) { SAF.err(e); } });
    $("#collect", c)?.addEventListener("click", async () => { try { await SAF.post(`/api/alerts/${id}/collect`); SAF.toast("Collecte du fichier demandée", "Le fichier sera téléchargeable ici une fois transféré par l'agent.", "ok"); } catch (e) { SAF.err(e); } });
    $$("[data-q]", c).forEach((b) => b.addEventListener("click", () => SAF.showQuery(b.dataset.q)));
    const ip = SAF.incidentPanel(a, reload);
    $("#incp", c).innerHTML = ip.html;
    ip.bind(c);
    const vd = $("#vdiff", c);
    if (vd) {
      SAF.get(`/api/versions/${encodeURIComponent(vd.dataset.v)}`).then((v) => {
        vd.innerHTML = (v.version.findings || []).map((f) => `<span class="chip" style="color:var(--crit-tx);border-color:rgba(var(--crit-rgb),.4);margin:0 6px 8px 0">${esc(f)}</span>`).join("") +
          (v.version.prev_id ? SAF.renderDiff(v.diff) : `<div class="hint">Première version capturée de ce fichier (${v.version.redacted} secret(s) masqué(s)).</div><pre class="code" style="max-height:240px">${esc(v.content.slice(0, 4000))}</pre>`);
      }).catch((e) => (vd.innerHTML = `<div class="hint">${esc(e.message)}</div>`));
      $("#fullv", c).addEventListener("click", () => SAF.showVersion(vd.dataset.v));
    }
    $("#promote", c)?.addEventListener("click", () => SAF.modal({
      title: "Accepter le changement dans la référence signée",
      body: `<div class="form"><p class="hint" style="margin:0">L'empreinte actuelle de <span class="mono">${esc(a.path)}</span> devient la nouvelle référence (nouvelle version signée, chaînée à la précédente) et l'alerte est close. Soumis au principe des quatre yeux.</p>
        <label class="f">Justification<textarea class="input" id="j" style="font-family:var(--sans)"></textarea></label><label class="f">Ticket de changement<input class="input" id="t" placeholder="CHG0012345"></label></div>`,
      actions: [{ label: "Annuler" }, { label: "Accepter", cls: "pri", run: async (m) => { await SAF.post(`/api/alerts/${id}/promote`, { justification: $("#j", m).value, ticket: $("#t", m).value }); SAF.toast("Référence mise à jour", "", "ok"); reload(); } }],
    }));
    SAF.on((m) => { if ((m.type === "alert" && m.data.id === id) || (m.type === "carve")) { clearTimeout(SAF._ad); SAF._ad = setTimeout(reload, 800); } });
  }

  SAF.showQuery = async function (qid) {
    const q = await SAF.get(`/api/queries/${encodeURIComponent(qid)}`);
    const rows = q.rows || [];
    const cols = rows.length ? Object.keys(rows[0]) : [];
    SAF.drawer(esc(q.label || "Requête"), `<pre class="code mb">${esc(q.sql)}</pre><div class="row mb">${SAF.st(q.status === "done" ? "resolved" : "acknowledged")} <span class="muted">${esc(q.status)} · ${rows.length} ligne(s) ${q.error ? "· " + esc(q.error) : ""}</span></div>
      ${SAF.table(cols.map((k) => ({ h: esc(k), f: (r) => `<span class="mono">${esc(r[k])}</span>` })), rows, { empty: "Aucun résultat (encore)." })}`);
  };

  /* ================= EVENTS ================= */
  SAF.pages.evenements = async function (c) {
    const f = SAF.state.evFilter || (SAF.state.evFilter = { q: "", severity: "", action: "", authorized: "", hours: 24, source: "", from: "", to: "" });
    if (SAF.routeQuery?.get("q")) Object.assign(f, { q: SAF.routeQuery.get("q"), hours: 0 });
    c.innerHTML = `<div class="page"><div class="panel"><div class="hd"><h3>Journal des événements d'intégrité</h3>
      <div class="sp"><input aria-label="Filtrer les événements" class="input" id="q" placeholder="Chemin, hôte, processus, MITRE…" value="${esc(f.q)}" style="width:250px">
      <select aria-label="Sévérité" class="input" id="sev"><option value="">Sévérité</option>${["critical", "high", "medium", "low"].map((s) => `<option value="${s}" ${f.severity === s ? "selected" : ""}>${SAF.SEV_FR[s]}</option>`).join("")}</select>
      <select aria-label="Action" class="input" id="act"><option value="">Action</option>${Object.entries(SAF.ACT_FR).map(([k, v]) => `<option value="${k}" ${f.action === k ? "selected" : ""}>${v}</option>`).join("")}</select>
      <select aria-label="Autorisation" class="input" id="aut"><option value="">Autorisation</option><option value="false" ${f.authorized === "false" ? "selected" : ""}>Non autorisées</option><option value="true" ${f.authorized === "true" ? "selected" : ""}>Autorisées</option></select>
      <select aria-label="Période" class="input" id="hrs">${[[1, "1 h"], [24, "24 h"], [168, "7 jours"], [720, "30 jours"], [0, "Tout"], [-1, "Période…"]].map(([v, l]) => `<option value="${v}" ${+f.hours === v ? "selected" : ""}>${l}</option>`).join("")}</select>
      <span id="range" class="row" style="gap:6px" ${+f.hours === -1 ? "" : "hidden"}><input class="input" type="date" id="from" value="${esc(f.from)}" title="Du"><input class="input" type="date" id="to" value="${esc(f.to)}" title="Au"></span>
      <button class="btn" id="csv">${icon.download} CSV</button></div></div><div class="bd" id="list"></div></div></div>`;
    const qs = () => `q=${encodeURIComponent(f.q)}&severity=${f.severity}&action=${f.action}&authorized=${f.authorized}` + (+f.hours === -1 ? `&from=${f.from}&to=${f.to}` : `&hours=${f.hours}`);
    let rows = [];
    const load = async () => {
      rows = await SAF.get(`/api/events?${qs()}&limit=500`);
      draw();
    };
    const draw = (freshId) => {
      const list = $("#list", c);
      list.innerHTML = SAF.table(
        [
          { h: "Horodatage", w: "150px", f: (e) => `<span class="mono">${SAF.fmtDate(e.ts, true)}</span>` },
          { h: "Sév.", f: (e) => SAF.sev(e.severity) },
          { h: "Action", f: (e) => SAF.act(e.action) + (e.blocked ? ` <span class="chip" style="color:var(--ok)">bloqué</span>` : "") },
          { h: "Chemin", f: (e) => `<div class="path trunc" style="max-width:440px" title="${esc(e.path)}">${esc(e.path)}</div><div class="muted" style="font-size:11.5px">${esc(e.category)}${e.diff_summary ? ` · <span style="color:var(--sec)">${esc(e.diff_summary)}</span>` : ""}${e.reputation === "malicious" ? ` · <b style="color:var(--crit)">IOC</b>` : ""}</div>` },
          { h: "Actif", f: (e) => esc(e.hostname) },
          { h: "Auteur", f: (e) => (e.process ? `<span class="mono">${esc(e.process.split(/[\\/]/).pop())}</span>${e.identity ? `<div class="muted" style="font-size:11.5px">${SAF.whoShort(e)}</div>` : e.user ? `<div class="muted" style="font-size:11.5px">${esc(e.user)}</div>` : ""}` : `<span class="muted">—</span>`) },
          { h: "Changement", f: (e) => (e.authorized ? `<span class="chip" style="color:var(--pri)">${esc(e.change_ref)}</span>` : `<span class="muted">non autorisé</span>`) },
          { h: "Risque", f: (e) => SAF.risk(e.risk) },
          { h: "Sources", f: (e) => SAF.src(e.source) },
        ],
        rows,
        { click: true, empty: "Aucun événement pour ces critères." }
      );
      SAF.bindRows(list, rows, (e) => SAF.showEvent(e.id, e));
      if (freshId) $("tr[data-i='0']", list)?.classList.add("new");
    };
    $("#q", c).addEventListener("input", SAF.debounce((e) => { f.q = e.target.value; load(); }));
    [["#sev", "severity"], ["#act", "action"], ["#aut", "authorized"], ["#hrs", "hours"], ["#from", "from"], ["#to", "to"]].forEach(([s, k]) => $(s, c).addEventListener("change", (e) => { f[k] = e.target.value; $("#range", c).hidden = +f.hours !== -1; if (+f.hours !== -1 || (f.from && f.to)) load(); }));
    $("#csv", c).addEventListener("click", () => (location.href = `/api/events?${qs()}&limit=5000&format=csv`));
    await load();
    SAF.on((m) => {
      if (m.type !== "event") return;
      const e = m.data;
      const i = rows.findIndex((x) => x.id === e.id);
      if (i >= 0) { rows[i] = e; draw(); return; }
      if (f.q || f.severity || f.action || f.authorized) return;
      rows.unshift(e);
      rows = rows.slice(0, 500);
      draw(e.id);
    });
  };

  const KIND_FR = { local: "Compte local", domain: "Compte de domaine Active Directory", directory: "Compte d'annuaire LDAP (SSSD / winbind / nslcd)", entra: "Compte Microsoft Entra ID", system: "Compte système", service: "Compte de service", unknown: "Compte inconnu" };
  const LOGON_FR = { console: "Console locale", graphical: "Session graphique", ssh: "SSH", rdp: "Bureau à distance (RDP)", network: "Accès réseau (partage SMB, WinRM…)", service: "Service", batch: "Tâche planifiée", cron: "Tâche cron", runas: "Exécuter en tant que (RunAs)", unlock: "Déverrouillage", cached: "Identifiants en cache" };
  // Who made the change: account, logon session, origin and directory facts.
  const CHG_FR = { content: "contenu", mode: "droits", owner: "propriétaire", acl: "ACL", streams: "flux de données alternatifs", flags: "attributs (immuable, ajout seul)", xattrs: "attributs étendus", label: "étiquette SELinux", caps: "capacités", link: "cible du lien", nlink: "liens physiques", type: "type (fichier ↔ lien)", mtime_back: "date reculée" };
  const META_ROWS = [["mode", "Droits"], ["uid", "UID"], ["gid", "GID"], ["owner", "Propriétaire"], ["acl", "ACL"], ["streams", "Flux alternatifs"], ["flags", "Attributs"], ["xattrs", "Attributs étendus"], ["label", "Étiquette SELinux"], ["caps", "Capacités"], ["link", "Lien vers"], ["nlink", "Liens physiques"], ["mtime_ns", "Modifié le"], ["ctime_ns", "Métadonnées changées le"], ["btime_ns", "Créé le"], ["entropy", "Entropie (bits/octet)"], ["magic", "Type exécutable"]];
  const SEV_CLS = { critical: "critical", high: "high", medium: "medium", low: "low", info: "low" };
  // Advanced integrity: findings, what changed (before → after), origin, ransomware evidence.
  SAF.advancedPanel = function (e) {
    const f = e.findings || [], m = e.meta, pm = e.prev_meta;
    if (!f.length && !m && !e.package && !e.signature && !e.ransomware) return "";
    const fmt = (k, v) => (v === undefined || v === null || v === "" || v === 0 ? "—" : k.endsWith("_ns") ? new Date(v / 1e6).toLocaleString("fr-FR") : k === "entropy" ? (+v).toFixed(2) : String(v));
    let h = `<div class="agent mt"><div class="tt">${icon.shield || ""} Contrôles d'intégrité avancés</div>`;
    if (f.length) h += `<ul style="margin:8px 0 0;padding-left:18px">${f.map((x) => `<li><span class="sev ${SEV_CLS[x.severity] || "low"}">${esc(x.severity)}</span> ${esc(x.detail)}</li>`).join("")}</ul>`;
    if ((e.changes || []).length) h += `<div class="mt">${e.changes.map((c) => `<span class="chip">${esc(CHG_FR[c] || c)}</span>`).join(" ")}</div>`;
    if (m || pm) {
      const rows = META_ROWS.filter(([k]) => (m && m[k]) || (pm && pm[k])).map(([k, l]) => {
        const a = pm ? fmt(k, pm[k]) : "", b = m ? fmt(k, m[k]) : "—", diff = pm && a !== b;
        return `<tr${diff ? ' style="background:var(--warn-bg, rgba(255,170,0,.08))"' : ""}><td class="dim">${l}</td>${pm ? `<td class="mono" style="font-size:11px;word-break:break-all">${esc(a)}</td>` : ""}<td class="mono" style="font-size:11px;word-break:break-all">${esc(b)}</td></tr>`;
      }).join("");
      if (rows) h += `<table class="tbl mt" style="font-size:12px"><thead><tr><th>Attribut</th>${pm ? "<th>Avant</th>" : ""}<th>${pm ? "Après" : "Valeur"}</th></tr></thead><tbody>${rows}</tbody></table>`;
    }
    if (e.package) h += `<p class="mt" style="margin-bottom:0"><b>Paquet :</b> ${esc(e.package.package || "aucun")} (${esc(e.package.manager)}) — ${esc({ ok: "identique au fichier livré", modified: "DIFFÈRE du fichier livré", "config-modified": "configuration modifiée localement", unowned: "hors de tout paquet", unverifiable: "non vérifiable" }[e.package.status] || e.package.status)}${e.package.detail ? ` · <span class="dim">${esc(e.package.detail)}</span>` : ""}</p>`;
    if (e.signature) h += `<p class="mt" style="margin-bottom:0"><b>Signature Authenticode :</b> ${esc({ valid: "valide", unsigned: "absente", invalid: "INVALIDE", untrusted: "non approuvée" }[e.signature.status] || e.signature.status)}${e.signature.signer ? ` — ${esc(e.signature.signer)}` : ""} · <span class="dim">${esc(e.signature.detail || "")}</span></p>`;
    if (e.ransomware) {
      const r = e.ransomware;
      h += `<div class="callout bad mt"><b>Rançongiciel : ${esc(r.trigger)}</b><br>${r.files} fichier(s) en ${r.window_s} s · contenu chiffré ${r.high_entropy} · extensions ${r.extensions} · notes ${r.notes} · renommés ${r.renamed} · supprimés ${r.deleted} · leurres ${r.decoys} · ${r.dirs} répertoire(s)<br>Réponse : <b>${esc({ alert: "alerte", suspend: "suspension du programme", kill: "arrêt du programme" }[r.response] || r.response)}</b>${r.result ? ` — ${esc(r.result)}` : ""}${(r.sample || []).length ? `<div class="mono mt" style="font-size:11px">${r.sample.map(esc).join("<br>")}</div>` : ""}</div>`;
    }
    return h + "</div>";
  };

  // One line: who (real user → account), how and from where.
  SAF.whoShort = function (e) {
    const id = e.identity || {};
    const who = id.human ? `${esc(id.human)} → ${esc(id.account)}` : esc(id.account || e.user || "");
    const how = [LOGON_FR[id.logon] ? esc(LOGON_FR[id.logon].split(" (")[0]) : "", id.remote ? `depuis <span class="mono">${esc(id.remote)}</span>` : ""].filter(Boolean).join(" ");
    const flag = e.directory && (e.directory.disabled || e.directory.locked) ? ` <span class="sev critical">compte ${e.directory.disabled ? "désactivé" : "verrouillé"}</span>` : "";
    return `compte <b>${who}</b>${how ? " · " + how : ""}${flag}`;
  };
  SAF.identityPanel = function (e) {
    const id = e.identity, d = e.directory;
    if (!id && !d) return "";
    const row = (k, v) => (v ? `<dt>${k}</dt><dd>${v}</dd>` : "");
    let h = `<div class="agent mt"><div class="tt">${icon.users || ""} Identité de l'auteur</div><dl class="kv" style="margin-top:8px">`;
    if (id) {
      h += row("Compte", `<b>${esc(id.account || "—")}</b> <span class="chip">${esc(KIND_FR[id.kind] || id.kind || "")}</span>`);
      h += row("Identifiant", id.id ? `<span class="mono">${esc(id.id)}</span>` : "");
      h += row("Domaine", esc(id.domain || ""));
      h += row("UPN", esc(id.upn || ""));
      if (id.human) h += row("Utilisateur réel", `<b>${esc(id.human)}</b> ${id.human_kind ? `<span class="chip">${esc(KIND_FR[id.human_kind] || id.human_kind)}</span>` : ""}${id.elevation ? ` <span class="sev high">élévation ${esc(id.elevation)}</span>` : ""}`);
      else if (id.elevation) h += row("Élévation", `<span class="sev high">${esc(id.elevation)}</span>`);
      h += row("Session", [LOGON_FR[id.logon] || id.logon, id.session ? `<span class="mono">${esc(id.session)}</span>` : "", id.tty ? `<span class="mono">${esc(id.tty)}</span>` : ""].filter(Boolean).map((x) => (x.startsWith("<") ? x : esc(x))).join(" · "));
      if (id.remote || id.remote_host) h += row("Origine distante", `<span class="mono">${esc(id.remote || "")}</span>${id.remote_host ? " · " + esc(id.remote_host) : ""}`);
      h += row("Authentification", esc([id.auth, id.logon_server ? "contrôleur " + id.logon_server : ""].filter(Boolean).join(" · ")));
      h += row("Ouverture de session", id.logon_time ? SAF.fmtDate(new Date(id.logon_time * 1000).toISOString(), true) : "");
      h += row("Service", id.service ? `<span class="mono">${esc(id.service)}</span>` : "");
    }
    if (d) {
      if (d.lookup_error) h += row("Annuaire", `<span class="muted">indisponible : ${esc(d.lookup_error)}</span>`);
      else if (!d.found) h += row("Annuaire", `<span class="sev high">compte introuvable</span>`);
      else {
        const st = d.disabled ? `<span class="sev critical">désactivé</span>` : d.locked ? `<span class="sev high">verrouillé</span>` : d.expired ? `<span class="sev high">expiré</span>` : `<span class="st resolved">actif</span>`;
        h += row("Annuaire", `${esc(d.name || d.login)} ${st}`);
        h += row("Fonction", esc([d.title, d.department].filter(Boolean).join(" · ")));
        h += row("Messagerie", esc(d.mail || ""));
        h += row("Nom distinctif", d.dn ? `<span class="mono" style="font-size:11px">${esc(d.dn)}</span>` : "");
        if ((d.privileged || []).length) h += row("Groupes privilégiés", d.privileged.map((g) => `<span class="sev high">${esc(g)}</span>`).join(" "));
        if ((d.groups || []).length) h += row("Groupes", d.groups.slice(0, 25).map((g) => `<span class="chip">${esc(g)}</span>`).join(" ") + (d.groups.length > 25 ? ` <span class="muted">+${d.groups.length - 25}</span>` : ""));
      }
    }
    return h + "</dl></div>";
  };

  SAF.showEvent = async function (id, ev) {
    const e = ev || (await SAF.get(`/api/events/${encodeURIComponent(id)}`));
    SAF.drawer(`Événement · ${SAF.ACT_FR[e.action] || esc(e.action)}`, `
      <div class="row mb">${SAF.sev(e.severity)} ${SAF.risk(e.risk)} ${SAF.src(e.source)} ${SAF.mitre(e.mitre)}</div>
      <div class="path mb" style="font-size:14px">${esc(e.path)}</div>
      <div class="agent mb"><div class="tt">${icon.brain} Explication du score de risque</div><ul class="clean" style="margin-top:8px">${(e.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul></div>
      <dl class="kv">
        <dt>Horodatage</dt><dd class="mono">${SAF.fmtDate(e.ts, true)}</dd><dt>Reçu</dt><dd class="mono">${SAF.fmtDate(e.received, true)}</dd>
        <dt>Actif</dt><dd>${esc(e.hostname)} (${esc(e.group)})</dd><dt>Catégorie</dt><dd>${esc(e.category)} — criticité ${e.criticality}/4</dd>
        <dt>Action brute</dt><dd class="mono">${esc(e.raw_action || "—")}</dd>${e.old_path ? `<dt>Ancien chemin</dt><dd class="path">${esc(e.old_path)}</dd>` : ""}
        <dt>Processus</dt><dd class="mono">${esc(e.process || "—")}${e.pid ? " (pid " + e.pid + ")" : ""}</dd>
        ${e.cmdline ? `<dt>Ligne de commande</dt><dd class="mono">${esc(e.cmdline)}</dd>` : ""}${e.parent_process ? `<dt>Processus parent</dt><dd class="mono">${esc(e.parent_process)}</dd>` : ""}${e.process_sha256 ? `<dt>Empreinte du programme</dt><dd class="mono" style="font-size:11px">${esc(e.process_sha256)}</dd>` : ""}${e.container ? `<dt>Conteneur</dt><dd class="mono">${esc(e.container)}${e.pod?.container ? ` · ${esc(e.pod.container)}` : ""}</dd>` : ""}${e.pod?.pod ? `<dt>Pod Kubernetes</dt><dd><b>${esc(e.pod.namespace)}/${esc(e.pod.pod)}</b> <span class="muted">(${esc(e.pod.runtime)})</span></dd>` : ""}${e.pod?.image ? `<dt>Image</dt><dd class="mono" style="font-size:12px">${esc(e.pod.image)}</dd>` : ""}
        <dt>Compte</dt><dd>${esc(e.user || "—")} ${e.uid ? `<span class="muted mono">uid ${esc(e.uid)}</span>` : ""}</dd>
        <dt>SHA-256</dt><dd class="mono">${esc(e.sha256 || "—")}${e.reputation ? ` <span class="${e.reputation === "malicious" ? "sev critical" : "st resolved"}">${e.reputation === "malicious" ? "IOC connu" : "empreinte de confiance"}</span>` : ""}</dd>
        ${e.version_id ? `<dt>Contenu</dt><dd><a href="#" data-ver="${esc(e.version_id)}">${icon.diff.replace("<svg", '<svg width="14" height="14" style="vertical-align:-2px"')} ${esc(e.diff_summary || "voir la version")}</a></dd>` : ""}${e.prev_sha256 ? `<dt>SHA-256 de référence</dt><dd class="mono">${esc(e.prev_sha256)}</dd>` : ""}
        <dt>Taille / mode</dt><dd class="mono">${e.size || "—"} o · ${esc(e.mode || "—")}</dd>
        <dt>Autorisation</dt><dd>${e.authorized ? `Couvert par <b>${esc(e.change_ref)}</b>` : "Aucun changement approuvé"}</dd>
        <dt>Hors heures</dt><dd>${e.off_hours ? "Oui" : "Non"}</dd>
        ${e.alert_id ? `<dt>Alerte</dt><dd><a href="#/alertes/${esc(e.alert_id)}">Ouvrir l'alerte</a></dd>` : ""}
      </dl><div id="rb"></div>${SAF.advancedPanel(e)}${SAF.identityPanel(e)}`);
    $$(".drawer a[href^='#/']").forEach((a) => a.addEventListener("click", () => SAF.closeOverlay()));
    $(".drawer [data-ver]")?.addEventListener("click", (ev) => { ev.preventDefault(); SAF.showVersion(ev.currentTarget.dataset.ver); });
    // rollback: previous content written back, or created file quarantined
    const rbBox = $(".drawer #rb");
    const CS = { pending: ["investigating", "en attente de l'agent"], done: ["resolved", "exécutée"], error: ["new", "refusée par l'agent"], expired: ["false_positive", "expirée"] };
    const rbLoad = async () => {
      if (!rbBox || !e.id) return;
      let p;
      try { p = await SAF.get(`/api/events/${encodeURIComponent(e.id)}/rollback`); } catch (err) { return; }
      const hist = (p.commands || []).map((c) => `<div class="row" style="gap:8px;margin-top:6px"><span class="st ${CS[c.status]?.[0] || "acknowledged"}">${CS[c.status]?.[1] || esc(c.status)}</span><span class="muted">${esc(c.by)} · ${SAF.fmtDate(new Date(c.issued * 1000).toISOString())}</span>${c.detail ? `<span class="muted">— ${esc(c.detail)}</span>` : ""}</div>`).join("");
      rbBox.innerHTML = `<div class="panel mt"><div class="hd"><h3>Retour arrière</h3></div><div class="bd">${p.possible ? `<div class="row"><span>${esc(p.summary)}</span>${SAF.can("admin") ? `<button class="btn sm pri" id="rbgo" style="margin-left:auto">${icon.play} Restaurer</button>` : ""}</div>` : `<div class="hint">${esc(p.reason || "")}</div>`}${hist}</div></div>`;
      $("#rbgo", rbBox)?.addEventListener("click", async () => {
        if (!(await SAF.confirm("Retour arrière", p.summary + ". L'ordre est signé et transmis à l'agent ; il n'écrase jamais un changement plus récent.", "Restaurer"))) return;
        try { const r = await SAF.post(`/api/events/${encodeURIComponent(e.id)}/rollback`); SAF.toast(r && r.approval_required ? "Soumis à approbation" : "Retour arrière demandé", r && r.approval_required ? "Un second administrateur doit l'approuver." : "L'agent l'applique à sa prochaine synchronisation (≤ 60 s).", "ok"); } catch (err) { SAF.err(err); }
        rbLoad();
      });
    };
    rbLoad();
  };
})();
