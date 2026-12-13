/* SENTINEL-AGENTIC-FIM — fleet, changes, baselines, live query, compliance. © Optimium Nexus LLC. */
"use strict";
(function () {
  const tpmPanel = (h) => {
    if (h.platform !== "linux" || h.agent_kind !== "native") return "";
    const t = h.attestation;
    const RP = { ok: ["resolved", "rejoué, conforme au PCR 10"], mismatch: ["new", "ALTÉRÉ : ne correspond pas au PCR 10"], unverifiable: ["acknowledged", "non vérifiable (banque SHA-1 inactive)"], absent: ["false_positive", "IMA inactif sur l'hôte"] };
    const body = !t ? `<p class="hint" style="margin:0">Aucune attestation : TPM 2.0 et tpm2-tools requis sur l'hôte. « Attester maintenant » envoie un nonce à l'agent, qui renvoie une citation signée par la clé d'attestation de son TPM et le journal des mesures IMA du noyau.</p>` :
      `<dl class="kv"><dt>Résultat</dt><dd><span class="st ${t.status === "ok" ? "resolved" : "new"}">${t.status === "ok" ? "Citation vérifiée" : "Échec"}</span> <span class="muted">${esc(t.detail)} · ${SAF.fmtDate(t.at)}</span></dd>
        <dt>TPM</dt><dd>${esc(t.tpm || "—")} · clé d'attestation <span class="mono">${esc(t.ak_fingerprint || "—")}</span></dd>
        <dt>Chaîne de démarrage</dt><dd>${(t.boot_changed || []).length ? `<span class="st new">modifiée : ${esc(t.boot_changed.join(", "))}</span>` : `<span class="st resolved">inchangée</span>`} <span class="muted">PCR 0 à 7</span></dd>
        <dt>Journal IMA</dt><dd><span class="st ${(RP[t.ima_replay] || RP.absent)[0]}">${(RP[t.ima_replay] || RP.absent)[1]}</span> <span class="muted">${t.ima_entries} mesure(s) · ${t.ima_known} de provenance connue · ${(t.ima_unknown || []).length} inconnue(s)${(t.ima_malicious || []).length ? ` · <b style="color:var(--crit)">${t.ima_malicious.length} malveillante(s)</b>` : ""}</span></dd></dl>
        ${(t.ima_malicious || []).length ? SAF.table([{ h: "Exécuté (malveillant)", f: (x) => `<span class="mono">${esc(x.path)}</span>` }, { h: "Référence", f: (x) => esc(x.label) }], t.ima_malicious) : ""}
        ${(t.ima_unknown || []).length ? `<details class="mt"><summary class="muted">Programmes mesurés sans provenance connue (${t.ima_unknown.length})</summary>${SAF.table([{ h: "Chemin", f: (x) => `<span class="mono" style="font-size:12px">${esc(x.path)}</span>` }, { h: "SHA-256", f: (x) => `<span class="mono muted" style="font-size:11px">${esc(x.sha256.slice(0, 16))}…</span>` }], t.ima_unknown, { max: 200 })}</details>` : ""}`;
    return `<div class="panel mb"><div class="hd"><h3>Attestation TPM et mesures IMA</h3><div class="sp">${SAF.can("analyst") ? `<button class="btn sm" data-attest="${esc(h.id)}">${icon.shield} Attester maintenant</button>` : ""}${SAF.can("admin") && t && t.status !== "ok" ? ` <button class="btn sm" data-tpmrepin="${esc(h.id)}">Réépingler la clé</button>` : ""}</div></div><div class="bd">${body}</div></div>`;
  };
  document.addEventListener("click", async (ev) => {
    const b = ev.target.closest("[data-attest],[data-tpmrepin]");
    if (!b || !b.closest(".page")) return;
    try {
      if (b.dataset.attest) { await SAF.post(`/api/hosts/${b.dataset.attest}/attest`); SAF.toast("Attestation demandée", "L'agent répond à sa prochaine synchronisation (≤ 60 s).", "ok"); }
      else if (await SAF.confirm("Réépingler la clé d'attestation", "À faire uniquement si l'équipe système confirme un remplacement de carte mère ou une remise à zéro du TPM.", "Réépingler")) {
        const r = await SAF.post(`/api/hosts/${b.dataset.tpmrepin}/attest/repin`); SAF.toast(r && r.approval_required ? "Soumis à approbation" : "Clé oubliée : la prochaine attestation l'épingle", "", "ok");
      }
    } catch (e) { SAF.err(e); }
  });
  const { esc, $, $$, icon } = SAF;
  const crit = (n) => `<span title="Criticité ${n}/4" style="letter-spacing:2px;color:${n >= 4 ? "var(--crit)" : n >= 3 ? "var(--hi)" : "var(--pri)"}">${"●".repeat(n || 0)}<span class="muted">${"●".repeat(4 - (n || 0))}</span></span>`;

  /* ================= FLEET ================= */
  SAF.pages.parc = async function (c, rest) {
    if (rest[0]) return hostDetail(c, rest[0]);
    let rows = await SAF.get("/api/hosts");
    let q = "", plat = "";
    const on = rows.filter((h) => h.online).length;
    c.innerHTML = `<div class="page">
      <div class="grid g-kpi mb">
        <div class="panel kpi ok"><div class="ic">${icon.hosts}</div><div class="lb">En ligne</div><div class="v">${on}<small>/ ${rows.length}</small></div></div>
        <div class="panel kpi vio"><div class="ic">${icon.bolt}</div><div class="lb">Capteurs eBPF</div><div class="v">${rows.filter((h) => h.realtime_sensor).length}</div></div>
        <div class="panel kpi"><div class="ic">${icon.baseline}</div><div class="lb">Avec référence signée</div><div class="v">${rows.filter((h) => h.baselines).length}</div></div>
        <div class="panel kpi crit"><div class="ic">${icon.alert}</div><div class="lb">Avec alertes ouvertes</div><div class="v">${rows.filter((h) => h.open_alerts).length}</div></div>
      </div>
      <div class="panel"><div class="hd"><h3>Parc surveillé</h3><div class="sp"><div class="seg" id="pf"><button class="on" data-v="">Tous</button><button data-v="linux">Linux</button><button data-v="windows">Windows</button><button data-v="darwin">macOS</button></div>
      <input aria-label="Filtrer" class="input" id="q" placeholder="Filtrer…" style="width:200px">${SAF.can("analyst") ? `<a class="btn pri" href="#/deploiement">${icon.plus} Ajouter des agents</a>` : ""}</div></div><div class="bd" id="list"></div></div></div>`;
    const draw = () => {
      const f = rows.filter((h) => (!plat || h.platform === plat) && (!q || (h.hostname + h.group + h.ip + (h.owner || "")).toLowerCase().includes(q)));
      $("#list", c).innerHTML = SAF.table(
        [
          { h: "", w: "24px", f: (h) => `<span class="dot ${h.online ? "on" : ""}" title="${h.online ? "En ligne" : "Hors ligne"}"></span>` },
          { h: "Hôte", f: (h) => `<b>${esc(h.hostname)}</b><div class="muted mono" style="font-size:11.5px">${esc(h.ip || "")}</div>` },
          { h: "Plateforme", f: (h) => `${SAF.plat(h.platform)}<div class="muted" style="font-size:11.5px">${esc(h.os_name)} ${esc(h.os_version)}</div>` },
          { h: "Groupe", f: (h) => `<span class="chip">${esc(h.group)}</span>` },
          { h: "Criticité", f: (h) => crit(h.criticality) },
          { h: "Capteurs", f: (h) => `${h.inventory ? (h.agent_kind === "native" ? `<span class="chip" style="color:var(--pri)">Agent SENTINEL ${esc((h.agent_version || "").replace("sentinel-", ""))}</span>` : `<span class="chip">osquery ${esc(h.agent_version)}</span>`) : ""} ${h.realtime_sensor ? `<span class="chip" style="color:var(--sec)">eBPF</span>` : ""}` },
          { h: "Alertes", f: (h) => (h.open_alerts ? `<b style="color:var(--crit)">${h.open_alerts}</b>` : `<span class="muted">0</span>`) },
          { h: "Références", f: (h) => (h.baselines ? `<span style="color:var(--ok)">${icon.check.replace("<svg", '<svg width="14" height="14"')} ${h.baselines}</span>` : `<span class="muted">—</span>`) },
          { h: "Dernier contact", f: (h) => `<span class="muted">${SAF.ago(h.last_seen > h.realtime_last_seen ? h.last_seen : h.realtime_last_seen)}</span>` },
        ],
        f,
        { click: true, empty: "Aucun agent enrôlé. Rendez-vous dans Déploiement." }
      );
      SAF.bindRows($("#list", c), f, (h) => SAF.go(`#/parc/${h.id}`));
    };
    $$("#pf button", c).forEach((b) => b.addEventListener("click", () => { plat = b.dataset.v; $$("#pf button", c).forEach((x) => x.classList.toggle("on", x === b)); draw(); }));
    $("#q", c).addEventListener("input", (e) => { q = e.target.value.toLowerCase(); draw(); });
    draw();
    SAF.on(async (m) => { if (m.type === "host") { rows = await SAF.get("/api/hosts"); draw(); } });
  };

  async function hostDetail(c, id) {
    const [d, evs, alerts] = await Promise.all([SAF.get(`/api/hosts/${encodeURIComponent(id)}`), SAF.get(`/api/events?host=${encodeURIComponent(id)}&limit=100`), SAF.get(`/api/alerts?host=${encodeURIComponent(id)}`)]);
    const h = d.host, admin = SAF.can("admin");
    c.innerHTML = `<div class="page"><div class="row mb"><a class="btn ghost sm" href="#/parc">← Parc</a></div>
      <div class="panel"><div class="bd row" style="gap:18px"><div class="avatar" style="width:54px;height:54px;font-size:20px">${h.platform === "windows" ? icon.windows : icon.linux}</div>
        <div><h2 style="margin:0">${esc(h.hostname)}</h2><div class="muted">${esc(h.os_name)} ${esc(h.os_version)} · ${esc(h.hardware_model || "")} · ${esc(h.cpu || "")}</div></div>
        <div class="row" style="margin-left:auto"><span class="chip"><span class="dot ${d.online ? "on" : ""}"></span>${d.online ? "En ligne" : "Hors ligne"}</span>${h.realtime_sensor ? `<span class="chip" style="color:var(--sec)">${icon.bolt.replace("<svg", '<svg width="13" height="13"')} eBPF ${esc(h.realtime_version || "")}</span>` : ""}</div></div></div>
      <div class="tabs mt" id="tabs"><button class="on" data-t="ov">Vue d'ensemble</button><button data-t="ev">Événements (${evs.length})</button><button data-t="al">Alertes (${alerts.length})</button>${h.agent_kind === "native" ? `<button data-t="ag">Agent${h.agent_status && h.agent_status.state_tampered ? " ⚠" : ""}</button>` : ""}${h.platform === "linux" ? `<button data-t="pf">Capteur noyau${h.preflight && h.preflight.monitoring !== "ok" ? " ⚠" : ""}</button>` : ""}<button data-t="cfg">Configuration agent</button><button data-t="pol">Politique noyau</button></div>
      <div id="tab"></div></div>`;
    const tabs = {
      ov: () => `<div class="grid g2"><div class="panel"><div class="hd"><h3>Identification</h3></div><div class="bd"><dl class="kv">
          <dt>Identifiant</dt><dd class="mono">${esc(h.host_identifier)}</dd><dt>Adresse IP</dt><dd class="mono">${esc(h.ip)}</dd>
          <dt>Enrôlé le</dt><dd>${SAF.fmtDate(h.enrolled_at)}</dd><dt>Dernier contact</dt><dd>${SAF.ago(h.last_seen)}</dd>
          <dt>Agent d'inventaire</dt><dd>${esc(h.agent_version || "—")}</dd><dt>Mémoire</dt><dd>${h.memory_bytes ? (h.memory_bytes / 1073741824).toFixed(0) + " Go" : "—"}</dd></dl></div></div>
        <div class="panel"><div class="hd"><h3>Gouvernance</h3></div><div class="bd"><div class="form">
          <label class="f">Groupe<input class="input" id="g" value="${esc(h.group)}" ${admin ? "" : "disabled"}></label>
          <label class="f">Criticité métier<select class="input" id="cr" ${admin ? "" : "disabled"}>${[1, 2, 3, 4].map((n) => `<option value="${n}" ${h.criticality === n ? "selected" : ""}>${n} — ${["Faible", "Modérée", "Élevée", "Vitale"][n - 1]}</option>`).join("")}</select></label>
          <label class="f">Propriétaire (équipe / personne)<input class="input" id="ow" value="${esc(h.owner || "")}" ${admin ? "" : "disabled"}></label>
          <label class="f">Étiquettes (séparées par des virgules)<input class="input" id="tg" value="${esc((h.tags || []).join(", "))}" ${admin ? "" : "disabled"}></label>
          ${admin ? `<div class="row"><button class="btn pri" id="save">Enregistrer</button><button class="btn danger" id="revoke" style="margin-left:auto">${icon.trash} Révoquer l'agent</button></div>` : ""}</div></div></div>
        <div class="panel" style="grid-column:1/-1"><div class="hd"><h3>Profils appliqués</h3></div><div class="bd">${(d.profiles || []).map((p) => `<a class="chip" href="#/profils" style="margin:0 6px 6px 0">${esc(p.name)} · ${p.paths.length} chemins${p.realtime ? " · temps réel" : ""}${p.enforce ? " · blocage" : ""}</a>`).join("") || `<span class="muted">Aucun profil ne s'applique.</span>`}</div></div>
        ${(h.agent_log || []).length ? `<div class="panel" style="grid-column:1/-1"><div class="hd"><h3>Avertissements et erreurs de l'agent</h3></div><div class="bd">${SAF.table([{ h: "Reçu", f: (l) => SAF.ago(l.at) }, { h: "Gravité", f: (l) => (l.severity >= 2 ? `<span class="st new">${l.severity >= 3 ? "Fatale" : "Erreur"}</span>` : `<span class="st acknowledged">Avertissement</span>`) }, { h: "Message", f: (l) => `<span style="font-size:12.5px">${esc(l.message)}</span><div class="muted mono" style="font-size:11px">${esc(l.where || "")}</div>` }], (h.agent_log || []).slice().reverse())}</div></div>` : ""}</div>`,
      ev: () => `<div class="panel"><div class="bd">${SAF.table([{ h: "Horodatage", f: (e) => `<span class="mono">${SAF.fmtDate(e.ts, true)}</span>` }, { h: "Sév.", f: (e) => SAF.sev(e.severity) }, { h: "Action", f: (e) => SAF.act(e.action) }, { h: "Chemin", f: (e) => `<span class="path">${esc(e.path)}</span>` }, { h: "Auteur", f: (e) => `<span class="mono">${esc((e.process || "—").split("/").pop())}</span>` }, { h: "Risque", f: (e) => SAF.risk(e.risk) }], evs, { click: true })}</div></div>`,
      al: () => `<div class="panel"><div class="bd">${SAF.table([{ h: "Sév.", f: (a) => SAF.sev(a.severity) }, { h: "Alerte", f: (a) => `<b>#${a.seq}</b> ${esc(a.title)}<div class="path">${esc(a.path)}</div>` }, { h: "Statut", f: (a) => SAF.st(a.status) }, { h: "MAJ", f: (a) => SAF.ago(a.updated_at) }], alerts, { click: true })}</div></div>`,
      cfg: () => `<div class="panel"><div class="hd"><h3>Configuration poussée à l'agent d'inventaire</h3></div><div class="bd"><pre class="code">${esc(JSON.stringify(d.agent_config, null, 2))}</pre></div></div>`,
      ag: () => {
        const st = h.agent_status || {};
        const ago = h.agent_status_at && !h.agent_status_at.startsWith("0001") ? SAF.ago(h.agent_status_at) : "jamais";
        const mb = (b) => (b ? (b / 1048576).toFixed(0) + " Mo" : "—");
        const CMD = { attest: ["Attestation TPM", "analyst"], rollback: ["Retour arrière d'un fichier", "admin"], scan: ["Analyse d'intégrité complète", "analyst"], diagnostics: ["Diagnostic", "analyst"], restart: ["Redémarrer l'agent", "admin"], upgrade: ["Mettre à jour (binaire signé)", "admin"], unprotect: ["Lever la protection contre l'arrêt", "admin"], restore_audit: ["Retirer l'audit Windows ajouté", "admin"] };
        const cmds = (h.agent_commands || []).slice().reverse();
        return `${tpmPanel(h)}<div class="grid g2"><div class="panel"><div class="hd"><h3>Agent natif SENTINEL</h3><span class="chip" style="margin-left:auto">télémétrie ${ago}</span></div><div class="bd"><dl class="kv">
          <dt>État</dt><dd>${st.state === "running" ? `<span class="st resolved">En fonctionnement</span>` : st.state === "stopping" ? `<span class="st new">Arrêté</span>` : esc(st.state || "—")}${st.paused ? ` <span class="st acknowledged">Surveillance suspendue</span>` : ""}${st.state_tampered ? ` <span class="st new">Altération détectée</span>` : ""}</dd>
          <dt>Version</dt><dd>${esc(st.version || "—")} · ${esc(st.platform || "")}</dd><dt>Empreinte du binaire</dt><dd class="mono" style="font-size:11px">${esc((st.binary_sha256 || "").slice(0, 32))}…</dd>
          <dt>Attribution</dt><dd>${esc(st.attribution || "—")}</dd><dt>Fichiers suivis</dt><dd>${st.files ?? "—"} · ${st.watches ?? "—"} répertoire(s) surveillé(s)</dd>
          <dt>Événements</dt><dd>${st.events ?? 0} détecté(s), ${st.sent ?? 0} transmis, file ${st.queue ?? 0}${st.spool_bytes ? `, tampon disque ${mb(st.spool_bytes)}` : ""}</dd>
          <dt>Analyses</dt><dd>${st.scans ?? 0}${st.last_scan > 0 ? " · dernière " + SAF.ago(new Date(st.last_scan * 1000).toISOString()) : ""}</dd>
          <dt>Mémoire</dt><dd>${mb(st.mem_bytes)} · en service depuis ${Math.round((st.uptime || 0) / 3600)} h</dd>
          <dt>Protection contre l'arrêt</dt><dd>${h.platform === "windows" ? (st.tamper_protection ? "active : le service ne peut pas être arrêté localement" : "inactive") : "tout arrêt du service est signalé par une alerte"}</dd><dt>Politique</dt><dd>v${st.policy_version || "—"} (groupe ${esc(h.group)})</dd></dl>${st.watch_error ? `<div class="callout bad mt">${esc(st.watch_error)}</div>` : ""}</div></div>
          <div class="panel"><div class="hd"><h3>Commandes à distance (signées)</h3>${SAF.can("analyst") ? `<button class="btn sm" id="invchk" style="margin-left:auto">Contrôler l'inventaire des répertoires</button>` : ""}</div><div class="bd"><div class="row" style="flex-wrap:wrap;gap:8px">${Object.entries(CMD).filter(([k, v]) => SAF.can(v[1]) && (k !== "restore_audit" || h.platform === "windows")).map(([k, v]) => `<button class="btn sm" data-cmd="${k}">${esc(v[0])}</button>`).join("")}</div>
            <p class="hint">Chaque commande est signée par la plateforme (Ed25519) et vérifiée par l'agent avec la clé épinglée à l'enrôlement ; elle expire après 24 h. Lever une protection est soumis au principe des quatre yeux.</p>
            ${SAF.table([{ h: "Commande", f: (c) => `<b>${esc((CMD[c.kind] || [c.kind])[0])}</b><div class="muted" style="font-size:11.5px">${esc(c.by)} · ${SAF.fmtDate(new Date(c.issued * 1000).toISOString())}</div>` }, { h: "Statut", f: (c) => (c.status === "done" ? `<span class="st resolved">Exécutée</span>` : c.status === "pending" ? `<span class="st acknowledged">En attente</span>` : `<span class="st new">${esc(c.status)}</span>`) }, { h: "Résultat", f: (c) => `<span style="font-size:12px">${esc(c.detail || "")}</span>` }], cmds, { empty: "Aucune commande." })}</div></div></div>`;
      },
      pf: () => {
        const p = h.preflight;
        if (!p) return `<div class="panel"><div class="empty">${icon.bolt}<div>Aucun pré-contrôle reçu : le relais eBPF n'est pas installé sur cet hôte, ou pas encore connecté.<div class="hint mt">Sur l'hôte : <span class="mono">sudo /opt/sentinel-fim/bin/sentinel-fim-relay -preflight</span></div></div></div></div>`;
        const ST = { ok: ["resolved", "OK"], warn: ["acknowledged", "Attention"], fail: ["new", "Échec"], unknown: ["", "Inconnu"] };
        const big = (v, l) => `<div><div class="hint">${l}</div><div style="font-size:22px;font-weight:800;color:${v === "ok" ? "var(--ok)" : v === "degraded" ? "var(--warn)" : "var(--hi)"}">${{ ok: "Opérationnel", degraded: "Dégradé", impossible: "Impossible" }[v] || v}</div></div>`;
        return `<div class="panel"><div class="hd"><h3>Pré-contrôle du capteur eBPF</h3><span class="chip" style="margin-left:auto">noyau ${esc(p.kernel)} · ${SAF.ago(p.at)}</span></div><div class="bd">
          <div class="row mb" style="gap:40px">${big(p.monitoring, "Surveillance temps réel")}${big(p.blocking === "ok" ? "ok" : "impossible", "Blocage en temps réel")}<p class="hint" style="flex:1;margin:0">Rapporté par le relais au démarrage puis toutes les 6 heures. Un capteur inopérant déclenche une alerte de santé (PCI DSS 10.7.2) ; l'agent d'intégrité continue de surveiller l'hôte.</p></div>
          ${SAF.table([{ h: "État", f: (x) => `<span class="st ${ST[x.status][0]}">${ST[x.status][1]}</span>` }, { h: "Contrôle", f: (x) => `<b>${esc(x.label)}</b>` }, { h: "Constat", f: (x) => `<span class="mono" style="font-size:11.5px">${esc(x.detail)}</span>` }, { h: "Correction", f: (x) => (x.status !== "ok" && x.fix ? esc(x.fix) : "") }], p.checks)}</div></div>`;
      },
      pol: () => `<div class="panel"><div class="hd"><h3>Politique eBPF (TracingPolicy) générée</h3></div><div class="bd"><pre class="code" id="pol">Chargement…</pre></div></div>`,
    };
    const show = async (t) => {
      $$("#tabs button", c).forEach((b) => b.classList.toggle("on", b.dataset.t === t));
      $("#tab", c).innerHTML = tabs[t]();
      $$("[data-cmd]", c).forEach((b) => b.addEventListener("click", async () => {
        if (!(await SAF.confirm("Commande à distance", `Envoyer « ${b.textContent} » à l'agent de ${h.hostname} ?`, "Envoyer"))) return;
        try { await SAF.post(`/api/hosts/${encodeURIComponent(id)}/agent-command`, { kind: b.dataset.cmd }); SAF.toast("Commande signée et mise en file", "Exécutée à la prochaine synchronisation de l'agent (≤ 60 s).", "ok"); } catch (e) { SAF.err(e); }
      }));
      $("#invchk", c)?.addEventListener("click", async () => {
        try { const r = await SAF.post(`/api/hosts/${encodeURIComponent(id)}/inventory-check`, {}); SAF.toast(`${r.queries} répertoire(s) inventorié(s)`, "Les fichiers inattendus et les fichiers requis absents apparaîtront comme événements.", "ok"); } catch (e) { SAF.err(e); }
      });
      if (t === "ev") SAF.bindRows($("#tab", c), evs, (e) => SAF.showEvent(e.id, e));
      if (t === "al") SAF.bindRows($("#tab", c), alerts, (a) => SAF.go(`#/alertes/${a.id}`));
      if (t === "pol") $("#pol", c).textContent = await fetch(`/api/hosts/${encodeURIComponent(id)}/policy`).then((r) => r.text());
      $("#save", c)?.addEventListener("click", async () => {
        try {
          await SAF.put(`/api/hosts/${id}`, { group: $("#g", c).value, criticality: +$("#cr", c).value, owner: $("#ow", c).value, tags: $("#tg", c).value.split(",").map((x) => x.trim()).filter(Boolean) });
          SAF.toast("Actif mis à jour", "", "ok");
        } catch (e) { SAF.err(e); }
      });
      $("#revoke", c)?.addEventListener("click", async () => {
        if (!(await SAF.confirm("Révoquer l'agent", `L'agent de ${h.hostname} ne pourra plus transmettre d'événements sans nouvel enrôlement.`, "Révoquer"))) return;
        try { await SAF.del(`/api/hosts/${id}`); SAF.go("#/parc"); } catch (e) { SAF.err(e); }
      });
    };
    $$("#tabs button", c).forEach((b) => b.addEventListener("click", () => show(b.dataset.t)));
    show("ov");
  }

  /* ================= CHANGES ================= */
  const DAYS = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"];
  function recurLabel(x) {
    if (x.recurrence === "daily") return "Tous les jours";
    if (x.recurrence === "weekly") return "Chaque " + (x.recur_days || []).map((d) => DAYS[d - 1]).join(", ");
    if (x.recurrence === "monthly_nth") return `${x.recur_nth === -1 ? "Dernier" : ["", "1er", "2e", "3e", "4e"][x.recur_nth]} ${DAYS[(x.recur_days || [1])[0] - 1]} du mois`;
    return "";
  }
  SAF.pages.changements = async function (c) {
    const rows = await SAF.get("/api/changes");
    const now = Date.now();
    c.innerHTML = `<div class="page"><div class="panel"><div class="hd"><h3>Changements approuvés & fenêtres de maintenance</h3>
      <div class="sp">${SAF.can("analyst") ? `<button class="btn pri" id="new">${icon.plus} Nouveau changement</button>` : ""}</div></div>
      <div class="bd"><p class="hint" style="margin-top:0">Toute modification couverte par un changement approuvé (hôte + chemin + fenêtre) est automatiquement autorisée. Un changement approuvé a posteriori régularise les événements et ferme les alertes correspondantes. Synchronisation automatique depuis ServiceNow et Jira : voir Déploiement.</p>
      <div id="list">${SAF.table(
        [
          { h: "Référence", f: (x) => `<b class="mono">${esc(x.ref)}</b><div class="muted" style="font-size:11.5px">${esc(x.source)}</div>` },
          { h: "Objet", f: (x) => esc(x.title) },
          { h: "Fenêtre", f: (x) => (x.recurrence ? `<span class="chip" style="color:var(--sec)">${icon.clock.replace("<svg", '<svg width="12" height="12"')} ${esc(recurLabel(x))}</span><div class="mono muted" style="font-size:11.5px">${String(new Date(x.start).getHours()).padStart(2, "0")}:${String(new Date(x.start).getMinutes()).padStart(2, "0")} pendant ${Math.round((new Date(x.end) - new Date(x.start)) / 60000)} min${x.recur_until && !x.recur_until.startsWith("0001") ? " · jusqu'au " + SAF.fmtDate(x.recur_until).slice(0, 10) : ""}</div>` : `<span class="mono">${SAF.fmtDate(x.start)} → ${SAF.fmtDate(x.end)}</span>${x.state === "approved" && now > new Date(x.start) && now < new Date(x.end) ? ` <span class="chip" style="color:var(--ok)"><span class="dot on"></span> active</span>` : ""}`) },
          { h: "Périmètre", f: (x) => `<div class="mono" style="font-size:11.5px">${esc(x.hosts || "*")}</div><div class="path" style="font-size:11.5px">${esc(x.paths || "tous chemins")}</div>` },
          { h: "État", f: (x) => `<span class="st ${x.state === "approved" ? "resolved" : x.state === "rejected" ? "new" : x.state === "closed" ? "false_positive" : "acknowledged"}">${esc({ approved: "Approuvé", pending: "En attente", rejected: "Rejeté", closed: "Clos" }[x.state] || x.state)}</span>` },
          { h: "Couverts", f: (x) => `<b class="mono">${x.matched}</b>` },
        ],
        rows,
        { click: SAF.can("analyst"), empty: "Aucun changement enregistré." }
      )}</div></div></div></div>`;
    const edit = (x = {}) => {
      const toLocal = (s) => { if (!s) return ""; const d = new Date(s); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); };
      const start = x.start ? toLocal(x.start) : toLocal(new Date().toISOString());
      const end = x.end ? toLocal(x.end) : toLocal(new Date(Date.now() + 4 * 3600e3).toISOString());
      SAF.modal({
        title: x.id ? `Changement ${x.ref}` : "Nouveau changement",
        body: `<div class="form c2"><label class="f">Référence<input class="input" id="ref" value="${esc(x.ref || "")}" placeholder="CHG0012345"></label>
          <label class="f">État<select class="input" id="state">${[["approved", "Approuvé"], ["pending", "En attente"], ["rejected", "Rejeté"], ["closed", "Clos"]].map(([v, l]) => `<option value="${v}" ${x.state === v ? "selected" : ""}>${l}</option>`).join("")}</select></label>
          <label class="f full">Objet<input class="input" id="title" value="${esc(x.title || "")}"></label>
          <label class="f">Début<input class="input" type="datetime-local" id="start" value="${start}"></label><label class="f">Fin<input class="input" type="datetime-local" id="end" value="${end}"></label>
          <label class="f full">Hôtes concernés (globs ou group:nom, séparés par des virgules)<input class="input mono" id="hosts" value="${esc(x.hosts || "")}" placeholder="srv-corebanking-*, group:production"></label>
          <label class="f full">Chemins autorisés (globs, vide = tous)<input class="input mono" id="paths" value="${esc(x.paths || "")}" placeholder="/etc/nginx/**, /opt/bank/**"></label>
          <label class="f">Demandeur<input class="input" id="req" value="${esc(x.requester || "")}"></label><label class="f">Approbateur<input class="input" id="app" value="${esc(x.approver || "")}"></label>
          <label class="f">Récurrence (exclusion planifiée)<select class="input" id="rec"><option value="">Aucune (fenêtre unique)</option><option value="daily" ${x.recurrence === "daily" ? "selected" : ""}>Quotidienne</option><option value="weekly" ${x.recurrence === "weekly" ? "selected" : ""}>Hebdomadaire</option><option value="monthly_nth" ${x.recurrence === "monthly_nth" ? "selected" : ""}>Mensuelle (ex. Patch Tuesday)</option></select></label>
          <label class="f">Fin de la récurrence<input class="input" type="date" id="until" value="${x.recur_until && !x.recur_until.startsWith("0001") ? x.recur_until.slice(0, 10) : ""}"></label>
          <div class="f full" id="recd"><span>Jours</span><div class="row">${DAYS.map((d, i) => `<label class="check"><input type="checkbox" class="rd" value="${i + 1}" ${(x.recur_days || []).includes(i + 1) ? "checked" : ""}> ${d.slice(0, 3)}</label>`).join("")}</div></div>
          <label class="f" id="recn">Occurrence dans le mois<select class="input" id="nth">${[[1, "1er"], [2, "2e"], [3, "3e"], [4, "4e"], [-1, "Dernier"]].map(([v, l]) => `<option value="${v}" ${x.recur_nth === v ? "selected" : ""}>${l}</option>`).join("")}</select></label>
          <p class="hint full" style="margin:0">Pour une récurrence, Début/Fin définissent l'heure et la durée de chaque occurrence (≤ 24 h) à partir de la date de début. Un changement approuvé saisi manuellement est soumis au principe des quatre yeux.</p></div>`,
        actions: [
          ...(x.id && SAF.can("admin") ? [{ label: "Supprimer", cls: "danger", run: async () => { await SAF.del(`/api/changes/${x.id}`); SAF.route(); } }] : []),
          { label: "Annuler" },
          { label: "Enregistrer", cls: "pri", run: async (m) => {
            const rec = $("#rec", m).value;
            const days = $$(".rd:checked", m).map((e) => +e.value);
            const body = { ref: $("#ref", m).value.trim(), state: $("#state", m).value, title: $("#title", m).value, start: new Date($("#start", m).value).toISOString(), end: new Date($("#end", m).value).toISOString(), hosts: $("#hosts", m).value, paths: $("#paths", m).value, requester: $("#req", m).value, approver: $("#app", m).value, source: x.source || "manual",
              recurrence: rec, recur_days: rec === "monthly_nth" ? days.slice(0, 1) : days, recur_nth: +$("#nth", m).value, recur_until: $("#until", m).value ? new Date($("#until", m).value + "T23:59:59").toISOString() : undefined };
            if (rec && rec !== "daily" && !days.length) throw new Error("Choisissez au moins un jour");
            await (x.id ? SAF.put(`/api/changes/${x.id}`, body) : SAF.post("/api/changes", body));
            SAF.toast("Changement enregistré", "Les événements de la fenêtre ont été rapprochés.", "ok");
            SAF.route();
          } },
        ],
      });
    };
    $("#new", c)?.addEventListener("click", () => edit());
    SAF.bindRows($("#list", c), rows, (x) => { edit(x); syncRec(); });
    $("#new", c)?.addEventListener("click", syncRec);
    function syncRec() {
      const m = $(".modal");
      if (!m || !$("#rec", m)) return;
      const f = () => { const v = $("#rec", m).value; $("#recd", m).style.display = v === "weekly" || v === "monthly_nth" ? "" : "none"; $("#recn", m).style.display = v === "monthly_nth" ? "" : "none"; $("#until", m).closest("label").style.display = v ? "" : "none"; };
      $("#rec", m).addEventListener("change", f);
      f();
    }
  };

  /* ================= BASELINES ================= */
  SAF.pages.references = async function (c, rest) {
    if (rest[0]) return baselineDetail(c, rest[0]);
    const [rows, hosts, profiles] = await Promise.all([SAF.get("/api/baselines"), SAF.get("/api/hosts"), SAF.get("/api/profiles")]);
    c.innerHTML = `<div class="page"><div class="panel"><div class="hd"><h3>Références d'intégrité signées</h3>
      <div class="sp"><a class="btn" href="/api/signing-key">${icon.download} Clé publique</a>${SAF.can("analyst") ? `<button class="btn pri" id="new">${icon.plus} Capturer une référence</button>` : ""}</div></div>
      <div class="bd"><p class="hint" style="margin-top:0">Chaque référence est un manifeste des empreintes SHA-256 signé Ed25519 par la plateforme, vérifiable hors ligne par un auditeur avec OpenSSL. Un contrôle de dérive quotidien compare l'état réel à la dernière référence — y compris pour les changements survenus pendant qu'un agent était hors ligne. Chaque nouvel agent reçoit automatiquement sa référence à l'enrôlement ; une référence « dorée » par profil et groupe mesure la conformité de toute la flotte.</p>
      <div id="list">${SAF.table(
        [
          { h: "Référence", f: (b) => `<b>${esc(b.name)}</b> <span class="chip">v${b.version || 1}</span>${b.superseded ? ` <span class="chip muted">remplacée</span>` : ""}${b.pending_promote ? ` <span class="chip" style="color:var(--sec)">${b.pending_promote} promotion(s) en file</span>` : ""}${b.golden ? ` <span class="chip golden">${icon.shield.replace("<svg", '<svg width="11" height="11"')} référence dorée</span>` : ""}${b.auto ? ` <span class="chip muted">auto · enrôlement</span>` : ""}<div class="mono muted" style="font-size:11.5px">${esc(b.id)}</div>` },
          { h: "Actif", f: (b) => esc(b.hostname) },
          { h: "Fichiers", f: (b) => `<b class="mono">${b.file_count}</b>` },
          { h: "Statut", f: (b) => (b.status === "signed" ? `<span class="st resolved">${icon.lock.replace("<svg", '<svg width="12" height="12"')} Signée</span>` : b.status === "error" ? `<span class="st new">Erreur</span>` : `<span class="st acknowledged"><span class="spin" style="width:11px;height:11px"></span> Collecte</span>`) },
          { h: "Dérive", f: (b) => (b.last_check_at && !b.last_check_at.startsWith("0001") ? (b.drift_count ? `<b style="color:var(--hi)">${b.drift_count} écart(s)</b>` : `<span style="color:var(--ok)">Conforme</span>`) : `<span class="muted">non contrôlée</span>`) },
          { h: "Créée", f: (b) => `${SAF.fmtDate(b.created_at)}<div class="muted" style="font-size:11.5px">${esc(b.created_by)}</div>` },
          { h: "Empreinte du manifeste", f: (b) => `<span class="mono muted" style="font-size:11px">${esc((b.manifest_sha256 || "").slice(0, 24))}…</span>` },
        ],
        rows,
        { click: true, empty: "Aucune référence. Capturez la première pour vos actifs critiques." }
      )}</div></div></div></div>`;
    SAF.bindRows($("#list", c), rows, (b) => SAF.go(`#/references/${b.id}`));
    $("#new", c)?.addEventListener("click", () => {
      SAF.modal({
        title: "Capturer une référence signée",
        body: `<div class="form"><label class="f">Profil FIM<select class="input" id="pr">${profiles.filter((p) => p.enabled).map((p) => `<option value="${esc(p.id)}" data-p="${esc(p.platform)}">${esc(p.name)}</option>`).join("")}</select></label>
          <label class="f">Nom (facultatif)<input class="input" id="nm" placeholder="Référence trimestrielle T4"></label>
          <div class="f"><span>Actifs</span><div class="hostpick" id="hp"></div></div></div>`,
        actions: [{ label: "Annuler" }, { label: "Lancer la capture", cls: "pri", run: async (m) => {
          const ids = $$("#hp input:checked", m).map((x) => x.value);
          if (!ids.length) throw new Error("Sélectionnez au moins un actif");
          const r = await SAF.post("/api/baselines", { host_ids: ids, profile_id: $("#pr", m).value, name: $("#nm", m).value });
          SAF.toast(`${r.created.length} capture(s) lancée(s)`, (r.errors || []).join(" · "), r.errors?.length ? "err" : "ok");
          SAF.route();
        } }],
      });
      const m = $(".modal");
      const fill = () => {
        const p = $("#pr", m).selectedOptions[0]?.dataset.p;
        const hs = hosts.filter((h) => h.platform === p && h.inventory);
        $("#hp", m).innerHTML = hs.length ? `<label class="check"><input type="checkbox" id="hall"> <b>Tout sélectionner</b></label>` + hs.map((h) => `<label class="check"><input type="checkbox" value="${esc(h.id)}"> ${esc(h.hostname)} <span class="muted">${esc(h.group)}</span></label>`).join("") : `<span class="muted">Aucun actif compatible.</span>`;
        $("#hall", m)?.addEventListener("change", (e) => $$("#hp input[value]", m).forEach((x) => (x.checked = e.target.checked)));
      };
      $("#pr", m).addEventListener("change", fill);
      fill();
    });
    SAF.on((msg) => { if (msg.type === "baseline") { clearTimeout(SAF._bl); SAF._bl = setTimeout(SAF.route, 600); } });
  };

  async function baselineDetail(c, id) {
    const d = await SAF.get(`/api/baselines/${encodeURIComponent(id)}`);
    const b = d.baseline;
    c.innerHTML = `<div class="page"><div class="row mb"><a class="btn ghost sm" href="#/references">← Références</a></div>
      <div class="grid g-dash"><div class="panel"><div class="hd"><h3>${esc(b.name)}</h3><div class="sp">
        ${SAF.can("analyst") ? `<button class="btn" id="chk">${icon.radar} Contrôler la dérive</button>` : ""}${SAF.can("admin") && b.status === "signed" && !b.superseded ? `<button class="btn" id="gold">${icon.shield} ${b.golden ? "Retirer le statut doré" : "Référence dorée"}</button>` : ""}<a class="btn pri" href="/api/baselines/${esc(b.id)}/export">${icon.download} Dossier auditeur (.zip)</a></div></div>
        <div class="bd"><dl class="kv"><dt>Actif</dt><dd>${esc(b.hostname)}</dd><dt>Créée</dt><dd>${SAF.fmtDate(b.created_at)} par ${esc(b.created_by)}</dd><dt>Fichiers</dt><dd>${b.file_count}</dd>
          <dt>SHA-256 du manifeste</dt><dd class="mono">${esc(b.manifest_sha256)}</dd><dt>Clé de signature</dt><dd class="mono">${esc(b.key_fingerprint)}</dd>
          <dt>Version</dt><dd>v${b.version || 1}${b.superseded ? " (remplacée par une version plus récente)" : ""}</dd><dt>Dernier contrôle</dt><dd>${b.last_check_at && !b.last_check_at.startsWith("0001") ? SAF.fmtDate(b.last_check_at) : "—"}</dd></dl></div></div>
        <div class="panel"><div class="hd"><h3>Vérification cryptographique</h3></div><div class="bd" style="text-align:center">
          <div style="font-size:46px;color:${d.verified ? "var(--ok)" : "var(--crit)"};filter:drop-shadow(0 0 16px currentColor)">${d.verified ? icon.shield.replace("<svg", '<svg width="64" height="64"') : icon.alert.replace("<svg", '<svg width="64" height="64"')}</div>
          <b>${d.verified ? "Signature valide" : "Vérification impossible"}</b><div class="hint">${esc(d.verify_message)}</div>
          <div class="copy mt" style="text-align:left">openssl pkeyutl -verify -pubin -inkey public_key.pem -rawin -in manifest.json -sigfile manifest.sig<button class="icon-btn" data-copy>${icon.copy}</button></div></div></div></div>
      ${b.golden ? `<div class="panel mt" id="fleet"><div class="hd"><h3>Conformité de la flotte à cette référence dorée</h3></div><div class="bd"><div class="spin"></div></div></div>` : ""}
      ${(d.drift || []).length ? `<div class="panel mt"><div class="hd"><h3 style="color:var(--hi)">Écarts constatés (${d.drift.length})</h3><div class="sp">${SAF.can("analyst") && !b.superseded ? `<button class="btn sm pri" id="prom">${icon.check} Intégrer la sélection dans la référence</button>` : ""}</div></div><div class="bd">${SAF.table([{ h: `<input aria-label="Tout sélectionner" type="checkbox" id="dall">`, w: "30px", f: (x) => `<input aria-label="Sélectionner le fichier" type="checkbox" class="dsel" value="${esc(x.path)}">` }, { h: "Type", f: (x) => `<span class="act ${x.kind === "added" ? "created" : x.kind === "removed" ? "deleted" : "modified"}">${esc({ added: "Ajouté", removed: "Supprimé", modified: "Modifié", metadata: "Droits" }[x.kind])}</span>` }, { h: "Fichier", f: (x) => `<span class="path">${esc(x.path)}</span>` }, { h: "Référence", f: (x) => `<span class="mono muted" style="font-size:11px">${esc((x.before || "").slice(0, 20))}</span>` }, { h: "Actuel", f: (x) => `<span class="mono" style="font-size:11px">${esc((x.after || "").slice(0, 20))}</span>` }], d.drift)}</div></div>` : ""}
      <div class="panel mt"><div class="hd"><h3>Chaîne des versions signées</h3></div><div class="bd"><div class="tl">${(d.chain || []).map((v) => `<div class="e"><div class="row" style="gap:8px"><span class="chip">v${v.version || 1}</span><span class="mono muted">${SAF.fmtDate(v.created_at)}</span><span class="muted">${esc(v.created_by)}</span>${v.id === b.id ? `<span class="chip" style="color:var(--pri)">affichée</span>` : `<a class="btn sm ghost" href="#/references/${esc(v.id)}">ouvrir</a>`}</div>
        <div class="mono muted" style="font-size:11px">manifeste ${esc((v.manifest_sha256 || "").slice(0, 24))}…${v.parent_sha256 ? " ← parent " + esc(v.parent_sha256.slice(0, 12)) + "…" : " (origine)"}</div>
        ${(v.promotions || []).map((p) => `<div class="dim" style="font-size:12.5px">• <span class="mono">${esc(p.path)}</span> — ${esc(p.justification)} <span class="muted">(${esc(p.by)})</span></div>`).join("")}</div>`).join("")}</div>
        ${(d.pending_promote || []).length ? `<div class="hint mt">${d.pending_promote.length} changement(s) approuvé(s) seront intégrés automatiquement à la prochaine version (cycle de 10 min).</div>` : ""}</div></div>
      <div class="panel mt"><div class="hd"><h3>Contenu de la référence</h3><div class="sp"><input aria-label="Filtrer" class="input" id="fq" placeholder="Filtrer…" style="width:200px"></div></div><div class="bd" id="items"></div></div></div>`;
    const draw = (q = "") => {
      const items = (d.items || []).filter((x) => !q || x.path.toLowerCase().includes(q)).slice(0, 2000);
      $("#items", c).innerHTML = SAF.table([{ h: "Fichier", f: (x) => `<span class="path">${esc(x.path)}</span>` }, { h: "SHA-256", f: (x) => `<span class="mono" style="font-size:11px">${esc(x.sha256)}</span>` }, { h: "Taille", f: (x) => `<span class="mono">${x.size}</span>` }, { h: "Mode", f: (x) => `<span class="mono">${esc(x.mode)}</span>` }, { h: "uid:gid", f: (x) => `<span class="mono">${esc(x.uid)}:${esc(x.gid)}</span>` }], items, { max: 520 });
    };
    draw();
    $("#fq", c).addEventListener("input", (e) => draw(e.target.value.toLowerCase()));
    $("#dall", c)?.addEventListener("change", (e) => $$(".dsel", c).forEach((x) => (x.checked = e.target.checked)));
    $("#prom", c)?.addEventListener("click", () => {
      const paths = $$(".dsel:checked", c).map((x) => x.value);
      if (!paths.length) return SAF.toast("Sélectionnez au moins un écart", "", "err");
      SAF.modal({
        title: `Intégrer ${paths.length} écart(s) dans une nouvelle version`,
        body: `<div class="form"><p class="hint" style="margin:0">Une version ${(b.version || 1) + 1} signée, chaînée à la version actuelle, sera créée. Soumis au principe des quatre yeux.</p><label class="f">Justification<textarea class="input" id="j" style="font-family:var(--sans)"></textarea></label><label class="f">Ticket<input class="input" id="t"></label></div>`,
        actions: [{ label: "Annuler" }, { label: "Créer la version", cls: "pri", run: async (m) => { const nb = await SAF.post(`/api/baselines/${id}/promote`, { paths, justification: $("#j", m).value, ticket: $("#t", m).value }); SAF.go(`#/references/${nb.id}`); } }],
      });
    });
    $("#gold", c)?.addEventListener("click", () => SAF.modal({
      title: b.golden ? "Retirer le statut de référence dorée" : "Définir comme référence dorée",
      body: b.golden ? `<p class="hint">Les autres hôtes ne seront plus comparés à cette référence.</p>` : `<div class="form"><p class="hint" style="margin:0">Tous les hôtes du même profil et du même groupe seront comparés à cette version signée (configuration de référence, « build » maître). Une seule référence dorée par profil et groupe ; elle suit automatiquement ses versions promues.</p>
        <label class="f">Chemins propres à chaque hôte, exclus de la comparaison (un motif par ligne)<textarea class="input mono" id="ex" style="min-height:140px">/etc/hostname
/etc/machine-id
/etc/ssh/ssh_host_*
/etc/hosts
/etc/adjtime
/etc/resolv.conf
/etc/sentinel-fim/**
/etc/shadow
/etc/shadow-
/etc/gshadow
/etc/gshadow-
C:\Windows\System32\config\**</textarea></label></div>`,
      actions: [{ label: "Annuler" }, { label: "Confirmer", cls: "pri", run: async (m) => { await SAF.post(`/api/baselines/${id}/golden`, { golden: !b.golden, exclude: b.golden ? null : $("#ex", m).value.split("\n") }); SAF.route(); } }],
    }));
    if (b.golden) SAF.get(`/api/baselines/${id}/compare`).then((g) => {
      const el = $("#fleet .bd", c);
      if (!el) return;
      const col = (s) => (s >= 98 ? "var(--ok)" : s >= 90 ? "var(--warn)" : "var(--hi)");
      el.innerHTML = `<div class="row mb" style="gap:24px"><div><div class="hint">Conformité moyenne</div><div style="font-size:34px;font-weight:800;color:${col(g.conformity)}">${g.conformity} %</div></div><div><div class="hint">Hôtes comparés</div><div style="font-size:34px;font-weight:800">${g.hosts.length}</div></div><div><div class="hint">Groupe</div><div class="chip">${esc(g.group || "—")}</div></div><div class="hint" style="flex:1">${g.items} fichiers de référence · ${(g.exclude || []).length} motif(s) exclu(s)</div></div>` +
        SAF.table([
          { h: "Hôte", f: (h) => `<b>${esc(h.hostname)}</b><div class="muted" style="font-size:11.5px">v${h.version} · ${SAF.fmtDate(h.signed_at)}</div>` },
          { h: "Conformité", f: (h) => `<div class="row" style="gap:8px"><div style="width:140px;height:8px;border-radius:6px;background:rgba(148,163,184,.15);overflow:hidden"><div style="width:${h.score}%;height:100%;background:${col(h.score)}"></div></div><b style="color:${col(h.score)}">${h.score} %</b></div>` },
          { h: "Différents", f: (h) => (h.different ? `<b style="color:var(--hi)">${h.different}</b>` : "0") },
          { h: "Manquants", f: (h) => h.missing },
          { h: "En plus", f: (h) => h.extra },
          { h: "Droits", f: (h) => h.metadata },
          { h: "", f: (h) => (h.diffs.length ? `<button class="btn sm" data-gd="${esc(h.host_id)}">Écarts</button>` : `<span style="color:var(--ok)">identique</span>`) },
        ], g.hosts, { empty: "Aucun autre hôte de ce profil et de ce groupe n'a encore de référence signée (créée automatiquement à l'enrôlement)." });
      $$("[data-gd]", el).forEach((btn) => btn.addEventListener("click", () => {
        const h = g.hosts.find((x) => x.host_id === btn.dataset.gd);
        const K = { different: ["Contenu différent", "modified"], missing: ["Absent de l'hôte", "deleted"], extra: ["Absent de la référence", "created"], metadata: ["Droits différents", "modified"] };
        SAF.modal({ title: `${h.hostname} — écarts à la référence dorée`, wide: true, body: SAF.table([{ h: "Écart", f: (x) => `<span class="act ${K[x.kind][1]}">${K[x.kind][0]}</span>` }, { h: "Fichier", f: (x) => `<span class="path">${esc(x.path)}</span>` }, { h: "Référence dorée", f: (x) => `<span class="mono muted" style="font-size:11px">${esc((x.golden || "").slice(0, 20))}</span>` }, { h: "Hôte", f: (x) => `<span class="mono" style="font-size:11px">${esc((x.host || "").slice(0, 20))}</span>` }], h.diffs), actions: [{ label: "Fermer" }] });
      }));
    }).catch((e) => { const el = $("#fleet .bd", c); if (el) el.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; });
    $("#chk", c)?.addEventListener("click", async () => { try { await SAF.post(`/api/baselines/${id}/check`); SAF.toast("Contrôle de dérive lancé", "Résultat dès la réponse de l'agent.", "ok"); } catch (e) { SAF.err(e); } });
    SAF.on((m) => { if (m.type === "baseline" && m.data.id === id) baselineDetail(c, id); });
  }

  /* ================= LIVE QUERY ================= */
  SAF.pages.requetes = async function (c) {
    const [hosts, hist, carves] = await Promise.all([SAF.get("/api/hosts"), SAF.get("/api/queries?purpose=live"), SAF.get("/api/carves")]);
    const samples = [
      ["Utilisateurs avec UID 0", "SELECT username, uid, shell, directory FROM users WHERE uid = 0;"],
      ["Clés SSH autorisées", "SELECT u.username, k.key_file, k.algorithm FROM users u JOIN authorized_keys k USING(uid);"],
      ["Binaires SUID", "SELECT path, mode, uid FROM suid_bin;"],
      ["Modules noyau chargés", "SELECT name, size, used_by, status FROM kernel_modules;"],
      ["Tâches planifiées", "SELECT command, path, minute, hour FROM crontab;"],
      ["Connexions sortantes", "SELECT p.name, s.remote_address, s.remote_port FROM process_open_sockets s JOIN processes p USING(pid) WHERE s.remote_port > 0;"],
    ];
    c.innerHTML = `<div class="page"><div class="grid g-dash">
      <div class="panel"><div class="hd"><h3>Investigation en direct (SQL osquery)</h3></div><div class="bd"><div class="form">
        <textarea aria-label="Requête SQL osquery" class="input" id="sql" style="min-height:130px">SELECT pid, name, path, cmdline FROM processes WHERE on_disk = 0;</textarea>
        <div class="row">${samples.map(([l, s]) => `<button class="btn sm ghost" data-s="${esc(s)}">${esc(l)}</button>`).join("")}</div>
        <div class="f"><span class="dim" style="font-size:12px;font-weight:600">Actifs ciblés</span><div class="hostpick">${`<label class="check"><input type="checkbox" id="hall"> <b>Tous les actifs</b></label>` + hosts.filter((h) => h.inventory).map((h) => `<label class="check"><input type="checkbox" value="${esc(h.id)}"> ${esc(h.hostname)} <span class="muted">${esc(h.platform)} · ${esc(h.group)}</span></label>`).join("")}</div></div>
        ${SAF.can("admin") ? `<div class="row"><button class="btn pri" id="run">${icon.play} Exécuter</button><span class="hint">Lecture seule · chaque exécution est tracée dans le journal d'audit.</span></div>` : `<div class="hint">L'exécution est réservée aux administrateurs.</div>`}</div></div></div>
      <div class="panel"><div class="hd"><h3>Fichiers collectés</h3></div><div class="bd">${SAF.table([{ h: "Actif", f: (x) => esc(x.hostname) }, { h: "Fichier", f: (x) => `<span class="path">${esc(x.path)}</span>` }, { h: "État", f: (x) => (x.status === "complete" ? `<a class="btn sm ok" href="/api/carves/${esc(x.id)}/download">${icon.download} .tar</a>` : `<span class="chip">${esc(x.status)}</span>`) }], carves, { empty: "Aucune collecte." })}</div></div></div>
      <div class="panel mt"><div class="hd"><h3>Historique des requêtes</h3></div><div class="bd" id="hist"></div></div></div>`;
    const drawHist = (rows) => {
      $("#hist", c).innerHTML = SAF.table([{ h: "Date", f: (q) => SAF.fmtDate(q.created_at, true) }, { h: "Actif", f: (q) => esc(q.hostname) }, { h: "Requête", f: (q) => `<div class="mono trunc" style="max-width:520px">${esc(q.sql)}</div>` }, { h: "Par", f: (q) => esc(q.created_by) }, { h: "État", f: (q) => `<span class="st ${q.status === "done" ? "resolved" : q.status === "error" ? "new" : "acknowledged"}">${esc(q.status)}</span>` }, { h: "Lignes", f: (q) => `<b class="mono">${q.rows}</b>` }], rows, { click: true, empty: "Aucune requête." });
      SAF.bindRows($("#hist", c), rows, (q) => SAF.showQuery(q.id));
    };
    drawHist(hist);
    $$("[data-s]", c).forEach((b) => b.addEventListener("click", () => ($("#sql", c).value = b.dataset.s)));
    $("#hall", c).addEventListener("change", (e) => $$(".hostpick input[value]", c).forEach((x) => (x.checked = e.target.checked)));
    $("#run", c)?.addEventListener("click", async () => {
      const ids = $$(".hostpick input[value]:checked", c).map((x) => x.value);
      try {
        const r = await SAF.post("/api/queries", { host_ids: ids, sql: $("#sql", c).value });
        SAF.toast(`Requête envoyée à ${r.ids.length} actif(s)`, "Résultats dans l'historique dès réception.", "ok");
        drawHist(await SAF.get("/api/queries?purpose=live"));
      } catch (e) { SAF.err(e); }
    });
    SAF.on(async (m) => { if (m.type === "query" && m.data.purpose === "live") drawHist(await SAF.get("/api/queries?purpose=live")); });
  };

  /* ================= COMPLIANCE ================= */
  SAF.pages.conformite = async function (c) {
    const fws = [
      ["pci", "PCI DSS v4.0.1", "Exigences 10 & 11.5 — détection des modifications non autorisées, journalisation."],
      ["dora", "DORA", "Règlement (UE) 2022/2554 — articles 9 & 10 : protection, prévention et détection TIC."],
      ["iso27001", "ISO/IEC 27001:2022", "Annexe A 8.9, 8.15, 8.16, 8.32 — configuration, journalisation, surveillance, changements."],
      ["swift", "SWIFT CSCF", "Contrôles 6.2 & 6.4 — intégrité logicielle et journalisation de la zone sécurisée."],
    ];
    c.innerHTML = `<div class="page"><div class="row mb"><span class="dim">Période</span><div class="seg" id="per">${[[30, "30 jours"], [90, "90 jours"], [365, "12 mois"]].map(([v, l], i) => `<button data-v="${v}" class="${i === 0 ? "on" : ""}">${l}</button>`).join("")}</div></div>
      <div class="grid g2">${fws.map(([id, t, d]) => `<div class="panel fw-card" data-fw="${id}"><div class="bd"><div class="row"><span class="chip">${id.toUpperCase()}</span><span style="margin-left:auto;color:var(--pri)">${icon.report}</span></div>
        <div class="big">${esc(t)}</div><div class="dim">${esc(d)}</div><div class="row mt"><span class="btn sm pri">${icon.file} Générer le rapport</span><span class="hint">HTML imprimable en PDF · horodaté · tracé</span></div></div></div>`).join("")}</div>
      <div class="panel mt"><div class="bd hint">Les rapports rassemblent automatiquement les éléments de preuve produits par la plateforme (couverture, détections, rapprochement avec les changements, références signées, intégrité du journal d'audit). Ils facilitent l'évaluation mais ne remplacent pas l'avis de l'évaluateur (QSA, audit interne ou externe).</div></div></div>`;
    let days = 30;
    $$("#per button", c).forEach((b) => b.addEventListener("click", () => { days = +b.dataset.v; $$("#per button", c).forEach((x) => x.classList.toggle("on", x === b)); }));
    $$("[data-fw]", c).forEach((p) => p.addEventListener("click", () => window.open(`/api/reports/compliance?framework=${p.dataset.fw}&days=${days}`, "_blank", "noopener")));
  };
})();
