/* SENTINEL-AGENTIC-FIM — profiles, rules, audit, deployment, settings. © Optimium Nexus LLC. */
"use strict";
(function () {
  const { esc, $, $$, icon } = SAF;

  /* ================= PROFILES ================= */
  SAF.pages.profils = async function (c) {
    const rows = await SAF.get("/api/profiles");
    const admin = SAF.can("admin");
    c.innerHTML = `<div class="page"><div class="panel"><div class="hd"><h3>Profils de surveillance</h3><div class="sp">${admin ? `<button class="btn pri" id="new">${icon.plus} Nouveau profil</button>` : ""}</div></div>
      <div class="bd"><p class="hint" style="margin-top:0">Syntaxe des chemins : <span class="mono">%</span> = un niveau, <span class="mono">%%</span> = récursif (ex. <span class="mono">/etc/ssh/%%</span>). Les profils « temps réel » sont compilés en politique noyau eBPF pour les serveurs Linux ; le mode blocage refuse les écritures des binaires non autorisés.</p>
      <div id="list">${SAF.table(
        [
          { h: "Profil", f: (p) => `<b>${esc(p.name)}</b>${p.builtin ? ` <span class="chip">Modèle</span>` : ""}<div class="muted" style="font-size:12px;max-width:520px">${esc(p.description)}</div>` },
          { h: "Plateforme", f: (p) => SAF.plat(p.platform) },
          { h: "Chemins", f: (p) => `<b class="mono">${p.paths.length}</b>${(p.registry || []).length ? ` <span class="muted">+ ${p.registry.length} clés</span>` : ""}` },
          { h: "Groupes", f: (p) => (p.groups || []).map((g) => `<span class="chip">${g === "*" ? "Tous" : esc(g)}</span>`).join(" ") },
          { h: "Modes", f: (p) => `${p.realtime ? `<span class="chip" style="color:var(--sec)">Temps réel</span>` : ""} ${p.enforce ? `<span class="chip" style="color:var(--crit)">Blocage</span>` : ""} ${p.capture_content ? `<span class="chip" style="color:var(--pri)">Contenu</span>` : ""} ${(p.log_paths || []).length ? `<span class="chip">Journaux</span>` : ""} ${(p.inventories || []).length ? `<span class="chip">Inventaires ${p.inventories.length}</span>` : ""}` },
          { h: "Référentiels", f: (p) => (p.frameworks || []).map((f) => `<span class="chip">${esc(f.toUpperCase())}</span>`).join(" ") },
          { h: "État", f: (p) => (p.enabled ? `<span class="st resolved">Actif</span>` : `<span class="st false_positive">Inactif</span>`) },
        ],
        rows,
        { click: true }
      )}</div></div></div></div>`;
    $("#new", c)?.addEventListener("click", () => editProfile({ platform: "linux", enabled: true, groups: ["*"], paths: [{ path: "", category: "Personnalisé", criticality: 3 }], frameworks: ["pci"] }));
    SAF.bindRows($("#list", c), rows, editProfile);
  };

  function editProfile(p) {
    const admin = SAF.can("admin");
    const dis = admin ? "" : "disabled";
    const pathRow = (x = {}) => `<div class="pathrow"><input aria-label="Chemin surveillé" class="input mono pp" value="${esc(x.path || "")}" placeholder="/etc/app/%%" ${dis}><input aria-label="Catégorie" class="input pc" value="${esc(x.category || "")}" placeholder="Catégorie" ${dis}>
      <select aria-label="Criticité" class="input pk" ${dis}>${[1, 2, 3, 4].map((n) => `<option value="${n}" ${(x.criticality || 3) === n ? "selected" : ""}>C${n}</option>`).join("")}</select>${admin ? `<button class="icon-btn rm" title="Retirer">${icon.trash}</button>` : "<span></span>"}</div>`;
    const d = SAF.drawer(p.id ? esc(p.name) : "Nouveau profil", `<div class="form c2">
      <label class="f full">Nom<input class="input" id="nm" value="${esc(p.name || "")}" ${dis}></label>
      <label class="f full">Description<input class="input" id="ds" value="${esc(p.description || "")}" ${dis}></label>
      <label class="f">Plateforme<select class="input" id="pl" ${dis}>${[["linux", "Linux"], ["windows", "Windows"], ["darwin", "macOS"]].map(([v, l]) => `<option value="${v}" ${p.platform === v ? "selected" : ""}>${l}</option>`).join("")}</select></label>
      <label class="f">Groupes d'actifs (séparés par des virgules, * = tous)<input class="input" id="gr" value="${esc((p.groups || []).join(", "))}" ${dis}></label>
      <div class="full row" style="gap:22px"><label class="sw"><input type="checkbox" id="en" ${p.enabled ? "checked" : ""} ${dis}> Actif</label>
        <label class="sw"><input type="checkbox" id="rt" ${p.realtime ? "checked" : ""} ${dis}> Temps réel noyau (eBPF)</label>
        <label class="sw"><input type="checkbox" id="ef" ${p.enforce ? "checked" : ""} ${dis}> Blocage des écritures</label></div>
      <div class="full"><div class="row" style="justify-content:space-between"><b class="dim" style="font-size:12px">Chemins surveillés</b>${admin ? `<button class="btn sm" id="addp">${icon.plus} Ajouter</button>` : ""}</div>
        <div id="paths" class="mt">${(p.paths || []).map(pathRow).join("")}</div></div>
      <label class="f full">Exclusions (une par ligne)<textarea class="input" id="ex" ${dis}>${esc((p.excludes || []).join("\n"))}</textarea></label>
      <div class="full"><label class="sw"><input type="checkbox" id="cc" ${p.capture_content ? "checked" : ""} ${dis}> Capturer le contenu des fichiers texte et afficher les différences</label></div>
      <label class="f full">Ne jamais capturer (secrets, clés — une règle glob par ligne)<textarea class="input" id="nd" ${dis}>${esc((p.nodiff || []).join("\n"))}</textarea></label>
      <label class="f full">Journaux d'audit protégés contre la troncature (PCI DSS 10.3.4, un chemin par ligne)<textarea class="input" id="lp" ${dis}>${esc((p.log_paths || []).join("\n"))}</textarea></label>
      <label class="f full">Inventaire des répertoires sensibles — une ligne par répertoire : <span class="mono">répertoire | noms autorisés (glob) | fichiers requis</span><textarea class="input mono" id="inv" ${dis} placeholder="/etc/sudoers.d | README, 90-cloud-init-users |&#10;/etc/cron.d | e2scrub_all, sysstat | sauvegarde-pci">${esc((p.inventories || []).map((i) => `${i.dir} | ${(i.allowed || []).join(", ")} | ${(i.required || []).join(", ")}`).join("\n"))}</textarea><span class="hint">Tout autre fichier créé ou présent dans le répertoire est signalé, de même qu'un fichier requis qui disparaît. Contrôle en temps réel et inventaire complet quotidien.</span></label>
      <label class="f full">Clés de registre Windows (une par ligne, motifs LIKE)<textarea class="input" id="rg" ${dis}>${esc((p.registry || []).join("\n"))}</textarea></label>
      <label class="f full">Binaires autorisés à écrire en mode blocage (un par ligne)<textarea class="input" id="aw" ${dis}>${esc((p.allowed_writers || []).join("\n"))}</textarea></label>
      <label class="f full">Référentiels (pci, dora, iso27001, swift)<input class="input" id="fw" value="${esc((p.frameworks || []).join(", "))}" ${dis}></label></div>`,
      admin ? `${p.id ? `<button class="btn danger" id="delp" style="margin-right:auto">${icon.trash} Supprimer</button>` : ""}<button class="btn" data-close>Annuler</button><button class="btn pri" id="savep">Enregistrer</button>` : "");
    $$("[data-close]", d).forEach((b) => b.addEventListener("click", SAF.closeOverlay));
    const bindRm = () => $$(".rm", d).forEach((b) => (b.onclick = () => b.closest(".pathrow").remove()));
    bindRm();
    $("#addp", d)?.addEventListener("click", () => { $("#paths", d).insertAdjacentHTML("beforeend", pathRow()); bindRm(); });
    const lines = (s) => s.split("\n").map((x) => x.trim()).filter(Boolean);
    $("#savep", d)?.addEventListener("click", async () => {
      const body = {
        name: $("#nm", d).value, description: $("#ds", d).value, platform: $("#pl", d).value,
        groups: $("#gr", d).value.split(",").map((x) => x.trim()).filter(Boolean), enabled: $("#en", d).checked, realtime: $("#rt", d).checked, enforce: $("#ef", d).checked,
        paths: $$(".pathrow", d).map((r) => ({ path: $(".pp", r).value.trim(), category: $(".pc", r).value.trim(), criticality: +$(".pk", r).value })).filter((x) => x.path),
        excludes: lines($("#ex", d).value), registry: lines($("#rg", d).value), allowed_writers: lines($("#aw", d).value),
        frameworks: $("#fw", d).value.split(",").map((x) => x.trim().toLowerCase()).filter(Boolean),
        capture_content: $("#cc", d).checked, nodiff: lines($("#nd", d).value), log_paths: lines($("#lp", d).value),
        inventories: lines($("#inv", d).value).map((l) => { const [dir, al, rq] = l.split("|").map((x) => (x || "").trim()); const sp = (x) => (x || "").split(",").map((y) => y.trim()).filter(Boolean); return { dir, allowed: sp(al), required: sp(rq) }; }).filter((x) => x.dir),
      };
      if (body.enforce && !body.allowed_writers.length && !(await SAF.confirm("Blocage sans liste d'autorisation", "Aucun binaire n'est autorisé : toute écriture sur ces chemins sera refusée, y compris par les mises à jour. Continuer ?", "Activer quand même"))) return;
      try { await (p.id ? SAF.put(`/api/profiles/${p.id}`, body) : SAF.post("/api/profiles", body)); SAF.toast("Profil enregistré", "Les agents appliqueront la configuration à leur prochain rafraîchissement (≤ 60 s).", "ok"); SAF.closeOverlay(); SAF.route(); } catch (e) { SAF.err(e); }
    });
    $("#delp", d)?.addEventListener("click", async () => {
      if (!(await SAF.confirm("Supprimer le profil", `« ${p.name} » ne sera plus appliqué aux actifs.`, "Supprimer"))) return;
      try { await SAF.del(`/api/profiles/${p.id}`); SAF.closeOverlay(); SAF.route(); } catch (e) { SAF.err(e); }
    });
  }

  /* ================= RULES ================= */
  SAF.pages.regles = async function (c) {
    const rows = await SAF.get("/api/rules");
    const admin = SAF.can("admin");
    c.innerHTML = `<div class="page"><div class="panel"><div class="hd"><h3>Règles de détection & d'ajustement</h3><div class="sp">${admin ? `<button class="btn pri" id="new">${icon.plus} Nouvelle règle</button>` : ""}</div></div>
      <div class="bd"><p class="hint" style="margin-top:0"><b>Escalader</b> force une alerte avec une sévérité minimale · <b>Ajuster</b> ajoute ou retire des points de risque · <b>Supprimer</b> ignore l'événement (bruit connu). Globs : <span class="mono">*</span> un segment, <span class="mono">**</span> récursif, <span class="mono">{a,b}</span> alternatives.</p>
      <div id="list">${SAF.table(
        [
          { h: "Règle", f: (r) => `<b>${esc(r.name)}</b>${r.builtin ? ` <span class="chip">Modèle</span>` : ""}<div class="muted" style="font-size:12px">${esc(r.description)}</div>` },
          { h: "Critères", f: (r) => `<div class="mono" style="font-size:11.5px">${["path", "action", "process", "user", "source"].filter((k) => r.match[k]).map((k) => `${k}=${esc(r.match[k])}`).join("<br>")}</div>` },
          { h: "Effet", f: (r) => `<span class="chip" style="color:${r.effect === "escalate" ? "var(--crit)" : r.effect === "suppress" ? "var(--tx3)" : "var(--pri)"}">${esc({ escalate: "Escalader", adjust: "Ajuster", suppress: "Supprimer" }[r.effect])}</span> ${r.severity ? SAF.sev(r.severity) : ""} <span class="mono">${r.risk_boost > 0 ? "+" : ""}${r.risk_boost || ""}</span>` },
          { h: "MITRE", f: (r) => SAF.mitre(r.mitre) },
          { h: "Déclench.", f: (r) => `<b class="mono">${r.hits}</b>` },
          { h: "État", f: (r) => (r.enabled ? `<span class="st resolved">Active</span>` : `<span class="st false_positive">Inactive</span>`) },
        ],
        rows,
        { click: true }
      )}</div></div></div></div>`;
    $("#new", c)?.addEventListener("click", () => editRule({ effect: "adjust", enabled: true, match: {}, risk_boost: 10 }));
    SAF.bindRows($("#list", c), rows, editRule);
  };

  function editRule(r) {
    const admin = SAF.can("admin"), dis = admin ? "" : "disabled";
    const m = r.match || {};
    const d = SAF.drawer(r.id ? esc(r.name) : "Nouvelle règle", `<div class="form c2">
      <label class="f full">Nom<input class="input" id="nm" value="${esc(r.name || "")}" ${dis}></label>
      <label class="f full">Description<input class="input" id="ds" value="${esc(r.description || "")}" ${dis}></label>
      <label class="f full">Chemin (glob)<input class="input mono" id="mp" value="${esc(m.path || "")}" placeholder="/etc/app/**" ${dis}></label>
      <label class="f">Action<select class="input" id="ma" ${dis}><option value="">Toutes</option>${Object.entries(SAF.ACT_FR).map(([k, v]) => `<option value="${k}" ${m.action === k ? "selected" : ""}>${v}</option>`).join("")}</select></label>
      <label class="f">Source<select class="input" id="ms" ${dis}><option value="">Toutes</option>${Object.entries(SAF.SRC_FR).map(([k, v]) => `<option value="${k}" ${m.source === k ? "selected" : ""}>${v}</option>`).join("")}</select></label>
      <label class="f">Processus (glob)<input class="input mono" id="mpr" value="${esc(m.process || "")}" placeholder="**/python*" ${dis}></label>
      <label class="f">Utilisateur<input class="input" id="mu" value="${esc(m.user || "")}" ${dis}></label>
      <label class="f">Effet<select class="input" id="ef" ${dis}>${[["adjust", "Ajuster le risque"], ["escalate", "Escalader (alerte forcée)"], ["suppress", "Supprimer (ignorer)"]].map(([v, l]) => `<option value="${v}" ${r.effect === v ? "selected" : ""}>${l}</option>`).join("")}</select></label>
      <label class="f">Sévérité minimale (escalade)<select class="input" id="sv" ${dis}><option value="">—</option>${["critical", "high", "medium", "low"].map((s) => `<option value="${s}" ${r.severity === s ? "selected" : ""}>${SAF.SEV_FR[s]}</option>`).join("")}</select></label>
      <label class="f">Points de risque (−100 à +100)<input class="input" type="number" id="rb" value="${r.risk_boost || 0}" ${dis}></label>
      <label class="f">Techniques MITRE (virgules)<input class="input mono" id="mt" value="${esc((r.mitre || []).join(", "))}" ${dis}></label>
      <label class="sw full"><input type="checkbox" id="en" ${r.enabled ? "checked" : ""} ${dis}> Règle active</label>
      <div class="full panel"><div class="bd"><div class="row"><b>Tester sur l'historique</b><button class="btn sm" id="test" style="margin-left:auto">${icon.play} Tester</button></div><div id="tres" class="hint mt"></div></div></div></div>`,
      admin ? `${r.id ? `<button class="btn danger" id="delr" style="margin-right:auto">${icon.trash} Supprimer</button>` : ""}<button class="btn" data-close>Annuler</button><button class="btn pri" id="saver">Enregistrer</button>` : "");
    $$("[data-close]", d).forEach((b) => b.addEventListener("click", SAF.closeOverlay));
    const match = () => ({ path: $("#mp", d).value.trim(), action: $("#ma", d).value, process: $("#mpr", d).value.trim(), user: $("#mu", d).value.trim(), source: $("#ms", d).value });
    $("#test", d).addEventListener("click", async () => {
      try { const t = await SAF.post("/api/rules/test", { match: match() }); $("#tres", d).innerHTML = `<b style="color:var(--pri)">${t.history_hits}</b> événement(s) correspondant(s) dans l'historique récent.${t.samples.length ? `<div class="mono mt" style="font-size:11.5px">${t.samples.map(esc).join("<br>")}</div>` : ""}`; } catch (e) { SAF.err(e); }
    });
    $("#saver", d)?.addEventListener("click", async () => {
      const body = { name: $("#nm", d).value, description: $("#ds", d).value, match: match(), effect: $("#ef", d).value, severity: $("#sv", d).value, risk_boost: +$("#rb", d).value, mitre: $("#mt", d).value.split(",").map((x) => x.trim()).filter(Boolean), enabled: $("#en", d).checked };
      try { await (r.id ? SAF.put(`/api/rules/${r.id}`, body) : SAF.post("/api/rules", body)); SAF.toast("Règle enregistrée", "", "ok"); SAF.closeOverlay(); SAF.route(); } catch (e) { SAF.err(e); }
    });
    $("#delr", d)?.addEventListener("click", async () => {
      if (!(await SAF.confirm("Supprimer la règle", `« ${r.name} »`, "Supprimer"))) return;
      try { await SAF.del(`/api/rules/${r.id}`); SAF.closeOverlay(); SAF.route(); } catch (e) { SAF.err(e); }
    });
  }

  /* ================= AUDIT ================= */
  SAF.pages.audit = async function (c) {
    c.innerHTML = `<div class="page"><div class="grid g-dash"><div class="panel"><div class="hd"><h3>Journal d'audit inaltérable</h3><div class="sp"><input aria-label="Filtrer" class="input" id="q" placeholder="Filtrer…" style="width:220px"><a class="btn" href="/api/audit/export">${icon.download} Export JSONL</a></div></div><div class="bd" id="list"></div></div>
      <div><div class="panel"><div class="hd"><h3>Intégrité de la chaîne</h3></div><div class="bd" id="ver" style="text-align:center"><p class="hint">Chaque entrée contient l'empreinte SHA-256 de la précédente : toute suppression ou altération rompt la chaîne. La tête de chaîne est signée Ed25519.</p><button class="btn pri" id="verify">${icon.shield} Vérifier la chaîne</button><div id="vres" class="mt"></div></div></div>
      <div class="panel mt"><div class="hd"><h3>Sceaux des journaux d'événements</h3><div class="sp"><button class="btn sm" id="seals">${icon.lock} Vérifier</button> <button class="btn sm" id="sealts">Horodater maintenant</button> <a class="btn sm" href="/api/seals/export" download>Exporter pour l'auditeur</a></div></div><div class="bd" id="sres"><p class="hint" style="margin:0">Chaque segment quotidien d'événements est scellé (SHA-256 chaîné et signé) dès la fin de la journée : toute modification ultérieure des données existantes est détectée (PCI DSS 10.3.4).</p></div></div></div></div></div>`;
    const load = async (q = "") => {
      const rows = await SAF.get(`/api/audit?limit=800&q=${encodeURIComponent(q)}`);
      $("#list", c).innerHTML = SAF.table([{ h: "N°", f: (e) => `<span class="mono muted">${e.seq}</span>` }, { h: "Date", f: (e) => `<span class="mono">${SAF.fmtDate(e.ts, true)}</span>` }, { h: "Acteur", f: (e) => `<b>${esc(e.actor)}</b><div class="muted mono" style="font-size:11px">${esc(e.ip || "")}</div>` }, { h: "Action", f: (e) => `<span class="mono" style="color:var(--pri)">${esc(e.action)}</span>` }, { h: "Cible", f: (e) => esc(e.target) }, { h: "Détail", f: (e) => `<div class="trunc dim" style="max-width:360px" title="${esc(e.detail)}">${esc(e.detail)}</div>` }, { h: "Empreinte", f: (e) => `<span class="mono muted" style="font-size:10.5px">${esc(e.hash.slice(0, 12))}…</span>` }], rows, { max: 680 });
    };
    $("#q", c).addEventListener("input", SAF.debounce((e) => load(e.target.value)));
    $("#seals", c).addEventListener("click", async () => {
      const v = await SAF.get("/api/seals");
      const ST = { ok: ["resolved", "intègre"], altered: ["new", "ALTÉRÉ"], missing: ["new", "manquant"], purged: ["false_positive", "purgé (rétention)"], broken_chain: ["new", "chaîne rompue"], bad_signature: ["new", "SIGNATURE INVALIDE"] };
      const PQ = { ok: ["resolved", "valide"], absent: ["false_positive", "absente"], invalid: ["new", "INVALIDE"] };
      const TS = { trusted: ["resolved", "reconnu"], ok: ["investigating", "valide, autorité non reconnue"], absent: ["false_positive", "non horodaté"], invalid: ["new", "INVALIDE"] };
      $("#sres", c).innerHTML = `<div class="row mb"><b style="color:${v.ok ? "var(--ok)" : "var(--crit)"}">${v.ok ? "Tous les segments sont intègres" : "Altération détectée"}</b><span class="hint">${(v.seals || []).length} sceau(x) · Ed25519 <span class="mono">${esc(v.key_fingerprint)}</span> · ${esc(v.pq_algorithm)} <span class="mono">${esc(v.pq_key_fingerprint)}</span>${v.tsa_url ? ` · <span>horodatage</span> <span class="mono">${esc(v.tsa_url)}</span>` : " · horodatage non configuré (Paramètres)"}</span></div>` +
        SAF.table([{ h: "Jour", f: (x) => `<span class="mono">${esc(x.day)}</span>` }, { h: "Taille", f: (x) => `<span class="mono">${SAF.fmtN(x.size)}</span>` }, { h: "Statut", f: (x) => `<span class="st ${ST[x.status][0]}">${ST[x.status][1]}</span>` }, { h: "Post-quantique", f: (x) => `<span class="st ${PQ[x.pq_status][0]}">${PQ[x.pq_status][1]}</span>` }, { h: "Horodatage", f: (x) => `<span class="st ${TS[x.ts_status][0]}" title="${esc(x.ts_error || x.tsa || "")}">${TS[x.ts_status][1]}</span>${x.ts_time && x.ts_status !== "absent" ? `<div class="muted mono" style="font-size:11px">${SAF.fmtDate(x.ts_time, true)}</div>` : ""}` }, { h: "SHA-256", f: (x) => `<span class="mono muted" style="font-size:10.5px">${esc(x.sha256.slice(0, 16))}…</span>` }], v.seals || [], { empty: "Aucun segment complet à sceller pour l'instant (le segment du jour est scellé à minuit UTC).", max: 300 });
    });
    $("#sealts", c).addEventListener("click", async () => {
      try {
        const r = await SAF.post("/api/seals/timestamp", {});
        SAF.toast("Horodatage", `${r.count} sceau(x) horodaté(s)`, "ok");
        $("#seals", c).click();
      } catch (e) { SAF.toast("Horodatage impossible", e.message, "crit"); }
    });
    $("#verify", c).addEventListener("click", async () => {
      const v = await SAF.get("/api/audit/verify");
      $("#vres", c).innerHTML = `<div style="color:${v.ok ? "var(--ok)" : "var(--crit)"};filter:drop-shadow(0 0 14px currentColor)">${(v.ok ? icon.shield : icon.alert).replace("<svg", '<svg width="58" height="58"')}</div><b>${v.ok ? "Chaîne intègre" : "Rupture détectée"}</b>
        <div class="hint">${v.entries} entrées${v.ok ? "" : ` · entrée ${v.broken_at} : ${esc(v.reason)}`}</div><dl class="kv mt" style="text-align:left;grid-template-columns:110px 1fr"><dt>Tête</dt><dd class="mono" style="font-size:11px">${esc(v.head)}</dd><dt>Signature</dt><dd class="mono" style="font-size:10.5px;word-break:break-all">${esc(v.signature)}</dd><dt>Clé</dt><dd class="mono">${esc(v.key_fingerprint)}</dd></dl>`;
      load($("#q", c).value);
    });
    load();
  };

  /* ================= DEPLOYMENT ================= */
  SAF.pages.deploiement = async function (c) {
    const [d, hosts] = await Promise.all([SAF.get("/api/deploy"), SAF.get("/api/hosts").catch(() => [])]);
    const g0 = (d.groups[0] || {}).group || "production";
    const joined = [...hosts].sort((a, b) => String(b.enrolled_at || "").localeCompare(String(a.enrolled_at || ""))).slice(0, 12);
    const online = hosts.filter((h) => h.online).length;
    const copy = (txt) => `<div class="copy">${esc(txt)}<button class="icon-btn" data-copy title="Copier">${icon.copy}</button></div>`;
    c.innerHTML = `<div class="page"><div class="grid g-dash"><div>
      ${d.groups.map((g) => `<div class="panel mb"><div class="hd"><h3>Groupe « ${esc(g.group)} »</h3><div class="sp"><span class="muted">${esc(g.name)}</span></div></div><div class="bd">
        <div class="row mb">${SAF.plat("linux")} <span class="hint">RHEL, Rocky, Alma, Debian, Ubuntu, SUSE — agent d'inventaire + capteur eBPF optionnel</span></div>${copy(g.linux)}
        <div class="row mb mt">${SAF.plat("windows")} <span class="hint">Windows Server 2016+ / Windows 10+ — PowerShell administrateur</span></div>${copy(g.windows)}
        ${g.macos ? `<div class="row mb mt">${SAF.plat("darwin")} <span class="hint">macOS 12+ (Apple Silicon, Intel) — Terminal administrateur ; détection par kqueue et analyses, sans attribution du programme</span></div>${copy(g.macos)}` : ""}</div></div>`).join("")}
      <div class="panel mb"><div class="hd"><h3>Déploiement en masse et jointure automatique</h3></div><div class="bd">
        <p class="hint" style="margin-top:0">L'agent du serveur lui-même est installé et joint d'office par l'installeur tout-en-un. Pour les autres machines, chaque méthode installe l'agent, le joint au groupe choisi et l'active au démarrage ; la jointure est vérifiée (agent en ligne dans la console).</p>
        <b class="dim" style="font-size:12px">${SAF.plat("linux")} Linux, par SSH, depuis le serveur (root ou sudo sans mot de passe sur les cibles)</b>
        ${copy(`sudo sentinel-fim-server-setup deploy --group ${g0} admin@srv-app-01 admin@srv-app-02`)}
        ${copy(`sudo sentinel-fim-server-setup deploy --group ${g0} --parallel 10 --ssh-key /root/.ssh/deploy_ed25519 --hosts serveurs.txt`)}
        <b class="dim" style="font-size:12px;display:block;margin-top:10px">${SAF.plat("windows")} Windows, par PowerShell Remoting (WinRM), depuis un poste d'administration</b>
        <p class="hint" style="margin:4px 0">Enregistrez le bloc PowerShell du groupe dans <span class="mono">join-${esc(g0)}.ps1</span>, puis :</p>
        ${copy(`.\\Deploy-SentinelAgents.ps1 -ComputerListFile .\\serveurs.txt -JoinCommandFile .\\join-${g0}.ps1`)}
        <a class="btn sm mt" href="/download/Deploy-SentinelAgents.ps1">${icon.download} Deploy-SentinelAgents.ps1</a>
        <p class="hint mt" style="margin-bottom:0">Aussi : MSI pour GPO, Intune et SCCM (<span class="mono">/download/</span>), paquets deb/rpm pour les dépôts internes, rôle Ansible — voir la documentation « Agents ».</p>
      </div></div>
      <div class="panel mb"><div class="hd"><h3>Kubernetes (DaemonSet)</h3></div><div class="bd">
        <p class="hint" style="margin-top:0">Un agent par nœud, lancé dans l'espace de montage du nœud : manifestes des pods statiques, kubelet, PKI, runtime et CNI surveillés (profil « Kubernetes — nœuds », groupe <span class="mono">kubernetes</span>), et chaque modification attribuée au pod qui l'a faite (espace de noms, pod, conteneur, image). L'image se construit depuis <span class="mono">deploy/kubernetes/</span>.</p>
        <div class="form c2"><label class="f">Groupe<select class="input" id="k8g">${d.groups.map((g) => `<option ${g.group === "kubernetes" ? "selected" : ""}>${esc(g.group)}</option>`).join("")}</select></label>
        <label class="f">Image de l'agent<input class="input mono" id="k8i" placeholder="registry.banque.local/sentinel-fim-agent:${esc(SAF.state.brand?.version || "")}"></label></div>
        ${SAF.can("admin") ? `<button class="btn sm pri mt" id="k8d">${icon.download} Manifeste à appliquer (kubectl apply -f)</button>` : `<p class="hint">Réservé aux administrateurs : le manifeste contient le secret d'enrôlement.</p>`}
      </div></div>
      </div><div>
      <div class="panel mb"><div class="hd"><h3>Jointures</h3><div class="sp"><span class="muted">${online} / ${hosts.length} en ligne</span></div></div><div class="bd" style="padding-top:4px">
        ${joined.length ? `<table class="tbl" style="font-size:12.5px"><thead><tr><th>Hôte</th><th>Groupe</th><th>Agent</th><th>Joint</th></tr></thead><tbody>${joined.map((h) => `<tr><td><span class="sev ${h.online ? "low" : "critical"}" title="${h.online ? "en ligne" : "hors ligne"}">●</span> <a href="#/parc/${encodeURIComponent(h.id)}">${esc(h.hostname)}</a></td><td>${esc(h.group || "")}</td><td>${SAF.plat(h.platform)} <span class="mono dim">${esc(h.agent_version || "")}</span></td><td class="dim">${SAF.ago(h.enrolled_at)}</td></tr>`).join("")}</tbody></table>` : `<p class="hint">Aucun agent joint pour l'instant.</p>`}
        <p class="hint" style="margin-bottom:0">Démarrage automatique : l'agent est un service systemd activé (Linux) ou un service Windows automatique avec redémarrage sur échec ; il reprend seul après chaque redémarrage de la machine.</p>
      </div></div>
      <div class="panel"><div class="hd"><h3>Ancrage de confiance</h3></div><div class="bd"><p class="hint" style="margin-top:0">Les scripts vérifient l'empreinte de l'autorité TLS avant tout échange : aucun secret ne transite vers un serveur usurpé.</p><dl class="kv"><dt>Serveur</dt><dd class="mono">${esc(d.server)}</dd><dt>CA (SHA-256)</dt><dd class="mono" style="font-size:11px;word-break:break-all">${esc(d.ca_sha256)}</dd></dl><a class="btn mt" href="/api/v1/agent/ca.pem">${icon.download} Certificat de l'autorité</a></div></div>
      <div class="panel mt"><div class="hd"><h3>Intégration ITSM</h3></div><div class="bd">
        <p class="hint" style="margin-top:0">Les demandes de changement approuvées autorisent automatiquement les modifications correspondantes. En-tête : <span class="mono">X-SAF-Token</span>.</p>
        <b class="dim" style="font-size:12px">ServiceNow (Business Rule / Flow Designer)</b>${copy(d.itsm.servicenow)}
        <b class="dim" style="font-size:12px;display:block;margin-top:10px">Jira (Automation « Send web request »)</b>${copy(d.itsm.jira)}
        <b class="dim" style="font-size:12px;display:block;margin-top:10px">Jeton</b>${copy(d.itsm.token)}
        <p class="hint">Champs lus : number/key, short_description/summary, approval/state, start_date, end_date, u_fim_hosts, u_fim_paths (ou lignes « hosts: » / « paths: » dans la description Jira).</p></div></div>
      </div></div></div>`;
  };

  document.addEventListener("click", (e) => {
    if (e.target.closest && e.target.closest("#k8d")) {
      const img = $("#k8i")?.value.trim();
      window.open(`/api/deploy/kubernetes?group=${encodeURIComponent($("#k8g").value)}${img ? `&image=${encodeURIComponent(img)}` : ""}`, "_blank", "noopener");
    }
  });

  /* ================= SETTINGS ================= */
  SAF.pages.parametres = async function (c) {
    const [s, users, secrets, stor] = await Promise.all([SAF.get("/api/settings"), SAF.get("/api/users"), SAF.get("/api/secrets"), SAF.get("/api/storage").catch(() => null)]);
    const st = s.settings;
    const days = ["Lun", "Mar", "Mer", "Jeu", "Ven", "Sam", "Dim"];
    c.innerHTML = `<div class="page"><div class="tabs" id="tabs"><button class="on" data-t="gen">Général</button><button data-t="int">Intégrations</button><button data-t="ia">Agent IA</button><button data-t="sso">Connexion unique</button><button data-t="dir">Annuaire AD / LDAP</button><button data-t="agt">Agents</button><button data-t="usr">Utilisateurs</button><button data-t="sec">Secrets d'enrôlement</button><button data-t="ha">Haute disponibilité</button></div><div id="tab"></div></div>`;
    const T = {
      gen: () => `<div class="panel"><div class="bd form c2">
        <label class="f">Organisation<input class="input" id="org" value="${esc(st.org_name)}"></label>
        <label class="f">Fuseau horaire<input class="input" id="tz" value="${esc(st.timezone)}"></label>
        <label class="f">Seuil d'alerte (risque 1–100)<input class="input" type="number" id="thr" value="${st.risk_threshold}"></label>
        <label class="f">Regroupement des alertes (minutes)<input class="input" type="number" id="agg" value="${st.aggregate_minutes}"></label>
        <label class="f">Début des heures ouvrées<input class="input" type="number" id="bs" min="0" max="23" value="${st.business_start}"></label>
        <label class="f">Fin des heures ouvrées<input class="input" type="number" id="be" min="1" max="24" value="${st.business_end}"></label>
        <div class="f full"><span>Jours ouvrés</span><div class="row">${days.map((d, i) => `<label class="check"><input type="checkbox" class="bd" value="${i + 1}" ${(st.business_days || []).includes(i + 1) ? "checked" : ""}> ${d}</label>`).join("")}</div></div>
        <label class="f">Rétention des événements (jours, 400 recommandé)<input class="input" type="number" id="ret" value="${st.retention_days}"></label>
        <div class="f"><span>Investigation</span><label class="sw"><input type="checkbox" id="lq" ${st.live_query ? "checked" : ""}> Autoriser les requêtes en direct</label></div>
        <label class="f">Alerte « capteur muet » après (minutes, PCI 10.7.2)<input class="input" type="number" id="hm" value="${st.health_minutes}"></label>
        <label class="f">Taille maximale des fichiers capturés (Ko)<input class="input" type="number" id="cmk" value="${st.content_max_kb}"></label>
        <div class="f full"><span>Sécurité & gouvernance</span><div class="row" style="gap:22px">
          <label class="sw"><input type="checkbox" id="mfa" ${st.require_mfa ? "checked" : ""}> MFA obligatoire (PCI 8.4.2)</label>
          <label class="sw"><input type="checkbox" id="fe" ${st.four_eyes ? "checked" : ""}> Principe des quatre yeux</label>
          <label class="sw"><input type="checkbox" id="ap" ${st.auto_promote ? "checked" : ""}> Intégrer les changements approuvés aux références</label>
          <label class="sw"><input type="checkbox" id="ab" ${st.auto_baseline ? "checked" : ""}> Référence signée automatique à l'enrôlement</label>
          <label class="sw"><input type="checkbox" id="ks" ${st.keep_suppressed ? "checked" : ""}> Conserver les événements supprimés par règle</label></div></div>
        <label class="f">Compression des segments scellés après (jours)<input class="input" type="number" id="acd" min="1" max="365" value="${st.archive_compress_days || 7}"></label>
        <label class="f">Autorité d'horodatage RFC 3161 (URL, facultatif)<input class="input mono" id="tsa" placeholder="http://horodatage.banque.local/tsr" value="${esc(st.tsa_url || "")}"></label>
        <label class="f full">Certificat racine de l'autorité d'horodatage (PEM, facultatif)<textarea class="input mono" id="tsaca" rows="3" placeholder="-----BEGIN CERTIFICATE-----">${esc(st.tsa_ca_pem || "")}</textarea><span class="hint">Chaque sceau quotidien est alors daté par un tiers : une archive réécrite et signée à nouveau ne peut pas être antidatée. Sans racine, le jeton est vérifié mais l'autorité n'est pas reconnue.</span></label>
        <label class="f full">Pipelines autorisés à signer (Sigstore) — une ligne par identité : émetteur OIDC, espace, expression de l'identité<textarea class="input mono" id="sgi" rows="3" placeholder="https://token.actions.githubusercontent.com https://github\.com/banque/api-paiement/\.github/workflows/release\.yml@refs/tags/.*">${esc((st.sigstore_identities || []).map((x) => x.issuer + " " + x.subject_regex).join("\n"))}</textarea></label>
        <label class="f">Attestation TPM des agents Linux toutes les (heures, 0 : à la demande)<input class="input" type="number" id="ath" min="0" max="168" value="${st.attest_hours || 0}"></label>
        <label class="f">Répertoires où un binaire doit avoir une provenance (motifs, virgules)<input class="input mono" id="pvp" value="${esc(st.provenance_paths || "")}" placeholder="/opt/paiement/**, C:\Program Files\Banque\**"></label>
        <label class="f">Racine de confiance Sigstore privée (trusted_root.json, vide : instance publique)<textarea class="input mono" id="sgr" rows="2">${esc(st.sigstore_trusted_root || "")}</textarea></label>
        <label class="f full">Clés de signature déclarées (cosign --key) — « nom: indice » puis la clé publique PEM<textarea class="input mono" id="sgk" rows="3" placeholder="nom: cle-ci-paiement&#10;-----BEGIN PUBLIC KEY-----">${esc((st.sigstore_keys || []).map((k) => "nom: " + k.hint + "\n" + k.pem.trim()).join("\n"))}</textarea></label>
        ${stor ? `<div class="f"><span>Stockage des événements</span><div class="hint">${fmtN(stor.in_memory)} en mémoire (capacité ${fmtN(stor.memory_capacity)}) · ${stor.segments} jour(s) sur disque dont ${stor.compressed} compressé(s) · ${(stor.disk_bytes / 1e6).toFixed(1)} Mo · depuis le ${esc(stor.oldest_day ? stor.oldest_day.replace(/(\d{4})(\d{2})(\d{2})/, "$3/$2/$1") : "—")} · tout l'historique est consultable (Événements → Période)</div></div>` : ""}
        <div class="full hint">Clé de signature : <span class="mono">${esc(s.signing_key_fingerprint)}</span> · CA agents : <span class="mono">${esc(s.ca_sha256.slice(0, 32))}…</span> · version ${esc(s.version)}</div>
        <div class="full"><button class="btn pri" data-save>Enregistrer</button></div></div></div>`,
      int: () => `<div class="panel"><div class="hd"><h3>Webhooks (Teams, Slack, SOAR)</h3><div class="sp"><button class="btn sm" id="addw">${icon.plus} Ajouter</button><button class="btn sm" id="testw">Envoyer un test</button></div></div><div class="bd" id="whs"></div></div>
        <div class="panel mt"><div class="hd"><h3>SIEM (syslog CEF)</h3></div><div class="bd form c2"><label class="f">Destination (hôte:port)<input class="input mono" id="sys" value="${esc(st.syslog_addr)}" placeholder="siem.banque.local:514"></label>
        <label class="f">Protocole<select class="input" id="sysp"><option value="udp" ${st.syslog_proto === "udp" ? "selected" : ""}>UDP</option><option value="tcp" ${st.syslog_proto === "tcp" ? "selected" : ""}>TCP</option><option value="tls" ${st.syslog_proto === "tls" ? "selected" : ""}>TLS (RFC 5425, recommandé)</option></select></label>
        <label class="f full">Autorité de certification du SIEM (PEM, pour TLS)<textarea class="input" id="sysca" placeholder="-----BEGIN CERTIFICATE-----">${esc(st.syslog_ca || "")}</textarea></label></div></div>
        <div class="panel mt"><div class="hd"><h3>Pages de paiement : collecteurs DMZ et navigateur</h3><div class="sp"><button class="btn sm" id="addc">${icon.plus} Collecteur</button></div></div><div class="bd form">
          <p class="hint" style="margin:0">Le collecteur <span class="mono">sentinel-fim-collector</span> reçoit en DMZ les rapports CSP et ceux de la sentinelle en page ; le serveur le relève chaque minute (connexion sortante, jeton, accusé de réception). Rien n'est exposé côté serveur.</p>
          <div id="cols"></div>
          <div class="grid g2"><label class="f">Navigateur Chromium (vide = détection automatique)<input class="input mono" id="bp" value="${esc(st.browser_path || "")}" placeholder="/usr/bin/chromium"></label><label class="f">Proxy sortant du navigateur<input class="input mono" id="bpx" value="${esc(st.browser_proxy || "")}" placeholder="http://proxy.banque.local:3128"></label></div></div></div>
        <div class="panel mt"><div class="hd"><h3>ITSM</h3></div><div class="bd form"><label class="f">Jeton des webhooks ServiceNow / Jira<input class="input mono" id="itsm" value="${esc(st.itsm_token)}"></label></div></div>
        <div class="mt"><button class="btn pri" data-save>Enregistrer</button></div>`,
      ia: () => `<div class="panel"><div class="hd"><h3>IA on-premise — agent d'investigation</h3><div class="sp"><button class="btn sm" id="aitest">${icon.radar} Tester la connexion</button></div></div><div class="bd form c2">
        <p class="hint full" style="margin:0">Le système expert embarqué fonctionne sans aucune connexion. Pour aller plus loin, raccordez un modèle hébergé dans votre périmètre (Ollama, vLLM, llama.cpp, LocalAI, TGI, Azure OpenAI privé). Le modèle mène l'enquête avec des outils <b>en lecture seule</b> (preuves, références, changements, réputation, vérifications sur l'hôte), chaque étape est tracée et le verdict « malveillant » du système expert n'est jamais rétrogradé. Aucune donnée ne sort si l'URL est vide.</p>
        <label class="sw full"><input type="checkbox" id="ai" ${st.auto_investigate ? "checked" : ""}> Collecte de contexte autonome pour les alertes élevées et critiques</label>
        <label class="f">Langue des réponses de l'IA<select class="input" id="llml"><option value="fr" ${st.content_language !== "en" ? "selected" : ""}>Français</option><option value="en" ${st.content_language === "en" ? "selected" : ""}>English</option></select></label>
        <label class="f">Type de serveur<select class="input" id="llmp"><option value="openai" ${st.llm_provider !== "azure" ? "selected" : ""}>Compatible OpenAI (Ollama, vLLM, llama.cpp, LocalAI…)</option><option value="azure" ${st.llm_provider === "azure" ? "selected" : ""}>Azure OpenAI (point d'accès privé)</option></select></label>
        <label class="f">URL du serveur d'inférence<input class="input mono" id="llm" value="${esc(st.llm_endpoint)}" placeholder="http://ia.interne.banque:11434/v1"></label>
        <label class="f">Modèle<input class="input mono" id="llmm" list="llmlist" value="${esc(st.llm_model)}" placeholder="qwen2.5:14b-instruct"><datalist id="llmlist"></datalist></label>
        <label class="f">Clé d'API (scellée AES-GCM, facultative)<input class="input mono" type="password" id="llmk" value="${esc(st.llm_key)}" autocomplete="off"></label>
        <label class="f">Enquête automatique à partir de<select class="input" id="llms">${["critical", "high", "medium", "low"].map((s) => `<option value="${s}" ${(st.llm_min_severity || "high") === s ? "selected" : ""}>${SAF.SEV_FR[s]}</option>`).join("")}</select></label>
        <label class="f">Étapes d'outils maximum<input class="input" type="number" id="llmst" min="1" max="20" value="${st.llm_max_steps || 8}"></label>
        <label class="f">Délai par appel (secondes)<input class="input" type="number" id="llmto" min="10" max="900" value="${st.llm_timeout_sec || 120}"></label>
        <label class="f">Enquêtes simultanées<input class="input" type="number" id="llmc" min="1" max="16" value="${st.llm_concurrency || 2}"></label>
        <label class="f full">Autorité de certification du serveur d'inférence (PEM, PKI interne)<textarea class="input" id="llmca" placeholder="-----BEGIN CERTIFICATE-----">${esc(st.llm_ca || "")}</textarea></label>
        <label class="sw"><input type="checkbox" id="llmh" ${st.llm_host_checks ? "checked" : ""}> Autoriser les vérifications en lecture seule sur les hôtes</label>
        <label class="sw"><input type="checkbox" id="llmps" ${st.llm_pseudonymize ? "checked" : ""}> Pseudonymiser hôtes, adresses et comptes envoyés au modèle</label>
        <div class="full" id="aires"></div>
        <div class="full"><button class="btn pri" data-save>Enregistrer</button></div></div></div>
        <div class="panel mt"><div class="hd"><h3>Assistant IA externe (MCP)</h3><div class="sp"><button class="btn sm" id="mcpadd">${icon.plus} Créer un jeton</button></div></div><div class="bd">
          <p class="hint" style="margin-top:0">Serveur MCP (Model Context Protocol) de la plateforme, à l'adresse <span class="mono">${esc(location.origin)}/mcp</span> : un assistant (Claude, copilote interne) interroge les événements, alertes, hôtes, historiques de fichiers, campagnes et l'intégrité de l'archive, avec un jeton révocable. Lecture seule, sauf les notes d'alerte (rôle analyste). Chaque appel est inscrit au journal d'audit. Pour un client en stdio : <span class="mono">sentinel-fim-mcp</span>.</p><div id="mcpl"></div></div></div>`,
      sso: () => { const o = st.sso || {}; return `<div class="panel"><div class="hd"><h3>OpenID Connect</h3><div class="sp"><button class="btn sm" id="ssot">Tester la découverte</button></div></div><div class="bd form c2">
        <p class="hint full" style="margin:0">Microsoft Entra ID, ADFS, Okta, Ping, Keycloak… Flux « Authorization Code » avec PKCE ; signature du jeton vérifiée sur les clés publiées (RS256, PS256, ES256). Déclarez cette URL de redirection chez le fournisseur : <span class="copy mono" style="display:inline-flex">${esc(s.sso_redirect_uri)}<button class="icon-btn" data-copy="${esc(s.sso_redirect_uri)}">${icon.copy}</button></span></p>
        <label class="sw full"><input type="checkbox" id="sso_on" ${o.enabled ? "checked" : ""}> Activer la connexion d'entreprise</label>
        <label class="f">Libellé du bouton<input class="input" id="sso_lb" value="${esc(o.label || "")}" placeholder="Connexion Banque (Entra ID)"></label>
        <label class="f">Émetteur (issuer)<input class="input mono" id="sso_is" value="${esc(o.issuer || "")}" placeholder="https://login.microsoftonline.com/&lt;tenant&gt;/v2.0"></label>
        <label class="f">Identifiant client<input class="input mono" id="sso_ci" value="${esc(o.client_id || "")}"></label>
        <label class="f">Secret client (scellé AES-GCM)<input class="input mono" type="password" id="sso_cs" value="${esc(o.client_secret || "")}" autocomplete="off"></label>
        <label class="f">Portées<input class="input mono" id="sso_sc" value="${esc(o.scopes || "")}" placeholder="openid profile email"></label>
        <label class="f">Revendication des groupes<input class="input mono" id="sso_gc" value="${esc(o.groups_claim || "groups")}" placeholder="groups ou roles"></label>
        <label class="f full">Correspondance groupes → rôles (une ligne « groupe=rôle » ; le rôle le plus élevé l'emporte, resynchronisé à chaque connexion)<textarea class="input mono" id="sso_rm" placeholder="GG-SOC-Admins=admin&#10;GG-SOC-Analystes=analyst&#10;GG-Audit-Interne=auditor">${esc(o.role_map || "")}</textarea></label>
        <label class="f">Rôle sans groupe correspondant<select class="input" id="sso_dr"><option value="">Accès refusé (recommandé)</option>${Object.entries(SAF.ROLE_FR).map(([k, v]) => `<option value="${k}" ${o.default_role === k ? "selected" : ""}>${v}</option>`).join("")}</select></label>
        <label class="f">Preuve du second facteur<select class="input" id="sso_mp"><option value="amr" ${o.mfa_policy !== "trust" ? "selected" : ""}>Exiger l'attestation amr/acr (PCI 8.4.2)</option><option value="trust" ${o.mfa_policy === "trust" ? "selected" : ""}>Faire confiance au fournisseur (accès conditionnel)</option></select></label>
        <label class="f">Valeurs acr acceptées (facultatif)<input class="input mono" id="sso_acr" value="${esc(o.acr_values || "")}" placeholder="urn:okta:loa:2fa:any"></label>
        <label class="sw full"><input type="checkbox" id="sso_en" ${o.enforce ? "checked" : ""}> SSO obligatoire : mot de passe local réservé aux comptes de secours (« break-glass »)</label>
        <div class="full" id="ssor"></div>
        <div class="full"><button class="btn pri" data-save>Enregistrer</button></div></div></div>`; },
      dir: () => { const o = st.directory || {}; const ad = o.kind !== "ldap"; return `<div class="panel"><div class="hd"><h3>Active Directory · LDAP · LDAPS</h3></div><div class="bd form c2">
        <p class="hint full" style="margin:0">Connexion à la console avec les comptes de l'annuaire d'entreprise. Le rôle découle des groupes (groupes imbriqués d'Active Directory compris), resynchronisé à chaque connexion. Un compte désactivé, verrouillé ou retiré des groupes dans l'annuaire perd ses sessions sous 10 minutes. Le second facteur (TOTP) reste exigé. Les comptes locaux gardent leur mot de passe et servent de comptes de secours.</p>
        <label class="sw full"><input type="checkbox" id="dir_on" ${o.enabled ? "checked" : ""}> Activer la connexion par l'annuaire</label>
        <label class="f">Type d'annuaire<select class="input" id="dir_k"><option value="ad" ${ad ? "selected" : ""}>Active Directory (Windows Server, Samba AD)</option><option value="ldap" ${!ad ? "selected" : ""}>LDAP (OpenLDAP, 389-DS, FreeIPA…)</option></select></label>
        <label class="f">Serveurs, par ordre de préférence (bascule automatique)<input class="input mono" id="dir_u" value="${esc(o.urls || "")}" placeholder="ldaps://dc01.corp.banque.local ldaps://dc02.corp.banque.local"></label>
        <label class="sw"><input type="checkbox" id="dir_st" ${o.start_tls ? "checked" : ""}> StartTLS pour les URL ldap://</label>
        <label class="sw"><input type="checkbox" id="dir_pl" ${o.allow_plain ? "checked" : ""}> Autoriser LDAP non chiffré (laboratoire uniquement)</label>
        <label class="f full">Autorité de certification de l'annuaire (PEM ; vide = autorités du système)<textarea class="input mono" id="dir_ca" rows="3" placeholder="-----BEGIN CERTIFICATE-----">${esc(o.ca_pem || "")}</textarea></label>
        <label class="f">Nom TLS attendu (si différent de l'hôte de l'URL)<input class="input mono" id="dir_sn" value="${esc(o.server_name || "")}" placeholder="dc01.corp.banque.local"></label>
        <label class="f">Délai (secondes)<input class="input" type="number" id="dir_to" min="2" max="60" value="${o.timeout_sec || 8}"></label>
        <label class="f">Compte de service (lecture seule)<input class="input mono" id="dir_bd" value="${esc(o.bind_dn || "")}" placeholder="CN=svc-sentinel,OU=Comptes de service,DC=corp,DC=banque,DC=local"></label>
        <label class="f">Mot de passe du compte de service (scellé AES-GCM)<input class="input mono" type="password" id="dir_bp" value="${esc(o.bind_password || "")}" autocomplete="off"></label>
        <label class="f">Base de recherche des comptes<input class="input mono" id="dir_bs" value="${esc(o.base_dn || "")}" placeholder="DC=corp,DC=banque,DC=local"></label>
        <label class="f">Base de recherche des groupes (défaut : la même)<input class="input mono" id="dir_gb" value="${esc(o.group_base_dn || "")}"></label>
        <label class="f full">Filtre des comptes (%s = identifiant saisi ; vide = filtre par défaut du type)<input class="input mono" id="dir_uf" value="${esc(o.user_filter || "")}" placeholder="${ad ? "(&amp;(objectCategory=person)(objectClass=user)(|(sAMAccountName=%s)(userPrincipalName=%s)))" : "(&amp;(objectClass=person)(|(uid=%s)(mail=%s)))"}"></label>
        <label class="f full">Filtre des groupes, LDAP (%d = DN du compte, %s = identifiant)<input class="input mono" id="dir_gf" value="${esc(o.group_filter || "")}" placeholder="(|(member=%d)(uniqueMember=%d)(memberUid=%s))"></label>
        <label class="sw full"><input type="checkbox" id="dir_ne" ${o.nested !== false ? "checked" : ""}> Active Directory : groupes imbriqués (règle LDAP_MATCHING_RULE_IN_CHAIN)</label>
        <label class="f full">Correspondance groupes → rôles (« groupe=rôle » par ligne ; groupe = nom (CN) ou DN complet ; le rôle le plus élevé l'emporte)<textarea class="input mono" id="dir_rm" rows="4" placeholder="GG-SOC-Admins=admin&#10;GG-SOC-Analystes=analyst&#10;CN=GG-Audit,OU=Groupes,DC=corp,DC=banque,DC=local=auditor">${esc(o.role_map || "")}</textarea></label>
        <label class="f">Rôle sans groupe correspondant<select class="input" id="dir_dr"><option value="">Accès refusé (recommandé)</option>${Object.entries(SAF.ROLE_FR).map(([k, v]) => `<option value="${k}" ${o.default_role === k ? "selected" : ""}>${v}</option>`).join("")}</select></label>
        <label class="f">Domaines (NetBIOS, DNS) servis par l'annuaire<input class="input mono" id="dir_dn" value="${esc(o.domain_names || "")}" placeholder="CORP corp.banque.local"></label>
        <label class="sw full"><input type="checkbox" id="dir_ee" ${o.enrich_events ? "checked" : ""}> Identifier dans l'annuaire les auteurs des modifications (nom, service, compte désactivé, groupes privilégiés) et en tenir compte dans le score de risque</label>
        <div class="full panel" style="background:transparent"><div class="bd form c2" style="padding:12px 0 0">
          <label class="f">Compte à tester<input class="input mono" id="dir_tl" placeholder="j.martin"></label>
          <label class="f">Mot de passe (facultatif : vérifie aussi l'authentification)<input class="input mono" type="password" id="dir_tp" autocomplete="off"></label>
          <div class="full row"><button class="btn" id="dir_t">Tester la configuration</button><span class="hint">sans enregistrer : connexion, compte de service, recherche, état, groupes, rôle</span></div>
          <div class="full" id="dir_r"></div></div></div>
        <div class="full"><button class="btn pri" data-save>Enregistrer</button></div></div></div>`; },
      agt: () => `<div class="panel"><div class="hd"><h3>Politiques des agents natifs</h3><div class="sp"><select aria-label="Groupe d'hôtes de la politique" class="input" id="pg" style="width:220px"></select></div></div><div class="bd form c2" id="pform"><span class="spin"></span></div></div>`,
      ha: () => `<div class="panel"><div class="hd"><h3>Haute disponibilité</h3><div class="sp"><button class="btn sm" id="har">Actualiser</button></div></div><div class="bd" id="hav" aria-live="polite"><p class="hint">Lecture de l'état du cluster…</p></div></div>`,
      usr: () => `<div class="panel"><div class="hd"><h3>Utilisateurs</h3><div class="sp"><button class="btn pri" id="addu">${icon.plus} Nouvel utilisateur</button></div></div><div class="bd" id="ul">${SAF.table([{ h: "Identifiant", f: (u) => `<b>${esc(u.username)}</b><div class="muted" style="font-size:12px">${esc(u.name)} ${esc(u.email)}</div>` }, { h: "Rôle", f: (u) => `<span class="chip">${esc(SAF.ROLE_FR[u.role])}</span>${(u.scope || []).length ? `<div class="muted" style="font-size:12px">mandant : ${esc(u.scope.join(", "))}</div>` : ""}` }, { h: "Dernière connexion", f: (u) => SAF.ago(u.last_login) }, { h: "Authentification", f: (u) => (u.directory ? `<span class="st resolved" title="${esc(u.directory_dn)}">Annuaire</span>${u.mfa_enabled ? ` <span class="st resolved">TOTP</span>` : ""}` : u.sso ? `<span class="st resolved">SSO</span>` : u.mfa_enabled ? `<span class="st resolved">TOTP</span>` : `<span class="st acknowledged">MFA non activé</span>`) + (u.break_glass ? ` <span class="chip" title="Mot de passe conservé si le SSO est obligatoire">secours</span>` : "") }, { h: "État", f: (u) => (u.disabled ? `<span class="st new" title="${esc(u.disabled_reason || "")}">Désactivé</span>` : u.locked ? `<span class="st new">Verrouillé</span>` : u.must_change ? `<span class="st acknowledged">Mot de passe à changer</span>` : `<span class="st resolved">Actif</span>`) }], users, { click: true })}</div></div>`,
      sec: () => `<div class="panel"><div class="hd"><h3>Secrets d'enrôlement par groupe</h3><div class="sp"><button class="btn pri" id="adds">${icon.plus} Nouveau groupe</button></div></div><div class="bd">${SAF.table([{ h: "Groupe", f: (x) => `<b>${esc(x.group)}</b>` }, { h: "Nom", f: (x) => esc(x.name) }, { h: "Secret", f: (x) => (x.revoked ? `<span class="muted">révoqué</span>` : `<span class="mono" style="font-size:11.5px">${esc(x.secret.slice(0, 6))}••••••••</span> <button class="icon-btn" style="display:inline-grid" data-copy="${esc(x.secret)}">${icon.copy}</button>`) }, { h: "Créé", f: (x) => `${SAF.fmtDate(x.created_at)} · ${esc(x.created_by)}` }, { h: "", f: (x) => (x.revoked ? "" : `<button class="btn sm danger" data-rv="${esc(x.id)}">Révoquer</button>`) }], secrets)}</div></div>`,
    };
    let webhooks = JSON.parse(JSON.stringify(st.webhooks || []));
    let cols = JSON.parse(JSON.stringify(st.collectors || []));
    const collectCols = () => { const el = $("#cols", c); if (!el) return; cols = $$("[data-c]", el).map((r) => ({ name: $(".cn", r).value, url: $(".cu", r).value, public_url: $(".cp", r).value, token: $(".ct", r).value, ca: cols[+r.dataset.c]?.ca || "" })); };
    const drawCols = (state) => {
      const el = $("#cols", c);
      if (!el) return;
      el.innerHTML = cols.length ? cols.map((x, i) => { const s = (state || []).find((y) => y.name === x.name) || {}; return `<div class="row mb" data-c="${i}"><input aria-label="Nom du collecteur" class="input cn" value="${esc(x.name)}" placeholder="dmz-paris" style="width:120px"><input aria-label="URL de relève du collecteur" class="input mono cu" value="${esc(x.url)}" placeholder="https://collecteur.dmz:8445 (relève)" style="flex:1;min-width:200px"><input aria-label="URL publique des rapports" class="input mono cp" value="${esc(x.public_url || "")}" placeholder="https://rapports.banque.fr (public)" style="flex:1;min-width:200px"><input aria-label="Jeton du collecteur" class="input mono ct" type="password" value="${esc(x.token)}" placeholder="jeton" style="width:130px"><span class="hint" style="width:150px">${s.error ? `<span style="color:#ff8fa3">${esc(s.error)}</span>` : s.at ? `relevé ${SAF.ago(s.at)} · ${s.items} rapport(s)` : "jamais relevé"}</span><button class="icon-btn cr">${icon.trash}</button></div>`; }).join("") : `<div class="hint">Aucun collecteur : les rapports CSP et sentinelle arrivent directement sur le serveur.</div>`;
      $$(".cr", el).forEach((b) => b.addEventListener("click", () => { collectCols(); cols.splice(+b.closest("[data-c]").dataset.c, 1); drawCols(state); }));
    };
    const drawWh = () => {
      const el = $("#whs", c);
      if (!el) return;
      el.innerHTML = webhooks.length ? webhooks.map((w, i) => `<div class="row mb" data-w="${i}"><input aria-label="Nom du webhook" class="input wn" value="${esc(w.name)}" placeholder="Nom" style="width:140px"><select aria-label="Type de webhook" class="input wk">${["generic", "teams", "slack"].map((k) => `<option ${w.kind === k ? "selected" : ""}>${k}</option>`).join("")}</select><input aria-label="URL du webhook" class="input mono wu" value="${esc(w.url)}" placeholder="https://…" style="flex:1;min-width:240px"><select class="input wm">${["critical", "high", "medium", "low"].map((s) => `<option value="${s}" ${w.min_severity === s ? "selected" : ""}>≥ ${SAF.SEV_FR[s]}</option>`).join("")}</select><label class="sw"><input type="checkbox" class="we" ${w.enabled ? "checked" : ""}></label><button class="icon-btn wr">${icon.trash}</button></div>`).join("") : `<div class="hint">Aucun webhook.</div>`;
      $$(".wr", el).forEach((b) => b.addEventListener("click", () => { collectWh(); webhooks.splice(+b.closest("[data-w]").dataset.w, 1); drawWh(); }));
    };
    const collectWh = () => { const el = $("#whs", c); if (!el) return; webhooks = $$("[data-w]", el).map((r) => ({ name: $(".wn", r).value, kind: $(".wk", r).value, url: $(".wu", r).value, min_severity: $(".wm", r).value, enabled: $(".we", r).checked })); };
    const sgIds = () => ($("#sgi", c)?.value || "").split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.indexOf(" "); return { issuer: i > 0 ? l.slice(0, i) : l, subject_regex: i > 0 ? l.slice(i + 1).trim() : "" }; });
    const sgKeys = () => { const out = []; let hint = ""; const txt = $("#sgk", c)?.value || "";
      for (const m of txt.matchAll(/(?:nom:\s*(\S+)\s*\n)?(-----BEGIN PUBLIC KEY-----[\s\S]*?-----END PUBLIC KEY-----)/g)) { hint = m[1] || ""; out.push({ hint, pem: m[2] }); } return out; };
    const save = async () => {
      collectWh();
      const v = (id, d) => ($("#" + id, c) ? $("#" + id, c) : null);
      const body = Object.assign({}, st, { webhooks });
      if (v("org")) Object.assign(body, { org_name: $("#org", c).value, timezone: $("#tz", c).value, risk_threshold: +$("#thr", c).value, aggregate_minutes: +$("#agg", c).value, business_start: +$("#bs", c).value, business_end: +$("#be", c).value, business_days: $$(".bd:checked", c).map((x) => +x.value), retention_days: +$("#ret", c).value, archive_compress_days: +($("#acd", c)?.value || 7), tsa_url: ($("#tsa", c)?.value || "").trim(), tsa_ca_pem: $("#tsaca", c)?.value || "", sigstore_identities: sgIds(), sigstore_keys: sgKeys(), sigstore_trusted_root: ($("#sgr", c)?.value || "").trim(), provenance_paths: ($("#pvp", c)?.value || "").trim(), attest_hours: +($("#ath", c)?.value || 0), live_query: $("#lq", c).checked,
        health_minutes: +$("#hm", c).value, content_max_kb: +$("#cmk", c).value, require_mfa: $("#mfa", c).checked, four_eyes: $("#fe", c).checked, auto_promote: $("#ap", c).checked, auto_baseline: $("#ab", c).checked, keep_suppressed: $("#ks", c).checked });
      if (v("cols")) { collectCols(); Object.assign(body, { collectors: cols, browser_path: $("#bp", c).value, browser_proxy: $("#bpx", c).value }); }
      if (v("sys")) Object.assign(body, { syslog_addr: $("#sys", c).value, syslog_proto: $("#sysp", c).value, syslog_ca: $("#sysca", c).value, itsm_token: $("#itsm", c).value });
      if (v("sso_on")) body.sso = { enabled: $("#sso_on", c).checked, label: $("#sso_lb", c).value, issuer: $("#sso_is", c).value, client_id: $("#sso_ci", c).value, client_secret: $("#sso_cs", c).value, scopes: $("#sso_sc", c).value, groups_claim: $("#sso_gc", c).value, role_map: $("#sso_rm", c).value, default_role: $("#sso_dr", c).value, mfa_policy: $("#sso_mp", c).value, acr_values: $("#sso_acr", c).value, enforce: $("#sso_en", c).checked };
      const dirForm = () => ({ enabled: $("#dir_on", c).checked, kind: $("#dir_k", c).value, urls: $("#dir_u", c).value, start_tls: $("#dir_st", c).checked, allow_plain: $("#dir_pl", c).checked,
        ca_pem: $("#dir_ca", c).value, server_name: $("#dir_sn", c).value, timeout_sec: +$("#dir_to", c).value, bind_dn: $("#dir_bd", c).value, bind_password: $("#dir_bp", c).value, base_dn: $("#dir_bs", c).value,
        group_base_dn: $("#dir_gb", c).value, user_filter: $("#dir_uf", c).value, group_filter: $("#dir_gf", c).value, nested: $("#dir_ne", c).checked, role_map: $("#dir_rm", c).value,
        default_role: $("#dir_dr", c).value, domain_names: $("#dir_dn", c).value, enrich_events: $("#dir_ee", c).checked });
      if (v("dir_on")) body.directory = dirForm();
      if (v("llm")) Object.assign(body, { auto_investigate: $("#ai", c).checked, llm_provider: $("#llmp", c).value, content_language: $("#llml", c).value, llm_endpoint: $("#llm", c).value, llm_model: $("#llmm", c).value, llm_key: $("#llmk", c).value,
        llm_min_severity: $("#llms", c).value, llm_max_steps: +$("#llmst", c).value, llm_timeout_sec: +$("#llmto", c).value, llm_concurrency: +$("#llmc", c).value, llm_ca: $("#llmca", c).value, llm_host_checks: $("#llmh", c).checked, llm_pseudonymize: $("#llmps", c).checked });
      try { await SAF.put("/api/settings", body); Object.assign(st, body); SAF.toast("Paramètres enregistrés", "", "ok"); } catch (e) { SAF.err(e); }
    };
    const show = (t) => {
      collectWh();
      collectCols();
      $$("#tabs button", c).forEach((b) => b.classList.toggle("on", b.dataset.t === t));
      $("#tab", c).innerHTML = T[t]();
      $$("[data-save]", c).forEach((b) => b.addEventListener("click", save));
      if (t === "ha") {
        const ROLE = { leader: "meneur", follower: "suiveur", candidate: "candidat", witness: "arbitre", stopping: "en retrait" };
        const draw = async () => {
          const el = $("#hav", c);
          if (!el) return;
          let d;
          try { d = await SAF.get("/api/cluster"); } catch (e) { el.innerHTML = `<p class="hint">État indisponible : ${esc(e.message || e)}</p>`; return; }
          if (!d.enabled) {
            el.innerHTML = `<p class="hint">Serveur seul${d.replication ? " avec un secours répliqué (actif / passif, bascule manuelle : <span class=\"mono\">sentinel-fim-server-setup ha</span>)" : ""}. Rôle : <b>${esc(d.role || "primary")}</b>, époque ${esc(d.epoch || 0)}.</p>
              <p class="hint">Cluster à bascule automatique, actif / actif ou actif / passif : trois votants au moins (deux serveurs et un arbitre), créé avec <span class="mono">sentinel-fim-server-setup cluster init</span>. Voir docs/HAUTE-DISPONIBILITE.md.</p>`;
            return;
          }
          const mode = d.mode === "active-active" ? "actif / actif" : "actif / passif";
          el.innerHTML = `<div class="grid mb" style="grid-template-columns:repeat(auto-fit,minmax(180px,1fr))">
              <div class="panel kpi"><div class="lb">Cluster</div><div class="v" style="font-size:18px">${esc(d.cluster)}</div><div class="sub">${mode}, bascule ${d.failover === "auto" ? "automatique" : "manuelle"}</div></div>
              <div class="panel kpi"><div class="lb">Meneur</div><div class="v" style="font-size:18px">${esc(d.leader || "aucun")}</div><div class="sub">mandat ${esc(d.term)}</div></div>
              <div class="panel kpi"><div class="lb">Votants joignables</div><div class="v" style="font-size:18px">${esc(d.reachable ?? "—")} / ${esc(d.voters)}</div><div class="sub">majorité : ${esc(d.quorum)}</div></div>
              <div class="panel kpi"><div class="lb">Bail du meneur</div><div class="v" style="font-size:18px">${d.lease_ok ? "valide" : "expiré"}</div><div class="sub">configuration ${esc(d.config)}</div></div></div>
            ${SAF.table([
              { h: "Nœud", f: (m) => `<b>${esc(m.id)}</b>${m.self ? ` <span class="chip">ce serveur</span>` : ""}<div class="muted mono" style="font-size:11px">${esc(m.url)}</div>` },
              { h: "Type", f: (m) => (m.witness ? "arbitre" : "serveur") },
              { h: "État", f: (m) => (m.role === "leader" ? `<span class="st resolved">meneur</span>` : m.ok ? `<span class="st resolved">en ligne</span>` : `<span class="st new" title="${esc(m.error || "")}">injoignable</span>`) },
              { h: "Copie des données", f: (m) => (m.witness ? `<span class="muted">aucune (vote seulement)</span>` : m.role === "leader" ? `<span class="muted">source</span>` : m.lag_s != null ? `${Math.round(m.lag_s)} s de retard${m.sync_error ? `<div class="hint" style="color:#ff8fa3">${esc(m.sync_error)}</div>` : ""}` : "—") },
              { h: "Version", f: (m) => `<span class="mono">${esc(m.version || "—")}</span>` },
            ], d.members || [])}
            ${(d.events || []).length ? `<h4 class="mt">Derniers événements</h4><pre class="mono" style="font-size:11.5px;white-space:pre-wrap">${esc(d.events.slice(-10).join("\n"))}</pre>` : ""}
            <p class="hint">Bascule planifiée : <span class="mono">sentinel-fim-server-setup cluster stepdown</span> sur le meneur. État détaillé : <span class="mono">cluster status</span> sur chaque nœud.</p>`;
        };
        draw();
        $("#har", c).addEventListener("click", draw);
      }
      if (t === "ia") {
        const drawMcp = async () => {
          const d = await SAF.get("/api/mcp/tokens");
          $("#mcpl", c).innerHTML = SAF.table([
            { h: "Jeton", f: (x) => `<b>${esc(x.name)}</b><div class="muted mono" style="font-size:11px">${esc(x.id)}</div>` },
            { h: "Rôle", f: (x) => (x.role === "analyst" ? "Analyste (lecture et notes)" : "Auditeur (lecture)") },
            { h: "Usage", f: (x) => `${SAF.fmtN(x.calls)} appel(s)<div class="muted" style="font-size:12px">${x.last_used ? SAF.fmtDate(x.last_used) : "jamais utilisé"}</div>` },
            { h: "Validité", f: (x) => (x.revoked ? `<span class="st new">révoqué</span>` : `jusqu'au ${SAF.fmtDate(x.expires)}`) },
            { h: "", f: (x) => (x.revoked ? "" : `<button class="btn sm" data-mrev="${esc(x.id)}">Révoquer</button>`) },
          ], d.tokens, { empty: "Aucun jeton." });
          $$("[data-mrev]", c).forEach((b) => b.addEventListener("click", async () => {
            if (!(await SAF.confirm("Révoquer le jeton", "L'assistant qui l'utilise perd l'accès immédiatement.", "Révoquer"))) return;
            await SAF.del(`/api/mcp/tokens/${b.dataset.mrev}`); drawMcp();
          }));
        };
        drawMcp();
        $("#mcpadd", c).addEventListener("click", () => SAF.modal({
          title: "Nouveau jeton MCP", body: `<div class="form c2"><label class="f">Nom (assistant, équipe)<input class="input" id="mn" placeholder="copilote-soc"></label>
            <label class="f">Rôle<select class="input" id="mr"><option value="auditor">Auditeur (lecture)</option><option value="analyst">Analyste (lecture et notes)</option></select></label>
            <label class="f">Validité (jours)<input class="input" type="number" id="md" min="1" max="365" value="90"></label></div>`,
          actions: [{ label: "Annuler" }, { label: "Créer", cls: "pri", run: async (m) => {
            const r = await SAF.post("/api/mcp/tokens", { name: $("#mn", m).value, role: $("#mr", m).value, days: +$("#md", m).value });
            if (r.approval_required) { SAF.toast("Soumis à approbation", "Un second administrateur doit l'approuver.", "ok"); return; }
            SAF.modal({ title: "Jeton créé", body: `<p class="hint">${esc(r.message)}</p><div class="copy"><code class="mono" style="word-break:break-all">${esc(r.token)}</code> <button class="icon-btn" data-copy="${esc(r.token)}" title="Copier">${icon.copy}</button></div>`, actions: [{ label: "Fermer", cls: "pri" }] });
            drawMcp();
          } }],
        }));
      }
      if (t === "int") {
        drawWh();
        SAF.get("/api/collectors").then((x) => drawCols(x.collectors)).catch(() => drawCols());
        drawCols();
        $("#addc", c).addEventListener("click", () => { collectCols(); cols.push({ name: "", url: "", public_url: "", token: "" }); drawCols(); });
        $("#addw", c).addEventListener("click", () => { collectWh(); webhooks.push({ name: "", kind: "teams", url: "", min_severity: "high", enabled: true }); drawWh(); });
        $("#testw", c).addEventListener("click", async () => { try { await SAF.post("/api/settings/test-webhook"); SAF.toast("Test envoyé", "Enregistrez d'abord vos webhooks.", "ok"); } catch (e) { SAF.err(e); } });
      }
      if (t === "agt") SAF.get("/api/agent-policies").then((d) => {
        const sel = $("#pg", c);
        sel.innerHTML = d.groups.map((g) => `<option value="${esc(g)}">${g === "*" ? "Tous les groupes (défaut)" : "Groupe " + esc(g)}</option>`).join("");
        const draw = () => {
          const g = sel.value, p = d.policies[g] || d.policies["*"];
          const until = p.paused_until > Date.now() / 1000 ? new Date(p.paused_until * 1000).toISOString().slice(0, 16) : "";
          $("#pform", c).innerHTML = `<p class="hint full" style="margin:0">${d.policies[g] ? "" : "Ce groupe hérite de la politique par défaut : enregistrer crée une politique propre au groupe. "}Signée par la plateforme et vérifiée par chaque agent ; toute réduction de la surveillance est soumise au principe des quatre yeux.${p.updated_by ? ` Dernière modification : ${esc(p.updated_by)}, ${SAF.fmtDate(p.updated_at)}.` : ""}</p>
            <label class="f">Analyse d'intégrité de rattrapage (minutes)<input class="input" type="number" id="psm" min="5" max="10080" value="${p.scan_minutes}"></label>
            <label class="f">Débit maximal de hachage (Mo/s)<input class="input" type="number" id="psb" min="1" max="2000" value="${p.scan_mbps}"></label>
            <label class="f">Taille maximale hachée (Mo)<input class="input" type="number" id="phm" min="1" max="4096" value="${p.hash_max_mb}"></label>
            <label class="f">Regroupement des rafales (ms)<input class="input" type="number" id="pdb" min="100" max="60000" value="${p.debounce_ms}"></label>
            <label class="f">Télémétrie (secondes)<input class="input" type="number" id="pss" min="15" max="3600" value="${p.status_seconds}"></label>
            <label class="f">Attribution Windows (audit 4663)<select class="input" id="pwa"><option value="auto" ${p.windows_audit !== "off" ? "selected" : ""}>Activée (SACL fusionnée, réversible)</option><option value="off" ${p.windows_audit === "off" ? "selected" : ""}>Désactivée</option></select></label>
            <label class="sw full"><input type="checkbox" id="ptp" ${p.tamper_protection ? "checked" : ""}> Protection contre l'arrêt (Windows : les administrateurs locaux ne peuvent ni arrêter ni reconfigurer le service)</label>
            <label class="f">Suspendre la surveillance jusqu'au (maintenance, 72 h max)<input class="input" type="datetime-local" id="ppu" value="${until}"></label>
            <label class="f full">Exclusions supplémentaires (un motif par ligne, notation %/%%)<textarea class="input mono" id="pex" placeholder="/var/lib/app/cache/%%">${esc((p.extra_excludes || []).join("\n"))}</textarea></label>
            <h4 class="full" style="margin:8px 0 0">Protection active et réponse</h4>
            <label class="f full">Fichiers verrouillés (un chemin ou motif glob par ligne ; Linux : attribut immuable, Windows : refus d'écriture pour tous, tentatives bloquées signalées)<textarea class="input mono" id="plk" placeholder="/etc/ssh/sshd_config&#10;/etc/sudoers&#10;C:\Windows\System32\drivers\etc\hosts">${esc((p.locks || []).join("\n"))}</textarea></label>
            <label class="sw full"><input type="checkbox" id="par" ${p.auto_restore !== false ? "checked" : ""}> Restauration automatique : un fichier verrouillé modifié malgré tout (verrou retiré, arrêt de l'agent) est remis à l'identique depuis le coffre chiffré de l'agent</label>
            <label class="f">Réponse à un rançongiciel<select class="input" id="prr"><option value="alert" ${!p.ransomware_response || p.ransomware_response === "alert" ? "selected" : ""}>Alerter</option><option value="suspend" ${p.ransomware_response === "suspend" ? "selected" : ""}>Alerter et suspendre le programme</option><option value="kill" ${p.ransomware_response === "kill" ? "selected" : ""}>Alerter et arrêter le programme</option></select></label>
            <label class="sw"><input type="checkbox" id="por" ${p.no_origin_check ? "" : "checked"}> Vérifier l'origine des fichiers (paquet dpkg/rpm, signature Authenticode)</label>
            <label class="sw"><input type="checkbox" id="pas" ${p.no_assessment ? "" : "checked"}> Évaluer la configuration (durcissement CIS, lecture seule)</label>
            <label class="f">Période d'évaluation de la configuration (heures)<input class="input" type="number" id="pah" min="1" max="168" value="${p.assess_hours || 12}"></label>
            <label class="f">Partages réseau (NAS, SMB, NFS) : analyse toutes les (minutes)<input class="input" type="number" id="pshare" min="1" max="1440" value="${p.share_scan_minutes || 15}"></label>
            <h4 class="full" style="margin:8px 0 0">Surveillance des lectures (vol de secrets)</h4>
            <label class="f">Fichiers sensibles dont toute lecture est signalée (un motif par ligne)<textarea class="input mono" id="prw" placeholder="/etc/shadow&#10;/etc/ssh/ssh_host_*_key&#10;/root/.ssh/id_*&#10;/etc/ssl/private/*&#10;/srv/exports/cartes/*.csv&#10;C:\ProgramData\Banque\cles\*.pfx">${esc((p.read_watch || []).join("\n"))}</textarea></label>
            <label class="f">Lecteurs légitimes, non signalés (programmes, un motif par ligne)<textarea class="input mono" id="pra" placeholder="/usr/sbin/unix_chkpwd&#10;/usr/sbin/sshd&#10;/usr/bin/login&#10;/usr/bin/su&#10;/usr/bin/sudo&#10;/usr/bin/passwd&#10;C:\Windows\System32\lsass.exe">${esc((p.read_allow || []).join("\n"))}</textarea></label>
            <h4 class="full" style="margin:8px 0 0">Intégrité des bases de données</h4>
            <label class="f full">Bases surveillées (JSON ; moteurs postgres, mysql, mssql, oracle ; les mots de passe restent sur l'hôte, dans le répertoire db/ de l'agent : <code>cred_file</code>)<textarea class="input mono" id="pdbs" style="min-height:110px" placeholder='[{"name": "core", "engine": "postgres", "os_user": "postgres"},&#10; {"name": "cartes", "engine": "mysql", "user": "fim_reader", "cred_file": "cartes.pw"}]'>${esc(p.databases && p.databases.length ? JSON.stringify(p.databases, null, 1) : "")}</textarea></label>
            <label class="f full">Répertoires recevant un fichier leurre (un par ligne ; toute modification du leurre déclenche l'alerte rançongiciel)<textarea class="input mono" id="pdc" placeholder="/srv/partage&#10;D:\Partages\Comptabilite">${esc((p.decoy_dirs || []).join("\n"))}</textarea></label>
            <div class="full row"><button class="btn pri" id="psave">Enregistrer et signer</button>${sel.value !== "*" ? `<button class="btn" id="pscan">Analyse complète sur le groupe</button><button class="btn" id="pupg">Mettre à jour les agents du groupe</button><button class="btn" id="pupgs" title="Même ligne x.y uniquement : correctifs de sécurité, aucune nouvelle fonction (CRA, annexe I, partie II, point 2)">Correctifs de sécurité uniquement</button>` : ""}</div>`;
          $("#psave", c).addEventListener("click", async () => {
            const pu = $("#ppu", c).value;
            const body = { group: g, policy: { scan_minutes: +$("#psm", c).value, scan_mbps: +$("#psb", c).value, hash_max_mb: +$("#phm", c).value, debounce_ms: +$("#pdb", c).value, status_seconds: +$("#pss", c).value,
              windows_audit: $("#pwa", c).value, tamper_protection: $("#ptp", c).checked, paused_until: pu ? Math.floor(new Date(pu).getTime() / 1000) : 0, extra_excludes: $("#pex", c).value.split("\n"),
              locks: $("#plk", c).value.split("\n"), auto_restore: $("#par", c).checked, ransomware_response: $("#prr", c).value, decoy_dirs: $("#pdc", c).value.split("\n"), no_origin_check: !$("#por", c).checked,
              no_assessment: !$("#pas", c).checked, assess_hours: +$("#pah", c).value, share_scan_minutes: +$("#pshare", c).value, read_watch: $("#prw", c).value.split("\n"), read_allow: $("#pra", c).value.split("\n") } };
            try { body.policy.databases = $("#pdbs", c).value.trim() ? JSON.parse($("#pdbs", c).value) : []; } catch (e) { return SAF.toast("Bases de données : JSON invalide", e.message, "crit"); }
            try { const r = await SAF.put("/api/agent-policies", body); if (r && r.approval) { SAF.toast("Soumis à approbation", "Un second administrateur doit valider.", "info"); } else { d.policies[g] = r; SAF.toast("Politique signée et publiée", "Appliquée par les agents sous 60 s.", "ok"); draw(); } } catch (e) { SAF.err(e); }
          });
          const bulk = async (kind, security_only) => { try { const r = await SAF.post("/api/agents/command", { kind, group: g, security_only: !!security_only }); SAF.toast(`${r.queued} agent(s) ciblé(s)`, r.skipped ? `Commande signée en file ; ${r.skipped} agent(s) sur une autre ligne x.y écarté(s).` : "Commande signée en file.", "ok"); } catch (e) { SAF.err(e); } };
          $("#pscan", c)?.addEventListener("click", () => bulk("scan"));
          $("#pupg", c)?.addEventListener("click", () => bulk("upgrade"));
          $("#pupgs", c)?.addEventListener("click", () => bulk("upgrade", true));
        };
        sel.addEventListener("change", draw);
        draw();
      });
      if (t === "ia") $("#aitest", c).addEventListener("click", async () => {
        const out = $("#aires", c);
        out.innerHTML = `<div class="row"><span class="spin"></span><span class="hint">Interrogation du modèle (enregistrez d'abord vos réglages)…</span></div>`;
        try {
          const d = await SAF.post("/api/settings/ai/test");
          if (d.models) $("#llmlist", c).innerHTML = d.models.map((m) => `<option value="${esc(m)}">`).join("");
          out.innerHTML = d.ok ? `<div class="callout ok"><b>Modèle opérationnel</b><dl class="kv mt"><dt>Modèle</dt><dd class="mono">${esc(d.model)}</dd><dt>Latence</dt><dd>${d.latency_ms} ms</dd><dt>Sortie JSON</dt><dd>${d.json_ok ? "conforme" : "non conforme (réparation automatique)"}</dd><dt>Appel d'outils</dt><dd>${esc(d.tools)}</dd><dt>Modèles servis</dt><dd class="mono" style="font-size:11.5px">${esc((d.models || []).join(", ") || d.models_error || "—")}</dd></dl></div>` : `<div class="callout bad"><b>Échec</b> ${esc(d.error || "")}</div>`;
        } catch (e) { out.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
      });
      if (t === "dir") $("#dir_t", c).addEventListener("click", async () => {
        const out = $("#dir_r", c);
        const f = { enabled: true, kind: $("#dir_k", c).value, urls: $("#dir_u", c).value, start_tls: $("#dir_st", c).checked, allow_plain: $("#dir_pl", c).checked, ca_pem: $("#dir_ca", c).value,
          server_name: $("#dir_sn", c).value, timeout_sec: +$("#dir_to", c).value, bind_dn: $("#dir_bd", c).value, bind_password: $("#dir_bp", c).value, base_dn: $("#dir_bs", c).value,
          group_base_dn: $("#dir_gb", c).value, user_filter: $("#dir_uf", c).value, group_filter: $("#dir_gf", c).value, nested: $("#dir_ne", c).checked, role_map: $("#dir_rm", c).value, default_role: $("#dir_dr", c).value };
        out.innerHTML = `<span class="spin"></span>`;
        try {
          const d = await SAF.post("/api/settings/directory/test", { directory: f, login: $("#dir_tl", c).value, password: $("#dir_tp", c).value });
          $("#dir_tp", c).value = "";
          out.innerHTML = `<div class="callout ${d.ok ? "ok" : "bad"}">${d.steps.map((s) => `<div class="row" style="gap:8px;align-items:flex-start"><span>${s.ok ? "✓" : "✗"}</span><div><b>${esc(s.step)}</b><div class="mono" style="font-size:12px;word-break:break-all">${esc(s.detail)}</div></div></div>`).join("")}</div>`;
        } catch (e) { out.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
      });
      if (t === "sso") $("#ssot", c).addEventListener("click", async () => {
        const out = $("#ssor", c);
        out.innerHTML = `<div class="hint">Interrogation du fournisseur… (enregistrez d'abord l'émetteur)</div>`;
        try {
          const d = await SAF.post("/api/settings/sso/test");
          out.innerHTML = d.ok ? `<div class="callout ok"><b>Fournisseur joignable</b><dl class="kv mt"><dt>Émetteur</dt><dd class="mono">${esc(d.issuer)}</dd><dt>Autorisation</dt><dd class="mono">${esc(d.authorization_endpoint)}</dd><dt>Jeton</dt><dd class="mono">${esc(d.token_endpoint)}</dd><dt>Clés publiées</dt><dd>${d.keys}</dd></dl></div>` : `<div class="callout bad"><b>Échec</b> ${esc(d.error || "")}</div>`;
        } catch (e) { out.innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
      });
      if (t === "usr") {
        $("#addu", c).addEventListener("click", () => editUser({ role: "analyst" }));
        SAF.bindRows($("#ul", c), users, editUser);
      }
      if (t === "sec") {
        $("#adds", c).addEventListener("click", () => SAF.modal({ title: "Nouveau secret d'enrôlement", body: `<div class="form"><label class="f">Groupe d'actifs<input class="input" id="g" placeholder="swift, dmz, postes-trading…"></label><label class="f">Nom<input class="input" id="n"></label></div>`, actions: [{ label: "Annuler" }, { label: "Créer", cls: "pri", run: async (m) => { await SAF.post("/api/secrets", { group: $("#g", m).value, name: $("#n", m).value }); SAF.route(); } }] }));
        $$("[data-rv]", c).forEach((b) => b.addEventListener("click", async () => { if (await SAF.confirm("Révoquer le secret", "Les nouveaux enrôlements avec ce secret seront refusés. Les agents déjà enrôlés ne sont pas affectés.", "Révoquer")) { await SAF.del(`/api/secrets/${b.dataset.rv}`); SAF.route(); } }));
      }
    };
    $$("#tabs button", c).forEach((b) => b.addEventListener("click", () => show(b.dataset.t)));
    show("gen");
  };

  function editUser(u) {
    SAF.modal({
      title: u.id ? `Utilisateur ${u.username}` : "Nouvel utilisateur",
      body: `<div class="form c2">${u.id ? "" : `<label class="f">Identifiant<input class="input" id="un"></label>`}
        <label class="f">Nom complet<input class="input" id="nm" value="${esc(u.name || "")}"></label><label class="f">E-mail<input class="input" id="em" value="${esc(u.email || "")}"></label>
        <label class="f">Rôle<select class="input" id="rl">${Object.entries(SAF.ROLE_FR).map(([k, v]) => `<option value="${k}" ${u.role === k ? "selected" : ""}>${v}</option>`).join("")}</select></label>
        ${u.directory ? `<p class="hint full" style="margin:0">Compte de l'annuaire d'entreprise <span class="mono">${esc(u.directory_dn)}</span> (groupes : ${esc((u.sso_groups || []).join(", ") || "aucun")}). Mot de passe et état gérés dans l'annuaire ; rôle resynchronisé à chaque connexion.</p>` : u.sso ? `<p class="hint full" style="margin:0">Compte fédéré (${esc((u.sso_groups || []).join(", ") || "aucun groupe")}). Le rôle est resynchronisé depuis le fournisseur d'identité à chaque connexion.</p>` : `<label class="f full">${u.id ? "Réinitialiser le mot de passe (laisser vide pour conserver)" : "Mot de passe initial (laisser vide pour un compte SSO pré-provisionné)"}<input class="input" type="password" id="pw" autocomplete="new-password"></label>`}
        <label class="f full">Mandant (MSSP) : groupes d'hôtes visibles, séparés par des virgules (vide : tous)<input class="input mono" id="sc" value="${esc((u.scope || []).join(", "))}" placeholder="banque-a, banque-a-dmz"><span class="hint">Un compte de mandant ne voit que les alertes, événements et hôtes de ses groupes ; toute autre fonction lui est refusée. Rôle administrateur exclu.</span></label>
        <label class="sw full"><input type="checkbox" id="bg" ${u.break_glass ? "checked" : ""}> Compte de secours (« break-glass ») : connexion par mot de passe conservée si le SSO est obligatoire</label>
        ${u.id ? `<label class="sw full"><input type="checkbox" id="ds" ${u.disabled ? "checked" : ""}> Compte désactivé${u.disabled_reason ? ` <span class="hint">(${esc(u.disabled_reason)})</span>` : ""}</label>
        <div class="full row">${u.mfa_enabled ? `<label class="check"><input type="checkbox" id="mr"> Réinitialiser la double authentification</label>` : ""}${u.locked ? `<label class="check"><input type="checkbox" id="ul"> Déverrouiller le compte</label>` : ""}</div>` : ""}
        <p class="hint full" style="margin:0">Administrateur : configuration complète · Analyste SOC : triage, changements, références, investigation · Auditeur : lecture seule, rapports et journal d'audit.</p></div>`,
      actions: [
        ...(u.id ? [{ label: "Supprimer", cls: "danger", run: async () => { await SAF.del(`/api/users/${u.id}`); SAF.route(); } }] : []),
        { label: "Annuler" },
        { label: "Enregistrer", cls: "pri", run: async (m) => {
          const body = { username: $("#un", m)?.value || u.username, name: $("#nm", m).value, email: $("#em", m).value, role: $("#rl", m).value, password: $("#pw", m)?.value || "", sso: !u.id && !$("#pw", m).value, break_glass: $("#bg", m).checked, scope: ($("#sc", m)?.value || "").split(",").map((x) => x.trim()).filter(Boolean), disabled: $("#ds", m)?.checked || false, mfa_reset: $("#mr", m)?.checked || false, unlock: $("#ul", m)?.checked || false };
          await (u.id ? SAF.put(`/api/users/${u.id}`, body) : SAF.post("/api/users", body));
          SAF.toast("Utilisateur enregistré", "", "ok");
          SAF.route();
        } },
      ],
    });
  }
})();
