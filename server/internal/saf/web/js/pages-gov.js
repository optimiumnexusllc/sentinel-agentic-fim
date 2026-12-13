/* SENTINEL-AGENTIC-FIM — governance views: payment pages, approvals, hash reputation, diff viewer, DORA. © Optimium Nexus LLC. */
"use strict";
(function () {
  const { esc, $, $$, icon } = SAF;

  /* ================= DIFF VIEWER ================= */
  SAF.renderDiff = function (diff) {
    if (!diff) return `<div class="hint">Aucune différence disponible.</div>`;
    return `<pre class="code diff">${diff.split("\n").map((l) => {
      const c = l.startsWith("+++") || l.startsWith("---") ? "hd" : l.startsWith("@@") ? "hunk" : l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : "";
      return `<span class="l ${c}">${esc(l) || " "}</span>`;
    }).join("")}</pre>`;
  };

  SAF.showVersion = async function (vid) {
    let d;
    try { d = await SAF.get(`/api/versions/${encodeURIComponent(vid)}`); } catch (e) { return SAF.err(e); }
    const v = d.version;
    const dr = SAF.drawer(`${icon.diff.replace("<svg", '<svg width="18" height="18" style="vertical-align:-3px"')} Contenu · ${esc(v.path.split(/[\\/]/).pop())}`, `
      <div class="path mb">${esc(v.path)}</div>
      <div class="row mb">${v.prev_id ? `<span class="chip" style="color:#86efc5">+${v.added}</span><span class="chip" style="color:#ff9fb0">−${v.removed}</span>` : `<span class="chip">Première version capturée</span>`}
        ${v.redacted ? `<span class="chip" title="Valeurs secrètes masquées avant stockage">${icon.lock.replace("<svg", '<svg width="12" height="12"')} ${v.redacted} secret(s) masqué(s)</span>` : ""}
        ${(v.findings || []).map((f) => `<span class="chip" style="color:var(--crit-tx);border-color:rgba(var(--crit-rgb),.4)">${esc(f)}</span>`).join(" ")}
        <span class="muted mono" style="margin-left:auto">${SAF.fmtDate(v.captured_at, true)} · ${esc(v.hostname)}</span></div>
      ${v.binary ? `<div class="hint">Fichier binaire : seule l'empreinte est conservée (${esc(v.sha256)}).</div>` : `
      <div class="tabs" id="vt"><button class="on" data-t="d">Différence</button><button data-t="c">Contenu (masqué)</button><button data-t="h">Historique (${d.history.length})</button></div>
      <div id="vb"></div>`}`);
    if (v.binary) return;
    const tabs = {
      d: () => (v.prev_id ? SAF.renderDiff(d.diff) : `<div class="hint mb">Aucune version antérieure : la prochaine modification affichera la différence.</div>`),
      c: () => `<pre class="code">${esc(d.content)}</pre>`,
      h: () => SAF.table([{ h: "Capturée", f: (x) => `<span class="mono">${SAF.fmtDate(x.captured_at, true)}</span>` }, { h: "Changement", f: (x) => (x.prev_id ? `+${x.added} / −${x.removed}` : "initiale") }, { h: "Analyse", f: (x) => (x.findings || []).map((f) => `<span class="chip" style="color:#ff8fa3">${esc(f)}</span>`).join(" ") || `<span class="muted">—</span>` }, { h: "SHA-256", f: (x) => `<span class="mono muted" style="font-size:11px">${esc(x.sha256.slice(0, 16))}…</span>` }], d.history, { click: true }),
    };
    const show = (t) => {
      $$("#vt button", dr).forEach((b) => b.classList.toggle("on", b.dataset.t === t));
      $("#vb", dr).innerHTML = tabs[t]();
      if (t === "h") SAF.bindRows($("#vb", dr), d.history, (x) => SAF.showVersion(x.id));
    };
    $$("#vt button", dr).forEach((b) => b.addEventListener("click", () => show(b.dataset.t)));
    show("d");
  };

  /* ================= DORA ================= */
  SAF.countdown = function (due) {
    const ms = new Date(due) - Date.now();
    const late = ms < 0, a = Math.abs(ms);
    const h = Math.floor(a / 3600e3), m = Math.floor((a % 3600e3) / 60e3);
    const txt = h >= 48 ? `${Math.floor(h / 24)} j ${h % 24} h` : `${h} h ${String(m).padStart(2, "0")}`;
    return `<b style="color:${late ? "var(--crit)" : ms < 4 * 3600e3 ? "var(--hi)" : "var(--ok)"}">${late ? "dépassée de " : ""}${txt}</b>`;
  };

  SAF.incidentPanel = function (a, onChange) {
    const inc = a.incident;
    const canA = SAF.can("analyst");
    let html = `<div class="panel mt"><div class="hd"><h3>Incident TIC — DORA</h3><div class="sp">${canA ? `<button class="btn sm" id="dora">${icon.clock} ${inc ? "Requalifier" : "Qualifier l'incident"}</button>` : ""}</div></div><div class="bd">`;
    if (!inc) {
      html += `<div class="hint">Qualifiez l'incident selon les critères du règlement délégué (UE) 2024/1772 pour obtenir les échéances de notification à l'autorité compétente.</div>`;
    } else if (!inc.major) {
      html += `<div class="row"><span class="chip">Non majeur</span><span class="hint">Qualifié le ${SAF.fmtDate(inc.classified_at)} par ${esc(inc.classified_by)} — conserver dans le registre des incidents.</span></div>`;
    } else {
      const step = (label, due, sent, key) => `<div class="l" style="display:flex;justify-content:space-between;gap:12px;padding:8px 0;border-bottom:1px dashed rgba(var(--line-rgb),.1)"><div><b>${label}</b><div class="hint">échéance ${SAF.fmtDate(due)}</div></div>
        <div style="text-align:right">${sent && !sent.startsWith("0001") ? `<span class="st resolved">Transmis ${SAF.fmtDate(sent)}</span>` : `${SAF.countdown(due)}${canA ? ` <button class="btn sm" data-stage="${key}">Marquer transmis</button>` : ""}`}</div></div>`;
      html += `<div class="row mb"><span class="sev critical">Incident majeur</span>${inc.reference ? `<span class="chip">Réf. ${esc(inc.reference)}</span>` : ""}<span class="hint">qualifié le ${SAF.fmtDate(inc.classified_at)} · détecté le ${SAF.fmtDate(inc.detected_at)}</span></div>
        ${step("Notification initiale", inc.initial_due, inc.initial_sent_at, "initial")}
        ${step("Rapport intermédiaire", inc.intermediate_due, inc.intermediate_sent_at, "intermediate")}
        ${step("Rapport final", inc.final_due, inc.final_sent_at, "final")}
        <div class="hint mt">Notification initiale : 4 h après la qualification et au plus tard 24 h après la détection ; intermédiaire : 72 h après l'initiale ; final : 1 mois après l'intermédiaire (RTS JC 2024/33). Si l'échéance tombe un week-end ou un jour férié, vérifiez le report au jour ouvré suivant, 12 h.</div>`;
    }
    html += `</div></div>`;
    return {
      html,
      bind: (c) => {
        $("#dora", c)?.addEventListener("click", async () => {
          const d = await SAF.get("/api/incidents");
          const cur = new Set(inc?.criteria || []);
          SAF.modal({
            title: "Qualification DORA de l'incident",
            body: `<div class="form"><p class="hint" style="margin:0">Cochez les critères atteints (règlement délégué (UE) 2024/1772). La plateforme propose une qualification que vous pouvez forcer.</p>
              ${Object.entries(d.criteria).map(([k, v]) => `<label class="check"><input type="checkbox" value="${k}" ${cur.has(k) ? "checked" : ""}> ${esc(v)}</label>`).join("")}
              <div class="row"><span class="dim">Proposition :</span> <b id="sugg"></b></div>
              <label class="f">Qualification retenue<select class="input" id="maj"><option value="auto">Suivre la proposition</option><option value="1">Majeur</option><option value="0">Non majeur</option></select></label>
              <label class="f">Référence interne / autorité<input class="input" id="ref" value="${esc(inc?.reference || "")}"></label></div>`,
            actions: [{ label: "Annuler" }, { label: "Enregistrer", cls: "pri", run: async (m) => {
              const crit = $$("input[type=checkbox]:checked", m).map((x) => x.value);
              const mv = $("#maj", m).value;
              await SAF.post(`/api/alerts/${a.id}/incident`, { criteria: crit, major: mv === "auto" ? undefined : mv === "1", reference: $("#ref", m).value });
              onChange();
            } }],
          });
          const m = $(".modal");
          const upd = () => {
            const c = new Set($$("input[type=checkbox]:checked", m).map((x) => x.value));
            const others = ["clients", "reputation", "duration", "geography", "economic"].filter((k) => c.has(k)).length;
            const major = c.has("critical_services") && (c.has("malicious_access") || c.has("data_losses") || others >= 2);
            $("#sugg", m).innerHTML = major ? `<span class="sev critical">Majeur</span>` : `<span class="chip">Non majeur</span>`;
          };
          $$("input[type=checkbox]", m).forEach((x) => x.addEventListener("change", upd));
          upd();
        });
        $$("[data-stage]", c).forEach((b) => b.addEventListener("click", async () => {
          try { await SAF.post(`/api/alerts/${a.id}/incident`, { stage: b.dataset.stage }); onChange(); } catch (e) { SAF.err(e); }
        }));
      },
    };
  };

  /* ================= APPROVALS ================= */
  SAF.pages.approbations = async function (c) {
    const rows = await SAF.get("/api/approvals");
    const me = SAF.state.me.username;
    const pending = rows.filter((r) => r.status === "pending");
    const KIND = { "profile.delete": "Suppression de profil", "profile.weaken": "Réduction de surveillance", "rule.weaken": "Règle affaiblie", "rule.delete": "Suppression de règle", "settings.weaken": "Paramètres de sécurité", "user.elevate": "Élévation de privilèges", "host.delete": "Révocation d'agent", "change.approve": "Changement manuel", "baseline.promote": "Promotion de référence", "hashes.trust": "Empreintes de confiance", "hashes.untrust": "Retrait d'IOC", "page.disable": "Arrêt surveillance paiement", "page.delete": "Suppression page de paiement" };
    const ST = { pending: ["acknowledged", "En attente"], approved: ["resolved", "Approuvée et exécutée"], rejected: ["new", "Rejetée"], expired: ["false_positive", "Expirée"], failed: ["new", "Échec d'exécution"] };
    c.innerHTML = `<div class="page"><div class="panel mb"><div class="bd row"><div class="avatar" style="width:46px;height:46px">${icon.inbox}</div><div><b>Principe des quatre yeux</b><div class="hint">Toute opération qui réduit la surveillance est soumise à la validation d'un second administrateur, puis exécutée telle quelle et tracée (séparation des tâches — orientations EBA, DORA art. 9). Une demande expire après 7 jours.</div></div></div></div>
      <div class="panel"><div class="hd"><h3>Demandes en attente (${pending.length})</h3></div><div class="bd" id="pend"></div></div>
      <div class="panel mt"><div class="hd"><h3>Historique</h3></div><div class="bd" id="hist"></div></div></div>`;
    const cols = (withAct) => [
      { h: "Demandée", f: (r) => `<span class="mono">${SAF.fmtDate(r.requested_at)}</span><div class="muted" style="font-size:12px">${esc(r.requested_by)}</div>` },
      { h: "Type", f: (r) => `<span class="chip">${esc(KIND[r.kind] || r.kind)}</span>` },
      { h: "Opération", f: (r) => `<b>${esc(r.summary)}</b><div class="mono muted" style="font-size:11px">${esc(r.method)} ${esc(r.path)}</div>` },
      { h: "Statut", f: (r) => `<span class="st ${ST[r.status][0]}">${ST[r.status][1]}</span>${r.decided_by ? `<div class="muted" style="font-size:12px">${esc(r.decided_by)} · ${SAF.fmtDate(r.decided_at)}${r.comment ? " — " + esc(r.comment) : ""}</div>` : ""}` },
      ...(withAct ? [{ h: "", f: (r) => (SAF.can("admin") && r.requested_by !== me ? `<button class="btn sm ok" data-ok="${esc(r.id)}">Approuver</button> <button class="btn sm danger" data-ko="${esc(r.id)}">Rejeter</button>` : `<span class="hint">${r.requested_by === me ? "Votre demande : un autre administrateur doit la valider" : "Réservé aux administrateurs"}</span>`) }] : []),
    ];
    $("#pend", c).innerHTML = SAF.table(cols(true), pending, { empty: "Aucune demande en attente." });
    $("#hist", c).innerHTML = SAF.table(cols(false), rows.filter((r) => r.status !== "pending"), { empty: "Aucune décision." });
    const decide = (id, decision) => SAF.modal({
      title: decision === "approve" ? "Approuver la demande" : "Rejeter la demande",
      body: `<label class="f">Commentaire (tracé dans le journal d'audit)<textarea class="input" id="cm" style="font-family:var(--sans)"></textarea></label>`,
      actions: [{ label: "Annuler" }, { label: decision === "approve" ? "Approuver et exécuter" : "Rejeter", cls: decision === "approve" ? "pri" : "danger", run: async (m) => {
        const r = await SAF.post(`/api/approvals/${id}/decide`, { decision, comment: $("#cm", m).value });
        SAF.toast(r.status === "approved" ? "Opération exécutée" : r.status === "failed" ? "Échec de l'exécution" : "Demande rejetée", r.result || "", r.status === "failed" ? "err" : "ok");
        SAF.refreshApprovals();
        SAF.route();
      } }],
    });
    $$("[data-ok]", c).forEach((b) => b.addEventListener("click", () => decide(b.dataset.ok, "approve")));
    $$("[data-ko]", c).forEach((b) => b.addEventListener("click", () => decide(b.dataset.ko, "reject")));
    SAF.on((m) => { if (m.type === "approval") { clearTimeout(SAF._bl); SAF._bl = setTimeout(SAF.route, 500); } });
  };

  /* ================= HASH REPUTATION ================= */
  SAF.pages.empreintes = async function (c) {
    let verdict = "", q = "";
    c.innerHTML = `<div class="page"><div class="grid g-kpi mb" id="k"></div>
      <div class="panel"><div class="hd"><h3>Catalogue de réputation (SHA-256)</h3><div class="sp"><div class="seg" id="vf"><button class="on" data-v="">Toutes</button><button data-v="malicious">Malveillantes</button><button data-v="trusted">De confiance</button></div>
        <input aria-label="Filtrer les références" class="input" id="q" placeholder="Empreinte, libellé, source…" style="width:220px">${SAF.can("analyst") ? `<button class="btn pri" id="imp">${icon.plus} Importer</button>` : ""}</div></div>
        <div class="bd"><p class="hint" style="margin-top:0">Empreinte <b>malveillante</b> : alerte critique immédiate, même pendant un changement autorisé, et recherche rétroactive dans l'historique et les références. Empreinte <b>de confiance</b> (éditeur, référence dorée) : −30 points de risque. Sources acceptées : listes sha256sum, CSV, flux d'IOC (CERT-FR, ISAC, TIP).</p><div id="list"></div></div></div>
      <div class="panel mt"><div class="hd"><h3>Provenance logicielle (SBOM, Sigstore)</h3><div class="sp"><input aria-label="Filtrer la provenance" class="input" id="pq" placeholder="Composant, empreinte, signataire…" style="width:220px">
        ${SAF.can("admin") ? `<label class="btn pri">${icon.plus} Importer une SBOM ou un paquet Sigstore<input type="file" id="pf" accept=".json,.sigstore,.bundle" hidden></label>` : ""}</div></div>
        <div class="bd"><p class="hint" style="margin-top:0">Nomenclatures logicielles (CycloneDX, SPDX) et signatures de vos chaînes d'intégration (Sigstore : signature d'artefact, provenance SLSA), vérifiées hors ligne : autorité Fulcio, journal de transparence Rekor, identité du pipeline autorisée (Paramètres). Un fichier dont le contenu a une provenance connue l'indique, avec le pipeline, le dépôt source et le commit (−15) ; un binaire sans provenance dans un répertoire qui l'exige est signalé (+20).</p>
        <div id="pmeta" class="hint mb"></div><div id="pdocs"></div><div id="pitems" class="mt"></div></div></div></div>`;
    const load = async () => {
      const d = await SAF.get(`/api/hashes?verdict=${verdict}&q=${encodeURIComponent(q)}`);
      $("#k", c).innerHTML = `<div class="panel kpi crit"><div class="ic">${icon.alert}</div><div class="lb">Malveillantes (IOC)</div><div class="v">${SAF.fmtN(d.counts.malicious || 0)}</div></div>
        <div class="panel kpi ok"><div class="ic">${icon.shield}</div><div class="lb">De confiance</div><div class="v">${SAF.fmtN(d.counts.trusted || 0)}</div></div>`;
      $("#list", c).innerHTML = SAF.table([
        { h: "Verdict", f: (h) => (h.verdict === "malicious" ? `<span class="sev critical">Malveillante</span>` : `<span class="st resolved">Confiance</span>`) },
        { h: "SHA-256", f: (h) => `<span class="mono" style="font-size:11.5px">${esc(h.sha256)}</span>` },
        { h: "Libellé", f: (h) => esc(h.label) },
        { h: "Source", f: (h) => `<span class="chip">${esc(h.source)}</span>` },
        { h: "Ajoutée", f: (h) => `${SAF.fmtDate(h.added_at)}<div class="muted" style="font-size:12px">${esc(h.added_by)}</div>` },
        { h: "", f: (h) => (SAF.can("analyst") ? `<button class="icon-btn" data-del="${esc(h.sha256)}" title="Retirer">${icon.trash}</button>` : "") },
      ], d.items, { empty: "Catalogue vide.", max: 640 });
      $$("[data-del]", c).forEach((b) => b.addEventListener("click", async () => {
        if (!(await SAF.confirm("Retirer l'empreinte", b.dataset.del, "Retirer"))) return;
        try { await SAF.del(`/api/hashes/${b.dataset.del}`); load(); } catch (e) { SAF.err(e); }
      }));
    };
    let pq = "";
    const KIND = { sbom: "SBOM", signature: "Signature CI", provenance: "Provenance SLSA", attestation: "Attestation" };
    const loadProv = async () => {
      const d = await SAF.get(`/api/provenance?q=${encodeURIComponent(pq)}`);
      $("#pmeta", c).innerHTML = `${SAF.fmtN(d.total)} empreinte(s) de provenance connue · racine Sigstore : ${esc(d.trusted_root)} · ${(d.identities || []).length} identité(s) de pipeline autorisée(s) · ${d.keys} clé(s) déclarée(s)`;
      $("#pdocs", c).innerHTML = SAF.table([
        { h: "Document", f: (x) => `<b>${esc(x.name)}</b><div class="muted" style="font-size:12px">${esc(x.format)}</div>` },
        { h: "Empreintes", f: (x) => `<span class="mono">${SAF.fmtN(x.count)}</span>` },
        { h: "Détail", f: (x) => `<div class="muted trunc" style="max-width:420px;font-size:12px" title="${esc(x.detail || "")}">${esc(x.detail || "—")}</div>` },
        { h: "Importé", f: (x) => `${SAF.fmtDate(x.imported_at)}<div class="muted" style="font-size:12px">${esc(x.imported_by)}</div>` },
        { h: "", f: (x) => (SAF.can("admin") ? `<button class="icon-btn" data-pdel="${esc(x.id)}" title="Retirer">${icon.trash}</button>` : "") },
      ], d.documents, { empty: "Aucune SBOM ni signature importée." });
      $("#pitems", c).innerHTML = pq ? SAF.table([
        { h: "Composant", f: (p) => `<b>${esc(p.name)}</b> ${esc(p.version || "")}<div class="muted" style="font-size:12px">${esc(KIND[p.kind] || p.kind)}${p.supplier ? " · " + esc(p.supplier) : ""}</div>` },
        { h: "SHA-256", f: (p) => `<span class="mono" style="font-size:11px">${esc(p.sha256)}</span>` },
        { h: "Provenance", f: (p) => (p.signer ? `${esc(p.signer)}<div class="muted" style="font-size:12px">${esc(p.source_uri || "")}${p.commit ? "@" + esc(p.commit.slice(0, 10)) : ""}${p.log_index ? " · journal n° " + p.log_index : ""}</div>` : `<span class="mono muted" style="font-size:11.5px">${esc(p.purl || "—")}</span>`) },
      ], d.items, { empty: "Aucune empreinte ne correspond.", max: 300 }) : "";
      $$("[data-pdel]", c).forEach((b) => b.addEventListener("click", async () => {
        if (!(await SAF.confirm("Retirer le document", "Ses empreintes ne seront plus reconnues comme de provenance connue.", "Retirer"))) return;
        try { const r = await SAF.del(`/api/provenance/${b.dataset.pdel}`); SAF.toast(r && r.approval_required ? "Soumis à approbation" : "Document retiré", "", "ok"); loadProv(); } catch (e) { SAF.err(e); }
      }));
    };
    $("#pq", c).addEventListener("input", SAF.debounce((e) => { pq = e.target.value; loadProv(); }));
    $("#pf", c)?.addEventListener("change", async (e) => {
      const f = e.target.files[0];
      if (!f) return;
      try {
        const r = await fetch(`/api/provenance?name=${encodeURIComponent(f.name.replace(/\.(json|sigstore|bundle)$/i, ""))}`, { method: "POST", headers: { "X-SAF-Request": "1", "Content-Type": "application/json" }, credentials: "same-origin", body: await f.text() });
        const d = await r.json();
        if (!r.ok) throw new Error(d.error || r.statusText);
        SAF.toast("Document importé", `${d.format} · ${d.count} empreinte(s)${d.detail ? " · " + d.detail : ""}`, "ok");
      } catch (err) { SAF.toast("Import refusé", err.message, "crit"); }
      e.target.value = "";
      loadProv();
    });
    loadProv();
    $$("#vf button", c).forEach((b) => b.addEventListener("click", () => { verdict = b.dataset.v; $$("#vf button", c).forEach((x) => x.classList.toggle("on", x === b)); load(); }));
    $("#q", c).addEventListener("input", SAF.debounce((e) => { q = e.target.value; load(); }));
    $("#imp", c)?.addEventListener("click", async () => {
      const bls = (await SAF.get("/api/baselines")).filter((b) => b.status === "signed" && !b.superseded);
      SAF.modal({
        title: "Importer des empreintes", wide: true,
        body: `<div class="form c2"><label class="f">Verdict<select class="input" id="vd"><option value="malicious">Malveillante (IOC)</option><option value="trusted">De confiance</option></select></label>
          <label class="f">Source<input class="input" id="src" placeholder="CERT-FR, FS-ISAC, éditeur…"></label>
          <label class="f full">Libellé commun (facultatif)<input class="input" id="lb"></label>
          <label class="f full">Liste (une empreinte par ligne ; format sha256sum, CSV ou texte libre)<textarea class="input" id="tx" style="min-height:160px" placeholder="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  skimmer.js"></textarea></label>
          <label class="f full">… ou apprendre toutes les empreintes d'une référence dorée (verdict « confiance »)<select class="input" id="gb"><option value="">—</option>${bls.map((b) => `<option value="${esc(b.id)}">${esc(b.hostname)} · ${esc(b.name)} · v${b.version} (${b.file_count} fichiers)</option>`).join("")}</select></label></div>`,
        actions: [{ label: "Annuler" }, { label: "Importer", cls: "pri", run: async (m) => {
          const gb = $("#gb", m).value;
          const r = await SAF.post("/api/hashes/import", { verdict: gb ? "trusted" : $("#vd", m).value, text: $("#tx", m).value, label: $("#lb", m).value, source: $("#src", m).value, baseline_id: gb });
          SAF.toast(`${r.imported} empreinte(s) importée(s)`, r.retro_hunt_hits ? `Recherche rétroactive : ${r.retro_hunt_hits} correspondance(s) — alertes créées` : "Recherche rétroactive : aucune correspondance", r.retro_hunt_hits ? "crit" : "ok");
          load();
        } }],
      });
    });
    load();
  };

  /* ================= PAYMENT PAGES ================= */
  SAF.pages.paiement = async function (c, rest) {
    const d = await SAF.get("/api/pages");
    if (rest[0]) return pageDetail(c, d, rest[0]);
    const admin = SAF.can("admin");
    c.innerHTML = `<div class="page"><div class="panel mb"><div class="bd row" style="gap:16px"><div class="avatar" style="width:46px;height:46px">${icon.card}</div>
      <div style="flex:1"><b>PCI DSS 6.4.3 & 11.6.1 — protection des pages de paiement contre l'e-skimming</b><div class="hint">Trois angles complémentaires : le HTML servi (inventaire, SHA-256, SRI, en-têtes), un navigateur réel piloté par le serveur qui saisit une carte de test et observe tout ce qui s'exécute, et les navigateurs des clients (CSP + sentinelle en page) relayés par un collecteur en DMZ — le serveur FIM n'est jamais exposé à Internet.</div></div>
      ${admin ? `<button class="btn pri" id="new">${icon.plus} Surveiller une page</button>` : ""}</div></div>
      <div class="grid g2" id="cards"></div></div>`;
    $("#cards", c).innerHTML = d.pages.map((p) => {
      const pend = p.scripts.filter((s) => s.status === "pending" && s.present).length;
      const auth = p.scripts.filter((s) => s.status === "authorized" && s.present).length;
      return `<div class="panel fw-card" data-p="${esc(p.id)}"><div class="bd"><div class="row"><b style="font-size:16px">${esc(p.name)}</b>
        <span style="margin-left:auto">${p.last_status === "ok" ? `<span class="chip"><span class="dot on"></span> surveillée</span>` : p.last_status === "erreur" ? `<span class="st new">Erreur d'accès</span>` : `<span class="chip">en attente</span>`}</span></div>
        <div class="path mt" style="margin-top:6px">${esc(p.url)}</div>
        <div class="row mt"><span class="chip">${auth} script(s) autorisé(s)</span>${pend ? `<span class="st acknowledged">${pend} à autoriser</span>` : ""}<span class="chip">${Object.keys(p.headers || {}).length} en-tête(s) de sécurité</span><span class="chip">${p.csp_reports} rapport(s) CSP</span>${p.runtime ? `<span class="chip">${icon.radar} navigateur${p.card_test ? " + carte test" : ""}</span>` : ""}${(p.origins || []).filter((o) => o.status === "pending").length ? `<span class="st acknowledged">${(p.origins || []).filter((o) => o.status === "pending").length} destination(s) à autoriser</span>` : ""}</div>
        <div class="hint mt">Analyse toutes les ${p.interval_min} min · dernière : ${SAF.ago(p.last_scan_at)}${p.last_error ? " · " + esc(p.last_error) : ""}</div></div></div>`;
    }).join("") || `<div class="panel"><div class="empty">${icon.card}<div>Aucune page de paiement surveillée.</div></div></div>`;
    $$("[data-p]", c).forEach((x) => x.addEventListener("click", () => SAF.go(`#/paiement/${x.dataset.p}`)));
    $("#new", c)?.addEventListener("click", () => editPage({ enabled: true, interval_min: 60 }));
  };

  function editPage(p) {
    SAF.modal({
      title: p.id ? `Page « ${p.name} »` : "Surveiller une page de paiement",
      body: `<div class="form"><label class="f">Nom<input class="input" id="nm" value="${esc(p.name || "")}" placeholder="Paiement carte — banque en ligne"></label>
        <label class="f">URL de la page<input class="input mono" id="url" value="${esc(p.url || "")}" placeholder="https://www.banque.fr/paiement"></label>
        <label class="f">Fréquence d'analyse (minutes ; PCI 11.6.1 : au moins hebdomadaire)<input class="input" type="number" id="iv" value="${p.interval_min || 60}" min="5" max="10080"></label>
        <label class="sw"><input type="checkbox" id="en" ${p.enabled ? "checked" : ""}> Surveillance active</label>
        <label class="sw"><input type="checkbox" id="rt" ${p.runtime ? "checked" : ""}> Analyse dans un navigateur réel (scripts injectés à l'exécution, destinations réseau)</label>
        <label class="sw"><input type="checkbox" id="ct" ${p.card_test ? "checked" : ""}> Saisir une carte de test (4111…) pour démasquer les skimmers — aucun formulaire n'est soumis</label>
        <label class="f">Sentinelle en page : clients distincts avant alerte<input class="input" type="number" id="gm" value="${p.guard_min || 3}" min="1" max="100"></label>
        <p class="hint" style="margin:0">Le serveur doit pouvoir joindre la page (proxy sortant via HTTPS_PROXY si nécessaire). La première analyse constitue l'inventaire : chaque script devra ensuite être autorisé avec une justification.</p></div>`,
      actions: [
        ...(p.id && SAF.can("admin") ? [{ label: "Supprimer", cls: "danger", run: async () => { await SAF.del(`/api/pages/${p.id}`); SAF.go("#/paiement"); } }] : []),
        { label: "Annuler" },
        { label: "Enregistrer", cls: "pri", run: async (m) => {
          const body = { name: $("#nm", m).value, url: $("#url", m).value, interval_min: +$("#iv", m).value, enabled: $("#en", m).checked, runtime: $("#rt", m).checked, card_test: $("#ct", m).checked, guard_min: +$("#gm", m).value };
          await (p.id ? SAF.put(`/api/pages/${p.id}`, body) : SAF.post("/api/pages", body));
          SAF.toast("Page enregistrée", "Première analyse en cours…", "ok");
          setTimeout(SAF.route, 1500);
        } },
      ],
    });
  }

  function pageDetail(c, d, id) {
    const p = d.pages.find((x) => x.id === id);
    if (!p) throw new Error("Page introuvable");
    const canA = SAF.can("analyst");
    const report = d.report_base + p.report_token;
    const cspHdr = `Content-Security-Policy-Report-Only: script-src 'self' <domaines autorisés>; connect-src 'self'; report-uri ${report}; report-to sentinel\nReporting-Endpoints: sentinel="${report}"`;
    const guardTag = `<script src="${d.guard_base}/guard.js" data-token="${p.report_token}" data-endpoint="${d.guard_base}"></script>`;
    const origins = (p.origins || []).slice().sort((a, b) => (b.status === "pending") - (a.status === "pending") || a.origin.localeCompare(b.origin));
    const SRC_FR = { browser: "navigateur du serveur", guard: "navigateurs clients", "csp-report": "rapport CSP", manuel: "déclarée", scan: "HTML servi" };
    const scripts = p.scripts.slice().sort((a, b) => (a.status === "pending") - (b.status === "pending") || 0).reverse();
    c.innerHTML = `<div class="page"><div class="row mb"><a class="btn ghost sm" href="#/paiement">← Pages de paiement</a>
      <div style="margin-left:auto" class="row">${canA ? `<button class="btn" id="scan">${icon.radar} Analyser maintenant</button>` : ""}${canA && p.runtime ? `<button class="btn" id="rtscan" ${d.browser ? "" : "disabled title=\"Aucun Chromium sur le serveur\""}>${icon.shield} Client synthétique</button>` : ""}${SAF.can("admin") ? `<button class="btn" id="edit">${icon.edit} Paramètres</button>` : ""}</div></div>
      <div class="panel"><div class="bd"><div class="row"><h2 style="margin:0">${esc(p.name)}</h2><span class="chip" style="margin-left:auto">HTML ${SAF.ago(p.last_scan_at)}</span>${p.runtime ? `<span class="chip">navigateur ${p.runtime_at && !p.runtime_at.startsWith("0001") ? SAF.ago(p.runtime_at) : "jamais"}</span>` : ""}${p.guard_at && !p.guard_at.startsWith("0001") ? `<span class="chip"><span class="dot on"></span> sentinelle ${SAF.ago(p.guard_at)}</span>` : ""}</div><div class="path mt">${esc(p.url)}</div>${p.runtime_error ? `<div class="callout bad mt">Analyse navigateur : ${esc(p.runtime_error)}</div>` : ""}</div></div>
      <div class="panel mt"><div class="hd"><h3>Inventaire des scripts (PCI DSS 6.4.3)</h3></div><div class="bd">${SAF.table([
        { h: "Statut", f: (s) => (s.status === "authorized" ? `<span class="st resolved">Autorisé</span>` : s.status === "rejected" ? `<span class="st new">Refusé</span>` : `<span class="st acknowledged">À autoriser</span>`) + (s.present ? "" : `<div class="muted" style="font-size:11px">absent</div>`) },
        { h: "Script", f: (s) => `<div class="path" style="max-width:520px">${esc(s.src || (s.inline ? "Script en ligne" : s.key))}</div><div class="muted" style="font-size:11.5px">${s.source === "csp-report" ? "signalé par un navigateur client (CSP)" : s.source === "guard" ? `vu par la sentinelle chez ${s.sightings || 1} client(s)` : s.source === "browser" ? "exécuté dans le navigateur du serveur" : s.inline ? "contenu intégré à la page" : "externe"} · vu depuis ${SAF.fmtDate(s.first_seen)}</div>${s.runtime ? `<span class="chip" style="color:var(--warn);margin-top:4px">injecté à l'exécution</span>` : ""}` },
        { h: "Intégrité", f: (s) => `${s.sha256 ? `<span class="mono muted" style="font-size:11px">${esc(s.sha256.slice(0, 16))}…</span>` : ""}${s.sri ? `<div>${s.sri_valid === false ? `<span class="chip" style="color:#ff8fa3">SRI invalide</span>` : `<span class="chip" style="color:#86efc5">SRI valide</span>`}</div>` : s.inline ? "" : `<div><span class="chip" style="color:var(--warn)">sans SRI</span></div>`}` },
        { h: "Justification", f: (s) => (s.justification ? `${esc(s.justification)}<div class="muted" style="font-size:11.5px">${esc(s.authorized_by)} · ${SAF.fmtDate(s.authorized_at)}</div>` : `<span class="muted">—</span>`) },
        { h: "", f: (s) => (canA ? `${s.status !== "authorized" ? `<button class="btn sm ok" data-auth="${esc(s.key)}">Autoriser</button>` : ""} ${s.status !== "rejected" ? `<button class="btn sm" data-rej="${esc(s.key)}">${s.status === "authorized" ? "Révoquer" : "Refuser"}</button>` : ""}` : "") },
      ], scripts, { empty: "Aucun script détecté." })}</div></div>
      <div class="panel mt"><div class="hd"><h3>Destinations réseau de la page</h3><div class="sp">${canA ? `<button class="btn sm" id="addo">${icon.plus} Déclarer un prestataire</button>` : ""}</div></div><div class="bd">${SAF.table([
        { h: "Statut", f: (o) => (o.status === "authorized" ? `<span class="st resolved">Autorisée</span>` : o.status === "rejected" ? `<span class="st new">Refusée</span>` : `<span class="st acknowledged">À autoriser</span>`) },
        { h: "Origine", f: (o) => `<span class="mono">${esc(o.origin)}</span><div class="muted" style="font-size:11.5px">${esc(SRC_FR[o.source] || o.source)} · ${(o.types || []).map(esc).join(", ") || "—"} · ${o.sightings || 0} observation(s)</div>` },
        { h: "Note", f: (o) => (o.note ? esc(o.note) : `<span class="muted">—</span>`) },
        { h: "", f: (o) => (canA ? `${o.status !== "authorized" ? `<button class="btn sm ok" data-oa="${esc(o.origin)}">Autoriser</button>` : ""} ${o.status !== "rejected" ? `<button class="btn sm" data-or="${esc(o.origin)}">${o.status === "authorized" ? "Révoquer" : "Refuser"}</button>` : ""}` : "") },
      ], origins, { empty: p.runtime ? "Aucune destination observée pour l'instant." : "Activez l'analyse dans un navigateur réel ou la sentinelle en page pour cartographier les destinations." })}</div></div>
      <div class="grid g2 mt"><div class="panel"><div class="hd"><h3>En-têtes de sécurité observés (PCI DSS 11.6.1)</h3></div><div class="bd">${Object.keys(p.headers || {}).length ? `<dl class="kv" style="grid-template-columns:200px 1fr">${Object.entries(p.headers).map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono" style="font-size:11.5px">${esc(v)}</dd>`).join("")}</dl>` : `<div class="hint">Aucun en-tête de sécurité : la page n'a ni CSP, ni HSTS, ni protection contre l'intégration en cadre. Recommandation forte.</div>`}</div></div>
        <div class="panel"><div class="hd"><h3>Navigateurs des clients</h3><span class="chip" style="margin-left:auto">via ${esc(d.via)}</span></div><div class="bd"><p class="hint" style="margin-top:0">${d.via === "serveur" ? `Aucun collecteur DMZ déclaré : les rapports arrivent directement sur le serveur (chemins <span class="mono">/csp/</span> et <span class="mono">/guard/</span>). Recommandé : déployer <span class="mono">sentinel-fim-collector</span> en DMZ (Paramètres → Intégrations).` : `Les rapports sont reçus par le collecteur en DMZ puis relevés par le serveur : aucun flux entrant d'Internet vers le serveur FIM.`}</p>
          <div class="hint">1. En-tête CSP (commencez en « Report-Only ») :</div><div class="copy">${esc(cspHdr)}<button class="icon-btn" data-copy="${esc(cspHdr)}">${icon.copy}</button></div>
          <div class="hint mt">2. Sentinelle en page, à placer en premier dans &lt;head&gt; (ne lit jamais les valeurs saisies) :</div><div class="copy">${esc(guardTag)}<button class="icon-btn" data-copy="${esc(guardTag)}">${icon.copy}</button></div>
          <div class="hint mt">${p.csp_reports} rapport(s) CSP · alerte sentinelle après ${p.guard_min || 3} client(s) distinct(s) · extensions de navigateur ignorées.</div></div></div></div></div>`;
    $("#scan", c)?.addEventListener("click", async (e) => {
      e.target.disabled = true;
      try { await SAF.post(`/api/pages/${id}/scan`); SAF.toast("Analyse terminée", "", "ok"); SAF.route(); } catch (err) { SAF.err(err); e.target.disabled = false; }
    });
    $("#edit", c)?.addEventListener("click", () => editPage(p));
    $("#rtscan", c)?.addEventListener("click", async (e) => {
      e.target.disabled = true;
      SAF.toast("Client synthétique", "Chargement de la page dans un navigateur réel…", "info");
      try { await SAF.post(`/api/pages/${id}/runtime`); SAF.toast("Analyse navigateur terminée", "", "ok"); SAF.route(); } catch (err) { SAF.err(err); e.target.disabled = false; }
    });
    const decideO = (origin, status) => SAF.modal({
      title: status === "authorized" ? "Autoriser la destination" : "Refuser la destination",
      body: `<div class="form">${origin ? `<div class="path">${esc(origin)}</div>` : `<label class="f">Origine<input class="input mono" id="o" placeholder="https://api.prestataire-paiement.com"></label>`}<label class="f">Justification écrite<textarea class="input" id="j" style="font-family:var(--sans)" placeholder="Prestataire de paiement (tokenisation), contrat PSP-2024-12"></textarea></label></div>`,
      actions: [{ label: "Annuler" }, { label: "Valider", cls: "pri", run: async (m) => { await SAF.post(`/api/pages/${id}/origin`, { origin: origin || $("#o", m).value, status, note: $("#j", m).value }); SAF.route(); } }],
    });
    $$("[data-oa]", c).forEach((b) => b.addEventListener("click", () => decideO(b.dataset.oa, "authorized")));
    $$("[data-or]", c).forEach((b) => b.addEventListener("click", () => decideO(b.dataset.or, "rejected")));
    $("#addo", c)?.addEventListener("click", () => decideO("", "authorized"));
    const decide = (key, status) => SAF.modal({
      title: status === "authorized" ? "Autoriser le script" : "Refuser le script",
      body: `<div class="path mb">${esc(key)}</div><label class="f">Justification écrite (exigée par PCI DSS 6.4.3)<textarea class="input" id="j" style="font-family:var(--sans)" placeholder="Bibliothèque de tokenisation du prestataire de paiement, version 3.2"></textarea></label>`,
      actions: [{ label: "Annuler" }, { label: "Valider", cls: "pri", run: async (m) => { await SAF.post(`/api/pages/${id}/script`, { key, status, justification: $("#j", m).value }); SAF.route(); } }],
    });
    $$("[data-auth]", c).forEach((b) => b.addEventListener("click", () => decide(b.dataset.auth, "authorized")));
    $$("[data-rej]", c).forEach((b) => b.addEventListener("click", () => decide(b.dataset.rej, "rejected")));
  }
})();
