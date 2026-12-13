/* SENTINEL-AGENTIC-FIM — configuration assessment (CIS-style hardening): score, drift, exceptions, reports. © Optimium Nexus LLC. */
"use strict";
(function () {
  const { esc, $, $$, icon } = SAF;
  const ST = { pass: ["Conforme", "resolved"], fail: ["Non conforme", "new"], na: ["Non applicable", "false_positive"], error: ["Erreur", "investigating"], exception: ["Exception", "acknowledged"] };
  const stBadge = (s) => `<span class="st ${(ST[s] || ST.error)[1]}">${(ST[s] || [s])[0]}</span>`;
  const SEV = { high: "Haute", medium: "Moyenne", low: "Faible" };
  const sevBadge = (s) => `<span class="sev ${s}">${SEV[s] || s}</span>`;
  const scoreCol = (v) => (v >= 80 ? "var(--ok)" : v >= 60 ? "var(--pri)" : v >= 40 ? "var(--warn)" : "var(--crit)");
  const bar = (v) => `<div style="display:flex;align-items:center;gap:8px;min-width:120px"><div style="flex:1;height:6px;border-radius:3px;background:rgba(255,255,255,.08)"><div style="width:${v}%;height:100%;border-radius:3px;background:${scoreCol(v)}"></div></div><b style="color:${scoreCol(v)};min-width:38px;text-align:right">${v} %</b></div>`;

  SAF.pages.durcissement = async function (c) {
    let bench = "", group = "", tab = "hosts", q = "";
    c.innerHTML = `<div class="page"><div class="grid g-kpi mb" id="k"></div>
      <div class="panel"><div class="hd"><h3>Conformité de configuration</h3><div class="sp">
        <div class="seg" id="bf"><button class="on" data-v="">Tous</button><button data-v="cis-linux">${icon.linux} Linux</button><button data-v="cis-windows">${icon.windows} Windows</button></div>
        <div class="seg" id="tb"><button class="on" data-t="hosts">Hôtes</button><button data-t="checks">Contrôles</button><button data-t="exceptions">Exceptions</button></div>
        <input aria-label="Filtrer les contrôles" class="input" id="q" placeholder="Hôte, contrôle…" style="width:180px">
        ${SAF.can("analyst") ? `<button class="btn" id="run" title="Demander une évaluation immédiate à tous les agents">${icon.play} Évaluer maintenant</button>` : ""}
        <button class="btn" id="csv">${icon.download} CSV</button><button class="btn pri" id="rep">${icon.file} Rapport</button></div></div>
        <div class="bd"><p class="hint" style="margin-top:0" id="intro"></p><div id="list"></div></div></div></div>`;
    let data;
    const load = async () => {
      data = await SAF.get(`/api/scm?benchmark=${bench}&group=${encodeURIComponent(group)}`);
      const t = data.total;
      $("#k", c).innerHTML = `<div class="panel kpi ${t.score >= 80 ? "ok" : t.score >= 60 ? "" : "crit"}"><div class="ic">${icon.shield}</div><div class="lb">Score moyen</div><div class="v">${data.hosts.length ? t.score + " %" : "—"}</div><div class="sub">${data.hosts.length} hôte(s) évalué(s)${data.pending ? ` · ${data.pending} en attente` : ""}</div></div>
        <div class="panel kpi crit"><div class="ic">${icon.alert}</div><div class="lb">Non conformes</div><div class="v">${SAF.fmtN(t.fail)}</div><div class="sub">dont ${t.fail_high} de sévérité haute</div></div>
        <div class="panel kpi ok"><div class="ic">${icon.check}</div><div class="lb">Conformes</div><div class="v">${SAF.fmtN(t.pass)}</div></div>
        <div class="panel kpi"><div class="ic">${icon.inbox}</div><div class="lb">Exceptions actives</div><div class="v">${(data.exceptions || []).filter((x) => new Date(x.until) > new Date()).length}</div><div class="sub">${t.excepted} constat(s) couverts</div></div>`;
      $("#intro", c).innerHTML = data.benchmarks.filter((b) => !bench || b.id === bench).map((b) => `<b>${esc(b.title)}</b> — ${b.checks} contrôles, version ${esc(b.version)}. ${esc(b.description)}`).join("<br>") +
        `<br>L'agent évalue en lecture seule toutes les 12 h (réglable par groupe dans la politique d'agent) et à chaque nouvelle version du référentiel. Une régression (contrôle conforme devenu non conforme) crée une alerte « Dérive de configuration ».`;
      render();
    };
    const match = (s) => !q || s.toLowerCase().includes(q.toLowerCase());
    const render = () => {
      const el = $("#list", c);
      if (tab === "hosts") {
        const rows = data.hosts.filter((h) => match(h.hostname + " " + h.group));
        el.innerHTML = SAF.table([
          { h: "Hôte", f: (h) => `<b>${esc(h.hostname)}</b><div class="muted" style="font-size:12px">${esc(h.group)} · ${h.platform === "windows" ? icon.windows : icon.linux}</div>` },
          { h: "Score", w: "220px", f: (h) => bar(h.score) },
          { h: "Tendance", f: (h) => (h.trend && h.trend.length > 1 ? SAF.spark(h.trend, scoreCol(h.score)) : `<span class="muted">—</span>`) },
          { h: "Non conformes", f: (h) => (h.fail ? `<b style="color:var(--crit-tx)">${h.fail}</b>${h.fail_high ? ` <span class="sev high">${h.fail_high} haute(s)</span>` : ""}` : `<span class="muted">0</span>`) },
          { h: "Exceptions", f: (h) => h.excepted || `<span class="muted">0</span>` },
          { h: "Évalué", f: (h) => `${SAF.fmtDate(h.at)}${h.stale ? ` <span class="chip" style="color:var(--warn-tx)" title="Plus de 72 h sans évaluation">ancien</span>` : ""}` },
        ], rows, { click: true, empty: data.pending ? "Évaluation en cours : les premiers résultats arrivent quelques minutes après l'enrôlement des agents natifs." : "Aucun agent natif évalué." });
        SAF.bindRows(el, rows, (h) => showHost(h.host_id));
      } else if (tab === "checks") {
        const rows = data.checks.filter((x) => match(x.id + " " + x.title + " " + x.section)).sort((a, b) => b.fail - a.fail || (a.severity === "high" ? -1 : 0));
        el.innerHTML = SAF.table([
          { h: "Contrôle", f: (x) => `<b>${esc(x.title)}</b><div class="muted mono" style="font-size:11.5px">${esc(x.id)} · CIS ${esc(x.ref)} · ${esc(x.section)}</div>` },
          { h: "Sévérité", f: (x) => sevBadge(x.severity) },
          { h: "Non conformes", f: (x) => (x.fail ? `<b style="color:var(--crit-tx)">${x.fail}</b>` : `<span class="muted">0</span>`) },
          { h: "Conformes", f: (x) => x.pass },
          { h: "Exceptions", f: (x) => x.excepted || `<span class="muted">0</span>` },
          { h: "N/A", f: (x) => `<span class="muted">${x.na + x.errors}</span>` },
        ], rows, { click: true, max: 900 });
        SAF.bindRows(el, rows, (x) => showCheck(x.id));
      } else {
        const rows = (data.exceptions || []).filter((x) => match(x.check + " " + x.scope + " " + x.reason));
        el.innerHTML = (SAF.can("admin") ? `<div class="row mb"><button class="btn pri" id="addx">${icon.plus} Nouvelle exception</button><span class="hint">Acceptation de risque justifiée et datée ; soumise au principe des quatre yeux lorsqu'il est actif.</span></div>` : "") +
          SAF.table([
            { h: "Contrôle", f: (x) => `<span class="mono">${esc(x.check)}</span>` },
            { h: "Portée", f: (x) => `<span class="chip">${esc(x.scope)}</span>` },
            { h: "Justification", f: (x) => esc(x.reason) },
            { h: "Jusqu'au", f: (x) => `${SAF.fmtDate(x.until)}${new Date(x.until) < new Date() ? ` <span class="chip" style="color:var(--warn-tx)">expirée</span>` : ""}` },
            { h: "Par", f: (x) => `${esc(x.by)}${x.approved_by ? `<div class="muted" style="font-size:12px">approuvée par ${esc(x.approved_by)}</div>` : ""}` },
            { h: "", f: (x) => (SAF.can("admin") ? `<button class="icon-btn" data-del="${esc(x.id)}" title="Retirer">${icon.trash}</button>` : "") },
          ], rows, { empty: "Aucune exception : chaque écart est compté comme non conforme." });
        $("#addx", c)?.addEventListener("click", () => addException());
        $$("[data-del]", c).forEach((b) => b.addEventListener("click", async () => {
          if (!(await SAF.confirm("Retirer l'exception", "Les constats concernés redeviennent non conformes.", "Retirer"))) return;
          try { await SAF.del(`/api/scm/exceptions/${b.dataset.del}`); load(); } catch (e) { SAF.err(e); }
        }));
      }
    };

    const addException = (check = "", scope = "") => {
      const opts = data.checks.map((x) => `<option value="${esc(x.id)}" ${x.id === check ? "selected" : ""}>${esc(x.id)} — ${esc(x.title)}</option>`).join("");
      const until = new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10);
      SAF.modal({
        title: "Exception de conformité", wide: true,
        body: `<div class="form c2"><label class="f full">Contrôle<select class="input" id="xc">${opts}</select></label>
          <label class="f">Portée<input class="input" id="xs" value="${esc(scope || "group:")}" placeholder="host:srv-db-*, group:production ou *"></label>
          <label class="f">Jusqu'au (12 mois au plus)<input class="input" type="date" id="xu" value="${until}"></label>
          <label class="f full">Justification (risque accepté, mesure compensatoire, référence)<textarea class="input" id="xr" style="min-height:90px"></textarea></label></div>`,
        actions: [{ label: "Annuler" }, { label: "Enregistrer", cls: "pri", run: async (m) => {
          const r = await SAF.post("/api/scm/exceptions", { check: $("#xc", m).value, scope: $("#xs", m).value.trim(), reason: $("#xr", m).value, until: new Date($("#xu", m).value + "T23:59:59").toISOString() });
          SAF.toast(r.approval_required ? "Exception soumise à approbation" : "Exception enregistrée", r.approval_required ? "Un second administrateur doit l'approuver." : "", "ok");
          tab = "exceptions"; $$("#tb button", c).forEach((x) => x.classList.toggle("on", x.dataset.t === tab));
          load();
        } }],
      });
    };

    const showHost = async (id) => {
      let d;
      try { d = await SAF.get(`/api/scm/hosts/${encodeURIComponent(id)}`); } catch (e) { return SAF.err(e); }
      const a = d.assessment, s = d.score;
      let f = "fail";
      const dr = SAF.drawer(`${icon.shield.replace("<svg", '<svg width="18" height="18" style="vertical-align:-3px"')} ${esc(a.hostname)} · ${esc(d.benchmark.title)}`, `
        <div class="row mb" style="align-items:center;gap:18px">${SAF.gauge(s.score, "score", 130)}<div>
          <div><b style="color:var(--crit-tx)">${s.fail}</b> non conforme(s) · <b>${s.pass}</b> conforme(s) · ${s.excepted} exception(s) · ${s.na} non applicable(s)${s.errors ? ` · ${s.errors} erreur(s)` : ""}</div>
          <div class="muted">Évalué ${SAF.fmtDate(a.at, true)} en ${a.ms} ms · ${a.runs} évaluation(s)${d.outdated ? ` · <span style="color:var(--warn-tx)">nouvelle version du référentiel en attente</span>` : ""}</div>
          <div class="mt">${(a.history || []).length > 1 ? SAF.spark(a.history.map((p) => p.score), scoreCol(s.score)) : ""}</div></div></div>
        <div class="tabs" id="hf"><button class="on" data-f="fail">Non conformes</button><button data-f="exception">Exceptions</button><button data-f="pass">Conformes</button><button data-f="na">Non applicables</button><button data-f="drift">Dérives (${(a.drift || []).length})</button></div>
        <div id="hb" class="mt"></div>`);
      const show = () => {
        $$("#hf button", dr).forEach((b) => b.classList.toggle("on", b.dataset.f === f));
        if (f === "drift") {
          $("#hb", dr).innerHTML = SAF.table([{ h: "Date", f: (x) => `<span class="mono">${SAF.fmtDate(x.at, true)}</span>` }, { h: "Contrôle", f: (x) => `<span class="mono">${esc(x.check)}</span>` }, { h: "Changement", f: (x) => `${stBadge(x.from)} → ${stBadge(x.to)}` }], (a.drift || []).slice().reverse(), { empty: "Aucune dérive depuis la première évaluation." });
          return;
        }
        const items = d.items.filter((x) => (f === "na" ? x.effective === "na" || x.effective === "error" : x.effective === f));
        $("#hb", dr).innerHTML = items.length ? items.map((x) => `<div class="panel mb" style="padding:12px 14px"><div class="row">${sevBadge(x.severity)}<b style="margin-left:6px">${esc(x.title)}</b><span class="muted mono" style="margin-left:auto;font-size:11.5px">${esc(x.id)} · CIS ${esc(x.ref)}</span></div>
          <div class="mono mt" style="font-size:12px;word-break:break-all">${esc(x.evidence || "")}</div>
          ${x.effective === "fail" ? `<div class="hint mt">${esc(x.rationale)}</div><div class="mt"><span class="muted">Remédiation :</span> <code class="mono" style="font-size:12px">${esc(x.remediation)}</code></div>
            ${SAF.can("admin") ? `<div class="mt"><button class="btn sm" data-x="${esc(x.id)}">Accepter le risque…</button></div>` : ""}` : ""}
          ${x.exception ? `<div class="hint mt">Exception : ${esc(x.exception.reason)} (jusqu'au ${SAF.fmtDate(x.exception.until)}, ${esc(x.exception.by)})</div>` : ""}
          <div class="muted mt" style="font-size:12px">Statut inchangé depuis ${SAF.fmtDate(x.since, true)} · ${(x.frameworks || []).join(" · ")}</div></div>`).join("") : `<div class="empty">${icon.check}<div>Aucun contrôle dans cette catégorie.</div></div>`;
        $$("[data-x]", dr).forEach((b) => b.addEventListener("click", () => addException(b.dataset.x, "host:" + a.hostname)));
      };
      $$("#hf button", dr).forEach((b) => b.addEventListener("click", () => { f = b.dataset.f; show(); }));
      show();
    };

    const showCheck = async (id) => {
      let d;
      try { d = await SAF.get(`/api/scm/checks/${encodeURIComponent(id)}`); } catch (e) { return SAF.err(e); }
      const x = d.check;
      SAF.drawer(`${esc(x.id)} · ${esc(x.title)}`, `
        <div class="row mb">${sevBadge(x.severity)}<span class="chip">CIS ${esc(x.ref)}</span><span class="chip">${esc(x.section)}</span>${(x.frameworks || []).map((f) => `<span class="chip">${esc(f)}</span>`).join("")}</div>
        <p>${esc(x.rationale)}</p><div class="mb"><span class="muted">Remédiation :</span> <code class="mono" style="font-size:12px">${esc(x.remediation)}</code></div>
        <div class="muted mono mb" style="font-size:11.5px">Test : ${esc(x.test.kind)} ${esc(x.test.path || "")} ${esc(x.test.name || "")} ${esc(x.test.op || "")} ${esc(x.test.value || x.test.pattern || "")}</div>
        ${SAF.table([{ h: "Hôte", f: (r) => `<b>${esc(r.hostname)}</b><div class="muted" style="font-size:12px">${esc(r.group)}</div>` }, { h: "Statut", f: (r) => stBadge(r.status) }, { h: "Constat", f: (r) => `<span class="mono" style="font-size:12px;word-break:break-all">${esc(r.evidence || "")}</span>${r.exception ? `<div class="hint">${esc(r.exception)}</div>` : ""}` }, { h: "Depuis", f: (r) => SAF.fmtDate(r.since) }], d.hosts, { empty: "Aucun hôte évalué pour ce contrôle." })}`);
    };

    $$("#bf button", c).forEach((b) => b.addEventListener("click", () => { bench = b.dataset.v; $$("#bf button", c).forEach((x) => x.classList.toggle("on", x === b)); load(); }));
    $$("#tb button", c).forEach((b) => b.addEventListener("click", () => { tab = b.dataset.t; $$("#tb button", c).forEach((x) => x.classList.toggle("on", x === b)); render(); }));
    $("#q", c).addEventListener("input", SAF.debounce((e) => { q = e.target.value; render(); }));
    $("#rep", c).addEventListener("click", () => window.open(`/api/scm/report?benchmark=${bench}&group=${encodeURIComponent(group)}`, "_blank", "noopener"));
    $("#csv", c).addEventListener("click", () => window.open(`/api/scm/report?format=csv&benchmark=${bench}&group=${encodeURIComponent(group)}`, "_blank", "noopener"));
    $("#run", c)?.addEventListener("click", async () => {
      try {
        const hosts = ((await SAF.get("/api/agents")) || []).filter((h) => !group || h.group === group).map((h) => h.id);
        if (!hosts.length) return SAF.toast("Aucun agent natif", "", "");
        const r = await SAF.post("/api/agents/command", { kind: "assess", hosts });
        SAF.toast("Évaluation demandée", `${r.queued ?? ""} agent(s) : résultats sous une minute`, "ok");
        setTimeout(load, 45000);
      } catch (e) { SAF.err(e); }
    });
    SAF.on((m) => { if (m.type === "scm") { clearTimeout(SAF._scm); SAF._scm = setTimeout(load, 1500); } });
    await load();
  };
})();
