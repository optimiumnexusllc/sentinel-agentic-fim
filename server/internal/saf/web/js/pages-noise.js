/* SENTINEL-AGENTIC-FIM — learned noise reduction, approved by an analyst. © Optimium Nexus LLC. */
"use strict";
(function () {
  const { esc, $, $$, icon } = SAF;
  const ST = { proposed: ["Proposée", "investigating"], approved: ["Approuvée", "resolved"], rejected: ["Rejetée", "false_positive"] };
  const ACT = (a) => SAF.ACT_FR?.[a] || a;

  SAF.pages.bruit = async function (c) {
    let status = "proposed";
    c.innerHTML = `<div class="page"><div class="grid g-kpi mb" id="k"></div><div class="panel"><div class="hd"><h3>Réduction du bruit apprise</h3><div class="sp"><div class="seg" id="sf">
      <button class="on" data-s="proposed">Propositions</button><button data-s="approved">Approuvées</button><button data-s="rejected">Rejetées</button><button data-s="">Toutes</button></div>
      ${SAF.can("analyst") ? `<button class="btn" id="learn">${icon.brain} Apprendre maintenant</button>` : ""}</div></div>
      <div class="bd"><p class="hint" style="margin-top:0" id="hint"></p><div id="list"></div></div></div></div>`;
    const load = async () => {
      const d = await SAF.get(`/api/habits?status=${status}`);
      $("#hint", c).textContent = `La plateforme apprend les changements récurrents et bénins de vos serveurs — même chemin (parties variables masquées), même programme, même action — et vous les propose. Une habitude est proposée à partir de 20 occurrences sur 5 jours, sans incident confirmé, majoritairement autorisée ou close en faux positif, ou concentrée sur quelques heures. Une habitude approuvée abaisse le risque de 20 points, jamais pour un interpréteur, un programme inconnu, la suppression d'un fichier critique, une empreinte malveillante ou un constat de sécurité élevé. Un incident confirmé sur l'une de ses occurrences la retire.`;
      $("#k", c).innerHTML = `<div class="panel kpi"><div class="ic">${icon.brain}</div><div class="lb">Propositions</div><div class="v">${d.counts.proposed || 0}</div></div>
        <div class="panel kpi ok"><div class="ic">${icon.check}</div><div class="lb">Approuvées</div><div class="v">${d.counts.approved || 0}</div></div>
        <div class="panel kpi"><div class="ic">${icon.shield}</div><div class="lb">Événements abaissés</div><div class="v">${SAF.fmtN(d.lowered)}</div></div>`;
      $("#list", c).innerHTML = SAF.table([
        { h: "Habitude", f: (x) => `<b class="mono">${esc(x.path_norm)}</b><div class="muted" style="font-size:12px">${esc(ACT(x.action))} par <span class="mono">${esc(x.process)}</span> · ex. <span class="mono">${esc(x.example)}</span></div>` },
        { h: "Fréquence", f: (x) => `<b>${SAF.fmtN(x.count)}</b> fois · ${x.days} jour(s) · ${x.hosts} hôte(s)${x.regular ? ` <span class="chip">heures fixes</span>` : ""}<div class="spark" style="display:flex;gap:1px;align-items:flex-end;height:18px;margin-top:4px">${x.hours.map((n) => `<i style="display:block;width:5px;height:${Math.max(1, Math.round((18 * n) / Math.max(...x.hours)))}px;background:var(--pri);opacity:.7" title="${n}"></i>`).join("")}</div>` },
        { h: "Bénin", f: (x) => `${Math.round((100 * x.benign) / Math.max(1, x.count))} %<div class="muted" style="font-size:12px">autorisé, supprimé ou faux positif</div>` },
        { h: "Statut", f: (x) => `<span class="st ${ST[x.status][1]}">${ST[x.status][0]}</span>${x.decided_by ? `<div class="muted" style="font-size:12px">${esc(x.decided_by)} · ${SAF.fmtDate(x.decided_at)}</div>` : ""}${x.status === "approved" ? `<div class="muted" style="font-size:12px">${SAF.fmtN(x.matched)} événement(s) abaissé(s)</div>` : ""}` },
        { h: "", f: (x) => (SAF.can("analyst") ? `<div class="row" style="flex-wrap:nowrap">${x.status !== "approved" ? `<button class="btn sm pri" data-d="approve" data-id="${esc(x.id)}">${icon.check} Approuver</button>` : ""}${x.status !== "rejected" ? `<button class="btn sm" data-d="reject" data-id="${esc(x.id)}">Rejeter</button>` : ""}</div>` : "") },
      ], d.habits, { empty: status === "proposed" ? "Aucune proposition pour l'instant : l'apprentissage a lieu toutes les heures sur l'historique en mémoire." : "Aucune habitude.", max: 500 });
      $$("[data-d]", c).forEach((b) => b.addEventListener("click", async () => {
        try { const r = await SAF.post(`/api/habits/${b.dataset.id}/decision`, { decision: b.dataset.d }); SAF.toast(r && r.approval_required ? "Soumis à approbation" : b.dataset.d === "approve" ? "Habitude approuvée" : "Habitude rejetée", r && r.approval_required ? "Un second analyste doit l'approuver." : "", "ok"); } catch (e) { SAF.err(e); }
        load();
      }));
    };
    $$("#sf button", c).forEach((b) => b.addEventListener("click", () => { status = b.dataset.s; $$("#sf button", c).forEach((x) => x.classList.toggle("on", x === b)); load(); }));
    $("#learn", c)?.addEventListener("click", async () => { const r = await SAF.post("/api/habits/learn"); SAF.toast("Apprentissage terminé", `${r.proposed} nouvelle(s) proposition(s)`, "ok"); load(); });
    await load();
  };
})();
