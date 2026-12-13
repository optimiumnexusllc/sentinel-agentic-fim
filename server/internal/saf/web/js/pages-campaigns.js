/* SENTINEL-AGENTIC-FIM — change campaigns: identical content across hosts. © Optimium Nexus LLC. */
"use strict";
(function () {
  const { esc, $, $$, icon } = SAF;
  const ST = { propagation: ["Propagation", "new"], spreading: ["Diffusion inexpliquée", "investigating"], mixed: ["Déploiement en partie hors périmètre", "acknowledged"], deployment: ["Déploiement justifié", "resolved"] };

  SAF.pages.campagnes = async function (c) {
    let status = "";
    c.innerHTML = `<div class="page"><div class="grid g-kpi mb" id="k"></div><div class="panel"><div class="hd"><h3>Campagnes de changement</h3><div class="sp"><div class="seg" id="sf">
      <button class="on" data-s="">Toutes</button><button data-s="propagation">Propagations</button><button data-s="spreading">Inexpliquées</button><button data-s="mixed">Hors périmètre</button><button data-s="deployment">Justifiées</button></div></div></div>
      <div class="bd"><p class="hint" style="margin-top:0">Un même contenu (même SHA-256) apparu sur plusieurs hôtes est un déploiement… ou une propagation. Quand au moins un hôte l'explique (changement approuvé, commit Git, paquet, signature, provenance), les autres copies sont le même déploiement fait hors de son périmètre ou de sa fenêtre. Quand rien ne l'explique et qu'il atteint trois hôtes en moins d'une heure, c'est une propagation latérale (MITRE T1570) : le risque est relevé et l'alerte est au moins haute.</p><div id="list"></div></div></div></div>`;
    const load = async () => {
      const all = await SAF.get("/api/campaigns");
      const n = (s) => all.filter((x) => x.status === s).length;
      $("#k", c).innerHTML = `<div class="panel kpi crit"><div class="ic">${icon.alert}</div><div class="lb">Propagations</div><div class="v">${n("propagation")}</div></div>
        <div class="panel kpi"><div class="ic">${icon.radar}</div><div class="lb">Diffusions inexpliquées</div><div class="v">${n("spreading")}</div></div>
        <div class="panel kpi"><div class="ic">${icon.change}</div><div class="lb">Hors périmètre</div><div class="v">${n("mixed")}</div></div>
        <div class="panel kpi ok"><div class="ic">${icon.check}</div><div class="lb">Déploiements justifiés</div><div class="v">${n("deployment")}</div></div>`;
      const rows = status ? all.filter((x) => x.status === status) : all;
      $("#list", c).innerHTML = SAF.table([
        { h: "Contenu", f: (x) => `<b class="mono">${esc(x.name)}</b><div class="muted mono" style="font-size:11px">${esc(x.sha256.slice(0, 24))}…</div>` },
        { h: "Statut", f: (x) => `<span class="st ${ST[x.status][1]}">${ST[x.status][0]}</span>` },
        { h: "Hôtes", f: (x) => `<b>${x.hosts}</b> <span class="muted">(${x.explained} justifié(s) · ${x.unexplained} sans justification)</span><div class="muted" style="font-size:12px">${esc(x.groups.join(", "))}</div>` },
        { h: "Chemins", f: (x) => `<div class="mono trunc" style="max-width:320px;font-size:12px" title="${esc(x.paths.join("\n"))}">${esc(x.paths.join(", "))}</div>` },
        { h: "Période", f: (x) => `${SAF.fmtDate(x.first_at)}<div class="muted" style="font-size:12px">→ ${SAF.fmtDate(x.last_at)}</div>` },
        { h: "", f: (x) => `<button class="btn sm" data-view="${esc(x.id)}">${icon.hosts}</button> <a class="btn sm" href="#/evenements?q=${encodeURIComponent(x.sha256)}">${icon.events}</a>` },
      ], rows, { empty: "Aucun contenu identique sur plusieurs hôtes pour l'instant.", max: 500 });
      $$("[data-view]", c).forEach((b) => b.addEventListener("click", async () => {
        const d = await SAF.get(`/api/campaigns/${b.dataset.view}`);
        const hosts = Object.values(d.hosts).sort((p, q) => p.at.localeCompare(q.at));
        SAF.drawer(`Campagne ${esc(d.name)}`, `<div class="row mb"><span class="st ${ST[d.status][1]}">${ST[d.status][0]}</span><span class="mono muted" style="font-size:11.5px">${esc(d.sha256)}</span></div>` +
          SAF.table([{ h: "Hôte", f: (h) => `<b>${esc(h.hostname)}</b><div class="muted" style="font-size:12px">${esc(h.group)}</div>` },
            { h: "Chemin", f: (h) => `<span class="mono" style="font-size:12px">${esc(h.path)}</span>` },
            { h: "Programme", f: (h) => `<span class="mono" style="font-size:12px">${esc(h.process || "—")}</span>` },
            { h: "Justification", f: (h) => (h.why ? `<span class="st resolved">${esc(h.why)}</span>` : `<span class="st new">aucune</span>`) },
            { h: "Date", f: (h) => SAF.fmtDate(h.at, true) }], hosts));
      }));
    };
    $$("#sf button", c).forEach((b) => b.addEventListener("click", () => { status = b.dataset.s; $$("#sf button", c).forEach((x) => x.classList.toggle("on", x === b)); load(); }));
    await load();
  };
})();
