/* SENTINEL-AGENTIC-FIM — agentless network devices (configuration integrity over SSH). © Optimium Nexus LLC. */
"use strict";
(function () {
  const { esc, $, $$, icon } = SAF;
  const VENDOR = { "cisco-ios": "Cisco IOS / IOS-XE", "cisco-nxos": "Cisco NX-OS", "arista-eos": "Arista EOS", junos: "Juniper Junos", fortios: "Fortinet FortiOS", generic: "Générique (commande)" };
  const STATUS = { ok: ["Collecté", "resolved"], error: ["Échec", "new"], hostkey: ["Clé d'hôte changée", "new"], "": ["Jamais collecté", "acknowledged"] };

  SAF.pages.reseau = async function (c) {
    c.innerHTML = `<div class="page"><div class="panel"><div class="hd"><h3>Équipements réseau (sans agent)</h3><div class="sp">
      ${SAF.can("admin") ? `<button class="btn pri" id="add">${icon.plus} Ajouter un équipement</button>` : ""}</div></div>
      <div class="bd"><p class="hint" style="margin-top:0">Routeurs, commutateurs et pare-feux : le serveur lit la configuration en cours par SSH (client OpenSSH du serveur), retire les lignes volatiles (horodatages, compteurs) et traite chaque différence comme un événement d'intégrité, avec la différence de configuration. La clé d'hôte de chaque équipement est épinglée à la première collecte : un changement est signalé comme une interception possible. PCI DSS 1.2.8 et 11.5.2.</p>
      <div id="key" class="mb"></div><div id="list"></div></div></div></div>`;
    let data;
    const load = async () => {
      data = await SAF.get("/api/netdevices");
      $("#key", c).innerHTML = data.public_key ? `<div class="copy"><span class="muted">Clé publique de la plateforme, à autoriser pour le compte de lecture de chaque équipement :</span> <code class="mono" style="font-size:12px;word-break:break-all">${esc(data.public_key)}</code> <button class="icon-btn" data-copy="${esc(data.public_key)}" title="Copier">${icon.copy}</button></div>` : `<div class="hint">${esc(data.key_error || "")}</div>`;
      $("#list", c).innerHTML = SAF.table([
        { h: "Équipement", f: (d) => `<b>${esc(d.name)}</b><div class="muted" style="font-size:12px">${esc(VENDOR[d.vendor] || d.vendor)} · ${esc(d.group)}</div>` },
        { h: "Adresse", f: (d) => `<span class="mono">${esc(d.user)}@${esc(d.host)}:${d.port}</span>${d.password ? ` <span class="chip">mot de passe</span>` : ` <span class="chip">clé</span>`}` },
        { h: "État", f: (d) => { const s = STATUS[d.last_status || ""] || STATUS.error; return `<span class="st ${s[1]}">${s[0]}</span>${d.last_error ? `<div class="muted" style="font-size:12px;max-width:320px">${esc(d.last_error)}</div>` : ""}`; } },
        { h: "Configuration", f: (d) => (d.lines ? `${SAF.fmtN(d.lines)} ligne(s)<div class="muted mono" style="font-size:11px">${esc((d.last_sha256 || "").slice(0, 16))}…</div>` : `<span class="muted">—</span>`) },
        { h: "Clé d'hôte", f: (d) => `<span class="mono" style="font-size:11px">${esc(d.host_key_fp || "—")}</span>` },
        { h: "Dernière collecte", f: (d) => `${SAF.fmtDate(d.last_at)}<div class="muted" style="font-size:12px">toutes les ${d.interval_min} min${d.enabled ? "" : " · suspendue"}</div>` },
        { h: "", f: (d) => `<div class="row" style="flex-wrap:nowrap">${SAF.can("analyst") ? `<button class="btn sm" data-run="${esc(d.id)}">${icon.play} Collecter</button>` : ""}
          <a class="btn sm" href="#/evenements?q=${encodeURIComponent("netcfg://" + d.name)}">${icon.events}</a>
          ${SAF.can("admin") ? `<button class="icon-btn" data-edit="${esc(d.id)}" title="Modifier">${icon.edit}</button>${d.last_status === "hostkey" ? `<button class="btn sm" data-repin="${esc(d.id)}">Réépingler</button>` : ""}<button class="icon-btn" data-del="${esc(d.id)}" title="Supprimer">${icon.trash}</button>` : ""}</div>` },
      ], data.devices, { empty: "Aucun équipement réseau. Ajoutez un routeur, un commutateur ou un pare-feu." });
      $$("[data-run]", c).forEach((b) => b.addEventListener("click", async () => {
        b.disabled = true;
        try { await SAF.post(`/api/netdevices/${b.dataset.run}/collect`); SAF.toast("Configuration collectée", "", "ok"); } catch (e) { SAF.err(e); }
        load();
      }));
      $$("[data-edit]", c).forEach((b) => b.addEventListener("click", () => edit(data.devices.find((d) => d.id === b.dataset.edit))));
      $$("[data-del]", c).forEach((b) => b.addEventListener("click", async () => {
        if (!(await SAF.confirm("Supprimer l'équipement", "Sa configuration ne sera plus surveillée (historique conservé).", "Supprimer"))) return;
        try { const r = await SAF.del(`/api/netdevices/${b.dataset.del}`); if (r && r.approval_required) SAF.toast("Soumis à approbation", "", "ok"); load(); } catch (e) { SAF.err(e); }
      }));
      $$("[data-repin]", c).forEach((b) => b.addEventListener("click", async () => {
        if (!(await SAF.confirm("Réépingler la clé d'hôte", "À faire uniquement si l'équipe réseau confirme le remplacement ou la réinitialisation de l'équipement.", "Réépingler"))) return;
        try { const r = await SAF.post(`/api/netdevices/${b.dataset.repin}/repin`); SAF.toast(r && r.approval_required ? "Soumis à approbation" : "Clé oubliée : la prochaine collecte épingle la nouvelle", "", "ok"); load(); } catch (e) { SAF.err(e); }
      }));
    };
    const edit = (d = {}) => {
      SAF.modal({
        title: d.id ? `Équipement ${d.name}` : "Nouvel équipement réseau", wide: true,
        body: `<div class="form c2"><label class="f">Nom<input class="input" id="nn" value="${esc(d.name || "")}" placeholder="core-sw-01"></label>
          <label class="f">Type<select class="input" id="nv">${Object.entries(VENDOR).map(([k, v]) => `<option value="${k}" ${d.vendor === k ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></label>
          <label class="f">Adresse<input class="input mono" id="nh" value="${esc(d.host || "")}" placeholder="10.0.0.1"></label>
          <label class="f">Port SSH<input class="input" type="number" id="np" value="${d.port || 22}"></label>
          <label class="f">Compte de lecture<input class="input mono" id="nu" value="${esc(d.user || "")}" placeholder="fim-ro"></label>
          <label class="f">Mot de passe (vide : clé de la plateforme)<input class="input" type="password" id="npw" value="${esc(d.password || "")}" autocomplete="new-password"></label>
          <label class="f full" id="ncw">Commande de lecture (équipement générique)<input class="input mono" id="nc" value="${esc(d.command || "")}" placeholder="show running-config"></label>
          <label class="f">Groupe<input class="input" id="ng" value="${esc(d.group || "reseau")}"></label>
          <label class="f">Criticité métier<select class="input" id="ncr">${[4, 3, 2, 1].map((x) => `<option ${(d.criticality || 4) === x ? "selected" : ""}>${x}</option>`).join("")}</select></label>
          <label class="f">Collecte toutes les (minutes)<input class="input" type="number" id="ni" min="5" max="1440" value="${d.interval_min || 60}"></label>
          <label class="sw"><input type="checkbox" id="ne" ${d.id ? (d.enabled ? "checked" : "") : "checked"}> Surveillance active</label></div>`,
        actions: [{ label: "Annuler" }, { label: "Enregistrer", cls: "pri", run: async (m) => {
          const body = { name: $("#nn", m).value, vendor: $("#nv", m).value, host: $("#nh", m).value, port: +$("#np", m).value, user: $("#nu", m).value, password: $("#npw", m).value,
            command: $("#nc", m).value, group: $("#ng", m).value, criticality: +$("#ncr", m).value, interval_min: +$("#ni", m).value, enabled: $("#ne", m).checked };
          const r = d.id ? await SAF.put(`/api/netdevices/${d.id}`, body) : await SAF.post("/api/netdevices", body);
          SAF.toast(r && r.approval_required ? "Soumis à approbation" : "Équipement enregistré", r && r.approval_required ? "Un second administrateur doit l'approuver." : "Première collecte à la prochaine minute, ou « Collecter ».", "ok");
          load();
        } }],
      });
      const sync = () => ($("#ncw").style.display = $("#nv").value === "generic" ? "" : "none");
      $("#nv").addEventListener("change", sync);
      sync();
    };
    $("#add", c)?.addEventListener("click", () => edit());
    await load();
  };
})();
