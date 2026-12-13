/* SENTINEL-AGENTIC-FIM — Git as the desired state of configuration directories. © Optimium Nexus LLC. */
"use strict";
(function () {
  const { esc, $, $$, icon } = SAF;
  const ST = { conform: ["Conforme", "resolved"], drift: ["Dérive", "new"], pending: ["Contrôle en cours", "investigating"], error: ["Échec", "new"] };
  const KIND = { modified: ["modifié", "new"], missing: ["absent de l'hôte", "investigating"], extra: ["hors Git", "acknowledged"] };
  const short = (c) => (c || "").slice(0, 10);

  SAF.pages.git = async function (c) {
    c.innerHTML = `<div class="page"><div class="panel"><div class="hd"><h3>Dérive Git — la configuration attendue est celle du dépôt</h3><div class="sp">
      ${SAF.can("admin") ? `<button class="btn pri" id="add">${icon.plus} Ajouter une source</button>` : ""}</div></div>
      <div class="bd"><p class="hint" style="margin-top:0">Un répertoire d'un dépôt Git (branche revue, fusionnée) décrit le contenu attendu d'un répertoire de vos serveurs. Toute modification identique à la branche est reconnue comme le déploiement d'un commit, avec son auteur ; toute autre est une dérive. Le contrôle de dérive interroge les agents et liste les fichiers modifiés, absents ou hors Git. PCI DSS 1.2.2, 2.2, 6.5.1 et 11.5.2 ; DORA art. 9.</p>
      <div id="key" class="mb"></div><div id="list"></div></div></div></div>`;
    let data;
    const load = async () => {
      data = await SAF.get("/api/gitsources");
      $("#key", c).innerHTML = (!data.git_available ? `<div class="hint" style="color:var(--crit)">Client git absent du serveur : installez le paquet git.</div>` : "") +
        (data.public_key ? `<div class="copy"><span class="muted">Clé de déploiement (lecture seule) pour les dépôts en SSH :</span> <code class="mono" style="font-size:12px;word-break:break-all">${esc(data.public_key)}</code> <button class="icon-btn" data-copy="${esc(data.public_key)}" title="Copier">${icon.copy}</button></div>` : "");
      $("#list", c).innerHTML = SAF.table([
        { h: "Source", f: (s) => `<b>${esc(s.name)}</b><div class="muted mono" style="font-size:11.5px">${esc(s.url)}</div>` },
        { h: "Correspondance", f: (s) => `<span class="mono">${esc(s.branch)}:${esc(s.repo_dir || "/")}</span> → <span class="mono">${esc(s.host_dir)}</span><div class="muted" style="font-size:12px">hôtes : ${esc(s.hosts)}</div>` },
        { h: "Tête de branche", f: (s) => (s.commit ? `<span class="mono">${esc(short(s.commit))}</span> · ${esc(s.commit_author)}<div class="muted trunc" style="font-size:12px;max-width:260px" title="${esc(s.commit_subject)}">${esc(s.commit_subject)}</div>` : s.sync_error ? `<span class="st new">Échec</span><div class="muted" style="font-size:12px;max-width:300px">${esc(s.sync_error)}</div>` : `<span class="muted">jamais synchronisée</span>`) },
        { h: "Fichiers", f: (s) => `<span class="mono">${SAF.fmtN(s.file_count)}</span>` },
        { h: "Hôtes", f: (s) => { const st = { conform: 0, drift: 0, pending: 0, error: 0 }; (s.results || []).forEach((r) => (st[r.status] = (st[r.status] || 0) + 1)); return (s.results || []).length ? Object.entries(st).filter(([, n]) => n).map(([k, n]) => `<span class="st ${ST[k][1]}">${n} ${ST[k][0].toLowerCase()}</span>`).join(" ") : `<span class="muted">—</span>`; } },
        { h: "Synchronisée", f: (s) => `${SAF.fmtDate(s.synced_at)}<div class="muted" style="font-size:12px">toutes les ${s.interval_min} min${s.enabled ? "" : " · suspendue"}</div>` },
        { h: "", f: (s) => `<div class="row" style="flex-wrap:nowrap">${SAF.can("analyst") ? `<button class="btn sm" data-sync="${esc(s.id)}">${icon.play} Synchroniser et contrôler</button>` : ""}
          <button class="btn sm" data-view="${esc(s.id)}">${icon.diff}</button>
          ${SAF.can("admin") ? `<button class="icon-btn" data-edit="${esc(s.id)}" title="Modifier">${icon.edit}</button><button class="icon-btn" data-del="${esc(s.id)}" title="Supprimer">${icon.trash}</button>` : ""}</div>` },
      ], data.sources, { empty: "Aucune source Git. Reliez un répertoire de dépôt (Ansible, Puppet, Terraform, fichiers de configuration) au répertoire correspondant de vos serveurs." });
      $$("[data-sync]", c).forEach((b) => b.addEventListener("click", async () => {
        b.disabled = true;
        try { const r = await SAF.post(`/api/gitsources/${b.dataset.sync}/sync`); SAF.toast("Dépôt synchronisé", `commit ${short(r.commit)} · ${r.file_count} fichier(s) · ${r.hosts_queried} hôte(s) interrogé(s)`, "ok"); } catch (e) { SAF.err(e); }
        load();
      }));
      $$("[data-view]", c).forEach((b) => b.addEventListener("click", () => view(b.dataset.view)));
      $$("[data-edit]", c).forEach((b) => b.addEventListener("click", () => edit(data.sources.find((s) => s.id === b.dataset.edit))));
      $$("[data-del]", c).forEach((b) => b.addEventListener("click", async () => {
        if (!(await SAF.confirm("Supprimer la source Git", "Les événements ne seront plus comparés à ce dépôt (historique conservé).", "Supprimer"))) return;
        try { const r = await SAF.del(`/api/gitsources/${b.dataset.del}`); if (r && r.approval_required) SAF.toast("Soumis à approbation", "", "ok"); load(); } catch (e) { SAF.err(e); }
      }));
    };
    const view = async (id) => {
      const s = await SAF.get(`/api/gitsources/${id}`);
      const hosts = (s.results || []).map((r) => `<div class="panel mt"><div class="hd"><h3>${esc(r.hostname)}</h3><div class="sp"><span class="st ${ST[r.status][1]}">${ST[r.status][0]}</span> <span class="muted">${r.conform} conforme(s) · ${SAF.fmtDate(r.checked_at)}</span></div></div><div class="bd">` +
        (r.error ? `<div class="hint" style="color:var(--crit)">${esc(r.error)}</div>` : "") +
        SAF.table([{ h: "Fichier", f: (d) => `<span class="mono">${esc(d.path)}</span>` }, { h: "Écart", f: (d) => `<span class="st ${KIND[d.kind][1]}">${KIND[d.kind][0]}</span>` },
          { h: "Attendu (Git)", f: (d) => (d.expected ? `<span class="mono muted" style="font-size:11px">${esc(d.expected.slice(0, 12))}…</span><div class="muted" style="font-size:11.5px">${esc(short(d.commit))} · ${esc(d.author || "")}</div>` : "—") },
          { h: "Sur l'hôte", f: (d) => (d.actual ? `<span class="mono muted" style="font-size:11px">${esc(d.actual.slice(0, 12))}…</span>` : "—") },
          { h: "", f: (d) => `<a class="btn sm" href="#/evenements?q=${encodeURIComponent(d.path)}">${icon.events}</a>` }], r.drift || [], { empty: "Aucun écart : l'hôte est conforme à la branche." }) + `</div></div>`).join("");
      const files = Object.entries(s.files || {}).sort(([a], [b]) => a.localeCompare(b)).slice(0, 400);
      SAF.drawer(`Source Git ${esc(s.name)}`, `<div class="hint">Branche <span class="mono">${esc(s.branch)}</span>, commit <span class="mono">${esc(short(s.commit))}</span> de ${esc(s.commit_author || "—")} : ${esc(s.commit_subject || "")}</div>${hosts || `<p class="hint">Aucun contrôle de dérive pour l'instant : « Synchroniser et contrôler ».</p>`}
        <div class="panel mt"><div class="hd"><h3>État attendu</h3><div class="sp"><span class="muted">${Object.keys(s.files || {}).length} fichier(s)</span></div></div><div class="bd">${SAF.table([
          { h: "Fichier sur l'hôte", f: ([p]) => `<span class="mono">${esc(p)}</span>` }, { h: "Dernier commit", f: ([, f]) => `<span class="mono">${esc(short(f.commit))}</span> · ${esc(f.author || "")}<div class="muted trunc" style="font-size:12px;max-width:280px">${esc(f.subject || "")}</div>` },
          { h: "SHA-256", f: ([, f]) => `<span class="mono muted" style="font-size:11px">${esc(f.sha256.slice(0, 16))}…</span>` }], files, { empty: "Dépôt non synchronisé." })}</div></div>`);
    };
    const edit = (s = {}) => {
      SAF.modal({
        title: s.id ? `Source Git ${s.name}` : "Nouvelle source Git", wide: true,
        body: `<div class="form c2"><label class="f">Nom<input class="input" id="gn" value="${esc(s.name || "")}" placeholder="frontal-paiement"></label>
          <label class="f">Branche de référence<input class="input mono" id="gb" value="${esc(s.branch || "main")}"></label>
          <label class="f full">Dépôt (https://, ssh:// ou compte@hôte:chemin)<input class="input mono" id="gu" value="${esc(s.url || "")}" placeholder="https://git.banque.local/infra/frontal.git"></label>
          <label class="f">Répertoire dans le dépôt (vide : racine)<input class="input mono" id="gr" value="${esc(s.repo_dir || "")}" placeholder="roles/nginx/files"></label>
          <label class="f">Répertoire sur les hôtes<input class="input mono" id="gh" value="${esc(s.host_dir || "")}" placeholder="/etc/nginx"></label>
          <label class="f">Hôtes concernés<input class="input mono" id="gt" value="${esc(s.hosts || "")}" placeholder="srv-web-*, group:paiement"></label>
          <label class="f">Jeton d'accès HTTPS (lecture seule, facultatif)<input class="input" type="password" id="gk" value="${s.has_token ? "••••••••" : ""}" autocomplete="new-password"></label>
          <label class="f">Synchronisation toutes les (minutes)<input class="input" type="number" id="gi" min="5" max="1440" value="${s.interval_min || 60}"></label>
          <label class="sw"><input type="checkbox" id="ge" ${s.id ? (s.enabled ? "checked" : "") : "checked"}> Comparaison active</label></div>`,
        actions: [{ label: "Annuler" }, { label: "Enregistrer", cls: "pri", run: async (m) => {
          const body = { name: $("#gn", m).value, branch: $("#gb", m).value, url: $("#gu", m).value, repo_dir: $("#gr", m).value, host_dir: $("#gh", m).value, hosts: $("#gt", m).value,
            token: $("#gk", m).value, interval_min: +$("#gi", m).value, enabled: $("#ge", m).checked };
          const r = s.id ? await SAF.put(`/api/gitsources/${s.id}`, body) : await SAF.post("/api/gitsources", body);
          SAF.toast(r && r.approval_required ? "Soumis à approbation" : "Source enregistrée", r && r.approval_required ? "Un second administrateur doit l'approuver." : "Première synchronisation à la prochaine minute, ou « Synchroniser et contrôler ».", "ok");
          load();
        } }],
      });
    };
    $("#add", c)?.addEventListener("click", () => edit());
    await load();
  };
})();
