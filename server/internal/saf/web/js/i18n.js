/* SENTINEL-AGENTIC-FIM — console languages (French, English).
 * The console is written in French; in English, every text shown (text nodes,
 * placeholder, title, aria-label) is translated as it is inserted, from the
 * dictionary built by tools/i18n/build.py: exact text, then dynamic patterns,
 * then segments (« · », « — ») and known fragments. Data (paths, hosts,
 * monospace values, editable fields) is never translated.
 * © Optimium Nexus LLC. */
"use strict";
(function () {
  const KEY = "saf.lang";
  const D = window.SAF_I18N_EN || {};
  const norm = (s) => s.replace(/\s+/g, " ").trim();

  function chosen() {
    const q = new URLSearchParams(location.search).get("lang");
    if (q === "fr" || q === "en") {
      try { localStorage.setItem(KEY, q); } catch (e) { /* private mode */ }
      return q;
    }
    try { const v = localStorage.getItem(KEY); if (v === "fr" || v === "en") return v; } catch (e) { /* private mode */ }
    return (navigator.language || "fr").toLowerCase().startsWith("fr") ? "fr" : "en";
  }
  SAF.lang = chosen();
  SAF.setLang = (l) => {
    try { localStorage.setItem(KEY, l); } catch (e) { /* private mode */ }
    location.reload();
  };

  // dynamic texts (numbers, durations)
  const P = [
    [/^il y a (\d+) s$/, "$1 s ago"], [/^il y a (\d+) min$/, "$1 min ago"], [/^il y a (\d+) h$/, "$1 h ago"], [/^il y a (\d+) j$/, "$1 d ago"],
    [/^jamais$/, "never"], [/^(\d+) j$/, "$1 d"],
    [/^(\d+) hôte\(s\) évalué\(s\)$/, "$1 host(s) assessed"], [/^(\d+) en attente$/, "$1 pending"], [/^dont (\d+) de sévérité haute$/, "of which $1 high severity"],
    [/^(\d+) constat\(s\) couverts$/, "$1 finding(s) covered"], [/^(\d+) haute\(s\)$/, "$1 high"], [/^(\d+) contrôles, version (\w+)\.?$/, "$1 checks, version $2."],
    [/^(\d+) événement\(s\)$/, "$1 event(s)"], [/^(\d+) alerte\(s\)$/, "$1 alert(s)"], [/^(\d+) fichier\(s\)$/, "$1 file(s)"], [/^(\d+) agent\(s\)$/, "$1 agent(s)"],
    [/^(\d+) sélectionnée\(s\)$/, "$1 selected"], [/^(\d+) écart\(s\)$/, "$1 deviation(s)"], [/^(\d+) ligne\(s\)$/, "$1 line(s)"], [/^(\d+) sceau\(x\)$/, "$1 seal(s)"], [/^(\d+) conforme\(s\)$/, "$1 compliant"], [/^(\d+) conforme$/, "$1 compliant"], [/^(\d+) dérive$/, "$1 drift"], [/^(\d+) contrôle en cours$/, "$1 check in progress"], [/^(\d+) sceau\(x\) horodaté\(s\)$/, "$1 seal(s) time-stamped"],
    [/^Page (\d+) sur (\d+)$/, "Page $1 of $2"], [/^(\d+) sur (\d+)$/, "$1 of $2"],
    [/^(\d+) critique\(s\)$/, "$1 critical"], [/^(\d+) couvertes par un changement$/, "$1 covered by a change"], [/^Couverture (\d+) ?%$/, "Coverage $1%"],
    [/^Criticité du chemin (\d)\/4 \((.+)\)$/, (m, a, b) => `Path criticality ${a}/4 (${tr(b) ?? b})`],
    [/^Règle « (.+) » \(([+-]\d+)\)$/, (m, a, b) => `Rule "${tr(a) ?? a}" (${b})`], [/^Supprimé par la règle « (.+) »$/, (m, a) => `Suppressed by the rule "${tr(a) ?? a}"`],
    [/^Modification non autorisée — (.+)$/, (m, a) => `Unauthorised change — ${tr(a) ?? a}`], [/^(Création|Suppression|Déplacement) non autorisée? — (.+)$/, (m, k, a) => `Unauthorised ${{ Création: "creation", Suppression: "deletion", Déplacement: "move" }[k]} — ${tr(a) ?? a}`],
    [/^Couvert par le changement (.+)$/, "Covered by change $1"], [/^Régularisé (?:a posteriori )?par (?:le changement )?(.+)$/, "Regularised by change $1"],
    [/^Processus interpréteur\/réseau : (.+)$/, "Interpreter/network process: $1"], [/^Base de données — (.+)$/, (m, a) => `Database — ${tr(a) ?? a}`],
    [/^(.+) · done$/, (m, a) => `${tr(a) ?? a} · done`], [/^(.+) : (\d+) line\(s\) collectée\(s\)$/, (m, a, n) => `${tr(a) ?? a}: ${n} line(s) collected`],
    [/^(\d+) ligne\(s\) collectée\(s\)$/, "$1 line(s) collected"], [/^\+ (\d+) clés$/, "+ $1 keys"], [/^(.+) par enrôlement$/, "$1 by enrolment"],
    [/^Dérive de configuration : (.+)$/, (m, a) => `Configuration drift: ${tr(a) ?? a}`],
    [/^Produit par (.+)$/, "Produced by $1"], [/^SLA respecté : (.+)$/, "SLA met: $1"], [/^Résolution (.+)$/, "Resolution $1"],
    [/^capteur temps réel v(.+)$/, "real-time sensor v$1"], [/^signature Ed25519 valide \(clé (\w+)\)$/, "valid Ed25519 signature (key $1)"],
    [/^Fichier présent — SHA-256 (\S+), taille (\d+) o, (?:propriétaire|owner) uid (\d+), mode (\d+)$/, "File present — SHA-256 $1, size $2 B, owner uid $3, mode $4"],
    // expert-system summary (one sentence at a time)
    [/^((?:\d+ [a-zéèû' ]+(?:, )?)+) sur « ([^»]+) » de l'hôte (\S+) \(([^)]+)\), (le|entre le) ([^.,]+?)( et le ([^.,]+?))?(, hors des heures ouvrées)?\.$/,
      (m, verbs, path, host, grp, w, d1, _x, d2, off) => `${verbs.split(", ").map(verbEN).join(", ")} on "${path}" of host ${host} (${grp === "sans groupe" ? "no group" : grp}), ${d2 ? `between ${d1} and ${d2}` : `on ${d1.replace(" à ", " at ")}`}${off ? ", outside business hours" : ""}.`],
    [/^Auteur identifié : ([^()]+?)(?: \(compte ([^)]+)\))?\.$/, (m, p, u) => `Author identified: ${p}${u ? ` (account ${u})` : ""}.`],
    [/^Aucun ticket de changement approuvé ne couvre ces opérations\.$/, "No approved change ticket covers these operations."],
    [/^(\d+) événements regroupés\.$/, "$1 events grouped."], [/^Preuve : (.+)\.$/, "Evidence: $1."],
    [/^Les lignes ajoutées contiennent : (.+)\.$/, "The added lines contain: $1."],
    [/^L'écriture a été bloquée par le capteur noyau : la tentative a échoué\.$/, "The write was blocked by the kernel sensor: the attempt failed."],
    [/^L'auteur n'est pas attribué : activez le capteur temps réel \(eBPF\) ou l'audit noyau sur cet hôte pour identifier le processus\.$/, "The author is not attributed: enable the real-time sensor (eBPF) or the kernel audit on this host to identify the process."],
    [/^Le contenu servi aux navigateurs des clients a changé : la page de paiement est un vecteur privilégié d'e-skimming\.$/, "The content served to customers' browsers changed: the payment page is a favoured e-skimming vector."],
  ];
  const VERB = { "création": "creation", "créations": "creations", "modification": "modification", "modifications": "modifications", "suppression": "deletion", "suppressions": "deletions",
    "changement d'attributs": "attribute change", "changements d'attributs": "attribute changes", "déplacement": "move", "déplacements": "moves", "lecture": "read", "lectures": "reads", "troncature": "truncation", "troncatures": "truncations" };
  function verbEN(v) { const m = v.match(/^(\d+) (.+)$/); return m ? `${m[1]} ${VERB[m[2]] || m[2]}` : v; }
  // fragments: longest first, at word boundaries
  const FR = Object.keys(D).filter((k) => k.length >= 8 && D[k] !== k).sort((a, b) => b.length - a.length);
  const cache = new Map();
  const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

  function tr(text) {
    if (typeof text !== "string") return null;
    const k = norm(text);
    if (!k || !/[A-Za-zÀ-ÿ]/.test(k)) return null;
    if (cache.has(k)) return cache.get(k);
    let r = D[k];
    if (r === undefined) for (const [re, rep] of P) if (re.test(k)) { r = k.replace(re, rep); break; }
    if (r === undefined && /[.!?] +[A-ZÀ-Ý0-9]/.test(k)) {
      const sents = k.split(/(?<=[.!?])\s+(?=[A-ZÀ-Ý0-9«"])/);
      if (sents.length > 1) {
        const tt = sents.map((x) => tr(x.trim()));
        if (tt.every((x) => x != null)) r = tt.join(" ");
      }
    }
    if (r === undefined && /( · | — |\s:\s)/.test(k)) {
      const parts = k.split(/( · | — |\s:\s)/);
      let any = false;
      r = parts.map((p) => { if (/^( · | — |\s:\s)$/.test(p)) return p; const t = tr(p); if (t != null) any = true; return t != null ? t : p; }).join("");
      if (!any) r = undefined;
    }
    if (r === undefined && /[À-ÿ]|\b(le|la|les|de|des|du|un|une|et|est)\b/i.test(k)) {
      let s = k, hit = false;
      for (const f of FR) {
        if (s.length < f.length || s.indexOf(f) < 0) continue;
        s = s.replace(new RegExp("(^|[\\s«(“'])" + reEsc(f) + "(?=$|[\\s».,;:!?)”'])", "g"), (m, pre) => { hit = true; return pre + D[f]; });
      }
      if (hit && !/[À-ÿ]|\b(le|la|les|des|du|une|est|dans|pour|sur|par|aux|depuis|sont|vers|mais|avec)\b/i.test(s.replace(/[A-Za-z]+:\/\/\S+|\/[\w./-]+/g, ""))) r = s;
    }
    const out = r === undefined ? null : r;
    if (cache.size > 20000) cache.clear();
    cache.set(k, out);
    if (out == null && SAF.i18nDebug) (SAF.i18nMissing = SAF.i18nMissing || new Set()).add(k);
    return out;
  }
  SAF.t = (fr) => (SAF.lang === "en" ? tr(fr) ?? fr : fr);

  if (SAF.lang !== "en") return;
  document.documentElement.lang = "en";

  const SKIP = "script,style,textarea,pre,code,.mono,.path,.code,[data-noi18n],[contenteditable]";
  function textNode(n) {
    const p = n.parentElement;
    if (!p || p.closest(SKIP)) return;
    const v = n.nodeValue;
    const t = tr(v);
    if (t != null && t !== norm(v)) {
      const lead = v.match(/^\s*/)[0], trail = v.match(/\s*$/)[0];
      n.nodeValue = lead + t + trail;
    }
  }
  const ATTRS = ["placeholder", "title", "aria-label"];
  function element(el) {
    if (el.closest && el.closest("[data-noi18n]")) return;
    for (const a of ATTRS) {
      const v = el.getAttribute && el.getAttribute(a);
      if (v) { const t = tr(v); if (t != null && t !== v) el.setAttribute(a, t); }
    }
    if (el.tagName === "INPUT" && (el.type === "button" || el.type === "submit") && el.value) { const t = tr(el.value); if (t) el.value = t; }
  }
  function walk(root) {
    if (root.nodeType === 3) return textNode(root);
    if (root.nodeType !== 1 || root.closest?.("script,style")) return;
    element(root);
    const it = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    for (let n = it.nextNode(); n; n = it.nextNode()) (n.nodeType === 3 ? textNode(n) : element(n));
  }
  let busy = false;
  const mo = new MutationObserver((list) => {
    if (busy) return;
    busy = true;
    try {
      for (const m of list) {
        if (m.type === "childList") m.addedNodes.forEach(walk);
        else if (m.type === "characterData") textNode(m.target);
        else if (m.type === "attributes") element(m.target);
      }
    } finally { busy = false; }
  });
  const start = () => {
    walk(document.body);
    mo.observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  };
  if (document.body) start(); else document.addEventListener("DOMContentLoaded", start);
  // document title and number format
  const st = SAF.setTitle;
  if (st) SAF.setTitle = (t) => st(SAF.t(t));
  SAF.fmtN = (n) => new Intl.NumberFormat("en-GB").format(n || 0);
})();
