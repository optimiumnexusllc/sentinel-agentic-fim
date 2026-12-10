// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// The triage agent: explains every alert in plain French, proposes hypotheses
// and remediation steps, maps to MITRE ATT&CK, and autonomously collects
// forensic context from the endpoint. An optional on-premise LLM
// (OpenAI-compatible API) can enrich the narrative; the deterministic expert
// system always runs, so the product works fully air-gapped.

package saf

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"
)

type kbEntry struct {
	Hypotheses []string
	Actions    []string
	Malicious  bool
}

var knowledge = map[string]kbEntry{
	"T1098.004": {[]string{"Implantation d'une clé SSH pour obtenir un accès persistant sans mot de passe."},
		[]string{"Comparer les clés présentes avec l'inventaire des clés autorisées du compte.", "Retirer toute clé non référencée et renouveler les secrets du compte concerné.", "Rechercher les connexions SSH utilisant cette clé (journaux sshd)."}, true},
	"T1548.003": {[]string{"Élévation de privilèges par ajout d'une règle sudo permissive (NOPASSWD, ALL)."},
		[]string{"Afficher la différence de sudoers avec la référence signée.", "Vérifier que le compte bénéficiaire figure dans la matrice des habilitations."}, false},
	"T1556.003": {[]string{"Module PAM malveillant capturant les mots de passe ou acceptant un mot de passe universel."},
		[]string{"Contrôler les modules chargés (pam_*.so) et leur empreinte face à la référence.", "Isoler l'hôte si un module inconnu est présent et prévenir le CERT/CSIRT."}, true},
	"T1574.006": {[]string{"Rootkit en espace utilisateur via préchargement de bibliothèque (ld.so.preload)."},
		[]string{"Lister la bibliothèque référencée et calculer son empreinte.", "Considérer l'hôte comme compromis : isolement réseau et analyse forensique."}, true},
	"T1053.003": {[]string{"Persistance par tâche cron (exécution périodique d'une charge)."},
		[]string{"Examiner la commande planifiée et le binaire qu'elle appelle.", "Confirmer avec l'équipe d'exploitation si la tâche est prévue."}, false},
	"T1053.005": {[]string{"Persistance par tâche planifiée Windows."},
		[]string{"Exporter la tâche (XML) et vérifier l'exécutable et le compte d'exécution."}, false},
	"T1543.002": {[]string{"Persistance par création d'un service systemd."},
		[]string{"Vérifier la directive ExecStart et l'éditeur du binaire lancé."}, false},
	"T1136.001": {[]string{"Création de compte local ou modification de mot de passe en dehors du processus IAM."},
		[]string{"Comparer la liste des comptes avec le référentiel IAM.", "Désactiver tout compte non référencé."}, false},
	"T1003.008": {[]string{"Tentative de vol des empreintes de mots de passe (/etc/shadow)."},
		[]string{"Identifier le processus lecteur et sa session parente.", "Forcer la rotation des mots de passe des comptes à privilèges si la lecture est confirmée."}, true},
	"T1505.003": {[]string{"Dépôt d'un web shell donnant un contrôle à distance du serveur web."},
		[]string{"Collecter le fichier pour analyse et le mettre en quarantaine.", "Rechercher dans les journaux d'accès web les requêtes vers ce fichier."}, true},
	"T1070.002": {[]string{"Effacement de traces par suppression de journaux."},
		[]string{"Vérifier la présence des journaux dans le SIEM central pour la période concernée."}, true},
	"T1562.006": {[]string{"Neutralisation de la journalisation de sécurité (auditd)."},
		[]string{"Restaurer la configuration d'audit de référence et vérifier que le service est actif."}, true},
	"T1554": {[]string{"Remplacement d'un binaire système par une version piégée.", "Mise à jour logicielle effectuée hors du gestionnaire de paquets."},
		[]string{"Comparer l'empreinte avec celle du paquet d'origine (rpm -V / dpkg --verify).", "Vérifier la signature de l'éditeur du binaire."}, false},
	"T1553.004": {[]string{"Installation d'une autorité de certification racine pour intercepter le trafic chiffré.", "Remplacement ou vol d'une clé privée."},
		[]string{"Lister les autorités ajoutées et les comparer à la politique PKI de la banque.", "Révoquer le certificat si la clé privée a pu être exposée."}, true},
	"T1547.001": {[]string{"Persistance par clé de démarrage automatique (Run/RunOnce) ou dossier Démarrage."},
		[]string{"Identifier l'exécutable référencé et vérifier sa signature Authenticode."}, true},
	"T1546.012": {[]string{"Détournement d'exécutable par Image File Execution Options (débogueur malveillant)."},
		[]string{"Supprimer la valeur Debugger ajoutée et analyser le binaire référencé."}, true},
	"T1547.002": {[]string{"Chargement d'un paquet d'authentification LSA malveillant (vol d'identifiants)."},
		[]string{"Contrôler les DLL listées dans Authentication/Security Packages.", "Isoler l'hôte et réinitialiser les identifiants exposés."}, true},
	"T1059.007": {[]string{"Injection de code d'e-skimming (Magecart) qui exfiltre les données de carte saisies par les clients.", "Compromission de la chaîne d'approvisionnement d'un script tiers (CDN, bibliothèque, balise marketing)."},
		[]string{"Comparer le script servi avec la version du dépôt de code et du pipeline de déploiement.", "S'il n'est pas légitime : le retirer, passer la CSP en mode bloquant, prévenir le prestataire de paiement et l'équipe fraude, et traiter l'événement comme une compromission de données de carte.", "S'il est légitime : l'autoriser avec une justification écrite dans l'inventaire (PCI DSS 6.4.3).", "Contrôler l'intégrité du serveur web et des répertoires publiés (profil FIM « Contenus web »)."}, true},
	"T1565.001": {[]string{"Redirection de noms (fichier hosts) vers une infrastructure contrôlée par un attaquant."},
		[]string{"Comparer le fichier hosts à la référence et tester les résolutions affectées."}, false},
}

// analyze builds the deterministic triage. Caller may hold s.mu (read-only use).
func (a *App) analyze(al *Alert, h *Host) *Analysis {
	var evs []*Event
	for i := len(al.EventIDs) - 1; i >= 0 && len(evs) < 25; i-- {
		if e := a.Store.EventByID(al.EventIDs[i]); e != nil {
			evs = append(evs, e)
		}
	}
	sort.Slice(evs, func(i, j int) bool { return evs[i].TS.Before(evs[j].TS) })
	procs, users, actions := map[string]int{}, map[string]int{}, map[string]int{}
	offHours, blocked, susp, pkgMgr := false, false, false, false
	for _, e := range evs {
		if e.Process != "" {
			procs[e.Process]++
			if isSuspiciousProc(e.Process) {
				susp = true
			}
			for _, rid := range e.Rules {
				if rid == "rul_pkg_mgr" {
					pkgMgr = true
				}
			}
		}
		if e.User != "" {
			users[e.User]++
		}
		actions[e.Action]++
		offHours = offHours || e.OffHours
		blocked = blocked || e.Blocked
	}
	loc := a.loc
	if loc == nil {
		loc = time.UTC
	}
	var sb strings.Builder
	n := al.Count
	verbs := []string{}
	for act, c := range actions {
		v := actionLabel[act]
		if v == "" {
			v = act
		}
		if c > 1 {
			if strings.HasPrefix(v, "changement") {
				v = "changements" + strings.TrimPrefix(v, "changement")
			} else {
				v += "s"
			}
		}
		verbs = append(verbs, fmt.Sprintf("%d %s", c, v))
	}
	sort.Strings(verbs)
	when := ""
	if len(evs) > 0 {
		f, l := evs[0].TS.In(loc), evs[len(evs)-1].TS.In(loc)
		if f.Equal(l) {
			when = "le " + f.Format("02/01/2006 à 15:04:05")
		} else {
			when = "entre le " + f.Format("02/01 15:04") + " et le " + l.Format("02/01 15:04")
		}
	}
	fmt.Fprintf(&sb, "%s sur « %s » de l'hôte %s (%s), %s", strings.Join(verbs, ", "), al.Path, al.Hostname, nz(al.Group, "sans groupe"), when)
	if offHours {
		sb.WriteString(", hors des heures ouvrées")
	}
	sb.WriteString(". ")
	exfil := false
	for _, e := range evs {
		exfil = exfil || e.Action == "exfiltration"
	}
	if h != nil && h.Virtual && exfil {
		sb.WriteString("Le navigateur piloté par le serveur a saisi un numéro de carte de test dans la page : ce numéro est parti vers une destination non autorisée. C'est la signature d'un skimmer actif ; des cartes réelles sont probablement exposées en ce moment. ")
		for _, e := range evs {
			if e.Action == "exfiltration" && e.RawAction != "" {
				sb.WriteString("Preuve : " + e.RawAction + ". ")
				break
			}
		}
	} else if h != nil && h.Virtual {
		sb.WriteString("Le contenu servi aux navigateurs des clients a changé : la page de paiement est un vecteur privilégié d'e-skimming. ")
	} else if len(procs) > 0 {
		sb.WriteString("Auteur identifié : " + topKeys(procs, 3))
		if len(users) > 0 {
			sb.WriteString(" (compte " + topKeys(users, 2) + ")")
		}
		sb.WriteString(". ")
	} else {
		sb.WriteString("L'auteur n'est pas attribué : activez le capteur temps réel (eBPF) ou l'audit noyau sur cet hôte pour identifier le processus. ")
	}
	sb.WriteString("Aucun ticket de changement approuvé ne couvre ces opérations.")
	// Content findings recorded on captured versions survive re-analysis.
	var contentFindings []string
	for _, e := range evs {
		if v := a.Store.Versions[e.VersionID]; v != nil {
			contentFindings = append(contentFindings, v.Findings...)
		}
	}
	contentFindings = uniq(contentFindings)
	if len(contentFindings) > 0 {
		sb.WriteString(" Les lignes ajoutées contiennent : " + strings.Join(contentFindings, ", ") + ".")
	}
	if blocked {
		sb.WriteString(" L'écriture a été bloquée par le capteur noyau : la tentative a échoué.")
	}
	if n > 1 {
		sb.WriteString(fmt.Sprintf(" %d événements regroupés.", n))
	}

	an := &Analysis{Summary: sb.String(), Mitre: al.Mitre, GeneratedBy: "agent:règles-expertes", GeneratedAt: time.Now().UTC()}
	malicious := false
	for _, m := range al.Mitre {
		if kb, ok := knowledge[m]; ok {
			an.Hypotheses = append(an.Hypotheses, kb.Hypotheses...)
			an.Actions = append(an.Actions, kb.Actions...)
			malicious = malicious || kb.Malicious
		}
	}
	if len(contentFindings) > 0 {
		an.Hypotheses = append([]string{"Les lignes ajoutées au fichier contiennent : " + strings.Join(contentFindings, ", ") + "."}, an.Hypotheses...)
		an.Actions = append([]string{"Examiner la différence de contenu (visualiseur) et restaurer la version de référence si la modification n'est pas légitime."}, an.Actions...)
		malicious = true
	}
	if pkgMgr {
		an.Hypotheses = append(an.Hypotheses, "Mise à jour logicielle légitime réalisée par le gestionnaire de paquets, sans ticket associé.")
	}
	an.Hypotheses = append(an.Hypotheses, "Intervention d'administration légitime non déclarée dans l'outil de gestion des changements.")
	owner := "du propriétaire de l'actif"
	if h != nil && h.Owner != "" {
		owner = "de " + h.Owner
	}
	if h != nil && h.Virtual {
		an.Actions = append(an.Actions, "Si un déploiement était prévu, rattacher le ticket de changement (une fenêtre couvrant la page autorise automatiquement les prochaines mises à jour).")
	} else {
		an.Actions = append(an.Actions,
			"Confirmer l'intervention auprès "+owner+" ; si elle est légitime, rattacher un ticket de changement (l'alerte se fermera automatiquement).",
			"Comparer l'empreinte SHA-256 actuelle avec la dernière référence signée de l'hôte.",
			"Collecter le fichier depuis la fiche alerte pour une analyse hors ligne.")
	}
	an.Hypotheses, an.Actions = uniq(an.Hypotheses), uniq(an.Actions)

	if exfil {
		an.Actions = append([]string{"Retirer immédiatement le script injecté (déploiement de la version saine ou CSP bloquante) et bloquer la destination au proxy.",
			"Déclencher la procédure de compromission de données de carte : prévenir l'acquéreur, les marques de cartes et l'équipe fraude (PCI DSS 12.10).",
			"Évaluer le caractère majeur de l'incident au titre de DORA (données de paiement, clients affectés)."}, an.Actions...)
	}
	switch {
	case exfil:
		an.Verdict, an.Confidence = "malicious", 97
	case pkgMgr && !susp && !malicious:
		an.Verdict, an.Confidence = "likely_benign", 70
	case len(contentFindings) > 0:
		an.Verdict, an.Confidence = "malicious", clamp(70+5*len(contentFindings), 0, 95)
	case (malicious && (susp || offHours)) || (al.Risk >= 85 && susp):
		an.Verdict, an.Confidence = "malicious", clamp(55+al.Risk/3, 0, 95)
	case al.Risk >= 60 || malicious || susp:
		an.Verdict, an.Confidence = "suspicious", clamp(45+al.Risk/3, 0, 90)
	default:
		an.Verdict, an.Confidence = "needs_review", 50
	}
	if al.Analysis != nil {
		an.Context = al.Analysis.Context
		if strings.HasPrefix(al.Analysis.GeneratedBy, "llm:") {
			an.Summary, an.GeneratedBy = al.Analysis.Summary, al.Analysis.GeneratedBy
		}
	}
	return an
}

func nz(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func topKeys(m map[string]int, n int) string {
	type kv struct {
		k string
		v int
	}
	var l []kv
	for k, v := range m {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v })
	var out []string
	for i := 0; i < len(l) && i < n; i++ {
		out = append(out, l[i].k)
	}
	return strings.Join(out, ", ")
}

// ---------------------------------------------------------------- autonomous investigation

type invQuery struct{ Label, SQL string }

func investigationQueries(h *Host, path string) []invQuery {
	q := []invQuery{
		{"État actuel du fichier", "SELECT f.path, f.size, f.mtime, f.uid, f.gid, f.mode, h.sha256 FROM file f LEFT JOIN hash h USING(path) WHERE f.path = " + sqlQuote(path) + ";"},
		{"Sessions ouvertes", "SELECT user, tty, host, time, pid FROM logged_in_users;"},
		{"Processus récents", "SELECT pid, parent, name, path, cmdline, uid, start_time FROM processes ORDER BY start_time DESC LIMIT 25;"},
		{"Ports en écoute", "SELECT p.name, l.port, l.address, l.protocol, l.pid FROM listening_ports l JOIN processes p USING(pid) WHERE l.port != 0;"},
	}
	if h.Platform == "linux" || h.Platform == "darwin" {
		q = append(q, invQuery{"Dernières connexions", "SELECT username, tty, host, time FROM last ORDER BY time DESC LIMIT 15;"})
	}
	if strings.HasPrefix(path, "HKEY_") {
		q[0] = invQuery{"Valeur de registre actuelle", "SELECT path, name, type, data, mtime FROM registry WHERE path = " + sqlQuote(path) + ";"}
	}
	return q
}

func (a *App) autoInvestigate(al *Alert) {
	s := a.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.Hosts[al.HostID]
	if h == nil || h.NodeKeyHash == "" || len(al.Investigate) > 0 {
		return
	}
	for _, iq := range investigationQueries(h, al.Path) {
		q := &DistQuery{ID: newID("dq"), HostID: h.ID, SQL: iq.SQL, Purpose: "investigate", RefID: al.ID, Label: iq.Label,
			CreatedAt: time.Now().UTC(), CreatedBy: "agent", Status: "pending"}
		s.Queries[q.ID] = q
		s.Put("queries", q.ID, q)
		al.Investigate = append(al.Investigate, q.ID)
	}
	al.Notes = append(al.Notes, Note{TS: time.Now().UTC(), Author: "agent", Text: "Collecte automatique du contexte lancée sur l'hôte (fichier, sessions, processus, ports)."})
	s.Put("alerts", al.ID, al)
}

// onInvestigationResult summarises collected rows into the alert. Caller holds s.mu.
func (a *App) onInvestigationResult(q *DistQuery) {
	al := a.Store.Alerts[q.RefID]
	if al == nil {
		return
	}
	if al.Analysis == nil {
		al.Analysis = &Analysis{}
	}
	line := fmt.Sprintf("%s : %d ligne(s) collectée(s)", q.Label, len(q.Rows))
	if q.Error != "" {
		line = q.Label + " : échec (" + q.Error + ")"
	} else if len(q.Rows) > 0 {
		var r map[string]any
		json.Unmarshal(q.Rows[0], &r)
		switch q.Label {
		case "État actuel du fichier":
			line = fmt.Sprintf("Fichier présent — SHA-256 %s, taille %s o, propriétaire uid %s, mode %s", short(str(r["sha256"])), str(r["size"]), str(r["uid"]), str(r["mode"]))
		case "Sessions ouvertes":
			var who []string
			for _, raw := range q.Rows {
				var u map[string]any
				json.Unmarshal(raw, &u)
				who = append(who, strings.TrimSpace(str(u["user"])+"@"+str(u["host"])))
			}
			line = fmt.Sprintf("Sessions ouvertes (%d) : %s", len(q.Rows), strings.Join(uniq(who), ", "))
		case "Valeur de registre actuelle":
			line = fmt.Sprintf("Valeur actuelle : %s = %s", str(r["name"]), str(r["data"]))
		}
	} else if q.Label == "État actuel du fichier" {
		line = "Le fichier n'existe plus sur l'hôte (supprimé ou déplacé)."
	}
	al.Analysis.Context = append(al.Analysis.Context, line)
	al.UpdatedAt = time.Now().UTC()
	a.Store.Put("alerts", al.ID, al)
	a.hub.Publish("alert", al)
}

func short(h string) string {
	if len(h) > 16 {
		return h[:16] + "…"
	}
	if h == "" {
		return "(non calculée)"
	}
	return h
}

// ---------------------------------------------------------------- optional on-prem LLM

func (a *App) enrichWithLLM(alertID string) {
	st := a.Settings()
	a.Store.mu.RLock()
	al := a.Store.Alerts[alertID]
	if al == nil {
		a.Store.mu.RUnlock()
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"titre": al.Title, "hote": al.Hostname, "groupe": al.Group, "chemin": al.Path, "categorie": al.Category,
		"severite": al.Severity, "risque": al.Risk, "mitre": al.Mitre, "nb_evenements": al.Count, "analyse_regles": al.Analysis,
	})
	a.Store.mu.RUnlock()

	body, _ := json.Marshal(map[string]any{
		"model": st.LLMModel, "temperature": 0.2,
		"messages": []map[string]string{
			{"role": "system", "content": "Tu es un analyste SOC senior dans une banque. Rédige en français, en 4 à 6 phrases factuelles, l'analyse d'une alerte d'intégrité de fichiers : ce qui s'est passé, pourquoi c'est préoccupant ou non, et la première action à mener. N'invente aucun fait absent des données."},
			{"role": "user", "content": string(payload)},
		},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", st.LLMEndpoint, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if st.LLMKey != "" {
		req.Header.Set("Authorization", "Bearer "+st.LLMKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Printf("llm: %v", err)
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(raw, &out) != nil || len(out.Choices) == 0 || strings.TrimSpace(out.Choices[0].Message.Content) == "" {
		log.Printf("llm: réponse inexploitable (%d)", resp.StatusCode)
		return
	}
	a.Store.mu.Lock()
	defer a.Store.mu.Unlock()
	if al = a.Store.Alerts[alertID]; al != nil && al.Analysis != nil {
		al.Analysis.Summary = strings.TrimSpace(out.Choices[0].Message.Content)
		al.Analysis.GeneratedBy = "llm:" + st.LLMModel + " + règles-expertes"
		a.Store.Put("alerts", al.ID, al)
		a.hub.Publish("alert", al)
	}
}
