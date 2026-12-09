// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// DORA major ICT-related incident qualification and reporting clock
// (Regulation (EU) 2022/2554 art. 18-19; Delegated Regulation (EU) 2024/1772
// classification criteria; RTS on reporting time limits, JC 2024/33):
//   initial notification : within 4 h of classification as major and no later
//                          than 24 h after becoming aware of the incident;
//   intermediate report  : within 72 h of the initial notification;
//   final report         : within 1 month of the latest intermediate report.
// Weekend/bank-holiday adjustments (next working day, 12:00) are left to the
// reporting officer. This is a decision aid, not a legal qualification.

package saf

import (
	"fmt"
	"net/http"
	"sort"
	"time"
)

var doraCriteria = map[string]string{
	"critical_services": "Services critiques ou importants affectés (critère principal)",
	"data_losses":       "Pertes de données : disponibilité, authenticité, intégrité ou confidentialité (critère principal)",
	"malicious_access":  "Accès malveillant non autorisé aux systèmes d'information (critère principal)",
	"clients":           "Clients, contreparties financières ou transactions affectés au-delà des seuils",
	"reputation":        "Impact réputationnel (médias, plaintes, autorités)",
	"duration":          "Durée de l'incident ou indisponibilité du service au-delà des seuils",
	"geography":         "Propagation géographique (deux États membres ou plus)",
	"economic":          "Impact économique au-delà du seuil",
}

// doraSuggestMajor applies the structure of Delegated Regulation 2024/1772:
// critical services affected AND (malicious access OR data losses OR at least
// two other criteria met). Malicious unauthorised access is treated as
// meeting the data-loss criterion.
func doraSuggestMajor(c []string) bool {
	has := map[string]bool{}
	for _, x := range c {
		has[x] = true
	}
	if !has["critical_services"] {
		return false
	}
	if has["malicious_access"] || has["data_losses"] {
		return true
	}
	n := 0
	for _, k := range []string{"clients", "reputation", "duration", "geography", "economic"} {
		if has[k] {
			n++
		}
	}
	return n >= 2
}

func (inc *Incident) recompute() {
	inc.InitialDue = inc.ClassifiedAt.Add(4 * time.Hour)
	if lim := inc.DetectedAt.Add(24 * time.Hour); lim.Before(inc.InitialDue) {
		inc.InitialDue = lim
	}
	if !inc.InitialSentAt.IsZero() {
		inc.IntermediateDue = inc.InitialSentAt.Add(72 * time.Hour)
	} else {
		inc.IntermediateDue = inc.InitialDue.Add(72 * time.Hour)
	}
	if !inc.IntermediateSentAt.IsZero() {
		inc.FinalDue = inc.IntermediateSentAt.AddDate(0, 1, 0)
	} else {
		inc.FinalDue = inc.IntermediateDue.AddDate(0, 1, 0)
	}
}

func (a *App) apiAlertIncident(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Criteria   []string  `json:"criteria"`
		Major      *bool     `json:"major"`
		DetectedAt time.Time `json:"detected_at"`
		Reference  string    `json:"reference"`
		Stage      string    `json:"stage"` // initial | intermediate | final (mark as sent)
	}
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	a.Store.mu.Lock()
	al := a.Store.Alerts[r.PathValue("id")]
	if al == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	now := time.Now().UTC()
	if req.Stage != "" {
		inc := al.Incident
		if inc == nil || !inc.Major {
			a.Store.mu.Unlock()
			bad(w, "incident non qualifié de majeur")
			return
		}
		switch req.Stage {
		case "initial":
			inc.InitialSentAt = now
		case "intermediate":
			inc.IntermediateSentAt = now
		case "final":
			inc.FinalSentAt = now
		default:
			a.Store.mu.Unlock()
			bad(w, "étape inconnue")
			return
		}
		if req.Reference != "" {
			inc.Reference = req.Reference
		}
		inc.recompute()
	} else {
		var valid []string
		for _, c := range req.Criteria {
			if doraCriteria[c] != "" {
				valid = append(valid, c)
			}
		}
		major := doraSuggestMajor(valid)
		if req.Major != nil {
			major = *req.Major
		}
		inc := al.Incident
		if inc == nil {
			inc = &Incident{DetectedAt: al.CreatedAt}
		}
		if !req.DetectedAt.IsZero() {
			inc.DetectedAt = req.DetectedAt.UTC()
		}
		inc.Criteria, inc.Major, inc.ClassifiedAt, inc.ClassifiedBy = valid, major, now, actor(r)
		if req.Reference != "" {
			inc.Reference = req.Reference
		}
		inc.recompute()
		al.Incident = inc
		al.Notes = append(al.Notes, Note{TS: now, Author: actor(r), Text: fmt.Sprintf("Qualification DORA : %s (%d critère(s)).", map[bool]string{true: "incident MAJEUR — notification initiale avant " + inc.InitialDue.In(a.loc).Format("02/01 15:04"), false: "incident non majeur"}[major], len(valid))})
		if al.Status == "new" {
			a.setAlertStatus(al, "investigating", "", actor(r))
		}
	}
	al.UpdatedAt = now
	a.Store.Put("alerts", al.ID, al)
	a.Store.mu.Unlock()
	a.hub.Publish("alert", al)
	a.Audit(actor(r), clientIP(r), "incident.dora", fmt.Sprintf("#%d", al.Seq), fmt.Sprintf("majeur=%v étape=%s", al.Incident.Major, req.Stage))
	writeJSON(w, 200, al)
}

func (a *App) apiIncidents(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	out := []*Alert{}
	for _, al := range a.Store.Alerts {
		if al.Incident != nil && al.Incident.Major {
			out = append(out, al)
		}
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Incident.ClassifiedAt.After(out[j].Incident.ClassifiedAt) })
	writeJSON(w, 200, map[string]any{"incidents": out, "criteria": doraCriteria})
}
