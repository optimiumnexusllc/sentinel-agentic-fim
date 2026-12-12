// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — change campaigns: the same content across hosts.
//
// Identical content (same SHA-256) appearing on several hosts is either a
// deployment (a patch, a configuration push) or a propagation (an attacker's
// tool copied from host to host, a worm, a web shell spread over a farm). The
// platform groups these events into campaigns and decides on the whole:
//
//   - one host at least explains the content (approved change, Git commit,
//     package database, valid Authenticode signature, known provenance or
//     trusted fingerprint): the other copies are probably the same deployment
//     done outside its window or scope (−10, with the explanation);
//   - nobody explains it and it reached three hosts within an hour: lateral
//     propagation (+25, at least high, MITRE T1570).

package saf

import (
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type Campaign struct {
	ID          string                   `json:"id"`
	SHA256      string                   `json:"sha256"`
	Name        string                   `json:"name"`
	FirstAt     time.Time                `json:"first_at"`
	LastAt      time.Time                `json:"last_at"`
	Hosts       map[string]*CampaignHost `json:"hosts"`
	Explained   int                      `json:"explained"`
	Unexplained int                      `json:"unexplained"`
	Status      string                   `json:"status"` // deployment | propagation | mixed | spreading
	Escalated   bool                     `json:"escalated,omitempty"`
}

type CampaignHost struct {
	Hostname string    `json:"hostname"`
	Group    string    `json:"group"`
	Path     string    `json:"path"`
	Process  string    `json:"process,omitempty"`
	At       time.Time `json:"at"`
	Why      string    `json:"why,omitempty"` // what explains the content on this host
}

const (
	campaignWindow    = 24 * time.Hour
	propagationWindow = time.Hour
	propagationHosts  = 3
)

type campCandidate struct {
	hostID string
	host   CampaignHost
}

// explanation says what legitimates the content of an event on its host.
func (a *App) explanation(e *Event) string {
	switch {
	case e.Authorized && strings.HasPrefix(e.ChangeRef, "git:"):
		return "commit Git " + strings.TrimPrefix(e.ChangeRef, "git:")
	case e.Authorized:
		return "changement " + e.ChangeRef
	case e.Package != nil && e.Package.Status == "ok":
		return "paquet " + nz(e.Package.Package, e.Package.Manager)
	case e.Signature != nil && e.Signature.Status == "valid":
		return "signature Authenticode " + e.Signature.Signer
	case e.Reputation == "trusted":
		return "empreinte de confiance"
	}
	if p := a.Store.Provenance[strings.ToLower(e.SHA256)]; p != nil {
		return "provenance " + nz(p.Signer, p.Name)
	}
	return ""
}

// campaignRisk groups identical content across hosts. Caller holds s.mu.
func (a *App) campaignRisk(h *Host, e *Event, risk *int, minSev *string, reasons *[]string) {
	if e.SHA256 == "" || (e.Action != "created" && e.Action != "modified") || h.Virtual || e.Source == "git" || e.Source == "baseline" || e.Reputation == "malicious" {
		return
	}
	sha := strings.ToLower(e.SHA256)
	at := e.TS
	if at.IsZero() {
		at = time.Now().UTC()
	}
	why := a.explanation(e)
	me := CampaignHost{Hostname: h.Hostname, Group: h.Group, Path: e.Path, Process: e.Process, At: at, Why: why}
	if a.campIdx == nil {
		a.campIdx, a.campCand = map[string]string{}, map[string]campCandidate{}
		for _, c := range a.Store.Campaigns {
			a.campIdx[c.SHA256] = c.ID
		}
	}
	var c *Campaign
	if id := a.campIdx[sha]; id != "" {
		if c = a.Store.Campaigns[id]; c != nil && at.Sub(c.LastAt) > campaignWindow {
			c = nil // an old campaign: this is a new one
		}
	}
	if c == nil {
		cand, ok := a.campCand[sha]
		if !ok || cand.hostID == h.ID || at.Sub(cand.host.At) > campaignWindow {
			if !ok || cand.hostID != h.ID || why != "" {
				a.campCand[sha] = campCandidate{h.ID, me}
			}
			return
		}
		// a second host: the candidate becomes a campaign
		delete(a.campCand, sha)
		c = &Campaign{ID: newID("cmp"), SHA256: sha, Name: filepath.Base(strings.ReplaceAll(e.Path, `\`, "/")), FirstAt: cand.host.At,
			Hosts: map[string]*CampaignHost{cand.hostID: &cand.host}}
		a.campIdx[sha] = c.ID
	}
	if cur := c.Hosts[h.ID]; cur != nil {
		if cur.Why == "" {
			cur.Why = why
		}
		me = *cur
	} else {
		c.Hosts[h.ID] = &me
	}
	if at.After(c.LastAt) {
		c.LastAt = at
	}
	if at.Before(c.FirstAt) {
		c.FirstAt = at
	}
	c.Explained, c.Unexplained = 0, 0
	var whys []string
	recent := 0
	for _, x := range c.Hosts {
		if x.Why != "" {
			c.Explained++
			whys = append(whys, x.Hostname+" : "+x.Why)
		} else {
			c.Unexplained++
			if at.Sub(x.At) <= propagationWindow && x.At.Sub(at) <= propagationWindow {
				recent++
			}
		}
	}
	sort.Strings(whys)
	switch {
	case c.Unexplained == 0:
		c.Status = "deployment"
	case c.Explained > 0:
		c.Status = "mixed"
	case recent >= propagationHosts:
		c.Status = "propagation"
	default:
		c.Status = "spreading"
	}
	others := len(c.Hosts) - 1
	if me.Why == "" {
		switch c.Status {
		case "mixed":
			if len(whys) > 3 {
				whys = append(whys[:3], fmt.Sprintf("… %d autre(s)", len(whys)-3))
			}
			*risk -= 10
			*reasons = append(*reasons, fmt.Sprintf("Contenu identique à un déploiement légitime sur %d autre(s) hôte(s) (%s) : probablement le même déploiement hors de son périmètre ou de sa fenêtre (−10)", c.Explained, strings.Join(whys, " ; ")))
		case "propagation":
			*risk += 25
			if sevRank(*minSev) < sevRank("high") {
				*minSev = "high"
			}
			e.Mitre = append(e.Mitre, "T1570")
			*reasons = append(*reasons, fmt.Sprintf("Propagation : contenu identique apparu sans justification sur %d hôtes en moins d'une heure (campagne %s) (+25)", recent, c.ID))
			c.Escalated = true
		case "spreading":
			*reasons = append(*reasons, fmt.Sprintf("Contenu identique présent sur %d autre(s) hôte(s) sans justification (campagne %s)", others, c.ID))
		}
	}
	a.Store.Campaigns[c.ID] = c
	a.Store.Put("campaigns", c.ID, c)
}

// pruneCampaigns forgets old candidates and campaigns. Caller holds s.mu.
func (a *App) pruneCampaigns(now time.Time) {
	for sha, c := range a.campCand {
		if now.Sub(c.host.At) > campaignWindow {
			delete(a.campCand, sha)
		}
	}
	for id, c := range a.Store.Campaigns {
		if now.Sub(c.LastAt) > 90*24*time.Hour {
			delete(a.Store.Campaigns, id)
			a.Store.Del("campaigns", id)
			if a.campIdx != nil && a.campIdx[c.SHA256] == id {
				delete(a.campIdx, c.SHA256)
			}
		}
	}
}

func (a *App) apiCampaigns(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	a.Store.mu.RLock()
	out := []map[string]any{}
	for _, c := range a.Store.Campaigns {
		if status != "" && c.Status != status {
			continue
		}
		groups := map[string]bool{}
		paths := map[string]bool{}
		for _, h := range c.Hosts {
			groups[h.Group] = true
			paths[h.Path] = true
		}
		out = append(out, map[string]any{"id": c.ID, "sha256": c.SHA256, "name": c.Name, "first_at": c.FirstAt, "last_at": c.LastAt, "status": c.Status,
			"hosts": len(c.Hosts), "explained": c.Explained, "unexplained": c.Unexplained, "groups": keys(groups), "paths": keys(paths), "escalated": c.Escalated})
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i]["last_at"].(time.Time).After(out[j]["last_at"].(time.Time)) })
	if len(out) > 500 {
		out = out[:500]
	}
	writeJSON(w, 200, out)
}

func (a *App) apiCampaign(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	defer a.Store.mu.RUnlock()
	c := a.Store.Campaigns[r.PathValue("id")]
	if c == nil {
		notFound(w)
		return
	}
	writeJSON(w, 200, c)
}
