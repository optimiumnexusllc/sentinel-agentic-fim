// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Baselines at fleet scale:
//   - automatic signed baseline when a host enrols (no blind spot between
//     deployment and the first manual baseline);
//   - golden baseline: one signed reference per profile and group, against
//     which every host is compared (configuration conformity, CIS-style).

package saf

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"
)

var autoBaselineDelay = 5 * time.Second

// autoBaseline creates the missing baselines of a newly enrolled host.
func (a *App) autoBaseline(hostID string) {
	time.Sleep(autoBaselineDelay) // let the agent finish its first configuration fetch
	a.Store.mu.RLock()
	h := a.Store.Hosts[hostID]
	if h == nil || h.Virtual {
		a.Store.mu.RUnlock()
		return
	}
	have := map[string]bool{}
	for _, b := range a.Store.Baselines {
		if b.HostID == hostID && !b.Superseded && b.Status != "error" {
			have[b.ProfileID] = true
		}
	}
	var todo []string
	for _, p := range a.profilesFor(h) {
		if !have[p.ID] && len(p.Paths) > 0 {
			todo = append(todo, p.ID)
		}
	}
	a.Store.mu.RUnlock()
	for _, pid := range todo {
		b, err := a.CreateBaseline(hostID, pid, "", "enrôlement")
		if err != nil {
			continue
		}
		a.Store.mu.Lock()
		b.Auto = true
		a.Store.Put("baselines", b.ID, b)
		a.Store.mu.Unlock()
		a.Audit("system", "", "baseline.auto", b.Hostname, b.Name)
	}
}

var defaultGoldenExclude = []string{"/etc/hostname", "/etc/machine-id", "/etc/ssh/ssh_host_*", "/etc/hosts", "/etc/adjtime",
	"/etc/resolv.conf", "/etc/sentinel-fim/**", "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-", `C:\Windows\System32\config\**`}

func goldenExcluded(b *Baseline, path string) bool {
	for _, g := range b.GoldenExclude {
		if globMatch(g, path) {
			return true
		}
	}
	return false
}

type goldenDiff struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"` // different | missing | extra | metadata
	Golden string `json:"golden,omitempty"`
	Host   string `json:"host,omitempty"`
}

type goldenHost struct {
	HostID     string       `json:"host_id"`
	Hostname   string       `json:"hostname"`
	BaselineID string       `json:"baseline_id"`
	Version    int          `json:"version"`
	SignedAt   time.Time    `json:"signed_at"`
	Score      int          `json:"score"` // % of golden items identical
	Different  int          `json:"different"`
	Missing    int          `json:"missing"`
	Extra      int          `json:"extra"`
	Metadata   int          `json:"metadata"`
	Diffs      []goldenDiff `json:"diffs"`
}

// compareGolden compares the current baseline of each host of the same
// profile and group with the golden one. Caller holds a read lock.
func (a *App) compareGolden(g *Baseline) []goldenHost {
	gh := a.Store.Hosts[g.HostID]
	ref := map[string]BaselineItem{}
	for _, it := range g.Items {
		if !goldenExcluded(g, it.Path) {
			ref[it.Path] = it
		}
	}
	latest := map[string]*Baseline{}
	for _, b := range a.Store.Baselines {
		if b.ProfileID != g.ProfileID || b.Status != "signed" || b.Superseded || b.ID == g.ID || b.HostID == g.HostID {
			continue
		}
		h := a.Store.Hosts[b.HostID]
		if h == nil || (gh != nil && h.Group != gh.Group) {
			continue
		}
		if cur := latest[b.HostID]; cur == nil || b.Version > cur.Version {
			latest[b.HostID] = b
		}
	}
	var out []goldenHost
	for _, b := range latest {
		r := goldenHost{HostID: b.HostID, Hostname: b.Hostname, BaselineID: b.ID, Version: b.Version, SignedAt: b.CreatedAt}
		seen := map[string]bool{}
		same := 0
		for _, it := range b.Items {
			if goldenExcluded(g, it.Path) {
				continue
			}
			seen[it.Path] = true
			gi, ok := ref[it.Path]
			switch {
			case !ok:
				r.Extra++
				r.Diffs = append(r.Diffs, goldenDiff{Path: it.Path, Kind: "extra", Host: it.SHA256})
			case gi.SHA256 != it.SHA256:
				r.Different++
				r.Diffs = append(r.Diffs, goldenDiff{Path: it.Path, Kind: "different", Golden: gi.SHA256, Host: it.SHA256})
			case gi.Mode != it.Mode || gi.UID != it.UID || gi.GID != it.GID:
				r.Metadata++
				r.Diffs = append(r.Diffs, goldenDiff{Path: it.Path, Kind: "metadata", Golden: gi.Mode + " " + gi.UID + ":" + gi.GID, Host: it.Mode + " " + it.UID + ":" + it.GID})
			default:
				same++
			}
		}
		for p, gi := range ref {
			if !seen[p] {
				r.Missing++
				r.Diffs = append(r.Diffs, goldenDiff{Path: p, Kind: "missing", Golden: gi.SHA256})
			}
		}
		if len(ref) > 0 {
			r.Score = same * 100 / len(ref)
		}
		sort.Slice(r.Diffs, func(i, j int) bool { return r.Diffs[i].Path < r.Diffs[j].Path })
		if len(r.Diffs) > 300 {
			r.Diffs = r.Diffs[:300]
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Score < out[j].Score || (out[i].Score == out[j].Score && out[i].Hostname < out[j].Hostname)
	})
	return out
}

func (a *App) setGolden(id string, golden bool, exclude []string, by string) (*Baseline, error) {
	s := a.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.Baselines[id]
	if b == nil {
		return nil, errors.New("référence introuvable")
	}
	if golden && (b.Status != "signed" || b.Superseded) {
		return nil, errors.New("seule la version signée en vigueur peut servir de référence dorée")
	}
	h := s.Hosts[b.HostID]
	if golden {
		for _, o := range s.Baselines { // one golden per profile and group
			if o.Golden && o.ID != b.ID && o.ProfileID == b.ProfileID {
				if oh := s.Hosts[o.HostID]; oh != nil && h != nil && oh.Group == h.Group {
					o.Golden = false
					s.Put("baselines", o.ID, o)
				}
			}
		}
	}
	b.Golden, b.GoldenBy = golden, by
	if exclude != nil {
		b.GoldenExclude = exclude
	} else if golden && b.GoldenExclude == nil {
		b.GoldenExclude = defaultGoldenExclude
	}
	s.Put("baselines", b.ID, b)
	return b, nil
}

func (a *App) apiBaselineGolden(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Golden  bool     `json:"golden"`
		Exclude []string `json:"exclude"`
	}
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	var ex []string
	if req.Exclude != nil {
		for _, e := range req.Exclude {
			if e = strings.TrimSpace(e); e != "" {
				ex = append(ex, e)
			}
		}
		if ex == nil {
			ex = []string{}
		}
	}
	b, err := a.setGolden(r.PathValue("id"), req.Golden, ex, actor(r))
	if err != nil {
		bad(w, err.Error())
		return
	}
	a.Audit(actor(r), clientIP(r), "baseline.golden", b.Hostname, b.Name+ifs(!req.Golden, " (retirée)"))
	writeJSON(w, 200, b.summary())
}

func (a *App) apiBaselineCompare(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	defer a.Store.mu.RUnlock()
	g := a.Store.Baselines[r.PathValue("id")]
	if g == nil {
		notFound(w)
		return
	}
	hosts := a.compareGolden(g)
	total, sum := len(hosts), 0
	for _, h := range hosts {
		sum += h.Score
	}
	avg := 100
	if total > 0 {
		avg = sum / total
	}
	group := ""
	if h := a.Store.Hosts[g.HostID]; h != nil {
		group = h.Group
	}
	writeJSON(w, 200, map[string]any{"golden": g.summary(), "group": group, "exclude": g.GoldenExclude, "hosts": hosts, "conformity": avg, "items": len(g.Items)})
}
