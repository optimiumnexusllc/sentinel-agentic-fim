// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — learned noise reduction, under governance.
//
// Production servers change all day for good reasons: rotation of logs and
// caches, configuration rewritten by an agent at a fixed hour, certificates
// renewed by a known program. The platform learns these habits from the
// history — same normalised path, same program, same action — and proposes
// them. Nothing is muted by the machine alone:
//
//   - a habit becomes a proposal once it is regular (20 occurrences over 5
//     days at least), never confirmed as an incident, and mostly benign
//     (authorised, suppressed or closed as false positive) or recurring at
//     the same hours;
//   - an analyst approves it (four-eyes principle when active) or rejects it;
//   - an approved habit lowers the risk of matching events (−20, with the
//     explanation) but never for an interpreter, an unknown program, a
//     deletion of a critical file, a known malicious fingerprint or a high
//     security finding.

package saf

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"time"
)

type Habit struct {
	ID        string    `json:"id"`
	PathNorm  string    `json:"path_norm"` // path with variable parts replaced by *
	Process   string    `json:"process"`   // program name (base)
	Action    string    `json:"action"`
	Example   string    `json:"example"`
	Count     int       `json:"count"`
	Days      int       `json:"days"`
	Hosts     int       `json:"hosts"`
	Benign    int       `json:"benign"`    // authorised, suppressed or false positive
	Confirmed int       `json:"confirmed"` // part of an alert resolved as an incident
	Hours     [24]int   `json:"hours"`     // occurrences by hour of day
	Regular   bool      `json:"regular"`   // concentrated on a few hours of the day
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Status    string    `json:"status"` // proposed | approved | rejected
	DecidedBy string    `json:"decided_by,omitempty"`
	DecidedAt time.Time `json:"decided_at,omitempty"`
	Matched   int       `json:"matched"` // events lowered since approval
	LearnedAt time.Time `json:"learned_at"`
}

var (
	reNoiseHex   = regexp.MustCompile(`[0-9a-fA-F]{8,}`)
	reNoiseDigit = regexp.MustCompile(`[0-9]+`)
	reNoiseStars = regexp.MustCompile(`\*+`)
)

// normNoisePath replaces the variable parts of a path (numbers, hashes,
// dates, rotation suffixes) so that the occurrences of one habit meet.
func normNoisePath(p string) string {
	p = reNoiseHex.ReplaceAllString(p, "*")
	p = reNoiseDigit.ReplaceAllString(p, "*")
	return reNoiseStars.ReplaceAllString(p, "*")
}

func habitKey(pathNorm, proc, action string) string {
	return sha256Hex([]byte(pathNorm + "\x00" + proc + "\x00" + action))[:16]
}

const (
	habitMinCount = 20
	habitMinDays  = 5
)

// noiseEligible says whether an event may ever be lowered by a habit.
func noiseEligible(e *Event) bool {
	if e.Process == "" || isSuspiciousProc(e.Process) || e.Reputation == "malicious" || e.Ransom != nil || e.Blocked || e.Action == "read" {
		return false
	}
	if e.Action == "deleted" && e.Criticality >= 4 {
		return false
	}
	for _, f := range e.Findings {
		if f.Severity == "critical" || f.Severity == "high" {
			return false
		}
	}
	return true
}

// learnHabits recomputes the statistics from the events in memory.
func (a *App) learnHabits() int {
	type acc struct {
		h     Habit
		days  map[string]bool
		hosts map[string]bool
	}
	a.Store.mu.Lock()
	defer a.Store.mu.Unlock()
	groups := map[string]*acc{}
	for _, e := range a.Store.Events(nil, 0) {
		if !noiseEligible(e) || e.HostID == "" {
			continue
		}
		pn, proc := normNoisePath(e.Path), procBase(e.Process)
		k := habitKey(pn, proc, e.Action)
		g := groups[k]
		if g == nil {
			g = &acc{h: Habit{ID: "hab_" + k, PathNorm: pn, Process: proc, Action: e.Action, Example: e.Path, FirstSeen: e.TS}, days: map[string]bool{}, hosts: map[string]bool{}}
			groups[k] = g
		}
		g.h.Count++
		g.days[e.TS.UTC().Format("20060102")] = true
		g.hosts[e.HostID] = true
		g.h.Hours[e.TS.Local().Hour()]++
		if e.TS.Before(g.h.FirstSeen) {
			g.h.FirstSeen = e.TS
		}
		if e.TS.After(g.h.LastSeen) {
			g.h.LastSeen, g.h.Example = e.TS, e.Path
		}
		benign := e.Authorized || e.Suppressed
		if al := a.Store.Alerts[e.AlertID]; al != nil {
			switch al.Status {
			case "false_positive", "authorized":
				benign = true
			case "resolved":
				g.h.Confirmed++
			}
		}
		if benign {
			g.h.Benign++
		}
	}
	now := time.Now().UTC()
	n := 0
	for k, g := range groups {
		h := g.h
		h.Days, h.Hosts, h.LearnedAt = len(g.days), len(g.hosts), now
		// regular: 80 % of the occurrences within the 3 busiest hours
		hrs := append([]int{}, h.Hours[:]...)
		sort.Sort(sort.Reverse(sort.IntSlice(hrs)))
		h.Regular = hrs[0]+hrs[1]+hrs[2] >= h.Count*8/10
		cur := a.Store.Habits["hab_"+k]
		qualifies := h.Count >= habitMinCount && h.Days >= habitMinDays && h.Confirmed == 0 && (h.Benign*2 >= h.Count || h.Regular)
		if cur == nil {
			if !qualifies {
				continue
			}
			h.Status = "proposed"
			n++
		} else {
			h.Status, h.DecidedBy, h.DecidedAt, h.Matched = cur.Status, cur.DecidedBy, cur.DecidedAt, cur.Matched
			if h.Confirmed > 0 && h.Status == "approved" {
				// an incident on an approved habit withdraws it
				h.Status, h.DecidedBy, h.DecidedAt = "proposed", "système (incident confirmé)", now
			}
		}
		a.Store.Habits[h.ID] = &h
		a.Store.Put("habits", h.ID, &h)
	}
	return n
}

// noiseRisk applies an approved habit. Caller holds s.mu.
func (a *App) noiseRisk(e *Event, risk *int, reasons *[]string) {
	if len(a.Store.Habits) == 0 || !noiseEligible(e) {
		return
	}
	h := a.Store.Habits["hab_"+habitKey(normNoisePath(e.Path), procBase(e.Process), e.Action)]
	if h == nil || h.Status != "approved" {
		return
	}
	*risk -= 20
	h.Matched++
	*reasons = append(*reasons, fmt.Sprintf("Habitude apprise et approuvée (%s) : %s par %s, %d fois sur %d jours (−20)", h.DecidedBy, h.PathNorm, h.Process, h.Count, h.Days))
}

// ---------------------------------------------------------------- API

func (a *App) apiHabits(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	a.Store.mu.RLock()
	out := []*Habit{}
	counts := map[string]int{}
	lowered := 0
	for _, h := range a.Store.Habits {
		counts[h.Status]++
		if h.Status == "approved" {
			lowered += h.Matched
		}
		if status == "" || h.Status == status {
			cp := *h
			out = append(out, &cp)
		}
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	if len(out) > 500 {
		out = out[:500]
	}
	writeJSON(w, 200, map[string]any{"habits": out, "counts": counts, "lowered": lowered, "min_count": habitMinCount, "min_days": habitMinDays})
}

func (a *App) apiHabitDecide(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Decision string `json:"decision"` // approve | reject | reset
	}
	if readJSON(r, &req) != nil || (req.Decision != "approve" && req.Decision != "reject" && req.Decision != "reset") {
		bad(w, "décision : approve, reject ou reset")
		return
	}
	id := r.PathValue("id")
	a.Store.mu.Lock()
	h := a.Store.Habits[id]
	if h == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if req.Decision == "approve" && a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "habit.approve", fmt.Sprintf("Habitude « %s par %s (%s) » : −20 au risque des événements correspondants", h.PathNorm, h.Process, h.Action), req)
		return
	}
	h.Status = map[string]string{"approve": "approved", "reject": "rejected", "reset": "proposed"}[req.Decision]
	h.DecidedBy, h.DecidedAt = actor(r), time.Now().UTC()
	if req.Decision != "approve" {
		h.Matched = 0
	}
	a.Store.Put("habits", h.ID, h)
	cp := *h
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "habit."+req.Decision, h.ID, fmt.Sprintf("%s par %s (%s), %d occurrence(s) sur %d jour(s)", h.PathNorm, h.Process, h.Action, h.Count, h.Days))
	writeJSON(w, 200, cp)
}

func (a *App) apiHabitsLearn(w http.ResponseWriter, r *http.Request) {
	n := a.learnHabits()
	a.Audit(actor(r), clientIP(r), "habit.learn", "", fmt.Sprintf("%d nouvelle(s) proposition(s)", n))
	writeJSON(w, 200, map[string]any{"proposed": n})
}
