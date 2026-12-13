// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	"fmt"
	"path"
	"strings"
	"time"
)

var suspiciousProcs = []string{"bash", "sh", "dash", "zsh", "ksh", "python", "python3", "perl", "ruby", "php", "nc", "ncat",
	"socat", "curl", "wget", "base64", "xxd", "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
	"mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}

func procBase(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	return strings.ToLower(path.Base(p))
}

func isSuspiciousProc(p string) bool {
	if p == "" {
		return false
	}
	b := procBase(p)
	for _, s := range suspiciousProcs {
		if b == s || strings.HasPrefix(b, s+".") || (strings.HasPrefix(b, "python") && strings.HasPrefix(s, "python")) {
			return true
		}
	}
	return false
}

// profilesFor returns enabled profiles that apply to a host. Caller holds lock.
func (a *App) profilesFor(h *Host) []*Profile {
	var out []*Profile
	for _, p := range a.Store.Profiles {
		if !p.Enabled || (p.Platform != "" && h.Platform != "" && p.Platform != h.Platform) {
			continue
		}
		if contains(p.Groups, "*") || contains(p.Groups, h.Group) || len(p.Groups) == 0 {
			out = append(out, p)
		}
	}
	return out
}

func (a *App) isOffHours(t time.Time) bool {
	st := a.Settings()
	lt := t.In(a.loc)
	wd := int(lt.Weekday())
	if wd == 0 {
		wd = 7
	}
	if !containsInt(st.BusinessDays, wd) {
		return true
	}
	return lt.Hour() < st.BusinessStart || lt.Hour() >= st.BusinessEnd
}

func containsInt(l []int, v int) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func changeCoversHost(c *Change, h *Host) bool {
	if c.Hosts == "" || c.Hosts == "*" {
		return true
	}
	for _, pat := range strings.Split(c.Hosts, ",") {
		pat = strings.TrimSpace(pat)
		if strings.HasPrefix(pat, "group:") {
			if strings.TrimPrefix(pat, "group:") == h.Group {
				return true
			}
		} else if globMatch(strings.ToLower(pat), strings.ToLower(h.Hostname)) {
			return true
		}
	}
	return false
}

// changeActiveAt evaluates one-off windows and recurring maintenance windows
// (daily, weekly, Nth weekday of the month — e.g. "Patch Tuesday").
func (a *App) changeActiveAt(c *Change, t time.Time) bool {
	const slack = 5 * time.Minute
	if c.Recurrence == "" {
		return !t.Before(c.Start.Add(-slack)) && !t.After(c.End.Add(slack))
	}
	if t.Before(c.Start.Add(-slack)) || (!c.RecurUntil.IsZero() && t.After(c.RecurUntil.Add(24*time.Hour))) {
		return false
	}
	loc := a.loc
	if loc == nil {
		loc = time.UTC
	}
	dur := c.End.Sub(c.Start)
	if dur <= 0 || dur > 24*time.Hour {
		dur = 4 * time.Hour
	}
	sl := c.Start.In(loc)
	lt := t.In(loc)
	for _, off := range []int{0, -1} {
		d := lt.AddDate(0, 0, off)
		occ := time.Date(d.Year(), d.Month(), d.Day(), sl.Hour(), sl.Minute(), 0, 0, loc)
		if occ.Before(c.Start.Add(-time.Minute)) || !recurMatches(c, occ) {
			continue
		}
		if !t.Before(occ.Add(-slack)) && !t.After(occ.Add(dur+slack)) {
			return true
		}
	}
	return false
}

func isoWeekday(t time.Time) int {
	if wd := int(t.Weekday()); wd != 0 {
		return wd
	}
	return 7
}

func recurMatches(c *Change, d time.Time) bool {
	switch c.Recurrence {
	case "daily":
		return true
	case "weekly":
		return containsInt(c.RecurDays, isoWeekday(d))
	case "monthly_nth":
		if len(c.RecurDays) == 0 || isoWeekday(d) != c.RecurDays[0] {
			return false
		}
		if c.RecurNth == -1 {
			return d.AddDate(0, 0, 7).Month() != d.Month()
		}
		return (d.Day()-1)/7+1 == c.RecurNth
	}
	return false
}

func (a *App) changeCovers(c *Change, h *Host, p string, t time.Time) bool {
	if c.State != "approved" {
		return false
	}
	if !a.changeActiveAt(c, t) {
		return false
	}
	if !changeCoversHost(c, h) {
		return false
	}
	return strings.TrimSpace(c.Paths) == "" || anyGlob(c.Paths, p)
}

func ruleMatches(r *Rule, e *Event) bool {
	m := r.Match
	if m.Path != "" && !globMatch(m.Path, e.Path) {
		return false
	}
	if m.Action != "" && m.Action != "any" && m.Action != e.Action {
		return false
	}
	if m.Process != "" && (e.Process == "" || !globMatch(m.Process, e.Process)) {
		return false
	}
	if m.User != "" && !strings.EqualFold(m.User, e.User) {
		return false
	}
	if m.Group != "" && m.Group != e.Group {
		return false
	}
	if m.Source != "" && m.Source != e.Source {
		return false
	}
	return m.Path != "" || m.Process != "" || m.User != "" || m.Source != ""
}

var actionLabel = map[string]string{
	"created": "création", "modified": "modification", "deleted": "suppression", "attributes": "changement d'attributs",
	"moved": "déplacement", "read": "lecture", "truncated": "troncature",
}

// processEvents evaluates a batch of normalised events for one host.
func (a *App) processEvents(h *Host, evs []*Event) {
	if len(evs) == 0 {
		return
	}
	s := a.Store
	st := a.Settings()
	var newAlerts []*Alert
	s.mu.Lock()
	profiles := a.profilesFor(h)
	for _, e := range evs {
		if a.isDuplicate(h, e) {
			continue
		}
		content, prevContent := e.content, e.prevContent
		merged := false
		if t := a.mergeTarget(h, e); t != nil {
			e, merged = t, true
		}
		if !a.evaluate(h, e, profiles, st) {
			continue
		}
		if e.Suppressed && !st.KeepSuppressed {
			continue // known noise: counted on the rule, not stored
		}
		if merged {
			s.UpdateEvent(e)
		} else {
			s.AppendEvent(e)
		}
		a.hub.Publish("event", e)
		if (e.Source == "db" || e.Source == "ssh") && int64(len(content)) <= int64(st.ContentMaxKB)*1024 {
			// definitions of database objects come with the event: previous
			// version first, so that the console shows the difference
			if prevContent != "" && e.Action == "modified" {
				a.storeVersion(h, e.Path, []byte(prevContent), &Carve{})
			}
			if content != "" && !e.Suppressed {
				if v := a.storeVersion(h, e.Path, []byte(content), &Carve{RefID: e.ID}); v != nil {
					if al := a.linkVersion(h, v, e.ID); al != nil {
						newAlerts = append(newAlerts, al)
					}
				}
			}
		} else if e.VersionID == "" && !e.Suppressed && e.Source != "db" && e.Source != "ssh" {
			a.requestContent(h, e)
		}
		if (e.Authorized || e.Suppressed) && e.Reputation != "malicious" {
			if e.Authorized {
				a.queueAutoPromotion(e)
			}
			continue
		}
		if e.AlertID == "" && e.Process == "" && (h.Platform == "linux" || h.RealtimeSensor) && e.Source != "baseline" && !merged {
			// Wait briefly for process attribution from audit/eBPF before deciding.
			a.deferAlert(e.ID, h.ID)
			continue
		}
		if e.AlertID != "" {
			if al := s.Alerts[e.AlertID]; al != nil {
				if e.Risk > al.Risk {
					al.Risk = e.Risk
				}
				if sevRank(e.Severity) > sevRank(al.Severity) {
					al.Severity = e.Severity
				}
				al.Mitre = uniq(append(al.Mitre, e.Mitre...))
				al.Analysis = a.analyze(al, h)
				s.Put("alerts", al.ID, al)
				a.hub.Publish("alert", al)
			}
			continue
		}
		if al := a.alertDecision(h, e, st); al != nil {
			newAlerts = append(newAlerts, al)
		}
	}
	s.mu.Unlock()
	a.afterAlerts(newAlerts, st)
}

// alertDecision raises or aggregates an alert for a qualifying event and
// returns the alert when it is new. Caller holds s.mu.
func (a *App) alertDecision(h *Host, e *Event, st *Settings) *Alert {
	s := a.Store
	if e.AlertID != "" || ((e.Authorized || e.Suppressed) && e.Reputation != "malicious") {
		return nil
	}
	escalated := e.Reputation == "malicious"
	for _, rid := range e.Rules {
		if r := s.Rules[rid]; r != nil && r.Effect == "escalate" {
			escalated = true
		}
	}
	if e.Risk < st.RiskThreshold && !escalated {
		return nil
	}
	al, created := a.upsertAlert(h, e, st)
	if al == nil {
		return nil
	}
	e.AlertID = al.ID
	s.UpdateEvent(e)
	if created {
		return al
	}
	return nil
}

type deferred struct {
	eventID, hostID string
	due             time.Time
}

func (a *App) deferAlert(eventID, hostID string) {
	a.deferMu.Lock()
	a.deferred = append(a.deferred, deferred{eventID, hostID, time.Now().Add(15 * time.Second)})
	a.deferMu.Unlock()
}

// FlushDeferred decides alerts whose correlation window has elapsed.
func (a *App) FlushDeferred(force bool) {
	a.deferMu.Lock()
	var due, keep []deferred
	for _, d := range a.deferred {
		if force || time.Now().After(d.due) {
			due = append(due, d)
		} else {
			keep = append(keep, d)
		}
	}
	a.deferred = keep
	a.deferMu.Unlock()
	if len(due) == 0 {
		return
	}
	st := a.Settings()
	var created []*Alert
	a.Store.mu.Lock()
	for _, d := range due {
		h, e := a.Store.Hosts[d.hostID], a.Store.EventByID(d.eventID)
		if h == nil || e == nil {
			continue
		}
		if al := a.alertDecision(h, e, st); al != nil {
			created = append(created, al)
		}
	}
	a.Store.mu.Unlock()
	a.afterAlerts(created, st)
}

func (a *App) afterAlerts(newAlerts []*Alert, st *Settings) {
	for _, al := range newAlerts {
		a.Store.mu.RLock()
		a.hub.Publish("alert", al)
		snap := *al
		if al.Analysis != nil {
			an := *al.Analysis
			snap.Analysis = &an
		}
		a.Store.mu.RUnlock()
		go a.notify(&snap)
		if st.AutoInvestigate && sevRank(al.Severity) >= 3 {
			a.autoInvestigate(al)
		}
		if st.LLMEndpoint != "" {
			go a.enrichWithLLM(al.ID)
		}
	}
}

func actionFamily(a string) string {
	switch a {
	case "read", "blocked", "ransomware":
		return a // a refused write or a ransomware verdict is never the same event as a change
	case "deleted":
		// a deletion and a write are opposite facts: a Git drift check that
		// found the file missing must not absorb the agent's creation of it
		// seconds later (the deployment would read as a deletion)
		return a
	}
	return "write"
}

// isDuplicate drops repeated notifications of the very same write (inotify
// emits several events per save) from the same sensor.
func (a *App) isDuplicate(h *Host, e *Event) bool {
	dup := false
	a.Store.RecentForHost(h.ID, 30*time.Second, func(x *Event) bool {
		if x.Path == e.Path && strings.HasPrefix(x.Source, e.Source) && x.SHA256 == e.SHA256 && e.SHA256 != "" &&
			(x.Action == e.Action || (x.Action == "created" && e.Action == "modified")) {
			d := x.TS.Sub(e.TS)
			if d > -10*time.Second && d < 10*time.Second {
				dup = true
				return true
			}
		}
		return false
	})
	return dup
}

// mergeTarget de-duplicates the same operation reported by several sensors
// (inotify/NTFS hash data + audit/eBPF process attribution) into one event.
func (a *App) mergeTarget(h *Host, e *Event) *Event {
	var target *Event
	a.Store.RecentForHost(h.ID, 30*time.Second, func(x *Event) bool {
		if x.Path != e.Path || x.Source == e.Source || actionFamily(x.Action) != actionFamily(e.Action) {
			return false
		}
		if strings.HasPrefix(x.Source, "agent") && strings.HasPrefix(e.Source, "agent") {
			return false // two channels of the same native agent report distinct facts
		}
		d := x.TS.Sub(e.TS)
		if d < -20*time.Second || d > 20*time.Second {
			return false
		}
		target = x
		return true
	})
	if target == nil {
		return nil
	}
	if target.Process == "" && e.Process != "" {
		target.Process, target.PID, target.UID, target.User = e.Process, e.PID, nz(e.UID, target.UID), nz(e.User, target.User)
		target.ParentProc, target.Cmdline, target.Container = e.ParentProc, e.Cmdline, e.Container
	}
	if target.SHA256 == "" {
		target.SHA256, target.Size, target.Mode = e.SHA256, e.Size, nz(e.Mode, target.Mode)
	}
	target.Blocked = target.Blocked || e.Blocked
	target.Findings = append(target.Findings, e.Findings...)
	target.Changes = uniq(append(target.Changes, e.Changes...))
	if target.Meta == nil {
		target.Meta, target.PrevMeta = e.Meta, e.PrevMeta
	}
	if target.Package == nil {
		target.Package = e.Package
	}
	if target.Signature == nil {
		target.Signature = e.Signature
	}
	if target.Identity == nil {
		target.Identity = e.Identity
	}
	if !strings.Contains(target.Source, e.Source) {
		target.Source += "+" + e.Source
	}
	return target
}

// evaluate enriches an event; returns false when the event must be dropped.
// Caller holds s.mu.
func (a *App) evaluate(h *Host, e *Event, profiles []*Profile, st *Settings) bool {
	if e.ID == "" {
		e.ID = newEventID()
	}
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	if e.Received.IsZero() {
		e.Received = time.Now().UTC()
	}
	e.HostID, e.Hostname, e.Group = h.ID, h.Hostname, h.Group
	// Derived fields are recomputed from scratch (idempotent re-evaluation).
	e.Rules, e.Mitre, e.Reasons, e.Suppressed = nil, nil, nil, false
	e.Criticality, e.Category, e.ProfileID = 0, "", ""
	wasAuthorized := e.ChangeRef != ""
	e.Authorized, e.ChangeRef = false, ""

	matched := false
	for _, p := range profiles {
		excluded := false
		for _, x := range p.Excludes {
			if pathMatchesSpec(x, e.Path) || x == e.Path {
				excluded = true
				break
			}
		}
		if excluded {
			return false
		}
		for _, ps := range p.Paths {
			if pathMatchesSpec(ps.Path, e.Path) && ps.Criticality >= e.Criticality {
				e.Criticality, e.Category, e.ProfileID, matched = ps.Criticality, ps.Category, p.ID, true
			}
		}
		for _, lp := range p.LogPaths {
			if pathMatchesSpec(lp, e.Path) {
				e.Criticality, e.Category, e.ProfileID, matched = 4, "Journaux d'audit (PCI 10.3.4)", p.ID, true
			}
		}
		if e.Source == "registry" {
			for _, rk := range p.Registry {
				if pathMatchesSpec(rk, e.Path) {
					e.Criticality, e.Category, e.ProfileID, matched = 4, "Registre de persistance", p.ID, true
				}
			}
		}
	}
	if h.Platform == "web" {
		e.Criticality, e.Category, matched = 4, "Page de paiement (PCI 6.4.3 / 11.6.1)", true
	}
	if e.Source == "intel" && !matched {
		e.Criticality, e.Category, matched = 3, "Renseignement sur la menace", true
	}
	if e.Action == "read" && !matched {
		e.Criticality, e.Category, matched = 4, "Lecture de fichier sensible", true
	}
	if e.Source == "ssh" && !matched {
		e.Criticality, e.Category, matched = 4, "Configuration réseau", true
	}
	if e.Source == "db" && !matched {
		e.Criticality, e.Category, matched = dbCriticality(e.Path), "Base de données — "+dbKindFR(e.Path), true
	}
	if !matched {
		if e.Category == "" {
			e.Category = "Hors profil"
		}
		if e.Criticality == 0 {
			e.Criticality = 2
		}
	}

	var reasons []string
	risk := e.Criticality * 12
	reasons = append(reasons, fmt.Sprintf("Criticité du chemin %d/4 (%s)", e.Criticality, e.Category))
	if e.Action == "read" {
		risk = e.Criticality * 6
	}
	if h.Criticality >= 3 {
		risk += 5
		reasons = append(reasons, "Actif métier critique")
	}

	for _, c := range a.Store.Changes {
		if a.changeCovers(c, h, e.Path, e.TS) {
			e.Authorized, e.ChangeRef = true, c.Ref
			if !wasAuthorized {
				c.Matched++
				a.Store.Put("changes", c.ID, c)
			}
			break
		}
	}
	a.gitRisk(h, e, &risk, &reasons)
	if !e.Authorized && e.Action != "read" {
		risk += 20
		reasons = append(reasons, "Aucun changement approuvé ne couvre cette modification")
	}
	if e.OffHours = a.isOffHours(e.TS); e.OffHours && e.Action != "read" {
		risk += 10
		reasons = append(reasons, "Hors des heures ouvrées")
	}
	if isSuspiciousProc(e.Process) {
		risk += 10
		reasons = append(reasons, "Processus interpréteur/réseau : "+procBase(e.Process))
	}
	if e.Action == "read" && (strings.HasPrefix(e.Source, "agent") || e.Source == "ebpf") && e.Process != "" {
		risk += 30
		reasons = append(reasons, "Lecture d'un fichier sensible surveillé par un programme non autorisé")
		e.Mitre = append(e.Mitre, "T1005")
	}
	if e.Action == "deleted" && e.Criticality >= 3 {
		risk += 10
		reasons = append(reasons, "Suppression d'un fichier critique")
	}

	minSev := ""
	if e.Source == "db" {
		dbRisk(e, &risk, &minSev, &reasons)
	}
	if e.Source == "ssh" {
		netRisk(e, &risk, &minSev, &reasons)
	}
	identityRisk(e, &risk, &minSev, &reasons)
	noWaive := findingsRisk(e, &risk, &minSev, &reasons)
	inventoryRisk(h, e, profiles, &risk, &minSev, &reasons)
	for _, r := range a.Store.Rules {
		if !r.Enabled || !ruleMatches(r, e) {
			continue
		}
		r.Hits++
		e.Rules = append(e.Rules, r.ID)
		e.Mitre = append(e.Mitre, r.Mitre...)
		switch r.Effect {
		case "suppress":
			e.Suppressed = true
			reasons = append(reasons, "Supprimé par la règle « "+r.Name+" »")
		case "escalate":
			risk += r.RiskBoost
			if sevRank(r.Severity) > sevRank(minSev) {
				minSev = r.Severity
			}
			reasons = append(reasons, "Règle « "+r.Name+" »")
		default:
			risk += r.RiskBoost
			reasons = append(reasons, fmt.Sprintf("Règle « %s » (%+d)", r.Name, r.RiskBoost))
		}
	}
	a.applyReputation(e, &risk, &minSev, &reasons)
	a.provenanceRisk(e, &risk, &reasons)
	a.campaignRisk(h, e, &risk, &minSev, &reasons)
	a.noiseRisk(e, &risk, &reasons)
	if e.Action == "exfiltration" {
		risk, minSev, e.Reputation = 100, "critical", "malicious"
		e.Mitre = append(e.Mitre, "T1056.003", "T1041", "T1059.007")
		reasons = append(reasons, "Numéro de carte de test transmis à une destination non autorisée (e-skimming)")
	}
	e.Mitre = uniq(e.Mitre)
	if e.Blocked {
		if e.Source == "agent:protection" {
			reasons = append(reasons, "Écriture refusée par la protection du fichier (verrou de l'agent)")
		} else {
			reasons = append(reasons, "Opération bloquée par le capteur noyau")
		}
	}
	e.Risk = clamp(risk, 0, 100)
	if e.Authorized && noWaive {
		reasons = append(reasons, "Le changement "+e.ChangeRef+" couvre ce chemin mais ne justifie pas ce constat")
	} else if e.Authorized && e.Reputation != "malicious" {
		e.Risk = clamp(e.Risk, 0, 15)
		reasons = append(reasons, "Couvert par le changement "+e.ChangeRef)
		minSev = ""
	}
	e.Severity = sevFromRisk(e.Risk)
	if sevRank(minSev) > sevRank(e.Severity) {
		e.Severity = minSev
	}
	e.Reasons = reasons
	return true
}

func (a *App) nextAlertSeq() int {
	a.alertSeq++
	return a.alertSeq
}

// upsertAlert aggregates events on the same host+path. Caller holds s.mu.
func (a *App) upsertAlert(h *Host, e *Event, st *Settings) (*Alert, bool) {
	s := a.Store
	window := time.Duration(st.AggregateMins) * time.Minute
	open := func(al *Alert) bool {
		return al != nil && al.HostID == h.ID && al.Path == e.Path && (al.Status == "new" || al.Status == "acknowledged" || al.Status == "investigating") &&
			time.Since(al.UpdatedAt) < window && s.Alerts[al.ID] == al
	}
	if a.alertIdx == nil {
		// built once from the stored alerts, then kept up to date here
		a.alertIdx = map[string]*Alert{}
		for _, al := range s.Alerts {
			k := al.HostID + "\x00" + al.Path
			if cur := a.alertIdx[k]; cur == nil || al.UpdatedAt.After(cur.UpdatedAt) {
				a.alertIdx[k] = al
			}
		}
	}
	key := h.ID + "\x00" + e.Path
	for _, al := range []*Alert{a.alertIdx[key]} {
		if open(al) {
			al.EventIDs = append(al.EventIDs, e.ID)
			if len(al.EventIDs) > 500 {
				al.EventIDs = al.EventIDs[len(al.EventIDs)-500:]
			}
			al.Count++
			al.UpdatedAt = time.Now().UTC()
			if e.Risk > al.Risk {
				al.Risk = e.Risk
			}
			if sevRank(e.Severity) > sevRank(al.Severity) {
				al.Severity = e.Severity
			}
			al.Mitre = uniq(append(al.Mitre, e.Mitre...))
			al.Rules = uniq(append(al.Rules, e.Rules...))
			al.Analysis = a.analyze(al, h)
			s.Put("alerts", al.ID, al)
			a.hub.Publish("alert", al)
			return al, false
		}
	}
	title := ""
	for _, rid := range e.Rules {
		if r := s.Rules[rid]; r != nil && r.RiskBoost > 0 {
			title = r.Name
			break
		}
	}
	if title == "" && e.Action == "exfiltration" {
		title = "Exfiltration de données de carte — e-skimming détecté par le client synthétique"
	}
	if title == "" {
		verb := actionLabel[e.Action]
		if verb == "" {
			verb = "modification"
		}
		adj := " non autorisée — "
		if verb == "déplacement" || verb == "changement d'attributs" {
			adj = " non autorisé — " // masculine nouns
		}
		title = strings.ToUpper(verb[:1]) + verb[1:] + adj + e.Category
	}
	now := time.Now().UTC()
	al := &Alert{
		ID: newID("alr"), Seq: a.nextAlertSeq(), CreatedAt: now, UpdatedAt: now, HostID: h.ID, Hostname: h.Hostname, Group: h.Group,
		Title: title, Path: e.Path, Category: e.Category, Severity: e.Severity, Risk: e.Risk, Status: "new",
		EventIDs: []string{e.ID}, Count: 1, Mitre: e.Mitre, Rules: e.Rules,
	}
	al.Analysis = a.analyze(al, h)
	s.Alerts[al.ID] = al
	s.Put("alerts", al.ID, al)
	a.alertIdx[key] = al
	if len(a.alertIdx) > 500000 {
		a.alertIdx = nil // rebuilt from the stored alerts at the next event
	}
	return al, true
}

// reconcileChange retroactively authorises events and closes alerts covered by
// a newly approved change (typical when the ticket is approved after the fact).
func (a *App) reconcileChange(c *Change) (events int, alerts int) {
	if c.State != "approved" {
		return 0, 0
	}
	s := a.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	touched := map[string]bool{}
	for _, e := range s.Events(func(e *Event) bool {
		return !e.Authorized && a.changeActiveAt(c, e.TS)
	}, 0) {
		h := s.Hosts[e.HostID]
		if h == nil || !a.changeCovers(c, h, e.Path, e.TS) {
			continue
		}
		e.Authorized, e.ChangeRef = true, c.Ref
		e.Risk = clamp(e.Risk, 0, 15)
		e.Severity = sevFromRisk(e.Risk)
		e.Reasons = append(e.Reasons, "Régularisé a posteriori par "+c.Ref)
		s.UpdateEvent(e)
		events++
		if e.AlertID != "" {
			touched[e.AlertID] = true
		}
	}
	for id := range touched {
		al := s.Alerts[id]
		if al == nil || al.Status == "resolved" || al.Status == "false_positive" || al.Status == "authorized" {
			continue
		}
		all := true
		for _, eid := range al.EventIDs {
			if ev := s.EventByID(eid); ev != nil && !ev.Authorized {
				all = false
				break
			}
		}
		if all {
			al.Status, al.Resolution, al.TicketRef = "authorized", "Régularisé par le changement "+c.Ref, c.Ref
			al.ResolvedAt, al.UpdatedAt = time.Now().UTC(), time.Now().UTC()
			al.Notes = append(al.Notes, Note{TS: time.Now().UTC(), Author: "agent", Text: "Alerte close automatiquement : changement " + c.Ref + " approuvé."})
			s.Put("alerts", al.ID, al)
			a.hub.Publish("alert", al)
			alerts++
		}
	}
	c.Matched += events
	s.Put("changes", c.ID, c)
	return
}
