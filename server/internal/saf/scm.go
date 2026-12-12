// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — configuration assessment (SCM): results, score,
// drift, exceptions and reports.

package saf

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"
)

// SCMOutcome is the latest result of one check on one host.
type SCMOutcome struct {
	Status   string    `json:"status"` // pass | fail | na | error
	Evidence string    `json:"evidence,omitempty"`
	Since    time.Time `json:"since"` // status unchanged since
}

// SCMPoint is one point of the score history.
type SCMPoint struct {
	At    time.Time `json:"at"`
	Score int       `json:"score"`
	Fail  int       `json:"fail"`
}

// SCMDrift is a status change of one check.
type SCMDrift struct {
	At    time.Time `json:"at"`
	Check string    `json:"check"`
	From  string    `json:"from"`
	To    string    `json:"to"`
}

// HostAssessment is the configuration state of one host.
type HostAssessment struct {
	HostID    string                `json:"host_id"`
	Hostname  string                `json:"hostname"`
	Group     string                `json:"group"`
	Platform  string                `json:"platform"`
	Benchmark string                `json:"benchmark"`
	Version   string                `json:"version"`
	At        time.Time             `json:"at"`
	Millis    int64                 `json:"ms"`
	Runs      int                   `json:"runs"`
	Results   map[string]SCMOutcome `json:"results"`
	History   []SCMPoint            `json:"history"`
	Drift     []SCMDrift            `json:"drift"`
}

// SCMException is an accepted deviation (risk acceptance), with an end date.
type SCMException struct {
	ID         string    `json:"id"`
	Check      string    `json:"check"`
	Scope      string    `json:"scope"` // * | group:<name> | host:<hostname glob>
	Reason     string    `json:"reason"`
	Until      time.Time `json:"until"`
	By         string    `json:"by"`
	At         time.Time `json:"at"`
	ApprovedBy string    `json:"approved_by,omitempty"`
}

// SCMScore summarises a host after exceptions.
type SCMScore struct {
	Score    int `json:"score"`
	Pass     int `json:"pass"`
	Fail     int `json:"fail"`
	NA       int `json:"na"`
	Errors   int `json:"errors"`
	Excepted int `json:"excepted"`
	High     int `json:"fail_high"` // failed checks of high severity
}

// assessmentFor builds the assessment part of a signed policy.
func (a *App) assessmentFor(h *Host, p AgentPolicy) map[string]any {
	if p.NoAssessment {
		return nil
	}
	b := benchmarkFor(h.Platform)
	if b == nil {
		return nil
	}
	type wire struct {
		ID string `json:"id"`
		SCMTest
	}
	checks := make([]wire, 0, len(b.Checks))
	for _, c := range b.Checks {
		checks = append(checks, wire{c.ID, c.Test})
	}
	return map[string]any{"benchmark": b.ID, "version": b.Version, "interval_minutes": 60 * nzI(p.AssessHours, 12), "checks": checks}
}

func nzI(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

// exceptionFor returns the active exception covering a check on a host.
func exceptionFor(st *Settings, h *HostAssessment, check string, now time.Time) *SCMException {
	for i := range st.SCMExceptions {
		x := &st.SCMExceptions[i]
		if x.Check != check && x.Check != "*" {
			continue
		}
		if !x.Until.IsZero() && now.After(x.Until) {
			continue
		}
		switch {
		case x.Scope == "" || x.Scope == "*":
			return x
		case strings.HasPrefix(x.Scope, "group:") && strings.EqualFold(strings.TrimPrefix(x.Scope, "group:"), h.Group):
			return x
		case strings.HasPrefix(x.Scope, "host:"):
			if ok, _ := path.Match(strings.ToLower(strings.TrimPrefix(x.Scope, "host:")), strings.ToLower(h.Hostname)); ok {
				return x
			}
		}
	}
	return nil
}

// effective returns the status after exceptions.
func effective(st *Settings, h *HostAssessment, id string, o SCMOutcome, now time.Time) string {
	if o.Status == "fail" && exceptionFor(st, h, id, now) != nil {
		return "exception"
	}
	return o.Status
}

func scoreOf(st *Settings, h *HostAssessment, now time.Time) SCMScore {
	var s SCMScore
	b := Benchmarks()[h.Benchmark]
	for id, o := range h.Results {
		switch effective(st, h, id, o, now) {
		case "pass":
			s.Pass++
		case "fail":
			s.Fail++
			if b != nil && b.Check(id) != nil && b.Check(id).Severity == "high" {
				s.High++
			}
		case "na":
			s.NA++
		case "error":
			s.Errors++
		case "exception":
			s.Excepted++
		}
	}
	if s.Pass+s.Fail > 0 {
		s.Score = (100*s.Pass + (s.Pass+s.Fail)/2) / (s.Pass + s.Fail)
	}
	return s
}

// onAssessment records the results sent by an agent and raises an alert on
// regressions (a check that was compliant and is no longer).
func (a *App) onAssessment(h *Host, cols map[string]any) {
	b := Benchmarks()[str(cols["benchmark"])]
	if b == nil {
		return
	}
	raw, _ := json.Marshal(cols["results"])
	var res []struct {
		ID       string `json:"id"`
		Status   string `json:"status"`
		Evidence string `json:"evidence"`
	}
	if json.Unmarshal(raw, &res) != nil || len(res) == 0 {
		return
	}
	now := time.Now().UTC()
	st := a.Settings()
	a.Store.mu.Lock()
	ha := a.Store.Assess[h.ID]
	first := ha == nil || ha.Benchmark != b.ID
	if first {
		ha = &HostAssessment{HostID: h.ID, Results: map[string]SCMOutcome{}}
	}
	ha.Hostname, ha.Group, ha.Platform, ha.Benchmark, ha.Version = h.Hostname, h.Group, h.Platform, b.ID, str(cols["version"])
	ha.At, ha.Millis = now, atoi64(cols["ms"])
	ha.Runs++
	var regressions []SCMDrift
	seen := map[string]bool{}
	for _, r := range res {
		if b.Check(r.ID) == nil {
			continue
		}
		switch r.Status {
		case "pass", "fail", "na", "error":
		default:
			r.Status = "error"
		}
		seen[r.ID] = true
		prev, had := ha.Results[r.ID]
		o := SCMOutcome{Status: r.Status, Evidence: r.Evidence, Since: now}
		if had && prev.Status == r.Status {
			o.Since = prev.Since
		}
		if had && prev.Status != r.Status && (prev.Status == "pass" || r.Status == "pass") {
			d := SCMDrift{At: now, Check: r.ID, From: prev.Status, To: r.Status}
			ha.Drift = append(ha.Drift, d)
			if prev.Status == "pass" && r.Status == "fail" && exceptionFor(st, ha, r.ID, now) == nil {
				regressions = append(regressions, d)
			}
		}
		ha.Results[r.ID] = o
	}
	for id := range ha.Results {
		if !seen[id] {
			delete(ha.Results, id) // check withdrawn from the benchmark
		}
	}
	if len(ha.Drift) > 200 {
		ha.Drift = ha.Drift[len(ha.Drift)-200:]
	}
	sc := scoreOf(st, ha, now)
	ha.History = append(ha.History, SCMPoint{At: now, Score: sc.Score, Fail: sc.Fail})
	if len(ha.History) > 120 {
		ha.History = ha.History[len(ha.History)-120:]
	}
	a.Store.Assess[h.ID] = ha
	a.Store.Put("assessments", h.ID, ha)
	var al *Alert
	if len(regressions) > 0 && !first {
		al = a.driftAlert(h, b, ha, regressions)
	}
	a.Store.mu.Unlock()
	a.Audit("agent", h.IP, "scm.assessment", h.Hostname, fmt.Sprintf("%s : score %d %%, %d non conforme(s), %d régression(s)", b.ID, sc.Score, sc.Fail, len(regressions)))
	a.hub.Publish("scm", map[string]any{"host_id": h.ID, "score": sc.Score})
	if al != nil {
		a.afterAlerts([]*Alert{al}, st)
	}
}

// driftAlert raises one alert for the regressions of a run. Caller holds s.mu.
func (a *App) driftAlert(h *Host, b *SCMBenchmark, ha *HostAssessment, regs []SCMDrift) *Alert {
	now := time.Now().UTC()
	risk, sev := 45, "medium"
	var lines, actions []string
	for _, r := range regs {
		c := b.Check(r.Check)
		if c.Severity == "high" {
			risk, sev = 70, "high"
		}
		lines = append(lines, fmt.Sprintf("%s — %s (%s)", c.ID, c.Title, ha.Results[r.Check].Evidence))
		actions = append(actions, c.ID+" : "+c.Remediation)
	}
	title := "Dérive de configuration : " + b.Check(regs[0].Check).Title
	if len(regs) > 1 {
		title = fmt.Sprintf("Dérive de configuration : %d contrôles ne sont plus conformes", len(regs))
	}
	al := &Alert{ID: newID("alr"), Seq: a.nextAlertSeq(), CreatedAt: now, UpdatedAt: now, HostID: h.ID, Hostname: h.Hostname, Group: h.Group,
		Title: title, Path: "scm:" + b.ID, Category: "Conformité de configuration", Severity: sev, Risk: risk, Status: "new", Count: len(regs),
		Mitre: []string{"T1562", "T1112"}, Kind: "config"}
	al.Analysis = &Analysis{Verdict: "needs_review", Confidence: 80, GeneratedBy: "scm", GeneratedAt: now,
		Summary:  fmt.Sprintf("Sur %s, %d contrôle(s) du référentiel « %s » conforme(s) lors de l'évaluation précédente ne le sont plus. Un affaiblissement de configuration hors changement autorisé est soit une erreur d'exploitation, soit la préparation d'une attaque (désactivation de défenses).", h.Hostname, len(regs), b.Title),
		Evidence: lines, Actions: append([]string{"Rattacher la modification à un changement autorisé, sinon la traiter comme un incident."}, actions...)}
	a.Store.Alerts[al.ID] = al
	a.Store.Put("alerts", al.ID, al)
	return al
}

// ---------------------------------------------------------------- API

type scmHostRow struct {
	HostID    string    `json:"host_id"`
	Hostname  string    `json:"hostname"`
	Group     string    `json:"group"`
	Platform  string    `json:"platform"`
	Benchmark string    `json:"benchmark"`
	At        time.Time `json:"at"`
	Stale     bool      `json:"stale"`
	SCMScore
	Trend []int `json:"trend"`
}

type scmCheckRow struct {
	SCMCheckDef
	Benchmark string `json:"benchmark"`
	Pass      int    `json:"pass"`
	Fail      int    `json:"fail"`
	NA        int    `json:"na"`
	Errors    int    `json:"errors"`
	Excepted  int    `json:"excepted"`
}

// scmView computes the fleet view (filtered by benchmark and group).
func (a *App) scmView(bench, group string) ([]scmHostRow, []scmCheckRow) {
	st := a.Settings()
	now := time.Now().UTC()
	rowsByCheck := map[string]*scmCheckRow{}
	var order []string
	for _, b := range sortedBenchmarks() {
		if bench != "" && b.ID != bench {
			continue
		}
		for _, c := range b.Checks {
			rowsByCheck[c.ID] = &scmCheckRow{SCMCheckDef: c, Benchmark: b.ID}
			order = append(order, c.ID)
		}
	}
	var hosts []scmHostRow
	a.Store.mu.RLock()
	for _, ha := range a.Store.Assess {
		if (bench != "" && ha.Benchmark != bench) || (group != "" && ha.Group != group) || a.Store.Hosts[ha.HostID] == nil {
			continue
		}
		sc := scoreOf(st, ha, now)
		row := scmHostRow{HostID: ha.HostID, Hostname: ha.Hostname, Group: ha.Group, Platform: ha.Platform, Benchmark: ha.Benchmark, At: ha.At, SCMScore: sc,
			Stale: now.Sub(ha.At) > 72*time.Hour}
		for i := max(0, len(ha.History)-20); i < len(ha.History); i++ {
			row.Trend = append(row.Trend, ha.History[i].Score)
		}
		hosts = append(hosts, row)
		for id, o := range ha.Results {
			cr := rowsByCheck[id]
			if cr == nil {
				continue
			}
			switch effective(st, ha, id, o, now) {
			case "pass":
				cr.Pass++
			case "fail":
				cr.Fail++
			case "na":
				cr.NA++
			case "error":
				cr.Errors++
			case "exception":
				cr.Excepted++
			}
		}
	}
	a.Store.mu.RUnlock()
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].Score != hosts[j].Score {
			return hosts[i].Score < hosts[j].Score
		}
		return hosts[i].Hostname < hosts[j].Hostname
	})
	checks := make([]scmCheckRow, 0, len(order))
	for _, id := range order {
		checks = append(checks, *rowsByCheck[id])
	}
	return hosts, checks
}

func sortedBenchmarks() []*SCMBenchmark {
	var out []*SCMBenchmark
	for _, b := range Benchmarks() {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (a *App) apiSCM(w http.ResponseWriter, r *http.Request) {
	bench, group := r.URL.Query().Get("benchmark"), r.URL.Query().Get("group")
	hosts, checks := a.scmView(bench, group)
	if hosts == nil {
		hosts = []scmHostRow{} // the console expects a list, even before any assessment
	}
	var benches []map[string]any
	for _, b := range sortedBenchmarks() {
		benches = append(benches, map[string]any{"id": b.ID, "title": b.Title, "platform": b.Platform, "description": b.Description, "version": b.Version, "checks": len(b.Checks)})
	}
	tot := SCMScore{}
	sum := 0
	for _, h := range hosts {
		sum += h.Score
		tot.Pass, tot.Fail, tot.Excepted, tot.High = tot.Pass+h.Pass, tot.Fail+h.Fail, tot.Excepted+h.Excepted, tot.High+h.High
	}
	if len(hosts) > 0 {
		tot.Score = (sum + len(hosts)/2) / len(hosts)
	}
	// agents without results (assessment pending or disabled)
	pending := 0
	a.Store.mu.RLock()
	for _, h := range a.Store.Hosts {
		if h.AgentKind == "native" && a.Store.Assess[h.ID] == nil && (group == "" || h.Group == group) {
			pending++
		}
	}
	a.Store.mu.RUnlock()
	writeJSON(w, 200, map[string]any{"benchmarks": benches, "hosts": hosts, "checks": checks, "total": tot, "pending": pending,
		"exceptions": a.Settings().SCMExceptions})
}

func (a *App) apiSCMHost(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st := a.Settings()
	now := time.Now().UTC()
	a.Store.mu.RLock()
	ha := a.Store.Assess[id]
	var cp HostAssessment
	if ha != nil {
		cp = *ha
		cp.Results = make(map[string]SCMOutcome, len(ha.Results))
		for k, v := range ha.Results {
			cp.Results[k] = v
		}
		cp.History = append([]SCMPoint(nil), ha.History...)
		cp.Drift = append([]SCMDrift(nil), ha.Drift...)
	}
	a.Store.mu.RUnlock()
	if ha == nil {
		writeJSON(w, 404, map[string]any{"error": "aucune évaluation de configuration pour cet hôte"})
		return
	}
	b := Benchmarks()[cp.Benchmark]
	type item struct {
		SCMCheckDef
		SCMOutcome
		Effective string        `json:"effective"`
		Exception *SCMException `json:"exception,omitempty"`
	}
	var items []item
	for _, c := range b.Checks {
		o, ok := cp.Results[c.ID]
		if !ok {
			continue
		}
		it := item{SCMCheckDef: c, SCMOutcome: o, Effective: effective(st, &cp, c.ID, o, now)}
		if it.Effective == "exception" {
			it.Exception = exceptionFor(st, &cp, c.ID, now)
		}
		items = append(items, it)
	}
	writeJSON(w, 200, map[string]any{"assessment": cp, "score": scoreOf(st, &cp, now), "benchmark": map[string]any{"id": b.ID, "title": b.Title, "version": b.Version},
		"items": items, "outdated": cp.Version != b.Version})
}

func (a *App) apiSCMCheck(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var def *SCMCheckDef
	for _, b := range Benchmarks() {
		if c := b.Check(id); c != nil {
			def = c
		}
	}
	if def == nil {
		writeJSON(w, 404, map[string]any{"error": "contrôle inconnu"})
		return
	}
	st := a.Settings()
	now := time.Now().UTC()
	type hrow struct {
		HostID    string    `json:"host_id"`
		Hostname  string    `json:"hostname"`
		Group     string    `json:"group"`
		Status    string    `json:"status"`
		Evidence  string    `json:"evidence"`
		Since     time.Time `json:"since"`
		Exception string    `json:"exception,omitempty"`
	}
	var rows []hrow
	a.Store.mu.RLock()
	for _, ha := range a.Store.Assess {
		o, ok := ha.Results[id]
		if !ok || a.Store.Hosts[ha.HostID] == nil {
			continue
		}
		hr := hrow{HostID: ha.HostID, Hostname: ha.Hostname, Group: ha.Group, Status: effective(st, ha, id, o, now), Evidence: o.Evidence, Since: o.Since}
		if x := exceptionFor(st, ha, id, now); x != nil && o.Status == "fail" {
			hr.Exception = x.Reason
		}
		rows = append(rows, hr)
	}
	a.Store.mu.RUnlock()
	rank := map[string]int{"fail": 0, "error": 1, "exception": 2, "pass": 3, "na": 4}
	sort.Slice(rows, func(i, j int) bool {
		if rank[rows[i].Status] != rank[rows[j].Status] {
			return rank[rows[i].Status] < rank[rows[j].Status]
		}
		return rows[i].Hostname < rows[j].Hostname
	})
	writeJSON(w, 200, map[string]any{"check": def, "hosts": rows})
}

// apiSCMException adds an accepted deviation. It weakens the control: four
// eyes when enabled.
func (a *App) apiSCMException(w http.ResponseWriter, r *http.Request) {
	var x SCMException
	if readJSON(r, &x) != nil {
		bad(w, "requête invalide")
		return
	}
	x.Reason = strings.TrimSpace(x.Reason)
	known := x.Check == "*"
	for _, b := range Benchmarks() {
		known = known || b.Check(x.Check) != nil
	}
	switch {
	case !known:
		bad(w, "contrôle inconnu")
		return
	case len(x.Reason) < 10:
		bad(w, "justification obligatoire (10 caractères au moins)")
		return
	case x.Until.IsZero() || x.Until.Before(time.Now()) || x.Until.After(time.Now().AddDate(1, 0, 1)):
		bad(w, "date de fin obligatoire, dans les 12 mois")
		return
	case x.Scope != "*" && !strings.HasPrefix(x.Scope, "group:") && !strings.HasPrefix(x.Scope, "host:"):
		bad(w, "portée : *, group:<groupe> ou host:<nom>")
		return
	case x.Check == "*" && x.Scope == "*":
		bad(w, "une exception ne peut pas couvrir tous les contrôles de tout le parc")
		return
	}
	summary := fmt.Sprintf("Exception de conformité %s sur %s jusqu'au %s : %s", x.Check, x.Scope, x.Until.In(a.location()).Format("02/01/2006"), x.Reason)
	if a.needsFourEyes(r) {
		a.fileApproval(w, r, "scm.exception", summary, x)
		return
	}
	x.ID, x.By, x.At = newID("scx"), actor(r), time.Now().UTC()
	if ap := approvalFrom(r); ap != nil {
		x.By, x.ApprovedBy = ap.RequestedBy, actor(r)
	}
	a.Store.mu.Lock()
	cur := *a.Settings()
	cur.SCMExceptions = append(append([]SCMException(nil), cur.SCMExceptions...), x)
	a.publishSettings(&cur)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "scm.exception.add", x.Check, summary)
	writeJSON(w, 200, x)
}

func (a *App) apiSCMExceptionDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.Store.mu.Lock()
	cur := *a.Settings()
	var keep []SCMException
	var gone *SCMException
	for _, x := range cur.SCMExceptions {
		if x.ID == id {
			x := x
			gone = &x
			continue
		}
		keep = append(keep, x)
	}
	if gone != nil {
		cur.SCMExceptions = keep
		a.publishSettings(&cur)
	}
	a.Store.mu.Unlock()
	if gone == nil {
		writeJSON(w, 404, map[string]any{"error": "exception inconnue"})
		return
	}
	a.Audit(actor(r), clientIP(r), "scm.exception.delete", gone.Check, gone.Scope+" — "+gone.Reason)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// apiSCMReport exports the assessment: CSV (one line per host and check) or
// a self-contained HTML report for auditors.
func (a *App) apiSCMReport(w http.ResponseWriter, r *http.Request) {
	bench, group := r.URL.Query().Get("benchmark"), r.URL.Query().Get("group")
	st := a.Settings()
	now := time.Now().UTC()
	hosts, checks := a.scmView(bench, group)
	a.Audit(actor(r), clientIP(r), "scm.report", nz(bench, "tous"), r.URL.Query().Get("format"))
	if r.URL.Query().Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="conformite-configuration.csv"`)
		w.Write([]byte("\xef\xbb\xbf"))
		cw := csv.NewWriter(w)
		cw.Comma = ';'
		cw.Write([]string{"hôte", "groupe", "référentiel", "contrôle", "réf. CIS", "titre", "sévérité", "statut", "constat", "depuis", "évalué le"})
		a.Store.mu.RLock()
		for _, h := range hosts {
			ha := a.Store.Assess[h.HostID]
			if ha == nil {
				continue
			}
			b := Benchmarks()[ha.Benchmark]
			for _, c := range b.Checks {
				o, ok := ha.Results[c.ID]
				if !ok {
					continue
				}
				cw.Write([]string{ha.Hostname, ha.Group, b.ID, c.ID, c.Ref, c.Title, c.Severity, effective(st, ha, c.ID, o, now), csvSafe(o.Evidence),
					o.Since.In(a.location()).Format("2006-01-02 15:04"), ha.At.In(a.location()).Format("2006-01-02 15:04")})
			}
		}
		a.Store.mu.RUnlock()
		cw.Flush()
		return
	}
	esc := html.EscapeString
	var sb strings.Builder
	brand := a.brand()
	fmt.Fprintf(&sb, `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Conformité de configuration — %s</title><style>
body{font:13px/1.5 system-ui,sans-serif;color:#111;margin:32px;max-width:1100px}h1{font-size:22px;margin:0}h2{font-size:16px;margin:28px 0 8px;border-bottom:2px solid #111;padding-bottom:4px}
table{border-collapse:collapse;width:100%%;margin:8px 0}th,td{border:1px solid #ccc;padding:5px 7px;text-align:left;vertical-align:top}th{background:#f2f2f2}
.k{display:inline-block;border:1px solid #ccc;border-radius:6px;padding:8px 14px;margin:4px 8px 4px 0}.k b{font-size:20px;display:block}
.fail{color:#b00020;font-weight:600}.pass{color:#0a7a3e}.exception{color:#8a5a00}.muted{color:#666}code{font-size:12px;background:#f6f6f6;padding:1px 3px}@media print{body{margin:0}}</style></head><body>`, esc(brand.Name))
	fmt.Fprintf(&sb, `<h1>Rapport de conformité de configuration</h1><div class="muted">%s · %s · généré le %s par %s</div>`, esc(brand.Name), esc(st.OrgName), now.In(a.location()).Format("02/01/2006 15:04"), esc(actor(r)))
	sum, pass, fail, exc := 0, 0, 0, 0
	for _, h := range hosts {
		sum += h.Score
		pass, fail, exc = pass+h.Pass, fail+h.Fail, exc+h.Excepted
	}
	avg := 0
	if len(hosts) > 0 {
		avg = (sum + len(hosts)/2) / len(hosts)
	}
	fmt.Fprintf(&sb, `<p><span class="k"><b>%d %%</b>score moyen</span><span class="k"><b>%d</b>hôtes évalués</span><span class="k"><b>%d</b>constats non conformes</span><span class="k"><b>%d</b>exceptions acceptées</span></p>`, avg, len(hosts), fail, exc)
	sb.WriteString(`<p class="muted">Contrôles en lecture seule évalués par l'agent SENTINEL sur chaque hôte, selon une correspondance avec les CIS Benchmarks (niveau 1 serveur). Exigences couvertes : PCI DSS 4.0.1 §2.2 (normes de configuration), ISO/IEC 27001:2022 A.8.9, DORA art. 9.</p>`)
	sb.WriteString(`<h2>Hôtes</h2><table><tr><th>Hôte</th><th>Groupe</th><th>Référentiel</th><th>Score</th><th>Non conformes</th><th>dont sévérité haute</th><th>Exceptions</th><th>Évalué le</th></tr>`)
	for _, h := range hosts {
		fmt.Fprintf(&sb, `<tr><td>%s</td><td>%s</td><td>%s</td><td><b>%d %%</b></td><td>%d</td><td>%d</td><td>%d</td><td>%s</td></tr>`, esc(h.Hostname), esc(h.Group), esc(h.Benchmark), h.Score, h.Fail, h.High, h.Excepted, h.At.In(a.location()).Format("02/01/2006 15:04"))
	}
	sb.WriteString(`</table><h2>Contrôles non conformes</h2><table><tr><th>Contrôle</th><th>Réf.</th><th>Sévérité</th><th>Hôtes non conformes</th><th>Remédiation</th></tr>`)
	sort.SliceStable(checks, func(i, j int) bool { return checks[i].Fail > checks[j].Fail })
	for _, c := range checks {
		if c.Fail == 0 {
			continue
		}
		fmt.Fprintf(&sb, `<tr><td><b>%s</b> %s<div class="muted">%s</div></td><td>%s</td><td>%s</td><td class="fail">%d</td><td><code>%s</code></td></tr>`, esc(c.ID), esc(c.Title), esc(c.Rationale), esc(c.Ref), esc(c.Severity), c.Fail, esc(c.Remediation))
	}
	sb.WriteString(`</table><h2>Exceptions acceptées</h2><table><tr><th>Contrôle</th><th>Portée</th><th>Justification</th><th>Jusqu'au</th><th>Demandée par</th><th>Approuvée par</th></tr>`)
	for _, x := range st.SCMExceptions {
		fmt.Fprintf(&sb, `<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`, esc(x.Check), esc(x.Scope), esc(x.Reason), x.Until.In(a.location()).Format("02/01/2006"), esc(x.By), esc(nz(x.ApprovedBy, "—")))
	}
	sb.WriteString(`</table><h2>Détail par hôte</h2>`)
	a.Store.mu.RLock()
	for _, h := range hosts {
		ha := a.Store.Assess[h.HostID]
		if ha == nil {
			continue
		}
		b := Benchmarks()[ha.Benchmark]
		fmt.Fprintf(&sb, `<h3>%s — %d %%</h3><table><tr><th>Contrôle</th><th>Statut</th><th>Constat</th></tr>`, esc(ha.Hostname), h.Score)
		for _, c := range b.Checks {
			o, ok := ha.Results[c.ID]
			if !ok {
				continue
			}
			e := effective(st, ha, c.ID, o, now)
			fmt.Fprintf(&sb, `<tr><td>%s %s</td><td class="%s">%s</td><td>%s</td></tr>`, esc(c.ID), esc(c.Title), e, scmStatusFR[e], esc(o.Evidence))
		}
		sb.WriteString(`</table>`)
	}
	a.Store.mu.RUnlock()
	sb.WriteString(`</body></html>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(sb.String()))
}

var scmStatusFR = map[string]string{"pass": "conforme", "fail": "non conforme", "na": "non applicable", "error": "erreur", "exception": "exception"}

// csvSafe neutralises spreadsheet formulas.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
		return "'" + s
	}
	return s
}
