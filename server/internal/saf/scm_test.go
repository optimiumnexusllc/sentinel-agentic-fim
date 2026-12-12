package saf

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func scmRun(b *SCMBenchmark, status map[string]string) map[string]any {
	var res []map[string]any
	for _, c := range b.Checks {
		st := "pass"
		if s, ok := status[c.ID]; ok {
			st = s
		}
		res = append(res, map[string]any{"id": c.ID, "status": st, "evidence": "constat " + c.ID})
	}
	return map[string]any{"benchmark": b.ID, "version": b.Version, "ms": 42, "results": res}
}

func TestSCMAssessmentDriftExceptionsReport(t *testing.T) {
	a := newTestApp(t)
	h := testHost(a)
	h.AgentKind = "native"
	b := Benchmarks()["cis-linux"]
	if b == nil || len(b.Checks) < 60 || benchmarkFor("windows") == nil || len(benchmarkFor("windows").Checks) < 40 {
		t.Fatal("référentiels intégrés incomplets")
	}

	// the signed policy carries the benchmark of the platform
	a.Store.mu.Lock()
	doc, _ := a.signedPolicy(h)
	a.Store.mu.Unlock()
	var pol struct {
		Assessment struct {
			Benchmark string                   `json:"benchmark"`
			Version   string                   `json:"version"`
			Interval  int                      `json:"interval_minutes"`
			Checks    []map[string]interface{} `json:"checks"`
		} `json:"assessment"`
	}
	json.Unmarshal([]byte(doc), &pol)
	if pol.Assessment.Benchmark != "cis-linux" || pol.Assessment.Version != b.Version || len(pol.Assessment.Checks) != len(b.Checks) || pol.Assessment.Interval != 720 {
		t.Fatalf("politique : %+v", pol.Assessment.Benchmark)
	}
	if pol.Assessment.Checks[0]["id"] == "" || pol.Assessment.Checks[0]["kind"] == nil {
		t.Fatalf("contrôle mal sérialisé : %v", pol.Assessment.Checks[0])
	}

	// first run: baseline, failures but no drift alert
	a.onAssessment(h, scmRun(b, map[string]string{"L-A-PWLEN": "fail", "L-FS-TMP": "fail", "L-F-SSHD": "na"}))
	alerts := func() []*Alert {
		var out []*Alert
		for _, al := range a.Store.Alerts {
			if al.Kind == "config" {
				out = append(out, al)
			}
		}
		return out
	}
	if n := len(alerts()); n != 0 {
		t.Fatalf("%d alerte(s) dès la première évaluation", n)
	}
	sc := scoreOf(a.Settings(), a.Store.Assess[h.ID], time.Now())
	if sc.Fail != 2 || sc.NA != 1 || sc.Pass != len(b.Checks)-3 || sc.High != 1 || sc.Score != (100*sc.Pass+(sc.Pass+2)/2)/(sc.Pass+2) {
		t.Fatalf("score : %+v", sc)
	}

	// second run: root login re-enabled (high) -> one drift alert; PWLEN fixed
	a.onAssessment(h, scmRun(b, map[string]string{"L-S-ROOT": "fail", "L-FS-TMP": "fail", "L-F-SSHD": "na"}))
	al := alerts()
	if len(al) != 1 || al[0].Severity != "high" || !strings.Contains(al[0].Title, "Connexion SSH directe de root") || al[0].Path != "scm:cis-linux" {
		t.Fatalf("alerte de dérive : %+v", al)
	}
	ha := a.Store.Assess[h.ID]
	if len(ha.Drift) != 2 || ha.Runs != 2 || len(ha.History) != 2 {
		t.Fatalf("historique : %d dérives, %d passages", len(ha.Drift), ha.Runs)
	}

	call := adminCaller(t, a)
	// exception: validation, then accepted
	if w := call("POST", "/api/scm/exceptions", map[string]any{"check": "L-FS-TMP", "scope": "*", "reason": "court"}); w.Code != 400 {
		t.Fatalf("justification courte acceptée : %d", w.Code)
	}
	if w := call("POST", "/api/scm/exceptions", map[string]any{"check": "*", "scope": "*", "reason": "tout le parc pour toujours", "until": time.Now().Add(24 * time.Hour)}); w.Code != 400 {
		t.Fatal("exception globale acceptée")
	}
	w := call("POST", "/api/scm/exceptions", map[string]any{"check": "L-FS-TMP", "scope": "host:srv-core-*", "reason": "partition unique imposée par l'hébergeur", "until": time.Now().AddDate(0, 3, 0)})
	if w.Code != 200 {
		t.Fatalf("exception : %d %s", w.Code, w.Body)
	}
	sc2 := scoreOf(a.Settings(), a.Store.Assess[h.ID], time.Now())
	if sc2.Excepted != 1 || sc2.Fail != 1 {
		t.Fatalf("exception non appliquée : %+v", sc2)
	}

	// fleet view, host and check details
	w = call("GET", "/api/scm", nil)
	var view struct {
		Hosts  []scmHostRow  `json:"hosts"`
		Checks []scmCheckRow `json:"checks"`
		Total  SCMScore      `json:"total"`
	}
	json.Unmarshal(w.Body.Bytes(), &view)
	if w.Code != 200 || len(view.Hosts) != 1 || view.Hosts[0].Excepted != 1 || view.Total.Fail != 1 || len(view.Checks) < 100 {
		t.Fatalf("vue du parc : %d %+v", w.Code, view.Total)
	}
	if w = call("GET", "/api/scm/hosts/"+h.ID, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"effective":"exception"`) {
		t.Fatalf("détail hôte : %d", w.Code)
	}
	if w = call("GET", "/api/scm/checks/L-S-ROOT", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"status":"fail"`) {
		t.Fatalf("détail contrôle : %d", w.Code)
	}
	// reports
	w = call("GET", "/api/scm/report?format=csv", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "L-S-ROOT") || !strings.Contains(w.Body.String(), "exception") {
		t.Fatalf("rapport CSV : %d", w.Code)
	}
	w = call("GET", "/api/scm/report", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Rapport de conformité de configuration") || !strings.Contains(w.Body.String(), "partition unique") {
		t.Fatalf("rapport HTML : %d", w.Code)
	}
	// "assess" command queued for the agent (analyst role)
	if w = call("POST", "/api/agents/command", map[string]any{"kind": "assess", "hosts": []string{h.ID}}); w.Code != 200 {
		t.Fatalf("commande assess : %d %s", w.Code, w.Body)
	}
	// exception removed
	x := a.Settings().SCMExceptions[0]
	if w = call("DELETE", "/api/scm/exceptions/"+x.ID, nil); w.Code != 200 || len(a.Settings().SCMExceptions) != 0 {
		t.Fatalf("suppression de l'exception : %d", w.Code)
	}
	// assessment disabled by the group policy
	a.Store.mu.Lock()
	st := *a.Settings()
	st.AgentPolicies = map[string]AgentPolicy{"*": {NoAssessment: true}}
	a.publishSettings(&st)
	doc, _ = a.signedPolicy(h)
	a.Store.mu.Unlock()
	if strings.Contains(doc, `"assessment"`) {
		t.Fatal("évaluation non désactivée")
	}
}
