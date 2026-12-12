package saf

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func eventAt(a *App, path, action string) *Event {
	for _, e := range a.Store.Events(nil, 200) {
		if e.Path == path && (action == "" || e.Action == action) {
			return e
		}
	}
	return nil
}

func TestAdvancedFindingsScoring(t *testing.T) {
	a := newTestApp(t)
	h := testHost(a)
	raw := `{"path":"/etc/sudoers.d/zz","action":"created","source":"inotify+fanotify","time":"1765000000","sha256":"aa","size":40,
	 "changes":["mode"],"meta":{"mode":"4755","nlink":1,"magic":"elf"},
	 "findings":[{"code":"setuid","severity":"critical","detail":"programme SUID déposé"},{"code":"exec_dropped","severity":"high","detail":"exécutable ELF déposé"}],
	 "package":{"manager":"dpkg","status":"unowned","detail":"hors paquet"}}`
	var c map[string]any
	json.Unmarshal([]byte(raw), &c)
	ev := normNative(c)
	if ev == nil || len(ev.Findings) != 2 || ev.Meta == nil || ev.Meta.Magic != "elf" || ev.Package == nil {
		t.Fatalf("décodage : %+v", ev)
	}
	ransom := normNative(map[string]any{"path": "/srv/share", "action": "ransomware", "source": "agent", "time": "1765000000",
		"process": "/tmp/.x/enc", "ransomware": map[string]any{"files": 40, "high_entropy": 30, "trigger": "30 fichiers chiffrés", "response": "suspend", "result": "processus 4242 suspendu"},
		"findings": []any{map[string]any{"code": "ransomware", "severity": "critical", "detail": "30 fichiers chiffrés"}}})
	blocked := normNative(map[string]any{"path": "/etc/ssh/sshd_config", "action": "blocked", "source": "agent:protection", "time": "1765000000",
		"findings": []any{map[string]any{"code": "write_blocked", "severity": "high", "detail": "refusée"}}})
	legit := normNative(map[string]any{"path": "/usr/bin/sudo", "action": "modified", "source": "inotify+fanotify", "time": "1765000000",
		"findings": []any{map[string]any{"code": "setuid", "severity": "low", "detail": "programme SUID — conforme au paquet sudo"}},
		"package":  map[string]any{"manager": "dpkg", "package": "sudo", "status": "ok"}})
	// an approved change must not hide a ransomware alert
	a.Store.mu.Lock()
	a.Store.Changes["chg1"] = &Change{ID: "chg1", Ref: "CHG-1", Hosts: "*", Paths: "/srv/**", Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Hour), State: "approved"}
	a.Store.mu.Unlock()
	a.processEvents(h, []*Event{ev, ransom, blocked, legit})
	a.FlushDeferred(true)
	if e := eventAt(a, "/etc/sudoers.d/zz", ""); e == nil || e.Severity != "critical" || !strings.Contains(strings.Join(e.Mitre, ","), "T1548.001") {
		t.Fatalf("SUID déposé : %+v", e)
	}
	if e := eventAt(a, "/srv/share", "ransomware"); e == nil || e.Severity != "critical" || e.Risk < 90 || !strings.Contains(strings.Join(e.Mitre, ","), "T1486") {
		t.Fatalf("rançongiciel : %+v", e)
	}
	if e := eventAt(a, "/etc/ssh/sshd_config", "blocked"); e == nil || !e.Blocked || !strings.Contains(strings.Join(e.Reasons, "|"), "protection du fichier") {
		t.Fatalf("écriture bloquée : %+v", e)
	}
	if e := eventAt(a, "/usr/bin/sudo", ""); e == nil || e.Severity == "critical" || !strings.Contains(strings.Join(e.Reasons, "|"), "paquet sudo") {
		t.Fatalf("mise à jour légitime : %+v", e)
	}
}

func TestDirectoryInventory(t *testing.T) {
	a := newTestApp(t)
	h := testHost(a)
	a.Store.mu.Lock()
	p := &Profile{ID: "prf_inv", Name: "inv", Platform: "linux", Enabled: true, Groups: []string{"*"},
		Paths:       []PathSpec{{"/etc/cron.d/%%", "Tâches planifiées", 4}},
		Inventories: []DirInventory{{Dir: "/etc/cron.d", Allowed: []string{"e2scrub_*", "sysstat"}, Required: []string{"backup-pci"}}}}
	a.Store.Profiles[p.ID] = p
	a.Store.mu.Unlock()
	now := time.Now().UTC()
	a.processEvents(h, []*Event{
		{Source: "agent", Path: "/etc/cron.d/miner", Action: "created", TS: now},
		{Source: "agent", Path: "/etc/cron.d/e2scrub_all", Action: "created", TS: now},
		{Source: "agent", Path: "/etc/cron.d/backup-pci", Action: "deleted", TS: now},
	})
	a.FlushDeferred(true)
	if e := eventAt(a, "/etc/cron.d/miner", ""); e == nil || !strings.Contains(strings.Join(e.Reasons, "|"), "Fichier inattendu") || sevRank(e.Severity) < sevRank("high") {
		t.Fatalf("fichier inattendu : %+v", e)
	}
	if e := eventAt(a, "/etc/cron.d/e2scrub_all", ""); e != nil && strings.Contains(strings.Join(e.Reasons, "|"), "Fichier inattendu") {
		t.Fatal("fichier autorisé signalé")
	}
	if e := eventAt(a, "/etc/cron.d/backup-pci", ""); e == nil || !strings.Contains(strings.Join(e.Reasons, "|"), "requis absent") {
		t.Fatalf("fichier requis : %+v", e)
	}
	// on-demand check: answer of the agent to the listing query
	n, err := a.CheckInventories(h.ID, "test")
	if err != nil || n == 0 {
		t.Fatalf("contrôle : %d %v", n, err)
	}
	a.Store.mu.Lock()
	var q *DistQuery
	for _, x := range a.Store.Queries {
		if x.Purpose == "inventory" && strings.HasPrefix(x.RefID, "prf_inv#") {
			q = x
		}
	}
	if q == nil || !strings.Contains(q.SQL, "LIKE '/etc/cron.d/%'") {
		a.Store.mu.Unlock()
		t.Fatalf("requête : %+v", q)
	}
	for _, r := range []string{`{"path":"/etc/cron.d/sysstat","type":"regular"}`, `{"path":"/etc/cron.d/rogue","type":"regular"}`} {
		q.Rows = append(q.Rows, json.RawMessage(r))
	}
	q.Status = "done"
	a.onInventoryRows(q)
	a.Store.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && (eventAt(a, "/etc/cron.d/rogue", "unexpected") == nil || !strings.Contains(sourceOf(a, "/etc/cron.d/backup-pci"), "inventory")) {
		time.Sleep(50 * time.Millisecond)
		a.FlushDeferred(true)
	}
	if eventAt(a, "/etc/cron.d/rogue", "unexpected") == nil || !strings.Contains(sourceOf(a, "/etc/cron.d/backup-pci"), "inventory") || eventAt(a, "/etc/cron.d/sysstat", "unexpected") != nil {
		for _, e := range a.Store.Events(nil, 50) {
			t.Logf("%s %s %s", e.Source, e.Path, e.Action)
		}
		t.Fatal("résultat du contrôle d'inventaire")
	}
}

func TestAgentPolicyProtection(t *testing.T) {
	cur := AgentPolicy{Locks: []string{"/etc/ssh/sshd_config", "/etc/passwd"}, AutoRestore: true, RansomResponse: "suspend", DecoyDirs: []string{"/srv/share"}}
	nw := AgentPolicy{Locks: []string{"/etc/passwd"}, AutoRestore: false, RansomResponse: "alert"}
	w := strings.Join(policyWeakening(cur, nw), " | ")
	for _, want := range []string{"protection retirée : /etc/ssh/sshd_config", "restauration automatique désactivée", "rançongiciel réduite", "leurres retirés"} {
		if !strings.Contains(w, want) {
			t.Errorf("affaiblissement « %s » non détecté : %s", want, w)
		}
	}
	if len(policyWeakening(cur, AgentPolicy{Locks: append(cur.Locks, "/etc/shadow"), AutoRestore: true, RansomResponse: "kill", DecoyDirs: cur.DecoyDirs})) != 0 {
		t.Error("un renforcement ne doit pas exiger les quatre yeux")
	}
	a := newTestApp(t)
	h := testHost(a)
	st := *a.Settings()
	st.AgentPolicies = map[string]AgentPolicy{"*": {ScanMinutes: 60, Locks: []string{"/etc/ssh/sshd_config"}, AutoRestore: true, RansomResponse: "kill", DecoyDirs: []string{"/srv"}}}
	a.publishSettings(&st)
	raw, _ := a.signedPolicy(h)
	for _, want := range []string{`"locks":["/etc/ssh/sshd_config"]`, `"auto_restore":true`, `"ransomware_response":"kill"`, `"decoy_dirs":["/srv"]`, `"verify_origin":true`} {
		if !strings.Contains(raw, want) {
			t.Errorf("politique signée sans %s : %s", want, raw)
		}
	}
}

func sourceOf(a *App, p string) string {
	if e := eventAt(a, p, ""); e != nil {
		return e.Source
	}
	return ""
}
