package saf

import (
	"strings"
	"testing"
	"time"
)

func TestReadEventAlert(t *testing.T) {
	a := newTestApp(t)
	h := testHost(a)
	h.AgentKind = "native"
	e := normNative(map[string]any{"path": "/srv/exports/cartes/2026-12.csv", "action": "read", "source": "fanotify", "process": "/usr/bin/curl",
		"pid": float64(4242), "user": "deploy", "time": float64(time.Now().Unix()), "operation": "ouverture en lecture d'un fichier sensible"})
	a.processEvents(h, []*Event{e})
	a.FlushDeferred(true)
	evs := a.Store.Events(nil, 5)
	if len(evs) != 1 {
		t.Fatalf("%d événement(s)", len(evs))
	}
	ev := evs[0]
	if ev.Source != "agent:fanotify" || ev.Category != "Lecture de fichier sensible" || ev.AlertID == "" || !contains(ev.Mitre, "T1005") ||
		!strings.Contains(strings.Join(ev.Reasons, " "), "Lecture d'un fichier sensible") {
		t.Fatalf("lecture : source %s cat %s alerte %q mitre %v raisons %v", ev.Source, ev.Category, ev.AlertID, ev.Mitre, ev.Reasons)
	}
	// /etc/shadow: the built-in rule escalates to high
	e2 := normNative(map[string]any{"path": "/etc/shadow", "action": "read", "source": "fanotify", "process": "/usr/bin/python3", "time": float64(time.Now().Unix())})
	a.processEvents(h, []*Event{e2})
	a.FlushDeferred(true)
	for _, x := range a.Store.Events(nil, 5) {
		if x.Path == "/etc/shadow" && sevRank(x.Severity) < sevRank("high") {
			t.Fatalf("lecture de /etc/shadow : %s %v", x.Severity, x.Reasons)
		}
	}
	// policy: read_watch in the signed document, removal is a weakening
	call := adminCaller(t, a)
	if w := call("PUT", "/api/agent-policies", map[string]any{"group": "production", "policy": map[string]any{"read_watch": []string{"/etc/shadow", " ", "/srv/exports/cartes/*.csv"}, "read_allow": []string{"/usr/sbin/unix_chkpwd"}}}); w.Code != 200 {
		t.Fatalf("politique : %d %s", w.Code, w.Body)
	}
	a.Store.mu.Lock()
	doc, _ := a.signedPolicy(h)
	a.Store.mu.Unlock()
	if !strings.Contains(doc, `"read_watch":["/etc/shadow","/srv/exports/cartes/*.csv"]`) || !strings.Contains(doc, `"read_allow":["/usr/sbin/unix_chkpwd"]`) {
		t.Fatalf("politique signée : %s", doc)
	}
	if w := policyWeakening(AgentPolicy{ReadWatch: []string{"/etc/shadow"}}, AgentPolicy{}); len(w) == 0 {
		t.Fatal("retrait de la surveillance des lectures non considéré comme un affaiblissement")
	}
}
