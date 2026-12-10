package saf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// All-in-one bundle: agent packages shipped with the server are served, and
// a package published by the operator in <data>/dist takes precedence.
func TestDistPathPrecedence(t *testing.T) {
	data, shipped := t.TempDir(), t.TempDir()
	a, err := New(Config{DataDir: data, PublicHost: "localhost", Listen: ":8443", AdminPass: "Test-Password-123!", AgentsDir: shipped})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(shipped, "agent.zip"), []byte("shipped"), 0o644)
	if p, ok := a.distPath("agent.zip"); !ok || filepath.Dir(p) != shipped {
		t.Fatalf("paquet livré non trouvé : %q", p)
	}
	os.MkdirAll(filepath.Join(data, "dist"), 0o755)
	os.WriteFile(filepath.Join(data, "dist", "agent.zip"), []byte("operator"), 0o644)
	if p, _ := a.distPath("agent.zip"); filepath.Dir(p) != filepath.Join(data, "dist") {
		t.Fatalf("dist/ doit être prioritaire : %q", p)
	}
	if _, ok := a.distPath("../../etc/passwd"); ok {
		t.Fatal("chemin hors des répertoires de paquets accepté")
	}
}

// The installer's one-time password must be changed at the first login.
func TestAdminPasswordFileOneTime(t *testing.T) {
	f := filepath.Join(t.TempDir(), "pw")
	os.WriteFile(f, []byte("Initial-Password-2026!\n"), 0o600)
	a, err := New(Config{DataDir: t.TempDir(), PublicHost: "localhost", Listen: ":8443", AdminPassFile: f})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range a.Store.Users {
		if u.Username == "admin" {
			if !u.MustChange || !checkPassword(u.PassHash, "Initial-Password-2026!") {
				t.Fatalf("compte initial : changement exigé %v", u.MustChange)
			}
			return
		}
	}
	t.Fatal("compte admin absent")
}

// osquery reports its own failures in the status log (e.g. a binary with
// unsafe permissions on Windows): they are kept on the host and raise one
// health alert, not one per repetition.
func TestOsqueryStatusLogAlert(t *testing.T) {
	a := newTestApp(t)
	h := &Host{ID: "h1", Hostname: "srv-win-01", Platform: "windows", Group: "production"}
	a.Store.mu.Lock()
	a.Store.Hosts[h.ID] = h
	a.Store.mu.Unlock()
	msg := []byte(`{"severity":"2","filename":"watcher.cpp","line":"709","message":"osqueryd has unsafe permissions: C:\\Program Files\\SENTINEL-FIM\\sentinel-fim-agentd.exe"}`)
	info := []byte(`{"severity":"0","message":"osquery initialized"}`)
	a.onAgentStatusLog(h, []json.RawMessage{info, msg})
	a.onAgentStatusLog(h, []json.RawMessage{msg})
	if len(h.AgentLog) != 2 || h.AgentLog[0].Severity != 2 {
		t.Fatalf("journal de l'agent : %+v", h.AgentLog)
	}
	n := 0
	for _, al := range a.Store.Alerts {
		if al.HostID == h.ID && al.Path == "agent:erreur" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d alerte(s) d'erreur d'agent, attendu 1", n)
	}
}
