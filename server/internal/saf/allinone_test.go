package saf

import (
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
