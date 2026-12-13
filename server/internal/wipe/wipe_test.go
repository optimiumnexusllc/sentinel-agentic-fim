package wipe

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTree(t *testing.T) {
	d := t.TempDir()
	root := filepath.Join(d, "data")
	os.MkdirAll(filepath.Join(root, "keys"), 0o700)
	os.WriteFile(filepath.Join(root, "keys", "signing"), []byte("SECRET-KEY-MATERIAL"), 0o600)
	os.WriteFile(filepath.Join(root, "local-api.token"), []byte("tok"), 0o600)
	os.WriteFile(filepath.Join(root, "audit.jsonl"), []byte("{}\n"), 0o600)
	os.Symlink("/etc/passwd", filepath.Join(root, "link"))
	r := Tree(root, false)
	if r.Shredded != 2 || r.Bytes != int64(len("SECRET-KEY-MATERIAL")+3) || len(r.Errors) != 0 {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("répertoire encore présent")
	}
	if _, err := os.Stat("/etc/passwd"); err != nil {
		t.Fatal("lien suivi")
	}
	if !IsSecret("/x/tls/server.crt") || IsSecret("/x/events/0001.jsonl") {
		t.Fatal("IsSecret")
	}
}

func TestSafeRootAndLinks(t *testing.T) {
	for _, d := range []string{"/", "/var", "/etc/"} {
		if SafeRoot(d) == nil {
			t.Errorf("%s accepté", d)
		}
	}
	if err := SafeRoot("/var/lib/sentinel-fim"); err != nil {
		t.Error(err)
	}
	d := t.TempDir()
	target := filepath.Join(d, "victim")
	os.WriteFile(target, []byte("garder"), 0o600)
	link := filepath.Join(d, "secret.key")
	os.Symlink(target, link)
	if _, err := Shred(link); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "garder" {
		t.Fatal("écrasement à travers un lien")
	}
}

func TestTreeAll(t *testing.T) {
	d := filepath.Join(t.TempDir(), "agent")
	os.MkdirAll(filepath.Join(d, "vault"), 0o700)
	os.WriteFile(filepath.Join(d, "state.json"), []byte("12345"), 0o600)
	os.WriteFile(filepath.Join(d, "vault", "copy"), []byte("abc"), 0o600)
	r := Tree(d, true)
	if r.Shredded != 2 || r.Bytes != 8 || len(r.Errors) != 0 {
		t.Fatalf("%+v", r)
	}
	for _, p := range []string{"/var/", "/var/../etc"} {
		if SafeRoot(p) == nil {
			t.Errorf("%s accepté", p)
		}
	}
}
