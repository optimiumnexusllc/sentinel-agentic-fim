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
