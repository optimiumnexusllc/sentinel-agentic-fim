package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPurge(t *testing.T) {
	root := t.TempDir()
	etc, data, other := filepath.Join(root, "etc", "sentinel-fim"), filepath.Join(root, "var", "sentinel-fim"), filepath.Join(root, "var", "log")
	for _, d := range []string{etc, data, filepath.Join(data, "vault"), other} {
		os.MkdirAll(d, 0o700)
	}
	w := func(p, c string) string { os.WriteFile(p, []byte(c), 0o600); return p }
	cfgPath := w(filepath.Join(etc, "agent.json"), "{}")
	secret := w(filepath.Join(etc, "enroll_secret"), "s3cret")
	w(filepath.Join(data, "node_key"), "k")
	w(filepath.Join(data, "vault", "copy"), "ref")
	victim := w(filepath.Join(other, "syslog"), "keep me")
	cfg := &Config{DataDir: data, SecretFile: secret, CAFile: filepath.Join(etc, "absent.pem"), LogFile: victim}
	if err := CheckPurge(cfg); err != nil {
		t.Fatal(err)
	}
	rep := Purge(cfg, cfgPath)
	if b, _ := os.ReadFile(victim); string(b) != "keep me" {
		t.Fatal("fichier hors de l'agent effacé")
	}
	if len(rep.Left) != 1 || rep.Shredded != 4 {
		t.Fatalf("rapport : %+v", rep)
	}
	for _, p := range []string{cfgPath, secret, data} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s encore présent", p)
		}
	}
	// a data_dir that is not an agent's, or a system directory, is refused
	foreign := filepath.Join(root, "usr", "lib")
	os.MkdirAll(foreign, 0o755)
	w(filepath.Join(foreign, "libc.so"), "x")
	if CheckPurge(&Config{DataDir: foreign}) == nil || CheckPurge(&Config{DataDir: "/var"}) == nil || CheckPurge(nil) == nil {
		t.Fatal("répertoire étranger accepté")
	}
}
