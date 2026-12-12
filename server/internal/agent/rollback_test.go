// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sh(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestRollback(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(root+"/conf", 0o755)
	a := testAgent(t, root)
	p := root + "/conf/limites.conf"
	good, bad := []byte("plafond=1000\n"), []byte("plafond=999999\n")
	os.WriteFile(p, bad, 0o640)
	cmd := func(args map[string]string) Command { return Command{ID: "c1", Kind: "rollback", Args: args} }
	restore := map[string]string{"op": "restore", "path": p, "expect": sh(bad), "sha256": sh(good), "content": base64.StdEncoding.EncodeToString(good)}

	// a content whose signed fingerprint does not match is refused
	forged := map[string]string{}
	for k, v := range restore {
		forged[k] = v
	}
	forged["content"] = base64.StdEncoding.EncodeToString([]byte("plafond=0\n"))
	if _, err := a.rollback(cmd(forged)); err == nil {
		t.Fatal("contenu différent de son empreinte accepté")
	}
	if msg, err := a.rollback(cmd(restore)); err != nil || !strings.Contains(msg, "restaurée") {
		t.Fatalf("restauration : %v %s", err, msg)
	}
	if b, _ := os.ReadFile(p); string(b) != string(good) {
		t.Fatalf("contenu : %q", b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
		t.Fatalf("droits perdus : %v", fi.Mode())
	}
	// the file changed again since the event: nothing is overwritten
	os.WriteFile(p, []byte("plafond=5000\n"), 0o640)
	if _, err := a.rollback(cmd(restore)); err == nil || !strings.Contains(err.Error(), "encore changé") {
		t.Fatalf("modification plus récente écrasée : %v", err)
	}
	// paths outside the profiles, traversal and the agent's own files are refused
	for _, q := range []string{root + "/other/x", root + "/conf/../other/x", "relative/conf/x", filepath.Join(a.cfg.DataDir, "state.json")} {
		r := map[string]string{"op": "restore", "path": q, "expect": "", "sha256": sh(good), "content": base64.StdEncoding.EncodeToString(good)}
		if _, err := a.rollback(cmd(r)); err == nil {
			t.Fatalf("%s accepté", q)
		}
	}
	// a deleted file is recreated with its mode
	os.Remove(p)
	recreate := map[string]string{"op": "restore", "path": p, "expect": "", "mode": "0600", "sha256": sh(good), "content": base64.StdEncoding.EncodeToString(good)}
	if _, err := a.rollback(cmd(recreate)); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("fichier recréé : %v %v", err, fi)
	}
	// a created file goes to quarantine, with its original path
	shell := root + "/conf/porte.conf"
	os.WriteFile(shell, []byte("evil"), 0o644)
	msg, err := a.rollback(cmd(map[string]string{"op": "quarantine", "path": shell, "expect": sh([]byte("evil"))}))
	if err != nil || !strings.Contains(msg, "quarantaine") {
		t.Fatal(err, msg)
	}
	if _, err := os.Stat(shell); !os.IsNotExist(err) {
		t.Fatal("fichier toujours présent")
	}
	q := filepath.Join(a.cfg.DataDir, "quarantine", sh([]byte("evil"))+"-porte.conf")
	if b, err := os.ReadFile(q + ".path"); err != nil || string(b) != shell {
		t.Fatalf("quarantaine : %v %s", err, b)
	}
}
