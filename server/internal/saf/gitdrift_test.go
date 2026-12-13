// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func shaHex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func gitT(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=Alice Dupont", "GIT_AUTHOR_EMAIL=alice@banque.test",
		"GIT_COMMITTER_NAME=Alice Dupont", "GIT_COMMITTER_EMAIL=alice@banque.test")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v : %v %s", args, err, out)
	}
}

// A repository directory is the desired state of a host directory: events
// matching Git are authorised with their commit, others are drift; a drift
// check lists modified, missing and extra files.
func TestGitDesiredState(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git absent")
	}
	gitAllowFile = true
	defer func() { gitAllowFile = false }()
	repo := t.TempDir()
	gitT(t, repo, "init", "-q", "-b", "main")
	os.MkdirAll(filepath.Join(repo, "nginx", "conf.d"), 0o755)
	os.MkdirAll(filepath.Join(repo, "autre"), 0o755)
	os.WriteFile(filepath.Join(repo, "nginx", "nginx.conf"), []byte("worker_processes 4;\n"), 0o644)
	os.WriteFile(filepath.Join(repo, "nginx", "conf.d", "paiement.conf"), []byte("server { listen 443 ssl; }\n"), 0o644)
	os.WriteFile(filepath.Join(repo, "autre", "ignore.txt"), []byte("hors périmètre\n"), 0o644)
	os.Symlink("nginx.conf", filepath.Join(repo, "nginx", "lien.conf"))
	gitT(t, repo, "add", "-A")
	gitT(t, repo, "commit", "-q", "-m", "Configuration initiale du frontal de paiement")

	a := newTestApp(t)
	h := &Host{ID: "h1", Hostname: "srv-web-01", Platform: "linux", Group: "production", Criticality: 3, NodeKeyHash: "x"}
	other := &Host{ID: "h2", Hostname: "srv-db-01", Platform: "linux", Group: "production", NodeKeyHash: "y"}
	a.Store.mu.Lock()
	a.Store.Hosts[h.ID], a.Store.Hosts[other.ID] = h, other
	src := &GitSource{ID: "git_t", Name: "frontal", URL: "file://" + repo, Branch: "main", RepoDir: "nginx", HostDir: "/etc/nginx", Hosts: "srv-web-*", Enabled: true}
	a.Store.GitSources[src.ID] = src
	a.Store.mu.Unlock()

	if err := a.gitSync(context.Background(), src.ID); err != nil {
		t.Fatal(err)
	}
	f, ok := src.Files["/etc/nginx/nginx.conf"]
	if len(src.Files) != 2 || !ok || f.SHA256 != shaHex("worker_processes 4;\n") || f.Author != "Alice Dupont" || !strings.Contains(f.Subject, "frontal de paiement") {
		t.Fatalf("état attendu : %d fichier(s) %+v", len(src.Files), src.Files)
	}
	if _, ok := src.Files["/etc/nginx/conf.d/paiement.conf"]; !ok || src.Commit == "" || src.CommitAuthor != "Alice Dupont" {
		t.Fatalf("arborescence ou commit de tête manquants : %+v", src)
	}

	// event identical to Git: deployment of a reviewed commit
	now := time.Now().UTC()
	a.processEvents(h, []*Event{{Source: "audit", Path: "/etc/nginx/nginx.conf", Action: "modified", SHA256: shaHex("worker_processes 4;\n"), Process: "/usr/bin/ansible-playbook", TS: now}})
	a.processEvents(h, []*Event{{Source: "audit", Path: "/etc/nginx/conf.d/paiement.conf", Action: "modified", SHA256: shaHex("server { listen 80; }\n"), Process: "/usr/bin/vi", TS: now.Add(time.Second)}})
	a.processEvents(h, []*Event{{Source: "audit", Path: "/etc/nginx/conf.d/porte.conf", Action: "created", SHA256: shaHex("x"), Process: "/usr/bin/vi", TS: now.Add(2 * time.Second)}})
	a.processEvents(other, []*Event{{Source: "audit", Path: "/etc/nginx/nginx.conf", Action: "modified", SHA256: shaHex("worker_processes 4;\n"), TS: now.Add(3 * time.Second)}})
	byPath := map[string]*Event{}
	for _, e := range a.Store.Events(nil, 20) {
		byPath[e.HostID+e.Path] = e
	}
	ok1 := byPath["h1/etc/nginx/nginx.conf"]
	drift := byPath["h1/etc/nginx/conf.d/paiement.conf"]
	extra := byPath["h1/etc/nginx/conf.d/porte.conf"]
	outside := byPath["h2/etc/nginx/nginx.conf"]
	if ok1 == nil || !ok1.Authorized || !strings.HasPrefix(ok1.ChangeRef, "git:") || !strings.Contains(strings.Join(ok1.Reasons, "|"), "Conforme à Git") {
		t.Fatalf("déploiement Git non reconnu : %+v", ok1)
	}
	if drift == nil || drift.Authorized || !strings.Contains(strings.Join(drift.Reasons, "|"), "Différent de la version Git") || drift.Risk <= ok1.Risk+30 {
		t.Fatalf("dérive non signalée : %+v", drift)
	}
	if extra == nil || !strings.Contains(strings.Join(extra.Reasons, "|"), "absent du dépôt Git") {
		t.Fatalf("fichier hors Git non signalé : %+v", extra)
	}
	// (the campaign correlation may still mention the Git deployment seen on srv-web-01)
	if outside == nil {
		t.Fatal("événement de l'hôte hors périmètre absent")
	}
	if r := strings.Join(outside.Reasons, "|"); strings.Contains(r, "Conforme à Git") || strings.Contains(r, "version Git attendue") || strings.Contains(r, "dépôt Git de référence") {
		t.Fatalf("hôte hors périmètre comparé à Git : %+v", outside)
	}

	// drift check: the agent answers with the directory's hashes
	a.Store.mu.Lock()
	if n := a.gitCheckLocked(src, "test"); n != 1 {
		a.Store.mu.Unlock()
		t.Fatalf("hôtes interrogés : %d", n)
	}
	qid := src.Results["h1"].Parts[0]
	q := a.Store.Queries[qid]
	if !strings.Contains(q.SQL, "LIKE '/etc/nginx/%%'") {
		t.Fatalf("requête inattendue : %s", q.SQL)
	}
	row := func(p, content string) json.RawMessage {
		b, _ := json.Marshal(map[string]string{"path": p, "sha256": shaHex(content), "size": "10", "mode": "0644", "uid": "0", "gid": "0"})
		return b
	}
	q.Rows = []json.RawMessage{row("/etc/nginx/nginx.conf", "worker_processes 64;\n"), row("/etc/nginx/porte-derobee.conf", "evil")}
	q.Status = "done"
	a.onGitRows(q)
	r := src.Results["h1"]
	a.Store.mu.Unlock()
	kinds := map[string]string{}
	for _, d := range r.Drift {
		kinds[d.Path] = d.Kind
	}
	if r.Status != "drift" || r.Conform != 0 || kinds["/etc/nginx/nginx.conf"] != "modified" || kinds["/etc/nginx/conf.d/paiement.conf"] != "missing" || kinds["/etc/nginx/porte-derobee.conf"] != "extra" {
		t.Fatalf("contrôle de dérive : %+v", r)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		n := 0
		for _, e := range a.Store.EventsCopy(nil, 50) { // drift events are processed in the background
			if strings.Contains(e.Source, "git") && e.HostID == "h1" { // merged with the agent's event on the same file
				n++
			}
		}
		if n == 3 {
			break
		}
		if time.Now().Add(60 * time.Millisecond).After(deadline) {
			for _, e := range a.Store.EventsCopy(nil, 50) {
				t.Logf("%s %s %s %s supp=%v", e.Source, e.Action, e.Path, e.Severity, e.Suppressed)
			}
			t.Fatalf("événements de dérive Git : %d (3 attendus)", n)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// a new commit becomes the desired state
	os.WriteFile(filepath.Join(repo, "nginx", "nginx.conf"), []byte("worker_processes 64;\n"), 0o644)
	gitT(t, repo, "commit", "-q", "-am", "Montée en charge : 64 processus")
	if err := a.gitSync(context.Background(), src.ID); err != nil {
		t.Fatal(err)
	}
	if f := src.Files["/etc/nginx/nginx.conf"]; f.SHA256 != shaHex("worker_processes 64;\n") || !strings.Contains(f.Subject, "Montée en charge") {
		t.Fatalf("nouveau commit non pris en compte : %+v", f)
	}
}

func TestGitSourceValidation(t *testing.T) {
	for _, u := range []string{"https://git.banque.local/infra/conf.git", "ssh://git@git.banque.local/infra/conf.git", "git@git.banque.local:infra/conf.git"} {
		if err := validGitURL(u); err != nil {
			t.Fatalf("%s refusée : %v", u, err)
		}
	}
	for _, u := range []string{"http://git.banque.local/x.git", "file:///etc", "ext::sh -c id", "--upload-pack=id", "/srv/repo"} {
		if validGitURL(u) == nil {
			t.Fatalf("%s acceptée", u)
		}
	}
	src := &GitSource{RepoDir: "iis", HostDir: `C:\inetpub\conf`}
	if p := gitHostPath(src, "iis/sites/web.config"); p != `C:\inetpub\conf\sites\web.config` || !gitUnder(src, `c:\INETPUB\conf\sites\web.config`) {
		t.Fatalf("chemin Windows : %s", p)
	}
}

// The drift check finds a file missing (a "deleted" event); seconds later the
// agent sees the reviewed version deployed. The two facts stay distinct: the
// deployment is recognised as the Git commit, not merged into the deletion.
func TestGitMissingThenDeployed(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git absent")
	}
	gitAllowFile = true
	defer func() { gitAllowFile = false }()
	repo := t.TempDir()
	gitT(t, repo, "init", "-q", "-b", "main")
	os.MkdirAll(filepath.Join(repo, "ssh"), 0o755)
	want := "PermitRootLogin no\nMaxAuthTries 3\n"
	os.WriteFile(filepath.Join(repo, "ssh", "zz.conf"), []byte(want), 0o644)
	gitT(t, repo, "add", "-A")
	gitT(t, repo, "commit", "-q", "-m", "Durcissement SSH")

	a := newTestApp(t)
	h := &Host{ID: "h1", Hostname: "vm", Platform: "linux", Group: "production", NodeKeyHash: "x"}
	a.Store.mu.Lock()
	a.Store.Hosts[h.ID] = h
	src := &GitSource{ID: "git_s", Name: "durcissement-ssh", URL: "file://" + repo, Branch: "main", RepoDir: "ssh", HostDir: "/etc/ssh/sshd_config.d", Hosts: "*", Enabled: true}
	a.Store.GitSources[src.ID] = src
	a.Store.mu.Unlock()
	if err := a.gitSync(context.Background(), src.ID); err != nil {
		t.Fatal(err)
	}
	// a second repository on the same directory, which does not version zz.conf
	other := t.TempDir()
	gitT(t, other, "init", "-q", "-b", "main")
	os.MkdirAll(filepath.Join(other, "ssh"), 0o755)
	os.WriteFile(filepath.Join(other, "ssh", "autre.conf"), []byte("X11Forwarding no\n"), 0o644)
	gitT(t, other, "add", "-A")
	gitT(t, other, "commit", "-q", "-m", "Autre équipe")
	a.Store.mu.Lock()
	a.Store.GitSources["git_a"] = &GitSource{ID: "git_a", Name: "autre", URL: "file://" + other, Branch: "main", RepoDir: "ssh", HostDir: "/etc/ssh/sshd_config.d", Hosts: "*", Enabled: true}
	a.Store.mu.Unlock()
	if err := a.gitSync(context.Background(), "git_a"); err != nil {
		t.Fatal(err)
	}
	p := "/etc/ssh/sshd_config.d/zz.conf"
	a.Store.mu.Lock()
	for i := 0; i < 50; i++ { // every iteration order of the sources
		if s, f := a.gitLookup(h, p); f == nil || s.ID != "git_s" {
			a.Store.mu.Unlock()
			t.Fatalf("fichier versionné par un seul des deux dépôts déclaré absent de Git (source %v)", s)
		}
	}
	a.Store.mu.Unlock()
	now := time.Now().UTC()
	a.processEvents(h, []*Event{{Source: "git", Path: p, Action: "deleted", TS: now, RawAction: "dérive Git : fichier absent de l'hôte"}})
	a.processEvents(h, []*Event{{Source: "agent:fanotify", Path: p, Action: "created", SHA256: shaHex(want), Process: "tee", TS: now.Add(3 * time.Second)}})
	var created, missing *Event
	for _, e := range a.Store.EventsCopy(nil, 20) {
		if e.Path != p {
			continue
		}
		switch e.Action {
		case "created":
			created = e
		case "deleted":
			missing = e
		}
	}
	if missing == nil || missing.Source != "git" {
		t.Fatalf("événement « absent » de la dérive Git modifié : %+v", missing)
	}
	if created == nil || !created.Authorized || !strings.Contains(strings.Join(created.Reasons, "|"), "Conforme à Git") {
		t.Fatalf("déploiement conforme fusionné dans la suppression ou non reconnu : %+v", created)
	}
}
