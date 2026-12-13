// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — Git as the desired state ("configuration as code").
//
// A Git source ties a directory of a repository (branch, sub-directory) to a
// directory of a set of hosts. The server reads the repository with the
// system git client (bare clone, nothing checked out), computes the SHA-256
// of every file at the head of the branch and remembers the last commit that
// touched it. Two uses follow:
//
//   - each integrity event on a mapped file is compared with Git: identical
//     content is a deployment of a reviewed commit (authorised, with the commit
//     and its author), different content is drift (+25 risk);
//   - a drift check asks the agents for the hashes of the whole directory and
//     lists modified, missing and extra files against the branch.

package saf

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type GitSource struct {
	ID            string                    `json:"id"`
	Name          string                    `json:"name"`
	URL           string                    `json:"url"`
	Branch        string                    `json:"branch"`
	RepoDir       string                    `json:"repo_dir"` // directory inside the repository ("" = root)
	HostDir       string                    `json:"host_dir"` // directory on the hosts
	Hosts         string                    `json:"hosts"`    // host globs, group:name (comma separated)
	Token         string                    `json:"token,omitempty"`
	Enabled       bool                      `json:"enabled"`
	IntervalMin   int                       `json:"interval_min"`
	CreatedAt     time.Time                 `json:"created_at"`
	CreatedBy     string                    `json:"created_by"`
	Commit        string                    `json:"commit,omitempty"`
	CommitAuthor  string                    `json:"commit_author,omitempty"`
	CommitSubject string                    `json:"commit_subject,omitempty"`
	CommitAt      time.Time                 `json:"commit_at,omitempty"`
	SyncedAt      time.Time                 `json:"synced_at,omitempty"`
	SyncError     string                    `json:"sync_error,omitempty"`
	Files         map[string]GitFile        `json:"files,omitempty"`   // host path → desired content
	Results       map[string]*GitHostResult `json:"results,omitempty"` // host ID → last drift check
}

type GitFile struct {
	RepoPath string `json:"repo_path"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Commit   string `json:"commit,omitempty"`
	Author   string `json:"author,omitempty"`
	Date     string `json:"date,omitempty"`
	Subject  string `json:"subject,omitempty"`
}

type GitHostResult struct {
	HostID    string     `json:"host_id"`
	Hostname  string     `json:"hostname"`
	Status    string     `json:"status"` // pending | conform | drift | error
	CheckedAt time.Time  `json:"checked_at,omitempty"`
	Conform   int        `json:"conform"`
	Drift     []GitDrift `json:"drift,omitempty"`
	Parts     []string   `json:"parts,omitempty"`
	Error     string     `json:"error,omitempty"`
}

type GitDrift struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"` // modified | missing | extra
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
	Commit   string `json:"commit,omitempty"`
	Author   string `json:"author,omitempty"`
}

var (
	reGitName   = regexp.MustCompile(`^[\pL\pN][\pL\pN ._-]{0,63}$`)
	reGitBranch = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,120}$`)
	reGitSCP    = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[A-Za-z0-9._/~-]+$`)
	// gitAllowFile admits file:// repositories: tests and recipes only
	// (SAF_TEST_GIT_FILE=1 in the server's environment).
	gitAllowFile = os.Getenv("SAF_TEST_GIT_FILE") == "1"
)

func validGitURL(u string) error {
	if reGitSCP.MatchString(u) {
		return nil
	}
	p, err := url.Parse(u)
	if err != nil || p.Host == "" && p.Scheme != "file" {
		return errors.New("adresse du dépôt invalide (https://, ssh:// ou compte@hôte:chemin)")
	}
	switch p.Scheme {
	case "https", "ssh":
		return nil
	case "file":
		if gitAllowFile {
			return nil
		}
	}
	return errors.New("protocole non admis : https, ssh (http et file refusés)")
}

func (a *App) gitDir() string { return filepath.Join(a.Cfg.DataDir, "git") }

// gitEnv isolates git from any user or system configuration and supplies the
// credentials: token through GIT_ASKPASS, platform key through ssh.
func (a *App) gitEnv(src *GitSource) ([]string, func(), error) {
	home := filepath.Join(a.gitDir(), ".home")
	os.MkdirAll(home, 0o700)
	env := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null", "LC_ALL=C"}
	if p := os.Getenv("HTTPS_PROXY"); p != "" {
		env = append(env, "HTTPS_PROXY="+p)
	}
	cleanup := func() {}
	if src.Token != "" {
		tok, err := a.unseal(src.Token)
		if err != nil {
			return nil, nil, errors.New("jeton du dépôt illisible")
		}
		f, err := os.CreateTemp(home, "askpass-*")
		if err != nil {
			return nil, nil, err
		}
		// the token never appears on a command line: the helper reads it from
		// the environment of the git process only
		f.WriteString("#!/bin/sh\ncase \"$1\" in Username*) echo \"${SAF_GIT_USER:-x-access-token}\";; *) echo \"$SAF_GIT_TOKEN\";; esac\n")
		f.Close()
		os.Chmod(f.Name(), 0o700)
		env = append(env, "GIT_ASKPASS="+f.Name(), "SAF_GIT_TOKEN="+tok)
		cleanup = func() { os.Remove(f.Name()) }
	}
	if strings.HasPrefix(src.URL, "ssh://") || reGitSCP.MatchString(src.URL) {
		if _, _, err := a.netKey(); err != nil {
			return nil, nil, err
		}
		kh := filepath.Join(a.gitDir(), "known_hosts_"+src.ID)
		env = append(env, "GIT_SSH_COMMAND=ssh -i "+filepath.Join(a.netDir(), "id_ed25519")+" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="+kh)
	}
	return env, cleanup, nil
}

func gitRun(ctx context.Context, env []string, dir string, stdin io.Reader, args ...string) ([]byte, error) {
	base := []string{"-c", "core.hooksPath=/dev/null", "-c", "core.quotepath=false", "-c", "protocol.allow=never",
		"-c", "protocol.https.allow=always", "-c", "protocol.ssh.allow=always"}
	if gitAllowFile {
		base = append(base, "-c", "protocol.file.allow=always")
	}
	if dir != "" {
		base = append(base, "-C", dir)
	}
	cmd := exec.CommandContext(ctx, "git", append(base, args...)...)
	cmd.Env, cmd.Stdin = env, stdin
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 400 {
			msg = msg[:400]
		}
		return nil, fmt.Errorf("git %s : %v %s", args[0], err, msg)
	}
	return out.Bytes(), nil
}

const (
	gitMaxFiles = 20000
	gitMaxBlob  = 32 << 20
	gitDepth    = "500"
)

// gitSync fetches the branch and recomputes the desired state.
func (a *App) gitSync(ctx context.Context, id string) error {
	a.Store.mu.RLock()
	s0 := a.Store.GitSources[id]
	if s0 == nil {
		a.Store.mu.RUnlock()
		return errors.New("source Git introuvable")
	}
	src := *s0
	a.Store.mu.RUnlock()
	files, head, err := a.gitRead(ctx, &src)
	a.Store.mu.Lock()
	defer a.Store.mu.Unlock()
	s := a.Store.GitSources[id]
	if s == nil {
		return nil
	}
	s.SyncedAt = time.Now().UTC()
	if err != nil {
		s.SyncError = err.Error()
	} else {
		s.SyncError, s.Files = "", files
		s.Commit, s.CommitAuthor, s.CommitAt, s.CommitSubject = head.Commit, head.Author, head.at, head.Subject
	}
	a.Store.Put("gitsources", s.ID, s)
	return err
}

type gitHead struct {
	GitFile
	at time.Time
}

func (a *App) gitRead(ctx context.Context, src *GitSource) (map[string]GitFile, *gitHead, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return nil, nil, errors.New("client git absent du serveur (paquet git)")
	}
	env, cleanup, err := a.gitEnv(src)
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	dir := filepath.Join(a.gitDir(), src.ID+".git")
	ref := "refs/heads/" + src.Branch
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); err != nil {
		os.RemoveAll(dir)
		os.MkdirAll(a.gitDir(), 0o700)
		if _, err := gitRun(ctx, env, "", nil, "clone", "--quiet", "--bare", "--no-tags", "--single-branch", "--branch", src.Branch, "--depth", gitDepth, "--", src.URL, dir); err != nil {
			os.RemoveAll(dir)
			return nil, nil, err
		}
	} else {
		gitRun(ctx, env, dir, nil, "remote", "set-url", "origin", "--", src.URL)
		if _, err := gitRun(ctx, env, dir, nil, "fetch", "--quiet", "--no-tags", "--depth", gitDepth, "origin", "+"+ref+":"+ref); err != nil {
			return nil, nil, err
		}
	}
	prefix := strings.Trim(src.RepoDir, "/")
	spec := []string{"ls-tree", "-r", "-z", "-l", ref}
	if prefix != "" {
		spec = append(spec, "--", prefix+"/")
	}
	out, err := gitRun(ctx, env, dir, nil, spec...)
	if err != nil {
		return nil, nil, err
	}
	type blob struct {
		path, sha string
		size      int64
	}
	var blobs []blob
	for _, rec := range bytes.Split(out, []byte{0}) {
		meta, path, ok := strings.Cut(string(rec), "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 4 || f[1] != "blob" || f[0] == "120000" { // symbolic links are not files on the host
			continue
		}
		sz, _ := strconv.ParseInt(f[3], 10, 64)
		if sz > gitMaxBlob {
			continue
		}
		blobs = append(blobs, blob{path, f[2], sz})
		if len(blobs) > gitMaxFiles {
			return nil, nil, fmt.Errorf("plus de %d fichiers : restreindre le répertoire du dépôt", gitMaxFiles)
		}
	}
	// contents hashed through one cat-file process
	var in bytes.Buffer
	for _, b := range blobs {
		in.WriteString(b.sha + "\n")
	}
	cmdOut, err := gitRun(ctx, env, dir, &in, "cat-file", "--batch")
	if err != nil {
		return nil, nil, err
	}
	sums := map[string]string{}
	r := bufio.NewReader(bytes.NewReader(cmdOut))
	for range blobs {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, nil, errors.New("lecture des contenus du dépôt interrompue")
		}
		f := strings.Fields(hdr)
		if len(f) != 3 {
			return nil, nil, errors.New("objet du dépôt illisible : " + strings.TrimSpace(hdr))
		}
		n, _ := strconv.ParseInt(f[2], 10, 64)
		h := sha256.New()
		if _, err := io.CopyN(h, r, n); err != nil {
			return nil, nil, err
		}
		r.ReadByte()
		sums[f[0]] = hex.EncodeToString(h.Sum(nil))
	}
	// last commit of each file (one walk of the fetched history)
	logArgs := []string{"log", "--format=%x01%H%x02%an%x02%aI%x02%s", "--name-only", ref}
	if prefix != "" {
		logArgs = append(logArgs, "--", prefix+"/")
	}
	lg, err := gitRun(ctx, env, dir, nil, logArgs...)
	if err != nil {
		return nil, nil, err
	}
	last := map[string]GitFile{}
	var cur GitFile
	var head *gitHead
	for _, l := range strings.Split(string(lg), "\n") {
		if strings.HasPrefix(l, "\x01") {
			f := strings.SplitN(l[1:], "\x02", 4)
			if len(f) == 4 {
				cur = GitFile{Commit: f[0], Author: f[1], Date: f[2], Subject: f[3]}
			}
			continue
		}
		if l = strings.TrimSpace(l); l != "" {
			if _, seen := last[l]; !seen {
				last[l] = cur
			}
		}
	}
	hd, err := gitRun(ctx, env, dir, nil, "log", "-1", "--format=%H%x02%an%x02%aI%x02%s", ref)
	if err == nil {
		if f := strings.SplitN(strings.TrimSpace(string(hd)), "\x02", 4); len(f) == 4 {
			t, _ := time.Parse(time.RFC3339, f[2])
			head = &gitHead{GitFile: GitFile{Commit: f[0], Author: f[1], Date: f[2], Subject: f[3]}, at: t}
		}
	}
	if head == nil {
		head = &gitHead{}
	}
	files := map[string]GitFile{}
	for _, b := range blobs {
		g := last[b.path]
		g.RepoPath, g.SHA256, g.Size = b.path, sums[b.sha], b.size
		files[gitHostPath(src, b.path)] = g
	}
	return files, head, nil
}

func gitWindows(hostDir string) bool {
	return strings.Contains(hostDir, `\`) || (len(hostDir) > 1 && hostDir[1] == ':')
}

// gitHostPath maps a repository path to the host path.
func gitHostPath(src *GitSource, repoPath string) string {
	rel := strings.TrimPrefix(repoPath, strings.Trim(src.RepoDir, "/"))
	rel = strings.TrimPrefix(rel, "/")
	base := strings.TrimRight(src.HostDir, `/\`)
	if gitWindows(src.HostDir) {
		return base + `\` + strings.ReplaceAll(rel, "/", `\`)
	}
	return base + "/" + rel
}

func gitKey(src *GitSource, p string) string {
	if gitWindows(src.HostDir) {
		return strings.ToLower(p)
	}
	return p
}

func gitUnder(src *GitSource, p string) bool {
	base := strings.TrimRight(src.HostDir, `/\`)
	if gitWindows(src.HostDir) {
		return strings.HasPrefix(strings.ToLower(p), strings.ToLower(base)+`\`)
	}
	return strings.HasPrefix(p, base+"/")
}

// gitLookup finds the desired content of a host path. Caller holds s.mu.
func (a *App) gitLookup(h *Host, p string) (*GitSource, *GitFile) {
	// several repositories may manage the same directory: the file is
	// "absent from Git" only when none of them versions it
	var under *GitSource
	for _, s := range a.Store.GitSources {
		if !s.Enabled || s.Files == nil || !gitUnder(s, p) || !changeCoversHost(&Change{Hosts: s.Hosts}, h) {
			continue
		}
		if f, ok := s.Files[p]; ok {
			return s, &f
		}
		if gitWindows(s.HostDir) {
			k := gitKey(s, p)
			for hp, f := range s.Files {
				if strings.ToLower(hp) == k {
					return s, &f
				}
			}
		}
		if under == nil || s.ID < under.ID { // map order: deterministic choice
			under = s
		}
	}
	return under, nil
}

// gitRisk compares an event with Git. Caller holds s.mu.
func (a *App) gitRisk(h *Host, e *Event, risk *int, reasons *[]string) {
	if e.Action == "read" || h.Virtual {
		return
	}
	s, f := a.gitLookup(h, e.Path)
	if s == nil {
		return
	}
	short := func(c string) string {
		if len(c) > 10 {
			return c[:10]
		}
		return c
	}
	switch {
	case f == nil && e.Action != "deleted":
		*risk += 10
		*reasons = append(*reasons, fmt.Sprintf("Fichier absent du dépôt Git de référence « %s »", s.Name))
	case f == nil:
	case e.Action == "deleted":
		*risk += 15
		*reasons = append(*reasons, fmt.Sprintf("Fichier versionné dans Git (« %s ») supprimé de l'hôte", s.Name))
	case e.SHA256 == "":
	case strings.EqualFold(e.SHA256, f.SHA256):
		if !e.Authorized {
			e.Authorized, e.ChangeRef = true, "git:"+short(f.Commit)
		}
		*reasons = append(*reasons, fmt.Sprintf("Conforme à Git : commit %s de %s (« %s »)", short(f.Commit), f.Author, f.Subject))
	default:
		*risk += 25
		*reasons = append(*reasons, fmt.Sprintf("Différent de la version Git attendue (« %s », commit %s de %s)", s.Name, short(f.Commit), f.Author))
	}
}

// ---------------------------------------------------------------- drift check

func gitSQL(src *GitSource) string {
	base := strings.TrimRight(src.HostDir, `/\`)
	sep := "/"
	if gitWindows(src.HostDir) {
		sep = `\`
	}
	return "SELECT file.path, hash.sha256, file.size, file.mode, file.uid, file.gid, file.mtime FROM file JOIN hash USING (path) WHERE file.path LIKE " +
		sqlQuote(base+sep+"%%") + " AND file.type = 'regular';"
}

var gitRows sync.Map // query ID → rows buffered until every part is answered

// gitCheckLocked asks every matching host for the hashes of the directory.
// Caller holds s.mu.
func (a *App) gitCheckLocked(s *GitSource, actor string) int {
	if s.Results == nil {
		s.Results = map[string]*GitHostResult{}
	}
	n := 0
	for _, h := range a.Store.Hosts {
		if h.Virtual || h.Platform == "web" || h.Platform == "network" || !changeCoversHost(&Change{Hosts: s.Hosts}, h) {
			continue
		}
		if r := s.Results[h.ID]; r != nil && len(r.Parts) > 0 {
			continue
		}
		r := &GitHostResult{HostID: h.ID, Hostname: h.Hostname, Status: "pending"}
		if prev := s.Results[h.ID]; prev != nil {
			r.Drift, r.Conform, r.CheckedAt = prev.Drift, prev.Conform, prev.CheckedAt
		}
		r.Parts = a.newPartQueries(h.ID, "gitdrift", s.ID, "Dérive Git "+s.Name, actor, []string{gitSQL(s)})
		s.Results[h.ID] = r
		n++
	}
	a.Store.Put("gitsources", s.ID, s)
	return n
}

// onGitRows compares a host's files with the branch. Caller holds s.mu.
func (a *App) onGitRows(q *DistQuery) {
	s := a.Store.GitSources[q.RefID]
	h := a.Store.Hosts[q.HostID]
	if s == nil || h == nil || s.Results[q.HostID] == nil {
		return
	}
	r := s.Results[q.HostID]
	r.Parts = removeID(r.Parts, q.ID)
	if q.Status == "error" {
		r.Status, r.Error, r.CheckedAt, r.Parts = "error", q.Error, time.Now().UTC(), nil
		a.Store.Put("gitsources", s.ID, s)
		return
	}
	acc, _ := gitRows.LoadOrStore(s.ID+"|"+h.ID, &[]BaselineItem{})
	rows := acc.(*[]BaselineItem)
	*rows = append(*rows, rowsToItems(q.Rows)...)
	if len(r.Parts) > 0 {
		a.Store.Put("gitsources", s.ID, s)
		return
	}
	gitRows.Delete(s.ID + "|" + h.ID)
	actual := map[string]BaselineItem{}
	for _, it := range dedupeItems(*rows) {
		actual[gitKey(s, it.Path)] = it
	}
	var drift []GitDrift
	conform := 0
	now := time.Now().UTC()
	var evs []*Event
	desired := map[string]bool{}
	for p, f := range s.Files {
		k := gitKey(s, p)
		desired[k] = true
		it, ok := actual[k]
		switch {
		case !ok:
			drift = append(drift, GitDrift{Path: p, Kind: "missing", Expected: f.SHA256, Commit: f.Commit, Author: f.Author})
			evs = append(evs, &Event{Source: "git", Path: p, Action: "deleted", PrevSHA256: f.SHA256, TS: now, RawAction: "dérive Git : fichier de « " + s.Name + " » absent de l'hôte"})
		case !strings.EqualFold(it.SHA256, f.SHA256):
			drift = append(drift, GitDrift{Path: it.Path, Kind: "modified", Expected: f.SHA256, Actual: it.SHA256, Commit: f.Commit, Author: f.Author})
			evs = append(evs, &Event{Source: "git", Path: it.Path, Action: "modified", SHA256: it.SHA256, PrevSHA256: f.SHA256, Size: it.Size, Mode: it.Mode, UID: it.UID, TS: now,
				RawAction: "dérive Git : contenu différent de la branche " + s.Branch + " de « " + s.Name + " »"})
		default:
			conform++
		}
	}
	for k, it := range actual {
		if !desired[k] {
			drift = append(drift, GitDrift{Path: it.Path, Kind: "extra", Actual: it.SHA256})
			evs = append(evs, &Event{Source: "git", Path: it.Path, Action: "created", SHA256: it.SHA256, Size: it.Size, Mode: it.Mode, UID: it.UID, TS: now,
				RawAction: "dérive Git : fichier absent du dépôt « " + s.Name + " »"})
		}
	}
	sort.Slice(drift, func(i, j int) bool { return drift[i].Path < drift[j].Path })
	// only drift that is new since the previous check is raised
	prev := map[string]bool{}
	for _, d := range r.Drift {
		prev[d.Path+"|"+d.Kind+"|"+d.Actual] = true
	}
	var fresh []*Event
	for _, e := range evs {
		kind := map[string]string{"deleted": "missing", "modified": "modified", "created": "extra"}[e.Action]
		if !prev[e.Path+"|"+kind+"|"+e.SHA256] {
			fresh = append(fresh, e)
		}
	}
	r.Drift, r.Conform, r.CheckedAt, r.Error = drift, conform, now, ""
	r.Status = map[bool]string{true: "conform", false: "drift"}[len(drift) == 0]
	a.Store.Put("gitsources", s.ID, s)
	a.hub.Publish("gitsource", map[string]any{"id": s.ID, "host_id": h.ID, "status": r.Status})
	if len(fresh) > 0 {
		go a.processEvents(h, fresh)
	}
}

var gitRunning sync.Map

// scheduleGitSources syncs and checks the sources whose interval elapsed.
func (a *App) scheduleGitSources() {
	a.Store.mu.RLock()
	var due []string
	for _, s := range a.Store.GitSources {
		if s.Enabled && time.Since(s.SyncedAt) >= time.Duration(nzI(s.IntervalMin, 60))*time.Minute {
			due = append(due, s.ID)
		}
	}
	a.Store.mu.RUnlock()
	for _, id := range due {
		if _, busy := gitRunning.LoadOrStore(id, true); busy {
			continue
		}
		go func(id string) {
			defer gitRunning.Delete(id)
			a.gitSyncAndCheck(context.Background(), id, "planificateur")
		}(id)
	}
}

func (a *App) gitSyncAndCheck(ctx context.Context, id, actor string) (int, error) {
	if err := a.gitSync(ctx, id); err != nil {
		return 0, err
	}
	a.Store.mu.Lock()
	defer a.Store.mu.Unlock()
	s := a.Store.GitSources[id]
	if s == nil {
		return 0, nil
	}
	// events already received are re-evaluated against the new head
	return a.gitCheckLocked(s, actor), nil
}

// ---------------------------------------------------------------- API

func gitPublic(s *GitSource, withFiles bool) map[string]any {
	res := []*GitHostResult{}
	drift, conform := 0, 0
	for _, r := range s.Results {
		res = append(res, r)
		drift += len(r.Drift)
		conform += r.Conform
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Hostname < res[j].Hostname })
	m := map[string]any{"id": s.ID, "name": s.Name, "url": s.URL, "branch": s.Branch, "repo_dir": s.RepoDir, "host_dir": s.HostDir, "hosts": s.Hosts,
		"enabled": s.Enabled, "interval_min": s.IntervalMin, "commit": s.Commit, "commit_author": s.CommitAuthor, "commit_subject": s.CommitSubject,
		"commit_at": s.CommitAt, "synced_at": s.SyncedAt, "sync_error": s.SyncError, "file_count": len(s.Files), "has_token": s.Token != "",
		"results": res, "drift_count": drift, "conform_count": conform, "created_at": s.CreatedAt, "created_by": s.CreatedBy}
	if withFiles {
		m["files"] = s.Files
	}
	return m
}

func (a *App) apiGitSources(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	out := []map[string]any{}
	for _, s := range a.Store.GitSources {
		out = append(out, gitPublic(s, false))
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
	_, pub, _ := a.netKey()
	_, gitErr := exec.LookPath("git")
	writeJSON(w, 200, map[string]any{"sources": out, "public_key": pub, "git_available": gitErr == nil})
}

func (a *App) apiGitSource(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	defer a.Store.mu.RUnlock()
	s := a.Store.GitSources[r.PathValue("id")]
	if s == nil {
		notFound(w)
		return
	}
	writeJSON(w, 200, gitPublic(s, true))
}

func (a *App) apiGitSourceSave(w http.ResponseWriter, r *http.Request) {
	var req GitSource
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	req.Name, req.URL, req.Branch = strings.TrimSpace(req.Name), strings.TrimSpace(req.URL), strings.TrimSpace(nz(req.Branch, "main"))
	req.RepoDir, req.HostDir, req.Hosts = strings.Trim(strings.TrimSpace(req.RepoDir), "/"), strings.TrimSpace(req.HostDir), strings.TrimSpace(req.Hosts)
	switch {
	case !reGitName.MatchString(req.Name):
		bad(w, "nom invalide")
		return
	case validGitURL(req.URL) != nil:
		bad(w, validGitURL(req.URL).Error())
		return
	case !reGitBranch.MatchString(req.Branch) || strings.Contains(req.Branch, "..") || strings.HasPrefix(req.Branch, "-"):
		bad(w, "branche invalide")
		return
	case strings.Contains(req.RepoDir, "..") || strings.HasPrefix(req.RepoDir, "-"):
		bad(w, "répertoire du dépôt invalide")
		return
	case !(strings.HasPrefix(req.HostDir, "/") || gitWindows(req.HostDir)) || strings.Contains(req.HostDir, "..") || strings.ContainsAny(req.HostDir, "'%*?"):
		bad(w, "répertoire des hôtes : chemin absolu attendu (/etc/nginx ou C:\\inetpub\\conf)")
		return
	case strings.TrimRight(req.HostDir, `/\`) == "" || len(strings.TrimRight(req.HostDir, `/\`)) <= 3 && gitWindows(req.HostDir):
		bad(w, "répertoire des hôtes : la racine entière n'est pas admise")
		return
	case req.Hosts == "":
		bad(w, "hôtes concernés requis (nom, motif srv-web-* ou group:nom ; * pour tous)")
		return
	}
	id := r.PathValue("id")
	a.Store.mu.Lock()
	var s *GitSource
	if id != "" {
		if s = a.Store.GitSources[id]; s == nil {
			a.Store.mu.Unlock()
			notFound(w)
			return
		}
		if s.Enabled && !req.Enabled && a.needsFourEyes(r) {
			a.Store.mu.Unlock()
			a.fileApproval(w, r, "gitsource.disable", "Arrêt de la comparaison avec le dépôt Git « "+s.Name+" »", req)
			return
		}
	} else {
		for _, x := range a.Store.GitSources {
			if strings.EqualFold(x.Name, req.Name) {
				a.Store.mu.Unlock()
				bad(w, "une source porte déjà ce nom")
				return
			}
		}
		s = &GitSource{ID: newID("git"), CreatedAt: time.Now().UTC(), CreatedBy: actor(r)}
	}
	reset := s.URL != req.URL || s.Branch != req.Branch || s.RepoDir != req.RepoDir || s.HostDir != req.HostDir
	s.Name, s.URL, s.Branch, s.RepoDir, s.HostDir, s.Hosts = req.Name, req.URL, req.Branch, req.RepoDir, req.HostDir, req.Hosts
	s.Enabled, s.IntervalMin = req.Enabled, clamp(nzI(req.IntervalMin, 60), 5, 1440)
	switch req.Token {
	case "••••••••":
	case "":
		s.Token = ""
	default:
		s.Token = a.seal(req.Token)
	}
	if reset {
		s.Files, s.Results, s.Commit, s.SyncedAt = nil, nil, "", time.Time{}
		os.RemoveAll(filepath.Join(a.gitDir(), s.ID+".git"))
	}
	a.Store.GitSources[s.ID] = s
	a.Store.Put("gitsources", s.ID, s)
	out := gitPublic(s, false)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "gitsource.save", s.Name, fmt.Sprintf("%s %s:%s → %s (%s)", s.URL, s.Branch, nz(s.RepoDir, "/"), s.HostDir, s.Hosts))
	writeJSON(w, 200, out)
}

func (a *App) apiGitSourceDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.Store.mu.Lock()
	s := a.Store.GitSources[id]
	if s == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "gitsource.delete", "Suppression de la source Git « "+s.Name+" »", nil)
		return
	}
	delete(a.Store.GitSources, id)
	a.Store.Del("gitsources", id)
	a.Store.mu.Unlock()
	os.RemoveAll(filepath.Join(a.gitDir(), id+".git"))
	a.Audit(actor(r), clientIP(r), "gitsource.delete", s.Name, s.URL)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// apiGitSourceSync fetches the branch now and starts a drift check.
func (a *App) apiGitSourceSync(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, busy := gitRunning.LoadOrStore(id, true); busy {
		writeJSON(w, 409, map[string]any{"error": "synchronisation déjà en cours"})
		return
	}
	defer gitRunning.Delete(id)
	n, err := a.gitSyncAndCheck(r.Context(), id, actor(r))
	a.Store.mu.RLock()
	s := a.Store.GitSources[id]
	var out map[string]any
	if s != nil {
		out = gitPublic(s, false)
	}
	a.Store.mu.RUnlock()
	if s == nil {
		notFound(w)
		return
	}
	a.Audit(actor(r), clientIP(r), "gitsource.sync", s.Name, fmt.Sprintf("commit %s, %d fichier(s), %d hôte(s) interrogé(s)%s", s.Commit, len(s.Files), n, map[bool]string{true: " — " + fmt.Sprint(err), false: ""}[err != nil]))
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error(), "source": out})
		return
	}
	out["hosts_queried"] = n
	writeJSON(w, 200, out)
}
