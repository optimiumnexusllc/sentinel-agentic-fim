// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: read-access monitoring.
//
// Integrity monitoring sees changes; the theft of a secret is a read. The
// policy lists sensitive files (password hashes, private keys, card data
// exports…) whose opening for reading is reported with the program, the
// account and the session. Known legitimate readers (login, sshd…) are
// listed in the policy and stay silent. Linux: fanotify FAN_OPEN on each file
// (inode marks); Windows: ReadData audit entry (4663) on each file.

package agent

import (
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// readGuard keeps the files watched for reads and limits repeated reports.
type readGuard struct {
	mu    sync.Mutex
	files map[string]bool
	allow []string
	last  map[string]time.Time // path|exe -> last report
}

func newReadGuard() *readGuard {
	return &readGuard{files: map[string]bool{}, last: map[string]time.Time{}}
}

// expandReadWatch resolves the globs of the policy into existing files.
func expandReadWatch(globs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range globs {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		m, _ := filepath.Glob(g)
		if len(m) == 0 && !strings.ContainsAny(g, "*?[") {
			m = []string{g}
		}
		for _, p := range m {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	if len(out) > 2000 {
		out = out[:2000] // inode marks / SACL entries: bounded
	}
	return out
}

func (g *readGuard) watched(p string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.files[p] || g.files[strings.ToLower(p)]
}

// allowed: a known legitimate reader (glob on the program path).
func (g *readGuard) allowed(exe string) bool {
	g.mu.Lock()
	allow := g.allow
	g.mu.Unlock()
	e := strings.ToLower(strings.TrimSuffix(exe, " (terminé)"))
	for _, a := range allow {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" {
			continue
		}
		if ok, _ := filepath.Match(a, e); ok || a == e || (!strings.ContainsAny(a, `/\`) && strings.EqualFold(filepath.Base(e), a)) {
			return true
		}
	}
	return false
}

// throttle: one report per file and program every 10 minutes.
func (g *readGuard) throttle(p, exe string) bool {
	k := p + "|" + exe
	g.mu.Lock()
	defer g.mu.Unlock()
	if t, ok := g.last[k]; ok && time.Since(t) < 10*time.Minute {
		return true
	}
	g.last[k] = time.Now()
	if len(g.last) > 5000 {
		for kk, t := range g.last {
			if time.Since(t) > 10*time.Minute {
				delete(g.last, kk)
			}
		}
	}
	return false
}

// reportRead emits a read event (after the allow list and the throttle).
func (a *Agent) reportRead(p string, pi *procInfo, source string) {
	if pi == nil || a.reads.allowed(pi.exe) || a.reads.throttle(p, pi.exe) {
		return
	}
	e := Event{Path: p, Action: "read", Source: source, Process: pi.exe, PID: pi.pid, PPID: pi.ppid, Parent: pi.parent,
		Cmdline: pi.cmdline, User: pi.user, AUID: pi.auid, ProcSHA: pi.exeSHA, Container: pi.container, Identity: pi.id, Pod: pi.pod,
		Operation: "ouverture en lecture d'un fichier sensible"}
	if cat, ok := a.Patterns().Category(p); ok {
		e.Category = cat
	} else {
		e.Category = "Lecture de fichier sensible"
	}
	a.emit(e)
}

// applyReadWatch (re)installs the read marks of the policy.
func (a *Agent) applyReadWatch() {
	p := a.Policy()
	files := expandReadWatch(p.ReadWatch)
	a.reads.mu.Lock()
	a.reads.allow = append([]string(nil), p.ReadAllow...)
	a.reads.mu.Unlock()
	marked := platformReadWatch(a, files)
	a.reads.mu.Lock()
	a.reads.files = map[string]bool{}
	for _, f := range marked {
		a.reads.files[f] = true
		a.reads.files[strings.ToLower(f)] = true
	}
	a.reads.mu.Unlock()
}
