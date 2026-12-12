// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent.
//
// Configuration assessment (CIS-style hardening checks). The checks arrive in
// the signed policy as declarative tests: the agent reads files, kernel
// parameters, the registry or the security policy and never runs anything the
// server sends. Results go back as one "saf_scm" snapshot; the server scores
// them, tracks drift and applies the exceptions.

package agent

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Assessment is the configuration benchmark of the signed policy.
type Assessment struct {
	Benchmark       string     `json:"benchmark"`
	Version         string     `json:"version"`
	IntervalMinutes int        `json:"interval_minutes"`
	Checks          []SCMCheck `json:"checks"`
}

// SCMCheck is one declarative test.
type SCMCheck struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Path    string `json:"path,omitempty"`    // file (glob, "," separated), key, mount point, module, unit, package ("|" = alternatives)
	Name    string `json:"name,omitempty"`    // setting / registry value / policy key
	Pattern string `json:"pattern,omitempty"` // regular expression (file_line)
	Op      string `json:"op,omitempty"`      // eq ne le ge range in match nomatch maskge contains empty notempty
	Value   string `json:"value,omitempty"`
	Default string `json:"default,omitempty"` // value assumed when the setting is absent
	Missing string `json:"missing,omitempty"` // pass | fail | na when the target does not exist (default fail)
	Owner   string `json:"owner,omitempty"`   // allowed owner uids ("0")
	Group   string `json:"group,omitempty"`   // allowed group ids ("0,42")
}

// SCMResult is the outcome of one check.
type SCMResult struct {
	ID       string `json:"id"`
	Status   string `json:"status"` // pass | fail | na | error
	Evidence string `json:"evidence,omitempty"`
}

type scmEnv struct {
	cache map[string]any // per-run caches (security policy export, packages…)
}

var errNA = fmt.Errorf("non applicable")

// absent builds the result for a missing target.
func absent(c SCMCheck, what string) SCMResult {
	st := nzStr(c.Missing, "fail")
	return SCMResult{ID: c.ID, Status: st, Evidence: what + " absent"}
}

func nzStr(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// RunAssessment evaluates every check (each one bounded, never fatal).
func RunAssessment(ctx context.Context, as *Assessment) []SCMResult {
	env := &scmEnv{cache: map[string]any{}}
	out := make([]SCMResult, 0, len(as.Checks))
	for _, c := range as.Checks {
		if ctx.Err() != nil {
			break
		}
		r := func() (r SCMResult) {
			defer func() {
				if p := recover(); p != nil {
					r = SCMResult{ID: c.ID, Status: "error", Evidence: fmt.Sprint(p)}
				}
			}()
			return evalCheck(env, c)
		}()
		r.ID = c.ID
		if len(r.Evidence) > 300 {
			r.Evidence = r.Evidence[:300] + "…"
		}
		out = append(out, r)
	}
	return out
}

func evalCheck(env *scmEnv, c SCMCheck) SCMResult {
	switch c.Kind {
	case "file_exists", "file_absent":
		files := globAll(c.Path)
		if (len(files) > 0) == (c.Kind == "file_exists") {
			return SCMResult{Status: "pass", Evidence: strings.Join(files, ", ")}
		}
		if c.Kind == "file_exists" {
			return SCMResult{Status: "fail", Evidence: c.Path + " absent"}
		}
		return SCMResult{Status: "fail", Evidence: "présent : " + strings.Join(files, ", ")}
	case "file_line":
		return evalFileLine(c)
	case "file_value":
		return evalFileValue(c, splitKV)
	case "sshd":
		return evalSSHD(c)
	}
	return evalPlatform(env, c)
}

// globAll expands "," separated globs.
func globAll(spec string) []string {
	var out []string
	for _, g := range strings.Split(spec, ",") {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		m, _ := filepath.Glob(g)
		out = append(out, m...)
	}
	sort.Strings(out)
	return out
}

// configLines returns the meaningful lines (no comments, no blanks).
func configLines(p string) ([]string, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
			continue
		}
		out = append(out, l)
	}
	return out, sc.Err()
}

func evalFileLine(c SCMCheck) SCMResult {
	re, err := regexp.Compile(c.Pattern)
	if err != nil {
		return SCMResult{Status: "error", Evidence: "expression invalide"}
	}
	files := globAll(c.Path)
	if len(files) == 0 {
		return absent(c, c.Path)
	}
	for _, f := range files {
		lines, err := configLines(f)
		if err != nil {
			continue
		}
		for _, l := range lines {
			if re.MatchString(l) {
				if c.Op == "nomatch" {
					return SCMResult{Status: "fail", Evidence: f + " : " + l}
				}
				return SCMResult{Status: "pass", Evidence: f + " : " + l}
			}
		}
	}
	if c.Op == "nomatch" {
		return SCMResult{Status: "pass", Evidence: "aucune ligne interdite"}
	}
	return SCMResult{Status: "fail", Evidence: "aucune ligne conforme dans " + strings.Join(files, ", ")}
}

func splitKV(l string) (string, string) {
	if k, v, ok := strings.Cut(l, "="); ok && !strings.ContainsAny(strings.TrimSpace(k), " \t") {
		return strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`)
	}
	f := strings.Fields(l)
	if len(f) == 0 {
		return "", ""
	}
	return f[0], strings.TrimSpace(strings.TrimPrefix(l, f[0]))
}

// evalFileValue: "key value" or "key = value"; the last occurrence wins
// (login.defs, pwquality.conf), across the files in order.
func evalFileValue(c SCMCheck, split func(string) (string, string)) SCMResult {
	files := globAll(c.Path)
	val, where, found := "", "", false
	for _, f := range files {
		lines, err := configLines(f)
		if err != nil {
			continue
		}
		for _, l := range lines {
			if k, v := split(l); strings.EqualFold(k, c.Name) {
				val, where, found = v, f, true
			}
		}
	}
	if !found {
		if c.Default != "" {
			return compareResult(c, c.Default, c.Name+" absent : valeur par défaut "+c.Default)
		}
		if len(files) == 0 {
			return absent(c, c.Path)
		}
		return absent(c, c.Name)
	}
	return compareResult(c, val, fmt.Sprintf("%s = %s (%s)", c.Name, val, where))
}

// evalSSHD follows sshd semantics: first occurrence wins, Include expanded
// in place (relative to /etc/ssh), Match blocks ignored.
func evalSSHD(c SCMCheck) SCMResult {
	main := nzStr(c.Path, "/etc/ssh/sshd_config")
	if _, err := os.Stat(main); err != nil {
		return absent(c, main)
	}
	var walk func(p string, depth int) (string, string, bool)
	walk = func(p string, depth int) (string, string, bool) {
		if depth > 4 {
			return "", "", false
		}
		lines, err := configLines(p)
		if err != nil {
			return "", "", false
		}
		for _, l := range lines {
			k, v := splitKV(l)
			switch {
			case strings.EqualFold(k, "Match"):
				return "", "", false
			case strings.EqualFold(k, "Include"):
				for _, g := range strings.Fields(v) {
					if !filepath.IsAbs(g) {
						g = filepath.Join(filepath.Dir(main), g)
					}
					m, _ := filepath.Glob(g)
					sort.Strings(m)
					for _, f := range m {
						if val, w, ok := walk(f, depth+1); ok {
							return val, w, true
						}
					}
				}
			case strings.EqualFold(k, c.Name):
				return v, p, true
			}
		}
		return "", "", false
	}
	if v, where, ok := walk(main, 0); ok {
		return compareResult(c, v, fmt.Sprintf("%s %s (%s)", c.Name, v, where))
	}
	return compareResult(c, c.Default, c.Name+" absent : défaut d'OpenSSH « "+c.Default+" »")
}

// parseNum reads integers, octal masks and durations (30, 1m, 2h).
func parseNum(s string) (float64, bool) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0, false
	}
	mult := 1.0
	switch s[len(s)-1] {
	case 's':
		s = s[:len(s)-1]
	case 'm':
		s, mult = s[:len(s)-1], 60
	case 'h':
		s, mult = s[:len(s)-1], 3600
	case 'd':
		s, mult = s[:len(s)-1], 86400
	}
	v, err := strconv.ParseFloat(s, 64)
	return v * mult, err == nil
}

// compare applies the operator of a check to an observed value.
func compare(op, got, want string) bool {
	g := strings.TrimSpace(got)
	switch op {
	case "", "eq":
		if a, ok := parseNum(g); ok {
			if b, ok := parseNum(want); ok {
				return a == b
			}
		}
		return strings.EqualFold(g, want)
	case "ne":
		return !compare("eq", got, want)
	case "le", "ge":
		a, ok1 := parseNum(g)
		b, ok2 := parseNum(want)
		if !ok1 || !ok2 {
			return false
		}
		if op == "le" {
			return a <= b
		}
		return a >= b
	case "range":
		lo, hi, _ := strings.Cut(want, "-")
		return compare("ge", g, lo) && compare("le", g, hi)
	case "in":
		for _, w := range strings.Split(want, ",") {
			if compare("eq", g, strings.TrimSpace(w)) {
				return true
			}
		}
		return false
	case "match":
		re, err := regexp.Compile(want)
		return err == nil && re.MatchString(g)
	case "nomatch":
		re, err := regexp.Compile(want)
		return err == nil && !re.MatchString(g)
	case "maskge": // umask at least as restrictive as want (octal)
		a, err1 := strconv.ParseUint(g, 8, 32)
		b, err2 := strconv.ParseUint(want, 8, 32)
		return err1 == nil && err2 == nil && a&b == b
	case "contains": // comma lists (user rights)
		have := map[string]bool{}
		for _, x := range strings.Split(g, ",") {
			have[strings.ToLower(strings.TrimSpace(x))] = true
		}
		for _, w := range strings.Split(want, ",") {
			if !have[strings.ToLower(strings.TrimSpace(w))] {
				return false
			}
		}
		return true
	case "subset": // every granted entry is allowed
		allowed := map[string]bool{}
		for _, x := range strings.Split(want, ",") {
			allowed[strings.ToLower(strings.TrimSpace(x))] = true
		}
		for _, x := range strings.Split(g, ",") {
			if x = strings.ToLower(strings.TrimSpace(x)); x != "" && !allowed[x] {
				return false
			}
		}
		return true
	case "empty":
		return g == ""
	case "notempty":
		return g != ""
	}
	return false
}

func compareResult(c SCMCheck, got, evidence string) SCMResult {
	if compare(c.Op, got, c.Value) {
		return SCMResult{Status: "pass", Evidence: evidence}
	}
	return SCMResult{Status: "fail", Evidence: evidence + " ; attendu " + opText(c.Op, c.Value)}
}

func opText(op, v string) string {
	switch op {
	case "", "eq":
		return "= " + v
	case "ne":
		return "≠ " + v
	case "le":
		return "≤ " + v
	case "ge":
		return "≥ " + v
	case "range":
		return "entre " + strings.Replace(v, "-", " et ", 1)
	case "in":
		return "parmi " + v
	case "maskge":
		return "au moins " + v
	case "contains":
		return "contient " + v
	case "subset":
		return "limité à " + v
	case "empty":
		return "vide"
	case "notempty":
		return "renseigné"
	}
	return op + " " + v
}

// ---------------------------------------------------------------- schedule

var scmRunning atomic.Bool

// maybeAssess runs the benchmark of the policy when due (or forced).
func (a *Agent) maybeAssess(ctx context.Context, force bool) string {
	p := a.Policy()
	as := p.Assessment
	if as == nil || len(as.Checks) == 0 || a.passive {
		return "aucun référentiel de configuration dans la politique"
	}
	every := time.Duration(clampI(nzI(as.IntervalMinutes, 720), 15, 10080)) * time.Minute
	a.mu.Lock()
	due := force || as.Version != a.scmVersion || time.Since(a.scmLast) >= every
	a.mu.Unlock()
	if !due {
		return "évaluation à jour"
	}
	if !scmRunning.CompareAndSwap(false, true) {
		return "évaluation déjà en cours"
	}
	defer scmRunning.Store(false)
	t0 := time.Now()
	res := RunAssessment(ctx, as)
	pass, fail := 0, 0
	for _, r := range res {
		switch r.Status {
		case "pass":
			pass++
		case "fail":
			fail++
		}
	}
	row := map[string]any{"benchmark": as.Benchmark, "version": as.Version, "ms": time.Since(t0).Milliseconds(), "results": res, "forced": force}
	if err := a.sendResults(ctx, []osqResult{{Name: "saf_scm", HostIdentifier: a.hostID, UnixTime: time.Now().Unix(), Snapshot: []map[string]any{row}}}); err != nil {
		log.Printf("évaluation de configuration : envoi : %v", err)
		return "envoi impossible : " + err.Error()
	}
	a.mu.Lock()
	a.scmLast, a.scmVersion = time.Now(), as.Version
	a.mu.Unlock()
	msg := fmt.Sprintf("évaluation %s : %d conforme(s), %d non conforme(s) sur %d contrôle(s) en %d ms", as.Benchmark, pass, fail, len(res), time.Since(t0).Milliseconds())
	log.Print(msg)
	return msg
}
