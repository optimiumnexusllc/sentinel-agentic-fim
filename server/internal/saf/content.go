// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Content capture & difference viewer (Tripwire "Difference Viewer", Wazuh
// "report_changes"/"nodiff", FileVantage "content capture"):
//   - text files of capture-enabled profiles are collected through the agent
//     carver when they change, and when a baseline is signed;
//   - secrets are never collected (nodiff globs) and secret values that appear
//     in captured files are masked before anything is written to disk;
//   - each version is diffed against the previous one (Myers algorithm) and
//     the added lines are inspected by the analysis agent.

package saf

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Binary locations are never content-captured (hashes are enough).
var noContentGlobs = []string{"/usr/bin/**", "/usr/sbin/**", "/bin/**", "/sbin/**", "/boot/**", "/usr/lib/**", "/lib/**", "/lib64/**",
	"**/*.{exe,dll,sys,so,ko,bin,jar,war,zip,gz,tgz,xz,bz2,7z,png,jpg,gif,pdf,iso,img,db,sqlite}",
	`C:\Windows\System32\*`, `C:\Windows\SysWOW64\*`}

func (a *App) versionsDir() string { return filepath.Join(a.Cfg.DataDir, "versions") }

// contentEligible decides whether a path may be captured. Caller holds s.mu.
func (a *App) contentEligible(h *Host, path string, size int64) bool {
	if h.Virtual || strings.HasPrefix(path, "HKEY_") || path == "" {
		return false
	}
	maxB := int64(a.Settings().ContentMaxKB) * 1024
	if size > maxB {
		return false
	}
	for _, g := range append(defaultNoDiff, noContentGlobs...) {
		if globMatch(g, path) {
			return false
		}
	}
	for _, p := range a.profilesFor(h) {
		if !p.CaptureContent {
			continue
		}
		for _, n := range p.NoDiff {
			if globMatch(n, path) {
				return false
			}
		}
		for _, ps := range p.Paths {
			if pathMatchesSpec(ps.Path, path) {
				return true
			}
		}
	}
	return false
}

// requestContent schedules the collection of a changed file. Caller holds s.mu.
func (a *App) requestContent(h *Host, e *Event) {
	if h.NodeKeyHash == "" || (e.Action != "created" && e.Action != "modified") || !a.contentEligible(h, e.Path, e.Size) {
		return
	}
	if a.carveIdx == nil {
		a.carveIdx = map[string][]*Carve{}
	}
	recent := a.carveIdx[h.ID][:0]
	for _, c := range a.carveIdx[h.ID] {
		if time.Since(c.CreatedAt) < time.Hour {
			recent = append(recent, c)
			if c.Path == e.Path && (c.Status == "pending" || c.Status == "receiving") && time.Since(c.CreatedAt) < 10*time.Minute {
				a.carveIdx[h.ID] = recent
				return // already on its way
			}
		}
	}
	a.carveIdx[h.ID] = recent
	if len(recent) >= 60 {
		return // rate limit per host and hour
	}
	q := &DistQuery{ID: newID("dq"), HostID: h.ID, SQL: "SELECT * FROM carves WHERE carve = 1 AND path = " + sqlQuote(e.Path) + ";",
		Purpose: "carve", RefID: e.ID, Label: "Capture de contenu " + e.Path, CreatedAt: time.Now().UTC(), CreatedBy: "agent", Status: "pending"}
	c := &Carve{ID: newID("crv"), RequestID: q.ID, HostID: h.ID, Hostname: h.Hostname, Path: e.Path, Status: "pending",
		CreatedAt: time.Now().UTC(), CreatedBy: "agent", Purpose: "content", RefID: e.ID}
	a.Store.Queries[q.ID], a.Store.Carves[c.ID] = q, c
	a.carveIdx[h.ID] = append(a.carveIdx[h.ID], c)
	a.Store.Put("queries", q.ID, q)
	a.Store.Put("carves", c.ID, c)
}

// scheduleBaselineContent captures the reference content of the text files of
// a freshly signed baseline, so that the first later change has a diff.
// Explicit equality constraints only: the agent never reads anything else.
// Caller holds s.mu.
func (a *App) scheduleBaselineContent(b *Baseline) {
	h, p := a.Store.Hosts[b.HostID], a.Store.Profiles[b.ProfileID]
	if h == nil || p == nil || !p.CaptureContent || h.NodeKeyHash == "" {
		return
	}
	var paths []string
	var total int64
	for _, it := range b.Items {
		if len(paths) >= 300 || total > 20<<20 {
			break
		}
		if a.contentEligible(h, it.Path, it.Size) {
			paths = append(paths, it.Path)
			total += it.Size
		}
	}
	for i := 0; i < len(paths); i += 50 {
		j := min(i+50, len(paths))
		var quoted []string
		for _, x := range paths[i:j] {
			quoted = append(quoted, sqlQuote(x))
		}
		q := &DistQuery{ID: newID("dq"), HostID: h.ID, SQL: "SELECT * FROM carves WHERE carve = 1 AND path IN (" + strings.Join(quoted, ",") + ");",
			Purpose: "carve", RefID: b.ID, Label: fmt.Sprintf("Contenu de référence (%d fichiers)", j-i), CreatedAt: time.Now().UTC(), CreatedBy: "agent", Status: "pending"}
		c := &Carve{ID: newID("crv"), RequestID: q.ID, HostID: h.ID, Hostname: h.Hostname, Status: "pending", CreatedAt: time.Now().UTC(),
			CreatedBy: "agent", Purpose: "content", RefID: b.ID}
		a.Store.Queries[q.ID], a.Store.Carves[c.ID] = q, c
		a.Store.Put("queries", q.ID, q)
		a.Store.Put("carves", c.ID, c)
	}
}

// ---------------------------------------------------------------- redaction

var secretLine = regexp.MustCompile(`(?i)^(\s*[\w.\-\[\]"']*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|credential|auth[_-]?key|access[_-]?key|client[_-]?secret|connection[_-]?string|jdbc\.password)[\w.\-\[\]"']*\s*(?:=|:|=>)\s*)(\S.*)$`)
var uriCreds = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]+:)([^@\s]+)(@)`)
var pemBegin = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)

// redact masks secret values; returns the safe text and the number of masks.
func redact(text string) (string, int) {
	lines := strings.Split(text, "\n")
	n := 0
	inPEM := false
	for i, l := range lines {
		switch {
		case pemBegin.MatchString(l):
			inPEM = true
			lines[i] = "-----BEGIN PRIVATE KEY----- ••••••••"
			n++
			continue
		case inPEM:
			if strings.Contains(l, "-----END") {
				inPEM = false
				lines[i] = "-----END PRIVATE KEY-----"
			} else {
				lines[i] = "••••••••"
			}
			continue
		}
		if m := secretLine.FindStringSubmatch(l); m != nil && !strings.HasPrefix(strings.TrimSpace(l), "#") {
			lines[i] = m[1] + "••••••••"
			n++
			continue
		}
		if uriCreds.MatchString(l) {
			lines[i] = uriCreds.ReplaceAllString(l, "${1}••••••••${3}")
			n++
		}
	}
	return strings.Join(lines, "\n"), n
}

// ---------------------------------------------------------------- diff (Myers)

type diffOp struct {
	Kind byte // ' ', '+', '-'
	Text string
}

func myers(a, b []string, maxD int) ([]diffOp, bool) {
	n, m := len(a), len(b)
	max := n + m
	if max == 0 {
		return nil, true
	}
	if maxD > max {
		maxD = max
	}
	off := max
	v := make([]int, 2*max+2)
	var trace [][]int
	found := false
	for d := 0; d <= maxD && !found; d++ {
		trace = append(trace, append([]int(nil), v...))
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || (k != d && v[off+k-1] < v[off+k+1]) {
				x = v[off+k+1]
			} else {
				x = v[off+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x++
				y++
			}
			v[off+k] = x
			if x >= n && y >= m {
				found = true
				break
			}
		}
	}
	if !found {
		return nil, false
	}
	trace = append(trace, append([]int(nil), v...))
	var ops []diffOp
	x, y := n, m
	for d := len(trace) - 2; d >= 0 && (x > 0 || y > 0); d-- {
		vv := trace[d]
		k := x - y
		var pk int
		if k == -d || (k != d && vv[off+k-1] < vv[off+k+1]) {
			pk = k + 1
		} else {
			pk = k - 1
		}
		px := vv[off+pk]
		py := px - pk
		for x > px && y > py {
			ops = append(ops, diffOp{' ', a[x-1]})
			x--
			y--
		}
		if d > 0 {
			if x == px {
				ops = append(ops, diffOp{'+', b[y-1]})
				y--
			} else {
				ops = append(ops, diffOp{'-', a[x-1]})
				x--
			}
		}
	}
	for x > 0 && y > 0 {
		ops = append(ops, diffOp{' ', a[x-1]})
		x--
		y--
	}
	for i, j := 0, len(ops)-1; i < j; i, j = i+1, j-1 {
		ops[i], ops[j] = ops[j], ops[i]
	}
	return ops, true
}

// unified renders hunks with 3 lines of context.
func unified(ops []diffOp, oldName, newName string) (string, int, int) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", oldName, newName)
	add, del := 0, 0
	const ctx = 3
	i := 0
	ln, rn := 1, 1
	for i < len(ops) {
		if ops[i].Kind == ' ' {
			i++
			ln++
			rn++
			continue
		}
		start := max(0, i-ctx)
		ls, rs := ln-(i-start), rn-(i-start)
		end, quiet := i, 0
		for end < len(ops) {
			if ops[end].Kind == ' ' {
				quiet++
				if quiet > 2*ctx {
					break
				}
			} else {
				quiet = 0
			}
			end++
		}
		end = min(len(ops), end-max(0, quiet-ctx))
		lc, rc := 0, 0
		var body strings.Builder
		for _, o := range ops[start:end] {
			body.WriteByte(o.Kind)
			body.WriteString(o.Text)
			body.WriteByte('\n')
			switch o.Kind {
			case ' ':
				lc++
				rc++
			case '-':
				lc++
				del++
			case '+':
				rc++
				add++
			}
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n%s", ls, lc, rs, rc, body.String())
		for _, o := range ops[i:end] {
			if o.Kind != '+' {
				ln++
			}
			if o.Kind != '-' {
				rn++
			}
		}
		i = end
	}
	return sb.String(), add, del
}

// ---------------------------------------------------------------- content inspection

type finding struct {
	re    *regexp.Regexp
	label string
	mitre string
}

var findings = []finding{
	{regexp.MustCompile(`(?i)\b(curl|wget|fetch)\b[^|;]*\|\s*(ba|z|k)?sh\b`), "Téléchargement et exécution d'une charge distante", "T1105"},
	{regexp.MustCompile(`(?i)/dev/tcp/|\bnc(at)?\b[^\n]*\s-e\s|\bbash\s+-i\b|\bmkfifo\b|socat\s+exec`), "Shell inversé", "T1059.004"},
	{regexp.MustCompile(`(?i)base64\s+(-d|--decode)|frombase64string|echo\s+['"]?[A-Za-z0-9+/]{60,}={0,2}`), "Charge encodée en base64", "T1027"},
	{regexp.MustCompile(`NOPASSWD|ALL\s*=\s*\(\s*ALL(\s*:\s*ALL)?\s*\)\s*ALL`), "Privilèges sudo étendus", "T1548.003"},
	{regexp.MustCompile(`(?i)^\s*auth\s+sufficient\s+pam_permit\.so|pam_exec\.so`), "Chaîne d'authentification PAM contournée", "T1556.003"},
	{regexp.MustCompile(`(?i)^\s*(PermitRootLogin\s+yes|PasswordAuthentication\s+yes|PermitEmptyPasswords\s+yes)`), "Durcissement SSH affaibli", "T1098"},
	{regexp.MustCompile(`LD_PRELOAD|^\s*/[^\s]+\.so\s*$`), "Préchargement de bibliothèque", "T1574.006"},
	{regexp.MustCompile(`^\s*(ssh-(rsa|ed25519|dss)|ecdsa-sha2-\S+)\s+AAAA`), "Nouvelle clé SSH autorisée", "T1098.004"},
	{regexp.MustCompile(`(?i)https?://(\d{1,3}\.){3}\d{1,3}`), "Accès à une adresse IP brute", "T1071"},
	{regexp.MustCompile(`(?i)chmod\s+(\+s|u\+s|[0-7]?[4-7][0-7]{3})\b`), "Positionnement d'un bit SUID", "T1548.001"},
	{regexp.MustCompile(`(?i)(^|\s)/(tmp|dev/shm|var/tmp)/\S+`), "Exécution depuis un répertoire temporaire", "T1059"},
	{regexp.MustCompile(`(?i)\b(eval|assert|system|passthru|shell_exec|popen|proc_open)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)`), "Web shell PHP", "T1505.003"},
	{regexp.MustCompile(`(?i)Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter`), "Web shell JSP", "T1505.003"},
	{regexp.MustCompile(`(?i)<script[^>]+src=["']?https?://`), "Injection d'un script externe", "T1059.007"},
	{regexp.MustCompile(`(?i)^\s*\d+\.\d+\.\d+\.\d+\s+\S*(swift|bank|banque|paiement|payment|login|auth|sso|api)\S*`), "Redirection de nom sensible (hosts)", "T1565.001"},
}

func inspect(lines []string) (labels []string, mitre []string) {
	seen := map[string]bool{}
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		for _, f := range findings {
			if !seen[f.label] && f.re.MatchString(l) {
				seen[f.label] = true
				labels = append(labels, f.label)
				mitre = append(mitre, f.mitre)
			}
		}
	}
	return
}

// ---------------------------------------------------------------- ingestion

func normCarvePath(name, hint string) string {
	if hint != "" {
		return hint
	}
	if len(name) > 1 && name[1] == ':' {
		return strings.ReplaceAll(name, "/", `\`)
	}
	if !strings.HasPrefix(name, "/") {
		return "/" + name
	}
	return name
}

// ingestContent processes a completed content carve. Must NOT hold s.mu.
func (a *App) ingestContent(c *Carve, archive []byte) error {
	tr := tar.NewReader(bytes.NewReader(archive))
	type file struct {
		path string
		data []byte
	}
	var files []file
	for {
		hd, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hd.Typeflag != tar.TypeReg && hd.Typeflag != tar.TypeRegA {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, 8<<20))
		if err != nil {
			return err
		}
		hint := ""
		if c.RefID != "" && strings.HasPrefix(c.RefID, "evt_") {
			hint = c.Path
		}
		files = append(files, file{normCarvePath(hd.Name, hint), data})
	}
	if len(files) == 0 {
		return errors.New("archive vide")
	}
	os.MkdirAll(a.versionsDir(), 0o700)
	s := a.Store
	s.mu.Lock()
	h := s.Hosts[c.HostID]
	if h == nil {
		s.mu.Unlock()
		return errors.New("hôte inconnu")
	}
	var newAlerts []*Alert
	stored := 0
	for _, f := range files {
		if !a.contentEligible(h, f.path, int64(len(f.data))) {
			continue // defence in depth: never keep anything outside the capture scope
		}
		v := a.storeVersion(h, f.path, f.data, c)
		if v == nil {
			continue
		}
		stored++
		if strings.HasPrefix(c.RefID, "evt_") {
			if al := a.linkVersion(h, v, c.RefID); al != nil {
				newAlerts = append(newAlerts, al)
			}
		}
	}
	c.Files = stored
	s.Put("carves", c.ID, c)
	s.mu.Unlock()
	a.afterAlerts(newAlerts, a.Settings())
	return nil
}

// storeVersion writes a redacted version and its diff. Caller holds s.mu.
func (a *App) storeVersion(h *Host, path string, data []byte, c *Carve) *FileVersion {
	sum := sha256Hex(data)
	var prev *FileVersion
	for _, v := range a.Store.Versions {
		if v.HostID == h.ID && v.Path == path && (prev == nil || v.CapturedAt.After(prev.CapturedAt)) {
			prev = v
		}
	}
	if prev != nil && prev.SHA256 == sum {
		return nil
	}
	os.MkdirAll(a.versionsDir(), 0o700)
	v := &FileVersion{ID: newID("ver"), HostID: h.ID, Hostname: h.Hostname, Path: path, SHA256: sum, Size: int64(len(data)), CapturedAt: time.Now().UTC()}
	if strings.HasPrefix(c.RefID, "evt_") {
		v.EventID = c.RefID
	}
	if int64(len(data)) <= int64(nzI(a.Settings().ContentMaxKB, 256))*1024 && !a.Settings().NoRollbackCopy {
		// exact bytes, sealed: what rollback writes back (the text copy is redacted and normalised)
		if os.WriteFile(filepath.Join(a.versionsDir(), v.ID+".raw"), []byte(a.sealBytes(data, v.ID)), 0o600) == nil {
			v.Restorable = true
		}
	}
	head := data
	if len(head) > 8000 {
		head = head[:8000]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		v.Binary = true
	} else {
		text, n := redact(strings.ReplaceAll(string(data), "\r\n", "\n"))
		v.Redacted = n
		os.WriteFile(filepath.Join(a.versionsDir(), v.ID+".txt"), []byte(text), 0o600)
		newLines := strings.Split(text, "\n")
		var added []string
		if prev != nil && !prev.Binary {
			v.PrevID = prev.ID
			old, _ := os.ReadFile(filepath.Join(a.versionsDir(), prev.ID+".txt"))
			ops, ok := myers(strings.Split(string(old), "\n"), newLines, 4000)
			if ok {
				diff, ad, de := unified(ops, path+" ("+prev.CapturedAt.Format("2006-01-02 15:04")+")", path+" ("+v.CapturedAt.Format("2006-01-02 15:04")+")")
				v.Added, v.Removed = ad, de
				os.WriteFile(filepath.Join(a.versionsDir(), v.ID+".diff"), []byte(diff), 0o600)
				for _, o := range ops {
					if o.Kind == '+' {
						added = append(added, o.Text)
					}
				}
			} else {
				os.WriteFile(filepath.Join(a.versionsDir(), v.ID+".diff"), []byte("(différences trop nombreuses pour être affichées)\n"), 0o600)
			}
		} else if strings.HasPrefix(c.RefID, "evt_") {
			added = newLines // first capture of a created/changed file: inspect it whole
		}
		v.Findings, _ = inspect(added)
	}
	a.Store.Versions[v.ID] = v
	a.Store.Put("versions", v.ID, v)
	return v
}

// linkVersion attaches a version to its event; suspicious content escalates.
// Caller holds s.mu. Returns a newly created alert, if any.
func (a *App) linkVersion(h *Host, v *FileVersion, eventID string) *Alert {
	e := a.Store.EventByID(eventID)
	if e == nil {
		return nil
	}
	e.VersionID = v.ID
	if v.Binary {
		e.DiffSummary = "contenu binaire"
	} else if v.PrevID == "" {
		e.DiffSummary = "première version capturée"
	} else {
		e.DiffSummary = fmt.Sprintf("+%d / −%d lignes", v.Added, v.Removed)
	}
	var created *Alert
	if len(v.Findings) > 0 {
		_, mitre := inspect(nil)
		for _, f := range v.Findings {
			for _, fd := range findings {
				if fd.label == f {
					mitre = append(mitre, fd.mitre)
				}
			}
		}
		e.Mitre = uniq(append(e.Mitre, mitre...))
		e.Reasons = append(e.Reasons, "Contenu suspect détecté par l'agent : "+strings.Join(v.Findings, ", "))
		e.Risk = clamp(e.Risk+15*len(v.Findings), 0, 100)
		e.Severity = sevFromRisk(e.Risk)
		if sevRank(e.Severity) < 3 {
			e.Severity = "high"
		}
		if e.AlertID == "" {
			st := a.Settings()
			al, isNew := a.upsertAlert(h, e, st)
			if e.Authorized {
				al.Title = "Contenu suspect dans une modification autorisée (" + e.ChangeRef + ")"
			}
			e.AlertID = al.ID
			if isNew {
				created = al
			}
		}
	}
	a.Store.UpdateEvent(e)
	a.hub.Publish("event", e)
	if al := a.Store.Alerts[e.AlertID]; al != nil {
		if sevRank(e.Severity) > sevRank(al.Severity) {
			al.Severity = e.Severity
		}
		if e.Risk > al.Risk {
			al.Risk = e.Risk
		}
		al.Mitre = uniq(append(al.Mitre, e.Mitre...))
		al.Analysis = a.analyze(al, h)
		line := "Différence de contenu : " + e.DiffSummary
		if v.Redacted > 0 {
			line += fmt.Sprintf(" (%d valeur(s) secrète(s) masquée(s))", v.Redacted)
		}
		if len(v.Findings) > 0 {
			line += " — contenu suspect : " + strings.Join(v.Findings, ", ")
			al.Analysis.Hypotheses = uniq(append([]string{"Les lignes ajoutées contiennent : " + strings.Join(v.Findings, ", ") + "."}, al.Analysis.Hypotheses...))
			if al.Analysis.Verdict != "malicious" {
				al.Analysis.Verdict, al.Analysis.Confidence = "malicious", max(al.Analysis.Confidence, 80)
			}
		}
		al.Analysis.Context = append(al.Analysis.Context, line)
		al.UpdatedAt = time.Now().UTC()
		a.Store.Put("alerts", al.ID, al)
		a.hub.Publish("alert", al)
	}
	return created
}

// versionPayload returns content and diff for the console (redacted text only).
func (a *App) versionPayload(v *FileVersion) map[string]any {
	content, _ := os.ReadFile(filepath.Join(a.versionsDir(), v.ID+".txt"))
	diff, _ := os.ReadFile(filepath.Join(a.versionsDir(), v.ID+".diff"))
	return map[string]any{"version": v, "content": string(content), "diff": string(diff)}
}

func (a *App) versionHistory(hostID, path string) []*FileVersion {
	var out []*FileVersion
	for _, v := range a.Store.Versions {
		if v.HostID == hostID && v.Path == path {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CapturedAt.After(out[j].CapturedAt) })
	return out
}
