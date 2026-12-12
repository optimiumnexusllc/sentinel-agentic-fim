// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — ransomware detection: behaviour of each program over
// a sliding window (volume of changes, content becoming random, ransomware
// extensions, ransom notes, decoy files), one consolidated alert, and an
// optional automatic response (suspend or stop the program).

package agent

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// RansomInfo is the consolidated evidence of a ransomware alert.
type RansomInfo struct {
	Files       int      `json:"files"`
	HighEntropy int      `json:"high_entropy"`
	Extensions  int      `json:"extensions"`
	Notes       int      `json:"notes"`
	Renamed     int      `json:"renamed"`
	Deleted     int      `json:"deleted"`
	Decoys      int      `json:"decoys"`
	Dirs        int      `json:"dirs"`
	WindowSec   int      `json:"window_s"`
	Trigger     string   `json:"trigger"`
	Sample      []string `json:"sample"`
	Response    string   `json:"response"` // alert | suspend | kill
	Result      string   `json:"result,omitempty"`
}

const ransomWindow = 60 * time.Second

type rsig struct {
	at                                      time.Time
	path                                    string
	high, ext, note, decoy, renamed, delete bool
}

type rwin struct {
	sigs    []rsig
	ev      Event // last event: author fields
	alerted time.Time
}

type ransomWatch struct {
	mu  sync.Mutex
	win map[string]*rwin
}

func (a *Agent) ransomObserve(ev Event) {
	var high, ext, note, decoy bool
	for _, f := range ev.Findings {
		switch f.Code {
		case "entropy_jump":
			high = true
		case "ransom_extension":
			ext = true
		case "ransom_note":
			note = true
		case "decoy_touched":
			decoy = true
		}
	}
	key := ev.Process
	if ev.PID > 0 {
		key = fmt.Sprintf("%s|%d", ev.Process, ev.PID)
	}
	if key == "" {
		key = "?"
	}
	now := time.Now()
	s := rsig{at: now, path: ev.Path, high: high, ext: ext, note: note, decoy: decoy, renamed: ev.Action == "moved", delete: ev.Action == "deleted"}
	r := &a.ransom
	r.mu.Lock()
	if r.win == nil {
		r.win = map[string]*rwin{}
	}
	w := r.win[key]
	if w == nil {
		if len(r.win) > 5000 {
			r.win = map[string]*rwin{}
		}
		w = &rwin{}
		r.win[key] = w
	}
	w.sigs = append(w.sigs, s)
	w.ev = ev
	cut := 0
	for cut < len(w.sigs) && now.Sub(w.sigs[cut].at) > ransomWindow {
		cut++
	}
	w.sigs = w.sigs[cut:]
	info := RansomInfo{WindowSec: int(ransomWindow / time.Second)}
	dirs, noteDirs := map[string]bool{}, map[string]bool{}
	for _, x := range w.sigs {
		info.Files++
		dirs[filepath.Dir(x.path)] = true
		if x.high {
			info.HighEntropy++
		}
		if x.ext {
			info.Extensions++
		}
		if x.note {
			info.Notes++
			noteDirs[filepath.Dir(x.path)] = true
		}
		if x.renamed {
			info.Renamed++
		}
		if x.delete {
			info.Deleted++
		}
		if x.decoy {
			info.Decoys++
		}
	}
	info.Dirs = len(dirs)
	switch {
	case info.Decoys > 0:
		info.Trigger = "fichier leurre modifié"
	case info.Files >= 20 && info.HighEntropy >= 10:
		info.Trigger = fmt.Sprintf("%d fichiers dont le contenu est devenu aléatoire en moins d'une minute", info.HighEntropy)
	case info.Extensions >= 10:
		info.Trigger = fmt.Sprintf("%d fichiers renommés avec une extension de rançongiciel", info.Extensions)
	case len(noteDirs) >= 3:
		info.Trigger = fmt.Sprintf("notes de rançon déposées dans %d répertoires", len(noteDirs))
	case info.Files >= 50 && info.Renamed+info.Deleted >= 25 && info.HighEntropy >= 5:
		info.Trigger = "renommages et suppressions en masse avec contenu chiffré"
	}
	fire := info.Trigger != "" && now.Sub(w.alerted) > 10*time.Minute
	if fire {
		w.alerted = now
		for i := len(w.sigs) - 1; i >= 0 && len(info.Sample) < 12; i-- {
			info.Sample = append(info.Sample, w.sigs[i].path)
		}
	}
	author := w.ev
	r.mu.Unlock()
	if fire {
		a.ransomAlert(author, info)
	}
}

func (a *Agent) ransomAlert(author Event, info RansomInfo) {
	info.Response = a.Policy().RansomResponse
	if info.Response == "" {
		info.Response = "alert"
	}
	if info.Response != "alert" {
		base := strings.ToLower(filepath.Base(strings.ReplaceAll(author.Process, `\`, "/")))
		switch {
		case author.PID <= 4 || author.PID == int64(os.Getpid()):
			info.Result = "réponse non appliquée : processus système ou inconnu"
		case protectedProcs[base] || protectedProcs[strings.TrimSuffix(base, " (terminé)")]:
			info.Result = "réponse non appliquée : processus essentiel du système (" + base + ")"
		case info.Response == "kill":
			if err := killProcess(author.PID); err != nil {
				info.Result = "arrêt du processus impossible : " + err.Error()
			} else {
				info.Result = fmt.Sprintf("processus %d arrêté", author.PID)
			}
		default:
			if err := suspendProcess(author.PID); err != nil {
				info.Result = "suspension du processus impossible : " + err.Error()
			} else {
				info.Result = fmt.Sprintf("processus %d suspendu (reprise possible après analyse)", author.PID)
			}
		}
	}
	dir := commonDir(info.Sample)
	ev := Event{Path: dir, Action: "ransomware", Source: "agent", Category: "Rançongiciel",
		Process: author.Process, PID: author.PID, PPID: author.PPID, Parent: author.Parent, Cmdline: author.Cmdline,
		User: author.User, AUID: author.AUID, ProcSHA: author.ProcSHA, Container: author.Container, Identity: author.Identity, Pod: author.Pod,
		Operation: "comportement de rançongiciel : " + info.Trigger, Ransom: &info,
		Findings: []Finding{{Code: "ransomware", Severity: "critical", Detail: info.Trigger}}}
	log.Printf("ALERTE rançongiciel : %s (programme %s, pid %d) — réponse : %s %s", info.Trigger, nz(author.Process, "inconnu"), author.PID, info.Response, info.Result)
	a.emit(ev)
}

func commonDir(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	sep := "/"
	if runtime.GOOS == "windows" {
		sep = `\`
	}
	pre := strings.Split(filepath.Dir(paths[0]), sep)
	for _, p := range paths[1:] {
		d := strings.Split(filepath.Dir(p), sep)
		n := 0
		for n < len(pre) && n < len(d) && strings.EqualFold(pre[n], d[n]) {
			n++
		}
		pre = pre[:n]
	}
	if len(pre) == 0 || (len(pre) == 1 && pre[0] == "") {
		return sep
	}
	return strings.Join(pre, sep)
}

// ---------------------------------------------------------------- decoys

// Decoy files are placed in directories chosen by the security team. Nobody
// has any reason to touch them: any change is a strong sign of ransomware or
// of an intruder browsing the server.

type decoySet struct {
	mu    sync.Mutex
	files map[string]string // path → sha256
}

func decoysPath(dataDir string) string { return filepath.Join(dataDir, "decoys.json") }

func (d *decoySet) has(p string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.files[p]
	return ok
}

func (a *Agent) loadDecoys() {
	a.decoys.mu.Lock()
	defer a.decoys.mu.Unlock()
	a.decoys.files = map[string]string{}
	if b, err := os.ReadFile(decoysPath(a.cfg.DataDir)); err == nil {
		json.Unmarshal(b, &a.decoys.files)
	}
}

func decoyContent(seed []byte) []byte {
	// a small, plausible spreadsheet export (zip container, low entropy text)
	var b strings.Builder
	b.WriteString("PK\x03\x04\x14\x00\x00\x00\x08\x00")
	b.WriteString("IBAN;Titulaire;Solde;Devise;Agence\n")
	for i := 0; i < 120; i++ {
		v := int(seed[i%len(seed)])
		fmt.Fprintf(&b, "FR76 3000 %04d %04d %04d %04d %03d;Client %03d;%d,%02d;EUR;Agence %02d\n", 1000+v, 2000+i, 3000+v*3, 4000+i*7, v, i, v*137+i, i%100, v%40)
	}
	return []byte(b.String())
}

// ensureDecoys creates the decoy files of the policy (and removes those of
// directories no longer listed). A decoy that was changed is put back.
func (a *Agent) ensureDecoys(dirs []string) {
	ps := a.Patterns()
	want := map[string]bool{}
	m := hmac.New(sha256.New, []byte(a.nodeKey))
	for _, dir := range dirs {
		dir = filepath.Clean(dir)
		fi, err := os.Stat(dir)
		if err != nil || !fi.IsDir() {
			continue
		}
		if !ps.MayContain(dir) && !isRoot(ps, dir) {
			log.Printf("fichier leurre de %s ignoré : répertoire non surveillé en temps réel", dir)
			continue
		}
		m.Reset()
		m.Write([]byte("decoy|" + dir))
		seed := m.Sum(nil)
		name := "Comptes-Clients-" + strings.ToUpper(hex.EncodeToString(seed[:2])) + ".xlsx"
		if runtime.GOOS != "windows" {
			name = "." + name
		}
		want[filepath.Join(dir, name)] = true
		p := filepath.Join(dir, name)
		data := decoyContent(seed)
		h := sha256.Sum256(data)
		sum := hex.EncodeToString(h[:])
		a.decoys.mu.Lock()
		a.decoys.files[p] = sum
		a.decoys.mu.Unlock()
		if cur, ok := a.statFile(p); ok && cur.SHA256 == sum {
			a.state.Put(p, cur)
			continue
		}
		if err := writeFileAtomic(p, data, 0o644); err != nil {
			log.Printf("fichier leurre %s : %v", p, err)
			continue
		}
		hideFile(p)
		if cur, ok := a.statFile(p); ok {
			a.state.Put(p, cur)
		}
	}
	a.decoys.mu.Lock()
	for p := range a.decoys.files {
		if !want[p] {
			os.Remove(p)
			a.state.Delete(p)
			delete(a.decoys.files, p)
		}
	}
	b, _ := json.Marshal(a.decoys.files)
	a.decoys.mu.Unlock()
	writeFileAtomic(decoysPath(a.cfg.DataDir), b, 0o600)
}

func isRoot(ps *PatternSet, dir string) bool {
	for _, r := range ps.Roots() {
		if strings.EqualFold(filepath.Clean(r), dir) {
			return true
		}
	}
	return false
}

func removeDecoys(dataDir string) {
	var files map[string]string
	if b, err := os.ReadFile(decoysPath(dataDir)); err == nil {
		json.Unmarshal(b, &files)
	}
	keys := make([]string, 0, len(files))
	for p := range files {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	for _, p := range keys {
		os.Remove(p)
	}
	os.Remove(decoysPath(dataDir))
}
