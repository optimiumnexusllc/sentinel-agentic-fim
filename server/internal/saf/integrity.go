// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
//   - File reputation: known-good / known-bad SHA-256 (Netwrix file reputation,
//     Qualys "MALICIOUS" reputation incidents), with retro-hunt on import.
//   - Control-failure detection (PCI DSS 10.7.2): silent agents and sensors
//     raise alerts and close them automatically on recovery.
//   - Audit-log tamper detection (PCI DSS 10.3.4): truncation or permission
//     change of protected logs without generating noise on normal appends.
//   - Daily signed seals of the platform's own event segments (10.3.4/10.5).

package saf

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- reputation

var sha256Re = regexp.MustCompile(`(?i)\b[a-f0-9]{64}\b`)

// applyReputation adjusts an event from the hash catalogue. Caller holds s.mu.
func (a *App) applyReputation(e *Event, risk *int, minSev *string, reasons *[]string) {
	// the program that wrote the file is checked too
	if e.ProcessSHA != "" {
		if he := a.Store.Hashes[e.ProcessSHA]; he != nil && he.Verdict == "malicious" {
			e.Reputation, *risk, *minSev = "malicious", 100, "critical"
			e.Mitre = append(e.Mitre, "T1204.002")
			*reasons = append(*reasons, "Programme auteur malveillant connu : "+nz(he.Label, he.SHA256[:12])+" ("+he.Source+")")
			return
		}
	}
	if e.SHA256 == "" {
		return
	}
	he := a.Store.Hashes[strings.ToLower(e.SHA256)]
	if he == nil {
		return
	}
	e.Reputation = he.Verdict
	switch he.Verdict {
	case "malicious":
		*risk = 100
		*minSev = "critical"
		e.Mitre = append(e.Mitre, "T1204.002")
		*reasons = append(*reasons, "Empreinte malveillante connue : "+nz(he.Label, he.SHA256[:12])+" ("+he.Source+")")
	case "trusted":
		if e.Action != "read" && e.Action != "deleted" {
			*risk -= 30
			*reasons = append(*reasons, "Empreinte de confiance : "+nz(he.Label, "référence")+" ("+he.Source+") (−30)")
		}
	}
}

func (a *App) apiHashes(w http.ResponseWriter, r *http.Request) {
	q, verdict := strings.ToLower(r.URL.Query().Get("q")), r.URL.Query().Get("verdict")
	a.Store.mu.RLock()
	out := []*HashEntry{}
	counts := map[string]int{}
	for _, h := range a.Store.Hashes {
		counts[h.Verdict]++
		if (verdict == "" || h.Verdict == verdict) && (q == "" || strings.Contains(strings.ToLower(h.SHA256+" "+h.Label+" "+h.Source), q)) {
			out = append(out, h)
		}
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].AddedAt.After(out[j].AddedAt) })
	if len(out) > 1000 {
		out = out[:1000]
	}
	writeJSON(w, 200, map[string]any{"items": out, "counts": counts})
}

type hashImport struct {
	Text       string `json:"text"`
	Verdict    string `json:"verdict"`
	Label      string `json:"label"`
	Source     string `json:"source"`
	BaselineID string `json:"baseline_id"`
}

func parseHashList(text string) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		m := sha256Re.FindString(l)
		if m == "" {
			continue
		}
		label := strings.Trim(strings.TrimSpace(strings.Replace(l, m, "", 1)), ",;\t \"")
		out[strings.ToLower(m)] = label
	}
	return out
}

// apiHashImport adds fingerprints from a list (CSV, sha256sum output, IOC feed)
// or learns every file of a golden baseline as trusted.
func (a *App) apiHashImport(w http.ResponseWriter, r *http.Request) {
	var req hashImport
	if readJSON(r, &req) != nil || (req.Verdict != "trusted" && req.Verdict != "malicious") {
		bad(w, "verdict trusted ou malicious requis")
		return
	}
	entries := parseHashList(req.Text)
	src := nz(strings.TrimSpace(req.Source), "import")
	a.Store.mu.RLock()
	if req.BaselineID != "" {
		b := a.Store.Baselines[req.BaselineID]
		if b == nil || b.Status != "signed" {
			a.Store.mu.RUnlock()
			bad(w, "référence introuvable")
			return
		}
		for _, it := range b.Items {
			if it.SHA256 != "" {
				entries[it.SHA256] = it.Path
			}
		}
		src = "référence dorée " + b.Hostname + " v" + fmt.Sprint(b.Version)
	}
	a.Store.mu.RUnlock()
	if len(entries) == 0 {
		bad(w, "aucune empreinte SHA-256 trouvée")
		return
	}
	if req.Verdict == "trusted" && a.needsFourEyes(r) {
		a.fileApproval(w, r, "hashes.trust", fmt.Sprintf("Ajout de %d empreinte(s) de confiance (%s) — réduit le risque des fichiers correspondants", len(entries), src), req)
		return
	}
	now := time.Now().UTC()
	a.Store.mu.Lock()
	for sha, label := range entries {
		he := &HashEntry{SHA256: sha, Verdict: req.Verdict, Label: nz(req.Label, label), Source: src, AddedAt: now, AddedBy: actor(r)}
		a.Store.Hashes[sha] = he
		a.Store.Put("hashes", sha, he)
	}
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "hashes.import", req.Verdict, fmt.Sprintf("%d empreinte(s) — %s", len(entries), src))
	hits := 0
	if req.Verdict == "malicious" {
		hits = a.retroHunt(entries)
	}
	writeJSON(w, 200, map[string]any{"imported": len(entries), "retro_hunt_hits": hits})
}

func (a *App) apiHashDelete(w http.ResponseWriter, r *http.Request) {
	sha := strings.ToLower(r.PathValue("sha"))
	a.Store.mu.Lock()
	he := a.Store.Hashes[sha]
	if he == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if he.Verdict == "malicious" && a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "hashes.untrust", "Retrait de l'empreinte malveillante "+sha[:16]+"… ("+he.Label+")", nil)
		return
	}
	delete(a.Store.Hashes, sha)
	a.Store.Del("hashes", sha)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "hashes.delete", he.Verdict, sha)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// retroHunt searches past events and signed baselines for newly known-bad hashes.
func (a *App) retroHunt(bad map[string]string) int {
	type hit struct {
		host *Host
		ev   *Event
	}
	var hits []hit
	seen := map[string]bool{}
	for _, e := range a.Store.EventsCopy(func(e *Event) bool { _, ok := bad[strings.ToLower(e.SHA256)]; return e.SHA256 != "" && ok }, 5000) {
		k := e.HostID + "|" + e.Path
		if seen[k] {
			continue
		}
		seen[k] = true
		a.Store.mu.RLock()
		h := a.Store.Hosts[e.HostID]
		a.Store.mu.RUnlock()
		if h != nil {
			hits = append(hits, hit{h, &Event{Source: "intel", Path: e.Path, Action: "modified", SHA256: e.SHA256, TS: time.Now().UTC(),
				RawAction: "recherche rétroactive : empreinte observée le " + e.TS.Format("02/01/2006 15:04")}})
		}
	}
	a.Store.mu.RLock()
	for _, b := range a.Store.Baselines {
		if b.Superseded || b.Status != "signed" {
			continue
		}
		for _, it := range b.Items {
			if _, ok := bad[it.SHA256]; ok && !seen[b.HostID+"|"+it.Path] {
				seen[b.HostID+"|"+it.Path] = true
				if h := a.Store.Hosts[b.HostID]; h != nil {
					hits = append(hits, hit{h, &Event{Source: "intel", Path: it.Path, Action: "modified", SHA256: it.SHA256, TS: time.Now().UTC(),
						RawAction: "recherche rétroactive : présent dans la référence " + b.ID}})
				}
			}
		}
	}
	a.Store.mu.RUnlock()
	for _, x := range hits {
		a.processEvents(x.host, []*Event{x.ev})
	}
	return len(hits)
}

// ---------------------------------------------------------------- control failure (10.7.2)

func (a *App) healthAlert(h *Host, sensor string, silentFor time.Duration, st *Settings) *Alert {
	sev, risk := "high", 75
	if h.Criticality >= 4 {
		sev, risk = "critical", 90
	}
	label := map[string]string{"inventory": "agent d'intégrité", "realtime": "capteur noyau temps réel"}[sensor]
	now := time.Now().UTC()
	al := &Alert{ID: newID("alr"), Seq: a.nextAlertSeq(), CreatedAt: now, UpdatedAt: now, HostID: h.ID, Hostname: h.Hostname, Group: h.Group,
		Title: "Défaillance d'un contrôle de sécurité : " + label + " muet", Path: "agent:" + sensor, Category: "Santé des capteurs",
		Severity: sev, Risk: risk, Status: "new", Count: 1, Mitre: []string{"T1562.001"}, Kind: "health"}
	al.Analysis = &Analysis{Verdict: "needs_review", Confidence: 60, GeneratedBy: "agent:santé", GeneratedAt: now,
		Summary: fmt.Sprintf("Le %s de l'hôte %s (%s) ne communique plus depuis %s (seuil : %d min). Tant qu'il est muet, les modifications de fichiers de cet hôte ne sont plus détectées : c'est une défaillance de contrôle critique au sens de PCI DSS 10.7.2.",
			label, h.Hostname, nz(h.Group, "sans groupe"), silentFor.Round(time.Minute), st.HealthMinutes),
		Hypotheses: []string{"Hôte arrêté ou redémarrage en cours.", "Coupure réseau ou filtrage entre l'hôte et le serveur.", "Service arrêté ou planté (mémoire, disque plein).", "Neutralisation volontaire du contrôle par un attaquant ou un administrateur."},
		Actions:    []string{"Vérifier l'état du service (systemctl status sentinel-fim-agent / Get-Service SentinelFimAgent).", "Contrôler la connectivité vers le serveur et l'espace disque.", "Rechercher une intervention planifiée ; à défaut, traiter comme un incident de sécurité (10.7.3) et documenter la cause et la durée.", "Une fois l'agent rétabli, lancer un contrôle de dérive de la référence pour couvrir la période aveugle."}}
	return al
}

func (a *App) plannedDowntime(h *Host) bool {
	now := time.Now()
	for _, c := range a.Store.Changes {
		if c.State == "approved" && changeCoversHost(c, h) && a.changeActiveAt(c, now) &&
			(strings.TrimSpace(c.Paths) == "" || strings.Contains(c.Paths, "agent")) {
			return true
		}
	}
	return false
}

// checkHealth raises and auto-closes control-failure alerts.
func (a *App) checkHealth() {
	if time.Since(a.started) < 2*time.Duration(a.Settings().HealthMinutes)*time.Minute {
		return // grace period after a server restart
	}
	st := a.Settings()
	lim := time.Duration(st.HealthMinutes) * time.Minute
	var created, recovered []*Alert
	s := a.Store
	s.mu.Lock()
	for _, h := range s.Hosts {
		if h.Virtual {
			continue
		}
		if h.Meta == nil {
			h.Meta = map[string]string{}
		}
		check := func(sensor string, enabled bool, last time.Time, key string) {
			id := h.Meta[key]
			if sensor == "inventory" {
				id = h.HealthAlertID
			}
			silent := enabled && !last.IsZero() && time.Since(last) > lim
			switch {
			case silent && id == "" && !a.plannedDowntime(h):
				al := a.healthAlert(h, sensor, time.Since(last), st)
				s.Alerts[al.ID] = al
				s.Put("alerts", al.ID, al)
				created = append(created, al)
				id = al.ID
			case !silent && id != "":
				if al := s.Alerts[id]; al != nil && (al.Status == "new" || al.Status == "acknowledged" || al.Status == "investigating") {
					d := time.Since(al.CreatedAt).Round(time.Minute) + lim
					a.setAlertStatus(al, "resolved", fmt.Sprintf("Rétabli automatiquement après environ %s d'interruption", d), "agent")
					s.Put("alerts", al.ID, al)
					recovered = append(recovered, al)
				}
				id = ""
			}
			if sensor == "inventory" {
				h.HealthAlertID = id
			} else if id == "" {
				delete(h.Meta, key)
			} else {
				h.Meta[key] = id
			}
		}
		check("inventory", h.NodeKeyHash != "", h.LastSeen, "")
		check("realtime", h.RealtimeSensor, h.RealtimeLastSeen, "rt_alert")
		s.Put("hosts", h.ID, h)
	}
	s.mu.Unlock()
	for _, al := range recovered {
		a.hub.Publish("alert", al)
		a.Audit("system", "", "health.recovered", al.Hostname, al.Resolution)
	}
	for _, al := range created {
		a.Audit("system", "", "health.failure", al.Hostname, al.Title)
	}
	a.afterAlerts(created, st)
}

// ---------------------------------------------------------------- protected logs (10.3.4)

type logState struct {
	Size, Inode int64
	Mode, Owner string
}

var logStates sync.Map // host|path -> logState

// normLogSnapshot turns a log-state snapshot row into a tamper event, if any.
func normLogSnapshot(hostID string, c map[string]any) *Event {
	p := str(c["path"])
	if p == "" {
		return nil
	}
	cur := logState{Size: atoi64(c["size"]), Inode: atoi64(c["inode"]), Mode: str(c["mode"]), Owner: str(c["uid"]) + ":" + str(c["gid"])}
	k := hostID + "|" + p
	prevAny, ok := logStates.Load(k)
	logStates.Store(k, cur)
	if !ok {
		return nil
	}
	prev := prevAny.(logState)
	if prev.Inode != cur.Inode {
		return nil // rotation: a new file took the name
	}
	switch {
	case cur.Size < prev.Size:
		return &Event{Source: "osquery", Path: p, Action: "truncated", Size: cur.Size, Inode: cur.Inode, Mode: cur.Mode, TS: time.Now().UTC(),
			RawAction: fmt.Sprintf("taille passée de %d à %d octets sans rotation", prev.Size, cur.Size)}
	case cur.Mode != prev.Mode || cur.Owner != prev.Owner:
		return &Event{Source: "osquery", Path: p, Action: "attributes", Size: cur.Size, Inode: cur.Inode, Mode: cur.Mode, TS: time.Now().UTC(),
			RawAction: fmt.Sprintf("droits %s %s → %s %s", prev.Mode, prev.Owner, cur.Mode, cur.Owner)}
	}
	return nil
}

func logSnapshotSQL(paths []string) string {
	var conds []string
	for _, p := range uniq(paths) {
		if strings.Contains(p, "%") {
			conds = append(conds, "path LIKE "+sqlQuote(p))
		} else {
			conds = append(conds, "path = "+sqlQuote(p))
		}
	}
	return "SELECT path, size, inode, mode, uid, gid FROM file WHERE (" + strings.Join(conds, " OR ") + ") AND type = 'regular';"
}

// ---------------------------------------------------------------- daily seals

func (a *App) sealsPath() string { return filepath.Join(a.Cfg.DataDir, "seals.jsonl") }

func (a *App) loadSeals() []Seal {
	f, err := os.Open(a.sealsPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Seal
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var s Seal
		if json.Unmarshal(sc.Bytes(), &s) == nil {
			out = append(out, s)
		}
	}
	return out
}

func sealHash(s Seal) string {
	s.Hash, s.Signature, s.PQSignature = "", "", ""
	b, _ := json.Marshal(s)
	return sha256Hex(b)
}

func fileSHA256(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := newSHA()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

var sealMu sync.Mutex

// sealSegments seals every completed daily event segment (chained + signed).
func (a *App) sealSegments() int {
	sealMu.Lock()
	defer sealMu.Unlock()
	seals := a.loadSeals()
	done := map[string]bool{}
	prev := strings.Repeat("0", 64)
	for _, s := range seals {
		done[s.Day] = true
		prev = s.Hash
	}
	today := time.Now().UTC().Format("20060102")
	files, _ := filepath.Glob(filepath.Join(a.Cfg.DataDir, "db", "events", "events-*.jsonl"))
	sort.Strings(files)
	f, err := os.OpenFile(a.sealsPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0
	}
	defer f.Close()
	n := 0
	for _, p := range files {
		day := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "events-"), ".jsonl")
		if day >= today || done[day] {
			continue
		}
		sum, size, err := fileSHA256(p)
		if err != nil {
			continue
		}
		s := Seal{Day: day, File: filepath.Base(p), SHA256: sum, Size: size, SealedAt: time.Now().UTC(), PrevHash: prev}
		s.Hash = sealHash(s)
		s.Signature = hex.EncodeToString(a.Sign([]byte(s.Hash)))
		s.PQSignature = a.pqSign(s.Hash)
		b, _ := json.Marshal(s)
		f.Write(append(b, '\n'))
		prev = s.Hash
		n++
	}
	f.Sync()
	return n
}

type SealStatus struct {
	Seal
	Status   string    `json:"status"`            // ok | altered | purged | missing | broken_chain | bad_signature
	PQStatus string    `json:"pq_status"`         // ok | absent | invalid
	TSStatus string    `json:"ts_status"`         // trusted | ok | absent | invalid
	TSTime   time.Time `json:"ts_time,omitempty"` // date certified by the time-stamping authority
	TSA      string    `json:"tsa,omitempty"`     // its certificate subject
	TSError  string    `json:"ts_error,omitempty"`
}

func (a *App) verifySeals() (bool, []SealStatus) {
	sealMu.Lock()
	defer sealMu.Unlock()
	ok := true
	prev := strings.Repeat("0", 64)
	var out []SealStatus
	cut := time.Now().UTC().AddDate(0, 0, -a.Settings().RetentionDays).Format("20060102")
	tokens := a.loadSealTimestamps()
	roots := a.tsaRoots()
	pub := a.signKey.Public().(ed25519.PublicKey)
	for _, s := range a.loadSeals() {
		st := SealStatus{Seal: s, Status: "ok", PQStatus: "absent", TSStatus: "absent"}
		if s.PQSignature != "" {
			st.PQStatus = "invalid"
			if a.pqVerify(s.Hash, s.PQSignature) {
				st.PQStatus = "ok"
			}
		}
		if t, found := tokens[s.Hash]; found {
			st.TSStatus = "invalid"
			if info, err := verifySealToken(t, s.Hash, roots); err != nil {
				st.TSError = err.Error()
				if info != nil { // signed and intact, but the authority is not the configured one
					st.TSStatus, st.TSTime, st.TSA = "ok", info.Time, info.TSA
				}
			} else {
				st.TSStatus, st.TSTime, st.TSA = map[bool]string{true: "trusted", false: "ok"}[info.Trusted], info.Time, info.TSA
			}
		}
		sig, _ := hex.DecodeString(s.Signature)
		if s.PrevHash != prev || sealHash(s) != s.Hash {
			st.Status, ok = "broken_chain", false
		} else if !ed25519.Verify(pub, []byte(s.Hash), sig) || st.PQStatus == "invalid" || st.TSStatus == "invalid" {
			st.Status, ok = "bad_signature", false
		} else if sum, err := a.segmentDigest(s.File); err != nil {
			if s.Day < cut {
				st.Status = "purged"
			} else {
				st.Status, ok = "missing", false
			}
		} else if sum != s.SHA256 {
			st.Status, ok = "altered", false
		}
		prev = s.Hash
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Day > out[j].Day })
	return ok, out
}

func (a *App) apiSeals(w http.ResponseWriter, r *http.Request) {
	a.sealSegments()
	ok, list := a.verifySeals()
	if list == nil {
		list = []SealStatus{} // a fresh installation has no sealed day yet: an empty list, not null
	}
	if len(list) > 400 {
		list = list[:400]
	}
	a.Audit(actor(r), clientIP(r), "seals.verify", "", fmt.Sprintf("ok=%v sceaux=%d", ok, len(list)))
	writeJSON(w, 200, map[string]any{"ok": ok, "seals": list, "key_fingerprint": a.signFP, "pq_key_fingerprint": a.pqFP,
		"pq_algorithm": "SLH-DSA-SHA2-128s (FIPS 205)", "tsa_url": a.Settings().TSAURL})
}

// leafPin is curl's --pinnedpubkey value for the served certificate: the
// bootstrap script itself is authenticated before it runs.
func (a *App) leafPin() string {
	if len(a.tlsCert.Certificate) == 0 {
		return ""
	}
	c, err := x509.ParseCertificate(a.tlsCert.Certificate[0])
	if err != nil {
		return ""
	}
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256//" + base64.StdEncoding.EncodeToString(h[:])
}

// winBootstrap compiles a pinned downloader (Windows PowerShell 5.1 cannot
// run scriptblock certificate callbacks reliably).
func winBootstrap(caFP string) string {
	return `Add-Type 'using System.Net;using System.Security.Cryptography.X509Certificates;public static class SafBoot{static bool V(object s,X509Certificate c,X509Chain h,System.Net.Security.SslPolicyErrors e){if((e&System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch)!=0)return false;foreach(var x in h.ChainElements)if(System.BitConverter.ToString(System.Security.Cryptography.SHA256.Create().ComputeHash(x.Certificate.RawData)).Replace("-","").ToLower()=="` + caFP + `")return true;return false;}public static string Get(string u){ServicePointManager.SecurityProtocol=(SecurityProtocolType)3072;ServicePointManager.ServerCertificateValidationCallback=V;try{var w=new WebClient();w.Encoding=System.Text.Encoding.UTF8;return w.DownloadString(u);}finally{ServicePointManager.ServerCertificateValidationCallback=null;}}}'`
}

// segmentDigest hashes a sealed segment, compressed or not: the seal covers
// the original content.
func (a *App) segmentDigest(file string) (string, error) {
	p := filepath.Join(a.Cfg.DataDir, "db", "events", file)
	if _, err := os.Stat(p); err == nil {
		return segmentSHA256(p)
	}
	return segmentSHA256(p + ".gz")
}

// sealedDays lists the days covered by a seal.
func (a *App) sealedDays() map[string]bool {
	m := map[string]bool{}
	for _, s := range a.loadSeals() {
		m[s.Day] = true
	}
	return m
}
