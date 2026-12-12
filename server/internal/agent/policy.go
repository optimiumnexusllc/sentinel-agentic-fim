// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — central management of the native agent.
//
// The server pushes a signed policy (Ed25519, key pinned at enrolment over
// the pinned TLS channel). The policy carries every tunable setting and the
// remote commands; an unsigned or wrongly signed policy is rejected and
// reported. The agent reports its status every minute and acknowledges each
// command with its result.

package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Policy is the agent configuration managed from the console.
type Policy struct {
	Version       int64     `json:"version"`
	ScanMinutes   int       `json:"scan_minutes"`      // catch-up integrity scan period
	ScanMBps      int       `json:"scan_mbps"`         // hashing throughput cap
	HashMaxMB     int       `json:"hash_max_mb"`       // larger files: metadata only
	DebounceMs    int       `json:"debounce_ms"`       // coalescing of bursts
	WindowsAudit  string    `json:"windows_audit"`     // auto | off (process attribution on Windows)
	Fanotify      *bool     `json:"fanotify"`          // Linux process attribution (default on)
	PausedUntil   int64     `json:"paused_until"`      // maintenance: no real-time events until (unix)
	Tamper        bool      `json:"tamper_protection"` // Windows: administrators cannot stop the service
	ExtraExcludes []string  `json:"extra_excludes"`    // host- or group-specific exclusions
	StatusSeconds int       `json:"status_seconds"`    // telemetry period
	Commands      []Command `json:"commands"`
	// advanced integrity and protection
	Locks            []string    `json:"locks"`                        // files made unmodifiable (globs)
	AutoRestore      bool        `json:"auto_restore"`                 // restore a protected file changed anyway
	RansomResponse   string      `json:"ransomware_response"`          // alert | suspend | kill
	DecoyDirs        []string    `json:"decoy_dirs"`                   // directories receiving a decoy file
	VerifyOrigin     *bool       `json:"verify_origin"`                // package (Linux) / Authenticode (Windows) verification
	Servers          []string    `json:"servers,omitempty"`            // all servers, high availability (host:port)
	Assessment       *Assessment `json:"assessment,omitempty"`         // configuration benchmark (CIS-style)
	Databases        []DBTarget  `json:"databases,omitempty"`          // database catalogs to monitor
	ReadWatch        []string    `json:"read_watch,omitempty"`         // sensitive files whose reads are reported (globs)
	ReadAllow        []string    `json:"read_allow,omitempty"`         // legitimate readers (program globs)
	ShareScanMinutes int         `json:"share_scan_minutes,omitempty"` // scan period of roots on network shares (no change notification)
}

// Command is a remote action, signed with the policy.
type Command struct {
	ID      string            `json:"id"`
	Kind    string            `json:"kind"` // scan | diagnostics | assess | upgrade | restart | restore_audit | unprotect | rollback | attest
	Args    map[string]string `json:"args,omitempty"`
	Issued  int64             `json:"issued"`
	Expires int64             `json:"expires"`
	By      string            `json:"by"`
}

func defaultPolicy() Policy {
	return Policy{ScanMinutes: 60, ScanMBps: 40, HashMaxMB: 256, DebounceMs: 1500, WindowsAudit: "auto", StatusSeconds: 60}
}

func (a *Agent) Policy() Policy {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.policy
}

// verifyPolicy checks the server signature against the pinned key.
func (a *Agent) verifyPolicy(raw, sig string) (*Policy, error) {
	pub := a.serverKey()
	if pub == nil {
		return nil, errors.New("clé de signature du serveur non épinglée")
	}
	s, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || !ed25519.Verify(pub, []byte(raw), s) {
		return nil, errors.New("signature de la politique invalide")
	}
	p := defaultPolicy()
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (a *Agent) serverKey() ed25519.PublicKey {
	b, err := a.readSecret("server_key")
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(b)
}

// applyPolicy installs a verified policy and runs its new commands.
func (a *Agent) applyPolicy(ctx context.Context, p *Policy) {
	if p.ScanMBps > 0 {
		a.cfg.ScanMBps = clampI(p.ScanMBps, 1, 2000)
	}
	if p.HashMaxMB > 0 {
		a.cfg.HashMaxMB = clampI(p.HashMaxMB, 1, 4096)
	}
	if p.DebounceMs > 0 {
		a.deb.setDelay(time.Duration(clampI(p.DebounceMs, 100, 60000)) * time.Millisecond)
	}
	if len(p.Servers) > 0 {
		a.setServers(p.Servers)
	}
	a.mu.Lock()
	old := a.policy
	a.policy = *p
	if p.ScanMinutes > 0 && a.cfg.ScanMinutes == 0 {
		a.scanEvery = time.Duration(clampI(p.ScanMinutes, 5, 10080)) * time.Minute
	}
	a.mu.Unlock()
	if p.Version != old.Version {
		log.Printf("politique d'agent v%d appliquée", p.Version)
	}
	if a.passive { // selftest, one-shot scan: never act on the service or run commands
		return
	}
	if b, err := os.ReadFile(filepath.Join(a.cfg.DataDir, "unprotected")); err == nil {
		if hmac.Equal([]byte(strings.TrimSpace(string(b))), []byte(a.unprotectToken(p.Version))) {
			a.runCommands(ctx, p) // protection lifted by a signed command for this policy version
			return
		}
		os.Remove(filepath.Join(a.cfg.DataDir, "unprotected"))
		old.Version = 0 // new policy: re-apply the protection setting
	}
	if !a.passive {
		select {
		case <-a.ready:
			go a.applyProtections(true)
		default: // applied after the initial scan
		}
	}
	if p.Tamper != old.Tamper || old.Version == 0 {
		if err := setTamperProtection(p.Tamper); err != nil {
			log.Printf("protection contre l'arrêt : %v", err)
		}
	}
	a.runCommands(ctx, p)
}

func clampI(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// Paused reports whether real-time events are suspended (maintenance).
func (a *Agent) Paused() bool {
	p := a.Policy()
	return p.PausedUntil > time.Now().Unix()
}

// ---------------------------------------------------------------- commands

func (a *Agent) commandDone(id string) bool {
	b, _ := os.ReadFile(filepath.Join(a.cfg.DataDir, "commands.log"))
	return strings.Contains(string(b), id+"\n")
}

func (a *Agent) markCommand(id string) {
	f, err := os.OpenFile(filepath.Join(a.cfg.DataDir, "commands.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		f.WriteString(id + "\n")
		f.Close()
	}
}

func (a *Agent) ackCommand(ctx context.Context, c Command, status, detail string) {
	a.markCommand(c.ID)
	row := map[string]any{"id": c.ID, "kind": c.Kind, "status": status, "detail": detail, "at": time.Now().Unix()}
	if err := a.sendResults(ctx, []osqResult{{Name: "saf_agent_cmd", HostIdentifier: a.hostID, UnixTime: time.Now().Unix(), Snapshot: []map[string]any{row}}}); err != nil {
		log.Printf("accusé de la commande %s : %v", c.ID, err)
	}
}

var restartHook = func() { os.Exit(3) } // the service manager restarts the agent

func (a *Agent) runCommand(ctx context.Context, c Command) {
	log.Printf("commande %s (%s) émise par %s", c.Kind, c.ID, c.By)
	switch c.Kind {
	case "scan":
		n := a.Scan(ctx, false, "scan")
		a.Flush(ctx)
		a.ackCommand(ctx, c, "done", fmt.Sprintf("analyse complète : %d fichier(s) suivis, %d changement(s) détecté(s)", a.state.Len(), n))
	case "diagnostics":
		a.ackCommand(ctx, c, "done", a.diagnostics())
	case "assess":
		a.ackCommand(ctx, c, "done", a.maybeAssess(ctx, true))
	case "db_snapshot":
		msg, failed := a.maybeSnapshotDBs(ctx, true)
		st := "done"
		if failed {
			st = "error"
		}
		a.ackCommand(ctx, c, st, msg)
	case "restore_audit":
		err := RestoreAudit(a.cfg.DataDir)
		a.ackCommand(ctx, c, statusOf(err), errText(err, "audit et SACL d'origine restaurés"))
	case "unprotect":
		// lifted until the next policy version (survives restarts: uninstall,
		// maintenance), then the group policy applies again
		err := setTamperProtection(false)
		if err == nil {
			writeFileAtomic(filepath.Join(a.cfg.DataDir, "unprotected"), []byte(a.unprotectToken(a.Policy().Version)), 0o600)
		}
		a.ackCommand(ctx, c, statusOf(err), errText(err, "protection contre l'arrêt levée"))
	case "attest":
		row, err := a.attest(ctx, c.Args["nonce"])
		if err == nil {
			row["command"] = c.ID
			if err = a.sendResults(ctx, []osqResult{{Name: "saf_attest", HostIdentifier: a.hostID, UnixTime: time.Now().Unix(), Snapshot: []map[string]any{row}}}); err == nil {
				a.ackCommand(ctx, c, "done", fmt.Sprintf("citation TPM envoyée (%v)", row["selection"]))
				break
			}
		}
		a.ackCommand(ctx, c, "error", err.Error())
	case "rollback":
		detail, err := a.rollback(c)
		a.ackCommand(ctx, c, statusOf(err), errText(err, detail)) // the write itself is reported by the watcher
	case "restart":
		a.ackCommand(ctx, c, "done", "redémarrage")
		a.state.Save()
		restartHook()
	case "upgrade":
		detail, err := a.upgrade(ctx, c)
		a.ackCommand(ctx, c, statusOf(err), errText(err, detail))
		if err == nil {
			a.state.Save()
			restartHook()
		}
	default:
		a.ackCommand(ctx, c, "error", "commande inconnue")
	}
}

func statusOf(err error) string {
	if err != nil {
		return "error"
	}
	return "done"
}

func errText(err error, ok string) string {
	if err != nil {
		return err.Error()
	}
	return ok
}

// upgrade replaces the agent binary with a version whose SHA-256 is part of
// the signed command, downloaded over the pinned TLS channel.
func (a *Agent) upgrade(ctx context.Context, c Command) (string, error) {
	plat := runtime.GOOS + "/" + runtime.GOARCH
	path, want := c.Args["url:"+plat], strings.ToLower(c.Args["sha256:"+plat])
	if path == "" || len(want) != 64 {
		return "", fmt.Errorf("aucun binaire signé pour %s", plat)
	}
	if c.Args["version"] == Version {
		return "déjà en version " + Version, nil
	}
	resp, err := a.do(ctx, func(base string) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, "GET", base+path, nil)
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("téléchargement : HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 200<<20))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != want {
		return "", errors.New("empreinte du binaire différente de la commande signée : mise à jour refusée")
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	tmp := exe + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return "", err
	}
	old := exe + ".old"
	os.Remove(old)
	if err := os.Rename(exe, old); err != nil { // Windows allows renaming a running image
		os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, exe); err != nil {
		os.Rename(old, exe)
		return "", err
	}
	return "mise à jour vers " + c.Args["version"] + " (empreinte vérifiée)", nil
}

func (a *Agent) diagnostics() string {
	a.Stats.Lock()
	defer a.Stats.Unlock()
	return fmt.Sprintf("version %s %s/%s · événements %d · envoyés %d · analyses %d · surveillances %d · attribution %s · état %d fichiers · erreur %s",
		Version, runtime.GOOS, runtime.GOARCH, a.Stats.Events, a.Stats.Sent, a.Stats.Scans, a.Stats.Watches, a.Stats.AttrMode, a.state.Len(), nzs2(a.Stats.WatchErr, "aucune"))
}

func nzs2(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// ---------------------------------------------------------------- telemetry

var started = time.Now()

func (a *Agent) statusRow(state string) map[string]any {
	a.Stats.Lock()
	st := map[string]any{"state": state, "version": Version, "platform": runtime.GOOS + "/" + runtime.GOARCH, "uptime": int64(time.Since(started).Seconds()),
		"events": a.Stats.Events, "sent": a.Stats.Sent, "scans": a.Stats.Scans, "last_scan": a.Stats.LastScan.Unix(), "watches": a.Stats.Watches,
		"attribution": a.Stats.AttrMode, "watch_error": a.Stats.WatchErr}
	a.Stats.Unlock()
	a.qmu.Lock()
	st["queue"] = len(a.queue)
	a.qmu.Unlock()
	if fi, err := os.Stat(a.spoolPath()); err == nil {
		st["spool_bytes"] = fi.Size()
	}
	p := a.Policy()
	st["policy_version"], st["paused"], st["tamper_protection"] = p.Version, a.Paused(), p.Tamper
	st["files"], st["binary_sha256"], st["mem_bytes"] = a.state.Len(), selfSHA(), memRSS()
	st["state_tampered"] = a.tampered
	return st
}

var selfSum string

func selfSHA() string {
	if selfSum == "" {
		if exe, err := os.Executable(); err == nil {
			selfSum = hashFile(exe, 0)
		}
	}
	return selfSum
}

func (a *Agent) sendStatus(ctx context.Context, state string) error {
	return a.sendResults(ctx, []osqResult{{Name: "saf_agent_status", HostIdentifier: a.hostID, UnixTime: time.Now().Unix(), Snapshot: []map[string]any{a.statusRow(state)}}})
}

// WriteLocalStatus lets "sentinel-fim-agent status" read the running state.
func (a *Agent) writeLocalStatus() {
	b, _ := json.MarshalIndent(a.statusRow("running"), "", "  ")
	writeFileAtomic(filepath.Join(a.cfg.DataDir, "status.json"), b, 0o600)
}

// SetPassive makes this instance ignore remote commands and service settings
// (used by selftest and the one-shot scan, which run beside the service).
func (a *Agent) SetPassive() { a.passive = true }

func (a *Agent) runCommands(ctx context.Context, p *Policy) {
	for _, c := range p.Commands {
		if a.commandDone(c.ID) {
			continue
		}
		if c.Expires > 0 && time.Now().Unix() > c.Expires {
			a.ackCommand(ctx, c, "expired", "commande expirée")
			continue
		}
		go a.runCommand(ctx, c)
	}
}

// unprotectToken seals the "protection lifted" marker with the agent's key:
// a local administrator cannot forge it to keep the service unprotected
// after a reboot.
func (a *Agent) unprotectToken(version int64) string {
	m := hmac.New(sha256.New, a.stateKey())
	m.Write([]byte(fmt.Sprintf("sentinel-unprotect-v1|%d", version)))
	return fmt.Sprintf("%d|%x", version, m.Sum(nil))
}

// applyProtections installs locks and decoys; force re-applies them even if
// the maintenance state did not change.
func (a *Agent) applyProtections(force bool) {
	p := a.Policy()
	paused := int32(0)
	if a.Paused() {
		paused = 1
	}
	if old := a.protPaused.Swap(paused); old == paused && !force {
		return
	}
	a.locks.apply(p.Locks, p.AutoRestore, paused == 1)
	if paused == 0 {
		a.ensureDecoys(p.DecoyDirs)
	}
}

func (a *Agent) verifyOrigin() bool {
	p := a.Policy()
	return p.VerifyOrigin == nil || *p.VerifyOrigin
}
