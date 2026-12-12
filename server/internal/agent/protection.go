// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — active protection of critical files.
//
// A protected (locked) file is:
//   - made unmodifiable by the operating system: immutable attribute on Linux
//     (chattr +i: even root must remove it first), explicit "deny write"
//     entry on Windows (with failure auditing, so each blocked attempt is
//     reported with its program and account);
//   - kept in a local vault (AES-256-GCM, key derived from the agent key);
//   - restored from the vault, and locked again, when it is changed anyway
//     (lock removed by an administrator, offline change), if auto-restore
//     is enabled.
// A maintenance window (signed policy) lifts every lock so that patches can
// be applied; when it ends, the new content becomes the reference.

package agent

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	lockMaxFiles = 1000
	lockMaxBytes = 16 << 20
)

type lockEntry struct {
	SHA  string      `json:"sha"`
	Mode os.FileMode `json:"mode"`
	OS   bool        `json:"os"` // the operating system lock could be applied
}

type lockManager struct {
	mu      sync.Mutex
	a       *Agent
	files   map[string]lockEntry
	active  bool
	restore bool
	blocked map[string]time.Time // rate limit of "blocked" reports
}

func newLockManager(a *Agent) *lockManager {
	m := &lockManager{a: a, files: map[string]lockEntry{}, blocked: map[string]time.Time{}}
	if a != nil && a.cfg != nil {
		if b, err := os.ReadFile(filepath.Join(a.cfg.DataDir, "locks.json")); err == nil {
			json.Unmarshal(b, &m.files)
		}
	}
	return m
}

func (m *lockManager) isLocked(p string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.files[p]
	return ok && m.active
}

func (m *lockManager) entry(p string) (lockEntry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.files[p]
	return e, ok && m.active
}

func (m *lockManager) save() {
	b, _ := json.Marshal(m.files)
	writeFileAtomic(filepath.Join(m.a.cfg.DataDir, "locks.json"), b, 0o600)
}

func (m *lockManager) vaultKey() []byte {
	h := hmac.New(sha256.New, []byte(m.a.nodeKey))
	h.Write([]byte("sentinel-vault-v1|" + m.a.hostID))
	return h.Sum(nil)
}

func vaultPath(dataDir, p string) string {
	h := sha256.Sum256([]byte(p))
	return filepath.Join(dataDir, "vault", hex.EncodeToString(h[:16])+".bin")
}

func (m *lockManager) vaultPut(p string, data []byte) error {
	blk, _ := aes.NewCipher(m.vaultKey())
	g, _ := cipher.NewGCM(blk)
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce)
	os.MkdirAll(filepath.Join(m.a.cfg.DataDir, "vault"), 0o700)
	return writeFileAtomic(vaultPath(m.a.cfg.DataDir, p), g.Seal(nonce, nonce, data, []byte(p)), 0o600)
}

func (m *lockManager) vaultGet(p string) ([]byte, error) {
	raw, err := os.ReadFile(vaultPath(m.a.cfg.DataDir, p))
	if err != nil {
		return nil, err
	}
	blk, _ := aes.NewCipher(m.vaultKey())
	g, _ := cipher.NewGCM(blk)
	if len(raw) < g.NonceSize() {
		return nil, errors.New("coffre altéré")
	}
	data, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], []byte(p))
	if err != nil {
		return nil, errors.New("coffre altéré (authentification AES-GCM en échec)")
	}
	return data, nil
}

// expand resolves the policy patterns into the files to protect.
func (m *lockManager) expand(patterns []string) []string {
	ps := m.a.Patterns()
	set := map[string]bool{}
	for _, pat := range patterns {
		matches, _ := filepath.Glob(pat)
		for _, p := range matches {
			fi, err := os.Lstat(p)
			if err != nil || !fi.Mode().IsRegular() || fi.Size() > lockMaxBytes {
				continue
			}
			if _, ok := ps.Category(p); !ok {
				log.Printf("protection de %s ignorée : fichier hors du périmètre surveillé", p)
				continue
			}
			set[p] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	if len(out) > lockMaxFiles {
		out = out[:lockMaxFiles]
	}
	return out
}

// apply installs the protection described by the policy.
func (m *lockManager) apply(patterns []string, restore, paused bool) {
	want := m.expand(patterns)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.restore = restore
	wasActive := m.active
	if paused {
		if m.active {
			for p := range m.files {
				platformUnlock(p)
			}
			log.Printf("maintenance : protection levée sur %d fichier(s)", len(m.files))
		}
		m.active = false
		return
	}
	keep := map[string]bool{}
	for _, p := range want {
		keep[p] = true
		e, known := m.files[p]
		if !known || !wasActive {
			// new protection, or end of maintenance: the current content is the reference
			platformUnlock(p)
			data, err := readNoAtime(p)
			if err != nil {
				continue
			}
			fi, _ := os.Lstat(p)
			if err := m.vaultPut(p, data); err != nil {
				log.Printf("coffre de %s : %v", p, err)
				continue
			}
			h := sha256.Sum256(data)
			e = lockEntry{SHA: hex.EncodeToString(h[:]), Mode: fi.Mode().Perm()}
		}
		if err := platformLock(p); err != nil {
			if e.OS || !known {
				log.Printf("verrouillage de %s par le système impossible (%v) : restauration seule", p, err)
			}
			e.OS = false
		} else {
			e.OS = true
		}
		m.files[p] = e
		if fs, ok := m.a.statFile(p); ok {
			m.a.state.Put(p, fs) // the locked state is the reference: no event for the agent's own change
		}
	}
	for p := range m.files {
		if !keep[p] {
			platformUnlock(p)
			os.Remove(vaultPath(m.a.cfg.DataDir, p))
			delete(m.files, p)
			if fs, ok := m.a.statFile(p); ok {
				m.a.state.Put(p, fs)
			}
		}
	}
	if len(want) > 0 && (!wasActive || len(want) != len(m.files)) {
		log.Printf("protection active sur %d fichier(s)", len(want))
	}
	m.active = len(m.files) > 0
	m.save()
}

// onChange handles a change of a protected file: the lock is put back and,
// with auto-restore, the content too. It returns the findings and the
// resulting state.
func (m *lockManager) onChange(p string, cur FileState, exists bool) ([]Finding, FileState, bool) {
	e, ok := m.entry(p)
	if !ok {
		return nil, cur, exists
	}
	var out []Finding
	contentChanged := !exists || cur.SHA256 != e.SHA
	if e.OS && exists && !platformLocked(p, cur) {
		out = append(out, Finding{Code: "lock_removed", Severity: "critical", Detail: "verrou de protection retiré du fichier"})
	}
	if contentChanged {
		out = append(out, Finding{Code: "lock_bypassed", Severity: "critical", Detail: map[bool]string{true: "fichier protégé modifié malgré le verrou", false: "fichier protégé supprimé"}[exists]})
	}
	m.mu.Lock()
	restore := m.restore
	m.mu.Unlock()
	if contentChanged && restore {
		if err := m.restoreFile(p, e); err != nil {
			out = append(out, Finding{Code: "restore_failed", Severity: "critical", Detail: "restauration impossible : " + err.Error()})
		} else {
			out = append(out, Finding{Code: "restored", Severity: "info", Detail: "contenu de référence restauré depuis le coffre et verrou remis"})
		}
	} else if e.OS && exists {
		platformLock(p)
	}
	if fs, ok := m.a.statFile(p); ok {
		return out, fs, true
	}
	return out, cur, exists
}

func (m *lockManager) restoreFile(p string, e lockEntry) error {
	data, err := m.vaultGet(p)
	if err != nil {
		return err
	}
	h := sha256.Sum256(data)
	if hex.EncodeToString(h[:]) != e.SHA {
		return errors.New("contenu du coffre différent de la référence")
	}
	platformUnlock(p)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, e.Mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	os.Chmod(p, e.Mode)
	if e.OS {
		return platformLock(p)
	}
	return nil
}

// blockedReport rate-limits the reports of blocked attempts.
func (m *lockManager) blockedReport(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.blocked[key]; ok && time.Since(t) < 30*time.Second {
		return false
	}
	if len(m.blocked) > 2000 {
		m.blocked = map[string]time.Time{}
	}
	m.blocked[key] = time.Now()
	return true
}

// ReleaseProtections removes every lock and decoy left by the agent (used at
// uninstallation): files must never stay unmodifiable without the agent.
func ReleaseProtections(dataDir string) error {
	var files map[string]lockEntry
	if b, err := os.ReadFile(filepath.Join(dataDir, "locks.json")); err == nil {
		json.Unmarshal(b, &files)
	}
	var errs []string
	for p := range files {
		if err := platformUnlock(p); err != nil && !os.IsNotExist(err) {
			errs = append(errs, p+" : "+err.Error())
		}
	}
	os.RemoveAll(filepath.Join(dataDir, "vault"))
	os.Remove(filepath.Join(dataDir, "locks.json"))
	removeDecoys(dataDir)
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, " ; "))
	}
	return nil
}

// relock puts the operating system locks back (after the agent rewrote the
// audit entries of a monitored tree, which replaces those of its files).
func (m *lockManager) relock() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return
	}
	for p, e := range m.files {
		if e.OS {
			if err := platformLock(p); err != nil {
				log.Printf("verrou de %s : %v", p, err)
			}
		}
	}
}

// check looks at the locks every minute: removing an immutable attribute or
// a deny entry is not always notified by the kernel, it must not wait for
// the next integrity scan.
func (m *lockManager) check() {
	m.mu.Lock()
	var gone []string
	if m.active {
		for p, e := range m.files {
			if !e.OS {
				continue
			}
			fi, err := os.Lstat(p)
			if err != nil {
				gone = append(gone, p)
				continue
			}
			if !platformLocked(p, fileState(p, fi)) {
				gone = append(gone, p)
			}
		}
	}
	m.mu.Unlock()
	for _, p := range gone {
		m.a.deb.touch(p, pendingInfo{source: "scan", at: time.Now()})
	}
}
