// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// PCI DSS v4.0.1 requirement 8 controls for console accounts:
//   8.2.6 inactive accounts disabled after 90 days, 8.2.8 15-minute idle
//   timeout, 8.3.4 lockout ≥ 30 min after ≤ 10 failures, 8.3.6 complexity,
//   8.3.7 no reuse of the last 4 passwords, 8.3.9 90-day rotation when the
//   password is the only factor, 8.4.2 / 8.5 multi-factor authentication (TOTP,
//   RFC 6238) with replay protection.

package saf

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- secret sealing

func (a *App) sealKey() []byte {
	k, _ := hkdf.Key(sha256.New, a.signKey.Seed(), []byte("saf-seal-v1"), "console-secrets", 32)
	return k
}

func (a *App) seal(plain string) string {
	blk, _ := aes.NewCipher(a.sealKey())
	g, _ := cipher.NewGCM(blk)
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce)
	return "v1:" + base64.RawStdEncoding.EncodeToString(g.Seal(nonce, nonce, []byte(plain), nil))
}

func (a *App) unseal(s string) (string, error) {
	if !strings.HasPrefix(s, "v1:") {
		return "", errors.New("format inconnu")
	}
	raw, err := base64.RawStdEncoding.DecodeString(s[3:])
	if err != nil {
		return "", err
	}
	blk, _ := aes.NewCipher(a.sealKey())
	g, _ := cipher.NewGCM(blk)
	if len(raw) < g.NonceSize() {
		return "", errors.New("donnée tronquée")
	}
	out, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], nil)
	return string(out), err
}

// ---------------------------------------------------------------- TOTP (RFC 6238)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func newTOTPSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b32.EncodeToString(b)
}

func totpAt(secret string, step int64) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", v), nil
}

// verifyTOTP accepts the current step ±1 and refuses replay of a used step.
func verifyTOTP(secret, code string, lastStep int64, now time.Time) (int64, bool) {
	code = strings.TrimSpace(strings.ReplaceAll(code, " ", ""))
	if len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / 30
	for _, d := range []int64{0, -1, 1} {
		st := cur + d
		if st <= lastStep {
			continue
		}
		if c, err := totpAt(secret, st); err == nil && hmac.Equal([]byte(c), []byte(code)) {
			return st, true
		}
	}
	return 0, false
}

func (a *App) otpauthURI(user, secret string) string {
	issuer := a.brand().MFAIssuerName()
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		url.PathEscape(issuer), url.PathEscape(user), secret, url.QueryEscape(issuer))
}

// ---------------------------------------------------------------- password lifecycle

const passHistory = 4

// setPassword enforces complexity and history, then rotates the hash. Caller holds s.mu.
func (a *App) setPassword(u *User, pw string, mustChange bool) error {
	if msg := passwordPolicy(pw); msg != "" {
		return errors.New("mot de passe trop faible : " + msg)
	}
	if u.PassHash != "" && checkPassword(u.PassHash, pw) {
		return errors.New("le nouveau mot de passe doit différer des 4 derniers (PCI DSS 8.3.7)")
	}
	for _, h := range u.PassHistory {
		if checkPassword(h, pw) {
			return errors.New("le nouveau mot de passe doit différer des 4 derniers (PCI DSS 8.3.7)")
		}
	}
	if u.PassHash != "" {
		u.PassHistory = append([]string{u.PassHash}, u.PassHistory...)
		if len(u.PassHistory) > passHistory-1 {
			u.PassHistory = u.PassHistory[:passHistory-1]
		}
	}
	u.PassHash, u.MustChange, u.PasswordChangedAt = hashPassword(pw), mustChange, time.Now().UTC()
	return nil
}

// passwordExpired: 90-day rotation applies when the password is the only factor (8.3.9).
func passwordExpired(u *User) bool {
	return !u.MFAEnabled && !u.PasswordChangedAt.IsZero() && time.Since(u.PasswordChangedAt) > 90*24*time.Hour
}

// disableInactiveAccounts implements PCI DSS 8.2.6 (never the last active administrator).
func (a *App) disableInactiveAccounts() {
	s := a.Store
	s.mu.Lock()
	var disabled, ids []string
	activeAdmins := 0
	for _, u := range s.Users {
		if u.Role == "admin" && !u.Disabled {
			activeAdmins++
		}
	}
	for _, u := range s.Users {
		if u.Disabled {
			continue
		}
		last := u.LastLogin
		if last.IsZero() {
			last = u.CreatedAt
		}
		if time.Since(last) < 90*24*time.Hour {
			continue
		}
		if u.Role == "admin" && activeAdmins <= 1 {
			continue
		}
		u.Disabled, u.DisabledReason = true, "inactivité supérieure à 90 jours (PCI DSS 8.2.6)"
		if u.Role == "admin" {
			activeAdmins--
		}
		s.Put("users", u.ID, u)
		disabled = append(disabled, u.Username)
		ids = append(ids, u.ID)
	}
	a.recountAdmins()
	s.mu.Unlock()
	for i, n := range disabled {
		a.sessions.DeleteUser(ids[i])
		a.Audit("system", "", "user.disabled.inactive", n, "inactivité > 90 jours")
	}
}

// ---------------------------------------------------------------- MFA login tickets

type mfaTickets struct {
	mu sync.Mutex
	m  map[string]mfaTicket
}

type mfaTicket struct {
	uid string
	exp time.Time
	ip  string
}

var pendingMFA = &mfaTickets{m: map[string]mfaTicket{}}

func (t *mfaTickets) create(uid, ip string) string {
	tok := randToken(24)
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, v := range t.m {
		if time.Now().After(v.exp) {
			delete(t.m, k)
		}
	}
	t.m[hashSecret(tok)] = mfaTicket{uid, time.Now().Add(5 * time.Minute), ip}
	return tok
}

func (t *mfaTickets) take(tok string) (mfaTicket, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := hashSecret(tok)
	v, ok := t.m[k]
	if !ok || time.Now().After(v.exp) {
		delete(t.m, k)
		return mfaTicket{}, false
	}
	return v, true
}

func (t *mfaTickets) drop(tok string) {
	t.mu.Lock()
	delete(t.m, hashSecret(tok))
	t.mu.Unlock()
}
