// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"
)

const sessionCookie = "saf_session"
const sessionTTL = 8 * time.Hour
const sessionIdle = 30 * time.Minute

type session struct {
	UserID   string
	Created  time.Time
	LastSeen time.Time
	IP       string
}

type Sessions struct {
	mu sync.Mutex
	m  map[string]*session
}

func NewSessions() *Sessions { return &Sessions{m: map[string]*session{}} }

func (s *Sessions) Create(uid, ip string) string {
	tok := randToken(32)
	s.mu.Lock()
	s.m[hashSecret(tok)] = &session{UserID: uid, Created: time.Now(), LastSeen: time.Now(), IP: ip}
	s.mu.Unlock()
	return tok
}

func (s *Sessions) Get(tok string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := hashSecret(tok)
	se := s.m[k]
	if se == nil {
		return nil
	}
	if time.Since(se.Created) > sessionTTL || time.Since(se.LastSeen) > sessionIdle {
		delete(s.m, k)
		return nil
	}
	se.LastSeen = time.Now()
	return se
}

func (s *Sessions) Delete(tok string) {
	s.mu.Lock()
	delete(s.m, hashSecret(tok))
	s.mu.Unlock()
}

func (s *Sessions) DeleteUser(uid string) {
	s.mu.Lock()
	for k, v := range s.m {
		if v.UserID == uid {
			delete(s.m, k)
		}
	}
	s.mu.Unlock()
}

type ctxKey struct{}

func userFrom(r *http.Request) *User {
	u, _ := r.Context().Value(ctxKey{}).(*User)
	return u
}

var roleRank = map[string]int{"auditor": 1, "analyst": 2, "admin": 3}

// auth enforces session, role and CSRF protection on console API calls.
func (a *App) auth(minRole string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeJSON(w, 401, map[string]any{"error": "authentification requise"})
			return
		}
		se := a.sessions.Get(c.Value)
		if se == nil {
			writeJSON(w, 401, map[string]any{"error": "session expirée"})
			return
		}
		a.Store.mu.RLock()
		u := a.Store.Users[se.UserID]
		a.Store.mu.RUnlock()
		if u == nil || u.Disabled {
			writeJSON(w, 401, map[string]any{"error": "compte désactivé"})
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-SAF-Request") != "1" {
			writeJSON(w, 403, map[string]any{"error": "en-tête anti-CSRF manquant"})
			return
		}
		if u.MustChange && !strings.HasSuffix(r.URL.Path, "/auth/password") && !strings.HasSuffix(r.URL.Path, "/auth/me") && !strings.HasSuffix(r.URL.Path, "/auth/logout") {
			writeJSON(w, 403, map[string]any{"error": "changement de mot de passe requis", "must_change": true})
			return
		}
		if roleRank[u.Role] < roleRank[minRole] {
			writeJSON(w, 403, map[string]any{"error": "droits insuffisants"})
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	}
}

func passwordPolicy(pw string) string {
	if len(pw) < 12 {
		return "12 caractères minimum"
	}
	var up, lo, di, sp bool
	for _, c := range pw {
		switch {
		case c >= 'A' && c <= 'Z':
			up = true
		case c >= 'a' && c <= 'z':
			lo = true
		case c >= '0' && c <= '9':
			di = true
		default:
			sp = true
		}
	}
	n := 0
	for _, b := range []bool{up, lo, di, sp} {
		if b {
			n++
		}
	}
	if n < 3 {
		return "au moins 3 types de caractères parmi majuscules, minuscules, chiffres, symboles"
	}
	return ""
}

func (a *App) apiLogin(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Password string }
	if readJSON(r, &req) != nil {
		writeJSON(w, 400, map[string]any{"error": "requête invalide"})
		return
	}
	ip := clientIP(r)
	s := a.Store
	s.mu.Lock()
	var u *User
	for _, x := range s.Users {
		if strings.EqualFold(x.Username, strings.TrimSpace(req.Username)) {
			u = x
		}
	}
	if u != nil && time.Now().Before(u.LockedTill) {
		s.mu.Unlock()
		writeJSON(w, 429, map[string]any{"error": "compte temporairement verrouillé après plusieurs échecs"})
		return
	}
	if u == nil || u.Disabled || !checkPassword(u.PassHash, req.Password) {
		if u != nil {
			u.FailCount++
			if u.FailCount >= 5 {
				u.LockedTill, u.FailCount = time.Now().Add(15*time.Minute), 0
			}
			s.Put("users", u.ID, u)
		}
		s.mu.Unlock()
		time.Sleep(400 * time.Millisecond)
		a.Audit(nz(req.Username, "?"), ip, "auth.login.failed", "", "")
		writeJSON(w, 401, map[string]any{"error": "identifiants invalides"})
		return
	}
	u.FailCount, u.LastLogin = 0, time.Now().UTC()
	s.Put("users", u.ID, u)
	s.mu.Unlock()
	tok := a.sessions.Create(u.ID, ip)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true, Secure: !a.Cfg.DevInsecure, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	a.Audit(u.Username, ip, "auth.login", "", "")
	writeJSON(w, 200, publicUser(u))
}

func (a *App) apiLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.sessions.Delete(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: !a.Cfg.DevInsecure, SameSite: http.SameSiteStrictMode})
	if u := userFrom(r); u != nil {
		a.Audit(u.Username, clientIP(r), "auth.logout", "", "")
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, publicUser(userFrom(r)))
}

func (a *App) apiPassword(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var req struct{ Current, New string }
	if readJSON(r, &req) != nil {
		writeJSON(w, 400, map[string]any{"error": "requête invalide"})
		return
	}
	if !checkPassword(u.PassHash, req.Current) {
		writeJSON(w, 400, map[string]any{"error": "mot de passe actuel incorrect"})
		return
	}
	if msg := passwordPolicy(req.New); msg != "" {
		writeJSON(w, 400, map[string]any{"error": "mot de passe trop faible : " + msg})
		return
	}
	a.Store.mu.Lock()
	u.PassHash, u.MustChange = hashPassword(req.New), false
	a.Store.Put("users", u.ID, u)
	a.Store.mu.Unlock()
	a.Audit(u.Username, clientIP(r), "auth.password.changed", u.Username, "")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func publicUser(u *User) map[string]any {
	if u == nil {
		return nil
	}
	return map[string]any{"id": u.ID, "username": u.Username, "name": u.Name, "email": u.Email, "role": u.Role,
		"created_at": u.CreatedAt, "last_login": u.LastLogin, "disabled": u.Disabled, "must_change": u.MustChange}
}
