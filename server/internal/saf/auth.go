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
const sessionIdle = 15 * time.Minute  // PCI DSS 8.2.8
const maxFailures = 6                 // PCI DSS 8.3.4 (≤ 10)
const lockDuration = 30 * time.Minute // PCI DSS 8.3.4 (≥ 30 min)

type session struct {
	UserID   string
	Created  time.Time
	LastSeen time.Time
	IP       string
	Method   string // password | sso
	MFA      bool   // second factor proven (TOTP or attested by the IdP)
}

type Sessions struct {
	mu sync.Mutex
	m  map[string]*session
}

func NewSessions() *Sessions { return &Sessions{m: map[string]*session{}} }

func (s *Sessions) Create(uid, ip string) string { return s.CreateWith(uid, ip, false, "password") }

func (s *Sessions) CreateWith(uid, ip string, mfa bool, method string) string {
	tok := randToken(32)
	s.mu.Lock()
	s.m[hashSecret(tok)] = &session{UserID: uid, Created: time.Now(), LastSeen: time.Now(), IP: ip, Method: method, MFA: mfa}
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

// HasUser reports whether the user has an open session.
func (s *Sessions) HasUser(uid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.m {
		if v.UserID == uid && time.Since(v.Created) <= sessionTTL && time.Since(v.LastSeen) <= sessionIdle {
			return true
		}
	}
	return false
}

// RevokeUser closes every session of the user and returns how many.
func (s *Sessions) RevokeUser(uid string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, v := range s.m {
		if v.UserID == uid {
			delete(s.m, k)
			n++
		}
	}
	return n
}

type ctxKey struct{}
type approvedKey struct{}

func userFrom(r *http.Request) *User {
	u, _ := r.Context().Value(ctxKey{}).(*User)
	return u
}

// approvalFrom returns the approval being executed (four-eyes replay), if any.
func approvalFrom(r *http.Request) *Approval {
	ap, _ := r.Context().Value(approvedKey{}).(*Approval)
	return ap
}

var roleRank = map[string]int{"auditor": 1, "analyst": 2, "admin": 3}

func authExempt(p string) bool {
	for _, s := range []string{"/auth/password", "/auth/me", "/auth/logout", "/auth/mfa/setup", "/auth/mfa/enable"} {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	return false
}

// auth enforces session, MFA enrolment, role and CSRF protection on console API calls.
func (a *App) auth(minRole string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if ap := approvalFrom(r); ap != nil {
			// Internal replay of an approved four-eyes request: identity was
			// verified when the request was filed and when it was approved.
			a.Store.mu.RLock()
			var u *User
			for _, x := range a.Store.Users {
				if x.Username == ap.RequestedBy {
					u = x
				}
			}
			a.Store.mu.RUnlock()
			if u == nil || u.Disabled || roleRank[u.Role] < roleRank[minRole] {
				writeJSON(w, 403, map[string]any{"error": "demandeur sans droits"})
				return
			}
			h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
			return
		}
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeJSON(w, 401, map[string]any{"error": "authentification requise"})
			return
		}
		se := a.sessions.Get(c.Value)
		if se == nil {
			writeJSON(w, 401, map[string]any{"error": "session expirée (inactivité de 15 minutes)"})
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
		if !authExempt(r.URL.Path) {
			if u.MustChange && se.Method != "sso" {
				writeJSON(w, 403, map[string]any{"error": "changement de mot de passe requis", "must_change": true})
				return
			}
			if a.Settings().RequireMFA && !u.MFAEnabled && !(se.Method == "sso" && se.MFA) {
				writeJSON(w, 403, map[string]any{"error": "activation de l'authentification à deux facteurs requise", "mfa_setup": true})
				return
			}
		}
		if roleRank[u.Role] < roleRank[minRole] {
			writeJSON(w, 403, map[string]any{"error": "droits insuffisants"})
			return
		}
		if len(u.Scope) > 0 && !scopedRoutes[r.Pattern] {
			// tenant accounts: default deny outside the routes that filter by tenant
			writeJSON(w, 403, map[string]any{"error": "fonction hors du périmètre de votre mandant"})
			return
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, u)
		h(w, r.WithContext(context.WithValue(ctx, sessKey{}, se)))
	}
}

type sessKey struct{}

func sessionFrom(r *http.Request) *session {
	se, _ := r.Context().Value(sessKey{}).(*session)
	return se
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

func (a *App) startSession(w http.ResponseWriter, r *http.Request, u *User, how string) {
	a.Store.mu.Lock()
	u.FailCount, u.LastLogin = 0, time.Now().UTC()
	if u.DirectoryDN == "" && passwordExpired(u) { // directory passwords expire in the directory
		u.MustChange = true
	}
	a.Store.Put("users", u.ID, u)
	a.Store.mu.Unlock()
	method := "password"
	if u.DirectoryDN != "" {
		method = "directory"
		if !strings.Contains(how, "annuaire") {
			how = "annuaire + " + strings.TrimPrefix(how, "mot de passe + ")
		}
	}
	tok := a.sessions.CreateWith(u.ID, clientIP(r), strings.Contains(how, "TOTP"), method)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true, Secure: !a.Cfg.DevInsecure, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	a.Audit(u.Username, clientIP(r), "auth.login", "", how)
	writeJSON(w, 200, a.publicMe(u))
}

func (a *App) loginFailure(u *User, name, ip, why string) {
	if u != nil {
		a.Store.mu.Lock()
		u.FailCount++
		if u.FailCount >= maxFailures {
			u.LockedTill, u.FailCount = time.Now().Add(lockDuration), 0
		}
		a.Store.Put("users", u.ID, u)
		a.Store.mu.Unlock()
	}
	time.Sleep(400 * time.Millisecond)
	a.Audit(nz(name, "?"), ip, "auth.login.failed", "", why)
}

func (a *App) apiLogin(w http.ResponseWriter, r *http.Request) {
	var req struct{ Username, Password string }
	if readJSON(r, &req) != nil {
		writeJSON(w, 400, map[string]any{"error": "requête invalide"})
		return
	}
	ip := clientIP(r)
	a.Store.mu.RLock()
	var u *User
	for _, x := range a.Store.Users {
		if strings.EqualFold(x.Username, strings.TrimSpace(req.Username)) {
			u = x
		}
	}
	a.Store.mu.RUnlock()
	if u != nil && time.Now().Before(u.LockedTill) {
		a.Audit(u.Username, ip, "auth.login.locked", "", "")
		writeJSON(w, 429, map[string]any{"error": "compte verrouillé 30 minutes après plusieurs échecs"})
		return
	}
	if sc := a.Settings().SSO; sc.Enabled && sc.Enforce && u != nil && !u.BreakGlass {
		a.loginFailure(nil, req.Username, ip, "connexion par mot de passe refusée : SSO obligatoire")
		writeJSON(w, 403, map[string]any{"error": "utilisez la connexion d'entreprise (SSO)", "sso_required": true})
		return
	}
	// Directory account (AD / LDAP / LDAPS): unknown login, or an account
	// provisioned from the directory. A local account keeps its own password.
	if dir := a.Settings().Directory; dir.Enabled && (u == nil || u.DirectoryDN != "") {
		if sc := a.Settings().SSO; sc.Enabled && sc.Enforce {
			a.loginFailure(u, req.Username, ip, "annuaire : SSO obligatoire")
			writeJSON(w, 403, map[string]any{"error": "utilisez la connexion d'entreprise (SSO)", "sso_required": true})
			return
		}
		du := a.dirLogin(w, r, req.Username, req.Password, u)
		if du == nil {
			return
		}
		if du.MFAEnabled {
			writeJSON(w, 200, map[string]any{"mfa_required": true, "mfa_token": pendingMFA.create(du.ID, ip)})
			return
		}
		a.startSession(w, r, du, "annuaire")
		return
	}
	if u == nil || u.Disabled || !checkPassword(u.PassHash, req.Password) {
		a.loginFailure(u, req.Username, ip, "mot de passe")
		writeJSON(w, 401, map[string]any{"error": "identifiants invalides"})
		return
	}
	if u.MFAEnabled {
		writeJSON(w, 200, map[string]any{"mfa_required": true, "mfa_token": pendingMFA.create(u.ID, ip)})
		return
	}
	a.startSession(w, r, u, "mot de passe")
}

func (a *App) apiLoginMFA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"mfa_token"`
		Code  string `json:"code"`
	}
	if readJSON(r, &req) != nil {
		writeJSON(w, 400, map[string]any{"error": "requête invalide"})
		return
	}
	t, ok := pendingMFA.take(req.Token)
	if !ok {
		writeJSON(w, 401, map[string]any{"error": "étape expirée, reconnectez-vous"})
		return
	}
	a.Store.mu.RLock()
	u := a.Store.Users[t.uid]
	a.Store.mu.RUnlock()
	if u == nil || u.Disabled || time.Now().Before(u.LockedTill) {
		writeJSON(w, 401, map[string]any{"error": "compte indisponible"})
		return
	}
	secret, err := a.unseal(u.MFASecret)
	step, valid := int64(0), false
	if err == nil {
		step, valid = verifyTOTP(secret, req.Code, u.MFALastStep, time.Now())
	}
	if !valid {
		a.loginFailure(u, u.Username, clientIP(r), "code TOTP")
		writeJSON(w, 401, map[string]any{"error": "code à usage unique invalide"})
		return
	}
	pendingMFA.drop(req.Token)
	a.Store.mu.Lock()
	u.MFALastStep = step
	a.Store.mu.Unlock()
	a.startSession(w, r, u, "mot de passe + TOTP")
}

func (a *App) apiMFASetup(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	secret := newTOTPSecret()
	a.Store.mu.Lock()
	u.MFAPending = a.seal(secret)
	a.Store.Put("users", u.ID, u)
	a.Store.mu.Unlock()
	uri := a.otpauthURI(u.Username, secret)
	resp := map[string]any{"secret": secret, "uri": uri}
	if q, err := EncodeQR(uri); err == nil {
		resp["qr_svg"] = q.SVG(220)
	}
	writeJSON(w, 200, resp)
}

func (a *App) apiMFAEnable(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var req struct{ Code string }
	readJSON(r, &req)
	secret, err := a.unseal(u.MFAPending)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": "aucune activation en cours"})
		return
	}
	step, ok := verifyTOTP(secret, req.Code, 0, time.Now())
	if !ok {
		writeJSON(w, 400, map[string]any{"error": "code invalide : vérifiez l'heure du téléphone"})
		return
	}
	a.Store.mu.Lock()
	u.MFASecret, u.MFAPending, u.MFAEnabled, u.MFALastStep = u.MFAPending, "", true, step
	a.Store.Put("users", u.ID, u)
	a.Store.mu.Unlock()
	a.Audit(u.Username, clientIP(r), "auth.mfa.enabled", u.Username, "TOTP")
	writeJSON(w, 200, a.publicMe(u))
}

func (a *App) apiLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.sessions.Delete(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: !a.Cfg.DevInsecure, SameSite: http.SameSiteStrictMode})
	if u := userFrom(r); u != nil {
		a.Audit(u.Username, clientIP(r), "auth.logout", "", "")
	}
	res := map[string]any{"ok": true}
	if se := sessionFrom(r); se != nil && se.Method == "sso" {
		if lo := a.ssoLogoutURL(); lo != "" {
			res["sso_logout"] = lo
		}
	}
	writeJSON(w, 200, res)
}

func (a *App) apiMe(w http.ResponseWriter, r *http.Request) {
	m := a.publicMe(userFrom(r))
	if se := sessionFrom(r); se != nil && m != nil {
		m["auth_method"], m["session_mfa"] = se.Method, se.MFA
	}
	writeJSON(w, 200, m)
}

func (a *App) apiPassword(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var req struct{ Current, New string }
	if readJSON(r, &req) != nil {
		writeJSON(w, 400, map[string]any{"error": "requête invalide"})
		return
	}
	if u.SSOSubject != "" && u.PassHash == "" {
		writeJSON(w, 400, map[string]any{"error": "compte fédéré : le mot de passe se gère chez le fournisseur d'identité"})
		return
	}
	if u.DirectoryDN != "" {
		writeJSON(w, 400, map[string]any{"error": "compte de l'annuaire d'entreprise : le mot de passe se change dans l'annuaire (Active Directory / LDAP)"})
		return
	}
	if !checkPassword(u.PassHash, req.Current) {
		writeJSON(w, 400, map[string]any{"error": "mot de passe actuel incorrect"})
		return
	}
	a.Store.mu.Lock()
	err := a.setPassword(u, req.New, false)
	if err == nil {
		a.Store.Put("users", u.ID, u)
	}
	a.Store.mu.Unlock()
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	a.Audit(u.Username, clientIP(r), "auth.password.changed", u.Username, "")
	writeJSON(w, 200, map[string]any{"ok": true})
}

func publicUser(u *User) map[string]any {
	if u == nil {
		return nil
	}
	return map[string]any{"id": u.ID, "username": u.Username, "name": u.Name, "email": u.Email, "role": u.Role,
		"created_at": u.CreatedAt, "last_login": u.LastLogin, "disabled": u.Disabled, "must_change": u.MustChange,
		"mfa_enabled": u.MFAEnabled, "password_changed_at": u.PasswordChangedAt, "disabled_reason": u.DisabledReason,
		"locked": time.Now().Before(u.LockedTill), "sso": u.SSOSubject != "", "sso_groups": u.SSOGroups, "break_glass": u.BreakGlass, "directory": u.DirectoryDN != "", "directory_dn": u.DirectoryDN}
}

func (a *App) publicMe(u *User) map[string]any {
	m := publicUser(u)
	if m != nil {
		m["mfa_setup_required"] = a.Settings().RequireMFA && !u.MFAEnabled && u.SSOSubject == ""
	}
	return m
}
