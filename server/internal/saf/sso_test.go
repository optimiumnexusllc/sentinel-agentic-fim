// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockIdP struct {
	srv     *httptest.Server
	rsaKey  *rsa.PrivateKey
	ecKey   *ecdsa.PrivateKey
	mu      sync.Mutex
	codes   map[string]map[string]any // code -> {nonce, challenge}
	claims  map[string]any            // extra claims for the next token
	alg     string
	tamper  func(tok string) string
	gotPKCE bool
}

func newMockIdP(t *testing.T) *mockIdP {
	m := &mockIdP{codes: map[string]map[string]any{}, alg: "RS256"}
	m.rsaKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	m.ecKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mux := http.NewServeMux()
	m.srv = httptest.NewServer(mux)
	iss := m.srv.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"issuer": iss, "authorization_endpoint": iss + "/authorize",
			"token_endpoint": iss + "/token", "jwks_uri": iss + "/jwks", "end_session_endpoint": iss + "/logout"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		e := big.NewInt(int64(m.rsaKey.E)).Bytes()
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{
			{"kty": "RSA", "kid": "r1", "use": "sig", "n": b64url(m.rsaKey.N.Bytes()), "e": b64url(e)},
			{"kty": "EC", "kid": "e1", "crv": "P-256", "x": b64url(m.ecKey.X.FillBytes(make([]byte, 32))), "y": b64url(m.ecKey.Y.FillBytes(make([]byte, 32)))},
		}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		code := randToken(12)
		m.mu.Lock()
		m.codes[code] = map[string]any{"nonce": q.Get("nonce"), "challenge": q.Get("code_challenge"), "method": q.Get("code_challenge_method")}
		m.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		m.mu.Lock()
		c := m.codes[r.Form.Get("code")]
		delete(m.codes, r.Form.Get("code"))
		m.mu.Unlock()
		if c == nil {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
			return
		}
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if c["method"] != "S256" || b64url(sum[:]) != c["challenge"] {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant", "error_description": "PKCE"})
			return
		}
		m.gotPKCE = true
		cl := map[string]any{"iss": iss, "aud": "saf-console", "sub": "00u1", "exp": time.Now().Add(time.Hour).Unix(),
			"iat": time.Now().Unix(), "nonce": c["nonce"], "preferred_username": "Alice@Banque.fr", "name": "Alice Martin",
			"email": "alice@banque.fr", "groups": []string{"GG-SOC-Analysts"}, "amr": []string{"pwd", "mfa"}}
		for k, v := range m.claims {
			if v == nil {
				delete(cl, k)
			} else {
				cl[k] = v
			}
		}
		tok := m.sign(cl)
		if m.tamper != nil {
			tok = m.tamper(tok)
		}
		json.NewEncoder(w).Encode(map[string]any{"id_token": tok, "access_token": "x", "token_type": "Bearer"})
	})
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockIdP) sign(claims map[string]any) string {
	kid := "r1"
	if strings.HasPrefix(m.alg, "ES") {
		kid = "e1"
	}
	h, _ := json.Marshal(map[string]any{"alg": m.alg, "kid": kid, "typ": "JWT"})
	p, _ := json.Marshal(claims)
	in := b64url(h) + "." + b64url(p)
	d := sha256.Sum256([]byte(in))
	var sig []byte
	switch m.alg {
	case "RS256":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, m.rsaKey, crypto.SHA256, d[:])
	case "PS256":
		sig, _ = rsa.SignPSS(rand.Reader, m.rsaKey, crypto.SHA256, d[:], nil)
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, m.ecKey, d[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "none":
		return in + "."
	}
	return in + "." + b64url(sig)
}

// ssoRound runs the browser side of the flow and returns the callback response.
func ssoRound(t *testing.T, h http.Handler) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/auth/sso/login", nil))
	if rec.Code != 302 {
		t.Fatalf("login redirect: %d %s", rec.Code, rec.Body)
	}
	var stateCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "saf_sso" {
			stateCookie = c
		}
	}
	cl := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Get(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	back, _ := url.Parse(resp.Header.Get("Location"))
	req := httptest.NewRequest("GET", "/api/auth/sso/callback?"+back.RawQuery, nil)
	if stateCookie != nil {
		req.AddCookie(stateCookie)
	}
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	return rec2
}

func sessionOf(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

func TestSSOOIDC(t *testing.T) {
	sso = &ssoRuntime{states: map[string]ssoState{}, client: &http.Client{Timeout: 5 * time.Second}}
	idp := newMockIdP(t)
	a := newTestApp(t)
	h := a.Handler()
	st := *a.Settings()
	st.RequireMFA = true
	st.SSO = SSOSettings{Enabled: true, Issuer: idp.srv.URL, ClientID: "saf-console", ClientSecret: a.seal("s3cret"),
		RoleMap: "GG-SOC-Analysts=analyst\nGG-SOC-Admins=admin", MFAPolicy: "amr", GroupsClaim: "groups"}
	a.Store.mu.Lock()
	a.publishSettings(&st)
	a.Store.mu.Unlock()

	// 1. nominal: JIT provisioning, role from group, MFA attested by amr
	rec := ssoRound(t, h)
	tok := sessionOf(rec)
	if tok == "" || !idp.gotPKCE {
		t.Fatalf("SSO login failed: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	req := httptest.NewRequest("GET", "/api/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	me := httptest.NewRecorder()
	h.ServeHTTP(me, req)
	if !strings.Contains(me.Body.String(), `"role":"analyst"`) || !strings.Contains(me.Body.String(), `"auth_method":"sso"`) {
		t.Fatalf("me: %s", me.Body)
	}
	// MFA enrolment must not be demanded for an IdP-attested session
	req = httptest.NewRequest("GET", "/api/hosts", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	r2 := httptest.NewRecorder()
	h.ServeHTTP(r2, req)
	if r2.Code != 200 {
		t.Fatalf("SSO session blocked: %d %s", r2.Code, r2.Body)
	}

	// 2. role re-synchronised at each login (group moved to admins), ES256 key
	idp.alg = "ES256"
	idp.claims = map[string]any{"groups": []string{"GG-SOC-Admins"}}
	if sessionOf(ssoRound(t, h)) == "" {
		t.Fatal("ES256 login failed")
	}
	a.Store.mu.RLock()
	n, role := 0, ""
	for _, u := range a.Store.Users {
		if u.SSOSubject != "" {
			n++
			role = u.Role
		}
	}
	a.Store.mu.RUnlock()
	if n != 1 || role != "admin" {
		t.Fatalf("expected one federated admin, got %d %s", n, role)
	}
	idp.alg = "PS256"
	if sessionOf(ssoRound(t, h)) == "" {
		t.Fatal("PS256 login failed")
	}

	// 3. refusals
	idp.alg = "RS256"
	cases := []struct {
		name   string
		claims map[string]any
		tamper func(string) string
		alg    string
	}{
		{"no MFA", map[string]any{"amr": []string{"pwd"}}, nil, ""},
		{"unmapped group", map[string]any{"groups": []string{"Everyone"}}, nil, ""},
		{"wrong audience", map[string]any{"aud": "other-app"}, nil, ""},
		{"expired", map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}, nil, ""},
		{"wrong issuer", map[string]any{"iss": "https://evil.example"}, nil, ""},
		{"bad nonce", map[string]any{"nonce": "replayed"}, nil, ""},
		{"alg none", nil, nil, "none"},
		{"forged payload", nil, func(s string) string {
			p := strings.Split(s, ".")
			b, _ := base64.RawURLEncoding.DecodeString(p[1])
			b = []byte(strings.Replace(string(b), "GG-SOC-Analysts", "GG-SOC-Admins", 1))
			return p[0] + "." + b64url(b) + "." + p[2]
		}, ""},
	}
	for _, c := range cases {
		idp.claims, idp.tamper = c.claims, c.tamper
		idp.alg = nz(c.alg, "RS256")
		r := ssoRound(t, h)
		if sessionOf(r) != "" || !strings.Contains(r.Header().Get("Location"), "sso_error") {
			t.Errorf("%s: must be refused (code %d, loc %s)", c.name, r.Code, r.Header().Get("Location"))
		}
	}
	idp.claims, idp.tamper, idp.alg = nil, nil, "RS256"

	// 4. CSRF on the callback: state cookie missing
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/auth/sso/callback?code=x&state=y", nil))
	if sessionOf(rec) != "" {
		t.Fatal("callback without state cookie accepted")
	}

	// 5. enforcement: password login only for break-glass accounts
	st2 := *a.Settings()
	st2.SSO.Enforce = true
	if msg := a.validateSSO(&st2.SSO); msg == "" {
		t.Fatal("enforce without break-glass admin must be refused")
	}
	a.Store.mu.Lock()
	for _, u := range a.Store.Users {
		if u.Username == "admin" {
			u.BreakGlass = true
		}
	}
	a.Store.mu.Unlock()
	if msg := a.validateSSO(&st2.SSO); msg != "" {
		t.Fatal(msg)
	}
	a.Store.mu.Lock()
	a.publishSettings(&st2)
	a.Store.mu.Unlock()
	login := func(user string) int {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"`+user+`","password":"Test-Password-123!"}`)))
		return r.Code
	}
	if c := login("admin"); c != 200 {
		t.Fatalf("break-glass admin login: %d", c)
	}
	a.Store.mu.Lock()
	for _, u := range a.Store.Users {
		if u.Username == "admin" {
			u.BreakGlass = false
		}
	}
	a.Store.mu.Unlock()
	if c := login("admin"); c != 403 {
		t.Fatalf("password login must be refused when SSO is enforced: %d", c)
	}
	if w := ssoWeakening(st2.SSO, st.SSO); len(w) == 0 {
		t.Fatal("disabling SSO enforcement must be flagged as weakening")
	}
}
