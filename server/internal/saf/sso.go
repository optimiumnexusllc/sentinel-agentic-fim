// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Single sign-on with OpenID Connect (Authorization Code flow + PKCE S256):
// Microsoft Entra ID, ADFS, Okta, Ping, Keycloak, Google Workspace…
//   - ID token signature verified against the provider JWKS (RS256/384/512,
//     PS256, ES256/384), issuer, audience, expiry and nonce checked;
//   - roles derived from IdP groups (highest mapped role wins), re-evaluated
//     at every login; just-in-time provisioning;
//   - MFA attested by the IdP (amr claim / acr values) when MFA is required;
//   - optional enforcement: password login reserved to break-glass accounts.

package saf

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type SSOSettings struct {
	Enabled      bool   `json:"enabled"`
	Label        string `json:"label"`         // button text
	Issuer       string `json:"issuer"`        // https://login.microsoftonline.com/<tenant>/v2.0
	ClientID     string `json:"client_id"`     //
	ClientSecret string `json:"client_secret"` // sealed at rest
	Scopes       string `json:"scopes"`        // openid profile email
	GroupsClaim  string `json:"groups_claim"`  // groups | roles
	RoleMap      string `json:"role_map"`      // one "group=role" per line
	DefaultRole  string `json:"default_role"`  // "" = deny users without a mapped group
	MFAPolicy    string `json:"mfa_policy"`    // amr | trust
	ACRValues    string `json:"acr_values"`    // optional, requested and accepted
	Enforce      bool   `json:"enforce"`       // password login for break-glass accounts only
}

type oidcMeta struct {
	Issuer      string `json:"issuer"`
	AuthURL     string `json:"authorization_endpoint"`
	TokenURL    string `json:"token_endpoint"`
	JWKSURI     string `json:"jwks_uri"`
	EndSession  string `json:"end_session_endpoint"`
	fetched     time.Time
	keys        map[string]crypto.PublicKey
	keysFetched time.Time
}

type ssoState struct {
	verifier, nonce string
	exp             time.Time
}

type ssoRuntime struct {
	mu     sync.Mutex
	meta   *oidcMeta
	states map[string]ssoState
	client *http.Client
}

var sso = &ssoRuntime{states: map[string]ssoState{}, client: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func secureURL(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	if p.Scheme == "https" {
		return true
	}
	h := p.Hostname()
	ip := net.ParseIP(h)
	return p.Scheme == "http" && (h == "localhost" || (ip != nil && ip.IsLoopback())) // development only
}

func (rt *ssoRuntime) discover(issuer string, force bool) (*oidcMeta, error) {
	rt.mu.Lock()
	m := rt.meta
	rt.mu.Unlock()
	if m != nil && !force && m.Issuer == strings.TrimRight(issuer, "/") && time.Since(m.fetched) < time.Hour {
		return m, nil
	}
	if !secureURL(issuer) {
		return nil, errors.New("l'émetteur OIDC doit être en HTTPS")
	}
	resp, err := rt.client.Get(strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration")
	if err != nil {
		return nil, fmt.Errorf("découverte OIDC : %w", err)
	}
	defer resp.Body.Close()
	nm := &oidcMeta{}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(nm); err != nil || nm.AuthURL == "" || nm.TokenURL == "" || nm.JWKSURI == "" {
		return nil, errors.New("document de découverte OIDC invalide")
	}
	if strings.TrimRight(nm.Issuer, "/") != strings.TrimRight(issuer, "/") {
		return nil, fmt.Errorf("émetteur annoncé %q différent de l'émetteur configuré", nm.Issuer)
	}
	for _, u := range []string{nm.AuthURL, nm.TokenURL, nm.JWKSURI} {
		if !secureURL(u) {
			return nil, errors.New("points d'accès OIDC non HTTPS refusés")
		}
	}
	nm.Issuer = strings.TrimRight(nm.Issuer, "/")
	nm.fetched = time.Now()
	rt.mu.Lock()
	if rt.meta != nil && rt.meta.JWKSURI == nm.JWKSURI {
		nm.keys, nm.keysFetched = rt.meta.keys, rt.meta.keysFetched
	}
	rt.meta = nm
	rt.mu.Unlock()
	return nm, nil
}

type jwk struct {
	Kty, Kid, Use, Alg, N, E, Crv, X, Y string
}

func parseJWK(k jwk) (crypto.PublicKey, error) {
	dec := base64.RawURLEncoding.DecodeString
	switch k.Kty {
	case "RSA":
		n, err1 := dec(k.N)
		e, err2 := dec(k.E)
		if err1 != nil || err2 != nil {
			return nil, errors.New("clé RSA invalide")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	case "EC":
		x, err1 := dec(k.X)
		y, err2 := dec(k.Y)
		if err1 != nil || err2 != nil {
			return nil, errors.New("clé EC invalide")
		}
		var c elliptic.Curve
		switch k.Crv {
		case "P-256":
			c = elliptic.P256()
		case "P-384":
			c = elliptic.P384()
		default:
			return nil, errors.New("courbe non prise en charge")
		}
		return &ecdsa.PublicKey{Curve: c, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
	}
	return nil, errors.New("type de clé non pris en charge")
}

func (rt *ssoRuntime) key(m *oidcMeta, kid string) (crypto.PublicKey, error) {
	rt.mu.Lock()
	k, ok := m.keys[kid]
	fresh := time.Since(m.keysFetched) < 5*time.Minute
	rt.mu.Unlock()
	if ok {
		return k, nil
	}
	if fresh && m.keys != nil {
		return nil, errors.New("clé de signature inconnue")
	}
	resp, err := rt.client.Get(m.JWKSURI)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var set struct{ Keys []jwk }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	keys := map[string]crypto.PublicKey{}
	for _, j := range set.Keys {
		if j.Use != "" && j.Use != "sig" {
			continue
		}
		if pk, err := parseJWK(j); err == nil {
			keys[j.Kid] = pk
		}
	}
	rt.mu.Lock()
	m.keys, m.keysFetched = keys, time.Now()
	rt.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("clé de signature inconnue")
}

// verifyJWT checks the signature of a compact JWS and returns its claims.
func verifyJWT(token string, keyFor func(kid string) (crypto.PublicKey, error)) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("jeton mal formé")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("en-tête illisible")
	}
	var hdr struct{ Alg, Kid string }
	if json.Unmarshal(hb, &hdr) != nil {
		return nil, errors.New("en-tête illisible")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("signature illisible")
	}
	signed := []byte(parts[0] + "." + parts[1])
	var h hash.Hash
	var ch crypto.Hash
	switch hdr.Alg {
	case "RS256", "PS256", "ES256":
		h, ch = sha256.New(), crypto.SHA256
	case "RS384", "ES384":
		h, ch = sha512.New384(), crypto.SHA384
	case "RS512":
		h, ch = sha512.New(), crypto.SHA512
	default:
		return nil, fmt.Errorf("algorithme %q refusé", hdr.Alg) // includes "none" and HS*
	}
	h.Write(signed)
	digest := h.Sum(nil)
	pk, err := keyFor(hdr.Kid)
	if err != nil {
		return nil, err
	}
	switch k := pk.(type) {
	case *rsa.PublicKey:
		if strings.HasPrefix(hdr.Alg, "RS") {
			err = rsa.VerifyPKCS1v15(k, ch, digest, sig)
		} else if hdr.Alg == "PS256" {
			err = rsa.VerifyPSS(k, ch, digest, sig, nil)
		} else {
			err = errors.New("algorithme incompatible avec la clé")
		}
	case *ecdsa.PublicKey:
		if !strings.HasPrefix(hdr.Alg, "ES") || len(sig)%2 != 0 {
			return nil, errors.New("algorithme incompatible avec la clé")
		}
		r, s := new(big.Int).SetBytes(sig[:len(sig)/2]), new(big.Int).SetBytes(sig[len(sig)/2:])
		if !ecdsa.Verify(k, digest, r, s) {
			err = errors.New("signature invalide")
		}
	default:
		err = errors.New("clé non prise en charge")
	}
	if err != nil {
		return nil, errors.New("signature du jeton invalide")
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("charge utile illisible")
	}
	var claims map[string]any
	if err := json.Unmarshal(pb, &claims); err != nil {
		return nil, errors.New("charge utile illisible")
	}
	return claims, nil
}

func claimStrings(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, x := range t {
			out = append(out, str(x))
		}
		return out
	}
	return nil
}

func numClaim(v any) int64 {
	if f, ok := v.(float64); ok {
		return int64(f)
	}
	return 0
}

// validateIDToken applies OIDC Core §3.1.3.7.
func validateIDToken(c map[string]any, issuer, clientID, nonce string, now time.Time) error {
	if strings.TrimRight(str(c["iss"]), "/") != strings.TrimRight(issuer, "/") {
		return errors.New("émetteur du jeton inattendu")
	}
	aud := claimStrings(c["aud"])
	if !contains(aud, clientID) {
		return errors.New("audience du jeton inattendue")
	}
	if len(aud) > 1 && str(c["azp"]) != clientID {
		return errors.New("partie autorisée (azp) inattendue")
	}
	if exp := numClaim(c["exp"]); exp == 0 || now.After(time.Unix(exp, 0).Add(60*time.Second)) {
		return errors.New("jeton expiré")
	}
	if iat := numClaim(c["iat"]); iat > 0 && time.Unix(iat, 0).After(now.Add(5*time.Minute)) {
		return errors.New("jeton émis dans le futur")
	}
	if str(c["nonce"]) != nonce || nonce == "" {
		return errors.New("nonce invalide (rejeu ?)")
	}
	if str(c["sub"]) == "" {
		return errors.New("identifiant de sujet absent")
	}
	return nil
}

// mapRole returns the highest role granted by the user's groups.
func mapRole(cfg SSOSettings, groups []string) string {
	best := ""
	for _, line := range strings.Split(cfg.RoleMap, "\n") {
		g, role, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		g, role = strings.TrimSpace(g), strings.TrimSpace(role)
		if roleRank[role] == 0 {
			continue
		}
		for _, ug := range groups {
			if strings.EqualFold(ug, g) && roleRank[role] > roleRank[best] {
				best = role
			}
		}
	}
	if best == "" && roleRank[cfg.DefaultRole] > 0 {
		best = cfg.DefaultRole
	}
	return best
}

var mfaAMR = []string{"mfa", "otp", "hwk", "swk", "sms", "tel", "fpt", "face", "iris", "retina", "vbm", "sc", "pop", "rsa", "ngcmfa", "wiaormfa"}

func mfaAttested(c map[string]any, cfg SSOSettings) bool {
	if cfg.MFAPolicy == "trust" {
		return true
	}
	for _, a := range claimStrings(c["amr"]) {
		if contains(mfaAMR, strings.ToLower(a)) {
			return true
		}
	}
	if acr := str(c["acr"]); acr != "" {
		for _, v := range strings.Fields(cfg.ACRValues) {
			if v == acr {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------- handlers

func (a *App) ssoConfig() (SSOSettings, error) {
	cfg := a.Settings().SSO
	if !cfg.Enabled || cfg.Issuer == "" || cfg.ClientID == "" {
		return cfg, errors.New("connexion unique non configurée")
	}
	if cfg.ClientSecret != "" {
		if plain, err := a.unseal(cfg.ClientSecret); err == nil {
			cfg.ClientSecret = plain
		}
	}
	return cfg, nil
}

func (a *App) ssoRedirectURI() string { return a.consoleURL() + "/api/auth/sso/callback" }

func (a *App) apiSSOInfo(w http.ResponseWriter, r *http.Request) {
	c := a.Settings().SSO
	writeJSON(w, 200, map[string]any{"enabled": c.Enabled && c.Issuer != "", "label": nz(c.Label, "Connexion d'entreprise"), "enforce": c.Enforce})
}

func (a *App) apiSSOLogin(w http.ResponseWriter, r *http.Request) {
	cfg, err := a.ssoConfig()
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	m, err := sso.discover(cfg.Issuer, false)
	if err != nil {
		a.Audit("sso", clientIP(r), "auth.sso.error", cfg.Issuer, err.Error())
		http.Redirect(w, r, "/#/?sso_error="+url.QueryEscape(err.Error()), http.StatusFound)
		return
	}
	state, nonce, verifier := randToken(24), randToken(24), randToken(48)
	sso.mu.Lock()
	for k, v := range sso.states {
		if time.Now().After(v.exp) {
			delete(sso.states, k)
		}
	}
	sso.states[hashSecret(state)] = ssoState{verifier, nonce, time.Now().Add(10 * time.Minute)}
	sso.mu.Unlock()
	// Binds the flow to this browser (login CSRF protection). Lax: the IdP
	// redirect back is a top-level navigation.
	http.SetCookie(w, &http.Cookie{Name: "saf_sso", Value: state, Path: "/api/auth/sso/", HttpOnly: true, Secure: !a.Cfg.DevInsecure, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	ch := sha256.Sum256([]byte(verifier))
	q := url.Values{"response_type": {"code"}, "client_id": {cfg.ClientID}, "redirect_uri": {a.ssoRedirectURI()},
		"scope": {nz(cfg.Scopes, "openid profile email")}, "state": {state}, "nonce": {nonce},
		"code_challenge": {b64url(ch[:])}, "code_challenge_method": {"S256"}}
	if cfg.ACRValues != "" {
		q.Set("acr_values", cfg.ACRValues)
	}
	sep := "?"
	if strings.Contains(m.AuthURL, "?") {
		sep = "&"
	}
	http.Redirect(w, r, m.AuthURL+sep+q.Encode(), http.StatusFound)
}

func (a *App) ssoFail(w http.ResponseWriter, r *http.Request, who, msg string) {
	a.Audit(nz(who, "sso"), clientIP(r), "auth.sso.denied", "", msg)
	http.Redirect(w, r, "/#/?sso_error="+url.QueryEscape(msg), http.StatusFound)
}

func (a *App) apiSSOCallback(w http.ResponseWriter, r *http.Request) {
	cfg, err := a.ssoConfig()
	if err != nil {
		a.ssoFail(w, r, "", err.Error())
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		a.ssoFail(w, r, "", "refus du fournisseur d'identité : "+e+" "+q.Get("error_description"))
		return
	}
	state := q.Get("state")
	ck, err := r.Cookie("saf_sso")
	if err != nil || state == "" || !constEq(ck.Value, state) {
		a.ssoFail(w, r, "", "état de connexion invalide (cookie absent ou différent)")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "saf_sso", Value: "", Path: "/api/auth/sso/", MaxAge: -1})
	sso.mu.Lock()
	st, ok := sso.states[hashSecret(state)]
	delete(sso.states, hashSecret(state))
	sso.mu.Unlock()
	if !ok || time.Now().After(st.exp) {
		a.ssoFail(w, r, "", "état de connexion expiré")
		return
	}
	m, err := sso.discover(cfg.Issuer, false)
	if err != nil {
		a.ssoFail(w, r, "", err.Error())
		return
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {a.ssoRedirectURI()},
		"client_id": {cfg.ClientID}, "code_verifier": {st.verifier}}
	if cfg.ClientSecret != "" {
		form.Set("client_secret", cfg.ClientSecret)
	}
	resp, err := sso.client.PostForm(m.TokenURL, form)
	if err != nil {
		a.ssoFail(w, r, "", "échange du code impossible : "+err.Error())
		return
	}
	defer resp.Body.Close()
	var tok struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok)
	if tok.IDToken == "" {
		a.ssoFail(w, r, "", "jeton d'identité absent : "+tok.Error+" "+tok.Desc)
		return
	}
	claims, err := verifyJWT(tok.IDToken, func(kid string) (crypto.PublicKey, error) { return sso.key(m, kid) })
	if err == nil {
		err = validateIDToken(claims, m.Issuer, cfg.ClientID, st.nonce, time.Now())
	}
	if err != nil {
		a.ssoFail(w, r, "", err.Error())
		return
	}
	login := strings.ToLower(nz(str(claims["preferred_username"]), nz(str(claims["email"]), str(claims["upn"]))))
	if login == "" {
		login = "sso-" + str(claims["sub"])
	}
	groups := claimStrings(claims[nz(cfg.GroupsClaim, "groups")])
	role := mapRole(cfg, groups)
	if role == "" {
		a.ssoFail(w, r, login, "aucun groupe autorisé ne donne accès à la console")
		return
	}
	mfa := mfaAttested(claims, cfg)
	if a.Settings().RequireMFA && !mfa {
		a.ssoFail(w, r, login, "le fournisseur d'identité n'a pas attesté d'authentification multifacteur (claim amr/acr)")
		return
	}
	subject := strings.TrimRight(m.Issuer, "/") + "|" + str(claims["sub"])
	s := a.Store
	s.mu.Lock()
	var u *User
	for _, x := range s.Users {
		if x.SSOSubject == subject {
			u = x
		}
	}
	if u == nil {
		for _, x := range s.Users {
			if x.SSOSubject == "" && x.Username == login && x.PassHash == "" {
				u = x
			}
		}
	}
	created := false
	if u == nil {
		for _, x := range s.Users {
			if x.Username == login {
				s.mu.Unlock()
				a.ssoFail(w, r, login, "un compte local porte déjà cet identifiant : rattachement refusé")
				return
			}
		}
		u = &User{ID: newID("usr"), Username: login, CreatedAt: time.Now().UTC()}
		created = true
	}
	if u.Disabled {
		s.mu.Unlock()
		a.ssoFail(w, r, login, "compte désactivé dans la console")
		return
	}
	prevRole := u.Role
	u.SSOSubject, u.Name, u.Email, u.Role = subject, nz(str(claims["name"]), u.Name), nz(str(claims["email"]), u.Email), role
	u.SSOGroups, u.LastLogin, u.FailCount = groups, time.Now().UTC(), 0
	s.Users[u.ID] = u
	s.Put("users", u.ID, u)
	a.recountAdmins()
	s.mu.Unlock()
	if created {
		a.Audit("sso", clientIP(r), "user.provisioned", login, "rôle "+role+" via groupes "+strings.Join(groups, ","))
	} else if prevRole != role {
		a.Audit("sso", clientIP(r), "user.role.synced", login, prevRole+" → "+role)
	}
	tokS := a.sessions.CreateWith(u.ID, clientIP(r), true, "sso")
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tokS, Path: "/", HttpOnly: true, Secure: !a.Cfg.DevInsecure, SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	a.Audit(u.Username, clientIP(r), "auth.login", "", fmt.Sprintf("SSO OIDC (%s, MFA %v)", m.Issuer, mfa))
	// SameSite=Strict cookies are not sent on the navigation initiated by the
	// IdP: hop through a same-site page so the console loads authenticated.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	fmt.Fprint(w, `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/#/dashboard"><body style="background:#04060c;color:#9fb0cf;font-family:system-ui">Connexion…</body>`)
}

func (a *App) ssoLogoutURL() string {
	sso.mu.Lock()
	m := sso.meta
	sso.mu.Unlock()
	if m == nil || m.EndSession == "" {
		return ""
	}
	q := url.Values{"post_logout_redirect_uri": {a.consoleURL() + "/"}, "client_id": {a.Settings().SSO.ClientID}}
	return m.EndSession + "?" + q.Encode()
}

func (a *App) apiSSOTest(w http.ResponseWriter, r *http.Request) {
	cfg := a.Settings().SSO
	m, err := sso.discover(cfg.Issuer, true)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	_, kerr := sso.key(m, "\x00probe")
	sso.mu.Lock()
	nk := len(m.keys)
	sso.mu.Unlock()
	res := map[string]any{"ok": nk > 0, "issuer": m.Issuer, "authorization_endpoint": m.AuthURL, "token_endpoint": m.TokenURL,
		"keys": nk, "redirect_uri": a.ssoRedirectURI(), "end_session_endpoint": m.EndSession}
	if nk == 0 && kerr != nil {
		res["error"] = "aucune clé de signature publiée (JWKS)"
	}
	writeJSON(w, 200, res)
}

func (a *App) validateSSO(c *SSOSettings) string {
	c.Issuer = strings.TrimRight(strings.TrimSpace(c.Issuer), "/")
	c.ClientID = strings.TrimSpace(c.ClientID)
	if c.MFAPolicy != "trust" {
		c.MFAPolicy = "amr"
	}
	if c.GroupsClaim == "" {
		c.GroupsClaim = "groups"
	}
	if c.DefaultRole != "" && roleRank[c.DefaultRole] == 0 {
		return "SSO : rôle par défaut invalide"
	}
	for _, line := range strings.Split(c.RoleMap, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		g, role, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(g) == "" || roleRank[strings.TrimSpace(role)] == 0 {
			return "SSO : ligne de correspondance invalide « " + line + " » (format groupe=admin|analyst|auditor)"
		}
	}
	if !c.Enabled {
		return ""
	}
	if c.Issuer == "" || c.ClientID == "" {
		return "SSO : émetteur et identifiant client requis"
	}
	if !secureURL(c.Issuer) {
		return "SSO : l'émetteur doit être en HTTPS"
	}
	if c.Enforce {
		a.Store.mu.RLock()
		ok := false
		for _, u := range a.Store.Users {
			if u.BreakGlass && u.Role == "admin" && !u.Disabled && u.PassHash != "" {
				ok = true
			}
		}
		a.Store.mu.RUnlock()
		if !ok {
			return "SSO obligatoire : désignez d'abord un administrateur de secours (break-glass) avec mot de passe"
		}
	}
	return ""
}

// ssoWeakening lists changes that lower assurance (four-eyes when enabled).
func ssoWeakening(cur, nw SSOSettings) []string {
	var w []string
	if cur.Enforce && !nw.Enforce {
		w = append(w, "SSO non obligatoire")
	}
	if nw.Enabled && nw.MFAPolicy == "trust" && cur.MFAPolicy != "trust" {
		w = append(w, "MFA SSO présumé sans attestation")
	}
	if nw.Enabled && roleRank[nw.DefaultRole] > roleRank[cur.DefaultRole] {
		w = append(w, "rôle SSO par défaut « "+nw.DefaultRole+" »")
	}
	if nw.Enabled && (nw.Issuer != cur.Issuer || nw.ClientID != cur.ClientID || nw.RoleMap != cur.RoleMap) && cur.Enabled {
		w = append(w, "modification du fournisseur ou des correspondances SSO")
	}
	if nw.Enabled && !cur.Enabled {
		w = append(w, "activation du SSO")
	}
	return w
}
