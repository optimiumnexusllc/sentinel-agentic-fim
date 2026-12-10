// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — Active Directory / LDAP / LDAPS integration:
// console sign-in with directory accounts (role from groups, nested AD groups,
// precise refusal reasons), and identity lookups that enrich the authors of
// file changes (display name, account state, privileged groups).

package saf

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DirectorySettings configures the corporate directory.
type DirectorySettings struct {
	Enabled      bool   `json:"enabled"`
	Kind         string `json:"kind"`          // ad | ldap
	URLs         string `json:"urls"`          // one or more ldaps://… / ldap://… (failover, in order)
	StartTLS     bool   `json:"start_tls"`     // for ldap:// URLs
	AllowPlain   bool   `json:"allow_plain"`   // ldap:// without TLS (lab only; refused otherwise)
	CAPEM        string `json:"ca_pem"`        // directory CA (PEM); empty = system roots
	ServerName   string `json:"server_name"`   // TLS name to verify, if it differs from the URL host
	BindDN       string `json:"bind_dn"`       // service account (read-only)
	BindPassword string `json:"bind_password"` // sealed at rest
	BaseDN       string `json:"base_dn"`
	UserFilter   string `json:"user_filter"`   // %s = login (escaped)
	GroupBaseDN  string `json:"group_base_dn"` // default BaseDN
	GroupFilter  string `json:"group_filter"`  // LDAP: %d = user DN, %s = login
	Nested       bool   `json:"nested"`        // AD: nested groups (LDAP_MATCHING_RULE_IN_CHAIN)
	RoleMap      string `json:"role_map"`      // one "group=role" per line; group = CN or full DN
	DefaultRole  string `json:"default_role"`  // "" = deny users without a mapped group
	TimeoutSec   int    `json:"timeout_sec"`
	EnrichEvents bool   `json:"enrich_events"` // look up the authors of file changes
	DomainNames  string `json:"domain_names"`  // NetBIOS / DNS domain names served (CORP, corp.banque.local)
}

const adUserFilter = "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=%s)(userPrincipalName=%s)))"
const ldapUserFilter = "(&(objectClass=person)(|(uid=%s)(mail=%s)))"
const ldapGroupFilter = "(|(member=%d)(uniqueMember=%d)(memberUid=%s))"

var dirUserAttrs = []string{"distinguishedName", "sAMAccountName", "userPrincipalName", "uid", "cn", "displayName", "mail",
	"userAccountControl", "accountExpires", "lockoutTime", "pwdLastSet", "objectSid", "memberOf", "title", "department",
	"pwdAccountLockedTime", "nsAccountLock", "shadowExpire", "uidNumber", "employeeType", "manager"}

// DirectoryIdentity is what the directory says about an account.
type DirectoryIdentity struct {
	DN          string    `json:"dn"`
	Login       string    `json:"login"`
	UPN         string    `json:"upn,omitempty"`
	Name        string    `json:"name,omitempty"`
	Mail        string    `json:"mail,omitempty"`
	Title       string    `json:"title,omitempty"`
	Department  string    `json:"department,omitempty"`
	SID         string    `json:"sid,omitempty"`
	UIDNumber   string    `json:"uid_number,omitempty"`
	Groups      []string  `json:"groups,omitempty"` // CN of each group (nested included for AD)
	GroupDNs    []string  `json:"-"`
	Disabled    bool      `json:"disabled"`
	Locked      bool      `json:"locked"`
	Expired     bool      `json:"expired"`
	Privileged  []string  `json:"privileged,omitempty"` // privileged groups the account belongs to
	PwdLastSet  time.Time `json:"pwd_last_set,omitempty"`
	Found       bool      `json:"found"`
	LookedUp    time.Time `json:"looked_up"`
	LookupError string    `json:"lookup_error,omitempty"`
}

// privileged groups by name (AD built-ins and common LDAP/Linux names)
var privilegedGroups = []string{"domain admins", "enterprise admins", "schema admins", "administrators", "administrateurs",
	"admins du domaine", "administrateurs de l'entreprise", "account operators", "backup operators", "server operators",
	"print operators", "dnsadmins", "group policy creator owners", "key admins", "enterprise key admins", "wheel", "sudo", "root", "admin"}

func (d DirectorySettings) timeout() time.Duration {
	if d.TimeoutSec <= 0 {
		return 8 * time.Second
	}
	return time.Duration(d.TimeoutSec) * time.Second
}

func (d DirectorySettings) userFilter() string {
	if strings.TrimSpace(d.UserFilter) != "" {
		return d.UserFilter
	}
	if d.Kind == "ad" {
		return adUserFilter
	}
	return ldapUserFilter
}

func (d DirectorySettings) urls() []string {
	return strings.Fields(strings.ReplaceAll(d.URLs, ",", " "))
}

// connect opens a session to the first reachable server and binds with the
// service account.
func (a *App) dirConnect(d DirectorySettings) (*ldapConn, error) {
	var roots *x509.CertPool
	if strings.TrimSpace(d.CAPEM) != "" {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(d.CAPEM)) {
			return nil, errors.New("autorité de l'annuaire illisible (PEM attendu)")
		}
	}
	pw := d.BindPassword
	if pw != "" {
		if p, err := a.unseal(pw); err == nil {
			pw = p
		}
	}
	var errs []string
	for _, u := range d.urls() {
		c, err := ldapDial(u, d.StartTLS, d.AllowPlain, roots, d.ServerName, d.timeout())
		if err != nil {
			errs = append(errs, u+" : "+err.Error())
			continue
		}
		if d.BindDN != "" {
			if err := c.Bind(d.BindDN, pw); err != nil {
				c.Close()
				errs = append(errs, u+" : compte de service : "+err.Error())
				continue
			}
		}
		return c, nil
	}
	if len(errs) == 0 {
		return nil, errors.New("aucune URL d'annuaire configurée")
	}
	return nil, errors.New(strings.Join(errs, " ; "))
}

func fillFilter(f, login, dn string) string {
	f = strings.ReplaceAll(f, "%s", ldapEscape(login))
	return strings.ReplaceAll(f, "%d", ldapEscape(dn))
}

// dirFind looks an account up and resolves its groups and state.
func (a *App) dirFind(c *ldapConn, d DirectorySettings, login string) (*DirectoryIdentity, error) {
	login = strings.TrimSpace(login)
	if i := strings.IndexByte(login, '\\'); i >= 0 { // DOMAIN\user
		login = login[i+1:]
	}
	if login == "" || len(login) > 256 {
		return nil, errors.New("identifiant invalide")
	}
	es, err := c.Search(d.BaseDN, 2, fillFilter(d.userFilter(), login, ""), dirUserAttrs, 2)
	if err != nil {
		return nil, err
	}
	if len(es) == 0 {
		return &DirectoryIdentity{Login: login, LookedUp: time.Now().UTC()}, nil
	}
	if len(es) > 1 {
		return nil, fmt.Errorf("identifiant ambigu dans l'annuaire : %d comptes « %s »", len(es), login)
	}
	e := es[0]
	id := &DirectoryIdentity{DN: e.DN, Found: true, LookedUp: time.Now().UTC(),
		Login: nz(e.get("sAMAccountName"), nz(e.get("uid"), login)), UPN: e.get("userPrincipalName"),
		Name: nz(e.get("displayName"), e.get("cn")), Mail: e.get("mail"), Title: e.get("title"), Department: e.get("department"),
		UIDNumber: e.get("uidNumber")}
	if s := e.get("objectSid"); s != "" {
		id.SID = adSIDString([]byte(s))
	}
	// account state
	if uac, err := strconv.ParseInt(e.get("userAccountControl"), 10, 64); err == nil {
		id.Disabled = uac&0x2 != 0
		id.Locked = uac&0x10 != 0
	}
	if lt, _ := strconv.ParseInt(e.get("lockoutTime"), 10, 64); lt > 0 {
		id.Locked = true
	}
	if ae, _ := strconv.ParseInt(e.get("accountExpires"), 10, 64); ae > 0 && ae != 0x7FFFFFFFFFFFFFFF && filetime(ae).Before(time.Now()) {
		id.Expired = true
	}
	if p, _ := strconv.ParseInt(e.get("pwdLastSet"), 10, 64); p > 0 {
		id.PwdLastSet = filetime(p)
	}
	if e.get("pwdAccountLockedTime") != "" { // OpenLDAP ppolicy
		id.Locked = true
	}
	if strings.EqualFold(e.get("nsAccountLock"), "true") { // 389-DS / FreeIPA
		id.Disabled = true
	}
	// groups
	groupBase := nz(d.GroupBaseDN, d.BaseDN)
	var dns []string
	if d.Kind == "ad" && d.Nested {
		gs, err := c.Search(groupBase, 2, "(member:1.2.840.113556.1.4.1941:="+ldapEscape(e.DN)+")", []string{"cn"}, 0)
		if err != nil {
			return nil, fmt.Errorf("groupes imbriqués : %w", err)
		}
		for _, g := range gs {
			dns = append(dns, g.DN)
		}
	} else {
		dns = append(dns, e.all("memberOf")...)
		if d.Kind != "ad" {
			gf := nz(d.GroupFilter, ldapGroupFilter)
			gs, err := c.Search(groupBase, 2, fillFilter(gf, id.Login, e.DN), []string{"cn"}, 0)
			if err == nil {
				for _, g := range gs {
					dns = append(dns, g.DN)
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, g := range dns {
		k := strings.ToLower(g)
		if seen[k] {
			continue
		}
		seen[k] = true
		id.GroupDNs = append(id.GroupDNs, g)
		cn := dnCN(g)
		id.Groups = append(id.Groups, cn)
		for _, p := range privilegedGroups {
			if strings.EqualFold(cn, p) {
				id.Privileged = append(id.Privileged, cn)
			}
		}
	}
	return id, nil
}

// filetime converts an AD FILETIME (100 ns since 1601) to time.
func filetime(v int64) time.Time {
	return time.Unix(0, 0).UTC().Add(time.Duration(v-116444736000000000) * 100)
}

// dnCN returns the value of the first RDN of a DN (the group's CN).
func dnCN(dn string) string {
	first := dn
	for i := 0; i < len(dn); i++ {
		if dn[i] == '\\' {
			i++
			continue
		}
		if dn[i] == ',' {
			first = dn[:i]
			break
		}
	}
	if _, v, ok := strings.Cut(first, "="); ok {
		return strings.ReplaceAll(strings.TrimSpace(v), `\`, "")
	}
	return first
}

func dirMapRole(d DirectorySettings, id *DirectoryIdentity) string {
	best := ""
	for _, line := range strings.Split(d.RoleMap, "\n") {
		g, role, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		// "CN=SOC,OU=Groups,DC=…=analyst": the role is after the last '='
		if i := strings.LastIndex(strings.TrimSpace(line), "="); i > 0 {
			g, role = strings.TrimSpace(line)[:i], strings.TrimSpace(line)[i+1:]
		}
		g, role = strings.TrimSpace(g), strings.TrimSpace(role)
		if roleRank[role] == 0 {
			continue
		}
		for i, cn := range id.Groups {
			if (strings.EqualFold(cn, g) || strings.EqualFold(id.GroupDNs[i], g)) && roleRank[role] > roleRank[best] {
				best = role
			}
		}
	}
	if best == "" && roleRank[d.DefaultRole] > 0 {
		best = d.DefaultRole
	}
	return best
}

// errDirDenied is a refusal with a precise reason for the audit trail.
type errDirDenied struct{ reason string }

func (e errDirDenied) Error() string { return e.reason }

// dirAuthenticate verifies a password against the directory and returns the
// identity and the console role.
func (a *App) dirAuthenticate(login, password string) (*DirectoryIdentity, string, error) {
	return a.dirAuthenticateWith(a.Settings().Directory, login, password)
}

// dirAuthenticateWith authenticates with explicit settings (test button).
func (a *App) dirAuthenticateWith(d DirectorySettings, login, password string) (*DirectoryIdentity, string, error) {
	if !d.Enabled {
		return nil, "", errors.New("annuaire désactivé")
	}
	if password == "" {
		return nil, "", errDirDenied{"mot de passe vide"}
	}
	c, err := a.dirConnect(d)
	if err != nil {
		return nil, "", err
	}
	defer c.Close()
	id, err := a.dirFind(c, d, login)
	if err != nil {
		return nil, "", err
	}
	if !id.Found {
		return nil, "", errDirDenied{"compte inconnu de l'annuaire"}
	}
	switch {
	case id.Disabled:
		return id, "", errDirDenied{"compte désactivé dans l'annuaire"}
	case id.Locked:
		return id, "", errDirDenied{"compte verrouillé dans l'annuaire"}
	case id.Expired:
		return id, "", errDirDenied{"compte expiré dans l'annuaire"}
	}
	// password check: bind as the user on a fresh connection
	var roots *x509.CertPool
	if strings.TrimSpace(d.CAPEM) != "" {
		roots = x509.NewCertPool()
		roots.AppendCertsFromPEM([]byte(d.CAPEM))
	}
	var bindErr error
	for _, u := range d.urls() {
		uc, err := ldapDial(u, d.StartTLS, d.AllowPlain, roots, d.ServerName, d.timeout())
		if err != nil {
			bindErr = err
			continue
		}
		bindErr = uc.Bind(id.DN, password)
		uc.Close()
		break
	}
	if bindErr != nil {
		var le *LDAPError
		if errors.As(bindErr, &le) && le.Code == 49 {
			why := adBindReason(le.Diagnostic)
			return id, "", errDirDenied{nz(why, "mot de passe incorrect")}
		}
		return id, "", bindErr
	}
	role := dirMapRole(d, id)
	if role == "" {
		return id, "", errDirDenied{"aucun groupe de l'annuaire ne donne accès à la console"}
	}
	return id, role, nil
}

// ---------------------------------------------------------------- sign-in

// dirLogin signs in a directory account; it returns the console user, or
// writes the refusal itself (nil).
func (a *App) dirLogin(w http.ResponseWriter, r *http.Request, login, password string, existing *User) *User {
	ip := clientIP(r)
	id, role, err := a.dirAuthenticate(login, password)
	if err != nil {
		var dd errDirDenied
		if errors.As(err, &dd) {
			a.loginFailure(existing, login, ip, "annuaire : "+dd.reason)
		} else {
			a.loginFailure(existing, login, ip, "annuaire injoignable : "+err.Error())
			writeJSON(w, 503, map[string]any{"error": "annuaire d'entreprise injoignable, réessayez ou utilisez un compte de secours"})
			return nil
		}
		writeJSON(w, 401, map[string]any{"error": "identifiants invalides"})
		return nil
	}
	s := a.Store
	s.mu.Lock()
	u := existing
	created := false
	if u == nil {
		for _, x := range s.Users {
			if strings.EqualFold(x.DirectoryDN, id.DN) {
				u = x
			}
		}
	}
	if u == nil {
		u = &User{ID: newID("usr"), Username: strings.ToLower(id.Login), CreatedAt: time.Now().UTC()}
		created = true
	}
	if u.Disabled {
		s.mu.Unlock()
		a.loginFailure(u, login, ip, "compte désactivé dans la console")
		writeJSON(w, 401, map[string]any{"error": "identifiants invalides"})
		return nil
	}
	prev := u.Role
	u.DirectoryDN, u.DirectorySID, u.Name, u.Email, u.Role = id.DN, id.SID, nz(id.Name, u.Name), nz(id.Mail, u.Email), role
	u.SSOGroups, u.FailCount, u.PassHash = id.Groups, 0, ""
	s.Users[u.ID] = u
	s.Put("users", u.ID, u)
	a.recountAdmins()
	s.mu.Unlock()
	if created {
		a.Audit("annuaire", ip, "user.provisioned", u.Username, "rôle "+role+" via groupes "+strings.Join(id.Groups, ", "))
	} else if prev != role {
		a.Audit("annuaire", ip, "user.role.synced", u.Username, prev+" → "+role)
	}
	return u
}

// dirRevalidate re-checks the directory accounts that have open sessions:
// an account disabled, locked or removed from the console groups in the
// directory loses its sessions within minutes, not at its next sign-in.
func (a *App) dirRevalidate() {
	d := a.Settings().Directory
	if !d.Enabled {
		return
	}
	a.Store.mu.RLock()
	var users []*User
	for _, u := range a.Store.Users {
		if u.DirectoryDN != "" && !u.Disabled {
			users = append(users, u)
		}
	}
	a.Store.mu.RUnlock()
	if len(users) == 0 {
		return
	}
	c, err := a.dirConnect(d)
	if err != nil {
		return // directory unreachable: keep sessions (availability), retried later
	}
	defer c.Close()
	for _, u := range users {
		if !a.sessions.HasUser(u.ID) {
			continue
		}
		id, err := a.dirFind(c, d, u.Username)
		if err != nil {
			continue
		}
		why := ""
		switch {
		case !id.Found:
			why = "compte supprimé de l'annuaire"
		case id.Disabled:
			why = "compte désactivé dans l'annuaire"
		case id.Locked:
			why = "compte verrouillé dans l'annuaire"
		case id.Expired:
			why = "compte expiré dans l'annuaire"
		case dirMapRole(d, id) == "":
			why = "retiré des groupes donnant accès à la console"
		}
		if why != "" {
			n := a.sessions.RevokeUser(u.ID)
			a.Audit("annuaire", "", "auth.session.revoked", u.Username, fmt.Sprintf("%s : %d session(s) fermée(s)", why, n))
		}
	}
}

// ---------------------------------------------------------------- identity of change authors

type dirCacheEntry struct {
	id  *DirectoryIdentity
	exp time.Time
}

var dirCache = struct {
	sync.Mutex
	m map[string]dirCacheEntry
}{m: map[string]dirCacheEntry{}}

// dirLookup returns the directory identity of an account seen on a host
// (cached 15 minutes; failures cached 2 minutes). Nil when not applicable.
func (a *App) dirLookup(login string) *DirectoryIdentity {
	d := a.Settings().Directory
	if !d.Enabled || !d.EnrichEvents || login == "" {
		return nil
	}
	key := strings.ToLower(login)
	dirCache.Lock()
	if e, ok := dirCache.m[key]; ok && time.Now().Before(e.exp) {
		dirCache.Unlock()
		return e.id
	}
	dirCache.Unlock()
	var id *DirectoryIdentity
	ttl := 15 * time.Minute
	c, err := a.dirConnect(d)
	if err == nil {
		id, err = a.dirFind(c, d, login)
		c.Close()
	}
	if err != nil {
		id, ttl = &DirectoryIdentity{Login: login, LookupError: err.Error(), LookedUp: time.Now().UTC()}, 2*time.Minute
	}
	dirCache.Lock()
	if len(dirCache.m) > 5000 {
		dirCache.m = map[string]dirCacheEntry{}
	}
	dirCache.m[key] = dirCacheEntry{id, time.Now().Add(ttl)}
	dirCache.Unlock()
	return id
}

// ---------------------------------------------------------------- API

func (a *App) apiDirectoryTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Directory DirectorySettings `json:"directory"`
		Login     string            `json:"login"`
		Password  string            `json:"password"`
	}
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	d := req.Directory
	if d.BindPassword == "••••••••" || d.BindPassword == "" {
		d.BindPassword = a.Settings().Directory.BindPassword
	} else {
		d.BindPassword = a.seal(d.BindPassword)
	}
	steps := []map[string]any{}
	add := func(ok bool, what, detail string) {
		steps = append(steps, map[string]any{"ok": ok, "step": what, "detail": detail})
	}
	start := time.Now()
	c, err := a.dirConnect(d)
	if err != nil {
		add(false, "Connexion et compte de service", err.Error())
		writeJSON(w, 200, map[string]any{"ok": false, "steps": steps})
		return
	}
	mode := "LDAP"
	if c.tls {
		mode = "chiffrée (TLS)"
	}
	add(true, "Connexion et compte de service", fmt.Sprintf("session %s, %d ms", mode, time.Since(start).Milliseconds()))
	if req.Login == "" {
		c.Close()
		writeJSON(w, 200, map[string]any{"ok": true, "steps": steps})
		return
	}
	id, err := a.dirFind(c, d, req.Login)
	c.Close()
	if err != nil {
		add(false, "Recherche du compte", err.Error())
		writeJSON(w, 200, map[string]any{"ok": false, "steps": steps})
		return
	}
	if !id.Found {
		add(false, "Recherche du compte", "« "+req.Login+" » introuvable (filtre "+fillFilter(d.userFilter(), req.Login, "")+")")
		writeJSON(w, 200, map[string]any{"ok": false, "steps": steps})
		return
	}
	add(true, "Recherche du compte", id.DN)
	state := "actif"
	if id.Disabled || id.Locked || id.Expired {
		state = strings.TrimSpace(fmt.Sprintf("%s %s %s", map[bool]string{true: "désactivé"}[id.Disabled], map[bool]string{true: "verrouillé"}[id.Locked], map[bool]string{true: "expiré"}[id.Expired]))
	}
	add(state == "actif", "État du compte", state)
	add(len(id.Groups) > 0, "Groupes", fmt.Sprintf("%d : %s", len(id.Groups), strings.Join(id.Groups, ", ")))
	role := dirMapRole(d, id)
	add(role != "", "Rôle dans la console", nz(role, "aucun : connexion refusée"))
	ok := role != ""
	if req.Password != "" {
		tmp := d
		tmp.Enabled = true
		if _, _, err := a.dirAuthenticateWith(tmp, req.Login, req.Password); err != nil {
			add(false, "Mot de passe", err.Error())
			ok = false
		} else {
			add(true, "Mot de passe", "vérifié par l'annuaire")
		}
	}
	writeJSON(w, 200, map[string]any{"ok": ok, "steps": steps, "identity": id})
}

func (a *App) validateDirectory(d *DirectorySettings) string {
	if !d.Enabled {
		return ""
	}
	if d.Kind != "ad" {
		d.Kind = "ldap"
	}
	if len(d.urls()) == 0 {
		return "annuaire : au moins une URL ldaps:// ou ldap:// est requise"
	}
	for _, u := range d.urls() {
		if strings.HasPrefix(u, "ldap://") && !d.StartTLS && !d.AllowPlain {
			return "annuaire : " + u + " sans StartTLS ferait circuler les mots de passe en clair (utiliser ldaps:// ou StartTLS)"
		}
		if !strings.HasPrefix(u, "ldap://") && !strings.HasPrefix(u, "ldaps://") {
			return "annuaire : URL " + u + " invalide (ldaps:// ou ldap://)"
		}
	}
	if strings.TrimSpace(d.BaseDN) == "" {
		return "annuaire : base de recherche (DN) requise"
	}
	if _, err := compileFilter(fillFilter(d.userFilter(), "test", "cn=test")); err != nil {
		return "annuaire : " + err.Error()
	}
	if d.GroupFilter != "" {
		if _, err := compileFilter(fillFilter(d.GroupFilter, "test", "cn=test")); err != nil {
			return "annuaire : " + err.Error()
		}
	}
	if strings.TrimSpace(d.CAPEM) != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(d.CAPEM)) {
		return "annuaire : autorité de certification illisible (PEM)"
	}
	for _, line := range strings.Split(d.RoleMap, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		i := strings.LastIndex(line, "=")
		if i <= 0 || roleRank[strings.TrimSpace(line[i+1:])] == 0 {
			return "annuaire : correspondance « " + line + " » invalide (groupe=admin|analyst|auditor)"
		}
	}
	if d.DefaultRole != "" && roleRank[d.DefaultRole] == 0 {
		return "annuaire : rôle par défaut invalide"
	}
	return ""
}

func directoryWeakening(cur, nw DirectorySettings) []string {
	var w []string
	if nw.Enabled && nw.AllowPlain && !cur.AllowPlain {
		w = append(w, "LDAP sans chiffrement autorisé")
	}
	if nw.Enabled && nw.DefaultRole != "" && nw.DefaultRole != cur.DefaultRole {
		w = append(w, "rôle par défaut « "+nw.DefaultRole+" » pour tout compte de l'annuaire")
	}
	if nw.Enabled && cur.Enabled && (nw.RoleMap != cur.RoleMap || nw.BaseDN != cur.BaseDN || nw.UserFilter != cur.UserFilter) {
		w = append(w, "correspondance des groupes ou périmètre de l'annuaire modifiés")
	}
	if nw.Enabled && !cur.Enabled {
		w = append(w, "connexion par l'annuaire activée")
	}
	return w
}

// directoryAccount tells whether an author is an account the corporate
// directory can describe, and the login to look up.
func (a *App) directoryAccount(id *UserIdentity) (string, bool) {
	if id == nil || id.Account == "" {
		return "", false
	}
	switch id.Kind {
	case "domain", "directory":
	default:
		return "", false
	}
	login := id.Account
	if _, u, ok := strings.Cut(login, `\`); ok {
		login = u
	}
	if u, _, ok := strings.Cut(login, "@"); ok {
		login = u
	}
	if doms := strings.Fields(strings.ReplaceAll(a.Settings().Directory.DomainNames, ",", " ")); len(doms) > 0 && id.Domain != "" {
		served := false
		for _, d := range doms {
			if strings.EqualFold(d, id.Domain) || strings.HasSuffix(strings.ToLower(id.Domain), "."+strings.ToLower(d)) || strings.EqualFold(strings.SplitN(id.Domain, ".", 2)[0], d) {
				served = true
			}
		}
		if !served {
			return "", false // account of another domain (trust): not this directory's
		}
	}
	return login, true
}

// enrichIdentities attaches what the directory knows about each author.
func (a *App) enrichIdentities(evs []*Event) {
	if d := a.Settings().Directory; !d.Enabled || !d.EnrichEvents {
		return
	}
	for _, e := range evs {
		for _, id := range []*UserIdentity{e.Identity, humanIdentity(e.Identity)} {
			if login, ok := a.directoryAccount(id); ok {
				if di := a.dirLookup(login); di != nil {
					e.Directory = di
					break
				}
			}
		}
	}
}

// humanIdentity is the account behind an elevation, as an identity.
func humanIdentity(id *UserIdentity) *UserIdentity {
	if id == nil || id.Human == "" {
		return nil
	}
	return &UserIdentity{Account: id.Human, Kind: id.HumanKind, Domain: id.Domain}
}

// identityRisk scores who made the change (caller holds the store lock).
func identityRisk(e *Event, risk *int, minSev *string, reasons *[]string) {
	id := e.Identity
	if id != nil {
		who := id.Account
		if id.Human != "" {
			who = id.Human + " → " + id.Account
		}
		switch {
		case id.Logon == "network" && id.Remote != "":
			*risk += 10
			*reasons = append(*reasons, fmt.Sprintf("Modification par une session réseau (partage de fichiers) depuis %s (%s)", id.Remote, who))
		case (id.Logon == "ssh" || id.Logon == "rdp") && e.Criticality >= 3:
			*risk += 5
			*reasons = append(*reasons, fmt.Sprintf("Session distante %s depuis %s (%s)", strings.ToUpper(id.Logon), nz(id.Remote, "adresse inconnue"), who))
		}
		if id.Kind == "unknown" && id.Account != "" {
			*risk += 10
			*reasons = append(*reasons, "Compte inconnu de l'hôte et de ses annuaires : "+id.Account)
		}
		if id.Kind == "service" && (id.Logon == "console" || id.Logon == "rdp" || id.Logon == "ssh") {
			*risk += 15
			e.Mitre = append(e.Mitre, "T1078")
			*reasons = append(*reasons, "Compte de service utilisé dans une session interactive : "+id.Account)
		}
	}
	if d := e.Directory; d != nil && d.LookupError == "" {
		switch {
		case !d.Found:
			*risk += 10
			*reasons = append(*reasons, "Compte de domaine introuvable dans l'annuaire : "+d.Login)
		case d.Disabled || d.Locked || d.Expired:
			state := "désactivé"
			if d.Locked {
				state = "verrouillé"
			} else if d.Expired {
				state = "expiré"
			}
			*risk += 30
			if sevRank("high") > sevRank(*minSev) {
				*minSev = "high"
			}
			e.Mitre = append(e.Mitre, "T1078.002")
			*reasons = append(*reasons, fmt.Sprintf("Compte %s dans l'annuaire mais encore actif sur l'hôte : %s", state, d.Login))
		}
		if len(d.Privileged) > 0 {
			*reasons = append(*reasons, "Membre de groupes privilégiés : "+strings.Join(d.Privileged, ", "))
		}
	}
}
