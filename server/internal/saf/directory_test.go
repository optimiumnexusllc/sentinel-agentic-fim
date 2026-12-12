package saf

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------- fake directory

// fakeDir is a minimal LDAP v3 server (bind, StartTLS, search with filter
// evaluation, AD in-chain matching) used to exercise the client and the
// sign-in flow without an external directory. The real-server recipe runs
// against OpenLDAP and Samba Active Directory in CI.
type fakeDir struct {
	mu       sync.Mutex
	entries  map[string]map[string][]string // DN (lower) -> attrs (lower) -> values
	dns      map[string]string              // lower -> original DN
	pw       map[string]string              // DN (lower) -> password
	tlsCfg   *tls.Config
	caPEM    string
	plain    net.Listener
	secure   net.Listener
	binds    int
	searches []string
}

func newFakeDir(t *testing.T) *fakeDir {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "dc01.corp.test"}, DNSNames: []string{"dc01.corp.test", "localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDir{entries: map[string]map[string][]string{}, dns: map[string]string{}, pw: map[string]string{},
		caPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		tlsCfg: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	f.plain, _ = net.Listen("tcp", "127.0.0.1:0")
	f.secure, _ = tls.Listen("tcp", "127.0.0.1:0", f.tlsCfg)
	for _, l := range []net.Listener{f.plain, f.secure} {
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go f.serve(c)
			}
		}(l)
	}
	t.Cleanup(func() { f.plain.Close(); f.secure.Close() })
	return f
}

func (f *fakeDir) add(dn string, attrs map[string][]string, password string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := map[string][]string{}
	for k, v := range attrs {
		m[strings.ToLower(k)] = v
	}
	f.entries[strings.ToLower(dn)], f.dns[strings.ToLower(dn)] = m, dn
	if password != "" {
		f.pw[strings.ToLower(dn)] = password
	}
}

func (f *fakeDir) set(dn, attr string, v ...string) {
	f.mu.Lock()
	f.entries[strings.ToLower(dn)][strings.ToLower(attr)] = v
	f.mu.Unlock()
}

func (f *fakeDir) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	reply := func(id int64, op []byte) {
		c.Write(berSeq(berClassUniversal|berConstructed|16, berInt(berClassUniversal|2, id), op))
	}
	result := func(tag byte, code int, diag string) []byte {
		return berSeq(berClassApplication|berConstructed|tag, berInt(berClassUniversal|10, int64(code)), berStr(berClassUniversal|4, ""), berStr(berClassUniversal|4, diag))
	}
	bound := ""
	for {
		p, err := berRead(r, 1<<20)
		if err != nil || len(p.children) < 2 {
			return
		}
		id, op := p.children[0].int(), p.children[1]
		switch op.tag {
		case berClassApplication | berConstructed: // [APPLICATION 0] bind
			dn, pw := strings.ToLower(op.children[1].str()), op.children[2].str()
			f.mu.Lock()
			f.binds++
			ok := f.pw[dn] != "" && f.pw[dn] == pw
			disabled := false
			if e := f.entries[dn]; e != nil && len(e["useraccountcontrol"]) > 0 {
				v, _ := strconv.Atoi(e["useraccountcontrol"][0])
				disabled = v&2 != 0
			}
			f.mu.Unlock()
			switch {
			case ok && disabled:
				reply(id, result(1, 49, "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 533, v4563"))
			case ok:
				bound = dn
				reply(id, result(1, 0, ""))
			default:
				reply(id, result(1, 49, "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563"))
			}
		case berClassApplication | berConstructed | 23: // extended: StartTLS
			reply(id, berSeq(berClassApplication|berConstructed|24, berInt(berClassUniversal|10, 0), berStr(berClassUniversal|4, ""), berStr(berClassUniversal|4, "")))
			tc := tls.Server(c, f.tlsCfg)
			if tc.Handshake() != nil {
				return
			}
			c, r = tc, bufio.NewReader(tc)
		case berClassApplication | berConstructed | 3: // search
			if bound == "" {
				reply(id, result(5, 1, "000004DC: LdapErr: DSID-0C090A5C, comment: In order to perform this operation a successful bind must be completed"))
				continue
			}
			base := strings.ToLower(op.children[0].str())
			filter := op.children[6]
			f.mu.Lock()
			f.searches = append(f.searches, base)
			var out [][]byte
			for dn, e := range f.entries {
				if !strings.HasSuffix(dn, base) || !f.match(filter, dn, e) {
					continue
				}
				var attrs [][]byte
				for k, vs := range e {
					var vals [][]byte
					for _, v := range vs {
						vals = append(vals, berStr(berClassUniversal|4, v))
					}
					attrs = append(attrs, berSeq(berClassUniversal|berConstructed|16, berStr(berClassUniversal|4, k), berSeq(berClassUniversal|berConstructed|17, vals...)))
				}
				out = append(out, berSeq(berClassApplication|berConstructed|4, berStr(berClassUniversal|4, f.dns[dn]), berSeq(berClassUniversal|berConstructed|16, attrs...)))
			}
			f.mu.Unlock()
			for _, o := range out {
				reply(id, o)
			}
			reply(id, result(5, 0, ""))
		case berClassApplication | 2: // unbind
			return
		}
	}
}

// match evaluates a BER filter; the caller holds f.mu.
func (f *fakeDir) match(p *berPacket, dn string, e map[string][]string) bool {
	eq := func(attr, val string) bool {
		if strings.EqualFold(attr, "distinguishedName") {
			return strings.EqualFold(f.dns[dn], val)
		}
		for _, v := range e[strings.ToLower(attr)] {
			if strings.EqualFold(v, val) {
				return true
			}
		}
		return false
	}
	switch p.tag {
	case berClassContext | berConstructed: // [0]
		for _, c := range p.children {
			if !f.match(c, dn, e) {
				return false
			}
		}
		return true
	case berClassContext | berConstructed | 1:
		for _, c := range p.children {
			if f.match(c, dn, e) {
				return true
			}
		}
		return false
	case berClassContext | berConstructed | 2:
		return !f.match(p.children[0], dn, e)
	case berClassContext | berConstructed | 3:
		return eq(p.children[0].str(), p.children[1].str())
	case berClassContext | 7:
		return len(e[strings.ToLower(p.str())]) > 0
	case berClassContext | berConstructed | 9: // extensible: member:1.2.840.113556.1.4.1941:=<user DN>
		var rule, attr, val string
		for _, c := range p.children {
			switch c.tag {
			case berClassContext | 1:
				rule = c.str()
			case berClassContext | 2:
				attr = c.str()
			case berClassContext | 3:
				val = c.str()
			}
		}
		if rule != "1.2.840.113556.1.4.1941" {
			return eq(attr, val)
		}
		// transitive membership: does this group contain val, directly or through nested groups?
		seen := map[string]bool{}
		var walk func(g string) bool
		walk = func(g string) bool {
			if seen[g] {
				return false
			}
			seen[g] = true
			for _, m := range f.entries[g][strings.ToLower(attr)] {
				if strings.EqualFold(m, val) || walk(strings.ToLower(m)) {
					return true
				}
			}
			return false
		}
		return walk(dn)
	}
	return false
}

func (f *fakeDir) url(secure bool) string {
	if secure {
		return "ldaps://" + f.secure.Addr().String()
	}
	return "ldap://" + f.plain.Addr().String()
}

// corp builds an Active Directory-like tree.
func (f *fakeDir) corp() {
	base := "DC=corp,DC=test"
	f.add("CN=svc-fim,OU=Service,"+base, map[string][]string{"objectClass": {"user"}, "sAMAccountName": {"svc-fim"}}, "Svc-Pass-2026!")
	user := func(login, name string, uac int) string {
		dn := "CN=" + name + ",OU=Staff," + base
		f.add(dn, map[string][]string{"objectClass": {"top", "person", "user"}, "objectCategory": {"person"}, "sAMAccountName": {login},
			"userPrincipalName": {login + "@corp.test"}, "displayName": {name}, "mail": {login + "@corp.test"},
			"userAccountControl": {strconv.Itoa(uac)}, "objectSid": {string([]byte{1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x51, 4, 0, 0})}}, "Pass-"+login+"-2026!")
		return dn
	}
	alice, bob, carol := user("alice", "Alice Martin", 512), user("bob", "Bob Durand", 514), user("carol", "Carol Petit", 512)
	f.add("CN=SOC Niveau 1,OU=Groups,"+base, map[string][]string{"objectClass": {"group"}, "cn": {"SOC Niveau 1"}, "member": {alice}}, "")
	f.add("CN=FIM-Analystes,OU=Groups,"+base, map[string][]string{"objectClass": {"group"}, "cn": {"FIM-Analystes"}, "member": {"CN=SOC Niveau 1,OU=Groups," + base, bob}}, "")
	f.add("CN=Domain Admins,CN=Users,"+base, map[string][]string{"objectClass": {"group"}, "cn": {"Domain Admins"}, "member": {carol}}, "")
}

func adSettings(f *fakeDir, secure bool) DirectorySettings {
	d := DirectorySettings{Enabled: true, Kind: "ad", URLs: f.url(secure), CAPEM: f.caPEM, ServerName: "dc01.corp.test",
		BindDN: "CN=svc-fim,OU=Service,DC=corp,DC=test", BaseDN: "DC=corp,DC=test", Nested: true,
		RoleMap: "FIM-Analystes=analyst\nCN=Domain Admins,CN=Users,DC=corp,DC=test=admin", EnrichEvents: true}
	if !secure {
		d.StartTLS = true
	}
	return d
}

// ---------------------------------------------------------------- tests

func TestLDAPFilterCompile(t *testing.T) {
	for _, f := range []string{"(uid=alice)", "(&(objectClass=person)(|(uid=a)(mail=a)))", "(!(cn=x))", "(cn=*)", "(cn=ab*cd*ef)",
		"(member:1.2.840.113556.1.4.1941:=CN=Alice\\2c X,DC=corp)", "(uidNumber>=1000)"} {
		if _, err := compileFilter(f); err != nil {
			t.Errorf("%s : %v", f, err)
		}
	}
	for _, f := range []string{"uid=alice", "(uid=alice", "(&)", "(uid=a\\z)"} {
		if _, err := compileFilter(f); err == nil {
			t.Errorf("%s : filtre invalide accepté", f)
		}
	}
	// injection: the login is escaped, never interpreted as filter syntax
	got := fillFilter(adUserFilter, "*)(sAMAccountName=*", "")
	if strings.Contains(got, "=*)") || !strings.Contains(got, `\2a\29\28`) {
		t.Fatalf("échappement : %s", got)
	}
}

func TestDirectoryAuthAD(t *testing.T) {
	f := newFakeDir(t)
	f.corp()
	a := newTestApp(t)
	pw := a.seal("Svc-Pass-2026!")
	for _, secure := range []bool{true, false} { // LDAPS, then ldap:// + StartTLS
		d := adSettings(f, secure)
		d.BindPassword = pw
		id, role, err := a.dirAuthenticateWith(d, "alice", "Pass-alice-2026!")
		if err != nil || role != "analyst" {
			t.Fatalf("alice (TLS %v) : rôle %q, %v", secure, role, err)
		}
		if id.Name != "Alice Martin" || !strings.HasPrefix(id.SID, "S-1-5-21-1-2-3-1105") || len(id.Groups) != 2 {
			t.Fatalf("identité : %+v", id)
		}
	}
	d := adSettings(f, true)
	d.BindPassword = pw
	if _, role, err := a.dirAuthenticateWith(d, `CORP\carol`, "Pass-carol-2026!"); err != nil || role != "admin" {
		t.Fatalf("carol : %q %v", role, err)
	}
	if id, _, _ := a.dirAuthenticateWith(d, "carol", "Pass-carol-2026!"); len(id.Privileged) != 1 {
		t.Fatalf("groupe privilégié non reconnu : %+v", id.Privileged)
	}
	cases := map[string]struct{ login, pw, want string }{
		"mot de passe": {"alice", "faux", "mot de passe incorrect"},
		"désactivé":    {"bob", "Pass-bob-2026!", "compte désactivé dans l'annuaire"},
		"inconnu":      {"mallory", "x", "compte inconnu de l'annuaire"},
		"vide":         {"alice", "", "mot de passe vide"},
		"injection":    {"*", "Pass-alice-2026!", "compte inconnu de l'annuaire"},
	}
	for name, c := range cases {
		if _, _, err := a.dirAuthenticateWith(d, c.login, c.pw); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s : %v, attendu « %s »", name, err, c.want)
		}
	}
	// plain LDAP is refused unless explicitly allowed
	p := d
	p.URLs, p.StartTLS = f.url(false), false
	if _, err := a.dirConnect(p); err == nil || !strings.Contains(err.Error(), "en clair") {
		t.Fatalf("LDAP en clair accepté : %v", err)
	}
	// wrong CA: TLS verification must fail
	bad := d
	bad.CAPEM = ""
	if _, err := a.dirConnect(bad); err == nil {
		t.Fatal("certificat non vérifié")
	}
	// failover: first URL unreachable
	fo := d
	fo.URLs = "ldaps://127.0.0.1:1 " + f.url(true)
	if c, err := a.dirConnect(fo); err != nil {
		t.Fatalf("bascule : %v", err)
	} else {
		c.Close()
	}
}

func TestDirectoryAuthOpenLDAP(t *testing.T) {
	f := newFakeDir(t)
	base := "dc=banque,dc=test"
	f.add("cn=fim-reader,"+base, map[string][]string{"objectClass": {"organizationalRole"}}, "Reader-2026!")
	f.add("uid=dave,ou=people,"+base, map[string][]string{"objectClass": {"inetOrgPerson", "person"}, "uid": {"dave"}, "cn": {"Dave Leroy"}, "mail": {"dave@banque.test"}, "uidNumber": {"10042"}}, "Dave-2026!")
	f.add("cn=fim-auditeurs,ou=groups,"+base, map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"fim-auditeurs"}, "member": {"uid=dave,ou=people," + base}}, "")
	a := newTestApp(t)
	d := DirectorySettings{Enabled: true, Kind: "ldap", URLs: f.url(true), CAPEM: f.caPEM, ServerName: "dc01.corp.test", BindDN: "cn=fim-reader," + base,
		BindPassword: a.seal("Reader-2026!"), BaseDN: base, RoleMap: "fim-auditeurs=auditor"}
	id, role, err := a.dirAuthenticateWith(d, "dave", "Dave-2026!")
	if err != nil || role != "auditor" || id.UIDNumber != "10042" {
		t.Fatalf("dave : %q %v %+v", role, err, id)
	}
}

func TestDirectoryLoginFlow(t *testing.T) {
	f := newFakeDir(t)
	f.corp()
	a := newTestApp(t)
	st := *a.Settings()
	st.Directory = adSettings(f, true)
	st.Directory.BindPassword = a.seal("Svc-Pass-2026!")
	a.publishSettings(&st)
	h := a.Handler()
	login := func(user, pw string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"`+user+`","password":"`+pw+`"}`))
		req.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := login("alice", "Pass-alice-2026!")
	if rec.Code != 200 {
		t.Fatalf("connexion alice : %d %s", rec.Code, rec.Body)
	}
	var u *User
	for _, x := range a.Store.Users {
		if x.Username == "alice" {
			u = x
		}
	}
	if u == nil || u.Role != "analyst" || u.DirectoryDN == "" || u.PassHash != "" || u.MustChange {
		t.Fatalf("compte provisionné : %+v", u)
	}
	if !a.sessions.HasUser(u.ID) {
		t.Fatal("session absente")
	}
	if rec := login("bob", "Pass-bob-2026!"); rec.Code != 401 {
		t.Fatalf("compte désactivé accepté : %d", rec.Code)
	}
	// local account with the same name keeps its own password
	if rec := login("admin", "Test-Password-123!"); rec.Code != 200 {
		t.Fatalf("compte local : %d %s", rec.Code, rec.Body)
	}
	// disabled in the directory afterwards: sessions revoked by revalidation
	f.set("CN=Alice Martin,OU=Staff,DC=corp,DC=test", "userAccountControl", "514")
	a.dirRevalidate()
	if a.sessions.HasUser(u.ID) {
		t.Fatal("session conservée après désactivation dans l'annuaire")
	}
}

func TestIdentityEnrichment(t *testing.T) {
	f := newFakeDir(t)
	f.corp()
	a := newTestApp(t)
	st := *a.Settings()
	st.Directory = adSettings(f, true)
	st.Directory.BindPassword = a.seal("Svc-Pass-2026!")
	st.Directory.DomainNames = "CORP corp.test"
	a.publishSettings(&st)
	h := testHost(a)

	ev := normNative(map[string]any{"path": `C:\inetpub\wwwroot\web.config`, "action": "modified", "source": "rdcw+audit", "time": "1765000000",
		"identity": map[string]any{"account": `CORP\bob`, "id": "S-1-5-21-1-2-3-1106", "kind": "domain", "domain": "corp.test",
			"logon": "network", "remote": "10.9.8.7", "remote_host": "PC-X", "session": "0x3e7a1f", "auth": "NTLM"}})
	if ev == nil || ev.Identity == nil || ev.Identity.Remote != "10.9.8.7" || ev.Identity.Kind != "domain" {
		t.Fatalf("identité non décodée : %+v", ev)
	}
	other := normNative(map[string]any{"path": "/etc/shadow", "action": "modified", "source": "fanotify", "time": "1765000000",
		"identity": map[string]any{"account": "root", "id": "0", "kind": "local", "human": `CORP\carol`, "human_kind": "domain", "elevation": "sudo", "logon": "ssh", "remote": "10.1.1.1"}})
	foreign := normNative(map[string]any{"path": "/etc/hosts", "action": "modified", "source": "fanotify", "time": "1765000000",
		"identity": map[string]any{"account": `PARTNER\eve`, "kind": "domain", "domain": "partner.example"}})
	a.enrichIdentities([]*Event{ev, other, foreign})
	if ev.Directory == nil || !ev.Directory.Disabled || ev.Directory.SID != "S-1-5-21-1-2-3-1106" && ev.Directory.SID == "" {
		t.Fatalf("bob : %+v", ev.Directory)
	}
	if other.Directory == nil || other.Directory.Login != "carol" || len(other.Directory.Privileged) == 0 {
		t.Fatalf("carol (via sudo) : %+v", other.Directory)
	}
	if foreign.Directory != nil {
		t.Fatal("un compte d'un autre domaine ne doit pas être cherché dans cet annuaire")
	}
	a.processEvents(h, []*Event{ev})
	a.FlushDeferred(true)
	var got *Event
	for _, e := range a.Store.Events(nil, 10) {
		if e.Path == ev.Path {
			got = e
		}
	}
	if got == nil {
		t.Fatal("événement absent")
	}
	joined := strings.Join(got.Reasons, " | ")
	for _, want := range []string{"désactivé dans l'annuaire", "session réseau", "10.9.8.7"} {
		if !strings.Contains(joined, want) {
			t.Errorf("raison « %s » absente : %s", want, joined)
		}
	}
	if sevRank(got.Severity) < sevRank("high") {
		t.Errorf("sévérité %s pour un compte désactivé", got.Severity)
	}
}
