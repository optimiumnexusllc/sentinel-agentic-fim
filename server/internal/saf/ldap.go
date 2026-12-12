// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — LDAP v3 client (RFC 4511), standard library only:
// LDAPS, StartTLS, simple bind, search with RFC 4515 filters (including the
// Active Directory matching rule LDAP_MATCHING_RULE_IN_CHAIN for nested
// groups). Only what directory authentication and identity lookups need.

package saf

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- BER

const (
	berClassUniversal   = 0x00
	berClassApplication = 0x40
	berClassContext     = 0x80
	berConstructed      = 0x20
)

type berPacket struct {
	tag      byte // full identifier octet (class | constructed | number)
	value    []byte
	children []*berPacket
}

func berLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for v := n; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func berTLV(tag byte, content []byte) []byte {
	out := append([]byte{tag}, berLen(len(content))...)
	return append(out, content...)
}

func berSeq(tag byte, parts ...[]byte) []byte {
	var c []byte
	for _, p := range parts {
		c = append(c, p...)
	}
	return berTLV(tag, c)
}

func berInt(tag byte, v int64) []byte {
	var b []byte
	for {
		b = append([]byte{byte(v)}, b...)
		v >>= 8
		if (v == 0 && b[0]&0x80 == 0) || (v == -1 && b[0]&0x80 != 0) {
			break
		}
	}
	return berTLV(tag, b)
}

func berStr(tag byte, s string) []byte { return berTLV(tag, []byte(s)) }

func berBool(tag byte, v bool) []byte {
	if v {
		return berTLV(tag, []byte{0xff})
	}
	return berTLV(tag, []byte{0x00})
}

// berRead reads one TLV from r (definite lengths only, as LDAP requires).
func berRead(r *bufio.Reader, max int) (*berPacket, error) {
	tag, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	l, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	n := int(l)
	if l&0x80 != 0 {
		k := int(l & 0x7f)
		if k == 0 || k > 4 {
			return nil, errors.New("ldap: longueur BER non prise en charge")
		}
		n = 0
		for i := 0; i < k; i++ {
			b, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			n = n<<8 | int(b)
		}
	}
	if n > max {
		return nil, fmt.Errorf("ldap: message de %d octets refusé", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return berParse(tag, buf)
}

func berParse(tag byte, content []byte) (*berPacket, error) {
	p := &berPacket{tag: tag, value: content}
	if tag&berConstructed == 0 {
		return p, nil
	}
	for i := 0; i < len(content); {
		if i+2 > len(content) {
			return nil, errors.New("ldap: BER tronqué")
		}
		t, l := content[i], int(content[i+1])
		i += 2
		if l&0x80 != 0 {
			k := l & 0x7f
			if k == 0 || k > 4 || i+k > len(content) {
				return nil, errors.New("ldap: longueur BER invalide")
			}
			l = 0
			for j := 0; j < k; j++ {
				l = l<<8 | int(content[i+j])
			}
			i += k
		}
		if l < 0 || i+l > len(content) {
			return nil, errors.New("ldap: BER tronqué")
		}
		c, err := berParse(t, content[i:i+l])
		if err != nil {
			return nil, err
		}
		p.children = append(p.children, c)
		i += l
	}
	return p, nil
}

func (p *berPacket) int() int64 {
	var v int64
	for i, b := range p.value {
		if i == 0 && b&0x80 != 0 {
			v = -1
		}
		v = v<<8 | int64(b)
	}
	return v
}

func (p *berPacket) str() string { return string(p.value) }

// ---------------------------------------------------------------- filters (RFC 4515)

// ldapEscape escapes a value for use inside a filter (RFC 4515 section 3).
func ldapEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '*', '(', ')', '\\', 0:
			fmt.Fprintf(&b, "\\%02x", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func unescapeFilterValue(s string) ([]byte, error) {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			if i+3 > len(s) {
				return nil, errors.New("échappement incomplet")
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return nil, errors.New("échappement invalide")
			}
			out = append(out, byte(v))
			i += 2
			continue
		}
		out = append(out, s[i])
	}
	return out, nil
}

// compileFilter turns an RFC 4515 string filter into its BER encoding.
func compileFilter(f string) ([]byte, error) {
	f = strings.TrimSpace(f)
	b, rest, err := parseFilter(f)
	if err != nil {
		return nil, fmt.Errorf("filtre LDAP invalide « %s » : %v", f, err)
	}
	if strings.TrimSpace(rest) != "" {
		return nil, fmt.Errorf("filtre LDAP invalide « %s » : texte après la fin", f)
	}
	return b, nil
}

func parseFilter(s string) ([]byte, string, error) {
	if !strings.HasPrefix(s, "(") {
		return nil, "", errors.New("parenthèse ouvrante attendue")
	}
	s = s[1:]
	if s == "" {
		return nil, "", errors.New("filtre vide")
	}
	switch s[0] {
	case '&', '|':
		tag := byte(berClassContext | berConstructed) // [0]
		if s[0] == '|' {
			tag = berClassContext | berConstructed | 1
		}
		s = s[1:]
		var parts [][]byte
		for strings.HasPrefix(s, "(") {
			p, rest, err := parseFilter(s)
			if err != nil {
				return nil, "", err
			}
			parts, s = append(parts, p), rest
		}
		if !strings.HasPrefix(s, ")") || len(parts) == 0 {
			return nil, "", errors.New("liste de filtres mal formée")
		}
		return berSeq(tag, parts...), s[1:], nil
	case '!':
		p, rest, err := parseFilter(s[1:])
		if err != nil {
			return nil, "", err
		}
		if !strings.HasPrefix(rest, ")") {
			return nil, "", errors.New("négation mal formée")
		}
		return berSeq(berClassContext|berConstructed|2, p), rest[1:], nil
	}
	end := strings.IndexByte(s, ')')
	if end < 0 {
		return nil, "", errors.New("parenthèse fermante manquante")
	}
	item, rest := s[:end], s[end+1:]
	var op string
	var i int
	for _, o := range []string{":=", ">=", "<=", "~=", "="} {
		if j := strings.Index(item, o); j > 0 && (i == 0 || j < i) {
			i, op = j, o
		}
	}
	if op == "" {
		return nil, "", errors.New("opérateur absent")
	}
	attr, val := item[:i], item[i+len(op):]
	switch op {
	case ":=": // extensible match: attr[:dn][:rule]:=value
		parts := strings.Split(attr, ":")
		var rule, typ string
		dn := false
		typ = parts[0]
		for _, p := range parts[1:] {
			if strings.EqualFold(p, "dn") {
				dn = true
			} else if p != "" {
				rule = p
			}
		}
		v, err := unescapeFilterValue(val)
		if err != nil {
			return nil, "", err
		}
		var c []byte
		if rule != "" {
			c = append(c, berStr(berClassContext|1, rule)...)
		}
		if typ != "" {
			c = append(c, berStr(berClassContext|2, typ)...)
		}
		c = append(c, berTLV(berClassContext|3, v)...)
		if dn {
			c = append(c, berBool(berClassContext|4, true)...)
		}
		return berTLV(berClassContext|berConstructed|9, c), rest, nil
	case ">=", "<=", "~=":
		v, err := unescapeFilterValue(val)
		if err != nil {
			return nil, "", err
		}
		tag := map[string]byte{">=": 5, "<=": 6, "~=": 8}[op]
		return berSeq(berClassContext|berConstructed|tag, berStr(berClassUniversal|4, attr), berTLV(berClassUniversal|4, v)), rest, nil
	}
	if val == "*" { // present
		return berStr(berClassContext|7, attr), rest, nil
	}
	if strings.Contains(val, "*") { // substrings
		segs := strings.Split(val, "*")
		var subs [][]byte
		for k, seg := range segs {
			if seg == "" {
				continue
			}
			v, err := unescapeFilterValue(seg)
			if err != nil {
				return nil, "", err
			}
			t := byte(1) // any
			if k == 0 {
				t = 0 // initial
			} else if k == len(segs)-1 {
				t = 2 // final
			}
			subs = append(subs, berTLV(berClassContext|t, v))
		}
		return berSeq(berClassContext|berConstructed|4, berStr(berClassUniversal|4, attr), berSeq(berClassUniversal|berConstructed|16, subs...)), rest, nil
	}
	v, err := unescapeFilterValue(val)
	if err != nil {
		return nil, "", err
	}
	return berSeq(berClassContext|berConstructed|3, berStr(berClassUniversal|4, attr), berTLV(berClassUniversal|4, v)), rest, nil
}

// ---------------------------------------------------------------- client

const ldapMaxMessage = 16 << 20

// LDAPError carries the LDAP result code and the server's diagnostic text
// (Active Directory puts the precise reason there: "data 533" = disabled…).
type LDAPError struct {
	Code       int
	Diagnostic string
	Op         string
}

func (e *LDAPError) Error() string {
	msg := ldapResultText[e.Code]
	if msg == "" {
		msg = "code " + strconv.Itoa(e.Code)
	}
	if e.Diagnostic != "" {
		return fmt.Sprintf("ldap %s : %s (%s)", e.Op, msg, e.Diagnostic)
	}
	return fmt.Sprintf("ldap %s : %s", e.Op, msg)
}

var ldapResultText = map[int]string{
	1: "erreur d'opération", 2: "erreur de protocole", 3: "délai dépassé", 4: "trop de résultats",
	7: "méthode d'authentification non prise en charge", 8: "authentification forte exigée (signature ou TLS)",
	10: "référence vers un autre serveur", 13: "confidentialité exigée (TLS)", 32: "objet introuvable", 34: "DN invalide",
	48: "authentification inappropriée", 49: "identifiants invalides", 50: "droits insuffisants", 51: "serveur occupé",
	52: "serveur indisponible", 53: "refus d'exécution",
}

// adBindReason decodes the sub-code Active Directory returns with error 49.
func adBindReason(diag string) string {
	d := strings.ToLower(diag)
	for code, why := range map[string]string{
		"data 525": "compte inexistant", "data 52e": "mot de passe incorrect", "data 530": "connexion interdite à cette heure",
		"data 531": "connexion interdite depuis ce poste", "data 532": "mot de passe expiré", "data 533": "compte désactivé",
		"data 701": "compte expiré", "data 773": "changement de mot de passe exigé", "data 775": "compte verrouillé",
	} {
		if strings.Contains(d, code) {
			return why
		}
	}
	return ""
}

type ldapConn struct {
	conn    net.Conn
	r       *bufio.Reader
	id      int64
	timeout time.Duration
	tls     bool
}

type ldapEntry struct {
	DN    string
	Attrs map[string][]string // keys lower-cased
}

func (e ldapEntry) get(a string) string {
	if v := e.Attrs[strings.ToLower(a)]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (e ldapEntry) all(a string) []string { return e.Attrs[strings.ToLower(a)] }

// ldapDial connects to one directory URL: ldaps://host[:636] or
// ldap://host[:389] (then StartTLS unless plain LDAP is explicitly allowed).
func ldapDial(raw string, startTLS, allowPlain bool, roots *x509.CertPool, serverName string, timeout time.Duration) (*ldapConn, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("URL d'annuaire invalide : %q", raw)
	}
	host := u.Host
	if u.Port() == "" {
		if u.Scheme == "ldaps" {
			host += ":636"
		} else {
			host += ":389"
		}
	}
	tcfg := &tls.Config{RootCAs: roots, ServerName: nz(serverName, u.Hostname()), MinVersion: tls.VersionTLS12}
	d := &net.Dialer{Timeout: timeout}
	var c net.Conn
	switch u.Scheme {
	case "ldaps":
		c, err = tls.DialWithDialer(d, "tcp", host, tcfg)
	case "ldap":
		c, err = d.Dial("tcp", host)
	default:
		return nil, fmt.Errorf("schéma %q non pris en charge (ldap:// ou ldaps://)", u.Scheme)
	}
	if err != nil {
		return nil, err
	}
	l := &ldapConn{conn: c, r: bufio.NewReader(c), timeout: timeout, tls: u.Scheme == "ldaps"}
	if u.Scheme == "ldap" {
		if startTLS {
			if err := l.startTLS(tcfg); err != nil {
				c.Close()
				return nil, err
			}
		} else if !allowPlain {
			c.Close()
			return nil, errors.New("LDAP sans chiffrement refusé : utiliser ldaps:// ou StartTLS (les mots de passe circuleraient en clair)")
		}
	}
	return l, nil
}

func (l *ldapConn) Close() {
	if l.conn != nil {
		l.send(berTLV(berClassApplication|2, nil)) // UnbindRequest
		l.conn.Close()
	}
}

func (l *ldapConn) send(op []byte) (int64, error) {
	l.id++
	msg := berSeq(berClassUniversal|berConstructed|16, berInt(berClassUniversal|2, l.id), op)
	l.conn.SetDeadline(time.Now().Add(l.timeout))
	_, err := l.conn.Write(msg)
	return l.id, err
}

// recv returns the next message for id: its protocol operation packet.
func (l *ldapConn) recv(id int64) (*berPacket, error) {
	for {
		l.conn.SetDeadline(time.Now().Add(l.timeout))
		p, err := berRead(l.r, ldapMaxMessage)
		if err != nil {
			return nil, err
		}
		if len(p.children) < 2 {
			return nil, errors.New("ldap: message mal formé")
		}
		if p.children[0].int() == 0 { // unsolicited notification (notice of disconnection)
			return nil, errors.New("ldap: le serveur a fermé la session")
		}
		if p.children[0].int() != id {
			continue
		}
		return p.children[1], nil
	}
}

func ldapResult(op string, p *berPacket) error {
	if len(p.children) < 3 {
		return errors.New("ldap: résultat mal formé")
	}
	code := int(p.children[0].int())
	if code == 0 {
		return nil
	}
	return &LDAPError{Code: code, Diagnostic: strings.TrimSpace(p.children[2].str()), Op: op}
}

func (l *ldapConn) startTLS(cfg *tls.Config) error {
	req := berSeq(berClassApplication|berConstructed|23, berStr(berClassContext /* [0] */, "1.3.6.1.4.1.1466.20037"))
	id, err := l.send(req)
	if err != nil {
		return err
	}
	p, err := l.recv(id)
	if err != nil {
		return err
	}
	if err := ldapResult("StartTLS", p); err != nil {
		return err
	}
	tc := tls.Client(l.conn, cfg)
	tc.SetDeadline(time.Now().Add(l.timeout))
	if err := tc.Handshake(); err != nil {
		return fmt.Errorf("StartTLS : %w", err)
	}
	l.conn, l.r, l.tls = tc, bufio.NewReader(tc), true
	return nil
}

// Bind performs a simple bind. An empty password is refused: LDAP would
// treat it as an anonymous ("unauthenticated") bind and report success.
func (l *ldapConn) Bind(dn, password string) error {
	if password == "" {
		return &LDAPError{Code: 49, Op: "bind", Diagnostic: "mot de passe vide refusé"}
	}
	req := berSeq(berClassApplication|berConstructed /* [APPLICATION 0] */, berInt(berClassUniversal|2, 3), berStr(berClassUniversal|4, dn), berStr(berClassContext /* [0] */, password))
	id, err := l.send(req)
	if err != nil {
		return err
	}
	p, err := l.recv(id)
	if err != nil {
		return err
	}
	return ldapResult("bind", p)
}

// Search runs a search; scope 0 base, 1 one level, 2 subtree. A size-limit
// result (code 4) returns the entries received.
func (l *ldapConn) Search(base string, scope int, filter string, attrs []string, sizeLimit int) ([]ldapEntry, error) {
	fb, err := compileFilter(filter)
	if err != nil {
		return nil, err
	}
	var al [][]byte
	for _, a := range attrs {
		al = append(al, berStr(berClassUniversal|4, a))
	}
	req := berSeq(berClassApplication|berConstructed|3,
		berStr(berClassUniversal|4, base),
		berInt(berClassUniversal|10, int64(scope)),
		berInt(berClassUniversal|10, 0), // never deref aliases
		berInt(berClassUniversal|2, int64(sizeLimit)),
		berInt(berClassUniversal|2, int64(l.timeout/time.Second)),
		berBool(berClassUniversal|1, false),
		fb,
		berSeq(berClassUniversal|berConstructed|16, al...))
	id, err := l.send(req)
	if err != nil {
		return nil, err
	}
	var out []ldapEntry
	for {
		p, err := l.recv(id)
		if err != nil {
			return out, err
		}
		switch p.tag {
		case berClassApplication | berConstructed | 4: // SearchResultEntry
			if len(p.children) < 2 {
				continue
			}
			e := ldapEntry{DN: p.children[0].str(), Attrs: map[string][]string{}}
			for _, a := range p.children[1].children {
				if len(a.children) < 2 {
					continue
				}
				k := strings.ToLower(a.children[0].str())
				for _, v := range a.children[1].children {
					e.Attrs[k] = append(e.Attrs[k], v.str())
				}
			}
			out = append(out, e)
		case berClassApplication | berConstructed | 19: // SearchResultReference (AD referrals): not followed
		case berClassApplication | berConstructed | 5: // SearchResultDone
			if err := ldapResult("search", p); err != nil {
				var le *LDAPError
				if errors.As(err, &le) && le.Code == 4 {
					return out, nil
				}
				return out, err
			}
			return out, nil
		}
	}
}

// adSIDString converts a binary objectSid to its S-1-… text form.
func adSIDString(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	var auth uint64
	for i := 2; i < 8; i++ {
		auth = auth<<8 | uint64(b[i])
	}
	s := fmt.Sprintf("S-%d-%d", b[0], auth)
	n := int(b[1])
	for i := 0; i < n && 8+4*i+4 <= len(b); i++ {
		o := 8 + 4*i
		s += "-" + strconv.FormatUint(uint64(b[o])|uint64(b[o+1])<<8|uint64(b[o+2])<<16|uint64(b[o+3])<<24, 10)
	}
	return s
}
