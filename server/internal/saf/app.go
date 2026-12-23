// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Config struct {
	DataDir    string
	Listen     string
	PublicHost string // hostname agents use to reach the server
	TLSCert    string
	TLSKey     string
	AdminPass  string
	// AdminPassFile holds a one-time initial password (installer): it must be
	// changed at the first login, unlike AdminPass which is used as is.
	AdminPassFile string
	MaxEvents     int
	Demo          bool
	BrandFile     string
	DevInsecure   bool   // serve plain HTTP (development only)
	AgentsDir     string // agent packages shipped with the server (all-in-one bundle); <data>/dist takes precedence
	AgentServers  string // servers given to agents, "host:port,host:port" (high availability)
	// ClusterToken authorizes the other nodes of the cluster on /api/repl/*
	// (set by the cluster node, never written to disk by the App).
	ClusterToken string
	// ClusterStatus, set by the cluster node, describes the cluster for the console.
	ClusterStatus func() map[string]any `json:"-"`
	// ClusterCommit, set by the cluster node, waits (bounded) until a follower
	// holds the data up to this write: an enrolment is not lost by a failover.
	ClusterCommit func(seq uint64) bool `json:"-"`
}

// distPath finds an agent package: <data>/dist (published by the operator)
// first, then the packages shipped with the server.
func (a *App) distPath(name string) (string, bool) {
	name = filepath.Base(name)
	for _, d := range []string{filepath.Join(a.Cfg.DataDir, "dist"), a.Cfg.AgentsDir} {
		if d == "" {
			continue
		}
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p, true
		}
	}
	return "", false
}

type App struct {
	localToken string // local administration API (see localapi.go)
	Cfg        Config
	Store      *Store
	Brand      Brand

	signKey ed25519.PrivateKey
	signFP  string

	pqKey, pqPub []byte // SLH-DSA-SHA2-128s: post-quantum signature of the seals
	pqFP         string

	alertIdx map[string]*Alert        // last open alert per host and path (guarded by Store.mu)
	carveIdx map[string][]*Carve      // content captures of the last hour, per host (guarded by Store.mu)
	habitsAt time.Time                // last learning of habits
	campIdx  map[string]string        // campaigns: SHA-256 → campaign ID (guarded by Store.mu)
	campCand map[string]campCandidate // content seen on one host only so far

	caPEM   []byte
	caFP    string
	tlsCert tls.Certificate

	auditMu   sync.Mutex
	auditFile *os.File
	auditHead AuditEntry

	hub      *Hub
	sessions *Sessions
	alertSeq int

	deferMu  sync.Mutex
	deferred []deferred

	mux          *http.ServeMux
	started      time.Time
	activeAdmins atomic.Int32
	settings     atomic.Pointer[Settings]

	loc *time.Location

	wl *whiteLabel // white-label module (whitelabel.go)
}

func New(cfg Config) (*App, error) {
	if cfg.MaxEvents <= 0 {
		cfg.MaxEvents = 250000
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	st, err := OpenStore(filepath.Join(cfg.DataDir, "db"), cfg.MaxEvents)
	if err != nil {
		return nil, err
	}
	a := &App{Cfg: cfg, Store: st, hub: NewHub(), sessions: NewSessions(), started: time.Now()}
	a.Brand = LoadBrand(cfg.BrandFile)
	a.initWhiteLabel()
	if err := a.initPQKey(); err != nil {
		return nil, err
	}
	if err := a.initSigningKey(); err != nil {
		return nil, err
	}
	if err := a.initTLS(); err != nil {
		return nil, err
	}
	if err := a.initAudit(); err != nil {
		return nil, err
	}
	a.bootstrap()
	if err := a.initLocalAPI(); err != nil {
		return nil, err
	}
	a.loc = a.location()
	for _, al := range st.Alerts {
		if al.Seq > a.alertSeq {
			a.alertSeq = al.Seq
		}
	}
	return a, nil
}

// Settings returns the current settings (lock-free, immutable snapshot:
// settings are replaced, never mutated after publication).
func (a *App) Settings() *Settings {
	if s := a.settings.Load(); s != nil {
		return s
	}
	return defaultSettings()
}

// publishSettings makes a settings object visible to readers. Caller holds s.mu.
func (a *App) publishSettings(st *Settings) {
	a.Store.SettingsKV["global"] = st
	a.Store.Put("settings", "global", st)
	cp := *st
	a.settings.Store(&cp)
}

func (a *App) location() *time.Location {
	if l, err := time.LoadLocation(a.Settings().Timezone); err == nil {
		return l
	}
	return time.UTC
}

// bootstrap seeds a fresh installation.
func (a *App) bootstrap() {
	s := a.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.SettingsKV["global"] == nil {
		st := defaultSettings()
		st.ITSMToken = randToken(24)
		st.OrgName = a.brand().DefaultOrg
		s.SettingsKV["global"] = st
		s.Put("settings", "global", st)
	}
	if len(s.Profiles) == 0 {
		for _, p := range defaultProfiles() {
			upgradeProfile(p)
			s.Profiles[p.ID] = p
			s.Put("profiles", p.ID, p)
		}
	}
	if len(s.Rules) == 0 {
		for _, r := range append(defaultRules(), v2Rules()...) {
			s.Rules[r.ID] = r
			s.Put("rules", r.ID, r)
		}
	}
	a.migrate()
	a.recountAdmins()
	if st := s.SettingsKV["global"]; st != nil {
		cp := *st
		a.settings.Store(&cp)
	}
	if len(s.Secrets) == 0 {
		for _, g := range []string{"production", "recette"} {
			es := &EnrollSecret{ID: newID("enr"), Name: "Secret " + g, Secret: randToken(24), Group: g, CreatedAt: time.Now().UTC(), CreatedBy: "system"}
			s.Secrets[es.ID] = es
			s.Put("secrets", es.ID, es)
		}
	}
	if len(s.Users) == 0 {
		pw := a.Cfg.AdminPass
		oneTime := false
		if pw == "" && a.Cfg.AdminPassFile != "" {
			if b, err := os.ReadFile(a.Cfg.AdminPassFile); err == nil && len(strings.TrimSpace(string(b))) >= 12 {
				pw, oneTime = strings.TrimSpace(string(b)), true
			} else {
				log.Printf("mot de passe initial illisible ou trop court (%s) : un mot de passe est généré", a.Cfg.AdminPassFile)
			}
		}
		generated := pw == ""
		if generated {
			pw = randToken(12)
		}
		u := &User{ID: newID("usr"), Username: "admin", Name: "Administrateur", Role: "admin",
			PassHash: hashPassword(pw), CreatedAt: time.Now().UTC(), MustChange: generated || oneTime, PasswordChangedAt: time.Now().UTC()}
		s.Users[u.ID] = u
		s.Put("users", u.ID, u)
		if generated {
			log.Printf("════════════════════════════════════════════════════════════")
			log.Printf(" Compte initial : admin / %s", pw)
			log.Printf(" (changement de mot de passe exigé à la première connexion)")
			log.Printf("════════════════════════════════════════════════════════════")
		}
	}
	s.jw.Flush()
}

// migrate upgrades data created by earlier versions. Caller holds s.mu.
func (a *App) migrate() {
	s := a.Store
	st := s.SettingsKV["global"]
	if st == nil || st.SchemaVersion >= schemaVersion {
		return
	}
	if st.SchemaVersion < 2 {
		st.HealthMinutes, st.RequireMFA, st.FourEyes, st.AutoPromote, st.ContentMaxKB = 15, true, true, true, 256
		for _, p := range s.Profiles {
			upgradeProfile(p)
			s.Put("profiles", p.ID, p)
		}
		for _, r := range v2Rules() {
			if s.Rules[r.ID] == nil {
				s.Rules[r.ID] = r
				s.Put("rules", r.ID, r)
			}
		}
		for _, u := range s.Users {
			if u.PasswordChangedAt.IsZero() {
				u.PasswordChangedAt = time.Now().UTC()
				s.Put("users", u.ID, u)
			}
		}
		for _, b := range s.Baselines {
			if b.Version == 0 {
				b.Version = 1
				s.Put("baselines", b.ID, b)
			}
		}
	}
	if st.SchemaVersion < 3 {
		st.AutoBaseline = true
	}
	if st.SchemaVersion < 4 {
		st.LLMHostChecks, st.LLMMaxSteps, st.LLMConcurrency, st.LLMTimeoutSec, st.LLMMinSeverity, st.LLMProvider = true, 8, 2, 120, "high", nz(st.LLMProvider, "openai")
		if st.LLMKey != "" {
			st.LLMKey = a.seal(st.LLMKey)
		}
	}
	if st.SchemaVersion < 5 {
		// 1.6: directory inventories of the built-in profiles
		for _, d := range defaultProfiles() {
			if p := s.Profiles[d.ID]; p != nil && p.Builtin && p.Inventories == nil {
				p.Inventories = d.Inventories
				s.Put("profiles", p.ID, p)
			}
		}
	}
	if st.SchemaVersion < 6 {
		// 1.9: built-in profiles added since (Kubernetes nodes)
		for _, d := range defaultProfiles() {
			if s.Profiles[d.ID] == nil {
				s.Profiles[d.ID] = d
				s.Put("profiles", d.ID, d)
			}
		}
		for _, r := range v2Rules() {
			if s.Rules[r.ID] == nil {
				s.Rules[r.ID] = r
				s.Put("rules", r.ID, r)
			}
		}
	}
	st.SchemaVersion = schemaVersion
	s.Put("settings", "global", st)
	log.Printf("données migrées vers le schéma v%d", schemaVersion)
}

// ---------------------------------------------------------------- signing

func (a *App) initSigningKey() error {
	p := filepath.Join(a.Cfg.DataDir, "keys", "signing-ed25519.pem")
	os.MkdirAll(filepath.Dir(p), 0o700)
	if b, err := os.ReadFile(p); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return errors.New("invalid signing key")
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return err
		}
		a.signKey = k.(ed25519.PrivateKey)
	} else {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		der, _ := x509.MarshalPKCS8PrivateKey(priv)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return err
		}
		a.signKey = priv
	}
	pub := a.signKey.Public().(ed25519.PublicKey)
	h := sha256.Sum256(pub)
	a.signFP = strings.ToUpper(hex.EncodeToString(h[:12]))
	return nil
}

func (a *App) PublicKeyPEM() []byte {
	der, _ := x509.MarshalPKIXPublicKey(a.signKey.Public())
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func (a *App) Sign(msg []byte) []byte { return ed25519.Sign(a.signKey, msg) }

// ---------------------------------------------------------------- TLS

func (a *App) initTLS() error {
	dir := filepath.Join(a.Cfg.DataDir, "tls")
	os.MkdirAll(dir, 0o700)
	if a.Cfg.TLSCert != "" && a.Cfg.TLSKey != "" {
		c, err := tls.LoadX509KeyPair(a.Cfg.TLSCert, a.Cfg.TLSKey)
		if err != nil {
			return err
		}
		a.tlsCert = c
		// Agents must trust the chain: publish the last certificate of the chain.
		b, _ := os.ReadFile(a.Cfg.TLSCert)
		a.caPEM = b
	} else {
		caCert, caKey, err := loadOrCreateCA(dir, a.brand().Name)
		if err != nil {
			return err
		}
		c, err := loadOrCreateServerCert(dir, caCert, caKey, a.Cfg.PublicHost)
		if err != nil {
			return err
		}
		// Present the full chain: clients pinning the CA fingerprint (Windows
		// installer) find it in the chain without trusting it system-wide.
		c.Certificate = append(c.Certificate, caCert.Raw)
		a.tlsCert = c
		a.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw})
	}
	var last []byte
	for rest := a.caPEM; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		last = blk.Bytes // the chain anchor is the last certificate
	}
	if last != nil {
		h := sha256.Sum256(last)
		a.caFP = hex.EncodeToString(h[:])
	}
	return nil
}

func loadOrCreateCA(dir, brand string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cp, kp := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "ca-key.pem")
	if cb, err := os.ReadFile(cp); err == nil {
		kb, err := os.ReadFile(kp)
		if err != nil {
			return nil, nil, err
		}
		cblk, _ := pem.Decode(cb)
		kblk, _ := pem.Decode(kb)
		if cblk == nil || kblk == nil {
			return nil, nil, errors.New("invalid CA files")
		}
		c, err := x509.ParseCertificate(cblk.Bytes)
		if err != nil {
			return nil, nil, err
		}
		k, err := x509.ParseECPrivateKey(kblk.Bytes)
		return c, k, err
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: brand + " Root CA", Organization: []string{brand}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)
	c, _ := x509.ParseCertificate(der)
	return c, key, nil
}

func loadOrCreateServerCert(dir string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, host string) (tls.Certificate, error) {
	cp, kp := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server-key.pem")
	hostsFile := filepath.Join(dir, "server.hosts")
	want := host
	if prev, err := os.ReadFile(hostsFile); err == nil && string(prev) == want {
		if c, err := tls.LoadX509KeyPair(cp, kp); err == nil {
			if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour {
				return c, nil
			}
		}
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	for _, h := range strings.Split(host, ",") {
		h = strings.TrimSpace(h)
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if h != "" && h != "localhost" {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)
	os.WriteFile(hostsFile, []byte(want), 0o600)
	return tls.LoadX509KeyPair(cp, kp)
}

func (a *App) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{a.tlsCert},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		},
	}
}

// ---------------------------------------------------------------- audit trail

func auditHash(e AuditEntry) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	return sha256Hex(b)
}

func (a *App) initAudit() error {
	p := filepath.Join(a.Cfg.DataDir, "audit.jsonl")
	if f, err := os.Open(p); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 8<<20)
		for sc.Scan() {
			var e AuditEntry
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				a.auditHead = e
			}
		}
		f.Close()
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	a.auditFile = f
	if a.auditHead.Seq == 0 {
		a.Audit("system", "", "audit.genesis", a.brand().Name, "Initialisation du journal d'audit chaîné")
	}
	return nil
}

// Audit appends a tamper-evident (hash-chained) entry.
func (a *App) Audit(actor, ip, action, target, detail string) {
	a.auditMu.Lock()
	defer a.auditMu.Unlock()
	e := AuditEntry{Seq: a.auditHead.Seq + 1, TS: time.Now().UTC(), Actor: actor, IP: ip, Action: action,
		Target: target, Detail: detail, PrevHash: a.auditHead.Hash}
	if e.PrevHash == "" {
		e.PrevHash = strings.Repeat("0", 64)
	}
	e.Hash = auditHash(e)
	b, _ := json.Marshal(e)
	a.auditFile.Write(append(b, '\n'))
	a.auditFile.Sync()
	a.auditHead = e
}

type AuditVerify struct {
	OK        bool   `json:"ok"`
	Entries   int64  `json:"entries"`
	Head      string `json:"head"`
	BrokenAt  int64  `json:"broken_at,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Signature string `json:"signature"`
	KeyFP     string `json:"key_fingerprint"`
	CheckedAt string `json:"checked_at"`
}

func (a *App) VerifyAudit() AuditVerify {
	a.auditMu.Lock()
	defer a.auditMu.Unlock()
	res := AuditVerify{OK: true, KeyFP: a.signFP, CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	f, err := os.Open(filepath.Join(a.Cfg.DataDir, "audit.jsonl"))
	if err != nil {
		return AuditVerify{OK: false, Reason: err.Error()}
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	prev := strings.Repeat("0", 64)
	var seq int64
	for sc.Scan() {
		var e AuditEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			res.OK, res.BrokenAt, res.Reason = false, seq+1, "entrée illisible"
			break
		}
		if e.Seq != seq+1 {
			res.OK, res.BrokenAt, res.Reason = false, e.Seq, fmt.Sprintf("séquence rompue (attendu %d)", seq+1)
			break
		}
		if e.PrevHash != prev {
			res.OK, res.BrokenAt, res.Reason = false, e.Seq, "chaînage rompu (prev_hash)"
			break
		}
		if auditHash(e) != e.Hash {
			res.OK, res.BrokenAt, res.Reason = false, e.Seq, "contenu altéré (hash)"
			break
		}
		prev, seq = e.Hash, e.Seq
	}
	res.Entries, res.Head = seq, prev
	res.Signature = hex.EncodeToString(a.Sign([]byte(fmt.Sprintf("%d:%s", seq, prev))))
	return res
}

func (a *App) AuditEntries(limit int, filter string) []AuditEntry {
	a.auditMu.Lock()
	defer a.auditMu.Unlock()
	f, err := os.Open(filepath.Join(a.Cfg.DataDir, "audit.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var all []AuditEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	filter = strings.ToLower(filter)
	for sc.Scan() {
		var e AuditEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			if filter == "" || strings.Contains(strings.ToLower(e.Actor+" "+e.Action+" "+e.Target+" "+e.Detail), filter) {
				all = append(all, e)
			}
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Seq > all[j].Seq })
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all
}

// ---------------------------------------------------------------- housekeeping

func (a *App) Housekeeping(stop <-chan struct{}) {
	flush := time.NewTicker(2 * time.Second)
	hk := time.NewTicker(10 * time.Minute)
	minute := time.NewTicker(time.Minute)
	defer flush.Stop()
	defer hk.Stop()
	defer minute.Stop()
	a.sealSegments()
	for {
		select {
		case <-stop:
			return
		case <-minute.C:
			a.checkHealth()
			go a.scanPaymentPages() // may run a browser: never block housekeeping
			a.scheduleNetDevices()
			a.scheduleGitSources()
			a.scheduleAttestations()
			a.pullCollectors()
			purgeRates()
		case <-flush.C:
			a.FlushDeferred(false)
			a.Store.Flush()
		case <-hk.C:
			n := a.Store.PurgeEventSegments(a.Settings().RetentionDays)
			if n > 0 {
				a.Audit("system", "", "retention.purge", "events", fmt.Sprintf("%d segment(s) supprimé(s)", n))
			}
			a.expireQueries()
			a.Store.mu.Lock()
			a.pruneCampaigns(time.Now().UTC())
			a.Store.mu.Unlock()
			if time.Since(a.habitsAt) > time.Hour {
				a.habitsAt = time.Now()
				if n := a.learnHabits(); n > 0 {
					a.Audit("system", "", "habit.learn", "", fmt.Sprintf("%d nouvelle(s) habitude(s) proposée(s)", n))
				}
			}
			a.flushAutoPromotions()
			a.scheduleDriftChecks()
			if n := a.sealSegments(); n > 0 {
				a.Audit("system", "", "seals.created", "events", fmt.Sprintf("%d segment(s) scellé(s)", n))
			}
			if n, err := a.timestampSeals(); n > 0 || err != nil {
				a.Audit("system", "", "seals.timestamp", "events", fmt.Sprintf("%d sceau(x) horodaté(s)%s", n, map[bool]string{true: " — " + fmt.Sprint(err), false: ""}[err != nil]))
			}
			// archive: sealed segments compressed after a few days
			sealed := a.sealedDays()
			if n := a.Store.CompressSegments(nz0(a.Settings().ArchiveCompressDays, 7), func(d string) bool { return sealed[d] }); n > 0 {
				a.Audit("system", "", "archive.compress", "events", fmt.Sprintf("%d segment(s) compressé(s)", n))
			}
			a.disableInactiveAccounts()
			go a.dirRevalidate() // directory accounts disabled or removed from groups lose their sessions
			go a.autoInventory() // expected content of sensitive directories, daily
		}
	}
}

func (a *App) expireQueries() {
	s := a.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, c := range s.Carves {
		if c.Status == "pending" && time.Since(c.CreatedAt) > time.Hour {
			c.Status = "expired"
			s.Put("carves", id, c)
		}
	}
	for id, q := range s.Queries {
		if (q.Status == "pending" || q.Status == "sent") && time.Since(q.CreatedAt) > 24*time.Hour {
			q.Status, q.Error = "expired", "hôte injoignable pendant 24 h"
			s.Put("queries", id, q)
		}
		// answered queries: investigations kept 30 days, technical ones (content
		// capture, inventory, references, drift) 7 days
		if q.Status != "pending" && q.Status != "sent" && (time.Since(q.CreatedAt) > 30*24*time.Hour || (q.Purpose != "live" && q.Purpose != "investigate" && time.Since(q.CreatedAt) > 7*24*time.Hour)) {
			delete(s.Queries, id)
			s.Del("queries", id)
		}
	}
}
