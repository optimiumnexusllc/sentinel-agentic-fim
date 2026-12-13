// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native endpoint agent.
//
// A single static binary per platform (Linux amd64/arm64, Windows amd64),
// without any third-party component. It speaks the platform's TLS agent API
// (enrolment, configuration, results, distributed checks, file collection) and
// provides:
//   - real-time file monitoring: inotify + fanotify process attribution on
//     Linux; ReadDirectoryChangesW on Windows, plus registry monitoring;
//   - an integrity state of every monitored file (SHA-256, size, owner,
//     mode), persisted, with a catch-up scan at start-up and periodically, so
//     that changes made while the agent was stopped or while events were lost
//     are still reported;
//   - read-only checks used by baselines, drift control and investigations;
//   - a disk spool when the server is unreachable.

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var Version = "1.9.0"

// Config is the local agent configuration (agent.json).
type Config struct {
	Server       string   `json:"server"`       // host:port of the platform
	CAFile       string   `json:"ca_file"`      // CA pinned for the server
	SecretFile   string   `json:"secret_file"`  // enrolment secret
	DataDir      string   `json:"data_dir"`     // node key, state, spool
	HashMaxMB    int      `json:"hash_max_mb"`  // larger files are not hashed
	ScanMinutes  int      `json:"scan_minutes"` // catch-up scan period (0 = server value)
	ScanMBps     int      `json:"scan_mbps"`    // hashing throughput cap during scans
	ProxyURL     string   `json:"proxy,omitempty"`
	LogFile      string   `json:"log_file,omitempty"`
	KeepSecret   bool     `json:"keep_secret,omitempty"` // keep the enrolment secret after enrolment (default: erased)
	DBHosts      []string `json:"db_hosts,omitempty"`    // remote database hosts this agent may read (default: local only)
	HostIDFile   string   `json:"-"`
	InsecureTest bool     `json:"-"` // tests only: plain HTTP server
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("%s : %v", path, err)
	}
	if c.Server == "" || c.CAFile == "" || c.SecretFile == "" || c.DataDir == "" {
		return nil, errors.New("configuration incomplète (server, ca_file, secret_file, data_dir)")
	}
	return c, nil
}

// Event is a file or registry change detected locally.
type Event struct {
	Time      int64     `json:"time"`
	Path      string    `json:"path"`
	OldPath   string    `json:"old_path,omitempty"`
	Action    string    `json:"action"` // created|modified|deleted|attributes|moved|truncated
	SHA256    string    `json:"sha256,omitempty"`
	PrevSHA   string    `json:"prev_sha256,omitempty"`
	Size      int64     `json:"size"`
	Mode      string    `json:"mode,omitempty"`
	UID       string    `json:"uid,omitempty"`
	GID       string    `json:"gid,omitempty"`
	Process   string    `json:"process,omitempty"`
	PID       int64     `json:"pid,omitempty"`
	PPID      int64     `json:"ppid,omitempty"`
	Parent    string    `json:"parent,omitempty"`
	Cmdline   string    `json:"cmdline,omitempty"`
	User      string    `json:"user,omitempty"`
	AUID      string    `json:"auid,omitempty"`
	ProcSHA   string    `json:"process_sha256,omitempty"` // fingerprint of the writing executable
	Container string    `json:"container,omitempty"`
	Operation string    `json:"operation,omitempty"` // syscall family seen by the kernel
	Source    string    `json:"source"`              // inotify|fanotify|rdcw|scan|start
	Category  string    `json:"category,omitempty"`
	Identity  *Identity `json:"identity,omitempty"` // account and logon session of the author
	Pod       *PodInfo  `json:"pod,omitempty"`      // Kubernetes / container context of the author
	// advanced integrity
	Changes   []string    `json:"changes,omitempty"`    // content, mode, owner, acl, streams, flags, xattrs, label, caps, link, nlink, type, mtime_back
	Meta      *Meta       `json:"meta,omitempty"`       // metadata after the change
	PrevMeta  *Meta       `json:"prev_meta,omitempty"`  // metadata before the change
	Findings  []Finding   `json:"findings,omitempty"`   // security conclusions
	Package   *PkgCheck   `json:"package,omitempty"`    // comparison with the installing package (Linux)
	Signature *SigCheck   `json:"signature,omitempty"`  // Authenticode (Windows executables)
	Ransom    *RansomInfo `json:"ransomware,omitempty"` // consolidated ransomware evidence
	// database objects: definitions before and after (diff in the console)
	Content     string `json:"content,omitempty"`
	PrevContent string `json:"prev_content,omitempty"`
}

// Agent is the running instance.
type Agent struct {
	cfg     *Config
	client  *http.Client
	base    string   // server in use
	bases   []string // all servers (high availability), first preferred
	baseMu  sync.Mutex
	hostID  string
	nodeKey string

	mu         sync.Mutex
	scmLast    time.Time // last configuration assessment
	scmVersion string
	dbLast     map[string]time.Time // last catalog reading per database
	reads      *readGuard           // read-access monitoring
	readsAt    time.Time
	readsVer   int64
	shareAt    time.Time // last scan of the roots on network shares
	dbErrAt    map[string]time.Time
	patterns   *PatternSet
	logs       []string
	registry   []string
	etag       string
	scanEvery  time.Duration

	policy   Policy
	tampered bool

	state *State
	queue []Event
	qmu   sync.Mutex
	deb   *debouncer
	attr  *attribution
	// attrGrace: how long a change may wait for its author when attribution
	// arrives after the change notification (Windows security log, ~1-3 s)
	attrGrace atomic.Int64 // time.Duration
	// ready is closed once the initial scan has completed; metaBusy > 0 while the agent
	// itself rewrites security descriptors (Windows audit entries), whose
	// change notifications must not cost a full re-hash of every file.
	ready    chan struct{}
	metaBusy atomic.Int32
	watcher  watcher
	kick     chan struct{} // configuration changed
	scopeSig string        // monitored perimeter last applied
	passive  bool          // selftest / one-shot scan: no remote commands

	locks      *lockManager // active protection of critical files
	decoys     decoySet     // decoy files (ransomware, intruders)
	ransom     ransomWatch  // ransomware behaviour per program
	protPaused atomic.Int32 // 1 while protections are lifted (maintenance)

	Stats struct {
		sync.Mutex
		Events, Sent, Scans int
		LastSend, LastScan  time.Time
		Watches             int
		WatchErr, AttrMode  string
	}
}

// watcher is implemented per platform.
type watcher interface {
	Start(a *Agent) error
	Update(roots []string) // monitored roots changed
	Close()
}

func New(cfg *Config) (*Agent, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	a := &Agent{cfg: cfg, kick: make(chan struct{}, 1), patterns: &PatternSet{}, scanEvery: time.Hour, policy: defaultPolicy(), ready: make(chan struct{}),
		dbLast: map[string]time.Time{}, dbErrAt: map[string]time.Time{}, reads: newReadGuard()}
	if cfg.HashMaxMB == 0 {
		cfg.HashMaxMB = 256
	}
	if cfg.ScanMBps == 0 {
		cfg.ScanMBps = 40
	}
	// "server" may list several servers (high availability): "fim1:8443,fim2:8443"
	var servers []string
	for _, sv := range strings.Split(cfg.Server, ",") {
		sv = strings.TrimSpace(sv)
		if sv == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(sv); err != nil {
			return nil, fmt.Errorf("server doit être hôte:port[,hôte:port…] : %v", err)
		}
		servers = append(servers, sv)
	}
	if len(servers) == 0 {
		return nil, errors.New("server : aucun serveur")
	}
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, MaxIdleConns: 4, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 15 * time.Second}
	if cfg.ProxyURL != "" {
		pu, err := url.Parse(cfg.ProxyURL)
		if err != nil {
			return nil, err
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	if cfg.InsecureTest {
		for _, sv := range servers {
			a.bases = append(a.bases, "http://"+sv)
		}
	} else {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("autorité du serveur : %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("autorité du serveur illisible")
		}
		// the name checked is the one of each server address
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		for _, sv := range servers {
			a.bases = append(a.bases, "https://"+sv)
		}
	}
	a.base = a.bases[0]
	// servers learnt from a previous signed policy (high availability)
	if b, err := os.ReadFile(filepath.Join(cfg.DataDir, "servers.json")); err == nil {
		var list []string
		if json.Unmarshal(b, &list) == nil {
			for _, sv := range list {
				if _, _, err := net.SplitHostPort(sv); err == nil {
					u := strings.SplitN(a.base, "://", 2)[0] + "://" + sv
					if !containsStr(a.bases, u) {
						a.bases = append(a.bases, u)
					}
				}
			}
		}
	}
	a.client = &http.Client{Transport: tr, Timeout: 60 * time.Second}
	a.hostID = hostIdentifier(cfg.DataDir)
	if b, err := a.readSecret("node_key"); err == nil {
		a.nodeKey = strings.TrimSpace(string(b))
	}
	var terr error
	a.state, terr = LoadState(filepath.Join(cfg.DataDir, "state.json"), a.stateKey())
	if terr != nil {
		a.tampered = true
		log.Printf("ALERTE : %v — l'état est réappris et l'incident est signalé au serveur", terr)
	}
	a.attr = newAttribution()
	a.deb = newDebouncer(1500*time.Millisecond, a.settle)
	a.locks = newLockManager(a)
	a.loadDecoys()
	return a, nil
}

// ---------------------------------------------------------------- protocol

var errNodeInvalid = errors.New("clé d'agent refusée : nouvel enrôlement")

func (a *Agent) post(ctx context.Context, path string, body any, out any) error {
	b, _ := json.Marshal(body)
	resp, err := a.do(ctx, func(base string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, "POST", base+path, bytes.NewReader(b))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", "sentinel-fim-agent/"+Version)
		}
		return req, err
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s : HTTP %d", path, resp.StatusCode)
	}
	var ni struct {
		NodeInvalid bool `json:"node_invalid"`
	}
	if json.Unmarshal(raw, &ni) == nil && ni.NodeInvalid {
		return errNodeInvalid
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (a *Agent) Enroll(ctx context.Context) error {
	sec, err := os.ReadFile(a.cfg.SecretFile)
	if err != nil {
		return fmt.Errorf("secret d'enrôlement : %v", err)
	}
	si := systemInfo()
	body := map[string]any{"enroll_secret": strings.TrimSpace(string(sec)), "host_identifier": a.hostID, "platform_type": platformType(),
		"host_details": map[string]any{
			"system_info":  si,
			"os_version":   osVersion(),
			"osquery_info": map[string]any{"version": "sentinel-" + Version, "agent": "sentinel-native", "build_platform": runtime.GOOS + "/" + runtime.GOARCH},
		}}
	var out struct {
		NodeKey     string `json:"node_key"`
		NodeInvalid bool   `json:"node_invalid"`
		SigningKey  string `json:"sentinel_signing_key"`
	}
	b, _ := json.Marshal(body)
	resp, err := a.do(ctx, func(base string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, "POST", base+"/api/v1/osquery/enroll", bytes.NewReader(b))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, err
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return err
	}
	if out.NodeInvalid || out.NodeKey == "" {
		return errors.New("enrôlement refusé (secret invalide ou révoqué)")
	}
	a.nodeKey = out.NodeKey
	if err := a.writeSecret("node_key", []byte(out.NodeKey)); err != nil {
		return err
	}
	if k, err := base64.StdEncoding.DecodeString(out.SigningKey); err == nil && len(k) == 32 {
		a.writeSecret("server_key", k) // pinned for policy and command signatures
	}
	a.state.setKey(a.stateKey()) // the integrity state is resealed with the new identity
	a.state.Save()
	if !a.cfg.KeepSecret {
		// one-time secret: a stolen copy of the disk cannot enrol a rogue agent
		if err := os.WriteFile(a.cfg.SecretFile, []byte{}, 0o600); err == nil {
			os.Remove(a.cfg.SecretFile)
		}
	}
	return nil
}

// call wraps post with re-enrolment when the node key is rejected.
func (a *Agent) call(ctx context.Context, path string, body map[string]any, out any) error {
	if a.nodeKey == "" {
		if err := a.Enroll(ctx); err != nil {
			return err
		}
	}
	body["node_key"] = a.nodeKey
	err := a.post(ctx, path, body, out)
	if errors.Is(err, errNodeInvalid) {
		log.Printf("clé d'agent refusée : nouvel enrôlement")
		if err := a.Enroll(ctx); err != nil {
			return err
		}
		body["node_key"] = a.nodeKey
		return a.post(ctx, path, body, out)
	}
	return err
}

type serverConfig struct {
	FilePaths    map[string][]string `json:"file_paths"`
	ExcludePaths map[string][]string `json:"exclude_paths"`
	Etag         string              `json:"etag"`
	Sentinel     struct {
		Registry    []string `json:"registry"`
		LogPaths    []string `json:"log_paths"`
		ScanMinutes int      `json:"scan_minutes"`
		Policy      string   `json:"policy"`      // JSON, signed
		PolicySig   string   `json:"policy_sig"`  // Ed25519 (base64)
		SigningKey  string   `json:"signing_key"` // for agents enrolled before key pinning
	} `json:"sentinel"`
}

// FetchConfig applies the monitoring scope pushed by the server.
func (a *Agent) FetchConfig(ctx context.Context) (bool, error) {
	a.mu.Lock()
	et := a.etag
	a.mu.Unlock()
	var sc serverConfig
	if err := a.call(ctx, "/api/v1/osquery/config", map[string]any{"etag": et}, &sc); err != nil {
		return false, err
	}
	if sc.Etag == "ok" {
		return false, nil
	}
	if a.serverKey() == nil {
		if k, err := base64.StdEncoding.DecodeString(sc.Sentinel.SigningKey); err == nil && len(k) == 32 {
			a.writeSecret("server_key", k)
		}
	}
	var pol *Policy
	if sc.Sentinel.Policy != "" {
		p, err := a.verifyPolicy(sc.Sentinel.Policy, sc.Sentinel.PolicySig)
		if err != nil {
			a.tampered = true
			log.Printf("ALERTE : politique rejetée (%v) — politique précédente conservée", err)
		} else {
			pol = p
		}
	}
	win := runtime.GOOS == "windows"
	ps := &PatternSet{}
	cats := make([]string, 0, len(sc.FilePaths))
	for c := range sc.FilePaths {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, c := range cats {
		for _, p := range sc.FilePaths[c] {
			ps.Include = append(ps.Include, NewPattern(p, c, win))
		}
		for _, x := range sc.ExcludePaths[c] {
			ps.Exclude = append(ps.Exclude, NewPattern(x, c, win))
		}
	}
	extra := a.Policy().ExtraExcludes
	if pol != nil {
		extra = pol.ExtraExcludes
	}
	for _, x := range extra {
		ps.Exclude = append(ps.Exclude, NewPattern(x, "", win))
	}
	// only a change of the monitored perimeter triggers a rescan (not a new
	// command or a telemetry setting carried by the same configuration)
	sigB, _ := json.Marshal([]any{sc.FilePaths, sc.ExcludePaths, extra})
	a.mu.Lock()
	scope := string(sigB) != a.scopeSig
	a.scopeSig = string(sigB)
	a.patterns, a.logs, a.registry, a.etag = ps, sc.Sentinel.LogPaths, sc.Sentinel.Registry, sc.Etag
	if m := sc.Sentinel.ScanMinutes; m > 0 && a.cfg.ScanMinutes == 0 {
		a.scanEvery = time.Duration(m) * time.Minute
	} else if a.cfg.ScanMinutes > 0 {
		a.scanEvery = time.Duration(a.cfg.ScanMinutes) * time.Minute
	}
	a.mu.Unlock()
	if pol != nil {
		a.applyPolicy(ctx, pol)
	}
	return scope, nil
}

func (a *Agent) Patterns() *PatternSet {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.patterns
}

// ---------------------------------------------------------------- events

func (a *Agent) emit(e Event) {
	if e.Time == 0 {
		e.Time = time.Now().Unix()
	}
	if a.Paused() && e.Source != "agent" {
		return // maintenance: the integrity state still follows the changes
	}
	a.qmu.Lock()
	a.queue = append(a.queue, e)
	if len(a.queue) > 200000 { // bounded memory: oldest dropped (spool covers outages)
		a.queue = a.queue[len(a.queue)-200000:]
	}
	a.qmu.Unlock()
	a.Stats.Lock()
	a.Stats.Events++
	a.Stats.Unlock()
}

// settle is called by the debouncer once a path is quiet: the final state is
// compared with the known integrity state.
func (a *Agent) settle(p string, hint pendingInfo) {
	cat, ok := a.Patterns().Category(p)
	decoy := a.decoys.has(p)
	if decoy {
		cat, ok = "Fichier leurre", true
	}
	if !ok {
		return
	}
	if g := time.Duration(a.attrGrace.Load()); g > 0 && hint.source == "rdcw" && time.Since(hint.at) < g && a.attr.lookup(p, hint.at) == nil {
		a.deb.touch(p, hint) // author not known yet: settle again shortly
		return
	}
	prev, known := a.state.Get(p)
	if known && a.metaBusy.Load() > 0 {
		// notification caused by the agent's own audit entries: content
		// unchanged when size and modification time are unchanged
		if fi, err := os.Lstat(p); err == nil && fi.Size() == prev.Size && fi.ModTime().UnixNano() == prev.MtimeNs {
			return
		}
	}
	cur, exists := a.statFile(p)
	ev := Event{Path: p, Source: hint.source, Category: cat, OldPath: hint.oldPath}
	if !exists && hint.oldPath == "" && !known {
		return
	}
	if !known && hint.oldPath != "" {
		if old, ok := a.state.Get(hint.oldPath); ok {
			ev.PrevSHA = old.SHA256
		}
	}
	if !a.analyze(&ev, p, prev, known, cur, exists, decoy) {
		return
	}
	pi := a.attr.lookup(p, hint.at)
	if pi == nil && hint.oldPath != "" {
		pi = a.attr.lookup(hint.oldPath, hint.at) // a rename is attributed under its former name
	}
	if pi != nil {
		ev.Process, ev.PID, ev.PPID, ev.Parent, ev.Cmdline, ev.User, ev.AUID = pi.exe, pi.pid, pi.ppid, pi.parent, pi.cmdline, pi.user, pi.auid
		ev.Identity = pi.id
		ev.ProcSHA, ev.Container, ev.Operation, ev.Pod = pi.exeSHA, pi.container, pi.op, pi.pod
		switch ev.Source {
		case "inotify":
			ev.Source = "inotify+fanotify"
		case "rdcw":
			ev.Source = "rdcw+audit"
		}
	}
	a.emit(ev)
	if ev.PID != int64(os.Getpid()) {
		a.ransomObserve(ev)
	}
}

// analyze turns a before/after pair into an event: action, what changed,
// metadata, findings, origin checks and protection. It updates the integrity
// state and returns false when there is nothing to report.
func (a *Agent) analyze(ev *Event, p string, prev FileState, known bool, cur FileState, exists bool, decoy bool) bool {
	if known && prev.Nlink == 0 && prev.CtimeNs == 0 && prev.Link == "" && exists {
		// state recorded by an agent before 1.6: advanced metadata unknown,
		// adopted as the reference without reporting it as a change
		prev.Owner, prev.ACL, prev.Streams, prev.Flags, prev.Xattrs, prev.Label, prev.Caps = cur.Owner, cur.ACL, cur.Streams, cur.Flags, cur.Xattrs, cur.Label, cur.Caps
		prev.Nlink, prev.CtimeNs, prev.BtimeNs, prev.Ent, prev.Magic = cur.Nlink, cur.CtimeNs, cur.BtimeNs, cur.Ent, cur.Magic
	}
	var changes []string
	switch {
	case !exists && !known:
		return false
	case !exists:
		ev.Action, ev.PrevSHA, ev.Size = "deleted", prev.SHA256, prev.Size
	case !known:
		if ev.Action == "" {
			ev.Action = "created"
		}
		if ev.OldPath != "" {
			ev.Action = "moved"
		}
	default:
		changes = diffState(prev, cur)
		switch {
		case has(changes, "content") && cur.Size == 0 && prev.Size > 0:
			ev.Action = "truncated"
		case has(changes, "content") || has(changes, "type"):
			ev.Action = "modified"
		case metaChanged(changes) || has(changes, "mtime_back"):
			ev.Action = "attributes"
		default:
			if cur != prev {
				a.state.Put(p, cur) // times only: the reference follows
			}
			return false
		}
		ev.PrevSHA = prev.SHA256
	}
	ev.Changes = changes
	ev.Findings = a.assessChange(p, prev, known, cur, exists, changes, ev.Action)
	if decoy {
		ev.Findings = append(ev.Findings, Finding{Code: "decoy_touched", Severity: "critical", Detail: "fichier leurre " + map[string]string{"deleted": "supprimé", "moved": "déplacé"}[ev.Action] + map[bool]string{true: "modifié", false: ""}[ev.Action != "deleted" && ev.Action != "moved"] + " : aucun usage légitime, signe de rançongiciel ou d'intrusion"})
	}
	// origin of executables and system files
	contentEvent := ev.Action == "created" || ev.Action == "modified" || ev.Action == "moved" || ev.Action == "truncated"
	if exists && contentEvent && cur.Link == "" && !decoy && a.verifyOrigin() {
		a.checkOrigin(ev, p, cur)
	}
	// protection: lock put back, content restored
	if a.locks.isLocked(p) {
		fs, st, ok := a.locks.onChange(p, cur, exists)
		ev.Findings = append(ev.Findings, fs...)
		cur, exists = st, ok
		if len(fs) == 0 && ev.Action == "attributes" {
			a.state.Put(p, cur)
			return false // the agent's own lock changes
		}
	}
	if known {
		ev.PrevMeta = metaOf(prev)
	}
	if exists {
		ev.SHA256, ev.Size, ev.Mode, ev.UID, ev.GID = cur.SHA256, cur.Size, cur.Mode, cur.UID, cur.GID
		ev.Meta = metaOf(cur)
		a.state.Put(p, cur)
	} else {
		a.state.Delete(p)
	}
	return true
}

// checkOrigin compares a changed file with its package (Linux) or checks its
// Authenticode signature (Windows executables).
func (a *Agent) checkOrigin(ev *Event, p string, cur FileState) {
	downgrade := func(why string) {
		for i, f := range ev.Findings {
			switch f.Code {
			case "setuid", "setgid", "exec_dropped", "caps_added":
				ev.Findings[i].Severity = "low"
				ev.Findings[i].Detail += " — " + why
			}
		}
	}
	if runtime.GOOS == "windows" {
		if cur.Magic != "pe" {
			return
		}
		sig := verifySignatureSHA(p, cur.SHA256)
		ev.Signature = sig
		switch sig.Status {
		case "valid":
			if strings.Contains(strings.ToLower(sig.Signer), "microsoft") {
				downgrade("signé par " + sig.Signer)
			}
		case "invalid":
			ev.Findings = append(ev.Findings, Finding{Code: "signature_invalid", Severity: "critical", Detail: sig.Detail})
		case "untrusted":
			ev.Findings = append(ev.Findings, Finding{Code: "signature_untrusted", Severity: "high", Detail: sig.Detail + nzSuffix(" — signataire : ", sig.Signer)})
		default:
			ev.Findings = append(ev.Findings, Finding{Code: "unsigned_binary", Severity: "high", Detail: "exécutable sans signature Authenticode"})
		}
		return
	}
	pk := verifyPackage(p)
	if pk == nil {
		return
	}
	ev.Package = pk
	switch pk.Status {
	case "ok":
		downgrade("conforme au paquet " + pk.Package)
	case "modified":
		sev := "high"
		if cur.Magic != "" {
			sev = "critical"
		}
		ev.Findings = append(ev.Findings, Finding{Code: "package_mismatch", Severity: sev, Detail: "fichier du paquet " + pk.Package + " modifié : " + pk.Detail})
	case "config-modified":
		ev.Findings = append(ev.Findings, Finding{Code: "config_modified", Severity: "info", Detail: "configuration du paquet " + pk.Package + " modifiée localement"})
	case "unowned":
		if cur.Magic != "" {
			ev.Findings = append(ev.Findings, Finding{Code: "unowned_binary", Severity: "medium", Detail: "exécutable installé hors de tout paquet"})
		}
	}
}

func nzSuffix(prefix, v string) string {
	if v == "" {
		return ""
	}
	return prefix + v
}

// Notify is called by watchers for any change below a monitored root.
func (a *Agent) Notify(p, source, oldPath string) {
	if _, ok := a.Patterns().Category(p); !ok && !a.decoys.has(p) {
		if oldPath == "" {
			return
		}
		if _, ok := a.Patterns().Category(oldPath); !ok {
			return
		}
	}
	a.deb.touch(p, pendingInfo{source: source, oldPath: oldPath, at: time.Now()})
}

// statFile hashes a file and returns its integrity record.
func (a *Agent) statFile(p string) (FileState, bool) {
	fi, err := os.Lstat(p)
	if err != nil || !(fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0) {
		return FileState{}, false
	}
	fs := fileState(p, fi)
	if fi.Mode().IsRegular() && fi.Size() <= int64(a.cfg.HashMaxMB)<<20 {
		fs.SHA256, fs.Ent, fs.Magic = hashContent(p)
	}
	return fs, true
}

// ---------------------------------------------------------------- scans

// Scan walks every monitored path, records the integrity state and, unless
// learning, reports the differences found (offline or missed changes).
func (a *Agent) Scan(ctx context.Context, learning bool, source string) int {
	return a.scanRoots(ctx, learning, source, nil)
}

// scanRoots scans the given roots (all monitored roots when nil); only the
// disappearances below these roots are reported.
func (a *Agent) scanRoots(ctx context.Context, learning bool, source string, only []string) int {
	ps := a.Patterns()
	seen := map[string]bool{}
	n := 0
	limit := int64(a.cfg.ScanMBps) << 20
	t0, bytesRead := time.Now(), int64(0)
	roots := ps.Roots()
	if only != nil {
		roots = only
	}
	inScope := func(p string) bool {
		if only == nil {
			return true
		}
		for _, r := range only {
			if p == r || strings.HasPrefix(p, strings.TrimSuffix(r, string(os.PathSeparator))+string(os.PathSeparator)) {
				return true
			}
		}
		return false
	}
	for _, root := range roots {
		walkMonitored(root, ps, func(p string, fi os.FileInfo) {
			if ctx.Err() != nil {
				return
			}
			seen[p] = true
			cur := fileState(p, fi)
			prev, known := a.state.Get(p)
			// Linux: the change time also moves with extended attributes,
			// capabilities, flags and a content rewritten with its date put
			// back. Windows: it moves with any audit entry change (the agent's
			// own SACLs included), so it is not used there: the DACL, owner
			// and streams are compared directly.
			ctimeSame := prev.CtimeNs == cur.CtimeNs || runtime.GOOS == "windows"
			unchanged := known && prev.Size == cur.Size && prev.MtimeNs == cur.MtimeNs && prev.Mode == cur.Mode && prev.UID == cur.UID && prev.Inode == cur.Inode &&
				ctimeSame && prev.Link == cur.Link && prev.Streams == cur.Streams && prev.ACL == cur.ACL && prev.Owner == cur.Owner
			if unchanged && (prev.SHA256 != "" || cur.Link != "") {
				return
			}
			if fi.Mode().IsRegular() && fi.Size() <= int64(a.cfg.HashMaxMB)<<20 {
				cur.SHA256, cur.Ent, cur.Magic = hashContent(p)
				bytesRead += fi.Size()
				// throughput cap: never saturate the disk of a production server
				if exp := time.Duration(float64(bytesRead) / float64(limit) * float64(time.Second)); exp > time.Since(t0) {
					time.Sleep(exp - time.Since(t0))
				}
			}
			n++
			if learning {
				a.state.Put(p, cur)
				return
			}
			cat, _ := ps.Category(p)
			// a decoy changed while no real-time notification arrived (agent
			// stopped, notification lost) is still reported as a decoy
			decoy := a.decoys.has(p)
			if decoy {
				cat = "Fichier leurre"
			}
			ev := Event{Path: p, Source: source, Category: cat}
			if a.analyze(&ev, p, prev, known, cur, true, decoy) {
				a.emit(ev)
			}
		})
	}
	if ctx.Err() == nil {
		for _, p := range a.state.Paths() {
			if seen[p] || !inScope(p) {
				continue
			}
			if _, ok := ps.Category(p); !ok {
				a.state.Delete(p) // no longer in scope
				continue
			}
			if _, err := os.Lstat(p); err == nil {
				continue // present but not reached (permission): keep
			}
			prev, _ := a.state.Get(p)
			a.state.Delete(p)
			if !learning {
				cat, _ := ps.Category(p)
				ev := Event{Path: p, Action: "deleted", Source: source, Category: cat, PrevSHA: prev.SHA256, Size: prev.Size}
				if a.decoys.has(p) {
					ev.Category = "Fichier leurre"
					ev.Findings = append(ev.Findings, Finding{Code: "decoy_touched", Severity: "critical", Detail: "fichier leurre supprimé : aucun usage légitime, signe de rançongiciel ou d'intrusion"})
				}
				a.emit(ev)
			}
		}
	}
	a.state.Save()
	if only != nil {
		return n
	}
	a.Stats.Lock()
	a.Stats.Scans++
	a.Stats.LastScan = time.Now()
	a.Stats.Unlock()
	return n
}

// walkMonitored visits regular files below root that match the patterns,
// pruning directories that cannot contain a monitored file.
func walkMonitored(root string, ps *PatternSet, fn func(string, os.FileInfo)) {
	fi, err := os.Lstat(root)
	if err != nil {
		return
	}
	if fi.Mode().IsRegular() {
		if _, ok := ps.Category(root); ok {
			fn(root, fi)
		}
		return
	}
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			if fi != nil && fi.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if fi.IsDir() {
			if p != root && !ps.MayContain(p) {
				return filepath.SkipDir
			}
			return nil
		}
		if fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
			if _, ok := ps.Category(p); ok {
				fn(p, fi)
			}
		}
		return nil
	})
}

// ---------------------------------------------------------------- sending

type osqResult struct {
	Name           string           `json:"name"`
	HostIdentifier string           `json:"hostIdentifier"`
	UnixTime       int64            `json:"unixTime"`
	Action         string           `json:"action,omitempty"`
	Columns        map[string]any   `json:"columns,omitempty"`
	Snapshot       []map[string]any `json:"snapshot,omitempty"`
	DiffResults    *diffResults     `json:"diffResults,omitempty"`
}

type diffResults struct {
	Added   []map[string]any `json:"added"`
	Removed []map[string]any `json:"removed"`
}

func (a *Agent) sendResults(ctx context.Context, res []osqResult) error {
	if len(res) == 0 {
		return nil
	}
	data := make([]json.RawMessage, 0, len(res))
	for _, r := range res {
		b, _ := json.Marshal(r)
		data = append(data, b)
	}
	return a.call(ctx, "/api/v1/osquery/log", map[string]any{"log_type": "result", "data": data}, nil)
}

func eventColumns(e Event) map[string]any {
	b, _ := json.Marshal(e)
	var m map[string]any
	json.Unmarshal(b, &m)
	return m
}

// Flush sends queued events; on failure they go to the disk spool.
func (a *Agent) Flush(ctx context.Context) {
	a.qmu.Lock()
	evs := a.queue
	a.queue = nil
	a.qmu.Unlock()
	spooled := a.readSpool()
	all := append(spooled, evs...)
	if len(all) == 0 {
		return
	}
	for i := 0; i < len(all); i += 500 {
		j := min(i+500, len(all))
		var res []osqResult
		for _, e := range all[i:j] {
			res = append(res, osqResult{Name: "saf_native", HostIdentifier: a.hostID, UnixTime: e.Time, Action: "added", Columns: eventColumns(e)})
		}
		if err := a.sendResults(ctx, res); err != nil {
			a.writeSpool(all[i:])
			log.Printf("envoi différé (%d événement(s) en tampon) : %v", len(all)-i, err)
			return
		}
		a.Stats.Lock()
		a.Stats.Sent += j - i
		a.Stats.LastSend = time.Now()
		a.Stats.Unlock()
	}
	if len(spooled) > 0 {
		os.Remove(a.spoolPath())
	}
}

func (a *Agent) spoolPath() string { return filepath.Join(a.cfg.DataDir, "spool.jsonl") }

func (a *Agent) readSpool() []Event {
	b, err := os.ReadFile(a.spoolPath())
	if err != nil {
		return nil
	}
	var out []Event
	for _, l := range bytes.Split(b, []byte("\n")) {
		var e Event
		if json.Unmarshal(l, &e) == nil && e.Path != "" {
			out = append(out, e)
		}
	}
	return out
}

func (a *Agent) writeSpool(evs []Event) {
	if len(evs) > 500000 {
		evs = evs[len(evs)-500000:]
	}
	var buf bytes.Buffer
	for _, e := range evs {
		b, _ := json.Marshal(e)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	writeFileAtomic(a.spoolPath(), buf.Bytes(), 0o600)
}

// ---------------------------------------------------------------- snapshots

func (a *Agent) sendInventory(ctx context.Context) error {
	si, ov := systemInfo(), osVersion()
	row := map[string]any{"hostname": si["hostname"], "cpu_brand": si["cpu_brand"], "physical_memory": si["physical_memory"],
		"hardware_model": si["hardware_model"], "os_name": ov["name"], "os_version": ov["version"]}
	return a.sendResults(ctx, []osqResult{{Name: "saf_inventory", HostIdentifier: a.hostID, UnixTime: time.Now().Unix(), Snapshot: []map[string]any{row}}})
}

// sendLogSnapshot reports size/inode/mode of protected logs (truncation detection).
func (a *Agent) sendLogSnapshot(ctx context.Context) error {
	a.mu.Lock()
	logs := a.logs
	a.mu.Unlock()
	if len(logs) == 0 {
		return nil
	}
	var rows []map[string]any
	win := runtime.GOOS == "windows"
	for _, l := range logs {
		pat := NewPattern(l, "logs", win)
		ps := &PatternSet{Include: []Pattern{pat}}
		walkMonitored(pat.Root(), ps, func(p string, fi os.FileInfo) {
			fs := fileState(p, fi)
			rows = append(rows, map[string]any{"path": p, "size": fmt.Sprint(fs.Size), "inode": fmt.Sprint(fs.Inode), "mode": fs.Mode, "uid": fs.UID, "gid": fs.GID})
		})
		if !strings.Contains(l, "%") {
			if fi, err := os.Lstat(l); err == nil && fi.Mode().IsRegular() && len(rows) == 0 {
				fs := fileState(l, fi)
				rows = append(rows, map[string]any{"path": l, "size": fmt.Sprint(fs.Size), "inode": fmt.Sprint(fs.Inode), "mode": fs.Mode, "uid": fs.UID, "gid": fs.GID})
			}
		}
	}
	if len(rows) == 0 {
		return nil
	}
	return a.sendResults(ctx, []osqResult{{Name: "saf_logs", HostIdentifier: a.hostID, UnixTime: time.Now().Unix(), Snapshot: rows}})
}

// ---------------------------------------------------------------- main loop

// Run blocks until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	for a.nodeKey == "" {
		if err := a.Enroll(ctx); err != nil {
			log.Printf("enrôlement : %v (nouvel essai dans 30 s)", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(30 * time.Second):
			}
			continue
		}
		log.Printf("enrôlé auprès de %s", a.cfg.Server)
	}
	for {
		if _, err := a.FetchConfig(ctx); err == nil {
			break
		} else {
			log.Printf("configuration : %v (nouvel essai dans 20 s)", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(20 * time.Second):
		}
	}
	first := a.state.Len() == 0
	w, err := newWatcher()
	if err == nil {
		err = w.Start(a)
	}
	if err != nil {
		a.Stats.Lock()
		a.Stats.WatchErr = err.Error()
		a.Stats.Unlock()
		log.Printf("surveillance temps réel indisponible (%v) : analyse périodique uniquement", err)
	} else {
		a.watcher = w
		w.Update(a.Patterns().Roots())
	}
	go a.deb.run(ctx)
	go a.registryLoop(ctx)
	// catch-up scan: learning on first run, otherwise reports what changed while stopped
	n := a.Scan(ctx, first, "start")
	close(a.ready)
	a.applyProtections(true)
	log.Printf("état d'intégrité : %d fichier(s) %s", a.state.Len(), map[bool]string{true: "appris", false: fmt.Sprintf("vérifié(s), %d changement(s) pendant l'arrêt", n)}[first])
	a.sendInventory(ctx)
	a.sendLogSnapshot(ctx)
	if a.tampered {
		a.emit(Event{Path: filepath.Join(a.cfg.DataDir, "state.json"), Action: "modified", Source: "agent", Category: "Intégrité de l'agent",
			Operation: "état d'intégrité local ou politique altéré hors de l'agent"})
	}
	a.sendStatus(ctx, "running")
	period := time.Duration(clampI(nzI(a.Policy().StatusSeconds, 60), 15, 3600)) * time.Second
	tStatus := time.NewTicker(period)
	defer tStatus.Stop()

	tFlush := time.NewTicker(5 * time.Second)
	tDist := time.NewTicker(10 * time.Second)
	tCfg := time.NewTicker(60 * time.Second)
	tLogs := time.NewTicker(120 * time.Second)
	tInv := time.NewTicker(time.Hour)
	tSave := time.NewTicker(5 * time.Minute)
	defer func() {
		tFlush.Stop()
		tDist.Stop()
		tCfg.Stop()
		tLogs.Stop()
		tInv.Stop()
		tSave.Stop()
	}()
	lastScan := time.Now()
	for {
		select {
		case <-ctx.Done():
			if a.watcher != nil {
				a.watcher.Close()
			}
			fctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			a.Flush(fctx)
			a.sendStatus(fctx, "stopping") // a stop is reported, never silent
			cancel()
			a.state.Save()
			return nil
		case <-tFlush.C:
			a.Flush(ctx)
		case <-tDist.C:
			if err := a.Distributed(ctx); err != nil {
				log.Printf("vérifications à distance : %v", err)
			}
		case <-tCfg.C:
			changed, err := a.FetchConfig(ctx)
			if err != nil {
				log.Printf("configuration : %v", err)
			} else if changed {
				log.Printf("périmètre de surveillance mis à jour")
				if a.watcher != nil {
					a.watcher.Update(a.Patterns().Roots())
				}
				go func() {
					a.Scan(ctx, false, "scan")
					a.applyProtections(true) // locks and decoys of newly monitored places
				}()
			}
			a.mu.Lock()
			every := a.scanEvery
			a.mu.Unlock()
			if time.Since(lastScan) > every {
				lastScan = time.Now()
				go func() {
					a.Scan(ctx, false, "scan")
					a.applyProtections(true) // decoys and locks put back if needed
				}()
			} else {
				a.applyProtections(false) // start or end of a maintenance window
			}
			a.locks.check()
			go a.maybeAssess(ctx, false)
			if every := time.Duration(clampI(nzI(a.Policy().ShareScanMinutes, 15), 1, 1440)) * time.Minute; time.Since(a.shareAt) >= every {
				a.shareAt = time.Now()
				if roots := networkRoots(a.Patterns().Roots()); len(roots) > 0 && shareRunning.CompareAndSwap(false, true) {
					go func() {
						defer shareRunning.Store(false)
						if n := a.scanRoots(ctx, false, "share", roots); n > 0 {
							a.Flush(ctx)
						}
					}()
				}
			}
			if pv := a.Policy().Version; pv != a.readsVer || time.Since(a.readsAt) > 10*time.Minute {
				a.readsVer, a.readsAt = pv, time.Now()
				go a.applyReadWatch()
			}
			if dbRunning.CompareAndSwap(false, true) {
				go func() { defer dbRunning.Store(false); a.maybeSnapshotDBs(ctx, false) }()
			}
		case <-tLogs.C:
			a.sendLogSnapshot(ctx)
		case <-tInv.C:
			a.sendInventory(ctx)
		case <-tSave.C:
			a.state.Save()
		case <-tStatus.C:
			a.sendStatus(ctx, "running")
			a.writeLocalStatus()
		}
	}
}

// ---------------------------------------------------------------- helpers

func writeFileAtomic(p string, b []byte, mode os.FileMode) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func uuid4() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// hostIdentifier is the hardware UUID, else a persisted random identifier.
func hostIdentifier(dataDir string) string {
	if id := machineID(); id != "" {
		return strings.ToLower(id)
	}
	p := filepath.Join(dataDir, "host_id")
	if b, err := os.ReadFile(p); err == nil && len(b) > 8 {
		return strings.TrimSpace(string(b))
	}
	id := uuid4()
	writeFileAtomic(p, []byte(id), 0o600)
	return id
}

// walkEntries visits root and everything below it; fn returns false to skip
// descending into a directory.
func walkEntries(root string, fn func(string, os.FileInfo) bool) {
	filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			if fi != nil && fi.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !fn(p, fi) && fi.IsDir() {
			return filepath.SkipDir
		}
		return nil
	})
}

func nzI(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

// do sends a request to the server in use and, when it cannot be reached or
// answers that it is a standby (high availability), to the next one. The
// server that answered becomes the one in use.
func (a *Agent) do(ctx context.Context, build func(base string) (*http.Request, error)) (*http.Response, error) {
	a.baseMu.Lock()
	start := 0
	for i, b := range a.bases {
		if b == a.base {
			start = i
		}
	}
	a.baseMu.Unlock()
	var last error
	for k := 0; k < len(a.bases); k++ {
		base := a.bases[(start+k)%len(a.bases)]
		req, err := build(base)
		if err != nil {
			return nil, err
		}
		resp, err := a.client.Do(req)
		if err == nil && resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get("X-SAF-Role") == "standby" {
			resp.Body.Close()
			last = fmt.Errorf("%s : serveur de secours (en attente)", base)
			continue
		}
		if err != nil {
			last = err
			if ctx.Err() != nil {
				return nil, err
			}
			continue
		}
		a.baseMu.Lock()
		if a.base != base {
			log.Printf("serveur %s en service (bascule depuis %s)", base, a.base)
			a.base = base
		}
		a.baseMu.Unlock()
		return resp, nil
	}
	return nil, last
}

// setServers takes the server list of the signed policy (high availability):
// the server in use stays first; the list is kept for the next start.
func (a *Agent) setServers(list []string) {
	scheme := "https://"
	if strings.HasPrefix(a.base, "http://") {
		scheme = "http://"
	}
	a.baseMu.Lock()
	defer a.baseMu.Unlock()
	next := []string{a.base}
	for _, sv := range list {
		if _, _, err := net.SplitHostPort(sv); err != nil {
			continue
		}
		u := scheme + sv
		if u != a.base && !containsStr(next, u) {
			next = append(next, u)
		}
	}
	if strings.Join(next, ",") == strings.Join(a.bases, ",") {
		return
	}
	a.bases = next
	b, _ := json.Marshal(list)
	writeFileAtomic(filepath.Join(a.cfg.DataDir, "servers.json"), b, 0o600)
	log.Printf("serveurs de la plateforme : %s", strings.Join(list, ", "))
}

func containsStr(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}
