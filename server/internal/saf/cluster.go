// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — cluster: high availability with automatic failover,
// active / active or active / passive (docs/HAUTE-DISPONIBILITE.md).
//
// A cluster is three voters or more: data nodes (full servers) and, if wanted,
// witnesses (arbitres: a vote, no data). One data node is the leader: it alone
// writes the data, which the other data nodes copy continuously (replication.go).
//
//   - active / passive: followers answer agents and operators « use the leader »
//     (503, X-SAF-Role: standby); agents turn to the leader by themselves;
//   - active / active: every data node serves agents and operators; followers
//     relay each request to the leader over the pinned TLS link, serve the agent
//     packages from their copy, and keep serving through a change of leader.
//
// Election (Raft without a log, the data being copied as files):
//   - a vote per term, kept on disk before it is given (cluster-state.json);
//   - a candidate is elected by a majority of the voters, after a pre-vote, and
//     only if its data is at least as recent as the voter's and as the data
//     known to be held by two nodes (position: term of the leader, writes);
//   - a voter that heard from a leader less than the minimum election timeout
//     ago refuses (leader stickiness), and the leader stops serving when a
//     majority has not acknowledged it for 3/4 of that timeout (lease): two
//     leaders never serve at the same time;
//   - a leader that loses its lease, or meets a later term, leaves the process
//     (exit 75): systemd restarts it as a follower, with nothing in memory.
//
// Every message between nodes is authenticated in both directions by an
// HMAC-SHA-256 of the cluster secret, with a timestamp and a single-use nonce;
// data nodes also pin the authority of the cluster.

package saf

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ExitStepDown is the exit status of a leader that stepped down: the service
// manager starts the process again, as a follower.
const ExitStepDown = 75

const (
	clusterModeAA = "active-active"
	clusterModeAP = "active-passive"
)

// ClusterMember is a node of the cluster.
type ClusterMember struct {
	ID      string `json:"id"`
	URL     string `json:"url"`               // https://host:port
	Witness bool   `json:"witness,omitempty"` // a vote, no data
}

// ClusterConfig is identical on every node (<data>/cluster.json).
type ClusterConfig struct {
	Name        string          `json:"name"`
	Mode        string          `json:"mode"`     // active-active | active-passive
	Failover    string          `json:"failover"` // auto | manual
	CAFP        string          `json:"ca_sha256"`
	Members     []ClusterMember `json:"members"`
	HeartbeatMS int             `json:"heartbeat_ms,omitempty"` // default 500
	ElectionMS  int             `json:"election_ms,omitempty"`  // minimum election timeout, default 3000 (maximum: twice)
	SyncMS      int             `json:"sync_ms,omitempty"`      // copy period of the followers, default 2000
	MaxLagS     int             `json:"max_lag_s,omitempty"`    // a copy older than this does not run for leader on its own, default 60
}

func (c *ClusterConfig) defaults() {
	if c.HeartbeatMS <= 0 {
		c.HeartbeatMS = 500
	}
	if c.ElectionMS <= 0 {
		c.ElectionMS = 3000
	}
	if c.SyncMS <= 0 {
		c.SyncMS = 2000
	}
	if c.MaxLagS <= 0 {
		c.MaxLagS = 60
	}
	if c.Failover == "" {
		c.Failover = "auto"
	}
	if c.Mode == "" {
		c.Mode = clusterModeAP
	}
}

// Validate checks a configuration before a node uses it.
func (c *ClusterConfig) Validate() error {
	c.defaults()
	if c.Mode != clusterModeAA && c.Mode != clusterModeAP {
		return fmt.Errorf("mode %q : active-active ou active-passive", c.Mode)
	}
	if c.Failover != "auto" && c.Failover != "manual" {
		return fmt.Errorf("bascule %q : auto ou manual", c.Failover)
	}
	if len(c.CAFP) != 64 {
		return errors.New("empreinte de l'autorité (ca_sha256) absente ou invalide")
	}
	if len(c.Members) < 3 {
		return errors.New("trois votants au moins (deux serveurs et un arbitre, ou trois serveurs) : à deux, une panne ne laisse pas de majorité ; utiliser alors « ha » (actif / passif à bascule manuelle)")
	}
	ids, data := map[string]bool{}, 0
	for _, m := range c.Members {
		if m.ID == "" || strings.ContainsAny(m.ID, " /\\\t\n") || ids[m.ID] {
			return fmt.Errorf("identifiant de nœud absent, invalide ou en double : %q", m.ID)
		}
		ids[m.ID] = true
		u, err := url.Parse(m.URL)
		plainOK := os.Getenv("SAF_CLUSTER_PLAIN_HTTP") == "1"
		if err != nil || u.Host == "" || (u.Scheme != "https" && !(plainOK && u.Scheme == "http")) {
			return fmt.Errorf("adresse du nœud %s : https://hôte:port attendu (%q)", m.ID, m.URL)
		}
		if !m.Witness {
			data++
		}
	}
	if data < 2 {
		return errors.New("deux serveurs de données au moins")
	}
	if c.HeartbeatMS*3 > c.ElectionMS {
		return errors.New("délai d'élection trop court : au moins trois battements de cœur")
	}
	return nil
}

// Hash identifies the configuration: nodes refuse a peer configured otherwise.
func (c ClusterConfig) Hash() string {
	c.defaults()
	ms := append([]ClusterMember(nil), c.Members...)
	sort.Slice(ms, func(i, j int) bool { return ms[i].ID < ms[j].ID })
	c.Members = ms
	b, _ := json.Marshal(c)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

func (c *ClusterConfig) member(id string) (ClusterMember, bool) {
	for _, m := range c.Members {
		if m.ID == id {
			return m, true
		}
	}
	return ClusterMember{}, false
}

func (c *ClusterConfig) quorum() int { return len(c.Members)/2 + 1 }

// agentServers is the list given to agents: every data node.
func (c *ClusterConfig) agentServers() string {
	var out []string
	for _, m := range c.Members {
		if u, err := url.Parse(m.URL); err == nil && !m.Witness {
			out = append(out, u.Host)
		}
	}
	return strings.Join(out, ",")
}

// LoadClusterConfig reads <data>/cluster.json; nil when the node is not in a cluster.
func LoadClusterConfig(dataDir string) (*ClusterConfig, error) {
	b, err := os.ReadFile(filepath.Join(dataDir, "cluster.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c ClusterConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("cluster.json : %v", err)
	}
	return &c, c.Validate()
}

// ------------------------------------------------------------ position, state

// clusterPos orders copies of the data: term of the leader that wrote them,
// then the number of writes of that leader.
type clusterPos struct {
	Term int64  `json:"term"`
	Seq  uint64 `json:"seq"`
}

func (p clusterPos) less(q clusterPos) bool {
	return p.Term < q.Term || (p.Term == q.Term && p.Seq < q.Seq)
}

func maxPos(p, q clusterPos) clusterPos {
	if p.less(q) {
		return q
	}
	return p
}

type clusterState struct {
	Term      int64      `json:"term"`
	VotedFor  string     `json:"voted_for"`
	Pos       clusterPos `json:"pos"`        // data held here
	LastSync  time.Time  `json:"last_sync"`  // last complete copy from a leader
	LeaderAt  time.Time  `json:"leader_at"`  // last time this node served as leader
	HoldUntil time.Time  `json:"hold_until"` // no candidacy before (after a step-down)
	// Bootstrap marks the node whose own data founds the cluster (cluster init):
	// it may lead before any copy; cleared once it has led.
	Bootstrap bool `json:"bootstrap,omitempty"`
	// Clean: the position was saved at an orderly stop of the leader (exact);
	// otherwise it may miss the last 2 s of writes (crash)
	Clean bool `json:"clean,omitempty"`
}

func readClusterState(dataDir string) (clusterState, error) {
	var st clusterState
	b, err := os.ReadFile(filepath.Join(dataDir, "cluster-state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	return st, json.Unmarshal(b, &st)
}

// writeClusterState makes the vote durable before it is given.
func writeClusterState(dataDir string, st clusterState) error {
	b, _ := json.Marshal(st)
	p := filepath.Join(dataDir, "cluster-state.json")
	f, err := os.OpenFile(p+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if err := os.Rename(p+".tmp", p); err != nil {
		return err
	}
	if d, err := os.Open(dataDir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// ---------------------------------------------------------- authentication

const clusterSkew = 60 * time.Second

// Keys derived from the secret of the cluster (cluster.token):
//   - messages between nodes (votes, heartbeats, relayed addresses): HMAC(secret, "rpc"),
//     the only key a witness holds (cluster.token "rpc:<key>");
//   - copy of the data (/api/repl/*): HMAC(secret, "repl"), data nodes only.
func deriveClusterKey(secret, purpose string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(purpose))
	return hex.EncodeToString(m.Sum(nil))
}

type clusterAuth struct {
	key       []byte
	self      string
	mu        sync.Mutex
	seen      map[string]time.Time
	lastPurge time.Time
}

func newClusterAuth(rpcKey, self string) *clusterAuth {
	return &clusterAuth{key: []byte(rpcKey), self: self, seen: map[string]time.Time{}}
}

func (c *clusterAuth) mac(parts ...string) string {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(m.Sum(nil))
}

func bodySum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func clusterNonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// fresh refuses a timestamp out of the window or a nonce already seen.
func (c *clusterAuth) fresh(ts, nonce string) error {
	ms, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(nonce) != 32 {
		return errors.New("horodatage ou aléa invalide")
	}
	t := time.UnixMilli(ms)
	if d := time.Since(t); d > clusterSkew || d < -clusterSkew {
		return fmt.Errorf("horloge décalée de %v (60 s au plus : NTP)", d.Round(time.Second))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, dup := c.seen[nonce]; dup {
		return errors.New("message rejoué")
	}
	now := time.Now()
	if now.Sub(c.lastPurge) > time.Second { // at most once a second, whatever the traffic
		c.lastPurge = now
		for k, exp := range c.seen {
			if now.After(exp) {
				delete(c.seen, k)
			}
		}
	}
	c.seen[nonce] = now.Add(2 * clusterSkew)
	return nil
}

// signRequest binds the message to its sender and to its recipient.
func (c *clusterAuth) signRequest(req *http.Request, to string, body []byte) string {
	ts, nonce := strconv.FormatInt(time.Now().UnixMilli(), 10), clusterNonce()
	req.Header.Set("X-SAF-Cluster-Node", c.self)
	req.Header.Set("X-SAF-Cluster-To", to)
	req.Header.Set("X-SAF-Cluster-TS", ts)
	req.Header.Set("X-SAF-Cluster-Nonce", nonce)
	req.Header.Set("X-SAF-Cluster-MAC", c.mac("req", req.Method, req.URL.Path, c.self, to, ts, nonce, bodySum(body)))
	return nonce
}

func (c *clusterAuth) verifyRequest(r *http.Request, body []byte) (string, string, error) {
	node, to, ts, nonce := r.Header.Get("X-SAF-Cluster-Node"), r.Header.Get("X-SAF-Cluster-To"), r.Header.Get("X-SAF-Cluster-TS"), r.Header.Get("X-SAF-Cluster-Nonce")
	want := c.mac("req", r.Method, r.URL.Path, node, to, ts, nonce, bodySum(body))
	if subtle.ConstantTimeCompare([]byte(want), []byte(r.Header.Get("X-SAF-Cluster-MAC"))) != 1 {
		return "", "", errors.New("authentification du nœud refusée (secret du cluster)")
	}
	if to != c.self {
		return "", "", errors.New("message destiné à un autre nœud (" + to + ")")
	}
	if err := c.fresh(ts, nonce); err != nil {
		return "", "", err
	}
	return node, nonce, nil
}

// the answer is bound to the request (nonce) and to the node that gives it
func (c *clusterAuth) signResponse(w http.ResponseWriter, nonce string, code int, body []byte) {
	w.Header().Set("X-SAF-Cluster-MAC", c.mac("resp", c.self, nonce, strconv.Itoa(code), bodySum(body)))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(body)
}

func (c *clusterAuth) verifyResponse(resp *http.Response, from, nonce string, body []byte) error {
	want := c.mac("resp", from, nonce, strconv.Itoa(resp.StatusCode), bodySum(body))
	if subtle.ConstantTimeCompare([]byte(want), []byte(resp.Header.Get("X-SAF-Cluster-MAC"))) != 1 {
		return errors.New("réponse non authentifiée (secret du cluster, ou autre nœud que " + from + ")")
	}
	return nil
}

// forwarded requests (active / active): the client's address, signed by the
// follower for the leader
func (c *clusterAuth) signForward(h http.Header, to, ip, method, uri string) {
	ts, nonce := strconv.FormatInt(time.Now().UnixMilli(), 10), clusterNonce()
	h.Set("X-SAF-Fwd-For", ip)
	h.Set("X-SAF-Fwd-Node", c.self)
	h.Set("X-SAF-Fwd-TS", ts)
	h.Set("X-SAF-Fwd-Nonce", nonce)
	h.Set("X-SAF-Fwd-MAC", c.mac("fwd", ip, c.self, to, ts, nonce, method, uri))
}

func (c *clusterAuth) verifyForward(r *http.Request) (string, error) {
	ip, node, ts, nonce := r.Header.Get("X-SAF-Fwd-For"), r.Header.Get("X-SAF-Fwd-Node"), r.Header.Get("X-SAF-Fwd-TS"), r.Header.Get("X-SAF-Fwd-Nonce")
	want := c.mac("fwd", ip, node, c.self, ts, nonce, r.Method, r.URL.RequestURI())
	if net.ParseIP(ip) == nil || subtle.ConstantTimeCompare([]byte(want), []byte(r.Header.Get("X-SAF-Fwd-MAC"))) != 1 {
		return "", errors.New("requête relayée non authentifiée")
	}
	return ip, c.fresh(ts, nonce)
}

func stripClusterHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(k, "X-Saf-Fwd-") || strings.HasPrefix(k, "X-Saf-Cluster-") {
			h.Del(k)
		}
	}
}

// ------------------------------------------------------------------ messages

type voteReq struct {
	Term      int64      `json:"term"`
	Candidate string     `json:"candidate"`
	Pos       clusterPos `json:"pos"`
	PreVote   bool       `json:"prevote"`
	Force     bool       `json:"force,omitempty"` // manual promotion: copy delay and committed data not required
	Config    string     `json:"config"`
}

type voteResp struct {
	Term    int64  `json:"term"`
	Granted bool   `json:"granted"`
	Reason  string `json:"reason,omitempty"`
}

type beatReq struct {
	Term      int64      `json:"term"`
	Leader    string     `json:"leader"`
	URL       string     `json:"url"`
	Committed clusterPos `json:"committed"` // data held by two nodes at least
	Base      clusterPos `json:"base"`      // data the leader started from (its election)
	InSync    []string   `json:"in_sync"`   // followers whose copy is recent (max_lag_s)
	Config    string     `json:"config"`
	Version   string     `json:"version"`
}

type beatResp struct {
	Term     int64      `json:"term"`
	OK       bool       `json:"ok"`
	Reason   string     `json:"reason,omitempty"`
	Pos      clusterPos `json:"pos"`
	LastSync time.Time  `json:"last_sync"`
	SyncErr  string     `json:"sync_error,omitempty"`
	Version  string     `json:"version"`
	Witness  bool       `json:"witness,omitempty"`
}

type peerInfo struct {
	contact  time.Time // last answer
	ackSent  time.Time // send time of the last acknowledged heartbeat (lease)
	pos      clusterPos
	lastSync time.Time
	syncErr  string
	version  string
	err      string
}

// ------------------------------------------------------------------ node

// ClusterNode runs one node: data node or witness.
type ClusterNode struct {
	Cfg     ClusterConfig
	Self    ClusterMember
	DataDir string
	AppCfg  Config // configuration of the server started when this node leads

	// StartLeader starts the server on the replicated data (default: New + Housekeeping).
	StartLeader func(cfg Config) (*App, func(), error)
	// Exit leaves the process (default os.Exit): the service manager restarts it.
	Exit func(code int)

	auth    *clusterAuth
	token   string // secret of the cluster, or "rpc:<key>" on a witness
	rpcKey  string
	replKey string // copy of the data: data nodes only
	clients map[string]*http.Client
	fwd     http.RoundTripper
	cfgHash string
	eMin    time.Duration
	lease   time.Duration

	mu            sync.Mutex
	st            clusterState
	role          string // follower | candidate | leader | witness | stopping
	leader        string
	leaderURL     string
	heard         time.Time // last heartbeat of a leader (or vote given)
	votedCand     string    // candidate this node voted for, and when: no other
	votedAt       time.Time // candidate is helped before the minimum election timeout
	deadline      time.Time // next candidacy
	committed     clusterPos
	peers         map[string]*peerInfo
	since         time.Time   // leader since
	base          clusterPos  // leader: position of its data at its election
	former        *clusterPos // this node led before its restart: what it held then
	formerClean   bool
	inSync        map[string]bool // followers the leader reported as copying (in_sync)
	inSyncAt      time.Time
	persistErr    string
	campaigning   bool
	draining      bool // orderly stop of the leader: only the copy is served
	lastPreVote   string
	lastPreVoteAt time.Time
	persisted     time.Time // leader: last write of its position
	app           *App
	appH          http.Handler
	appStop       func()
	appErr        string
	syncer        *standby
	syncStop      context.CancelFunc
	syncDone      chan struct{}
	certMu        sync.Mutex
	cert          *tls.Certificate
	certAt        time.Time
	rp            *httputil.ReverseProxy
	events        []string
}

// NewClusterNode prepares a node from <data>/cluster.json, cluster-node and cluster.token.
func NewClusterNode(dataDir string, appCfg Config) (*ClusterNode, error) {
	cfg, err := LoadClusterConfig(dataDir)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, errors.New("pas de cluster.json : ce serveur n'est pas membre d'un cluster")
	}
	idb, err := os.ReadFile(filepath.Join(dataDir, "cluster-node"))
	if err != nil {
		return nil, fmt.Errorf("identité du nœud (cluster-node) : %v", err)
	}
	self, ok := cfg.member(strings.TrimSpace(string(idb)))
	if !ok {
		return nil, fmt.Errorf("le nœud %q n'est pas dans cluster.json", strings.TrimSpace(string(idb)))
	}
	tb, err := os.ReadFile(filepath.Join(dataDir, "cluster.token"))
	tok := strings.TrimSpace(string(tb))
	if err != nil || len(tok) < 32 {
		return nil, errors.New("secret du cluster (cluster.token) absent ou trop court")
	}
	st, err := readClusterState(dataDir)
	if err != nil {
		return nil, fmt.Errorf("cluster-state.json : %v", err)
	}
	if strings.HasPrefix(tok, "rpc:") && !self.Witness {
		return nil, errors.New("cluster.token d'arbitre (clé des messages seulement) sur un serveur : utiliser le fichier de jointure des serveurs")
	}
	n := &ClusterNode{Cfg: *cfg, Self: self, DataDir: dataDir, AppCfg: appCfg, st: st, token: tok}
	n.init()
	return n, nil
}

func (n *ClusterNode) init() {
	n.Cfg.defaults()
	if k, ok := strings.CutPrefix(n.token, "rpc:"); ok {
		n.rpcKey = k
	} else {
		n.rpcKey, n.replKey = deriveClusterKey(n.token, "rpc"), deriveClusterKey(n.token, "repl")
	}
	n.auth = newClusterAuth(n.rpcKey, n.Self.ID)
	n.cfgHash = n.Cfg.Hash()
	n.eMin = time.Duration(n.Cfg.ElectionMS) * time.Millisecond
	n.lease = n.eMin * 3 / 4
	n.peers = map[string]*peerInfo{}
	n.clients = map[string]*http.Client{}
	rpcTimeout := time.Duration(n.Cfg.HeartbeatMS) * 2 * time.Millisecond
	data := pinnedClient(n.Cfg.CAFP).Transport
	n.fwd = data
	for _, m := range n.Cfg.Members {
		if m.ID == n.Self.ID {
			continue
		}
		var tr http.RoundTripper = data
		if m.Witness {
			// a witness has its own certificate: every message is authenticated by the HMAC
			tr = &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}}
		}
		n.clients[m.ID] = &http.Client{Transport: tr, Timeout: rpcTimeout}
		n.peers[m.ID] = &peerInfo{}
	}
	if n.Self.Witness {
		n.role = "witness"
	} else {
		n.role = "follower"
	}
	if n.StartLeader == nil {
		n.StartLeader = func(cfg Config) (*App, func(), error) {
			a, err := New(cfg)
			if err != nil {
				return nil, nil, err
			}
			stop := make(chan struct{})
			go a.Housekeeping(stop)
			return a, func() { close(stop); a.Store.Close() }, nil
		}
	}
	if n.Exit == nil {
		n.Exit = os.Exit
	}
	n.resetDeadline(time.Now())
	// a restarted voter does not know whom it heard or voted for: it gives no
	// voice for one election timeout (the lease of a serving leader may rest on it)
	n.votedCand, n.votedAt = "(redémarrage)", time.Now()
	n.rp = &httputil.ReverseProxy{
		Transport:     n.fwd,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			n.mu.Lock()
			lu, lid := n.leaderURL, n.leader
			n.mu.Unlock()
			u, _ := url.Parse(lu)
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host // white label: the brand follows the name asked for
			stripClusterHeaders(pr.Out.Header)
			n.auth.signForward(pr.Out.Header, lid, clientIP(pr.In), pr.Out.Method, pr.In.URL.RequestURI())
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			n.logf("relais vers le meneur : %v", err)
			n.unavailable(w, r, "meneur injoignable")
		},
	}
}

func (n *ClusterNode) logf(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	log.Printf("cluster %s : %s", n.Self.ID, msg)
	n.mu.Lock()
	n.events = append(n.events, time.Now().UTC().Format(time.RFC3339)+" "+msg)
	if len(n.events) > 50 {
		n.events = n.events[len(n.events)-50:]
	}
	n.mu.Unlock()
}

func (n *ClusterNode) resetDeadline(now time.Time) {
	n.deadline = now.Add(n.eMin + time.Duration(mrand.Int64N(int64(n.eMin))))
}

// myPos is the position of the data held here. Caller holds n.mu.
func (n *ClusterNode) myPos() clusterPos {
	if n.role == "leader" && n.app != nil {
		return clusterPos{Term: n.st.Term, Seq: n.app.Store.Seq()}
	}
	return n.st.Pos
}

// votePos is the position compared in elections. A former leader that has not
// copied anything since holds the master copy of its term: what it wrote after
// its last saved position counts too, so no follower of that term outranks it.
// Caller holds n.mu.
func (n *ClusterNode) votePos() clusterPos {
	p := n.myPos()
	if n.role != "leader" && !n.st.LeaderAt.IsZero() && n.st.LeaderAt.After(n.st.LastSync) {
		p.Seq = math.MaxUint64
	}
	return p
}

// eligible: data node holding a recent copy (or that led recently). Caller holds n.mu.
func (n *ClusterNode) eligible(now time.Time, force bool) (bool, string) {
	if n.Self.Witness {
		return false, "arbitre"
	}
	if _, err := os.Stat(filepath.Join(n.DataDir, "tls", "ca.pem")); err != nil {
		return false, "aucune copie des données"
	}
	if now.Before(n.st.HoldUntil) && !force {
		return false, "retrait volontaire en cours"
	}
	// data never copied from the cluster nor written as its leader: only the
	// founding node (cluster init) may lead with them
	if n.st.LastSync.IsZero() && n.st.LeaderAt.IsZero() && !n.st.Bootstrap {
		return false, "données jamais copiées depuis le cluster"
	}
	// a leader heard, or a vote given, recently: no candidacy (it would depose a serving leader)
	if n.leader != "" && n.leader != n.Self.ID && now.Sub(n.heard) < n.eMin {
		return false, "meneur " + n.leader + " actif"
	}
	if n.votedCand != "" && n.votedCand != n.Self.ID && now.Sub(n.votedAt) < n.eMin {
		return false, "voix donnée à " + n.votedCand + " il y a moins d'un délai d'élection"
	}
	return true, ""
}

// persist writes the state; caller holds n.mu (all writes are serialised by it).
func (n *ClusterNode) persist() error {
	err := writeClusterState(n.DataDir, n.st)
	if err != nil {
		n.persistErr = err.Error()
	} else {
		n.persistErr = ""
	}
	return err
}

// ------------------------------------------------------------------ RPC

func (n *ClusterNode) call(ctx context.Context, peer, path string, in, out any) error {
	m, _ := n.Cfg.member(peer)
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(m.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	nonce := n.auth.signRequest(req, peer, body)
	resp, err := n.clients[peer].Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if err := n.auth.verifyResponse(resp, peer, nonce, rb); err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		var e struct{ Error string }
		json.Unmarshal(rb, &e)
		return fmt.Errorf("HTTP %d %s", resp.StatusCode, e.Error)
	}
	return json.Unmarshal(rb, out)
}

func (n *ClusterNode) rpc(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "lecture", 400)
		return
	}
	sender, nonce, err := n.auth.verifyRequest(r, body)
	if err != nil {
		writeJSON(w, 403, map[string]string{"error": err.Error()})
		return
	}
	if _, ok := n.Cfg.member(sender); !ok || sender == n.Self.ID {
		writeJSON(w, 403, map[string]string{"error": "nœud inconnu : " + sender})
		return
	}
	var out any
	code := 200
	switch r.URL.Path {
	case "/api/cluster/rpc/vote":
		var q voteReq
		if json.Unmarshal(body, &q) != nil {
			code, out = 400, map[string]string{"error": "requête invalide"}
			break
		}
		out = n.onVote(q)
	case "/api/cluster/rpc/heartbeat":
		var q beatReq
		if json.Unmarshal(body, &q) != nil {
			code, out = 400, map[string]string{"error": "requête invalide"}
			break
		}
		out = n.onBeat(q)
	case "/api/cluster/rpc/whois":
		n.mu.Lock()
		out = map[string]any{"term": n.st.Term, "role": n.role, "leader": n.leader, "url": n.leaderURL, "config": n.cfgHash}
		n.mu.Unlock()
	default:
		code, out = 404, map[string]string{"error": "inconnu"}
	}
	b, _ := json.Marshal(out)
	n.auth.signResponse(w, nonce, code, b)
}

func (n *ClusterNode) onVote(q voteReq) voteResp {
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	deny := func(why string) voteResp { return voteResp{Term: n.st.Term, Reason: why} }
	if q.Config != n.cfgHash {
		return deny("configuration du cluster différente")
	}
	if q.Term < n.st.Term || (q.PreVote && q.Term <= n.st.Term) {
		return deny("mandat dépassé")
	}
	// leader stickiness: a leader heard recently is still serving
	if n.role == "leader" {
		return deny("je suis le meneur")
	}
	if n.leader != "" && n.leader != q.Candidate && now.Sub(n.heard) < n.eMin {
		return deny("meneur " + n.leader + " actif")
	}
	if n.votedCand != "" && n.votedCand != q.Candidate && now.Sub(n.votedAt) < n.eMin {
		return deny("voix donnée à " + n.votedCand + " il y a moins d'un délai d'élection")
	}
	mine := n.votePos()
	if q.Pos.less(mine) {
		return deny(fmt.Sprintf("données du candidat moins récentes que les miennes (%d/%d < %d/%d)", q.Pos.Term, q.Pos.Seq, mine.Term, mine.Seq))
	}
	if !q.Force {
		if q.Pos.less(n.committed) {
			return deny(fmt.Sprintf("données du candidat moins récentes que celles détenues par deux nœuds (%d/%d < %d/%d)", q.Pos.Term, q.Pos.Seq, n.committed.Term, n.committed.Seq))
		}
		// the last leader said this candidate's copy was late
		if n.inSync != nil && !n.inSync[q.Candidate] && now.Sub(n.inSyncAt) < time.Duration(n.Cfg.MaxLagS)*time.Second*10 {
			return deny("copie du candidat en retard selon le dernier meneur (promotion manuelle : cluster promote --force)")
		}
	}
	if q.PreVote {
		return voteResp{Term: n.st.Term, Granted: true}
	}
	if q.Term > n.st.Term {
		n.st.Term, n.st.VotedFor = q.Term, ""
		if n.role == "candidate" {
			n.role = "follower"
		}
		n.leader = ""
	}
	if n.st.VotedFor != "" && n.st.VotedFor != q.Candidate {
		n.persist()
		return deny("voix déjà donnée à " + n.st.VotedFor)
	}
	n.st.VotedFor = q.Candidate
	if err := n.persist(); err != nil { // durable before it is given
		n.st.VotedFor = ""
		return deny("vote non enregistrable sur disque : " + err.Error())
	}
	n.votedCand, n.votedAt = q.Candidate, now
	n.resetDeadline(now)
	return voteResp{Term: n.st.Term, Granted: true}
}

func (n *ClusterNode) onBeat(q beatReq) beatResp {
	now := time.Now()
	n.mu.Lock()
	resp := beatResp{Term: n.st.Term, Version: Version, Witness: n.Self.Witness}
	if n.syncer != nil {
		n.syncer.mu.Lock()
		resp.SyncErr = n.syncer.lastErr
		n.syncer.mu.Unlock()
	}
	if q.Config != n.cfgHash {
		n.mu.Unlock()
		resp.Reason = "configuration du cluster différente"
		n.logf("battement de %s refusé : configuration différente (%s ≠ %s)", q.Leader, q.Config, n.cfgHash)
		return resp
	}
	if q.Term < n.st.Term {
		n.mu.Unlock()
		resp.Reason = "mandat dépassé"
		return resp
	}
	if n.role == "leader" || n.role == "stopping" {
		// a leader of a later term exists (one leader per term): leave
		n.mu.Unlock()
		n.stepDown(fmt.Sprintf("meneur %s au mandat %d", q.Leader, q.Term), false)
		return resp
	}
	if q.Term > n.st.Term {
		n.st.Term, n.st.VotedFor = q.Term, ""
		n.persist()
	}
	changed := n.leader != q.Leader
	if n.role == "candidate" {
		n.role = "follower"
	}
	n.leader, n.leaderURL, n.heard = q.Leader, q.URL, now
	n.committed = maxPos(n.committed, q.Committed)
	n.inSync, n.inSyncAt = map[string]bool{}, now
	for _, id := range q.InSync {
		n.inSync[id] = true
	}
	former, clean := n.former, n.formerClean
	n.former = nil
	n.resetDeadline(now)
	resp.Term, resp.OK, resp.Pos, resp.LastSync = n.st.Term, true, n.st.Pos, n.st.LastSync
	n.mu.Unlock()
	if changed {
		n.logf("meneur : %s (mandat %d)", q.Leader, q.Term)
	}
	if former != nil {
		n.noteDivergence(*former, q.Base, q.Leader, q.Term, clean)
	}
	return resp
}

// ------------------------------------------------------------------ election

// campaign runs a pre-vote then a vote. It returns whether this node leads.
func (n *ClusterNode) campaign(ctx context.Context, force bool) (bool, string) {
	now := time.Now()
	n.mu.Lock()
	if n.role != "follower" && n.role != "candidate" {
		n.mu.Unlock()
		return false, "rôle " + n.role
	}
	if n.campaigning {
		n.mu.Unlock()
		return false, "élection déjà en cours"
	}
	if ok, why := n.eligible(now, force); !ok {
		n.resetDeadline(now)
		n.mu.Unlock()
		return false, why
	}
	n.campaigning = true
	pos, term := n.votePos(), n.st.Term
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		n.campaigning = false
		n.mu.Unlock()
	}()

	// pre-vote: a node cut off from the others does not raise the term for nothing
	if ok, why := n.ballot(ctx, voteReq{Term: term + 1, Candidate: n.Self.ID, Pos: pos, PreVote: true, Force: force, Config: n.cfgHash}); !ok {
		n.mu.Lock()
		n.resetDeadline(time.Now())
		logIt := why != n.lastPreVote || time.Since(n.lastPreVoteAt) > 30*time.Second
		if logIt {
			n.lastPreVote, n.lastPreVoteAt = why, time.Now()
		}
		n.mu.Unlock()
		if logIt {
			n.logf("candidature écartée au pré-vote : %s", why)
		}
		return false, "pré-vote : " + why
	}
	n.mu.Lock()
	if n.st.Term != term || n.role == "leader" {
		n.mu.Unlock()
		return false, "mandat changé pendant le pré-vote"
	}
	if ok, why := n.eligible(time.Now(), force); !ok { // a leader may have been heard meanwhile
		n.mu.Unlock()
		return false, why
	}
	n.st.Term++
	n.st.VotedFor = n.Self.ID
	if err := n.persist(); err != nil {
		n.st.Term--
		n.st.VotedFor = ""
		n.mu.Unlock()
		return false, "état non enregistrable sur disque : " + err.Error()
	}
	n.role = "candidate"
	n.leader = ""
	term = n.st.Term
	n.mu.Unlock()
	n.logf("candidat au mandat %d (données %d/%d)", term, pos.Term, pos.Seq)

	ok, why := n.ballot(ctx, voteReq{Term: term, Candidate: n.Self.ID, Pos: pos, Force: force, Config: n.cfgHash})
	n.mu.Lock()
	if !ok || n.st.Term != term || n.role != "candidate" {
		if n.role == "candidate" {
			n.role = "follower"
		}
		n.resetDeadline(time.Now())
		n.mu.Unlock()
		if ok {
			why = "mandat changé pendant le vote"
		}
		n.logf("élection du mandat %d perdue : %s", term, why)
		return false, why
	}
	// leader in the same critical section as the count: no vote can be given
	// to another candidate in between
	now = time.Now()
	n.base = pos
	n.role, n.leader, n.leaderURL, n.since = "leader", n.Self.ID, n.Self.URL, now
	n.st.LeaderAt, n.st.Bootstrap = now, false
	n.st.Pos = clusterPos{Term: term} // its data, as of its election
	n.persist()
	n.persisted = now
	n.mu.Unlock()
	go n.becomeLeader(term)
	return true, ""
}

// ballot asks every other voter; true with a majority (this node included).
func (n *ClusterNode) ballot(ctx context.Context, q voteReq) (bool, string) {
	type res struct {
		id   string
		r    voteResp
		err  error
		sent time.Time
	}
	ch := make(chan res, len(n.Cfg.Members))
	for _, m := range n.Cfg.Members {
		if m.ID == n.Self.ID {
			continue
		}
		go func(id string) {
			var r voteResp
			sent := time.Now()
			err := n.call(ctx, id, "/api/cluster/rpc/vote", q, &r)
			ch <- res{id, r, err, sent}
		}(m.ID)
	}
	granted, reasons := 1, []string{}
	for i := 0; i < len(n.Cfg.Members)-1; i++ {
		x := <-ch
		switch {
		case x.err != nil:
			reasons = append(reasons, x.id+" injoignable")
		case x.r.Granted:
			granted++
			if !q.PreVote {
				n.mu.Lock()
				p := n.peers[x.id]
				p.ackSent, p.contact = x.sent, time.Now() // a vote counts for the lease
				n.mu.Unlock()
			}
		default:
			reasons = append(reasons, x.id+" : "+x.r.Reason)
			// a later term (even in a pre-vote): the next candidacy starts from it
			if x.r.Term >= q.Term {
				n.mu.Lock()
				if x.r.Term > n.st.Term {
					n.st.Term, n.st.VotedFor = x.r.Term, ""
					n.role = "follower"
					n.persist()
				}
				n.mu.Unlock()
			}
		}
	}
	if granted >= n.Cfg.quorum() {
		return true, ""
	}
	return false, fmt.Sprintf("%d voix sur %d nécessaires (%s)", granted, n.Cfg.quorum(), strings.Join(reasons, ", "))
}

// becomeLeader starts the server once no copy writes into the data any more.
// The node is already leader (campaign): the heartbeats keep its lease meanwhile.
func (n *ClusterNode) becomeLeader(term int64) {
	n.stopSync()
	// the classic role file: tools, CheckFencing and the console read it
	writeHA(n.DataDir, HAState{Role: "primary", Epoch: int(term)})
	n.logf("élu meneur au mandat %d : démarrage du serveur sur les données répliquées", term)
	go func() {
		cfg := n.AppCfg
		cfg.DataDir = n.DataDir
		cfg.ClusterToken = n.replKey
		if cfg.AgentServers == "" {
			cfg.AgentServers = n.Cfg.agentServers()
		}
		cfg.ClusterStatus = n.Status
		cfg.ClusterCommit = func(seq uint64) bool { return n.WaitCopied(seq, 6*time.Second) }
		// a copy cut during a file leaves a partial last line: removed before opening
		if k, err := repairJSONLTails(n.DataDir); err != nil {
			n.logf("réparation des journaux : %v", err)
		} else if k > 0 {
			n.logf("%d journal(aux) coupé(s) en cours de copie : dernière ligne partielle retirée", k)
		}
		a, stop, err := n.StartLeader(cfg)
		n.mu.Lock()
		if n.role != "leader" {
			n.mu.Unlock()
			if stop != nil {
				stop()
			}
			return
		}
		if err != nil {
			n.appErr = err.Error()
			n.mu.Unlock()
			n.logf("le serveur ne démarre pas : %v", err)
			n.stepDown("démarrage impossible : "+err.Error(), true)
			return
		}
		h := a.Handler()
		n.app, n.appH, n.appStop = a, h, stop
		n.mu.Unlock()
		n.logf("serveur en service (meneur, mandat %d)", term)
	}()
}

// leaseValid: a majority acknowledged this leader recently. Caller holds n.mu.
func (n *ClusterNode) leaseValid(now time.Time) bool {
	if n.role != "leader" {
		return false
	}
	ok := 1 // the votes of the election count as acknowledgements (ballot)
	for _, p := range n.peers {
		if now.Sub(p.ackSent) < n.lease {
			ok++
		}
	}
	return ok >= n.Cfg.quorum()
}

// heartbeat sends a round to every node and keeps the lease.
func (n *ClusterNode) heartbeat(ctx context.Context) {
	n.mu.Lock()
	if n.role != "leader" {
		n.mu.Unlock()
		return
	}
	now := time.Now()
	q := beatReq{Term: n.st.Term, Leader: n.Self.ID, URL: n.Self.URL, Committed: n.committedLocked(), Base: n.base, Config: n.cfgHash, Version: Version}
	q.InSync = []string{n.Self.ID} // the leader holds the data
	for id, p := range n.peers {
		if m, _ := n.Cfg.member(id); !m.Witness && !p.lastSync.IsZero() && now.Sub(p.lastSync) < time.Duration(n.Cfg.MaxLagS)*time.Second {
			q.InSync = append(q.InSync, id)
		}
	}
	// position and time, every 2 s: a restart knows what it holds
	if now.Sub(n.persisted) >= 2*time.Second {
		n.st.LeaderAt, n.st.Pos, n.persisted, n.st.Clean = now, n.myPos(), now, false
		n.persist()
	}
	n.mu.Unlock()
	var wg sync.WaitGroup
	for _, m := range n.Cfg.Members {
		if m.ID == n.Self.ID {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sent := time.Now()
			var r beatResp
			err := n.call(ctx, id, "/api/cluster/rpc/heartbeat", q, &r)
			n.mu.Lock()
			p := n.peers[id]
			switch {
			case err != nil:
				p.err = err.Error()
			case r.Term > q.Term:
				n.mu.Unlock()
				n.stepDown(fmt.Sprintf("%s est au mandat %d", id, r.Term), false)
				return
			case !r.OK:
				p.err, p.contact = r.Reason, time.Now()
			default:
				p.err, p.contact, p.ackSent = "", time.Now(), sent
				p.pos, p.lastSync, p.syncErr, p.version = r.Pos, r.LastSync, r.SyncErr, r.Version
			}
			n.mu.Unlock()
		}(m.ID)
	}
	wg.Wait()
	n.mu.Lock()
	lost := n.role == "leader" && !n.leaseValid(time.Now())
	n.mu.Unlock()
	if lost {
		n.stepDown("majorité perdue (bail expiré)", false)
	}
}

// committedLocked: the most recent data held by a follower too. Caller holds n.mu.
func (n *ClusterNode) committedLocked() clusterPos {
	c := n.committed
	for id, p := range n.peers {
		if m, _ := n.Cfg.member(id); !m.Witness && p.err == "" {
			c = maxPos(c, p.pos)
		}
	}
	n.committed = c
	return c
}

// stepDown stops serving at once, then leaves the process: it comes back as a follower.
func (n *ClusterNode) stepDown(reason string, voluntary bool) {
	if voluntary {
		n.Drain(8 * time.Second)
	}
	n.mu.Lock()
	if n.role == "stopping" {
		n.mu.Unlock()
		return
	}
	wasLeader := n.role == "leader"
	n.role = "stopping"
	if voluntary {
		n.st.HoldUntil = time.Now().Add(3 * n.eMin)
	}
	if wasLeader && n.app != nil {
		n.st.Pos = clusterPos{Term: n.st.Term, Seq: n.app.Store.Seq()}
		n.st.LeaderAt, n.st.Clean = time.Now(), true
	}
	n.persist()
	stop := n.appStop
	n.app, n.appH, n.appStop = nil, nil, nil
	n.mu.Unlock()
	n.logf("retrait : %s", reason)
	if stop != nil {
		stop() // journal written to disk
	}
	n.Exit(ExitStepDown)
}

// ------------------------------------------------------------------ copy

func (n *ClusterNode) startSync(ctx context.Context) {
	if n.Self.Witness {
		return
	}
	c, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	n.mu.Lock()
	n.syncer = &standby{cfg: StandbyConfig{DataDir: n.DataDir}, token: n.replKey, client: pinnedClient(n.Cfg.CAFP), noHA: true}
	n.syncStop, n.syncDone = cancel, done
	n.mu.Unlock()
	// a node joining with data of its own (a server installed alone) would lose
	// them at the first copy: refused, the setup tool sets them aside first
	n.mu.Lock()
	fresh := n.st.LastSync.IsZero() && n.st.LeaderAt.IsZero()
	bootstrap := n.st.Bootstrap
	n.mu.Unlock()
	if fresh && !bootstrap {
		if _, err := os.Stat(filepath.Join(n.DataDir, "db", "snapshot.jsonl")); err == nil {
			msg := "données locales présentes et jamais copiées depuis le cluster : copie refusée pour ne pas les écraser (sentinel-fim-server-setup cluster join les met de côté)"
			n.syncer.mu.Lock()
			n.syncer.lastErr = msg
			n.syncer.mu.Unlock()
			n.logf("%s", msg)
			close(done)
			return
		}
	}
	go func() {
		defer close(done)
		t := time.NewTicker(time.Duration(n.Cfg.SyncMS) * time.Millisecond)
		defer t.Stop()
		for {
			n.mu.Lock()
			lu, leader, s := n.leaderURL, n.leader, n.syncer
			n.mu.Unlock()
			if lu != "" && leader != n.Self.ID {
				s.cfg.Primary = lu
				if err := s.syncOnce(c); err != nil {
					if c.Err() != nil {
						return
					}
					s.mu.Lock()
					s.lastErr = err.Error()
					s.mu.Unlock()
				} else {
					s.mu.Lock()
					pos := s.pos
					s.mu.Unlock()
					n.mu.Lock()
					if n.role == "follower" || n.role == "candidate" {
						n.st.Pos, n.st.LastSync = pos, time.Now()
						n.persist()
					}
					n.mu.Unlock()
					n.certMu.Lock()
					n.cert = nil // a renewed certificate is picked up
					n.certMu.Unlock()
				}
			}
			select {
			case <-c.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// noteDivergence records, on a former leader, whether writes it made were
// not copied before it stopped: they are replaced by the new leader's data.
func (n *ClusterNode) noteDivergence(mine, base clusterPos, leader string, term int64, clean bool) {
	var lost uint64
	switch {
	case base.Term < mine.Term:
		lost = mine.Seq // the new leader started before any copy of this term
	case base.Term == mine.Term && base.Seq < mine.Seq:
		lost = mine.Seq - base.Seq
	}
	when := time.Now().UTC().Format(time.RFC3339)
	var line string
	switch {
	case lost == 0 && clean:
		line = fmt.Sprintf("%s ancien meneur (mandat %d, arrêt ordonné) : toutes ses écritures étaient copiées ; %s (mandat %d) en est parti, rien n'est perdu\n", when, mine.Term, leader, term)
	case lost == 0:
		line = fmt.Sprintf("%s ancien meneur (mandat %d, arrêt brutal) : aucune perte constatée jusqu'à sa dernière position enregistrée ; les écritures de ses 2 dernières secondes au plus peuvent ne pas avoir été copiées (les agents renvoient ce qu'ils n'avaient pas vu acquitté) ; nouveau meneur %s (mandat %d)\n", when, mine.Term, leader, term)
	default:
		line = fmt.Sprintf("%s ancien meneur (mandat %d) : au moins %d écriture(s) non copiée(s) avant l'arrêt, remplacées par les données de %s (mandat %d, parti de %d/%d) ; les agents renvoient ce qu'ils n'avaient pas vu acquitté et l'analyse de rattrapage rétablit l'état des fichiers\n",
			when, mine.Term, lost, leader, term, base.Term, base.Seq)
	}
	if f, err := os.OpenFile(filepath.Join(n.DataDir, "cluster-divergence.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		f.WriteString(line)
		f.Close()
	}
	n.logf("%s", strings.TrimSpace(line[len(when)+1:]))
}

func (n *ClusterNode) stopSync() {
	n.mu.Lock()
	cancel, done := n.syncStop, n.syncDone
	n.syncStop, n.syncDone = nil, nil
	n.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done // no copy writes into the data once the server opens it
	}
}

// discover asks the other data nodes who leads (a node that has never been
// reached by a heartbeat: first start, certificate not copied yet).
func (n *ClusterNode) discover(ctx context.Context) {
	for _, m := range n.Cfg.Members {
		if m.ID == n.Self.ID || m.Witness {
			continue
		}
		var r struct {
			Term   int64  `json:"term"`
			Role   string `json:"role"`
			Leader string `json:"leader"`
			URL    string `json:"url"`
			Config string `json:"config"`
		}
		if err := n.call(ctx, m.ID, "/api/cluster/rpc/whois", map[string]any{}, &r); err != nil || r.Config != n.cfgHash {
			continue
		}
		if r.Role == "leader" {
			n.mu.Lock()
			if n.leaderURL == "" && r.Term >= n.st.Term {
				n.leader, n.leaderURL = m.ID, m.URL
			}
			n.mu.Unlock()
			return
		}
	}
}

// ------------------------------------------------------------------ loop

// Run serves the node until ctx ends.
func (n *ClusterNode) Run(ctx context.Context) error {
	n.writeLocalToken()
	if n.Self.Witness {
		if err := n.loadWitnessCert(); err != nil {
			return err
		}
	} else {
		n.mu.Lock()
		if !n.st.LeaderAt.IsZero() && n.st.LeaderAt.After(n.st.LastSync) {
			p := n.st.Pos
			n.former, n.formerClean = &p, n.st.Clean
		}
		n.mu.Unlock()
		writeHA(n.DataDir, HAState{Role: "standby", Epoch: int(n.st.Term)})
		n.startSync(ctx)
	}
	n.logf("démarrage (%s, bascule %s, %d votants, majorité %d, mandat %d)", n.Cfg.Mode, n.Cfg.Failover, len(n.Cfg.Members), n.Cfg.quorum(), n.st.Term)
	hb := time.Duration(n.Cfg.HeartbeatMS) * time.Millisecond
	t := time.NewTicker(hb)
	defer t.Stop()
	lastDiscover, lastPersistLog := time.Time{}, time.Time{}
	for {
		select {
		case <-ctx.Done():
			n.mu.Lock()
			if n.role == "leader" {
				n.st.Pos = n.myPos() // before the server is let go: its writes count
				n.st.LeaderAt, n.st.Clean = time.Now(), true
				n.persist()
			}
			stop := n.appStop
			n.app, n.appH, n.appStop = nil, nil, nil
			n.mu.Unlock()
			n.stopSync()
			if stop != nil {
				stop()
			}
			return nil
		case <-t.C:
		}
		now := time.Now()
		n.mu.Lock()
		role, due, lu := n.role, now.After(n.deadline), n.leaderURL
		auto := n.Cfg.Failover == "auto"
		n.mu.Unlock()
		switch role {
		case "leader":
			n.heartbeat(ctx)
		case "follower", "candidate":
			if lu == "" && now.Sub(lastDiscover) > n.eMin {
				lastDiscover = now
				n.discover(ctx)
			}
			n.mu.Lock()
			// manual failover forbids a change of leader, not the return of the
			// last one (a short loss of majority would otherwise need an operator)
			incumbent := (!n.st.LeaderAt.IsZero() && n.st.LeaderAt.After(n.st.LastSync) && n.st.Pos.Term == n.st.Term) ||
				(n.st.Bootstrap && n.st.LeaderAt.IsZero()) // the founding node
			silent := ""
			if due && !auto && !incumbent && n.leader != "" && now.Sub(n.heard) > n.eMin {
				silent, n.leader = n.leader, ""
			}
			if due && !auto && !incumbent {
				n.resetDeadline(now)
			}
			perr := n.persistErr
			n.mu.Unlock()
			if silent != "" {
				n.logf("meneur %s silencieux ; bascule manuelle : sentinel-fim-server-setup cluster promote", silent)
			}
			if due && (auto || incumbent) {
				n.campaign(ctx, false)
			}
			if perr != "" && now.Sub(lastPersistLog) > time.Minute {
				lastPersistLog = now
				n.logf("état du nœud non enregistrable : %s (aucune voix n'est donnée tant que le disque refuse)", perr)
			}
		case "witness":
			n.mu.Lock()
			perr := n.persistErr
			n.mu.Unlock()
			if perr != "" && now.Sub(lastPersistLog) > time.Minute {
				lastPersistLog = now
				n.logf("état du nœud non enregistrable : %s", perr)
			}
		}
	}
}

// Promote starts an election now (manual failover, or a switchover after a
// step-down). force accepts a copy the last leader reported late, and data
// behind what two nodes held; the majority is still required, and no voter
// gives its voice to data older than its own.
func (n *ClusterNode) Promote(ctx context.Context, force bool) error {
	if ok, why := n.campaign(ctx, force); !ok {
		return errors.New(why)
	}
	return nil
}

// ------------------------------------------------------------------ TLS

func (n *ClusterNode) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	n.mu.Lock()
	a := n.app
	n.mu.Unlock()
	if a != nil {
		c := a.tlsCert
		return &c, nil
	}
	n.certMu.Lock()
	defer n.certMu.Unlock()
	if n.cert == nil || time.Since(n.certAt) > time.Minute {
		cp, kp := filepath.Join(n.DataDir, "tls", "server.pem"), filepath.Join(n.DataDir, "tls", "server-key.pem")
		if n.AppCfg.TLSCert != "" && !n.Self.Witness {
			cp, kp = n.AppCfg.TLSCert, n.AppCfg.TLSKey
		}
		if n.Self.Witness {
			cp, kp = filepath.Join(n.DataDir, "witness-tls", "cert.pem"), filepath.Join(n.DataDir, "witness-tls", "key.pem")
		}
		c, err := tls.LoadX509KeyPair(cp, kp)
		if err != nil {
			return nil, errors.New("certificat pas encore répliqué")
		}
		if !n.Self.Witness && n.AppCfg.TLSCert == "" {
			// full chain, as the server presents it (clients pin the authority)
			if b, err := os.ReadFile(filepath.Join(n.DataDir, "tls", "ca.pem")); err == nil {
				if blk, _ := pem.Decode(b); blk != nil {
					c.Certificate = append(c.Certificate, blk.Bytes)
				}
			}
		}
		n.cert, n.certAt = &c, time.Now()
	}
	return n.cert, nil
}

// TLSConfig serves the certificate of the cluster (copied) or of the witness.
func (n *ClusterNode) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: n.getCertificate}
}

// loadWitnessCert creates the self-signed certificate of a witness.
func (n *ClusterNode) loadWitnessCert() error {
	dir := filepath.Join(n.DataDir, "witness-tls")
	if _, err := os.Stat(filepath.Join(dir, "cert.pem")); err == nil {
		return nil
	}
	os.MkdirAll(dir, 0o700)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	u, _ := url.Parse(n.Self.URL)
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "SENTINEL arbitre " + n.Self.ID},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if h := u.Hostname(); net.ParseIP(h) != nil {
		tpl.IPAddresses = []net.IP{net.ParseIP(h)}
	} else {
		tpl.DNSNames = []string{h}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// ------------------------------------------------------------------ HTTP

// ServeHTTP routes a request by the role of the node.
func (n *ClusterNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/api/cluster/rpc/") && r.Method == "POST":
		n.rpc(w, r)
		return
	case strings.HasPrefix(p, "/api/local/cluster/"):
		n.local(w, r)
		return
	case p == "/healthz" || p == "/api/ha/status":
		writeJSON(w, 200, n.health())
		return
	}
	if n.Self.Witness {
		writeJSON(w, 404, map[string]string{"error": "arbitre du cluster : aucun service ici"})
		return
	}
	n.mu.Lock()
	role, a, h, lu, heard, draining := n.role, n.app, n.appH, n.leaderURL, n.heard, n.draining
	valid := n.leaseValid(time.Now())
	n.mu.Unlock()
	switch role {
	case "leader":
		if a == nil {
			n.unavailable(w, r, "meneur en cours de démarrage")
			return
		}
		if !valid {
			n.unavailable(w, r, "meneur sans majorité")
			return
		}
		if draining && !strings.HasPrefix(p, "/api/repl/") {
			n.unavailable(w, r, "meneur en retrait (arrêt ordonné)")
			return
		}
		if r.Header.Get("X-SAF-Fwd-For") != "" {
			ip, err := n.auth.verifyForward(r)
			if err != nil || strings.HasPrefix(p, "/api/local/") {
				writeJSON(w, 403, map[string]string{"error": "relais refusé"})
				return
			}
			r.RemoteAddr = net.JoinHostPort(ip, "0")
		}
		stripClusterHeaders(r.Header)
		h.ServeHTTP(w, r)
		return
	case "follower", "candidate":
		if n.Cfg.Mode == clusterModeAA && lu != "" && time.Since(heard) < n.eMin {
			if strings.HasPrefix(p, "/api/local/") {
				writeJSON(w, 409, map[string]string{"error": "API locale : à appeler sur le meneur (" + lu + ")"})
				return
			}
			if strings.HasPrefix(p, "/download/") && r.Method == "GET" {
				// agent packages from the copy: upgrades of a fleet do not all go through the leader
				if f, ok := (&App{Cfg: Config{DataDir: n.DataDir, AgentsDir: n.AppCfg.AgentsDir}}).distPath(strings.TrimPrefix(p, "/download/")); ok {
					http.ServeFile(w, r, f)
					return
				}
			}
			n.rp.ServeHTTP(w, r)
			return
		}
	}
	n.unavailable(w, r, "nœud suiveur")
}

// unavailable sends agents to another server (they turn on 503 + standby).
func (n *ClusterNode) unavailable(w http.ResponseWriter, r *http.Request, why string) {
	n.mu.Lock()
	lu := n.leaderURL
	n.mu.Unlock()
	w.Header().Set("X-SAF-Role", "standby")
	w.Header().Set("Retry-After", "5")
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/install/") || strings.HasPrefix(r.URL.Path, "/download/") {
		writeJSON(w, 503, map[string]string{"error": "cluster : " + why + " ; utilisez le meneur", "leader": lu})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(503)
	link := ""
	if lu != "" {
		link = fmt.Sprintf(`<p>Console : <a style="color:#22d3ee" href="%s">%s</a></p>`, htmlEsc(lu), htmlEsc(lu))
	}
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="fr"><meta charset="utf-8"><title>Nœud du cluster</title><body style="font-family:system-ui;background:#04060c;color:#e6edf9;display:grid;place-items:center;min-height:100vh;margin:0"><div style="max-width:560px;padding:30px"><h1>Nœud %s</h1><p>%s. Ce serveur copie en continu les données du meneur et prend le relais s'il tombe.</p>%s</div></body></html>`, htmlEsc(n.Self.ID), htmlEsc(why), link)
}

func (n *ClusterNode) health() map[string]any {
	n.mu.Lock()
	defer n.mu.Unlock()
	role := "standby" // meaning kept for agents and tools: only the leader is primary
	if n.role == "leader" && n.app != nil {
		role = "primary"
	}
	if n.Self.Witness {
		role = "witness"
	}
	return map[string]any{"status": "ok", "version": Version, "role": role, "epoch": n.st.Term,
		"cluster": n.Cfg.Name, "node": n.Self.ID, "cluster_role": n.role, "mode": n.Cfg.Mode, "leader": n.leader}
}

// Status describes the cluster as seen from this node (console, setup tool).
func (n *ClusterNode) Status() map[string]any {
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	members := []map[string]any{}
	reach := 1
	for _, m := range n.Cfg.Members {
		e := map[string]any{"id": m.ID, "url": m.URL, "witness": m.Witness}
		if m.ID == n.Self.ID {
			e["self"], e["role"], e["ok"] = true, n.role, true
			e["pos"], e["version"] = n.myPos(), Version
		} else if p := n.peers[m.ID]; p != nil {
			if !p.contact.IsZero() {
				e["contact_s"] = now.Sub(p.contact).Seconds()
			}
			ok := p.err == "" && !p.contact.IsZero() && now.Sub(p.contact) < n.eMin
			if n.role != "leader" {
				// a follower hears only the leader: the others are unknown here
				delete(e, "contact_s")
				if m.ID == n.leader {
					ok = now.Sub(n.heard) < n.eMin
				} else {
					e["unknown"] = true
				}
			}
			if ok {
				reach++
			}
			e["ok"], e["error"] = ok, p.err
			if n.role == "leader" && !m.Witness {
				e["pos"], e["sync_error"], e["version"] = p.pos, p.syncErr, p.version
				if !p.lastSync.IsZero() {
					e["lag_s"] = now.Sub(p.lastSync).Seconds()
				}
			}
			if m.ID == n.leader {
				e["role"] = "leader"
			}
		}
		members = append(members, e)
	}
	elig, why := n.eligible(now, false)
	st := map[string]any{"cluster": n.Cfg.Name, "node": n.Self.ID, "role": n.role, "term": n.st.Term, "leader": n.leader,
		"leader_url": n.leaderURL, "mode": n.Cfg.Mode, "failover": n.Cfg.Failover, "config": n.cfgHash, "version": Version,
		"quorum": n.Cfg.quorum(), "voters": len(n.Cfg.Members), "members": members, "pos": n.myPos(), "committed": n.committed,
		"eligible": elig, "eligible_reason": why, "events": append([]string(nil), n.events...)}
	if n.role == "leader" {
		st["reachable"] = reach
		st["lease_ok"] = n.leaseValid(now)
		st["leader_since"] = n.since.UTC()
	} else if !n.heard.IsZero() {
		st["heard_s"] = now.Sub(n.heard).Seconds()
	}
	if !n.st.LastSync.IsZero() && n.role != "leader" {
		st["last_sync"] = n.st.LastSync.UTC()
	}
	if n.syncer != nil && n.role != "leader" {
		n.syncer.mu.Lock()
		st["sync_error"] = n.syncer.lastErr
		n.syncer.mu.Unlock()
	}
	if n.appErr != "" {
		st["server_error"] = n.appErr
	}
	return st
}

// local API of the node: loopback and the local token (sentinel-fim-server-setup cluster …)
func (n *ClusterNode) writeLocalToken() {
	b := make([]byte, 32)
	rand.Read(b)
	p := filepath.Join(n.DataDir, "local-api.token")
	os.WriteFile(p+".tmp", []byte(hex.EncodeToString(b)), 0o600)
	os.Rename(p+".tmp", p)
}

func (n *ClusterNode) local(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(host)
	b, err := os.ReadFile(filepath.Join(n.DataDir, "local-api.token"))
	tok := strings.TrimSpace(string(b))
	if ip == nil || !ip.IsLoopback() || err != nil || len(tok) < 32 || r.Header.Get("X-SAF-Fwd-For") != "" ||
		subtle.ConstantTimeCompare([]byte(tok), []byte(r.Header.Get("X-SAF-Local-Token"))) != 1 {
		writeJSON(w, 403, map[string]string{"error": "API locale : connexion depuis l'hôte du nœud avec le jeton local uniquement"})
		return
	}
	switch {
	case r.URL.Path == "/api/local/cluster/status" && r.Method == "GET":
		if r.URL.Query().Get("format") == "text" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, n.StatusText())
			return
		}
		writeJSON(w, 200, n.Status())
	case r.URL.Path == "/api/local/cluster/promote" && r.Method == "POST":
		if err := n.Promote(r.Context(), r.URL.Query().Get("force") == "1"); err != nil {
			writeJSON(w, 409, map[string]string{"error": "promotion refusée : " + err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"leader": n.Self.ID, "term": n.Status()["term"]})
	case r.URL.Path == "/api/local/cluster/stepdown" && r.Method == "POST":
		n.mu.Lock()
		lead := n.role == "leader"
		n.mu.Unlock()
		if !lead {
			writeJSON(w, 409, map[string]string{"error": "ce nœud n'est pas le meneur"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "retrait : un autre nœud est élu ; ce nœud redémarre en suiveur"})
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		go n.stepDown("retrait demandé par l'exploitation", true)
	default:
		writeJSON(w, 404, map[string]string{"error": "cluster : status, promote ou stepdown"})
	}
}

// repairJSONLTails cuts a partial last line off the append-only journals
// (*.jsonl): the copy of a file may have stopped in the middle of a line.
func repairJSONLTails(dir string) (int, error) {
	fixed := 0
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || !fi.Mode().IsRegular() || !strings.HasSuffix(p, ".jsonl") || fi.Size() == 0 {
			return nil
		}
		f, err := os.OpenFile(p, os.O_RDWR, 0)
		if err != nil {
			return nil
		}
		defer f.Close()
		end := fi.Size()
		buf := make([]byte, 64<<10)
		for end > 0 {
			k := int64(len(buf))
			if k > end {
				k = end
			}
			if _, err := f.ReadAt(buf[:k], end-k); err != nil {
				return nil
			}
			if i := bytes.LastIndexByte(buf[:k], '\n'); i >= 0 {
				cut := end - k + int64(i) + 1
				if cut != fi.Size() {
					if err := f.Truncate(cut); err != nil {
						return err
					}
					fixed++
				}
				return nil
			}
			end -= k
		}
		if err := f.Truncate(0); err != nil { // a single partial line
			return err
		}
		fixed++
		return nil
	})
	return fixed, err
}

// apiCluster: high availability as seen by the console (administrators).
func (a *App) apiCluster(w http.ResponseWriter, r *http.Request) {
	if a.Cfg.ClusterStatus != nil {
		st := a.Cfg.ClusterStatus()
		st["enabled"] = true
		writeJSON(w, 200, st)
		return
	}
	ha := readHA(a.Cfg.DataDir)
	_, err := os.Stat(a.replTokenPath())
	writeJSON(w, 200, map[string]any{"enabled": false, "role": ha.Role, "epoch": ha.Epoch,
		"replication": err == nil, "agent_servers": a.agentServers()})
}

// StatusText renders Status for the setup tool (cluster status).
func (n *ClusterNode) StatusText() string {
	st := n.Status()
	var b strings.Builder
	roles := map[string]string{"leader": "meneur", "follower": "suiveur", "candidate": "candidat", "witness": "arbitre", "stopping": "en retrait"}
	fmt.Fprintf(&b, "  cluster     %v (%v, bascule %v, configuration %v)\n", st["cluster"], st["mode"], st["failover"], st["config"])
	fmt.Fprintf(&b, "  ce nœud     %v — %s, mandat %v\n", st["node"], roles[fmt.Sprint(st["role"])], st["term"])
	leader := fmt.Sprint(st["leader"])
	if leader == "" {
		leader = "aucun (élection en cours ou majorité absente)"
	}
	fmt.Fprintf(&b, "  meneur      %s\n", leader)
	fmt.Fprintf(&b, "  majorité    %v votants sur %v\n", st["quorum"], st["voters"])
	if v, ok := st["reachable"]; ok {
		fmt.Fprintf(&b, "  joignables  %v (bail %v)\n", v, map[bool]string{true: "valide", false: "EXPIRÉ"}[st["lease_ok"] == true])
	}
	if v, ok := st["last_sync"]; ok {
		fmt.Fprintf(&b, "  copie       %v\n", v)
	}
	if e, _ := st["sync_error"].(string); e != "" {
		fmt.Fprintf(&b, "  erreur      %s\n", e)
	}
	if st["eligible"] != true && st["role"] != "leader" && st["role"] != "witness" {
		fmt.Fprintf(&b, "  candidature non : %v\n", st["eligible_reason"])
	}
	b.WriteString("\n  NŒUD             TYPE     ÉTAT     RETARD   ADRESSE\n")
	for _, m := range st["members"].([]map[string]any) {
		kind := "serveur"
		if m["witness"] == true {
			kind = "arbitre"
		}
		state := "absent"
		if m["ok"] == true {
			state = "ok"
		} else if m["unknown"] == true {
			state = "?"
		}
		if r, _ := m["role"].(string); r == "leader" {
			state = "meneur"
		}
		lag := "—"
		if v, ok := m["lag_s"].(float64); ok {
			lag = fmt.Sprintf("%.0f s", v)
		}
		id := fmt.Sprint(m["id"])
		if m["self"] == true {
			id += " *"
		}
		fmt.Fprintf(&b, "  %-16s %-8s %-8s %-8s %v\n", id, kind, state, lag, m["url"])
		if e, _ := m["error"].(string); e != "" && n.role == "leader" {
			fmt.Fprintf(&b, "                   ↳ %s\n", e)
		}
	}
	if ev, _ := st["events"].([]string); len(ev) > 0 {
		b.WriteString("\n  derniers événements :\n")
		for _, e := range ev[max(0, len(ev)-8):] {
			fmt.Fprintf(&b, "    %s\n", e)
		}
	}
	return b.String()
}

// clusterCommit waits until a follower holds what was just written (cluster only).
func (a *App) clusterCommit() {
	if a.Cfg.ClusterCommit != nil {
		a.Cfg.ClusterCommit(a.Store.Seq())
	}
}

// WaitCopied waits, at most timeout, until a data follower holds the leader's
// writes up to seq. It returns at once when no follower is in contact (a
// cluster reduced to its leader keeps serving).
func (n *ClusterNode) WaitCopied(seq uint64, timeout time.Duration) bool {
	end := time.Now().Add(timeout)
	for {
		n.mu.Lock()
		term, contact, done := n.st.Term, false, false
		for id, p := range n.peers {
			m, _ := n.Cfg.member(id)
			if m.Witness || p.err != "" || time.Since(p.contact) > n.eMin {
				continue
			}
			contact = true
			if p.pos.Term > term || (p.pos.Term == term && p.pos.Seq >= seq) {
				done = true
			}
		}
		lead := n.role == "leader" || n.draining
		n.mu.Unlock()
		if done {
			return true
		}
		if !contact || !lead || time.Now().After(end) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Drain, on an orderly stop of the leader: new requests are refused (agents
// keep them and turn to another server), then the leader waits until a
// follower has copied everything it wrote. A planned failover loses nothing.
func (n *ClusterNode) Drain(timeout time.Duration) {
	n.mu.Lock()
	a := n.app
	lead := n.role == "leader" && a != nil
	if lead {
		n.draining = true
	}
	n.mu.Unlock()
	if !lead {
		return
	}
	time.Sleep(300 * time.Millisecond) // requests in progress end
	seq := a.Store.Seq()
	if n.WaitCopied(seq, timeout) {
		n.logf("arrêt ordonné : toutes les écritures (%d) sont copiées par un suiveur", seq)
	} else {
		n.logf("arrêt ordonné : copie des %d écritures non confirmée par un suiveur en %v", seq, timeout)
	}
}
