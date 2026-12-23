package saf

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClusterConfigValidate(t *testing.T) {
	fp := strings.Repeat("a", 64)
	good := ClusterConfig{Name: "p", Mode: clusterModeAA, CAFP: fp, Members: []ClusterMember{
		{ID: "a", URL: "https://a:8443"}, {ID: "b", URL: "https://b:8443"}, {ID: "w", URL: "https://w:8445", Witness: true}}}
	if err := good.Validate(); err != nil {
		t.Fatalf("configuration valide refusée : %v", err)
	}
	cases := map[string]func(c *ClusterConfig){
		"deux votants":        func(c *ClusterConfig) { c.Members = c.Members[:2] },
		"un seul serveur":     func(c *ClusterConfig) { c.Members[1].Witness = true },
		"doublon":             func(c *ClusterConfig) { c.Members[1].ID = "a" },
		"http":                func(c *ClusterConfig) { c.Members[0].URL = "http://a:8443" },
		"mode":                func(c *ClusterConfig) { c.Mode = "multi-maître" },
		"bascule":             func(c *ClusterConfig) { c.Failover = "parfois" },
		"autorité":            func(c *ClusterConfig) { c.CAFP = "" },
		"élection trop brève": func(c *ClusterConfig) { c.HeartbeatMS, c.ElectionMS = 1000, 2000 },
	}
	for name, mut := range cases {
		c := good
		c.Members = append([]ClusterMember(nil), good.Members...)
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s : configuration acceptée", name)
		}
	}
	// the hash ignores the order of the members, not their content
	c2 := good
	c2.Members = []ClusterMember{good.Members[2], good.Members[0], good.Members[1]}
	if good.Hash() != c2.Hash() {
		t.Fatal("empreinte dépendante de l'ordre des membres")
	}
	c2.Members[0].Witness = false
	if good.Hash() == c2.Hash() {
		t.Fatal("empreinte identique pour deux configurations différentes")
	}
}

func TestClusterAuth(t *testing.T) {
	tok := strings.Repeat("k", 64)
	a, b := newClusterAuth(tok, "a"), newClusterAuth(tok, "b")
	body := []byte(`{"term":3}`)
	mk := func() *http.Request {
		r := httptest.NewRequest("POST", "/api/cluster/rpc/vote", bytes.NewReader(body))
		a.signRequest(r, "b", body)
		return r
	}
	r := mk()
	node, nonce, err := b.verifyRequest(r, body)
	if err != nil || node != "a" || nonce == "" {
		t.Fatalf("message valide refusé : %v", err)
	}
	if _, _, err := b.verifyRequest(r, body); err == nil {
		t.Fatal("message rejoué accepté")
	}
	r = mk()
	if _, _, err := b.verifyRequest(r, []byte(`{"term":4}`)); err == nil {
		t.Fatal("corps modifié accepté")
	}
	r = mk()
	if _, _, err := newClusterAuth(strings.Repeat("x", 64), "b").verifyRequest(r, body); err == nil {
		t.Fatal("autre secret accepté")
	}
	r = mk()
	r.Header.Set("X-SAF-Cluster-Node", "c") // another sender name
	if _, _, err := b.verifyRequest(r, body); err == nil {
		t.Fatal("expéditeur usurpé accepté")
	}
	// a message for b, presented to c (relayed by a man in the middle)
	r = mk()
	if _, _, err := newClusterAuth(tok, "c").verifyRequest(r, body); err == nil {
		t.Fatal("message destiné à un autre nœud accepté")
	}
	// timestamp out of the window
	r = httptest.NewRequest("POST", "/api/cluster/rpc/vote", bytes.NewReader(body))
	ts := "1000"
	r.Header.Set("X-SAF-Cluster-Node", "a")
	r.Header.Set("X-SAF-Cluster-TS", ts)
	r.Header.Set("X-SAF-Cluster-Nonce", strings.Repeat("0", 32))
	r.Header.Set("X-SAF-Cluster-To", "b")
	r.Header.Set("X-SAF-Cluster-MAC", a.mac("req", "POST", "/api/cluster/rpc/vote", "a", "b", ts, strings.Repeat("0", 32), bodySum(body)))
	if _, _, err := b.verifyRequest(r, body); err == nil {
		t.Fatal("horodatage ancien accepté")
	}
	// responses are bound to the request
	rec := httptest.NewRecorder()
	b.signResponse(rec, nonce, 200, []byte(`{"granted":true}`))
	resp := rec.Result()
	if err := a.verifyResponse(resp, "b", nonce, []byte(`{"granted":true}`)); err != nil {
		t.Fatalf("réponse valide refusée : %v", err)
	}
	if err := a.verifyResponse(resp, "b", nonce, []byte(`{"granted":false}`)); err == nil {
		t.Fatal("réponse modifiée acceptée")
	}
	if err := a.verifyResponse(resp, "b", clusterNonce(), []byte(`{"granted":true}`)); err == nil {
		t.Fatal("réponse d'une autre requête acceptée")
	}
	if err := a.verifyResponse(resp, "w", nonce, []byte(`{"granted":true}`)); err == nil {
		t.Fatal("réponse d'un autre nœud comptée comme celle de w")
	}
	// forwarded client address
	fr := httptest.NewRequest("GET", "/api/hosts?x=1", nil)
	a.signForward(fr.Header, "b", "203.0.113.7", "GET", "/api/hosts?x=1")
	if ip, err := b.verifyForward(fr); err != nil || ip != "203.0.113.7" {
		t.Fatalf("relais valide refusé : %v", err)
	}
	fr3 := httptest.NewRequest("GET", "/api/hosts?x=1", nil)
	a.signForward(fr3.Header, "b", "203.0.113.7", "GET", "/api/hosts?x=1")
	if _, err := newClusterAuth(tok, "c").verifyForward(fr3); err == nil {
		t.Fatal("relais destiné à un autre meneur accepté")
	}
	fr2 := httptest.NewRequest("GET", "/api/hosts?x=1", nil)
	a.signForward(fr2.Header, "b", "203.0.113.7", "GET", "/api/hosts?x=1")
	fr2.Header.Set("X-SAF-Fwd-For", "10.0.0.1")
	if _, err := b.verifyForward(fr2); err == nil {
		t.Fatal("adresse relayée modifiée acceptée")
	}
}

func testNode(t *testing.T, self string, members []ClusterMember) *ClusterNode {
	cfg := ClusterConfig{Name: "t", Mode: clusterModeAP, CAFP: strings.Repeat("a", 64), Members: members, HeartbeatMS: 100, ElectionMS: 600}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	m, _ := cfg.member(self)
	n := &ClusterNode{Cfg: cfg, Self: m, DataDir: t.TempDir(), token: strings.Repeat("k", 64)}
	n.init()
	n.votedCand = "" // tests start after the quiet period of a restart
	return n
}

func TestClusterVoteRules(t *testing.T) {
	ms := []ClusterMember{{ID: "a", URL: "https://a:1"}, {ID: "b", URL: "https://b:1"}, {ID: "c", URL: "https://c:1"}}
	n := testNode(t, "c", ms)
	n.st = clusterState{Term: 4, Pos: clusterPos{4, 100}}
	h := n.cfgHash
	// a node just started gives no voice for one election timeout
	n.votedCand, n.votedAt = "(redémarrage)", time.Now()
	if r := n.onVote(voteReq{Term: 5, Candidate: "a", Pos: clusterPos{4, 100}, PreVote: true, Config: h}); r.Granted {
		t.Fatal("voix donnée juste après le démarrage")
	}
	n.votedCand = ""

	if r := n.onVote(voteReq{Term: 5, Candidate: "a", Pos: clusterPos{4, 99}, Config: h}); r.Granted {
		t.Fatal("voix donnée à un candidat aux données moins récentes")
	}
	if r := n.onVote(voteReq{Term: 5, Candidate: "a", Pos: clusterPos{4, 100}, Config: "autre"}); r.Granted {
		t.Fatal("voix donnée malgré une configuration différente")
	}
	if r := n.onVote(voteReq{Term: 5, Candidate: "a", Pos: clusterPos{4, 100}, PreVote: true, Config: h}); !r.Granted {
		t.Fatalf("pré-vote refusé : %s", r.Reason)
	}
	if n.st.Term != 4 || n.st.VotedFor != "" {
		t.Fatal("le pré-vote a changé l'état")
	}
	if r := n.onVote(voteReq{Term: 5, Candidate: "a", Pos: clusterPos{4, 100}, Config: h}); !r.Granted {
		t.Fatalf("vote refusé : %s", r.Reason)
	}
	st, _ := readClusterState(n.DataDir)
	if st.Term != 5 || st.VotedFor != "a" {
		t.Fatalf("vote non écrit avant d'être donné : %+v", st)
	}
	if r := n.onVote(voteReq{Term: 5, Candidate: "b", Pos: clusterPos{9, 9}, Config: h}); r.Granted {
		t.Fatal("deux voix dans le même mandat")
	}
	// a later term, right after a vote: the elected leader is still protected
	if r := n.onVote(voteReq{Term: 6, Candidate: "b", Pos: clusterPos{9, 9}, Config: h}); r.Granted {
		t.Fatal("voix donnée à un autre candidat juste après une élection")
	}
	// leader heard: stickiness
	n.onBeat(beatReq{Term: 5, Leader: "a", URL: "https://a:1", Committed: clusterPos{5, 10}, Config: h})
	if r := n.onVote(voteReq{Term: 7, Candidate: "b", Pos: clusterPos{9, 9}, PreVote: true, Config: h}); r.Granted {
		t.Fatal("pré-vote accordé alors que le meneur est actif")
	}
	// leader silent for longer than the election timeout, candidate behind the committed data
	n.heard, n.votedAt = time.Now().Add(-time.Second), time.Now().Add(-time.Second)
	n.st.Pos = clusterPos{}
	if r := n.onVote(voteReq{Term: 7, Candidate: "b", Pos: clusterPos{5, 9}, Config: h}); r.Granted {
		t.Fatal("voix donnée à un candidat sans les données détenues par deux nœuds")
	}
	// the last leader reported b's copy late: refused, unless forced by the operator
	n.inSync, n.inSyncAt = map[string]bool{"a": true}, time.Now()
	if r := n.onVote(voteReq{Term: 7, Candidate: "b", Pos: clusterPos{5, 10}, PreVote: true, Config: h}); r.Granted {
		t.Fatal("voix donnée à un candidat dont la copie était en retard")
	}
	if r := n.onVote(voteReq{Term: 7, Candidate: "b", Pos: clusterPos{5, 9}, PreVote: true, Force: true, Config: h}); !r.Granted {
		t.Fatalf("promotion forcée refusée : %s", r.Reason)
	}
	n.inSync["b"] = true
	// the vote cannot be written: not given
	os.Chmod(n.DataDir, 0o500)
	if os.Getuid() != 0 {
		if r := n.onVote(voteReq{Term: 7, Candidate: "b", Pos: clusterPos{5, 10}, Config: h}); r.Granted {
			t.Fatal("voix donnée sans être enregistrée")
		}
	}
	os.Chmod(n.DataDir, 0o700)
	if r := n.onVote(voteReq{Term: 7, Candidate: "b", Pos: clusterPos{5, 10}, Config: h}); !r.Granted {
		t.Fatalf("vote refusé au candidat à jour : %s", r.Reason)
	}
	// heartbeat of an older term refused
	if r := n.onBeat(beatReq{Term: 6, Leader: "a", Config: h}); r.OK {
		t.Fatal("battement d'un mandat dépassé accepté")
	}
}

func TestClusterDivergenceCount(t *testing.T) {
	ms := []ClusterMember{{ID: "a", URL: "https://a:1"}, {ID: "b", URL: "https://b:1"}, {ID: "c", URL: "https://c:1"}}
	n := testNode(t, "a", ms)
	n.noteDivergence(clusterPos{3, 120}, clusterPos{3, 100}, "b", 4, true)
	n.noteDivergence(clusterPos{3, 120}, clusterPos{2, 900}, "b", 4, false)
	n.noteDivergence(clusterPos{3, 120}, clusterPos{3, 120}, "b", 4, true)
	n.noteDivergence(clusterPos{3, 120}, clusterPos{3, 120}, "b", 4, false)
	b, _ := os.ReadFile(filepath.Join(n.DataDir, "cluster-divergence.log"))
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 4 || !strings.Contains(lines[0], " 20 écriture(s)") || !strings.Contains(lines[1], " 120 écriture(s)") || !strings.Contains(lines[2], "rien n'est perdu") || !strings.Contains(lines[3], "arrêt brutal") {
		t.Fatalf("décompte :\n%s", b)
	}
}

func TestRepairJSONLTails(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "a.jsonl"), []byte("{\"x\":1}\n{\"x\":2}\n{\"x\""), 0o600)
	os.WriteFile(filepath.Join(d, "b.jsonl"), []byte("{\"x\":1}\n"), 0o600)
	os.WriteFile(filepath.Join(d, "c.jsonl"), []byte("{\"x\""), 0o600)
	os.WriteFile(filepath.Join(d, "d.pem"), []byte("pas de fin de ligne"), 0o600)
	k, err := repairJSONLTails(d)
	if err != nil || k != 2 {
		t.Fatalf("réparés : %d, %v", k, err)
	}
	for f, want := range map[string]string{"a.jsonl": "{\"x\":1}\n{\"x\":2}\n", "b.jsonl": "{\"x\":1}\n", "c.jsonl": "", "d.pem": "pas de fin de ligne"} {
		if b, _ := os.ReadFile(filepath.Join(d, f)); string(b) != want {
			t.Errorf("%s : %q", f, b)
		}
	}
}

// ---------------------------------------------------------------- live cluster

type liveNode struct {
	id     string
	dir    string
	addr   string
	node   *ClusterNode
	srv    *http.Server
	cancel context.CancelFunc
	done   chan struct{}
	exited chan int
}

func (l *liveNode) start(t *testing.T) {
	t.Helper()
	n, err := NewClusterNode(l.dir, Config{PublicHost: "localhost,127.0.0.1", Listen: ":0", AdminPass: "Test-Password-123!"})
	if err != nil {
		t.Fatal(err)
	}
	l.exited = make(chan int, 1)
	n.Exit = func(code int) {
		select {
		case l.exited <- code:
		default:
		}
	}
	var ln net.Listener
	for i := 0; i < 50; i++ {
		if ln, err = net.Listen("tcp", l.addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	// a real server: httptest would present its own certificate to clients without SNI
	srv := &http.Server{Handler: n, TLSConfig: n.TLSConfig(), ErrorLog: log.New(io.Discard, "", 0)}
	go srv.ServeTLS(ln, "", "")
	ctx, cancel := context.WithCancel(context.Background())
	l.node, l.srv, l.cancel, l.done = n, srv, cancel, make(chan struct{})
	go func() { defer close(l.done); n.Run(ctx) }()
}

// stop is the death of the process: no step-down, nothing sent.
func (l *liveNode) stop() {
	l.srv.Close()
	l.cancel()
	<-l.done
}

func (l *liveNode) status() map[string]any { return l.node.Status() }

func waitFor(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("délai dépassé : %s", what)
}

func leaderOf(nodes ...*liveNode) *liveNode {
	var l *liveNode
	for _, x := range nodes {
		x.node.mu.Lock()
		if x.node.role == "leader" && x.node.app != nil {
			l = x
		}
		x.node.mu.Unlock()
	}
	return l
}

func newLiveCluster(t *testing.T, failover string) (A, B, W *liveNode, fp string) {
	t.Helper()
	// the founding node: a server initialised alone
	dA := t.TempDir()
	a0, err := New(Config{DataDir: dA, PublicHost: "localhost,127.0.0.1", Listen: ":0", AdminPass: "Test-Password-123!"})
	if err != nil {
		t.Fatal(err)
	}
	fp = a0.caFP
	a0.Store.Close()

	addr := func() string {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		defer l.Close()
		return l.Addr().String()
	}
	A = &liveNode{id: "fim-a", dir: dA, addr: addr()}
	B = &liveNode{id: "fim-b", dir: t.TempDir(), addr: addr()}
	W = &liveNode{id: "arbitre", dir: t.TempDir(), addr: addr()}
	cfg := ClusterConfig{Name: "recette", Mode: clusterModeAA, Failover: failover, CAFP: fp, HeartbeatMS: 100, ElectionMS: 700, SyncMS: 200,
		Members: []ClusterMember{{ID: A.id, URL: "https://" + A.addr}, {ID: B.id, URL: "https://" + B.addr}, {ID: W.id, URL: "https://" + W.addr, Witness: true}}}
	cb, _ := json.Marshal(cfg)
	tok := strings.Repeat("c3", 32)
	for _, l := range []*liveNode{A, B, W} {
		os.WriteFile(filepath.Join(l.dir, "cluster.json"), cb, 0o600)
		os.WriteFile(filepath.Join(l.dir, "cluster-node"), []byte(l.id+"\n"), 0o600)
		os.WriteFile(filepath.Join(l.dir, "cluster.token"), []byte(tok), 0o600)
	}
	// the witness holds the key of the messages only
	os.WriteFile(filepath.Join(W.dir, "cluster.token"), []byte("rpc:"+deriveClusterKey(tok, "rpc")), 0o600)
	writeClusterState(A.dir, clusterState{Bootstrap: true})
	for _, l := range []*liveNode{A, B, W} {
		l.start(t)
	}
	t.Cleanup(func() {
		for _, l := range []*liveNode{A, B, W} {
			select {
			case <-l.done:
			default:
				l.stop()
			}
		}
	})
	return A, B, W, fp
}

func TestClusterFailover(t *testing.T) {
	if testing.Short() {
		t.Skip("cluster réel : plusieurs secondes")
	}
	A, B, W, fp := newLiveCluster(t, "auto")

	waitFor(t, 20*time.Second, "A élu meneur", func() bool { return leaderOf(A, B) == A })
	waitFor(t, 20*time.Second, "B copie les données", func() bool {
		B.node.mu.Lock()
		defer B.node.mu.Unlock()
		return !B.node.st.LastSync.IsZero()
	})

	// a write on the leader reaches the follower
	h := testHost(A.node.app)
	h.Hostname = "srv-paiement-01"
	A.node.app.Store.mu.Lock()
	A.node.app.Store.Put("hosts", h.ID, h)
	A.node.app.Store.mu.Unlock()
	seq := A.node.app.Store.Seq()
	waitFor(t, 10*time.Second, "position copiée", func() bool {
		B.node.mu.Lock()
		defer B.node.mu.Unlock()
		return B.node.st.Pos.Seq >= seq
	})

	// active / active: B relays to the leader
	cl := pinnedClient(fp)
	get := func(l *liveNode, p string) (*http.Response, []byte) {
		resp, err := cl.Get("https://" + l.addr + p)
		if err != nil {
			return nil, nil
		}
		var buf bytes.Buffer
		buf.ReadFrom(resp.Body)
		resp.Body.Close()
		return resp, buf.Bytes()
	}
	if resp, b := get(B, "/api/brand"); resp == nil || resp.StatusCode != 200 || resp.Header.Get("X-SAF-Role") != "" {
		t.Fatalf("relais actif / actif : %v %s", resp, b)
	}
	// a client cannot forge the forwarded address
	req, _ := http.NewRequest("GET", "https://"+A.addr+"/api/brand", nil)
	req.Header.Set("X-SAF-Fwd-For", "10.9.9.9")
	if resp, err := cl.Do(req); err != nil || resp.StatusCode != 403 {
		t.Fatalf("adresse relayée forgée acceptée : %v %v", resp, err)
	}
	if resp, _ := get(B, "/healthz"); resp == nil || resp.StatusCode != 200 {
		t.Fatal("santé du suiveur")
	}

	// a write just before an orderly stop: the leader drains, nothing is lost
	h2 := testHost(A.node.app)
	h2.ID, h2.Hostname = h2.ID+"-2", "srv-swift-02"
	A.node.app.Store.mu.Lock()
	A.node.app.Store.Put("hosts", h2.ID, h2)
	A.node.app.Store.mu.Unlock()
	A.node.Drain(5 * time.Second)

	// the leader stops: B is elected with the witness, with the data
	A.stop()
	waitFor(t, 20*time.Second, "B élu meneur", func() bool { return leaderOf(B) == B })
	B.node.app.Store.mu.RLock()
	got := B.node.app.Store.Hosts[h.ID]
	B.node.app.Store.mu.RUnlock()
	if got == nil || got.Hostname != "srv-paiement-01" {
		t.Fatal("donnée écrite avant la panne absente du nouveau meneur")
	}
	B.node.app.Store.mu.RLock()
	got2 := B.node.app.Store.Hosts[h2.ID]
	B.node.app.Store.mu.RUnlock()
	if got2 == nil {
		t.Fatal("écriture faite juste avant l'arrêt ordonné perdue")
	}
	if st := B.status(); st["term"].(int64) < 2 {
		t.Fatalf("mandat non incrémenté : %v", st["term"])
	}
	if resp, _ := get(B, "/api/brand"); resp == nil || resp.StatusCode != 200 {
		t.Fatal("le nouveau meneur ne sert pas")
	}

	// the former leader comes back: it follows B and does not lead again
	A.start(t)
	waitFor(t, 20*time.Second, "A suit B", func() bool {
		A.node.mu.Lock()
		defer A.node.mu.Unlock()
		return A.node.leader == B.id && !A.node.st.LastSync.IsZero()
	})
	if leaderOf(A) != nil {
		t.Fatal("deux meneurs")
	}
	if b, err := os.ReadFile(filepath.Join(A.dir, "cluster-divergence.log")); err != nil || !strings.Contains(string(b), "rien n'est perdu") {
		t.Fatalf("remplacement des données de l'ancien meneur non consigné : %v", err)
	}

	// planned switchover: B steps down (drain, exit 75, restarted by the
	// service manager as a follower) and A, holding a recent copy, is elected
	waitFor(t, 10*time.Second, "A à jour vu du meneur", func() bool {
		B.node.mu.Lock()
		defer B.node.mu.Unlock()
		p := B.node.peers[A.id]
		return !p.lastSync.IsZero() && time.Since(p.lastSync) < 5*time.Second
	})
	go B.node.stepDown("bascule planifiée", true)
	select {
	case code := <-B.exited:
		if code != ExitStepDown {
			t.Fatalf("code de sortie %d", code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("le meneur ne se retire pas")
	}
	B.stop()
	B.start(t)
	waitFor(t, 20*time.Second, "A élu après le retrait de B", func() bool { return leaderOf(A) == A })
	waitFor(t, 20*time.Second, "B suit A", func() bool {
		B.node.mu.Lock()
		defer B.node.mu.Unlock()
		return B.node.leader == A.id
	})

	// A alone (B and the witness gone): no majority, A stops serving and leaves
	B.stop()
	W.stop()
	select {
	case code := <-A.exited:
		if code != ExitStepDown {
			t.Fatalf("code de sortie %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("le meneur isolé sert toujours")
	}
	if resp, _ := get(A, "/api/brand"); resp != nil && resp.StatusCode == 200 {
		t.Fatal("le meneur sans majorité répond encore")
	}
}

// Manual failover: no change of leader without the operator, but the last
// leader comes back by itself after a full stop (cold start).
func TestClusterManualColdStart(t *testing.T) {
	if testing.Short() {
		t.Skip("cluster réel : plusieurs secondes")
	}
	A, B, W, _ := newLiveCluster(t, "manual")
	waitFor(t, 20*time.Second, "fondateur élu en bascule manuelle", func() bool { return leaderOf(A, B) == A })
	waitFor(t, 20*time.Second, "B copie", func() bool {
		B.node.mu.Lock()
		defer B.node.mu.Unlock()
		return !B.node.st.LastSync.IsZero()
	})
	// everything stops (power loss), then starts again
	for _, l := range []*liveNode{A, B, W} {
		l.stop()
	}
	time.Sleep(300 * time.Millisecond)
	for _, l := range []*liveNode{W, B, A} {
		l.start(t)
	}
	waitFor(t, 20*time.Second, "dernier meneur réélu après l'arrêt complet", func() bool { return leaderOf(A, B) == A })
	time.Sleep(500 * time.Millisecond)
	// the leader fails: in manual mode B does not take over by itself
	A.stop()
	time.Sleep(3 * time.Second)
	if leaderOf(B) != nil {
		t.Fatal("changement de meneur sans l'exploitation en bascule manuelle")
	}
	if err := B.node.Promote(context.Background(), false); err != nil {
		t.Fatalf("promotion manuelle refusée : %v", err)
	}
	waitFor(t, 20*time.Second, "B meneur après promotion", func() bool { return leaderOf(B) == B })
}
