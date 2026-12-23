package saf

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReplicationStandbyPromotion(t *testing.T) {
	a := newTestApp(t)
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.TLS = a.TLSConfig()
	srv.StartTLS()
	defer srv.Close()

	// replication disabled until a token exists
	req, _ := http.NewRequest("GET", srv.URL+"/api/repl/manifest", nil)
	if resp, err := pinnedClient(a.caFP).Do(req); err != nil || resp.StatusCode != 403 {
		t.Fatalf("réplication ouverte sans jeton : %v %v", resp, err)
	}
	tok := strings.Repeat("ab", 32)
	os.WriteFile(a.replTokenPath(), []byte(tok+"\n"), 0o600)
	h := testHost(a)
	a.Store.mu.Lock()
	a.Store.Put("hosts", h.ID, h) // journaled like any real enrolment
	a.Store.mu.Unlock()
	a.Store.Flush()

	dir := t.TempDir()
	tf := filepath.Join(t.TempDir(), "repl.token")
	os.WriteFile(tf, []byte(tok+":"+a.caFP), 0o600)
	tk, fp, err := readReplToken(tf)
	if err != nil {
		t.Fatal(err)
	}
	sb := &standby{cfg: StandbyConfig{DataDir: dir, Primary: srv.URL}, token: tk, client: pinnedClient(fp)}
	ctx := context.Background()
	if err := sb.syncOnce(ctx); err != nil {
		t.Fatalf("première copie : %v", err)
	}
	for _, f := range []string{"db/snapshot.jsonl", "keys/signing-ed25519.pem", "keys/signing-slhdsa-sha2-128s.pem", "tls/ca.pem", "tls/server-key.pem", "audit.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("%s non répliqué", f)
		}
	}
	for _, f := range []string{"local-api.token", "replication.token", "db/.lock"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Fatalf("%s ne doit pas être répliqué", f)
		}
	}
	// incremental: a new audit line is copied as a tail
	before := sb.bytes
	a.Audit("tester", "", "repl.test", "x", "ligne ajoutée après la première copie")
	if err := sb.syncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if copied := sb.bytes - before; copied <= 0 || copied > 64<<10 {
		t.Fatalf("copie incrémentale : %d octets", copied)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if !strings.Contains(string(b), "ligne ajoutée après la première copie") {
		t.Fatal("dernière ligne d'audit absente du secours")
	}
	// a file removed on the primary disappears on the standby
	os.WriteFile(filepath.Join(a.Cfg.DataDir, "obsolete.txt"), []byte("x"), 0o600)
	sb.syncOnce(ctx)
	os.Remove(filepath.Join(a.Cfg.DataDir, "obsolete.txt"))
	sb.syncOnce(ctx)
	if _, err := os.Stat(filepath.Join(dir, "obsolete.txt")); err == nil {
		t.Fatal("fichier retiré du principal encore présent")
	}
	// the standby answers agents with 503 + role, health with its lag
	w := httptest.NewRecorder()
	sb.handler().ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/osquery/config", nil))
	if w.Code != 503 || w.Header().Get("X-SAF-Role") != "standby" {
		t.Fatalf("réponse du secours aux agents : %d %v", w.Code, w.Header())
	}
	w = httptest.NewRecorder()
	sb.handler().ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	var st map[string]any
	json.Unmarshal(w.Body.Bytes(), &st)
	if st["role"] != "standby" || st["lag_seconds"].(float64) < 0 || st["lag_seconds"].(float64) > 60 {
		t.Fatalf("état du secours : %v", st)
	}
	// wrong pinned authority: refused
	bad := &standby{cfg: sb.cfg, token: tk, client: pinnedClient(strings.Repeat("0", 64))}
	if err := bad.syncOnce(ctx); err == nil {
		t.Fatal("autorité non épinglée acceptée")
	}
	badTok := &standby{cfg: StandbyConfig{DataDir: t.TempDir(), Primary: srv.URL}, token: strings.Repeat("cd", 32), client: pinnedClient(fp)}
	if err := badTok.syncOnce(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("mauvais jeton accepté : %v", err)
	}
	if ha := readHA(dir); ha.Role != "standby" {
		t.Fatalf("rôle enregistré : %+v", ha)
	}
	// promotion: the replicated data starts as a full server with the same content
	srv.Close()
	a.Store.Close()
	writeHA(dir, HAState{Role: "primary", Epoch: 1})
	b2, err := New(Config{DataDir: dir, PublicHost: "localhost", Listen: ":8443"})
	if err != nil {
		t.Fatalf("promotion : %v", err)
	}
	defer b2.Store.Close()
	if len(b2.Store.Hosts) != 1 || b2.caFP != a.caFP || b2.signFP != a.signFP || b2.pqFP != a.pqFP {
		t.Fatalf("données promues : hôtes=%d autorité=%v clé=%v", len(b2.Store.Hosts), b2.caFP == a.caFP, b2.signFP == a.signFP && b2.pqFP == a.pqFP)
	}
	if v := b2.VerifyAudit(); !v.OK {
		t.Fatal("journal d'audit répliqué non intègre")
	}
}

func TestFencing(t *testing.T) {
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"status": "ok", "role": "primary", "epoch": 3})
	}))
	defer peer.Close()
	dir := t.TempDir()
	writeHA(dir, HAState{Role: "primary", Epoch: 2})
	if err := CheckFencing(dir, peer.URL); err == nil {
		t.Fatal("ancien principal autorisé à redémarrer")
	}
	writeHA(dir, HAState{Role: "primary", Epoch: 3})
	if err := CheckFencing(dir, peer.URL); err != nil {
		t.Fatal(err)
	}
	if err := CheckFencing(dir, "https://127.0.0.1:1"); err != nil {
		t.Fatal("pair injoignable : démarrage refusé à tort")
	}
	_ = time.Second
}

// A local copy that shares the head of a file but not its middle (another
// history, after a change of leader) is copied whole, never extended.
func TestReplicationDivergedTail(t *testing.T) {
	a := newTestApp(t)
	srv := httptest.NewUnstartedServer(a.Handler())
	srv.TLS = a.TLSConfig()
	srv.StartTLS()
	defer srv.Close()
	tok := strings.Repeat("cd", 32)
	os.WriteFile(a.replTokenPath(), []byte(tok), 0o600)
	head := strings.Repeat("{\"e\":\"commun\"}\n", 5000) // > 64 KiB
	os.MkdirAll(filepath.Join(a.Cfg.DataDir, "events"), 0o700)
	leader := head + strings.Repeat("{\"e\":\"meneur\"}\n", 200)
	os.WriteFile(filepath.Join(a.Cfg.DataDir, "events", "x.jsonl"), []byte(leader), 0o600)

	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "events"), 0o700)
	os.WriteFile(filepath.Join(dir, "events", "x.jsonl"), []byte(head+"{\"e\":\"ancien\"}\n"), 0o600)
	sb := &standby{cfg: StandbyConfig{DataDir: dir, Primary: srv.URL}, token: tok, client: pinnedClient(a.caFP)}
	if err := sb.syncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "events", "x.jsonl")); string(b) != leader {
		t.Fatalf("copie divergente prolongée au lieu d'être remplacée (%d octets, attendu %d)", len(b), len(leader))
	}
	// a true prefix is extended by its tail only
	more := leader + "{\"e\":\"suite\"}\n"
	os.WriteFile(filepath.Join(a.Cfg.DataDir, "events", "x.jsonl"), []byte(more), 0o600)
	before := sb.bytes
	if err := sb.syncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "events", "x.jsonl")); string(b) != more {
		t.Fatal("suite non copiée")
	}
	if got := sb.bytes - before; got > int64(len(more)-len(leader))+64<<10 {
		t.Fatalf("préfixe recopié en entier (%d octets)", got)
	}
}
