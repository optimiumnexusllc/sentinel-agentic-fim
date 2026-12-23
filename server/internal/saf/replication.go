// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — high availability (active / passive).
//
// The primary server publishes its data directory to a standby server:
//   - GET /api/repl/manifest : every file with its size and the SHA-256 of
//     its first 64 KiB (append-only files are then copied by their tail only);
//   - GET /api/repl/file     : the bytes of a file from an offset.
// Both require the replication token (constant-time comparison); the standby
// pins the primary's certificate authority. The standby copies the data
// continuously and answers agents with 503 + X-SAF-Role: standby, so they turn
// to the primary; the console tells the operator where the primary is.
//
// Promotion (sentinel-fim-server-setup ha promote) raises the epoch kept in
// <data>/ha.json and starts a full server on the replicated data. A former
// primary that comes back finds a peer with a higher epoch and refuses to start
// as primary (no split brain); it is turned into the new standby (ha demote).

package saf

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const replHeadBytes = 64 << 10
const replChunk = 32 << 20

// files that belong to one node only
func replExcluded(rel string) bool {
	switch rel {
	case "local-api.token", "replication.token", "ha.json", "db/.lock", ".lock",
		// cluster (cluster.go): configuration, identity, secret and vote of this node
		"cluster.json", "cluster-node", "cluster.token", "cluster-state.json", "cluster-divergence.log":
		return true
	}
	return strings.HasSuffix(rel, ".tmp") || strings.Contains(rel, "/.tmp")
}

func (a *App) replTokenPath() string { return filepath.Join(a.Cfg.DataDir, "replication.token") }

// HAState is the role and epoch of a node.
type HAState struct {
	Role  string `json:"role"` // primary | standby
	Epoch int    `json:"epoch"`
}

func readHA(dataDir string) HAState {
	st := HAState{Role: "primary"}
	if b, err := os.ReadFile(filepath.Join(dataDir, "ha.json")); err == nil {
		json.Unmarshal(b, &st)
	}
	return st
}

func writeHA(dataDir string, st HAState) error {
	b, _ := json.Marshal(st)
	p := filepath.Join(dataDir, "ha.json")
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// agentServers is the server list given to agents (high availability).
func (a *App) agentServers() []string {
	var out []string
	for _, s := range strings.Split(a.Cfg.AgentServers, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (a *App) replAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile(a.replTokenPath())
		tok := strings.TrimSpace(string(b))
		got := r.Header.Get("X-SAF-Repl-Token")
		okRepl := err == nil && len(tok) >= 32 && subtle.ConstantTimeCompare([]byte(tok), []byte(got)) == 1
		okCluster := len(a.Cfg.ClusterToken) >= 32 && subtle.ConstantTimeCompare([]byte(a.Cfg.ClusterToken), []byte(got)) == 1
		if !okRepl && !okCluster {
			writeJSON(w, 403, map[string]string{"error": "réplication : jeton refusé ou réplication non activée (ha token)"})
			return
		}
		h(w, r)
	}
}

type replFile struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	Head string `json:"head"` // SHA-256 of the first 64 KiB
	Mode uint32 `json:"mode"`
}

func fileHead(p string, n int64) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.CopyN(h, f, n); err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// heads of unchanged files are not hashed again: the manifest is asked for
// every few seconds by each node of a cluster
var replHeads = struct {
	sync.Mutex
	m map[string]replHeadEntry
}{m: map[string]replHeadEntry{}}

type replHeadEntry struct {
	size  int64
	mtime time.Time
	head  string
}

func cachedHead(p string, fi os.FileInfo) (string, error) {
	replHeads.Lock()
	e, ok := replHeads.m[p]
	replHeads.Unlock()
	if ok && e.size == fi.Size() && e.mtime.Equal(fi.ModTime()) {
		return e.head, nil
	}
	h, err := fileHead(p, min(fi.Size(), replHeadBytes))
	if err != nil {
		return "", err
	}
	replHeads.Lock()
	if len(replHeads.m) > 100000 {
		replHeads.m = map[string]replHeadEntry{}
	}
	replHeads.m[p] = replHeadEntry{fi.Size(), fi.ModTime(), h}
	replHeads.Unlock()
	return h, nil
}

func replManifest(dir string) ([]replFile, error) {
	var out []replFile
	err := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || !fi.Mode().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if replExcluded(rel) {
			return nil
		}
		head, err := cachedHead(p, fi)
		if err != nil {
			return nil
		}
		out = append(out, replFile{Path: rel, Size: fi.Size(), Head: head, Mode: uint32(fi.Mode().Perm())})
		return nil
	})
	return out, err
}

func (a *App) apiReplManifest(w http.ResponseWriter, r *http.Request) {
	// position read BEFORE the flush: every write it counts is on disk when the
	// files are listed, so a copy never claims more than it holds
	seq := a.Store.Seq()
	a.Store.Flush() // the journal on disk is up to date
	files, err := replManifest(a.Cfg.DataDir)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	st := readHA(a.Cfg.DataDir)
	// position of the data (cluster): epoch of the leader, writes since its start
	pos := clusterPos{Term: int64(st.Epoch), Seq: seq}
	writeJSON(w, 200, map[string]any{"files": files, "epoch": st.Epoch, "pos": pos, "version": Version, "at": time.Now().UTC()})
}

func (a *App) apiReplFile(w http.ResponseWriter, r *http.Request) {
	rel := filepath.ToSlash(filepath.Clean(r.URL.Query().Get("path")))
	if rel == "." || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "/") || replExcluded(rel) {
		bad(w, "chemin refusé")
		return
	}
	f, err := os.Open(filepath.Join(a.Cfg.DataDir, filepath.FromSlash(rel)))
	if err != nil {
		notFound(w)
		return
	}
	defer f.Close()
	// hash_end=N: SHA-256 of the 64 KiB before N, so that a copy appended from
	// N is checked to be a prefix of this file (not another history)
	if he := r.URL.Query().Get("hash_end"); he != "" {
		end, err := strconv.ParseInt(he, 10, 64)
		h, herr := rangeHash(f, end)
		if err != nil || herr != nil {
			bad(w, "position invalide")
			return
		}
		writeJSON(w, 200, map[string]string{"sha256": h})
		return
	}
	off, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if off > 0 {
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			bad(w, "position invalide")
			return
		}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	io.Copy(w, io.LimitReader(f, replChunk))
}

// rangeHash: SHA-256 of the bytes [end-64 KiB, end) of f.
func rangeHash(f *os.File, end int64) (string, error) {
	fi, err := f.Stat()
	if err != nil || end < 0 || end > fi.Size() {
		return "", errors.New("position hors du fichier")
	}
	start := max(0, end-replHeadBytes)
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, start, end-start)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ---------------------------------------------------------------- standby

// StandbyConfig runs a node as standby of a primary.
type StandbyConfig struct {
	DataDir   string
	Primary   string // https://host:port
	TokenFile string // "<token>:<CA SHA-256>" (sentinel-fim-server-setup ha token)
	Listen    string
	Interval  time.Duration
}

type standby struct {
	cfg      StandbyConfig
	token    string
	client   *http.Client
	mu       sync.Mutex
	lastOK   time.Time
	lastErr  string
	epoch    int
	files    int
	bytes    int64
	syncs    int
	primaryV string
	pos      clusterPos // position of the last complete copy (cluster)
	noHA     bool       // cluster: the node keeps its own role file
}

func readReplToken(p string) (token, caFP string, err error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", "", err
	}
	tok, fp, ok := strings.Cut(strings.TrimSpace(string(b)), ":")
	if !ok || len(tok) < 32 || len(fp) != 64 {
		return "", "", errors.New("jeton de réplication invalide (attendu : jeton:empreinte-autorité)")
	}
	return tok, strings.ToLower(fp), nil
}

// pinnedClient trusts only the certificate authority with this SHA-256.
func pinnedClient(caFP string) *http.Client {
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the pinned verification below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("aucun certificat")
			}
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			for _, c := range raw {
				sum := sha256.Sum256(c)
				if hex.EncodeToString(sum[:]) != caFP {
					continue
				}
				ca, err := x509.ParseCertificate(c)
				if err != nil {
					return err
				}
				pool := x509.NewCertPool()
				pool.AddCert(ca)
				_, err = leaf.Verify(x509.VerifyOptions{Roots: pool})
				return err
			}
			return errors.New("autorité du serveur principal inattendue (empreinte épinglée)")
		},
	}}
	return &http.Client{Transport: tr, Timeout: 5 * time.Minute}
}

func (s *standby) get(ctx context.Context, path string) (*http.Response, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(s.cfg.Primary, "/")+path, nil)
	req.Header.Set("X-SAF-Repl-Token", s.token)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, fmt.Errorf("%s : HTTP %d %s", path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return resp, nil
}

// syncOnce copies what changed on the primary.
func (s *standby) syncOnce(ctx context.Context) error {
	resp, err := s.get(ctx, "/api/repl/manifest")
	if err != nil {
		return err
	}
	var m struct {
		Files   []replFile `json:"files"`
		Epoch   int        `json:"epoch"`
		Pos     clusterPos `json:"pos"`
		Version string     `json:"version"`
	}
	err = json.NewDecoder(resp.Body).Decode(&m)
	resp.Body.Close()
	if err != nil {
		return err
	}
	want := map[string]bool{}
	var copied int64
	for _, f := range m.Files {
		rel := filepath.FromSlash(filepath.Clean(f.Path))
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) || replExcluded(f.Path) {
			continue
		}
		want[f.Path] = true
		local := filepath.Join(s.cfg.DataDir, rel)
		off := int64(0)
		if fi, err := os.Stat(local); err == nil && fi.Mode().IsRegular() {
			if fi.Size() == f.Size {
				if h, _ := cachedHead(local, fi); h == f.Head {
					continue // unchanged
				}
			} else if fi.Size() < f.Size && fi.Size() >= replHeadBytes {
				if h, _ := cachedHead(local, fi); h == f.Head && s.samePrefix(ctx, f.Path, local, fi.Size()) {
					off = fi.Size() // append-only file whose local copy is a prefix: copy the tail
				}
			}
		}
		n, err := s.fetch(ctx, f, local, off)
		if err != nil {
			return fmt.Errorf("%s : %v", f.Path, err)
		}
		copied += n
	}
	// files gone on the primary (retention, compressed segments) go here too
	filepath.Walk(s.cfg.DataDir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || !fi.Mode().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(s.cfg.DataDir, p)
		rel = filepath.ToSlash(rel)
		if !replExcluded(rel) && !want[rel] {
			os.Remove(p)
		}
		return nil
	})
	s.mu.Lock()
	s.lastOK, s.lastErr, s.epoch, s.files, s.primaryV, s.pos = time.Now(), "", m.Epoch, len(m.Files), m.Version, m.Pos
	s.bytes += copied
	s.syncs++
	s.mu.Unlock()
	if s.noHA {
		return nil
	}
	st := readHA(s.cfg.DataDir)
	if st.Role != "standby" || st.Epoch != m.Epoch {
		writeHA(s.cfg.DataDir, HAState{Role: "standby", Epoch: m.Epoch})
	}
	return nil
}

// samePrefix checks that the local file ends like the remote one at the same
// offset: after a change of leader, a local copy may be longer than what the
// new leader holds of the same file, or diverge from it.
func (s *standby) samePrefix(ctx context.Context, rel, local string, size int64) bool {
	resp, err := s.get(ctx, "/api/repl/file?path="+url.QueryEscape(rel)+"&hash_end="+strconv.FormatInt(size, 10))
	if err != nil {
		return false
	}
	var r struct {
		SHA256 string `json:"sha256"`
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&r)
	resp.Body.Close()
	if err != nil || len(r.SHA256) != 64 {
		return false // older server: full copy
	}
	lf, err := os.Open(local)
	if err != nil {
		return false
	}
	defer lf.Close()
	h, err := rangeHash(lf, size)
	return err == nil && h == r.SHA256
}

// fetch copies a file (whole, or its tail from off) in chunks.
func (s *standby) fetch(ctx context.Context, f replFile, local string, off int64) (int64, error) {
	os.MkdirAll(filepath.Dir(local), 0o700)
	tmp := local + ".tmp"
	var out *os.File
	var err error
	if off > 0 {
		out, err = os.OpenFile(local, os.O_WRONLY|os.O_APPEND, 0o600)
	} else {
		out, err = os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(f.Mode)&0o700|0o600)
	}
	if err != nil {
		return 0, err
	}
	var total int64
	for pos := off; pos < f.Size; {
		resp, err := s.get(ctx, "/api/repl/file?path="+url.QueryEscape(f.Path)+"&offset="+strconv.FormatInt(pos, 10))
		if err != nil {
			out.Close()
			return total, err
		}
		n, err := io.Copy(out, resp.Body)
		resp.Body.Close()
		if err != nil {
			out.Close()
			return total, err
		}
		if n == 0 {
			break // file shrank meanwhile: next pass
		}
		pos += n
		total += n
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return total, err
	}
	out.Close()
	if off == 0 {
		return total, os.Rename(tmp, local)
	}
	return total, nil
}

func (s *standby) status() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	lag := -1.0
	if !s.lastOK.IsZero() {
		lag = time.Since(s.lastOK).Seconds()
	}
	return map[string]any{"status": "standby", "role": "standby", "primary": s.cfg.Primary, "epoch": s.epoch, "version": Version,
		"primary_version": s.primaryV, "last_sync": s.lastOK.UTC(), "lag_seconds": lag, "files": s.files, "bytes_copied": s.bytes,
		"syncs": s.syncs, "last_error": s.lastErr}
}

func (s *standby) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-SAF-Role", "standby")
		if r.URL.Path == "/healthz" || r.URL.Path == "/api/ha/status" {
			writeJSON(w, 200, s.status())
			return
		}
		w.Header().Set("Retry-After", "30")
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/install/") {
			writeJSON(w, 503, map[string]string{"error": "serveur de secours : utilisez le serveur principal", "primary": s.cfg.Primary})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(503)
		fmt.Fprintf(w, `<!DOCTYPE html><html lang="fr"><meta charset="utf-8"><title>Serveur de secours</title><body style="font-family:system-ui;background:#04060c;color:#e6edf9;display:grid;place-items:center;min-height:100vh;margin:0"><div style="max-width:560px;padding:30px"><h1>Serveur de secours</h1><p>Ce serveur copie en continu les données du serveur principal et prend le relais sur décision de l'exploitation (<code>sentinel-fim-server-setup ha promote</code>).</p><p>Console : <a style="color:#22d3ee" href="%s">%s</a></p></div></body></html>`, htmlEsc(s.cfg.Primary), htmlEsc(s.cfg.Primary))
	})
}

func htmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// RunStandby replicates the primary until the context ends.
func RunStandby(ctx context.Context, cfg StandbyConfig) error {
	tok, fp, err := readReplToken(cfg.TokenFile)
	if err != nil {
		return err
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 10 * time.Second
	}
	os.MkdirAll(cfg.DataDir, 0o700)
	s := &standby{cfg: cfg, token: tok, client: pinnedClient(fp)}
	srv := &http.Server{Addr: cfg.Listen, Handler: s.handler(), ReadHeaderTimeout: 10 * time.Second}
	// TLS with the replicated certificate as soon as it is there
	var certMu sync.Mutex
	var cert *tls.Certificate
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		certMu.Lock()
		defer certMu.Unlock()
		if cert == nil {
			c, err := tls.LoadX509KeyPair(filepath.Join(cfg.DataDir, "tls", "server.pem"), filepath.Join(cfg.DataDir, "tls", "server-key.pem"))
			if err != nil {
				return nil, errors.New("certificat pas encore répliqué")
			}
			cert = &c
		}
		return cert, nil
	}}
	go func() {
		var err error
		if os.Getenv("SAF_STANDBY_PLAIN_HTTP") == "1" {
			err = srv.ListenAndServe()
		} else {
			err = srv.ListenAndServeTLS("", "")
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("secours : écoute %s : %v", cfg.Listen, err)
		}
	}()
	log.Printf("serveur de secours : réplication de %s toutes les %v", cfg.Primary, cfg.Interval)
	t := time.NewTicker(cfg.Interval)
	defer t.Stop()
	for {
		if err := s.syncOnce(ctx); err != nil {
			s.mu.Lock()
			s.lastErr = err.Error()
			s.mu.Unlock()
			log.Printf("secours : réplication : %v", err)
		} else {
			certMu.Lock()
			cert = nil // a renewed certificate is picked up
			certMu.Unlock()
		}
		select {
		case <-ctx.Done():
			sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			srv.Shutdown(sc)
			cancel()
			return nil
		case <-t.C:
		}
	}
}

// CheckFencing refuses to start as primary when the peer is a primary of a
// later epoch (this node was replaced while it was down).
func CheckFencing(dataDir, peer string) error {
	if peer == "" {
		return nil
	}
	st := readHA(dataDir)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // role only, no secret exchanged
	resp, err := c.Get(strings.TrimRight(peer, "/") + "/healthz")
	if err != nil {
		return nil // peer unreachable: nothing to compare with
	}
	defer resp.Body.Close()
	var h struct {
		Role  string `json:"role"`
		Epoch int    `json:"epoch"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&h)
	if h.Role == "primary" && h.Epoch > st.Epoch {
		return fmt.Errorf("le serveur %s est principal (époque %d > %d) : ce serveur a été remplacé ; le passer en secours (ha demote)", peer, h.Epoch, st.Epoch)
	}
	return nil
}
