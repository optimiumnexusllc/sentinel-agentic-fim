// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — DMZ report collector.
//
// Receives browser-side reports from the Internet (CSP violation reports and
// in-page guard reports) and keeps them in a durable spool until the internal
// SENTINEL server pulls and acknowledges them. The internal server never
// accepts inbound Internet traffic: it connects out to this collector.
//
//   POST /csp/{token}      CSP report-uri / Reporting API (report-to)
//   POST /guard/{token}    guard.js reports
//   GET  /guard.js         the guard script
//   GET  /v1/pull          (bearer) unacknowledged reports, oldest first
//   POST /v1/ack?upto=N    (bearer) drop reports up to sequence N
//   GET  /healthz

package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/saf"
)

var version = "1.2.0"

var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

type collector struct {
	mu       sync.Mutex
	items    []saf.CollectedItem
	seq      int64
	spool    string
	max      int
	pullTok  string
	pullNets []*net.IPNet
	rate     map[string]int
	minute   string
	dropped  int64
}

func (c *collector) load() {
	f, err := os.Open(c.spool)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var it saf.CollectedItem
		if json.Unmarshal(sc.Bytes(), &it) == nil {
			c.items = append(c.items, it)
			c.seq = max(c.seq, it.Seq)
		}
	}
	log.Printf("spool : %d rapport(s) en attente", len(c.items))
}

// rewrite persists the pending items atomically (called after an ack).
func (c *collector) rewrite() {
	tmp := c.spool + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("spool : %v", err)
		return
	}
	w := bufio.NewWriter(f)
	for _, it := range c.items {
		b, _ := json.Marshal(it)
		w.Write(append(b, '\n'))
	}
	w.Flush()
	f.Sync()
	f.Close()
	os.Rename(tmp, c.spool)
}

func (c *collector) appendSpool(it saf.CollectedItem) {
	f, err := os.OpenFile(c.spool, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	b, _ := json.Marshal(it)
	f.Write(append(b, '\n'))
	f.Close()
}

func clientIP(r *http.Request) string {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

func (c *collector) allow(key string, limit int) bool {
	m := time.Now().Format("1504")
	if m != c.minute {
		c.minute, c.rate = m, map[string]int{}
	}
	c.rate[key]++
	return c.rate[key] <= limit
}

func (c *collector) receive(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		tok := r.PathValue("token")
		if !tokenRE.MatchString(tok) {
			w.WriteHeader(404)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if len(body) == 0 || !json.Valid(body) {
			w.WriteHeader(400)
			return
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.allow("ip:"+clientIP(r), 120) || !c.allow("tok:"+tok, 1200) {
			w.WriteHeader(429)
			return
		}
		if len(c.items) >= c.max {
			c.dropped++
			w.WriteHeader(503)
			return
		}
		c.seq++
		it := saf.CollectedItem{Seq: c.seq, Kind: kind, Token: tok, TS: time.Now().UTC(), Body: string(body)}
		c.items = append(c.items, it)
		c.appendSpool(it)
		w.WriteHeader(204)
	}
}

func (c *collector) authorized(r *http.Request) bool {
	if len(c.pullNets) > 0 {
		ip := net.ParseIP(clientIP(r))
		ok := false
		for _, n := range c.pullNets {
			if ip != nil && n.Contains(ip) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return hmac.Equal([]byte(got), []byte(c.pullTok))
}

func (c *collector) pull(w http.ResponseWriter, r *http.Request) {
	if !c.authorized(r) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(401)
		return
	}
	n, _ := strconv.Atoi(r.URL.Query().Get("max"))
	n = min(max(n, 1), 2000)
	c.mu.Lock()
	out := append([]saf.CollectedItem{}, c.items[:min(n, len(c.items))]...)
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (c *collector) ack(w http.ResponseWriter, r *http.Request) {
	if !c.authorized(r) {
		w.WriteHeader(401)
		return
	}
	upto, err := strconv.ParseInt(r.URL.Query().Get("upto"), 10, 64)
	if err != nil {
		w.WriteHeader(400)
		return
	}
	c.mu.Lock()
	i := 0
	for i < len(c.items) && c.items[i].Seq <= upto {
		i++
	}
	c.items = append([]saf.CollectedItem(nil), c.items[i:]...)
	c.rewrite()
	left := len(c.items)
	c.mu.Unlock()
	fmt.Fprintf(w, `{"acknowledged":%d,"pending":%d}`, i, left)
}

func main() {
	listen := flag.String("listen", ":8445", "adresse d'écoute")
	cert := flag.String("tls-cert", "", "certificat TLS (PEM) ; vide derrière un reverse proxy TLS")
	key := flag.String("tls-key", "", "clé TLS (PEM)")
	tokFile := flag.String("pull-token-file", "/etc/sentinel-fim/collector.token", "jeton de collecte (lu par le serveur interne)")
	pullFrom := flag.String("pull-from", "", "réseaux autorisés à collecter, ex. 10.20.0.0/16,10.21.4.7/32")
	spool := flag.String("spool", "/var/lib/sentinel-fim-collector/spool.jsonl", "fichier tampon durable")
	maxItems := flag.Int("max-items", 200000, "rapports en attente au maximum")
	showVersion := flag.Bool("version", false, "")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	tb, err := os.ReadFile(*tokFile)
	if err != nil {
		log.Fatalf("jeton de collecte : %v (générez-le : head -c 32 /dev/urandom | base64 > %s)", err, *tokFile)
	}
	c := &collector{spool: *spool, max: *maxItems, pullTok: strings.TrimSpace(string(tb)), rate: map[string]int{}}
	if len(c.pullTok) < 24 {
		log.Fatal("jeton de collecte : 24 caractères minimum")
	}
	for _, s := range strings.Split(*pullFrom, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			log.Fatalf("pull-from : %v", err)
		}
		c.pullNets = append(c.pullNets, n)
	}
	os.MkdirAll(filepath.Dir(*spool), 0o700)
	c.load()

	mux := http.NewServeMux()
	mux.HandleFunc("POST /csp/{token}", c.receive("csp"))
	mux.HandleFunc("POST /guard/{token}", c.receive("guard"))
	pre := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "POST")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.WriteHeader(204)
	}
	mux.HandleFunc("OPTIONS /csp/{token}", pre)
	mux.HandleFunc("OPTIONS /guard/{token}", pre)
	mux.HandleFunc("GET /guard.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")
		w.Write(saf.GuardJS)
	})
	mux.HandleFunc("GET /v1/pull", c.pull)
	mux.HandleFunc("POST /v1/ack", c.ack)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		fmt.Fprintf(w, `{"status":"ok","pending":%d,"dropped":%d,"version":%q}`, len(c.items), c.dropped, version)
	})
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	log.Printf("SENTINEL-AGENTIC-FIM collecteur %s sur %s (%d en attente)", version, *listen, len(c.items))
	if *cert != "" {
		log.Fatal(srv.ListenAndServeTLS(*cert, *key))
	}
	log.Fatal(srv.ListenAndServe())
}
