// Copyright (c) Optimium Nexus LLC. All rights reserved.

// sentinel-fim-load measures the platform under a fleet of simulated agents
// (osquery TLS protocol, the one every agent speaks): enrolment, then for
// each agent a configuration poll, a distributed-query poll and a batch of
// integrity events at its own rhythm. It reports throughput, latency
// percentiles and errors, and checks them against thresholds.
//
//	sentinel-fim-load -server https://fim:8443 -secret … -agents 10000 -duration 5m -events 2 -interval 60s -report rapport.json
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	server   = flag.String("server", "https://localhost:8443", "URL du serveur")
	secret   = flag.String("secret", "", "secret d'enrôlement")
	agents   = flag.Int("agents", 1000, "agents simulés")
	duration = flag.Duration("duration", 2*time.Minute, "durée de la mesure (après l'enrôlement)")
	interval = flag.Duration("interval", 60*time.Second, "période de chaque agent (configuration, requêtes, journal)")
	events   = flag.Int("events", 2, "événements d'intégrité par agent et par période")
	conc     = flag.Int("enroll-concurrency", 200, "enrôlements simultanés")
	insecure = flag.Bool("insecure", false, "certificat du serveur non vérifié (laboratoire uniquement)")
	caFile   = flag.String("ca", "", "autorité du serveur (PEM)")
	report   = flag.String("report", "", "rapport JSON")
	maxErr   = flag.Float64("max-error-rate", 0.001, "taux d'erreur maximal")
	maxP99   = flag.Duration("max-p99", 2*time.Second, "latence p99 maximale des envois d'événements")
)

type stat struct {
	mu   sync.Mutex
	lat  map[string][]time.Duration
	errs map[string]int64
	n    map[string]int64
}

func (s *stat) add(op string, d time.Duration, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n[op]++
	if err != nil {
		s.errs[op]++
		if s.errs[op] <= 3 {
			fmt.Fprintf(os.Stderr, "erreur %s : %v\n", op, err)
		}
		return
	}
	s.lat[op] = append(s.lat[op], d)
}

func pct(l []time.Duration, p float64) time.Duration {
	if len(l) == 0 {
		return 0
	}
	sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
	return l[int(float64(len(l)-1)*p)]
}

var client *http.Client

func post(path string, body any, out any) error {
	b, _ := json.Marshal(body)
	resp, err := client.Post(*server+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s : HTTP %d %s", path, resp.StatusCode, strings.TrimSpace(string(raw[:min(len(raw), 120)])))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

var paths = []string{"/etc/hosts", "/etc/ssh/sshd_config", "/etc/sudoers", "/opt/app/conf/application.yml", "/etc/crontab", "/usr/local/bin/batch", "/etc/nginx/nginx.conf"}

func main() {
	flag.Parse()
	if *secret == "" {
		fmt.Fprintln(os.Stderr, "-secret requis")
		os.Exit(2)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if *insecure {
		tlsCfg.InsecureSkipVerify = true // laboratory measurement only
	}
	if *caFile != "" {
		b, err := os.ReadFile(*caFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		tlsCfg.RootCAs = certPool(b)
	}
	client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg, MaxIdleConns: 4096, MaxIdleConnsPerHost: 4096, IdleConnTimeout: 2 * time.Minute}}
	st := &stat{lat: map[string][]time.Duration{}, errs: map[string]int64{}, n: map[string]int64{}}
	keys := make([]string, *agents)
	run := fmt.Sprintf("%x", time.Now().UnixNano())[6:]
	// enrolment
	t0 := time.Now()
	sem := make(chan struct{}, *conc)
	var wg sync.WaitGroup
	for i := 0; i < *agents; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			id := fmt.Sprintf("load-%s-%05d", run, i)
			var out struct {
				NodeKey string `json:"node_key"`
			}
			start := time.Now()
			err := post("/api/v1/osquery/enroll", map[string]any{"enroll_secret": *secret, "host_identifier": id, "host_details": map[string]any{
				"system_info": map[string]any{"hostname": "srv-charge-" + fmt.Sprintf("%05d", i), "uuid": id}, "os_version": map[string]any{"platform": "ubuntu", "name": "Ubuntu", "version": "24.04"},
				"osquery_info": map[string]any{"version": "5.25.0"}}}, &out)
			st.add("enroll", time.Since(start), err)
			keys[i] = out.NodeKey
		}(i)
	}
	wg.Wait()
	enrollDur := time.Since(t0)
	fmt.Printf("enrôlement : %d agent(s) en %s\n", *agents, enrollDur.Round(time.Millisecond))
	// steady state: each agent spreads its cycle over the interval
	stop := time.Now().Add(*duration)
	var sent atomic.Int64
	for i := 0; i < *agents; i++ {
		if keys[i] == "" {
			continue
		}
		wg.Add(1)
		go func(i int, key string) {
			defer wg.Done()
			r := rand.New(rand.NewSource(int64(i)))
			time.Sleep(time.Duration(r.Int63n(int64(*interval))))
			id := fmt.Sprintf("load-%s-%05d", run, i)
			for time.Now().Before(stop) {
				start := time.Now()
				err := post("/api/v1/osquery/config", map[string]any{"node_key": key}, nil)
				st.add("config", time.Since(start), err)
				start = time.Now()
				err = post("/api/v1/osquery/distributed/read", map[string]any{"node_key": key}, nil)
				st.add("distributed", time.Since(start), err)
				var data []map[string]any
				for k := 0; k < *events; k++ {
					p := paths[r.Intn(len(paths))]
					now := time.Now().Unix()
					data = append(data, map[string]any{"name": "pack/saf_fim", "hostIdentifier": id, "unixTime": now, "action": "added",
						"columns": map[string]any{"target_path": p, "action": "UPDATED", "sha256": fmt.Sprintf("%064x", r.Int63()), "size": "4096", "mode": "0644", "uid": "0", "time": fmt.Sprint(now)}})
				}
				start = time.Now()
				err = post("/api/v1/osquery/log", map[string]any{"node_key": key, "log_type": "result", "data": data}, nil)
				st.add("log", time.Since(start), err)
				if err == nil {
					sent.Add(int64(len(data)))
				}
				time.Sleep(*interval - time.Duration(r.Int63n(int64(*interval)/10)))
			}
		}(i, keys[i])
	}
	wg.Wait()
	// report
	res := map[string]any{"agents": *agents, "duration_s": duration.Seconds(), "interval_s": interval.Seconds(), "events_sent": sent.Load(),
		"events_per_s": float64(sent.Load()) / duration.Seconds(), "enroll_s": enrollDur.Seconds()}
	ops := map[string]any{}
	var total, errs int64
	ok := true
	for _, op := range []string{"enroll", "config", "distributed", "log"} {
		l := st.lat[op]
		ops[op] = map[string]any{"requests": st.n[op], "errors": st.errs[op], "p50_ms": pct(l, .5).Milliseconds(), "p95_ms": pct(l, .95).Milliseconds(), "p99_ms": pct(l, .99).Milliseconds()}
		total += st.n[op]
		errs += st.errs[op]
		fmt.Printf("%-12s %8d requête(s) %6d erreur(s)  p50 %5d ms  p95 %5d ms  p99 %5d ms\n", op, st.n[op], st.errs[op], pct(l, .5).Milliseconds(), pct(l, .95).Milliseconds(), pct(l, .99).Milliseconds())
	}
	res["operations"] = ops
	rate := float64(errs) / float64(max(total, 1))
	res["error_rate"] = rate
	var verdict []string
	if rate > *maxErr {
		ok = false
		verdict = append(verdict, fmt.Sprintf("taux d'erreur %.4f > %.4f", rate, *maxErr))
	}
	if p := pct(st.lat["log"], .99); p > *maxP99 {
		ok = false
		verdict = append(verdict, fmt.Sprintf("p99 des envois %s > %s", p, *maxP99))
	}
	res["pass"], res["violations"] = ok, verdict
	fmt.Printf("événements : %d (%.0f/s) · taux d'erreur %.5f\n", sent.Load(), res["events_per_s"], rate)
	if *report != "" {
		b, _ := json.MarshalIndent(res, "", "  ")
		os.WriteFile(*report, b, 0o644)
	}
	if !ok {
		fmt.Println("ÉCHEC :", strings.Join(verdict, " ; "))
		os.Exit(1)
	}
	fmt.Println("seuils respectés")
}
