// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — realtime relay.
//
// Runs next to the Tetragon eBPF sensor on Linux endpoints:
//   - enrolls with the management server,
//   - keeps the kernel TracingPolicy in sync with the server profiles,
//   - tails Tetragon's JSON export and ships FIM events in batches.

package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/preflight"
)

var version = "1.2.0"

type relay struct {
	server, secretFile, tokenFile, logPath, policyDir, tetra, policyFile, sock string
	client                                                                     *http.Client
	token                                                                      string
	etag                                                                       string

	mu  sync.Mutex
	buf [][]byte
}

func main() {
	r := &relay{}
	ca := ""
	flag.StringVar(&r.server, "server", "", "URL du serveur, ex. https://fim.banque.local:8443")
	flag.StringVar(&ca, "ca", "/etc/sentinel-fim/ca.pem", "autorité de certification du serveur")
	flag.StringVar(&r.secretFile, "secret-file", "/etc/sentinel-fim/enroll_secret", "secret d'enrôlement")
	flag.StringVar(&r.tokenFile, "state", "/var/lib/sentinel-fim/relay.token", "jeton de session du relais")
	flag.StringVar(&r.logPath, "sensor-log", "/var/log/sentinel-fim/sensor.log", "export JSON du capteur eBPF (Tetragon)")
	flag.StringVar(&r.policyDir, "policy-dir", "/etc/sentinel-fim/policies", "répertoire des politiques du capteur")
	flag.StringVar(&r.tetra, "sensorctl", "/opt/sentinel-fim/bin/sentinel-fim-sensorctl", "CLI du capteur (tetra) pour le rechargement à chaud")
	flag.StringVar(&r.sock, "sensor-socket", "unix:///var/run/sentinel-fim/sensor.sock", "socket gRPC du capteur")
	showVersion := flag.Bool("version", false, "version")
	pre := flag.Bool("preflight", false, "contrôler la compatibilité du noyau et l'état du capteur, puis quitter (code 0 = surveillance possible)")
	preJSON := flag.Bool("json", false, "avec -preflight : sortie JSON")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *pre {
		rep := preflight.Run(r.preflightEnv())
		if *preJSON {
			json.NewEncoder(os.Stdout).Encode(rep)
		} else {
			fmt.Print(rep.Text())
		}
		if rep.Monitoring == "impossible" {
			os.Exit(2)
		}
		return
	}
	if r.server == "" {
		log.Fatal("--server requis")
	}
	r.server = strings.TrimRight(r.server, "/")
	r.policyFile = filepath.Join(r.policyDir, "sentinel-fim.yaml")
	pool := x509.NewCertPool()
	if b, err := os.ReadFile(ca); err == nil {
		pool.AppendCertsFromPEM(b)
	} else {
		log.Fatalf("CA : %v", err)
	}
	r.client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: http.ProxyFromEnvironment}}
	if b, err := os.ReadFile(r.tokenFile); err == nil {
		r.token = strings.TrimSpace(string(b))
	}
	for r.token == "" {
		if err := r.enroll(); err != nil {
			log.Printf("enrôlement : %v (nouvel essai dans 30 s)", err)
			time.Sleep(30 * time.Second)
		}
	}
	log.Printf("sentinel-fim-relay %s connecté à %s", version, r.server)
	go r.preflightLoop()
	go r.policyLoop()
	go r.shipLoop()
	r.tail()
}

func (r *relay) preflightEnv() preflight.Env {
	return preflight.Env{Sock: r.sock, EventLog: r.logPath, Ctl: r.tetra, Policy: "sentinel-fim"}
}

// preflightLoop reports sensor readiness at start-up and every 6 hours.
func (r *relay) preflightLoop() {
	time.Sleep(20 * time.Second) // let the sensor create its socket
	for {
		rep := preflight.Run(r.preflightEnv())
		if rep.Monitoring != "ok" {
			log.Printf("pré-contrôle : surveillance %s, blocage %s", rep.Monitoring, rep.Blocking)
		}
		body, _ := json.Marshal(rep)
		if resp, err := r.req("POST", "/api/v1/relay/preflight", body); err == nil {
			resp.Body.Close()
		}
		time.Sleep(6 * time.Hour)
	}
}

func hostIdentifier() string {
	for _, p := range []string{"/sys/class/dmi/id/product_uuid", "/etc/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.ToLower(strings.TrimSpace(string(b))); s != "" {
				return s
			}
		}
	}
	return ""
}

func tetragonVersion() string {
	b, err := os.ReadFile("/opt/sentinel-fim/SENSOR_VERSION")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (r *relay) enroll() error {
	sec, err := os.ReadFile(r.secretFile)
	if err != nil {
		return err
	}
	hn, _ := os.Hostname()
	body, _ := json.Marshal(map[string]string{"enroll_secret": strings.TrimSpace(string(sec)), "hostname": hn,
		"host_identifier": hostIdentifier(), "version": version, "sensor_version": tetragonVersion()})
	resp, err := r.client.Post(r.server+"/api/v1/relay/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var out struct {
		Token string `json:"token"`
		Error string `json:"error"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 || out.Token == "" {
		return fmt.Errorf("refusé (%d) %s", resp.StatusCode, out.Error)
	}
	os.MkdirAll(filepath.Dir(r.tokenFile), 0o700)
	if err := os.WriteFile(r.tokenFile, []byte(out.Token), 0o600); err != nil {
		return err
	}
	r.token = out.Token
	return nil
}

func (r *relay) req(method, path string, body []byte) (*http.Response, error) {
	req, _ := http.NewRequest(method, r.server+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "sentinel-fim-relay/"+version)
	resp, err := r.client.Do(req)
	if err == nil && resp.StatusCode == 401 {
		resp.Body.Close()
		r.token = ""
		os.Remove(r.tokenFile)
		if e := r.enroll(); e != nil {
			return nil, e
		}
		return r.req(method, path, body)
	}
	return resp, err
}

// policyLoop keeps /etc/tetragon/tetragon.tp.d/sentinel-fim.yaml in sync.
func (r *relay) policyLoop() {
	for {
		resp, err := r.req("GET", "/api/v1/relay/policy", nil)
		if err == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			resp.Body.Close()
			if et := resp.Header.Get("ETag"); resp.StatusCode == 200 && et != r.etag {
				os.MkdirAll(r.policyDir, 0o755)
				tmp := r.policyFile + ".tmp"
				if os.WriteFile(tmp, b, 0o644) == nil && os.Rename(tmp, r.policyFile) == nil {
					r.etag = et
					r.reloadPolicy()
				}
			}
		} else {
			log.Printf("politique : %v", err)
		}
		time.Sleep(60 * time.Second)
	}
}

func (r *relay) reloadPolicy() {
	if _, err := exec.LookPath(r.tetra); err != nil {
		log.Printf("politique mise à jour (%s) — rechargement au prochain démarrage de Tetragon", r.policyFile)
		return
	}
	exec.Command(r.tetra, "--server-address", r.sock, "tracingpolicy", "delete", "sentinel-fim").Run()
	if out, err := exec.Command(r.tetra, "--server-address", r.sock, "tracingpolicy", "add", r.policyFile).CombinedOutput(); err != nil {
		log.Printf("rechargement politique : %v %s", err, strings.TrimSpace(string(out)))
		return
	}
	log.Printf("politique noyau rechargée")
}

const maxBuffer = 50000

func (r *relay) push(line []byte) {
	r.mu.Lock()
	r.buf = append(r.buf, append([]byte(nil), line...))
	if len(r.buf) > maxBuffer {
		r.buf = r.buf[len(r.buf)-maxBuffer:]
	}
	r.mu.Unlock()
}

func (r *relay) shipLoop() {
	backoff := 2 * time.Second
	for {
		time.Sleep(backoff)
		r.mu.Lock()
		n := len(r.buf)
		if n > 500 {
			n = 500
		}
		batch := r.buf[:n]
		r.mu.Unlock()
		if n == 0 {
			backoff = 2 * time.Second
			continue
		}
		var sb bytes.Buffer
		sb.WriteString(`{"events":[`)
		for i, l := range batch {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.Write(l)
		}
		sb.WriteString("]}")
		resp, err := r.req("POST", "/api/v1/relay/events", sb.Bytes())
		if err != nil || resp.StatusCode >= 300 {
			if resp != nil {
				resp.Body.Close()
			}
			backoff = min(backoff*2, 60*time.Second)
			log.Printf("envoi : échec (%v), %d événement(s) en attente", err, len(r.buf))
			continue
		}
		resp.Body.Close()
		r.mu.Lock()
		r.buf = r.buf[n:]
		r.mu.Unlock()
		backoff = 500 * time.Millisecond
		if n < 500 {
			backoff = 2 * time.Second
		}
	}
}

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// tail follows the Tetragon export file across rotations.
func (r *relay) tail() {
	var f *os.File
	var rd *bufio.Reader
	var ino uint64
	var off int64
	first := true
	for {
		if f == nil {
			var err error
			f, err = os.Open(r.logPath)
			if err != nil {
				time.Sleep(2 * time.Second)
				continue
			}
			fi, _ := f.Stat()
			ino = inode(fi)
			off = 0
			if first {
				off, _ = f.Seek(0, io.SeekEnd) // do not replay history on first start
				first = false
			}
			rd = bufio.NewReaderSize(f, 1<<20)
		}
		line, err := rd.ReadBytes('\n')
		if len(line) > 0 && err == nil {
			off += int64(len(line))
			if bytes.Contains(line, []byte(`"process_kprobe"`)) && bytes.Contains(line, []byte(`"sentinel-fim"`)) {
				r.push(bytes.TrimSpace(line))
			}
			continue
		}
		if err != nil && err != io.EOF {
			f.Close()
			f = nil
			continue
		}
		time.Sleep(300 * time.Millisecond)
		if fi, err := os.Stat(r.logPath); err == nil && (inode(fi) != ino || fi.Size() < off) {
			f.Close()
			f = nil // rotated: reopen from start
		} else if len(line) > 0 {
			// partial line: rewind so it is re-read whole
			f.Seek(off, io.SeekStart)
			rd.Reset(f)
		}
	}
}
