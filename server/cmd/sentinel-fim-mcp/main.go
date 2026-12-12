// Copyright (c) Optimium Nexus LLC. All rights reserved.

// sentinel-fim-mcp connects an MCP client that speaks over stdio (desktop
// assistants) to the platform's MCP server over HTTPS, with the platform's
// certificate authority pinned.
//
//	SAF_MCP_URL=https://fim.banque.local:8443/mcp
//	SAF_MCP_TOKEN=saf_mcp_…                     (Paramètres → Assistant IA (MCP))
//	SAF_MCP_CA=/etc/sentinel-fim/ca.pem          or SAF_MCP_CA_SHA256=<empreinte de la CA>
//
// Example (client configuration):
//
//	{"mcpServers": {"sentinel-fim": {"command": "sentinel-fim-mcp",
//	  "env": {"SAF_MCP_URL": "https://fim.banque.local:8443/mcp", "SAF_MCP_TOKEN": "saf_mcp_…", "SAF_MCP_CA": "/etc/sentinel-fim/ca.pem"}}}}
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	url, tok := os.Getenv("SAF_MCP_URL"), os.Getenv("SAF_MCP_TOKEN")
	if url == "" || tok == "" {
		fmt.Fprintln(os.Stderr, "SAF_MCP_URL et SAF_MCP_TOKEN requis")
		os.Exit(2)
	}
	client, err := httpClient(os.Getenv("SAF_MCP_CA"), os.Getenv("SAF_MCP_CA_SHA256"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "sentinel-fim-mcp :", err)
		os.Exit(2)
	}
	if err := bridge(os.Stdin, os.Stdout, client, url, tok); err != nil {
		fmt.Fprintln(os.Stderr, "sentinel-fim-mcp :", err)
		os.Exit(1)
	}
}

// httpClient trusts the platform's CA (file) or a CA pinned by fingerprint,
// never the system store alone when one of them is given.
func httpClient(caFile, caSHA string) (*http.Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case caFile != "":
		b, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, errors.New("autorité illisible : " + caFile)
		}
		cfg.RootCAs = pool
	case caSHA != "":
		want := strings.ToLower(strings.ReplaceAll(caSHA, ":", ""))
		// chain verified against the CA presented by the server whose
		// fingerprint matches the pin
		cfg.InsecureSkipVerify = true // replaced by VerifyConnection below
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			for _, c := range cs.PeerCertificates {
				h := sha256.Sum256(c.Raw)
				if hex.EncodeToString(h[:]) == want {
					pool := x509.NewCertPool()
					pool.AddCert(c)
					inter := x509.NewCertPool()
					for _, x := range cs.PeerCertificates[1:] {
						inter.AddCert(x)
					}
					_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, DNSName: cs.ServerName})
					return err
				}
			}
			return errors.New("autorité du serveur différente de l'empreinte épinglée")
		}
	}
	return &http.Client{Timeout: 120 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, Proxy: http.ProxyFromEnvironment}}, nil
}

// bridge forwards each JSON-RPC message read on in (one per line) and writes
// the answers on out (one per line).
func bridge(in io.Reader, out io.Writer, client *http.Client, url, tok string) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<16), 4<<20)
	w := bufio.NewWriter(out)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		req, _ := http.NewRequest("POST", url, bytes.NewReader(line))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		if err != nil {
			writeErr(w, line, -32000, "plateforme injoignable : "+err.Error())
			w.Flush()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		resp.Body.Close()
		switch {
		case resp.StatusCode == 202:
		case resp.StatusCode == 401:
			writeErr(w, line, -32001, "jeton MCP refusé (invalide, révoqué ou expiré)")
		case len(bytes.TrimSpace(body)) > 0 && (body[0] == '{' || body[0] == '['):
			var compact bytes.Buffer
			if json.Compact(&compact, body) == nil {
				w.Write(compact.Bytes())
				w.WriteByte('\n')
			}
		default:
			writeErr(w, line, -32000, fmt.Sprintf("réponse HTTP %d", resp.StatusCode))
		}
		w.Flush()
	}
	return sc.Err()
}

func writeErr(w *bufio.Writer, line []byte, code int, msg string) {
	var q struct {
		ID json.RawMessage `json:"id"`
	}
	json.Unmarshal(line, &q)
	if len(q.ID) == 0 {
		return // notification: no answer
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": q.ID, "error": map[string]any{"code": code, "message": msg}})
	w.Write(b)
	w.WriteByte('\n')
}
