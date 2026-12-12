// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Hub fans out live updates to console sessions (Server-Sent Events).
type Hub struct {
	mu   sync.Mutex
	subs map[chan []byte]struct{}
}

func NewHub() *Hub { return &Hub{subs: map[chan []byte]struct{}{}} }

func (h *Hub) Subscribe() chan []byte {
	c := make(chan []byte, 256)
	h.mu.Lock()
	h.subs[c] = struct{}{}
	h.mu.Unlock()
	return c
}

func (h *Hub) Unsubscribe(c chan []byte) {
	h.mu.Lock()
	delete(h.subs, c)
	h.mu.Unlock()
}

func (h *Hub) Publish(kind string, v any) {
	b, err := json.Marshal(map[string]any{"type": kind, "data": v})
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.subs {
		select {
		case c <- b:
		default: // slow consumer: drop rather than block ingestion
		}
	}
}

var httpClient = &http.Client{Timeout: 10 * time.Second}

func (a *App) consoleURL() string {
	host := strings.Split(a.Cfg.PublicHost, ",")[0]
	_, port, _ := net.SplitHostPort(a.Cfg.Listen)
	if port == "" || port == "443" {
		return "https://" + host
	}
	return "https://" + host + ":" + port
}

func (a *App) notify(al *Alert) {
	st := a.Settings()
	link := a.consoleURL() + "/#/alertes/" + al.ID
	summary := ""
	if al.Analysis != nil {
		summary = al.Analysis.Summary
	}
	for _, wh := range st.Webhooks {
		if !wh.Enabled || sevRank(al.Severity) < sevRank(nz(wh.MinSeverity, "high")) {
			continue
		}
		var body any
		text := fmt.Sprintf("[%s] %s — %s\n%s\nHôte : %s · Chemin : %s · Risque : %d/100\n%s", strings.ToUpper(al.Severity), a.brand().NotifyName(), al.Title, summary, al.Hostname, al.Path, al.Risk, link)
		if sig := strings.TrimSpace(a.brand().EmailSignature); sig != "" {
			text += "\n—\n" + sig
		}
		switch wh.Kind {
		case "slack", "teams":
			body = map[string]any{"text": text}
		default:
			body = map[string]any{"source": a.brand().NotifyName(), "alert": al, "link": link}
		}
		b, _ := json.Marshal(body)
		resp, err := httpClient.Post(wh.URL, "application/json", bytes.NewReader(b))
		if err != nil {
			log.Printf("webhook %s: %v", wh.Name, err)
			continue
		}
		resp.Body.Close()
	}
	if st.SyslogAddr != "" {
		a.syslogCEF(al, st)
	}
}

func cefEsc(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "=", "\\=", "\n", " ", "\r", " ")
	return r.Replace(s)
}

func cefHdr(s string) string { return strings.NewReplacer("\\", "\\\\", "|", "\\|").Replace(s) }

// syslogCEF forwards alerts to the bank's SIEM (QRadar, ArcSight, Splunk, Sentinel...).
func (a *App) syslogCEF(al *Alert, st *Settings) {
	sev := map[string]int{"low": 3, "medium": 5, "high": 8, "critical": 10}[al.Severity]
	host, _ := os.Hostname()
	cef := fmt.Sprintf("CEF:0|%s|%s|%s|%s|%s|%d|rt=%d dhost=%s filePath=%s cs1Label=mitre cs1=%s cn1Label=risk cn1=%d cs2Label=status cs2=%s externalId=%s",
		cefHdr(a.brand().CEFVendorName()), cefHdr(a.brand().CEFProductName()), Version, cefHdr(strings.Join(al.Rules, ",")), cefHdr(al.Title), sev,
		al.CreatedAt.UnixMilli(), cefEsc(al.Hostname), cefEsc(al.Path), cefEsc(strings.Join(al.Mitre, ",")), al.Risk, al.Status, al.ID)
	msg := fmt.Sprintf("<%d>1 %s %s %s - - - %s", 8*4+4, time.Now().UTC().Format(time.RFC3339), host, "sentinel-fim", cef)
	proto := nz(st.SyslogProto, "udp")
	var conn net.Conn
	var err error
	if proto == "tls" {
		// RFC 5425: syslog over TLS with octet-counting framing.
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if st.SyslogCA != "" {
			pool.AppendCertsFromPEM([]byte(st.SyslogCA))
		}
		host, _, _ := net.SplitHostPort(st.SyslogAddr)
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", st.SyslogAddr,
			&tls.Config{RootCAs: pool, ServerName: host, MinVersion: tls.VersionTLS12})
		msg = fmt.Sprintf("%d %s", len(msg), msg)
	} else {
		conn, err = net.DialTimeout(proto, st.SyslogAddr, 5*time.Second)
		if proto == "tcp" {
			msg += "\n"
		}
	}
	if err != nil {
		log.Printf("syslog: %v", err)
		return
	}
	defer conn.Close()
	conn.Write([]byte(msg))
}
