// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — local administration API, for the operator of the
// server host (sentinel-fim-server-setup): join commands for automatic agent
// deployment, list of joined agents, short status for the welcome message.
//
// Access requires both a connection from the loopback interface and the token
// written at each start in <data>/local-api.token (mode 0600, readable by the
// service account and root only): whoever can read it already controls the
// server's data. Every use is in the audit log.

package saf

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func (a *App) localTokenPath() string { return filepath.Join(a.Cfg.DataDir, "local-api.token") }

// initLocalAPI rotates the local token (called at start).
func (a *App) initLocalAPI() error {
	b := make([]byte, 32)
	rand.Read(b)
	tok := hex.EncodeToString(b)
	p := a.localTokenPath()
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(tok+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	a.localToken = tok
	return nil
}

// local wraps a handler of the local API.
func (a *App) local(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		tok := r.Header.Get("X-SAF-Local-Token")
		if ip == nil || !ip.IsLoopback() || a.localToken == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(a.localToken)) != 1 {
			writeJSON(w, 403, map[string]string{"error": "API locale : connexion depuis l'hôte du serveur avec le jeton local uniquement"})
			return
		}
		h(w, r)
	}
}

// certCovers tells whether the server certificate is valid for a name agents
// may use: the public names, localhost, 127.0.0.1.
func (a *App) certCovers(h string) bool {
	if h == "localhost" || h == "127.0.0.1" {
		return true
	}
	for _, p := range strings.Split(a.Cfg.PublicHost, ",") {
		if strings.EqualFold(strings.TrimSpace(p), h) {
			return true
		}
	}
	return false
}

func (a *App) joinCommands(s *EnrollSecret) map[string]string { return a.joinCommandsVia(s, "") }

// joinCommandsVia builds the join commands; via names the host the agent will
// use (empty: the first public name).
func (a *App) joinCommandsVia(s *EnrollSecret, via string) map[string]string {
	base, q := a.consoleURL(), ""
	if via != "" {
		_, port, _ := net.SplitHostPort(a.Cfg.Listen)
		base, q = "https://"+via+":"+nz(port, "443"), "?host="+via
	}
	return map[string]string{
		"linux":   fmt.Sprintf("curl -fsSk --pinnedpubkey '%s' %s/install/linux.sh%s | sudo SAF_SECRET='%s' SAF_CA_SHA256='%s' bash", a.leafPin(), base, q, s.Secret, a.caFP),
		"windows": fmt.Sprintf("$env:SAF_SECRET='%s'; $env:SAF_CA_SHA256='%s'; %s; iex ([SafBoot]::Get('%s/install/windows.ps1'))", s.Secret, a.caFP, winBootstrap(a.caFP), base),
		"macos":   fmt.Sprintf("curl -fsSk --pinnedpubkey '%s' %s/install/macos.sh%s | sudo SAF_SECRET='%s' SAF_CA_SHA256='%s' bash", a.leafPin(), base, q, s.Secret, a.caFP),
	}
}

// apiLocalJoin returns the join command of a group (default: the first one).
func (a *App) apiLocalJoin(w http.ResponseWriter, r *http.Request) {
	group := r.URL.Query().Get("group")
	a.Store.mu.RLock()
	var all []*EnrollSecret
	for _, s := range a.Store.Secrets {
		if !s.Revoked {
			all = append(all, s)
		}
	}
	a.Store.mu.RUnlock()
	sort.Slice(all, func(i, j int) bool { return all[i].Group < all[j].Group })
	var pick *EnrollSecret
	var names []string
	for _, s := range all {
		names = append(names, s.Group)
		if (group == "" && pick == nil) || strings.EqualFold(s.Group, group) {
			pick = s
		}
	}
	if pick == nil {
		writeJSON(w, 404, map[string]any{"error": "groupe inconnu : " + group, "groups": names})
		return
	}
	a.Audit("root@"+hostnameOr("serveur")+" (local)", "127.0.0.1", "local.join_command", pick.Group, r.URL.Query().Get("for"))
	via := r.URL.Query().Get("via")
	if via != "" && !a.certCovers(via) {
		writeJSON(w, 400, map[string]any{"error": "nom non couvert par le certificat du serveur : " + via})
		return
	}
	c := a.joinCommandsVia(pick, via)
	if os := r.URL.Query().Get("os"); os == "linux" || os == "windows" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, c[os])
		return
	}
	writeJSON(w, 200, map[string]any{"group": pick.Group, "groups": names, "server": a.consoleURL(), "ca_sha256": a.caFP,
		"secret": pick.Secret, "linux": c["linux"], "windows": c["windows"]})
}

// apiLocalAgents lists the joined agents.
func (a *App) apiLocalAgents(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	out := []map[string]any{}
	for _, h := range a.Store.Hosts {
		out = append(out, map[string]any{"id": h.ID, "hostname": h.Hostname, "group": h.Group, "platform": h.Platform,
			"agent_version": h.AgentVersion, "enrolled_at": h.EnrolledAt, "last_seen": h.LastSeen, "online": hostOnline(h)})
	}
	a.Store.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["hostname"]) < fmt.Sprint(out[j]["hostname"]) })
	if r.URL.Query().Get("format") == "text" {
		// hostname, group, platform, version, online, last seen (tab-separated)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for _, h := range out {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%v\t%s\n", h["hostname"], h["group"], h["platform"], nz(fmt.Sprint(h["agent_version"]), "-"), h["online"], h["last_seen"].(time.Time).Local().Format("2006-01-02 15:04:05"))
		}
		return
	}
	writeJSON(w, 200, map[string]any{"agents": out})
}

// apiLocalSummary feeds the welcome message of the server host.
func (a *App) apiLocalSummary(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	total, online := len(a.Store.Hosts), 0
	for _, h := range a.Store.Hosts {
		if hostOnline(h) {
			online++
		}
	}
	open, critical := 0, 0
	for _, al := range a.Store.Alerts {
		switch al.Status {
		case "resolved", "false_positive", "authorized":
			continue
		}
		open++
		if al.Severity == "critical" {
			critical++
		}
	}
	a.Store.mu.RUnlock()
	if r.URL.Query().Get("format") == "env" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "SAF_VERSION=%q\nSAF_CONSOLE=%q\nSAF_AGENTS_TOTAL=%d\nSAF_AGENTS_ONLINE=%d\nSAF_ALERTS_OPEN=%d\nSAF_ALERTS_CRITICAL=%d\n", Version, a.consoleURL(), total, online, open, critical)
		return
	}
	writeJSON(w, 200, map[string]any{"version": Version, "console": a.consoleURL(), "agents_total": total, "agents_online": online,
		"alerts_open": open, "alerts_critical": critical, "at": time.Now().UTC()})
}

func hostnameOr(d string) string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return d
}
