// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — central management of the native agents:
// per-group policies (signed Ed25519), remote commands, telemetry, and
// immediate alerts when an agent is stopped or its local state is altered.

package saf

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// AgentPolicy mirrors the agent's Policy (internal/agent/policy.go).
type AgentPolicy struct {
	ScanMinutes   int      `json:"scan_minutes"`
	ScanMBps      int      `json:"scan_mbps"`
	HashMaxMB     int      `json:"hash_max_mb"`
	DebounceMs    int      `json:"debounce_ms"`
	WindowsAudit  string   `json:"windows_audit"`
	PausedUntil   int64    `json:"paused_until"`
	Tamper        bool     `json:"tamper_protection"`
	ExtraExcludes []string `json:"extra_excludes"`
	StatusSeconds int      `json:"status_seconds"`
	// advanced integrity and protection
	Locks          []string   `json:"locks"`                        // files made unmodifiable (globs)
	AutoRestore    bool       `json:"auto_restore"`                 // restore a protected file changed anyway
	RansomResponse string     `json:"ransomware_response"`          // alert | suspend | kill
	DecoyDirs      []string   `json:"decoy_dirs"`                   // directories receiving a decoy file
	NoOrigin       bool       `json:"no_origin_check"`              // disable package / Authenticode verification
	NoAssessment   bool       `json:"no_assessment"`                // disable the configuration assessment (CIS)
	AssessHours    int        `json:"assess_hours"`                 // assessment period (default 12 h)
	Databases      []DBTarget `json:"databases,omitempty"`          // database catalogs read by the agent
	ReadWatch      []string   `json:"read_watch,omitempty"`         // sensitive files whose reads are reported
	ReadAllow      []string   `json:"read_allow,omitempty"`         // legitimate readers (program globs)
	ShareScanMin   int        `json:"share_scan_minutes,omitempty"` // scan period of monitored paths on network shares
	UpdatedAt      time.Time  `json:"updated_at"`
	UpdatedBy      string     `json:"updated_by"`
}

// AgentCommand is a remote action queued for one host.
type AgentCommand struct {
	ID      string            `json:"id"`
	Kind    string            `json:"kind"`
	Args    map[string]string `json:"args,omitempty"`
	Issued  int64             `json:"issued"`
	Expires int64             `json:"expires"`
	By      string            `json:"by"`
	Status  string            `json:"status"` // pending | done | error | expired
	Detail  string            `json:"detail,omitempty"`
	DoneAt  int64             `json:"done_at,omitempty"`
}

func defaultAgentPolicy() AgentPolicy {
	return AgentPolicy{ScanMinutes: 60, ScanMBps: 40, HashMaxMB: 256, DebounceMs: 1500, WindowsAudit: "auto", Tamper: true, StatusSeconds: 60,
		AutoRestore: true, RansomResponse: "alert"}
}

// policyFor returns the effective policy of a host (group, else "*").
func (a *App) policyFor(h *Host) AgentPolicy {
	st := a.Settings()
	if p, ok := st.AgentPolicies[h.Group]; ok {
		return p
	}
	if p, ok := st.AgentPolicies["*"]; ok {
		return p
	}
	return defaultAgentPolicy()
}

// signedPolicy builds the policy document of a native agent. Caller holds s.mu.
func (a *App) signedPolicy(h *Host) (string, string) {
	p := a.policyFor(h)
	var cmds []AgentCommand
	for _, c := range h.AgentCommands {
		if c.Status == "pending" {
			args := c.Args
			if sealed := c.Args["content_sealed"]; sealed != "" {
				// rollback content: kept sealed on the server, clear only inside the signed policy
				args = map[string]string{}
				for k, v := range c.Args {
					if k != "content_sealed" {
						args[k] = v
					}
				}
				if b, err := a.unsealBytes(sealed); err == nil {
					args["content"] = base64.StdEncoding.EncodeToString(b)
				}
			}
			cmds = append(cmds, AgentCommand{ID: c.ID, Kind: c.Kind, Args: args, Issued: c.Issued, Expires: c.Expires, By: c.By})
		}
	}
	ver := int64(1)
	if !p.UpdatedAt.IsZero() {
		ver = p.UpdatedAt.Unix()
	}
	doc := map[string]any{"version": ver, "scan_minutes": p.ScanMinutes, "scan_mbps": p.ScanMBps, "hash_max_mb": p.HashMaxMB,
		"debounce_ms": p.DebounceMs, "windows_audit": p.WindowsAudit, "paused_until": p.PausedUntil, "tamper_protection": p.Tamper,
		"extra_excludes": p.ExtraExcludes, "status_seconds": p.StatusSeconds, "commands": cmds,
		"locks": p.Locks, "auto_restore": p.AutoRestore, "ransomware_response": nz(p.RansomResponse, "alert"), "decoy_dirs": p.DecoyDirs,
		"verify_origin": !p.NoOrigin, "servers": a.agentServers()}
	if len(p.Databases) > 0 {
		doc["databases"] = p.Databases
	}
	if p.ShareScanMin > 0 {
		doc["share_scan_minutes"] = p.ShareScanMin
	}
	if len(p.ReadWatch) > 0 {
		doc["read_watch"], doc["read_allow"] = p.ReadWatch, p.ReadAllow
	}
	if as := a.assessmentFor(h, p); as != nil {
		doc["assessment"] = as
	}
	raw, _ := json.Marshal(doc)
	return string(raw), base64.StdEncoding.EncodeToString(ed25519.Sign(a.signKey, raw))
}

func (a *App) signingKeyB64() string {
	return base64.StdEncoding.EncodeToString(a.signKey.Public().(ed25519.PublicKey))
}

// ---------------------------------------------------------------- telemetry & acks

// onAgentStatus records telemetry. Caller holds s.mu; returns alerts to send.
func (a *App) onAgentStatus(h *Host, row map[string]any) []*Alert {
	prevState := str(h.AgentStatus["state"])
	h.AgentStatus, h.AgentStatusAt = row, time.Now().UTC()
	var out []*Alert
	if str(row["state"]) == "stopping" && prevState != "stopping" && !a.plannedDowntime(h) {
		out = append(out, a.agentAlert(h, "Arrêt du service de l'agent", "agent:stop",
			fmt.Sprintf("Le service de l'agent de %s a été arrêté (arrêt propre signalé par l'agent). Hors fenêtre de maintenance, un arrêt de l'outil de surveillance doit être justifié : c'est une technique classique avant une compromission (désactivation des défenses).", h.Hostname),
			[]string{"Vérifier qui a arrêté le service (journal système, session d'administration).", "Le redémarrer ; l'agent rapportera au redémarrage toute modification faite pendant l'arrêt.", "Activer la protection contre l'arrêt dans la politique du groupe."}, 75))
	}
	if row["state_tampered"] == true && !h.AgentTamperAlerted {
		h.AgentTamperAlerted = true
		out = append(out, a.agentAlert(h, "Intégrité locale de l'agent altérée", "agent:tamper",
			fmt.Sprintf("L'agent de %s a détecté une altération de son état d'intégrité local ou une politique non signée par la plateforme. Quelqu'un a tenté de masquer des modifications ou de reconfigurer l'agent hors de la console.", h.Hostname),
			[]string{"Traiter comme un incident de sécurité : l'hôte est probablement compromis.", "Comparer l'hôte à sa référence signée (contrôle de dérive) : l'état local a été réappris.", "Examiner les comptes à privilèges et les sessions récentes."}, 95))
	}
	if str(row["state"]) == "running" && prevState == "stopping" {
		h.AgentTamperAlerted = false
	}
	return out
}

func (a *App) agentAlert(h *Host, title, path, summary string, actions []string, risk int) *Alert {
	now := time.Now().UTC()
	sev := "high"
	if risk >= 90 {
		sev = "critical"
	}
	al := &Alert{ID: newID("alr"), Seq: a.nextAlertSeq(), CreatedAt: now, UpdatedAt: now, HostID: h.ID, Hostname: h.Hostname, Group: h.Group,
		Title: title, Path: path, Category: "Intégrité de l'agent", Severity: sev, Risk: risk, Status: "new", Count: 1, Mitre: []string{"T1562.001"}, Kind: "health"}
	al.Analysis = &Analysis{Verdict: "suspicious", Confidence: 70, GeneratedBy: "agent:gestion", GeneratedAt: now, Summary: summary, Actions: actions}
	a.Store.Alerts[al.ID] = al
	a.Store.Put("alerts", al.ID, al)
	return al
}

// onAgentAck records the result of a command. Caller holds s.mu.
func (a *App) onAgentAck(h *Host, row map[string]any) {
	id := str(row["id"])
	for i := range h.AgentCommands {
		c := &h.AgentCommands[i]
		if c.ID == id {
			c.Status, c.Detail, c.DoneAt = nz(str(row["status"]), "done"), str(row["detail"]), time.Now().Unix()
			delete(c.Args, "content_sealed") // a rollback's content is not kept once applied
		}
	}
	// keep the 40 most recent commands
	if len(h.AgentCommands) > 40 {
		h.AgentCommands = h.AgentCommands[len(h.AgentCommands)-40:]
	}
}

// ---------------------------------------------------------------- API

func (a *App) apiAgentPolicies(w http.ResponseWriter, r *http.Request) {
	st := a.Settings()
	groups := map[string]bool{"*": true}
	a.Store.mu.RLock()
	for _, h := range a.Store.Hosts {
		if !h.Virtual {
			groups[h.Group] = true
		}
	}
	a.Store.mu.RUnlock()
	out := map[string]AgentPolicy{}
	for g := range groups {
		if p, ok := st.AgentPolicies[g]; ok {
			out[g] = p
		}
	}
	if _, ok := out["*"]; !ok {
		out["*"] = defaultAgentPolicy()
	}
	writeJSON(w, 200, map[string]any{"policies": out, "groups": keys(groups)})
}

func policyWeakening(cur, nw AgentPolicy) []string {
	var w []string
	if cur.Tamper && !nw.Tamper {
		w = append(w, "protection contre l'arrêt levée")
	}
	if cur.WindowsAudit != "off" && nw.WindowsAudit == "off" {
		w = append(w, "attribution Windows désactivée")
	}
	if nw.PausedUntil > time.Now().Unix() && nw.PausedUntil != cur.PausedUntil {
		w = append(w, "surveillance suspendue jusqu'au "+time.Unix(nw.PausedUntil, 0).Format("02/01 15:04"))
	}
	if nw.ScanMinutes > cur.ScanMinutes*4 && nw.ScanMinutes > 240 {
		w = append(w, fmt.Sprintf("analyse de rattrapage espacée (%d min)", nw.ScanMinutes))
	}
	if len(nw.ExtraExcludes) > len(cur.ExtraExcludes) {
		w = append(w, "exclusions ajoutées")
	}
	if removed := missingFrom(cur.Locks, nw.Locks); len(removed) > 0 {
		w = append(w, "protection retirée : "+strings.Join(removed, ", "))
	}
	if cur.AutoRestore && !nw.AutoRestore && len(nw.Locks) > 0 {
		w = append(w, "restauration automatique désactivée")
	}
	if rank := map[string]int{"": 0, "alert": 0, "suspend": 1, "kill": 2}; rank[nw.RansomResponse] < rank[cur.RansomResponse] {
		w = append(w, "réponse au rançongiciel réduite à « "+nz(nw.RansomResponse, "alert")+" »")
	}
	if removed := missingFrom(cur.DecoyDirs, nw.DecoyDirs); len(removed) > 0 {
		w = append(w, "fichiers leurres retirés : "+strings.Join(removed, ", "))
	}
	if !cur.NoOrigin && nw.NoOrigin {
		w = append(w, "vérification de l'origine des fichiers désactivée")
	}
	if removed := missingFrom(cur.ReadWatch, nw.ReadWatch); len(removed) > 0 {
		w = append(w, "surveillance des lectures retirée : "+strings.Join(removed, ", "))
	}
	if added := missingFrom(nw.ReadAllow, cur.ReadAllow); len(added) > 0 {
		w = append(w, "lecteurs autorisés ajoutés : "+strings.Join(added, ", "))
	}
	var names []string
	for _, d := range nw.Databases {
		names = append(names, d.Name)
	}
	for _, d := range cur.Databases {
		if !contains(names, d.Name) {
			w = append(w, "surveillance de la base « "+d.Name+" » retirée")
		}
	}
	if !cur.NoAssessment && nw.NoAssessment {
		w = append(w, "évaluation de la configuration (CIS) désactivée")
	}
	return w
}

func (a *App) apiAgentPolicySave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Group  string      `json:"group"`
		Policy AgentPolicy `json:"policy"`
	}
	if readJSON(r, &req) != nil || strings.TrimSpace(req.Group) == "" {
		bad(w, "groupe et politique requis")
		return
	}
	p := req.Policy
	if p.WindowsAudit != "off" {
		p.WindowsAudit = "auto"
	}
	p.ScanMinutes, p.ScanMBps = clamp(nz0(p.ScanMinutes, 60), 5, 10080), clamp(nz0(p.ScanMBps, 40), 1, 2000)
	p.HashMaxMB, p.DebounceMs = clamp(nz0(p.HashMaxMB, 256), 1, 4096), clamp(nz0(p.DebounceMs, 1500), 100, 60000)
	p.StatusSeconds = clamp(nz0(p.StatusSeconds, 60), 15, 3600)
	p.AssessHours = clamp(nz0(p.AssessHours, 12), 1, 168)
	var derr error
	if p.Databases, derr = cleanDBTargets(p.Databases); derr != nil {
		bad(w, derr.Error())
		return
	}
	if p.PausedUntil > 0 && p.PausedUntil > time.Now().Add(72*time.Hour).Unix() {
		bad(w, "suspension limitée à 72 heures")
		return
	}
	var ex []string
	for _, e := range p.ExtraExcludes {
		if e = strings.TrimSpace(e); e != "" {
			ex = append(ex, e)
		}
	}
	p.ExtraExcludes = ex
	p.Locks, p.DecoyDirs = cleanList(p.Locks, 200), cleanList(p.DecoyDirs, 50)
	p.ReadWatch, p.ReadAllow = cleanList(p.ReadWatch, 500), cleanList(p.ReadAllow, 200)
	if p.ShareScanMin != 0 {
		p.ShareScanMin = clamp(p.ShareScanMin, 1, 1440)
	}
	switch p.RansomResponse {
	case "alert", "suspend", "kill":
	default:
		p.RansomResponse = "alert"
	}
	cur := defaultAgentPolicy()
	if c, ok := a.Settings().AgentPolicies[req.Group]; ok {
		cur = c
	}
	if weak := policyWeakening(cur, p); len(weak) > 0 && a.needsFourEyes(r) {
		a.fileApproval(w, r, "agent.policy.weaken", "Politique d'agent « "+req.Group+" » : "+strings.Join(weak, ", "), req)
		return
	}
	p.UpdatedAt, p.UpdatedBy = time.Now().UTC(), actor(r)
	a.Store.mu.Lock()
	st := *a.Settings()
	np := map[string]AgentPolicy{}
	for k, v := range st.AgentPolicies {
		np[k] = v
	}
	np[req.Group] = p
	st.AgentPolicies = np
	a.publishSettings(&st)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "agent.policy", req.Group, fmt.Sprintf("analyse %d min, %d Mo/s, audit Windows %s, protection %v, exclusions %d, fichiers verrouillés %d, restauration %v, rançongiciel %s, leurres %d, origine %v",
		p.ScanMinutes, p.ScanMBps, p.WindowsAudit, p.Tamper, len(p.ExtraExcludes), len(p.Locks), p.AutoRestore, p.RansomResponse, len(p.DecoyDirs), !p.NoOrigin))
	writeJSON(w, 200, p)
}

var commandRole = map[string]string{"scan": "analyst", "diagnostics": "analyst", "assess": "analyst", "db_snapshot": "analyst", "restart": "admin", "upgrade": "admin", "restore_audit": "admin", "unprotect": "admin"}

// upgradeArgs points the agents at the binaries published in <data>/dist,
// with their SHA-256 inside the signed command.
func (a *App) upgradeArgs() (map[string]string, error) {
	args := map[string]string{"version": Version}
	for _, p := range []struct{ plat, file string }{{"linux/amd64", "sentinel-fim-agent-bin-linux-amd64"}, {"linux/arm64", "sentinel-fim-agent-bin-linux-arm64"},
		{"windows/amd64", "sentinel-fim-agent-bin-windows-amd64.exe"}} {
		path, ok := a.distPath(p.file)
		if !ok {
			continue
		}
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		h := sha256.New()
		io.Copy(h, f)
		f.Close()
		args["url:"+p.plat], args["sha256:"+p.plat] = "/download/"+p.file, hex.EncodeToString(h.Sum(nil))
	}
	if len(args) == 1 {
		return nil, fmt.Errorf("aucun binaire d'agent publié dans %s (build-native-agent.sh)", filepath.Join(a.Cfg.DataDir, "dist"))
	}
	if vp, ok := a.distPath("sentinel-fim-agent-bin.version"); ok {
		if v, err := os.ReadFile(vp); err == nil {
			args["version"] = strings.TrimSpace(string(v))
		}
	}
	return args, nil
}

func (a *App) apiAgentCommand(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind  string   `json:"kind"`
		Hosts []string `json:"hosts"`
		Group string   `json:"group"`
		// upgrade only within the same minor line (x.y.Z): security and
		// corrections, no new functionality (CRA Annex I Part II (2))
		SecurityOnly bool `json:"security_only"`
	}
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	if id := r.PathValue("id"); id != "" {
		req.Hosts = []string{id}
	}
	role, ok := commandRole[req.Kind]
	if !ok {
		bad(w, "commande inconnue")
		return
	}
	if u := userFrom(r); roleRank[u.Role] < roleRank[role] {
		writeJSON(w, 403, map[string]any{"error": "droits insuffisants pour cette commande"})
		return
	}
	if (req.Kind == "unprotect" || req.Kind == "restore_audit") && a.needsFourEyes(r) {
		a.fileApproval(w, r, "agent.command."+req.Kind, fmt.Sprintf("Commande « %s » sur %s", req.Kind, nz(req.Group, strings.Join(req.Hosts, ", "))), req)
		return
	}
	var args map[string]string
	if req.Kind == "upgrade" {
		var err error
		if args, err = a.upgradeArgs(); err != nil {
			bad(w, err.Error())
			return
		}
		if req.SecurityOnly {
			args["channel"] = "security"
		}
	}
	now := time.Now()
	n, skipped, unknown := 0, 0, 0
	a.Store.mu.Lock()
	for _, h := range a.Store.Hosts {
		if h.AgentKind != "native" || (len(req.Hosts) > 0 && !contains(req.Hosts, h.ID)) || (req.Group != "" && h.Group != req.Group) || (len(req.Hosts) == 0 && req.Group == "") {
			continue
		}
		if req.Kind == "upgrade" && req.SecurityOnly && !securityOnlyEligible(h.AgentVersion, args["version"]) {
			if minorLine(h.AgentVersion) == "" {
				unknown++ // version not reported yet: cannot prove it is the same line
			} else {
				skipped++ // another minor line: a functional upgrade, not a security update
			}
			continue
		}
		h.AgentCommands = append(h.AgentCommands, AgentCommand{ID: newID("cmd"), Kind: req.Kind, Args: args, Issued: now.Unix(), Expires: now.Add(24 * time.Hour).Unix(), By: actor(r), Status: "pending"})
		a.Store.Put("hosts", h.ID, h)
		n++
	}
	a.Store.mu.Unlock()
	if n == 0 {
		if skipped+unknown > 0 {
			bad(w, fmt.Sprintf("mise à jour de sécurité impossible : la version publiée %s n'est pas sur la même ligne x.y que %d agent(s) (mise à jour fonctionnelle) ; version inconnue pour %d agent(s)", args["version"], skipped, unknown))
			return
		}
		bad(w, "aucun agent natif ciblé")
		return
	}
	detail := fmt.Sprintf("%d agent(s)", n)
	if req.SecurityOnly {
		detail += fmt.Sprintf(", sécurité uniquement (%d hors ligne x.y, %d de version inconnue, écartés)", skipped, unknown)
	}
	a.Audit(actor(r), clientIP(r), "agent.command."+req.Kind, nz(req.Group, strings.Join(req.Hosts, ",")), detail)
	writeJSON(w, 200, map[string]any{"queued": n, "skipped": skipped, "unknown_version": unknown})
}

func (a *App) apiAgentFleet(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.RLock()
	defer a.Store.mu.RUnlock()
	var out []map[string]any
	for _, h := range a.Store.Hosts {
		if h.AgentKind != "native" {
			continue
		}
		out = append(out, map[string]any{"id": h.ID, "hostname": h.Hostname, "group": h.Group, "platform": h.Platform, "status": h.AgentStatus,
			"status_at": h.AgentStatusAt, "online": hostOnline(h), "policy": a.policyFor(h).UpdatedAt})
	}
	sort.Slice(out, func(i, j int) bool { return str(out[i]["hostname"]) < str(out[j]["hostname"]) })
	writeJSON(w, 200, out)
}

// onAgentStatusLog keeps the warnings and errors an osquery agent reports
// about itself (status log), and raises a health alert for a new error: an
// agent that cannot work (unsafe permissions, refused configuration, failing
// event publisher) must not stay silent until the next audit.
func (a *App) onAgentStatusLog(h *Host, data []json.RawMessage) {
	var created []*Alert
	a.Store.mu.Lock()
	for _, raw := range data {
		var st struct {
			Severity json.RawMessage `json:"severity"`
			Message  string          `json:"message"`
			Filename string          `json:"filename"`
			Line     json.RawMessage `json:"line"`
		}
		if json.Unmarshal(raw, &st) != nil || st.Message == "" {
			continue
		}
		sev := 0
		fmt.Sscan(strings.Trim(string(st.Severity), `"`), &sev)
		if sev < 1 {
			continue
		}
		msg := st.Message
		if len(msg) > 500 {
			msg = msg[:500] + "…"
		}
		line := AgentLogLine{At: time.Now().UTC(), Severity: sev, Message: msg, Where: st.Filename + ":" + strings.Trim(string(st.Line), `"`)}
		seen := false
		for _, l := range h.AgentLog {
			if l.Message == msg && time.Since(l.At) < 24*time.Hour {
				seen = true
			}
		}
		h.AgentLog = append(h.AgentLog, line)
		if len(h.AgentLog) > 30 {
			h.AgentLog = h.AgentLog[len(h.AgentLog)-30:]
		}
		if sev >= 2 && !seen {
			created = append(created, a.agentAlert(h, "Erreur signalée par l'agent", "agent:erreur",
				fmt.Sprintf("L'agent de %s signale une erreur qui peut l'empêcher de surveiller l'hôte : « %s ».", h.Hostname, msg),
				[]string{"Corriger la cause indiquée (droits des fichiers de l'agent, configuration, capteur).", "Vérifier dans la fiche de l'hôte que l'agent reste en ligne et transmet des événements.", "Rejouer le contrôle de recette de l'agent sur l'hôte."}, 70))
		}
	}
	a.Store.Put("hosts", h.ID, h)
	a.Store.mu.Unlock()
	if len(created) > 0 {
		a.afterAlerts(created, a.Settings())
	}
}

func missingFrom(old, nw []string) []string {
	set := map[string]bool{}
	for _, x := range nw {
		set[x] = true
	}
	var out []string
	for _, x := range old {
		if !set[x] {
			out = append(out, x)
		}
	}
	return out
}

func cleanList(in []string, max int) []string {
	var out []string
	seen := map[string]bool{}
	for _, x := range in {
		if x = strings.TrimSpace(x); x != "" && !seen[x] && len(out) < max {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// apiInventoryCheck lists the inventoried directories of a host now.
func (a *App) apiInventoryCheck(w http.ResponseWriter, r *http.Request) {
	n, err := a.CheckInventories(r.PathValue("id"), actor(r))
	if err != nil {
		bad(w, err.Error())
		return
	}
	if n == 0 {
		bad(w, "aucun inventaire de répertoire dans les profils de cet hôte")
		return
	}
	a.Audit(actor(r), clientIP(r), "inventory.check", r.PathValue("id"), fmt.Sprintf("%d répertoire(s)", n))
	writeJSON(w, 202, map[string]any{"queries": n})
}

// autoInventory checks each host with directory inventories once a day.
func (a *App) autoInventory() {
	a.Store.mu.Lock()
	var due []string
	for _, h := range a.Store.Hosts {
		if time.Since(h.InventoryCheckedAt) < 24*time.Hour || time.Since(h.LastSeen) > time.Hour {
			continue
		}
		for _, p := range a.profilesFor(h) {
			if len(p.Inventories) > 0 {
				due = append(due, h.ID)
				break
			}
		}
	}
	a.Store.mu.Unlock()
	for _, id := range due {
		a.CheckInventories(id, "system")
	}
}
