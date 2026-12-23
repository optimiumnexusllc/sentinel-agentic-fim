// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Implementation of the osquery TLS remote API (enroll, config, logger,
// distributed, carver). The endpoint agent is the unmodified upstream osquery
// daemon (Apache-2.0), installed under the product's brand.

package saf

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const agentMaxBody = 32 << 20

func readJSON(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, agentMaxBody)).Decode(v)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

var nodeInvalid = map[string]any{"node_invalid": true}

// agentHost authenticates an osquery request. Caller must NOT hold s.mu.
func (a *App) agentHost(r *http.Request, bodyKey string) *Host {
	key := bodyKey
	if key == "" {
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "NodeKey ") {
			key = strings.TrimPrefix(h, "NodeKey ")
		}
	}
	if key == "" {
		return nil
	}
	a.Store.mu.Lock()
	defer a.Store.mu.Unlock()
	h := a.Store.HostByNodeKey(hashSecret(key))
	if h != nil {
		h.LastSeen = time.Now().UTC()
		h.IP = clientIP(r)
	}
	return h
}

func (a *App) secretByValue(v string) *EnrollSecret {
	for _, s := range a.Store.Secrets {
		if !s.Revoked && constEq(s.Secret, strings.TrimSpace(v)) {
			return s
		}
	}
	return nil
}

func mapPlatform(p, like string) string {
	p, like = strings.ToLower(p), strings.ToLower(like)
	switch {
	case p == "windows" || like == "windows":
		return "windows"
	case p == "darwin" || like == "darwin":
		return "darwin"
	}
	return "linux"
}

func (a *App) osqEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnrollSecret   string                    `json:"enroll_secret"`
		HostIdentifier string                    `json:"host_identifier"`
		HostDetails    map[string]map[string]any `json:"host_details"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, 400, nodeInvalid)
		return
	}
	s := a.Store
	s.mu.Lock()
	sec := a.secretByValue(req.EnrollSecret)
	if sec == nil || req.HostIdentifier == "" {
		s.mu.Unlock()
		a.Audit("agent", clientIP(r), "agent.enroll.denied", req.HostIdentifier, "secret d'enrôlement invalide")
		writeJSON(w, 200, nodeInvalid)
		return
	}
	var h *Host
	for _, x := range s.Hosts {
		if x.HostIdentifier == req.HostIdentifier {
			h = x
			break
		}
	}
	isNew := h == nil
	if isNew {
		h = &Host{ID: newID("hst"), HostIdentifier: req.HostIdentifier, EnrolledAt: time.Now().UTC(), Criticality: 3, Tags: []string{}}
	}
	si, ov, oi := req.HostDetails["system_info"], req.HostDetails["os_version"], req.HostDetails["osquery_info"]
	h.Hostname = nz(str(si["hostname"]), nz(str(si["computer_name"]), req.HostIdentifier))
	h.Platform = mapPlatform(str(ov["platform"]), str(ov["platform_like"]))
	h.OSName, h.OSVersion = str(ov["name"]), str(ov["version"])
	h.AgentVersion = str(oi["version"])
	h.AgentKind = "osquery"
	if str(oi["agent"]) == "sentinel-native" {
		h.AgentKind = "native"
	}
	h.CPU, h.HardwareModel, h.MemoryBytes = str(si["cpu_brand"]), str(si["hardware_model"]), atoi64(si["physical_memory"])
	if h.Group == "" || isNew {
		h.Group = sec.Group
	}
	key := randToken(32)
	if h.NodeKeyHash != "" {
		delete(s.nodeKeys, h.NodeKeyHash)
	}
	h.NodeKeyHash = hashSecret(key)
	h.LastSeen, h.IP = time.Now().UTC(), clientIP(r)
	s.Hosts[h.ID] = h
	s.IndexNodeKey(h.NodeKeyHash, h.ID)
	s.Put("hosts", h.ID, h)
	s.mu.Unlock()
	a.Audit("agent", h.IP, "agent.enroll", h.Hostname, fmt.Sprintf("groupe=%s plateforme=%s agent=%s nouveau=%v", h.Group, h.Platform, h.AgentVersion, isNew))
	if a.Settings().AutoBaseline {
		go a.autoBaseline(h.ID)
	}
	a.hub.Publish("host", h)
	a.clusterCommit() // the agent erases its secret: its key must survive a failover
	writeJSON(w, 200, map[string]any{"node_key": key, "node_invalid": false, "sentinel_signing_key": a.signingKeyB64()})
}

func catKey(label string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(label) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			sb.WriteRune(r)
		} else if sb.Len() > 0 && !strings.HasSuffix(sb.String(), "_") {
			sb.WriteByte('_')
		}
	}
	return strings.Trim(sb.String(), "_")
}

// osqueryConfig builds the per-host configuration. Caller holds s.mu.
func (a *App) osqueryConfig(h *Host) map[string]any {
	filePaths, excludes := map[string][]string{}, map[string][]string{}
	var registry, logs []string
	for _, p := range a.profilesFor(h) {
		logs = append(logs, p.LogPaths...)
		for _, ps := range p.Paths {
			k := catKey(ps.Category)
			if k == "" {
				k = "fim"
			}
			if !contains(filePaths[k], ps.Path) {
				filePaths[k] = append(filePaths[k], ps.Path)
			}
			for _, x := range p.Excludes {
				if !contains(excludes[k], x) {
					excludes[k] = append(excludes[k], x)
				}
			}
		}
		registry = append(registry, p.Registry...)
	}
	for k := range filePaths {
		sort.Strings(filePaths[k])
	}
	schedule := map[string]any{
		"saf_inventory": map[string]any{"query": "SELECT s.hostname, s.cpu_brand, s.physical_memory, s.hardware_model, o.name AS os_name, o.version AS os_version FROM system_info s, os_version o;", "interval": 3600, "snapshot": true},
	}
	if h.Platform == "windows" {
		schedule["saf_fim"] = map[string]any{"query": "SELECT * FROM ntfs_journal_events;", "interval": 20, "removed": false}
		if len(registry) > 0 {
			var conds []string
			for _, k := range uniq(registry) {
				conds = append(conds, "path LIKE "+sqlQuote(k))
			}
			schedule["saf_registry"] = map[string]any{"query": "SELECT path, name, type, data, mtime FROM registry WHERE " + strings.Join(conds, " OR ") + ";", "interval": 300}
		}
	} else {
		schedule["saf_fim"] = map[string]any{"query": "SELECT * FROM file_events;", "interval": 20, "removed": false}
		if h.Platform == "linux" {
			schedule["saf_fim_proc"] = map[string]any{"query": "SELECT * FROM process_file_events;", "interval": 20, "removed": false}
		}
		if len(logs) > 0 {
			schedule["saf_logs"] = map[string]any{"query": logSnapshotSQL(logs), "interval": 120, "snapshot": true}
		}
	}
	cfg := map[string]any{
		"options":       map[string]any{"schedule_splay_percent": 10, "events_expiry": 3600, "events_max": 100000},
		"file_paths":    filePaths,
		"exclude_paths": excludes,
		"schedule":      schedule,
	}
	if h.AgentKind == "native" {
		// the native agent reads its scope directly (sent only to it)
		pol, sig := a.signedPolicy(h)
		cfg["sentinel"] = map[string]any{"registry": uniq(registry), "log_paths": uniq(logs), "scan_minutes": a.policyFor(h).ScanMinutes,
			"policy": pol, "policy_sig": sig, "signing_key": a.signingKeyB64()}
	}
	return cfg
}

func (a *App) osqConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeKey string  `json:"node_key"`
		Etag    *string `json:"etag"`
	}
	readJSON(r, &req)
	h := a.agentHost(r, req.NodeKey)
	if h == nil {
		writeJSON(w, 200, nodeInvalid)
		return
	}
	a.Store.mu.Lock()
	cfg := a.osqueryConfig(h)
	// persisted at most every 10 minutes: thousands of agents poll every few seconds
	if time.Since(h.LastConfigAt) > 10*time.Minute {
		a.Store.Put("hosts", h.ID, h)
	}
	h.LastConfigAt = time.Now().UTC()
	a.Store.mu.Unlock()
	raw, _ := json.Marshal(cfg)
	etag := sha256Hex(raw)[:32]
	if req.Etag == nil {
		writeJSON(w, 200, cfg)
		return
	}
	if *req.Etag != "" && *req.Etag == etag {
		writeJSON(w, 200, map[string]any{"etag": "ok"})
		return
	}
	cfg["etag"] = etag
	cfg["node_invalid"] = false
	writeJSON(w, 200, cfg)
}

type osqResult struct {
	Name           string           `json:"name"`
	HostIdentifier string           `json:"hostIdentifier"`
	UnixTime       any              `json:"unixTime"`
	Action         string           `json:"action"`
	Columns        map[string]any   `json:"columns"`
	Snapshot       []map[string]any `json:"snapshot"`
	DiffResults    *struct {
		Added   []map[string]any `json:"added"`
		Removed []map[string]any `json:"removed"`
	} `json:"diffResults"`
}

func (a *App) osqLog(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeKey string            `json:"node_key"`
		LogType string            `json:"log_type"`
		Data    []json.RawMessage `json:"data"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, 400, map[string]any{"error": "bad json"})
		return
	}
	h := a.agentHost(r, req.NodeKey)
	if h == nil {
		writeJSON(w, 200, nodeInvalid)
		return
	}
	if req.LogType == "status" {
		a.onAgentStatusLog(h, req.Data)
		writeJSON(w, 200, map[string]any{"node_invalid": false})
		return
	}
	if req.LogType != "result" {
		writeJSON(w, 200, map[string]any{"node_invalid": false})
		return
	}
	var evs []*Event
	for _, raw := range req.Data {
		var res osqResult
		if json.Unmarshal(raw, &res) != nil {
			continue
		}
		type row struct {
			action string
			cols   map[string]any
		}
		var rows []row
		switch {
		case res.Columns != nil:
			rows = append(rows, row{res.Action, res.Columns})
		case res.DiffResults != nil:
			for _, c := range res.DiffResults.Added {
				rows = append(rows, row{"added", c})
			}
			for _, c := range res.DiffResults.Removed {
				rows = append(rows, row{"removed", c})
			}
		case res.Snapshot != nil:
			for _, c := range res.Snapshot {
				rows = append(rows, row{"snapshot", c})
			}
		}
		for _, rw := range rows {
			switch {
			case strings.HasSuffix(res.Name, "saf_fim"):
				if h.Platform == "windows" {
					if e := normNTFS(rw.cols); e != nil {
						evs = append(evs, e)
					}
				} else if rw.action != "removed" {
					if e := normFileEvent(rw.cols); e != nil {
						evs = append(evs, e)
					}
				}
			case strings.HasSuffix(res.Name, "saf_agent_status"):
				a.Store.mu.Lock()
				created := a.onAgentStatus(h, rw.cols)
				a.Store.Put("hosts", h.ID, h)
				a.Store.mu.Unlock()
				if len(created) > 0 {
					for _, al := range created {
						a.Audit("agent", h.IP, "agent.alert", h.Hostname, al.Title)
					}
					a.afterAlerts(created, a.Settings())
				}
			case strings.HasSuffix(res.Name, "saf_agent_cmd"):
				a.Store.mu.Lock()
				a.onAgentAck(h, rw.cols)
				a.Store.Put("hosts", h.ID, h)
				a.Store.mu.Unlock()
				a.Audit("agent", h.IP, "agent.command.result", h.Hostname, str(rw.cols["kind"])+" : "+str(rw.cols["status"])+" — "+str(rw.cols["detail"]))
			case strings.HasSuffix(res.Name, "saf_attest"):
				a.Store.mu.Lock()
				created := a.onAttestation(h, rw.cols)
				a.Store.mu.Unlock()
				if len(created) > 0 {
					a.afterAlerts(created, a.Settings())
				}
			case strings.HasSuffix(res.Name, "saf_scm"):
				a.onAssessment(h, rw.cols)
			case strings.HasSuffix(res.Name, "saf_native"):
				if e := normNative(rw.cols); e != nil {
					evs = append(evs, e)
				}
			case strings.HasSuffix(res.Name, "saf_fim_proc"):
				if rw.action != "removed" {
					if e := normProcFileEvent(rw.cols); e != nil {
						evs = append(evs, e)
					}
				}
			case strings.HasSuffix(res.Name, "saf_logs"):
				if e := normLogSnapshot(h.ID, rw.cols); e != nil {
					evs = append(evs, e)
				}
			case strings.HasSuffix(res.Name, "saf_registry"):
				evs = append(evs, normRegistry(rw.action, rw.cols, unixToTime(res.UnixTime)))
			case strings.HasSuffix(res.Name, "saf_inventory"):
				a.Store.mu.Lock()
				h.Hostname = nz(str(rw.cols["hostname"]), h.Hostname)
				h.CPU, h.HardwareModel = nz(str(rw.cols["cpu_brand"]), h.CPU), nz(str(rw.cols["hardware_model"]), h.HardwareModel)
				h.OSName, h.OSVersion = nz(str(rw.cols["os_name"]), h.OSName), nz(str(rw.cols["os_version"]), h.OSVersion)
				if m := atoi64(rw.cols["physical_memory"]); m > 0 {
					h.MemoryBytes = m
				}
				a.Store.Put("hosts", h.ID, h)
				a.Store.mu.Unlock()
			}
		}
	}
	a.enrichIdentities(evs) // directory lookups: network I/O, never under the store lock
	a.processEvents(h, evs)
	writeJSON(w, 200, map[string]any{"node_invalid": false})
}

func normFileEvent(c map[string]any) *Event {
	p := str(c["target_path"])
	if p == "" {
		return nil
	}
	act := map[string]string{"CREATED": "created", "UPDATED": "modified", "DELETED": "deleted", "ATTRIBUTES_MODIFIED": "attributes",
		"MOVED_FROM": "moved", "MOVED_TO": "moved", "ACCESSED": "read", "OPENED": "read"}[str(c["action"])]
	if act == "" {
		act = "modified"
	}
	return &Event{Source: "osquery", Path: p, Action: act, RawAction: str(c["action"]), SHA256: str(c["sha256"]),
		Size: atoi64(c["size"]), Mode: str(c["mode"]), UID: str(c["uid"]), TS: unixToTime(c["time"])}
}

// normNative maps events of the native SENTINEL agent (already attributed
// and hashed on the endpoint, with the previous fingerprint).
func normNative(c map[string]any) *Event {
	p := str(c["path"])
	act := str(c["action"])
	if p == "" || act == "" {
		return nil
	}
	s := str(c["source"])
	src, raw := "agent", s
	switch {
	case s == "db":
		src, raw = "db", "catalogue de la base de données"
	case strings.Contains(s, "fanotify"):
		src = "agent:fanotify"
	case s == "rdcw":
		src = "agent:ntfs"
	case s == "rdcw+audit":
		src = "agent:ntfs+audit"
	case s == "start":
		src, raw = "agent:scan", "constaté au démarrage de l'agent (modification faite pendant son arrêt)"
	case s == "share":
		src, raw = "agent:share", "constaté par l'analyse du partage réseau (NAS)"
	case s == "scan":
		src, raw = "agent:scan", "constaté par l'analyse périodique d'intégrité"
	case s == "agent:protection":
		src, raw = "agent:protection", "écriture refusée par la protection du fichier"
	}
	if op := str(c["operation"]); op != "" {
		raw = strings.TrimSpace(raw + " · " + op)
	}
	e := &Event{Source: src, Path: p, OldPath: str(c["old_path"]), Action: act, RawAction: raw, SHA256: str(c["sha256"]), PrevSHA256: str(c["prev_sha256"]),
		Size: atoi64(c["size"]), Mode: str(c["mode"]), UID: str(c["uid"]), Process: str(c["process"]), PID: atoi64(c["pid"]),
		ParentProc: str(c["parent"]), Cmdline: str(c["cmdline"]), User: str(c["user"]), TS: unixToTime(c["time"]),
		Container: str(c["container"]), ProcessSHA: strings.ToLower(str(c["process_sha256"])), Identity: identityFrom(c["identity"])}
	advancedFrom(e, c)
	e.content, e.prevContent = str(c["content"]), str(c["prev_content"])
	if c["pod"] != nil {
		var p PodInfo
		if decodeInto(c["pod"], &p) && (p.Pod != "" || p.Container != "" || p.Image != "") {
			e.Pod = &p
		}
	}
	return e
}

// decodeInto re-decodes an object of a native agent event into a typed value.
func decodeInto(v any, out any) bool {
	if v == nil {
		return false
	}
	b, err := json.Marshal(v)
	return err == nil && string(b) != "null" && json.Unmarshal(b, out) == nil
}

// advancedFrom decodes the advanced integrity fields of a native agent event.
func advancedFrom(e *Event, c map[string]any) {
	decodeInto(c["changes"], &e.Changes)
	decodeInto(c["findings"], &e.Findings)
	var m, pm FileMeta
	if decodeInto(c["meta"], &m) {
		e.Meta = &m
	}
	if decodeInto(c["prev_meta"], &pm) {
		e.PrevMeta = &pm
	}
	var pk PackageCheck
	if decodeInto(c["package"], &pk) && pk.Status != "" {
		e.Package = &pk
	}
	var sg SignatureCheck
	if decodeInto(c["signature"], &sg) && sg.Status != "" {
		e.Signature = &sg
	}
	var rw RansomEvidence
	if decodeInto(c["ransomware"], &rw) && rw.Trigger != "" {
		e.Ransom = &rw
	}
	if e.Action == "blocked" {
		e.Blocked = true
	}
}

// identityFrom decodes the identity object of a native agent event.
func identityFrom(v any) *UserIdentity {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil
	}
	b, _ := json.Marshal(m)
	var id UserIdentity
	if json.Unmarshal(b, &id) != nil || (id.Account == "" && id.ID == "") {
		return nil
	}
	return &id
}

func normProcFileEvent(c map[string]any) *Event {
	p := str(c["path"])
	if p == "" {
		return nil
	}
	op := strings.ToLower(str(c["operation"]))
	act := "modified"
	switch {
	case strings.Contains(op, "unlink") || strings.Contains(op, "rmdir"):
		act = "deleted"
	case strings.Contains(op, "rename"):
		act = "moved"
	case strings.Contains(op, "chmod") || strings.Contains(op, "chown"):
		act = "attributes"
	case strings.Contains(op, "truncate"):
		act = "truncated"
	case strings.Contains(op, "mknod") || strings.Contains(op, "link") || strings.Contains(op, "creat"):
		act = "created"
	case op == "open" || op == "read":
		act = "read"
	}
	return &Event{Source: "audit", Path: p, OldPath: "", Action: act, RawAction: op, Process: str(c["executable"]),
		PID: atoi64(c["pid"]), UID: nz(str(c["auid"]), str(c["uid"])), User: uidName(nz(str(c["auid"]), str(c["uid"]))), TS: unixToTime(c["time"])}
}

func normNTFS(c map[string]any) *Event {
	p := str(c["path"])
	if p == "" {
		return nil
	}
	a := str(c["action"])
	la := strings.ToLower(a)
	act := "modified"
	switch {
	case strings.Contains(la, "creation"):
		act = "created"
	case strings.Contains(la, "deletion"):
		act = "deleted"
	case strings.Contains(la, "rename"):
		act = "moved"
	case strings.Contains(la, "attribute") || strings.Contains(la, "security"):
		act = "attributes"
	case strings.Contains(la, "truncation"):
		act = "truncated"
	}
	if strings.Contains(la, "rename_oldname") {
		return nil // the NewName record carries the move
	}
	return &Event{Source: "ntfs", Path: p, OldPath: str(c["old_path"]), Action: act, RawAction: a, TS: unixToTime(c["time"])}
}

func normRegistry(action string, c map[string]any, t time.Time) *Event {
	p := str(c["path"])
	act := "modified"
	if action == "removed" {
		act = "deleted"
	}
	return &Event{Source: "registry", Path: p, Action: act, RawAction: action + " " + str(c["type"]) + "=" + str(c["data"]), TS: t}
}

func uidName(uid string) string {
	switch uid {
	case "0":
		return "root"
	case "4294967295", "-1", "":
		return ""
	}
	return "uid " + uid
}

func (a *App) osqDistRead(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeKey string `json:"node_key"`
	}
	readJSON(r, &req)
	h := a.agentHost(r, req.NodeKey)
	if h == nil {
		writeJSON(w, 200, nodeInvalid)
		return
	}
	qs := map[string]string{}
	s := a.Store
	s.mu.Lock()
	for _, q := range s.PendingQueries(h.ID) {
		qs[q.ID] = q.SQL
		q.Status, q.SentAt = "sent", time.Now().UTC()
		s.Put("queries", q.ID, q)
	}
	s.mu.Unlock()
	writeJSON(w, 200, map[string]any{"queries": qs, "node_invalid": false})
}

func (a *App) osqDistWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeKey  string                       `json:"node_key"`
		Queries  map[string][]json.RawMessage `json:"queries"`
		Statuses map[string]any               `json:"statuses"`
		Messages map[string]string            `json:"messages"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, 400, map[string]any{"error": "bad json"})
		return
	}
	h := a.agentHost(r, req.NodeKey)
	if h == nil {
		writeJSON(w, 200, nodeInvalid)
		return
	}
	s := a.Store
	s.mu.Lock()
	var updated []*DistQuery
	for id, rows := range req.Queries {
		q := s.Queries[id]
		if q == nil || q.HostID != h.ID {
			continue
		}
		limit := 5000
		if q.Purpose == "baseline" || q.Purpose == "drift" || q.Purpose == "gitdrift" {
			limit = 100000
		}
		if len(rows) > limit {
			rows = rows[:limit]
		}
		q.Rows, q.DoneAt, q.Status = rows, time.Now().UTC(), "done"
		if st := atoi64(req.Statuses[id]); st != 0 {
			q.Status, q.Error = "error", nz(req.Messages[id], "code "+strconv.FormatInt(st, 10))
		}
		switch q.Purpose {
		case "carve":
			if ing := a.linkCarves(q); len(ing) > 0 {
				defer func() {
					for _, c := range ing {
						go a.ingestStored(c)
					}
				}()
			}
		case "baseline":
			a.onBaselineRows(q)
		case "drift":
			a.onDriftRows(q)
		case "gitdrift":
			a.onGitRows(q)
		case "investigate":
			a.onInvestigationResult(q)
		case "inventory":
			a.onInventoryRows(q)
		}
		if q.Purpose == "baseline" || q.Purpose == "drift" {
			q.Rows = nil // kept in the baseline object itself
		}
		s.Put("queries", q.ID, q)
		updated = append(updated, q)
	}
	s.mu.Unlock()
	for _, q := range updated {
		a.hub.Publish("query", map[string]any{"id": q.ID, "status": q.Status, "purpose": q.Purpose, "ref_id": q.RefID})
	}
	writeJSON(w, 200, map[string]any{"node_invalid": false})
}

// ---------------------------------------------------------------- carver

// linkCarves maps osquery's carve identifiers (carve_guid / request_id, as
// returned by the carves table) to the placeholder created by the server.
// Carve sessions may start before or after this result arrives. Caller holds
// s.mu. Returns completed content carves that still need ingestion.
func (a *App) linkCarves(q *DistQuery) []*Carve {
	s := a.Store
	var ph *Carve
	for _, c := range s.Carves {
		if c.RequestID == q.ID {
			ph = c
		}
	}
	if ph == nil {
		return nil
	}
	var ingest []*Carve
	used := false
	for _, raw := range q.Rows {
		var r map[string]any
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		guid, rid, path := str(r["carve_guid"]), str(r["request_id"]), str(r["path"])
		if guid == "" {
			continue
		}
		var started *Carve
		for _, c := range s.Carves {
			if c.CarveID == guid && c.HostID == q.HostID && c != ph {
				started = c
			}
		}
		if started != nil {
			started.Purpose, started.RefID, started.CreatedBy = ph.Purpose, ph.RefID, ph.CreatedBy
			if started.Path == "" {
				started.Path = nz(ph.Path, path)
			}
			s.Put("carves", started.ID, started)
			if started.Status == "complete" && started.Purpose == "content" {
				ingest = append(ingest, started)
			}
			continue
		}
		if !used {
			ph.CarveID, ph.RequestID = guid, nz(rid, ph.RequestID)
			if ph.Path == "" {
				ph.Path = path
			}
			s.Put("carves", ph.ID, ph)
			used = true
		} else {
			cl := *ph
			cl.ID, cl.CarveID, cl.RequestID, cl.Path = newID("crv"), guid, nz(rid, ph.RequestID), path
			s.Carves[cl.ID] = &cl
			s.Put("carves", cl.ID, &cl)
		}
	}
	if !used {
		if len(q.Rows) > 0 {
			delete(s.Carves, ph.ID) // fully matched to already-started sessions
			s.Del("carves", ph.ID)
		}
	}
	return ingest
}

// ingestStored ingests a content carve already assembled on disk.
func (a *App) ingestStored(c *Carve) {
	p := filepath.Join(a.Cfg.DataDir, "carves", c.ID+".tar")
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	if err := a.ingestContent(c, b); err != nil {
		log.Printf("capture de contenu %s : %v", c.ID, err)
	}
	os.Remove(p)
	a.hub.Publish("carve", c)
}

func (a *App) carveDir(id string) string { return filepath.Join(a.Cfg.DataDir, "carves", id) }

func (a *App) osqCarveStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BlockCount any    `json:"block_count"`
		BlockSize  any    `json:"block_size"`
		CarveSize  any    `json:"carve_size"`
		CarveID    string `json:"carve_id"`
		RequestID  string `json:"request_id"`
		NodeKey    string `json:"node_key"`
	}
	readJSON(r, &req)
	h := a.agentHost(r, req.NodeKey)
	if h == nil {
		writeJSON(w, 200, nodeInvalid)
		return
	}
	size := atoi64(req.CarveSize)
	if size > 512<<20 {
		writeJSON(w, 200, map[string]any{"error": "carve too large"})
		return
	}
	s := a.Store
	s.mu.Lock()
	var c, tmpl *Carve
	for _, x := range s.Carves {
		if x.HostID != h.ID {
			continue
		}
		if req.CarveID != "" && x.CarveID == req.CarveID && x.Status == "pending" {
			c = x
			break
		}
		if x.RequestID == req.RequestID {
			tmpl = x
			if x.Status == "pending" {
				c = x
			}
		}
	}
	if c == nil {
		// One request can yield several carve sessions (one per constraint value).
		c = &Carve{ID: newID("crv"), RequestID: req.RequestID, HostID: h.ID, Hostname: h.Hostname, CreatedAt: time.Now().UTC(), CreatedBy: "agent"}
		if tmpl != nil {
			c.Purpose, c.RefID, c.CreatedBy = tmpl.Purpose, tmpl.RefID, tmpl.CreatedBy
			if tmpl.Purpose != "content" {
				c.Path = tmpl.Path
			}
		}
	}
	c.SessionID, c.CarveID = randToken(18), req.CarveID
	c.BlockCount, c.BlockSize, c.CarveSize, c.Status = int(atoi64(req.BlockCount)), int(atoi64(req.BlockSize)), size, "receiving"
	s.Carves[c.ID] = c
	s.Put("carves", c.ID, c)
	s.mu.Unlock()
	os.MkdirAll(a.carveDir(c.ID), 0o700)
	writeJSON(w, 200, map[string]any{"session_id": c.SessionID})
}

func (a *App) osqCarveBlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BlockID   any    `json:"block_id"`
		SessionID string `json:"session_id"`
		RequestID string `json:"request_id"`
		Data      string `json:"data"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, 400, map[string]any{"error": "bad json"})
		return
	}
	s := a.Store
	s.mu.Lock()
	var c *Carve
	for _, x := range s.Carves {
		if x.SessionID != "" && constEq(x.SessionID, req.SessionID) {
			c = x
		}
	}
	s.mu.Unlock()
	if c == nil {
		writeJSON(w, 200, map[string]any{"success": false})
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.Data)
	bid := int(atoi64(req.BlockID))
	if err != nil || bid < 0 || bid >= c.BlockCount {
		writeJSON(w, 200, map[string]any{"success": false})
		return
	}
	os.WriteFile(filepath.Join(a.carveDir(c.ID), fmt.Sprintf("%08d.blk", bid)), data, 0o600)
	s.mu.Lock()
	c.Received++
	complete := c.Received >= c.BlockCount
	if complete {
		c.Status = "assembling"
	}
	s.Put("carves", c.ID, c)
	s.mu.Unlock()
	if complete {
		go a.assembleCarve(c.ID)
	}
	writeJSON(w, 200, map[string]any{"success": true})
}

func (a *App) assembleCarve(id string) {
	s := a.Store
	s.mu.RLock()
	c := s.Carves[id]
	s.mu.RUnlock()
	if c == nil {
		return
	}
	out := filepath.Join(a.Cfg.DataDir, "carves", c.ID+".tar")
	f, err := os.OpenFile(out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	status := "complete"
	var all []byte
	if err == nil {
		for i := 0; i < c.BlockCount; i++ {
			b, err := os.ReadFile(filepath.Join(a.carveDir(c.ID), fmt.Sprintf("%08d.blk", i)))
			if err != nil {
				status = "error"
				break
			}
			f.Write(b)
			all = append(all, b...)
		}
		f.Close()
		os.RemoveAll(a.carveDir(c.ID))
	} else {
		status = "error"
	}
	s.mu.Lock()
	c.Status = status
	if status == "complete" {
		c.SHA256 = sha256Hex(all)
	}
	s.Put("carves", c.ID, c)
	s.mu.Unlock()
	if c.Purpose == "content" {
		// Content captures are converted into redacted versions; the raw
		// archive is destroyed immediately.
		if status == "complete" {
			if err := a.ingestContent(c, all); err != nil {
				log.Printf("capture de contenu %s : %v", c.ID, err)
			}
		}
		os.Remove(out)
		a.hub.Publish("carve", c)
		return
	}
	a.Audit("system", "", "carve."+status, c.Hostname, c.Path)
	a.hub.Publish("carve", c)
}
