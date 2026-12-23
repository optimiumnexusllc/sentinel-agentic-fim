// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Kernel-level real-time sensor based on upstream Cilium Tetragon (eBPF,
// Apache-2.0 / GPL-2.0 for BPF programs). The server compiles the FIM
// profiles into a TracingPolicy and ingests Tetragon's JSON export through
// the branded relay (sentinel-fim-relay).

package saf

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/preflight"
)

// sensitiveReads are watched for read access (credential theft).
var sensitiveReads = []string{"/etc/shadow", "/etc/gshadow", "/etc/ssh/ssh_host_", "/etc/ssl/private/", "/etc/pki/tls/private/", "/root/.ssh/id_"}

func kernelPrefixes(specs []PathSpec) (prefixes, exact []string) {
	for _, ps := range specs {
		p := ps.Path
		if strings.Contains(p, "\\") {
			continue
		}
		i := strings.Index(p, "%")
		switch {
		case i < 0:
			exact = append(exact, p)
		case strings.HasSuffix(p, "%%") && !strings.Contains(p[:len(p)-2], "%"):
			prefixes = append(prefixes, p[:len(p)-2])
		case strings.HasSuffix(p, "%") && !strings.Contains(p[:len(p)-1], "%"):
			prefixes = append(prefixes, p[:len(p)-1])
		default:
			// mid-path wildcard (e.g. /home/%/.ssh/%%): covered by osquery;
			// SSH keys get a dedicated postfix selector below.
		}
	}
	return uniqSorted(prefixes), uniqSorted(exact)
}

func uniqSorted(l []string) []string {
	l = uniq(l)
	sort.Strings(l)
	return l
}

func yq(s string) string { b, _ := json.Marshal(s); return string(b) }

func yList(indent string, vals []string) string {
	var sb strings.Builder
	for _, v := range vals {
		sb.WriteString(indent + "- " + yq(v) + "\n")
	}
	return sb.String()
}

// TetragonPolicy renders the TracingPolicy for a host. Caller holds s.mu.
func (a *App) TetragonPolicy(h *Host) string {
	var specs []PathSpec
	var enforce []string
	var allowed []string
	for _, p := range a.profilesFor(h) {
		if p.Platform != "linux" || !p.Realtime {
			continue
		}
		specs = append(specs, p.Paths...)
		if p.Enforce {
			pre, ex := kernelPrefixes(p.Paths)
			enforce = append(enforce, append(pre, ex...)...)
			allowed = append(allowed, p.AllowedWriters...)
		}
	}
	prefixes, exact := kernelPrefixes(specs)
	enforce, allowed = uniqSorted(enforce), uniqSorted(allowed)

	selectors := func(argIdx int, writeMask string) string {
		var sb strings.Builder
		if len(prefixes) > 0 {
			sb.WriteString("    - matchArgs:\n      - index: 0\n        operator: \"Prefix\"\n        values:\n" + yList("        ", prefixes))
			if writeMask != "" {
				sb.WriteString(fmt.Sprintf("      - index: %d\n        operator: \"Mask\"\n        values:\n        - %q\n", argIdx, writeMask))
			}
		}
		if len(exact) > 0 {
			sb.WriteString("    - matchArgs:\n      - index: 0\n        operator: \"Equal\"\n        values:\n" + yList("        ", exact))
			if writeMask != "" {
				sb.WriteString(fmt.Sprintf("      - index: %d\n        operator: \"Mask\"\n        values:\n        - %q\n", argIdx, writeMask))
			}
		}
		sb.WriteString("    - matchArgs:\n      - index: 0\n        operator: \"Postfix\"\n        values:\n" + yList("        ", []string{"/.ssh/authorized_keys", "/.ssh/authorized_keys2"}))
		if writeMask != "" {
			sb.WriteString(fmt.Sprintf("      - index: %d\n        operator: \"Mask\"\n        values:\n        - %q\n", argIdx, writeMask))
		}
		return sb.String()
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "# Généré par %s %s — %s\n# Hôte : %s — ne pas modifier à la main.\n", a.brand().Name, Version, time.Now().UTC().Format(time.RFC3339), h.Hostname)
	sb.WriteString("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: \"sentinel-fim\"\nspec:\n  kprobes:\n")
	// Writes through write(2)/writev (MAY_WRITE = 0x02) + sensitive reads (MAY_READ = 0x04).
	sb.WriteString("  - call: \"security_file_permission\"\n    syscall: false\n    return: true\n    args:\n    - index: 0\n      type: \"file\"\n    - index: 1\n      type: \"int\"\n    returnArg:\n      index: 0\n      type: \"int\"\n    selectors:\n")
	sb.WriteString(selectors(1, "2"))
	sb.WriteString("    - matchArgs:\n      - index: 0\n        operator: \"Prefix\"\n        values:\n" + yList("        ", sensitiveReads))
	sb.WriteString("      - index: 1\n        operator: \"Mask\"\n        values:\n        - \"4\"\n")
	if len(enforce) > 0 {
		sb.WriteString("    - matchArgs:\n      - index: 0\n        operator: \"Prefix\"\n        values:\n" + yList("        ", enforce))
		sb.WriteString("      - index: 1\n        operator: \"Mask\"\n        values:\n        - \"2\"\n")
		if len(allowed) > 0 {
			sb.WriteString("      matchBinaries:\n      - operator: \"NotIn\"\n        values:\n" + yList("        ", allowed))
		}
		sb.WriteString("      matchActions:\n      - action: Override\n        argError: -1\n")
	}
	// Writes through mmap(PROT_WRITE).
	sb.WriteString("  - call: \"security_mmap_file\"\n    syscall: false\n    return: true\n    args:\n    - index: 0\n      type: \"file\"\n    - index: 1\n      type: \"uint32\"\n    - index: 2\n      type: \"nop\"\n    returnArg:\n      index: 0\n      type: \"int\"\n    selectors:\n")
	sb.WriteString(selectors(1, "2"))
	// Truncation.
	sb.WriteString("  - call: \"security_path_truncate\"\n    syscall: false\n    return: true\n    args:\n    - index: 0\n      type: \"path\"\n    returnArg:\n      index: 0\n      type: \"int\"\n    selectors:\n")
	sb.WriteString(selectors(0, ""))
	return sb.String()
}

// ---------------------------------------------------------------- relay API

func (a *App) relayHost(r *http.Request) *Host {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		return nil
	}
	hh := hashSecret(tok)
	a.Store.mu.Lock()
	defer a.Store.mu.Unlock()
	for _, h := range a.Store.Hosts {
		if h.RelayTokenHash != "" && constEq(h.RelayTokenHash, hh) {
			h.RealtimeLastSeen = time.Now().UTC()
			h.RealtimeSensor = true
			return h
		}
	}
	return nil
}

func (a *App) relayEnroll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnrollSecret   string `json:"enroll_secret"`
		Hostname       string `json:"hostname"`
		HostIdentifier string `json:"host_identifier"`
		Version        string `json:"version"`
		SensorVersion  string `json:"sensor_version"`
	}
	if readJSON(r, &req) != nil || req.Hostname == "" {
		writeJSON(w, 400, map[string]any{"error": "requête invalide"})
		return
	}
	s := a.Store
	s.mu.Lock()
	sec := a.secretByValue(req.EnrollSecret)
	if sec == nil {
		s.mu.Unlock()
		a.Audit("relay", clientIP(r), "relay.enroll.denied", req.Hostname, "secret d'enrôlement invalide")
		writeJSON(w, 403, map[string]any{"error": "secret invalide"})
		return
	}
	var h *Host
	for _, x := range s.Hosts {
		if (req.HostIdentifier != "" && strings.EqualFold(x.HostIdentifier, req.HostIdentifier)) || strings.EqualFold(x.Hostname, req.Hostname) {
			h = x
			break
		}
	}
	if h == nil {
		h = &Host{ID: newID("hst"), HostIdentifier: nz(req.HostIdentifier, req.Hostname), Hostname: req.Hostname, Platform: "linux",
			Group: sec.Group, EnrolledAt: time.Now().UTC(), Criticality: 3, Tags: []string{}}
		s.Hosts[h.ID] = h
	}
	tok := randToken(32)
	h.RelayTokenHash, h.RealtimeSensor, h.RealtimeLastSeen, h.RealtimeVersion = hashSecret(tok), true, time.Now().UTC(), req.SensorVersion
	if h.IP == "" {
		h.IP = clientIP(r)
	}
	s.Put("hosts", h.ID, h)
	s.mu.Unlock()
	a.Audit("relay", clientIP(r), "relay.enroll", h.Hostname, "capteur temps réel "+req.SensorVersion)
	a.hub.Publish("host", h)
	a.clusterCommit()
	writeJSON(w, 200, map[string]any{"token": tok, "host_id": h.ID})
}

func (a *App) relayPolicy(w http.ResponseWriter, r *http.Request) {
	h := a.relayHost(r)
	if h == nil {
		writeJSON(w, 401, map[string]any{"error": "non authentifié"})
		return
	}
	a.Store.mu.Lock()
	pol := a.TetragonPolicy(h)
	a.Store.mu.Unlock()
	// The etag ignores the generated-at comment line.
	body := pol[strings.Index(pol, "apiVersion"):]
	w.Header().Set("ETag", `"`+sha256Hex([]byte(body))[:24]+`"`)
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Write([]byte(pol))
}

func (a *App) relayEvents(w http.ResponseWriter, r *http.Request) {
	h := a.relayHost(r)
	if h == nil {
		writeJSON(w, 401, map[string]any{"error": "non authentifié"})
		return
	}
	var req struct {
		Events []map[string]any `json:"events"`
	}
	if err := readJSON(r, &req); err != nil {
		writeJSON(w, 400, map[string]any{"error": "bad json"})
		return
	}
	var evs []*Event
	for _, raw := range req.Events {
		if e := normTetragon(raw); e != nil {
			evs = append(evs, e)
		}
	}
	a.processEvents(h, evs)
	writeJSON(w, 200, map[string]any{"accepted": len(evs)})
}

func m(v any) map[string]any {
	if x, ok := v.(map[string]any); ok {
		return x
	}
	return map[string]any{}
}

// normTetragon converts a Tetragon process_kprobe export record.
func normTetragon(raw map[string]any) *Event {
	k := m(raw["process_kprobe"])
	if len(k) == 0 {
		return nil
	}
	fn := str(k["function_name"])
	args, _ := k["args"].([]any)
	var p string
	var mask int64 = -1
	for i, av := range args {
		am := m(av)
		if fa := m(am["file_arg"]); len(fa) > 0 && i == 0 {
			p = str(fa["path"])
		}
		if pa := m(am["path_arg"]); len(pa) > 0 && i == 0 {
			p = str(pa["path"])
		}
		if i == 1 {
			if v, ok := am["int_arg"]; ok {
				mask = atoi64(v)
			} else if v, ok := am["uint_arg"]; ok {
				mask = atoi64(v)
			}
		}
	}
	if p == "" {
		return nil
	}
	act := "modified"
	switch {
	case fn == "security_path_truncate":
		act = "truncated"
	case mask >= 0 && mask&2 == 0 && mask&4 != 0:
		act = "read"
	}
	proc, parent := m(k["process"]), m(k["parent"])
	ts, _ := time.Parse(time.RFC3339Nano, str(raw["time"]))
	e := &Event{Source: "ebpf", Path: p, Action: act, RawAction: fn + " mask=" + strconv.FormatInt(mask, 10), TS: ts.UTC(),
		Process: str(proc["binary"]), PID: atoi64(proc["pid"]), Cmdline: strings.TrimSpace(str(proc["binary"]) + " " + str(proc["arguments"])),
		ParentProc: str(parent["binary"])}
	uid := str(proc["auid"])
	if uid == "" || uid == "4294967295" {
		uid = str(proc["uid"])
	}
	e.UID, e.User = uid, uidName(uid)
	if pod := m(proc["pod"]); len(pod) > 0 {
		e.Container = str(pod["namespace"]) + "/" + str(pod["name"])
	}
	action := str(k["action"])
	ret := m(k["return"])
	if strings.Contains(action, "OVERRIDE") || strings.Contains(action, "SIGKILL") || atoi64(ret["int_arg"]) < 0 {
		e.Blocked = true
	}
	return e
}

// relayPreflight stores the sensor readiness report and raises a health
// alert when the kernel sensor cannot monitor the host (PCI DSS 10.7.2).
func (a *App) relayPreflight(w http.ResponseWriter, r *http.Request) {
	h := a.relayHost(r)
	if h == nil {
		writeJSON(w, 401, map[string]any{"error": "non authentifié"})
		return
	}
	var rep preflight.Report
	if err := readJSON(r, &rep); err != nil || len(rep.Checks) == 0 || len(rep.Checks) > 64 {
		writeJSON(w, 400, map[string]any{"error": "rapport invalide"})
		return
	}
	rep.At = time.Now().UTC()
	st := a.Settings()
	s := a.Store
	var created []*Alert
	s.mu.Lock()
	prev := h.Preflight
	h.Preflight = &rep
	if h.Meta == nil {
		h.Meta = map[string]string{}
	}
	id := h.Meta["preflight_alert"]
	bad := rep.Monitoring != "ok"
	switch {
	case bad && id == "":
		now := time.Now().UTC()
		var fails []string
		for _, c := range rep.Checks {
			if c.Status == "fail" {
				fails = append(fails, c.Label+" : "+c.Detail)
			}
		}
		al := &Alert{ID: newID("alr"), Seq: a.nextAlertSeq(), CreatedAt: now, UpdatedAt: now, HostID: h.ID, Hostname: h.Hostname, Group: h.Group,
			Title: "Capteur noyau temps réel inopérant : " + map[string]string{"impossible": "noyau incompatible", "degraded": "capteur arrêté"}[rep.Monitoring],
			Path:  "agent:realtime:preflight", Category: "Santé des capteurs", Severity: "high", Risk: 70, Status: "new", Count: 1, Mitre: []string{"T1562.001"}, Kind: "health"}
		al.Analysis = &Analysis{Verdict: "needs_review", Confidence: 80, GeneratedBy: "agent:pré-contrôle", GeneratedAt: now,
			Summary:    fmt.Sprintf("Le pré-contrôle du capteur eBPF de %s (noyau %s) conclut : surveillance temps réel %s, blocage %s. La détection repose sur l'agent d'intégrité (osquery/auditd) tant que ce point n'est pas corrigé.", h.Hostname, rep.Kernel, rep.Monitoring, rep.Blocking),
			Hypotheses: fails,
			Actions:    []string{"Ouvrir la fiche de l'hôte, onglet « Capteur noyau », et appliquer les corrections indiquées.", "Relancer le contrôle sur l'hôte : sentinel-fim-relay -preflight.", "Documenter l'exception si le noyau ne peut évoluer (PCI DSS 12.3.4)."}}
		s.Alerts[al.ID] = al
		s.Put("alerts", al.ID, al)
		created = append(created, al)
		h.Meta["preflight_alert"] = al.ID
	case !bad && id != "":
		if al := s.Alerts[id]; al != nil && al.Status != "resolved" && al.Status != "false_positive" {
			a.setAlertStatus(al, "resolved", "Pré-contrôle du capteur de nouveau conforme", "agent")
			s.Put("alerts", al.ID, al)
		}
		delete(h.Meta, "preflight_alert")
	}
	s.Put("hosts", h.ID, h)
	s.mu.Unlock()
	if prev == nil || prev.Monitoring != rep.Monitoring || prev.Blocking != rep.Blocking {
		a.Audit("relay", clientIP(r), "sensor.preflight", h.Hostname, "surveillance "+rep.Monitoring+", blocage "+rep.Blocking)
	}
	a.afterAlerts(created, st)
	writeJSON(w, 200, map[string]any{"ok": true})
}
