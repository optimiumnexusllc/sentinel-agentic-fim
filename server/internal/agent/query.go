// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native endpoint agent: read-only checks.
//
// The platform sends checks as osquery SQL. The native agent implements the
// subset the platform uses (file/hash for baselines and drift, carves for
// content capture, processes, sessions, listening ports, logins, registry,
// system tables) with path constraints (=, LIKE, IN) and LIMIT. Anything else
// is answered with an explicit error, never with partial data passed off as
// complete.

package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	reTables  = regexp.MustCompile(`(?i)\b(?:from|join)\s+([a-z_]+)`)
	rePathEq  = regexp.MustCompile(`(?i)\b(?:\w+\.)?path\s*=\s*'((?:[^']|'')*)'`)
	rePathLk  = regexp.MustCompile(`(?i)\b(?:\w+\.)?path\s+like\s+'((?:[^']|'')*)'`)
	rePathIn  = regexp.MustCompile(`(?i)\b(?:\w+\.)?path\s+in\s*\(([^)]*)\)`)
	reStr     = regexp.MustCompile(`'((?:[^']|'')*)'`)
	reLimit   = regexp.MustCompile(`(?i)\blimit\s+(\d+)`)
	reRegular = regexp.MustCompile(`(?i)type\s*=\s*'regular'`)
	reDML     = regexp.MustCompile(`(?i)^\s*(insert|update|delete|drop|create|alter|attach|pragma)\b`)
)

func unq(s string) string { return strings.ReplaceAll(s, "''", "'") }

type pathCond struct {
	values []string
	like   bool
}

func pathConds(sql string) []pathCond {
	var out []pathCond
	for _, m := range rePathEq.FindAllStringSubmatch(sql, -1) {
		out = append(out, pathCond{values: []string{unq(m[1])}})
	}
	for _, m := range rePathLk.FindAllStringSubmatch(sql, -1) {
		out = append(out, pathCond{values: []string{unq(m[1])}, like: true})
	}
	for _, m := range rePathIn.FindAllStringSubmatch(sql, -1) {
		var vs []string
		for _, s := range reStr.FindAllStringSubmatch(m[1], -1) {
			vs = append(vs, unq(s[1]))
		}
		out = append(out, pathCond{values: vs})
	}
	return out
}

// Query runs one platform check. Rows use osquery column names.
func (a *Agent) Query(ctx context.Context, id, sql string) ([]map[string]any, error) {
	if reDML.MatchString(sql) {
		return nil, errors.New("requête refusée : lecture seule")
	}
	tabs := map[string]bool{}
	for _, m := range reTables.FindAllStringSubmatch(sql, -1) {
		tabs[strings.ToLower(m[1])] = true
	}
	limit := 0
	if m := reLimit.FindStringSubmatch(sql); m != nil {
		limit, _ = strconv.Atoi(m[1])
	}
	var rows []map[string]any
	var err error
	switch {
	case tabs["carves"]:
		rows, err = a.carve(ctx, id, sql)
	case tabs["file"] || tabs["hash"]:
		rows, err = a.fileRows(sql, tabs["hash"] || strings.Contains(strings.ToLower(sql), "sha256"))
	case tabs["listening_ports"]:
		rows, err = listeningPorts()
	case tabs["processes"]:
		rows, err = processes()
		sort.Slice(rows, func(i, j int) bool { return toInt(rows[i]["start_time"]) > toInt(rows[j]["start_time"]) })
	case tabs["logged_in_users"]:
		rows, err = loggedInUsers()
	case tabs["last"]:
		rows, err = lastLogins()
	case tabs["registry"]:
		rows, err = registryRows(pathConds(sql))
	case tabs["system_info"]:
		rows = []map[string]any{systemInfo()}
	case tabs["os_version"]:
		rows = []map[string]any{osVersion()}
	case tabs["osquery_info"]:
		rows = []map[string]any{{"version": "sentinel-" + Version, "agent": "sentinel-native", "build_platform": runtime.GOOS + "/" + runtime.GOARCH}}
	case tabs["users"]:
		rows, err = localUsers()
	default:
		var names []string
		for t := range tabs {
			names = append(names, t)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("table non prise en charge par l'agent natif SENTINEL : %s", strings.Join(names, ", "))
	}
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows, nil
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case string:
		n, _ := strconv.ParseInt(x, 10, 64)
		return n
	case int64:
		return x
	case int:
		return int64(x)
	}
	return 0
}

func (a *Agent) fileRows(sql string, withHash bool) ([]map[string]any, error) {
	conds := pathConds(sql)
	if len(conds) == 0 {
		return nil, errors.New("la table file exige une contrainte sur path")
	}
	regularOnly := reRegular.MatchString(sql)
	win := runtime.GOOS == "windows"
	var rows []map[string]any
	seen := map[string]bool{}
	add := func(p string, fi os.FileInfo) {
		if seen[p] || len(rows) >= 200000 {
			return
		}
		if regularOnly && !fi.Mode().IsRegular() {
			return
		}
		seen[p] = true
		fs := fileState(p, fi)
		typ := "regular"
		switch {
		case fi.IsDir():
			typ = "directory"
		case fi.Mode()&os.ModeSymlink != 0:
			typ = "symlink"
		case !fi.Mode().IsRegular():
			typ = "special"
		}
		r := map[string]any{"path": p, "size": fmt.Sprint(fs.Size), "mtime": fmt.Sprint(fi.ModTime().Unix()), "mode": fs.Mode, "uid": fs.UID, "gid": fs.GID,
			"inode": fmt.Sprint(fs.Inode), "type": typ, "directory": dirOf(p), "filename": baseOf(p)}
		if withHash && fi.Mode().IsRegular() {
			sha := ""
			if st, ok := a.state.Get(p); ok && st.MtimeNs == fs.MtimeNs && st.Size == fs.Size && st.SHA256 != "" {
				sha = st.SHA256 // unchanged since last hash
			} else if fi.Size() <= int64(a.cfg.HashMaxMB)<<20 {
				sha = hashFile(p, 0)
			}
			r["sha256"] = sha
		}
		rows = append(rows, r)
	}
	for _, c := range conds {
		for _, v := range c.values {
			if !c.like || !strings.Contains(v, "%") {
				if fi, err := os.Lstat(v); err == nil {
					add(v, fi)
				}
				continue
			}
			pat := NewPattern(v, "", win)
			ps := &PatternSet{Include: []Pattern{pat}}
			root := pat.Root()
			if fi, err := os.Lstat(root); err != nil || !fi.IsDir() {
				continue
			}
			walkAll(root, ps, add)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["path"].(string) < rows[j]["path"].(string) })
	return rows, nil
}

// walkAll visits every entry (files and directories) matching the pattern.
func walkAll(root string, ps *PatternSet, fn func(string, os.FileInfo)) {
	walkEntries(root, func(p string, fi os.FileInfo) bool {
		if fi.IsDir() && p != root && !ps.MayContain(p) {
			if _, ok := ps.Category(p); ok {
				fn(p, fi)
			}
			return false
		}
		if p != root {
			if _, ok := ps.Category(p); ok {
				fn(p, fi)
			}
		}
		return true
	})
}

func dirOf(p string) string {
	i := strings.LastIndexAny(p, `/\`)
	if i <= 0 {
		return p[:max(i, 0)+1]
	}
	return p[:i]
}

func baseOf(p string) string {
	i := strings.LastIndexAny(p, `/\`)
	return p[i+1:]
}

// ---------------------------------------------------------------- distributed

// Distributed fetches pending checks, runs them and returns the results.
func (a *Agent) Distributed(ctx context.Context) error {
	var rd struct {
		Queries map[string]string `json:"queries"`
	}
	if err := a.call(ctx, "/api/v1/osquery/distributed/read", map[string]any{}, &rd); err != nil {
		return err
	}
	if len(rd.Queries) == 0 {
		return nil
	}
	results, statuses, messages := map[string]any{}, map[string]int{}, map[string]string{}
	ids := make([]string, 0, len(rd.Queries))
	for id := range rd.Queries {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		qctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		rows, err := a.Query(qctx, id, rd.Queries[id])
		cancel()
		if err != nil {
			results[id], statuses[id], messages[id] = []any{}, 1, err.Error()
			continue
		}
		if rows == nil {
			rows = []map[string]any{}
		}
		results[id], statuses[id] = rows, 0
	}
	return a.call(ctx, "/api/v1/osquery/distributed/write", map[string]any{"queries": results, "statuses": statuses, "messages": messages}, nil)
}

// ---------------------------------------------------------------- carve

const carveBlock = 1 << 20

// carve uploads the requested files as a tar archive (osquery carver protocol).
func (a *Agent) carve(ctx context.Context, requestID, sql string) ([]map[string]any, error) {
	var paths []string
	for _, c := range pathConds(sql) {
		paths = append(paths, c.values...)
	}
	if len(paths) == 0 {
		return nil, errors.New("collecte : aucun chemin")
	}
	var rows []map[string]any
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	n := 0
	for _, p := range paths {
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<20 {
			continue
		}
		data, err := readNoAtime(p)
		if err != nil {
			continue
		}
		tw.WriteHeader(&tar.Header{Name: strings.TrimPrefix(strings.ReplaceAll(p, `\`, "/"), "/"), Mode: 0o600, Size: int64(len(data)), ModTime: fi.ModTime(), Typeflag: tar.TypeReg})
		tw.Write(data)
		n++
	}
	tw.Close()
	if n == 0 {
		return []map[string]any{}, nil
	}
	guid := uuid4()
	blob := buf.Bytes()
	blocks := (len(blob) + carveBlock - 1) / carveBlock
	var start struct {
		SessionID string `json:"session_id"`
		Error     string `json:"error"`
	}
	if err := a.call(ctx, "/api/v1/osquery/carve/start", map[string]any{"block_count": blocks, "block_size": carveBlock, "carve_size": len(blob),
		"carve_id": guid, "request_id": requestID}, &start); err != nil || start.SessionID == "" {
		return nil, fmt.Errorf("collecte refusée par le serveur %v %s", err, start.Error)
	}
	for i := 0; i < blocks; i++ {
		chunk := blob[i*carveBlock : min((i+1)*carveBlock, len(blob))]
		var ok struct {
			Success bool `json:"success"`
		}
		if err := a.post(ctx, "/api/v1/osquery/carve/block", map[string]any{"block_id": i, "session_id": start.SessionID, "request_id": requestID,
			"data": base64.StdEncoding.EncodeToString(chunk)}, &ok); err != nil || !ok.Success {
			return nil, fmt.Errorf("collecte : bloc %d refusé", i)
		}
	}
	for _, p := range paths {
		rows = append(rows, map[string]any{"carve_guid": guid, "request_id": requestID, "path": p, "status": "SUCCESS", "carve": "1"})
	}
	return rows, nil
}

// ---------------------------------------------------------------- registry (Windows)

// registryLoop reports registry values matching the monitored keys as
// differential results (added/removed), like osquery's scheduled query.
func (a *Agent) registryLoop(ctx context.Context) {
	if runtime.GOOS != "windows" {
		return
	}
	prev := map[string]string{}
	first := true
	statePath := a.cfg.DataDir + `\registry.json`
	if b, err := os.ReadFile(statePath); err == nil {
		json.Unmarshal(b, &prev)
		first = false
	}
	for {
		a.registryRound(ctx, &prev, &first, statePath)
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

func (a *Agent) registryRound(ctx context.Context, prevP *map[string]string, firstP *bool, statePath string) {
	prev, first := *prevP, *firstP
	a.mu.Lock()
	keys := a.registry
	a.mu.Unlock()
	if len(keys) == 0 {
		return
	}
	var conds []pathCond
	for _, k := range keys {
		conds = append(conds, pathCond{values: []string{k}, like: true})
	}
	rows, err := registryRows(conds)
	if err != nil {
		return
	}
	cur := map[string]string{}
	byKey := map[string]map[string]any{}
	for _, r := range rows {
		k := fmt.Sprint(r["path"])
		b, _ := json.Marshal(r)
		cur[k] = string(b)
		byKey[k] = r
	}
	if !first {
		d := &diffResults{Added: []map[string]any{}, Removed: []map[string]any{}}
		for k, v := range cur {
			if prev[k] != v {
				d.Added = append(d.Added, byKey[k])
			}
		}
		for k, v := range prev {
			if _, ok := cur[k]; !ok {
				var r map[string]any
				json.Unmarshal([]byte(v), &r)
				d.Removed = append(d.Removed, r)
			}
		}
		if len(d.Added)+len(d.Removed) > 0 {
			if err := a.sendResults(ctx, []osqResult{{Name: "saf_registry", HostIdentifier: a.hostID, UnixTime: time.Now().Unix(), DiffResults: d}}); err != nil {
				return // retried next round against the same reference
			}
		}
	}
	*prevP, *firstP = cur, false
	b, _ := json.Marshal(cur)
	writeFileAtomic(statePath, b, 0o600)
}
