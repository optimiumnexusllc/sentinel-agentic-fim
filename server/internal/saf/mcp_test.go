// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func mcpToken(t *testing.T, a *App, role string) string {
	w := httptest.NewRecorder()
	a.apiMCPTokenCreate(w, httptest.NewRequest("POST", "/api/mcp/tokens", bytes.NewBufferString(`{"name":"copilote-soc","role":"`+role+`","days":30}`)))
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	tok, _ := out["token"].(string)
	if !strings.HasPrefix(tok, "saf_mcp_") {
		t.Fatalf("jeton : %d %s", w.Code, w.Body.String())
	}
	return tok
}

func mcpPost(a *App, tok, body string) (int, map[string]any) {
	r := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	a.mcpHandler(w, r)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func toolResult(t *testing.T, out map[string]any) (map[string]any, bool) {
	t.Helper()
	res, _ := out["result"].(map[string]any)
	if res == nil {
		t.Fatalf("réponse sans résultat : %v", out)
	}
	content := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if res["isError"] != true {
		if !strings.HasPrefix(content, mcpDataNotice) {
			t.Fatalf("résultat sans avertissement de données non fiables : %.80s", content)
		}
		content = strings.TrimPrefix(content, mcpDataNotice)
	}
	var m map[string]any
	json.Unmarshal([]byte(content), &m)
	return m, res["isError"] == true
}

func TestMCPServer(t *testing.T) {
	a := newTestApp(t)
	// the route is registered next to the console without conflict, and GET answers 405
	hd := a.Handler()
	gw := httptest.NewRecorder()
	hd.ServeHTTP(gw, httptest.NewRequest("GET", "/mcp", nil))
	if gw.Code != 405 {
		t.Fatalf("GET /mcp : %d", gw.Code)
	}
	h := &Host{ID: "h1", Hostname: "srv-pay-01", Platform: "linux", Group: "paiement", AgentKind: "native", NodeKeyHash: "x", LastSeen: time.Now()}
	a.Store.mu.Lock()
	a.Store.Hosts[h.ID] = h
	a.Store.mu.Unlock()
	a.processEvents(h, []*Event{{Source: "audit", Path: "/etc/ld.so.preload", Action: "created", SHA256: shaHex("evil.so"), Process: "/usr/bin/python3", User: "www-data", TS: time.Now().UTC()}})

	ro := mcpToken(t, a, "auditor")
	code, init := mcpPost(a, ro, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
	res, _ := init["result"].(map[string]any)
	if code != 200 || res["protocolVersion"] != "2025-03-26" || res["capabilities"].(map[string]any)["tools"] == nil {
		t.Fatalf("initialize : %d %v", code, init)
	}
	if code, _ := mcpPost(a, ro, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != 202 {
		t.Fatalf("notification : %d", code)
	}
	_, list := mcpPost(a, ro, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	names := map[string]bool{}
	for _, x := range list["result"].(map[string]any)["tools"].([]any) {
		tl := x.(map[string]any)
		names[tl["name"].(string)] = true
		if tl["inputSchema"].(map[string]any)["type"] != "object" {
			t.Fatalf("schéma : %v", tl)
		}
	}
	if !names["search_events"] || !names["archive_integrity"] || names["add_alert_note"] {
		t.Fatalf("outils de l'auditeur : %v", names)
	}
	_, out := mcpPost(a, ro, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_events","arguments":{"query":"ld.so.preload","min_severity":"high"}}}`)
	m, isErr := toolResult(t, out)
	evs, _ := m["events"].([]any)
	if isErr || len(evs) != 1 || evs[0].(map[string]any)["process"] != "/usr/bin/python3" {
		t.Fatalf("search_events : %v", m)
	}
	id := evs[0].(map[string]any)["id"].(string)
	alertID, _ := evs[0].(map[string]any)["alert_id"].(string)
	_, out = mcpPost(a, ro, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_event","arguments":{"id":"`+id+`"}}}`)
	if m, _ := toolResult(t, out); len(m["reasons"].([]any)) == 0 || !strings.Contains(m["rollback"].(string), "quarantaine") {
		t.Fatalf("get_event : %v", m)
	}
	_, out = mcpPost(a, ro, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"host_summary","arguments":{"host":"SRV-PAY-01"}}}`)
	if m, _ := toolResult(t, out); m["online"] != true || len(m["open_alerts"].([]any)) != 1 {
		t.Fatalf("host_summary : %v", m)
	}
	_, out = mcpPost(a, ro, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"archive_integrity","arguments":{}}}`)
	if m, _ := toolResult(t, out); m["intact"] != true || m["slh_dsa"] == "" {
		t.Fatalf("archive_integrity : %v", m)
	}
	// writing needs the analyst role
	_, out = mcpPost(a, ro, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"add_alert_note","arguments":{"id":"`+alertID+`","note":"x"}}}`)
	if _, isErr := toolResult(t, out); !isErr {
		t.Fatal("note écrite avec un jeton auditeur")
	}
	rw := mcpToken(t, a, "analyst")
	_, out = mcpPost(a, rw, `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"add_alert_note","arguments":{"id":"`+alertID+`","note":"Préchargement d'une bibliothèque par python3 : isoler l'hôte."}}}`)
	if m, isErr := toolResult(t, out); isErr || m["ok"] != true || func() string { n := a.Store.Alerts[alertID].Notes; return n[len(n)-1].Author }() != "mcp:copilote-soc" {
		t.Fatalf("note : %v", m)
	}
	// batch, unknown method, wrong secret, revoked token
	r := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"x/y"}]`))
	r.Header.Set("Authorization", "Bearer "+ro)
	w := httptest.NewRecorder()
	a.mcpHandler(w, r)
	if !strings.Contains(w.Body.String(), `"result":{}`) || !strings.Contains(w.Body.String(), "-32601") {
		t.Fatalf("lot : %s", w.Body.String())
	}
	if code, _ := mcpPost(a, ro[:len(ro)-4]+"0000", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); code != 401 {
		t.Fatal("secret erroné accepté")
	}
	var tid string
	for k, x := range a.Store.MCPTokens {
		if x.Role == "auditor" {
			tid = k
		}
	}
	rv := httptest.NewRequest("DELETE", "/api/mcp/tokens/"+tid, nil)
	rv.SetPathValue("id", tid)
	a.apiMCPTokenRevoke(httptest.NewRecorder(), rv)
	if code, _ := mcpPost(a, ro, `{"jsonrpc":"2.0","id":1,"method":"ping"}`); code != 401 {
		t.Fatal("jeton révoqué accepté")
	}
}

func TestMCPBatchLimit(t *testing.T) {
	a := newTestApp(t)
	tok := mcpToken(t, a, "auditor")
	var reqs []string
	for i := 0; i <= mcpMaxBatch; i++ {
		reqs = append(reqs, `{"jsonrpc":"2.0","id":`+strconv.Itoa(i)+`,"method":"tools/list"}`)
	}
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader("["+strings.Join(reqs, ",")+"]"))
	r.Header.Set("Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("lot de %d requêtes accepté : %d", len(reqs), w.Code)
	}
	// exactly the limit is accepted
	r = httptest.NewRequest("POST", "/mcp", strings.NewReader("["+strings.Join(reqs[:mcpMaxBatch], ",")+"]"))
	r.Header.Set("Authorization", "Bearer "+tok)
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	var out []any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out) != mcpMaxBatch {
		t.Fatalf("lot de %d requêtes : %d", mcpMaxBatch, w.Code)
	}
}
