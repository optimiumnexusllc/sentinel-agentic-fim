// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockLLM is a scripted OpenAI-compatible server: it calls tools, then
// concludes with JSON built from what the tools returned.
type mockLLM struct {
	mu        sync.Mutex
	srv       *httptest.Server
	noTools   bool
	verdict   string
	requests  []map[string]any
	authSeen  string
	toolsSeen []string
}

func newMockLLM(t *testing.T) *mockLLM {
	m := &mockLLM{verdict: "malicious"}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.authSeen = r.Header.Get("Authorization")
		if strings.HasSuffix(r.URL.Path, "/models") {
			w.Write([]byte(`{"data":[{"id":"qwen2.5:14b-instruct"},{"id":"mistral-small"}]}`))
			return
		}
		var req map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &req)
		m.requests = append(m.requests, req)
		if _, has := req["tools"]; has && m.noTools {
			w.WriteHeader(400)
			w.Write([]byte(`{"error":{"message":"this model does not support tools"}}`))
			return
		}
		msgs := req["messages"].([]any)
		var toolMsgs []map[string]any
		for _, x := range msgs {
			mm := x.(map[string]any)
			if mm["role"] == "tool" {
				toolMsgs = append(toolMsgs, mm)
				m.toolsSeen = append(m.toolsSeen, mm["name"].(string))
			}
		}
		reply := func(msg map[string]any) {
			json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": msg}}})
		}
		last := msgs[len(msgs)-1].(map[string]any)
		if strings.Contains(str(last["content"]), "ping") {
			reply(map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "p1", "type": "function", "function": map[string]any{"name": "ping", "arguments": `{"message":"test"}`}}}})
			return
		}
		if strings.Contains(str(last["content"]), `{"ok":true`) {
			reply(map[string]any{"role": "assistant", "content": `{"ok":true,"langue":"fr"}`})
			return
		}
		if _, has := req["tools"]; has && len(toolMsgs) == 0 {
			reply(map[string]any{"role": "assistant", "content": "", "tool_calls": []any{
				map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "alert_details", "arguments": "{}"}},
				map[string]any{"id": "c2", "type": "function", "function": map[string]any{"name": "change_tickets", "arguments": "{}"}},
			}})
			return
		}
		if _, has := req["tools"]; has && len(toolMsgs) == 2 {
			// second round: host check + a tool call returned as plain text (llama.cpp style)
			reply(map[string]any{"role": "assistant", "content": `{"name":"investigate_host","arguments":{"check":"file_state"}}`})
			return
		}
		// conclusion: use evidence from the tool results, wrapped in a code fence
		all := ""
		for _, tm := range toolMsgs {
			all += str(tm["content"])
		}
		ev := []string{}
		if strings.Contains(all, "/usr/bin/curl") {
			ev = append(ev, "Écriture par /usr/bin/curl — alert_details")
		}
		if strings.Contains(all, `"changes":null`) || strings.Contains(all, `"changes":[]`) {
			ev = append(ev, "Aucun ticket de changement — change_tickets")
		}
		if strings.Contains(all, "deadbeef") {
			ev = append(ev, "Empreinte actuelle deadbeef… — investigate_host")
		}
		if strings.Contains(all, "srv-core-01") {
			ev = append(ev, "LEAK: real hostname reached the model")
		}
		out, _ := json.Marshal(map[string]any{"verdict": m.verdict, "confidence": 91, "summary": "Le binaire sudo de HOTE-1 a été remplacé par un téléchargement curl hors fenêtre de changement.",
			"hypotheses": []string{"Implant de persistance"}, "actions": []string{"Isoler l'hôte", "Comparer à la référence signée"}, "mitre": []string{"T1548.003", "bogus"}, "evidence": ev})
		reply(map[string]any{"role": "assistant", "content": "```json\n" + string(out) + "\n```"})
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func aiTestApp(t *testing.T, m *mockLLM) (*App, *Alert, *Host) {
	a := newTestApp(t)
	h := &Host{ID: "h1", Hostname: "srv-core-01", Platform: "linux", Group: "production", Criticality: 4, NodeKeyHash: "nk", LastSeen: time.Now()}
	a.Store.mu.Lock()
	a.Store.Hosts[h.ID] = h
	a.Store.mu.Unlock()
	defer func() { // configured after the alert exists: no concurrent automatic run
		st := *a.Settings()
		st.LLMEndpoint, st.LLMModel, st.LLMKey, st.LLMPseudonymize = m.srv.URL+"/v1", "qwen2.5:14b-instruct", a.seal("sk-local"), true
		a.Store.mu.Lock()
		a.publishSettings(&st)
		a.Store.mu.Unlock()
	}()
	a.processEvents(h, []*Event{{Source: "audit", Path: "/usr/bin/sudo", Action: "modified", Process: "/usr/bin/curl", User: "root", TS: time.Now().UTC(), SHA256: strings.Repeat("ab", 32)}})
	a.FlushDeferred(true)
	var al *Alert
	a.Store.mu.RLock()
	for _, x := range a.Store.Alerts {
		al = x
	}
	a.Store.mu.RUnlock()
	if al == nil {
		t.Fatal("no alert")
	}
	return a, al, h
}

// answerQueries plays the endpoint agent for investigation queries.
func answerQueries(a *App, stop chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-time.After(100 * time.Millisecond):
		}
		a.Store.mu.Lock()
		for _, q := range a.Store.Queries {
			if q.Purpose == "ai" && q.Status == "pending" {
				q.Rows = []json.RawMessage{json.RawMessage(`{"path":"/usr/bin/sudo","sha256":"deadbeef00","size":"232416","uid":"0","mode":"4755"}`)}
				q.Status = "done"
			}
		}
		a.Store.mu.Unlock()
	}
}

func TestAIInvestigation(t *testing.T) {
	m := newMockLLM(t)
	a, al, _ := aiTestApp(t, m)
	stop := make(chan struct{})
	defer close(stop)
	go answerQueries(a, stop)
	if err := a.aiInvestigateAlert(al.ID, true); err != nil {
		t.Fatal(err)
	}
	a.Store.mu.RLock()
	an := *a.Store.Alerts[al.ID].Analysis
	a.Store.mu.RUnlock()
	if an.Verdict != "malicious" || an.Confidence != 91 || !strings.HasPrefix(an.GeneratedBy, "ia:qwen2.5") {
		t.Fatalf("analysis: %+v", an)
	}
	if len(an.AITrace) != 3 || an.AITrace[2].Tool != "investigate_host" || an.AITrace[2].Error != "" {
		t.Fatalf("trace: %+v", an.AITrace)
	}
	ev := strings.Join(an.Evidence, " | ")
	if !strings.Contains(ev, "curl") || !strings.Contains(ev, "deadbeef") || strings.Contains(ev, "LEAK") {
		t.Fatalf("evidence: %s", ev)
	}
	if !strings.Contains(an.Summary, "srv-core-01") || strings.Contains(an.Summary, "HOTE-1") {
		t.Fatalf("pseudonyms must be reversed in the stored summary: %s", an.Summary)
	}
	for _, mi := range an.Mitre {
		if mi == "bogus" || mi == "BOGUS" {
			t.Fatal("invalid MITRE id kept")
		}
	}
	if m.authSeen != "Bearer sk-local" {
		t.Fatalf("api key not sent: %q", m.authSeen)
	}
	// safety floor: AI says benign, expert said malicious with high confidence
	a.Store.mu.Lock()
	a.Store.Alerts[al.ID].Analysis.Verdict, a.Store.Alerts[al.ID].Analysis.Confidence = "malicious", 95
	a.Store.mu.Unlock()
	m.verdict = "likely_benign"
	if err := a.aiInvestigateAlert(al.ID, true); err != nil {
		t.Fatal(err)
	}
	a.Store.mu.RLock()
	an = *a.Store.Alerts[al.ID].Analysis
	status := a.Store.Alerts[al.ID].Status
	a.Store.mu.RUnlock()
	if an.Verdict != "malicious" || an.AIDisagreement == "" || status != "new" {
		t.Fatalf("floor not applied: %s %q status %s", an.Verdict, an.AIDisagreement, status)
	}
}

func TestAIFallbackAndAPI(t *testing.T) {
	m := newMockLLM(t)
	m.noTools = true
	a, al, _ := aiTestApp(t, m)
	if err := a.aiInvestigateAlert(al.ID, true); err != nil {
		t.Fatal(err)
	}
	a.Store.mu.RLock()
	an := *a.Store.Alerts[al.ID].Analysis
	a.Store.mu.RUnlock()
	if an.Verdict != "malicious" || len(an.AITrace) < 5 {
		t.Fatalf("fallback: %+v", an)
	}
	// connectivity test endpoint
	m.noTools = false
	h := a.Handler()
	var cookie *http.Cookie
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"admin","password":"Test-Password-123!"}`)))
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	// MFA is mandatory by default: the test checks the handler directly
	_ = cookie
	req := httptest.NewRequest("POST", "/api/settings/ai/test", nil)
	rec = httptest.NewRecorder()
	a.apiAITest(rec, req)
	var res map[string]any
	json.Unmarshal(rec.Body.Bytes(), &res)
	if res["ok"] != true || res["tools"] != "pris en charge" || res["json_ok"] != true || len(res["models"].([]any)) != 2 {
		t.Fatalf("test endpoint: %v", res)
	}
}

func TestParseAIResult(t *testing.T) {
	if _, err := parseAIResult("Je pense que c'est grave."); err == nil {
		t.Fatal("free text accepted")
	}
	if _, err := parseAIResult(`{"verdict":"pwned","summary":"x"}`); err == nil {
		t.Fatal("bad verdict accepted")
	}
	r, err := parseAIResult("Voici :\n```json\n{\"verdict\":\"Suspicious\",\"confidence\":140,\"summary\":\"ok\"}\n```")
	if err != nil || r.Verdict != "suspicious" || r.Confidence != 100 {
		t.Fatalf("%+v %v", r, err)
	}
}

// TestAIRealModel runs against a real inference server when configured
// (CI workflow e2e-llm: Ollama + small open-weight model).
func TestAIRealModel(t *testing.T) {
	ep, model := os.Getenv("SAF_LLM_ENDPOINT"), os.Getenv("SAF_LLM_MODEL")
	if ep == "" {
		t.Skip("SAF_LLM_ENDPOINT non défini")
	}
	m := newMockLLM(t) // only to build the app; endpoint replaced below
	a, al, _ := aiTestApp(t, m)
	st := *a.Settings()
	st.LLMEndpoint, st.LLMModel, st.LLMKey, st.LLMTimeoutSec, st.LLMPseudonymize = ep, model, "", 600, false
	a.Store.mu.Lock()
	a.publishSettings(&st)
	a.Store.mu.Unlock()
	stop := make(chan struct{})
	defer close(stop)
	go answerQueries(a, stop)
	rec := httptest.NewRecorder()
	a.apiAITest(rec, httptest.NewRequest("POST", "/api/settings/ai/test", nil))
	t.Logf("test : %s", rec.Body.String())
	if err := a.aiInvestigateAlert(al.ID, true); err != nil {
		t.Fatal(err)
	}
	a.Store.mu.RLock()
	an := *a.Store.Alerts[al.ID].Analysis
	a.Store.mu.RUnlock()
	b, _ := json.MarshalIndent(an, "", "  ")
	t.Logf("analyse :\n%s", b)
	if len(an.AITrace) == 0 || an.AIError != "" {
		t.Fatalf("no tool used or error: %s", an.AIError)
	}
}
