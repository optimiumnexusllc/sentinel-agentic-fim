// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A tenant account sees only its groups, and nothing else of the platform:
// every registered route outside the tenant list answers 403.
func TestTenantIsolation(t *testing.T) {
	a := newTestApp(t)
	hd := a.Handler()
	now := time.Now().UTC()
	ha := &Host{ID: "ha", Hostname: "srv-banque-a-01", Platform: "linux", Group: "banque-a", NodeKeyHash: "x", LastSeen: now}
	hb := &Host{ID: "hb", Hostname: "srv-banque-b-01", Platform: "linux", Group: "banque-b", NodeKeyHash: "y", LastSeen: now}
	u := &User{ID: "usr_a", Username: "analyste.a", Role: "analyst", MFAEnabled: true, Scope: []string{"banque-a"}}
	a.Store.mu.Lock()
	a.Store.Hosts[ha.ID], a.Store.Hosts[hb.ID], a.Store.Users[u.ID] = ha, hb, u
	a.Store.mu.Unlock()
	for _, h := range []*Host{ha, hb} {
		a.processEvents(h, []*Event{{Source: "audit", Path: "/etc/ld.so.preload", Action: "created", SHA256: shaHex(h.ID), Process: "/usr/bin/python3", TS: now}})
	}
	var alB, evB string
	for _, al := range a.Store.Alerts {
		if al.HostID == "hb" {
			alB = al.ID
		}
	}
	for _, e := range a.Store.Events(nil, 10) {
		if e.HostID == "hb" {
			evB = e.ID
		}
	}
	tok := a.sessions.Create(u.ID, "127.0.0.1")
	call := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		r.Header.Set("X-SAF-Request", "1")
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		w := httptest.NewRecorder()
		hd.ServeHTTP(w, r)
		return w
	}
	for _, p := range []string{"/api/hosts", "/api/alerts", "/api/events", "/api/auth/me"} {
		w := call("GET", p, "")
		if w.Code != 200 || strings.Contains(w.Body.String(), "banque-b") || (p != "/api/auth/me" && !strings.Contains(w.Body.String(), "banque-a")) {
			t.Fatalf("%s : %d %s", p, w.Code, w.Body.String()[:min(300, w.Body.Len())])
		}
	}
	for _, p := range []string{"/api/hosts/hb", "/api/alerts/" + alB, "/api/events/" + evB} {
		if w := call("GET", p, ""); w.Code != 404 {
			t.Fatalf("%s d'un autre mandant : %d", p, w.Code)
		}
	}
	if w := call("POST", "/api/alerts/"+alB+"/note", `{"text":"x"}`); w.Code != 404 {
		t.Fatalf("note sur l'alerte d'un autre mandant : %d", w.Code)
	}
	// every route of the console outside the tenant list is refused
	src, _ := os.ReadFile("api.go")
	re := regexp.MustCompile(`mux\.HandleFunc\("(GET|POST|PUT|DELETE) (/api/[^"]+)", a\.auth\(`)
	n := 0
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		pattern := m[1] + " " + m[2]
		if scopedRoutes[pattern] {
			continue
		}
		path := strings.NewReplacer("{id}", "x", "{file}", "x", "{name}", "x", "{system}", "x", "{kind}", "x", "{day}", "x", "{group}", "x").Replace(m[2])
		path = regexp.MustCompile(`\{[a-z_]+\}`).ReplaceAllString(path, "x")
		if w := call(m[1], path, "{}"); w.Code != 403 {
			t.Errorf("%s accessible à un compte de mandant : %d", pattern, w.Code)
		}
		n++
	}
	if n < 100 {
		t.Fatalf("seulement %d routes contrôlées", n)
	}
}
