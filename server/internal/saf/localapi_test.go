package saf

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestLocalAPI(t *testing.T) {
	a := newTestApp(t)
	tok, err := os.ReadFile(a.localTokenPath())
	if err != nil || len(strings.TrimSpace(string(tok))) != 64 {
		t.Fatalf("jeton local : %q %v", tok, err)
	}
	if fi, _ := os.Stat(a.localTokenPath()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("droits du jeton : %v", fi.Mode())
	}
	h := a.Handler()
	call := func(path, remote, token string) (int, map[string]any) {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = remote
		if token != "" {
			r.Header.Set("X-SAF-Local-Token", token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var m map[string]any
		json.Unmarshal(w.Body.Bytes(), &m)
		return w.Code, m
	}
	good := strings.TrimSpace(string(tok))
	if c, _ := call("/api/local/join", "10.1.2.3:5555", good); c != http.StatusForbidden {
		t.Fatalf("hors boucle locale accepté : %d", c)
	}
	if c, _ := call("/api/local/join", "127.0.0.1:5555", "faux"); c != http.StatusForbidden {
		t.Fatalf("mauvais jeton accepté : %d", c)
	}
	c, m := call("/api/local/join?group=recette", "127.0.0.1:5555", good)
	if c != 200 || m["group"] != "recette" || !strings.Contains(m["linux"].(string), "SAF_SECRET=") || !strings.Contains(m["windows"].(string), "install/windows.ps1") {
		t.Fatalf("commande de jointure : %d %v", c, m)
	}
	if c, m := call("/api/local/join?via=localhost", "127.0.0.1:5555", good); c != 200 || !strings.Contains(m["linux"].(string), "https://localhost:") || !strings.Contains(m["linux"].(string), "linux.sh?host=localhost") {
		t.Fatalf("jointure par localhost : %d %v", c, m)
	}
	if c, _ := call("/api/local/join?via=evil.example", "127.0.0.1:5555", good); c != 400 {
		t.Fatalf("nom hors certificat accepté : %d", c)
	}
	if c, m := call("/api/local/join?group=inexistant", "[::1]:5555", good); c != 404 || m["groups"] == nil {
		t.Fatalf("groupe inconnu : %d %v", c, m)
	}
	testHost(a)
	c, m = call("/api/local/agents", "127.0.0.1:1", good)
	if c != 200 || len(m["agents"].([]any)) != 1 {
		t.Fatalf("agents : %d %v", c, m)
	}
	if c, m := call("/api/local/summary", "127.0.0.1:1", good); c != 200 || m["agents_total"].(float64) != 1 {
		t.Fatalf("synthèse : %d %v", c, m)
	}
}
