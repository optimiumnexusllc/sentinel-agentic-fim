package saf

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func get(t *testing.T, a *App, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	return w
}

// RFC 9116: Contact and Expires are mandatory, Expires less than a year ahead.
func TestSecurityTxt(t *testing.T) {
	a := newTestApp(t)
	w := get(t, a, "/.well-known/security.txt")
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("security.txt : %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	body := w.Body.String()
	fields := map[string]string{}
	for _, l := range strings.Split(body, "\n") {
		if k, v, ok := strings.Cut(l, ": "); ok && !strings.HasPrefix(l, "#") {
			if _, seen := fields[k]; !seen {
				fields[k] = v
			}
		}
	}
	if !strings.HasPrefix(fields["Contact"], "mailto:") {
		t.Errorf("Contact absent : %q", body)
	}
	exp, err := time.Parse(time.RFC3339, fields["Expires"])
	if err != nil || exp.Before(time.Now()) || exp.After(time.Now().AddDate(1, 0, 0)) {
		t.Errorf("Expires invalide : %q", fields["Expires"])
	}
	for _, k := range []string{"Policy", "Canonical", "CSAF", "Preferred-Languages"} {
		if fields[k] == "" {
			t.Errorf("%s absent", k)
		}
	}
	// a forged Host header is never reflected (cached security.txt)
	rq := httptest.NewRequest("GET", "/.well-known/security.txt", nil)
	rq.Host = "evil.example"
	fw := httptest.NewRecorder()
	a.Handler().ServeHTTP(fw, rq)
	if strings.Contains(fw.Body.String(), "evil.example") || !strings.Contains(fw.Body.String(), "https://localhost:8443/") {
		t.Errorf("hôte forgé repris : %s", fw.Body)
	}
	rq.Host = "localhost:9443"
	fw = httptest.NewRecorder()
	a.Handler().ServeHTTP(fw, rq)
	if !strings.Contains(fw.Body.String(), "https://localhost:9443/") {
		t.Errorf("hôte public légitime ignoré : %s", fw.Body)
	}
	if p := get(t, a, "/security/policy"); p.Code != 200 || !strings.Contains(p.Body.String(), "24 heures") || !strings.Contains(p.Body.String(), "bonne") {
		t.Errorf("politique CVD : %d", p.Code)
	}
}

// Annex II: manufacturer, single point of contact, support end (month and year).
func TestLifecycle(t *testing.T) {
	a := newTestApp(t)
	var l Lifecycle
	if w := get(t, a, "/api/product/lifecycle"); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &l) != nil {
		t.Fatalf("cycle de vie : %d", w.Code)
	}
	if l.SupportEnd != SupportEnd || l.SupportEndLabel != "décembre 2031" || l.SecurityContact == "" || l.Manufacturer == "" || l.Version != Version {
		t.Fatalf("informations incomplètes : %+v", l)
	}
	start, _ := time.Parse("2006-01", PlacedOnMarket)
	end, _ := time.Parse("2006-01", SupportEnd)
	if end.Before(start.AddDate(5, 0, 0).AddDate(0, -1, 0)) {
		t.Fatalf("période de support inférieure à 5 ans : %s → %s", PlacedOnMarket, SupportEnd)
	}
	var pb map[string]any
	json.Unmarshal(get(t, a, "/api/brand").Body.Bytes(), &pb)
	if pb["support_end_label"] != "décembre 2031" {
		t.Errorf("console sans fin de support : %v", pb["support_end_label"])
	}
}

// A reseller extends the support period, never shortens it.
func TestCRABrandValidation(t *testing.T) {
	b := Brand{SupportEnd: "2030-06"}
	if validateCRABrand(b) == "" {
		t.Error("fin de support raccourcie acceptée")
	}
	b.SupportEnd = "2033-12"
	if m := validateCRABrand(b); m != "" {
		t.Errorf("prolongation refusée : %s", m)
	}
	if m, _ := supportEnd(b); m != "2033-12" {
		t.Errorf("prolongation ignorée : %s", m)
	}
	for _, bad := range []Brand{{SupportEnd: "2031-13"}, {SecurityContact: "pas-une-adresse"}, {DocsURL: "javascript:alert(1)"}} {
		if validateCRABrand(bad) == "" {
			t.Errorf("valeur invalide acceptée : %+v", bad)
		}
	}
}

// Every advisory is valid CSAF: product ids defined, statuses, remediation.
func TestCSAFAdvisories(t *testing.T) {
	a := newTestApp(t)
	var idx struct {
		Advisories []advisoryRef `json:"advisories"`
	}
	json.Unmarshal(get(t, a, "/security/advisories/").Body.Bytes(), &idx)
	if len(idx.Advisories) == 0 {
		t.Fatal("aucun avis publié")
	}
	for _, f := range advisoryFiles() {
		w := get(t, a, "/security/advisories/"+f)
		var d struct {
			Document struct {
				CSAFVersion string `json:"csaf_version"`
				Category    string `json:"category"`
				Tracking    struct {
					ID string `json:"id"`
				} `json:"tracking"`
			} `json:"document"`
			ProductTree json.RawMessage `json:"product_tree"`
			Vulns       []struct {
				ProductStatus map[string][]string `json:"product_status"`
				Remediations  []struct {
					ProductIDs []string `json:"product_ids"`
				} `json:"remediations"`
			} `json:"vulnerabilities"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil {
			t.Fatalf("%s : %d", f, w.Code)
		}
		if d.Document.CSAFVersion != "2.0" || d.Document.Category != "csaf_security_advisory" || !strings.HasPrefix(strings.ToLower(f), strings.ToLower(d.Document.Tracking.ID)) {
			t.Errorf("%s : en-tête CSAF invalide", f)
		}
		var compact strings.Builder
		var tb bytes.Buffer
		json.Compact(&tb, d.ProductTree)
		compact.Write(tb.Bytes())
		tree := compact.String()
		for _, v := range d.Vulns {
			if len(v.ProductStatus["known_affected"]) == 0 || len(v.ProductStatus["fixed"]) == 0 || len(v.Remediations) == 0 {
				t.Errorf("%s : statut ou correctif absent", f)
			}
			for _, ids := range v.ProductStatus {
				for _, id := range ids {
					if !strings.Contains(tree, `"product_id":"`+id+`"`) {
						t.Errorf("%s : produit %s non défini", f, id)
					}
				}
			}
		}
	}
	for _, p := range []string{"/security/advisories/..%2fcra.go", "/security/advisories/x.txt"} {
		if w := get(t, a, p); w.Code == 200 {
			t.Errorf("%s servi", p)
		}
	}
	var meta map[string]any
	if w := get(t, a, "/.well-known/csaf/provider-metadata.json"); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &meta) != nil || meta["metadata_version"] != "2.0" {
		t.Fatal("métadonnées CSAF")
	}
}

// The server describes its own components (CycloneDX).
func TestServerSBOM(t *testing.T) {
	a := newTestApp(t)
	if w := get(t, a, "/api/product/sbom"); w.Code != 401 {
		t.Fatalf("SBOM servie sans authentification : %d", w.Code)
	}
	w := adminCaller(t, a)("GET", "/api/product/sbom", nil)
	if w.Code == 503 {
		t.Skip("binaire de test sans informations de construction")
	}
	var d struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			PURL string `json:"purl"`
		} `json:"components"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil || d.BOMFormat != "CycloneDX" {
		t.Fatalf("SBOM : %d", w.Code)
	}
	std := false
	for _, c := range d.Components {
		std = std || strings.HasPrefix(c.PURL, "pkg:golang/stdlib@v")
	}
	if !std {
		t.Error("bibliothèque standard Go absente de la SBOM")
	}
}

// A security update stays on the same x.y line: no new functionality.
func TestSecurityOnlyUpgrade(t *testing.T) {
	for _, c := range []struct {
		cur, tgt string
		ok       bool
	}{{"1.9.0", "1.9.3", true}, {"v1.9.0", "1.9.2", true}, {"1.9", "1.9.1", true}, {"1.8.4", "1.9.0", false},
		{"1.9.3", "1.9.1", false}, {"1.9.1", "1.9.1", false}, {"", "1.9.0", false}, {"1", "1.0.1", false}, {"10.1.0", "1.10.1", false}} {
		if securityOnlyEligible(c.cur, c.tgt) != c.ok {
			t.Errorf("securityOnlyEligible(%q, %q) != %v", c.cur, c.tgt, c.ok)
		}
	}
	a := newTestApp(t)
	dist := filepath.Join(a.Cfg.DataDir, "dist")
	os.MkdirAll(dist, 0o755)
	os.WriteFile(filepath.Join(dist, "sentinel-fim-agent-bin-linux-amd64"), []byte("agent"), 0o644)
	os.WriteFile(filepath.Join(dist, "sentinel-fim-agent-bin.version"), []byte("1.9.1\n"), 0o644)
	a.Store.mu.Lock()
	for id, v := range map[string]string{"h19": "1.9.0", "h18": "1.8.3"} {
		a.Store.Hosts[id] = &Host{ID: id, Hostname: id, Platform: "linux", AgentKind: "native", AgentVersion: v, Group: "prod", NodeKeyHash: "x"}
	}
	a.Store.mu.Unlock()
	call := adminCaller(t, a)
	w := call("POST", "/api/agents/command", map[string]any{"kind": "upgrade", "group": "prod", "security_only": true})
	var r struct{ Queued, Skipped int }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Queued != 1 || r.Skipped != 1 {
		t.Fatalf("sécurité uniquement : %d %s", w.Code, w.Body)
	}
	a.Store.mu.RLock()
	cmds19, cmds18 := a.Store.Hosts["h19"].AgentCommands, a.Store.Hosts["h18"].AgentCommands
	a.Store.mu.RUnlock()
	if len(cmds19) != 1 || cmds19[0].Args["channel"] != "security" || len(cmds18) != 0 {
		t.Fatalf("commandes : %+v / %+v", cmds19, cmds18)
	}
	if w := call("POST", "/api/agents/command", map[string]any{"kind": "upgrade", "hosts": []string{"h18"}, "security_only": true}); w.Code != 400 {
		t.Fatalf("mise à jour fonctionnelle passée pour une mise à jour de sécurité : %d", w.Code)
	}
}

// Decommissioning: refused while the server runs or without confirmation;
// afterwards nothing is left.
func TestDecommission(t *testing.T) {
	a := newTestApp(t)
	dir := a.Cfg.DataDir
	var out strings.Builder
	if err := Decommission(dir, "", &out); err == nil {
		t.Fatal("sans confirmation")
	}
	if err := Decommission(dir, dir, &out); err == nil || !strings.Contains(err.Error(), "arrêtez") {
		t.Fatalf("serveur en marche : %v", err)
	}
	a.Store.Close()
	if err := Decommission(dir, dir, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("répertoire encore présent : %v", err)
	}
	if !strings.Contains(out.String(), "secret") {
		t.Errorf("rapport : %s", out.String())
	}
	if err := Decommission(t.TempDir(), "", &out); err == nil {
		t.Error("répertoire quelconque accepté")
	}
}

// Every embedded advisory reaches the index: none is served yet unlisted.
func TestAdvisoryIndexComplete(t *testing.T) {
	a := newTestApp(t)
	ads := a.advisories(httptest.NewRequest("GET", "/", nil))
	if len(ads) != len(advisoryFiles()) {
		t.Fatalf("index : %d avis pour %d fichiers", len(ads), len(advisoryFiles()))
	}
	for _, ad := range ads {
		if ad.ID == "" || ad.Released == "" || ad.Severity == "" {
			t.Errorf("avis incomplet : %+v", ad)
		}
	}
	if !monthRe.MatchString(SupportEnd) || !monthRe.MatchString(PlacedOnMarket) {
		t.Fatal("dates de support mal formées")
	}
}

// An agent whose version is unknown is never upgraded as "security only".
func TestSecurityOnlyUnknownVersion(t *testing.T) {
	a := newTestApp(t)
	dist := filepath.Join(a.Cfg.DataDir, "dist")
	os.MkdirAll(dist, 0o755)
	os.WriteFile(filepath.Join(dist, "sentinel-fim-agent-bin-linux-amd64"), []byte("agent"), 0o644)
	os.WriteFile(filepath.Join(dist, "sentinel-fim-agent-bin.version"), []byte("1.9.1\n"), 0o644)
	a.Store.mu.Lock()
	a.Store.Hosts["hx"] = &Host{ID: "hx", Hostname: "hx", Platform: "linux", AgentKind: "native", Group: "g", NodeKeyHash: "x"}
	a.Store.mu.Unlock()
	w := adminCaller(t, a)("POST", "/api/agents/command", map[string]any{"kind": "upgrade", "group": "g", "security_only": true})
	if w.Code != 400 || !strings.Contains(w.Body.String(), "inconnue pour 1") {
		t.Fatalf("version inconnue : %d %s", w.Code, w.Body)
	}
}

// A tool result that cannot be serialised is an error, never an empty success.
func TestToolTextUnserialisable(t *testing.T) {
	out := toolText(map[string]any{"x": func() {}}, false)
	if out["isError"] != true {
		t.Fatalf("succès sans données : %v", out)
	}
}

// A directory that is not a server's data directory is never wiped, and the
// confirmation must name the same directory.
func TestDecommissionRejectsForeignDir(t *testing.T) {
	var out strings.Builder
	d := t.TempDir()
	f := filepath.Join(d, "precieux.txt")
	os.WriteFile(f, []byte("x"), 0o600)
	if err := Decommission(d, d, &out); err == nil || !strings.Contains(err.Error(), "ne ressemble pas") {
		t.Fatalf("répertoire étranger : %v", err)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("fichier étranger effacé")
	}
	if Decommission(d, d+"x", &out) == nil {
		t.Fatal("confirmation d'un autre répertoire acceptée")
	}
}
