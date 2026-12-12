package saf

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func adminCaller(t *testing.T, a *App) func(method, path string, body any) *httptest.ResponseRecorder {
	h := a.Handler()
	a.Store.mu.Lock()
	var admin *User
	for _, u := range a.Store.Users {
		admin = u
	}
	admin.MFAEnabled = true
	a.Store.mu.Unlock()
	tok := a.sessions.Create(admin.ID, "127.0.0.1")
	return func(method, path string, body any) *httptest.ResponseRecorder {
		var rd *bytes.Reader
		if s, ok := body.(string); ok {
			rd = bytes.NewReader([]byte(s))
		} else {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		r := httptest.NewRequest(method, path, rd)
		r.Header.Set("X-SAF-Request", "1")
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
}

func pngBytes(w, h int, rgba bool) []byte {
	var img image.Image
	if rgba {
		m := image.NewNRGBA(image.Rect(0, 0, w, h))
		m.Set(1, 1, color.NRGBA{200, 10, 10, 255})
		img = m
	} else {
		m := image.NewRGBA(image.Rect(0, 0, w, h))
		for x := 0; x < w; x += 7 {
			m.Set(x, 0, color.RGBA{1, 2, 3, 255})
		}
		img = m
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}

func TestSanitizeSVG(t *testing.T) {
	in := `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10" onload="alert(1)">
<script>alert(2)</script><foreignObject><div>x</div></foreignObject>
<a href="https://evil.example"><path d="M0 0h10"/></a>
<use xlink:href="https://evil.example/x.svg#a"/><use href="#ok"/>
<rect style="fill:url(https://evil.example/x)" width="2" height="2"/><rect style="fill:url(#g)" width="1" height="1" onclick="x()"/>
<style>@import url(https://evil.example/x.css);</style><circle r="3" fill="#22d3ee"/></svg>`
	out, removed, err := sanitizeSVG([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, bad := range []string{"script", "alert", "foreignObject", "evil.example", "onload", "onclick", "@import"} {
		if strings.Contains(s, bad) {
			t.Fatalf("%q conservé : %s", bad, s)
		}
	}
	if !strings.HasSuffix(s, "</svg>") {
		t.Fatalf("texte hors de la racine conservé : %q", s[len(s)-20:])
	}
	for _, good := range []string{`<circle r="3" fill="#22d3ee">`, `href="#ok"`, `url(#g)`, `viewBox="0 0 10 10"`} {
		if !strings.Contains(s, good) {
			t.Fatalf("%q perdu : %s", good, s)
		}
	}
	if removed < 7 {
		t.Fatalf("retraits comptés : %d", removed)
	}
	if _, _, err := sanitizeSVG([]byte(`<!DOCTYPE svg [<!ENTITY x SYSTEM "file:///etc/passwd">]><svg>&x;</svg>`)); err == nil {
		t.Fatal("DOCTYPE/ENTITY accepté")
	}
	if _, _, err := sanitizeSVG([]byte(`<html><body/></html>`)); err == nil {
		t.Fatal("document sans <svg> accepté")
	}
}

func TestCheckAsset(t *testing.T) {
	if _, ext, _, err := checkAsset("logo", pngBytes(64, 64, true)); err != nil || ext != "png" {
		t.Fatalf("logo PNG : %s %v", ext, err)
	}
	if _, _, _, err := checkAsset("grub_bg", pngBytes(1024, 768, false)); err == nil {
		t.Fatal("fond GRUB aux mauvaises dimensions accepté")
	}
	if _, _, _, err := checkAsset("grub_bg", pngBytes(1920, 1080, false)); err != nil {
		t.Fatalf("fond GRUB valide refusé : %v", err)
	}
	if _, _, _, err := checkAsset("favicon", []byte("<?php echo 1; ?>")); err == nil {
		t.Fatal("fichier quelconque accepté")
	}
	if _, _, _, err := checkAsset("font", pngBytes(8, 8, true)); err == nil {
		t.Fatal("PNG accepté comme police")
	}
	if _, _, _, err := checkAsset("inconnu", []byte("x")); err == nil {
		t.Fatal("type inconnu accepté")
	}
	if c := contrastRatio("#ffffff", "#000000"); c != 21 {
		t.Fatalf("contraste blanc/noir : %v", c)
	}
}

func TestWhiteLabelWorkflow(t *testing.T) {
	a := newTestApp(t)
	call := adminCaller(t, a)
	// public brand before any profile: base
	pub := func(host string) map[string]any {
		r := httptest.NewRequest("GET", "/api/brand", nil)
		r.Host = host
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		var m map[string]any
		json.Unmarshal(w.Body.Bytes(), &m)
		return m
	}
	if m := pub("localhost"); m["name"] != "SENTINEL-AGENTIC-FIM" || m["profile"] != "" {
		t.Fatalf("marque de base : %v", m)
	}
	if w := call("POST", "/api/branding/profiles", map[string]string{"id": "banque-a", "label": "Banque A"}); w.Code != 200 {
		t.Fatalf("création : %d %s", w.Code, w.Body)
	}
	// logo upload (SVG sanitised) and boot image
	svg := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><script>x</script><circle r="4" cx="5" cy="5" fill="#0055a4"/></svg>`
	w := call("POST", "/api/branding/assets", map[string]string{"kind": "logo", "name": "logo.svg", "data": base64.StdEncoding.EncodeToString([]byte(svg))})
	var up struct {
		File     string
		URL      string
		Warnings []string
	}
	json.Unmarshal(w.Body.Bytes(), &up)
	if w.Code != 200 || len(up.Warnings) == 0 {
		t.Fatalf("dépôt du logo : %d %s", w.Code, w.Body)
	}
	w = call("POST", "/api/branding/assets", map[string]string{"kind": "grub_bg", "data": "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes(1920, 1080, false))})
	var gb struct{ File string }
	json.Unmarshal(w.Body.Bytes(), &gb)
	if w.Code != 200 {
		t.Fatalf("fond GRUB : %d %s", w.Code, w.Body)
	}
	// invalid profile refused with reasons
	b := a.brand()
	b.Name, b.Primary = "", "bleu"
	if w := call("PUT", "/api/branding/profiles/banque-a", map[string]any{"brand": b}); w.Code != 400 || !strings.Contains(w.Body.String(), "obligatoire") || !strings.Contains(w.Body.String(), "#RRGGBB") {
		t.Fatalf("profil invalide : %d %s", w.Code, w.Body)
	}
	b = a.brand()
	b.Name, b.Short, b.Suffix, b.Vendor = "Banque A — Vigie", "VIGIE", "Intégrité", "Banque A SA"
	b.Primary, b.Secondary, b.Theme, b.Font = "#0055a4", "#ef4135", "light", "serif"
	b.Assets = map[string]string{"logo": up.File, "grub_bg": gb.File}
	b.NavLabels = map[string]string{"alertes": "Incidents"}
	b.CustomCSS = ".top h1{letter-spacing:.02em}"
	b.Classification = "C2 — Diffusion restreinte"
	b.PromptLabel = "VIGIE"
	b.OSNotice = `Accès "réservé" $(reboot) ` + "`id`"
	w = call("PUT", "/api/branding/profiles/banque-a", map[string]any{"label": "Banque A", "brand": b, "hosts": []string{"Vigie.Banque-A.example"}})
	if w.Code != 200 {
		t.Fatalf("enregistrement : %d %s", w.Code, w.Body)
	}
	// not active yet, but bound to its host name
	if m := pub("vigie.banque-a.example:8443"); m["name"] != "Banque A — Vigie" || m["profile"] != "banque-a" {
		t.Fatalf("marque par nom d'hôte : %v", m)
	}
	if m := pub("localhost"); m["name"] != "SENTINEL-AGENTIC-FIM" {
		t.Fatalf("marque active inchangée attendue : %v", m["name"])
	}
	// custom CSS escaping the theme refused
	bad := b
	bad.CustomCSS = "body{background:url(https://evil.example/x.png)}"
	if w := call("PUT", "/api/branding/profiles/banque-a", map[string]any{"brand": bad}); w.Code != 400 {
		t.Fatalf("CSS externe accepté : %d", w.Code)
	}
	if w := call("POST", "/api/branding/activate", map[string]string{"id": "banque-a"}); w.Code != 200 {
		t.Fatalf("activation : %d %s", w.Code, w.Body)
	}
	if a.brand().Name != "Banque A — Vigie" || a.brand().MFAIssuerName() != "VIGIE" {
		t.Fatalf("marque active : %+v", a.brand().Name)
	}
	// theme CSS, favicon, asset served
	r := httptest.NewRequest("GET", "/brand/theme.css", nil)
	rw := httptest.NewRecorder()
	a.Handler().ServeHTTP(rw, r)
	css := rw.Body.String()
	if !strings.Contains(css, "--pri:#0055a4") || !strings.Contains(css, "--pri-rgb:0,85,164") || !strings.Contains(css, "Palatino") || !strings.Contains(css, "letter-spacing:.02em") {
		t.Fatalf("thème : %s", css)
	}
	rw = httptest.NewRecorder()
	a.Handler().ServeHTTP(rw, httptest.NewRequest("GET", up.URL, nil))
	if rw.Code != 200 || rw.Header().Get("Content-Type") != "image/svg+xml" || strings.Contains(rw.Body.String(), "script") || rw.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("logo servi : %d %s %v", rw.Code, rw.Body, rw.Header())
	}
	rw = httptest.NewRecorder()
	a.Handler().ServeHTTP(rw, httptest.NewRequest("GET", "/brand/a/..%2Fprofiles.json", nil))
	if rw.Code != 404 {
		t.Fatalf("chemin hors des éléments : %d", rw.Code)
	}
	// operating system: values made inert
	env, err := os.ReadFile(filepath.Join(a.Cfg.DataDir, "branding", "os", "brand.env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(env), `PRODUCT="Banque A — Vigie"`) || !strings.Contains(string(env), `PROMPT_LABEL="VIGIE"`) || strings.ContainsAny(strings.Split(string(env), "NOTICE=")[1][1:40], "$`'") {
		t.Fatalf("brand.env : %s", env)
	}
	if _, err := os.Stat(filepath.Join(a.Cfg.DataDir, "branding", "os", "grub-background.png")); err != nil {
		t.Fatal("fond GRUB non publié pour le système")
	}
	// report carries the brand
	rw = call("GET", "/api/reports/compliance?framework=pci", nil)
	if !strings.Contains(rw.Body.String(), "Banque A — Vigie") || !strings.Contains(rw.Body.String(), "C2 — Diffusion restreinte") || !strings.Contains(rw.Body.String(), "data:image/svg+xml;base64,") {
		t.Fatalf("rapport : %d %.300s", rw.Code, rw.Body)
	}
	// export → import as another profile, signature recognised
	rw = call("GET", "/api/branding/export?id=banque-a", nil)
	var pack brandPack
	json.Unmarshal(rw.Body.Bytes(), &pack)
	if pack.Signature == "" || len(pack.Assets) != 2 {
		t.Fatalf("export : %d %.200s", rw.Code, rw.Body)
	}
	rw = call("POST", "/api/branding/import", map[string]any{"pack": pack, "id": "banque-a-copie"})
	if rw.Code != 200 || !strings.Contains(rw.Body.String(), "signature vérifiée") || !strings.Contains(rw.Body.String(), "déjà attribué") {
		t.Fatalf("import : %d %s", rw.Code, rw.Body)
	}
	// a tampered pack is still checked like an upload
	pack.Profile.Brand.CustomCSS = "@import url(x)"
	if rw := call("POST", "/api/branding/import", map[string]any{"pack": pack, "id": "x"}); rw.Code != 400 {
		t.Fatalf("pack modifié accepté : %d %s", rw.Code, rw.Body)
	}
	// rollback to the creation revision
	var st struct {
		History []struct {
			Rev     int
			Profile string
			Action  string
		}
	}
	json.Unmarshal(call("GET", "/api/branding", nil).Body.Bytes(), &st)
	first := 0
	for _, h := range st.History {
		if h.Profile == "banque-a" && h.Action == "création" {
			first = h.Rev
		}
	}
	if rw := call("POST", "/api/branding/rollback", map[string]int{"rev": first}); rw.Code != 200 || a.brand().Name != "SENTINEL-AGENTIC-FIM" {
		t.Fatalf("retour arrière : %d %s / %s", rw.Code, rw.Body, a.brand().Name)
	}
	// active profile cannot be deleted; base can be re-activated
	if rw := call("DELETE", "/api/branding/profiles/banque-a", nil); rw.Code != 400 {
		t.Fatalf("suppression du profil actif : %d", rw.Code)
	}
	if rw := call("POST", "/api/branding/activate", map[string]string{"id": "base"}); rw.Code != 200 || a.brand().Name != "SENTINEL-AGENTIC-FIM" {
		t.Fatal("retour à la charte de base")
	}
	// persisted across restarts
	var saved brandState
	raw, _ := os.ReadFile(filepath.Join(a.Cfg.DataDir, "branding", "profiles.json"))
	json.Unmarshal(raw, &saved)
	if saved.Profiles["banque-a-copie"] == nil || saved.Profiles["banque-a-copie"].Brand.Name != "Banque A — Vigie" || saved.Active != "" {
		t.Fatal("profils non persistés")
	}
}

func TestWhiteLabelLocks(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "brand.json")
	os.WriteFile(f, []byte(`{"vendor":"Revendeur SAS","copyright":"© Revendeur","locked":["vendor","copyright"]}`), 0o644)
	a, err := New(Config{DataDir: filepath.Join(dir, "data"), PublicHost: "localhost", Listen: ":8443", AdminPass: "Test-Password-123!", BrandFile: f})
	if err != nil {
		t.Fatal(err)
	}
	call := adminCaller(t, a)
	call("POST", "/api/branding/profiles", map[string]string{"id": "p"})
	b := a.brand()
	b.Vendor, b.Copyright, b.Name = "Pirate", "© Pirate", "Autre nom"
	if w := call("PUT", "/api/branding/profiles/p", map[string]any{"brand": b}); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	call("POST", "/api/branding/activate", map[string]string{"id": "p"})
	if got := a.brand(); got.Vendor != "Revendeur SAS" || got.Copyright != "© Revendeur" || got.Name != "Autre nom" {
		t.Fatalf("verrous de l'éditeur : %+v", got)
	}
}
