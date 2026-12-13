// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — white-label module.
//
// The base brand (built-in defaults + the reseller's --brand file) is the
// starting point. Administrators then manage brand profiles from the console:
//
//   - every element is editable: identity, logos and images, colours, theme,
//     typography, login page, console texts, communications, reports and the
//     appliance's operating system (GRUB, boot screen, banners, shell);
//   - several profiles, one active; a profile can also be bound to host names
//     (one server, several banks or subsidiaries, each with its own look);
//   - each save is a revision: history, rollback, audit log entry;
//   - the reseller's file can lock fields (vendor, copyright...) that the
//     console then cannot change;
//   - uploaded files are checked (type, size, dimensions) and SVG is
//     sanitised (no script, event handler, external reference);
//   - signed, portable brand packs (export / import), also through the local
//     API for the command line;
//   - the active brand is published for the appliance's operating system
//     (<data>/branding/os), which sentinel-fim-branding applies.

package saf

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- store

type brandProfile struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	Brand     Brand     `json:"brand"`
	Hosts     []string  `json:"hosts,omitempty"`
	Rev       int       `json:"rev"`
	Updated   time.Time `json:"updated"`
	UpdatedBy string    `json:"updated_by"`
}

type brandRev struct {
	Rev     int       `json:"rev"`
	Profile string    `json:"profile"`
	Label   string    `json:"label"`
	Action  string    `json:"action"`
	At      time.Time `json:"at"`
	By      string    `json:"by"`
	Brand   Brand     `json:"brand"`
}

type brandState struct {
	Active   string                   `json:"active"` // "" = base brand
	Profiles map[string]*brandProfile `json:"profiles"`
	History  []brandRev               `json:"history"`
	Seq      int                      `json:"seq"`
}

type whiteLabel struct {
	mu    sync.RWMutex
	dir   string
	base  Brand
	st    brandState
	cache map[string]Brand // resolved brands by profile id ("" = base)
}

const brandHistoryMax = 60

var brandIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

func (a *App) initWhiteLabel() {
	wl := &whiteLabel{dir: filepath.Join(a.Cfg.DataDir, "branding"), base: LoadBrand(a.Cfg.BrandFile)}
	wl.base.LogoSVG = sanitizeSVGString(wl.base.LogoSVG)
	os.MkdirAll(filepath.Join(wl.dir, "assets"), 0o700)
	wl.st.Profiles = map[string]*brandProfile{}
	if b, err := os.ReadFile(filepath.Join(wl.dir, "profiles.json")); err == nil {
		if err := json.Unmarshal(b, &wl.st); err != nil {
			log.Printf("marque blanche : profiles.json illisible (%v) : charte de base", err)
		}
	}
	if wl.st.Profiles == nil {
		wl.st.Profiles = map[string]*brandProfile{}
	}
	if wl.st.Active != "" && wl.st.Profiles[wl.st.Active] == nil {
		wl.st.Active = ""
	}
	wl.rebuild()
	a.wl = wl
	a.publishOSBrand()
}

// rebuild recomputes the resolved brands (lock held for writing or at init).
func (wl *whiteLabel) rebuild() {
	wl.cache = map[string]Brand{"": wl.base}
	for id, p := range wl.st.Profiles {
		b := wl.enforceLocks(p.Brand)
		b.Version = Version
		wl.cache[id] = b
	}
}

func (wl *whiteLabel) save() error {
	b, _ := json.MarshalIndent(wl.st, "", " ")
	p := filepath.Join(wl.dir, "profiles.json")
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// enforceLocks puts back the base values of the fields the reseller locked.
func (wl *whiteLabel) enforceLocks(b Brand) Brand {
	if len(wl.base.Locked) == 0 {
		b.Locked = nil
		return b
	}
	var cur, base map[string]any
	j, _ := json.Marshal(b)
	json.Unmarshal(j, &cur)
	j, _ = json.Marshal(wl.base)
	json.Unmarshal(j, &base)
	for _, k := range wl.base.Locked {
		if v, ok := base[k]; ok {
			cur[k] = v
		} else {
			delete(cur, k)
		}
	}
	j, _ = json.Marshal(cur)
	var out Brand
	json.Unmarshal(j, &out)
	out.Locked = append([]string(nil), wl.base.Locked...)
	return out
}

// brand is the active brand (reports, notifications, PKI, MFA...).
func (a *App) brand() Brand {
	if a.wl == nil {
		return a.Brand
	}
	a.wl.mu.RLock()
	defer a.wl.mu.RUnlock()
	return a.wl.cache[a.wl.st.Active]
}

// brandFor is the brand of a request: the profile bound to the host name the
// browser used, otherwise the active brand.
func (a *App) brandFor(r *http.Request) (Brand, string) {
	if a.wl == nil {
		return a.Brand, ""
	}
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	a.wl.mu.RLock()
	defer a.wl.mu.RUnlock()
	for id, p := range a.wl.st.Profiles {
		for _, h := range p.Hosts {
			if strings.EqualFold(h, host) {
				return a.wl.cache[id], id
			}
		}
	}
	return a.wl.cache[a.wl.st.Active], a.wl.st.Active
}

// ---------------------------------------------------------------- assets

type assetKind struct {
	Label   string   `json:"label"`
	Types   []string `json:"types"`
	MaxKB   int      `json:"max_kb"`
	MaxW    int      `json:"max_w,omitempty"`
	MaxH    int      `json:"max_h,omitempty"`
	ExactW  int      `json:"exact_w,omitempty"`
	ExactH  int      `json:"exact_h,omitempty"`
	Hint    string   `json:"hint"`
	BootPNG bool     `json:"-"` // PNG readable by GRUB/Plymouth (8-bit, not interlaced)
}

var brandAssetKinds = map[string]assetKind{
	"logo":          {Label: "Logo (emblème)", Types: []string{"svg", "png", "webp"}, MaxKB: 512, MaxW: 2048, MaxH: 2048, Hint: "Carré de préférence, fond transparent. Remplace le bouclier dans la console et sur la page de connexion."},
	"logo_wide":     {Label: "Logo horizontal (logotype)", Types: []string{"svg", "png", "webp"}, MaxKB: 512, MaxW: 4096, MaxH: 1024, Hint: "Logo et nom ensemble. S'il est fourni, il remplace l'emblème et le nom dans le menu."},
	"favicon":       {Label: "Icône d'onglet", Types: []string{"svg", "png", "ico"}, MaxKB: 256, MaxW: 512, MaxH: 512, Hint: "SVG ou PNG carré (64 × 64 minimum)."},
	"login_bg":      {Label: "Image de la page de connexion", Types: []string{"jpg", "png", "webp"}, MaxKB: 3072, MaxW: 4096, MaxH: 4096, Hint: "Photo ou illustration en fond, assombrie automatiquement."},
	"report_logo":   {Label: "Logo des rapports", Types: []string{"svg", "png"}, MaxKB: 512, MaxW: 2048, MaxH: 1024, Hint: "En tête des rapports de conformité et dossiers auditeur. Par défaut : le logo."},
	"font":          {Label: "Police (normale)", Types: []string{"woff2"}, MaxKB: 1024, Hint: "Fichier WOFF2 dont vous détenez la licence de diffusion web."},
	"font_bold":     {Label: "Police (grasse)", Types: []string{"woff2"}, MaxKB: 1024, Hint: "Optionnelle : graisse 600-700."},
	"grub_bg":       {Label: "Fond du menu de démarrage (GRUB)", Types: []string{"png"}, MaxKB: 4096, ExactW: 1920, ExactH: 1080, BootPNG: true, Hint: "PNG 1920 × 1080. Généré automatiquement depuis la marque (onglet Système) ou fourni."},
	"boot_logo":     {Label: "Logo de l'écran de démarrage (Plymouth)", Types: []string{"png"}, MaxKB: 1024, MaxW: 600, MaxH: 600, BootPNG: true, Hint: "PNG transparent, 220 × 220 conseillé."},
	"boot_wordmark": {Label: "Nom sur l'écran de démarrage", Types: []string{"png"}, MaxKB: 1024, MaxW: 1200, MaxH: 400, BootPNG: true, Hint: "PNG transparent avec le nom du produit."},
}

var assetFileRe = regexp.MustCompile(`^[0-9a-f]{64}\.(svg|png|webp|jpg|ico|woff2)$`)

var assetMIME = map[string]string{"svg": "image/svg+xml", "png": "image/png", "webp": "image/webp", "jpg": "image/jpeg", "ico": "image/x-icon", "woff2": "font/woff2"}

// sniffAsset finds the real type of an uploaded file from its content.
func sniffAsset(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return "png"
	case bytes.HasPrefix(b, []byte("\xff\xd8\xff")):
		return "jpg"
	case len(b) > 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")):
		return "webp"
	case bytes.HasPrefix(b, []byte("\x00\x00\x01\x00")):
		return "ico"
	case bytes.HasPrefix(b, []byte("wOF2")):
		return "woff2"
	}
	t := bytes.TrimSpace(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")))
	if bytes.HasPrefix(t, []byte("<")) && bytes.Contains(t[:min(len(t), 4096)], []byte("<svg")) {
		return "svg"
	}
	return ""
}

// checkAsset validates an upload for a kind and returns the bytes to store.
func checkAsset(kind string, b []byte) ([]byte, string, []string, error) {
	k, ok := brandAssetKinds[kind]
	if !ok {
		return nil, "", nil, errors.New("type d'élément inconnu")
	}
	if len(b) == 0 {
		return nil, "", nil, errors.New("fichier vide")
	}
	if len(b) > k.MaxKB<<10 {
		return nil, "", nil, fmt.Errorf("fichier trop volumineux : %d Ko au plus", k.MaxKB)
	}
	ext := sniffAsset(b)
	allowed := false
	for _, t := range k.Types {
		allowed = allowed || t == ext
	}
	if !allowed {
		return nil, "", nil, fmt.Errorf("format non accepté ici (%s) : %s attendu", nz(ext, "inconnu"), strings.Join(k.Types, ", "))
	}
	var warns []string
	switch ext {
	case "svg":
		clean, removed, err := sanitizeSVG(b)
		if err != nil {
			return nil, "", nil, err
		}
		if removed > 0 {
			warns = append(warns, fmt.Sprintf("SVG assaini : %d élément(s) ou attribut(s) actif(s) retiré(s)", removed))
		}
		b = clean
	case "png", "jpg":
		cfg, _, err := image.DecodeConfig(bytes.NewReader(b))
		if err != nil {
			return nil, "", nil, fmt.Errorf("image illisible : %v", err)
		}
		if (k.MaxW > 0 && cfg.Width > k.MaxW) || (k.MaxH > 0 && cfg.Height > k.MaxH) {
			return nil, "", nil, fmt.Errorf("image trop grande : %d × %d au plus", k.MaxW, k.MaxH)
		}
		if k.ExactW > 0 && (cfg.Width != k.ExactW || cfg.Height != k.ExactH) {
			return nil, "", nil, fmt.Errorf("dimensions attendues : %d × %d (reçu %d × %d)", k.ExactW, k.ExactH, cfg.Width, cfg.Height)
		}
		if k.BootPNG {
			// GRUB reads 8-bit RGB/RGBA PNG without interlacing only
			if len(b) < 29 || b[24] != 8 || (b[25] != 2 && b[25] != 6) || b[28] != 0 {
				return nil, "", nil, errors.New("PNG 8 bits par canal, RGB ou RGBA, non entrelacé attendu (lisible au démarrage)")
			}
		}
	}
	return b, ext, warns, nil
}

func (wl *whiteLabel) storeAsset(b []byte, ext string) (string, error) {
	h := sha256.Sum256(b)
	name := hex.EncodeToString(h[:]) + "." + ext
	p := filepath.Join(wl.dir, "assets", name)
	if _, err := os.Stat(p); err == nil {
		return name, nil
	}
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return "", err
	}
	return name, os.Rename(p+".tmp", p)
}

func (wl *whiteLabel) assetPath(name string) (string, bool) {
	if !assetFileRe.MatchString(name) {
		return "", false
	}
	p := filepath.Join(wl.dir, "assets", name)
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	return p, true
}

// ---------------------------------------------------------------- SVG sanitising

var svgElements = map[string]bool{
	"svg": true, "g": true, "path": true, "circle": true, "ellipse": true, "rect": true, "line": true, "polyline": true,
	"polygon": true, "text": true, "tspan": true, "textPath": true, "defs": true, "linearGradient": true, "radialGradient": true,
	"stop": true, "clipPath": true, "mask": true, "title": true, "desc": true, "use": true, "symbol": true, "pattern": true,
	"filter": true, "feGaussianBlur": true, "feOffset": true, "feBlend": true, "feColorMatrix": true, "feMerge": true,
	"feMergeNode": true, "feFlood": true, "feComposite": true, "feDropShadow": true, "marker": true, "style": true, "metadata": false,
}

func unsafeCSS(s string) bool {
	l := strings.ToLower(s)
	if strings.Contains(l, "expression(") || strings.Contains(l, "javascript:") || strings.Contains(l, "@import") || strings.Contains(l, "behavior:") {
		return true
	}
	for i := strings.Index(l, "url("); i >= 0; {
		rest := strings.TrimLeft(l[i+4:], " '\"")
		if !strings.HasPrefix(rest, "#") {
			return true
		}
		j := strings.Index(l[i+4:], "url(")
		if j < 0 {
			break
		}
		i += 4 + j
	}
	return false
}

// sanitizeSVG keeps only drawing elements and attributes: no script, no
// foreignObject, no event handler, no reference outside the document.
func sanitizeSVG(in []byte) ([]byte, int, error) {
	if bytes.Contains(bytes.ToUpper(in), []byte("<!DOCTYPE")) || bytes.Contains(bytes.ToUpper(in), []byte("<!ENTITY")) {
		return nil, 0, errors.New("SVG refusé : déclaration DOCTYPE ou ENTITY")
	}
	d := xml.NewDecoder(bytes.NewReader(in))
	d.Strict = false
	var out bytes.Buffer
	removed, skip, depth, root := 0, 0, 0, false
	inStyle := false
	for {
		tok, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, fmt.Errorf("SVG invalide : %v", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			name := t.Name.Local
			if skip > 0 || !svgElements[name] || t.Name.Space != "" {
				if skip == 0 {
					removed++
				}
				skip++
				continue
			}
			if name == "svg" {
				root = true
			}
			inStyle = name == "style"
			out.WriteString("<" + name)
			for _, at := range t.Attr {
				an := at.Name.Local
				full := an
				if at.Name.Space != "" {
					full = at.Name.Space + ":" + an
				}
				v := at.Value
				lv := strings.ToLower(strings.TrimSpace(v))
				switch {
				case strings.HasPrefix(strings.ToLower(an), "on"),
					strings.Contains(lv, "javascript:"), strings.Contains(lv, "data:text"),
					(an == "href" && !strings.HasPrefix(lv, "#")),
					(an == "style" && unsafeCSS(v)),
					(strings.Contains(lv, "url(") && unsafeCSS(v)),
					at.Name.Space != "" && at.Name.Space != "xmlns" && at.Name.Space != "xlink" && at.Name.Space != "xml":
					removed++
					continue
				}
				out.WriteString(" " + full + `="`)
				xml.EscapeText(&out, []byte(v))
				out.WriteString(`"`)
			}
			out.WriteString(">")
		case xml.EndElement:
			depth--
			if skip > 0 {
				skip--
				continue
			}
			inStyle = false
			out.WriteString("</" + t.Name.Local + ">")
		case xml.CharData:
			if skip > 0 || depth == 0 { // nothing outside the root element
				continue
			}
			if inStyle && unsafeCSS(string(t)) {
				removed++
				continue
			}
			xml.EscapeText(&out, t)
		case xml.Comment, xml.ProcInst, xml.Directive:
			// dropped
		}
	}
	if !root {
		return nil, 0, errors.New("SVG invalide : élément <svg> absent")
	}
	return out.Bytes(), removed, nil
}

func sanitizeSVGString(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	b, _, err := sanitizeSVG([]byte(s))
	if err != nil {
		log.Printf("marque blanche : logo SVG en ligne refusé (%v)", err)
		return ""
	}
	return string(b)
}

// ---------------------------------------------------------------- validation

var hexColorRe = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

var navIDs = []string{"dashboard", "alertes", "evenements", "parc", "requetes", "paiement", "approbations", "changements", "references",
	"empreintes", "conformite", "audit", "profils", "regles", "deploiement", "marque", "parametres"}

func validURL(s string, mailto bool) bool {
	if s == "" {
		return true
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	if mailto && u.Scheme == "mailto" {
		return true
	}
	return (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

func hexRGB(c string) (float64, float64, float64, bool) {
	if !hexColorRe.MatchString(c) {
		return 0, 0, 0, false
	}
	v, _ := strconv.ParseUint(c[1:], 16, 32)
	return float64(v >> 16 & 255), float64(v >> 8 & 255), float64(v & 255), true
}

func luminance(c string) float64 {
	r, g, b, ok := hexRGB(c)
	if !ok {
		return 0
	}
	ch := func(x float64) float64 {
		x /= 255
		if x <= 0.03928 {
			return x / 12.92
		}
		return math.Pow((x+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(r) + 0.7152*ch(g) + 0.0722*ch(b)
}

// contrastRatio is the WCAG 2.x contrast ratio between two colours.
func contrastRatio(a, b string) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return math.Round((la+0.05)/(lb+0.05)*100) / 100
}

// themeSurfaces gives the background and text colours of a theme.
func themeSurfaces(b Brand) (bg, text string) {
	if b.Theme == "light" {
		return nz(b.Background, "#f4f6fb"), "#0f172a"
	}
	return nz(b.Background, "#04060c"), "#e6edf9"
}

type brandCheck struct {
	Errors   []string           `json:"errors"`
	Warnings []string           `json:"warnings"`
	Contrast map[string]float64 `json:"contrast"`
}

func (wl *whiteLabel) validate(b *Brand) brandCheck {
	var c brandCheck
	c.Contrast = map[string]float64{}
	e := func(f string, args ...any) { c.Errors = append(c.Errors, fmt.Sprintf(f, args...)) }
	limits := []struct {
		v    string
		name string
		max  int
		req  bool
	}{
		{b.Name, "nom du produit", 60, true}, {b.Short, "nom court", 24, true}, {b.Suffix, "sous-titre du nom", 40, false},
		{b.Tagline, "accroche", 160, false}, {b.Vendor, "éditeur", 80, true}, {b.LegalName, "raison sociale", 120, false},
		{b.Address, "adresse", 200, false}, {b.SupportPhone, "téléphone", 40, false}, {b.Copyright, "copyright", 120, false},
		{b.DefaultOrg, "organisation", 80, false}, {b.AgentName, "nom de l'agent", 60, false},
		{b.LoginTitle, "titre de connexion", 80, false}, {b.LoginSubtitle, "sous-titre de connexion", 200, false},
		{b.LoginButton, "bouton de connexion", 40, false}, {b.LoginNotice, "mention de connexion", 1200, false},
		{b.WindowTitle, "titre de fenêtre", 80, false}, {b.Footer, "pied de page", 200, false},
		{b.Classification, "classification", 60, false}, {b.Banner, "bandeau", 300, false},
		{b.NotifyPrefix, "préfixe des notifications", 60, false}, {b.EmailSignature, "signature", 600, false},
		{b.CEFVendor, "éditeur CEF", 60, false}, {b.CEFProduct, "produit CEF", 60, false}, {b.MFAIssuer, "émetteur MFA", 40, false},
		{b.ReportTitle, "titre des rapports", 120, false}, {b.ReportFooter, "pied des rapports", 400, false},
		{b.ReportWatermark, "filigrane", 40, false}, {b.OSProduct, "nom système", 60, false},
		{b.OSNotice, "mention légale système", 900, false}, {b.OSWelcome, "description système", 120, false},
		{b.PromptLabel, "étiquette du shell", 24, false},
	}
	for _, l := range limits {
		if l.req && strings.TrimSpace(l.v) == "" {
			e("%s : obligatoire", l.name)
		}
		if len([]rune(l.v)) > l.max {
			e("%s : %d caractères au plus", l.name, l.max)
		}
		if strings.ContainsAny(l.v, "\x00\r") {
			e("%s : caractère de contrôle interdit", l.name)
		}
	}
	for _, f := range []struct{ v, n string }{{b.Name, "nom du produit"}, {b.Short, "nom court"}, {b.Suffix, "sous-titre"}, {b.OSProduct, "nom système"}, {b.PromptLabel, "étiquette du shell"}, {b.Classification, "classification"}} {
		if strings.Contains(f.v, "\n") {
			e("%s : une seule ligne", f.n)
		}
	}
	if b.AgentName != "" && !regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`).MatchString(b.AgentName) {
		e("nom de l'agent : lettres, chiffres, point, tiret uniquement")
	}
	for _, u := range []struct {
		v, n string
		m    bool
	}{{b.Website, "site web", false}, {b.SupportURL, "lien d'assistance", true}, {b.PrivacyURL, "confidentialité", false}, {b.TermsURL, "conditions", false}, {b.HelpURL, "aide", false}} {
		if !validURL(u.v, u.m) {
			e("%s : URL http(s) attendue", u.n)
		}
	}
	if b.SupportMail != "" && !regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`).MatchString(b.SupportMail) {
		e("adresse d'assistance invalide")
	}
	if msg := validateCRABrand(*b); msg != "" {
		e("%s", msg)
	}
	for _, col := range []struct{ v, n string }{{b.Primary, "couleur principale"}, {b.Secondary, "couleur secondaire"}, {b.Danger, "couleur critique"},
		{b.Success, "couleur succès"}, {b.Warning, "couleur avertissement"}, {b.Info, "couleur information"}, {b.Background, "fond"}, {b.Surface, "panneaux"}, {b.ClassificationColor, "couleur de classification"}} {
		if col.v != "" && !hexColorRe.MatchString(col.v) {
			e("%s : format #RRGGBB attendu", col.n)
		}
	}
	if b.Primary == "" || b.Secondary == "" || b.Danger == "" {
		e("couleurs principale, secondaire et critique obligatoires")
	}
	enum := func(v, n string, ok ...string) {
		if v == "" {
			return
		}
		for _, o := range ok {
			if v == o {
				return
			}
		}
		e("%s : valeur invalide (%s)", n, strings.Join(ok, ", "))
	}
	enum(b.Theme, "thème", "dark", "light", "auto")
	enum(b.Font, "police", "system", "humanist", "geometric", "serif", "mono", "custom")
	enum(b.Density, "densité", "comfortable", "compact")
	enum(b.Backdrop, "arrière-plan", "animated", "grid", "gradient", "plain")
	enum(b.LoginLayout, "mise en page de connexion", "centered", "split")
	enum(b.BannerLevel, "niveau du bandeau", "info", "warn", "crit")
	if b.Radius < 0 || b.Radius > 28 {
		e("arrondi : entre 0 et 28 px")
	}
	if b.Font == "custom" && b.Assets["font"] == "" {
		e("police personnalisée : déposez un fichier WOFF2")
	}
	for k, v := range b.NavLabels {
		if !contains(navIDs, k) {
			e("libellé de menu inconnu : %s", k)
		}
		if len([]rune(v)) > 40 || strings.ContainsAny(v, "\n<>") {
			e("libellé de menu « %s » : 40 caractères, sans balise", k)
		}
		if strings.TrimSpace(v) == "" {
			delete(b.NavLabels, k)
		}
	}
	if len(b.CustomCSS) > 20000 {
		e("CSS personnalisé : 20 000 caractères au plus")
	} else if b.CustomCSS != "" {
		l := strings.ToLower(b.CustomCSS)
		if strings.Contains(l, "</style") || strings.Contains(l, "@import") || strings.Contains(l, "expression(") || strings.Contains(l, "javascript:") || strings.Contains(l, "behavior:") {
			e("CSS personnalisé : @import, expression(), javascript: et </style> interdits")
		}
		for _, m := range regexp.MustCompile(`url\(\s*['"]?([^'")\s]*)`).FindAllStringSubmatch(b.CustomCSS, -1) {
			if !strings.HasPrefix(m[1], "/brand/") && !strings.HasPrefix(m[1], "#") {
				e("CSS personnalisé : url() limité aux éléments de la marque (/brand/…)")
				break
			}
		}
	}
	for k, f := range b.Assets {
		if _, ok := brandAssetKinds[k]; !ok {
			e("élément graphique inconnu : %s", k)
			continue
		}
		if f == "" {
			delete(b.Assets, k)
			continue
		}
		if _, ok := wl.assetPath(f); !ok {
			e("élément graphique « %s » introuvable : déposez-le de nouveau", brandAssetKinds[k].Label)
		}
	}
	b.LogoSVG = sanitizeSVGString(b.LogoSVG)
	// readability (WCAG 2.1: 4.5 text, 3.0 large text and interface parts)
	bg, tx := themeSurfaces(*b)
	c.Contrast["texte / fond"] = contrastRatio(tx, bg)
	for _, col := range []struct{ v, n string }{{b.Primary, "principale"}, {b.Secondary, "secondaire"}, {b.Danger, "critique"}, {nz(b.Success, "#34d399"), "succès"}, {nz(b.Warning, "#fbbf24"), "avertissement"}} {
		if !hexColorRe.MatchString(col.v) {
			continue
		}
		r := contrastRatio(col.v, bg)
		c.Contrast["couleur "+col.n+" / fond"] = r
		if r < 3 {
			c.Warnings = append(c.Warnings, fmt.Sprintf("couleur %s peu lisible sur le fond (contraste %.2f, 3 minimum recommandé — WCAG 2.1)", col.n, r))
		}
	}
	if c.Contrast["texte / fond"] < 4.5 {
		c.Warnings = append(c.Warnings, fmt.Sprintf("texte peu lisible sur le fond (contraste %.2f, 4,5 minimum — WCAG 2.1 AA)", c.Contrast["texte / fond"]))
	}
	if len(wl.base.Locked) > 0 {
		c.Warnings = append(c.Warnings, "champs verrouillés par l'éditeur (non modifiables) : "+strings.Join(wl.base.Locked, ", "))
	}
	return c
}

// ---------------------------------------------------------------- public endpoints

type publicBrand struct {
	Brand
	Profile  string            `json:"profile"`
	Rev      int               `json:"rev"`
	AssetURL map[string]string `json:"asset_urls"`
	// support period (CRA art. 13(19)): shown in the console footer
	SupportEndLabel string `json:"support_end_label"`
	SupportEnded    bool   `json:"support_ended"`
	SupportSoon     bool   `json:"support_soon"` // less than 180 days left
}

func (a *App) publicBrand(r *http.Request) publicBrand {
	b, id := a.brandFor(r)
	pb := publicBrand{Brand: b, Profile: id, AssetURL: map[string]string{}}
	_, end := supportEnd(b)
	pb.SupportEndLabel, pb.SupportEnded = monthLabel(end), time.Now().After(end)
	pb.SupportSoon = !pb.SupportEnded && time.Until(end) < 180*24*time.Hour
	pb.Locked = nil
	if id != "" {
		a.wl.mu.RLock()
		if p := a.wl.st.Profiles[id]; p != nil {
			pb.Rev = p.Rev
		}
		a.wl.mu.RUnlock()
	}
	for k, f := range b.Assets {
		pb.AssetURL[k] = "/brand/a/" + f
	}
	return pb
}

func (a *App) apiBrand(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, 200, a.publicBrand(r))
}

func (a *App) brandAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	p, ok := a.wl.assetPath(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ext := name[strings.LastIndex(name, ".")+1:]
	w.Header().Set("Content-Type", assetMIME[ext])
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// an SVG opened directly runs nothing
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:")
	http.ServeFile(w, r, p)
}

func (a *App) brandFavicon(w http.ResponseWriter, r *http.Request) {
	b, _ := a.brandFor(r)
	for _, k := range []string{"favicon", "logo"} {
		if f := b.Assets[k]; f != "" {
			if _, ok := a.wl.assetPath(f); ok {
				w.Header().Set("Cache-Control", "no-cache")
				http.Redirect(w, r, "/brand/a/"+f, http.StatusFound)
				return
			}
		}
	}
	svg, _ := webFS.ReadFile("web/img/favicon.svg")
	if b.Primary != "" && b.Secondary != "" {
		svg = bytes.ReplaceAll(svg, []byte("#22d3ee"), []byte(b.Primary))
		svg = bytes.ReplaceAll(svg, []byte("#a78bfa"), []byte(b.Secondary))
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(svg)
}

func (a *App) brandManifest(w http.ResponseWriter, r *http.Request) {
	b, _ := a.brandFor(r)
	bg, _ := themeSurfaces(b)
	icon := "/brand/favicon"
	writeJSON(w, 200, map[string]any{"name": b.Name, "short_name": b.Short, "start_url": "/", "display": "standalone",
		"background_color": bg, "theme_color": b.Primary, "icons": []map[string]string{{"src": icon, "sizes": "any"}}})
}

func rgbTriplet(c string) string {
	r, g, b, ok := hexRGB(c)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d,%d,%d", int(r), int(g), int(b))
}

var fontStacks = map[string]string{
	"system":    `"Segoe UI Variable Display","Segoe UI","SF Pro Display",-apple-system,system-ui,Roboto,"Helvetica Neue",Arial,sans-serif`,
	"humanist":  `"Segoe UI","Noto Sans","Open Sans","Source Sans Pro","Fira Sans",Calibri,"Helvetica Neue",Arial,sans-serif`,
	"geometric": `"Avenir Next",Avenir,Montserrat,"Century Gothic",Futura,"Trebuchet MS",system-ui,sans-serif`,
	"serif":     `"Iowan Old Style","Palatino Linotype",Palatino,"Book Antiqua",Georgia,"Times New Roman",serif`,
	"mono":      `ui-monospace,"JetBrains Mono","Cascadia Code","SFMono-Regular",Consolas,monospace`,
}

// themeCSS turns a brand into CSS custom properties (and the custom CSS).
func themeCSS(b Brand) string {
	var s strings.Builder
	s.WriteString("/* thème de la marque — généré par le module de marque blanche */\n")
	if f := b.Assets["font"]; f != "" {
		fmt.Fprintf(&s, "@font-face{font-family:\"BrandFont\";src:url(/brand/a/%s) format(\"woff2\");font-weight:100 500;font-display:swap}\n", f)
		if fb := b.Assets["font_bold"]; fb != "" {
			fmt.Fprintf(&s, "@font-face{font-family:\"BrandFont\";src:url(/brand/a/%s) format(\"woff2\");font-weight:600 900;font-display:swap}\n", fb)
		} else {
			fmt.Fprintf(&s, "@font-face{font-family:\"BrandFont\";src:url(/brand/a/%s) format(\"woff2\");font-weight:600 900;font-display:swap}\n", f)
		}
	}
	s.WriteString(":root{")
	set := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&s, "--%s:%s;", k, v)
		}
	}
	pairs := [][2]string{{"pri", b.Primary}, {"sec", b.Secondary}, {"crit", b.Danger}, {"ok", b.Success}, {"warn", b.Warning}, {"low", b.Info}}
	for _, p := range pairs {
		if hexColorRe.MatchString(p[1]) {
			set(p[0], p[1])
			set(p[0]+"-rgb", rgbTriplet(p[1]))
		}
	}
	if hexColorRe.MatchString(b.Primary) {
		// text on the primary colour (buttons): dark or white, the most readable
		if contrastRatio(b.Primary, "#03111b") >= contrastRatio(b.Primary, "#ffffff") {
			set("on-pri", "#03111b")
		} else {
			set("on-pri", "#ffffff")
		}
	}
	if b.Radius > 0 {
		set("r", strconv.Itoa(b.Radius)+"px")
		set("r-sm", strconv.Itoa(max(2, b.Radius*9/14))+"px")
	}
	if b.Font == "custom" && b.Assets["font"] != "" {
		set("sans", `"BrandFont",`+fontStacks["system"])
	} else if st := fontStacks[b.Font]; st != "" && b.Font != "system" {
		set("sans", st)
	}
	if b.ClassificationColor != "" {
		set("classif", b.ClassificationColor)
	}
	s.WriteString("}\n")
	if b.Background != "" || b.Surface != "" {
		sel := ":root"
		if b.Theme == "auto" {
			sel = ":root[data-theme]"
		}
		s.WriteString(sel + "{")
		if b.Background != "" {
			set("bg", b.Background)
			set("bg2", b.Background)
		}
		if b.Surface != "" {
			set("panel-solid", b.Surface)
			if t := rgbTriplet(b.Surface); t != "" {
				set("panel", "rgba("+t+",.72)")
				set("shade-rgb", t)
			}
		}
		s.WriteString("}\n")
	}
	if f := b.Assets["login_bg"]; f != "" {
		fmt.Fprintf(&s, ".login{background:linear-gradient(rgba(var(--shade-rgb),.55),rgba(var(--shade-rgb),.78)),url(/brand/a/%s) center/cover no-repeat}\n", f)
	}
	if b.CustomCSS != "" {
		s.WriteString("/* CSS personnalisé */\n")
		s.WriteString(b.CustomCSS)
		s.WriteString("\n")
	}
	return s.String()
}

func (a *App) brandThemeCSS(w http.ResponseWriter, r *http.Request) {
	b, _ := a.brandFor(r)
	css := themeCSS(b)
	h := sha256.Sum256([]byte(css))
	etag := `"` + hex.EncodeToString(h[:8]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Vary", "Host")
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(304)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	io.WriteString(w, css)
}

// ---------------------------------------------------------------- admin API

type profileSummary struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	Hosts     []string  `json:"hosts"`
	Rev       int       `json:"rev"`
	Updated   time.Time `json:"updated"`
	UpdatedBy string    `json:"updated_by"`
	Active    bool      `json:"active"`
	Brand     Brand     `json:"brand"`
}

func (a *App) apiBranding(w http.ResponseWriter, r *http.Request) {
	wl := a.wl
	wl.mu.RLock()
	defer wl.mu.RUnlock()
	ps := []profileSummary{}
	for id, p := range wl.st.Profiles {
		ps = append(ps, profileSummary{ID: id, Label: p.Label, Hosts: p.Hosts, Rev: p.Rev, Updated: p.Updated, UpdatedBy: p.UpdatedBy, Active: id == wl.st.Active, Brand: wl.cache[id]})
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].Label < ps[j].Label })
	type hist struct {
		Rev     int       `json:"rev"`
		Profile string    `json:"profile"`
		Label   string    `json:"label"`
		Action  string    `json:"action"`
		At      time.Time `json:"at"`
		By      string    `json:"by"`
	}
	hs := []hist{}
	for i := len(wl.st.History) - 1; i >= 0; i-- {
		h := wl.st.History[i]
		hs = append(hs, hist{h.Rev, h.Profile, h.Label, h.Action, h.At, h.By})
	}
	assets := []map[string]any{}
	if des, err := os.ReadDir(filepath.Join(wl.dir, "assets")); err == nil {
		for _, de := range des {
			if fi, err := de.Info(); err == nil && assetFileRe.MatchString(de.Name()) {
				assets = append(assets, map[string]any{"file": de.Name(), "size": fi.Size(), "url": "/brand/a/" + de.Name()})
			}
		}
	}
	writeJSON(w, 200, map[string]any{"active": wl.st.Active, "base": wl.base, "locked": wl.base.Locked, "profiles": ps,
		"history": hs, "kinds": brandAssetKinds, "nav": navIDs, "assets": assets, "sign_fp": a.signFP})
}

func (wl *whiteLabel) record(p *brandProfile, action, by string) {
	wl.st.Seq++
	p.Rev = wl.st.Seq
	p.Updated = time.Now().UTC()
	p.UpdatedBy = by
	wl.st.History = append(wl.st.History, brandRev{Rev: p.Rev, Profile: p.ID, Label: p.Label, Action: action, At: p.Updated, By: by, Brand: p.Brand})
	if len(wl.st.History) > brandHistoryMax {
		wl.st.History = wl.st.History[len(wl.st.History)-brandHistoryMax:]
	}
}

func normHosts(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, h := range in {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] {
			continue
		}
		if len(h) > 253 || !regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`).MatchString(h) {
			return nil, fmt.Errorf("nom d'hôte invalide : %s", h)
		}
		seen[h] = true
		out = append(out, h)
	}
	return out, nil
}

func (a *App) apiBrandingCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID, Label, From string
	}
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	req.ID = strings.ToLower(strings.TrimSpace(req.ID))
	if !brandIDRe.MatchString(req.ID) {
		bad(w, "identifiant : minuscules, chiffres et tirets (40 au plus)")
		return
	}
	wl := a.wl
	wl.mu.Lock()
	defer wl.mu.Unlock()
	if wl.st.Profiles[req.ID] != nil {
		bad(w, "ce profil existe déjà")
		return
	}
	src, ok := wl.cache[req.From]
	if !ok {
		src = wl.cache[wl.st.Active]
	}
	src.Locked = nil
	src.Assets = cloneMap(src.Assets)
	src.NavLabels = cloneMap(src.NavLabels)
	p := &brandProfile{ID: req.ID, Label: nz(strings.TrimSpace(req.Label), req.ID), Brand: src}
	wl.record(p, "création", actor(r))
	wl.st.Profiles[req.ID] = p
	wl.rebuild()
	if err := wl.save(); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	a.Audit(actor(r), clientIP(r), "brand.create", req.ID, "à partir de « "+nz(req.From, "marque active")+" »")
	writeJSON(w, 200, p)
}

func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	o := make(map[string]string, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}

func (a *App) apiBrandingSave(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Label string   `json:"label"`
		Hosts []string `json:"hosts"`
		Brand Brand    `json:"brand"`
	}
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	hosts, err := normHosts(req.Hosts)
	if err != nil {
		bad(w, err.Error())
		return
	}
	wl := a.wl
	wl.mu.Lock()
	p := wl.st.Profiles[id]
	if p == nil {
		wl.mu.Unlock()
		notFound(w)
		return
	}
	for oid, op := range wl.st.Profiles {
		for _, h := range op.Hosts {
			if oid != id && contains(hosts, h) {
				wl.mu.Unlock()
				bad(w, "le nom d'hôte "+h+" est déjà attribué au profil « "+op.Label+" »")
				return
			}
		}
	}
	b := req.Brand
	chk := wl.validate(&b)
	if len(chk.Errors) > 0 {
		wl.mu.Unlock()
		writeJSON(w, 400, map[string]any{"error": strings.Join(chk.Errors, " · "), "check": chk})
		return
	}
	b.Version = Version
	b = wl.enforceLocks(b)
	b.Locked = nil
	p.Brand = b
	p.Label = nz(strings.TrimSpace(req.Label), p.Label)
	p.Hosts = hosts
	wl.record(p, "modification", actor(r))
	wl.rebuild()
	err = wl.save()
	active := wl.st.Active == id
	wl.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	a.Audit(actor(r), clientIP(r), "brand.save", id, fmt.Sprintf("révision %d", p.Rev))
	if active {
		a.publishOSBrand()
	}
	writeJSON(w, 200, map[string]any{"profile": p, "check": chk})
}

func (a *App) apiBrandingDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	wl := a.wl
	wl.mu.Lock()
	defer wl.mu.Unlock()
	if wl.st.Profiles[id] == nil {
		notFound(w)
		return
	}
	if wl.st.Active == id {
		bad(w, "profil actif : activez-en un autre d'abord")
		return
	}
	delete(wl.st.Profiles, id)
	wl.rebuild()
	wl.save()
	a.Audit(actor(r), clientIP(r), "brand.delete", id, "")
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) activateBrand(id, by, ip string) error {
	wl := a.wl
	wl.mu.Lock()
	if id == "base" {
		id = ""
	}
	if id != "" && wl.st.Profiles[id] == nil {
		wl.mu.Unlock()
		return errors.New("profil introuvable")
	}
	prev := wl.st.Active
	wl.st.Active = id
	label := "charte de base"
	if id != "" {
		label = wl.st.Profiles[id].Label
		wl.st.History = append(wl.st.History, brandRev{Rev: wl.st.Profiles[id].Rev, Profile: id, Label: label, Action: "activation", At: time.Now().UTC(), By: by, Brand: wl.st.Profiles[id].Brand})
	}
	err := wl.save()
	wl.mu.Unlock()
	if err != nil {
		return err
	}
	a.Audit(by, ip, "brand.activate", nz(id, "base"), "précédent : "+nz(prev, "base"))
	a.publishOSBrand()
	return nil
}

func (a *App) apiBrandingActivate(w http.ResponseWriter, r *http.Request) {
	var req struct{ ID string }
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	if err := a.activateBrand(req.ID, actor(r), clientIP(r)); err != nil {
		bad(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) apiBrandingRollback(w http.ResponseWriter, r *http.Request) {
	var req struct{ Rev int }
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	wl := a.wl
	wl.mu.Lock()
	var hit *brandRev
	for i := range wl.st.History {
		if wl.st.History[i].Rev == req.Rev && wl.st.History[i].Action != "activation" {
			hit = &wl.st.History[i]
		}
	}
	if hit == nil {
		wl.mu.Unlock()
		bad(w, "révision introuvable")
		return
	}
	p := wl.st.Profiles[hit.Profile]
	if p == nil {
		p = &brandProfile{ID: hit.Profile, Label: hit.Label}
		wl.st.Profiles[hit.Profile] = p
	}
	b := hit.Brand
	for k, f := range b.Assets {
		if _, ok := wl.assetPath(f); !ok {
			delete(b.Assets, k)
		}
	}
	p.Brand = b
	wl.record(p, fmt.Sprintf("retour à la révision %d", req.Rev), actor(r))
	wl.rebuild()
	err := wl.save()
	active := wl.st.Active == p.ID
	wl.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	a.Audit(actor(r), clientIP(r), "brand.rollback", p.ID, fmt.Sprintf("révision %d", req.Rev))
	if active {
		a.publishOSBrand()
	}
	writeJSON(w, 200, p)
}

func (a *App) apiBrandingAsset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
		Data string `json:"data"` // base64 (a data: URL prefix is accepted)
	}
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	if i := strings.Index(req.Data, ","); strings.HasPrefix(req.Data, "data:") && i > 0 {
		req.Data = req.Data[i+1:]
	}
	raw, err := base64.StdEncoding.DecodeString(req.Data)
	if err != nil {
		bad(w, "contenu illisible (base64)")
		return
	}
	b, ext, warns, err := checkAsset(req.Kind, raw)
	if err != nil {
		bad(w, err.Error())
		return
	}
	name, err := a.wl.storeAsset(b, ext)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	a.Audit(actor(r), clientIP(r), "brand.asset", req.Kind, fmt.Sprintf("%s (%s, %d octets)", name, nz(filepath.Base(req.Name), "?"), len(b)))
	writeJSON(w, 200, map[string]any{"file": name, "url": "/brand/a/" + name, "warnings": warns})
}

func (a *App) apiBrandingValidate(w http.ResponseWriter, r *http.Request) {
	var b Brand
	if readJSON(r, &b) != nil {
		bad(w, "requête invalide")
		return
	}
	a.wl.mu.RLock()
	chk := a.wl.validate(&b)
	a.wl.mu.RUnlock()
	writeJSON(w, 200, map[string]any{"check": chk, "css": themeCSS(b)})
}

// ---------------------------------------------------------------- brand packs

type brandPack struct {
	Format     string            `json:"format"` // saf-brand-pack/1
	Exported   time.Time         `json:"exported_at"`
	By         string            `json:"exported_by"`
	Server     string            `json:"server_key_fp"`
	Profile    brandProfile      `json:"profile"`
	Assets     map[string]string `json:"assets"` // file → base64
	Signature  string            `json:"signature,omitempty"`
	SignatureV string            `json:"signature_verified,omitempty"` // filled at import (not signed)
}

func (p brandPack) digest() []byte {
	c := p
	c.Signature, c.SignatureV = "", ""
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return h[:]
}

func (a *App) exportPack(id, by string) (*brandPack, error) {
	wl := a.wl
	wl.mu.RLock()
	defer wl.mu.RUnlock()
	var prof brandProfile
	if id == "" || id == "base" {
		prof = brandProfile{ID: "base", Label: "Charte de base", Brand: wl.base}
	} else if p := wl.st.Profiles[id]; p != nil {
		prof = *p
		prof.Brand = wl.cache[id]
	} else {
		return nil, errors.New("profil introuvable")
	}
	prof.Brand.Locked = nil
	pack := &brandPack{Format: "saf-brand-pack/1", Exported: time.Now().UTC(), By: by, Server: a.signFP, Profile: prof, Assets: map[string]string{}}
	for _, f := range prof.Brand.Assets {
		if p, ok := wl.assetPath(f); ok {
			if b, err := os.ReadFile(p); err == nil {
				pack.Assets[f] = base64.StdEncoding.EncodeToString(b)
			}
		}
	}
	if a.signKey != nil {
		pack.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(a.signKey, pack.digest()))
	}
	return pack, nil
}

func (a *App) importPack(pack *brandPack, id string, activate bool, by, ip string) (*brandProfile, []string, error) {
	if pack.Format != "saf-brand-pack/1" {
		return nil, nil, errors.New("format de pack inconnu (saf-brand-pack/1 attendu)")
	}
	var notes []string
	if pack.Signature != "" && a.signKey != nil {
		sig, _ := base64.StdEncoding.DecodeString(pack.Signature)
		if ed25519.Verify(a.signKey.Public().(ed25519.PublicKey), pack.digest(), sig) {
			notes = append(notes, "signature vérifiée : pack produit par ce serveur")
		} else {
			notes = append(notes, "pack signé par un autre serveur ("+pack.Server+") : contenu contrôlé comme un dépôt manuel")
		}
	} else {
		notes = append(notes, "pack non signé : contenu contrôlé comme un dépôt manuel")
	}
	wl := a.wl
	// assets: every file is checked again as if uploaded
	kindOf := map[string]string{}
	for k, f := range pack.Profile.Brand.Assets {
		kindOf[f] = k
	}
	stored := map[string]string{}
	for f, data := range pack.Assets {
		k, ok := kindOf[f]
		if !ok {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			return nil, nil, fmt.Errorf("élément %s illisible", f)
		}
		b, ext, warns, err := checkAsset(k, raw)
		if err != nil {
			return nil, nil, fmt.Errorf("%s : %v", brandAssetKinds[k].Label, err)
		}
		notes = append(notes, warns...)
		name, err := wl.storeAsset(b, ext)
		if err != nil {
			return nil, nil, err
		}
		stored[f] = name
	}
	b := pack.Profile.Brand
	assets := map[string]string{}
	for k, f := range b.Assets {
		if n, ok := stored[f]; ok {
			assets[k] = n
		} else {
			notes = append(notes, "élément absent du pack : "+k)
		}
	}
	b.Assets = assets
	id = strings.ToLower(nz(id, pack.Profile.ID))
	if id == "base" || !brandIDRe.MatchString(id) {
		id = "import-" + time.Now().UTC().Format("20060102-150405")
	}
	hosts, err := normHosts(pack.Profile.Hosts)
	if err != nil {
		return nil, nil, err
	}
	wl.mu.Lock()
	chk := wl.validate(&b)
	if len(chk.Errors) > 0 {
		wl.mu.Unlock()
		return nil, nil, errors.New(strings.Join(chk.Errors, " · "))
	}
	for oid, op := range wl.st.Profiles {
		if oid == id {
			continue
		}
		var keep []string
		for _, h := range hosts {
			if contains(op.Hosts, h) {
				notes = append(notes, "nom d'hôte "+h+" déjà attribué à « "+op.Label+" » : non repris")
			} else {
				keep = append(keep, h)
			}
		}
		hosts = keep
	}
	b.Version = Version
	b = wl.enforceLocks(b)
	b.Locked = nil
	p := wl.st.Profiles[id]
	if p == nil {
		p = &brandProfile{ID: id}
		wl.st.Profiles[id] = p
	}
	p.Label = nz(pack.Profile.Label, id)
	p.Brand = b
	p.Hosts = hosts
	wl.record(p, "import", by)
	if activate {
		wl.st.Active = id
	}
	wl.rebuild()
	err = wl.save()
	wl.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	notes = append(notes, chk.Warnings...)
	a.Audit(by, ip, "brand.import", id, fmt.Sprintf("révision %d, %d élément(s) graphique(s)%s", p.Rev, len(assets), map[bool]string{true: ", activé"}[activate]))
	if activate || wl.st.Active == id {
		a.publishOSBrand()
	}
	return p, notes, nil
}

func (a *App) apiBrandingExport(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	pack, err := a.exportPack(id, actor(r))
	if err != nil {
		bad(w, err.Error())
		return
	}
	a.Audit(actor(r), clientIP(r), "brand.export", nz(id, "base"), "")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="marque-%s.json"`, nz(pack.Profile.ID, "base")))
	writeJSON(w, 200, pack)
}

func (a *App) apiBrandingImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Pack     brandPack `json:"pack"`
		ID       string    `json:"id"`
		Activate bool      `json:"activate"`
	}
	if readJSON(r, &req) != nil {
		bad(w, "pack illisible")
		return
	}
	p, notes, err := a.importPack(&req.Pack, req.ID, req.Activate, actor(r), clientIP(r))
	if err != nil {
		bad(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"profile": p, "notes": notes})
}

// ---------------------------------------------------------------- local API (command line)

func (a *App) apiLocalBrandList(w http.ResponseWriter, r *http.Request) {
	wl := a.wl
	wl.mu.RLock()
	defer wl.mu.RUnlock()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	mark := func(b bool) string {
		if b {
			return "*"
		}
		return " "
	}
	fmt.Fprintf(w, "%s\tbase\t%s\t-\t-\n", mark(wl.st.Active == ""), wl.base.Name)
	ids := make([]string, 0, len(wl.st.Profiles))
	for id := range wl.st.Profiles {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		p := wl.st.Profiles[id]
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", mark(wl.st.Active == id), id, p.Brand.Name, p.Rev, nz(strings.Join(p.Hosts, ","), "-"))
	}
}

func (a *App) apiLocalBrandExport(w http.ResponseWriter, r *http.Request) {
	pack, err := a.exportPack(r.URL.Query().Get("id"), "local:"+hostnameOr("?"))
	if err != nil {
		bad(w, err.Error())
		return
	}
	a.Audit("local:"+hostnameOr("?"), clientIP(r), "brand.export", nz(r.URL.Query().Get("id"), "base"), "API locale")
	writeJSON(w, 200, pack)
}

func (a *App) apiLocalBrandImport(w http.ResponseWriter, r *http.Request) {
	var pack brandPack
	if readJSON(r, &pack) != nil {
		bad(w, "pack illisible")
		return
	}
	p, notes, err := a.importPack(&pack, r.URL.Query().Get("id"), r.URL.Query().Get("activate") == "1", "local:"+hostnameOr("?"), clientIP(r))
	if err != nil {
		bad(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"profile": p.ID, "rev": p.Rev, "notes": notes})
}

func (a *App) apiLocalBrandActivate(w http.ResponseWriter, r *http.Request) {
	if err := a.activateBrand(r.URL.Query().Get("id"), "local:"+hostnameOr("?"), clientIP(r)); err != nil {
		bad(w, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---------------------------------------------------------------- operating system

// osSafe makes a value safe for brand.env: one line, no quote or backslash,
// no shell expansion character (the file is parsed, never sourced).
func osSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case r < 32 || r == 127:
			return -1
		case r == '\'':
			return '’'
		case r == '"':
			return '”'
		case strings.ContainsRune("\\`$", r):
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// publishOSBrand writes the active brand for the appliance's operating
// system: <data>/branding/os/brand.env and the boot images. A systemd path
// unit (sentinel-fim-branding-sync.path) applies them as root.
func (a *App) publishOSBrand() {
	if a.wl == nil {
		return
	}
	b := a.brand()
	a.wl.mu.RLock()
	active := a.wl.st.Active
	rev := 0
	if p := a.wl.st.Profiles[active]; p != nil {
		rev = p.Rev
	}
	a.wl.mu.RUnlock()
	dir := filepath.Join(a.wl.dir, "os")
	os.MkdirAll(dir, 0o755)
	os.Chmod(a.wl.dir, 0o711) // the root-run sync reads os/ only
	files := map[string]string{"grub_bg": "grub-background.png", "boot_logo": "boot-logo.png", "boot_wordmark": "boot-wordmark.png"}
	var sig strings.Builder
	for kind, out := range files {
		dst := filepath.Join(dir, out)
		src, ok := "", false
		if f := b.Assets[kind]; f != "" {
			src, ok = a.wl.assetPath(f)
		}
		if !ok {
			os.Remove(dst)
			continue
		}
		data, err := os.ReadFile(src)
		if err != nil {
			continue
		}
		h := sha256.Sum256(data)
		sig.WriteString(out + hex.EncodeToString(h[:]))
		if cur, err := os.ReadFile(dst); err == nil && bytes.Equal(cur, data) {
			continue
		}
		os.WriteFile(dst+".tmp", data, 0o644)
		os.Rename(dst+".tmp", dst)
	}
	custom := active != ""
	env := fmt.Sprintf(`# Marque active pour le système de l'appliance — écrit par le serveur, appliqué par
# sentinel-fim-branding (lu ligne à ligne, jamais exécuté). Ne pas modifier à la main.
BRAND_PROFILE="%s"
BRAND_REV="%d"
BRAND_CUSTOM="%d"
PRODUCT="%s"
SHORT="%s"
SUFFIX="%s"
VENDOR="%s"
TAGLINE="%s"
WELCOME="%s"
NOTICE="%s"
PROMPT_LABEL="%s"
PRIMARY="%s"
SECONDARY="%s"
DANGER="%s"
SUPPORT="%s"
`, osSafe(nz(active, "base")), rev, map[bool]int{true: 1}[custom], osSafe(nz(b.OSProduct, b.Name)), osSafe(b.Short), osSafe(b.Suffix), osSafe(b.Vendor),
		osSafe(b.Tagline), osSafe(b.OSWelcome), osSafe(b.OSNotice), osSafe(nz(b.PromptLabel, b.Short)), osSafe(b.Primary), osSafe(b.Secondary), osSafe(b.Danger),
		osSafe(strings.TrimSpace(strings.Join([]string{b.SupportMail, b.SupportPhone}, "  "))))
	// the revision alone changing (a save that does not touch the system's
	// look) must not make the system rebuild its boot images
	sig.WriteString(regexp.MustCompile(`(?m)^BRAND_REV=.*$`).ReplaceAllString(env, ""))
	h := sha256.Sum256([]byte(sig.String()))
	s := hex.EncodeToString(h[:])
	sigPath := filepath.Join(dir, ".signature")
	if cur, err := os.ReadFile(sigPath); err == nil && strings.TrimSpace(string(cur)) == s {
		return
	}
	p := filepath.Join(dir, "brand.env")
	os.WriteFile(p+".tmp", []byte(env), 0o644)
	os.Rename(p+".tmp", p)
	os.WriteFile(sigPath, []byte(s+"\n"), 0o644)
}

// reportLogo embeds the report logo (or the logo) in reports, whose content
// security policy allows data: images only.
func (a *App) reportLogo(b Brand) template.HTML {
	for _, k := range []string{"report_logo", "logo"} {
		f := b.Assets[k]
		if f == "" {
			continue
		}
		p, ok := a.wl.assetPath(f)
		if !ok {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		ext := f[strings.LastIndex(f, ".")+1:]
		return template.HTML(`<img alt="" src="data:` + assetMIME[ext] + `;base64,` + base64.StdEncoding.EncodeToString(data) + `">`)
	}
	if b.LogoSVG != "" {
		return template.HTML(b.LogoSVG)
	}
	return ""
}
