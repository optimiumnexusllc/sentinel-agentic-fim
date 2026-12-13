// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

// Cyber Resilience Act (Regulation (EU) 2024/2847) obligations that the
// product itself carries (see docs/CRA.md):
//   - support period, end month and year shown to the user (art. 13(8), (19));
//   - single point of contact for vulnerability reports (art. 13(17));
//   - user information and instructions (Annex II), served as JSON;
//   - coordinated vulnerability disclosure policy and RFC 9116 security.txt
//     (Annex I Part II (5) and (6));
//   - public security advisories in CSAF 2.0 (Annex I Part II (4));
//   - software bill of materials of the running server (Annex I Part II (1)).

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/sbom"
)

var (
	// PlacedOnMarket is the month the 1.x line was first made available in
	// the Union; SupportEnd the last month of its support period (at least
	// five years, art. 13(8)). Overridable at build time with -ldflags -X.
	PlacedOnMarket = "2026-12"
	SupportEnd     = "2031-12"
)

// A malformed -ldflags -X value must stop the build's first start, not
// silently show another support date than the one declared (art. 13(19)).
func init() {
	if !monthRe.MatchString(SupportEnd) || !monthRe.MatchString(PlacedOnMarket) || SupportEnd < PlacedOnMarket {
		panic(fmt.Sprintf("période de support invalide : PlacedOnMarket=%q SupportEnd=%q (AAAA-MM attendu)", PlacedOnMarket, SupportEnd))
	}
}

// security updates stay available for 10 years after their release (art. 13(9))
const updatesRetentionYears = 10

const defaultDocsURL = "https://github.com/optimiumnexusllc/sentinel-agentic-fim/blob/main/docs/"

//go:embed csaf/*.json
var csafFS embed.FS

var monthRe = regexp.MustCompile(`^(20[2-9][0-9])-(0[1-9]|1[0-2])$`)

var moisFR = []string{"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"}

// validateCRABrand checks the CRA fields of a white-label profile. A reseller
// may extend the support period but never shorten the manufacturer's.
func validateCRABrand(b Brand) string {
	if b.SupportEnd != "" {
		if !monthRe.MatchString(b.SupportEnd) {
			return "fin de support : format AAAA-MM attendu"
		}
		if b.SupportEnd < SupportEnd {
			return "fin de support : ne peut pas précéder celle de l'éditeur (" + SupportEnd + ")"
		}
	}
	if b.SecurityContact != "" && !regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`).MatchString(b.SecurityContact) {
		return "contact sécurité : adresse électronique attendue"
	}
	for _, u := range []struct{ v, n string }{{b.DocsURL, "documentation"}, {b.DoCURL, "déclaration de conformité"}} {
		if !validURL(u.v, false) {
			return u.n + " : URL http(s) attendue"
		}
	}
	if len([]rune(b.EUContact)) > 300 || strings.ContainsAny(b.EUContact, "\x00\r") {
		return "représentant dans l'Union : 300 caractères au plus, sans caractère de contrôle"
	}
	return ""
}

// supportEnd returns the effective end of support (last day of the month).
func supportEnd(b Brand) (string, time.Time) {
	m := SupportEnd
	if b.SupportEnd != "" && monthRe.MatchString(b.SupportEnd) && b.SupportEnd > m {
		m = b.SupportEnd
	}
	t, _ := time.Parse("2006-01", m) // m matched monthRe (init and validateCRABrand)
	return m, t.AddDate(0, 1, 0).Add(-time.Second)
}

func monthLabel(t time.Time) string { return moisFR[t.Month()-1] + " " + fmt.Sprint(t.Year()) }

func securityContact(b Brand) string { return nz(b.SecurityContact, b.SupportMail) }

func docsURL(b Brand) string {
	u := nz(b.DocsURL, defaultDocsURL)
	if !strings.HasSuffix(u, "/") {
		u += "/"
	}
	return u
}

// origin is the public base URL of this console. The Host header is the
// client's to forge: it is reflected only when it names one of the server's
// public host names or a white-label profile host, so a cached security.txt
// or advisory index never points vulnerability reports at a foreign site.
func (a *App) origin(r *http.Request) string {
	scheme := "https"
	if a.Cfg.DevInsecure {
		scheme = "http"
	}
	if a.knownHost(r.Host) {
		return scheme + "://" + r.Host
	}
	host := strings.TrimSpace(strings.Split(a.Cfg.PublicHost, ",")[0])
	if _, port, err := net.SplitHostPort(a.Cfg.Listen); err == nil && port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	}
	return scheme + "://" + host
}

func (a *App) knownHost(hostport string) bool {
	if hostport == "" || strings.ContainsAny(hostport, "/\\ @?#") {
		return false
	}
	h := hostport
	if x, _, err := net.SplitHostPort(hostport); err == nil {
		h = x
	}
	h = strings.Trim(strings.ToLower(h), "[]")
	for _, p := range strings.Split(a.Cfg.PublicHost, ",") {
		if strings.EqualFold(strings.Trim(strings.TrimSpace(p), "[]"), h) {
			return true
		}
	}
	if a.wl != nil {
		a.wl.mu.RLock()
		defer a.wl.mu.RUnlock()
		for _, p := range a.wl.st.Profiles {
			for _, ph := range p.Hosts {
				if strings.EqualFold(ph, h) {
					return true
				}
			}
		}
	}
	return false
}

// Lifecycle is the user information of Annex II, with the support period.
type Lifecycle struct {
	Product           string `json:"product"`
	Version           string `json:"version"`
	Manufacturer      string `json:"manufacturer"`
	Address           string `json:"address,omitempty"`
	Website           string `json:"website,omitempty"`
	Contact           string `json:"contact"`          // general contact (Annex II (1))
	SecurityContact   string `json:"security_contact"` // single point of contact (art. 13(17))
	EUContact         string `json:"eu_contact,omitempty"`
	IntendedPurpose   string `json:"intended_purpose"`
	PlacedOnMarket    string `json:"placed_on_market"`
	SupportEnd        string `json:"support_end"`       // YYYY-MM
	SupportEndLabel   string `json:"support_end_label"` // « décembre 2031 »
	SupportDaysLeft   int    `json:"support_days_left"`
	SupportEnded      bool   `json:"support_ended"`
	SupportType       string `json:"support_type"`
	UpdatesRetention  string `json:"updates_retention"`
	UpdatePolicy      string `json:"update_policy"`
	AutoUpdates       string `json:"auto_updates"`
	SecurityTxt       string `json:"security_txt"`
	CVDPolicy         string `json:"cvd_policy"`
	Advisories        string `json:"advisories"`
	CSAFProvider      string `json:"csaf_provider"`
	SBOM              string `json:"sbom"`
	SecureSetup       string `json:"secure_setup"`
	Decommissioning   string `json:"decommissioning"`
	RiskCircumstances string `json:"risk_circumstances"`
	Documentation     string `json:"documentation"`
	DeclarationOfConf string `json:"declaration_of_conformity,omitempty"`
	IncidentReporting string `json:"incident_reporting"`
	ConformityModule  string `json:"conformity_assessment"`
	ProductCategory   string `json:"product_category"`
	RegulationApplied string `json:"regulation"`
}

func (a *App) lifecycle(r *http.Request) Lifecycle {
	b, _ := a.brandFor(r)
	end, endT := supportEnd(b)
	o := a.origin(r)
	d := docsURL(b)
	days := int(time.Until(endT).Hours() / 24)
	if days < 0 {
		days = 0
	}
	return Lifecycle{
		Product: b.Name, Version: Version, Manufacturer: nz(b.LegalName, b.Vendor), Address: b.Address, Website: b.Website,
		Contact: nz(b.SupportMail, b.SupportURL), SecurityContact: securityContact(b), EUContact: b.EUContact,
		IntendedPurpose: "Surveillance de l'intégrité des fichiers et détection/prévention d'intrusion sur les hôtes (HIDS/HIPS) " +
			"d'un système d'information professionnel, sur site, administrée par des équipes de sécurité habilitées.",
		PlacedOnMarket: PlacedOnMarket, SupportEnd: end, SupportEndLabel: monthLabel(endT), SupportDaysLeft: days,
		SupportEnded:     time.Now().After(endT),
		SupportType:      "Correctifs de sécurité gratuits, séparés des évolutions (versions x.y.Z), pour la dernière version mineure et la précédente, jusqu'à la fin de la période de support.",
		UpdatesRetention: fmt.Sprintf("Chaque mise à jour de sécurité reste téléchargeable %d ans après sa publication.", updatesRetentionYears),
		UpdatePolicy:     "x.y.Z : sécurité et corrections uniquement ; x.Y.0 : évolutions. Paquets signés (Sigstore, SLSA ; Ed25519 pour les agents).",
		AutoUpdates:      "Aucune mise à jour automatique : l'administrateur la déclenche (Agents → Mettre à jour, option « sécurité uniquement »). Rien à désactiver.",
		SecurityTxt:      o + "/.well-known/security.txt",
		CVDPolicy:        o + "/security/policy",
		Advisories:       o + "/security/advisories/",
		CSAFProvider:     o + "/.well-known/csaf/provider-metadata.json",
		SBOM:             o + "/api/product/sbom",
		SecureSetup:      d + "DURCISSEMENT.md",
		Decommissioning:  d + "MISE-HORS-SERVICE.md",
		RiskCircumstances: "Risques importants si : console exposée à Internet ; compte administrateur sans MFA ; agents désinstallés ou en mode non protégé ; " +
			"politique de surveillance réduite sans quatre yeux ; support terminé. Voir " + d + "CRA.md.",
		Documentation:     d,
		DeclarationOfConf: b.DoCURL,
		IncidentReporting: "Vulnérabilité activement exploitée ou incident grave : alerte précoce sous 24 h, notification sous 72 h, rapport final (art. 14), via la plateforme unique de signalement de l'ENISA.",
		ConformityModule:  "Produit important de classe II (annexe III, point 2) : module B + C, module H ou certification EUCC « substantiel » (art. 32(3)).",
		ProductCategory:   "Système de détection et de prévention d'intrusion (annexe III, classe II, point 2)",
		RegulationApplied: "Règlement (UE) 2024/2847 (Cyber Resilience Act)",
	}
}

func (a *App) apiLifecycle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, 200, a.lifecycle(r))
}

// securityTxt serves RFC 9116 /.well-known/security.txt.
func (a *App) securityTxt(w http.ResponseWriter, r *http.Request) {
	b, _ := a.brandFor(r)
	o := a.origin(r)
	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s — signalement des vulnérabilités (règlement (UE) 2024/2847, annexe I, partie II)\n", b.Name)
	if c := securityContact(b); c != "" {
		fmt.Fprintf(&sb, "Contact: mailto:%s\n", c)
	}
	if b.SupportURL != "" {
		fmt.Fprintf(&sb, "Contact: %s\n", b.SupportURL)
	}
	// RFC 9116 §2.5.5: less than a year ahead; regenerated at every request
	fmt.Fprintf(&sb, "Expires: %s\n", time.Now().UTC().Add(180*24*time.Hour).Truncate(time.Hour).Format(time.RFC3339))
	fmt.Fprintf(&sb, "Preferred-Languages: fr, en\n")
	fmt.Fprintf(&sb, "Canonical: %s/.well-known/security.txt\n", o)
	fmt.Fprintf(&sb, "Policy: %s/security/policy\n", o)
	fmt.Fprintf(&sb, "CSAF: %s/.well-known/csaf/provider-metadata.json\n", o)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "max-age=3600")
	w.Write([]byte(sb.String()))
}

// cvdPolicy serves the coordinated vulnerability disclosure policy.
func (a *App) cvdPolicy(w http.ResponseWriter, r *http.Request) {
	b, _ := a.brandFor(r)
	l := a.lifecycle(r)
	c := securityContact(b)
	txt := fmt.Sprintf(`%[1]s — POLITIQUE DE DIVULGATION COORDONNÉE DES VULNÉRABILITÉS
Fabricant : %[2]s
Règlement (UE) 2024/2847 (Cyber Resilience Act), annexe I, partie II, points 4 à 8

1. SIGNALER
   Point de contact unique : %[3]s (objet « [SECURITE] %[1]s »).
   Indiquez la version (sentinel-fim-server -version), le composant, les étapes
   de reproduction, l'impact estimé et, si possible, une preuve de concept non
   destructive. Ne publiez rien et n'ouvrez aucun ticket public avant la fin de
   la coordination.

2. NOS ENGAGEMENTS
   - accusé de réception sous 2 jours ouvrés ;
   - qualification et score CVSS v3.1 sous 5 jours ouvrés ;
   - correctif d'une faille critique ou élevée sous 30 jours, moyenne sous
     90 jours, dans une version de sécurité x.y.Z distincte des évolutions ;
   - publication d'un avis CSAF 2.0 dès que le correctif est disponible :
     %[4]s ;
   - publication différée seulement si le risque de la publication dépasse son
     bénéfice, et jamais au-delà du délai laissé aux utilisateurs pour corriger.

3. COORDINATION
   Une vulnérabilité activement exploitée est notifiée au CSIRT coordinateur
   et à l'ENISA par la plateforme unique de signalement (art. 14) : alerte
   précoce sous 24 heures, notification sous 72 heures, rapport final au plus
   tard 14 jours après la mise à disposition du correctif. Le chercheur est
   informé de chaque étape et crédité s'il le souhaite. Un signalement peut
   aussi être adressé directement au CSIRT désigné comme coordinateur.

4. CADRE JURIDIQUE (SPHÈRE DE SÉCURITÉ)
   Nous n'engageons aucune poursuite contre un chercheur agissant de bonne
   foi : sans accès aux données de tiers, sans dégradation de service, sans
   exfiltration, et dans le respect de cette politique.

5. SUPPORT
   Période de support : jusqu'en %[5]s. Mises à jour de sécurité gratuites ;
   chacune reste disponible %[6]d ans après sa publication.
   Nomenclature logicielle (CycloneDX) : %[7]s

This policy is also available in English on request.
`, b.Name, nz(b.LegalName, b.Vendor), c, l.Advisories, l.SupportEndLabel, updatesRetentionYears, l.SBOM)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "max-age=3600")
	w.Write([]byte(txt))
}

type advisoryRef struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Released string `json:"released"`
	Updated  string `json:"updated"`
	URL      string `json:"url"`
}

func advisoryFiles() []string {
	var out []string
	fs.WalkDir(csafFS, "csaf", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".json") {
			out = append(out, path.Base(p))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func (a *App) advisories(r *http.Request) []advisoryRef {
	base := a.origin(r) + "/security/advisories/"
	var out []advisoryRef
	for _, f := range advisoryFiles() {
		raw, err := csafFS.ReadFile("csaf/" + f)
		if err != nil {
			log.Printf("avis CSAF %s illisible : %v (absent de l'index)", f, err)
			continue
		}
		var d struct {
			Document struct {
				Title             string `json:"title"`
				AggregateSeverity struct {
					Text string `json:"text"`
				} `json:"aggregate_severity"`
				Tracking struct {
					ID                 string `json:"id"`
					Status             string `json:"status"`
					InitialReleaseDate string `json:"initial_release_date"`
					CurrentReleaseDate string `json:"current_release_date"`
				} `json:"tracking"`
			} `json:"document"`
		}
		if err := json.Unmarshal(raw, &d); err != nil || d.Document.Tracking.ID == "" {
			log.Printf("avis CSAF %s invalide : %v (absent de l'index)", f, err)
			continue
		}
		t := d.Document.Tracking
		out = append(out, advisoryRef{ID: t.ID, Title: d.Document.Title, Severity: d.Document.AggregateSeverity.Text, Status: t.Status,
			Released: t.InitialReleaseDate, Updated: t.CurrentReleaseDate, URL: base + f})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Released > out[j].Released })
	return out
}

func (a *App) apiAdvisories(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	writeJSON(w, 200, map[string]any{"advisories": a.advisories(r)})
}

func (a *App) advisoryFile(w http.ResponseWriter, r *http.Request) {
	f := r.PathValue("file")
	if f == "" || f == "index.json" {
		a.apiAdvisories(w, r)
		return
	}
	if f == "index.txt" { // CSAF 2.0 §7.1.13 directory index
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(strings.Join(advisoryFiles(), "\n") + "\n"))
		return
	}
	if strings.ContainsAny(f, "/\\") || !strings.HasSuffix(f, ".json") {
		http.NotFound(w, r)
		return
	}
	raw, err := csafFS.ReadFile("csaf/" + f)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age=3600")
	w.Write(raw)
}

// csafProvider serves the CSAF 2.0 provider metadata (§7.1.7).
func (a *App) csafProvider(w http.ResponseWriter, r *http.Request) {
	b, _ := a.brandFor(r)
	o := a.origin(r)
	last := "2026-12-13T00:00:00Z"
	for _, ad := range a.advisories(r) {
		if ad.Updated > last {
			last = ad.Updated
		}
	}
	ns := nz(b.Website, o)
	writeJSON(w, 200, map[string]any{
		"canonical_url":              o + "/.well-known/csaf/provider-metadata.json",
		"distributions":              []map[string]any{{"directory_url": o + "/security/advisories/"}},
		"last_updated":               last,
		"list_on_CSAF_aggregators":   true,
		"metadata_version":           "2.0",
		"mirror_on_CSAF_aggregators": true,
		"publisher": map[string]any{"category": "vendor", "name": nz(b.LegalName, b.Vendor), "namespace": ns,
			"contact_details": "mailto:" + securityContact(b)},
		"role": "csaf_publisher",
	})
}

// apiSBOM returns the CycloneDX bill of materials of the running server.
func (a *App) apiSBOM(w http.ResponseWriter, r *http.Request) {
	b, _ := a.brandFor(r)
	self, ok := sbom.Self("sentinel-fim-server")
	if !ok {
		writeJSON(w, 503, map[string]any{"error": "informations de construction absentes"})
		return
	}
	doc := sbom.Build(sbom.Product{Name: b.Name, Version: Version, Supplier: nz(b.LegalName, b.Vendor), URL: b.Website}, []sbom.Binary{self})
	w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	w.Header().Set("Content-Disposition", `attachment; filename="sbom-server.cdx.json"`)
	if err := json.NewEncoder(w).Encode(doc); err != nil {
		log.Printf("SBOM du serveur : envoi interrompu : %v", err)
	}
}

// semver "x.y.z" -> "x.y"
func minorLine(v string) string {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	p := strings.SplitN(v, ".", 3)
	if len(p) < 2 {
		return ""
	}
	return p[0] + "." + p[1]
}

// patchLevel is the numeric z of "x.y.z" (-1 when absent or not a number).
func patchLevel(v string) int {
	p := strings.SplitN(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".", 3)
	if len(p) < 3 {
		return -1
	}
	n := 0
	for _, c := range strings.SplitN(p[2], "-", 2)[0] {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// securityOnlyEligible: a security update stays on the same minor line
// (x.y.Z), so it brings no new functionality (Annex I Part II (2)), and it
// only moves forward: never back to an older, possibly vulnerable patch.
func securityOnlyEligible(current, target string) bool {
	c, t := minorLine(current), minorLine(target)
	if c == "" || c != t {
		return false
	}
	pc, pt := patchLevel(current), patchLevel(target)
	return pt >= 0 && pt > pc
}
