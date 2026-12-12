// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — software provenance: SBOM and Sigstore.
//
// The bank imports what it knows about its own software:
//   - software bills of materials (CycloneDX or SPDX, JSON): every component
//     with a SHA-256 becomes a declared fingerprint;
//   - Sigstore bundles produced by its CI pipelines (signature of an artifact,
//     SLSA build provenance), verified offline against a trusted root (the
//     public instance by default, or the bank's private Fulcio and Rekor) and
//     an identity policy (OIDC issuer and workflow).
//
// An integrity event whose content (or writing program) has a known
// provenance says so, with the pipeline, the source repository and the
// commit; a binary dropped where provenance is required and that has none
// raises the risk.

package saf

import (
	"crypto"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/sigstore"
)

//go:embed sigstore-public-good.json
var sigstorePublicGood []byte

// Provenance is what is known about one SHA-256.
type Provenance struct {
	SHA256    string    `json:"sha256"`
	DocID     string    `json:"doc_id"`
	Kind      string    `json:"kind"` // sbom | signature | provenance | attestation
	Name      string    `json:"name"`
	Version   string    `json:"version,omitempty"`
	Supplier  string    `json:"supplier,omitempty"`
	PURL      string    `json:"purl,omitempty"`
	Signer    string    `json:"signer,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	Builder   string    `json:"builder,omitempty"`
	SourceURI string    `json:"source_uri,omitempty"`
	Commit    string    `json:"commit,omitempty"`
	LogIndex  int64     `json:"log_index,omitempty"`
	SignedAt  time.Time `json:"signed_at,omitempty"`
}

// ProvDoc is one imported document (SBOM or bundle).
type ProvDoc struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"` // sbom | sigstore
	Name       string    `json:"name"`
	Format     string    `json:"format"`
	Count      int       `json:"count"`
	ImportedAt time.Time `json:"imported_at"`
	ImportedBy string    `json:"imported_by"`
	Detail     string    `json:"detail,omitempty"`
}

// SigstoreKey is a declared signing key (cosign --key).
type SigstoreKey struct {
	Hint string `json:"hint"`
	PEM  string `json:"pem"`
}

var reSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ---------------------------------------------------------------- SBOM

type cdxComponent struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	PURL     string `json:"purl"`
	Supplier *struct {
		Name string `json:"name"`
	} `json:"supplier"`
	Hashes []struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	} `json:"hashes"`
	Components []cdxComponent `json:"components"`
}

// parseSBOM reads CycloneDX (1.2+) or SPDX (2.2+) JSON.
func parseSBOM(b []byte) (format, name string, out []Provenance, err error) {
	var probe struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		SPDXVersion string `json:"spdxVersion"`
		Name        string `json:"name"`
		Metadata    struct {
			Component *cdxComponent `json:"component"`
		} `json:"metadata"`
		Components []cdxComponent `json:"components"`
		Packages   []struct {
			Name      string `json:"name"`
			Version   string `json:"versionInfo"`
			Supplier  string `json:"supplier"`
			Checksums []struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"checksumValue"`
			} `json:"checksums"`
			ExternalRefs []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Files []struct {
			Name      string `json:"fileName"`
			Checksums []struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"checksumValue"`
			} `json:"checksums"`
		} `json:"files"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return "", "", nil, fmt.Errorf("SBOM illisible : %v", err)
	}
	switch {
	case probe.BOMFormat == "CycloneDX":
		format = "CycloneDX " + probe.SpecVersion
		var walk func([]cdxComponent)
		walk = func(cs []cdxComponent) {
			for _, c := range cs {
				for _, h := range c.Hashes {
					v := strings.ToLower(h.Content)
					if strings.EqualFold(h.Alg, "SHA-256") && reSHA256.MatchString(v) {
						p := Provenance{SHA256: v, Kind: "sbom", Name: c.Name, Version: c.Version, PURL: c.PURL}
						if c.Supplier != nil {
							p.Supplier = c.Supplier.Name
						}
						out = append(out, p)
					}
				}
				walk(c.Components)
			}
		}
		if probe.Metadata.Component != nil {
			name = strings.TrimSpace(probe.Metadata.Component.Name + " " + probe.Metadata.Component.Version)
			walk([]cdxComponent{*probe.Metadata.Component})
		}
		walk(probe.Components)
	case strings.HasPrefix(probe.SPDXVersion, "SPDX-"):
		format, name = probe.SPDXVersion, probe.Name
		for _, p := range probe.Packages {
			purl := ""
			for _, r := range p.ExternalRefs {
				if r.Type == "purl" {
					purl = r.Locator
				}
			}
			for _, c := range p.Checksums {
				v := strings.ToLower(c.Value)
				if c.Algorithm == "SHA256" && reSHA256.MatchString(v) {
					out = append(out, Provenance{SHA256: v, Kind: "sbom", Name: p.Name, Version: p.Version, Supplier: strings.TrimPrefix(strings.TrimPrefix(p.Supplier, "Organization: "), "Person: "), PURL: purl})
				}
			}
		}
		for _, f := range probe.Files {
			for _, c := range f.Checksums {
				v := strings.ToLower(c.Value)
				if c.Algorithm == "SHA256" && reSHA256.MatchString(v) {
					out = append(out, Provenance{SHA256: v, Kind: "sbom", Name: strings.TrimPrefix(f.Name, "./")})
				}
			}
		}
	default:
		return "", "", nil, errors.New("format non reconnu : SBOM CycloneDX ou SPDX en JSON attendue")
	}
	if len(out) == 0 {
		return format, name, nil, errors.New("aucun composant avec une empreinte SHA-256 dans la SBOM")
	}
	return format, name, out, nil
}

// ---------------------------------------------------------------- Sigstore

func (a *App) sigstoreRoot() (*sigstore.TrustedRoot, error) {
	if r := strings.TrimSpace(a.Settings().SigstoreTrustedRoot); r != "" {
		return sigstore.ParseTrustedRoot([]byte(r))
	}
	return sigstore.ParseTrustedRoot(sigstorePublicGood)
}

func (a *App) sigstorePolicy() sigstore.Policy {
	st := a.Settings()
	pol := sigstore.Policy{Identities: st.SigstoreIdentities, Keys: map[string]crypto.PublicKey{}}
	for _, k := range st.SigstoreKeys {
		if blk, _ := pem.Decode([]byte(k.PEM)); blk != nil {
			if pub, err := x509.ParsePKIXPublicKey(blk.Bytes); err == nil {
				pol.Keys[k.Hint] = pub
			}
		}
	}
	return pol
}

// ---------------------------------------------------------------- engine

// provenanceRisk says what is known of the content and of the writing
// program. Caller holds s.mu.
func (a *App) provenanceRisk(e *Event, risk *int, reasons *[]string) {
	if e.Reputation == "malicious" || e.Action == "read" {
		return
	}
	describe := func(p *Provenance) string {
		switch p.Kind {
		case "sbom":
			d := a.Store.ProvDocs[p.DocID]
			doc := ""
			if d != nil {
				doc = d.Name
			}
			return fmt.Sprintf("déclaré dans la nomenclature logicielle « %s » : %s %s", doc, p.Name, p.Version)
		case "provenance":
			return fmt.Sprintf("construit par %s depuis %s@%s (Sigstore, journal n° %d)", p.Signer, p.SourceURI, shortC(p.Commit), p.LogIndex)
		default:
			return fmt.Sprintf("signé par %s (Sigstore, journal n° %d)", p.Signer, p.LogIndex)
		}
	}
	if e.ProcessSHA != "" {
		if p := a.Store.Provenance[strings.ToLower(e.ProcessSHA)]; p != nil {
			*reasons = append(*reasons, "Programme auteur de provenance connue : "+describe(p))
		}
	}
	if e.Action == "deleted" {
		return
	}
	if e.SHA256 != "" {
		if p := a.Store.Provenance[strings.ToLower(e.SHA256)]; p != nil {
			*risk -= 15
			*reasons = append(*reasons, "Contenu de provenance vérifiée : "+describe(p)+" (−15)")
			return
		}
	}
	if globs := a.Settings().ProvenancePaths; strings.TrimSpace(globs) != "" && anyGlob(globs, e.Path) && looksExecutable(e) {
		*risk += 20
		*reasons = append(*reasons, "Binaire sans provenance vérifiée (ni SBOM ni signature Sigstore) dans un répertoire qui l'exige (+20)")
	}
}

func shortC(c string) string {
	if len(c) > 10 {
		return c[:10]
	}
	return c
}

func looksExecutable(e *Event) bool {
	switch strings.ToLower(filepath.Ext(e.Path)) {
	case ".exe", ".dll", ".sys", ".so", ".jar", ".war", ".msi", ".ps1", ".sh", ".py":
		return true
	}
	if strings.Contains(strings.ToLower(e.Path), ".so.") {
		return true
	}
	if len(e.Mode) >= 3 {
		var m int
		fmt.Sscanf(e.Mode, "%o", &m)
		return m&0o111 != 0
	}
	return false
}

// ---------------------------------------------------------------- API

func (a *App) addProvenance(doc *ProvDoc, entries []Provenance) {
	a.Store.mu.Lock()
	defer a.Store.mu.Unlock()
	n := 0
	for i := range entries {
		p := entries[i]
		p.DocID = doc.ID
		if cur := a.Store.Provenance[p.SHA256]; cur != nil && cur.Kind != "sbom" && p.Kind == "sbom" {
			continue // a verified signature is stronger than a declaration
		}
		a.Store.Provenance[p.SHA256] = &p
		a.Store.Put("provenance", p.SHA256, &p)
		n++
	}
	doc.Count = n
	a.Store.ProvDocs[doc.ID] = doc
	a.Store.Put("provdocs", doc.ID, doc)
}

func (a *App) apiProvenanceImport(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		bad(w, "lecture impossible")
		return
	}
	label := strings.TrimSpace(r.URL.Query().Get("name"))
	doc := &ProvDoc{ID: newID("prv"), ImportedAt: time.Now().UTC(), ImportedBy: actor(r)}
	var entries []Provenance
	if strings.Contains(string(body[:min(len(body), 4096)]), "application/vnd.dev.sigstore.bundle") {
		root, err := a.sigstoreRoot()
		if err != nil {
			bad(w, err.Error())
			return
		}
		res, err := sigstore.Verify(body, root, a.sigstorePolicy())
		if err != nil {
			a.Audit(actor(r), clientIP(r), "provenance.rejected", label, err.Error())
			writeJSON(w, 422, map[string]any{"error": err.Error()})
			return
		}
		doc.Kind, doc.Format = "sigstore", "Sigstore ("+res.Kind+")"
		doc.Detail = fmt.Sprintf("%s · %s · journal n° %d du %s", res.Signer, res.Issuer, res.LogIndex, res.IntegratedTime.Format("02/01/2006 15:04"))
		for _, s := range res.Subjects {
			if !reSHA256.MatchString(s.SHA256) {
				continue
			}
			entries = append(entries, Provenance{SHA256: s.SHA256, Kind: res.Kind, Name: nz(s.Name, label), Signer: res.Signer, Issuer: res.Issuer,
				Builder: res.Builder, SourceURI: res.SourceURI, Commit: res.SourceDigest, LogIndex: res.LogIndex, SignedAt: res.IntegratedTime})
		}
		doc.Name = nz(label, nz(firstSubject(res), res.Signer))
		if len(entries) == 0 {
			writeJSON(w, 422, map[string]any{"error": "paquet vérifié, mais sans empreinte SHA-256 d'artefact (sujet en SHA-512 uniquement)", "verified": res})
			return
		}
	} else {
		format, name, list, err := parseSBOM(body)
		if err != nil {
			bad(w, err.Error())
			return
		}
		doc.Kind, doc.Format, doc.Name, entries = "sbom", format, nz(label, nz(name, "SBOM")), list
	}
	a.addProvenance(doc, entries)
	a.Audit(actor(r), clientIP(r), "provenance.import", doc.Name, fmt.Sprintf("%s, %d empreinte(s)%s", doc.Format, doc.Count, map[bool]string{true: " — " + doc.Detail, false: ""}[doc.Detail != ""]))
	writeJSON(w, 200, doc)
}

func firstSubject(r *sigstore.Result) string {
	for _, s := range r.Subjects {
		if s.Name != "" {
			return s.Name
		}
	}
	return ""
}

func (a *App) apiProvenance(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	a.Store.mu.RLock()
	docs := make([]*ProvDoc, 0, len(a.Store.ProvDocs))
	for _, d := range a.Store.ProvDocs {
		docs = append(docs, d)
	}
	var items []*Provenance
	for _, p := range a.Store.Provenance {
		if q == "" || strings.Contains(strings.ToLower(p.SHA256+" "+p.Name+" "+p.Signer+" "+p.SourceURI+" "+p.PURL), q) {
			items = append(items, p)
		}
	}
	total := len(a.Store.Provenance)
	a.Store.mu.RUnlock()
	sort.Slice(docs, func(i, j int) bool { return docs[i].ImportedAt.After(docs[j].ImportedAt) })
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	if len(items) > 500 {
		items = items[:500]
	}
	root := "instance publique Sigstore (public-good)"
	if strings.TrimSpace(a.Settings().SigstoreTrustedRoot) != "" {
		root = "racine privée (Paramètres)"
	}
	writeJSON(w, 200, map[string]any{"documents": docs, "items": items, "total": total, "trusted_root": root,
		"identities": a.Settings().SigstoreIdentities, "keys": len(a.Settings().SigstoreKeys)})
}

func (a *App) apiProvenanceDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.Store.mu.Lock()
	d := a.Store.ProvDocs[id]
	if d == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "provenance.delete", "Retrait des empreintes de « "+d.Name+" »", nil)
		return
	}
	n := 0
	for k, p := range a.Store.Provenance {
		if p.DocID == id {
			delete(a.Store.Provenance, k)
			a.Store.Del("provenance", k)
			n++
		}
	}
	delete(a.Store.ProvDocs, id)
	a.Store.Del("provdocs", id)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "provenance.delete", d.Name, fmt.Sprintf("%d empreinte(s) retirée(s)", n))
	writeJSON(w, 200, map[string]any{"removed": n})
}

func validSigstoreSettings(st *Settings) error {
	if r := strings.TrimSpace(st.SigstoreTrustedRoot); r != "" {
		if _, err := sigstore.ParseTrustedRoot([]byte(r)); err != nil {
			return err
		}
	}
	for _, id := range st.SigstoreIdentities {
		if strings.TrimSpace(id.Issuer) == "" {
			return errors.New("Sigstore : émetteur OIDC requis pour chaque identité")
		}
		if _, err := regexp.Compile(id.SubjectRE); err != nil || strings.TrimSpace(id.SubjectRE) == "" {
			return errors.New("Sigstore : expression de l'identité invalide : " + id.SubjectRE)
		}
	}
	for _, k := range st.SigstoreKeys {
		blk, _ := pem.Decode([]byte(k.PEM))
		if blk == nil {
			return errors.New("Sigstore : clé publique illisible (" + k.Hint + ")")
		}
		if _, err := x509.ParsePKIXPublicKey(blk.Bytes); err != nil {
			return errors.New("Sigstore : clé publique illisible (" + k.Hint + ")")
		}
	}
	return nil
}
