// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/sigstore"
	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/sigstore/sigstoretest"
)

func provImport(t *testing.T, a *App, name string, body []byte) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest("POST", "/api/provenance?name="+name, bytes.NewReader(body))
	w := httptest.NewRecorder()
	a.apiProvenanceImport(w, r)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func lastEvent(a *App, path string) *Event {
	for _, e := range a.Store.Events(nil, 50) {
		if e.Path == path {
			return e
		}
	}
	return nil
}

// SBOM components and CI signatures (Sigstore) give a provenance to file
// contents; binaries without provenance are flagged where it is required.
func TestProvenanceSBOMAndSigstore(t *testing.T) {
	a := newTestApp(t)
	h := &Host{ID: "h1", Hostname: "srv-pay-01", Platform: "linux", Group: "production", NodeKeyHash: "x"}
	a.Store.mu.Lock()
	a.Store.Hosts[h.ID] = h
	a.Store.mu.Unlock()

	// CycloneDX with nested components, SPDX with packages and files
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"api-paiement","version":"4.2.1"}},
	  "components":[{"name":"libssl","version":"3.0.13","purl":"pkg:deb/ubuntu/libssl3@3.0.13","supplier":{"name":"Canonical"},
	    "hashes":[{"alg":"SHA-256","content":"` + strings.ToUpper(shaHex("libssl")) + `"}],
	    "components":[{"name":"libcrypto","version":"3.0.13","hashes":[{"alg":"SHA-256","content":"` + shaHex("libcrypto") + `"},{"alg":"MD5","content":"x"}]}]}]}`
	if code, out := provImport(t, a, "", []byte(cdx)); code != 200 || out["count"].(float64) != 2 || out["name"] != "api-paiement 4.2.1" {
		t.Fatalf("CycloneDX : %d %v", code, out)
	}
	spdx := `{"spdxVersion":"SPDX-2.3","name":"batch-virements","packages":[{"name":"batch","versionInfo":"1.0","supplier":"Organization: Banque",
	  "checksums":[{"algorithm":"SHA256","checksumValue":"` + shaHex("batch") + `"}]}],"files":[{"fileName":"./bin/virement","checksums":[{"algorithm":"SHA256","checksumValue":"` + shaHex("virement") + `"}]}]}`
	if code, out := provImport(t, a, "", []byte(spdx)); code != 200 || out["count"].(float64) != 2 {
		t.Fatalf("SPDX : %d %v", code, out)
	}
	if code, _ := provImport(t, a, "", []byte(`{"hello":1}`)); code != 400 {
		t.Fatal("document inconnu accepté")
	}

	// private Sigstore instance and CI identity policy
	inst := sigstoretest.New()
	st := *a.Settings()
	st.SigstoreTrustedRoot = string(inst.RootJSON)
	st.SigstoreIdentities = []sigstore.Identity{{Issuer: "https://gitlab.banque.local", SubjectRE: `https://gitlab\.banque\.local/paiement/.*`}}
	st.ProvenancePaths = "/opt/paiement/**"
	if err := validSigstoreSettings(&st); err != nil {
		t.Fatal(err)
	}
	a.Store.mu.Lock()
	a.publishSettings(&st)
	a.Store.mu.Unlock()
	bin := []byte("ELF api-paiement 4.2.1")
	bundle := inst.SignBlob(bin, "https://gitlab.banque.local", "https://gitlab.banque.local/paiement/api//.gitlab-ci.yml@refs/tags/v4.2.1")
	if code, out := provImport(t, a, "api-paiement", bundle); code != 200 || out["kind"] != "sigstore" || !strings.Contains(out["detail"].(string), "gitlab.banque.local/paiement") {
		t.Fatalf("paquet Sigstore : %d %v", code, out)
	}
	rogue := inst.SignBlob([]byte("ELF porte dérobée"), "https://gitlab.banque.local", "https://gitlab.banque.local/stagiaire/test//.gitlab-ci.yml@refs/heads/main")
	if code, out := provImport(t, a, "x", rogue); code != 422 || !strings.Contains(out["error"].(string), "non autorisée") {
		t.Fatalf("identité hors politique acceptée : %d %v", code, out)
	}
	other := sigstoretest.New()
	if code, _ := provImport(t, a, "x", other.SignBlob(bin, "https://gitlab.banque.local", "https://gitlab.banque.local/paiement/api")); code != 422 {
		t.Fatal("instance Sigstore inconnue acceptée")
	}

	now := time.Now().UTC()
	a.processEvents(h, []*Event{
		{Source: "audit", Path: "/opt/paiement/bin/api", Action: "modified", SHA256: shaHex(string(bin)), Mode: "0755", Process: "/usr/bin/dpkg", TS: now},
		{Source: "audit", Path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", Action: "modified", SHA256: shaHex("libssl"), Mode: "0644", TS: now.Add(time.Second)},
		{Source: "audit", Path: "/opt/paiement/bin/outil", Action: "created", SHA256: shaHex("inconnu"), Mode: "0755", Process: "/usr/bin/curl", TS: now.Add(2 * time.Second)},
		{Source: "audit", Path: "/opt/paiement/conf/app.yml", Action: "modified", SHA256: shaHex("conf"), Mode: "0644", TS: now.Add(3 * time.Second)},
		{Source: "audit", Path: "/etc/cron.d/x", Action: "created", SHA256: shaHex("cron"), ProcessSHA: shaHex("virement"), TS: now.Add(4 * time.Second)},
	})
	signed := lastEvent(a, "/opt/paiement/bin/api")
	declared := lastEvent(a, "/usr/lib/x86_64-linux-gnu/libssl.so.3")
	unknown := lastEvent(a, "/opt/paiement/bin/outil")
	conf := lastEvent(a, "/opt/paiement/conf/app.yml")
	byProc := lastEvent(a, "/etc/cron.d/x")
	j := func(e *Event) string { return strings.Join(e.Reasons, " | ") }
	if !strings.Contains(j(signed), "signé par https://gitlab.banque.local/paiement/api") {
		t.Fatalf("signature CI non reconnue : %s", j(signed))
	}
	if !strings.Contains(j(declared), "nomenclature logicielle « api-paiement 4.2.1 » : libssl 3.0.13") {
		t.Fatalf("composant SBOM non reconnu : %s", j(declared))
	}
	if !strings.Contains(j(unknown), "Binaire sans provenance vérifiée") || unknown.Risk <= signed.Risk+30 {
		t.Fatalf("binaire sans provenance non signalé : %d %s", unknown.Risk, j(unknown))
	}
	if strings.Contains(j(conf), "sans provenance") {
		t.Fatalf("fichier de configuration traité comme un binaire : %s", j(conf))
	}
	if !strings.Contains(j(byProc), "Programme auteur de provenance connue") {
		t.Fatalf("programme auteur non reconnu : %s", j(byProc))
	}

	// documents listed, then withdrawn
	w := httptest.NewRecorder()
	a.apiProvenance(w, httptest.NewRequest("GET", "/api/provenance?q=libssl", nil))
	var list struct {
		Documents []ProvDoc    `json:"documents"`
		Items     []Provenance `json:"items"`
		Total     int          `json:"total"`
	}
	json.Unmarshal(w.Body.Bytes(), &list)
	if len(list.Documents) != 3 || list.Total != 5 || len(list.Items) != 1 || list.Items[0].Supplier != "Canonical" {
		t.Fatalf("liste : %+v", list)
	}
	var sbomID string
	for _, d := range list.Documents {
		if d.Format == "SPDX-2.3" {
			sbomID = d.ID
		}
	}
	r := httptest.NewRequest("DELETE", "/api/provenance/"+sbomID, nil)
	r.SetPathValue("id", sbomID)
	w = httptest.NewRecorder()
	a.apiProvenanceDelete(w, r)
	if w.Code != http.StatusOK || len(a.Store.Provenance) != 3 {
		t.Fatalf("retrait : %d %d", w.Code, len(a.Store.Provenance))
	}
}
