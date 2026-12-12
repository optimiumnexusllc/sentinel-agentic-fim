// Copyright (c) Optimium Nexus LLC. All rights reserved.

package sigstore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func load(t *testing.T) ([]byte, *TrustedRoot) {
	b, err := os.ReadFile("testdata/bundle-provenance.json")
	if err != nil {
		t.Fatal(err)
	}
	r, _ := os.ReadFile("testdata/trusted-root-public-good.json")
	tr, err := ParseTrustedRoot(r)
	if err != nil {
		t.Fatal(err)
	}
	return b, tr
}

var gha = Identity{Issuer: "https://token.actions.githubusercontent.com", SubjectRE: `https://github\.com/sigstore/sigstore-js/\.github/workflows/release\.yml@refs/heads/main`}

// A provenance bundle of the public Sigstore instance (npm sigstore@1.3.0,
// built by GitHub Actions) is verified end to end.
func TestPublicGoodProvenance(t *testing.T) {
	b, tr := load(t)
	res, err := Verify(b, tr, Policy{Identities: []Identity{gha}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != "provenance" || res.LogIndex != 18300934 || res.Builder != "https://github.com/actions/runner" ||
		!strings.Contains(res.SourceURI, "sigstore/sigstore-js") || res.SourceDigest != "dae8bd8eb433a4147b4655c00fe73e0f22bc0fb1" ||
		len(res.Subjects) != 1 || !strings.HasPrefix(res.Subjects[0].SHA512, "76176ffa33808b54") || res.IntegratedTime.Year() != 2023 {
		t.Fatalf("résultat inattendu : %+v", res)
	}
	// another workflow of the same repository is not accepted
	if _, err := Verify(b, tr, Policy{Identities: []Identity{{Issuer: gha.Issuer, SubjectRE: `https://github\.com/sigstore/sigstore-js/\.github/workflows/other\.yml@.*`}}}); err == nil {
		t.Fatal("identité hors politique acceptée")
	}
	var j map[string]any
	json.Unmarshal(b, &j)
	mut := func(f func(m map[string]any)) []byte {
		var c map[string]any
		json.Unmarshal(b, &c)
		f(c)
		out, _ := json.Marshal(c)
		return out
	}
	cases := map[string][]byte{
		"charge utile modifiée": mut(func(m map[string]any) {
			env := m["dsseEnvelope"].(map[string]any)
			p, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
			env["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(p), "sigstore-js", "sigstore-jz", 1)))
		}),
		"date d'intégration modifiée": mut(func(m map[string]any) {
			te := m["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)[0].(map[string]any)
			te["integratedTime"] = "1681839999"
		}),
		"horodatage signé absent": mut(func(m map[string]any) {
			te := m["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)[0].(map[string]any)
			delete(te, "inclusionPromise")
		}),
	}
	for name, bad := range cases {
		if _, err := Verify(bad, tr, Policy{Identities: []Identity{gha}}); err == nil {
			t.Fatalf("%s : accepté", name)
		}
	}
	// a root without the 2022+ Fulcio authority rejects the certificate
	r, _ := os.ReadFile("testdata/trusted-root-public-good.json")
	var root map[string]any
	json.Unmarshal(r, &root)
	root["certificateAuthorities"] = root["certificateAuthorities"].([]any)[:1]
	rb, _ := json.Marshal(root)
	tr2, _ := ParseTrustedRoot(rb)
	if _, err := Verify(b, tr2, Policy{Identities: []Identity{gha}}); err == nil || !strings.Contains(err.Error(), "autorité de confiance") {
		t.Fatalf("autorité absente : %v", err)
	}
}

// private Sigstore: own Fulcio, own Rekor, artifact signature (cosign
// sign-blob --bundle), keyless and with a declared key
func TestPrivateInstanceArtifactSignature(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fulcio.banque.local"}, NotBefore: now.Add(-24 * time.Hour),
		NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, caKey.Public(), caKey)
	ca, _ := x509.ParseCertificate(caDER)
	signer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuer, _ := asn1.MarshalWithParams("https://gitlab.banque.local", "utf8")
	san, _ := url.Parse("https://gitlab.banque.local/paiement/api//.gitlab-ci.yml@refs/heads/main")
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(9 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, URIs: []*url.URL{san},
		ExtraExtensions: []pkix.Extension{{Id: oidIssuerV2, Value: issuer}}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTpl, ca, signer.Public(), caKey)
	rekor, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rekorDER, _ := x509.MarshalPKIXPublicKey(rekor.Public())
	logID := sha256.Sum256(rekorDER)
	root := map[string]any{
		"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		"tlogs":     []any{map[string]any{"publicKey": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(rekorDER), "validFor": map[string]any{"start": now.Add(-48 * time.Hour)}}, "logId": map[string]any{"keyId": base64.StdEncoding.EncodeToString(logID[:])}}},
		"certificateAuthorities": []any{map[string]any{"certChain": map[string]any{"certificates": []any{map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(caDER)}}},
			"validFor": map[string]any{"start": now.Add(-48 * time.Hour)}}},
	}
	rb, _ := json.Marshal(root)
	tr, err := ParseTrustedRoot(rb)
	if err != nil {
		t.Fatal(err)
	}
	artifact := []byte("binaire de l'API de paiement v4.2.1")
	dg := sha256.Sum256(artifact)
	sig, _ := ecdsa.SignASN1(rand.Reader, signer, dg[:])
	mk := func(material map[string]any, sigB []byte) []byte {
		body, _ := json.Marshal(map[string]any{"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": map[string]any{
			"data":      map[string]any{"hash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(dg[:])}},
			"signature": map[string]any{"content": base64.StdEncoding.EncodeToString(sigB)}}})
		cb := base64.StdEncoding.EncodeToString(body)
		canon := `{"body":` + strconv.Quote(cb) + `,"integratedTime":` + strconv.FormatInt(now.Unix(), 10) + `,"logID":"` + hex.EncodeToString(logID[:]) + `","logIndex":42}`
		h := sha256.Sum256([]byte(canon))
		set, _ := ecdsa.SignASN1(rand.Reader, rekor, h[:])
		material["tlogEntries"] = []any{map[string]any{"logIndex": "42", "logId": map[string]any{"keyId": base64.StdEncoding.EncodeToString(logID[:])},
			"kindVersion": map[string]any{"kind": "hashedrekord", "version": "0.0.1"}, "integratedTime": strconv.FormatInt(now.Unix(), 10),
			"inclusionPromise": map[string]any{"signedEntryTimestamp": base64.StdEncoding.EncodeToString(set)}, "canonicalizedBody": cb}}
		out, _ := json.Marshal(map[string]any{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": material,
			"messageSignature": map[string]any{"messageDigest": map[string]any{"algorithm": "SHA2_256", "digest": base64.StdEncoding.EncodeToString(dg[:])},
				"signature": base64.StdEncoding.EncodeToString(sigB)}})
		return out
	}
	keyless := mk(map[string]any{"certificate": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(leafDER)}}, sig)
	pol := Policy{Identities: []Identity{{Issuer: "https://gitlab.banque.local", SubjectRE: `https://gitlab\.banque\.local/paiement/.*`}}}
	res, err := Verify(keyless, tr, pol)
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != "signature" || res.Subjects[0].SHA256 != hex.EncodeToString(dg[:]) || res.Issuer != "https://gitlab.banque.local" || res.LogIndex != 42 {
		t.Fatalf("résultat : %+v", res)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forged, _ := ecdsa.SignASN1(rand.Reader, other, dg[:])
	if _, err := Verify(mk(map[string]any{"certificate": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(leafDER)}}, forged), tr, pol); err == nil {
		t.Fatal("signature d'une autre clé acceptée")
	}
	// declared key (cosign sign-blob --key)
	keyed := mk(map[string]any{"publicKey": map[string]any{"hint": "cle-ci-paiement"}}, sig)
	if _, err := Verify(keyed, tr, Policy{}); err == nil {
		t.Fatal("clé non déclarée acceptée")
	}
	r2, err := Verify(keyed, tr, Policy{Keys: map[string]crypto.PublicKey{"cle-ci-paiement": signer.Public()}})
	if err != nil || r2.Signer != "clé cle-ci-paiement" {
		t.Fatalf("signature par clé : %v %+v", err, r2)
	}
}
