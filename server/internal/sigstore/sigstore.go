// Copyright (c) Optimium Nexus LLC. All rights reserved.

// Package sigstore verifies Sigstore bundles offline, with the standard
// library only: the build provenance (SLSA, in-toto) or signature of an
// artifact produced by a CI pipeline.
//
// Checks, in order:
//   - the signing certificate chains to a Fulcio authority of the trusted
//     root, at the time the transparency log recorded the entry, with the
//     code-signing usage (or the signature uses a declared public key);
//   - the signature over the artifact digest or the DSSE envelope;
//   - the signed entry timestamp of the Rekor log (key of the trusted root)
//     and the consistency of the log entry with what was signed;
//   - the identity of the signer (OIDC issuer and certificate identity)
//     against the policy.
//
// Validated against a real bundle of the public Sigstore instance.
package sigstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- trusted root

type rawBytes struct {
	RawBytes string `json:"rawBytes"`
}

type validity struct {
	Start time.Time  `json:"start"`
	End   *time.Time `json:"end,omitempty"`
}

func (v validity) covers(t time.Time) bool {
	return !t.Before(v.Start) && (v.End == nil || v.End.IsZero() || !t.After(*v.End))
}

type trustedRootJSON struct {
	MediaType string `json:"mediaType"`
	Tlogs     []struct {
		PublicKey struct {
			RawBytes string   `json:"rawBytes"`
			ValidFor validity `json:"validFor"`
		} `json:"publicKey"`
		LogID struct {
			KeyID string `json:"keyId"`
		} `json:"logId"`
	} `json:"tlogs"`
	CertificateAuthorities []struct {
		CertChain struct {
			Certificates []rawBytes `json:"certificates"`
		} `json:"certChain"`
		ValidFor validity `json:"validFor"`
	} `json:"certificateAuthorities"`
}

type tlog struct {
	key      crypto.PublicKey
	validFor validity
}

type authority struct {
	roots, inter *x509.CertPool
	validFor     validity
}

// TrustedRoot holds the Fulcio authorities and Rekor keys to trust.
type TrustedRoot struct {
	tlogs map[string]tlog // hex log ID
	cas   []authority
}

// ParseTrustedRoot reads a trusted_root.json (Sigstore client format).
func ParseTrustedRoot(b []byte) (*TrustedRoot, error) {
	var j trustedRootJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, fmt.Errorf("racine de confiance Sigstore illisible : %v", err)
	}
	tr := &TrustedRoot{tlogs: map[string]tlog{}}
	for _, t := range j.Tlogs {
		der, err1 := base64.StdEncoding.DecodeString(t.PublicKey.RawBytes)
		id, err2 := base64.StdEncoding.DecodeString(t.LogID.KeyID)
		if err1 != nil || err2 != nil {
			continue
		}
		k, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			continue
		}
		tr.tlogs[hex.EncodeToString(id)] = tlog{k, t.PublicKey.ValidFor}
	}
	for _, ca := range j.CertificateAuthorities {
		a := authority{roots: x509.NewCertPool(), inter: x509.NewCertPool(), validFor: ca.ValidFor}
		certs := ca.CertChain.Certificates
		for i, c := range certs {
			der, err := base64.StdEncoding.DecodeString(c.RawBytes)
			if err != nil {
				continue
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				continue
			}
			if i == len(certs)-1 {
				a.roots.AddCert(cert)
			} else {
				a.inter.AddCert(cert)
			}
		}
		tr.cas = append(tr.cas, a)
	}
	if len(tr.tlogs) == 0 || len(tr.cas) == 0 {
		return nil, errors.New("racine de confiance Sigstore sans journal de transparence ou sans autorité")
	}
	return tr, nil
}

// ---------------------------------------------------------------- bundle

type bundleJSON struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		X509CertificateChain *struct {
			Certificates []rawBytes `json:"certificates"`
		} `json:"x509CertificateChain"`
		Certificate *rawBytes `json:"certificate"`
		PublicKey   *struct {
			Hint string `json:"hint"`
		} `json:"publicKey"`
		TlogEntries []struct {
			LogIndex json.Number `json:"logIndex"`
			LogID    struct {
				KeyID string `json:"keyId"`
			} `json:"logId"`
			KindVersion struct {
				Kind    string `json:"kind"`
				Version string `json:"version"`
			} `json:"kindVersion"`
			IntegratedTime   json.Number `json:"integratedTime"`
			InclusionPromise *struct {
				SignedEntryTimestamp string `json:"signedEntryTimestamp"`
			} `json:"inclusionPromise"`
			CanonicalizedBody string `json:"canonicalizedBody"`
		} `json:"tlogEntries"`
	} `json:"verificationMaterial"`
	MessageSignature *struct {
		MessageDigest struct {
			Algorithm string `json:"algorithm"`
			Digest    string `json:"digest"`
		} `json:"messageDigest"`
		Signature string `json:"signature"`
	} `json:"messageSignature"`
	DSSEEnvelope *struct {
		Payload     string `json:"payload"`
		PayloadType string `json:"payloadType"`
		Signatures  []struct {
			Sig   string `json:"sig"`
			KeyID string `json:"keyid"`
		} `json:"signatures"`
	} `json:"dsseEnvelope"`
}

// Identity is an accepted signer: OIDC issuer and a regular expression on
// the certificate identity (workflow URI, e-mail).
type Identity struct {
	Issuer    string `json:"issuer"`
	SubjectRE string `json:"subject_regex"`
}

// Policy says whom to trust.
type Policy struct {
	Identities []Identity                  // keyless signatures
	Keys       map[string]crypto.PublicKey // signatures with a declared key, by hint ("" = any hint)
}

type Subject struct {
	Name   string `json:"name,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	SHA512 string `json:"sha512,omitempty"`
}

// Result describes what a verified bundle proves.
type Result struct {
	Kind           string    `json:"kind"` // signature | provenance | attestation
	Subjects       []Subject `json:"subjects"`
	Signer         string    `json:"signer"` // certificate identity or key hint
	Issuer         string    `json:"issuer,omitempty"`
	IntegratedTime time.Time `json:"integrated_time"`
	LogIndex       int64     `json:"log_index"`
	PredicateType  string    `json:"predicate_type,omitempty"`
	Builder        string    `json:"builder,omitempty"`
	SourceURI      string    `json:"source_uri,omitempty"`
	SourceDigest   string    `json:"source_digest,omitempty"`
	Workflow       string    `json:"workflow,omitempty"`
}

var (
	oidIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
)

func certIssuer(c *x509.Certificate) string {
	for _, e := range c.Extensions {
		if e.Id.Equal(oidIssuerV2) {
			var s string
			if _, err := asn1.UnmarshalWithParams(e.Value, &s, "utf8"); err == nil {
				return s
			}
		}
	}
	for _, e := range c.Extensions {
		if e.Id.Equal(oidIssuerV1) {
			return string(e.Value)
		}
	}
	return ""
}

func certSubject(c *x509.Certificate) string {
	for _, u := range c.URIs {
		return u.String()
	}
	for _, m := range c.EmailAddresses {
		return m
	}
	return ""
}

func verifySig(pub crypto.PublicKey, msg []byte, sig []byte, prehashed bool) error {
	digest := msg
	if !prehashed {
		h := sha256.Sum256(msg)
		digest = h[:]
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(k, digest, sig) {
			return nil
		}
		// P-384 keys sign with SHA-384
		if !prehashed && k.Curve.Params().BitSize == 384 {
			h := crypto.SHA384.New()
			h.Write(msg)
			if ecdsa.VerifyASN1(k, h.Sum(nil), sig) {
				return nil
			}
		}
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sig) == nil {
			return nil
		}
	case ed25519.PublicKey:
		if !prehashed && ed25519.Verify(k, msg, sig) {
			return nil
		}
	}
	return errors.New("signature invalide")
}

func pae(typ string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(typ), typ, len(payload), payload))
}

// Verify checks a bundle against the trusted root and the policy.
func Verify(bundle []byte, tr *TrustedRoot, pol Policy) (*Result, error) {
	var b bundleJSON
	dec := json.NewDecoder(bytes.NewReader(bundle))
	dec.UseNumber()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("paquet Sigstore illisible : %v", err)
	}
	if !strings.HasPrefix(b.MediaType, "application/vnd.dev.sigstore.bundle") {
		return nil, errors.New("paquet Sigstore : type de média inconnu")
	}
	vm := b.VerificationMaterial
	if len(vm.TlogEntries) == 0 {
		return nil, errors.New("paquet Sigstore sans entrée du journal de transparence")
	}
	te := vm.TlogEntries[0]
	it, err := te.IntegratedTime.Int64()
	if err != nil || it <= 0 {
		return nil, errors.New("date d'intégration au journal illisible")
	}
	when := time.Unix(it, 0).UTC()
	idx, _ := te.LogIndex.Int64()
	res := &Result{IntegratedTime: when, LogIndex: idx}

	// 1. transparency log: signed entry timestamp
	logID, err := base64.StdEncoding.DecodeString(te.LogID.KeyID)
	if err != nil {
		return nil, errors.New("identifiant du journal illisible")
	}
	tl, ok := tr.tlogs[hex.EncodeToString(logID)]
	if !ok {
		return nil, errors.New("journal de transparence inconnu de la racine de confiance")
	}
	if !tl.validFor.covers(when) {
		return nil, errors.New("clé du journal de transparence hors de sa période de validité")
	}
	if te.InclusionPromise == nil || te.InclusionPromise.SignedEntryTimestamp == "" {
		return nil, errors.New("entrée du journal sans horodatage signé (SET)")
	}
	set, err := base64.StdEncoding.DecodeString(te.InclusionPromise.SignedEntryTimestamp)
	if err != nil {
		return nil, errors.New("horodatage signé du journal illisible")
	}
	// canonical JSON: keys sorted, no space
	canon := `{"body":` + strconv.Quote(te.CanonicalizedBody) + `,"integratedTime":` + strconv.FormatInt(it, 10) +
		`,"logID":"` + hex.EncodeToString(logID) + `","logIndex":` + strconv.FormatInt(idx, 10) + `}`
	if err := verifySig(tl.key, []byte(canon), set, false); err != nil {
		return nil, errors.New("horodatage signé du journal de transparence invalide")
	}
	body, err := base64.StdEncoding.DecodeString(te.CanonicalizedBody)
	if err != nil {
		return nil, errors.New("entrée du journal illisible")
	}

	// 2. signer: certificate (keyless) or declared key
	var pub crypto.PublicKey
	var leaf *x509.Certificate
	var chain []*x509.Certificate
	switch {
	case vm.X509CertificateChain != nil && len(vm.X509CertificateChain.Certificates) > 0:
		for _, c := range vm.X509CertificateChain.Certificates {
			der, _ := base64.StdEncoding.DecodeString(c.RawBytes)
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, errors.New("certificat du signataire illisible")
			}
			chain = append(chain, cert)
		}
	case vm.Certificate != nil:
		der, _ := base64.StdEncoding.DecodeString(vm.Certificate.RawBytes)
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errors.New("certificat du signataire illisible")
		}
		chain = []*x509.Certificate{cert}
	case vm.PublicKey != nil:
		k, ok := pol.Keys[vm.PublicKey.Hint]
		if !ok {
			k, ok = pol.Keys[""]
		}
		if !ok {
			return nil, errors.New("signature par clé : clé publique non déclarée")
		}
		pub, res.Signer = k, "clé "+nzs(vm.PublicKey.Hint, "déclarée")
	default:
		return nil, errors.New("paquet Sigstore sans certificat ni clé")
	}
	if len(chain) > 0 {
		leaf = chain[0]
		var lastErr error
		trusted := false
		for _, ca := range tr.cas {
			if !ca.validFor.covers(when) {
				continue
			}
			inter := ca.inter.Clone()
			for _, c := range chain[1:] {
				inter.AddCert(c)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.roots, Intermediates: inter, CurrentTime: when,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err == nil {
				trusted = true
				break
			} else {
				lastErr = err
			}
		}
		if !trusted {
			return nil, fmt.Errorf("certificat du signataire non émis par une autorité de confiance à la date du journal : %v", lastErr)
		}
		pub = leaf.PublicKey
		res.Signer, res.Issuer = certSubject(leaf), certIssuer(leaf)
		okID := false
		for _, id := range pol.Identities {
			re, err := regexp.Compile("^(?:" + id.SubjectRE + ")$")
			if err == nil && id.Issuer == res.Issuer && re.MatchString(res.Signer) {
				okID = true
				break
			}
		}
		if !okID {
			return nil, fmt.Errorf("identité du signataire non autorisée par la politique : %s (émetteur %s)", res.Signer, res.Issuer)
		}
	}

	// 3. signature and consistency with the log entry
	var entry map[string]any
	json.Unmarshal(body, &entry)
	spec, _ := entry["spec"].(map[string]any)
	switch {
	case b.MessageSignature != nil:
		ms := b.MessageSignature
		if ms.MessageDigest.Algorithm != "SHA2_256" {
			return nil, errors.New("algorithme d'empreinte non admis : " + ms.MessageDigest.Algorithm)
		}
		dg, err1 := base64.StdEncoding.DecodeString(ms.MessageDigest.Digest)
		sig, err2 := base64.StdEncoding.DecodeString(ms.Signature)
		if err1 != nil || err2 != nil || len(dg) != 32 {
			return nil, errors.New("signature du message illisible")
		}
		if err := verifySig(pub, dg, sig, true); err != nil {
			return nil, errors.New("signature de l'artefact invalide")
		}
		data, _ := spec["data"].(map[string]any)
		hh, _ := data["hash"].(map[string]any)
		sg, _ := spec["signature"].(map[string]any)
		if te.KindVersion.Kind != "hashedrekord" || hh["value"] != hex.EncodeToString(dg) || sg["content"] != ms.Signature {
			return nil, errors.New("entrée du journal sans rapport avec la signature")
		}
		res.Kind, res.Subjects = "signature", []Subject{{SHA256: hex.EncodeToString(dg)}}
	case b.DSSEEnvelope != nil:
		env := b.DSSEEnvelope
		payload, err := base64.StdEncoding.DecodeString(env.Payload)
		if err != nil || len(env.Signatures) == 0 {
			return nil, errors.New("enveloppe DSSE illisible")
		}
		sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
		if err != nil {
			return nil, errors.New("signature DSSE illisible")
		}
		if err := verifySig(pub, pae(env.PayloadType, payload), sig, false); err != nil {
			return nil, errors.New("signature de l'attestation invalide")
		}
		ph := sha256.Sum256(payload)
		var got any
		switch te.KindVersion.Kind {
		case "intoto":
			content, _ := spec["content"].(map[string]any)
			p, _ := content["payloadHash"].(map[string]any)
			got = p["value"]
		case "dsse":
			p, _ := spec["payloadHash"].(map[string]any)
			got = p["value"]
		}
		if got != hex.EncodeToString(ph[:]) {
			return nil, errors.New("entrée du journal sans rapport avec l'attestation")
		}
		if err := statement(payload, res); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("paquet Sigstore sans signature")
	}
	return res, nil
}

// statement reads an in-toto statement and its SLSA provenance.
func statement(payload []byte, res *Result) error {
	var st struct {
		Type          string `json:"_type"`
		PredicateType string `json:"predicateType"`
		Subject       []struct {
			Name   string            `json:"name"`
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
		Predicate json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(payload, &st); err != nil || !strings.HasPrefix(st.Type, "https://in-toto.io/Statement/") {
		return errors.New("attestation in-toto illisible")
	}
	res.Kind, res.PredicateType = "attestation", st.PredicateType
	for _, s := range st.Subject {
		res.Subjects = append(res.Subjects, Subject{Name: s.Name, SHA256: strings.ToLower(s.Digest["sha256"]), SHA512: strings.ToLower(s.Digest["sha512"])})
	}
	if !strings.HasPrefix(st.PredicateType, "https://slsa.dev/provenance/") {
		return nil
	}
	res.Kind = "provenance"
	var p struct {
		Builder struct {
			ID string `json:"id"`
		} `json:"builder"`
		Invocation struct {
			ConfigSource struct {
				URI        string            `json:"uri"`
				Digest     map[string]string `json:"digest"`
				EntryPoint string            `json:"entryPoint"`
			} `json:"configSource"`
		} `json:"invocation"`
		BuildDefinition struct {
			ExternalParameters struct {
				Workflow struct {
					Repository string `json:"repository"`
					Ref        string `json:"ref"`
					Path       string `json:"path"`
				} `json:"workflow"`
			} `json:"externalParameters"`
			ResolvedDependencies []struct {
				URI    string            `json:"uri"`
				Digest map[string]string `json:"digest"`
			} `json:"resolvedDependencies"`
		} `json:"buildDefinition"`
		RunDetails struct {
			Builder struct {
				ID string `json:"id"`
			} `json:"builder"`
		} `json:"runDetails"`
	}
	json.Unmarshal(st.Predicate, &p)
	// SLSA v0.2 and v1
	res.Builder = nzs(p.Builder.ID, p.RunDetails.Builder.ID)
	res.SourceURI, res.Workflow = p.Invocation.ConfigSource.URI, p.Invocation.ConfigSource.EntryPoint
	res.SourceDigest = nzs(p.Invocation.ConfigSource.Digest["sha1"], p.Invocation.ConfigSource.Digest["gitCommit"])
	if res.SourceURI == "" && len(p.BuildDefinition.ResolvedDependencies) > 0 {
		d := p.BuildDefinition.ResolvedDependencies[0]
		res.SourceURI, res.SourceDigest = d.URI, nzs(d.Digest["gitCommit"], d.Digest["sha1"])
	}
	if res.Workflow == "" {
		res.Workflow = p.BuildDefinition.ExternalParameters.Workflow.Path
	}
	return nil
}

func nzs(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
