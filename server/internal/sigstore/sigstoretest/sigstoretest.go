// Copyright (c) Optimium Nexus LLC. All rights reserved.

// Package sigstoretest is a private Sigstore instance for tests: a Fulcio
// authority, a Rekor key, and bundles as cosign sign-blob --bundle writes
// them.
package sigstoretest

import (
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
	"strconv"
	"time"
)

type Instance struct {
	caKey, rekor *ecdsa.PrivateKey
	ca           *x509.Certificate
	caDER        []byte
	logID        [32]byte
	index        int64
	RootJSON     []byte
}

func New() *Instance {
	now := time.Now().UTC()
	in := &Instance{}
	in.caKey, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fulcio.banque.local"}, NotBefore: now.Add(-24 * time.Hour),
		NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	in.caDER, _ = x509.CreateCertificate(rand.Reader, tpl, tpl, in.caKey.Public(), in.caKey)
	in.ca, _ = x509.ParseCertificate(in.caDER)
	in.rekor, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := x509.MarshalPKIXPublicKey(in.rekor.Public())
	in.logID = sha256.Sum256(rk)
	start := now.Add(-48 * time.Hour)
	in.RootJSON, _ = json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
		"tlogs": []any{map[string]any{"publicKey": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(rk), "validFor": map[string]any{"start": start}},
			"logId": map[string]any{"keyId": base64.StdEncoding.EncodeToString(in.logID[:])}}},
		"certificateAuthorities": []any{map[string]any{"certChain": map[string]any{"certificates": []any{map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(in.caDER)}}},
			"validFor": map[string]any{"start": start}}},
	})
	return in
}

// SignBlob signs an artifact as identity (workflow URI) from issuer.
func (in *Instance) SignBlob(artifact []byte, issuer, identity string) []byte {
	now := time.Now().UTC().Truncate(time.Second)
	signer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	iss, _ := asn1.MarshalWithParams(issuer, "utf8")
	san, _ := url.Parse(identity)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(9 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, URIs: []*url.URL{san},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}, Value: iss}}}
	leaf, _ := x509.CreateCertificate(rand.Reader, leafTpl, in.ca, signer.Public(), in.caKey)
	dg := sha256.Sum256(artifact)
	sig, _ := ecdsa.SignASN1(rand.Reader, signer, dg[:])
	in.index++
	body, _ := json.Marshal(map[string]any{"apiVersion": "0.0.1", "kind": "hashedrekord", "spec": map[string]any{
		"data":      map[string]any{"hash": map[string]any{"algorithm": "sha256", "value": hex.EncodeToString(dg[:])}},
		"signature": map[string]any{"content": base64.StdEncoding.EncodeToString(sig)}}})
	cb := base64.StdEncoding.EncodeToString(body)
	canon := `{"body":` + strconv.Quote(cb) + `,"integratedTime":` + strconv.FormatInt(now.Unix(), 10) + `,"logID":"` + hex.EncodeToString(in.logID[:]) +
		`","logIndex":` + strconv.FormatInt(in.index, 10) + `}`
	h := sha256.Sum256([]byte(canon))
	set, _ := ecdsa.SignASN1(rand.Reader, in.rekor, h[:])
	out, _ := json.Marshal(map[string]any{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{"certificate": map[string]any{"rawBytes": base64.StdEncoding.EncodeToString(leaf)},
			"tlogEntries": []any{map[string]any{"logIndex": strconv.FormatInt(in.index, 10), "logId": map[string]any{"keyId": base64.StdEncoding.EncodeToString(in.logID[:])},
				"kindVersion": map[string]any{"kind": "hashedrekord", "version": "0.0.1"}, "integratedTime": strconv.FormatInt(now.Unix(), 10),
				"inclusionPromise": map[string]any{"signedEntryTimestamp": base64.StdEncoding.EncodeToString(set)}, "canonicalizedBody": cb}}},
		"messageSignature": map[string]any{"messageDigest": map[string]any{"algorithm": "SHA2_256", "digest": base64.StdEncoding.EncodeToString(dg[:])},
			"signature": base64.StdEncoding.EncodeToString(sig)}})
	return out
}
