// Copyright (c) Optimium Nexus LLC. All rights reserved.

// Package tsp is an RFC 3161 time-stamp client: it asks a time-stamping
// authority (qualified eIDAS provider, or the bank's own) to certify that a
// SHA-256 digest existed at a given time, and verifies the token it returns
// (CMS SignedData, RFC 5652) with the standard library only.
//
// A token proves the date of a seal independently of the platform's clock and
// keys: an administrator who rewrites the archive and re-signs it cannot
// back-date it.
package tsp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"
)

var (
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
)

type messageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

type timeStampReq struct {
	Version        int
	MessageImprint messageImprint
	Nonce          *big.Int `asn1:"optional"`
	CertReq        bool     `asn1:"optional"`
}

type pkiStatusInfo struct {
	Status       int
	StatusString []string       `asn1:"optional,utf8"`
	FailInfo     asn1.BitString `asn1:"optional"`
}

type timeStampResp struct {
	Status pkiStatusInfo
	Token  asn1.RawValue `asn1:"optional"`
}

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type encapContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     []byte `asn1:"explicit,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo encapContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      []signerInfo  `asn1:"set"`
}

type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

type signerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

// Info is what a verified token certifies.
type Info struct {
	Time     time.Time `json:"time"`
	Policy   string    `json:"policy"`
	Serial   string    `json:"serial"`
	TSA      string    `json:"tsa"`      // subject of the signing certificate
	TSACert  string    `json:"tsa_cert"` // SHA-256 of the signing certificate
	Trusted  bool      `json:"trusted"`  // chains to a configured authority
	Accuracy string    `json:"accuracy,omitempty"`
}

// Request asks url for a token over digest (SHA-256, 32 bytes).
func Request(ctx context.Context, client *http.Client, url string, digest []byte) ([]byte, error) {
	if len(digest) != sha256.Size {
		return nil, errors.New("tsp : empreinte SHA-256 attendue")
	}
	nonce, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	req, err := asn1.Marshal(timeStampReq{Version: 1, MessageImprint: messageImprint{
		HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidSHA256, Parameters: asn1.NullRawValue}, HashedMessage: digest},
		Nonce: nonce, CertReq: true})
	if err != nil {
		return nil, err
	}
	hr, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	hr.Header.Set("Content-Type", "application/timestamp-query")
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(hr)
	if err != nil {
		return nil, fmt.Errorf("autorité d'horodatage injoignable : %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("autorité d'horodatage : HTTP %d", resp.StatusCode)
	}
	var tr timeStampResp
	if _, err := asn1.Unmarshal(body, &tr); err != nil {
		return nil, fmt.Errorf("réponse d'horodatage illisible : %v", err)
	}
	if tr.Status.Status > 1 { // granted(0), grantedWithMods(1)
		return nil, fmt.Errorf("horodatage refusé par l'autorité (statut %d %v)", tr.Status.Status, tr.Status.StatusString)
	}
	if len(tr.Token.FullBytes) == 0 {
		return nil, errors.New("réponse d'horodatage sans jeton")
	}
	tok := tr.Token.FullBytes
	if _, gotNonce, err := parse(tok, digest); err != nil {
		return nil, err
	} else if gotNonce == nil || gotNonce.Cmp(nonce) != 0 {
		return nil, errors.New("jeton d'horodatage rejoué (nonce différent)")
	}
	return tok, nil
}

// Verify checks that token certifies digest, that its CMS signature is
// valid and, when roots is not nil, that the signing certificate chains to
// it with the time-stamping usage.
func Verify(token, digest []byte, roots *x509.CertPool) (*Info, error) {
	info, _, err := parse(token, digest)
	if err != nil {
		return nil, err
	}
	if roots != nil {
		if err := verifyChain(token, roots, info.Time); err != nil {
			return info, err
		}
		info.Trusted = true
	}
	return info, nil
}

func verifyChain(token []byte, roots *x509.CertPool, at time.Time) error {
	signer, inter, err := signerCert(token)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	for _, c := range inter {
		pool.AddCert(c)
	}
	_, err = signer.Verify(x509.VerifyOptions{Roots: roots, Intermediates: pool, CurrentTime: at,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}})
	if err != nil {
		return fmt.Errorf("certificat de l'autorité d'horodatage non reconnu : %v", err)
	}
	return nil
}

func decodeSigned(token []byte) (*signedData, error) {
	var ci contentInfo
	if rest, err := asn1.Unmarshal(token, &ci); err != nil || len(rest) > 0 {
		return nil, fmt.Errorf("jeton d'horodatage illisible : %v", err)
	}
	if !ci.ContentType.Equal(oidSignedData) {
		return nil, errors.New("jeton d'horodatage : SignedData attendu")
	}
	var sd signedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, fmt.Errorf("jeton d'horodatage : SignedData illisible : %v", err)
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidTSTInfo) {
		return nil, errors.New("jeton d'horodatage : TSTInfo attendu")
	}
	if len(sd.SignerInfos) != 1 {
		return nil, errors.New("jeton d'horodatage : un signataire attendu")
	}
	return &sd, nil
}

func certsOf(sd *signedData) ([]*x509.Certificate, error) {
	if len(sd.Certificates.Bytes) == 0 {
		return nil, errors.New("jeton d'horodatage sans certificat (certReq)")
	}
	return x509.ParseCertificates(sd.Certificates.Bytes)
}

func pickSigner(sd *signedData, certs []*x509.Certificate) (*x509.Certificate, error) {
	si := sd.SignerInfos[0]
	if si.SID.Class == asn1.ClassContextSpecific && si.SID.Tag == 0 { // subjectKeyIdentifier
		for _, c := range certs {
			if bytes.Equal(c.SubjectKeyId, si.SID.Bytes) {
				return c, nil
			}
		}
	} else {
		var ias issuerAndSerial
		if _, err := asn1.Unmarshal(si.SID.FullBytes, &ias); err == nil {
			for _, c := range certs {
				if bytes.Equal(c.RawIssuer, ias.Issuer.FullBytes) && c.SerialNumber.Cmp(ias.Serial) == 0 {
					return c, nil
				}
			}
		}
	}
	return nil, errors.New("jeton d'horodatage : certificat du signataire absent")
}

func signerCert(token []byte) (*x509.Certificate, []*x509.Certificate, error) {
	sd, err := decodeSigned(token)
	if err != nil {
		return nil, nil, err
	}
	certs, err := certsOf(sd)
	if err != nil {
		return nil, nil, err
	}
	s, err := pickSigner(sd, certs)
	return s, certs, err
}

func hashOf(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case oid.Equal(oidSHA256):
		return crypto.SHA256, nil
	case oid.Equal(oidSHA384):
		return crypto.SHA384, nil
	case oid.Equal(oidSHA512):
		return crypto.SHA512, nil
	}
	return 0, fmt.Errorf("algorithme d'empreinte non admis (%v)", oid)
}

func sigAlg(h crypto.Hash, c *x509.Certificate) (x509.SignatureAlgorithm, error) {
	switch c.PublicKeyAlgorithm {
	case x509.RSA:
		return map[crypto.Hash]x509.SignatureAlgorithm{crypto.SHA256: x509.SHA256WithRSA, crypto.SHA384: x509.SHA384WithRSA, crypto.SHA512: x509.SHA512WithRSA}[h], nil
	case x509.ECDSA:
		return map[crypto.Hash]x509.SignatureAlgorithm{crypto.SHA256: x509.ECDSAWithSHA256, crypto.SHA384: x509.ECDSAWithSHA384, crypto.SHA512: x509.ECDSAWithSHA512}[h], nil
	case x509.Ed25519:
		return x509.PureEd25519, nil
	}
	return 0, errors.New("clé du certificat d'horodatage non prise en charge")
}

// parse checks the token's structure, imprint and CMS signature.
func parse(token, digest []byte) (*Info, *big.Int, error) {
	sd, err := decodeSigned(token)
	if err != nil {
		return nil, nil, err
	}
	tst, err := parseTST(sd.EncapContentInfo.EContent)
	if err != nil {
		return nil, nil, err
	}
	if !tst.imprintAlg.Equal(oidSHA256) || !bytes.Equal(tst.imprint, digest) {
		return nil, nil, errors.New("le jeton d'horodatage porte sur une autre empreinte")
	}
	certs, err := certsOf(sd)
	if err != nil {
		return nil, nil, err
	}
	signer, err := pickSigner(sd, certs)
	if err != nil {
		return nil, nil, err
	}
	si := sd.SignerInfos[0]
	h, err := hashOf(si.DigestAlgorithm.Algorithm)
	if err != nil {
		return nil, nil, err
	}
	if len(si.SignedAttrs.FullBytes) == 0 {
		return nil, nil, errors.New("jeton d'horodatage sans attributs signés")
	}
	// the signature covers the DER of the attributes as a SET (tag 0x31)
	signed := append([]byte{}, si.SignedAttrs.FullBytes...)
	signed[0] = 0x31
	var attrs []attribute
	if _, err := asn1.UnmarshalWithParams(signed, &attrs, "set"); err != nil {
		return nil, nil, fmt.Errorf("attributs signés illisibles : %v", err)
	}
	hh := h.New()
	hh.Write(sd.EncapContentInfo.EContent)
	var md []byte
	ctOK := false
	for _, at := range attrs {
		if len(at.Values) != 1 {
			continue
		}
		switch {
		case at.Type.Equal(oidMessageDigest):
			asn1.Unmarshal(at.Values[0].FullBytes, &md)
		case at.Type.Equal(oidContentType):
			var ct asn1.ObjectIdentifier
			asn1.Unmarshal(at.Values[0].FullBytes, &ct)
			ctOK = ct.Equal(oidTSTInfo)
		}
	}
	if !ctOK || !bytes.Equal(md, hh.Sum(nil)) {
		return nil, nil, errors.New("jeton d'horodatage altéré (empreinte du contenu)")
	}
	alg, err := sigAlg(h, signer)
	if err != nil {
		return nil, nil, err
	}
	if err := signer.CheckSignature(alg, signed, si.Signature); err != nil {
		return nil, nil, fmt.Errorf("signature du jeton d'horodatage invalide : %v", err)
	}
	fp := sha256.Sum256(signer.Raw)
	info := &Info{Time: tst.genTime.UTC(), Policy: tst.policy.String(), Serial: tst.serial.String(),
		TSA: signer.Subject.String(), TSACert: fmt.Sprintf("%x", fp), Accuracy: tst.accuracy}
	return info, tst.nonce, nil
}

type tstInfo struct {
	policy     asn1.ObjectIdentifier
	imprintAlg asn1.ObjectIdentifier
	imprint    []byte
	serial     *big.Int
	genTime    time.Time
	accuracy   string
	nonce      *big.Int
}

// parseTST reads TSTInfo field by field: its optional members are not
// distinguishable by encoding/asn1 struct tags alone.
func parseTST(b []byte) (*tstInfo, error) {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(b, &seq); err != nil || seq.Tag != asn1.TagSequence {
		return nil, errors.New("TSTInfo illisible")
	}
	rest := seq.Bytes
	next := func() (asn1.RawValue, error) {
		var v asn1.RawValue
		var err error
		rest, err = asn1.Unmarshal(rest, &v)
		return v, err
	}
	t := &tstInfo{}
	var v asn1.RawValue
	var err error
	if v, err = next(); err != nil { // version
		return nil, err
	}
	if v, err = next(); err != nil {
		return nil, err
	}
	if _, err = asn1.Unmarshal(v.FullBytes, &t.policy); err != nil {
		return nil, err
	}
	if v, err = next(); err != nil {
		return nil, err
	}
	var mi messageImprint
	if _, err = asn1.Unmarshal(v.FullBytes, &mi); err != nil {
		return nil, err
	}
	t.imprintAlg, t.imprint = mi.HashAlgorithm.Algorithm, mi.HashedMessage
	if v, err = next(); err != nil {
		return nil, err
	}
	if _, err = asn1.Unmarshal(v.FullBytes, &t.serial); err != nil {
		return nil, err
	}
	if v, err = next(); err != nil {
		return nil, err
	}
	if _, err = asn1.UnmarshalWithParams(v.FullBytes, &t.genTime, "generalized"); err != nil {
		return nil, fmt.Errorf("date du jeton illisible : %v", err)
	}
	for len(rest) > 0 {
		if v, err = next(); err != nil {
			return nil, err
		}
		switch {
		case v.Class == asn1.ClassUniversal && v.Tag == asn1.TagSequence: // accuracy
			var acc struct {
				Seconds int `asn1:"optional"`
				Millis  int `asn1:"optional,tag:0"`
				Micros  int `asn1:"optional,tag:1"`
			}
			if _, err := asn1.Unmarshal(v.FullBytes, &acc); err == nil {
				t.accuracy = fmt.Sprintf("±%d s %d ms %d µs", acc.Seconds, acc.Millis, acc.Micros)
			}
		case v.Class == asn1.ClassUniversal && v.Tag == asn1.TagInteger:
			t.nonce = new(big.Int)
			asn1.Unmarshal(v.FullBytes, &t.nonce)
		}
	}
	return t, nil
}
