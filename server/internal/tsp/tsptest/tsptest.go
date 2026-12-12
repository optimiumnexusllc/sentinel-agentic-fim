// Copyright (c) Optimium Nexus LLC. All rights reserved.

// Package tsptest serves openssl ts as an RFC 3161 authority for tests.
package tsptest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func writePEM(t testing.TB, p, typ string, der []byte) {
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Authority builds a CA and a time-stamping certificate, and serves openssl ts as
// an RFC 3161 authority: the client is checked against an independent
// implementation.
func Authority(t testing.TB, key crypto.Signer) (*httptest.Server, *x509.CertPool, string) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl absent")
	}
	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Banque Racine Horodatage"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, caKey.Public(), caKey)
	ca, _ := x509.ParseCertificate(caDER)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Banque TSA 1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	// the time-stamping usage must be critical (RFC 3161 §2.3)
	tpl.ExtraExtensions = nil
	cert, _ := x509.ParseCertificate(der)
	for i, e := range cert.Extensions {
		if e.Id.Equal([]int{2, 5, 29, 37}) {
			cert.Extensions[i].Critical = true
			tpl.ExtraExtensions = append(tpl.ExtraExtensions, cert.Extensions[i])
		}
	}
	tpl.ExtKeyUsage = nil
	der, _ = x509.CreateCertificate(rand.Reader, tpl, ca, key.Public(), caKey)
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	writePEM(t, filepath.Join(dir, "tsa.pem"), "CERTIFICATE", der)
	writePEM(t, filepath.Join(dir, "tsa.key"), "PRIVATE KEY", kd)
	writePEM(t, filepath.Join(dir, "ca.pem"), "CERTIFICATE", caDER)
	os.WriteFile(filepath.Join(dir, "serial"), []byte("01\n"), 0o600)
	cfg := `[ tsa ]
default_tsa = tsa1
[ tsa1 ]
serial = ` + filepath.Join(dir, "serial") + `
crypto_device = builtin
signer_digest = sha256
default_policy = 1.3.6.1.4.1.99999.1
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
`
	os.WriteFile(filepath.Join(dir, "ts.cnf"), []byte(cfg), 0o600)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		qf := filepath.Join(dir, "q.tsq")
		os.WriteFile(qf, q, 0o600)
		out, err := exec.Command("openssl", "ts", "-reply", "-config", filepath.Join(dir, "ts.cnf"), "-queryfile", qf,
			"-signer", filepath.Join(dir, "tsa.pem"), "-inkey", filepath.Join(dir, "tsa.key"), "-out", "-").Output()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		w.Write(out)
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return srv, roots, dir
}
