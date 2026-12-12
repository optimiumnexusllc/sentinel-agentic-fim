// Copyright (c) Optimium Nexus LLC. All rights reserved.

package tsp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/tsp/tsptest"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testAuthority(t *testing.T, key crypto.Signer) {
	srv, roots, dir := tsptest.Authority(t, key)
	d := sha256.Sum256([]byte("sceau 20261211 : chaîne et empreinte"))
	tok, err := Request(context.Background(), nil, srv.URL, d[:])
	if err != nil {
		t.Fatal(err)
	}
	info, err := Verify(tok, d[:], roots)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Trusted || time.Since(info.Time) > time.Minute || !strings.Contains(info.TSA, "Banque TSA 1") || info.Policy != "1.3.6.1.4.1.99999.1" {
		t.Fatalf("informations du jeton inattendues : %+v", info)
	}
	// another digest, another authority, an altered token
	o := sha256.Sum256([]byte("autre"))
	if _, err := Verify(tok, o[:], roots); err == nil {
		t.Fatal("jeton accepté pour une autre empreinte")
	}
	other := x509.NewCertPool()
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "Autre racine"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	dd, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, k2.Public(), k2)
	oc, _ := x509.ParseCertificate(dd)
	other.AddCert(oc)
	if info, err := Verify(tok, d[:], other); err == nil || info.Trusted {
		t.Fatal("autorité inconnue acceptée")
	}
	for _, pos := range []int{len(tok) - 3, len(tok) / 2} {
		bad := append([]byte{}, tok...)
		bad[pos] ^= 0x40
		if _, err := Verify(bad, d[:], roots); err == nil {
			t.Fatalf("jeton altéré (octet %d) accepté", pos)
		}
	}
	// the token is accepted by openssl as well
	tf := filepath.Join(dir, "tok.der")
	os.WriteFile(tf, tok, 0o600)
	out, err := exec.Command("openssl", "ts", "-verify", "-digest", hex.EncodeToString(d[:]), "-sha256", "-in", tf, "-token_in",
		"-CAfile", filepath.Join(dir, "ca.pem"), "-untrusted", filepath.Join(dir, "tsa.pem")).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK") {
		t.Fatalf("openssl refuse le jeton : %v %s", err, out)
	}
}

func TestRFC3161WithOpenSSLAuthorityRSA(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	testAuthority(t, k)
}

func TestRFC3161WithOpenSSLAuthorityECDSA(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	testAuthority(t, k)
}

func TestRefusedAndReplayed(t *testing.T) {
	d := sha256.Sum256([]byte("x"))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte{0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02}) // status rejection(2)
	}))
	defer srv.Close()
	if _, err := Request(context.Background(), nil, srv.URL, d[:]); err == nil || !strings.Contains(err.Error(), "refusé") {
		t.Fatalf("rejet non signalé : %v", err)
	}
}
