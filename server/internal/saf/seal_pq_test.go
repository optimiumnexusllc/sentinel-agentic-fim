// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/tsp/tsptest"
)

func setTSA(a *App, url, caPEM string) {
	st := *a.Settings()
	st.TSAURL, st.TSACAPEM = url, caPEM
	a.Store.mu.Lock()
	a.publishSettings(&st)
	a.Store.mu.Unlock()
}

func sealOf(t *testing.T, list []SealStatus, day string) SealStatus {
	for _, s := range list {
		if s.Day == day {
			return s
		}
	}
	t.Fatalf("sceau %s absent", day)
	return SealStatus{}
}

// Seals carry an Ed25519 and an SLH-DSA signature and an RFC 3161 token
// from an independent authority (openssl); every alteration is detected.
func TestSealsPostQuantumAndTimestamp(t *testing.T) {
	a := newTestApp(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srv, _, dir := tsptest.Authority(t, key)
	caPEM, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))
	evDir := filepath.Join(a.Cfg.DataDir, "db", "events")
	os.MkdirAll(evDir, 0o700)
	d1 := time.Now().UTC().AddDate(0, 0, -2).Format("20060102")
	d2 := time.Now().UTC().AddDate(0, 0, -1).Format("20060102")
	for _, d := range []string{d1, d2} {
		os.WriteFile(filepath.Join(evDir, "events-"+d+".jsonl"), []byte(`{"id":"e-`+d+`","path":"/etc/shadow"}`+"\n"), 0o600)
	}
	if n := a.sealSegments(); n != 2 {
		t.Fatalf("sceaux créés : %d", n)
	}
	ok, list := a.verifySeals()
	if s := sealOf(t, list, d1); !ok || s.PQStatus != "ok" || s.TSStatus != "absent" {
		t.Fatalf("avant horodatage : ok=%v %+v", ok, s)
	}
	// time-stamping: trusted once the authority's root is configured
	setTSA(a, srv.URL, "")
	if n, err := a.timestampSeals(); err != nil || n != 2 {
		t.Fatalf("horodatage : %d %v", n, err)
	}
	if n, _ := a.timestampSeals(); n != 0 {
		t.Fatal("un sceau déjà horodaté a été redemandé")
	}
	ok, list = a.verifySeals()
	if s := sealOf(t, list, d2); !ok || s.TSStatus != "ok" || time.Since(s.TSTime) > time.Minute {
		t.Fatalf("jeton non vérifié : %+v", s)
	}
	setTSA(a, srv.URL, string(caPEM))
	ok, list = a.verifySeals()
	if s := sealOf(t, list, d2); !ok || s.TSStatus != "trusted" || !strings.Contains(s.TSA, "Banque TSA 1") {
		t.Fatalf("autorité configurée non reconnue : %+v", s)
	}
	// another root configured: the token stays valid but is no longer trusted
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, dir2 := tsptest.Authority(t, other)
	ca2, _ := os.ReadFile(filepath.Join(dir2, "ca.pem"))
	setTSA(a, srv.URL, string(ca2))
	if _, list = a.verifySeals(); sealOf(t, list, d2).TSStatus != "ok" || sealOf(t, list, d2).TSError == "" {
		t.Fatalf("autorité inconnue présentée comme reconnue : %+v", sealOf(t, list, d2))
	}
	setTSA(a, srv.URL, string(caPEM))

	// a forged post-quantum signature (Ed25519 left intact) is detected
	raw, _ := os.ReadFile(a.sealsPath())
	seals := a.loadSeals()
	first := map[bool]string{true: "B", false: "A"}[seals[0].PQSignature[0] == 'A']
	forged := strings.Replace(string(raw), seals[0].PQSignature[:40], first+seals[0].PQSignature[1:40], 1)
	os.WriteFile(a.sealsPath(), []byte(forged), 0o600)
	ok, list = a.verifySeals()
	if s := sealOf(t, list, d1); ok || s.PQStatus != "invalid" || s.Status != "bad_signature" {
		t.Fatalf("signature SLH-DSA falsifiée non détectée : ok=%v %+v", ok, s)
	}
	os.WriteFile(a.sealsPath(), raw, 0o600)

	// a token swapped between two seals is detected
	tsRaw, _ := os.ReadFile(a.tsPath())
	lines := strings.Split(strings.TrimSpace(string(tsRaw)), "\n")
	tok := func(l string) string {
		i := strings.Index(l, `"token":"`) + 9
		return l[i : i+strings.Index(l[i:], `"`)]
	}
	swapped := strings.Replace(lines[0], tok(lines[0]), tok(lines[1]), 1) + "\n" + lines[1] + "\n"
	os.WriteFile(a.tsPath(), []byte(swapped), 0o600)
	if ok, list = a.verifySeals(); ok || sealOf(t, list, d1).TSStatus != "invalid" {
		t.Fatalf("jeton d'un autre sceau accepté : %+v", sealOf(t, list, d1))
	}
	os.WriteFile(a.tsPath(), tsRaw, 0o600)
	if ok, _ = a.verifySeals(); !ok {
		t.Fatal("état restauré non reconnu")
	}

	// the post-quantum key survives a restart (same fingerprint)
	fp := a.pqFP
	b, _ := os.ReadFile(filepath.Join(a.Cfg.DataDir, "keys", "signing-slhdsa-sha2-128s.pem"))
	if blk, _ := pem.Decode(b); blk == nil || fp == "" {
		t.Fatal("clé SLH-DSA non enregistrée")
	}
	a.pqKey, a.pqPub, a.pqFP = nil, nil, ""
	if err := a.initPQKey(); err != nil || a.pqFP != fp {
		t.Fatalf("clé SLH-DSA rechargée différente : %v", err)
	}
}
