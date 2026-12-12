// Copyright (c) Optimium Nexus LLC. All rights reserved.

package slhdsa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// NIST ACVP vectors (usnistgov/ACVP-Server, gen-val/json-files,
// SLH-DSA-keyGen-FIPS205 and SLH-DSA-sigGen-FIPS205), SHA2-128s groups.
type vector struct {
	TcID      int    `json:"tcId"`
	SKSeed    string `json:"skSeed"`
	SKPrf     string `json:"skPrf"`
	PKSeed    string `json:"pkSeed"`
	SK        string `json:"sk"`
	PK        string `json:"pk"`
	Message   string `json:"message"`
	Context   string `json:"context"`
	AddRnd    string `json:"additionalRandomness"`
	Signature string `json:"signature"`
}

func load(t *testing.T) map[string][]vector {
	b, err := os.ReadFile("testdata/acvp-sha2-128s.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string][]vector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func hx(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestACVPKeyGen(t *testing.T) {
	for _, v := range load(t)["keygen"] {
		seed := append(append(hx(t, v.SKSeed), hx(t, v.SKPrf)...), hx(t, v.PKSeed)...)
		sk, pk, err := KeyFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sk, hx(t, v.SK)) || !bytes.Equal(pk, hx(t, v.PK)) {
			t.Fatalf("keyGen tc %d : clé différente du vecteur NIST", v.TcID)
		}
	}
}

func TestACVPVerifyAll(t *testing.T) {
	vs := load(t)
	for _, v := range vs["ext_det"] {
		pk, msg, ctx, sig := hx(t, v.PK), hx(t, v.Message), hx(t, v.Context), hx(t, v.Signature)
		if !Verify(pk, msg, ctx, sig) {
			t.Fatalf("tc %d : signature NIST refusée", v.TcID)
		}
		bad := append([]byte{}, sig...)
		bad[len(bad)/2] ^= 1
		if Verify(pk, msg, ctx, bad) || Verify(pk, append(msg, 0), ctx, sig) || Verify(pk, msg, append(ctx, 1), sig) {
			t.Fatalf("tc %d : signature altérée acceptée", v.TcID)
		}
	}
	for _, v := range vs["int_det"] {
		if !VerifyInternal(hx(t, v.PK), hx(t, v.Message), hx(t, v.Signature)) {
			t.Fatalf("interne tc %d : refusée", v.TcID)
		}
	}
}

func TestACVPSign(t *testing.T) {
	vs := load(t)
	cases := []struct {
		v    vector
		kind string
	}{{vs["ext_det"][0], "ext_det"}, {vs["ext_rnd"][0], "ext_rnd"}, {vs["int_det"][0], "int_det"}}
	if testing.Short() {
		cases = cases[:1]
	}
	for _, c := range cases {
		v := c.v
		var sig []byte
		var err error
		switch c.kind {
		case "ext_det":
			sig, err = SignWithRandomness(hx(t, v.SK), hx(t, v.Message), hx(t, v.Context), nil)
		case "ext_rnd":
			sig, err = SignWithRandomness(hx(t, v.SK), hx(t, v.Message), hx(t, v.Context), hx(t, v.AddRnd))
		case "int_det":
			sig, err = SignInternal(hx(t, v.SK), hx(t, v.Message), nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sig, hx(t, v.Signature)) {
			t.Fatalf("%s tc %d : signature différente du vecteur NIST", c.kind, v.TcID)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	sk, pk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(sk, []byte("sceau du 20261212"), []byte("saf-seal"))
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize || !Verify(pk, []byte("sceau du 20261212"), []byte("saf-seal"), sig) {
		t.Fatal("aller-retour refusé")
	}
	if Verify(pk, []byte("sceau du 20261213"), []byte("saf-seal"), sig) {
		t.Fatal("message différent accepté")
	}
}
