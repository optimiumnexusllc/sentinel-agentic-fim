// Copyright (c) Optimium Nexus LLC. All rights reserved.

// sentinel-fim-sealverify checks, outside the platform, an export of the
// event archive seals (Journal d'audit → Exporter pour l'auditeur):
// hash chain, Ed25519 and SLH-DSA (FIPS 205) signatures, RFC 3161 tokens
// and, with -segments, the content of the daily segments themselves.
//
//	sentinel-fim-sealverify [-segments dir] [-tsa-ca racine.pem] [-ed25519 cle.pem] [-slhdsa hex] sceaux-archive.json
//
// The public keys are read from the export unless given: give them from an
// independent source (the fingerprints shown in the console) to rule out a
// forged export.
package main

import (
	"bufio"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/slhdsa"
	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/tsp"
)

type seal struct {
	Day         string    `json:"day"`
	File        string    `json:"file"`
	SHA256      string    `json:"sha256"`
	Size        int64     `json:"size"`
	SealedAt    time.Time `json:"sealed_at"`
	PrevHash    string    `json:"prev_hash"`
	Hash        string    `json:"hash"`
	Signature   string    `json:"signature"`
	PQSignature string    `json:"pq_signature,omitempty"`
}

type item struct {
	seal
	TSToken string `json:"ts_token,omitempty"`
}

type export struct {
	Format   string `json:"format"`
	EdPublic string `json:"ed25519_public"`
	PQPublic string `json:"slhdsa_public_hex"`
	Seals    []item `json:"seals"`
}

// hashOf reproduces the platform's seal hash: SHA-256 of the JSON of the
// seal without hash and signatures (field order of the structure).
func hashOf(s seal) string {
	s.Hash, s.Signature, s.PQSignature = "", "", ""
	b, _ := json.Marshal(s)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func segmentSHA(dir, file string) (string, error) {
	p := filepath.Join(dir, file)
	f, err := os.Open(p)
	var r io.Reader = f
	if err != nil {
		if f, err = os.Open(p + ".gz"); err != nil {
			return "", err
		}
		gz, err := gzip.NewReader(f)
		if err != nil {
			return "", err
		}
		r = gz
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, bufio.NewReader(r)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func main() {
	segs := flag.String("segments", "", "répertoire des segments d'événements (db/events) à vérifier aussi")
	tsaCA := flag.String("tsa-ca", "", "racine de l'autorité d'horodatage (PEM)")
	edKey := flag.String("ed25519", "", "clé publique Ed25519 (PEM) de source indépendante")
	pqKey := flag.String("slhdsa", "", "clé publique SLH-DSA (hexadécimal) de source indépendante")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage : sentinel-fim-sealverify [-segments dir] [-tsa-ca racine.pem] [-ed25519 cle.pem] [-slhdsa hex] sceaux-archive.json")
		os.Exit(2)
	}
	b, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		fail(err)
	}
	var ex export
	if err := json.Unmarshal(b, &ex); err != nil || ex.Format != "sentinel-fim-seals/1" {
		fail(fmt.Errorf("export illisible ou format inconnu : %v", err))
	}
	edPEM := ex.EdPublic
	if *edKey != "" {
		k, err := os.ReadFile(*edKey)
		if err != nil {
			fail(err)
		}
		edPEM = string(k)
	}
	blk, _ := pem.Decode([]byte(edPEM))
	if blk == nil {
		fail(fmt.Errorf("clé Ed25519 illisible"))
	}
	pk, err := x509.ParsePKIXPublicKey(blk.Bytes)
	edPub, ok := pk.(ed25519.PublicKey)
	if err != nil || !ok {
		fail(fmt.Errorf("clé Ed25519 illisible : %v", err))
	}
	pqHex := ex.PQPublic
	if *pqKey != "" {
		pqHex = *pqKey
	}
	pqPub, _ := hex.DecodeString(strings.TrimSpace(pqHex))
	var roots *x509.CertPool
	if *tsaCA != "" {
		c, err := os.ReadFile(*tsaCA)
		if err != nil {
			fail(err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(c) {
			fail(fmt.Errorf("racine d'horodatage illisible"))
		}
	}
	edFP := sha256.Sum256(edPub)
	pqFP := sha256.Sum256(pqPub)
	fmt.Printf("Ed25519 %X · SLH-DSA-SHA2-128s %X · %d sceau(x)\n", edFP[:12], pqFP[:12], len(ex.Seals))
	prev := strings.Repeat("0", 64)
	bad := 0
	for _, it := range ex.Seals {
		s := it.seal
		var problems []string
		if s.PrevHash != prev {
			problems = append(problems, "chaîne rompue")
		}
		if hashOf(s) != s.Hash {
			problems = append(problems, "empreinte du sceau")
		}
		sig, _ := hex.DecodeString(s.Signature)
		if !ed25519.Verify(edPub, []byte(s.Hash), sig) {
			problems = append(problems, "signature Ed25519")
		}
		pq := "absente"
		if s.PQSignature != "" {
			ps, _ := base64.StdEncoding.DecodeString(s.PQSignature)
			if slhdsa.Verify(pqPub, []byte(s.Hash), []byte("saf-seal-v1"), ps) {
				pq = "valide"
			} else {
				pq = "INVALIDE"
				problems = append(problems, "signature SLH-DSA")
			}
		}
		ts := "non horodaté"
		if it.TSToken != "" {
			der, _ := base64.StdEncoding.DecodeString(it.TSToken)
			d, _ := hex.DecodeString(s.Hash)
			info, err := tsp.Verify(der, d, roots)
			switch {
			case err != nil && info == nil:
				ts = "INVALIDE"
				problems = append(problems, "jeton d'horodatage : "+err.Error())
			case err != nil:
				ts = "valide, autorité non reconnue (" + info.TSA + ")"
			case info.Trusted:
				ts = "reconnu " + info.Time.Format(time.RFC3339) + " (" + info.TSA + ")"
			default:
				ts = "valide " + info.Time.Format(time.RFC3339) + " (" + info.TSA + ")"
			}
		}
		seg := ""
		if *segs != "" {
			if sum, err := segmentSHA(*segs, s.File); err != nil {
				seg = " · segment absent"
			} else if sum != s.SHA256 {
				problems = append(problems, "SEGMENT ALTÉRÉ")
			} else {
				seg = " · segment intègre"
			}
		}
		st := "OK"
		if len(problems) > 0 {
			st, bad = "ÉCHEC : "+strings.Join(problems, ", "), bad+1
		}
		fmt.Printf("%s  %s · SLH-DSA %s · horodatage %s%s\n", s.Day, st, pq, ts, seg)
		prev = s.Hash
	}
	if bad > 0 {
		fmt.Printf("%d sceau(x) en échec\n", bad)
		os.Exit(1)
	}
	fmt.Println("archive intègre")
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "erreur :", err)
	os.Exit(2)
}
