// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — long-term proof of the event archive.
//
// Each daily seal is signed twice — Ed25519 and SLH-DSA-SHA2-128s (FIPS 205,
// hash-based, resists a quantum adversary) — and, when an RFC 3161
// time-stamping authority is configured, certified by a token that dates it
// independently of this server's clock and keys. An administrator who
// rewrites the archive and re-signs it cannot back-date the new chain.

package saf

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/slhdsa"
	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/tsp"
)

const pqContext = "saf-seal-v1"

func (a *App) initPQKey() error {
	p := filepath.Join(a.Cfg.DataDir, "keys", "signing-slhdsa-sha2-128s.pem")
	os.MkdirAll(filepath.Dir(p), 0o700)
	if b, err := os.ReadFile(p); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil || len(blk.Bytes) != slhdsa.PrivateKeySize {
			return errors.New("clé SLH-DSA invalide : " + p)
		}
		a.pqKey = blk.Bytes
	} else {
		priv, _, err := slhdsa.GenerateKey()
		if err != nil {
			return err
		}
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "SLH-DSA-SHA2-128S PRIVATE KEY", Bytes: priv}), 0o600); err != nil {
			return err
		}
		a.pqKey = priv
	}
	a.pqPub = a.pqKey[2*16:]
	h := sha256.Sum256(a.pqPub)
	a.pqFP = strings.ToUpper(hex.EncodeToString(h[:12]))
	return nil
}

func (a *App) pqSign(hash string) string {
	sig, err := slhdsa.Sign(a.pqKey, []byte(hash), []byte(pqContext))
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func (a *App) pqVerify(hash, sig string) bool {
	b, err := base64.StdEncoding.DecodeString(sig)
	return err == nil && slhdsa.Verify(a.pqPub, []byte(hash), []byte(pqContext), b)
}

// ---------------------------------------------------------------- RFC 3161

type sealToken struct {
	Day   string    `json:"day"`
	Hash  string    `json:"hash"`
	Token string    `json:"token"` // DER, base64
	At    time.Time `json:"at"`
}

var tsMu sync.Mutex

func (a *App) tsPath() string { return filepath.Join(a.Cfg.DataDir, "seal-timestamps.jsonl") }

// loadSealTimestamps maps a seal hash to its token (the last one received).
func (a *App) loadSealTimestamps() map[string]string {
	out := map[string]string{}
	f, err := os.Open(a.tsPath())
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	for sc.Scan() {
		var t sealToken
		if json.Unmarshal(sc.Bytes(), &t) == nil {
			out[t.Hash] = t.Token
		}
	}
	return out
}

func (a *App) tsaRoots() *x509.CertPool {
	pemTxt := strings.TrimSpace(a.Settings().TSACAPEM)
	if pemTxt == "" {
		return nil
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM([]byte(pemTxt)) {
		return nil
	}
	return p
}

func verifySealToken(tok, hash string, roots *x509.CertPool) (*tsp.Info, error) {
	der, err := base64.StdEncoding.DecodeString(tok)
	if err != nil {
		return nil, err
	}
	d, err := hex.DecodeString(hash)
	if err != nil {
		return nil, err
	}
	return tsp.Verify(der, d, roots)
}

// tsaClient reaches the authority through the system trust store (an
// internal authority is usually served over plain HTTP, as RFC 3161 allows:
// the token is signed).
var tsaClient = &http.Client{Timeout: 30 * time.Second}

// timestampSeals obtains a token for every seal that has none (at most 30 a
// run, oldest first).
func (a *App) timestampSeals() (int, error) {
	u := a.Settings().TSAURL
	if u == "" {
		return 0, nil
	}
	tsMu.Lock()
	defer tsMu.Unlock()
	have := a.loadSealTimestamps()
	f, err := os.OpenFile(a.tsPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	for _, s := range a.loadSeals() {
		if have[s.Hash] != "" {
			continue
		}
		if n >= 30 {
			break
		}
		d, err := hex.DecodeString(s.Hash)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		tok, err := tsp.Request(ctx, tsaClient, u, d)
		cancel()
		if err != nil {
			return n, err
		}
		b, _ := json.Marshal(sealToken{Day: s.Day, Hash: s.Hash, Token: base64.StdEncoding.EncodeToString(tok), At: time.Now().UTC()})
		f.Write(append(b, '\n'))
		n++
	}
	f.Sync()
	return n, nil
}

func validTSAURL(u string) error {
	if u == "" {
		return nil
	}
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" {
		return fmt.Errorf("horodatage : URL de l'autorité invalide")
	}
	return nil
}

// apiSealsTimestamp asks the authority now (button "Horodater").
func (a *App) apiSealsTimestamp(w http.ResponseWriter, r *http.Request) {
	a.sealSegments()
	n, err := a.timestampSeals()
	detail := fmt.Sprintf("%d sceau(x) horodaté(s)", n)
	if err != nil {
		detail += " — " + err.Error()
	}
	a.Audit(actor(r), clientIP(r), "seals.timestamp", "", detail)
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error(), "count": n})
		return
	}
	writeJSON(w, 200, map[string]any{"count": n})
}

// apiSealsExport gives an auditor everything needed to verify the archive
// outside the platform: seals, tokens and both public keys.
func (a *App) apiSealsExport(w http.ResponseWriter, r *http.Request) {
	a.sealSegments()
	tokens := a.loadSealTimestamps()
	type item struct {
		Seal
		TSToken string `json:"ts_token,omitempty"`
	}
	var out []item
	for _, s := range a.loadSeals() {
		out = append(out, item{Seal: s, TSToken: tokens[s.Hash]})
	}
	a.Audit(actor(r), clientIP(r), "seals.export", "", fmt.Sprintf("%d sceau(x)", len(out)))
	w.Header().Set("Content-Disposition", `attachment; filename="sceaux-archive.json"`)
	writeJSON(w, 200, map[string]any{
		"format":            "sentinel-fim-seals/1",
		"hash":              "SHA-256 du JSON du sceau sans hash, signature ni pq_signature ; chaîné par prev_hash",
		"ed25519_public":    string(a.PublicKeyPEM()),
		"slhdsa_public_hex": hex.EncodeToString(a.pqPub),
		"slhdsa":            "SLH-DSA-SHA2-128s, FIPS 205, interface pure, contexte \"" + pqContext + "\", message = hash (texte hexadécimal)",
		"rfc3161":           "jeton sur l'empreinte SHA-256 (hash décodé)",
		"seals":             out,
	})
}
