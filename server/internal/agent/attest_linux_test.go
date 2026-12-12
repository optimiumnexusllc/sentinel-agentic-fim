// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/tpmattest"
)

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// A software TPM (swtpm) quotes the registers; the IMA log replays to PCR 10.
func TestTPMAttestationWithSwtpm(t *testing.T) {
	for _, b := range []string{"swtpm", "tpm2_quote", "tpm2_pcrextend"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip(b + " absent")
		}
	}
	state := t.TempDir()
	port := freePort(t)
	ctrl := port + 1 // the swtpm TCTI expects the control channel on the next port
	sw := exec.Command("swtpm", "socket", "--tpm2", "--server", fmt.Sprintf("type=tcp,port=%d", port), "--ctrl", fmt.Sprintf("type=tcp,port=%d", ctrl),
		"--tpmstate", "dir="+state, "--flags", "not-need-init,startup-clear")
	if err := sw.Start(); err != nil {
		t.Fatal(err)
	}
	defer sw.Process.Kill()
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Setenv("TPM2TOOLS_TCTI", fmt.Sprintf("swtpm:host=127.0.0.1,port=%d", port))

	// synthetic IMA log, extended into PCR 10 as the kernel would
	var log strings.Builder
	for i, p := range []string{"boot_aggregate", "/usr/bin/bash", "/usr/lib/x86_64-linux-gnu/libc.so.6", "/opt/paiement/bin/api"} {
		th := sha1.Sum([]byte(fmt.Sprint("gabarit", i)))
		fmt.Fprintf(&log, "10 %s ima-ng sha256:%x %s\n", hex.EncodeToString(th[:]), th, p)
		if out, err := exec.Command("tpm2_pcrextend", "10:sha1="+hex.EncodeToString(th[:])).CombinedOutput(); err != nil {
			t.Fatalf("pcrextend : %v %s", err, out)
		}
	}
	imaFile := filepath.Join(t.TempDir(), "ascii_runtime_measurements")
	os.WriteFile(imaFile, []byte(log.String()), 0o600)
	old := imaLogPath
	imaLogPath = imaFile
	defer func() { imaLogPath = old }()

	root := t.TempDir()
	a := testAgent(t, root)
	nb := make([]byte, 16)
	rand.Read(nb)
	nonce := hex.EncodeToString(nb)
	row, err := a.attest(context.Background(), nonce)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(row["ak"].(string)))
	ak, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	dec := func(k string) []byte { b, _ := base64.StdEncoding.DecodeString(row[k].(string)); return b }
	q, err := tpmattest.Verify(ak, dec("attest"), dec("sig"), dec("pcrs"), nb)
	if err != nil {
		t.Fatal(err)
	}
	gz, _ := gzip.NewReader(bytes.NewReader(dec("ima")))
	raw, _ := io.ReadAll(gz)
	entries, err := tpmattest.ParseIMA(string(raw))
	if err != nil || len(entries) != 4 || entries[3].Path != "/opt/paiement/bin/api" {
		t.Fatalf("journal IMA : %v %+v", err, entries)
	}
	if !bytes.Equal(tpmattest.ReplaySHA1(entries, 10), q.PCRs["sha1:10"]) || len(q.PCRs) != 9 {
		t.Fatalf("rejeu IMA différent du PCR 10 cité : %x", q.PCRs["sha1:10"])
	}
	// a removed line no longer replays; another nonce and an altered value are refused
	if bytes.Equal(tpmattest.ReplaySHA1(entries[:3], 10), q.PCRs["sha1:10"]) {
		t.Fatal("journal tronqué accepté")
	}
	if _, err := tpmattest.Verify(ak, dec("attest"), dec("sig"), dec("pcrs"), []byte("autre nonce")); err == nil {
		t.Fatal("nonce différent accepté")
	}
	pcrs := dec("pcrs")
	pcrs[0] ^= 1
	if _, err := tpmattest.Verify(ak, dec("attest"), dec("sig"), pcrs, nb); err == nil {
		t.Fatal("valeur de registre altérée acceptée")
	}
	// the attestation key is persisted: a second quote uses the same key
	row2, err := a.attest(context.Background(), nonce)
	if err != nil || row2["ak"] != row["ak"] {
		t.Fatalf("clé d'attestation non conservée : %v", err)
	}
}
