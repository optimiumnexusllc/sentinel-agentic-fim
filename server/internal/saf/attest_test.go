// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type swtpm struct {
	t   *testing.T
	dir string
}

func startSwtpm(t *testing.T) *swtpm {
	for _, b := range []string{"swtpm", "tpm2_quote"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip(b + " absent")
		}
	}
	var port int
	for try := 0; try < 5 && port == 0; try++ {
		l, _ := net.Listen("tcp", "127.0.0.1:0")
		p := l.Addr().(*net.TCPAddr).Port
		l.Close()
		cmd := exec.Command("swtpm", "socket", "--tpm2", "--server", fmt.Sprintf("type=tcp,port=%d", p), "--ctrl", fmt.Sprintf("type=tcp,port=%d", p+1),
			"--tpmstate", "dir="+t.TempDir(), "--flags", "not-need-init,startup-clear")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill() })
		for i := 0; i < 50; i++ {
			if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
				c.Close()
				port = p
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if port == 0 {
			cmd.Process.Kill()
		}
	}
	if port == 0 {
		t.Fatal("swtpm ne démarre pas")
	}
	t.Setenv("TPM2TOOLS_TCTI", fmt.Sprintf("swtpm:host=127.0.0.1,port=%d", port))
	s := &swtpm{t, t.TempDir()}
	for _, c := range [][]string{{"tpm2_createek", "-c", "ek.ctx", "-G", "ecc"}, {"tpm2_createak", "-C", "ek.ctx", "-c", "ak.ctx", "-G", "ecc", "-g", "sha256", "-s", "ecdsa", "-u", "ak.pub", "-n", "ak.name"},
		{"tpm2_flushcontext", "-t"}, {"tpm2_flushcontext", "-s"}, {"tpm2_evictcontrol", "-C", "o", "-c", "ak.ctx", "0x81015AF0"}, {"tpm2_readpublic", "-c", "0x81015AF0", "-f", "pem", "-o", "ak.pem"}} {
		s.run(c...)
	}
	return s
}

func (s *swtpm) run(args ...string) {
	c := exec.Command(args[0], args[1:]...)
	c.Dir = s.dir
	if out, err := c.CombinedOutput(); err != nil && !strings.HasPrefix(args[0], "tpm2_flushcontext") {
		s.t.Fatalf("%v : %v %s", args, err, out)
	}
}

func (s *swtpm) quote(nonce, ima, cmdID string) map[string]any {
	s.run("tpm2_quote", "-c", "0x81015AF0", "-l", "sha256:0,1,2,3,4,5,6,7+sha1:10", "-q", nonce, "-m", "q.msg", "-s", "q.sig", "-o", "q.pcrs", "-F", "values", "-g", "sha256")
	rd := func(f string) string {
		b, _ := os.ReadFile(filepath.Join(s.dir, f))
		return base64.StdEncoding.EncodeToString(b)
	}
	ak, _ := os.ReadFile(filepath.Join(s.dir, "ak.pem"))
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte(ima))
	w.Close()
	return map[string]any{"command": cmdID, "nonce": nonce, "ak": string(ak), "attest": rd("q.msg"), "sig": rd("q.sig"), "pcrs": rd("q.pcrs"),
		"selection": "sha256:0,1,2,3,4,5,6,7+sha1:10", "ima": base64.StdEncoding.EncodeToString(gz.Bytes())}
}

func (s *swtpm) measure(log *strings.Builder, path, content string) {
	th := sha1.Sum([]byte("gabarit " + path + content))
	fmt.Fprintf(log, "10 %s ima-ng sha256:%s %s\n", hex.EncodeToString(th[:]), shaHex(content), path)
	s.run("tpm2_pcrextend", "10:sha1="+hex.EncodeToString(th[:]))
}

func TestAttestationFlow(t *testing.T) {
	tpm := startSwtpm(t)
	a := newTestApp(t)
	h := &Host{ID: "h1", Hostname: "srv-core-01", Platform: "linux", AgentKind: "native", NodeKeyHash: "x", LastSeen: time.Now()}
	a.Store.mu.Lock()
	a.Store.Hosts[h.ID] = h
	a.Store.Hashes[shaHex("mineur de cryptomonnaie")] = &HashEntry{SHA256: shaHex("mineur de cryptomonnaie"), Verdict: "malicious", Label: "XMRig", Source: "CERT-FR"}
	a.Store.Provenance[shaHex("api v4")] = &Provenance{SHA256: shaHex("api v4"), Kind: "signature", Name: "api"}
	a.Store.mu.Unlock()
	var log strings.Builder
	tpm.measure(&log, "/usr/bin/bash", "bash 5.2")
	tpm.measure(&log, "/opt/paiement/bin/api", "api v4")

	attest := func(ima string) *HostAttestation {
		a.Store.mu.Lock()
		if !a.queueAttestLocked(h, "test") {
			a.Store.mu.Unlock()
			t.Fatal("demande d'attestation refusée")
		}
		c := h.AgentCommands[len(h.AgentCommands)-1]
		row := tpm.quote(c.Args["nonce"], ima, c.ID)
		created := a.onAttestation(h, row)
		c.Status = "done"
		h.AgentCommands[len(h.AgentCommands)-1] = c
		at := h.Attestation
		a.Store.mu.Unlock()
		for _, al := range created {
			t.Logf("alerte : %s", al.Title)
		}
		return at
	}
	at := attest(log.String())
	if at.Status != "ok" || at.IMAReplay != "ok" || at.IMAEntries != 2 || at.IMAKnown != 1 || len(at.IMAUnknown) != 1 || h.AttestAK == "" || len(at.BootPCRs) != 8 {
		t.Fatalf("première attestation : %+v", at)
	}
	// a measured malware, and a log with a line removed
	tpm.measure(&log, "/tmp/.x/kworker", "mineur de cryptomonnaie")
	if at := attest(log.String()); len(at.IMAMalware) != 1 || at.IMAReplay != "ok" {
		t.Fatalf("logiciel malveillant mesuré : %+v", at)
	}
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if at := attest(strings.Join(lines[:2], "\n") + "\n"); at.IMAReplay != "mismatch" {
		t.Fatalf("journal tronqué : %+v", at)
	}
	// a boot register changes (new bootloader)
	tpm.run("tpm2_pcrextend", "4:sha256="+shaHex("nouveau chargeur"))
	if at := attest(log.String()); len(at.BootChanged) != 1 || at.BootChanged[0] != "sha256:4" {
		t.Fatalf("chaîne de démarrage : %+v", at)
	}
	// a replayed answer (nonce of a finished command) is refused
	a.Store.mu.Lock()
	created := a.onAttestation(h, tpm.quote(newNonce(), log.String(), "cmd_inconnue"))
	st := h.Attestation.Status
	a.Store.mu.Unlock()
	if st != "failed" || len(created) != 1 {
		t.Fatalf("réponse sans demande acceptée : %s", st)
	}
	// another TPM: the pinned key no longer matches
	other := startSwtpm(t)
	a.Store.mu.Lock()
	a.queueAttestLocked(h, "test")
	c := h.AgentCommands[len(h.AgentCommands)-1]
	created = a.onAttestation(h, other.quote(c.Args["nonce"], "", c.ID))
	st = h.Attestation.Status
	a.Store.mu.Unlock()
	if st != "failed" || len(created) != 1 || !strings.Contains(created[0].Title, "Clé d'attestation") {
		t.Fatalf("TPM substitué accepté : %s", st)
	}
	_ = rand.Reader
}
