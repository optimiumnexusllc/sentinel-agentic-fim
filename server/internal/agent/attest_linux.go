// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: TPM 2.0 attestation and IMA log.
//
// With a TPM and the tpm2-tools, the agent creates once an attestation key
// (ECC P-256, under the endorsement key, persisted at 0x81015AF0) and, on the
// server's order, quotes the boot registers (PCR 0-7, SHA-256) and the IMA
// register (PCR 10, SHA-1) with the server's nonce. The kernel's IMA
// measurement list travels with the quote: the server replays it.

package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const akHandle = "0x81015AF0"

var (
	imaLogPath   = "/sys/kernel/security/ima/ascii_runtime_measurements"
	pcrSelection = "sha256:0,1,2,3,4,5,6,7+sha1:10"
)

func tpmAvailable() error {
	if _, err := exec.LookPath("tpm2_quote"); err != nil {
		return errors.New("tpm2-tools absents (paquet tpm2-tools)")
	}
	if os.Getenv("TPM2TOOLS_TCTI") != "" {
		return nil
	}
	for _, d := range []string{"/dev/tpmrm0", "/dev/tpm0"} {
		if _, err := os.Stat(d); err == nil {
			return nil
		}
	}
	return errors.New("aucun TPM (/dev/tpmrm0)")
}

func tpmRun(ctx context.Context, dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = dir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s : %v %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// attestationKey returns the PEM public key of the persisted AK (created at
// first use).
func attestationKey(ctx context.Context, dir string) (string, error) {
	pem := filepath.Join(dir, "ak.pem")
	if _, err := tpmRun(ctx, dir, "tpm2_readpublic", "-c", akHandle, "-f", "pem", "-o", pem); err == nil {
		b, err := os.ReadFile(pem)
		return string(b), err
	}
	steps := [][]string{
		{"tpm2_createek", "-c", "ek.ctx", "-G", "ecc"},
		{"tpm2_createak", "-C", "ek.ctx", "-c", "ak.ctx", "-G", "ecc", "-g", "sha256", "-s", "ecdsa", "-u", "ak.pub", "-n", "ak.name"},
		{"tpm2_flushcontext", "-t"},
		{"tpm2_flushcontext", "-s"},
		{"tpm2_evictcontrol", "-C", "o", "-c", "ak.ctx", akHandle},
		{"tpm2_flushcontext", "-t"},
		{"tpm2_readpublic", "-c", akHandle, "-f", "pem", "-o", pem},
	}
	for _, s := range steps {
		if _, err := tpmRun(ctx, dir, s...); err != nil && !strings.HasPrefix(s[0], "tpm2_flushcontext") {
			return "", fmt.Errorf("création de la clé d'attestation : %v", err)
		}
	}
	for _, f := range []string{"ek.ctx", "ak.ctx", "ak.pub", "ak.name"} {
		os.Remove(filepath.Join(dir, f))
	}
	b, err := os.ReadFile(pem)
	return string(b), err
}

// attest quotes the registers with the server nonce (hex).
func (a *Agent) attest(ctx context.Context, nonce string) (map[string]any, error) {
	if err := tpmAvailable(); err != nil {
		return nil, err
	}
	if _, err := hex.DecodeString(nonce); err != nil || len(nonce) < 16 || len(nonce) > 128 {
		return nil, errors.New("nonce invalide")
	}
	dir := filepath.Join(a.cfg.DataDir, "tpm")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ak, err := attestationKey(ctx, dir)
	if err != nil {
		return nil, err
	}
	sel := pcrSelection
	if _, err := tpmRun(ctx, dir, "tpm2_quote", "-c", akHandle, "-l", sel, "-q", nonce, "-m", "q.msg", "-s", "q.sig", "-o", "q.pcrs", "-F", "values", "-g", "sha256"); err != nil {
		// TPM without an active SHA-1 bank: boot registers only
		sel = "sha256:0,1,2,3,4,5,6,7,10"
		if _, err2 := tpmRun(ctx, dir, "tpm2_quote", "-c", akHandle, "-l", sel, "-q", nonce, "-m", "q.msg", "-s", "q.sig", "-o", "q.pcrs", "-F", "values", "-g", "sha256"); err2 != nil {
			return nil, err
		}
	}
	defer func() {
		for _, f := range []string{"q.msg", "q.sig", "q.pcrs"} {
			os.Remove(filepath.Join(dir, f))
		}
	}()
	rd := func(f string) string {
		b, _ := os.ReadFile(filepath.Join(dir, f))
		return base64.StdEncoding.EncodeToString(b)
	}
	row := map[string]any{"nonce": nonce, "ak": ak, "attest": rd("q.msg"), "sig": rd("q.sig"), "pcrs": rd("q.pcrs"), "selection": sel}
	if log, err := os.ReadFile(imaLogPath); err == nil {
		var gz bytes.Buffer
		w := gzip.NewWriter(&gz)
		w.Write(log)
		w.Close()
		row["ima"] = base64.StdEncoding.EncodeToString(gz.Bytes())
		row["ima_lines"] = bytes.Count(log, []byte{'\n'})
	} else {
		row["ima_error"] = "journal IMA indisponible : " + err.Error()
	}
	if out, err := tpmRun(ctx, dir, "tpm2_getcap", "properties-fixed"); err == nil {
		row["tpm"] = tpmVendor(out)
	}
	return row, nil
}

func tpmVendor(getcap string) string {
	lines := strings.Split(getcap, "\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "TPM2_PT_MANUFACTURER:") {
			for _, n := range lines[i+1 : min(i+4, len(lines))] {
				if v, ok := strings.CutPrefix(strings.TrimSpace(n), "value:"); ok {
					return strings.Trim(strings.TrimSpace(v), `"`)
				}
			}
		}
	}
	return ""
}
