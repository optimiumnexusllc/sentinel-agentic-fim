// Copyright (c) Optimium Nexus LLC. All rights reserved.

// Package tpmattest verifies a TPM 2.0 quote and replays the Linux IMA
// measurement list against it, with the standard library only.
//
// The quote (TPMS_ATTEST signed by the attestation key of the TPM) proves
// the values of the platform registers at the time of a server nonce:
// firmware and boot chain (PCR 0-7) and, through PCR 10, every file the
// kernel measured (IMA: executables, libraries, modules, scripts). A log
// that does not replay to the quoted PCR 10 has been altered.
package tpmattest

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	tpmGeneratedValue = 0xff544347
	stAttestQuote     = 0x8018
	algSHA1           = 0x0004
	algSHA256         = 0x000b
	algRSASSA         = 0x0014
	algECDSA          = 0x0018
)

// Quote is what a verified quote says.
type Quote struct {
	Nonce        []byte
	Clock        uint64
	ResetCount   uint32
	RestartCount uint32
	Firmware     uint64
	PCRs         map[string][]byte // "sha256:0" → value
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) n(k int) []byte {
	if r.err != nil || len(r.b) < k {
		r.err = errors.New("structure TPM tronquée")
		return make([]byte, k)
	}
	out := r.b[:k]
	r.b = r.b[k:]
	return out
}
func (r *reader) u8() uint8   { return r.n(1)[0] }
func (r *reader) u16() uint16 { return binary.BigEndian.Uint16(r.n(2)) }
func (r *reader) u32() uint32 { return binary.BigEndian.Uint32(r.n(4)) }
func (r *reader) u64() uint64 { return binary.BigEndian.Uint64(r.n(8)) }
func (r *reader) tpm2b() []byte {
	return r.n(int(r.u16()))
}

func algSize(alg uint16) (int, string, error) {
	switch alg {
	case algSHA1:
		return 20, "sha1", nil
	case algSHA256:
		return 32, "sha256", nil
	case 0x000c:
		return 48, "sha384", nil
	case 0x000d:
		return 64, "sha512", nil
	}
	return 0, "", fmt.Errorf("banque de registres inconnue 0x%04x", alg)
}

// Verify checks a quote (TPMS_ATTEST, TPMT_SIGNATURE, PCR values in the
// order of the selection) against the attestation key and the nonce.
func Verify(akPub crypto.PublicKey, attest, sig, pcrValues, nonce []byte) (*Quote, error) {
	r := &reader{b: attest}
	if r.u32() != tpmGeneratedValue {
		return nil, errors.New("citation : valeur magique absente (structure non produite par un TPM)")
	}
	if r.u16() != stAttestQuote {
		return nil, errors.New("citation : type de structure inattendu")
	}
	r.tpm2b() // qualifiedSigner
	q := &Quote{Nonce: append([]byte{}, r.tpm2b()...), PCRs: map[string][]byte{}}
	q.Clock, q.ResetCount, q.RestartCount = r.u64(), r.u32(), r.u32()
	r.u8() // safe
	q.Firmware = r.u64()
	type sel struct {
		alg  uint16
		pcrs []int
	}
	var sels []sel
	count := r.u32()
	if count > 8 {
		return nil, errors.New("citation : sélection de registres invalide")
	}
	for i := uint32(0); i < count; i++ {
		s := sel{alg: r.u16()}
		bits := r.n(int(r.u8()))
		for byteI, b := range bits {
			for bit := 0; bit < 8; bit++ {
				if b&(1<<bit) != 0 {
					s.pcrs = append(s.pcrs, byteI*8+bit)
				}
			}
		}
		sels = append(sels, s)
	}
	digest := r.tpm2b()
	if r.err != nil {
		return nil, r.err
	}
	if !bytes.Equal(q.Nonce, nonce) {
		return nil, errors.New("citation : nonce différent de celui du serveur (rejeu)")
	}
	// signature
	h := sha256.Sum256(attest)
	sr := &reader{b: sig}
	switch sr.u16() {
	case algECDSA:
		if sr.u16() != algSHA256 {
			return nil, errors.New("signature : empreinte SHA-256 attendue")
		}
		rr, ss := sr.tpm2b(), sr.tpm2b()
		k, ok := akPub.(*ecdsa.PublicKey)
		if sr.err != nil || !ok || !ecdsa.Verify(k, h[:], new(big.Int).SetBytes(rr), new(big.Int).SetBytes(ss)) {
			return nil, errors.New("signature de la citation invalide")
		}
	case algRSASSA:
		if sr.u16() != algSHA256 {
			return nil, errors.New("signature : empreinte SHA-256 attendue")
		}
		s := sr.tpm2b()
		k, ok := akPub.(*rsa.PublicKey)
		if sr.err != nil || !ok || rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], s) != nil {
			return nil, errors.New("signature de la citation invalide")
		}
	default:
		return nil, errors.New("algorithme de signature de la citation non pris en charge")
	}
	// PCR values: their digest is the one quoted
	pd := sha256.Sum256(pcrValues)
	if !bytes.Equal(pd[:], digest) {
		return nil, errors.New("valeurs des registres différentes de celles de la citation")
	}
	off := 0
	for _, s := range sels {
		size, name, err := algSize(s.alg)
		if err != nil {
			return nil, err
		}
		for _, p := range s.pcrs {
			if off+size > len(pcrValues) {
				return nil, errors.New("valeurs des registres tronquées")
			}
			q.PCRs[fmt.Sprintf("%s:%d", name, p)] = pcrValues[off : off+size]
			off += size
		}
	}
	if off != len(pcrValues) {
		return nil, errors.New("valeurs des registres en trop")
	}
	return q, nil
}

// IMAEntry is one line of the ASCII measurement list.
type IMAEntry struct {
	PCR          int
	TemplateHash string // SHA-1 of the template (hex)
	Template     string // ima-ng, ima-sig…
	FileHash     string // "sha256:…"
	Path         string
}

// ParseIMA reads ascii_runtime_measurements.
func ParseIMA(log string) ([]IMAEntry, error) {
	var out []IMAEntry
	sc := bufio.NewScanner(strings.NewReader(log))
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		var pcr int
		fmt.Sscanf(f[0], "%d", &pcr)
		e := IMAEntry{PCR: pcr, TemplateHash: strings.ToLower(f[1]), Template: f[2], FileHash: strings.ToLower(f[3])}
		if len(f) >= 5 {
			e.Path = strings.Join(f[4:], " ")
		}
		if len(e.TemplateHash) != 40 {
			return nil, errors.New("journal IMA : empreinte de gabarit SHA-1 attendue")
		}
		out = append(out, e)
		if len(out) > 500000 {
			return nil, errors.New("journal IMA trop long")
		}
	}
	return out, sc.Err()
}

// ReplaySHA1 recomputes PCR 10 (SHA-1 bank) from the log. A violation
// (template hash of zeros) extends with ones, as the kernel does.
func ReplaySHA1(entries []IMAEntry, pcr int) []byte {
	cur := make([]byte, 20)
	ones := bytes.Repeat([]byte{0xff}, 20)
	for _, e := range entries {
		if e.PCR != pcr {
			continue
		}
		th, err := hex.DecodeString(e.TemplateHash)
		if err != nil || len(th) != 20 {
			continue
		}
		if bytes.Equal(th, make([]byte, 20)) {
			th = ones
		}
		h := sha1.New()
		h.Write(cur)
		h.Write(th)
		cur = h.Sum(nil)
	}
	return cur
}
