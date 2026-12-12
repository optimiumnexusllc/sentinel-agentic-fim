// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — TPM 2.0 attestation and IMA measurements.
//
// The server sends a nonce; the agent answers with a quote of its TPM (boot
// registers PCR 0-7 and IMA register PCR 10) and the kernel's IMA log. The
// server checks the signature with the attestation key pinned at the first
// attestation, the nonce, the register values, replays the IMA log to
// PCR 10, compares the boot registers with the previous attestation, and
// looks up every measured file: known malicious, known provenance, unknown.

package saf

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/tpmattest"
)

type HostAttestation struct {
	At          time.Time         `json:"at"`
	Status      string            `json:"status"` // ok | failed | unavailable
	Detail      string            `json:"detail"`
	TPM         string            `json:"tpm,omitempty"`
	AKFP        string            `json:"ak_fingerprint,omitempty"`
	BootPCRs    map[string]string `json:"boot_pcrs,omitempty"`
	BootChanged []string          `json:"boot_changed,omitempty"`
	IMAEntries  int               `json:"ima_entries"`
	IMAReplay   string            `json:"ima_replay"` // ok | mismatch | unverifiable | absent
	IMAKnown    int               `json:"ima_known"`
	IMAUnknown  []IMAFile         `json:"ima_unknown,omitempty"`
	IMAMalware  []IMAFile         `json:"ima_malicious,omitempty"`
}

type IMAFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Label  string `json:"label,omitempty"`
}

func newNonce() string {
	b := make([]byte, 20)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// queueAttestLocked asks a host for an attestation. Caller holds s.mu.
func (a *App) queueAttestLocked(h *Host, by string) bool {
	if h.AgentKind != "native" || h.Platform != "linux" {
		return false
	}
	for _, c := range h.AgentCommands {
		if c.Kind == "attest" && c.Status == "pending" && time.Now().Unix() < c.Expires {
			return false
		}
	}
	now := time.Now()
	h.AgentCommands = append(h.AgentCommands, AgentCommand{ID: newID("cmd"), Kind: "attest", Args: map[string]string{"nonce": newNonce()},
		Issued: now.Unix(), Expires: now.Add(time.Hour).Unix(), By: by, Status: "pending"})
	a.Store.Put("hosts", h.ID, h)
	return true
}

// scheduleAttestations asks the Linux agents for a fresh quote every
// AttestHours. Caller does not hold s.mu.
func (a *App) scheduleAttestations() {
	hrs := a.Settings().AttestHours
	if hrs <= 0 {
		return
	}
	a.Store.mu.Lock()
	defer a.Store.mu.Unlock()
	for _, h := range a.Store.Hosts {
		if hostOnline(h) && (h.Attestation == nil || time.Since(h.Attestation.At) >= time.Duration(hrs)*time.Hour) {
			a.queueAttestLocked(h, "planificateur")
		}
	}
}

func akFingerprint(pemTxt string) string {
	blk, _ := pem.Decode([]byte(pemTxt))
	if blk == nil {
		return ""
	}
	return strings.ToUpper(sha256Hex(blk.Bytes)[:24])
}

// onAttestation verifies a quote. Caller holds s.mu; returns new alerts.
func (a *App) onAttestation(h *Host, row map[string]any) []*Alert {
	var alerts []*Alert
	now := time.Now().UTC()
	at := &HostAttestation{At: now, Status: "failed", TPM: str(row["tpm"]), IMAReplay: "absent"}
	defer func() {
		h.Attestation = at
		a.Store.Put("hosts", h.ID, h)
	}()
	var nonce string
	for _, c := range h.AgentCommands {
		if c.ID == str(row["command"]) && c.Kind == "attest" {
			nonce = c.Args["nonce"]
		}
	}
	nb, _ := hex.DecodeString(nonce)
	if len(nb) == 0 {
		at.Detail = "citation sans demande correspondante (nonce inconnu)"
		return append(alerts, a.agentAlert(h, "Attestation TPM refusée : nonce inconnu", "tpm:quote", at.Detail+" : réponse rejouée ou forgée.", []string{"Vérifier l'intégrité de l'agent et de l'hôte"}, 85))
	}
	akPEM := str(row["ak"])
	at.AKFP = akFingerprint(akPEM)
	blk, _ := pem.Decode([]byte(akPEM))
	if blk == nil {
		at.Detail = "clé d'attestation illisible"
		return alerts
	}
	ak, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		at.Detail = "clé d'attestation illisible"
		return alerts
	}
	switch {
	case h.AttestAK == "":
		h.AttestAK = akPEM // pinned at the first attestation
		go a.Audit("system", h.IP, "attest.pin", h.Hostname, "clé d'attestation TPM épinglée "+at.AKFP)
	case h.AttestAK != akPEM:
		at.Detail = "clé d'attestation différente de celle épinglée (" + akFingerprint(h.AttestAK) + " → " + at.AKFP + ")"
		return append(alerts, a.agentAlert(h, "Clé d'attestation TPM changée", "tpm:ak", at.Detail+" : TPM remplacé ou réinitialisé, ou hôte usurpé.",
			[]string{"Confirmer auprès de l'équipe système un remplacement de carte mère ou une remise à zéro du TPM", "Réépingler la clé depuis la fiche de l'hôte une fois l'explication confirmée"}, 80))
	}
	dec := func(k string) []byte { b, _ := base64.StdEncoding.DecodeString(str(row[k])); return b }
	q, err := tpmattest.Verify(ak, dec("attest"), dec("sig"), dec("pcrs"), nb)
	if err != nil {
		at.Detail = err.Error()
		return append(alerts, a.agentAlert(h, "Attestation TPM invalide", "tpm:quote", at.Detail, []string{"Isoler l'hôte et vérifier sa chaîne de démarrage"}, 95))
	}
	at.Status, at.Detail, at.BootPCRs = "ok", fmt.Sprintf("citation vérifiée (%s)", str(row["selection"])), map[string]string{}
	var prev map[string]string
	if h.Attestation != nil {
		prev = h.Attestation.BootPCRs
	}
	for k, v := range q.PCRs {
		if strings.HasPrefix(k, "sha256:") && k != "sha256:10" {
			at.BootPCRs[k] = hex.EncodeToString(v)
			if prev != nil && prev[k] != "" && prev[k] != at.BootPCRs[k] {
				at.BootChanged = append(at.BootChanged, k)
			}
		}
	}
	sort.Strings(at.BootChanged)
	if len(at.BootChanged) > 0 {
		alerts = append(alerts, a.agentAlert(h, "Chaîne de démarrage modifiée", "tpm:boot", "Registres de démarrage différents de la précédente attestation : "+strings.Join(at.BootChanged, ", ")+" (micrologiciel, chargeur, noyau ou paramètres de démarrage).",
			[]string{"Rapprocher d'une mise à jour du micrologiciel ou du noyau planifiée", "Sinon, traiter comme une compromission de la chaîne de démarrage (bootkit)"}, 75))
	}
	// IMA
	if raw := dec("ima"); len(raw) > 0 {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		var log []byte
		if err == nil {
			log, _ = io.ReadAll(io.LimitReader(gz, 64<<20))
		}
		entries, perr := tpmattest.ParseIMA(string(log))
		if perr != nil || err != nil {
			at.IMAReplay = "unverifiable"
		} else {
			at.IMAEntries = len(entries)
			if pcr10, ok := q.PCRs["sha1:10"]; ok {
				if bytes.Equal(tpmattest.ReplaySHA1(entries, 10), pcr10) {
					at.IMAReplay = "ok"
				} else {
					at.IMAReplay = "mismatch"
					alerts = append(alerts, a.agentAlert(h, "Journal IMA altéré", "tpm:ima", "Le journal des mesures IMA ne correspond pas au registre PCR 10 cité par le TPM : des mesures ont été retirées ou modifiées.",
						[]string{"Isoler l'hôte", "Comparer les binaires exécutés avec les références"}, 95))
				}
			} else {
				at.IMAReplay = "unverifiable"
			}
			seen := map[string]bool{}
			for _, e := range entries {
				sha, ok := strings.CutPrefix(e.FileHash, "sha256:")
				if !ok || e.Path == "" || seen[e.Path+sha] {
					continue
				}
				seen[e.Path+sha] = true
				if he := a.Store.Hashes[sha]; he != nil && he.Verdict == "malicious" {
					at.IMAMalware = append(at.IMAMalware, IMAFile{e.Path, sha, nz(he.Label, he.Source)})
				} else if a.Store.Provenance[sha] != nil || (he != nil && he.Verdict == "trusted") {
					at.IMAKnown++
				} else if len(at.IMAUnknown) < 200 {
					at.IMAUnknown = append(at.IMAUnknown, IMAFile{Path: e.Path, SHA256: sha})
				}
			}
			already := map[string]bool{}
			if h.Attestation != nil {
				for _, m := range h.Attestation.IMAMalware {
					already[m.Path+m.SHA256] = true
				}
			}
			for _, m := range at.IMAMalware {
				if already[m.Path+m.SHA256] {
					continue // alerted at a previous attestation
				}
				al := a.agentAlert(h, "Programme malveillant exécuté (mesure IMA)", m.Path, "Le noyau a mesuré l'exécution de "+m.Path+" dont l'empreinte est connue comme malveillante ("+m.Label+").",
					[]string{"Isoler l'hôte immédiatement", "Rechercher l'empreinte sur le parc"}, 100)
				al.Mitre = []string{"T1204.002"}
				alerts = append(alerts, al)
			}
		}
	}
	return alerts
}

// apiAttest asks one host for an attestation now.
func (a *App) apiAttest(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	h := a.Store.Hosts[r.PathValue("id")]
	if h == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	ok := a.queueAttestLocked(h, actor(r))
	a.Store.mu.Unlock()
	if !ok {
		bad(w, "attestation réservée aux hôtes Linux équipés de l'agent natif (ou déjà demandée)")
		return
	}
	a.Audit(actor(r), clientIP(r), "attest.request", h.Hostname, "")
	writeJSON(w, 200, map[string]any{"queued": true})
}

// apiAttestRepin forgets the pinned attestation key (four-eyes when active).
func (a *App) apiAttestRepin(w http.ResponseWriter, r *http.Request) {
	a.Store.mu.Lock()
	h := a.Store.Hosts[r.PathValue("id")]
	if h == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "attest.repin", "Réépinglage de la clé d'attestation TPM de "+h.Hostname, nil)
		return
	}
	h.AttestAK = ""
	a.Store.Put("hosts", h.ID, h)
	a.Store.mu.Unlock()
	a.Audit(actor(r), clientIP(r), "attest.repin", h.Hostname, "clé oubliée : la prochaine attestation l'épingle")
	writeJSON(w, 200, map[string]any{"ok": true})
}
