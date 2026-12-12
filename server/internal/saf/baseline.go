// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.
//
// Signed baselines: the server collects SHA-256 fingerprints of every file
// covered by a profile, builds a canonical manifest and signs it with the
// platform's Ed25519 key. Auditors can verify the manifest offline with
// OpenSSL. Periodic drift checks compare the live state with the reference,
// which also catches changes made while an agent was offline.

package saf

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// baselineSQL returns one query per path spec: small queries stay within the
// endpoint agent's watchdog limits even on large binary directories.
// baselineSQL collects a profile in a few queries (20 paths each): an
// enrolment of thousands of hosts must not create a query per path.
func baselineSQL(p *Profile) []string {
	var out, conds []string
	flush := func() {
		if len(conds) > 0 {
			out = append(out, "SELECT file.path, hash.sha256, file.size, file.mode, file.uid, file.gid, file.mtime FROM file JOIN hash USING (path) WHERE ("+strings.Join(conds, " OR ")+") AND file.type = 'regular';")
			conds = nil
		}
	}
	for _, ps := range p.Paths {
		cond := "file.path = " + sqlQuote(ps.Path)
		if strings.Contains(ps.Path, "%") {
			cond = "file.path LIKE " + sqlQuote(ps.Path)
		}
		conds = append(conds, cond)
		if len(conds) == 20 {
			flush()
		}
	}
	flush()
	return out
}

func (a *App) newPartQueries(hostID, purpose, refID, label, actor string, sqls []string) []string {
	var ids []string
	for i, sql := range sqls {
		q := &DistQuery{ID: newID("dq"), HostID: hostID, SQL: sql, Purpose: purpose, RefID: refID, Label: fmt.Sprintf("%s (%d/%d)", label, i+1, len(sqls)),
			CreatedAt: time.Now().UTC(), CreatedBy: actor, Status: "pending"}
		a.Store.Queries[q.ID] = q
		a.Store.Put("queries", q.ID, q)
		ids = append(ids, q.ID)
	}
	return ids
}

func removeID(l []string, id string) []string {
	out := l[:0]
	for _, x := range l {
		if x != id {
			out = append(out, x)
		}
	}
	return out
}

func pathOfSQL(sql string) string {
	// the paths of a collection part (several since parts are batched)
	var out []string
	rest := sql
	for {
		i := strings.Index(rest, "file.path ")
		if i < 0 {
			break
		}
		rest = rest[i+10:]
		j := strings.Index(rest, "'")
		if j < 0 {
			break
		}
		k := strings.Index(rest[j+1:], "'")
		if k < 0 {
			break
		}
		out = append(out, rest[j+1:j+1+k])
		rest = rest[j+1+k+1:]
	}
	return strings.Join(out, ", ")
}

// CreateBaseline schedules the collection of a reference for a host/profile.
func (a *App) CreateBaseline(hostID, profileID, name, actor string) (*Baseline, error) {
	s := a.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	h, p := s.Hosts[hostID], s.Profiles[profileID]
	if h == nil || p == nil {
		return nil, errors.New("hôte ou profil introuvable")
	}
	if h.NodeKeyHash == "" {
		return nil, errors.New("l'hôte n'a pas d'agent d'inventaire (osquery) enrôlé")
	}
	if p.Platform != "" && p.Platform != h.Platform {
		return nil, errors.New("le profil ne correspond pas à la plateforme de l'hôte")
	}
	b := &Baseline{ID: newID("bsl"), Name: nz(name, p.Name+" — "+h.Hostname), HostID: h.ID, Hostname: h.Hostname, ProfileID: p.ID,
		CreatedAt: time.Now().UTC(), CreatedBy: actor, Status: "collecting"}
	b.Parts = a.newPartQueries(h.ID, "baseline", b.ID, "Référence "+p.Name, actor, baselineSQL(p))
	b.QueryID = b.Parts[0]
	s.Baselines[b.ID] = b
	s.Put("baselines", b.ID, b)
	return b, nil
}

func rowsToItems(rows []json.RawMessage) []BaselineItem {
	items := make([]BaselineItem, 0, len(rows))
	for _, raw := range rows {
		var r map[string]any
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		items = append(items, BaselineItem{Path: str(r["path"]), SHA256: strings.ToLower(str(r["sha256"])), Size: atoi64(r["size"]),
			Mode: str(r["mode"]), UID: str(r["uid"]), GID: str(r["gid"]), Mtime: atoi64(r["mtime"])})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
	return items
}

// onBaselineRows builds and signs the manifest. Caller holds s.mu.
func (a *App) onBaselineRows(q *DistQuery) {
	b := a.Store.Baselines[q.RefID]
	if b == nil {
		return
	}
	b.Parts = removeID(b.Parts, q.ID)
	if q.Status == "error" {
		b.PartErrors = append(b.PartErrors, pathOfSQL(q.SQL)+" : "+q.Error)
	} else {
		b.Items = append(b.Items, rowsToItems(q.Rows)...)
	}
	if len(b.Parts) > 0 {
		a.Store.Put("baselines", b.ID, b)
		return
	}
	if len(b.Items) == 0 && len(b.PartErrors) > 0 {
		b.Status, b.Error = "error", strings.Join(b.PartErrors, " ; ")
		a.Store.Put("baselines", b.ID, b)
		return
	}
	b.Items = dedupeItems(b.Items)
	a.signBaseline(b)
	if len(b.PartErrors) > 0 {
		b.Error = "collecte partielle : " + strings.Join(b.PartErrors, " ; ")
	}
	a.Store.Put("baselines", b.ID, b)
	a.scheduleBaselineContent(b)
	go a.Audit("system", "", "baseline.signed", b.Hostname, fmt.Sprintf("%s — %d fichiers — sha256 %s", b.ID, len(b.Items), b.ManifestSHA256[:16]))
	a.hub.Publish("baseline", b.summary())
}

func dedupeItems(in []BaselineItem) []BaselineItem {
	seen := map[string]bool{}
	out := make([]BaselineItem, 0, len(in))
	for _, it := range in {
		if !seen[it.Path] {
			seen[it.Path] = true
			out = append(out, it)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// signBaseline builds the canonical manifest (chained to its parent version)
// and signs it. Caller holds s.mu.
func (a *App) signBaseline(b *Baseline) {
	h := a.Store.Hosts[b.HostID]
	hid := ""
	if h != nil {
		hid = h.HostIdentifier
	}
	if b.Version == 0 {
		b.Version = 1
	}
	manifest := map[string]any{
		"format": "saf-baseline/2", "issuer": a.brand().Name, "baseline_id": b.ID, "name": b.Name, "version": b.Version,
		"parent_id": b.ParentID, "parent_manifest_sha256": b.ParentSHA256,
		"host":       map[string]string{"id": b.HostID, "hostname": b.Hostname, "host_identifier": hid},
		"profile_id": b.ProfileID, "created_at": b.CreatedAt.Format(time.RFC3339), "created_by": b.CreatedBy,
		"signed_at": time.Now().UTC().Format(time.RFC3339), "key_fingerprint": a.signFP, "file_count": len(b.Items),
		"collection_errors": b.PartErrors, "promotions": b.Promotions, "files": b.Items,
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	b.Manifest = raw
	b.ManifestSHA256 = sha256Hex(raw)
	b.Signature = base64.StdEncoding.EncodeToString(a.Sign(raw))
	b.KeyFingerprint = a.signFP
	b.Status = "signed"
}

// promote folds accepted changes into a new signed baseline version
// (Tripwire "promote", Netwrix closed-loop). Caller holds s.mu.
func (a *App) promote(old *Baseline, proms []Promotion, actor string) (*Baseline, error) {
	if old.Status != "signed" || old.Superseded {
		return nil, errors.New("seule la dernière version signée peut être promue")
	}
	if len(proms) == 0 {
		return nil, errors.New("aucun changement à promouvoir")
	}
	items := map[string]BaselineItem{}
	for _, it := range old.Items {
		items[it.Path] = it
	}
	promoted := map[string]bool{}
	for _, p := range proms {
		promoted[p.Path] = true
		if p.Item == nil {
			delete(items, p.Path)
			continue
		}
		it := *p.Item
		if prev, ok := items[it.Path]; ok {
			if it.GID == "" {
				it.GID = prev.GID
			}
			if it.Mode == "" {
				it.Mode = prev.Mode
			}
			if it.UID == "" {
				it.UID = prev.UID
			}
		}
		items[it.Path] = it
	}
	nb := &Baseline{ID: newID("bsl"), Name: old.Name, HostID: old.HostID, Hostname: old.Hostname, ProfileID: old.ProfileID,
		CreatedAt: time.Now().UTC(), CreatedBy: actor, Version: old.Version + 1, ParentID: old.ID, ParentSHA256: old.ManifestSHA256,
		Promotions: proms, LastCheckAt: old.LastCheckAt}
	for _, it := range items {
		nb.Items = append(nb.Items, it)
	}
	nb.Items = dedupeItems(nb.Items)
	for _, d := range old.Drift {
		if !promoted[d.Path] {
			nb.Drift = append(nb.Drift, d)
		}
	}
	a.signBaseline(nb)
	old.Superseded = true
	if old.Golden { // the golden reference follows its approved evolutions
		nb.Golden, nb.GoldenBy, nb.GoldenExclude, old.Golden = true, old.GoldenBy, old.GoldenExclude, false
	}
	a.Store.Baselines[nb.ID] = nb
	a.Store.Put("baselines", nb.ID, nb)
	a.Store.Put("baselines", old.ID, old)
	a.hub.Publish("baseline", nb.summary())
	return nb, nil
}

// currentBaseline returns the latest signed version covering a path. Caller holds s.mu.
func (a *App) currentBaseline(hostID, path string) *Baseline {
	var best *Baseline
	for _, b := range a.Store.Baselines {
		if b.HostID != hostID || b.Status != "signed" || b.Superseded {
			continue
		}
		covers := false
		if p := a.Store.Profiles[b.ProfileID]; p != nil {
			for _, ps := range p.Paths {
				if pathMatchesSpec(ps.Path, path) {
					covers = true
					break
				}
			}
		}
		if !covers {
			for _, it := range b.Items {
				if it.Path == path {
					covers = true
					break
				}
			}
		}
		if covers && (best == nil || b.CreatedAt.After(best.CreatedAt)) {
			best = b
		}
	}
	return best
}

// queueAutoPromotion records an approved change for the next baseline version. Caller holds s.mu.
func (a *App) queueAutoPromotion(e *Event) {
	if !a.Settings().AutoPromote || !e.Authorized || (e.SHA256 == "" && e.Action != "deleted") || e.Source == "web" || e.Source == "csp" {
		return
	}
	b := a.currentBaseline(e.HostID, e.Path)
	if b == nil {
		return
	}
	p := Promotion{Path: e.Path, Justification: "Changement approuvé " + e.ChangeRef, Ticket: e.ChangeRef, By: "auto-promotion", At: time.Now().UTC()}
	if e.Action != "deleted" {
		p.Item = &BaselineItem{Path: e.Path, SHA256: strings.ToLower(e.SHA256), Size: e.Size, Mode: e.Mode, UID: e.UID, Mtime: e.TS.Unix()}
	}
	for i, x := range b.PendingPromote {
		if x.Path == p.Path {
			b.PendingPromote[i] = p
			a.Store.Put("baselines", b.ID, b)
			return
		}
	}
	b.PendingPromote = append(b.PendingPromote, p)
	a.Store.Put("baselines", b.ID, b)
}

// flushAutoPromotions creates the new signed versions for queued promotions.
func (a *App) flushAutoPromotions() {
	s := a.Store
	s.mu.Lock()
	var done []string
	for _, b := range s.Baselines {
		if len(b.PendingPromote) == 0 || b.Superseded || b.Status != "signed" {
			continue
		}
		proms := b.PendingPromote
		b.PendingPromote = nil
		if nb, err := a.promote(b, proms, "auto-promotion"); err == nil {
			done = append(done, fmt.Sprintf("%s v%d (%d changement(s))", nb.Hostname, nb.Version, len(proms)))
		}
	}
	s.mu.Unlock()
	for _, d := range done {
		a.Audit("system", "", "baseline.autopromote", d, "changements approuvés intégrés à la référence signée")
	}
}

func (b *Baseline) summary() map[string]any {
	return map[string]any{"id": b.ID, "name": b.Name, "host_id": b.HostID, "hostname": b.Hostname, "profile_id": b.ProfileID,
		"created_at": b.CreatedAt, "created_by": b.CreatedBy, "status": b.Status, "file_count": len(b.Items),
		"manifest_sha256": b.ManifestSHA256, "key_fingerprint": b.KeyFingerprint, "last_check_at": b.LastCheckAt,
		"drift_count": len(b.Drift), "error": b.Error, "version": b.Version, "parent_id": b.ParentID, "superseded": b.Superseded,
		"promotions": len(b.Promotions), "pending_promote": len(b.PendingPromote), "golden": b.Golden, "auto": b.Auto}
}

func (a *App) VerifyBaseline(b *Baseline) (bool, string) {
	if b.Status != "signed" || len(b.Manifest) == 0 {
		return false, "référence non signée"
	}
	if sha256Hex(b.Manifest) != b.ManifestSHA256 {
		return false, "empreinte du manifeste différente"
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil {
		return false, "signature illisible"
	}
	if !ed25519.Verify(a.signKey.Public().(ed25519.PublicKey), b.Manifest, sig) {
		return false, "signature invalide"
	}
	return true, "signature Ed25519 valide (clé " + a.signFP + ")"
}

// CheckDrift schedules a comparison of the live state with the reference.
func (a *App) CheckDrift(baselineID, actor string) error {
	s := a.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	return a.checkDriftLocked(baselineID, actor)
}

func (a *App) checkDriftLocked(baselineID, actor string) error {
	s := a.Store
	b := s.Baselines[baselineID]
	if b == nil || b.Status != "signed" {
		return errors.New("référence introuvable ou non signée")
	}
	p := s.Profiles[b.ProfileID]
	if p == nil {
		return errors.New("profil supprimé")
	}
	if len(b.DriftParts) > 0 {
		return nil // a check is already running
	}
	b.DriftParts = a.newPartQueries(b.HostID, "drift", b.ID, "Contrôle de dérive "+b.Name, actor, baselineSQL(p))
	b.DriftRows = nil
	b.LastCheckQuery = b.DriftParts[0]
	s.Put("baselines", b.ID, b)
	return nil
}

// onDriftRows compares and raises events for each drift. Caller holds s.mu.
func (a *App) onDriftRows(q *DistQuery) {
	b := a.Store.Baselines[q.RefID]
	h := a.Store.Hosts[q.HostID]
	if b == nil || h == nil {
		return
	}
	b.DriftParts = removeID(b.DriftParts, q.ID)
	if q.Status != "error" {
		b.DriftRows = append(b.DriftRows, rowsToItems(q.Rows)...)
	} else {
		// A failed part must not be reported as deleted files: abort this check.
		b.DriftRows = append(b.DriftRows, BaselineItem{Path: "\x00error"})
	}
	if len(b.DriftParts) > 0 {
		a.Store.Put("baselines", b.ID, b)
		return
	}
	cur := dedupeItems(b.DriftRows)
	b.DriftRows = nil
	for _, it := range cur {
		if it.Path == "\x00error" {
			b.LastCheckAt = time.Now().UTC()
			a.Store.Put("baselines", b.ID, b)
			return
		}
	}
	ref := map[string]BaselineItem{}
	for _, it := range b.Items {
		ref[it.Path] = it
	}
	var drift []DriftItem
	var evs []*Event
	now := time.Now().UTC()
	seen := map[string]bool{}
	for _, it := range cur {
		seen[it.Path] = true
		old, ok := ref[it.Path]
		switch {
		case !ok:
			cur := it
			drift = append(drift, DriftItem{Path: it.Path, Kind: "added", After: it.SHA256, Current: &cur})
			evs = append(evs, &Event{Source: "baseline", Path: it.Path, Action: "created", SHA256: it.SHA256, Size: it.Size, Mode: it.Mode, UID: it.UID, TS: now,
				RawAction: "dérive : fichier absent de la référence " + b.ID})
		case old.SHA256 != it.SHA256:
			cur := it
			drift = append(drift, DriftItem{Path: it.Path, Kind: "modified", Before: old.SHA256, After: it.SHA256, Current: &cur})
			evs = append(evs, &Event{Source: "baseline", Path: it.Path, Action: "modified", SHA256: it.SHA256, PrevSHA256: old.SHA256, Size: it.Size, Mode: it.Mode, UID: it.UID, TS: now,
				RawAction: "dérive : empreinte différente de la référence " + b.ID})
		case old.Mode != it.Mode || old.UID != it.UID || old.GID != it.GID:
			cur := it
			drift = append(drift, DriftItem{Path: it.Path, Kind: "metadata", Before: old.Mode + " " + old.UID + ":" + old.GID, After: it.Mode + " " + it.UID + ":" + it.GID, Current: &cur})
			evs = append(evs, &Event{Source: "baseline", Path: it.Path, Action: "attributes", SHA256: it.SHA256, Mode: it.Mode, UID: it.UID, TS: now,
				RawAction: "dérive : droits/propriétaire différents de la référence " + b.ID})
		}
	}
	for _, it := range b.Items {
		if !seen[it.Path] {
			drift = append(drift, DriftItem{Path: it.Path, Kind: "removed", Before: it.SHA256})
			evs = append(evs, &Event{Source: "baseline", Path: it.Path, Action: "deleted", PrevSHA256: it.SHA256, TS: now,
				RawAction: "dérive : fichier de la référence " + b.ID + " absent"})
		}
	}
	// Only report drift that is new since the previous check.
	prev := map[string]bool{}
	for _, d := range b.Drift {
		prev[d.Path+"|"+d.Kind+"|"+d.After] = true
	}
	var fresh []*Event
	for i, d := range drift {
		if !prev[d.Path+"|"+d.Kind+"|"+d.After] {
			fresh = append(fresh, evs[i])
		}
	}
	b.Drift, b.LastCheckAt = drift, now
	a.Store.Put("baselines", b.ID, b)
	a.hub.Publish("baseline", b.summary())
	if len(fresh) > 0 {
		go a.processEvents(h, fresh)
	}
}

func (a *App) scheduleDriftChecks() {
	s := a.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	latest := map[string]*Baseline{}
	for _, b := range s.Baselines {
		if b.Status != "signed" || b.Superseded {
			continue
		}
		k := b.HostID + "|" + b.ProfileID
		if cur := latest[k]; cur == nil || b.CreatedAt.After(cur.CreatedAt) {
			latest[k] = b
		}
	}
	for _, b := range latest {
		if time.Since(b.LastCheckAt) > 24*time.Hour {
			a.checkDriftLocked(b.ID, "planificateur")
		}
	}
}

// ExportBaseline returns an auditor bundle (zip) verifiable with OpenSSL.
func (a *App) ExportBaseline(b *Baseline) ([]byte, error) {
	sig, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, data []byte) {
		w, _ := zw.Create(name)
		w.Write(data)
	}
	add("manifest.json", b.Manifest)
	add("manifest.sig", sig)
	add("manifest.sig.hex", []byte(hex.EncodeToString(sig)+"\n"))
	add("public_key.pem", a.PublicKeyPEM())
	add("VERIFIER.txt", []byte(fmt.Sprintf(`Référence d'intégrité signée — %s
=====================================================

Référence : %s
Hôte      : %s
Fichiers  : %d
SHA-256 du manifeste : %s
Empreinte de la clé de signature : %s

Vérification indépendante (OpenSSL 3.x) :

  openssl pkeyutl -verify -pubin -inkey public_key.pem -rawin \
      -in manifest.json -sigfile manifest.sig

Résultat attendu : "Signature Verified Successfully".

Contrôle de l'empreinte :

  sha256sum manifest.json
`, a.brand().Name, b.ID, b.Hostname, len(b.Items), b.ManifestSHA256, a.signFP)))
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
