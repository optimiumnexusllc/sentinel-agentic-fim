// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — server side of the advanced integrity controls:
// risk of each finding reported by the agents, directory inventories
// (allow-lists of the expected content of sensitive directories).

package saf

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type findingRule struct {
	Risk    int
	MinSev  string
	Mitre   []string
	Label   string
	NoWaive bool // never hidden by an approved change
}

// findingRules: risk added, minimum severity, MITRE ATT&CK techniques.
var findingRules = map[string]findingRule{
	"setuid":              {30, "critical", []string{"T1548.001"}, "Programme SUID", false},
	"setgid":              {20, "high", []string{"T1548.001"}, "Programme SGID", false},
	"world_writable":      {20, "high", []string{"T1222"}, "Modifiable par tous", false},
	"exec_dropped":        {20, "high", []string{"T1105"}, "Exécutable déposé", false},
	"acl_changed":         {10, "", []string{"T1222"}, "ACL modifiée", false},
	"owner_changed":       {15, "", []string{"T1222"}, "Propriétaire changé", false},
	"ads_added":           {10, "medium", []string{"T1564.004"}, "Flux de données alternatif", false},
	"ads_executable":      {40, "critical", []string{"T1564.004"}, "Exécutable caché dans un flux", true},
	"caps_added":          {25, "high", []string{"T1548"}, "Capacités du noyau", false},
	"label_changed":       {20, "high", []string{"T1562.001"}, "Étiquette SELinux changée", false},
	"xattr_changed":       {5, "", nil, "Attributs étendus", false},
	"immutable_removed":   {20, "high", []string{"T1222.002"}, "Attribut immuable retiré", false},
	"immutable_added":     {10, "medium", []string{"T1222.002"}, "Attribut immuable posé", false},
	"immutable_deleted":   {20, "high", []string{"T1070.004"}, "Fichier immuable supprimé", false},
	"append_only_changed": {10, "medium", []string{"T1222.002"}, "Attribut ajout seul", false},
	"symlink_retarget":    {25, "high", []string{"T1574"}, "Lien redirigé", false},
	"symlink_replaced":    {35, "critical", []string{"T1574"}, "Fichier remplacé par un lien", false},
	"symlink_created":     {5, "", nil, "Lien créé", false},
	"hardlink_added":      {25, "high", []string{"T1003.008"}, "Lien physique ajouté", false},
	"timestomp":           {25, "high", []string{"T1070.006"}, "Horodatage falsifié", true},
	"entropy_jump":        {25, "high", []string{"T1486"}, "Contenu chiffré", false},
	"ransom_extension":    {25, "high", []string{"T1486"}, "Extension de rançongiciel", false},
	"ransom_note":         {30, "high", []string{"T1486"}, "Note de rançon", true},
	"ransomware":          {100, "critical", []string{"T1486", "T1490"}, "Rançongiciel", true},
	"decoy_touched":       {60, "critical", []string{"T1486", "T1083"}, "Fichier leurre touché", true},
	"package_mismatch":    {30, "high", []string{"T1554"}, "Diffère du paquet", false},
	"config_modified":     {0, "", nil, "Configuration modifiée localement", false},
	"unowned_binary":      {10, "medium", []string{"T1105"}, "Exécutable hors paquet", false},
	"unsigned_binary":     {20, "high", []string{"T1036"}, "Exécutable non signé", false},
	"signature_invalid":   {45, "critical", []string{"T1553.002", "T1554"}, "Signature invalide", true},
	"signature_untrusted": {25, "high", []string{"T1553.002"}, "Signataire non approuvé", false},
	"lock_removed":        {35, "critical", []string{"T1222", "T1562"}, "Verrou retiré", true},
	"lock_bypassed":       {40, "critical", []string{"T1565.001"}, "Verrou contourné", true},
	"restored":            {0, "", nil, "Restauré", false},
	"restore_failed":      {20, "critical", nil, "Restauration impossible", true},
	"write_blocked":       {20, "high", []string{"T1565.001"}, "Écriture bloquée", true},
}

// findingsRisk scores the findings of an event (caller holds the store lock).
// It returns true when the event must not be waived by an approved change.
func findingsRisk(e *Event, risk *int, minSev *string, reasons *[]string) bool {
	noWaive := false
	seen := map[string]bool{}
	for _, f := range e.Findings {
		r, ok := findingRules[f.Code]
		if !ok || seen[f.Code] {
			continue
		}
		seen[f.Code] = true
		sev := r.MinSev
		pts := r.Risk
		if f.Severity == "low" || f.Severity == "info" {
			// the agent established it as legitimate (package, Microsoft signature)
			pts, sev = pts/4, ""
		} else if sevRank(f.Severity) > sevRank(sev) && r.Risk > 0 {
			sev = f.Severity
		}
		*risk += pts
		if sevRank(sev) > sevRank(*minSev) {
			*minSev = sev
		}
		e.Mitre = append(e.Mitre, r.Mitre...)
		if pts > 0 || f.Code == "restored" || f.Code == "config_modified" {
			*reasons = append(*reasons, r.Label+" : "+f.Detail)
		}
		noWaive = noWaive || (r.NoWaive && f.Severity != "low" && f.Severity != "info")
	}
	if e.Package != nil && e.Package.Status == "ok" && (e.Action == "modified" || e.Action == "created" || e.Action == "moved") {
		// content identical to what the distribution ships: an update, not a tampering
		*risk -= 35
		*reasons = append(*reasons, "Identique au fichier livré par le paquet "+e.Package.Package+" (mise à jour du système probable, -35)")
	}
	if e.Signature != nil && e.Signature.Status == "valid" {
		if strings.Contains(strings.ToLower(e.Signature.Signer), "microsoft") {
			*risk -= 25
			*reasons = append(*reasons, "Signé par "+e.Signature.Signer+" (-25)")
		} else {
			*reasons = append(*reasons, "Signature Authenticode valide"+nzPrefix(" — ", e.Signature.Signer))
		}
	}
	return noWaive
}

func nzPrefix(p, v string) string {
	if v == "" {
		return ""
	}
	return p + v
}

// ---------------------------------------------------------------- inventories

func invNorm(p string, windows bool) string {
	p = strings.TrimRight(p, `/\`)
	if windows {
		return strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	}
	return p
}

func invBase(p string, windows bool) (dir, name string) {
	if windows {
		p = strings.ReplaceAll(p, "/", `\`)
		i := strings.LastIndex(p, `\`)
		if i < 0 {
			return "", p
		}
		return p[:i], p[i+1:]
	}
	return path.Dir(p), path.Base(p)
}

func invAllowed(inv DirInventory, name string, windows bool) bool {
	n := name
	if windows {
		n = strings.ToLower(n)
	}
	for _, list := range [][]string{inv.Allowed, inv.Required} {
		for _, pat := range list {
			if windows {
				pat = strings.ToLower(pat)
			}
			if ok, _ := filepath.Match(pat, n); ok || pat == n {
				return true
			}
		}
	}
	return false
}

func invRequired(inv DirInventory, name string, windows bool) bool {
	for _, r := range inv.Required {
		if r == name || (windows && strings.EqualFold(r, name)) {
			return true
		}
	}
	return false
}

// inventoryRisk checks an event against the directory inventories of the
// profiles (caller holds the store lock).
func inventoryRisk(h *Host, e *Event, profiles []*Profile, risk *int, minSev *string, reasons *[]string) {
	win := h.Platform == "windows"
	for _, p := range profiles {
		for _, inv := range p.Inventories {
			dir := invNorm(inv.Dir, win)
			d, name := invBase(e.Path, win)
			inDir := invNorm(d, win) == dir
			switch {
			case inDir && (e.Action == "created" || e.Action == "moved" || e.Action == "unexpected") && !invAllowed(inv, name, win):
				*risk += 25
				if sevRank("high") > sevRank(*minSev) {
					*minSev = "high"
				}
				e.Mitre = append(e.Mitre, "T1543", "T1053")
				allowed := strings.Join(append(append([]string{}, inv.Required...), inv.Allowed...), ", ")
				*reasons = append(*reasons, fmt.Sprintf("Fichier inattendu dans %s (contenu autorisé : %s)", inv.Dir, nz(allowed, "aucun fichier")))
			case inDir && (e.Action == "deleted" || e.Action == "missing") && invRequired(inv, name, win):
				*risk += 30
				if sevRank("high") > sevRank(*minSev) {
					*minSev = "high"
				}
				e.Mitre = append(e.Mitre, "T1070.004", "T1562")
				*reasons = append(*reasons, fmt.Sprintf("Fichier requis absent de %s : %s", inv.Dir, name))
			}
			if e.Action == "moved" && e.OldPath != "" {
				od, oname := invBase(e.OldPath, win)
				if invNorm(od, win) == dir && invRequired(inv, oname, win) {
					*risk += 30
					*reasons = append(*reasons, fmt.Sprintf("Fichier requis déplacé hors de %s : %s", inv.Dir, oname))
				}
			}
		}
	}
}

// inventorySQL lists the content of a directory (osquery and native agent).
func inventorySQL(dir string, windows bool) string {
	d := strings.TrimRight(dir, `/\`)
	sep := "/"
	if windows {
		sep = `\`
	}
	return fmt.Sprintf("SELECT path, type FROM file WHERE path LIKE '%s%s%%'", strings.ReplaceAll(d, "'", "''"), sep)
}

// CheckInventories queries the content of every inventoried directory of a
// host; the answers are compared in onInventoryRows.
func (a *App) CheckInventories(hostID, actor string) (int, error) {
	s := a.Store
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.Hosts[hostID]
	if h == nil {
		return 0, fmt.Errorf("hôte introuvable")
	}
	n := 0
	for _, p := range a.profilesFor(h) {
		for i, inv := range p.Inventories {
			ref := fmt.Sprintf("%s#%d", p.ID, i)
			a.newPartQueries(h.ID, "inventory", ref, "Inventaire "+inv.Dir, actor, []string{inventorySQL(inv.Dir, h.Platform == "windows")})
			n++
		}
	}
	if n > 0 {
		h.InventoryCheckedAt = time.Now().UTC()
		s.Put("hosts", h.ID, h)
	}
	return n, nil
}

// onInventoryRows compares a directory listing with its inventory. Caller
// holds s.mu; the resulting events are processed after the lock is released.
func (a *App) onInventoryRows(q *DistQuery) {
	if q.Status == "error" {
		return
	}
	s := a.Store
	h := s.Hosts[q.HostID]
	pid, idx, _ := strings.Cut(q.RefID, "#")
	p := s.Profiles[pid]
	if h == nil || p == nil {
		return
	}
	i, err := strconv.Atoi(idx)
	if err != nil {
		return
	}
	if i < 0 || i >= len(p.Inventories) {
		return
	}
	inv := p.Inventories[i]
	win := h.Platform == "windows"
	present := map[string]bool{}
	var evs []*Event
	now := time.Now().UTC()
	for _, raw := range q.Rows {
		var r map[string]any
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		fp := str(r["path"])
		d, name := invBase(fp, win)
		if invNorm(d, win) != invNorm(inv.Dir, win) || str(r["type"]) == "directory" || name == "" {
			continue
		}
		key := name
		if win {
			key = strings.ToLower(name)
		}
		present[key] = true
		if !invAllowed(inv, name, win) {
			evs = append(evs, &Event{Source: "inventory", Path: fp, Action: "unexpected", RawAction: "contrôle d'inventaire du répertoire", TS: now})
		}
	}
	for _, req := range inv.Required {
		key := req
		if win {
			key = strings.ToLower(req)
		}
		if !present[key] {
			sep := "/"
			if win {
				sep = `\`
			}
			evs = append(evs, &Event{Source: "inventory", Path: strings.TrimRight(inv.Dir, `/\`) + sep + req, Action: "missing", RawAction: "contrôle d'inventaire du répertoire", TS: now})
		}
	}
	if len(evs) > 0 {
		go a.processEvents(h, evs)
	}
}

// inventoriesWeakened: an inventory removed, or more names allowed / fewer required.
func inventoriesWeakened(old, nw []DirInventory) bool {
	by := map[string]DirInventory{}
	for _, i := range nw {
		by[strings.ToLower(i.Dir)] = i
	}
	for _, o := range old {
		n, ok := by[strings.ToLower(o.Dir)]
		if !ok || len(missingFrom(o.Required, n.Required)) > 0 || len(missingFrom(n.Allowed, o.Allowed)) > 0 {
			return true
		}
	}
	return false
}
