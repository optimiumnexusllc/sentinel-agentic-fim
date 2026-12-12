// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — advanced integrity analysis of each change:
// what changed beyond the content (permissions, owner, ACL, alternate data
// streams, extended attributes, SELinux label, capabilities, immutable flag,
// links, timestamps) and what it means (findings).

package agent

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Meta is the readable form of the advanced metadata sent with an event.
type Meta struct {
	Mode    string  `json:"mode,omitempty"`
	UID     string  `json:"uid,omitempty"`
	GID     string  `json:"gid,omitempty"`
	Owner   string  `json:"owner,omitempty"`
	ACL     string  `json:"acl,omitempty"`
	Streams string  `json:"streams,omitempty"`
	Flags   string  `json:"flags,omitempty"`
	Xattrs  string  `json:"xattrs,omitempty"`
	Label   string  `json:"label,omitempty"`
	Caps    string  `json:"caps,omitempty"`
	Link    string  `json:"link,omitempty"`
	Nlink   uint32  `json:"nlink,omitempty"`
	Mtime   int64   `json:"mtime_ns,omitempty"`
	Ctime   int64   `json:"ctime_ns,omitempty"`
	Btime   int64   `json:"btime_ns,omitempty"`
	Entropy float64 `json:"entropy,omitempty"`
	Magic   string  `json:"magic,omitempty"`
}

func metaOf(f FileState) *Meta {
	return &Meta{Mode: f.Mode, UID: f.UID, GID: f.GID, Owner: f.Owner, ACL: f.ACL, Streams: f.Streams, Flags: f.Flags,
		Xattrs: f.Xattrs, Label: f.Label, Caps: f.Caps, Link: f.Link, Nlink: f.Nlink, Mtime: f.MtimeNs, Ctime: f.CtimeNs,
		Btime: f.BtimeNs, Entropy: float64(f.Ent) / 100, Magic: f.Magic}
}

// Finding is a security conclusion drawn by the agent on one change.
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // info | low | medium | high | critical
	Detail   string `json:"detail"`
}

// diffState lists what changed between two states of a file.
func diffState(prev, cur FileState) []string {
	var c []string
	add := func(cond bool, name string) {
		if cond {
			c = append(c, name)
		}
	}
	add((prev.Link == "") != (cur.Link == ""), "type")
	add(prev.SHA256 != cur.SHA256 || prev.Size != cur.Size, "content")
	add(prev.Mode != cur.Mode, "mode")
	add(prev.UID != cur.UID || prev.GID != cur.GID || prev.Owner != cur.Owner, "owner")
	add(prev.ACL != cur.ACL, "acl")
	add(prev.Streams != cur.Streams, "streams")
	add(prev.Flags != cur.Flags, "flags")
	add(prev.Xattrs != cur.Xattrs, "xattrs")
	add(prev.Label != cur.Label, "label")
	add(prev.Caps != cur.Caps, "caps")
	add(prev.Link != cur.Link && prev.Link != "" && cur.Link != "", "link")
	add(prev.Nlink != cur.Nlink && prev.Nlink != 0, "nlink")
	add(cur.MtimeNs < prev.MtimeNs, "mtime_back")
	return c
}

// metaChanged tells whether a change list holds more than timestamps.
func metaChanged(changes []string) bool {
	for _, c := range changes {
		if c != "content" && c != "mtime_back" {
			return true
		}
	}
	return false
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func modeBits(m string) uint32 {
	v, err := strconv.ParseUint(m, 8, 32)
	if err != nil {
		return 0
	}
	return uint32(v)
}

var (
	ransomExt  = regexp.MustCompile(`(?i)\.(locked|locky|encrypted|enc|crypt|crypted|crypto|cry|cerber\d?|zepto|odin|thor|aesir|wncry|wnry|wcry|wncryt|ryk|ryuk|conti|lockbit|lockbit3|basta|blackcat|alphv|hive|clop|cl0p|akira|royal|rhysida|phobos|dharma|makop|stop|djvu|medusa|play|8base|babuk|avaddon|revil|sodinokibi|darkside|netwalker|maze|egregor|ragnar|nefilim|mallox|noname|kraken|pay2key|globeimposter|[a-z0-9]{2,8}_?ransom)$`)
	ransomNote = regexp.MustCompile(`(?i)^[^/\\]*(read_?me|how[_-]?to|restore|recover|decrypt|unlock|instructions?|!!!)[^/\\]*(files|data|decrypt|restore|recover|instructions?|unlock)[^/\\]*\.(txt|html?|hta|rtf|url)$|^(!+readme!*|readme[-_]?(warning|now|first|to_decrypt)|restore-my-files|decrypt-files|how_to_decrypt|recovery_note|ransom_?note)[^/\\]*$`)
	adsBenign  = map[string]bool{"zone.identifier": true, "smartscreen": true, "com.dropbox.attributes": true, "com.dropbox.attrs": true, "encryptable": true, "favicon": true, "afp_afpinfo": true, "afp_resource": true}
)

// assessChange draws the security findings of one change. prev is the known
// state (zero when known is false), cur the current one (zero when deleted).
func (a *Agent) assessChange(p string, prev FileState, known bool, cur FileState, exists bool, changes []string, action string) []Finding {
	var out []Finding
	add := func(code, sev, f string, args ...any) {
		out = append(out, Finding{Code: code, Severity: sev, Detail: fmt.Sprintf(f, args...)})
	}
	if !exists {
		if known && prev.Flags != "" && strings.Contains(prev.Flags, "i") {
			add("immutable_deleted", "high", "fichier protégé par l'attribut immuable supprimé")
		}
		return out
	}
	newFile := !known
	contentChanged := newFile || has(changes, "content")

	// --- dangerous permissions (Linux mode)
	if cur.Link == "" && cur.Mode != "" && !strings.HasPrefix(cur.Mode, "attr:") {
		m, pm := modeBits(cur.Mode), modeBits(prev.Mode)
		if m&0o4000 != 0 && (newFile || pm&0o4000 == 0 || contentChanged) {
			add("setuid", "critical", "programme SUID (s'exécute avec les droits de son propriétaire, uid %s) %s", cur.UID, map[bool]string{true: "déposé", false: "créé ou modifié"}[newFile])
		}
		if m&0o2000 != 0 && (newFile || pm&0o2000 == 0 || contentChanged) {
			add("setgid", "high", "programme SGID (gid %s) %s", cur.GID, map[bool]string{true: "déposé", false: "créé ou modifié"}[newFile])
		}
		if m&0o002 != 0 && (newFile || pm&0o002 == 0) {
			add("world_writable", "high", "fichier modifiable par tous les comptes (droits %s)", cur.Mode)
		}
	}
	// --- Windows ACL: write granted to broad groups
	if cur.ACL != "" && strings.HasPrefix(cur.ACL, "D:") {
		if w := broadWriters(cur.ACL); len(w) > 0 && (newFile || !sameSet(w, broadWriters(prev.ACL))) {
			add("world_writable", "high", "écriture accordée à %s", strings.Join(w, ", "))
		}
		if known && prev.ACL != "" && prev.ACL != cur.ACL {
			add("acl_changed", "medium", "liste de contrôle d'accès modifiée")
		}
		if known && prev.Owner != "" && prev.Owner != cur.Owner {
			add("owner_changed", "high", "propriétaire changé : %s → %s", sidName(prev.Owner), sidName(cur.Owner))
		}
	} else if known && has(changes, "acl") {
		add("acl_changed", "medium", "ACL POSIX modifiée : %s → %s", nz(prev.ACL, "aucune"), nz(cur.ACL, "aucune"))
	}
	if known && has(changes, "owner") && cur.Owner == "" {
		add("owner_changed", "medium", "propriétaire changé : uid %s:%s → %s:%s", prev.UID, prev.GID, cur.UID, cur.GID)
	}

	// --- executables dropped in a monitored (sensitive) place
	if cur.Magic != "" && (newFile || action == "moved" || (contentChanged && prev.Magic == "")) {
		add("exec_dropped", "high", "%s déposé dans un emplacement surveillé", map[string]string{"elf": "exécutable ELF", "pe": "exécutable Windows (PE)", "macho": "exécutable Mach-O", "script": "script exécutable"}[cur.Magic])
	}

	// --- alternate data streams
	if cur.Streams != "" {
		before := streamSet(prev.Streams)
		for _, s := range strings.Split(cur.Streams, ";") {
			f := strings.Split(s, ":")
			name := f[0]
			if before[name] || adsBenign[strings.ToLower(name)] {
				continue
			}
			if len(f) > 2 && f[2] == "mz" {
				add("ads_executable", "critical", "exécutable caché dans le flux de données alternatif « %s »", name)
			} else {
				add("ads_added", "medium", "flux de données alternatif « %s » ajouté (%s octets)", name, f[1])
			}
		}
	}

	// --- Linux extended attributes, label, capabilities, inode flags
	if known {
		if has(changes, "caps") && cur.Caps != "" {
			sev := "high"
			if regexp.MustCompile(`cap_(sys_admin|setuid|setgid|dac_override|dac_read_search|sys_ptrace|sys_module|chown|fowner|net_admin|bpf|sys_rawio)`).MatchString(cur.Caps) {
				sev = "critical"
			}
			add("caps_added", sev, "capacités du noyau accordées au fichier : %s", cur.Caps)
		}
		if has(changes, "label") {
			add("label_changed", "high", "étiquette de sécurité SELinux changée : %s → %s", nz(prev.Label, "aucune"), nz(cur.Label, "aucune"))
		}
		if has(changes, "xattrs") {
			add("xattr_changed", "low", "attributs étendus modifiés")
		}
		pi, ci := strings.Contains(prev.Flags, "i"), strings.Contains(cur.Flags, "i")
		switch {
		case pi && !ci:
			add("immutable_removed", "high", "attribut immuable retiré (chattr -i)")
		case !pi && ci && !a.locks.isLocked(p):
			add("immutable_added", "medium", "attribut immuable posé (chattr +i) : le fichier ne peut plus être corrigé")
		}
		if strings.Contains(prev.Flags, "a") != strings.Contains(cur.Flags, "a") {
			add("append_only_changed", "medium", "attribut « ajout seul » %s", map[bool]string{true: "posé", false: "retiré"}[strings.Contains(cur.Flags, "a")])
		}
	} else if cur.Caps != "" {
		add("caps_added", "high", "fichier déposé avec des capacités du noyau : %s", cur.Caps)
	}

	// --- links
	if known && prev.Link != "" && cur.Link != "" && prev.Link != cur.Link {
		add("symlink_retarget", "high", "lien symbolique redirigé : %s → %s", prev.Link, cur.Link)
	}
	if known && prev.Link == "" && cur.Link != "" {
		add("symlink_replaced", "critical", "fichier remplacé par un lien symbolique vers %s", cur.Link)
	}
	if !known && cur.Link != "" {
		add("symlink_created", "medium", "lien symbolique créé vers %s", cur.Link)
	}
	if known && cur.Link == "" && cur.Nlink > prev.Nlink && cur.Nlink > 1 && prev.Nlink != 0 {
		add("hardlink_added", "high", "lien physique supplémentaire créé (%d → %d noms pour le même contenu)", prev.Nlink, cur.Nlink)
	}

	// --- timestamps
	if known && cur.MtimeNs < prev.MtimeNs {
		sev := "high"
		if !contentChanged {
			sev = "medium"
		}
		add("timestomp", sev, "date de modification reculée : %s → %s", tsFmt(prev.MtimeNs), tsFmt(cur.MtimeNs))
	} else if known && contentChanged && cur.MtimeNs == prev.MtimeNs && cur.Link == "" {
		add("timestomp", "high", "contenu changé sans changement de date de modification (date remise à l'identique)")
	}
	if cur.BtimeNs > 0 && cur.MtimeNs > 0 && cur.CtimeNs > 0 && contentChanged && cur.MtimeNs < cur.BtimeNs-int64(24*time.Hour) && cur.CtimeNs-cur.MtimeNs > int64(24*time.Hour) {
		add("timestomp", "medium", "date de modification antérieure de plus d'un jour à la création du fichier")
	}

	// --- ransomware signals
	if contentChanged && known && prev.Ent > 0 && prev.Ent < 600 && cur.Ent >= 760 && cur.Size >= 512 {
		add("entropy_jump", "high", "contenu devenu aléatoire (entropie %.2f → %.2f bits/octet) : chiffrement probable", float64(prev.Ent)/100, float64(cur.Ent)/100)
	}
	if ransomExt.MatchString(p) {
		add("ransom_extension", "high", "extension typique d'un rançongiciel (%s)", filepath.Ext(p))
	}
	if newFile && ransomNote.MatchString(filepath.Base(p)) {
		add("ransom_note", "high", "note de rançon probable : %s", filepath.Base(p))
	}
	return out
}

// broadWriters lists the broad groups an SDDL DACL lets write.
func broadWriters(sddl string) []string {
	if sddl == "" {
		return nil
	}
	names := map[string]string{"WD": "Tout le monde", "BU": "Utilisateurs", "AU": "Utilisateurs authentifiés", "AN": "Anonyme", "DU": "Utilisateurs du domaine", "IU": "Utilisateurs interactifs", "S-1-1-0": "Tout le monde", "S-1-5-11": "Utilisateurs authentifiés", "S-1-5-32-545": "Utilisateurs"}
	set := map[string]bool{}
	for _, ace := range aceRe.FindAllStringSubmatch(sddl, -1) {
		if ace[1] != "A" || strings.Contains(ace[2], "IO") { // inherit-only entries do not apply to the object
			continue
		}
		if n, ok := names[ace[4]]; ok && writeRights(ace[3]) {
			set[n] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

var aceRe = regexp.MustCompile(`\(([A-Z]+);([A-Z]*);([^;]*);[^;]*;[^;]*;([^;)]+)(?:;[^)]*)?\)`)

func writeRights(r string) bool {
	if strings.HasPrefix(r, "0x") || strings.HasPrefix(r, "0X") {
		v, _ := strconv.ParseUint(r[2:], 16, 32)
		return v&(0x2|0x4|0x10000|0x40000|0x80000|0x10000000|0x40000000) != 0
	}
	for i := 0; i+1 < len(r); i += 2 {
		switch r[i : i+2] {
		case "GA", "GW", "FA", "FW", "WD", "WO", "SD", "DC", "LC":
			return true
		}
	}
	return false
}

func sameSet(a, b []string) bool { return strings.Join(a, ",") == strings.Join(b, ",") }

func streamSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, x := range strings.Split(s, ";") {
		if x != "" {
			m[strings.SplitN(x, ":", 2)[0]] = true
		}
	}
	return m
}

func sidName(s string) string {
	switch s {
	case "SY", "S-1-5-18":
		return "SYSTEM"
	case "BA", "S-1-5-32-544":
		return "Administrateurs"
	case "TI":
		return "TrustedInstaller"
	case "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464":
		return "TrustedInstaller"
	}
	return s
}

func tsFmt(ns int64) string {
	if ns == 0 {
		return "—"
	}
	return time.Unix(0, ns).UTC().Format("2006-01-02 15:04:05Z")
}

func nz(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// worst returns the highest severity of a set of findings.
func worst(fs []Finding) string {
	rank := map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	best := ""
	for _, f := range fs {
		if best == "" || rank[f.Severity] > rank[best] {
			best = f.Severity
		}
	}
	return best
}

// insertACE puts an entry first in a DACL or SACL in SDDL form ("D:PAI(…)…").
func insertACE(sddl, prefix, ace string) string {
	if !strings.HasPrefix(sddl, prefix) {
		return prefix + ace
	}
	rest := sddl[len(prefix):]
	i := strings.IndexByte(rest, '(')
	if i < 0 {
		return sddl + ace
	}
	return prefix + rest[:i] + ace + rest[i:]
}

var sddlRights = map[string]uint64{"GA": 0x10000000, "GR": 0x80000000, "GW": 0x40000000, "GX": 0x20000000, "RC": 0x20000, "SD": 0x10000,
	"WD": 0x40000, "WO": 0x80000, "RP": 0x10, "WP": 0x20, "CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "LO": 0x80, "DT": 0x40, "CR": 0x100,
	"FA": 0x1f01ff, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200a0, "KA": 0xf003f, "KR": 0x20019, "KW": 0x20006, "KX": 0x20019}

// sddlMask converts SDDL rights ("0x10116" or "DCLCRPCRSD") to an access mask.
func sddlMask(r string) uint64 {
	if strings.HasPrefix(r, "0x") || strings.HasPrefix(r, "0X") {
		v, _ := strconv.ParseUint(r[2:], 16, 64)
		return v
	}
	var m uint64
	for i := 0; i+1 < len(r); i += 2 {
		m |= sddlRights[r[i:i+2]]
	}
	return m
}

// splitACEs returns the entries of a DACL or SACL in SDDL form.
func splitACEs(sddl string) []string {
	var out []string
	for {
		i := strings.IndexByte(sddl, '(')
		if i < 0 {
			return out
		}
		j := strings.IndexByte(sddl[i:], ')')
		if j < 0 {
			return out
		}
		out = append(out, sddl[i:i+j+1])
		sddl = sddl[i+j+1:]
	}
}

// matchACE tells whether an entry is (type;flags;mask;;;sid), Windows
// writing the mask either as hexadecimal or as rights letters.
func matchACE(ace, typ, flags string, mask uint64, sid string) bool {
	f := strings.Split(strings.Trim(ace, "()"), ";")
	if len(f) < 6 {
		return false
	}
	return f[0] == typ && f[1] == flags && sddlMask(f[2]) == mask && (f[5] == sid || (sid == "WD" && f[5] == "S-1-1-0"))
}

// hasACE / removeACE look for an exact entry, whatever the mask notation.
func hasACE(sddl, typ, flags string, mask uint64, sid string) bool {
	for _, a := range splitACEs(sddl) {
		if matchACE(a, typ, flags, mask, sid) {
			return true
		}
	}
	return false
}

func removeACE(sddl, typ, flags string, mask uint64, sid string) (string, bool) {
	changed := false
	for _, a := range splitACEs(sddl) {
		if matchACE(a, typ, flags, mask, sid) {
			sddl = strings.Replace(sddl, a, "", 1)
			changed = true
		}
	}
	return sddl, changed
}
