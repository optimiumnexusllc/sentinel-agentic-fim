// Copyright (c) Optimium Nexus LLC. All rights reserved.
// Platform-neutral helpers of the Windows attribution (unit-tested everywhere).

package agent

import (
	"encoding/xml"
	"strconv"
	"strings"
)

// sentinelACE audits successful writes, appends, attribute/EA writes,
// deletions and permission/owner changes, for everyone, inherited by files
// and sub-folders. Reads are never audited (no noise, no performance cost).
const sentinelACE = "(AU;OICISA;0xd0116;;;WD)"

// mergeSACL adds the SENTINEL audit entry to an existing SACL in SDDL form
// without touching the bank's own entries. It returns changed=false if the
// entry is already present.
func mergeSACL(sddl string) (string, bool) {
	s := strings.TrimSpace(sddl)
	if strings.Contains(strings.ToUpper(s), strings.ToUpper(sentinelACE)) {
		return s, false
	}
	if !strings.HasPrefix(s, "S:") {
		return "S:" + sentinelACE, true
	}
	// a NULL SACL is written "S:NO_ACCESS_CONTROL" (often with flags, e.g.
	// "S:AINO_ACCESS_CONTROL" on system folders): it holds no entry to keep
	s = strings.Replace(s, "NO_ACCESS_CONTROL", "", 1)
	return s + sentinelACE, true
}

// removeSACL removes only the SENTINEL entry (uninstall / audit-restore).
func removeSACL(sddl string) (string, bool) { return removeSACLEntry(sddl, sentinelACE) }

// readACE audits successful reads of a file (ReadData), without inheritance.
const readACE = "(AU;SA;0x1;;;WD)"

// mergeACE adds an audit entry to a SACL (SDDL) without touching the others.
func mergeSACLEntry(sddl, ace string) (string, bool) {
	s := strings.TrimSpace(sddl)
	if strings.Contains(strings.ToUpper(s), strings.ToUpper(ace)) {
		return s, false
	}
	if !strings.HasPrefix(s, "S:") {
		return "S:" + ace, true
	}
	s = strings.Replace(s, "NO_ACCESS_CONTROL", "", 1)
	return s + ace, true
}

func removeSACLEntry(sddl, ace string) (string, bool) {
	i := strings.Index(strings.ToUpper(sddl), strings.ToUpper(ace))
	if i < 0 {
		return sddl, false
	}
	out := sddl[:i] + sddl[i+len(ace):]
	if strings.TrimSpace(out) == "S:" {
		out = "S:"
	}
	return out, true
}

// isReadAccess: a 4663 access that reads the content without writing it.
func isReadAccess(mask uint64) bool { return mask&0x1 != 0 && mask&0xd0116 == 0 }

// auditAccess is the useful content of a Security event 4663 / 4660.
type auditAccess struct {
	EventID    int
	Object     string
	Process    string
	PID        int64
	User       string
	AccessMask uint64
	SID        string // SubjectUserSid
	Name       string // SubjectUserName
	Domain     string // SubjectDomainName
	LogonID    uint64 // SubjectLogonId
}

type evtXML struct {
	System struct {
		EventID int `xml:"EventID"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

func parseHexOrDec(s string) uint64 {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		v, _ := strconv.ParseUint(s[2:], 16, 64)
		return v
	}
	v, _ := strconv.ParseUint(s, 10, 64)
	return v
}

// parseAuditEvent decodes the XML rendering of an object-access event.
func parseAuditEvent(x string) (auditAccess, bool) {
	var e evtXML
	if xml.Unmarshal([]byte(x), &e) != nil {
		return auditAccess{}, false
	}
	a := auditAccess{EventID: e.System.EventID}
	var dom, usr string
	for _, d := range e.Data {
		v := strings.TrimSpace(d.Value)
		switch d.Name {
		case "ObjectName":
			a.Object = v
		case "ProcessName":
			a.Process = v
		case "ProcessId":
			a.PID = int64(parseHexOrDec(v))
		case "SubjectUserName":
			usr = v
		case "SubjectDomainName":
			dom = v
		case "SubjectUserSid":
			a.SID = v
		case "SubjectLogonId":
			a.LogonID = parseHexOrDec(v)
		case "AccessMask":
			a.AccessMask = parseHexOrDec(v)
		}
	}
	a.Name, a.Domain = usr, dom
	if usr != "" {
		a.User = usr
		if dom != "" && dom != "-" {
			a.User = dom + `\` + usr
		}
	}
	return a, a.Object != "" && a.PID > 0
}

// accessOperation names the access that was granted.
func accessOperation(mask uint64) string {
	switch {
	case mask&0x10000 != 0:
		return "suppression"
	case mask&0xC0000 != 0:
		return "droits/propriétaire"
	case mask&0x6 != 0:
		return "écriture"
	case mask&0x110 != 0:
		return "attributs"
	}
	return ""
}

// ---------------------------------------------------------------- Windows identity (pure functions)

// windowsAccountKind classifies a Windows account from its SID and domain.
// computer is the NetBIOS name of the machine (local accounts' domain).
func windowsAccountKind(sid, domain, computer string) string {
	d := strings.ToUpper(strings.TrimSpace(domain))
	switch {
	case sid == "S-1-5-18" || sid == "S-1-5-19" || sid == "S-1-5-20" || d == "NT AUTHORITY":
		if sid == "S-1-5-18" {
			return "system"
		}
		return "service"
	case strings.HasPrefix(sid, "S-1-5-80-") || strings.HasPrefix(sid, "S-1-5-82-") || d == "NT SERVICE" || d == "IIS APPPOOL" ||
		d == "WINDOW MANAGER" || d == "FONT DRIVER HOST" || d == "NT VIRTUAL MACHINE":
		return "service"
	case strings.HasPrefix(sid, "S-1-12-1-") || d == "AZUREAD":
		return "entra"
	case strings.HasPrefix(sid, "S-1-5-21-"):
		if d != "" && strings.EqualFold(d, strings.TrimSpace(computer)) {
			return "local"
		}
		if d == "" || d == "-" {
			return "unknown"
		}
		return "domain"
	case sid == "" && d == "":
		return "unknown"
	}
	return "unknown"
}

// windowsLogonType names a Windows logon type (4624 LogonType / LSA).
func windowsLogonType(n uint32) string {
	return map[uint32]string{2: "console", 3: "network", 4: "batch", 5: "service", 7: "unlock", 8: "network",
		9: "runas", 10: "rdp", 11: "cached", 12: "rdp", 13: "unlock"}[n]
}

// logon4624 is what a successful logon event says about a session.
type logon4624 struct {
	LogonType   uint32
	IP          string
	Port        string
	Workstation string
	Process     string // LogonProcessName (User32, NtLmSsp, Kerberos, Advapi…)
	Package     string // AuthenticationPackageName
	LogonID     uint64
	Account     string
	Domain      string
	Elevated    bool
}

// parse4624 decodes the XML rendering of a 4624 (successful logon) event.
func parse4624(x string) (logon4624, bool) {
	var e evtXML
	if xml.Unmarshal([]byte(x), &e) != nil || e.System.EventID != 4624 {
		return logon4624{}, false
	}
	var l logon4624
	for _, d := range e.Data {
		v := strings.TrimSpace(d.Value)
		switch d.Name {
		case "LogonType":
			l.LogonType = uint32(parseHexOrDec(v))
		case "IpAddress":
			if v != "-" && v != "::1" && v != "127.0.0.1" {
				l.IP = v
			}
		case "IpPort":
			if v != "-" && v != "0" {
				l.Port = v
			}
		case "WorkstationName":
			if v != "-" {
				l.Workstation = v
			}
		case "LogonProcessName":
			l.Process = v
		case "AuthenticationPackageName":
			l.Package = v
		case "TargetLogonId":
			l.LogonID = parseHexOrDec(v)
		case "TargetUserName":
			l.Account = v
		case "TargetDomainName":
			l.Domain = v
		case "ElevatedToken":
			l.Elevated = strings.Contains(v, "1842") // %%1842 = Yes
		}
	}
	return l, l.LogonID != 0
}
