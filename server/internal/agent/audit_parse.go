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
func removeSACL(sddl string) (string, bool) {
	i := strings.Index(strings.ToUpper(sddl), strings.ToUpper(sentinelACE))
	if i < 0 {
		return sddl, false
	}
	out := sddl[:i] + sddl[i+len(sentinelACE):]
	if strings.TrimSpace(out) == "S:" {
		out = "S:"
	}
	return out, true
}

// auditAccess is the useful content of a Security event 4663 / 4660.
type auditAccess struct {
	EventID    int
	Object     string
	Process    string
	PID        int64
	User       string
	AccessMask uint64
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
		case "AccessMask":
			a.AccessMask = parseHexOrDec(v)
		}
	}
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
