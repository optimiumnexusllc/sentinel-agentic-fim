// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"log"
	"strings"
	"syscall"
)

// Windows lock: an explicit "deny" entry, placed first in the DACL, refuses
// to everyone (SYSTEM and administrators included) writing the data,
// appending, writing attributes or extended attributes, and deleting.
// Reading stays possible. A failure-audit entry makes Windows log each
// refused attempt (event 4656), which the agent reports with the program and
// the account. Changing the DACL back stays possible for the owner and
// administrators: that is detected, reported and undone.
const (
	lockDenyACE  = "(D;;0x10116;;;WD)"
	lockAuditACE = "(AU;FA;0x10116;;;WD)"
)

var (
	ntdll             = syscall.NewLazyDLL("ntdll.dll")
	pNtSuspendProcess = ntdll.NewProc("NtSuspendProcess")
)

const lockMask = 0x10116

func platformLock(p string) error {
	sd, err := securityDescriptor(p, daclSecurityInfo)
	if err != nil {
		return err
	}
	if i := strings.Index(sd, "D:"); i >= 0 {
		sd = sd[i:]
	}
	if !hasACE(sd, "D", "", lockMask, "WD") {
		if err := setDACL(p, insertACE(sd, "D:", lockDenyACE)); err != nil {
			return err
		}
	}
	if sacl, err := getSACL(p); err == nil && !hasACE(sacl, "AU", "FA", lockMask, "WD") {
		if i := strings.Index(sacl, "S:"); i >= 0 {
			sacl = sacl[i:]
		} else {
			sacl = "S:"
		}
		if err := setSACL(p, insertACE(sacl, "S:", lockAuditACE)); err != nil { // the lock itself is the DACL
			log.Printf("audit des tentatives bloquées sur %s : %v", p, err)
		}
	}
	return nil
}

func platformUnlock(p string) error {
	sd, err := securityDescriptor(p, daclSecurityInfo)
	if err != nil {
		return err
	}
	if i := strings.Index(sd, "D:"); i >= 0 {
		sd = sd[i:]
	}
	if next, changed := removeACE(sd, "D", "", lockMask, "WD"); changed {
		if err := setDACL(p, next); err != nil {
			return err
		}
	}
	if sacl, err := getSACL(p); err == nil {
		if i := strings.Index(sacl, "S:"); i >= 0 {
			if next, changed := removeACE(sacl[i:], "AU", "FA", lockMask, "WD"); changed {
				setSACL(p, next)
			}
		}
	}
	return nil
}

func hideFile(p string) {
	pp, _ := syscall.UTF16PtrFromString(p)
	if a, err := syscall.GetFileAttributes(pp); err == nil {
		syscall.SetFileAttributes(pp, a|syscall.FILE_ATTRIBUTE_HIDDEN)
	}
}

func platformLocked(_ string, cur FileState) bool { return hasACE(cur.ACL, "D", "", lockMask, "WD") }

func suspendProcess(pid int64) error {
	h, err := syscall.OpenProcess(0x0800 /*PROCESS_SUSPEND_RESUME*/, false, uint32(pid))
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	if r, _, _ := pNtSuspendProcess.Call(uintptr(h)); r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func killProcess(pid int64) error {
	h, err := syscall.OpenProcess(syscall.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	return syscall.TerminateProcess(h, 1)
}

var protectedProcs = map[string]bool{"system": true, "smss.exe": true, "csrss.exe": true, "wininit.exe": true, "services.exe": true,
	"lsass.exe": true, "winlogon.exe": true, "svchost.exe": true, "msmpeng.exe": true, "sentinel-fim-agent.exe": true,
	"explorer.exe": true, "lsaiso.exe": true, "fontdrvhost.exe": true, "dwm.exe": true}
