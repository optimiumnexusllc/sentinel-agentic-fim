// Copyright (c) Optimium Nexus LLC. All rights reserved.
// Windows: DPAPI-sealed secrets and tamper protection of the service.

//go:build windows

package agent

import (
	"errors"
	"syscall"
	"unsafe"
)

var (
	crypt32                   = syscall.NewLazyDLL("crypt32.dll")
	pCryptProtectData         = crypt32.NewProc("CryptProtectData")
	pCryptUnprotectData       = crypt32.NewProc("CryptUnprotectData")
	pOpenSCManagerW           = advapi32.NewProc("OpenSCManagerW")
	pOpenServiceW             = advapi32.NewProc("OpenServiceW")
	pCloseServiceHandle       = advapi32.NewProc("CloseServiceHandle")
	pSetServiceObjectSecurity = advapi32.NewProc("SetServiceObjectSecurity")
	pGetProcessMemoryInfo     = syscall.NewLazyDLL("psapi.dll").NewProc("GetProcessMemoryInfo")
)

type dataBlob struct {
	n    uint32
	data *byte
}

func blob(b []byte) *dataBlob {
	if len(b) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{uint32(len(b)), &b[0]}
}

var dpapiMagic = []byte("SAFDPAPI1")

// protectData seals with DPAPI, machine scope: the file is useless on
// another machine and unreadable by non-administrators (ACL of the folder).
func protectData(b []byte) ([]byte, error) {
	var out dataBlob
	if r, _, err := pCryptProtectData.Call(uintptr(unsafe.Pointer(blob(b))), 0, 0, 0, 0, 0x4 /*LOCAL_MACHINE*/ |0x1 /*UI_FORBIDDEN*/, uintptr(unsafe.Pointer(&out))); r == 0 {
		return nil, err
	}
	defer syscall.LocalFree(syscall.Handle(unsafe.Pointer(out.data)))
	return append(append([]byte{}, dpapiMagic...), unsafe.Slice(out.data, out.n)...), nil
}

func unprotectData(b []byte) ([]byte, error) {
	if len(b) < len(dpapiMagic) || string(b[:len(dpapiMagic)]) != string(dpapiMagic) {
		return b, nil // legacy clear value
	}
	in := b[len(dpapiMagic):]
	var out dataBlob
	if r, _, err := pCryptUnprotectData.Call(uintptr(unsafe.Pointer(blob(in))), 0, 0, 0, 0, 0x1, uintptr(unsafe.Pointer(&out))); r == 0 {
		return nil, err
	}
	defer syscall.LocalFree(syscall.Handle(unsafe.Pointer(out.data)))
	return append([]byte(nil), unsafe.Slice(out.data, out.n)...), nil
}

// Service DACLs. Protected: SYSTEM keeps full control; administrators may
// query and start the service but neither stop, pause, reconfigure nor
// delete it. Lifting the protection takes a signed command from the console.
const (
	sddlDefault   = "D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
	sddlProtected = "D:(A;;CCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
)

func setTamperProtection(on bool) error {
	sddl := sddlDefault
	if on {
		sddl = sddlProtected
	}
	scm, _, err := pOpenSCManagerW.Call(0, 0, 0x0001 /*CONNECT*/)
	if scm == 0 {
		return err
	}
	defer pCloseServiceHandle.Call(scm)
	name, _ := syscall.UTF16PtrFromString("SentinelFimAgent")
	svc, _, err := pOpenServiceW.Call(scm, uintptr(unsafe.Pointer(name)), 0x40000 /*WRITE_DAC*/ |0x20000 /*READ_CONTROL*/)
	if svc == 0 {
		return err
	}
	defer pCloseServiceHandle.Call(svc)
	s, _ := syscall.UTF16PtrFromString(sddl)
	var sd uintptr
	if r, _, err := pStringToSD.Call(uintptr(unsafe.Pointer(s)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		return err
	}
	defer pLocalFree.Call(sd)
	if r, _, err := pSetServiceObjectSecurity.Call(svc, 4 /*DACL_SECURITY_INFORMATION*/, sd); r == 0 {
		return err
	}
	return nil
}

// checkPermissions: the installer applies SYSTEM/Administrators-only ACLs.
func checkPermissions(...string) error { return nil }

func memRSS() int64 {
	var c struct {
		cb                                                                                   uint32
		PageFaultCount                                                                       uint32
		PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage     uintptr
		QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage uintptr
	}
	c.cb = uint32(unsafe.Sizeof(c))
	p, _ := syscall.GetCurrentProcess()
	if r, _, _ := pGetProcessMemoryInfo.Call(uintptr(p), uintptr(unsafe.Pointer(&c)), uintptr(c.cb)); r == 0 {
		return 0
	}
	return int64(c.WorkingSetSize)
}

var _ = errors.New
