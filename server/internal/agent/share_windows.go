// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var procGetDriveType = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDriveTypeW")

// onNetworkFS: UNC path or drive letter mapped to a network share.
func onNetworkFS(p string) bool {
	if strings.HasPrefix(p, `\\`) {
		return true
	}
	vol := filepath.VolumeName(p)
	if vol == "" {
		return false
	}
	ptr, _ := syscall.UTF16PtrFromString(vol + `\`)
	r, _, _ := procGetDriveType.Call(uintptr(unsafe.Pointer(ptr)))
	return r == 4 // DRIVE_REMOTE
}
