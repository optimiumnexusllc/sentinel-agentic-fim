// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

var (
	pFindFirstStreamW       = kernel32.NewProc("FindFirstStreamW")
	pFindNextStreamW        = kernel32.NewProc("FindNextStreamW")
	pGetFileInfoByHandleEx  = kernel32.NewProc("GetFileInformationByHandleEx")
	pGetSDDacl              = advapi32.NewProc("GetSecurityDescriptorDacl")
	pGetSDOwner             = advapi32.NewProc("GetSecurityDescriptorOwner")
	pConvertSidToStringSidW = advapi32.NewProc("ConvertSidToStringSidW")
)

const (
	ownerSecurityInfo = 0x1
	daclSecurityInfo  = 0x4
	fileReadAttrs     = 0x80
	backupSemantics   = 0x02000000
	openReparsePoint  = 0x00200000
)

type findStreamData struct {
	StreamSize int64
	Name       [296]uint16 // MAX_PATH + 36
}

type fileBasicInfo struct {
	CreationTime, LastAccessTime, LastWriteTime, ChangeTime int64
	FileAttributes                                          uint32
}

// advancedState reads the owner, the DACL, the alternate data streams, the
// hard link count, the creation and change times and a link target.
func advancedState(p string, fs *FileState, fi os.FileInfo) {
	if fi.Mode()&os.ModeSymlink != 0 {
		fs.Link, _ = os.Readlink(p)
	}
	if sd, err := securityDescriptor(p, ownerSecurityInfo|daclSecurityInfo); err == nil {
		if i := strings.Index(sd, "D:"); i >= 0 {
			fs.ACL = sd[i:]
			sd = sd[:i]
		}
		if strings.HasPrefix(sd, "O:") {
			fs.Owner = strings.SplitN(sd[2:], "G:", 2)[0]
		}
	}
	fs.Streams = alternateStreams(p)
	pp, _ := syscall.UTF16PtrFromString(p)
	h, err := syscall.CreateFile(pp, fileReadAttrs, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.OPEN_EXISTING, backupSemantics|openReparsePoint, 0)
	if err != nil {
		return
	}
	defer syscall.CloseHandle(h)
	var bh syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(h, &bh) == nil {
		fs.Nlink = bh.NumberOfLinks
	}
	var bi fileBasicInfo
	if r, _, _ := pGetFileInfoByHandleEx.Call(uintptr(h), 0 /*FileBasicInfo*/, uintptr(unsafe.Pointer(&bi)), unsafe.Sizeof(bi)); r != 0 {
		fs.BtimeNs = filetimeNs(bi.CreationTime)
		fs.CtimeNs = filetimeNs(bi.ChangeTime)
	}
}

func filetimeNs(ft int64) int64 {
	if ft <= 0 {
		return 0
	}
	return (ft - 116444736000000000) * 100
}

// securityDescriptor returns the requested parts of a file's security
// descriptor in SDDL form.
func securityDescriptor(path string, info uint32) (string, error) {
	p, _ := syscall.UTF16PtrFromString(path)
	var sd uintptr
	if r, _, _ := pGetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(p)), seFileObject, uintptr(info), 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd))); r != 0 {
		return "", syscall.Errno(r)
	}
	defer pLocalFree.Call(sd)
	var str *uint16
	var n uint32
	if r, _, err := pSDToString.Call(sd, sddlRevision1, uintptr(info), uintptr(unsafe.Pointer(&str)), uintptr(unsafe.Pointer(&n))); r == 0 {
		return "", err
	}
	defer pLocalFree.Call(uintptr(unsafe.Pointer(str)))
	return syscall.UTF16ToString(unsafe.Slice(str, n)), nil
}

// setDACL replaces a file's DACL with one in SDDL form ("D:…"). Entries
// marked as inherited are recomputed by Windows from the parent.
func setDACL(path, dacl string) error {
	s, _ := syscall.UTF16PtrFromString(dacl)
	var sd uintptr
	if r, _, err := pStringToSD.Call(uintptr(unsafe.Pointer(s)), sddlRevision1, uintptr(unsafe.Pointer(&sd)), 0); r == 0 {
		return fmt.Errorf("%v — SDDL %q", err, dacl)
	}
	defer pLocalFree.Call(sd)
	var present, defaulted int32
	var acl uintptr
	if r, _, err := pGetSDDacl.Call(sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&acl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		return err
	}
	info := uintptr(daclSecurityInfo)
	if strings.HasPrefix(dacl, "D:P") {
		info |= 0x80000000 // PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= 0x20000000 // UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	p, _ := syscall.UTF16PtrFromString(path)
	if r, _, _ := pSetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(p)), seFileObject, info, 0, 0, acl, 0); r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// alternateStreams lists the named data streams: "name:size[:mz]".
func alternateStreams(path string) string {
	p, _ := syscall.UTF16PtrFromString(path)
	var d findStreamData
	h, _, _ := pFindFirstStreamW.Call(uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&d)), 0)
	if syscall.Handle(h) == syscall.InvalidHandle {
		return ""
	}
	defer syscall.FindClose(syscall.Handle(h))
	var out []string
	for i := 0; i < 256; i++ {
		name := syscall.UTF16ToString(d.Name[:])
		// ":name:$DATA"; the main stream is "::$DATA"
		if n := strings.TrimSuffix(strings.TrimPrefix(name, ":"), ":$DATA"); n != "" && n != name {
			e := fmt.Sprintf("%s:%d", n, d.StreamSize)
			if d.StreamSize >= 2 {
				if f, err := os.Open(path + ":" + n); err == nil {
					b := make([]byte, 2)
					if k, _ := f.Read(b); k == 2 && string(b) == "MZ" {
						e += ":mz"
					}
					f.Close()
				}
			}
			out = append(out, e)
		}
		if r, _, _ := pFindNextStreamW.Call(h, uintptr(unsafe.Pointer(&d))); r == 0 {
			break
		}
	}
	sort.Strings(out)
	return strings.Join(out, ";")
}
