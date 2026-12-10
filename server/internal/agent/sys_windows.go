// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	advapi32               = syscall.NewLazyDLL("advapi32.dll")
	iphlpapi               = syscall.NewLazyDLL("iphlpapi.dll")
	wtsapi32               = syscall.NewLazyDLL("wtsapi32.dll")
	pGlobalMemoryStatusEx  = kernel32.NewProc("GlobalMemoryStatusEx")
	pQueryFullProcessImage = kernel32.NewProc("QueryFullProcessImageNameW")
	pCancelIoEx            = kernel32.NewProc("CancelIoEx")
	pRegEnumValueW         = advapi32.NewProc("RegEnumValueW")
	pGetExtendedTcpTable   = iphlpapi.NewProc("GetExtendedTcpTable")
	pWTSEnumerateSessionsW = wtsapi32.NewProc("WTSEnumerateSessionsW")
	pWTSQuerySessionInfoW  = wtsapi32.NewProc("WTSQuerySessionInformationW")
	pWTSFreeMemory         = wtsapi32.NewProc("WTSFreeMemory")
)

func platformType() string { return "2" }

// ---------------------------------------------------------------- registry helpers

var regRoots = map[string]syscall.Handle{
	"HKEY_LOCAL_MACHINE": syscall.HKEY_LOCAL_MACHINE, "HKLM": syscall.HKEY_LOCAL_MACHINE,
	"HKEY_USERS": syscall.HKEY_USERS, "HKU": syscall.HKEY_USERS,
	"HKEY_CURRENT_USER": syscall.HKEY_CURRENT_USER, "HKEY_CLASSES_ROOT": syscall.HKEY_CLASSES_ROOT,
}

func regOpen(path string) (syscall.Handle, error) {
	root, sub, _ := strings.Cut(path, `\`)
	r, ok := regRoots[strings.ToUpper(root)]
	if !ok {
		return 0, errors.New("racine de registre inconnue")
	}
	var h syscall.Handle
	p, _ := syscall.UTF16PtrFromString(sub)
	if err := syscall.RegOpenKeyEx(r, p, 0, syscall.KEY_READ|0x0100 /*WOW64_64KEY*/, &h); err != nil {
		return 0, err
	}
	return h, nil
}

func regString(path, name string) string {
	h, err := regOpen(path)
	if err != nil {
		return ""
	}
	defer syscall.RegCloseKey(h)
	v, _, err := regValue(h, name)
	if err != nil {
		return ""
	}
	return v
}

var regTypes = map[uint32]string{1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD", 7: "REG_MULTI_SZ", 11: "REG_QWORD"}

func decodeReg(typ uint32, b []byte) string {
	switch typ {
	case 1, 2:
		return syscall.UTF16ToString(bytesToU16(b))
	case 7:
		u := bytesToU16(b)
		var parts []string
		for _, s := range strings.Split(string(utf16Decode(u)), "\x00") {
			if s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	case 4:
		if len(b) >= 4 {
			return fmt.Sprint(uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24)
		}
	case 11:
		if len(b) >= 8 {
			var v uint64
			for i := 7; i >= 0; i-- {
				v = v<<8 | uint64(b[i])
			}
			return fmt.Sprint(v)
		}
	}
	return fmt.Sprintf("%x", b)
}

func bytesToU16(b []byte) []uint16 {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return u
}

func utf16Decode(u []uint16) []rune {
	r := make([]rune, 0, len(u))
	for _, c := range u {
		r = append(r, rune(c))
	}
	return r
}

func regValue(h syscall.Handle, name string) (string, uint32, error) {
	np, _ := syscall.UTF16PtrFromString(name)
	var typ, n uint32
	if err := syscall.RegQueryValueEx(h, np, nil, &typ, nil, &n); err != nil {
		return "", 0, err
	}
	if n == 0 {
		return "", typ, nil
	}
	buf := make([]byte, n)
	if err := syscall.RegQueryValueEx(h, np, nil, &typ, &buf[0], &n); err != nil {
		return "", 0, err
	}
	return decodeReg(typ, buf[:n]), typ, nil
}

func regSubkeys(h syscall.Handle) []string {
	var out []string
	for i := uint32(0); ; i++ {
		buf := make([]uint16, 256)
		n := uint32(len(buf))
		if err := syscall.RegEnumKeyEx(h, i, &buf[0], &n, nil, nil, nil, nil); err != nil {
			break
		}
		out = append(out, syscall.UTF16ToString(buf[:n]))
	}
	return out
}

type regVal struct {
	name, data, typ string
}

func regValues(h syscall.Handle) []regVal {
	var out []regVal
	for i := uint32(0); i < 4096; i++ {
		name := make([]uint16, 16384)
		nl := uint32(len(name))
		var typ, dl uint32
		r, _, _ := pRegEnumValueW.Call(uintptr(h), uintptr(i), uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&nl)), 0, uintptr(unsafe.Pointer(&typ)), 0, uintptr(unsafe.Pointer(&dl)))
		if r != 0 {
			break
		}
		data := make([]byte, dl+2)
		nl = uint32(len(name))
		dl2 := uint32(len(data))
		r, _, _ = pRegEnumValueW.Call(uintptr(h), uintptr(i), uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&nl)), 0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&dl2)))
		if r != 0 {
			continue
		}
		out = append(out, regVal{name: syscall.UTF16ToString(name[:nl]), data: decodeReg(typ, data[:dl2]), typ: regTypes[typ]})
	}
	return out
}

// registryRows expands osquery-style registry patterns: "%" in the last
// segment means "every value", "%" elsewhere means "every subkey".
func registryRows(conds []pathCond) ([]map[string]any, error) {
	var out []map[string]any
	for _, c := range conds {
		for _, v := range c.values {
			segs := strings.Split(v, `\`)
			var walk func(prefix []string, i int)
			walk = func(prefix []string, i int) {
				key := strings.Join(prefix, `\`)
				if i == len(segs)-1 {
					h, err := regOpen(key)
					if err != nil {
						return
					}
					defer syscall.RegCloseKey(h)
					last := segs[i]
					for _, rv := range regValues(h) {
						if last == "%" || strings.EqualFold(last, rv.name) || (strings.Contains(last, "%") && segMatch(strings.ToLower(last), strings.ToLower(rv.name))) {
							out = append(out, map[string]any{"path": key + `\` + rv.name, "key": key, "name": rv.name, "type": rv.typ, "data": rv.data})
						}
					}
					return
				}
				s := segs[i]
				if !strings.Contains(s, "%") {
					walk(append(prefix, s), i+1)
					return
				}
				h, err := regOpen(key)
				if err != nil {
					return
				}
				subs := regSubkeys(h)
				syscall.RegCloseKey(h)
				for _, sk := range subs {
					if segMatch(strings.ToLower(s), strings.ToLower(sk)) {
						walk(append(append([]string{}, prefix...), sk), i+1)
					}
				}
			}
			if len(segs) > 1 {
				walk([]string{segs[0]}, 1)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["path"].(string) < out[j]["path"].(string) })
	return out, nil
}

// ---------------------------------------------------------------- system

func machineID() string {
	return regString(`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography`, "MachineGuid")
}

type memStatusEx struct {
	Length, MemoryLoad                                 uint32
	TotalPhys, AvailPhys, TotalPageFile, AvailPageFile uint64
	TotalVirtual, AvailVirtual, AvailExtendedVirtual   uint64
}

func systemInfo() map[string]any {
	hn, _ := os.Hostname()
	var ms memStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	pGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	bios := `HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\BIOS`
	return map[string]any{"hostname": hn, "computer_name": hn, "cpu_brand": strings.TrimSpace(regString(`HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "ProcessorNameString")),
		"physical_memory": fmt.Sprint(ms.TotalPhys), "hardware_model": regString(bios, "SystemProductName"), "hardware_vendor": regString(bios, "SystemManufacturer"), "uuid": machineID()}
}

func osVersion() map[string]any {
	k := `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	ver := regString(k, "DisplayVersion")
	if ver == "" {
		ver = regString(k, "ReleaseId")
	}
	build := regString(k, "CurrentBuild")
	if ubr := regString(k, "UBR"); ubr != "" {
		build += "." + ubr
	}
	return map[string]any{"name": regString(k, "ProductName"), "version": strings.TrimSpace(ver + " (build " + build + ")"), "build": build, "platform": "windows", "platform_like": "windows"}
}

func platformFileState(fs *FileState, fi os.FileInfo) {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		// read-only, hidden, system only: the archive bit flips with backups
		fs.Mode = fmt.Sprintf("attr:%#x", d.FileAttributes&(syscall.FILE_ATTRIBUTE_READONLY|syscall.FILE_ATTRIBUTE_HIDDEN|syscall.FILE_ATTRIBUTE_SYSTEM))
	}
}

func openNoAtime(p string) (*os.File, error) { return os.Open(p) }

func readNoAtime(p string) ([]byte, error) { return os.ReadFile(p) }

// ---------------------------------------------------------------- processes

func processImage(pid uint32) string {
	h, err := syscall.OpenProcess(0x1000 /*QUERY_LIMITED_INFORMATION*/, false, pid)
	if err != nil {
		return ""
	}
	defer syscall.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if r, _, _ := pQueryFullProcessImage.Call(uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))); r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}

func processes() ([]map[string]any, error) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(snap)
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	var out []map[string]any
	for err = syscall.Process32First(snap, &pe); err == nil; err = syscall.Process32Next(snap, &pe) {
		out = append(out, map[string]any{"pid": fmt.Sprint(pe.ProcessID), "parent": fmt.Sprint(pe.ParentProcessID), "name": syscall.UTF16ToString(pe.ExeFile[:]),
			"path": processImage(pe.ProcessID), "cmdline": "", "uid": "", "start_time": "0"})
	}
	return out, nil
}

// ---------------------------------------------------------------- sessions

type wtsSession struct {
	ID      uint32
	Station *uint16
	State   uint32
}

func loggedInUsers() ([]map[string]any, error) {
	var p *wtsSession
	var n uint32
	if r, _, err := pWTSEnumerateSessionsW.Call(0, 0, 1, uintptr(unsafe.Pointer(&p)), uintptr(unsafe.Pointer(&n))); r == 0 || p == nil {
		return nil, fmt.Errorf("sessions : %v", err)
	}
	defer pWTSFreeMemory.Call(uintptr(unsafe.Pointer(p)))
	var out []map[string]any
	for _, s := range unsafe.Slice(p, n) {
		id := s.ID
		q := func(class uintptr) string {
			var b *uint16
			var l uint32
			if r, _, _ := pWTSQuerySessionInfoW.Call(0, uintptr(id), class, uintptr(unsafe.Pointer(&b)), uintptr(unsafe.Pointer(&l))); r == 0 || b == nil {
				return ""
			}
			defer pWTSFreeMemory.Call(uintptr(unsafe.Pointer(b)))
			return syscall.UTF16ToString(unsafe.Slice(b, l/2))
		}
		user := q(5) // WTSUserName
		if user == "" {
			continue
		}
		station := ""
		if s.Station != nil {
			station = syscall.UTF16ToString(unsafe.Slice(s.Station, 32))
		}
		out = append(out, map[string]any{"user": q(7) + `\` + user, "tty": station, "host": q(10), "time": "0", "pid": "0", "session_id": fmt.Sprint(id)})
	}
	return out, nil
}

func lastLogins() ([]map[string]any, error) {
	return nil, errors.New("historique des connexions : consulter le journal Sécurité (événement 4624) sur Windows")
}

func localUsers() ([]map[string]any, error) {
	return nil, errors.New("table users non disponible sur l'agent natif Windows")
}

// ---------------------------------------------------------------- listening ports

func listeningPorts() ([]map[string]any, error) {
	var size uint32
	pGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, 2 /*AF_INET*/, 3 /*TCP_TABLE_OWNER_PID_LISTENER*/, 0)
	if size == 0 {
		return []map[string]any{}, nil
	}
	buf := make([]byte, size)
	if r, _, _ := pGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, 2, 3, 0); r != 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable : %d", r)
	}
	n := *(*uint32)(unsafe.Pointer(&buf[0]))
	names := map[string]string{}
	if ps, err := processes(); err == nil {
		for _, p := range ps {
			names[p["pid"].(string)] = p["name"].(string)
		}
	}
	var out []map[string]any
	for i := uint32(0); i < n; i++ {
		off := 4 + int(i)*24
		if off+24 > len(buf) {
			break
		}
		row := buf[off : off+24]
		addr := fmt.Sprintf("%d.%d.%d.%d", row[4], row[5], row[6], row[7])
		port := int(row[8])<<8 | int(row[9])
		pid := fmt.Sprint(uint32(row[20]) | uint32(row[21])<<8 | uint32(row[22])<<16 | uint32(row[23])<<24)
		out = append(out, map[string]any{"port": fmt.Sprint(port), "address": addr, "protocol": "6", "pid": pid, "name": names[pid]})
	}
	return out, nil
}
