// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: macOS system layer.
//
// macOS has no /proc and no fanotify: integrity is followed by kqueue
// (watch_darwin.go) and by the scans; the writing program is not attributed
// (that would need the Endpoint Security framework and its entitlement).
// Inventory and live checks use the system tools (sysctl, ps, lsof, who,
// last, dscl).

package agent

import (
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func sysctlStr(name string) string {
	v, err := syscall.Sysctl(name)
	if err != nil {
		return ""
	}
	return strings.TrimRight(v, "\x00")
}

func machineID() string { return sysctlStr("kern.uuid") }

func systemInfo() map[string]any {
	hn, _ := os.Hostname()
	mem := int64(0)
	if raw, err := syscall.Sysctl("hw.memsize"); err == nil {
		b := []byte(raw)
		for len(b) < 8 {
			b = append(b, 0)
		}
		mem = int64(binary.LittleEndian.Uint64(b[:8]))
	}
	return map[string]any{"hostname": hn, "cpu_brand": sysctlStr("machdep.cpu.brand_string"), "physical_memory": mem,
		"hardware_model": sysctlStr("hw.model"), "uuid": machineID()}
}

func osVersion() map[string]any {
	return map[string]any{"name": "macOS", "version": sysctlStr("kern.osproductversion"), "platform": "darwin", "platform_like": "darwin",
		"kernel": sysctlStr("kern.osrelease"), "build": sysctlStr("kern.osversion")}
}

// osquery platform mask: posix | bsd | darwin
func platformType() string { return "21" }

func platformFileState(fs *FileState, fi os.FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		fs.UID, fs.GID, fs.Inode = strconv.Itoa(int(st.Uid)), strconv.Itoa(int(st.Gid)), st.Ino
		fs.Mode = fmt.Sprintf("%04o", st.Mode&0o7777)
	}
}

// BSD file flags: user/system immutable and append-only.
const (
	ufImmutable = 0x2
	ufAppend    = 0x4
	sfImmutable = 0x20000
	sfAppend    = 0x40000
)

func advancedState(p string, fs *FileState, fi os.FileInfo) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	fs.Nlink = uint32(st.Nlink)
	if fi.Mode()&os.ModeSymlink != 0 {
		fs.Link, _ = os.Readlink(p)
	}
	var f []string
	if st.Flags&(ufImmutable|sfImmutable) != 0 {
		f = append(f, "i")
	}
	if st.Flags&(ufAppend|sfAppend) != 0 {
		f = append(f, "a")
	}
	fs.Flags = strings.Join(f, "")
	fs.CtimeNs = st.Ctimespec.Nano()
}

func openNoAtime(p string) (*os.File, error)      { return os.Open(p) }
func readNoAtime(p string) ([]byte, error)        { return os.ReadFile(p) }
func hideFile(string)                             {}
func suspendProcess(pid int64) error              { return syscall.Kill(int(pid), syscall.SIGSTOP) }
func killProcess(pid int64) error                 { return syscall.Kill(int(pid), syscall.SIGKILL) }
func platformLock(p string) error                 { return chflag(p, true) }
func platformUnlock(p string) error               { return chflag(p, false) }
func platformLocked(_ string, cur FileState) bool { return strings.Contains(cur.Flags, "i") }

func chflag(p string, on bool) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	st := fi.Sys().(*syscall.Stat_t)
	flags := int(st.Flags)
	if on {
		flags |= sfImmutable
	} else {
		flags &^= sfImmutable | ufImmutable
	}
	return syscall.Chflags(p, flags)
}

var protectedProcs = map[string]bool{"launchd": true, "kernel_task": true, "WindowServer": true, "loginwindow": true, "sentinel-fim-agent": true, "sshd": true, "opendirectoryd": true}

func listeningPorts() ([]map[string]any, error) {
	out, err := run("lsof", "-nP", "-iTCP", "-sTCP:LISTEN")
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	for _, l := range strings.Split(out, "\n")[1:] {
		f := strings.Fields(l)
		if len(f) >= 9 {
			rows = append(rows, map[string]any{"name": f[0], "pid": f[1], "user": f[2], "address": f[8]})
		}
	}
	return rows, nil
}

func localUsers() ([]map[string]any, error) {
	out, err := run("dscl", ".", "-list", "/Users", "UniqueID")
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && !strings.HasPrefix(f[0], "_") {
			rows = append(rows, map[string]any{"username": f[0], "uid": f[1]})
		}
	}
	return rows, nil
}
