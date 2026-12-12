// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: other Unix systems (AIX, Solaris,
// illumos, BSD). Compiled and delivered as is, without a real-time watcher:
// integrity rests on the periodic scans (the policy's interval), which still
// cover content, owner, mode and links. No program attribution, no CIS check.

//go:build !linux && !windows && !darwin

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

func machineID() string {
	for _, p := range []string{"/etc/hostid", "/etc/machine-id", "/var/db/hostid"} {
		if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) > 0 {
			return strings.TrimSpace(string(b))
		}
	}
	if out, err := run("hostid"); err == nil && strings.TrimSpace(out) != "" {
		return strings.TrimSpace(out)
	}
	hn, _ := os.Hostname()
	h := sha256.Sum256([]byte(runtime.GOOS + "/" + hn))
	return hex.EncodeToString(h[:16])
}

func uname(flag string) string {
	out, _ := run("uname", flag)
	return strings.TrimSpace(out)
}

func systemInfo() map[string]any {
	hn, _ := os.Hostname()
	return map[string]any{"hostname": hn, "cpu_brand": uname("-p"), "hardware_model": uname("-m"), "uuid": machineID()}
}

func osVersion() map[string]any {
	name := map[string]string{"aix": "AIX", "solaris": "Solaris", "illumos": "illumos", "freebsd": "FreeBSD", "openbsd": "OpenBSD", "netbsd": "NetBSD"}[runtime.GOOS]
	if name == "" {
		name = runtime.GOOS
	}
	ver := uname("-r")
	if runtime.GOOS == "aix" {
		ver = uname("-v") + "." + ver
	}
	return map[string]any{"name": name, "version": ver, "platform": runtime.GOOS, "platform_like": "unix", "kernel": uname("-r")}
}

// osquery platform mask: posix
func platformType() string { return "1" }

func platformFileState(fs *FileState, fi os.FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		fs.UID, fs.GID, fs.Inode = strconv.Itoa(int(st.Uid)), strconv.Itoa(int(st.Gid)), uint64(st.Ino)
		fs.Mode = fmt.Sprintf("%04o", uint32(st.Mode)&0o7777)
	}
}

func advancedState(p string, fs *FileState, fi os.FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		fs.Nlink = uint32(st.Nlink)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		fs.Link, _ = os.Readlink(p)
	}
}

func openNoAtime(p string) (*os.File, error) { return os.Open(p) }
func readNoAtime(p string) ([]byte, error)   { return os.ReadFile(p) }
func hideFile(string)                        {}
func suspendProcess(pid int64) error         { return syscall.Kill(int(pid), syscall.SIGSTOP) }
func killProcess(pid int64) error            { return syscall.Kill(int(pid), syscall.SIGKILL) }
func platformLock(string) error              { return errors.New("verrouillage non disponible sur ce système") }
func platformUnlock(string) error            { return nil }
func platformLocked(string, FileState) bool  { return false }

var protectedProcs = map[string]bool{"init": true, "sshd": true, "sentinel-fim-agent": true, "srcmstr": true, "svc.startd": true, "svc.configd": true}

func listeningPorts() ([]map[string]any, error) {
	out, err := run("netstat", "-an")
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(strings.ToUpper(l), "LISTEN") {
			if f := strings.Fields(l); len(f) >= 4 {
				rows = append(rows, map[string]any{"address": f[3], "line": strings.TrimSpace(l)})
			}
		}
	}
	return rows, nil
}

func localUsers() ([]map[string]any, error) {
	b, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) >= 7 && !strings.HasPrefix(l, "#") {
			rows = append(rows, map[string]any{"username": f[0], "uid": f[2], "gid": f[3], "directory": f[5], "shell": f[6]})
		}
	}
	return rows, nil
}

func newWatcher() (watcher, error) {
	return nil, errors.New("pas de surveillance temps réel sur " + runtime.GOOS)
}

func evalPlatform(env *scmEnv, c SCMCheck) SCMResult {
	return SCMResult{Status: "na", Evidence: "contrôle non disponible sur " + runtime.GOOS}
}

// Capabilities reports what the agent can use on this system.
func Capabilities() []Capability {
	return []Capability{
		{false, "Surveillance temps réel", "non disponible sur " + runtime.GOOS + " : analyses périodiques (contenu, propriétaire, droits, liens)"},
		{false, "Attribution du programme", "non disponible"},
		{os.Geteuid() == 0, "Droits root", "lecture de tous les fichiers surveillés"},
	}
}
