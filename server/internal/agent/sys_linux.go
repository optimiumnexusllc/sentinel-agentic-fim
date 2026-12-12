// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func platformType() string { return "9" }

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func machineID() string {
	if id := readTrim("/sys/class/dmi/id/product_uuid"); id != "" && !strings.HasPrefix(id, "00000000") {
		return id
	}
	if id := readTrim("/etc/machine-id"); len(id) == 32 {
		return id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
	}
	return ""
}

func systemInfo() map[string]any {
	hn, _ := os.Hostname()
	cpu := ""
	if f, err := os.Open("/proc/cpuinfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), ":"); ok && strings.TrimSpace(k) == "model name" {
				cpu = strings.TrimSpace(v)
				break
			}
		}
		f.Close()
	}
	mem := int64(0)
	if f, err := os.Open("/proc/meminfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "MemTotal:") {
				fs := strings.Fields(sc.Text())
				if len(fs) >= 2 {
					kb, _ := strconv.ParseInt(fs[1], 10, 64)
					mem = kb * 1024
				}
			}
		}
		f.Close()
	}
	return map[string]any{"hostname": hn, "computer_name": hn, "cpu_brand": cpu, "physical_memory": fmt.Sprint(mem),
		"hardware_model": readTrim("/sys/class/dmi/id/product_name"), "hardware_vendor": readTrim("/sys/class/dmi/id/sys_vendor"), "uuid": machineID()}
}

func osVersion() map[string]any {
	kv := map[string]string{}
	if f, err := os.Open("/etc/os-release"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), "="); ok {
				kv[k] = strings.Trim(v, `"'`)
			}
		}
		f.Close()
	}
	return map[string]any{"name": nzs(kv["NAME"], "Linux"), "version": nzs(kv["VERSION_ID"], readTrim("/proc/sys/kernel/osrelease")),
		"platform": kv["ID"], "platform_like": nzs(kv["ID_LIKE"], "linux"), "kernel": readTrim("/proc/sys/kernel/osrelease")}
}

func platformFileState(fs *FileState, fi os.FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		fs.UID, fs.GID, fs.Inode = strconv.Itoa(int(st.Uid)), strconv.Itoa(int(st.Gid)), st.Ino
		fs.Mode = fmt.Sprintf("%04o", st.Mode&0o7777)
	}
}

func openNoAtime(p string) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOATIME, 0)
	if err != nil {
		return os.Open(p) // O_NOATIME needs ownership or CAP_FOWNER
	}
	return f, nil
}

func readNoAtime(p string) ([]byte, error) {
	f, err := openNoAtime(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var b bytes.Buffer
	_, err = b.ReadFrom(f)
	return b.Bytes(), err
}

// ---------------------------------------------------------------- processes

var clkTck = int64(100)

func bootTime() int64 {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "btime ") {
			n, _ := strconv.ParseInt(strings.TrimSpace(sc.Text()[6:]), 10, 64)
			return n
		}
	}
	return 0
}

type procStat struct {
	pid, ppid int64
	name      string
	start     int64
	uid       string
}

func readProc(pid int64) (*procStat, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return nil, err
	}
	s := string(b)
	i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if i < 0 || j < i {
		return nil, errors.New("stat illisible")
	}
	ps := &procStat{pid: pid, name: s[i+1 : j]}
	f := strings.Fields(s[j+2:])
	if len(f) > 19 {
		ps.ppid, _ = strconv.ParseInt(f[1], 10, 64)
		st, _ := strconv.ParseInt(f[19], 10, 64)
		ps.start = st / clkTck
	}
	if st, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for _, l := range strings.Split(string(st), "\n") {
			if strings.HasPrefix(l, "Uid:") {
				if fs := strings.Fields(l); len(fs) > 1 {
					ps.uid = fs[1]
				}
			}
		}
	}
	return ps, nil
}

func cmdline(pid int64) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
}

func exePath(pid int64) string {
	p, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	return strings.TrimSuffix(p, " (deleted)")
}

// userCache is read by the fanotify and FID readers concurrently.
var (
	userCache   = map[string]string{}
	userCacheMu sync.Mutex
)

func userName(uid string) string {
	if uid == "" || uid == "4294967295" {
		return ""
	}
	userCacheMu.Lock()
	n0, ok := userCache[uid]
	userCacheMu.Unlock()
	if ok {
		return n0
	}
	n := ""
	if f, err := os.Open("/etc/passwd"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fs := strings.Split(sc.Text(), ":")
			if len(fs) > 2 && fs[2] == uid {
				n = fs[0]
				break
			}
		}
		f.Close()
	}
	if n == "" {
		n = "uid " + uid
	}
	userCacheMu.Lock()
	userCache[uid] = n
	userCacheMu.Unlock()
	return n
}

// describeProcess builds the attribution of a writer (called immediately on
// the fanotify event, while the process still exists).
func describeProcess(pid int64) *procInfo {
	pi := describeProcessLite(pid)
	pi.exeSHA = exeSHA(pi.exe)
	return pi
}

// describeProcessLite reads /proc only (no hashing of the executable): used
// while a reader waits for a permission answer.
func describeProcessLite(pid int64) *procInfo {
	pi := &procInfo{pid: pid, at: time.Now(), exe: exePath(pid), cmdline: cmdline(pid)}
	if ps, err := readProc(pid); err == nil {
		pi.ppid = ps.ppid
		pi.user = userName(ps.uid)
		pi.id = linuxIdentity(pid, ps.uid)
		if pi.id.Account != "" && !strings.HasPrefix(pi.id.Account, "uid ") {
			pi.user = pi.id.Account // directory accounts resolved through NSS (SSSD, winbind)
		}
		if pi.ppid > 0 {
			pi.parent = exePath(pi.ppid)
			if pc := cmdline(pi.ppid); pc != "" && pi.cmdline == "" {
				pi.cmdline = "(parent) " + pc
			}
		}
		if pi.exe == "" && ps.name != "" {
			// already exited (zombie): the kernel still exposes its name and parent
			pi.exe = ps.name + " (terminé)"
		}
	}
	if id := containerID(pid); id != "" {
		pi.container, pi.pod = id[:12], podOf(id)
	}
	// loginuid: the human account behind sudo/su
	if au := readTrim(fmt.Sprintf("/proc/%d/loginuid", pid)); au != "" && au != "4294967295" {
		pi.auid = userName(au)
	}
	if pi.id != nil && pi.id.Human != "" {
		pi.auid = pi.id.Human
	}
	if pi.auid != pi.user && pi.auid != "" {
		pi.user = pi.auid + " → " + pi.user
	}
	return pi
}

func processes() ([]map[string]any, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	bt := bootTime()
	var out []map[string]any
	for _, e := range ents {
		pid, err := strconv.ParseInt(e.Name(), 10, 64)
		if err != nil {
			continue
		}
		ps, err := readProc(pid)
		if err != nil {
			continue
		}
		out = append(out, map[string]any{"pid": fmt.Sprint(pid), "parent": fmt.Sprint(ps.ppid), "name": ps.name, "path": exePath(pid),
			"cmdline": cmdline(pid), "uid": ps.uid, "start_time": fmt.Sprint(bt + ps.start)})
	}
	return out, nil
}

// ---------------------------------------------------------------- sessions (utmp/wtmp)

func utmpRows(path string, onlyUsers bool) ([]map[string]any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	const sz = 384
	var out []map[string]any
	for off := 0; off+sz <= len(b); off += sz {
		r := b[off : off+sz]
		typ := int16(binary.LittleEndian.Uint16(r[0:2]))
		if onlyUsers && typ != 7 {
			continue
		}
		if typ != 7 && typ != 8 && typ != 1 && typ != 2 {
			continue
		}
		cstr := func(x []byte) string {
			if i := bytes.IndexByte(x, 0); i >= 0 {
				x = x[:i]
			}
			return string(x)
		}
		pid := int32(binary.LittleEndian.Uint32(r[4:8]))
		out = append(out, map[string]any{"type": fmt.Sprint(typ), "pid": fmt.Sprint(pid), "tty": cstr(r[8:40]), "user": cstr(r[44:76]), "username": cstr(r[44:76]),
			"host": cstr(r[76:332]), "time": fmt.Sprint(int32(binary.LittleEndian.Uint32(r[340:344])))})
	}
	return out, nil
}

func loggedInUsers() ([]map[string]any, error) {
	for _, p := range []string{"/run/utmp", "/var/run/utmp"} {
		if rows, err := utmpRows(p, true); err == nil {
			return rows, nil
		}
	}
	return []map[string]any{}, nil
}

func lastLogins() ([]map[string]any, error) {
	rows, err := utmpRows("/var/log/wtmp", false)
	if err != nil {
		return []map[string]any{}, nil
	}
	var out []map[string]any
	for i := len(rows) - 1; i >= 0 && len(out) < 50; i-- {
		if rows[i]["type"] == "7" {
			out = append(out, rows[i])
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- listening ports

func socketOwners() map[string]int64 {
	m := map[string]int64{}
	procs, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range procs {
		l, err := os.Readlink(fd)
		if err != nil || !strings.HasPrefix(l, "socket:[") {
			continue
		}
		pid, _ := strconv.ParseInt(strings.Split(fd, "/")[2], 10, 64)
		m[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = pid
	}
	return m
}

func hexIP(h string) string {
	b := make([]byte, len(h)/2)
	for i := range b {
		v, _ := strconv.ParseUint(h[2*i:2*i+2], 16, 8)
		b[i] = byte(v)
	}
	// /proc/net stores 32-bit words in host (little endian) order
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	return net.IP(b).String()
}

func listeningPorts() ([]map[string]any, error) {
	owners := socketOwners()
	names := map[int64]string{}
	var out []map[string]any
	for _, f := range []struct{ file, proto string }{{"/proc/net/tcp", "6"}, {"/proc/net/tcp6", "6"}, {"/proc/net/udp", "17"}, {"/proc/net/udp6", "17"}} {
		b, err := os.ReadFile(f.file)
		if err != nil {
			continue
		}
		for i, l := range strings.Split(string(b), "\n") {
			fs := strings.Fields(l)
			if i == 0 || len(fs) < 10 {
				continue
			}
			if f.proto == "6" && fs[3] != "0A" {
				continue // not LISTEN
			}
			if f.proto == "17" && fs[3] != "07" {
				continue
			}
			ip, port, _ := strings.Cut(fs[1], ":")
			p, _ := strconv.ParseInt(port, 16, 64)
			pid := owners[fs[9]]
			if _, ok := names[pid]; !ok && pid > 0 {
				if ps, err := readProc(pid); err == nil {
					names[pid] = ps.name
				}
			}
			out = append(out, map[string]any{"port": fmt.Sprint(p), "address": hexIP(ip), "protocol": f.proto, "pid": fmt.Sprint(pid), "name": names[pid], "path": exePath(pid)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return toInt(out[i]["port"]) < toInt(out[j]["port"]) })
	return out, nil
}

func localUsers() ([]map[string]any, error) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Split(sc.Text(), ":")
		if len(fs) >= 7 {
			out = append(out, map[string]any{"username": fs[0], "uid": fs[2], "gid": fs[3], "description": fs[4], "directory": fs[5], "shell": fs[6]})
		}
	}
	return out, nil
}

func registryRows([]pathCond) ([]map[string]any, error) {
	return nil, errors.New("registre : Windows uniquement")
}

var reContainer = regexp.MustCompile(`(?:docker|cri-containerd|crio|libpod|containerd)[-/:]([0-9a-f]{64})|/([0-9a-f]{64})(?:\.scope)?$`)

// containerOf returns the container id (Docker, containerd, CRI-O, Podman).
func containerOf(pid int64) string {
	if id := containerID(pid); id != "" {
		return id[:12]
	}
	return ""
}

// containerID returns the full container id of a process (cgroup).
func containerID(pid int64) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if m := reContainer.FindStringSubmatch(l); m != nil {
			return m[1] + m[2]
		}
	}
	return ""
}
