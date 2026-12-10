// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// account resolution: /etc/passwd (local), then NSS (getent: SSSD, winbind,
// nslcd → Active Directory, FreeIPA, LDAP), classified by origin.

type acctInfo struct{ name, kind, domain string }

var acctCache = struct {
	sync.Mutex
	m map[string]acctInfo
}{m: map[string]acctInfo{}}

var uidMin = func() int {
	if b, err := os.ReadFile("/etc/login.defs"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) == 2 && f[0] == "UID_MIN" {
				if n, err := strconv.Atoi(f[1]); err == nil {
					return n
				}
			}
		}
	}
	return 1000
}()

// directoryProvider tells how non-local accounts are served: "ad" (SSSD
// id_provider=ad, winbind, realmd), "ldap" (SSSD ldap/ipa, nslcd) or "".
func directoryProvider() (string, string) {
	if b, err := os.ReadFile("/etc/sssd/sssd.conf"); err == nil {
		s := string(b)
		dom := ""
		if m := regexp.MustCompile(`(?m)^\s*\[domain/([^\]]+)\]`).FindStringSubmatch(s); m != nil {
			dom = m[1]
		}
		if m := regexp.MustCompile(`(?m)^\s*ad_domain\s*=\s*(\S+)`).FindStringSubmatch(s); m != nil {
			dom = m[1]
		}
		if regexp.MustCompile(`(?m)^\s*id_provider\s*=\s*ad\b`).MatchString(s) {
			return "ad", dom
		}
		if regexp.MustCompile(`(?m)^\s*id_provider\s*=\s*(ldap|ipa)\b`).MatchString(s) {
			return "ldap", dom
		}
	}
	if b, err := os.ReadFile("/etc/samba/smb.conf"); err == nil && regexp.MustCompile(`(?mi)^\s*security\s*=\s*ads`).Match(b) {
		dom := ""
		if m := regexp.MustCompile(`(?mi)^\s*realm\s*=\s*(\S+)`).FindSubmatch(b); m != nil {
			dom = string(m[1])
		}
		return "ad", dom
	}
	if _, err := os.Stat("/etc/nslcd.conf"); err == nil {
		return "ldap", ""
	}
	return "", ""
}

var dirProvOnce sync.Once
var dirProv, dirProvDomain string

func lookupAccount(uid string) acctInfo {
	if uid == "" || uid == "4294967295" {
		return acctInfo{}
	}
	acctCache.Lock()
	if a, ok := acctCache.m[uid]; ok {
		acctCache.Unlock()
		return a
	}
	acctCache.Unlock()
	a := acctInfo{}
	n, _ := strconv.Atoi(uid)
	if f, err := os.Open("/etc/passwd"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fs := strings.Split(sc.Text(), ":")
			if len(fs) > 6 && fs[2] == uid {
				a.name = fs[0]
				switch {
				case n == 0:
					a.kind = "local" // root: local administrator
				case n < uidMin || strings.HasSuffix(fs[6], "nologin") || strings.HasSuffix(fs[6], "/false"):
					a.kind = "service"
				default:
					a.kind = "local"
				}
				break
			}
		}
		f.Close()
	}
	if a.name == "" { // not local: ask NSS (SSSD, winbind, nslcd)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		out, err := exec.CommandContext(ctx, "getent", "passwd", uid).Output()
		cancel()
		if err == nil {
			if fs := strings.Split(strings.TrimSpace(string(out)), ":"); len(fs) > 2 && fs[0] != "" {
				a.name = fs[0]
				dirProvOnce.Do(func() { dirProv, dirProvDomain = directoryProvider() })
				a.kind, a.domain = "directory", dirProvDomain
				if dirProv == "ad" {
					a.kind = "domain"
				}
				if _, d, ok := strings.Cut(a.name, "@"); ok { // SSSD fully qualified names
					a.domain, a.kind = d, "domain"
					if dirProv == "ldap" {
						a.kind = "directory"
					}
				} else if d, _, ok := strings.Cut(a.name, `\`); ok { // winbind DOMAIN\user
					a.domain, a.kind = d, "domain"
				}
			}
		}
	}
	if a.name == "" {
		a = acctInfo{name: "uid " + uid, kind: "unknown"}
	}
	acctCache.Lock()
	if len(acctCache.m) > 10000 {
		acctCache.m = map[string]acctInfo{}
	}
	acctCache.m[uid] = a
	acctCache.Unlock()
	return a
}

var reSession = regexp.MustCompile(`/session-([A-Za-z0-9]+)\.scope`)
var reUnit = regexp.MustCompile(`/system\.slice/(?:[^/]+\.slice/)?([^/]+\.(?:service|scope))`)

// logindSession reads the systemd-logind record of a session.
func logindSession(id string) map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile("/run/systemd/sessions/" + id)
	if err != nil {
		return nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	return m
}

func procEnv(pid int64, keys ...string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile("/proc/" + strconv.FormatInt(pid, 10) + "/environ")
	if err != nil {
		return out
	}
	for _, kv := range strings.Split(string(b), "\x00") {
		for _, k := range keys {
			if strings.HasPrefix(kv, k+"=") {
				out[k] = kv[len(k)+1:]
			}
		}
	}
	return out
}

var elevators = map[string]bool{"sudo": true, "su": true, "pkexec": true, "doas": true, "run0": true, "sudo-rs": true}

// linuxIdentity describes the account and session of a process.
func linuxIdentity(pid int64, uid string) *Identity {
	id := &Identity{ID: uid}
	acc := lookupAccount(uid)
	id.Account, id.Kind, id.Domain = acc.name, acc.kind, acc.domain
	if strings.Contains(acc.name, "@") {
		id.UPN = acc.name
	}
	ps := strconv.FormatInt(pid, 10)
	// human behind elevation
	if au := readTrim("/proc/" + ps + "/loginuid"); au != "" && au != "4294967295" && au != uid {
		h := lookupAccount(au)
		id.Human, id.HumanKind = h.name, h.kind
	}
	for p, i := pid, 0; p > 1 && i < 12; i++ {
		st, err := readProc(p)
		if err != nil {
			break
		}
		if elevators[st.name] {
			id.Elevation = strings.TrimSuffix(st.name, "-rs")
			// The account that ran sudo/su/pkexec is the real author: read from
			// the elevator's parent, which outlives even a very brief child.
			if inv, err := readProc(st.ppid); err == nil && inv.uid != "" && inv.uid != uid && inv.uid != "0" {
				h := lookupAccount(inv.uid)
				id.Human, id.HumanKind = h.name, h.kind
			}
			break
		}
		p = st.ppid
	}
	// session: logind (precise: service, remote host, tty), else systemd unit
	cg, _ := os.ReadFile("/proc/" + ps + "/cgroup")
	if m := reSession.FindSubmatch(cg); m != nil {
		id.Session = string(m[1])
		if s := logindSession(id.Session); s != nil {
			id.TTY = s["TTY"]
			if s["REMOTE_HOST"] != "" {
				id.Remote = s["REMOTE_HOST"]
			}
			if us, err := strconv.ParseInt(s["REALTIME"], 10, 64); err == nil && us > 0 {
				id.LogonTime = us / 1e6
			}
			svc := s["SERVICE"]
			switch {
			case svc == "sshd":
				id.Logon = "ssh"
			case svc == "xrdp-sesman" || svc == "xrdp":
				id.Logon = "rdp"
			case svc == "login" || svc == "getty" || strings.HasPrefix(id.TTY, "tty"):
				id.Logon = "console"
			case svc == "gdm-password" || svc == "gdm-autologin" || svc == "lightdm" || svc == "sddm" || s["TYPE"] == "x11" || s["TYPE"] == "wayland":
				id.Logon = "graphical"
			case svc == "crond" || svc == "cron":
				id.Logon = "cron"
			case svc == "su" || svc == "su-l" || svc == "sudo" || svc == "sudo-i":
				id.Logon = "console"
			case s["REMOTE"] == "1":
				id.Logon = "network"
			default:
				id.Logon = nzs(svc, "session")
			}
		}
	} else if m := reUnit.FindSubmatch(cg); m != nil {
		id.Service = string(m[1])
		switch {
		case strings.HasPrefix(id.Service, "cron") || strings.HasPrefix(id.Service, "crond"):
			id.Logon = "cron"
		case strings.HasPrefix(id.Service, "sshd"):
			id.Logon = "ssh"
		default:
			id.Logon = "service"
		}
	}
	// SSH without logind (containers, minimal hosts): the client address is in the environment
	env := procEnv(pid, "SSH_CONNECTION", "SSH_CLIENT", "SUDO_USER", "SUDO_UID")
	if c := nzs(env["SSH_CONNECTION"], env["SSH_CLIENT"]); c != "" {
		if f := strings.Fields(c); len(f) > 0 {
			if id.Remote == "" {
				id.Remote = f[0]
			}
			if id.Logon == "" || id.Logon == "session" {
				id.Logon = "ssh"
			}
		}
	}
	// The account that authenticated to the nearest sudo is the most precise
	// author (nested sudo / su chains); the login uid remains the fallback.
	if su := env["SUDO_USER"]; su != "" && su != acc.name && su != "root" {
		id.Human, id.HumanKind = su, ""
		if suid := env["SUDO_UID"]; suid != "" {
			if h := lookupAccount(suid); h.name == su || strings.HasPrefix(h.name, su+"@") || strings.HasSuffix(h.name, `\`+su) {
				id.Human, id.HumanKind = h.name, h.kind
			}
		}
		if id.HumanKind == "" {
			id.HumanKind = "unknown"
		}
	}
	return id
}
