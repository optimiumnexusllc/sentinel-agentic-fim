// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: configuration assessment, Linux tests.

package agent

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func evalPlatform(env *scmEnv, c SCMCheck) SCMResult {
	switch c.Kind {
	case "file_mode":
		return evalFileMode(c)
	case "sysctl":
		p := "/proc/sys/" + strings.ReplaceAll(c.Path, ".", "/")
		b, err := os.ReadFile(p)
		if err != nil {
			return absent(c, c.Path)
		}
		v := strings.Join(strings.Fields(string(b)), " ")
		return compareResult(c, v, c.Path+" = "+v)
	case "mount":
		if _, ok := mountOptions(c.Path); ok {
			return SCMResult{Status: "pass", Evidence: c.Path + " est une partition distincte"}
		}
		return absent(c, "partition "+c.Path)
	case "mount_option":
		opts, ok := mountOptions(c.Path)
		if !ok {
			return absent(c, "partition "+c.Path)
		}
		for _, o := range strings.Split(opts, ",") {
			if o == c.Value {
				return SCMResult{Status: "pass", Evidence: c.Path + " monté avec " + c.Value}
			}
		}
		return SCMResult{Status: "fail", Evidence: c.Path + " monté sans " + c.Value + " (" + opts + ")"}
	case "kmod_disabled":
		return evalKmod(c)
	case "service_disabled", "service_enabled":
		return evalUnit(c)
	case "package_absent", "package_installed":
		return evalPackage(env, c)
	case "passwd_uid0":
		lines, err := configLines("/etc/passwd")
		if err != nil {
			return SCMResult{Status: "error", Evidence: err.Error()}
		}
		var bad []string
		for _, l := range lines {
			f := strings.Split(l, ":")
			if len(f) > 3 && f[2] == "0" && f[0] != "root" {
				bad = append(bad, f[0])
			}
		}
		if len(bad) > 0 {
			return SCMResult{Status: "fail", Evidence: "UID 0 : " + strings.Join(bad, ", ")}
		}
		return SCMResult{Status: "pass", Evidence: "seul root a l'UID 0"}
	case "shadow_empty":
		lines, err := configLines("/etc/shadow")
		if err != nil {
			return SCMResult{Status: "error", Evidence: err.Error()}
		}
		var bad []string
		for _, l := range lines {
			if f := strings.Split(l, ":"); len(f) > 1 && f[1] == "" {
				bad = append(bad, f[0])
			}
		}
		if len(bad) > 0 {
			return SCMResult{Status: "fail", Evidence: "sans mot de passe : " + strings.Join(bad, ", ")}
		}
		return SCMResult{Status: "pass", Evidence: "aucun compte sans mot de passe"}
	case "registry", "secpol", "audit_policy":
		return SCMResult{Status: "na", Evidence: "contrôle Windows"}
	}
	return SCMResult{Status: "error", Evidence: "type de contrôle inconnu : " + c.Kind}
}

func idAllowed(list string, id uint32) bool {
	if list == "" {
		return true
	}
	for _, x := range strings.Split(list, ",") {
		if strings.TrimSpace(x) == strconv.FormatUint(uint64(id), 10) {
			return true
		}
	}
	return false
}

func evalFileMode(c SCMCheck) SCMResult {
	files := globAll(c.Path)
	if len(files) == 0 {
		return absent(c, c.Path)
	}
	max, err := strconv.ParseUint(nzStr(c.Value, "7777"), 8, 32)
	if err != nil {
		return SCMResult{Status: "error", Evidence: "mode attendu invalide"}
	}
	var ev []string
	ok := true
	for _, f := range files {
		var st syscall.Stat_t
		if err := syscall.Stat(f, &st); err != nil {
			continue
		}
		mode := uint64(st.Mode) & 0o7777
		line := fmt.Sprintf("%s %04o %d:%d", f, mode, st.Uid, st.Gid)
		if mode&^max != 0 {
			ok = false
			line += fmt.Sprintf(" (mode > %04o)", max)
		}
		if !idAllowed(c.Owner, st.Uid) {
			ok = false
			line += " (propriétaire)"
		}
		if !idAllowed(c.Group, st.Gid) {
			ok = false
			line += " (groupe)"
		}
		ev = append(ev, line)
	}
	if ok {
		return SCMResult{Status: "pass", Evidence: strings.Join(ev, " ; ")}
	}
	return SCMResult{Status: "fail", Evidence: strings.Join(ev, " ; ")}
}

// mountOptions returns the options of a mount point (the last mount wins).
func mountOptions(point string) (string, bool) {
	f, err := os.Open("/proc/self/mounts")
	if err != nil {
		return "", false
	}
	defer f.Close()
	opts, found := "", false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) >= 4 && fl[1] == point {
			opts, found = fl[3], true
		}
	}
	return opts, found
}

func evalKmod(c SCMCheck) SCMResult {
	mod := c.Path
	norm := strings.ReplaceAll(mod, "-", "_")
	if b, err := os.ReadFile("/proc/modules"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) > 0 && f[0] == norm {
				return SCMResult{Status: "fail", Evidence: "module " + mod + " chargé"}
			}
		}
	}
	disabled, black := false, false
	for _, f := range globAll("/etc/modprobe.d/*.conf,/usr/lib/modprobe.d/*.conf,/lib/modprobe.d/*.conf,/run/modprobe.d/*.conf") {
		lines, _ := configLines(f)
		for _, l := range lines {
			fl := strings.Fields(l)
			if len(fl) >= 3 && fl[0] == "install" && strings.ReplaceAll(fl[1], "-", "_") == norm && (strings.HasSuffix(fl[2], "/false") || strings.HasSuffix(fl[2], "/true")) {
				disabled = true
			}
			if len(fl) >= 2 && fl[0] == "blacklist" && strings.ReplaceAll(fl[1], "-", "_") == norm {
				black = true
			}
		}
	}
	if disabled && black {
		return SCMResult{Status: "pass", Evidence: "module " + mod + " désactivé et sur liste noire"}
	}
	var u syscall.Utsname
	syscall.Uname(&u)
	rel := charsToString(u.Release[:])
	present := false
	filepath.Walk("/lib/modules/"+rel+"/kernel", func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			b := strings.ReplaceAll(strings.SplitN(fi.Name(), ".ko", 2)[0], "-", "_")
			if b == norm && strings.Contains(fi.Name(), ".ko") {
				present = true
				return filepath.SkipAll
			}
		}
		return nil
	})
	if !present {
		return SCMResult{Status: "pass", Evidence: "module " + mod + " absent du noyau " + rel}
	}
	return SCMResult{Status: "fail", Evidence: fmt.Sprintf("module %s chargeable (install /bin/false : %v, blacklist : %v)", mod, disabled, black)}
}

func charsToString[T int8 | uint8](ca []T) string {
	b := make([]byte, 0, len(ca))
	for _, c := range ca {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

var unitDirs = []string{"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"}

// unitState: masked, enabled, disabled, absent (from the unit files: no
// systemctl call).
func unitState(unit string) string {
	exists := false
	for _, d := range unitDirs {
		p := filepath.Join(d, unit)
		if t, err := os.Readlink(p); err == nil && t == "/dev/null" {
			return "masked"
		}
		if _, err := os.Stat(p); err == nil {
			exists = true
		}
	}
	if !exists {
		return "absent"
	}
	for _, d := range []string{"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		m, _ := filepath.Glob(filepath.Join(d, "*.wants", unit))
		if len(m) > 0 {
			return "enabled"
		}
	}
	return "disabled"
}

func evalUnit(c SCMCheck) SCMResult {
	var ev []string
	any := false
	for _, u := range strings.Split(c.Path, "|") {
		st := unitState(u)
		ev = append(ev, u+" : "+st)
		if c.Kind == "service_enabled" && st == "enabled" {
			return SCMResult{Status: "pass", Evidence: u + " activé"}
		}
		if c.Kind == "service_disabled" && st == "enabled" {
			return SCMResult{Status: "fail", Evidence: u + " activé au démarrage"}
		}
		any = any || st != "absent"
	}
	if c.Kind == "service_enabled" {
		if !any {
			return absent(c, strings.ReplaceAll(c.Path, "|", " / "))
		}
		return SCMResult{Status: "fail", Evidence: strings.Join(ev, ", ")}
	}
	return SCMResult{Status: "pass", Evidence: strings.Join(ev, ", ")}
}

// installedPackages reads dpkg's status, or asks rpm (one call per run).
func installedPackages(env *scmEnv) map[string]bool {
	if m, ok := env.cache["pkgs"].(map[string]bool); ok {
		return m
	}
	m := map[string]bool{}
	if f, err := os.Open("/var/lib/dpkg/status"); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 4<<20)
		pkg := ""
		for sc.Scan() {
			l := sc.Text()
			switch {
			case strings.HasPrefix(l, "Package: "):
				pkg = strings.TrimSpace(l[9:])
			case strings.HasPrefix(l, "Status: ") && strings.HasSuffix(l, " installed"):
				m[pkg] = true
			}
		}
		f.Close()
	} else if rpm, err := exec.LookPath("rpm"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		out, _ := exec.CommandContext(ctx, rpm, "-qa", "--qf", "%{NAME}\n").Output()
		cancel()
		for _, l := range strings.Split(string(out), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				m[l] = true
			}
		}
	}
	env.cache["pkgs"] = m
	return m
}

func evalPackage(env *scmEnv, c SCMCheck) SCMResult {
	m := installedPackages(env)
	if len(m) == 0 {
		return SCMResult{Status: "na", Evidence: "base de paquets illisible"}
	}
	for _, p := range strings.Split(c.Path, "|") {
		if m[p] {
			if c.Kind == "package_absent" {
				return SCMResult{Status: "fail", Evidence: "paquet " + p + " installé"}
			}
			return SCMResult{Status: "pass", Evidence: "paquet " + p + " installé"}
		}
	}
	if c.Kind == "package_absent" {
		return SCMResult{Status: "pass", Evidence: "non installé : " + strings.ReplaceAll(c.Path, "|", ", ")}
	}
	return absent(c, "paquet "+strings.ReplaceAll(c.Path, "|", " / "))
}
