// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: configuration assessment, Windows tests
// (registry, local security policy, advanced audit policy).

package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

func evalPlatform(env *scmEnv, c SCMCheck) SCMResult {
	switch c.Kind {
	case "registry":
		return evalRegistry(c)
	case "secpol":
		pol, err := securityPolicy(env)
		if err != nil {
			return SCMResult{Status: "error", Evidence: "export de la stratégie de sécurité : " + err.Error()}
		}
		v, ok := pol[strings.ToLower(c.Name)]
		if !ok {
			if c.Default != "" || c.Op == "empty" || c.Op == "subset" {
				return compareResult(c, c.Default, c.Name+" non défini")
			}
			return absent(c, c.Name)
		}
		return compareResult(c, v, c.Name+" = "+v)
	case "audit_policy":
		return evalAuditPolicy(c)
	case "file_mode", "sysctl", "mount", "mount_option", "kmod_disabled", "service_disabled", "service_enabled",
		"package_absent", "package_installed", "passwd_uid0", "shadow_empty":
		return SCMResult{Status: "na", Evidence: "contrôle Linux"}
	}
	return SCMResult{Status: "error", Evidence: "type de contrôle inconnu : " + c.Kind}
}

func evalRegistry(c SCMCheck) SCMResult {
	for _, key := range strings.Split(c.Path, "|") {
		h, err := regOpen(key)
		if err != nil {
			continue
		}
		v, _, err := regValue(h, c.Name)
		syscall.RegCloseKey(h)
		if err != nil {
			continue
		}
		return compareResult(c, v, fmt.Sprintf(`%s\%s = %s`, key, c.Name, v))
	}
	if c.Default != "" {
		return compareResult(c, c.Default, c.Name+" non défini : valeur par défaut "+c.Default)
	}
	return absent(c, c.Name)
}

// securityPolicy exports the local security policy once per run (secedit,
// read only) and indexes every key of every section.
func securityPolicy(env *scmEnv) (map[string]string, error) {
	if m, ok := env.cache["secpol"].(map[string]string); ok {
		return m, nil
	}
	if err, ok := env.cache["secpol_err"].(error); ok {
		return nil, err
	}
	m, err := exportSecPol()
	if err != nil {
		env.cache["secpol_err"] = err
		return nil, err
	}
	env.cache["secpol"] = m
	return m, nil
}

func exportSecPol() (map[string]string, error) {
	dir, err := os.MkdirTemp("", "saf-scm")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "secpol.inf")
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "secedit.exe")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "/export", "/cfg", out, "/areas", "SECURITYPOLICY", "USER_RIGHTS", "/quiet")
	cmd.Dir = dir
	if b, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%v %s", err, strings.TrimSpace(string(b)))
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		return nil, err
	}
	return parseSecPol(raw), nil
}

// parseSecPol decodes the UTF-16 INF written by secedit.
func parseSecPol(raw []byte) map[string]string {
	txt := string(raw)
	if len(raw) >= 2 && raw[0] == 0xff && raw[1] == 0xfe {
		u := make([]uint16, (len(raw)-2)/2)
		for i := range u {
			u[i] = uint16(raw[2+2*i]) | uint16(raw[3+2*i])<<8
		}
		txt = string(utf16.Decode(u))
	}
	m := map[string]string{}
	for _, l := range strings.Split(txt, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "[") || strings.HasPrefix(l, ";") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		// [Registry Values]: "4,1" (type,value) -> value
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(k)), "MACHINE\\") {
			if _, val, ok := strings.Cut(v, ","); ok {
				v = val
			}
		}
		m[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(v, `"`)
	}
	return m
}

var (
	scmAdvapi       = syscall.NewLazyDLL("advapi32.dll")
	procAuditQuery  = scmAdvapi.NewProc("AuditQuerySystemPolicy")
	procAuditFree   = scmAdvapi.NewProc("AuditFree")
	auditSuccess    = uint32(1)
	auditFailure    = uint32(2)
	auditInclusions = map[string]uint32{"success": 1, "failure": 2, "success_and_failure": 3}
)

type winGUID struct {
	D1 uint32
	D2 uint16
	D3 uint16
	D4 [8]byte
}

type auditPolicyInformation struct {
	Sub  winGUID
	Info uint32
	Cat  winGUID
}

func parseGUID(s string) (winGUID, error) {
	var g winGUID
	h := strings.NewReplacer("{", "", "}", "", "-", "").Replace(s)
	if len(h) != 32 {
		return g, fmt.Errorf("GUID invalide")
	}
	d1, err1 := strconv.ParseUint(h[0:8], 16, 32)
	d2, err2 := strconv.ParseUint(h[8:12], 16, 16)
	d3, err3 := strconv.ParseUint(h[12:16], 16, 16)
	if err1 != nil || err2 != nil || err3 != nil {
		return g, fmt.Errorf("GUID invalide")
	}
	g.D1, g.D2, g.D3 = uint32(d1), uint16(d2), uint16(d3)
	for i := 0; i < 8; i++ {
		b, err := strconv.ParseUint(h[16+2*i:18+2*i], 16, 8)
		if err != nil {
			return g, fmt.Errorf("GUID invalide")
		}
		g.D4[i] = byte(b)
	}
	return g, nil
}

// auditSetting reads the advanced audit policy of one subcategory (API, not
// the localized auditpol output).
func auditSetting(guid string) (uint32, error) {
	g, err := parseGUID(guid)
	if err != nil {
		return 0, err
	}
	var p *auditPolicyInformation
	r, _, e := procAuditQuery.Call(uintptr(unsafe.Pointer(&g)), 1, uintptr(unsafe.Pointer(&p)))
	if r == 0 || p == nil {
		return 0, e
	}
	info := p.Info
	procAuditFree.Call(uintptr(unsafe.Pointer(p)))
	return info, nil
}

func auditText(v uint32) string {
	switch v & 3 {
	case 3:
		return "succès et échec"
	case 1:
		return "succès"
	case 2:
		return "échec"
	}
	return "aucun audit"
}

func evalAuditPolicy(c SCMCheck) SCMResult {
	v, err := auditSetting(c.Name)
	if err != nil {
		// fallback: auditpol (same data, localized output)
		if auditpolFailureOf(c.Name) {
			v |= auditFailure
		}
		out, e2 := exec.Command("auditpol.exe", "/get", "/subcategory:"+c.Name, "/r").CombinedOutput()
		if e2 != nil {
			return SCMResult{Status: "error", Evidence: "lecture de la stratégie d'audit : " + err.Error()}
		}
		low := strings.ToLower(string(out))
		if strings.Contains(low, "success") || strings.Contains(low, "succès") {
			v |= auditSuccess
		}
	}
	want := auditInclusions[c.Value]
	ev := c.Path + " : " + auditText(v)
	if v&want == want {
		return SCMResult{Status: "pass", Evidence: ev}
	}
	return SCMResult{Status: "fail", Evidence: ev + " ; attendu " + auditText(want)}
}
