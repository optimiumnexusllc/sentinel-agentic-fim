package agent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSCMCompare(t *testing.T) {
	for _, c := range []struct {
		op, got, want string
		ok            bool
	}{
		{"eq", "no", "no", true}, {"eq", "No", "no", true}, {"eq", "2", "2", true}, {"eq", "1", "2", false},
		{"ne", "none", "none", false}, {"ne", "/etc/issue.net", "none", true},
		{"le", "4", "4", true}, {"le", "6", "4", false}, {"ge", "14", "14", true},
		{"range", "60", "1-60", true}, {"range", "1m", "1-60", true}, {"range", "2m", "1-60", false}, {"range", "0", "1-900", false},
		{"in", "VERBOSE", "INFO,VERBOSE", true}, {"in", "DEBUG", "INFO,VERBOSE", false},
		{"maskge", "027", "027", true}, {"maskge", "077", "027", true}, {"maskge", "022", "027", false},
		{"contains", "*S-1-5-32-546,*S-1-5-32-544", "*S-1-5-32-546", true}, {"contains", "*S-1-5-32-544", "*S-1-5-32-546", false},
		{"subset", "*S-1-5-32-544", "*S-1-5-32-544,*S-1-5-32-551", true}, {"subset", "*S-1-5-32-544,*S-1-1-0", "*S-1-5-32-544", false}, {"subset", "", "*S-1-5-32-544", true},
		{"empty", "", "", true}, {"empty", "x", "", false}, {"notempty", "Accès réservé", "", true},
		{"match", "10:30:60", `^([1-9]|10):([0-9]|[1-2][0-9]|30):([1-9]|[1-5][0-9]|60)$`, true}, {"match", "10:30:100", `^([1-9]|10):([0-9]|[1-2][0-9]|30):([1-9]|[1-5][0-9]|60)$`, false},
	} {
		if got := compare(c.op, c.got, c.want); got != c.ok {
			t.Errorf("compare(%s, %q, %q) = %v", c.op, c.got, c.want, got)
		}
	}
}

func TestSCMFileChecks(t *testing.T) {
	d := t.TempDir()
	w := func(name, body string) string {
		p := filepath.Join(d, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
		return p
	}
	main := w("ssh/sshd_config", "# comment\nInclude sshd_config.d/*.conf\nPermitRootLogin yes\nMaxAuthTries 3\nLoginGraceTime 2m\nMatch User backup\n  PermitRootLogin no\n")
	w("ssh/sshd_config.d/50-cloud.conf", "PermitRootLogin no\n")
	defs := w("login.defs", "PASS_MAX_DAYS 99999\nPASS_MAX_DAYS 90\nUMASK 027\n")
	limits := w("limits.conf", "#* hard core 0\n*   hard   core   0\n")
	issue := w("issue.net", "Accès réservé \\s\n")

	as := &Assessment{Checks: []SCMCheck{
		{ID: "root", Kind: "sshd", Path: main, Name: "PermitRootLogin", Op: "eq", Value: "no", Default: "prohibit-password"}, // Include wins (first occurrence)
		{ID: "tries", Kind: "sshd", Path: main, Name: "MaxAuthTries", Op: "le", Value: "4", Default: "6"},
		{ID: "grace", Kind: "sshd", Path: main, Name: "LoginGraceTime", Op: "range", Value: "1-60", Default: "120"},
		{ID: "x11", Kind: "sshd", Path: main, Name: "X11Forwarding", Op: "eq", Value: "no", Default: "no"},
		{ID: "maxdays", Kind: "file_value", Path: defs, Name: "PASS_MAX_DAYS", Op: "range", Value: "1-365", Default: "99999"}, // last occurrence wins
		{ID: "umask", Kind: "file_value", Path: defs, Name: "UMASK", Op: "maskge", Value: "027", Default: "022"},
		{ID: "mindays", Kind: "file_value", Path: defs, Name: "PASS_MIN_DAYS", Op: "ge", Value: "1", Default: "0"},
		{ID: "core", Kind: "file_line", Path: limits + "," + filepath.Join(d, "limits.d/*.conf"), Pattern: `^\*\s+hard\s+core\s+0\b`, Op: "match"},
		{ID: "issue", Kind: "file_line", Path: issue, Pattern: `\\[mrsv]`, Op: "nomatch", Missing: "pass"},
		{ID: "noissue", Kind: "file_line", Path: filepath.Join(d, "absent"), Pattern: `x`, Op: "nomatch", Missing: "pass"},
		{ID: "missing", Kind: "file_value", Path: filepath.Join(d, "absent.conf"), Name: "minlen", Op: "ge", Value: "14", Missing: "na"},
		{ID: "exists", Kind: "file_exists", Path: defs},
		{ID: "unknown", Kind: "nope"},
	}}
	want := map[string]string{"root": "pass", "tries": "pass", "grace": "fail", "x11": "pass", "maxdays": "pass", "umask": "pass", "mindays": "fail",
		"core": "pass", "issue": "fail", "noissue": "pass", "missing": "na", "exists": "pass", "unknown": "error"}
	if runtime.GOOS == "linux" {
		as.Checks = append(as.Checks,
			SCMCheck{ID: "mode", Kind: "file_mode", Path: defs, Value: "0600"},
			SCMCheck{ID: "mode2", Kind: "file_mode", Path: defs, Value: "0644", Owner: "0,1,2,3,4,5,6,7,8,9,10,1000,1001," + itoa(os.Getuid())},
			SCMCheck{ID: "aslr", Kind: "sysctl", Path: "kernel.randomize_va_space", Op: "in", Value: "0,1,2"},
			SCMCheck{ID: "nosysctl", Kind: "sysctl", Path: "kernel.does_not_exist", Op: "eq", Value: "1", Missing: "na"},
			SCMCheck{ID: "proc", Kind: "mount", Path: "/proc"},
			SCMCheck{ID: "nomount", Kind: "mount", Path: "/does/not/exist", Missing: "na"},
			SCMCheck{ID: "uid0", Kind: "passwd_uid0"},
			SCMCheck{ID: "svc", Kind: "service_disabled", Path: "saf-does-not-exist.service"},
			SCMCheck{ID: "reg", Kind: "registry", Path: `HKLM\X`, Name: "y"},
		)
		for k, v := range map[string]string{"mode": "fail", "mode2": "pass", "aslr": "pass", "nosysctl": "na", "proc": "pass", "nomount": "na", "uid0": "pass", "svc": "pass", "reg": "na"} {
			want[k] = v
		}
	}
	res := RunAssessment(context.Background(), as)
	if len(res) != len(as.Checks) {
		t.Fatalf("%d résultats pour %d contrôles", len(res), len(as.Checks))
	}
	for _, r := range res {
		if r.Status != want[r.ID] {
			t.Errorf("%s : %s (%s), attendu %s", r.ID, r.Status, r.Evidence, want[r.ID])
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for ; i > 0; i /= 10 {
		s = string(rune('0'+i%10)) + s
	}
	return s
}
