// Copyright (c) Optimium Nexus LLC. All rights reserved.

package preflight

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T, files map[string]string) string {
	root := t.TempDir()
	for p, v := range files {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if p == "/proc/config.gz" {
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			z.Write([]byte(v))
			z.Close()
			v = b.String()
		}
		os.WriteFile(full, []byte(v), 0o644)
	}
	return root
}

func status(r Report, id string) string {
	for _, c := range r.Checks {
		if c.ID == id {
			return c.Status
		}
	}
	return ""
}

func TestPreflightRHEL9(t *testing.T) {
	root := fixture(t, map[string]string{
		"/proc/sys/kernel/osrelease":        "5.14.0-427.13.1.el9_4.x86_64",
		"/proc/config.gz":                   "CONFIG_BPF_SYSCALL=y\nCONFIG_KPROBES=y\nCONFIG_KPROBE_EVENTS=y\nCONFIG_DEBUG_INFO_BTF=y\nCONFIG_BPF_KPROBE_OVERRIDE=y\nCONFIG_FUNCTION_ERROR_INJECTION=y\n",
		"/sys/kernel/btf/vmlinux":           "x",
		"/sys/kernel/tracing/kprobe_events": "",
		"/proc/kallsyms":                    "ffffffff81 T security_file_permission\nffffffff82 T other\n",
		"/sys/kernel/security/lockdown":     "[none] integrity confidentiality",
		"/sys/kernel/security/lsm":          "lockdown,capability,yama,selinux,bpf",
		"/sys/fs/cgroup/cgroup.controllers": "cpu io memory",
		"/var/run/sentinel-fim/sensor.sock": "",
		"/var/log/sentinel-fim/sensor.log":  "{}",
	})
	r := Run(Env{Root: root, Sock: "unix:///var/run/sentinel-fim/sensor.sock", EventLog: "/var/log/sentinel-fim/sensor.log"})
	if r.Monitoring != "ok" || r.Blocking != "ok" {
		t.Fatalf("%s", r.Text())
	}
}

func TestPreflightNoKprobes(t *testing.T) {
	// what this very sandbox looks like: no kprobes, no tracefs kprobe_events
	root := fixture(t, map[string]string{
		"/proc/sys/kernel/osrelease":    "4.4.0",
		"/boot/config-4.4.0":            "CONFIG_BPF_SYSCALL=y\n# CONFIG_KPROBES is not set\n",
		"/sys/kernel/tracing/README":    "",
		"/sys/kernel/security/lockdown": "none integrity [confidentiality]",
	})
	r := Run(Env{Root: root, Sock: "/nope"})
	if r.Monitoring != "impossible" || r.Blocking != "impossible" || status(r, "kprobes") != "fail" || status(r, "tracefs") != "fail" || status(r, "lockdown") != "fail" {
		t.Fatalf("%s", r.Text())
	}
	t.Log("\n" + r.Text())
}

func TestPreflightMonitorOnly(t *testing.T) {
	root := fixture(t, map[string]string{
		"/proc/sys/kernel/osrelease":              "5.15.0-105-generic",
		"/boot/config-5.15.0-105-generic":         "CONFIG_BPF_SYSCALL=y\nCONFIG_KPROBES=y\nCONFIG_KPROBE_EVENTS=y\nCONFIG_DEBUG_INFO_BTF=y\nCONFIG_BPF_LSM=y\n",
		"/sys/kernel/btf/vmlinux":                 "x",
		"/sys/kernel/debug/tracing/kprobe_events": "",
		"/sys/kernel/security/lsm":                "lockdown,capability,landlock,yama,apparmor",
		"/var/run/s.sock":                         "",
	})
	r := Run(Env{Root: root, Sock: "/var/run/s.sock"})
	if r.Monitoring != "ok" || r.Blocking != "impossible" || status(r, "blocking") != "warn" {
		t.Fatalf("%s", r.Text())
	}
}
