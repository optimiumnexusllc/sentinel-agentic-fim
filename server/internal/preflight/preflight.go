// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — eBPF sensor preflight.
//
// Answers, on a given Linux endpoint and before any acceptance test, the
// question "will the kernel sensor run here, and can it block?". The relay
// runs it at start-up and every 6 hours and reports it to the server; it can
// also be run by hand: sentinel-fim-relay -preflight.

package preflight

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Check struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"` // ok | warn | fail | unknown
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

type Report struct {
	At         time.Time `json:"at"`
	Kernel     string    `json:"kernel"`
	Monitoring string    `json:"monitoring"` // ok | degraded | impossible
	Blocking   string    `json:"blocking"`   // ok | impossible
	Checks     []Check   `json:"checks"`
}

// Env abstracts the filesystem so the checks can be unit-tested.
type Env struct {
	Root     string // "" on a real system, a fixture directory in tests
	Sock     string // sensor gRPC socket path
	EventLog string // sensor JSON export
	Ctl      string // sensorctl (tetra) path
	Policy   string // policy name expected to be loaded
}

func (e Env) p(path string) string { return filepath.Join(e.Root, path) }

func (e Env) read(path string) string {
	b, err := os.ReadFile(e.p(path))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (e Env) exists(path string) bool { _, err := os.Stat(e.p(path)); return err == nil }

// kernelConfig returns CONFIG_* values from /proc/config.gz or /boot/config-<rel>.
func (e Env) kernelConfig(rel string) (map[string]string, string) {
	var r io.Reader
	src := ""
	if f, err := os.Open(e.p("/proc/config.gz")); err == nil {
		defer f.Close()
		if gz, err := gzip.NewReader(f); err == nil {
			r, src = gz, "/proc/config.gz"
		}
	}
	if r == nil {
		if b, err := os.ReadFile(e.p("/boot/config-" + rel)); err == nil {
			r, src = bytes.NewReader(b), "/boot/config-"+rel
		}
	}
	if r == nil {
		return nil, ""
	}
	cfg := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		l := sc.Text()
		if k, v, ok := strings.Cut(l, "="); ok && strings.HasPrefix(k, "CONFIG_") {
			cfg[k] = v
		}
	}
	return cfg, src
}

func kver(rel string) (int, int) {
	f := strings.FieldsFunc(rel, func(r rune) bool { return r == '.' || r == '-' || r == '+' })
	if len(f) < 2 {
		return 0, 0
	}
	a, _ := strconv.Atoi(f[0])
	b, _ := strconv.Atoi(f[1])
	return a, b
}

func atLeast(rel string, maj, min int) bool {
	a, b := kver(rel)
	return a > maj || (a == maj && b >= min)
}

// Run executes every check.
func Run(e Env) Report {
	rep := Report{At: time.Now().UTC()}
	add := func(id, label, status, detail, fix string) {
		rep.Checks = append(rep.Checks, Check{id, label, status, detail, fix})
	}
	rel := e.read("/proc/sys/kernel/osrelease")
	rep.Kernel = rel
	switch {
	case rel == "":
		add("kernel", "Version du noyau", "unknown", "illisible", "")
	case atLeast(rel, 5, 4):
		add("kernel", "Version du noyau", "ok", rel, "")
	case atLeast(rel, 4, 19):
		add("kernel", "Version du noyau", "warn", rel+" : fonctionnalités réduites (5.4 ou plus recommandé)", "Mettre à jour vers un noyau 5.4+ (RHEL 8.6+, Ubuntu 20.04+, SLES 15 SP3+).")
	default:
		add("kernel", "Version du noyau", "fail", rel+" : trop ancien pour le capteur eBPF", "Noyau 4.19 minimum ; à défaut, utiliser le seul mode osquery/auditd.")
	}

	cfg, src := e.kernelConfig(rel)
	need := func(id, label, key, fix string, fatal bool) {
		if cfg == nil {
			add(id, label, "unknown", "configuration du noyau introuvable (/proc/config.gz, /boot/config-*)", "")
			return
		}
		switch cfg[key] {
		case "y":
			add(id, label, "ok", key+"=y ("+src+")", "")
		case "m":
			add(id, label, "ok", key+"=m (module)", "")
		default:
			st := "warn"
			if fatal {
				st = "fail"
			}
			add(id, label, st, key+" absent ("+src+")", fix)
		}
	}
	need("bpf", "eBPF (appel système bpf)", "CONFIG_BPF_SYSCALL", "Noyau compilé sans eBPF : capteur temps réel impossible.", true)
	need("kprobes", "Sondes noyau (kprobes)", "CONFIG_KPROBES", "Noyau compilé sans kprobes : capteur temps réel impossible (conteneurs gVisor, certains noyaux durcis).", true)
	need("kprobe_events", "Événements kprobe", "CONFIG_KPROBE_EVENTS", "Activer CONFIG_KPROBE_EVENTS.", true)
	need("btf_cfg", "Informations de type (BTF)", "CONFIG_DEBUG_INFO_BTF", "Sans BTF intégré, fournir un fichier BTF au capteur (--btf).", false)

	// BTF file
	if e.exists("/sys/kernel/btf/vmlinux") {
		add("btf", "BTF du noyau", "ok", "/sys/kernel/btf/vmlinux présent", "")
	} else {
		add("btf", "BTF du noyau", "fail", "/sys/kernel/btf/vmlinux absent", "Installer un noyau avec BTF ou générer le fichier (btfhub) et le passer au capteur.")
	}

	// tracefs + kprobe_events
	tr := ""
	for _, d := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		if e.exists(d + "/kprobe_events") {
			tr = d
			break
		}
	}
	if tr != "" {
		add("tracefs", "tracefs", "ok", tr+" monté, kprobe_events disponible", "")
	} else if e.exists("/sys/kernel/tracing") || e.exists("/sys/kernel/debug/tracing") {
		add("tracefs", "tracefs", "fail", "monté mais sans kprobe_events : kprobes indisponibles dans ce noyau ou ce conteneur", "Vérifier CONFIG_KPROBE_EVENTS et l'absence d'isolation (gVisor, conteneur non privilégié).")
	} else {
		add("tracefs", "tracefs", "warn", "non monté", "mount -t tracefs nodev /sys/kernel/tracing (le capteur le monte s'il est privilégié).")
	}

	// hook symbol
	if ks := e.read("/proc/kallsyms"); ks != "" {
		if strings.Contains(ks, " security_file_permission\n") || strings.HasSuffix(ks, " security_file_permission") {
			add("hook", "Point d'accroche security_file_permission", "ok", "symbole présent", "")
		} else {
			add("hook", "Point d'accroche security_file_permission", "fail", "symbole introuvable dans /proc/kallsyms", "Noyau sans LSM hooks exportés : contacter le support.")
		}
	} else {
		add("hook", "Point d'accroche security_file_permission", "unknown", "/proc/kallsyms illisible (exécuter en root)", "")
	}

	// lockdown
	lock := e.read("/sys/kernel/security/lockdown")
	switch {
	case strings.Contains(lock, "[confidentiality]"):
		add("lockdown", "Verrouillage du noyau (lockdown)", "fail", lock, "Le mode « confidentiality » interdit la lecture mémoire noyau par eBPF : passer en « integrity » ou « none ».")
	case strings.Contains(lock, "[integrity]"):
		add("lockdown", "Verrouillage du noyau (lockdown)", "warn", lock, "Mode « integrity » (Secure Boot) : surveillance possible, blocage à valider en recette.")
	case lock != "":
		add("lockdown", "Verrouillage du noyau (lockdown)", "ok", lock, "")
	default:
		add("lockdown", "Verrouillage du noyau (lockdown)", "ok", "non activé", "")
	}

	// blocking capability: kprobe override or BPF LSM
	lsm := e.read("/sys/kernel/security/lsm")
	override := cfg != nil && cfg["CONFIG_BPF_KPROBE_OVERRIDE"] == "y" && cfg["CONFIG_FUNCTION_ERROR_INJECTION"] == "y"
	bpfLSM := strings.Contains(","+lsm+",", ",bpf,")
	switch {
	case override || bpfLSM:
		how := []string{}
		if override {
			how = append(how, "kprobe override")
		}
		if bpfLSM {
			how = append(how, "BPF LSM")
		}
		add("blocking", "Blocage en temps réel", "ok", strings.Join(how, " + "), "")
	case cfg == nil:
		add("blocking", "Blocage en temps réel", "unknown", "configuration du noyau introuvable", "")
	default:
		add("blocking", "Blocage en temps réel", "warn", "ni CONFIG_BPF_KPROBE_OVERRIDE ni « bpf » dans les LSM actifs ("+lsm+")", "Surveillance seule ; pour bloquer : ajouter lsm=…,bpf à la ligne de commande du noyau (CONFIG_BPF_LSM=y).")
	}

	// memlock (only before memcg accounting, 5.11)
	if rel != "" && !atLeast(rel, 5, 11) {
		add("memlock", "Mémoire verrouillée (memlock)", "warn", "noyau < 5.11 : les cartes eBPF sont comptées dans RLIMIT_MEMLOCK", "LimitMEMLOCK=infinity dans l'unité systemd du capteur (fourni).")
	} else {
		add("memlock", "Mémoire verrouillée (memlock)", "ok", "comptabilisation par cgroup (5.11+)", "")
	}

	// cgroup v2
	if e.exists("/sys/fs/cgroup/cgroup.controllers") {
		add("cgroup", "cgroup v2", "ok", "hiérarchie unifiée", "")
	} else {
		add("cgroup", "cgroup v2", "warn", "cgroup v1 : attribution aux conteneurs moins précise", "systemd.unified_cgroup_hierarchy=1")
	}

	// sensor runtime
	sock := strings.TrimPrefix(e.Sock, "unix://")
	if sock != "" && e.exists(sock) {
		add("sensor", "Capteur en fonctionnement", "ok", "socket "+sock, "")
	} else {
		add("sensor", "Capteur en fonctionnement", "fail", "socket "+nz(sock, "?")+" absente", "systemctl status sentinel-fim-sensor ; journalctl -u sentinel-fim-sensor")
	}
	if e.EventLog != "" {
		if fi, err := os.Stat(e.p(e.EventLog)); err == nil {
			age := time.Since(fi.ModTime()).Round(time.Second)
			st := "ok"
			if age > 15*time.Minute {
				st = "warn"
			}
			add("export", "Export des événements", st, fmt.Sprintf("%s mis à jour il y a %s", e.EventLog, age), ifs(st == "warn", "Aucune activité récente : vérifier la politique chargée."))
		} else {
			add("export", "Export des événements", "fail", e.EventLog+" absent", "Vérifier --export-filename du capteur.")
		}
	}
	if e.Ctl != "" && e.Root == "" {
		if _, err := os.Stat(e.Ctl); err == nil {
			out, err := exec.Command(e.Ctl, "--server-address", e.Sock, "tracingpolicy", "list").CombinedOutput()
			s := string(out)
			switch {
			case err != nil:
				add("policy", "Politique FIM chargée", "fail", strings.TrimSpace(s), "Le capteur ne répond pas sur son socket.")
			case strings.Contains(s, e.Policy) && strings.Contains(strings.ToLower(s), "enabled"):
				add("policy", "Politique FIM chargée", "ok", e.Policy+" active", "")
			default:
				add("policy", "Politique FIM chargée", "warn", "politique "+e.Policy+" non listée", "Le relais la recharge depuis le serveur à chaque modification.")
			}
		}
	}

	rep.Monitoring, rep.Blocking = "ok", "ok"
	for _, c := range rep.Checks {
		switch {
		case c.Status == "fail" && c.ID != "blocking" && c.ID != "sensor" && c.ID != "export" && c.ID != "policy":
			rep.Monitoring = "impossible"
		case c.Status == "fail" && rep.Monitoring == "ok":
			rep.Monitoring = "degraded"
		}
		if c.ID == "blocking" && c.Status != "ok" {
			rep.Blocking = "impossible"
		}
	}
	if rep.Monitoring == "impossible" {
		rep.Blocking = "impossible"
	}
	return rep
}

func nz(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func ifs(c bool, s string) string {
	if c {
		return s
	}
	return ""
}

// Text renders a report for the terminal.
func (r Report) Text() string {
	var b strings.Builder
	mark := map[string]string{"ok": "OK  ", "warn": "ATTN", "fail": "ÉCHEC", "unknown": "?   "}
	fmt.Fprintf(&b, "Pré-contrôle du capteur eBPF — noyau %s\n\n", r.Kernel)
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "  [%-5s] %-42s %s\n", mark[c.Status], c.Label, c.Detail)
		if c.Fix != "" && c.Status != "ok" {
			fmt.Fprintf(&b, "          → %s\n", c.Fix)
		}
	}
	fmt.Fprintf(&b, "\nSurveillance temps réel : %s · blocage : %s\n", r.Monitoring, r.Blocking)
	return b.String()
}
