// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — configuration benchmarks (hardening checks).
//
// The checks follow the structure of the CIS Benchmarks (level 1 server
// profile) for Linux and Windows Server; the references give the CIS section
// they correspond to. Titles, rationale and remediation are our own wording.
// The tests are declarative and evaluated by the native agent.

package saf

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

// SCMTest is the declarative test sent to the agent (see agent.SCMCheck).
type SCMTest struct {
	Kind    string `json:"kind"`
	Path    string `json:"path,omitempty"`
	Name    string `json:"name,omitempty"`
	Pattern string `json:"pattern,omitempty"`
	Op      string `json:"op,omitempty"`
	Value   string `json:"value,omitempty"`
	Default string `json:"default,omitempty"`
	Missing string `json:"missing,omitempty"`
	Owner   string `json:"owner,omitempty"`
	Group   string `json:"group,omitempty"`
}

// SCMCheckDef is one check of a benchmark.
type SCMCheckDef struct {
	ID          string   `json:"id"`
	Section     string   `json:"section"`
	Ref         string   `json:"ref"` // corresponding CIS section
	Title       string   `json:"title"`
	Rationale   string   `json:"rationale"`
	Remediation string   `json:"remediation"`
	Severity    string   `json:"severity"` // low | medium | high
	Frameworks  []string `json:"frameworks"`
	Test        SCMTest  `json:"test"`
}

// SCMBenchmark is a set of checks for one platform.
type SCMBenchmark struct {
	ID          string        `json:"id"`
	Title       string        `json:"title"`
	Platform    string        `json:"platform"` // linux | windows
	Description string        `json:"description"`
	Version     string        `json:"version"` // digest of the checks: a change re-runs the assessment
	Checks      []SCMCheckDef `json:"checks"`
	byID        map[string]*SCMCheckDef
}

// Check returns a check by id.
func (b *SCMBenchmark) Check(id string) *SCMCheckDef { return b.byID[id] }

var (
	scmOnce    sync.Once
	scmBenches map[string]*SCMBenchmark
)

// Benchmarks returns the built-in benchmarks.
func Benchmarks() map[string]*SCMBenchmark {
	scmOnce.Do(func() {
		scmBenches = map[string]*SCMBenchmark{}
		for _, b := range []*SCMBenchmark{linuxBenchmark(), windowsBenchmark()} {
			b.byID = map[string]*SCMCheckDef{}
			for i := range b.Checks {
				c := &b.Checks[i]
				if c.Severity == "" {
					c.Severity = "medium"
				}
				if len(c.Frameworks) == 0 {
					c.Frameworks = []string{"PCI DSS 2.2", "ISO 27001 A.8.9", "DORA art. 9"}
				}
				if b.byID[c.ID] != nil {
					panic("contrôle en double : " + c.ID)
				}
				b.byID[c.ID] = c
			}
			raw, _ := json.Marshal(b.Checks)
			sum := sha256.Sum256(raw)
			b.Version = hex.EncodeToString(sum[:6])
			scmBenches[b.ID] = b
		}
	})
	return scmBenches
}

// benchmarkFor picks the benchmark of a platform.
func benchmarkFor(platform string) *SCMBenchmark {
	for _, b := range Benchmarks() {
		if b.Platform == platform {
			return b
		}
	}
	return nil
}

// ---------------------------------------------------------------- Linux

func linuxBenchmark() *SCMBenchmark {
	var cs []SCMCheckDef
	add := func(c SCMCheckDef) { cs = append(cs, c) }
	const secFS, secProc, secNet, secSvc, secLog, secAcc, secSSH, secFiles = "Systèmes de fichiers", "Durcissement du noyau et des processus", "Paramètres réseau", "Services et paquets", "Journalisation, audit et temps", "Comptes et authentification", "Serveur SSH", "Fichiers système"

	for _, m := range []struct{ mod, ref string }{{"cramfs", "1.1.1"}, {"freevxfs", "1.1.1"}, {"hfs", "1.1.1"}, {"hfsplus", "1.1.1"}, {"jffs2", "1.1.1"}, {"udf", "1.1.1"}, {"usb-storage", "1.1.1"}} {
		sev := "low"
		if m.mod == "usb-storage" {
			sev = "medium"
		}
		add(SCMCheckDef{ID: "L-FS-" + strings.ToUpper(strings.ReplaceAll(m.mod, "-", "")), Section: secFS, Ref: m.ref, Severity: sev,
			Title:       "Module « " + m.mod + " » désactivé",
			Rationale:   "Un module de système de fichiers ou de périphérique inutile élargit la surface d'attaque du noyau (montage d'un support piégé, exfiltration).",
			Remediation: fmt.Sprintf("printf 'install %s /bin/false\\nblacklist %s\\n' > /etc/modprobe.d/%s.conf ; modprobe -r %s", m.mod, m.mod, m.mod, m.mod),
			Test:        SCMTest{Kind: "kmod_disabled", Path: m.mod}})
	}
	add(SCMCheckDef{ID: "L-FS-TMP", Section: secFS, Ref: "1.1.2", Title: "/tmp sur une partition distincte", Severity: "low",
		Rationale: "Une partition dédiée permet d'imposer nodev, nosuid et noexec et empêche de saturer la racine.", Remediation: "systemctl unmask tmp.mount && systemctl enable --now tmp.mount (ou une entrée /etc/fstab).",
		Test: SCMTest{Kind: "mount", Path: "/tmp"}})
	for _, o := range []string{"nodev", "nosuid", "noexec"} {
		add(SCMCheckDef{ID: "L-FS-TMP-" + strings.ToUpper(o), Section: secFS, Ref: "1.1.2", Title: "/tmp monté avec " + o,
			Rationale: "Empêche l'exécution ou l'élévation de privilèges depuis un répertoire accessible à tous.", Remediation: "Ajouter " + o + " aux options de montage de /tmp (fstab ou tmp.mount), puis mount -o remount /tmp.",
			Test: SCMTest{Kind: "mount_option", Path: "/tmp", Value: o, Missing: "na"}})
	}
	for _, o := range []string{"nodev", "nosuid", "noexec"} {
		add(SCMCheckDef{ID: "L-FS-SHM-" + strings.ToUpper(o), Section: secFS, Ref: "1.1.2", Title: "/dev/shm monté avec " + o,
			Rationale: "La mémoire partagée est inscriptible par tous : elle ne doit pas servir à exécuter du code ou à créer des périphériques.", Remediation: "Ajouter « tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0 » à /etc/fstab, puis mount -o remount /dev/shm.",
			Test: SCMTest{Kind: "mount_option", Path: "/dev/shm", Value: o}})
	}

	sysctl := func(id, key, op, val, title, why, sev, ref, sect string) {
		add(SCMCheckDef{ID: id, Section: sect, Ref: ref, Title: title, Rationale: why, Severity: sev,
			Remediation: fmt.Sprintf("echo '%s = %s' > /etc/sysctl.d/60-cis.conf ; sysctl --system", key, strings.Split(strings.Split(val, ",")[0], "-")[0]),
			Test:        SCMTest{Kind: "sysctl", Path: key, Op: op, Value: val, Missing: "na"}})
	}
	sysctl("L-K-ASLR", "kernel.randomize_va_space", "eq", "2", "Randomisation complète de l'espace d'adressage (ASLR)", "Rend l'exploitation des corruptions mémoire beaucoup plus difficile.", "high", "1.5", secProc)
	sysctl("L-K-SUIDDUMP", "fs.suid_dumpable", "eq", "0", "Pas de vidage mémoire des programmes privilégiés", "Un vidage mémoire d'un programme setuid peut exposer des secrets (empreintes de mots de passe, clés).", "medium", "1.5", secProc)
	sysctl("L-K-PTRACE", "kernel.yama.ptrace_scope", "ge", "1", "ptrace limité aux processus descendants", "Empêche un processus compromis de lire la mémoire des autres processus de l'utilisateur.", "medium", "1.5", secProc)
	sysctl("L-K-DMESG", "kernel.dmesg_restrict", "eq", "1", "Journal du noyau réservé aux administrateurs", "Les adresses et messages du noyau aident à contourner l'ASLR.", "low", "1.5", secProc)
	sysctl("L-N-FWD", "net.ipv4.ip_forward", "eq", "0", "Routage IPv4 désactivé", "Un serveur qui n'est pas routeur ne doit pas relayer de paquets entre réseaux.", "medium", "3.3", secNet)
	sysctl("L-N-SENDRED", "net.ipv4.conf.all.send_redirects", "eq", "0", "Envoi de redirections ICMP désactivé", "Les redirections ICMP servent aux attaques de l'homme du milieu.", "low", "3.3", secNet)
	sysctl("L-N-ACCRED", "net.ipv4.conf.all.accept_redirects", "eq", "0", "Redirections ICMP refusées", "Empêche un attaquant du réseau local de détourner le trafic.", "medium", "3.3", secNet)
	sysctl("L-N-SECRED", "net.ipv4.conf.all.secure_redirects", "eq", "0", "Redirections ICMP « sécurisées » refusées", "Même une passerelle connue peut être usurpée.", "low", "3.3", secNet)
	sysctl("L-N-SRCRT", "net.ipv4.conf.all.accept_source_route", "eq", "0", "Routage par la source refusé", "Le routage par la source permet de contourner le filtrage réseau.", "medium", "3.3", secNet)
	sysctl("L-N-MARTIANS", "net.ipv4.conf.all.log_martians", "eq", "1", "Paquets aux adresses impossibles journalisés", "Trace les tentatives d'usurpation d'adresse.", "low", "3.3", secNet)
	sysctl("L-N-BCAST", "net.ipv4.icmp_echo_ignore_broadcasts", "eq", "1", "Échos ICMP en diffusion ignorés", "Évite que le serveur participe à une amplification (smurf).", "low", "3.3", secNet)
	sysctl("L-N-BOGUS", "net.ipv4.icmp_ignore_bogus_error_responses", "eq", "1", "Réponses ICMP erronées ignorées", "Évite de remplir les journaux de messages forgés.", "low", "3.3", secNet)
	sysctl("L-N-RPF", "net.ipv4.conf.all.rp_filter", "in", "1,2", "Filtrage du chemin de retour activé", "Rejette les paquets dont l'adresse source est usurpée.", "medium", "3.3", secNet)
	sysctl("L-N-SYNCOOK", "net.ipv4.tcp_syncookies", "eq", "1", "Protection contre l'inondation SYN", "Maintient le service lors d'une attaque par saturation de connexions.", "medium", "3.3", secNet)
	sysctl("L-N-RA6", "net.ipv6.conf.all.accept_ra", "eq", "0", "Annonces de routeur IPv6 refusées", "Un faux routeur IPv6 peut détourner tout le trafic du serveur.", "medium", "3.3", secNet)

	fileMode := func(id, path, mode, owner, group, title, sev, ref, missing string) {
		add(SCMCheckDef{ID: id, Section: secFiles, Ref: ref, Title: title, Severity: sev,
			Rationale:   "Des droits trop larges sur un fichier de sécurité permettent de lire des secrets ou de modifier la configuration.",
			Remediation: fmt.Sprintf("chown %s:%s %s ; chmod %s %s", nz(owner, "root"), nz(strings.Split(group, ",")[0], "root"), path, strings.TrimPrefix(mode, "0"), path),
			Test:        SCMTest{Kind: "file_mode", Path: path, Value: mode, Owner: owner, Group: group, Missing: missing}})
	}
	fileMode("L-F-PASSWD", "/etc/passwd", "0644", "0", "0", "/etc/passwd : 644, root:root", "medium", "6.1", "")
	fileMode("L-F-GROUP", "/etc/group", "0644", "0", "0", "/etc/group : 644, root:root", "medium", "6.1", "")
	fileMode("L-F-SHADOW", "/etc/shadow", "0640", "0", "", "/etc/shadow : 640 au plus, propriétaire root", "high", "6.1", "")
	fileMode("L-F-GSHADOW", "/etc/gshadow", "0640", "0", "", "/etc/gshadow : 640 au plus, propriétaire root", "medium", "6.1", "na")
	fileMode("L-F-SSHD", "/etc/ssh/sshd_config", "0600", "0", "0", "sshd_config : 600, root:root", "medium", "5.2", "na")
	fileMode("L-F-SSHKEYS", "/etc/ssh/ssh_host_*_key", "0600", "0", "", "Clés privées d'hôte SSH : 600, root", "high", "5.2", "na")
	fileMode("L-F-CRONTAB", "/etc/crontab", "0600", "0", "0", "/etc/crontab : 600, root:root", "low", "5.1", "na")
	fileMode("L-F-CROND", "/etc/cron.d", "0700", "0", "0", "/etc/cron.d : 700, root:root", "low", "5.1", "na")
	fileMode("L-F-GRUB", "/boot/grub/grub.cfg,/boot/grub2/grub.cfg", "0600", "0", "0", "Configuration du chargeur de démarrage : 600, root:root", "medium", "1.4", "na")

	sshd := func(id, key, op, val, def, fix, title, why, sev string) {
		add(SCMCheckDef{ID: id, Section: secSSH, Ref: "5.2", Title: title, Rationale: why, Severity: sev,
			Remediation: fmt.Sprintf("Dans /etc/ssh/sshd_config (avant tout bloc Match) : %s %s ; puis sshd -t && systemctl reload ssh", key, fix),
			Test:        SCMTest{Kind: "sshd", Name: key, Op: op, Value: val, Default: def, Missing: "na"}})
	}
	sshd("L-S-ROOT", "PermitRootLogin", "eq", "no", "prohibit-password", "no", "Connexion SSH directe de root interdite", "Impose une connexion nominative puis une élévation tracée (imputabilité, PCI 8.2.2).", "high")
	sshd("L-S-EMPTY", "PermitEmptyPasswords", "eq", "no", "no", "no", "Mots de passe vides refusés par SSH", "Un compte sans mot de passe serait ouvert à tous.", "high")
	sshd("L-S-TRIES", "MaxAuthTries", "le", "4", "6", "4", "Au plus 4 tentatives d'authentification par connexion", "Ralentit les attaques par force brute.", "medium")
	sshd("L-S-HOSTB", "HostbasedAuthentication", "eq", "no", "no", "no", "Authentification par hôte désactivée", "La confiance entre hôtes contourne l'authentification de l'utilisateur.", "medium")
	sshd("L-S-RHOSTS", "IgnoreRhosts", "eq", "yes", "yes", "yes", "Fichiers .rhosts ignorés", "Les fichiers .rhosts permettent des connexions sans mot de passe.", "medium")
	sshd("L-S-X11", "X11Forwarding", "eq", "no", "no", "no", "Transfert X11 désactivé", "Le transfert X11 expose la session graphique du client.", "low")
	sshd("L-S-GRACE", "LoginGraceTime", "range", "1-60", "120", "60", "Délai de connexion d'une minute au plus", "Limite les connexions non authentifiées qui épuisent le service.", "low")
	sshd("L-S-ALIVE", "ClientAliveInterval", "range", "1-900", "0", "300", "Sessions inactives détectées (15 min au plus)", "Une session oubliée ouverte est une porte ouverte (PCI 8.2.8).", "medium")
	sshd("L-S-LOG", "LogLevel", "in", "INFO,VERBOSE", "INFO", "VERBOSE", "Journalisation SSH au niveau INFO ou VERBOSE", "Les connexions doivent être tracées (PCI 10.2).", "medium")
	sshd("L-S-BANNER", "Banner", "ne", "none", "none", "/etc/issue.net", "Bannière d'avertissement avant connexion", "L'avertissement légal conditionne les poursuites en cas d'accès non autorisé.", "low")
	sshd("L-S-ENV", "PermitUserEnvironment", "eq", "no", "no", "no", "Variables d'environnement utilisateur refusées", "Permet de contourner des restrictions (LD_PRELOAD).", "medium")
	sshd("L-S-MAXSTART", "MaxStartups", "match", `^([1-9]|10):([0-9]|[1-2][0-9]|30):([1-9]|[1-5][0-9]|60)$`, "10:30:100", "10:30:60", "Connexions simultanées non authentifiées limitées (10:30:60)", "Protège le service SSH contre la saturation.", "low")

	add(SCMCheckDef{ID: "L-A-UID0", Section: secAcc, Ref: "6.2", Severity: "high", Title: "Seul root a l'UID 0",
		Rationale: "Un second compte d'UID 0 est un super-utilisateur caché, technique classique de persistance.", Remediation: "Supprimer le compte ou lui attribuer un autre UID (usermod -u).",
		Test: SCMTest{Kind: "passwd_uid0"}})
	add(SCMCheckDef{ID: "L-A-EMPTYPW", Section: secAcc, Ref: "6.2", Severity: "high", Title: "Aucun compte sans mot de passe",
		Rationale: "Un compte sans mot de passe est accessible à tous.", Remediation: "passwd -l <compte> ou définir un mot de passe.",
		Test: SCMTest{Kind: "shadow_empty"}})
	loginDefs := func(id, key, op, val, def, title, why string) {
		add(SCMCheckDef{ID: id, Section: secAcc, Ref: "5.4", Title: title, Rationale: why,
			Remediation: fmt.Sprintf("Dans /etc/login.defs : %s %s (et chage pour les comptes existants).", key, strings.Split(val, "-")[len(strings.Split(val, "-"))-1]),
			Test:        SCMTest{Kind: "file_value", Path: "/etc/login.defs", Name: key, Op: op, Value: val, Default: def, Missing: "na"}})
	}
	loginDefs("L-A-MAXDAYS", "PASS_MAX_DAYS", "range", "1-365", "99999", "Mot de passe changé au moins une fois par an", "Limite la durée d'utilisation d'un mot de passe compromis.")
	loginDefs("L-A-MINDAYS", "PASS_MIN_DAYS", "ge", "1", "0", "Un jour minimum entre deux changements de mot de passe", "Empêche de revenir aussitôt à l'ancien mot de passe.")
	loginDefs("L-A-WARN", "PASS_WARN_AGE", "ge", "7", "7", "Avertissement 7 jours avant l'expiration", "Laisse à l'utilisateur le temps de choisir un nouveau mot de passe.")
	add(SCMCheckDef{ID: "L-A-UMASK", Section: secAcc, Ref: "5.4", Title: "Masque de création de fichiers 027 au moins",
		Rationale: "Les fichiers créés ne doivent pas être lisibles par tous par défaut.", Remediation: "Dans /etc/login.defs : UMASK 027.",
		Test: SCMTest{Kind: "file_value", Path: "/etc/login.defs", Name: "UMASK", Op: "maskge", Value: "027", Default: "022", Missing: "na"}})
	add(SCMCheckDef{ID: "L-A-PWLEN", Section: secAcc, Ref: "5.3", Severity: "high", Title: "Mots de passe de 14 caractères au moins",
		Rationale: "La longueur est le premier facteur de résistance à la force brute (PCI 8.3.6 exige au moins 12).", Remediation: "Dans /etc/security/pwquality.conf : minlen = 14 (paquet libpam-pwquality ou libpwquality).",
		Test: SCMTest{Kind: "file_value", Path: "/etc/security/pwquality.conf,/etc/security/pwquality.conf.d/*.conf", Name: "minlen", Op: "ge", Value: "14", Default: "8"}})
	add(SCMCheckDef{ID: "L-A-CORE", Section: secProc, Ref: "1.5", Title: "Vidages mémoire interdits",
		Rationale: "Un vidage mémoire peut contenir des secrets.", Remediation: "echo '* hard core 0' > /etc/security/limits.d/60-cis.conf",
		Test: SCMTest{Kind: "file_line", Path: "/etc/security/limits.conf,/etc/security/limits.d/*.conf", Pattern: `^\*\s+hard\s+core\s+0\b`, Op: "match"}})
	add(SCMCheckDef{ID: "L-A-GRUBPW", Section: secProc, Ref: "1.4", Title: "Chargeur de démarrage protégé par mot de passe",
		Rationale: "Sans mot de passe, un accès console permet de démarrer en mode mono-utilisateur et d'ignorer toute la sécurité.", Remediation: "grub-mkpasswd-pbkdf2, puis « set superusers » et « password_pbkdf2 » dans /etc/grub.d/40_custom ; update-grub.",
		Test: SCMTest{Kind: "file_line", Path: "/boot/grub/grub.cfg,/boot/grub2/grub.cfg,/boot/grub2/user.cfg", Pattern: `^(set\s+superusers|password_pbkdf2|GRUB2_PASSWORD)`, Op: "match", Missing: "na"}})
	add(SCMCheckDef{ID: "L-A-ISSUE", Section: secAcc, Ref: "1.7", Severity: "low", Title: "Bannière réseau sans information sur le système",
		Rationale: "La version du système affichée avant connexion aide à choisir une attaque.", Remediation: "Retirer \\m, \\r, \\s et \\v de /etc/issue.net.",
		Test: SCMTest{Kind: "file_line", Path: "/etc/issue.net", Pattern: `\\[mrsv]`, Op: "nomatch", Missing: "pass"}})

	for _, s := range []struct{ id, unit, title string }{
		{"L-V-AVAHI", "avahi-daemon.service", "Avahi (découverte de services) désactivé"}, {"L-V-CUPS", "cups.service", "Service d'impression CUPS désactivé"},
		{"L-V-RPC", "rpcbind.service", "rpcbind désactivé"}, {"L-V-NFS", "nfs-server.service", "Serveur NFS désactivé"},
		{"L-V-FTP", "vsftpd.service", "Serveur FTP désactivé"}, {"L-V-SNMP", "snmpd.service", "Agent SNMP désactivé"},
		{"L-V-XINETD", "xinetd.service", "xinetd désactivé"}, {"L-V-RSYNC", "rsync.service", "Démon rsync désactivé"},
	} {
		add(SCMCheckDef{ID: s.id, Section: secSvc, Ref: "2.2", Title: s.title,
			Rationale: "Chaque service inutile est une surface d'attaque (PCI 2.2.4 : seuls les services nécessaires).", Remediation: "systemctl disable --now " + s.unit + " (ou désinstaller le paquet).",
			Test: SCMTest{Kind: "service_disabled", Path: s.unit}})
	}
	for _, p := range []struct{ id, pkgs, title, sev string }{
		{"L-P-TELNET", "telnet|telnetd|telnet-server", "Client et serveur telnet absents", "medium"}, {"L-P-RSH", "rsh-client|rsh|rsh-server|rsh-redone-client", "Outils rsh absents", "medium"},
		{"L-P-NIS", "nis|ypbind|ypserv", "NIS absent", "medium"}, {"L-P-TALK", "talk|talk-server", "talk absent", "low"}, {"L-P-TFTP", "tftpd-hpa|tftp-server|atftpd", "Serveur TFTP absent", "medium"},
	} {
		add(SCMCheckDef{ID: p.id, Section: secSvc, Ref: "2.3", Title: p.title, Severity: p.sev,
			Rationale: "Protocoles en clair : identifiants et données circulent sans chiffrement.", Remediation: "apt purge / dnf remove " + strings.ReplaceAll(p.pkgs, "|", " "),
			Test: SCMTest{Kind: "package_absent", Path: p.pkgs}})
	}
	add(SCMCheckDef{ID: "L-L-AUDITD", Section: secLog, Ref: "4.1", Severity: "high", Title: "Démon d'audit (auditd) actif au démarrage",
		Rationale: "PCI 10.2 : les actions des administrateurs et les accès aux journaux doivent être tracés.", Remediation: "apt install auditd / dnf install audit ; systemctl enable --now auditd",
		Test: SCMTest{Kind: "service_enabled", Path: "auditd.service"}})
	add(SCMCheckDef{ID: "L-L-AUDITBOOT", Section: secLog, Ref: "4.1", Title: "Audit actif dès le démarrage du noyau",
		Rationale: "Sans audit=1, les processus lancés avant auditd ne sont pas tracés.", Remediation: "Ajouter audit=1 à GRUB_CMDLINE_LINUX dans /etc/default/grub ; update-grub.",
		Test: SCMTest{Kind: "file_line", Path: "/proc/cmdline", Pattern: `(^|\s)audit=1(\s|$)`, Op: "match"}})
	add(SCMCheckDef{ID: "L-L-SYSLOG", Section: secLog, Ref: "4.2", Title: "Service de journalisation actif",
		Rationale: "Les journaux système doivent être conservés et transmis au SIEM (PCI 10.5).", Remediation: "systemctl enable --now rsyslog (ou syslog-ng).",
		Test: SCMTest{Kind: "service_enabled", Path: "rsyslog.service|syslog-ng.service|systemd-journald.service", Missing: "fail"}})
	add(SCMCheckDef{ID: "L-L-TIME", Section: secLog, Ref: "2.1", Title: "Synchronisation de l'heure active",
		Rationale: "PCI 10.6 : l'horodatage des journaux doit être fiable pour reconstituer un incident.", Remediation: "systemctl enable --now chrony (ou systemd-timesyncd).",
		Test: SCMTest{Kind: "service_enabled", Path: "chrony.service|chronyd.service|systemd-timesyncd.service|ntp.service|ntpsec.service"}})
	add(SCMCheckDef{ID: "L-L-FW", Section: secNet, Ref: "3.5", Severity: "high", Title: "Pare-feu local actif au démarrage",
		Rationale: "PCI 1.4 : le filtrage doit limiter les flux entrants au strict nécessaire.", Remediation: "ufw enable, ou systemctl enable --now firewalld / nftables.",
		Test: SCMTest{Kind: "service_enabled", Path: "ufw.service|firewalld.service|nftables.service|iptables.service|netfilter-persistent.service"}})

	return &SCMBenchmark{ID: "cis-linux", Title: "Durcissement Linux (correspondance CIS, niveau 1 serveur)", Platform: "linux",
		Description: "Ubuntu, Debian, RHEL et dérivés. Contrôles en lecture seule évalués par l'agent : noyau, réseau, fichiers sensibles, SSH, comptes, services, journalisation.", Checks: cs}
}

// ---------------------------------------------------------------- Windows

func windowsBenchmark() *SCMBenchmark {
	var cs []SCMCheckDef
	add := func(c SCMCheckDef) { cs = append(cs, c) }
	const secAcc, secLock, secRights, secOpts, secNet, secAudit, secFW, secRDP, secSys = "Stratégie de mots de passe", "Verrouillage des comptes", "Droits utilisateur", "Options de sécurité", "Réseau et SMB", "Stratégie d'audit avancée", "Pare-feu Windows", "Bureau à distance", "Système"
	gpo := func(path string) string { return "Stratégie de groupe : " + path }

	secpol := func(id, name, op, val, def, title, why, sev, ref, sect, rem string) {
		add(SCMCheckDef{ID: id, Section: sect, Ref: ref, Title: title, Rationale: why, Severity: sev, Remediation: rem,
			Test: SCMTest{Kind: "secpol", Name: name, Op: op, Value: val, Default: def}})
	}
	pw := `Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies de comptes > `
	secpol("W-P-HIST", "PasswordHistorySize", "ge", "24", "", "Historique de 24 mots de passe", "Empêche la réutilisation d'anciens mots de passe (PCI 8.3.7 : au moins 4).", "medium", "1.1.1", secAcc, gpo(pw+"Stratégie de mot de passe > Conserver l'historique : 24"))
	secpol("W-P-MAXAGE", "MaximumPasswordAge", "range", "1-365", "", "Durée de vie maximale du mot de passe : 365 jours au plus", "Limite la durée d'utilisation d'un mot de passe compromis.", "medium", "1.1.2", secAcc, gpo(pw+"Durée de vie maximale : 365 jours ou moins (pas 0)"))
	secpol("W-P-MINAGE", "MinimumPasswordAge", "ge", "1", "", "Durée de vie minimale du mot de passe : 1 jour", "Empêche de contourner l'historique par des changements successifs.", "low", "1.1.3", secAcc, gpo(pw+"Durée de vie minimale : 1 jour"))
	secpol("W-P-LEN", "MinimumPasswordLength", "ge", "14", "", "Longueur minimale de 14 caractères", "Premier facteur de résistance à la force brute (PCI 8.3.6).", "high", "1.1.4", secAcc, gpo(pw+"Longueur minimale : 14"))
	secpol("W-P-COMPLEX", "PasswordComplexity", "eq", "1", "", "Exigences de complexité activées", "Impose plusieurs classes de caractères (PCI 8.3.6).", "medium", "1.1.5", secAcc, gpo(pw+"Le mot de passe doit respecter des exigences de complexité : Activé"))
	secpol("W-P-REVERSIBLE", "ClearTextPassword", "eq", "0", "0", "Pas de stockage réversible des mots de passe", "Un stockage réversible équivaut à conserver les mots de passe en clair.", "high", "1.1.7", secAcc, gpo(pw+"Enregistrer les mots de passe en utilisant un chiffrement réversible : Désactivé"))
	secpol("W-L-THRESH", "LockoutBadCount", "range", "1-5", "", "Verrouillage après 5 échecs au plus", "Bloque la force brute en ligne (PCI 8.3.4 : 10 au plus).", "high", "1.2.2", secLock, gpo(pw+"Stratégie de verrouillage du compte > Seuil : 5 (pas 0)"))
	secpol("W-L-DUR", "LockoutDuration", "ge", "15", "", "Durée de verrouillage de 15 minutes au moins", "PCI 8.3.4 : 30 minutes ou jusqu'au déblocage par un administrateur.", "medium", "1.2.1", secLock, gpo(pw+"Durée de verrouillage : 15 minutes ou plus"))
	secpol("W-L-RESET", "ResetLockoutCount", "ge", "15", "", "Compteur d'échecs remis à zéro après 15 minutes au moins", "Évite qu'un attaquant puisse essayer en continu sous le seuil.", "low", "1.2.4", secLock, gpo(pw+"Réinitialiser le compteur après : 15 minutes ou plus"))
	so := `Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies locales > Options de sécurité > `
	secpol("W-O-GUEST", "EnableGuestAccount", "eq", "0", "0", "Compte Invité désactivé", "Le compte Invité permet un accès non nominatif.", "high", "2.3.1", secOpts, gpo(so+"Comptes : état du compte Invité : Désactivé"))
	secpol("W-O-ANONSID", "LSAAnonymousNameLookup", "eq", "0", "0", "Traduction anonyme SID / nom interdite", "Empêche l'énumération anonyme des comptes.", "medium", "2.3.10", secOpts, gpo(so+"Accès réseau : autoriser la traduction de noms/SID anonymes : Désactivé"))

	ur := `Configuration ordinateur > Paramètres Windows > Paramètres de sécurité > Stratégies locales > Attribution des droits utilisateur > `
	secpol("W-R-DEBUG", "SeDebugPrivilege", "subset", "*S-1-5-32-544", "", "Débogage des programmes réservé aux Administrateurs", "Ce droit permet de lire la mémoire de LSASS (vol d'identifiants, T1003).", "high", "2.2.15", secRights, gpo(ur+"Déboguer des programmes : Administrateurs"))
	secpol("W-R-TCB", "SeTcbPrivilege", "empty", "", "", "Personne n'agit en tant que partie du système d'exploitation", "Ce droit donne un contrôle total équivalent au compte SYSTEM.", "high", "2.2.3", secRights, gpo(ur+"Agir en tant que partie du système d'exploitation : personne"))
	secpol("W-R-DENYNET", "SeDenyNetworkLogonRight", "contains", "*S-1-5-32-546", "", "Invités interdits d'accès réseau", "Interdit l'accès réseau aux comptes non nominatifs.", "medium", "2.2.21", secRights, gpo(ur+"Interdire l'accès à cet ordinateur à partir du réseau : Invités"))
	secpol("W-R-BACKUP", "SeBackupPrivilege", "subset", "*S-1-5-32-544,*S-1-5-32-551", "", "Sauvegarde des fichiers réservée aux Administrateurs et Opérateurs de sauvegarde", "Ce droit permet de lire tout fichier, y compris la base SAM.", "medium", "2.2.5", secRights, gpo(ur+"Sauvegarder des fichiers et des répertoires : Administrateurs"))

	reg := func(id, path, name, op, val, def, missing, title, why, sev, ref, sect, rem string) {
		add(SCMCheckDef{ID: id, Section: sect, Ref: ref, Title: title, Rationale: why, Severity: sev, Remediation: rem,
			Test: SCMTest{Kind: "registry", Path: path, Name: name, Op: op, Value: val, Default: def, Missing: missing}})
	}
	lsa := `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`
	reg("W-O-RESTANON", lsa, "RestrictAnonymous", "eq", "1", "0", "", "Énumération anonyme des comptes et partages interdite", "Empêche la reconnaissance du domaine sans identifiants.", "medium", "2.3.10", secOpts, gpo(so+"Accès réseau : ne pas autoriser l'énumération anonyme des comptes et partages SAM : Activé"))
	reg("W-O-RESTANONSAM", lsa, "RestrictAnonymousSAM", "eq", "1", "1", "", "Énumération anonyme des comptes SAM interdite", "Empêche la liste anonyme des comptes locaux.", "medium", "2.3.10", secOpts, gpo(so+"Accès réseau : ne pas autoriser l'énumération anonyme des comptes SAM : Activé"))
	reg("W-O-LMCOMPAT", lsa, "LmCompatibilityLevel", "eq", "5", "3", "", "NTLMv2 uniquement, LM et NTLMv1 refusés", "LM et NTLMv1 se cassent en quelques minutes ; ils permettent le relais d'authentification.", "high", "2.3.11", secOpts, gpo(so+"Sécurité réseau : niveau d'authentification LAN Manager : Envoyer uniquement les réponses NTLMv2. Refuser LM et NTLM"))
	reg("W-O-NOLMHASH", lsa, "NoLMHash", "eq", "1", "1", "", "Empreintes LM non stockées", "L'empreinte LM est triviale à inverser.", "high", "2.3.11", secOpts, gpo(so+"Sécurité réseau : ne pas stocker de valeurs de hachage de niveau LAN Manager : Activé"))
	reg("W-O-RUNASPPL", lsa, "RunAsPPL", "in", "1,2", "", "", "LSA exécuté en processus protégé", "Bloque la lecture de la mémoire de LSASS par les outils de vol d'identifiants (T1003.001).", "high", "18.4", secSys, `reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f (redémarrage)`)
	reg("W-O-WDIGEST", `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential", "eq", "0", "0", "", "WDigest ne conserve pas les mots de passe en clair", "WDigest actif laisse les mots de passe en clair dans LSASS.", "high", "18.4", secSys, `reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /t REG_DWORD /d 0 /f`)
	sys := `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	reg("W-U-LUA", sys, "EnableLUA", "eq", "1", "1", "", "Contrôle de compte d'utilisateur (UAC) activé", "Sans UAC, tout programme d'un administrateur s'exécute avec tous les privilèges.", "high", "2.3.17", secOpts, gpo(so+"Contrôle de compte d'utilisateur : exécuter les administrateurs en mode d'approbation : Activé"))
	reg("W-U-CONSENT", sys, "ConsentPromptBehaviorAdmin", "range", "1-2", "5", "", "Élévation demandée sur le bureau sécurisé", "Empêche un programme de valider lui-même son élévation.", "medium", "2.3.17", secOpts, gpo(so+"Contrôle de compte d'utilisateur : comportement de l'invite d'élévation pour les administrateurs : Demander le consentement sur le Bureau sécurisé"))
	reg("W-U-BUILTIN", sys, "FilterAdministratorToken", "eq", "1", "0", "", "Mode d'approbation pour le compte Administrateur intégré", "Le compte Administrateur intégré ne doit pas contourner l'UAC.", "medium", "2.3.17", secOpts, gpo(so+"Contrôle de compte d'utilisateur : mode Approbation Administrateur pour le compte Administrateur intégré : Activé"))
	reg("W-O-INACT", sys, "InactivityTimeoutSecs", "range", "1-900", "", "", "Verrouillage de la session après 15 minutes d'inactivité", "PCI 8.2.8 : une session inactive est verrouillée après 15 minutes au plus.", "medium", "2.3.7", secOpts, gpo(so+"Ouverture de session interactive : seuil d'inactivité de l'ordinateur : 900 secondes ou moins"))
	reg("W-O-LEGAL", sys, "LegalNoticeText", "notempty", "", "", "", "Avertissement légal avant ouverture de session", "L'avertissement légal conditionne les poursuites en cas d'accès non autorisé.", "low", "2.3.7", secOpts, gpo(so+"Ouverture de session interactive : contenu du message : texte d'avertissement"))
	reg("W-O-LASTUSER", sys, "DontDisplayLastUserName", "eq", "1", "0", "", "Dernier utilisateur non affiché à l'ouverture de session", "Ne pas donner à un tiers la moitié des identifiants.", "low", "2.3.7", secOpts, gpo(so+"Ouverture de session interactive : ne pas afficher le dernier nom d'utilisateur : Activé"))

	ws := `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`
	srv := `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
	reg("W-N-SMBCSIGN", ws, "RequireSecuritySignature", "eq", "1", "0", "", "Signature SMB exigée par le client", "Empêche le relais et la modification des échanges SMB.", "medium", "2.3.8", secNet, gpo(so+"Client réseau Microsoft : communications signées numériquement (toujours) : Activé"))
	reg("W-N-SMBSSIGN", srv, "RequireSecuritySignature", "eq", "1", "0", "", "Signature SMB exigée par le serveur", "Empêche le relais NTLM vers ce serveur.", "high", "2.3.9", secNet, gpo(so+"Serveur réseau Microsoft : communications signées numériquement (toujours) : Activé"))
	reg("W-N-SMB1", srv, "SMB1", "eq", "0", "0", "", "SMBv1 désactivé côté serveur", "SMBv1 est le vecteur de WannaCry et NotPetya.", "high", "18.3", secNet, "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol ; Set-SmbServerConfiguration -EnableSMB1Protocol $false")
	reg("W-N-SMB1CLI", `HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10`, "Start", "eq", "4", "", "pass", "Pilote client SMBv1 désactivé", "SMBv1 est obsolète et vulnérable.", "medium", "18.3", secNet, `sc.exe config mrxsmb10 start= disabled`)
	reg("W-N-LLMNR", `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast", "eq", "0", "1", "", "Résolution LLMNR désactivée", "LLMNR permet de capturer des empreintes NTLM sur le réseau local (Responder, T1557.001).", "medium", "18.6", secNet, gpo(`Configuration ordinateur > Modèles d'administration > Réseau > Client DNS > Désactiver la résolution de noms multidiffusion : Activé`))
	reg("W-S-AUTORUN", `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun", "eq", "255", "", "", "Exécution automatique désactivée sur tous les lecteurs", "Un support amovible piégé ne doit rien lancer seul.", "medium", "18.9", secSys, gpo(`Configuration ordinateur > Modèles d'administration > Composants Windows > Stratégies d'exécution automatique > Désactiver l'exécution automatique : Tous les lecteurs`))
	reg("W-S-PSLOG", `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`, "EnableScriptBlockLogging", "eq", "1", "", "", "Journalisation des blocs de script PowerShell", "Trace le code PowerShell réellement exécuté, même obscurci (T1059.001).", "medium", "18.9", secSys, gpo(`Configuration ordinateur > Modèles d'administration > Composants Windows > Windows PowerShell > Activer la journalisation des blocs de scripts PowerShell : Activé`))
	reg("W-S-SECLOG", `HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Security`, "MaxSize", "ge", "201326592", "", "", "Journal Sécurité d'au moins 192 Mo", "Un journal trop petit écrase les traces d'une intrusion avant leur collecte (PCI 10.5).", "medium", "18.9", secSys, `wevtutil sl Security /ms:201326592`)
	reg("W-S-REMREG", `HKLM\SYSTEM\CurrentControlSet\Services\RemoteRegistry`, "Start", "eq", "4", "", "pass", "Service Registre à distance désactivé", "Le registre à distance facilite la reconnaissance et la modification à distance.", "medium", "5", secSys, `Set-Service RemoteRegistry -StartupType Disabled -Status Stopped`)

	for _, p := range []struct{ id, key, name string }{{"W-FW-DOMAIN", "DomainProfile", "domaine"}, {"W-FW-PRIVATE", "StandardProfile", "privé"}, {"W-FW-PUBLIC", "PublicProfile", "public"}} {
		reg(p.id, `HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\`+p.key+`|HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`+p.key, "EnableFirewall", "eq", "1", "", "", "Pare-feu actif (profil "+p.name+")",
			"PCI 1.4 : le filtrage local limite les mouvements latéraux.", "high", "9", secFW, "Set-NetFirewallProfile -Profile "+strings.TrimSuffix(p.key, "Profile")+" -Enabled True")
	}
	ts := `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
	reg("W-RDP-NLA", ts, "UserAuthentication", "eq", "1", "", "", "Authentification réseau (NLA) exigée pour RDP", "Sans NLA, l'écran de connexion est exposé avant toute authentification (BlueKeep).", "high", "18.10", secRDP, gpo(`Configuration ordinateur > Modèles d'administration > Composants Windows > Services Bureau à distance > Hôte de session > Sécurité > Requérir l'authentification utilisateur (NLA) : Activé`))
	reg("W-RDP-ENC", ts, "MinEncryptionLevel", "ge", "3", "", "", "Chiffrement RDP de niveau élevé", "Protège la session contre l'interception.", "medium", "18.10", secRDP, gpo(`… > Hôte de session > Sécurité > Définir le niveau de chiffrement de la connexion client : Élevé`))
	reg("W-RDP-PW", `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`, "DisablePasswordSaving", "eq", "1", "", "", "Mots de passe RDP non enregistrés", "Un mot de passe enregistré est récupérable sur le poste client.", "low", "18.10", secRDP, gpo(`… > Client Connexion Bureau à distance > Ne pas autoriser l'enregistrement des mots de passe : Activé`))

	aud := func(id, guid, name, want, title, why, sev string) {
		add(SCMCheckDef{ID: id, Section: secAudit, Ref: "17", Title: title, Rationale: why, Severity: sev, Frameworks: []string{"PCI DSS 10.2", "ISO 27001 A.8.15", "DORA art. 10"},
			Remediation: fmt.Sprintf(`auditpol /set /subcategory:"%s" %s`, guid, map[string]string{"success": "/success:enable", "failure": "/failure:enable", "success_and_failure": "/success:enable /failure:enable"}[want]),
			Test:        SCMTest{Kind: "audit_policy", Name: guid, Path: name, Value: want}})
	}
	aud("W-A-CREDVAL", "{0CCE923F-69AE-11D9-BED3-505054503030}", "Validation des informations d'identification", "success_and_failure", "Audit de la validation des identifiants (succès et échec)", "Trace les authentifications NTLM et la force brute.", "medium")
	aud("W-A-USERACC", "{0CCE9235-69AE-11D9-BED3-505054503030}", "Gestion des comptes d'utilisateur", "success_and_failure", "Audit de la gestion des comptes (succès et échec)", "PCI 10.2.1.5 : création et modification des comptes.", "high")
	aud("W-A-SECGRP", "{0CCE9237-69AE-11D9-BED3-505054503030}", "Gestion des groupes de sécurité", "success", "Audit des groupes de sécurité (succès)", "Un ajout au groupe Administrateurs doit être tracé.", "high")
	aud("W-A-LOGON", "{0CCE9215-69AE-11D9-BED3-505054503030}", "Ouvrir la session", "success_and_failure", "Audit des ouvertures de session (succès et échec)", "PCI 10.2.1 : accès des utilisateurs.", "high")
	aud("W-A-LOGOFF", "{0CCE9216-69AE-11D9-BED3-505054503030}", "Fermer la session", "success", "Audit des fermetures de session", "Délimite la durée des sessions.", "low")
	aud("W-A-LOCKOUT", "{0CCE9217-69AE-11D9-BED3-505054503030}", "Verrouillage du compte", "failure", "Audit des verrouillages de compte", "Révèle la force brute.", "medium")
	aud("W-A-SPECIAL", "{0CCE921B-69AE-11D9-BED3-505054503030}", "Ouverture de session spéciale", "success", "Audit des ouvertures de session privilégiées", "PCI 10.2.1.2 : actions des comptes administrateurs.", "medium")
	aud("W-A-PROC", "{0CCE922B-69AE-11D9-BED3-505054503030}", "Création du processus", "success", "Audit de la création de processus", "Indispensable pour attribuer une modification à un programme.", "medium")
	aud("W-A-POLICY", "{0CCE922F-69AE-11D9-BED3-505054503030}", "Modification de la stratégie d'audit", "success", "Audit des modifications de la stratégie d'audit", "PCI 10.2.1.6 : désactiver l'audit est le premier geste d'un attaquant.", "high")
	aud("W-A-AUTHPOL", "{0CCE9230-69AE-11D9-BED3-505054503030}", "Modification de la stratégie d'authentification", "success", "Audit des modifications de la stratégie d'authentification", "Trace les changements de relations d'approbation et de stratégie Kerberos.", "medium")
	aud("W-A-PRIV", "{0CCE9228-69AE-11D9-BED3-505054503030}", "Utilisation de privilèges sensibles", "success_and_failure", "Audit de l'utilisation des privilèges sensibles", "Trace le débogage, la prise de possession, la sauvegarde.", "medium")
	aud("W-A-SYSEXT", "{0CCE9211-69AE-11D9-BED3-505054503030}", "Extension système de sécurité", "success", "Audit des extensions du système de sécurité", "Révèle l'installation d'un service ou d'un paquet d'authentification.", "medium")
	aud("W-A-SYSINT", "{0CCE9212-69AE-11D9-BED3-505054503030}", "Intégrité du système", "success_and_failure", "Audit de l'intégrité du système", "Révèle les altérations du journal et des composants de sécurité.", "medium")

	return &SCMBenchmark{ID: "cis-windows", Title: "Durcissement Windows Server (correspondance CIS, niveau 1 serveur membre)", Platform: "windows",
		Description: "Windows Server 2016 à 2025 et Windows 10/11. Stratégie de comptes, droits, options de sécurité, SMB, RDP, pare-feu et stratégie d'audit avancée, lus par l'agent sans rien modifier.", Checks: cs}
}
