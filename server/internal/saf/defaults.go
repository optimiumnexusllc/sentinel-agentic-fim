// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import "time"

func defaultSettings() *Settings {
	return &Settings{
		OrgName: "Banque", RiskThreshold: 40, BusinessStart: 8, BusinessEnd: 19,
		BusinessDays: []int{1, 2, 3, 4, 5}, Timezone: "Europe/Paris", AggregateMins: 15,
		RetentionDays: 400, SyslogProto: "udp", AutoInvestigate: true, LiveQuery: true,
		UpdatedAt: time.Now().UTC(), SchemaVersion: schemaVersion,
		HealthMinutes: 15, RequireMFA: true, FourEyes: true, AutoPromote: true, ContentMaxKB: 256, AutoBaseline: true, LLMHostChecks: true, LLMMaxSteps: 8, LLMConcurrency: 2, LLMTimeoutSec: 120, LLMMinSeverity: "high", LLMProvider: "openai",
	}
}

const schemaVersion = 6

// Secrets and private keys are never captured nor diffed (Wazuh "nodiff" equivalent).
var defaultNoDiff = []string{"/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-", "/etc/ssh/ssh_host_*_key",
	"**/*.key", "**/*.pem", "**/*.p12", "**/*.pfx", "**/*.jks", "**/*.keystore", "**/private/**", "**/.ssh/id_*",
	"**/*secret*", "**/*.kdbx", "**/wallet/**"}

// upgradeProfile applies the v2 capabilities to builtin profiles (idempotent).
func upgradeProfile(p *Profile) {
	if !p.Builtin {
		return
	}
	addPath := func(ps PathSpec) {
		for _, x := range p.Paths {
			if x.Path == ps.Path {
				return
			}
		}
		p.Paths = append(p.Paths, ps)
	}
	addExcl := func(x string) {
		if !contains(p.Excludes, x) {
			p.Excludes = append(p.Excludes, x)
		}
	}
	switch p.ID {
	case "prf_linux_core":
		p.CaptureContent = true
		addPath(PathSpec{"/opt/sentinel-fim/bin/%%", "Intégrité de l'agent", 4})
		addPath(PathSpec{"/etc/sentinel-fim/%%", "Intégrité de l'agent", 4})
		addPath(PathSpec{"/usr/lib/systemd/system/sentinel-fim-%", "Intégrité de l'agent", 4})
		addPath(PathSpec{"/lib/systemd/system/sentinel-fim-%", "Intégrité de l'agent", 4})
		addExcl("/etc/sentinel-fim/policies/%%")
		if len(p.LogPaths) == 0 {
			p.LogPaths = []string{"/var/log/audit/%", "/var/log/secure", "/var/log/auth.log", "/var/log/messages", "/var/log/syslog"}
		}
	case "prf_linux_bank_apps":
		p.CaptureContent = true
	case "prf_windows_core":
		p.CaptureContent = true
		addPath(PathSpec{`C:\Program Files\SENTINEL-FIM\%%`, "Intégrité de l'agent", 4})
		addPath(PathSpec{`C:\ProgramData\SENTINEL-FIM\agent.flags`, "Intégrité de l'agent", 4})
	}
	for _, n := range defaultNoDiff {
		if !contains(p.NoDiff, n) {
			p.NoDiff = append(p.NoDiff, n)
		}
	}
}

func v2Rules() []*Rule {
	now := time.Now().UTC()
	r := func(id, name, desc string, m RuleMatch, effect, sev string, boost int, mitre ...string) *Rule {
		return &Rule{ID: id, Name: name, Description: desc, Match: m, Effect: effect, Severity: sev, RiskBoost: boost,
			Mitre: mitre, Enabled: true, Builtin: true, UpdatedAt: now}
	}
	return []*Rule{
		r("rul_agent_tamper", "Altération de l'agent d'intégrité", "Tentative de neutralisation du contrôle FIM (PCI DSS 10.7.2).",
			RuleMatch{Path: `{/opt/sentinel-fim/**,/etc/sentinel-fim/**,/lib/systemd/system/sentinel-fim-*,/usr/lib/systemd/system/sentinel-fim-*,**\SENTINEL-FIM\**}`}, "escalate", "critical", 40, "T1562.001"),
		r("rul_log_truncate", "Journal d'audit tronqué ou réécrit", "Les données existantes d'un journal ont été modifiées (PCI DSS 10.3.4).",
			RuleMatch{Path: "/var/log/**", Action: "truncated"}, "escalate", "critical", 35, "T1070.002"),
		r("rul_log_attrs", "Droits d'un journal d'audit modifiés", "Changement de propriétaire ou de permissions d'un journal protégé.",
			RuleMatch{Path: "/var/log/**", Action: "attributes"}, "escalate", "high", 20, "T1070"),
		r("rul_pay_script_new", "Script non autorisé sur une page de paiement", "Nouveau script absent de l'inventaire autorisé (PCI DSS 6.4.3 / 11.6.1) — vecteur typique d'e-skimming (Magecart).",
			RuleMatch{Path: "**#script:**", Action: "created", Source: "web"}, "escalate", "critical", 40, "T1059.007"),
		r("rul_pay_script_mod", "Script de page de paiement modifié", "Le contenu d'un script autorisé a changé (PCI DSS 11.6.1).",
			RuleMatch{Path: "**#script:**", Action: "modified", Source: "web"}, "escalate", "critical", 40, "T1059.007"),
		r("rul_pay_header", "En-tête de sécurité HTTP modifié", "Modification ou suppression d'un en-tête de sécurité d'une page de paiement (PCI DSS 11.6.1).",
			RuleMatch{Path: "**#header:**", Source: "web"}, "escalate", "high", 25),
		r("rul_k8s_static_pod", "Pod statique déposé sur un nœud Kubernetes", "Un manifeste du répertoire des pods statiques est lancé par le kubelet sans passer par l'API : persistance et contournement des contrôles d'admission.",
			RuleMatch{Path: "/etc/kubernetes/manifests/**"}, "escalate", "critical", 35, "T1610", "T1053.007"),
		r("rul_k8s_pki", "PKI ou accès au plan de contrôle Kubernetes modifiés", "Clé, certificat ou kubeconfig du plan de contrôle : prise de contrôle du cluster possible.",
			RuleMatch{Path: "{/etc/kubernetes/pki/**,/etc/kubernetes/*.conf,/var/lib/kubelet/pki/**}"}, "escalate", "high", 25, "T1552.004"),
		r("rul_csp_violation", "Script bloqué dans le navigateur d'un client (CSP)", "Le navigateur d'un client a signalé le chargement d'une ressource non autorisée sur une page de paiement.",
			RuleMatch{Path: "**", Source: "csp"}, "escalate", "high", 25, "T1059.007"),
	}
}

func defaultProfiles() []*Profile {
	now := time.Now().UTC()
	return []*Profile{
		{
			ID: "prf_linux_core", Name: "Linux — socle critique (PCI DSS 11.5.2)", Platform: "linux", Builtin: true, Enabled: true, Realtime: true,
			Description: "Fichiers système, identités, authentification, persistance et binaires critiques des serveurs Linux.",
			Groups:      []string{"*"}, Frameworks: []string{"pci", "dora", "iso27001"}, UpdatedAt: now,
			Paths: []PathSpec{
				{"/etc/passwd", "Identités & privilèges", 4}, {"/etc/shadow", "Identités & privilèges", 4},
				{"/etc/group", "Identités & privilèges", 4}, {"/etc/gshadow", "Identités & privilèges", 4},
				{"/etc/sudoers", "Identités & privilèges", 4}, {"/etc/sudoers.d/%%", "Identités & privilèges", 4},
				{"/etc/pam.d/%%", "Authentification (PAM)", 4}, {"/etc/security/%%", "Authentification (PAM)", 4},
				{"/etc/ssh/%%", "Accès distant (SSH)", 4}, {"/root/.ssh/%%", "Accès distant (SSH)", 4},
				{"/home/%/.ssh/%%", "Accès distant (SSH)", 4},
				{"/etc/ld.so.preload", "Chargement de bibliothèques", 4}, {"/etc/ld.so.conf.d/%%", "Chargement de bibliothèques", 3},
				{"/etc/crontab", "Tâches planifiées", 4}, {"/etc/cron.d/%%", "Tâches planifiées", 4},
				{"/etc/cron.daily/%%", "Tâches planifiées", 3}, {"/etc/cron.hourly/%%", "Tâches planifiées", 3},
				{"/var/spool/cron/%%", "Tâches planifiées", 4},
				{"/etc/systemd/system/%%", "Services", 3}, {"/usr/lib/systemd/system/%%", "Services", 3},
				{"/etc/init.d/%%", "Services", 3}, {"/etc/rc.local", "Services", 3},
				{"/etc/hosts", "Réseau", 3}, {"/etc/nsswitch.conf", "Réseau", 3}, {"/etc/sysctl.conf", "Noyau", 3},
				{"/etc/sysctl.d/%%", "Noyau", 3}, {"/etc/modprobe.d/%%", "Noyau", 3},
				{"/etc/audit/%%", "Journalisation", 4}, {"/etc/rsyslog.conf", "Journalisation", 3}, {"/etc/rsyslog.d/%%", "Journalisation", 3},
				{"/usr/bin/%%", "Binaires système", 3}, {"/usr/sbin/%%", "Binaires système", 3},
				{"/bin/%%", "Binaires système", 3}, {"/sbin/%%", "Binaires système", 3},
				{"/boot/%%", "Démarrage", 3},
			},
			Excludes: []string{"/etc/mtab", "/etc/adjtime", "/etc/ld.so.cache", "/etc/resolv.conf"},
			Inventories: []DirInventory{
				{Dir: "/etc/sudoers.d", Allowed: []string{"README", "90-cloud-init-users"}, Description: "Délégations sudo : toute règle ajoutée doit être approuvée (ajoutez ici les fichiers validés)."},
			},
		},
		{
			ID: "prf_linux_bank_apps", Name: "Linux — applications bancaires & PKI", Platform: "linux", Builtin: true, Enabled: true, Realtime: true,
			Description: "Configurations des intergiciels, bases de données, serveurs web, certificats et clés. Adaptez les chemins applicatifs (/opt/...).",
			Groups:      []string{"*"}, Frameworks: []string{"pci", "dora", "iso27001", "swift"}, UpdatedAt: now,
			Paths: []PathSpec{
				{"/etc/ssl/%%", "Certificats & PKI", 4}, {"/etc/pki/%%", "Certificats & PKI", 4},
				{"/etc/nginx/%%", "Serveurs web", 3}, {"/etc/httpd/%%", "Serveurs web", 3}, {"/etc/apache2/%%", "Serveurs web", 3},
				{"/var/www/%%", "Contenus web", 3},
				{"/etc/postgresql/%%", "Bases de données", 4}, {"/etc/my.cnf", "Bases de données", 4}, {"/etc/mysql/%%", "Bases de données", 4},
				{"/u01/app/oracle/product/%%/network/admin/%%", "Bases de données", 4},
				{"/opt/swift/%%", "SWIFT", 4}, {"/opt/bank/%%/conf/%%", "Applications bancaires", 4},
				{"/opt/tomcat/conf/%%", "Intergiciels", 3}, {"/etc/kafka/%%", "Intergiciels", 3},
			},
		},
		{
			ID: "prf_kubernetes_node", Name: "Kubernetes — nœuds (plan de contrôle et kubelet)", Platform: "linux", Builtin: true, Enabled: true, Realtime: true,
			Description: "Manifestes des pods statiques, configuration et certificats du kubelet et du plan de contrôle, runtime de conteneurs, CNI. S'applique au groupe « kubernetes » (agent déployé en DaemonSet).",
			Groups:      []string{"kubernetes"}, Frameworks: []string{"pci", "dora", "iso27001"}, UpdatedAt: now, CaptureContent: true,
			Paths: []PathSpec{
				{"/etc/kubernetes/manifests/%%", "Kubernetes — pods statiques", 4}, {"/etc/kubernetes/%.conf", "Kubernetes — accès au plan de contrôle", 4},
				{"/etc/kubernetes/pki/%%", "Kubernetes — PKI", 4}, {"/var/lib/kubelet/config.yaml", "Kubernetes — kubelet", 4},
				{"/var/lib/kubelet/pki/%%", "Kubernetes — PKI", 4}, {"/etc/systemd/system/kubelet.service.d/%%", "Kubernetes — kubelet", 4},
				{"/etc/containerd/%%", "Runtime de conteneurs", 4}, {"/etc/crio/%%", "Runtime de conteneurs", 4}, {"/etc/docker/daemon.json", "Runtime de conteneurs", 4},
				{"/etc/cni/net.d/%%", "Réseau des conteneurs (CNI)", 3}, {"/opt/cni/bin/%%", "Réseau des conteneurs (CNI)", 4},
			},
			Excludes: []string{"/var/lib/kubelet/pki/kubelet-client-current.pem"},
		},
		{
			ID: "prf_macos_core", Name: "macOS — socle critique", Platform: "darwin", Builtin: true, Enabled: true, Realtime: true,
			Description: "Comptes et authentification, sudo, SSH, démons et agents launchd (persistance), hôtes, binaires installés localement. Chemins réels (/private/etc).",
			Groups:      []string{"*"}, Frameworks: []string{"pci", "dora", "iso27001"}, UpdatedAt: now, CaptureContent: true,
			Paths: []PathSpec{
				{"/private/etc/sudoers", "Identités & privilèges", 4}, {"/private/etc/sudoers.d/%%", "Identités & privilèges", 4},
				{"/private/etc/pam.d/%%", "Authentification", 4}, {"/private/etc/ssh/%%", "Accès distant (SSH)", 4}, {"/private/var/root/.ssh/%%", "Accès distant (SSH)", 4},
				{"/private/etc/hosts", "Réseau", 3}, {"/private/etc/resolv.conf", "Réseau", 2},
				{"/Library/LaunchDaemons/%%", "Démarrage automatique", 4}, {"/Library/LaunchAgents/%%", "Démarrage automatique", 4},
				{"/private/var/at/tabs/%%", "Tâches planifiées", 4}, {"/usr/local/bin/%%", "Binaires système", 3}, {"/usr/local/etc/%%", "Configuration applicative", 3},
				{"/usr/local/sentinel-fim/bin/%%", "Intégrité de l'agent", 4}, {"/private/etc/sentinel-fim/agent.json", "Intégrité de l'agent", 4},
			},
		},
		{
			ID: "prf_windows_core", Name: "Windows — socle critique (PCI DSS 11.5.2)", Platform: "windows", Builtin: true, Enabled: true,
			Description: "Fichiers système, tâches planifiées, démarrage automatique, stratégies de groupe et clés de registre de persistance.",
			Groups:      []string{"*"}, Frameworks: []string{"pci", "dora", "iso27001"}, UpdatedAt: now,
			Paths: []PathSpec{
				{`C:\Windows\System32\drivers\etc\%%`, "Réseau", 3},
				{`C:\Windows\System32\Tasks\%%`, "Tâches planifiées", 3},
				{`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\%%`, "Démarrage automatique", 4},
				{`C:\Windows\System32\GroupPolicy\%%`, "Stratégies de groupe", 4},
				{`C:\Windows\System32\%`, "Binaires système", 3},
				{`C:\Windows\SysWOW64\%`, "Binaires système", 3},
				{`C:\inetpub\wwwroot\%%`, "Contenus web", 3},
			},
			Inventories: []DirInventory{
				{Dir: `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`, Allowed: []string{"desktop.ini"}, Description: "Démarrage automatique de tous les utilisateurs : aucun programme attendu."},
			},
			Registry: []string{
				`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\%`,
				`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\%`,
				`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\%`,
				`HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\%`,
				`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\%\%`,
			},
		},
	}
}

func defaultRules() []*Rule {
	now := time.Now().UTC()
	r := func(id, name, desc string, m RuleMatch, effect, sev string, boost int, mitre ...string) *Rule {
		return &Rule{ID: id, Name: name, Description: desc, Match: m, Effect: effect, Severity: sev, RiskBoost: boost,
			Mitre: mitre, Enabled: true, Builtin: true, UpdatedAt: now}
	}
	return []*Rule{
		r("rul_ssh_keys", "Clé SSH autorisée ajoutée ou modifiée", "Implantation possible d'une porte dérobée par clé SSH.",
			RuleMatch{Path: "**/.ssh/authorized_keys*"}, "escalate", "high", 25, "T1098.004"),
		r("rul_sudoers", "Modification des droits sudo", "Élévation de privilèges par modification de sudoers.",
			RuleMatch{Path: "/etc/sudoers*"}, "escalate", "high", 25, "T1548.003"),
		r("rul_pam", "Modification de la chaîne d'authentification PAM", "Contournement d'authentification ou capture d'identifiants.",
			RuleMatch{Path: "/etc/pam.d/**"}, "escalate", "critical", 30, "T1556.003"),
		r("rul_preload", "Injection via ld.so.preload", "Technique typique de rootkit en espace utilisateur.",
			RuleMatch{Path: "/etc/ld.so.preload"}, "escalate", "critical", 40, "T1574.006"),
		r("rul_cron", "Tâche planifiée créée ou modifiée", "Persistance par cron.",
			RuleMatch{Path: "/etc/cron*/**"}, "adjust", "", 20, "T1053.003"),
		r("rul_cron_spool", "Crontab utilisateur modifiée", "Persistance par crontab utilisateur.",
			RuleMatch{Path: "/var/spool/cron/**"}, "adjust", "", 20, "T1053.003"),
		r("rul_systemd", "Service systemd créé ou modifié", "Persistance par service système.",
			RuleMatch{Path: "/etc/systemd/system/**", Action: "created"}, "adjust", "", 20, "T1543.002"),
		r("rul_identity", "Base des comptes modifiée", "Création de compte local ou modification de mot de passe.",
			RuleMatch{Path: "/etc/{passwd,shadow,group,gshadow}"}, "adjust", "", 20, "T1136.001"),
		r("rul_shadow_read", "Lecture de /etc/shadow par un processus inhabituel", "Vol possible des empreintes de mots de passe (capteur temps réel).",
			RuleMatch{Path: "/etc/shadow", Action: "read"}, "escalate", "high", 30, "T1003.008"),
		r("rul_webshell", "Script déposé dans une racine web", "Dépôt de web shell sur un serveur exposé.",
			RuleMatch{Path: "**/{www,wwwroot,htdocs,webapps}/**.{php,jsp,jspx,aspx,asp,ashx,war}", Action: "created"}, "escalate", "critical", 35, "T1505.003"),
		r("rul_logs_deleted", "Suppression de journaux", "Effacement de traces.",
			RuleMatch{Path: "/var/log/**", Action: "deleted"}, "escalate", "high", 25, "T1070.002"),
		r("rul_audit_cfg", "Configuration d'audit modifiée", "Neutralisation de la journalisation de sécurité.",
			RuleMatch{Path: "/etc/audit/**"}, "adjust", "", 25, "T1562.006"),
		r("rul_binaries", "Binaire système remplacé", "Compromission de binaire hôte (chaîne d'approvisionnement, trojan).",
			RuleMatch{Path: "/{usr/bin,usr/sbin,bin,sbin}/**", Action: "modified"}, "adjust", "", 15, "T1554"),
		r("rul_pki", "Magasin de certificats modifié", "Installation d'une autorité racine ou vol de clé privée.",
			RuleMatch{Path: "/etc/{ssl,pki}/**"}, "adjust", "", 20, "T1553.004"),
		r("rul_win_run", "Clé de registre de démarrage automatique modifiée", "Persistance par clé Run/RunOnce.",
			RuleMatch{Path: `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run**`}, "escalate", "high", 25, "T1547.001"),
		r("rul_win_ifeo", "Détournement IFEO", "Détournement d'exécutable par Image File Execution Options.",
			RuleMatch{Path: `**\Image File Execution Options\**`}, "escalate", "critical", 35, "T1546.012"),
		r("rul_win_lsa", "Configuration LSA modifiée", "Chargement de paquets d'authentification malveillants.",
			RuleMatch{Path: `**\Control\Lsa\**`}, "escalate", "critical", 35, "T1547.002"),
		r("rul_win_tasks", "Tâche planifiée Windows créée", "Persistance par tâche planifiée.",
			RuleMatch{Path: `C:\Windows\System32\Tasks\**`, Action: "created"}, "adjust", "", 20, "T1053.005"),
		r("rul_win_startup", "Programme ajouté au dossier Démarrage", "Persistance par dossier de démarrage.",
			RuleMatch{Path: `**\Start Menu\Programs\StartUp\**`}, "escalate", "high", 25, "T1547.001"),
		r("rul_win_ms_tasks", "Tâches planifiées internes de Windows", "Réduit le risque des tâches Microsoft mises à jour par le système d'exploitation.",
			RuleMatch{Path: `C:\Windows\System32\Tasks\Microsoft\Windows\**`}, "adjust", "", -30),
		r("rul_hosts", "Fichier hosts modifié", "Redirection de résolution de noms.",
			RuleMatch{Path: "**/{etc/hosts,drivers/etc/hosts}"}, "adjust", "", 15, "T1565.001"),
		r("rul_pkg_mgr", "Mise à jour par le gestionnaire de paquets", "Réduit le risque des écritures effectuées par dpkg, rpm, yum, dnf, apt ou msiexec.",
			RuleMatch{Process: "**/{dpkg,rpm,yum,dnf,apt,apt-get,unattended-upgrade,packagekitd,msiexec.exe,TrustedInstaller.exe}"}, "adjust", "", -30),
	}
}
