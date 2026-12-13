// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native endpoint agent (Linux, Windows).
//
//   sentinel-fim-agent run       [-config f]   foreground (systemd, console)
//   sentinel-fim-agent service   [-config f]   Windows service entry point
//   sentinel-fim-agent selftest  [-config f]   acceptance checks, exit code 0/1
//   sentinel-fim-agent scan      [-config f]   one integrity scan, then exit
//   sentinel-fim-agent status    [-config f]   service state and live telemetry
//   sentinel-fim-agent install | uninstall | start | stop   service management
//   sentinel-fim-agent audit-restore            remove the Windows audit entries added
//   sentinel-fim-agent version

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/agent"
)

func defaultConfig() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "SENTINEL-FIM", "agent.json")
	}
	return "/etc/sentinel-fim/agent.json"
}

func usage() {
	fmt.Fprintf(os.Stderr, "SENTINEL-AGENTIC-FIM agent %s\nusage : sentinel-fim-agent run|service|selftest|scan|status|install|uninstall [-purge]|start|stop|audit-restore|release|version [-config fichier]\n", agent.Version)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfig(), "configuration de l'agent")
	purge := fs.Bool("purge", false, "avec uninstall : effacer aussi clés, état, coffre de versions et file d'envoi (mise hors service)")
	fs.Parse(os.Args[2:])
	if cmd == "version" || cmd == "-version" || cmd == "--version" {
		fmt.Printf("sentinel-fim-agent %s %s/%s\n", agent.Version, runtime.GOOS, runtime.GOARCH)
		return
	}
	switch cmd {
	case "install":
		exe, _ := os.Executable()
		must(agent.ServiceInstall(exe, *cfgPath), "service installé")
		return
	case "uninstall":
		cfg, cfgErr := agent.LoadConfig(*cfgPath)
		if *purge {
			// checked before anything is removed: a purge that cannot know
			// what to erase must not end in a reassuring "désinstallé"
			if err := agent.CheckPurge(cfg); err != nil {
				if cfg == nil {
					err = fmt.Errorf("%w (%v)", err, cfgErr)
				}
				fmt.Fprintln(os.Stderr, "effacement impossible :", err, "; rien n'a été désinstallé")
				os.Exit(1)
			}
		}
		if cfg != nil {
			agent.ServiceStop()
			if err := agent.ReleaseProtections(cfg.DataDir); err != nil {
				fmt.Fprintf(os.Stderr, "attention : verrous ou leurres non levés (%v) ; relancer « sentinel-fim-agent release »\n", err)
			}
			// a failure must be seen: the agent's audit entries would stay on
			// the bank's directories (uninstall goes on; audit-restore retries)
			if err := agent.RestoreAudit(cfg.DataDir); err != nil {
				fmt.Fprintf(os.Stderr, "attention : audit Windows non restauré (%v) ; relancer « sentinel-fim-agent audit-restore »\n", err)
			}
		}
		must(agent.ServiceUninstall(), "service désinstallé (protections levées, audit Windows restauré)")
		if *purge {
			// CRA Annex I Part I (2)(m): nothing of the agent stays on the host
			rep := agent.Purge(cfg, *cfgPath)
			fmt.Printf("données effacées : %d fichier(s) écrasé(s) puis supprimé(s), %d octets\n", rep.Shredded, rep.Bytes)
			if len(rep.Left) > 0 {
				for _, e := range rep.Left {
					fmt.Fprintf(os.Stderr, "non effacé : %s\n", e)
				}
				fmt.Fprintf(os.Stderr, "effacement incomplet : %d élément(s) restent sur l'hôte\n", len(rep.Left))
				os.Exit(1)
			}
		}
		return
	case "start":
		must(agent.ServiceStart(), "service démarré")
		return
	case "stop":
		must(agent.ServiceStop(), "service arrêté (l'arrêt est signalé à la console)")
		return
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("configuration : %v", err)
	}
	if err := agent.CheckPermissions(*cfgPath, cfg.SecretFile, cfg.CAFile, cfg.DataDir); err != nil {
		log.Fatalf("sécurité : %v", err)
	}
	if cfg.LogFile != "" {
		os.MkdirAll(filepath.Dir(cfg.LogFile), 0o700)
		if f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			// a Windows service has no valid stderr: a plain MultiWriter
			// would stop at its first write error and never reach the file
			log.SetOutput(lenientWriter{f, os.Stderr})
		}
	}
	switch cmd {
	case "run", "service":
		a, err := agent.New(cfg)
		if err != nil {
			log.Fatalf("démarrage : %v", err)
		}
		log.Printf("SENTINEL-AGENTIC-FIM agent %s (%s/%s) — serveur %s, empreinte du binaire %s", agent.Version, runtime.GOOS, runtime.GOARCH, cfg.Server, selfHash())
		if cmd == "service" {
			err := agent.RunService("SentinelFimAgent", func(ctx context.Context) { a.Run(ctx) })
			if err == nil {
				return
			}
			if err != agent.ErrNotService {
				log.Fatalf("service : %v", err)
			}
		}
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		a.Run(ctx)
	case "scan":
		a, err := agent.New(cfg)
		if err != nil {
			log.Fatal(err)
		}
		a.SetPassive()
		ctx := context.Background()
		if _, err := a.FetchConfig(ctx); err != nil {
			log.Fatalf("configuration du serveur : %v", err)
		}
		t0 := time.Now()
		n := a.Scan(ctx, false, "scan")
		a.Flush(ctx)
		fmt.Printf("%d fichier(s) vérifié(s) en %s\n", n, time.Since(t0).Round(time.Millisecond))
	case "selftest":
		os.Exit(selftest(cfg))
	case "status":
		fmt.Printf("service : %s\n", agent.ServiceState())
		if b, err := os.ReadFile(filepath.Join(cfg.DataDir, "status.json")); err == nil {
			fmt.Println(string(b))
		} else {
			fmt.Println("télémétrie locale indisponible (agent jamais démarré ?)")
		}
	case "audit-restore":
		must(agent.RestoreAudit(cfg.DataDir), "entrées d'audit retirées, stratégie d'audit restaurée")
	case "release":
		must(agent.ReleaseProtections(cfg.DataDir), "verrous levés et fichiers leurres retirés")
	default:
		usage()
	}
}

func must(err error, ok string) {
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ok)
}

func selfHash() string {
	exe, err := os.Executable()
	if err != nil {
		return "?"
	}
	f, err := os.Open(exe)
	if err != nil {
		return "?"
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func selftest(cfg *agent.Config) int {
	fail := 0
	line := func(ok bool, label, detail string) {
		st := "OK   "
		if !ok {
			st, fail = "ÉCHEC", fail+1
		}
		fmt.Printf("  [%s] %-34s %s\n", st, label, detail)
	}
	fmt.Printf("SENTINEL-AGENTIC-FIM agent %s — contrôle de recette\n\n", agent.Version)
	if _, err := os.Stat(cfg.SecretFile); err == nil {
		line(true, "Secret d'enrôlement", cfg.SecretFile)
	} else if _, err := os.Stat(filepath.Join(cfg.DataDir, "node_key")); err == nil {
		line(true, "Secret d'enrôlement", "agent déjà enrôlé, secret effacé (attendu)")
	} else {
		line(false, "Secret d'enrôlement", cfg.SecretFile+" absent et agent non enrôlé")
	}
	a, err := agent.New(cfg)
	line(err == nil, "Autorité du serveur (TLS épinglé)", fmt.Sprint(nzErr(err, cfg.CAFile)))
	if err != nil {
		return 1
	}
	a.SetPassive()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, err = a.FetchConfig(ctx)
	if err != nil {
		if _, serr := os.Stat(cfg.SecretFile); serr != nil {
			// the running service may be enrolling right now: wait for its identity
			for i := 0; i < 6 && err != nil; i++ {
				time.Sleep(5 * time.Second)
				if b, e := agent.New(cfg); e == nil {
					b.SetPassive()
					a = b
					_, err = a.FetchConfig(ctx)
				}
			}
		} else if err = a.Enroll(ctx); err == nil {
			_, err = a.FetchConfig(ctx)
		}
	}
	line(err == nil, "Connexion et enrôlement", nzErr(err, cfg.Server))
	if err == nil {
		ps := a.Patterns()
		line(len(ps.Include) > 0, "Périmètre reçu du serveur", fmt.Sprintf("%d motif(s), %d racine(s)", len(ps.Include), len(ps.Roots())))
	}
	w := agent.Capabilities()
	for _, c := range w {
		line(c.OK, c.Label, c.Detail)
	}
	if fail == 0 {
		fmt.Println("\nAgent opérationnel.")
		return 0
	}
	fmt.Printf("\n%d contrôle(s) en échec.\n", fail)
	return 1
}

func nzErr(err error, ok string) string {
	if err != nil {
		return err.Error()
	}
	return ok
}

// lenientWriter writes to the log file, then best effort to the console.
type lenientWriter struct{ file, console io.Writer }

func (w lenientWriter) Write(p []byte) (int, error) {
	n, err := w.file.Write(p)
	w.console.Write(p)
	return n, err
}
