// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native endpoint agent (Linux, Windows).
//
//   sentinel-fim-agent run       [-config f]   foreground (systemd, console)
//   sentinel-fim-agent service   [-config f]   Windows service entry point
//   sentinel-fim-agent selftest  [-config f]   acceptance checks, exit code 0/1
//   sentinel-fim-agent scan      [-config f]   one integrity scan, then exit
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
	fmt.Fprintf(os.Stderr, "SENTINEL-AGENTIC-FIM agent %s\nusage : sentinel-fim-agent run|service|selftest|scan|version [-config fichier]\n", agent.Version)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfig(), "configuration de l'agent")
	fs.Parse(os.Args[2:])
	if cmd == "version" || cmd == "-version" || cmd == "--version" {
		fmt.Printf("sentinel-fim-agent %s %s/%s\n", agent.Version, runtime.GOOS, runtime.GOARCH)
		return
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("configuration : %v", err)
	}
	if cfg.LogFile != "" {
		os.MkdirAll(filepath.Dir(cfg.LogFile), 0o700)
		if f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			log.SetOutput(io.MultiWriter(os.Stderr, f))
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
	default:
		usage()
	}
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
	_, err := os.Stat(cfg.SecretFile)
	line(err == nil, "Secret d'enrôlement", cfg.SecretFile)
	a, err := agent.New(cfg)
	line(err == nil, "Autorité du serveur (TLS épinglé)", fmt.Sprint(nzErr(err, cfg.CAFile)))
	if err != nil {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, err = a.FetchConfig(ctx)
	if err != nil {
		err = a.Enroll(ctx)
		if err == nil {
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
