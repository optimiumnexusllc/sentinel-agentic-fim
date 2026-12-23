// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — management server.

package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/saf"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// startPprof exposes the Go profiler on a loopback address when asked
// (SAF_PPROF=127.0.0.1:6060): performance measurement only.
func startPprof() {
	addr := os.Getenv("SAF_PPROF")
	if addr == "" {
		return
	}
	if h, _, err := net.SplitHostPort(addr); err != nil || (h != "127.0.0.1" && h != "localhost" && h != "::1") {
		log.Printf("SAF_PPROF ignoré : adresse de bouclage attendue")
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/heap", pprof.Index)
	go func() { log.Printf("profileur : %v", http.ListenAndServe(addr, mux)) }()
}

func main() {
	startPprof()
	var cfg saf.Config
	flag.StringVar(&cfg.DataDir, "data", env("SAF_DATA", "/var/lib/sentinel-fim"), "répertoire de données")
	flag.StringVar(&cfg.Listen, "listen", env("SAF_LISTEN", ":8443"), "adresse d'écoute HTTPS")
	flag.StringVar(&cfg.PublicHost, "public-host", env("SAF_PUBLIC_HOST", "localhost"), "nom(s) DNS/IP utilisés par les agents (séparés par des virgules)")
	flag.StringVar(&cfg.TLSCert, "tls-cert", env("SAF_TLS_CERT", ""), "certificat TLS (PEM) — sinon une PKI interne est générée")
	flag.StringVar(&cfg.TLSKey, "tls-key", env("SAF_TLS_KEY", ""), "clé privée TLS (PEM)")
	flag.StringVar(&cfg.AdminPass, "admin-password", env("SAF_ADMIN_PASSWORD", ""), "mot de passe initial du compte admin (premier démarrage)")
	flag.StringVar(&cfg.AdminPassFile, "admin-password-file", env("SAF_ADMIN_PASSWORD_FILE", ""), "fichier du mot de passe initial à usage unique (changement exigé à la première connexion)")
	flag.StringVar(&cfg.BrandFile, "brand", env("SAF_BRAND", ""), "fichier de charte (marque blanche)")
	flag.IntVar(&cfg.MaxEvents, "max-events", 250000, "événements conservés en mémoire")
	flag.StringVar(&cfg.AgentsDir, "agents-dir", env("SAF_AGENTS_DIR", ""), "paquets d'agents livrés avec le serveur (servis sous /download/ ; <données>/dist est prioritaire)")
	flag.BoolVar(&cfg.DevInsecure, "dev-insecure-http", false, "servir en HTTP clair (développement uniquement)")
	flag.StringVar(&cfg.AgentServers, "agent-servers", env("SAF_AGENT_SERVERS", ""), "serveurs donnés aux agents, hôte:port séparés par des virgules (haute disponibilité)")
	standbyOf := flag.String("standby-of", env("SAF_STANDBY_OF", ""), "URL du serveur principal : ce serveur devient son secours (haute disponibilité)")
	replToken := flag.String("repl-token-file", env("SAF_REPL_TOKEN_FILE", ""), "jeton de réplication (jeton:empreinte de l'autorité)")
	peer := flag.String("peer", env("SAF_PEER", ""), "URL de l'autre serveur (haute disponibilité : refus de démarrer en principal s'il l'est déjà)")
	version := flag.Bool("version", false, "afficher la version")
	decommission := flag.Bool("decommission", false, "mise hors service : effacer définitivement données, clés et réglages (serveur arrêté ; voir docs/MISE-HORS-SERVICE.md)")
	confirm := flag.String("confirm", "", "avec -decommission : chemin du répertoire de données, répété pour confirmer")
	flag.Parse()
	if *version {
		println(saf.Version)
		return
	}
	if *decommission {
		if err := saf.Decommission(cfg.DataDir, *confirm, os.Stdout); err != nil {
			log.Fatalf("mise hors service : %v", err)
		}
		return
	}

	// cluster (<data>/cluster.json): election, active / active or active / passive
	if cc, err := saf.LoadClusterConfig(cfg.DataDir); err != nil {
		log.Fatalf("cluster : %v", err)
	} else if cc != nil {
		runCluster(cfg)
		return
	}

	if *standbyOf != "" {
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			sig := make(chan os.Signal, 1)
			signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
			<-sig
			cancel()
		}()
		if err := saf.RunStandby(ctx, saf.StandbyConfig{DataDir: cfg.DataDir, Primary: *standbyOf, TokenFile: *replToken, Listen: cfg.Listen}); err != nil {
			log.Fatalf("secours : %v", err)
		}
		return
	}
	if err := saf.CheckFencing(cfg.DataDir, *peer); err != nil {
		log.Fatalf("haute disponibilité : %v", err)
	}
	app, err := saf.New(cfg)
	if err != nil {
		log.Fatalf("démarrage : %v", err)
	}
	stop := make(chan struct{})
	go app.Housekeeping(stop)

	srv := &http.Server{
		Addr: cfg.Listen, Handler: app.Handler(), TLSConfig: app.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 120 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 64 << 10,
	}
	go func() {
		_, port, _ := strings.Cut(cfg.Listen, ":")
		log.Printf("%s %s — console : https://%s:%s", app.Brand.Name, saf.Version, strings.Split(cfg.PublicHost, ",")[0], port)
		var err error
		if cfg.DevInsecure {
			log.Printf("ATTENTION : HTTP clair (mode développement)")
			err = srv.ListenAndServe()
		} else {
			err = srv.ListenAndServeTLS("", "")
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("serveur : %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Printf("arrêt en cours…")
	close(stop)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(ctx)
	app.Store.Close()
}

// runCluster serves a node of a cluster: data node or witness (arbitre).
func runCluster(cfg saf.Config) {
	node, err := saf.NewClusterNode(cfg.DataDir, cfg)
	if err != nil {
		log.Fatalf("cluster : %v", err)
	}
	srv := &http.Server{
		Addr: cfg.Listen, Handler: node, TLSConfig: node.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 120 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 64 << 10,
	}
	// a leader that steps down leaves at once; systemd starts it again as a follower
	node.Exit = func(code int) {
		srv.Close()
		os.Exit(code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := node.Run(ctx); err != nil {
			log.Fatalf("cluster : %v", err)
		}
	}()
	go func() {
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("cluster : écoute %s : %v", cfg.Listen, err)
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Printf("arrêt du nœud…")
	node.Drain(8 * time.Second) // a leader stops only once a follower holds its writes
	sc, c2 := context.WithTimeout(context.Background(), 10*time.Second)
	srv.Shutdown(sc)
	c2()
	cancel()
	<-done
}
