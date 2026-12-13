// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/wipe"
)

// agentMarkers are files only an agent data directory holds: a purge never
// erases a directory that has none of them (a data_dir mistyped as /usr/lib).
var agentMarkers = []string{"node_key", "server_key", "state.json", "spool.jsonl", "status.json", "commands.log"}

// PurgeReport says what Purge erased and what it left.
type PurgeReport struct {
	Shredded int
	Bytes    int64
	Left     []string // not erased, with the reason
}

// CheckPurge refuses, before anything is touched, a configuration whose data
// directory is a system directory or not an agent's.
func CheckPurge(cfg *Config) error {
	if cfg == nil {
		return errors.New("configuration illisible")
	}
	if err := wipe.SafeRoot(cfg.DataDir); err != nil {
		return err
	}
	st, err := os.Stat(cfg.DataDir)
	if os.IsNotExist(err) {
		return nil // nothing left to erase there
	}
	if err != nil || !st.IsDir() {
		return fmt.Errorf("répertoire de données inutilisable : %s", cfg.DataDir)
	}
	entries, _ := os.ReadDir(cfg.DataDir)
	if len(entries) == 0 {
		return nil
	}
	for _, m := range agentMarkers {
		if _, err := os.Stat(filepath.Join(cfg.DataDir, m)); err == nil {
			return nil
		}
	}
	return fmt.Errorf("%s ne contient aucun fichier d'agent (%s) : effacement refusé", cfg.DataDir, strings.Join(agentMarkers, ", "))
}

// ownedFile tells whether a file named by the configuration belongs to the
// agent: under its data or configuration directory, or named after it. A
// log_file pointing at /var/log/syslog is left alone and reported.
func ownedFile(path string, cfg *Config, cfgPath string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	for _, d := range []string{cfg.DataDir, filepath.Dir(cfgPath)} {
		if d == "" {
			continue
		}
		if da, err := filepath.Abs(d); err == nil && wipe.SafeRoot(da) == nil {
			if rel, err := filepath.Rel(da, abs); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return true
			}
		}
	}
	return strings.HasPrefix(strings.ToLower(filepath.Base(abs)), "sentinel-fim")
}

// Purge erases every file of the agent (CRA Annex I Part I (2)(m)): secret,
// pinned authority, log, data directory, then its configuration. The service
// must already be uninstalled. Call CheckPurge first.
func Purge(cfg *Config, cfgPath string) PurgeReport {
	var r PurgeReport
	shred := func(f string) {
		if f == "" {
			return
		}
		if !ownedFile(f, cfg, cfgPath) {
			if _, err := os.Lstat(f); err == nil {
				r.Left = append(r.Left, f+" : hors des répertoires de l'agent, non effacé")
			}
			return
		}
		b, err := wipe.Shred(f)
		r.Bytes += b
		switch {
		case err == nil:
			r.Shredded++
		case !os.IsNotExist(err):
			r.Left = append(r.Left, f+" : "+err.Error())
		}
	}
	shred(cfg.SecretFile)
	shred(cfg.CAFile)
	shred(cfg.LogFile)
	if _, err := os.Stat(cfg.DataDir); err == nil {
		t := wipe.Tree(cfg.DataDir, true)
		r.Shredded += t.Shredded
		r.Bytes += t.Bytes
		r.Left = append(r.Left, t.Errors...)
	}
	shred(cfgPath)
	return r
}
