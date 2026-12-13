// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/wipe"
)

// Decommission permanently removes every datum and setting of a stopped
// server (CRA Annex I Part I (2)(m)): keys, TLS authority, tokens and SSH
// deployment keys are overwritten with random bytes, then the data directory
// is deleted. confirm must repeat the absolute path of the directory.
// The audit trail goes with it: export or archive it first (docs/MISE-HORS-SERVICE.md).
func Decommission(dataDir, confirm string, out io.Writer) error {
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if c, _ := filepath.Abs(confirm); confirm == "" || c != abs {
		return fmt.Errorf("confirmation absente : répétez le chemin du répertoire de données (-confirm %s)", abs)
	}
	if err := wipe.SafeRoot(abs); err != nil {
		return err
	}
	st, err := os.Stat(abs)
	if err != nil || !st.IsDir() {
		return fmt.Errorf("répertoire de données introuvable : %s", abs)
	}
	if _, err := os.Stat(filepath.Join(abs, "keys")); err != nil {
		if _, err2 := os.Stat(filepath.Join(abs, "audit.jsonl")); err2 != nil {
			return fmt.Errorf("%s ne ressemble pas à un répertoire de données SENTINEL-AGENTIC-FIM (ni keys/ ni audit.jsonl)", abs)
		}
	}
	// a running server holds the store lock (<data>/db/.lock): never pull
	// the data from under it
	if !dataDirLockExclusive {
		return fmt.Errorf("mise hors service non prise en charge sur ce système : aucun verrou ne garantit que le serveur est arrêté ; arrêtez-le puis effacez %s selon docs/MISE-HORS-SERVICE.md", abs)
	}
	if db := filepath.Join(abs, "db"); dirExists(db) {
		lock, err := lockDataDir(db)
		if err != nil {
			return fmt.Errorf("arrêtez d'abord le serveur : %w", err)
		}
		lock.Close()
	}
	rep := wipe.Tree(abs, false)
	fmt.Fprintf(out, "mise hors service de %s :\n  %d fichier(s) secret(s) écrasé(s) puis supprimé(s) (%d octets)\n  %d fichier(s) supprimé(s) au total\n",
		abs, rep.Shredded, rep.Bytes, rep.Removed)
	for _, e := range rep.Errors {
		fmt.Fprintf(out, "  erreur : %s\n", e)
	}
	fmt.Fprintf(out, "À faire aussi : sauvegardes, serveur de secours (même commande), exports SIEM et archives scellées conservées hors du serveur ;\n"+
		"détruire la clé du chiffrement de disque pour rendre illisibles les copies (instantanés, SSD).\n")
	if len(rep.Errors) > 0 {
		return fmt.Errorf("%d élément(s) non supprimé(s)", len(rep.Errors))
	}
	return nil
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}
