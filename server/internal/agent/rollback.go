// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: rollback of one change.
//
// The content to write back travels inside the signed policy (Ed25519 of the
// server), with its SHA-256; the agent refuses:
//   - a path outside the monitored patterns, or one of its own files;
//   - a file whose current content is no longer the one of the change
//     (a newer change is never overwritten);
//   - a file under protection (lock): the protection restores by itself.
// A created file is not deleted but moved to the agent's quarantine, from
// where it can be put back.

package agent

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func (a *Agent) rollback(c Command) (string, error) {
	p, op := c.Args["path"], c.Args["op"]
	if p == "" || filepath.Clean(p) != p || !filepath.IsAbs(p) || strings.Contains(p, "..") {
		return "", errors.New("chemin refusé")
	}
	if _, ok := a.Patterns().Category(p); !ok {
		return "", errors.New("chemin hors des profils surveillés : restauration refusée")
	}
	if dd, err := filepath.Abs(a.cfg.DataDir); err == nil && (strings.HasPrefix(p, dd+string(filepath.Separator)) || p == dd) {
		return "", errors.New("fichier de l'agent : restauration refusée")
	}
	if a.locks.isLocked(p) {
		return "", errors.New("fichier protégé par un verrou : la protection restaure elle-même le contenu de référence")
	}
	cur := ""
	fi, statErr := os.Lstat(p)
	if statErr == nil {
		if !fi.Mode().IsRegular() {
			return "", errors.New("pas un fichier ordinaire")
		}
		cur = hashFile(p, fi.Size())
	}
	if want := strings.ToLower(c.Args["expect"]); c.Args["force"] != "1" && cur != want {
		if want == "" {
			return "", errors.New("le fichier a été recréé depuis le changement : rien n'est écrasé")
		}
		return "", errors.New("le fichier a encore changé depuis cet événement : rien n'est écrasé (contenu actuel " + short(cur) + ")")
	}
	switch op {
	case "quarantine":
		if statErr != nil {
			return "fichier déjà absent", nil
		}
		qd := filepath.Join(a.cfg.DataDir, "quarantine")
		if err := os.MkdirAll(qd, 0o700); err != nil {
			return "", err
		}
		dst := filepath.Join(qd, cur+"-"+strings.ReplaceAll(filepath.Base(p), string(filepath.Separator), "_"))
		platformUnlock(p)
		if err := os.Rename(p, dst); err != nil {
			// another file system: copy then remove
			b, rerr := os.ReadFile(p)
			if rerr != nil {
				return "", rerr
			}
			if werr := os.WriteFile(dst, b, 0o600); werr != nil {
				return "", werr
			}
			if err := os.Remove(p); err != nil {
				return "", err
			}
		}
		os.Chmod(dst, 0o600)
		os.WriteFile(dst+".path", []byte(p), 0o600)
		return "fichier mis en quarantaine : " + dst, nil
	case "restore":
		data, err := base64.StdEncoding.DecodeString(c.Args["content"])
		if err != nil {
			return "", errors.New("contenu illisible")
		}
		h := sha256.Sum256(data)
		if hex.EncodeToString(h[:]) != strings.ToLower(c.Args["sha256"]) {
			return "", errors.New("contenu différent de son empreinte signée")
		}
		mode := os.FileMode(0o644)
		if statErr == nil {
			mode = fi.Mode().Perm()
		} else if m, err := strconv.ParseUint(c.Args["mode"], 8, 32); err == nil && m > 0 {
			mode = os.FileMode(m) & 0o7777
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return "", err
		}
		if err := replaceContent(p, data, mode, fi, statErr == nil); err != nil {
			return "", err
		}
		os.Chmod(p, mode)
		return fmt.Sprintf("version précédente restaurée (%s, %d octet(s))", short(hex.EncodeToString(h[:])), len(data)), nil
	}
	return "", errors.New("opération de restauration inconnue")
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	if s == "" {
		return "absent"
	}
	return s
}
