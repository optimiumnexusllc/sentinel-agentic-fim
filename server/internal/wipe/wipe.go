// Copyright (c) Optimium Nexus LLC. All rights reserved.

// Package wipe removes the product's data at decommissioning (Reg. (EU)
// 2024/2847, Annex I Part I (2)(m)): secrets are overwritten with random bytes
// and synced before deletion, then the whole directory is removed.
//
// Overwriting is a best effort on copy-on-write file systems, SSD and
// snapshots: the documented decommissioning procedure (docs/MISE-HORS-SERVICE.md)
// relies on disk encryption, whose key destruction makes every copy unreadable.
package wipe

import (
	"crypto/rand"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Report counts what was destroyed.
type Report struct {
	Shredded int   // secret files overwritten then deleted
	Removed  int   // other files deleted
	Bytes    int64 // bytes overwritten
	Errors   []string
}

// IsSecret tells whether a file holds key material or credentials.
func IsSecret(path string) bool {
	n := strings.ToLower(filepath.Base(path))
	dir := strings.ToLower(filepath.Base(filepath.Dir(path)))
	if dir == "keys" || dir == "tls" || dir == "netssh" {
		return true
	}
	for _, s := range []string{".key", ".pem", ".p12", ".pfx", "secret", "token", "node.json", "identity", "password", ".seal"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// Shred overwrites a regular file with random bytes, syncs it, then deletes it.
func Shred(path string) (int64, error) {
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return 0, os.Remove(path) // link, socket, device: removed, never written through
	}
	f, err := os.OpenFile(path, os.O_WRONLY|oNoFollow, 0)
	if err != nil {
		return 0, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return 0, os.Remove(path)
	}
	n, err := io.CopyN(f, rand.Reader, st.Size())
	if err == nil {
		err = f.Sync()
	}
	f.Close()
	if err != nil {
		return n, err
	}
	return n, os.Remove(path)
}

// Tree shreds the secrets under dir (every file when all is true), then
// removes the directory itself. Symbolic links are deleted, never followed.
func Tree(dir string, all bool) Report {
	var r Report
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			r.Errors = append(r.Errors, err.Error())
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if all || IsSecret(p) {
			n, err := Shred(p)
			r.Bytes += n
			if err != nil {
				r.Errors = append(r.Errors, p+" : "+err.Error())
				return nil
			}
			r.Shredded++
		}
		return nil
	})
	count := func() (n int) {
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				n++
			}
			return nil
		})
		return n
	}
	before := count()
	if err := os.RemoveAll(dir); err != nil {
		r.Errors = append(r.Errors, err.Error())
	}
	// what is reported as deleted is what is actually gone
	r.Removed = before - count()
	return r
}

// SafeRoot refuses to wipe a directory that is a file-system root or a
// shallow system directory (a misconfigured data_dir such as /var or C:\).
func SafeRoot(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	abs = filepath.Clean(abs)
	vol := filepath.VolumeName(abs)
	rest := strings.Trim(strings.TrimPrefix(abs, vol), `\/`)
	if rest == "" || !strings.ContainsAny(rest, `\/`) {
		return fmt.Errorf("répertoire refusé pour l'effacement : %s (racine ou répertoire système)", abs)
	}
	return nil
}
