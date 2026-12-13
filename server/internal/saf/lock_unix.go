//go:build unix && !aix && !solaris

// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockDataDir guarantees a single server instance per data directory.
func lockDataDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("répertoire de données déjà utilisé par une autre instance (%s)", dir)
	}
	return f, nil
}

// dataDirLockExclusive tells whether lockDataDir really excludes a second
// holder (decommissioning relies on it to refuse a running server).
const dataDirLockExclusive = true
