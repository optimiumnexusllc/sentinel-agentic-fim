//go:build aix || solaris

// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockDataDir guarantees a single server instance per data directory
// (POSIX record lock: AIX and Solaris have no flock).
func lockDataDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	lk := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &lk); err != nil {
		f.Close()
		return nil, fmt.Errorf("répertoire de données déjà utilisé par une autre instance (%s)", dir)
	}
	return f, nil
}

// dataDirLockExclusive tells whether lockDataDir really excludes a second
// holder (decommissioning relies on it to refuse a running server).
const dataDirLockExclusive = true
