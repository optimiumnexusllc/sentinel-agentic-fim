//go:build !unix

// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"os"
	"path/filepath"
)

func lockDataDir(dir string) (*os.File, error) {
	return os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
}
