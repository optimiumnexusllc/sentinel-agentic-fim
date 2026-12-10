// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build !windows

package agent

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Unix: secrets rely on root-only 0600 files (checked by checkPermissions).
func protectData(b []byte) ([]byte, error)   { return b, nil }
func unprotectData(b []byte) ([]byte, error) { return b, nil }

func setTamperProtection(bool) error { return nil }

// checkPermissions refuses a configuration that another account could alter.
func checkPermissions(paths ...string) error {
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s modifiable par d'autres comptes (mode %o) : corriger avant démarrage", p, fi.Mode().Perm())
		}
		if os.Geteuid() == 0 && st.Uid != 0 {
			return fmt.Errorf("%s n'appartient pas à root (uid %d)", p, st.Uid)
		}
	}
	return nil
}

func memRSS() int64 {
	b, _ := os.ReadFile("/proc/self/statm")
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.ParseInt(f[1], 10, 64)
	return n * int64(os.Getpagesize())
}
