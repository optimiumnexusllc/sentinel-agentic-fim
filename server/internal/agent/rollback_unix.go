// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"syscall"
)

// replaceContent writes next to the file then renames it over: never a
// half-written file; owner and mode are kept.
func replaceContent(p string, data []byte, mode os.FileMode, old os.FileInfo, existed bool) error {
	tmp := filepath.Join(filepath.Dir(p), "."+filepath.Base(p)+".saf-rollback")
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if existed {
		if st, ok := old.Sys().(*syscall.Stat_t); ok {
			os.Lchown(tmp, int(st.Uid), int(st.Gid))
		}
	}
	os.Chmod(tmp, mode)
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
