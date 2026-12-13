// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build linux

package agent

import (
	"syscall"
	"testing"
)

// fanotify_init accepts only O_ACCMODE, O_APPEND, O_NONBLOCK, O_SYNC,
// O_DSYNC, O_CLOEXEC, O_LARGEFILE and O_NOATIME as event flags. A hard-coded
// x86 O_LARGEFILE (0x8000) is O_DIRECTORY on arm64 and made every group fail.
func TestFanotifyEventFlagsValidForArch(t *testing.T) {
	if oLargefile&syscall.O_DIRECTORY != 0 {
		t.Fatalf("oLargefile %#x contains O_DIRECTORY on this architecture", oLargefile)
	}
	if oLargefile != syscall.O_LARGEFILE {
		t.Fatalf("oLargefile %#x, want the architecture's O_LARGEFILE %#x", oLargefile, syscall.O_LARGEFILE)
	}
}
