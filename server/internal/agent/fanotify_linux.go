// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build linux && (amd64 || arm64)

package agent

import (
	"context"
	"syscall"
	"unsafe"
)

var atFdcwd = -100

// fanotifyMark: on 64-bit architectures the 64-bit mask is a single argument.
func fanotifyMark(fd int, flags uint, mask uint64, path *byte) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_FANOTIFY_MARK, uintptr(fd), uintptr(flags), uintptr(mask), uintptr(int64(atFdcwd)), uintptr(unsafe.Pointer(path)), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func bgctx() context.Context { return context.Background() }
