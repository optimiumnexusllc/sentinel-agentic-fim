// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"strings"
	"syscall"
)

// Linux lock: the immutable attribute. No process, root included, can write,
// rename, link or delete the file until the attribute is removed (which needs
// CAP_LINUX_IMMUTABLE and is reported).
func platformLock(p string) error   { return setImmutable(p, true) }
func platformUnlock(p string) error { return setImmutable(p, false) }

func hideFile(string) {}

func platformLocked(_ string, cur FileState) bool { return strings.Contains(cur.Flags, "i") }

func suspendProcess(pid int64) error { return syscall.Kill(int(pid), syscall.SIGSTOP) }
func killProcess(pid int64) error    { return syscall.Kill(int(pid), syscall.SIGKILL) }

var protectedProcs = map[string]bool{"systemd": true, "init": true, "sshd": true, "sentinel-fim-agent": true, "dbus-daemon": true,
	"systemd-journald": true, "systemd-logind": true, "auditd": true, "kthreadd": true}
