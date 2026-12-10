// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build linux

package agent

import (
	"fmt"
	"os"
	"strings"
	"syscall"
)

// Capability is a local acceptance check.
type Capability struct {
	OK            bool
	Label, Detail string
}

func Capabilities() []Capability {
	var out []Capability
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC)
	if err == nil {
		syscall.Close(fd)
	}
	max := strings.TrimSpace(readTrim("/proc/sys/fs/inotify/max_user_watches"))
	out = append(out, Capability{err == nil, "Surveillance temps réel (inotify)", fmt.Sprintf("%v, max_user_watches=%s", nzErrS(err, "disponible"), max)})
	fd2, _, errno := syscall.Syscall(syscall.SYS_FANOTIFY_INIT, fanClassNotif|fanCloexec, uintptr(syscall.O_RDONLY), 0)
	if errno == 0 {
		syscall.Close(int(fd2))
		out = append(out, Capability{true, "Attribution des processus (fanotify)", "disponible"})
	} else {
		out = append(out, Capability{os.Geteuid() != 0, "Attribution des processus (fanotify)", "indisponible : " + errno.Error() + " (exécuter en root / CAP_SYS_ADMIN)"})
	}
	_, err = os.ReadFile("/etc/shadow")
	out = append(out, Capability{err == nil, "Lecture des fichiers protégés", nzErrS(err, "/etc/shadow lisible (empreinte possible)")})
	return out
}

func nzErrS(err error, ok string) string {
	if err != nil {
		return err.Error()
	}
	return ok
}
