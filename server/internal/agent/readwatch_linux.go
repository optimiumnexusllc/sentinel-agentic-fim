// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build linux && (amd64 || arm64)

package agent

import (
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"sync"
	"syscall"
)

const (
	fanAccessPerm = 0x20000
	fanClassCont  = 0x4
	fanAllow      = 0x1
	fanMarkFlush  = 0x80
)

var (
	readFanMu sync.Mutex
	readFan   = -1
)

// platformReadWatch: a fanotify group with one inode mark per file; the
// marks are rebuilt at each policy (files recreated, list changed).
//
// FAN_ACCESS_PERM: the reader waits for the agent's answer, so that even a
// short-lived program (cat, a script) is still alive when it is described.
// The answer is always "allow", given right after the description (about a
// millisecond); if the agent stops, the kernel allows pending reads.
func platformReadWatch(a *Agent, files []string) []string {
	readFanMu.Lock()
	defer readFanMu.Unlock()
	if readFan < 0 {
		if len(files) == 0 {
			return nil
		}
		fd, _, errno := syscall.Syscall(syscall.SYS_FANOTIFY_INIT, fanClassCont|fanCloexec|fanUnlimitedQueue, uintptr(syscall.O_RDONLY|oLargefile|syscall.O_CLOEXEC), 0)
		if errno != 0 {
			log.Printf("surveillance des lectures : fanotify indisponible (%v)", errno)
			return nil
		}
		readFan = int(fd)
		go readFanLoop(a, readFan)
	}
	// FAN_MARK_FLUSH without MOUNT/FILESYSTEM removes the inode marks
	if err := fanotifyMark(readFan, fanMarkFlush, 0, nil); err != nil {
		log.Printf("surveillance des lectures : %v", err)
	}
	var done []string
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil || fi.IsDir() {
			continue
		}
		p, _ := syscall.BytePtrFromString(f)
		if err := fanotifyMark(readFan, fanMarkAdd, fanAccessPerm, p); err != nil {
			log.Printf("surveillance des lectures de %s : %v", f, err)
			continue
		}
		done = append(done, f)
	}
	return done
}

// handleReadPerm describes the reader, answers "allow" (always, even on a
// panic) and reports the read.
func handleReadPerm(a *Agent, fan int, fd, pid, self int32) {
	var pi *procInfo
	var path string
	func() {
		defer func() {
			resp := make([]byte, 8)
			binary.LittleEndian.PutUint32(resp, uint32(fd))
			binary.LittleEndian.PutUint32(resp[4:], fanAllow)
			syscall.Write(fan, resp)
			syscall.Close(int(fd))
			recover()
		}()
		if pid == self {
			return
		}
		path, _ = os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
		pi = describeProcessLite(int64(pid))
	}()
	if pi == nil || path == "" {
		return
	}
	if pi.exe == "" {
		pi.exe = fmt.Sprintf("(processus %d terminé avant identification)", pid)
	}
	pi.op = "lecture"
	pi.exeSHA = exeSHA(pi.exe) // after the answer: the reader does not wait for the hash
	a.reportRead(path, pi, "fanotify")
}

func readFanLoop(a *Agent, fan int) {
	buf := make([]byte, 1024*fanEventMetaLen)
	self := int32(os.Getpid())
	for {
		n, err := syscall.Read(fan, buf)
		if err != nil || n <= 0 {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		for off := 0; off+fanEventMetaLen <= n; {
			evLen := binary.LittleEndian.Uint32(buf[off:])
			if evLen < fanEventMetaLen || buf[off+4] != fanotifyMetaVer {
				break
			}
			fd := int32(binary.LittleEndian.Uint32(buf[off+16:]))
			pid := int32(binary.LittleEndian.Uint32(buf[off+20:]))
			mask := binary.LittleEndian.Uint64(buf[off+8:])
			off += int(evLen)
			if mask&fanQOverflow != 0 || fd < 0 {
				continue
			}
			handleReadPerm(a, fan, fd, pid, self)
		}
	}
}
