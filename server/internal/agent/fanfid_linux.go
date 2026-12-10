// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — Linux attribution of namespace changes.
//
// Content writes are attributed by the classic fanotify group (file
// descriptor events). Creations, deletions, renames and permission/owner
// changes carry no file descriptor: they are attributed by a second fanotify
// group reporting directory handles and names (FAN_REPORT_DFID_NAME, Linux
// 5.9+), resolved with open_by_handle_at.

//go:build linux && (amd64 || arm64)

package agent

import (
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	fanReportDFIDName = 0x400 | 0x800 // FAN_REPORT_DIR_FID | FAN_REPORT_NAME
	fanAttrib         = 0x4
	fanMovedFrom      = 0x40
	fanMovedTo        = 0x80
	fanCreate         = 0x100
	fanDelete         = 0x200
	fanInfoDFIDName   = 2
)

type fidWatcher struct {
	a      *Agent
	fd     int
	mu     sync.Mutex
	mounts map[[2]int32]int // fsid → fd of the marked mount (for open_by_handle_at)
	self   int32
}

func newFidWatcher(a *Agent) (*fidWatcher, error) {
	fd, _, errno := syscall.Syscall(syscall.SYS_FANOTIFY_INIT, fanClassNotif|fanCloexec|fanUnlimitedQueue|fanReportDFIDName, uintptr(syscall.O_RDONLY|syscall.O_CLOEXEC), 0)
	if errno != 0 {
		return nil, fmt.Errorf("fanotify FID (noyau 5.9+ requis) : %v", errno)
	}
	return &fidWatcher{a: a, fd: int(fd), mounts: map[[2]int32]int{}, self: int32(os.Getpid())}, nil
}

func (w *fidWatcher) mark(mnt string) {
	var st syscall.Statfs_t
	if syscall.Statfs(mnt, &st) != nil {
		return
	}
	key := [2]int32{st.Fsid.X__val[0], st.Fsid.X__val[1]}
	w.mu.Lock()
	_, done := w.mounts[key]
	w.mu.Unlock()
	if done {
		return
	}
	mfd, err := syscall.Open(mnt, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	p, _ := syscall.BytePtrFromString(mnt)
	if err := fanotifyMark(w.fd, fanMarkAdd|fanMarkFilesystem, fanCreate|fanDelete|fanMovedFrom|fanMovedTo|fanAttrib, p); err != nil {
		syscall.Close(mfd)
		log.Printf("fanotify FID %s : %v", mnt, err)
		return
	}
	w.mu.Lock()
	w.mounts[key] = mfd
	w.mu.Unlock()
}

// resolve turns a (fsid, file_handle) into a directory path.
func (w *fidWatcher) resolve(fsid [2]int32, handle []byte) string {
	w.mu.Lock()
	mfd, ok := w.mounts[fsid]
	w.mu.Unlock()
	if !ok {
		return ""
	}
	fd, _, errno := syscall.Syscall(sysOpenByHandleAt, uintptr(mfd), uintptr(unsafe.Pointer(&handle[0])), uintptr(0x200000|syscall.O_CLOEXEC)) // O_PATH
	if errno != 0 {
		return ""
	}
	defer syscall.Close(int(fd))
	p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return ""
	}
	return p
}

func (w *fidWatcher) run() {
	buf := make([]byte, 256*1024)
	for {
		n, err := syscall.Read(w.fd, buf)
		if err != nil || n <= 0 {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		for off := 0; off+fanEventMetaLen <= n; {
			evLen := int(binary.LittleEndian.Uint32(buf[off:]))
			if evLen < fanEventMetaLen || off+evLen > n {
				break
			}
			mask := binary.LittleEndian.Uint64(buf[off+8:])
			pid := int32(binary.LittleEndian.Uint32(buf[off+20:]))
			rec := buf[off+fanEventMetaLen : off+evLen]
			off += evLen
			if pid == w.self || mask&fanQOverflow != 0 {
				continue
			}
			for len(rec) >= 4 {
				typ, ln := rec[0], int(binary.LittleEndian.Uint16(rec[2:]))
				if ln < 4 || ln > len(rec) {
					break
				}
				info := rec[:ln]
				rec = rec[ln:]
				if typ != fanInfoDFIDName || len(info) < 4+8+8 {
					continue
				}
				fsid := [2]int32{int32(binary.LittleEndian.Uint32(info[4:])), int32(binary.LittleEndian.Uint32(info[8:]))}
				hb := int(binary.LittleEndian.Uint32(info[12:]))
				if 12+8+hb > len(info) {
					continue
				}
				handle := info[12 : 12+8+hb] // struct file_handle
				name := info[12+8+hb:]
				if i := indexByte(name, 0); i >= 0 {
					name = name[:i]
				}
				dir := w.resolve(fsid, append([]byte(nil), handle...))
				if dir == "" || len(name) == 0 {
					continue
				}
				p := filepath.Join(dir, string(name))
				if _, ok := w.a.Patterns().Category(p); !ok {
					continue
				}
				pi := describeProcess(int64(pid))
				pi.op = fanOpName(mask)
				w.a.attr.record(p, pi)
				w.a.Notify(p, "fanotify", "")
			}
		}
	}
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func fanOpName(m uint64) string {
	switch {
	case m&fanDelete != 0:
		return "suppression"
	case m&fanCreate != 0:
		return "création"
	case m&(fanMovedFrom|fanMovedTo) != 0:
		return "renommage"
	case m&fanAttrib != 0:
		return "droits/propriétaire"
	}
	return ""
}

var _ = time.Now
