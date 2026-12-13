// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — Linux real-time monitoring.
//
// inotify reports every change below the monitored directories (pruned to
// the paths that can match a pattern); fanotify, when the agent runs with
// CAP_SYS_ADMIN, reports which process closed a file after writing it, which
// gives "who / which program / which parent / which human account (loginuid)"
// without kernel modules, eBPF or auditd.

//go:build linux

package agent

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

type linuxWatcher struct {
	a      *Agent
	fd     int
	mu     sync.Mutex
	wd     map[int]string // watch descriptor → directory
	dirs   map[string]int
	fan    int
	fid    *fidWatcher
	marked map[string]bool
	closed bool
}

func newWatcher() (watcher, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("inotify : %v", err)
	}
	return &linuxWatcher{fd: fd, wd: map[int]string{}, dirs: map[string]int{}, fan: -1, marked: map[string]bool{}}, nil
}

const inMask = syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_MODIFY | syscall.IN_CLOSE_WRITE | syscall.IN_ATTRIB |
	syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO | syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF | syscall.IN_ONLYDIR

func (w *linuxWatcher) Start(a *Agent) error {
	w.a = a
	go w.readInotify()
	if err := w.initFanotify(); err != nil {
		a.Stats.Lock()
		a.Stats.AttrMode = "sans attribution (" + err.Error() + ")"
		a.Stats.Unlock()
		log.Printf("attribution des processus indisponible : %v", err)
	} else {
		a.Stats.Lock()
		a.Stats.AttrMode = "fanotify"
		a.Stats.Unlock()
		go w.readFanotify()
	}
	if fw, err := newFidWatcher(a); err == nil {
		w.fid = fw
		go fw.run()
		a.Stats.Lock()
		a.Stats.AttrMode += " + créations/suppressions/droits (FID)"
		a.Stats.Unlock()
	} else {
		log.Printf("attribution des créations et suppressions indisponible : %v", err)
	}
	return nil
}

func (w *linuxWatcher) Close() {
	w.mu.Lock()
	w.closed = true
	w.mu.Unlock()
	syscall.Close(w.fd)
	if w.fan >= 0 {
		syscall.Close(w.fan)
	}
}

// Update (re)installs watches on every directory that can hold a monitored file.
func (w *linuxWatcher) Update(roots []string) {
	ps := w.a.Patterns()
	w.mu.Lock()
	for wd, d := range w.wd { // drop directories no longer in scope
		if !ps.MayContain(d) && !isRootOf(d, roots) {
			syscall.InotifyRmWatch(w.fd, uint32(wd))
			delete(w.wd, wd)
			delete(w.dirs, d)
		}
	}
	w.mu.Unlock()
	for _, r := range roots {
		fi, err := os.Stat(r)
		if err != nil {
			// root missing (yet): watch the closest existing parent
			for p := filepath.Dir(r); p != "/" && p != "."; p = filepath.Dir(p) {
				if _, err := os.Stat(p); err == nil {
					w.add(p)
					break
				}
			}
			continue
		}
		if !fi.IsDir() {
			w.add(filepath.Dir(r))
			continue
		}
		w.addTree(r)
		w.mark(r)
	}
	w.mu.Lock()
	n := len(w.wd)
	w.mu.Unlock()
	w.a.Stats.Lock()
	w.a.Stats.Watches = n
	w.a.Stats.Unlock()
}

func isRootOf(d string, roots []string) bool {
	for _, r := range roots {
		if d == r || d == filepath.Dir(r) {
			return true
		}
	}
	return false
}

func (w *linuxWatcher) add(dir string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.dirs[dir]; ok || w.closed {
		return
	}
	wd, err := syscall.InotifyAddWatch(w.fd, dir, inMask)
	if err != nil {
		if err == syscall.ENOSPC {
			log.Printf("limite inotify atteinte (fs.inotify.max_user_watches) : %s couvert par l'analyse périodique", dir)
		}
		return
	}
	w.wd[wd], w.dirs[dir] = dir, wd
}

func (w *linuxWatcher) addTree(root string) {
	ps := w.a.Patterns()
	walkEntries(root, func(p string, fi os.FileInfo) bool {
		if !fi.IsDir() {
			return true
		}
		if p != root && !ps.MayContain(p) {
			return false
		}
		w.add(p)
		return true
	})
}

func (w *linuxWatcher) readInotify() {
	buf := make([]byte, 64*1024)
	for {
		n, err := syscall.Read(w.fd, buf)
		if err != nil || n <= 0 {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		var lastFrom string
		var lastCookie uint32
		for off := 0; off+syscall.SizeofInotifyEvent <= n; {
			ev := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[off]))
			nameb := buf[off+syscall.SizeofInotifyEvent : off+syscall.SizeofInotifyEvent+int(ev.Len)]
			off += syscall.SizeofInotifyEvent + int(ev.Len)
			name := string(bytes.TrimRight(nameb, "\x00"))
			if ev.Mask&syscall.IN_Q_OVERFLOW != 0 {
				log.Printf("file d'événements inotify saturée : analyse de rattrapage")
				go w.a.Scan(bgctx(), false, "scan")
				continue
			}
			w.mu.Lock()
			dir := w.wd[int(ev.Wd)]
			w.mu.Unlock()
			if dir == "" {
				continue
			}
			if ev.Mask&syscall.IN_IGNORED != 0 {
				w.mu.Lock()
				delete(w.wd, int(ev.Wd))
				delete(w.dirs, dir)
				w.mu.Unlock()
				continue
			}
			p := dir
			if name != "" {
				p = filepath.Join(dir, name)
			}
			isDir := ev.Mask&syscall.IN_ISDIR != 0
			switch {
			case isDir && ev.Mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0:
				if w.a.Patterns().MayContain(p) {
					w.addTree(p)
					// files created before the watch existed
					walkMonitored(p, w.a.Patterns(), func(f string, _ os.FileInfo) { w.a.Notify(f, "inotify", "") })
				}
			case isDir && ev.Mask&(syscall.IN_DELETE|syscall.IN_MOVED_FROM) != 0:
				for _, f := range w.a.state.Paths() {
					if strings.HasPrefix(f, p+"/") {
						w.a.Notify(f, "inotify", "")
					}
				}
			case isDir:
			case ev.Mask&syscall.IN_MOVED_FROM != 0:
				lastFrom, lastCookie = p, ev.Cookie
				w.a.Notify(p, "inotify", "")
			case ev.Mask&syscall.IN_MOVED_TO != 0:
				old := ""
				if ev.Cookie == lastCookie && lastFrom != "" {
					old = lastFrom
				}
				w.a.Notify(p, "inotify", old)
			default:
				w.a.Notify(p, "inotify", "")
			}
		}
	}
}

// ---------------------------------------------------------------- fanotify

const (
	fanClassNotif     = 0x0
	fanCloexec        = 0x1
	fanUnlimitedQueue = 0x10
	fanMarkAdd        = 0x1
	fanMarkMount      = 0x10
	fanMarkFilesystem = 0x100
	fanModify         = 0x2
	fanCloseWrite     = 0x8
	fanQOverflow      = 0x4000
	fanEventMetaLen   = 24
	fanotifyMetaVer   = 3
)

// oLargefile: the architecture's O_LARGEFILE (0 on 64-bit, where the kernel
// forces it). The x86 value 0x8000 is O_DIRECTORY on arm64: fanotify_init
// rejects it with EINVAL.
const oLargefile = syscall.O_LARGEFILE

func (w *linuxWatcher) initFanotify() error {
	fd, _, errno := syscall.Syscall(syscall.SYS_FANOTIFY_INIT, fanClassNotif|fanCloexec|fanUnlimitedQueue, uintptr(syscall.O_RDONLY|oLargefile|syscall.O_CLOEXEC), 0)
	if errno != 0 {
		return fmt.Errorf("fanotify_init : %v", errno)
	}
	w.fan = int(fd)
	return nil
}

// mark subscribes to close-after-write events on the mount holding root.
func (w *linuxWatcher) mark(root string) {
	mnt := mountOf(root)
	if w.fid != nil {
		w.fid.mark(mnt)
	}
	if w.fan < 0 {
		return
	}
	w.mu.Lock()
	done := w.marked[mnt]
	w.marked[mnt] = true
	w.mu.Unlock()
	if done {
		return
	}
	p, _ := syscall.BytePtrFromString(mnt)
	// FAN_MODIFY is delivered while the writer is alive (a shell redirection
	// closes the file only when the process exits); CLOSE_WRITE covers mmap.
	// A filesystem mark (Linux 4.20+) follows the superblock: writes made
	// through any mount or mount namespace (containers, systemd sandboxes)
	// are seen. Older kernels fall back to the mount mark.
	if err := fanotifyMark(w.fan, fanMarkAdd|fanMarkFilesystem, fanModify|fanCloseWrite, p); err != nil {
		if err := fanotifyMark(w.fan, fanMarkAdd|fanMarkMount, fanModify|fanCloseWrite, p); err != nil {
			log.Printf("fanotify %s : %v", mnt, err)
		}
	}
}

func mountOf(p string) string {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "/"
	}
	best := "/"
	for _, l := range strings.Split(string(b), "\n") {
		fs := strings.Fields(l)
		if len(fs) < 5 {
			continue
		}
		m := strings.ReplaceAll(fs[4], `\040`, " ")
		if (p == m || strings.HasPrefix(p, strings.TrimSuffix(m, "/")+"/")) && len(m) > len(best) {
			best = m
		}
	}
	return best
}

func (w *linuxWatcher) readFanotify() {
	buf := make([]byte, 4096*fanEventMetaLen)
	self := int32(os.Getpid())
	for {
		n, err := syscall.Read(w.fan, buf)
		if err != nil || n <= 0 {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		for off := 0; off+fanEventMetaLen <= n; {
			evLen := binary.LittleEndian.Uint32(buf[off:])
			ver := buf[off+4]
			mask := binary.LittleEndian.Uint64(buf[off+8:])
			fd := int32(binary.LittleEndian.Uint32(buf[off+16:]))
			pid := int32(binary.LittleEndian.Uint32(buf[off+20:]))
			if evLen < fanEventMetaLen || ver != fanotifyMetaVer {
				break
			}
			off += int(evLen)
			if mask&fanQOverflow != 0 || fd < 0 {
				continue
			}
			path, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
			syscall.Close(int(fd))
			if err != nil || pid == self {
				continue
			}
			if _, ok := w.a.Patterns().Category(path); !ok {
				continue
			}
			if prev := w.a.attr.lookup(path, time.Now()); prev != nil && prev.pid == int64(pid) && prev.exe != "" && time.Since(prev.at) < 2*time.Second {
				continue // same writer, already described
			}
			pi := describeProcess(int64(pid))
			if pi.exe == "" {
				if prev := w.a.attr.lookup(path, time.Now()); prev != nil && prev.pid == int64(pid) {
					continue // keep the description taken while the process was alive
				}
				pi.exe = fmt.Sprintf("(processus %d terminé avant identification)", pid)
			}
			w.a.attr.record(path, pi)
			w.a.Notify(path, "fanotify", "")
		}
	}
}
