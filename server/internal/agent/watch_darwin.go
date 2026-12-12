// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: macOS real-time notifications (kqueue).
//
// kqueue reports changes on open descriptors: each monitored directory
// (entries added, removed, renamed) and each monitored file (content,
// attributes, deletion) is opened with O_EVTONLY, within a descriptor budget;
// the rest is covered by the scans.

package agent

import (
	"log"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const (
	oEvtOnly    = 0x8000
	kqMaxFDs    = 8000
	noteVnodeFl = syscall.NOTE_WRITE | syscall.NOTE_DELETE | syscall.NOTE_EXTEND | syscall.NOTE_ATTRIB | syscall.NOTE_RENAME | syscall.NOTE_REVOKE
)

type darwinWatcher struct {
	a     *Agent
	kq    int
	mu    sync.Mutex
	paths map[int]string // fd -> path
	fds   map[string]int // path -> fd
	isDir map[int]bool
}

func newWatcher() (watcher, error) {
	kq, err := syscall.Kqueue()
	if err != nil {
		return nil, err
	}
	var rl syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl) == nil && rl.Cur < kqMaxFDs+1024 {
		rl.Cur = min(rl.Max, kqMaxFDs+1024)
		syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rl)
	}
	return &darwinWatcher{kq: kq, paths: map[int]string{}, fds: map[string]int{}, isDir: map[int]bool{}}, nil
}

func (w *darwinWatcher) Start(a *Agent) error {
	w.a = a
	a.Stats.Lock()
	a.Stats.AttrMode = "kqueue (sans attribution du programme)"
	a.Stats.Unlock()
	go w.loop()
	return nil
}

func (w *darwinWatcher) add(p string, dir bool) {
	if _, ok := w.fds[p]; ok || len(w.fds) >= kqMaxFDs {
		return
	}
	fd, err := syscall.Open(p, oEvtOnly|syscall.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	ev := syscall.Kevent_t{Ident: uint64(fd), Filter: syscall.EVFILT_VNODE, Flags: syscall.EV_ADD | syscall.EV_CLEAR, Fflags: noteVnodeFl}
	if _, err := syscall.Kevent(w.kq, []syscall.Kevent_t{ev}, nil, nil); err != nil {
		syscall.Close(fd)
		return
	}
	w.fds[p], w.paths[fd], w.isDir[fd] = fd, p, dir
}

func (w *darwinWatcher) remove(p string) {
	if fd, ok := w.fds[p]; ok {
		syscall.Close(fd) // closing the descriptor removes its kevents
		delete(w.fds, p)
		delete(w.paths, fd)
		delete(w.isDir, fd)
	}
}

// Update watches the monitored roots: directories and the files that match.
func (w *darwinWatcher) Update(roots []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	keep := map[string]bool{}
	ps := w.a.Patterns()
	for _, r := range roots {
		filepath.Walk(r, func(p string, fi os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if fi.IsDir() {
				if !ps.MayContain(p) && p != r {
					return filepath.SkipDir
				}
				keep[p] = true
				w.add(p, true)
				return nil
			}
			if _, ok := ps.Category(p); ok && fi.Mode().IsRegular() {
				keep[p] = true
				w.add(p, false)
			}
			return nil
		})
	}
	for p := range w.fds {
		if !keep[p] {
			w.remove(p)
		}
	}
	if len(w.fds) >= kqMaxFDs {
		log.Printf("kqueue : %d descripteurs, le reste est couvert par les analyses", kqMaxFDs)
	}
}

func (w *darwinWatcher) loop() {
	evs := make([]syscall.Kevent_t, 64)
	for {
		n, err := syscall.Kevent(w.kq, nil, evs, nil)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return
		}
		for _, ev := range evs[:n] {
			w.mu.Lock()
			p, dir := w.paths[int(ev.Ident)], w.isDir[int(ev.Ident)]
			gone := ev.Fflags&(syscall.NOTE_DELETE|syscall.NOTE_RENAME|syscall.NOTE_REVOKE) != 0
			if gone {
				w.remove(p)
			}
			w.mu.Unlock()
			if p == "" {
				continue
			}
			if dir {
				w.rescanDir(p)
				continue
			}
			w.a.Notify(p, "kqueue", "")
			if gone {
				// editors replace files (write a copy, rename it over): watch the new inode
				w.mu.Lock()
				if _, err := os.Stat(p); err == nil {
					w.add(p, false)
				}
				w.mu.Unlock()
			}
		}
	}
}

// rescanDir: an entry was added, removed or renamed in a watched directory.
func (w *darwinWatcher) rescanDir(dir string) {
	ents, err := os.ReadDir(dir)
	present := map[string]bool{}
	ps := w.a.Patterns()
	if err == nil {
		for _, e := range ents {
			p := filepath.Join(dir, e.Name())
			present[p] = true
			if e.IsDir() {
				if ps.MayContain(p) {
					w.mu.Lock()
					_, known := w.fds[p]
					w.add(p, true)
					w.mu.Unlock()
					if !known {
						w.rescanDir(p)
					}
				}
				continue
			}
			if _, ok := ps.Category(p); ok {
				w.mu.Lock()
				_, known := w.fds[p]
				w.add(p, false)
				w.mu.Unlock()
				if !known {
					w.a.Notify(p, "kqueue", "") // created
				}
			}
		}
	}
	// deletions: monitored files of this directory no longer present
	for _, p := range w.a.state.Paths() {
		if filepath.Dir(p) == dir && !present[p] {
			w.a.Notify(p, "kqueue", "")
		}
	}
}

func (w *darwinWatcher) Close() { syscall.Close(w.kq) }
