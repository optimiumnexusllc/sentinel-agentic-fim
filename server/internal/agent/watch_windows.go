// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — Windows real-time monitoring (ReadDirectoryChangesW).

//go:build windows

package agent

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	fileListDirectory = 0x1
	notifyFilter      = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x100 // file/dir name, attributes, size, last write, security
)

type winWatcher struct {
	a     *Agent
	mu    sync.Mutex
	roots map[string]syscall.Handle
	audit *winAuditor
}

func newWatcher() (watcher, error) { return &winWatcher{roots: map[string]syscall.Handle{}}, nil }

func (w *winWatcher) Start(a *Agent) error {
	w.a = a
	a.Stats.Lock()
	a.Stats.AttrMode = "sans attribution de processus (audit désactivé)"
	a.Stats.Unlock()
	return nil
}

// startAudit enables the attribution once the monitored roots are known.
func (w *winWatcher) startAudit(roots []string) {
	if w.a.Policy().WindowsAudit == "off" {
		return
	}
	if w.audit != nil {
		go w.audit.applyWhenReady(roots)
		return
	}
	au, err := startWinAudit(w.a, roots)
	if err != nil {
		log.Printf("attribution des processus indisponible : %v", err)
		w.a.Stats.Lock()
		w.a.Stats.AttrMode = "sans attribution (" + err.Error() + ")"
		w.a.Stats.Unlock()
		return
	}
	w.audit = au
	w.a.attrGrace.Store(int64(4 * time.Second))
	log.Printf("attribution par l'audit Windows active (événement 4663) sur %d racine(s)", len(roots))
	w.a.Stats.Lock()
	w.a.Stats.AttrMode = "audit d'accès Windows (événements 4663)"
	w.a.Stats.Unlock()
}

func (w *winWatcher) Update(roots []string) {
	want := map[string]bool{}
	for _, r := range roots {
		if fi, err := os.Stat(r); err == nil && !fi.IsDir() {
			r = filepath.Dir(r)
		}
		want[strings.ToLower(r)] = true
		w.watch(r)
	}
	w.mu.Lock()
	for r, h := range w.roots {
		if !want[strings.ToLower(r)] {
			pCancelIoEx.Call(uintptr(h), 0)
			syscall.CloseHandle(h)
			delete(w.roots, r)
		}
	}
	n := len(w.roots)
	var dirs []string
	for r := range w.roots {
		dirs = append(dirs, r)
	}
	w.mu.Unlock()
	w.a.Stats.Lock()
	w.a.Stats.Watches = n
	w.a.Stats.Unlock()
	w.startAudit(dirs)
}

func (w *winWatcher) watch(root string) {
	w.mu.Lock()
	if _, ok := w.roots[root]; ok {
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()
	p, err := syscall.UTF16PtrFromString(root)
	if err != nil {
		return
	}
	h, err := syscall.CreateFile(p, fileListDirectory, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil,
		syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		log.Printf("surveillance de %s impossible : %v (couvert par l'analyse périodique)", root, err)
		return
	}
	w.mu.Lock()
	w.roots[root] = h
	w.mu.Unlock()
	go w.loop(root, h)
}

func (w *winWatcher) loop(root string, h syscall.Handle) {
	buf := make([]byte, 256*1024)
	var lastOld string
	for {
		var n uint32
		err := syscall.ReadDirectoryChanges(h, &buf[0], uint32(len(buf)), true, notifyFilter, &n, nil, 0)
		w.mu.Lock()
		_, alive := w.roots[root]
		w.mu.Unlock()
		if !alive {
			return
		}
		if err != nil {
			log.Printf("surveillance de %s interrompue : %v ; reprise dans 10 s", root, err)
			time.Sleep(10 * time.Second)
			continue
		}
		if n == 0 { // buffer overflow: events lost
			log.Printf("débordement de la file de %s : analyse de rattrapage", root)
			go w.a.Scan(context.Background(), false, "scan")
			continue
		}
		for _, r := range parseNotify(buf[:n]) {
			name := r.Name
			if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '\\') && i > 1 {
				name = name[:i] // alternate data stream "file:stream": the file itself changed
			}
			p := filepath.Join(root, name)
			switch r.Action {
			case 4:
				lastOld = p
				w.a.Notify(p, "rdcw", "")
			case 5:
				w.a.Notify(p, "rdcw", lastOld)
				lastOld = ""
			default:
				w.a.Notify(p, "rdcw", "")
			}
		}
	}
}

func (w *winWatcher) Close() {
	if w.audit != nil {
		w.audit.Close()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for r, h := range w.roots {
		pCancelIoEx.Call(uintptr(h), 0)
		syscall.CloseHandle(h)
		delete(w.roots, r)
	}
}

func bgctx() context.Context { return context.Background() }
