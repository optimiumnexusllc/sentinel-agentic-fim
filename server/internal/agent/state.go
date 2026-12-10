// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"sort"
	"sync"
	"time"
)

// FileState is the integrity record of a monitored file.
type FileState struct {
	SHA256  string `json:"s,omitempty"`
	Size    int64  `json:"z"`
	Mode    string `json:"m,omitempty"`
	UID     string `json:"u,omitempty"`
	GID     string `json:"g,omitempty"`
	Inode   uint64 `json:"i,omitempty"`
	MtimeNs int64  `json:"t"`
}

// State is the persisted integrity state of all monitored files.
type State struct {
	mu    sync.Mutex
	path  string
	m     map[string]FileState
	dirty bool
}

func LoadState(p string) *State {
	s := &State{path: p, m: map[string]FileState{}}
	if b, err := os.ReadFile(p); err == nil {
		json.Unmarshal(b, &s.m)
	}
	return s
}

func (s *State) Get(p string) (FileState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.m[p]
	return f, ok
}

func (s *State) Put(p string, f FileState) {
	s.mu.Lock()
	s.m[p], s.dirty = f, true
	s.mu.Unlock()
}

func (s *State) Delete(p string) {
	s.mu.Lock()
	if _, ok := s.m[p]; ok {
		delete(s.m, p)
		s.dirty = true
	}
	s.mu.Unlock()
}

func (s *State) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

func (s *State) Paths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.m))
	for p := range s.m {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (s *State) Save() error {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	b, err := json.Marshal(s.m)
	s.dirty = false
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, b, 0o600)
}

// hashFile returns the SHA-256 of a file ("" if unreadable).
func hashFile(p string, _ int64) string {
	f, err := openNoAtime(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func fileState(p string, fi os.FileInfo) FileState {
	fs := FileState{Size: fi.Size(), MtimeNs: fi.ModTime().UnixNano()}
	platformFileState(&fs, fi)
	return fs
}

// ---------------------------------------------------------------- debouncer

type pendingInfo struct {
	source, oldPath string
	at              time.Time
}

// debouncer coalesces bursts of events per path (editors, package managers)
// and settles each path once it has been quiet for the delay.
type debouncer struct {
	mu     sync.Mutex
	delay  time.Duration
	m      map[string]*pendingItem
	settle func(string, pendingInfo)
}

type pendingItem struct {
	info pendingInfo
	last time.Time
}

func newDebouncer(d time.Duration, fn func(string, pendingInfo)) *debouncer {
	return &debouncer{delay: d, m: map[string]*pendingItem{}, settle: fn}
}

func (d *debouncer) touch(p string, info pendingInfo) {
	d.mu.Lock()
	if it, ok := d.m[p]; ok {
		it.last = time.Now()
		if info.oldPath != "" {
			it.info.oldPath = info.oldPath
		}
	} else {
		d.m[p] = &pendingItem{info: info, last: time.Now()}
	}
	d.mu.Unlock()
}

func (d *debouncer) run(ctx interface{ Done() <-chan struct{} }) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var due []string
		infos := map[string]pendingInfo{}
		d.mu.Lock()
		for p, it := range d.m {
			if time.Since(it.last) >= d.delay {
				due = append(due, p)
				infos[p] = it.info
				delete(d.m, p)
			}
		}
		d.mu.Unlock()
		sort.Strings(due)
		for _, p := range due {
			d.settle(p, infos[p])
		}
	}
}

// ---------------------------------------------------------------- attribution

// procInfo identifies the process that wrote a file (Linux fanotify).
type procInfo struct {
	pid, ppid                        int64
	exe, parent, cmdline, user, auid string
	at                               time.Time
}

type attribution struct {
	mu sync.Mutex
	m  map[string]*procInfo
}

func newAttribution() *attribution { return &attribution{m: map[string]*procInfo{}} }

func (a *attribution) record(p string, pi *procInfo) {
	a.mu.Lock()
	a.m[p] = pi
	if len(a.m) > 20000 {
		for k, v := range a.m {
			if time.Since(v.at) > 30*time.Second {
				delete(a.m, k)
			}
		}
	}
	a.mu.Unlock()
}

// lookup returns the writer recorded for p around the time of the change.
func (a *attribution) lookup(p string, at time.Time) *procInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	pi := a.m[p]
	if pi == nil || pi.at.Before(at.Add(-30*time.Second)) {
		return nil
	}
	return pi
}
