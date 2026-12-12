// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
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
	// advanced integrity metadata
	Owner   string `json:"o,omitempty"`  // Windows owner SID
	ACL     string `json:"a,omitempty"`  // Windows DACL (SDDL) or Linux POSIX ACL
	Streams string `json:"ds,omitempty"` // Windows alternate data streams: name:size[:mz]
	Flags   string `json:"f,omitempty"`  // Linux inode flags: i immutable, a append-only
	Xattrs  string `json:"x,omitempty"`  // other extended attributes: name=digest
	Label   string `json:"l,omitempty"`  // SELinux / SMACK label
	Caps    string `json:"c,omitempty"`  // Linux file capabilities
	Link    string `json:"k,omitempty"`  // symbolic link target
	Nlink   uint32 `json:"n,omitempty"`  // hard links
	CtimeNs int64  `json:"ct,omitempty"` // inode / NTFS change time
	BtimeNs int64  `json:"bt,omitempty"` // creation time (Windows)
	Ent     uint16 `json:"e,omitempty"`  // Shannon entropy ×100 of the first MiB
	Magic   string `json:"mg,omitempty"` // elf | pe | macho | script
}

// State is the persisted integrity state of all monitored files.
type State struct {
	mu    sync.Mutex
	path  string
	key   []byte
	m     map[string]FileState
	dirty bool
}

// LoadState opens the sealed state; a broken seal returns an empty state
// (relearned) and errStateTampered.
func LoadState(p string, key []byte) (*State, error) {
	s := &State{path: p, key: key, m: map[string]FileState{}}
	b, err := os.ReadFile(p)
	if err != nil {
		return s, nil
	}
	files, err := openState(key, b)
	if err != nil {
		s.dirty = true
		return s, err
	}
	s.m = files
	return s, nil
}

func (s *State) setKey(k []byte) {
	s.mu.Lock()
	s.key, s.dirty = k, true
	s.mu.Unlock()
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
	b, err := sealState(s.key, s.m)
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
	advancedState(p, &fs, fi)
	if fs.Link != "" {
		fs.Size = 0 // a link has no content of its own
	}
	return fs
}

// hashContent returns the SHA-256 of a file with the entropy of its first
// MiB (ransomware: encrypted data is close to 8 bits per byte) and the kind
// of executable it is, in one read.
func hashContent(p string) (string, uint16, string) {
	f, err := openNoAtime(p)
	if err != nil {
		return "", 0, ""
	}
	defer f.Close()
	h := sha256.New()
	var hist [256]int
	var head []byte
	sampled := 0
	buf := make([]byte, 64<<10)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			if len(head) < 4 {
				head = append(head, buf[:min(n, 4-len(head))]...)
			}
			if sampled < 1<<20 {
				for _, c := range buf[:min(n, 1<<20-sampled)] {
					hist[c]++
				}
				sampled += min(n, 1<<20-sampled)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", 0, ""
		}
	}
	return hex.EncodeToString(h.Sum(nil)), entropy(hist[:], sampled), magicOf(head)
}

func entropy(hist []int, n int) uint16 {
	if n < 256 {
		return 0 // too small to say anything
	}
	e := 0.0
	for _, c := range hist {
		if c > 0 {
			q := float64(c) / float64(n)
			e -= q * math.Log2(q)
		}
	}
	return uint16(e*100 + 0.5)
}

func magicOf(b []byte) string {
	switch {
	case len(b) >= 4 && string(b[:4]) == "\x7fELF":
		return "elf"
	case len(b) >= 2 && string(b[:2]) == "MZ":
		return "pe"
	case len(b) >= 4 && (string(b[:4]) == "\xfe\xed\xfa\xce" || string(b[:4]) == "\xfe\xed\xfa\xcf" || string(b[:4]) == "\xcf\xfa\xed\xfe" || string(b[:4]) == "\xca\xfe\xba\xbe"):
		return "macho"
	case len(b) >= 2 && string(b[:2]) == "#!":
		return "script"
	}
	return ""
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

func (d *debouncer) setDelay(v time.Duration) {
	d.mu.Lock()
	d.delay = v
	d.mu.Unlock()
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
		delay := d.delay
		for p, it := range d.m {
			if time.Since(it.last) >= delay {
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
	exeSHA, container, op            string
	id                               *Identity
	pod                              *PodInfo
	at                               time.Time
}

type attribution struct {
	mu sync.Mutex
	m  map[string]*procInfo
}

func newAttribution() *attribution { return &attribution{m: map[string]*procInfo{}} }

func (a *attribution) record(p string, pi *procInfo) {
	p = attrKey(p)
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
	p = attrKey(p)
	a.mu.Lock()
	defer a.mu.Unlock()
	pi := a.m[p]
	if pi == nil || pi.at.Before(at.Add(-30*time.Second)) {
		return nil
	}
	return pi
}

// attrKey normalises paths for attribution lookups (case-insensitive on Windows).
func attrKey(p string) string {
	if len(p) > 2 && p[1] == ':' {
		return strings.ToLower(p)
	}
	return p
}

// exeHashes caches executable fingerprints (path + size + mtime).
var exeHashes sync.Map

func exeSHA(p string) string {
	if p == "" {
		return ""
	}
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 512<<20 {
		return ""
	}
	k := fmt.Sprintf("%s|%d|%d", p, fi.Size(), fi.ModTime().UnixNano())
	if v, ok := exeHashes.Load(k); ok {
		return v.(string)
	}
	h := hashFile(p, 0)
	exeHashes.Store(k, h)
	return h
}
