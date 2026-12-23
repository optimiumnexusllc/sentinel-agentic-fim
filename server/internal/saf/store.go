// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — proprietary server component.

package saf

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Store is an embedded, dependency-free persistence engine.
//
// Configuration objects (hosts, users, profiles, rules, alerts, ...) live in
// memory and are persisted through an append-only JSON journal that is
// compacted into a snapshot at start-up. File-integrity events are written to
// daily append-only JSONL segments and the most recent ones are kept in a
// bounded in-memory ring for fast querying.
type Store struct {
	mu      sync.RWMutex
	dir     string
	journal *os.File
	jw      *bufio.Writer

	Hosts      map[string]*Host
	Users      map[string]*User
	Profiles   map[string]*Profile
	Rules      map[string]*Rule
	Changes    map[string]*Change
	Alerts     map[string]*Alert
	Baselines  map[string]*Baseline
	Queries    map[string]*DistQuery
	Secrets    map[string]*EnrollSecret
	Carves     map[string]*Carve
	SettingsKV map[string]*Settings
	Versions   map[string]*FileVersion
	Hashes     map[string]*HashEntry
	Approvals  map[string]*Approval
	Pages      map[string]*PaymentPage
	Assess     map[string]*HostAssessment // configuration assessment, per host
	NetDevices map[string]*NetDevice      // agentless network devices
	GitSources map[string]*GitSource      // Git repositories as desired state
	Provenance map[string]*Provenance     // SHA-256 → SBOM declaration or Sigstore signature
	ProvDocs   map[string]*ProvDoc        // imported SBOMs and bundles
	Campaigns  map[string]*Campaign       // identical content across hosts
	Habits     map[string]*Habit          // learned noise, proposed then approved by an analyst
	MCPTokens  map[string]*MCPToken       // access tokens of the MCP server

	nodeKeys map[string]string // sha256(node_key) -> host id

	events        []*Event // newest last
	maxEvents     int
	pending       map[string]map[string]*DistQuery // pending distributed queries per host (guarded by mu)
	byID          map[string]*Event                // ring index by event ID (guarded by evMu)
	byHost        map[string][]*Event              // last minutes of events per host (guarded by evMu)
	ringTruncated bool                             // older events exist on disk only
	evFile        *os.File
	evDay         string

	evMu sync.Mutex

	lock *os.File

	seq atomic.Uint64 // writes since start (cluster: position of the data held by the leader)
}

// Seq counts the writes made since the store was opened.
func (s *Store) Seq() uint64 { return s.seq.Load() }

type journalRec struct {
	T  string          `json:"t"`
	Op string          `json:"op"`
	ID string          `json:"id"`
	V  json.RawMessage `json:"v,omitempty"`
}

func OpenStore(dir string, maxEvents int) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "events"), 0o700); err != nil {
		return nil, err
	}
	lk, err := lockDataDir(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{lock: lk,
		dir: dir, maxEvents: maxEvents,
		Hosts: map[string]*Host{}, Users: map[string]*User{}, Profiles: map[string]*Profile{},
		Rules: map[string]*Rule{}, Changes: map[string]*Change{}, Alerts: map[string]*Alert{},
		Baselines: map[string]*Baseline{}, Queries: map[string]*DistQuery{}, Secrets: map[string]*EnrollSecret{},
		Carves: map[string]*Carve{}, SettingsKV: map[string]*Settings{}, nodeKeys: map[string]string{},
		Versions: map[string]*FileVersion{}, Hashes: map[string]*HashEntry{}, Approvals: map[string]*Approval{}, Pages: map[string]*PaymentPage{},
		Assess: map[string]*HostAssessment{}, NetDevices: map[string]*NetDevice{}, GitSources: map[string]*GitSource{}, Provenance: map[string]*Provenance{}, ProvDocs: map[string]*ProvDoc{}, Campaigns: map[string]*Campaign{}, Habits: map[string]*Habit{}, MCPTokens: map[string]*MCPToken{},
	}
	for _, f := range []string{"snapshot.jsonl", "journal.jsonl"} {
		if err := s.replay(filepath.Join(dir, f)); err != nil {
			return nil, fmt.Errorf("replay %s: %w", f, err)
		}
	}
	if err := s.compact(); err != nil {
		return nil, err
	}
	if err := s.loadEvents(); err != nil {
		return nil, err
	}
	for id, h := range s.Hosts {
		if h.NodeKeyHash != "" {
			s.nodeKeys[h.NodeKeyHash] = id
		}
	}
	return s, nil
}

func (s *Store) tables() map[string]any {
	return map[string]any{
		"hosts": s.Hosts, "users": s.Users, "profiles": s.Profiles, "rules": s.Rules,
		"changes": s.Changes, "alerts": s.Alerts, "baselines": s.Baselines, "queries": s.Queries,
		"secrets": s.Secrets, "carves": s.Carves, "settings": s.SettingsKV,
	}
}

func (s *Store) replay(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		var r journalRec
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			continue // tolerate a torn last line after a crash
		}
		s.apply(r)
	}
	return sc.Err()
}

func applyTo[T any](m map[string]*T, r journalRec) {
	if r.Op == "del" {
		delete(m, r.ID)
		return
	}
	v := new(T)
	if json.Unmarshal(r.V, v) == nil {
		m[r.ID] = v
	}
}

func (s *Store) apply(r journalRec) {
	switch r.T {
	case "hosts":
		applyTo(s.Hosts, r)
	case "users":
		applyTo(s.Users, r)
	case "profiles":
		applyTo(s.Profiles, r)
	case "rules":
		applyTo(s.Rules, r)
	case "changes":
		applyTo(s.Changes, r)
	case "alerts":
		applyTo(s.Alerts, r)
	case "baselines":
		applyTo(s.Baselines, r)
	case "queries":
		applyTo(s.Queries, r)
	case "secrets":
		applyTo(s.Secrets, r)
	case "carves":
		applyTo(s.Carves, r)
	case "settings":
		applyTo(s.SettingsKV, r)
	case "versions":
		applyTo(s.Versions, r)
	case "hashes":
		applyTo(s.Hashes, r)
	case "approvals":
		applyTo(s.Approvals, r)
	case "pages":
		applyTo(s.Pages, r)
	case "assessments":
		applyTo(s.Assess, r)
	case "netdevices":
		applyTo(s.NetDevices, r)
	case "gitsources":
		applyTo(s.GitSources, r)
	case "provenance":
		applyTo(s.Provenance, r)
	case "provdocs":
		applyTo(s.ProvDocs, r)
	case "campaigns":
		applyTo(s.Campaigns, r)
	case "habits":
		applyTo(s.Habits, r)
	case "mcptokens":
		applyTo(s.MCPTokens, r)
	}
}

func writeTable[T any](w *bufio.Writer, name string, m map[string]*T) error {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		b, err := json.Marshal(m[id])
		if err != nil {
			return err
		}
		line, _ := json.Marshal(journalRec{T: name, Op: "put", ID: id, V: b})
		w.Write(line)
		w.WriteByte('\n')
	}
	return nil
}

// compact rewrites the snapshot from memory and starts an empty journal.
func (s *Store) compact() error {
	tmp := filepath.Join(s.dir, "snapshot.jsonl.tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 1<<20)
	for _, e := range []error{
		writeTable(w, "hosts", s.Hosts), writeTable(w, "users", s.Users), writeTable(w, "profiles", s.Profiles),
		writeTable(w, "rules", s.Rules), writeTable(w, "changes", s.Changes), writeTable(w, "alerts", s.Alerts),
		writeTable(w, "baselines", s.Baselines), writeTable(w, "queries", s.Queries), writeTable(w, "secrets", s.Secrets),
		writeTable(w, "carves", s.Carves), writeTable(w, "settings", s.SettingsKV),
		writeTable(w, "versions", s.Versions), writeTable(w, "hashes", s.Hashes), writeTable(w, "approvals", s.Approvals),
		writeTable(w, "pages", s.Pages), writeTable(w, "assessments", s.Assess), writeTable(w, "netdevices", s.NetDevices), writeTable(w, "gitsources", s.GitSources), writeTable(w, "provenance", s.Provenance), writeTable(w, "provdocs", s.ProvDocs), writeTable(w, "campaigns", s.Campaigns), writeTable(w, "habits", s.Habits), writeTable(w, "mcptokens", s.MCPTokens),
	} {
		if e != nil {
			f.Close()
			return e
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if err := os.Rename(tmp, filepath.Join(s.dir, "snapshot.jsonl")); err != nil {
		return err
	}
	if s.journal != nil {
		s.jw.Flush()
		s.journal.Close()
	}
	j, err := os.OpenFile(filepath.Join(s.dir, "journal.jsonl"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	s.journal, s.jw = j, bufio.NewWriterSize(j, 256<<10)
	return nil
}

// Put persists an object. Caller must hold s.mu (write).
func (s *Store) Put(table, id string, v any) {
	if q, ok := v.(*DistQuery); ok && table == "queries" {
		s.trackQuery(q)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	line, _ := json.Marshal(journalRec{T: table, Op: "put", ID: id, V: b})
	s.jw.Write(line)
	s.jw.WriteByte('\n')
	s.seq.Add(1)
}

// trackQuery keeps the index of pending queries per host: the agents poll
// for them every few seconds. Caller holds s.mu (write).
func (s *Store) trackQuery(q *DistQuery) {
	if s.pending == nil {
		s.pending = map[string]map[string]*DistQuery{}
		for _, x := range s.Queries {
			if x.Status == "pending" {
				if s.pending[x.HostID] == nil {
					s.pending[x.HostID] = map[string]*DistQuery{}
				}
				s.pending[x.HostID][x.ID] = x
			}
		}
	}
	if q.Status == "pending" {
		if s.pending[q.HostID] == nil {
			s.pending[q.HostID] = map[string]*DistQuery{}
		}
		s.pending[q.HostID][q.ID] = q
	} else if m := s.pending[q.HostID]; m != nil {
		delete(m, q.ID)
	}
}

// PendingQueries returns the pending queries of a host. Caller holds s.mu.
func (s *Store) PendingQueries(hostID string) []*DistQuery {
	if s.pending == nil {
		s.trackQuery(&DistQuery{}) // builds the index
	}
	var out []*DistQuery
	for id, q := range s.pending[hostID] {
		if s.Queries[id] == q && q.Status == "pending" {
			out = append(out, q)
		} else {
			delete(s.pending[hostID], id)
		}
	}
	return out
}

// Del removes an object. Caller must hold s.mu (write).
func (s *Store) Del(table, id string) {
	line, _ := json.Marshal(journalRec{T: table, Op: "del", ID: id})
	s.jw.Write(line)
	s.jw.WriteByte('\n')
	s.seq.Add(1)
}

// Flush forces journal and event segments to stable storage.
func (s *Store) Flush() {
	s.mu.Lock()
	if s.jw != nil {
		s.jw.Flush()
		s.journal.Sync()
	}
	s.mu.Unlock()
	s.evMu.Lock()
	if s.evFile != nil {
		s.evFile.Sync()
	}
	s.evMu.Unlock()
}

func (s *Store) Close() {
	s.Flush()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.compact()
	s.jw.Flush()
	s.journal.Close()
	if s.lock != nil {
		s.lock.Close()
	}
}

func (s *Store) HostByNodeKey(hash string) *Host {
	if id, ok := s.nodeKeys[hash]; ok {
		return s.Hosts[id]
	}
	return nil
}

func (s *Store) IndexNodeKey(hash, hostID string) { s.nodeKeys[hash] = hostID }

// ---------------------------------------------------------------- events

func (s *Store) loadEvents() error {
	days, paths := s.segmentFiles() // newest first, plain or compressed
	files := make([]string, 0, len(days))
	var all []*Event
	for _, d := range days {
		if len(all) >= s.maxEvents {
			break
		}
		files = append(files, paths[d])
		f, err := openSegment(paths[d])
		if err != nil {
			continue
		}
		var chunk []*Event
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 16<<20)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				chunk = append(chunk, &e)
			}
		}
		f.Close()
		all = append(chunk, all...)
	}
	if len(files) < len(days) {
		s.ringTruncated = true
	}
	if len(all) > s.maxEvents {
		all = all[len(all)-s.maxEvents:]
		s.ringTruncated = true
	} else if len(files) > 0 && len(all) >= s.maxEvents {
		s.ringTruncated = true
	}
	s.events = all
	s.reindexLocked()
	return nil
}

// reindexLocked rebuilds the ID index of the ring. Caller holds evMu (or is
// loading).
func (s *Store) reindexLocked() {
	s.byID = make(map[string]*Event, len(s.events))
	for _, e := range s.events {
		s.byID[e.ID] = e // the last copy of an event wins (corrections)
	}
}

// recentLocked keeps the last minutes of each host's events: duplicate and
// merge decisions look a few seconds back. Caller holds evMu.
func (s *Store) recentLocked(e *Event) {
	if s.byHost == nil {
		s.byHost = map[string][]*Event{}
	}
	l := append(s.byHost[e.HostID], e)
	cut := time.Now().Add(-2 * time.Minute)
	i := 0
	for i < len(l)-1 && (l[i].Received.Before(cut) || len(l)-i > 512) {
		i++
	}
	if i > 0 {
		l = append([]*Event(nil), l[i:]...)
	}
	s.byHost[e.HostID] = l
}

// AppendEvent stores an event (segment file + ring). Safe for concurrent use.
// segment switches to today's segment (by arrival date): past segments stay
// immutable so they can be sealed. Caller holds evMu.
func (s *Store) segment() {
	day := time.Now().UTC().Format("20060102")
	if s.evDay != day || s.evFile == nil {
		if s.evFile != nil {
			s.evFile.Sync()
			s.evFile.Close()
		}
		f, err := os.OpenFile(filepath.Join(s.dir, "events", "events-"+day+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			s.evFile, s.evDay = f, day
		} else {
			s.evFile = nil
		}
	}
}

func (s *Store) AppendEvent(e *Event) {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	defer s.seq.Add(1) // counted once written: a position read before a flush is a lower bound
	s.segment()
	if s.evFile != nil {
		b, _ := json.Marshal(e)
		s.evFile.Write(append(b, '\n'))
	}
	s.events = append(s.events, e)
	if s.byID == nil {
		s.reindexLocked()
	}
	s.byID[e.ID] = e
	s.recentLocked(e)
	if len(s.events) > s.maxEvents+s.maxEvents/10 {
		s.events = append([]*Event(nil), s.events[len(s.events)-s.maxEvents:]...)
		s.ringTruncated = true
		s.reindexLocked()
	}
}

// UpdateEvent rewrites an in-memory event (segment files stay immutable; the
// update is recorded as a correction line so history is preserved).
func (s *Store) UpdateEvent(e *Event) {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	defer s.seq.Add(1) // counted once written: a position read before a flush is a lower bound
	s.segment()
	if s.evFile != nil {
		b, _ := json.Marshal(e)
		s.evFile.Write(append(b, '\n'))
	}
}

// Events returns a filtered copy, newest first.
func (s *Store) Events(filter func(*Event) bool, limit int) []*Event {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	out := []*Event{}
	seen := map[string]bool{}
	for i := len(s.events) - 1; i >= 0; i-- {
		e := s.events[i]
		if seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		if filter == nil || filter(e) {
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out
}

// RecentForHost walks back the ring over events received within the window.
func (s *Store) RecentForHost(hostID string, window time.Duration, fn func(*Event) bool) {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	cut := time.Now().Add(-window)
	l := s.byHost[hostID]
	for i := len(l) - 1; i >= 0; i-- {
		e := l[i]
		if e.Received.Before(cut) {
			return
		}
		if fn(e) {
			return
		}
	}
}

// EventsCopy is the reader API for code that does not hold s.mu: event
// structs are mutated by the engine under s.mu, so copies are taken under it.
func (s *Store) EventsCopy(filter func(*Event) bool, limit int) []*Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.Events(filter, limit)
	out := make([]*Event, len(src))
	for i, e := range src {
		cp := *e
		out[i] = &cp
	}
	return out
}

func (s *Store) EventCopy(id string) *Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if e := s.EventByID(id); e != nil {
		cp := *e
		return &cp
	}
	return s.ArchivedEvent(id)
}

func (s *Store) EventByID(id string) *Event {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	if s.byID == nil {
		s.reindexLocked()
	}
	return s.byID[id]
}

// PurgeEventSegments deletes segment files older than the retention window.
func (s *Store) PurgeEventSegments(retentionDays int) int {
	if retentionDays <= 0 {
		return 0
	}
	cut := time.Now().UTC().AddDate(0, 0, -retentionDays).Format("20060102")
	days, files := s.segmentFiles()
	n := 0
	for _, day := range days {
		if day < cut {
			if os.Remove(files[day]) == nil {
				n++
			}
			os.Remove(filepath.Join(s.dir, "events", "events-"+day+".jsonl"))
			os.Remove(filepath.Join(s.dir, "events", "events-"+day+".jsonl.gz"))
			os.Remove(metaPath(s.eventsDir(), day))
		}
	}
	return n
}
