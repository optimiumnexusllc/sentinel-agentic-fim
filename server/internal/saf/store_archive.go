// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — event archive: search beyond the in-memory window.
//
// Every event is written to a daily append-only segment (db/events/events-
// YYYYMMDD.jsonl); the most recent ones also stay in memory for fast queries.
// This file makes the whole retention period searchable at scale:
//
//   - a summary sidecar per closed segment (count, time range, hosts,
//     actions) lets a search skip days that cannot match;
//   - sealed segments older than a few days are compressed (gzip, about 8 to
//     12 times smaller); the daily seal still covers the uncompressed content,
//     so a compressed segment is verified exactly like the original;
//   - event identifiers carry their arrival day, so an event is found again
//     directly in its segment, even years later;
//   - searches go newest first and stop at the requested number of results.

package saf

import (
	"bufio"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// segMeta summarises a closed segment.
type segMeta struct {
	Day     string         `json:"day"`
	Count   int            `json:"count"`
	MinTS   time.Time      `json:"min_ts"`
	MaxTS   time.Time      `json:"max_ts"`
	Hosts   map[string]int `json:"hosts"`
	Actions map[string]int `json:"actions"`
	Bytes   int64          `json:"bytes"`
	// distinct searchable words of the day (paths, hosts, programs, accounts,
	// categories): a text search skips the days where none contains it
	Terms    []string `json:"terms,omitempty"`
	Overflow bool     `json:"terms_overflow,omitempty"`
}

const metaMaxTerms = 50000

func (m *segMeta) mayContain(text string) bool {
	if text == "" || m.Overflow {
		return true
	}
	for _, t := range m.Terms {
		if strings.Contains(t, text) {
			return true
		}
	}
	return false
}

// searchText is what a free-text search looks at, lower-cased.
func searchText(e *Event) string {
	t := e.Path + " " + e.Hostname + " " + e.Process + " " + e.User + " " + e.Category + " " + e.ChangeRef + " " + e.SHA256 + " " + strings.Join(e.Mitre, " ")
	if e.Pod != nil {
		t += " " + e.Pod.Namespace + "/" + e.Pod.Pod + " " + e.Pod.Container + " " + e.Pod.Image
	}
	return strings.ToLower(t)
}

func (s *Store) eventsDir() string { return filepath.Join(s.dir, "events") }

// segmentFiles returns day -> path (plain or gzip), newest day first.
func (s *Store) segmentFiles() ([]string, map[string]string) {
	m := map[string]string{}
	for _, pat := range []string{"events-*.jsonl", "events-*.jsonl.gz"} {
		files, _ := filepath.Glob(filepath.Join(s.eventsDir(), pat))
		for _, f := range files {
			b := filepath.Base(f)
			day := strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(b, "events-"), ".gz"), ".jsonl")
			if len(day) != 8 {
				continue
			}
			// the plain file wins while a compression is in progress
			if cur, ok := m[day]; !ok || strings.HasSuffix(cur, ".gz") {
				m[day] = f
			}
		}
	}
	days := make([]string, 0, len(m))
	for d := range m {
		days = append(days, d)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(days)))
	return days, m
}

// openSegment reads a plain or compressed segment.
func openSegment(p string) (io.ReadCloser, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	if !strings.HasSuffix(p, ".gz") {
		return f, nil
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{z, multiCloser{z, f}}, nil
}

type multiCloser []io.Closer

func (m multiCloser) Close() error {
	for _, c := range m {
		c.Close()
	}
	return nil
}

// readSegment returns the final version of each event of a segment (later
// lines are corrections of earlier ones), newest first.
func readSegment(p string) []*Event {
	rc, err := openSegment(p)
	if err != nil {
		return nil
	}
	defer rc.Close()
	byID := map[string]*Event{}
	var order []string
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.ID == "" {
			continue
		}
		if _, ok := byID[e.ID]; !ok {
			order = append(order, e.ID)
		}
		ev := e
		byID[e.ID] = &ev
	}
	out := make([]*Event, 0, len(order))
	for i := len(order) - 1; i >= 0; i-- {
		out = append(out, byID[order[i]])
	}
	return out
}

func metaPath(dir, day string) string { return filepath.Join(dir, "events-"+day+".meta.json") }

// segmentMeta returns the summary of a past segment, computing it once.
func (s *Store) segmentMeta(day, path string) *segMeta {
	today := time.Now().UTC().Format("20060102")
	if b, err := os.ReadFile(metaPath(s.eventsDir(), day)); err == nil && day < today {
		var m segMeta
		if json.Unmarshal(b, &m) == nil {
			return &m
		}
	}
	m := &segMeta{Day: day, Hosts: map[string]int{}, Actions: map[string]int{}}
	terms := map[string]bool{}
	for _, e := range readSegment(path) {
		if !m.Overflow {
			for _, t := range []string{e.Path, e.Hostname, e.Process, e.User, e.Category, e.ChangeRef, strings.Join(e.Mitre, " ")} {
				if t != "" {
					terms[strings.ToLower(t)] = true
				}
			}
			if len(terms) > metaMaxTerms {
				m.Overflow, terms = true, nil
			}
		}
		m.Count++
		if m.MinTS.IsZero() || e.TS.Before(m.MinTS) {
			m.MinTS = e.TS
		}
		if e.TS.After(m.MaxTS) {
			m.MaxTS = e.TS
		}
		m.Hosts[e.HostID]++
		m.Actions[e.Action]++
	}
	for t := range terms {
		m.Terms = append(m.Terms, t)
	}
	sort.Strings(m.Terms)
	if fi, err := os.Stat(path); err == nil {
		m.Bytes = fi.Size()
	}
	if day < today { // a past segment no longer changes
		b, _ := json.Marshal(m)
		os.WriteFile(metaPath(s.eventsDir(), day)+".tmp", b, 0o600)
		os.Rename(metaPath(s.eventsDir(), day)+".tmp", metaPath(s.eventsDir(), day))
	}
	return m
}

// EventQuery describes a search over the whole retention period.
type EventQuery struct {
	Filter func(*Event) bool
	From   time.Time // event time lower bound (optional)
	To     time.Time // event time upper bound (optional)
	HostID string    // lets the archive skip days without this host
	Action string
	Text   string // free text (lower-case), matched against searchText
	Limit  int
}

func (q EventQuery) match(e *Event) bool {
	if !q.From.IsZero() && e.TS.Before(q.From) {
		return false
	}
	if !q.To.IsZero() && e.TS.After(q.To) {
		return false
	}
	if q.HostID != "" && e.HostID != q.HostID {
		return false
	}
	if q.Action != "" && e.Action != q.Action {
		return false
	}
	if q.Text != "" && !strings.Contains(searchText(e), q.Text) {
		return false
	}
	return q.Filter == nil || q.Filter(e)
}

// ringFloor is the arrival time of the oldest event held in memory.
func (s *Store) ringFloor() (time.Time, int) {
	s.evMu.Lock()
	defer s.evMu.Unlock()
	if len(s.events) == 0 {
		return time.Time{}, 0
	}
	return s.events[0].Received, len(s.events)
}

// Search returns matching events, newest first: the in-memory window, then
// the archived segments. Callers that do not hold s.mu get copies.
func (s *Store) Search(q EventQuery) []*Event {
	if q.Limit <= 0 {
		q.Limit = 300
	}
	out := s.EventsCopy(q.match, q.Limit)
	if len(out) >= q.Limit {
		return out
	}
	floor, n := s.ringFloor()
	if n > 0 && n < s.maxEvents && !s.ringTruncated {
		return out // everything still on disk is also in memory
	}
	seen := make(map[string]bool, len(out))
	for _, e := range out {
		seen[e.ID] = true
	}
	floorDay := floor.UTC().Format("20060102")
	days, files := s.segmentFiles()
	var todo []string
	for _, day := range days {
		if n > 0 && day > floorDay {
			continue // fully held in memory
		}
		if !q.From.IsZero() && day < q.From.UTC().AddDate(0, 0, -1).Format("20060102") {
			break // segments are by arrival day; events arrive at most a day late
		}
		if !q.To.IsZero() && day > q.To.UTC().AddDate(0, 0, 1).Format("20060102") {
			continue
		}
		todo = append(todo, day)
	}
	// days are read in parallel batches, results kept newest first
	batch := runtime.NumCPU()
	for i := 0; i < len(todo); i += batch {
		j := min(i+batch, len(todo))
		res := make([][]*Event, j-i)
		var wg sync.WaitGroup
		for k := i; k < j; k++ {
			wg.Add(1)
			go func(k int) {
				defer wg.Done()
				day := todo[k]
				m := s.segmentMeta(day, files[day])
				if m.Count == 0 || (q.HostID != "" && m.Hosts[q.HostID] == 0) || (q.Action != "" && m.Actions[q.Action] == 0) ||
					(!q.From.IsZero() && m.MaxTS.Before(q.From)) || (!q.To.IsZero() && m.MinTS.After(q.To)) || !m.mayContain(q.Text) {
					return
				}
				var hits []*Event
				for _, e := range readSegment(files[day]) {
					if q.match(e) {
						e.Archived = true
						hits = append(hits, e)
						if len(hits) >= q.Limit {
							break
						}
					}
				}
				res[k-i] = hits
			}(k)
		}
		wg.Wait()
		for _, hits := range res {
			for _, e := range hits {
				if seen[e.ID] {
					continue
				}
				seen[e.ID] = true
				out = append(out, e)
				if len(out) >= q.Limit {
					return out
				}
			}
		}
	}
	return out
}

// newEventID carries the arrival day so the event is found in its segment.
func newEventID() string {
	return "evt_" + time.Now().UTC().Format("20060102") + strings.TrimPrefix(newID(""), "_")
}

// eventDay extracts the arrival day of an identifier from newEventID.
func eventDay(id string) string {
	if len(id) > 12 && strings.HasPrefix(id, "evt_") {
		d := id[4:12]
		if strings.Trim(d, "0123456789") == "" {
			return d
		}
	}
	return ""
}

// ArchivedEvent finds an event that left the in-memory window.
func (s *Store) ArchivedEvent(id string) *Event {
	days, files := s.segmentFiles()
	if d := eventDay(id); d != "" {
		if p, ok := files[d]; ok {
			days = []string{d}
			files = map[string]string{d: p}
		}
	}
	for _, d := range days {
		for _, e := range readSegment(files[d]) {
			if e.ID == id {
				e.Archived = true
				return e
			}
		}
	}
	return nil
}

// CompressSegments gzips sealed segments older than the given number of days.
func (s *Store) CompressSegments(olderThanDays int, sealed func(day string) bool) int {
	if olderThanDays <= 0 {
		return 0
	}
	cut := time.Now().UTC().AddDate(0, 0, -olderThanDays).Format("20060102")
	days, files := s.segmentFiles()
	n := 0
	for _, day := range days {
		p := files[day]
		if day >= cut || strings.HasSuffix(p, ".gz") || !sealed(day) {
			continue
		}
		s.segmentMeta(day, p) // summary first, from the plain file
		if err := gzipFile(p, p+".gz"); err != nil {
			os.Remove(p + ".gz")
			continue
		}
		os.Remove(p)
		n++
	}
	return n
}

func gzipFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	z, _ := gzip.NewWriterLevel(out, gzip.BestCompression)
	if _, err := io.Copy(z, in); err != nil {
		out.Close()
		return err
	}
	if err := z.Close(); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	out.Close()
	// the compressed copy must give back exactly the original bytes
	if a, _, err := fileSHA256(src); err != nil {
		return err
	} else if b, err := segmentSHA256(dst + ".tmp"); err != nil || a != b {
		return errCompressMismatch
	}
	return os.Rename(dst+".tmp", dst)
}

var errCompressMismatch = errorString("compression : contenu restitué différent")

type errorString string

func (e errorString) Error() string { return string(e) }

// segmentSHA256 hashes the uncompressed content of a segment.
func segmentSHA256(p string) (string, error) {
	if !strings.HasSuffix(p, ".gz") && !strings.HasSuffix(p, ".gz.tmp") {
		sum, _, err := fileSHA256(p)
		return sum, err
	}
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer z.Close()
	h := newSHA()
	if _, err := io.Copy(h, z); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// StorageStats describes the event store for the console and monitoring.
type StorageStats struct {
	InMemory       int    `json:"in_memory"`
	MemoryCapacity int    `json:"memory_capacity"`
	Segments       int    `json:"segments"`
	Compressed     int    `json:"compressed"`
	DiskBytes      int64  `json:"disk_bytes"`
	OldestDay      string `json:"oldest_day"`
	NewestDay      string `json:"newest_day"`
	ArchivedEvents int    `json:"archived_events"`
}

func (s *Store) Stats() StorageStats {
	_, n := s.ringFloor()
	st := StorageStats{InMemory: n, MemoryCapacity: s.maxEvents}
	days, files := s.segmentFiles()
	st.Segments = len(days)
	if len(days) > 0 {
		st.NewestDay, st.OldestDay = days[0], days[len(days)-1]
	}
	for _, d := range days {
		if fi, err := os.Stat(files[d]); err == nil {
			st.DiskBytes += fi.Size()
		}
		if strings.HasSuffix(files[d], ".gz") {
			st.Compressed++
		}
		if b, err := os.ReadFile(metaPath(s.eventsDir(), d)); err == nil {
			var m segMeta
			if json.Unmarshal(b, &m) == nil {
				st.ArchivedEvents += m.Count
			}
		}
	}
	return st
}
