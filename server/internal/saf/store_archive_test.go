package saf

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeHistory writes days of past segments directly, as months of operation would.
func writeHistory(t testing.TB, dir string, days, perDay int) (needle Event) {
	os.MkdirAll(filepath.Join(dir, "events"), 0o700)
	now := time.Now().UTC()
	for d := days; d >= 1; d-- {
		day := now.AddDate(0, 0, -d)
		f, err := os.Create(filepath.Join(dir, "events", "events-"+day.Format("20060102")+".jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		w := bufio.NewWriterSize(f, 1<<20)
		for i := 0; i < perDay; i++ {
			e := Event{ID: fmt.Sprintf("evt_%s%07d", day.Format("20060102"), i), TS: day.Add(time.Duration(i) * time.Second), Received: day.Add(time.Duration(i) * time.Second),
				HostID: fmt.Sprintf("h%03d", i%200), Hostname: fmt.Sprintf("srv-%03d", i%200), Path: fmt.Sprintf("/etc/app/%d.conf", i%50), Action: "modified", Severity: "low"}
			if d == 30 && i == perDay/2 {
				e.Path, e.HostID, e.Action, e.Severity = "/usr/bin/sudo", "h999", "created", "critical"
				needle = e
			}
			b, _ := json.Marshal(e)
			w.Write(append(b, '\n'))
		}
		w.Flush()
		f.Close()
	}
	return needle
}

func TestEventArchiveAtScale(t *testing.T) {
	dir := t.TempDir()
	days, perDay := 40, 5000
	if testing.Short() {
		days, perDay = 12, 2000
	}
	needle := writeHistory(t, dir, days, perDay)
	s, err := OpenStore(dir, 1000) // small memory window: everything else comes from disk
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if !s.ringTruncated {
		t.Fatal("fenêtre mémoire pleine non détectée")
	}
	t0 := time.Now()
	res := s.Search(EventQuery{Text: "/usr/bin/sudo", Limit: 10})
	if testing.Short() {
		return
	}
	if len(res) != 1 || res[0].ID != needle.ID || !res[0].Archived {
		t.Fatalf("événement ancien introuvable : %+v", res)
	}
	t.Logf("recherche plein texte, premier passage (%d événements, résumés calculés) : %v", days*perDay, time.Since(t0))
	t2 := time.Now()
	if res := s.Search(EventQuery{Text: "/usr/bin/sudo", Limit: 10}); len(res) != 1 {
		t.Fatal("seconde recherche plein texte")
	}
	t.Logf("recherche plein texte avec les résumés : %v", time.Since(t2))
	// the summaries now let a host-filtered search skip every other day
	t1 := time.Now()
	if res := s.Search(EventQuery{HostID: "h999", Limit: 5}); len(res) != 1 {
		t.Fatalf("filtre par hôte : %d", len(res))
	}
	t.Logf("recherche par hôte avec les résumés de segments : %v", time.Since(t1))
	// date range
	from := needle.TS.Add(-time.Hour)
	if res := s.Search(EventQuery{From: from, To: needle.TS.Add(time.Hour), Filter: func(e *Event) bool { return e.Severity == "critical" }, Limit: 5}); len(res) != 1 {
		t.Fatalf("plage de dates : %d", len(res))
	}
	if e := s.EventCopy(needle.ID); e == nil || e.Path != "/usr/bin/sudo" {
		t.Fatal("lecture directe d'un événement archivé")
	}
	// compression of sealed segments: same content, same searches
	p := filepath.Join(dir, "events", "events-"+needle.Received.Format("20060102")+".jsonl")
	before, _, _ := fileSHA256(p)
	n := s.CompressSegments(7, func(string) bool { return true })
	if n != days-7 {
		t.Fatalf("segments compressés : %d", n)
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("segment d'origine non retiré")
	}
	if after, err := segmentSHA256(p + ".gz"); err != nil || after != before {
		t.Fatal("le contenu compressé diffère de l'original scellé")
	}
	if res := s.Search(EventQuery{Filter: func(e *Event) bool { return e.Path == "/usr/bin/sudo" }, Limit: 10}); len(res) != 1 {
		t.Fatal("recherche après compression")
	}
	st := s.Stats()
	if st.Compressed != days-7 || st.Segments != days || st.ArchivedEvents < (days-1)*perDay {
		t.Fatalf("statistiques : %+v", st)
	}
	t.Logf("stockage : %d segments, %d compressés, %.1f Mo sur disque", st.Segments, st.Compressed, float64(st.DiskBytes)/1e6)
	// retention removes plain, compressed and summary files
	if n := s.PurgeEventSegments(20); n != 20 {
		t.Fatalf("purge : %d", n)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "events", "*"))
	for _, f := range left {
		if strings.Contains(f, needle.Received.Format("20060102")) {
			t.Fatalf("fichier purgé encore présent : %s", f)
		}
	}
}

func TestEventIDCarriesDay(t *testing.T) {
	id := newEventID()
	if eventDay(id) != time.Now().UTC().Format("20060102") || len(id) < 20 {
		t.Fatalf("identifiant : %s", id)
	}
	if eventDay("evt_abcdefgh") != "" {
		t.Fatal("ancien identifiant pris pour une date")
	}
}

func BenchmarkAppendEvent(b *testing.B) {
	s, err := OpenStore(b.TempDir(), 100000)
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	e := &Event{HostID: "h1", Path: "/etc/passwd", Action: "modified", TS: time.Now(), Received: time.Now()}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := *e
		c.ID = newEventID()
		s.AppendEvent(&c)
	}
}
