// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestPatterns(t *testing.T) {
	cases := []struct {
		pat, path string
		win, want bool
	}{
		{"/etc/ssh/%%", "/etc/ssh/sshd_config", false, true},
		{"/etc/ssh/%%", "/etc/ssh/sshd_config.d/x.conf", false, true},
		{"/etc/ssh/%%", "/etc/ssh", false, false},
		{"/home/%/.ssh/%%", "/home/alice/.ssh/authorized_keys", false, true},
		{"/home/%/.ssh/%%", "/home/alice/Documents/x", false, false},
		{"/etc/passwd", "/etc/passwd", false, true},
		{"/etc/passwd", "/etc/passwd-", false, false},
		{"/lib/systemd/system/sentinel-fim-%", "/lib/systemd/system/sentinel-fim-agent.service", false, true},
		{`C:\Windows\System32\drivers\etc\%%`, `c:\windows\system32\DRIVERS\etc\hosts`, true, true},
		{`C:\Windows\System32\Tasks\%%`, `C:\Windows\System32\cmd.exe`, true, false},
	}
	for _, c := range cases {
		if got := NewPattern(c.pat, "", c.win).Match(c.path); got != c.want {
			t.Errorf("%s ~ %s = %v", c.pat, c.path, got)
		}
	}
	p := NewPattern("/home/%/.ssh/%%", "", false)
	if !p.MayContain("/home/alice") || !p.MayContain("/home/alice/.ssh") || p.MayContain("/home/alice/Documents") || p.Root() != "/home" {
		t.Fatal("pruning")
	}
	if r := NewPattern(`C:\Windows\System32\drivers\etc\%%`, "", true).Root(); r != `C:\Windows\System32\drivers\etc` {
		t.Fatal(r)
	}
	ps := &PatternSet{Include: []Pattern{NewPattern("/etc/ssh/%%", "", false), NewPattern("/etc/%%", "", false), NewPattern("/usr/bin/%%", "", false)},
		Exclude: []Pattern{NewPattern("/etc/mtab", "", false)}}
	if r := ps.Roots(); len(r) != 2 || r[0] != "/etc" {
		t.Fatalf("roots %v", r)
	}
	if _, ok := ps.Category("/etc/mtab"); ok {
		t.Fatal("exclude ignored")
	}
}

func TestParseNotify(t *testing.T) {
	rec := func(next, act uint32, name string) []byte {
		u := utf16.Encode([]rune(name))
		b := make([]byte, 12+2*len(u))
		binary.LittleEndian.PutUint32(b, next)
		binary.LittleEndian.PutUint32(b[4:], act)
		binary.LittleEndian.PutUint32(b[8:], uint32(2*len(u)))
		for i, c := range u {
			binary.LittleEndian.PutUint16(b[12+2*i:], c)
		}
		return b
	}
	r1 := rec(0, 4, `Tasks\ancien`)
	pad := make([]byte, (4-len(r1)%4)%4)
	r1 = append(r1, pad...)
	binary.LittleEndian.PutUint32(r1, uint32(len(r1)))
	buf := append(r1, rec(0, 5, `Tasks\nouvé`)...)
	got := parseNotify(buf)
	if len(got) != 2 || got[0].Action != 4 || got[1].Name != `Tasks\nouvé` {
		t.Fatalf("%+v", got)
	}
}

func testAgent(t *testing.T, root string) *Agent {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("x"), 0o600)
	a, err := New(&Config{Server: "127.0.0.1:1", CAFile: "unused", SecretFile: "unused", DataDir: dir, InsecureTest: true})
	if err != nil {
		t.Fatal(err)
	}
	a.patterns = &PatternSet{Include: []Pattern{NewPattern(root+"/conf/%%", "Configuration", false), NewPattern(root+"/bin/tool", "Binaires", false)}}
	return a
}

func TestScanAndSettle(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(root+"/conf/sub", 0o755)
	os.MkdirAll(root+"/other", 0o755)
	os.WriteFile(root+"/conf/a.conf", []byte("a=1\n"), 0o644)
	os.WriteFile(root+"/conf/sub/b.conf", []byte("b=1\n"), 0o644)
	os.WriteFile(root+"/other/ignored", []byte("x"), 0o644)
	a := testAgent(t, root)
	ctx := context.Background()
	if n := a.Scan(ctx, true, "start"); n != 2 || len(a.queue) != 0 {
		t.Fatalf("learning scan: %d files, %d events", n, len(a.queue))
	}
	// offline changes are found by the next scan
	os.WriteFile(root+"/conf/a.conf", []byte("a=2\n"), 0o644)
	os.Remove(root + "/conf/sub/b.conf")
	os.WriteFile(root+"/conf/new.conf", []byte("n"), 0o600)
	os.Chmod(root+"/conf/new.conf", 0o600)
	a.Scan(ctx, false, "start")
	acts := map[string]string{}
	for _, e := range a.queue {
		acts[filepath.Base(e.Path)] = e.Action
	}
	if acts["a.conf"] != "modified" || acts["b.conf"] != "deleted" || acts["new.conf"] != "created" || len(a.queue) != 3 {
		t.Fatalf("scan events: %v", acts)
	}
	for _, e := range a.queue {
		if e.Action == "modified" && (e.PrevSHA == "" || e.SHA256 == e.PrevSHA) {
			t.Fatal("previous fingerprint missing")
		}
	}
	a.queue = nil
	// real-time path: settle compares with state; touch without change is silent
	os.Chmod(root+"/conf/a.conf", 0o600)
	a.settle(root+"/conf/a.conf", pendingInfo{source: "inotify", at: time.Now()})
	a.settle(root+"/conf/new.conf", pendingInfo{source: "inotify", at: time.Now()})
	os.WriteFile(root+"/conf/a.conf", nil, 0o600)
	a.settle(root+"/conf/a.conf", pendingInfo{source: "inotify", at: time.Now()})
	os.Rename(root+"/conf/new.conf", root+"/conf/renamed.conf")
	a.settle(root+"/conf/renamed.conf", pendingInfo{source: "inotify", oldPath: root + "/conf/new.conf", at: time.Now()})
	var got []string
	for _, e := range a.queue {
		got = append(got, filepath.Base(e.Path)+":"+e.Action)
	}
	if strings.Join(got, ",") != "a.conf:attributes,a.conf:truncated,renamed.conf:moved" {
		t.Fatalf("settle: %v", got)
	}
	// persistence across restarts
	a.state.Save()
	b := LoadState(filepath.Join(a.cfg.DataDir, "state.json"))
	if b.Len() != a.state.Len() || b.Len() == 0 {
		t.Fatal("state not persisted")
	}
}

func TestQueryEngine(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(root+"/conf/sub", 0o755)
	os.WriteFile(root+"/conf/a.conf", []byte("a"), 0o644)
	os.WriteFile(root+"/conf/sub/b.conf", []byte("b"), 0o640)
	a := testAgent(t, root)
	ctx := context.Background()
	// baseline query as generated by the server
	rows, err := a.Query(ctx, "q1", "SELECT file.path, hash.sha256, file.size, file.mode, file.uid, file.gid, file.mtime FROM file JOIN hash USING (path) WHERE file.path LIKE '"+root+"/conf/%%' AND file.type = 'regular';")
	if err != nil || len(rows) != 2 || rows[0]["sha256"] == "" || rows[1]["mode"] != "0640" {
		t.Fatalf("baseline query: %v %v", rows, err)
	}
	rows, _ = a.Query(ctx, "q2", "SELECT f.path, f.size, h.sha256 FROM file f LEFT JOIN hash h USING(path) WHERE f.path = '"+root+"/conf/a.conf';")
	if len(rows) != 1 || rows[0]["sha256"] != "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb" {
		t.Fatalf("file_state: %v", rows)
	}
	rows, _ = a.Query(ctx, "q3", "SELECT pid, name FROM processes ORDER BY start_time DESC LIMIT 5;")
	if len(rows) == 0 || len(rows) > 5 {
		t.Fatalf("processes: %d", len(rows))
	}
	if _, err := a.Query(ctx, "q4", "SELECT * FROM kernel_modules;"); err == nil || !strings.Contains(err.Error(), "non prise en charge") {
		t.Fatal("unsupported table must fail explicitly")
	}
	if _, err := a.Query(ctx, "q5", "DELETE FROM file WHERE path = '/etc/passwd';"); err == nil {
		t.Fatal("write accepted")
	}
	if _, err := a.Query(ctx, "q6", "SELECT * FROM file;"); err == nil {
		t.Fatal("unbounded file query accepted")
	}
}
