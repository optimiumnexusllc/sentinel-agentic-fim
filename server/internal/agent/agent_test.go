// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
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
	b, err := LoadState(filepath.Join(a.cfg.DataDir, "state.json"), a.stateKey())
	if err != nil || b.Len() != a.state.Len() || b.Len() == 0 {
		t.Fatalf("state not persisted: %v", err)
	}
	// an attacker edits the state to hide a change: the seal breaks
	raw, _ := os.ReadFile(filepath.Join(a.cfg.DataDir, "state.json"))
	forged := strings.Replace(string(raw), `"z":4`, `"z":5`, 1)
	if forged == string(raw) {
		forged = strings.Replace(string(raw), `"s":"`, `"s":"0`, 1)
	}
	os.WriteFile(filepath.Join(a.cfg.DataDir, "state.json"), []byte(forged), 0o600)
	if _, err := LoadState(filepath.Join(a.cfg.DataDir, "state.json"), a.stateKey()); err != errStateTampered {
		t.Fatalf("forged state accepted: %v", err)
	}
	if _, err := LoadState(filepath.Join(a.cfg.DataDir, "state.json"), []byte("other-key")); err != errStateTampered {
		t.Fatal("state accepted with another key")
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

func TestAuditHelpers(t *testing.T) {
	out, ch := mergeSACL("S:AI(AU;OICIFA;FA;;;WD)")
	if !ch || out != "S:AI(AU;OICIFA;FA;;;WD)"+sentinelACE {
		t.Fatal(out)
	}
	if _, ch := mergeSACL(out); ch {
		t.Fatal("ACE added twice")
	}
	if o, _ := mergeSACL(""); o != "S:"+sentinelACE {
		t.Fatal(o)
	}
	back, ch := removeSACL(out)
	if !ch || back != "S:AI(AU;OICIFA;FA;;;WD)" {
		t.Fatalf("bank SACL must be restored exactly: %s", back)
	}
	x := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4663</EventID></System><EventData>
<Data Name='SubjectUserSid'>S-1-5-21-1</Data><Data Name='SubjectUserName'>j.dupont</Data><Data Name='SubjectDomainName'>BANQUE</Data>
<Data Name='ObjectType'>File</Data><Data Name='ObjectName'>C:\Windows\System32\drivers\etc\hosts</Data><Data Name='AccessList'>%%4417</Data>
<Data Name='AccessMask'>0x2</Data><Data Name='ProcessId'>0x1a2c</Data><Data Name='ProcessName'>C:\Windows\System32\notepad.exe</Data></EventData></Event>`
	ev, ok := parseAuditEvent(x)
	if !ok || ev.PID != 0x1a2c || ev.User != `BANQUE\j.dupont` || ev.Process != `C:\Windows\System32\notepad.exe` || accessOperation(ev.AccessMask) != "écriture" {
		t.Fatalf("%+v", ev)
	}
	if accessOperation(0x10000) != "suppression" || accessOperation(0x40000) != "droits/propriétaire" {
		t.Fatal("access names")
	}
}

func TestPolicySignature(t *testing.T) {
	a := testAgent(t, t.TempDir())
	pub, priv, _ := ed25519.GenerateKey(nil)
	a.writeSecret("server_key", pub)
	raw := `{"version":7,"scan_mbps":10,"commands":[{"id":"c1","kind":"diagnostics","issued":1}]}`
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(raw)))
	p, err := a.verifyPolicy(raw, sig)
	if err != nil || p.Version != 7 || p.ScanMBps != 10 || p.HashMaxMB != 256 {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := a.verifyPolicy(strings.Replace(raw, `"scan_mbps":10`, `"scan_mbps":2000`, 1), sig); err == nil {
		t.Fatal("altered policy accepted")
	}
	_, other, _ := ed25519.GenerateKey(nil)
	if _, err := a.verifyPolicy(raw, base64.StdEncoding.EncodeToString(ed25519.Sign(other, []byte(raw)))); err == nil {
		t.Fatal("policy signed by another key accepted")
	}
}

func TestMergeSACLNullACL(t *testing.T) {
	// system folders on Windows Server 2022 / 2025 report a NULL SACL
	for in, want := range map[string]string{
		"S:AINO_ACCESS_CONTROL": "S:AI" + sentinelACE,
		"S:NO_ACCESS_CONTROL":   "S:" + sentinelACE,
		"":                      "S:" + sentinelACE,
	} {
		if got, ok := mergeSACL(in); !ok || got != want {
			t.Fatalf("mergeSACL(%q) = %q, attendu %q", in, got, want)
		}
	}
}

func TestWindowsAccountKind(t *testing.T) {
	cases := []struct{ sid, dom, want string }{
		{"S-1-5-18", "NT AUTHORITY", "system"},
		{"S-1-5-20", "NT AUTHORITY", "service"},
		{"S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420", "NT SERVICE", "service"},
		{"S-1-5-21-111-222-333-500", "SRV-PAY-01", "local"},
		{"S-1-5-21-444-555-666-1105", "CORP", "domain"},
		{"S-1-12-1-1111-2222-3333-4444", "AzureAD", "entra"},
		{"S-1-5-82-1", "IIS APPPOOL", "service"},
	}
	for _, c := range cases {
		if got := windowsAccountKind(c.sid, c.dom, "SRV-PAY-01"); got != c.want {
			t.Errorf("%s %s : %s, attendu %s", c.sid, c.dom, got, c.want)
		}
	}
	if windowsLogonType(10) != "rdp" || windowsLogonType(3) != "network" || windowsLogonType(2) != "console" {
		t.Fatal("types d'ouverture de session")
	}
}

func TestParse4624(t *testing.T) {
	x := `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4624</EventID></System><EventData>
<Data Name="TargetUserName">jdupont</Data><Data Name="TargetDomainName">CORP</Data><Data Name="TargetLogonId">0x3e7a1f</Data>
<Data Name="LogonType">10</Data><Data Name="LogonProcessName">User32 </Data><Data Name="AuthenticationPackageName">Negotiate</Data>
<Data Name="WorkstationName">PC-COMPTA-12</Data><Data Name="IpAddress">10.20.30.40</Data><Data Name="IpPort">51234</Data>
<Data Name="ElevatedToken">%%1842</Data></EventData></Event>`
	l, ok := parse4624(x)
	if !ok || l.LogonID != 0x3e7a1f || l.LogonType != 10 || l.IP != "10.20.30.40" || l.Workstation != "PC-COMPTA-12" || !l.Elevated || l.Account != "jdupont" {
		t.Fatalf("4624 : %+v", l)
	}
	a, ok := parseAuditEvent(`<Event><System><EventID>4663</EventID></System><EventData><Data Name="SubjectUserSid">S-1-5-21-1-2-3-1105</Data>
<Data Name="SubjectUserName">jdupont</Data><Data Name="SubjectDomainName">CORP</Data><Data Name="SubjectLogonId">0x3e7a1f</Data>
<Data Name="ObjectName">C:\Windows\System32\drivers\etc\hosts</Data><Data Name="AccessMask">0x2</Data><Data Name="ProcessId">0x1f4</Data>
<Data Name="ProcessName">C:\Windows\System32\notepad.exe</Data></EventData></Event>`)
	if !ok || a.SID != "S-1-5-21-1-2-3-1105" || a.LogonID != 0x3e7a1f || a.Domain != "CORP" || a.Name != "jdupont" {
		t.Fatalf("4663 : %+v", a)
	}
}
