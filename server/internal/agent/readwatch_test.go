package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReadGuard(t *testing.T) {
	g := newReadGuard()
	g.allow = []string{"/usr/sbin/sshd", "unix_chkpwd", "/usr/lib/*/helper"}
	for exe, ok := range map[string]bool{"/usr/sbin/sshd": true, "/usr/sbin/unix_chkpwd": true, "/usr/lib/x/helper": true, "/usr/bin/python3": false, "/tmp/sshd": false} {
		if g.allowed(exe) != ok {
			t.Errorf("allowed(%s) != %v", exe, ok)
		}
	}
	if g.throttle("/etc/shadow", "/bin/cat") || !g.throttle("/etc/shadow", "/bin/cat") || g.throttle("/etc/shadow", "/bin/dd") {
		t.Fatal("limitation des répétitions")
	}
	if s, ok := mergeSACLEntry("S:AI(AU;OICISA;0xd0116;;;WD)", readACE); !ok || !strings.HasSuffix(s, readACE) {
		t.Fatalf("SACL : %s", s)
	}
	if s, ok := removeSACLEntry("S:AI(AU;OICISA;0xd0116;;;WD)"+readACE, readACE); !ok || s != "S:AI(AU;OICISA;0xd0116;;;WD)" {
		t.Fatalf("SACL : %s", s)
	}
	if !isReadAccess(0x1) || !isReadAccess(0x120089) || isReadAccess(0x3) || isReadAccess(0x80) {
		t.Fatal("masques d'accès")
	}
}

// Live: fanotify needs CAP_SYS_ADMIN (root).
func TestReadWatchLinux(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("root Linux requis")
	}
	d := t.TempDir()
	secret := filepath.Join(d, "cards.csv")
	os.WriteFile(secret, []byte("4111111111111111\n"), 0o600)
	a := &Agent{cfg: &Config{DataDir: d}, reads: newReadGuard(), patterns: &PatternSet{}}
	a.policy = defaultPolicy()
	a.policy.ReadWatch = []string{filepath.Join(d, "*.csv")}
	a.policy.ReadAllow = []string{"/usr/bin/true"}
	a.applyReadWatch()
	if !a.reads.watched(secret) {
		t.Skip("fanotify indisponible dans cet environnement")
	}
	exec.Command("cat", secret).Run()
	exec.Command("cat", secret).Run() // throttled
	var got []Event
	for i := 0; i < 50 && len(got) == 0; i++ {
		time.Sleep(100 * time.Millisecond)
		got = queued(a)
	}
	if len(got) != 1 || got[0].Action != "read" || got[0].Path != secret || !strings.HasSuffix(got[0].Process, "/cat") || got[0].Source != "fanotify" {
		t.Fatalf("lecture : %+v", got)
	}
	t.Logf("%s lu par %s (%s)", got[0].Path, got[0].Process, got[0].User)
	// list changed: the mark is removed
	a.policy.ReadWatch = nil
	a.applyReadWatch()
	exec.Command("dd", "if="+secret, "of=/dev/null").Run()
	time.Sleep(500 * time.Millisecond)
	if ev := queued(a); len(ev) != 0 {
		t.Fatalf("lecture signalée après retrait : %+v", ev)
	}
}
