package agent

import (
	"context"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDecodeCapsAndACL(t *testing.T) {
	// cap_net_raw (13) permitted + effective, revision 2
	v := []byte{0x01, 0, 0, 0x02, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if got := decodeCaps(v); got != "cap_net_raw=ep" {
		t.Fatalf("capacités : %q", got)
	}
	// u::rw-, u:1001:r--, g::r--, m::r--, o::---
	acl := []byte{2, 0, 0, 0}
	for _, e := range [][3]uint32{{1, 6, 0xffffffff}, {2, 4, 1001}, {4, 4, 0xffffffff}, {0x10, 4, 0xffffffff}, {0x20, 0, 0xffffffff}} {
		acl = append(acl, byte(e[0]), byte(e[0]>>8), byte(e[1]), byte(e[1]>>8), byte(e[2]), byte(e[2]>>8), byte(e[2]>>16), byte(e[2]>>24))
	}
	if got := decodePosixACL(acl); got != "u::rw-,u:1001:r--,g::r--,m::r--,o::---" {
		t.Fatalf("ACL : %q", got)
	}
}

// Real filesystem: links, hard links, extended attributes, set-uid,
// timestamps and (when allowed) the immutable attribute, end to end through
// the scan and real-time paths.
func TestAdvancedIntegrityLinux(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(root+"/conf", 0o755)
	f := root + "/conf/app.conf"
	os.WriteFile(f, []byte("x=1\n"), 0o644)
	os.Symlink(root+"/conf/app.conf", root+"/conf/current.conf")
	a := testAgent(t, root)
	ctx := context.Background()
	a.Scan(ctx, true, "start")
	if s, ok := a.state.Get(root + "/conf/current.conf"); !ok || s.Link != f {
		t.Fatalf("lien symbolique non suivi : %+v", s)
	}
	if s, _ := a.state.Get(f); s.Nlink != 1 || s.CtimeNs == 0 {
		t.Fatalf("métadonnées : %+v", s)
	}
	settle := func(p string) []Event {
		a.queue = nil
		a.settle(p, pendingInfo{source: "inotify", at: time.Now()})
		return a.queue
	}
	find := func(evs []Event, code string) bool {
		for _, e := range evs {
			if strings.Contains(codes(e.Findings), code) {
				return true
			}
		}
		return false
	}
	// symlink retargeted
	os.WriteFile(root+"/evil.conf", []byte("x=2\n"), 0o644)
	os.Remove(root + "/conf/current.conf")
	os.Symlink(root+"/evil.conf", root+"/conf/current.conf")
	if !find(settle(root+"/conf/current.conf"), "symlink_retarget") {
		t.Error("lien redirigé non détecté")
	}
	// hard link to a monitored file
	os.Link(f, root+"/leak")
	if evs := settle(f); !find(evs, "hardlink_added") || evs[0].Action != "attributes" {
		t.Errorf("lien physique : %+v", evs)
	}
	// set-uid
	syscall.Chmod(f, 0o4755)
	if !find(settle(f), "setuid") {
		t.Error("SUID non détecté")
	}
	os.Chmod(f, 0o644)
	settle(f)
	// timestomp: content changed and the date put back
	st, _ := os.Stat(f)
	os.WriteFile(f, []byte("x=3\n"), 0o644)
	os.Chtimes(f, st.ModTime(), st.ModTime().Add(-48*time.Hour))
	if !find(settle(f), "timestomp") {
		t.Error("date falsifiée non détectée")
	}
	// extended attribute (user namespace: allowed on most filesystems)
	if err := syscall.Setxattr(f, "user.backdoor", []byte("1"), 0); err == nil {
		evs := settle(f)
		if len(evs) == 0 || !strings.Contains(strings.Join(evs[0].Changes, ","), "xattrs") {
			t.Errorf("attribut étendu : %+v", evs)
		}
	} else {
		t.Logf("attributs étendus non pris en charge ici : %v", err)
	}
	// immutable attribute (needs CAP_LINUX_IMMUTABLE and a supporting filesystem)
	if err := setImmutable(f, true); err == nil {
		settle(f)
		setImmutable(f, false)
		if !find(settle(f), "immutable_removed") {
			t.Error("retrait de l'attribut immuable non détecté")
		}
	} else {
		t.Logf("attribut immuable non pris en charge ici : %v", err)
	}
}
