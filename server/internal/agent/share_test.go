package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// scanRoots: only the given roots are scanned, and only their
// disappearances are reported (network share scans).
func TestScanRootsScope(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(root+"/conf", 0o755)
	os.MkdirAll(root+"/share", 0o755)
	os.WriteFile(root+"/conf/a.conf", []byte("a"), 0o644)
	os.WriteFile(root+"/share/b.conf", []byte("b"), 0o644)
	a := testAgent(t, root)
	a.patterns.Include = append(a.patterns.Include, NewPattern(root+"/share/%%", "Partage réseau (NAS)", false))
	ctx := context.Background()
	a.Scan(ctx, true, "start")
	os.WriteFile(root+"/conf/a.conf", []byte("changed"), 0o644)
	os.Remove(root + "/conf/a.conf")
	os.WriteFile(root+"/share/b.conf", []byte("changed by another client"), 0o644)
	a.scanRoots(ctx, false, "share", []string{root + "/share"})
	if len(a.queue) != 1 || filepath.Base(a.queue[0].Path) != "b.conf" || a.queue[0].Source != "share" || a.queue[0].Action != "modified" {
		t.Fatalf("analyse du partage : %+v", a.queue)
	}
	if _, ok := a.state.Get(root + "/conf/a.conf"); !ok {
		t.Fatal("un fichier hors du partage a été retiré de l'état")
	}
	if onNetworkFS(root) {
		t.Fatal("répertoire local pris pour un partage réseau")
	}
}

// A UNC pattern keeps both leading backslashes: its root is the share itself
// (watched in real time), and files below it still match.
func TestUNCPatternRoot(t *testing.T) {
	p := NewPattern(`\\localhost\fimshare\%%`, "NAS", true)
	if r := p.Root(); r != `\\localhost\fimshare` {
		t.Fatalf("root = %q, want \\\\localhost\\fimshare", r)
	}
	if !p.Match(`\\LOCALHOST\FimShare\limites.conf`) || !p.Match(`\\localhost\fimshare\a\b.txt`) {
		t.Fatal("files of the share must match")
	}
	if p.Match(`\\autre\fimshare\limites.conf`) || p.Match(`C:\fimshare\limites.conf`) {
		t.Fatal("another server or a local path must not match")
	}
	if !p.MayContain(`\\localhost\fimshare\sous`) || p.MayContain(`\\autre\fimshare`) {
		t.Fatal("MayContain on UNC paths")
	}
	q := NewPattern(`//nas01/finance/%%`, "NAS", true) // forward slashes
	if r := q.Root(); r != `\\nas01\finance` {
		t.Fatalf("root = %q", r)
	}
	if r := NewPattern(`C:\Windows\System32\%%`, "", true).Root(); r != `C:\Windows\System32` {
		t.Fatalf("local root = %q", r)
	}
	if r := NewPattern(`/etc/%%`, "", false).Root(); r != "/etc" {
		t.Fatalf("unix root = %q", r)
	}
}
