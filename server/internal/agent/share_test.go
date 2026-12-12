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
