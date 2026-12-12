package agent

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func codes(fs []Finding) string {
	var c []string
	for _, f := range fs {
		c = append(c, f.Code+"/"+f.Severity)
	}
	return strings.Join(c, ",")
}

func TestAssessChange(t *testing.T) {
	a := &Agent{}
	base := FileState{SHA256: "aa", Size: 100, Mode: "0755", UID: "0", GID: "0", Nlink: 1, MtimeNs: 2e18, CtimeNs: 2e18, Ent: 450}
	cases := []struct {
		name  string
		prev  FileState
		known bool
		cur   func(FileState) FileState
		want  []string
		not   []string
	}{
		{"setuid ajouté", base, true, func(f FileState) FileState { f.Mode = "4755"; return f }, []string{"setuid/critical"}, nil},
		{"setgid déposé", FileState{}, false, func(f FileState) FileState { f.Mode = "2755"; return f }, []string{"setgid/high"}, nil},
		{"modifiable par tous", base, true, func(f FileState) FileState { f.Mode = "0757"; return f }, []string{"world_writable/high"}, nil},
		{"exécutable déposé", FileState{}, false, func(f FileState) FileState { f.Magic = "elf"; return f }, []string{"exec_dropped/high"}, nil},
		{"lien redirigé", FileState{Link: "/etc/a", Nlink: 1, CtimeNs: 1}, true, func(f FileState) FileState { f.Link = "/tmp/evil"; return f }, []string{"symlink_retarget/high"}, nil},
		{"fichier remplacé par un lien", base, true, func(f FileState) FileState { f.Link, f.SHA256, f.Size = "/tmp/x", "", 0; return f }, []string{"symlink_replaced/critical"}, nil},
		{"lien physique", base, true, func(f FileState) FileState { f.Nlink = 2; return f }, []string{"hardlink_added/high"}, nil},
		{"date reculée", base, true, func(f FileState) FileState { f.SHA256, f.MtimeNs = "bb", 1e18; return f }, []string{"timestomp/high"}, nil},
		{"date figée", base, true, func(f FileState) FileState { f.SHA256 = "bb"; return f }, []string{"timestomp/high"}, nil},
		{"chiffrement", base, true, func(f FileState) FileState { f.SHA256, f.Ent, f.MtimeNs, f.Size = "bb", 798, 3e18, 4096; return f }, []string{"entropy_jump/high"}, []string{"timestomp"}},
		{"capacités", base, true, func(f FileState) FileState { f.Caps = "cap_setuid=ep"; return f }, []string{"caps_added/critical"}, nil},
		{"immuable retiré", func() FileState { f := base; f.Flags = "i"; return f }(), true, func(f FileState) FileState { f.Flags = ""; return f }, []string{"immutable_removed/high"}, nil},
		{"étiquette SELinux", func() FileState { f := base; f.Label = "system_u:object_r:shadow_t:s0"; return f }(), true, func(f FileState) FileState { f.Label = "unconfined_u:object_r:user_tmp_t:s0"; return f }, []string{"label_changed/high"}, nil},
		{"ACL Windows élargie", FileState{ACL: "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)", Owner: "BA", Nlink: 1, CtimeNs: 1}, true, func(f FileState) FileState {
			f.ACL = "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;WD)"
			return f
		}, []string{"world_writable/high", "acl_changed/medium"}, nil},
		{"lecture seule pour tous : pas d'alerte", FileState{ACL: "D:PAI(A;;FA;;;SY)", Owner: "BA", Nlink: 1, CtimeNs: 1}, true, func(f FileState) FileState {
			f.ACL = "D:PAI(A;;FA;;;SY)(A;;0x1200a9;;;WD)"
			return f
		}, []string{"acl_changed/medium"}, []string{"world_writable"}},
		{"propriétaire Windows", FileState{ACL: "D:(A;;FA;;;SY)", Owner: "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", Nlink: 1, CtimeNs: 1}, true, func(f FileState) FileState { f.Owner = "S-1-5-21-1-2-3-1001"; return f }, []string{"owner_changed/high"}, nil},
		{"exécutable caché dans un flux", base, true, func(f FileState) FileState { f.Streams = "Zone.Identifier:26;payload.exe:73802:mz"; return f }, []string{"ads_executable/critical"}, []string{"ads_added"}},
		{"flux ajouté", base, true, func(f FileState) FileState { f.Streams = "notes:12"; return f }, []string{"ads_added/medium"}, nil},
		{"flux Zone.Identifier ignoré", base, true, func(f FileState) FileState { f.Streams = "Zone.Identifier:26"; return f }, nil, []string{"ads_"}},
	}
	for _, c := range cases {
		cur := c.cur(c.prev)
		if !c.known {
			cur = c.cur(FileState{SHA256: "cc", Size: 10, Mode: "0644", Nlink: 1})
		}
		got := codes(a.assessChange("/srv/x", c.prev, c.known, cur, true, diffState(c.prev, cur), "modified"))
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s : %q attendu dans %q", c.name, w, got)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("%s : %q inattendu dans %q", c.name, n, got)
			}
		}
	}
	got := codes(a.assessChange(`C:\Users\x\Documents\bilan.xlsx.lockbit`, FileState{}, false, FileState{SHA256: "x", Nlink: 1}, true, nil, "moved"))
	if !strings.Contains(got, "ransom_extension") {
		t.Errorf("extension de rançongiciel : %s", got)
	}
	got = codes(a.assessChange(`/srv/share/README_TO_DECRYPT_FILES.txt`, FileState{}, false, FileState{SHA256: "x", Nlink: 1}, true, nil, "created"))
	if !strings.Contains(got, "ransom_note") {
		t.Errorf("note de rançon : %s", got)
	}
	if strings.Contains(codes(a.assessChange(`/etc/nginx/README.md`, FileState{}, false, FileState{SHA256: "x", Nlink: 1}, true, nil, "created")), "ransom_note") {
		t.Error("README ordinaire pris pour une note de rançon")
	}
}

func TestEntropyAndMagic(t *testing.T) {
	dir := t.TempDir()
	text := []byte(strings.Repeat("ligne de configuration ordinaire = 42\n", 2000))
	random := make([]byte, 80000)
	rand.Read(random)
	os.WriteFile(dir+"/t", text, 0o644)
	os.WriteFile(dir+"/r", random, 0o644)
	os.WriteFile(dir+"/e", append([]byte("\x7fELF"), text...), 0o755)
	os.WriteFile(dir+"/p", append([]byte("MZ"), text...), 0o644)
	_, et, mt := hashContent(dir + "/t")
	_, er, _ := hashContent(dir + "/r")
	_, _, me := hashContent(dir + "/e")
	_, _, mp := hashContent(dir + "/p")
	if et > 500 || er < 790 || mt != "" || me != "elf" || mp != "pe" {
		t.Fatalf("entropie texte %d aléatoire %d ; types %q %q %q", et, er, mt, me, mp)
	}
}

func TestBroadWriters(t *testing.T) {
	if w := broadWriters("D:AI(A;OICIIO;GA;;;WD)(A;;0x1200a9;;;BU)"); len(w) != 0 {
		t.Fatalf("héritage seul / lecture : %v", w)
	}
	if w := broadWriters("D:(A;;GW;;;AU)(A;ID;0x1301bf;;;BU)"); strings.Join(w, ",") != "Utilisateurs,Utilisateurs authentifiés" {
		t.Fatalf("%v", w)
	}
	if got := insertACE("D:PAI(A;;FA;;;SY)", "D:", lockDenyACEForTest); got != "D:PAI"+lockDenyACEForTest+"(A;;FA;;;SY)" {
		t.Fatalf("insertion : %s", got)
	}
}

const lockDenyACEForTest = "(D;;0x10116;;;WD)"

func TestRansomwareDetector(t *testing.T) {
	root := t.TempDir()
	a := testAgent(t, root)
	for i := 0; i < 24; i++ {
		ev := Event{Path: fmt.Sprintf("%s/conf/f%d.docx", root, i), Action: "modified", Process: "/tmp/.x/crypt", PID: 4242}
		if i%2 == 0 {
			ev.Findings = []Finding{{Code: "entropy_jump", Severity: "high"}}
		}
		a.ransomObserve(ev)
	}
	var alerts []Event
	for _, e := range a.queue {
		if e.Action == "ransomware" {
			alerts = append(alerts, e)
		}
	}
	if len(alerts) != 1 || alerts[0].Ransom == nil || alerts[0].Ransom.HighEntropy < 10 || alerts[0].Process != "/tmp/.x/crypt" || alerts[0].Ransom.Response != "alert" {
		t.Fatalf("alerte rançongiciel : %+v", alerts)
	}
	// another program writing a lot of ordinary content: no alert
	a.queue = nil
	for i := 0; i < 60; i++ {
		a.ransomObserve(Event{Path: fmt.Sprintf("%s/conf/g%d", root, i), Action: "modified", Process: "/usr/bin/dpkg", PID: 7})
	}
	if len(a.queue) != 0 {
		t.Fatal("faux positif sur une mise à jour de paquets")
	}
}

func TestProtectionVaultAndRestore(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(root+"/conf", 0o755)
	p := root + "/conf/payment.conf"
	os.WriteFile(p, []byte("endpoint=https://pay.banque.local\n"), 0o640)
	a := testAgent(t, root)
	a.nodeKey, a.hostID = "k", "h"
	ctx := context.Background()
	a.Scan(ctx, true, "start")
	a.mu.Lock()
	a.policy.Locks, a.policy.AutoRestore = []string{root + "/conf/*.conf"}, true
	a.mu.Unlock()
	a.applyProtections(true)
	defer ReleaseProtections(a.cfg.DataDir)
	if !a.locks.isLocked(p) {
		t.Fatal("fichier non protégé")
	}
	// the OS lock may be unavailable (no CAP_LINUX_IMMUTABLE, tmpfs): force the change
	platformUnlock(p)
	os.WriteFile(p, []byte("endpoint=https://evil.example\n"), 0o640)
	a.settle(p, pendingInfo{source: "inotify", at: time.Now()})
	b, _ := os.ReadFile(p)
	if string(b) != "endpoint=https://pay.banque.local\n" {
		t.Fatalf("contenu non restauré : %q", b)
	}
	var ev *Event
	for i := range a.queue {
		if a.queue[i].Path == p {
			ev = &a.queue[i]
		}
	}
	if ev == nil || !strings.Contains(codes(ev.Findings), "lock_bypassed") || !strings.Contains(codes(ev.Findings), "restored") {
		t.Fatalf("événement de restauration : %+v", ev)
	}
	// the vault is authenticated: a forged vault is refused
	vp := vaultPath(a.cfg.DataDir, p)
	raw, _ := os.ReadFile(vp)
	raw[len(raw)-1] ^= 1
	os.WriteFile(vp, raw, 0o600)
	if _, err := a.locks.vaultGet(p); err == nil {
		t.Fatal("coffre falsifié accepté")
	}
	// maintenance: protection lifted, then the new content becomes the reference
	a.mu.Lock()
	a.policy.PausedUntil = time.Now().Add(time.Hour).Unix()
	a.mu.Unlock()
	a.applyProtections(false)
	if a.locks.isLocked(p) {
		t.Fatal("protection maintenue pendant la maintenance")
	}
	os.WriteFile(p, []byte("endpoint=https://pay2.banque.local\n"), 0o640)
	a.mu.Lock()
	a.policy.PausedUntil = 0
	a.mu.Unlock()
	a.applyProtections(false)
	a.queue = nil
	platformUnlock(p)
	os.WriteFile(p, []byte("tampered\n"), 0o640)
	a.settle(p, pendingInfo{source: "inotify", at: time.Now()})
	if b, _ := os.ReadFile(p); string(b) != "endpoint=https://pay2.banque.local\n" {
		t.Fatalf("référence après maintenance : %q", b)
	}
}

func TestDecoys(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(root+"/conf", 0o755)
	a := testAgent(t, root)
	a.nodeKey = "k"
	a.ensureDecoys([]string{root + "/conf", root + "/other"})
	files, _ := filepath.Glob(root + "/conf/*Comptes-Clients-*.xlsx")
	if len(files) != 1 || !a.decoys.has(files[0]) {
		t.Fatalf("leurre : %v", files)
	}
	os.WriteFile(files[0], []byte("chiffré"), 0o644)
	a.settle(files[0], pendingInfo{source: "inotify", at: time.Now()})
	found := false
	for _, e := range a.queue {
		if e.Path == files[0] && strings.Contains(codes(e.Findings), "decoy_touched/critical") {
			found = true
		}
	}
	if !found {
		t.Fatalf("leurre modifié non signalé : %+v", a.queue)
	}
	var ransom bool
	for _, e := range a.queue {
		ransom = ransom || e.Action == "ransomware"
	}
	if !ransom {
		t.Fatal("un leurre modifié doit déclencher l'alerte rançongiciel")
	}
	// change missed in real time (agent stopped, notification lost): the scan reports it
	a.queue = nil
	os.WriteFile(files[0], []byte("chiffré, encore"), 0o644)
	a.Scan(context.Background(), false, "scan")
	found = false
	for _, e := range a.queue {
		if e.Path == files[0] && strings.Contains(codes(e.Findings), "decoy_touched/critical") {
			found = true
		}
	}
	if !found {
		t.Fatalf("leurre modifié non signalé par le scan : %+v", a.queue)
	}
	a.ensureDecoys(nil)
	if files, _ := filepath.Glob(root + "/conf/*Comptes-Clients-*"); len(files) != 0 {
		t.Fatal("leurre non retiré")
	}
}

func TestACEMatching(t *testing.T) {
	sd := "D:AI(D;;DCLCRPCRSD;;;WD)(D;;0x10116;;;WD)(A;ID;0x1301bf;;;AU)(A;ID;FA;;;SY)"
	if !hasACE(sd, "D", "", 0x10116, "WD") || hasACE(sd, "D", "ID", 0x10116, "WD") || hasACE(sd, "A", "", 0x10116, "WD") {
		t.Fatal("reconnaissance de l'entrée de verrouillage")
	}
	out, ch := removeACE(sd, "D", "", 0x10116, "WD")
	if !ch || out != "D:AI(A;ID;0x1301bf;;;AU)(A;ID;FA;;;SY)" {
		t.Fatalf("retrait : %s", out)
	}
	if sddlMask("FW") != 0x120116 || sddlMask("DCLCRPCRSD") != 0x10116 {
		t.Fatal("droits SDDL")
	}
}
