package saf

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalizeConfig(t *testing.T) {
	ios := "Building configuration...\r\n\r\nCurrent configuration : 1234 bytes\r\n! Last configuration change at 10:01:02 UTC Mon Dec 1 2026 by admin\r\n! NVRAM config last updated at 10:01:05\r\nhostname edge-01   \r\nntp clock-period 17179\r\n!\r\nend\r\n"
	got := normalizeConfig("cisco-ios", ios)
	if got != "hostname edge-01\n!\nend\n" {
		t.Fatalf("IOS : %q", got)
	}
	if got := normalizeConfig("junos", "## Last commit: 2026-12-01 by admin\nset system host-name fw1\n"); got != "set system host-name fw1\n" {
		t.Fatalf("Junos : %q", got)
	}
	if got := normalizeConfig("fortios", "#config-version=FGT60F-7.2.5:opmode=0\n#buildno=1517\nconfig system global\nend\n"); got != "config system global\nend\n" {
		t.Fatalf("FortiOS : %q", got)
	}
	e := &Event{prevContent: "hostname r1\nlogging host 10.0.0.5\n", content: "hostname r1\nusername backdoor privilege 15 secret 5 $1$abc\naccess-list 10 permit ip any any\n"}
	risk, sev, reasons := 0, "", []string{}
	netRisk(e, &risk, &sev, &reasons)
	if risk < 70 || sev != "high" || len(reasons) != 3 || !contains(e.Mitre, "T1098") || !contains(e.Mitre, "T1562.004") {
		t.Fatalf("risque réseau : %d %s %v %v", risk, sev, reasons, e.Mitre)
	}
}

// Live test: a real OpenSSH server plays the device (root and sshd required).
func TestNetDeviceLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root requis")
	}
	if _, err := exec.LookPath("/usr/sbin/sshd"); err != nil {
		t.Skip("sshd absent")
	}
	d := t.TempDir()
	os.Chmod(d, 0o755)
	cfgFile := filepath.Join(d, "running-config")
	os.WriteFile(cfgFile, []byte("! Last configuration change at 10:00:00\nhostname edge-01\ninterface Gi0/1\n ip address 10.0.0.1 255.255.255.0\nlogging host 10.0.0.5\nend\n"), 0o644)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	hostKey := filepath.Join(d, "host_ed25519")
	keygen := func() {
		os.Remove(hostKey)
		os.Remove(hostKey + ".pub")
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	keygen()
	os.MkdirAll("/run/sshd", 0o755)
	conf := filepath.Join(d, "sshd_config")
	os.WriteFile(conf, []byte(fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s/sshd.pid\nAuthorizedKeysFile %s/authorized_keys\nStrictModes no\nUsePAM no\nPermitRootLogin yes\nPasswordAuthentication no\nForceCommand cat %s\n", port, hostKey, d, d, cfgFile)), 0o600)
	var sshd *exec.Cmd
	start := func() {
		sshd = exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", conf)
		if err := sshd.Start(); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 50; i++ {
			if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
				c.Close()
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("sshd ne démarre pas")
	}
	start()
	defer func() { sshd.Process.Kill(); sshd.Wait() }()

	a := newTestApp(t)
	call := adminCaller(t, a)
	w := call("POST", "/api/netdevices", map[string]any{"name": "edge-01", "vendor": "cisco-ios", "host": "127.0.0.1", "port": port, "user": "root", "enabled": true, "interval_min": 60})
	if w.Code != 200 {
		t.Fatalf("création : %d %s", w.Code, w.Body)
	}
	var dev NetDevice
	json.Unmarshal(w.Body.Bytes(), &dev)
	var list struct {
		PublicKey string `json:"public_key"`
	}
	json.Unmarshal(call("GET", "/api/netdevices", nil).Body.Bytes(), &list)
	if !strings.HasPrefix(list.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("clé publique de la plateforme : %q", list.PublicKey)
	}
	os.WriteFile(filepath.Join(d, "authorized_keys"), []byte(list.PublicKey+"\n"), 0o600)

	collect := func() int {
		return call("POST", "/api/netdevices/"+dev.ID+"/collect", nil).Code
	}
	if c := collect(); c != 200 {
		t.Fatalf("première collecte : %d %s", c, a.Store.NetDevices[dev.ID].LastError)
	}
	if fp := a.Store.NetDevices[dev.ID].HostKeyFP; !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("clé d'hôte épinglée : %q", fp)
	}
	if n := len(a.Store.Events(nil, 10)); n != 0 {
		t.Fatalf("la première configuration est la référence : %d événement(s)", n)
	}
	// volatile line only: nothing
	os.WriteFile(cfgFile, []byte("! Last configuration change at 11:11:11\nhostname edge-01\ninterface Gi0/1\n ip address 10.0.0.1 255.255.255.0\nlogging host 10.0.0.5\nend\n"), 0o644)
	collect()
	if n := len(a.Store.Events(nil, 10)); n != 0 {
		t.Fatal("ligne volatile signalée comme changement")
	}
	// backdoor account, open ACL, logging removed
	os.WriteFile(cfgFile, []byte("! Last configuration change at 12:00:00\nhostname edge-01\nusername backdoor privilege 15 secret 5 $1$abc$xyz\ninterface Gi0/1\n ip address 10.0.0.1 255.255.255.0\naccess-list 101 permit ip any any\nend\n"), 0o644)
	if c := collect(); c != 200 {
		t.Fatalf("collecte : %d", c)
	}
	a.FlushDeferred(true)
	evs := a.Store.Events(nil, 10)
	if len(evs) != 1 {
		t.Fatalf("%d événement(s)", len(evs))
	}
	e := evs[0]
	if e.Path != "netcfg://edge-01/running-config" || e.Source != "ssh" || e.Category != "Configuration réseau" || e.AlertID == "" || sevRank(e.Severity) < sevRank("high") {
		t.Fatalf("événement : %+v", e)
	}
	v := a.Store.Versions[e.VersionID]
	if v == nil || v.Added != 2 || v.Removed != 1 {
		t.Fatalf("différence : %+v", v)
	}
	diff, _ := os.ReadFile(filepath.Join(a.versionsDir(), v.ID+".diff"))
	if !strings.Contains(string(diff), "+username backdoor privilege 15") || !strings.Contains(string(diff), "-logging host 10.0.0.5") {
		t.Fatalf("différence : %s", diff)
	}
	// device "replaced": another host key
	sshd.Process.Kill()
	sshd.Wait()
	keygen()
	start()
	if c := collect(); c != 502 || a.Store.NetDevices[dev.ID].LastStatus != "hostkey" {
		t.Fatalf("clé d'hôte changée : %d %s", c, a.Store.NetDevices[dev.ID].LastStatus)
	}
	found := false
	for _, al := range a.Store.Alerts {
		found = found || (al.Path == "netcfg://edge-01" && al.Severity == "critical")
	}
	if !found {
		t.Fatal("aucune alerte d'interception possible")
	}
	// re-pinning (approved) then collection works again
	if w := call("POST", "/api/netdevices/"+dev.ID+"/repin", nil); w.Code != 200 && w.Code != 202 {
		t.Fatalf("épinglage : %d", w.Code)
	}
}
