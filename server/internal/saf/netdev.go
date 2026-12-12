// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — agentless integrity of network devices.
//
// Routers, switches and firewalls take no agent: the server reads their
// running configuration over SSH with the system OpenSSH client, removes the
// volatile lines, and handles every difference as an integrity event of a
// virtual host (with the diff of the configuration). The host key of each
// device is pinned at the first connection: a change is reported as a
// possible interception. Authentication: the platform's own SSH key (to be
// authorised on the device), or a password sealed with AES-GCM.

package saf

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// NetDevice is a network device whose configuration is monitored.
type NetDevice struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Vendor      string    `json:"vendor"` // cisco-ios | cisco-nxos | arista-eos | junos | fortios | generic
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	User        string    `json:"user"`
	Password    string    `json:"password,omitempty"` // sealed (AES-GCM); empty: the platform key
	Command     string    `json:"command,omitempty"`  // generic devices only
	Group       string    `json:"group"`
	Criticality int       `json:"criticality"`
	IntervalMin int       `json:"interval_min"`
	Enabled     bool      `json:"enabled"`
	HostID      string    `json:"host_id"`
	HostKeyFP   string    `json:"host_key_fp,omitempty"`
	LastAt      time.Time `json:"last_at"`
	LastStatus  string    `json:"last_status"` // ok | error | hostkey
	LastError   string    `json:"last_error,omitempty"`
	LastSHA     string    `json:"last_sha256,omitempty"`
	Lines       int       `json:"lines"`
	CreatedAt   time.Time `json:"created_at"`
	CreatedBy   string    `json:"created_by"`
}

var netCommands = map[string]string{
	"cisco-ios": "show running-config", "cisco-nxos": "show running-config", "arista-eos": "show running-config",
	"junos": "show configuration | display set | no-more", "fortios": "show full-configuration",
}

var netVolatile = map[string][]*regexp.Regexp{
	"cisco-ios":  {regexp.MustCompile(`^! (Last configuration change|NVRAM config last updated|No configuration change since last restart)`), regexp.MustCompile(`^(Building configuration|Current configuration :)`), regexp.MustCompile(`^ntp clock-period `)},
	"cisco-nxos": {regexp.MustCompile(`^!(Time|Running configuration last done at|Command):`)},
	"arista-eos": {regexp.MustCompile(`^! (Command|Startup-config last modified|device):`)},
	"junos":      {regexp.MustCompile(`^## Last (commit|changed):`)},
	"fortios":    {regexp.MustCompile(`^#(config-version|conf_file_ver|buildno|global_vdom)=`)},
}

var (
	reNetName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	reNetHost = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,253}$`)
	reNetUser = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)
	reNetCmd  = regexp.MustCompile(`^[A-Za-z0-9 _.,:/|=+*-]{1,200}$`)
)

// normalizeConfig removes the lines that change without a change of
// configuration (timestamps, counters) and the end-of-line noise.
func normalizeConfig(vendor, text string) string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		l = strings.TrimRight(l, " \t")
		skip := false
		for _, re := range netVolatile[vendor] {
			if re.MatchString(strings.TrimSpace(l)) {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, l)
		}
	}
	return strings.TrimSpace(strings.Join(out, "\n")) + "\n"
}

func (a *App) netDir() string { return filepath.Join(a.Cfg.DataDir, "netssh") }

var netKeyMu sync.Mutex

// netKey returns the platform key pair (created at first use).
func (a *App) netKey() (priv, pub string, err error) {
	netKeyMu.Lock()
	defer netKeyMu.Unlock()
	dir := a.netDir()
	os.MkdirAll(dir, 0o700)
	priv = filepath.Join(dir, "id_ed25519")
	if _, err := os.Stat(priv); err != nil {
		out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "sentinel-fim@"+strings.Split(a.Cfg.PublicHost, ",")[0], "-f", priv).CombinedOutput()
		if err != nil {
			return "", "", fmt.Errorf("ssh-keygen : %v %s", err, strings.TrimSpace(string(out)))
		}
	}
	b, err := os.ReadFile(priv + ".pub")
	return priv, strings.TrimSpace(string(b)), err
}

// sshFetch runs the configuration command on the device.
func (a *App) sshFetch(ctx context.Context, d *NetDevice) (string, error) {
	if _, err := exec.LookPath("ssh"); err != nil {
		return "", errors.New("client OpenSSH (ssh) absent du serveur")
	}
	key, _, err := a.netKey()
	if err != nil {
		return "", err
	}
	cmd := netCommands[d.Vendor]
	if d.Vendor == "generic" {
		cmd = d.Command
	}
	kh := filepath.Join(a.netDir(), "known_hosts_"+d.ID)
	args := []string{"-T", "-F", "/dev/null", "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + kh, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3", "-o", "IdentitiesOnly=yes", "-i", key,
		"-o", "LogLevel=ERROR", "-p", fmt.Sprint(nzI(d.Port, 22)), "-l", d.User}
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + a.netDir(), "LANG=C.UTF-8"}
	if d.Password != "" {
		pw, err := a.unseal(d.Password)
		if err != nil {
			return "", errors.New("mot de passe illisible : le ressaisir")
		}
		askpass := filepath.Join(a.netDir(), "askpass.sh")
		os.WriteFile(askpass, []byte("#!/bin/sh\nprintf '%s\\n' \"$SAF_NET_PW\"\n"), 0o700)
		args = append(args, "-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1", "-o", "PreferredAuthentications=publickey,keyboard-interactive,password")
		env = append(env, "SSH_ASKPASS="+askpass, "SSH_ASKPASS_REQUIRE=force", "DISPLAY=none", "SAF_NET_PW="+pw)
	} else {
		args = append(args, "-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey")
	}
	args = append(args, d.Host, cmd)
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	c := exec.CommandContext(cctx, "ssh", args...)
	c.Env = env
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &limitedBuf{b: &out, max: 16 << 20}, &errb
	err = c.Run()
	msg := strings.TrimSpace(errb.String())
	if strings.Contains(msg, "REMOTE HOST IDENTIFICATION HAS CHANGED") || strings.Contains(msg, "Host key verification failed") {
		return "", errHostKey
	}
	if err != nil {
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return "", fmt.Errorf("ssh : %v %s", err, msg)
	}
	if out.Len() == 0 {
		return "", errors.New("configuration vide (droits du compte ou commande)")
	}
	return out.String(), nil
}

var errHostKey = errors.New("clé d'hôte SSH différente de celle épinglée à la première connexion")

type limitedBuf struct {
	b   *bytes.Buffer
	max int
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > l.max {
		return 0, errors.New("configuration trop volumineuse")
	}
	return l.b.Write(p)
}

// hostKeyFP reads the fingerprint pinned for a device.
func (a *App) hostKeyFP(id string) string {
	out, err := exec.Command("ssh-keygen", "-l", "-f", filepath.Join(a.netDir(), "known_hosts_"+id)).Output()
	if err != nil {
		return ""
	}
	var fps []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			fps = append(fps, f[1]+" ("+strings.Trim(f[len(f)-1], "()")+")")
		}
	}
	return strings.Join(fps, ", ")
}

// netCollect reads one device and reports the difference.
func (a *App) netCollect(ctx context.Context, id string) error {
	a.Store.mu.RLock()
	dp := a.Store.NetDevices[id]
	var d NetDevice
	if dp != nil {
		d = *dp
	}
	a.Store.mu.RUnlock()
	if dp == nil {
		return errors.New("équipement inconnu")
	}
	text, err := a.sshFetch(ctx, &d)
	now := time.Now().UTC()
	a.Store.mu.Lock()
	dp = a.Store.NetDevices[id]
	if dp == nil {
		a.Store.mu.Unlock()
		return errors.New("équipement supprimé")
	}
	dp.LastAt = now
	h := a.Store.Hosts[dp.HostID]
	if err != nil {
		prev := dp.LastStatus
		dp.LastStatus, dp.LastError = "error", err.Error()
		var al *Alert
		if errors.Is(err, errHostKey) {
			dp.LastStatus = "hostkey"
			if prev != "hostkey" && h != nil {
				al = a.agentAlert(h, "Clé d'hôte SSH de l'équipement changée", "netcfg://"+dp.Name,
					fmt.Sprintf("L'équipement %s (%s) présente une clé d'hôte SSH différente de celle épinglée lors de la première collecte (%s). Soit l'équipement a été remplacé ou réinitialisé, soit une interception (homme du milieu) est en cours.", dp.Name, dp.Host, dp.HostKeyFP),
					[]string{"Vérifier l'empreinte de la clé auprès de l'équipe réseau (console de l'équipement).", "Si le changement est légitime, réinitialiser l'épinglage depuis la console (Équipements réseau).", "Sinon, traiter comme une interception : isoler le chemin réseau."}, 90)
				al.Category, al.Kind, al.Mitre = "Configuration réseau", "network", []string{"T1557"}
				a.Store.Put("alerts", al.ID, al)
			}
		}
		a.Store.Put("netdevices", dp.ID, dp)
		a.Store.mu.Unlock()
		if al != nil {
			a.Audit("system", "", "netdevice.hostkey", dp.Name, err.Error())
			a.afterAlerts([]*Alert{al}, a.Settings())
		}
		return err
	}
	norm := normalizeConfig(dp.Vendor, text)
	sum := sha256.Sum256([]byte(norm))
	sha := hex.EncodeToString(sum[:])
	prevSHA := dp.LastSHA
	dp.LastStatus, dp.LastError, dp.LastSHA, dp.Lines = "ok", "", sha, strings.Count(norm, "\n")
	if dp.HostKeyFP == "" {
		dp.HostKeyFP = a.hostKeyFP(dp.ID)
	}
	var prevText string
	if prevSHA != "" && prevSHA != sha {
		// previous configuration: the last stored version of this path
		path := "netcfg://" + dp.Name + "/running-config"
		var pv *FileVersion
		for _, v := range a.Store.Versions {
			if v.HostID == dp.HostID && v.Path == path && (pv == nil || v.CapturedAt.After(pv.CapturedAt)) {
				pv = v
			}
		}
		if pv != nil {
			b, _ := os.ReadFile(filepath.Join(a.versionsDir(), pv.ID+".txt"))
			prevText = string(b)
		}
	}
	first := prevSHA == ""
	a.Store.Put("netdevices", dp.ID, dp)
	dev := *dp
	a.Store.mu.Unlock()
	if h == nil {
		return nil
	}
	path := "netcfg://" + dev.Name + "/running-config"
	if first {
		// reference: the first configuration is stored as a version, no event
		a.Store.mu.Lock()
		a.storeVersion(h, path, []byte(norm), &Carve{})
		a.Store.mu.Unlock()
		a.Audit("system", "", "netdevice.baseline", dev.Name, fmt.Sprintf("%d ligne(s), clé d'hôte %s", dev.Lines, dev.HostKeyFP))
		return nil
	}
	if prevSHA == sha {
		return nil
	}
	e := &Event{Source: "ssh", Path: path, Action: "modified", RawAction: "configuration lue par SSH (" + netCommands[dev.Vendor] + ")", SHA256: sha, PrevSHA256: prevSHA,
		Size: int64(len(norm)), TS: now, Changes: []string{"content"}}
	e.content, e.prevContent = norm, prevText
	a.processEvents(h, []*Event{e})
	return nil
}

// netRisk adds the reasons of a configuration change (accounts, access
// lists, logging, management access).
var netRules = []struct {
	re     *regexp.Regexp
	reason string
	risk   int
	mitre  string
}{
	{regexp.MustCompile(`(?i)^\s*(username \S+.*(privilege 15|role network-admin|secret|password)|set system login user|set system admin-user|config system admin|edit "?[A-Za-z0-9_.-]+"? *$)`), "Compte d'administration ajouté ou modifié sur l'équipement", 30, "T1098"},
	{regexp.MustCompile(`(?i)^\s*snmp-server community|set snmp community|config system snmp community`), "Communauté SNMP ajoutée (accès en clair)", 25, "T1602.001"},
	{regexp.MustCompile(`(?i)permit (ip|tcp|udp) any any|accept\s*$|set action accept|then accept`), "Règle de filtrage élargie (permit any any / accept)", 25, "T1562.004"},
	{regexp.MustCompile(`(?i)^\s*no (logging|aaa|ip access-group|service password-encryption)|set (log|logging) disable|deactivate system syslog`), "Journalisation, AAA ou filtrage désactivé", 25, "T1562.001"},
	{regexp.MustCompile(`(?i)transport input (telnet|all)|ip http server|set system services telnet|set allowaccess .*(telnet|http\b)`), "Accès d'administration en clair ouvert (telnet / http)", 20, "T1021"},
	{regexp.MustCompile(`(?i)^\s*ip route 0\.0\.0\.0|set routing-options static route 0\.0\.0\.0/0|monitor session|span |port-mirror|set mirror`), "Route par défaut ou recopie de trafic (mirroring) modifiée", 20, "T1599"},
}

func netRisk(e *Event, risk *int, minSev *string, reasons *[]string) {
	old := map[string]bool{}
	for _, l := range strings.Split(e.prevContent, "\n") {
		old[strings.TrimSpace(l)] = true
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(e.content, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || old[t] {
			continue
		}
		for _, r := range netRules {
			if !seen[r.reason] && r.re.MatchString(t) {
				seen[r.reason] = true
				*risk += r.risk
				*reasons = append(*reasons, r.reason)
				e.Mitre = append(e.Mitre, r.mitre)
				if r.risk >= 25 && sevRank(*minSev) < sevRank("high") {
					*minSev = "high"
				}
			}
		}
	}
	// removed lines: a removed logging or AAA line weakens the device too
	cur := map[string]bool{}
	for _, l := range strings.Split(e.content, "\n") {
		cur[strings.TrimSpace(l)] = true
	}
	for t := range old {
		if t != "" && !cur[t] && regexp.MustCompile(`(?i)^(logging|aaa |ip access-group|set system syslog|access-class)`).MatchString(t) && !seen["removed"] {
			seen["removed"] = true
			*risk += 20
			*reasons = append(*reasons, "Ligne de journalisation, d'AAA ou de filtrage retirée : "+t)
		}
	}
}

// scheduleNetDevices collects the devices that are due (minute loop).
func (a *App) scheduleNetDevices() {
	a.Store.mu.RLock()
	var due []string
	for _, d := range a.Store.NetDevices {
		if d.Enabled && time.Since(d.LastAt) >= time.Duration(nzI(d.IntervalMin, 60))*time.Minute {
			due = append(due, d.ID)
		}
	}
	a.Store.mu.RUnlock()
	for _, id := range due {
		if _, busy := netRunning.LoadOrStore(id, true); busy {
			continue
		}
		go func(id string) {
			defer netRunning.Delete(id)
			a.netCollect(context.Background(), id)
		}(id)
	}
}

var netRunning sync.Map

// ---------------------------------------------------------------- API

func (a *App) apiNetDevices(w http.ResponseWriter, r *http.Request) {
	_, pub, err := a.netKey()
	a.Store.mu.RLock()
	list := make([]NetDevice, 0, len(a.Store.NetDevices))
	for _, d := range a.Store.NetDevices {
		cp := *d
		if cp.Password != "" {
			cp.Password = "••••••••"
		}
		list = append(list, cp)
	}
	a.Store.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	out := map[string]any{"devices": list, "public_key": pub, "vendors": []string{"cisco-ios", "cisco-nxos", "arista-eos", "junos", "fortios", "generic"}}
	if err != nil {
		out["key_error"] = err.Error()
	}
	writeJSON(w, 200, out)
}

func (a *App) apiNetDeviceSave(w http.ResponseWriter, r *http.Request) {
	var req NetDevice
	if readJSON(r, &req) != nil {
		bad(w, "requête invalide")
		return
	}
	req.Name, req.Host, req.User = strings.TrimSpace(req.Name), strings.TrimSpace(req.Host), strings.TrimSpace(req.User)
	switch {
	case !reNetName.MatchString(req.Name):
		bad(w, "nom invalide (lettres, chiffres, . _ -)")
		return
	case !reNetHost.MatchString(req.Host) || strings.HasPrefix(req.Host, "-"):
		bad(w, "adresse invalide")
		return
	case !reNetUser.MatchString(req.User):
		bad(w, "compte invalide")
		return
	case req.Port < 0 || req.Port > 65535:
		bad(w, "port invalide")
		return
	}
	if _, ok := netCommands[req.Vendor]; !ok && req.Vendor != "generic" {
		bad(w, "type d'équipement inconnu")
		return
	}
	if req.Vendor == "generic" && !reNetCmd.MatchString(req.Command) {
		bad(w, "commande de lecture de la configuration requise (équipement générique)")
		return
	}
	id := r.PathValue("id")
	a.Store.mu.Lock()
	var d *NetDevice
	if id != "" {
		if d = a.Store.NetDevices[id]; d == nil {
			a.Store.mu.Unlock()
			notFound(w)
			return
		}
		if d.Enabled && !req.Enabled && a.needsFourEyes(r) {
			a.Store.mu.Unlock()
			a.fileApproval(w, r, "netdevice.disable", "Arrêt de la surveillance de l'équipement réseau « "+d.Name+" »", req)
			return
		}
	} else {
		for _, x := range a.Store.NetDevices {
			if strings.EqualFold(x.Name, req.Name) {
				a.Store.mu.Unlock()
				bad(w, "un équipement porte déjà ce nom")
				return
			}
		}
		d = &NetDevice{ID: newID("net"), CreatedAt: time.Now().UTC(), CreatedBy: actor(r)}
		h := &Host{ID: "net_" + d.ID, HostIdentifier: "net:" + req.Host, Platform: "network", Virtual: true, EnrolledAt: time.Now().UTC(), Tags: []string{"sans agent", "PCI 1.2.8", "PCI 11.5.2"}}
		d.HostID = h.ID
		a.Store.Hosts[h.ID] = h
	}
	host := d.Host
	d.Name, d.Vendor, d.Host, d.Port, d.User, d.Command = req.Name, req.Vendor, req.Host, nzI(req.Port, 22), req.User, strings.TrimSpace(req.Command)
	d.Group, d.Criticality, d.IntervalMin, d.Enabled = nz(strings.TrimSpace(req.Group), "reseau"), clamp(nzI(req.Criticality, 4), 1, 4), clamp(nzI(req.IntervalMin, 60), 5, 1440), req.Enabled
	switch req.Password {
	case "••••••••":
	case "":
		d.Password = ""
	default:
		d.Password = a.seal(req.Password)
	}
	if host != "" && host != d.Host {
		os.Remove(filepath.Join(a.netDir(), "known_hosts_"+d.ID)) // new address: new pinning
		d.HostKeyFP = ""
	}
	if h := a.Store.Hosts[d.HostID]; h != nil {
		h.Hostname, h.Group, h.Criticality, h.OSName = d.Name, d.Group, d.Criticality, "Équipement réseau ("+d.Vendor+")"
		a.Store.Put("hosts", h.ID, h)
	}
	a.Store.NetDevices[d.ID] = d
	a.Store.Put("netdevices", d.ID, d)
	cp := *d
	a.Store.mu.Unlock()
	cp.Password = strings.Repeat("•", min(8, len(cp.Password)))
	a.Audit(actor(r), clientIP(r), "netdevice.save", cp.Name, fmt.Sprintf("%s %s@%s:%d, toutes les %d min", cp.Vendor, cp.User, cp.Host, cp.Port, cp.IntervalMin))
	writeJSON(w, 200, cp)
}

func (a *App) apiNetDeviceDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.Store.mu.Lock()
	d := a.Store.NetDevices[id]
	if d == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "netdevice.delete", "Suppression de l'équipement réseau « "+d.Name+" »", nil)
		return
	}
	delete(a.Store.NetDevices, id)
	a.Store.Del("netdevices", id)
	a.Store.mu.Unlock()
	os.Remove(filepath.Join(a.netDir(), "known_hosts_"+id))
	a.Audit(actor(r), clientIP(r), "netdevice.delete", d.Name, d.Host)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (a *App) apiNetDeviceCollect(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := a.netCollect(r.Context(), id)
	a.Store.mu.RLock()
	d := a.Store.NetDevices[id]
	var cp NetDevice
	if d != nil {
		cp = *d
		cp.Password = ""
	}
	a.Store.mu.RUnlock()
	a.Audit(actor(r), clientIP(r), "netdevice.collect", cp.Name, errText(err, "ok"))
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": err.Error(), "device": cp})
		return
	}
	writeJSON(w, 200, cp)
}

// apiNetDeviceRepin forgets the pinned host key (device replaced): the next
// collection pins the new key. Weakens the control: four eyes.
func (a *App) apiNetDeviceRepin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.Store.mu.Lock()
	d := a.Store.NetDevices[id]
	if d == nil {
		a.Store.mu.Unlock()
		notFound(w)
		return
	}
	if a.needsFourEyes(r) {
		a.Store.mu.Unlock()
		a.fileApproval(w, r, "netdevice.repin", "Nouvel épinglage de la clé SSH de « "+d.Name+" »", nil)
		return
	}
	old := d.HostKeyFP
	d.HostKeyFP, d.LastStatus = "", ""
	a.Store.Put("netdevices", d.ID, d)
	a.Store.mu.Unlock()
	os.Remove(filepath.Join(a.netDir(), "known_hosts_"+id))
	a.Audit(actor(r), clientIP(r), "netdevice.repin", d.Name, "ancienne clé "+old)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func errText(err error, ok string) string {
	if err != nil {
		return err.Error()
	}
	return ok
}
