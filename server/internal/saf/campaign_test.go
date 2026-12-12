// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"strings"
	"testing"
	"time"
)

func evOn(a *App, hostID, path string) *Event {
	for _, e := range a.Store.Events(nil, 200) {
		if e.HostID == hostID && e.Path == path {
			return e
		}
	}
	return nil
}

// Identical content across hosts: propagation when nothing explains it,
// the same deployment out of scope when one host explains it.
func TestCampaigns(t *testing.T) {
	a := newTestApp(t)
	var hosts []*Host
	a.Store.mu.Lock()
	for i, n := range []string{"srv-web-01", "srv-web-02", "srv-web-03", "srv-web-04", "srv-app-01", "srv-app-02"} {
		h := &Host{ID: "h" + string(rune('1'+i)), Hostname: n, Platform: "linux", Group: "production", NodeKeyHash: "x"}
		a.Store.Hosts[h.ID] = h
		hosts = append(hosts, h)
	}
	a.Store.mu.Unlock()
	now := time.Now().UTC()

	// 1. a web shell copied to three web servers within the hour
	shell := shaHex("<?php system($_GET['c']); ?>")
	for i := 0; i < 3; i++ {
		a.processEvents(hosts[i], []*Event{{Source: "audit", Path: "/var/www/html/up.php", Action: "created", SHA256: shell, Process: "/usr/sbin/apache2", TS: now.Add(time.Duration(i) * 5 * time.Minute)}})
	}
	first, second, third := evOn(a, "h1", "/var/www/html/up.php"), evOn(a, "h2", "/var/www/html/up.php"), evOn(a, "h3", "/var/www/html/up.php")
	j := func(e *Event) string { return strings.Join(e.Reasons, " | ") }
	if strings.Contains(j(first), "campagne") || !strings.Contains(j(second), "présent sur 1 autre(s) hôte(s)") {
		t.Fatalf("1er/2e hôte : %s // %s", j(first), j(second))
	}
	if !strings.Contains(j(third), "Propagation : contenu identique apparu sans justification sur 3 hôtes") || sevRank(third.Severity) < sevRank("high") ||
		!strings.Contains(strings.Join(third.Mitre, ","), "T1570") || third.Risk < second.Risk {
		t.Fatalf("propagation non détectée : %s %d %s %v", third.Severity, third.Risk, j(third), third.Mitre)
	}
	var camp *Campaign
	for _, c := range a.Store.Campaigns {
		if c.SHA256 == shell {
			camp = c
		}
	}
	if camp == nil || camp.Status != "propagation" || len(camp.Hosts) != 3 || !camp.Escalated {
		t.Fatalf("campagne : %+v", camp)
	}

	// 2. a configuration pushed under a change on one host, by hand on another
	conf := shaHex("max_connections = 500\n")
	if _, err := a.saveChange(&Change{Ref: "CHG-77", State: "approved", Start: now.Add(-time.Hour), End: now.Add(time.Hour), Hosts: "srv-app-01", Paths: "/etc/app/**"}, ""); err != nil {
		t.Fatal(err)
	}
	a.processEvents(hosts[4], []*Event{{Source: "audit", Path: "/etc/app/db.conf", Action: "modified", SHA256: conf, Process: "/usr/bin/ansible", TS: now}})
	a.processEvents(hosts[5], []*Event{{Source: "audit", Path: "/etc/app/db.conf", Action: "modified", SHA256: conf, Process: "/usr/bin/vi", TS: now.Add(time.Minute)}})
	ok, out := evOn(a, "h5", "/etc/app/db.conf"), evOn(a, "h6", "/etc/app/db.conf")
	if !ok.Authorized || !strings.Contains(j(out), "déploiement légitime sur 1 autre(s) hôte(s) (srv-app-01 : changement CHG-77)") {
		t.Fatalf("même déploiement hors périmètre non reconnu : %s", j(out))
	}

	// 3. a package update everywhere: a deployment, no reason added
	lib := shaHex("libc.so.6 2.39-0ubuntu8.4")
	for i := 0; i < 4; i++ {
		a.processEvents(hosts[i], []*Event{{Source: "audit", Path: "/usr/lib/x86_64-linux-gnu/libc.so.6", Action: "modified", SHA256: lib, Process: "/usr/bin/dpkg",
			Package: &PackageCheck{Manager: "dpkg", Package: "libc6", Status: "ok"}, TS: now.Add(time.Duration(i) * time.Minute)}})
	}
	for i := 0; i < 4; i++ {
		if e := evOn(a, hosts[i].ID, "/usr/lib/x86_64-linux-gnu/libc.so.6"); strings.Contains(j(e), "Propagation") || strings.Contains(j(e), "campagne") {
			t.Fatalf("mise à jour de paquet prise pour une propagation : %s", j(e))
		}
	}
	for _, c := range a.Store.Campaigns {
		if c.SHA256 == lib && (c.Status != "deployment" || c.Explained != 4) {
			t.Fatalf("déploiement : %+v", c)
		}
	}
	// old candidates are forgotten
	a.Store.mu.Lock()
	a.pruneCampaigns(now.Add(48 * time.Hour))
	n := len(a.campCand)
	a.Store.mu.Unlock()
	if n != 0 {
		t.Fatalf("candidats non purgés : %d", n)
	}
}
