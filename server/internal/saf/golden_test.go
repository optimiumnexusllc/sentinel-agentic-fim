// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"testing"
	"time"
)

func TestAutoBaselineAndGolden(t *testing.T) {
	autoBaselineDelay = 0
	a := newTestApp(t)
	mk := func(id, name string) *Host {
		h := &Host{ID: id, Hostname: name, Platform: "linux", Group: "swift", Criticality: 4, NodeKeyHash: "nk_" + id}
		a.Store.mu.Lock()
		a.Store.Hosts[id] = h
		a.Store.mu.Unlock()
		return h
	}
	h1, h2, h3 := mk("h1", "swift-01"), mk("h2", "swift-02"), mk("h3", "swift-03")
	_ = h3
	// auto baseline at enrolment: one collecting baseline per applicable profile
	a.autoBaseline(h1.ID)
	a.Store.mu.RLock()
	var auto []*Baseline
	for _, b := range a.Store.Baselines {
		if b.HostID == h1.ID {
			auto = append(auto, b)
		}
	}
	np := len(a.profilesFor(h1))
	a.Store.mu.RUnlock()
	if len(auto) == 0 || len(auto) != np || !auto[0].Auto || auto[0].Status != "collecting" {
		t.Fatalf("auto baselines: %d for %d profiles", len(auto), np)
	}
	a.autoBaseline(h1.ID) // idempotent
	a.Store.mu.RLock()
	n := 0
	for _, b := range a.Store.Baselines {
		if b.HostID == h1.ID {
			n++
		}
	}
	a.Store.mu.RUnlock()
	if n != len(auto) {
		t.Fatalf("auto baseline must not duplicate: %d", n)
	}

	pid := auto[0].ProfileID
	signed := func(h *Host, items []BaselineItem) *Baseline {
		b := &Baseline{ID: newID("bsl"), Name: "ref " + h.Hostname, HostID: h.ID, Hostname: h.Hostname, ProfileID: pid, CreatedAt: time.Now().UTC(), Items: items, Version: 1}
		a.Store.mu.Lock()
		a.signBaseline(b)
		a.Store.Baselines[b.ID] = b
		a.Store.mu.Unlock()
		return b
	}
	base := []BaselineItem{{Path: "/etc/ssh/sshd_config", SHA256: "aa", Mode: "0600", UID: "0", GID: "0"}, {Path: "/etc/sudoers", SHA256: "bb", Mode: "0440", UID: "0", GID: "0"},
		{Path: "/etc/hostname", SHA256: "h1"}, {Path: "/usr/bin/sudo", SHA256: "cc", Mode: "4755", UID: "0", GID: "0"}}
	a.Store.mu.Lock()
	for _, b := range a.Store.Baselines { // the collecting auto baseline is replaced by the signed fixtures
		delete(a.Store.Baselines, b.ID)
	}
	a.Store.mu.Unlock()
	g := signed(h1, base)
	same := append([]BaselineItem(nil), base...)
	same[2] = BaselineItem{Path: "/etc/hostname", SHA256: "h2"} // host-specific: excluded
	signed(h2, same)
	drift := []BaselineItem{{Path: "/etc/ssh/sshd_config", SHA256: "XX", Mode: "0600", UID: "0", GID: "0"}, {Path: "/etc/sudoers", SHA256: "bb", Mode: "0640", UID: "0", GID: "0"},
		{Path: "/etc/hostname", SHA256: "h3"}, {Path: "/usr/bin/evil", SHA256: "dd"}}
	signed(h3, drift)
	if _, err := a.setGolden(g.ID, true, nil, "rssi"); err != nil {
		t.Fatal(err)
	}
	a.Store.mu.RLock()
	res := a.compareGolden(g)
	a.Store.mu.RUnlock()
	if len(res) != 2 {
		t.Fatalf("hosts compared: %d", len(res))
	}
	worst, best := res[0], res[1]
	if best.Hostname != "swift-02" || best.Score != 100 || len(best.Diffs) != 0 {
		t.Fatalf("identical host: %+v", best)
	}
	if worst.Hostname != "swift-03" || worst.Different != 1 || worst.Metadata != 1 || worst.Missing != 1 || worst.Extra != 1 || worst.Score != 0 {
		t.Fatalf("drifted host: %+v", worst)
	}
	// the golden flag follows promoted versions
	a.Store.mu.Lock()
	nb, err := a.promote(g, []Promotion{{Path: "/etc/sudoers", Item: &BaselineItem{Path: "/etc/sudoers", SHA256: "b2", Mode: "0440", UID: "0", GID: "0"}, Justification: "test", By: "rssi", At: time.Now()}}, "rssi")
	a.Store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !nb.Golden || g.Golden {
		t.Fatal("golden must move to the promoted version")
	}
}
