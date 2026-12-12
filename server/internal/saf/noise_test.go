// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"bytes"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLearnedNoise(t *testing.T) {
	a := newTestApp(t)
	h := &Host{ID: "h1", Hostname: "srv-app-01", Platform: "linux", Group: "production", NodeKeyHash: "x"}
	a.Store.mu.Lock()
	a.Store.Hosts[h.ID] = h
	a.Store.mu.Unlock()
	base := time.Now().Add(-7 * 24 * time.Hour).Truncate(24 * time.Hour).Add(3 * time.Hour) // 03:00 every night
	var evs []*Event
	for d := 0; d < 7; d++ {
		for k := 0; k < 4; k++ {
			ts := base.Add(time.Duration(d)*24*time.Hour + time.Duration(k)*time.Minute)
			evs = append(evs, &Event{Source: "audit", Path: fmt.Sprintf("/etc/app/cache/sess-%d%d.dat", d, k), Action: "modified", SHA256: shaHex(fmt.Sprint(d, k)),
				Process: "/usr/sbin/logrotate", TS: ts})
			evs = append(evs, &Event{Source: "audit", Path: fmt.Sprintf("/etc/app/run/job-%d%d.conf", d, k), Action: "modified", SHA256: shaHex(fmt.Sprint("p", d, k)),
				Process: "/usr/bin/python3", TS: ts.Add(time.Second)})
		}
	}
	a.processEvents(h, evs)
	if n := a.learnHabits(); n != 1 {
		t.Fatalf("propositions : %d", n)
	}
	var hab *Habit
	for _, x := range a.Store.Habits {
		hab = x
	}
	if hab.PathNorm != "/etc/app/cache/sess-*.dat" || hab.Process != "logrotate" || hab.Count != 28 || hab.Days != 7 || !hab.Regular || hab.Status != "proposed" {
		t.Fatalf("habitude : %+v", hab)
	}
	// proposed only: no effect yet
	now := time.Now()
	a.processEvents(h, []*Event{{Source: "audit", Path: "/etc/app/cache/sess-99.dat", Action: "modified", SHA256: shaHex("x1"), Process: "/usr/sbin/logrotate", TS: now}})
	before := evOn(a, "h1", "/etc/app/cache/sess-99.dat")
	if strings.Contains(strings.Join(before.Reasons, "|"), "Habitude") {
		t.Fatal("habitude appliquée avant approbation")
	}
	r := httptest.NewRequest("POST", "/api/habits/"+hab.ID+"/decision", bytes.NewBufferString(`{"decision":"approve"}`))
	r.SetPathValue("id", hab.ID)
	w := httptest.NewRecorder()
	a.apiHabitDecide(w, r)
	if w.Code != 200 || hab.Status != "approved" {
		t.Fatalf("approbation : %d %s", w.Code, w.Body.String())
	}
	a.processEvents(h, []*Event{
		{Source: "audit", Path: "/etc/app/cache/sess-100.dat", Action: "modified", SHA256: shaHex("x2"), Process: "/usr/sbin/logrotate", TS: now.Add(time.Second)},
		{Source: "audit", Path: "/etc/app/cache/sess-101.dat", Action: "modified", SHA256: shaHex("x3"), Process: "/usr/bin/curl", TS: now.Add(2 * time.Second)},
	})
	after := evOn(a, "h1", "/etc/app/cache/sess-100.dat")
	other := evOn(a, "h1", "/etc/app/cache/sess-101.dat")
	if !strings.Contains(strings.Join(after.Reasons, "|"), "Habitude apprise et approuvée") || after.Risk != before.Risk-20 {
		t.Fatalf("habitude approuvée sans effet : %d → %d %v", before.Risk, after.Risk, after.Reasons)
	}
	if strings.Contains(strings.Join(other.Reasons, "|"), "Habitude") {
		t.Fatal("habitude appliquée à un autre programme")
	}
	// an incident confirmed on one of its events withdraws the habit
	a.Store.mu.Lock()
	al := &Alert{ID: "al_x", Status: "resolved", HostID: "h1"}
	a.Store.Alerts[al.ID] = al
	after.AlertID = al.ID
	a.Store.mu.Unlock()
	a.learnHabits()
	if hab := a.Store.Habits[hab.ID]; hab.Status != "proposed" || hab.Confirmed != 1 || !strings.Contains(hab.DecidedBy, "incident") {
		t.Fatalf("habitude non retirée après incident : %+v", hab)
	}
	if normNoisePath(`C:\Logs\app-20261212-0f3a9b2c11.log`) != `C:\Logs\app-*-*.log` {
		t.Fatal(normNoisePath(`C:\Logs\app-20261212-0f3a9b2c11.log`))
	}
}
