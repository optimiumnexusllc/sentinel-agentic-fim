// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"fmt"
	"testing"
	"time"
)

// BenchmarkIngest measures the engine on a busy fleet (alerts, carves and
// events accumulated).
func BenchmarkIngest(b *testing.B) {
	a, err := New(Config{DataDir: b.TempDir(), PublicHost: "localhost", Listen: ":8443", AdminPass: "Test-Password-123!", MaxEvents: 250000})
	if err != nil {
		b.Fatal(err)
	}
	var hosts []*Host
	a.Store.mu.Lock()
	for i := 0; i < 2000; i++ {
		h := &Host{ID: fmt.Sprintf("h%d", i), Hostname: fmt.Sprintf("srv-%04d", i), Platform: "linux", Group: "production", NodeKeyHash: "x"}
		a.Store.Hosts[h.ID] = h
		hosts = append(hosts, h)
	}
	a.Store.mu.Unlock()
	paths := []string{"/etc/hosts", "/etc/ssh/sshd_config", "/etc/sudoers", "/opt/app/conf/application.yml", "/etc/crontab"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h := hosts[i%len(hosts)]
		a.processEvents(h, []*Event{{Source: "osquery", Path: paths[i%len(paths)], Action: "modified", SHA256: fmt.Sprintf("%064x", i), Process: "/usr/bin/vi", TS: time.Now().UTC()}})
	}
}
