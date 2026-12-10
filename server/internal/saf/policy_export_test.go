// Copyright (c) Optimium Nexus LLC. All rights reserved.

package saf

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPolicyExport writes the generated Tetragon policies (POLICY_OUT) for the
// offline CRD schema check run in CI (tools/validate_tracingpolicy.py).
func TestPolicyExport(t *testing.T) {
	a := newTestApp(t)
	out := os.Getenv("POLICY_OUT")
	for _, g := range []string{"", "production", "swift", "dmz"} {
		h := &Host{ID: "h_" + g, Hostname: "srv-" + g, Platform: "linux", Group: g, Criticality: 4, RealtimeSensor: true}
		a.Store.mu.Lock()
		pol := a.TetragonPolicy(h)
		a.Store.mu.Unlock()
		if len(pol) < 200 {
			t.Fatalf("policy too short for group %q", g)
		}
		if out != "" {
			os.WriteFile(filepath.Join(out, "policy-"+nz(g, "default")+".yaml"), []byte(pol), 0o644)
		}
	}
}
