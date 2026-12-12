package agent_test

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/agent"
	"github.com/optimiumnexusllc/sentinel-agentic-fim/server/internal/saf"
)

// The built-in benchmarks evaluate on a real host without any test error:
// every kind is known to the agent and every pattern compiles.
func TestBuiltinBenchmarksEvaluate(t *testing.T) {
	for _, b := range saf.Benchmarks() {
		var checks []agent.SCMCheck
		for _, c := range b.Checks {
			raw, _ := json.Marshal(c.Test)
			var ac agent.SCMCheck
			json.Unmarshal(raw, &ac)
			ac.ID = c.ID
			checks = append(checks, ac)
		}
		res := agent.RunAssessment(context.Background(), &agent.Assessment{Benchmark: b.ID, Checks: checks})
		count := map[string]int{}
		for _, r := range res {
			count[r.Status]++
			if r.Status == "error" && !(os.Geteuid() != 0 && strings.Contains(r.Evidence, "permission denied")) {
				t.Errorf("%s / %s : %s", b.ID, r.ID, r.Evidence)
			}
			if b.Platform != runtime.GOOS && r.Status != "na" && r.Status != "pass" && r.Status != "fail" {
				t.Errorf("%s / %s : %s", b.ID, r.ID, r.Status)
			}
			if testing.Verbose() && b.Platform == runtime.GOOS {
				t.Logf("%-14s %-5s %s", r.ID, r.Status, r.Evidence)
			}
		}
		t.Logf("%s (%d contrôles, version %s) : %v", b.ID, len(b.Checks), b.Version, count)
	}
}
