package api

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// requireNode returns the path to the node binary for JS UI assertion tests.
// When CI=true or TRACEFALL_REQUIRE_NODE=1, a missing node binary fails the
// test so UI assertions are never silently skipped in automated pipelines.
// On local machines without Node.js installed, the JS rendering check is
// skipped with a clear explanation.
func requireNode(t testing.TB) string {
	t.Helper()
	path, err := exec.LookPath("node")
	if err == nil {
		return path
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("CI")), "true") ||
		strings.TrimSpace(os.Getenv("TRACEFALL_REQUIRE_NODE")) == "1" {
		t.Fatalf("node is required when CI=true or TRACEFALL_REQUIRE_NODE=1: %v", err)
	}
	t.Skipf("node unavailable in PATH (%v); install Node.js or set TRACEFALL_REQUIRE_NODE=1 to run JS UI assertions", err)
	return ""
}
