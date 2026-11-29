package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/api"
	"tracefall/internal/store"
)

// writeErrorLog writes n lines of the shape the MSSQL streaming parser
// accepts. The content is irrelevant to this test; what matters is that the
// file is classified as the segmented artifact type (ArtifactMSSQLLog).
func writeErrorLog(t *testing.T, path string, n int) {
	t.Helper()
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "2025-01-02 03:%02d:%02d.00 Server Microsoft SQL Server record %d %s\n",
			(i/60)%60, i%60, i, strings.Repeat("p", 40))
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The segmented import path existed, was fully tested, and was never reached
// in production because nothing called SetSegmentedImport. The environment
// knob is the connection: unset leaves the built-in policy exactly as it was;
// set to a byte threshold, a source at or above it takes the segmented path.
func TestSegmentedImportEnv_AnEnabledThresholdAdmitsAnErrorLogInSegments(t *testing.T) {
	_, db, id := importErrorLogCase(t, map[string]string{"TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES": "1"})
	out, ok, err := db.SegmentedImportOutcome(id)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES=1 did not use the segmented path (source %s)", id)
	}
	if out.Segments < 2 {
		t.Errorf("segmented import recorded %d segment(s), want a multi-segment import", out.Segments)
	}
	if out.Outcome == "" {
		t.Error("the segmented import recorded no outcome")
	}
}

// Unset: the policy the Service was constructed with is untouched (512 MiB,
// MSSQL only), so a small ERRORLOG is imported in one transaction.
func TestSegmentedImportEnv_UnsetLeavesTheDefaultPolicyAlone(t *testing.T) {
	_, db, id := importErrorLogCase(t, nil)
	if out, ok, err := db.SegmentedImportOutcome(id); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatalf("an unset TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES still segmented the import: %+v", out)
	}
}

// An explicit 0 disables the segmented path even for a source that would
// otherwise qualify: the operator asked for the single-transaction import.
func TestSegmentedImportEnv_ZeroDisablesTheSegmentedPath(t *testing.T) {
	_, db, id := importErrorLogCase(t, map[string]string{"TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES": "0"})
	if out, ok, err := db.SegmentedImportOutcome(id); err != nil {
		t.Fatal(err)
	} else if ok {
		t.Fatalf("TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES=0 still segmented the import: %+v", out)
	}
}

// A non-numeric threshold is a configuration error, not a silent fallback:
// starting the server with a typo must not quietly keep the old policy.
func TestSegmentedImportEnv_RefusesANonNumericThreshold(t *testing.T) {
	svc, _ := serverServiceForTest(t, nil)
	err := applySegmentedImportEnv(svc, func(k string) string {
		if k == "TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES" {
			return "half a gigabyte"
		}
		return ""
	})
	if err == nil {
		t.Fatal("a non-numeric TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES was accepted")
	}
	if !strings.Contains(err.Error(), "TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES") {
		t.Errorf("the error does not name the variable: %v", err)
	}
}

// The policy reader is the unit behind the wiring: unset means "do not call
// SetSegmentedImport at all", which is what keeps existing deployments on the
// behaviour they already had.
func TestSegmentedImportPolicyFromEnv_UnsetMeansNoChange(t *testing.T) {
	if _, _, set, err := segmentedImportPolicyFromEnv(func(string) string { return "" }); err != nil || set {
		t.Fatalf("unset policy = (set %v, err %v), want no change", set, err)
	}
	minBytes, events, set, err := segmentedImportPolicyFromEnv(func(k string) string {
		if k == "TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES" {
			return "67108864"
		}
		return ""
	})
	if err != nil || !set || minBytes != 64<<20 || events <= 0 {
		t.Fatalf("configured policy = (%d, %d, set %v, %v)", minBytes, events, set, err)
	}
}

func TestSegmentedImportEnv_DisabledValueIsRepresentedExplicitly(t *testing.T) {
	minBytes, _, set, err := segmentedImportPolicyFromEnv(func(k string) string {
		if k == "TRACEFALL_SEGMENTED_IMPORT_MIN_BYTES" {
			return " 0 "
		}
		return ""
	})
	if err != nil || !set || minBytes != 0 {
		t.Fatalf("zero policy = (%d, set %v, %v), want an explicit 0", minBytes, set, err)
	}
}

// importErrorLogCase is the shared setup: a case, one ERRORLOG discovered
// from a local path, the environment applied the way main applies it, and the
// import run in the foreground.
func importErrorLogCase(t *testing.T, env map[string]string) (*api.Service, *store.Store, string) {
	t.Helper()
	svc, db := serverServiceForTest(t, env)
	if err := applySegmentedImportEnv(svc, func(k string) string { return env[k] }); err != nil {
		t.Fatalf("applying the segmented import environment: %v", err)
	}
	if err := svc.SetEvidencePathPolicy(nil, true); err != nil {
		t.Fatal(err)
	}
	c, err := svc.CreateCase("segmented env "+t.Name(), "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// More lines than DefaultSegmentEvents, so the import commits at least
	// two segments rather than one segment at EOF.
	writeErrorLog(t, filepath.Join(dir, "ERRORLOG"), api.DefaultSegmentEvents+1000)
	disc, err := svc.DiscoverEvidenceFromPath(c.ID, dir)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	ids, err := svc.EvidenceFileIDs(c.ID, disc.Collection.ID, api.EvidenceFilter{})
	if err != nil || len(ids) != 1 {
		t.Fatalf("evidence ids = %v (%v), want one ERRORLOG", ids, err)
	}
	if _, err := svc.ImportEvidence(c.ID, disc.Collection.ID, ids); err != nil {
		t.Fatalf("import: %v", err)
	}
	return svc, db, ids[0]
}
