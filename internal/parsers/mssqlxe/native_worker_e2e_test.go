package mssqlxe_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/ingest"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/mssqlxe"
)

// TestNativeXELThroughRealParseWorker runs the native .xel parser inside the
// real tracefall parse worker (RLIMIT_AS, streaming frames, output cap) as the
// import service does. Gated: TRACEFALL_XEL_E2E_WORKER is a built tracefall
// binary, TRACEFALL_XEL_E2E_FILE an .xel file (never committed), and
// TRACEFALL_XEL_E2E_EVENTS the expected event count.
func TestNativeXELThroughRealParseWorker(t *testing.T) {
	worker, file := os.Getenv("TRACEFALL_XEL_E2E_WORKER"), os.Getenv("TRACEFALL_XEL_E2E_FILE")
	if worker == "" || file == "" {
		t.Skip("TRACEFALL_XEL_E2E_WORKER / TRACEFALL_XEL_E2E_FILE not set")
	}
	t.Setenv("TRACEFALL_MSSQL_XEL_ENGINE", "")
	p := mssqlxe.New()
	var events, batches int
	var frameBytes int64
	start := time.Now()
	cov, err := (ingest.Subprocess{Exe: worker}).RunStream(context.Background(), p, filepath.Dir(file), file, parsers.ParseContext{EvidencePath: filepath.Base(file)}, func(b parsers.ParseResult) error {
		batches++
		events += len(b.Events)
		raw, _ := json.Marshal(b)
		frameBytes += int64(len(raw))
		for _, e := range b.Events {
			if e.Extra["sql_evidence_form"] != "native_xel_go" {
				t.Fatalf("evidence form %q", e.Extra["sql_evidence_form"])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("worker stream after %d events: %v", events, err)
	}
	t.Logf("E2E worker events=%d batches=%d frame_json_bytes=%d elapsed=%s cov.records=%d notes=%v", events, batches, frameBytes, time.Since(start).Round(time.Millisecond), cov.RecordsRead, cov.Notes)
	if want := os.Getenv("TRACEFALL_XEL_E2E_EVENTS"); want != "" && want != itoa(events) {
		t.Fatalf("events %d, want %s", events, want)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }
