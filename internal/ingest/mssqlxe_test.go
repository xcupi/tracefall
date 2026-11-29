package ingest

import (
	"testing"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/mssqlxe"
)

func TestMSSQLXERegistry(t *testing.T) {
	for _, name := range []string{"capture.xel", "capture.sqlaudit", "capture.xel.xml", "capture.xel.jsonl", "capture.sqlaudit.csv"} {
		p := MatchParser(name, nil, Registry())
		if p == nil {
			t.Fatalf("no parser for %s", name)
		}
		if p.ArtifactType() != model.ArtifactMSSQLExtendedEvents && p.ArtifactType() != model.ArtifactMSSQLAudit {
			t.Fatal(p.ArtifactType())
		}
	}
}
func TestMSSQLExternalSandboxDispatch(t *testing.T) { // A non-existent Go worker must not hide a configured-reader failure.
	// The external XELite adapter is an explicit selection; the default native
	// .xel reader is plain Go and is meant to run inside the parse worker.
	t.Setenv("TRACEFALL_MSSQL_XEL_ENGINE", "xelite")
	_, err := (Subprocess{Exe: "/nonexistent-worker"}).Run(mssqlxe.New(), "/", "/nonexistent.xel", parsers.ParseContext{})
	if err == nil {
		t.Fatal("accepted missing reader")
	}
	if _, ok := err.(*ProcessFailure); ok {
		t.Fatalf("binary routed into generic RLIMIT_AS worker: %v", err)
	}
}

// The default native .xel reader claims no sandbox of its own, so the
// configured parse worker (and its limits) runs it.
func TestMSSQLNativeXELUsesTheParseWorker(t *testing.T) {
	t.Setenv("TRACEFALL_MSSQL_XEL_ENGINE", "")
	_, err := (Subprocess{Exe: "/nonexistent-worker"}).Run(mssqlxe.New(), "/", "/nonexistent.xel", parsers.ParseContext{})
	if _, ok := err.(*ProcessFailure); !ok {
		t.Fatalf("native .xel bypassed the parse worker: %v", err)
	}
	if _, ok := mssqlxe.New().(parsers.StreamingParser); !ok {
		t.Fatal("native .xel parser is not streaming")
	}
}
