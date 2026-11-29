package api

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/detect"
	"tracefall/internal/model"
	"tracefall/internal/store"
)

// copyForReading copies a SQLite database into a test temp dir so the test can
// open it without ever writing to the case's own file. The source is opened
// read-only; the copy is the only thing the store may modify (schema
// migrations are idempotent, but a test must not risk the original).
func copyForReading(t *testing.T, src string) string {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("opening %s read-only: %v", src, err)
	}
	defer in.Close()
	dst := filepath.Join(t.TempDir(), "tracefall.db")
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		t.Fatalf("copying the database: %v", err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return dst
}

// TestRealMemoryDatabase_UnreadableProcessListRaisesNoHiddenProcessLeads is the
// B3 check against the real case database.
//
// The image's pslist returned two rows with no name and no create time, so the
// volatility parser stored no pslist-sourced process at all, while the
// snapshot still says "pslist:ok". The rule used to read that as a
// successfully read active process list and reported 55 pool-scan-only
// processes as leads ("absent from a successfully read active process list").
//
// The test prints the number of stored leads before the re-run and the number
// the current rule produces, then asserts the latter is zero and that no
// finding claims the active list was read.
func TestRealMemoryDatabase_UnreadableProcessListRaisesNoHiddenProcessLeads(t *testing.T) {
	src := os.Getenv("TRACEFALL_REAL_MEMORY_DB")
	if src == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_DB to a copy-source of the case database to run the real rule check")
	}
	st, err := store.Open(copyForReading(t, src))
	if err != nil {
		t.Fatalf("opening the database copy: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	cases, err := st.ListCases()
	if err != nil || len(cases) == 0 {
		t.Fatalf("listing cases: %v (%d case(s))", err, len(cases))
	}
	caseID := cases[0].ID

	// The precondition: the snapshot says pslist ran, and no process event
	// came from the active list.
	snaps, err := st.EventSourceFor(caseID).Load(model.EventFilter{Types: []string{model.EventMemorySnapshot}})
	if err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 1 {
		t.Fatalf("memory snapshot events = %d, want 1", len(snaps))
	}
	if !strings.Contains(","+snaps[0].Extra["plugins"]+",", ",pslist:ok,") {
		t.Fatalf("the image's snapshot does not claim pslist:ok: %q", snaps[0].Extra["plugins"])
	}
	procs, err := st.EventSourceFor(caseID).Load(model.EventFilter{Types: []string{model.EventProcessCreate}})
	if err != nil {
		t.Fatal(err)
	}
	var fromList, fromScan int
	for _, p := range procs {
		src := p.Extra["memory_source"]
		if strings.Contains(src, "pslist") {
			fromList++
		}
		if strings.HasPrefix(src, "psscan") {
			fromScan++
		}
	}
	t.Logf("stored process events: %d from the active list, %d pool-scan-only", fromList, fromScan)
	if fromList != 0 {
		t.Fatalf("the case has %d pslist-sourced process event(s); this check needs the unreadable-list case", fromList)
	}

	before, err := st.ListFindings(caseID)
	if err != nil {
		t.Fatal(err)
	}
	storedLeads := 0
	for _, f := range before {
		if f.RuleID == "memory-process-signals" {
			storedLeads++
		}
	}

	findings, err := detect.RunFrom(caseID, st.EventSourceFor(caseID))
	if err != nil {
		t.Fatalf("running detection over the real events: %v", err)
	}
	after := 0
	for _, f := range findings {
		if f.RuleID != "memory-process-signals" {
			continue
		}
		after++
		if strings.Contains(f.Description, "successfully read active process list") {
			t.Errorf("a finding still claims the active process list was read: %q", f.Title)
		}
	}
	t.Logf("memory-process-signals leads: %d stored before, %d produced by the current rule", storedLeads, after)
	if after != 0 {
		t.Fatalf("the rule still raises %d pool-scan-only lead(s) from an unreadable active process list", after)
	}
}
