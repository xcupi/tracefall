package api

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"tracefall/internal/memscan"
	"tracefall/internal/model"
)

// realMemoryWindow is the part of the evidence this test is allowed to read.
// The image is 4,400,193,994,752 bytes (4.4 TB) and almost all of it is zero;
// this is a bounded analysis, not a hash of the whole file. The window is
// supplied as a ReaderAt over the first N bytes by boundMemoryImageView -- the
// file is never copied and nothing is written.
const realMemoryWindow = int64(2) << 30

// TestRealMemoryNativeView runs the whole native path (discovery, import,
// detection) over a bounded view of the real case image. It is skipped unless
// TRACEFALL_REAL_MEMORY_RAW names it, so no ordinary test run touches
// evidence.
//
// What it reports, rather than asserts: the number of events of each type and
// the number of findings per rule. A memory image is not a fixture; pinning
// counts would assert the evidence never changes. What it DOES assert: every
// event's physical offset lies inside the analysed view, the scanner's byte
// accounting covers the view exactly, and the image was recorded as analysed
// without Volatility.
func TestRealMemoryNativeView(t *testing.T) {
	path := os.Getenv("TRACEFALL_REAL_MEMORY_RAW")
	if path == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_RAW to the raw memory image to run the real-view analysis")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	window := realMemoryWindow
	if info.Size() < window {
		window = info.Size()
	}
	boundMemoryImageView(t, window)
	waitForMemoryScanGrace(t, -1) // wait for the pass; a truncated multi-TB read is minutes, not seconds

	svc := newTestService(t)
	svc.SetNativeScanner(memscan.New(memscan.Options{}))
	t.Cleanup(func() { svc.SetNativeScanner(nil) })

	c, err := svc.CreateCase("real memory "+time.Now().UTC().Format(time.RFC3339), "")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	res, err := svc.DiscoverEvidenceFromPath(c.ID, path)
	if err != nil {
		t.Fatalf("discovery over the first %d bytes: %v", window, err)
	}
	col := res.Collection

	rep, ok := svc.loadMemoryReport(c.ID, col.ID)
	if !ok || rep.Coverage == nil {
		t.Fatalf("no coverage after discovery: %+v", rep.Coverage)
	}
	if rep.Coverage.SizeBytes != window {
		t.Fatalf("coverage size = %d, want the offered view %d (the whole file must not be read)", rep.Coverage.SizeBytes, window)
	}
	if rep.AnalysisMode != memoryModeNativeOnly {
		t.Errorf("analysis_mode = %q, want native_only (no Volatility runner is configured)", rep.AnalysisMode)
	}
	t.Logf("image %d B; analysed view 0..%d (%s); data %d B in %d extent(s); zero %.1f%%; last data end %d; scan %s",
		info.Size(), window, humanData(window), rep.Coverage.DataBytes, rep.Coverage.ExtentCount,
		rep.Coverage.ZeroRatio*100, rep.Coverage.LastDataEnd, time.Since(start).Round(time.Second))

	ids, err := svc.EvidenceFileIDs(c.ID, col.ID, EvidenceFilter{})
	if err != nil || len(ids) != 1 {
		t.Fatalf("catalog holds %d files (%v)", len(ids), err)
	}
	ires, err := svc.ImportEvidence(c.ID, col.ID, ids)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	rep, _ = svc.loadMemoryReport(c.ID, col.ID)
	if rep.Native == nil {
		t.Fatal("no native report after import")
	}
	nr := rep.Native
	if nr.Scanned+nr.Skipped != window {
		t.Errorf("scanner accounting: scanned %d + skipped %d != view %d", nr.Scanned, nr.Skipped, window)
	}
	if nr.ReadErrors == 0 && nr.Scanned != rep.Coverage.DataBytes {
		t.Errorf("no read errors, but scanned %d != measured data %d", nr.Scanned, rep.Coverage.DataBytes)
	}
	t.Logf("native scan: %s, %d B read in %s, %d skipped, %d read error(s)",
		nr.Scanner, nr.Scanned, time.Since(start).Round(time.Second), nr.Skipped, nr.ReadErrors)
	for _, note := range nr.Notes {
		t.Logf("scanner note: %s", note)
	}

	events, err := svc.store.ListEvents(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	perType := map[string]int{}
	outside := 0
	for _, e := range events {
		perType[e.EventType]++
		if raw := e.Extra["physical_offset"]; raw != "" {
			off, perr := strconv.ParseInt(raw, 10, 64)
			if perr != nil || off < 0 || off >= window {
				outside++
				t.Errorf("%s physical_offset %q is outside the analysed view 0..%d", e.EventType, raw, window)
			}
		}
	}
	types := make([]string, 0, len(perType))
	for typ := range perType {
		types = append(types, typ)
	}
	sort.Strings(types)
	var table strings.Builder
	for _, typ := range types {
		fmt.Fprintf(&table, "  %-26s %d\n", typ, perType[typ])
	}
	fmt.Fprintf(&table, "  %-26s %d (view %d B)\n", "TOTAL", len(events), window)
	t.Logf("stored events by type:\n%s", table.String())
	if outside > 0 {
		t.Fatalf("%d event(s) name an offset outside the analysed view", outside)
	}
	if len(events) == 0 {
		t.Fatal("the native scan stored no events; the run would prove nothing")
	}
	if ires.NativeEventCount != len(events) {
		t.Errorf("ImportResult.NativeEventCount = %d, want %d", ires.NativeEventCount, len(events))
	}

	if _, err := svc.AnalyzeCase(c.ID); err != nil {
		t.Fatalf("analyze: %v", err)
	}
	findings, err := svc.store.ListFindings(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	perRule := map[string]int{}
	for _, f := range findings {
		perRule[f.RuleID]++
	}
	var rules []string
	for rule := range perRule {
		rules = append(rules, rule)
	}
	sort.Strings(rules)
	var findingsTable strings.Builder
	for _, rule := range rules {
		fmt.Fprintf(&findingsTable, "  %-32s %d\n", rule, perRule[rule])
	}
	if len(rules) == 0 {
		findingsTable.WriteString("  (no findings)\n")
	}
	t.Logf("findings by rule:\n%s", findingsTable.String())

	// The claim scopes must say "present in memory", never "executed".
	for _, e := range events {
		if e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		if scope := e.Extra["claim_scope"]; scope != "" && scope != "present_in_memory_at_acquisition" {
			t.Errorf("%s claim_scope = %q", e.EventType, scope)
		}
	}
}
