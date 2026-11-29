package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/report"
)

// These tests close the surfaces the first pass could only document:
// case summary, collection parser coverage, catalog coverage, the caps
// that could hide a partial source, and the stored report bundle served
// by /report/latest. Every new field is optional; a case without a tail
// must keep its old bytes.

func fullOnlySurfaceCase(t *testing.T) (*Service, model.Case) {
	t.Helper()
	svc := newTestService(t)
	now := time.Now().UTC().Truncate(time.Second)
	c := model.Case{ID: "case-full-surface", Name: "full surface", Status: model.CaseStatusAnalyzed, CreatedAt: now, UpdatedAt: now}
	if err := svc.store.CreateCase(c); err != nil {
		t.Fatal(err)
	}
	col := model.Collection{ID: "col-full-surface", CaseID: c.ID, SourceType: model.SourceTypeLocalPath, CreatedAt: now}
	_, full := partialReportSources()
	full.ID = "sf-full-surface"
	full.CaseID, full.CollectionID = c.ID, col.ID
	full.ImportedAt = &now
	full.SHA256 = strings.Repeat("c", 64)
	if err := svc.store.CreateCollectionWithSourceFiles(col, []model.SourceFile{full}); err != nil {
		t.Fatal(err)
	}
	return svc, c
}

func decodeMap(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestCaseSummaryStatesPartialSources(t *testing.T) {
	svc, c := partialReportFixture(t)
	sum, err := svc.CaseSummary(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeMap(t, sum)
	if doc["partial_source_files"] != float64(1) {
		t.Errorf("partial_source_files = %#v, want 1", doc["partial_source_files"])
	}
	if doc["imported_source_files"] != float64(2) {
		t.Errorf("imported_source_files = %#v, want the unchanged 2", doc["imported_source_files"])
	}
}

func TestCaseSummaryWithoutPartialKeepsOldShape(t *testing.T) {
	svc, c := fullOnlySurfaceCase(t)
	sum, err := svc.CaseSummary(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	type legacySummary struct {
		Collections                 int            `json:"collections"`
		SourceFiles                 int            `json:"source_files"`
		ImportedSourceFiles         int            `json:"imported_source_files"`
		Events                      int            `json:"events"`
		Findings                    int            `json:"findings"`
		Correlations                int            `json:"correlations"`
		SeverityCounts              map[string]int `json:"severity_counts"`
		TechniqueCount              int            `json:"technique_count"`
		Investigations              int            `json:"investigations"`
		InvestigationSeverityCounts map[string]int `json:"investigation_severity_counts"`
		AnalysisInvalidated         bool           `json:"analysis_invalidated"`
	}
	want := legacySummary{
		Collections: sum.Collections, SourceFiles: sum.SourceFiles, ImportedSourceFiles: sum.ImportedSourceFiles,
		Events: sum.Events, Findings: sum.Findings, Correlations: sum.Correlations,
		SeverityCounts: sum.SeverityCounts, TechniqueCount: sum.TechniqueCount,
		Investigations: sum.Investigations, InvestigationSeverityCounts: sum.InvestigationSeverityCounts,
		AnalysisInvalidated: sum.AnalysisInvalidated,
	}
	gotJSON, _ := json.Marshal(sum)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("a full-only summary changed shape:\ngot  %s\nwant %s", gotJSON, wantJSON)
	}
}

func TestCollectionDetailParserCoverageStatesPartialSources(t *testing.T) {
	svc, c := partialReportFixture(t)
	detail, err := svc.CollectionDetail(c.ID, "col-partial-report")
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeMap(t, detail)
	cov := doc["coverage"].(map[string]any)
	if cov["partial_sources"] != float64(1) {
		t.Errorf("collection coverage partial_sources = %#v, want 1", cov["partial_sources"])
	}
	pc, ok := doc["parser_coverage"].([]any)
	if !ok || len(pc) != 1 {
		t.Fatalf("parser_coverage = %#v", doc["parser_coverage"])
	}
	entry := pc[0].(map[string]any)
	if entry["partial_file_count"] != float64(1) {
		t.Errorf("partial_file_count = %#v, want 1", entry["partial_file_count"])
	}
	ps, ok := entry["partial_sources"].([]any)
	if !ok || len(ps) != 1 {
		t.Fatalf("parser coverage partial_sources = %#v", entry["partial_sources"])
	}
	if !strings.Contains(fmt.Sprint(ps[0].(map[string]any)["statement"]), partialReportStatement) {
		t.Errorf("parser coverage lost the tail statement: %#v", ps[0])
	}
}

func TestCollectionDetailWithoutPartialKeepsOldShape(t *testing.T) {
	svc, c := fullOnlySurfaceCase(t)
	detail, err := svc.CollectionDetail(c.ID, "col-full-surface")
	if err != nil {
		t.Fatal(err)
	}
	if len(detail.ParserCoverage) != 1 {
		t.Fatalf("parser_coverage = %+v", detail.ParserCoverage)
	}
	type legacyParserCoverage struct {
		Parser       string `json:"parser"`
		ArtifactType string `json:"artifact_type"`
		FileCount    int    `json:"file_count"`
		EventCount   int    `json:"event_count"`
	}
	pc := detail.ParserCoverage[0]
	wantPC := legacyParserCoverage{Parser: pc.Parser, ArtifactType: pc.ArtifactType, FileCount: pc.FileCount, EventCount: pc.EventCount}
	gotPC, _ := json.Marshal(pc)
	wantPCJSON, _ := json.Marshal(wantPC)
	if string(gotPC) != string(wantPCJSON) {
		t.Fatalf("full-only parser coverage changed shape:\ngot  %s\nwant %s", gotPC, wantPCJSON)
	}
	raw, err := json.Marshal(detail.Coverage)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("partial")) {
		t.Fatalf("a full-only collection coverage grew a partial field: %s", raw)
	}
}

func TestCoverageCountsPartialSources(t *testing.T) {
	partial, full := partialReportSources()
	cov := computeCoverage(triageAll([]model.SourceFile{partial, full}))
	doc := decodeMap(t, cov)
	if doc["partial_sources"] != float64(1) {
		t.Errorf("coverage partial_sources = %#v, want 1", doc["partial_sources"])
	}
	if doc["imported"] != float64(2) {
		t.Errorf("coverage imported = %#v, want the unchanged 2", doc["imported"])
	}
}

func TestCoverageWithoutPartialKeepsOldShape(t *testing.T) {
	_, full := partialReportSources()
	cov := computeCoverage(triageAll([]model.SourceFile{full}))
	type legacyCoverage struct {
		Discovered  int              `json:"discovered"`
		Supported   int              `json:"supported"`
		Unsupported int              `json:"unsupported"`
		Duplicates  int              `json:"duplicates"`
		Imported    int              `json:"imported"`
		NotImported int              `json:"not_imported"`
		ParseFailed int              `json:"parse_failed"`
		Recommended int              `json:"recommended"`
		Companions  int              `json:"companions,omitempty"`
		ByType      []CoverageBucket `json:"by_type"`
	}
	want := legacyCoverage{
		Discovered: cov.Discovered, Supported: cov.Supported, Unsupported: cov.Unsupported,
		Duplicates: cov.Duplicates, Imported: cov.Imported, NotImported: cov.NotImported,
		ParseFailed: cov.ParseFailed, Recommended: cov.Recommended, Companions: cov.Companions, ByType: cov.ByType,
	}
	gotJSON, _ := json.Marshal(cov)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("a full-only coverage changed shape:\ngot  %s\nwant %s", gotJSON, wantJSON)
	}
}

// TestReportCapKeepsPartialStatement covers both caps: the per-source
// diagnostic cap (100) and the case-specific caveat cap (20). A partial
// source that sorts last by path must still be stated, and the case-level
// count of partial sources must be outside the per-file cap.
func TestReportCapKeepsPartialStatement(t *testing.T) {
	t.Run("one partial behind 130 ordinary diagnostics", func(t *testing.T) {
		partial, _ := partialReportSources()
		partial.Path = "zzz-partial.trc"
		files := []model.SourceFile{partial}
		for i := 0; i < 130; i++ {
			files = append(files, model.SourceFile{
				Path:          fmt.Sprintf("aaa-%03d.log", i),
				ParseCoverage: &model.ParseCoverage{RecordsRead: 1, RecordsFailed: 1},
			})
		}
		cov := reportCoverage(files)
		if len(cov.ParserDiagnostics) > 100 {
			t.Fatalf("diagnostics = %d, cap did not apply", len(cov.ParserDiagnostics))
		}
		found := false
		for _, kv := range cov.ParserDiagnostics {
			if strings.Contains(kv.Value, "PARTIAL SOURCE") && strings.Contains(kv.Value, partialReportStatement) {
				found = true
			}
		}
		if !found {
			t.Fatalf("partial source was cut by the diagnostic cap: %+v", cov.ParserDiagnostics[:3])
		}
		lim := strings.Join(reportLimitations(report.Data{}, reportInputs{sourceFiles: files}), "\n")
		if !strings.Contains(lim, partialReportStatement) {
			t.Fatalf("partial sentence was cut by the caveat cap:\n%s", lim)
		}
		if !strings.Contains(lim, "1 source file(s) are partial") {
			t.Fatalf("case-level partial count missing:\n%s", lim)
		}
	})

	t.Run("25 partial sources and 30 ordinary caveats", func(t *testing.T) {
		var files []model.SourceFile
		for i := 0; i < 25; i++ {
			partial, _ := partialReportSources()
			partial.ID = fmt.Sprintf("sf-partial-%02d", i)
			partial.Path = fmt.Sprintf("zzz-partial-%02d.trc", i)
			partial.ParseCoverage = &model.ParseCoverage{
				RecordsRead: 7, Mapped: 7, RecordsFailed: 1,
				TruncatedTail: &model.TruncatedTail{Records: 7, StartOffset: int64(4096 + i), BytesUnread: 67},
			}
			files = append(files, partial)
		}
		for i := 0; i < 30; i++ {
			files = append(files, model.SourceFile{
				Path:          fmt.Sprintf("aaa-%02d.log", i),
				ParseCoverage: &model.ParseCoverage{RecordsRead: 1, RecordsFailed: 1},
			})
		}
		cov := reportCoverage(files)
		partialRows := 0
		for _, kv := range cov.ParserDiagnostics {
			if strings.HasPrefix(kv.Value, "PARTIAL SOURCE") {
				partialRows++
			}
		}
		if partialRows != 25 {
			t.Fatalf("partial diagnostics = %d, want all 25 before the cap", partialRows)
		}
		lim := strings.Join(reportLimitations(report.Data{}, reportInputs{sourceFiles: files}), "\n")
		if !strings.Contains(lim, "25 source file(s) are partial") {
			t.Fatalf("case-level partial count outside the cap missing:\n%s", lim)
		}
	})
}

// TestPartialStoredReportBundleStatesTail proves /report/latest serves a
// bundle built from current data with the statement in report.html and
// the source columns in timeline.csv. Historical bundles are not rewritten.
func TestPartialStoredReportBundleStatesTail(t *testing.T) {
	svc, c := partialReportFixture(t)
	st, err := svc.GenerateCaseReport(c.ID, "test-job")
	if err != nil {
		t.Fatal(err)
	}
	if st.ReportHTMLSHA256 == "" {
		t.Fatal("stored report has no report.html hash")
	}
	rec := rawGet(t, routerFor(svc), "/api/cases/"+c.ID+"/report/latest")
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("report/latest = %d %q: %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	files := unzip(t, rec.Body.Bytes())
	html := string(files["report.html"])
	for _, want := range []string{"PARTIAL SOURCE", partialReportStatement, "partial, not complete"} {
		if !strings.Contains(html, want) {
			t.Errorf("stored report.html does not state %q", want)
		}
	}
	timeline := string(files["timeline.csv"])
	if !strings.Contains(timeline, "source_coverage_status") {
		t.Errorf("stored timeline.csv lacks the source coverage column: %s", timeline)
	}
	if !strings.Contains(timeline, "partial") || !strings.Contains(timeline, "bytes_unread=67") {
		t.Errorf("stored timeline.csv does not mark the partial source: %s", timeline)
	}
}
