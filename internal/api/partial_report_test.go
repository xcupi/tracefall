package api

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/report"
)

// A source whose final record was cut short is still imported: every
// complete record is evidence. What must never happen is the file being
// presented as complete, or the unread tail being read as "no activity".
// These tests use a synthetic coverage claim; they do not depend on a real
// case database or on a real trace file.

const partialReportStatement = "partial: 7 records imported; the final record was cut short at byte offset 4096, so 67 bytes of the file were not read"

func partialReportSources() (model.SourceFile, model.SourceFile) {
	partial := model.SourceFile{
		ID:               "sf-partial",
		CaseID:           "case-partial-report",
		CollectionID:     "col-partial-report",
		OriginalFilename: "log_857.trc",
		Path:             "MSSQL/Log/log_857.trc",
		ArtifactType:     model.ArtifactSQLTrace,
		Parser:           "sqltrace@1",
		Supported:        true,
		ImportStatus:     model.SourceFileImported,
		EventCount:       7,
		SHA256:           strings.Repeat("a", 64),
		ParseCoverage: &model.ParseCoverage{
			RecordsRead:   7,
			Mapped:        7,
			Undated:       7,
			RecordsFailed: 1,
			TruncatedTail: &model.TruncatedTail{Records: 7, StartOffset: 4096, BytesUnread: 67},
		},
	}
	full := model.SourceFile{
		ID:               "sf-full",
		CaseID:           "case-partial-report",
		CollectionID:     "col-partial-report",
		OriginalFilename: "log_856.trc",
		Path:             "MSSQL/Log/log_856.trc",
		ArtifactType:     model.ArtifactSQLTrace,
		Parser:           "sqltrace@1",
		Supported:        true,
		ImportStatus:     model.SourceFileImported,
		EventCount:       5,
		SHA256:           strings.Repeat("b", 64),
		ParseCoverage:    &model.ParseCoverage{RecordsRead: 5, Mapped: 5, Undated: 5},
	}
	return partial, full
}

// partialReportFixture stores one partial and one complete source, with one
// event from each, so the export and provenance endpoints have real rows.
func partialReportFixture(t *testing.T) (*Service, model.Case) {
	t.Helper()
	svc := newTestService(t)
	now := time.Now().UTC().Truncate(time.Second)
	c := model.Case{ID: "case-partial-report", Name: "partial report", Status: model.CaseStatusAnalyzed, CreatedAt: now, UpdatedAt: now}
	if err := svc.store.CreateCase(c); err != nil {
		t.Fatal(err)
	}
	col := model.Collection{ID: "col-partial-report", CaseID: c.ID, SourceType: model.SourceTypeLocalPath, OriginalFilename: "evidence", CreatedAt: now}
	partial, full := partialReportSources()
	partial.ImportedAt = &now
	full.ImportedAt = &now
	if err := svc.store.CreateCollectionWithSourceFiles(col, []model.SourceFile{partial, full}); err != nil {
		t.Fatal(err)
	}
	events := []model.Event{
		{ID: "ev-partial-1", CaseID: c.ID, CollectionID: col.ID, SourceFileID: partial.ID, Timestamp: now.Add(-time.Minute), EventType: "process_create", ArtifactType: model.ArtifactSQLTrace, DedupHash: "d-partial"},
		{ID: "ev-full-1", CaseID: c.ID, CollectionID: col.ID, SourceFileID: full.ID, Timestamp: now, EventType: "process_create", ArtifactType: model.ArtifactSQLTrace, DedupHash: "d-full"},
	}
	if err := svc.store.SaveEvents(events); err != nil {
		t.Fatal(err)
	}
	f := model.Finding{
		ID: "f-partial", CaseID: c.ID, RuleID: "synthetic-partial", Title: "Synthetic finding",
		Severity: model.SeverityHigh, Confidence: model.ConfidenceHigh,
		SupportingEvents: []string{"ev-partial-1"}, FirstSeen: now.Add(-time.Minute), LastSeen: now, CreatedAt: now,
	}
	if err := svc.store.SaveFindings([]model.Finding{f}); err != nil {
		t.Fatal(err)
	}
	return svc, c
}

// TestPartialReportDiagnosticsStateTailWithoutNote is the core regression:
// the sentence must be derived from truncated_tail, not from a parser note
// that a different parser may not have written.
func TestPartialReportDiagnosticsStateTailWithoutNote(t *testing.T) {
	partial, _ := partialReportSources()
	files := []model.SourceFile{partial}
	cov := reportCoverage(files)
	if len(cov.ParserDiagnostics) != 1 {
		t.Fatalf("diagnostics = %+v", cov.ParserDiagnostics)
	}
	text := cov.ParserDiagnostics[0].Value
	for _, want := range []string{"PARTIAL SOURCE", partialReportStatement, "not evidence of no activity", "partial, not complete"} {
		if !strings.Contains(text, want) {
			t.Errorf("diagnostic does not state %q: %s", want, text)
		}
	}
	if strings.Contains(text, "complete source") {
		t.Errorf("partial source is described as complete: %s", text)
	}

	lim := strings.Join(reportLimitations(report.Data{}, reportInputs{sourceFiles: files}), "\n")
	for _, want := range []string{partialReportStatement, "not evidence of no activity", "partial, not complete"} {
		if !strings.Contains(lim, want) {
			t.Errorf("limitations do not state %q:\n%s", want, lim)
		}
	}

	// Older sqltrace imports also stored the same sentence in Notes. The
	// report must not print it twice, and it must not lose the ordinary note.
	withNote := partial
	covWithNote := *partial.ParseCoverage
	covWithNote.Notes = []string{"record 1: column 66 is not in the published column table", covWithNote.TailSummary()}
	withNote.ParseCoverage = &covWithNote
	text = reportCoverage([]model.SourceFile{withNote}).ParserDiagnostics[0].Value
	if n := strings.Count(text, "the final record was cut short"); n != 1 {
		t.Errorf("tail sentence printed %d times in diagnostic: %s", n, text)
	}
	if !strings.Contains(text, "column 66") {
		t.Errorf("ordinary note was lost: %s", text)
	}
	lim = strings.Join(reportLimitations(report.Data{}, reportInputs{sourceFiles: []model.SourceFile{withNote}}), "\n")
	if n := strings.Count(lim, "the final record was cut short"); n != 1 {
		t.Errorf("tail sentence printed %d times in limitations:\n%s", n, lim)
	}
	if !strings.Contains(lim, "column 66") {
		t.Errorf("ordinary note was lost from limitations:\n%s", lim)
	}
}

// TestPartialReportHTMLSurface exercises the real issuance path, not just
// the renderer: GET /report.html builds the report from stored data.
func TestPartialReportHTMLSurface(t *testing.T) {
	svc, c := partialReportFixture(t)
	html, sum, err := svc.ReportHTML(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sum) != 64 {
		t.Errorf("report digest = %q", sum)
	}
	text := string(html)
	for _, want := range []string{"PARTIAL SOURCE", partialReportStatement, "not evidence of no activity", "partial, not complete"} {
		if !strings.Contains(text, want) {
			t.Errorf("issued HTML report does not state %q", want)
		}
	}
}

func TestPartialReportHTMLStatesPartialAndNotComplete(t *testing.T) {
	partial, full := partialReportSources()
	now := time.Now().UTC()
	svc := newTestService(t)
	col := model.Collection{ID: "col-partial-report", CaseID: "case-partial-report", SourceType: model.SourceTypeLocalPath, OriginalFilename: "evidence", CreatedAt: now}
	d := svc.assembleReportData(reportInputs{
		c:           model.Case{ID: "case-partial-report", Name: "partial report", CreatedAt: now},
		now:         now,
		collections: []model.Collection{col},
		sourceFiles: []model.SourceFile{partial, full},
		timeline:    newTimelineAgg(),
		summary:     Summary{SourceFiles: 2, ImportedSourceFiles: 2, Events: 12},
		timelineCSV: report.File{Name: "timeline.csv"},
		findingsCSV: report.File{Name: "findings.csv"},
	})
	html, err := report.Render(d)
	if err != nil {
		t.Fatal(err)
	}
	text := string(html)
	for _, want := range []string{"PARTIAL SOURCE", partialReportStatement, "not evidence of no activity", "partial, not complete"} {
		if !strings.Contains(text, want) {
			t.Errorf("HTML report does not state %q", want)
		}
	}
	if !strings.Contains(text, "Events in an unread source tail are not present") {
		t.Error("HTML report calls the timeline complete without disclosing the unread tail")
	}
	if n := strings.Count(text, "PARTIAL SOURCE"); n != 1 {
		t.Errorf("HTML report marks %d sources partial, want exactly 1", n)
	}
}

// TestTimelineCSVCarriesSourcePartialColumns covers both CSV consumers: the
// export endpoint and the report bundle's timeline.csv, which must stay
// byte-identical.
func TestTimelineCSVCarriesSourcePartialColumns(t *testing.T) {
	svc, c := partialReportFixture(t)
	var endpoint bytes.Buffer
	if err := svc.ExportTimelineCSV(c.ID, &endpoint); err != nil {
		t.Fatal(err)
	}
	rec := doJSON(t, routerFor(svc), "GET", "/api/cases/"+c.ID+"/export/timeline.csv", nil, nil)
	if rec.Code != 200 || rec.Body.String() != endpoint.String() {
		t.Fatalf("HTTP timeline export differs from ExportTimelineCSV: %d\nhttp=%q\nmethod=%q", rec.Code, rec.Body.String(), endpoint.String())
	}
	var bundled bytes.Buffer
	if _, err := svc.streamTimeline(c.ID, &bundled); err != nil {
		t.Fatal(err)
	}
	if endpoint.String() != bundled.String() {
		t.Fatalf("export endpoint and report bundle timeline.csv differ:\nendpoint=%q\nbundle=%q", endpoint.String(), bundled.String())
	}

	rows, err := csv.NewReader(strings.NewReader(endpoint.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 3 {
		t.Fatalf("expected header + 2 events, got %d rows", len(rows))
	}
	old := []string{
		"timestamp_utc", "event_type", "host", "user", "process_name", "process_path",
		"parent_process", "pid", "ppid", "command_line", "file_path", "registry_path",
		"network_source", "network_dest", "network_dest_port", "artifact_type",
		"collection_id", "source_file_id", "parser", "event_id",
	}
	for i, name := range old {
		if i >= len(rows[0]) || rows[0][i] != name {
			t.Fatalf("old column %d = %q, want %q (header %v)", i, rows[0][i], name, rows[0])
		}
	}
	idx := map[string]int{}
	for i, name := range rows[0] {
		idx[name] = i
	}
	for _, name := range []string{"source_import_status", "source_coverage_status", "source_truncated_tail"} {
		if _, ok := idx[name]; !ok {
			t.Fatalf("CSV is missing the appended column %q: %v", name, rows[0])
		}
	}
	find := func(sourceID string) []string {
		for _, row := range rows[1:] {
			if row[idx["source_file_id"]] == sourceID {
				return row
			}
		}
		return nil
	}
	partial := find("sf-partial")
	if partial == nil {
		t.Fatal("partial source has no CSV row")
	}
	if got := partial[idx["source_import_status"]]; got != model.SourceFileImported {
		t.Errorf("partial source import status = %q", got)
	}
	if got := partial[idx["source_coverage_status"]]; got != "partial" {
		t.Errorf("partial source coverage status = %q, want partial", got)
	}
	for _, want := range []string{"records=7", "start_offset=4096", "bytes_unread=67"} {
		if !strings.Contains(partial[idx["source_truncated_tail"]], want) {
			t.Errorf("partial source tail column lacks %q: %q", want, partial[idx["source_truncated_tail"]])
		}
	}
	full := find("sf-full")
	if full == nil {
		t.Fatal("complete source has no CSV row")
	}
	if got := full[idx["source_coverage_status"]]; got != "recorded" {
		t.Errorf("complete source coverage status = %q, want recorded (never 'complete')", got)
	}
	if got := full[idx["source_truncated_tail"]]; got != "" {
		t.Errorf("complete source invented a truncated tail: %q", got)
	}
}

func TestTimelineCSVWithoutTailLeavesPartialColumnsEmpty(t *testing.T) {
	svc := newTestService(t)
	now := time.Now().UTC().Truncate(time.Second)
	c := model.Case{ID: "case-full-report", Name: "full report", Status: model.CaseStatusAnalyzed, CreatedAt: now, UpdatedAt: now}
	if err := svc.store.CreateCase(c); err != nil {
		t.Fatal(err)
	}
	col := model.Collection{ID: "col-full-report", CaseID: c.ID, SourceType: model.SourceTypeLocalPath, CreatedAt: now}
	_, full := partialReportSources()
	full.CaseID, full.CollectionID = c.ID, col.ID
	full.ImportedAt = &now
	if err := svc.store.CreateCollectionWithSourceFiles(col, []model.SourceFile{full}); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.SaveEvents([]model.Event{{ID: "ev-full-1", CaseID: c.ID, CollectionID: col.ID, SourceFileID: full.ID, Timestamp: now, EventType: "process_create", DedupHash: "d-full"}}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := svc.ExportTimelineCSV(c.ID, &buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(buf.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	idx := map[string]int{}
	for i, name := range rows[0] {
		idx[name] = i
	}
	if got := rows[1][idx["source_coverage_status"]]; got != "recorded" {
		t.Errorf("full source coverage status = %q, want recorded", got)
	}
	if got := rows[1][idx["source_truncated_tail"]]; got != "" {
		t.Errorf("full source invented a truncated tail: %q", got)
	}
	if strings.Contains(buf.String(), "partial") {
		t.Errorf("full-source CSV mentions partial: %s", buf.String())
	}
}

func TestCaseExportListsPartialSources(t *testing.T) {
	svc, c := partialReportFixture(t)
	exp, err := svc.ExportCase(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(exp)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	ps, ok := doc["partial_sources"].([]any)
	if !ok || len(ps) != 1 {
		t.Fatalf("case export partial_sources = %#v", doc["partial_sources"])
	}
	row := ps[0].(map[string]any)
	if row["source_file_id"] != "sf-partial" || row["path"] != "MSSQL/Log/log_857.trc" {
		t.Errorf("partial source identity = %#v", row)
	}
	if row["records"] != float64(7) || row["start_offset"] != float64(4096) || row["bytes_unread"] != float64(67) {
		t.Errorf("partial source numbers = %#v", row)
	}
	if !strings.Contains(fmt.Sprint(row["statement"]), partialReportStatement) {
		t.Errorf("partial source statement = %q", row["statement"])
	}
	// The existing source_files[] shape must survive untouched.
	if _, ok := doc["source_files"]; !ok {
		t.Error("case export lost source_files")
	}
}

func TestCaseExportWithoutPartialSourcesKeepsOldShape(t *testing.T) {
	svc := newTestService(t)
	now := time.Now().UTC().Truncate(time.Second)
	c := model.Case{ID: "case-full-export", Name: "full export", Status: model.CaseStatusAnalyzed, CreatedAt: now, UpdatedAt: now}
	if err := svc.store.CreateCase(c); err != nil {
		t.Fatal(err)
	}
	col := model.Collection{ID: "col-full-export", CaseID: c.ID, SourceType: model.SourceTypeLocalPath, CreatedAt: now}
	_, full := partialReportSources()
	full.CaseID, full.CollectionID = c.ID, col.ID
	full.ImportedAt = &now
	if err := svc.store.CreateCollectionWithSourceFiles(col, []model.SourceFile{full}); err != nil {
		t.Fatal(err)
	}
	exp, err := svc.ExportCase(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(exp)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("partial_sources")) || bytes.Contains(raw, []byte("truncated_tail")) {
		t.Fatalf("a case without a tail grew a partial field: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"source_files"`)) {
		t.Fatal("case export lost source_files")
	}
}

func TestSourceProvenanceStatesPartialAndFullSourceIsUnchanged(t *testing.T) {
	svc, c := partialReportFixture(t)
	mux := routerFor(svc)

	var partial map[string]any
	rec := doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/sources/sf-partial/provenance", nil, &partial)
	if rec.Code != 200 {
		t.Fatalf("partial provenance: %d %s", rec.Code, rec.Body.String())
	}
	sf := partial["source_file"].(map[string]any)
	if !strings.Contains(fmt.Sprint(sf["partial_statement"]), partialReportStatement) {
		t.Errorf("partial source provenance statement = %q", sf["partial_statement"])
	}

	rec = doJSON(t, mux, "GET", "/api/cases/"+c.ID+"/sources/sf-full/provenance", nil, nil)
	if rec.Code != 200 {
		t.Fatalf("full provenance: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "partial_statement") || strings.Contains(body, "truncated_tail") {
		t.Errorf("complete source grew a partial field: %s", body)
	}
}

func TestCaseProvenanceCountsPartialSources(t *testing.T) {
	svc, c := partialReportFixture(t)
	var body map[string]any
	rec := doJSON(t, routerFor(svc), "GET", "/api/cases/"+c.ID+"/provenance", nil, &body)
	if rec.Code != 200 {
		t.Fatalf("case provenance: %d %s", rec.Code, rec.Body.String())
	}
	if got := body["partial_source_file_count"]; got != float64(1) {
		t.Errorf("partial_source_file_count = %#v, want 1", got)
	}
	ps, ok := body["partial_sources"].([]any)
	if !ok || len(ps) != 1 {
		t.Fatalf("partial_sources = %#v", body["partial_sources"])
	}
	if !strings.Contains(fmt.Sprint(ps[0].(map[string]any)["statement"]), partialReportStatement) {
		t.Errorf("case provenance partial statement = %#v", ps[0])
	}
}

func TestFindingProvenanceCarriesPartialStatement(t *testing.T) {
	svc, c := partialReportFixture(t)
	var body map[string]any
	rec := doJSON(t, routerFor(svc), "GET", "/api/cases/"+c.ID+"/findings/f-partial/provenance", nil, &body)
	if rec.Code != 200 {
		t.Fatalf("finding provenance: %d %s", rec.Code, rec.Body.String())
	}
	files, ok := body["source_files"].([]any)
	if !ok || len(files) != 1 {
		t.Fatalf("finding source_files = %#v", body["source_files"])
	}
	if !strings.Contains(fmt.Sprint(files[0].(map[string]any)["partial_statement"]), partialReportStatement) {
		t.Errorf("finding provenance lost the partial statement: %#v", files[0])
	}
}

// TestProvenanceSourceFileWithoutTailIsByteIdentical locks the additive
// rule: a source that makes no tail claim serializes exactly as it did
// before partial_statement existed.
func TestProvenanceSourceFileWithoutTailIsByteIdentical(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	_, full := partialReportSources()
	full.ImportedAt = &now
	got, err := json.Marshal(provenanceSourceFile(full))
	if err != nil {
		t.Fatal(err)
	}
	type legacyProvenanceSourceFile struct {
		ParseCoverage    *model.ParseCoverage `json:"parse_coverage,omitempty"`
		SourceFileID     string               `json:"source_file_id"`
		CollectionID     string               `json:"collection_id"`
		OriginalFilename string               `json:"original_filename"`
		Path             string               `json:"path"`
		ArtifactType     string               `json:"artifact_type,omitempty"`
		Parser           string               `json:"parser,omitempty"`
		SHA256           string               `json:"sha256,omitempty"`
		ImportStatus     string               `json:"import_status"`
		ImportedAt       string               `json:"imported_at,omitempty"`
		Deleted          bool                 `json:"deleted"`
		DeletedAt        string               `json:"deleted_at,omitempty"`
	}
	want, err := json.Marshal(legacyProvenanceSourceFile{
		ParseCoverage:    full.ParseCoverage,
		SourceFileID:     full.ID,
		CollectionID:     full.CollectionID,
		OriginalFilename: full.OriginalFilename,
		Path:             full.Path,
		ArtifactType:     full.ArtifactType,
		Parser:           full.Parser,
		SHA256:           full.SHA256,
		ImportStatus:     full.ImportStatus,
		ImportedAt:       now.Format("2006-01-02T15:04:05Z"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("a source without a tail changed shape:\ngot  %s\nwant %s", got, want)
	}
}
