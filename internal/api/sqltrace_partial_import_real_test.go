package api

// Real-evidence validation for the truncated-tail import policy. Skipped
// unless TRACEFALL_REAL_SQLTRACE_MANIFEST names a JSON file outside this
// repository that pins the two traces:
//
//	{"dir":"/path/to/trc/files/HOST-B",
//	 "partial":{"name":"log_857.trc","sha256":"…","records":0,
//	            "start_offset":0,"bytes_unread":0},
//	 "full":{"name":"log_853.trc","sha256":"…","records":0}}
//
// The SHA-256 values, record counts and tail offsets are measurements of a
// specific acquisition, so they come from the manifest rather than the code.
//
// Parsing runs through a real child process (the test binary doubles as the
// parser worker, see isolation_main_test.go) and the events are written to a
// real SQLite store, because the defect this proves is a pipeline decision:
// the parser reads the complete records, the stream protocol refuses them, and
// the source ends up failed with a generic message.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/ingest"
	"tracefall/internal/model"
	"tracefall/internal/report"
)

type sqlTracePin struct {
	Name        string `json:"name"`
	SHA256      string `json:"sha256"`
	Records     int    `json:"records"`
	StartOffset int64  `json:"start_offset"`
	BytesUnread int64  `json:"bytes_unread"`
}

type sqlTraceManifest struct {
	Dir     string      `json:"dir"`
	Partial sqlTracePin `json:"partial"`
	Full    sqlTracePin `json:"full"`
}

func loadSQLTraceManifest(t *testing.T) sqlTraceManifest {
	t.Helper()
	path := os.Getenv("TRACEFALL_REAL_SQLTRACE_MANIFEST")
	if path == "" {
		t.Skip("set TRACEFALL_REAL_SQLTRACE_MANIFEST to a JSON manifest of the pinned traces")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	var m sqlTraceManifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("manifest %s: %v", path, err)
	}
	if m.Dir == "" || m.Partial.Name == "" || m.Partial.SHA256 == "" || m.Partial.Records <= 0 ||
		m.Full.Name == "" || m.Full.SHA256 == "" || m.Full.Records <= 0 {
		t.Fatalf("manifest %s is incomplete: %+v", path, m)
	}
	return m
}

// stageSQLTraceEvidence copies the two pinned traces into a KAPE-style
// MSSQL/Log layout (the parser only claims log_<n>.trc under that path) and
// returns the staging root. Every copy is re-hashed: the test is about the
// bytes named in the manifest, not about whatever the file holds today.
func stageSQLTraceEvidence(t *testing.T, m sqlTraceManifest) string {
	t.Helper()
	root := t.TempDir()
	dst := filepath.Join(root, "MSSQL", "Log")
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		m.Partial.Name: m.Partial.SHA256,
		m.Full.Name:    m.Full.SHA256,
	} {
		src := filepath.Join(m.Dir, name)
		in, err := os.Open(src)
		if err != nil {
			t.Fatalf("pinned evidence %s: %v", src, err)
		}
		out, err := os.Create(filepath.Join(dst, name))
		if err != nil {
			in.Close()
			t.Fatal(err)
		}
		h := sha256.New()
		if _, err = io.Copy(io.MultiWriter(out, h), in); err != nil {
			in.Close()
			out.Close()
			t.Fatal(err)
		}
		in.Close()
		if err = out.Close(); err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != want {
			t.Fatalf("%s sha256 = %s, manifest says %s", name, got, want)
		}
	}
	return root
}

// TestRealSQLTraceTruncatedTailImportsPartialSource is the end-to-end proof:
// the truncated trace is imported with every complete record, its coverage
// states where the tail begins, the intact trace beside it stays a full
// import, and importing both again adds nothing.
func TestRealSQLTraceTruncatedTailImportsPartialSource(t *testing.T) {
	manifest := loadSQLTraceManifest(t)
	root := stageSQLTraceEvidence(t, manifest)

	// The server always parses in a child process; doing the same here is what
	// exercises the coverage the worker reports over the pipe.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ingest.SetParserRunner(ingest.Subprocess{Exe: exe, Timeout: 2 * time.Minute})
	t.Cleanup(func() { ingest.SetParserRunner(nil) })

	svc := newTestService(t)
	c, err := svc.CreateCase("sqltrace truncated tail", "")
	if err != nil {
		t.Fatal(err)
	}
	d, err := svc.DiscoverEvidenceFromPath(c.ID, root)
	if err != nil {
		t.Fatal(err)
	}
	files, err := svc.store.ListSourceFilesByCollection(d.Collection.ID)
	if err != nil || len(files) != 2 {
		t.Fatalf("sources: %d %v", len(files), err)
	}
	ids := map[string]string{}
	for _, f := range files {
		ids[filepath.Base(f.Path)] = f.ID
	}
	partialID, ok := ids[manifest.Partial.Name]
	if !ok {
		t.Fatalf("the truncated trace was not cataloged: %+v", files)
	}
	fullID, ok := ids[manifest.Full.Name]
	if !ok {
		t.Fatalf("the intact trace was not cataloged: %+v", files)
	}

	res, err := svc.ImportEvidence(c.ID, d.Collection.ID, []string{partialID, fullID})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	for _, f := range res.ParseFailures {
		t.Logf("parse failure: %s category=%s message=%q", f.Path, f.Category, f.Message)
	}
	if len(res.Errors) != 0 || len(res.ParseFailures) != 0 || len(res.Imported) != 2 {
		t.Fatalf("import errors=%v failures=%+v imported=%d skipped=%+v", res.Errors, res.ParseFailures, len(res.Imported), res.Skipped)
	}

	// The truncated trace: every complete record is evidence, and the loss is
	// stated as a measurement rather than as a failed source.
	partial, err := svc.store.GetSourceFile(partialID)
	if err != nil {
		t.Fatal(err)
	}
	if partial.ImportStatus != model.SourceFileImported {
		t.Fatalf("truncated trace status = %q, want %q (coverage=%+v)", partial.ImportStatus, model.SourceFileImported, partial.ParseCoverage)
	}
	if partial.EventCount != manifest.Partial.Records {
		t.Fatalf("truncated trace events = %d, want %d", partial.EventCount, manifest.Partial.Records)
	}
	cov := partial.ParseCoverage
	if cov == nil || cov.TruncatedTail == nil {
		t.Fatalf("truncated trace kept no truncated-tail claim: %+v", cov)
	}
	want := model.TruncatedTail{Records: manifest.Partial.Records, StartOffset: manifest.Partial.StartOffset, BytesUnread: manifest.Partial.BytesUnread}
	if *cov.TruncatedTail != want {
		t.Fatalf("truncated-tail claim = %+v, want %+v", *cov.TruncatedTail, want)
	}
	if cov.RecordsRead != manifest.Partial.Records || cov.RecordsFailed != 1 || cov.ChunksFailed != 0 || cov.LimitReached {
		t.Fatalf("truncated trace coverage = %+v", cov)
	}
	if !cov.Incomplete() {
		t.Fatal("a partial source reports complete coverage")
	}
	if !strings.Contains(strings.Join(cov.Notes, "; "), cov.TailSummary()) || cov.TailSummary() == "" {
		t.Fatalf("coverage notes do not state the partial read: %v", cov.Notes)
	}
	if st, err := os.Stat(filepath.Join(root, "MSSQL", "Log", manifest.Partial.Name)); err != nil || st.Size() != cov.TruncatedTail.StartOffset+cov.TruncatedTail.BytesUnread {
		t.Fatalf("claim does not reach the end of the file: %v", err)
	}

	// The intact trace beside it stays a full import, with no claim invented.
	full, err := svc.store.GetSourceFile(fullID)
	if err != nil {
		t.Fatal(err)
	}
	if full.ImportStatus != model.SourceFileImported || full.EventCount != manifest.Full.Records {
		t.Fatalf("intact trace status=%q events=%d, want imported/%d", full.ImportStatus, full.EventCount, manifest.Full.Records)
	}
	if full.ParseCoverage == nil || full.ParseCoverage.TruncatedTail != nil {
		t.Fatalf("intact trace carries a tail claim: %+v", full.ParseCoverage)
	}
	if full.ParseCoverage.RecordsRead != manifest.Full.Records || full.ParseCoverage.RecordsFailed != 0 || full.ParseCoverage.LimitReached {
		t.Fatalf("intact trace coverage = %+v", full.ParseCoverage)
	}

	// The store holds exactly one row per record, attributed to its own source.
	for id, wantN := range map[string]int{partialID: manifest.Partial.Records, fullID: manifest.Full.Records} {
		var n int
		if err = svc.store.DB().QueryRow(`SELECT count(*) FROM events WHERE source_file_id=?`, id).Scan(&n); err != nil || n != wantN {
			t.Fatalf("stored events for %s = %d, want %d (%v)", id, n, wantN, err)
		}
	}
	var total int
	if err = svc.store.DB().QueryRow(`SELECT count(*) FROM events`).Scan(&total); err != nil || total != manifest.Partial.Records+manifest.Full.Records {
		t.Fatalf("stored events = %d, want %d (%v)", total, manifest.Partial.Records+manifest.Full.Records, err)
	}
	t.Logf("%s: %d events, %s", manifest.Partial.Name, partial.EventCount, cov.TailSummary())
	t.Logf("%s: %d events, no tail claim", manifest.Full.Name, full.EventCount)

	// The report must state the partial read where an analyst reads coverage,
	// and the export must carry the claim rather than only "imported".
	exported, err := svc.ExportCase(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	var exportedCoverage *model.ParseCoverage
	for _, sf := range exported.SourceFiles {
		if sf.ID == partialID {
			exportedCoverage = sf.ParseCoverage
		}
	}
	exportJSON, err := json.Marshal(exportedCoverage)
	if err != nil {
		t.Fatal(err)
	}
	if exportedCoverage == nil || exportedCoverage.TruncatedTail == nil || !strings.Contains(string(exportJSON), cov.TailSummary()) {
		t.Fatalf("export does not carry the partial claim: %s", exportJSON)
	}
	var reported []model.SourceFile
	if reported, err = svc.store.ListSourceFiles(c.ID); err != nil {
		t.Fatal(err)
	}
	limitations := strings.Join(reportLimitations(report.Data{}, reportInputs{sourceFiles: reported}), "\n")
	if !strings.Contains(limitations, cov.TailSummary()) || !strings.Contains(limitations, "parser coverage is incomplete") {
		t.Fatalf("report limitations do not state the partial read:\n%s", limitations)
	}
	diagnostics := reportCoverage(reported).ParserDiagnostics
	var diagnosticLines []string
	for _, kv := range diagnostics {
		diagnosticLines = append(diagnosticLines, kv.Key+": "+kv.Value)
	}
	if !strings.Contains(strings.Join(diagnosticLines, "\n"), cov.TailSummary()) {
		t.Fatalf("report diagnostics do not state the partial read:\n%s", strings.Join(diagnosticLines, "\n"))
	}

	// The dashboard's source panel reads parse_coverage.notes from this
	// endpoint and prints them verbatim, so the partial statement must be in
	// the payload the browser actually receives.
	prov := getJSON[SourceFileProvenance](t, routerFor(svc), "/api/cases/"+c.ID+"/sources/"+partialID+"/provenance")
	provCov := prov.SourceFile.ParseCoverage
	if provCov == nil || provCov.TruncatedTail == nil ||
		!strings.Contains(strings.Join(provCov.Notes, "; "), cov.TailSummary()) {
		t.Fatalf("source provenance does not state the partial read: %+v", provCov)
	}

	// Importing the same two files again adds no event: already-imported
	// sources are skipped, and the counts stay what they were.
	again, err := svc.ImportEvidence(c.ID, d.Collection.ID, []string{partialID, fullID})
	if err != nil {
		t.Fatalf("second import: %v", err)
	}
	if again.NewEventCount != 0 || len(again.Imported) != 0 || len(again.Skipped) != 2 {
		t.Fatalf("second import added evidence: new=%d imported=%d skipped=%+v", again.NewEventCount, len(again.Imported), again.Skipped)
	}
	var after int
	if err = svc.store.DB().QueryRow(`SELECT count(*) FROM events`).Scan(&after); err != nil || after != total {
		t.Fatalf("second import changed the event total: %d -> %d (%v)", total, after, err)
	}
	if dup, err := svc.store.GetSourceFile(partialID); err != nil || dup.EventCount != manifest.Partial.Records || dup.ImportStatus != model.SourceFileImported {
		t.Fatalf("second import changed the partial source: %+v %v", dup, err)
	}
}
