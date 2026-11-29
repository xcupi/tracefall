package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

// Timeline query tests (GET /api/cases/{id}/timeline?q=&limit=).
//
// The fixture is written through the store, not through the ingest path:
// these tests are about the READ side of the endpoint, and building eight
// known events directly is the only way to assert an exact byte-for-byte
// legacy body and an exact match set at the same time.
//
// All addresses are TEST-NET / documentation ranges (RFC 5737, RFC 2606).
// No value here is case evidence.

const (
	tqCaseA = "case-tq-a"
	tqCaseB = "case-tq-b"

	tqColA = "col-tq-a"
	tqColB = "col-tq-b"
	tqColX = "col-tq-x" // belongs to case B

	tqMarker = `alpha%beta_gamma\delta"epsilon`
)

// tqFixture creates two cases with known events and returns the router.
//
//	case A: col-tq-a -> ev-a1, ev-a2, ev-a3, ev-d1..ev-d4
//	        col-tq-b -> ev-b1
//	case B: col-tq-x -> ev-x1
func tqFixture(t *testing.T) http.Handler {
	t.Helper()
	_, mux := tqServiceFixture(t)
	return mux
}

// tqServiceFixture is tqFixture with the *Service, for tests that call the
// filtered iterator directly (cancellation).
func tqServiceFixture(t *testing.T) (*Service, http.Handler) {
	t.Helper()
	svc := newTestService(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []model.Case{
		{ID: tqCaseA, Name: "timeline query A", Status: model.CaseStatusIngested, CreatedAt: now, UpdatedAt: now},
		{ID: tqCaseB, Name: "timeline query B", Status: model.CaseStatusIngested, CreatedAt: now, UpdatedAt: now},
	} {
		if err := svc.store.CreateCase(c); err != nil {
			t.Fatalf("creating case %s: %v", c.ID, err)
		}
	}
	for _, col := range []model.Collection{
		{ID: tqColA, CaseID: tqCaseA, CreatedAt: now, SourceType: model.SourceTypeLocalPath, IngestionStatus: model.CollectionStatusIngested},
		{ID: tqColB, CaseID: tqCaseA, CreatedAt: now, SourceType: model.SourceTypeLocalPath, IngestionStatus: model.CollectionStatusIngested},
		{ID: tqColX, CaseID: tqCaseB, CreatedAt: now, SourceType: model.SourceTypeLocalPath, IngestionStatus: model.CollectionStatusIngested},
	} {
		if err := svc.store.SaveCollection(col); err != nil {
			t.Fatalf("creating collection %s: %v", col.ID, err)
		}
	}
	// Events reference their source file by foreign key; a source file is
	// also part of what the endpoint serializes (source_file_id), so each
	// fixture event gets its own.
	for _, sf := range []struct{ id, caseID, colID string }{
		{"sf-a1", tqCaseA, tqColA}, {"sf-a2", tqCaseA, tqColA}, {"sf-a3", tqCaseA, tqColA},
		{"sf-d1", tqCaseA, tqColA}, {"sf-d2", tqCaseA, tqColA}, {"sf-d3", tqCaseA, tqColA}, {"sf-d4", tqCaseA, tqColA},
		{"sf-b1", tqCaseA, tqColB}, {"sf-x1", tqCaseB, tqColX},
	} {
		if err := svc.store.SaveSourceFiles([]model.SourceFile{{
			ID: sf.id, CaseID: sf.caseID, CollectionID: sf.colID,
			OriginalFilename: sf.id + ".csv", Path: sf.id + ".csv",
			ArtifactType: model.ArtifactWindowsEventLog, Parser: "test@1",
			Supported: true, EventCount: 1, SHA256: "deadbeef-" + sf.id,
			ImportStatus: model.SourceFileImported, DiscoveredAt: now, ImportedAt: &now,
		}}); err != nil {
			t.Fatalf("creating source file %s: %v", sf.id, err)
		}
	}

	base := time.Date(2021, 4, 29, 18, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID: "ev-a1", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base,
			Host: "WKSTN-042", User: "jdoe", EventType: "process_start",
			Provider: "Microsoft-Windows-Security-Auditing", EventID: 4688,
			ProcessName: "powershell.exe", ProcessPath: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			ParentProcessName: "explorer.exe", ParentProcessPath: `C:\Windows\explorer.exe`,
			PID: 4242, PPID: 1000,
			CommandLine:     `powershell.exe -nop -w hidden -enc SQBFAFgA`,
			FilePath:        `C:\Users\jdoe\AppData\Local\Temp\update.exe`,
			RegistryPath:    `HKCU\Software\Run\Helper`,
			NetworkSource:   "198.51.100.10",
			NetworkDest:     "192.0.2.59",
			NetworkDestPort: 443,
			ArtifactType:    "windows_event", SourceFileID: "sf-a1", SourceReference: "row-1",
			Parser: "winevent@1", Confidence: 1, RawEvidenceID: "raw-1", DedupHash: "aaaabbbbcccc",
			Extra: map[string]string{"url": "https://Example.TEST/Login", "marker": tqMarker},
		},
		{
			ID: "ev-a2", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(5 * time.Second),
			Host: "SRV-DC01", User: "svc_backup", EventType: "browser_visit",
			Provider: "Microsoft-Windows-Sysmon", EventID: 4624,
			ProcessName: "backup.exe", ProcessPath: `C:\Tools\backup.exe`,
			PID:          5150,
			CommandLine:  `backup.exe --full`,
			ArtifactType: "browser_history", SourceFileID: "sf-a2", SourceReference: "row-2",
			Parser: "browsercache@1", Confidence: 0.85, RawEvidenceID: "raw-2", DedupHash: "ddddeeeeffff",
			Extra: map[string]string{"page_title": "Quarterly Report"},
		},
		{
			ID: "ev-a3", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(10 * time.Second),
			Host: "FILE-SRV-02", User: "svc_file", EventType: "filesystem_created",
			Provider: "Microsoft-Windows-PowerShell", EventID: 4104,
			ParentProcessName: "cmd.exe", ParentProcessPath: `C:\Windows\System32\cmd.exe`,
			PPID:         987654,
			FilePath:     `C:\Temp\notes.txt`,
			RegistryPath: `HKLM\Software\Run\Updater`,
			ArtifactType: "file_system", SourceFileID: "sf-a3", SourceReference: "row-42",
			Parser: "mft@1", Confidence: 1, RawEvidenceID: "raw-77", DedupHash: "cafebabe",
		},
		{
			// A literal-search decoy: "betaXgamma" must not match "beta_gamma".
			ID: "ev-d1", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(time.Minute),
			Host: "DECOY-1", EventType: "process_start", CommandLine: "run betaXgamma now",
			ArtifactType: "windows_event", SourceFileID: "sf-d1", Parser: "decoy@1",
		},
		{
			// A literal-search decoy: "alphaZZbeta" must not match "alpha%beta".
			ID: "ev-d2", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(time.Minute + time.Second),
			Host: "DECOY-2", EventType: "process_start", CommandLine: "run alphaZZbeta now",
			ArtifactType: "windows_event", SourceFileID: "sf-d2", Parser: "decoy@1",
		},
		{
			// A literal-search decoy: "delta" must not match `\delta`.
			ID: "ev-d3", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(time.Minute + 2*time.Second),
			Host: "DECOY-3", EventType: "process_start", CommandLine: "run delta now",
			ArtifactType: "windows_event", SourceFileID: "sf-d3", Parser: "decoy@1",
		},
		{
			// A literal-search decoy: "epsilon" must not match `"epsilon`.
			ID: "ev-d4", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(time.Minute + 3*time.Second),
			Host: "DECOY-4", EventType: "process_start", CommandLine: "run epsilon now",
			ArtifactType: "windows_event", SourceFileID: "sf-d4", Parser: "decoy@1",
		},
		{
			ID: "ev-b1", CaseID: tqCaseA, CollectionID: tqColB, Timestamp: base.Add(15 * time.Second),
			Host: "COLL-B-ONLY", EventType: "network_connection", NetworkDest: "203.0.113.9",
			NetworkDestPort: 8443, ArtifactType: "network", SourceFileID: "sf-b1", Parser: "netflow@1",
		},
		{
			ID: "ev-x1", CaseID: tqCaseB, CollectionID: tqColX, Timestamp: base.Add(20 * time.Second),
			Host: "OTHER-HOST", EventType: "process_start", CommandLine: "cross-case-token-ABC",
			ArtifactType: "windows_event", SourceFileID: "sf-x1", Parser: "winevent@1",
		},
	}
	if err := svc.store.SaveEvents(events); err != nil {
		t.Fatalf("saving fixture events: %v", err)
	}
	return svc, routerFor(svc)
}

// tqExpectedLegacyBody reproduces, independently of the handler, the
// streaming format the endpoint has always used: '[' then each event
// JSON-encoded with a trailing newline, comma-separated, then ']'.
func tqExpectedLegacyBody(t *testing.T, events []model.Event) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, e := range events {
		if i > 0 {
			buf.WriteByte(',')
		}
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatalf("marshaling fixture event %s: %v", e.ID, err)
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	buf.WriteByte(']')
	return buf.Bytes()
}

// tqDecodeIDs decodes a timeline body and returns the event ids in order.
func tqDecodeIDs(t *testing.T, body []byte) []string {
	t.Helper()
	var events []model.Event
	if err := json.Unmarshal(body, &events); err != nil {
		t.Fatalf("decoding timeline body: %v\nbody: %s", err, body)
	}
	ids := make([]string, len(events))
	for i, e := range events {
		ids[i] = e.ID
	}
	return ids
}

func tqIDsEqual(got []string, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// TestTimelineQuery_LegacyStreamIsByteIdentical is a CONTROL: it passes
// before the change and must keep passing byte for byte after it. It pins the
// response format for the no-parameter request, which existing clients (and
// the 1.7 GB case export workflow) depend on.
func TestTimelineQuery_LegacyStreamIsByteIdentical(t *testing.T) {
	mux := tqFixture(t)
	rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	// The full case in (timestamp, id) order.
	want := tqExpectedLegacyBody(t, []model.Event{
		tqFixtureEvent(t, "ev-a1"), tqFixtureEvent(t, "ev-a2"), tqFixtureEvent(t, "ev-a3"),
		tqFixtureEvent(t, "ev-b1"),
		tqFixtureEvent(t, "ev-d1"), tqFixtureEvent(t, "ev-d2"), tqFixtureEvent(t, "ev-d3"), tqFixtureEvent(t, "ev-d4"),
	})
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Fatalf("legacy body changed.\n got: %s\nwant: %s", rec.Body.Bytes(), want)
	}
	t.Logf("legacy body sha256=%x bytes=%d", sha256.Sum256(rec.Body.Bytes()), rec.Body.Len())
}

// TestTimelineQuery_LegacyCollectionStreamIsByteIdentical is the same control
// for ?collection=, the only parameter the endpoint accepted before this
// change.
func TestTimelineQuery_LegacyCollectionStreamIsByteIdentical(t *testing.T) {
	mux := tqFixture(t)
	rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?collection="+tqColA)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	want := tqExpectedLegacyBody(t, []model.Event{
		tqFixtureEvent(t, "ev-a1"), tqFixtureEvent(t, "ev-a2"), tqFixtureEvent(t, "ev-a3"),
		tqFixtureEvent(t, "ev-d1"), tqFixtureEvent(t, "ev-d2"), tqFixtureEvent(t, "ev-d3"), tqFixtureEvent(t, "ev-d4"),
	})
	if !bytes.Equal(rec.Body.Bytes(), want) {
		t.Fatalf("legacy collection body changed.\n got: %s\nwant: %s", rec.Body.Bytes(), want)
	}
	t.Logf("legacy collection body sha256=%x bytes=%d", sha256.Sum256(rec.Body.Bytes()), rec.Body.Len())
}

// TestTimelineQuery_QMatchesOnlyVisibleEventFields pins WHICH serialized
// event fields q searches. Each row's token occurs in exactly one fixture
// event, so a miss (a visible field not searched) and an over-match (a field
// searched that the caller cannot see) are both visible.
func TestTimelineQuery_QMatchesOnlyVisibleEventFields(t *testing.T) {
	mux := tqFixture(t)
	cases := []struct {
		name string
		q    string
		want []string
	}{
		{"id", "ev-a2", []string{"ev-a2"}},
		{"case_id", "case-tq-a", []string{"ev-a1", "ev-a2", "ev-a3", "ev-b1", "ev-d1", "ev-d2", "ev-d3", "ev-d4"}},
		{"collection_id", "col-tq-b", []string{"ev-b1"}},
		{"host", "WKSTN-042", []string{"ev-a1"}},
		{"user", "svc_backup", []string{"ev-a2"}},
		{"event_type", "browser_visit", []string{"ev-a2"}},
		{"provider", "Microsoft-Windows-Security-Auditing", []string{"ev-a1"}},
		{"event_id (number)", "4688", []string{"ev-a1"}},
		{"process_name", "powershell.exe", []string{"ev-a1"}},
		{"process_path", `WindowsPowerShell\v1.0`, []string{"ev-a1"}},
		{"parent_process", "explorer.exe", []string{"ev-a1"}},
		{"parent_process_path", `System32\cmd.exe`, []string{"ev-a3"}},
		{"pid (number)", "4242", []string{"ev-a1"}},
		{"ppid (number)", "987654", []string{"ev-a3"}},
		{"command_line", "-enc SQBFAFgA", []string{"ev-a1"}},
		{"file_path", `C:\Temp\notes.txt`, []string{"ev-a3"}},
		{"registry_path", `HKLM\Software\Run`, []string{"ev-a3"}},
		{"network_source", "198.51.100.10", []string{"ev-a1"}},
		{"network_dest", "192.0.2.59", []string{"ev-a1"}},
		{"network_dest_port (number)", "8443", []string{"ev-b1"}},
		{"artifact_type", "browser_history", []string{"ev-a2"}},
		{"source_file_id", "sf-a3", []string{"ev-a3"}},
		{"source_reference", "row-42", []string{"ev-a3"}},
		{"parser", "mft@1", []string{"ev-a3"}},
		{"confidence (number)", "0.85", []string{"ev-a2"}},
		{"raw_evidence_id", "raw-77", []string{"ev-a3"}},
		{"dedup_hash", "cafebabe", []string{"ev-a3"}},
		{"extra value", "example.test/login", []string{"ev-a1"}},
		{"extra key", "page_title", []string{"ev-a2"}},
		{"timestamp", "2021-04-29T18:00:10", []string{"ev-a3"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?q="+url.QueryEscape(tc.q))
			if rec.Code != http.StatusOK {
				t.Fatalf("q=%q: status %d, body %s", tc.q, rec.Code, rec.Body.String())
			}
			if got := tqDecodeIDs(t, rec.Body.Bytes()); !tqIDsEqual(got, tc.want...) {
				t.Fatalf("q=%q matched %v, want %v", tc.q, got, tc.want)
			}
		})
	}
}

// TestTimelineQuery_QIsCaseInsensitive pins the match rule: plain substring,
// lowercased on both sides. It is not a regex, not a glob and not SQL LIKE.
func TestTimelineQuery_QIsCaseInsensitive(t *testing.T) {
	mux := tqFixture(t)
	for _, tc := range []struct {
		q    string
		want string
	}{
		{"wkstn-042", "ev-a1"},
		{"WKSTN-042", "ev-a1"},
		{"WkStN-042", "ev-a1"},
		{"POWERSHELL.EXE", "ev-a1"},
		{"Microsoft-Windows-Security-AUDITING", "ev-a1"},
		{"EXAMPLE.TEST/LOGIN", "ev-a1"},
		{"{!@#$%^&*()}", ""},
	} {
		rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?q="+url.QueryEscape(tc.q))
		if rec.Code != http.StatusOK {
			t.Fatalf("q=%q: status %d", tc.q, rec.Code)
		}
		var want []string
		if tc.want != "" {
			want = []string{tc.want}
		}
		if got := tqDecodeIDs(t, rec.Body.Bytes()); !tqIDsEqual(got, want...) {
			t.Fatalf("q=%q matched %v, want %v", tc.q, got, want)
		}
	}
}

// TestTimelineQuery_QIsLiteralSubstring pins that SQL LIKE metacharacters,
// regex syntax and quotes are matched literally, never interpreted.
func TestTimelineQuery_QIsLiteralSubstring(t *testing.T) {
	mux := tqFixture(t)
	for _, tc := range []struct {
		name, q string
		want    []string
	}{
		// '_' must be a literal underscore; ev-d1 has "betaXgamma".
		{"underscore", "beta_gamma", []string{"ev-a1"}},
		// '%' must be a literal percent; ev-d2 has "alphaZZbeta".
		{"percent", "alpha%beta", []string{"ev-a1"}},
		// '\' must be a literal backslash; ev-d3 has "delta" with no slash.
		{"backslash", `\delta`, []string{"ev-a1"}},
		// A quote must be a literal quote; ev-d4 has "epsilon" unquoted.
		{"quote", `"epsilon`, []string{"ev-a1"}},
		// Regex syntax must not be interpreted: if ".*" were a regex,
		// "alpha%beta" would match the same event and "a.*b" would match
		// "alpha...b" in ev-a1 and ev-d2. Nothing contains a literal "a.*b".
		{"dot-star", "a.*b", nil},
		{"full-marker", tqMarker, []string{"ev-a1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?q="+url.QueryEscape(tc.q))
			if rec.Code != http.StatusOK {
				t.Fatalf("q=%q: status %d, body %s", tc.q, rec.Code, rec.Body.String())
			}
			if got := tqDecodeIDs(t, rec.Body.Bytes()); !tqIDsEqual(got, tc.want...) {
				t.Fatalf("q=%q matched %v, want %v", tc.q, got, tc.want)
			}
		})
	}
}

// tqFixtureEvent rebuilds one fixture event for expected-body comparisons.
// It duplicates the literal values on purpose: the golden body must not be
// produced by the code under test.
func tqFixtureEvent(t *testing.T, id string) model.Event {
	t.Helper()
	base := time.Date(2021, 4, 29, 18, 0, 0, 0, time.UTC)
	switch id {
	case "ev-a1":
		return model.Event{
			ID: "ev-a1", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base,
			Host: "WKSTN-042", User: "jdoe", EventType: "process_start",
			Provider: "Microsoft-Windows-Security-Auditing", EventID: 4688,
			ProcessName: "powershell.exe", ProcessPath: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			ParentProcessName: "explorer.exe", ParentProcessPath: `C:\Windows\explorer.exe`,
			PID: 4242, PPID: 1000,
			CommandLine: `powershell.exe -nop -w hidden -enc SQBFAFgA`,
			FilePath:    `C:\Users\jdoe\AppData\Local\Temp\update.exe`, RegistryPath: `HKCU\Software\Run\Helper`,
			NetworkSource: "198.51.100.10", NetworkDest: "192.0.2.59", NetworkDestPort: 443,
			ArtifactType: "windows_event", SourceFileID: "sf-a1", SourceReference: "row-1",
			Parser: "winevent@1", Confidence: 1, RawEvidenceID: "raw-1", DedupHash: "aaaabbbbcccc",
			Extra: map[string]string{"url": "https://Example.TEST/Login", "marker": tqMarker},
		}
	case "ev-a2":
		return model.Event{
			ID: "ev-a2", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(5 * time.Second),
			Host: "SRV-DC01", User: "svc_backup", EventType: "browser_visit",
			Provider: "Microsoft-Windows-Sysmon", EventID: 4624,
			ProcessName: "backup.exe", ProcessPath: `C:\Tools\backup.exe`, PID: 5150,
			CommandLine: `backup.exe --full`, ArtifactType: "browser_history", SourceFileID: "sf-a2",
			SourceReference: "row-2", Parser: "browsercache@1", Confidence: 0.85,
			RawEvidenceID: "raw-2", DedupHash: "ddddeeeeffff", Extra: map[string]string{"page_title": "Quarterly Report"},
		}
	case "ev-a3":
		return model.Event{
			ID: "ev-a3", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(10 * time.Second),
			Host: "FILE-SRV-02", User: "svc_file", EventType: "filesystem_created",
			Provider: "Microsoft-Windows-PowerShell", EventID: 4104,
			ParentProcessName: "cmd.exe", ParentProcessPath: `C:\Windows\System32\cmd.exe`, PPID: 987654,
			FilePath: `C:\Temp\notes.txt`, RegistryPath: `HKLM\Software\Run\Updater`,
			ArtifactType: "file_system", SourceFileID: "sf-a3", SourceReference: "row-42",
			Parser: "mft@1", Confidence: 1, RawEvidenceID: "raw-77", DedupHash: "cafebabe",
		}
	case "ev-b1":
		return model.Event{
			ID: "ev-b1", CaseID: tqCaseA, CollectionID: tqColB, Timestamp: base.Add(15 * time.Second),
			Host: "COLL-B-ONLY", EventType: "network_connection", NetworkDest: "203.0.113.9",
			NetworkDestPort: 8443, ArtifactType: "network", SourceFileID: "sf-b1", Parser: "netflow@1",
		}
	case "ev-d1":
		return model.Event{ID: "ev-d1", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(time.Minute),
			Host: "DECOY-1", EventType: "process_start", CommandLine: "run betaXgamma now", ArtifactType: "windows_event", SourceFileID: "sf-d1", Parser: "decoy@1"}
	case "ev-d2":
		return model.Event{ID: "ev-d2", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(time.Minute + time.Second),
			Host: "DECOY-2", EventType: "process_start", CommandLine: "run alphaZZbeta now", ArtifactType: "windows_event", SourceFileID: "sf-d2", Parser: "decoy@1"}
	case "ev-d3":
		return model.Event{ID: "ev-d3", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(time.Minute + 2*time.Second),
			Host: "DECOY-3", EventType: "process_start", CommandLine: "run delta now", ArtifactType: "windows_event", SourceFileID: "sf-d3", Parser: "decoy@1"}
	case "ev-d4":
		return model.Event{ID: "ev-d4", CaseID: tqCaseA, CollectionID: tqColA, Timestamp: base.Add(time.Minute + 3*time.Second),
			Host: "DECOY-4", EventType: "process_start", CommandLine: "run epsilon now", ArtifactType: "windows_event", SourceFileID: "sf-d4", Parser: "decoy@1"}
	case "ev-x1":
		return model.Event{ID: "ev-x1", CaseID: tqCaseB, CollectionID: tqColX, Timestamp: base.Add(20 * time.Second),
			Host: "OTHER-HOST", EventType: "process_start", CommandLine: "cross-case-token-ABC", ArtifactType: "windows_event", SourceFileID: "sf-x1", Parser: "winevent@1"}
	}
	t.Fatalf("unknown fixture event %q", id)
	return model.Event{}
}

// TestTimelineQuery_LimitTruncatesAndSaysSo pins the truncation contract:
// the status line and headers are written before the body, so the response
// can never be mistaken for a complete match set. X-Tracefall-Truncated is
// present on every filtered response; it is true exactly when at least one
// further match exists.
func TestTimelineQuery_LimitTruncatesAndSaysSo(t *testing.T) {
	mux := tqFixture(t)
	for _, tc := range []struct {
		name      string
		query     string
		wantIDs   []string
		truncated string
	}{
		{
			name:      "limit below matches",
			query:     "limit=2",
			wantIDs:   []string{"ev-a1", "ev-a2"},
			truncated: "true",
		},
		{
			name:      "limit above matches",
			query:     "limit=20",
			wantIDs:   []string{"ev-a1", "ev-a2", "ev-a3", "ev-b1", "ev-d1", "ev-d2", "ev-d3", "ev-d4"},
			truncated: "false",
		},
		{
			name:      "limit exactly the number of matches",
			query:     "limit=8",
			wantIDs:   []string{"ev-a1", "ev-a2", "ev-a3", "ev-b1", "ev-d1", "ev-d2", "ev-d3", "ev-d4"},
			truncated: "false",
		},
		{
			name:      "limit one with q",
			query:     "q=beta&limit=1",
			wantIDs:   []string{"ev-a1"},
			truncated: "true",
		},
		{
			name:      "limit with q not truncated",
			query:     "q=beta&limit=2",
			wantIDs:   []string{"ev-a1", "ev-d1"},
			truncated: "true",
		},
		{
			name:      "q only is never truncated",
			query:     "q=beta",
			wantIDs:   []string{"ev-a1", "ev-d1", "ev-d2"},
			truncated: "false",
		},
		{
			name:      "no match at all",
			query:     "q=no-such-token&limit=3",
			wantIDs:   nil,
			truncated: "false",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?"+tc.query)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: status %d, body %s", tc.query, rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("X-Tracefall-Truncated"); got != tc.truncated {
				t.Fatalf("%s: X-Tracefall-Truncated = %q, want %q", tc.query, got, tc.truncated)
			}
			var want []string
			want = append(want, tc.wantIDs...)
			if got := tqDecodeIDs(t, rec.Body.Bytes()); !tqIDsEqual(got, want...) {
				t.Fatalf("%s matched %v, want %v", tc.query, got, want)
			}
		})
	}
}

// TestTimelineQuery_LimitBoundsAndInvalidValues pins that a malformed limit
// is a 400 with a stated range, never a silent fallback to the whole case.
func TestTimelineQuery_LimitBoundsAndInvalidValues(t *testing.T) {
	mux := tqFixture(t)
	for _, bad := range []string{"0", "-1", "abc", "1.5", "%205", "+5", "10001", "99999999999999999999", ""} {
		t.Run("limit="+bad, func(t *testing.T) {
			rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?limit="+bad)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("limit=%q: status %d, want 400 (body %s)", bad, rec.Code, rec.Body.String())
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("limit=%q: body is not a JSON error: %v (%s)", bad, err, rec.Body.String())
			}
			if !strings.Contains(body["error"], "limit") {
				t.Fatalf("limit=%q: error %q does not name the parameter", bad, body["error"])
			}
			if rec.Header().Get("X-Tracefall-Truncated") != "" {
				t.Fatalf("limit=%q: a rejected request claimed a truncation state", bad)
			}
		})
	}
	// The documented maximum itself (10000) is accepted. Written as a
	// literal so the test pins the number an analyst was told, not whatever
	// the constant happens to be.
	rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?limit="+strconv.Itoa(10000))
	if rec.Code != http.StatusOK {
		t.Fatalf("limit=MaxTimelineLimit: status %d, body %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Tracefall-Truncated"); got != "false" {
		t.Fatalf("limit=MaxTimelineLimit: X-Tracefall-Truncated = %q", got)
	}
}

// TestTimelineQuery_InvalidQueryValues pins that every request the endpoint
// cannot answer honestly is a 400 naming the parameter -- never a silent
// fallback to the whole case. Repeated parameters are refused because "the
// first one wins" is a guess about which filter the caller meant.
func TestTimelineQuery_InvalidQueryValues(t *testing.T) {
	mux := tqFixture(t)
	for _, tc := range []struct {
		name  string
		query string
		param string
	}{
		{"empty q", "q=", "q"},
		{"q with no value", "q", "q"},
		{"q too long", "q=" + strings.Repeat("a", 513), "q"},
		{"repeated q", "q=one&q=two", "q"},
		{"repeated limit", "limit=1&limit=2", "limit"},
		{"repeated collection", "collection=" + tqColA + "&collection=" + tqColB, "collection"},
		{"unknown parameter", "foo=bar", "foo"},
		{"unknown parameter beside a valid q", "q=beta&foo=bar", "foo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?"+tc.query)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s: status %d, want 400 (body %s)", tc.query, rec.Code, rec.Body.String())
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("%s: body is not a JSON error: %v (%s)", tc.query, err, rec.Body.String())
			}
			if !strings.Contains(body["error"], tc.param) {
				t.Fatalf("%s: error %q does not name %q", tc.query, body["error"], tc.param)
			}
			if rec.Header().Get("X-Tracefall-Truncated") != "" {
				t.Fatalf("%s: a rejected request claimed a truncation state", tc.query)
			}
		})
	}
	// The documented maximum q length itself is accepted (it matches
	// nothing, but it is a well-formed search).
	rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?q="+strings.Repeat("a", 512))
	if rec.Code != http.StatusOK {
		t.Fatalf("q of the documented maximum length: status %d, body %s", rec.Code, rec.Body.String())
	}
}

// TestTimelineQuery_WebClientTimelineRequest pins the dashboard's REAL
// timeline request. The web UI does not call this endpoint: internal/web/
// static/app.js builds GET /api/cases/{id}/events with q, repeated facet
// parameters, from/to, page and page_size (timelineQuery()). This test sends
// that exact shape at that route, so "reject unknown parameters on /timeline"
// is known not to break the shipped client.
func TestTimelineQuery_WebClientTimelineRequest(t *testing.T) {
	mux := tqFixture(t)
	q := url.Values{}
	q.Set("q", "wkstn-042")
	q.Add("artifact_type", "windows_event")
	q.Add("event_type", "process_start")
	q.Add("host", "WKSTN-042")
	q.Add("user", "jdoe")
	q.Add("process", "powershell.exe")
	q.Add("collection", tqColA)
	q.Add("severity", "high")
	q.Add("technique", "T1059")
	q.Set("from", "2021-04-29T00:00:00.000Z")
	q.Set("to", "2021-04-29T23:59:59.999Z")
	q.Set("page", "1")
	q.Set("page_size", "100")
	rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/events?"+q.Encode())
	if rec.Code != http.StatusOK {
		t.Fatalf("the dashboard's own timeline request was refused: status %d, body %s", rec.Code, rec.Body.String())
	}
	// And the same parameter set on /timeline, which the client does not use,
	// is refused with a message that names the endpoint's vocabulary. This is
	// the deliberate difference between the two READ views: /events has a
	// fixed filter vocabulary, /timeline has an exact streaming contract.
	rec = rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?"+q.Encode())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("/timeline accepted /events' filter vocabulary: status %d, body %s", rec.Code, rec.Body.String())
	}
}

// TestTimelineQuery_CannotCrossCaseOrCollection pins that q narrows within
// the scope the caller already had; it never becomes a way to read another
// case, or another collection of the same case.
func TestTimelineQuery_CannotCrossCaseOrCollection(t *testing.T) {
	mux := tqFixture(t)

	// A term that exists only in case B.
	rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?q=cross-case-token-ABC")
	if rec.Code != http.StatusOK {
		t.Fatalf("case A: status %d, body %s", rec.Code, rec.Body.String())
	}
	if got := tqDecodeIDs(t, rec.Body.Bytes()); len(got) != 0 {
		t.Fatalf("case A returned case B's event: %v", got)
	}
	rec = rawGet(t, mux, "/api/cases/"+tqCaseB+"/timeline?q=cross-case-token-ABC")
	if got := tqDecodeIDs(t, rec.Body.Bytes()); !tqIDsEqual(got, "ev-x1") {
		t.Fatalf("case B matched %v, want [ev-x1]", got)
	}

	// A term that exists only in col-tq-b must stay inside that collection
	// when ?collection= asks for it, and must not leak when another
	// collection is asked for.
	rec = rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?q=COLL-B-ONLY&collection="+tqColB)
	if got := tqDecodeIDs(t, rec.Body.Bytes()); !tqIDsEqual(got, "ev-b1") {
		t.Fatalf("collection-scoped q matched %v, want [ev-b1]", got)
	}
	rec = rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?q=COLL-B-ONLY&collection="+tqColA)
	if got := tqDecodeIDs(t, rec.Body.Bytes()); len(got) != 0 {
		t.Fatalf("q escaped its collection: %v", got)
	}

	// A collection id that belongs to ANOTHER case is not a read handle.
	for _, path := range []string{
		"/api/cases/" + tqCaseA + "/timeline?collection=" + tqColX,
		"/api/cases/" + tqCaseA + "/timeline?collection=" + tqColX + "&q=cross-case-token",
		"/api/cases/" + tqCaseA + "/timeline?collection=" + tqColX + "&limit=5",
	} {
		rec = rawGet(t, mux, path)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status %d, want 404 (body %s)", path, rec.Code, rec.Body.String())
		}
		if bytes.Contains(rec.Body.Bytes(), []byte("cross-case-token-ABC")) {
			t.Fatalf("%s: response leaked another case's event", path)
		}
	}

	// An id that does not exist at all keeps the old behaviour (an empty
	// stream), because an unknown collection is not evidence of anything.
	rec = rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?collection=no-such-collection")
	if rec.Code != http.StatusOK {
		t.Fatalf("unknown collection: status %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if got := tqDecodeIDs(t, rec.Body.Bytes()); len(got) != 0 {
		t.Fatalf("unknown collection returned events: %v", got)
	}
}

// TestTimelineQuery_CancelledScanStops pins the cancellation contract of the
// filtered iterator: the request context is checked before every event, so a
// cancelled request stops within the current page instead of scanning the
// whole case to the end.
//
// This is a guard on NEW code: the ctx check shipped with the filtered
// iterator itself, so this test did not have a pre-implementation RED. It is
// reported as a first-run PASS, not as a watched RED.
func TestTimelineQuery_CancelledScanStops(t *testing.T) {
	svc, _ := tqServiceFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	spec := timelineQuery{} // empty term matches every event
	seen := 0
	err := svc.forEachTimelineMatch(ctx, tqCaseA, "", spec, func(model.Event) error {
		seen++
		if seen == 3 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("scan error = %v, want context.Canceled", err)
	}
	if seen != 3 {
		t.Fatalf("scan visited %d events after cancellation at 3", seen)
	}
}

// TestTimelineQuery_ResponseStatesSearchDomain pins that a filtered answer
// says, in the response itself, what q covered and what it did not. An
// analyst must not have to read Tracefall's source to know whether a search
// looked at raw evidence.
func TestTimelineQuery_ResponseStatesSearchDomain(t *testing.T) {
	mux := tqFixture(t)
	rec := rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline?q=beta")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, body %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Tracefall-Raw-Evidence-Searched"); got != "false" {
		t.Fatalf("X-Tracefall-Raw-Evidence-Searched = %q, want false", got)
	}
	fields := rec.Header().Get("X-Tracefall-Search-Fields")
	for _, want := range []string{"command_line", "file_path", "network_dest", "dedup_hash", "timestamp", "extra.*"} {
		if !strings.Contains(fields, want) {
			t.Fatalf("X-Tracefall-Search-Fields = %q, missing %q", fields, want)
		}
	}
	// The unfiltered response is byte-for-byte the legacy one and makes no
	// search claim.
	rec = rawGet(t, mux, "/api/cases/"+tqCaseA+"/timeline")
	if got := rec.Header().Get("X-Tracefall-Search-Fields"); got != "" {
		t.Fatalf("unfiltered response has X-Tracefall-Search-Fields = %q", got)
	}
	if got := rec.Header().Get("X-Tracefall-Truncated"); got != "" {
		t.Fatalf("unfiltered response has X-Tracefall-Truncated = %q", got)
	}
}

// TestTimelineQuery_MalformedQueryStringIsRefused pins that a query string the
// server cannot parse is a 400, not a dropped filter. url.Values.Query()
// silently discards a pair it cannot parse, which would turn
// ?q=%zz into an unfiltered request that looks like a search.
func TestTimelineQuery_MalformedQueryStringIsRefused(t *testing.T) {
	mux := tqFixture(t)
	for _, raw := range []string{"q=%zz", "q=a;b", "q=%2", "limit=%zz"} {
		req := httptest.NewRequest("GET", "/api/cases/"+tqCaseA+"/timeline", nil)
		req.URL.RawQuery = raw
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("raw query %q: status %d, want 400 (body %s)", raw, rec.Code, rec.Body.String())
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("raw query %q: body is not a JSON error: %v (%s)", raw, err, rec.Body.String())
		}
		if !strings.Contains(body["error"], "query") {
			t.Fatalf("raw query %q: error %q does not name the query string", raw, body["error"])
		}
	}
}
