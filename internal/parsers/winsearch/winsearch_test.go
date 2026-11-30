package winsearch_test

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/ese/esegen"
	"tracefall/internal/model"
	"tracefall/internal/parsers/winsearch"
)

func filetimeInt64(t time.Time) int64 {
	return (t.Unix() + 11644473600) * 10000000
}

func TestWinSearch_ESEWindowsEDB(t *testing.T) {
	ts := time.Date(2026, 4, 15, 13, 0, 0, 0, time.UTC)

	tables := []esegen.Table{
		{
			Name: "SystemIndex_PropertyStore",
			Columns: []esegen.Column{
				{ID: 1, Name: "WorkId", Type: esegen.Int32},
				{ID: 2, Name: "4447-System_DateModified", Type: esegen.Int64},
				{ID: 3, Name: "4448-System_Size", Type: esegen.Int64},
				{ID: 256, Name: "3329-System_ItemUrl", Type: esegen.LongText, Codepage: 1200},
				{ID: 257, Name: "4449-System_Search_AutoSummary", Type: esegen.LongText, Codepage: 1200},
			},
			Records: []esegen.Record{
				{
					Fixed: map[uint32][]byte{
						1: esegen.Le32(42),
						2: esegen.Le64(uint64(filetimeInt64(ts))),
						3: esegen.Le64(12345),
					},
					Tagged: []esegen.Tagged{
						{ID: 256, Data: esegen.UTF16("file:C:/Users/alice/Downloads/secret_plan.docx")},
						{ID: 257, Data: esegen.UTF16("Confidential Q2 payroll export")},
					},
				},
			},
		},
	}

	dbBytes := esegen.Build(tables, esegen.Options{})
	path := filepath.Join(t.TempDir(), "Windows.edb")
	if err := os.WriteFile(path, dbBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	p := winsearch.New()
	if !p.Detect(`ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb`) {
		t.Fatal("Detect failed for Windows.edb")
	}
	if !p.ConfirmContent(dbBytes[:512]) {
		t.Fatal("ConfirmContent returned false for ESE Windows.edb")
	}

	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventSearchIndexEntry || ev.ArtifactType != model.ArtifactWindowsSearchIndex {
		t.Fatalf("unexpected types: %q / %q", ev.EventType, ev.ArtifactType)
	}
	if ev.FilePath != `C:\Users\alice\Downloads\secret_plan.docx` {
		t.Errorf("FilePath = %q", ev.FilePath)
	}
	if !ev.Timestamp.Equal(ts) {
		t.Errorf("Timestamp = %s, want %s", ev.Timestamp, ts)
	}
	if ev.Extra["item_size"] != "12345" || ev.Extra["search_summary"] != "Confidential Q2 payroll export" {
		t.Errorf("unexpected extra: %+v", ev.Extra)
	}
}

func TestWinSearch_Win11SQLiteGatherDBRecursiveCTE(t *testing.T) {
	ts := time.Date(2026, 4, 15, 15, 30, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "Windows-gather.db")

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE SystemIndex_GthrPth (Scope INTEGER, Parent INTEGER, Name TEXT);`,
		`CREATE TABLE SystemIndex_Gthr (ScopeID INTEGER, DocumentID INTEGER, FileName TEXT, LastModified INTEGER);`,
		`INSERT INTO SystemIndex_GthrPth VALUES (1, 0, 'C:');`,
		`INSERT INTO SystemIndex_GthrPth VALUES (2, 1, 'Users');`,
		`INSERT INTO SystemIndex_GthrPth VALUES (3, 2, 'alice');`,
		`INSERT INTO SystemIndex_GthrPth VALUES (4, 3, 'Staging');`,
		`INSERT INTO SystemIndex_Gthr VALUES (4, 9001, 'exfil_archive.7z', ` + int64Str(filetimeInt64(ts)) + `);`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			db.Close()
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	db.Close()

	p := winsearch.New()
	if !p.Detect(`ProgramData\Microsoft\Search\Data\Applications\Windows\Windows-gather.db`) {
		t.Fatal("Detect failed for Windows-gather.db")
	}
	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.FilePath != `C:\Users\alice\Staging\exfil_archive.7z` {
		t.Errorf("FilePath = %q, want C:\\Users\\alice\\Staging\\exfil_archive.7z", ev.FilePath)
	}
	if !ev.Timestamp.Equal(ts) {
		t.Errorf("Timestamp = %s, want %s", ev.Timestamp, ts)
	}
	if ev.Extra["search_source"] != "windows_gather_db" || ev.Extra["document_id"] != "9001" {
		t.Errorf("unexpected extra: %+v", ev.Extra)
	}
}

func int64Str(v int64) string {
	b := make([]byte, 0, 24)
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	for v > 0 {
		b = append(b, byte('0'+v%10))
		v /= 10
	}
	if neg {
		b = append(b, '-')
	}
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}
