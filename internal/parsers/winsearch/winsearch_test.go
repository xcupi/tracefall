package winsearch_test

import (
	"database/sql"
	"encoding/binary"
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

func TestParseWin11PropertyStoreEAV(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Windows.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	ts := time.Date(2025, 3, 14, 9, 30, 0, 0, time.UTC)
	ft := uint64(filetimeInt64(ts))
	ftBlob := []byte{
		byte(ft), byte(ft >> 8), byte(ft >> 16), byte(ft >> 24),
		byte(ft >> 32), byte(ft >> 40), byte(ft >> 48), byte(ft >> 56),
	}
	szBlob := []byte{0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00} // 4096

	stmts := []string{
		`CREATE TABLE SystemIndex_1_PropertyStore_Metadata (Id INTEGER PRIMARY KEY, Name TEXT);`,
		`CREATE TABLE SystemIndex_1_PropertyStore (WorkId INTEGER, ColumnId INTEGER, Value BLOB);`,
		`INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES (33, 'System.ItemPathDisplay');`,
		`INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES (39, 'System.ItemUrl');`,
		`INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES (304, 'System.Search.AutoSummary');`,
		`INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES (444, 'System.Size');`,
		`INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES (449, 'System.DateModified');`,
		`INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES (575, 'System.ItemType');`,
		`INSERT INTO SystemIndex_1_PropertyStore VALUES (42, 33, 'C:\Users\analyst\Downloads\staging_tool.zip');`,
		`INSERT INTO SystemIndex_1_PropertyStore VALUES (42, 39, 'file:C:/Users/analyst/Downloads/staging_tool.zip');`,
		`INSERT INTO SystemIndex_1_PropertyStore VALUES (42, 304, 'deployment helper archive');`,
		`INSERT INTO SystemIndex_1_PropertyStore VALUES (42, 575, '.zip');`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			db.Close()
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	if _, err := db.Exec(`INSERT INTO SystemIndex_1_PropertyStore VALUES (42, 444, ?)`, szBlob); err != nil {
		db.Close()
		t.Fatalf("insert size: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO SystemIndex_1_PropertyStore VALUES (42, 449, ?)`, ftBlob); err != nil {
		db.Close()
		t.Fatalf("insert date: %v", err)
	}
	db.Close()

	res, err := winsearch.New().Parse(path)
	if err != nil {
		t.Fatalf("Parse EAV Windows.db: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.FilePath != `C:\Users\analyst\Downloads\staging_tool.zip` {
		t.Errorf("FilePath = %q", ev.FilePath)
	}
	if !ev.Timestamp.Equal(ts) {
		t.Errorf("Timestamp = %s, want %s", ev.Timestamp, ts)
	}
	if ev.Extra["item_size"] != "4096" || ev.Extra["search_source"] != "windows_db_eav" {
		t.Errorf("unexpected extra: %+v", ev.Extra)
	}

	// Verify minimal Windows-gather.db with only SystemIndex_GthrAppOwner succeeds cleanly.
	gPath := filepath.Join(dir, "Windows-gather.db")
	gdb, err := sql.Open("sqlite", gPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gdb.Exec(`CREATE TABLE SystemIndex_GthrAppOwner (OwnerId INTEGER, UserSid TEXT, AppUserModelId TEXT);`); err != nil {
		gdb.Close()
		t.Fatal(err)
	}
	gdb.Close()
	gres, err := winsearch.New().Parse(gPath)
	if err != nil {
		t.Fatalf("Parse minimal Windows-gather.db: %v", err)
	}
	if len(gres.Events) != 0 {
		t.Errorf("expected 0 events for empty gather DB, got %d", len(gres.Events))
	}
}

func TestParseWin11GatherDB_CustomCollationAndBlobTimestamp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Windows-gather.db")

	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	schema := `
CREATE TABLE SystemIndex_GthrPth (
	Scope INTEGER PRIMARY KEY,
	Parent INTEGER,
	Name TEXT
);
CREATE TABLE SystemIndex_Gthr (
	ScopeID INTEGER NOT NULL,
	FileName TEXT,
	DocumentID INTEGER NOT NULL,
	LastModified BLOB
);
INSERT INTO SystemIndex_GthrPth VALUES (1, 0, 'C:');
INSERT INTO SystemIndex_GthrPth VALUES (2, 1, 'Users');
INSERT INTO SystemIndex_GthrPth VALUES (3, 2, 'analyst');
`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		t.Fatalf("create gather schema: %v", err)
	}
	ts := time.Date(2025, 3, 20, 14, 15, 16, 0, time.UTC)
	ft := uint64(ts.Unix()+11644473600) * 10_000_000
	var ftBlob [8]byte
	binary.LittleEndian.PutUint64(ftBlob[:], ft)
	if _, err := db.Exec(`INSERT INTO SystemIndex_Gthr VALUES (3, 'report.docx', 42, ?)`, ftBlob[:]); err != nil {
		db.Close()
		t.Fatalf("insert gather row: %v", err)
	}
	// Inject a Windows-style custom locale collation into sqlite_master DDL
	// without registering it in the driver first, proving the parser discovers
	// and registers custom collations dynamically before querying.
	if _, err := db.Exec(`PRAGMA writable_schema = ON`); err != nil {
		db.Close()
		t.Fatalf("writable_schema: %v", err)
	}
	if _, err := db.Exec(`UPDATE sqlite_master SET sql = 'CREATE TABLE SystemIndex_Gthr (ScopeID INTEGER NOT NULL, FileName TEXT COLLATE "UNICODE_de-DE_LINGUISTIC_IGNORECASE", DocumentID INTEGER NOT NULL, LastModified BLOB)' WHERE name = 'SystemIndex_Gthr'`); err != nil {
		db.Close()
		t.Fatalf("inject custom collation: %v", err)
	}
	if _, err := db.Exec(`PRAGMA writable_schema = OFF`); err != nil {
		db.Close()
		t.Fatalf("writable_schema off: %v", err)
	}
	db.Close()

	res, err := winsearch.New().Parse(path)
	if err != nil {
		t.Fatalf("Parse gather DB with custom collation + blob timestamp: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.FilePath != `C:\Users\analyst\report.docx` {
		t.Errorf("FilePath = %q, want C:\\Users\\analyst\\report.docx", ev.FilePath)
	}
	if !ev.Timestamp.Equal(ts) {
		t.Errorf("Timestamp = %s, want %s", ev.Timestamp, ts)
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
