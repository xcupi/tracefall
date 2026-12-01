package macosknowledgec

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/appleplist"
	"tracefall/internal/parsers"
)

func toMacAbs(t time.Time) float64 {
	return float64(t.UTC().Unix() - appleplist.MacEpochUnixOffset)
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()

	if p.Name() != "macosknowledgec@1" {
		t.Fatalf("Name() = %q, want macosknowledgec@1", p.Name())
	}
	if p.ArtifactType() != "macos_knowledgec" {
		t.Fatalf("ArtifactType() = %q, want macos_knowledgec", p.ArtifactType())
	}

	positives := []string{
		"Users/alice/Library/Application Support/Knowledge/knowledgeC.db",
		"/private/var/db/CoreDuet/Knowledge/knowledgeC.db",
		"private/var/mobile/Library/CoreDuet/Knowledge/KNOWLEDGEC.DB",
		`Users\bob\Library\Application Support\Knowledge\knowledgec.db`,
		"knowledgeC.db",
	}
	for _, rel := range positives {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	negatives := []string{
		"",
		"Users/alice/Library/Application Support/Knowledge/",
		"Users/alice/Library/Application Support/Knowledge/knowledgeC.db-wal",
		"Users/alice/Library/Application Support/Knowledge/knowledgeC.db-shm",
		"Users/alice/Library/Application Support/Knowledge/knowledgeC.db-journal",
		"Users/alice/Library/Application Support/Knowledge/._knowledgeC.db",
		"Users/alice/Library/Application Support/com.apple.TCC/TCC.db",
		"Users/alice/Library/Application Support/Knowledge/other.db",
	}
	for _, rel := range negatives {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	if !p.ConfirmContent([]byte("SQLite format 3\x00extra-bytes")) {
		t.Error("ConfirmContent(SQLite magic) = false, want true")
	}
	for _, hdr := range [][]byte{
		nil,
		[]byte("SQLite format 3"),
		[]byte("bplist00\x00\x00\x00\x00\x00\x00\x00\x00"),
		[]byte(`{"stream":"/app/inFocus"}`),
		[]byte("SEGB\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
	} {
		if p.ConfirmContent(hdr) {
			t.Errorf("ConfirmContent(%q) = true, want false", hdr)
		}
	}
}

func TestParseKnowledgeCFullSchema(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "knowledgeC.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}

	schema := `
	CREATE TABLE ZSOURCE (
		Z_PK INTEGER PRIMARY KEY,
		ZBUNDLEID VARCHAR,
		ZDEVICEID VARCHAR
	);
	CREATE TABLE ZSTRUCTUREDMETADATA (
		Z_PK INTEGER PRIMARY KEY,
		Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN VARCHAR,
		Z_DKDIGITALHEALTHMETADATAKEY__WEBPAGEURL VARCHAR,
		Z_DKSafariHistoryMetadataKey__URL VARCHAR,
		Z_DKAPPLICATIONACTIVITYMETADATAKEY__TITLE VARCHAR,
		Z_DKNOTIFICATIONUSAGEMETADATAKEY__IDENTIFIER VARCHAR
	);
	CREATE TABLE ZOBJECT (
		Z_PK INTEGER PRIMARY KEY,
		ZSTREAMNAME VARCHAR,
		ZVALUESTRING VARCHAR,
		ZVALUEINTEGER INTEGER,
		ZVALUEDOUBLE FLOAT,
		ZSTARTDATE TIMESTAMP,
		ZENDDATE TIMESTAMP,
		ZCREATIONDATE TIMESTAMP,
		ZUUID VARCHAR,
		ZSOURCE INTEGER,
		ZSTRUCTUREDMETADATA INTEGER
	);`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}

	t1Start := time.Date(2025, 3, 15, 10, 0, 0, 0, time.UTC)
	t1End := time.Date(2025, 3, 15, 10, 5, 30, 0, time.UTC) // 330 seconds
	t2Start := time.Date(2025, 3, 15, 10, 10, 0, 0, time.UTC)
	t2End := time.Date(2025, 3, 15, 10, 12, 0, 0, time.UTC) // 120 seconds
	t3Start := time.Date(2025, 3, 15, 10, 20, 0, 0, time.UTC)
	t3End := time.Date(2025, 3, 15, 10, 21, 0, 0, time.UTC) // 60 seconds
	t4Creation := time.Date(2025, 3, 15, 10, 30, 0, 0, time.UTC)
	t5Start := time.Date(2025, 3, 15, 10, 40, 0, 0, time.UTC)

	inserts := []string{
		`INSERT INTO ZSOURCE (Z_PK, ZBUNDLEID, ZDEVICEID) VALUES (1, 'com.apple.Terminal', 'DEVICE-UUID-0001')`,
		`INSERT INTO ZSOURCE (Z_PK, ZBUNDLEID, ZDEVICEID) VALUES (2, 'com.apple.Safari', 'DEVICE-UUID-0001')`,
		`INSERT INTO ZSTRUCTUREDMETADATA (Z_PK, Z_DKAPPLICATIONACTIVITYMETADATAKEY__TITLE) VALUES (1, 'zsh - /Users/alice')`,
		`INSERT INTO ZSTRUCTUREDMETADATA (Z_PK, Z_DKDIGITALHEALTHMETADATAKEY__WEBDOMAIN, Z_DKDIGITALHEALTHMETADATAKEY__WEBPAGEURL) VALUES (2, 'portal.example.com', 'https://alice:hunter2@portal.example.com/docs?token=supersecret123&page=4#access_token=fragsecret')`,
		`INSERT INTO ZSTRUCTUREDMETADATA (Z_PK, Z_DKSafariHistoryMetadataKey__URL, Z_DKNOTIFICATIONUSAGEMETADATAKEY__IDENTIFIER) VALUES (3, 'https://docs.example.org/item?api_key=key999&ref=ok', 'notif-42')`,
	}
	for _, q := range inserts {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}

	// Row 1: /app/inFocus
	if _, err := db.Exec(
		`INSERT INTO ZOBJECT (Z_PK, ZSTREAMNAME, ZVALUESTRING, ZSTARTDATE, ZENDDATE, ZCREATIONDATE, ZUUID, ZSOURCE, ZSTRUCTUREDMETADATA)
		 VALUES (10, '/app/inFocus', 'com.apple.Terminal', ?, ?, ?, 'uuid-10', 1, 1)`,
		toMacAbs(t1Start), toMacAbs(t1End), toMacAbs(t1End),
	); err != nil {
		t.Fatalf("insert row 1: %v", err)
	}
	// Row 2: /app/webUsage with secret credentials and query/fragment tokens
	if _, err := db.Exec(
		`INSERT INTO ZOBJECT (Z_PK, ZSTREAMNAME, ZVALUESTRING, ZSTARTDATE, ZENDDATE, ZCREATIONDATE, ZUUID, ZSOURCE, ZSTRUCTUREDMETADATA)
		 VALUES (20, '/app/webUsage', 'com.apple.Safari', ?, ?, ?, 'uuid-20', 2, 2)`,
		toMacAbs(t2Start), toMacAbs(t2End), toMacAbs(t2End),
	); err != nil {
		t.Fatalf("insert row 2: %v", err)
	}
	// Row 3: /device/isLocked
	if _, err := db.Exec(
		`INSERT INTO ZOBJECT (Z_PK, ZSTREAMNAME, ZVALUEINTEGER, ZSTARTDATE, ZENDDATE, ZCREATIONDATE, ZUUID)
		 VALUES (30, '/device/isLocked', 1, ?, ?, ?, 'uuid-30')`,
		toMacAbs(t3Start), toMacAbs(t3End), toMacAbs(t3End),
	); err != nil {
		t.Fatalf("insert row 3: %v", err)
	}
	// Row 4: /device/batteryPercentage with NULL ZSTARTDATE -> fallback to ZCREATIONDATE
	if _, err := db.Exec(
		`INSERT INTO ZOBJECT (Z_PK, ZSTREAMNAME, ZVALUEDOUBLE, ZSTARTDATE, ZENDDATE, ZCREATIONDATE, ZUUID)
		 VALUES (40, '/device/batteryPercentage', 87.5, NULL, NULL, ?, 'uuid-40')`,
		toMacAbs(t4Creation),
	); err != nil {
		t.Fatalf("insert row 4: %v", err)
	}
	// Row 5: /safari/history with URL in ZVALUESTRING and Z_DKSafariHistoryMetadataKey__URL
	if _, err := db.Exec(
		`INSERT INTO ZOBJECT (Z_PK, ZSTREAMNAME, ZVALUESTRING, ZSTARTDATE, ZSTRUCTUREDMETADATA)
		 VALUES (50, '/safari/history', 'https://files.example.net/dl?sig=sig777&id=5', ?, 3)`,
		toMacAbs(t5Start),
	); err != nil {
		t.Fatalf("insert row 5: %v", err)
	}
	// Row 6: undated record (all dates NULL)
	if _, err := db.Exec(
		`INSERT INTO ZOBJECT (Z_PK, ZSTREAMNAME, ZVALUEINTEGER)
		 VALUES (60, '/bluetooth/isConnected', 0)`,
	); err != nil {
		t.Fatalf("insert row 6: %v", err)
	}

	if err := db.Close(); err != nil {
		t.Fatalf("close sqlite: %v", err)
	}

	evPath := "Users/alice/Library/Application Support/Knowledge/knowledgeC.db"
	res, err := New().ParseWithContext(dbPath, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}

	if len(res.Events) != 6 || len(res.Raw) != 6 {
		t.Fatalf("got %d events / %d raw, want 6 / 6", len(res.Events), len(res.Raw))
	}
	if res.Coverage == nil {
		t.Fatal("Coverage is nil")
	}
	if res.Coverage.RecordsRead != 6 || res.Coverage.Mapped != 6 || res.Coverage.Unmapped != 0 || res.Coverage.Undated != 1 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	byRef := map[string]int{}
	for i, ev := range res.Events {
		byRef[ev.SourceReference] = i
		if ev.SourceReference == "" || ev.SourceReference != res.Raw[i].SourceReference {
			t.Errorf("row %d: mismatched SourceReference %q vs %q", i, ev.SourceReference, res.Raw[i].SourceReference)
		}
		if ev.User != "alice" {
			t.Errorf("row %d: User = %q, want alice", i, ev.User)
		}
		if ev.FilePath != evPath {
			t.Errorf("row %d: FilePath = %q, want %q", i, ev.FilePath, evPath)
		}
		if ev.EventType != "macos_knowledgec_entry" || ev.ArtifactType != "macos_knowledgec" || ev.Parser != "macosknowledgec@1" {
			t.Errorf("row %d: unexpected identity fields: %+v", i, ev)
		}
		if ev.Extra["claim_note"] == "" {
			t.Errorf("row %d: missing claim_note", i)
		}
		var rawMap map[string]any
		if err := json.Unmarshal([]byte(res.Raw[i].Raw), &rawMap); err != nil {
			t.Errorf("row %d: invalid Raw JSON: %v", i, err)
		}
	}

	// Verify /app/inFocus (zobject:10)
	ev1 := res.Events[byRef["zobject:10"]]
	if !ev1.Timestamp.Equal(t1Start) {
		t.Errorf("row 10 Timestamp = %v, want %v", ev1.Timestamp, t1Start)
	}
	if ev1.Extra["stream_name"] != "/app/inFocus" || ev1.Extra["bundle_id"] != "com.apple.Terminal" || ev1.Extra["device_id"] != "DEVICE-UUID-0001" {
		t.Errorf("row 10 Extra mismatch: %+v", ev1.Extra)
	}
	if ev1.Extra["duration_seconds"] != "330" || ev1.Extra["title"] != "zsh - /Users/alice" {
		t.Errorf("row 10 duration/title mismatch: %+v", ev1.Extra)
	}
	if ev1.Extra["start_time"] != "2025-03-15T10:00:00Z" || ev1.Extra["end_time"] != "2025-03-15T10:05:30Z" {
		t.Errorf("row 10 start/end_time mismatch: %+v", ev1.Extra)
	}

	// Verify /app/webUsage (zobject:20) and strict redaction in BOTH Extra and RawEvidence
	idx2 := byRef["zobject:20"]
	ev2 := res.Events[idx2]
	raw2 := res.Raw[idx2].Raw
	if !ev2.Timestamp.Equal(t2Start) {
		t.Errorf("row 20 Timestamp = %v, want %v", ev2.Timestamp, t2Start)
	}
	if ev2.Extra["web_domain"] != "portal.example.com" || ev2.NetworkDest != "portal.example.com" {
		t.Errorf("row 20 web_domain/NetworkDest mismatch: %q / %q", ev2.Extra["web_domain"], ev2.NetworkDest)
	}
	if ev2.Extra["duration_seconds"] != "120" {
		t.Errorf("row 20 duration_seconds = %q, want 120", ev2.Extra["duration_seconds"])
	}
	for _, secret := range []string{"hunter2", "supersecret123", "fragsecret"} {
		if strings.Contains(ev2.Extra["web_url"], secret) {
			t.Errorf("row 20 Extra[web_url] leaked secret %q: %s", secret, ev2.Extra["web_url"])
		}
		if strings.Contains(raw2, secret) {
			t.Errorf("row 20 RawEvidence leaked secret %q: %s", secret, raw2)
		}
	}
	if !strings.Contains(ev2.Extra["web_url"], "[REDACTED]@portal.example.com/docs?token=[REDACTED]&page=4#access_token=[REDACTED]") {
		t.Errorf("row 20 unexpected redacted web_url: %q", ev2.Extra["web_url"])
	}

	// Verify /device/isLocked (zobject:30)
	ev3 := res.Events[byRef["zobject:30"]]
	if ev3.Extra["stream_name"] != "/device/isLocked" || ev3.Extra["value_integer"] != "1" || ev3.Extra["duration_seconds"] != "60" {
		t.Errorf("row 30 Extra mismatch: %+v", ev3.Extra)
	}

	// Verify /device/batteryPercentage (zobject:40) creationTime fallback
	ev4 := res.Events[byRef["zobject:40"]]
	if !ev4.Timestamp.Equal(t4Creation) {
		t.Errorf("row 40 Timestamp = %v, want fallback creationTime %v", ev4.Timestamp, t4Creation)
	}
	if ev4.Extra["value_double"] != "87.5" {
		t.Errorf("row 40 value_double = %q, want 87.5", ev4.Extra["value_double"])
	}

	// Verify /safari/history (zobject:50) redaction in both ZVALUESTRING and Z_DKSafariHistoryMetadataKey__URL
	idx5 := byRef["zobject:50"]
	ev5 := res.Events[idx5]
	raw5 := res.Raw[idx5].Raw
	for _, secret := range []string{"sig777", "key999"} {
		if strings.Contains(ev5.Extra["value_string"], secret) || strings.Contains(ev5.Extra["web_url"], secret) || strings.Contains(raw5, secret) {
			t.Errorf("row 50 leaked secret %q: extra=%+v raw=%s", secret, ev5.Extra, raw5)
		}
	}
	if ev5.Extra["title"] != "notif-42" {
		t.Errorf("row 50 fallback title = %q, want notif-42", ev5.Extra["title"])
	}

	// Verify undated row (zobject:60)
	ev6 := res.Events[byRef["zobject:60"]]
	if !ev6.Timestamp.IsZero() {
		t.Errorf("row 60 Timestamp = %v, want zero", ev6.Timestamp)
	}
	if ev6.Extra["value_integer"] != "0" {
		t.Errorf("row 60 value_integer = %q, want 0", ev6.Extra["value_integer"])
	}
}

func TestParseKnowledgeCMinimalSchema(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "knowledgeC.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := db.Exec(`
		CREATE TABLE ZOBJECT (ZSTREAMNAME TEXT, ZVALUESTRING TEXT, ZSTARTDATE REAL);
		INSERT INTO ZOBJECT VALUES ('/app/usage', 'com.apple.Notes', 750000000.0);
	`); err != nil {
		t.Fatalf("seed minimal db: %v", err)
	}
	db.Close()

	res, err := New().Parse(dbPath)
	if err != nil {
		t.Fatalf("Parse minimal schema failed: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	wantTS := appleplist.MacAbsoluteTime(750000000.0)
	if !ev.Timestamp.Equal(wantTS) {
		t.Errorf("Timestamp = %v, want %v", ev.Timestamp, wantTS)
	}
	if ev.Extra["bundle_id"] != "com.apple.Notes" {
		t.Errorf("bundle_id fallback = %q, want com.apple.Notes", ev.Extra["bundle_id"])
	}
}

func TestParseKnowledgeCWALRecovery(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "knowledgeC.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := db.Exec(`PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;`); err != nil {
		t.Fatalf("enable WAL: %v", err)
	}
	if _, err := db.Exec(`
		CREATE TABLE ZOBJECT (
			Z_PK INTEGER PRIMARY KEY,
			ZSTREAMNAME VARCHAR,
			ZVALUESTRING VARCHAR,
			ZSTARTDATE FLOAT
		);
		INSERT INTO ZOBJECT VALUES (1, '/app/inFocus', 'com.apple.Finder', 760000000.0);
	`); err != nil {
		t.Fatalf("insert base row: %v", err)
	}

	// Copy the active DB + -wal (without -shm) into an isolated evidence directory
	// while the writer still holds the connection open so the row lives in -wal.
	evDir := t.TempDir()
	evDB := filepath.Join(evDir, "knowledgeC.db")
	for _, suffix := range []string{"", "-wal"} {
		data, rerr := os.ReadFile(dbPath + suffix)
		if rerr != nil {
			db.Close()
			t.Fatalf("read %s: %v", dbPath+suffix, rerr)
		}
		if werr := os.WriteFile(evDB+suffix, data, 0o600); werr != nil {
			db.Close()
			t.Fatalf("write %s: %v", evDB+suffix, werr)
		}
	}
	db.Close()

	// Ensure -wal exists and -shm does not exist in evidence directory.
	if st, err := os.Stat(evDB + "-wal"); err != nil || st.Size() == 0 {
		t.Fatalf("expected non-empty -wal file in evidence dir: err=%v", err)
	}

	res, err := New().ParseWithContext(evDB, parsers.ParseContext{
		EvidencePath: "Users/carol/Library/Application Support/Knowledge/knowledgeC.db",
	})
	if err != nil {
		t.Fatalf("ParseWithContext with WAL failed: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events from WAL DB, want 1", len(res.Events))
	}
	if res.Events[0].Extra["bundle_id"] != "com.apple.Finder" {
		t.Errorf("WAL recovered bundle_id = %q, want com.apple.Finder", res.Events[0].Extra["bundle_id"])
	}
	// Verify original evidence directory was not mutated with a new -shm file.
	if _, err := os.Stat(evDB + "-shm"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("parser modified original evidence directory by creating -shm")
	}
}

func TestParseKnowledgeCRejectsInvalidDBs(t *testing.T) {
	dir := t.TempDir()

	// 1. Non-SQLite file
	txtPath := filepath.Join(dir, "not_sqlite.db")
	if err := os.WriteFile(txtPath, []byte("plain text not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New().Parse(txtPath); !errors.Is(err, ErrNotSQLite) {
		t.Errorf("non-SQLite err = %v, want ErrNotSQLite", err)
	}

	// 2. Unrelated SQLite DB (missing ZOBJECT)
	otherPath := filepath.Join(dir, "other.db")
	db, err := sql.Open("sqlite", otherPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE access (service TEXT, client TEXT)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := New().Parse(otherPath); !errors.Is(err, ErrNotKnowledgeCDB) {
		t.Errorf("unrelated SQLite err = %v, want ErrNotKnowledgeCDB", err)
	}

	// 3. ZOBJECT table lacking ZSTREAMNAME
	noStreamPath := filepath.Join(dir, "nostream.db")
	db2, err := sql.Open("sqlite", noStreamPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db2.Exec(`CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZVALUESTRING TEXT)`); err != nil {
		t.Fatal(err)
	}
	db2.Close()
	if _, err := New().Parse(noStreamPath); !errors.Is(err, ErrNotKnowledgeCDB) {
		t.Errorf("ZOBJECT without ZSTREAMNAME err = %v, want ErrNotKnowledgeCDB", err)
	}
}

func TestParseKnowledgeCRowCap(t *testing.T) {
	orig := maxRows
	maxRows = 2
	t.Cleanup(func() { maxRows = orig })

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "knowledgeC.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZSTREAMNAME TEXT, ZSTARTDATE REAL)`); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 4; i++ {
		if _, err := db.Exec(`INSERT INTO ZOBJECT VALUES (?, '/app/inFocus', ?)`, i, 750000000.0+float64(i*10)); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	res, err := New().Parse(dbPath)
	if err != nil {
		t.Fatalf("Parse with row cap failed: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}
	if !res.Coverage.LimitReached || len(res.Coverage.Notes) == 0 {
		t.Errorf("expected LimitReached=true and note, got %+v", res.Coverage)
	}
}
