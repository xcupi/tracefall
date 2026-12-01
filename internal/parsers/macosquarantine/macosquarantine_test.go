package macosquarantine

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

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func toMacAbsoluteTime(t time.Time) float64 {
	return float64(t.UTC().Unix()-macEpochOffset) + float64(t.UTC().Nanosecond())/1e9
}

func buildTestQuarantineDB(t *testing.T, dir string, walMode bool) string {
	t.Helper()
	dbPath := filepath.Join(dir, "com.apple.LaunchServices.QuarantineEventsV2")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if walMode {
		if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;`); err != nil {
			t.Fatalf("enable wal: %v", err)
		}
	}

	schema := `CREATE TABLE LSQuarantineEvent (
		LSQuarantineEventIdentifier TEXT PRIMARY KEY NOT NULL,
		LSQuarantineTimeStamp REAL,
		LSQuarantineAgentBundleIdentifier TEXT,
		LSQuarantineAgentName TEXT,
		LSQuarantineDataURLString TEXT,
		LSQuarantineSenderName TEXT,
		LSQuarantineSenderAddress TEXT,
		LSQuarantineTypeNumber INTEGER,
		LSQuarantineOriginTitle TEXT,
		LSQuarantineOriginURLString TEXT,
		LSQuarantineOriginAlias BLOB
	);`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("create LSQuarantineEvent table: %v", err)
	}

	t1 := time.Date(2025, 5, 10, 14, 22, 0, 0, time.UTC)
	t2 := time.Date(2025, 5, 10, 15, 45, 30, 500_000_000, time.UTC)

	// Row 1: undated (NULL timestamp)
	if _, err := db.Exec(
		`INSERT INTO LSQuarantineEvent (
			LSQuarantineEventIdentifier, LSQuarantineTimeStamp, LSQuarantineAgentBundleIdentifier,
			LSQuarantineAgentName, LSQuarantineDataURLString, LSQuarantineTypeNumber, LSQuarantineOriginURLString
		) VALUES (?, NULL, ?, ?, ?, ?, ?)`,
		"EVT-0000-UNDATED",
		"com.apple.Safari",
		"Safari",
		"https://downloads.example.com/archive/readme.sh",
		0,
		"https://downloads.example.com/index.html",
	); err != nil {
		t.Fatalf("insert undated row: %v", err)
	}

	// Row 2: raw-IP .dmg download
	if _, err := db.Exec(
		`INSERT INTO LSQuarantineEvent (
			LSQuarantineEventIdentifier, LSQuarantineTimeStamp, LSQuarantineAgentBundleIdentifier,
			LSQuarantineAgentName, LSQuarantineDataURLString, LSQuarantineTypeNumber,
			LSQuarantineOriginTitle, LSQuarantineOriginURLString
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"EVT-0001-DMG",
		toMacAbsoluteTime(t1),
		"com.google.Chrome",
		"Google Chrome",
		"https://198.51.100.42:8443/stage/Installer.dmg?dl=1",
		0,
		"Software Update Portal",
		"https://portal.example.com/update",
	); err != nil {
		t.Fatalf("insert dmg row: %v", err)
	}

	// Row 3: email attachment (no data_url, fallback host from origin_url)
	if _, err := db.Exec(
		`INSERT INTO LSQuarantineEvent (
			LSQuarantineEventIdentifier, LSQuarantineTimeStamp, LSQuarantineAgentBundleIdentifier,
			LSQuarantineAgentName, LSQuarantineDataURLString, LSQuarantineSenderName,
			LSQuarantineSenderAddress, LSQuarantineTypeNumber, LSQuarantineOriginTitle, LSQuarantineOriginURLString
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"EVT-0002-EMAIL",
		toMacAbsoluteTime(t2),
		"com.apple.mail",
		"Mail",
		"",
		"Finance Desk",
		"billing@example.org",
		2,
		"Q2 Invoice",
		"https://mail.example.org/messages/42",
	); err != nil {
		t.Fatalf("insert email row: %v", err)
	}

	return dbPath
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()

	shouldMatch := []string{
		"Users/alice/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
		"/Users/alice/Library/Preferences/com.apple.launchservices.quarantineeventsv2",
		"com.apple.LaunchServices.QuarantineEventsV2",
		"exports/host1_QuarantineEventsV2.sqlite",
	}
	for _, rel := range shouldMatch {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	shouldReject := []string{
		"Users/alice/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2-wal",
		"Users/alice/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2-shm",
		"Users/alice/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2-journal",
		"Library/Application Support/com.apple.TCC/TCC.db",
		"",
	}
	for _, rel := range shouldReject {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	if !p.ConfirmContent([]byte("SQLite format 3\x00extra")) {
		t.Error("ConfirmContent rejected valid SQLite header")
	}
	if p.ConfirmContent([]byte("not-sqlite")) {
		t.Error("ConfirmContent accepted non-SQLite header")
	}
}

func TestParseQuarantineEventsAndMacAbsoluteTime(t *testing.T) {
	dir := t.TempDir()
	dbPath := buildTestQuarantineDB(t, dir, false)

	res, err := New().ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "/Users/alice/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
	})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if len(res.Events) != 3 || len(res.Raw) != 3 {
		t.Fatalf("got %d events / %d raw, want 3 each", len(res.Events), len(res.Raw))
	}
	if res.Coverage == nil || res.Coverage.RecordsRead != 3 || res.Coverage.Mapped != 3 || res.Coverage.Undated != 1 {
		t.Errorf("unexpected coverage: %+v", res.Coverage)
	}

	for i := range res.Events {
		if res.Events[i].SourceReference == "" || res.Events[i].SourceReference != res.Raw[i].SourceReference {
			t.Errorf("event[%d] SourceReference %q != Raw %q", i, res.Events[i].SourceReference, res.Raw[i].SourceReference)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(res.Raw[i].Raw), &obj); err != nil {
			t.Errorf("raw[%d] invalid JSON: %v", i, err)
		}
	}

	// Row 0: undated row (NULL sorts first in SQLite ASC)
	e0 := res.Events[0]
	if !e0.Timestamp.IsZero() {
		t.Errorf("e0.Timestamp = %v, want zero time", e0.Timestamp)
	}
	if e0.Extra["download_filename"] != "readme.sh" || e0.Extra["download_ext"] != ".sh" {
		t.Errorf("e0 filename/ext = %q/%q", e0.Extra["download_filename"], e0.Extra["download_ext"])
	}

	// Row 1: exact Mac Absolute Time (2025-05-10T14:22:00Z) + raw-IP .dmg download
	e1 := res.Events[1]
	wantT1 := time.Date(2025, 5, 10, 14, 22, 0, 0, time.UTC)
	if !e1.Timestamp.Equal(wantT1) {
		t.Errorf("e1.Timestamp = %v, want %v", e1.Timestamp, wantT1)
	}
	if e1.User != "alice" ||
		e1.ArtifactType != model.ArtifactMacOSQuarantine ||
		e1.EventType != model.EventMacOSQuarantineEvent ||
		e1.Parser != "macosquarantine@1" {
		t.Errorf("unexpected e1 identity: user=%q art=%q type=%q parser=%q", e1.User, e1.ArtifactType, e1.EventType, e1.Parser)
	}
	if e1.FilePath != "/Users/alice/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2" {
		t.Errorf("e1.FilePath = %q", e1.FilePath)
	}
	if e1.NetworkDest != "198.51.100.42" || e1.NetworkDestPort != 8443 {
		t.Errorf("e1.NetworkDest = %q:%d, want 198.51.100.42:8443", e1.NetworkDest, e1.NetworkDestPort)
	}
	if e1.Extra["event_identifier"] != "EVT-0001-DMG" ||
		e1.Extra["agent_bundle_id"] != "com.google.Chrome" ||
		e1.Extra["agent_name"] != "Google Chrome" ||
		e1.Extra["quarantine_type"] != "0" ||
		e1.Extra["quarantine_type_label"] != "web_download" ||
		e1.Extra["download_host"] != "198.51.100.42" ||
		e1.Extra["download_filename"] != "Installer.dmg" ||
		e1.Extra["download_ext"] != ".dmg" ||
		e1.Extra["origin_title"] != "Software Update Portal" ||
		e1.Extra["claim_note"] != claimNote {
		t.Errorf("unexpected e1.Extra: %+v", e1.Extra)
	}

	// Row 2: email attachment with fractional Mac Absolute Time and origin_url host fallback
	e2 := res.Events[2]
	wantT2 := time.Date(2025, 5, 10, 15, 45, 30, 500_000_000, time.UTC)
	if !e2.Timestamp.Equal(wantT2) {
		t.Errorf("e2.Timestamp = %v, want %v", e2.Timestamp, wantT2)
	}
	if e2.NetworkDest != "mail.example.org" || e2.Extra["download_host"] != "mail.example.org" {
		t.Errorf("e2 host fallback = %q/%q, want mail.example.org", e2.NetworkDest, e2.Extra["download_host"])
	}
	if e2.Extra["quarantine_type"] != "2" ||
		e2.Extra["quarantine_type_label"] != "email_attachment" ||
		e2.Extra["sender_name"] != "Finance Desk" ||
		e2.Extra["sender_address"] != "billing@example.org" {
		t.Errorf("unexpected e2 email metadata: %+v", e2.Extra)
	}
}

func TestURLSecretRedaction(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "com.apple.LaunchServices.QuarantineEventsV2")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE LSQuarantineEvent (
		LSQuarantineEventIdentifier TEXT PRIMARY KEY,
		LSQuarantineTimeStamp REAL,
		LSQuarantineAgentBundleIdentifier TEXT,
		LSQuarantineAgentName TEXT,
		LSQuarantineDataURLString TEXT,
		LSQuarantineTypeNumber INTEGER,
		LSQuarantineOriginURLString TEXT
	);`)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}

	dataURL := "https://jdoe:SuperSecretPass99@203.0.113.10:4443/drop/update.pkg?token=tok_secret_123&access_token=acc_999&sig=sig_abc&X-Amz-Signature=amzsig_val&X-Amz-Security-Token=amztok_val&sas=sv2024secret&keep=ok"
	originURL := "https://admin:hunter2pwd@files.example.net/dl?api_key=k_secret&apikey=ak_secret&key=rawkey_val&password=pw_secret&passwd=pwd_secret&secret=topsec_val&auth=bearer_val&session=sess_val&jwt=eyJsecret_val&signature=sig_long_val"

	t1 := time.Date(2025, 5, 10, 14, 22, 0, 0, time.UTC)
	_, err = db.Exec(
		`INSERT INTO LSQuarantineEvent VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"EVT-SECRET-1", toMacAbsoluteTime(t1), "com.apple.Safari", "Safari", dataURL, 0, originURL,
	)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "Users/alice/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
	})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1 each", len(res.Events), len(res.Raw))
	}

	ev := res.Events[0]
	raw := res.Raw[0].Raw

	if !strings.Contains(ev.Extra["data_url"], "https://[REDACTED]@203.0.113.10:4443/drop/update.pkg") {
		t.Errorf("data_url userinfo not redacted as expected: %q", ev.Extra["data_url"])
	}
	if !strings.Contains(ev.Extra["data_url"], "keep=ok") {
		t.Errorf("data_url lost non-sensitive query param: %q", ev.Extra["data_url"])
	}
	if !strings.Contains(ev.Extra["data_url"], "token=[REDACTED]") || !strings.Contains(ev.Extra["data_url"], "X-Amz-Signature=[REDACTED]") {
		t.Errorf("data_url missing query redaction placeholders: %q", ev.Extra["data_url"])
	}
	if !strings.Contains(ev.Extra["origin_url"], "https://[REDACTED]@files.example.net/dl") {
		t.Errorf("origin_url userinfo not redacted as expected: %q", ev.Extra["origin_url"])
	}

	// Host, port, filename, and extension must still be extracted cleanly after userinfo redaction.
	if ev.NetworkDest != "203.0.113.10" || ev.NetworkDestPort != 4443 ||
		ev.Extra["download_host"] != "203.0.113.10" ||
		ev.Extra["download_filename"] != "update.pkg" ||
		ev.Extra["download_ext"] != ".pkg" {
		t.Errorf("metadata extraction after redaction failed: dest=%q:%d extra=%+v", ev.NetworkDest, ev.NetworkDestPort, ev.Extra)
	}

	// Verify zero secret leakage in BOTH Event.Extra and RawEvidence.
	forbidden := []string{
		"jdoe", "SuperSecretPass99", "tok_secret_123", "acc_999", "sig_abc",
		"amzsig_val", "amztok_val", "sv2024secret",
		"admin", "hunter2pwd", "k_secret", "ak_secret", "rawkey_val",
		"pw_secret", "pwd_secret", "topsec_val", "bearer_val", "sess_val",
		"eyJsecret_val", "sig_long_val",
	}
	for _, secret := range forbidden {
		if strings.Contains(raw, secret) {
			t.Errorf("secret %q leaked into RawEvidence: %s", secret, raw)
		}
		for k, v := range ev.Extra {
			if strings.Contains(v, secret) {
				t.Errorf("secret %q leaked into Event.Extra[%s]: %q", secret, k, v)
			}
		}
	}
}

func TestParseWALSidecarRecovery(t *testing.T) {
	dir := t.TempDir()
	dbPath := buildTestQuarantineDB(t, dir, true)

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	tWAL := time.Date(2025, 5, 11, 9, 0, 0, 0, time.UTC)
	if _, err := db.Exec(
		`INSERT INTO LSQuarantineEvent (
			LSQuarantineEventIdentifier, LSQuarantineTimeStamp, LSQuarantineAgentBundleIdentifier,
			LSQuarantineAgentName, LSQuarantineDataURLString, LSQuarantineTypeNumber
		) VALUES (?, ?, ?, ?, ?, ?)`,
		"EVT-0003-WAL", toMacAbsoluteTime(tWAL), "com.apple.Safari", "Safari",
		"https://192.0.2.55/payload/wal_drop.pkg", 0,
	); err != nil {
		db.Close()
		t.Fatal(err)
	}

	copyDir := t.TempDir()
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(dbPath + suffix)
		if err != nil {
			db.Close()
			t.Fatalf("read %s: %v", suffix, err)
		}
		if err := os.WriteFile(filepath.Join(copyDir, "com.apple.LaunchServices.QuarantineEventsV2"+suffix), data, 0o600); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	db.Close()

	res, err := New().Parse(filepath.Join(copyDir, "com.apple.LaunchServices.QuarantineEventsV2"))
	if err != nil {
		t.Fatalf("Parse with WAL sidecar failed: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("got %d events, want 4 (including uncheckpointed WAL row)", len(res.Events))
	}
	last := res.Events[3]
	if last.Extra["event_identifier"] != "EVT-0003-WAL" ||
		last.NetworkDest != "192.0.2.55" ||
		last.Extra["download_filename"] != "wal_drop.pkg" {
		t.Errorf("missing WAL row: dest=%q extra=%+v", last.NetworkDest, last.Extra)
	}
}

func TestParseRowCapAndErrorHandling(t *testing.T) {
	t.Run("enforces maxRows cap", func(t *testing.T) {
		orig := maxRows
		maxRows = 2
		defer func() { maxRows = orig }()

		dir := t.TempDir()
		dbPath := buildTestQuarantineDB(t, dir, false)
		res, err := New().Parse(dbPath)
		if err != nil {
			t.Fatalf("Parse failed: %v", err)
		}
		if len(res.Events) != 2 {
			t.Fatalf("got %d events, want 2", len(res.Events))
		}
		if res.Coverage == nil || !res.Coverage.LimitReached {
			t.Errorf("expected LimitReached=true, got %+v", res.Coverage)
		}
	})

	t.Run("rejects non-SQLite file", func(t *testing.T) {
		dir := t.TempDir()
		bad := filepath.Join(dir, "com.apple.LaunchServices.QuarantineEventsV2")
		if err := os.WriteFile(bad, []byte("plain text file"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New().Parse(bad); !errors.Is(err, ErrNotSQLite) {
			t.Errorf("err = %v, want ErrNotSQLite", err)
		}
	})

	t.Run("rejects unrelated SQLite DB without LSQuarantineEvent", func(t *testing.T) {
		dir := t.TempDir()
		otherPath := filepath.Join(dir, "com.apple.LaunchServices.QuarantineEventsV2")
		db, err := sql.Open("sqlite", otherPath)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = db.Exec(`CREATE TABLE unrelated (id INTEGER PRIMARY KEY)`)
		db.Close()
		if _, err := New().Parse(otherPath); !errors.Is(err, ErrNotQuarantineDB) {
			t.Errorf("err = %v, want ErrNotQuarantineDB", err)
		}
	})
}
