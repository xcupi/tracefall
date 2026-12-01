package macostcc

import (
	"database/sql"
	"encoding/base64"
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

func buildModernTCCDB(t *testing.T, dir string, walMode bool) string {
	t.Helper()
	dbPath := filepath.Join(dir, "TCC.db")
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

	schema := `CREATE TABLE access (
		service TEXT NOT NULL,
		client TEXT NOT NULL,
		client_type INTEGER NOT NULL,
		auth_value INTEGER NOT NULL,
		auth_reason INTEGER NOT NULL,
		auth_version INTEGER NOT NULL,
		csreq BLOB,
		policy_id INTEGER,
		indirect_object_identifier_type INTEGER,
		indirect_object_identifier TEXT NOT NULL DEFAULT 'UNUSED',
		indirect_object_code_identity BLOB,
		flags INTEGER,
		last_modified INTEGER NOT NULL DEFAULT 0
	);`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("create access table: %v", err)
	}

	t1 := time.Date(2025, 5, 10, 12, 0, 0, 0, time.UTC).Unix()
	t2 := time.Date(2025, 5, 10, 13, 30, 0, 0, time.UTC).Unix()
	t3 := time.Date(2025, 5, 11, 8, 15, 0, 0, time.UTC).Unix()
	csreqBlob := []byte{0xfa, 0xde, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x0c, 0xde, 0xad, 0xbe, 0xef}

	// Row 1 (undated: last_modified = 0): denied by user_set
	if _, err := db.Exec(
		`INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, policy_id, indirect_object_identifier_type, indirect_object_identifier, flags, last_modified)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"kTCCServiceCamera", "com.example.deniedapp", 0, 0, 3, 1, nil, nil, nil, "UNUSED", 0, 0,
	); err != nil {
		t.Fatalf("insert row 1: %v", err)
	}

	// Row 2: direct DB insert (auth_reason=0, empty csreq, absolute path client_type=1)
	if _, err := db.Exec(
		`INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, policy_id, indirect_object_identifier_type, indirect_object_identifier, flags, last_modified)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"kTCCServiceSystemPolicyAllFiles", "/usr/local/bin/helper", 1, 2, 0, 1, nil, nil, nil, "UNUSED", 0, t1,
	); err != nil {
		t.Fatalf("insert row 2: %v", err)
	}

	// Row 3: normal user_consent with binary csreq and non-UNUSED indirect_object_identifier
	if _, err := db.Exec(
		`INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, policy_id, indirect_object_identifier_type, indirect_object_identifier, flags, last_modified)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"kTCCServiceAppleEvents", "com.apple.Terminal", 0, 2, 2, 1, csreqBlob, nil, 0, "com.apple.finder", 1, t2,
	); err != nil {
		t.Fatalf("insert row 3: %v", err)
	}

	// Row 4: MDM policy limited grant
	if _, err := db.Exec(
		`INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, policy_id, indirect_object_identifier_type, indirect_object_identifier, flags, last_modified)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"kTCCServicePhotos", "com.example.editor", 0, 3, 6, 1, csreqBlob[:4], 42, nil, "UNUSED", 2, t3,
	); err != nil {
		t.Fatalf("insert row 4: %v", err)
	}

	return dbPath
}

func buildLegacyMojaveTCCDB(t *testing.T, dir string) string {
	t.Helper()
	dbPath := filepath.Join(dir, "TCC.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	schema := `CREATE TABLE access (
		service TEXT NOT NULL,
		client TEXT NOT NULL,
		client_type INTEGER NOT NULL,
		allowed INTEGER NOT NULL,
		prompt_count INTEGER NOT NULL,
		csreq BLOB,
		policy_id INTEGER,
		indirect_object_identifier TEXT DEFAULT 'UNUSED',
		last_modified INTEGER DEFAULT 0
	);`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("create legacy access table: %v", err)
	}

	t1 := time.Date(2019, 10, 5, 9, 0, 0, 0, time.UTC).Unix()
	t2 := time.Date(2019, 10, 5, 10, 0, 0, 0, time.UTC).Unix()

	if _, err := db.Exec(
		`INSERT INTO access (service, client, client_type, allowed, prompt_count, csreq, policy_id, indirect_object_identifier, last_modified)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"kTCCServiceAccessibility", "/usr/bin/osascript", 1, 1, 1, nil, nil, "UNUSED", t1,
	); err != nil {
		t.Fatalf("insert legacy row 1: %v", err)
	}
	if _, err := db.Exec(
		`INSERT INTO access (service, client, client_type, allowed, prompt_count, csreq, policy_id, indirect_object_identifier, last_modified)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"kTCCServiceMicrophone", "com.example.recorder", 0, 0, 2, []byte{0x01, 0x02, 0x03}, nil, "UNUSED", t2,
	); err != nil {
		t.Fatalf("insert legacy row 2: %v", err)
	}
	return dbPath
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()

	shouldMatch := []string{
		"Library/Application Support/com.apple.TCC/TCC.db",
		"/Users/alice/Library/Application Support/com.apple.TCC/TCC.db",
		"Users/alice/Library/Application Support/com.apple.TCC/tcc.db",
		"TCC.db",
		`Macintosh HD\Library\Application Support\com.apple.TCC\TCC.DB`,
	}
	for _, rel := range shouldMatch {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	shouldReject := []string{
		"Library/Application Support/com.apple.TCC/TCC.db-wal",
		"Library/Application Support/com.apple.TCC/TCC.db-shm",
		"Library/Application Support/com.apple.TCC/TCC.db-journal",
		"Users/alice/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
		"other_tcc.db",
		"",
	}
	for _, rel := range shouldReject {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	if !p.ConfirmContent([]byte("SQLite format 3\x00rest of header")) {
		t.Error("ConfirmContent rejected valid SQLite 3 magic")
	}
	if p.ConfirmContent([]byte("SQLite format 3")) {
		t.Error("ConfirmContent accepted truncated magic missing NUL")
	}
	if p.ConfirmContent([]byte("bplist00not-sqlite")) {
		t.Error("ConfirmContent accepted non-SQLite header")
	}
}

func TestParseModernTCCSchema(t *testing.T) {
	dir := t.TempDir()
	dbPath := buildModernTCCDB(t, dir, false)

	// User-scoped TCC.db
	res, err := New().ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "/Users/alice/Library/Application Support/com.apple.TCC/TCC.db",
	})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if len(res.Events) != 4 || len(res.Raw) != 4 {
		t.Fatalf("got %d events / %d raw, want 4 each", len(res.Events), len(res.Raw))
	}
	if res.Coverage == nil {
		t.Fatal("expected non-nil ParseCoverage")
	}
	if res.Coverage.RecordsRead != 4 || res.Coverage.Mapped != 4 || res.Coverage.Undated != 1 {
		t.Errorf("unexpected coverage: %+v", res.Coverage)
	}

	// Verify 1:1 RawEvidence SourceReference mapping and valid JSON.
	for i := range res.Events {
		if res.Events[i].SourceReference == "" || res.Events[i].SourceReference != res.Raw[i].SourceReference {
			t.Errorf("event[%d] SourceReference %q != Raw %q", i, res.Events[i].SourceReference, res.Raw[i].SourceReference)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(res.Raw[i].Raw), &obj); err != nil {
			t.Errorf("raw[%d] invalid JSON: %v", i, err)
		}
	}

	// Row 0 (ordered by last_modified=0): undated denied entry
	e0 := res.Events[0]
	if !e0.Timestamp.IsZero() {
		t.Errorf("e0.Timestamp = %v, want zero time", e0.Timestamp)
	}
	if e0.User != "alice" || e0.Extra["tcc_scope"] != "user" {
		t.Errorf("user/scope = %q/%q, want alice/user", e0.User, e0.Extra["tcc_scope"])
	}
	if e0.ArtifactType != model.ArtifactMacOSTCC || e0.EventType != model.EventMacOSTCCGrant || e0.Parser != "macostcc@1" {
		t.Errorf("event identity = %s/%s/%s", e0.ArtifactType, e0.EventType, e0.Parser)
	}
	if e0.FilePath != "/Users/alice/Library/Application Support/com.apple.TCC/TCC.db" {
		t.Errorf("FilePath = %q", e0.FilePath)
	}
	if e0.Extra["auth_value"] != "0" || e0.Extra["auth_status"] != "denied" {
		t.Errorf("e0 auth = %q/%q", e0.Extra["auth_value"], e0.Extra["auth_status"])
	}
	if e0.Extra["auth_reason"] != "3" || e0.Extra["auth_reason_label"] != "user_set" {
		t.Errorf("e0 reason = %q/%q", e0.Extra["auth_reason"], e0.Extra["auth_reason_label"])
	}
	if _, exists := e0.Extra["last_modified_raw"]; exists {
		t.Errorf("expected no last_modified_raw for undated row, got %q", e0.Extra["last_modified_raw"])
	}

	// Row 1: direct DB insert (auth_reason=0, empty csreq, absolute_path)
	e1 := res.Events[1]
	wantT1 := time.Date(2025, 5, 10, 12, 0, 0, 0, time.UTC)
	if !e1.Timestamp.Equal(wantT1) {
		t.Errorf("e1.Timestamp = %v, want %v", e1.Timestamp, wantT1)
	}
	if e1.ProcessPath != "/usr/local/bin/helper" {
		t.Errorf("e1.ProcessPath = %q, want /usr/local/bin/helper", e1.ProcessPath)
	}
	if e1.Extra["service"] != "kTCCServiceSystemPolicyAllFiles" ||
		e1.Extra["client"] != "/usr/local/bin/helper" ||
		e1.Extra["client_type"] != "absolute_path" ||
		e1.Extra["auth_value"] != "2" ||
		e1.Extra["auth_status"] != "allowed" ||
		e1.Extra["auth_reason"] != "0" ||
		e1.Extra["auth_reason_label"] != "error_or_direct_insert" ||
		e1.Extra["has_csreq"] != "false" ||
		e1.Extra["csreq_len"] != "0" {
		t.Errorf("unexpected e1.Extra: %+v", e1.Extra)
	}
	if _, hasIOI := e1.Extra["indirect_object_identifier"]; hasIOI {
		t.Errorf("UNUSED indirect_object_identifier should be omitted, got %q", e1.Extra["indirect_object_identifier"])
	}
	if e1.Extra["claim_note"] != claimNote {
		t.Errorf("unexpected claim_note: %q", e1.Extra["claim_note"])
	}

	// Row 2: user_consent with binary csreq and non-UNUSED indirect_object_identifier
	e2 := res.Events[2]
	if e2.ProcessPath != "" {
		t.Errorf("bundle_id client should not populate ProcessPath, got %q", e2.ProcessPath)
	}
	if e2.Extra["client_type"] != "bundle_id" ||
		e2.Extra["auth_reason"] != "2" ||
		e2.Extra["auth_reason_label"] != "user_consent" ||
		e2.Extra["has_csreq"] != "true" ||
		e2.Extra["csreq_len"] != "12" ||
		e2.Extra["indirect_object_identifier"] != "com.apple.finder" ||
		e2.Extra["flags"] != "1" {
		t.Errorf("unexpected e2.Extra: %+v", e2.Extra)
	}
	// Ensure raw binary csreq blob is never emitted into Extra or RawEvidence.
	rawCSReqB64 := base64.StdEncoding.EncodeToString([]byte{0xfa, 0xde, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x0c, 0xde, 0xad, 0xbe, 0xef})
	if strings.Contains(res.Raw[2].Raw, rawCSReqB64) || strings.Contains(res.Raw[2].Raw, "\xfa\xde") {
		t.Errorf("raw csreq blob leaked into RawEvidence: %s", res.Raw[2].Raw)
	}
	for k, v := range e2.Extra {
		if strings.Contains(v, rawCSReqB64) || strings.Contains(v, "\xfa\xde") {
			t.Errorf("raw csreq blob leaked into Extra[%s]: %q", k, v)
		}
	}

	// Row 3: limited + mdm_policy
	e3 := res.Events[3]
	if e3.Extra["auth_value"] != "3" || e3.Extra["auth_status"] != "limited" ||
		e3.Extra["auth_reason"] != "6" || e3.Extra["auth_reason_label"] != "mdm_policy" {
		t.Errorf("unexpected e3 auth/reason: %+v", e3.Extra)
	}

	// System-scoped TCC.db
	sysRes, err := New().ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "Library/Application Support/com.apple.TCC/TCC.db",
	})
	if err != nil {
		t.Fatalf("system TCC ParseWithContext failed: %v", err)
	}
	if sysRes.Events[0].User != "" || sysRes.Events[0].Extra["tcc_scope"] != "system" {
		t.Errorf("system scope = user=%q scope=%q, want empty/system", sysRes.Events[0].User, sysRes.Events[0].Extra["tcc_scope"])
	}
}

func TestParseLegacyMojaveSchema(t *testing.T) {
	dir := t.TempDir()
	dbPath := buildLegacyMojaveTCCDB(t, dir)

	res, err := New().ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "Users/bob/Library/Application Support/com.apple.TCC/TCC.db",
	})
	if err != nil {
		t.Fatalf("ParseWithContext legacy failed: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}

	e0 := res.Events[0]
	if e0.User != "bob" || e0.Extra["tcc_scope"] != "user" {
		t.Errorf("user/scope = %q/%q", e0.User, e0.Extra["tcc_scope"])
	}
	if e0.ProcessPath != "/usr/bin/osascript" {
		t.Errorf("e0.ProcessPath = %q, want /usr/bin/osascript", e0.ProcessPath)
	}
	if e0.Extra["auth_value"] != "2" || e0.Extra["auth_status"] != "allowed" {
		t.Errorf("legacy allowed=1 mapped to %q/%q, want 2/allowed", e0.Extra["auth_value"], e0.Extra["auth_status"])
	}
	if e0.Extra["auth_reason"] != "" || e0.Extra["auth_reason_label"] != "" {
		t.Errorf("legacy schema should have empty auth_reason, got %q/%q", e0.Extra["auth_reason"], e0.Extra["auth_reason_label"])
	}

	e1 := res.Events[1]
	if e1.Extra["auth_value"] != "0" || e1.Extra["auth_status"] != "denied" {
		t.Errorf("legacy allowed=0 mapped to %q/%q, want 0/denied", e1.Extra["auth_value"], e1.Extra["auth_status"])
	}
	if e1.Extra["has_csreq"] != "true" || e1.Extra["csreq_len"] != "3" {
		t.Errorf("legacy csreq = %q/%q, want true/3", e1.Extra["has_csreq"], e1.Extra["csreq_len"])
	}
}

func TestParseWALSidecarRecovery(t *testing.T) {
	dir := t.TempDir()
	dbPath := buildModernTCCDB(t, dir, true)

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	tWAL := time.Date(2025, 5, 12, 18, 0, 0, 0, time.UTC).Unix()
	if _, err := db.Exec(
		`INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version, csreq, indirect_object_identifier, flags, last_modified)
		 VALUES ('kTCCServiceScreenCapture', '/tmp/wal_agent', 1, 2, 0, 1, NULL, 'UNUSED', 0, ?)`,
		tWAL,
	); err != nil {
		db.Close()
		t.Fatal(err)
	}

	// Copy only TCC.db and TCC.db-wal (no -shm) to verify safe WAL recovery.
	copyDir := t.TempDir()
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(dbPath + suffix)
		if err != nil {
			db.Close()
			t.Fatalf("read %s: %v", suffix, err)
		}
		if err := os.WriteFile(filepath.Join(copyDir, "TCC.db"+suffix), data, 0o600); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	db.Close()

	res, err := New().Parse(filepath.Join(copyDir, "TCC.db"))
	if err != nil {
		t.Fatalf("Parse with WAL sidecar failed: %v", err)
	}
	if len(res.Events) != 5 {
		t.Fatalf("got %d events, want 5 (including uncheckpointed WAL row)", len(res.Events))
	}
	last := res.Events[4]
	if last.Extra["service"] != "kTCCServiceScreenCapture" || last.Extra["client"] != "/tmp/wal_agent" {
		t.Errorf("missing WAL row: %+v", last.Extra)
	}
}

func TestParseRowCapAndErrorHandling(t *testing.T) {
	t.Run("enforces maxRows cap", func(t *testing.T) {
		orig := maxRows
		maxRows = 2
		defer func() { maxRows = orig }()

		dir := t.TempDir()
		dbPath := buildModernTCCDB(t, dir, false)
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
		bad := filepath.Join(dir, "TCC.db")
		if err := os.WriteFile(bad, []byte("not a sqlite database"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New().Parse(bad); !errors.Is(err, ErrNotSQLite) {
			t.Errorf("err = %v, want ErrNotSQLite", err)
		}
	})

	t.Run("rejects unrelated SQLite DB without access table", func(t *testing.T) {
		dir := t.TempDir()
		otherPath := filepath.Join(dir, "TCC.db")
		db, err := sql.Open("sqlite", otherPath)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = db.Exec(`CREATE TABLE unrelated (id INTEGER PRIMARY KEY)`)
		db.Close()
		if _, err := New().Parse(otherPath); !errors.Is(err, ErrNotTCCDB) {
			t.Errorf("err = %v, want ErrNotTCCDB", err)
		}
	})

	t.Run("rejects SQLite DB with access table lacking service/client", func(t *testing.T) {
		dir := t.TempDir()
		otherPath := filepath.Join(dir, "TCC.db")
		db, err := sql.Open("sqlite", otherPath)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = db.Exec(`CREATE TABLE access (id INTEGER PRIMARY KEY, note TEXT)`)
		db.Close()
		if _, err := New().Parse(otherPath); !errors.Is(err, ErrNotTCCDB) {
			t.Errorf("err = %v, want ErrNotTCCDB", err)
		}
	})
}
