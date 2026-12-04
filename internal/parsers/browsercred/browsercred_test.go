package browsercred

import (
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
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

func buildDPAPIMasterKey(version uint32, guid string, payload []byte) []byte {
	hdr := make([]byte, 128)
	binary.LittleEndian.PutUint32(hdr[0:4], version)
	for i := 0; i < len(guid) && i < 36; i++ {
		hdr[12+i*2] = guid[i]
		hdr[12+i*2+1] = 0
	}
	binary.LittleEndian.PutUint32(hdr[88:92], 4) // policy
	binary.LittleEndian.PutUint64(hdr[92:100], uint64(len(payload)))
	return append(hdr, payload...)
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()
	if p.Name() != "browsercred@1" || p.ArtifactType() != model.ArtifactBrowserCredentials {
		t.Fatalf("unexpected identity: name=%q type=%q", p.Name(), p.ArtifactType())
	}

	detectCases := []struct {
		path string
		want bool
	}{
		{`Users/alice/AppData/Local/Google/Chrome/User Data/Default/Login Data`, true},
		{`Users\alice\AppData\Local\Microsoft\Edge\User Data\Profile 1\login data`, true},
		{`Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/abc123.default-release/logins.json`, true},
		{`Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/abc123.default-release/formhistory.sqlite`, true},
		{`Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1001-2002-3003-1001/12345678-1234-1234-1234-123456789abc`, true},
		{`Users\bob\AppData\Roaming\Microsoft\Protect\S-1-5-18\ABCDEF01-2345-6789-ABCD-EF0123456789`, true},
		{`Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1001-2002-3003-1001/Preferred`, false},
		{`Users/alice/AppData/Roaming/Microsoft/Protect/not-a-sid/12345678-1234-1234-1234-123456789abc`, false},
		{`Users/alice/Desktop/12345678-1234-1234-1234-123456789abc`, false},
		{`Users/alice/AppData/Local/Google/Chrome/User Data/Default/History`, false},
		{`Users/alice/AppData/Local/Google/Chrome/User Data/Default/Login Data-journal`, false},
	}
	for _, tc := range detectCases {
		if got := p.Detect(tc.path); got != tc.want {
			t.Errorf("Detect(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}

	dpapiHdr := buildDPAPIMasterKey(2, "12345678-1234-1234-1234-123456789abc", []byte("opaque-key-bytes"))
	confirmCases := []struct {
		name   string
		header []byte
		want   bool
	}{
		{"sqlite", []byte("SQLite format 3\x00\x10\x00"), true},
		{"firefox_logins", []byte(`{"nextId":2,"logins":[{"id":1}]}`), true},
		{"firefox_logins_bom", append([]byte{0xEF, 0xBB, 0xBF}, []byte(`  {"logins":[]}`)...), true},
		{"dpapi_v2", dpapiHdr, true},
		{"plain_text", []byte("not a sqlite database"), false},
		{"unrelated_json", []byte(`{"version":1,"items":[]}`), false},
		{"short_garbage", []byte{0x02, 0x00, 0x00, 0x00}, false},
		{"empty", nil, false},
	}
	for _, tc := range confirmCases {
		if got := p.ConfirmContent(tc.header); got != tc.want {
			t.Errorf("ConfirmContent(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseChromiumLoginDataFullAndImmutable(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "Login Data")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA journal_mode=WAL;`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		CREATE TABLE logins (
			origin_url TEXT NOT NULL,
			action_url TEXT,
			username_value TEXT,
			password_value BLOB,
			date_created INTEGER NOT NULL,
			date_last_used INTEGER NOT NULL,
			times_used INTEGER NOT NULL,
			blacklisted_by_user INTEGER NOT NULL
		);
	`); err != nil {
		t.Fatal(err)
	}

	// 2025-03-15T12:30:00Z in WebKit microseconds (since 1601-01-01 UTC).
	createdTime := time.Date(2025, 3, 15, 12, 30, 0, 0, time.UTC)
	lastUsedTime := time.Date(2025, 4, 2, 8, 15, 0, 0, time.UTC)
	toWebKit := func(tm time.Time) int64 { return (tm.Unix() + 11644473600) * 1_000_000 }

	secretBlob := []byte("v10SECRET_PASSWORD_BLOB_NEVER_EMIT")
	if _, err := db.Exec(
		`INSERT INTO logins (origin_url, action_url, username_value, password_value, date_created, date_last_used, times_used, blacklisted_by_user) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"https://portal.example.org/login",
		"https://portal.example.org/auth/submit",
		"alice@example.org",
		secretBlob,
		toWebKit(createdTime),
		toWebKit(lastUsedTime),
		12,
		0,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(
		`INSERT INTO logins (origin_url, action_url, username_value, password_value, date_created, date_last_used, times_used, blacklisted_by_user) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"https://intranet.example.net/",
		"",
		"",
		secretBlob,
		toWebKit(createdTime),
		0,
		0,
		1,
	); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	origBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	origHash := sha256.Sum256(origBytes)

	ctx := parsers.ParseContext{
		EvidencePath: "Users/alice/AppData/Local/Google/Chrome/User Data/Default/Login Data",
	}
	res, err := New().ParseWithContext(dbPath, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 2 || len(res.Raw) != 2 {
		t.Fatalf("got %d events / %d raw, want 2", len(res.Events), len(res.Raw))
	}

	// Verify evidence file was untouched.
	afterBytes, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(afterBytes) != origHash {
		t.Fatal("evidence database was modified during parsing")
	}

	ev := res.Events[0]
	if ev.EventType != model.EventBrowserCredential || ev.ArtifactType != model.ArtifactBrowserCredentials {
		t.Fatalf("unexpected types: %+v", ev)
	}
	if ev.User != "alice" || ev.ProcessName != "chrome.exe" || ev.NetworkDest != "portal.example.org" {
		t.Fatalf("unexpected attribution: user=%q proc=%q net=%q", ev.User, ev.ProcessName, ev.NetworkDest)
	}
	if !ev.Timestamp.Equal(lastUsedTime) {
		t.Fatalf("Timestamp = %v, want %v", ev.Timestamp, lastUsedTime)
	}
	if ev.Extra["credential_source"] != "chromium_login_data" ||
		ev.Extra["origin_url"] != "https://portal.example.org/login" ||
		ev.Extra["action_url"] != "https://portal.example.org/auth/submit" ||
		ev.Extra["username"] != "alice@example.org" ||
		ev.Extra["times_used"] != "12" ||
		ev.Extra["date_last_used_utc"] != "2025-04-02T08:15:00Z" ||
		ev.Extra["browser_profile"] != "Default" {
		t.Fatalf("unexpected Extra: %+v", ev.Extra)
	}

	ev2 := res.Events[1]
	if !ev2.Timestamp.Equal(createdTime) {
		t.Fatalf("fallback Timestamp = %v, want %v", ev2.Timestamp, createdTime)
	}
	if ev2.Extra["blacklisted_by_user"] != "true" {
		t.Fatalf("expected blacklisted_by_user=true, got %+v", ev2.Extra)
	}

	// Ensure password_value never leaks anywhere in Events or RawEvidence.
	allJSON, _ := json.Marshal(res)
	if strings.Contains(string(allJSON), "SECRET_PASSWORD_BLOB") || strings.Contains(string(allJSON), hex.EncodeToString(secretBlob)) {
		t.Fatal("password_value blob leaked into parser output")
	}
}

func TestParseChromiumLoginDataMissingOptionalColumns(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "Login Data")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Minimal older Chromium schema without date_last_used, times_used, blacklisted_by_user.
	if _, err := db.Exec(`
		CREATE TABLE logins (
			origin_url TEXT NOT NULL,
			username_value TEXT,
			date_created INTEGER
		);
		INSERT INTO logins VALUES ('https://legacy.example.com', 'bob', 13380000000000000);
	`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	res, err := New().ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "Users/bob/AppData/Local/Microsoft/Edge/User Data/Profile 2/Login Data",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.ProcessName != "msedge.exe" || ev.Extra["browser_profile"] != "Profile 2" || ev.Extra["username"] != "bob" {
		t.Fatalf("unexpected legacy login event: %+v", ev)
	}
}

func TestParseFirefoxLoginsJSON(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "logins.json")
	payload := `{
		"nextId": 2,
		"logins": [
			{
				"id": 1,
				"hostname": "https://mail.example.org",
				"httpRealm": null,
				"formSubmitURL": "https://mail.example.org/signin",
				"usernameField": "email",
				"passwordField": "passwd",
				"encryptedUsername": "ENCRYPTED_USER_DO_NOT_EMIT",
				"encryptedPassword": "ENCRYPTED_PASS_DO_NOT_EMIT",
				"timeCreated": 1700000000000,
				"timeLastUsed": 1710000000000,
				"timesUsed": 7,
				"encType": 1
			}
		]
	}`
	if err := os.WriteFile(p, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}

	ctx := parsers.ParseContext{
		EvidencePath: "Users/carol/AppData/Roaming/Mozilla/Firefox/Profiles/xyz987.default-release/logins.json",
	}
	res, err := New().ParseWithContext(p, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.User != "carol" || ev.ProcessName != "firefox.exe" || ev.NetworkDest != "mail.example.org" {
		t.Fatalf("unexpected firefox attribution: %+v", ev)
	}
	wantLastUsed := time.UnixMilli(1710000000000).UTC()
	if !ev.Timestamp.Equal(wantLastUsed) {
		t.Fatalf("Timestamp = %v, want %v", ev.Timestamp, wantLastUsed)
	}
	if ev.Extra["credential_source"] != "firefox_logins_json" ||
		ev.Extra["origin_url"] != "https://mail.example.org" ||
		ev.Extra["action_url"] != "https://mail.example.org/signin" ||
		ev.Extra["times_used"] != "7" ||
		ev.Extra["enc_type"] != "1" ||
		ev.Extra["browser_profile"] != "xyz987.default-release" {
		t.Fatalf("unexpected Extra: %+v", ev.Extra)
	}
	allJSON, _ := json.Marshal(res)
	if strings.Contains(string(allJSON), "ENCRYPTED_PASS_DO_NOT_EMIT") || strings.Contains(string(allJSON), "ENCRYPTED_USER_DO_NOT_EMIT") {
		t.Fatal("encrypted credentials leaked into parser output")
	}
}

func TestParseFirefoxFormHistory(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "formhistory.sqlite")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		CREATE TABLE moz_formhistory (
			id INTEGER PRIMARY KEY,
			fieldname TEXT NOT NULL,
			value TEXT NOT NULL,
			timesUsed INTEGER,
			firstUsed INTEGER,
			lastUsed INTEGER
		);
	`); err != nil {
		t.Fatal(err)
	}
	firstUS := time.Date(2025, 1, 10, 9, 0, 0, 0, time.UTC).UnixMicro()
	lastUS := time.Date(2025, 2, 20, 14, 45, 0, 0, time.UTC).UnixMicro()
	longVal := strings.Repeat("q", 400)
	if _, err := db.Exec(`INSERT INTO moz_formhistory (fieldname, value, timesUsed, firstUsed, lastUsed) VALUES (?, ?, ?, ?, ?)`,
		"login_email", "dave@example.org", 5, firstUS, lastUS); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO moz_formhistory (fieldname, value, timesUsed, firstUsed, lastUsed) VALUES (?, ?, ?, ?, ?)`,
		"user_password", "super-sensitive-should-skip", 1, firstUS, lastUS+1000); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO moz_formhistory (fieldname, value, timesUsed, firstUsed, lastUsed) VALUES (?, ?, ?, ?, ?)`,
		"search_query", longVal, 2, firstUS, lastUS-1000); err != nil {
		t.Fatal(err)
	}
	db.Close()

	res, err := New().ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "Users/dave/AppData/Roaming/Mozilla/Firefox/Profiles/prof1.default/formhistory.sqlite",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2 (sensitive password field should be skipped)", len(res.Events))
	}
	if res.Coverage == nil || res.Coverage.Unmapped != 1 {
		t.Fatalf("expected 1 skipped sensitive field in coverage: %+v", res.Coverage)
	}
	ev0 := res.Events[0]
	if ev0.Extra["credential_source"] != "firefox_formhistory" ||
		ev0.Extra["field_name"] != "login_email" ||
		ev0.Extra["field_value"] != "dave@example.org" ||
		ev0.Extra["times_used"] != "5" ||
		ev0.Extra["browser_profile"] != "prof1.default" {
		t.Fatalf("unexpected formhistory event: %+v", ev0.Extra)
	}
	if len(res.Events[1].Extra["field_value"]) != maxFormValueBytes {
		t.Fatalf("field_value not bounded to %d bytes: got %d", maxFormValueBytes, len(res.Events[1].Extra["field_value"]))
	}
	allJSON, _ := json.Marshal(res)
	if strings.Contains(string(allJSON), "super-sensitive-should-skip") {
		t.Fatal("sensitive password form field was not skipped")
	}
}

func TestParseDPAPIMasterKeyAndBounds(t *testing.T) {
	dir := t.TempDir()
	guid := "a1b2c3d4-e5f6-4789-abcd-ef0123456789"
	keyPath := filepath.Join(dir, guid)
	rawKeyMaterial := []byte("OPAQUE_MASTERKEY_BYTES_NEVER_EXPOSED")
	if err := os.WriteFile(keyPath, buildDPAPIMasterKey(2, guid, rawKeyMaterial), 0600); err != nil {
		t.Fatal(err)
	}

	evPath := "Users/eve/AppData/Roaming/Microsoft/Protect/S-1-5-21-1111-2222-3333-1001/" + guid
	res, err := New().ParseWithContext(keyPath, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventBrowserCredential || ev.ArtifactType != model.ArtifactBrowserCredentials {
		t.Fatalf("unexpected event types: %+v", ev)
	}
	if !ev.Timestamp.IsZero() {
		t.Fatalf("DPAPI inventory should be undated, got %v", ev.Timestamp)
	}
	if ev.User != "eve" ||
		ev.Extra["credential_source"] != "windows_dpapi_masterkey" ||
		ev.Extra["user_sid"] != "S-1-5-21-1111-2222-3333-1001" ||
		ev.Extra["masterkey_guid"] != guid ||
		ev.Extra["key_file_path"] != evPath {
		t.Fatalf("unexpected DPAPI extra: %+v", ev.Extra)
	}
	allJSON, _ := json.Marshal(res)
	if strings.Contains(string(allJSON), "OPAQUE_MASTERKEY_BYTES") {
		t.Fatal("DPAPI raw key bytes leaked into output")
	}

	// Oversized DPAPI master key (> 4096 bytes) must fail with ErrTooLarge.
	bigPath := filepath.Join(dir, "11111111-2222-3333-4444-555555555555")
	if err := os.WriteFile(bigPath, buildDPAPIMasterKey(2, "11111111-2222-3333-4444-555555555555", make([]byte, 5000)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New().ParseWithContext(bigPath, parsers.ParseContext{
		EvidencePath: "Users/eve/AppData/Roaming/Microsoft/Protect/S-1-5-21-1111-2222-3333-1001/11111111-2222-3333-4444-555555555555",
	}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge for oversized DPAPI file, got %v", err)
	}
}
