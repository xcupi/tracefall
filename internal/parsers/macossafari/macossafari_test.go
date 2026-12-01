package macossafari

import (
	"crypto/sha256"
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

	"tracefall/internal/appleplist"
	"tracefall/internal/parsers"
)

func toMacAbsoluteTime(t time.Time) float64 {
	return float64(t.UTC().Unix()-appleplist.MacEpochUnixOffset) + float64(t.UTC().Nanosecond())/1e9
}

func buildTestSafariHistoryDB(t *testing.T, dir string, walMode bool) string {
	t.Helper()
	dbPath := filepath.Join(dir, "History.db")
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

	schema := `
	CREATE TABLE history_items (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		url TEXT NOT NULL UNIQUE,
		visit_count INTEGER NOT NULL DEFAULT 1
	);
	CREATE TABLE history_visits (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		history_item INTEGER NOT NULL,
		visit_time REAL,
		title TEXT,
		load_successful INTEGER NOT NULL DEFAULT 1,
		http_non_get INTEGER NOT NULL DEFAULT 0,
		redirect_source INTEGER,
		redirect_destination INTEGER,
		origin INTEGER NOT NULL DEFAULT 0
	);`
	if _, err := db.Exec(schema); err != nil {
		t.Fatalf("create Safari tables: %v", err)
	}

	t1 := time.Date(2025, 5, 10, 14, 22, 0, 0, time.UTC)
	t2 := time.Date(2025, 5, 10, 14, 22, 2, 250_000_000, time.UTC)

	if _, err := db.Exec(`INSERT INTO history_items (id, url, visit_count) VALUES
		(1, 'https://example.org/landing', 3),
		(2, 'https://cdn.example.net:8443/redirected/drop.dmg', 1),
		(3, 'https://undated.example.invalid/zero', 1)`); err != nil {
		t.Fatalf("insert history_items: %v", err)
	}

	// Visit 10: undated (visit_time = 0)
	// Visit 11: initial GET visit redirecting to visit 12
	// Visit 12: redirected POST/non-GET destination
	if _, err := db.Exec(`INSERT INTO history_visits
		(id, history_item, visit_time, title, load_successful, http_non_get, redirect_source, redirect_destination, origin) VALUES
		(10, 3, 0, 'Undated Page', 1, 0, NULL, NULL, 0),
		(11, 1, ?, 'Landing Portal', 1, 0, NULL, 12, 0),
		(12, 2, ?, 'Download Target', 0, 1, 11, NULL, 1)`,
		toMacAbsoluteTime(t1),
		toMacAbsoluteTime(t2),
	); err != nil {
		t.Fatalf("insert history_visits: %v", err)
	}

	return dbPath
}

func TestDetectAntiCollisionAndConfirmContent(t *testing.T) {
	p := New()

	shouldMatch := []string{
		"Users/alice/Library/Safari/History.db",
		"/Users/alice/Library/Safari/History.db",
		`Users\alice\Library\Safari\History.db`,
		"Safari/History.db",
		"Users/alice/Library/Safari/Downloads.plist",
		"/Users/alice/Library/Safari/Downloads.plist",
		"Safari/Downloads.plist",
		"exports/safari_history.db",
		"exports/SAFARI_DOWNLOADS.PLIST",
	}
	for _, rel := range shouldMatch {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	shouldReject := []string{
		// Chromium / Firefox / Windows History collisions
		"Users/alice/Library/Application Support/Google/Chrome/Default/History",
		"Users/alice/AppData/Local/Google/Chrome/User Data/Default/History",
		"Users/alice/AppData/Local/Microsoft/Edge/User Data/Default/History",
		"Users/alice/Library/Application Support/Firefox/Profiles/abc/places.sqlite",
		"History",
		"Windows/History",
		// Generic History.db / Downloads.plist outside Safari/
		"History.db",
		"Users/alice/History.db",
		"MySafari/History.db",
		"Downloads.plist",
		"Users/alice/Library/Preferences/Downloads.plist",
		"Users/alice/Library/Safari/Bookmarks.plist",
		// AppleDouble & SQLite sidecars
		"Users/alice/Library/Safari/._History.db",
		"Users/alice/Library/Safari/._Downloads.plist",
		"Users/alice/Library/Safari/History.db-wal",
		"Users/alice/Library/Safari/History.db-shm",
		"Users/alice/Library/Safari/History.db-journal",
		"exports/safari_history.db-wal",
		"",
	}
	for _, rel := range shouldReject {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	for _, hdr := range [][]byte{
		[]byte("SQLite format 3\x00extra"),
		[]byte("bplist00\x00\x01"),
		[]byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\">\n<plist version=\"1.0\">"),
		[]byte("<plist version=\"1.0\"><dict/></plist>"),
	} {
		if !p.ConfirmContent(hdr) {
			t.Errorf("ConfirmContent(%q) = false, want true", string(hdr))
		}
	}
	for _, hdr := range [][]byte{
		nil,
		[]byte("plain text file"),
		[]byte(`{"DownloadHistory":[]}`),
		[]byte("\x7fELF\x02\x01\x01\x00"),
	} {
		if p.ConfirmContent(hdr) {
			t.Errorf("ConfirmContent(%q) = true, want false", string(hdr))
		}
	}
}

func TestParseSafariHistoryDB_MacAbsoluteTimeAndRedirects(t *testing.T) {
	dir := t.TempDir()
	dbPath := buildTestSafariHistoryDB(t, dir, false)

	res, err := New().ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "Users/alice/Library/Safari/History.db",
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

	// Row 0: visit_time=0 -> zero timestamp, undated
	e0 := res.Events[0]
	if !e0.Timestamp.IsZero() {
		t.Errorf("e0.Timestamp = %v, want zero", e0.Timestamp)
	}
	if e0.SourceReference != "safari_visit:10" || e0.Extra["title"] != "Undated Page" {
		t.Errorf("e0 unexpected: ref=%q extra=%+v", e0.SourceReference, e0.Extra)
	}

	// Row 1: exact Mac Absolute Time + redirect_destination
	e1 := res.Events[1]
	wantT1 := time.Date(2025, 5, 10, 14, 22, 0, 0, time.UTC)
	if !e1.Timestamp.Equal(wantT1) {
		t.Errorf("e1.Timestamp = %v, want %v", e1.Timestamp, wantT1)
	}
	if e1.User != "alice" ||
		e1.EventType != eventMacOSSafariVisit ||
		e1.ArtifactType != artifactMacOSSafari ||
		e1.Parser != parserName ||
		e1.FilePath != "Users/alice/Library/Safari/History.db" ||
		e1.NetworkDest != "example.org" {
		t.Errorf("e1 identity mismatch: %+v", e1)
	}
	if e1.Extra["url"] != "https://example.org/landing" ||
		e1.Extra["title"] != "Landing Portal" ||
		e1.Extra["domain"] != "example.org" ||
		e1.Extra["visit_count"] != "3" ||
		e1.Extra["http_non_get"] != "false" ||
		e1.Extra["load_successful"] != "true" ||
		e1.Extra["redirect_destination"] != "12" ||
		e1.Extra["origin"] != "0" ||
		e1.Extra["claim_note"] != claimNoteVisit {
		t.Errorf("e1.Extra mismatch: %+v", e1.Extra)
	}
	if _, hasSrc := e1.Extra["redirect_source"]; hasSrc {
		t.Errorf("e1 should not have redirect_source when NULL: %+v", e1.Extra)
	}

	// Row 2: fractional Mac Absolute Time + redirect_source + http_non_get + custom port
	e2 := res.Events[2]
	wantT2 := time.Date(2025, 5, 10, 14, 22, 2, 250_000_000, time.UTC)
	if !e2.Timestamp.Equal(wantT2) {
		t.Errorf("e2.Timestamp = %v, want %v", e2.Timestamp, wantT2)
	}
	if e2.NetworkDest != "cdn.example.net" || e2.NetworkDestPort != 8443 {
		t.Errorf("e2 NetworkDest = %q:%d, want cdn.example.net:8443", e2.NetworkDest, e2.NetworkDestPort)
	}
	if e2.Extra["redirect_source"] != "11" ||
		e2.Extra["http_non_get"] != "true" ||
		e2.Extra["load_successful"] != "false" ||
		e2.Extra["origin"] != "1" {
		t.Errorf("e2.Extra mismatch: %+v", e2.Extra)
	}
}

func TestParseSafariHistoryDB_URLRedaction(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "History.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
		CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT);
		CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL);
	`)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}

	secretURL := "https://jdoe:SuperSecretPass99@203.0.113.10:4443/portal?token=tok_111&access_token=acc_222&sig=sig_333&signature=sign_444&key=k_555&api_key=ak_666&apikey=ak2_777&password=pw_888&passwd=pwd_999&secret=sec_aaa&auth=auth_bbb&session=sess_ccc&jwt=eyJ_ddd&X-Amz-Signature=amzsig_eee&X-Amz-Security-Token=amztok_fff&sas=sas_ggg&keep=visible#token=frag_hhh"
	t1 := time.Date(2025, 5, 10, 16, 0, 0, 0, time.UTC)
	_, err = db.Exec(`INSERT INTO history_items (id, url) VALUES (1, ?)`, secretURL)
	if err == nil {
		_, err = db.Exec(`INSERT INTO history_visits (id, history_item, visit_time) VALUES (1, 1, ?)`, toMacAbsoluteTime(t1))
	}
	db.Close()
	if err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "Users/alice/Library/Safari/History.db",
	})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1", len(res.Events), len(res.Raw))
	}

	ev := res.Events[0]
	raw := res.Raw[0].Raw

	if !strings.Contains(ev.Extra["url"], "https://[REDACTED]@203.0.113.10:4443/portal") {
		t.Errorf("userinfo not redacted: %q", ev.Extra["url"])
	}
	if !strings.Contains(ev.Extra["url"], "keep=visible") {
		t.Errorf("non-sensitive param dropped: %q", ev.Extra["url"])
	}
	if ev.NetworkDest != "203.0.113.10" || ev.NetworkDestPort != 4443 || ev.Extra["domain"] != "203.0.113.10" {
		t.Errorf("host/port extraction failed after redaction: dest=%q:%d domain=%q", ev.NetworkDest, ev.NetworkDestPort, ev.Extra["domain"])
	}

	forbidden := []string{
		"jdoe", "SuperSecretPass99", "tok_111", "acc_222", "sig_333", "sign_444",
		"k_555", "ak_666", "ak2_777", "pw_888", "pwd_999", "sec_aaa",
		"auth_bbb", "sess_ccc", "eyJ_ddd", "amzsig_eee", "amztok_fff", "sas_ggg", "frag_hhh",
	}
	for _, secret := range forbidden {
		if strings.Contains(raw, secret) {
			t.Errorf("secret %q leaked into RawEvidence: %s", secret, raw)
		}
		for k, v := range ev.Extra {
			if strings.Contains(v, secret) {
				t.Errorf("secret %q leaked into Extra[%s]: %q", secret, k, v)
			}
		}
	}
}

func TestParseSafariHistoryDB_WALRecoveryAndEvidenceImmutability(t *testing.T) {
	dir := t.TempDir()
	dbPath := buildTestSafariHistoryDB(t, dir, true)

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	tWAL := time.Date(2025, 5, 11, 9, 15, 0, 0, time.UTC)
	if _, err := db.Exec(`INSERT INTO history_items (id, url, visit_count) VALUES (4, 'https://192.0.2.55/wal-visit', 1)`); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO history_visits (id, history_item, visit_time, title) VALUES (13, 4, ?, 'Uncheckpointed WAL Visit')`, toMacAbsoluteTime(tWAL)); err != nil {
		db.Close()
		t.Fatal(err)
	}

	copyDir := t.TempDir()
	origHashes := map[string][32]byte{}
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(dbPath + suffix)
		if err != nil {
			db.Close()
			t.Fatalf("read %s: %v", suffix, err)
		}
		dst := filepath.Join(copyDir, "History.db"+suffix)
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			db.Close()
			t.Fatal(err)
		}
		origHashes[dst] = sha256.Sum256(data)
	}
	db.Close()

	evPath := filepath.Join(copyDir, "History.db")
	res, err := New().ParseWithContext(evPath, parsers.ParseContext{
		EvidencePath: "Users/alice/Library/Safari/History.db",
	})
	if err != nil {
		t.Fatalf("ParseWithContext with WAL failed: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("got %d events, want 4 (including WAL row)", len(res.Events))
	}
	last := res.Events[3]
	if last.NetworkDest != "192.0.2.55" || last.Extra["title"] != "Uncheckpointed WAL Visit" || !last.Timestamp.Equal(tWAL) {
		t.Errorf("WAL row mismatch: ts=%v dest=%q extra=%+v", last.Timestamp, last.NetworkDest, last.Extra)
	}

	// Verify original evidence DB and WAL were not modified or deleted.
	for p, want := range origHashes {
		after, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("evidence file %s disappeared: %v", p, err)
		}
		if got := sha256.Sum256(after); got != want {
			t.Errorf("evidence file %s was modified during parse!", p)
		}
	}
}

func TestParseSafariHistoryDB_RejectsNonSafariSQLiteAndRowCap(t *testing.T) {
	t.Run("rejects Chromium History SQLite DB", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "History.db")
		db, err := sql.Open("sqlite", p)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = db.Exec(`CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT); CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);`)
		db.Close()

		if _, err := New().Parse(p); !errors.Is(err, ErrNotSafariHistoryDB) {
			t.Errorf("err = %v, want ErrNotSafariHistoryDB", err)
		}
	})

	t.Run("rejects plain text file", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "History.db")
		if err := os.WriteFile(p, []byte("not sqlite or plist"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New().Parse(p); !errors.Is(err, ErrNotSafariArtifact) {
			t.Errorf("err = %v, want ErrNotSafariArtifact", err)
		}
	})

	t.Run("enforces maxRows cap", func(t *testing.T) {
		orig := maxRows
		maxRows = 2
		defer func() { maxRows = orig }()

		dir := t.TempDir()
		dbPath := buildTestSafariHistoryDB(t, dir, false)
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
}

func TestParseSafariDownloadsPlist_BinaryAndXML(t *testing.T) {
	added1 := time.Date(2025, 5, 10, 14, 30, 0, 0, time.UTC)
	finished1 := time.Date(2025, 5, 10, 14, 30, 12, 0, time.UTC)
	finished2 := time.Date(2025, 5, 10, 15, 0, 0, 0, time.UTC)

	bookmarkSecret := "BOOKMARK_BLOB_SENSITIVE_BYTES_999"
	bookmarkBytes := []byte("book\x00\x00\x00\x00" + bookmarkSecret)
	bookmarkB64 := base64.StdEncoding.EncodeToString(bookmarkBytes)

	rawURL1 := "https://alice:DownloadPass42@198.51.100.77:8443/files/UpdateInstaller.dmg?token=dl_tok_secret&X-Amz-Signature=amz_dl_secret&v=2"
	rawURL2 := "https://cdn.example.org/scripts/bootstrap.pkg?api_key=key_dl_secret"

	t.Run("binary bplist00 Downloads.plist", func(t *testing.T) {
		plistObj := map[string]any{
			"DownloadHistory": []any{
				map[string]any{
					"DownloadEntryBookmarkBlob":        bookmarkBytes,
					"DownloadEntryDateAddedKey":        added1,
					"DownloadEntryDateFinishedKey":     finished1,
					"DownloadEntryIdentifier":          "DL-UUID-0001",
					"DownloadEntryPath":                "/Users/alice/Downloads/UpdateInstaller.dmg",
					"DownloadEntryProgressBytesSoFar":  int64(2097152),
					"DownloadEntryProgressTotalToLoad": int64(2097152),
					"DownloadEntryURL":                 rawURL1,
				},
				map[string]any{
					// DateAdded omitted -> fallback to DateFinished; DownloadEntryPath omitted -> fallback filename from URL & FilePath to relPath
					"DownloadEntryBookmarkBlob":        bookmarkBytes,
					"DownloadEntryDateFinishedKey":     finished2,
					"DownloadEntryIdentifier":          "DL-UUID-0002",
					"DownloadEntryProgressBytesSoFar":  int64(0),
					"DownloadEntryProgressTotalToLoad": int64(4096),
					"DownloadEntryURL":                 rawURL2,
				},
				map[string]any{
					// Both dates omitted -> undated
					"DownloadEntryIdentifier": "DL-UUID-0003",
					"DownloadEntryPath":       "/Users/alice/Downloads/notes.zip",
					"DownloadEntryURL":        "https://files.example.net/notes.zip",
				},
			},
		}

		encoded, err := appleplist.EncodeBinary(plistObj)
		if err != nil {
			t.Fatalf("EncodeBinary: %v", err)
		}
		p := filepath.Join(t.TempDir(), "Downloads.plist")
		if err := os.WriteFile(p, encoded, 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := New().ParseWithContext(p, parsers.ParseContext{
			EvidencePath: "Users/alice/Library/Safari/Downloads.plist",
		})
		if err != nil {
			t.Fatalf("ParseWithContext binary Downloads.plist: %v", err)
		}
		if len(res.Events) != 3 || len(res.Raw) != 3 {
			t.Fatalf("got %d events / %d raw, want 3", len(res.Events), len(res.Raw))
		}
		if res.Coverage == nil || res.Coverage.RecordsRead != 3 || res.Coverage.Mapped != 3 || res.Coverage.Undated != 1 {
			t.Errorf("unexpected coverage: %+v", res.Coverage)
		}

		// Entry 0: full binary download record
		e0 := res.Events[0]
		if !e0.Timestamp.Equal(added1) {
			t.Errorf("e0.Timestamp = %v, want %v", e0.Timestamp, added1)
		}
		if e0.EventType != eventMacOSSafariDownload ||
			e0.ArtifactType != artifactMacOSSafari ||
			e0.Parser != parserName ||
			e0.User != "alice" ||
			e0.FilePath != "/Users/alice/Downloads/UpdateInstaller.dmg" ||
			e0.NetworkDest != "198.51.100.77" ||
			e0.NetworkDestPort != 8443 ||
			e0.SourceReference != "safari_download:DL-UUID-0001" {
			t.Errorf("e0 mismatch: %+v", e0)
		}
		if e0.Extra["download_path"] != "/Users/alice/Downloads/UpdateInstaller.dmg" ||
			e0.Extra["download_filename"] != "UpdateInstaller.dmg" ||
			e0.Extra["download_ext"] != ".dmg" ||
			e0.Extra["download_host"] != "198.51.100.77" ||
			e0.Extra["bytes_loaded"] != "2097152" ||
			e0.Extra["bytes_total"] != "2097152" ||
			e0.Extra["date_added"] != added1.Format(time.RFC3339Nano) ||
			e0.Extra["date_finished"] != finished1.Format(time.RFC3339Nano) ||
			e0.Extra["identifier"] != "DL-UUID-0001" ||
			e0.Extra["plist_format"] != string(appleplist.FormatBinary) ||
			e0.Extra["claim_note"] != claimNoteDownload {
			t.Errorf("e0.Extra mismatch: %+v", e0.Extra)
		}
		if !strings.Contains(e0.Extra["url"], "https://[REDACTED]@198.51.100.77:8443/files/UpdateInstaller.dmg") ||
			!strings.Contains(e0.Extra["url"], "v=2") {
			t.Errorf("e0 url redaction unexpected: %q", e0.Extra["url"])
		}

		// Entry 1: fallback timestamp (DateFinished), fallback filename from URL, fallback FilePath to relPath
		e1 := res.Events[1]
		if !e1.Timestamp.Equal(finished2) {
			t.Errorf("e1.Timestamp = %v, want %v", e1.Timestamp, finished2)
		}
		if e1.FilePath != "Users/alice/Library/Safari/Downloads.plist" ||
			e1.NetworkDest != "cdn.example.org" ||
			e1.Extra["download_filename"] != "bootstrap.pkg" ||
			e1.Extra["download_ext"] != ".pkg" ||
			e1.Extra["bytes_loaded"] != "0" ||
			e1.Extra["bytes_total"] != "4096" {
			t.Errorf("e1 fallback mismatch: path=%q dest=%q extra=%+v", e1.FilePath, e1.NetworkDest, e1.Extra)
		}

		// Entry 2: undated
		if !res.Events[2].Timestamp.IsZero() {
			t.Errorf("e2.Timestamp = %v, want zero", res.Events[2].Timestamp)
		}

		// Verify 1:1 RawEvidence JSON and ZERO leakage of bookmark blob or URL secrets
		forbidden := []string{
			bookmarkSecret, bookmarkB64, "DownloadEntryBookmarkBlob",
			"DownloadPass42", "dl_tok_secret", "amz_dl_secret", "key_dl_secret",
		}
		for i := range res.Events {
			if res.Events[i].SourceReference != res.Raw[i].SourceReference {
				t.Errorf("ref mismatch at %d", i)
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(res.Raw[i].Raw), &obj); err != nil {
				t.Errorf("raw[%d] invalid JSON: %v", i, err)
			}
			for _, secret := range forbidden {
				if strings.Contains(res.Raw[i].Raw, secret) {
					t.Errorf("secret %q leaked into RawEvidence[%d]: %s", secret, i, res.Raw[i].Raw)
				}
				for k, v := range res.Events[i].Extra {
					if strings.Contains(v, secret) {
						t.Errorf("secret %q leaked into Extra[%d][%s]: %q", secret, i, k, v)
					}
				}
			}
		}
	})

	t.Run("XML Downloads.plist", func(t *testing.T) {
		xmlPlist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>DownloadHistory</key>
	<array>
		<dict>
			<key>DownloadEntryBookmarkBlob</key>
			<data>` + bookmarkB64 + `</data>
			<key>DownloadEntryDateAddedKey</key>
			<date>2025-05-10T14:30:00Z</date>
			<key>DownloadEntryDateFinishedKey</key>
			<date>2025-05-10T14:30:12Z</date>
			<key>DownloadEntryIdentifier</key>
			<string>XML-DL-01</string>
			<key>DownloadEntryPath</key>
			<string>/Users/bob/Downloads/Payload.zip</string>
			<key>DownloadEntryProgressBytesSoFar</key>
			<integer>5120</integer>
			<key>DownloadEntryProgressTotalToLoad</key>
			<integer>5120</integer>
			<key>DownloadEntryURL</key>
			<string>https://bob:XmlSecretPwd@dl.example.org/Payload.zip?secret=xml_sec_val&amp;lang=en</string>
		</dict>
	</array>
</dict>
</plist>`

		p := filepath.Join(t.TempDir(), "Downloads.plist")
		if err := os.WriteFile(p, []byte(xmlPlist), 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := New().ParseWithContext(p, parsers.ParseContext{
			EvidencePath: "exports/safari_downloads.plist",
		})
		if err != nil {
			t.Fatalf("ParseWithContext XML Downloads.plist: %v", err)
		}
		if len(res.Events) != 1 || len(res.Raw) != 1 {
			t.Fatalf("got %d events / %d raw, want 1", len(res.Events), len(res.Raw))
		}
		ev := res.Events[0]
		if !ev.Timestamp.Equal(added1) ||
			ev.User != "bob" ||
			ev.EventType != eventMacOSSafariDownload ||
			ev.NetworkDest != "dl.example.org" ||
			ev.Extra["plist_format"] != string(appleplist.FormatXML) ||
			ev.Extra["download_filename"] != "Payload.zip" ||
			ev.Extra["download_ext"] != ".zip" ||
			ev.Extra["identifier"] != "XML-DL-01" {
			t.Errorf("XML download event mismatch: %+v", ev)
		}
		if !strings.Contains(ev.Extra["url"], "lang=en") || !strings.Contains(ev.Extra["url"], "secret=[REDACTED]") {
			t.Errorf("XML url redaction unexpected: %q", ev.Extra["url"])
		}
		for _, secret := range []string{bookmarkSecret, bookmarkB64, "XmlSecretPwd", "xml_sec_val"} {
			if strings.Contains(res.Raw[0].Raw, secret) || strings.Contains(ev.Extra["url"], secret) {
				t.Errorf("XML download leaked %q", secret)
			}
		}
	})

	t.Run("rejects unrelated plist without DownloadHistory", func(t *testing.T) {
		unrelated, err := appleplist.EncodeBinary(map[string]any{
			"CFBundleIdentifier": "com.apple.Safari",
		})
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "Downloads.plist")
		if err := os.WriteFile(p, unrelated, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New().Parse(p); !errors.Is(err, ErrNotSafariDownloadsPlist) {
			t.Errorf("err = %v, want ErrNotSafariDownloadsPlist", err)
		}
	})
}
