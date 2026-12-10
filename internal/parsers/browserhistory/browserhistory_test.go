package browserhistory_test

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/browserhistory"
)

// Reference instants, and their representation in each browser's epoch.
var (
	visitAt = time.Date(2026, 3, 1, 9, 15, 30, 0, time.UTC)
	// Chromium: microseconds since 1601-01-01 UTC.
	chromiumMicros = (visitAt.Unix() + 11644473600) * 1_000_000
	// Firefox: microseconds since 1970-01-01 UTC.
	firefoxMicros = visitAt.Unix() * 1_000_000
)

func chromiumDB(t *testing.T, dir string, walMode bool) string {
	t.Helper()
	path := filepath.Join(dir, "History")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if walMode {
		if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
			t.Fatal(err)
		}
	}
	stmts := []string{
		`CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)`,
		`CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO urls VALUES(1,'https://updates.example.test/payload','Download',3,?)`, chromiumMicros); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO urls VALUES(2,'https://intranet.example.test/wiki','Wiki',9,?)`, chromiumMicros); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO visits VALUES(1,1,?,805306368)`, chromiumMicros); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO visits VALUES(2,2,?,805306368)`, chromiumMicros+60_000_000); err != nil {
		t.Fatal(err)
	}
	return path
}

func firefoxDB(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "places.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range []string{
		`CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)`,
		`CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO moz_places VALUES(1,'https://updates.example.test/payload','Download',3)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO moz_historyvisits VALUES(1,1,?)`, firefoxMicros); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDetect(t *testing.T) {
	p := browserhistory.New()
	for _, name := range []string{
		"Users/jdoe/AppData/Local/Google/Chrome/User Data/Default/History",
		"Users/jdoe/AppData/Roaming/Mozilla/Firefox/Profiles/abc.default-release/places.sqlite",
	} {
		if !p.Detect(name) {
			t.Errorf("Detect missed %q", name)
		}
	}
	if p.Detect("Security.evtx") {
		t.Error("Detect claimed an event log")
	}
	// Content detection is deliberately GONE. It used to accept any
	// SQLite database, which claimed every cookie store, favicon cache,
	// autofill database and saved-login store in a browser profile as
	// browser history and then failed each at import -- 25 files of
	// intact evidence reported as broken in one real image.
	if _, ok := any(p).(parsers.ContentDetector); ok {
		t.Error("browser history claims files by content again; any SQLite database would be claimed as history")
	}
	// The NAME match is confirmed against the bytes, so a file called
	// "History" that is not a database is not claimed.
	if !p.ConfirmContent([]byte("SQLite format 3\x00extra")) {
		t.Error("ConfirmContent rejected a SQLite database")
	}
	if p.ConfirmContent([]byte("regf....")) {
		t.Error("ConfirmContent accepted a registry hive as browser history")
	}
	// The databases that are NOT history must not be claimed at all.
	for _, name := range []string{
		"Cookies", "Login Data", "Favicons", "Web Data", "Media History",
		"Top Sites", "Shortcuts", "Network Action Predictor", "QuotaManager",
		"Reporting and NEL", "Safe Browsing Cookies", "cookies.sqlite",
		"formhistory.sqlite", "wpndatabase.db", "queue.sqlite3",
	} {
		full := "Users/jdoe/AppData/Local/Google/Chrome/User Data/Default/" + name
		if p.Detect(full) {
			t.Errorf("Detect claimed %q as browser history", name)
		}
	}
}

// The epoch conversions differ by ~369 years; getting either wrong
// misplaces every visit, so each is asserted against a known instant.
func TestParse_ChromiumEpochAndFields(t *testing.T) {
	dir := t.TempDir()
	res, err := browserhistory.New().Parse(chromiumDB(t, dir, false))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("events = %d, want 2", len(res.Events))
	}
	if len(res.Raw) != len(res.Events) {
		t.Fatal("raw records must pair 1:1 with events")
	}
	e := res.Events[0]
	if !e.Timestamp.Equal(visitAt) {
		t.Errorf("visit time = %v, want %v (WebKit epoch conversion is wrong)", e.Timestamp, visitAt)
	}
	if e.EventType != model.EventBrowserVisit || e.ArtifactType != model.ArtifactBrowserHistory {
		t.Errorf("type/artifact = %q/%q", e.EventType, e.ArtifactType)
	}
	if e.Extra["url"] != "https://updates.example.test/payload" {
		t.Errorf("url = %q", e.Extra["url"])
	}
	if e.Extra["page_title"] != "Download" {
		t.Errorf("title = %q", e.Extra["page_title"])
	}
	if e.Extra["visit_count"] != "3" {
		t.Errorf("visit_count = %q", e.Extra["visit_count"])
	}
	if e.NetworkDest != "updates.example.test" {
		t.Errorf("NetworkDest = %q, want the visited host", e.NetworkDest)
	}
	if e.Extra["browser"] != "chromium" {
		t.Errorf("browser = %q", e.Extra["browser"])
	}
	if e.Extra["timestamp_epoch"] == "" {
		t.Error("the epoch conversion used is not documented on the event")
	}
}

func TestParse_FirefoxEpochAndFields(t *testing.T) {
	dir := t.TempDir()
	res, err := browserhistory.New().Parse(firefoxDB(t, dir))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events = %d, want 1", len(res.Events))
	}
	if !res.Events[0].Timestamp.Equal(visitAt) {
		t.Errorf("visit time = %v, want %v (Unix epoch conversion is wrong)", res.Events[0].Timestamp, visitAt)
	}
	if res.Events[0].Extra["browser"] != "firefox" {
		t.Errorf("browser = %q", res.Events[0].Extra["browser"])
	}
}

// THE critical forensic property: parsing must not alter the evidence.
//
// A plain SQLite open on a database with an uncheckpointed WAL
// checkpoints it into the main file and deletes the sidecars -- silently
// modifying evidence. This proves Tracefall does not do that, and that
// it still reads the data held in the WAL.
func TestParse_DoesNotModifyEvidence(t *testing.T) {
	src := t.TempDir()
	dbPath := chromiumDB(t, src, true)

	// Add a row and leave it in an un-checkpointed WAL, then snapshot the
	// whole directory as "the evidence".
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	db.Exec(`PRAGMA wal_autocheckpoint=0`)
	if _, err := db.Exec(`INSERT INTO urls VALUES(3,'https://inwal.example.test/late','In WAL',1,?)`, chromiumMicros+120_000_000); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO visits VALUES(3,3,?,805306368)`, chromiumMicros+120_000_000); err != nil {
		t.Fatal(err)
	}

	evidence := t.TempDir()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if b, err := os.ReadFile(dbPath + suffix); err == nil {
			if err := os.WriteFile(filepath.Join(evidence, "History"+suffix), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	db.Close()

	before := snapshot(t, evidence)
	res, err := browserhistory.New().Parse(filepath.Join(evidence, "History"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	after := snapshot(t, evidence)

	if before != after {
		t.Errorf("PARSING MODIFIED THE EVIDENCE:\n  before: %s\n  after:  %s", before, after)
	}
	// And the WAL content must actually have been read -- a "safe"
	// implementation that silently loses the most recent browsing would
	// be its own kind of failure.
	var sawWALRow bool
	for _, e := range res.Events {
		if e.NetworkDest == "inwal.example.test" {
			sawWALRow = true
		}
	}
	if !sawWALRow {
		t.Error("the visit held in the write-ahead log was not recovered")
	}
}

func snapshot(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		parts = append(parts, e.Name()+"="+hex.EncodeToString(sum[:])[:16])
	}
	sort.Strings(parts)
	return joinAll(parts)
}

func joinAll(p []string) string {
	out := ""
	for _, s := range p {
		out += s + " "
	}
	return out
}

// A SQLite database that is not browser history must be reported
// honestly, not guessed at.
func TestParse_UnknownSchemaIsAStructuredFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "History")
	db, _ := sql.Open("sqlite", path)
	db.Exec(`CREATE TABLE something_else(id INTEGER PRIMARY KEY, value TEXT)`)
	db.Close()

	_, err := browserhistory.New().Parse(path)
	if !errors.Is(err, browserhistory.ErrUnknownSchema) {
		t.Errorf("error = %v, want ErrUnknownSchema", err)
	}
}

func TestParse_NonSQLiteIsRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "History")
	if err := os.WriteFile(path, []byte("this is not a database at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := browserhistory.New().Parse(path); !errors.Is(err, browserhistory.ErrNotSQLite) {
		t.Errorf("error = %v, want ErrNotSQLite", err)
	}
}

// A truncated/corrupt database must fail safely rather than panic.
func TestParse_CorruptDatabaseFailsSafely(t *testing.T) {
	dir := t.TempDir()
	good := chromiumDB(t, dir, false)
	raw, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(t.TempDir(), "History")
	if err := os.WriteFile(broken, raw[:len(raw)/3], 0o644); err != nil {
		t.Fatal(err)
	}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic on a truncated database: %v", r)
		}
	}()
	if _, err := browserhistory.New().Parse(broken); err == nil {
		t.Log("truncated database parsed without error (SQLite tolerated it); no panic, which is the requirement")
	}
}

func TestParse_IsDeterministic(t *testing.T) {
	dir := t.TempDir()
	path := chromiumDB(t, dir, false)
	first, err := browserhistory.New().Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		again, err := browserhistory.New().Parse(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(again.Events) != len(first.Events) {
			t.Fatalf("run %d produced %d events, first run %d", i, len(again.Events), len(first.Events))
		}
		for j := range first.Events {
			if first.Events[j].ComputeDedupHash() != again.Events[j].ComputeDedupHash() {
				t.Fatalf("run %d event %d changed identity", i, j)
			}
		}
	}
}

func TestParse_AndroidPlatformAttribution(t *testing.T) {
	dir := t.TempDir()
	dbPath := chromiumDB(t, dir, false)

	// Add a Chromium downloads table so download events are verified alongside visits.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, end_time INTEGER, total_bytes INTEGER, received_bytes INTEGER, state INTEGER, url TEXT);
		INSERT INTO downloads VALUES(1, '/storage/emulated/0/Download/app.apk', ?, ?, 1024, 1024, 1, 'https://updates.example.test/app.apk')`, chromiumMicros, chromiumMicros+1_000_000)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}

	p := browserhistory.New()

	// 1. Android com.android.chrome path -> com.android.chrome on visits & downloads.
	for _, evPath := range []string{
		"data/data/com.android.chrome/app_chrome/Default/History",
		"/data/data/com.android.chrome/app_chrome/Default/History",
		"android/com.android.chrome/Default/History",
		"data/data/com.example.browser/app_chrome/Default/History",
	} {
		res, err := p.ParseWithContext(dbPath, parsers.ParseContext{EvidencePath: evPath})
		if err != nil {
			t.Fatalf("ParseWithContext(%q): %v", evPath, err)
		}
		if len(res.Events) != 3 {
			t.Fatalf("ParseWithContext(%q) got %d events, want 3 (2 visits + 1 download)", evPath, len(res.Events))
		}
		for _, ev := range res.Events {
			if ev.ProcessName != "com.android.chrome" {
				t.Errorf("EvidencePath=%q event %q ProcessName = %q, want com.android.chrome", evPath, ev.EventType, ev.ProcessName)
			}
		}
	}

	// 2. Windows Chrome path -> chrome.exe preserved.
	resWin, err := p.ParseWithContext(dbPath, parsers.ParseContext{
		EvidencePath: "Users/jdoe/AppData/Local/Google/Chrome/User Data/Default/History",
	})
	if err != nil {
		t.Fatalf("ParseWithContext Windows: %v", err)
	}
	for _, ev := range resWin.Events {
		if ev.ProcessName != "chrome.exe" {
			t.Errorf("Windows Chrome event %q ProcessName = %q, want chrome.exe", ev.EventType, ev.ProcessName)
		}
	}
}

func firefoxCookiesDB(t *testing.T, dir string) string {
	t.Helper()
	dbPath := filepath.Join(dir, "cookies.sqlite")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE moz_cookies(id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO moz_cookies VALUES(1,'session_id','opaque','.portal.example.com','/',1800000000,?,?)`,
		firefoxMicros, firefoxMicros-3600_000_000); err != nil {
		t.Fatal(err)
	}
	// Row with zero lastAccessed falls back to creationTime.
	if _, err := db.Exec(`INSERT INTO moz_cookies VALUES(2,'pref','1','docs.example.com','/app',1800000000,0,?)`,
		firefoxMicros+120_000_000); err != nil {
		t.Fatal(err)
	}
	return dbPath
}

func thunderbirdCalendarDB(t *testing.T, dir string) string {
	t.Helper()
	dbPath := filepath.Join(dir, "local.sqlite")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE cal_events(cal_id INTEGER, id TEXT, time_created INTEGER, last_modified INTEGER, title TEXT, event_start INTEGER, event_end INTEGER, event_start_tz TEXT)`); err != nil {
		t.Fatal(err)
	}
	startAt := time.Date(2026, 4, 15, 14, 30, 0, 0, time.UTC)
	endAt := startAt.Add(time.Hour)
	if _, err := db.Exec(`INSERT INTO cal_events VALUES(1,'evt-001',?,?, 'Quarterly Review', ?, ?, 'America/New_York')`,
		startAt.Add(-24*time.Hour).Unix()*1_000_000,
		startAt.Add(-12*time.Hour).Unix()*1_000_000,
		startAt.Unix()*1_000_000,
		endAt.Unix()*1_000_000); err != nil {
		t.Fatal(err)
	}
	return dbPath
}

func TestTorBrowserPortableProfile_DetectAndParse(t *testing.T) {
	p := browserhistory.New()

	for _, rel := range []string{
		`Users/alice/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default/places.sqlite`,
		`Users/alice/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default/cookies.sqlite`,
		`TorBrowser/Data/Browser/profile.default/places.sqlite`,
		`TorBrowser/Data/Browser/profile.default/cookies.sqlite`,
		`Users\alice\Downloads\TorBrowser\Data\Browser\profile.default\cookies.sqlite`,
	} {
		if !p.Detect(rel) {
			t.Errorf("Detect missed portable Tor Browser artifact %q", rel)
		}
	}

	// Non-Tor Firefox cookies.sqlite must still not be claimed as browser_history.
	if p.Detect(`Users/alice/AppData/Roaming/Mozilla/Firefox/Profiles/abc.default-release/cookies.sqlite`) {
		t.Error("Detect must not claim standard Firefox cookies.sqlite as browser_history")
	}

	// Parse portable Tor Browser places.sqlite.
	dir := t.TempDir()
	placesPath := firefoxDB(t, dir)
	resPlaces, err := p.ParseWithContext(placesPath, parsers.ParseContext{
		EvidencePath: `Users/alice/Desktop/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default/places.sqlite`,
	})
	if err != nil {
		t.Fatalf("ParseWithContext Tor places.sqlite: %v", err)
	}
	if len(resPlaces.Events) != 1 {
		t.Fatalf("got %d visit events, want 1", len(resPlaces.Events))
	}
	ev := resPlaces.Events[0]
	if ev.Extra["browser"] != "firefox" || ev.Extra["browser_variant"] != "tor_browser" {
		t.Errorf("browser/variant = %q/%q, want firefox/tor_browser", ev.Extra["browser"], ev.Extra["browser_variant"])
	}
	if ev.Extra["browser_profile"] != "profile.default" {
		t.Errorf("browser_profile = %q, want profile.default", ev.Extra["browser_profile"])
	}
	if !ev.Timestamp.Equal(visitAt) {
		t.Errorf("visit timestamp = %v, want %v", ev.Timestamp, visitAt)
	}

	// Parse portable Tor Browser cookies.sqlite with lastAccessed timestamps.
	cookiesPath := firefoxCookiesDB(t, dir)
	resCookies, err := p.ParseWithContext(cookiesPath, parsers.ParseContext{
		EvidencePath: `Users/alice/Desktop/TorBrowser/Data/Browser/profile.default/cookies.sqlite`,
	})
	if err != nil {
		t.Fatalf("ParseWithContext Tor cookies.sqlite: %v", err)
	}
	if len(resCookies.Events) != 2 {
		t.Fatalf("got %d cookie events, want 2", len(resCookies.Events))
	}
	if len(resCookies.Raw) != len(resCookies.Events) {
		t.Fatal("cookie raw records must pair 1:1 with events")
	}

	// Rows ordered by lastAccessed ASC: row 2 (lastAccessed=0, creationTime fallback) or row 1.
	byName := map[string]model.Event{}
	for _, ce := range resCookies.Events {
		byName[ce.Extra["cookie_name"]] = ce
	}
	sess, ok := byName["session_id"]
	if !ok {
		t.Fatalf("missing session_id cookie event: %+v", resCookies.Events)
	}
	if sess.EventType != "browser_cookie" {
		t.Errorf("EventType = %q, want browser_cookie", sess.EventType)
	}
	if !sess.Timestamp.Equal(visitAt) {
		t.Errorf("session_id Timestamp = %v, want %v", sess.Timestamp, visitAt)
	}
	if sess.NetworkDest != "portal.example.com" {
		t.Errorf("NetworkDest = %q, want portal.example.com", sess.NetworkDest)
	}
	if sess.Extra["last_accessed"] != visitAt.UTC().Format(time.RFC3339Nano) {
		t.Errorf("last_accessed = %q, want %q", sess.Extra["last_accessed"], visitAt.UTC().Format(time.RFC3339Nano))
	}
	if sess.Extra["browser_variant"] != "tor_browser" || sess.Extra["browser_profile"] != "profile.default" {
		t.Errorf("variant/profile = %q/%q", sess.Extra["browser_variant"], sess.Extra["browser_profile"])
	}
	pref, ok := byName["pref"]
	if !ok {
		t.Fatalf("missing pref cookie event: %+v", resCookies.Events)
	}
	if !pref.Timestamp.Equal(visitAt.Add(2 * time.Minute)) {
		t.Errorf("pref fallback Timestamp = %v, want %v", pref.Timestamp, visitAt.Add(2*time.Minute))
	}
}

func TestThunderbirdCalendar_DetectAndParse(t *testing.T) {
	p := browserhistory.New()

	for _, rel := range []string{
		`Users/alice/AppData/Roaming/Thunderbird/Profiles/xyz123.default-release/calendar-data/local.sqlite`,
		`Users\alice\AppData\Roaming\Thunderbird\Profiles\xyz123.default-release\calendar-data\local.sqlite`,
		`home/alice/.thunderbird/xyz123.default-release/calendar-data/local.sqlite`,
	} {
		if !p.Detect(rel) {
			t.Errorf("Detect missed Thunderbird calendar %q", rel)
		}
	}
	// Non-Thunderbird local.sqlite must NOT be claimed.
	for _, rel := range []string{
		`Users/alice/Documents/calendar-data/local.sqlite`,
		`Users/alice/AppData/Roaming/SomeApp/local.sqlite`,
	} {
		if p.Detect(rel) {
			t.Errorf("Detect claimed unrelated %q", rel)
		}
	}

	dir := t.TempDir()
	calPath := thunderbirdCalendarDB(t, dir)
	evPath := `Users/alice/AppData/Roaming/Thunderbird/Profiles/xyz123.default-release/calendar-data/local.sqlite`
	res, err := browserhistory.ParseThunderbirdCalendar(calPath, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatalf("ParseThunderbirdCalendar: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d calendar events, want 1", len(res.Events))
	}
	if len(res.Raw) != 1 {
		t.Fatalf("got %d raw records, want 1", len(res.Raw))
	}

	ev := res.Events[0]
	wantStart := time.Date(2026, 4, 15, 14, 30, 0, 0, time.UTC)
	wantEnd := wantStart.Add(time.Hour)
	if ev.EventType != "calendar_event" {
		t.Errorf("EventType = %q, want calendar_event", ev.EventType)
	}
	if !ev.Timestamp.Equal(wantStart) {
		t.Errorf("Timestamp = %v, want %v", ev.Timestamp, wantStart)
	}
	if ev.Extra["title"] != "Quarterly Review" {
		t.Errorf("title = %q, want Quarterly Review", ev.Extra["title"])
	}
	if ev.Extra["event_start"] != wantStart.Format(time.RFC3339Nano) {
		t.Errorf("event_start = %q, want %q", ev.Extra["event_start"], wantStart.Format(time.RFC3339Nano))
	}
	if ev.Extra["event_end"] != wantEnd.Format(time.RFC3339Nano) {
		t.Errorf("event_end = %q, want %q", ev.Extra["event_end"], wantEnd.Format(time.RFC3339Nano))
	}
	if ev.Extra["event_start_tz"] != "America/New_York" {
		t.Errorf("event_start_tz = %q, want America/New_York", ev.Extra["event_start_tz"])
	}
	if ev.Extra["browser_profile"] != "xyz123.default-release" {
		t.Errorf("browser_profile = %q, want xyz123.default-release", ev.Extra["browser_profile"])
	}
	if ev.User != "alice" {
		t.Errorf("User = %q, want alice", ev.User)
	}
}
