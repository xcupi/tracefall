// Package browserhistory parses browser history databases.
//
// # Exactly which formats, and no more
//
// Two SQLite schemas are supported, and the artifact catalog says so
// rather than claiming "browser history" generically:
//
//	Chromium  Chrome, Edge, Brave, Opera and other Chromium forks --
//	          the "History" database, tables urls + visits
//	Firefox   places.sqlite, tables moz_places + moz_historyvisits
//
// Safari, Internet Explorer/WebCacheV01.dat (ESE), and any other format
// are NOT parsed. A database matching neither schema is reported as a
// structured parse failure naming what was found.
//
// # Evidence is never modified
//
// This is the part that matters most. Opening a SQLite database normally
// can WRITE to it: if a hot write-ahead log or rollback journal is
// present -- which is exactly what copying a profile from a running
// machine produces -- SQLite recovers it, checkpointing the WAL into the
// main database and deleting the sidecar files. That silently alters
// evidence and destroys the -wal that a competent examiner would want.
//
// Two approaches were measured against a database with an uncheckpointed
// WAL:
//
//	plain open       evidence file's hash CHANGED, -wal and -shm deleted
//	immutable=1      evidence unchanged, but the database was unreadable
//	                 (its schema lived in the WAL)
//
// So neither is acceptable alone. This package instead copies the
// database AND its sidecars into a scratch directory and opens the COPY,
// where SQLite may recover freely. The evidence is opened read-only, for
// reading bytes, and is never handed to SQLite at all. Verified by
// TestParse_DoesNotModifyEvidence.
package browserhistory

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // the pure-Go driver Tracefall already depends on

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const parserName = "browserhistory@1"

var (
	// ErrNotSQLite means the file is not a SQLite database.
	ErrNotSQLite = errors.New("browserhistory: not a SQLite database")
	// ErrUnknownSchema means it IS SQLite, but matches no history schema
	// this package knows.
	ErrUnknownSchema = errors.New("browserhistory: SQLite database does not match a supported browser history schema")
	// ErrTooLarge means the database exceeds the size ceiling.
	ErrTooLarge = errors.New("browserhistory: database exceeds the maximum size")
)

const (
	sqliteMagic  = "SQLite format 3\x00"
	maxDBBytes   = 2 << 30 // 2 GiB
	maxVisitRows = 500_000
)

// Flavor identifies which supported schema a database matched.
type Flavor string

const (
	FlavorChromium                Flavor = "chromium"
	FlavorFirefox                 Flavor = "firefox"
	FlavorFirefoxCookies          Flavor = "firefox_cookies"
	FlavorFirefoxAndroidDownloads Flavor = "firefox_android_downloads"
	FlavorThunderbirdCalendar     Flavor = "thunderbird_calendar"
)

// Parser implements parsers.ArtifactParser and parsers.ContentDetector.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactBrowserHistory }

// EventArtifactTypes declares that this parser also produces DOWNLOAD
// events (Phase 16).
//
// Both browsers keep downloads in the same database as visits, so they
// are read by this parser -- but a download is a different claim from a
// page visit and carries its own artifact type. Declaring it here is
// what makes the capability registry label and classify it properly
// instead of falling back to a generated name. See
// parsers.EventArtifactTypeSource.
func (Parser) EventArtifactTypes() []string {
	return []string{model.ArtifactBrowserDownload}
}

// Detect matches the filenames the supported browsers use, plus portable Tor
// Browser cookies.sqlite and Thunderbird calendar-data/local.sqlite databases.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	switch path.Base(norm) {
	case "history", "places.sqlite", "mozac_downloads_database":
		return true
	case "cookies.sqlite":
		return isTorBrowserPath(norm)
	case "local.sqlite":
		return isThunderbirdCalendarPath(norm)
	}
	return false
}

// ConfirmContent backs the filename match with the bytes: a file called
// "History" that is not a SQLite database is not claimed, so it is
// reported as unrecognized rather than as broken browser history.
func (Parser) ConfirmContent(header []byte) bool { return IsSQLite(header) }

// IsSQLite reports whether header carries the SQLite file signature.
func IsSQLite(header []byte) bool {
	return len(header) >= len(sqliteMagic) && string(header[:len(sqliteMagic)]) == sqliteMagic
}

// NOTE ON CONTENT DETECTION -- and why this parser no longer has any.
//
// DetectContent used to return true for ANY SQLite database, on the
// reasoning that discovery cannot open a file to read its schema and a
// stray SQLite database is rare. In a real Windows image it is not rare
// at all. A single browser profile holds Cookies, Favicons, Login Data,
// Web Data, Media History, Top Sites, Shortcuts, Network Action
// Predictor, QuotaManager, Reporting and NEL, Safe Browsing Cookies and
// more, and the OS adds wpndatabase.db, queue.sqlite3 and others
// elsewhere. Every one of them was catalogued as "Browser history
// (Chromium / Firefox)" and then failed at import with "not a browser
// history schema" -- 25 files in one image, each reported as broken
// evidence when nothing was broken and none of them was ever history.
//
// Browser history is now claimed by NAME ONLY -- "History" and
// "places.sqlite", the two names the formats actually define -- with the
// bytes confirming that the file is a SQLite database. The other
// databases are recognized for what they are (see
// browserdb.Recognize) and catalogued as a browser artifact Tracefall
// does not parse, which is the truth about them.
//
// The cost is that a RENAMED history database is no longer detected.
// That is the right trade: the previous behaviour did not detect renamed
// history either, it merely claimed everything and let the parser sort
// it out at import, turning a classification question into a page of
// parse errors.

// Visit is one recorded page visit.
type Visit struct {
	URL        string
	Title      string
	VisitTime  time.Time
	VisitCount int
}

// Parse reads a browser history database and emits one event per visit.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext uses the evidence-relative path for browser context.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if info.Size() > maxDBBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, info.Size())
	}
	header := make([]byte, len(sqliteMagic))
	f, err := os.Open(absPath) // read-only; the evidence is never opened for writing
	if err != nil {
		return parsers.ParseResult{}, err
	}
	n, _ := io.ReadFull(f, header)
	f.Close()
	if n < len(sqliteMagic) || string(header[:n]) != sqliteMagic {
		return parsers.ParseResult{}, ErrNotSQLite
	}

	work, cleanup, err := copyForReading(absPath)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browserhistory: preparing a working copy: %w", err)
	}
	defer cleanup()

	db, err := sql.Open("sqlite", work)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browserhistory: opening the working copy: %w", err)
	}
	defer db.Close()

	flavor, err := detectFlavor(db)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	sourceName := filepath.Base(absPath)
	profile := profileFromPath(ctx.EvidencePath)
	user := normalize.UserFromEvidencePath(ctx.EvidencePath)
	pathForPlatform := ctx.EvidencePath
	if pathForPlatform == "" {
		pathForPlatform = absPath
	}
	procName := browserProcessForPath(flavor, pathForPlatform)
	isTor := isTorBrowserPath(pathForPlatform)

	if flavor == FlavorFirefoxCookies {
		return parseFirefoxCookies(db, sourceName, profile, user, procName, isTor)
	}
	if flavor == FlavorFirefoxAndroidDownloads {
		return parseFirefoxAndroidDownloads(db, sourceName, profile, user)
	}
	if flavor == FlavorThunderbirdCalendar {
		return parseThunderbirdCalendar(db, sourceName, profile, user)
	}

	visits, err := readVisits(db, flavor)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browserhistory: reading visits: %w", err)
	}

	var out parsers.ParseResult
	for i, v := range visits {
		if v.VisitTime.IsZero() {
			// A visit row with no usable timestamp cannot be placed on a
			// timeline, and the database file's mtime is not a visit
			// time. Dropped rather than invented -- the same rule the
			// other parsers follow.
			continue
		}
		extra := map[string]string{
			"browser":         string(flavor),
			"browser_source":  sourceName,
			"url":             truncate(v.URL, 2048),
			"visit_count":     strconv.Itoa(v.VisitCount),
			"timestamp_epoch": epochNote(flavor),
		}
		if v.Title != "" {
			extra["page_title"] = truncate(v.Title, 512)
		}
		if profile != "" {
			extra["browser_profile"] = profile
		}
		if isTor && flavor == FlavorFirefox {
			extra["browser_variant"] = "tor_browser"
		}

		ev := model.Event{
			Timestamp:   v.VisitTime.UTC(),
			User:        user,
			EventType:   model.EventBrowserVisit,
			ProcessName: procName,
			FilePath:    sourceName,
			// NetworkDest carries the visited host, so browser activity
			// groups under the network category and participates in
			// entity/temporal correlation the same way any other
			// network-adjacent event does -- matching how the Sysmon DNS
			// event type is already handled.
			NetworkDest:     hostFromURL(v.URL),
			ArtifactType:    model.ArtifactBrowserHistory,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: "visit:" + strconv.Itoa(i),
			Extra:           extra,
		}

		rawJSON, _ := json.Marshal(map[string]any{
			"browser":     string(flavor),
			"source_file": sourceName,
			"url":         v.URL,
			"title":       v.Title,
			"visit_time":  v.VisitTime.UTC(),
			"visit_count": v.VisitCount,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)})
	}

	// Downloads live in the SAME database as visits for both browsers,
	// so they are read here rather than by a parser that could never
	// claim the file. They become their own artifact type -- a download
	// and a page visit are different claims. See downloads.go.
	//
	// A database with no downloads is not an error: history that records
	// no downloads is a valid artifact with zero records of that kind.
	downloads, derr := readDownloads(db, flavor)
	if derr == nil {
		dEvents, dRaw := downloadEvents(downloads, flavor, sourceName, profile, user, procName)
		out.Events = append(out.Events, dEvents...)
		out.Raw = append(out.Raw, dRaw...)
	}
	return out, nil
}

// copyForReading copies the database and any sidecar files into a
// scratch directory, returning the path of the copy.
//
// The sidecars matter: a -wal holds committed transactions that are not
// yet in the main database, so omitting it would silently lose the most
// recent browsing -- exactly the part an investigation usually cares
// about most.
func copyForReading(dbPath string) (workPath string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "tracefall-browserdb-")
	if err != nil {
		return "", func() {}, err
	}
	cleanup = func() { os.RemoveAll(dir) }

	base := filepath.Base(dbPath)
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		src := dbPath + suffix
		if _, statErr := os.Stat(src); statErr != nil {
			continue // absent sidecars are normal
		}
		if copyErr := copyFile(src, filepath.Join(dir, base+suffix)); copyErr != nil {
			cleanup()
			return "", func() {}, copyErr
		}
	}
	return filepath.Join(dir, base), cleanup, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

// detectFlavor identifies the schema by the tables actually present,
// never by filename.
func detectFlavor(db *sql.DB) (Flavor, error) {
	names := map[string]bool{}
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		// Unreadable master table means this is not a usable database.
		return "", fmt.Errorf("%w: %v", ErrUnknownSchema, err)
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err == nil {
			names[strings.ToLower(n)] = true
		}
	}
	rows.Close()

	switch {
	case names["urls"] && names["visits"]:
		return FlavorChromium, nil
	case names["moz_places"] && names["moz_historyvisits"]:
		return FlavorFirefox, nil
	case names["moz_cookies"]:
		return FlavorFirefoxCookies, nil
	case names["downloads"] && hasColumn(db, "downloads", "file_name") && (hasColumn(db, "downloads", "created_at") || hasColumn(db, "downloads", "created_time")):
		return FlavorFirefoxAndroidDownloads, nil
	case names["cal_events"]:
		return FlavorThunderbirdCalendar, nil
	default:
		return "", fmt.Errorf("%w (tables found: %s)", ErrUnknownSchema, sortedNames(names))
	}
}

// readVisits pulls the visit rows for the detected schema.
//
// Timestamp conversion, documented in docs/evidence-triage.md:
//
//	Chromium  microseconds since 1601-01-01 UTC (the WebKit/Windows epoch)
//	Firefox   microseconds since 1970-01-01 UTC (the Unix epoch)
//
// Getting these the wrong way round misplaces every visit by roughly
// 369 years, so each is converted by its own explicit function rather
// than a shared "microseconds" helper.
func readVisits(db *sql.DB, flavor Flavor) ([]Visit, error) {
	var query string
	switch flavor {
	case FlavorChromium:
		query = `SELECT u.url, u.title, v.visit_time, u.visit_count
		         FROM visits v JOIN urls u ON u.id = v.url
		         ORDER BY v.visit_time ASC, v.id ASC`
	case FlavorFirefox:
		if hasColumn(db, "moz_places", "visit_count") {
			query = `SELECT p.url, IFNULL(p.title,''), v.visit_date, IFNULL(p.visit_count,0)
			         FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id
			         ORDER BY v.visit_date ASC, v.id ASC`
		} else {
			// Firefox for Android (Fenix / Mozilla Application Services) splits
			// visit_count into visit_count_local + visit_count_remote.
			query = `SELECT p.url, IFNULL(p.title,''), v.visit_date,
			         IFNULL(p.visit_count_local,0) + IFNULL(p.visit_count_remote,0)
			         FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id
			         ORDER BY v.visit_date ASC, v.id ASC`
		}
	default:
		return nil, ErrUnknownSchema
	}

	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Visit
	for rows.Next() {
		if len(out) >= maxVisitRows {
			break
		}
		var url, title string
		var raw sql.NullInt64
		var count sql.NullInt64
		if err := rows.Scan(&url, &title, &raw, &count); err != nil {
			continue // one unreadable row must not discard the rest
		}
		v := Visit{URL: url, Title: title, VisitCount: int(count.Int64)}
		if raw.Valid {
			switch flavor {
			case FlavorChromium:
				v.VisitTime = fromWebKitMicroseconds(raw.Int64)
			case FlavorFirefox:
				v.VisitTime = fromFirefoxEpoch(raw.Int64)
			}
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// fromWebKitMicroseconds converts microseconds since 1601-01-01 UTC.
func fromWebKitMicroseconds(us int64) time.Time {
	if us <= 0 {
		return time.Time{}
	}
	const epochDeltaSeconds = 11644473600
	sec := us/1_000_000 - epochDeltaSeconds
	return plausible(time.Unix(sec, (us%1_000_000)*1000).UTC())
}

// fromUnixMicroseconds converts microseconds since 1970-01-01 UTC.
func fromUnixMicroseconds(us int64) time.Time {
	if us <= 0 {
		return time.Time{}
	}
	return plausible(time.Unix(us/1_000_000, (us%1_000_000)*1000).UTC())
}

// fromFirefoxEpoch converts desktop Firefox Unix microseconds (> 1e14) or
// Firefox for Android (Fenix) Unix milliseconds (1e11..1e14) to UTC.
func fromFirefoxEpoch(raw int64) time.Time {
	if raw <= 0 {
		return time.Time{}
	}
	if raw >= 100_000_000_000_000 { // >= 1e14 -> Unix microseconds
		return fromUnixMicroseconds(raw)
	}
	if raw >= 100_000_000_000 { // 1e11..1e14 -> Unix milliseconds (Fenix Android)
		return plausible(time.UnixMilli(raw).UTC())
	}
	return time.Time{}
}

// parseFirefoxAndroidDownloads reads Mozilla Android Components'
// mozac_downloads_database (downloads table: url, file_name, content_type,
// content_length, destination_directory, created_at / created_time).
func parseFirefoxAndroidDownloads(db *sql.DB, sourceName, profile, user string) (parsers.ParseResult, error) {
	tsCol := "created_at"
	if !hasColumn(db, "downloads", "created_at") {
		tsCol = "created_time"
	}
	rows, err := db.Query(`SELECT IFNULL(url,''), IFNULL(file_name,''), IFNULL(content_type,''),
		IFNULL(content_length,0), IFNULL(destination_directory,''), IFNULL(` + tsCol + `,0)
		FROM downloads ORDER BY ` + tsCol + ` ASC LIMIT 50000`)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browserhistory: reading firefox android downloads: %w", err)
	}
	defer rows.Close()

	var out parsers.ParseResult
	idx := 0
	for rows.Next() {
		var urlStr, fileName, contentType, destDir string
		var contentLen, createdMs int64
		if err := rows.Scan(&urlStr, &fileName, &contentType, &contentLen, &destDir, &createdMs); err != nil {
			continue
		}
		ts := fromFirefoxEpoch(createdMs)
		if ts.IsZero() {
			continue
		}
		targetPath := fileName
		if destDir != "" && fileName != "" {
			targetPath = destDir + "/" + fileName
		}
		ref := "mozac_download:" + strconv.Itoa(idx)
		idx++
		extra := map[string]string{
			"browser":          "firefox_android",
			"browser_source":   sourceName,
			"download_url":     truncate(urlStr, 2048),
			"url":              truncate(urlStr, 2048),
			"file_name":        truncate(fileName, 512),
			"content_type":     truncate(contentType, 256),
			"received_bytes":   strconv.FormatInt(contentLen, 10),
			"timestamp_epoch":  "milliseconds since 1970-01-01 UTC (Unix epoch)",
			"evidence_meaning": "Firefox for Android (Mozilla Android Components) recorded a file download in mozac_downloads_database.",
		}
		if profile != "" {
			extra["browser_profile"] = profile
		}
		ev := model.Event{
			Timestamp:       ts.UTC(),
			User:            user,
			EventType:       model.EventBrowserDownload,
			ProcessName:     "org.mozilla.firefox",
			FilePath:        targetPath,
			NetworkDest:     hostFromURL(urlStr),
			ArtifactType:    model.ArtifactBrowserDownload,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"browser":        "firefox_android",
			"source_file":    sourceName,
			"url":            urlStr,
			"file_name":      fileName,
			"content_type":   contentType,
			"content_length": contentLen,
			"created_time":   ts.UTC(),
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
	}
	return out, rows.Err()
}

// plausible rejects timestamps outside a believable range rather than
// placing a visit in the year 1601 or 30000 -- a wrong epoch shows up as
// an absurd date, and an absurd date is dropped, not displayed.
func plausible(t time.Time) time.Time {
	if t.Year() < 1995 || t.Year() > 2200 {
		return time.Time{}
	}
	return t
}

func epochNote(f Flavor) string {
	if f == FlavorChromium {
		return "microseconds since 1601-01-01 UTC (WebKit epoch)"
	}
	return "microseconds since 1970-01-01 UTC (Unix epoch)"
}

func browserProcess(f Flavor) string {
	if f == FlavorChromium {
		return "chrome.exe"
	}
	return "firefox.exe"
}

// browserProcessForPath attributes Android browser history paths (containing
// com.android.chrome, org.mozilla.firefox, /data/data/, or /data/user/) to
// their Android package process name rather than Windows desktop binaries.
func browserProcessForPath(f Flavor, evPath string) string {
	if isAndroidBrowserPath(evPath) {
		if f == FlavorChromium {
			return "com.android.chrome"
		}
		return "org.mozilla.firefox"
	}
	return browserProcess(f)
}

func isAndroidBrowserPath(evPath string) bool {
	lower := strings.ToLower(strings.ReplaceAll(evPath, `\`, "/"))
	return strings.Contains(lower, "com.android.chrome") ||
		strings.Contains(lower, "org.mozilla.firefox") ||
		strings.Contains(lower, "/data/data/") ||
		strings.HasPrefix(lower, "data/data/") ||
		strings.Contains(lower, "/data/user/") ||
		strings.HasPrefix(lower, "data/user/")
}

// hostFromURL extracts the host without parsing the whole URL, so a
// malformed URL cannot produce an error -- it simply yields "".
func hostFromURL(u string) string {
	rest := u
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.Index(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.Index(rest, ":"); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// profileFromPath recovers the browser profile directory name from the
// evidence path when it contains one, e.g. ".../User Data/Default/History".
func profileFromPath(p string) string {
	parts := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
	for i := len(parts) - 2; i >= 0; i-- {
		seg := parts[i]
		low := strings.ToLower(seg)
		if strings.EqualFold(seg, "Default") || strings.HasPrefix(low, "profile ") ||
			strings.HasPrefix(low, "profile.") || strings.HasSuffix(low, ".default-release") ||
			strings.HasSuffix(low, ".default-esr") || strings.HasSuffix(low, ".default") {
			return seg
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func sortedNames(set map[string]bool) string {
	var out []string
	for n := range set {
		out = append(out, n)
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return strings.Join(out, ", ")
}
