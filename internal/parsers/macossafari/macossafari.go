// Package macossafari parses macOS Safari browser artifacts:
//
//  1. Safari History.db (SQLite: history_items + history_visits tables, Mac Absolute Time)
//  2. Safari Downloads.plist (binary bplist00 or XML plist: DownloadHistory array)
//
// # Forensic limits
//
//   - Safari History.db records navigation visits in Mac Absolute Time (seconds
//     since 2001-01-01T00:00:00Z). A history record reflects browser history
//     state and does not by itself prove user intent or full HTTP response
//     contents.
//   - Safari Downloads.plist records browser download entries; presence of an
//     entry does not prove the downloaded file was executed or remains on disk.
//
// # Safety
//
//   - SQLite databases and any sibling -wal / -shm / -journal files (up to a
//     bounded size ceiling) are copied into a private scratch directory before
//     SQLite opens the copy. Original evidence files are never modified.
//   - URL userinfo credentials and sensitive query/fragment parameters are
//     redacted BEFORE storing URLs in Event.Extra or RawEvidence.
//   - Binary bookmark blobs (DownloadEntryBookmarkBlob) are never copied into
//     Event.Extra or RawEvidence.
package macossafari

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver already in go.mod

	"tracefall/internal/appleplist"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName               = "macossafari@1"
	artifactMacOSSafari      = "macos_safari"
	eventMacOSSafariVisit    = "macos_safari_visit"
	eventMacOSSafariDownload = "macos_safari_download"
	providerName             = "macOS Safari"

	sqliteMagic = "SQLite format 3\x00"
	maxDBBytes  = 512 << 20 // 512 MiB ceiling per database or sidecar file

	claimNoteVisit    = "Safari History.db records browser navigation visits in Mac Absolute Time (2001-01-01 epoch); visit records reflect browser history state and do not prove full response contents or execution."
	claimNoteDownload = "Safari Downloads.plist records browser download history entries; presence does not prove the downloaded file was executed or remains on disk."
)

// maxRows caps emitted events per artifact (var so tests can exercise the cap).
var maxRows = 50000

var (
	// ErrNotSafariArtifact means the file header is neither SQLite 3 nor an Apple plist.
	ErrNotSafariArtifact = errors.New("macossafari: file is neither a SQLite database nor an Apple property list")
	// ErrNotSafariHistoryDB means the file is SQLite but lacks Safari's history_items / history_visits schema.
	ErrNotSafariHistoryDB = errors.New("macossafari: SQLite database is not a macOS Safari History.db database")
	// ErrNotSafariDownloadsPlist means the file is a plist but lacks the DownloadHistory array.
	ErrNotSafariDownloadsPlist = errors.New("macossafari: property list is not a macOS Safari Downloads.plist")
	// ErrTooLarge means the artifact or a SQLite sidecar exceeds the size ceiling.
	ErrTooLarge = errors.New("macossafari: artifact exceeds maximum supported size")
)

var sensitiveQueryParams = map[string]struct{}{
	"token":                {},
	"access_token":         {},
	"sig":                  {},
	"signature":            {},
	"key":                  {},
	"api_key":              {},
	"apikey":               {},
	"password":             {},
	"passwd":               {},
	"secret":               {},
	"auth":                 {},
	"session":              {},
	"jwt":                  {},
	"x-amz-signature":      {},
	"x-amz-security-token": {},
	"sas":                  {},
}

var (
	fallbackUserinfoRe = regexp.MustCompile(`(://)([^/@\s]+)@`)
	fallbackParamRe    = regexp.MustCompile(`(?i)([?&#])(token|access_token|sig|signature|key|api_key|apikey|password|passwd|secret|auth|session|jwt|x-amz-signature|x-amz-security-token|sas)=([^&#\s]*)`)
)

// Parser implements parsers.ArtifactParser, parsers.ContentConfirmer, and
// parsers.ContextualParser for macOS Safari History.db and Downloads.plist.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContextualParser = Parser{}
)

// New returns a new macOS Safari artifact parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactMacOSSafari }

// Detect matches Safari History.db and Downloads.plist strictly by Safari path
// context or explicit exported basenames (safari_history.db,
// safari_downloads.plist), rejecting AppleDouble (._*) files, SQLite sidecars
// (-wal/-shm/-journal), and generic/Chromium History or non-Safari plists.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	norm = strings.TrimLeft(norm, "/")
	if norm == "" {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == "/" || strings.HasPrefix(base, "._") {
		return false
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if strings.HasSuffix(base, suffix) {
			return false
		}
	}
	inSafariDir := strings.Contains("/"+norm, "/safari/")
	switch base {
	case "safari_history.db", "safari_downloads.plist":
		return true
	case "history.db", "downloads.plist":
		return inSafariDir
	default:
		return false
	}
}

func isSQLiteHeader(header []byte) bool {
	return len(header) >= len(sqliteMagic) && string(header[:len(sqliteMagic)]) == sqliteMagic
}

// ConfirmContent accepts SQLite 3 databases (History.db) and binary/XML Apple
// property lists (Downloads.plist).
func (Parser) ConfirmContent(header []byte) bool {
	return isSQLiteHeader(header) || appleplist.Sniff(header)
}

// Parse reads a Safari artifact without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext dispatches Safari History.db (SQLite) or Downloads.plist
// (bplist00/XML) based on file magic and derives user attribution from
// ctx.EvidencePath when present.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	hdr := make([]byte, 4096)
	n, readErr := io.ReadFull(f, hdr)
	f.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return parsers.ParseResult{}, readErr
	}
	head := hdr[:n]

	switch {
	case isSQLiteHeader(head):
		return p.parseHistoryDB(absPath, info.Size(), ctx)
	case appleplist.Sniff(head):
		return p.parseDownloadsPlist(absPath, info.Size(), ctx)
	default:
		return parsers.ParseResult{}, ErrNotSafariArtifact
	}
}

func (Parser) parseHistoryDB(absPath string, size int64, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	if size > maxDBBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, size)
	}

	work, hasWAL, hasSHM, cleanup, err := copyForReading(absPath)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macossafari: staging working copy: %w", err)
	}
	defer cleanup()

	db, err := openWorkingCopy(work, hasWAL, hasSHM)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macossafari: opening working copy: %w", err)
	}
	defer db.Close()

	tables, err := listTables(db)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macossafari: reading schema: %w", err)
	}
	itemsTable, hasItems := tables["history_items"]
	visitsTable, hasVisits := tables["history_visits"]
	if !hasItems || !hasVisits {
		return parsers.ParseResult{}, fmt.Errorf("%w (tables present: %s)", ErrNotSafariHistoryDB, joinTableNames(tables))
	}

	itemCols, err := tableColumns(db, itemsTable)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macossafari: inspecting %s columns: %w", itemsTable, err)
	}
	visitCols, err := tableColumns(db, visitsTable)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macossafari: inspecting %s columns: %w", visitsTable, err)
	}
	if itemCols["id"] == "" || itemCols["url"] == "" ||
		visitCols["id"] == "" || visitCols["history_item"] == "" || visitCols["visit_time"] == "" {
		return parsers.ParseResult{}, fmt.Errorf("%w: missing required history_items/history_visits columns", ErrNotSafariHistoryDB)
	}

	colExpr := func(alias string, cols map[string]string, name, fallback string) string {
		if actual := cols[name]; actual != "" {
			return alias + `."` + strings.ReplaceAll(actual, `"`, `""`) + `"`
		}
		return fallback
	}

	limit := maxRows
	if limit <= 0 {
		limit = 50000
	}

	query := fmt.Sprintf(
		`SELECT %s, %s, %s, IFNULL(CAST(%s AS TEXT), ''), IFNULL(CAST(%s AS TEXT), ''), %s, %s, %s, %s, %s, %s `+
			`FROM "%s" v LEFT JOIN "%s" i ON %s = %s `+
			`ORDER BY %s ASC, %s ASC LIMIT %d`,
		colExpr("v", visitCols, "id", "NULL"),
		colExpr("v", visitCols, "history_item", "NULL"),
		colExpr("v", visitCols, "visit_time", "NULL"),
		colExpr("i", itemCols, "url", "''"),
		colExpr("v", visitCols, "title", "''"),
		colExpr("i", itemCols, "visit_count", "NULL"),
		colExpr("v", visitCols, "http_non_get", "NULL"),
		colExpr("v", visitCols, "load_successful", "NULL"),
		colExpr("v", visitCols, "redirect_source", "NULL"),
		colExpr("v", visitCols, "redirect_destination", "NULL"),
		colExpr("v", visitCols, "origin", "NULL"),
		strings.ReplaceAll(visitsTable, `"`, `""`),
		strings.ReplaceAll(itemsTable, `"`, `""`),
		colExpr("v", visitCols, "history_item", "NULL"),
		colExpr("i", itemCols, "id", "NULL"),
		colExpr("v", visitCols, "visit_time", "NULL"),
		colExpr("v", visitCols, "id", "NULL"),
		limit+1,
	)

	rows, err := db.Query(query)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macossafari: querying History.db: %w", err)
	}
	defer rows.Close()

	relPath := normalizeEvidencePath(ctx.EvidencePath, absPath)
	user := macOSUserFromPath(ctx.EvidencePath)
	sourceName := filepath.Base(absPath)

	cov := &model.ParseCoverage{}
	out := parsers.ParseResult{Coverage: cov}

	rowIdx := 0
	for rows.Next() {
		if rowIdx >= limit {
			cov.LimitReached = true
			cov.Notes = append(cov.Notes, fmt.Sprintf("Safari history row cap reached (%d rows); additional rows were omitted", limit))
			break
		}

		var (
			visitID        sql.NullInt64
			itemID         sql.NullInt64
			rawVisitTime   any
			rawURL         string
			title          string
			visitCount     sql.NullInt64
			httpNonGet     sql.NullInt64
			loadSuccessful sql.NullInt64
			redirectSource sql.NullInt64
			redirectDest   sql.NullInt64
			origin         sql.NullInt64
		)

		if err := rows.Scan(
			&visitID,
			&itemID,
			&rawVisitTime,
			&rawURL,
			&title,
			&visitCount,
			&httpNonGet,
			&loadSuccessful,
			&redirectSource,
			&redirectDest,
			&origin,
		); err != nil {
			cov.RecordsFailed++
			continue
		}

		rowIdx++
		cov.RecordsRead++

		// Redact URL credentials and sensitive query parameters BEFORE storing anywhere.
		redactedURL := redactURL(strings.TrimSpace(rawURL))
		title = strings.TrimSpace(title)

		ts, macAbsVal, hasTS := macAbsoluteTimeFromSQL(rawVisitTime)
		if !hasTS {
			cov.Undated++
		}

		domain, port, _, _ := extractURLMetadata(redactedURL)

		ref := fmt.Sprintf("safari_visit:%d", rowIdx)
		if visitID.Valid {
			ref = fmt.Sprintf("safari_visit:%d", visitID.Int64)
		}

		extra := map[string]string{
			"claim_note": claimNoteVisit,
		}
		if redactedURL != "" {
			extra["url"] = redactedURL
		}
		if title != "" {
			extra["title"] = title
		}
		if domain != "" {
			extra["domain"] = domain
		}
		if visitCount.Valid {
			extra["visit_count"] = strconv.FormatInt(visitCount.Int64, 10)
		}
		if httpNonGet.Valid {
			extra["http_non_get"] = strconv.FormatBool(httpNonGet.Int64 != 0)
		}
		if loadSuccessful.Valid {
			extra["load_successful"] = strconv.FormatBool(loadSuccessful.Int64 != 0)
		}
		if redirectSource.Valid {
			extra["redirect_source"] = strconv.FormatInt(redirectSource.Int64, 10)
		}
		if redirectDest.Valid {
			extra["redirect_destination"] = strconv.FormatInt(redirectDest.Int64, 10)
		}
		if origin.Valid {
			extra["origin"] = strconv.FormatInt(origin.Int64, 10)
		}

		ev := model.Event{
			Timestamp:       ts,
			User:            user,
			EventType:       eventMacOSSafariVisit,
			Provider:        providerName,
			FilePath:        relPath,
			NetworkDest:     domain,
			NetworkDestPort: port,
			ArtifactType:    artifactMacOSSafari,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"source_file": sourceName,
			"url":         redactedURL,
			"title":       title,
			"domain":      domain,
		}
		if visitID.Valid {
			rawObj["visit_id"] = visitID.Int64
		}
		if itemID.Valid {
			rawObj["history_item_id"] = itemID.Int64
		}
		if visitCount.Valid {
			rawObj["visit_count"] = visitCount.Int64
		}
		if httpNonGet.Valid {
			rawObj["http_non_get"] = httpNonGet.Int64 != 0
		}
		if loadSuccessful.Valid {
			rawObj["load_successful"] = loadSuccessful.Int64 != 0
		}
		if redirectSource.Valid {
			rawObj["redirect_source"] = redirectSource.Int64
		}
		if redirectDest.Valid {
			rawObj["redirect_destination"] = redirectDest.Int64
		}
		if origin.Valid {
			rawObj["origin"] = origin.Int64
		}
		if hasTS {
			rawObj["mac_absolute_timestamp"] = macAbsVal
			rawObj["timestamp_utc"] = ts.Format(time.RFC3339Nano)
		}
		rawJSON, _ := json.Marshal(rawObj)

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             string(rawJSON),
		})
		cov.Mapped++
	}
	if err := rows.Err(); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macossafari: iterating History.db rows: %w", err)
	}
	return out, nil
}

func (Parser) parseDownloadsPlist(absPath string, size int64, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	if size > appleplist.MaxPlistBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, size)
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	dict, format, err := appleplist.ParseDict(data)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macossafari: parsing Downloads.plist: %w", err)
	}

	rawHist, ok := dict["DownloadHistory"]
	if !ok {
		return parsers.ParseResult{}, fmt.Errorf("%w: missing DownloadHistory key", ErrNotSafariDownloadsPlist)
	}
	entries, isSlice := rawHist.([]any)
	if !isSlice {
		return parsers.ParseResult{}, fmt.Errorf("%w: DownloadHistory is %T, want array", ErrNotSafariDownloadsPlist, rawHist)
	}

	relPath := normalizeEvidencePath(ctx.EvidencePath, absPath)
	ctxUser := macOSUserFromPath(ctx.EvidencePath)
	sourceName := filepath.Base(absPath)

	limit := maxRows
	if limit <= 0 {
		limit = 50000
	}

	cov := &model.ParseCoverage{}
	out := parsers.ParseResult{Coverage: cov}

	for idx, rawEntry := range entries {
		if len(out.Events) >= limit {
			cov.LimitReached = true
			cov.Notes = append(cov.Notes, fmt.Sprintf("Safari download row cap reached (%d rows); additional entries were omitted", limit))
			break
		}

		cov.RecordsRead++
		entry, ok := rawEntry.(map[string]any)
		if !ok {
			cov.RecordsFailed++
			continue
		}

		// Redact URL BEFORE extracting or storing anything in Event, Extra, or RawEvidence.
		rawURL := strings.TrimSpace(appleplist.StringVal(entry, "DownloadEntryURL"))
		redactedURL := redactURL(rawURL)

		downloadPath := strings.TrimSpace(appleplist.StringVal(entry, "DownloadEntryPath"))
		identifier := strings.TrimSpace(appleplist.StringVal(entry, "DownloadEntryIdentifier"))

		bytesLoaded, hasBytesLoaded := intValPresent(entry, "DownloadEntryProgressBytesSoFar")
		bytesTotal, hasBytesTotal := intValPresent(entry, "DownloadEntryProgressTotalToLoad")

		dateAdded := appleplist.TimeVal(entry, "DownloadEntryDateAddedKey")
		dateFinished := appleplist.TimeVal(entry, "DownloadEntryDateFinishedKey")

		var ts time.Time
		switch {
		case !dateAdded.IsZero():
			ts = dateAdded.UTC()
		case !dateFinished.IsZero():
			ts = dateFinished.UTC()
		default:
			cov.Undated++
		}

		downloadHost, downloadPort, urlFilename, urlExt := extractURLMetadata(redactedURL)
		downloadFilename, downloadExt := extractPathFilenameAndExt(downloadPath)
		if downloadFilename == "" {
			downloadFilename = urlFilename
			downloadExt = urlExt
		}

		user := ctxUser
		if user == "" {
			user = macOSUserFromPath(downloadPath)
		}

		filePath := downloadPath
		if filePath == "" {
			filePath = relPath
		}

		ref := fmt.Sprintf("safari_download:%d", idx+1)
		if identifier != "" {
			ref = "safari_download:" + identifier
		}

		extra := map[string]string{
			"plist_format": string(format),
			"claim_note":   claimNoteDownload,
		}
		if redactedURL != "" {
			extra["url"] = redactedURL
		}
		if downloadPath != "" {
			extra["download_path"] = downloadPath
		}
		if downloadFilename != "" {
			extra["download_filename"] = downloadFilename
		}
		if downloadExt != "" {
			extra["download_ext"] = downloadExt
		}
		if downloadHost != "" {
			extra["download_host"] = downloadHost
		}
		if hasBytesLoaded {
			extra["bytes_loaded"] = strconv.FormatInt(bytesLoaded, 10)
		}
		if hasBytesTotal {
			extra["bytes_total"] = strconv.FormatInt(bytesTotal, 10)
		}
		if !dateAdded.IsZero() {
			extra["date_added"] = dateAdded.UTC().Format(time.RFC3339Nano)
		}
		if !dateFinished.IsZero() {
			extra["date_finished"] = dateFinished.UTC().Format(time.RFC3339Nano)
		}
		if identifier != "" {
			extra["identifier"] = identifier
		}

		ev := model.Event{
			Timestamp:       ts,
			User:            user,
			EventType:       eventMacOSSafariDownload,
			Provider:        providerName,
			FilePath:        filePath,
			NetworkDest:     downloadHost,
			NetworkDestPort: downloadPort,
			ArtifactType:    artifactMacOSSafari,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}

		// Sanitized allowlist for RawEvidence: NEVER include DownloadEntryBookmarkBlob
		// or unredacted URLs.
		rawObj := map[string]any{
			"source_file":       sourceName,
			"plist_format":      string(format),
			"identifier":        identifier,
			"url":               redactedURL,
			"download_path":     downloadPath,
			"download_filename": downloadFilename,
			"download_ext":      downloadExt,
			"download_host":     downloadHost,
		}
		if hasBytesLoaded {
			rawObj["bytes_loaded"] = bytesLoaded
		}
		if hasBytesTotal {
			rawObj["bytes_total"] = bytesTotal
		}
		if !dateAdded.IsZero() {
			rawObj["date_added"] = dateAdded.UTC().Format(time.RFC3339Nano)
		}
		if !dateFinished.IsZero() {
			rawObj["date_finished"] = dateFinished.UTC().Format(time.RFC3339Nano)
		}
		if !ts.IsZero() {
			rawObj["timestamp_utc"] = ts.Format(time.RFC3339Nano)
		}
		rawJSON, _ := json.Marshal(rawObj)

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             string(rawJSON),
		})
		cov.Mapped++
	}

	return out, nil
}

func intValPresent(m map[string]any, key string) (int64, bool) {
	if m == nil {
		return 0, false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	return appleplist.IntVal(m, key), true
}

// macAbsoluteTimeFromSQL converts a SQLite visit_time value (Mac Absolute Time,
// seconds since 2001-01-01T00:00:00Z) via appleplist.MacAbsoluteTime.
// NULL, 0, NaN, Inf, or out-of-range values return zero time and ok=false.
func macAbsoluteTimeFromSQL(v any) (time.Time, float64, bool) {
	if v == nil {
		return time.Time{}, 0, false
	}
	var f float64
	switch x := v.(type) {
	case float64:
		f = x
	case int64:
		f = float64(x)
	case []byte:
		return macAbsoluteTimeFromSQL(string(x))
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return time.Time{}, 0, false
		}
		parsed, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return time.Time{}, 0, false
		}
		f = parsed
	default:
		return time.Time{}, 0, false
	}

	if math.IsNaN(f) || math.IsInf(f, 0) || f == 0 {
		return time.Time{}, 0, false
	}

	t := appleplist.MacAbsoluteTime(f)
	if t.IsZero() || t.Year() < 1970 || t.Year() > 2200 {
		return time.Time{}, 0, false
	}
	return t, f, true
}

// redactURL strips userinfo credentials (user:pass@host -> [REDACTED]@host) and
// redacts sensitive query parameters (and fragment key=value pairs) before the
// URL is stored anywhere.
func redactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme == "" && u.Host == "") {
		return fallbackRedactURL(raw)
	}

	var b strings.Builder
	if u.Scheme != "" {
		b.WriteString(u.Scheme)
		b.WriteByte(':')
	}
	if u.Opaque != "" {
		b.WriteString(u.Opaque)
	} else {
		if u.Scheme != "" || u.Host != "" || u.User != nil {
			if u.Host != "" || u.User != nil || strings.HasPrefix(raw, u.Scheme+"://") {
				b.WriteString("//")
			}
		}
		if u.User != nil {
			b.WriteString("[REDACTED]@")
		}
		b.WriteString(u.Host)
		if ep := u.EscapedPath(); ep != "" {
			b.WriteString(ep)
		}
	}
	if u.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(redactKVList(u.RawQuery))
	}
	if u.Fragment != "" {
		b.WriteByte('#')
		frag := u.EscapedFragment()
		if strings.Contains(frag, "=") {
			b.WriteString(redactKVList(frag))
		} else {
			b.WriteString(frag)
		}
	}
	return b.String()
}

func redactKVList(rawQuery string) string {
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			continue
		}
		rawKey := part[:eq]
		key := rawKey
		if unescaped, err := url.QueryUnescape(rawKey); err == nil {
			key = unescaped
		}
		if _, sensitive := sensitiveQueryParams[strings.ToLower(strings.TrimSpace(key))]; sensitive {
			parts[i] = rawKey + "=[REDACTED]"
		}
	}
	return strings.Join(parts, "&")
}

func fallbackRedactURL(raw string) string {
	out := fallbackUserinfoRe.ReplaceAllString(raw, "${1}[REDACTED]@")
	out = fallbackParamRe.ReplaceAllString(out, "${1}${2}=[REDACTED]")
	return out
}

func parseRedactedURL(redacted string) (*url.URL, error) {
	// url.Parse rejects literal '[' and ']' in userinfo per RFC 3986; strip our
	// [REDACTED]@ placeholder before parsing host, port, and path.
	cleaned := strings.Replace(redacted, "://[REDACTED]@", "://", 1)
	return url.Parse(cleaned)
}

func extractURLMetadata(redactedURL string) (host string, port int, filename string, ext string) {
	if redactedURL == "" {
		return "", 0, "", ""
	}
	u, err := parseRedactedURL(redactedURL)
	if err != nil {
		return "", 0, "", ""
	}
	host = strings.TrimSpace(u.Hostname())
	if ps := u.Port(); ps != "" {
		if p, err := strconv.Atoi(ps); err == nil && p > 0 && p <= 65535 {
			port = p
		}
	}
	if u.Path != "" && !strings.HasSuffix(u.Path, "/") {
		base := strings.TrimSpace(path.Base(u.Path))
		if base != "" && base != "." && base != "/" {
			filename = base
			if e := strings.ToLower(path.Ext(filename)); e != "" && e != "." && len(e) <= 20 {
				ext = e
			}
		}
	}
	return host, port, filename, ext
}

func extractPathFilenameAndExt(p string) (filename, ext string) {
	p = strings.TrimSpace(strings.ReplaceAll(p, `\`, "/"))
	if p == "" || strings.HasSuffix(p, "/") {
		return "", ""
	}
	base := strings.TrimSpace(path.Base(p))
	if base == "" || base == "." || base == "/" {
		return "", ""
	}
	filename = base
	if e := strings.ToLower(path.Ext(filename)); e != "" && e != "." && len(e) <= 20 {
		ext = e
	}
	return filename, ext
}

func normalizeEvidencePath(evidencePath, absPath string) string {
	p := strings.TrimSpace(evidencePath)
	if p == "" {
		return filepath.Base(absPath)
	}
	p = strings.ReplaceAll(p, `\`, "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	return p
}

// macOSUserFromPath extracts the username from an evidence path containing
// Users/<user>/... (with or without a leading slash). It never inspects the
// host filesystem path.
func macOSUserFromPath(evidencePath string) string {
	p := strings.ReplaceAll(strings.TrimSpace(evidencePath), `\`, "/")
	p = strings.TrimLeft(p, "/")
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	for i, part := range parts {
		if strings.EqualFold(part, "Users") && i+2 < len(parts) {
			name := strings.TrimSpace(parts[i+1])
			if name == "" ||
				strings.EqualFold(name, "Shared") ||
				strings.EqualFold(name, "Guest") ||
				strings.EqualFold(name, "Public") ||
				strings.EqualFold(name, "Default") {
				return ""
			}
			return name
		}
	}
	return ""
}

func openWorkingCopy(workPath string, hasWAL, hasSHM bool) (*sql.DB, error) {
	// If a -wal file was copied without a sibling -shm index, SQLite needs to
	// initialize the ephemeral -shm on our private scratch copy in order to read
	// WAL frames. We set PRAGMA query_only = ON immediately so no SQL write can
	// ever execute; the original evidence file is never touched either way.
	mode := "ro"
	if hasWAL && !hasSHM {
		mode = "rw"
	}
	u := url.URL{Scheme: "file", Path: workPath, RawQuery: "mode=" + mode}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if mode == "rw" {
		_, _ = db.Exec(`PRAGMA query_only = ON`)
	}
	return db, nil
}

func copyForReading(dbPath string) (workPath string, hasWAL, hasSHM bool, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "tracefall-macossafari-")
	if err != nil {
		return "", false, false, func() {}, err
	}
	cleanup = func() { os.RemoveAll(dir) }

	base := "History.db"
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		src := dbPath + suffix
		st, statErr := os.Stat(src)
		if statErr != nil || !st.Mode().IsRegular() {
			continue
		}
		if st.Size() > maxDBBytes {
			cleanup()
			return "", false, false, func() {}, fmt.Errorf("%w: %s (%d bytes)", ErrTooLarge, filepath.Base(src), st.Size())
		}
		if copyErr := copyBoundedFile(src, filepath.Join(dir, base+suffix), maxDBBytes); copyErr != nil {
			cleanup()
			return "", false, false, func() {}, copyErr
		}
		if suffix == "-wal" && st.Size() > 0 {
			hasWAL = true
		}
		if suffix == "-shm" && st.Size() > 0 {
			hasSHM = true
		}
	}
	return filepath.Join(dir, base), hasWAL, hasSHM, cleanup, nil
}

func copyBoundedFile(src, dst string, limit int64) error {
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
	n, err := io.Copy(out, io.LimitReader(in, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return ErrTooLarge
	}
	return out.Sync()
}

func listTables(db *sql.DB) (map[string]string, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out[strings.ToLower(name)] = name
	}
	return out, rows.Err()
}

func tableColumns(db *sql.DB, table string) (map[string]string, error) {
	rows, err := db.Query(`PRAGMA table_info("` + strings.ReplaceAll(table, `"`, `""`) + `")`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		out[strings.ToLower(name)] = name
	}
	return out, rows.Err()
}

func joinTableNames(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return "none"
	}
	if len(keys) > 16 {
		keys = append(keys[:16], "...")
	}
	return strings.Join(keys, ", ")
}
