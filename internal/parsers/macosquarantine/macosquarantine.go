// Package macosquarantine parses the macOS Gatekeeper Quarantine Events
// database (com.apple.LaunchServices.QuarantineEventsV2, SQLite), stored per
// user under /Users/<user>/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2.
//
// # What this artifact records
//
// Each row in the LSQuarantineEvent table records provenance for a quarantined
// file received by a macOS user (e.g. web download, email attachment, instant
// message attachment), including the downloading agent, source/origin URLs,
// sender metadata, and Mac Absolute Time timestamp (seconds since
// 2001-01-01T00:00:00Z).
//
// # Forensic limits
//
// QuarantineEventsV2 records Gatekeeper download provenance; presence of an
// event does not prove the downloaded file was executed or remains on disk.
//
// # Safety
//
// The database and any sibling -wal / -shm / -journal files (up to a bounded
// size ceiling) are copied into a private scratch directory before SQLite opens
// the copy. The original evidence files are never modified. Credentials in URL
// userinfo and sensitive query parameters are redacted before storing URLs in
// Event, Extra, or RawEvidence.
package macosquarantine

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

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName     = "macosquarantine@1"
	sqliteMagic    = "SQLite format 3\x00"
	maxDBBytes     = 512 << 20 // 512 MiB ceiling per database or sidecar file
	macEpochOffset = 978307200 // seconds between 1970-01-01T00:00:00Z and 2001-01-01T00:00:00Z
	claimNote      = "QuarantineEventsV2 records Gatekeeper download provenance in Mac Absolute Time (2001-01-01 epoch); presence does not prove execution."
)

// maxRows caps emitted events per database (var so tests can exercise the cap).
var maxRows = 50000

var (
	// ErrNotSQLite means the file does not start with the SQLite 3 magic header.
	ErrNotSQLite = errors.New("macosquarantine: not a SQLite database")
	// ErrNotQuarantineDB means the file is SQLite but lacks the LSQuarantineEvent table.
	ErrNotQuarantineDB = errors.New("macosquarantine: SQLite database is not a macOS QuarantineEventsV2 database")
	// ErrTooLarge means the database or a sidecar exceeds the size ceiling.
	ErrTooLarge = errors.New("macosquarantine: database exceeds maximum supported size")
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
// parsers.ContextualParser.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContextualParser = Parser{}
)

// New returns a new macOS QuarantineEventsV2 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactMacOSQuarantine }

// Detect matches com.apple.LaunchServices.QuarantineEventsV2 (case-insensitive)
// or basenames containing quarantineeventsv2 without -wal/-shm/-journal suffixes.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")))
	if base == "" {
		return false
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if strings.HasSuffix(base, suffix) {
			return false
		}
	}
	return base == "com.apple.launchservices.quarantineeventsv2" || strings.Contains(base, "quarantineeventsv2")
}

// ConfirmContent verifies the SQLite 3 header signature so non-SQLite files
// are not claimed.
func (Parser) ConfirmContent(header []byte) bool {
	return len(header) >= len(sqliteMagic) && string(header[:len(sqliteMagic)]) == sqliteMagic
}

// Parse reads QuarantineEventsV2 without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads QuarantineEventsV2 and derives user attribution from
// ctx.EvidencePath when present.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if info.Size() > maxDBBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, info.Size())
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	hdr := make([]byte, len(sqliteMagic))
	n, _ := io.ReadFull(f, hdr)
	f.Close()
	if !(Parser{}).ConfirmContent(hdr[:n]) {
		return parsers.ParseResult{}, ErrNotSQLite
	}

	work, hasWAL, hasSHM, cleanup, err := copyForReading(absPath)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macosquarantine: staging working copy: %w", err)
	}
	defer cleanup()

	db, err := openWorkingCopy(work, hasWAL, hasSHM)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macosquarantine: opening working copy: %w", err)
	}
	defer db.Close()

	tables, err := listTables(db)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macosquarantine: reading schema: %w", err)
	}
	qTable, ok := tables["lsquarantineevent"]
	if !ok {
		return parsers.ParseResult{}, fmt.Errorf("%w (tables present: %s)", ErrNotQuarantineDB, joinTableNames(tables))
	}

	cols, err := tableColumns(db, qTable)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macosquarantine: inspecting %s columns: %w", qTable, err)
	}
	if len(cols) == 0 {
		return parsers.ParseResult{}, fmt.Errorf("%w: LSQuarantineEvent has no columns", ErrNotQuarantineDB)
	}

	colExpr := func(name, fallback string) string {
		if actual := cols[name]; actual != "" {
			return `"` + strings.ReplaceAll(actual, `"`, `""`) + `"`
		}
		return fallback
	}

	var orderParts []string
	for _, c := range []string{"lsquarantinetimestamp", "lsquarantineeventidentifier"} {
		if actual := cols[c]; actual != "" {
			orderParts = append(orderParts, `"`+strings.ReplaceAll(actual, `"`, `""`)+`" ASC`)
		}
	}
	orderClause := ""
	if len(orderParts) > 0 {
		orderClause = " ORDER BY " + strings.Join(orderParts, ", ")
	}

	limit := maxRows
	if limit <= 0 {
		limit = 50000
	}

	query := fmt.Sprintf(
		`SELECT IFNULL(CAST(%s AS TEXT), ''), %s, IFNULL(CAST(%s AS TEXT), ''), IFNULL(CAST(%s AS TEXT), ''), IFNULL(CAST(%s AS TEXT), ''), IFNULL(CAST(%s AS TEXT), ''), IFNULL(CAST(%s AS TEXT), ''), %s, IFNULL(CAST(%s AS TEXT), ''), IFNULL(CAST(%s AS TEXT), '') FROM "%s"%s LIMIT %d`,
		colExpr("lsquarantineeventidentifier", "''"),
		colExpr("lsquarantinetimestamp", "NULL"),
		colExpr("lsquarantineagentbundleidentifier", "''"),
		colExpr("lsquarantineagentname", "''"),
		colExpr("lsquarantinedataurlstring", "''"),
		colExpr("lsquarantinesendername", "''"),
		colExpr("lsquarantinesenderaddress", "''"),
		colExpr("lsquarantinetypenumber", "NULL"),
		colExpr("lsquarantineorigintitle", "''"),
		colExpr("lsquarantineoriginurlstring", "''"),
		strings.ReplaceAll(qTable, `"`, `""`),
		orderClause,
		limit+1,
	)

	rows, err := db.Query(query)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macosquarantine: querying LSQuarantineEvent: %w", err)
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
			cov.Notes = append(cov.Notes, fmt.Sprintf("quarantine event row cap reached (%d rows); additional rows were omitted", limit))
			break
		}

		var (
			eventID       string
			rawTS         any
			agentBundleID string
			agentName     string
			rawDataURL    string
			senderName    string
			senderAddr    string
			qTypeNum      sql.NullInt64
			originTitle   string
			rawOriginURL  string
		)

		if err := rows.Scan(
			&eventID,
			&rawTS,
			&agentBundleID,
			&agentName,
			&rawDataURL,
			&senderName,
			&senderAddr,
			&qTypeNum,
			&originTitle,
			&rawOriginURL,
		); err != nil {
			cov.RecordsFailed++
			continue
		}

		rowIdx++
		cov.RecordsRead++

		eventID = strings.TrimSpace(eventID)
		agentBundleID = strings.TrimSpace(agentBundleID)
		agentName = strings.TrimSpace(agentName)
		senderName = strings.TrimSpace(senderName)
		senderAddr = strings.TrimSpace(senderAddr)
		originTitle = strings.TrimSpace(originTitle)

		// Redact URLs BEFORE extracting/storing anything in Event, Extra, or RawEvidence.
		dataURL := redactURL(strings.TrimSpace(rawDataURL))
		originURL := redactURL(strings.TrimSpace(rawOriginURL))

		ts, macAbsVal, hasTS := macAbsoluteTimeToUTC(rawTS)
		if !hasTS {
			cov.Undated++
		}

		downloadHost, downloadPort, downloadFilename, downloadExt := extractURLMetadata(dataURL, originURL)

		ref := fmt.Sprintf("quarantine:%d", rowIdx)
		if eventID != "" {
			ref = "quarantine:" + eventID
		}

		extra := map[string]string{
			"claim_note": claimNote,
		}
		if eventID != "" {
			extra["event_identifier"] = eventID
		}
		if agentBundleID != "" {
			extra["agent_bundle_id"] = agentBundleID
		}
		if agentName != "" {
			extra["agent_name"] = agentName
		}
		if dataURL != "" {
			extra["data_url"] = dataURL
		}
		if originURL != "" {
			extra["origin_url"] = originURL
		}
		if originTitle != "" {
			extra["origin_title"] = originTitle
		}
		if senderName != "" {
			extra["sender_name"] = senderName
		}
		if senderAddr != "" {
			extra["sender_address"] = senderAddr
		}
		if qTypeNum.Valid {
			extra["quarantine_type"] = strconv.FormatInt(qTypeNum.Int64, 10)
			extra["quarantine_type_label"] = formatQuarantineType(qTypeNum.Int64)
		}
		if downloadFilename != "" {
			extra["download_filename"] = downloadFilename
		}
		if downloadHost != "" {
			extra["download_host"] = downloadHost
		}
		if downloadExt != "" {
			extra["download_ext"] = downloadExt
		}

		ev := model.Event{
			Timestamp:       ts,
			User:            user,
			EventType:       model.EventMacOSQuarantineEvent,
			Provider:        "macOS Gatekeeper Quarantine",
			FilePath:        relPath,
			NetworkDest:     downloadHost,
			NetworkDestPort: downloadPort,
			ArtifactType:    model.ArtifactMacOSQuarantine,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"source_file":       sourceName,
			"event_identifier":  eventID,
			"agent_bundle_id":   agentBundleID,
			"agent_name":        agentName,
			"data_url":          dataURL,
			"origin_url":        originURL,
			"origin_title":      originTitle,
			"sender_name":       senderName,
			"sender_address":    senderAddr,
			"download_host":     downloadHost,
			"download_filename": downloadFilename,
			"download_ext":      downloadExt,
		}
		if qTypeNum.Valid {
			rawObj["quarantine_type"] = qTypeNum.Int64
			rawObj["quarantine_type_label"] = formatQuarantineType(qTypeNum.Int64)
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
		return parsers.ParseResult{}, fmt.Errorf("macosquarantine: iterating LSQuarantineEvent rows: %w", err)
	}
	return out, nil
}

func formatQuarantineType(v int64) string {
	switch v {
	case 0:
		return "web_download"
	case 1:
		return "other_download"
	case 2:
		return "email_attachment"
	case 3:
		return "instant_message_attachment"
	case 4:
		return "calendar_event_attachment"
	case 5:
		return "other_attachment"
	default:
		return "unknown"
	}
}

// macAbsoluteTimeToUTC converts Mac Absolute Time (seconds since
// 2001-01-01T00:00:00Z, offset +978307200 from Unix epoch) to UTC time.Time.
// NULL, 0, NaN, Inf, or out-of-range values return zero time and ok=false.
func macAbsoluteTimeToUTC(v any) (time.Time, float64, bool) {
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
		return macAbsoluteTimeToUTC(string(x))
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

	unixFloat := f + float64(macEpochOffset)
	sec, frac := math.Modf(unixFloat)
	nsec := int64(math.Round(frac * 1e9))
	secInt := int64(sec)
	if nsec >= 1_000_000_000 {
		secInt++
		nsec -= 1_000_000_000
	} else if nsec < 0 {
		secInt--
		nsec += 1_000_000_000
	}

	t := time.Unix(secInt, nsec).UTC()
	if t.Year() < 1970 || t.Year() > 2200 {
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

func extractURLMetadata(dataURL, originURL string) (host string, port int, filename string, ext string) {
	if dataURL != "" {
		if u, err := parseRedactedURL(dataURL); err == nil {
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
		}
	}
	if host == "" && originURL != "" {
		if u, err := parseRedactedURL(originURL); err == nil {
			host = strings.TrimSpace(u.Hostname())
			if ps := u.Port(); ps != "" {
				if p, err := strconv.Atoi(ps); err == nil && p > 0 && p <= 65535 {
					port = p
				}
			}
		}
	}
	return host, port, filename, ext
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
	dir, err := os.MkdirTemp("", "tracefall-macosquarantine-")
	if err != nil {
		return "", false, false, func() {}, err
	}
	cleanup = func() { os.RemoveAll(dir) }

	base := "com.apple.LaunchServices.QuarantineEventsV2"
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
