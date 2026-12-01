// Package macosknowledgec parses the Apple CoreDuet KnowledgeC SQLite database
// (knowledgeC.db), stored per user at
// /Users/<user>/Library/Application Support/Knowledge/knowledgeC.db and
// system-wide at /private/var/db/CoreDuet/Knowledge/knowledgeC.db (and on iOS
// at /private/var/mobile/Library/CoreDuet/Knowledge/knowledgeC.db).
//
// # What this artifact records
//
// KnowledgeC.db records Apple CoreDuet pattern-of-life telemetry across streams
// such as /app/inFocus, /app/usage, /app/webUsage, /device/isLocked,
// /device/batteryPercentage, /bluetooth/isConnected, and /safari/history.
// Timestamps (ZSTARTDATE, ZENDDATE, ZCREATIONDATE) are stored in Mac Absolute
// Time (seconds since 2001-01-01T00:00:00Z).
//
// # Safety
//
// The database and any sibling -wal / -shm / -journal files (up to 512 MiB)
// are copied into a private scratch directory before SQLite opens the copy.
// The original evidence files are never modified. URL userinfo credentials and
// sensitive query parameters are redacted before values are emitted into Event,
// Extra, or RawEvidence.
package macosknowledgec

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
	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName                = "macosknowledgec@1"
	providerName              = "macOS KnowledgeC"
	artifactMacOSKnowledgeC   = "macos_knowledgec"
	eventMacOSKnowledgeCEntry = "macos_knowledgec_entry"
	sqliteMagic               = "SQLite format 3\x00"
	maxDBBytes                = 512 << 20 // 512 MiB ceiling per database or sidecar file
	claimNote                 = "KnowledgeC.db records Apple CoreDuet pattern-of-life telemetry in Mac Absolute Time (2001-01-01 epoch)."
)

// maxRows caps emitted events per database (var so tests can exercise the cap).
var maxRows = 50000

var (
	// ErrNotSQLite means the file does not start with the SQLite 3 magic header.
	ErrNotSQLite = errors.New("macosknowledgec: not a SQLite database")
	// ErrNotKnowledgeCDB means the file is SQLite but lacks a valid KnowledgeC ZOBJECT table with ZSTREAMNAME.
	ErrNotKnowledgeCDB = errors.New("macosknowledgec: SQLite database is not a macOS KnowledgeC database")
	// ErrTooLarge means the database or a sidecar exceeds the size ceiling.
	ErrTooLarge = errors.New("macosknowledgec: database exceeds maximum supported size")
)

var sensitiveQueryParams = map[string]struct{}{
	"token":                {},
	"access_token":         {},
	"refresh_token":        {},
	"id_token":             {},
	"auth_token":           {},
	"sig":                  {},
	"signature":            {},
	"key":                  {},
	"api_key":              {},
	"apikey":               {},
	"password":             {},
	"passwd":               {},
	"pwd":                  {},
	"secret":               {},
	"client_secret":        {},
	"auth":                 {},
	"session":              {},
	"session_id":           {},
	"sessionid":            {},
	"jwt":                  {},
	"code":                 {},
	"x-amz-signature":      {},
	"x-amz-security-token": {},
	"x-amz-credential":     {},
	"sas":                  {},
}

var (
	fallbackUserinfoRe = regexp.MustCompile(`(://)([^/@\s]+)@`)
	fallbackParamRe    = regexp.MustCompile(`(?i)([?&#])(token|access_token|refresh_token|id_token|auth_token|sig|signature|key|api_key|apikey|password|passwd|pwd|secret|client_secret|auth|session|session_id|sessionid|jwt|code|x-amz-signature|x-amz-security-token|x-amz-credential|sas)=([^&#\s]*)`)
)

// Parser implements parsers.ArtifactParser, parsers.ContentConfirmer, and
// parsers.ContextualParser for Apple KnowledgeC SQLite databases.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContextualParser = Parser{}
)

// New returns a new macosknowledgec@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactMacOSKnowledgeC }

// Detect matches basename knowledgeC.db case-insensitively while rejecting
// SQLite sidecars (-wal, -shm, -journal) and AppleDouble (._*) files.
func (Parser) Detect(relPath string) bool {
	s := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	if s == "" || strings.HasSuffix(s, "/") {
		return false
	}
	base := path.Base(s)
	if strings.HasPrefix(base, "._") {
		return false
	}
	return strings.EqualFold(base, "knowledgec.db")
}

// ConfirmContent verifies the SQLite 3 header signature so non-SQLite files
// named knowledgeC.db are not claimed.
func (Parser) ConfirmContent(header []byte) bool {
	return len(header) >= len(sqliteMagic) && string(header[:len(sqliteMagic)]) == sqliteMagic
}

// Parse reads knowledgeC.db without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads knowledgeC.db and derives user attribution and file
// path from ctx.EvidencePath when present.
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
		return parsers.ParseResult{}, fmt.Errorf("macosknowledgec: staging working copy: %w", err)
	}
	defer cleanup()

	db, err := openWorkingCopy(work, hasWAL, hasSHM)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macosknowledgec: opening working copy: %w", err)
	}
	defer db.Close()

	tables, err := listTables(db)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macosknowledgec: reading schema: %w", err)
	}
	zobjTable, ok := tables["zobject"]
	if !ok {
		return parsers.ParseResult{}, fmt.Errorf("%w (tables present: %s)", ErrNotKnowledgeCDB, joinTableNames(tables))
	}

	zobjCols, err := tableColumns(db, zobjTable)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macosknowledgec: inspecting %s columns: %w", zobjTable, err)
	}
	if zobjCols["zstreamname"] == "" {
		return parsers.ParseResult{}, fmt.Errorf("%w: %s lacks required ZSTREAMNAME column", ErrNotKnowledgeCDB, zobjTable)
	}

	var smCols map[string]string
	var smJoin string
	if smTable, ok := tables["zstructuredmetadata"]; ok && zobjCols["zstructuredmetadata"] != "" {
		cols, cerr := tableColumns(db, smTable)
		if cerr == nil && cols["z_pk"] != "" {
			smCols = cols
			smJoin = fmt.Sprintf(
				` LEFT JOIN %s sm ON o.%s = sm.%s`,
				quoteIdent(smTable),
				quoteIdent(zobjCols["zstructuredmetadata"]),
				quoteIdent(cols["z_pk"]),
			)
		}
	}

	var srcCols map[string]string
	var srcJoin string
	if srcTable, ok := tables["zsource"]; ok && zobjCols["zsource"] != "" {
		cols, cerr := tableColumns(db, srcTable)
		if cerr == nil && cols["z_pk"] != "" {
			srcCols = cols
			srcJoin = fmt.Sprintf(
				` LEFT JOIN %s src ON o.%s = src.%s`,
				quoteIdent(srcTable),
				quoteIdent(zobjCols["zsource"]),
				quoteIdent(cols["z_pk"]),
			)
		}
	}

	textColExpr := func(alias string, cols map[string]string, col string) string {
		if cols != nil {
			if actual := cols[col]; actual != "" {
				return fmt.Sprintf("IFNULL(CAST(%s.%s AS TEXT), '')", alias, quoteIdent(actual))
			}
		}
		return "''"
	}
	rawColExpr := func(alias string, cols map[string]string, col string) string {
		if cols != nil {
			if actual := cols[col]; actual != "" {
				return fmt.Sprintf("%s.%s", alias, quoteIdent(actual))
			}
		}
		return "NULL"
	}

	var orderParts []string
	for _, c := range []string{"zstartdate", "zcreationdate", "z_pk"} {
		if actual := zobjCols[c]; actual != "" {
			orderParts = append(orderParts, "o."+quoteIdent(actual)+" ASC")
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
		`SELECT %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s FROM %s o%s%s%s LIMIT %d`,
		rawColExpr("o", zobjCols, "z_pk"),
		textColExpr("o", zobjCols, "zstreamname"),
		textColExpr("o", zobjCols, "zvaluestring"),
		rawColExpr("o", zobjCols, "zvalueinteger"),
		rawColExpr("o", zobjCols, "zvaluedouble"),
		rawColExpr("o", zobjCols, "zstartdate"),
		rawColExpr("o", zobjCols, "zenddate"),
		rawColExpr("o", zobjCols, "zcreationdate"),
		textColExpr("o", zobjCols, "zuuid"),
		textColExpr("src", srcCols, "zbundleid"),
		textColExpr("src", srcCols, "zdeviceid"),
		textColExpr("sm", smCols, "z_dkdigitalhealthmetadatakey__webdomain"),
		textColExpr("sm", smCols, "z_dkdigitalhealthmetadatakey__webpageurl"),
		textColExpr("sm", smCols, "z_dksafarihistorymetadatakey__url"),
		textColExpr("sm", smCols, "z_dkapplicationactivitymetadatakey__title"),
		textColExpr("sm", smCols, "z_dknotificationusagemetadatakey__identifier"),
		quoteIdent(zobjTable),
		smJoin,
		srcJoin,
		orderClause,
		limit+1,
	)

	rows, err := db.Query(query)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macosknowledgec: querying %s: %w", zobjTable, err)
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
			cov.Notes = append(cov.Notes, fmt.Sprintf("KnowledgeC ZOBJECT row cap reached (%d rows); additional rows were omitted", limit))
			break
		}

		var (
			rawZPK           any
			streamName       string
			rawValueStr      string
			rawValueInt      any
			rawValueDouble   any
			rawStartDate     any
			rawEndDate       any
			rawCreationDate  any
			zuuid            string
			srcBundleID      string
			srcDeviceID      string
			webDomain        string
			rawWebPageURL    string
			rawSafariURL     string
			rawActivityTitle string
			rawNotifID       string
		)

		if err := rows.Scan(
			&rawZPK,
			&streamName,
			&rawValueStr,
			&rawValueInt,
			&rawValueDouble,
			&rawStartDate,
			&rawEndDate,
			&rawCreationDate,
			&zuuid,
			&srcBundleID,
			&srcDeviceID,
			&webDomain,
			&rawWebPageURL,
			&rawSafariURL,
			&rawActivityTitle,
			&rawNotifID,
		); err != nil {
			cov.RecordsRead++
			cov.Unmapped++
			cov.RecordsFailed++
			continue
		}

		rowIdx++
		cov.RecordsRead++

		streamName = strings.TrimSpace(streamName)
		zuuid = strings.TrimSpace(zuuid)
		srcBundleID = strings.TrimSpace(srcBundleID)
		srcDeviceID = strings.TrimSpace(srcDeviceID)
		webDomain = strings.TrimSpace(webDomain)

		// Redact URL credentials and sensitive query parameters before emitting
		// into Event, Extra, or RawEvidence.
		valueStr := redactTextURLs(strings.TrimSpace(rawValueStr))

		webURL := redactTextURLs(strings.TrimSpace(rawWebPageURL))
		if webURL == "" {
			webURL = redactTextURLs(strings.TrimSpace(rawSafariURL))
		}

		title := redactTextURLs(strings.TrimSpace(rawActivityTitle))
		if title == "" {
			title = redactTextURLs(strings.TrimSpace(rawNotifID))
		}

		valInt, hasValInt := parseNullInt64(rawValueInt)
		valDouble, hasValDouble := parseNullFloat64(rawValueDouble)

		startTime, startRaw, hasStart := parseMacAbsoluteTime(rawStartDate)
		endTime, endRaw, hasEnd := parseMacAbsoluteTime(rawEndDate)
		creationTime, creationRaw, hasCreation := parseMacAbsoluteTime(rawCreationDate)

		var ts time.Time
		switch {
		case hasStart:
			ts = startTime
		case hasCreation:
			ts = creationTime
		default:
			cov.Undated++
		}

		var durSec int64
		hasDuration := false
		if hasStart && hasEnd && !endTime.Before(startTime) {
			durSec = int64(endTime.Sub(startTime).Seconds())
			hasDuration = true
		}

		bundleID := srcBundleID
		if bundleID == "" && strings.HasPrefix(streamName, "/app/") && valueStr != "" {
			bundleID = valueStr
		}

		ref := fmt.Sprintf("zobject:row:%d", rowIdx)
		if pk, ok := parseNullInt64(rawZPK); ok {
			ref = fmt.Sprintf("zobject:%d", pk)
		}

		extra := map[string]string{
			"claim_note": claimNote,
		}
		if streamName != "" {
			extra["stream_name"] = streamName
		}
		if valueStr != "" {
			extra["value_string"] = valueStr
		}
		if hasValInt {
			extra["value_integer"] = strconv.FormatInt(valInt, 10)
		}
		if hasValDouble {
			extra["value_double"] = strconv.FormatFloat(valDouble, 'f', -1, 64)
		}
		if bundleID != "" {
			extra["bundle_id"] = bundleID
		}
		if srcDeviceID != "" {
			extra["device_id"] = srcDeviceID
		}
		if webDomain != "" {
			extra["web_domain"] = webDomain
		}
		if webURL != "" {
			extra["web_url"] = webURL
		}
		if title != "" {
			extra["title"] = title
		}
		if hasStart {
			extra["start_time"] = startTime.UTC().Format(time.RFC3339)
		}
		if hasEnd {
			extra["end_time"] = endTime.UTC().Format(time.RFC3339)
		}
		if hasDuration {
			extra["duration_seconds"] = strconv.FormatInt(durSec, 10)
		}

		networkDest := webDomain
		if networkDest == "" && webURL != "" {
			networkDest = hostFromRedactedURL(webURL)
		}

		ev := model.Event{
			Timestamp:       ts,
			User:            user,
			EventType:       eventMacOSKnowledgeCEntry,
			Provider:        providerName,
			FilePath:        relPath,
			NetworkDest:     networkDest,
			ArtifactType:    artifactMacOSKnowledgeC,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"source_file": sourceName,
			"stream_name": streamName,
		}
		if pk, ok := parseNullInt64(rawZPK); ok {
			rawObj["z_pk"] = pk
		}
		if zuuid != "" {
			rawObj["uuid"] = zuuid
		}
		if valueStr != "" {
			rawObj["value_string"] = valueStr
		}
		if hasValInt {
			rawObj["value_integer"] = valInt
		}
		if hasValDouble {
			rawObj["value_double"] = valDouble
		}
		if bundleID != "" {
			rawObj["bundle_id"] = bundleID
		}
		if srcDeviceID != "" {
			rawObj["device_id"] = srcDeviceID
		}
		if webDomain != "" {
			rawObj["web_domain"] = webDomain
		}
		if webURL != "" {
			rawObj["web_url"] = webURL
		}
		if title != "" {
			rawObj["title"] = title
		}
		if hasStart {
			rawObj["start_date_raw"] = startRaw
			rawObj["start_time"] = startTime.UTC().Format(time.RFC3339)
		}
		if hasEnd {
			rawObj["end_date_raw"] = endRaw
			rawObj["end_time"] = endTime.UTC().Format(time.RFC3339)
		}
		if hasCreation {
			rawObj["creation_date_raw"] = creationRaw
			rawObj["creation_time"] = creationTime.UTC().Format(time.RFC3339)
		}
		if hasDuration {
			rawObj["duration_seconds"] = durSec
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
		return parsers.ParseResult{}, fmt.Errorf("macosknowledgec: iterating %s rows: %w", zobjTable, err)
	}
	return out, nil
}

func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func parseNullInt64(v any) (int64, bool) {
	if v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, false
		}
		return int64(x), true
	case []byte:
		return parseNullInt64(string(x))
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv, true
		}
		return 0, false
	default:
		return 0, false
	}
}

func parseNullFloat64(v any) (float64, bool) {
	if v == nil {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, false
		}
		return x, true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	case []byte:
		return parseNullFloat64(string(x))
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		fv, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
			return 0, false
		}
		return fv, true
	default:
		return 0, false
	}
}

// parseMacAbsoluteTime converts a SQLite value storing Mac Absolute Time
// (seconds since 2001-01-01T00:00:00Z) to UTC time.Time via appleplist.MacAbsoluteTime.
func parseMacAbsoluteTime(v any) (time.Time, float64, bool) {
	f, ok := parseNullFloat64(v)
	if !ok || f == 0 {
		return time.Time{}, 0, false
	}
	t := appleplist.MacAbsoluteTime(f)
	if t.IsZero() || t.Year() < 1970 || t.Year() > 2200 {
		return time.Time{}, 0, false
	}
	return t.UTC(), f, true
}

// redactTextURLs scrubs userinfo credentials and sensitive query/fragment
// parameters from standalone URLs and URLs embedded inside text.
func redactTextURLs(s string) string {
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		return s
	}
	return cmdsem.MapURLs(s, redactURL)
}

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

func hostFromRedactedURL(redacted string) string {
	cleaned := strings.Replace(redacted, "://[REDACTED]@", "://", 1)
	u, err := url.Parse(cleaned)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(u.Hostname())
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
	dir, err := os.MkdirTemp("", "tracefall-macosknowledgec-")
	if err != nil {
		return "", false, false, func() {}, err
	}
	cleanup = func() { os.RemoveAll(dir) }

	base := "knowledgeC.db"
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
	rows, err := db.Query(`PRAGMA table_info(` + quoteIdent(table) + `)`)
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
