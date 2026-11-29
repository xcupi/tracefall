// Package wpndb parses the Windows Push Notification database (wpndatabase.db,
// SQLite) stored per user under
// Users\<user>\AppData\Local\Microsoft\Windows\Notifications\wpndatabase.db.
//
// # What this artifact records
//
// Each row in the Notification table records a toast, tile, badge, or raw
// notification delivered to a Windows application (identified via
// NotificationHandler.PrimaryId), along with its UTC Windows FILETIME
// ArrivalTime, optional ExpiryTime, and XML payload text.
//
// # Forensic limits
//
// A row proves that Windows Push Notification services stored or delivered the
// notification to this user profile; it does not prove that the user saw,
// clicked, or acted on it.
//
// # Safety
//
// The database and any sibling -wal / -shm / -journal files (up to a bounded
// size ceiling) are copied into a private scratch directory before SQLite opens
// the copy. The original evidence files are never modified.
package wpndb

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite" // pure-Go SQLite driver already in go.mod

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName      = "wpndb@1"
	sqliteMagic     = "SQLite format 3\x00"
	maxDBBytes      = 512 << 20 // 512 MiB ceiling per database or sidecar file
	maxPayloadBytes = 256 << 10 // cap raw XML parsed per row
	maxPayloadRunes = 2048      // cap extracted notification text stored in Extra
)

// maxRows caps emitted events per database (var so tests can exercise the cap).
var maxRows = 50000

var (
	// ErrNotSQLite means the file does not start with the SQLite 3 magic header.
	ErrNotSQLite = errors.New("wpndb: not a SQLite database")
	// ErrNotWPNDB means the file is SQLite but lacks the Notification table.
	ErrNotWPNDB = errors.New("wpndb: SQLite database is not a Windows Push Notifications database")
	// ErrTooLarge means the database or a sidecar exceeds the size ceiling.
	ErrTooLarge = errors.New("wpndb: database exceeds maximum supported size")
)

// Parser implements parsers.ArtifactParser, parsers.ContentConfirmer, and
// parsers.ContextualParser.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContextualParser = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsNotification }

// Detect matches wpndatabase.db case-insensitively by basename.
func (Parser) Detect(relPath string) bool {
	base := filepath.Base(strings.ReplaceAll(relPath, `\`, "/"))
	return strings.EqualFold(base, "wpndatabase.db")
}

// ConfirmContent verifies the SQLite 3 header signature so non-SQLite files
// named wpndatabase.db are not claimed.
func (Parser) ConfirmContent(header []byte) bool {
	return len(header) >= len(sqliteMagic) && string(header[:len(sqliteMagic)]) == sqliteMagic
}

// Parse reads wpndatabase.db without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads wpndatabase.db and derives user attribution from the
// evidence-relative path when present.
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
		return parsers.ParseResult{}, fmt.Errorf("wpndb: staging working copy: %w", err)
	}
	defer cleanup()

	db, err := openWorkingCopy(work, hasWAL, hasSHM)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("wpndb: opening working copy: %w", err)
	}
	defer db.Close()

	tables, err := listTables(db)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("wpndb: reading schema: %w", err)
	}
	notifTable, ok := tables["notification"]
	if !ok {
		return parsers.ParseResult{}, fmt.Errorf("%w (tables present: %s)", ErrNotWPNDB, joinTableNames(tables))
	}

	notifCols, err := tableColumns(db, notifTable)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("wpndb: inspecting %s columns: %w", notifTable, err)
	}

	handlerTable, hasHandlerTable := tables["notificationhandler"]
	var handlerCols map[string]string
	if hasHandlerTable {
		handlerCols, err = tableColumns(db, handlerTable)
		if err != nil {
			return parsers.ParseResult{}, fmt.Errorf("wpndb: inspecting %s columns: %w", handlerTable, err)
		}
	}

	canJoinHandler := hasHandlerTable && notifCols["handlerid"] != "" && handlerCols["recordid"] != "" && handlerCols["primaryid"] != ""

	colOr := func(alias string, cols map[string]string, name, fallback string) string {
		if actual := cols[name]; actual != "" {
			return `IFNULL(` + alias + `."` + actual + `", ` + fallback + `)`
		}
		return fallback
	}

	idExpr := colOr("n", notifCols, "id", "n.rowid")
	if notifCols["id"] == "" && notifCols["order"] != "" {
		idExpr = colOr("n", notifCols, "order", "n.rowid")
	}

	primaryIDExpr := "''"
	handlerTypeExpr := "''"
	joinClause := ""
	if canJoinHandler {
		joinClause = fmt.Sprintf(` LEFT JOIN "%s" h ON n."%s" = h."%s"`, handlerTable, notifCols["handlerid"], handlerCols["recordid"])
		primaryIDExpr = colOr("h", handlerCols, "primaryid", "''")
		handlerTypeExpr = colOr("h", handlerCols, "handlertype", "''")
	}

	orderExpr := "n.rowid ASC"
	if notifCols["arrivaltime"] != "" {
		orderExpr = fmt.Sprintf(`n."%s" ASC, n.rowid ASC`, notifCols["arrivaltime"])
	}

	limit := maxRows
	if limit <= 0 {
		limit = 50000
	}

	query := fmt.Sprintf(
		`SELECT CAST(%s AS TEXT), CAST(%s AS TEXT), CAST(%s AS TEXT), %s, CAST(%s AS INTEGER), CAST(%s AS INTEGER), CAST(%s AS TEXT), CAST(%s AS TEXT), CAST(%s AS TEXT), CAST(%s AS TEXT), CAST(%s AS TEXT) FROM "%s" n%s ORDER BY %s LIMIT %d`,
		idExpr,
		colOr("n", notifCols, "handlerid", "''"),
		colOr("n", notifCols, "type", "''"),
		colOr("n", notifCols, "payload", "''"),
		colOr("n", notifCols, "arrivaltime", "0"),
		colOr("n", notifCols, "expirytime", "0"),
		colOr("n", notifCols, "tag", "''"),
		colOr("n", notifCols, "group", "''"),
		colOr("n", notifCols, "bootid", "''"),
		primaryIDExpr,
		handlerTypeExpr,
		notifTable,
		joinClause,
		orderExpr,
		limit+1,
	)

	rows, err := db.Query(query)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("wpndb: querying notifications: %w", err)
	}
	defer rows.Close()

	user := normalize.UserFromEvidencePath(ctx.EvidencePath)
	sourceName := filepath.Base(absPath)
	cov := &model.ParseCoverage{}
	out := parsers.ParseResult{Coverage: cov}

	rowIdx := 0
	for rows.Next() {
		if rowIdx >= limit {
			cov.LimitReached = true
			cov.Notes = append(cov.Notes, fmt.Sprintf("notification row cap reached (%d rows); additional rows were omitted", limit))
			break
		}
		var (
			id, handlerID, notifType string
			rawPayload               any
			arrivalFT, expiryFT      int64
			tag, group, bootID       string
			primaryID, handlerType   string
		)
		if err := rows.Scan(&id, &handlerID, &notifType, &rawPayload, &arrivalFT, &expiryFT, &tag, &group, &bootID, &primaryID, &handlerType); err != nil {
			cov.RecordsFailed++
			continue
		}
		rowIdx++
		cov.RecordsRead++

		payloadBytes := toPayloadBytes(rawPayload)
		payloadText, payloadTruncated := extractNotificationPayloadText(payloadBytes)
		arrivalTime := filetimeToUTC(arrivalFT)
		expiryTime := filetimeToUTC(expiryFT)

		if id == "" {
			id = strconv.Itoa(rowIdx)
		}
		ref := "notification:" + id

		extra := map[string]string{
			"source_file":       sourceName,
			"notification_id":   id,
			"notification_type": strings.TrimSpace(notifType),
			"evidence_meaning": "Windows Push Notification database recorded a notification delivered to this user profile. " +
				"Presence in wpndatabase.db does not prove the user read or clicked the notification.",
			"limitations": "ArrivalTime is a UTC Windows FILETIME recorded by the notification platform; deleted or expired notifications may be pruned by Windows.",
		}
		if handlerID != "" {
			extra["handler_id"] = handlerID
		}
		if primaryID = strings.TrimSpace(primaryID); primaryID != "" {
			extra["primary_id"] = primaryID
		}
		if handlerType = strings.TrimSpace(handlerType); handlerType != "" {
			extra["handler_type"] = handlerType
		}
		if payloadText != "" {
			extra["payload_text"] = payloadText
		}
		if payloadTruncated {
			extra["payload_truncated"] = "true"
		}
		if !expiryTime.IsZero() {
			extra["expiry_time"] = expiryTime.Format(time.RFC3339)
		}
		if tag = strings.TrimSpace(tag); tag != "" {
			extra["tag"] = truncateRunes(tag, 256)
		}
		if group = strings.TrimSpace(group); group != "" {
			extra["group"] = truncateRunes(group, 256)
		}
		if bootID = strings.TrimSpace(bootID); bootID != "" && bootID != "0" {
			extra["boot_id"] = bootID
		}
		if arrivalTime.IsZero() {
			cov.Undated++
			extra["timestamp_basis"] = "not_recorded"
		} else {
			extra["timestamp_basis"] = "Windows FILETIME (UTC) ArrivalTime"
		}

		ev := model.Event{
			Timestamp:       arrivalTime,
			User:            user,
			EventType:       model.EventWindowsNotification,
			Provider:        "Windows Push Notifications",
			ArtifactType:    model.ArtifactWindowsNotification,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"source_file":       sourceName,
			"notification_id":   id,
			"handler_id":        handlerID,
			"primary_id":        primaryID,
			"handler_type":      handlerType,
			"notification_type": notifType,
			"arrival_filetime":  arrivalFT,
			"expiry_filetime":   expiryFT,
			"payload_text":      payloadText,
			"tag":               tag,
			"group":             group,
		}
		if !arrivalTime.IsZero() {
			rawObj["arrival_time_utc"] = arrivalTime.Format(time.RFC3339Nano)
		}
		if !expiryTime.IsZero() {
			rawObj["expiry_time_utc"] = expiryTime.Format(time.RFC3339Nano)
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
		return parsers.ParseResult{}, fmt.Errorf("wpndb: iterating notifications: %w", err)
	}
	return out, nil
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
	dir, err := os.MkdirTemp("", "tracefall-wpndb-")
	if err != nil {
		return "", false, false, func() {}, err
	}
	cleanup = func() { os.RemoveAll(dir) }

	base := "wpndatabase.db"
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

func toPayloadBytes(v any) []byte {
	switch x := v.(type) {
	case []byte:
		return x
	case string:
		return []byte(x)
	default:
		return nil
	}
}

// filetimeToUTC converts a Windows FILETIME (100-nanosecond intervals since
// 1601-01-01T00:00:00Z) into a UTC time.Time. Zero or out-of-range values
// return the zero time.
func filetimeToUTC(ft int64) time.Time {
	const ticksPerSecond = 10_000_000
	const epochDeltaTicks = 116_444_736_000_000_000 // 1601-01-01 -> 1970-01-01
	if ft <= epochDeltaTicks {
		return time.Time{}
	}
	unixTicks := ft - epochDeltaTicks
	sec := unixTicks / ticksPerSecond
	nsec := (unixTicks % ticksPerSecond) * 100
	t := time.Unix(sec, nsec).UTC()
	if t.Year() < 1970 || t.Year() > 2200 {
		return time.Time{}
	}
	return t
}

// extractNotificationPayloadText extracts human-readable text from a Windows
// notification XML payload (preferring <text> elements, falling back to XML
// character data or sanitized plain text), capped at maxPayloadRunes.
func extractNotificationPayloadText(raw []byte) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "", false
	}
	truncated := false
	if len(raw) > maxPayloadBytes {
		raw = raw[:maxPayloadBytes]
		truncated = true
	}

	// Fast XML token walk collecting <text> element contents first, and any
	// other character data as fallback if no <text> tags exist.
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = false
	var textTagParts []string
	var anyTextParts []string
	inTextTag := 0
	sawXML := false

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			sawXML = true
			if strings.EqualFold(t.Name.Local, "text") {
				inTextTag++
			}
		case xml.EndElement:
			if strings.EqualFold(t.Name.Local, "text") && inTextTag > 0 {
				inTextTag--
			}
		case xml.CharData:
			cleaned := cleanWhitespace(string(t))
			if cleaned == "" {
				continue
			}
			anyTextParts = append(anyTextParts, cleaned)
			if inTextTag > 0 {
				textTagParts = append(textTagParts, cleaned)
			}
		}
	}

	var joined string
	switch {
	case len(textTagParts) > 0:
		joined = strings.Join(textTagParts, " | ")
	case sawXML && len(anyTextParts) > 0:
		joined = strings.Join(anyTextParts, " | ")
	default:
		if utf8.Valid(raw) {
			joined = cleanWhitespace(string(raw))
		}
	}
	if joined == "" {
		return "", truncated
	}
	if utf8.RuneCountInString(joined) > maxPayloadRunes {
		return truncateRunes(joined, maxPayloadRunes), true
	}
	return joined, truncated
}

func cleanWhitespace(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	prevSpace := true
	for _, r := range s {
		if r == '\u0000' || (unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r') {
			continue
		}
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count == max {
			return s[:i]
		}
		count++
	}
	return s
}
