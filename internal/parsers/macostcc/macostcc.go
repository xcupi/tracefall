// Package macostcc parses the macOS Transparency, Consent, and Control (TCC)
// privacy authorization database (TCC.db, SQLite), stored system-wide at
// /Library/Application Support/com.apple.TCC/TCC.db and per user at
// /Users/<user>/Library/Application Support/com.apple.TCC/TCC.db.
//
// # What this artifact records
//
// Each row in the access table records a privacy service authorization
// (e.g. Full Disk Access, Screen Recording, Accessibility, Camera, Microphone)
// for a bundle identifier or absolute binary path, including its authorization
// value, reason, code-signing requirement presence, and Unix epoch last_modified
// timestamp.
//
// # Forensic limits
//
// TCC.db records privacy authorization state; direct database modification
// outside tccd may leave auth_reason=0 or an empty csreq blob. Presence of an
// authorization entry does not by itself prove the client exercised the granted
// capability.
//
// # Safety
//
// The database and any sibling -wal / -shm / -journal files (up to a bounded
// size ceiling) are copied into a private scratch directory before SQLite opens
// the copy. The original evidence files are never modified. Raw binary csreq
// blobs are never emitted into events or raw evidence.
package macostcc

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver already in go.mod

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName  = "macostcc@1"
	sqliteMagic = "SQLite format 3\x00"
	maxDBBytes  = 512 << 20 // 512 MiB ceiling per database or sidecar file
	claimNote   = "TCC.db entry records privacy authorization state; direct database modification outside tccd may leave auth_reason=0 or empty csreq."
)

// maxRows caps emitted events per database (var so tests can exercise the cap).
var maxRows = 50000

var (
	// ErrNotSQLite means the file does not start with the SQLite 3 magic header.
	ErrNotSQLite = errors.New("macostcc: not a SQLite database")
	// ErrNotTCCDB means the file is SQLite but lacks a valid TCC access table.
	ErrNotTCCDB = errors.New("macostcc: SQLite database is not a macOS TCC database")
	// ErrTooLarge means the database or a sidecar exceeds the size ceiling.
	ErrTooLarge = errors.New("macostcc: database exceeds maximum supported size")
)

// Parser implements parsers.ArtifactParser, parsers.ContentConfirmer, and
// parsers.ContextualParser.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContextualParser = Parser{}
)

// New returns a new macOS TCC.db parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactMacOSTCC }

// Detect matches TCC.db case-insensitively by basename, rejecting SQLite
// sidecar files (-wal, -shm, -journal).
func (Parser) Detect(relPath string) bool {
	base := filepath.Base(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	return strings.EqualFold(base, "tcc.db")
}

// ConfirmContent verifies the SQLite 3 header signature so non-SQLite files
// named TCC.db are not claimed.
func (Parser) ConfirmContent(header []byte) bool {
	return len(header) >= len(sqliteMagic) && string(header[:len(sqliteMagic)]) == sqliteMagic
}

// Parse reads TCC.db without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads TCC.db and derives user attribution and scope from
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
		return parsers.ParseResult{}, fmt.Errorf("macostcc: staging working copy: %w", err)
	}
	defer cleanup()

	db, err := openWorkingCopy(work, hasWAL, hasSHM)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macostcc: opening working copy: %w", err)
	}
	defer db.Close()

	tables, err := listTables(db)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macostcc: reading schema: %w", err)
	}
	accessTable, ok := tables["access"]
	if !ok {
		return parsers.ParseResult{}, fmt.Errorf("%w (tables present: %s)", ErrNotTCCDB, joinTableNames(tables))
	}

	cols, err := tableColumns(db, accessTable)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macostcc: inspecting %s columns: %w", accessTable, err)
	}
	if cols["service"] == "" || cols["client"] == "" {
		return parsers.ParseResult{}, fmt.Errorf("%w: access table lacks required service and client columns", ErrNotTCCDB)
	}

	colExpr := func(name, fallback string) string {
		if actual := cols[name]; actual != "" {
			return `"` + strings.ReplaceAll(actual, `"`, `""`) + `"`
		}
		return fallback
	}

	var orderParts []string
	for _, c := range []string{"last_modified", "service", "client", "client_type", "indirect_object_identifier"} {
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

	hasAuthValueCol := cols["auth_value"] != ""
	hasAllowedCol := cols["allowed"] != ""
	hasAuthReasonCol := cols["auth_reason"] != ""
	hasFlagsCol := cols["flags"] != ""

	query := fmt.Sprintf(
		`SELECT IFNULL(CAST(%s AS TEXT), ''), IFNULL(CAST(%s AS TEXT), ''), %s, %s, %s, %s, %s, %s, %s, %s, %s, IFNULL(CAST(%s AS TEXT), ''), %s, %s FROM "%s"%s LIMIT %d`,
		colExpr("service", "''"),
		colExpr("client", "''"),
		colExpr("client_type", "NULL"),
		colExpr("auth_value", "NULL"),
		colExpr("allowed", "NULL"),
		colExpr("auth_reason", "NULL"),
		colExpr("auth_version", "NULL"),
		colExpr("prompt_count", "NULL"),
		colExpr("csreq", "NULL"),
		colExpr("policy_id", "NULL"),
		colExpr("indirect_object_identifier_type", "NULL"),
		colExpr("indirect_object_identifier", "''"),
		colExpr("flags", "NULL"),
		colExpr("last_modified", "NULL"),
		strings.ReplaceAll(accessTable, `"`, `""`),
		orderClause,
		limit+1,
	)

	rows, err := db.Query(query)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macostcc: querying access table: %w", err)
	}
	defer rows.Close()

	relPath := normalizeEvidencePath(ctx.EvidencePath, absPath)
	user := macOSUserFromPath(ctx.EvidencePath)
	tccScope := "system"
	if user != "" {
		tccScope = "user"
	}
	sourceName := filepath.Base(absPath)

	cov := &model.ParseCoverage{}
	out := parsers.ParseResult{Coverage: cov}

	rowIdx := 0
	for rows.Next() {
		if rowIdx >= limit {
			cov.LimitReached = true
			cov.Notes = append(cov.Notes, fmt.Sprintf("TCC access row cap reached (%d rows); additional rows were omitted", limit))
			break
		}

		var (
			service, client       string
			clientType            sql.NullInt64
			authValue             sql.NullInt64
			allowed               sql.NullInt64
			authReason            sql.NullInt64
			authVersion           sql.NullInt64
			promptCount           sql.NullInt64
			rawCSReq              any
			policyID              sql.NullInt64
			indirectObjType       sql.NullInt64
			indirectObjIdentifier string
			flags                 sql.NullInt64
			rawLastModified       any
		)

		if err := rows.Scan(
			&service,
			&client,
			&clientType,
			&authValue,
			&allowed,
			&authReason,
			&authVersion,
			&promptCount,
			&rawCSReq,
			&policyID,
			&indirectObjType,
			&indirectObjIdentifier,
			&flags,
			&rawLastModified,
		); err != nil {
			cov.RecordsFailed++
			continue
		}

		rowIdx++
		cov.RecordsRead++

		service = strings.TrimSpace(service)
		client = strings.TrimSpace(client)
		indirectObjIdentifier = strings.TrimSpace(indirectObjIdentifier)

		ts, rawTS := parseUnixSeconds(rawLastModified)
		if ts.IsZero() {
			cov.Undated++
		}

		csreqLen := byteLen(rawCSReq)
		hasCSReq := "false"
		if csreqLen > 0 {
			hasCSReq = "true"
		}

		// Resolve auth_value and auth_status across modern and legacy schemas.
		var resolvedAuthVal int64
		hasResolvedAuth := false
		if hasAuthValueCol && authValue.Valid {
			resolvedAuthVal = authValue.Int64
			hasResolvedAuth = true
		} else if hasAllowedCol && allowed.Valid {
			switch allowed.Int64 {
			case 1:
				resolvedAuthVal = 2
			case 0:
				resolvedAuthVal = 0
			default:
				resolvedAuthVal = 1
			}
			hasResolvedAuth = true
		}

		clientTypeStr := ""
		if clientType.Valid {
			clientTypeStr = formatClientType(clientType.Int64)
		}

		ref := fmt.Sprintf("access:%d", rowIdx)
		extra := map[string]string{
			"tcc_scope":   tccScope,
			"service":     service,
			"client":      client,
			"client_type": clientTypeStr,
			"has_csreq":   hasCSReq,
			"csreq_len":   strconv.Itoa(csreqLen),
			"claim_note":  claimNote,
		}
		if hasResolvedAuth {
			extra["auth_value"] = strconv.FormatInt(resolvedAuthVal, 10)
			extra["auth_status"] = formatAuthStatus(resolvedAuthVal)
		}
		if hasAuthReasonCol && authReason.Valid {
			extra["auth_reason"] = strconv.FormatInt(authReason.Int64, 10)
			extra["auth_reason_label"] = formatAuthReason(authReason.Int64)
		}
		if indirectObjIdentifier != "" && !strings.EqualFold(indirectObjIdentifier, "UNUSED") {
			extra["indirect_object_identifier"] = indirectObjIdentifier
		}
		if hasFlagsCol && flags.Valid {
			extra["flags"] = strconv.FormatInt(flags.Int64, 10)
		}
		if rawTS != "" {
			extra["last_modified_raw"] = rawTS
		}

		processPath := ""
		processName := ""
		if clientType.Valid && clientType.Int64 == 1 && client != "" {
			processPath = client
			processName = normalize.ProcessName(client)
		}

		ev := model.Event{
			Timestamp:       ts,
			User:            user,
			EventType:       model.EventMacOSTCCGrant,
			Provider:        "macOS TCC",
			ProcessName:     processName,
			ProcessPath:     processPath,
			FilePath:        relPath,
			ArtifactType:    model.ArtifactMacOSTCC,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"source_file": sourceName,
			"tcc_scope":   tccScope,
			"service":     service,
			"client":      client,
			"client_type": clientTypeStr,
			"has_csreq":   csreqLen > 0,
			"csreq_len":   csreqLen,
		}
		if hasResolvedAuth {
			rawObj["auth_value"] = resolvedAuthVal
			rawObj["auth_status"] = formatAuthStatus(resolvedAuthVal)
		}
		if hasAllowedCol && allowed.Valid {
			rawObj["allowed"] = allowed.Int64
		}
		if hasAuthReasonCol && authReason.Valid {
			rawObj["auth_reason"] = authReason.Int64
			rawObj["auth_reason_label"] = formatAuthReason(authReason.Int64)
		}
		if authVersion.Valid {
			rawObj["auth_version"] = authVersion.Int64
		}
		if promptCount.Valid {
			rawObj["prompt_count"] = promptCount.Int64
		}
		if policyID.Valid {
			rawObj["policy_id"] = policyID.Int64
		}
		if indirectObjType.Valid {
			rawObj["indirect_object_identifier_type"] = indirectObjType.Int64
		}
		if indirectObjIdentifier != "" && !strings.EqualFold(indirectObjIdentifier, "UNUSED") {
			rawObj["indirect_object_identifier"] = indirectObjIdentifier
		}
		if hasFlagsCol && flags.Valid {
			rawObj["flags"] = flags.Int64
		}
		if rawTS != "" {
			rawObj["last_modified"] = rawTS
		}
		if !ts.IsZero() {
			rawObj["last_modified_utc"] = ts.Format(time.RFC3339)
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
		return parsers.ParseResult{}, fmt.Errorf("macostcc: iterating access rows: %w", err)
	}
	return out, nil
}

func formatClientType(v int64) string {
	switch v {
	case 0:
		return "bundle_id"
	case 1:
		return "absolute_path"
	default:
		return strconv.FormatInt(v, 10)
	}
}

func formatAuthStatus(v int64) string {
	switch v {
	case 0:
		return "denied"
	case 1:
		return "unknown"
	case 2:
		return "allowed"
	case 3:
		return "limited"
	default:
		return "unknown"
	}
}

func formatAuthReason(v int64) string {
	switch v {
	case 0:
		return "error_or_direct_insert"
	case 1:
		return "error"
	case 2:
		return "user_consent"
	case 3:
		return "user_set"
	case 4:
		return "system_set"
	case 5:
		return "service_policy"
	case 6:
		return "mdm_policy"
	case 7:
		return "override_policy"
	case 8:
		return "missing_usage_string"
	case 9:
		return "prompt_timeout"
	case 10:
		return "preflight_unknown"
	case 11:
		return "entitled"
	case 12:
		return "app_type_policy"
	default:
		return "unknown"
	}
}

func byteLen(v any) int {
	switch x := v.(type) {
	case []byte:
		return len(x)
	case string:
		return len(x)
	default:
		return 0
	}
}

// parseUnixSeconds converts TCC.db's last_modified (Unix epoch seconds as
// int64/float64/text) to UTC time.Time. Values <= 0, NULL, NaN, or out of a
// plausible calendar range return the zero time.
func parseUnixSeconds(v any) (time.Time, string) {
	if v == nil {
		return time.Time{}, ""
	}
	var sec int64
	var raw string
	switch x := v.(type) {
	case int64:
		if x <= 0 {
			return time.Time{}, ""
		}
		sec = x
		raw = strconv.FormatInt(x, 10)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x <= 0 {
			return time.Time{}, ""
		}
		sec = int64(x)
		if sec <= 0 {
			return time.Time{}, ""
		}
		raw = strconv.FormatFloat(x, 'f', -1, 64)
	case []byte:
		return parseUnixSeconds(string(x))
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return time.Time{}, ""
		}
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			if iv <= 0 {
				return time.Time{}, ""
			}
			sec = iv
			raw = s
		} else if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv > 0 {
			sec = int64(fv)
			if sec <= 0 {
				return time.Time{}, ""
			}
			raw = s
		} else {
			return time.Time{}, ""
		}
	default:
		return time.Time{}, ""
	}

	t := time.Unix(sec, 0).UTC()
	if t.Year() < 1970 || t.Year() > 2200 {
		return time.Time{}, ""
	}
	return t, raw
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
	dir, err := os.MkdirTemp("", "tracefall-macostcc-")
	if err != nil {
		return "", false, false, func() {}, err
	}
	cleanup = func() { os.RemoveAll(dir) }

	base := "TCC.db"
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
