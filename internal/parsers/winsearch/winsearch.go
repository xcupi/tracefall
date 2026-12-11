// Package winsearch parses Windows Search Index databases across both major
// Windows storage generations:
//
//   - Windows 7 / 8 / 10: Windows.edb (ESE database via internal/ese, reading
//     SystemIndex_PropertyStore and SystemIndex_Gthr).
//   - Windows 11 (22H2+): Windows-gather.db and Windows.db (SQLite via
//     modernc.org/sqlite, using a bounded Recursive CTE across
//     SystemIndex_GthrPth + SystemIndex_Gthr to reconstruct full file paths,
//     plus SystemIndex_1_PropertyStore / SystemIndex_PropertyStore).
//
// Windows Search frequently preserves full paths, timestamps, sizes, and
// content summaries of files and emails long after they are deleted from disk.
// All reads are strictly read-only and bounded against multi-GB databases.
package winsearch

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver already in go.mod

	"tracefall/internal/ese"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName      = "winsearch@1"
	sqliteMagic     = "SQLite format 3\x00"
	maxESEBytes     = 4 << 30   // 4 GiB cap for Windows.edb
	maxSQLiteBytes  = 512 << 20 // 512 MiB cap for SQLite copy
	maxEmittedRows  = 25_000
	maxSummaryRunes = 512
)

var (
	// ErrNotSearchIndex means the database lacks Windows Search tables.
	ErrNotSearchIndex = errors.New("winsearch: database is not a Windows Search index")
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsSearchIndex }

// Detect matches Windows.edb (Win7-10) and Windows-gather.db / Windows.db (Win11).
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	switch base {
	case "windows.edb", "windows-gather.db":
		return true
	case "windows.db":
		// Scope Windows.db to Search paths (or standalone test fixtures under
		// Search/Applications/Windows) so generic SQLite files named windows.db
		// outside Search are not claimed unless confirmed by tables.
		return strings.Contains(norm, "/search/") || strings.Contains(norm, "applications/windows/") || norm == "windows.db"
	}
	return false
}

// ConfirmContent verifies either an ESE header (Windows.edb) or SQLite 3
// header (Windows-gather.db / Windows.db).
func (Parser) ConfirmContent(header []byte) bool {
	return isESEHeader(header) || isSQLiteHeader(header)
}

func isESEHeader(h []byte) bool {
	return len(h) >= 8 && bytes.Equal(h[4:8], []byte{0xef, 0xcd, 0xab, 0x89})
}

func isSQLiteHeader(h []byte) bool {
	return len(h) >= len(sqliteMagic) && string(h[:len(sqliteMagic)]) == sqliteMagic
}

// Parse reads a Windows Search database without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext dispatches between ESE Windows.edb and SQLite Win11 Search DBs.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	hdr := make([]byte, 32)
	n, _ := io.ReadFull(f, hdr)
	hdr = hdr[:n]

	if isESEHeader(hdr) {
		defer f.Close()
		if st.Size() > maxESEBytes {
			return parsers.ParseResult{}, fmt.Errorf("winsearch: Windows.edb exceeds %d bytes", maxESEBytes)
		}
		return parseWindowsEDB(f, st.Size(), filepath.Base(absPath))
	}
	f.Close()

	if isSQLiteHeader(hdr) {
		if st.Size() > maxSQLiteBytes {
			return parsers.ParseResult{}, fmt.Errorf("winsearch: SQLite search DB exceeds %d bytes", maxSQLiteBytes)
		}
		return parseWindowsSearchSQLite(absPath, filepath.Base(absPath))
	}
	return parsers.ParseResult{}, ErrNotSearchIndex
}

// ---------------- Win7-10 ESE Windows.edb ----------------

func parseWindowsEDB(f *os.File, size int64, sourceName string) (parsers.ParseResult, error) {
	db, err := ese.Open(f, size)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("winsearch: opening Windows.edb: %w", err)
	}

	propTbl := findESETable(db, "SystemIndex_PropertyStore")
	gthrTbl := findESETable(db, "SystemIndex_Gthr")
	if propTbl == nil && gthrTbl == nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: ESE lacks SystemIndex_PropertyStore and SystemIndex_Gthr", ErrNotSearchIndex)
	}

	var out parsers.ParseResult
	cov := &model.ParseCoverage{}

	if propTbl != nil {
		cols := mapPropertyStoreColumns(propTbl)
		_, _ = propTbl.Scan(func(row ese.Row) error {
			cov.RecordsRead++
			if row.Defunct {
				cov.Unmapped++
				return nil
			}
			if len(out.Events) >= maxEmittedRows {
				cov.LimitReached = true
				cov.Unmapped++
				return nil
			}

			itemURL := getColText(row, cols.itemURL)
			displayPath := getColText(row, cols.itemPathDisplay)
			fileName := getColText(row, cols.fileName)
			filePath := firstNonEmpty(displayPath, normalizeItemURL(itemURL), fileName)
			if filePath == "" {
				cov.Unmapped++
				return nil
			}

			docID := getColIntStr(row, cols.workID)
			itemSize := getColIntStr(row, cols.itemSize)
			itemType := getColText(row, cols.itemType)
			summary := clip(getColText(row, cols.autoSummary), maxSummaryRunes)
			ts := firstNonZeroTime(
				getColTime(row, cols.dateModified),
				getColTime(row, cols.dateCreated),
				getColTime(row, cols.dateAccessed),
			)

			ev, raw := buildSearchEvent(searchRecord{
				source:     "windows_edb",
				sourceFile: sourceName,
				docID:      docID,
				filePath:   filePath,
				itemURL:    itemURL,
				itemSize:   itemSize,
				itemType:   itemType,
				summary:    summary,
				timestamp:  ts,
				seq:        len(out.Events) + 1,
			})
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, raw)
			cov.Mapped++
			return nil
		})
	} else if gthrTbl != nil {
		_, _ = gthrTbl.Scan(func(row ese.Row) error {
			cov.RecordsRead++
			if row.Defunct {
				cov.Unmapped++
				return nil
			}
			if len(out.Events) >= maxEmittedRows {
				cov.LimitReached = true
				cov.Unmapped++
				return nil
			}
			fileName := getNamedText(row, "FileName")
			if fileName == "" {
				cov.Unmapped++
				return nil
			}
			docID := getNamedIntStr(row, "DocumentID")
			ts := getNamedTime(row, "LastModified")
			ev, raw := buildSearchEvent(searchRecord{
				source:     "windows_edb_gthr",
				sourceFile: sourceName,
				docID:      docID,
				filePath:   fileName,
				timestamp:  ts,
				seq:        len(out.Events) + 1,
			})
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, raw)
			cov.Mapped++
			return nil
		})
	}

	if cov.LimitReached {
		cov.Notes = append(cov.Notes, fmt.Sprintf("winsearch: reached bounded ceiling of %d indexed entries", maxEmittedRows))
	}
	out.Coverage = cov
	return out, nil
}

type propCols struct {
	workID          string
	itemURL         string
	itemPathDisplay string
	fileName        string
	itemSize        string
	itemType        string
	dateModified    string
	dateCreated     string
	dateAccessed    string
	autoSummary     string
}

func mapPropertyStoreColumns(t *ese.Table) propCols {
	var c propCols
	for _, col := range t.Columns {
		lower := strings.ToLower(col.Name)
		switch {
		case c.workID == "" && (lower == "workid" || lower == "documentid"):
			c.workID = col.Name
		case c.itemURL == "" && strings.HasSuffix(lower, "system_itemurl"):
			c.itemURL = col.Name
		case c.itemPathDisplay == "" && strings.HasSuffix(lower, "system_itempathdisplay"):
			c.itemPathDisplay = col.Name
		case c.fileName == "" && strings.HasSuffix(lower, "system_filename"):
			c.fileName = col.Name
		case c.itemSize == "" && strings.HasSuffix(lower, "system_size"):
			c.itemSize = col.Name
		case c.itemType == "" && strings.HasSuffix(lower, "system_itemtype"):
			c.itemType = col.Name
		case c.dateModified == "" && strings.HasSuffix(lower, "system_datemodified"):
			c.dateModified = col.Name
		case c.dateCreated == "" && strings.HasSuffix(lower, "system_datecreated"):
			c.dateCreated = col.Name
		case c.dateAccessed == "" && strings.HasSuffix(lower, "system_dateaccessed"):
			c.dateAccessed = col.Name
		case c.autoSummary == "" && strings.HasSuffix(lower, "system_search_autosummary"):
			c.autoSummary = col.Name
		}
	}
	return c
}

// ---------------- Win11 SQLite Windows-gather.db / Windows.db ----------------

func parseWindowsSearchSQLite(absPath, sourceName string) (parsers.ParseResult, error) {
	tmpDir, err := os.MkdirTemp("", "tracefall-winsearch-*")
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer os.RemoveAll(tmpDir)

	dstDB := filepath.Join(tmpDir, filepath.Base(absPath))
	if err := copyFileBounded(absPath, dstDB, maxSQLiteBytes); err != nil {
		return parsers.ParseResult{}, err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		srcSide := absPath + suffix
		if st, err := os.Stat(srcSide); err == nil && !st.IsDir() && st.Size() <= maxSQLiteBytes {
			_ = copyFileBounded(srcSide, dstDB+suffix, maxSQLiteBytes)
		}
	}

	db, err := sql.Open("sqlite", "file:"+dstDB+"?mode=ro")
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("winsearch: opening SQLite copy: %w", err)
	}
	defer db.Close()

	tables, err := sqliteTables(db)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("winsearch: reading sqlite_master: %w", err)
	}

	// 1. Win11 Windows-gather.db: SystemIndex_Gthr + SystemIndex_GthrPth (Recursive CTE).
	if tables["systemindex_gthr"] != "" && tables["systemindex_gthrpth"] != "" {
		return queryWin11GatherDB(db, tables["systemindex_gthr"], tables["systemindex_gthrpth"], sourceName)
	}

	// 2. Win11 Windows.db: SystemIndex_1_PropertyStore or SystemIndex_PropertyStore.
	for _, want := range []string{"systemindex_1_propertystore", "systemindex_propertystore"} {
		if tbl := tables[want]; tbl != "" {
			return queryWin11PropertyStore(db, tbl, sourceName)
		}
	}

	return parsers.ParseResult{}, fmt.Errorf("%w: SQLite DB lacks SystemIndex_Gthr/PropertyStore tables", ErrNotSearchIndex)
}

func queryWin11GatherDB(db *sql.DB, gthrTbl, pthTbl, sourceName string) (parsers.ParseResult, error) {
	gthrCols := sqliteCols(db, gthrTbl)
	pthCols := sqliteCols(db, pthTbl)

	// Resolve column name variants across Win11 22H2/23H2/24H2 builds.
	pScope := pickCol(pthCols, "scope", "scopeid")
	pParent := pickCol(pthCols, "parent", "parentid")
	pName := pickCol(pthCols, "name")
	gScope := pickCol(gthrCols, "scopeid", "scope")
	gDocID := pickCol(gthrCols, "documentid", "workid")
	gFile := pickCol(gthrCols, "filename", "name")
	gMod := pickCol(gthrCols, "lastmodified", "modified")

	if pScope == "" || pParent == "" || pName == "" || gScope == "" || gFile == "" {
		return parsers.ParseResult{}, fmt.Errorf("%w: unexpected SystemIndex_Gthr schema", ErrNotSearchIndex)
	}

	docExpr := "0"
	if gDocID != "" {
		docExpr = "g." + gDocID
	}
	modExpr := "0"
	if gMod != "" {
		modExpr = "COALESCE(g." + gMod + ", 0)"
	}

	// Bounded recursive CTE (depth < 64) reconstructs full directory paths from
	// SystemIndex_GthrPth parent links and joins them to SystemIndex_Gthr files.
	q := fmt.Sprintf(`
WITH RECURSIVE paths(scope_id, full_path, depth) AS (
	SELECT %s, %s, 0
	FROM %s
	WHERE %s = 0 OR %s IS NULL
	UNION ALL
	SELECT c.%s,
	       CASE WHEN p.full_path = '' THEN c.%s
	            WHEN substr(p.full_path, -1) = '\' THEN p.full_path || c.%s
	            ELSE p.full_path || '\' || c.%s END,
	       p.depth + 1
	FROM %s c
	JOIN paths p ON c.%s = p.scope_id
	WHERE c.%s != c.%s AND p.depth < 64
)
SELECT %s, COALESCE(p.full_path, ''), COALESCE(g.%s, ''), %s
FROM %s g
LEFT JOIN paths p ON g.%s = p.scope_id
LIMIT %d`,
		pScope, pName, pthTbl, pParent, pParent,
		pScope, pName, pName, pName, pthTbl, pParent, pScope, pParent,
		docExpr, gFile, modExpr, gthrTbl, gScope, maxEmittedRows+1)

	rows, err := db.Query(q)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("winsearch: querying gather DB: %w", err)
	}
	defer rows.Close()

	var out parsers.ParseResult
	cov := &model.ParseCoverage{}
	for rows.Next() {
		cov.RecordsRead++
		if len(out.Events) >= maxEmittedRows {
			cov.LimitReached = true
			cov.Unmapped++
			continue
		}
		var docID int64
		var dirPath, fileName string
		var lastMod int64
		if err := rows.Scan(&docID, &dirPath, &fileName, &lastMod); err != nil {
			cov.Unmapped++
			continue
		}
		fullPath := joinWinPath(dirPath, fileName)
		if fullPath == "" {
			cov.Unmapped++
			continue
		}
		var ts time.Time
		if lastMod > 0 {
			if t, ok := ese.FileTime(lastMod); ok {
				ts = t
			}
		}
		ev, raw := buildSearchEvent(searchRecord{
			source:     "windows_gather_db",
			sourceFile: sourceName,
			docID:      strconv.FormatInt(docID, 10),
			filePath:   fullPath,
			timestamp:  ts,
			seq:        len(out.Events) + 1,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, raw)
		cov.Mapped++
	}
	if cov.LimitReached {
		cov.Notes = append(cov.Notes, fmt.Sprintf("winsearch: reached bounded ceiling of %d gather DB entries", maxEmittedRows))
	}
	out.Coverage = cov
	return out, nil
}

func queryWin11PropertyStore(db *sql.DB, tbl, sourceName string) (parsers.ParseResult, error) {
	cols := sqliteCols(db, tbl)
	cWork := pickCol(cols, "workid", "documentid")
	cURL := pickColSuffix(cols, "system_itemurl")
	cDisp := pickColSuffix(cols, "system_itempathdisplay")
	cMod := pickColSuffix(cols, "system_datemodified")
	cSize := pickColSuffix(cols, "system_size")
	cSum := pickColSuffix(cols, "system_search_autosummary")
	if cURL == "" && cDisp == "" {
		return parsers.ParseResult{}, fmt.Errorf("%w: PropertyStore lacks ItemUrl/ItemPathDisplay", ErrNotSearchIndex)
	}

	quoteIdent := func(ident string) string {
		return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
	}
	sel := func(col, fallback string) string {
		if col == "" {
			return fallback
		}
		return fmt.Sprintf(`COALESCE(%s, %s)`, quoteIdent(col), fallback)
	}
	q := fmt.Sprintf(`SELECT %s, %s, %s, %s, %s, %s FROM %s LIMIT %d`,
		sel(cWork, "0"),
		sel(cURL, "''"),
		sel(cDisp, "''"),
		sel(cMod, "0"),
		sel(cSize, "0"),
		sel(cSum, "''"),
		quoteIdent(tbl), maxEmittedRows+1)

	rows, err := db.Query(q)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("winsearch: querying PropertyStore: %w", err)
	}
	defer rows.Close()

	var out parsers.ParseResult
	cov := &model.ParseCoverage{}
	for rows.Next() {
		cov.RecordsRead++
		if len(out.Events) >= maxEmittedRows {
			cov.LimitReached = true
			cov.Unmapped++
			continue
		}
		var docID, modFT, sz int64
		var itemURL, disp, summary string
		if err := rows.Scan(&docID, &itemURL, &disp, &modFT, &sz, &summary); err != nil {
			cov.Unmapped++
			continue
		}
		filePath := firstNonEmpty(disp, normalizeItemURL(itemURL))
		if filePath == "" {
			cov.Unmapped++
			continue
		}
		var ts time.Time
		if modFT > 0 {
			if t, ok := ese.FileTime(modFT); ok {
				ts = t
			}
		}
		sizeStr := ""
		if sz > 0 {
			sizeStr = strconv.FormatInt(sz, 10)
		}
		ev, raw := buildSearchEvent(searchRecord{
			source:     "windows_db",
			sourceFile: sourceName,
			docID:      strconv.FormatInt(docID, 10),
			filePath:   filePath,
			itemURL:    itemURL,
			itemSize:   sizeStr,
			summary:    clip(summary, maxSummaryRunes),
			timestamp:  ts,
			seq:        len(out.Events) + 1,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, raw)
		cov.Mapped++
	}
	out.Coverage = cov
	return out, nil
}

// ---------------- Shared event construction & helpers ----------------

type searchRecord struct {
	source     string
	sourceFile string
	docID      string
	filePath   string
	itemURL    string
	itemSize   string
	itemType   string
	summary    string
	timestamp  time.Time
	seq        int
}

func buildSearchEvent(r searchRecord) (model.Event, model.RawEvidence) {
	extra := map[string]string{
		"search_source":    r.source,
		"source_file":      r.sourceFile,
		"timestamp_known":  strconv.FormatBool(!r.timestamp.IsZero()),
		"evidence_meaning": "Windows Search Index entry recording an indexed file path, metadata, or content summary; indexed records frequently survive file deletion.",
	}
	setIf := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			extra[k] = v
		}
	}
	setIf("document_id", r.docID)
	setIf("item_url", r.itemURL)
	setIf("item_size", r.itemSize)
	setIf("item_type", r.itemType)
	setIf("search_summary", r.summary)

	ref := fmt.Sprintf("winsearch:%s:%d", r.sourceFile, r.seq)
	if r.docID != "" && r.docID != "0" {
		ref = fmt.Sprintf("winsearch:%s:doc:%s", r.sourceFile, r.docID)
	}
	ev := model.Event{
		Timestamp:       r.timestamp.UTC(),
		EventType:       model.EventSearchIndexEntry,
		FilePath:        clip(r.filePath, 1024),
		ArtifactType:    model.ArtifactWindowsSearchIndex,
		Parser:          parserName,
		Confidence:      0.85,
		SourceReference: ref,
		Extra:           extra,
	}
	rawBlob, _ := json.Marshal(map[string]any{
		"search_source": r.source,
		"source_file":   r.sourceFile,
		"document_id":   r.docID,
		"file_path":     r.filePath,
		"item_url":      r.itemURL,
		"item_size":     r.itemSize,
		"item_type":     r.itemType,
		"summary":       r.summary,
		"timestamp":     r.timestamp,
	})
	return ev, model.RawEvidence{SourceReference: ref, Raw: string(rawBlob)}
}

func findESETable(db *ese.DB, name string) *ese.Table {
	for _, t := range db.Tables() {
		if strings.EqualFold(t.Name, name) {
			return t
		}
	}
	return nil
}

func getColText(row ese.Row, colName string) string {
	if colName == "" {
		return ""
	}
	v, ok := row.Get(colName)
	if !ok || v.Null {
		return ""
	}
	return strings.TrimSpace(strings.TrimRight(v.Text(), "\x00"))
}

func getNamedText(row ese.Row, name string) string {
	for _, c := range row.Table.Columns {
		if strings.EqualFold(c.Name, name) {
			return getColText(row, c.Name)
		}
	}
	return ""
}

func getColIntStr(row ese.Row, colName string) string {
	if colName == "" {
		return ""
	}
	v, ok := row.Get(colName)
	if !ok || v.Null {
		return ""
	}
	n := v.Int()
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

func getNamedIntStr(row ese.Row, name string) string {
	for _, c := range row.Table.Columns {
		if strings.EqualFold(c.Name, name) {
			return getColIntStr(row, c.Name)
		}
	}
	return ""
}

func getColTime(row ese.Row, colName string) time.Time {
	if colName == "" {
		return time.Time{}
	}
	v, ok := row.Get(colName)
	if !ok || v.Null {
		return time.Time{}
	}
	if v.Col != nil && v.Col.Type == ese.TypeDateTime {
		if t, ok := v.Time(); ok {
			return t
		}
	}
	if ft := v.Int(); ft > 0 {
		if t, ok := ese.FileTime(ft); ok {
			return t
		}
	}
	return time.Time{}
}

func getNamedTime(row ese.Row, name string) time.Time {
	for _, c := range row.Table.Columns {
		if strings.EqualFold(c.Name, name) {
			return getColTime(row, c.Name)
		}
	}
	return time.Time{}
}

func normalizeItemURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip Windows Search "file:C:/Users/..." or "file:///C:/Users/..." prefixes.
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "file:///") {
		s = s[len("file:///"):]
	} else if strings.HasPrefix(lower, "file:") {
		s = strings.TrimLeft(s[len("file:"):], "/")
	} else {
		return s
	}
	if unesc, err := url.PathUnescape(s); err == nil {
		s = unesc
	}
	return strings.ReplaceAll(s, "/", `\`)
}

func joinWinPath(dir, name string) string {
	d := strings.TrimSpace(strings.ReplaceAll(dir, "/", `\`))
	n := strings.TrimSpace(strings.ReplaceAll(name, "/", `\`))
	if d == "" {
		return n
	}
	if n == "" {
		return d
	}
	return strings.TrimRight(d, `\`) + `\` + strings.TrimLeft(n, `\`)
}

func sqliteTables(db *sql.DB) (map[string]string, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			out[strings.ToLower(name)] = name
		}
	}
	return out, nil
}

func sqliteCols(db *sql.DB, tbl string) []string {
	rows, err := db.Query(fmt.Sprintf(`PRAGMA table_info("%s")`, strings.ReplaceAll(tbl, `"`, `""`)))
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err == nil {
			out = append(out, name)
		}
	}
	return out
}

func pickCol(cols []string, wants ...string) string {
	for _, w := range wants {
		for _, c := range cols {
			if strings.EqualFold(c, w) {
				return c
			}
		}
	}
	return ""
}

func pickColSuffix(cols []string, suffix string) string {
	for _, c := range cols {
		if strings.HasSuffix(strings.ToLower(c), suffix) {
			return c
		}
	}
	return ""
}

func copyFileBounded(src, dst string, limit int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, io.LimitReader(in, limit))
	return err
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func firstNonZeroTime(times ...time.Time) time.Time {
	for _, t := range times {
		if !t.IsZero() {
			return t
		}
	}
	return time.Time{}
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
