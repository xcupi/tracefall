// Package onedrive parses Microsoft OneDrive desktop client forensic artifacts:
//   - SyncDiagnostics.log (account type, UPN/email, tenant/CID, upload/download
//     counters, sync status, UTC timestamp)
//   - settings/Business*/*.ini and settings/Personal/*.ini (UTF-16LE or UTF-8
//     libraryScope / libraryFolder sync mount points and Personal vs Business
//     account binding)
//   - SyncEngineDatabase.db (SQLite client/server synced file inventory, file
//     sizes, sharing flags, and modification timestamps)
//   - *.odl / *.odlgz / *.aodl (OneDrive binary diagnostic logs carrying
//     "EBFGONED" headers with extracted sync paths, URLs, and account strings)
package onedrive

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName      = "onedrive@1"
	odlMagic        = "EBFGONED"
	sqliteMagic     = "SQLite format 3\x00"
	maxFileBytes    = 128 << 20
	maxEventsPerRun = 5000
)

var (
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	pathRe  = regexp.MustCompile(`(?i)(?:[a-z]:\\[^\s"'<>|]{4,}|https?://[^\s"'<>]{6,})`)
)

// Parser implements parsers.ArtifactParser and parsers.ContextualParser.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return parserName }
func (p *Parser) ArtifactType() string { return model.ArtifactOneDrive }

// Detect matches Microsoft OneDrive forensic artifacts strictly by path/name.
func (p *Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(norm)

	if base == "syncdiagnostics.log" || base == "syncenginedatabase.db" {
		return true
	}
	inOneDrive := strings.Contains(norm, "/onedrive/") || strings.HasPrefix(norm, "onedrive/")
	if !inOneDrive {
		return false
	}
	if strings.HasSuffix(base, ".odl") || strings.HasSuffix(base, ".odlgz") || strings.HasSuffix(base, ".aodl") {
		return true
	}
	if strings.HasSuffix(base, ".ini") && strings.Contains(norm, "/settings/") {
		return true
	}
	return false
}

func (p *Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p *Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("onedrive: file %d bytes exceeds limit", st.Size())
	}

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = path.Base(strings.ReplaceAll(absPath, "\\", "/"))
	}
	norm := strings.ToLower(strings.ReplaceAll(evPath, "\\", "/"))
	base := path.Base(norm)
	user := inferUser(evPath)
	acctHint := inferAccountTypeFromPath(norm)

	switch {
	case base == "syncdiagnostics.log":
		return p.parseSyncDiagnostics(absPath, evPath, user, acctHint)
	case base == "syncenginedatabase.db":
		return p.parseSyncEngineDB(absPath, evPath, user, acctHint)
	case strings.HasSuffix(base, ".ini"):
		return p.parseSettingsINI(absPath, evPath, user, acctHint)
	case strings.HasSuffix(base, ".odl") || strings.HasSuffix(base, ".odlgz") || strings.HasSuffix(base, ".aodl"):
		return p.parseODL(absPath, evPath, user, acctHint)
	default:
		return parsers.ParseResult{}, nil
	}
}

func (p *Parser) parseSyncDiagnostics(absPath, evPath, user, acctHint string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	kv := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	if err := sc.Err(); err != nil {
		return parsers.ParseResult{}, err
	}
	if len(kv) == 0 {
		return parsers.ParseResult{}, nil
	}

	ts := parseOneDriveTS(kv["UtcNow"])
	acctType := kv["AccountType"]
	if acctType == "" {
		acctType = acctHint
	}
	email := kv["UserEmail"]
	if email == "" {
		email = kv["UserPrincipalName"]
	}
	if user == "" && email != "" {
		user = email
	}

	extra := map[string]string{
		"app":              "onedrive",
		"account_type":     acctType,
		"user_email":       email,
		"cid":              kv["Cid"],
		"tenant_id":        kv["TenantId"],
		"sync_state":       kv["SyncProgressState"],
		"sync_action":      "sync_diagnostics",
		"uploads_pending":  kv["UploadsPending"],
		"bytes_uploaded":   kv["BytesUploaded"],
		"bytes_downloaded": kv["BytesDownloaded"],
		"items_synced":     kv["NumItemsSynced"],
	}
	summary := fmt.Sprintf("OneDrive SyncDiagnostics account=%s email=%s state=%s items=%s uploaded_bytes=%s",
		acctType, email, kv["SyncProgressState"], kv["NumItemsSynced"], kv["BytesUploaded"])

	ev := model.Event{
		Timestamp:       ts,
		ArtifactType:    model.ArtifactOneDrive,
		EventType:       model.EventCloudSyncConfig,
		User:            user,
		FilePath:        evPath,
		CommandLine:     summary,
		SourceReference: "syncdiagnostics:0",
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}
	return parsers.ParseResult{
		Events: []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: "syncdiagnostics:0",
			Raw:             summary,
		}},
	}, nil
}

func (p *Parser) parseSettingsINI(absPath, evPath, user, acctHint string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	text := decodeMaybeUTF16LE(raw)
	var res parsers.ParseResult
	acctType := acctHint
	if acctType == "" {
		if strings.Contains(strings.ToLower(text), "personal") {
			acctType = "Personal"
		} else {
			acctType = "Business"
		}
	}

	var discoveredEmail string
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for _, l := range lines {
		if m := emailRe.FindString(l); m != "" && discoveredEmail == "" {
			discoveredEmail = m
		}
	}

	for i, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if !strings.HasPrefix(low, "libraryscope") && !strings.HasPrefix(low, "libraryfolder") && !strings.HasPrefix(low, "addedscope") {
			continue
		}
		fields := splitQuotedFields(line)
		localPath := ""
		scopeName := ""
		for _, fld := range fields {
			if len(fld) >= 3 && fld[1] == ':' && (fld[2] == '\\' || fld[2] == '/') {
				localPath = fld
			} else if strings.Contains(strings.ToLower(fld), "onedrive") || strings.Contains(strings.ToLower(fld), "sharepoint") || strings.Contains(strings.ToLower(fld), "documents") {
				if scopeName == "" {
					scopeName = fld
				}
			}
		}
		ref := fmt.Sprintf("ini:line:%d", i+1)
		extra := map[string]string{
			"app":           "onedrive",
			"account_type":  acctType,
			"user_email":    discoveredEmail,
			"library_scope": scopeName,
			"local_path":    localPath,
			"sync_action":   "sync_scope_configured",
		}
		res.Events = append(res.Events, model.Event{
			ArtifactType:    model.ArtifactOneDrive,
			EventType:       model.EventCloudSyncConfig,
			User:            user,
			FilePath:        localPath,
			CommandLine:     fmt.Sprintf("OneDrive %s sync scope %q -> %s", acctType, scopeName, localPath),
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.95,
			Extra:           extra,
		})
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             line,
		})
	}
	return res, nil
}

func (p *Parser) parseSyncEngineDB(absPath, evPath, user, acctHint string) (parsers.ParseResult, error) {
	hdr := make([]byte, 16)
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	n, _ := f.Read(hdr)
	f.Close()
	if n < 16 || string(hdr) != sqliteMagic {
		return parsers.ParseResult{}, fmt.Errorf("onedrive: SyncEngineDatabase.db is not a valid SQLite3 file")
	}

	// Copy to private scratch dir before opening with SQLite so evidence is never touched.
	tmpDir, err := os.MkdirTemp("", "tracefall-od-*")
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer os.RemoveAll(tmpDir)
	dst := filepath.Join(tmpDir, "SyncEngineDatabase.db")
	if err := copyFile(absPath, dst); err != nil {
		return parsers.ParseResult{}, err
	}

	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dst)+"?mode=ro&immutable=1")
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer db.Close()

	var res parsers.ParseResult
	tables := []struct {
		name   string
		action string
	}{
		{"od_ClientFile_Records", "client_synced_file"},
		{"od_ServerFile_Records", "server_synced_file"},
	}

	for _, tbl := range tables {
		if !sqliteTableExists(db, tbl.name) {
			continue
		}
		rows, err := db.Query(fmt.Sprintf(`SELECT fileName, COALESCE(size,0), COALESCE(lastChange,0), COALESCE(sharedItem,0) FROM %s LIMIT %d`, tbl.name, maxEventsPerRun))
		if err != nil {
			// Fall back to simpler schema (fileName only) if columns differ across OneDrive builds.
			rows, err = db.Query(fmt.Sprintf(`SELECT fileName, 0, 0, 0 FROM %s LIMIT %d`, tbl.name, maxEventsPerRun))
			if err != nil {
				continue
			}
		}
		rowIdx := 0
		for rows.Next() {
			rowIdx++
			if len(res.Events) >= maxEventsPerRun {
				break
			}
			var fname string
			var fsize int64
			var lastChange int64
			var shared int
			if err := rows.Scan(&fname, &fsize, &lastChange, &shared); err != nil {
				continue
			}
			fname = strings.TrimSpace(fname)
			if fname == "" {
				continue
			}
			var ts time.Time
			if lastChange > 1e9 && lastChange < 4e9 {
				ts = time.Unix(lastChange, 0).UTC()
			} else if lastChange > 1e12 {
				ts = time.UnixMilli(lastChange).UTC()
			}
			ref := fmt.Sprintf("%s:%d", tbl.name, rowIdx)
			extra := map[string]string{
				"app":          "onedrive",
				"account_type": acctHint,
				"sync_action":  tbl.action,
				"filename":     fname,
				"file_size":    strconv.FormatInt(fsize, 10),
				"shared_item":  fmt.Sprintf("%t", shared != 0),
			}
			res.Events = append(res.Events, model.Event{
				Timestamp:       ts,
				ArtifactType:    model.ArtifactOneDrive,
				EventType:       model.EventCloudSyncActivity,
				User:            user,
				FilePath:        fname,
				CommandLine:     fmt.Sprintf("OneDrive %s %s (%d bytes, shared=%t)", tbl.action, fname, fsize, shared != 0),
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      0.95,
				Extra:           extra,
			})
			res.Raw = append(res.Raw, model.RawEvidence{
				SourceReference: ref,
				Raw:             fmt.Sprintf("table=%s file=%q size=%d lastChange=%d shared=%d", tbl.name, fname, fsize, lastChange, shared),
			})
		}
		rows.Close()
	}
	return res, nil
}

func (p *Parser) parseODL(absPath, evPath, user, acctHint string) (parsers.ParseResult, error) {
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if len(raw) >= 2 && raw[0] == 0x1F && raw[1] == 0x8B {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return parsers.ParseResult{}, err
		}
		dec, err := io.ReadAll(io.LimitReader(gz, maxFileBytes))
		gz.Close()
		if err != nil {
			return parsers.ParseResult{}, err
		}
		raw = dec
	}
	if len(raw) < len(odlMagic) || string(raw[:len(odlMagic)]) != odlMagic {
		return parsers.ParseResult{}, fmt.Errorf("onedrive: invalid ODL header magic")
	}

	var res parsers.ParseResult
	seen := map[string]bool{}
	stringsFound := extractPrintableASCII(raw[len(odlMagic):])
	idx := 0
	for _, s := range stringsFound {
		if len(res.Events) >= maxEventsPerRun {
			break
		}
		m := pathRe.FindString(s)
		if m == "" {
			continue
		}
		if seen[m] {
			continue
		}
		seen[m] = true
		idx++
		fname := path.Base(strings.ReplaceAll(strings.SplitN(m, "?", 2)[0], "\\", "/"))
		ref := fmt.Sprintf("odl:rec:%d", idx)
		extra := map[string]string{
			"app":          "onedrive",
			"account_type": acctHint,
			"sync_action":  "odl_trace_record",
			"filename":     fname,
			"target":       m,
		}
		res.Events = append(res.Events, model.Event{
			ArtifactType:    model.ArtifactOneDrive,
			EventType:       model.EventCloudSyncActivity,
			User:            user,
			FilePath:        m,
			CommandLine:     fmt.Sprintf("OneDrive ODL reference: %s", m),
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      0.8,
			Extra:           extra,
		})
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             s,
		})
	}
	return res, nil
}

func sqliteTableExists(db *sql.DB, table string) bool {
	var name string
	err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
	return err == nil && name == table
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func decodeMaybeUTF16LE(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		raw = raw[2:]
		u16 := make([]uint16, len(raw)/2)
		for i := range u16 {
			u16[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
		}
		return string(utf16.Decode(u16))
	}
	return string(raw)
}

func splitQuotedFields(line string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if (c == ' ' || c == '\t' || c == '=') && !inQuote {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func parseOneDriveTS(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "01/02/2006 15:04:05"} {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts.UTC()
		}
	}
	return time.Time{}
}

func extractPrintableASCII(b []byte) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() >= 8 {
			s := strings.TrimSpace(cur.String())
			if len(s) >= 8 {
				if len(s) > 300 {
					s = s[:300]
				}
				out = append(out, s)
			}
		}
		cur.Reset()
	}
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E {
			cur.WriteByte(c)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func inferAccountTypeFromPath(norm string) string {
	switch {
	case strings.Contains(norm, "/personal/"):
		return "Personal"
	case strings.Contains(norm, "/business"):
		return "Business"
	default:
		return ""
	}
}

func inferUser(evPath string) string {
	parts := strings.Split(strings.ReplaceAll(evPath, "\\", "/"), "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "users") || strings.EqualFold(parts[i], "home") {
			u := parts[i+1]
			if u != "" && !strings.EqualFold(u, "public") && !strings.EqualFold(u, "default") {
				return u
			}
		}
	}
	return ""
}
