// Package browsercred parses plaintext browser credential metadata and
// Windows DPAPI master key inventory files:
//   - Chromium Login Data SQLite databases (plaintext metadata only; never decrypts passwords)
//   - Firefox logins.json metadata (never decrypts encrypted credentials)
//   - Firefox formhistory.sqlite (bounded non-password form metadata)
//   - Windows DPAPI Master Key file inventory (Microsoft\Protect\S-1-5-...\<UUID>)
//
// SQLite evidence is copied with any WAL/journal sidecars to a temporary
// working directory before opening so original evidence files are never modified.
package browsercred

import (
	"bytes"
	"database/sql"
	"encoding/binary"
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
	"unicode/utf8"

	_ "modernc.org/sqlite"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName = "browsercred@1"

	sqliteMagic = "SQLite format 3\x00"

	maxSQLiteBytes     = 256 << 20 // 256 MiB
	maxLoginsJSONBytes = 4 << 20   // 4 MiB
	maxDPAPIBytes      = 4096      // 4 KiB
	maxLoginRows       = 500
	maxFormHistoryRows = 200
	maxURLBytes        = 1024
	maxFormValueBytes  = 256
	maxMetaBytes       = 256
)

var (
	// ErrTooLarge indicates the source file exceeds the format's bounded read ceiling.
	ErrTooLarge = errors.New("browsercred: file exceeds maximum allowed size")
	// ErrUnsupportedFormat indicates the file bytes do not match any supported credential artifact.
	ErrUnsupportedFormat = errors.New("browsercred: unsupported browser credential format")
	// ErrUnknownSchema indicates a SQLite database lacks the expected logins or moz_formhistory table.
	ErrUnknownSchema = errors.New("browsercred: SQLite database does not match Login Data or formhistory schema")
	// ErrInvalidJSON indicates logins.json could not be decoded as a valid Firefox logins object.
	ErrInvalidJSON = errors.New("browsercred: invalid Firefox logins.json")
	// ErrInvalidDPAPI indicates a file under Microsoft/Protect does not carry a valid DPAPI master key header.
	ErrInvalidDPAPI = errors.New("browsercred: invalid DPAPI master key header")
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and parsers.ContentConfirmer.
type Parser struct{}

// New returns a new browser credentials metadata parser.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactBrowserCredentials }

// Detect matches Chromium Login Data, Firefox logins.json, Firefox formhistory.sqlite,
// and Windows DPAPI master key files under Microsoft/Protect/S-1-5-.../<UUID>.
func (Parser) Detect(relPath string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	base := strings.ToLower(path.Base(norm))
	switch base {
	case "login data", "logins.json", "formhistory.sqlite":
		return true
	}
	_, _, ok := parseDPAPIPath(norm)
	return ok
}

// ConfirmContent validates the leading sniff bytes against the supported formats:
// SQLite header, Firefox logins.json object containing "logins", or a Windows
// DPAPI master key binary header.
func (Parser) ConfirmContent(header []byte) bool {
	if IsSQLite(header) {
		return true
	}
	if isFirefoxLoginsHeader(header) {
		return true
	}
	if _, _, ok := parseDPAPIHeader(header); ok {
		return true
	}
	return false
}

// IsSQLite reports whether header carries the SQLite 3 file signature.
func IsSQLite(header []byte) bool {
	return len(header) >= len(sqliteMagic) && string(header[:len(sqliteMagic)]) == sqliteMagic
}

// Parse reads absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses absPath using ctx.EvidencePath for user/profile/path attribution.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	evPath := strings.ReplaceAll(strings.TrimSpace(ctx.EvidencePath), `\`, "/")
	checkPath := evPath
	if checkPath == "" {
		checkPath = strings.ReplaceAll(absPath, `\`, "/")
	}

	// 1. Windows DPAPI Master Key inventory.
	if sid, guid, ok := parseDPAPIPath(checkPath); ok {
		return parseDPAPIMasterKey(absPath, info, evPath, sid, guid)
	}

	// Read leading bytes to identify content format cleanly.
	header, err := readHeader(absPath, parsers.SniffLength)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	// 2. SQLite databases: Chromium Login Data or Firefox formhistory.sqlite.
	if IsSQLite(header) {
		if info.Size() > maxSQLiteBytes {
			return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, info.Size())
		}
		return parseSQLite(absPath, evPath)
	}

	// 3. Firefox logins.json.
	base := strings.ToLower(path.Base(checkPath))
	if base == "logins.json" || isFirefoxLoginsHeader(header) {
		if info.Size() > maxLoginsJSONBytes {
			return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, info.Size())
		}
		return parseFirefoxLoginsJSON(absPath, evPath)
	}

	return parsers.ParseResult{}, ErrUnsupportedFormat
}

func parseSQLite(absPath, evPath string) (parsers.ParseResult, error) {
	work, cleanup, err := copyForReading(absPath)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browsercred: preparing working copy: %w", err)
	}
	defer cleanup()

	db, err := sql.Open("sqlite", work)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browsercred: opening working copy: %w", err)
	}
	defer db.Close()

	tables, err := listTables(db)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: %v", ErrUnknownSchema, err)
	}

	base := strings.ToLower(filepath.Base(absPath))
	if evPath != "" {
		base = strings.ToLower(path.Base(evPath))
	}

	switch {
	case tables["logins"] && base != "formhistory.sqlite":
		return parseChromiumLoginData(db, absPath, evPath)
	case tables["moz_formhistory"]:
		return parseFirefoxFormHistory(db, absPath, evPath)
	case tables["logins"]:
		return parseChromiumLoginData(db, absPath, evPath)
	default:
		return parsers.ParseResult{}, ErrUnknownSchema
	}
}

func parseChromiumLoginData(db *sql.DB, absPath, evPath string) (parsers.ParseResult, error) {
	cols, err := tableColumns(db, "logins")
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browsercred: inspecting logins schema: %w", err)
	}
	if !cols["origin_url"] && !cols["action_url"] && !cols["username_value"] {
		return parsers.ParseResult{}, ErrUnknownSchema
	}

	// Never select password_value; only plaintext metadata columns are read.
	colExpr := func(name, fallback string) string {
		if cols[name] {
			return "IFNULL(" + name + ", " + fallback + ")"
		}
		return fallback
	}
	orderBy := "rowid ASC"
	switch {
	case cols["date_last_used"] && cols["date_created"]:
		orderBy = "date_last_used DESC, date_created DESC"
	case cols["date_created"]:
		orderBy = "date_created DESC"
	}

	query := fmt.Sprintf(
		`SELECT %s, %s, %s, %s, %s, %s, %s FROM logins ORDER BY %s LIMIT %d`,
		colExpr("origin_url", "''"),
		colExpr("action_url", "''"),
		colExpr("username_value", "''"),
		colExpr("date_created", "0"),
		colExpr("date_last_used", "0"),
		colExpr("times_used", "0"),
		colExpr("blacklisted_by_user", "0"),
		orderBy,
		maxLoginRows,
	)

	rows, err := db.Query(query)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browsercred: querying logins: %w", err)
	}
	defer rows.Close()

	sourceName := filepath.Base(absPath)
	if evPath != "" {
		sourceName = path.Base(evPath)
	}
	user := normalize.UserFromEvidencePath(evPath)
	profile := profileFromPath(evPath)
	procName := chromiumProcessForPath(evPath)

	var out parsers.ParseResult
	idx := 0
	undated := 0
	for rows.Next() {
		var originURL, actionURL, username string
		var dateCreatedRaw, dateLastUsedRaw, timesUsed, blacklisted int64
		if scanErr := rows.Scan(&originURL, &actionURL, &username, &dateCreatedRaw, &dateLastUsedRaw, &timesUsed, &blacklisted); scanErr != nil {
			continue
		}

		created := fromWebKitTimestamp(dateCreatedRaw)
		lastUsed := fromWebKitTimestamp(dateLastUsedRaw)
		evTime := lastUsed
		if evTime.IsZero() {
			evTime = created
		}
		if evTime.IsZero() {
			undated++
		}

		extra := map[string]string{
			"credential_source": "chromium_login_data",
			"origin_url":        boundUTF8(originURL, maxURLBytes),
			"times_used":        strconv.FormatInt(timesUsed, 10),
		}
		if actionURL != "" {
			extra["action_url"] = boundUTF8(actionURL, maxURLBytes)
		}
		if username != "" {
			extra["username"] = boundUTF8(username, maxMetaBytes)
		}
		if !lastUsed.IsZero() {
			extra["date_last_used_utc"] = lastUsed.UTC().Format(time.RFC3339)
		}
		if !created.IsZero() {
			extra["date_created_utc"] = created.UTC().Format(time.RFC3339)
		}
		if blacklisted != 0 {
			extra["blacklisted_by_user"] = "true"
		}
		if profile != "" {
			extra["browser_profile"] = profile
		}

		netDest := hostFromURL(originURL)
		if netDest == "" {
			netDest = hostFromURL(actionURL)
		}

		ref := "chromium_login:" + strconv.Itoa(idx)
		ev := model.Event{
			Timestamp:       evTime,
			User:            user,
			EventType:       model.EventBrowserCredential,
			ProcessName:     procName,
			FilePath:        sourceName,
			NetworkDest:     netDest,
			ArtifactType:    model.ArtifactBrowserCredentials,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBytes, _ := json.Marshal(map[string]any{
			"credential_source":   "chromium_login_data",
			"origin_url":          originURL,
			"action_url":          actionURL,
			"username":            username,
			"times_used":          timesUsed,
			"blacklisted_by_user": blacklisted != 0,
			"date_created_utc":    extra["date_created_utc"],
			"date_last_used_utc":  extra["date_last_used_utc"],
			"browser_profile":     profile,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)})
		idx++
	}
	if err := rows.Err(); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browsercred: reading logins rows: %w", err)
	}

	n := len(out.Events)
	out.Coverage = &model.ParseCoverage{
		RecordsRead:   n,
		Mapped:        n,
		Undated:       undated,
		EmittedEvents: &n,
		Notes: []string{
			"Plaintext credential metadata from Chromium Login Data only; password_value blobs are never queried, decrypted, or emitted.",
		},
	}
	return out, nil
}

type firefoxLoginsFile struct {
	NextID int                 `json:"nextId"`
	Logins []firefoxLoginEntry `json:"logins"`
}

type firefoxLoginEntry struct {
	ID            int    `json:"id"`
	Hostname      string `json:"hostname"`
	HTTPRealm     string `json:"httpRealm"`
	FormSubmitURL string `json:"formSubmitURL"`
	UsernameField string `json:"usernameField"`
	PasswordField string `json:"passwordField"`
	TimeCreated   int64  `json:"timeCreated"`
	TimeLastUsed  int64  `json:"timeLastUsed"`
	TimesUsed     int    `json:"timesUsed"`
	EncType       int    `json:"encType"`
}

func parseFirefoxLoginsJSON(absPath, evPath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxLoginsJSONBytes+1))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if len(data) > maxLoginsJSONBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: exceeds %d bytes", ErrTooLarge, maxLoginsJSONBytes)
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	var doc firefoxLoginsFile
	if err := json.Unmarshal(data, &doc); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	if doc.Logins == nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: missing logins array", ErrInvalidJSON)
	}

	sourceName := filepath.Base(absPath)
	if evPath != "" {
		sourceName = path.Base(evPath)
	}
	user := normalize.UserFromEvidencePath(evPath)
	profile := profileFromPath(evPath)

	limit := len(doc.Logins)
	if limit > maxLoginRows {
		limit = maxLoginRows
	}

	var out parsers.ParseResult
	undated := 0
	for i := 0; i < limit; i++ {
		entry := doc.Logins[i]
		created := fromUnixMillis(entry.TimeCreated)
		lastUsed := fromUnixMillis(entry.TimeLastUsed)
		evTime := lastUsed
		if evTime.IsZero() {
			evTime = created
		}
		if evTime.IsZero() {
			undated++
		}

		extra := map[string]string{
			"credential_source": "firefox_logins_json",
			"origin_url":        boundUTF8(entry.Hostname, maxURLBytes),
			"times_used":        strconv.Itoa(entry.TimesUsed),
			"enc_type":          strconv.Itoa(entry.EncType),
		}
		if entry.FormSubmitURL != "" {
			extra["action_url"] = boundUTF8(entry.FormSubmitURL, maxURLBytes)
		}
		if entry.HTTPRealm != "" {
			extra["http_realm"] = boundUTF8(entry.HTTPRealm, maxMetaBytes)
		}
		if entry.UsernameField != "" {
			extra["username_field"] = boundUTF8(entry.UsernameField, maxMetaBytes)
		}
		if entry.PasswordField != "" {
			extra["password_field"] = boundUTF8(entry.PasswordField, maxMetaBytes)
		}
		if !lastUsed.IsZero() {
			extra["date_last_used_utc"] = lastUsed.UTC().Format(time.RFC3339)
		}
		if !created.IsZero() {
			extra["date_created_utc"] = created.UTC().Format(time.RFC3339)
		}
		if profile != "" {
			extra["browser_profile"] = profile
		}

		netDest := hostFromURL(entry.Hostname)
		if netDest == "" {
			netDest = hostFromURL(entry.FormSubmitURL)
		}

		ref := "firefox_login:" + strconv.Itoa(i)
		ev := model.Event{
			Timestamp:       evTime,
			User:            user,
			EventType:       model.EventBrowserCredential,
			ProcessName:     "firefox.exe",
			FilePath:        sourceName,
			NetworkDest:     netDest,
			ArtifactType:    model.ArtifactBrowserCredentials,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBytes, _ := json.Marshal(map[string]any{
			"credential_source":  "firefox_logins_json",
			"id":                 entry.ID,
			"hostname":           entry.Hostname,
			"http_realm":         entry.HTTPRealm,
			"form_submit_url":    entry.FormSubmitURL,
			"username_field":     entry.UsernameField,
			"password_field":     entry.PasswordField,
			"times_used":         entry.TimesUsed,
			"enc_type":           entry.EncType,
			"date_created_utc":   extra["date_created_utc"],
			"date_last_used_utc": extra["date_last_used_utc"],
			"browser_profile":    profile,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)})
	}

	n := len(out.Events)
	out.Coverage = &model.ParseCoverage{
		RecordsRead:   len(doc.Logins),
		Mapped:        n,
		Undated:       undated,
		EmittedEvents: &n,
		Notes: []string{
			"Plaintext credential metadata from Firefox logins.json only; encryptedUsername and encryptedPassword are never decrypted or emitted.",
		},
	}
	return out, nil
}

func parseFirefoxFormHistory(db *sql.DB, absPath, evPath string) (parsers.ParseResult, error) {
	cols, err := tableColumns(db, "moz_formhistory")
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browsercred: inspecting moz_formhistory schema: %w", err)
	}
	if !cols["fieldname"] || !cols["value"] {
		return parsers.ParseResult{}, ErrUnknownSchema
	}

	colExpr := func(name, fallback string) string {
		if cols[name] {
			return "IFNULL(" + name + ", " + fallback + ")"
		}
		return fallback
	}
	orderBy := "rowid DESC"
	if cols["lastused"] {
		orderBy = "lastUsed DESC"
	}

	query := fmt.Sprintf(
		`SELECT %s, %s, %s, %s, %s FROM moz_formhistory ORDER BY %s LIMIT %d`,
		colExpr("fieldname", "''"),
		colExpr("value", "''"),
		colExpr("timesused", "0"),
		colExpr("firstused", "0"),
		colExpr("lastused", "0"),
		orderBy,
		maxFormHistoryRows,
	)

	rows, err := db.Query(query)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browsercred: querying moz_formhistory: %w", err)
	}
	defer rows.Close()

	sourceName := filepath.Base(absPath)
	if evPath != "" {
		sourceName = path.Base(evPath)
	}
	user := normalize.UserFromEvidencePath(evPath)
	profile := profileFromPath(evPath)

	var out parsers.ParseResult
	recordsRead := 0
	undated := 0
	skippedSensitive := 0
	for rows.Next() {
		var fieldName, value string
		var timesUsed, firstUsedRaw, lastUsedRaw int64
		if scanErr := rows.Scan(&fieldName, &value, &timesUsed, &firstUsedRaw, &lastUsedRaw); scanErr != nil {
			continue
		}
		recordsRead++
		if isSensitiveFormField(fieldName) {
			skippedSensitive++
			continue
		}

		firstUsed := fromUnixMicroseconds(firstUsedRaw)
		lastUsed := fromUnixMicroseconds(lastUsedRaw)
		evTime := lastUsed
		if evTime.IsZero() {
			evTime = firstUsed
		}
		if evTime.IsZero() {
			undated++
		}

		boundedVal := boundUTF8(value, maxFormValueBytes)
		extra := map[string]string{
			"credential_source": "firefox_formhistory",
			"field_name":        boundUTF8(fieldName, maxMetaBytes),
			"field_value":       boundedVal,
			"times_used":        strconv.FormatInt(timesUsed, 10),
		}
		if !firstUsed.IsZero() {
			extra["first_used_utc"] = firstUsed.UTC().Format(time.RFC3339)
		}
		if !lastUsed.IsZero() {
			extra["last_used_utc"] = lastUsed.UTC().Format(time.RFC3339)
		}
		if profile != "" {
			extra["browser_profile"] = profile
		}

		ref := "firefox_formhistory:" + strconv.Itoa(len(out.Events))
		ev := model.Event{
			Timestamp:       evTime,
			User:            user,
			EventType:       model.EventBrowserCredential,
			ProcessName:     "firefox.exe",
			FilePath:        sourceName,
			ArtifactType:    model.ArtifactBrowserCredentials,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBytes, _ := json.Marshal(map[string]any{
			"credential_source": "firefox_formhistory",
			"field_name":        fieldName,
			"field_value":       boundedVal,
			"times_used":        timesUsed,
			"first_used_utc":    extra["first_used_utc"],
			"last_used_utc":     extra["last_used_utc"],
			"browser_profile":   profile,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)})
	}
	if err := rows.Err(); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("browsercred: reading formhistory rows: %w", err)
	}

	n := len(out.Events)
	notes := []string{"Bounded Firefox formhistory.sqlite metadata (<= 200 most recently used entries; values bounded <= 256 bytes)."}
	if skippedSensitive > 0 {
		notes = append(notes, fmt.Sprintf("Skipped %d sensitive password/payment form fields.", skippedSensitive))
	}
	out.Coverage = &model.ParseCoverage{
		RecordsRead:   recordsRead,
		Mapped:        n,
		Unmapped:      skippedSensitive,
		Undated:       undated,
		EmittedEvents: &n,
		Notes:         notes,
	}
	return out, nil
}

func parseDPAPIMasterKey(absPath string, info os.FileInfo, evPath, sid, guid string) (parsers.ParseResult, error) {
	if info.Size() == 0 {
		return parsers.ParseResult{}, ErrInvalidDPAPI
	}
	if info.Size() > maxDPAPIBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: DPAPI master key %d bytes exceeds %d-byte limit", ErrTooLarge, info.Size(), maxDPAPIBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	buf, err := io.ReadAll(io.LimitReader(f, maxDPAPIBytes+1))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if len(buf) > maxDPAPIBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: DPAPI master key exceeds %d-byte limit", ErrTooLarge, maxDPAPIBytes)
	}

	ver, headerGUID, ok := parseDPAPIHeader(buf)
	if !ok {
		return parsers.ParseResult{}, ErrInvalidDPAPI
	}

	keyFilePath := evPath
	if keyFilePath == "" {
		keyFilePath = "Microsoft/Protect/" + sid + "/" + guid
	}
	normGUID := strings.ToLower(guid)
	if normGUID == "" {
		normGUID = strings.ToLower(headerGUID)
	}

	extra := map[string]string{
		"credential_source": "windows_dpapi_masterkey",
		"user_sid":          sid,
		"masterkey_guid":    normGUID,
		"key_file_path":     keyFilePath,
		"dpapi_version":     strconv.FormatUint(uint64(ver), 10),
		"file_size_bytes":   strconv.FormatInt(info.Size(), 10),
		"claim_note":        "Windows DPAPI master key file inventory; encrypted key material is never decrypted or emitted",
	}
	if headerGUID != "" && !strings.EqualFold(headerGUID, normGUID) {
		extra["header_guid"] = strings.ToLower(headerGUID)
	}

	ref := "dpapi_masterkey:" + normGUID
	ev := model.Event{
		User:            normalize.UserFromEvidencePath(evPath),
		EventType:       model.EventBrowserCredential,
		FilePath:        keyFilePath,
		ArtifactType:    model.ArtifactBrowserCredentials,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: ref,
		Extra:           extra,
	}
	rawBytes, _ := json.Marshal(map[string]any{
		"credential_source": "windows_dpapi_masterkey",
		"user_sid":          sid,
		"masterkey_guid":    normGUID,
		"header_guid":       strings.ToLower(headerGUID),
		"key_file_path":     keyFilePath,
		"dpapi_version":     ver,
		"file_size_bytes":   info.Size(),
	})

	n := 1
	return parsers.ParseResult{
		Events: []model.Event{ev},
		Raw:    []model.RawEvidence{{SourceReference: ref, Raw: string(rawBytes)}},
		Coverage: &model.ParseCoverage{
			RecordsRead:   1,
			Mapped:        1,
			Undated:       1,
			EmittedEvents: &n,
			Notes: []string{
				"Windows DPAPI master key inventory record; encrypted key material is never decrypted or exposed.",
			},
		},
	}, nil
}

// parseDPAPIPath extracts (userSID, masterkeyGUID, true) when normPath is under
// Microsoft/Protect/S-1-5-.../<UUID>.
func parseDPAPIPath(normPath string) (string, string, bool) {
	parts := strings.Split(normPath, "/")
	if len(parts) < 4 {
		return "", "", false
	}
	base := parts[len(parts)-1]
	if !isUUID(base) {
		return "", "", false
	}
	sid := parts[len(parts)-2]
	if !strings.HasPrefix(strings.ToLower(sid), "s-1-5-") {
		return "", "", false
	}
	if !strings.EqualFold(parts[len(parts)-3], "protect") || !strings.EqualFold(parts[len(parts)-4], "microsoft") {
		return "", "", false
	}
	return sid, base, true
}

// parseDPAPIHeader validates the documented Windows DPAPI MASTERKEY_FILE header:
//   - bytes 0..3:   dwVersion (1 or 2, little-endian)
//   - bytes 4..11:  reserved zero bytes
//   - bytes 12..83: 36-char UTF-16LE GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)
func parseDPAPIHeader(b []byte) (uint32, string, bool) {
	if len(b) < 84 {
		return 0, "", false
	}
	ver := binary.LittleEndian.Uint32(b[0:4])
	if ver != 1 && ver != 2 {
		return 0, "", false
	}
	for i := 4; i < 12; i++ {
		if b[i] != 0 {
			return 0, "", false
		}
	}
	var guidBuf [36]byte
	for i := 0; i < 36; i++ {
		lo := b[12+i*2]
		hi := b[12+i*2+1]
		if hi != 0 || lo < 0x20 || lo > 0x7e {
			return 0, "", false
		}
		guidBuf[i] = lo
	}
	guid := string(guidBuf[:])
	if !isUUID(guid) {
		return 0, "", false
	}
	return ver, guid, true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

func isFirefoxLoginsHeader(header []byte) bool {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(header, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) < 10 || trimmed[0] != '{' {
		return false
	}
	return bytes.Contains(trimmed, []byte(`"logins"`))
}

func isSensitiveFormField(fieldName string) bool {
	lower := strings.ToLower(strings.TrimSpace(fieldName))
	if lower == "" {
		return false
	}
	for _, tok := range []string{"password", "passwd", "passphrase", "pwd", "secret", "cvv", "cvc", "cc-csc", "cardnumber", "cc-number", "pin"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func readHeader(absPath string, n int) ([]byte, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	got, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:got], nil
}

func copyForReading(dbPath string) (string, func(), error) {
	dir, err := os.MkdirTemp("", "tracefall-browsercred-")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }

	base := filepath.Base(dbPath)
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		src := dbPath + suffix
		if _, statErr := os.Stat(src); statErr != nil {
			continue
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

func listTables(db *sql.DB) (map[string]bool, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil {
			out[strings.ToLower(name)] = true
		}
	}
	return out, rows.Err()
}

func tableColumns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err == nil {
			out[strings.ToLower(name)] = true
		}
	}
	return out, rows.Err()
}

// fromWebKitTimestamp converts Chromium WebKit microseconds (since 1601-01-01 UTC)
// to UTC time. Also tolerates legacy Chromium Unix-second date_created values.
func fromWebKitTimestamp(v int64) time.Time {
	if v <= 0 {
		return time.Time{}
	}
	// Legacy Chromium versions stored date_created in Unix seconds (~1e9..2e9).
	if v >= 800_000_000 && v < 10_000_000_000 {
		return plausible(time.Unix(v, 0).UTC())
	}
	const epochDeltaSeconds = 11644473600
	sec := v/1_000_000 - epochDeltaSeconds
	return plausible(time.Unix(sec, (v%1_000_000)*1000).UTC())
}

func fromUnixMillis(ms int64) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	return plausible(time.UnixMilli(ms).UTC())
}

func fromUnixMicroseconds(us int64) time.Time {
	if us <= 0 {
		return time.Time{}
	}
	return plausible(time.Unix(us/1_000_000, (us%1_000_000)*1000).UTC())
}

func plausible(t time.Time) time.Time {
	if t.Year() < 1995 || t.Year() > 2200 {
		return time.Time{}
	}
	return t
}

func chromiumProcessForPath(evPath string) string {
	lower := strings.ToLower(strings.ReplaceAll(evPath, `\`, "/"))
	switch {
	case strings.Contains(lower, "/edge/"):
		return "msedge.exe"
	case strings.Contains(lower, "/bravesoftware/") || strings.Contains(lower, "/brave-browser/"):
		return "brave.exe"
	case strings.Contains(lower, "/opera"):
		return "opera.exe"
	default:
		return "chrome.exe"
	}
}

func profileFromPath(p string) string {
	parts := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
	for i := len(parts) - 2; i >= 0; i-- {
		seg := parts[i]
		lower := strings.ToLower(seg)
		if lower == "default" || strings.HasPrefix(lower, "profile ") ||
			strings.HasSuffix(lower, ".default-release") || strings.HasSuffix(lower, ".default") {
			return seg
		}
	}
	return ""
}

func hostFromURL(u string) string {
	rest := strings.TrimSpace(u)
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

func boundUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
