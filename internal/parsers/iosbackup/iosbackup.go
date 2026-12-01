// Package iosbackup parses iOS Logical Backup (MobileSync / iTunes / Finder)
// artifacts:
//
//  1. Manifest.db (SQLite, iOS 10+): catalogs backed-up domains, relative paths,
//     file IDs, flags, forensic artifact categories, and MBFile NSKeyedArchiver
//     timestamps/sizes without exposing raw file blobs or private content.
//  2. Manifest.plist, Info.plist, and Status.plist (binary bplist00 or XML):
//     extracts safe backup/device metadata (encryption flag, device name,
//     product type/version, build version, backup/snapshot state, backup date)
//     while strictly redacting/omitting BackupKeyBag, ManifestKey, SyncSettings,
//     Applications blobs, raw serial numbers, IMEI, ICCID, and passcodes.
//
// # Zero-collision detection
//
// Info.plist is matched ONLY under explicit iOS backup directory patterns
// (MobileSync/Backup/, ios_backup, iosbackup, iphone_backup, ipad_backup) and
// never inside macOS/iOS .app/Contents/ bundles. ConfirmContent verifies SQLite
// or property list signatures and rejects obvious non-backup XML plists;
// ParseWithContext performs full schema and backup-key validation.
//
// # Safety
//
// Manifest.db and any sibling -wal / -shm / -journal files (up to 512 MiB each)
// are copied to a private scratch directory before SQLite opens the working
// copy. The original evidence files are never modified.
package iosbackup

import (
	"bytes"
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
	parserName          = "iosbackup@1"
	providerName        = "iOS Backup"
	artifactIOSBackup   = "ios_logical_backup"
	eventIOSBackupEntry = "ios_backup_entry"

	sqliteMagic  = "SQLite format 3\x00"
	bplistMagic  = "bplist00"
	maxDBBytes   = 512 << 20 // 512 MiB ceiling per database or sidecar file
	maxBlobBytes = 4 << 20   // 4 MiB ceiling for embedded Manifest.db file bplist blob

	claimNoteManifestDB  = "iOS Manifest.db entry records logical backup file catalog metadata; timestamps derive from archived MBFile metadata when present and do not prove execution."
	claimNoteBackupPlist = "iOS backup plist metadata snapshot (Manifest.plist/Info.plist/Status.plist); cryptographic keybags, manifest keys, and raw hardware identifiers are omitted."
)

// maxRows caps emitted Manifest.db events per database (var so tests can override).
var maxRows = 50000

var (
	// ErrNotIOSManifestDB indicates the file is not a valid iOS Manifest.db SQLite database.
	ErrNotIOSManifestDB = errors.New("iosbackup: file is not an iOS backup Manifest.db")
	// ErrNotIOSBackupPlist indicates a plist lacks recognized iOS backup metadata keys.
	ErrNotIOSBackupPlist = errors.New("iosbackup: plist is not a recognized iOS backup metadata plist")
	// ErrTooLarge indicates a database, sidecar, or plist exceeds the supported size ceiling.
	ErrTooLarge = errors.New("iosbackup: file exceeds maximum supported size")
)

// iosBackupPlistKeys are the canonical top-level keys that identify an iOS
// logical backup Manifest.plist, Info.plist, or Status.plist.
var iosBackupPlistKeys = []string{
	"IsEncrypted",
	"BackupKeyBag",
	"Lockdown",
	"ManifestKey",
	"Unique Identifier",
	"Target Identifier",
	"Product Type",
	"BackupState",
	"SnapshotState",
}

// nonBackupXMLMarkers are XML plist keys characteristic of macOS app bundles or
// launchd plists rather than iOS logical backup metadata plists.
var nonBackupXMLMarkers = []string{
	"<key>cfbundleidentifier</key>",
	"<key>cfbundleexecutable</key>",
	"<key>cfbundlepackagetype</key>",
	"<key>cfbundlename</key>",
	"<key>programarguments</key>",
	"<key>runatload</key>",
	"<key>keepalive</key>",
}

// backupXMLMarkers are lowercased XML key markers indicating a genuine iOS backup plist.
var backupXMLMarkers = []string{
	"<key>isencrypted</key>",
	"<key>backupkeybag</key>",
	"<key>lockdown</key>",
	"<key>manifestkey</key>",
	"<key>unique identifier</key>",
	"<key>target identifier</key>",
	"<key>product type</key>",
	"<key>backupstate</key>",
	"<key>snapshotstate</key>",
	"<key>isfullbackup</key>",
	"<key>systemdomainsversion</key>",
}

// Parser implements parsers.ArtifactParser, parsers.ContentConfirmer, and
// parsers.ContextualParser for iOS Logical Backup artifacts.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContextualParser = Parser{}
)

// New returns a new iosbackup@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactIOSBackup }

// Detect matches iOS Logical Backup metadata files while strictly preventing
// collisions with macOS .app/Contents/Info.plist bundles and SQLite sidecars.
func (Parser) Detect(relPath string) bool {
	norm := normalizeLowerPath(relPath)
	if norm == "" {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == "/" {
		return false
	}
	// Reject AppleDouble resource forks and SQLite sidecars.
	if strings.HasPrefix(base, "._") ||
		strings.HasSuffix(base, "-wal") ||
		strings.HasSuffix(base, "-shm") ||
		strings.HasSuffix(base, "-journal") {
		return false
	}

	switch base {
	case "manifest.db", "manifest.plist", "status.plist":
		return true
	case "info.plist":
		if strings.Contains(norm, ".app/contents/") {
			return false
		}
		return strings.Contains(norm, "mobilesync/backup/") ||
			strings.Contains(norm, "ios_backup") ||
			strings.Contains(norm, "iosbackup") ||
			strings.Contains(norm, "iphone_backup") ||
			strings.Contains(norm, "ipad_backup")
	default:
		return false
	}
}

// ConfirmContent verifies SQLite 3 or Apple plist headers and rejects obvious
// non-backup XML plists (such as macOS app Info.plist or launchd plists) when
// visible in the sniff window. Full schema validation happens in ParseWithContext.
func (Parser) ConfirmContent(header []byte) bool {
	if isSQLiteHeader(header) {
		return true
	}
	if !appleplist.Sniff(header) {
		return false
	}
	if bytes.HasPrefix(header, []byte(bplistMagic)) {
		return true
	}
	// XML plist: reject obvious non-backup plists when keys are visible.
	lower := strings.ToLower(string(header))
	hasBackupMarker := false
	for _, m := range backupXMLMarkers {
		if strings.Contains(lower, m) {
			hasBackupMarker = true
			break
		}
	}
	if hasBackupMarker {
		return true
	}
	for _, m := range nonBackupXMLMarkers {
		if strings.Contains(lower, m) {
			return false
		}
	}
	return true
}

// Parse reads an iOS backup artifact without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext dispatches between Manifest.db (SQLite) and iOS backup
// metadata plists (Manifest.plist, Info.plist, Status.plist).
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if info.IsDir() {
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrNotIOSBackupPlist)
	}

	hdr, err := readHeaderBytes(absPath, parsers.SniffLength)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	if isSQLiteHeader(hdr) {
		return p.parseManifestDB(absPath, info.Size(), ctx)
	}
	if appleplist.Sniff(hdr) {
		return p.parseBackupPlist(absPath, info.Size(), ctx)
	}

	base := strings.ToLower(filepath.Base(absPath))
	if strings.HasSuffix(base, ".db") {
		return parsers.ParseResult{}, fmt.Errorf("%w: unrecognized header", ErrNotIOSManifestDB)
	}
	return parsers.ParseResult{}, fmt.Errorf("%w: unrecognized header", ErrNotIOSBackupPlist)
}

// ---------- Part A: Manifest.db (SQLite) ----------

func (p Parser) parseManifestDB(absPath string, size int64, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	if size > maxDBBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, size)
	}

	work, hasWAL, hasSHM, cleanup, err := copyForReading(absPath)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("iosbackup: staging working copy: %w", err)
	}
	defer cleanup()

	db, err := openWorkingCopy(work, hasWAL, hasSHM)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("iosbackup: opening working copy: %w", err)
	}
	defer db.Close()

	tables, err := listTables(db)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("iosbackup: reading schema: %w", err)
	}
	filesTable, ok := tables["files"]
	if !ok {
		return parsers.ParseResult{}, fmt.Errorf("%w (tables present: %s)", ErrNotIOSManifestDB, joinTableNames(tables))
	}

	cols, err := tableColumns(db, filesTable)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("iosbackup: inspecting %s columns: %w", filesTable, err)
	}
	if cols["fileid"] == "" || cols["domain"] == "" || cols["relativepath"] == "" || cols["flags"] == "" {
		return parsers.ParseResult{}, fmt.Errorf("%w: Files table lacks required fileID, domain, relativePath, or flags columns", ErrNotIOSManifestDB)
	}

	quoteIdent := func(ident string) string {
		return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
	}

	fileColExpr := "NULL"
	if cols["file"] != "" {
		fileColExpr = quoteIdent(cols["file"])
	}

	limit := maxRows
	if limit <= 0 {
		limit = 50000
	}

	query := fmt.Sprintf(
		`SELECT IFNULL(CAST(%s AS TEXT), ''), IFNULL(CAST(%s AS TEXT), ''), IFNULL(CAST(%s AS TEXT), ''), %s, %s FROM %s ORDER BY %s ASC, %s ASC LIMIT %d`,
		quoteIdent(cols["fileid"]),
		quoteIdent(cols["domain"]),
		quoteIdent(cols["relativepath"]),
		quoteIdent(cols["flags"]),
		fileColExpr,
		quoteIdent(filesTable),
		quoteIdent(cols["domain"]),
		quoteIdent(cols["relativepath"]),
		limit+1,
	)

	rows, err := db.Query(query)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("iosbackup: querying Files table: %w", err)
	}
	defer rows.Close()

	normSourcePath := normalizeEvidencePath(ctx.EvidencePath, absPath)
	user := macOSUserFromPath(ctx.EvidencePath)

	cov := &model.ParseCoverage{}
	out := parsers.ParseResult{Coverage: cov}

	rowIdx := 0
	for rows.Next() {
		if rowIdx >= limit {
			cov.LimitReached = true
			cov.Notes = append(cov.Notes, fmt.Sprintf("iOS Manifest.db row cap reached (%d rows); additional rows were omitted", limit))
			break
		}

		var (
			fileID       string
			domain       string
			relativePath string
			flags        sql.NullInt64
			rawFileBlob  any
		)
		if err := rows.Scan(&fileID, &domain, &relativePath, &flags, &rawFileBlob); err != nil {
			cov.RecordsFailed++
			continue
		}

		rowIdx++
		cov.RecordsRead++

		fileID = strings.TrimSpace(fileID)
		domain = strings.TrimSpace(domain)
		relativePath = strings.TrimSpace(relativePath)

		meta := extractMBFileMeta(rawFileBlob)

		var ts time.Time
		tsSource := ""
		switch {
		case !meta.lastModified.IsZero():
			ts = meta.lastModified
			tsSource = "last_modified"
		case !meta.birth.IsZero():
			ts = meta.birth
			tsSource = "birth"
		default:
			cov.Undated++
		}

		category := classifyManifestArtifact(domain, relativePath)

		flagsStr := ""
		if flags.Valid {
			flagsStr = strconv.FormatInt(flags.Int64, 10)
		}

		fileSizeStr := ""
		if meta.hasSize {
			fileSizeStr = strconv.FormatInt(meta.size, 10)
		}

		extra := map[string]string{
			"record_kind":       "manifest_file",
			"file_id":           fileID,
			"domain":            domain,
			"relative_path":     relativePath,
			"flags":             flagsStr,
			"file_size":         fileSizeStr,
			"artifact_category": category,
			"claim_note":        claimNoteManifestDB,
		}
		if tsSource != "" {
			extra["timestamp_source"] = tsSource
		}

		evFilePath := relativePath
		if evFilePath == "" {
			evFilePath = normSourcePath
		}

		ref := fmt.Sprintf("files:%d", rowIdx)
		if fileID != "" {
			ref = fmt.Sprintf("files:%d:%s", rowIdx, fileID)
		}

		ev := model.Event{
			Timestamp:       ts,
			User:            user,
			EventType:       eventIOSBackupEntry,
			Provider:        providerName,
			FilePath:        evFilePath,
			ArtifactType:    artifactIOSBackup,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}

		// Sanitized RawEvidence: allowlisted metadata only; NEVER emit raw file blob bytes.
		rawObj := map[string]any{
			"source_file":       normSourcePath,
			"record_kind":       "manifest_file",
			"file_id":           fileID,
			"domain":            domain,
			"relative_path":     relativePath,
			"artifact_category": category,
		}
		if flags.Valid {
			rawObj["flags"] = flags.Int64
		}
		if meta.hasSize {
			rawObj["file_size"] = meta.size
		}
		if !meta.lastModified.IsZero() {
			rawObj["last_modified_utc"] = meta.lastModified.Format(time.RFC3339)
		}
		if !meta.birth.IsZero() {
			rawObj["birth_utc"] = meta.birth.Format(time.RFC3339)
		}
		if tsSource != "" {
			rawObj["timestamp_source"] = tsSource
		}
		rawBytes, _ := json.Marshal(rawObj)

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             string(rawBytes),
		})
		cov.Mapped++
	}
	if err := rows.Err(); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("iosbackup: iterating Files rows: %w", err)
	}

	return out, nil
}

type mbFileMeta struct {
	lastModified time.Time
	birth        time.Time
	size         int64
	hasSize      bool
}

// extractMBFileMeta safely parses an embedded bplist00 (NSKeyedArchiver MBFile)
// from Manifest.db's file column, extracting ONLY LastModified, Birth, and Size.
// Any malformed/non-bplist data is silently ignored without failing the row.
func extractMBFileMeta(raw any) mbFileMeta {
	var blob []byte
	switch x := raw.(type) {
	case []byte:
		blob = x
	case string:
		blob = []byte(x)
	default:
		return mbFileMeta{}
	}
	if len(blob) < len(bplistMagic) || len(blob) > maxBlobBytes || !bytes.HasPrefix(blob, []byte(bplistMagic)) {
		return mbFileMeta{}
	}

	dict, _, err := appleplist.ParseDict(blob)
	if err != nil {
		return mbFileMeta{}
	}

	var out mbFileMeta
	extractFromDict := func(d map[string]any) {
		if d == nil {
			return
		}
		if out.lastModified.IsZero() {
			if v, ok := d["LastModified"]; ok {
				out.lastModified = parseMBFileTimestamp(v)
			}
		}
		if out.birth.IsZero() {
			if v, ok := d["Birth"]; ok {
				out.birth = parseMBFileTimestamp(v)
			}
		}
		if !out.hasSize {
			if v, ok := d["Size"]; ok && v != nil {
				sz := appleplist.IntVal(d, "Size")
				if sz >= 0 {
					out.size = sz
					out.hasSize = true
				}
			}
		}
	}

	// Prefer the $top["root"] object in NSKeyedArchiver $objects if present.
	if objs := appleplist.SliceVal(dict, "$objects"); len(objs) > 0 {
		if top := appleplist.DictVal(dict, "$top"); top != nil {
			if rootVal, ok := top["root"]; ok {
				if uid, ok := rootVal.(appleplist.UID); ok && int(uid) >= 0 && int(uid) < len(objs) {
					if d, ok := objs[uid].(map[string]any); ok {
						extractFromDict(d)
					}
				}
			}
		}
		for _, obj := range objs {
			if !out.lastModified.IsZero() && !out.birth.IsZero() && out.hasSize {
				break
			}
			if d, ok := obj.(map[string]any); ok {
				extractFromDict(d)
			}
		}
	}

	// Direct top-level fallback for simplified plists.
	extractFromDict(dict)
	return out
}

func parseMBFileTimestamp(v any) time.Time {
	switch x := v.(type) {
	case time.Time:
		if x.IsZero() {
			return time.Time{}
		}
		t := x.UTC()
		if t.Year() < 1970 || t.Year() > 2200 {
			return time.Time{}
		}
		return t
	case int64:
		return unixSecToTime(float64(x))
	case int:
		return unixSecToTime(float64(x))
	case uint64:
		if x > math.MaxInt64 {
			return time.Time{}
		}
		return unixSecToTime(float64(x))
	case float64:
		return unixSecToTime(x)
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return time.Time{}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return unixSecToTime(f)
		}
		return time.Time{}
	default:
		return time.Time{}
	}
}

func unixSecToTime(sec float64) time.Time {
	if sec <= 0 || math.IsNaN(sec) || math.IsInf(sec, 0) {
		return time.Time{}
	}
	t := appleplist.UnixTimeFloat(sec)
	if t.IsZero() || t.Year() < 1970 || t.Year() > 2200 {
		return time.Time{}
	}
	return t
}

// classifyManifestArtifact maps an iOS Manifest.db domain/relativePath pair into
// a high-signal forensic artifact category.
func classifyManifestArtifact(domain, relativePath string) string {
	d := strings.ToLower(domain)
	p := strings.ToLower(strings.ReplaceAll(relativePath, `\`, "/"))
	combined := d + "/" + p

	// Jailbreak / persistence / implant indicators take highest priority.
	for _, kw := range []string{
		"cydia",
		"sileo",
		"mobilesubstrate",
		"launchdaemons",
		"frida",
		"checkra1n",
		"unc0ver",
		"palera1n",
	} {
		if strings.Contains(combined, kw) {
			return "jailbreak_or_implant"
		}
	}

	switch {
	case strings.Contains(p, "tcc.db") || strings.Contains(combined, "com.apple.tcc") || strings.Contains(p, "library/tcc/"):
		return "tcc"
	case strings.Contains(p, "knowledgec.db") || strings.Contains(p, "coreduet/knowledge"):
		return "knowledgec"
	case strings.Contains(combined, "safari"):
		return "safari"
	case strings.Contains(p, "sms.db") || strings.Contains(p, "library/sms/"):
		return "sms"
	case strings.Contains(p, "callhistory") || strings.Contains(p, "call_history"):
		return "call_history"
	case strings.Contains(p, "library/biome/") || strings.Contains(p, "/biome/") || strings.HasPrefix(p, "biome/"):
		return "biome"
	case strings.Contains(p, "configurationprofiles") ||
		strings.Contains(p, ".mobileconfig") ||
		strings.Contains(p, "provisioningprofiles") ||
		strings.Contains(p, ".mobileprovision") ||
		strings.Contains(p, "managedconfiguration"):
		return "profile"
	case strings.Contains(combined, "keychain"):
		return "keychain"
	default:
		return "other"
	}
}

// ---------- Part B: Manifest.plist, Info.plist, Status.plist ----------

func (p Parser) parseBackupPlist(absPath string, size int64, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	if size > appleplist.MaxPlistBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, size)
	}

	data, err := readBoundedFile(absPath, appleplist.MaxPlistBytes)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	dict, format, err := appleplist.ParseDict(data)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: %v", ErrNotIOSBackupPlist, err)
	}

	if !hasIOSBackupKey(dict) {
		return parsers.ParseResult{}, fmt.Errorf("%w: missing expected iOS backup keys", ErrNotIOSBackupPlist)
	}

	normPath := normalizeEvidencePath(ctx.EvidencePath, absPath)
	plistName := path.Base(normPath)
	user := macOSUserFromPath(ctx.EvidencePath)

	// Lockdown sub-dictionary in Manifest.plist carries safe device descriptors
	// under non-spaced keys (DeviceName, ProductType, ProductVersion, BuildVersion,
	// SerialNumber). Never copy raw secrets or arbitrary Lockdown sub-values.
	lockdown := appleplist.DictVal(dict, "Lockdown")

	_, hasIsEncrypted := dict["IsEncrypted"]
	isEncrypted := appleplist.BoolVal(dict, "IsEncrypted")

	deviceName := strings.TrimSpace(firstNonEmpty(
		appleplist.StringVal(dict, "Device Name"),
		appleplist.StringVal(dict, "Display Name"),
		appleplist.StringVal(lockdown, "DeviceName"),
	))
	productType := strings.TrimSpace(firstNonEmpty(
		appleplist.StringVal(dict, "Product Type"),
		appleplist.StringVal(lockdown, "ProductType"),
	))
	productVersion := strings.TrimSpace(firstNonEmpty(
		appleplist.StringVal(dict, "Product Version"),
		appleplist.StringVal(lockdown, "ProductVersion"),
	))
	buildVersion := strings.TrimSpace(firstNonEmpty(
		appleplist.StringVal(dict, "Build Version"),
		appleplist.StringVal(lockdown, "BuildVersion"),
	))

	// Report only presence of a serial number — NEVER emit raw Serial Number, IMEI, or ICCID.
	serialPresent := strings.TrimSpace(appleplist.StringVal(dict, "Serial Number")) != "" ||
		strings.TrimSpace(appleplist.StringVal(lockdown, "SerialNumber")) != ""

	backupState := strings.TrimSpace(appleplist.StringVal(dict, "BackupState"))
	snapshotState := strings.TrimSpace(appleplist.StringVal(dict, "SnapshotState"))

	_, hasIsFullBackup := dict["IsFullBackup"]
	isFullBackup := appleplist.BoolVal(dict, "IsFullBackup")

	ts := extractPlistBackupTimestamp(dict)

	cov := &model.ParseCoverage{
		RecordsRead: 1,
		Mapped:      1,
	}
	if ts.IsZero() {
		cov.Undated = 1
	}

	extra := map[string]string{
		"record_kind":           "backup_metadata",
		"plist_name":            plistName,
		"serial_number_present": strconv.FormatBool(serialPresent),
		"plist_format":          string(format),
		"claim_note":            claimNoteBackupPlist,
	}
	if hasIsEncrypted {
		extra["is_encrypted"] = strconv.FormatBool(isEncrypted)
	}
	if deviceName != "" {
		extra["device_name"] = deviceName
	}
	if productType != "" {
		extra["product_type"] = productType
	}
	if productVersion != "" {
		extra["product_version"] = productVersion
	}
	if buildVersion != "" {
		extra["build_version"] = buildVersion
	}
	if backupState != "" {
		extra["backup_state"] = backupState
	}
	if snapshotState != "" {
		extra["snapshot_state"] = snapshotState
	}
	if hasIsFullBackup {
		extra["is_full_backup"] = strconv.FormatBool(isFullBackup)
	}

	ref := "plist:root"
	ev := model.Event{
		Timestamp:       ts,
		Host:            deviceName,
		User:            user,
		EventType:       eventIOSBackupEntry,
		Provider:        providerName,
		FilePath:        normPath,
		ArtifactType:    artifactIOSBackup,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: ref,
		Extra:           extra,
	}

	// Strict allowlist RawEvidence: NEVER emit BackupKeyBag, ManifestKey,
	// SyncSettings, Applications blobs, passcodes, or raw IMEI/ICCID/SerialNumber.
	rawObj := map[string]any{
		"source_file":           normPath,
		"record_kind":           "backup_metadata",
		"plist_name":            plistName,
		"plist_format":          string(format),
		"serial_number_present": serialPresent,
	}
	if hasIsEncrypted {
		rawObj["is_encrypted"] = isEncrypted
	}
	if deviceName != "" {
		rawObj["device_name"] = deviceName
	}
	if productType != "" {
		rawObj["product_type"] = productType
	}
	if productVersion != "" {
		rawObj["product_version"] = productVersion
	}
	if buildVersion != "" {
		rawObj["build_version"] = buildVersion
	}
	if backupState != "" {
		rawObj["backup_state"] = backupState
	}
	if snapshotState != "" {
		rawObj["snapshot_state"] = snapshotState
	}
	if hasIsFullBackup {
		rawObj["is_full_backup"] = isFullBackup
	}
	if !ts.IsZero() {
		rawObj["timestamp_utc"] = ts.Format(time.RFC3339)
	}
	rawBytes, _ := json.Marshal(rawObj)

	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw:      []model.RawEvidence{{SourceReference: ref, Raw: string(rawBytes)}},
	}, nil
}

func hasIOSBackupKey(dict map[string]any) bool {
	for _, k := range iosBackupPlistKeys {
		if _, ok := dict[k]; ok {
			return true
		}
	}
	return false
}

func extractPlistBackupTimestamp(dict map[string]any) time.Time {
	for _, key := range []string{"Date", "Last Backup Date"} {
		t := appleplist.TimeVal(dict, key)
		if !t.IsZero() && t.Year() >= 1970 && t.Year() <= 2200 {
			return t.UTC()
		}
	}
	return time.Time{}
}

// ---------- Helpers ----------

func isSQLiteHeader(header []byte) bool {
	return len(header) >= len(sqliteMagic) && string(header[:len(sqliteMagic)]) == sqliteMagic
}

func readHeaderBytes(absPath string, n int) ([]byte, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	readN, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:readN], nil
}

func readBoundedFile(absPath string, limit int64) ([]byte, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: exceeded %d bytes", ErrTooLarge, limit)
	}
	return data, nil
}

func normalizeLowerPath(p string) string {
	return strings.ToLower(strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"), "/"))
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

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func openWorkingCopy(workPath string, hasWAL, hasSHM bool) (*sql.DB, error) {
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
	dir, err := os.MkdirTemp("", "tracefall-iosbackup-")
	if err != nil {
		return "", false, false, func() {}, err
	}
	cleanup = func() { os.RemoveAll(dir) }

	base := "Manifest.db"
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
