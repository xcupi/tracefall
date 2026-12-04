// Package chromiumsw parses Chromium Service Worker databases, Service Worker
// ScriptCache entries, and Extension Settings LevelDB stores in pure Go:
//   - Service Worker/Database/<digits>.{log,ldb}
//   - {Local,Managed,Sync} Extension Settings/<32-char-a-p-id>/<digits>.{log,ldb}
//   - Service Worker/ScriptCache/<hex>_0
//
// Parsing is strictly single-file, read-only, and bounded; sibling files are
// never opened and raw secret/cookie values from Extension Settings are never
// dumped into emitted events.
package chromiumsw

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName = "chromiumsw@1"

	maxStorageKeys       = 64
	maxStorageKeyLen     = 128
	maxRawBytes          = 16 << 10
	maxFieldLen          = 1024
	minHighEntropyLen    = 48
	minShannonEntropy    = 5.2
	minBase64Entropy     = 4.5
	minBase64Distinct    = 16
	minHexDistinct       = 10
)

var (
	// ErrTooLarge indicates the file exceeds the bounded read ceiling.
	ErrTooLarge = errors.New("chromiumsw: file exceeds maximum allowed size")

	sensitiveKeySubstrings = []string{
		"cookie",
		"session",
		"token",
		"auth",
		"secret",
		"cred",
		"password",
		"vault",
		"seed",
		"key",
		"cipher",
		"encrypt",
	}
)

type artifactKind int

const (
	kindUnknown artifactKind = iota
	kindServiceWorkerDB
	kindExtensionSettings
	kindScriptCache
)

type pathClassification struct {
	kind        artifactKind
	sourceKind  string
	extensionID string
	isLog       bool
	isLDB       bool
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer for Chromium Service Worker & Extension Settings
// artifacts.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ArtifactParser   = (*Parser)(nil)
)

// New returns a new chromiumsw@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactBrowserExtension }

// Detect matches Chromium Service Worker Database LevelDB files, Extension
// Settings LevelDB files, and Service Worker ScriptCache *_0 entries.
func (Parser) Detect(relPath string) bool {
	return classifyPath(relPath).kind != kindUnknown
}

// ConfirmContent validates the leading sniff window for Simple Cache *_0 files,
// LevelDB WAL (.log) files, and LevelDB SSTable (.ldb) files while rejecting
// empty files and obvious non-LevelDB/non-SimpleCache formats.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) < levelDBHeaderSize {
		return false
	}

	// 1. Chromium Simple Cache header magic at offset 0.
	if len(header) >= 8 && binary.LittleEndian.Uint64(header[:8]) == simpleCacheInitialMagic {
		return true
	}

	// 2. Reject obvious non-LevelDB / non-SimpleCache formats before heuristic checks.
	if hasObviousNonLevelDBHeader(header) {
		return false
	}

	// 3. LevelDB WAL (.log): 7-byte header [crc32(4), len(2), type(1)].
	recType := header[6]
	recLen := binary.LittleEndian.Uint16(header[4:6])
	if recType >= walRecordFull && recType <= walRecordLast && recLen > 0 && recLen <= levelDBBlockSize-levelDBHeaderSize {
		return true
	}

	// 4. LevelDB SSTable (.ldb): block 0 always begins with shared=0 (0x00)
	// uncompressed, or a Snappy block whose first decoded byte is 0x00.
	if len(header) >= 8 && looksLikeLevelDBTableHeader(header) {
		return true
	}

	return false
}

func hasObviousNonLevelDBHeader(header []byte) bool {
	// Binary signatures: PE, ELF, PDF, ZIP, SQLite, Windows Registry hive, images.
	if len(header) >= 2 && header[0] == 'M' && header[1] == 'Z' {
		return true
	}
	prefixes := [][]byte{
		{0x7f, 'E', 'L', 'F'},
		[]byte("%PDF-"),
		{'P', 'K', 0x03, 0x04},
		{'P', 'K', 0x05, 0x06},
		[]byte("SQLite format 3\x00"),
		[]byte("regf"),
		{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'},
		{0xff, 0xd8, 0xff},
		[]byte("GIF87a"),
		[]byte("GIF89a"),
	}
	for _, p := range prefixes {
		if bytes.HasPrefix(header, p) {
			return true
		}
	}

	// Text markup / JSON signatures (HTML, XML, JSON objects/arrays).
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(header, []byte{0xef, 0xbb, 0xbf}))
	if len(trimmed) > 0 {
		low := bytes.ToLower(trimmed[:min(len(trimmed), 16)])
		if bytes.HasPrefix(low, []byte("<!doctype")) ||
			bytes.HasPrefix(low, []byte("<html")) ||
			bytes.HasPrefix(low, []byte("<?xml")) ||
			bytes.HasPrefix(low, []byte("<head")) ||
			bytes.HasPrefix(low, []byte("<body")) {
			return true
		}
		if trimmed[0] == '{' || trimmed[0] == '[' {
			if bytes.IndexByte(trimmed, 0x00) < 0 {
				return true
			}
		}
	}
	return false
}

func looksLikeLevelDBTableHeader(header []byte) bool {
	// Uncompressed LevelDB block: first entry has shared=0 (0x00), or empty
	// block has numRestarts=0 (0x00 0x00 0x00 0x00).
	if header[0] == 0x00 {
		return true
	}
	// Snappy-compressed LevelDB block: starts with varint uncompressed length
	// (1..maxDecompressedBlockBytes), followed by a literal tag ((tag&3)==0),
	// whose very first decoded byte is 0x00.
	uncompLen, n := binary.Uvarint(header)
	if n <= 0 || uncompLen == 0 || uncompLen > maxDecompressedBlockBytes || n >= len(header) {
		return false
	}
	tag := header[n]
	if tag&0x03 != 0 {
		return false
	}
	litLenCode := int(tag >> 2)
	extra := 0
	if litLenCode >= 60 {
		extra = litLenCode - 59 // 1..4 bytes
	}
	firstBytePos := n + 1 + extra
	if firstBytePos >= len(header) {
		return false
	}
	return header[firstBytePos] == 0x00
}

// Parse parses absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads a single Chromium Service Worker or Extension Settings
// file in bounded read-only mode and returns normalized EventBrowserExtension
// events.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	logicalPath := ctx.EvidencePath
	if logicalPath == "" {
		logicalPath = filepath.ToSlash(absPath)
	}
	cls := classifyPath(logicalPath)
	if cls.kind == kindUnknown {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{}}, nil
	}

	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.IsDir() {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{}}, nil
	}
	if st.Size() > maxLevelDBFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes exceeds %d byte cap", ErrTooLarge, st.Size(), maxLevelDBFileBytes)
	}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{}}, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxLevelDBFileBytes+1))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if int64(len(raw)) > maxLevelDBFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: exceeds %d byte cap", ErrTooLarge, maxLevelDBFileBytes)
	}

	user := normalize.UserFromEvidencePath(ctx.EvidencePath)
	browser, procName := inferBrowserFromPath(logicalPath)
	profile := profileFromPath(logicalPath)

	switch cls.kind {
	case kindServiceWorkerDB:
		return parseServiceWorkerDB(raw, cls, logicalPath, user, browser, procName, profile), nil
	case kindExtensionSettings:
		return parseExtensionSettings(raw, cls, logicalPath, user, browser, procName, profile), nil
	case kindScriptCache:
		return parseScriptCache(raw, logicalPath, user, browser, procName, profile), nil
	default:
		return parsers.ParseResult{Coverage: &model.ParseCoverage{}}, nil
	}
}

// ---------------- A. Service Worker/Database ----------------

func parseServiceWorkerDB(raw []byte, cls pathClassification, logicalPath, user, browser, procName, profile string) parsers.ParseResult {
	cov := &model.ParseCoverage{}
	var records []kvRecord
	var rawBufs [][]byte
	var valid bool

	if cls.isLog {
		records, rawBufs, valid = parseLevelDBLog(raw)
	} else if cls.isLDB {
		records, rawBufs, valid = parseLevelDBTable(raw)
	}
	if !valid && len(records) == 0 {
		cov.RecordsRead++
		cov.Unmapped++
		return parsers.ParseResult{Coverage: cov}
	}

	entries := extractServiceWorkerEntries(records, rawBufs)
	if len(entries) == 0 {
		return parsers.ParseResult{Coverage: cov}
	}

	var res parsers.ParseResult
	res.Coverage = cov
	base := path.Base(strings.ReplaceAll(logicalPath, `\`, "/"))

	for _, entry := range entries {
		cov.RecordsRead++
		extra := map[string]string{
			"source_kind":  "service_worker_db",
			"extension_id": entry.ExtensionID,
			"scope_url":    clip(entry.ScopeURL, maxFieldLen),
		}
		setExtra(extra, "script_url", clip(entry.ScriptURL, maxFieldLen))
		if len(entry.ResourceIDs) > 0 {
			extra["resource_id"] = clip(strings.Join(entry.ResourceIDs, ","), maxFieldLen)
		}
		setExtra(extra, "browser", browser)
		setExtra(extra, "browser_profile", profile)
		setExtra(extra, "user_profile_path", user)

		ref := fmt.Sprintf("sw_db:%s:%s:%s", base, entry.ExtensionID, entry.ScriptURL)
		ev := model.Event{
			User:            user,
			EventType:       model.EventBrowserExtension,
			ProcessName:     procName,
			FilePath:        logicalPath,
			ArtifactType:    model.ArtifactBrowserExtension,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      1.0,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"source_kind":  "service_worker_db",
			"file":         logicalPath,
			"extension_id": entry.ExtensionID,
			"script_url":   entry.ScriptURL,
			"scope_url":    entry.ScopeURL,
			"resource_ids": entry.ResourceIDs,
		})
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             clip(string(rawJSON), maxRawBytes),
		})
		cov.Mapped++
		cov.Undated++
	}

	return res
}

// ---------------- B. {Local,Managed,Sync} Extension Settings ----------------

func parseExtensionSettings(raw []byte, cls pathClassification, logicalPath, user, browser, procName, profile string) parsers.ParseResult {
	cov := &model.ParseCoverage{}
	var records []kvRecord
	var valid bool

	if cls.isLog {
		records, _, valid = parseLevelDBLog(raw)
	} else if cls.isLDB {
		records, _, valid = parseLevelDBTable(raw)
	}

	if len(records) == 0 && !valid {
		cov.RecordsRead++
		cov.Unmapped++
		return parsers.ParseResult{Coverage: cov}
	}

	keySet := map[string]bool{}
	hasSensitive := false
	hasHighEntropy := false

	for _, rec := range records {
		if k, ok := sanitizeStorageKey(rec.Key); ok {
			keySet[k] = true
			if isSensitiveStorageKey(k) {
				hasSensitive = true
			}
		}
		if !rec.Deleted && !hasHighEntropy && isHighEntropyOrEncodedValue(rec.Value) {
			hasHighEntropy = true
		}
	}

	keys := sortedKeysCapped(keySet, maxStorageKeys)

	extra := map[string]string{
		"source_kind":             cls.sourceKind,
		"extension_id":            cls.extensionID,
		"record_count":            strconv.Itoa(len(records)),
		"has_sensitive_keys":      strconv.FormatBool(hasSensitive),
		"has_high_entropy_values": strconv.FormatBool(hasHighEntropy),
	}
	if len(keys) > 0 {
		extra["storage_keys"] = clip(strings.Join(keys, ","), maxFieldLen)
	}
	setExtra(extra, "browser", browser)
	setExtra(extra, "browser_profile", profile)
	setExtra(extra, "user_profile_path", user)

	base := path.Base(strings.ReplaceAll(logicalPath, `\`, "/"))
	ref := fmt.Sprintf("ext_settings:%s:%s:%s", cls.sourceKind, cls.extensionID, base)

	ev := model.Event{
		User:            user,
		EventType:       model.EventBrowserExtension,
		ProcessName:     procName,
		FilePath:        logicalPath,
		ArtifactType:    model.ArtifactBrowserExtension,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}

	// Never dump raw secret/cookie values into RawEvidence; record metadata only.
	rawJSON, _ := json.Marshal(map[string]any{
		"source_kind":             cls.sourceKind,
		"file":                    logicalPath,
		"extension_id":            cls.extensionID,
		"record_count":            len(records),
		"storage_keys":            keys,
		"has_sensitive_keys":      hasSensitive,
		"has_high_entropy_values": hasHighEntropy,
	})

	cov.RecordsRead++
	cov.Mapped++
	cov.Undated++
	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             clip(string(rawJSON), maxRawBytes),
		}},
	}
}

// ---------------- C. Service Worker/ScriptCache ----------------

func parseScriptCache(raw []byte, logicalPath, user, browser, procName, profile string) parsers.ParseResult {
	cov := &model.ParseCoverage{}
	resourceID, body, ok := parseSimpleCacheScript(raw)
	if !ok {
		cov.RecordsRead++
		cov.Unmapped++
		return parsers.ParseResult{Coverage: cov}
	}

	triage := triageServiceWorkerScript(body)

	extra := map[string]string{
		"source_kind": "service_worker_script",
		"body_sha256": triage.BodySHA256,
		"body_size":   strconv.Itoa(triage.BodySize),
	}
	setExtra(extra, "resource_id", clip(resourceID, 128))
	if len(triage.ScriptIndicators) > 0 {
		extra["script_indicators"] = strings.Join(triage.ScriptIndicators, ",")
	}
	if len(triage.CookieAPIs) > 0 {
		extra["cookie_apis"] = strings.Join(triage.CookieAPIs, ",")
	}
	if len(triage.StorageAPIs) > 0 {
		extra["storage_apis"] = strings.Join(triage.StorageAPIs, ",")
	}
	if len(triage.PrivilegedAPIs) > 0 {
		extra["privileged_apis"] = strings.Join(triage.PrivilegedAPIs, ",")
	}
	if len(triage.NetworkAPIs) > 0 {
		extra["network_apis"] = strings.Join(triage.NetworkAPIs, ",")
	}
	if len(triage.ObfuscationSignals) > 0 {
		extra["obfuscation_signals"] = strings.Join(triage.ObfuscationSignals, ",")
	}
	if len(triage.ExtractedURLs) > 0 {
		extra["extracted_urls"] = clip(strings.Join(triage.ExtractedURLs, ","), maxFieldLen)
	}
	setExtra(extra, "browser", browser)
	setExtra(extra, "browser_profile", profile)
	setExtra(extra, "user_profile_path", user)

	base := path.Base(strings.ReplaceAll(logicalPath, `\`, "/"))
	ref := fmt.Sprintf("sw_script:%s:%s", base, resourceID)

	ev := model.Event{
		User:            user,
		EventType:       model.EventBrowserExtension,
		ProcessName:     procName,
		FilePath:        logicalPath,
		ArtifactType:    model.ArtifactBrowserExtension,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}

	rawJSON, _ := json.Marshal(map[string]any{
		"source_kind":         "service_worker_script",
		"file":                logicalPath,
		"resource_id":         resourceID,
		"body_sha256":         triage.BodySHA256,
		"body_size":           triage.BodySize,
		"script_indicators":   triage.ScriptIndicators,
		"cookie_apis":         triage.CookieAPIs,
		"storage_apis":        triage.StorageAPIs,
		"privileged_apis":     triage.PrivilegedAPIs,
		"network_apis":        triage.NetworkAPIs,
		"obfuscation_signals": triage.ObfuscationSignals,
		"extracted_urls":      triage.ExtractedURLs,
	})

	cov.RecordsRead++
	cov.Mapped++
	cov.Undated++
	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             clip(string(rawJSON), maxRawBytes),
		}},
	}
}

// ---------------- Path Classification & Metadata Helpers ----------------

func classifyPath(relPath string) pathClassification {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return pathClassification{}
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return pathClassification{}
	}

	// 1. Service Worker/Database/<digits>.{log,ldb}
	if strings.Contains(norm, "/service worker/database/") || strings.HasPrefix(norm, "service worker/database/") {
		if isLog, isLDB := isNumberedLevelDBFile(base); isLog || isLDB {
			return pathClassification{
				kind:       kindServiceWorkerDB,
				sourceKind: "service_worker_db",
				isLog:      isLog,
				isLDB:      isLDB,
			}
		}
		return pathClassification{}
	}

	// 2. {Local,Managed,Sync} Extension Settings/<32-char-a-p-id>/<digits>.{log,ldb}
	settingsDirs := []struct {
		marker     string
		sourceKind string
	}{
		{"local extension settings/", "local_extension_settings"},
		{"managed extension settings/", "managed_extension_settings"},
		{"sync extension settings/", "sync_extension_settings"},
	}
	for _, sd := range settingsDirs {
		var after string
		if idx := strings.Index(norm, "/"+sd.marker); idx >= 0 {
			after = norm[idx+1+len(sd.marker):]
		} else if strings.HasPrefix(norm, sd.marker) {
			after = norm[len(sd.marker):]
		} else {
			continue
		}
		parts := strings.Split(after, "/")
		if len(parts) == 2 && isChromiumExtensionID(parts[0]) {
			if isLog, isLDB := isNumberedLevelDBFile(parts[1]); isLog || isLDB {
				return pathClassification{
					kind:        kindExtensionSettings,
					sourceKind:  sd.sourceKind,
					extensionID: parts[0],
					isLog:       isLog,
					isLDB:       isLDB,
				}
			}
		}
		return pathClassification{}
	}

	// 3. Service Worker/ScriptCache/<hex>_0
	if strings.Contains(norm, "/service worker/scriptcache/") || strings.HasPrefix(norm, "service worker/scriptcache/") {
		if isHexStream0File(base) {
			return pathClassification{
				kind:       kindScriptCache,
				sourceKind: "service_worker_script",
			}
		}
		return pathClassification{}
	}

	return pathClassification{}
}

func isNumberedLevelDBFile(base string) (isLog, isLDB bool) {
	var stem string
	switch {
	case strings.HasSuffix(base, ".log"):
		stem = strings.TrimSuffix(base, ".log")
		isLog = true
	case strings.HasSuffix(base, ".ldb"):
		stem = strings.TrimSuffix(base, ".ldb")
		isLDB = true
	default:
		return false, false
	}
	if len(stem) == 0 {
		return false, false
	}
	for i := 0; i < len(stem); i++ {
		if stem[i] < '0' || stem[i] > '9' {
			return false, false
		}
	}
	return isLog, isLDB
}

func isHexStream0File(base string) bool {
	if !strings.HasSuffix(base, "_0") {
		return false
	}
	stem := strings.TrimSuffix(base, "_0")
	if len(stem) == 0 {
		return false
	}
	for i := 0; i < len(stem); i++ {
		c := stem[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isChromiumExtensionID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < 32; i++ {
		if s[i] < 'a' || s[i] > 'p' {
			return false
		}
	}
	return true
}

func sanitizeStorageKey(key []byte) (string, bool) {
	if len(key) == 0 {
		return "", false
	}
	// Strip leading/trailing NUL bytes if present.
	trimmed := bytes.Trim(key, "\x00")
	if len(trimmed) == 0 || !utf8.Valid(trimmed) {
		return "", false
	}
	s := strings.TrimSpace(string(trimmed))
	if s == "" {
		return "", false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return "", false
		}
	}
	if len(s) > maxStorageKeyLen {
		s = s[:maxStorageKeyLen]
	}
	return s, true
}

func isSensitiveStorageKey(key string) bool {
	low := strings.ToLower(key)
	for _, kw := range sensitiveKeySubstrings {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// isHighEntropyOrEncodedValue detects encrypted, base64-encoded, or hex-encoded
// blobs of at least 48 bytes without dumping their contents.
func isHighEntropyOrEncodedValue(val []byte) bool {
	if len(val) < minHighEntropyLen {
		return false
	}
	if checkBlobCandidate(val) {
		return true
	}

	// Extension Settings values are commonly JSON-serialized strings or objects;
	// inspect any string leaf >= 48 bytes inside a JSON structure.
	trimmed := bytes.TrimSpace(val)
	if len(trimmed) >= minHighEntropyLen && (trimmed[0] == '"' || trimmed[0] == '{' || trimmed[0] == '[') {
		var parsed any
		if err := json.Unmarshal(trimmed, &parsed); err == nil {
			if hasHighEntropyJSONString(parsed, 0) {
				return true
			}
		}
	}
	return false
}

func hasHighEntropyJSONString(v any, depth int) bool {
	if depth > 6 {
		return false
	}
	switch tv := v.(type) {
	case string:
		return checkBlobCandidate([]byte(tv))
	case []any:
		for i, elem := range tv {
			if i >= 64 {
				break
			}
			if hasHighEntropyJSONString(elem, depth+1) {
				return true
			}
		}
	case map[string]any:
		count := 0
		for _, elem := range tv {
			count++
			if count > 64 {
				break
			}
			if hasHighEntropyJSONString(elem, depth+1) {
				return true
			}
		}
	}
	return false
}

func checkBlobCandidate(b []byte) bool {
	b = bytes.TrimSpace(b)
	if len(b) >= 2 && b[0] == '"' && b[len(b)-1] == '"' {
		b = b[1 : len(b)-1]
	}
	if len(b) < minHighEntropyLen {
		return false
	}
	h := shannonEntropy(b)
	if h >= minShannonEntropy {
		return true
	}
	if isHexBlob(b) {
		return true
	}
	if isBase64Blob(b, h) {
		return true
	}
	return false
}

func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	var entropy float64
	for _, cnt := range counts {
		if cnt == 0 {
			continue
		}
		p := float64(cnt) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func isHexBlob(b []byte) bool {
	if len(b) < minHighEntropyLen || len(b)%2 != 0 {
		return false
	}
	var seen [256]bool
	distinct := 0
	for _, c := range b {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
		lc := c
		if lc >= 'A' && lc <= 'F' {
			lc = lc - 'A' + 'a'
		}
		if !seen[lc] {
			seen[lc] = true
			distinct++
		}
	}
	return distinct >= minHexDistinct
}

func isBase64Blob(b []byte, entropy float64) bool {
	if len(b) < minHighEntropyLen || entropy < minBase64Entropy {
		return false
	}
	var seen [256]bool
	distinct := 0
	for _, c := range b {
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '+' || c == '/' || c == '=' || c == '-' || c == '_') {
			return false
		}
		if !seen[c] {
			seen[c] = true
			distinct++
		}
	}
	return distinct >= minBase64Distinct
}

func inferBrowserFromPath(p string) (browser, procName string) {
	low := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	switch {
	case strings.Contains(low, "microsoft/edge") || strings.Contains(low, "msedge"):
		return "edge", "msedge.exe"
	case strings.Contains(low, "bravesoftware") || strings.Contains(low, "brave-browser"):
		return "brave", "brave.exe"
	case strings.Contains(low, "opera"):
		return "opera", "opera.exe"
	case strings.Contains(low, "vivaldi"):
		return "vivaldi", "vivaldi.exe"
	case strings.Contains(low, "chromium"):
		return "chromium", "chromium"
	case strings.Contains(low, "chrome"):
		return "chrome", "chrome.exe"
	default:
		return "chromium", "chrome.exe"
	}
}

func profileFromPath(p string) string {
	parts := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
	for i := len(parts) - 2; i >= 0; i-- {
		seg := parts[i]
		low := strings.ToLower(seg)
		if low == "default" || strings.HasPrefix(low, "profile ") {
			return seg
		}
	}
	return ""
}

func sortedKeysCapped(m map[string]bool, limit int) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func setExtra(m map[string]string, k, v string) {
	if strings.TrimSpace(v) != "" {
		m[k] = v
	}
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
