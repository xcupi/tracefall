// Package archivetriage implements the archivetriage@1 parser for safe,
// read-only binary header inspection of RAR5, RAR4, and ZIP archives.
//
// It detects path traversal (ZipSlip / absolute / drive / UNC paths), embedded
// NTFS Alternate Data Streams (including RAR5/RAR4 STM service blocks exploited
// by CVE-2025-8088), RAR5 symlink/junction redirections, and high-risk drop
// targets without decompressing or extracting any archive payload.
//
// # Bounded I/O & Anti-Spam
//
// Archive headers are read directly via io.ReaderAt and payload data areas are
// skipped by seeking, so multi-gigabyte archives are inspected in milliseconds.
// Benign entries emit no per-entry events: only suspicious entries (capped at
// maxSuspiciousEvents with traversal/ADS entries prioritized) plus a single
// archive_inspected summary event are emitted.
package archivetriage

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/browsercache"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName = "archivetriage@1"

	// ArtifactArchiveTriage is the artifact type emitted by archivetriage@1.
	ArtifactArchiveTriage = "archive_triage"

	// Event types emitted by archivetriage@1.
	EventArchiveSuspiciousEntry = "archive_suspicious_entry"
	EventArchiveInspected       = "archive_inspected"

	maxSuspiciousEvents = 100
	maxScanEntries      = 250_000
	maxHeaderBytes      = 4 << 20 // 4 MiB safety cap per single archive header
	maxEOCDSearchBytes  = 65536 + 22
	maxVintBytes        = 10

	cveWinRARADS = "CVE-2025-8088"
)

var (
	magicRAR5      = []byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00}
	magicRAR4      = []byte{0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00}
	magicZIPLocal  = []byte{0x50, 0x4B, 0x03, 0x04}
	magicZIPEOCD   = []byte{0x50, 0x4B, 0x05, 0x06}
	magicZIPCD     = []byte{0x50, 0x4B, 0x01, 0x02}
	magicZIP64Loc  = []byte{0x50, 0x4B, 0x06, 0x07}
	magicZIP64EOCD = []byte{0x50, 0x4B, 0x06, 0x06}
)

// ErrNotArchive indicates the file is not a supported RAR5, RAR4, or ZIP archive.
var ErrNotArchive = errors.New("archivetriage: file is not a recognized RAR5, RAR4, or ZIP archive")

// Parser implements parsers.ArtifactParser, parsers.ContentDetector,
// parsers.ContentConfirmer, parsers.PathScopedDetector, and
// parsers.ContextualParser.
type Parser struct{}

var (
	_ parsers.ArtifactParser     = Parser{}
	_ parsers.ContentDetector    = Parser{}
	_ parsers.ContentConfirmer   = Parser{}
	_ parsers.PathScopedDetector = Parser{}
	_ parsers.ContextualParser   = Parser{}
)

// New returns a new archivetriage@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return ArtifactArchiveTriage }

// Detect matches .rar and .zip files case-insensitively while skipping
// AppleDouble (._*) sidecar files and directory paths.
func (Parser) Detect(relPath string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := strings.ToLower(path.Base(norm))
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	switch path.Ext(base) {
	case ".rar", ".zip", ".nupkg":
		return true
	default:
		return false
	}
}

// DetectContent identifies RAR5, RAR4, and ZIP archives by their binary magic
// signatures at offset 0.
func (Parser) DetectContent(header []byte) bool {
	return sniffFormat(header) != ""
}

// ConfirmContent confirms that a name-matched .rar or .zip file actually starts
// with a RAR5, RAR4, or ZIP signature.
func (Parser) ConfirmContent(header []byte) bool {
	return sniffFormat(header) != ""
}

// DetectPath keeps content-driven detection out of browser cache directories
// and known ZIP-based document/package formats (.docx, .xlsx, .jar, .apk, etc.)
// so renamed malicious .rar/.zip archives are still caught without claiming
// Office documents or Java/Android packages.
func (Parser) DetectPath(relPath string) bool {
	lower := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	if browsercache.InCacheDirectory("/" + lower) {
		return false
	}
	switch path.Ext(path.Base(lower)) {
	case ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
		".odt", ".ods", ".odp", ".epub", ".apk", ".ipa",
		".jar", ".war", ".ear", ".whl", ".vsix", ".xpi", ".crx":
		return false
	}
	return true
}

func sniffFormat(header []byte) string {
	switch {
	case len(header) >= len(magicRAR5) && bytes.Equal(header[:len(magicRAR5)], magicRAR5):
		return "rar5"
	case len(header) >= len(magicRAR4) && bytes.Equal(header[:len(magicRAR4)], magicRAR4):
		return "rar4"
	case len(header) >= 4 && (bytes.Equal(header[:4], magicZIPLocal) || bytes.Equal(header[:4], magicZIPEOCD)):
		return "zip"
	default:
		return ""
	}
}

// Parse inspects absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

type archiveEntry struct {
	Index         int       `json:"index"`
	EntryName     string    `json:"entry_name"`
	ADSStream     string    `json:"ads_stream,omitempty"`
	SymlinkTarget string    `json:"symlink_target,omitempty"`
	BlockType     string    `json:"block_type,omitempty"`
	Flags         uint64    `json:"flags,omitempty"`
	UnpackedSize  uint64    `json:"unpacked_size"`
	IsDir         bool      `json:"is_dir,omitempty"`
	ModTime       time.Time `json:"mod_time,omitempty"`
}

type inspectedEntry struct {
	Entry            archiveEntry `json:"entry"`
	PathTraversal    bool         `json:"path_traversal"`
	TraversalReason  string       `json:"traversal_reason,omitempty"`
	ADSDetected      bool         `json:"ads_detected"`
	HighRiskTarget   bool         `json:"high_risk_target"`
	HighRiskReason   string       `json:"high_risk_reason,omitempty"`
	CVEHint          string       `json:"cve_hint,omitempty"`
	PrioritySeverity int          `json:"-"`
}

type archiveScanResult struct {
	Format           string
	Entries          []archiveEntry
	EncryptedHeaders bool
	Truncated        bool
	Warnings         []string
}

// ParseWithContext performs safe binary header triage of RAR5, RAR4, or ZIP
// archives and emits suspicious entry events plus one archive_inspected summary.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	logicalPath := ctx.EvidencePath
	if logicalPath == "" {
		logicalPath = filepath.ToSlash(absPath)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.IsDir() {
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrNotArchive)
	}
	fileSize := st.Size()
	if fileSize < 4 {
		return parsers.ParseResult{}, fmt.Errorf("%w: file too small (%d bytes)", ErrNotArchive, fileSize)
	}

	var head [16]byte
	hn, _ := f.ReadAt(head[:], 0)
	format := sniffFormat(head[:hn])
	if format == "" {
		return parsers.ParseResult{}, ErrNotArchive
	}

	var scan archiveScanResult
	switch format {
	case "rar5":
		scan = parseRAR5(f, fileSize)
	case "rar4":
		scan = parseRAR4(f, fileSize)
	case "zip":
		scan = parseZIP(f, fileSize)
	}

	var nugetMeta *nugetMetadata
	isNuGet := format == "zip" && isNuGetPath(logicalPath)
	if isNuGet {
		nugetMeta = inspectNuGetPackage(f, fileSize, scan.Entries)
	}

	var suspicious []inspectedEntry
	var traversalCount, adsCount, highRiskCount int
	var summaryCVEHint string

	for _, ent := range scan.Entries {
		ins := inspectEntry(format, ent)
		if isNuGet && isNuGetInstallHookEntry(ent.EntryName) {
			ins.HighRiskTarget = true
			ins.HighRiskReason = "nuget_install_script_hook"
			if ins.PrioritySeverity < 80 {
				ins.PrioritySeverity = 80
			}
		}
		if !ins.PathTraversal && !ins.ADSDetected && !ins.HighRiskTarget {
			continue
		}
		if ins.PathTraversal {
			traversalCount++
		}
		if ins.ADSDetected {
			adsCount++
		}
		if ins.HighRiskTarget {
			highRiskCount++
		}
		if ins.CVEHint != "" && summaryCVEHint == "" {
			summaryCVEHint = ins.CVEHint
		}
		suspicious = append(suspicious, ins)
	}

	// Prioritize highest-signal suspicious entries (CVE/traversal/ADS first) so
	// the emission cap never drops an active ZipSlip or ADS traversal entry.
	sort.SliceStable(suspicious, func(i, j int) bool {
		if suspicious[i].PrioritySeverity != suspicious[j].PrioritySeverity {
			return suspicious[i].PrioritySeverity > suspicious[j].PrioritySeverity
		}
		return suspicious[i].Entry.Index < suspicious[j].Entry.Index
	})

	totalSuspicious := len(suspicious)
	emitted := suspicious
	capped := 0
	if len(emitted) > maxSuspiciousEvents {
		capped = len(emitted) - maxSuspiciousEvents
		emitted = emitted[:maxSuspiciousEvents]
	}

	var res parsers.ParseResult

	for _, ins := range emitted {
		ent := ins.Entry
		ref := fmt.Sprintf("archive:entry:%d", ent.Index)
		extra := map[string]string{
			"archive_format":   format,
			"entry_name":       ent.EntryName,
			"unpacked_size":    strconv.FormatUint(ent.UnpackedSize, 10),
			"path_traversal":   strconv.FormatBool(ins.PathTraversal),
			"ads_detected":     strconv.FormatBool(ins.ADSDetected),
			"high_risk_target": strconv.FormatBool(ins.HighRiskTarget),
		}
		if ent.ADSStream != "" {
			extra["ads_stream"] = ent.ADSStream
		}
		if ent.SymlinkTarget != "" {
			extra["symlink_target"] = ent.SymlinkTarget
		}
		if ent.BlockType != "" {
			extra["block_type"] = ent.BlockType
		}
		if ins.TraversalReason != "" {
			extra["traversal_reason"] = ins.TraversalReason
		}
		if ins.HighRiskReason != "" {
			extra["high_risk_reason"] = ins.HighRiskReason
		}
		if ins.CVEHint != "" {
			extra["cve_hint"] = ins.CVEHint
		}
		if nugetMeta != nil {
			nugetMeta.applyToExtra(extra)
		}
		if ent.Flags != 0 {
			extra["entry_flags"] = fmt.Sprintf("0x%x", ent.Flags)
		}
		var ts time.Time
		if !ent.ModTime.IsZero() {
			ts = ent.ModTime.UTC()
			extra["timestamp_source"] = "archive_header_mtime"
		}
		extra["claim_note"] = "Static archive header inspection; indicates what the archive declares to extract, not that extraction occurred on this host."

		ev := model.Event{
			Timestamp:       ts,
			EventType:       EventArchiveSuspiciousEntry,
			ArtifactType:    ArtifactArchiveTriage,
			Parser:          parserName,
			FilePath:        logicalPath,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBytes, _ := json.Marshal(map[string]any{
			"archive_path":     logicalPath,
			"archive_format":   format,
			"entry":            ent,
			"path_traversal":   ins.PathTraversal,
			"traversal_reason": ins.TraversalReason,
			"ads_detected":     ins.ADSDetected,
			"high_risk_target": ins.HighRiskTarget,
			"high_risk_reason": ins.HighRiskReason,
			"cve_hint":         ins.CVEHint,
		})
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)})
	}

	// Emit one concise archive_inspected summary event.
	sumRef := "archive:summary"
	sumExtra := map[string]string{
		"archive_format":     format,
		"file_size":          strconv.FormatInt(fileSize, 10),
		"total_entries":      strconv.Itoa(len(scan.Entries)),
		"suspicious_entries": strconv.Itoa(totalSuspicious),
		"traversal_entries":  strconv.Itoa(traversalCount),
		"ads_entries":        strconv.Itoa(adsCount),
		"high_risk_entries":  strconv.Itoa(highRiskCount),
		"encrypted_headers":  strconv.FormatBool(scan.EncryptedHeaders),
		"claim_note":         "Static read-only archive header triage; payloads were not decompressed or extracted.",
	}
	if summaryCVEHint != "" {
		sumExtra["cve_hint"] = summaryCVEHint
	}
	if capped > 0 {
		sumExtra["suspicious_entries_capped"] = strconv.Itoa(capped)
	}
	if scan.Truncated {
		sumExtra["scan_truncated"] = "true"
	}
	if len(scan.Warnings) > 0 {
		sumExtra["warnings"] = strings.Join(scan.Warnings, "; ")
	}
	if nugetMeta != nil {
		nugetMeta.applyToExtra(sumExtra)
	}
	sumEv := model.Event{
		Timestamp:       time.Time{},
		EventType:       EventArchiveInspected,
		ArtifactType:    ArtifactArchiveTriage,
		Parser:          parserName,
		FilePath:        logicalPath,
		Confidence:      1.0,
		SourceReference: sumRef,
		Extra:           sumExtra,
	}
	sumRaw, _ := json.Marshal(map[string]any{
		"archive_path":       logicalPath,
		"archive_format":     format,
		"file_size":          fileSize,
		"total_entries":      len(scan.Entries),
		"suspicious_entries": totalSuspicious,
		"traversal_entries":  traversalCount,
		"ads_entries":        adsCount,
		"high_risk_entries":  highRiskCount,
		"encrypted_headers":  scan.EncryptedHeaders,
		"cve_hint":           summaryCVEHint,
		"warnings":           scan.Warnings,
	})
	res.Events = append(res.Events, sumEv)
	res.Raw = append(res.Raw, model.RawEvidence{SourceReference: sumRef, Raw: string(sumRaw)})

	res.Coverage = &model.ParseCoverage{
		RecordsRead: len(scan.Entries),
		Mapped:      len(res.Events),
	}
	return res, nil
}

// ---- Security / Threat Inspection ----

func inspectEntry(format string, ent archiveEntry) inspectedEntry {
	ins := inspectedEntry{Entry: ent}

	// 1. ADS detection: either RAR5/RAR4 STM service block OR ':' after index 1.
	if ent.ADSStream != "" {
		ins.ADSDetected = true
	} else if idx := findADSSeparator(ent.EntryName); idx > 1 {
		ins.ADSDetected = true
		ins.Entry.ADSStream = ent.EntryName[idx:]
	}

	// 2. Path traversal check across entry_name, ads_stream, and symlink_target.
	var candidates []string
	if ent.EntryName != "" {
		// If entry_name itself contains an embedded ADS suffix, test both the
		// prefix and the stream portion independently.
		if idx := findADSSeparator(ent.EntryName); idx > 1 {
			candidates = append(candidates, ent.EntryName[:idx], strings.TrimPrefix(ent.EntryName[idx:], ":"))
		} else {
			candidates = append(candidates, ent.EntryName)
		}
	}
	if ins.Entry.ADSStream != "" {
		candidates = append(candidates, strings.TrimPrefix(ins.Entry.ADSStream, ":"))
	}
	if ent.SymlinkTarget != "" {
		candidates = append(candidates, ent.SymlinkTarget)
	}

	for _, c := range candidates {
		if trav, reason := detectPathTraversal(c); trav {
			ins.PathTraversal = true
			if ins.TraversalReason == "" {
				ins.TraversalReason = reason
			}
		}
		if hr, reason := detectHighRiskTarget(c); hr {
			ins.HighRiskTarget = true
			if ins.HighRiskReason == "" {
				ins.HighRiskReason = reason
			}
		}
	}

	// 3. CVE-2025-8088 attribution: RAR5/RAR4 ADS + path traversal.
	if (format == "rar5" || format == "rar4") && ins.ADSDetected && ins.PathTraversal {
		ins.CVEHint = cveWinRARADS
	}

	// Priority ranking for bounded event emission.
	switch {
	case ins.CVEHint != "":
		ins.PrioritySeverity = 100
	case ins.PathTraversal && ins.HighRiskTarget:
		ins.PrioritySeverity = 90
	case ins.PathTraversal:
		ins.PrioritySeverity = 80
	case ins.ADSDetected && ins.HighRiskTarget:
		ins.PrioritySeverity = 70
	case ins.ADSDetected:
		ins.PrioritySeverity = 60
	case ins.HighRiskTarget:
		ins.PrioritySeverity = 30
	}
	return ins
}

// findADSSeparator returns the byte index of a genuine NTFS Alternate Data
// Stream separator ':' after index 1 (ignoring Windows drive prefixes like
// "C:\..."). It excludes double-colon C++/HIDL/Java namespace separators
// (e.g. "lshal-debug/android.hardware.audio@7.0::IDevicesFactory_default.txt")
// unless explicitly referencing an NTFS stream type (e.g. "::$DATA"), and
// excludes valid POSIX/ISO-8601 timestamp colons (e.g. "14:30:05", "+00:00").
// Returns -1 if no NTFS ADS separator exists.
func findADSSeparator(name string) int {
	if len(name) < 3 {
		return -1
	}
	for i := 2; i < len(name); i++ {
		if name[i] != ':' {
			continue
		}
		// Must have at least one byte after ':' to name a stream.
		if i+1 >= len(name) {
			continue
		}

		// Handle consecutive colons ("::" as in C++/HIDL/Android lshal-debug paths).
		if name[i+1] == ':' || name[i-1] == ':' {
			// Only an explicit NTFS default-stream specifier like "::$DATA"
			// (or "::$INDEX_ALLOCATION", "::$BITMAP") is a genuine ADS when "::" appears.
			if name[i+1] == ':' && isNTFSStreamTypePrefix(name[i+2:]) {
				return i
			}
			// Skip the entire run of consecutive colons.
			for i+1 < len(name) && name[i+1] == ':' {
				i++
			}
			continue
		}

		// Exclude valid POSIX / ISO-8601 timestamp colons (HH:MM:SS, YYYY-MM-DDTHH:MM, [+-]HH:MM).
		if isTimestampColon(name, i) {
			continue
		}

		return i
	}
	return -1
}

// isNTFSStreamTypePrefix reports whether s begins with an explicit NTFS
// attribute type name (e.g. "$DATA", "$INDEX_ALLOCATION", "$BITMAP").
func isNTFSStreamTypePrefix(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{"$data", "$index_allocation", "$bitmap", "$attribute_list"} {
		if strings.HasPrefix(lower, prefix) {
			if len(lower) == len(prefix) || !isASCIIAlnum(lower[len(prefix)]) {
				return true
			}
		}
	}
	return false
}

// isTimestampColon reports whether the ':' at name[i] is part of a valid
// POSIX or ISO-8601 time/timezone component (HH:MM:SS, YYYY-MM-DD[T_- ]HH:MM,
// or [+-]HH:MM) rather than an NTFS ADS separator.
func isTimestampColon(name string, i int) bool {
	// Need two digits immediately before and two digits immediately after ':'.
	if i < 2 || i+2 >= len(name) {
		return false
	}
	if !isASCIIDigit(name[i-2]) || !isASCIIDigit(name[i-1]) ||
		!isASCIIDigit(name[i+1]) || !isASCIIDigit(name[i+2]) {
		return false
	}
	lhs := int(name[i-2]-'0')*10 + int(name[i-1]-'0')
	rhs := int(name[i+1]-'0')*10 + int(name[i+2]-'0')

	// Case 1: first colon of HH:MM:SS (e.g. 14:30:05).
	if lhs <= 23 && rhs <= 59 && i+5 < len(name) &&
		name[i+3] == ':' && isASCIIDigit(name[i+4]) && isASCIIDigit(name[i+5]) {
		sec := int(name[i+4]-'0')*10 + int(name[i+5]-'0')
		if sec <= 60 && isTimeBoundaryBefore(name, i-2) && isTimeBoundaryAfter(name, i+6) {
			return true
		}
	}

	// Case 2: second colon of HH:MM:SS (e.g. 14:30:05).
	if lhs <= 59 && rhs <= 60 && i >= 5 &&
		name[i-3] == ':' && isASCIIDigit(name[i-5]) && isASCIIDigit(name[i-4]) {
		hr := int(name[i-5]-'0')*10 + int(name[i-4]-'0')
		if hr <= 23 && isTimeBoundaryBefore(name, i-5) && isTimeBoundaryAfter(name, i+3) {
			return true
		}
	}

	// Case 3: timezone offset [+-]HH:MM (e.g. +00:00, -07:00).
	if lhs <= 23 && rhs <= 59 && i >= 3 && (name[i-3] == '+' || name[i-3] == '-') &&
		isTimeBoundaryAfter(name, i+3) {
		return true
	}

	// Case 4: date-anchored HH:MM without seconds (e.g. 2026-03-01T14:30.log or 2026-03-01_14:30.txt).
	if lhs <= 23 && rhs <= 59 && i >= 13 && isTimeBoundaryAfter(name, i+3) {
		sep := name[i-3]
		if sep == 'T' || sep == 't' || sep == '_' || sep == '-' || sep == ' ' {
			if looksLikeISODate(name[i-13 : i-3]) {
				return true
			}
		}
	}

	return false
}

func looksLikeISODate(s string) bool {
	if len(s) != 10 {
		return false
	}
	return isASCIIDigit(s[0]) && isASCIIDigit(s[1]) && isASCIIDigit(s[2]) && isASCIIDigit(s[3]) &&
		s[4] == '-' && isASCIIDigit(s[5]) && isASCIIDigit(s[6]) &&
		s[7] == '-' && isASCIIDigit(s[8]) && isASCIIDigit(s[9])
}

func isTimeBoundaryBefore(s string, idx int) bool {
	if idx <= 0 {
		return true
	}
	b := s[idx-1]
	return b == 'T' || b == 't' || b == '_' || b == '-' || b == '.' || b == ' ' || b == '/' || b == '\\'
}

func isTimeBoundaryAfter(s string, idx int) bool {
	if idx >= len(s) {
		return true
	}
	b := s[idx]
	return b == '.' || b == '_' || b == '-' || b == '+' || b == 'Z' || b == 'z' || b == ' ' || b == '/' || b == '\\'
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isASCIIAlnum(b byte) bool {
	return isASCIILetter(b) || isASCIIDigit(b)
}

func detectPathTraversal(raw string) (bool, string) {
	if raw == "" {
		return false, ""
	}
	if strings.ContainsRune(raw, 0) {
		return true, "null_byte_path"
	}
	if strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, "//") {
		return true, "unc_path"
	}
	if len(raw) >= 2 && isASCIILetter(raw[0]) && raw[1] == ':' {
		return true, "windows_drive_path"
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) {
		return true, "absolute_path"
	}
	norm := strings.ReplaceAll(raw, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true, "parent_traversal"
		}
	}
	return false, ""
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

var highRiskExtensions = map[string]struct{}{
	".lnk": {}, ".hta": {}, ".ps1": {}, ".bat": {}, ".cmd": {},
	".vbs": {}, ".vbe": {}, ".js": {}, ".jse": {}, ".wsf": {},
	".dll": {}, ".exe": {}, ".scr": {}, ".scf": {}, ".cpl": {},
	".pif": {}, ".msi": {}, ".chm": {},
}

func detectHighRiskTarget(raw string) (bool, string) {
	if raw == "" {
		return false, ""
	}
	norm := strings.ToLower(strings.ReplaceAll(raw, `\`, "/"))
	trimmed := strings.TrimSuffix(norm, "/")
	base := path.Base(trimmed)

	switch {
	case strings.Contains(norm, "/startup/") || strings.HasPrefix(norm, "startup/") ||
		strings.Contains(norm, "start menu/programs/startup"):
		return true, "windows_startup_folder"
	case strings.Contains(norm, "cron.d/") || strings.HasPrefix(norm, "cron.d/") ||
		strings.Contains(norm, "/etc/cron") || strings.Contains(norm, "/var/spool/cron"):
		return true, "linux_cron_target"
	case strings.Contains(norm, ".ssh/authorized_keys"):
		return true, "ssh_authorized_keys"
	case base == ".bashrc" || base == ".bash_profile" || base == ".profile" || base == ".zshrc":
		return true, "shell_init_script"
	case strings.Contains(norm, "etc/ld.so.preload"):
		return true, "ld_so_preload"
	}

	ext := path.Ext(base)
	if _, ok := highRiskExtensions[ext]; ok {
		return true, "high_risk_extension:" + ext
	}
	return false, ""
}

// ---- RAR5 Binary Header Parser ----

func parseRAR5(r io.ReaderAt, fileSize int64) archiveScanResult {
	out := archiveScanResult{Format: "rar5"}
	off := int64(len(magicRAR5))
	lastFileName := ""
	entryIdx := 0

	for off < fileSize {
		if len(out.Entries) >= maxScanEntries {
			out.Truncated = true
			break
		}
		// Need at least 4-byte CRC32 + 1-byte vint header size.
		if fileSize-off < 5 {
			break
		}
		var prefix [4 + maxVintBytes]byte
		want := int64(len(prefix))
		if fileSize-off < want {
			want = fileSize - off
		}
		n, err := r.ReadAt(prefix[:want], off)
		if n < 5 && err != nil {
			break
		}
		hdrSize, vlen, ok := readVint(prefix[4:n])
		if !ok || hdrSize == 0 || hdrSize > maxHeaderBytes {
			out.Warnings = append(out.Warnings, fmt.Sprintf("rar5: invalid header size at offset %d", off))
			break
		}
		hdrStart := off + 4 + int64(vlen)
		if hdrStart > fileSize || int64(hdrSize) > fileSize-hdrStart {
			out.Warnings = append(out.Warnings, fmt.Sprintf("rar5: truncated header at offset %d", off))
			break
		}
		hdr := make([]byte, hdrSize)
		if rn, rerr := r.ReadAt(hdr, hdrStart); int64(rn) < int64(hdrSize) {
			if rerr != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("rar5: short header read at offset %d", off))
			}
			break
		}

		pos := 0
		hdrType, n1, ok := readVint(hdr[pos:])
		if !ok {
			break
		}
		pos += n1
		hdrFlags, n2, ok := readVint(hdr[pos:])
		if !ok {
			break
		}
		pos += n2

		var extraSize uint64
		if hdrFlags&0x0001 != 0 {
			es, n3, ok := readVint(hdr[pos:])
			if !ok {
				break
			}
			extraSize = es
			pos += n3
		}
		var dataSize uint64
		if hdrFlags&0x0002 != 0 {
			ds, n4, ok := readVint(hdr[pos:])
			if !ok {
				break
			}
			dataSize = ds
			pos += n4
		}

		switch hdrType {
		case 2, 3: // File header (2) or Service header (3)
			entryIdx++
			ent, ok := decodeRAR5FileOrService(entryIdx, hdrType, hdrFlags, hdr, pos, extraSize, lastFileName)
			if ok {
				if hdrType == 2 {
					lastFileName = ent.EntryName
				}
				out.Entries = append(out.Entries, ent)
			}
		case 4: // Archive encryption header
			out.EncryptedHeaders = true
		case 5: // End of archive
			return out
		}

		nextOff := hdrStart + int64(hdrSize)
		if hdrFlags&0x0002 != 0 {
			if dataSize > uint64(fileSize-nextOff) {
				// Clamped/truncated payload data; stop cleanly.
				break
			}
			nextOff += int64(dataSize)
		}
		if nextOff <= off {
			break
		}
		off = nextOff
	}
	return out
}

func decodeRAR5FileOrService(index int, hdrType, hdrFlags uint64, hdr []byte, pos int, extraSize uint64, lastFileName string) (archiveEntry, bool) {
	bodyEnd := len(hdr)
	var extraArea []byte
	if hdrFlags&0x0001 != 0 && extraSize > 0 {
		if extraSize > uint64(len(hdr)-pos) {
			return archiveEntry{}, false
		}
		bodyEnd = len(hdr) - int(extraSize)
		extraArea = hdr[bodyEnd:]
	}

	fileFlags, n, ok := readVint(hdr[pos:bodyEnd])
	if !ok {
		return archiveEntry{}, false
	}
	pos += n

	unpackedSize, n, ok := readVint(hdr[pos:bodyEnd])
	if !ok {
		return archiveEntry{}, false
	}
	pos += n

	// Attributes (vint)
	_, n, ok = readVint(hdr[pos:bodyEnd])
	if !ok {
		return archiveEntry{}, false
	}
	pos += n

	var modTime time.Time
	if fileFlags&0x0002 != 0 { // Unix mtime present (uint32 LE)
		if pos+4 > bodyEnd {
			return archiveEntry{}, false
		}
		sec := binary.LittleEndian.Uint32(hdr[pos : pos+4])
		if sec > 0 {
			modTime = time.Unix(int64(sec), 0).UTC()
		}
		pos += 4
	}
	if fileFlags&0x0004 != 0 { // Data CRC32 present (uint32 LE)
		if pos+4 > bodyEnd {
			return archiveEntry{}, false
		}
		pos += 4
	}

	// Compression info (vint)
	_, n, ok = readVint(hdr[pos:bodyEnd])
	if !ok {
		return archiveEntry{}, false
	}
	pos += n

	// Host OS (vint)
	_, n, ok = readVint(hdr[pos:bodyEnd])
	if !ok {
		return archiveEntry{}, false
	}
	pos += n

	nameLen, n, ok := readVint(hdr[pos:bodyEnd])
	if !ok || nameLen > uint64(bodyEnd-pos-n) {
		return archiveEntry{}, false
	}
	pos += n
	rawName := string(hdr[pos : pos+int(nameLen)])

	ent := archiveEntry{
		Index:        index,
		EntryName:    rawName,
		Flags:        fileFlags,
		UnpackedSize: unpackedSize,
		IsDir:        fileFlags&0x0001 != 0,
		ModTime:      modTime,
	}
	if hdrType == 2 {
		ent.BlockType = "file"
	} else {
		ent.BlockType = "service:" + rawName
	}

	// Parse RAR5 extra area records (STM service data 0x07, redirection 0x05, time 0x03).
	if len(extraArea) > 0 {
		epos := 0
		for epos < len(extraArea) {
			recSize, rn, ok := readVint(extraArea[epos:])
			if !ok || recSize == 0 {
				break
			}
			epos += rn
			if recSize > uint64(len(extraArea)-epos) {
				break
			}
			rec := extraArea[epos : epos+int(recSize)]
			epos += int(recSize)

			recType, tn, ok := readVint(rec)
			if !ok {
				continue
			}
			recData := rec[tn:]
			switch recType {
			case 0x07: // Service data (for STM, UTF-8 ADS stream name)
				if hdrType == 3 && strings.EqualFold(rawName, "STM") {
					streamName := strings.TrimRight(string(recData), "\x00")
					if streamName != "" {
						ent.ADSStream = streamName
					}
				}
			case 0x05: // File system redirection (symlink / junction / hardlink)
				if target := parseRAR5RedirectionTarget(recData); target != "" {
					ent.SymlinkTarget = target
				}
			case 0x03: // File time
				if ent.ModTime.IsZero() {
					if t := parseRAR5ExtraTime(recData); !t.IsZero() {
						ent.ModTime = t
					}
				}
			}
		}
	}

	// Associate STM service header with its owner file name when present.
	if hdrType == 3 && strings.EqualFold(rawName, "STM") {
		if lastFileName != "" {
			ent.EntryName = lastFileName
		}
		if ent.ADSStream == "" {
			// Still record that an STM ADS block was observed even if empty.
			ent.ADSStream = ":STM"
		}
	}

	return ent, true
}

func parseRAR5RedirectionTarget(data []byte) string {
	pos := 0
	// Redirection type (vint)
	_, n, ok := readVint(data[pos:])
	if !ok {
		return ""
	}
	pos += n
	// Flags (vint)
	_, n, ok = readVint(data[pos:])
	if !ok {
		return ""
	}
	pos += n
	// Name length (vint)
	nameLen, n, ok := readVint(data[pos:])
	if !ok || nameLen == 0 || nameLen > uint64(len(data)-pos-n) {
		return ""
	}
	pos += n
	return strings.TrimRight(string(data[pos:pos+int(nameLen)]), "\x00")
}

func parseRAR5ExtraTime(data []byte) time.Time {
	flags, n, ok := readVint(data)
	if !ok || flags&0x02 == 0 {
		return time.Time{}
	}
	rest := data[n:]
	if flags&0x01 != 0 { // Unix time (uint32 LE)
		if len(rest) < 4 {
			return time.Time{}
		}
		sec := binary.LittleEndian.Uint32(rest[:4])
		if sec == 0 {
			return time.Time{}
		}
		return time.Unix(int64(sec), 0).UTC()
	}
	// Windows FILETIME (100ns ticks since 1601-01-01 UTC)
	if len(rest) < 8 {
		return time.Time{}
	}
	ft := binary.LittleEndian.Uint64(rest[:8])
	return filetimeToTime(ft)
}

func filetimeToTime(ft uint64) time.Time {
	const epochDiff = 116444736000000000 // 100ns intervals from 1601 to 1970
	if ft <= epochDiff {
		return time.Time{}
	}
	ns := (ft - epochDiff) * 100
	return time.Unix(0, int64(ns)).UTC()
}

func readVint(b []byte) (uint64, int, bool) {
	var val uint64
	var shift uint
	for i := 0; i < len(b) && i < maxVintBytes; i++ {
		c := b[i]
		if i == 9 && c > 1 {
			return 0, 0, false // uint64 overflow
		}
		val |= uint64(c&0x7F) << shift
		if c&0x80 == 0 {
			return val, i + 1, true
		}
		shift += 7
	}
	return 0, 0, false
}

// ---- RAR4 Binary Header Parser ----

func parseRAR4(r io.ReaderAt, fileSize int64) archiveScanResult {
	out := archiveScanResult{Format: "rar4"}
	off := int64(len(magicRAR4))
	lastFileName := ""
	entryIdx := 0

	for off+7 <= fileSize {
		if len(out.Entries) >= maxScanEntries {
			out.Truncated = true
			break
		}
		var base [7]byte
		if n, err := r.ReadAt(base[:], off); n < 7 {
			if err != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("rar4: short header at offset %d", off))
			}
			break
		}
		headType := base[2]
		headFlags := binary.LittleEndian.Uint16(base[3:5])
		headSize := int64(binary.LittleEndian.Uint16(base[5:7]))
		if headSize < 7 || headSize > maxHeaderBytes || off+headSize > fileSize {
			out.Warnings = append(out.Warnings, fmt.Sprintf("rar4: invalid header size %d at offset %d", headSize, off))
			break
		}

		if headType == 0x7B { // End of archive
			return out
		}
		if headType == 0x73 && headFlags&0x0080 != 0 { // MHD_PASSWORD (encrypted headers)
			out.EncryptedHeaders = true
			return out
		}

		hdr := make([]byte, headSize)
		if n, _ := r.ReadAt(hdr, off); int64(n) < headSize {
			break
		}

		var addSize uint64
		if headType == 0x74 || headType == 0x7A {
			if headSize < 32 {
				break
			}
			packLow := uint64(binary.LittleEndian.Uint32(hdr[7:11]))
			unpLow := uint64(binary.LittleEndian.Uint32(hdr[11:15]))
			dosTime := binary.LittleEndian.Uint32(hdr[20:24])
			nameSize := int(binary.LittleEndian.Uint16(hdr[26:28]))
			nameOff := 32
			if headFlags&0x0100 != 0 { // LHD_LARGE
				if headSize < 40 {
					break
				}
				packHigh := uint64(binary.LittleEndian.Uint32(hdr[32:36]))
				unpHigh := uint64(binary.LittleEndian.Uint32(hdr[36:40]))
				packLow |= packHigh << 32
				unpLow |= unpHigh << 32
				nameOff = 40
			}
			addSize = packLow

			if nameOff+nameSize <= int(headSize) {
				rawNameBytes := hdr[nameOff : nameOff+nameSize]
				rawName := decodeRAR4Name(rawNameBytes, headFlags&0x0200 != 0)
				entryIdx++
				ent := archiveEntry{
					Index:        entryIdx,
					EntryName:    rawName,
					Flags:        uint64(headFlags),
					UnpackedSize: unpLow,
					IsDir:        (headFlags & 0x00E0) == 0x00E0,
					ModTime:      dosDateTimeToTime(uint16(dosTime>>16), uint16(dosTime&0xFFFF)),
				}
				if headType == 0x74 {
					ent.BlockType = "file"
					lastFileName = rawName
				} else {
					ent.BlockType = "subblock:" + rawName
					if strings.EqualFold(rawName, "STM") {
						tail := hdr[nameOff+nameSize:]
						streamName := decodeRAR4StreamTail(tail)
						if lastFileName != "" {
							ent.EntryName = lastFileName
						}
						if streamName != "" {
							ent.ADSStream = streamName
						} else {
							ent.ADSStream = ":STM"
						}
					}
				}
				out.Entries = append(out.Entries, ent)
			}
		} else if headFlags&0x8000 != 0 && headSize >= 11 {
			addSize = uint64(binary.LittleEndian.Uint32(hdr[7:11]))
		}

		nextOff := off + headSize
		if addSize > uint64(fileSize-nextOff) {
			break
		}
		nextOff += int64(addSize)
		if nextOff <= off {
			break
		}
		off = nextOff
	}
	return out
}

func decodeRAR4Name(b []byte, isUnicode bool) string {
	if isUnicode {
		if nul := bytes.IndexByte(b, 0); nul >= 0 {
			b = b[:nul]
		}
	}
	return strings.TrimRight(string(b), "\x00")
}

// decodeRAR4StreamTail decodes the ADS stream name stored after "STM" in a RAR4
// 0x7A subblock header (UTF-16LE in standard WinRAR, or ASCII/UTF-8).
func decodeRAR4StreamTail(tail []byte) string {
	if len(tail) == 0 {
		return ""
	}
	// Detect UTF-16LE (even length >= 2 with zero high bytes on ASCII chars).
	if len(tail) >= 2 && len(tail)%2 == 0 {
		zeroHigh := 0
		pairs := len(tail) / 2
		for i := 0; i < pairs; i++ {
			if tail[2*i+1] == 0 {
				zeroHigh++
			}
		}
		if zeroHigh*2 >= pairs {
			u := make([]uint16, 0, pairs)
			for i := 0; i < pairs; i++ {
				v := binary.LittleEndian.Uint16(tail[2*i : 2*i+2])
				if v == 0 {
					break
				}
				u = append(u, v)
			}
			return string(utf16.Decode(u))
		}
	}
	return strings.TrimRight(string(tail), "\x00")
}

// ---- ZIP Direct Binary Header Parser (CD + LFH Fallback) ----

func parseZIP(r io.ReaderAt, fileSize int64) archiveScanResult {
	out := archiveScanResult{Format: "zip"}

	if cdEntries, ok := parseZIPCentralDirectory(r, fileSize, &out); ok && len(cdEntries) > 0 {
		out.Entries = cdEntries
		return out
	}

	// Fallback to sequential Local File Header walk for truncated, streaming,
	// or intentionally malformed ZipSlip archives lacking a valid EOCD/CD.
	lfhEntries := parseZIPLocalHeaders(r, fileSize, &out)
	out.Entries = lfhEntries
	return out
}

func parseZIPCentralDirectory(r io.ReaderAt, fileSize int64, out *archiveScanResult) ([]archiveEntry, bool) {
	if fileSize < 22 {
		return nil, false
	}
	winSize := int64(maxEOCDSearchBytes)
	if fileSize < winSize {
		winSize = fileSize
	}
	winStart := fileSize - winSize
	tail := make([]byte, winSize)
	if n, _ := r.ReadAt(tail, winStart); int64(n) < 22 {
		return nil, false
	}

	eocdRel := -1
	for i := len(tail) - 22; i >= 0; i-- {
		if bytes.Equal(tail[i:i+4], magicZIPEOCD) {
			commentLen := int(binary.LittleEndian.Uint16(tail[i+20 : i+22]))
			if i+22+commentLen == len(tail) {
				eocdRel = i
				break
			}
		}
	}
	if eocdRel < 0 {
		return nil, false
	}

	cdSize := uint64(binary.LittleEndian.Uint32(tail[eocdRel+12 : eocdRel+16]))
	cdOffset := uint64(binary.LittleEndian.Uint32(tail[eocdRel+16 : eocdRel+20]))
	totalEntries := uint64(binary.LittleEndian.Uint16(tail[eocdRel+10 : eocdRel+12]))

	// Check ZIP64 EOCD Locator immediately preceding EOCD when sentinel values appear.
	if (cdOffset == 0xFFFFFFFF || cdSize == 0xFFFFFFFF || totalEntries == 0xFFFF) && eocdRel >= 20 {
		loc := tail[eocdRel-20 : eocdRel]
		if bytes.Equal(loc[:4], magicZIP64Loc) {
			z64Off := int64(binary.LittleEndian.Uint64(loc[8:16]))
			if z64Off >= 0 && z64Off+56 <= fileSize {
				var z64 [56]byte
				if n, _ := r.ReadAt(z64[:], z64Off); n == 56 && bytes.Equal(z64[:4], magicZIP64EOCD) {
					totalEntries = binary.LittleEndian.Uint64(z64[32:40])
					cdSize = binary.LittleEndian.Uint64(z64[40:48])
					cdOffset = binary.LittleEndian.Uint64(z64[48:56])
				}
			}
		}
	}

	if cdOffset > uint64(fileSize) || cdSize > uint64(fileSize)-cdOffset {
		out.Warnings = append(out.Warnings, "zip: central directory lies outside file bounds; falling back to local headers")
		return nil, false
	}
	if cdSize == 0 && totalEntries == 0 {
		return nil, true
	}

	off := int64(cdOffset)
	end := off + int64(cdSize)
	var entries []archiveEntry
	idx := 0

	for off+46 <= end {
		if len(entries) >= maxScanEntries {
			out.Truncated = true
			break
		}
		var fixed [46]byte
		if n, _ := r.ReadAt(fixed[:], off); n < 46 {
			break
		}
		if !bytes.Equal(fixed[:4], magicZIPCD) {
			break
		}
		flags := binary.LittleEndian.Uint16(fixed[8:10])
		modTime := binary.LittleEndian.Uint16(fixed[12:14])
		modDate := binary.LittleEndian.Uint16(fixed[14:16])
		uncompSize := uint64(binary.LittleEndian.Uint32(fixed[24:28]))
		nameLen := int(binary.LittleEndian.Uint16(fixed[28:30]))
		extraLen := int(binary.LittleEndian.Uint16(fixed[30:32]))
		commentLen := int(binary.LittleEndian.Uint16(fixed[32:34]))

		varLen := nameLen + extraLen
		if off+46+int64(varLen)+int64(commentLen) > end {
			break
		}
		varBuf := make([]byte, varLen)
		if varLen > 0 {
			if n, _ := r.ReadAt(varBuf, off+46); n < varLen {
				break
			}
		}
		name := string(varBuf[:nameLen])
		extra := varBuf[nameLen:]
		if uName, uSize := parseZIPExtraFields(extra, uncompSize == 0xFFFFFFFF); uName != "" || uSize > 0 {
			if uName != "" {
				name = uName
			}
			if uncompSize == 0xFFFFFFFF && uSize > 0 {
				uncompSize = uSize
			}
		}

		idx++
		entries = append(entries, archiveEntry{
			Index:        idx,
			EntryName:    name,
			BlockType:    "zip_cd",
			Flags:        uint64(flags),
			UnpackedSize: uncompSize,
			IsDir:        strings.HasSuffix(name, "/") || strings.HasSuffix(name, `\`),
			ModTime:      dosDateTimeToTime(modDate, modTime),
		})
		off += 46 + int64(nameLen) + int64(extraLen) + int64(commentLen)
	}
	return entries, true
}

func parseZIPLocalHeaders(r io.ReaderAt, fileSize int64, out *archiveScanResult) []archiveEntry {
	var entries []archiveEntry
	var off int64
	idx := 0

	for off+30 <= fileSize {
		if len(entries) >= maxScanEntries {
			out.Truncated = true
			break
		}
		var fixed [30]byte
		if n, _ := r.ReadAt(fixed[:], off); n < 30 {
			break
		}
		if !bytes.Equal(fixed[:4], magicZIPLocal) {
			break
		}
		flags := binary.LittleEndian.Uint16(fixed[6:8])
		modTime := binary.LittleEndian.Uint16(fixed[10:12])
		modDate := binary.LittleEndian.Uint16(fixed[12:14])
		compSize := uint64(binary.LittleEndian.Uint32(fixed[18:22]))
		uncompSize := uint64(binary.LittleEndian.Uint32(fixed[22:26]))
		nameLen := int(binary.LittleEndian.Uint16(fixed[26:28]))
		extraLen := int(binary.LittleEndian.Uint16(fixed[28:30]))

		varLen := nameLen + extraLen
		if off+30+int64(varLen) > fileSize {
			break
		}
		varBuf := make([]byte, varLen)
		if varLen > 0 {
			if n, _ := r.ReadAt(varBuf, off+30); n < varLen {
				break
			}
		}
		name := string(varBuf[:nameLen])
		if uName, uSize := parseZIPExtraFields(varBuf[nameLen:], uncompSize == 0xFFFFFFFF); uName != "" || uSize > 0 {
			if uName != "" {
				name = uName
			}
			if uncompSize == 0xFFFFFFFF && uSize > 0 {
				uncompSize = uSize
			}
		}

		idx++
		entries = append(entries, archiveEntry{
			Index:        idx,
			EntryName:    name,
			BlockType:    "zip_lfh",
			Flags:        uint64(flags),
			UnpackedSize: uncompSize,
			IsDir:        strings.HasSuffix(name, "/") || strings.HasSuffix(name, `\`),
			ModTime:      dosDateTimeToTime(modDate, modTime),
		})

		nextOff := off + 30 + int64(varLen)
		if flags&0x0008 != 0 && compSize == 0 {
			// Streaming data-descriptor entry without known compressed size:
			// stop cleanly rather than scanning gigabytes.
			break
		}
		if compSize > uint64(fileSize-nextOff) {
			break
		}
		nextOff += int64(compSize)
		if nextOff <= off {
			break
		}
		off = nextOff
	}
	return entries
}

func parseZIPExtraFields(extra []byte, wantZip64Size bool) (unicodeName string, zip64UncompSize uint64) {
	pos := 0
	for pos+4 <= len(extra) {
		tag := binary.LittleEndian.Uint16(extra[pos : pos+2])
		sz := int(binary.LittleEndian.Uint16(extra[pos+2 : pos+4]))
		pos += 4
		if pos+sz > len(extra) {
			break
		}
		body := extra[pos : pos+sz]
		pos += sz
		switch tag {
		case 0x7075: // Info-ZIP Unicode Path Extra Field
			if len(body) > 5 && body[0] == 1 {
				unicodeName = string(body[5:])
			}
		case 0x0001: // ZIP64 Extended Information
			if wantZip64Size && len(body) >= 8 {
				zip64UncompSize = binary.LittleEndian.Uint64(body[:8])
			}
		}
	}
	return unicodeName, zip64UncompSize
}

func dosDateTimeToTime(dosDate, dosTime uint16) time.Time {
	if dosDate == 0 {
		return time.Time{}
	}
	day := int(dosDate & 0x1F)
	month := time.Month((dosDate >> 5) & 0x0F)
	year := int((dosDate>>9)&0x7F) + 1980
	sec := int((dosTime & 0x1F) * 2)
	min := int((dosTime >> 5) & 0x3F)
	hour := int((dosTime >> 11) & 0x1F)
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59 {
		return time.Time{}
	}
	return time.Date(year, month, day, hour, min, sec, 0, time.UTC)
}
