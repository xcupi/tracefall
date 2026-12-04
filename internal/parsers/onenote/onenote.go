// Package onenote parses Microsoft OneNote (.one, .onetoc2 / MS-ONESTORE)
// containers, carving embedded FileDataStoreObject attachments, sniffing their
// true file types, scanning for script/execution indicators, and detecting
// Unicode filename spoofing (RLO U+202E, LRO U+202D, zero-width characters).
//
// Parsing is strictly single-file, read-only, and bounded.
package onenote

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName = "onenote@1"

	maxFileBytes     = 32 << 20 // 32 MiB bounded file read
	maxCarvedObjects = 64
	maxPreviewBytes  = 256
	maxFieldLen      = 1024
	maxRawBytes      = 16 << 10
	maxURLs          = 16
	fdsHeaderLen     = 36
)

var (
	// ErrInvalidOneNote indicates the file is not a valid MS-ONESTORE container.
	ErrInvalidOneNote = errors.New("onenote: invalid MS-ONESTORE container")
	// ErrTooLarge indicates the file exceeds the 32 MiB bounded read ceiling.
	ErrTooLarge = errors.New("onenote: file exceeds maximum allowed size")
)

var (
	// MS-ONESTORE .one section file header GUID: {7B5C52E4-D88C-4DA7-AEB1-5378D02996D3}
	oneNoteHeaderGUID = []byte{
		0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D,
		0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3,
	}
	// MS-ONESTORE .onetoc2 table-of-contents GUID: {43FF2FA1-EFD9-4C76-9EE2-10EA5722765F}
	oneNoteTOCGUID = []byte{
		0xA1, 0x2F, 0xFF, 0x43, 0xD9, 0xEF, 0x76, 0x4C,
		0x9E, 0xE2, 0x10, 0xEA, 0x57, 0x22, 0x76, 0x5F,
	}
	// FileDataStoreObject header GUID: {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}
	fdsHeaderGUID = []byte{
		0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45,
		0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC,
	}
	// FileDataStoreObject footer GUID: {71FBA722-0F79-4A0B-BB13-899256426B24}
	fdsFooterGUID = []byte{
		0x22, 0xA7, 0xFB, 0x71, 0x79, 0x0F, 0x0B, 0x4A,
		0xBB, 0x13, 0x89, 0x92, 0x56, 0x42, 0x6B, 0x24,
	}
)

type namedPattern struct {
	name string
	re   *regexp.Regexp
}

var scriptIndicatorPatterns = []namedPattern{
	{"powershell", regexp.MustCompile(`(?i)\bpowershell(?:\.exe)?\b`)},
	{"cmd.exe", regexp.MustCompile(`(?i)\bcmd(?:\.exe)?\b`)},
	{"wscript", regexp.MustCompile(`(?i)\bwscript(?:\.exe)?\b`)},
	{"cscript", regexp.MustCompile(`(?i)\bcscript(?:\.exe)?\b`)},
	{"mshta", regexp.MustCompile(`(?i)\bmshta(?:\.exe)?\b`)},
	{"rundll32", regexp.MustCompile(`(?i)\brundll32(?:\.exe)?\b`)},
	{"http://", regexp.MustCompile(`(?i)http://`)},
	{"https://", regexp.MustCompile(`(?i)https://`)},
	{"ActiveXObject", regexp.MustCompile(`(?i)\bActiveXObject\b`)},
	{"WScript.Shell", regexp.MustCompile(`(?i)WScript\.Shell`)},
	{"CreateObject", regexp.MustCompile(`(?i)\bCreateObject\b`)},
}

var (
	reURL        = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\]\)\}]{4,512}`)
	reHTAHTML    = regexp.MustCompile(`(?i)(?:<hta:application|<html\b|<!doctype\s+html|<script\b|<body\b|<head\b)`)
	reBatch      = regexp.MustCompile(`(?im)(?:^\s*@echo\s+(?:off|on)\b|^\s*@echo\b|\bcmd(?:\.exe)?\s+/[ck]\b|^\s*setlocal\b|^\s*goto\s*:|\bstart\s+/b\b)`)
	rePowerShell = regexp.MustCompile(`(?i)(?:\bInvoke-Expression\b|\bInvoke-WebRequest\b|\bNew-Object\b|\bStart-Process\b|\bFromBase64String\b|\$env:|-[Ee]xecution[Pp]olicy|-[Ee]ncoded[Cc]ommand|-[Ww]indow[Ss]tyle|\bIEX\s*\()`)
	reVBSJS      = regexp.MustCompile(`(?i)(?:\bCreateObject\s*\(|WScript\.Shell|\bActiveXObject\b|\bOn\s+Error\s+Resume\s+Next\b|\bWScript\.CreateObject\b|\bDim\s+[A-Za-z_]\w*)`)
)

var knownFilenameExts = map[string]bool{
	".hta": true, ".bat": true, ".cmd": true, ".ps1": true,
	".vbs": true, ".vbe": true, ".js": true, ".jse": true,
	".wsf": true, ".wsh": true, ".exe": true, ".dll": true,
	".scr": true, ".pif": true, ".lnk": true, ".msi": true,
	".com": true, ".chm": true, ".jar": true, ".py": true,
	".pdf": true, ".doc": true, ".docx": true, ".docm": true,
	".xls": true, ".xlsx": true, ".xlsm": true, ".ppt": true,
	".pptx": true, ".zip": true, ".rar": true, ".7z": true,
	".iso": true, ".img": true, ".png": true, ".jpg": true,
	".jpeg": true, ".gif": true, ".bmp": true, ".txt": true,
	".csv": true, ".rtf": true, ".one": true, ".msc": true,
}

var execOrScriptExts = map[string]bool{
	".hta": true, ".bat": true, ".cmd": true, ".ps1": true,
	".vbs": true, ".vbe": true, ".js": true, ".jse": true,
	".wsf": true, ".wsh": true, ".exe": true, ".dll": true,
	".scr": true, ".pif": true, ".lnk": true, ".msi": true,
	".com": true, ".chm": true, ".jar": true, ".msc": true,
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer for Microsoft OneNote (.one, .onetoc2) files.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ArtifactParser   = (*Parser)(nil)
)

// New returns a new onenote@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactOneNoteDocument }

// Detect matches .one and .onetoc2 extensions case-insensitively.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	return strings.HasSuffix(base, ".one") || strings.HasSuffix(base, ".onetoc2")
}

// ConfirmContent checks for the MS-ONESTORE header GUID, TOC GUID, or an
// embedded FileDataStoreObject header GUID.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) < 16 {
		return false
	}
	if bytes.HasPrefix(header, oneNoteHeaderGUID) || bytes.HasPrefix(header, oneNoteTOCGUID) {
		return true
	}
	return bytes.Contains(header, oneNoteHeaderGUID) || bytes.Contains(header, fdsHeaderGUID)
}

// Parse parses absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads a single OneNote container in bounded read-only mode
// and emits one model.EventOneNoteAttachment per carved FileDataStoreObject.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	logicalPath := ctx.EvidencePath
	if logicalPath == "" {
		logicalPath = filepath.ToSlash(absPath)
	}

	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.IsDir() {
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrInvalidOneNote)
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes exceeds %d byte cap", ErrTooLarge, st.Size(), maxFileBytes)
	}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{}}, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{RecordsFailed: 1}}, err
	}
	if int64(len(raw)) > maxFileBytes {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{RecordsFailed: 1}}, fmt.Errorf("%w: exceeds %d bytes", ErrTooLarge, maxFileBytes)
	}

	user := normalize.UserFromEvidencePath(ctx.EvidencePath)
	return parseBytes(raw, logicalPath, user)
}

type carvedObject struct {
	index          int
	offset         int
	data           []byte
	footerVerified bool
}

type embeddedFilename struct {
	raw        string
	escaped    string
	ext        string
	offset     int
	hasSpoof   bool
	spoofCodes []string
}

func parseBytes(data []byte, logicalPath, user string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}

	hasHeader := bytes.HasPrefix(data, oneNoteHeaderGUID) ||
		bytes.HasPrefix(data, oneNoteTOCGUID) ||
		bytes.Contains(data[:min(len(data), 4096)], oneNoteHeaderGUID)
	hasFDS := bytes.Contains(data, fdsHeaderGUID)

	if !hasHeader && !hasFDS {
		cov.RecordsFailed = 1
		return parsers.ParseResult{Coverage: cov}, ErrInvalidOneNote
	}

	objects, limitReached := carveFileDataStoreObjects(data)
	cov.LimitReached = limitReached

	filenames := scanUTF16LEFilenames(data, objects)
	var allSpoofed []string
	var allSpoofCodes []string
	spoofCodeSet := make(map[string]bool)
	for _, fn := range filenames {
		if fn.hasSpoof {
			allSpoofed = append(allSpoofed, fn.escaped)
			for _, c := range fn.spoofCodes {
				spoofCodeSet[c] = true
			}
		}
	}
	allSpoofCodes = sortedKeys(spoofCodeSet)
	docHasSpoofing := len(allSpoofed) > 0

	var res parsers.ParseResult
	res.Coverage = cov

	for _, obj := range objects {
		cov.RecordsRead++

		sum := sha256.Sum256(obj.data)
		shaHex := hex.EncodeToString(sum[:])

		magic := sniffMagic(obj.data)
		indicators, urls, textPreview := extractObjectIndicators(obj.data)
		matchedFN := matchFilenameForObject(obj, magic, filenames)

		isExec := isMagicExecOrScript(magic) || len(indicators) > 0
		if matchedFN != nil && execOrScriptExts[matchedFN.ext] {
			isExec = true
		}

		objSpoofing := false
		if matchedFN != nil {
			objSpoofing = matchedFN.hasSpoof
		} else if docHasSpoofing && (isExec || len(objects) == 1) {
			objSpoofing = true
		}

		preview := textPreview
		if preview == "" && magic != "PNG/JPEG" {
			preview = sanitizePreview(string(obj.data[:min(len(obj.data), maxPreviewBytes*2)]), maxPreviewBytes)
		}

		extra := map[string]string{
			"sha256":                  shaHex,
			"byte_size":               strconv.Itoa(len(obj.data)),
			"magic":                   magic,
			"unicode_spoofing":        strconv.FormatBool(objSpoofing),
			"is_executable_or_script": strconv.FormatBool(isExec),
			"object_index":            strconv.Itoa(obj.index),
			"object_offset":           fmt.Sprintf("0x%x", obj.offset),
			"footer_verified":         strconv.FormatBool(obj.footerVerified),
		}
		if len(indicators) > 0 {
			extra["script_indicators"] = clip(strings.Join(indicators, ","), maxFieldLen)
		}
		if len(urls) > 0 {
			extra["urls"] = clip(strings.Join(urls, ","), maxFieldLen)
		}
		if preview != "" {
			extra["preview"] = clip(preview, maxPreviewBytes)
		}
		if matchedFN != nil {
			extra["attachment_filename"] = clip(matchedFN.escaped, maxFieldLen)
		}
		if objSpoofing && len(allSpoofed) > 0 {
			extra["spoofed_filenames"] = clip(strings.Join(allSpoofed, ","), maxFieldLen)
			if len(allSpoofCodes) > 0 {
				extra["spoofing_codepoints"] = strings.Join(allSpoofCodes, ",")
			}
		}

		ref := fmt.Sprintf("onenote:obj:%d", obj.index)
		ev := model.Event{
			User:            user,
			EventType:       model.EventOneNoteAttachment,
			FilePath:        logicalPath,
			ArtifactType:    model.ArtifactOneNoteDocument,
			SourceReference: ref,
			Parser:          parserName,
			Confidence:      1.0,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"object_index":            obj.index,
			"object_offset":           obj.offset,
			"byte_size":               len(obj.data),
			"sha256":                  shaHex,
			"magic":                   magic,
			"footer_verified":         obj.footerVerified,
			"is_executable_or_script": isExec,
			"unicode_spoofing":        objSpoofing,
			"script_indicators":       indicators,
			"urls":                    urls,
			"preview":                 preview,
		}
		if matchedFN != nil {
			rawObj["attachment_filename"] = matchedFN.escaped
		}
		rawJSON, _ := json.Marshal(rawObj)

		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             clip(string(rawJSON), maxRawBytes),
		})
		cov.Mapped++
		cov.Undated++
	}

	return res, nil
}

// carveFileDataStoreObjects scans data for MS-ONESTORE FileDataStoreObject
// structures (section 2.5.19), validates cbLength against file bounds and
// verifies the footer GUID when present.
func carveFileDataStoreObjects(data []byte) ([]carvedObject, bool) {
	var objects []carvedObject
	limitReached := false
	cursor := 0

	for cursor+fdsHeaderLen <= len(data) {
		rel := bytes.Index(data[cursor:], fdsHeaderGUID)
		if rel < 0 {
			break
		}
		off := cursor + rel
		if off+fdsHeaderLen > len(data) {
			break
		}

		cbLength := binary.LittleEndian.Uint64(data[off+16 : off+24])
		dataStart := off + fdsHeaderLen
		remaining := uint64(len(data) - dataStart)
		if cbLength == 0 || cbLength > remaining || cbLength > maxFileBytes {
			cursor = off + len(fdsHeaderGUID)
			continue
		}

		if len(objects) >= maxCarvedObjects {
			limitReached = true
			break
		}

		dataEnd := dataStart + int(cbLength)
		footerOK, nextPos := checkFDSFooter(data, off, dataEnd, cbLength)

		objects = append(objects, carvedObject{
			index:          len(objects),
			offset:         off,
			data:           data[dataStart:dataEnd],
			footerVerified: footerOK,
		})
		cursor = nextPos
	}

	return objects, limitReached
}

func checkFDSFooter(data []byte, headerOff, dataEnd int, cbLength uint64) (bool, int) {
	// MS-ONESTORE pads FileData to an 8-byte boundary before guidFooter.
	// Check immediate, length-aligned, and struct-aligned offsets.
	padLen := int((8 - (cbLength % 8)) % 8)
	padStruct := int((8 - ((uint64(fdsHeaderLen) + cbLength) % 8)) % 8)

	candidates := []int{dataEnd}
	if padLen > 0 {
		candidates = append(candidates, dataEnd+padLen)
	}
	if padStruct > 0 && padStruct != padLen {
		candidates = append(candidates, dataEnd+padStruct)
	}

	for _, pos := range candidates {
		if pos+len(fdsFooterGUID) <= len(data) && bytes.Equal(data[pos:pos+len(fdsFooterGUID)], fdsFooterGUID) {
			return true, pos + len(fdsFooterGUID)
		}
	}
	return false, dataEnd
}

// ---------------- Magic Sniffing & Script Triage ----------------

func sniffMagic(b []byte) string {
	if len(b) == 0 {
		return "binary"
	}
	// Binary signatures first.
	if len(b) >= 2 && b[0] == 'M' && b[1] == 'Z' && looksLikePE(b) {
		return "PE/MZ"
	}
	if len(b) >= 4 && b[0] == 'P' && b[1] == 'K' && (b[2] == 0x03 && b[3] == 0x04 || b[2] == 0x05 && b[3] == 0x06) {
		return "ZIP"
	}
	if len(b) >= 5 && bytes.HasPrefix(b, []byte("%PDF-")) {
		return "PDF"
	}
	if len(b) >= 8 && bytes.HasPrefix(b, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}) {
		return "PNG/JPEG"
	}
	if len(b) >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF {
		return "PNG/JPEG"
	}

	// Text / script sniffing (handles UTF-8 and UTF-16LE).
	text, isText := decodeTextSample(b, 16384)
	if !isText {
		return "binary"
	}

	switch {
	case reHTAHTML.MatchString(text):
		return "HTA/HTML"
	case rePowerShell.MatchString(text):
		return "PowerShell"
	case reBatch.MatchString(text):
		return "Batch"
	case reVBSJS.MatchString(text):
		return "VBS/JS"
	default:
		return "text"
	}
}

func looksLikePE(b []byte) bool {
	if len(b) < 2 || b[0] != 'M' || b[1] != 'Z' {
		return false
	}
	if len(b) >= 64 {
		peOff := binary.LittleEndian.Uint32(b[60:64])
		if peOff >= 64 && uint64(peOff)+4 <= uint64(len(b)) {
			if bytes.Equal(b[peOff:peOff+4], []byte{'P', 'E', 0x00, 0x00}) {
				return true
			}
		}
	}
	if bytes.Contains(b[:min(len(b), 512)], []byte("This program")) {
		return true
	}
	// Minimal MZ stub or binary payload starting with MZ.
	_, isText := decodeTextSample(b, 256)
	return !isText
}

func isMagicExecOrScript(magic string) bool {
	switch magic {
	case "PE/MZ", "HTA/HTML", "Batch", "PowerShell", "VBS/JS":
		return true
	default:
		return false
	}
}

func extractObjectIndicators(b []byte) (indicators []string, urls []string, preview string) {
	sample := b
	if len(sample) > 1<<20 {
		sample = sample[:1<<20]
	}

	text, isText := decodeTextSample(sample, len(sample))
	var searchText string
	if isText {
		searchText = text
		preview = sanitizePreview(text, maxPreviewBytes)
	} else {
		// Still check embedded ASCII/UTF-16LE strings inside binaries (e.g., PE/LNK).
		parts := extractPrintableASCII(sample, 6)
		parts = append(parts, extractPrintableUTF16LEBasic(sample, 6)...)
		searchText = strings.Join(parts, "\n")
	}

	if searchText == "" {
		return nil, nil, preview
	}

	indSet := make(map[string]bool)
	for _, p := range scriptIndicatorPatterns {
		if p.re.MatchString(searchText) {
			indSet[p.name] = true
		}
	}

	urlSet := make(map[string]bool)
	for _, u := range reURL.FindAllString(searchText, maxURLs) {
		u = strings.TrimRight(u, ".,;:\"')")
		if u != "" && len(urlSet) < maxURLs {
			urlSet[u] = true
		}
	}

	return sortedKeys(indSet), sortedKeys(urlSet), preview
}

func decodeTextSample(b []byte, limit int) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	if len(b) > limit {
		b = b[:limit]
	}
	// UTF-16LE BOM or NUL-interleaved ASCII text.
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		s := decodeUTF16LE(b[2:])
		return s, isMostlyPrintableText(s)
	}
	if looksLikeUTF16LEText(b) {
		s := decodeUTF16LE(b)
		return s, isMostlyPrintableText(s)
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	if bytes.IndexByte(b, 0x00) >= 0 {
		return "", false
	}
	s := string(b)
	return s, isMostlyPrintableText(s)
}

func looksLikeUTF16LEText(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	sample := b
	if len(sample) > 256 {
		sample = sample[:256]
	}
	n := len(sample) / 2
	zeros := 0
	for i := 0; i < n; i++ {
		if sample[i*2+1] == 0x00 && (sample[i*2] == '\r' || sample[i*2] == '\n' || sample[i*2] == '\t' || (sample[i*2] >= 0x20 && sample[i*2] <= 0x7E)) {
			zeros++
		}
	}
	return float64(zeros)/float64(n) >= 0.75
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	units := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		units = append(units, binary.LittleEndian.Uint16(b[i*2:i*2+2]))
	}
	return string(utf16.Decode(units))
}

func isMostlyPrintableText(s string) bool {
	if len(s) == 0 {
		return false
	}
	printable := 0
	total := 0
	for _, r := range s {
		total++
		if r == '\r' || r == '\n' || r == '\t' || unicode.IsPrint(r) {
			printable++
		}
	}
	return total > 0 && float64(printable)/float64(total) >= 0.85
}

// ---------------- UTF-16LE Filename & Unicode Spoofing Scanner ----------------

func isSpoofingRune(r rune) bool {
	switch r {
	case '\u202E', // RLO
		'\u202D', // LRO
		'\u202A', // LRE
		'\u202B', // RLE
		'\u202C', // PDF
		'\u2066', // LRI
		'\u2067', // RLI
		'\u2068', // FSI
		'\u2069', // PDI
		'\u200B', // ZWSP
		'\u200C', // ZWNJ
		'\u200D', // ZWJ
		'\uFEFF': // ZWNBSP/BOM embedded in filename
		return true
	default:
		return false
	}
}

func isFilenameASCIIRune(r rune) bool {
	if r < 0x20 || r > 0x7E {
		return false
	}
	switch r {
	case '<', '>', '"', '|', '?', '*':
		return false
	}
	return true
}

func scanUTF16LEFilenames(data []byte, objects []carvedObject) []embeddedFilename {
	seen := make(map[string]bool)
	var out []embeddedFilename

	inObjectBody := func(off int) bool {
		for _, obj := range objects {
			start := obj.offset + fdsHeaderLen
			end := start + len(obj.data)
			if off >= start && off < end {
				return true
			}
		}
		return false
	}

	for parity := 0; parity < 2; parity++ {
		var runes []rune
		runStart := -1

		flush := func() {
			if len(runes) < 5 {
				runes = runes[:0]
				runStart = -1
				return
			}
			raw := strings.TrimSpace(string(runes))
			runes = runes[:0]
			startOff := runStart
			runStart = -1

			if raw == "" || inObjectBody(startOff) {
				return
			}
			fn, ok := parseCandidateFilename(raw, startOff)
			if !ok {
				return
			}
			key := strings.ToLower(fn.escaped)
			if seen[key] {
				return
			}
			seen[key] = true
			out = append(out, fn)
		}

		for i := parity; i+1 < len(data); i += 2 {
			u := binary.LittleEndian.Uint16(data[i : i+2])
			r := rune(u)
			if isFilenameASCIIRune(r) || isSpoofingRune(r) {
				if runStart < 0 {
					runStart = i
				}
				if len(runes) < 260 {
					runes = append(runes, r)
				}
			} else {
				flush()
			}
		}
		flush()
	}

	sort.Slice(out, func(i, j int) bool { return out[i].offset < out[j].offset })
	return out
}

func parseCandidateFilename(raw string, offset int) (embeddedFilename, bool) {
	// Strip leading BOM if it's only at position 0 and not followed by spoofing.
	asciiCount := 0
	var spoofCodes []string
	spoofSet := make(map[string]bool)

	for idx, r := range raw {
		if isSpoofingRune(r) {
			// Ignore standalone leading U+FEFF BOM.
			if r == '\uFEFF' && idx == 0 {
				continue
			}
			code := fmt.Sprintf("U+%04X", r)
			if !spoofSet[code] {
				spoofSet[code] = true
				spoofCodes = append(spoofCodes, code)
			}
		} else if r >= 0x20 && r <= 0x7E {
			asciiCount++
		}
	}
	if asciiCount < 4 {
		return embeddedFilename{}, false
	}

	// Clean base name (last path segment if path separators exist).
	cleaned := strings.TrimPrefix(raw, "\uFEFF")
	base := cleaned
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	base = strings.TrimSpace(base)
	if base == "" {
		return embeddedFilename{}, false
	}

	// Extract extension from ASCII characters after the final dot.
	dot := strings.LastIndexByte(base, '.')
	if dot <= 0 || dot >= len(base)-1 {
		return embeddedFilename{}, false
	}
	extRaw := base[dot:]
	var extClean strings.Builder
	for _, r := range extRaw {
		if r >= 0x20 && r <= 0x7E {
			extClean.WriteRune(unicode.ToLower(r))
		}
	}
	ext := extClean.String()
	if !knownFilenameExts[ext] {
		return embeddedFilename{}, false
	}

	// Reject strings that look like full sentences or scripts rather than filenames.
	if strings.Contains(base, "://") || len(base) > 180 {
		return embeddedFilename{}, false
	}

	sort.Strings(spoofCodes)
	return embeddedFilename{
		raw:        base,
		escaped:    escapeSpoofingRunes(base),
		ext:        ext,
		offset:     offset,
		hasSpoof:   len(spoofCodes) > 0,
		spoofCodes: spoofCodes,
	}, true
}

func escapeSpoofingRunes(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if isSpoofingRune(r) {
			fmt.Fprintf(&sb, "<U+%04X>", r)
		} else {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func matchFilenameForObject(obj carvedObject, magic string, filenames []embeddedFilename) *embeddedFilename {
	if len(filenames) == 0 {
		return nil
	}

	extMatchesMagic := func(ext string) bool {
		switch magic {
		case "HTA/HTML":
			return ext == ".hta"
		case "Batch":
			return ext == ".bat" || ext == ".cmd"
		case "PowerShell":
			return ext == ".ps1"
		case "VBS/JS":
			return ext == ".vbs" || ext == ".vbe" || ext == ".js" || ext == ".jse" || ext == ".wsf" || ext == ".wsh"
		case "PE/MZ":
			return ext == ".exe" || ext == ".dll" || ext == ".scr" || ext == ".com" || ext == ".pif"
		case "ZIP":
			return ext == ".zip" || ext == ".docx" || ext == ".xlsx" || ext == ".pptx" || ext == ".docm" || ext == ".xlsm"
		case "PDF":
			return ext == ".pdf"
		case "PNG/JPEG":
			return ext == ".png" || ext == ".jpg" || ext == ".jpeg"
		case "text":
			return ext == ".txt" || ext == ".csv"
		default:
			return false
		}
	}

	// Prefer a filename whose extension matches the sniffed magic, closest to the object offset.
	var best *embeddedFilename
	bestDist := int(^uint(0) >> 1)
	for i := range filenames {
		fn := &filenames[i]
		if !extMatchesMagic(fn.ext) {
			continue
		}
		dist := obj.offset - fn.offset
		if dist < 0 {
			dist = -dist
		}
		if best == nil || (fn.hasSpoof && !best.hasSpoof) || (fn.hasSpoof == best.hasSpoof && dist < bestDist) {
			best = fn
			bestDist = dist
		}
	}
	return best
}

// ---------------- Helpers ----------------

func extractPrintableASCII(data []byte, minLen int) []string {
	var out []string
	start := -1
	for i, b := range data {
		if b >= 0x20 && b <= 0x7E {
			if start < 0 {
				start = i
			}
		} else {
			if start >= 0 && i-start >= minLen {
				out = append(out, string(data[start:i]))
			}
			start = -1
		}
	}
	if start >= 0 && len(data)-start >= minLen {
		out = append(out, string(data[start:]))
	}
	return out
}

func extractPrintableUTF16LEBasic(data []byte, minLen int) []string {
	var out []string
	var units []uint16
	for i := 0; i+1 < len(data); i += 2 {
		u := binary.LittleEndian.Uint16(data[i : i+2])
		if u >= 0x20 && u <= 0x7E {
			units = append(units, u)
		} else {
			if len(units) >= minLen {
				out = append(out, string(utf16.Decode(units)))
			}
			units = units[:0]
		}
	}
	if len(units) >= minLen {
		out = append(out, string(utf16.Decode(units)))
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sanitizePreview(s string, maxBytes int) string {
	var sb strings.Builder
	prevSpace := false
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			if !prevSpace && sb.Len() > 0 {
				sb.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if r < 0x20 || !unicode.IsPrint(r) {
			continue
		}
		if sb.Len()+len(string(r)) > maxBytes {
			break
		}
		sb.WriteRune(r)
		prevSpace = false
	}
	return strings.TrimSpace(sb.String())
}

func clip(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	return s[:maxBytes]
}
