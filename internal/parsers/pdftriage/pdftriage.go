// Package pdftriage implements a pure-Go, bounded static DFIR triage parser
// for PDF documents (pdftriage@1). It extracts document metadata, active and
// high-risk PDF structural keywords (including hex-escaped obfuscated names
// and keywords hidden inside compressed /ObjStm object streams), /Launch
// command targets, inline and FlateDecode-compressed /JavaScript payloads,
// external /URI targets, and /EmbeddedFile payloads with SHA-256 hashes,
// decompressed sizes, and magic-byte classification.
//
// Parsing is strictly single-file, read-only, and memory-bounded against
// oversized files and FlateDecode decompression bombs.
package pdftriage

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"crypto/sha256"
	"encoding/ascii85"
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
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName = "pdftriage@1"

	maxFileBytes             = 32 << 20 // 32 MiB bounded raw file read
	maxStreamDecompressBytes = 2 << 20  // 2 MiB per-stream decompression cap
	maxTotalDecompressBytes  = 8 << 20  // 8 MiB total decompressed bytes per PDF
	maxHeaderSearchBytes     = 1024     // PDF spec: %PDF- header within first 1024 bytes
	maxObjects               = 20000
	maxStreams               = 4096
	maxEmbeddedFiles         = 64
	maxURLs                  = 32
	maxObfuscatedNames       = 32
	maxJSPreviewBytes        = 512
	maxMetaLen               = 256
	maxFieldLen              = 1024
	maxRawBytes              = 16 << 10
	maxParseDepth            = 16
	maxDictEntries           = 512
	maxArrayElems            = 4096
	maxRefHops               = 4
)

// ErrInvalidPDF indicates the input does not contain a valid %PDF- header.
var ErrInvalidPDF = errors.New("pdftriage: invalid PDF document")

var pdfMagic = []byte("%PDF-")

// trackedKeywords maps canonical PDF Name tokens (without leading '/') that are
// relevant for DFIR triage.
var trackedKeywords = map[string]bool{
	"JavaScript":   true,
	"JS":           true,
	"OpenAction":   true,
	"AA":           true,
	"Launch":       true,
	"URI":          true,
	"SubmitForm":   true,
	"GoToR":        true,
	"GoToE":        true,
	"RichMedia":    true,
	"XFA":          true,
	"JBIG2Decode":  true,
	"AcroForm":     true,
	"ObjStm":       true,
	"EmbeddedFile": true,
	"Filespec":     true,
	"Encrypt":      true,
}

// objStmWatchKeywords are high-signal keywords reported specifically when
// uncovered inside a decompressed /ObjStm object stream.
var objStmWatchKeywords = map[string]bool{
	"JavaScript":   true,
	"JS":           true,
	"OpenAction":   true,
	"AA":           true,
	"Launch":       true,
	"URI":          true,
	"SubmitForm":   true,
	"GoToR":        true,
	"GoToE":        true,
	"RichMedia":    true,
	"XFA":          true,
	"EmbeddedFile": true,
}

type namedPattern struct {
	name string
	re   *regexp.Regexp
}

var suspiciousJSAPIPatterns = []namedPattern{
	{"app.launchURL", regexp.MustCompile(`(?i)\bapp\.launchURL\b`)},
	{"exportDataObject", regexp.MustCompile(`(?i)\bexportDataObject\b`)},
	{"this.submitForm", regexp.MustCompile(`(?i)(?:\bthis\.submitForm\b|\bsubmitForm\s*\()`)},
	{"eval(", regexp.MustCompile(`(?i)\beval\s*\(`)},
	{"unescape(", regexp.MustCompile(`(?i)\bunescape\s*\(`)},
	{"util.printf", regexp.MustCompile(`(?i)\butil\.printf\b`)},
	{"Collab.", regexp.MustCompile(`(?i)\bCollab\.[A-Za-z_]`)},
	{"spell.customDictionaryOpen", regexp.MustCompile(`(?i)\bspell\.customDictionaryOpen\b`)},
	{"ActiveXObject", regexp.MustCompile(`(?i)\bActiveXObject\b`)},
	{"WScript.Shell", regexp.MustCompile(`(?i)\bWScript\.Shell\b`)},
	{"powershell", regexp.MustCompile(`(?i)\bpowershell(?:\.exe)?\b`)},
	{"cmd.exe", regexp.MustCompile(`(?i)(?:\bcmd\.exe\b|\bcmd\s+/[ck]\b)`)},
	{"mshta", regexp.MustCompile(`(?i)\bmshta(?:\.exe)?\b`)},
}

var (
	reURL = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\]\)\}]{4,512}`)

	reScriptIndicator = regexp.MustCompile(`(?i)(?:^\s*#!|\bpowershell(?:\.exe)?\b|\bInvoke-Expression\b|\bInvoke-WebRequest\b|\bIEX\s*\(|\bNew-Object\b|\bStart-Process\b|-[Ee]ncoded[Cc]ommand|\$env:|\bWScript\.Shell\b|\bCreateObject\s*\(|\bActiveXObject\b|\beval\s*\(|^\s*@echo\s+(?:off|on)\b|\bcmd(?:\.exe)?\s+/[ck]\b|<hta:application|<script\b)`)

	benignSchemaURLSubstrings = []string{
		"ns.adobe.com/",
		"www.w3.org/",
		"://w3.org/",
		"purl.org/",
		"schemas.openxmlformats.org/",
		"schemas.microsoft.com/",
		"www.xml.org/",
		"ns.useplus.org/",
		"iptc.org/std/",
		"www.aiim.org/pdfa/",
		"pdfa.org/",
		"creativecommons.org/ns",
	}

	scriptExtensions = map[string]bool{
		".ps1": true, ".psm1": true, ".vbs": true, ".vbe": true,
		".js": true, ".jse": true, ".bat": true, ".cmd": true,
		".hta": true, ".wsf": true, ".wsh": true, ".sh": true,
		".bash": true, ".py": true,
	}
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, and parsers.ContentConfirmer for PDF documents.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ArtifactParser   = (*Parser)(nil)
)

// New returns a new pdftriage@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactPDFDocument }

// Detect matches .pdf filenames case-insensitively.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	return path.Ext(base) == ".pdf"
}

// DetectContent reports whether header contains a %PDF- signature within the
// first 1024 bytes (per ISO 32000-1 §7.5.2).
func (Parser) DetectContent(header []byte) bool {
	return hasPDFHeader(header)
}

// ConfirmContent verifies that header contains a %PDF- signature within the
// first 1024 bytes.
func (Parser) ConfirmContent(header []byte) bool {
	return hasPDFHeader(header)
}

func hasPDFHeader(header []byte) bool {
	if len(header) < len(pdfMagic) {
		return false
	}
	n := len(header)
	if n > maxHeaderSearchBytes {
		n = maxHeaderSearchBytes
	}
	return bytes.Index(header[:n], pdfMagic) >= 0
}

// Parse parses absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads a single PDF in bounded read-only mode and emits a
// document_summary EventPDFTriage plus one embedded_file EventPDFTriage per
// extracted embedded file.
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
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrInvalidPDF)
	}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{}}, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	return parseReader(f, st.Size(), maxFileBytes, logicalPath, normalize.UserFromEvidencePath(ctx.EvidencePath))
}

func parseReader(r io.Reader, reportedSize int64, fileCap int64, logicalPath, user string) (parsers.ParseResult, error) {
	if fileCap <= 0 {
		fileCap = maxFileBytes
	}
	raw, err := io.ReadAll(io.LimitReader(r, fileCap+1))
	if err != nil {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{RecordsFailed: 1}}, err
	}
	truncated := false
	if int64(len(raw)) > fileCap {
		raw = raw[:fileCap]
		truncated = true
	} else if reportedSize > fileCap {
		truncated = true
	}
	if reportedSize <= 0 {
		reportedSize = int64(len(raw))
	}
	return parseBytes(raw, reportedSize, truncated, logicalPath, user)
}

// ---------------- Core PDF Parsing & Triage ----------------

type pdfObject struct {
	num        int
	gen        int
	bodyBytes  []byte
	hasStream  bool
	streamData []byte
	fromObjStm bool
	val        pdfVal
	valParsed  bool
}

type byteRange struct {
	start int
	end   int
}

type decompressBudget struct {
	remaining     int
	streamsDone   int
	limitReached  bool
	maxPerStream  int
}

type embeddedFileRecord struct {
	index        int
	objNum       int
	filename     string
	ext          string
	sha256       string
	size         int
	magic        string
	filter       string
	truncated    bool
}

type pdfTriageState struct {
	pdfVersion     string
	fileSHA256     string
	fileSize       int64
	truncated      bool

	// Metadata from Info dictionary
	title        string
	author       string
	creator      string
	producer     string
	creationDate string
	modDate      string
	docTimestamp time.Time

	keywordCounts        map[string]int
	objStmHiddenKeywords map[string]bool
	obfuscatedNames      map[string]bool
	suspiciousJSAPIs     map[string]bool
	uris                 map[string]bool
	launchTargets        []string
	launchTargetSet      map[string]bool
	jsSnippets           []string
	jsPreview            string

	embeddedFiles         []embeddedFileRecord
	embeddedLimitReached  bool
	decompressLimitReached bool
}

func parseBytes(data []byte, reportedSize int64, truncated bool, logicalPath, user string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}

	hdrLimit := len(data)
	if hdrLimit > maxHeaderSearchBytes {
		hdrLimit = maxHeaderSearchBytes
	}
	hdrIdx := bytes.Index(data[:hdrLimit], pdfMagic)
	if hdrIdx < 0 {
		cov.RecordsFailed = 1
		return parsers.ParseResult{Coverage: cov}, ErrInvalidPDF
	}

	sum := sha256.Sum256(data)
	st := &pdfTriageState{
		pdfVersion:           extractPDFVersion(data[hdrIdx:]),
		fileSHA256:           hex.EncodeToString(sum[:]),
		fileSize:             reportedSize,
		truncated:            truncated,
		keywordCounts:        make(map[string]int),
		objStmHiddenKeywords: make(map[string]bool),
		obfuscatedNames:      make(map[string]bool),
		suspiciousJSAPIs:     make(map[string]bool),
		uris:                 make(map[string]bool),
		launchTargetSet:      make(map[string]bool),
	}

	if truncated {
		cov.LimitReached = true
		cov.Notes = append(cov.Notes, fmt.Sprintf("file size %d exceeds %d byte cap; triaged bounded prefix", reportedSize, maxFileBytes))
	}

	objects, streamRanges, objLimitReached := extractObjects(data, hdrIdx)
	if objLimitReached {
		cov.LimitReached = true
		cov.Notes = append(cov.Notes, fmt.Sprintf("object count exceeded %d cap", maxObjects))
	}

	// Build object lookup map (keep first seen; later incremental updates overwrite
	// only if valid so latest object wins for reference resolution, while all objects
	// remain in the slice for full triage).
	objByNum := make(map[int]*pdfObject, len(objects))
	for i := range objects {
		obj := &objects[i]
		if obj.num > 0 {
			objByNum[obj.num] = obj
		}
	}

	// Scan all non-stream regions of the raw PDF for Name tokens (handles both
	// structured objects, trailers, and malformed/truncated fragments without double-counting).
	scanNonStreamRegions(data, hdrIdx, streamRanges, st)

	// Extract trailer dictionaries (from `trailer << ... >>` and `/Type /XRef` objects).
	trailers := extractTrailers(data, hdrIdx, streamRanges)

	// Parse each top-level object's primary PDF value/dictionary.
	for i := range objects {
		obj := &objects[i]
		parseObjectValue(obj)
		if obj.val.kind == valDict && obj.val.dictName("Type") == "XRef" {
			trailers = append(trailers, obj.val)
		}
	}

	budget := &decompressBudget{
		remaining:    maxTotalDecompressBytes,
		maxPerStream: maxStreamDecompressBytes,
	}

	// Decompress and parse /ObjStm (PDF 1.5+ compressed object streams).
	var objStmSubObjects []pdfObject
	for i := range objects {
		obj := &objects[i]
		if !obj.hasStream || obj.val.kind != valDict {
			continue
		}
		if obj.val.dictName("Type") != "ObjStm" {
			continue
		}
		decompressed, _, ok := decompressStream(obj, objByNum, budget)
		if !ok || len(decompressed) == 0 {
			continue
		}
		// Token-scan decompressed ObjStm bytes for hidden keywords & obfuscated names.
		scanNamesInSlice(decompressed, st, true)

		subObjs := parseObjStmContents(obj.val, decompressed)
		objStmSubObjects = append(objStmSubObjects, subObjs...)
	}

	// Register ObjStm sub-objects in both allObjects and objByNum.
	allObjects := make([]*pdfObject, 0, len(objects)+len(objStmSubObjects))
	for i := range objects {
		allObjects = append(allObjects, &objects[i])
	}
	for i := range objStmSubObjects {
		sub := &objStmSubObjects[i]
		parseObjectValue(sub)
		allObjects = append(allObjects, sub)
		if sub.num > 0 {
			objByNum[sub.num] = sub
		}
	}

	// Extract Info dictionary metadata and document timestamp.
	extractInfoMetadata(trailers, allObjects, objByNum, st)

	// Walk all parsed objects (top-level + ObjStm) to extract /Launch, /JS, /URI,
	// and /Filespec -> /EmbeddedFile mappings.
	embeddedStreamSeen := make(map[int]bool)
	jsStreamSeen := make(map[int]bool)

	for _, obj := range allObjects {
		if !obj.valParsed {
			continue
		}
		walkValueForIndicators(obj.val, objByNum, budget, st, embeddedStreamSeen, jsStreamSeen, 0)
	}

	// Also catch any standalone /Type /EmbeddedFile streams not referenced via a /Filespec.
	for _, obj := range allObjects {
		if !obj.hasStream || obj.val.kind != valDict {
			continue
		}
		if obj.val.dictName("Type") != "EmbeddedFile" {
			continue
		}
		if obj.num > 0 && embeddedStreamSeen[obj.num] {
			continue
		}
		if obj.num > 0 {
			embeddedStreamSeen[obj.num] = true
		}
		fallbackName := fmt.Sprintf("embedded_obj_%d", obj.num)
		extractEmbeddedFile(obj, fallbackName, objByNum, budget, st)
	}

	if budget.limitReached {
		st.decompressLimitReached = true
		cov.LimitReached = true
		cov.Notes = append(cov.Notes, "stream decompression budget cap reached")
	}
	if st.embeddedLimitReached {
		cov.LimitReached = true
		cov.Notes = append(cov.Notes, fmt.Sprintf("embedded file count exceeded %d cap", maxEmbeddedFiles))
	}

	// Build events: always 1 document_summary + 1 per embedded file.
	var res parsers.ParseResult
	res.Coverage = cov

	sumEv, sumRaw := buildSummaryEvent(st, logicalPath, user)
	res.Events = append(res.Events, sumEv)
	res.Raw = append(res.Raw, sumRaw)
	cov.RecordsRead++
	cov.Mapped++
	if sumEv.Timestamp.IsZero() {
		cov.Undated++
	}

	for _, ef := range st.embeddedFiles {
		efEv, efRaw := buildEmbeddedFileEvent(ef, st, logicalPath, user)
		res.Events = append(res.Events, efEv)
		res.Raw = append(res.Raw, efRaw)
		cov.RecordsRead++
		cov.Mapped++
		if efEv.Timestamp.IsZero() {
			cov.Undated++
		}
	}

	return res, nil
}

func extractPDFVersion(fromHeader []byte) string {
	if len(fromHeader) <= len(pdfMagic) {
		return ""
	}
	rest := fromHeader[len(pdfMagic):]
	end := 0
	for end < len(rest) && end < 16 {
		c := rest[end]
		if (c >= '0' && c <= '9') || c == '.' {
			end++
		} else {
			break
		}
	}
	v := strings.Trim(string(rest[:end]), ".")
	if v == "" {
		return ""
	}
	return v
}

// ---------------- Object & Stream Extraction ----------------

func extractObjects(data []byte, startPos int) ([]pdfObject, []byteRange, bool) {
	var objects []pdfObject
	var streamRanges []byteRange
	limitReached := false

	i := startPos
	n := len(data)

	for i < n {
		// Skip comments outside streams.
		if data[i] == '%' {
			for i < n && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			continue
		}
		// Look for "<num> <gen> obj" at token boundary.
		if data[i] >= '0' && data[i] <= '9' && (i == 0 || isPDFWhitespaceOrDelim(data[i-1])) {
			objNum, genNum, afterObj, ok := matchObjHeader(data, i)
			if ok {
				if len(objects) >= maxObjects {
					limitReached = true
					break
				}
				bodyStart := afterObj
				obj, nextPos, sRange := readOneObject(data, objNum, genNum, bodyStart)
				objects = append(objects, obj)
				if sRange.end > sRange.start {
					streamRanges = append(streamRanges, sRange)
				}
				if nextPos <= i {
					i++
				} else {
					i = nextPos
				}
				continue
			}
		}
		i++
	}

	return objects, streamRanges, limitReached
}

func matchObjHeader(data []byte, pos int) (objNum, genNum, afterObj int, ok bool) {
	n := len(data)
	i := pos

	// Object number (positive integer, up to 10 digits)
	numStart := i
	for i < n && data[i] >= '0' && data[i] <= '9' && i-numStart < 10 {
		i++
	}
	if i == numStart || i >= n || !isPDFWhitespace(data[i]) {
		return 0, 0, 0, false
	}
	num, err := strconv.Atoi(string(data[numStart:i]))
	if err != nil || num < 0 {
		return 0, 0, 0, false
	}

	for i < n && isPDFWhitespace(data[i]) {
		i++
	}

	// Generation number (non-negative integer, up to 6 digits)
	genStart := i
	for i < n && data[i] >= '0' && data[i] <= '9' && i-genStart < 6 {
		i++
	}
	if i == genStart || i >= n || !isPDFWhitespace(data[i]) {
		return 0, 0, 0, false
	}
	gen, err := strconv.Atoi(string(data[genStart:i]))
	if err != nil || gen < 0 {
		return 0, 0, 0, false
	}

	for i < n && isPDFWhitespace(data[i]) {
		i++
	}

	// Literal "obj" followed by whitespace or PDF delimiter or EOF.
	if i+3 > n || data[i] != 'o' || data[i+1] != 'b' || data[i+2] != 'j' {
		return 0, 0, 0, false
	}
	end := i + 3
	if end < n && !isPDFWhitespaceOrDelim(data[end]) {
		return 0, 0, 0, false
	}
	return num, gen, end, true
}

func readOneObject(data []byte, objNum, genNum, bodyStart int) (pdfObject, int, byteRange) {
	n := len(data)
	i := bodyStart
	obj := pdfObject{num: objNum, gen: genNum}

	for i < n {
		c := data[i]
		// Skip comments.
		if c == '%' {
			for i < n && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			continue
		}
		// Skip literal strings (...) with balanced parens and escapes.
		if c == '(' {
			i = skipLiteralString(data, i)
			continue
		}
		// Skip hex strings <...> (not dictionary <<).
		if c == '<' {
			if i+1 < n && data[i+1] == '<' {
				i += 2
				continue
			}
			i = skipHexString(data, i)
			continue
		}
		// Check for "stream" keyword.
		if c == 's' && i+6 <= n && string(data[i:i+6]) == "stream" &&
			(i == bodyStart || isPDFWhitespaceOrDelim(data[i-1])) &&
			isStreamEOLStart(data, i+6) {

			obj.bodyBytes = data[bodyStart:i]
			obj.hasStream = true
			parseObjectValue(&obj)

			streamStart := skipSingleEOL(data, i+6)
			streamEnd, afterEndstream := locateStreamEnd(data, streamStart, &obj)
			obj.streamData = data[streamStart:streamEnd]

			// Advance past endobj if present shortly after endstream.
			nextPos := afterEndstream
			if eo := findNearbyEndobj(data, afterEndstream); eo >= 0 {
				nextPos = eo
			}
			return obj, nextPos, byteRange{start: streamStart, end: streamEnd}
		}
		// Check for "endobj" keyword.
		if c == 'e' && i+6 <= n && string(data[i:i+6]) == "endobj" &&
			(i == bodyStart || isPDFWhitespaceOrDelim(data[i-1])) &&
			(i+6 == n || isPDFWhitespaceOrDelim(data[i+6])) {
			obj.bodyBytes = data[bodyStart:i]
			return obj, i + 6, byteRange{}
		}
		// Guard against missing endobj when next indirect object starts.
		if c >= '0' && c <= '9' && (i == bodyStart || data[i-1] == '\n' || data[i-1] == '\r') {
			if _, _, _, isNext := matchObjHeader(data, i); isNext {
				obj.bodyBytes = data[bodyStart:i]
				return obj, i, byteRange{}
			}
		}
		i++
	}

	// Truncated object at EOF.
	obj.bodyBytes = data[bodyStart:n]
	return obj, n, byteRange{}
}

func isStreamEOLStart(data []byte, pos int) bool {
	// Per spec: stream followed by \r\n or \n (tolerate trailing spaces before EOL or bare \r).
	i := pos
	for i < len(data) && (data[i] == ' ' || data[i] == '\t') {
		i++
	}
	if i >= len(data) {
		return false
	}
	return data[i] == '\n' || data[i] == '\r'
}

func skipSingleEOL(data []byte, pos int) int {
	i := pos
	for i < len(data) && (data[i] == ' ' || data[i] == '\t') {
		i++
	}
	if i < len(data) && data[i] == '\r' {
		i++
		if i < len(data) && data[i] == '\n' {
			i++
		}
		return i
	}
	if i < len(data) && data[i] == '\n' {
		i++
	}
	return i
}

func locateStreamEnd(data []byte, streamStart int, obj *pdfObject) (streamEnd int, afterEndstream int) {
	n := len(data)
	// Fast path: direct integer /Length in object dictionary verified against "endstream".
	if obj.val.kind == valDict {
		if lv, ok := obj.val.dict["Length"]; ok && lv.kind == valInt && lv.intVal >= 0 {
			cand := int64(streamStart) + lv.intVal
			if cand >= int64(streamStart) && cand <= int64(n) {
				p := int(cand)
				// Skip optional whitespace before endstream (up to 16 bytes).
				ws := p
				for ws < n && ws-p < 16 && isPDFWhitespace(data[ws]) {
					ws++
				}
				if ws+9 <= n && string(data[ws:ws+9]) == "endstream" {
					return p, ws + 9
				}
			}
		}
	}

	// Fallback: search for "endstream".
	rel := bytes.Index(data[streamStart:], []byte("endstream"))
	if rel < 0 {
		return n, n
	}
	end := streamStart + rel
	after := end + 9
	// Strip single trailing EOL preceding endstream.
	if end >= streamStart+2 && data[end-2] == '\r' && data[end-1] == '\n' {
		end -= 2
	} else if end >= streamStart+1 && (data[end-1] == '\n' || data[end-1] == '\r') {
		end--
	}
	return end, after
}

func findNearbyEndobj(data []byte, pos int) int {
	n := len(data)
	limit := pos + 64
	if limit > n {
		limit = n
	}
	i := pos
	for i < limit {
		if isPDFWhitespace(data[i]) {
			i++
			continue
		}
		if data[i] == '%' {
			for i < n && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			continue
		}
		if i+6 <= n && string(data[i:i+6]) == "endobj" && (i+6 == n || isPDFWhitespaceOrDelim(data[i+6])) {
			return i + 6
		}
		break
	}
	return -1
}

// ---------------- Trailer & Name Token Scanning ----------------

func scanNonStreamRegions(data []byte, startPos int, streamRanges []byteRange, st *pdfTriageState) {
	cursor := startPos
	for _, sr := range streamRanges {
		if sr.start > cursor {
			scanNamesInSlice(data[cursor:sr.start], st, false)
		}
		if sr.end > cursor {
			cursor = sr.end
		}
	}
	if cursor < len(data) {
		scanNamesInSlice(data[cursor:], st, false)
	}
}

// scanNamesInSlice scans PDF syntax (skipping comments, literal strings, and
// hex strings) for Name tokens (/...), decodes #XX hex escapes, flags
// unnecessary alphanumeric hex escapes as obfuscated_names, and tallies
// trackedKeywords.
func scanNamesInSlice(buf []byte, st *pdfTriageState, fromObjStm bool) {
	n := len(buf)
	i := 0
	for i < n {
		c := buf[i]
		switch c {
		case '%':
			for i < n && buf[i] != '\n' && buf[i] != '\r' {
				i++
			}
		case '(':
			i = skipLiteralString(buf, i)
		case '<':
			if i+1 < n && buf[i+1] == '<' {
				i += 2
			} else {
				i = skipHexString(buf, i)
			}
		case '/':
			rawStart := i
			i++
			nameStart := i
			for i < n && !isPDFWhitespaceOrDelim(buf[i]) {
				i++
			}
			if i == nameStart {
				continue
			}
			rawToken := string(buf[rawStart:i])
			decoded, obf := decodePDFName(buf[nameStart:i])
			if obf && len(st.obfuscatedNames) < maxObfuscatedNames {
				entry := clip(rawToken+"->/"+decoded, 128)
				st.obfuscatedNames[entry] = true
			}
			if trackedKeywords[decoded] {
				st.keywordCounts[decoded]++
				if fromObjStm && objStmWatchKeywords[decoded] {
					st.objStmHiddenKeywords[decoded] = true
				}
			}
		default:
			i++
		}
	}
}

func extractTrailers(data []byte, startPos int, streamRanges []byteRange) []pdfVal {
	var trailers []pdfVal
	scanSeg := func(seg []byte) {
		idx := 0
		for idx < len(seg) {
			rel := bytes.Index(seg[idx:], []byte("trailer"))
			if rel < 0 {
				break
			}
			pos := idx + rel
			after := pos + 7
			if (pos == 0 || isPDFWhitespaceOrDelim(seg[pos-1])) &&
				after < len(seg) && isPDFWhitespaceOrDelim(seg[after]) {
				p := &pdfParser{buf: seg, pos: after}
				v, ok := p.parseValue(0)
				if ok && v.kind == valDict {
					trailers = append(trailers, v)
				}
			}
			idx = after
		}
	}

	cursor := startPos
	for _, sr := range streamRanges {
		if sr.start > cursor {
			scanSeg(data[cursor:sr.start])
		}
		if sr.end > cursor {
			cursor = sr.end
		}
	}
	if cursor < len(data) {
		scanSeg(data[cursor:])
	}
	return trailers
}

// ---------------- Lightweight Bounded PDF Value Parser ----------------

type pdfValKind int

const (
	valNull pdfValKind = iota
	valBool
	valInt
	valReal
	valName
	valString
	valArray
	valDict
	valRef
)

type pdfVal struct {
	kind     pdfValKind
	intVal   int64
	strVal   string
	rawBytes []byte
	refNum   int
	refGen   int
	arr      []pdfVal
	dict     map[string]pdfVal
}

func (v pdfVal) dictName(key string) string {
	if v.kind != valDict {
		return ""
	}
	if child, ok := v.dict[key]; ok && child.kind == valName {
		return child.strVal
	}
	return ""
}

type pdfParser struct {
	buf []byte
	pos int
}

func parseObjectValue(obj *pdfObject) {
	if obj.valParsed {
		return
	}
	obj.valParsed = true
	if len(obj.bodyBytes) == 0 {
		return
	}
	p := &pdfParser{buf: obj.bodyBytes}
	if v, ok := p.parseValue(0); ok {
		obj.val = v
	}
}

func (p *pdfParser) skipWSAndComments() {
	n := len(p.buf)
	for p.pos < n {
		c := p.buf[p.pos]
		if isPDFWhitespace(c) {
			p.pos++
			continue
		}
		if c == '%' {
			for p.pos < n && p.buf[p.pos] != '\n' && p.buf[p.pos] != '\r' {
				p.pos++
			}
			continue
		}
		break
	}
}

func (p *pdfParser) parseValue(depth int) (pdfVal, bool) {
	if depth > maxParseDepth {
		return pdfVal{}, false
	}
	p.skipWSAndComments()
	if p.pos >= len(p.buf) {
		return pdfVal{}, false
	}

	c := p.buf[p.pos]
	switch c {
	case '<':
		if p.pos+1 < len(p.buf) && p.buf[p.pos+1] == '<' {
			return p.parseDict(depth + 1)
		}
		return p.parseHexString()
	case '[':
		return p.parseArray(depth + 1)
	case '(':
		return p.parseLiteralString()
	case '/':
		return p.parseName()
	case ']', '>':
		return pdfVal{}, false
	default:
		return p.parseAtomOrRef()
	}
}

func (p *pdfParser) parseDict(depth int) (pdfVal, bool) {
	if p.pos+2 > len(p.buf) || p.buf[p.pos] != '<' || p.buf[p.pos+1] != '<' {
		return pdfVal{}, false
	}
	p.pos += 2
	d := make(map[string]pdfVal)

	for len(d) < maxDictEntries {
		p.skipWSAndComments()
		if p.pos >= len(p.buf) {
			break
		}
		if p.pos+1 < len(p.buf) && p.buf[p.pos] == '>' && p.buf[p.pos+1] == '>' {
			p.pos += 2
			break
		}
		if p.buf[p.pos] != '/' {
			// Skip unexpected token to recover gracefully on malformed dicts.
			p.skipToken()
			continue
		}
		kVal, ok := p.parseName()
		if !ok {
			break
		}
		v, ok := p.parseValue(depth)
		if !ok {
			break
		}
		d[kVal.strVal] = v
	}

	return pdfVal{kind: valDict, dict: d}, true
}

func (p *pdfParser) parseArray(depth int) (pdfVal, bool) {
	if p.pos >= len(p.buf) || p.buf[p.pos] != '[' {
		return pdfVal{}, false
	}
	p.pos++
	var arr []pdfVal

	for len(arr) < maxArrayElems {
		p.skipWSAndComments()
		if p.pos >= len(p.buf) {
			break
		}
		if p.buf[p.pos] == ']' {
			p.pos++
			break
		}
		before := p.pos
		v, ok := p.parseValue(depth)
		if !ok {
			if p.pos == before {
				p.pos++
			}
			continue
		}
		arr = append(arr, v)
	}

	return pdfVal{kind: valArray, arr: arr}, true
}

func (p *pdfParser) parseName() (pdfVal, bool) {
	if p.pos >= len(p.buf) || p.buf[p.pos] != '/' {
		return pdfVal{}, false
	}
	p.pos++
	start := p.pos
	for p.pos < len(p.buf) && !isPDFWhitespaceOrDelim(p.buf[p.pos]) {
		p.pos++
	}
	decoded, _ := decodePDFName(p.buf[start:p.pos])
	return pdfVal{kind: valName, strVal: decoded}, true
}

func (p *pdfParser) parseLiteralString() (pdfVal, bool) {
	if p.pos >= len(p.buf) || p.buf[p.pos] != '(' {
		return pdfVal{}, false
	}
	p.pos++
	var out []byte
	depth := 1
	n := len(p.buf)

	for p.pos < n && depth > 0 {
		c := p.buf[p.pos]
		p.pos++
		switch c {
		case '\\':
			if p.pos >= n {
				break
			}
			esc := p.buf[p.pos]
			p.pos++
			switch esc {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case '(', ')', '\\':
				out = append(out, esc)
			case '\r':
				if p.pos < n && p.buf[p.pos] == '\n' {
					p.pos++
				}
			case '\n':
				// line continuation
			default:
				if esc >= '0' && esc <= '7' {
					val := int(esc - '0')
					for k := 0; k < 2 && p.pos < n && p.buf[p.pos] >= '0' && p.buf[p.pos] <= '7'; k++ {
						val = val*8 + int(p.buf[p.pos]-'0')
						p.pos++
					}
					out = append(out, byte(val&0xFF))
				} else {
					out = append(out, esc)
				}
			}
		case '(':
			depth++
			out = append(out, c)
		case ')':
			depth--
			if depth > 0 {
				out = append(out, c)
			}
		default:
			out = append(out, c)
		}
		if len(out) >= maxStreamDecompressBytes {
			// Skip remainder of oversized string.
			for p.pos < n && depth > 0 {
				ch := p.buf[p.pos]
				p.pos++
				if ch == '\\' && p.pos < n {
					p.pos++
				} else if ch == '(' {
					depth++
				} else if ch == ')' {
					depth--
				}
			}
			break
		}
	}

	return pdfVal{kind: valString, rawBytes: out, strVal: decodePDFTextBytes(out)}, true
}

func (p *pdfParser) parseHexString() (pdfVal, bool) {
	if p.pos >= len(p.buf) || p.buf[p.pos] != '<' {
		return pdfVal{}, false
	}
	p.pos++
	var hexDigits []byte
	for p.pos < len(p.buf) {
		c := p.buf[p.pos]
		p.pos++
		if c == '>' {
			break
		}
		if isPDFWhitespace(c) {
			continue
		}
		if isHexDigit(c) && len(hexDigits) < maxStreamDecompressBytes*2 {
			hexDigits = append(hexDigits, c)
		}
	}
	if len(hexDigits)%2 == 1 {
		hexDigits = append(hexDigits, '0')
	}
	out := make([]byte, len(hexDigits)/2)
	_, _ = hex.Decode(out, hexDigits)
	return pdfVal{kind: valString, rawBytes: out, strVal: decodePDFTextBytes(out)}, true
}

func (p *pdfParser) parseAtomOrRef() (pdfVal, bool) {
	start := p.pos
	for p.pos < len(p.buf) && !isPDFWhitespaceOrDelim(p.buf[p.pos]) {
		p.pos++
	}
	if p.pos == start {
		return pdfVal{}, false
	}
	tok := string(p.buf[start:p.pos])
	switch tok {
	case "true", "false":
		return pdfVal{kind: valBool, strVal: tok}, true
	case "null":
		return pdfVal{kind: valNull}, true
	}

	if iv, err := strconv.ParseInt(tok, 10, 64); err == nil {
		// Check for indirect reference "N G R".
		saved := p.pos
		p.skipWSAndComments()
		gStart := p.pos
		for p.pos < len(p.buf) && p.buf[p.pos] >= '0' && p.buf[p.pos] <= '9' {
			p.pos++
		}
		if p.pos > gStart {
			if gv, gerr := strconv.Atoi(string(p.buf[gStart:p.pos])); gerr == nil {
				p.skipWSAndComments()
				if p.pos < len(p.buf) && p.buf[p.pos] == 'R' &&
					(p.pos+1 == len(p.buf) || isPDFWhitespaceOrDelim(p.buf[p.pos+1])) {
					p.pos++
					return pdfVal{kind: valRef, refNum: int(iv), refGen: gv}, true
				}
			}
		}
		p.pos = saved
		return pdfVal{kind: valInt, intVal: iv}, true
	}

	if _, err := strconv.ParseFloat(tok, 64); err == nil {
		return pdfVal{kind: valReal, strVal: tok}, true
	}

	return pdfVal{kind: valName, strVal: tok}, true
}

func (p *pdfParser) skipToken() {
	if p.pos >= len(p.buf) {
		return
	}
	c := p.buf[p.pos]
	switch c {
	case '(':
		p.pos = skipLiteralString(p.buf, p.pos)
	case '<':
		if p.pos+1 < len(p.buf) && p.buf[p.pos+1] == '<' {
			p.pos += 2
		} else {
			p.pos = skipHexString(p.buf, p.pos)
		}
	case '>', '[', ']', '{', '}':
		p.pos++
	default:
		for p.pos < len(p.buf) && !isPDFWhitespaceOrDelim(p.buf[p.pos]) {
			p.pos++
		}
	}
}

func skipLiteralString(buf []byte, pos int) int {
	n := len(buf)
	if pos >= n || buf[pos] != '(' {
		return pos
	}
	i := pos + 1
	depth := 1
	for i < n && depth > 0 {
		c := buf[i]
		i++
		if c == '\\' && i < n {
			i++
		} else if c == '(' {
			depth++
		} else if c == ')' {
			depth--
		}
	}
	return i
}

func skipHexString(buf []byte, pos int) int {
	n := len(buf)
	if pos >= n || buf[pos] != '<' {
		return pos
	}
	i := pos + 1
	for i < n {
		c := buf[i]
		i++
		if c == '>' {
			break
		}
	}
	return i
}

// decodePDFName unescapes #XX hex sequences in a PDF Name token (without
// leading '/') and reports whether any unnecessary alphanumeric escape was used.
func decodePDFName(raw []byte) (string, bool) {
	if bytes.IndexByte(raw, '#') < 0 {
		return string(raw), false
	}
	var sb strings.Builder
	sb.Grow(len(raw))
	obfuscated := false
	for i := 0; i < len(raw); i++ {
		if raw[i] == '#' && i+2 < len(raw) && isHexDigit(raw[i+1]) && isHexDigit(raw[i+2]) {
			b := (hexVal(raw[i+1]) << 4) | hexVal(raw[i+2])
			sb.WriteByte(b)
			if isUnnecessaryNameEscape(b) {
				obfuscated = true
			}
			i += 2
		} else {
			sb.WriteByte(raw[i])
		}
	}
	return sb.String(), obfuscated
}

func isUnnecessaryNameEscape(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-' || b == '.'
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	default:
		return 0
	}
}

func isPDFWhitespace(c byte) bool {
	return c == 0x00 || c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' '
}

func isPDFDelimiter(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	default:
		return false
	}
}

func isPDFWhitespaceOrDelim(c byte) bool {
	return isPDFWhitespace(c) || isPDFDelimiter(c)
}

func decodePDFTextBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	// UTF-16BE with BOM (standard PDF Unicode text string).
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		return decodeUTF16BE(b[2:])
	}
	// UTF-16LE with BOM (seen in some non-compliant generators).
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		return decodeUTF16LE(b[2:])
	}
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	return string(b)
}

func decodeUTF16BE(b []byte) string {
	n := len(b) / 2
	units := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		units = append(units, binary.BigEndian.Uint16(b[i*2:i*2+2]))
	}
	return string(utf16.Decode(units))
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	units := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		units = append(units, binary.LittleEndian.Uint16(b[i*2:i*2+2]))
	}
	return string(utf16.Decode(units))
}

// ---------------- Reference Resolution & Stream Decompression ----------------

func resolveVal(v pdfVal, objByNum map[int]*pdfObject) (pdfVal, *pdfObject) {
	cur := v
	var lastObj *pdfObject
	for hop := 0; hop < maxRefHops && cur.kind == valRef; hop++ {
		obj, ok := objByNum[cur.refNum]
		if !ok || obj == nil {
			return pdfVal{}, nil
		}
		parseObjectValue(obj)
		lastObj = obj
		cur = obj.val
	}
	return cur, lastObj
}

func extractFilterNames(dict pdfVal, objByNum map[int]*pdfObject) []string {
	if dict.kind != valDict {
		return nil
	}
	fv, ok := dict.dict["Filter"]
	if !ok {
		return nil
	}
	fv, _ = resolveVal(fv, objByNum)
	switch fv.kind {
	case valName:
		if fv.strVal != "" {
			return []string{fv.strVal}
		}
	case valArray:
		out := make([]string, 0, len(fv.arr))
		for _, elem := range fv.arr {
			elem, _ = resolveVal(elem, objByNum)
			if elem.kind == valName && elem.strVal != "" {
				out = append(out, elem.strVal)
			}
		}
		return out
	}
	return nil
}

func decompressStream(obj *pdfObject, objByNum map[int]*pdfObject, budget *decompressBudget) ([]byte, bool, bool) {
	if !obj.hasStream {
		return nil, false, false
	}
	filters := extractFilterNames(obj.val, objByNum)
	if len(filters) == 0 {
		return obj.streamData, false, true
	}

	if budget.streamsDone >= maxStreams {
		budget.limitReached = true
		return nil, true, false
	}
	budget.streamsDone++

	cur := obj.streamData
	anyTruncated := false

	for _, f := range filters {
		switch f {
		case "ASCIIHexDecode", "AHx":
			out, trunc := decodeASCIIHexBounded(cur, budget.maxPerStream)
			cur = out
			if trunc {
				anyTruncated = true
				budget.limitReached = true
			}
		case "ASCII85Decode", "A85":
			out, trunc, ok := decodeASCII85Bounded(cur, budget)
			if !ok {
				return nil, anyTruncated, false
			}
			cur = out
			if trunc {
				anyTruncated = true
			}
		case "FlateDecode", "Fl":
			out, trunc, ok := decodeFlateBounded(cur, budget)
			if !ok {
				return nil, anyTruncated, false
			}
			cur = applyDecodeParmsPredictor(out, obj.val, objByNum)
			if trunc {
				anyTruncated = true
			}
		default:
			// Unsupported binary codec (e.g. DCTDecode/JPXDecode/Crypt).
			return nil, anyTruncated, false
		}
	}

	return cur, anyTruncated, true
}

func decodeASCIIHexBounded(in []byte, limit int) ([]byte, bool) {
	var digits []byte
	truncated := false
	for _, c := range in {
		if c == '>' {
			break
		}
		if isPDFWhitespace(c) {
			continue
		}
		if isHexDigit(c) {
			if len(digits) >= limit*2 {
				truncated = true
				break
			}
			digits = append(digits, c)
		}
	}
	if len(digits)%2 == 1 {
		digits = append(digits, '0')
	}
	out := make([]byte, len(digits)/2)
	_, _ = hex.Decode(out, digits)
	return out, truncated
}

func decodeASCII85Bounded(in []byte, budget *decompressBudget) ([]byte, bool, bool) {
	limit := budget.maxPerStream
	if budget.remaining < limit {
		limit = budget.remaining
	}
	if limit <= 0 {
		budget.limitReached = true
		return nil, true, false
	}

	cleaned := in
	if idx := bytes.Index(cleaned, []byte("~>")); idx >= 0 {
		cleaned = cleaned[:idx]
	}
	dec := ascii85.NewDecoder(bytes.NewReader(cleaned))
	out, err := io.ReadAll(io.LimitReader(dec, int64(limit)+1))
	if err != nil && len(out) == 0 {
		return nil, false, false
	}
	truncated := false
	if len(out) > limit {
		out = out[:limit]
		truncated = true
		budget.limitReached = true
	}
	budget.remaining -= len(out)
	if budget.remaining < 0 {
		budget.remaining = 0
	}
	return out, truncated, true
}

func decodeFlateBounded(in []byte, budget *decompressBudget) ([]byte, bool, bool) {
	limit := budget.maxPerStream
	if budget.remaining < limit {
		limit = budget.remaining
	}
	if limit <= 0 {
		budget.limitReached = true
		return nil, true, false
	}

	readLimited := func(r io.ReadCloser) ([]byte, bool, bool) {
		defer r.Close()
		out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
		if err != nil && len(out) == 0 {
			return nil, false, false
		}
		truncated := false
		if len(out) > limit {
			out = out[:limit]
			truncated = true
			budget.limitReached = true
		}
		budget.remaining -= len(out)
		if budget.remaining < 0 {
			budget.remaining = 0
		}
		return out, truncated, true
	}

	if zr, err := zlib.NewReader(bytes.NewReader(in)); err == nil {
		return readLimited(zr)
	}
	trimmed := bytes.TrimLeft(in, " \t\r\n")
	if len(trimmed) < len(in) {
		if zr, err := zlib.NewReader(bytes.NewReader(trimmed)); err == nil {
			return readLimited(zr)
		}
	}
	// Fallback to raw deflate for non-compliant generators omitting the zlib header.
	fr := flate.NewReader(bytes.NewReader(in))
	return readLimited(fr)
}

func applyDecodeParmsPredictor(data []byte, dict pdfVal, objByNum map[int]*pdfObject) []byte {
	if len(data) == 0 || dict.kind != valDict {
		return data
	}
	dp, ok := dict.dict["DecodeParms"]
	if !ok {
		return data
	}
	dp, _ = resolveVal(dp, objByNum)
	if dp.kind == valArray && len(dp.arr) > 0 {
		dp, _ = resolveVal(dp.arr[0], objByNum)
	}
	if dp.kind != valDict {
		return data
	}
	predVal, ok := dp.dict["Predictor"]
	if !ok || predVal.kind != valInt || predVal.intVal < 10 || predVal.intVal > 15 {
		return data
	}
	cols := 1
	if cv, ok := dp.dict["Columns"]; ok && cv.kind == valInt && cv.intVal > 0 && cv.intVal <= 1<<16 {
		cols = int(cv.intVal)
	}
	colors := 1
	if cv, ok := dp.dict["Colors"]; ok && cv.kind == valInt && cv.intVal > 0 && cv.intVal <= 16 {
		colors = int(cv.intVal)
	}
	bpc := 8
	if cv, ok := dp.dict["BitsPerComponent"]; ok && cv.kind == valInt && (cv.intVal == 1 || cv.intVal == 2 || cv.intVal == 4 || cv.intVal == 8 || cv.intVal == 16) {
		bpc = int(cv.intVal)
	}

	rowBytes := (cols*colors*bpc + 7) / 8
	stride := rowBytes + 1
	if rowBytes <= 0 || stride <= 1 || len(data) < stride {
		return data
	}
	bpp := (colors*bpc + 7) / 8
	if bpp < 1 {
		bpp = 1
	}

	rows := len(data) / stride
	out := make([]byte, 0, rows*rowBytes)
	prev := make([]byte, rowBytes)
	cur := make([]byte, rowBytes)

	for r := 0; r < rows; r++ {
		rowStart := r * stride
		filterType := data[rowStart]
		src := data[rowStart+1 : rowStart+stride]
		switch filterType {
		case 0: // None
			copy(cur, src)
		case 1: // Sub
			for i := 0; i < rowBytes; i++ {
				var left byte
				if i >= bpp {
					left = cur[i-bpp]
				}
				cur[i] = src[i] + left
			}
		case 2: // Up
			for i := 0; i < rowBytes; i++ {
				cur[i] = src[i] + prev[i]
			}
		case 3: // Average
			for i := 0; i < rowBytes; i++ {
				var left int
				if i >= bpp {
					left = int(cur[i-bpp])
				}
				cur[i] = byte(int(src[i]) + (left+int(prev[i]))/2)
			}
		case 4: // Paeth
			for i := 0; i < rowBytes; i++ {
				var left, upLeft byte
				if i >= bpp {
					left = cur[i-bpp]
					upLeft = prev[i-bpp]
				}
				cur[i] = src[i] + paethPredictor(left, prev[i], upLeft)
			}
		default:
			return data
		}
		out = append(out, cur...)
		copy(prev, cur)
	}
	return out
}

func paethPredictor(a, b, c byte) byte {
	ia, ib, ic := int(a), int(b), int(c)
	p := ia + ib - ic
	pa := absInt(p - ia)
	pb := absInt(p - ib)
	pc := absInt(p - ic)
	if pa <= pb && pa <= pc {
		return a
	}
	if pb <= pc {
		return b
	}
	return c
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// ---------------- /ObjStm Sub-Object Extraction ----------------

func parseObjStmContents(dict pdfVal, decompressed []byte) []pdfObject {
	nVal, hasN := dict.dict["N"]
	firstVal, hasFirst := dict.dict["First"]
	if !hasN || !hasFirst || nVal.kind != valInt || firstVal.kind != valInt {
		return []pdfObject{{num: -1, bodyBytes: decompressed, fromObjStm: true}}
	}

	count := int(nVal.intVal)
	first := int(firstVal.intVal)
	if count <= 0 || count > 4096 || first < 0 || first >= len(decompressed) {
		return []pdfObject{{num: -1, bodyBytes: decompressed, fromObjStm: true}}
	}

	headerFields := strings.Fields(string(decompressed[:first]))
	if len(headerFields) < count*2 {
		return []pdfObject{{num: -1, bodyBytes: decompressed, fromObjStm: true}}
	}

	type objEntry struct {
		num int
		off int
	}
	entries := make([]objEntry, 0, count)
	for i := 0; i < count; i++ {
		num, err1 := strconv.Atoi(headerFields[i*2])
		off, err2 := strconv.Atoi(headerFields[i*2+1])
		if err1 != nil || err2 != nil || num <= 0 || off < 0 || first+off > len(decompressed) {
			return []pdfObject{{num: -1, bodyBytes: decompressed, fromObjStm: true}}
		}
		entries = append(entries, objEntry{num: num, off: off})
	}

	out := make([]pdfObject, 0, len(entries))
	for i, e := range entries {
		start := first + e.off
		end := len(decompressed)
		if i+1 < len(entries) {
			nextStart := first + entries[i+1].off
			if nextStart >= start && nextStart <= len(decompressed) {
				end = nextStart
			}
		}
		if start < end {
			out = append(out, pdfObject{
				num:        e.num,
				bodyBytes:  decompressed[start:end],
				fromObjStm: true,
			})
		}
	}
	if len(out) == 0 {
		return []pdfObject{{num: -1, bodyBytes: decompressed, fromObjStm: true}}
	}
	return out
}

// ---------------- Indicator Extraction Walkers ----------------

func walkValueForIndicators(
	v pdfVal,
	objByNum map[int]*pdfObject,
	budget *decompressBudget,
	st *pdfTriageState,
	embeddedStreamSeen map[int]bool,
	jsStreamSeen map[int]bool,
	depth int,
) {
	if depth > maxParseDepth {
		return
	}
	switch v.kind {
	case valArray:
		for _, elem := range v.arr {
			walkValueForIndicators(elem, objByNum, budget, st, embeddedStreamSeen, jsStreamSeen, depth+1)
		}
	case valDict:
		inspectDictForIndicators(v, objByNum, budget, st, embeddedStreamSeen, jsStreamSeen)
		for _, child := range v.dict {
			walkValueForIndicators(child, objByNum, budget, st, embeddedStreamSeen, jsStreamSeen, depth+1)
		}
	}
}

func inspectDictForIndicators(
	d pdfVal,
	objByNum map[int]*pdfObject,
	budget *decompressBudget,
	st *pdfTriageState,
	embeddedStreamSeen map[int]bool,
	jsStreamSeen map[int]bool,
) {
	actionType := d.dictName("S")

	// 1. /URI action or /URI key
	if uv, ok := d.dict["URI"]; ok {
		resolved, _ := resolveVal(uv, objByNum)
		if resolved.kind == valString {
			addFilteredURI(st.uris, resolved.strVal)
		}
	}

	// 2. /Launch action (/S /Launch or /Win dictionary under a Launch action)
	if actionType == "Launch" {
		extractLaunchTargets(d, objByNum, st)
	} else if lv, ok := d.dict["Launch"]; ok {
		resolved, _ := resolveVal(lv, objByNum)
		if resolved.kind == valDict {
			extractLaunchTargets(resolved, objByNum, st)
		} else if resolved.kind == valString {
			st.addLaunchTarget(resolved.strVal)
		}
	}

	// 3. /JS and /JavaScript payloads (inline string or indirect string/stream)
	if jsv, ok := d.dict["JS"]; ok {
		extractJSPayload(jsv, objByNum, budget, st, jsStreamSeen)
	}
	if jsv, ok := d.dict["JavaScript"]; ok {
		// /JavaScript in /Names tree is a dict, not a direct script string; only extract if string or stream ref.
		resolved, targetObj := resolveVal(jsv, objByNum)
		if resolved.kind == valString || (targetObj != nil && targetObj.hasStream) {
			extractJSPayload(jsv, objByNum, budget, st, jsStreamSeen)
		}
	}

	// 4. /Filespec + /EF embedded file streams
	if efv, ok := d.dict["EF"]; ok {
		efDict, _ := resolveVal(efv, objByNum)
		if efDict.kind == valDict {
			filename := extractFilespecName(d, objByNum)
			// Prefer /UF then /F then platform-specific keys.
			efKeys := []string{"UF", "F", "DOS", "Unix", "Mac"}
			for _, k := range efKeys {
				refVal, exists := efDict.dict[k]
				if !exists {
					continue
				}
				_, streamObj := resolveVal(refVal, objByNum)
				if streamObj == nil || !streamObj.hasStream {
					continue
				}
				if streamObj.num > 0 && embeddedStreamSeen[streamObj.num] {
					continue
				}
				if streamObj.num > 0 {
					embeddedStreamSeen[streamObj.num] = true
				}
				name := filename
				if name == "" {
					name = fmt.Sprintf("embedded_obj_%d", streamObj.num)
				}
				extractEmbeddedFile(streamObj, name, objByNum, budget, st)
			}
		}
	}
}

func extractLaunchTargets(d pdfVal, objByNum map[int]*pdfObject, st *pdfTriageState) {
	// Windows-specific launch parameters: /Win << /F (cmd.exe) /P (/c ...) /D (...) >>
	if wv, ok := d.dict["Win"]; ok {
		winDict, _ := resolveVal(wv, objByNum)
		if winDict.kind == valDict {
			fStr := extractStringOrFilespec(winDict.dict["F"], objByNum)
			pStr := extractStringVal(winDict.dict["P"], objByNum)
			target := strings.TrimSpace(fStr)
			if pStr != "" {
				if target != "" {
					target += " " + strings.TrimSpace(pStr)
				} else {
					target = strings.TrimSpace(pStr)
				}
			}
			if target != "" {
				st.addLaunchTarget(target)
			}
		}
	}

	// Generic /F (string or Filespec dictionary)
	if fv, ok := d.dict["F"]; ok {
		if target := extractStringOrFilespec(fv, objByNum); target != "" {
			st.addLaunchTarget(target)
		}
	}

	// /Unix and /Mac launch parameters
	for _, plat := range []string{"Unix", "Mac"} {
		if pv, ok := d.dict[plat]; ok {
			resolved, _ := resolveVal(pv, objByNum)
			if resolved.kind == valString {
				st.addLaunchTarget(resolved.strVal)
			} else if resolved.kind == valDict {
				fStr := extractStringOrFilespec(resolved.dict["F"], objByNum)
				pStr := extractStringVal(resolved.dict["P"], objByNum)
				target := strings.TrimSpace(strings.TrimSpace(fStr) + " " + strings.TrimSpace(pStr))
				if target != "" {
					st.addLaunchTarget(target)
				}
			}
		}
	}
}

func extractStringVal(v pdfVal, objByNum map[int]*pdfObject) string {
	resolved, _ := resolveVal(v, objByNum)
	if resolved.kind == valString {
		return resolved.strVal
	}
	return ""
}

func extractStringOrFilespec(v pdfVal, objByNum map[int]*pdfObject) string {
	resolved, _ := resolveVal(v, objByNum)
	switch resolved.kind {
	case valString:
		return resolved.strVal
	case valDict:
		return extractFilespecName(resolved, objByNum)
	}
	return ""
}

func extractFilespecName(d pdfVal, objByNum map[int]*pdfObject) string {
	for _, k := range []string{"UF", "F", "DOS", "Unix", "Mac"} {
		if v, ok := d.dict[k]; ok {
			if s := extractStringVal(v, objByNum); strings.TrimSpace(s) != "" {
				return sanitizePreview(s, maxMetaLen)
			}
		}
	}
	return ""
}

func (st *pdfTriageState) addLaunchTarget(raw string) {
	cleaned := sanitizePreview(raw, maxFieldLen)
	if cleaned == "" {
		return
	}
	key := strings.ToLower(cleaned)
	if st.launchTargetSet[key] {
		return
	}
	st.launchTargetSet[key] = true
	st.launchTargets = append(st.launchTargets, cleaned)
}

func extractJSPayload(
	v pdfVal,
	objByNum map[int]*pdfObject,
	budget *decompressBudget,
	st *pdfTriageState,
	jsStreamSeen map[int]bool,
) {
	resolved, targetObj := resolveVal(v, objByNum)

	var jsText string
	if resolved.kind == valString {
		jsText = resolved.strVal
	} else if targetObj != nil && targetObj.hasStream {
		if targetObj.num > 0 && jsStreamSeen[targetObj.num] {
			return
		}
		if targetObj.num > 0 {
			jsStreamSeen[targetObj.num] = true
		}
		data, _, ok := decompressStream(targetObj, objByNum, budget)
		if !ok || len(data) == 0 {
			return
		}
		jsText = decodePDFTextBytes(data)
	} else {
		return
	}

	if strings.TrimSpace(jsText) == "" {
		return
	}

	// Scan for suspicious JS APIs.
	for _, pat := range suspiciousJSAPIPatterns {
		if pat.re.MatchString(jsText) {
			st.suspiciousJSAPIs[pat.name] = true
		}
	}

	// Extract any external URLs embedded inside JS.
	for _, u := range reURL.FindAllString(jsText, maxURLs) {
		addFilteredURI(st.uris, u)
	}

	preview := sanitizePreview(jsText, maxJSPreviewBytes)
	if preview != "" {
		if st.jsPreview == "" {
			st.jsPreview = preview
		}
		if len(st.jsSnippets) < 8 {
			st.jsSnippets = append(st.jsSnippets, preview)
		}
	}
}

func extractEmbeddedFile(
	streamObj *pdfObject,
	filename string,
	objByNum map[int]*pdfObject,
	budget *decompressBudget,
	st *pdfTriageState,
) {
	if len(st.embeddedFiles) >= maxEmbeddedFiles {
		st.embeddedLimitReached = true
		return
	}

	filters := extractFilterNames(streamObj.val, objByNum)
	payload, trunc, ok := decompressStream(streamObj, objByNum, budget)
	if !ok {
		// Unsupported codec: fall back to raw stream bytes so analyst still gets hash/size.
		payload = streamObj.streamData
	}

	sum := sha256.Sum256(payload)
	ext := strings.ToLower(path.Ext(strings.ReplaceAll(filename, `\`, "/")))
	magic := classifyEmbeddedMagic(payload, ext)

	rec := embeddedFileRecord{
		index:     len(st.embeddedFiles),
		objNum:    streamObj.num,
		filename:  clip(filename, maxMetaLen),
		ext:       clip(ext, 32),
		sha256:    hex.EncodeToString(sum[:]),
		size:      len(payload),
		magic:     magic,
		filter:    strings.Join(filters, ","),
		truncated: trunc,
	}
	st.embeddedFiles = append(st.embeddedFiles, rec)
}

// ---------------- Metadata & Date Parsing ----------------

func extractInfoMetadata(trailers []pdfVal, allObjects []*pdfObject, objByNum map[int]*pdfObject, st *pdfTriageState) {
	var infoDict pdfVal
	found := false

	// Prefer /Info referenced from a trailer or XRef stream dictionary.
	for i := len(trailers) - 1; i >= 0; i-- {
		if iv, ok := trailers[i].dict["Info"]; ok {
			resolved, _ := resolveVal(iv, objByNum)
			if resolved.kind == valDict {
				infoDict = resolved
				found = true
				break
			}
		}
	}

	// Fallback: locate an Info-like dictionary (no /Type, carries standard Info keys).
	if !found {
		for _, obj := range allObjects {
			if obj.val.kind != valDict {
				continue
			}
			if _, hasType := obj.val.dict["Type"]; hasType {
				continue
			}
			if hasAnyKey(obj.val.dict, "Producer", "Creator", "Author", "Title", "CreationDate", "ModDate") {
				infoDict = obj.val
				found = true
				break
			}
		}
	}

	if !found {
		return
	}

	st.title = sanitizePreview(extractStringVal(infoDict.dict["Title"], objByNum), maxMetaLen)
	st.author = sanitizePreview(extractStringVal(infoDict.dict["Author"], objByNum), maxMetaLen)
	st.creator = sanitizePreview(extractStringVal(infoDict.dict["Creator"], objByNum), maxMetaLen)
	st.producer = sanitizePreview(extractStringVal(infoDict.dict["Producer"], objByNum), maxMetaLen)
	st.creationDate = sanitizePreview(extractStringVal(infoDict.dict["CreationDate"], objByNum), 64)
	st.modDate = sanitizePreview(extractStringVal(infoDict.dict["ModDate"], objByNum), 64)

	if ts, ok := parsePDFDate(st.modDate); ok {
		st.docTimestamp = ts
	} else if ts, ok := parsePDFDate(st.creationDate); ok {
		st.docTimestamp = ts
	}
}

func hasAnyKey(m map[string]pdfVal, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

// parsePDFDate parses ISO 32000-1 §7.9.4 PDF dates: D:YYYYMMDDHHmmSSOHH'mm'.
func parsePDFDate(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if strings.HasPrefix(s, "D:") || strings.HasPrefix(s, "d:") {
		s = s[2:]
	}
	if len(s) < 8 {
		return time.Time{}, false
	}

	parseDigits := func(str string, start, length int) (int, bool) {
		if start+length > len(str) {
			return 0, false
		}
		for i := start; i < start+length; i++ {
			if str[i] < '0' || str[i] > '9' {
				return 0, false
			}
		}
		v, err := strconv.Atoi(str[start : start+length])
		return v, err == nil
	}

	year, ok := parseDigits(s, 0, 4)
	if !ok || year < 1970 || year > 2100 {
		return time.Time{}, false
	}
	month, ok := parseDigits(s, 4, 2)
	if !ok || month < 1 || month > 12 {
		return time.Time{}, false
	}
	day, ok := parseDigits(s, 6, 2)
	if !ok || day < 1 || day > 31 {
		return time.Time{}, false
	}

	hour, minute, sec := 0, 0, 0
	pos := 8
	if h, ok := parseDigits(s, pos, 2); ok {
		if h > 23 {
			return time.Time{}, false
		}
		hour = h
		pos += 2
		if m, ok := parseDigits(s, pos, 2); ok {
			if m > 59 {
				return time.Time{}, false
			}
			minute = m
			pos += 2
			if sc, ok := parseDigits(s, pos, 2); ok {
				if sc > 59 {
					return time.Time{}, false
				}
				sec = sc
				pos += 2
			}
		}
	}

	loc := time.UTC
	if pos < len(s) {
		tzChar := s[pos]
		if tzChar == '+' || tzChar == '-' {
			sign := 1
			if tzChar == '-' {
				sign = -1
			}
			tzRest := strings.ReplaceAll(s[pos+1:], "'", "")
			if tzH, ok := parseDigits(tzRest, 0, 2); ok && tzH <= 23 {
				tzM := 0
				if m, ok := parseDigits(tzRest, 2, 2); ok && m <= 59 {
					tzM = m
				}
				loc = time.FixedZone("", sign*(tzH*3600+tzM*60))
			}
		}
	}

	t := time.Date(year, time.Month(month), day, hour, minute, sec, 0, loc)
	// Reject invalid calendar dates (e.g. Feb 30).
	if t.Year() != year || int(t.Month()) != month || t.Day() != day {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// ---------------- Magic Classification & URI Filtering ----------------

func classifyEmbeddedMagic(b []byte, ext string) string {
	if len(b) == 0 {
		return "Unknown"
	}

	// PE/MZ
	if len(b) >= 2 && b[0] == 'M' && b[1] == 'Z' && looksLikePE(b) {
		return "PE/MZ"
	}

	// ELF
	if len(b) >= 4 && b[0] == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F' {
		return "ELF"
	}

	// Mach-O (32/64-bit, big/little endian, universal fat binary)
	if len(b) >= 4 {
		m := binary.BigEndian.Uint32(b[:4])
		switch m {
		case 0xFEEDFACE, 0xCEFAEDFE, 0xFEEDFACF, 0xCFFAEDFE, 0xCAFEBABE, 0xBEBAFECA:
			return "Mach-O"
		}
	}

	// ZIP/OOXML
	if len(b) >= 4 && b[0] == 'P' && b[1] == 'K' &&
		((b[2] == 0x03 && b[3] == 0x04) || (b[2] == 0x05 && b[3] == 0x06) || (b[2] == 0x07 && b[3] == 0x08)) {
		return "ZIP/OOXML"
	}

	// OLE2 Compound File Binary
	if len(b) >= 8 && bytes.Equal(b[:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}) {
		return "OLE2"
	}

	// PDF
	if hasPDFHeader(b) {
		return "PDF"
	}

	// Windows LNK (HeaderSize 0x0000004C + ShellLink CLSID)
	if len(b) >= 20 &&
		bytes.Equal(b[:4], []byte{0x4C, 0x00, 0x00, 0x00}) &&
		bytes.Equal(b[4:20], []byte{0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}) {
		return "LNK"
	}

	// Script (printable text with script patterns or script extension)
	if text, ok := decodePrintableSample(b, 16384); ok {
		if reScriptIndicator.MatchString(text) || scriptExtensions[ext] {
			return "Script"
		}
	}

	return "Unknown"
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
	if len(b) >= 4 && b[2] == 0x90 && b[3] == 0x00 {
		return true
	}
	sampleLen := len(b)
	if sampleLen > 512 {
		sampleLen = 512
	}
	if bytes.Contains(b[:sampleLen], []byte("This program")) {
		return true
	}
	_, isText := decodePrintableSample(b, 256)
	return !isText
}

func decodePrintableSample(b []byte, limit int) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	if len(b) > limit {
		b = b[:limit]
	}
	var s string
	switch {
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		s = decodeUTF16LE(b[2:])
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		s = decodeUTF16BE(b[2:])
	default:
		b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
		if bytes.IndexByte(b, 0x00) >= 0 {
			return "", false
		}
		s = string(b)
	}
	if len(s) == 0 {
		return "", false
	}
	printable, total := 0, 0
	for _, r := range s {
		total++
		if r == '\r' || r == '\n' || r == '\t' || unicode.IsPrint(r) {
			printable++
		}
	}
	return s, total > 0 && float64(printable)/float64(total) >= 0.85
}

func addFilteredURI(dst map[string]bool, raw string) {
	if len(dst) >= maxURLs {
		return
	}
	u := strings.TrimSpace(raw)
	u = strings.TrimRight(u, ".,;:\"'`)>}")
	if len(u) < 4 {
		return
	}
	lower := strings.ToLower(u)
	for _, benign := range benignSchemaURLSubstrings {
		if strings.Contains(lower, benign) {
			return
		}
	}
	u = sanitizePreview(u, 512)
	if u != "" {
		dst[u] = true
	}
}

// ---------------- Event Builders ----------------

func buildSummaryEvent(st *pdfTriageState, logicalPath, user string) (model.Event, model.RawEvidence) {
	hasJS := st.keywordCounts["JavaScript"] > 0 || st.keywordCounts["JS"] > 0 || st.jsPreview != ""
	hasOpenAction := st.keywordCounts["OpenAction"] > 0 || st.keywordCounts["AA"] > 0
	hasAA := st.keywordCounts["AA"] > 0
	hasLaunch := st.keywordCounts["Launch"] > 0 || len(st.launchTargets) > 0
	hasEmbedded := st.keywordCounts["EmbeddedFile"] > 0 || len(st.embeddedFiles) > 0
	hasXFA := st.keywordCounts["XFA"] > 0
	hasRichMedia := st.keywordCounts["RichMedia"] > 0
	hasSubmitForm := st.keywordCounts["SubmitForm"] > 0
	hasURI := st.keywordCounts["URI"] > 0 || len(st.uris) > 0
	hasGoToR := st.keywordCounts["GoToR"] > 0
	hasGoToE := st.keywordCounts["GoToE"] > 0
	hasJBIG2 := st.keywordCounts["JBIG2Decode"] > 0
	hasAcroForm := st.keywordCounts["AcroForm"] > 0
	hasObjStm := st.keywordCounts["ObjStm"] > 0
	hasEncrypt := st.keywordCounts["Encrypt"] > 0

	extra := map[string]string{
		"record_kind":       "document_summary",
		"pdf_version":       st.pdfVersion,
		"file_sha256":       st.fileSHA256,
		"file_size":         strconv.FormatInt(st.fileSize, 10),
		"has_javascript":    strconv.FormatBool(hasJS),
		"has_open_action":   strconv.FormatBool(hasOpenAction),
		"has_aa":            strconv.FormatBool(hasAA),
		"has_launch":        strconv.FormatBool(hasLaunch),
		"has_embedded_file": strconv.FormatBool(hasEmbedded),
		"has_xfa":           strconv.FormatBool(hasXFA),
		"has_richmedia":     strconv.FormatBool(hasRichMedia),
		"has_submit_form":   strconv.FormatBool(hasSubmitForm),
		"has_uri":           strconv.FormatBool(hasURI),
		"has_gotor":         strconv.FormatBool(hasGoToR),
		"has_gotoe":         strconv.FormatBool(hasGoToE),
		"has_jbig2":         strconv.FormatBool(hasJBIG2),
		"has_acroform":      strconv.FormatBool(hasAcroForm),
		"has_objstm":        strconv.FormatBool(hasObjStm),
		"has_encrypt":       strconv.FormatBool(hasEncrypt),
		"embedded_count":    strconv.Itoa(len(st.embeddedFiles)),
	}

	jsAPIs := sortedKeys(st.suspiciousJSAPIs)
	if len(jsAPIs) > 0 {
		extra["suspicious_js_apis"] = clip(strings.Join(jsAPIs, ","), maxFieldLen)
	}
	uris := sortedKeys(st.uris)
	if len(uris) > 0 {
		extra["uris"] = clip(strings.Join(uris, ","), maxFieldLen)
	}
	launchTarget := ""
	if len(st.launchTargets) > 0 {
		launchTarget = clip(strings.Join(st.launchTargets, " | "), maxFieldLen)
		extra["launch_target"] = launchTarget
	}
	if st.jsPreview != "" {
		extra["js_preview"] = clip(st.jsPreview, maxJSPreviewBytes)
	}
	obfNames := sortedKeys(st.obfuscatedNames)
	if len(obfNames) > 0 {
		extra["obfuscated_names"] = clip(strings.Join(obfNames, ","), maxFieldLen)
	}
	kwSummary := formatKeywordCounts(st.keywordCounts)
	if kwSummary != "" {
		extra["keyword_counts"] = clip(kwSummary, maxFieldLen)
	}
	objStmHidden := sortedKeys(st.objStmHiddenKeywords)
	if len(objStmHidden) > 0 {
		extra["objstm_hidden_keywords"] = clip(strings.Join(objStmHidden, ","), maxFieldLen)
	}

	if st.title != "" {
		extra["pdf_title"] = st.title
	}
	if st.author != "" {
		extra["pdf_author"] = st.author
	}
	if st.creator != "" {
		extra["pdf_creator"] = st.creator
	}
	if st.producer != "" {
		extra["pdf_producer"] = st.producer
	}
	if st.creationDate != "" {
		extra["pdf_creation_date"] = st.creationDate
	}
	if st.modDate != "" {
		extra["pdf_mod_date"] = st.modDate
	}
	if st.truncated {
		extra["truncated"] = "true"
	}
	if st.decompressLimitReached {
		extra["decompress_limit_reached"] = "true"
	}

	base := path.Base(strings.ReplaceAll(logicalPath, `\`, "/"))
	ref := "pdf:summary:" + base

	ev := model.Event{
		Timestamp:       st.docTimestamp,
		User:            user,
		EventType:       model.EventPDFTriage,
		CommandLine:     launchTarget,
		FilePath:        logicalPath,
		ArtifactType:    model.ArtifactPDFDocument,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"record_kind":            "document_summary",
		"pdf_version":            st.pdfVersion,
		"file_sha256":            st.fileSHA256,
		"file_size":              st.fileSize,
		"keyword_counts":         st.keywordCounts,
		"suspicious_js_apis":     jsAPIs,
		"uris":                   uris,
		"launch_targets":         st.launchTargets,
		"js_snippets":            st.jsSnippets,
		"obfuscated_names":       obfNames,
		"objstm_hidden_keywords": objStmHidden,
		"embedded_count":         len(st.embeddedFiles),
		"truncated":              st.truncated,
	}
	rawJSON, _ := json.Marshal(rawObj)

	return ev, model.RawEvidence{
		SourceReference: ref,
		Raw:             clip(string(rawJSON), maxRawBytes),
	}
}

func buildEmbeddedFileEvent(ef embeddedFileRecord, st *pdfTriageState, logicalPath, user string) (model.Event, model.RawEvidence) {
	extra := map[string]string{
		"record_kind":       "embedded_file",
		"embedded_filename": ef.filename,
		"embedded_sha256":   ef.sha256,
		"embedded_size":     strconv.Itoa(ef.size),
		"embedded_magic":    ef.magic,
		"embedded_ext":      ef.ext,
		"file_sha256":       st.fileSHA256,
	}
	if ef.objNum > 0 {
		extra["embedded_object_num"] = strconv.Itoa(ef.objNum)
	}
	if ef.filter != "" {
		extra["embedded_filter"] = ef.filter
	}
	if ef.truncated {
		extra["embedded_truncated"] = "true"
	}

	ref := fmt.Sprintf("pdf:embedded:%d", ef.index)
	ev := model.Event{
		Timestamp:       st.docTimestamp,
		User:            user,
		EventType:       model.EventPDFTriage,
		FilePath:        logicalPath,
		ArtifactType:    model.ArtifactPDFDocument,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"record_kind":       "embedded_file",
		"embedded_index":    ef.index,
		"embedded_obj_num":  ef.objNum,
		"embedded_filename": ef.filename,
		"embedded_ext":      ef.ext,
		"embedded_sha256":   ef.sha256,
		"embedded_size":     ef.size,
		"embedded_magic":    ef.magic,
		"embedded_filter":   ef.filter,
		"truncated":         ef.truncated,
	}
	rawJSON, _ := json.Marshal(rawObj)

	return ev, model.RawEvidence{
		SourceReference: ref,
		Raw:             clip(string(rawJSON), maxRawBytes),
	}
}

// ---------------- Formatting & Sanitization Helpers ----------------

func formatKeywordCounts(counts map[string]int) string {
	if len(counts) == 0 {
		return ""
	}
	keys := make([]string, 0, len(counts))
	for k, v := range counts {
		if v > 0 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	return strings.Join(parts, ",")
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
		if r < 0x20 || r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		if sb.Len()+utf8.RuneLen(r) > maxBytes {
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
