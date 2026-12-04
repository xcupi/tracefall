// Package officedoc parses Microsoft Office OOXML (.docm, .xlsm, .pptm, .dotm,
// .xltm, .docx, .xlsx, .pptx) and legacy OLE2 Compound File Binary (.doc, .xls,
// .ppt) documents for DFIR triage of VBA macros, Excel 4.0 XLM macrosheets,
// external template/object relationships, DDEAUTO field codes, suspicious
// docVars, and AlternativeText staging payloads.
//
// Clean benign documents with no macros or suspicious indicators emit zero
// events. Parsing is strictly single-file, read-only, and bounded.
package officedoc

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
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
	"tracefall/internal/olecf"
	"tracefall/internal/parsers"
)

const (
	parserName = "officedoc@1"

	maxFileBytes        = 32 << 20 // 32 MiB bounded file read
	maxZipEntryBytes    = 8 << 20  // 8 MiB per ZIP entry
	maxZipTotalBytes    = 16 << 20 // 16 MiB total ZIP decompression budget
	maxOLELegacyScan    = 4 << 20  // 4 MiB per legacy OLE2 body stream
	maxDecodedPreview   = 512
	maxFieldLen         = 1024
	maxRawBytes         = 16 << 10
	maxURLs             = 32
	maxOLEEntries       = 4096
)

var (
	// ErrInvalidDocument indicates the file is neither a valid OOXML ZIP nor OLE2 CFB container.
	ErrInvalidDocument = errors.New("officedoc: invalid Office document container")
	// ErrTooLarge indicates the file exceeds the 32 MiB bounded read ceiling.
	ErrTooLarge = errors.New("officedoc: file exceeds maximum allowed size")
)

var (
	zipMagic  = []byte{'P', 'K', 0x03, 0x04}
	ole2Magic = []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
)

var officeExtensions = map[string]bool{
	".docm": true,
	".xlsm": true,
	".pptm": true,
	".dotm": true,
	".xltm": true,
	".doc":  true,
	".xls":  true,
	".ppt":  true,
	".docx": true,
	".xlsx": true,
	".pptx": true,
}

type namedPattern struct {
	name string
	re   *regexp.Regexp
}

var autoExecPatterns = []namedPattern{
	{"AutoOpen", regexp.MustCompile(`(?i)\bAutoOpen\b`)},
	{"Auto_Open", regexp.MustCompile(`(?i)\bAuto_Open\b`)},
	{"Document_Open", regexp.MustCompile(`(?i)\bDocument_Open\b`)},
	{"DocumentOpen", regexp.MustCompile(`(?i)\bDocumentOpen\b`)},
	{"Workbook_Open", regexp.MustCompile(`(?i)\bWorkbook_Open\b`)},
	{"AutoClose", regexp.MustCompile(`(?i)\bAutoClose\b`)},
	{"Auto_Close", regexp.MustCompile(`(?i)\bAuto_Close\b`)},
	{"Document_Close", regexp.MustCompile(`(?i)\bDocument_Close\b`)},
	{"Workbook_Close", regexp.MustCompile(`(?i)\bWorkbook_Close\b`)},
	{"AutoExec", regexp.MustCompile(`(?i)\bAutoExec\b`)},
	{"AutoNew", regexp.MustCompile(`(?i)\bAutoNew\b`)},
	{"AutoExit", regexp.MustCompile(`(?i)\bAutoExit\b`)},
	{"Document_New", regexp.MustCompile(`(?i)\bDocument_New\b`)},
	{"Workbook_Activate", regexp.MustCompile(`(?i)\bWorkbook_Activate\b`)},
	{"Worksheet_Activate", regexp.MustCompile(`(?i)\bWorksheet_Activate\b`)},
	{"DocumentBeforeClose", regexp.MustCompile(`(?i)\bDocumentBeforeClose\b`)},
	{"InkPicture1_Painted", regexp.MustCompile(`(?i)\bInkPicture\d*_Painted\b`)},
}

var executionSinkPatterns = []namedPattern{
	{"Shell", regexp.MustCompile(`(?i)\bShell\s*[\(\s"']`)},
	{"WScript.Shell", regexp.MustCompile(`(?i)WScript\.Shell`)},
	{"CreateObject", regexp.MustCompile(`(?i)\bCreateObject\b`)},
	{"CallByName", regexp.MustCompile(`(?i)\bCallByName\b`)},
	{"GetObject", regexp.MustCompile(`(?i)\bGetObject\b`)},
	{"Outlook.Application", regexp.MustCompile(`(?i)Outlook\.Application`)},
	{"Win32_Process", regexp.MustCompile(`(?i)Win32_Process`)},
	{"URLDownloadToFile", regexp.MustCompile(`(?i)URLDownloadToFile[AW]?`)},
	{"VirtualAlloc", regexp.MustCompile(`(?i)\bVirtualAlloc(?:Ex)?\b`)},
	{"WriteProcessMemory", regexp.MustCompile(`(?i)\bWriteProcessMemory\b`)},
	{"CreateThread", regexp.MustCompile(`(?i)\bCreate(?:Remote)?Thread\b`)},
	{"RtlMoveMemory", regexp.MustCompile(`(?i)\bRtlMoveMemory\b`)},
	{"powershell", regexp.MustCompile(`(?i)\bpowershell(?:\.exe)?\b`)},
	{"cmd.exe", regexp.MustCompile(`(?i)\bcmd(?:\.exe)?\b`)},
	{"mshta", regexp.MustCompile(`(?i)\bmshta(?:\.exe)?\b`)},
	{"rundll32", regexp.MustCompile(`(?i)\brundll32(?:\.exe)?\b`)},
	{"regsvr32", regexp.MustCompile(`(?i)\bregsvr32(?:\.exe)?\b`)},
	{"certutil", regexp.MustCompile(`(?i)\bcertutil(?:\.exe)?\b`)},
	{"cscript", regexp.MustCompile(`(?i)\bcscript(?:\.exe)?\b`)},
	{"wscript", regexp.MustCompile(`(?i)\bwscript(?:\.exe)?\b`)},
	{"ActiveXObject", regexp.MustCompile(`(?i)\bActiveXObject\b`)},
	{"ShellExecute", regexp.MustCompile(`(?i)\bShellExecute(?:Ex)?[AW]?\b`)},
	{"WinExec", regexp.MustCompile(`(?i)\bWinExec\b`)},
	{"MSXML2.XMLHTTP", regexp.MustCompile(`(?i)MSXML2\.(?:Server)?XMLHTTP`)},
	{"WinHttp.WinHttpRequest", regexp.MustCompile(`(?i)WinHttp\.WinHttpRequest`)},
	{"ADODB.Stream", regexp.MustCompile(`(?i)ADODB\.Stream`)},
	{"Shell.Application", regexp.MustCompile(`(?i)Shell\.Application`)},
}

var xlm4Patterns = []namedPattern{
	{"CALL", regexp.MustCompile(`(?i)\bCALL\s*\(`)},
	{"VirtualAlloc", regexp.MustCompile(`(?i)\bVirtualAlloc\b`)},
	{"WriteProcessMemory", regexp.MustCompile(`(?i)\bWriteProcessMemory\b`)},
	{"CreateThread", regexp.MustCompile(`(?i)\bCreateThread\b`)},
	{"RtlMoveMemory", regexp.MustCompile(`(?i)\bRtlMoveMemory\b`)},
	{"URLDownloadToFile", regexp.MustCompile(`(?i)URLDownloadToFile[AW]?`)},
	{"EXEC", regexp.MustCompile(`(?i)\bEXEC\s*\(`)},
	{"CHAR", regexp.MustCompile(`(?i)\bCHAR\s*\(`)},
	{"BITXOR", regexp.MustCompile(`(?i)\bBITXOR\s*\(`)},
	{"FORMULA", regexp.MustCompile(`(?i)\bFORMULA(?:\.FILL)?\s*\(`)},
	{"REGISTER", regexp.MustCompile(`(?i)\bREGISTER\s*\(`)},
	{"AUTO_OPEN", regexp.MustCompile(`(?i)\bAUTO_OPEN\b`)},
}

var (
	reURL            = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\]\)\}]{4,512}`)
	rePSEncoded      = regexp.MustCompile(`(?i)(?:-enc(?:odedcommand)?|-ec|-e)\s+["']?([A-Za-z0-9+/]{16,}={0,2})["']?`)
	reBase64Blob     = regexp.MustCompile(`[A-Za-z0-9+/]{48,}={0,2}`)
	reBase64API      = regexp.MustCompile(`(?i)(?:FromBase64String|bin\.base64|CryptStringToBinary|b64decode)`)
	reChrCall        = regexp.MustCompile(`(?i)\b(?:chr[wb]?|char)\s*\(`)
	reHexAmp         = regexp.MustCompile(`(?i)&H[0-9A-F]{2}\b`)
	reHexBlob        = regexp.MustCompile(`\b[0-9a-fA-F]{48,}\b`)
	reXorOp          = regexp.MustCompile(`(?i)\b(?:xor|bitxor)\b`)
	reAltTextRef     = regexp.MustCompile(`(?i)\bAlternativeText\b`)
	reDocVarsRef     = regexp.MustCompile(`(?i)(?:ActiveDocument|ThisDocument)\.Variables\b`)
	reDDEField       = regexp.MustCompile(`(?i)\bDDE(?:AUTO)?\b`)
	reSuspiciousCmd  = regexp.MustCompile(`(?i)\b(?:cmd(?:\.exe)?|powershell(?:\.exe)?|mshta(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|rundll32(?:\.exe)?|CreateObject|WScript\.Shell|ActiveXObject|FromBase64String|Invoke-Expression|IEX\b|URLDownloadToFile)\b`)
	reSchemaURLHosts = []string{
		"schemas.openxmlformats.org/",
		"schemas.microsoft.com/",
		"www.w3.org/",
		"purl.org/",
		"ns.adobe.com/",
		"openoffice.org/",
	}
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer for Microsoft Office documents.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ArtifactParser   = (*Parser)(nil)
)

// New returns a new officedoc@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactOfficeDocument }

// Detect matches OOXML and legacy OLE2 Office document extensions.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	ext := path.Ext(base)
	return officeExtensions[ext]
}

// ConfirmContent checks for OOXML ZIP magic (PK\x03\x04) or OLE2 CFB magic.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) >= 4 && bytes.Equal(header[:4], zipMagic) {
		return true
	}
	if len(header) >= 8 && bytes.Equal(header[:8], ole2Magic) {
		return true
	}
	return false
}

// Parse parses absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads a single Office document in bounded read-only mode
// and emits a model.EventOfficeMacro event if macros or suspicious payloads are present.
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
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrInvalidDocument)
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

type triageFindings struct {
	docFormat               string
	hasVBA                  bool
	hasXLM4                 bool
	hasExternalTemplate     bool
	hasDDE                  bool
	hasSuspiciousDocVars    bool
	hasSuspiciousAltText    bool
	hasOLEEmbeddedPayload   bool
	hasMediaTrailingOverlay bool

	docTimestamp      time.Time
	docAuthor         string
	docLastModifiedBy string

	macroModules          map[string]bool
	autoExecHooks         map[string]bool
	executionSinks        map[string]bool
	obfuscationIndicators map[string]bool
	indicators            map[string]bool
	urls                  map[string]bool
	xlmSheets             []string
	xlmVisibility         string
	veryHiddenSheets      []string
	docVarNames           []string
	externalTargets       []string
	ddeCommands           []string
	jpegTrailingOverlays  []string

	decodedPreview string
	snippetPreview string
	rawSnippets    []string
}

func newTriageFindings(format string) *triageFindings {
	return &triageFindings{
		docFormat:             format,
		macroModules:          make(map[string]bool),
		autoExecHooks:         make(map[string]bool),
		executionSinks:        make(map[string]bool),
		obfuscationIndicators: make(map[string]bool),
		indicators:            make(map[string]bool),
		urls:                  make(map[string]bool),
	}
}

func (tf *triageFindings) shouldEmit() bool {
	return tf.hasVBA ||
		tf.hasXLM4 ||
		tf.hasExternalTemplate ||
		tf.hasDDE ||
		tf.hasSuspiciousDocVars ||
		tf.hasSuspiciousAltText ||
		tf.hasOLEEmbeddedPayload ||
		tf.hasMediaTrailingOverlay
}

func (tf *triageFindings) primaryMacroType() string {
	switch {
	case tf.hasVBA:
		return "vba"
	case tf.hasXLM4:
		return "xlm4"
	case tf.hasExternalTemplate:
		return "external_template"
	case tf.hasDDE:
		return "dde"
	case tf.hasSuspiciousDocVars:
		return "docvars"
	case tf.hasSuspiciousAltText:
		return "alt_text"
	case tf.hasOLEEmbeddedPayload:
		return "ole_embedded"
	case tf.hasMediaTrailingOverlay:
		return "media_overlay"
	default:
		return "ole_embedded"
	}
}

func (tf *triageFindings) macroKind() string {
	switch {
	case tf.hasVBA:
		return "vba"
	case tf.hasXLM4:
		return "xlm_macro"
	default:
		return tf.primaryMacroType()
	}
}

func (tf *triageFindings) addSnippet(label, text string) {
	s := sanitizePreview(text, maxDecodedPreview)
	if s == "" {
		return
	}
	if tf.snippetPreview == "" {
		tf.snippetPreview = s
	}
	if len(tf.rawSnippets) < 16 {
		tf.rawSnippets = append(tf.rawSnippets, label+": "+clip(strings.TrimSpace(text), 2048))
	}
}

func (tf *triageFindings) setDecodedPreview(decoded string) {
	s := sanitizePreview(decoded, maxDecodedPreview)
	if s != "" && tf.decodedPreview == "" {
		tf.decodedPreview = s
	}
}

func parseBytes(data []byte, logicalPath, user string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{RecordsRead: 1}

	var tf *triageFindings
	var err error

	switch {
	case len(data) >= 4 && bytes.Equal(data[:4], zipMagic):
		tf, err = parseOOXML(data)
	case len(data) >= 8 && bytes.Equal(data[:8], ole2Magic):
		tf, err = parseOLE2(data)
	default:
		cov.RecordsFailed = 1
		return parsers.ParseResult{Coverage: cov}, ErrInvalidDocument
	}
	if err != nil {
		cov.RecordsFailed = 1
		return parsers.ParseResult{Coverage: cov}, err
	}

	if !tf.shouldEmit() {
		// Benign document with no macros or suspicious indicators -> 0 events.
		return parsers.ParseResult{Coverage: cov}, nil
	}

	ev, rawEv := buildEvent(tf, logicalPath, user)
	cov.Mapped = 1
	if ev.Timestamp.IsZero() {
		cov.Undated = 1
	}

	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw:      []model.RawEvidence{rawEv},
	}, nil
}

// ---------------- OOXML Parsing ----------------

func parseOOXML(data []byte) (*triageFindings, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDocument, err)
	}

	tf := newTriageFindings("ooxml")
	var totalDecompressed int64

	readEntry := func(zf *zip.File) ([]byte, bool) {
		remaining := maxZipTotalBytes - totalDecompressed
		if remaining <= 0 {
			return nil, false
		}
		limit := int64(maxZipEntryBytes)
		if remaining < limit {
			limit = remaining
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, false
		}
		defer rc.Close()

		buf, err := io.ReadAll(io.LimitReader(rc, limit+1))
		if err != nil || int64(len(buf)) > limit {
			return nil, false
		}
		totalDecompressed += int64(len(buf))
		return buf, true
	}

	type namedZipFile struct {
		name string
		zf   *zip.File
	}
	var mediaJPEGs []namedZipFile

	for _, zf := range zr.File {
		name := strings.TrimPrefix(strings.ReplaceAll(zf.Name, `\`, "/"), "/")
		lower := strings.ToLower(name)

		switch {
		case lower == "vbaproject.bin" || strings.HasSuffix(lower, "/vbaproject.bin"):
			buf, ok := readEntry(zf)
			if !ok {
				continue
			}
			tf.hasVBA = true
			inspectVBAProjectBin(buf, tf)

		case strings.HasPrefix(lower, "xl/macrosheets/") && strings.HasSuffix(lower, ".xml"):
			buf, ok := readEntry(zf)
			if !ok {
				continue
			}
			tf.hasXLM4 = true
			tf.indicators["xlm_macro_sheet"] = true
			tf.macroModules[name] = true
			inspectXLMMacroSheet(name, buf, tf)

		case lower == "xl/workbook.xml":
			buf, ok := readEntry(zf)
			if !ok {
				continue
			}
			inspectExcelWorkbook(buf, tf)

		case lower == "word/settings.xml":
			buf, ok := readEntry(zf)
			if !ok {
				continue
			}
			inspectWordSettings(buf, tf)

		case isOOXMLRelsPath(lower):
			buf, ok := readEntry(zf)
			if !ok {
				continue
			}
			inspectRelationships(name, buf, tf)

		case lower == "word/document.xml" ||
			(strings.HasPrefix(lower, "word/header") && strings.HasSuffix(lower, ".xml")) ||
			(strings.HasPrefix(lower, "word/footer") && strings.HasSuffix(lower, ".xml")):
			buf, ok := readEntry(zf)
			if !ok {
				continue
			}
			inspectWordBodyXML(name, buf, tf)

		case lower == "docprops/core.xml":
			buf, ok := readEntry(zf)
			if !ok {
				continue
			}
			ts, author, lastModBy := parseCoreProps(buf)
			if !ts.IsZero() {
				tf.docTimestamp = ts
			}
			if author != "" {
				tf.docAuthor = author
			}
			if lastModBy != "" {
				tf.docLastModifiedBy = lastModBy
			}

		case isOOXMLMediaJPEGPath(lower):
			mediaJPEGs = append(mediaJPEGs, namedZipFile{name: name, zf: zf})
		}
	}

	// Inspect embedded media JPEGs after XML/VBA entries so large media files
	// cannot starve macro or XML decompression budget.
	for _, mj := range mediaJPEGs {
		buf, ok := readEntry(mj.zf)
		if !ok {
			continue
		}
		if trailing := detectJPEGTrailingOverlay(buf); trailing > 0 {
			tf.hasMediaTrailingOverlay = true
			tf.obfuscationIndicators["media_trailing_overlay"] = true
			tf.jpegTrailingOverlays = append(tf.jpegTrailingOverlays, fmt.Sprintf("%s:%dB", mj.name, trailing))
			tf.addSnippet("media_overlay:"+mj.name, fmt.Sprintf("JPEG trailing overlay %d bytes after EOI", trailing))
		}
	}

	return tf, nil
}

func isOOXMLMediaJPEGPath(lower string) bool {
	if !strings.HasSuffix(lower, ".jpg") && !strings.HasSuffix(lower, ".jpeg") {
		return false
	}
	return strings.HasPrefix(lower, "word/media/") ||
		strings.HasPrefix(lower, "xl/media/") ||
		strings.HasPrefix(lower, "ppt/media/")
}

const jpegTrailingOverlayThreshold = 1024

// detectJPEGTrailingOverlay inspects a JPEG image for >1024 bytes appended
// after its EOI (0xFF 0xD9) marker, a common maldoc/stego staging technique.
func detectJPEGTrailingOverlay(data []byte) int {
	if len(data) < 4 || data[0] != 0xFF || data[1] != 0xD8 {
		return 0
	}
	if eoiEnd, ok := findStructuralJPEGEOIEnd(data); ok {
		if trailing := len(data) - eoiEnd; trailing > jpegTrailingOverlayThreshold {
			return trailing
		}
		return 0
	}
	idx := bytes.LastIndex(data[2:], []byte{0xFF, 0xD9})
	if idx < 0 {
		return 0
	}
	eoiEnd := 2 + idx + 2
	if trailing := len(data) - eoiEnd; trailing > jpegTrailingOverlayThreshold {
		return trailing
	}
	return 0
}

// findStructuralJPEGEOIEnd walks standard JPEG segments (skipping APPn metadata
// such as EXIF thumbnails and entropy-coded SOS scan data) to locate the byte
// offset immediately after the main image's EOI (0xFF 0xD9) marker.
func findStructuralJPEGEOIEnd(data []byte) (int, bool) {
	i := 2
	for i+1 < len(data) {
		if data[i] != 0xFF {
			return 0, false
		}
		for i < len(data) && data[i] == 0xFF {
			i++
		}
		if i >= len(data) {
			return 0, false
		}
		marker := data[i]
		i++
		if marker == 0xD9 { // EOI
			return i, true
		}
		if marker == 0xD8 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7) {
			continue
		}
		if i+2 > len(data) {
			return 0, false
		}
		segLen := int(binary.BigEndian.Uint16(data[i : i+2]))
		if segLen < 2 || i+segLen > len(data) {
			return 0, false
		}
		i += segLen
		if marker == 0xDA { // SOS: scan entropy-coded data until next structural marker
			foundNext := false
			for i+1 < len(data) {
				idx := bytes.IndexByte(data[i:], 0xFF)
				if idx < 0 {
					return 0, false
				}
				i += idx
				j := i + 1
				for j < len(data) && data[j] == 0xFF {
					j++
				}
				if j >= len(data) {
					return 0, false
				}
				next := data[j]
				if next == 0x00 || (next >= 0xD0 && next <= 0xD7) {
					i = j + 1
					continue
				}
				i = j - 1
				foundNext = true
				break
			}
			if !foundNext {
				return 0, false
			}
		}
	}
	return 0, false
}

func isOOXMLRelsPath(lower string) bool {
	if !strings.HasSuffix(lower, ".rels") {
		return false
	}
	return strings.HasPrefix(lower, "word/_rels/") ||
		strings.HasPrefix(lower, "xl/_rels/") ||
		strings.HasPrefix(lower, "ppt/_rels/") ||
		lower == "_rels/.rels"
}

func inspectVBAProjectBin(data []byte, tf *triageFindings) {
	cf, err := olecf.Open(data, olecf.Limits{
		MaxFileBytes:   maxZipEntryBytes,
		MaxStreamBytes: maxZipEntryBytes,
		MaxEntries:     maxOLEEntries,
	})
	if err != nil {
		return
	}
	extractVBAFromOLE(cf, tf)
}

func inspectXLMMacroSheet(sheetName string, xmlBytes []byte, tf *triageFindings) {
	var formulas []string
	var texts []string

	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	var inElem string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			local := strings.ToLower(t.Name.Local)
			if local == "f" || local == "v" || local == "t" {
				inElem = local
			} else {
				inElem = ""
			}
		case xml.EndElement:
			inElem = ""
		case xml.CharData:
			val := strings.TrimSpace(string(t))
			if val == "" {
				continue
			}
			switch inElem {
			case "f":
				formulas = append(formulas, val)
			case "v", "t":
				texts = append(texts, val)
			}
		}
	}

	combined := strings.Join(append(formulas, texts...), "\n")
	if combined == "" {
		combined = string(xmlBytes)
	}

	analyzeXLMText(combined, tf)
	analyzeScriptText(combined, tf)
	tf.addSnippet(sheetName, combined)
}

func inspectExcelWorkbook(xmlBytes []byte, tf *triageFindings) {
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if strings.EqualFold(se.Name.Local, "definedName") {
			for _, attr := range se.Attr {
				if strings.EqualFold(attr.Name.Local, "name") && strings.Contains(strings.ToLower(attr.Value), "auto_open") {
					tf.autoExecHooks["Auto_Open"] = true
				}
			}
		}
	}
}

func inspectWordSettings(xmlBytes []byte, tf *triageFindings) {
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if !strings.EqualFold(se.Name.Local, "docVar") {
			continue
		}
		var varName, varVal string
		for _, attr := range se.Attr {
			switch strings.ToLower(attr.Name.Local) {
			case "name":
				varName = attr.Value
			case "val":
				varVal = html.UnescapeString(attr.Value)
			}
		}
		if varName != "" {
			tf.docVarNames = append(tf.docVarNames, varName)
		}
		if varVal != "" && isSuspiciousPayloadText(varVal) {
			tf.hasSuspiciousDocVars = true
			tf.obfuscationIndicators["docvars"] = true
			analyzeScriptText(varVal, tf)
			tf.addSnippet("docVar:"+varName, varVal)
		} else if varName != "" && tf.hasVBA {
			tf.obfuscationIndicators["docvars"] = true
		}
	}
}

func inspectRelationships(relsPath string, xmlBytes []byte, tf *triageFindings) {
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok || !strings.EqualFold(se.Name.Local, "Relationship") {
			continue
		}
		var target, targetMode, relType string
		for _, attr := range se.Attr {
			switch strings.ToLower(attr.Name.Local) {
			case "target":
				target = strings.TrimSpace(attr.Value)
			case "targetmode":
				targetMode = strings.TrimSpace(attr.Value)
			case "type":
				relType = strings.TrimSpace(attr.Value)
			}
		}
		if !strings.EqualFold(targetMode, "External") || target == "" {
			continue
		}
		if !isSuspiciousExternalTarget(relType, target) {
			continue
		}
		tf.hasExternalTemplate = true
		tf.externalTargets = append(tf.externalTargets, target)
		if isRemoteURI(target) {
			addURL(tf.urls, target)
		}
		tf.addSnippet("external_rel:"+relsPath, target)
	}
}

func isSuspiciousExternalTarget(relType, target string) bool {
	lowerTarget := strings.ToLower(target)
	lowerType := strings.ToLower(relType)

	// SMB/UNC paths, file://, mhtml:, and ms-msdt: are always suspicious regardless of relType.
	if strings.HasPrefix(lowerTarget, "file://") ||
		strings.HasPrefix(lowerTarget, `\\`) ||
		strings.HasPrefix(lowerTarget, "ms-msdt:") ||
		strings.HasPrefix(lowerTarget, "mhtml:") {
		return true
	}

	if !strings.HasPrefix(lowerTarget, "http://") && !strings.HasPrefix(lowerTarget, "https://") && !strings.HasPrefix(lowerTarget, "ftp://") {
		return false
	}

	// Ordinary web hyperlinks inside document text are benign in clean .docx files.
	if strings.HasSuffix(lowerType, "/hyperlink") {
		return false
	}
	return true
}

func inspectWordBodyXML(entryName string, xmlBytes []byte, tf *triageFindings) {
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	var inInstrText bool
	var instrBuf strings.Builder

	flushInstr := func() {
		cmd := strings.TrimSpace(instrBuf.String())
		instrBuf.Reset()
		if cmd == "" {
			return
		}
		if isSuspiciousFieldCode(cmd) {
			tf.hasDDE = true
			tf.ddeCommands = append(tf.ddeCommands, clip(cmd, maxFieldLen))
			analyzeScriptText(cmd, tf)
			tf.addSnippet("field:"+entryName, cmd)
		}
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			local := strings.ToLower(t.Name.Local)
			if local == "instrtext" {
				inInstrText = true
			}
			if local == "fldsimple" {
				for _, attr := range t.Attr {
					if strings.EqualFold(attr.Name.Local, "instr") {
						cmd := strings.TrimSpace(html.UnescapeString(attr.Value))
						if isSuspiciousFieldCode(cmd) {
							tf.hasDDE = true
							tf.ddeCommands = append(tf.ddeCommands, clip(cmd, maxFieldLen))
							analyzeScriptText(cmd, tf)
							tf.addSnippet("fldSimple:"+entryName, cmd)
						}
					}
				}
			}
			if local == "fldchar" {
				for _, attr := range t.Attr {
					if strings.EqualFold(attr.Name.Local, "fldchartype") {
						if strings.EqualFold(attr.Value, "end") || strings.EqualFold(attr.Value, "separate") {
							flushInstr()
						}
					}
				}
			}
			// Check AlternativeText (descr="..." on docPr / cNvPr / shape).
			for _, attr := range t.Attr {
				if strings.EqualFold(attr.Name.Local, "descr") {
					val := strings.TrimSpace(html.UnescapeString(attr.Value))
					if val != "" && isSuspiciousPayloadText(val) {
						tf.hasSuspiciousAltText = true
						tf.obfuscationIndicators["alt_text_staging"] = true
						analyzeScriptText(val, tf)
						tf.addSnippet("alt_text:"+entryName, val)
					}
				}
			}
		case xml.EndElement:
			local := strings.ToLower(t.Name.Local)
			if local == "instrtext" {
				inInstrText = false
			}
			if local == "p" {
				flushInstr()
			}
		case xml.CharData:
			if inInstrText {
				instrBuf.Write(t)
			}
		}
	}
	flushInstr()
}

func isSuspiciousFieldCode(cmd string) bool {
	if reDDEField.MatchString(cmd) {
		return true
	}
	if reSuspiciousCmd.MatchString(cmd) {
		return true
	}
	lower := strings.ToLower(cmd)
	if (strings.Contains(lower, "http://") || strings.Contains(lower, "https://")) &&
		(strings.Contains(lower, "includetext") || strings.Contains(lower, "includepicture") || strings.Contains(lower, "import")) {
		return true
	}
	if reBase64Blob.MatchString(cmd) {
		return true
	}
	return false
}

func parseCoreProps(xmlBytes []byte) (ts time.Time, author, lastModifiedBy string) {
	dec := xml.NewDecoder(bytes.NewReader(xmlBytes))
	var modified, created time.Time
	var elem string
	var textBuf strings.Builder

	flush := func() {
		s := strings.TrimSpace(textBuf.String())
		textBuf.Reset()
		if s == "" {
			return
		}
		switch elem {
		case "modified":
			if parsed, ok := parseISO8601(s); ok {
				modified = parsed
			}
		case "created":
			if parsed, ok := parseISO8601(s); ok {
				created = parsed
			}
		case "creator":
			if author == "" {
				author = sanitizePreview(s, maxFieldLen)
			}
		case "lastmodifiedby":
			if lastModifiedBy == "" {
				lastModifiedBy = sanitizePreview(s, maxFieldLen)
			}
		}
	}

	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			elem = strings.ToLower(t.Name.Local)
			textBuf.Reset()
		case xml.EndElement:
			flush()
			elem = ""
		case xml.CharData:
			if elem != "" {
				textBuf.Write(t)
			}
		}
	}
	if !modified.IsZero() {
		ts = modified
	} else {
		ts = created
	}
	return ts, author, lastModifiedBy
}

func parseISO8601(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05"} {
		if ts, err := time.Parse(layout, s); err == nil {
			if ts.Year() >= 1990 && ts.Year() <= 2200 {
				return ts.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

// ---------------- Legacy OLE2 CFB Parsing ----------------

func parseOLE2(data []byte) (*triageFindings, error) {
	cf, err := olecf.Open(data, olecf.Limits{
		MaxFileBytes:   maxFileBytes,
		MaxStreamBytes: maxZipEntryBytes,
		MaxEntries:     maxOLEEntries,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDocument, err)
	}

	tf := newTriageFindings("ole2")

	// Extract root/entry modification timestamp if recorded.
	for _, e := range cf.Entries {
		if !e.Modified.IsZero() && tf.docTimestamp.IsZero() {
			tf.docTimestamp = e.Modified
		}
	}

	// 1. Walk VBA macro streams.
	extractVBAFromOLE(cf, tf)

	// 2. Scan legacy Office body/table streams for suspicious embedded strings.
	legacyStreams := map[string]bool{
		"worddocument": true,
		"1table":       true,
		"0table":       true,
		"workbook":     true,
		"book":         true,
	}

	for _, e := range cf.Streams() {
		lowerName := strings.ToLower(e.Name)
		if !legacyStreams[lowerName] {
			continue
		}
		isWorkbook := lowerName == "workbook" || lowerName == "book"
		sizeCap := int64(maxOLELegacyScan)
		if isWorkbook {
			sizeCap = maxZipEntryBytes
		}
		if e.Size <= 0 || e.Size > sizeCap {
			continue
		}
		b, err := cf.Stream(e)
		if err != nil || len(b) == 0 {
			continue
		}
		if isWorkbook && inspectBIFF8Workbook(e.Name, b, tf) {
			continue
		}
		scanLegacyOLEStream(e.Name, b, tf)
	}

	return tf, nil
}

func extractVBAFromOLE(cf *olecf.File, tf *triageFindings) {
	var dirOffsets map[string]uint32

	// First pass: locate and parse VBA "dir" stream for exact TextOffsets.
	for _, e := range cf.Streams() {
		if isVBAStreamPath(e.Path) && strings.EqualFold(e.Name, "dir") {
			if b, err := cf.Stream(e); err == nil {
				dirOffsets = ParseDirModuleOffsets(b, maxOVBAOutputBytes)
				tf.hasVBA = true
			}
			break
		}
	}

	// Second pass: decompress every VBA source module stream.
	for _, e := range cf.Streams() {
		if !isVBAStreamPath(e.Path) {
			continue
		}
		lowerName := strings.ToLower(e.Name)
		if lowerName == "dir" || lowerName == "_vba_project" || strings.HasPrefix(lowerName, "__srp_") {
			tf.hasVBA = true
			continue
		}

		b, err := cf.Stream(e)
		if err != nil || len(b) == 0 {
			continue
		}
		tf.hasVBA = true
		tf.macroModules[e.Name] = true

		textOff, hasOff := dirOffsets[lowerName]
		src, ok := ExtractVBASource(b, textOff, hasOff, maxOVBAOutputBytes)
		if !ok || strings.TrimSpace(src) == "" {
			continue
		}

		analyzeScriptText(src, tf)
		if reAltTextRef.MatchString(src) {
			tf.obfuscationIndicators["alt_text_staging"] = true
		}
		if reDocVarsRef.MatchString(src) {
			tf.obfuscationIndicators["docvars"] = true
		}
		tf.addSnippet("vba:"+e.Name, src)
	}
}

func isVBAStreamPath(p string) bool {
	norm := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	return strings.HasPrefix(norm, "vba/") ||
		strings.HasPrefix(norm, "macros/vba/") ||
		strings.HasPrefix(norm, "_vba_project_cur/vba/") ||
		strings.Contains(norm, "/vba/")
}

func scanLegacyOLEStream(streamName string, data []byte, tf *triageFindings) {
	asciiStrings := extractPrintableASCII(data, 8)
	utf16Strings := extractPrintableUTF16LE(data, 8)

	all := make([]string, 0, len(asciiStrings)+len(utf16Strings))
	all = append(all, asciiStrings...)
	all = append(all, utf16Strings...)

	for _, s := range all {
		if reDDEField.MatchString(s) {
			tf.hasDDE = true
			tf.ddeCommands = append(tf.ddeCommands, clip(s, maxFieldLen))
			analyzeScriptText(s, tf)
			tf.addSnippet(streamName, s)
			continue
		}
		if reSuspiciousCmd.MatchString(s) {
			tf.hasOLEEmbeddedPayload = true
			analyzeScriptText(s, tf)
			tf.addSnippet(streamName, s)
			continue
		}
		if reAltTextRef.MatchString(s) {
			tf.obfuscationIndicators["alt_text_staging"] = true
			tf.hasSuspiciousAltText = true
			tf.addSnippet(streamName, s)
			continue
		}
		// Extract non-schema URLs when document already has suspicious signals,
		// or capture explicit script/download URLs.
		for _, u := range reURL.FindAllString(s, 8) {
			if !isBenignSchemaURL(u) {
				addURL(tf.urls, u)
			}
		}
	}
}

// ---------------- Static Script / Macro Triage ----------------

func analyzeXLMText(text string, tf *triageFindings) {
	for _, p := range xlm4Patterns {
		if p.re.MatchString(text) {
			switch p.name {
			case "AUTO_OPEN":
				tf.autoExecHooks["Auto_Open"] = true
			case "CHAR":
				if len(p.re.FindAllStringIndex(text, 4)) >= 3 {
					tf.obfuscationIndicators["chr_concat"] = true
				}
			case "BITXOR":
				tf.obfuscationIndicators["xor"] = true
			default:
				tf.executionSinks[p.name] = true
			}
		}
	}
}

func analyzeScriptText(text string, tf *triageFindings) {
	for _, p := range autoExecPatterns {
		if p.re.MatchString(text) {
			tf.autoExecHooks[p.name] = true
		}
	}
	for _, p := range executionSinkPatterns {
		if p.re.MatchString(text) {
			tf.executionSinks[p.name] = true
		}
	}

	// PowerShell encoded command detection + UTF-16LE Base64 decode.
	if matches := rePSEncoded.FindAllStringSubmatch(text, 4); len(matches) > 0 {
		tf.obfuscationIndicators["powershell_encoded"] = true
		tf.obfuscationIndicators["base64"] = true
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			if decoded, ok := decodePowerShellBase64(m[1]); ok {
				tf.setDecodedPreview(decoded)
				// Also inspect the decoded command for URLs and sinks!
				for _, u := range reURL.FindAllString(decoded, 8) {
					if !isBenignSchemaURL(u) {
						addURL(tf.urls, u)
					}
				}
				for _, p := range executionSinkPatterns {
					if p.re.MatchString(decoded) {
						tf.executionSinks[p.name] = true
					}
				}
			}
		}
	}

	// Base64 indicators & standalone blob decoding.
	if reBase64API.MatchString(text) {
		tf.obfuscationIndicators["base64"] = true
	}
	if blobs := reBase64Blob.FindAllString(text, 6); len(blobs) > 0 {
		for _, b := range blobs {
			if looksLikeRealBase64(b) {
				if decoded, ok := decodeBase64Readable(b); ok {
					tf.obfuscationIndicators["base64"] = true
					tf.setDecodedPreview(decoded)
					for _, u := range reURL.FindAllString(decoded, 8) {
						if !isBenignSchemaURL(u) {
							addURL(tf.urls, u)
						}
					}
				}
			}
		}
	}

	// Chr/ChrW/CHAR concatenation obfuscation.
	if len(reChrCall.FindAllStringIndex(text, 4)) >= 3 {
		tf.obfuscationIndicators["chr_concat"] = true
	}

	// Hex decoding indicators.
	if len(reHexAmp.FindAllStringIndex(text, 5)) >= 4 || reHexBlob.MatchString(text) {
		tf.obfuscationIndicators["hex_decode"] = true
	}

	// XOR obfuscation.
	if reXorOp.MatchString(text) {
		tf.obfuscationIndicators["xor"] = true
	}

	// Extract URLs (excluding XML namespace schemas).
	for _, u := range reURL.FindAllString(text, 16) {
		u = strings.TrimRight(u, ".,;:\"')")
		if !isBenignSchemaURL(u) {
			addURL(tf.urls, u)
		}
	}
}

func isSuspiciousPayloadText(val string) bool {
	if reSuspiciousCmd.MatchString(val) || reDDEField.MatchString(val) {
		return true
	}
	for _, u := range reURL.FindAllString(val, 4) {
		if !isBenignSchemaURL(u) {
			return true
		}
	}
	if len(reChrCall.FindAllStringIndex(val, 4)) >= 3 {
		return true
	}
	if rePSEncoded.MatchString(val) || reBase64API.MatchString(val) {
		return true
	}
	for _, b := range reBase64Blob.FindAllString(val, 4) {
		if len(b) >= 64 && looksLikeRealBase64(b) {
			if _, ok := decodeBase64Readable(b); ok {
				return true
			}
		}
	}
	return false
}

func decodePowerShellBase64(b64 string) (string, bool) {
	raw, ok := decodeBase64Padded(b64)
	if !ok || len(raw) < 2 {
		return "", false
	}
	// PowerShell -EncodedCommand is UTF-16LE.
	if len(raw)%2 == 0 && looksLikeUTF16LE(raw) {
		s := decodeUTF16LE(raw)
		if isMostlyPrintable(s) {
			return s, true
		}
	}
	if isMostlyPrintable(string(raw)) {
		return string(raw), true
	}
	return "", false
}

func decodeBase64Readable(b64 string) (string, bool) {
	raw, ok := decodeBase64Padded(b64)
	if !ok || len(raw) < 6 {
		return "", false
	}
	if len(raw)%2 == 0 && looksLikeUTF16LE(raw) {
		s := decodeUTF16LE(raw)
		if isMostlyPrintable(s) {
			return s, true
		}
	}
	s := string(raw)
	if isMostlyPrintable(s) {
		return s, true
	}
	return "", false
}

func decodeBase64Padded(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if rem := len(s) % 4; rem != 0 {
		s += strings.Repeat("=", 4-rem)
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

func looksLikeRealBase64(s string) bool {
	if len(s) < 48 {
		return false
	}
	hasUpper, hasLower, hasDigit := false, false, false
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= '0' && r <= '9':
			hasDigit = true
		}
	}
	return (hasUpper && hasLower) || (hasUpper && hasDigit) || (hasLower && hasDigit)
}

func looksLikeUTF16LE(b []byte) bool {
	if len(b) < 4 || len(b)%2 != 0 {
		return false
	}
	zeroHigh := 0
	pairs := len(b) / 2
	for i := 0; i < len(b); i += 2 {
		if b[i+1] == 0x00 && b[i] >= 0x09 && b[i] <= 0x7E {
			zeroHigh++
		}
	}
	return float64(zeroHigh)/float64(pairs) >= 0.70
}

func isMostlyPrintable(s string) bool {
	if len(s) == 0 || !utf8.ValidString(s) {
		return false
	}
	printable := 0
	total := 0
	for _, r := range s {
		if r == utf8.RuneError {
			return false
		}
		total++
		if r == '\r' || r == '\n' || r == '\t' || unicode.IsPrint(r) {
			printable++
		}
	}
	return total > 0 && float64(printable)/float64(total) >= 0.85
}

func isBenignSchemaURL(u string) bool {
	lower := strings.ToLower(u)
	for _, host := range reSchemaURLHosts {
		if strings.Contains(lower, host) {
			return true
		}
	}
	return false
}

func isRemoteURI(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "file://") ||
		strings.HasPrefix(lower, `\\`) ||
		strings.HasPrefix(lower, "ftp://") ||
		strings.HasPrefix(lower, "ms-msdt:")
}

func addURL(dst map[string]bool, u string) {
	if len(dst) >= maxURLs {
		return
	}
	u = strings.TrimSpace(u)
	if u != "" {
		dst[u] = true
	}
}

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

func extractPrintableUTF16LE(data []byte, minLen int) []string {
	var out []string
	for parity := 0; parity < 2; parity++ {
		var units []uint16
		for i := parity; i+1 < len(data); i += 2 {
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
	}
	return out
}

// ---------------- Event Construction ----------------

func buildEvent(tf *triageFindings, logicalPath, user string) (model.Event, model.RawEvidence) {
	modules := sortedKeys(tf.macroModules)
	autoExecs := sortedKeys(tf.autoExecHooks)
	sinks := sortedKeys(tf.executionSinks)
	obf := sortedKeys(tf.obfuscationIndicators)
	urls := sortedKeys(tf.urls)

	indicatorSet := make(map[string]bool, len(tf.indicators)+len(sinks)+len(obf))
	for k := range tf.indicators {
		indicatorSet[k] = true
	}
	for _, s := range sinks {
		indicatorSet[s] = true
	}
	for _, o := range obf {
		indicatorSet[o] = true
	}
	if tf.hasXLM4 && tf.autoExecHooks["Auto_Open"] {
		indicatorSet["xlm_auto_open"] = true
	}
	indicators := sortedKeys(indicatorSet)

	preview := tf.decodedPreview
	if preview == "" {
		preview = tf.snippetPreview
	}

	extra := map[string]string{
		"doc_format":         tf.docFormat,
		"macro_type":         tf.primaryMacroType(),
		"macro_kind":         tf.macroKind(),
		"has_auto_exec":      strconv.FormatBool(len(autoExecs) > 0),
		"has_execution_sink": strconv.FormatBool(len(sinks) > 0),
	}
	if len(modules) > 0 {
		extra["macro_modules"] = clip(strings.Join(modules, ","), maxFieldLen)
	}
	if len(autoExecs) > 0 {
		joined := clip(strings.Join(autoExecs, ","), maxFieldLen)
		extra["auto_exec_hooks"] = joined
		extra["auto_exec"] = joined
	}
	if len(sinks) > 0 {
		extra["execution_sinks"] = clip(strings.Join(sinks, ","), maxFieldLen)
	}
	if len(obf) > 0 {
		extra["obfuscation_indicators"] = clip(strings.Join(obf, ","), maxFieldLen)
	}
	if len(indicators) > 0 {
		extra["indicators"] = clip(strings.Join(indicators, ","), maxFieldLen)
	}
	if len(urls) > 0 {
		joined := clip(strings.Join(urls, ","), maxFieldLen)
		extra["urls"] = joined
		extra["extracted_urls"] = joined
	}
	if len(tf.xlmSheets) > 0 {
		extra["xlm_sheets"] = clip(strings.Join(tf.xlmSheets, ","), maxFieldLen)
	}
	if tf.xlmVisibility != "" {
		extra["xlm_visibility"] = tf.xlmVisibility
	}
	if len(tf.veryHiddenSheets) > 0 {
		sort.Strings(tf.veryHiddenSheets)
		extra["very_hidden_sheets"] = clip(strings.Join(dedupSorted(tf.veryHiddenSheets), ","), maxFieldLen)
	}
	if preview != "" {
		extra["decoded_preview"] = clip(preview, maxDecodedPreview)
	}
	if len(tf.docVarNames) > 0 {
		sort.Strings(tf.docVarNames)
		extra["docvar_names"] = clip(strings.Join(dedupSorted(tf.docVarNames), ","), maxFieldLen)
	}
	if len(tf.externalTargets) > 0 {
		sort.Strings(tf.externalTargets)
		extra["external_targets"] = clip(strings.Join(dedupSorted(tf.externalTargets), ","), maxFieldLen)
	}
	if len(tf.ddeCommands) > 0 {
		extra["dde_commands"] = clip(strings.Join(tf.ddeCommands, " | "), maxFieldLen)
	}
	if tf.docAuthor != "" {
		extra["doc_author"] = clip(tf.docAuthor, maxFieldLen)
	}
	if tf.docLastModifiedBy != "" {
		extra["doc_last_modified_by"] = clip(tf.docLastModifiedBy, maxFieldLen)
	}
	if len(tf.jpegTrailingOverlays) > 0 {
		sort.Strings(tf.jpegTrailingOverlays)
		extra["jpeg_trailing_overlay"] = clip(strings.Join(dedupSorted(tf.jpegTrailingOverlays), ","), maxFieldLen)
	}

	ref := "office:" + path.Base(strings.ReplaceAll(logicalPath, `\`, "/"))
	ev := model.Event{
		Timestamp:       tf.docTimestamp,
		User:            user,
		EventType:       model.EventOfficeMacro,
		FilePath:        logicalPath,
		ArtifactType:    model.ArtifactOfficeDocument,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"doc_format":             tf.docFormat,
		"macro_type":             tf.primaryMacroType(),
		"macro_kind":             tf.macroKind(),
		"macro_modules":          modules,
		"auto_exec_hooks":        autoExecs,
		"execution_sinks":        sinks,
		"obfuscation_indicators": obf,
		"urls":                   urls,
		"snippets":               tf.rawSnippets,
	}
	if len(indicators) > 0 {
		rawObj["indicators"] = indicators
	}
	if len(tf.xlmSheets) > 0 {
		rawObj["xlm_sheets"] = tf.xlmSheets
	}
	if tf.xlmVisibility != "" {
		rawObj["xlm_visibility"] = tf.xlmVisibility
	}
	if len(tf.veryHiddenSheets) > 0 {
		rawObj["very_hidden_sheets"] = dedupSorted(tf.veryHiddenSheets)
	}
	if tf.docAuthor != "" {
		rawObj["doc_author"] = tf.docAuthor
	}
	if tf.docLastModifiedBy != "" {
		rawObj["doc_last_modified_by"] = tf.docLastModifiedBy
	}
	if len(tf.jpegTrailingOverlays) > 0 {
		rawObj["jpeg_trailing_overlay"] = dedupSorted(tf.jpegTrailingOverlays)
	}
	rawJSON, _ := json.Marshal(rawObj)

	return ev, model.RawEvidence{
		SourceReference: ref,
		Raw:             clip(string(rawJSON), maxRawBytes),
	}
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

func dedupSorted(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	out := make([]string, 0, len(in))
	prev := ""
	for i, s := range in {
		if i == 0 || s != prev {
			out = append(out, s)
			prev = s
		}
	}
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
