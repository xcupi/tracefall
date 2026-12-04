// Package mmcconsole parses Microsoft Management Console (.msc) XML files,
// including tolerant extraction for malformed inner HTML/XML commonly used in
// GrimResource (CVE-2024-43572) apds.dll/res:// redirects, XSLT script abuse,
// and embedded script payloads inside <StringTables>, <Favorites>, and
// <CustomViews>.
//
// Parsing is strictly single-file, read-only, and bounded.
package mmcconsole

import (
	"bytes"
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
	"unicode"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName = "mmcconsole@1"

	maxSniffBytes     = 4096
	maxFileBytes      = 16 << 20 // 16 MiB bounded file read
	maxPayloadPreview = 512
	maxFieldLen       = 1024
	maxRawBytes       = 16 << 10
	maxURLs           = 32
	maxStringEntries  = 4096
)

var (
	// ErrInvalidMMC indicates the file does not contain an MMC_ConsoleFile root.
	ErrInvalidMMC = errors.New("mmcconsole: invalid MMC console file")
	// ErrTooLarge indicates the file exceeds the 16 MiB bounded read ceiling.
	ErrTooLarge = errors.New("mmcconsole: file exceeds maximum allowed size")
)

var (
	mmcMarkerUTF8    = []byte("<mmc_consolefile")
	mmcMarkerUTF16LE = encodeUTF16LELower("<mmc_consolefile")
)

type namedPattern struct {
	name string
	re   *regexp.Regexp
}

var scriptIndicatorPatterns = []namedPattern{
	{"apds.dll", regexp.MustCompile(`(?i)apds\.dll`)},
	{"res://", regexp.MustCompile(`(?i)res://`)},
	{"javascript:", regexp.MustCompile(`(?i)javascript:`)},
	{"vbscript:", regexp.MustCompile(`(?i)vbscript:`)},
	{"eval", regexp.MustCompile(`(?i)\beval\s*\(`)},
	{"transformNode", regexp.MustCompile(`(?i)\btransformNode\b`)},
	{"msxsl:script", regexp.MustCompile(`(?i)msxsl:script`)},
	{"DOMDocument", regexp.MustCompile(`(?i)\b(?:MSXML2\.)?DOMDocument\b|Microsoft\.XMLDOM`)},
	{"WScript.Shell", regexp.MustCompile(`(?i)WScript\.Shell`)},
	{"ActiveXObject", regexp.MustCompile(`(?i)\bActiveXObject\b`)},
	{"CreateObject", regexp.MustCompile(`(?i)\bCreateObject\b`)},
	{"powershell", regexp.MustCompile(`(?i)\bpowershell(?:\.exe)?\b`)},
	{"cmd.exe", regexp.MustCompile(`(?i)\bcmd(?:\.exe)?\b`)},
	{"DotNetToJScript", regexp.MustCompile(`(?i)DotNetToJScript|BinaryFormatter|MemoryStream|Deserialize_2`)},
	{"fromCharCode", regexp.MustCompile(`(?i)\bfromCharCode\b`)},
	{"atob", regexp.MustCompile(`(?i)\batob\s*\(`)},
}

var (
	reGrimApds       = regexp.MustCompile(`(?i)apds\.dll`)
	reGrimResRedir   = regexp.MustCompile(`(?i)res://[^\s"'<>]*(?:redirect|apds|javascript:|#)`)
	reGrimRedirect   = regexp.MustCompile(`(?i)redirect\.html`)
	reGrimHashJS     = regexp.MustCompile(`(?i)#\s*javascript:`)
	reGrimEval       = regexp.MustCompile(`(?i)\beval\s*\(`)
	reXSLTAbuse      = regexp.MustCompile(`(?i)(?:\btransformNode\b|msxsl:script|\bActiveXObject\b|\b(?:MSXML2\.)?DOMDocument\b|Microsoft\.XMLDOM)`)
	reURI            = regexp.MustCompile(`(?i)\b(?:https?|res)://[^\s"'<>]{3,512}`)
	reStringTag      = regexp.MustCompile(`(?is)<String\b[^>]*>(.*?)</String>`)
	reStringTables   = regexp.MustCompile(`(?is)<StringTables\b[^>]*>(.*?)</StringTables>`)
	reFavorites      = regexp.MustCompile(`(?is)<Favorites\b[^>]*>(.*?)</Favorites>`)
	reCustomViews    = regexp.MustCompile(`(?is)<CustomViews\b[^>]*>(.*?)</CustomViews>`)
	reConsoleFileTag = regexp.MustCompile(`(?is)<(?:MMC_)?ConsoleFile\b([^>]*)>`)
	reVersionAttr    = regexp.MustCompile(`(?i)\bConsoleVersion\s*=\s*["']([^"']+)["']`)
	reModeAttr       = regexp.MustCompile(`(?i)\bProgramMode\s*=\s*["']([^"']+)["']`)
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer for Microsoft Management Console (.msc) files.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ArtifactParser   = (*Parser)(nil)
)

// New returns a new mmcconsole@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactMMCConsole }

// Detect matches .msc files case-insensitively.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	return strings.HasSuffix(base, ".msc")
}

// ConfirmContent checks whether the leading bytes (up to 4096 bytes) contain
// <MMC_ConsoleFile in UTF-8 or UTF-16LE encoding.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) < len(mmcMarkerUTF8) {
		return false
	}
	if len(header) > maxSniffBytes {
		header = header[:maxSniffBytes]
	}
	if bytes.Contains(bytes.ToLower(header), mmcMarkerUTF8) {
		return true
	}
	// Check UTF-16LE encoding (ASCII chars interleaved with 0x00).
	if containsUTF16LEMarker(header, mmcMarkerUTF16LE) {
		return true
	}
	return false
}

// Parse parses absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads a single .msc file in bounded read-only mode and
// emits a model.EventMMCConsole event.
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
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrInvalidMMC)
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

func parseBytes(raw []byte, logicalPath, user string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{RecordsRead: 1}

	text := decodeMMCText(raw)
	if !strings.Contains(strings.ToLower(text), "<mmc_consolefile") {
		cov.RecordsFailed = 1
		return parsers.ParseResult{Coverage: cov}, ErrInvalidMMC
	}

	// Attempt strict XML extraction first; fall back to tolerant regex/byte
	// scanning when malformed inner HTML/XML breaks strict decoding.
	strictStrings, consoleVersion, consoleMode, strictOK := parseStrictXML(text)
	parseMode := "strict"
	stringEntries := strictStrings
	if !strictOK {
		parseMode = "tolerant"
		stringEntries = extractTolerantStrings(text)
		if consoleVersion == "" {
			if m := reVersionAttr.FindStringSubmatch(text); len(m) >= 2 {
				consoleVersion = strings.TrimSpace(m[1])
			}
		}
		if consoleMode == "" {
			if m := reModeAttr.FindStringSubmatch(text); len(m) >= 2 {
				consoleMode = strings.TrimSpace(m[1])
			}
		}
	} else {
		// Even if strict XML succeeded, ensure we didn't miss CDATA/inline sections.
		if len(stringEntries) == 0 {
			stringEntries = extractTolerantStrings(text)
		}
	}

	// Extract additional sections tolerantly.
	var sectionTexts []string
	for _, reSec := range []*regexp.Regexp{reStringTables, reFavorites, reCustomViews} {
		for _, m := range reSec.FindAllStringSubmatch(text, 16) {
			if len(m) >= 2 && strings.TrimSpace(m[1]) != "" {
				sectionTexts = append(sectionTexts, m[1])
			}
		}
	}
	for _, m := range reConsoleFileTag.FindAllStringSubmatch(text, 8) {
		if len(m) >= 2 && strings.TrimSpace(m[1]) != "" {
			sectionTexts = append(sectionTexts, m[1])
		}
	}

	indicators := make(map[string]bool)
	urls := make(map[string]bool)
	grimDetected := false
	xsltDetected := false
	stringTableHits := 0
	var payloadPreview string
	var matchedPayloads []string

	inspectChunk := func(rawVal string, fromStringTable bool) {
		if strings.TrimSpace(rawVal) == "" {
			return
		}
		decoded := html.UnescapeString(rawVal)
		candidates := []string{rawVal}
		if decoded != rawVal {
			candidates = append(candidates, decoded)
		}

		hit := false
		for _, s := range candidates {
			for _, p := range scriptIndicatorPatterns {
				if p.re.MatchString(s) {
					indicators[p.name] = true
					hit = true
				}
			}
			if isGrimResourceText(s) {
				grimDetected = true
				hit = true
			}
			if reXSLTAbuse.MatchString(s) {
				xsltDetected = true
				hit = true
			}
			for _, u := range reURI.FindAllString(s, 16) {
				u = strings.TrimRight(u, ".,;:\"')")
				if u != "" && len(urls) < maxURLs {
					urls[u] = true
				}
			}
		}

		if hit {
			if fromStringTable {
				stringTableHits++
			}
			previewCandidate := sanitizePreview(decoded, maxPayloadPreview)
			if payloadPreview == "" && previewCandidate != "" {
				payloadPreview = previewCandidate
			}
			if len(matchedPayloads) < 16 {
				matchedPayloads = append(matchedPayloads, clip(decoded, 1024))
			}
		}
	}

	for _, entry := range stringEntries {
		inspectChunk(entry, true)
	}
	for _, sec := range sectionTexts {
		inspectChunk(sec, false)
	}
	// Final whole-document sweep catches payloads placed outside standard tags.
	inspectChunk(text, false)

	indList := sortedKeys(indicators)
	urlList := sortedKeys(urls)

	extra := map[string]string{
		"grimresource_detected": strconv.FormatBool(grimDetected),
		"xslt_abuse_detected":   strconv.FormatBool(xsltDetected),
		"string_table_hits":     strconv.Itoa(stringTableHits),
		"xml_parse_mode":        parseMode,
	}
	if len(indList) > 0 {
		extra["script_indicators"] = clip(strings.Join(indList, ","), maxFieldLen)
	}
	if len(urlList) > 0 {
		extra["urls"] = clip(strings.Join(urlList, ","), maxFieldLen)
	}
	if payloadPreview != "" {
		extra["payload_preview"] = clip(payloadPreview, maxPayloadPreview)
	}
	if consoleVersion != "" {
		extra["console_version"] = clip(consoleVersion, 64)
	}
	if consoleMode != "" {
		extra["console_mode"] = clip(consoleMode, 64)
	}

	ref := "mmc:" + path.Base(strings.ReplaceAll(logicalPath, `\`, "/"))
	ev := model.Event{
		User:            user,
		EventType:       model.EventMMCConsole,
		FilePath:        logicalPath,
		ArtifactType:    model.ArtifactMMCConsole,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"xml_parse_mode":        parseMode,
		"grimresource_detected": grimDetected,
		"xslt_abuse_detected":   xsltDetected,
		"string_table_hits":     stringTableHits,
		"script_indicators":     indList,
		"urls":                  urlList,
		"matched_payloads":      matchedPayloads,
	}
	rawJSON, _ := json.Marshal(rawObj)

	cov.Mapped = 1
	cov.Undated = 1
	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             clip(string(rawJSON), maxRawBytes),
		}},
	}, nil
}

func parseStrictXML(text string) (stringEntries []string, consoleVersion, consoleMode string, ok bool) {
	dec := xml.NewDecoder(strings.NewReader(text))
	dec.Strict = true

	var inString bool
	var cur strings.Builder

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return stringEntries, consoleVersion, consoleMode, true
		}
		if err != nil {
			return nil, consoleVersion, consoleMode, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch strings.ToLower(t.Name.Local) {
			case "mmc_consolefile":
				for _, attr := range t.Attr {
					switch strings.ToLower(attr.Name.Local) {
					case "consoleversion":
						consoleVersion = strings.TrimSpace(attr.Value)
					case "programmode":
						consoleMode = strings.TrimSpace(attr.Value)
					}
				}
			case "string":
				inString = true
				cur.Reset()
			}
		case xml.EndElement:
			if strings.EqualFold(t.Name.Local, "string") && inString {
				inString = false
				if len(stringEntries) < maxStringEntries {
					stringEntries = append(stringEntries, cur.String())
				}
			}
		case xml.CharData:
			if inString {
				cur.Write(t)
			}
		}
	}
}

func extractTolerantStrings(text string) []string {
	var out []string
	// Prioritize <String> elements inside <StringTables> blocks, then scan whole file if needed.
	tables := reStringTables.FindAllStringSubmatch(text, 16)
	if len(tables) > 0 {
		for _, tbl := range tables {
			if len(tbl) < 2 {
				continue
			}
			for _, m := range reStringTag.FindAllStringSubmatch(tbl[1], maxStringEntries-len(out)) {
				if len(m) >= 2 {
					out = append(out, m[1])
				}
			}
			if len(out) >= maxStringEntries {
				return out
			}
		}
	}
	if len(out) == 0 {
		for _, m := range reStringTag.FindAllStringSubmatch(text, maxStringEntries) {
			if len(m) >= 2 {
				out = append(out, m[1])
			}
		}
	}
	return out
}

func isGrimResourceText(s string) bool {
	return reGrimApds.MatchString(s) ||
		reGrimResRedir.MatchString(s) ||
		reGrimRedirect.MatchString(s) ||
		reGrimHashJS.MatchString(s) ||
		reGrimEval.MatchString(s)
}

func decodeMMCText(raw []byte) string {
	// UTF-16LE BOM.
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		return decodeUTF16LE(raw[2:])
	}
	// Heuristic UTF-16LE without BOM (e.g., "<\x00M\x00M\x00C\x00" or "?\x00x\x00m\x00l\x00").
	if looksLikeUTF16LEHeader(raw) {
		return decodeUTF16LE(raw)
	}
	// UTF-8 BOM.
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	return string(raw)
}

func looksLikeUTF16LEHeader(b []byte) bool {
	sample := b
	if len(sample) > 128 {
		sample = sample[:128]
	}
	if len(sample) < 8 {
		return false
	}
	n := len(sample) / 2
	zeros := 0
	for i := 0; i < n; i++ {
		if sample[i*2+1] == 0x00 && sample[i*2] >= 0x09 && sample[i*2] <= 0x7E {
			zeros++
		}
	}
	return float64(zeros)/float64(n) >= 0.70
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	units := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		units = append(units, binary.LittleEndian.Uint16(b[i*2:i*2+2]))
	}
	return string(utf16.Decode(units))
}

func encodeUTF16LELower(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out = append(out, c, 0x00)
	}
	return out
}

func containsUTF16LEMarker(header, markerLower []byte) bool {
	if len(header) < len(markerLower) {
		return false
	}
	// Lowercase only ASCII bytes while preserving NUL bytes.
	norm := make([]byte, len(header))
	for i, c := range header {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		norm[i] = c
	}
	return bytes.Contains(norm, markerLower)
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
