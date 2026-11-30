// Package winpca parses Windows 11 22H2+ Program Compatibility Assistant (PCA)
// text artifacts written by PcaSvc under C:\Windows\appcompat\pca\:
//
//   - PcaAppLaunchDic.txt (ANSI/Windows-1252 or UTF-8, CRLF, 2 pipe-delimited
//     fields: <FullPath>|<LastExecutionTimeUTC>)
//   - PcaGeneralDb0.txt and PcaGeneralDb1.txt (UTF-16LE with or without BOM,
//     CRLF, 8 pipe-delimited fields:
//     <CreationTimeUTC>|<RecordType>|<FilePath>|<ProductName>|<CompanyName>|<ProductVersion>|<ProgramId>|<Message>)
//
// All recorded timestamps in both artifacts are UTC (YYYY-MM-DD HH:MM:SS.fff).
// RecordType values follow PcaSvc semantics documented in DFIR reverse
// engineering (Sygnia / AboutDFIR):
//
//   - 0: installer_failed
//   - 1: driver_blocked (BYOVD / HVCI / CET block dialog)
//   - 2: abnormal_process_exit
//   - 3: pca_resolve_called
//   - 4: undocumented_4 (preserved raw)
//
// PcaAppLaunchDic.txt is ANSI-encoded on Windows 11 and may contain a trailing
// truncated line without a pipe separator when a non-ANSI path was executed;
// such lines are tolerated and counted rather than failing the parse. Empty
// rotation files (e.g. a 0-byte PcaGeneralDb1.txt) succeed with zero events.
package winpca

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "winpca@1"
	maxFileBytes = 64 << 20 // 64 MiB (PcaGeneralDb rotates around 2 MB)
	maxFieldLen  = 4096
)

// Parser implements parsers.ArtifactParser and parsers.ContentConfirmer.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsPCA }

func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	switch base {
	case "pcaapplaunchdic.txt", "pcageneraldb0.txt", "pcageneraldb1.txt":
		return true
	}
	return false
}

// ConfirmContent confirms a PCA filename match against its leading bytes.
// Empty 0-byte rotation files (such as an unused PcaGeneralDb1.txt) are
// admitted cleanly so discovery does not report them as unsupported.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 {
		return true
	}
	text := decodePCAText(header)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if strings.Contains(line, "|") {
			return true
		}
		// Tolerate a single truncated ANSI path line in PcaAppLaunchDic.txt
		// (e.g. "C:\..." or "\\server\...").
		if looksLikeWindowsPath(line) {
			return true
		}
		return false
	}
	return true
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("winpca: file exceeds %d bytes", maxFileBytes)
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return parsers.ParseResult{}, nil
	}

	sourceName := filepath.Base(absPath)
	if ctx.EvidencePath != "" {
		sourceName = filepath.Base(strings.ReplaceAll(ctx.EvidencePath, `\`, "/"))
	}
	isGeneralDB := strings.HasPrefix(strings.ToLower(sourceName), "pcageneraldb")

	text := decodePCAText(raw)
	var out parsers.ParseResult
	truncated := 0
	unparsed := 0

	for i, l := range strings.Split(text, "\n") {
		lineNo := i + 1
		l = strings.TrimRight(l, "\r")
		trimmed := strings.TrimSpace(l)
		if trimmed == "" {
			continue
		}
		if isGeneralDB {
			ev, ok := parseGeneralDBLine(trimmed, lineNo, sourceName)
			if !ok {
				unparsed++
				continue
			}
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ev.SourceReference, Raw: trimmed})
		} else {
			ev, isTrunc, ok := parseAppLaunchLine(trimmed, lineNo, sourceName)
			if isTrunc {
				truncated++
				continue
			}
			if !ok {
				unparsed++
				continue
			}
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ev.SourceReference, Raw: trimmed})
		}
	}

	if len(out.Events) > 0 {
		if truncated > 0 {
			out.Events[0].Extra["truncated_lines"] = strconv.Itoa(truncated)
		}
		if unparsed > 0 {
			out.Events[0].Extra["unparsed_lines"] = strconv.Itoa(unparsed)
		}
	}
	return out, nil
}

func parseAppLaunchLine(l string, lineNo int, sourceName string) (ev model.Event, truncated bool, ok bool) {
	idx := strings.LastIndexByte(l, '|')
	if idx < 0 {
		if looksLikeWindowsPath(l) {
			return model.Event{}, true, false
		}
		return model.Event{}, false, false
	}
	exePath := strings.TrimSpace(l[:idx])
	tsRaw := strings.TrimSpace(l[idx+1:])
	if exePath == "" {
		return model.Event{}, false, false
	}
	ts, hasTS := parsePCATime(tsRaw)
	if !hasTS {
		return model.Event{}, false, false
	}
	ref := "line:" + strconv.Itoa(lineNo)
	extra := map[string]string{
		"pca_source":      "app_launch_dic",
		"pca_file":        sourceName,
		"timestamp_basis": "pca_last_execution_utc",
		"last_run_utc":    ts.Format(time.RFC3339Nano),
		"line_number":     strconv.Itoa(lineNo),
	}
	if u := extractWindowsProfileUser(exePath); u != "" {
		extra["path_user"] = u
	}
	return model.Event{
		Timestamp:       ts,
		EventType:       model.EventWindowsPCA,
		ProcessName:     clip(baseName(exePath), 256),
		ProcessPath:     clip(exePath, maxFieldLen),
		FilePath:        clip(exePath, maxFieldLen),
		ArtifactType:    model.ArtifactWindowsPCA,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}, false, true
}

func parseGeneralDBLine(l string, lineNo int, sourceName string) (model.Event, bool) {
	// PcaGeneralDb0/1.txt has 8 pipe-delimited fields:
	// 0: CreationTime (UTC)
	// 1: RecordType (0..4)
	// 2: FilePath (lowercased, may contain %USERPROFILE%/%USERNAME%/usersxxxxxxxx)
	// 3: ProductName
	// 4: CompanyName
	// 5: ProductVersion
	// 6: ProgramId
	// 7: Message (may contain pipes in rare messages; keep remainder joined)
	fields := strings.SplitN(l, "|", 8)
	if len(fields) < 8 {
		return model.Event{}, false
	}
	ts, ok := parsePCATime(strings.TrimSpace(fields[0]))
	if !ok {
		return model.Event{}, false
	}
	recType := strings.TrimSpace(fields[1])
	exePath := strings.TrimSpace(fields[2])
	product := strings.TrimSpace(fields[3])
	company := strings.TrimSpace(fields[4])
	version := strings.TrimSpace(fields[5])
	programID := strings.TrimSpace(fields[6])
	message := strings.TrimSpace(fields[7])

	ref := "line:" + strconv.Itoa(lineNo)
	extra := map[string]string{
		"pca_source":        "general_db",
		"pca_file":          sourceName,
		"timestamp_basis":   "pca_event_creation_utc",
		"record_type":       recType,
		"record_type_label": recordTypeLabel(recType),
		"line_number":       strconv.Itoa(lineNo),
	}
	if product != "" {
		extra["product_name"] = clip(product, 512)
	}
	if company != "" {
		extra["company_name"] = clip(company, 512)
	}
	if version != "" {
		extra["product_version"] = clip(version, 128)
	}
	if programID != "" {
		extra["program_id"] = clip(programID, 128)
	}
	if message != "" {
		extra["message"] = clip(message, maxFieldLen)
	}
	if u := extractWindowsProfileUser(exePath); u != "" {
		extra["path_user"] = u
	}

	return model.Event{
		Timestamp:       ts,
		EventType:       model.EventWindowsPCA,
		ProcessName:     clip(baseName(exePath), 256),
		ProcessPath:     clip(exePath, maxFieldLen),
		FilePath:        clip(exePath, maxFieldLen),
		ArtifactType:    model.ArtifactWindowsPCA,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}, true
}

// recordTypeLabel maps PcaSvc numeric record types per Sygnia's reverse
// engineering of PcaSvc.
func recordTypeLabel(code string) string {
	switch code {
	case "0":
		return "installer_failed"
	case "1":
		return "driver_blocked"
	case "2":
		return "abnormal_process_exit"
	case "3":
		return "pca_resolve_called"
	case "4":
		return "undocumented_4"
	default:
		if code == "" {
			return "unknown"
		}
		return "unknown_" + code
	}
}

var pcaTimeLayouts = []string{
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
	time.RFC3339Nano,
}

func parsePCATime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range pcaTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			if t.Year() < 1990 || t.Year() > 2100 {
				return time.Time{}, false
			}
			return t, true
		}
	}
	return time.Time{}, false
}

// decodePCAText decodes UTF-16LE (with or without BOM), UTF-16BE (with BOM),
// UTF-8 (with optional BOM), or Windows-1252 / Latin-1 fallback.
func decodePCAText(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		return strings.TrimPrefix(decodeUTF16(b[2:], binary.LittleEndian), "\uFEFF")
	}
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		return strings.TrimPrefix(decodeUTF16(b[2:], binary.BigEndian), "\uFEFF")
	}
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return string(b[3:])
	}
	// Detect BOM-less UTF-16LE (NUL bytes in odd positions within leading bytes).
	probe := len(b)
	if probe > 64 {
		probe = 64
	}
	nulOdd := 0
	for i := 1; i < probe; i += 2 {
		if b[i] == 0 {
			nulOdd++
		}
	}
	if probe >= 4 && nulOdd >= probe/4 {
		return strings.TrimPrefix(decodeUTF16(b, binary.LittleEndian), "\uFEFF")
	}
	// UTF-8 or CP-1252 / Latin-1 fallback for ANSI PcaAppLaunchDic.txt.
	if isValidUTF8Bytes(b) {
		return strings.TrimPrefix(string(b), "\uFEFF")
	}
	var sb strings.Builder
	sb.Grow(len(b))
	for _, ch := range b {
		sb.WriteRune(rune(ch))
	}
	return sb.String()
}

func decodeUTF16(b []byte, order binary.ByteOrder) string {
	n := len(b) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = order.Uint16(b[2*i : 2*i+2])
	}
	return string(utf16.Decode(u))
}

func isValidUTF8Bytes(b []byte) bool {
	return string(bytes.ToValidUTF8(b, []byte("\x00"))) == string(b) || !bytes.Contains(b, []byte{0}) && bytes.Equal(bytes.ToValidUTF8(b, []byte{0xEF, 0xBF, 0xBD}), b)
}

func looksLikeWindowsPath(s string) bool {
	if len(s) >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	return strings.HasPrefix(s, `\\`) || strings.HasPrefix(s, `%`)
}

func baseName(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func extractWindowsProfileUser(p string) string {
	parts := strings.Split(strings.ReplaceAll(p, "/", `\`), `\`)
	for i, part := range parts {
		if strings.EqualFold(part, "users") && i+1 < len(parts) {
			cand := strings.TrimSpace(parts[i+1])
			lower := strings.ToLower(cand)
			if cand != "" && lower != "public" && lower != "default" && lower != "default user" && !strings.HasPrefix(lower, "%") {
				return cand
			}
		}
	}
	return ""
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}
