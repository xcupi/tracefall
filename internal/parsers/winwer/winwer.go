// Package winwer parses Windows Error Reporting (Report.wer) crash and hang
// reports found under ProgramData\Microsoft\Windows\WER\{ReportArchive,ReportQueue}
// and Users\<user>\AppData\Local\Microsoft\Windows\WER.
//
// Report.wer files are plain key=value INI-style text typically encoded in
// UTF-16LE with a BOM (or UTF-8/ASCII). They record the crashing executable's
// full path (AppPath), faulting module, exception code, loaded DLL list, and
// exact UTC EventTime (Windows FILETIME) -- surviving even after an attacker
// deletes the binary from disk.
package winwer

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName    = "winwer@1"
	maxFileBytes  = 4 << 20 // 4 MiB
	maxLoadedMods = 64
	maxFieldLen   = 1024
	filetimeEpoch = 116444736000000000 // 100ns intervals between 1601-01-01 and 1970-01-01
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, and parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsWER }

// Detect matches Report.wer and other *.wer crash report files.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	return base == "report.wer" || strings.HasSuffix(base, ".wer")
}

// DetectContent identifies a renamed WER report by its distinctive key=value
// structure (Version= combined with WER-specific fields).
func (Parser) DetectContent(header []byte) bool {
	return looksLikeWER(header)
}

// ConfirmContent verifies that a *.wer filename actually carries Windows Error
// Reporting key=value content.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeWER(header)
}

func looksLikeWER(header []byte) bool {
	if len(header) < 16 {
		return false
	}
	text, ok := decodeWERText(header)
	if !ok {
		return false
	}
	hasVersion := false
	werKeys := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		k, _, cut := strings.Cut(line, "=")
		if !cut {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "version":
			hasVersion = true
		case "eventtype", "eventtime", "reporttype", "reportidentifier", "apppath", "appname", "friendlyeventname", "consentkey":
			werKeys++
		}
	}
	return hasVersion && werKeys >= 2
}

// Parse reads a Report.wer file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a Report.wer file into a normalized application_crash event.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("winwer: file exceeds %d bytes", maxFileBytes)
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	text, ok := decodeWERText(raw)
	if !ok {
		return parsers.ParseResult{}, fmt.Errorf("winwer: unreadable text encoding")
	}

	kv := make(map[string]string, 64)
	sigNames := map[int]string{}
	sigVals := map[int]string{}
	loadedMods := map[int]string{}

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r\x00"))
		if line == "" {
			continue
		}
		k, v, hasEq := strings.Cut(line, "=")
		if !hasEq {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || v == "" {
			continue
		}
		lowerK := strings.ToLower(k)
		if strings.HasPrefix(lowerK, "sig[") {
			if idx, suffix, ok := parseIndexedKey(lowerK, "sig["); ok {
				switch suffix {
				case ".name":
					sigNames[idx] = v
				case ".value":
					sigVals[idx] = v
				}
			}
			continue
		}
		if strings.HasPrefix(lowerK, "loadedmodule[") {
			if idx, suffix, ok := parseIndexedKey(lowerK, "loadedmodule["); ok && suffix == "" {
				loadedMods[idx] = v
			}
			continue
		}
		if _, exists := kv[lowerK]; !exists {
			kv[lowerK] = clip(v, maxFieldLen)
		}
	}

	if len(kv) == 0 {
		return parsers.ParseResult{}, nil
	}

	// Parse UTC EventTime (64-bit Windows FILETIME).
	var ts time.Time
	if et := kv["eventtime"]; et != "" {
		if ft, err := strconv.ParseUint(et, 10, 64); err == nil {
			ts = filetimeToUTC(ft)
		}
	}

	// Extract signature fields (Application Name, Fault Module Name, Exception Code, etc.).
	sigMap := make(map[string]string, len(sigNames))
	for idx, name := range sigNames {
		if val := sigVals[idx]; val != "" {
			sigMap[strings.ToLower(strings.TrimSpace(name))] = clip(val, 512)
		}
	}

	appPath := kv["apppath"]
	appName := firstNonEmpty(kv["appname"], sigMap["application name"], sigMap["problem signature 01"])
	if appName == "" && appPath != "" {
		appName = winBase(appPath)
	}
	faultModule := firstNonEmpty(sigMap["fault module name"], sigMap["module name"], kv["faultingmodule"])
	excCode := firstNonEmpty(sigMap["exception code"], kv["exceptioncode"])
	excOffset := firstNonEmpty(sigMap["exception offset"], sigMap["fault module offset"])

	// Sort loaded modules deterministically, keeping up to maxLoadedMods and
	// highlighting modules loaded from non-system/user-writable paths.
	modIdxs := make([]int, 0, len(loadedMods))
	for idx := range loadedMods {
		modIdxs = append(modIdxs, idx)
	}
	sort.Ints(modIdxs)
	var allMods []string
	var nonSysMods []string
	for _, idx := range modIdxs {
		m := clip(loadedMods[idx], 512)
		if len(allMods) < maxLoadedMods {
			allMods = append(allMods, m)
		}
		if isNonSystemModulePath(m) && len(nonSysMods) < 16 {
			nonSysMods = append(nonSysMods, m)
		}
	}

	sourcePath := ctx.EvidencePath
	if sourcePath == "" {
		sourcePath = filepath.ToSlash(absPath)
	}
	user := normalize.UserFromEvidencePath(sourcePath)

	extra := map[string]string{
		"wer_source_file":   filepath.Base(absPath),
		"wer_event_type":    kv["eventtype"],
		"friendly_event":    kv["friendlyeventname"],
		"report_identifier": kv["reportidentifier"],
		"report_type":       kv["reporttype"],
		"consent_key":       kv["consentkey"],
		"app_name":          appName,
		"app_path":          appPath,
		"faulting_module":   faultModule,
		"exception_code":    excCode,
		"exception_offset":  excOffset,
		"target_app_ver":    kv["targetappver"],
		"os_version":        kv["osversion"],
		"timestamp_known":   strconv.FormatBool(!ts.IsZero()),
		"timestamp_basis":   "Windows Error Reporting EventTime (64-bit UTC FILETIME)",
		"evidence_meaning":  "Windows Error Reporting recorded an application crash or fault for this binary path at EventTime; proves execution reached a fault condition and survives binary deletion.",
	}
	if len(loadedMods) > 0 {
		extra["loaded_module_count"] = strconv.Itoa(len(loadedMods))
		extra["loaded_modules"] = clip(strings.Join(allMods, "; "), 2048)
	}
	if len(nonSysMods) > 0 {
		extra["non_system_loaded_modules"] = clip(strings.Join(nonSysMods, "; "), 1024)
	}
	for k, v := range extra {
		if strings.TrimSpace(v) == "" {
			delete(extra, k)
		}
	}

	ref := "wer:" + filepath.Base(filepath.Dir(absPath)) + "/" + filepath.Base(absPath)
	if rid := kv["reportidentifier"]; rid != "" {
		ref = "wer:" + rid
	}

	ev := model.Event{
		Timestamp:       ts,
		User:            user,
		EventType:       model.EventApplicationCrash,
		ProcessName:     appName,
		ProcessPath:     appPath,
		FilePath:        firstNonEmpty(appPath, sourcePath),
		ArtifactType:    model.ArtifactWindowsWER,
		Parser:          parserName,
		Confidence:      0.95,
		SourceReference: ref,
		Extra:           extra,
	}

	rawBlob, _ := json.Marshal(map[string]any{
		"source_path":       sourcePath,
		"event_time_utc":    ts,
		"event_type":        kv["eventtype"],
		"report_identifier": kv["reportidentifier"],
		"app_name":          appName,
		"app_path":          appPath,
		"faulting_module":   faultModule,
		"exception_code":    excCode,
		"loaded_modules":    allMods,
		"signatures":        sigMap,
	})

	return parsers.ParseResult{
		Events: []model.Event{ev},
		Raw:    []model.RawEvidence{{SourceReference: ref, Raw: string(rawBlob)}},
	}, nil
}

func decodeWERText(b []byte) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	// UTF-16LE with BOM (standard Windows Report.wer encoding).
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		return decodeUTF16LE(b[2:]), true
	}
	// UTF-16BE with BOM.
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		return decodeUTF16BE(b[2:]), true
	}
	// Heuristic for BOM-less UTF-16LE ASCII text (e.g. "V\x00e\x00r\x00s\x00").
	if len(b) >= 8 && b[1] == 0 && b[3] == 0 && b[5] == 0 && b[0] >= 0x20 && b[0] < 0x7F {
		return decodeUTF16LE(b), true
	}
	// Reject binary NUL bytes for UTF-8/ASCII.
	if bytes.IndexByte(b, 0) >= 0 {
		return "", false
	}
	body := bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	// Allow partial trailing UTF-8 sequence when checking a truncated header slice.
	for trim := 0; trim <= 3 && trim <= len(body); trim++ {
		if utf8.Valid(body[:len(body)-trim]) {
			return string(body[:len(body)-trim]), true
		}
	}
	return "", false
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	u := make([]uint16, 0, n)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:i+2]))
	}
	return string(utf16.Decode(u))
}

func decodeUTF16BE(b []byte) string {
	n := len(b) / 2
	u := make([]uint16, 0, n)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.BigEndian.Uint16(b[i:i+2]))
	}
	return string(utf16.Decode(u))
}

func parseIndexedKey(lowerKey, prefix string) (int, string, bool) {
	rest := strings.TrimPrefix(lowerKey, prefix)
	closeIdx := strings.IndexByte(rest, ']')
	if closeIdx <= 0 {
		return 0, "", false
	}
	n, err := strconv.Atoi(rest[:closeIdx])
	if err != nil || n < 0 {
		return 0, "", false
	}
	return n, rest[closeIdx+1:], true
}

func filetimeToUTC(ft uint64) time.Time {
	if ft <= filetimeEpoch {
		return time.Time{}
	}
	t := time.Unix(0, int64((ft-filetimeEpoch)*100)).UTC()
	if t.Year() < 1995 || t.Year() > 2100 {
		return time.Time{}
	}
	return t
}

func isNonSystemModulePath(p string) bool {
	lower := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	for _, marker := range []string{`\users\`, `\temp\`, `\tmp\`, `\programdata\`, `\appdata\`, `\public\`, `\perflogs\`} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func winBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
