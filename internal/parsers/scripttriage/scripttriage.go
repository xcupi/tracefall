package scripttriage

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName    = "scripttriage@1"
	maxSniffBytes = 4096
	maxFileBytes  = 4 << 20 // 4 MiB bounded read cap
	maxRawBytes   = 16 << 10
	maxFieldLen   = 1024
	maxURLs       = 32
	maxIPs        = 32
)

// ErrInvalidInput indicates a path could not be read as a regular script file.
var ErrInvalidInput = errors.New("scripttriage: invalid script input")

// TriageResult holds static triage findings produced by AnalyzeContent.
// Suspicious is true only when concrete malicious or high-signal forensic
// indicators match; clean benign scripts return Suspicious == false.
type TriageResult struct {
	Suspicious           bool
	EventType            string
	ScriptKind           string
	ScriptLang           string
	HighRisk             bool
	Indicators           []string
	SeverityHint         string
	DeobfuscationApplied bool
	DeobfuscationStages  []string
	URLs                 []string
	IPs                  []string
	DecodedPreview       string
	ObfuscationScore     string
	ConstCount           int
	ArrayCount           int
	EncodedBlobCount     int
	DecodedText          string

	// HTML smuggling payload metadata (when an embedded payload is extracted).
	SmuggledFilename string
	SmuggledMIME     string
	SmuggledSize     int
	SmuggledMagic    string
	SmuggledSHA256   string

	// InStartupFolder is true when the script resides inside a Windows Startup folder.
	InStartupFolder bool
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer for standalone script, webshell, HTML smuggling,
// and KDE Plasma plasmoid static triage.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ArtifactParser   = (*Parser)(nil)
)

// New returns a new scripttriage@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactScriptFile }

var scriptExtensions = map[string]bool{
	".ps1":  true,
	".psm1": true,
	".sh":   true,
	".bash": true,
	".hta":  true,
	".vbs":  true,
	".vbe":  true,
	".js":   true,
	".jse":  true,
	".wsf":  true,
	".bat":  true,
	".cmd":  true,
}

var webExtensions = map[string]bool{
	".php":   true,
	".phtml": true,
	".php5":  true,
	".asp":   true,
	".aspx":  true,
	".jsp":   true,
	".jspx":  true,
	".html":  true,
	".htm":   true,
}

var binaryMagicPrefixes = [][]byte{
	[]byte("MZ"),
	[]byte("\x7fELF"),
	[]byte("PK\x03\x04"),
	[]byte("\x89PNG"),
	[]byte("\xff\xd8\xff"),
	[]byte("%PDF-"),
	[]byte("SQLite format"),
	[]byte("MDMP"),
	[]byte("regf"),
	[]byte("ElfFile"),
}

var bulkSkipPathFragments = []string{
	"/inetcache/",
	"/microsoftedge/cache/",
	"/temporary internet files/",
	"/appcache/",
	"/code cache/",
	"/cache_data/",
	"/gpucache/",
	"/node_modules/",
	"/wp-includes/",
	"/wp-admin/includes/",
	"/wp-admin/js/",
	"/wp-admin/css/",
	"/site-packages/",
	"/packages/microsoft.windows.",
}

var (
	// Chromium-family (Chrome, Edge, Brave, Vivaldi, Opera, Chromium) installed
	// browser extension directories (32-char extension ID under profile Extensions/).
	reChromiumUserDataExt = regexp.MustCompile(`/user data/[^/]+/extensions/[a-z]{32}/`)
	reChromiumNixExt      = regexp.MustCompile(`/(?:google/chrome|google-chrome|chromium|microsoft[ -]edge|brave-browser|opera|vivaldi)/[^/]+/extensions/[a-z]{32}/`)
	// Firefox-family installed browser extension directories.
	reFirefoxProfileExt = regexp.MustCompile(`/profiles/[^/]+/extensions/`)
	reFirefoxLinuxExt   = regexp.MustCompile(`/\.mozilla/firefox/[^/]+/extensions/`)
)

// isBrowserExtensionJSPath reports whether normPath (already lowercased and
// slash-normalized) refers to a .js file inside an installed browser profile's
// extensions directory. Browser extension JS executes in the browser sandbox
// rather than Windows Script Host, and large minified extension bundles
// routinely embed benign references to shell/ActiveX tokens.
func isBrowserExtensionJSPath(normPath string) bool {
	if normPath == "" {
		return false
	}
	check := "/" + strings.TrimPrefix(normPath, "/")
	if path.Ext(path.Base(check)) != ".js" {
		return false
	}
	return reChromiumUserDataExt.MatchString(check) ||
		reChromiumNixExt.MatchString(check) ||
		reFirefoxProfileExt.MatchString(check) ||
		reFirefoxLinuxExt.MatchString(check)
}

// Detect matches standalone script, web-root, and KDE Plasma plasmoid file
// extensions. Every match is verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	checkPath := "/" + strings.TrimPrefix(norm, "/")
	for _, frag := range bulkSkipPathFragments {
		if strings.Contains(checkPath, frag) {
			return false
		}
	}
	if isBrowserExtensionJSPath(norm) {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	ext := path.Ext(base)
	if scriptExtensions[ext] || webExtensions[ext] {
		return true
	}
	if ext == ".qml" && (strings.Contains(norm, "plasmoid") || strings.Contains(norm, "plasma")) {
		return true
	}
	return false
}

// ConfirmContent rejects known binary formats and files with >10% NUL bytes,
// while cleanly accepting UTF-8 and UTF-16LE/BE text scripts.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	sample := header
	if len(sample) > maxSniffBytes {
		sample = sample[:maxSniffBytes]
	}

	for _, magic := range binaryMagicPrefixes {
		if bytes.HasPrefix(sample, magic) {
			return false
		}
	}

	// Accept valid UTF-16LE / UTF-16BE scripts (with BOM or alternating NULs).
	if bytes.HasPrefix(sample, []byte{0xff, 0xfe}) {
		return isMostlyPrintable(decodeUTF16(sample[2:], binary.LittleEndian))
	}
	if bytes.HasPrefix(sample, []byte{0xfe, 0xff}) {
		return isMostlyPrintable(decodeUTF16(sample[2:], binary.BigEndian))
	}
	if order, ok := detectUTF16WithoutBOM(sample); ok {
		return isMostlyPrintable(decodeUTF16(sample, order))
	}

	nulCount := bytes.Count(sample, []byte{0x00})
	if nulCount*10 > len(sample) {
		return false
	}
	return true
}

// Parse parses absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads a single script/webroot/plasmoid file bounded to
// 4 MiB and emits an event ONLY when concrete high-signal malicious indicators
// are detected. Clean benign files return 0 events.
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
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrInvalidInput)
	}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{}}, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	cov := &model.ParseCoverage{RecordsRead: 1}
	raw, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, err
	}
	if int64(len(raw)) > maxFileBytes {
		raw = raw[:maxFileBytes]
		cov.LimitReached = true
	}

	if !p.ConfirmContent(raw) {
		cov.Unmapped++
		return parsers.ParseResult{Coverage: cov}, nil
	}

	triage := AnalyzeContent(logicalPath, raw)
	if triage == nil || !triage.Suspicious {
		cov.Unmapped++
		return parsers.ParseResult{Coverage: cov}, nil
	}

	user := normalize.UserFromEvidencePath(ctx.EvidencePath)
	extra := map[string]string{
		"script_kind":           triage.ScriptKind,
		"indicators":            clip(strings.Join(triage.Indicators, ","), maxFieldLen),
		"severity_hint":         triage.SeverityHint,
		"deobfuscation_applied": strconv.FormatBool(triage.DeobfuscationApplied),
		"obfuscation_score":     triage.ObfuscationScore,
	}
	if triage.ScriptLang != "" {
		extra["script_lang"] = triage.ScriptLang
	}
	if triage.HighRisk {
		extra["high_risk"] = "true"
	}
	if len(triage.DeobfuscationStages) > 0 {
		extra["deobfuscation_stages"] = clip(strings.Join(triage.DeobfuscationStages, ","), maxFieldLen)
	}
	if len(triage.URLs) > 0 {
		extra["urls"] = clip(strings.Join(triage.URLs, ","), maxFieldLen)
	}
	if len(triage.IPs) > 0 {
		extra["ips"] = clip(strings.Join(triage.IPs, ","), maxFieldLen)
	}
	if triage.DecodedPreview != "" {
		extra["decoded_preview"] = triage.DecodedPreview
	}
	if triage.SmuggledFilename != "" {
		extra["smuggled_filename"] = clip(triage.SmuggledFilename, maxFieldLen)
	}
	if triage.SmuggledMIME != "" {
		extra["smuggled_mime"] = clip(triage.SmuggledMIME, maxFieldLen)
	}
	if triage.SmuggledSize > 0 {
		extra["smuggled_size"] = strconv.Itoa(triage.SmuggledSize)
	}
	if triage.SmuggledMagic != "" {
		extra["smuggled_magic"] = triage.SmuggledMagic
	}
	if triage.SmuggledSHA256 != "" {
		extra["smuggled_sha256"] = triage.SmuggledSHA256
	}
	if triage.InStartupFolder {
		extra["in_startup_folder"] = "true"
	}
	if logicalPath != "" {
		extra["rel_path"] = logicalPath
	}

	ref := "script:" + path.Base(strings.ReplaceAll(logicalPath, `\`, "/"))
	ev := model.Event{
		User:            user,
		EventType:       triage.EventType,
		FilePath:        logicalPath,
		ArtifactType:    model.ArtifactScriptFile,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}

	rawLimit := maxRawBytes
	for _, ind := range triage.Indicators {
		if ind == "obfuscated_batch" || ind == "embedded_b64_payload" {
			rawLimit = 2048
			break
		}
	}
	rawSnippet := triage.DecodedPreview
	if len(raw) > 0 {
		rawSnippet = clip(decodeTextBytes(raw), rawLimit)
	}

	cov.Mapped++
	cov.Undated++
	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             rawSnippet,
		}},
	}, nil
}

// ---------------- Reusable Analysis Entry Point ----------------

// AnalyzeContent performs bounded static deobfuscation and malicious-indicator
// triage on filename and data. Safe to invoke from other parsers (e.g.
// emailmsg on decoded HTML/script attachments).
func AnalyzeContent(filename string, data []byte) *TriageResult {
	res := &TriageResult{}
	if len(data) == 0 {
		return res
	}
	if len(data) > maxFileBytes {
		data = data[:maxFileBytes]
	}
	if !(Parser{}).ConfirmContent(data) {
		return res
	}

	normName := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(filename), `\`, "/"))
	ext := path.Ext(path.Base(normName))

	// Suppress WSH triage on browser-sandboxed extension .js bundles.
	if ext == ".js" && isBrowserExtensionJSPath(normName) {
		return res
	}

	deob := deobfuscate(ext, data)
	res.DeobfuscationApplied = deob.Applied
	res.DeobfuscationStages = deob.Stages
	res.ConstCount = deob.ConstCount
	res.ArrayCount = deob.ArrayCount
	res.EncodedBlobCount = deob.EncodedBlobCount
	res.ObfuscationScore = fmt.Sprintf("const_count=%d,array_count=%d,encoded_blob_count=%d",
		deob.ConstCount, deob.ArrayCount, deob.EncodedBlobCount)

	combined := deob.WorkingText
	if len(deob.DecodedChunks) > 0 {
		res.DecodedText = strings.Join(deob.DecodedChunks, "\n")
	}

	var inds []string
	var sev string
	var kind string
	var evType string
	var smRes *htmlSmugglingResult

	switch ext {
	case ".php", ".phtml", ".php5":
		inds, sev = detectPHPWebshell(deob.NormalizedOriginal, combined, deob)
		kind = "php_webshell"
		evType = phpWebshellEventType(inds)
		if len(inds) == 0 {
			if sm := detectHTMLSmugglingFull(deob.NormalizedOriginal, combined, false); len(sm.indicators) > 0 {
				inds, sev = sm.indicators, sm.severity
				kind = "html_smuggling"
				smRes = &sm
			}
		}

	case ".asp", ".aspx":
		inds, sev = detectASPWebshell(deob.NormalizedOriginal, combined)
		kind = "asp_webshell"
		evType = model.EventWebShellFile

	case ".jsp", ".jspx":
		inds, sev = detectJSPWebshell(deob.NormalizedOriginal, combined)
		kind = "jsp_webshell"
		evType = model.EventWebShellFile

	case ".html", ".htm":
		sm := detectHTMLSmugglingFull(deob.NormalizedOriginal, combined, true)
		inds, sev = sm.indicators, sm.severity
		kind = "html_smuggling"
		evType = model.EventWebShellFile
		if len(inds) > 0 {
			smRes = &sm
		}

	case ".hta":
		// HTA can carry HTML smuggling (data: URI / Blob / createObjectURL) OR
		// standalone WSH/VBS/JScript/PowerShell execution.
		if sm := detectHTMLSmugglingFull(deob.NormalizedOriginal, combined, false); len(sm.indicators) > 0 {
			inds, sev = sm.indicators, sm.severity
			kind = "html_smuggling"
			evType = model.EventWebShellFile
			smRes = &sm
		} else {
			inds, sev = detectHTA(deob.NormalizedOriginal, combined, deob)
			kind = "hta"
			evType = model.EventScriptTriage
		}

	case ".ps1", ".psm1":
		inds, sev = detectPowerShell(deob.NormalizedOriginal, combined, deob)
		kind = "powershell"
		evType = model.EventScriptTriage

	case ".sh", ".bash":
		inds, sev = detectBash(deob.NormalizedOriginal, combined)
		kind = "bash"
		evType = model.EventScriptTriage

	case ".vbs", ".vbe", ".wsf":
		inds, sev = detectVBScript(deob.NormalizedOriginal, combined, deob)
		kind = "vbscript"
		evType = model.EventScriptTriage

	case ".js", ".jse":
		inds, sev = detectWSHJScript(deob.NormalizedOriginal, combined, deob, ext == ".jse")
		kind = "jscript"
		evType = model.EventScriptTriage
		if len(inds) == 0 {
			lowPath := strings.ToLower(strings.ReplaceAll(filename, `\`, "/"))
			if strings.Contains(lowPath, "plasma") || strings.Contains(lowPath, "plasmoid") {
				if bInds, bSev := detectBash(deob.NormalizedOriginal, combined); len(bInds) > 0 {
					inds, sev = bInds, bSev
					kind = "kde_plasmoid"
				}
			}
		}

	case ".bat", ".cmd":
		inds, sev = detectBatch(deob.NormalizedOriginal, combined)
		kind = "batch"
		evType = model.EventScriptTriage

	case ".qml":
		inds, sev = detectKDEPlasmoid(deob.NormalizedOriginal, combined)
		kind = "kde_plasmoid"
		evType = model.EventScriptTriage

	default:
		// Content-based fallback when called directly by emailmsg on an
		// attachment with a generic or missing extension (e.g. .txt).
		inds, sev, kind, evType, smRes = detectGenericContent(deob.NormalizedOriginal, combined, deob)
	}

	if isWindowsStartupFolderPath(normName) && scriptExtensions[ext] {
		res.InStartupFolder = true
		hasStartupInd := false
		for _, existing := range inds {
			if existing == "startup_folder_script" {
				hasStartupInd = true
				break
			}
		}
		if !hasStartupInd {
			inds = append(inds, "startup_folder_script")
		}
		evType = model.EventScriptTriage
		if kind == "" {
			kind = "script"
		}
		if sev == "" {
			sev = "medium"
		}
	}

	if len(inds) == 0 {
		return res
	}

	if smRes != nil {
		applyHTMLSmugglingResult(res, smRes)
		if smRes.decodedScript != "" {
			combined = combined + "\n" + smRes.decodedScript
		}
	}

	sort.Strings(inds)
	res.Suspicious = true
	res.EventType = evType
	res.ScriptKind = kind
	res.Indicators = inds
	res.SeverityHint = sev
	res.URLs = extractURLs(combined)
	res.IPs = extractScriptIPs(combined)

	previewSrc := deob.NormalizedOriginal
	if res.DecodedText != "" {
		previewSrc = res.DecodedText
	} else if deob.Applied && deob.WorkingText != deob.NormalizedOriginal {
		previewSrc = deob.WorkingText
	}
	res.DecodedPreview = sanitizePreview(previewSrc, maxPreviewBytes)

	return res
}

// ---------------- Detection Rules ----------------

// 1. PHP Webshell
var (
	rePHPEvalDecode      = regexp.MustCompile(`(?i)\b(?:eval|assert)\s*\(\s*(?:@\s*)?(?:base64_decode|gzinflate|gzuncompress|str_rot13|urldecode|hex2bin)\s*\(`)
	rePHPEvalUserInput   = regexp.MustCompile(`(?i)\b(?:eval|assert)\s*\(\s*(?:@\s*)?\$_(?:POST|GET|REQUEST|COOKIE|SERVER|FILES)\b`)
	rePHPPregReplaceE    = regexp.MustCompile(`(?i)\bpreg_replace\s*\(\s*['"][^'"]*\/[a-zA-Z]*e[a-zA-Z]*['"][^\n;]*\$_(?:POST|GET|REQUEST)\b`)
	rePHPExecUserInput   = regexp.MustCompile(`(?i)\b(?:system|shell_exec|passthru|exec|popen|pcntl_exec|proc_open)\s*\([^\n;]*\$_(?:POST|GET|REQUEST|COOKIE)\b`)
	rePHPDynamicUserCall = regexp.MustCompile(`(?i)\$_(?:POST|GET|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)\b`)
	rePHPProcOpen        = regexp.MustCompile(`(?i)\bproc_open\s*\(`)
	rePHPSocketFunc      = regexp.MustCompile(`(?i)\b(?:fsockopen|socket_create|stream_socket_client)\s*\(`)
	rePHPShellBin        = regexp.MustCompile(`(?i)(?:/bin/(?:ba|da|z|a)?sh\b|cmd\.exe\b)`)
	rePHPExecSink        = regexp.MustCompile(`(?i)\b(?:eval|assert|system|shell_exec|passthru|proc_open|create_function|call_user_func(?:_array)?)\s*\(`)
	rePHPSuperGlobal     = regexp.MustCompile(`(?i)\$_(?:POST|GET|REQUEST|COOKIE)\s*\[`)
	rePHPInputStream     = regexp.MustCompile(`(?i)php://input\b`)
	rePHPDecodePrimitive = regexp.MustCompile(`(?i)\b(?:base64_decode|gzuncompress|gzinflate|str_rot13|hex2bin)\s*\(`)
	rePHPCreateFunction  = regexp.MustCompile(`(?i)\bcreate_function\b`)
)

func detectPHPWebshell(orig, combined string, deob deobfuscateResult) ([]string, string) {
	seen := map[string]bool{}
	add := func(k string) { seen[k] = true }

	if rePHPEvalDecode.MatchString(orig) || rePHPEvalDecode.MatchString(combined) {
		add("php_eval_decode")
	}
	if rePHPEvalUserInput.MatchString(combined) || rePHPPregReplaceE.MatchString(combined) {
		add("php_eval_user_input")
	}
	if rePHPExecUserInput.MatchString(combined) {
		add("php_exec_user_input")
	}
	if rePHPDynamicUserCall.MatchString(combined) {
		add("php_dynamic_user_call")
	}
	if rePHPProcOpen.MatchString(combined) && rePHPShellBin.MatchString(combined) {
		add("php_proc_open_shell")
	}
	if rePHPSocketFunc.MatchString(combined) && (rePHPShellBin.MatchString(combined) || rePHPProcOpen.MatchString(combined) || rePHPExecSink.MatchString(combined)) {
		add("php_reverse_shell")
	}
	// Backtick operator wired to request input: a webshell with no named
	// execution sink to match. Check both the normalized source and the
	// deobfuscated working text so a payload assembled by the str_replace
	// loader is still seen.
	if detectPHPBacktickWebshell(combined) || detectPHPBacktickWebshell(orig) {
		add("php_backtick_webshell")
	}

	hasInputStream := rePHPInputStream.MatchString(combined)
	hasDecodePrim := rePHPDecodePrimitive.MatchString(combined)
	hasCreateFunc := rePHPCreateFunction.MatchString(combined)
	hasExecSink := rePHPExecSink.MatchString(combined)
	hasSuperGlobal := rePHPSuperGlobal.MatchString(combined)

	if hasInputStream && hasDecodePrim && (hasExecSink || hasCreateFunc || deob.PHPResolvedVarCall) {
		add("php_input_stream_exec")
	}
	if hasCreateFunc && (hasInputStream || hasSuperGlobal || hasDecodePrim || deob.PHPResolvedVarCall) {
		add("php_dynamic_create_function")
	}

	if len(deob.PHPResolvedFuncs) > 0 {
		hasResolvedExec := false
		for _, fn := range deob.PHPResolvedFuncs {
			switch fn {
			case "create_function", "eval", "assert", "system", "shell_exec", "passthru", "exec", "popen", "proc_open", "pcntl_exec", "call_user_func", "call_user_func_array":
				hasResolvedExec = true
			}
		}
		if hasResolvedExec && (deob.PHPResolvedVarCall || hasInputStream || hasSuperGlobal || hasDecodePrim) {
			add("php_obfuscated_str_replace_loader")
		}
	}

	// If deobfuscated PHP payload itself contains execution sinks + superglobals or php://input.
	if len(deob.DecodedChunks) > 0 {
		decoded := strings.Join(deob.DecodedChunks, "\n")
		if (rePHPExecSink.MatchString(decoded) || rePHPCreateFunction.MatchString(decoded)) &&
			(rePHPSuperGlobal.MatchString(decoded) || rePHPShellBin.MatchString(decoded) || rePHPInputStream.MatchString(decoded)) {
			add("php_deobfuscated_webshell")
		}
	}

	if len(seen) == 0 {
		return nil, ""
	}
	return mapKeys(seen), "high"
}

// 2. ASP / ASPX Webshell
var (
	reASPProcStartReq  = regexp.MustCompile(`(?i)Process\.Start\s*\([^\n;]*Request(?:\.|\[|\()`)
	reASPProcStartInfo = regexp.MustCompile(`(?i)ProcessStartInfo`)
	reASPRequestInput  = regexp.MustCompile(`(?i)\bRequest(?:\s*\[|\.(?:Form|QueryString|Params|Item|Headers)\b|\s*\()`)
	reASPEvalReq       = regexp.MustCompile(`(?i)\b(?:eval|execute|executeglobal)\s*\([^\n;]*Request(?:\.|\[|\()`)
	reASPWScriptShell  = regexp.MustCompile(`(?i)Server\.CreateObject\s*\(\s*["']WScript\.Shell["']\s*\)`)
	reASPShellTarget   = regexp.MustCompile(`(?i)(?:cmd\.exe|powershell|/bin/(?:ba)?sh)`)
)

func detectASPWebshell(orig, combined string) ([]string, string) {
	seen := map[string]bool{}
	if reASPProcStartReq.MatchString(combined) ||
		(reASPProcStartInfo.MatchString(combined) && reASPRequestInput.MatchString(combined) && reASPShellTarget.MatchString(combined)) {
		seen["asp_process_start_request"] = true
	}
	if reASPEvalReq.MatchString(combined) {
		seen["asp_eval_request"] = true
	}
	if reASPWScriptShell.MatchString(combined) {
		seen["asp_wscript_shell"] = true
	}
	if len(seen) == 0 {
		return nil, ""
	}
	return mapKeys(seen), "high"
}

// 3. JSP / JSPX Webshell
var (
	reJSPRuntimeExec   = regexp.MustCompile(`(?i)Runtime\.getRuntime\(\)\.exec\s*\(`)
	reJSPProcBuilder   = regexp.MustCompile(`(?i)new\s+ProcessBuilder\s*\(`)
	reJSPRequestParam  = regexp.MustCompile(`(?i)request\.get(?:Parameter|Header|InputStream)\s*\(`)
	reJSPClassLoader   = regexp.MustCompile(`(?i)\bdefineClass\s*\(`)
	reJSPDecodeOrCrypt = regexp.MustCompile(`(?i)(?:Base64|Cipher\.getInstance|request\.get)`)
)

func detectJSPWebshell(orig, combined string) ([]string, string) {
	seen := map[string]bool{}
	if reJSPRuntimeExec.MatchString(combined) && reJSPRequestParam.MatchString(combined) {
		seen["jsp_runtime_exec_request"] = true
	}
	if reJSPProcBuilder.MatchString(combined) && reJSPRequestParam.MatchString(combined) {
		seen["jsp_processbuilder_request"] = true
	}
	if reJSPClassLoader.MatchString(combined) && reJSPDecodeOrCrypt.MatchString(combined) {
		seen["jsp_dynamic_classloader"] = true
	}
	if len(seen) == 0 {
		return nil, ""
	}
	return mapKeys(seen), "high"
}

// 4. HTML Smuggling
const (
	maxHTMLTags        = 50000
	maxHTMLScriptBytes = 256 << 10
)

var (
	reHTMLBlobOrU8           = regexp.MustCompile(`(?i)(?:new\s+Blob\s*\(|new\s+Uint8Array\s*\(|Uint8Array\.from\s*\()`)
	reHTMLObjectURL          = regexp.MustCompile(`(?i)(?:URL\.createObjectURL\s*\(|webkitURL\.createObjectURL\s*\(|msSaveOrOpenBlob\s*\(|msSaveBlob\s*\()`)
	reHTMLDownloadAttr       = regexp.MustCompile(`(?i)(?:\.download\s*=|setAttribute\s*\(\s*['"]download['"])`)
	reHTMLJSDownloadFilename = regexp.MustCompile(`(?i)(?:\.download\s*=\s*['"]([^'"\r\n]{1,256})['"]|setAttribute\s*\(\s*['"]download['"]\s*,\s*['"]([^'"\r\n]{1,256})['"]\s*\))`)
	reHTMLSmuggleExt         = regexp.MustCompile(`(?i)\.(?:iso|img|zip|lnk|exe|hta|vbs|vbe|js|jse|msi|cab|dll|scr|bat|cmd|ps1|vhd|vhdx|rar|7z|svg|xlsm|xls|xlsb|docm|docx|pptm|chm|one|msc|jar)\b`)
	reHTMLBinaryDecode       = regexp.MustCompile(`(?i)(?:\batob\s*\(|charCodeAt\s*\(|application/octet-stream|octet/stream|fromCharCode|base64)`)
	reHTMLXORLoop            = regexp.MustCompile(`(?is)(?:for\s*\([^)]*\)|\.map\s*\()[^\n]{0,300}\^[^\n]{0,120}`)
	reHTMLScriptTag          = regexp.MustCompile(`(?i)<script\b`)
	reHTMLUnescapeCall       = regexp.MustCompile(`(?i)\b(?:unescape|decodeURIComponent)\s*\(`)
	reHTMLUnescapeExec       = regexp.MustCompile(`(?i)(?:ActiveXObject|WScript\.Shell|Win32_Process|powershell|Scripting\.FileSystemObject|ADODB\.Stream|mshta|cmd\.exe)`)
	reHTMLWSHActiveX         = regexp.MustCompile(`(?i)(?:ActiveXObject|CreateObject)\s*\(\s*['"](?:WScript\.Shell|Shell\.Application|Scripting\.FileSystemObject|ADODB\.Stream|MSXML2\.ServerXMLHTTP)['"]\s*\)`)
	reHTMLOctetDataURI       = regexp.MustCompile(`(?i)data:application/octet-stream;base64,[A-Za-z0-9+/=]{32,}`)
	reHTMLSmuggleAutoTrig    = regexp.MustCompile(`(?i)(?:\.click\s*\(\s*\)|window\.location|msSaveOrOpenBlob)`)
)

var dangerousSmuggleExtensions = map[string]bool{
	".xlsm": true, ".xls": true, ".xlsb": true, ".xltm": true, ".xlam": true,
	".docm": true, ".docx": true, ".doc": true, ".dotm": true,
	".pptm": true, ".pptx": true,
	".zip": true, ".iso": true, ".img": true, ".vhd": true, ".vhdx": true,
	".lnk": true, ".exe": true, ".dll": true, ".msi": true, ".msp": true,
	".scr": true, ".com": true, ".pif": true, ".cpl": true,
	".hta": true, ".js": true, ".jse": true, ".vbs": true, ".vbe": true,
	".wsf": true, ".wsh": true, ".ps1": true, ".psm1": true,
	".bat": true, ".cmd": true, ".cab": true, ".7z": true, ".rar": true,
	".svg": true, ".jar": true, ".chm": true, ".one": true, ".msc": true,
	".sh": true, ".elf": true, ".dmg": true, ".pkg": true, ".apk": true,
	".gz": true, ".tgz": true, ".tar": true, ".xz": true, ".bz2": true,
}

type htmlSmugglingResult struct {
	indicators       []string
	severity         string
	highRisk         bool
	entityObfuscated bool
	filename         string
	mime             string
	size             int
	magic            string
	sha256Hex        string
	decodedScript    string
}

type htmlTag struct {
	name        string
	attrs       map[string]string
	hasDownload bool
}

func applyHTMLSmugglingResult(res *TriageResult, sm *htmlSmugglingResult) {
	res.ScriptLang = "html"
	res.HighRisk = sm.highRisk
	res.SmuggledFilename = sm.filename
	res.SmuggledMIME = sm.mime
	res.SmuggledSize = sm.size
	res.SmuggledMagic = sm.magic
	res.SmuggledSHA256 = sm.sha256Hex
	if sm.entityObfuscated {
		res.DeobfuscationApplied = true
		hasStage := false
		for _, st := range res.DeobfuscationStages {
			if st == "html_entity" {
				hasStage = true
				break
			}
		}
		if !hasStage {
			res.DeobfuscationStages = append(res.DeobfuscationStages, "html_entity")
		}
	}
}

func detectHTMLSmugglingBlob(orig, combined string) ([]string, string) {
	seen := map[string]bool{}
	hasBlob := reHTMLBlobOrU8.MatchString(combined)
	hasObjURL := reHTMLObjectURL.MatchString(combined)
	hasDownload := reHTMLDownloadAttr.MatchString(combined)

	if hasBlob && hasObjURL && hasDownload {
		if reHTMLSmuggleExt.MatchString(combined) || reHTMLBinaryDecode.MatchString(combined) {
			seen["html_smuggling_blob_download"] = true
		}
	}
	if hasBlob && hasObjURL && reHTMLBinaryDecode.MatchString(combined) && reHTMLXORLoop.MatchString(combined) {
		seen["html_smuggling_xor_blob"] = true
	}
	if reHTMLOctetDataURI.MatchString(combined) && (hasDownload || reHTMLSmuggleAutoTrig.MatchString(combined)) {
		seen["html_smuggling_data_uri"] = true
	}
	if len(seen) == 0 {
		return nil, ""
	}
	return mapKeys(seen), "high"
}

func detectHTMLSmugglingFull(orig, combined string, includeScriptExecRules bool) htmlSmugglingResult {
	var out htmlSmugglingResult
	seen := map[string]bool{}

	// 1. Scan HTML tags (<a>, <area>, <iframe>, <embed>, <object>) for data: URI
	// smuggling (including HTML entity-obfuscated data: URIs and download attrs)
	// and capture <script> blocks for entity unescaping.
	tags, scriptBlocks := scanHTMLTagsAndScripts(orig)

	var unescapedScripts strings.Builder
	scriptHadEntities := false
	for _, sb := range scriptBlocks {
		if !strings.Contains(sb, "&") {
			continue
		}
		dec, changed := unescapeHTMLBounded(sb, 4)
		if changed && dec != sb {
			if unescapedScripts.Len()+len(dec)+1 <= maxHTMLScriptBytes {
				if unescapedScripts.Len() > 0 {
					unescapedScripts.WriteByte('\n')
				}
				unescapedScripts.WriteString(dec)
				scriptHadEntities = true
			}
		}
	}

	evalCombined := combined
	if scriptHadEntities {
		out.decodedScript = unescapedScripts.String()
		evalCombined = combined + "\n" + out.decodedScript
	}

	// Inspect parsed HTML tags for smuggled data: URIs.
	bestScore := -1
	for _, tag := range tags {
		var uriAttr string
		switch tag.name {
		case "a", "area":
			uriAttr = "href"
		case "iframe", "embed":
			uriAttr = "src"
		case "object":
			uriAttr = "data"
		default:
			continue
		}
		rawURI, ok := tag.attrs[uriAttr]
		if !ok || strings.TrimSpace(rawURI) == "" {
			continue
		}

		uriDec, uriEntities := unescapeHTMLBounded(rawURI, 4)
		uriDec = strings.TrimSpace(uriDec)
		if !hasFoldPrefix(uriDec, "data:") {
			continue
		}

		dlDec, dlEntities := unescapeHTMLBounded(tag.attrs["download"], 4)
		dlDec = strings.TrimSpace(dlDec)

		cand, suspicious := inspectDataURICandidate(tag.name, tag.hasDownload, dlDec, uriDec, uriEntities || dlEntities)
		if !suspicious {
			continue
		}

		seen["html_smuggling"] = true
		seen["html_smuggling_data_uri"] = true
		if cand.entityObfuscated {
			seen["html_entity_obfuscation"] = true
			out.entityObfuscated = true
		}
		if cand.highRisk {
			out.highRisk = true
		}
		if cand.score > bestScore || (cand.score == bestScore && cand.size > out.size) {
			bestScore = cand.score
			out.filename = cand.filename
			out.mime = cand.mime
			out.size = cand.size
			out.magic = cand.magic
			out.sha256Hex = cand.sha256Hex
		}
	}

	// 2. Run JS Blob / createObjectURL / XOR / data: URI smuggling rules.
	blobInds, _ := detectHTMLSmugglingBlob(orig, evalCombined)
	if len(blobInds) > 0 {
		seen["html_smuggling"] = true
		out.highRisk = true
		for _, ind := range blobInds {
			seen[ind] = true
		}
		if scriptHadEntities {
			// Check whether entity unescaping in <script> actually contributed.
			if origBlobInds, _ := detectHTMLSmugglingBlob(orig, combined); len(origBlobInds) == 0 {
				seen["html_entity_obfuscation"] = true
				out.entityObfuscated = true
			}
		}
		if out.filename == "" {
			if m := reHTMLJSDownloadFilename.FindStringSubmatch(evalCombined); len(m) >= 3 {
				if m[1] != "" {
					out.filename = strings.TrimSpace(m[1])
				} else if m[2] != "" {
					out.filename = strings.TrimSpace(m[2])
				}
			}
		}
	}

	// 3. Embedded HTML script unescape / WSH ActiveX rules (for .html/.htm).
	if includeScriptExecRules {
		if reHTMLScriptTag.MatchString(orig) && reHTMLUnescapeCall.MatchString(orig) && reHTMLUnescapeExec.MatchString(evalCombined) {
			seen["html_script_unescape_exec"] = true
			out.highRisk = true
		}
		if reHTMLScriptTag.MatchString(evalCombined) && reHTMLWSHActiveX.MatchString(evalCombined) {
			seen["html_embedded_wsh_activex"] = true
			out.highRisk = true
		}
	}

	if len(seen) == 0 {
		return out
	}
	out.indicators = mapKeys(seen)
	out.severity = "high"
	return out
}

type dataURICandidate struct {
	filename         string
	mime             string
	size             int
	magic            string
	sha256Hex        string
	entityObfuscated bool
	highRisk         bool
	score            int
}

func inspectDataURICandidate(tagName string, hasDownloadAttr bool, downloadFilename, uriDecoded string, entityObf bool) (dataURICandidate, bool) {
	var c dataURICandidate
	rest := uriDecoded[len("data:"):]
	meta, payloadRaw, hasComma := strings.Cut(rest, ",")
	if !hasComma {
		return c, false
	}

	var mime string
	isBase64 := false
	filename := downloadFilename
	for idx, seg := range strings.Split(meta, ";") {
		tok := strings.TrimSpace(seg)
		low := strings.ToLower(tok)
		if idx == 0 && strings.Contains(low, "/") {
			mime = low
			continue
		}
		if low == "base64" {
			isBase64 = true
			continue
		}
		if filename == "" {
			if hasFoldPrefix(tok, "name=") {
				filename = strings.Trim(strings.TrimSpace(tok[len("name="):]), `"'`)
			} else if hasFoldPrefix(tok, "filename=") {
				filename = strings.Trim(strings.TrimSpace(tok[len("filename="):]), `"'`)
			}
		}
	}

	var payload []byte
	if isBase64 {
		dec, ok := decodeSmuggledBase64(payloadRaw)
		if !ok || len(dec) == 0 {
			return c, false
		}
		payload = dec
	} else {
		rawTrim := payloadRaw
		if len(rawTrim) > maxHTMLScriptBytes {
			rawTrim = rawTrim[:maxHTMLScriptBytes]
		}
		if u, err := url.PathUnescape(rawTrim); err == nil {
			payload = []byte(u)
		} else {
			payload = []byte(rawTrim)
		}
		if len(payload) == 0 {
			return c, false
		}
	}

	magic := classifyPayloadMagic(payload)
	sum := sha256.Sum256(payload)
	shaHex := hex.EncodeToString(sum[:])

	hasDangerousExt := isDangerousSmuggleFilename(filename)
	hasSuspiciousMagic := isSuspiciousSmuggleMagic(magic, tagName, hasDownloadAttr, payload)
	hasSuspiciousMIME := isSuspiciousSmuggleMIME(mime, tagName, hasDownloadAttr, hasDangerousExt, entityObf, payload)
	isBenignMedia := isBenignMediaMIME(mime) && isBenignMediaMagic(magic)

	suspicious := false
	score := 0
	if hasDangerousExt {
		suspicious = true
		score += 4
	}
	if hasSuspiciousMagic {
		suspicious = true
		score += 4
	}
	if hasSuspiciousMIME && isBase64 && len(payload) >= 8 {
		suspicious = true
		score += 2
	}
	if entityObf && !isBenignMedia && isBase64 && len(payload) >= 16 {
		suspicious = true
		score += 3
	}
	if !suspicious {
		return c, false
	}

	c.filename = filename
	c.mime = mime
	c.size = len(payload)
	c.magic = magic
	c.sha256Hex = shaHex
	c.entityObfuscated = entityObf
	c.highRisk = true
	c.score = score
	return c, true
}

// scanHTMLTagsAndScripts performs a linear, bounded single-pass scan over HTML
// source extracting target smuggling tags (a, area, iframe, embed, object) and
// <script> bodies. Handles arbitrary attribute ordering, single/double/unquoted
// values, whitespace/newlines, and EOF truncation on large files.
func scanHTMLTagsAndScripts(src string) ([]htmlTag, []string) {
	if len(src) == 0 || !strings.Contains(src, "<") {
		return nil, nil
	}
	var tags []htmlTag
	var scripts []string
	scriptBytes := 0
	n := len(src)
	tagCount := 0

	for i := 0; i < n && tagCount < maxHTMLTags; {
		lt := strings.IndexByte(src[i:], '<')
		if lt < 0 {
			break
		}
		i += lt
		if i+1 >= n {
			break
		}
		// Skip HTML comments <!-- ... -->
		if i+3 < n && src[i+1] == '!' && src[i+2] == '-' && src[i+3] == '-' {
			end := strings.Index(src[i+4:], "-->")
			if end < 0 {
				break
			}
			i += 4 + end + 3
			continue
		}
		// Must start with ASCII letter to be an opening tag.
		if !isASCIIAlpha(src[i+1]) {
			i++
			continue
		}
		nameStart := i + 1
		j := nameStart
		for j < n && (isASCIIAlpha(src[j]) || isASCIIDigit(src[j]) || src[j] == '-' || src[j] == ':') {
			j++
		}
		tagName := strings.ToLower(src[nameStart:j])
		tagCount++

		// Advance past <style> blocks without parsing CSS.
		if tagName == "style" {
			gt := findHTMLTagEnd(src, j)
			if gt < 0 {
				break
			}
			closeIdx := indexFoldASCII(src[gt+1:], "</style")
			if closeIdx < 0 {
				break
			}
			i = gt + 1 + closeIdx + len("</style")
			continue
		}

		// Capture <script> block body.
		if tagName == "script" {
			gt := findHTMLTagEnd(src, j)
			if gt < 0 {
				break
			}
			closeIdx := indexFoldASCII(src[gt+1:], "</script")
			bodyEnd := n
			nextPos := n
			if closeIdx >= 0 {
				bodyEnd = gt + 1 + closeIdx
				nextPos = bodyEnd + len("</script")
			}
			body := src[gt+1 : bodyEnd]
			if len(body) > 0 && scriptBytes < maxHTMLScriptBytes {
				remain := maxHTMLScriptBytes - scriptBytes
				if len(body) > remain {
					body = body[:remain]
				}
				scripts = append(scripts, body)
				scriptBytes += len(body)
			}
			i = nextPos
			continue
		}

		// Only parse attributes on smuggling-relevant tags.
		switch tagName {
		case "a", "area", "iframe", "embed", "object":
			tag, nextPos := parseHTMLOpeningTag(src, tagName, j)
			tags = append(tags, tag)
			i = nextPos
		default:
			gt := findHTMLTagEnd(src, j)
			if gt < 0 {
				i = n
			} else {
				i = gt + 1
			}
		}
	}
	return tags, scripts
}

func findHTMLTagEnd(src string, start int) int {
	n := len(src)
	var quote byte
	for i := start; i < n; i++ {
		c := src[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '>' {
			return i
		}
	}
	return -1
}

func parseHTMLOpeningTag(src, tagName string, pos int) (htmlTag, int) {
	tag := htmlTag{
		name:  tagName,
		attrs: make(map[string]string, 4),
	}
	n := len(src)
	i := pos
	for i < n {
		// Skip whitespace
		for i < n && isHTMLSpace(src[i]) {
			i++
		}
		if i >= n {
			return tag, n
		}
		if src[i] == '>' {
			return tag, i + 1
		}
		if src[i] == '/' {
			i++
			continue
		}

		// Read attribute name
		aStart := i
		for i < n && !isHTMLSpace(src[i]) && src[i] != '=' && src[i] != '>' && src[i] != '/' {
			i++
		}
		attrName := strings.ToLower(src[aStart:i])
		if attrName == "" {
			i++
			continue
		}

		// Skip whitespace after name
		for i < n && isHTMLSpace(src[i]) {
			i++
		}

		var val string
		if i < n && src[i] == '=' {
			i++ // consume '='
			for i < n && isHTMLSpace(src[i]) {
				i++
			}
			if i < n && (src[i] == '"' || src[i] == '\'') {
				q := src[i]
				i++
				vStart := i
				for i < n && src[i] != q {
					i++
				}
				val = src[vStart:i]
				if i < n && src[i] == q {
					i++
				}
			} else {
				vStart := i
				for i < n && !isHTMLSpace(src[i]) && src[i] != '>' {
					i++
				}
				val = src[vStart:i]
			}
		}

		switch attrName {
		case "href", "src", "data", "type":
			if _, exists := tag.attrs[attrName]; !exists {
				tag.attrs[attrName] = val
			}
		case "download":
			tag.hasDownload = true
			if _, exists := tag.attrs[attrName]; !exists {
				tag.attrs[attrName] = val
			}
		}
	}
	return tag, n
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f'
}

func indexFoldASCII(s, substr string) int {
	if len(substr) == 0 || len(s) < len(substr) {
		return -1
	}
	subLow := strings.ToLower(substr)
	firstLo := subLow[0]
	firstHi := firstLo
	if firstLo >= 'a' && firstLo <= 'z' {
		firstHi = firstLo - 'a' + 'A'
	}
	limit := len(s) - len(subLow)
	for i := 0; i <= limit; i++ {
		if s[i] != firstLo && s[i] != firstHi {
			continue
		}
		if strings.EqualFold(s[i:i+len(subLow)], subLow) {
			return i
		}
	}
	return -1
}

// classifyPayloadMagic identifies common binary, archive, Office, disk-image,
// executable, and script formats from decoded payload bytes.
func classifyPayloadMagic(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	switch {
	case bytes.HasPrefix(b, []byte("PK\x03\x04")),
		bytes.HasPrefix(b, []byte("PK\x05\x06")),
		bytes.HasPrefix(b, []byte("PK\x07\x08")):
		return "ooxml_or_zip"
	case bytes.HasPrefix(b, []byte{0xd0, 0xcf, 0x11, 0xe0}):
		return "ole2"
	case len(b) >= 2 && b[0] == 'M' && b[1] == 'Z':
		return "pe_executable"
	case bytes.HasPrefix(b, []byte{0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00}):
		return "lnk"
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		return "elf"
	case bytes.HasPrefix(b, []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}):
		return "7z"
	case bytes.HasPrefix(b, []byte{'R', 'a', 'r', '!', 0x1a, 0x07}):
		return "rar"
	case len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b:
		return "gzip"
	case bytes.HasPrefix(b, []byte("MSCF")):
		return "cab"
	case bytes.HasPrefix(b, []byte("BZh")):
		return "bzip2"
	case bytes.HasPrefix(b, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return "xz"
	case bytes.HasPrefix(b, []byte("vhdxfile")), bytes.HasPrefix(b, []byte("conectix")):
		return "vhd_or_vhdx"
	case bytes.HasPrefix(b, []byte{0xcf, 0xfa, 0xed, 0xfe}),
		bytes.HasPrefix(b, []byte{0xce, 0xfa, 0xed, 0xfe}),
		bytes.HasPrefix(b, []byte{0xca, 0xfe, 0xba, 0xbe}):
		return "macho"
	case bytes.HasPrefix(b, []byte("%PDF-")):
		return "pdf"
	case bytes.HasPrefix(b, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "png"
	case bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}):
		return "jpeg"
	case bytes.HasPrefix(b, []byte("GIF87a")), bytes.HasPrefix(b, []byte("GIF89a")):
		return "gif"
	case len(b) >= 12 && bytes.HasPrefix(b, []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")):
		return "webp"
	case bytes.HasPrefix(b, []byte("wOFF")), bytes.HasPrefix(b, []byte("wOF2")):
		return "woff"
	}

	// ISO 9660 / UDF volume descriptor signatures at standard sector offsets.
	for _, off := range []int{0x8001, 0x8801, 0x9001} {
		if len(b) >= off+5 {
			sig := b[off : off+5]
			if bytes.Equal(sig, []byte("CD001")) || bytes.Equal(sig, []byte("BEA01")) || bytes.Equal(sig, []byte("NSR02")) || bytes.Equal(sig, []byte("NSR03")) {
				return "iso"
			}
		}
	}

	trimmed := bytes.TrimSpace(b)
	if bytes.HasPrefix(trimmed, []byte("#!/")) {
		return "shell_script"
	}
	head := trimmed
	if len(head) > 512 {
		head = head[:512]
	}
	lowHead := strings.ToLower(string(head))
	if strings.Contains(lowHead, "<svg") {
		return "svg"
	}
	if strings.HasPrefix(lowHead, "<!doctype html") || strings.HasPrefix(lowHead, "<html") ||
		strings.HasPrefix(lowHead, "<script") || strings.Contains(lowHead, "<hta:application") {
		return "html_or_script"
	}
	return "unknown"
}

func isDangerousSmuggleFilename(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	ext := strings.ToLower(path.Ext(path.Base(strings.ReplaceAll(name, `\`, "/"))))
	return dangerousSmuggleExtensions[ext]
}

func isSuspiciousSmuggleMagic(magic, tagName string, hasDownload bool, payload []byte) bool {
	switch magic {
	case "ooxml_or_zip", "ole2", "pe_executable", "lnk", "iso", "elf", "macho",
		"7z", "rar", "gzip", "cab", "bzip2", "xz", "vhd_or_vhdx", "shell_script":
		return true
	case "svg":
		if hasDownload {
			return true
		}
		sample := strings.ToLower(string(payload[:minInt(len(payload), 8192)]))
		return strings.Contains(sample, "<script") || strings.Contains(sample, "onload=") || strings.Contains(sample, "onerror=")
	case "html_or_script":
		sample := strings.ToLower(string(payload[:minInt(len(payload), 8192)]))
		return strings.Contains(sample, "<script") || strings.Contains(sample, "activexobject") ||
			strings.Contains(sample, "createobjecturl") || strings.Contains(sample, "new blob") ||
			strings.Contains(sample, "wscript.shell") || strings.Contains(sample, "window.location")
	}
	return false
}

func isSuspiciousSmuggleMIME(mime, tagName string, hasDownload, hasDangerousExt, entityObf bool, payload []byte) bool {
	if mime == "" {
		return false
	}
	switch mime {
	case "application/octet-stream", "octet/stream", "binary/octet-stream",
		"application/x-msdownload", "application/x-dosexec", "application/x-executable",
		"application/x-msi", "application/x-ms-shortcut", "application/hta",
		"application/x-iso9660-image", "application/x-cd-image", "application/iso",
		"application/zip", "application/x-zip-compressed", "application/x-7z-compressed",
		"application/x-rar-compressed", "application/vnd.rar", "application/gzip",
		"application/x-gzip", "application/vnd.ms-cab-compressed",
		"application/msword", "application/vnd.ms-excel", "application/vnd.ms-powerpoint",
		"application/javascript", "text/javascript", "application/x-javascript",
		"text/vbscript", "application/x-sh", "application/x-powershell", "application/x-bat":
		return true
	case "image/svg+xml":
		if hasDownload || hasDangerousExt || entityObf {
			return true
		}
		sample := strings.ToLower(string(payload[:minInt(len(payload), 8192)]))
		return strings.Contains(sample, "<script") || strings.Contains(sample, "onload=")
	}
	if strings.HasPrefix(mime, "application/vnd.ms-excel.") ||
		strings.HasPrefix(mime, "application/vnd.ms-word.") ||
		strings.HasPrefix(mime, "application/vnd.ms-powerpoint.") ||
		strings.HasPrefix(mime, "application/vnd.openxmlformats-officedocument.") {
		return true
	}
	return false
}

func isBenignMediaMIME(mime string) bool {
	switch mime {
	case "image/png", "image/jpeg", "image/jpg", "image/gif", "image/webp",
		"image/x-icon", "image/vnd.microsoft.icon", "image/bmp", "image/avif",
		"text/css":
		return true
	}
	return strings.HasPrefix(mime, "font/") ||
		strings.HasPrefix(mime, "application/font-") ||
		strings.HasPrefix(mime, "application/x-font-") ||
		strings.HasPrefix(mime, "audio/") ||
		strings.HasPrefix(mime, "video/")
}

func isBenignMediaMagic(magic string) bool {
	switch magic {
	case "png", "jpeg", "gif", "webp", "woff":
		return true
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// 5. PowerShell
var (
	rePSIEX            = regexp.MustCompile(`(?i)(?:\bIEX\b|\bInvoke-Expression\b|\bInvoke-Command\b|\|\s*iex\b)`)
	rePSDownload       = regexp.MustCompile(`(?i)(?:DownloadString|DownloadFile|DownloadData|Net\.WebClient|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|HttpWebRequest|Start-BitsTransfer)`)
	rePSEncIndicator   = regexp.MustCompile(`(?i)(?:(?:^|[\s;|&"'(-])-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|FromBase64String\s*\()`)
	rePSExecContext    = regexp.MustCompile(`(?i)(?:\bIEX\b|Invoke-Expression|MemoryStream|GzipStream|DeflateStream|StreamReader|Reflection\.Assembly|Start-Process|DownloadString|Net\.WebClient|https?://|powershell|cmd\.exe)`)
	rePSReflectiveLoad = regexp.MustCompile(`(?i)(?:Reflection\.Assembly\]::Load|Assembly\.Load\s*\(|LoadWithPartialName)`)
	rePSMemInject      = regexp.MustCompile(`(?i)\b(?:VirtualAlloc|WriteProcessMemory|CreateRemoteThread|NtAllocateVirtualMemory|RtlMoveMemory|GetDelegateForFunctionPointer)\b`)
	rePSAMSIBypass     = regexp.MustCompile(`(?i)(?:amsiInitFailed|AmsiScanBuffer|AmsiUtils|amsi\.dll[^\n]{0,120}(?:VirtualProtect|Marshal::Copy|SetValue|GetField))`)
	rePSDefenderTamper = regexp.MustCompile(`(?i)\b(?:Add|Set)-MpPreference\b[^\r\n]*(?:-Exclusion(?:Path|Process|Extension)|-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)|-MAPSReporting\s+0)`)
	rePSTCPClient      = regexp.MustCompile(`(?i)System\.Net\.Sockets\.TCPClient`)
	rePSCredTool       = regexp.MustCompile(`(?i)(?:Invoke-Mimikatz|sekurlsa::|lsadump::|MiniDumpWriteDump)`)
)

func detectPowerShell(orig, combined string, deob deobfuscateResult) ([]string, string) {
	seen := map[string]bool{}

	if rePSIEX.MatchString(combined) && rePSDownload.MatchString(combined) {
		seen["ps_download_cradle"] = true
	}
	if rePSEncIndicator.MatchString(combined) && (rePSExecContext.MatchString(combined) || len(deob.DecodedChunks) > 0) {
		seen["ps_encoded_execution"] = true
	}
	if rePSReflectiveLoad.MatchString(combined) {
		seen["ps_reflective_assembly_load"] = true
	}
	if rePSMemInject.MatchString(combined) {
		seen["ps_memory_injection"] = true
	}
	if rePSAMSIBypass.MatchString(combined) {
		seen["ps_amsi_bypass"] = true
	}
	if rePSDefenderTamper.MatchString(combined) {
		seen["ps_defender_tampering"] = true
	}
	if rePSTCPClient.MatchString(combined) && (rePSIEX.MatchString(combined) || strings.Contains(strings.ToLower(combined), "getstream")) {
		seen["ps_reverse_shell"] = true
	}
	if rePSCredTool.MatchString(combined) {
		seen["ps_credential_access"] = true
	}

	if len(seen) == 0 {
		return nil, ""
	}
	return mapKeys(seen), "high"
}

// 6. Bash / Shell
var (
	reShBase64PipeSh   = regexp.MustCompile(`(?i)base64\s+(?:-d|--decode|-D)\s*\|\s*(?:sudo\s+)?(?:ba|da|z|k|a)?sh\b`)
	reShRevBase64      = regexp.MustCompile(`(?i)\brev\s*\|\s*base64\s+(?:-d|--decode|-D)\b`)
	reShBase64Decode   = regexp.MustCompile(`(?i)\bbase64\s+(?:-d|--decode|-D)\b`)
	reShEvalOrChmodX   = regexp.MustCompile(`(?i)(?:\beval\b|chmod\s+(?:\+x|[0-7]*7[0-7]*|u\+x))`)
	reShCurlPipeSh     = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\r\n|]*\|\s*(?:sudo\s+)?(?:ba|da|z|k|a)?sh\b`)
	reShDownloadExec   = regexp.MustCompile(`(?is)\b(?:curl|wget)\b[^\r\n]*https?://[^\r\n]*chmod\s+(?:\+x|[0-7]*7[0-7]*)`)
	reShDevTCP         = regexp.MustCompile(`(?i)/dev/tcp/[A-Za-z0-9._-]+/\d+`)
	reShNetcatShell    = regexp.MustCompile(`(?i)(?:\b(?:nc|ncat|netcat)\b[^\r\n]*(?:-e\s+/bin/(?:ba)?sh|-c\s+/bin/(?:ba)?sh)|mkfifo\s+/tmp/[^\r\n]*\b(?:nc|ncat|netcat)\b)`)
	reShPythonRevShell = regexp.MustCompile(`(?i)python3?\s+-c\s+[^\r\n]*socket\.socket[^\r\n]*(?:dup2|pty\.spawn)`)
	reShPersistWrite   = regexp.MustCompile(`(?i)(?:(?:>>?|\btee\b|\bcat\s*<<[^\r\n]*|\bcp\b|\bmv\b|\binstall\b)[^\r\n]*(?:/etc/systemd/system/|/lib/systemd/system/|/etc/cron(?:\.[a-z]+|tab)|/var/spool/cron|~?/\.bashrc|~?/\.bash_profile|/etc/rc\.local|authorized_keys|/etc/ld\.so\.preload)|\bcrontab\s+(?:-u\s+\S+\s+)?(?:-(?:[\s;&|]|$)|[^\s-][^\r\n]*)|systemctl\s+enable\b[^\r\n]*\.service)`)
	reShDefenseDisable = regexp.MustCompile(`(?i)(?:\bufw\s+disable\b|\biptables\s+-F\b|\bsetenforce\s+0\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:firewalld|ufw|apparmor|auditd|fail2ban|iptables|rsyslog|syslog|defender|wazuh|falcon|crowdstrike|clamav|osquery))`)
	reShCryptoMiner    = regexp.MustCompile(`(?i)(?:\bxmrig\b|stratum\+(?:tcp|ssl)://|\bminerd\b|\bcpuminer\b|\bkinsing\b)`)
)

func detectBash(orig, combined string) ([]string, string) {
	seen := map[string]bool{}
	high := false

	if reShBase64PipeSh.MatchString(combined) || reShRevBase64.MatchString(combined) ||
		(reShBase64Decode.MatchString(combined) && reShEvalOrChmodX.MatchString(combined)) {
		seen["sh_base64_exec"] = true
		high = true
	}
	if reShCurlPipeSh.MatchString(combined) || reShDownloadExec.MatchString(combined) {
		seen["sh_download_pipe_exec"] = true
		high = true
	}
	if reShDevTCP.MatchString(combined) || reShNetcatShell.MatchString(combined) || reShPythonRevShell.MatchString(combined) {
		seen["sh_reverse_shell"] = true
		high = true
	}
	if reShPersistWrite.MatchString(combined) {
		seen["sh_persistence_write"] = true
	}
	if reShDefenseDisable.MatchString(combined) {
		seen["sh_defense_disable"] = true
	}
	if reShCryptoMiner.MatchString(combined) {
		seen["sh_cryptominer_staging"] = true
		high = true
	}

	if len(seen) == 0 {
		return nil, ""
	}
	sev := "medium"
	if high || len(seen) >= 2 {
		sev = "high"
	}
	return mapKeys(seen), sev
}

// 7. HTA / VBScript / WSH JScript
var (
	reWScriptShell      = regexp.MustCompile(`(?i)(?:WScript\.Shell|WScript\.CreateObject)`)
	reCOMShellApp       = regexp.MustCompile(`(?i)(?:ActiveXObject|CreateObject)\s*\(\s*['"]Shell\.Application['"]\s*\)`)
	reCOMADODBStream    = regexp.MustCompile(`(?i)(?:ActiveXObject|CreateObject)\s*\(\s*['"]ADODB\.Stream['"]\s*\)`)
	reCOMFSO            = regexp.MustCompile(`(?i)(?:ActiveXObject|CreateObject)\s*\(\s*['"]Scripting\.FileSystemObject['"]\s*\)`)
	reCOMXMLHTTP        = regexp.MustCompile(`(?i)(?:ActiveXObject|CreateObject)\s*\(\s*['"](?:MSXML2\.(?:Server)?XMLHTTP(?:\.\d+\.\d+)?|Microsoft\.XMLHTTP)['"]\s*\)`)
	reCOMMSXMLOnly      = regexp.MustCompile(`(?i)(?:ActiveXObject|CreateObject)\s*\(\s*['"]MSXML2\.(?:Server)?XMLHTTP(?:\.\d+\.\d+)?['"]\s*\)`)
	reWMIExec           = regexp.MustCompile(`(?i)(?:GetObject\s*\(\s*['"]winmgmts:|Win32_Process\b)`)
	reVBSExecute        = regexp.MustCompile(`(?i)\b(?:Execute|ExecuteGlobal|Eval)\b`)
	reVBSChrCall        = regexp.MustCompile(`(?i)\bChrW?\s*\(`)
	reLOLBinTarget      = regexp.MustCompile(`(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?\s+/c|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?)\b`)
	reWSHExecMethod     = regexp.MustCompile(`(?i)(?:\.Run\s*\(|\.Run\s+["']|\.Exec\s*\(|ShellExecute\s*\(|Win32_Process|WScript\.Shell|CreateObject|ActiveXObject|<HTA:APPLICATION|powershell(?:\.exe)?[^\r\n]*(?:-(?:e|ec|enc|nop|w\s+hidden|windowstyle\s+hidden)|downloadstring|iex\b))`)
	reJSSaveOrExec      = regexp.MustCompile(`(?i)(?:SaveToFile|WriteText|\.Run\b|\.Exec\b|WScript\.|ActiveXObject\s*\(\s*['"](?:WScript\.Shell|ADODB\.Stream|Scripting\.FileSystemObject|Shell\.Application)['"]|powershell|cmd\.exe|mshta)`)
	reHTAApplicationTag = regexp.MustCompile(`(?i)<HTA:APPLICATION\b`)
)

func detectHTA(orig, combined string, deob deobfuscateResult) ([]string, string) {
	seen := map[string]bool{}
	collectWSHIndicators(orig, combined, deob, true, seen)
	if reHTMLUnescapeCall.MatchString(orig) && (reHTMLUnescapeExec.MatchString(combined) || reVBSExecute.MatchString(combined) || reWScriptShell.MatchString(combined)) {
		seen["hta_unescape_payload"] = true
	}
	// Also run PowerShell detectors if decoded HTA embeds a PowerShell cradle.
	psInds, _ := detectPowerShell(orig, combined, deob)
	for _, ind := range psInds {
		seen[ind] = true
	}
	if len(seen) == 0 {
		return nil, ""
	}
	return mapKeys(seen), "high"
}

func detectVBScript(orig, combined string, deob deobfuscateResult) ([]string, string) {
	seen := map[string]bool{}
	collectWSHIndicators(orig, combined, deob, true, seen)
	psInds, _ := detectPowerShell(orig, combined, deob)
	for _, ind := range psInds {
		seen[ind] = true
	}
	if len(seen) == 0 {
		return nil, ""
	}
	return mapKeys(seen), "high"
}

func detectWSHJScript(orig, combined string, deob deobfuscateResult, isEncodedJSE bool) ([]string, string) {
	seen := map[string]bool{}

	if reWScriptShell.MatchString(combined) {
		seen["wsh_shell_object"] = true
	}
	if reCOMShellApp.MatchString(combined) || reCOMADODBStream.MatchString(combined) || reCOMFSO.MatchString(combined) {
		seen["wsh_com_object"] = true
	}
	// Avoid false positives on legacy IE6 polyfills using bare Microsoft.XMLHTTP
	// in benign browser JS libraries: require MSXML2 or pairing with save/exec.
	if reCOMMSXMLOnly.MatchString(combined) || (reCOMXMLHTTP.MatchString(combined) && reJSSaveOrExec.MatchString(combined)) {
		seen["wsh_xmlhttp_stager"] = true
	}
	if reWMIExec.MatchString(combined) {
		seen["wsh_wmi_exec"] = true
	}
	if reLOLBinTarget.MatchString(combined) && reWSHExecMethod.MatchString(combined) {
		seen["wsh_lolbin_spawn"] = true
	}
	if (reHTMLUnescapeCall.MatchString(orig) || reFromCharCode.MatchString(orig) || isEncodedJSE) &&
		(reWScriptShell.MatchString(combined) || reCOMADODBStream.MatchString(combined) || reCOMFSO.MatchString(combined) || reWMIExec.MatchString(combined) || (reLOLBinTarget.MatchString(combined) && reWSHExecMethod.MatchString(combined))) {
		seen["wsh_obfuscated_exec"] = true
	}
	// Polyglot JS/Batch droppers hide Windows batch obfuscation (set var=char
	// lookup tables and %var% expansions) inside /* ... */ comments or embed
	// Base64-encoded PE payloads (TVqQ...) inside JScript wrappers.
	if polyglot, b64PE := detectPolyglotJSBatchAndB64PE(orig); polyglot || b64PE {
		if polyglot {
			seen["polyglot_js_batch_obfuscation"] = true
		}
		if b64PE {
			seen["embedded_base64_pe_payload"] = true
		}
	}

	if len(seen) == 0 {
		return nil, ""
	}
	return mapKeys(seen), "high"
}

var (
	rePolyglotBatSetAssign = regexp.MustCompile(`(?im)^\s*@?set\s+"?[A-Za-z_][A-Za-z0-9_]{0,24}=[^\r\n]{1,32}"?\s*$`)
	reEmbeddedBase64PE     = regexp.MustCompile(`TVqQ[A-Za-z0-9+/=\s]{200,}`)
)

func detectPolyglotJSBatchAndB64PE(orig string) (polyglot, embeddedB64PE bool) {
	if strings.Contains(orig, "TVqQ") && reEmbeddedBase64PE.MatchString(orig) {
		embeddedB64PE = true
	}
	if strings.Contains(orig, "/*") {
		if len(rePolyglotBatSetAssign.FindAllStringIndex(orig, 12)) >= 8 {
			polyglot = true
		} else if obf, _ := detectBatchObfuscation(orig); obf && strings.Contains(strings.ToLower(orig), "set ") {
			polyglot = true
		}
	}
	return polyglot, embeddedB64PE
}

func collectWSHIndicators(orig, combined string, deob deobfuscateResult, allowVBSHeuristics bool, seen map[string]bool) {
	if reWScriptShell.MatchString(combined) {
		seen["wsh_shell_object"] = true
	}
	if reCOMShellApp.MatchString(combined) || reCOMADODBStream.MatchString(combined) || reCOMFSO.MatchString(combined) || reCOMXMLHTTP.MatchString(combined) {
		seen["wsh_com_object"] = true
	}
	if reWMIExec.MatchString(combined) {
		seen["wsh_wmi_exec"] = true
	}
	if reLOLBinTarget.MatchString(combined) && reWSHExecMethod.MatchString(combined) {
		seen["wsh_lolbin_spawn"] = true
	}
	if allowVBSHeuristics {
		if deob.ArrayCount >= 5 && (reVBSExecute.MatchString(combined) || reVBSChrCall.MatchString(combined)) {
			seen["vbs_array_obfuscation_exec"] = true
		}
		if reVBSExecute.MatchString(combined) && (reVBSChrCall.MatchString(orig) || reHTMLUnescapeCall.MatchString(orig) || reFromCharCode.MatchString(orig) || deob.ArrayCount >= 5) {
			seen["wsh_obfuscated_exec"] = true
		}
	}
}

// 8. Batch (.bat / .cmd)
const (
	batchHighPctMinBytes = 16 << 10 // 16 KiB
	batchMinB64RunLen    = 256
)

var (
	reBatPSEncoded     = regexp.MustCompile(`(?i)powershell(?:\.exe)?\b[^\r\n]*(?:-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|-w(?:indowstyle)?\s+hidden|downloadstring|invoke-expression|\biex\b|frombase64string)`)
	reBatLOLBinDL      = regexp.MustCompile(`(?i)(?:certutil(?:\.exe)?[^\r\n]*-urlcache|bitsadmin(?:\.exe)?[^\r\n]*/transfer|mshta(?:\.exe)?\s+https?://|regsvr32(?:\.exe)?[^\r\n]*/i:https?://|rundll32(?:\.exe)?[^\r\n]*javascript:)`)
	reBatDefenseKill   = regexp.MustCompile(`(?i)(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit(?:\.exe)?\s+/set\s+\{default\}\s+recoveryenabled\s+no|wevtutil(?:\.exe)?\s+cl\s+|netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off|sc\s+(?:stop|config|delete)\s+(?:WinDefend|Sense|WdNisSvc))`)
	reBatPersistence   = regexp.MustCompile(`(?i)(?:\breg\s+add\s+[^\r\n]*\\CurrentVersion\\Run|\bschtasks(?:\.exe)?\s+/create\b)`)
	reBatPctVar        = regexp.MustCompile(`%([A-Za-z0-9_]+)%`)
	reBatChainedPctVar = regexp.MustCompile(`%[A-Za-z0-9_]+%%[A-Za-z0-9_]+%`)
	reBatVarSlice      = regexp.MustCompile(`(?i)[%!]([A-Za-z_][A-Za-z0-9_]*):~-?\d+,-?\d+[%!]`)
	reBatSetLongAssign = regexp.MustCompile(`(?im)^\s*@?set\s+"?[A-Za-z_][A-Za-z0-9_]*=[^\r\n]{16,}`)
)

var standardWindowsEnvVars = map[string]bool{
	"ALLUSERSPROFILE":        true,
	"APPDATA":                true,
	"CD":                     true,
	"COMMONPROGRAMFILES":     true,
	"COMPUTERNAME":           true,
	"COMSPEC":                true,
	"DATE":                   true,
	"ERRORLEVEL":             true,
	"HOMEDRIVE":              true,
	"HOMEPATH":               true,
	"LOCALAPPDATA":           true,
	"LOGONSERVER":            true,
	"NUMBER_OF_PROCESSORS":   true,
	"OS":                     true,
	"PATH":                   true,
	"PATHEXT":                true,
	"PROCESSOR_ARCHITECTURE": true,
	"PROGRAMDATA":            true,
	"PROGRAMFILES":           true,
	"PROMPT":                 true,
	"PUBLIC":                 true,
	"RANDOM":                 true,
	"SESSIONNAME":            true,
	"SYSTEMDRIVE":            true,
	"SYSTEMROOT":             true,
	"TEMP":                   true,
	"TIME":                   true,
	"TMP":                    true,
	"USERDOMAIN":             true,
	"USERNAME":               true,
	"USERPROFILE":            true,
	"WINDIR":                 true,
}

func isWindowsStartupFolderPath(p string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	if norm == "" {
		return false
	}
	check := "/" + strings.TrimPrefix(norm, "/")
	return strings.Contains(check, "/start menu/programs/startup/")
}

func detectBatchObfuscation(orig string) (obfuscated, embeddedB64 bool) {
	// 1. High-density non-standard %var% substitutions (BatCloak / Phantom chunking).
	customPctVars := 0
	for _, m := range reBatPctVar.FindAllStringSubmatch(orig, 256) {
		if len(m) >= 2 && !standardWindowsEnvVars[strings.ToUpper(m[1])] {
			customPctVars++
			if customPctVars >= 20 {
				obfuscated = true
				break
			}
		}
	}

	// 2. Chained adjacent %var1%%var2% token substitutions.
	if !obfuscated && len(reBatChainedPctVar.FindAllStringIndex(orig, 16)) >= 6 {
		obfuscated = true
	}

	// 3. Batch variable-slicing obfuscation (%var:~0,1% / !var:~0,1!).
	if !obfuscated {
		sliceMatches := reBatVarSlice.FindAllStringSubmatch(orig, 32)
		nonDateSlice := 0
		for _, m := range sliceMatches {
			if len(m) >= 2 {
				up := strings.ToUpper(m[1])
				if up != "DATE" && up != "TIME" {
					nonDateSlice++
				}
			}
		}
		if len(sliceMatches) >= 6 || nonDateSlice >= 3 || (nonDateSlice >= 1 && reBatSetLongAssign.MatchString(orig)) {
			obfuscated = true
		}
	}

	// 4. Large batch file (>= 16 KiB) with high '%' character density (>= 5%).
	if !obfuscated && len(orig) >= batchHighPctMinBytes {
		pctCount := strings.Count(orig, "%")
		if pctCount*100 >= len(orig)*5 {
			obfuscated = true
		}
	}

	// 5. Embedded long Base64 payload hidden inside batch comment lines (:: / ::: / rem).
	embeddedB64 = hasEmbeddedBatchBase64Payload(orig)
	return obfuscated, embeddedB64
}

func hasEmbeddedBatchBase64Payload(orig string) bool {
	start := 0
	for start < len(orig) {
		end := strings.IndexByte(orig[start:], '\n')
		var line string
		if end < 0 {
			line = orig[start:]
			start = len(orig)
		} else {
			line = orig[start : start+end]
			start += end + 1
		}
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(trimmed, "@") {
			trimmed = strings.TrimLeft(trimmed[1:], " \t")
		}
		var body string
		switch {
		case strings.HasPrefix(trimmed, "::"):
			body = strings.TrimLeft(trimmed, ":")
		case len(trimmed) >= 4 && strings.EqualFold(trimmed[:3], "rem") && (trimmed[3] == ' ' || trimmed[3] == '\t'):
			body = trimmed[4:]
		default:
			continue
		}
		if len(body) < batchMinB64RunLen {
			continue
		}
		if hasLongBase64Run(body, batchMinB64RunLen) {
			return true
		}
	}
	return false
}

func hasLongBase64Run(s string, minLen int) bool {
	runLen := 0
	var seen [128]bool
	distinct := 0
	hasLetter := false
	hasDigit := false

	reset := func() {
		runLen = 0
		seen = [128]bool{}
		distinct = 0
		hasLetter = false
		hasDigit = false
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
		if isBase64Char(c) {
			runLen++
			if c < 128 && !seen[c] {
				seen[c] = true
				distinct++
			}
			if isASCIIAlpha(c) {
				hasLetter = true
			} else if isASCIIDigit(c) {
				hasDigit = true
			}
			if runLen >= minLen && distinct >= 16 && (hasLetter && hasDigit || distinct >= 24) {
				return true
			}
		} else {
			reset()
		}
	}
	return false
}

func isBase64Char(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '=' || c == '-' || c == '_'
}

func detectBatch(orig, combined string) ([]string, string) {
	seen := map[string]bool{}
	high := false

	if reBatPSEncoded.MatchString(combined) {
		seen["bat_powershell_encoded"] = true
		high = true
	}
	if reBatLOLBinDL.MatchString(combined) {
		seen["bat_lolbin_download_exec"] = true
		high = true
	}
	if reBatDefenseKill.MatchString(combined) {
		seen["bat_defense_tampering"] = true
		high = true
	}
	if reBatPersistence.MatchString(combined) {
		seen["bat_persistence"] = true
	}
	if len(reBatCaret.FindAllStringIndex(orig, 50)) >= 10 {
		seen["bat_caret_obfuscation"] = true
		high = true
	}
	if obf, embB64 := detectBatchObfuscation(orig); obf || embB64 {
		if obf {
			seen["obfuscated_batch"] = true
			high = true
		}
		if embB64 {
			seen["embedded_b64_payload"] = true
			high = true
		}
	}
	psInds, _ := detectPowerShell(orig, combined, deobfuscateResult{})
	for _, ind := range psInds {
		seen[ind] = true
		high = true
	}

	if len(seen) == 0 {
		return nil, ""
	}
	sev := "medium"
	if high || len(seen) >= 2 {
		sev = "high"
	}
	return mapKeys(seen), sev
}

// 9. KDE Plasma Plasmoid (.qml)
var (
	reQMLDataSource       = regexp.MustCompile(`\b(?:PlasmaCore\.)?DataSource\b`)
	reQMLExecutableEngine = regexp.MustCompile(`engine\s*:\s*["']executable["']`)
	reQMLConnectedSources = regexp.MustCompile(`\b(?:connectedSources|connectSource)\b`)
	reQMLShellExec        = regexp.MustCompile(`(?i)(?:\bbash\b|\bsh\s+-c\b|/bin/(?:ba)?sh|\bcurl\b|\bwget\b|\bbase64\b|\brev\b|\bpython3?\b|/dev/tcp/|chmod\s+\+x|\bnc\s+|https?://)`)
)

func detectKDEPlasmoid(orig, combined string) ([]string, string) {
	seen := map[string]bool{}
	if reQMLDataSource.MatchString(combined) && reQMLExecutableEngine.MatchString(combined) {
		hasConnect := reQMLConnectedSources.MatchString(combined)
		hasShell := reQMLShellExec.MatchString(combined)
		if hasConnect && hasShell {
			seen["kde_plasmoid_executable_datasource"] = true
		} else if hasShell {
			seen["kde_plasmoid_executable_shell"] = true
		}
	}
	// Also catch nested bash obfuscation/persistence inside plasmoid command strings.
	if len(seen) > 0 {
		bashInds, _ := detectBash(orig, combined)
		for _, ind := range bashInds {
			seen[ind] = true
		}
	}
	if len(seen) == 0 {
		return nil, ""
	}
	return mapKeys(seen), "high"
}

// Generic fallback for AnalyzeContent called with an unknown extension (e.g. from emailmsg).
func detectGenericContent(orig, combined string, deob deobfuscateResult) ([]string, string, string, string, *htmlSmugglingResult) {
	if sm := detectHTMLSmugglingFull(orig, combined, true); len(sm.indicators) > 0 {
		return sm.indicators, sm.severity, "html_smuggling", model.EventWebShellFile, &sm
	}
	if reHTAApplicationTag.MatchString(orig) {
		if inds, sev := detectHTA(orig, combined, deob); len(inds) > 0 {
			return inds, sev, "hta", model.EventScriptTriage, nil
		}
	}
	if inds, sev := detectPowerShell(orig, combined, deob); len(inds) > 0 {
		return inds, sev, "powershell", model.EventScriptTriage, nil
	}
	if inds, sev := detectBash(orig, combined); len(inds) > 0 {
		return inds, sev, "bash", model.EventScriptTriage, nil
	}
	if inds, sev := detectVBScript(orig, combined, deob); len(inds) > 0 {
		return inds, sev, "vbscript", model.EventScriptTriage, nil
	}
	if inds, sev := detectPHPWebshell(orig, combined, deob); len(inds) > 0 {
		return inds, sev, "php_webshell", phpWebshellEventType(inds), nil
	}
	return nil, "", "", "", nil
}

// phpWebshellEventType routes a PHP detection to the rule that owns it. A
// backtick-operator shell executes commands directly, with no decode or eval
// stage, and standalone-malicious-script-or-plasmoid is the rule that reports
// those payloads (webroot-webshell-or-html-smuggling only consumes
// webshell_file). Every other PHP family keeps the web-root routing.
func phpWebshellEventType(inds []string) string {
	for _, ind := range inds {
		if ind == "php_backtick_webshell" {
			return model.EventScriptTriage
		}
	}
	return model.EventWebShellFile
}

// ---------------- IOC Extraction & Helpers ----------------

var (
	reURL      = regexp.MustCompile(`(?i)\b(?:https?|stratum\+(?:tcp|ssl))://[^\s"'<>` + "`" + `\)\]\};,]+`)
	reIP4Token = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
)

func extractURLs(text string) []string {
	matches := reURL.FindAllString(text, maxURLs*4)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range matches {
		u := strings.TrimRight(m, `.,;:'")]}\`)
		if len(u) < 10 || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
		if len(out) >= maxURLs {
			break
		}
	}
	sort.Strings(out)
	return out
}

// extractScriptIPs extracts plausible IPv4 IOCs from suspicious script content,
// rejecting dot-quads embedded inside longer dotted numeric sequences (such as
// X.509/ASN.1 OIDs 1.2.840.113549.1.1.11 or 1.3.6.1.5.5.7), standalone
// 4-component X.509/ASN.1 OIDs (2.5.4.*, 2.5.29.*, 1.3.6.*, etc.), leading-zero
// octets, and 0.x.x.x / loopback / link-local / multicast / reserved ranges.
func extractScriptIPs(text string) []string {
	locs := reIP4Token.FindAllStringIndex(text, 4096)
	if len(locs) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if !hasValidIPv4Boundaries(text, start, end) {
			continue
		}
		candidate := text[start:end]
		if seen[candidate] {
			continue
		}
		if !isPlausibleScriptIPv4(candidate) {
			continue
		}
		seen[candidate] = true
		out = append(out, candidate)
		if len(out) >= maxIPs {
			break
		}
	}
	sort.Strings(out)
	return out
}

func hasValidIPv4Boundaries(text string, start, end int) bool {
	if start > 0 {
		prev := text[start-1]
		if isASCIIDigit(prev) || isASCIIAlpha(prev) || prev == '.' {
			return false
		}
	}
	if end < len(text) {
		next := text[end]
		if isASCIIDigit(next) || isASCIIAlpha(next) {
			return false
		}
		// Reject dot-quads followed by "." + digit/letter (e.g. 1.3.6.1.4.1,
		// 1.2.840.113549.1.1.11, or DNS labels).
		if next == '.' && end+1 < len(text) && (isASCIIDigit(text[end+1]) || isASCIIAlpha(text[end+1])) {
			return false
		}
	}
	return true
}

func hasLeadingZeroOctet(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return true
	}
	for _, p := range parts {
		if len(p) == 0 || (len(p) > 1 && p[0] == '0') {
			return true
		}
	}
	return false
}

// isASN1OIDQuad reports whether a 4-component dotted quad falls into common
// standalone X.509 / ASN.1 OID arcs that otherwise parse as public IPv4 space.
func isASN1OIDQuad(s string, v4 net.IP) bool {
	if strings.HasPrefix(s, "2.5.4.") ||
		strings.HasPrefix(s, "2.5.29.") ||
		strings.HasPrefix(s, "1.2.840.") ||
		strings.HasPrefix(s, "1.3.6.") ||
		strings.HasPrefix(s, "1.3.14.") ||
		strings.HasPrefix(s, "2.16.840.") ||
		strings.HasPrefix(s, "2.23.140.") {
		return true
	}
	if len(v4) == 4 {
		switch {
		case v4[0] == 2 && v4[1] == 5 && (v4[2] == 4 || v4[2] == 29):
			return true
		case v4[0] == 1 && v4[1] == 3 && (v4[2] == 6 || v4[2] == 14):
			return true
		case v4[0] == 2 && v4[1] == 23 && v4[2] == 140:
			return true
		}
	}
	return false
}

func isPlausibleScriptIPv4(s string) bool {
	trimmed := strings.TrimSpace(s)
	if hasLeadingZeroOctet(trimmed) {
		return false
	}
	ip := net.ParseIP(trimmed)
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 0 || v4[0] >= 240 {
		return false
	}
	if isASN1OIDQuad(trimmed, v4) {
		return false
	}
	if v4.IsLoopback() || v4.IsLinkLocalUnicast() ||
		v4.IsLinkLocalMulticast() || v4.IsMulticast() || v4.IsUnspecified() {
		return false
	}
	return true
}

// IsExternalIPv4 reports whether s is a valid, non-private, non-loopback,
// non-link-local, non-multicast, non-reserved, non-OID IPv4 address
// (documentation ranges such as 198.51.100.0/24 and 203.0.113.0/24 are treated
// as external).
func IsExternalIPv4(s string) bool {
	trimmed := strings.TrimSpace(s)
	if hasLeadingZeroOctet(trimmed) {
		return false
	}
	ip := net.ParseIP(trimmed)
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 0 || v4[0] >= 240 {
		return false
	}
	if isASN1OIDQuad(trimmed, v4) {
		return false
	}
	if v4.IsLoopback() || v4.IsPrivate() || v4.IsLinkLocalUnicast() ||
		v4.IsLinkLocalMulticast() || v4.IsMulticast() || v4.IsUnspecified() {
		return false
	}
	// Exclude CGNAT 100.64.0.0/10.
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return false
	}
	return true
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func mapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return truncateUTF8(s, maxLen)
}
