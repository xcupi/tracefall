package scripttriage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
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

	rawSnippet := triage.DecodedPreview
	if len(raw) > 0 {
		rawSnippet = clip(decodeTextBytes(raw), maxRawBytes)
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

	switch ext {
	case ".php", ".phtml", ".php5":
		inds, sev = detectPHPWebshell(deob.NormalizedOriginal, combined, deob)
		kind = "php_webshell"
		evType = model.EventWebShellFile
		if len(inds) == 0 {
			if smInds, smSev := detectHTMLSmugglingBlob(deob.NormalizedOriginal, combined); len(smInds) > 0 {
				inds, sev = smInds, smSev
				kind = "html_smuggling"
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
		inds, sev = detectHTMLSmuggling(deob.NormalizedOriginal, combined)
		kind = "html_smuggling"
		evType = model.EventWebShellFile

	case ".hta":
		// HTA can carry HTML smuggling (Blob/createObjectURL) OR standalone
		// WSH/VBS/JScript/PowerShell execution.
		if smInds, smSev := detectHTMLSmugglingBlob(deob.NormalizedOriginal, combined); len(smInds) > 0 {
			inds, sev = smInds, smSev
			kind = "html_smuggling"
			evType = model.EventWebShellFile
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
		inds, sev, kind, evType = detectGenericContent(deob.NormalizedOriginal, combined, deob)
	}

	if len(inds) == 0 {
		return res
	}

	sort.Strings(inds)
	res.Suspicious = true
	res.EventType = evType
	res.ScriptKind = kind
	res.Indicators = inds
	res.SeverityHint = sev
	res.URLs = extractURLs(combined)
	res.IPs = extractExternalIPs(combined)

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
var (
	reHTMLBlobOrU8        = regexp.MustCompile(`(?i)(?:new\s+Blob\s*\(|new\s+Uint8Array\s*\(|Uint8Array\.from\s*\()`)
	reHTMLObjectURL       = regexp.MustCompile(`(?i)(?:URL\.createObjectURL\s*\(|webkitURL\.createObjectURL\s*\(|msSaveOrOpenBlob\s*\(|msSaveBlob\s*\()`)
	reHTMLDownloadAttr    = regexp.MustCompile(`(?i)(?:\.download\s*=|setAttribute\s*\(\s*['"]download['"])`)
	reHTMLSmuggleExt      = regexp.MustCompile(`(?i)\.(?:iso|img|zip|lnk|exe|hta|vbs|vbe|js|jse|msi|cab|dll|scr|bat|cmd|ps1|vhd|vhdx|rar|7z|svg)\b`)
	reHTMLBinaryDecode    = regexp.MustCompile(`(?i)(?:\batob\s*\(|charCodeAt\s*\(|application/octet-stream|octet/stream|fromCharCode|base64)`)
	reHTMLXORLoop         = regexp.MustCompile(`(?is)(?:for\s*\([^)]*\)|\.map\s*\()[^\n]{0,300}\^[^\n]{0,120}`)
	reHTMLScriptTag       = regexp.MustCompile(`(?i)<script\b`)
	reHTMLUnescapeCall    = regexp.MustCompile(`(?i)\b(?:unescape|decodeURIComponent)\s*\(`)
	reHTMLUnescapeExec    = regexp.MustCompile(`(?i)(?:ActiveXObject|WScript\.Shell|Win32_Process|powershell|Scripting\.FileSystemObject|ADODB\.Stream|mshta|cmd\.exe)`)
	reHTMLWSHActiveX      = regexp.MustCompile(`(?i)(?:ActiveXObject|CreateObject)\s*\(\s*['"](?:WScript\.Shell|Shell\.Application|Scripting\.FileSystemObject|ADODB\.Stream|MSXML2\.ServerXMLHTTP)['"]\s*\)`)
	reHTMLOctetDataURI    = regexp.MustCompile(`(?i)data:application/octet-stream;base64,[A-Za-z0-9+/=]{32,}`)
	reHTMLSmuggleAutoTrig = regexp.MustCompile(`(?i)(?:\.click\s*\(\s*\)|window\.location|msSaveOrOpenBlob)`)
)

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

func detectHTMLSmuggling(orig, combined string) ([]string, string) {
	seen := map[string]bool{}
	blobInds, _ := detectHTMLSmugglingBlob(orig, combined)
	for _, ind := range blobInds {
		seen[ind] = true
	}
	if reHTMLScriptTag.MatchString(orig) && reHTMLUnescapeCall.MatchString(orig) && reHTMLUnescapeExec.MatchString(combined) {
		seen["html_script_unescape_exec"] = true
	}
	if reHTMLScriptTag.MatchString(combined) && reHTMLWSHActiveX.MatchString(combined) {
		seen["html_embedded_wsh_activex"] = true
	}
	if len(seen) == 0 {
		return nil, ""
	}
	return mapKeys(seen), "high"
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

	if len(seen) == 0 {
		return nil, ""
	}
	return mapKeys(seen), "high"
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
var (
	reBatPSEncoded   = regexp.MustCompile(`(?i)powershell(?:\.exe)?\b[^\r\n]*(?:-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|-w(?:indowstyle)?\s+hidden|downloadstring|invoke-expression|\biex\b|frombase64string)`)
	reBatLOLBinDL    = regexp.MustCompile(`(?i)(?:certutil(?:\.exe)?[^\r\n]*-urlcache|bitsadmin(?:\.exe)?[^\r\n]*/transfer|mshta(?:\.exe)?\s+https?://|regsvr32(?:\.exe)?[^\r\n]*/i:https?://|rundll32(?:\.exe)?[^\r\n]*javascript:)`)
	reBatDefenseKill = regexp.MustCompile(`(?i)(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+catalog|bcdedit(?:\.exe)?\s+/set\s+\{default\}\s+recoveryenabled\s+no|wevtutil(?:\.exe)?\s+cl\s+|netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off|sc\s+(?:stop|config|delete)\s+(?:WinDefend|Sense|WdNisSvc))`)
	reBatPersistence = regexp.MustCompile(`(?i)(?:\breg\s+add\s+[^\r\n]*\\CurrentVersion\\Run|\bschtasks(?:\.exe)?\s+/create\b)`)
)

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
func detectGenericContent(orig, combined string, deob deobfuscateResult) ([]string, string, string, string) {
	if inds, sev := detectHTMLSmuggling(orig, combined); len(inds) > 0 {
		return inds, sev, "html_smuggling", model.EventWebShellFile
	}
	if reHTAApplicationTag.MatchString(orig) {
		if inds, sev := detectHTA(orig, combined, deob); len(inds) > 0 {
			return inds, sev, "hta", model.EventScriptTriage
		}
	}
	if inds, sev := detectPowerShell(orig, combined, deob); len(inds) > 0 {
		return inds, sev, "powershell", model.EventScriptTriage
	}
	if inds, sev := detectBash(orig, combined); len(inds) > 0 {
		return inds, sev, "bash", model.EventScriptTriage
	}
	if inds, sev := detectVBScript(orig, combined, deob); len(inds) > 0 {
		return inds, sev, "vbscript", model.EventScriptTriage
	}
	if inds, sev := detectPHPWebshell(orig, combined, deob); len(inds) > 0 {
		return inds, sev, "php_webshell", model.EventWebShellFile
	}
	return nil, "", "", ""
}

// ---------------- IOC Extraction & Helpers ----------------

var (
	reURL = regexp.MustCompile(`(?i)\b(?:https?|stratum\+(?:tcp|ssl))://[^\s"'<>` + "`" + `\)\]\};,]+`)
	reIP4 = regexp.MustCompile(`(?:^|[^0-9A-Za-z.])(\d{1,3}(?:\.\d{1,3}){3})(?:[^0-9.]|$)`)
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

func extractExternalIPs(text string) []string {
	matches := reIP4.FindAllStringSubmatch(text, maxIPs*8)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range matches {
		candidate := m[1]
		if seen[candidate] {
			continue
		}
		if !IsExternalIPv4(candidate) {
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

// IsExternalIPv4 reports whether s is a valid, non-private, non-loopback,
// non-link-local, non-multicast, non-reserved IPv4 address (documentation
// ranges such as 198.51.100.0/24 are treated as external).
func IsExternalIPv4(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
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
