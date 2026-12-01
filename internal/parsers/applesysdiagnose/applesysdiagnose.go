// Package applesysdiagnose parses Apple modern JSON crash reports (.ips,
// .ips.synced, .ips.gz) and bounded sysdiagnose triage bundles
// (sysdiagnose_*.tar.gz / .tgz, plus extracted sysdiagnose ps.txt,
// netstat.txt, and lsof.txt) into Tracefall's shared event model.
//
// # Forensic and security invariants
//
//   - Zero-collision detection: Detect only claims ps.txt, netstat.txt, and
//     lsof.txt when a parent path segment contains "sysdiagnose", preventing
//     any collision with Linux UAC / live_response artifacts. DetectContent
//     strictly matches Apple .ips JSON headers (transparently decompressing
//     gzip up to 8 KiB) and never claims generic .tar.gz archives or plain
//     text files by content alone.
//   - Tar/gzip bomb protection: sysdiagnose tar.gz streams are capped at
//     64 MiB total decompressed bytes, 2,000 inspected entries, 4 MiB per
//     member, and 20,000 emitted events. Symlinks, hardlinks, device nodes,
//     and path-traversal ("..") entries are skipped.
//   - Live triage snapshots (ps.txt, netstat.txt, lsof.txt) carry a zero
//     Timestamp with ParseCoverage.Undated incremented; filesystem mtimes are
//     never fabricated as event timestamps.
//   - Every emitted event pairs 1:1 with a sanitized JSON RawEvidence record
//     carrying the same SourceReference, with secrets/tokens scrubbed via
//     cmdsem.Redact and inline secret redaction rules.
package applesysdiagnose

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName                 = "applesysdiagnose@1"
	artifactAppleSysdiagnose   = "apple_sysdiagnose"
	eventAppleSysdiagnoseEntry = "apple_sysdiagnose_entry"

	providerCrashReporter = "Apple Crash Reporter"
	providerSysdiagnose   = "Apple Sysdiagnose"

	sniffDecompressLen      = 8 << 10  // 8 KiB gzip sniff window
	maxIPSBytes             = 16 << 20 // 16 MiB cap for standalone .ips / .ips.gz
	maxStandaloneTextBytes  = 32 << 20 // 32 MiB cap for standalone ps/netstat/lsof
	maxTarDecompressedBytes = 64 << 20 // 64 MiB total decompressed tar stream cap
	maxTarEntries           = 2000     // max tar entries inspected
	maxTarMemberBytes       = 4 << 20  // 4 MiB max per individual tar member
	maxEvents               = 20_000   // max total emitted events
	maxFaultingFrames       = 5
	maxFieldLen             = 4096
	maxFrameLen             = 256
	maxFramesTotalLen       = 1536
	maxRawBytes             = 16 << 10

	claimNoteIPS     = "Apple modern .ips crash report; records process exception, termination metadata, and faulting stack frames at crash capture time."
	claimNotePS      = "Apple sysdiagnose ps snapshot; records an active process at collection time without an exact creation timestamp."
	claimNoteNetstat = "Apple sysdiagnose netstat snapshot; records an active network socket at collection time without an exact connection creation timestamp."
	claimNoteLsof    = "Apple sysdiagnose lsof snapshot; records an open network socket or suspicious file handle at collection time without an exact creation timestamp."
)

var (
	// ErrTooLarge indicates an input file exceeded safety byte bounds.
	ErrTooLarge = errors.New("applesysdiagnose: input exceeds maximum supported size")

	// ErrInvalidIPS indicates a file did not contain a valid Apple .ips JSON header.
	ErrInvalidIPS = errors.New("applesysdiagnose: input does not match Apple .ips format")

	errTarDecompressedLimit = errors.New("applesysdiagnose: decompressed tar stream exceeded 64 MiB limit")
)

type sourceKind int

const (
	kindUnknown sourceKind = iota
	kindIPS
	kindSysdiagnoseTar
	kindPS
	kindNetstat
	kindLsof
)

var (
	// Truncated-header fallback regexes for 512-byte sniffs of Apple .ips JSON line 1.
	reIPSKeyBugType    = regexp.MustCompile(`"bug_type"\s*:`)
	reIPSKeyAppName    = regexp.MustCompile(`"app_name"\s*:`)
	reIPSKeyIncidentID = regexp.MustCompile(`"incident_id"\s*:`)
	reIPSKeyOSVersion  = regexp.MustCompile(`"os_version"\s*:`)

	// Explicit rejection patterns for unrelated JSON log schemas (zero-collision).
	reRejectCloudTrail = regexp.MustCompile(`"(?:eventVersion|awsRegion|Records|protoPayload|AuditData)"\s*:`)

	// Extra inline secret scrubbing rules layered on top of cmdsem.Redact.
	extraRedactions = []struct {
		re   *regexp.Regexp
		repl string
	}{
		{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`), `<redacted>`},
		{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----[^\s"]*`), `<redacted>`},
		{regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"';,\\]+)`), `${1}<redacted>`},
		{regexp.MustCompile(`(?i)\b(Basic\s+)([A-Za-z0-9+/=]{8,})`), `${1}<redacted>`},
		{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b`), `<redacted>`},
		{regexp.MustCompile(`(?i)((?:^|[\s"'(\[;,])--?(?:api[-_]?key|apikey|access[-_]?token|auth[-_]?token|refresh[-_]?token|client[-_]?secret|secret[-_]?key|private[-_]?key|token|secret|password|passwd|pwd)(?:=|\s+))("[^"]*"|'[^']*'|[^\s"';,\\]+)`), `${1}<redacted>`},
		{regexp.MustCompile(`(?i)(\b[A-Z0-9_]*(?:API_KEY|API_TOKEN|ACCESS_TOKEN|AUTH_TOKEN|REFRESH_TOKEN|SECRET_KEY|CLIENT_SECRET|PRIVATE_KEY|PASSWORD|PASSWD|TOKEN|SECRET)=)("[^"]*"|'[^']*'|[^\s&"';,\\]+)`), `${1}<redacted>`},
		{regexp.MustCompile(`(?i)\b((?:x-api-key|api-key|authorization)\s*:\s*(?:(?:Bearer|Basic)\s+)?)("[^"]*"|'[^']*'|[^\s&"';,\\]+)`), `${1}<redacted>`},
	}
)

// Memory-corruption / exploit exception markers checked case-insensitively.
var memoryCorruptionMarkers = []string{
	"exc_bad_access",
	"sigsegv",
	"sigbus",
	"exc_guard",
	"pac",
	"codesigning",
	"kern_invalid_address",
	"kern_protection_failure",
	"stack_overflow",
	"heap_corruption",
}

// High-value zero-click / exploit target substring markers (lowercase).
var highRiskTargetTokens = []string{
	"webcontent",
	"com.apple.webkit.webcontent",
	"imtranscoderagent",
	"blastdoorservice",
	"imageio",
	"mobilemail",
	"springboard",
	"mediaserverd",
	"identityservicesd",
	"apsd",
	"facetime",
	"whatsapp",
	"safari",
	"nsurlsessiond",
	"mobilesms",
}

// Known standard ps column headers used to confirm genuine ps output headers.
var knownPSColumns = map[string]struct{}{
	"USER": {}, "UID": {}, "EUID": {}, "RUID": {}, "GID": {},
	"PID": {}, "PPID": {}, "PGID": {}, "SID": {},
	"%CPU": {}, "%MEM": {}, "CPU": {}, "MEM": {}, "C": {},
	"VSZ": {}, "RSS": {}, "SZ": {}, "PRI": {}, "NI": {},
	"TT": {}, "TTY": {}, "STAT": {}, "S": {}, "STATE": {}, "F": {}, "FLAGS": {},
	"STARTED": {}, "START": {}, "STIME": {}, "LSTART": {}, "TIME": {}, "UTIME": {}, "ELAPSED": {},
	"WCHAN": {}, "ADDR": {}, "COMMAND": {}, "CMD": {}, "ARGS": {}, "COMM": {},
}

// Known TCP states emitted by macOS netstat.
var knownTCPStates = map[string]struct{}{
	"ESTABLISHED":  {},
	"LISTEN":       {},
	"SYN_SENT":     {},
	"SYN_RCVD":     {},
	"SYN_RECEIVED": {},
	"FIN_WAIT_1":   {},
	"FIN_WAIT_2":   {},
	"CLOSE_WAIT":   {},
	"CLOSING":      {},
	"LAST_ACK":     {},
	"TIME_WAIT":    {},
	"CLOSED":       {},
	"BOUND":        {},
}

// Parser implements parsers.ArtifactParser, parsers.ContentDetector,
// parsers.ContentConfirmer, and parsers.ContextualParser for Apple .ips crash
// reports and sysdiagnose triage artifacts.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContextualParser = Parser{}
)

// New returns a new applesysdiagnose@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactAppleSysdiagnose }

// Detect matches Apple .ips/.ips.synced/.ips.gz crash reports,
// sysdiagnose*.tar.gz/.tgz bundles, and ps.txt/netstat.txt/lsof.txt strictly
// when inside a path segment containing "sysdiagnose". Rejects AppleDouble
// "._*" files.
func (Parser) Detect(relPath string) bool {
	return classifyPath(relPath) != kindUnknown
}

// DetectContent strictly identifies Apple modern .ips JSON headers (with
// transparent gzip decompression up to 8 KiB). It intentionally never claims
// generic .tar.gz archives or plain text ps/netstat/lsof files by content alone.
func (Parser) DetectContent(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	sample := header
	if isGzipMagic(header) {
		decompressed, ok := decompressPrefix(header, sniffDecompressLen)
		if !ok || len(decompressed) == 0 {
			return false
		}
		sample = decompressed
	}
	return looksLikeIPSHeader(sample)
}

// ConfirmContent confirms filename matches against leading bytes:
//   - .ips / .ips.gz: Apple .ips JSON header keys
//   - sysdiagnose*.tar.gz / .tgz: gzip magic + valid tar/ustar header
//   - sysdiagnose ps.txt / netstat.txt / lsof.txt: plain UTF-8 command headers
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	if isGzipMagic(header) {
		decompressed, ok := decompressPrefix(header, sniffDecompressLen)
		if !ok || len(decompressed) == 0 {
			return false
		}
		if looksLikeIPSHeader(decompressed) {
			return true
		}
		return looksLikeTarHeader(decompressed)
	}
	if looksLikeIPSHeader(header) {
		return true
	}
	return looksLikeSysdiagnoseTextHeader(header)
}

// Parse parses an Apple .ips or sysdiagnose artifact without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses an Apple .ips crash report, bounded sysdiagnose tar.gz
// archive, or extracted sysdiagnose ps.txt/netstat.txt/lsof.txt file.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: &model.ParseCoverage{}}, nil
	}

	normPath := resolveEvidencePath(absPath, ctx.EvidencePath)
	kind := classifyPath(normPath)
	if kind == kindUnknown {
		kind = classifyPath(absPath)
	}

	if kind == kindUnknown {
		// Content-detected files (e.g. renamed .ips or .ips.gz) fall back to
		// strict Apple .ips header detection.
		hdr, rerr := readHeaderBytes(absPath, 512)
		if rerr != nil {
			return parsers.ParseResult{}, rerr
		}
		if p.DetectContent(hdr) {
			kind = kindIPS
		} else {
			return parsers.ParseResult{}, fmt.Errorf("applesysdiagnose: unrecognized path or content for %q", normPath)
		}
	}

	switch kind {
	case kindIPS:
		return parseStandaloneIPS(absPath, normPath)
	case kindSysdiagnoseTar:
		return parseSysdiagnoseTar(absPath, normPath)
	case kindPS:
		data, rerr := readBoundedFile(absPath, maxStandaloneTextBytes)
		if rerr != nil {
			return parsers.ParseResult{}, rerr
		}
		var out parsers.ParseResult
		cov := &model.ParseCoverage{}
		parsePSText(stripBOM(data), normPath, "", &out, cov)
		out.Coverage = cov
		return out, nil
	case kindNetstat:
		data, rerr := readBoundedFile(absPath, maxStandaloneTextBytes)
		if rerr != nil {
			return parsers.ParseResult{}, rerr
		}
		var out parsers.ParseResult
		cov := &model.ParseCoverage{}
		parseNetstatText(stripBOM(data), normPath, "", &out, cov)
		out.Coverage = cov
		return out, nil
	case kindLsof:
		data, rerr := readBoundedFile(absPath, maxStandaloneTextBytes)
		if rerr != nil {
			return parsers.ParseResult{}, rerr
		}
		var out parsers.ParseResult
		cov := &model.ParseCoverage{}
		parseLsofText(stripBOM(data), normPath, "", &out, cov)
		out.Coverage = cov
		return out, nil
	default:
		return parsers.ParseResult{}, fmt.Errorf("applesysdiagnose: unsupported artifact kind for %q", normPath)
	}
}

// ---------- Path & Content Classification ----------

func classifyPath(relPath string) sourceKind {
	s := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	if s == "" || strings.HasSuffix(s, "/") {
		return kindUnknown
	}
	norm := strings.ToLower(strings.TrimLeft(s, "/"))
	if norm == "" {
		return kindUnknown
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == "/" || strings.HasPrefix(base, "._") {
		return kindUnknown
	}

	switch {
	case isIPSFilename(base):
		return kindIPS
	case strings.HasPrefix(base, "sysdiagnose") &&
		(strings.HasSuffix(base, ".tar.gz") || strings.HasSuffix(base, ".tgz")):
		return kindSysdiagnoseTar
	case base == "ps.txt" && hasSysdiagnoseParentSegment(norm):
		return kindPS
	case base == "netstat.txt" && hasSysdiagnoseParentSegment(norm):
		return kindNetstat
	case base == "lsof.txt" && hasSysdiagnoseParentSegment(norm):
		return kindLsof
	default:
		return kindUnknown
	}
}

func isIPSFilename(baseLower string) bool {
	if strings.HasPrefix(baseLower, "._") {
		return false
	}
	if strings.HasSuffix(baseLower, ".ips") && len(baseLower) > len(".ips") {
		return true
	}
	if strings.HasSuffix(baseLower, ".ips.synced") && len(baseLower) > len(".ips.synced") {
		return true
	}
	if strings.HasSuffix(baseLower, ".ips.gz") && len(baseLower) > len(".ips.gz") {
		return true
	}
	return false
}

func hasSysdiagnoseParentSegment(normLower string) bool {
	dir := path.Dir(normLower)
	if dir == "." || dir == "/" || dir == "" {
		return false
	}
	for _, seg := range strings.Split(dir, "/") {
		if strings.Contains(seg, "sysdiagnose") {
			return true
		}
	}
	return false
}

func looksLikeIPSHeader(sample []byte) bool {
	if len(sample) == 0 || bytes.IndexByte(sample, 0) >= 0 {
		return false
	}
	trimmed := bytes.TrimPrefix(sample, []byte{0xEF, 0xBB, 0xBF})
	trimmed = bytes.TrimSpace(trimmed)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return false
	}

	// Fast-path: parse the first JSON object completely when it fits in sample.
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&obj); err == nil && obj != nil {
		if _, hasBug := obj["bug_type"]; !hasBug {
			return false
		}
		_, hasApp := obj["app_name"]
		_, hasIncident := obj["incident_id"]
		_, hasOS := obj["os_version"]
		if !(hasApp || hasIncident || hasOS) {
			return false
		}
		// Reject known non-Apple JSON log schemas defensively.
		for _, bad := range []string{"eventVersion", "awsRegion", "Records", "protoPayload", "AuditData"} {
			if _, exists := obj[bad]; exists {
				return false
			}
		}
		return true
	}

	// Truncated sniff fallback (e.g., 512-byte SniffLength cutting mid-line-1):
	// inspect only the first line.
	firstLine := trimmed
	if nl := bytes.IndexByte(firstLine, '\n'); nl >= 0 {
		firstLine = firstLine[:nl]
	}
	if reRejectCloudTrail.Match(firstLine) {
		return false
	}
	if !reIPSKeyBugType.Match(firstLine) {
		return false
	}
	return reIPSKeyAppName.Match(firstLine) ||
		reIPSKeyIncidentID.Match(firstLine) ||
		reIPSKeyOSVersion.Match(firstLine)
}

func looksLikeTarHeader(decompressed []byte) bool {
	// Standard POSIX ustar / GNU tar magic at offset 257..262.
	if len(decompressed) >= 262 && bytes.Equal(decompressed[257:262], []byte("ustar")) {
		return true
	}
	// Fallback: verify a complete 512-byte tar header via checksum and tar.Reader.
	if len(decompressed) >= 512 && validTarChecksum(decompressed[:512]) {
		tr := tar.NewReader(bytes.NewReader(decompressed))
		if hdr, err := tr.Next(); err == nil && hdr != nil && hdr.Name != "" {
			return true
		}
	}
	return false
}

func validTarChecksum(block []byte) bool {
	if len(block) < 512 {
		return false
	}
	chkField := strings.TrimSpace(strings.TrimRight(string(block[148:156]), "\x00 "))
	if chkField == "" {
		return false
	}
	expected, err := strconv.ParseInt(chkField, 8, 64)
	if err != nil || expected <= 0 {
		return false
	}
	var unsignedSum int64
	var signedSum int64
	for i := 0; i < 512; i++ {
		b := block[i]
		if i >= 148 && i < 156 {
			b = ' '
		}
		unsignedSum += int64(b)
		signedSum += int64(int8(b))
	}
	return unsignedSum == expected || signedSum == expected
}

func looksLikeSysdiagnoseTextHeader(header []byte) bool {
	lines, ok := decodeHeaderLines(header)
	if !ok || len(lines) == 0 {
		return false
	}
	for i := 0; i < len(lines) && i < 5; i++ {
		if looksLikePSHeader(lines[i]) || looksLikeLsofHeader(lines[i]) {
			return true
		}
	}
	for i := 0; i < len(lines) && i < 12; i++ {
		if looksLikeNetstatHeader(lines[i]) {
			return true
		}
	}
	return false
}

func decodeHeaderLines(header []byte) ([]string, bool) {
	if len(header) == 0 || bytes.IndexByte(header, 0) >= 0 {
		return nil, false
	}
	body := bytes.TrimPrefix(header, []byte{0xEF, 0xBB, 0xBF})
	validUTF8 := false
	for trim := 0; trim <= 3 && trim <= len(body); trim++ {
		if utf8.Valid(body[:len(body)-trim]) {
			body = body[:len(body)-trim]
			validUTF8 = true
			break
		}
	}
	if !validUTF8 {
		return nil, false
	}
	text := string(body)
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "<") {
		return nil, false
	}
	var lines []string
	for _, rl := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, len(lines) > 0
}

func looksLikePSHeader(line string) bool {
	fields := strings.Fields(strings.ToUpper(line))
	if len(fields) < 3 {
		return false
	}
	hasPID := false
	hasCmd := false
	knownCount := 0
	for _, f := range fields {
		if f == "PID" {
			hasPID = true
		}
		if f == "COMMAND" || f == "CMD" || f == "ARGS" {
			hasCmd = true
		}
		if _, ok := knownPSColumns[f]; ok {
			knownCount++
		}
	}
	return hasPID && hasCmd && knownCount >= 3
}

func looksLikeNetstatHeader(line string) bool {
	if strings.Contains(line, "Active Internet connections") {
		return true
	}
	return strings.Contains(line, "Proto") && strings.Contains(line, "Local Address")
}

func looksLikeLsofHeader(line string) bool {
	fields := strings.Fields(strings.ToUpper(line))
	if len(fields) < 3 || fields[0] != "COMMAND" {
		return false
	}
	hasPID := false
	hasUser := false
	for _, f := range fields[1:] {
		if f == "PID" {
			hasPID = true
		}
		if f == "USER" {
			hasUser = true
		}
	}
	return hasPID && hasUser
}

// ---------- Part A: Apple Modern .ips Crash Report Parsing ----------

// flexString accepts either a JSON string or JSON number (e.g. bug_type or
// termination.code).
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*f = flexString(s)
		return nil
	}
	*f = flexString(string(trimmed))
	return nil
}

type ipsHeader struct {
	AppName      string     `json:"app_name"`
	Name         string     `json:"name"`
	Timestamp    string     `json:"timestamp"`
	BugType      flexString `json:"bug_type"`
	OSVersion    string     `json:"os_version"`
	IncidentID   string     `json:"incident_id"`
	AppVersion   flexString `json:"app_version"`
	SliceUUID    string     `json:"slice_uuid"`
	BuildVersion flexString `json:"build_version"`
}

type ipsException struct {
	Type    string `json:"type"`
	Signal  string `json:"signal"`
	Subtype string `json:"subtype"`
	Codes   string `json:"codes"`
}

type ipsTermination struct {
	Namespace string     `json:"namespace"`
	Code      flexString `json:"code"`
	Indicator string     `json:"indicator"`
	ByProc    string     `json:"byProc"`
	Reasons   []string   `json:"reasons"`
}

type ipsFrame struct {
	Symbol      string `json:"symbol"`
	ImageIndex  int    `json:"imageIndex"`
	ImageOffset int64  `json:"imageOffset"`
}

type ipsThread struct {
	Triggered bool       `json:"triggered"`
	Name      string     `json:"name"`
	Frames    []ipsFrame `json:"frames"`
}

type ipsUsedImage struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type ipsBody struct {
	ProcName       string          `json:"procName"`
	ProcPath       string          `json:"procPath"`
	PID            int64           `json:"pid"`
	ParentProc     string          `json:"parentProc"`
	ParentPID      int64           `json:"parentPid"`
	CoalitionName  string          `json:"coalitionName"`
	CaptureTime    string          `json:"captureTime"`
	Exception      *ipsException   `json:"exception"`
	Termination    *ipsTermination `json:"termination"`
	FaultingThread *int            `json:"faultingThread"`
	Threads        []ipsThread     `json:"threads"`
	UsedImages     []ipsUsedImage  `json:"usedImages"`
}

func parseStandaloneIPS(absPath, normPath string) (parsers.ParseResult, error) {
	data, err := readBoundedPossiblyGzipped(absPath, maxIPSBytes)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	var out parsers.ParseResult
	cov := &model.ParseCoverage{}
	if err := parseIPSBytes(data, normPath, "", &out, cov); err != nil {
		return parsers.ParseResult{Coverage: cov}, err
	}
	out.Coverage = cov
	return out, nil
}

func parseIPSBytes(raw []byte, sourcePath, memberPath string, out *parsers.ParseResult, cov *model.ParseCoverage) error {
	data := raw
	if isGzipMagic(data) {
		decompressed, err := gunzipBounded(data, maxIPSBytes)
		if err != nil {
			return err
		}
		data = decompressed
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return ErrInvalidIPS
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	var hdr ipsHeader
	if err := dec.Decode(&hdr); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidIPS, err)
	}
	bugType := strings.TrimSpace(string(hdr.BugType))
	appName := firstNonEmpty(strings.TrimSpace(hdr.AppName), strings.TrimSpace(hdr.Name))
	if bugType == "" || (appName == "" && strings.TrimSpace(hdr.IncidentID) == "" && strings.TrimSpace(hdr.OSVersion) == "") {
		return ErrInvalidIPS
	}

	var body ipsBody
	if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("applesysdiagnose: invalid .ips crash body: %w", err)
	}

	if len(out.Events) >= maxEvents {
		cov.LimitReached = true
		return nil
	}

	tsRaw := firstNonEmpty(strings.TrimSpace(hdr.Timestamp), strings.TrimSpace(body.CaptureTime))
	ts, tsOK := parseIPSTimestamp(tsRaw)

	procName := redactAndClip(firstNonEmpty(strings.TrimSpace(body.ProcName), appName), 512)
	procPath := redactAndClip(strings.TrimSpace(body.ProcPath), maxFieldLen)
	parentProc := redactAndClip(strings.TrimSpace(body.ParentProc), 512)
	coalitionName := redactAndClip(strings.TrimSpace(body.CoalitionName), 512)
	appNameClean := redactAndClip(appName, 512)
	osVersion := redactAndClip(strings.TrimSpace(hdr.OSVersion), 512)
	incidentID := redactAndClip(strings.TrimSpace(hdr.IncidentID), 256)
	appVersion := redactAndClip(strings.TrimSpace(string(hdr.AppVersion)), 256)
	sliceUUID := redactAndClip(strings.TrimSpace(hdr.SliceUUID), 256)
	buildVersion := redactAndClip(strings.TrimSpace(string(hdr.BuildVersion)), 256)

	var excType, excSignal, excSubtype, excCodes string
	if body.Exception != nil {
		excType = redactAndClip(strings.TrimSpace(body.Exception.Type), 512)
		excSignal = redactAndClip(strings.TrimSpace(body.Exception.Signal), 512)
		excSubtype = redactAndClip(strings.TrimSpace(body.Exception.Subtype), 1024)
		excCodes = redactAndClip(strings.TrimSpace(body.Exception.Codes), 1024)
	}

	termReason := formatTerminationReason(body.Termination)
	isMemCorrupt := isMemoryCorruption(excType, excSignal, excSubtype, excCodes)
	isHighRisk := isHighRiskTarget(appNameClean, procName, procPath)
	faultingFrames := extractFaultingFrames(&body)

	ref := sourcePath + "#ips"
	if memberPath != "" {
		ref = fmt.Sprintf("%s!%s", sourcePath, memberPath)
	}

	extra := map[string]string{
		"record_kind":          "ips_crash",
		"app_name":             appNameClean,
		"proc_name":            procName,
		"proc_path":            procPath,
		"bug_type":             redactAndClip(bugType, 64),
		"os_version":           osVersion,
		"incident_id":          incidentID,
		"exception_type":       excType,
		"exception_signal":     excSignal,
		"exception_subtype":    excSubtype,
		"termination_reason":   termReason,
		"is_memory_corruption": boolStr(isMemCorrupt),
		"is_high_risk_target":  boolStr(isHighRisk),
		"claim_note":           claimNoteIPS,
	}
	if parentProc != "" {
		extra["parent_proc"] = parentProc
	}
	if body.PID > 0 {
		extra["pid"] = strconv.FormatInt(body.PID, 10)
	}
	if body.ParentPID > 0 {
		extra["parent_pid"] = strconv.FormatInt(body.ParentPID, 10)
	}
	if coalitionName != "" {
		extra["coalition_name"] = coalitionName
	}
	if appVersion != "" {
		extra["app_version"] = appVersion
	}
	if sliceUUID != "" {
		extra["slice_uuid"] = sliceUUID
	}
	if buildVersion != "" {
		extra["build_version"] = buildVersion
	}
	if faultingFrames != "" {
		extra["faulting_frames"] = faultingFrames
	}
	if memberPath != "" {
		extra["archive_member"] = memberPath
	}

	ev := model.Event{
		Timestamp:         ts,
		EventType:         eventAppleSysdiagnoseEntry,
		Provider:          providerCrashReporter,
		ProcessName:       procName,
		ProcessPath:       procPath,
		ParentProcessName: parentProc,
		PID:               body.PID,
		PPID:              body.ParentPID,
		FilePath:          sourcePath,
		ArtifactType:      artifactAppleSysdiagnose,
		Parser:            parserName,
		SourceReference:   ref,
		Confidence:        0.95,
		Extra:             extra,
	}

	rawObj := map[string]any{
		"record_kind":          "ips_crash",
		"timestamp":            redactAndClip(tsRaw, 128),
		"app_name":             appNameClean,
		"proc_name":            procName,
		"proc_path":            procPath,
		"parent_proc":          parentProc,
		"pid":                  body.PID,
		"parent_pid":           body.ParentPID,
		"coalition_name":       coalitionName,
		"bug_type":             extra["bug_type"],
		"os_version":           osVersion,
		"incident_id":          incidentID,
		"app_version":          appVersion,
		"slice_uuid":           sliceUUID,
		"build_version":        buildVersion,
		"exception_type":       excType,
		"exception_signal":     excSignal,
		"exception_subtype":    excSubtype,
		"exception_codes":      excCodes,
		"termination_reason":   termReason,
		"is_memory_corruption": isMemCorrupt,
		"is_high_risk_target":  isHighRisk,
		"faulting_frames":      faultingFrames,
	}
	if memberPath != "" {
		rawObj["archive_member"] = memberPath
	}

	out.Events = append(out.Events, ev)
	out.Raw = append(out.Raw, model.RawEvidence{
		SourceReference: ref,
		Raw:             marshalSanitizedRaw(rawObj),
	})
	cov.RecordsRead++
	cov.Mapped++
	if !tsOK {
		cov.Undated++
	}
	return nil
}

func parseIPSTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		"2006-01-02 15:04:05.999999999 -0700",
		"2006-01-02 15:04:05.999999999 -07:00",
		"2006-01-02 15:04:05.999999999-0700",
		"2006-01-02 15:04:05.999999999Z07:00",
		time.RFC3339Nano,
		time.RFC3339,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func isMemoryCorruption(excType, excSignal, excSubtype, excCodes string) bool {
	combined := strings.ToLower(excType + " " + excSignal + " " + excSubtype + " " + excCodes)
	if strings.TrimSpace(combined) == "" {
		return false
	}
	for _, marker := range memoryCorruptionMarkers {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	return false
}

func isHighRiskTarget(appName, procName, procPath string) bool {
	candidates := []string{appName, procName, procPath}
	for _, c := range candidates {
		lower := strings.ToLower(strings.TrimSpace(c))
		if lower == "" {
			continue
		}
		for _, tok := range highRiskTargetTokens {
			if strings.Contains(lower, tok) {
				return true
			}
		}
		// Match Apple Mail cleanly without false-matching unrelated substrings.
		if lower == "mail" ||
			strings.HasSuffix(lower, "/mail") ||
			strings.Contains(lower, "/mail.app/") ||
			strings.Contains(lower, "com.apple.mail") {
			return true
		}
	}
	return false
}

func formatTerminationReason(term *ipsTermination) string {
	if term == nil {
		return ""
	}
	if len(term.Reasons) > 0 {
		var parts []string
		for _, r := range term.Reasons {
			if s := strings.TrimSpace(r); s != "" {
				parts = append(parts, s)
			}
		}
		if len(parts) > 0 {
			return redactAndClip(strings.Join(parts, "; "), 1024)
		}
	}
	var parts []string
	if s := strings.TrimSpace(term.Namespace); s != "" {
		parts = append(parts, "namespace="+s)
	}
	if s := strings.TrimSpace(term.Indicator); s != "" {
		parts = append(parts, "indicator="+s)
	}
	if s := strings.TrimSpace(term.ByProc); s != "" {
		parts = append(parts, "byProc="+s)
	}
	if s := strings.TrimSpace(string(term.Code)); s != "" {
		parts = append(parts, "code="+s)
	}
	return redactAndClip(strings.Join(parts, " "), 1024)
}

func extractFaultingFrames(body *ipsBody) string {
	if body == nil || len(body.Threads) == 0 {
		return ""
	}
	idx := -1
	if body.FaultingThread != nil {
		idx = *body.FaultingThread
	} else {
		for i, t := range body.Threads {
			if t.Triggered {
				idx = i
				break
			}
		}
	}
	if idx < 0 || idx >= len(body.Threads) {
		return ""
	}

	frames := body.Threads[idx].Frames
	var rendered []string
	for _, f := range frames {
		if len(rendered) >= maxFaultingFrames {
			break
		}
		var imgName string
		if f.ImageIndex >= 0 && f.ImageIndex < len(body.UsedImages) {
			img := body.UsedImages[f.ImageIndex]
			imgName = strings.TrimSpace(img.Name)
			if imgName == "" && strings.TrimSpace(img.Path) != "" {
				imgName = path.Base(strings.ReplaceAll(strings.TrimSpace(img.Path), `\`, "/"))
			}
		}
		sym := strings.TrimSpace(f.Symbol)
		var entry string
		switch {
		case imgName != "" && sym != "":
			entry = imgName + "!" + sym
		case imgName != "":
			entry = fmt.Sprintf("%s+0x%x", imgName, f.ImageOffset)
		case sym != "":
			entry = sym
		default:
			continue
		}
		rendered = append(rendered, redactAndClip(entry, maxFrameLen))
	}
	if len(rendered) == 0 {
		return ""
	}
	return clipUTF8(strings.Join(rendered, " | "), maxFramesTotalLen)
}

// ---------- Part B: Bounded sysdiagnose_*.tar.gz Parsing ----------

type limitedCounterReader struct {
	r         io.Reader
	limit     int64
	readBytes int64
	exceeded  bool
}

func (l *limitedCounterReader) Read(p []byte) (int, error) {
	if l.readBytes >= l.limit {
		l.exceeded = true
		return 0, errTarDecompressedLimit
	}
	remaining := l.limit - l.readBytes
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := l.r.Read(p)
	l.readBytes += int64(n)
	if l.readBytes >= l.limit {
		l.exceeded = true
		return n, errTarDecompressedLimit
	}
	return n, err
}

func parseSysdiagnoseTar(absPath, normPath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("applesysdiagnose: gzip open failed: %w", err)
	}
	defer gz.Close()

	lr := &limitedCounterReader{r: gz, limit: maxTarDecompressedBytes + 1}
	tr := tar.NewReader(lr)

	var out parsers.ParseResult
	cov := &model.ParseCoverage{}

	entriesSeen := 0
	skippedUnsafe := 0
	skippedOversize := 0
	var tarReadErr error

	for {
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			cov.Notes = append(cov.Notes, fmt.Sprintf("reached maximum event cap (%d)", maxEvents))
			break
		}
		if entriesSeen >= maxTarEntries {
			cov.LimitReached = true
			cov.Notes = append(cov.Notes, fmt.Sprintf("reached maximum tar entry inspection cap (%d)", maxTarEntries))
			break
		}

		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, errTarDecompressedLimit) || lr.exceeded {
			cov.LimitReached = true
			cov.Notes = append(cov.Notes, "decompressed sysdiagnose tar stream exceeded 64 MiB safety limit")
			break
		}
		if err != nil {
			cov.RecordsFailed++
			cov.Notes = append(cov.Notes, "tar archive stream ended with read error")
			tarReadErr = err
			break
		}
		entriesSeen++

		// Skip symlinks, hardlinks, device nodes, directories, and non-regular files.
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink ||
				hdr.Typeflag == tar.TypeChar || hdr.Typeflag == tar.TypeBlock || hdr.Typeflag == tar.TypeFifo {
				skippedUnsafe++
			}
			continue
		}

		memberPath, safe := sanitizeTarMemberPath(hdr.Name)
		if !safe {
			skippedUnsafe++
			continue
		}

		memberKind := classifyTarMember(memberPath)
		if memberKind == kindUnknown {
			continue
		}

		if hdr.Size < 0 || hdr.Size > maxTarMemberBytes {
			skippedOversize++
			continue
		}

		memberData, rerr := io.ReadAll(io.LimitReader(tr, maxTarMemberBytes+1))
		if errors.Is(rerr, errTarDecompressedLimit) || lr.exceeded {
			cov.LimitReached = true
			cov.Notes = append(cov.Notes, "decompressed sysdiagnose tar stream exceeded 64 MiB safety limit")
			break
		}
		if rerr != nil {
			cov.RecordsFailed++
			continue
		}
		if int64(len(memberData)) > maxTarMemberBytes {
			skippedOversize++
			continue
		}

		switch memberKind {
		case kindIPS:
			if perr := parseIPSBytes(memberData, normPath, memberPath, &out, cov); perr != nil {
				cov.RecordsFailed++
			}
		case kindPS:
			parsePSText(stripBOM(memberData), normPath, memberPath, &out, cov)
		case kindNetstat:
			parseNetstatText(stripBOM(memberData), normPath, memberPath, &out, cov)
		case kindLsof:
			parseLsofText(stripBOM(memberData), normPath, memberPath, &out, cov)
		}
	}

	if skippedUnsafe > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("skipped %d unsafe tar entries (traversal/symlink/special)", skippedUnsafe))
	}
	if skippedOversize > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("skipped %d targeted tar members exceeding 4 MiB limit", skippedOversize))
	}

	out.Coverage = cov
	if tarReadErr != nil && len(out.Events) == 0 {
		return parsers.ParseResult{}, fmt.Errorf("applesysdiagnose: corrupt or truncated tar archive: %w", tarReadErr)
	}
	return out, nil
}

// sanitizeTarMemberPath validates that a tar member path is safe (no "..",
// no absolute root, no NUL bytes, no Windows drive prefix) and returns a clean
// forward-slash relative path.
func sanitizeTarMemberPath(rawName string) (string, bool) {
	if rawName == "" || strings.IndexByte(rawName, 0) >= 0 {
		return "", false
	}
	s := strings.ReplaceAll(rawName, `\`, "/")
	if strings.HasPrefix(s, "/") {
		return "", false
	}
	// Reject Windows drive letter paths like C:/...
	if len(s) >= 2 && s[1] == ':' && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) {
		return "", false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", false
		}
	}
	cleaned := path.Clean(s)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", false
	}
	return cleaned, true
}

func classifyTarMember(memberPath string) sourceKind {
	base := strings.ToLower(path.Base(memberPath))
	if base == "" || base == "." || strings.HasPrefix(base, "._") {
		return kindUnknown
	}
	switch {
	case isIPSFilename(base):
		return kindIPS
	case base == "ps.txt":
		return kindPS
	case base == "netstat.txt":
		return kindNetstat
	case base == "lsof.txt":
		return kindLsof
	default:
		return kindUnknown
	}
}

// ---------- Part B.1: ps.txt ----------

type psColumns struct {
	userIdx int
	pidIdx  int
	ppidIdx int
	cmdIdx  int
}

func parsePSColumns(headerLine string) (psColumns, bool) {
	cols := psColumns{
		userIdx: -1,
		pidIdx:  -1,
		ppidIdx: -1,
		cmdIdx:  -1,
	}
	fields := strings.Fields(strings.ToUpper(headerLine))
	for i, f := range fields {
		switch f {
		case "USER", "UID":
			if cols.userIdx < 0 {
				cols.userIdx = i
			}
		case "PID":
			if cols.pidIdx < 0 {
				cols.pidIdx = i
			}
		case "PPID":
			if cols.ppidIdx < 0 {
				cols.ppidIdx = i
			}
		case "COMMAND", "CMD", "ARGS":
			cols.cmdIdx = i
		}
	}
	if cols.pidIdx < 0 || cols.cmdIdx < 0 {
		return cols, false
	}
	return cols, true
}

func parsePSText(text, sourcePath, memberPath string, out *parsers.ParseResult, cov *model.ParseCoverage) {
	var (
		cols      psColumns
		foundHead bool
	)

	for idx, rl := range strings.Split(text, "\n") {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if trimmed == "" {
			continue
		}
		if !foundHead {
			if looksLikePSHeader(trimmed) {
				if parsed, ok := parsePSColumns(trimmed); ok {
					cols = parsed
					foundHead = true
					continue
				}
			}
			continue
		}

		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			return
		}

		fields := splitNFields(trimmed, cols.cmdIdx+1)
		if len(fields) <= cols.cmdIdx || len(fields) <= cols.pidIdx {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		pid, err := strconv.ParseInt(fields[cols.pidIdx], 10, 64)
		if err != nil || pid < 0 {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}

		var ppid int64
		hasPPID := false
		if cols.ppidIdx >= 0 && cols.ppidIdx < len(fields) {
			if v, perr := strconv.ParseInt(fields[cols.ppidIdx], 10, 64); perr == nil && v >= 0 {
				ppid = v
				hasPPID = true
			}
		}

		var user string
		if cols.userIdx >= 0 && cols.userIdx < len(fields) {
			user = redactAndClip(fields[cols.userIdx], 256)
		}

		rawCmd := strings.TrimSpace(fields[cols.cmdIdx])
		redactedCmd := redactAndClip(rawCmd, maxFieldLen)
		procPath, procName := extractProcessPathAndName(redactedCmd)
		suspicious := isSuspiciousPath(procPath) || isSuspiciousPath(redactedCmd)

		ref := lineSourceRef(sourcePath, memberPath, lineNo)
		extra := map[string]string{
			"record_kind":     "sysdiagnose_ps",
			"pid":             strconv.FormatInt(pid, 10),
			"command_line":    redactedCmd,
			"suspicious_path": boolStr(suspicious),
			"claim_note":      claimNotePS,
		}
		if hasPPID {
			extra["ppid"] = strconv.FormatInt(ppid, 10)
		}
		if user != "" {
			extra["user"] = user
		}
		if procPath != "" {
			extra["process_path"] = procPath
		}
		if memberPath != "" {
			extra["archive_member"] = memberPath
		}

		ev := model.Event{
			EventType:       eventAppleSysdiagnoseEntry,
			Provider:        providerSysdiagnose,
			User:            user,
			PID:             pid,
			PPID:            ppid,
			ProcessName:     procName,
			ProcessPath:     procPath,
			CommandLine:     redactedCmd,
			FilePath:        sourcePath,
			ArtifactType:    artifactAppleSysdiagnose,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.90,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"record_kind":     "sysdiagnose_ps",
			"line":            lineNo,
			"pid":             pid,
			"user":            user,
			"process_name":    procName,
			"process_path":    procPath,
			"command_line":    redactedCmd,
			"suspicious_path": suspicious,
		}
		if hasPPID {
			rawObj["ppid"] = ppid
		}
		if memberPath != "" {
			rawObj["archive_member"] = memberPath
		}

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             marshalSanitizedRaw(rawObj),
		})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}
}

func extractProcessPathAndName(cmd string) (procPath, procName string) {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return "", ""
	}
	// macOS bundle paths often contain spaces before /Contents/MacOS/<bin>.
	if strings.HasPrefix(s, "/") {
		if idx := strings.Index(s, ".app/Contents/MacOS/"); idx >= 0 {
			rest := s[idx+len(".app/Contents/MacOS/"):]
			end := strings.IndexAny(rest, " \t")
			if end < 0 {
				procPath = s
			} else {
				procPath = s[:idx+len(".app/Contents/MacOS/")+end]
			}
			procName = path.Base(procPath)
			return procPath, procName
		}
	}

	tok := s
	if sp := strings.IndexAny(s, " \t"); sp >= 0 {
		tok = s[:sp]
	}
	tok = strings.Trim(tok, `"'`)
	if tok == "" {
		return "", ""
	}
	if strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, "./") || strings.HasPrefix(tok, "~/") {
		return tok, path.Base(tok)
	}
	cleaned := strings.TrimPrefix(tok, "-")
	cleaned = strings.Trim(cleaned, "()")
	return "", cleaned
}

func isSuspiciousPath(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	suspiciousPrefixes := []string{
		"/tmp/",
		"/private/tmp/",
		"/var/tmp/",
		"/private/var/tmp/",
		"/users/shared/",
		"/var/mobile/tmp/",
		"/private/var/mobile/tmp/",
	}
	for _, pfx := range suspiciousPrefixes {
		if strings.Contains(lower, pfx) {
			return true
		}
	}
	// Hidden dot-path segment (e.g. "/tmp/.implant", "/Users/alice/.hidden/bin")
	// without falsely flagging "/./" or "/../".
	for i := 0; i < len(s)-2; i++ {
		if s[i] == '/' && s[i+1] == '.' {
			next := s[i+2]
			if next != '/' && next != '.' && next != ' ' && next != '\t' {
				return true
			}
		}
	}
	return false
}

// ---------- Part B.2: netstat.txt ----------

func parseNetstatText(text, sourcePath, memberPath string, out *parsers.ParseResult, cov *model.ParseCoverage) {
	pidOffsetAfterState := -1 // offset of pid column relative to first post-state token
	inUnixSection := false

	for idx, rl := range strings.Split(text, "\n") {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "Active LOCAL") || strings.HasPrefix(trimmed, "Active UNIX") {
			inUnixSection = true
			continue
		}
		if strings.HasPrefix(trimmed, "Active Internet") {
			inUnixSection = false
			continue
		}
		if strings.HasPrefix(trimmed, "Proto") && strings.Contains(trimmed, "Local Address") {
			inUnixSection = false
			pidOffsetAfterState = detectNetstatPIDOffset(trimmed)
			continue
		}
		if inUnixSection {
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) < 5 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if !isInetProto(proto) {
			continue
		}
		// Recv-Q and Send-Q must be numeric.
		if _, err := strconv.ParseInt(fields[1], 10, 64); err != nil {
			continue
		}
		if _, err := strconv.ParseInt(fields[2], 10, 64); err != nil {
			continue
		}

		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			return
		}

		localAddr := fields[3]
		remoteAddr := fields[4]
		localIP, localPort := splitNetstatAddr(localAddr)
		remoteIP, remotePort := splitNetstatAddr(remoteAddr)

		var state string
		postStateStart := 5
		if len(fields) > 5 {
			upper5 := strings.ToUpper(fields[5])
			if _, ok := knownTCPStates[upper5]; ok {
				state = upper5
				postStateStart = 6
			}
		}

		var pid int64
		var procName string
		if pidOffsetAfterState >= 0 {
			pidIdx := postStateStart + pidOffsetAfterState
			if pidIdx < len(fields) {
				procName, pid = parseNetstatPIDToken(fields[pidIdx])
			}
		} else if len(fields) >= postStateStart+3 {
			// Heuristic fallback for headerless macOS netstat -anv:
			// after state come rhiwat, shiwat, pid (or process:pid).
			if _, e1 := strconv.ParseInt(fields[postStateStart], 10, 64); e1 == nil {
				if _, e2 := strconv.ParseInt(fields[postStateStart+1], 10, 64); e2 == nil {
					procName, pid = parseNetstatPIDToken(fields[postStateStart+2])
				}
			}
		}

		var remotePortNum int
		if p, perr := strconv.Atoi(remotePort); perr == nil && p > 0 && p <= 65535 {
			remotePortNum = p
		}

		ref := lineSourceRef(sourcePath, memberPath, lineNo)
		extra := map[string]string{
			"record_kind": "sysdiagnose_netstat",
			"protocol":    proto,
			"local_addr":  redactAndClip(localAddr, 256),
			"remote_addr": redactAndClip(remoteAddr, 256),
			"claim_note":  claimNoteNetstat,
		}
		if localIP != "" {
			extra["local_ip"] = localIP
		}
		if localPort != "" {
			extra["local_port"] = localPort
		}
		if remoteIP != "" {
			extra["remote_ip"] = remoteIP
		}
		if remotePort != "" {
			extra["remote_port"] = remotePort
		}
		if state != "" {
			extra["state"] = state
		}
		if pid > 0 {
			extra["pid"] = strconv.FormatInt(pid, 10)
		}
		if procName != "" {
			extra["proc_name"] = redactAndClip(procName, 256)
		}
		if memberPath != "" {
			extra["archive_member"] = memberPath
		}

		ev := model.Event{
			EventType:       eventAppleSysdiagnoseEntry,
			Provider:        providerSysdiagnose,
			ProcessName:     redactAndClip(procName, 256),
			PID:             pid,
			FilePath:        sourcePath,
			NetworkSource:   localIP,
			NetworkDest:     remoteIP,
			NetworkDestPort: remotePortNum,
			ArtifactType:    artifactAppleSysdiagnose,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.90,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"record_kind": "sysdiagnose_netstat",
			"line":        lineNo,
			"protocol":    proto,
			"local_addr":  extra["local_addr"],
			"remote_addr": extra["remote_addr"],
			"local_ip":    localIP,
			"local_port":  localPort,
			"remote_ip":   remoteIP,
			"remote_port": remotePort,
			"state":       state,
		}
		if pid > 0 {
			rawObj["pid"] = pid
		}
		if procName != "" {
			rawObj["proc_name"] = extra["proc_name"]
		}
		if memberPath != "" {
			rawObj["archive_member"] = memberPath
		}

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             marshalSanitizedRaw(rawObj),
		})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}
}

func detectNetstatPIDOffset(headerLine string) int {
	// Normalize multi-word header labels before tokenizing.
	norm := strings.ReplaceAll(headerLine, "Local Address", "Local_Address")
	norm = strings.ReplaceAll(norm, "Foreign Address", "Foreign_Address")
	fields := strings.Fields(strings.ToLower(norm))
	stateIdx := -1
	for i, f := range fields {
		if f == "(state)" || f == "state" {
			stateIdx = i
			break
		}
	}
	if stateIdx < 0 {
		return -1
	}
	for i := stateIdx + 1; i < len(fields); i++ {
		if fields[i] == "pid" || fields[i] == "process:pid" {
			return i - (stateIdx + 1)
		}
	}
	return -1
}

func parseNetstatPIDToken(tok string) (procName string, pid int64) {
	s := strings.TrimSpace(tok)
	if s == "" || s == "-" {
		return "", 0
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil && v > 0 {
		return "", v
	}
	// macOS 14+ netstat -anv can emit "process:pid" (e.g. "curl:1234").
	if colon := strings.LastIndexByte(s, ':'); colon > 0 && colon < len(s)-1 {
		if v, err := strconv.ParseInt(s[colon+1:], 10, 64); err == nil && v > 0 {
			return s[:colon], v
		}
	}
	return "", 0
}

func isInetProto(protoLower string) bool {
	switch protoLower {
	case "tcp", "tcp4", "tcp6", "tcp46", "udp", "udp4", "udp6", "udp46":
		return true
	default:
		return false
	}
}

// splitNetstatAddr splits macOS dot-port ("192.0.2.10.443", "2001:db8::1.443",
// "*.8080", "*.*") and standard colon-port ("203.0.113.55:8443",
// "[2001:db8::1]:443") addresses into (ip, port).
func splitNetstatAddr(addr string) (ip, port string) {
	s := strings.TrimSpace(addr)
	if s == "" || s == "*" || s == "*.*" || s == "*:*" {
		return "", ""
	}
	if strings.HasPrefix(s, "*.") {
		p := s[2:]
		if p == "*" {
			p = ""
		}
		return "", p
	}
	if strings.HasPrefix(s, "*:") {
		p := s[2:]
		if p == "*" {
			p = ""
		}
		return "", p
	}

	// Standard colon-port notation: [IPv6]:port or IPv4:port.
	if strings.HasPrefix(s, "[") || strings.Count(s, ":") == 1 {
		if host, p, err := net.SplitHostPort(s); err == nil {
			if host == "*" {
				host = ""
			}
			if p == "*" {
				p = ""
			}
			return host, p
		}
	}

	// macOS dot-port notation: last '.' separates IPv4 or IPv6 address from port.
	if lastDot := strings.LastIndexByte(s, '.'); lastDot > 0 && lastDot < len(s)-1 {
		host := s[:lastDot]
		p := s[lastDot+1:]
		if _, err := netip.ParseAddr(host); err == nil {
			if p == "*" {
				p = ""
			}
			return host, p
		}
	}

	// Bare IP without port.
	if _, err := netip.ParseAddr(s); err == nil {
		return s, ""
	}
	return "", ""
}

// ---------- Part B.3: lsof.txt ----------

func parseLsofText(text, sourcePath, memberPath string, out *parsers.ParseResult, cov *model.ParseCoverage) {
	foundHead := false
	filteredRoutine := 0

	for idx, rl := range strings.Split(text, "\n") {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if trimmed == "" {
			continue
		}
		if !foundHead {
			if looksLikeLsofHeader(trimmed) {
				foundHead = true
				continue
			}
			continue
		}

		// COMMAND PID USER FD TYPE <DEVICE SIZE/OFF NODE NAME...>
		fields := splitNFields(trimmed, 6)
		if len(fields) < 6 {
			continue
		}
		procName := redactAndClip(fields[0], 256)
		pid, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || pid < 0 {
			continue
		}
		user := redactAndClip(fields[2], 256)
		fd := redactAndClip(fields[3], 64)
		fdType := redactAndClip(fields[4], 64)
		target := extractLsofTarget(fdType, fields[5])
		if target == "" {
			continue
		}

		isSocket := strings.EqualFold(fdType, "IPv4") || strings.EqualFold(fdType, "IPv6")
		isSuspicious := isLsofSuspiciousTarget(target)
		if !isSocket && !isSuspicious {
			filteredRoutine++
			continue
		}

		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			return
		}

		redactedTarget := redactAndClip(target, maxFieldLen)
		var netSrc, netDst string
		var netDstPort int
		if isSocket {
			netSrc, netDst, netDstPort = parseLsofSocketEndpoints(redactedTarget)
		}

		ref := lineSourceRef(sourcePath, memberPath, lineNo)
		extra := map[string]string{
			"record_kind": "sysdiagnose_lsof",
			"proc_name":   procName,
			"pid":         strconv.FormatInt(pid, 10),
			"user":        user,
			"fd":          fd,
			"fd_type":     fdType,
			"target":      redactedTarget,
			"claim_note":  claimNoteLsof,
		}
		if memberPath != "" {
			extra["archive_member"] = memberPath
		}

		ev := model.Event{
			EventType:       eventAppleSysdiagnoseEntry,
			Provider:        providerSysdiagnose,
			User:            user,
			ProcessName:     procName,
			PID:             pid,
			FilePath:        sourcePath,
			NetworkSource:   netSrc,
			NetworkDest:     netDst,
			NetworkDestPort: netDstPort,
			ArtifactType:    artifactAppleSysdiagnose,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.90,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"record_kind": "sysdiagnose_lsof",
			"line":        lineNo,
			"proc_name":   procName,
			"pid":         pid,
			"user":        user,
			"fd":          fd,
			"fd_type":     fdType,
			"target":      redactedTarget,
		}
		if memberPath != "" {
			rawObj["archive_member"] = memberPath
		}

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             marshalSanitizedRaw(rawObj),
		})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	if filteredRoutine > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("filtered %d routine non-network/non-suspicious lsof entries", filteredRoutine))
	}
}

func extractLsofTarget(fdType, rest string) string {
	s := strings.TrimSpace(rest)
	if s == "" {
		return ""
	}
	// Normal lsof columns after TYPE are: DEVICE SIZE/OFF NODE NAME.
	parts := splitNFields(s, 4)
	if strings.EqualFold(fdType, "IPv4") || strings.EqualFold(fdType, "IPv6") {
		if len(parts) == 4 && isLsofProtoToken(parts[2]) {
			return parts[2] + " " + strings.TrimSpace(parts[3])
		}
		// When SIZE/OFF is omitted: DEVICE NODE NAME.
		parts3 := splitNFields(s, 3)
		if len(parts3) == 3 && isLsofProtoToken(parts3[1]) {
			return parts3[1] + " " + strings.TrimSpace(parts3[2])
		}
		if len(parts) == 4 {
			return strings.TrimSpace(parts[3])
		}
		return s
	}

	if len(parts) == 4 {
		return strings.TrimSpace(parts[3])
	}
	if len(parts) == 3 {
		return strings.TrimSpace(parts[2])
	}
	return s
}

func isLsofProtoToken(tok string) bool {
	switch strings.ToUpper(tok) {
	case "TCP", "UDP", "ICMP", "ICMPV6", "RAW":
		return true
	default:
		return false
	}
}

func isLsofSuspiciousTarget(target string) bool {
	lower := strings.ToLower(target)
	if strings.Contains(lower, "(deleted)") {
		return true
	}
	return isSuspiciousPath(target)
}

func parseLsofSocketEndpoints(target string) (localIP, remoteIP string, remotePort int) {
	// Example: "TCP 192.0.2.10:51234->203.0.113.45:443 (ESTABLISHED)"
	// or "TCP *:8080 (LISTEN)"
	toks := strings.Fields(target)
	var endpoint string
	for _, t := range toks {
		if strings.Contains(t, "->") || strings.Contains(t, ":") {
			if !strings.HasPrefix(t, "(") {
				endpoint = t
				break
			}
		}
	}
	if endpoint == "" {
		return "", "", 0
	}
	if arrow := strings.Index(endpoint, "->"); arrow > 0 {
		lIP, _ := splitNetstatAddr(endpoint[:arrow])
		rIP, rPortStr := splitNetstatAddr(endpoint[arrow+2:])
		var rPort int
		if p, err := strconv.Atoi(rPortStr); err == nil && p > 0 && p <= 65535 {
			rPort = p
		}
		return lIP, rIP, rPort
	}
	lIP, _ := splitNetstatAddr(endpoint)
	return lIP, "", 0
}

// ---------- Shared Helpers ----------

func lineSourceRef(sourcePath, memberPath string, lineNo int) string {
	if memberPath != "" {
		return fmt.Sprintf("%s!%s:line=%d", sourcePath, memberPath, lineNo)
	}
	return fmt.Sprintf("%s:line=%d", sourcePath, lineNo)
}

func splitNFields(s string, n int) []string {
	if n <= 0 {
		return nil
	}
	out := make([]string, 0, n)
	i := 0
	for i < len(s) && len(out) < n-1 {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		out = append(out, s[start:i])
	}
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i < len(s) {
		out = append(out, s[i:])
	}
	return out
}

func readHeaderBytes(absPath string, n int) ([]byte, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	readN, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:readN], nil
}

func readBoundedFile(absPath string, limit int64) ([]byte, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("%w: %d bytes (limit %d)", ErrTooLarge, st.Size(), limit)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: exceeded %d bytes", ErrTooLarge, limit)
	}
	return data, nil
}

func readBoundedPossiblyGzipped(absPath string, limit int64) ([]byte, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var magic [2]byte
	n, rerr := io.ReadFull(f, magic[:])
	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		return nil, rerr
	}
	combined := io.MultiReader(bytes.NewReader(magic[:n]), f)
	if n == 2 && isGzipMagic(magic[:]) {
		gz, err := gzip.NewReader(combined)
		if err != nil {
			return nil, fmt.Errorf("applesysdiagnose: gzip open failed: %w", err)
		}
		defer gz.Close()
		data, err := io.ReadAll(io.LimitReader(gz, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > limit {
			return nil, fmt.Errorf("%w: decompressed size exceeded %d bytes", ErrTooLarge, limit)
		}
		return data, nil
	}

	data, err := io.ReadAll(io.LimitReader(combined, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: exceeded %d bytes", ErrTooLarge, limit)
	}
	return data, nil
}

func gunzipBounded(data []byte, limit int64) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("applesysdiagnose: gzip open failed: %w", err)
	}
	defer gz.Close()
	out, err := io.ReadAll(io.LimitReader(gz, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, fmt.Errorf("%w: decompressed size exceeded %d bytes", ErrTooLarge, limit)
	}
	return out, nil
}

func decompressPrefix(header []byte, maxBytes int) ([]byte, bool) {
	gz, err := gzip.NewReader(bytes.NewReader(header))
	if err != nil {
		return nil, false
	}
	defer gz.Close()

	buf := make([]byte, maxBytes)
	n, rerr := io.ReadFull(gz, buf)
	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) && n == 0 {
		return nil, false
	}
	return buf[:n], n > 0
}

func isGzipMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func stripBOM(b []byte) string {
	return string(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}))
}

func resolveEvidencePath(absPath, evidencePath string) string {
	if ep := strings.TrimSpace(evidencePath); ep != "" {
		return strings.ReplaceAll(ep, `\`, "/")
	}
	return filepath.ToSlash(absPath)
}

func redactAndClip(s string, maxBytes int) string {
	if s == "" {
		return ""
	}
	out := cmdsem.Redact(s)
	for _, r := range extraRedactions {
		out = r.re.ReplaceAllString(out, r.repl)
	}
	return clipUTF8(out, maxBytes)
}

func marshalSanitizedRaw(v map[string]any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	if len(b) <= maxRawBytes {
		return string(b)
	}
	fallback := map[string]any{
		"record_kind": v["record_kind"],
		"truncated":   true,
	}
	fb, ferr := json.Marshal(fallback)
	if ferr != nil {
		return `{"truncated":true}`
	}
	return string(fb)
}

func clipUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	b := []byte(s[:maxBytes])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
