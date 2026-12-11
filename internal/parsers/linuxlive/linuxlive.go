// Package linuxlive parses strictly content-confirmed UAC (Unix-like Artifacts
// Collector) and standard Linux live-response triage command outputs into
// Tracefall's shared event model:
//
//  1. uac.log         -> model.EventLinuxLiveMetadata (collector metadata)
//  2. ps_aux/ps_ef    -> model.EventProcessCreate
//  3. ss / netstat    -> model.EventNetworkListener / model.EventNetworkConnection
//  4. lsmod.txt       -> model.EventLinuxLiveMetadata (live_kind="kernel_module")
//  5. mount.txt       -> model.EventMemoryLinuxMount (ONLY anomalous /proc/<pid>
//     bind mounts or container-escape mounts; stock mounts skipped)
//
// # Forensic and security invariants
//
//   - Strict ContentConfirmer: random .txt files are never claimed.
//   - Every emitted event carries Extra["evidence_kind"] = "live_response",
//     ArtifactType = model.ArtifactLinuxLiveResponse, and Parser = "linuxlive@1".
//   - Live snapshots carry a zero Timestamp (with cov.Undated incremented),
//     except uac.log when explicit UTC timestamps are present.
//   - All command lines, mount options, and RawEvidence lines are redacted via
//     cmdsem.Redact before storage.
package linuxlive

import (
	"bytes"
	"errors"
	"fmt"
	"net"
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
	parserName   = "linuxlive@1"
	maxFileBytes = 32 << 20 // 32 MiB ceiling for live-response text outputs
	maxEvents    = 100_000
	maxFieldLen  = 4096
	maxRawBytes  = 16 << 10
)

// ErrTooLarge indicates a live-response file exceeded the bounded size ceiling.
var ErrTooLarge = errors.New("linuxlive: file exceeds maximum supported size")

type liveKind int

const (
	kindUnknown liveKind = iota
	kindUACLog
	kindPS
	kindSocket
	kindLsmod
	kindMount
	kindLast
	kindLastlog
	kindSUID
)

var (
	psFileRe      = regexp.MustCompile(`^ps_[-a-z0-9_]*(?:aux|ef)[a-z0-9_-]*\.txt$`)
	ssFileRe      = regexp.MustCompile(`^ss_[a-z0-9_-]+\.txt$`)
	netstatFileRe = regexp.MustCompile(`^netstat_[a-z0-9_-]+\.txt$`)

	uacConfirmRe = regexp.MustCompile(`(?i)(?:unix-like artifacts collector|\buac\s+(?:v?[0-9]+\.[0-9]+|version\s*:)|\buac:|\[\s*(?:info|warn|warning|error|debug)\s*\].*\buac\b)`)
	uacTSUTCRe   = regexp.MustCompile(`([0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|\s*UTC))`)
	uacVerRe     = regexp.MustCompile(`(?i)(?:UAC\s*\(Unix-like Artifacts Collector\)\s*v?([0-9][0-9A-Za-z._-]*)|UAC\s+version\s*:\s*v?([0-9][0-9A-Za-z._-]*)|\buac\s+v([0-9][0-9A-Za-z._-]*))`)

	ssUsersRe    = regexp.MustCompile(`users:\(\("([^"]+)",pid=([0-9]+)`)
	netstatPIDRe = regexp.MustCompile(`^([0-9]+)/(.+)$`)

	mountLineRe = regexp.MustCompile(`^(.+?)\s+on\s+(/\S*)\s+type\s+(\S+)\s+\(([^)]*)\)\s*$`)
	procPIDRe   = regexp.MustCompile(`^/proc/[0-9]+(?:/.*)?$`)
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

// New returns a new linuxlive@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactLinuxLiveResponse }

// Detect strictly matches UAC and standard Linux live-response triage filenames.
func (Parser) Detect(relPath string) bool {
	return classifyPath(relPath) != kindUnknown
}

// ConfirmContent strictly verifies unmistakable UAC / Linux live-response
// command headers so unrelated .txt or .log files are never claimed.
func (Parser) ConfirmContent(header []byte) bool {
	lines, ok := decodeHeaderLines(header)
	if !ok || len(lines) == 0 {
		return false
	}
	if looksLikeUACLog(lines) {
		return true
	}
	if looksLikePSHeader(lines[0]) {
		return true
	}
	if looksLikeLsmodHeader(lines[0]) || looksLikeLastlogHeader(lines[0]) {
		return true
	}
	if looksLikeLastOutput(lines) {
		return true
	}
	for i := 0; i < len(lines) && i < 12; i++ {
		if looksLikeSSHeader(lines[i]) || looksLikeNetstatHeader(lines[i]) {
			return true
		}
		if looksLikeMountLine(lines[i]) {
			return true
		}
	}
	if looksLikeSUIDList(lines) {
		return true
	}
	return false
}

func classifyPath(relPath string) liveKind {
	norm := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(relPath, `\`, "/"), "/"))
	if norm == "" {
		return kindUnknown
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == "/" {
		return kindUnknown
	}
	for _, ext := range []string{".gz", ".bz2", ".xz", ".zst", ".zip"} {
		if strings.HasSuffix(base, ext) {
			return kindUnknown
		}
	}
	dir := "/" + path.Dir(norm) + "/"
	inLiveDir := strings.Contains(dir, "/live_response/") || strings.Contains(dir, "/triage/") || strings.Contains(dir, "/catscale")

	// Strip optional CatScale "<host>-<YYYYMMDD>-<HHMM>-" prefix so standard
	// artifact classification applies identically to UAC and CatScale bundles.
	_, stripped, isCatScale := stripCatScalePrefix(base)
	if isCatScale {
		base = stripped
		inLiveDir = true
	}

	switch {
	case base == "uac.log":
		return kindUACLog
	case psFileRe.MatchString(base) || (isCatScale && catScalePSFileRe.MatchString(base)):
		return kindPS
	case base == "ps.txt" && (inLiveDir || strings.Contains(dir, "/process/")):
		return kindPS
	case ssFileRe.MatchString(base) || netstatFileRe.MatchString(base) || (isCatScale && catScaleSSFileRe.MatchString(base)):
		return kindSocket
	case (base == "ss.txt" || base == "netstat.txt") && (inLiveDir || strings.Contains(dir, "/network/") || strings.Contains(dir, "/process_and_network/")):
		return kindSocket
	case base == "lsmod.txt":
		return kindLsmod
	case base == "mount.txt":
		return kindMount
	case base == "last-wtmp.txt" || base == "last-btmp.txt" || base == "last-utmp.txt" ||
		((base == "last.txt" || base == "lastb.txt") && (inLiveDir || strings.Contains(dir, "/logs/"))):
		return kindLast
	case base == "lastlog.txt":
		return kindLastlog
	case base == "setuid-setguid-tools.txt" || base == "suid_files.txt" || base == "suid-sgid.txt":
		return kindSUID
	default:
		return kindUnknown
	}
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
	if trimmed == "" || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "<") {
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

func looksLikeUACLog(lines []string) bool {
	for i := 0; i < len(lines) && i < 20; i++ {
		if uacConfirmRe.MatchString(lines[i]) {
			return true
		}
	}
	return false
}

func looksLikePSHeader(line string) bool {
	fields := strings.Fields(strings.ToUpper(line))
	if len(fields) < 4 {
		return false
	}
	has := make(map[string]bool, len(fields))
	for _, f := range fields {
		has[f] = true
	}
	hasCmd := has["COMMAND"] || has["CMD"] || has["ARGS"]
	if !has["PID"] || !hasCmd {
		return false
	}
	if fields[0] == "USER" && (has["%CPU"] || has["PPID"]) {
		return true
	}
	if fields[0] == "UID" && has["PPID"] {
		return true
	}
	return false
}

func looksLikeSSHeader(line string) bool {
	if strings.Contains(line, "Netid") && strings.Contains(line, "State") && strings.Contains(line, "Local Address:Port") {
		return true
	}
	if strings.Contains(line, "State") && strings.Contains(line, "Recv-Q") && strings.Contains(line, "Send-Q") && strings.Contains(line, "Local Address:Port") {
		return true
	}
	return false
}

func looksLikeNetstatHeader(line string) bool {
	return strings.Contains(line, "Proto") && strings.Contains(line, "Local Address") && strings.Contains(line, "Foreign Address")
}

func looksLikeLsmodHeader(line string) bool {
	fields := strings.Fields(line)
	return len(fields) >= 4 && fields[0] == "Module" && fields[1] == "Size" && fields[2] == "Used" && fields[3] == "by"
}

func looksLikeMountLine(line string) bool {
	return mountLineRe.MatchString(line)
}

// Parse parses a Linux live-response file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a Linux live-response file using EvidencePath when
// available for provenance and format selection.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, st.Size())
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	sourcePath := ctx.EvidencePath
	if sourcePath == "" {
		sourcePath = filepath.ToSlash(absPath)
	}

	kind := classifyPath(sourcePath)
	if kind == kindUnknown {
		kind = classifyPath(absPath)
	}
	if kind == kindUnknown {
		return parsers.ParseResult{}, fmt.Errorf("linuxlive: unrecognized live-response path %q", sourcePath)
	}

	host := catScaleHostFromPath(sourcePath)
	if host == "" {
		host = catScaleHostFromPath(absPath)
	}

	text := stripBOM(raw)
	var (
		res      parsers.ParseResult
		parseErr error
	)
	switch kind {
	case kindUACLog:
		res, parseErr = parseUACLog(text, sourcePath)
	case kindPS:
		res, parseErr = parsePS(text, sourcePath)
	case kindSocket:
		res, parseErr = parseSockets(text, sourcePath)
	case kindLsmod:
		res, parseErr = parseLsmod(text, sourcePath)
	case kindMount:
		res, parseErr = parseMount(text, sourcePath)
	case kindLast:
		res, parseErr = parseLastOutput(text, sourcePath, host)
	case kindLastlog:
		res, parseErr = parseLastlogOutput(text, sourcePath, host)
	case kindSUID:
		res, parseErr = parseSUIDList(text, sourcePath, host)
	default:
		return parsers.ParseResult{}, fmt.Errorf("linuxlive: unsupported live-response kind for %q", sourcePath)
	}
	if parseErr == nil && host != "" {
		for i := range res.Events {
			if res.Events[i].Host == "" {
				res.Events[i].Host = host
			}
		}
	}
	return res, parseErr
}

// ---------- 1. uac.log ----------

func parseUACLog(text, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	var (
		hostname     string
		osInfo       string
		kernel       string
		arch         string
		uacVersion   string
		cmdLine      string
		acqStart     string
		acqEnd       string
		ts           time.Time
		tsKnown      bool
		summaryLines []string
		rawLen       int
	)

	rawLines := strings.Split(text, "\n")
	for _, rl := range rawLines {
		line := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if line == "" {
			continue
		}
		if rawLen < maxRawBytes {
			redactedLine := cmdsem.Redact(line)
			summaryLines = append(summaryLines, redactedLine)
			rawLen += len(redactedLine) + 1
		}

		if !tsKnown {
			if m := uacTSUTCRe.FindStringSubmatch(line); m != nil {
				if parsed, ok := parseUTCTimestamp(m[1]); ok {
					ts = parsed
					tsKnown = true
				}
			}
		}

		if uacVersion == "" {
			if m := uacVerRe.FindStringSubmatch(line); m != nil {
				for _, g := range m[1:] {
					if g != "" {
						uacVersion = g
						break
					}
				}
			}
		}

		payload := stripUACLogPrefix(line)
		low := strings.ToLower(payload)
		switch {
		case strings.HasPrefix(low, "hostname:"):
			hostname = strings.TrimSpace(payload[len("hostname:"):])
		case strings.HasPrefix(low, "operating system:"):
			osInfo = strings.TrimSpace(payload[len("operating system:"):])
		case strings.HasPrefix(low, "os:") && osInfo == "":
			osInfo = strings.TrimSpace(payload[len("os:"):])
		case strings.HasPrefix(low, "distribution:") && osInfo == "":
			osInfo = strings.TrimSpace(payload[len("distribution:"):])
		case strings.HasPrefix(low, "kernel version:"):
			kernel = strings.TrimSpace(payload[len("kernel version:"):])
		case strings.HasPrefix(low, "kernel:") && kernel == "":
			kernel = strings.TrimSpace(payload[len("kernel:"):])
		case strings.HasPrefix(low, "system architecture:"):
			arch = strings.TrimSpace(payload[len("system architecture:"):])
		case strings.HasPrefix(low, "architecture:") && arch == "":
			arch = strings.TrimSpace(payload[len("architecture:"):])
		case strings.HasPrefix(low, "command line:"):
			cmdLine = cmdsem.Redact(strings.TrimSpace(payload[len("command line:"):]))
		case strings.HasPrefix(low, "acquisition start date:"):
			acqStart = strings.TrimSpace(payload[len("acquisition start date:"):])
			if parsed, ok := parseUTCTimestamp(acqStart); ok {
				ts = parsed
				tsKnown = true
			}
		case strings.HasPrefix(low, "acquisition end date:"):
			acqEnd = strings.TrimSpace(payload[len("acquisition end date:"):])
		}
	}

	if len(summaryLines) == 0 {
		out.Coverage = cov
		return out, nil
	}

	ref := "uac:summary"
	extra := map[string]string{
		"evidence_kind":   "live_response",
		"os":              "linux",
		"live_source":     "uac.log",
		"live_kind":       "uac_metadata",
		"collector":       "uac",
		"hostname":        hostname,
		"os_info":         osInfo,
		"kernel":          kernel,
		"uac_version":     uacVersion,
		"timestamp_known": strconv.FormatBool(tsKnown),
		"claim_note":      "UAC live-response collection metadata log; records host environment and acquisition parameters at triage time.",
	}
	if arch != "" {
		extra["architecture"] = arch
	}
	if acqStart != "" {
		extra["acquisition_start"] = acqStart
	}
	if acqEnd != "" {
		extra["acquisition_end"] = acqEnd
	}

	ev := model.Event{
		Timestamp:       ts,
		EventType:       model.EventLinuxLiveMetadata,
		Host:            hostname,
		CommandLine:     clip(cmdLine, maxFieldLen),
		FilePath:        sourcePath,
		ArtifactType:    model.ArtifactLinuxLiveResponse,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}

	out.Events = append(out.Events, ev)
	out.Raw = append(out.Raw, model.RawEvidence{
		SourceReference: ref,
		Raw:             clip(strings.Join(summaryLines, "\n"), maxRawBytes),
	})
	cov.RecordsRead = 1
	cov.Mapped = 1
	if ts.IsZero() {
		cov.Undated = 1
	}
	out.Coverage = cov
	return out, nil
}

func stripUACLogPrefix(line string) string {
	// Strip leading timestamp and [INFO]/[WARN]/[ERROR]/[DEBUG] prefix if present.
	if idx := strings.Index(line, "] "); idx >= 0 && idx < 48 {
		return strings.TrimSpace(line[idx+2:])
	}
	if strings.HasPrefix(strings.ToLower(line), "uac:") {
		return strings.TrimSpace(line[4:])
	}
	return line
}

func parseUTCTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05 UTC",
		"2006-01-02 15:04:05.999999999 UTC",
		"2006-01-02T15:04:05 UTC",
	} {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts.UTC(), true
		}
	}
	return time.Time{}, false
}

// ---------- 2. ps (ps aux / ps -ef) ----------

type psColumns struct {
	userIdx  int
	pidIdx   int
	ppidIdx  int
	statIdx  int
	ttyIdx   int
	startIdx int
	cmdIdx   int
}

func parsePSColumns(headerLine string) (psColumns, bool) {
	cols := psColumns{
		userIdx:  -1,
		pidIdx:   -1,
		ppidIdx:  -1,
		statIdx:  -1,
		ttyIdx:   -1,
		startIdx: -1,
		cmdIdx:   -1,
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
		case "STAT", "S":
			if cols.statIdx < 0 {
				cols.statIdx = i
			}
		case "TTY", "TT":
			if cols.ttyIdx < 0 {
				cols.ttyIdx = i
			}
		case "START", "STIME":
			if cols.startIdx < 0 {
				cols.startIdx = i
			}
		case "COMMAND", "CMD", "ARGS":
			cols.cmdIdx = i
		}
	}
	if cols.userIdx < 0 || cols.pidIdx < 0 || cols.cmdIdx < 0 {
		return cols, false
	}
	return cols, true
}

func parsePS(text, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	rawLines := strings.Split(text, "\n")
	var (
		cols      psColumns
		foundHead bool
	)

	for idx, rl := range rawLines {
		lineNo := idx + 1
		line := strings.TrimRight(rl, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !foundHead {
			if looksLikePSHeader(trimmed) {
				if parsedCols, ok := parsePSColumns(trimmed); ok {
					cols = parsedCols
					foundHead = true
					continue
				}
			}
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}

		fields := splitNFields(trimmed, cols.cmdIdx+1)
		if len(fields) <= cols.cmdIdx || len(fields) <= cols.pidIdx {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		pid, errPID := strconv.ParseInt(fields[cols.pidIdx], 10, 64)
		if errPID != nil || pid < 0 {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		var ppid int64
		if cols.ppidIdx >= 0 && cols.ppidIdx < len(fields) {
			if v, errPPID := strconv.ParseInt(fields[cols.ppidIdx], 10, 64); errPPID == nil && v >= 0 {
				ppid = v
			}
		}

		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		user := fields[cols.userIdx]
		rawCmd := strings.TrimSpace(fields[cols.cmdIdx])
		redactedCmd := clip(cmdsem.Redact(rawCmd), maxFieldLen)
		redactedRaw := clip(cmdsem.Redact(trimmed), maxRawBytes)
		procName := extractProcessName(rawCmd)

		ref := "line:" + strconv.Itoa(lineNo)
		extra := map[string]string{
			"evidence_kind":   "live_response",
			"os":              "linux",
			"live_source":     "ps",
			"timestamp_known": "false",
			"claim_note":      "Live-response Linux process table snapshot (ps); records a process active at collection time without an exact creation timestamp.",
		}
		if cols.statIdx >= 0 && cols.statIdx < len(fields) {
			extra["stat"] = fields[cols.statIdx]
		}
		if cols.ttyIdx >= 0 && cols.ttyIdx < len(fields) {
			extra["tty"] = fields[cols.ttyIdx]
		}
		if cols.startIdx >= 0 && cols.startIdx < len(fields) {
			extra["start_time"] = fields[cols.startIdx]
		}

		ev := model.Event{
			EventType:       model.EventProcessCreate,
			User:            user,
			PID:             pid,
			PPID:            ppid,
			ProcessName:     procName,
			CommandLine:     redactedCmd,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactLinuxLiveResponse,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.90,
			Extra:           extra,
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: redactedRaw})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

func splitNFields(s string, n int) []string {
	if n <= 1 {
		return []string{strings.TrimSpace(s)}
	}
	out := make([]string, 0, n)
	i := 0
	length := len(s)
	for len(out) < n-1 {
		for i < length && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= length {
			break
		}
		start := i
		for i < length && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		out = append(out, s[start:i])
	}
	for i < length && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i < length {
		out = append(out, s[i:])
	}
	return out
}

func extractProcessName(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return ""
	}
	if strings.HasPrefix(cmd, "[") && strings.HasSuffix(cmd, "]") {
		return cmd
	}
	tok := cmd
	if sp := strings.IndexAny(cmd, " \t"); sp > 0 {
		tok = cmd[:sp]
	}
	tok = strings.TrimPrefix(tok, "-")
	tok = strings.TrimSuffix(tok, ":")
	if idx := strings.LastIndexByte(tok, '/'); idx >= 0 && idx+1 < len(tok) {
		tok = tok[idx+1:]
	}
	return tok
}

// ---------- 3. ss / netstat ----------

func parseSockets(text, sourcePath string) (parsers.ParseResult, error) {
	rawLines := strings.Split(text, "\n")
	for _, rl := range rawLines {
		line := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if line == "" {
			continue
		}
		if looksLikeSSHeader(line) {
			return parseSS(rawLines, sourcePath)
		}
		if looksLikeNetstatHeader(line) {
			return parseNetstat(rawLines, sourcePath)
		}
	}
	return parsers.ParseResult{Coverage: &model.ParseCoverage{}},
		fmt.Errorf("linuxlive: socket file %q missing recognized ss or netstat header", sourcePath)
}

func parseSS(rawLines []string, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	var (
		hasNetid  bool
		foundHead bool
	)

	for idx, rl := range rawLines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if trimmed == "" {
			continue
		}
		if !foundHead {
			if looksLikeSSHeader(trimmed) {
				hasNetid = strings.Contains(trimmed, "Netid")
				foundHead = true
				continue
			}
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}

		minFields := 5
		if hasNetid {
			minFields = 6
		}
		fields := splitNFields(trimmed, minFields+1)
		if len(fields) < minFields {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}

		var proto, state, localAddr, peerAddr, procField string
		if hasNetid {
			proto = strings.ToLower(fields[0])
			state = strings.ToUpper(fields[1])
			localAddr = fields[4]
			peerAddr = fields[5]
			if len(fields) > 6 {
				procField = fields[6]
			}
		} else {
			proto = "tcp"
			state = strings.ToUpper(fields[0])
			localAddr = fields[3]
			peerAddr = fields[4]
			if len(fields) > 5 {
				procField = fields[5]
			}
		}

		// Skip non-IP sockets (Unix domain, netlink, packet, etc.).
		if !isIPProto(proto) {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		var (
			pid      int64
			procName string
		)
		if m := ssUsersRe.FindStringSubmatch(procField); m != nil {
			procName = m[1]
			pid, _ = strconv.ParseInt(m[2], 10, 64)
		}

		evType := model.EventNetworkConnection
		var (
			netDest     string
			netDestPort int
		)
		if state == "LISTEN" || (state == "UNCONN" && isWildcardPeer(peerAddr)) {
			evType = model.EventNetworkListener
		} else {
			netDest, netDestPort = splitSocketEndpoint(peerAddr)
		}

		ref := "line:" + strconv.Itoa(lineNo)
		extra := map[string]string{
			"evidence_kind":   "live_response",
			"os":              "linux",
			"live_source":     "ss",
			"protocol":        proto,
			"state":           state,
			"socket_state":    state,
			"timestamp_known": "false",
			"claim_note":      "Live-response Linux socket table snapshot (ss); records an active socket or listener at collection time without a start timestamp.",
		}
		if _, localPort := splitSocketEndpoint(localAddr); localPort > 0 {
			extra["local_port"] = strconv.Itoa(localPort)
		}

		ev := model.Event{
			EventType:       evType,
			PID:             pid,
			ProcessName:     procName,
			FilePath:        sourcePath,
			NetworkSource:   localAddr,
			NetworkDest:     netDest,
			NetworkDestPort: netDestPort,
			ArtifactType:    model.ArtifactLinuxLiveResponse,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.90,
			Extra:           extra,
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             clip(cmdsem.Redact(trimmed), maxRawBytes),
		})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

func parseNetstat(rawLines []string, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	foundHead := false
	for idx, rl := range rawLines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if trimmed == "" {
			continue
		}
		low := strings.ToLower(trimmed)
		if strings.HasPrefix(low, "active unix domain sockets") {
			break
		}
		if strings.HasPrefix(low, "active internet connections") {
			continue
		}
		if !foundHead {
			if looksLikeNetstatHeader(trimmed) {
				foundHead = true
				continue
			}
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}

		// netstat columns: Proto Recv-Q Send-Q LocalAddress ForeignAddress [State] [PID/Program...]
		fields := splitNFields(trimmed, 7)
		if len(fields) < 5 {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		proto := strings.ToLower(fields[0])
		if !isIPProto(proto) {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		localAddr := fields[3]
		foreignAddr := fields[4]
		var state, pidProg string
		if len(fields) >= 6 {
			if isNetstatState(fields[5]) {
				state = strings.ToUpper(fields[5])
				if len(fields) >= 7 {
					pidProg = fields[6]
				}
			} else {
				// UDP / raw rows often omit the State column.
				pidProg = strings.Join(fields[5:], " ")
			}
		}

		var (
			pid      int64
			procName string
		)
		if pidProg != "" && pidProg != "-" {
			if m := netstatPIDRe.FindStringSubmatch(strings.TrimSpace(pidProg)); m != nil {
				pid, _ = strconv.ParseInt(m[1], 10, 64)
				procName = extractProcessName(m[2])
			}
		}

		evType := model.EventNetworkConnection
		var (
			netDest     string
			netDestPort int
		)
		if state == "LISTEN" || (state == "" && isWildcardPeer(foreignAddr)) {
			evType = model.EventNetworkListener
			if state == "" {
				state = "UNCONN"
			}
		} else {
			netDest, netDestPort = splitSocketEndpoint(foreignAddr)
		}

		ref := "line:" + strconv.Itoa(lineNo)
		extra := map[string]string{
			"evidence_kind":   "live_response",
			"os":              "linux",
			"live_source":     "netstat",
			"protocol":        proto,
			"state":           state,
			"socket_state":    state,
			"timestamp_known": "false",
			"claim_note":      "Live-response Linux socket table snapshot (netstat); records an active socket or listener at collection time without a start timestamp.",
		}
		if _, localPort := splitSocketEndpoint(localAddr); localPort > 0 {
			extra["local_port"] = strconv.Itoa(localPort)
		}

		ev := model.Event{
			EventType:       evType,
			PID:             pid,
			ProcessName:     procName,
			FilePath:        sourcePath,
			NetworkSource:   localAddr,
			NetworkDest:     netDest,
			NetworkDestPort: netDestPort,
			ArtifactType:    model.ArtifactLinuxLiveResponse,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.90,
			Extra:           extra,
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             clip(cmdsem.Redact(trimmed), maxRawBytes),
		})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

func isIPProto(proto string) bool {
	switch proto {
	case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6", "raw", "raw4", "raw6", "sctp", "sctp6":
		return true
	default:
		return false
	}
}

func isWildcardPeer(peer string) bool {
	switch strings.TrimSpace(peer) {
	case "", "*", "*:*", "0.0.0.0:*", "0.0.0.0:0", "[::]:*", "[::]:0", ":::*", ":::0", "[*]:*":
		return true
	default:
		return false
	}
}

func splitSocketEndpoint(raw string) (string, int) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil && strings.Count(s, ":") >= 2 {
		// Handle unbracketed IPv6 host:port from netstat (e.g. "2001:db8::1:443", ":::22").
		if idx := strings.LastIndexByte(s, ':'); idx > 0 && idx+1 < len(s) {
			candHost := s[:idx]
			candPort := s[idx+1:]
			if candPort == "*" || isValidPortString(candPort) {
				if candHost == "*" || net.ParseIP(stripIPScope(candHost)) != nil {
					host = candHost
					portStr = candPort
					err = nil
				}
			}
		}
	}
	if err != nil {
		return normalizeSocketHost(s), 0
	}
	port := 0
	if p, convErr := strconv.Atoi(portStr); convErr == nil && p > 0 && p <= 65535 {
		port = p
	}
	return normalizeSocketHost(host), port
}

func isValidPortString(s string) bool {
	p, err := strconv.Atoi(s)
	return err == nil && p >= 0 && p <= 65535
}

func stripIPScope(h string) string {
	h = strings.TrimSpace(strings.Trim(h, "[]"))
	if idx := strings.IndexByte(h, '%'); idx > 0 {
		h = h[:idx]
	}
	return h
}

func normalizeSocketHost(h string) string {
	h = stripIPScope(h)
	if h == "" || h == "*" || h == "0.0.0.0" || h == "::" {
		return h
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	return h
}

func isNetstatState(tok string) bool {
	switch strings.ToUpper(strings.TrimSpace(tok)) {
	case "LISTEN", "ESTABLISHED", "SYN_SENT", "SYN_RECV",
		"FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT", "CLOSE",
		"CLOSE_WAIT", "LAST_ACK", "CLOSING", "UNKNOWN":
		return true
	default:
		return false
	}
}

// ---------- 4. lsmod.txt ----------

func parseLsmod(text, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	foundHead := false
	for idx, rl := range strings.Split(text, "\n") {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if trimmed == "" {
			continue
		}
		if !foundHead && looksLikeLsmodHeader(trimmed) {
			foundHead = true
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if _, errSize := strconv.ParseInt(fields[1], 10, 64); errSize != nil {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		modName := fields[0]
		sizeStr := fields[1]
		usedBy := strings.Join(fields[2:], " ")

		ref := "line:" + strconv.Itoa(lineNo)
		ev := model.Event{
			EventType:       model.EventLinuxLiveMetadata,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactLinuxLiveResponse,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra: map[string]string{
				"evidence_kind":   "live_response",
				"os":              "linux",
				"live_source":     "lsmod",
				"live_kind":       "kernel_module",
				"module_name":     modName,
				"size":            sizeStr,
				"used_by":         usedBy,
				"timestamp_known": "false",
				"claim_note":      "Live-response Linux loaded kernel module entry (lsmod); reflects kernel modules loaded at collection time.",
			},
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             clip(cmdsem.Redact(trimmed), maxRawBytes),
		})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

// ---------- 5. mount.txt (anomalous mounts -> EventMemoryLinuxMount) ----------

func classifyMountAnomaly(mountPoint, mountSource string) string {
	mp := strings.TrimSpace(mountPoint)
	if mp == "" {
		return ""
	}
	if procPIDRe.MatchString(mp) {
		return "proc_pid_bind_mount"
	}
	mpLower := strings.ToLower(mp)
	srcLower := strings.ToLower(strings.TrimSpace(mountSource))

	for _, kw := range []string{"release_agent", "docker.sock", "hostfs", "/host/etc", "/host/proc", "/hostroot"} {
		if strings.Contains(mpLower, kw) {
			return "container_escape_mount"
		}
	}
	for _, kw := range []string{"release_agent", "docker.sock"} {
		if strings.Contains(srcLower, kw) {
			return "container_escape_mount"
		}
	}
	return ""
}

func parseMount(text, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	for idx, rl := range strings.Split(text, "\n") {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if trimmed == "" {
			continue
		}
		m := mountLineRe.FindStringSubmatch(trimmed)
		if m == nil {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}

		mountSrc := strings.TrimSpace(m[1])
		mountPoint := strings.TrimSpace(m[2])
		fsType := strings.TrimSpace(m[3])
		mountOpts := strings.TrimSpace(m[4])

		anomaly := classifyMountAnomaly(mountPoint, mountSrc)
		if anomaly == "" {
			// Skip noisy stock mounts; keep coverage counts transparent.
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		cleanSrc := clip(cmdsem.Redact(mountSrc), maxFieldLen)
		cleanMP := clip(cmdsem.Redact(mountPoint), maxFieldLen)
		cleanOpts := clip(cmdsem.Redact(mountOpts), maxFieldLen)
		redactedRaw := clip(cmdsem.Redact(trimmed), maxRawBytes)

		ref := "line:" + strconv.Itoa(lineNo)
		ev := model.Event{
			EventType:       model.EventMemoryLinuxMount,
			FilePath:        cleanMP,
			ArtifactType:    model.ArtifactLinuxLiveResponse,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.90,
			Extra: map[string]string{
				"evidence_kind":   "live_response",
				"os":              "linux",
				"live_source":     "mount",
				"mount_point":     cleanMP,
				"mount_source":    cleanSrc,
				"fs_type":         fsType,
				"mount_options":   cleanOpts,
				"mount_anomaly":   anomaly,
				"source_file":     sourcePath,
				"timestamp_known": "false",
				"claim_note":      "Anomalous Linux mount entry observed in live-response mount output (/proc/<pid> bind mount used to conceal a process, or suspicious host/cgroup/docker.sock container-escape mount).",
			},
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: redactedRaw})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

func stripBOM(raw []byte) string {
	s := string(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return s
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
