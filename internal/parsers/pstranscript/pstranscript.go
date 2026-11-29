// Package pstranscript parses Windows PowerShell session transcript files
// (PowerShell_transcript.*.txt) written by Start-Transcript or Group Policy
// PowerShell transcription.
//
// # Forensic timestamp semantics
//
// PowerShell transcript headers ("Start time: YYYYMMDDHHMMSS",
// "Command start time: YYYYMMDDHHMMSS", "End time: YYYYMMDDHHMMSS") record
// local machine wall-clock time with no time zone offset.
//
// When ParseContext.TimeBasis is supplied (from the collection's SYSTEM hive),
// per-command local timestamps are converted using that single fixed offset
// with the mechanism and its DST limitation documented in Extra["timestamp_basis"].
// Without a TimeBasis, events remain undated (zero Timestamp) with the exact
// wall-clock reading preserved in Extra["local_time_recorded"]. Session start
// time is never borrowed as an individual command's execution time.
//
// # Bounded streaming
//
// Transcripts can capture megabytes of command stdout. This parser streams
// line-by-line (supporting UTF-8 with/without BOM and UTF-16LE/BE with/without
// BOM) and caps captured output previews at 512 bytes so SQLite is never
// bloated by multi-megabyte stdout dumps.
package pstranscript

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const parserName = "pstranscript@1"

const (
	maxFileBytes          = 256 << 20 // streaming reader bounds RAM; this bounds total work
	maxLineBytes          = 64 << 10
	maxCommandBytes       = 8192
	maxOutputPreviewBytes = 512
	maxEventsNonStream    = 200_000
	batchEvents           = 128
	batchByteLimit        = 1 << 20
)

var (
	// ErrEncoding indicates the transcript is not decodable as UTF-8 or UTF-16.
	ErrEncoding = errors.New("pstranscript: file is not valid UTF-8 or UTF-16 text")
	// ErrTooLarge indicates the file exceeds the configured safety limit.
	ErrTooLarge = errors.New("pstranscript: file exceeds maximum supported size")
)

// promptRe matches standard PowerShell transcript prompts such as:
//
//	PS C:\Users\admin> whoami
//	PS> Get-Process
//	PS /tmp> id
var promptRe = regexp.MustCompile(`^PS(?: [^\r\n>]{0,512})?>+ ?(.*)$`)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, parsers.ContentConfirmer, and parsers.StreamingParser.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.StreamingParser  = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactPowerShellTranscript }

// Detect matches PowerShell's default transcript naming convention
// (PowerShell_transcript.<host>.<random>.<timestamp>.txt).
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	return strings.HasPrefix(base, "powershell_transcript") && strings.HasSuffix(base, ".txt")
}

// DetectContent identifies a transcript by its distinctive header banner and
// asterisk delimiter, supporting UTF-8 and UTF-16LE/BE (with or without BOM).
func (Parser) DetectContent(header []byte) bool {
	return looksLikeTranscriptHeader(header)
}

// ConfirmContent verifies that a name-matched file carries a PowerShell
// transcript header rather than arbitrary text.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeTranscriptHeader(header)
}

func looksLikeTranscriptHeader(header []byte) bool {
	if len(header) < 20 {
		return false
	}
	text, _, ok := decodeHeaderPrefix(header)
	if !ok {
		return false
	}
	lower := strings.ToLower(text)
	hasBanner := strings.Contains(lower, "windows powershell transcript start") ||
		strings.Contains(lower, "powershell transcript start")
	if !hasBanner {
		return false
	}
	hasDelim := strings.Contains(text, "**********")
	hasField := strings.Contains(lower, "start time:") ||
		strings.Contains(lower, "username:") ||
		strings.Contains(lower, "host application:")
	return hasDelim && hasField
}

// Parse parses a transcript file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a transcript file using collection context (evidence
// path and optional host TimeBasis).
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		if len(out.Events)+len(batch.Events) > maxEventsNonStream {
			return fmt.Errorf("pstranscript: exceeded %d events", maxEventsNonStream)
		}
		out.Events = append(out.Events, batch.Events...)
		out.Raw = append(out.Raw, batch.Raw...)
		return nil
	})
	out.Coverage = cov
	if err != nil {
		return parsers.ParseResult{Coverage: cov}, err
	}
	return out, nil
}

type sessionMeta struct {
	startTimeRaw   string
	startTimeLocal string
	endTimeRaw     string
	endTimeLocal   string
	username       string
	runAsUser      string
	configName     string
	machineRaw     string
	host           string
	hostApp        string
	processPath    string
	processName    string
	pid            int64
	psVersion      string
	headerLine     int
	hasHeader      bool
	emittedCmd     bool
}

type pendingCmd struct {
	lineNo       int
	cmdStartRaw  string
	cmdStartLoc  string
	command      strings.Builder
	cmdTruncated bool
	inCommand    bool
	output       strings.Builder
	outputBytes  int
	outTruncated bool
}

// ParseStream streams a PowerShell transcript line-by-line in bounded memory.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	cov := &model.ParseCoverage{}
	if sink == nil {
		return cov, errors.New("pstranscript: nil record sink")
	}

	f, err := os.Open(absPath)
	if err != nil {
		cov.RecordsFailed++
		return cov, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		cov.RecordsFailed++
		return cov, err
	}
	if st.Size() > maxFileBytes {
		cov.LimitReached = true
		return cov, fmt.Errorf("%w: %d bytes", ErrTooLarge, st.Size())
	}

	lr, encoding, err := newLineReader(f)
	if err != nil {
		cov.RecordsFailed++
		return cov, err
	}

	sourceName := filepath.Base(absPath)
	if pc.EvidencePath != "" {
		sourceName = pc.EvidencePath
	}
	pathUser := normalize.UserFromEvidencePath(pc.EvidencePath)

	var batch parsers.ParseResult
	pendingBytes := 0
	flushBatch := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := sink(batch); err != nil {
			return err
		}
		batch = parsers.ParseResult{}
		pendingBytes = 0
		return nil
	}

	emit := func(ev model.Event, rawObj map[string]any) error {
		rawJSON, _ := json.Marshal(rawObj)
		batch.Events = append(batch.Events, ev)
		batch.Raw = append(batch.Raw, model.RawEvidence{
			SourceReference: ev.SourceReference,
			Raw:             string(rawJSON),
		})
		cov.RecordsRead++
		cov.Mapped++
		if ev.Timestamp.IsZero() {
			cov.Undated++
		}
		pendingBytes += len(rawJSON) + len(ev.CommandLine)
		if len(batch.Events) >= batchEvents || pendingBytes >= batchByteLimit {
			return flushBatch()
		}
		return nil
	}

	var (
		sess          sessionMeta
		cur           *pendingCmd
		nextCmdRaw    string
		nextCmdLocal  string
		section       = sectionBody // sectionBody, sectionHeader, sectionCmdTime, sectionFooter
		delimCount    int
		lineNo        int
		oversizeLines int
	)

	flushCmd := func() error {
		if cur == nil {
			return nil
		}
		cmd := strings.TrimSpace(cur.command.String())
		if cmd == "" {
			cur = nil
			return nil
		}
		ev, rawObj := buildCommandEvent(sess, cur, cmd, sourceName, pathUser, encoding, pc.TimeBasis)
		sess.emittedCmd = true
		cur = nil
		return emit(ev, rawObj)
	}

	flushSessionHeaderIfNeeded := func() error {
		if !sess.hasHeader || sess.emittedCmd || strings.TrimSpace(sess.hostApp) == "" {
			return nil
		}
		ev, rawObj := buildSessionHeaderEvent(sess, sourceName, pathUser, encoding, pc.TimeBasis)
		sess.emittedCmd = true
		return emit(ev, rawObj)
	}

	for {
		if lineNo%128 == 0 {
			if err := ctx.Err(); err != nil {
				cov.LimitReached = true
				return cov, err
			}
		}
		line, tooLong, readErr := lr.nextLine()
		if readErr == io.EOF && line == "" && !tooLong {
			break
		}
		if readErr != nil && readErr != io.EOF {
			cov.RecordsFailed++
			return cov, readErr
		}
		lineNo++
		if tooLong {
			oversizeLines++
			cov.RecordsRead++
			cov.Unmapped++
			if cur != nil {
				cur.outputBytes += maxLineBytes
				cur.outTruncated = true
			}
			if readErr == io.EOF {
				break
			}
			continue
		}

		trimmed := strings.TrimSpace(line)

		if isDelimiterLine(trimmed) {
			delimCount++
			switch section {
			case sectionHeader:
				section = sectionBody
			case sectionCmdTime:
				section = sectionBody
			case sectionFooter:
				if err := flushSessionHeaderIfNeeded(); err != nil {
					return cov, err
				}
				section = sectionBody
			default:
				// Entering a delimited block; peek next lines via state machine.
				section = sectionDelimOpen
			}
			if readErr == io.EOF {
				break
			}
			continue
		}

		if section == sectionDelimOpen {
			lower := strings.ToLower(trimmed)
			switch {
			case strings.Contains(lower, "powershell transcript start"):
				if err := flushCmd(); err != nil {
					return cov, err
				}
				if err := flushSessionHeaderIfNeeded(); err != nil {
					return cov, err
				}
				sess = sessionMeta{headerLine: lineNo, hasHeader: true}
				nextCmdRaw, nextCmdLocal = "", ""
				section = sectionHeader
			case strings.HasPrefix(lower, "command start time:"):
				if err := flushCmd(); err != nil {
					return cov, err
				}
				val := strings.TrimSpace(trimmed[len("command start time:"):])
				nextCmdRaw = val
				nextCmdLocal = formatTranscriptTime(val)
				section = sectionCmdTime
			case strings.Contains(lower, "powershell transcript end"):
				if err := flushCmd(); err != nil {
					return cov, err
				}
				section = sectionFooter
			default:
				// Stray asterisk line inside output; keep body mode.
				section = sectionBody
				appendOutput(cur, line)
			}
			if readErr == io.EOF {
				break
			}
			continue
		}

		switch section {
		case sectionHeader:
			parseHeaderLine(&sess, trimmed)
		case sectionCmdTime:
			if strings.HasPrefix(strings.ToLower(trimmed), "command start time:") {
				val := strings.TrimSpace(trimmed[len("command start time:"):])
				nextCmdRaw = val
				nextCmdLocal = formatTranscriptTime(val)
			}
		case sectionFooter:
			if strings.HasPrefix(strings.ToLower(trimmed), "end time:") {
				val := strings.TrimSpace(trimmed[len("end time:"):])
				sess.endTimeRaw = val
				sess.endTimeLocal = formatTranscriptTime(val)
			}
		default:
			// sectionBody
			if m := promptRe.FindStringSubmatch(line); m != nil {
				if err := flushCmd(); err != nil {
					return cov, err
				}
				cur = &pendingCmd{
					lineNo:      lineNo,
					cmdStartRaw: nextCmdRaw,
					cmdStartLoc: nextCmdLocal,
					inCommand:   true,
				}
				nextCmdRaw, nextCmdLocal = "", ""
				appendCommand(cur, m[1])
			} else if cur != nil && cur.inCommand && strings.HasPrefix(line, ">> ") {
				appendCommand(cur, "\n"+strings.TrimPrefix(line, ">> "))
			} else if cur != nil {
				cur.inCommand = false
				appendOutput(cur, line)
			}
		}

		if readErr == io.EOF {
			break
		}
	}

	if err := flushCmd(); err != nil {
		return cov, err
	}
	if err := flushSessionHeaderIfNeeded(); err != nil {
		return cov, err
	}
	if err := flushBatch(); err != nil {
		return cov, err
	}
	if oversizeLines > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("%d lines exceeded %d bytes and were skipped", oversizeLines, maxLineBytes))
	}
	if !sess.hasHeader && delimCount == 0 && cov.Mapped == 0 {
		cov.Notes = append(cov.Notes, "no PowerShell transcript header or commands were found")
	}
	return cov, nil
}

const (
	sectionBody = iota
	sectionDelimOpen
	sectionHeader
	sectionCmdTime
	sectionFooter
)

func isDelimiterLine(trimmed string) bool {
	if len(trimmed) < 10 {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] != '*' {
			return false
		}
	}
	return true
}

func parseHeaderLine(s *sessionMeta, trimmed string) {
	idx := strings.IndexByte(trimmed, ':')
	if idx <= 0 {
		return
	}
	key := strings.ToLower(strings.TrimSpace(trimmed[:idx]))
	val := strings.TrimSpace(trimmed[idx+1:])
	switch key {
	case "start time":
		s.startTimeRaw = val
		s.startTimeLocal = formatTranscriptTime(val)
	case "username":
		s.username = val
	case "runas user":
		s.runAsUser = val
	case "configuration name":
		s.configName = val
	case "machine":
		s.machineRaw = val
		host := val
		if p := strings.IndexByte(host, '('); p > 0 {
			host = strings.TrimSpace(host[:p])
		}
		s.host = normalize.Host(host)
	case "host application":
		s.hostApp = val
		s.processPath, s.processName = extractExecutable(val)
	case "process id":
		if pid, err := strconv.ParseInt(val, 10, 64); err == nil && pid > 0 {
			s.pid = pid
		}
	case "psversion":
		s.psVersion = val
	}
}

func extractExecutable(hostApp string) (procPath, procName string) {
	s := strings.TrimSpace(hostApp)
	if s == "" {
		return "", "powershell.exe"
	}
	var exe string
	if strings.HasPrefix(s, `"`) {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			exe = s[1 : end+1]
		}
	}
	if exe == "" {
		// Handle unquoted Windows paths ending in .exe/.dll before arguments.
		lower := strings.ToLower(s)
		if idx := strings.Index(lower, ".exe"); idx >= 0 {
			exe = strings.TrimSpace(s[:idx+4])
		} else {
			fields := strings.Fields(s)
			if len(fields) > 0 {
				exe = fields[0]
			}
		}
	}
	if exe == "" {
		return "", "powershell.exe"
	}
	base := exe
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	if base == "" {
		base = "powershell.exe"
	}
	return exe, base
}

func appendCommand(c *pendingCmd, chunk string) {
	if c == nil || c.cmdTruncated {
		return
	}
	rem := maxCommandBytes - c.command.Len()
	if rem <= 0 {
		c.cmdTruncated = true
		return
	}
	if len(chunk) <= rem {
		c.command.WriteString(chunk)
		return
	}
	c.command.WriteString(clipUTF8(chunk, rem))
	c.cmdTruncated = true
}

func appendOutput(c *pendingCmd, line string) {
	if c == nil {
		return
	}
	if c.outputBytes > 0 {
		c.outputBytes++
	}
	c.outputBytes += len(line)
	if c.outTruncated {
		return
	}
	piece := line
	if c.output.Len() > 0 {
		piece = "\n" + line
	}
	rem := maxOutputPreviewBytes - c.output.Len()
	if rem <= 0 {
		c.outTruncated = true
		return
	}
	if len(piece) <= rem {
		c.output.WriteString(piece)
		return
	}
	c.output.WriteString(clipUTF8(piece, rem))
	c.outTruncated = true
}

func buildCommandEvent(sess sessionMeta, cur *pendingCmd, cmd, sourceName, pathUser, encoding string, basis *parsers.TimeBasis) (model.Event, map[string]any) {
	user := sess.username
	if user == "" {
		user = sess.runAsUser
	}
	if user == "" {
		user = pathUser
	}
	procName := sess.processName
	if procName == "" {
		procName = "powershell.exe"
	}

	extra := map[string]string{
		"entry_kind":    "prompt_command",
		"line_number":   strconv.Itoa(cur.lineNo),
		"text_encoding": encoding,
	}
	addSessionExtras(extra, sess)
	if cur.cmdTruncated {
		extra["command_truncated"] = "true"
	}

	preview := strings.TrimSpace(cur.output.String())
	if preview != "" {
		if cur.outTruncated {
			preview = clipUTF8(preview, maxOutputPreviewBytes-3) + "..."
			extra["output_truncated"] = "true"
		}
		extra["output_preview"] = preview
		extra["output_bytes_observed"] = strconv.Itoa(cur.outputBytes)
	}

	ts := applyTranscriptTime(extra, cur.cmdStartRaw, cur.cmdStartLoc, basis, true)

	ev := model.Event{
		Timestamp:       ts,
		Host:            sess.host,
		User:            user,
		EventType:       model.EventPowerShellTranscript,
		ProcessName:     procName,
		ProcessPath:     sess.processPath,
		PID:             sess.pid,
		CommandLine:     cmd,
		FilePath:        sourceName,
		ArtifactType:    model.ArtifactPowerShellTranscript,
		Parser:          parserName,
		SourceReference: "line:" + strconv.Itoa(cur.lineNo),
		Confidence:      0.95,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"entry_kind":          "prompt_command",
		"line_number":         cur.lineNo,
		"host":                sess.host,
		"username":            sess.username,
		"runas_user":          sess.runAsUser,
		"pid":                 sess.pid,
		"host_application":    sess.hostApp,
		"local_time_recorded": cur.cmdStartLoc,
		"command":             cmd,
		"output_preview":      preview,
		"output_truncated":    cur.outTruncated,
		"encoding":            encoding,
	}
	return ev, rawObj
}

func buildSessionHeaderEvent(sess sessionMeta, sourceName, pathUser, encoding string, basis *parsers.TimeBasis) (model.Event, map[string]any) {
	user := sess.username
	if user == "" {
		user = sess.runAsUser
	}
	if user == "" {
		user = pathUser
	}
	procName := sess.processName
	if procName == "" {
		procName = "powershell.exe"
	}

	extra := map[string]string{
		"entry_kind":    "session_header",
		"line_number":   strconv.Itoa(sess.headerLine),
		"text_encoding": encoding,
	}
	addSessionExtras(extra, sess)
	ts := applyTranscriptTime(extra, sess.startTimeRaw, sess.startTimeLocal, basis, false)

	ev := model.Event{
		Timestamp:       ts,
		Host:            sess.host,
		User:            user,
		EventType:       model.EventPowerShellTranscript,
		ProcessName:     procName,
		ProcessPath:     sess.processPath,
		PID:             sess.pid,
		CommandLine:     sess.hostApp,
		FilePath:        sourceName,
		ArtifactType:    model.ArtifactPowerShellTranscript,
		Parser:          parserName,
		SourceReference: "line:" + strconv.Itoa(sess.headerLine),
		Confidence:      0.9,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"entry_kind":          "session_header",
		"line_number":         sess.headerLine,
		"host":                sess.host,
		"username":            sess.username,
		"runas_user":          sess.runAsUser,
		"pid":                 sess.pid,
		"host_application":    sess.hostApp,
		"local_time_recorded": sess.startTimeLocal,
		"encoding":            encoding,
	}
	return ev, rawObj
}

func addSessionExtras(extra map[string]string, sess sessionMeta) {
	if sess.runAsUser != "" {
		extra["runas_user"] = sess.runAsUser
	}
	if sess.hostApp != "" {
		extra["host_application"] = clipUTF8(sess.hostApp, 2048)
	}
	if sess.machineRaw != "" {
		extra["machine_raw"] = sess.machineRaw
	}
	if sess.psVersion != "" {
		extra["ps_version"] = sess.psVersion
	}
	if sess.configName != "" {
		extra["configuration_name"] = sess.configName
	}
	if sess.startTimeLocal != "" {
		extra["session_start_time_local"] = sess.startTimeLocal
	}
	if sess.endTimeLocal != "" {
		extra["session_end_time_local"] = sess.endTimeLocal
	}
}

func applyTranscriptTime(extra map[string]string, raw, formatted string, basis *parsers.TimeBasis, isCommand bool) time.Time {
	if raw == "" || formatted == "" {
		extra["timestamp_known"] = "false"
		if isCommand {
			extra["timestamp_basis"] = "PowerShell transcript recorded no Command start time for this command; session Start time is kept separately and not borrowed"
		} else {
			extra["timestamp_basis"] = "PowerShell transcript header recorded no parseable Start time"
		}
		return time.Time{}
	}
	extra["local_time_recorded"] = formatted
	extra["command_start_time_raw"] = raw

	local, err := time.ParseInLocation("2006-01-02 15:04:05", formatted, time.UTC)
	if err != nil {
		extra["timestamp_known"] = "false"
		extra["timestamp_basis"] = "PowerShell transcript timestamp could not be parsed; raw value retained"
		return time.Time{}
	}
	if basis == nil {
		extra["timestamp_known"] = "false"
		extra["timestamp_basis"] = "PowerShell transcript timestamps are local machine wall-clock time without a time zone offset; kept in local_time_recorded without fabricating UTC"
		return time.Time{}
	}
	utc := local.Add(time.Duration(basis.ActiveBiasMinutes) * time.Minute).UTC()
	zone := basis.KeyName
	if zone == "" {
		zone = "zone name not recorded"
	}
	extra["timestamp_known"] = "true"
	extra["timestamp_basis"] = fmt.Sprintf(
		"local time converted with host zone from SYSTEM hive (%s, %s); one fixed offset, daylight-saving changes not applied",
		zone, utcOffsetText(basis.ActiveBiasMinutes))
	if basis.Source != "" {
		extra["timestamp_zone_source"] = basis.Source
	}
	return utc
}

func formatTranscriptTime(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) != 14 {
		return ""
	}
	t, err := time.Parse("20060102150405", raw)
	if err != nil {
		return ""
	}
	return t.Format("2006-01-02 15:04:05")
}

func utcOffsetText(biasMinutes int) string {
	off := -biasMinutes
	sign := "+"
	if off < 0 {
		sign, off = "-", -off
	}
	return fmt.Sprintf("UTC%s%02d:%02d", sign, off/60, off%60)
}

func clipUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	// Step back until we are on a valid rune boundary.
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// ---------- streaming UTF-8 / UTF-16 line reader ----------

type encodingKind int

const (
	encUTF8 encodingKind = iota
	encUTF16LE
	encUTF16BE
)

type lineReader struct {
	rd   *bufio.Reader
	kind encodingKind
}

func newLineReader(f *os.File) (*lineReader, string, error) {
	rd := bufio.NewReaderSize(f, 64<<10)
	peek, err := rd.Peek(512)
	if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
		return nil, "", err
	}
	if len(peek) == 0 {
		return &lineReader{rd: rd, kind: encUTF8}, "utf-8", nil
	}
	switch {
	case bytes.HasPrefix(peek, []byte{0xEF, 0xBB, 0xBF}):
		_, _ = rd.Discard(3)
		return &lineReader{rd: rd, kind: encUTF8}, "utf-8-bom", nil
	case bytes.HasPrefix(peek, []byte{0xFF, 0xFE}):
		_, _ = rd.Discard(2)
		return &lineReader{rd: rd, kind: encUTF16LE}, "utf-16le-bom", nil
	case bytes.HasPrefix(peek, []byte{0xFE, 0xFF}):
		_, _ = rd.Discard(2)
		return &lineReader{rd: rd, kind: encUTF16BE}, "utf-16be-bom", nil
	case looksUTF16(peek, false):
		return &lineReader{rd: rd, kind: encUTF16LE}, "utf-16le", nil
	case looksUTF16(peek, true):
		return &lineReader{rd: rd, kind: encUTF16BE}, "utf-16be", nil
	default:
		if !utf8PrefixValid(peek) {
			return nil, "", fmt.Errorf("%w: invalid UTF-8 header bytes", ErrEncoding)
		}
		return &lineReader{rd: rd, kind: encUTF8}, "utf-8", nil
	}
}

func (lr *lineReader) nextLine() (line string, tooLong bool, err error) {
	if lr.kind == encUTF8 {
		var b []byte
		for {
			chunk, isPrefix, e := lr.rd.ReadLine()
			if len(b)+len(chunk) > maxLineBytes {
				tooLong = true
			} else if !tooLong {
				b = append(b, chunk...)
			}
			if e != nil {
				return strings.ToValidUTF8(string(b), "\uFFFD"), tooLong, e
			}
			if !isPrefix {
				return strings.ToValidUTF8(string(b), "\uFFFD"), tooLong, nil
			}
		}
	}

	// UTF-16LE / UTF-16BE code-unit streaming.
	var units []uint16
	var rawBuf [2]byte
	for {
		n, e := io.ReadFull(lr.rd, rawBuf[:])
		if n < 2 {
			if e == io.EOF || e == io.ErrUnexpectedEOF {
				if len(units) == 0 && !tooLong {
					return "", false, io.EOF
				}
				return trimCR(string(utf16.Decode(units))), tooLong, io.EOF
			}
			return "", tooLong, e
		}
		var u uint16
		if lr.kind == encUTF16BE {
			u = binary.BigEndian.Uint16(rawBuf[:])
		} else {
			u = binary.LittleEndian.Uint16(rawBuf[:])
		}
		if u == '\n' {
			return trimCR(string(utf16.Decode(units))), tooLong, nil
		}
		if len(units)*2 >= maxLineBytes {
			tooLong = true
		} else if !tooLong {
			units = append(units, u)
		}
	}
}

func trimCR(s string) string {
	return strings.TrimSuffix(s, "\r")
}

func decodeHeaderPrefix(raw []byte) (string, string, bool) {
	switch {
	case bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}):
		body := raw[3:]
		if !utf8PrefixValid(body) {
			return "", "", false
		}
		return strings.ToValidUTF8(string(body), ""), "utf-8-bom", true
	case bytes.HasPrefix(raw, []byte{0xFF, 0xFE}):
		return decodeUTF16Bytes(raw[2:], false), "utf-16le-bom", true
	case bytes.HasPrefix(raw, []byte{0xFE, 0xFF}):
		return decodeUTF16Bytes(raw[2:], true), "utf-16be-bom", true
	case looksUTF16(raw, false):
		return decodeUTF16Bytes(raw, false), "utf-16le", true
	case looksUTF16(raw, true):
		return decodeUTF16Bytes(raw, true), "utf-16be", true
	default:
		if !utf8PrefixValid(raw) {
			return "", "", false
		}
		return strings.ToValidUTF8(string(raw), ""), "utf-8", true
	}
}

func utf8PrefixValid(b []byte) bool {
	// Trim up to 3 trailing bytes in case a 512-byte sniff cut a multi-byte rune.
	for trim := 0; trim <= 3 && trim <= len(b); trim++ {
		if utf8.Valid(b[:len(b)-trim]) {
			return true
		}
	}
	return false
}

func looksUTF16(raw []byte, bigEndian bool) bool {
	if len(raw) < 4 {
		return false
	}
	sample := raw
	if len(sample) > 512 {
		sample = sample[:512]
	}
	n := len(sample) &^ 1
	nulAt, total := 0, 0
	for i := 0; i < n; i += 2 {
		idx := i + 1
		if bigEndian {
			idx = i
		}
		if sample[idx] == 0 {
			nulAt++
		}
		total++
	}
	return total >= 2 && nulAt*10 >= total*8
}

func decodeUTF16Bytes(b []byte, bigEndian bool) string {
	n := len(b) &^ 1
	u := make([]uint16, 0, n/2)
	for i := 0; i < n; i += 2 {
		if bigEndian {
			u = append(u, binary.BigEndian.Uint16(b[i:i+2]))
		} else {
			u = append(u, binary.LittleEndian.Uint16(b[i:i+2]))
		}
	}
	return string(utf16.Decode(u))
}
