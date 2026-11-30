// Package phperror parses PHP error_log and WordPress WP_DEBUG_LOG (debug.log)
// files whose entries begin with PHP's native "[dd-Mon-yyyy HH:MM:SS TZ]"
// timestamp header (PHP ext/standard/errors.c / date('d-M-Y H:i:s T')).
//
// Multi-line entries such as WordPress wpdb SQL error queries and PHP stack
// traces are grouped into a single normalized Event. Printable 0x-hex literals
// embedded inside SQL error queries (a common SQL injection obfuscation
// technique to bypass quoting) are decoded and attached alongside the raw SQL.
package phperror

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName    = "php_error_log"
	maxFileBytes  = 64 << 20 // 64 MiB
	maxEntries    = 100000
	maxEntryBytes = 32768
	maxDecodedHex = 32
)

// Parser reads PHP error_log / WordPress debug.log files.
type Parser struct{}

// New returns a PHP / WordPress error log parser.
func New() Parser { return Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactPHPErrorLog }

var (
	// Standard PHP error_log timestamp header:
	//   [31-Jul-2026 09:16:04 UTC] ...
	//   [14-Nov-2026 10:42:07 America/New_York] ...
	//   [02-Jan-2026 01:02:03 +0000] ...
	reHeader = regexp.MustCompile(`^\[(\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2}) ([^\]]+)\]\s+(.*)$`)

	// Trailing PHP source location: " in /path/to/file.php on line 123"
	reSourceLoc = regexp.MustCompile(`\s+in\s+(\S+)\s+on\s+line\s+(\d+)\b`)

	// MySQL/MariaDB 0x-hex literal (>= 4 bytes = 8 hex digits; max length and even length checked in code).
	reHexLiteral = regexp.MustCompile(`\b0x([0-9a-fA-F]{8,})\b`)

	// Standard SQL timestamp string inside decoded hex literals.
	reSQLTimestamp = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$`)
)

// Detect matches common PHP/WordPress error log filenames. ConfirmContent
// verifies the PHP "[dd-Mon-yyyy HH:MM:SS TZ]" signature so unrelated
// debug.log files (e.g. installer logs) are never claimed.
func (Parser) Detect(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if strings.HasSuffix(base, ".gz") || strings.HasSuffix(base, ".xz") || strings.HasSuffix(base, ".bz2") || strings.HasSuffix(base, ".zip") {
		return false
	}
	if base == "debug.log" || strings.HasPrefix(base, "debug.log.") ||
		base == "error_log" || strings.HasPrefix(base, "error_log.") ||
		base == "php_errors.log" || base == "php-errors.log" ||
		base == "php_error.log" || base == "php-error.log" {
		return true
	}
	return strings.HasPrefix(base, "php") && strings.Contains(base, "error") && strings.Contains(base, ".log")
}

// DetectContent claims a PHP/WordPress error log even under an unrecognized filename.
func (p Parser) DetectContent(header []byte) bool {
	return p.ConfirmContent(header)
}

// ConfirmContent checks that the header contains at least one line matching
// PHP's native "[dd-Mon-yyyy HH:MM:SS TZ]" format followed by a PHP or
// WordPress runtime/database message.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 || !utf8.Valid(header[:minInt(len(header), 4096)]) {
		return false
	}
	rest := strings.TrimPrefix(string(header), "\uFEFF")
	checked := 0
	for checked < 12 && len(rest) > 0 {
		var line string
		if idx := strings.IndexByte(rest, '\n'); idx >= 0 {
			line = strings.TrimRight(rest[:idx], "\r")
			rest = rest[idx+1:]
		} else {
			line = strings.TrimRight(rest, "\r")
			rest = ""
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		checked++
		if m := reHeader.FindStringSubmatch(line); m != nil {
			if _, _, ok := parsePHPTimestamp(m[1], m[2]); ok && looksLikePHPMessage(m[3]) {
				return true
			}
		}
	}
	return false
}

func looksLikePHPMessage(msg string) bool {
	return strings.HasPrefix(msg, "PHP ") ||
		strings.HasPrefix(msg, "WordPress database error") ||
		strings.HasPrefix(msg, "WordPress ") ||
		strings.HasPrefix(msg, "Fatal error:") ||
		strings.HasPrefix(msg, "Parse error:") ||
		strings.HasPrefix(msg, "Warning:") ||
		strings.HasPrefix(msg, "Notice:") ||
		strings.HasPrefix(msg, "Deprecated:") ||
		strings.HasPrefix(msg, "Stack trace:")
}

type rawEntry struct {
	startLine int
	ts        time.Time
	tsKnown   bool
	tzRaw     string
	body      strings.Builder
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
		return parsers.ParseResult{}, fmt.Errorf("phperror: file exceeds %d bytes", maxFileBytes)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var res parsers.ParseResult
	cov := &model.ParseCoverage{}
	res.Coverage = cov

	logFile := filepath.Base(absPath)
	br := bufio.NewReaderSize(f, 64<<10)

	var cur *rawEntry
	lineNo := 0
	capped := 0

	flush := func() {
		if cur == nil {
			return
		}
		cov.RecordsRead++
		if len(res.Events) >= maxEntries {
			capped++
			cov.Unmapped++
			cur = nil
			return
		}
		ev, raw := buildEvent(cur, logFile, absPath)
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, raw)
		cov.Mapped++
		cur = nil
	}

	for {
		line, readErr := br.ReadString('\n')
		if readErr != nil && readErr != io.EOF {
			return res, readErr
		}
		if len(line) == 0 && readErr == io.EOF {
			break
		}
		lineNo++
		trimmed := strings.TrimRight(line, "\r\n")
		if lineNo == 1 {
			trimmed = strings.TrimPrefix(trimmed, "\uFEFF")
		}

		if m := reHeader.FindStringSubmatch(trimmed); m != nil {
			if ts, known, ok := parsePHPTimestamp(m[1], m[2]); ok {
				flush()
				cur = &rawEntry{
					startLine: lineNo,
					ts:        ts,
					tsKnown:   known,
					tzRaw:     strings.TrimSpace(m[2]),
				}
				cur.body.WriteString(m[3])
				if readErr == io.EOF {
					break
				}
				continue
			}
		}

		if cur != nil {
			if cur.body.Len() < maxEntryBytes {
				cur.body.WriteByte('\n')
				rem := maxEntryBytes - cur.body.Len()
				if len(trimmed) > rem {
					cur.body.WriteString(trimmed[:rem])
				} else {
					cur.body.WriteString(trimmed)
				}
			}
		} else if strings.TrimSpace(trimmed) != "" {
			cov.RecordsRead++
			cov.Unmapped++
		}

		if readErr == io.EOF {
			break
		}
	}
	flush()

	if capped > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("php_error_log entry cap %d reached (%d additional entries omitted)", maxEntries, capped))
	}
	return res, nil
}

func buildEvent(e *rawEntry, logFile, absPath string) (model.Event, model.RawEvidence) {
	fullMsg := strings.TrimSpace(e.body.String())
	level := classifyLevel(fullMsg)

	extra := map[string]string{
		"log_file":        logFile,
		"line_number":     strconv.Itoa(e.startLine),
		"php_level":       level,
		"log_timezone":    e.tzRaw,
		"timestamp_known": strconv.FormatBool(e.tsKnown),
		"message":         clip(fullMsg, 4096),
	}
	if e.tsKnown {
		extra["timestamp_basis"] = "PHP error_log header timestamp (" + e.tzRaw + ")"
	} else {
		extra["timestamp_basis"] = "PHP error_log header timestamp with unrecognized timezone abbreviation (" + e.tzRaw + "); retained as UTC wall-clock"
	}

	filePath := logFile
	if sm := reSourceLoc.FindStringSubmatch(fullMsg); sm != nil {
		extra["source_file"] = sm[1]
		extra["source_line"] = sm[2]
		filePath = sm[1]
	}

	if level == "database_error" {
		if q, stack := extractWordPressSQL(fullMsg); q != "" {
			extra["sql_query"] = clip(q, 4096)
			if stack != "" {
				extra["call_stack"] = clip(stack, 2048)
			}
			decoded, timestamps := decodeSQLHexLiterals(q)
			if len(decoded) > 0 {
				extra["decoded_hex_literals"] = clip(strings.Join(decoded, " | "), 4096)
			}
			if len(timestamps) > 0 {
				extra["decoded_hex_timestamps"] = strings.Join(timestamps, ", ")
			}
		}
	}

	srcRef := fmt.Sprintf("phperror:%s:%d", logFile, e.startLine)
	ev := model.Event{
		Timestamp:       e.ts.UTC(),
		EventType:       model.EventPHPError,
		Provider:        "php",
		FilePath:        filePath,
		ArtifactType:    model.ArtifactPHPErrorLog,
		Parser:          parserName,
		Confidence:      0.95,
		SourceReference: srcRef,
		Extra:           extra,
	}
	raw := model.RawEvidence{
		SourceReference: srcRef,
		Raw:             clip(fmt.Sprintf("[%s %s] %s", e.ts.UTC().Format("02-Jan-2006 15:04:05"), e.tzRaw, fullMsg), 8192),
	}
	return ev, raw
}

func classifyLevel(msg string) string {
	switch {
	case strings.HasPrefix(msg, "WordPress database error"):
		return "database_error"
	case strings.HasPrefix(msg, "PHP Fatal error:"), strings.HasPrefix(msg, "Fatal error:"):
		return "fatal_error"
	case strings.HasPrefix(msg, "PHP Parse error:"), strings.HasPrefix(msg, "Parse error:"):
		return "parse_error"
	case strings.HasPrefix(msg, "PHP Warning:"), strings.HasPrefix(msg, "Warning:"):
		return "warning"
	case strings.HasPrefix(msg, "PHP Notice:"), strings.HasPrefix(msg, "Notice:"):
		return "notice"
	case strings.HasPrefix(msg, "PHP Deprecated:"), strings.HasPrefix(msg, "Deprecated:"):
		return "deprecated"
	default:
		return "error"
	}
}

// extractWordPressSQL extracts the SQL statement and call stack from a
// WordPress wpdb error entry of the form:
//
//	WordPress database error <err> for query <SQL> made by <callstack>
func extractWordPressSQL(msg string) (query, stack string) {
	const marker = " for query "
	idx := strings.Index(msg, marker)
	if idx < 0 {
		return "", ""
	}
	rest := msg[idx+len(marker):]
	const madeBy = " made by "
	if mb := strings.LastIndex(rest, madeBy); mb >= 0 {
		return strings.TrimSpace(rest[:mb]), strings.TrimSpace(rest[mb+len(madeBy):])
	}
	return strings.TrimSpace(rest), ""
}

// decodeSQLHexLiterals decodes printable ASCII 0x-hex literals inside a SQL
// query (e.g. 0x323032302d30312d30312030303a30303a3030 -> "2020-01-01 00:00:00"),
// deduplicated in order of appearance, plus any decoded values matching a
// YYYY-MM-DD HH:MM:SS timestamp.
func decodeSQLHexLiterals(sql string) (decoded []string, timestamps []string) {
	matches := reHexLiteral.FindAllStringSubmatch(sql, -1)
	if len(matches) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	seenTS := map[string]bool{}
	for _, m := range matches {
		h := m[1]
		if len(h)%2 != 0 || len(h) > 2048 {
			continue
		}
		b, err := hex.DecodeString(h)
		if err != nil || len(b) < 4 {
			continue
		}
		if !isPrintableASCII(b) {
			continue
		}
		val := strings.TrimSpace(string(b))
		if val == "" {
			continue
		}
		if reSQLTimestamp.MatchString(val) && !seenTS[val] {
			seenTS[val] = true
			timestamps = append(timestamps, val)
		}
		if !seen[val] && len(decoded) < maxDecodedHex {
			seen[val] = true
			decoded = append(decoded, clip(val, 256))
		}
	}
	return decoded, timestamps
}

func isPrintableASCII(b []byte) bool {
	printable := 0
	for _, c := range b {
		if (c >= 0x20 && c <= 0x7E) || c == '\t' || c == '\n' || c == '\r' {
			printable++
		}
	}
	return printable*10 >= len(b)*9
}

func parsePHPTimestamp(dt, tz string) (time.Time, bool, bool) {
	tz = strings.TrimSpace(tz)
	const layout = "02-Jan-2006 15:04:05"
	switch strings.ToUpper(tz) {
	case "UTC", "GMT", "Z", "ETC/UTC":
		t, err := time.ParseInLocation(layout, dt, time.UTC)
		if err != nil {
			return time.Time{}, false, false
		}
		return t.UTC(), true, true
	}
	if len(tz) == 5 && (tz[0] == '+' || tz[0] == '-') {
		if t, err := time.Parse(layout+" -0700", dt+" "+tz); err == nil {
			return t.UTC(), true, true
		}
	}
	if len(tz) == 6 && (tz[0] == '+' || tz[0] == '-') && tz[3] == ':' {
		if t, err := time.Parse(layout+" -07:00", dt+" "+tz); err == nil {
			return t.UTC(), true, true
		}
	}
	if strings.Contains(tz, "/") {
		if loc, err := time.LoadLocation(tz); err == nil {
			if t, err := time.ParseInLocation(layout, dt, loc); err == nil {
				return t.UTC(), true, true
			}
		}
	}
	t, err := time.ParseInLocation(layout, dt, time.UTC)
	if err != nil {
		return time.Time{}, false, false
	}
	return t.UTC(), false, true
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
