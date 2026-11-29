// Package postgreslog parses PostgreSQL server text logs
// (postgresql.log, postgresql-12-main.log, postgresql.log.1, etc.).
//
// Standard Debian/Ubuntu and upstream PostgreSQL text logs follow the layout:
//
//	2024-10-24 06:49:37.710 UTC [69316] postgres@postgres STATEMENT:  COPY cmd FROM PROGRAM 'id';
//	2024-10-24 06:49:37.710 UTC [1234] LOG:  database system is ready to accept connections
//
// Tab-indented continuation lines (such as multi-line SQL statements) are
// coalesced onto the preceding record while streaming in bounded batches.
package postgreslog

import (
	"bufio"
	"bytes"
	"context"
	"errors"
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

const parserName = "postgreslog@1"

const (
	maxLineBytes       = 1 << 20 // 1 MiB
	maxRawBytes        = 16 << 10
	maxFieldLen        = 4096
	batchEvents        = 256
	batchByteLimit     = 1 << 20
	maxEventsNonStream = 2_000_000
)

var (
	nameRe = regexp.MustCompile(`(?i)^postgresql[^/]*\.log(?:\.[0-9]+|-[0-9]{8})?$`)

	// pgHeaderRe matches standard PostgreSQL server log lines:
	//   YYYY-MM-DD HH:MM:SS(.mmm)? TZ [PID] (user@db )?LEVEL:  message
	pgHeaderRe = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?)\s+([A-Za-z]{2,5}|[+-][0-9]{2}(?::?[0-9]{2})?)\s+\[([0-9]+)\]\s+(?:(\S+@\S+)\s+)?(STATEMENT|ERROR|FATAL|PANIC|LOG|WARNING|DETAIL|HINT|NOTICE|CONTEXT|INFO|DEBUG[1-5]):\s+(.*)$`)

	pgHostPortRe     = regexp.MustCompile(`\bhost=([^\s,]+)(?:\s+port=([0-9]+))?`)
	pgAuthFailUserRe = regexp.MustCompile(`(?i)authentication failed for user "([^"]+)"`)
	pgLogStmtRe      = regexp.MustCompile(`^(?:duration:\s+[0-9.]+\s+ms\s+)?(?:statement|execute\s+[^:]+):\s*(.*)$`)
	pgLogLifecycleRe = regexp.MustCompile(`(?i)(?:connection received:|connection authorized:|disconnection:|starting PostgreSQL|database system is ready to accept connections|database system is shut down|received (?:fast|smart|immediate) shutdown request|aborting any active transactions|database system was not properly shut down|recovery complete)`)
)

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
func (Parser) ArtifactType() string { return model.ArtifactPostgreSQLLog }

// Detect matches uncompressed PostgreSQL log filenames such as postgresql.log,
// postgresql-12-main.log, and postgresql.log.1.
func (Parser) Detect(relPath string) bool {
	base := filepath.Base(strings.ReplaceAll(relPath, `\`, "/"))
	lower := strings.ToLower(base)
	for _, ext := range []string{".gz", ".bz2", ".xz", ".zst", ".zip"} {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}
	return nameRe.MatchString(base)
}

// DetectContent recognizes PostgreSQL server logs by their distinctive
// timestamp + timezone + [pid] + severity header.
func (Parser) DetectContent(header []byte) bool {
	return looksLikePostgresLog(header)
}

// ConfirmContent verifies that a name-matched PostgreSQL log contains genuine
// PostgreSQL server log lines.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikePostgresLog(header)
}

func looksLikePostgresLog(header []byte) bool {
	if len(header) == 0 || bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	text := strings.TrimPrefix(string(header), "\xef\xbb\xbf")
	checked := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if pgHeaderRe.MatchString(line) {
			return true
		}
		checked++
		if checked >= 12 {
			break
		}
	}
	return false
}

// Parse parses a PostgreSQL log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a PostgreSQL log file by delegating to ParseStream.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		if len(out.Events)+len(batch.Events) > maxEventsNonStream {
			return fmt.Errorf("postgreslog: exceeded non-streaming cap of %d events", maxEventsNonStream)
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

type pendingRecord struct {
	lineNo   int
	tsRaw    string
	tzRaw    string
	pid      int64
	user     string
	database string
	level    string
	msgLines []string
	rawLines []string
	rawLen   int
}

// ParseStream streams a PostgreSQL text log line-by-line, coalescing
// tab-indented continuation lines onto the active record.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	cov := &model.ParseCoverage{}
	if sink == nil {
		return cov, errors.New("postgreslog: nil record sink")
	}

	f, err := os.Open(absPath)
	if err != nil {
		cov.RecordsFailed++
		return cov, err
	}
	defer f.Close()

	sourceName := filepath.Base(absPath)
	rd := bufio.NewReaderSize(f, 64<<10)

	var (
		batch       parsers.ParseResult
		pendingSize int
		lineNo      int
		oversized   int
		current     *pendingRecord
	)

	flushBatch := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			cov.LimitReached = true
			return err
		}
		if err := sink(batch); err != nil {
			return err
		}
		batch = parsers.ParseResult{}
		pendingSize = 0
		return nil
	}

	emitRecord := func(rec *pendingRecord) error {
		if rec == nil {
			return nil
		}
		cov.RecordsRead++
		ev, ok := buildEvent(rec, sourceName)
		if !ok {
			cov.Unmapped++
			return nil
		}
		rawStr := clip(strings.Join(rec.rawLines, "\n"), maxRawBytes)
		batch.Events = append(batch.Events, ev)
		batch.Raw = append(batch.Raw, model.RawEvidence{
			SourceReference: ev.SourceReference,
			Raw:             rawStr,
		})
		cov.Mapped++
		pendingSize += len(rawStr) + len(ev.CommandLine)
		if len(batch.Events) >= batchEvents || pendingSize >= batchByteLimit {
			return flushBatch()
		}
		return nil
	}

	for {
		if lineNo%256 == 0 {
			if err := ctx.Err(); err != nil {
				cov.LimitReached = true
				return cov, err
			}
		}
		line, tooLong, readErr := readStreamLine(rd, maxLineBytes)
		if readErr == io.EOF && line == "" && !tooLong {
			break
		}
		if readErr != nil && readErr != io.EOF {
			cov.RecordsFailed++
			return cov, readErr
		}
		lineNo++
		if tooLong {
			oversized++
			cov.RecordsRead++
			cov.Unmapped++
			if readErr == io.EOF {
				break
			}
			continue
		}
		if !utf8.ValidString(line) {
			line = strings.ToValidUTF8(line, "\uFFFD")
		}
		line = strings.TrimRight(line, "\r")
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		if strings.TrimSpace(line) == "" {
			if readErr == io.EOF {
				break
			}
			continue
		}

		// Tab-indented lines continue the previous record (e.g. multiline SQL).
		if strings.HasPrefix(line, "\t") && current != nil {
			if current.rawLen < maxRawBytes {
				current.msgLines = append(current.msgLines, strings.TrimPrefix(line, "\t"))
				current.rawLines = append(current.rawLines, line)
				current.rawLen += len(line) + 1
			}
			if readErr == io.EOF {
				break
			}
			continue
		}

		m := pgHeaderRe.FindStringSubmatch(line)
		if m == nil {
			// Flush any active record before skipping an unrecognised line.
			if err := emitRecord(current); err != nil {
				return cov, err
			}
			current = nil
			cov.RecordsRead++
			cov.Unmapped++
			if readErr == io.EOF {
				break
			}
			continue
		}

		if err := emitRecord(current); err != nil {
			return cov, err
		}

		pidNum, _ := strconv.ParseInt(m[3], 10, 64)
		user, db := splitUserDB(m[4])
		current = &pendingRecord{
			lineNo:   lineNo,
			tsRaw:    m[1],
			tzRaw:    m[2],
			pid:      pidNum,
			user:     user,
			database: db,
			level:    m[5],
			msgLines: []string{m[6]},
			rawLines: []string{line},
			rawLen:   len(line),
		}

		if readErr == io.EOF {
			break
		}
	}

	if err := emitRecord(current); err != nil {
		return cov, err
	}
	if err := flushBatch(); err != nil {
		return cov, err
	}
	if oversized > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("%d line(s) longer than %d bytes were skipped", oversized, maxLineBytes))
	}
	return cov, nil
}

func buildEvent(rec *pendingRecord, sourceName string) (model.Event, bool) {
	msg := strings.TrimSpace(strings.Join(rec.msgLines, "\n"))
	var category, cmd string

	switch rec.level {
	case "STATEMENT":
		category = "postgresql_statement"
		cmd = msg
	case "ERROR":
		category = "postgresql_error"
		if strings.Contains(strings.ToLower(msg), "permission denied") {
			category = "postgresql_permission_denied"
		}
	case "FATAL", "PANIC":
		category = "postgresql_fatal"
		if strings.Contains(strings.ToLower(msg), "authentication failed") {
			category = "postgresql_auth_failure"
		}
	case "LOG":
		if sm := pgLogStmtRe.FindStringSubmatch(msg); sm != nil {
			category = "postgresql_statement"
			cmd = strings.TrimSpace(sm[1])
		} else if pgLogLifecycleRe.MatchString(msg) {
			low := strings.ToLower(msg)
			if strings.HasPrefix(low, "connection ") || strings.HasPrefix(low, "disconnection:") {
				category = "postgresql_connection"
			} else {
				category = "postgresql_lifecycle"
			}
		} else {
			return model.Event{}, false
		}
	default:
		// DETAIL, HINT, NOTICE, CONTEXT, INFO, DEBUG* are skipped.
		return model.Event{}, false
	}

	ts, tsKnown := parsePostgresTime(rec.tsRaw, rec.tzRaw)
	ref := "line:" + strconv.Itoa(rec.lineNo)
	extra := map[string]string{
		"level":       rec.level,
		"category":    category,
		"message":     clip(msg, maxFieldLen),
		"line_number": strconv.Itoa(rec.lineNo),
		"log_file":    sourceName,
		"service":     "postgresql",
	}
	if rec.database != "" {
		extra["database"] = rec.database
	}
	if tsKnown {
		extra["timestamp_known"] = "true"
		extra["timestamp_basis"] = "PostgreSQL log timestamp with explicit UTC/numeric offset"
	} else {
		extra["timestamp_known"] = "false"
		extra["timestamp_local"] = rec.tsRaw + " " + rec.tzRaw
		extra["timestamp_basis"] = "PostgreSQL log timestamp uses an ambiguous timezone abbreviation; kept verbatim in timestamp_local"
	}

	user := rec.user
	if user == "" {
		if m := pgAuthFailUserRe.FindStringSubmatch(msg); m != nil {
			user = m[1]
		}
	}

	var netSrc string
	if m := pgHostPortRe.FindStringSubmatch(msg); m != nil {
		host := strings.TrimSpace(m[1])
		if host != "" && host != "[local]" {
			netSrc = host
		}
		if m[2] != "" {
			extra["source_port"] = m[2]
		}
	}

	return model.Event{
		Timestamp:       ts,
		EventType:       model.EventDatabaseQuery,
		User:            user,
		ProcessName:     "postgres",
		PID:             rec.pid,
		CommandLine:     clip(cmd, maxFieldLen),
		FilePath:        sourceName,
		NetworkSource:   netSrc,
		ArtifactType:    model.ArtifactPostgreSQLLog,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}, true
}

func splitUserDB(raw string) (string, string) {
	if raw == "" {
		return "", ""
	}
	at := strings.IndexByte(raw, '@')
	if at < 0 {
		return "", ""
	}
	u := cleanPGIdent(raw[:at])
	d := cleanPGIdent(raw[at+1:])
	return u, d
}

func cleanPGIdent(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "[unknown]" || s == "-" {
		return ""
	}
	return s
}

func parsePostgresTime(stamp, tz string) (time.Time, bool) {
	tzUpper := strings.ToUpper(strings.TrimSpace(tz))
	if tzUpper == "UTC" || tzUpper == "GMT" || tzUpper == "Z" {
		if ts, err := time.Parse("2006-01-02 15:04:05.999999999", stamp); err == nil {
			return ts.UTC(), true
		}
		return time.Time{}, false
	}
	if len(tz) >= 3 && (tz[0] == '+' || tz[0] == '-') {
		norm := tz
		if len(norm) == 3 { // e.g. +00
			norm += "00"
		}
		for _, layout := range []string{
			"2006-01-02 15:04:05.999999999 -0700",
			"2006-01-02 15:04:05.999999999 -07:00",
		} {
			if ts, err := time.Parse(layout, stamp+" "+norm); err == nil {
				return ts.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

func readStreamLine(rd *bufio.Reader, limit int) (string, bool, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := rd.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(chunk) > limit+2 {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if tooLong {
			return "", true, err
		}
		if len(buf) > 0 && buf[len(buf)-1] == '\n' {
			buf = buf[:len(buf)-1]
		}
		return string(buf), false, err
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
