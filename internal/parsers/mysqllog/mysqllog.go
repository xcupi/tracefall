// Package mysqllog parses standalone MySQL and MariaDB server log files
// across all three standard text log formats:
//
//  1. Error log (MySQL 8.x/5.7 ISO-8601, MariaDB/MySQL 5.6, and legacy 5.5)
//  2. General query log (Connect, Query, Init DB, Execute records)
//  3. Slow query log (# Time / # User@Host / # Query_time blocks)
//
// # Forensic and security invariants
//
//   - All SQL statements and raw evidence lines are redacted via cmdsem.Redact
//     plus MySQL-specific IDENTIFIED BY / SET PASSWORD / PASSWORD() redaction
//     so SQL passwords never leak into Event fields or RawEvidence.
//   - Implements StreamingParser with bounded per-line and per-batch memory
//     usage and strict isolate_stream.go coverage accounting.
package mysqllog

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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

const parserName = "mysqllog@1"

const (
	maxLineBytes       = 1 << 20 // 1 MiB
	maxRawBytes        = 16 << 10
	maxFieldLen        = 4096
	batchEvents        = 256
	batchByteLimit     = 1 << 20
	maxEventsNonStream = 2_000_000
	maxSessionEntries  = 16_384
)

var (
	rotSuffixRe = regexp.MustCompile(`(?:\.[0-9]+|-[0-9]{8})$`)

	// Error log patterns:
	// 1. MySQL 5.7+/8.x ISO-8601:
	//    2026-04-01T10:15:22.123456Z 42 [Warning] [MY-010926] [Server] Access denied...
	errISOHeaderRe = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2}))\s+([0-9]+)\s+\[(Warning|ERROR|Error|Note|System|Information)\]\s*(?:\[(MY-[0-9]+)\]\s*)?(?:\[([^\]]+)\]\s*)?(.*)$`)

	// 2. MariaDB / MySQL 5.6:
	//    2026-04-01 10:15:22 42 [Warning] Access denied...
	errMariaHeaderRe = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}\s+[0-9]{1,2}:[0-9]{2}:[0-9]{2})\s+(?:([0-9]+)\s+)?\[(Warning|ERROR|Error|Note|System|Information)\]\s+(.*)$`)

	// 3. Legacy MySQL 5.5:
	//    260401 10:15:22 [Warning] Access denied...
	//    260401  9:05:11 [Note] /usr/sbin/mysqld: ready for connections.
	errLegacyHeaderRe = regexp.MustCompile(`^([0-9]{6}\s+[0-9]{1,2}:[0-9]{2}:[0-9]{2})\s+(?:([0-9]+)\s+)?\[(Warning|ERROR|Error|Note|System|Information)\]\s+(.*)$`)

	// General query log header / entries:
	genBannerHeaderRe = regexp.MustCompile(`(?i)^Time\s+Id\s+Command\s+Argument\s*$`)
	genISOLineRe      = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)\t\s*([0-9]+)\s+(Query|Connect|Init DB|Execute|Quit|Prepare|Close stmt|Statistics|Field List|Shutdown)(?:\t(.*))?$`)
	genMariaLineRe    = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}\s+[0-9]{1,2}:[0-9]{2}:[0-9]{2})\t\s*([0-9]+)\s+(Query|Connect|Init DB|Execute|Quit|Prepare|Close stmt|Statistics|Field List|Shutdown)(?:\t(.*))?$`)
	genLegacyLineRe   = regexp.MustCompile(`^([0-9]{6}\s+[0-9]{1,2}:[0-9]{2}:[0-9]{2})\t\s*([0-9]+)\s+(Query|Connect|Init DB|Execute|Quit|Prepare|Close stmt|Statistics|Field List|Shutdown)(?:\t(.*))?$`)
	genContTSLineRe   = regexp.MustCompile(`^\t\t\s*([0-9]+)\s+(Query|Connect|Init DB|Execute|Quit|Prepare|Close stmt|Statistics|Field List|Shutdown)(?:\t(.*))?$`)

	// Slow query log patterns:
	slowTimeRe      = regexp.MustCompile(`^#\s*Time:\s*(.+?)\s*$`)
	slowUserHostRe  = regexp.MustCompile(`^#\s*User@Host:\s*([^\[\s]*)(?:\[([^\]]*)\])?\s*@\s*([^\[\s]*)\s*\[([^\]]*)\](?:.*?\bId:\s*([0-9]+))?`)
	slowQueryTimeRe = regexp.MustCompile(`^#\s*Query_time:\s*([0-9.]+)`)
	slowThreadIDRe  = regexp.MustCompile(`\b(?:Thread_id|Id):\s*([0-9]+)`)
	slowSchemaRe    = regexp.MustCompile(`\bSchema:\s*([^\s;]+)`)
	slowUseDBRe     = regexp.MustCompile(`(?i)^use\s+` + "`?" + `([A-Za-z0-9_$-]+)` + "`?" + `\s*;?\s*$`)
	slowSetTSRe     = regexp.MustCompile(`(?i)^SET\s+timestamp=([0-9]+)\s*;?\s*$`)

	// Error log attribution extractors:
	accessDeniedRe = regexp.MustCompile(`(?i)Access denied for user '([^']*)'@'([^']*)'`)
	abortedConnRe  = regexp.MustCompile(`(?i)Aborted connection [0-9]+ to db: '([^']*)' user: '([^']*)' host: '([^']*)'`)
	hostBlockedRe  = regexp.MustCompile(`(?i)Host '([^']+)' is blocked`)
	userAtHostRe   = regexp.MustCompile(`(?i)\buser '([^']*)'@'([^']*)'`)

	// Connect argument extractor:
	//   root@192.0.2.50 on appdb using TCP/IP
	//   webapp@localhost on  using Socket
	connectArgRe = regexp.MustCompile(`^([^\s@]+)@([^\s]+)(?:\s+on\s+([^\s]*))?`)

	// SQL password redaction patterns:
	sqlIdentifiedSingleRe = regexp.MustCompile(`(?i)(\bIDENTIFIED\s+(?:WITH\s+\S+\s+)?BY\s+(?:PASSWORD\s+)?)'(?:\\.|''|[^'])*'`)
	sqlIdentifiedDoubleRe = regexp.MustCompile(`(?i)(\bIDENTIFIED\s+(?:WITH\s+\S+\s+)?BY\s+(?:PASSWORD\s+)?)"(?:\\.|""|[^"])*"`)
	sqlSetPasswordRe      = regexp.MustCompile(`(?i)(\bSET\s+PASSWORD(?:\s+FOR\s+[^=]+)?\s*=\s*(?:PASSWORD\s*\(\s*)?)'(?:\\.|''|[^'])*'`)
	sqlPasswordFuncRe     = regexp.MustCompile(`(?i)(\bPASSWORD\s*\(\s*)'(?:\\.|''|[^'])*'(\s*\))`)

	// Suspicious SQL classification patterns:
	suspIntoOutfileRe = regexp.MustCompile(`(?is)\bINTO\s+(?:OUTFILE|DUMPFILE)\b`)
	suspUDFCreateRe   = regexp.MustCompile(`(?is)\b(?:CREATE\s+(?:AGGREGATE\s+)?FUNCTION\b.*\bSONAME\b|INSTALL\s+PLUGIN\b.*\bSONAME\b)`)
	suspLoadFileRe    = regexp.MustCompile(`(?is)\b(?:LOAD_FILE\s*\(|LOAD\s+DATA\s+(?:LOCAL\s+)?INFILE\b)`)
	suspPrivGrantRe   = regexp.MustCompile(`(?is)\bGRANT\s+.*?\bTO\b`)
	suspUserCreateRe  = regexp.MustCompile(`(?is)\b(?:(?:CREATE|ALTER)\s+USER\b|SET\s+PASSWORD\b)`)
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

// New returns a new mysqllog@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactMySQLLog }

// Detect matches uncompressed MySQL/MariaDB server log files by path and filename.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(relPath, `\`, "/"), "/"))
	if norm == "" {
		return false
	}
	base := path.Base(norm)
	for _, ext := range []string{".gz", ".bz2", ".xz", ".zst", ".zip"} {
		if strings.HasSuffix(base, ext) {
			return false
		}
	}

	stripped := rotSuffixRe.ReplaceAllString(base, "")
	switch stripped {
	case "mysqld.log", "mariadb.log",
		"mysql-slow.log", "mariadb-slow.log",
		"mysql-general.log", "mariadb-general.log",
		"mysqld-error.log", "mysql-error.log", "mariadb-error.log":
		return true
	case "error.log", "general.log", "slow.log", "mysql.log":
		dir := "/" + path.Dir(norm) + "/"
		return strings.Contains(dir, "/mysql/") || strings.Contains(dir, "/mariadb/")
	default:
		return false
	}
}

// DetectContent recognizes MySQL/MariaDB error, general query, and slow query
// logs by their distinctive headers and record structures.
func (Parser) DetectContent(header []byte) bool {
	return sniffLogKind(header) != ""
}

// ConfirmContent verifies that a name-matched file genuinely contains one of
// the three supported MySQL/MariaDB log formats.
func (Parser) ConfirmContent(header []byte) bool {
	return sniffLogKind(header) != ""
}

func sniffLogKind(header []byte) string {
	if len(header) == 0 || bytes.IndexByte(header, 0) >= 0 {
		return ""
	}
	body := bytes.TrimPrefix(header, []byte{0xEF, 0xBB, 0xBF})
	for trim := 0; trim <= 3 && trim <= len(body); trim++ {
		if utf8.Valid(body[:len(body)-trim]) {
			body = body[:len(body)-trim]
			break
		}
	}
	text := string(body)
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "<") {
		return ""
	}

	lines := strings.Split(text, "\n")
	var (
		hasTCPPort     bool
		hasUnixSocket  bool
		hasGenBanner   bool
		hasGenRecord   bool
		hasSlowTime    bool
		hasSlowUser    bool
		hasSlowQueryT  bool
		hasErrLine     bool
		hasMySQLErrID  bool
		hasMySQLMarker bool
	)

	lowAll := strings.ToLower(text)
	for _, kw := range []string{
		"mysql", "mysqld", "mariadb", "mariadbd", "innodb", "myisam",
		"access denied for user", "aborted connection", "ready for connections",
		"secure-file-priv", "secure_file_priv", "can't open shared library",
		"mysqld_safe", "galera", "wsrep", "using password:",
	} {
		if strings.Contains(lowAll, kw) {
			hasMySQLMarker = true
			break
		}
	}

	checked := 0
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		checked++
		if checked > 40 {
			break
		}

		if strings.Contains(line, "Tcp port:") {
			hasTCPPort = true
		}
		if strings.Contains(line, "Unix socket:") {
			hasUnixSocket = true
		}
		if genBannerHeaderRe.MatchString(line) {
			hasGenBanner = true
		}
		if slowTimeRe.MatchString(line) {
			hasSlowTime = true
		}
		if slowUserHostRe.MatchString(line) {
			hasSlowUser = true
		}
		if slowQueryTimeRe.MatchString(line) {
			hasSlowQueryT = true
		}
		if genISOLineRe.MatchString(line) || genMariaLineRe.MatchString(line) || genLegacyLineRe.MatchString(line) {
			hasGenRecord = true
		}
		if m := errISOHeaderRe.FindStringSubmatch(line); m != nil {
			hasErrLine = true
			if m[4] != "" {
				hasMySQLErrID = true
			}
		} else if errMariaHeaderRe.MatchString(line) || errLegacyHeaderRe.MatchString(line) {
			hasErrLine = true
		}
	}

	// 1. Slow query log (checked before general query because slow logs may
	//    also begin with the same Tcp port / Time Id Command Argument banner).
	if (hasSlowUser && (hasSlowQueryT || hasSlowTime)) ||
		(hasTCPPort && (hasSlowTime || hasSlowUser || hasSlowQueryT)) {
		return "slow_query"
	}

	// 2. General query log.
	if hasGenRecord || (hasTCPPort && (hasGenBanner || hasUnixSocket)) {
		return "general_query"
	}

	// 3. Error log (strictly requires MySQL/MariaDB marker or [MY-######] code).
	if hasErrLine && (hasMySQLErrID || hasMySQLMarker) {
		return "error"
	}

	return ""
}

// Parse parses a MySQL/MariaDB log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a MySQL/MariaDB log file by delegating to ParseStream.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		if len(out.Events)+len(batch.Events) > maxEventsNonStream {
			return fmt.Errorf("mysqllog: exceeded non-streaming cap of %d events", maxEventsNonStream)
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

type sessionInfo struct {
	user string
	host string
	db   string
}

type slowRecord struct {
	lineNo    int
	ts        time.Time
	tsKnown   bool
	tsBasis   string
	user      string
	host      string
	threadID  string
	database  string
	queryTime string
	sqlLines  []string
	rawLines  []string
	rawLen    int
	hasHeader bool
}

type genRecord struct {
	lineNo   int
	ts       time.Time
	tsKnown  bool
	tsBasis  string
	threadID string
	cmdType  string
	argLines []string
	rawLines []string
	rawLen   int
}

// ParseStream streams a MySQL/MariaDB error, general query, or slow query log
// in bounded batches while preserving exact isolate_stream.go coverage counts.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	cov := &model.ParseCoverage{}
	if sink == nil {
		return cov, errors.New("mysqllog: nil record sink")
	}

	f, err := os.Open(absPath)
	if err != nil {
		cov.RecordsFailed++
		return cov, err
	}
	defer f.Close()

	sourcePath := pc.EvidencePath
	if sourcePath == "" {
		sourcePath = filepath.Base(absPath)
	}

	rd := bufio.NewReaderSize(f, 64<<10)
	peekBytes, _ := rd.Peek(4096)
	logKind := sniffLogKind(peekBytes)
	if logKind == "" {
		return cov, fmt.Errorf("mysqllog: file %q does not match a supported MySQL/MariaDB log format", sourcePath)
	}

	procName := "mysqld"
	if strings.Contains(strings.ToLower(string(peekBytes)), "mariadb") ||
		strings.Contains(strings.ToLower(sourcePath), "mariadb") {
		procName = "mariadbd"
	}

	var (
		batch       parsers.ParseResult
		pendingSize int
		lineNo      int
		oversized   int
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

	emitEvent := func(ev model.Event, rawStr string) error {
		cleanRaw := clip(redactMySQL(rawStr), maxRawBytes)
		batch.Events = append(batch.Events, ev)
		batch.Raw = append(batch.Raw, model.RawEvidence{
			SourceReference: ev.SourceReference,
			Raw:             cleanRaw,
		})
		cov.RecordsRead++
		cov.Mapped++
		if ev.Timestamp.IsZero() {
			cov.Undated++
		}
		pendingSize += len(cleanRaw) + len(ev.CommandLine)
		if len(batch.Events) >= batchEvents || pendingSize >= batchByteLimit {
			return flushBatch()
		}
		return nil
	}

	// Track active state for general and slow query logs.
	sessions := make(map[string]sessionInfo)
	var (
		lastGenTS      time.Time
		lastGenTSKnown bool
		lastGenTSBasis string
		curGen         *genRecord

		curSlow       *slowRecord
		lastSlowDB    string
		sawRealRecord bool
	)

	flushGen := func() error {
		if curGen == nil {
			return nil
		}
		rec := curGen
		curGen = nil
		ev, ok := buildGeneralEvent(rec, sourcePath, procName, sessions)
		if !ok {
			cov.RecordsRead++
			cov.Unmapped++
			return nil
		}
		return emitEvent(ev, strings.Join(rec.rawLines, "\n"))
	}

	flushSlow := func() error {
		if curSlow == nil {
			return nil
		}
		rec := curSlow
		curSlow = nil
		if rec.database == "" && lastSlowDB != "" {
			rec.database = lastSlowDB
		}
		ev, ok := buildSlowEvent(rec, sourcePath, procName)
		if !ok {
			cov.RecordsRead++
			cov.Unmapped++
			return nil
		}
		return emitEvent(ev, strings.Join(rec.rawLines, "\n"))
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

		// Handle late slow-query upgrade when banner exceeded initial sniff.
		if logKind == "general_query" && !sawRealRecord && (slowTimeRe.MatchString(line) || slowUserHostRe.MatchString(line)) {
			logKind = "slow_query"
		}

		switch logKind {
		case "error":
			ev, ok := parseErrorLine(line, lineNo, sourcePath, procName, pc.TimeBasis)
			if !ok {
				cov.RecordsRead++
				cov.Unmapped++
			} else {
				if err := emitEvent(ev, line); err != nil {
					return cov, err
				}
			}

		case "general_query":
			if isBannerLine(line) {
				if err := flushGen(); err != nil {
					return cov, err
				}
				cov.RecordsRead++
				cov.Unmapped++
				break
			}

			if rec, ok := matchGeneralLine(line, lineNo, pc.TimeBasis, lastGenTS, lastGenTSKnown, lastGenTSBasis); ok {
				if err := flushGen(); err != nil {
					return cov, err
				}
				sawRealRecord = true
				if rec.tsKnown {
					lastGenTS = rec.ts
					lastGenTSKnown = true
					lastGenTSBasis = rec.tsBasis
				}
				curGen = rec
			} else if curGen != nil {
				// Multi-line SQL continuation on active general query record.
				if curGen.rawLen < maxRawBytes {
					curGen.argLines = append(curGen.argLines, line)
					curGen.rawLines = append(curGen.rawLines, line)
					curGen.rawLen += len(line) + 1
				}
			} else {
				cov.RecordsRead++
				cov.Unmapped++
			}

		case "slow_query":
			if isBannerLine(line) {
				if err := flushSlow(); err != nil {
					return cov, err
				}
				cov.RecordsRead++
				cov.Unmapped++
				break
			}

			if m := slowTimeRe.FindStringSubmatch(line); m != nil {
				if err := flushSlow(); err != nil {
					return cov, err
				}
				sawRealRecord = true
				ts, known, basis := parseMySQLTime(strings.TrimSpace(m[1]), pc.TimeBasis)
				curSlow = &slowRecord{
					lineNo:    lineNo,
					ts:        ts,
					tsKnown:   known,
					tsBasis:   basis,
					rawLines:  []string{line},
					rawLen:    len(line),
					hasHeader: true,
				}
				break
			}

			if m := slowUserHostRe.FindStringSubmatch(line); m != nil {
				if curSlow != nil && (curSlow.user != "" || len(curSlow.sqlLines) > 0) {
					if err := flushSlow(); err != nil {
						return cov, err
					}
				}
				sawRealRecord = true
				if curSlow == nil {
					curSlow = &slowRecord{
						lineNo:    lineNo,
						hasHeader: true,
					}
				}
				user := strings.TrimSpace(m[1])
				if user == "" {
					user = strings.TrimSpace(m[2])
				}
				curSlow.user = user
				host := strings.TrimSpace(m[4])
				if host == "" {
					host = strings.TrimSpace(m[3])
				}
				curSlow.host = host
				if m[5] != "" {
					curSlow.threadID = m[5]
				}
				if curSlow.rawLen < maxRawBytes {
					curSlow.rawLines = append(curSlow.rawLines, line)
					curSlow.rawLen += len(line) + 1
				}
				break
			}

			if strings.HasPrefix(line, "#") && curSlow != nil {
				if m := slowQueryTimeRe.FindStringSubmatch(line); m != nil {
					curSlow.queryTime = m[1]
				}
				if curSlow.threadID == "" {
					if m := slowThreadIDRe.FindStringSubmatch(line); m != nil {
						curSlow.threadID = m[1]
					}
				}
				if m := slowSchemaRe.FindStringSubmatch(line); m != nil {
					curSlow.database = strings.TrimSpace(m[1])
					if curSlow.database != "" {
						lastSlowDB = curSlow.database
					}
				}
				if curSlow.rawLen < maxRawBytes {
					curSlow.rawLines = append(curSlow.rawLines, line)
					curSlow.rawLen += len(line) + 1
				}
				break
			}

			if curSlow != nil {
				if m := slowUseDBRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
					curSlow.database = m[1]
					lastSlowDB = m[1]
					if curSlow.rawLen < maxRawBytes {
						curSlow.rawLines = append(curSlow.rawLines, line)
						curSlow.rawLen += len(line) + 1
					}
					break
				}
				if m := slowSetTSRe.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
					if epoch, convErr := strconv.ParseInt(m[1], 10, 64); convErr == nil && epoch > 0 {
						curSlow.ts = time.Unix(epoch, 0).UTC()
						curSlow.tsKnown = true
						curSlow.tsBasis = "MySQL slow query SET timestamp Unix epoch (UTC)"
					}
					if curSlow.rawLen < maxRawBytes {
						curSlow.rawLines = append(curSlow.rawLines, line)
						curSlow.rawLen += len(line) + 1
					}
					break
				}
				if curSlow.rawLen < maxRawBytes {
					curSlow.sqlLines = append(curSlow.sqlLines, line)
					curSlow.rawLines = append(curSlow.rawLines, line)
					curSlow.rawLen += len(line) + 1
				}
			} else {
				cov.RecordsRead++
				cov.Unmapped++
			}
		}

		if readErr == io.EOF {
			break
		}
	}

	if err := flushGen(); err != nil {
		return cov, err
	}
	if err := flushSlow(); err != nil {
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

func isBannerLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	if strings.Contains(trimmed, "started with:") && (strings.Contains(strings.ToLower(trimmed), "mysql") || strings.Contains(strings.ToLower(trimmed), "mariadb")) {
		return true
	}
	if strings.HasPrefix(trimmed, "Tcp port:") && strings.Contains(trimmed, "Unix socket:") {
		return true
	}
	return genBannerHeaderRe.MatchString(trimmed)
}

func parseErrorLine(line string, lineNo int, sourcePath, procName string, basis *parsers.TimeBasis) (model.Event, bool) {
	var (
		tsRaw    string
		threadID string
		severity string
		errCode  string
		subsys   string
		msg      string
	)

	if m := errISOHeaderRe.FindStringSubmatch(line); m != nil {
		tsRaw, threadID, severity, errCode, subsys, msg = m[1], m[2], m[3], m[4], m[5], m[6]
	} else if m := errMariaHeaderRe.FindStringSubmatch(line); m != nil {
		tsRaw, threadID, severity, msg = m[1], m[2], m[3], m[4]
	} else if m := errLegacyHeaderRe.FindStringSubmatch(line); m != nil {
		tsRaw, threadID, severity, msg = m[1], m[2], m[3], m[4]
	} else {
		return model.Event{}, false
	}

	ts, tsKnown, tsBasis := parseMySQLTime(tsRaw, basis)
	msg = strings.TrimSpace(msg)
	redactedStmt := clip(redactMySQL(msg), maxFieldLen)

	var (
		mysqlUser  string
		clientHost string
		database   string
		authFailed bool
	)

	if m := accessDeniedRe.FindStringSubmatch(msg); m != nil {
		mysqlUser = m[1]
		clientHost = m[2]
		authFailed = true
	} else if m := abortedConnRe.FindStringSubmatch(msg); m != nil {
		database = m[1]
		if strings.EqualFold(database, "unconnected") {
			database = ""
		}
		mysqlUser = m[2]
		clientHost = m[3]
		lowMsg := strings.ToLower(msg)
		if strings.Contains(lowMsg, "access denied") || strings.Contains(lowMsg, "authentication failed") {
			authFailed = true
		}
	} else {
		if m := hostBlockedRe.FindStringSubmatch(msg); m != nil {
			clientHost = m[1]
			authFailed = true
		}
		if m := userAtHostRe.FindStringSubmatch(msg); m != nil {
			mysqlUser = m[1]
			if clientHost == "" {
				clientHost = m[2]
			}
		}
		lowMsg := strings.ToLower(msg)
		if strings.Contains(lowMsg, "authentication failed") || strings.Contains(lowMsg, "access denied") {
			authFailed = true
		}
	}

	susp := classifySuspiciousSQL(redactedStmt)
	ref := "line:" + strconv.Itoa(lineNo)
	extra := map[string]string{
		"log_kind":        "error",
		"severity":        strings.ToLower(severity),
		"thread_id":       threadID,
		"command_type":    "Error",
		"statement":       redactedStmt,
		"database":        database,
		"client_host":     clientHost,
		"mysql_user":      mysqlUser,
		"auth_failed":     strconv.FormatBool(authFailed),
		"suspicious_sql":  susp,
		"claim_note":      "MySQL/MariaDB error log entry; records server diagnostic, authentication, or error output as logged by mysqld/mariadbd.",
		"timestamp_known": strconv.FormatBool(tsKnown),
		"timestamp_basis": tsBasis,
	}
	if errCode != "" {
		extra["error_code"] = errCode
	}
	if subsys != "" {
		extra["subsystem"] = subsys
	}

	return model.Event{
		Timestamp:       ts,
		EventType:       model.EventMySQLLogEntry,
		User:            mysqlUser,
		ProcessName:     procName,
		CommandLine:     redactedStmt,
		FilePath:        sourcePath,
		NetworkSource:   clientHost,
		ArtifactType:    model.ArtifactMySQLLog,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}, true
}

func matchGeneralLine(line string, lineNo int, basis *parsers.TimeBasis, lastTS time.Time, lastKnown bool, lastBasis string) (*genRecord, bool) {
	if m := genISOLineRe.FindStringSubmatch(line); m != nil {
		ts, known, tb := parseMySQLTime(m[1], basis)
		return &genRecord{
			lineNo:   lineNo,
			ts:       ts,
			tsKnown:  known,
			tsBasis:  tb,
			threadID: m[2],
			cmdType:  m[3],
			argLines: []string{m[4]},
			rawLines: []string{line},
			rawLen:   len(line),
		}, true
	}
	if m := genMariaLineRe.FindStringSubmatch(line); m != nil {
		ts, known, tb := parseMySQLTime(m[1], basis)
		return &genRecord{
			lineNo:   lineNo,
			ts:       ts,
			tsKnown:  known,
			tsBasis:  tb,
			threadID: m[2],
			cmdType:  m[3],
			argLines: []string{m[4]},
			rawLines: []string{line},
			rawLen:   len(line),
		}, true
	}
	if m := genLegacyLineRe.FindStringSubmatch(line); m != nil {
		ts, known, tb := parseMySQLTime(m[1], basis)
		return &genRecord{
			lineNo:   lineNo,
			ts:       ts,
			tsKnown:  known,
			tsBasis:  tb,
			threadID: m[2],
			cmdType:  m[3],
			argLines: []string{m[4]},
			rawLines: []string{line},
			rawLen:   len(line),
		}, true
	}
	if m := genContTSLineRe.FindStringSubmatch(line); m != nil {
		return &genRecord{
			lineNo:   lineNo,
			ts:       lastTS,
			tsKnown:  lastKnown,
			tsBasis:  lastBasis,
			threadID: m[1],
			cmdType:  m[2],
			argLines: []string{m[3]},
			rawLines: []string{line},
			rawLen:   len(line),
		}, true
	}
	return nil, false
}

func buildGeneralEvent(rec *genRecord, sourcePath, procName string, sessions map[string]sessionInfo) (model.Event, bool) {
	rawArg := strings.TrimSpace(strings.Join(rec.argLines, "\n"))

	switch rec.cmdType {
	case "Quit", "Close stmt", "Statistics", "Field List":
		if rec.cmdType == "Quit" {
			delete(sessions, rec.threadID)
		}
		return model.Event{}, false
	}

	// Normalize Prepare to Query so command_type stays in the canonical vocabulary.
	cmdType := rec.cmdType
	if cmdType == "Prepare" {
		cmdType = "Query"
	} else if cmdType != "Query" && cmdType != "Connect" && cmdType != "Init DB" && cmdType != "Execute" {
		return model.Event{}, false
	}

	sess := sessions[rec.threadID]
	authFailed := false
	severity := "info"

	switch cmdType {
	case "Connect":
		if m := accessDeniedRe.FindStringSubmatch(rawArg); m != nil {
			sess.user = m[1]
			sess.host = m[2]
			authFailed = true
			severity = "warning"
		} else if m := connectArgRe.FindStringSubmatch(rawArg); m != nil {
			sess.user = m[1]
			sess.host = m[2]
			if m[3] != "" && !strings.EqualFold(m[3], "using") {
				sess.db = m[3]
			}
			if len(sessions) >= maxSessionEntries {
				clear(sessions)
			}
			sessions[rec.threadID] = sess
		}
	case "Init DB":
		if rawArg != "" {
			sess.db = rawArg
			if len(sessions) >= maxSessionEntries {
				clear(sessions)
			}
			sessions[rec.threadID] = sess
		}
	}

	redactedStmt := clip(redactMySQL(rawArg), maxFieldLen)
	susp := classifySuspiciousSQL(redactedStmt)
	ref := "line:" + strconv.Itoa(rec.lineNo)

	extra := map[string]string{
		"log_kind":        "general_query",
		"severity":        severity,
		"thread_id":       rec.threadID,
		"command_type":    cmdType,
		"statement":       redactedStmt,
		"database":        sess.db,
		"client_host":     sess.host,
		"mysql_user":      sess.user,
		"auth_failed":     strconv.FormatBool(authFailed),
		"suspicious_sql":  susp,
		"claim_note":      "MySQL/MariaDB general query log entry; records client command received by the server (SQL passwords redacted).",
		"timestamp_known": strconv.FormatBool(rec.tsKnown),
		"timestamp_basis": rec.tsBasis,
	}

	return model.Event{
		Timestamp:       rec.ts,
		EventType:       model.EventMySQLLogEntry,
		User:            sess.user,
		ProcessName:     procName,
		CommandLine:     redactedStmt,
		FilePath:        sourcePath,
		NetworkSource:   sess.host,
		ArtifactType:    model.ArtifactMySQLLog,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}, true
}

func buildSlowEvent(rec *slowRecord, sourcePath, procName string) (model.Event, bool) {
	stmt := strings.TrimSpace(strings.Join(rec.sqlLines, "\n"))
	if stmt == "" && rec.user == "" && rec.queryTime == "" {
		return model.Event{}, false
	}

	redactedStmt := clip(redactMySQL(stmt), maxFieldLen)
	susp := classifySuspiciousSQL(redactedStmt)
	ref := "line:" + strconv.Itoa(rec.lineNo)

	extra := map[string]string{
		"log_kind":        "slow_query",
		"severity":        "info",
		"thread_id":       rec.threadID,
		"command_type":    "Query",
		"statement":       redactedStmt,
		"database":        rec.database,
		"client_host":     rec.host,
		"mysql_user":      rec.user,
		"auth_failed":     "false",
		"suspicious_sql":  susp,
		"claim_note":      "MySQL/MariaDB slow query log entry; records a query exceeding the configured slow-query threshold (SQL passwords redacted).",
		"timestamp_known": strconv.FormatBool(rec.tsKnown),
		"timestamp_basis": rec.tsBasis,
	}
	if rec.queryTime != "" {
		extra["query_time"] = rec.queryTime
	}

	return model.Event{
		Timestamp:       rec.ts,
		EventType:       model.EventMySQLLogEntry,
		User:            rec.user,
		ProcessName:     procName,
		CommandLine:     redactedStmt,
		FilePath:        sourcePath,
		NetworkSource:   rec.host,
		ArtifactType:    model.ArtifactMySQLLog,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}, true
}

// redactMySQL applies Tracefall's general command-line secret redaction plus
// MySQL-specific SQL password redaction (IDENTIFIED BY, SET PASSWORD, PASSWORD()).
func redactMySQL(s string) string {
	if s == "" {
		return ""
	}
	out := cmdsem.Redact(s)
	out = sqlIdentifiedSingleRe.ReplaceAllString(out, "${1}'[REDACTED]'")
	out = sqlIdentifiedDoubleRe.ReplaceAllString(out, `${1}"[REDACTED]"`)
	out = sqlSetPasswordRe.ReplaceAllString(out, "${1}'[REDACTED]'")
	out = sqlPasswordFuncRe.ReplaceAllString(out, "${1}'[REDACTED]'${2}")
	return out
}

func classifySuspiciousSQL(stmt string) string {
	if stmt == "" {
		return "none"
	}
	switch {
	case suspIntoOutfileRe.MatchString(stmt):
		return "into_outfile"
	case suspUDFCreateRe.MatchString(stmt):
		return "udf_create"
	case suspLoadFileRe.MatchString(stmt):
		return "load_file"
	case suspPrivGrantRe.MatchString(stmt):
		return "priv_grant"
	case suspUserCreateRe.MatchString(stmt):
		return "user_create"
	default:
		return "none"
	}
}

func parseMySQLTime(raw string, basis *parsers.TimeBasis) (time.Time, bool, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false, "No timestamp recorded on MySQL log entry"
	}

	// ISO-8601 with explicit Z or numeric offset.
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02T15:04:05-0700",
	} {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts.UTC(), true, "MySQL ISO-8601 timestamp with explicit UTC/offset"
		}
	}

	// Collapse double space in legacy single-digit hour timestamps like "260401  9:05:11".
	candidate := padSingleDigitHour(strings.Join(strings.Fields(s), " "))
	for _, layout := range []string{
		"2006-01-02T15:04:05.999999999",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"060102 15:04:05",
	} {
		if ts, err := time.Parse(layout, candidate); err == nil {
			if basis != nil {
				return ts.Add(time.Duration(basis.ActiveBiasMinutes) * time.Minute).UTC(), true,
					"MySQL/MariaDB local timestamp converted to UTC via collection TimeBasis"
			}
			return ts.UTC(), true, "MySQL/MariaDB wall-clock timestamp without explicit offset (interpreted as UTC)"
		}
	}

	return time.Time{}, false, "Unparseable MySQL log timestamp"
}

func padSingleDigitHour(s string) string {
	sp := strings.IndexByte(s, ' ')
	if sp < 0 || sp+2 >= len(s) {
		return s
	}
	timePart := s[sp+1:]
	if len(timePart) >= 2 && timePart[0] >= '0' && timePart[0] <= '9' && timePart[1] == ':' {
		return s[:sp+1] + "0" + timePart
	}
	return s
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
