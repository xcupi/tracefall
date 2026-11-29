// Package pfirewall parses Windows Defender Firewall W3C log files
// (pfirewall.log, pfirewall.log.old).
//
// # Streaming and bounded memory
//
// Busy Windows servers can produce multi-hundred-megabyte firewall logs.
// This parser implements parsers.StreamingParser and reads strictly line-by-line
// in bounded batches so memory stays O(batch) regardless of file size.
//
// # Timestamp honesty
//
// Windows Firewall logs declare "#Time Format: Local" (the default) or
// "#Time Format: UTC". UTC-declared logs populate Event.Timestamp directly.
// Local-time logs preserve the exact reading in Extra["local_time_recorded"]
// and convert to UTC only when ParseContext.TimeBasis is supplied from the
// collection's SYSTEM hive; otherwise Event.Timestamp remains zero.
package pfirewall

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const parserName = "pfirewall@1"

const (
	maxLineBytes       = 16 << 10
	maxRawBytes        = 4 << 10
	batchEvents        = 256
	batchByteLimit     = 1 << 20
	maxEventsNonStream = 2_000_000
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
func (Parser) ArtifactType() string { return model.ArtifactWindowsFirewallLog }

// Detect matches Windows Defender Firewall log filenames.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	if base == "pfirewall.log" || base == "pfirewall.log.old" {
		return true
	}
	return strings.HasPrefix(base, "pfirewall") && strings.HasSuffix(base, ".log")
}

// DetectContent claims a file by its Windows Firewall W3C header even if renamed.
// It explicitly excludes IIS W3C web logs (cs-uri-stem / sc-status).
func (Parser) DetectContent(header []byte) bool {
	return looksLikeFirewallHeader(header)
}

// ConfirmContent confirms a name-matched file carries a Windows Firewall header.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeFirewallHeader(header)
}

func looksLikeFirewallHeader(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	text := strings.TrimPrefix(string(header), "\xef\xbb\xbf")
	lines := strings.Split(text, "\n")
	// Check complete lines (and allow a single-line header if complete).
	limit := len(lines)
	if limit > 1 && !strings.HasSuffix(text, "\n") {
		limit--
	}
	hasSoftware := false
	hasFirewallFields := false
	for _, raw := range lines[:limit] {
		line := strings.TrimRight(raw, "\r")
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lower, "#software:") && strings.Contains(lower, "windows firewall") {
			hasSoftware = true
		}
		if strings.HasPrefix(lower, "#fields:") {
			fset := map[string]bool{}
			for _, f := range strings.Fields(strings.TrimPrefix(lower, "#fields:")) {
				fset[f] = true
			}
			// Never collide with IIS W3C web logs.
			if fset["cs-uri-stem"] || fset["sc-status"] {
				return false
			}
			if fset["action"] && fset["protocol"] && fset["src-ip"] && fset["dst-ip"] {
				hasFirewallFields = true
			}
		}
	}
	return hasSoftware || hasFirewallFields
}

// Parse parses a firewall log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a firewall log file with optional collection context.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		if len(out.Events)+len(batch.Events) > maxEventsNonStream {
			return fmt.Errorf("pfirewall: exceeded non-streaming cap of %d events", maxEventsNonStream)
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

// ParseStream streams a pfirewall.log file line-by-line in bounded batches.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	cov := &model.ParseCoverage{}
	if sink == nil {
		return cov, errors.New("pfirewall: nil record sink")
	}

	f, err := os.Open(absPath)
	if err != nil {
		cov.RecordsFailed++
		return cov, err
	}
	defer f.Close()

	sourceName := filepath.Base(absPath)
	if pc.EvidencePath != "" {
		sourceName = pc.EvidencePath
	}

	rd := bufio.NewReaderSize(f, 64<<10)
	var (
		batch      parsers.ParseResult
		pending    int
		fields     []string
		software   string
		timeFormat string
		lineNo     int
		first      = true
		unparsed   int
	)

	flush := func() error {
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
		pending = 0
		return nil
	}

	for {
		if lineNo%256 == 0 {
			if err := ctx.Err(); err != nil {
				cov.LimitReached = true
				return cov, err
			}
		}
		line, tooLong, readErr := readLine(rd)
		if readErr == io.EOF && line == "" && !tooLong {
			break
		}
		if readErr != nil && readErr != io.EOF {
			cov.RecordsFailed++
			return cov, readErr
		}
		lineNo++
		if first {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
			first = false
		}

		trimmed := strings.TrimSpace(line)
		switch {
		case tooLong:
			unparsed++
			cov.RecordsRead++
			cov.Unmapped++
		case trimmed == "":
			// blank line
		case strings.HasPrefix(trimmed, "#"):
			lower := strings.ToLower(trimmed)
			switch {
			case strings.HasPrefix(lower, "#fields:"):
				rawFields := strings.Fields(trimmed[len("#fields:"):])
				fields = make([]string, len(rawFields))
				for i, name := range rawFields {
					fields[i] = strings.ToLower(name)
				}
			case strings.HasPrefix(lower, "#software:"):
				software = strings.TrimSpace(trimmed[len("#software:"):])
			case strings.HasPrefix(lower, "#time format:"):
				timeFormat = strings.TrimSpace(trimmed[len("#time format:"):])
			}
		case len(fields) == 0:
			unparsed++
			cov.RecordsRead++
			cov.Unmapped++
		default:
			text := strings.ToValidUTF8(trimmed, "\uFFFD")
			ev, ok := parseRow(text, fields, lineNo, sourceName, software, timeFormat, pc.TimeBasis)
			if !ok {
				unparsed++
				cov.RecordsRead++
				cov.Unmapped++
			} else {
				rawText := clip(text, maxRawBytes)
				batch.Events = append(batch.Events, ev)
				batch.Raw = append(batch.Raw, model.RawEvidence{
					SourceReference: ev.SourceReference,
					Raw:             rawText,
				})
				cov.RecordsRead++
				cov.Mapped++
				if ev.Timestamp.IsZero() {
					cov.Undated++
				}
				pending += len(rawText) + len(ev.ProcessPath)
				if len(batch.Events) >= batchEvents || pending >= batchByteLimit {
					if err := flush(); err != nil {
						return cov, err
					}
				}
			}
		}

		if readErr == io.EOF {
			break
		}
	}

	if err := flush(); err != nil {
		return cov, err
	}
	if unparsed > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("%d lines could not be parsed against the active #Fields directive", unparsed))
	}
	return cov, nil
}

func readLine(rd *bufio.Reader) (line string, tooLong bool, err error) {
	var b []byte
	for {
		chunk, isPrefix, e := rd.ReadLine()
		if len(b)+len(chunk) > maxLineBytes {
			tooLong = true
		} else if !tooLong {
			b = append(b, chunk...)
		}
		if e != nil {
			return string(b), tooLong, e
		}
		if !isPrefix {
			return string(b), tooLong, nil
		}
	}
}

// splitFirewallColumns splits a W3C firewall row according to fields.
// When the final field is "path" (Windows Server 2019/2022/2025), the process
// path may contain spaces (e.g. C:\Program Files\App\svc.exe), so we split
// the leading N-1 tokens by whitespace and preserve the rest verbatim as path.
func splitFirewallColumns(line string, fields []string) ([]string, bool) {
	n := len(fields)
	if n == 0 {
		return nil, false
	}
	if fields[n-1] != "path" {
		cols := strings.Fields(line)
		if len(cols) != n {
			return nil, false
		}
		return cols, true
	}

	cols := make([]string, 0, n)
	rest := strings.TrimSpace(line)
	for i := 0; i < n-1; i++ {
		if rest == "" {
			return nil, false
		}
		sp := strings.IndexAny(rest, " \t")
		if sp < 0 {
			return nil, false
		}
		cols = append(cols, rest[:sp])
		rest = strings.TrimLeft(rest[sp+1:], " \t")
	}
	if rest == "" {
		return nil, false
	}
	cols = append(cols, rest)
	return cols, true
}

func parseRow(line string, fields []string, lineNo int, source, software, timeFormat string, basis *parsers.TimeBasis) (model.Event, bool) {
	cols, ok := splitFirewallColumns(line, fields)
	if !ok {
		return model.Event{}, false
	}
	get := make(map[string]string, len(fields))
	for i, name := range fields {
		v := cols[i]
		if v == "-" {
			v = ""
		}
		get[name] = v
	}

	action := strings.ToUpper(get["action"])
	if action == "" {
		return model.Event{}, false
	}

	extra := map[string]string{
		"action":      action,
		"protocol":    strings.ToUpper(get["protocol"]),
		"source_ip":   get["src-ip"],
		"dest_ip":     get["dst-ip"],
		"source_port": get["src-port"],
		"dest_port":   get["dst-port"],
		"size":        get["size"],
		"tcp_flags":   get["tcpflags"],
		"tcp_syn":     get["tcpsyn"],
		"tcp_ack":     get["tcpack"],
		"tcp_win":     get["tcpwin"],
		"icmp_type":   get["icmptype"],
		"icmp_code":   get["icmpcode"],
		"info":        get["info"],
		"line_number": strconv.Itoa(lineNo),
	}
	if software != "" {
		extra["firewall_software"] = clip(software, 128)
	}
	if timeFormat != "" {
		extra["time_format_header"] = timeFormat
	}

	var ts time.Time
	d, t := get["date"], get["time"]
	if d != "" && t != "" {
		parsed, err := time.ParseInLocation("2006-01-02 15:04:05", d+" "+t, time.UTC)
		if err != nil {
			return model.Event{}, false
		}
		if strings.EqualFold(timeFormat, "UTC") {
			ts = parsed.UTC()
			extra["timestamp_known"] = "true"
			extra["timestamp_basis"] = "UTC (declared by #Time Format: UTC header)"
		} else {
			extra["local_time_recorded"] = d + " " + t
			if basis != nil {
				ts = parsed.Add(time.Duration(basis.ActiveBiasMinutes) * time.Minute).UTC()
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
			} else {
				extra["timestamp_known"] = "false"
				extra["timestamp_basis"] = "Windows Firewall log records local time without a time zone offset; kept in local_time_recorded without fabricating UTC"
			}
		}
	} else {
		extra["timestamp_known"] = "false"
		extra["timestamp_basis"] = "row omitted date or time column"
	}

	dstPort := 0
	if p, err := strconv.Atoi(get["dst-port"]); err == nil && p > 0 && p <= 65535 {
		dstPort = p
	}
	var pid int64
	if p, err := strconv.ParseInt(get["pid"], 10, 64); err == nil && p > 0 {
		pid = p
	}

	procPath := clip(get["path"], 1024)
	procName := ""
	if procPath != "" {
		procName = winBase(procPath)
	}

	for k, v := range extra {
		if v == "" {
			delete(extra, k)
		}
	}

	ev := model.Event{
		Timestamp:       ts,
		EventType:       model.EventFirewallConnection,
		ProcessName:     procName,
		ProcessPath:     procPath,
		PID:             pid,
		FilePath:        source,
		NetworkSource:   get["src-ip"],
		NetworkDest:     get["dst-ip"],
		NetworkDestPort: dstPort,
		ArtifactType:    model.ArtifactWindowsFirewallLog,
		Parser:          parserName,
		SourceReference: "line:" + strconv.Itoa(lineNo),
		Confidence:      0.95,
		Extra:           extra,
	}
	return ev, true
}

func winBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func utcOffsetText(biasMinutes int) string {
	off := -biasMinutes
	sign := "+"
	if off < 0 {
		sign, off = "-", -off
	}
	return fmt.Sprintf("UTC%s%02d:%02d", sign, off/60, off%60)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
