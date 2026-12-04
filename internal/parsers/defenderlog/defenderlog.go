// Package defenderlog parses Windows Defender antimalware support logs
// (MPLog-*.log) in both UTF-8 and UTF-16LE encodings, extracting high-signal
// forensic indicators including SDN cloud hash queries, behavior-monitoring
// sideload alerts, malware detections, and process-taint / AMSI / trust-check
// telemetry.
package defenderlog

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	// ParserName identifies this parser and version.
	ParserName = "defenderlog@1"
	// ArtifactTypeWindowsDefenderMPLog is the artifact type emitted by this parser.
	ArtifactTypeWindowsDefenderMPLog = "windows_defender_mplog"

	// EventDefenderSDNQuery is emitted for Defender SDN cloud lookup lines
	// carrying the queried file path alongside its SHA-1 and SHA-256 hashes.
	EventDefenderSDNQuery = "defender_sdn_query"

	maxFileBytes = 512 << 20 // 512 MiB
	maxEvents    = 100_000
	maxFieldLen  = 2048
)

var (
	reFileName = regexp.MustCompile(`(?i)^mplog-[0-9][0-9a-z_-]*\.log$`)
	rePrefix   = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)\s+(.*)$`)

	// SDN:Issuing SDN query for <path> (sha1=<hex>, sha2=<hex>)
	reSDNQuery = regexp.MustCompile(`(?i)SDN\s*:\s*Issuing SDN query for\s+(.+?)\s*\(\s*sha1\s*=\s*([0-9a-f]{40})\s*,\s*sha2(?:56)?\s*=\s*([0-9a-f]{64})[^)]*\)`)
	// Fallback SDN query with single hash or different order.
	reSDNPath = regexp.MustCompile(`(?i)SDN\s*:\s*Issuing SDN query for\s+([^\s(]+)`)
	reSHA1    = regexp.MustCompile(`(?i)\bsha1\s*=\s*([0-9a-f]{40})\b`)
	reSHA256  = regexp.MustCompile(`(?i)\bsha2(?:56)?\s*=\s*([0-9a-f]{64})\b`)

	// BM_IsPotentialSideLoad
	reSideLoadPath = regexp.MustCompile(`(?i)([A-Za-z]:\\[^\s,)"'<>|]+|\\Device\\HarddiskVolume\d+\\[^\s,)"'<>|]+)`)
	rePID          = regexp.MustCompile(`(?i)\b(?:pid|processid)\s*[:=]\s*(\d+)`)

	// Infected file found
	reInfected = regexp.MustCompile(`(?i)Infected file found\s*[:\-]?\s*(.+)$`)

	// DETECTIONEVENT <source> <threat> <resource>
	reDetectionEvent = regexp.MustCompile(`^DETECTIONEVENT\s+(\S+)\s+(\S+)\s+(.+)$`)
	reThreatName     = regexp.MustCompile(`(?i)\bThreatName\s*[:=]\s*([^\s,;]+)`)
	reResourcePath   = regexp.MustCompile(`(?i)\b(?:file|path|resource)\s*[:=]\s*([^\s,;]+)`)
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// and parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

// New returns a new Windows Defender MPLog parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return ParserName }
func (Parser) ArtifactType() string { return ArtifactTypeWindowsDefenderMPLog }

// Detect matches Windows Defender MPLog-*.log filenames.
func (Parser) Detect(relPath string) bool {
	base := filepath.Base(strings.ReplaceAll(relPath, `\`, "/"))
	return reFileName.MatchString(base)
}

// ConfirmContent validates that the header begins with a Defender MPLog
// timestamp prefix (supporting both UTF-8 and UTF-16LE encodings).
func (Parser) ConfirmContent(header []byte) bool {
	text := decodeHeaderText(header)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if rePrefix.MatchString(line) || strings.Contains(line, "SDN:Issuing SDN query") || strings.Contains(line, "BM_IsPotentialSideLoad") {
			return true
		}
		return false
	}
	return false
}

// Parse parses a Defender MPLog file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext streams a Defender MPLog-*.log file (UTF-8 or UTF-16LE)
// and emits normalized forensic events for SDN queries, sideload checks,
// detections, and process-taint / AMSI / trust-check records.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("defenderlog: file exceeds %d bytes", maxFileBytes)
	}
	cov := &model.ParseCoverage{}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: cov}, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = filepath.Base(absPath)
	}

	r, err := openDecodedTextReader(f)
	if err != nil {
		return parsers.ParseResult{Coverage: cov}, err
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var res parsers.ParseResult
	res.Coverage = cov
	lineNo := 0
	for sc.Scan() {
		lineNo++
		cov.RecordsRead++
		line := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if line == "" {
			cov.Unmapped++
			continue
		}
		if len(res.Events) >= maxEvents {
			cov.LimitReached = true
			cov.Unmapped++
			continue
		}

		ev, ok := parseLine(line, lineNo, evPath)
		if !ok {
			cov.Unmapped++
			continue
		}

		rawObj, _ := json.Marshal(map[string]any{
			"source": evPath,
			"line":   lineNo,
			"raw":    clip(line, 4096),
		})
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ev.SourceReference,
			Raw:             string(rawObj),
		})
		cov.Mapped++
		if ev.Timestamp.IsZero() {
			cov.Undated++
		}
	}
	if err := sc.Err(); err != nil {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, err
	}
	return res, nil
}

func parseLine(line string, lineNo int, evPath string) (model.Event, bool) {
	ts := time.Time{}
	rawStamp := ""
	body := line
	if m := rePrefix.FindStringSubmatch(line); m != nil {
		rawStamp = m[1]
		body = strings.TrimSpace(m[2])
		ts = parseTimestamp(rawStamp)
	}

	low := strings.ToLower(body)
	ref := fmt.Sprintf("line:%d", lineNo)

	// 1. SDN:Issuing SDN query for <path> (sha1=<...>, sha2=<...>)
	if strings.Contains(low, "issuing sdn query for") {
		var filePath, sha1Val, sha256Val string
		if m := reSDNQuery.FindStringSubmatch(body); m != nil {
			filePath = cleanWinPath(m[1])
			sha1Val = strings.ToLower(m[2])
			sha256Val = strings.ToLower(m[3])
		} else {
			if pm := reSDNPath.FindStringSubmatch(body); pm != nil {
				filePath = cleanWinPath(pm[1])
			}
			if sm := reSHA1.FindStringSubmatch(body); sm != nil {
				sha1Val = strings.ToLower(sm[1])
			}
			if sm := reSHA256.FindStringSubmatch(body); sm != nil {
				sha256Val = strings.ToLower(sm[1])
			}
		}
		if filePath == "" && sha1Val == "" && sha256Val == "" {
			return model.Event{}, false
		}
		extra := map[string]string{
			"category":  "sdn_query",
			"file_path": filePath,
			"source":    evPath,
		}
		setExtra(extra, "sha1", sha1Val)
		setExtra(extra, "sha256", sha256Val)
		setExtra(extra, "recorded_timestamp", rawStamp)
		return model.Event{
			Timestamp:       ts,
			EventType:       EventDefenderSDNQuery,
			Provider:        "Windows-Defender-MPLog",
			FilePath:        filePath,
			ProcessName:     normalize.ProcessName(filePath),
			ArtifactType:    ArtifactTypeWindowsDefenderMPLog,
			SourceReference: ref,
			Parser:          ParserName,
			Confidence:      0.95,
			Extra:           extra,
		}, true
	}

	// 2. BM_IsPotentialSideLoad
	if strings.Contains(body, "BM_IsPotentialSideLoad") || strings.Contains(low, "bm_ispotentialsideload") {
		fp := extractFirstPath(body)
		pid := extractPID(body)
		extra := map[string]string{
			"category":           "bm_potential_sideload",
			"indicator":          "BM_IsPotentialSideLoad",
			"message":            clip(body, maxFieldLen),
			"recorded_timestamp": rawStamp,
		}
		setExtra(extra, "file_path", fp)
		return model.Event{
			Timestamp:       ts,
			EventType:       model.EventAntimalwareDetection,
			Provider:        "Windows-Defender-MPLog",
			FilePath:        fp,
			ProcessName:     normalize.ProcessName(fp),
			PID:             pid,
			ArtifactType:    ArtifactTypeWindowsDefenderMPLog,
			SourceReference: ref,
			Parser:          ParserName,
			Confidence:      0.9,
			Extra:           extra,
		}, true
	}

	// 3. Infected file found
	if m := reInfected.FindStringSubmatch(body); m != nil {
		detail := strings.TrimSpace(m[1])
		fp := extractFirstPath(detail)
		threat := extractThreatName(body)
		extra := map[string]string{
			"category":           "infected_file",
			"message":            clip(body, maxFieldLen),
			"recorded_timestamp": rawStamp,
		}
		setExtra(extra, "file_path", fp)
		setExtra(extra, "threat_name", threat)
		return model.Event{
			Timestamp:       ts,
			EventType:       model.EventAntimalwareDetection,
			Provider:        "Windows-Defender-MPLog",
			FilePath:        fp,
			ArtifactType:    ArtifactTypeWindowsDefenderMPLog,
			SourceReference: ref,
			Parser:          ParserName,
			Confidence:      0.95,
			Extra:           extra,
		}, true
	}

	// 4. DETECTIONEVENT / DETECTION / ThreatName
	if m := reDetectionEvent.FindStringSubmatch(body); m != nil {
		source := m[1]
		threat := m[2]
		resource := strings.TrimSpace(m[3])
		fp := cleanWinPath(strings.TrimPrefix(strings.TrimPrefix(resource, "file:_"), "file:"))
		extra := map[string]string{
			"category":           "detection",
			"detection_source":   source,
			"threat_name":        threat,
			"resource":           clip(resource, maxFieldLen),
			"recorded_timestamp": rawStamp,
		}
		setExtra(extra, "file_path", fp)
		return model.Event{
			Timestamp:       ts,
			EventType:       model.EventAntimalwareDetection,
			Provider:        "Windows-Defender-MPLog",
			FilePath:        fp,
			ArtifactType:    ArtifactTypeWindowsDefenderMPLog,
			SourceReference: ref,
			Parser:          ParserName,
			Confidence:      0.95,
			Extra:           extra,
		}, true
	}

	// 5. Process-taint / AMSI / trust-check findings (checked before generic
	// ThreatName fallback so AMSI/taint detections keep their specific category).
	category := ""
	switch {
	case strings.Contains(low, "processtaint") || strings.Contains(low, "process taint") || strings.Contains(low, "tainted process") || strings.Contains(low, "bm_taint"):
		category = "process_taint"
	case strings.Contains(low, "amsi") && (strings.Contains(low, "detect") || strings.Contains(low, "threat") || strings.Contains(low, "block") || strings.Contains(low, "suspicious") || strings.Contains(low, "malicious") || strings.Contains(low, "scan")):
		category = "amsi"
	case strings.Contains(low, "trustcheck") || strings.Contains(low, "trust check") || strings.Contains(low, "istrusted") || strings.Contains(low, "untrusted"):
		category = "trust_check"
	}
	if category != "" {
		fp := extractFirstPath(body)
		pid := extractPID(body)
		threat := extractThreatName(body)
		extra := map[string]string{
			"category":           category,
			"message":            clip(body, maxFieldLen),
			"recorded_timestamp": rawStamp,
		}
		setExtra(extra, "file_path", fp)
		setExtra(extra, "threat_name", threat)
		if sm := reSHA1.FindStringSubmatch(body); sm != nil {
			extra["sha1"] = strings.ToLower(sm[1])
		}
		if sm := reSHA256.FindStringSubmatch(body); sm != nil {
			extra["sha256"] = strings.ToLower(sm[1])
		}
		return model.Event{
			Timestamp:       ts,
			EventType:       model.EventAntimalwareDetection,
			Provider:        "Windows-Defender-MPLog",
			FilePath:        fp,
			ProcessName:     normalize.ProcessName(fp),
			PID:             pid,
			ArtifactType:    ArtifactTypeWindowsDefenderMPLog,
			SourceReference: ref,
			Parser:          ParserName,
			Confidence:      0.85,
			Extra:           extra,
		}, true
	}

	if strings.Contains(body, "DETECTION") || strings.Contains(low, "threatname") {
		threat := extractThreatName(body)
		fp := extractFirstPath(body)
		if fp == "" {
			if rm := reResourcePath.FindStringSubmatch(body); rm != nil {
				fp = cleanWinPath(rm[1])
			}
		}
		extra := map[string]string{
			"category":           "detection",
			"message":            clip(body, maxFieldLen),
			"recorded_timestamp": rawStamp,
		}
		setExtra(extra, "threat_name", threat)
		setExtra(extra, "file_path", fp)
		return model.Event{
			Timestamp:       ts,
			EventType:       model.EventAntimalwareDetection,
			Provider:        "Windows-Defender-MPLog",
			FilePath:        fp,
			ArtifactType:    ArtifactTypeWindowsDefenderMPLog,
			SourceReference: ref,
			Parser:          ParserName,
			Confidence:      0.9,
			Extra:           extra,
		}, true
	}

	return model.Event{}, false
}

func extractFirstPath(s string) string {
	if m := reSideLoadPath.FindStringSubmatch(s); m != nil {
		return cleanWinPath(m[1])
	}
	return ""
}

func extractPID(s string) int64 {
	if m := rePID.FindStringSubmatch(s); m != nil {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		return n
	}
	return 0
}

func extractThreatName(s string) string {
	if m := reThreatName.FindStringSubmatch(s); m != nil {
		return strings.Trim(m[1], `"'`)
	}
	return ""
}

func cleanWinPath(p string) string {
	p = strings.TrimSpace(strings.Trim(p, `"'`))
	p = strings.TrimPrefix(p, `\\?\`)
	return p
}

func setExtra(m map[string]string, k, v string) {
	if s := strings.TrimSpace(v); s != "" {
		m[k] = s
	}
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func parseTimestamp(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// decodeHeaderText handles UTF-16LE (with or without BOM) and UTF-8 headers.
func decodeHeaderText(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		return decodeUTF16LE(b[2:])
	}
	if looksUTF16LE(b) {
		return decodeUTF16LE(b)
	}
	return strings.TrimPrefix(string(b), "\xef\xbb\xbf")
}

func looksUTF16LE(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	sample := b
	if len(sample) > 64 {
		sample = sample[:64]
	}
	oddZero := 0
	evenNonZero := 0
	pairs := len(sample) / 2
	for i := 0; i < pairs; i++ {
		if sample[2*i] != 0 {
			evenNonZero++
		}
		if sample[2*i+1] == 0 {
			oddZero++
		}
	}
	return pairs >= 4 && oddZero*4 >= pairs*3 && evenNonZero*4 >= pairs*3
}

func decodeUTF16LE(b []byte) string {
	n := len(b) &^ 1
	u := make([]uint16, 0, n/2)
	for i := 0; i < n; i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:i+2]))
	}
	return string(utf16.Decode(u))
}

// openDecodedTextReader detects UTF-16LE vs UTF-8 and returns a streaming
// UTF-8 io.Reader without loading an entire large log file into memory.
func openDecodedTextReader(f *os.File) (io.Reader, error) {
	br := bufio.NewReaderSize(f, 64*1024)
	head, err := br.Peek(64)
	if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
		return nil, err
	}
	if len(head) >= 2 && head[0] == 0xFF && head[1] == 0xFE {
		_, _ = br.Discard(2)
		return &utf16LEReader{r: br}, nil
	}
	if looksUTF16LE(head) {
		return &utf16LEReader{r: br}, nil
	}
	if len(head) >= 3 && head[0] == 0xEF && head[1] == 0xBB && head[2] == 0xBF {
		_, _ = br.Discard(3)
	}
	return br, nil
}

type utf16LEReader struct {
	r       io.Reader
	carry   []byte
	pending bytes.Buffer
	eof     bool
}

func (u *utf16LEReader) Read(p []byte) (int, error) {
	if u.pending.Len() > 0 {
		return u.pending.Read(p)
	}
	if u.eof {
		return 0, io.EOF
	}
	buf := make([]byte, 32*1024)
	n, err := u.r.Read(buf)
	if err == io.EOF {
		u.eof = true
	} else if err != nil {
		return 0, err
	}
	chunk := buf[:n]
	if len(u.carry) > 0 {
		chunk = append(u.carry, chunk...)
		u.carry = nil
	}
	if len(chunk)%2 != 0 {
		if !u.eof {
			u.carry = []byte{chunk[len(chunk)-1]}
		}
		chunk = chunk[:len(chunk)-1]
	}
	if len(chunk) > 0 {
		u.pending.WriteString(decodeUTF16LE(chunk))
	}
	if u.pending.Len() == 0 && u.eof {
		return 0, io.EOF
	}
	return u.pending.Read(p)
}
