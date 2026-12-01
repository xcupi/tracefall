// Package awsvpcflow parses AWS VPC Flow Logs (versions 2 through 5) in
// default space-delimited, custom-header space-delimited, CSV, and
// gzip-compressed (.log.gz / .txt.gz / .csv.gz) exports.
//
// # Streaming and bounded memory
//
// Production AWS VPC Flow Logs can span tens or hundreds of megabytes per file.
// This parser implements parsers.StreamingParser, reads strictly line-by-line
// in bounded batches, caps decompressed input at 512 MiB and emitted events at
// 500,000, and preserves full ParseCoverage accounting (including NODATA and
// SKIPDATA rows counted in Unmapped so RecordsRead == Mapped + Unmapped).
package awsvpcflow

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName           = "awsvpcflow@1"
	maxSniffBytes        = 8 << 10   // 8 KiB decompressed prefix for sniffing
	maxDecompressedBytes = 512 << 20 // 512 MiB decompressed stream cap
	maxEvents            = 500_000
	maxLineBytes         = 16 << 10
	maxRawBytes          = 4 << 10
	batchEvents          = 256
	batchByteLimit       = 1 << 20

	claimNote = "AWS VPC Flow Log records observed IP-level flow metadata and security-group/NACL ACCEPT/REJECT decisions across an ENI; it does not capture payload content or prove host process identity."
)

// ErrNotVPCFlow indicates the file does not carry a recognized AWS VPC Flow Log header or v2 row.
var ErrNotVPCFlow = errors.New("awsvpcflow: unrecognized AWS VPC Flow Log format")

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

// New returns a new AWS VPC Flow Log parser.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactAWSVPCFlow }

// Detect matches AWS VPC Flow Log filenames with .log, .txt, .csv, or .gz extensions.
// Every name match is strictly verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	hasExt := strings.HasSuffix(base, ".log") ||
		strings.HasSuffix(base, ".txt") ||
		strings.HasSuffix(base, ".csv") ||
		strings.HasSuffix(base, ".log.gz") ||
		strings.HasSuffix(base, ".txt.gz") ||
		strings.HasSuffix(base, ".csv.gz")
	if !hasExt {
		return false
	}
	return strings.Contains(base, "vpcflow") ||
		strings.Contains(base, "vpc-flow") ||
		strings.Contains(base, "vpc_flow") ||
		strings.Contains(base, "flowlog") ||
		strings.Contains(base, "flow_log")
}

// DetectContent recognizes an AWS VPC Flow Log by its header or headerless v2 layout,
// transparently decompressing gzip prefixes up to 8 KiB.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeVPCFlow(header)
}

// ConfirmContent validates that a name-matched file carries an AWS VPC Flow Log header
// or headerless v2 record.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeVPCFlow(header)
}

func looksLikeVPCFlow(header []byte) bool {
	data := decompressPrefix(header, maxSniffBytes)
	if len(data) < 20 || bytes.IndexByte(data, 0x00) >= 0 {
		return false
	}
	text := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if _, _, ok := parseHeaderLine(line); ok {
			return true
		}
		return isHeaderlessV2Line(line)
	}
	return false
}

// decompressPrefix transparently inflates gzip data (including truncated sniff prefixes)
// up to maxBytes. Non-gzip input is returned sliced to at most maxBytes.
func decompressPrefix(data []byte, maxBytes int) []byte {
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil
		}
		defer zr.Close()
		var out bytes.Buffer
		buf := make([]byte, 1024)
		for out.Len() < maxBytes {
			toRead := maxBytes - out.Len()
			if toRead > len(buf) {
				toRead = len(buf)
			}
			n, rerr := zr.Read(buf[:toRead])
			if n > 0 {
				out.Write(buf[:n])
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
					break
				}
				return nil
			}
		}
		return out.Bytes()
	}
	if len(data) > maxBytes {
		return data[:maxBytes]
	}
	return data
}

func defaultV2Columns() map[string]int {
	return map[string]int{
		"version":      0,
		"account-id":   1,
		"interface-id": 2,
		"srcaddr":      3,
		"dstaddr":      4,
		"srcport":      5,
		"dstport":      6,
		"protocol":     7,
		"packets":      8,
		"bytes":        9,
		"start":        10,
		"end":          11,
		"action":       12,
		"log-status":   13,
	}
}

// parseHeaderLine checks whether line is an AWS VPC Flow Log column header
// (space- or comma-delimited) containing the required AWS VPC Flow fields.
func parseHeaderLine(line string) (map[string]int, bool, bool) {
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "{") {
		return nil, false, false
	}
	var tokens []string
	isCSV := false
	if strings.Contains(line, ",") {
		isCSV = true
		raw, err := parseCSVRow(line)
		if err != nil || len(raw) < 5 {
			return nil, false, false
		}
		tokens = raw
	} else {
		tokens = strings.Fields(line)
		if len(tokens) < 5 {
			return nil, false, false
		}
	}

	idx := make(map[string]int, len(tokens))
	for i, tok := range tokens {
		name := strings.ToLower(strings.TrimSpace(tok))
		if name == "" || !isHeaderToken(name) {
			return nil, false, false
		}
		if _, dup := idx[name]; !dup {
			idx[name] = i
		}
	}

	for _, req := range []string{"version", "account-id", "interface-id", "srcaddr", "dstaddr"} {
		if _, ok := idx[req]; !ok {
			return nil, false, false
		}
	}
	return idx, isCSV, true
}

func isHeaderToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// isHeaderlessV2Line strictly validates a 14-field space-separated AWS VPC Flow Log row.
func isHeaderlessV2Line(line string) bool {
	fields := strings.Fields(line)
	if len(fields) != 14 {
		return false
	}
	switch fields[0] {
	case "2", "3", "4", "5":
	default:
		return false
	}
	if fields[1] != "-" && !is12Digits(fields[1]) {
		return false
	}
	if !strings.HasPrefix(fields[2], "eni-") || len(fields[2]) <= 4 {
		return false
	}
	status := fields[13]
	if status != "OK" && status != "NODATA" && status != "SKIPDATA" {
		return false
	}
	action := fields[12]
	if action == "ACCEPT" || action == "REJECT" {
		return true
	}
	// Real AWS NODATA/SKIPDATA rows carry "-" in the action column and valid Unix epochs in start/end.
	if action == "-" && (status == "NODATA" || status == "SKIPDATA") {
		_, err1 := strconv.ParseInt(fields[10], 10, 64)
		_, err2 := strconv.ParseInt(fields[11], 10, 64)
		return err1 == nil && err2 == nil
	}
	return false
}

func is12Digits(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < 12; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseCSVRow(line string) ([]string, error) {
	cr := csv.NewReader(strings.NewReader(line))
	cr.FieldsPerRecord = -1
	return cr.Read()
}

// Parse reads an AWS VPC Flow Log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads an AWS VPC Flow Log file with optional collection context.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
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

// ParseStream streams an AWS VPC Flow Log (plain text, CSV, or gzip-compressed)
// line-by-line in bounded batches while maintaining exact ParseCoverage accounting.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	cov := &model.ParseCoverage{}
	if sink == nil {
		return cov, errors.New("awsvpcflow: nil record sink")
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

	peekRd := bufio.NewReaderSize(f, 64<<10)
	magic, _ := peekRd.Peek(2)
	var stream io.Reader = peekRd
	var gz *gzip.Reader
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err = gzip.NewReader(peekRd)
		if err != nil {
			cov.RecordsFailed++
			return cov, fmt.Errorf("awsvpcflow: invalid gzip header: %w", err)
		}
		defer gz.Close()
		stream = gz
	}

	lr := &io.LimitedReader{R: stream, N: maxDecompressedBytes + 1}
	rd := bufio.NewReaderSize(lr, 64<<10)

	var (
		batch       parsers.ParseResult
		pending     int
		colIdx      map[string]int
		isCSV       bool
		initialized bool
		lineNo      int
		first       = true
		nodataCount int
		unparsed    int
	)

	flush := func() error {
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
		if lr.N <= 0 {
			_ = flush()
			cov.LimitReached = true
			return cov, fmt.Errorf("awsvpcflow: decompressed stream exceeds %d bytes", maxDecompressedBytes)
		}

		lineNo++
		if first {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
			first = false
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" && !tooLong {
			if readErr == io.EOF {
				break
			}
			continue
		}

		if tooLong {
			if !initialized {
				cov.RecordsFailed++
				return cov, ErrNotVPCFlow
			}
			unparsed++
			cov.RecordsRead++
			cov.Unmapped++
			if readErr == io.EOF {
				break
			}
			continue
		}

		if !initialized {
			if hdr, csvMode, ok := parseHeaderLine(trimmed); ok {
				colIdx = hdr
				isCSV = csvMode
				initialized = true
				if readErr == io.EOF {
					break
				}
				continue
			}
			if isHeaderlessV2Line(trimmed) {
				colIdx = defaultV2Columns()
				isCSV = false
				initialized = true
			} else {
				cov.RecordsFailed++
				return cov, ErrNotVPCFlow
			}
		} else if hdr, csvMode, ok := parseHeaderLine(trimmed); ok {
			// Repeated header row in concatenated VPC Flow Log exports.
			colIdx = hdr
			isCSV = csvMode
			if readErr == io.EOF {
				break
			}
			continue
		}

		text := strings.ToValidUTF8(trimmed, "\uFFFD")
		ev, status, ok := parseFlowRow(text, colIdx, isCSV, lineNo, sourceName)
		if status == rowSkippedNoData {
			nodataCount++
			cov.RecordsRead++
			cov.Unmapped++
		} else if !ok {
			unparsed++
			cov.RecordsRead++
			cov.Unmapped++
		} else {
			if cov.Mapped >= maxEvents {
				if err := flush(); err != nil {
					return cov, err
				}
				cov.LimitReached = true
				return cov, fmt.Errorf("awsvpcflow: exceeded %d event cap", maxEvents)
			}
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
			pending += len(rawText) + len(ev.Host) + len(ev.NetworkSource) + len(ev.NetworkDest)
			if len(batch.Events) >= batchEvents || pending >= batchByteLimit {
				if err := flush(); err != nil {
					return cov, err
				}
			}
		}

		if readErr == io.EOF {
			break
		}
	}

	if !initialized {
		cov.RecordsFailed++
		return cov, ErrNotVPCFlow
	}
	if lr.N <= 0 {
		_ = flush()
		cov.LimitReached = true
		return cov, fmt.Errorf("awsvpcflow: decompressed stream exceeds %d bytes", maxDecompressedBytes)
	}
	if err := flush(); err != nil {
		return cov, err
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			cov.RecordsFailed++
			return cov, fmt.Errorf("awsvpcflow: gzip stream close failed: %w", err)
		}
	}

	if nodataCount > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("skipped %d NODATA/SKIPDATA VPC flow log rows", nodataCount))
	}
	if unparsed > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("%d lines could not be mapped to valid VPC flow records", unparsed))
	}
	return cov, nil
}

type rowStatus uint8

const (
	rowOK rowStatus = iota
	rowSkippedNoData
	rowMalformed
)

func parseFlowRow(line string, colIdx map[string]int, isCSV bool, lineNo int, source string) (model.Event, rowStatus, bool) {
	var cols []string
	if isCSV {
		parsed, err := parseCSVRow(line)
		if err != nil {
			return model.Event{}, rowMalformed, false
		}
		cols = parsed
	} else {
		cols = strings.Fields(line)
	}
	if len(cols) < 5 {
		return model.Event{}, rowMalformed, false
	}

	get := func(name string) string {
		i, ok := colIdx[name]
		if !ok || i >= len(cols) {
			return ""
		}
		v := strings.TrimSpace(cols[i])
		if v == "-" {
			return ""
		}
		return v
	}

	logStatus := strings.ToUpper(get("log-status"))
	if logStatus == "NODATA" || logStatus == "SKIPDATA" {
		return model.Event{}, rowSkippedNoData, false
	}

	srcIP := get("srcaddr")
	dstIP := get("dstaddr")
	if srcIP == "" || dstIP == "" {
		return model.Event{}, rowMalformed, false
	}

	srcPort := get("srcport")
	dstPort := get("dstport")
	dstPortNum := 0
	if dstPort != "" {
		if p, err := strconv.Atoi(dstPort); err == nil && p > 0 && p <= 65535 {
			dstPortNum = p
		}
	}

	var ts time.Time
	if startStr := get("start"); startStr != "" {
		if sec, err := strconv.ParseInt(startStr, 10, 64); err == nil && sec > 0 {
			ts = time.Unix(sec, 0).UTC()
		}
	}

	ifaceID := get("interface-id")
	proto := mapProtocol(get("protocol"))
	action := strings.ToUpper(get("action"))

	extra := map[string]string{
		"cloud_provider":   "aws",
		"vpc_flow_version": get("version"),
		"account_id":       get("account-id"),
		"interface_id":     ifaceID,
		"src_ip":           srcIP,
		"src_port":         srcPort,
		"dst_ip":           dstIP,
		"dst_port":         dstPort,
		"protocol":         proto,
		"packets":          get("packets"),
		"bytes":            get("bytes"),
		"action":           action,
		"log_status":       logStatus,
		"flow_direction":   strings.ToLower(get("flow-direction")),
		"vpc_id":           get("vpc-id"),
		"subnet_id":        get("subnet-id"),
		"instance_id":      get("instance-id"),
		"claim_note":       claimNote,
	}
	if endStr := get("end"); endStr != "" {
		if sec, err := strconv.ParseInt(endStr, 10, 64); err == nil && sec > 0 {
			extra["end_utc"] = time.Unix(sec, 0).UTC().Format(time.RFC3339)
		}
	}
	if flags := get("tcp-flags"); flags != "" {
		extra["tcp_flags"] = flags
	}
	if region := get("region"); region != "" {
		extra["aws_region"] = region
	}
	if az := get("az-id"); az != "" {
		extra["az_id"] = az
	}
	for k, v := range extra {
		if v == "" {
			delete(extra, k)
		}
	}

	ev := model.Event{
		Timestamp:       ts,
		EventType:       model.EventNetworkConnection,
		Provider:        "AWS-VPC-Flow",
		Host:            ifaceID,
		FilePath:        source,
		NetworkSource:   formatEndpoint(srcIP, srcPort),
		NetworkDest:     formatEndpoint(dstIP, dstPort),
		NetworkDestPort: dstPortNum,
		ArtifactType:    model.ArtifactAWSVPCFlow,
		SourceReference: "line:" + strconv.Itoa(lineNo),
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}
	return ev, rowOK, true
}

func formatEndpoint(ip, port string) string {
	if port == "" {
		return ip
	}
	if strings.Contains(ip, ":") {
		return net.JoinHostPort(ip, port)
	}
	return ip + ":" + port
}

func mapProtocol(p string) string {
	p = strings.TrimSpace(strings.ToUpper(p))
	switch p {
	case "6", "TCP":
		return "TCP"
	case "17", "UDP":
		return "UDP"
	case "1", "ICMP":
		return "ICMP"
	case "58", "ICMPV6", "ICMP6":
		return "ICMPv6"
	default:
		return p
	}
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

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
