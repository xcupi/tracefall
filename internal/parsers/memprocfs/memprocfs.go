// Package memprocfs parses MemProcFS (-forensic 1) forensic export files
// (findevil.txt, findevil.csv, process.csv, net.csv, services.csv, and
// timeline_all.csv) into Tracefall's shared memory event schema.
//
// Because generic CSV filenames such as process.csv, net.csv, services.csv,
// and timeline_all.csv also appear in exports from other endpoint tools
// (Velociraptor, KAPE, PowerShell), this parser strictly implements
// parsers.ContentConfirmer and only claims files whose leading header bytes
// match MemProcFS column signatures.
//
// Every command line, description, and free-text field is redacted with
// cmdsem.Redact before being stored in events or raw evidence, and every
// emitted event carries Extra["evidence_kind"] = "memory".
package memprocfs

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName = "memprocfs@1"

	maxFileBytes        = 256 << 20 // 256 MiB safety cap
	maxScanLineBytes    = 1 << 20   // 1 MiB per text line
	maxFindEvilEvents   = 10_000
	maxProcessEvents    = 20_000
	maxNetEvents        = 20_000
	maxServiceEvents    = 10_000
	maxTimelineEvents   = 5_000
	maxTimelineScanRows = 500_000

	maxFieldLen = 4096
	maxExtraLen = 2048
	maxRawLen   = 64 << 10
)

// ErrUnrecognizedMemProcFS is returned when a file does not match any
// supported MemProcFS forensic export schema.
var ErrUnrecognizedMemProcFS = errors.New("memprocfs: unrecognized or unsupported MemProcFS forensic export format")

type fileKind int

const (
	kindUnknown fileKind = iota
	kindFindEvilText
	kindFindEvilCSV
	kindProcessCSV
	kindNetCSV
	kindServicesCSV
	kindTimelineCSV
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentConfirmer, and parsers.ContentDetector.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContentDetector  = Parser{}
)

// New returns a MemProcFS forensic output parser.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactMemProcFS }

// Detect matches MemProcFS forensic export basenames (case-insensitive).
// Generic CSV basenames are always confirmed against header bytes via
// ConfirmContent so exports from other tools are never claimed.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	switch base {
	case "findevil.txt", "findevil.csv", "process.csv", "net.csv", "services.csv", "timeline_all.csv":
		return true
	}
	return false
}

// ConfirmContent strictly verifies that header bytes match one of the
// supported MemProcFS forensic output schemas.
func (Parser) ConfirmContent(header []byte) bool {
	return classifyContent(header) != kindUnknown
}

// DetectContent recognizes unambiguous MemProcFS forensic exports even when
// renamed: FindEvil text/CSV tables, MemProcFS process.csv carrying EPROCESS,
// and MemProcFS timeline_all.csv carrying Value32 + Value64.
func (Parser) DetectContent(header []byte) bool {
	kind, cols := classifyContentWithCols(header)
	switch kind {
	case kindFindEvilText, kindFindEvilCSV:
		return true
	case kindProcessCSV:
		return cols["pid"] && cols["ppid"] && cols["process"] && cols["eprocess"]
	case kindTimelineCSV:
		return cols["time"] && cols["type"] && cols["action"] && cols["pid"] &&
			cols["value32"] && cols["value64"] && cols["text"]
	default:
		return false
	}
}

func classifyContent(header []byte) fileKind {
	k, _ := classifyContentWithCols(header)
	return k
}

func classifyContentWithCols(header []byte) (fileKind, map[string]bool) {
	if len(header) == 0 || bytes.IndexByte(header, 0) >= 0 {
		return kindUnknown, nil
	}
	clean := stripUTF8BOM(header)
	lines := splitPreviewLines(string(clean), 8)
	if len(lines) == 0 {
		return kindUnknown, nil
	}

	if isFindEvilTextLines(lines) {
		return kindFindEvilText, nil
	}

	firstLine := ""
	for _, ln := range lines {
		if t := strings.TrimSpace(ln); t != "" {
			firstLine = t
			break
		}
	}
	if firstLine == "" || !strings.Contains(firstLine, ",") {
		return kindUnknown, nil
	}

	cols := parseCSVHeaderSet(firstLine)
	if len(cols) < 4 {
		return kindUnknown, nil
	}

	// 1. findevil.csv
	if cols["pid"] && cols["process"] && cols["type"] &&
		(cols["address"] || (cols["start"] && cols["end"])) {
		return kindFindEvilCSV, cols
	}

	// 2. process.csv
	if cols["pid"] && cols["ppid"] &&
		(cols["eprocess"] ||
			(cols["createtime"] && cols["userpath"]) ||
			(cols["cmdline"] && (cols["dtb"] || cols["peb"] || cols["wow64"]))) {
		return kindProcessCSV, cols
	}

	// 3. net.csv
	if cols["pid"] && cols["proto"] && cols["state"] &&
		(cols["srcaddr"] || cols["localaddr"]) &&
		(cols["dstaddr"] || cols["remoteaddr"]) {
		return kindNetCSV, cols
	}

	// 4. services.csv
	if (cols["ordinal"] || cols["servicename"]) &&
		cols["displayname"] &&
		(cols["imagepath"] || cols["binarypath"]) &&
		(cols["starttype"] || cols["state"]) &&
		(cols["pid"] || cols["object"]) {
		return kindServicesCSV, cols
	}

	// 5. timeline_all.csv
	if cols["time"] && cols["type"] && cols["action"] && cols["pid"] && cols["text"] {
		return kindTimelineCSV, cols
	}

	return kindUnknown, nil
}

func isFindEvilTextLines(lines []string) bool {
	for i, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		// Reject CSV lines from text-table matching.
		if strings.Count(trimmed, ",") >= 3 {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 4 {
			continue
		}
		seen := map[string]bool{}
		for _, f := range fields {
			seen[normCol(f)] = true
		}
		if !(seen["pid"] && seen["process"] && seen["type"] && (seen["address"] || (seen["start"] && seen["end"]))) {
			continue
		}
		if strings.HasPrefix(trimmed, "#") || seen["description"] || seen["end"] || seen["start"] {
			return true
		}
		if i+1 < len(lines) && isSeparatorLine(lines[i+1]) {
			return true
		}
	}
	return false
}

func isSeparatorLine(line string) bool {
	t := strings.TrimSpace(line)
	if len(t) < 8 {
		return false
	}
	for _, r := range t {
		if r != '=' && r != '-' && r != ' ' {
			return false
		}
	}
	return true
}

func stripUTF8BOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}

func splitPreviewLines(s string, maxLines int) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	parts := strings.Split(s, "\n")
	if len(parts) > maxLines {
		parts = parts[:maxLines]
	}
	return parts
}

func parseCSVHeaderSet(line string) map[string]bool {
	r := csv.NewReader(strings.NewReader(line))
	r.LazyQuotes = true
	r.FieldsPerRecord = -1
	rec, err := r.Read()
	if err != nil || len(rec) == 0 {
		return nil
	}
	cols := make(map[string]bool, len(rec))
	for _, c := range rec {
		if k := normCol(c); k != "" {
			cols[k] = true
		}
	}
	return cols
}

func normCol(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `"'`)
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == '-' || c == '_' || c == ' ' || c == '\t' {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Parse reads a single MemProcFS forensic export file without additional context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads a MemProcFS forensic export file and normalizes its
// records into Tracefall's shared memory event schema.
func (p Parser) ParseWithContext(absPath string, _ parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("memprocfs: file is %d bytes, exceeding the %d byte safety limit", st.Size(), maxFileBytes)
	}

	hdrBuf := make([]byte, 2048)
	n, err := io.ReadFull(f, hdrBuf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return parsers.ParseResult{}, err
	}
	hdrBuf = hdrBuf[:n]
	kind := classifyContent(hdrBuf)
	if kind == kindUnknown {
		return parsers.ParseResult{}, ErrUnrecognizedMemProcFS
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return parsers.ParseResult{}, err
	}

	// Skip UTF-8 BOM if present at byte 0.
	if len(hdrBuf) >= 3 && hdrBuf[0] == 0xEF && hdrBuf[1] == 0xBB && hdrBuf[2] == 0xBF {
		if _, err := f.Seek(3, io.SeekStart); err != nil {
			return parsers.ParseResult{}, err
		}
	}

	switch kind {
	case kindFindEvilText:
		return parseFindEvilText(f)
	case kindFindEvilCSV:
		return parseFindEvilCSV(f)
	case kindProcessCSV:
		return parseProcessCSV(f)
	case kindNetCSV:
		return parseNetCSV(f)
	case kindServicesCSV:
		return parseServicesCSV(f)
	case kindTimelineCSV:
		return parseTimelineCSV(f)
	default:
		return parsers.ParseResult{}, ErrUnrecognizedMemProcFS
	}
}

// ---- FindEvil (findevil.txt & findevil.csv) ----

const findEvilClaimNote = "MemProcFS FindEvil heuristic or YARA detection recorded from volatile memory at acquisition; verify against loaded modules and process provenance."

func parseFindEvilText(r io.Reader) (parsers.ParseResult, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), maxScanLineBytes)

	var (
		out         parsers.ParseResult
		notes       []string
		lineNum     int
		recordsRead int
		unmapped    int
		hasHeader   bool
		hasIndex    bool
		hasEnd      bool
		omitted     int
	)

	for scanner.Scan() {
		lineNum++
		rawLine := scanner.Text()
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || isSeparatorLine(trimmed) {
			continue
		}

		// Detect header line.
		if !hasHeader && isFindEvilHeaderLine(trimmed) {
			hasHeader = true
			fields := strings.Fields(trimmed)
			if len(fields) > 0 && (fields[0] == "#" || normCol(fields[0]) == "index" || normCol(fields[0]) == "id") {
				hasIndex = true
			}
			for _, f := range fields {
				if normCol(f) == "end" || normCol(f) == "endaddress" {
					hasEnd = true
				}
			}
			continue
		}

		// Skip comment or banner lines before/within the table.
		if strings.HasPrefix(trimmed, "#") || isFindEvilHeaderLine(trimmed) {
			continue
		}

		row, ok := parseFindEvilTextRow(rawLine, hasIndex, hasEnd)
		if !ok {
			if hasHeader {
				unmapped++
			}
			continue
		}
		recordsRead++
		if len(out.Events) >= maxFindEvilEvents {
			omitted++
			continue
		}

		ev, raw := buildFindEvilEvent(row, fmt.Sprintf("memprocfs:findevil:line:%d", lineNum))
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, raw)
	}
	if err := scanner.Err(); err != nil {
		return parsers.ParseResult{}, err
	}
	if omitted > 0 {
		notes = append(notes, fmt.Sprintf("capped FindEvil output at %d events (%d additional hits omitted)", maxFindEvilEvents, omitted))
	}
	out.Coverage = buildCoverage(recordsRead, out.Events, unmapped+omitted, notes)
	return out, nil
}

func isFindEvilHeaderLine(trimmed string) bool {
	fields := strings.Fields(trimmed)
	if len(fields) < 4 {
		return false
	}
	seen := map[string]bool{}
	for _, f := range fields {
		seen[normCol(f)] = true
	}
	return seen["pid"] && seen["process"] && seen["type"] && (seen["address"] || (seen["start"] && seen["end"]))
}

type findEvilRow struct {
	PID         int64
	Process     string
	Type        string
	Address     string
	EndAddress  string
	Description string
	Timestamp   time.Time
}

func parseFindEvilTextRow(line string, headerHasIndex, headerHasEnd bool) (findEvilRow, bool) {
	spans := fieldSpans(line)
	if len(spans) < 4 {
		return findEvilRow{}, false
	}

	idx := 0
	// Determine whether token 0 is a row index or directly the PID.
	firstPID, firstIsInt := parseNonNegInt(spans[0].text)
	if !firstIsInt {
		return findEvilRow{}, false
	}

	var pid int64
	if headerHasIndex && len(spans) >= 5 {
		if secondPID, secondIsInt := parseNonNegInt(spans[1].text); secondIsInt {
			idx = 1
			pid = secondPID
		} else {
			pid = firstPID
		}
	} else if !headerHasIndex && len(spans) >= 5 {
		// Even if header lacked '#', handle numbered rows when token 0 and 1 are both integers
		// and token 2 is a process name (not an integer).
		if secondPID, secondIsInt := parseNonNegInt(spans[1].text); secondIsInt && !isAllDigits(spans[2].text) {
			idx = 1
			pid = secondPID
		} else {
			pid = firstPID
		}
	} else {
		pid = firstPID
	}

	if len(spans) < idx+4 {
		return findEvilRow{}, false
	}

	procName := spans[idx+1].text
	feType := spans[idx+2].text
	addr := spans[idx+3].text

	var endAddr string
	descStartSpan := idx + 4
	if len(spans) > idx+4 {
		cand := spans[idx+4].text
		if headerHasEnd || looksLikeHexAddr(cand) {
			endAddr = cand
			descStartSpan = idx + 5
		}
	}

	var desc string
	if len(spans) > descStartSpan {
		desc = strings.TrimSpace(line[spans[descStartSpan].start:])
	}

	return findEvilRow{
		PID:         pid,
		Process:     procName,
		Type:        feType,
		Address:     addr,
		EndAddress:  endAddr,
		Description: desc,
	}, true
}

type tokenSpan struct {
	text  string
	start int
	end   int
}

func fieldSpans(s string) []tokenSpan {
	var out []tokenSpan
	i := 0
	for i < len(s) {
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
		out = append(out, tokenSpan{text: s[start:i], start: start, end: i})
	}
	return out
}

func parseFindEvilCSV(r io.Reader) (parsers.ParseResult, error) {
	cr := newCSVReader(r)
	header, err := cr.Read()
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("memprocfs: reading findevil.csv header: %w", err)
	}
	idx := mapHeaderIndices(header)

	var (
		out         parsers.ParseResult
		notes       []string
		rowNum      int
		recordsRead int
		unmapped    int
		omitted     int
	)

	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			unmapped++
			continue
		}
		rowNum++
		if isBlankRow(rec) {
			continue
		}

		pid, ok := parseNonNegInt(colAny(rec, idx, "pid"))
		if !ok {
			unmapped++
			continue
		}
		feType := colAny(rec, idx, "type", "findeviltype")
		if feType == "" {
			unmapped++
			continue
		}

		recordsRead++
		if len(out.Events) >= maxFindEvilEvents {
			omitted++
			continue
		}

		ts, _ := parseTimestamp(colAny(rec, idx, "time", "timestamp"))
		row := findEvilRow{
			PID:         pid,
			Process:     colAny(rec, idx, "process", "processname", "name"),
			Type:        feType,
			Address:     colAny(rec, idx, "address", "start", "startaddress"),
			EndAddress:  colAny(rec, idx, "end", "endaddress"),
			Description: colAny(rec, idx, "description", "desc", "details", "text"),
			Timestamp:   ts,
		}
		ev, raw := buildFindEvilEvent(row, fmt.Sprintf("memprocfs:findevil:row:%d", rowNum))
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, raw)
	}

	if omitted > 0 {
		notes = append(notes, fmt.Sprintf("capped FindEvil output at %d events (%d additional hits omitted)", maxFindEvilEvents, omitted))
	}
	out.Coverage = buildCoverage(recordsRead, out.Events, unmapped+omitted, notes)
	return out, nil
}

func buildFindEvilEvent(row findEvilRow, sourceRef string) (model.Event, model.RawEvidence) {
	feType := strings.ToUpper(strings.TrimSpace(row.Type))
	proc := clip(strings.TrimSpace(row.Process), 256)
	addr := normHexAddr(row.Address)
	endAddr := normHexAddr(row.EndAddress)
	desc := clip(cmdsem.Redact(strings.TrimSpace(row.Description)), maxExtraLen)

	var ruleName string
	if feType == "YARA_HIT" || strings.HasPrefix(feType, "YARA") {
		ruleName = clip(extractYaraRuleName(desc), 256)
	}

	extra := map[string]string{
		"evidence_kind": "memory",
		"pid":           strconv.FormatInt(row.PID, 10),
		"process":       proc,
		"findevil_type": feType,
		"address":       addr,
		"memory_source": "memprocfs.findevil",
		"claim_note":    findEvilClaimNote,
	}
	if endAddr != "" {
		extra["end_address"] = endAddr
	}
	if desc != "" {
		extra["description"] = desc
	}
	if ruleName != "" {
		extra["rule_name"] = ruleName
	}

	ev := model.Event{
		Timestamp:       row.Timestamp,
		EventType:       model.EventMemoryFindEvilHit,
		PID:             row.PID,
		ProcessName:     proc,
		ArtifactType:    model.ArtifactMemProcFS,
		Parser:          parserName,
		SourceReference: sourceRef,
		Confidence:      0.8,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"source":        "memprocfs.findevil",
		"pid":           row.PID,
		"process":       proc,
		"findevil_type": feType,
		"address":       addr,
		"end_address":   endAddr,
		"description":   desc,
		"rule_name":     ruleName,
	}
	return ev, model.RawEvidence{SourceReference: sourceRef, Raw: marshalRaw(rawObj)}
}

func extractYaraRuleName(desc string) string {
	fields := strings.Fields(desc)
	for _, f := range fields {
		lower := strings.ToLower(f)
		if strings.HasPrefix(lower, "rule=") {
			return cleanRuleToken(f[len("rule="):])
		}
		if strings.HasPrefix(lower, "rule:") {
			return cleanRuleToken(f[len("rule:"):])
		}
	}
	if len(fields) == 0 {
		return ""
	}
	return cleanRuleToken(fields[0])
}

func cleanRuleToken(s string) string {
	s = strings.Trim(s, `"'[](),;:`)
	return strings.TrimSpace(s)
}

// ---- process.csv ----

func parseProcessCSV(r io.Reader) (parsers.ParseResult, error) {
	cr := newCSVReader(r)
	header, err := cr.Read()
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("memprocfs: reading process.csv header: %w", err)
	}
	idx := mapHeaderIndices(header)

	var (
		out         parsers.ParseResult
		notes       []string
		rowNum      int
		recordsRead int
		unmapped    int
		omitted     int
	)

	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			unmapped++
			continue
		}
		rowNum++
		if isBlankRow(rec) {
			continue
		}

		pid, ok := parseNonNegInt(colAny(rec, idx, "pid"))
		if !ok {
			unmapped++
			continue
		}
		recordsRead++
		if len(out.Events) >= maxProcessEvents {
			omitted++
			continue
		}

		ppid, _ := parseNonNegInt(colAny(rec, idx, "ppid"))
		procName := clip(colAny(rec, idx, "process", "name", "imagefilename"), 256)
		createRaw := colAny(rec, idx, "createtime", "created")
		createTS, hasCreate := parseTimestamp(createRaw)
		exitRaw := colAny(rec, idx, "exittime", "exited")
		var exitStr string
		if et, ok := parseTimestamp(exitRaw); ok {
			exitStr = et.Format(time.RFC3339)
		} else if !isPlaceholder(exitRaw) {
			exitStr = clip(exitRaw, 64)
		}

		user := clip(colAny(rec, idx, "user", "username"), 256)
		sid := clip(colAny(rec, idx, "sid"), 256)
		if user == "" && sid != "" {
			user = sid
		}

		cmdLine := clip(cmdsem.Redact(colAny(rec, idx, "cmdline", "commandline")), maxFieldLen)
		fullPath := clip(colAny(rec, idx, "fullpath", "path"), maxFieldLen)
		userPath := clip(colAny(rec, idx, "userpath"), maxFieldLen)
		procPath := fullPath
		if procPath == "" {
			procPath = userPath
		}
		if procName == "" && procPath != "" {
			procName = baseName(procPath)
		}

		eprocess := normHexAddr(colAny(rec, idx, "eprocess"))
		wow64 := clip(colAny(rec, idx, "wow64"), 32)
		session := clip(colAny(rec, idx, "session", "sessionid"), 32)
		state := clip(colAny(rec, idx, "state"), 64)
		dtb := normHexAddr(colAny(rec, idx, "dtb"))
		peb := normHexAddr(colAny(rec, idx, "peb"))

		extra := map[string]string{
			"evidence_kind": "memory",
			"memory_source": "memprocfs.process",
		}
		if hasCreate {
			extra["timestamp_basis"] = "process_create_time"
		} else {
			extra["timestamp_basis"] = "undated_memory_snapshot"
		}
		if session != "" && !isPlaceholder(session) {
			extra["session"] = session
		}
		if exitStr != "" {
			extra["exit_time"] = exitStr
		}
		if eprocess != "" {
			extra["eprocess"] = eprocess
		}
		if wow64 != "" && !isPlaceholder(wow64) {
			extra["wow64"] = wow64
		}
		if sid != "" && !isPlaceholder(sid) {
			extra["sid"] = sid
		}
		if userPath != "" && userPath != procPath {
			extra["user_path"] = clip(userPath, maxExtraLen)
		}
		if state != "" && !isPlaceholder(state) {
			extra["state"] = state
		}
		if dtb != "" {
			extra["dtb"] = dtb
		}
		if peb != "" {
			extra["peb"] = peb
		}

		sourceRef := fmt.Sprintf("memprocfs:process:row:%d", rowNum)
		ev := model.Event{
			Timestamp:       createTS,
			EventType:       model.EventProcessCreate,
			User:            user,
			PID:             pid,
			PPID:            ppid,
			ProcessName:     procName,
			ProcessPath:     procPath,
			CommandLine:     cmdLine,
			ArtifactType:    model.ArtifactMemProcFS,
			Parser:          parserName,
			SourceReference: sourceRef,
			Confidence:      0.9,
			Extra:           extra,
		}
		rawObj := map[string]any{
			"source":     "memprocfs.process",
			"pid":        pid,
			"ppid":       ppid,
			"process":    procName,
			"full_path":  fullPath,
			"user_path":  userPath,
			"user":       user,
			"sid":        sid,
			"cmdline":    cmdLine,
			"eprocess":   eprocess,
			"session":    session,
			"wow64":      wow64,
			"create":     createRaw,
			"exit_time":  exitStr,
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: sourceRef, Raw: marshalRaw(rawObj)})
	}

	if omitted > 0 {
		notes = append(notes, fmt.Sprintf("capped process.csv output at %d events (%d additional rows omitted)", maxProcessEvents, omitted))
	}
	out.Coverage = buildCoverage(recordsRead, out.Events, unmapped+omitted, notes)
	return out, nil
}

// ---- net.csv ----

func parseNetCSV(r io.Reader) (parsers.ParseResult, error) {
	cr := newCSVReader(r)
	header, err := cr.Read()
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("memprocfs: reading net.csv header: %w", err)
	}
	idx := mapHeaderIndices(header)

	var (
		out         parsers.ParseResult
		notes       []string
		rowNum      int
		recordsRead int
		unmapped    int
		omitted     int
	)

	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			unmapped++
			continue
		}
		rowNum++
		if isBlankRow(rec) {
			continue
		}

		pid, ok := parseNonNegInt(colAny(rec, idx, "pid"))
		if !ok {
			unmapped++
			continue
		}
		recordsRead++
		if len(out.Events) >= maxNetEvents {
			omitted++
			continue
		}

		procName := clip(colAny(rec, idx, "process", "owner", "name"), 256)
		proto := clip(colAny(rec, idx, "proto", "protocol"), 32)
		state := clip(colAny(rec, idx, "state"), 64)
		srcAddrRaw := colAny(rec, idx, "srcaddr", "localaddr")
		srcPortRaw := colAny(rec, idx, "srcport", "localport")
		dstAddrRaw := colAny(rec, idx, "dstaddr", "remoteaddr")
		dstPortRaw := colAny(rec, idx, "dstport", "remoteport")
		timeRaw := colAny(rec, idx, "time", "createtime", "created", "timestamp")
		ts, hasTime := parseTimestamp(timeRaw)

		srcIP, srcPort := splitHostPort(srcAddrRaw, srcPortRaw)
		dstIP, dstPort := splitHostPort(dstAddrRaw, dstPortRaw)

		stateUpper := strings.ToUpper(strings.TrimSpace(state))
		isListener := stateUpper == "LISTENING" || stateUpper == "LISTEN" || isWildcardAddr(dstIP)

		eventType := model.EventNetworkConnection
		if isListener {
			eventType = model.EventNetworkListener
		}

		extra := map[string]string{
			"evidence_kind": "memory",
			"memory_source": "memprocfs.net",
		}
		if proto != "" && !isPlaceholder(proto) {
			extra["protocol"] = proto
		}
		if state != "" && !isPlaceholder(state) {
			extra["state"] = state
		}
		if srcPort > 0 {
			extra["local_port"] = strconv.Itoa(srcPort)
		}
		if hasTime {
			extra["timestamp_basis"] = "socket_created"
		} else {
			extra["timestamp_basis"] = "undated_memory_snapshot"
		}
		if text := clip(cmdsem.Redact(colAny(rec, idx, "text")), maxExtraLen); text != "" && !isPlaceholder(text) {
			extra["text"] = text
		}

		sourceRef := fmt.Sprintf("memprocfs:net:row:%d", rowNum)
		ev := model.Event{
			Timestamp:       ts,
			EventType:       eventType,
			PID:             pid,
			ProcessName:     procName,
			NetworkSource:   clip(srcIP, 256),
			ArtifactType:    model.ArtifactMemProcFS,
			Parser:          parserName,
			SourceReference: sourceRef,
			Confidence:      0.85,
			Extra:           extra,
		}
		if !isListener {
			ev.NetworkDest = clip(dstIP, 256)
			if dstPort > 0 && dstPort <= 65535 {
				ev.NetworkDestPort = dstPort
			}
		}

		rawObj := map[string]any{
			"source":   "memprocfs.net",
			"pid":      pid,
			"process":  procName,
			"proto":    proto,
			"state":    state,
			"src_addr": srcIP,
			"src_port": srcPort,
			"dst_addr": dstIP,
			"dst_port": dstPort,
			"time":     timeRaw,
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: sourceRef, Raw: marshalRaw(rawObj)})
	}

	if omitted > 0 {
		notes = append(notes, fmt.Sprintf("capped net.csv output at %d events (%d additional rows omitted)", maxNetEvents, omitted))
	}
	out.Coverage = buildCoverage(recordsRead, out.Events, unmapped+omitted, notes)
	return out, nil
}

// ---- services.csv ----

func parseServicesCSV(r io.Reader) (parsers.ParseResult, error) {
	cr := newCSVReader(r)
	header, err := cr.Read()
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("memprocfs: reading services.csv header: %w", err)
	}
	idx := mapHeaderIndices(header)

	var (
		out         parsers.ParseResult
		notes       []string
		rowNum      int
		recordsRead int
		unmapped    int
		omitted     int
	)

	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			unmapped++
			continue
		}
		rowNum++
		if isBlankRow(rec) {
			continue
		}

		svcName := clip(colAny(rec, idx, "servicename", "name"), 256)
		displayName := clip(colAny(rec, idx, "displayname"), 512)
		if svcName == "" && displayName == "" {
			unmapped++
			continue
		}

		recordsRead++
		if len(out.Events) >= maxServiceEvents {
			omitted++
			continue
		}

		pid, _ := parseNonNegInt(colAny(rec, idx, "pid"))
		state := clip(colAny(rec, idx, "state"), 64)
		startType := clip(colAny(rec, idx, "starttype"), 64)
		binPath := clip(cmdsem.Redact(colAny(rec, idx, "imagepath", "binarypath")), maxFieldLen)
		user := clip(colAny(rec, idx, "user", "account"), 256)
		ordinal := clip(colAny(rec, idx, "ordinal"), 32)
		svcType := clip(colAny(rec, idx, "type", "servicetype"), 128)

		procName := svcName
		if binPath != "" {
			if tok := firstToken(binPath); tok != "" {
				procName = baseName(tok)
			}
		}

		extra := map[string]string{
			"evidence_kind":   "memory",
			"memory_source":   "memprocfs.services",
			"timestamp_basis": "undated_memory_snapshot",
		}
		if svcName != "" {
			extra["service_name"] = svcName
		}
		if displayName != "" {
			extra["display_name"] = displayName
		}
		if binPath != "" {
			extra["binary_path"] = clip(binPath, maxExtraLen)
		}
		if startType != "" && !isPlaceholder(startType) {
			extra["start_type"] = startType
		}
		if state != "" && !isPlaceholder(state) {
			extra["state"] = state
		}
		if ordinal != "" && !isPlaceholder(ordinal) {
			extra["ordinal"] = ordinal
		}
		if svcType != "" && !isPlaceholder(svcType) {
			extra["service_type"] = svcType
		}

		sourceRef := fmt.Sprintf("memprocfs:services:row:%d", rowNum)
		ev := model.Event{
			EventType:       model.EventMemoryService,
			PID:             pid,
			User:            user,
			ProcessName:     procName,
			FilePath:        binPath,
			CommandLine:     binPath,
			ArtifactType:    model.ArtifactMemProcFS,
			Parser:          parserName,
			SourceReference: sourceRef,
			Confidence:      0.85,
			Extra:           extra,
		}
		rawObj := map[string]any{
			"source":       "memprocfs.services",
			"ordinal":      ordinal,
			"pid":          pid,
			"service_name": svcName,
			"display_name": displayName,
			"state":        state,
			"start_type":   startType,
			"binary_path":  binPath,
			"user":         user,
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: sourceRef, Raw: marshalRaw(rawObj)})
	}

	if omitted > 0 {
		notes = append(notes, fmt.Sprintf("capped services.csv output at %d events (%d additional rows omitted)", maxServiceEvents, omitted))
	}
	out.Coverage = buildCoverage(recordsRead, out.Events, unmapped+omitted, notes)
	return out, nil
}

// ---- timeline_all.csv ----

var highPriorityTimelineTypes = map[string]bool{
	"PROC": true,
	"NET":  true,
	"SVC":  true,
	"REG":  true,
	"TASK": true,
	"EVTX": true,
	"PF":   true,
}

type timelineEntry struct {
	rowNum int
	ev     model.Event
	raw    model.RawEvidence
}

func parseTimelineCSV(r io.Reader) (parsers.ParseResult, error) {
	cr := newCSVReader(r)
	header, err := cr.Read()
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("memprocfs: reading timeline_all.csv header: %w", err)
	}
	idx := mapHeaderIndices(header)

	var (
		highPrio    []timelineEntry
		lowPrio     []timelineEntry
		notes       []string
		rowNum      int
		recordsRead int
		unmapped    int
		scanCapped  bool
	)

	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			unmapped++
			continue
		}
		rowNum++
		if rowNum > maxTimelineScanRows {
			scanCapped = true
			break
		}
		if isBlankRow(rec) {
			continue
		}

		tlType := strings.ToUpper(strings.TrimSpace(colAny(rec, idx, "type")))
		tlAction := strings.TrimSpace(colAny(rec, idx, "action"))
		textRaw := strings.TrimSpace(colAny(rec, idx, "text"))
		if tlType == "" && textRaw == "" {
			unmapped++
			continue
		}

		recordsRead++
		isHigh := highPriorityTimelineTypes[tlType]
		if isHigh {
			if len(highPrio) >= maxTimelineEvents {
				continue
			}
		} else {
			if len(highPrio)+len(lowPrio) >= maxTimelineEvents {
				continue
			}
		}

		ts, _ := parseTimestamp(colAny(rec, idx, "time", "timestamp"))
		pid, _ := parseNonNegInt(colAny(rec, idx, "pid"))
		val32 := clip(colAny(rec, idx, "value32"), 64)
		val64 := clip(colAny(rec, idx, "value64"), 64)
		redactedText := clip(cmdsem.Redact(textRaw), maxFieldLen)

		sourceRef := fmt.Sprintf("memprocfs:timeline:row:%d", rowNum)
		ev := buildTimelineEvent(ts, tlType, tlAction, pid, val32, val64, redactedText, sourceRef)
		rawObj := map[string]any{
			"source":  "memprocfs.timeline",
			"time":    colAny(rec, idx, "time", "timestamp"),
			"type":    tlType,
			"action":  tlAction,
			"pid":     pid,
			"value32": val32,
			"value64": val64,
			"text":    redactedText,
		}
		entry := timelineEntry{
			rowNum: rowNum,
			ev:     ev,
			raw:    model.RawEvidence{SourceReference: sourceRef, Raw: marshalRaw(rawObj)},
		}
		if isHigh {
			highPrio = append(highPrio, entry)
		} else {
			lowPrio = append(lowPrio, entry)
		}
	}

	remaining := maxTimelineEvents - len(highPrio)
	if remaining < 0 {
		remaining = 0
	}
	if len(lowPrio) > remaining {
		lowPrio = lowPrio[:remaining]
	}

	selected := make([]timelineEntry, 0, len(highPrio)+len(lowPrio))
	selected = append(selected, highPrio...)
	selected = append(selected, lowPrio...)
	sort.Slice(selected, func(i, j int) bool {
		return selected[i].rowNum < selected[j].rowNum
	})

	out := parsers.ParseResult{
		Events: make([]model.Event, 0, len(selected)),
		Raw:    make([]model.RawEvidence, 0, len(selected)),
	}
	for _, s := range selected {
		out.Events = append(out.Events, s.ev)
		out.Raw = append(out.Raw, s.raw)
	}

	omitted := recordsRead - len(out.Events)
	if omitted < 0 {
		omitted = 0
	}
	if omitted > 0 {
		notes = append(notes, fmt.Sprintf("prioritized %d high-signal memory timeline events (%d lower-priority or overflow rows omitted)", len(out.Events), omitted))
	}
	if scanCapped {
		notes = append(notes, fmt.Sprintf("stopped scanning timeline_all.csv after %d rows", maxTimelineScanRows))
	}

	out.Coverage = buildCoverage(recordsRead, out.Events, unmapped+omitted, notes)
	return out, nil
}

func buildTimelineEvent(ts time.Time, tlType, tlAction string, pid int64, val32, val64, text, sourceRef string) model.Event {
	extra := map[string]string{
		"evidence_kind":   "memory",
		"memory_source":   "memprocfs.timeline",
		"timeline_type":   tlType,
		"timeline_action": clip(tlAction, 64),
	}
	if text != "" {
		extra["text"] = clip(text, maxExtraLen)
	}
	if val32 != "" && val32 != "0" && val32 != "0x0" && !isPlaceholder(val32) {
		extra["value32"] = val32
	}
	if val64 != "" && val64 != "0" && val64 != "0x0" && !isPlaceholder(val64) {
		extra["value64"] = val64
	}

	ev := model.Event{
		Timestamp:       ts,
		PID:             pid,
		ArtifactType:    model.ArtifactMemProcFS,
		Parser:          parserName,
		SourceReference: sourceRef,
		Confidence:      0.8,
		Extra:           extra,
	}

	switch tlType {
	case "PROC":
		ev.EventType = model.EventProcessCreate
		ev.CommandLine = text
		if tok := firstToken(text); tok != "" {
			ev.ProcessName = baseName(tok)
			if strings.ContainsAny(tok, `\/:`) {
				ev.ProcessPath = tok
			}
		}
	case "NET":
		ev.EventType = model.EventNetworkConnection
		srcIP, srcPort, dstIP, dstPort, proc := parseTimelineNetText(text)
		ev.NetworkSource = clip(srcIP, 256)
		if srcPort > 0 {
			ev.Extra["local_port"] = strconv.Itoa(srcPort)
		}
		if !isWildcardAddr(dstIP) {
			ev.NetworkDest = clip(dstIP, 256)
			if dstPort > 0 && dstPort <= 65535 {
				ev.NetworkDestPort = dstPort
			}
		}
		if proc != "" {
			ev.ProcessName = clip(proc, 256)
		}
	case "SVC":
		ev.EventType = model.EventMemoryService
		ev.CommandLine = text
		ev.FilePath = text
	default:
		ev.EventType = model.EventMemoryFile
		ev.FilePath = text
		if tlType == "REG" {
			ev.RegistryPath = text
		}
	}

	return ev
}

// parseTimelineNetText extracts src/dst endpoints and optional process name
// from MemProcFS timeline_all.csv NET text such as:
// "TCPv4 192.0.2.10:49152 -> 198.51.100.44:443 [ESTABLISHED] svchost.exe"
func parseTimelineNetText(text string) (srcIP string, srcPort int, dstIP string, dstPort int, proc string) {
	fields := strings.Fields(text)
	arrowIdx := -1
	for i, f := range fields {
		if f == "->" || f == "=>" {
			arrowIdx = i
			break
		}
		if strings.Contains(f, "->") {
			parts := strings.SplitN(f, "->", 2)
			srcIP, srcPort = splitHostPort(parts[0], "")
			dstIP, dstPort = splitHostPort(parts[1], "")
			if i+1 < len(fields) {
				last := fields[len(fields)-1]
				if !strings.HasPrefix(last, "[") {
					proc = last
				}
			}
			return srcIP, srcPort, dstIP, dstPort, proc
		}
	}
	if arrowIdx > 0 && arrowIdx+1 < len(fields) {
		srcIP, srcPort = splitHostPort(fields[arrowIdx-1], "")
		dstIP, dstPort = splitHostPort(fields[arrowIdx+1], "")
		if arrowIdx+2 < len(fields) {
			last := fields[len(fields)-1]
			if !strings.HasPrefix(last, "[") {
				proc = last
			}
		}
	}
	return srcIP, srcPort, dstIP, dstPort, proc
}

// ---- shared helpers ----

func newCSVReader(r io.Reader) *csv.Reader {
	cr := csv.NewReader(bufio.NewReaderSize(r, 64<<10))
	cr.LazyQuotes = true
	cr.FieldsPerRecord = -1
	return cr
}

func mapHeaderIndices(header []string) map[string]int {
	idx := make(map[string]int, len(header))
	for i, h := range header {
		if k := normCol(h); k != "" {
			if _, exists := idx[k]; !exists {
				idx[k] = i
			}
		}
	}
	return idx
}

func colAny(rec []string, idx map[string]int, names ...string) string {
	for _, n := range names {
		if i, ok := idx[n]; ok && i >= 0 && i < len(rec) {
			if v := strings.TrimSpace(rec[i]); v != "" {
				return v
			}
		}
	}
	return ""
}

func isBlankRow(rec []string) bool {
	for _, c := range rec {
		if strings.TrimSpace(c) != "" {
			return false
		}
	}
	return true
}

func buildCoverage(recordsRead int, events []model.Event, unmapped int, notes []string) *model.ParseCoverage {
	undated := 0
	for _, ev := range events {
		if ev.Timestamp.IsZero() {
			undated++
		}
	}
	return &model.ParseCoverage{
		RecordsRead: recordsRead,
		Mapped:      len(events),
		Unmapped:    unmapped,
		Undated:     undated,
		Notes:       notes,
	}
}

func marshalRaw(obj map[string]any) string {
	b, err := json.Marshal(obj)
	if err != nil || len(b) > maxRawLen {
		return `{"source":"memprocfs","note":"raw record omitted: too large or not serializable"}`
	}
	return string(b)
}

var timestampLayouts = []string{
	"2006-01-02 15:04:05 UTC",
	"2006-01-02 15:04:05.999999999 UTC",
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.999999999",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05.999999999-07:00",
	"2006-01-02 15:04:05-07:00",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
}

func parseTimestamp(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" || isPlaceholder(s) {
		return time.Time{}, false
	}
	for _, layout := range timestampLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			if t.Year() < 1990 || t.Year() > 2100 {
				return time.Time{}, false
			}
			return t, true
		}
	}
	return time.Time{}, false
}

func parseNonNegInt(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || isPlaceholder(s) {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > 1<<32 {
		return 0, false
	}
	return n, true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func looksLikeHexAddr(s string) bool {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	if len(s) < 8 || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func normHexAddr(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || isPlaceholder(s) {
		return ""
	}
	raw := s
	if strings.HasPrefix(raw, "0x") || strings.HasPrefix(raw, "0X") {
		raw = raw[2:]
	}
	if len(raw) > 0 && len(raw) <= 16 {
		allHex := true
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				allHex = false
				break
			}
		}
		if allHex {
			return "0x" + strings.ToLower(raw)
		}
	}
	return clip(s, 64)
}

func splitHostPort(addr, portStr string) (string, int) {
	addr = strings.TrimSpace(addr)
	portStr = strings.TrimSpace(portStr)
	if isPlaceholder(addr) {
		addr = ""
	}
	port := 0
	if portStr != "" && !isPlaceholder(portStr) {
		if p, err := strconv.Atoi(portStr); err == nil && p >= 0 && p <= 65535 {
			port = p
		}
	}
	if addr != "" && port == 0 {
		if h, pStr, err := net.SplitHostPort(addr); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil && p >= 0 && p <= 65535 {
				addr = h
				port = p
			}
		}
	}
	addr = strings.TrimPrefix(addr, "[")
	addr = strings.TrimSuffix(addr, "]")
	return addr, port
}

func isWildcardAddr(addr string) bool {
	switch strings.ToLower(strings.TrimSpace(addr)) {
	case "", "*", "0.0.0.0", "::", "::0", "0:0:0:0:0:0:0:0", "---", "n/a", "null":
		return true
	}
	return false
}

func isPlaceholder(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "-", "--", "---", "***", "n/a", "null", "none":
		return true
	}
	return false
}

func firstToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if s[0] == '"' {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			return s[1 : 1+end]
		}
	}
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[:i]
	}
	return s
}

func baseName(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	if p == "" {
		return ""
	}
	b := filepath.Base(p)
	if b == "." || b == "/" {
		return ""
	}
	return clip(b, 256)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}
