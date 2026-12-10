package memscan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/evtx"
	"tracefall/internal/model"
)

var evtxChunkSig = []byte("ElfChnk\x00")

// scanEVTXChunks finds event-log chunks by their signature, verifies the
// chunk CRC, and emits the records of the chunks that are intact.
func (st *scanState) scanEVTXChunks(b []byte, lo, hi int, base int64) {
	from := 0
	for {
		i := indexBytes(b, evtxChunkSig, from)
		if i < 0 || i >= hi {
			return
		}
		from = i + 1
		if i < lo {
			continue // a neighbouring window owns this chunk's first byte
		}
		if i+evtxChunkSize > len(b) {
			// The 64 KiB chunk runs past what was read. That is either a
			// genuinely truncated chunk at the end of an extent, or a
			// configuration in which Overlap is smaller than a chunk; either
			// way it cannot be validated, so it is not counted as a chunk.
			continue
		}
		chunk := b[i : i+evtxChunkSize]
		st.evtxChunksSeen++
		if !evtxChunkCRCValid(chunk) {
			st.evtxCRCFailed++
			continue
		}
		st.evtxCRCok++
		st.emitEVTXChunk(chunk, base+int64(i))
	}
}

// evtxChunkCRCValid recomputes the chunk CRC the way internal/evtx does: over
// bytes 0-119 and 128-512, skipping the stored CRC at 124-128.
func evtxChunkCRCValid(chunk []byte) bool {
	if len(chunk) < 512 {
		return false
	}
	want := binary.LittleEndian.Uint32(chunk[124:128])
	got := crc32.Update(0, crc32.IEEETable, chunk[0:120])
	got = crc32.Update(got, crc32.IEEETable, chunk[128:512])
	return want == got
}

// emitEVTXChunk re-containers one carved chunk into a minimal EVTX file and
// parses it with internal/evtx.
//
// Why a temporary file: internal/evtx exposes Open(path) and Walk(fn) at FILE
// granularity -- its chunk parser is unexported and needs a *File -- so there
// is no per-chunk entry point to call. Writing 68 KiB to a private temporary
// file and handing that to the real parser keeps every byte of BinXML
// decoding in the audited implementation instead of re-implementing it here.
// The file is created 0600 in the process temp directory, holds one chunk,
// and is removed when the scan ends. Nothing is written to the evidence, and
// nothing is written into the repository.
func (st *scanState) emitEVTXChunk(chunk []byte, chunkOff int64) {
	if st.containerBroken {
		return
	}
	path, err := st.containerFile()
	if err != nil {
		st.containerBroken = true
		st.note(fmt.Sprintf("no temporary file could be created (%v), so carved EVTX chunks were counted but not parsed", err))
		return
	}
	container := make([]byte, evtxFileHdr+evtxChunkSize)
	copy(container[0:8], "ElfFile\x00")
	binary.LittleEndian.PutUint64(container[8:16], 0)  // first chunk number
	binary.LittleEndian.PutUint64(container[16:24], 0) // last chunk number
	binary.LittleEndian.PutUint64(container[24:32], 1) // next record id
	binary.LittleEndian.PutUint32(container[42:46], 1) // one chunk in this file
	copy(container[evtxFileHdr:], chunk)
	if err := os.WriteFile(path, container, 0o600); err != nil {
		st.containerBroken = true
		st.note(fmt.Sprintf("writing the temporary EVTX container failed (%v), so carved chunks were counted but not parsed", err))
		return
	}
	f, err := evtx.Open(path, evtx.DefaultLimits())
	if err != nil {
		st.note(fmt.Sprintf("a CRC-valid chunk at offset %d could not be opened as an event log: %v", chunkOff, err))
		return
	}
	defer f.Close()
	// The records are collected before any is emitted so a record whose
	// <System> block did not decode coherently can be dropped, counted and
	// reported -- see evtxRecordIdentityUsable.
	var records []evtx.Record
	stats, err := f.Walk(func(r evtx.Record) error {
		records = append(records, r)
		return nil
	})
	if err != nil {
		st.note(fmt.Sprintf("carved chunk at offset %d could not be walked: %v", chunkOff, err))
	}
	if stats.RecordsFailed > 0 {
		// The 64 KiB chunk CRC covers the chunk header, not the record
		// payloads, so damage inside a record cannot be caught by the CRC.
		// The record parser is the only detector, and its losses are
		// reported here rather than being silently dropped.
		st.note(fmt.Sprintf("carved chunk at offset %d: %d record(s) inside a CRC-valid chunk could not be parsed and are not emitted", chunkOff, stats.RecordsFailed))
	}

	unusable := 0
	for _, r := range records {
		if st.ctx.Err() != nil {
			return
		}
		if !evtxRecordIdentityUsable(r) {
			unusable++
			continue
		}
		if err := st.emitEVTXRecord(r, chunk, chunkOff); err != nil {
			st.note(fmt.Sprintf("emitting carved records from offset %d stopped: %v", chunkOff, err))
			return
		}
	}
	if unusable > 0 {
		st.evtxUnusable += unusable
		// The chunk CRC is over the chunk header, so a record whose template
		// or string offsets resolve into the wrong bytes still yields a
		// "parsed" record. Its identity fields are then not text (B4 on the
		// real image: 19 of 120 rows carried channels like "ကĀ最℁" or
		// "2\x005355\x00\x11" with EventID 5156). Such a record is counted as
		// unparsed rather than emitted with a fabricated channel.
		st.note(fmt.Sprintf("carved chunk at offset %d: %d record(s) whose channel or provider is not printable text are not emitted (the System block did not decode coherently)", chunkOff, unusable))
	}
}

// evtxRecordIdentityUsable reports whether a carved record's <System>
// identity fields decoded into coherent text.
//
// The record parser bounds-checks against the CHUNK, not the record, so a
// stale or damaged template can read a string that runs past the record's own
// bytes. The result is a record whose EventID and payload look plausible while
// its channel and provider are non-text. A channel name is the strongest check
// available: Windows channel names are printable ASCII of letters, digits,
// space and [/_-.], at most 255 characters, and always contain a letter. The
// provider and computer are checked as printable ASCII, since the same
// misdecode corrupts them too.
//
// This deliberately does not compare the channel against the chunk's other
// records: one chunk can legitimately hold more than one channel (the
// repository's own fixture holds Security and System records), so agreement
// would drop real records. Requiring the fields to be coherent text is what
// separates a decoded record from decoded garbage.
func evtxRecordIdentityUsable(r evtx.Record) bool {
	if !printableChannelName(r.System.Channel) {
		return false
	}
	if r.System.Provider != "" && !printableEVTXText(r.System.Provider, 512) {
		return false
	}
	if r.System.Computer != "" && !printableEVTXText(r.System.Computer, 256) {
		return false
	}
	return true
}

// printableChannelName reports whether s is a Windows channel name rather than
// a run of bytes that happened to decode into a string.
func printableChannelName(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	letters := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letters++
		case c >= '0' && c <= '9', c == ' ', c == '/', c == '_', c == '-', c == '.':
		default:
			return false
		}
	}
	switch s[0] {
	case ' ', '.', '-', '/':
		return false
	}
	return letters > 0
}

// printableEVTXText reports whether s is printable ASCII (and no longer than
// max), which is what a provider or computer name is.
func printableEVTXText(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func (st *scanState) containerFile() (string, error) {
	if st.containerPath != "" {
		return st.containerPath, nil
	}
	f, err := os.CreateTemp("", "memscan-evtx-*.bin")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	st.containerPath = name
	return name, nil
}

func removeFile(path string) { _ = os.Remove(path) }

// emitEVTXRecord turns one parsed record into an event that keeps the
// record's own time and identity.
func (st *scanState) emitEVTXRecord(r evtx.Record, chunk []byte, chunkOff int64) error {
	if st.rep.Counts[EventEVTXRecord] >= st.opts.MaxEVTXRecords {
		st.rep.Capped[EventEVTXRecord] = true
		return nil
	}
	id := strconv.FormatUint(r.System.EventRecordID, 10)
	extra := map[string]string{
		"evtx_record_id":     id,
		"carved_from_memory": "true",
		"physical_offset":    strconv.FormatInt(chunkOff, 10),
		"record_offset":      strconv.FormatInt(chunkOff+int64(r.Offset)-evtxFileHdr, 10),
		"claim_scope":        "present_in_memory_at_acquisition",
		"claim_note":         "the record was resident in memory when the image was taken; the log it belongs to may be incomplete, and presence is not proof the event was benign or malicious",
	}
	if r.System.Provider != "" {
		extra["evtx_provider"] = r.System.Provider
	}
	if r.System.Channel != "" {
		extra["evtx_channel"] = r.System.Channel
	}
	if r.System.Computer != "" {
		extra["evtx_computer"] = r.System.Computer
	}
	if r.System.ProviderGUID != "" {
		extra["evtx_provider_guid"] = r.System.ProviderGUID
	}
	if r.System.Keywords != "" {
		extra["evtx_keywords"] = r.System.Keywords
	}
	if r.System.EventID != 0 {
		extra["evtx_event_id"] = strconv.Itoa(r.System.EventID)
	}
	if r.System.Level != 0 {
		extra["evtx_level"] = strconv.Itoa(r.System.Level)
	}
	if r.System.Task != 0 {
		extra["evtx_task"] = strconv.Itoa(r.System.Task)
	}
	if isHighValueCarvedEVTX(r.System.Channel, r.System.EventID) {
		recBody := carvedEVTXRecordPayload(chunk, r.Offset)
		if s := extractCarvedEVTXEventStrings(r, recBody); s != "" {
			extra["carved_event_strings"] = s
		}
	}

	e := model.Event{
		EventType:       EventEVTXRecord,
		Provider:        r.System.Provider,
		EventID:         r.System.EventID,
		ArtifactType:    model.ArtifactMemoryAnalysis,
		Parser:          Name,
		Confidence:      0.9,
		SourceReference: "memscan:evtx:record:" + id,
		Extra:           extra,
	}
	if !r.System.TimeCreated.IsZero() {
		// The record's own time, deliberately NOT the snapshot time: an event
		// log record states when the event happened.
		e.Timestamp = r.System.TimeCreated.UTC()
		extra["timestamp_basis"] = "evtx_record"
	} else {
		extra["timestamp_basis"] = "not_recorded"
		extra["timestamp_note"] = "the carved record carries no usable timestamp; it is retained undated rather than given the snapshot time"
	}
	return st.emitOne(e)
}

const (
	maxCarvedEVTXRecordScan  = 16 * 1024 // bound raw BinXML scan to <= 16 KiB per record
	maxCarvedEventStringsLen = 512       // bound extra["carved_event_strings"]
)

// highSignalEVTXDataKeys orders analyst-critical EventData fields ahead of
// secondary metadata so they always survive the 512-char cap.
var highSignalEVTXDataKeys = []string{
	"TargetUserName",
	"TargetDomainName",
	"SubjectUserName",
	"MemberName",
	"ServiceName",
	"ImagePath",
	"ScriptBlockText",
	"Path",
	"NewProcessName",
	"CommandLine",
	"ParentProcessName",
	"Image",
	"ParentImage",
	"TargetFilename",
	"TargetObject",
	"Details",
	"QueryName",
	"QueryResults",
	"DestinationIp",
	"DestinationHostname",
	"SourceIp",
	"IpAddress",
	"WorkstationName",
	"TaskName",
	"ThreatName",
	"ActionName",
	"AccountName",
	"ProcessName",
	"ServiceType",
	"StartType",
	"LogonType",
}

// evtxBoilerplateTokens are standard Windows EVTX XML schema/envelope tokens
// that carry no EventData payload value and must be omitted from
// carved_event_strings.
var evtxBoilerplateTokens = map[string]struct{}{
	"event":             {},
	"xmlns":             {},
	"system":            {},
	"provider":          {},
	"name":              {},
	"guid":              {},
	"qualifiers":        {},
	"eventid":           {},
	"version":           {},
	"level":             {},
	"task":              {},
	"opcode":            {},
	"keywords":          {},
	"timecreated":       {},
	"systemtime":        {},
	"eventrecordid":     {},
	"correlation":       {},
	"activityid":        {},
	"relatedactivityid": {},
	"execution":         {},
	"processid":         {},
	"threadid":          {},
	"channel":           {},
	"computer":          {},
	"security":          {},
	"userid":            {},
	"eventdata":         {},
	"userdata":          {},
	"data":              {},
	"binary":            {},
	"renderinginfo":     {},
	"message":           {},
	"culture":           {},
	"en-us":             {},
}

// isHighValueCarvedEVTX selects carved Windows Event Log records whose
// EventData payload is high-signal for triage (account creation/logon, service
// installation, PowerShell script blocks, Defender detections, Sysmon, and
// TaskScheduler).
func isHighValueCarvedEVTX(channel string, eventID int) bool {
	switch eventID {
	// Security
	case 4624, 4625, 4648, 4688, 4697, 4720, 4722, 4728, 4732, 4768, 4769, 4776:
		return true
	// System
	case 7045, 7040:
		return true
	// PowerShell Operational
	case 4103, 4104:
		return true
	// Windows Defender
	case 1116, 1117, 5001:
		return true
	}
	ch := strings.ToLower(channel)
	switch eventID {
	// Windows PowerShell classic
	case 400, 800:
		return strings.Contains(ch, "powershell")
	// Sysmon
	case 1, 3, 7, 8, 10, 11, 13, 22:
		return strings.Contains(ch, "sysmon")
	// TaskScheduler
	case 106, 200:
		return strings.Contains(ch, "taskscheduler")
	}
	return false
}

// carvedEVTXRecordPayload returns the BinXML body slice of a single EVTX
// record inside chunk, bounded to maxCarvedEVTXRecordScan bytes (16 KiB).
func carvedEVTXRecordPayload(chunk []byte, fileOff int64) []byte {
	recOff := int(fileOff - evtxFileHdr)
	if recOff < 512 || recOff+28 > len(chunk) {
		return nil
	}
	if chunk[recOff] != 0x2a || chunk[recOff+1] != 0x2a || chunk[recOff+2] != 0x00 || chunk[recOff+3] != 0x00 {
		return nil
	}
	size := int(binary.LittleEndian.Uint32(chunk[recOff+4 : recOff+8]))
	if size < 28 || recOff+size > len(chunk) {
		return nil
	}
	body := chunk[recOff+24 : recOff+size-4]
	if len(body) > maxCarvedEVTXRecordScan {
		body = body[:maxCarvedEVTXRecordScan]
	}
	return body
}

// extractCarvedEVTXEventStrings surfaces bounded, deduplicated, non-boilerplate
// EventData payload strings from a carved EVTX record. It reads parsed
// EventData values first (preserving exact BinXML field boundaries) and falls
// back to bounded UTF-16LE scanning of the raw BinXML record bytes when parsed
// EventData is absent.
func extractCarvedEVTXEventStrings(r evtx.Record, recBody []byte) string {
	skip := map[string]struct{}{}
	for _, meta := range []string{
		r.System.Provider,
		r.System.Channel,
		r.System.Computer,
		r.System.Keywords,
		r.System.ProviderGUID,
	} {
		if m := strings.ToLower(strings.TrimSpace(meta)); m != "" {
			skip[m] = struct{}{}
		}
	}

	seen := map[string]struct{}{}
	var out []string
	addValue := func(raw string) {
		v := sanitizeCarvedEventString(raw)
		if v == "" || isCarvedEVTXNoise(v, skip) {
			return
		}
		if _, dup := seen[v]; dup {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}

	if len(r.Data) > 0 {
		usedKeys := make(map[string]struct{}, len(r.Data))
		for _, k := range highSignalEVTXDataKeys {
			if v, ok := r.Data[k]; ok {
				usedKeys[k] = struct{}{}
				addValue(v)
			}
		}
		if len(usedKeys) < len(r.Data) {
			rem := make([]string, 0, len(r.Data)-len(usedKeys))
			for k := range r.Data {
				if _, done := usedKeys[k]; !done {
					rem = append(rem, k)
				}
			}
			sort.Strings(rem)
			for _, k := range rem {
				addValue(r.Data[k])
			}
		}
	}

	if len(out) == 0 && len(recBody) > 0 {
		for _, s := range extractUTF16LECarvedStrings(recBody, skip) {
			addValue(s)
		}
	}

	return joinBoundedStrings(out, " | ", maxCarvedEventStringsLen)
}

// extractUTF16LECarvedStrings scans bounded raw BinXML record bytes (<= 16 KiB)
// for printable UTF-16LE strings at either even or odd offsets, skipping
// schema/boilerplate tokens and record System metadata.
func extractUTF16LECarvedStrings(recBody []byte, skip map[string]struct{}) []string {
	if len(recBody) > maxCarvedEVTXRecordScan {
		recBody = recBody[:maxCarvedEVTXRecordScan]
	}
	var out []string
	seen := map[string]struct{}{}
	var buf []byte
	for i := 0; i+1 < len(recBody); {
		lo, hi := recBody[i], recBody[i+1]
		if hi != 0x00 || !isCarvedUTF16LEByte(lo) {
			i++
			continue
		}
		buf = buf[:0]
		j := i
		for j+1 < len(recBody) && len(buf) < maxCarvedEventStringsLen {
			c, z := recBody[j], recBody[j+1]
			if z != 0x00 || !isCarvedUTF16LEByte(c) {
				break
			}
			buf = append(buf, c)
			j += 2
		}
		if len(buf) >= 3 {
			v := sanitizeCarvedEventString(string(buf))
			if v != "" && len(v) >= 3 && !isCarvedEVTXNoise(v, skip) {
				if _, dup := seen[v]; !dup {
					seen[v] = struct{}{}
					out = append(out, v)
				}
			}
			i = j
		} else {
			i++
		}
	}
	return out
}

func isCarvedUTF16LEByte(c byte) bool {
	return (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\r' || c == '\n'
}

func sanitizeCarvedEventString(raw string) string {
	var sb strings.Builder
	sb.Grow(min(len(raw), maxCarvedEventStringsLen))
	prevSpace := true
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			if !prevSpace {
				sb.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		sb.WriteRune(r)
		prevSpace = false
		if sb.Len() >= maxCarvedEventStringsLen {
			break
		}
	}
	return strings.TrimSpace(sb.String())
}

func isCarvedEVTXNoise(s string, skip map[string]struct{}) bool {
	if len(s) < 2 {
		return true
	}
	if s == "-" || s == "--" || s == "0x0" || s == "0x00" || strings.HasPrefix(s, "%%") {
		return true
	}
	hasAlnum := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			hasAlnum = true
			break
		}
	}
	if !hasAlnum {
		return true
	}
	low := strings.ToLower(s)
	if _, ok := evtxBoilerplateTokens[low]; ok {
		return true
	}
	if strings.HasPrefix(low, "http://schemas.microsoft.com/") || strings.HasPrefix(low, "https://schemas.microsoft.com/") {
		return true
	}
	if skip != nil {
		if _, ok := skip[low]; ok {
			return true
		}
	}
	return false
}

func joinBoundedStrings(items []string, sep string, maxLen int) string {
	var sb strings.Builder
	for _, item := range items {
		if item == "" {
			continue
		}
		if sb.Len() == 0 {
			if len(item) > maxLen {
				sb.WriteString(strings.TrimSpace(truncateUTF8(item, maxLen)))
				break
			}
			sb.WriteString(item)
			continue
		}
		if sb.Len()+len(sep)+len(item) <= maxLen {
			sb.WriteString(sep)
			sb.WriteString(item)
			continue
		}
		rem := maxLen - sb.Len() - len(sep)
		if rem >= 16 {
			if part := strings.TrimSpace(truncateUTF8(item, rem)); part != "" {
				sb.WriteString(sep)
				sb.WriteString(part)
			}
		}
		break
	}
	return sb.String()
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// ---------------------------------------------------------------------------
// PE headers
// ---------------------------------------------------------------------------

// peInfo is the metadata read from a PE header. No image bytes are retained:
// only these fields leave the scanner.
type peInfo struct {
	machine     uint16
	sections    int
	timestamp   uint32
	sizeOfImage uint32
	names       []string
	pdbPath     string
	pdbGUID     string
	pdbAge      uint32
}

var peMachines = map[uint16]string{
	0x014c: "i386",
	0x0166: "mips",
	0x01c0: "arm",
	0x01c2: "thumb",
	0x01c4: "armnt",
	0x0200: "ia64",
	0x8664: "amd64",
	0xaa64: "arm64",
	0x0ebc: "ebc",
	0x5032: "riscv32",
	0x5064: "riscv64",
	0x6264: "loongarch64",
}

// scanPEHeaders finds MZ candidates and keeps only those with a coherent PE
// header behind them.
func (st *scanState) scanPEHeaders(b []byte, lo, hi int, base int64) {
	i := 0
	for {
		j := bytes.IndexByte(b[i:], 'M')
		if j < 0 {
			return
		}
		i += j
		if i >= hi {
			return
		}
		if i < lo {
			i++
			continue
		}
		if i+1 < len(b) && b[i+1] == 'Z' {
			if pe, ok := parsePE(b[i:]); ok {
				st.addPE(pe, base+int64(i))
			}
		}
		i++
	}
}

type peSection struct {
	va, vsize, rawSize, rawPtr uint32
}

func parsePE(p []byte) (*peInfo, bool) {
	if len(p) < 0x40+4 {
		return nil, false
	}
	e := int(binary.LittleEndian.Uint32(p[0x3c:]))
	if e < 0x40 || e > 0x1000 || e+24 > len(p) {
		return nil, false
	}
	if !bytes.Equal(p[e:e+4], []byte("PE\x00\x00")) {
		return nil, false
	}
	coff := p[e+4:]
	machine := binary.LittleEndian.Uint16(coff[0:])
	if _, ok := peMachines[machine]; !ok {
		return nil, false // unknown machine: not a header worth claiming
	}
	nsec := int(binary.LittleEndian.Uint16(coff[2:]))
	if nsec < 1 || nsec > 96 {
		return nil, false
	}
	ts := binary.LittleEndian.Uint32(coff[4:])
	optSize := int(binary.LittleEndian.Uint16(coff[16:]))
	if optSize < 96 || 20+optSize > len(coff) {
		return nil, false
	}
	opt := coff[20:]
	magic := binary.LittleEndian.Uint16(opt[0:])
	if magic != 0x10b && magic != 0x20b {
		return nil, false
	}
	sizeOfImage := binary.LittleEndian.Uint32(opt[56:])
	if sizeOfImage < 0x1000 || sizeOfImage > 0x8000_0000 {
		return nil, false
	}
	secBase := e + 4 + 20 + optSize
	if secBase+nsec*40 > len(p) {
		return nil, false
	}
	names := make([]string, 0, nsec)
	sections := make([]peSection, 0, nsec)
	for k := 0; k < nsec; k++ {
		s := p[secBase+40*k:]
		name := s[0:8]
		if i := bytes.IndexByte(name, 0); i >= 0 {
			name = name[:i]
		}
		// A section name is a label, not evidence: sanitise rather than
		// reject the whole header, which would drop real images whose names
		// carry non-ASCII bytes.
		clean := make([]byte, len(name))
		for i, c := range name {
			clean[i] = displayByte(c)
		}
		names = append(names, string(clean))
		sections = append(sections, peSection{
			vsize:   binary.LittleEndian.Uint32(s[8:]),
			va:      binary.LittleEndian.Uint32(s[12:]),
			rawSize: binary.LittleEndian.Uint32(s[16:]),
			rawPtr:  binary.LittleEndian.Uint32(s[20:]),
		})
	}

	pe := &peInfo{machine: machine, sections: nsec, timestamp: ts, sizeOfImage: sizeOfImage, names: names}
	pe.pdbPath, pe.pdbGUID, pe.pdbAge = findPDB(p, opt, optSize, magic, sections)
	return pe, true
}

// findPDB locates the CodeView RSDS record through the debug data directory.
// It only looks where the header says, and only inside the bytes that were
// read; when the record is outside them the PDB fields are simply absent.
func findPDB(p, opt []byte, optSize int, magic uint16, sections []peSection) (string, string, uint32) {
	ddOff := 96
	if magic == 0x20b {
		ddOff = 112
	}
	if ddOff+8 > optSize {
		return "", "", 0
	}
	numRva := binary.LittleEndian.Uint32(opt[ddOff-4:])
	if numRva <= 6 {
		return "", "", 0
	}
	drva := binary.LittleEndian.Uint32(opt[ddOff+6*8:])
	dsize := binary.LittleEndian.Uint32(opt[ddOff+6*8+4:])
	if dsize < 28 || dsize > 4096 {
		return "", "", 0
	}
	off := mapRVA(sections, drva)
	if off < 0 || off+28 > len(p) {
		return "", "", 0
	}
	typ := binary.LittleEndian.Uint32(p[off:])
	size := binary.LittleEndian.Uint32(p[off+4:])
	addr := binary.LittleEndian.Uint32(p[off+8:])
	ptr := binary.LittleEndian.Uint32(p[off+12:])
	if typ != 2 || size < 24 || size > 4096 {
		return "", "", 0
	}
	d := -1
	if ptr != 0 && int(ptr)+int(size) <= len(p) {
		d = int(ptr)
	} else if o := mapRVA(sections, addr); o >= 0 && o+int(size) <= len(p) {
		d = o
	}
	if d < 0 || !bytes.Equal(p[d:d+4], []byte("RSDS")) {
		return "", "", 0
	}
	guid := formatGUID(p[d+4 : d+20])
	age := binary.LittleEndian.Uint32(p[d+20:])
	path := p[d+24 : d+int(size)]
	if i := bytes.IndexByte(path, 0); i >= 0 {
		path = path[:i]
	}
	for _, c := range path {
		if !printable(c) {
			return guid, "", age
		}
	}
	return string(path), guid, age
}

func mapRVA(sections []peSection, rva uint32) int {
	for _, s := range sections {
		if rva < s.va {
			continue
		}
		delta := rva - s.va
		if s.vsize != 0 && delta >= s.vsize {
			continue
		}
		if s.rawSize == 0 || delta >= s.rawSize {
			continue
		}
		return int(s.rawPtr + delta)
	}
	return -1
}

func formatGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	return fmt.Sprintf("%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		binary.LittleEndian.Uint32(b[0:4]),
		binary.LittleEndian.Uint16(b[4:6]),
		binary.LittleEndian.Uint16(b[6:8]),
		b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

// addPE emits one PE header event, or records the ceiling.
func (st *scanState) addPE(pe *peInfo, off int64) {
	if st.peCount >= st.opts.MaxPEHeaders {
		st.rep.Capped[EventPEHeader] = true
		return
	}
	extra := st.baseExtra()
	extra["physical_offset"] = strconv.FormatInt(off, 10)
	extra["pe_machine"] = fmt.Sprintf("0x%04x", pe.machine)
	extra["pe_machine_name"] = peMachines[pe.machine]
	extra["pe_sections"] = strconv.Itoa(pe.sections)
	extra["pe_section_names"] = clip(strings.Join(pe.names, ","), 512)
	extra["pe_size_of_image"] = strconv.FormatUint(uint64(pe.sizeOfImage), 10)
	// The compile time is a property of the FILE, kept in Extra so it can
	// never be mistaken for when the bytes were in memory.
	compile := time.Unix(int64(pe.timestamp), 0).UTC()
	extra["compile_timestamp"] = compile.Format(time.RFC3339)
	extra["compile_timestamp_unix"] = strconv.FormatUint(uint64(pe.timestamp), 10)
	extra["claim_scope"] = "present_in_memory_at_acquisition"
	extra["claim_note"] = "a PE header was present in memory; this is not evidence that the image was loaded or executed"
	if pe.pdbPath != "" {
		extra["pdb_path"] = clip(pe.pdbPath, 512)
	}
	if pe.pdbGUID != "" {
		extra["pdb_guid"] = pe.pdbGUID
	}
	if pe.pdbAge != 0 {
		extra["pdb_age"] = strconv.FormatUint(uint64(pe.pdbAge), 10)
	}
	e := modelEvent(st.snapshot, EventPEHeader, "memscan:pe:"+strconv.FormatInt(off, 10), 0.8)
	e.Extra = extra
	if err := st.emitOne(e); err != nil {
		st.fail(err)
		return
	}
	st.peCount++
}
