// Package winetl parses Windows Event Trace Log (.etl) binary trace files
// natively in Go without Windows TDH/Event Tracing runtime dependencies.
//
// It walks each fixed-size WMI trace buffer (_WMI_BUFFER_HEADER, 72 bytes) and
// extracts modern EVENT_HEADER (0xC011/0xC012), classic EVENT_TRACE_HEADER
// (0xC001), and system trace records (0xC002..0xC00B): UTC FILETIME timestamp
// (when recorded in system time), PID, TID, Provider GUID (mapped to well-known
// Windows security provider names), Event ID, version, channel, level, opcode,
// task, and keyword.
package winetl

import (
	"encoding/binary"
	"encoding/json"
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

const (
	parserName      = "winetl@1"
	maxFileBytes    = 512 << 20 // 512 MiB
	maxEvents       = 25_000
	wmiBufHdrSize   = 72
	minBufSize      = 4096
	maxBufSize      = 16 << 20
	filetimeEpoch   = 116444736000000000 // 100ns intervals 1601-01-01 .. 1970-01-01
	minValidFT      = 125911584000000000 // 2000-01-01 UTC
	maxValidFT      = 157469184000000000 // 2100-01-01 UTC
	eventTraceGUID  = "9e814aad-3204-11d2-9a82-006008a86939"
	etwHeaderMarker = 0xc000
)

// ErrNotETL indicates the file does not start with a valid ETW WMI buffer header.
var ErrNotETL = errors.New("winetl: invalid ETW .etl buffer header")

var knownProviders = map[string]string{
	"22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716": "Microsoft-Windows-Kernel-Process",
	"54849625-5478-4994-a5ba-3e3b0328c30d": "Microsoft-Windows-Security-Auditing",
	"a0c1853b-5c40-4b15-8766-3cf1c58f985a": "Microsoft-Windows-PowerShell",
	"1c95126e-7eea-49a9-a3fe-a378b03ddb4d": "Microsoft-Windows-DNS-Client",
	"f4e1897c-bb5d-5668-f1d8-040f4d8dd344": "Microsoft-Windows-Threat-Intelligence",
	"a1c2040e-8840-4c31-ba11-9871031a19ea": "Microsoft-Windows-WinRM",
	"d48ce617-33a2-4bc3-a5c7-11aa4f29619e": "Microsoft-Windows-SMBServer",
	"5770385f-c22a-43e0-bf4c-06f5698ffbd9": "Microsoft-Windows-Sysmon",
	"edd08927-9cc4-4e65-b970-c2560fb5c289": "Microsoft-Windows-Kernel-File",
	"70eb4f03-c1de-4f73-a051-33d13d5413bd": "Microsoft-Windows-Kernel-Registry",
	"7dd42a49-5329-4832-8dfd-43d979153a88": "Microsoft-Windows-Kernel-Network",
	"3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c": "NT-Kernel-Process",
	"3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c": "NT-Kernel-Thread",
	"2cb15d1d-5fc1-11d2-abe1-00a0c911f518": "NT-Kernel-ImageLoad",
	"9e814aad-3204-11d2-9a82-006008a86939": "EventTrace",
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsETL }

// Detect matches Windows Event Trace Log (*.etl) files.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	return strings.HasSuffix(base, ".etl")
}

// ConfirmContent validates the leading _WMI_BUFFER_HEADER and first record marker.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) < wmiBufHdrSize+4 {
		return false
	}
	bufSize := binary.LittleEndian.Uint32(header[0:4])
	if bufSize < minBufSize || bufSize > maxBufSize || bufSize%4096 != 0 {
		return false
	}
	curOff := binary.LittleEndian.Uint32(header[48:52])
	if curOff < wmiBufHdrSize || curOff > bufSize {
		return false
	}
	recSize := binary.LittleEndian.Uint16(header[wmiBufHdrSize : wmiBufHdrSize+2])
	hdrType := binary.LittleEndian.Uint16(header[wmiBufHdrSize+2 : wmiBufHdrSize+4])
	if recSize < 16 || uint32(wmiBufHdrSize)+uint32(recSize) > curOff {
		return false
	}
	return (hdrType & 0xff00) == etwHeaderMarker
}

// Parse reads a .etl file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext iterates WMI trace buffers and extracts ETW event headers.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() < wmiBufHdrSize+4 {
		return parsers.ParseResult{}, ErrNotETL
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("winetl: file exceeds %d bytes", maxFileBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var probe [wmiBufHdrSize + 4]byte
	if _, err := io.ReadFull(f, probe[:]); err != nil {
		return parsers.ParseResult{}, ErrNotETL
	}
	if !(Parser{}).ConfirmContent(probe[:]) {
		return parsers.ParseResult{}, ErrNotETL
	}

	bufSize := int64(binary.LittleEndian.Uint32(probe[0:4]))
	buf := make([]byte, bufSize)

	srcName := filepath.Base(absPath)
	if ctx.EvidencePath != "" {
		srcName = ctx.EvidencePath
	}

	var res parsers.ParseResult
	recNum := 0

	for bufIdx := int64(0); bufIdx*bufSize < st.Size() && len(res.Events) < maxEvents; bufIdx++ {
		n, err := f.ReadAt(buf, bufIdx*bufSize)
		if n < wmiBufHdrSize {
			break
		}
		if err != nil && !errors.Is(err, io.EOF) {
			break
		}
		chunk := buf[:n]

		bSize := binary.LittleEndian.Uint32(chunk[0:4])
		if int64(bSize) != bufSize {
			// Skip uninitialized / zeroed trailing buffer.
			continue
		}
		curOff := int(binary.LittleEndian.Uint32(chunk[48:52]))
		if curOff < wmiBufHdrSize || curOff > len(chunk) {
			continue
		}

		pos := wmiBufHdrSize
		for pos+16 <= curOff && len(res.Events) < maxEvents {
			recSize := int(binary.LittleEndian.Uint16(chunk[pos : pos+2]))
			hdrType := binary.LittleEndian.Uint16(chunk[pos+2 : pos+4])
			if recSize < 16 || pos+recSize > curOff || (hdrType&0xff00) != etwHeaderMarker {
				break
			}

			rec := chunk[pos : pos+recSize]
			if ev, raw, ok := decodeETWRecord(rec, hdrType, bufIdx, pos, recNum+1, srcName); ok {
				recNum++
				res.Events = append(res.Events, ev)
				res.Raw = append(res.Raw, raw)
			}

			// ETW records are 8-byte aligned inside each buffer.
			step := (recSize + 7) &^ 7
			if step <= 0 {
				break
			}
			pos += step
		}
	}

	return res, nil
}

func decodeETWRecord(rec []byte, hdrType uint16, bufIdx int64, bufOff int, seq int, srcName string) (model.Event, model.RawEvidence, bool) {
	var (
		tid       uint32
		pid       uint32
		rawTS     int64
		guid      string
		eventID   uint16
		version   uint8
		channel   uint8
		level     uint8
		opcode    uint8
		task      uint16
		keyword   uint64
		recKind   string
		headerLen int
	)

	switch hdrType {
	case 0xc011, 0xc012: // Modern EVENT_HEADER
		if len(rec) < 80 {
			return model.Event{}, model.RawEvidence{}, false
		}
		recKind = "event_header"
		headerLen = 80
		tid = binary.LittleEndian.Uint32(rec[8:12])
		pid = binary.LittleEndian.Uint32(rec[12:16])
		rawTS = int64(binary.LittleEndian.Uint64(rec[16:24]))
		guid = formatWindowsGUID(rec[24:40])
		eventID = binary.LittleEndian.Uint16(rec[40:42])
		version = rec[42]
		channel = rec[43]
		level = rec[44]
		opcode = rec[45]
		task = binary.LittleEndian.Uint16(rec[46:48])
		keyword = binary.LittleEndian.Uint64(rec[48:56])

	case 0xc001: // Classic EVENT_TRACE_HEADER
		if len(rec) < 48 {
			return model.Event{}, model.RawEvidence{}, false
		}
		recKind = "classic_trace_header"
		headerLen = 48
		version = uint8(binary.LittleEndian.Uint16(rec[4:6]))
		opcode = rec[6]
		level = rec[7]
		tid = binary.LittleEndian.Uint32(rec[8:12])
		pid = binary.LittleEndian.Uint32(rec[12:16])
		rawTS = int64(binary.LittleEndian.Uint64(rec[16:24]))
		guid = formatWindowsGUID(rec[24:40])

	default: // System trace header (0xC002..0xC00B)
		if len(rec) < 32 {
			return model.Event{}, model.RawEvidence{}, false
		}
		// Skip Buffer 0 offset 72 TRACE_LOGFILE_HEADER control record.
		if bufIdx == 0 && bufOff == wmiBufHdrSize {
			return model.Event{}, model.RawEvidence{}, false
		}
		recKind = "system_trace_header"
		headerLen = 32
		eventID = binary.LittleEndian.Uint16(rec[4:6])
		version = uint8(binary.LittleEndian.Uint16(rec[6:8]))
		tid = binary.LittleEndian.Uint32(rec[8:12])
		pid = binary.LittleEndian.Uint32(rec[12:16])
		rawTS = int64(binary.LittleEndian.Uint64(rec[16:24]))
		guid = eventTraceGUID
	}

	// Skip pure EventTrace logfile header record in buffer 0.
	if bufIdx == 0 && bufOff == wmiBufHdrSize && guid == eventTraceGUID {
		return model.Event{}, model.RawEvidence{}, false
	}

	providerName := knownProviders[guid]
	if providerName == "" {
		providerName = guid
	}

	var ts time.Time
	if rawTS >= minValidFT && rawTS <= maxValidFT {
		ts = time.Unix(0, (rawTS-filetimeEpoch)*100).UTC()
	}

	extra := map[string]string{
		"provider_guid": guid,
		"provider_name": providerName,
		"etw_event_id":  strconv.FormatUint(uint64(eventID), 10),
		"etw_version":   strconv.FormatUint(uint64(version), 10),
		"etw_channel":   strconv.FormatUint(uint64(channel), 10),
		"etw_level":     strconv.FormatUint(uint64(level), 10),
		"etw_opcode":    strconv.FormatUint(uint64(opcode), 10),
		"etw_task":      strconv.FormatUint(uint64(task), 10),
		"etw_keyword":   fmt.Sprintf("0x%016x", keyword),
		"thread_id":     strconv.FormatUint(uint64(tid), 10),
		"record_kind":   recKind,
		"payload_bytes": strconv.Itoa(len(rec) - headerLen),
		"buffer_index":  strconv.FormatInt(bufIdx, 10),
	}
	if ts.IsZero() && rawTS != 0 {
		extra["raw_timestamp"] = strconv.FormatInt(rawTS, 10)
	}

	rawObj := map[string]any{
		"source":        srcName,
		"seq":           seq,
		"buffer_index":  bufIdx,
		"buffer_offset": bufOff,
		"record_size":   len(rec),
		"header_type":   fmt.Sprintf("0x%04x", hdrType),
		"record_kind":   recKind,
		"provider_guid": guid,
		"provider_name": providerName,
		"event_id":      eventID,
		"pid":           pid,
		"tid":           tid,
		"level":         level,
		"opcode":        opcode,
		"task":          task,
		"keyword":       extra["etw_keyword"],
		"raw_timestamp": rawTS,
	}
	rawBytes, _ := json.Marshal(rawObj)

	ref := fmt.Sprintf("buf:%d@0x%x", bufIdx, bufOff)
	ev := model.Event{
		Timestamp:       ts,
		EventType:       model.EventETWRecord,
		Provider:        providerName,
		EventID:         int(eventID),
		PID:             int64(pid),
		ArtifactType:    model.ArtifactWindowsETL,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      0.9,
		Extra:           extra,
	}

	return ev, model.RawEvidence{
		SourceReference: ref,
		Raw:             string(rawBytes),
	}, true
}

func formatWindowsGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}
