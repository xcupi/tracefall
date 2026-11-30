// Package netflow parses network flow telemetry natively in Go (zero external
// dependencies):
//   - nfdump CSV exports (-o csv)
//   - nfdump JSON / NDJSON exports (-o json)
//   - Binary Cisco NetFlow v5 packets/streams
//   - Binary NetFlow v9 (RFC 3954) template + data FlowSet streams
//   - Binary IPFIX (RFC 7011) template + data Set streams
//
// All formats emit normalized EventNetworkConnection records with aligned
// bytes_to_server / bytes_to_client / packets_to_server / packets_to_client
// fields so Tracefall's C2 beaconing and data exfiltration hunting rules
// operate uniformly across PCAP, Zeek, Suricata, and NetFlow/IPFIX.
package netflow

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "netflow@1"
	maxFileBytes = 512 << 20 // 512 MiB
	maxEvents    = 100_000
	minEpoch     = 946684800  // 2000-01-01 UTC
	maxEpoch     = 4102444800 // 2100-01-01 UTC
)

// ErrNotNetFlow indicates the file is not a recognized flow telemetry format.
var ErrNotNetFlow = errors.New("netflow: unrecognized NetFlow/IPFIX/nfdump format")

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, and parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactNetFlow }

// Detect matches common nfdump, NetFlow, and IPFIX filenames. All matches are
// verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if strings.Contains(base, "netflow") || strings.Contains(base, "ipfix") || strings.Contains(base, "nfdump") || strings.HasPrefix(base, "nfcapd") {
		return true
	}
	return strings.Contains(norm, "/netflow/") || strings.Contains(norm, "/ipfix/") || strings.Contains(norm, "/nfdump/")
}

// DetectContent recognizes nfdump CSV/JSON or binary NetFlow v5/v9/IPFIX headers.
func (Parser) DetectContent(header []byte) bool {
	return sniffFlowFormat(header) != ""
}

// ConfirmContent validates the flow format header before parsing.
func (Parser) ConfirmContent(header []byte) bool {
	return sniffFlowFormat(header) != ""
}

func sniffFlowFormat(header []byte) string {
	if len(header) < 16 {
		return ""
	}
	// Check text formats first if no NUL bytes.
	if bytes.IndexByte(header, 0x00) < 0 {
		trimmed := strings.TrimSpace(string(header))
		firstLine := trimmed
		if nl := strings.IndexByte(firstLine, '\n'); nl >= 0 {
			firstLine = strings.TrimSpace(firstLine[:nl])
		}
		// nfdump CSV header: ts,te,td,sa,da,sp,dp,pr,...
		low := strings.ToLower(firstLine)
		if strings.HasPrefix(low, "ts,te,td,sa,da,sp,dp,pr") {
			return "nfdump_csv"
		}
		// nfdump JSON / NDJSON
		if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) &&
			(strings.Contains(trimmed, `"src4_addr"`) || strings.Contains(trimmed, `"src6_addr"`)) &&
			(strings.Contains(trimmed, `"dst4_addr"`) || strings.Contains(trimmed, `"dst6_addr"`)) &&
			strings.Contains(trimmed, `"in_bytes"`) {
			return "nfdump_json"
		}
		return ""
	}

	// Binary NetFlow v5 / v9 / IPFIX (v10)
	ver := binary.BigEndian.Uint16(header[0:2])
	switch ver {
	case 5:
		if len(header) >= 72 {
			cnt := binary.BigEndian.Uint16(header[2:4])
			unixSecs := binary.BigEndian.Uint32(header[8:12])
			if cnt >= 1 && cnt <= 30 && unixSecs >= minEpoch && unixSecs <= maxEpoch {
				return "netflow_v5"
			}
		}
	case 9:
		if len(header) >= 24 {
			cnt := binary.BigEndian.Uint16(header[2:4])
			unixSecs := binary.BigEndian.Uint32(header[8:12])
			fsID := binary.BigEndian.Uint16(header[20:22])
			fsLen := binary.BigEndian.Uint16(header[22:24])
			if cnt >= 1 && cnt <= 1000 && unixSecs >= minEpoch && unixSecs <= maxEpoch &&
				(fsID == 0 || fsID == 1 || fsID >= 256) && fsLen >= 4 {
				return "netflow_v9"
			}
		}
	case 10: // IPFIX RFC 7011
		if len(header) >= 20 {
			msgLen := binary.BigEndian.Uint16(header[2:4])
			exportTime := binary.BigEndian.Uint32(header[4:8])
			setID := binary.BigEndian.Uint16(header[16:18])
			setLen := binary.BigEndian.Uint16(header[18:20])
			if msgLen >= 20 && exportTime >= minEpoch && exportTime <= maxEpoch &&
				(setID == 2 || setID == 3 || setID >= 256) && setLen >= 4 && int(setLen) <= int(msgLen)-16 {
				return "ipfix"
			}
		}
	}
	return ""
}

// Parse reads a NetFlow/IPFIX/nfdump file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext detects the exact flow format and emits EventNetworkConnection records.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("netflow: file exceeds %d bytes", maxFileBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var probe [512]byte
	n, _ := io.ReadFull(f, probe[:])
	format := sniffFlowFormat(probe[:n])
	if format == "" {
		return parsers.ParseResult{}, ErrNotNetFlow
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return parsers.ParseResult{}, err
	}

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = filepath.Base(absPath)
	}

	switch format {
	case "nfdump_csv":
		return parseNfdumpCSV(f, evPath)
	case "nfdump_json":
		return parseNfdumpJSON(f, evPath)
	case "netflow_v5":
		data, err := io.ReadAll(io.LimitReader(f, maxFileBytes))
		if err != nil {
			return parsers.ParseResult{}, err
		}
		return parseNetFlowV5(data, evPath), nil
	case "netflow_v9":
		data, err := io.ReadAll(io.LimitReader(f, maxFileBytes))
		if err != nil {
			return parsers.ParseResult{}, err
		}
		return parseNetFlowV9(data, evPath), nil
	case "ipfix":
		data, err := io.ReadAll(io.LimitReader(f, maxFileBytes))
		if err != nil {
			return parsers.ParseResult{}, err
		}
		return parseIPFIX(data, evPath), nil
	default:
		return parsers.ParseResult{}, ErrNotNetFlow
	}
}

type flowRec struct {
	Timestamp time.Time
	EndTime   time.Time
	Duration  string
	SrcIP     string
	SrcPort   int
	DstIP     string
	DstPort   int
	Proto     string
	TCPFlags  string
	InBytes   uint64
	OutBytes  uint64
	InPkts    uint64
	OutPkts   uint64
	Format    string
	Raw       string
}

func appendFlowEvent(res *parsers.ParseResult, evPath string, seq int, fr flowRec) {
	ref := fmt.Sprintf("%s:%d", fr.Format, seq)
	extra := map[string]string{
		"flow_format":       fr.Format,
		"protocol":          strings.ToLower(fr.Proto),
		"bytes_to_server":   strconv.FormatUint(fr.InBytes, 10),
		"bytes_to_client":   strconv.FormatUint(fr.OutBytes, 10),
		"packets_to_server": strconv.FormatUint(fr.InPkts, 10),
		"packets_to_client": strconv.FormatUint(fr.OutPkts, 10),
	}
	if fr.SrcPort > 0 {
		extra["client_port"] = strconv.Itoa(fr.SrcPort)
	}
	if fr.Duration != "" {
		extra["duration"] = fr.Duration
	}
	if !fr.EndTime.IsZero() {
		extra["last_seen_utc"] = fr.EndTime.UTC().Format(time.RFC3339Nano)
	}
	if fr.TCPFlags != "" {
		extra["tcp_flags"] = fr.TCPFlags
	}
	raw := fr.Raw
	if raw == "" {
		b, _ := json.Marshal(map[string]any{
			"format": fr.Format, "src": fr.SrcIP, "src_port": fr.SrcPort,
			"dst": fr.DstIP, "dst_port": fr.DstPort, "proto": fr.Proto,
			"bytes_to_server": fr.InBytes, "bytes_to_client": fr.OutBytes,
			"packets_to_server": fr.InPkts, "packets_to_client": fr.OutPkts,
		})
		raw = string(b)
	}
	res.Events = append(res.Events, model.Event{
		Timestamp:       fr.Timestamp.UTC(),
		EventType:       model.EventNetworkConnection,
		Provider:        "NetFlow-" + fr.Format,
		FilePath:        evPath,
		NetworkSource:   fr.SrcIP,
		NetworkDest:     fr.DstIP,
		NetworkDestPort: fr.DstPort,
		ArtifactType:    model.ArtifactNetFlow,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	})
	res.Raw = append(res.Raw, model.RawEvidence{SourceReference: ref, Raw: raw})
}

func parseNfdumpCSV(r io.Reader, evPath string) (parsers.ParseResult, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	hdr, err := cr.Read()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	idx := make(map[string]int, len(hdr))
	for i, h := range hdr {
		idx[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(row []string, name string) string {
		if i, ok := idx[name]; ok && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}

	var res parsers.ParseResult
	seq := 0
	for len(res.Events) < maxEvents {
		row, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(row) < 8 {
			continue
		}
		// Skip nfdump summary footer lines ("Summary", "Time window", etc.)
		sa := get(row, "sa")
		da := get(row, "da")
		if _, err1 := netip.ParseAddr(sa); err1 != nil {
			continue
		}
		if _, err2 := netip.ParseAddr(da); err2 != nil {
			continue
		}
		sp, _ := strconv.Atoi(get(row, "sp"))
		dp, _ := strconv.Atoi(get(row, "dp"))
		inB, _ := strconv.ParseUint(get(row, "ibyt"), 10, 64)
		outB, _ := strconv.ParseUint(get(row, "obyt"), 10, 64)
		inP, _ := strconv.ParseUint(get(row, "ipkt"), 10, 64)
		outP, _ := strconv.ParseUint(get(row, "opkt"), 10, 64)

		seq++
		appendFlowEvent(&res, evPath, seq, flowRec{
			Timestamp: parseFlowTime(get(row, "ts")),
			EndTime:   parseFlowTime(get(row, "te")),
			Duration:  get(row, "td"),
			SrcIP:     sa,
			SrcPort:   sp,
			DstIP:     da,
			DstPort:   dp,
			Proto:     normalizeProto(get(row, "pr")),
			TCPFlags:  get(row, "flg"),
			InBytes:   inB,
			OutBytes:  outB,
			InPkts:    inP,
			OutPkts:   outP,
			Format:    "nfdump_csv",
			Raw:       strings.Join(row, ","),
		})
	}
	return res, nil
}

type nfdumpJSONRec struct {
	First      string      `json:"first"`
	Last       string      `json:"last"`
	Src4       string      `json:"src4_addr"`
	Src6       string      `json:"src6_addr"`
	Dst4       string      `json:"dst4_addr"`
	Dst6       string      `json:"dst6_addr"`
	SrcPort    int         `json:"src_port"`
	DstPort    int         `json:"dst_port"`
	Proto      json.Number `json:"proto"`
	TCPFlags   string      `json:"tcp_flags"`
	InBytes    uint64      `json:"in_bytes"`
	OutBytes   uint64      `json:"out_bytes"`
	InPackets  uint64      `json:"in_packets"`
	OutPackets uint64      `json:"out_packets"`
}

func parseNfdumpJSON(r io.Reader, evPath string) (parsers.ParseResult, error) {
	var res parsers.ParseResult
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	seq := 0

	emitRec := func(nr nfdumpJSONRec, raw string) {
		src := nr.Src4
		if src == "" {
			src = nr.Src6
		}
		dst := nr.Dst4
		if dst == "" {
			dst = nr.Dst6
		}
		if src == "" || dst == "" {
			return
		}
		seq++
		appendFlowEvent(&res, evPath, seq, flowRec{
			Timestamp: parseFlowTime(nr.First),
			EndTime:   parseFlowTime(nr.Last),
			SrcIP:     src,
			SrcPort:   nr.SrcPort,
			DstIP:     dst,
			DstPort:   nr.DstPort,
			Proto:     normalizeProto(nr.Proto.String()),
			TCPFlags:  nr.TCPFlags,
			InBytes:   nr.InBytes,
			OutBytes:  nr.OutBytes,
			InPkts:    nr.InPackets,
			OutPkts:   nr.OutPackets,
			Format:    "nfdump_json",
			Raw:       raw,
		})
	}

	var allBuf bytes.Buffer
	isArray := false
	firstSeen := false
	for sc.Scan() && len(res.Events) < maxEvents {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if !firstSeen {
			firstSeen = true
			if strings.HasPrefix(line, "[") {
				isArray = true
			}
		}
		if isArray {
			allBuf.WriteString(line)
			allBuf.WriteByte('\n')
			continue
		}
		var nr nfdumpJSONRec
		if err := json.Unmarshal([]byte(line), &nr); err == nil {
			emitRec(nr, line)
		}
	}
	if isArray {
		var list []nfdumpJSONRec
		if err := json.Unmarshal(allBuf.Bytes(), &list); err == nil {
			for _, nr := range list {
				if len(res.Events) >= maxEvents {
					break
				}
				emitRec(nr, "")
			}
		}
	}
	return res, sc.Err()
}

// parseNetFlowV5 decodes a stream of binary Cisco NetFlow v5 packets (24-byte
// header + count * 48-byte records).
func parseNetFlowV5(data []byte, evPath string) parsers.ParseResult {
	var res parsers.ParseResult
	pos := 0
	seq := 0
	for pos+24 <= len(data) && len(res.Events) < maxEvents {
		ver := binary.BigEndian.Uint16(data[pos : pos+2])
		cnt := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		if ver != 5 || cnt < 1 || cnt > 30 || pos+24+cnt*48 > len(data) {
			break
		}
		sysUptime := binary.BigEndian.Uint32(data[pos+4 : pos+8])
		unixSecs := int64(binary.BigEndian.Uint32(data[pos+8 : pos+12]))
		unixNsecs := int64(binary.BigEndian.Uint32(data[pos+12 : pos+16]))
		exportTime := time.Unix(unixSecs, unixNsecs).UTC()
		pos += 24

		for i := 0; i < cnt && len(res.Events) < maxEvents; i++ {
			rec := data[pos : pos+48]
			pos += 48
			srcIP, _ := netip.AddrFromSlice(rec[0:4])
			dstIP, _ := netip.AddrFromSlice(rec[4:8])
			pkts := uint64(binary.BigEndian.Uint32(rec[16:20]))
			octets := uint64(binary.BigEndian.Uint32(rec[20:24]))
			firstUp := binary.BigEndian.Uint32(rec[24:28])
			lastUp := binary.BigEndian.Uint32(rec[28:32])
			srcPort := int(binary.BigEndian.Uint16(rec[32:34]))
			dstPort := int(binary.BigEndian.Uint16(rec[34:36]))
			tcpFlags := rec[37]
			proto := rec[38]

			ts := exportTime
			if sysUptime >= firstUp {
				ts = exportTime.Add(-time.Duration(sysUptime-firstUp) * time.Millisecond)
			}
			endTS := exportTime
			if sysUptime >= lastUp {
				endTS = exportTime.Add(-time.Duration(sysUptime-lastUp) * time.Millisecond)
			}

			seq++
			appendFlowEvent(&res, evPath, seq, flowRec{
				Timestamp: ts,
				EndTime:   endTS,
				SrcIP:     srcIP.String(),
				SrcPort:   srcPort,
				DstIP:     dstIP.String(),
				DstPort:   dstPort,
				Proto:     protoName(proto),
				TCPFlags:  formatTCPFlags(tcpFlags),
				InBytes:   octets,
				InPkts:    pkts,
				Format:    "netflow_v5",
			})
		}
	}
	return res
}

type templateField struct {
	Type   uint16
	Length uint16
}

// parseNetFlowV9 decodes binary NetFlow v9 (RFC 3954) template + data FlowSet packets.
func parseNetFlowV9(data []byte, evPath string) parsers.ParseResult {
	var res parsers.ParseResult
	templates := make(map[uint16][]templateField)
	pos := 0
	seq := 0

	for pos+20 <= len(data) && len(res.Events) < maxEvents {
		ver := binary.BigEndian.Uint16(data[pos : pos+2])
		if ver != 9 {
			break
		}
		unixSecs := int64(binary.BigEndian.Uint32(data[pos+8 : pos+12]))
		exportTS := time.Unix(unixSecs, 0).UTC()
		pos += 20

		for pos+4 <= len(data) && len(res.Events) < maxEvents {
			// Check if a new NetFlow v9 packet header starts here (version == 9).
			fsID := binary.BigEndian.Uint16(data[pos : pos+2])
			fsLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
			if fsID == 9 && pos+20 <= len(data) {
				nextEpoch := binary.BigEndian.Uint32(data[pos+8 : pos+12])
				if nextEpoch >= minEpoch && nextEpoch <= maxEpoch {
					break
				}
			}
			if fsLen < 4 || pos+fsLen > len(data) {
				pos = len(data)
				break
			}
			body := data[pos+4 : pos+fsLen]
			pos += fsLen

			if fsID == 0 { // Template FlowSet
				parseTemplateSet(body, false, templates)
			} else if fsID >= 256 {
				if fields, ok := templates[fsID]; ok {
					decodeDataSet(body, fields, exportTS, "netflow_v9", evPath, &seq, &res)
				}
			}
		}
	}
	return res
}

// parseIPFIX decodes binary IPFIX (RFC 7011, version 10) message streams.
func parseIPFIX(data []byte, evPath string) parsers.ParseResult {
	var res parsers.ParseResult
	templates := make(map[uint16][]templateField)
	pos := 0
	seq := 0

	for pos+16 <= len(data) && len(res.Events) < maxEvents {
		ver := binary.BigEndian.Uint16(data[pos : pos+2])
		msgLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		if ver != 10 || msgLen < 16 || pos+msgLen > len(data) {
			break
		}
		exportTime := int64(binary.BigEndian.Uint32(data[pos+4 : pos+8]))
		exportTS := time.Unix(exportTime, 0).UTC()

		msgEnd := pos + msgLen
		spos := pos + 16
		for spos+4 <= msgEnd && len(res.Events) < maxEvents {
			setID := binary.BigEndian.Uint16(data[spos : spos+2])
			setLen := int(binary.BigEndian.Uint16(data[spos+2 : spos+4]))
			if setLen < 4 || spos+setLen > msgEnd {
				break
			}
			body := data[spos+4 : spos+setLen]
			spos += setLen

			if setID == 2 { // IPFIX Template Set
				parseTemplateSet(body, true, templates)
			} else if setID >= 256 {
				if fields, ok := templates[setID]; ok {
					decodeDataSet(body, fields, exportTS, "ipfix", evPath, &seq, &res)
				}
			}
		}
		pos = msgEnd
	}
	return res
}

func parseTemplateSet(body []byte, isIPFIX bool, templates map[uint16][]templateField) {
	pos := 0
	for pos+4 <= len(body) {
		tmplID := binary.BigEndian.Uint16(body[pos : pos+2])
		fieldCnt := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if tmplID < 256 || fieldCnt == 0 {
			break
		}
		fields := make([]templateField, 0, fieldCnt)
		for i := 0; i < fieldCnt && pos+4 <= len(body); i++ {
			ft := binary.BigEndian.Uint16(body[pos : pos+2])
			fl := binary.BigEndian.Uint16(body[pos+2 : pos+4])
			pos += 4
			if isIPFIX && (ft&0x8000) != 0 {
				// Enterprise number (4 bytes)
				if pos+4 > len(body) {
					return
				}
				pos += 4
				ft &= 0x7fff
			}
			fields = append(fields, templateField{Type: ft, Length: fl})
		}
		if len(fields) == fieldCnt {
			templates[tmplID] = fields
		}
	}
}

func decodeDataSet(body []byte, fields []templateField, exportTS time.Time, format, evPath string, seq *int, res *parsers.ParseResult) {
	recLen := 0
	for _, f := range fields {
		if f.Length == 0 || f.Length == 65535 {
			return // variable-length IEs not decoded in fixed-record pass
		}
		recLen += int(f.Length)
	}
	if recLen == 0 {
		return
	}

	for pos := 0; pos+recLen <= len(body) && len(res.Events) < maxEvents; pos += recLen {
		fr := flowRec{Timestamp: exportTS, Format: format}
		off := pos
		for _, f := range fields {
			val := body[off : off+int(f.Length)]
			off += int(f.Length)
			switch f.Type {
			case 8, 27: // sourceIPv4Address / sourceIPv6Address
				if ip, ok := netip.AddrFromSlice(val); ok {
					fr.SrcIP = ip.String()
				}
			case 12, 28: // destinationIPv4Address / destinationIPv6Address
				if ip, ok := netip.AddrFromSlice(val); ok {
					fr.DstIP = ip.String()
				}
			case 7: // sourceTransportPort
				fr.SrcPort = int(readBigUint(val))
			case 11: // destinationTransportPort
				fr.DstPort = int(readBigUint(val))
			case 4: // protocolIdentifier
				fr.Proto = protoName(uint8(readBigUint(val)))
			case 6: // tcpControlBits
				fr.TCPFlags = formatTCPFlags(uint8(readBigUint(val)))
			case 1: // octetDeltaCount
				fr.InBytes = readBigUint(val)
			case 2: // packetDeltaCount
				fr.InPkts = readBigUint(val)
			case 23: // postOctetDeltaCount
				fr.OutBytes = readBigUint(val)
			case 24: // postPacketDeltaCount
				fr.OutPkts = readBigUint(val)
			case 152: // flowStartMilliseconds
				if ms := int64(readBigUint(val)); ms > 0 {
					fr.Timestamp = time.UnixMilli(ms).UTC()
				}
			case 153: // flowEndMilliseconds
				if ms := int64(readBigUint(val)); ms > 0 {
					fr.EndTime = time.UnixMilli(ms).UTC()
				}
			case 150: // flowStartSeconds
				if sec := int64(readBigUint(val)); sec >= minEpoch && sec <= maxEpoch {
					fr.Timestamp = time.Unix(sec, 0).UTC()
				}
			}
		}
		if fr.SrcIP != "" && fr.DstIP != "" {
			*seq++
			appendFlowEvent(res, evPath, *seq, fr)
		}
	}
}

func readBigUint(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v
}

func parseFlowTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05.000",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05.000",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func normalizeProto(p string) string {
	p = strings.TrimSpace(strings.ToUpper(p))
	switch p {
	case "6", "TCP":
		return "tcp"
	case "17", "UDP":
		return "udp"
	case "1", "ICMP":
		return "icmp"
	case "58", "ICMP6", "ICMPV6":
		return "icmpv6"
	default:
		return strings.ToLower(p)
	}
}

func protoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmpv6"
	default:
		return strconv.Itoa(int(p))
	}
}

func formatTCPFlags(f uint8) string {
	var b [6]byte
	bits := [6]struct {
		mask byte
		ch   byte
	}{{0x20, 'U'}, {0x10, 'A'}, {0x08, 'P'}, {0x04, 'R'}, {0x02, 'S'}, {0x01, 'F'}}
	for i, x := range bits {
		if f&x.mask != 0 {
			b[i] = x.ch
		} else {
			b[i] = '.'
		}
	}
	return string(b[:])
}
