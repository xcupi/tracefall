package pcap

import (
	"encoding/binary"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	defaultMaxTDS   = 25_000
	tdsTypeSQLBatch = 0x01
	tdsTypeRPC      = 0x03
	tdsTypeLogin7   = 0x10
	tdsTypePreLogin = 0x12
)

var reTDSPassword = regexp.MustCompile(`(?i)(password\s*=\s*N?'(?:[^']|'')*'|identified\s+by\s+'(?:[^']|'')*')`)

// TDSRecord captures one Microsoft SQL Server Tabular Data Stream ([MS-TDS])
// LOGIN7 metadata, SQL Batch, or RPC request observed on TCP port 1433.
// Passwords in LOGIN7 packets are never read, and PASSWORD literals in SQL
// batches are redacted.
type TDSRecord struct {
	Time       time.Time
	Client     netip.Addr
	Server     netip.Addr
	ClientPort uint16
	ServerPort uint16
	PacketType string // "login7", "sql_batch", "rpc"
	User       string
	ClientHost string
	AppName    string
	ServerName string
	Database   string
	ProcName   string
	Statement  string
}

// inspectTDS parses client-to-server [MS-TDS] packets on TCP/1433 (or flows
// already identified as TDS).
func (a *analyzer) inspectTDS(f *flow, toServer bool, t time.Time, p []byte) bool {
	if !toServer || len(p) < 8 {
		return false
	}
	if !f.isTDS && f.server.port != 1433 {
		return false
	}

	pktType := p[0]
	status := p[1]
	pktLen := int(binary.BigEndian.Uint16(p[2:4]))
	pktID := p[6]
	window := p[7]
	if status > 0x1f || window != 0 || pktID == 0 || pktLen < 8 || pktLen > len(p) {
		return false
	}

	body := p[8:pktLen]
	switch pktType {
	case tdsTypePreLogin:
		if len(body) >= 5 {
			f.isTDS = true
			if f.conv != nil && f.conv.Application == "" {
				f.conv.Application = "mssql_tds"
			}
			return true
		}
		return false

	case tdsTypeLogin7:
		rec, ok := parseTDSLogin7(body)
		if !ok {
			return false
		}
		f.isTDS = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "mssql_tds"
		}
		rec.Time = t
		rec.Client, rec.Server = f.client.ip, f.server.ip
		rec.ClientPort, rec.ServerPort = f.client.port, f.server.port
		a.emitTDS(rec)
		return true

	case tdsTypeSQLBatch:
		stmt := parseTDSSQLBatch(body)
		if stmt == "" {
			return false
		}
		f.isTDS = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "mssql_tds"
		}
		a.emitTDS(TDSRecord{
			Time:       t,
			Client:     f.client.ip,
			Server:     f.server.ip,
			ClientPort: f.client.port,
			ServerPort: f.server.port,
			PacketType: "sql_batch",
			Statement:  redactTDSStatement(stmt),
		})
		return true

	case tdsTypeRPC:
		proc, detail := parseTDSRPC(body)
		if proc == "" {
			return false
		}
		f.isTDS = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "mssql_tds"
		}
		a.emitTDS(TDSRecord{
			Time:       t,
			Client:     f.client.ip,
			Server:     f.server.ip,
			ClientPort: f.client.port,
			ServerPort: f.server.port,
			PacketType: "rpc",
			ProcName:   proc,
			Statement:  redactTDSStatement(detail),
		})
		return true
	}

	return false
}

func (a *analyzer) emitTDS(rec TDSRecord) {
	maxTDS := a.lim.MaxTDS
	if maxTDS <= 0 {
		maxTDS = defaultMaxTDS
	}
	if len(a.an.TDS) >= maxTDS {
		a.note("TDS record limit reached: further SQL Server wire messages are not recorded")
		return
	}
	a.an.TDS = append(a.an.TDS, rec)
}

// parseTDSLogin7 extracts non-secret client identity fields from a [MS-TDS]
// LOGIN7 packet (section 2.2.6.4). Password offset/length fields (offsets
// 44..48) are deliberately ignored.
func parseTDSLogin7(body []byte) (TDSRecord, bool) {
	if len(body) < 86 {
		return TDSRecord{}, false
	}
	totalLen := int(binary.LittleEndian.Uint32(body[0:4]))
	if totalLen < 86 || totalLen > len(body)+4 {
		return TDSRecord{}, false
	}
	readField := func(offPos int) string {
		off := int(binary.LittleEndian.Uint16(body[offPos : offPos+2]))
		cch := int(binary.LittleEndian.Uint16(body[offPos+2 : offPos+4]))
		byteLen := cch * 2
		if cch == 0 || off < 36 || off+byteLen > len(body) || byteLen > 512 {
			return ""
		}
		return decodeTDSUTF16LE(body[off : off+byteLen])
	}
	// Fixed LOGIN7 offset/length pairs (starting at byte 36):
	// 36: HostName, 40: UserName, 44: Password (SKIPPED!), 48: AppName, 52: ServerName, 68: Database
	rec := TDSRecord{
		PacketType: "login7",
		ClientHost: readField(36),
		User:       readField(40),
		AppName:    readField(48),
		ServerName: readField(52),
		Database:   readField(68),
	}
	if rec.User == "" && rec.ClientHost == "" && rec.AppName == "" {
		return TDSRecord{}, false
	}
	return rec, true
}

func skipTDSAllHeaders(body []byte) []byte {
	// TDS 7.2+ ALL_HEADERS: TotalLength (4 bytes) + HeaderLength (4) + HeaderType (2: 0x0001..0x0003)
	if len(body) >= 10 {
		totalLen := int(binary.LittleEndian.Uint32(body[0:4]))
		if totalLen >= 10 && totalLen < len(body) {
			hType := binary.LittleEndian.Uint16(body[8:10])
			if hType >= 1 && hType <= 3 {
				return body[totalLen:]
			}
		}
	}
	return body
}

func parseTDSSQLBatch(body []byte) string {
	sqlBytes := skipTDSAllHeaders(body)
	if len(sqlBytes) < 4 {
		return ""
	}
	s := strings.TrimSpace(decodeTDSUTF16LE(sqlBytes))
	if len(s) < 3 || !isMostlyPrintable(s) {
		return ""
	}
	if len(s) > 1024 {
		s = s[:1024]
	}
	return s
}

func parseTDSRPC(body []byte) (procName, detail string) {
	b := skipTDSAllHeaders(body)
	if len(b) < 4 {
		return "", ""
	}
	nameChars := int(binary.LittleEndian.Uint16(b[0:2]))
	if nameChars == 0xffff {
		// Well-known numeric ProcID (e.g., 10 = sp_executesql)
		if len(b) < 4 {
			return "", ""
		}
		procID := binary.LittleEndian.Uint16(b[2:4])
		switch procID {
		case 10:
			procName = "sp_executesql"
		case 11:
			procName = "sp_prepare"
		case 12:
			procName = "sp_execute"
		default:
			return "", ""
		}
		detail = extractReadableUTF16Snippet(b[4:])
		return procName, detail
	}
	byteLen := nameChars * 2
	if nameChars == 0 || nameChars > 128 || 2+byteLen > len(b) {
		return "", ""
	}
	procName = strings.TrimSpace(decodeTDSUTF16LE(b[2 : 2+byteLen]))
	if procName == "" || !isMostlyPrintable(procName) {
		return "", ""
	}
	detail = extractReadableUTF16Snippet(b[2+byteLen:])
	return procName, detail
}

func extractReadableUTF16Snippet(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	// Scan for UTF-16LE ASCII run (e.g. command argument passed to xp_cmdshell / sp_executesql).
	var best string
	for start := 0; start+6 <= len(b); start++ {
		var run []byte
		pos := start
		for pos+1 < len(b) && b[pos] >= 0x20 && b[pos] <= 0x7e && b[pos+1] == 0x00 && len(run) < 512 {
			run = append(run, b[pos])
			pos += 2
		}
		if len(run) > len(best) {
			best = string(run)
		}
		if len(run) >= 8 {
			start = pos
		}
	}
	if len(best) < 4 {
		return ""
	}
	return strings.TrimSpace(best)
}

func decodeTDSUTF16LE(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return strings.ReplaceAll(string(utf16.Decode(u16)), "\x00", "")
}

func isMostlyPrintable(s string) bool {
	if len(s) == 0 {
		return false
	}
	printable := 0
	for _, r := range s {
		if (r >= 0x20 && r <= 0x7e) || r == '\r' || r == '\n' || r == '\t' {
			printable++
		}
	}
	return printable*10 >= len([]rune(s))*8
}

func redactTDSStatement(s string) string {
	if s == "" {
		return ""
	}
	return reTDSPassword.ReplaceAllString(s, "PASSWORD='[REDACTED]'")
}
