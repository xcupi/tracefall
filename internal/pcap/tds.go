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
	maxTDSBuf       = 64 << 10
	maxTDSSQLBytes  = 4096
	tdsTypeSQLBatch = 0x01
	tdsTypeRPC      = 0x03
	tdsTypeLogin7   = 0x10
	tdsTypePreLogin = 0x12
)

var (
	reTDSPassword       = regexp.MustCompile(`(?i)(password\s*=\s*N?'(?:[^']|'')*'|identified\s+by\s+'(?:[^']|'')*')`)
	reTDSBulkInsert     = regexp.MustCompile(`(?i)\bbulk\s+insert\b`)
	reTDSExecAt         = regexp.MustCompile(`(?i)\bexec(?:ute)?\s*\([^)]+\)\s+at\b`)
	reTDSXPCmdshellCall = regexp.MustCompile(`(?i)\bxp_cmdshell\b\s*(?:\(\s*)?(?:N)?'`)
)

// TDSRecord captures one Microsoft SQL Server Tabular Data Stream ([MS-TDS])
// LOGIN7 metadata, SQL Batch, or RPC request observed on TCP port 1433.
// Passwords in LOGIN7 packets are never read, and PASSWORD literals in SQL
// batches are redacted.
type TDSRecord struct {
	Time           time.Time
	Client         netip.Addr
	Server         netip.Addr
	ClientPort     uint16
	ServerPort     uint16
	PacketType     string // "login7", "sql_batch", "rpc"
	User           string
	ClientHost     string
	AppName        string
	ServerName     string
	Database       string
	ProcName       string
	Statement      string
	XPCmdshell     bool     // true when xp_cmdshell execution is detected
	XPCmdshellCmd  string   // extracted shell command from xp_cmdshell '...' or RPC arg
	AttackPatterns []string // high-value MSSQL attack patterns detected in SQL/RPC
}

// inspectTDS parses client-to-server [MS-TDS] packets on TCP/1433 (or flows
// already identified as TDS), supporting both single-packet and multi-packet
// (segmented / EOM) TDS messages while preserving exact packet UTC timestamps.
func (a *analyzer) inspectTDS(f *flow, toServer bool, t time.Time, p []byte) bool {
	if !toServer || len(p) == 0 {
		return false
	}
	if !f.isTDS && f.server.port != 1433 {
		return false
	}

	var buf []byte
	if len(f.tdsBuf) > 0 {
		if len(f.tdsBuf)+len(p) > maxTDSBuf {
			f.tdsBuf = nil
			f.tdsMsgBuf = nil
			f.tdsMsgType = 0
			f.tdsMsgTime = time.Time{}
			return false
		}
		f.tdsBuf = append(f.tdsBuf, p...)
		buf = f.tdsBuf
	} else {
		buf = p
	}

	matched := false
	for len(buf) >= 8 {
		pktType := buf[0]
		status := buf[1]
		pktLen := int(binary.BigEndian.Uint16(buf[2:4]))
		pktID := buf[6]
		window := buf[7]

		validType := pktType == tdsTypePreLogin || pktType == tdsTypeLogin7 || pktType == tdsTypeSQLBatch || pktType == tdsTypeRPC
		if !validType || status > 0x1f || window != 0 || pktLen < 8 || pktLen > maxTDSBuf || (!f.isTDS && pktID == 0) {
			f.tdsBuf = nil
			return matched
		}
		if pktLen > len(buf) {
			// Incomplete TDS packet split across TCP segments; buffer remaining bytes until complete.
			f.tdsBuf = append([]byte(nil), buf...)
			if f.tdsMsgTime.IsZero() {
				f.tdsMsgTime = t.UTC()
			}
			return matched
		}

		body := buf[8:pktLen]
		buf = buf[pktLen:]
		eom := status&0x01 != 0

		if len(f.tdsMsgBuf) == 0 && eom {
			msgTime := t.UTC()
			if !f.tdsMsgTime.IsZero() {
				msgTime = f.tdsMsgTime
				f.tdsMsgTime = time.Time{}
			}
			if a.dispatchTDSMessage(f, pktType, msgTime, body) {
				matched = true
			}
			continue
		}

		// Multi-packet TDS message (EOM=0 followed by final EOM=1 packet).
		if len(f.tdsMsgBuf) == 0 {
			f.tdsMsgType = pktType
			if f.tdsMsgTime.IsZero() {
				f.tdsMsgTime = t.UTC()
			}
		}
		if len(f.tdsMsgBuf)+len(body) <= maxTDSBuf {
			f.tdsMsgBuf = append(f.tdsMsgBuf, body...)
		}
		if eom {
			msgType := f.tdsMsgType
			msgTime := f.tdsMsgTime
			msgBody := f.tdsMsgBuf
			f.tdsMsgBuf = nil
			f.tdsMsgType = 0
			f.tdsMsgTime = time.Time{}
			if a.dispatchTDSMessage(f, msgType, msgTime, msgBody) {
				matched = true
			}
		}
	}

	if len(buf) > 0 && len(buf) < 8 {
		f.tdsBuf = append([]byte(nil), buf...)
		if f.tdsMsgTime.IsZero() {
			f.tdsMsgTime = t.UTC()
		}
	} else if len(buf) == 0 {
		f.tdsBuf = nil
	}
	return matched
}

func (a *analyzer) dispatchTDSMessage(f *flow, pktType byte, t time.Time, body []byte) bool {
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
		rec.Time = t.UTC()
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
		redacted := redactTDSStatement(stmt)
		patterns, xpCmd, xpCmdLine := detectMSSQLAttackPatterns("", redacted)
		a.emitTDS(TDSRecord{
			Time:           t.UTC(),
			Client:         f.client.ip,
			Server:         f.server.ip,
			ClientPort:     f.client.port,
			ServerPort:     f.server.port,
			PacketType:     "sql_batch",
			Statement:      redacted,
			XPCmdshell:     xpCmd,
			XPCmdshellCmd:  xpCmdLine,
			AttackPatterns: patterns,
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
		redacted := redactTDSStatement(detail)
		patterns, xpCmd, xpCmdLine := detectMSSQLAttackPatterns(proc, redacted)
		a.emitTDS(TDSRecord{
			Time:           t.UTC(),
			Client:         f.client.ip,
			Server:         f.server.ip,
			ClientPort:     f.client.port,
			ServerPort:     f.server.port,
			PacketType:     "rpc",
			ProcName:       proc,
			Statement:      redacted,
			XPCmdshell:     xpCmd,
			XPCmdshellCmd:  xpCmdLine,
			AttackPatterns: patterns,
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
	// TDS 7.2+ ALL_HEADERS:
	//   TotalLength (4 bytes LE) followed by zero or more Header blocks:
	//   HeaderLength (4 bytes LE) + HeaderType (2 bytes LE: 0x0001..0x0003) + HeaderData
	if len(body) >= 4 {
		totalLen := int(binary.LittleEndian.Uint32(body[0:4]))
		// Empty ALL_HEADERS (TotalLength == 4) immediately followed by UTF-16LE payload.
		if totalLen == 4 && len(body) >= 8 && body[5] == 0x00 && (body[4] >= 0x20 && body[4] <= 0x7e || body[4] == '\r' || body[4] == '\n' || body[4] == '\t') {
			return body[4:]
		}
		if len(body) >= 10 && totalLen >= 10 && totalLen < len(body) {
			hdrLen := int(binary.LittleEndian.Uint32(body[4:8]))
			hType := binary.LittleEndian.Uint16(body[8:10])
			if hdrLen >= 6 && 4+hdrLen <= totalLen && hType >= 1 && hType <= 3 {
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
	return clipBounded(s, maxTDSSQLBytes)
}

func parseTDSRPC(body []byte) (procName, detail string) {
	b := skipTDSAllHeaders(body)
	if len(b) < 4 {
		return "", ""
	}
	nameChars := int(binary.LittleEndian.Uint16(b[0:2]))
	if nameChars == 0xffff {
		// Well-known numeric ProcID ([MS-TDS] 2.2.6.6)
		if len(b) < 4 {
			return "", ""
		}
		procID := binary.LittleEndian.Uint16(b[2:4])
		switch procID {
		case 1:
			procName = "sp_cursor"
		case 2:
			procName = "sp_cursoropen"
		case 3:
			procName = "sp_cursorprepare"
		case 4:
			procName = "sp_cursorexecute"
		case 10:
			procName = "sp_executesql"
		case 11:
			procName = "sp_prepare"
		case 12:
			procName = "sp_execute"
		case 13:
			procName = "sp_prepexec"
		case 14:
			procName = "sp_prepexecrpc"
		case 15:
			procName = "sp_unprepare"
		default:
			return "", ""
		}
		detail = extractReadableRPCArg(b[4:])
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
	detail = extractReadableRPCArg(b[2+byteLen:])
	return procName, detail
}

func isTDSPrintableASCII(b byte) bool {
	return (b >= 0x20 && b <= 0x7e) || b == '\r' || b == '\n' || b == '\t'
}

func extractReadableRPCArg(b []byte) string {
	if s := extractReadableUTF16Snippet(b); s != "" {
		return s
	}
	// Fallback: check for ASCII VARCHAR (0xA7) / CHAR (0xAF) / BIGVARCHAR parameter values.
	return extractReadableASCIISnippet(b)
}

func extractReadableUTF16Snippet(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	// Scan for UTF-16LE printable SQL/command run (allowing tabs and newlines).
	var best string
	for start := 0; start+6 <= len(b); start++ {
		var run []byte
		pos := start
		for pos+1 < len(b) && isTDSPrintableASCII(b[pos]) && b[pos+1] == 0x00 && len(run) < maxTDSSQLBytes {
			run = append(run, b[pos])
			pos += 2
		}
		trimmed := strings.TrimSpace(string(run))
		if len(trimmed) > len(best) {
			best = trimmed
		}
		if len(run) >= 8 {
			start = pos
		}
	}
	if len(best) < 3 {
		return ""
	}
	return best
}

func extractReadableASCIISnippet(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	// Look for TDS BIGVARCHAR (0xA7) / BIGCHAR (0xAF): type(1) + maxLen(2) + collation(5) + dataLen(2) + data
	for i := 0; i+10 < len(b); i++ {
		if b[i] == 0xa7 || b[i] == 0xaf {
			dataLen := int(binary.LittleEndian.Uint16(b[i+8 : i+10]))
			if dataLen >= 3 && dataLen <= maxTDSSQLBytes && i+10+dataLen <= len(b) {
				cand := strings.TrimSpace(string(b[i+10 : i+10+dataLen]))
				if len(cand) >= 3 && isMostlyPrintable(cand) {
					return cand
				}
			}
		}
	}
	return ""
}

// detectMSSQLAttackPatterns inspects a TDS SQLBatch or RPC call for high-value
// MSSQL execution, configuration, file-access, and linked-server attack patterns,
// and extracts the shell command inside xp_cmdshell invocations.
func detectMSSQLAttackPatterns(procName, stmt string) (patterns []string, xpCmd bool, xpCmdLine string) {
	combined := procName + " " + stmt
	lower := strings.ToLower(combined)

	add := func(name string) {
		for _, existing := range patterns {
			if existing == name {
				return
			}
		}
		patterns = append(patterns, name)
	}

	if strings.Contains(lower, "xp_cmdshell") {
		add("xp_cmdshell")
		xpCmd = true
		xpCmdLine = extractXPCmdshellCommand(procName, stmt)
	}
	if strings.Contains(lower, "sp_configure") {
		add("sp_configure")
	}
	if strings.Contains(lower, "sp_oacreate") {
		add("sp_OACreate")
	}
	if strings.Contains(lower, "openrowset") {
		add("OPENROWSET")
	}
	if reTDSBulkInsert.MatchString(combined) {
		add("BULK INSERT")
	}
	if strings.Contains(lower, "sp_addlinkedserver") {
		add("sp_addlinkedserver")
	}
	if reTDSExecAt.MatchString(combined) {
		add("EXEC_AT")
	}
	return patterns, xpCmd, xpCmdLine
}

// extractXPCmdshellCommand extracts the exact shell command argument passed to
// xp_cmdshell in either a SQLBatch (e.g., `EXEC xp_cmdshell 'dir C:\'`,
// `EXEC master..xp_cmdshell N'whoami'`, nested `EXEC('xp_cmdshell ''id''') AT`)
// or an RPC call targeting xp_cmdshell directly.
func extractXPCmdshellCommand(procName, stmt string) string {
	// 1. SQL text containing `xp_cmdshell '...'` / `xp_cmdshell N'...'` / nested `xp_cmdshell ''...''`.
	if loc := reTDSXPCmdshellCall.FindStringIndex(stmt); loc != nil {
		quotePos := loc[1] - 1 // points at the opening single quote
		rest := stmt[quotePos:]
		// Nested doubled-quote literal (e.g., EXEC('EXEC xp_cmdshell ''whoami''') AT [SRV])
		if strings.HasPrefix(rest, "''") && len(rest) > 2 && rest[2] != '\'' {
			s := rest[2:]
			var out strings.Builder
			for i := 0; i < len(s); i++ {
				if s[i] == '\'' {
					if i+3 < len(s) && s[i:i+4] == "''''" {
						out.WriteByte('\'')
						i += 3
						continue
					}
					if i+1 < len(s) && s[i+1] == '\'' {
						// Closing '' of nested literal.
						break
					}
				}
				out.WriteByte(s[i])
			}
			if cmd := strings.TrimSpace(out.String()); cmd != "" {
				return clipBounded(cmd, 512)
			}
		}
		// Standard T-SQL single-quoted literal where '' escapes a single quote.
		s := rest[1:]
		var out strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					out.WriteByte('\'')
					i++
					continue
				}
				break
			}
			out.WriteByte(s[i])
		}
		if cmd := strings.TrimSpace(out.String()); cmd != "" {
			return clipBounded(cmd, 512)
		}
	}
	// 2. Direct RPC invocation where ProcName itself is xp_cmdshell (e.g., master..xp_cmdshell).
	if strings.Contains(strings.ToLower(procName), "xp_cmdshell") {
		if cmd := strings.TrimSpace(stmt); cmd != "" {
			return clipBounded(cmd, 512)
		}
	}
	return ""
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
