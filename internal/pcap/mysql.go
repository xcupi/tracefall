package pcap

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"tracefall/internal/payload"
)

const (
	defaultMaxMySQL          = 512
	maxMySQLPacketBytes      = 16 << 20 // 16 MiB max single MySQL packet payload
	maxMySQLQueryPreview     = 1024
	maxMySQLInspectWindow    = 4096
	maxMySQLStagingQueryCap  = 256 << 10 // 256 KiB per staging INSERT/SELECT query
	maxMySQLStagedTotalBytes = 4 << 20   // 4 MiB cap across chunked staged payloads per flow
	maxMySQLStagedTables     = 8
	mysqlCmdQuery            = 0x03
)

var (
	reMySQLIntoDumpfile  = regexp.MustCompile(`(?i)\binto\s+dumpfile\b`)
	reMySQLIntoOutfile   = regexp.MustCompile(`(?i)\binto\s+outfile\b`)
	reMySQLCreateFuncUDF = regexp.MustCompile(`(?is)\bcreate\s+(?:aggregate\s+)?function\b.*\bsoname\b`)
	reMySQLLoadFile      = regexp.MustCompile(`(?i)\bload_file\s*\(`)
	reMySQLPluginDir     = regexp.MustCompile(`(?i)(?:@@(?:global\.|session\.)?plugin_dir\b|\bplugin_dir\b|\bmysql\.plugin\b)`)
	reMySQLUnhex         = regexp.MustCompile(`(?i)\bunhex\s*\(`)
	reMySQLFromBase64    = regexp.MustCompile(`(?i)\bfrom_base64\s*\(`)
	reMySQLUserPrivGrant = regexp.MustCompile(`(?i)\b(?:grant\s+(?:all|super|file|process|reload|create\s+user|grant\s+option|[^;]*\bon\s+\*\.\*)|create\s+user\b|alter\s+user\b|set\s+password\b|mysql\.user\b)`)
	reMySQLInfoSchema    = regexp.MustCompile(`(?i)\binformation_schema\b`)
	reMySQLIdentifiedBy  = regexp.MustCompile(`(?i)(identified\s+(?:with\s+\S+\s+)?by\s+')([^']*)(')`)
	reMySQLInsertTable   = regexp.MustCompile(`(?i)^\s*insert\s+(?:ignore\s+)?into\s+` + "`?" + `([A-Za-z0-9_.$]+)` + "`?")
	reMySQLFromTable     = regexp.MustCompile(`(?i)\bfrom\s+` + "`?" + `([A-Za-z0-9_.$]+)` + "`?")
	reMySQLSingleQuoted  = regexp.MustCompile(`'([A-Za-z0-9+/=\r\n\t ]{16,})'`)
	reMySQLInlineHex     = regexp.MustCompile(`(?i)(?:0x([0-9a-f]{64,})|x'([0-9a-f]{64,})')`)
	reMySQLBinaryURL     = regexp.MustCompile(`(?i)https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{4,200}`)
)

// MySQLRecord captures one cleartext MySQL/MariaDB COM_QUERY statement observed
// on TCP/3306, along with high-risk SQL indicators and reassembled staged binaries.
type MySQLRecord struct {
	Time               time.Time
	Client             netip.Addr
	Server             netip.Addr
	ClientPort         uint16
	ServerPort         uint16
	Command            string   // "COM_QUERY"
	Query              string   // bounded sanitized SQL preview (<= 1024 bytes)
	QueryBytes         uint64   // full SQL byte length on the wire
	Indicators         []string // high-risk SQL indicators
	StagedBinaryMagic  string   // sniffed magic type of reassembled INTO DUMPFILE binary (e.g. "elf", "pe")
	StagedBinarySHA256 string   // SHA-256 of reassembled staged binary
	StagedBinarySize   uint64   // byte length of reassembled staged binary
	StagedBinaryURLs   []string // embedded URLs recovered from the reassembled staged binary
}

type mysqlStagedTable struct {
	buf      strings.Builder
	isHex    bool
	chunkCnt int
}

type mysqlState struct {
	hdrBuf           [4]byte
	hdrLen           int
	inPacket         bool
	pktRemaining     uint32
	pktSeq           byte
	isQuery          bool
	cmdChecked       bool
	queryTime        time.Time
	queryBytes       uint64
	head             []byte
	tail             []byte
	stagingBuf       []byte
	captureStaging   bool
	stagedTables     map[string]*mysqlStagedTable
	stagedTotalBytes int
	hexState         uint8
	prevByte         byte
	hexRunLen        int
	maxHexRunLen     int
	dead             bool
}

func (a *analyzer) inspectMySQL(f *flow, toServer bool, t time.Time, p []byte) bool {
	if !toServer || len(p) == 0 {
		return false
	}
	if !f.isMySQL && f.server.port != 3306 {
		return false
	}
	if f.mysql == nil {
		f.mysql = &mysqlState{}
	}
	st := f.mysql
	if st.dead {
		return false
	}

	matched := false
	for len(p) > 0 {
		if !st.inPacket {
			need := 4 - st.hdrLen
			take := min(need, len(p))
			copy(st.hdrBuf[st.hdrLen:], p[:take])
			st.hdrLen += take
			p = p[take:]
			if st.hdrLen < 4 {
				return matched
			}
			pktLen := uint32(st.hdrBuf[0]) | uint32(st.hdrBuf[1])<<8 | uint32(st.hdrBuf[2])<<16
			seqID := st.hdrBuf[3]
			st.hdrLen = 0

			// Sanity-check packet framing; abort if encrypted (e.g., after SSLRequest) or corrupt.
			if pktLen == 0 || pktLen > maxMySQLPacketBytes || seqID > 32 {
				st.dead = true
				return matched
			}
			// TLS record header guard (0x16 0x03 0x01..0x04) in case SSLRequest upgraded the flow.
			if st.hdrBuf[0] == 0x16 && st.hdrBuf[1] == 0x03 && st.hdrBuf[2] <= 0x04 {
				st.dead = true
				return matched
			}
			st.inPacket = true
			st.pktRemaining = pktLen
			st.pktSeq = seqID
			st.cmdChecked = false
			st.isQuery = false
		}

		if !st.cmdChecked {
			cmd := p[0]
			p = p[1:]
			st.pktRemaining--
			st.cmdChecked = true

			if st.pktSeq == 0 && cmd == mysqlCmdQuery && st.pktRemaining > 0 {
				st.isQuery = true
				st.queryTime = t.UTC()
				st.queryBytes = 0
				st.head = st.head[:0]
				st.tail = st.tail[:0]
				st.stagingBuf = st.stagingBuf[:0]
				st.captureStaging = true
				st.hexState = 0
				st.prevByte = ' '
				st.hexRunLen = 0
				st.maxHexRunLen = 0
			} else if st.pktSeq == 0 && cmd > 0x20 {
				// Invalid MySQL client command byte on sequence 0 -> stream is not cleartext MySQL.
				st.dead = true
				return matched
			}
		}

		take := uint32(len(p))
		if take > st.pktRemaining {
			take = st.pktRemaining
		}
		chunk := p[:take]
		p = p[take:]
		st.pktRemaining -= take

		if st.isQuery && len(chunk) > 0 {
			st.appendQueryBytes(chunk)
		}

		if st.pktRemaining == 0 {
			st.inPacket = false
			if st.isQuery {
				st.isQuery = false
				if a.emitMySQLQuery(f, st) {
					matched = true
				}
			}
		}
	}
	return matched
}

func (a *analyzer) flushMySQL(f *flow) {
	st := f.mysql
	f.mysql = nil
	if st == nil || st.dead {
		return
	}
	if st.isQuery && st.queryBytes > 0 {
		a.emitMySQLQuery(f, st)
	}
}

func (st *mysqlState) appendQueryBytes(chunk []byte) {
	st.queryBytes += uint64(len(chunk))
	if len(st.head) < maxMySQLInspectWindow {
		rem := maxMySQLInspectWindow - len(st.head)
		st.head = append(st.head, chunk[:min(len(chunk), rem)]...)
	}
	// Maintain a bounded sliding tail window so suffixes like `INTO DUMPFILE '...'`
	// after large staged hex blobs are always inspected.
	if len(chunk) >= maxMySQLInspectWindow {
		st.tail = append(st.tail[:0], chunk[len(chunk)-maxMySQLInspectWindow:]...)
	} else {
		st.tail = append(st.tail, chunk...)
		if len(st.tail) > maxMySQLInspectWindow {
			excess := len(st.tail) - maxMySQLInspectWindow
			copy(st.tail, st.tail[excess:])
			st.tail = st.tail[:maxMySQLInspectWindow]
		}
	}
	st.scanHexRuns(chunk)
	if st.captureStaging && len(st.stagingBuf) < maxMySQLStagingQueryCap {
		// Once we have the first 16 bytes, keep buffering full query only if it
		// begins with INSERT or SELECT (staging or dumpfile candidates).
		rem := maxMySQLStagingQueryCap - len(st.stagingBuf)
		st.stagingBuf = append(st.stagingBuf, chunk[:min(len(chunk), rem)]...)
		if len(st.stagingBuf) >= 16 {
			lead := strings.ToUpper(strings.TrimSpace(string(st.stagingBuf[:min(len(st.stagingBuf), 32)])))
			if !strings.HasPrefix(lead, "INSERT") && !strings.HasPrefix(lead, "SELECT") {
				st.captureStaging = false
				st.stagingBuf = st.stagingBuf[:0]
			}
		}
	}
}

func (st *mysqlState) scanHexRuns(chunk []byte) {
	for _, c := range chunk {
		switch st.hexState {
		case 0: // idle
			if !isMySQLIdentByte(st.prevByte) {
				if c == '0' {
					st.hexState = 1 // expect 'x' or 'X'
				} else if c == 'x' || c == 'X' {
					st.hexState = 4 // expect '\''
				}
			}
		case 1: // saw '0'
			if c == 'x' || c == 'X' {
				st.hexState = 2
				st.hexRunLen = 0
			} else {
				st.hexState = 0
			}
		case 2: // inside 0x<hex>
			if isHexDigit(c) {
				st.hexRunLen++
				if st.hexRunLen > st.maxHexRunLen {
					st.maxHexRunLen = st.hexRunLen
				}
			} else {
				st.hexState = 0
			}
		case 4: // saw 'x'/'X'
			if c == '\'' {
				st.hexState = 3
				st.hexRunLen = 0
			} else {
				st.hexState = 0
			}
		case 3: // inside X'<hex>'
			if isHexDigit(c) {
				st.hexRunLen++
				if st.hexRunLen > st.maxHexRunLen {
					st.maxHexRunLen = st.hexRunLen
				}
			} else {
				st.hexState = 0
			}
		}
		st.prevByte = c
	}
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isMySQLIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func (a *analyzer) emitMySQLQuery(f *flow, st *mysqlState) bool {
	if len(st.head) == 0 {
		return false
	}
	if !isPlausibleMySQLQuery(st.head) {
		return false
	}

	f.isMySQL = true
	if f.conv != nil && f.conv.Application == "" {
		f.conv.Application = "mysql"
	}

	preview := sanitizeMySQLQuery(st.head, maxMySQLQueryPreview)
	if preview == "" {
		return false
	}

	// Combine head and tail for indicator classification so both prefix (SELECT UNHEX...)
	// and suffix (... INTO DUMPFILE '/path') are checked even on multi-kilobyte queries.
	inspectStr := string(st.head)
	if st.queryBytes > uint64(len(st.head)) && len(st.tail) > 0 {
		inspectStr += "\n" + string(st.tail)
	}
	indicators := classifyMySQLIndicators(inspectStr, st.maxHexRunLen)

	// Track chunked INSERT staging and reassemble staged binaries on INTO DUMPFILE/OUTFILE.
	var stagedMagic, stagedSHA string
	var stagedSize uint64
	var stagedURLs []string
	if len(st.stagingBuf) > 0 {
		sqlFull := string(st.stagingBuf)
		st.recordStagedInsertChunk(sqlFull)
		if reMySQLIntoDumpfile.MatchString(inspectStr) || reMySQLIntoOutfile.MatchString(inspectStr) {
			if magic, sha, sz, urls, ok := st.tryReassembleStagedBinary(sqlFull); ok {
				stagedMagic, stagedSHA, stagedSize, stagedURLs = magic, sha, sz, urls
			}
		}
	}

	maxQ := a.lim.MaxMySQL
	if maxQ <= 0 {
		maxQ = defaultMaxMySQL
	}
	if len(a.an.MySQL) >= maxQ {
		a.note("MySQL query limit reached: further MySQL queries are not recorded")
		return true
	}

	a.an.MySQL = append(a.an.MySQL, MySQLRecord{
		Time:               st.queryTime,
		Client:             f.client.ip,
		Server:             f.server.ip,
		ClientPort:         f.client.port,
		ServerPort:         f.server.port,
		Command:            "COM_QUERY",
		Query:              preview,
		QueryBytes:         st.queryBytes,
		Indicators:         indicators,
		StagedBinaryMagic:  stagedMagic,
		StagedBinarySHA256: stagedSHA,
		StagedBinarySize:   stagedSize,
		StagedBinaryURLs:   stagedURLs,
	})
	return true
}

func isPlausibleMySQLQuery(b []byte) bool {
	sample := b
	if len(sample) > 256 {
		sample = sample[:256]
	}
	sample = bytes.TrimSpace(sample)
	if len(sample) == 0 {
		return false
	}
	printable := 0
	total := 0
	for len(sample) > 0 {
		r, sz := utf8.DecodeRune(sample)
		total++
		if r == utf8.RuneError && sz == 1 {
			sample = sample[1:]
			continue
		}
		if r == '\t' || r == '\r' || r == '\n' || (r >= 0x20 && r != 0x7f && unicode.IsPrint(r)) {
			printable++
		}
		sample = sample[sz:]
	}
	return total > 0 && printable*100 >= total*85
}

func sanitizeMySQLQuery(b []byte, maxLen int) string {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return ""
	}
	var out strings.Builder
	limit := min(len(b), maxLen*2)
	for i := 0; i < limit && out.Len() < maxLen*2; {
		r, sz := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && sz == 1 {
			i++
			continue
		}
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			out.WriteByte(' ')
		case r >= 0x20 && r != 0x7f && unicode.IsPrint(r):
			out.WriteRune(r)
		}
		i += sz
	}
	s := strings.TrimSpace(out.String())
	s = reMySQLIdentifiedBy.ReplaceAllString(s, `${1}[REDACTED]${3}`)
	return clipBounded(s, maxLen)
}

func classifyMySQLIndicators(sqlText string, maxHexRunLen int) []string {
	var out []string
	if reMySQLIntoDumpfile.MatchString(sqlText) {
		out = append(out, "into_dumpfile")
	}
	if reMySQLIntoOutfile.MatchString(sqlText) {
		out = append(out, "into_outfile")
	}
	if reMySQLCreateFuncUDF.MatchString(sqlText) {
		out = append(out, "create_function_udf")
	}
	if reMySQLLoadFile.MatchString(sqlText) {
		out = append(out, "load_file")
	}
	if reMySQLPluginDir.MatchString(sqlText) {
		out = append(out, "plugin_dir_probe")
	}
	if maxHexRunLen >= 128 || reMySQLUnhex.MatchString(sqlText) {
		out = append(out, "hex_binary_staging")
	}
	if reMySQLFromBase64.MatchString(sqlText) {
		out = append(out, "base64_binary_staging")
	}
	if reMySQLUserPrivGrant.MatchString(sqlText) {
		out = append(out, "user_priv_grant")
	}
	if reMySQLInfoSchema.MatchString(sqlText) {
		out = append(out, "info_schema_enum")
	}
	return out
}

func (st *mysqlState) recordStagedInsertChunk(sqlFull string) {
	m := reMySQLInsertTable.FindStringSubmatch(sqlFull)
	if m == nil {
		return
	}
	if st.stagedTotalBytes >= maxMySQLStagedTotalBytes {
		return
	}
	tbl := strings.ToLower(m[1])
	// Strip schema prefix if present so `db.tbl` and `tbl` correlate cleanly.
	if dot := strings.LastIndexByte(tbl, '.'); dot >= 0 {
		tbl = tbl[dot+1:]
	}
	// Extract quoted base64/hex literals or 0x... hex literals from VALUES (...).
	var chunks []string
	var isHex bool
	for _, hm := range reMySQLInlineHex.FindAllStringSubmatch(sqlFull, 16) {
		h := hm[1]
		if h == "" {
			h = hm[2]
		}
		if len(h) >= 32 {
			chunks = append(chunks, h)
			isHex = true
		}
	}
	if len(chunks) == 0 {
		for _, sm := range reMySQLSingleQuoted.FindAllStringSubmatch(sqlFull, 32) {
			lit := strings.Map(func(r rune) rune {
				if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
					return -1
				}
				return r
			}, sm[1])
			if len(lit) >= 16 && isValidBase64Chars(lit) {
				chunks = append(chunks, lit)
			}
		}
	}
	if len(chunks) == 0 {
		return
	}
	if st.stagedTables == nil {
		st.stagedTables = map[string]*mysqlStagedTable{}
	}
	entry := st.stagedTables[tbl]
	if entry == nil {
		if len(st.stagedTables) >= maxMySQLStagedTables {
			return
		}
		entry = &mysqlStagedTable{isHex: isHex}
		st.stagedTables[tbl] = entry
	}
	for _, ch := range chunks {
		if st.stagedTotalBytes+len(ch) > maxMySQLStagedTotalBytes {
			break
		}
		entry.buf.WriteString(ch)
		entry.chunkCnt++
		st.stagedTotalBytes += len(ch)
	}
}

func (st *mysqlState) tryReassembleStagedBinary(sqlFull string) (magic, shaHex string, size uint64, urls []string, ok bool) {
	var raw []byte

	// Case 1: Inline hex literal in SELECT 0x... INTO DUMPFILE.
	if hm := reMySQLInlineHex.FindStringSubmatch(sqlFull); hm != nil {
		h := hm[1]
		if h == "" {
			h = hm[2]
		}
		if len(h)%2 == 0 {
			if dec, err := hex.DecodeString(h); err == nil && len(dec) >= 16 {
				raw = dec
			}
		}
	}

	// Case 2: Chunked INSERT staging table referenced by SELECT FROM_BASE64(GROUP_CONCAT(...)) / UNHEX(GROUP_CONCAT(...)) FROM <table>.
	if len(raw) == 0 && len(st.stagedTables) > 0 {
		var entry *mysqlStagedTable
		if fm := reMySQLFromTable.FindStringSubmatch(sqlFull); fm != nil {
			tbl := strings.ToLower(fm[1])
			if dot := strings.LastIndexByte(tbl, '.'); dot >= 0 {
				tbl = tbl[dot+1:]
			}
			entry = st.stagedTables[tbl]
		}
		if entry == nil && len(st.stagedTables) == 1 {
			for _, e := range st.stagedTables {
				entry = e
			}
		}
		if entry != nil && entry.buf.Len() >= 32 {
			combined := entry.buf.String()
			wantHex := entry.isHex || (reMySQLUnhex.MatchString(sqlFull) && !reMySQLFromBase64.MatchString(sqlFull))
			if wantHex && len(combined)%2 == 0 {
				if dec, err := hex.DecodeString(combined); err == nil && len(dec) >= 16 {
					raw = dec
				}
			}
			if len(raw) == 0 {
				raw = decodeBase64Lenient(combined)
			}
		}
	}

	// Case 3: Inline single-query FROM_BASE64('...') INTO DUMPFILE.
	if len(raw) == 0 && reMySQLFromBase64.MatchString(sqlFull) {
		for _, sm := range reMySQLSingleQuoted.FindAllStringSubmatch(sqlFull, 4) {
			if dec := decodeBase64Lenient(sm[1]); len(dec) >= 16 {
				raw = dec
				break
			}
		}
	}

	if len(raw) < 16 {
		return "", "", 0, nil, false
	}
	sum := sha256.Sum256(raw)
	shaHex = hex.EncodeToString(sum[:])
	magic = payload.SniffType(raw)
	if magic == "" {
		if isPrintableText(raw[:min(len(raw), 64)]) {
			magic = "text"
		} else {
			magic = "binary"
		}
	}
	urls = extractMySQLBinaryURLs(raw)
	return magic, shaHex, uint64(len(raw)), urls, true
}

func isValidBase64Chars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
			return false
		}
	}
	return true
}

func decodeBase64Lenient(s string) []byte {
	clean := strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '=' {
			return r
		}
		return -1
	}, s)
	if len(clean) < 16 {
		return nil
	}
	clean = strings.TrimRight(clean, "=")
	if rem := len(clean) % 4; rem == 1 {
		return nil
	} else if rem > 0 {
		clean += strings.Repeat("=", 4-rem)
	}
	dec, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		return nil
	}
	return dec
}

func extractMySQLBinaryURLs(raw []byte) []string {
	matches := reMySQLBinaryURL.FindAll(raw, 16)
	if len(matches) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range matches {
		u := strings.TrimRight(string(m), ".,;:'\")]} ")
		if len(u) < 10 || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
		if len(out) >= 8 {
			break
		}
	}
	return out
}
