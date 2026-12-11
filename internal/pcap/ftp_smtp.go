package pcap

import (
	"bytes"
	"mime"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultMaxFTP      = 25_000
	defaultMaxSMTP     = 25_000
	maxSMTPLineBuf     = 8192
	maxSMTPHeaderBytes = 4096
	maxSMTPAttachments = 16
)

// FTPRecord captures one cleartext FTP control command or auth response
// observed on the wire. PASS command arguments are strictly redacted and never
// stored.
type FTPRecord struct {
	Time         time.Time
	Client       netip.Addr
	Server       netip.Addr
	ClientPort   uint16
	ServerPort   uint16
	User         string
	Command      string // USER, RETR, STOR, APPE, DELE, CWD, MKD, PASS (redacted), AUTH_OK, AUTH_FAIL
	Arg          string
	ResponseCode int    // 3-digit FTP server reply code (e.g. 230, 530, 226, 550) when observed
	ResponseMsg  string // bounded FTP server reply message (passwords are never stored)
}

// SMTPRecord captures envelope and header metadata from one SMTP transaction.
type SMTPRecord struct {
	Time       time.Time
	Client     netip.Addr
	Server     netip.Addr
	ClientPort uint16
	ServerPort uint16
	Helo       string
	MailFrom   string
	RcptTo     []string
	From       string
	To         string
	Subject    string
	MessageID  string
	Mailer     string
	Attachment string
}

var ftpInterestingCmds = map[string]bool{
	"USER": true,
	"PASS": true,
	"RETR": true,
	"STOR": true,
	"APPE": true,
	"DELE": true,
	"CWD":  true,
	"MKD":  true,
}

var ftpUnambiguousCmds = map[string]bool{
	"RETR": true,
	"STOR": true,
	"APPE": true,
	"CWD":  true,
	"MKD":  true,
	"PASV": true,
	"EPSV": true,
}

func isNonFTPStandardPort(port uint16) bool {
	switch port {
	case 22, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 3389:
		return true
	}
	return false
}

func looksLikeFTPBanner(msg string) bool {
	lo := strings.ToLower(msg)
	if strings.Contains(lo, "smtp") || strings.Contains(lo, "esmtp") ||
		strings.Contains(lo, "postfix") || strings.Contains(lo, "sendmail") ||
		strings.Contains(lo, "exim") {
		return false
	}
	for _, kw := range []string{"ftp", "vsftpd", "proftpd", "pure-ftpd", "filezilla", "serv-u", "pyftpdlib", "wu-ftp"} {
		if strings.Contains(lo, kw) {
			return true
		}
	}
	return false
}

func looksLikeNonSMTP220(msg string) bool {
	lo := strings.ToLower(msg)
	if strings.Contains(lo, "smtp") || strings.Contains(lo, "esmtp") ||
		strings.Contains(lo, "postfix") || strings.Contains(lo, "sendmail") ||
		strings.Contains(lo, "exim") || strings.Contains(lo, "mail") {
		return false
	}
	return true
}

func (a *analyzer) inspectFTP(f *flow, toServer bool, t time.Time, p []byte) {
	if len(p) == 0 {
		return
	}
	if f.isSMTP || f.isHTTP || f.isTLS || f.isSSH || f.isSMB {
		return
	}
	if !f.isFTP && f.server.port != 21 && isNonFTPStandardPort(f.server.port) {
		return
	}
	if !toServer {
		a.inspectFTPServerResponse(f, t, p)
		return
	}
	lines := bytes.Split(p, []byte("\n"))
	for _, raw := range lines {
		line := strings.TrimSpace(strings.TrimRight(string(raw), "\r"))
		if len(line) < 3 || len(line) > 1024 {
			continue
		}
		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(strings.TrimSpace(cmd))
		arg = strings.TrimSpace(arg)
		if !f.isFTP && f.server.port != 21 {
			// On non-standard ports, promote the flow to FTP when we already
			// saw a non-SMTP 220 banner or observe an unambiguous FTP command.
			if f.ftpSaw220 && ftpInterestingCmds[cmd] {
				f.isFTP = true
			} else if ftpUnambiguousCmds[cmd] && (cmd == "PASV" || cmd == "EPSV" || arg != "") {
				f.isFTP = true
			} else {
				continue
			}
			if f.conv != nil && f.conv.Application == "" {
				f.conv.Application = "ftp"
			}
		}
		if !ftpInterestingCmds[cmd] {
			continue
		}

		f.isFTP = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "ftp"
		}
		if cmd == "USER" {
			f.ftpUser = sanitizeHeader(arg)
			arg = f.ftpUser
		}
		// Never store plaintext FTP passwords.
		if cmd == "PASS" {
			arg = ""
		}

		if idx := a.appendFTPRecord(FTPRecord{
			Time:       t,
			Client:     f.client.ip,
			Server:     f.server.ip,
			ClientPort: f.client.port,
			ServerPort: f.server.port,
			User:       f.ftpUser,
			Command:    cmd,
			Arg:        arg,
		}); idx >= 0 {
			f.ftpLastRecPlus1 = idx + 1
		}
	}
}

func (a *analyzer) inspectFTPServerResponse(f *flow, t time.Time, p []byte) {
	lines := bytes.Split(p, []byte("\n"))
	for _, raw := range lines {
		line := strings.TrimSpace(strings.TrimRight(string(raw), "\r"))
		if len(line) < 3 || len(line) > 1024 {
			continue
		}
		if !isDigitASCII(line[0]) || !isDigitASCII(line[1]) || !isDigitASCII(line[2]) {
			continue
		}
		code := int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')
		// Skip intermediate multi-line reply prefixes like "230-Welcome" so we
		// emit once on the terminating "230 ..." line.
		if len(line) > 3 && line[3] != ' ' {
			if line[3] == '-' && (f.server.port == 21 || (code == 220 && looksLikeFTPBanner(line[4:]))) {
				f.isFTP = true
				if f.conv != nil && f.conv.Application == "" {
					f.conv.Application = "ftp"
				}
			}
			continue
		}
		msg := ""
		if len(line) > 3 {
			msg = sanitizeHeader(line[3:])
		}

		if code == 220 {
			if f.server.port == 21 || looksLikeFTPBanner(msg) {
				f.isFTP = true
				if f.conv != nil && f.conv.Application == "" {
					f.conv.Application = "ftp"
				}
			} else if looksLikeNonSMTP220(msg) {
				f.ftpSaw220 = true
			}
			continue
		}

		if !f.isFTP && f.server.port != 21 {
			lo := strings.ToLower(msg)
			switch code {
			case 331:
				if strings.Contains(lo, "password") || strings.Contains(lo, "user") {
					f.isFTP = true
				}
			case 227, 229:
				if strings.Contains(lo, "passive") {
					f.isFTP = true
				}
			case 230, 530:
				if strings.Contains(lo, "login") || strings.Contains(lo, "logged in") || f.ftpSaw220 {
					f.isFTP = true
				}
			}
			if f.isFTP && f.conv != nil && f.conv.Application == "" {
				f.conv.Application = "ftp"
			}
			if !f.isFTP {
				continue
			}
		}

		switch {
		case code == 230 || code == 530:
			f.isFTP = true
			if f.conv != nil && f.conv.Application == "" {
				f.conv.Application = "ftp"
			}
			if f.ftpLastRecPlus1 > 0 && f.ftpLastRecPlus1 <= len(a.an.FTP) {
				prev := &a.an.FTP[f.ftpLastRecPlus1-1]
				if (prev.Command == "PASS" || prev.Command == "USER") && prev.ResponseCode == 0 {
					prev.ResponseCode = code
					prev.ResponseMsg = msg
				}
			}
			f.ftpLastRecPlus1 = 0
			authCmd := "AUTH_OK"
			if code == 530 {
				authCmd = "AUTH_FAIL"
			}
			a.appendFTPRecord(FTPRecord{
				Time:         t,
				Client:       f.client.ip,
				Server:       f.server.ip,
				ClientPort:   f.client.port,
				ServerPort:   f.server.port,
				User:         f.ftpUser,
				Command:      authCmd,
				Arg:          msg,
				ResponseCode: code,
				ResponseMsg:  msg,
			})
		case code == 226 || (code >= 500 && code <= 553):
			f.isFTP = true
			if f.conv != nil && f.conv.Application == "" {
				f.conv.Application = "ftp"
			}
			if f.ftpLastRecPlus1 > 0 && f.ftpLastRecPlus1 <= len(a.an.FTP) {
				prev := &a.an.FTP[f.ftpLastRecPlus1-1]
				if prev.ResponseCode == 0 {
					prev.ResponseCode = code
					prev.ResponseMsg = msg
				}
				f.ftpLastRecPlus1 = 0
			}
		}
	}
}

func (a *analyzer) appendFTPRecord(rec FTPRecord) int {
	maxFTP := a.lim.MaxFTP
	if maxFTP <= 0 {
		maxFTP = defaultMaxFTP
	}
	if len(a.an.FTP) < maxFTP {
		a.an.FTP = append(a.an.FTP, rec)
		return len(a.an.FTP) - 1
	}
	a.note("FTP record limit reached: further FTP commands are not recorded")
	return -1
}

func (a *analyzer) inspectSMTP(f *flow, toServer bool, t time.Time, p []byte) {
	if len(p) == 0 || !toServer {
		return
	}
	if !f.isSMTP && f.server.port != 25 && f.server.port != 587 && f.server.port != 2525 {
		return
	}

	var data []byte
	if len(f.smtpLineBuf) > 0 {
		if len(f.smtpLineBuf)+len(p) > maxSMTPLineBuf {
			// Guard against unbounded partial lines; drop stale partial prefix.
			f.smtpLineBuf = nil
			data = p
		} else {
			f.smtpLineBuf = append(f.smtpLineBuf, p...)
			data = f.smtpLineBuf
		}
	} else {
		data = p
	}

	for len(data) > 0 {
		nl := bytes.IndexByte(data, '\n')
		if nl < 0 {
			// Save partial line across TCP segments (bounded).
			if len(data) <= maxSMTPLineBuf {
				f.smtpLineBuf = append([]byte(nil), data...)
			} else {
				f.smtpLineBuf = nil
			}
			return
		}
		raw := data[:nl]
		data = data[nl+1:]
		a.processSMTPLine(f, t, raw)
	}
	f.smtpLineBuf = nil
}

func (a *analyzer) processSMTPLine(f *flow, t time.Time, raw []byte) {
	line := strings.TrimRight(string(raw), "\r")
	trimmed := strings.TrimSpace(line)

	if f.smtpInData {
		if line == "." || trimmed == "." {
			if f.smtpCur != nil && f.smtpPendingHdr != "" {
				parseSMTPHeaderLine(f.smtpCur, f.smtpPendingHdr)
			}
			f.smtpPendingHdr = ""
			f.smtpInData = false
			a.flushSMTP(f)
			return
		}
		if f.smtpCur == nil {
			return
		}
		// RFC 5322 §2.2.3 header unfolding: lines starting with SP or HTAB continue
		// the immediately preceding header field.
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			if f.smtpPendingHdr != "" && trimmed != "" {
				if len(f.smtpPendingHdr)+1+len(trimmed) <= maxSMTPHeaderBytes {
					f.smtpPendingHdr += " " + trimmed
				}
			}
			return
		}
		// Non-continuation line: finalize any pending header first.
		if f.smtpPendingHdr != "" {
			parseSMTPHeaderLine(f.smtpCur, f.smtpPendingHdr)
			f.smtpPendingHdr = ""
		}
		if trimmed == "" || strings.HasPrefix(line, "--") {
			return
		}
		if isTrackedSMTPHeaderLine(line) {
			f.smtpPendingHdr = clipBounded(line, maxSMTPHeaderBytes)
		}
		return
	}

	if trimmed == "" {
		return
	}
	upper := strings.ToUpper(trimmed)

	// Skip AUTH credential lines completely.
	if strings.HasPrefix(upper, "AUTH ") {
		f.isSMTP = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "smtp"
		}
		return
	}

	switch {
	case strings.HasPrefix(upper, "EHLO ") || strings.HasPrefix(upper, "HELO "):
		f.isSMTP = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "smtp"
		}
		f.smtpHelo = strings.TrimSpace(trimmed[5:])

	case strings.HasPrefix(upper, "MAIL FROM:"):
		f.isSMTP = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "smtp"
		}
		a.flushSMTP(f)
		f.smtpCur = &SMTPRecord{
			Time:       t,
			Client:     f.client.ip,
			Server:     f.server.ip,
			ClientPort: f.client.port,
			ServerPort: f.server.port,
			Helo:       f.smtpHelo,
			MailFrom:   cleanSMTPAddr(trimmed[10:]),
		}

	case strings.HasPrefix(upper, "RCPT TO:"):
		if f.smtpCur == nil {
			f.smtpCur = &SMTPRecord{
				Time:       t,
				Client:     f.client.ip,
				Server:     f.server.ip,
				ClientPort: f.client.port,
				ServerPort: f.server.port,
				Helo:       f.smtpHelo,
			}
		}
		if addr := cleanSMTPAddr(trimmed[8:]); addr != "" && len(f.smtpCur.RcptTo) < 32 {
			f.smtpCur.RcptTo = append(f.smtpCur.RcptTo, addr)
		}

	case upper == "DATA":
		if f.smtpCur != nil {
			f.smtpInData = true
			f.smtpPendingHdr = ""
		}

	case upper == "RSET" || upper == "QUIT":
		a.flushSMTP(f)
	}
}

func isTrackedSMTPHeaderLine(line string) bool {
	i := strings.IndexByte(line, ':')
	if i <= 0 || i > 32 {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(line[:i]))
	switch name {
	case "from", "to", "subject", "message-id", "x-mailer", "user-agent", "content-disposition", "content-type":
		return true
	}
	return false
}

func (a *analyzer) flushSMTP(f *flow) {
	if len(f.smtpLineBuf) > 0 && f.smtpInData && f.smtpCur != nil {
		rem := f.smtpLineBuf
		f.smtpLineBuf = nil
		a.processSMTPLine(f, f.last, rem)
		if f.smtpCur == nil {
			return
		}
	}
	if f.smtpCur != nil && f.smtpPendingHdr != "" {
		parseSMTPHeaderLine(f.smtpCur, f.smtpPendingHdr)
	}
	f.smtpPendingHdr = ""
	f.smtpLineBuf = nil
	if f.smtpCur == nil {
		return
	}
	rec := *f.smtpCur
	f.smtpCur = nil
	if rec.MailFrom == "" && len(rec.RcptTo) == 0 && rec.Subject == "" {
		return
	}
	maxSMTP := a.lim.MaxSMTP
	if maxSMTP <= 0 {
		maxSMTP = defaultMaxSMTP
	}
	if len(a.an.SMTP) < maxSMTP {
		a.an.SMTP = append(a.an.SMTP, rec)
	} else {
		a.note("SMTP record limit reached: further SMTP transactions are not recorded")
	}
}

func parseSMTPHeaderLine(rec *SMTPRecord, line string) {
	k, v, ok := strings.Cut(line, ":")
	if !ok {
		return
	}
	k = strings.ToLower(strings.TrimSpace(k))
	v = strings.TrimSpace(v)
	switch k {
	case "content-disposition":
		if fn := extractMIMEFilename(v, "filename"); fn != "" {
			addSMTPAttachment(rec, fn)
		}
		return
	case "content-type":
		if fn := extractMIMEFilename(v, "name"); fn != "" {
			addSMTPAttachment(rec, fn)
		}
		return
	}
	if len(v) > 512 {
		v = v[:512]
	}
	switch k {
	case "from":
		if rec.From == "" {
			rec.From = v
		}
	case "to":
		if rec.To == "" {
			rec.To = v
		}
	case "subject":
		if rec.Subject == "" {
			rec.Subject = v
		}
	case "message-id":
		if rec.MessageID == "" {
			rec.MessageID = v
		}
	case "x-mailer", "user-agent":
		if rec.Mailer == "" {
			rec.Mailer = v
		}
	}
}

type mimeParam struct {
	key string
	val string
}

// parseMIMEParams extracts semicolon-delimited MIME header parameters while
// respecting double-quoted strings and backslash escapes.
func parseMIMEParams(headerVal string) []mimeParam {
	semi := strings.IndexByte(headerVal, ';')
	if semi < 0 {
		return nil
	}
	s := headerVal[semi+1:]
	var params []mimeParam
	for len(s) > 0 && len(params) < 64 {
		s = strings.TrimLeft(s, " \t;")
		if len(s) == 0 {
			break
		}
		eq := strings.IndexByte(s, '=')
		sc := strings.IndexByte(s, ';')
		if eq < 0 || (sc >= 0 && sc < eq) {
			if sc < 0 {
				break
			}
			s = s[sc+1:]
			continue
		}
		key := strings.ToLower(strings.TrimSpace(s[:eq]))
		s = strings.TrimLeft(s[eq+1:], " \t")
		var val string
		if len(s) > 0 && s[0] == '"' {
			var b strings.Builder
			i := 1
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					b.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				b.WriteByte(s[i])
				i++
			}
			val = b.String()
			s = s[i:]
			if nextSemi := strings.IndexByte(s, ';'); nextSemi >= 0 {
				s = s[nextSemi+1:]
			} else {
				s = ""
			}
		} else {
			if nextSemi := strings.IndexByte(s, ';'); nextSemi >= 0 {
				val = strings.TrimSpace(s[:nextSemi])
				s = s[nextSemi+1:]
			} else {
				val = strings.TrimSpace(s)
				s = ""
			}
		}
		if key != "" {
			params = append(params, mimeParam{key: key, val: val})
		}
	}
	return params
}

// extractMIMEFilename parses RFC 2045 and RFC 2231 filename / name parameters,
// including extended charset'lang'%XX values (filename*=...) and numbered
// continuations (filename*0=..., filename*1=..., filename*0*=..., filename*1*=...).
func extractMIMEFilename(headerVal, baseParam string) string {
	params := parseMIMEParams(headerVal)
	if len(params) == 0 {
		return ""
	}
	type part struct {
		idx     int
		encoded bool
		val     string
	}
	var (
		plain     string
		extSingle string
		parts     []part
	)
	prefix := baseParam + "*"
	for _, p := range params {
		switch {
		case p.key == baseParam:
			if plain == "" {
				plain = p.val
			}
		case p.key == prefix:
			if extSingle == "" {
				extSingle = p.val
			}
		case strings.HasPrefix(p.key, prefix):
			rest := p.key[len(prefix):]
			encoded := strings.HasSuffix(rest, "*")
			if encoded {
				rest = rest[:len(rest)-1]
			}
			if rest == "" {
				continue
			}
			idx, err := strconv.Atoi(rest)
			if err != nil || idx < 0 || idx > 1000 {
				continue
			}
			parts = append(parts, part{idx: idx, encoded: encoded, val: p.val})
		}
	}

	var result string
	switch {
	case len(parts) > 0:
		sort.SliceStable(parts, func(i, j int) bool { return parts[i].idx < parts[j].idx })
		var b strings.Builder
		for _, pt := range parts {
			v := pt.val
			if pt.idx == 0 && pt.encoded {
				v = stripRFC2231CharsetPrefix(v)
			}
			if pt.encoded {
				v = percentDecodeRFC2231(v)
			}
			b.WriteString(v)
		}
		result = b.String()
	case extSingle != "":
		result = percentDecodeRFC2231(stripRFC2231CharsetPrefix(extSingle))
	case plain != "":
		result = plain
		if strings.Contains(result, "=?") {
			if dec, err := new(mime.WordDecoder).DecodeHeader(result); err == nil && dec != "" {
				result = dec
			}
		}
	}
	return sanitizeSMTPFilename(result)
}

func stripRFC2231CharsetPrefix(s string) string {
	s = strings.Trim(s, `"`)
	q1 := strings.IndexByte(s, '\'')
	if q1 < 0 {
		return s
	}
	q2 := strings.IndexByte(s[q1+1:], '\'')
	if q2 < 0 {
		return s
	}
	return s[q1+1+q2+1:]
}

func percentDecodeRFC2231(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := unhexNibble(s[i+1])
			lo, ok2 := unhexNibble(s[i+2])
			if ok1 && ok2 {
				out = append(out, hi<<4|lo)
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

func unhexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func sanitizeSMTPFilename(fn string) string {
	fn = strings.TrimSpace(strings.Trim(fn, `"' `))
	if fn == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(fn))
	for i := 0; i < len(fn); i++ {
		c := fn[i]
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	res := strings.TrimSpace(b.String())
	if len(res) > 255 {
		res = clipBounded(res, 255)
	}
	return res
}

func addSMTPAttachment(rec *SMTPRecord, fn string) {
	if rec == nil || fn == "" {
		return
	}
	if rec.Attachment == "" {
		rec.Attachment = fn
		return
	}
	existing := strings.Split(rec.Attachment, ",")
	if len(existing) >= maxSMTPAttachments {
		return
	}
	for _, ex := range existing {
		if ex == fn {
			return
		}
	}
	rec.Attachment += "," + fn
}

func cleanSMTPAddr(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '<'); idx >= 0 {
		if end := strings.IndexByte(s[idx+1:], '>'); end >= 0 {
			return strings.TrimSpace(s[idx+1 : idx+1+end])
		}
	}
	if sp := strings.IndexByte(s, ' '); sp > 0 {
		s = s[:sp]
	}
	return strings.Trim(s, "<> ")
}
