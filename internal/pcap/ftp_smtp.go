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
	RemoteDir    string // active working directory when observed via PWD/257/CWD
	DataPort     uint16 // correlated PASV/EPSV data-channel server port (when observed)
	DataBytes    uint64 // bytes observed on the correlated FTP data channel
	DataMagic    string // classified leading magic of the correlated FTP data payload (e.g. zip_encrypted, kdbx, pe)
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
		if cmd == "CWD" && arg != "" {
			f.ftpCWD = joinFTPDir(f.ftpCWD, arg)
		}

		rec := FTPRecord{
			Time:       t,
			Client:     f.client.ip,
			Server:     f.server.ip,
			ClientPort: f.client.port,
			ServerPort: f.server.port,
			User:       f.ftpUser,
			Command:    cmd,
			Arg:        arg,
		}
		isTransfer := cmd == "STOR" || cmd == "RETR" || cmd == "APPE"
		if isTransfer {
			rec.RemoteDir = f.ftpCWD
			if f.ftpPasvPort > 0 {
				rec.DataPort = f.ftpPasvPort
			}
		}
		if idx := a.appendFTPRecord(rec); idx >= 0 {
			f.ftpLastRecPlus1 = idx + 1
			if isTransfer && f.ftpPasvPort > 0 {
				dataIP := f.ftpPasvIP
				if !dataIP.IsValid() {
					dataIP = f.server.ip
				}
				a.watchFTPData(f.client.ip, dataIP, f.ftpPasvPort, idx)
				f.ftpPasvPort = 0
				f.ftpPasvIP = netip.Addr{}
			}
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
		case code == 227:
			if ip, port, ok := parseFTPPasv227(msg); ok {
				f.ftpPasvIP = ip
				f.ftpPasvPort = port
			}
		case code == 229:
			if port, ok := parseFTPEpsv229(msg); ok {
				f.ftpPasvIP = f.server.ip
				f.ftpPasvPort = port
			}
		case code == 257:
			if dir := parseFTPPwd257(msg); dir != "" {
				f.ftpCWD = dir
			}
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

const maxFTPDataWatch = 4096

func (a *analyzer) watchFTPData(clientIP, serverIP netip.Addr, port uint16, recIdx int) {
	if port == 0 {
		return
	}
	if a.ftpDataWatch == nil {
		a.ftpDataWatch = make(map[ftpDataKey]int, 32)
	}
	if len(a.ftpDataWatch) >= maxFTPDataWatch {
		return
	}
	k := ftpDataKey{client: clientIP, server: serverIP, port: port}
	a.ftpDataWatch[k] = recIdx
	// Also bind any already-opened data flow on this tuple (clients sometimes
	// initiate TCP SYN to the PASV port right before sending STOR/RETR).
	for _, fl := range a.flows {
		if fl.ftpDataRecPlus1 == 0 && fl.client.ip == clientIP && fl.server.ip == serverIP && fl.server.port == port {
			a.bindFTPDataFlow(fl, recIdx)
			delete(a.ftpDataWatch, k)
			break
		}
	}
}

func (a *analyzer) attachFTPDataFlow(f *flow) {
	if len(a.ftpDataWatch) == 0 {
		return
	}
	k := ftpDataKey{client: f.client.ip, server: f.server.ip, port: f.server.port}
	if idx, ok := a.ftpDataWatch[k]; ok {
		a.bindFTPDataFlow(f, idx)
		delete(a.ftpDataWatch, k)
	}
}

func (a *analyzer) bindFTPDataFlow(f *flow, recIdx int) {
	if recIdx < 0 || recIdx >= len(a.an.FTP) {
		return
	}
	f.ftpDataRecPlus1 = recIdx + 1
	cmd := a.an.FTP[recIdx].Command
	f.ftpDataUpload = cmd == "STOR" || cmd == "APPE"
	if f.conv != nil && f.conv.Application == "" {
		f.conv.Application = "ftp-data"
	}
}

func (a *analyzer) feedFTPDataFlow(f *flow, toServer bool, p []byte) {
	if f.ftpDataUpload != toServer {
		return
	}
	f.ftpDataBytes += uint64(len(p))
	if f.ftpDataHeadLen < len(f.ftpDataHead) {
		n := copy(f.ftpDataHead[f.ftpDataHeadLen:], p)
		f.ftpDataHeadLen += n
	}
}

func (a *analyzer) flushFTPDataFlow(f *flow) {
	idx := f.ftpDataRecPlus1 - 1
	if idx < 0 || idx >= len(a.an.FTP) {
		return
	}
	rec := &a.an.FTP[idx]
	if f.ftpDataBytes > rec.DataBytes {
		rec.DataBytes = f.ftpDataBytes
	}
	if f.ftpDataHeadLen > 0 && rec.DataMagic == "" {
		rec.DataMagic = classifyFTPDataMagic(f.ftpDataHead[:f.ftpDataHeadLen])
	}
}

func parseFTPPasv227(msg string) (netip.Addr, uint16, bool) {
	lo := strings.IndexByte(msg, '(')
	hi := strings.IndexByte(msg, ')')
	if lo < 0 || hi <= lo+1 {
		return netip.Addr{}, 0, false
	}
	parts := strings.Split(msg[lo+1:hi], ",")
	if len(parts) != 6 {
		return netip.Addr{}, 0, false
	}
	var vals [6]int
	for i, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 0 || n > 255 {
			return netip.Addr{}, 0, false
		}
		vals[i] = n
	}
	ip := netip.AddrFrom4([4]byte{byte(vals[0]), byte(vals[1]), byte(vals[2]), byte(vals[3])})
	port := uint16(vals[4]*256 + vals[5])
	if port == 0 {
		return netip.Addr{}, 0, false
	}
	return ip, port, true
}

func parseFTPEpsv229(msg string) (uint16, bool) {
	lo := strings.Index(msg, "(|||")
	if lo < 0 {
		return 0, false
	}
	rest := msg[lo+4:]
	hi := strings.Index(rest, "|)")
	if hi <= 0 {
		return 0, false
	}
	n, err := strconv.Atoi(rest[:hi])
	if err != nil || n <= 0 || n > 65535 {
		return 0, false
	}
	return uint16(n), true
}

func parseFTPPwd257(msg string) string {
	lo := strings.IndexByte(msg, '"')
	if lo < 0 {
		return ""
	}
	rest := msg[lo+1:]
	hi := strings.IndexByte(rest, '"')
	if hi <= 0 {
		return ""
	}
	return strings.TrimSpace(rest[:hi])
}

func joinFTPDir(cur, arg string) string {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return cur
	}
	if strings.HasPrefix(arg, "/") {
		return arg
	}
	if cur == "" {
		return arg
	}
	return strings.TrimRight(cur, "/") + "/" + strings.TrimLeft(arg, "/")
}

func classifyFTPDataMagic(h []byte) string {
	has := func(p string) bool { return len(h) >= len(p) && string(h[:len(p)]) == p }
	switch {
	case has("PK\x03\x04"):
		// Local File Header general purpose bit flag bit 0 indicates encryption.
		if len(h) >= 8 && (h[6]&0x01) != 0 {
			return "zip_encrypted"
		}
		return "zip"
	case has("\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5"), has("\x03\xd9\xa2\x9a\x65\xfb\x4b\xb5"):
		return "kdbx"
	case has("7z\xbc\xaf\x27\x1c"):
		return "7z"
	case has("Rar!"):
		return "rar"
	case has("\x1f\x8b"):
		return "gzip"
	case has("MZ"):
		return "pe"
	case has("\x7fELF"):
		return "elf"
	case has("%PDF"):
		return "pdf"
	case has("MDMP"):
		return "mdmp"
	case has("SQLite format 3\x00"):
		return "sqlite"
	}
	printable := 0
	for _, c := range h {
		if c == '\r' || c == '\n' || c == '\t' || (c >= 0x20 && c <= 0x7e) {
			printable++
		}
	}
	if len(h) > 0 && printable*10 >= len(h)*9 {
		return "text"
	}
	return "binary"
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
