package pcap

import (
	"bytes"
	"net/netip"
	"strings"
	"time"
)

const (
	defaultMaxFTP  = 25_000
	defaultMaxSMTP = 25_000
)

// FTPRecord captures one cleartext FTP control command observed on the wire.
// PASS command arguments are strictly redacted and never stored.
type FTPRecord struct {
	Time       time.Time
	Client     netip.Addr
	Server     netip.Addr
	ClientPort uint16
	ServerPort uint16
	User       string
	Command    string // USER, RETR, STOR, APPE, DELE, CWD, MKD, PASS (redacted)
	Arg        string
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

func (a *analyzer) inspectFTP(f *flow, toServer bool, t time.Time, p []byte) {
	if len(p) == 0 || !toServer {
		return
	}
	if !f.isFTP && f.server.port != 21 {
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
		if !ftpInterestingCmds[cmd] {
			continue
		}

		f.isFTP = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "ftp"
		}
		if cmd == "USER" {
			f.ftpUser = arg
		}
		// Never store plaintext FTP passwords.
		if cmd == "PASS" {
			arg = ""
		}

		maxFTP := a.lim.MaxFTP
		if maxFTP <= 0 {
			maxFTP = defaultMaxFTP
		}
		if len(a.an.FTP) < maxFTP {
			a.an.FTP = append(a.an.FTP, FTPRecord{
				Time:       t,
				Client:     f.client.ip,
				Server:     f.server.ip,
				ClientPort: f.client.port,
				ServerPort: f.server.port,
				User:       f.ftpUser,
				Command:    cmd,
				Arg:        arg,
			})
		} else {
			a.note("FTP record limit reached: further FTP commands are not recorded")
		}
	}
}

func (a *analyzer) inspectSMTP(f *flow, toServer bool, t time.Time, p []byte) {
	if len(p) == 0 || !toServer {
		return
	}
	if !f.isSMTP && f.server.port != 25 && f.server.port != 587 && f.server.port != 2525 {
		return
	}
	lines := bytes.Split(p, []byte("\n"))
	for _, raw := range lines {
		line := strings.TrimRight(string(raw), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		upper := strings.ToUpper(trimmed)

		// Skip AUTH credential lines completely.
		if strings.HasPrefix(upper, "AUTH ") {
			f.isSMTP = true
			if f.conv != nil && f.conv.Application == "" {
				f.conv.Application = "smtp"
			}
			continue
		}

		if f.smtpInData {
			if trimmed == "." {
				f.smtpInData = false
				a.flushSMTP(f)
				continue
			}
			if f.smtpCur != nil {
				parseSMTPHeaderLine(f.smtpCur, trimmed)
			}
			continue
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
			}

		case upper == "RSET" || upper == "QUIT":
			a.flushSMTP(f)
		}
	}
}

func (a *analyzer) flushSMTP(f *flow) {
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
	case "content-disposition":
		if rec.Attachment == "" {
			low := strings.ToLower(v)
			if idx := strings.Index(low, "filename="); idx >= 0 {
				fn := strings.TrimSpace(v[idx+9:])
				fn = strings.Trim(fn, `"' ;`)
				if semi := strings.IndexByte(fn, ';'); semi > 0 {
					fn = strings.Trim(fn[:semi], `"' `)
				}
				rec.Attachment = fn
			}
		}
	}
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
