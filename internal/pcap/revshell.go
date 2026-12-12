package pcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	defaultMaxRevShells    = 5_000
	maxRevShellDirBytes    = 16 << 10
	maxRevShellPendingSegs = 8
	maxRevShellBannerBytes = 256
	maxRevShellCmdBytes    = 512
	maxRevShellOutputBytes = 2048
)

// ReverseShellRecord describes a cleartext interactive shell session detected
// on a reassembled non-HTTP/non-TLS TCP stream (e.g., Windows cmd/PowerShell or
// Linux /bin/sh / /bin/bash reverse shell).
type ReverseShellRecord struct {
	Time           time.Time  // exact capture UTC timestamp of first shell banner or first command
	Client         netip.Addr // TCP flow client (typically victim initiating outbound reverse shell)
	Server         netip.Addr // TCP flow server (typically attacker listener)
	ClientPort     uint16
	ServerPort     uint16
	OSHint         string // "windows" or "linux"
	Banner         string // detected shell banner or prompt (<= 256 bytes)
	CommandsSample string // extracted interactive command(s) (<= 512 bytes)
	OutputSample   string // bounded cleartext shell stdout/session output (<= 2048 bytes)
}

type revShellSpan struct {
	start int
	end   int
	t     time.Time
}

type revShellSeg struct {
	t    time.Time
	data []byte
}

type revShellDir struct {
	init    bool
	nextSeq uint32
	pending map[uint32]revShellSeg
	buf     []byte
	spans   []revShellSpan
}

type revShellState struct {
	c2s  revShellDir
	s2c  revShellDir
	dead bool
}

var (
	reWinPrompt      = regexp.MustCompile(`(?m)^(?:PS )?[A-Za-z]:\\[^\r\n<>|*?"]{0,120}>`)
	reUnixIDOutput   = regexp.MustCompile(`\buid=\d+\([a-zA-Z0-9._-]+\)\s+gid=\d+\(`)
	reUnixUserPrompt = regexp.MustCompile(`(?m)^[a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+:[^\r\n]{0,120}[#$](?:\s|$)`)
	reUnixShPrompt   = regexp.MustCompile(`(?m)^(?:sh|bash|dash|zsh|ash)-[0-9.]+[#$](?:\s|$)`)
)

func (d *revShellDir) append(seq uint32, t time.Time, payload []byte) {
	if len(payload) == 0 || len(d.buf) >= maxRevShellDirBytes {
		return
	}
	if !d.init {
		d.init = true
		d.nextSeq = seq
	}
	diff := int32(seq - d.nextSeq)
	switch {
	case diff == 0:
		d.deliver(t, payload)
		d.nextSeq += uint32(len(payload))
		d.drain()
	case diff < 0:
		skip := int(-diff)
		if skip >= len(payload) {
			return // retransmission
		}
		p := payload[skip:]
		d.deliver(t, p)
		d.nextSeq += uint32(len(p))
		d.drain()
	default:
		if d.pending == nil {
			d.pending = map[uint32]revShellSeg{}
		}
		if len(d.pending) < maxRevShellPendingSegs {
			if _, dup := d.pending[seq]; !dup {
				d.pending[seq] = revShellSeg{t: t.UTC(), data: append([]byte(nil), payload...)}
			}
		} else {
			// Reorder window full: accept forward progress rather than losing the stream.
			d.deliver(t, payload)
			d.nextSeq = seq + uint32(len(payload))
		}
	}
}

func (d *revShellDir) drain() {
	for progress := true; progress && len(d.pending) > 0; {
		progress = false
		for seq, seg := range d.pending {
			diff := int32(seq - d.nextSeq)
			if diff > 0 {
				continue
			}
			delete(d.pending, seq)
			progress = true
			if skip := int(-diff); skip < len(seg.data) {
				p := seg.data[skip:]
				d.deliver(seg.t, p)
				d.nextSeq += uint32(len(p))
			}
		}
	}
}

func (d *revShellDir) deliver(t time.Time, p []byte) {
	if len(p) == 0 || len(d.buf) >= maxRevShellDirBytes {
		return
	}
	rem := maxRevShellDirBytes - len(d.buf)
	if len(p) > rem {
		p = p[:rem]
	}
	start := len(d.buf)
	d.buf = append(d.buf, p...)
	d.spans = append(d.spans, revShellSpan{start: start, end: len(d.buf), t: t.UTC()})
}

func (d *revShellDir) timeAt(off int) time.Time {
	if len(d.spans) == 0 {
		return time.Time{}
	}
	if off < 0 {
		return d.spans[0].t
	}
	for _, sp := range d.spans {
		if off >= sp.start && off < sp.end {
			return sp.t
		}
	}
	return d.spans[len(d.spans)-1].t
}

func isKnownNonShellFlow(f *flow) bool {
	if f.isHTTP || f.isTLS || f.rdp || f.isSSH || f.isSMB || f.isFTP || f.isSMTP || f.isTDS || f.isHTTP2 || f.isLDAP || f.isMySQL || f.isRedis || f.isPJL || f.isSIP || f.isKerberos || f.socks5Confirmed {
		return true
	}
	if f.conv != nil {
		switch f.conv.Application {
		case "http", "http2", "tls", "rdp", "ssh", "smb2", "ftp", "smtp", "kerberos", "mssql_tds", "ldap", "mysql", "redis", "pjl", "sip", "socks4", "socks5", "openwire":
			return true
		}
	}
	return false
}

// feedRevShell accumulates bounded sequence-ordered cleartext TCP payloads on
// unclassified TCP flows for interactive reverse-shell detection.
func (a *analyzer) feedRevShell(f *flow, toServer bool, t time.Time, d Decoded) {
	if len(d.Payload) == 0 || isKnownNonShellFlow(f) {
		if f.revShell != nil {
			f.revShell = nil
		}
		return
	}
	if f.revShell == nil {
		f.revShell = &revShellState{}
	}
	if f.revShell.dead {
		return
	}
	dir := &f.revShell.s2c
	if toServer {
		dir = &f.revShell.c2s
	}
	dir.append(d.Seq, t, d.Payload)

	// Early-abort binary/encrypted flows to stay fast and memory-bounded.
	if len(dir.buf) >= 48 && !isMostlyShellText(dir.buf[:min(len(dir.buf), 256)]) {
		f.revShell.dead = true
		f.revShell.c2s = revShellDir{}
		f.revShell.s2c = revShellDir{}
	}
}

func (a *analyzer) flushRevShell(f *flow) {
	rs := f.revShell
	f.revShell = nil
	if rs == nil || rs.dead || isKnownNonShellFlow(f) {
		return
	}
	if len(rs.c2s.buf) == 0 && len(rs.s2c.buf) == 0 {
		return
	}
	// On TCP/53, only skip flows that begin with valid 2-byte length-prefixed
	// DNS-over-TCP framing and lack interactive shell prompt/command patterns.
	if f.server.port == 53 {
		hasShell := hasInteractiveShellPattern(rs.c2s.buf) || hasInteractiveShellPattern(rs.s2c.buf)
		if !hasShell && (f.isDNSTCP || looksLikeTCPDNS(rs.c2s.buf) || looksLikeTCPDNS(rs.s2c.buf)) {
			return
		}
	}
	if looksLikeKnownWireProtocol(rs.c2s.buf) || looksLikeKnownWireProtocol(rs.s2c.buf) {
		return
	}

	// Evaluate both orientations:
	//   1) reverse shell: client (victim) sends banner/output, server (attacker) sends commands
	//   2) bind shell / mid-stream: server (victim) sends banner/output, client (attacker) sends commands
	m1 := matchShellOrientation(&rs.c2s, &rs.s2c)
	m2 := matchShellOrientation(&rs.s2c, &rs.c2s)
	best := m1
	if m2.score > best.score {
		best = m2
	}
	if best.score < 2 {
		return
	}

	maxRS := a.lim.MaxReverseShells
	if maxRS <= 0 {
		maxRS = defaultMaxRevShells
	}
	if len(a.an.ReverseShells) >= maxRS {
		a.note("reverse shell record limit reached: further cleartext shell sessions are not recorded")
		return
	}
	ts := best.firstTime
	if ts.IsZero() {
		ts = f.first.UTC()
	}
	if f.conv != nil && f.conv.Application == "" {
		f.conv.Application = "cleartext_shell_session"
	}
	a.an.ReverseShells = append(a.an.ReverseShells, ReverseShellRecord{
		Time:           ts.UTC(),
		Client:         f.client.ip,
		Server:         f.server.ip,
		ClientPort:     f.client.port,
		ServerPort:     f.server.port,
		OSHint:         best.osHint,
		Banner:         clipBounded(best.banner, maxRevShellBannerBytes),
		CommandsSample: clipBounded(best.commands, maxRevShellCmdBytes),
		OutputSample:   clipBounded(best.output, maxRevShellOutputBytes),
	})
}

type shellMatch struct {
	score     int
	osHint    string
	banner    string
	commands  string
	output    string
	firstTime time.Time
}

func matchShellOrientation(bannerDir, cmdDir *revShellDir) shellMatch {
	bText := string(bannerDir.buf)
	cText := string(cmdDir.buf)
	if len(bText) == 0 && len(cText) == 0 {
		return shellMatch{}
	}
	if len(bannerDir.buf) > 0 && !isMostlyShellText(bannerDir.buf) {
		return shellMatch{}
	}
	if len(cmdDir.buf) > 0 && !isMostlyShellText(cmdDir.buf) {
		return shellMatch{}
	}

	var score int
	var winScore, linuxScore int
	var banner string
	bannerOff := -1

	setBanner := func(off int, text string) {
		if off < 0 {
			return
		}
		if bannerOff < 0 || off < bannerOff {
			bannerOff = off
			banner = cleanSingleLine(text, maxRevShellBannerBytes)
		}
	}

	// ---- 1. Windows shell banners, prompts & outputs
	if idx := strings.Index(bText, "Microsoft Windows [Version "); idx >= 0 {
		score += 4
		winScore += 4
		setBanner(idx, lineAtOffset(bText, idx))
	}
	if idx := strings.Index(bText, "(c) Microsoft Corporation"); idx >= 0 {
		score += 2
		winScore += 2
		setBanner(idx, lineAtOffset(bText, idx))
	}
	if loc := reWinPrompt.FindStringIndex(bText); loc != nil {
		score += 2
		winScore += 3
		setBanner(loc[0], bText[loc[0]:loc[1]])
	} else {
		for _, tok := range []string{"PS C:\\", "C:\\Users\\", "C:\\Windows\\"} {
			if idx := strings.Index(bText, tok); idx >= 0 {
				score += 1
				winScore += 2
				setBanner(idx, lineAtOffset(bText, idx))
				break
			}
		}
	}
	for _, out := range []string{"Windows IP Configuration", "Volume in drive ", "Directory of C:\\", "NT AUTHORITY\\SYSTEM"} {
		if idx := strings.Index(bText, out); idx >= 0 {
			score += 2
			winScore += 2
			setBanner(idx, lineAtOffset(bText, idx))
			break
		}
	}

	// ---- 2. Linux / Unix shell banners, prompts & outputs
	if idx := strings.Index(bText, "uid=0(root)"); idx >= 0 {
		score += 4
		linuxScore += 4
		setBanner(idx, lineAtOffset(bText, idx))
	} else if loc := reUnixIDOutput.FindStringIndex(bText); loc != nil {
		score += 3
		linuxScore += 3
		setBanner(loc[0], lineAtOffset(bText, loc[0]))
	}
	if idx := strings.Index(bText, "/bin/sh:"); idx >= 0 {
		score += 3
		linuxScore += 3
		setBanner(idx, lineAtOffset(bText, idx))
	}
	if idx := strings.Index(bText, "bash: cannot set terminal process group"); idx >= 0 {
		score += 3
		linuxScore += 3
		setBanner(idx, lineAtOffset(bText, idx))
	} else if idx := strings.Index(bText, "bash: no job control in this shell"); idx >= 0 {
		score += 3
		linuxScore += 3
		setBanner(idx, lineAtOffset(bText, idx))
	}
	if loc := reUnixUserPrompt.FindStringIndex(bText); loc != nil {
		score += 2
		linuxScore += 3
		setBanner(loc[0], bText[loc[0]:loc[1]])
	} else if loc := reUnixShPrompt.FindStringIndex(bText); loc != nil {
		score += 2
		linuxScore += 3
		setBanner(loc[0], bText[loc[0]:loc[1]])
	} else if idx := strings.Index(bText, "root@"); idx >= 0 {
		line := lineAtOffset(bText, idx)
		if strings.Contains(line, "#") || strings.Contains(line, ":") {
			score += 2
			linuxScore += 2
			setBanner(idx, line)
		}
	}
	if idx := strings.Index(bText, "root:x:0:0:"); idx >= 0 {
		score += 3
		linuxScore += 3
		setBanner(idx, lineAtOffset(bText, idx))
	}
	if idx := strings.Index(bText, "/bin/bash"); idx >= 0 {
		if score > 0 || len(cText) > 0 {
			score += 1
			linuxScore += 2
			setBanner(idx, lineAtOffset(bText, idx))
		}
	}

	// ---- 3. Interactive commands in cmdDir (or echoed after prompts in bannerDir)
	cmds, cmdOff, reconCount, highSpecRecon, cmdWinHints, cmdLinuxHints := extractShellCommands(cText)
	if len(cmds) == 0 && len(bText) > 0 {
		cmds, cmdOff, reconCount, highSpecRecon, cmdWinHints, cmdLinuxHints = extractEchoedCommands(bText)
		if cmdOff >= 0 {
			// Echoed command offset belongs to bannerDir, not cmdDir.
			if bannerOff < 0 || cmdOff < bannerOff {
				bannerOff = cmdOff
			}
			cmdOff = -1
		}
	}

	winScore += cmdWinHints
	linuxScore += cmdLinuxHints

	if reconCount >= 2 && len(bText) > 0 {
		score += 3
	} else if highSpecRecon >= 1 && len(bText) > 0 {
		score += 2
	} else if reconCount >= 1 && score > 0 {
		score += 1
	}

	// Avoid false positives when only a bare path like `C:\Users\` appeared without prompt/banner/commands.
	if score < 2 {
		return shellMatch{}
	}

	osHint := "linux"
	if winScore > linuxScore {
		osHint = "windows"
	}

	// Pick exact UTC timestamp of the earlier of first banner or first command packet.
	var firstTime time.Time
	if bannerOff >= 0 {
		firstTime = bannerDir.timeAt(bannerOff)
	}
	if cmdOff >= 0 {
		ct := cmdDir.timeAt(cmdOff)
		if !ct.IsZero() && (firstTime.IsZero() || ct.Before(firstTime)) {
			firstTime = ct
		}
	}

	cmdSample := strings.Join(cmds, "; ")
	cmdSample = clipBounded(cmdSample, maxRevShellCmdBytes)
	outSample := cleanMultilineShellOutput(bText, maxRevShellOutputBytes)

	return shellMatch{
		score:     score,
		osHint:    osHint,
		banner:    banner,
		commands:  cmdSample,
		output:    outSample,
		firstTime: firstTime,
	}
}

func extractShellCommands(text string) (cmds []string, firstOff, reconCount, highSpecRecon, winHints, linuxHints int) {
	firstOff = -1
	if len(text) == 0 {
		return nil, -1, 0, 0, 0, 0
	}
	pos := 0
	totalLen := 0
	for pos < len(text) && len(cmds) < 16 && totalLen < maxRevShellCmdBytes {
		nl := strings.IndexByte(text[pos:], '\n')
		var rawLine string
		lineStart := pos
		if nl < 0 {
			rawLine = text[pos:]
			pos = len(text)
		} else {
			rawLine = text[pos : pos+nl]
			pos += nl + 1
		}
		line := cleanSingleLine(rawLine, 256)
		if line == "" {
			continue
		}
		if firstOff < 0 {
			firstOff = lineStart
		}
		cmds = append(cmds, line)
		totalLen += len(line) + 2

		kind, high := classifyShellCommand(line)
		switch kind {
		case "windows":
			reconCount++
			winHints += 2
			if high {
				highSpecRecon++
			}
		case "linux":
			reconCount++
			linuxHints += 2
			if high {
				highSpecRecon++
			}
		case "both":
			reconCount++
			if high {
				highSpecRecon++
			}
		}
	}
	return cmds, firstOff, reconCount, highSpecRecon, winHints, linuxHints
}

func extractEchoedCommands(text string) (cmds []string, firstOff, reconCount, highSpecRecon, winHints, linuxHints int) {
	firstOff = -1
	for _, re := range []*regexp.Regexp{reWinPrompt, reUnixUserPrompt, reUnixShPrompt} {
		for _, loc := range re.FindAllStringIndex(text, 8) {
			after := text[loc[1]:]
			if nl := strings.IndexByte(after, '\n'); nl >= 0 {
				after = after[:nl]
			}
			line := cleanSingleLine(after, 256)
			if line == "" {
				continue
			}
			if firstOff < 0 {
				firstOff = loc[1]
			}
			cmds = append(cmds, line)
			kind, high := classifyShellCommand(line)
			switch kind {
			case "windows":
				reconCount++
				winHints += 2
				if high {
					highSpecRecon++
				}
			case "linux":
				reconCount++
				linuxHints += 2
				if high {
					highSpecRecon++
				}
			case "both":
				reconCount++
				if high {
					highSpecRecon++
				}
			}
		}
	}
	return cmds, firstOff, reconCount, highSpecRecon, winHints, linuxHints
}

func classifyShellCommand(line string) (osKind string, highSpecificity bool) {
	l := strings.ToLower(strings.TrimSpace(line))
	if l == "" {
		return "", false
	}
	// High-specificity multi-token recon commands
	for _, cmd := range []string{"cat /etc/passwd", "ls /etc/passwd", "cat /etc/shadow", "uname -a", "/bin/sh", "/bin/bash", "sudo -l"} {
		if l == cmd || strings.HasPrefix(l, cmd+" ") || strings.Contains(l, cmd) {
			return "linux", true
		}
	}
	for _, cmd := range []string{"net user", "net use", "net localgroup", "ipconfig /all", "whoami /all", "systeminfo"} {
		if l == cmd || strings.HasPrefix(l, cmd+" ") {
			return "windows", true
		}
	}
	// Single-command recon tokens (must be exact command or followed by space/flags)
	firstTok := l
	if sp := strings.IndexAny(l, " \t;|&"); sp > 0 {
		firstTok = l[:sp]
	}
	switch firstTok {
	case "ipconfig", "tasklist", "powershell", "powershell.exe", "cmd.exe", "certutil", "quser", "qwinsta", "dir":
		return "windows", false
	case "id", "uname", "ifconfig", "ls", "pwd", "ps", "cat", "chmod", "chown", "wget", "python3", "python":
		return "linux", false
	case "whoami", "hostname", "netstat", "curl":
		return "both", false
	}
	return "", false
}

func looksLikeKnownWireProtocol(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if looksLikeRequest(b) || bytes.HasPrefix(b, []byte("HTTP/1.")) || bytes.HasPrefix(b, http2ClientPreface) {
		return true
	}
	if bytes.HasPrefix(b, []byte("SSH-")) {
		return true
	}
	// TLS record header (Handshake/Alert/AppData/CCS + TLS 1.0..1.3)
	if len(b) >= 5 && (b[0] >= 0x14 && b[0] <= 0x17) && b[1] == 0x03 && b[2] <= 0x04 {
		return true
	}
	// SMB1 / SMB2 over NetBIOS
	if bytes.Contains(b[:min(len(b), 16)], []byte{0xfe, 'S', 'M', 'B'}) || bytes.Contains(b[:min(len(b), 16)], []byte{0xff, 'S', 'M', 'B'}) {
		return true
	}
	// SMTP / FTP banners & greetings
	if bytes.HasPrefix(b, []byte("220 ")) || bytes.HasPrefix(b, []byte("EHLO ")) || bytes.HasPrefix(b, []byte("HELO ")) || bytes.HasPrefix(b, []byte("MAIL FROM:")) {
		return true
	}
	return false
}

// looksLikeTCPDNS reports whether b starts with a valid RFC 1035 2-byte
// length-prefixed DNS-over-TCP message (standard query/response header + QNAME).
func looksLikeTCPDNS(b []byte) bool {
	if len(b) < 14 {
		return false
	}
	msgLen := int(binary.BigEndian.Uint16(b[0:2]))
	if msgLen < 12 || 2+msgLen > len(b) {
		return false
	}
	msg := b[2 : 2+msgLen]
	flags := binary.BigEndian.Uint16(msg[2:4])
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	if qd < 1 || qd > 8 || an > 64 || flags&0x7800 != 0 {
		return false
	}
	_, n, ok := dnsName(msg, 12)
	return ok && 12+n+4 <= len(msg)
}

// hasInteractiveShellPattern reports whether b contains clear interactive shell
// prompt or command patterns (used to prevent bypassing TCP/53 inspection).
func hasInteractiveShellPattern(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	s := string(b)
	for _, tok := range []string{
		"root@", "uid=", "/bin/sh", "/bin/bash", "# ", "$ ",
		"whoami", "uname", "cat /etc/",
		"Microsoft Windows [Version ", "C:\\Users\\", "PS C:\\",
	} {
		if strings.Contains(s, tok) {
			return true
		}
	}
	return false
}

func isMostlyShellText(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	total := 0
	for len(b) > 0 {
		// Allow ANSI escape sequences (ESC '[' ... final byte) common in PTY reverse shells.
		if b[0] == 0x1b && len(b) >= 2 && b[1] == '[' {
			i := 2
			for i < len(b) && i < 16 && (b[i] < 0x40 || b[i] > 0x7e) {
				i++
			}
			if i < len(b) {
				b = b[i+1:]
				continue
			}
		}
		r, size := utf8.DecodeRune(b)
		total++
		if r == utf8.RuneError && size == 1 {
			b = b[1:]
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' || r == '\b' || r == '\a' || (r >= 0x20 && r != 0x7f && unicode.IsPrint(r)) {
			printable++
		}
		b = b[size:]
	}
	if total == 0 {
		return false
	}
	return printable*100 >= total*75
}

func lineAtOffset(s string, off int) string {
	if off < 0 || off >= len(s) {
		return ""
	}
	start := strings.LastIndexByte(s[:off], '\n')
	if start < 0 {
		start = 0
	} else {
		start++
	}
	end := strings.IndexByte(s[off:], '\n')
	if end < 0 {
		end = len(s)
	} else {
		end = off + end
	}
	return s[start:end]
}

func cleanSingleLine(s string, maxLen int) string {
	// Strip ANSI escape sequences and non-printable control characters.
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && j < i+16 && (s[j] < 0x40 || s[j] > 0x7e) {
				j++
			}
			if j < len(s) {
				i = j + 1
				continue
			}
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		if r == '\r' || r == '\n' {
			out.WriteByte(' ')
		} else if r == '\t' || (r >= 0x20 && r != 0x7f && unicode.IsPrint(r)) {
			out.WriteRune(r)
		}
		i += size
	}
	res := strings.TrimSpace(out.String())
	return clipBounded(res, maxLen)
}

// cleanMultilineShellOutput strips ANSI CSI escape sequences and non-printable
// control characters from interactive shell stdout while preserving line breaks
// so analysts can inspect command results (e.g. whoami, configuration dumps,
// query counts) directly from the captured session.
func cleanMultilineShellOutput(s string, maxLen int) string {
	if s == "" || maxLen <= 0 {
		return ""
	}
	var out strings.Builder
	if len(s) < maxLen {
		out.Grow(len(s))
	} else {
		out.Grow(maxLen)
	}
	prevBlank := false
	lineHasContent := false
	for i := 0; i < len(s) && out.Len() < maxLen+16; {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && j < i+16 && (s[j] < 0x40 || s[j] > 0x7e) {
				j++
			}
			if j < len(s) {
				i = j + 1
				continue
			}
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		switch {
		case r == '\r':
			if i+1 < len(s) && s[i+1] == '\n' {
				i++
			}
			if lineHasContent {
				out.WriteByte('\n')
				lineHasContent = false
				prevBlank = false
			} else if !prevBlank && out.Len() > 0 {
				out.WriteByte('\n')
				prevBlank = true
			}
		case r == '\n':
			if lineHasContent {
				out.WriteByte('\n')
				lineHasContent = false
				prevBlank = false
			} else if !prevBlank && out.Len() > 0 {
				out.WriteByte('\n')
				prevBlank = true
			}
		case r == '\t' || (r >= 0x20 && r != 0x7f && unicode.IsPrint(r)):
			out.WriteRune(r)
			if !unicode.IsSpace(r) {
				lineHasContent = true
			}
		}
		i += size
	}
	return clipBounded(strings.TrimSpace(out.String()), maxLen)
}
