package memscan

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	// maxCmdTokenLen bounds the token lengths the command matcher considers:
	// "sp_oacreate" is 11, "powershell.exe" 14.
	maxCmdTokenLen = 20
)

func isLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// cmdTrigger is one named command-line pattern.
//
// The tokenizer already visits every token in the window, so a command is
// recognised by matching the token that names the binary -- no separate
// multi-pattern search over the buffer. The verifier then decides whether the
// line around that token really is a command: "the powershell is a shell"
// contains the token but fails the verifier.
type cmdTrigger struct {
	rule   string
	needle string // lowercase base name, without .exe
	// embedded allows the token to end with the needle after a path-ish
	// separator, so "C:/Windows/System32/cmd.exe" and "master..xp_cmdshell"
	// are recognised. Short, ambiguous words (sc, net, reg) do not set it.
	embedded bool
	verify   func(line []byte) bool
}

var cmdTriggers = []cmdTrigger{
	{"cmd", "cmd", true, func(l []byte) bool { return hasSwitch(l, "/c") }},
	{"powershell", "powershell", true, func(l []byte) bool { return hasPowerShellInvocation(l) }},
	{"certutil", "certutil", true, func(l []byte) bool { return bytes.Contains(l, []byte("-urlcache")) }},
	{"bitsadmin", "bitsadmin", true, func(l []byte) bool { return bytes.Contains(l, []byte("/transfer")) }},
	{"curl", "curl", true, hasAnyArgument},
	{"wscript", "wscript", true, hasAnyArgument},
	{"cscript", "cscript", true, hasAnyArgument},
	{"mshta", "mshta", true, hasAnyArgument},
	{"rundll32", "rundll32", true, hasAnyArgument},
	{"regsvr32", "regsvr32", true, hasAnyArgument},
	{"schtasks", "schtasks", true, func(l []byte) bool { return bytes.Contains(l, []byte("/create")) }},
	{"sc", "sc", false, func(l []byte) bool { return verbFollowsWord(l, "sc", "create") }},
	{"net", "net", false, func(l []byte) bool {
		return verbFollowsWord(l, "net", "user") || verbFollowsWord(l, "net", "localgroup")
	}},
	{"reg", "reg", false, func(l []byte) bool { return verbFollowsWord(l, "reg", "add") }},
	{"xp_cmdshell", "xp_cmdshell", true, func([]byte) bool { return true }},
	{"sp_oacreate", "sp_oacreate", true, func([]byte) bool { return true }},
}

// cmdByFirst indexes the triggers by the first letter of their base name, and
// cmdByLastEmbedded indexes the embeddable ones by their last letter, so a
// token costs two array lookups before any comparison: "cmd.exe" is reachable
// from its first letter, "master..xp_cmdshell" from its last.
var cmdByFirst, cmdByLastEmbedded = func() ([256][]cmdTrigger, [256][]cmdTrigger) {
	var byFirst, byLast [256][]cmdTrigger
	for _, tr := range cmdTriggers {
		byFirst[tr.needle[0]] = append(byFirst[tr.needle[0]], tr)
		if tr.embedded {
			last := tr.needle[len(tr.needle)-1]
			byLast[last] = append(byLast[last], tr)
		}
	}
	return byFirst, byLast
}()

// command is one deduplicated command-line fragment.
type command struct {
	text      string
	norm      string
	rule      string
	first     int64
	offsets   []int64
	count     int64
	decoded   string
	decTrunc  bool
	lineTrunc bool
	wide      bool
	// comClsid and comComponent are set when a COM CLSID shell key was
	// found within comAttachBytes of this fragment, so the event says which
	// key the command sat beside rather than leaving the reader to guess.
	comClsid     string
	comComponent string
}

// matchCommandToken reports the trigger whose binary name this token names, or
// nil. Comparison is case-insensitive and allocation-free: the token is
// compared in place.
func matchCommandToken(tv tokenView) *cmdTrigger {
	n := tv.n()
	if n < 2 {
		return nil
	}
	for i := range cmdByFirst[lowerByte(tv.at(0))] {
		tr := &cmdByFirst[lowerByte(tv.at(0))][i]
		nl := len(tr.needle)
		if n == nl && eqFold(tv, 0, n, tr.needle) {
			return tr
		}
		if n == nl+4 && eqFold(tv, 0, nl, tr.needle) && eqFold(tv, nl, n, ".exe") {
			return tr
		}
	}
	for i := range cmdByLastEmbedded[lowerByte(tv.at(n-1))] {
		tr := &cmdByLastEmbedded[lowerByte(tv.at(n-1))][i]
		nl := len(tr.needle)
		if n <= nl {
			continue
		}
		if !eqFold(tv, n-nl, n, tr.needle) {
			continue
		}
		switch tv.at(n - nl - 1) {
		case '.', ':', '/', '\\':
			return tr
		}
	}
	return nil
}

// tryCommandToken records a command fragment when the token names a binary
// whose surrounding line verifies as a command.
//
// The window's bytes are used, not the token alone: a command line is the
// printable run around the binary, and the tokenizer's window is what makes
// that run readable in one pass.
func (st *scanState) tryCommandToken(b []byte, s, e int, wide bool, base int64) bool {
	tv := tokenView{b: b, s: s, e: e, wide: wide}
	tr := matchCommandToken(tv)
	if tr == nil {
		return false
	}
	step := 1
	limit := maxCommandScan
	if wide {
		step = 2
	}
	// Expand to the printable run that contains the token. A quote ends it,
	// as does any control byte; a wide character ends it when its high byte
	// is not zero.
	ls := s
	for ls-step >= 0 && s-ls < limit*step && printable(b[ls-step]) && b[ls-step] != '"' && (!wide || b[ls-step+1] == 0) {
		ls -= step
	}
	le := e
	for le < len(b) && le-e < limit*step && printable(b[le]) && b[le] != '"' && (!wide || b[le+1] == 0) {
		le += step
	}
	if le <= ls {
		return false
	}
	n := (le - ls) / step
	lline := make([]byte, n)
	text := make([]byte, n)
	if !wide {
		copy(lline, b[ls:le])
		copy(text, b[ls:le])
		for i := range lline {
			lline[i] = lowerByte(lline[i])
			text[i] = displayByte(text[i])
		}
	} else {
		for i := 0; i < n; i++ {
			c := b[ls+i*step]
			lline[i] = lowerByte(c)
			text[i] = displayByte(c)
		}
	}
	if !tr.verify(lline) {
		return false
	}
	full := collapseSpaces(text)
	if len(full) < 3 {
		return false
	}
	out := full
	lineTrunc := false
	if len(out) > maxCommandLen {
		out = clipASCII(out, maxCommandLen)
		lineTrunc = true
	}
	norm := strings.ToLower(out)
	var decoded string
	var decTrunc bool
	if tr.rule == "powershell" {
		decoded, decTrunc = decodePowerShellPayload(b, lline, ls, step, n)
	}
	st.addCommand(out, norm, base+int64(s), tr.rule, decoded, decTrunc, lineTrunc, wide, base+int64(ls), base+int64(le))
	return true
}

// addCommand folds a fragment into the deduplicated set. The [start,end)
// offsets are passed so a COM CLSID shell key beside the fragment can label
// it; the nearest key wins when the same command line occurs more than once.
func (st *scanState) addCommand(text, norm string, off int64, rule, decoded string, decTrunc, lineTrunc, wide bool, start, end int64) {
	clsid, component := st.comCLSIDNear(start, end)
	if c, ok := st.cmds[norm]; ok {
		c.count++
		if len(c.offsets) < maxSampleOffsets {
			c.offsets = append(c.offsets, off)
		}
		if c.decoded == "" && decoded != "" {
			c.decoded, c.decTrunc = decoded, decTrunc
		}
		if c.comClsid == "" && clsid != "" {
			c.comClsid, c.comComponent = clsid, component
		}
		return
	}
	if len(st.cmdOrder) >= st.opts.MaxCommandFragments {
		st.rep.Capped[EventCommandFragment] = true
		return
	}
	c := &command{
		text: text, norm: norm, rule: rule, first: off,
		offsets: []int64{off}, count: 1,
		decoded: decoded, decTrunc: decTrunc, lineTrunc: lineTrunc, wide: wide,
		comClsid: clsid, comComponent: component,
	}
	st.cmds[norm] = c
	st.cmdOrder = append(st.cmdOrder, c)
}

// emitCommands writes one event per deduplicated command line.
func (st *scanState) emitCommands() error {
	for _, c := range st.cmdOrder {
		extra := st.baseExtra()
		extra["physical_offset"] = strconv.FormatInt(c.first, 10)
		extra["offsets"] = joinOffsets(c.offsets)
		extra["occurrences"] = strconv.FormatInt(c.count, 10)
		extra["command_rule"] = c.rule
		extra["command_encoding"] = encASCII
		if c.wide {
			extra["command_encoding"] = encUTF16LE
		}
		extra["claim_scope"] = "present_in_memory_at_acquisition"
		extra["claim_note"] = "a command line in memory was present, or was copied there, when the image was taken; this is not evidence that it ran"
		if c.decoded != "" {
			extra["decoded"] = c.decoded
			extra["decoded_encoding"] = "utf-16le"
			if c.decTrunc {
				extra["decoded_truncated"] = "true"
			}
		}
		if c.lineTrunc {
			extra["command_line_truncated"] = "true"
		}
		if c.comClsid != "" {
			extra["com_clsid"] = c.comClsid
			if c.comComponent != "" {
				extra["com_component"] = c.comComponent
			}
		}
		e := modelEvent(st.snapshot, EventCommandFragment, "memscan:command:"+c.norm, 0.85)
		e.CommandLine = c.text
		e.Extra = extra
		if err := st.emitOne(e); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Line helpers
// ---------------------------------------------------------------------------

func printable(c byte) bool { return c >= 0x20 && c <= 0x7e }

func wordByte(c byte) bool { return isAlnum(c) || c == '_' }

// hasSwitch reports whether sw occurs as a switch: preceded by a space, quote
// or the start of the line, and followed by a space, quote or the end. That is
// what keeps "-c" from matching inside "-compression".
func hasSwitch(l []byte, sw string) bool {
	needle := []byte(sw)
	from := 0
	for {
		i := indexBytes(l, needle, from)
		if i < 0 {
			return false
		}
		from = i + 1
		if i > 0 && l[i-1] != ' ' && l[i-1] != '"' && l[i-1] != '\'' && l[i-1] != '=' {
			continue
		}
		end := i + len(needle)
		if end < len(l) && l[end] != ' ' && l[end] != '"' && l[end] != '\'' {
			continue
		}
		return true
	}
}

// verbFollowsWord matches "sc create", "net user", "reg add" -- a word, then
// whitespace, then the verb -- which is precise enough not to fire on
// "network", "regedit" or "scan".
func verbFollowsWord(l []byte, w, verb string) bool {
	needle := []byte(w)
	from := 0
	for {
		i := indexBytes(l, needle, from)
		if i < 0 {
			return false
		}
		from = i + 1
		if i > 0 && wordByte(l[i-1]) {
			continue
		}
		j := i + len(needle)
		if j < len(l) && wordByte(l[j]) {
			continue
		}
		for j < len(l) && l[j] == ' ' {
			j++
		}
		if j+len(verb) <= len(l) && string(l[j:j+len(verb)]) == verb {
			if j+len(verb) == len(l) || !wordByte(l[j+len(verb)]) {
				return true
			}
		}
	}
}

// hasPowerShellInvocation requires one of the switches that make a
// powershell.exe mention an execution, rather than a word in a sentence.
func hasPowerShellInvocation(l []byte) bool {
	for _, sw := range []string{"-enc", "-encodedcommand", "-c", "-command", "iex", "invoke-"} {
		if hasSwitch(l, sw) {
			return true
		}
	}
	return false
}

// hasAnyArgument reports whether the line carries something after the binary
// that looks like an argument: a switch, a path, a URL, or a filename. It is
// what separates "mshta http://x/y.hta" from "mshta is fun".
func hasAnyArgument(l []byte) bool {
	space := bytes.IndexByte(l, ' ')
	if space < 0 {
		return false
	}
	for _, f := range bytes.Fields(l[space:]) {
		if len(f) == 0 {
			continue
		}
		if f[0] == '-' || f[0] == '/' || f[0] == '\\' {
			return true
		}
		for _, c := range f {
			switch c {
			case ':', '\\', '/', '.':
				return true
			}
		}
	}
	return false
}

// collapseSpaces replaces control bytes with a space and collapses runs of
// whitespace, so a command line found in a heap page is one readable line.
func collapseSpaces(raw []byte) string {
	out := make([]byte, 0, len(raw))
	space := false
	for _, c := range raw {
		if !printable(c) {
			c = ' '
		}
		if c == ' ' || c == '\t' {
			space = true
			continue
		}
		if space && len(out) > 0 {
			out = append(out, ' ')
		}
		space = false
		out = append(out, c)
	}
	return string(out)
}

func clipASCII(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// decodePowerShellPayload decodes a -enc/-EncodedCommand payload. The payload
// is read with its original case (base64 is case-sensitive); only the switch
// is located in the lowercase copy.
//
// The payload is read past the end of the extracted line, because a long
// encoded command exceeds the CommandLine field cap while still being one
// argument.
func decodePowerShellPayload(b, lline []byte, lineStart, step, lineLen int) (string, bool) {
	for _, sw := range []string{"-encodedcommand", "-enc"} {
		idx := indexBytes(lline, []byte(sw), 0)
		if idx < 0 {
			continue
		}
		if sw == "-enc" {
			// "-enc" is a prefix of "-encodedcommand": only treat it as the
			// short form when it is followed by a separator.
			if end := idx + len(sw); end < len(lline) && lline[end] != ' ' && lline[end] != '\t' && lline[end] != '"' && lline[end] != '\'' {
				continue
			}
		}
		// Payload position in line characters, then in raw bytes.
		p := idx + len(sw)
		for p < lineLen && (lline[p] == ' ' || lline[p] == '\t' || lline[p] == '"' || lline[p] == '\'') {
			p++
		}
		raw := make([]byte, 0, 256)
		for q := p; q < lineLen || (step == 1 && lineStart+q*step < len(b)); q++ {
			j := lineStart + q*step
			if j >= len(b) || len(raw) >= maxEncodedLen {
				break
			}
			c := b[j]
			if !b64Byte(c) {
				break
			}
			raw = append(raw, c)
		}
		if len(raw) < 8 {
			continue
		}
		if text, truncated, ok := decodeBase64UTF16(raw); ok {
			return text, truncated
		}
	}
	return "", false
}

func b64Byte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

// decodeBase64UTF16 decodes a base64 payload whose bytes are UTF-16LE text,
// the encoding PowerShell's -EncodedCommand uses.
func decodeBase64UTF16(raw []byte) (string, bool, bool) {
	// Trim the padding, then restore exactly what is needed: a base64 body
	// must be a whole number of 4-character quanta, and dropping the tail
	// instead of padding it truncates the command by a byte or two.
	body := raw
	for len(body) > 0 && body[len(body)-1] == '=' {
		body = body[:len(body)-1]
	}
	if len(body) < 8 || len(body)%4 == 1 {
		return "", false, false
	}
	padded := make([]byte, len(body)+((4-len(body)%4)%4))
	copy(padded, body)
	for i := len(body); i < len(padded); i++ {
		padded[i] = '='
	}
	buf := make([]byte, base64.StdEncoding.DecodedLen(len(padded)))
	got, err := base64.StdEncoding.Decode(buf, padded)
	if err != nil || got < 4 {
		return "", false, false
	}
	// The payload should be UTF-16LE; an odd tail is dropped rather than
	// decoding a half character.
	if got%2 != 0 {
		got--
	}
	units := make([]uint16, 0, got/2)
	for i := 0; i+1 < got; i += 2 {
		units = append(units, uint16(buf[i])|uint16(buf[i+1])<<8)
	}
	runes := utf16.Decode(units)
	printableCount := 0
	for _, r := range runes {
		if r >= 0x20 && r != 0x7f || r == '\r' || r == '\n' || r == '\t' {
			printableCount++
		}
	}
	if len(runes) == 0 || printableCount*10 < len(runes)*9 {
		// Not text: refuse to present binary as a decoded command.
		return "", false, false
	}
	var sb strings.Builder
	truncated := false
	for _, r := range runes {
		if sb.Len()+utf8Len(r) > maxDecodedBytes {
			truncated = true
			break
		}
		sb.WriteRune(r)
	}
	return sb.String(), truncated, true
}

func utf8Len(r rune) int {
	switch {
	case r < 0x80:
		return 1
	case r < 0x800:
		return 2
	case r < 0x10000:
		return 3
	}
	return 4
}

func indexBytes(h, needle []byte, from int) int {
	if from < 0 || from > len(h) {
		return -1
	}
	i := bytes.Index(h[from:], needle)
	if i < 0 {
		return -1
	}
	return from + i
}
