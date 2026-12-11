package memscan

import (
	"bytes"
	"encoding/binary"
	"sort"
	"strconv"
	"strings"
)

// Indicator kinds. The strings are the Extra["kind"] vocabulary and are part
// of what an analyst filters on, so they are fixed.
const (
	kindURL               = "url"
	kindDomain            = "domain"
	kindIPv4              = "ipv4"
	kindEmail             = "email"
	kindLinuxKernelBanner = "linux_kernel_banner"
	kindLinuxKernelModule = "linux_kernel_module"
	kindLinuxUID0Account  = "linux_uid0_account"
)

// kindOrder fixes emission order, which keeps a rescan of the same image
// byte-identical.
var kindOrder = []string{kindURL, kindDomain, kindIPv4, kindEmail, kindLinuxKernelBanner, kindLinuxKernelModule, kindLinuxUID0Account}

const (
	encASCII   = "ascii"
	encUTF16LE = "utf-16le"
)

// tokByte marks the bytes that can appear inside a URL, domain, IPv4 address
// or email address. Everything else delimits a token, which is what makes the
// tokenizer a single pass with no regular expressions.
//
// Deliberately absent: whitespace, control bytes, '"', '\”, '(', ')', ',',
// ';', '<', '>', '\\', '|', '^', '{', '}'. Those are the characters that
// surround a host or URL in real text ("(evil.example)", "<evil.example>",
// "C:\path\evil.example"), so treating them as delimiters is what lets the
// trailing punctuation be trimmed without a per-token repair pass.
var tokByte [256]bool

func init() {
	for c := '0'; c <= '9'; c++ {
		tokByte[c] = true
	}
	for c := 'a'; c <= 'z'; c++ {
		tokByte[c] = true
	}
	for c := 'A'; c <= 'Z'; c++ {
		tokByte[c] = true
	}
	for _, c := range ".-_:/?@!$&*+=%~#[]" {
		tokByte[c] = true
	}
}

// tlds is the public-suffix set a domain must end in.
//
// It is deliberately a closed, conservative list rather than "any two-letter
// suffix". A memory image is full of filenames, and 'py', 'sh', 'md', 'rs'
// and 'pl' are both country codes and source-file extensions; treating
// "script.py" as a hostname would bury the real indicators in noise. The
// cost is that a domain under a newly delegated suffix is missed, which is
// the honest direction to be wrong in: a missing indicator is visible as
// missing, a fabricated one is not.
//
// The RFC 2606 reserved names (test, example, invalid) are included because
// they appear in Tracefall's own fixtures and in benign software; they are
// labelled as domains but are not internet hosts.
var tlds = func() map[string]bool {
	const list = `com net org info biz xyz top club site online shop store tech space website
	live life world today host press win bid loan work cloud network systems software services
	solutions support security center center digital agency company group global expert email news
	blog wiki link click download review stream video app dev page run zone computer finance
	capital credit bank money market trade exchange casino poker bet games game fun art music media
	film photo pics gallery design studio style fashion shoes watch jewelry gifts deals sale
	shopping travel hotel property estate rent jobs career education school university institute
	academy training church foundation charity community social test example invalid
	uk de fr nl be ch at it es pt ie dk no se fi is cz sk hu ro bg gr tr ru ua by kz il ir sa ae
	qa kw om bh jo lb eg ma dz tn ly za ng ke gh tz ug zm zw mu au nz ca us mx br ar cl co pe ve
	ec uy bo cr pa do gt sv hn ni pr jp cn kr tw hk sg my id th vn ph in pk bd lk np mm kh la mn
	uz az ge am lt lv ee si hr ba mk al md cy mt lu li mc ad sm va gg je im io ai tv cc me tk ws
	nu fm to vu sb su eu asia cat mobi pro name tel xxx`
	m := map[string]bool{}
	for _, f := range strings.Fields(list) {
		m[f] = true
	}
	return m
}()

// indicator is one deduplicated observation.
type indicator struct {
	kind     string
	value    string // exactly as found in the image
	norm     string // dedup key: lower-cased except for URLs, whose path is case-sensitive
	scope    string // ip_scope for IPv4
	first    int64
	firstEnc string
	context  string
	// contextKind is set when the surrounding bytes show the token is an
	// ENTRY in a dense list of domains/suffixes (a public suffix list, a
	// hostname blocklist) rather than a host named on its own.
	contextKind string
	offsets     []int64
	count       int64
	encs        map[string]bool
}

// The context marker for a domain indicator that sits inside a dense list of
// domains/suffixes. The strings are part of what a rule and an analyst filter
// on, so they are fixed.
const (
	contextKindDomainList = "domain_list"
	// domainListWindow is the span judged around a token, and
	// domainListMinimum is how many domain-shaped runs must be in it. A
	// public suffix list is hundreds of dotted entries in a few KiB; ordinary
	// text with a handful of hostnames is far below this.
	domainListWindow  = 512
	domainListMinimum = 15
)

// tokenView is a token over the raw window buffer. wide means UTF-16LE, where
// every character occupies two bytes and only the low byte is used (the
// scanner reports ASCII-range indicators, which is what a hostname or URL is).
type tokenView struct {
	b    []byte
	s, e int
	wide bool
}

func (t tokenView) n() int {
	if t.wide {
		return (t.e - t.s) / 2
	}
	return t.e - t.s
}

func (t tokenView) at(i int) byte {
	if t.wide {
		return t.b[t.s+2*i]
	}
	return t.b[t.s+i]
}

func (t tokenView) sub(from, to int) tokenView {
	step := 1
	if t.wide {
		step = 2
	}
	return tokenView{b: t.b, s: t.s + from*step, e: t.s + to*step, wide: t.wide}
}

func (t tokenView) String() string {
	if !t.wide {
		return string(t.b[t.s:t.e])
	}
	out := make([]byte, 0, (t.e-t.s)/2)
	for i := t.s; i+1 < t.e; i += 2 {
		out = append(out, t.b[i])
	}
	return string(out)
}

func lowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

// scanASCIITokens walks the window once, emitting maximal runs of token bytes.
func (st *scanState) scanASCIITokens(b []byte, lo, hi int, base int64) {
	start := -1
	for i := 0; i < len(b); i++ {
		if tokByte[b[i]] {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			st.consider(b, start, i, lo, hi, base, false)
			start = -1
		}
	}
	if start >= 0 {
		st.consider(b, start, len(b), lo, hi, base, false)
	}
}

// scanWideTokens walks the window twice, once for each byte phase, so a
// UTF-16LE string is found regardless of where it starts. Eight bytes (four
// wide characters) are skipped at a time when none of their high bytes is
// zero, which is the common case in a memory image and makes the two extra
// passes cheap.
func (st *scanState) scanWideTokens(b []byte, lo, hi int, base int64) {
	const highMask = 0xff00ff00ff00ff00
	for phase := 0; phase < 2; phase++ {
		start := -1
		i := phase
		for i+8 <= len(b) {
			if binary.LittleEndian.Uint64(b[i:])&highMask != 0 {
				if start >= 0 {
					st.consider(b, start, i, lo, hi, base, true)
					start = -1
				}
				i += 8
				continue
			}
			for k := 0; k < 4; k++ {
				if !tokByte[b[i]] {
					if start >= 0 {
						st.consider(b, start, i, lo, hi, base, true)
						start = -1
					}
				} else if start < 0 {
					start = i
				}
				i += 2
			}
		}
		for ; i+1 < len(b); i += 2 {
			if b[i+1] != 0 || !tokByte[b[i]] {
				if start >= 0 {
					st.consider(b, start, i, lo, hi, base, true)
					start = -1
				}
				continue
			}
			if start < 0 {
				start = i
			}
		}
		if start >= 0 {
			end := i
			if end > len(b) {
				end = len(b)
			}
			st.consider(b, start, end, lo, hi, base, true)
		}
	}
}

// consider trims a token, checks the cheap minimums, and offers it to each
// classifier in turn. Nothing is allocated until a classifier accepts.
func (st *scanState) consider(b []byte, s, e, lo, hi int, base int64, wide bool) {
	if s < lo || s >= hi {
		// The token begins in the lookbehind or the read-ahead: a
		// neighbouring window owns its first byte, and it was (or will be)
		// classified there as a whole token rather than as a suffix here.
		return
	}
	step := 1
	if wide {
		step = 2
	}
	for s < e && (b[s] == '.' || b[s] == '-' || b[s] == '@') {
		s += step
	}
	for e > s && (b[e-step] == '.' || b[e-step] == '-') {
		e -= step
	}
	n := (e - s) / step
	if n == 0 || n > maxTokenLen {
		return
	}
	// A token that names a command binary is a command fragment, not an
	// indicator; recognising it here costs two table lookups per token and
	// saves a separate multi-pattern search over the whole window. The guards
	// keep that from becoming a call per token: no command name is longer
	// than 15 characters or starts with anything but a letter.
	if n <= maxCmdTokenLen && isLetter(b[s]) && st.tryCommandToken(b, s, e, wide, base) {
		return
	}
	if n < 4 {
		return
	}
	tv := tokenView{b: b, s: s, e: e, wide: wide}
	enc := encASCII
	if wide {
		enc = encUTF16LE
	}
	off := base + int64(s)
	if st.tryURL(tv, off, enc) {
		return
	}
	if st.tryEmail(tv, off, enc) {
		return
	}
	// One scan for the port separator serves both address forms.
	hostEnd := n
	if colon := tv.indexOf(':'); colon > 0 && allDigits(tv, colon+1, n) && n-colon-1 <= 5 {
		hostEnd = colon
	}
	if st.tryIPv4(tv, hostEnd, off, enc) {
		return
	}
	st.tryDomain(tv, hostEnd, off, enc)
}

// tryURL recognises http, https, ftp and telnet URLs, case-insensitively.
func (st *scanState) tryURL(tv tokenView, off int64, enc string) bool {
	n := tv.n()
	limit := n - 3
	if limit > 12 {
		limit = 12
	}
	for i := 1; i <= limit; i++ {
		if tv.at(i) != ':' || tv.at(i+1) != '/' || tv.at(i+2) != '/' {
			continue
		}
		if i+3 >= n {
			return false // a bare "http://" is not an indicator
		}
		ok := false
		for _, scheme := range []string{"http", "https", "ftp", "telnet"} {
			if i == len(scheme) && eqFold(tv, 0, i, scheme) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
		st.addIndicator(kindURL, tv.String(), tv.String(), "", off, enc, tv)
		return true
	}
	return false
}

// tryEmail recognises local@domain, with the domain subject to the same
// public-suffix rule as a bare domain.
func (st *scanState) tryEmail(tv tokenView, off int64, enc string) bool {
	n := tv.n()
	at := tv.lastIndexOf('@')
	if at <= 0 || at >= n-1 || at > 64 {
		return false
	}
	for i := 0; i < at; i++ {
		c := tv.at(i)
		if !(isAlnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-') {
			return false
		}
	}
	if !validDomain(tv, at+1, n) {
		return false
	}
	s := tv.String()
	st.addIndicator(kindEmail, s, strings.ToLower(s), "", off, enc, tv)
	return true
}

// tryIPv4 recognises a dotted quad with valid octets and labels its scope.
// hostEnd is where the address stops: the whole token, or before a port.
func (st *scanState) tryIPv4(tv tokenView, hostEnd int, off int64, enc string) bool {
	var oct [4]uint32
	i := 0
	for k := 0; k < 4; k++ {
		if k > 0 {
			if i >= hostEnd || tv.at(i) != '.' {
				return false
			}
			i++
		}
		start := i
		var v uint32
		for i < hostEnd && tv.at(i) >= '0' && tv.at(i) <= '9' {
			v = v*10 + uint32(tv.at(i)-'0')
			i++
			if i-start > 3 {
				return false
			}
		}
		if i == start || v > 255 {
			return false
		}
		oct[k] = v
	}
	if i != hostEnd {
		return false
	}
	scope, keep := ipv4Scope(oct)
	if !keep {
		st.ipv4Skipped++
		return true // recognised, deliberately not reported
	}
	host := tv.sub(0, hostEnd)
	s := host.String()
	st.addIndicator(kindIPv4, s, s, scope, off, enc, host)
	return true
}

// tryDomain recognises a bare hostname ending in a known public suffix.
func (st *scanState) tryDomain(tv tokenView, hostEnd int, off int64, enc string) bool {
	if !validDomain(tv, 0, hostEnd) {
		return false
	}
	host := tv.sub(0, hostEnd)
	s := host.String()
	st.addIndicator(kindDomain, s, strings.ToLower(s), "", off, enc, host)
	return true
}

// ipv4Scope classifies an address and says whether it is worth reporting.
// Placeholders (0.0.0.0, broadcast, multicast, reserved) are recognised and
// dropped: they appear thousands of times in a socket table and carry no
// investigative value, whereas loopback, link-local and CGNAT addresses do.
func ipv4Scope(o [4]uint32) (string, bool) {
	a, b := o[0], o[1]
	switch {
	case a == 0:
		return "unspecified", false
	case a == 255 && b == 255 && o[2] == 255 && o[3] == 255:
		return "broadcast", false
	case a >= 224 && a <= 239:
		return "multicast", false
	case a >= 240:
		return "reserved", false
	case a == 10:
		return "private", true
	case a == 172 && b >= 16 && b <= 31:
		return "private", true
	case a == 192 && b == 168:
		return "private", true
	case a == 127:
		return "loopback", true
	case a == 169 && b == 254:
		return "link_local", true
	case a == 100 && b >= 64 && b <= 127:
		return "cgnat", true
	}
	return "public", true
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func eqFold(tv tokenView, from, to int, want string) bool {
	if to-from != len(want) {
		return false
	}
	for i := 0; i < len(want); i++ {
		if lowerByte(tv.at(from+i)) != want[i] {
			return false
		}
	}
	return true
}

// indexOf finds a character in the token. The ASCII case uses the SIMD
// byte search; a wide token has to walk its characters.
func (t tokenView) indexOf(want byte) int {
	if !t.wide {
		i := bytes.IndexByte(t.b[t.s:t.e], want)
		if i < 0 {
			return -1
		}
		return i
	}
	for i := 0; i < t.n(); i++ {
		if t.at(i) == want {
			return i
		}
	}
	return -1
}

func (t tokenView) lastIndexOf(want byte) int {
	if !t.wide {
		i := bytes.LastIndexByte(t.b[t.s:t.e], want)
		if i < 0 {
			return -1
		}
		return i
	}
	for i := t.n() - 1; i >= 0; i-- {
		if t.at(i) == want {
			return i
		}
	}
	return -1
}

func allDigits(tv tokenView, from, to int) bool {
	if from >= to {
		return false
	}
	for i := from; i < to; i++ {
		if tv.at(i) < '0' || tv.at(i) > '9' {
			return false
		}
	}
	return true
}

// validDomain applies the syntactic rules a hostname must satisfy: two or
// more labels, each 1-63 characters of letters/digits/hyphen with no leading
// or trailing hyphen, and a final label drawn from the public-suffix set.
//
// The final label is checked FIRST and backwards, because it is the cheapest
// decisive test: a memory image is full of dotted strings ("kernel32.dll",
// "v1.2.3", "a.b"), and rejecting them after a one-word suffix lookup avoids
// walking every label of every token.
func validDomain(tv tokenView, from, to int) bool {
	n := to - from
	if n < 4 || n > 253 {
		return false
	}
	dot := -1
	for i := to - 1; i >= from && to-i <= 25; i-- {
		if tv.at(i) == '.' {
			dot = i
			break
		}
	}
	if dot < 0 || dot == to-1 {
		return false
	}
	tldLen := to - dot - 1
	if tldLen < 2 || tldLen > 24 {
		return false
	}
	var tld [24]byte
	for k := 0; k < tldLen; k++ {
		c := tv.at(dot + 1 + k)
		if !isAlnum(c) && c != '-' {
			return false
		}
		tld[k] = lowerByte(c)
	}
	// Go does not allocate for a map lookup keyed by string(byteSlice).
	if !tlds[string(tld[:tldLen])] && !bytes.HasPrefix(tld[:tldLen], []byte("xn--")) {
		return false
	}

	labels := 0
	i := from
	for {
		start := i
		for i < to && tv.at(i) != '.' {
			c := tv.at(i)
			if !(isAlnum(c) || c == '-') {
				return false
			}
			i++
		}
		l := i - start
		if l < 1 || l > 63 {
			return false
		}
		if tv.at(start) == '-' || tv.at(i-1) == '-' {
			return false
		}
		labels++
		if i >= to {
			break
		}
		i++ // the dot
		if i >= to {
			return false // trailing dot
		}
	}
	return labels >= 2
}

// addIndicatorContext marks a host indicator that sits inside a dense list of
// domains/suffixes. Only host kinds are marked: an IPv4 address or an email
// address in a hostfile-shaped page is not made less interesting by the
// domains around it, and marking them would suppress those leads.
func addIndicatorContext(kind string, tv tokenView) string {
	if kind != kindDomain && kind != kindURL {
		return ""
	}
	// A dense list of suffixes is ASCII in every real sample; a UTF-16 list
	// would need its own counting pass, and marking nothing is the honest
	// outcome rather than guessing from the ASCII phase's bytes.
	if tv.wide {
		return ""
	}
	if denseDomainList(tv.b, tv.s, tv.e) {
		return contextKindDomainList
	}
	return ""
}

// domainListByte is one byte that can appear inside a dotted hostname.
func domainListByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-'
}

// domainShapedRun reports whether one maximal run of hostname bytes is a
// syntactically valid dotted name: two or more labels of 1-63 alphanumerics or
// hyphens, no leading/trailing hyphen. The public suffix is not looked up --
// an entry in a suffix list is often a bare label pair ("sch.jo") that no
// resolver would treat as a host.
func domainShapedRun(run []byte) bool {
	for len(run) > 0 && (run[0] == '.' || run[0] == '-') {
		run = run[1:]
	}
	for len(run) > 0 && (run[len(run)-1] == '.' || run[len(run)-1] == '-') {
		run = run[:len(run)-1]
	}
	if len(run) == 0 {
		return false
	}
	labels := 0
	start := 0
	for i := 0; i <= len(run); i++ {
		if i < len(run) && run[i] != '.' {
			continue
		}
		label := run[start:i]
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		labels++
		start = i + 1
	}
	return labels >= 2
}

// denseDomainList reports whether the token at [s,e) sits inside a dense list
// of domains: at least domainListMinimum domain-shaped runs inside a
// domainListWindow-byte span centred on the token.
//
// This is what separates "a host named in memory" from "an entry in a list of
// suffixes". On the real image the public suffix list around ngrok.io held 25
// domain-shaped runs in the 512 bytes surrounding it, which is why
// us.ngrok.io, au.ngrok.io, ngrok.io and ngrok-free.app were recorded as
// indicators -- and why reporting them was wrong.
func denseDomainList(b []byte, s, e int) bool {
	from := s - domainListWindow/2
	if from < 0 {
		from = 0
	}
	to := e + domainListWindow/2
	if to > len(b) {
		to = len(b)
	}
	count := 0
	for i := from; i < to; {
		if !domainListByte(b[i]) {
			i++
			continue
		}
		start := i
		for i < to && domainListByte(b[i]) {
			i++
		}
		if domainShapedRun(b[start:i]) {
			count++
			if count >= domainListMinimum {
				return true
			}
		}
	}
	return false
}

// addIndicator folds one accepted observation into the deduplicated set.
func (st *scanState) addIndicator(kind, value, norm, scope string, off int64, enc string, tv tokenView) {
	key := kind + "\x00" + norm
	if ind, ok := st.inds[key]; ok {
		ind.count++
		if len(ind.offsets) < maxSampleOffsets {
			ind.offsets = append(ind.offsets, off)
		}
		ind.encs[enc] = true
		return
	}
	if len(st.indByKind[kind]) >= st.opts.MaxIndicatorsPerKind {
		st.indCapped[kind] = true
		st.rep.Capped[EventStringIndicator] = true
		return
	}
	ind := &indicator{
		kind:        kind,
		value:       value,
		norm:        norm,
		scope:       scope,
		first:       off,
		firstEnc:    enc,
		context:     buildContext(tv),
		contextKind: addIndicatorContext(kind, tv),
		offsets:     []int64{off},
		count:       1,
		encs:        map[string]bool{enc: true},
	}
	st.inds[key] = ind
	st.indByKind[kind] = append(st.indByKind[kind], ind)
}

// buildContext returns up to 200 display characters around an indicator, with
// every non-printable character shown as '.', so the context can be rendered
// anywhere without carrying control bytes into a report.
func buildContext(tv tokenView) string {
	step := 1
	if tv.wide {
		step = 2
	}
	indChars := tv.n()
	lead := contextLead
	if indChars+lead > maxContext {
		lead = maxContext - indChars
		if lead < 0 {
			lead = 0
		}
	}
	pre := make([]byte, 0, lead)
	for i := tv.s - step; i >= 0 && len(pre) < lead; i -= step {
		pre = append(pre, displayByte(tv.b[i]))
	}
	for i, j := 0, len(pre)-1; i < j; i, j = i+1, j-1 {
		pre[i], pre[j] = pre[j], pre[i]
	}
	out := make([]byte, 0, maxContext)
	out = append(out, pre...)
	for k := 0; k < indChars; k++ {
		out = append(out, displayByte(tv.at(k)))
	}
	remaining := maxContext - len(out)
	for k := 0; k < remaining; k++ {
		i := tv.e + k*step
		if i >= len(tv.b) {
			break
		}
		out = append(out, displayByte(tv.b[i]))
	}
	return string(out)
}

func displayByte(c byte) byte {
	if c < 0x20 || c > 0x7e {
		return '.'
	}
	return c
}

// emitIndicators writes one event per deduplicated indicator, in a fixed
// order so a rescan of the same bytes produces the same event sequence.
func (st *scanState) emitIndicators() error {
	for _, kind := range kindOrder {
		for _, ind := range st.indByKind[kind] {
			extra := st.baseExtra()
			extra["kind"] = ind.kind
			extra["indicator"] = ind.value
			extra["encoding"] = ind.firstEnc
			extra["encodings"] = joinEncodings(ind.encs)
			extra["physical_offset"] = strconv.FormatInt(ind.first, 10)
			extra["context"] = ind.context
			if ind.contextKind != "" {
				extra["context_kind"] = ind.contextKind
			}
			extra["occurrences"] = strconv.FormatInt(ind.count, 10)
			extra["offsets"] = joinOffsets(ind.offsets)
			extra["claim_scope"] = "present_in_memory_at_acquisition"
			extra["claim_note"] = "the string was in memory when the image was taken; this is not evidence that anything resolved, contacted or executed it"
			if ind.scope != "" {
				extra["ip_scope"] = ind.scope
			}
			e := modelEvent(st.snapshot, EventStringIndicator, "memscan:indicator:"+ind.kind+":"+ind.norm, 0.9)
			e.Extra = extra
			if err := st.emitOne(e); err != nil {
				return err
			}
		}
	}
	return nil
}

func joinEncodings(m map[string]bool) string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func joinOffsets(offs []int64) string {
	parts := make([]string, len(offs))
	for i, o := range offs {
		parts[i] = strconv.FormatInt(o, 10)
	}
	return strings.Join(parts, ",")
}
