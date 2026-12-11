package memscan

import (
	"bytes"
	"fmt"
	"strings"
)

var (
	linuxBannerNeedle = []byte("Linux version ")
	vermagicNeedle    = []byte("vermagic=")
	uid0PasswdNeedle  = []byte(":x:0:0:")
)

const (
	maxLinuxBannerLen = 256
	maxLinuxModWindow = 512
)

// scanLinuxTriage performs conservative, symbol-free Linux memory forensics
// triage over owned window range [lo, hi):
//   - Linux kernel version banner ("Linux version <release> (<builder>) ...")
//   - Loaded / out-of-tree kernel module modinfo blocks ("vermagic=..." with
//     adjacent "name=" / "author=" / "license=" / "description=")
//   - Memory-resident /etc/passwd UID-0 non-root backdoor entries
//     ("<user>:x:0:0:<gecos>:<home>:<shell>")
func (st *scanState) scanLinuxTriage(b []byte, lo, hi int, base int64) {
	if hi <= lo || len(b) < 24 {
		return
	}
	if st.linuxBanner == "" {
		st.scanLinuxKernelBanner(b, lo, hi, base)
	}
	st.scanLinuxKernelModules(b, lo, hi, base)
	st.scanLinuxUID0Passwd(b, lo, hi, base)
}

func (st *scanState) scanLinuxKernelBanner(b []byte, lo, hi int, base int64) {
	pos := lo
	for pos < hi {
		idx := bytes.Index(b[pos:hi], linuxBannerNeedle)
		if idx < 0 {
			return
		}
		at := pos + idx
		pos = at + len(linuxBannerNeedle)

		end := at + len(linuxBannerNeedle)
		limit := at + maxLinuxBannerLen
		if limit > len(b) {
			limit = len(b)
		}
		for end < limit && b[end] >= 0x20 && b[end] <= 0x7e {
			end++
		}
		banner := strings.TrimSpace(string(b[at:end]))
		if !isValidLinuxBanner(banner) {
			continue
		}
		st.linuxBanner = banner
		st.note("Linux kernel banner: " + clip(banner, 180))
		st.addLinuxIndicator("linux_kernel_banner", banner, base+int64(at), banner)
		return
	}
}

func isValidLinuxBanner(s string) bool {
	if !strings.HasPrefix(s, "Linux version ") || len(s) < 32 {
		return false
	}
	rest := s[len("Linux version "):]
	// Must start with major.minor kernel digit (e.g. "5.15.0-..." or "6.1.0-...").
	if len(rest) < 4 || rest[0] < '2' || rest[0] > '9' || rest[1] != '.' {
		return false
	}
	// Real kernel banners include builder/compiler metadata in parentheses.
	return strings.Contains(rest, " (") && (strings.Contains(rest, "gcc") || strings.Contains(rest, "clang") || strings.Contains(rest, "SMP") || strings.Contains(rest, "#"))
}

func (st *scanState) scanLinuxKernelModules(b []byte, lo, hi int, base int64) {
	pos := lo
	for pos < hi {
		idx := bytes.Index(b[pos:hi], vermagicNeedle)
		if idx < 0 {
			return
		}
		at := pos + idx
		pos = at + len(vermagicNeedle)

		// Extract NUL-terminated vermagic value.
		vStart := at + len(vermagicNeedle)
		vEnd := scanPrintableField(b, vStart, 160)
		if vEnd-vStart < 8 {
			continue
		}
		vermagic := strings.TrimSpace(string(b[vStart:vEnd]))
		// Must start with kernel release digits like "5.15." or "6.6.".
		if vermagic[0] < '2' || vermagic[0] > '9' || !strings.Contains(vermagic, ".") {
			continue
		}
		if !strings.Contains(vermagic, "SMP") && !strings.Contains(vermagic, "mod_unload") && !strings.Contains(vermagic, "preempt") {
			continue
		}

		// Inspect the adjacent modinfo section around vermagic= for name=, author=, license=, intree=.
		winLo := at - maxLinuxModWindow
		if winLo < 0 {
			winLo = 0
		}
		winHi := vEnd + maxLinuxModWindow
		if winHi > len(b) {
			winHi = len(b)
		}
		win := b[winLo:winHi]
		modName := extractModinfoKV(win, "name=")
		if modName == "" || !isPlausibleModName(modName) {
			continue
		}
		author := extractModinfoKV(win, "author=")
		license := extractModinfoKV(win, "license=")
		intree := extractModinfoKV(win, "intree=")
		desc := extractModinfoKV(win, "description=")

		// Focus on modules with explicit metadata (out-of-tree modules lack intree=Y).
		var parts []string
		parts = append(parts, "name="+modName)
		if intree != "" {
			parts = append(parts, "intree="+intree)
		} else {
			parts = append(parts, "out_of_tree_candidate=true")
		}
		if author != "" {
			parts = append(parts, "author="+author)
		}
		if license != "" {
			parts = append(parts, "license="+license)
		}
		if desc != "" {
			parts = append(parts, "description="+desc)
		}
		parts = append(parts, "vermagic="+vermagic)
		ctxStr := clip(strings.Join(parts, "; "), maxContext)
		st.addLinuxIndicator("linux_kernel_module", modName, base+int64(at), ctxStr)
	}
}

func (st *scanState) scanLinuxUID0Passwd(b []byte, lo, hi int, base int64) {
	pos := lo
	for pos < hi {
		idx := bytes.Index(b[pos:hi], uid0PasswdNeedle)
		if idx < 0 {
			return
		}
		at := pos + idx
		pos = at + len(uid0PasswdNeedle)

		// Walk backwards to start of POSIX username (max 32 chars).
		uStart := at
		for uStart > 0 && at-uStart < 32 && isPOSIXUserChar(b[uStart-1]) {
			uStart--
		}
		if uStart == at {
			continue
		}
		// Must start at a clean line/buffer boundary (LF, CR, NUL, or start of buffer).
		if uStart > 0 && b[uStart-1] != '\n' && b[uStart-1] != '\r' && b[uStart-1] != 0 {
			continue
		}
		user := string(b[uStart:at])
		if user == "root" || user == "toor" || !isValidPOSIXUsername(user) {
			continue
		}

		// Walk forward to end of passwd line and verify 3 remaining colon-delimited fields:
		// gecos:home:shell where home starts with "/" and shell starts with "/".
		lineEnd := at + len(uid0PasswdNeedle)
		limit := at + 200
		if limit > len(b) {
			limit = len(b)
		}
		for lineEnd < limit && b[lineEnd] >= 0x20 && b[lineEnd] <= 0x7e {
			lineEnd++
		}
		rest := string(b[at+len(uid0PasswdNeedle) : lineEnd])
		fields := strings.Split(rest, ":")
		if len(fields) != 3 {
			continue
		}
		home, shell := fields[1], fields[2]
		if !strings.HasPrefix(home, "/") || !strings.HasPrefix(shell, "/") || len(shell) < 4 {
			continue
		}
		fullLine := fmt.Sprintf("%s:x:0:0:%s", user, rest)
		st.addLinuxIndicator("linux_uid0_account", fullLine, base+int64(uStart), fullLine)
	}
}

func (st *scanState) addLinuxIndicator(kind, value string, off int64, ctxStr string) {
	norm := strings.ToLower(value)
	key := kind + "\x00" + norm
	if ind, ok := st.inds[key]; ok {
		ind.count++
		if len(ind.offsets) < maxSampleOffsets {
			ind.offsets = append(ind.offsets, off)
		}
		ind.encs["ascii"] = true
		return
	}
	if len(st.indByKind[kind]) >= st.opts.MaxIndicatorsPerKind {
		st.indCapped[kind] = true
		st.rep.Capped[EventStringIndicator] = true
		return
	}
	ind := &indicator{
		kind:     kind,
		value:    value,
		norm:     norm,
		first:    off,
		firstEnc: "ascii",
		context:  clip(ctxStr, maxContext),
		offsets:  []int64{off},
		count:    1,
		encs:     map[string]bool{"ascii": true},
	}
	st.inds[key] = ind
	st.indByKind[kind] = append(st.indByKind[kind], ind)
}

func scanPrintableField(b []byte, start, maxLen int) int {
	end := start
	limit := start + maxLen
	if limit > len(b) {
		limit = len(b)
	}
	for end < limit && b[end] >= 0x20 && b[end] <= 0x7e {
		end++
	}
	return end
}

func extractModinfoKV(win []byte, prefix string) string {
	needle := []byte(prefix)
	pos := 0
	for pos < len(win) {
		idx := bytes.Index(win[pos:], needle)
		if idx < 0 {
			return ""
		}
		at := pos + idx
		pos = at + len(needle)
		// Modinfo entries are NUL-separated in ELF .modinfo.
		if at > 0 && win[at-1] != 0 && win[at-1] != '\n' {
			continue
		}
		end := scanPrintableField(win, at+len(needle), 120)
		if end > at+len(needle) && (end == len(win) || win[end] == 0 || win[end] == '\n') {
			return strings.TrimSpace(string(win[at+len(needle) : end]))
		}
	}
	return ""
}

func isPlausibleModName(s string) bool {
	if len(s) < 2 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isPOSIXUserChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
}

func isValidPOSIXUsername(s string) bool {
	if len(s) < 2 || len(s) > 32 {
		return false
	}
	c0 := s[0]
	return (c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_'
}
