package memscan

// COM CLSID shell command hijacking (MITRE T1546.015) leaves two things in
// memory a byte scan can see: the CLSID key path itself
//
//	...\Software\Classes\CLSID\{645FF040-5081-101B-9F08-00AA002F954E}\shell\open\command
//
// and, in the same hive cell or the allocation beside it, the command the key
// was pointed at. Neither is evidence on its own: every Windows install
// carries hundreds of CLSID keys, and the Recycle Bin's own open command is a
// rundll32 call. So this pass emits one event per distinct record and states
// separately whether the bytes beside it look like a download-or-execute
// payload. The decision to accuse is left to the detection rule
// (memory-com-hijack-persistence), which fires on records that carry one;
// the scanner does not gain that power and does not drop the observation.
//
// The key path is matched in ASCII and in UTF-16LE, because a registry hive
// page holds the key name in whichever form the writer used. The path prefix
// (hive root and Software\Classes) is captured only when it is contiguous in
// memory; when it is not, the event says so rather than inventing HKCU.

import (
	"bytes"
	"sort"
	"strconv"
	"strings"
)

const (
	// EventCOMHijack is one COM CLSID shell key found in memory, with the
	// execution evidence that was adjacent to it (empty when there was none).
	EventCOMHijack = "memory_com_hijack"

	// comKeyNeedle is the invariant part of a COM shell key path. It is
	// matched case-insensitively, in ASCII and in UTF-16LE. Its last
	// character is the opening brace of the GUID.
	comKeyNeedle = `classes\clsid\{`

	// comGUIDOffset is where the `{GUID}` begins inside a matched needle.
	comGUIDOffset = len(comKeyNeedle) - 1

	// comGUIDLen is the length of `{8-4-4-4-12}` including both braces.
	comGUIDLen = 38

	// comContextBytes bounds how far from a CLSID key the scanner looks for
	// execution evidence. A key and its default value are written into the
	// same hive page, so a payload further away than this belongs to a
	// different record and is not claimed as this key's payload.
	comContextBytes = 2048

	// comAttachBytes bounds how close a command line has to be to a CLSID
	// key for the command fragment to be labelled with that CLSID.
	comAttachBytes = 512

	// comKeyTailBytes bounds the look-ahead that reads the shell verb and
	// the open\command suffix after the CLSID.
	comKeyTailBytes = 96

	// comSnippetLead and comSnippetTail bound the raw byte run quoted as
	// context, so a reader sees the key and the bytes that followed it.
	comSnippetLead = 96
	comSnippetTail = 288

	// maxCOMKeyPath bounds the reconstructed key path.
	maxCOMKeyPath = 320

	// maxCOMHijack caps the distinct records emitted per scan.
	maxCOMHijack = 512
)

// comShellCLSIDs names the shell-namespace CLSIDs hijackers target because
// Windows itself resolves them. The names match internal/shellbag's
// documented meanings, so one vocabulary runs across artifacts.
var comShellCLSIDs = map[string]string{
	"{645FF040-5081-101B-9F08-00AA002F954E}": "Recycle Bin",
	"{21EC2020-3AEA-1069-A2DD-08002B30309D}": "Control Panel",
	"{031E4825-7B94-4DC3-B131-E946B44C8DD5}": "Libraries",
	"{59031A47-3F72-44A7-89C5-5595FE6B30EE}": "User Profiles",
	"{450D8FBA-AD25-11D0-98A8-0800361B1103}": "My Documents",
	"{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}": "Network Places",
	"{20D04FE0-3AEA-1069-A2D8-08002B30309D}": "This PC",
}

// comPowerShellSwitches turn an ordinary PowerShell invocation into a
// download-or-execute payload. A bare `powershell` is deliberately not
// enough: legitimate CLSID handlers are allowed to call it.
var comPowerShellSwitches = []string{
	"-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden",
	" -c ", " -c\"", " -command", "-nop", "iex ", "invoke-expression",
	"downloadstring", "downloadfile", "invoke-webrequest", "frombase64string",
}

// comDownloadNeedles are download primitives whose presence beside a CLSID
// shell key is the behaviour the persistence is used for.
var comDownloadNeedles = []string{
	"downloadstring", "downloadfile", "invoke-webrequest", "invoke-restmethod",
	"start-bitstransfer", "urlcache", "bitsadmin /transfer", "certutil -decode",
	"net.webclient",
}

// comCmdExecutionNeedles are the shell host invocations that hand execution
// to a command string.
var comCmdExecutionNeedles = []string{"cmd /c", "cmd /k", "cmd.exe /c", "cmd.exe /k"}

// comLOLBinNeedles are script hosts that take a script path or URL directly.
// On their own they are ordinary Windows components, so they are weak
// evidence: a handler calling rundll32 shell32.dll is exactly what the
// Recycle Bin's stock command looks like.
var comLOLBinNeedles = []string{"mshta", "wscript", "cscript", "regsvr32", "rundll32"}

// comStagingNeedles are user-writable paths a hijacked handler commonly
// points at. A single staging path is weak evidence -- installers write
// there -- but staging plus any executable host is not.
var comStagingNeedles = []string{
	`\temp\`, `\users\public\`, `\programdata\`, `\appdata\`, `\windows\temp\`,
	`/tmp/`, `%temp%`, `%public%`,
}

// comURLNeedles are network references. Beside a CLSID shell key they are
// only ever part of a download command or a redirect the key should not be
// doing at all.
var comURLNeedles = []string{"http://", "https://", "ftp://"}

// comEvidenceSignal is one execution marker, evaluated over folded context.
type comEvidenceSignal struct {
	name    string
	strong  bool
	needles []string
}

var comEvidenceSignals = []comEvidenceSignal{
	{"download_command", true, comDownloadNeedles},
	{"cmd_execution", true, comCmdExecutionNeedles},
	{"script_lolbin", false, comLOLBinNeedles},
	{"staging_path", false, comStagingNeedles},
	{"network_url", false, comURLNeedles},
}

// comHijackHit is one deduplicated CLSID shell record.
type comHijackHit struct {
	clsid      string
	component  string
	keyPath    string
	verb       string
	openCmd    bool
	rooted     bool
	evidence   []string
	suspicious bool
	first      int64
	offsets    []int64
	count      int64
	snippet    string
}

// comHijackRef is one CLSID shell key seen in the current window, kept so a
// command fragment recorded in the same window can be labelled with it.
type comHijackRef struct {
	start, end int64
	clsid      string
	component  string
}

// ---------------------------------------------------------------------------
// Scan pass
// ---------------------------------------------------------------------------

// scanCOMHijack collects COM CLSID shell keys in one window. It runs before
// the token passes because they are what label a nearby command fragment.
func (st *scanState) scanCOMHijack(b []byte, lo, hi int, base int64) {
	st.windowCOMs = st.windowCOMs[:0]
	for _, step := range [2]int{1, 2} {
		for i := 0; ; {
			j := indexFolded(b, i, comKeyNeedle, step)
			if j < 0 {
				break
			}
			i = j + step
			// Each window owns [lo, hi); a key that starts earlier was
			// owned by the previous window, and one that starts later by
			// the next.
			if j < lo || j >= hi {
				continue
			}
			st.considerCOMKey(b, j, step, base)
		}
	}
}

// considerCOMKey validates one candidate key path and records it when it is
// either a targeted shell CLSID or carries execution evidence.
func (st *scanState) considerCOMKey(b []byte, at, step int, base int64) {
	clsid, afterBrace, ok := readCOMCLSID(b, at+comGUIDOffset*step, step)
	if !ok {
		return
	}
	suffix, openCmd, keyEnd := readCOMShellSuffix(b, afterBrace, step)
	if suffix == "" {
		return
	}
	prefix := comPathPrefix(b, at, step)
	keyPath := prefix + comKeyNeedle[:comGUIDOffset] + clsid + `\` + suffix
	if len(keyPath) > maxCOMKeyPath {
		keyPath = clipASCII(keyPath, maxCOMKeyPath)
	}

	// Every CLSID shell key becomes a ref, so a fragment nearby is labelled
	// with it even when the record itself is ordinary.
	component := comShellCLSIDs[clsid]
	st.windowCOMs = append(st.windowCOMs, comHijackRef{
		start: base + int64(at), end: base + int64(keyEnd),
		clsid: clsid, component: component,
	})

	evStart, evEnd := at-comContextBytes, keyEnd+comContextBytes
	if evStart < 0 {
		evStart = 0
	}
	if evEnd > len(b) {
		evEnd = len(b)
	}
	foldedCtx := foldContext(b[evStart:evEnd])
	names, suspicious := comEvidenceNames(foldedCtx)
	// Suppress antimalware signature-database pages (e.g. Defender VDM blocks
	// in mpengine memory) where COM CLSID signatures sit beside unrelated AV
	// command-line signatures, and never flag non-command ShellFolder attribute
	// keys as command execution hijacks.
	if suspicious && (isAVSignatureContext(foldedCtx) || strings.EqualFold(suffix, "shellfolder")) {
		suspicious = false
		names = nil
	}

	// An ordinary application CLSID registration with nothing executable
	// beside it is noise: thousands exist and none of them is a finding.
	// A shell-namespace CLSID (Recycle Bin and friends) is worth one
	// observation even when its command is stock, because a reader of the
	// report needs to know which command Windows would run.
	if !suspicious && component == "" {
		return
	}

	sig := strings.Join(names, ",")
	key := clsid + "\x00" + keyPath + "\x00" + sig
	if h, ok := st.comh[key]; ok {
		h.count++
		if len(h.offsets) < maxSampleOffsets {
			h.offsets = append(h.offsets, base+int64(at))
		}
		return
	}
	if len(st.comhOrder) >= maxCOMHijack {
		st.rep.Capped[EventCOMHijack] = true
		return
	}

	snStart, snEnd := at-comSnippetLead, keyEnd+comSnippetTail
	if snStart < 0 {
		snStart = 0
	}
	if snEnd > len(b) {
		snEnd = len(b)
	}
	h := &comHijackHit{
		clsid: clsid, component: component, keyPath: keyPath,
		verb: suffix, openCmd: openCmd, rooted: prefix != "",
		evidence: names, suspicious: suspicious,
		first: base + int64(at), offsets: []int64{base + int64(at)}, count: 1,
		snippet: clipASCII(collapseSpaces(b[snStart:snEnd]), comSnippetTail+comSnippetLead),
	}
	st.comh[key] = h
	st.comhOrder = append(st.comhOrder, h)
}

// emitCOMHijacks writes one event per distinct CLSID shell record, in the
// order they were first seen, which is the order the windows were read.
func (st *scanState) emitCOMHijacks() error {
	for _, h := range st.comhOrder {
		extra := st.baseExtra()
		extra["com_clsid"] = h.clsid
		if h.component != "" {
			extra["com_component"] = h.component
		}
		extra["com_key_path"] = h.keyPath
		extra["com_shell_verb"] = h.verb
		extra["com_open_command"] = boolStr(h.openCmd)
		extra["com_execution_evidence"] = strings.Join(h.evidence, ",")
		extra["com_suspicious"] = boolStr(h.suspicious)
		if !h.rooted {
			extra["com_key_path_note"] = "the hive root was not contiguous with the key in memory; the path begins at the Classes key rather than naming HKCU or HKLM"
		}
		if h.snippet != "" {
			extra["com_context_snippet"] = h.snippet
		}
		extra["physical_offset"] = strconv.FormatInt(h.first, 10)
		extra["offsets"] = joinOffsets(h.offsets)
		extra["occurrences"] = strconv.FormatInt(h.count, 10)
		extra["claim_scope"] = "present_in_memory_at_acquisition"
		extra["claim_note"] = "a COM CLSID shell key, and the bytes beside it, were in memory when the image was taken; this is not evidence that the key was written by a running program, that Windows resolved it, or that the command beside it ran"

		source := "memscan:comhijack:" + h.clsid + `\` + h.verb
		e := modelEvent(st.snapshot, EventCOMHijack, source, 0.9)
		e.RegistryPath = h.keyPath
		e.Extra = extra
		if err := st.emitOne(e); err != nil {
			return err
		}
	}
	return nil
}

// comCLSIDNear reports the CLSID shell key closest to a command fragment
// that is within comAttachBytes of it, if any. The refs are in scan order,
// so the answer is stable across runs.
func (st *scanState) comCLSIDNear(start, end int64) (clsid, component string) {
	for _, ref := range st.windowCOMs {
		if ref.end+comAttachBytes < start || ref.start > end+comAttachBytes {
			continue
		}
		return ref.clsid, ref.component
	}
	return "", ""
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

// indexFolded returns the index of needle at or after from, matching
// case-insensitively with the given character step (1 for ASCII, 2 for
// UTF-16LE where the high byte of each character is zero). It returns -1 when
// there is no match.
//
// Uses SIMD-accelerated bytes.IndexByte on a case-invariant anchor byte in
// needle (such as '{' or '\' in comKeyNeedle) so multi-gigabyte memory scans
// avoid byte-by-byte inner loops.
func indexFolded(b []byte, from int, needle string, step int) int {
	n := len(needle)
	if n == 0 {
		if from < 0 {
			return 0
		}
		if from > len(b) {
			return -1
		}
		return from
	}
	if from < 0 {
		from = 0
	}
	last := len(b) - n*step
	if from > last {
		return -1
	}

	// Pick the rightmost case-invariant byte (non-ASCII-letter) as a SIMD
	// anchor; in comKeyNeedle (`classes\clsid\{`), this picks '{', which is
	// rare in memory dumps and lets bytes.IndexByte run at AVX2 speed.
	anchorIdx := -1
	for k := n - 1; k >= 0; k-- {
		c := needle[k]
		if c < 'a' || c > 'z' {
			anchorIdx = k
			break
		}
	}

	if anchorIdx >= 0 {
		anchor := needle[anchorIdx]
		anchorOff := anchorIdx * step
		searchPos := from + anchorOff
		limit := last + anchorOff
		for searchPos <= limit {
			rel := bytes.IndexByte(b[searchPos:limit+1], anchor)
			if rel < 0 {
				return -1
			}
			hit := searchPos + rel
			cand := hit - anchorOff
			if step == 1 || b[hit+1] == 0 {
				ok := true
				for k := 0; k < n; k++ {
					if k == anchorIdx {
						continue
					}
					j := cand + k*step
					if lowerByte(b[j]) != needle[k] || (step == 2 && b[j+1] != 0) {
						ok = false
						break
					}
				}
				if ok {
					return cand
				}
			}
			searchPos = hit + 1
		}
		return -1
	}

	// Fallback for all-letter needles: search for lower/upper first byte via SIMD.
	loByte := needle[0]
	hiByte := loByte - ('a' - 'A')
	for pos := from; pos <= last; {
		sub := b[pos : last+1]
		iLo := bytes.IndexByte(sub, loByte)
		iHi := bytes.IndexByte(sub, hiByte)
		var rel int
		switch {
		case iLo < 0 && iHi < 0:
			return -1
		case iLo < 0:
			rel = iHi
		case iHi < 0:
			rel = iLo
		case iLo < iHi:
			rel = iLo
		default:
			rel = iHi
		}
		cand := pos + rel
		if step == 1 || b[cand+1] == 0 {
			ok := true
			for k := 1; k < n; k++ {
				j := cand + k*step
				if lowerByte(b[j]) != needle[k] || (step == 2 && b[j+1] != 0) {
					ok = false
					break
				}
			}
			if ok {
				return cand
			}
		}
		pos = cand + 1
	}
	return -1
}

// readCOMCLSID reads `{8-4-4-4-12}` at at and returns it with the dashes in
// place and the hex digits upper-cased, plus the index just past the closing
// brace. A misplaced dash or a non-hex character is not a CLSID.
func readCOMCLSID(b []byte, at, step int) (string, int, bool) {
	if at < 0 || at+comGUIDLen*step > len(b) {
		return "", 0, false
	}
	var raw [comGUIDLen]byte
	for k := 0; k < comGUIDLen; k++ {
		j := at + k*step
		if step == 2 && b[j+1] != 0 {
			return "", 0, false
		}
		raw[k] = b[j]
	}
	if raw[0] != '{' || raw[comGUIDLen-1] != '}' {
		return "", 0, false
	}
	out := make([]byte, comGUIDLen)
	out[0], out[comGUIDLen-1] = '{', '}'
	for k := 1; k < comGUIDLen-1; k++ {
		c := raw[k]
		switch k {
		case 9, 14, 19, 24:
			if c != '-' {
				return "", 0, false
			}
			out[k] = '-'
		default:
			if !isHexByte(c) {
				return "", 0, false
			}
			out[k] = upperHexByte(c)
		}
	}
	return string(out), at + comGUIDLen*step, true
}

// readCOMShellSuffix reads the key path after the CLSID. It returns the
// verb path in lower case (e.g. "shell\open\command"), whether an open
// command was named, and the index just past what it read.
//
// A CLSID key without a shell verb is not a shell hijack target -- the
// common \InProcServer32 DLL registration has no verb and is not claimed
// here, because its evaluation needs the DLL, not the key name.
func readCOMShellSuffix(b []byte, at, step int) (suffix string, openCmd bool, end int) {
	end = at
	var sb strings.Builder
	for k := 0; k < comKeyTailBytes; k++ {
		j := at + k*step
		if j < 0 || j+step > len(b) {
			break
		}
		c := b[j]
		if step == 2 && b[j+1] != 0 {
			break
		}
		if !printable(c) {
			break
		}
		end = j + step
		sb.WriteByte(lowerByte(c))
	}
	tail := strings.TrimLeft(sb.String(), `\/`)
	if !strings.HasPrefix(tail, "shell") {
		return "", false, at
	}
	tail = strings.TrimRight(tail, `\/ `)
	norm := strings.NewReplacer(`/`, `\`).Replace(tail)
	// Trim trailing fields the key-name buffer picked up (a following value
	// name or another path component past the verb).
	if i := strings.Index(norm, `\open\command`); i >= 0 {
		openCmd = true
		norm = norm[:i+len(`\open\command`)]
	} else if i := strings.Index(norm, `\`); i > 0 {
		// Keep one verb ("shell" or "shellex" or "shellfolder"), plus
		// open\command when it follows.
		norm = norm[:i]
	}
	if len(norm) > 24 {
		norm = norm[:24]
	}
	return norm, openCmd, end
}

// comPathPrefix walks backwards from the matched needle for the contiguous
// run of path characters that precedes it. It returns the run in lower case
// with no leading separator, or "" when nothing usable precedes the needle.
func comPathPrefix(b []byte, at, step int) string {
	const maxPrefix = 160
	var rev []byte
	for k := 1; k <= maxPrefix; k++ {
		j := at - k*step
		if j < 0 || j+step > len(b) {
			break
		}
		if step == 2 && b[j+1] != 0 {
			break
		}
		c := b[j]
		if !comPathByte(c) {
			break
		}
		rev = append(rev, lowerByte(c))
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return strings.TrimLeft(string(rev), `\/`)
}

// comPathByte reports whether c can appear in a registry key path run. The
// set is deliberately narrow: a byte that is not part of a key path ends the
// run rather than extending the claimed prefix.
func comPathByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	switch c {
	case '\\', '/', '_', '-', '.', ':', '%', '$', '{', '}':
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Evidence classification
// ---------------------------------------------------------------------------

// foldContext lower-cases a byte run and drops its zero bytes, so ASCII and
// UTF-16LE text compare the same way. Dropping the NULs also joins the
// strings of one hive cell, which is what makes a key name and its value data
// readable together.
func foldContext(src []byte) []byte {
	out := make([]byte, 0, len(src))
	for _, c := range src {
		if c == 0 {
			continue
		}
		out = append(out, lowerByte(c))
	}
	return out
}

// comEvidenceNames returns the sorted evidence names found in folded context
// and whether they add up to a suspicious payload: one strong signal, or at
// least two weak ones.
func comEvidenceNames(folded []byte) ([]string, bool) {
	var names []string
	strong := false
	if comPowerShellExecution(folded) {
		names = append(names, "powershell_execution")
		strong = true
	} else if bytes.Contains(folded, []byte("powershell")) || bytes.Contains(folded, []byte("pwsh")) {
		names = append(names, "powershell")
	}
	for _, sig := range comEvidenceSignals {
		if !comContainsAny(folded, sig.needles) {
			continue
		}
		names = append(names, sig.name)
		if sig.strong {
			strong = true
		}
	}
	sort.Strings(names)
	return names, strong || len(names) >= 2
}

// comPowerShellExecution reports whether the context holds a PowerShell
// invocation carrying one of the switches a download-or-execute payload
// needs. "powershell" alone stays weak evidence.
func comPowerShellExecution(folded []byte) bool {
	if !bytes.Contains(folded, []byte("powershell")) && !bytes.Contains(folded, []byte("pwsh")) {
		return false
	}
	return comContainsAny(folded, comPowerShellSwitches)
}

func comContainsAny(folded []byte, needles []string) bool {
	for _, n := range needles {
		if bytes.Contains(folded, []byte(n)) {
			return true
		}
	}
	return false
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// isAVSignatureContext reports whether the folded context around a CLSID key
// contains antimalware signature-database markers (e.g. engine definition
// pages resident in memory).
func isAVSignatureContext(folded []byte) bool {
	return comContainsAny(folded, []string{
		"@uav",
		"behavior:win32/",
		"trojan:",
		"virtool:",
		"hacktool:",
		"exploit:",
		"backdoor:",
		"ransom:",
		"!#tel:",
		"!#lua:",
		"!#hstr:",
		"scpt:",
		"brute:",
	})
}

// upperHexByte upper-cases a hex digit and returns any other byte unchanged.
// CLSIDs are compared and reported upper-case so one GUID has one spelling.
func upperHexByte(c byte) byte {
	if c >= 'a' && c <= 'f' {
		return c - 'a' + 'A'
	}
	return c
}
