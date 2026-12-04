package memscan

import (
	"bytes"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultYaraMaxSpan          = 64 << 10 // 64 KiB locality window for multi-token co-occurrence
	defaultMaxYaraRules         = 128
	defaultMaxYaraMatches       = 1024
	maxYaraPatternHitsPerWindow = 64
	yaraContextMax              = 160
	yaraContextLead             = 40
)

// YaraLitePattern is one literal byte or text signature atom inside a YaraLiteRule.
type YaraLitePattern struct {
	// Literal is the ASCII string or raw byte sequence to match.
	Literal []byte
	// ASCII enables ASCII matching. When ASCII, Wide, and RawBytes are all
	// false, ASCII matching is enabled by default.
	ASCII bool
	// Wide enables UTF-16LE matching of Literal (for ASCII strings).
	Wide bool
	// CaseInsensitive enables ASCII case-insensitive matching for ASCII/Wide.
	CaseInsensitive bool
	// RawBytes matches Literal as exact raw bytes (disables Wide and CaseInsensitive).
	RawBytes bool
}

// YaraLiteRule defines a pure-Go, zero-dependency, conservative multi-signature
// memory rule evaluated by memscan.Scanner.
type YaraLiteRule struct {
	Name        string
	Severity    string
	Category    string
	Technique   string
	Description string
	// RequireAll lists patterns that must all co-occur within MaxSpan bytes.
	RequireAll []YaraLitePattern
	// RequireGroups lists OR-groups of patterns where at least one pattern from
	// EVERY group must co-occur within MaxSpan bytes (AND of OR-groups).
	RequireGroups [][]YaraLitePattern
	// AnyOf lists patterns of which at least MinAnyOf distinct entries must
	// co-occur within MaxSpan bytes.
	AnyOf []YaraLitePattern
	// MinAnyOf is the minimum distinct AnyOf patterns required when AnyOf is
	// non-empty (defaults to 1 when <= 0).
	MinAnyOf int
	// MaxSpan bounds the byte distance between co-occurring tokens so unrelated
	// strings far apart in a multi-TB memory image never false-positive.
	// Defaults to 64 KiB when <= 0.
	MaxSpan int
}

// DefaultYaraLiteRules returns conservative multi-token signatures matching
// high-signal, low-false-positive offensive tools and C2 frameworks.
func DefaultYaraLiteRules() []YaraLiteRule {
	asciiWideCI := func(s string) YaraLitePattern {
		return YaraLitePattern{Literal: []byte(s), ASCII: true, Wide: true, CaseInsensitive: true}
	}
	asciiExact := func(s string) YaraLitePattern {
		return YaraLitePattern{Literal: []byte(s), ASCII: true}
	}
	asciiWideExact := func(s string) YaraLitePattern {
		return YaraLitePattern{Literal: []byte(s), ASCII: true, Wide: true}
	}
	return []YaraLiteRule{
		{
			Name:        "mimikatz_sekurlsa_markers",
			Severity:    "high",
			Category:    "credential_access",
			Description: "Mimikatz sekurlsa / gentilkiwi credential dumper markers",
			AnyOf: []YaraLitePattern{
				asciiWideCI("sekurlsa::logonpasswords"),
				asciiWideCI("gentilkiwi"),
				asciiWideCI("mimilib.dll"),
				asciiWideCI("dpapi::chrome"),
				asciiWideCI("lsadump::dcsync"),
				asciiWideCI("benjamin@gentilkiwi.com"),
			},
			MinAnyOf: 2,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "cobalt_strike_beacon_markers",
			Severity:    "high",
			Category:    "c2_implant",
			Description: "Cobalt Strike Beacon reflective loader and named pipe markers",
			AnyOf: []YaraLitePattern{
				asciiExact("ReflectiveLoader"),
				asciiExact(`%s as %s\%s: %d`),
				asciiWideCI("beacon.dll"),
				asciiWideCI("beacon.x64.dll"),
				asciiExact("IEX (New-Object Net.Webclient).DownloadString('http://127.0.0.1:%u/')"),
				asciiWideExact(`\\.\pipe\MSSE-%d-server`),
			},
			MinAnyOf: 2,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "sliver_implant_markers",
			Severity:    "high",
			Category:    "c2_implant",
			Description: "Sliver C2 Go implant package and protobuf markers",
			AnyOf: []YaraLitePattern{
				asciiExact("github.com/bishopfox/sliver/implant/sliver"),
				asciiExact("sliverpb.Envelope"),
				asciiExact("sliver/transports/mtls"),
				asciiExact("sliver/handlers"),
			},
			MinAnyOf: 2,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "softether_cascade_config_markers",
			Severity:    "medium",
			Category:    "tunneling",
			Description: "SoftEther VPN Server/Bridge cascade configuration markers in memory",
			AnyOf: []YaraLitePattern{
				asciiExact("declare CascadeList"),
				asciiExact("declare VirtualHUB"),
				asciiExact("bool UseSecureNAT"),
				asciiExact("declare ListenerList"),
			},
			MinAnyOf: 2,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "meterpreter_reflective_loader",
			Severity:    "high",
			Category:    "c2_implant",
			Description: "Metasploit Meterpreter reflective DLL and stdapi markers",
			AnyOf: []YaraLitePattern{
				asciiWideCI("metsrv.x64.dll"),
				asciiWideCI("metsrv.dll"),
				asciiWideCI("ext_server_stdapi.x64.dll"),
				asciiWideCI("ext_server_priv.x64.dll"),
				asciiExact("ReflectiveLoader"),
				asciiExact("stdapi_sys_process_execute"),
			},
			MinAnyOf: 2,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "rubeus_kerberos_tool",
			Severity:    "high",
			Category:    "credential_access",
			Description: "Rubeus Kerberos abuse tool markers",
			RequireAll: []YaraLitePattern{
				asciiWideExact("Rubeus."),
			},
			AnyOf: []YaraLitePattern{
				asciiWideCI("kerberoast"),
				asciiWideCI("asreproast"),
				asciiWideCI("asktgt"),
				asciiWideCI("s4u2self"),
			},
			MinAnyOf: 1,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "havoc_demon_c2_markers",
			Severity:    "high",
			Category:    "c2_implant",
			Description: "Havoc C2 Demon implant markers in memory",
			AnyOf: []YaraLitePattern{
				asciiExact("demon.x64.dll"),
				asciiExact("demon.x64.exe"),
				asciiExact("Havoc/payloads/Demon"),
				asciiWideCI("DEMON_MAGIC_VALUE"),
				asciiExact("EkkoObf"),
				asciiExact("ZileanObf"),
			},
			MinAnyOf: 2,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "brute_ratel_badger_markers",
			Severity:    "high",
			Category:    "c2_implant",
			Description: "Brute Ratel C4 Badger implant and reflective loader markers",
			AnyOf: []YaraLitePattern{
				asciiExact("badger_x64.dll"),
				asciiExact("badger_x64.exe"),
				asciiExact("BRc4"),
				asciiWideCI("coffee_ldr"),
				asciiExact("paranoia_mode"),
			},
			MinAnyOf: 2,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "chisel_or_ligolo_pivot_markers",
			Severity:    "high",
			Category:    "tunneling",
			Description: "Chisel or Ligolo-ng covert SOCKS/TUN pivot agent markers in memory",
			AnyOf: []YaraLitePattern{
				asciiExact("github.com/jpillora/chisel/client"),
				asciiExact("github.com/jpillora/chisel/share/tunnel"),
				asciiExact("github.com/nicocha30/ligolo-ng/cmd/agent"),
				asciiExact("ligolo-ng/pkg/protocol"),
				asciiExact("chisel-v3"),
			},
			MinAnyOf: 2,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "nanodump_or_lsass_dumper_markers",
			Severity:    "high",
			Category:    "credential_access",
			Description: "Nanodump / HandleKatz / SafetyKatz LSASS memory dumper markers",
			AnyOf: []YaraLitePattern{
				asciiWideCI("nanodump"),
				asciiWideCI("HandleKatz"),
				asciiWideCI("MiniDumpWriteDump"),
				asciiWideCI("SeDebugPrivilege"),
				asciiExact("PssCaptureSnapshot"),
				asciiExact("NtReadVirtualMemory"),
			},
			MinAnyOf: 3,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "linux_bpfdoor_implant_markers",
			Severity:    "high",
			Category:    "linux_rootkit",
			Description: "Linux BPFDoor covert BPF packet-filter backdoor markers in memory",
			AnyOf: []YaraLitePattern{
				asciiExact("hald-runner"),
				asciiExact("hald-addon-acpi"),
				asciiExact("dbus-daemon --system"),
				asciiExact("/var/run/haldrund.pid"),
				asciiExact("SO_ATTACH_FILTER"),
				asciiExact("packet_rcv"),
			},
			MinAnyOf: 3,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "linux_rootkit_symbiote_diamorphine",
			Severity:    "high",
			Category:    "linux_rootkit",
			Description: "Linux userland/kernel rootkit markers (Symbiote, Diamorphine, Reptile)",
			AnyOf: []YaraLitePattern{
				asciiExact("diamorphine_init"),
				asciiExact("hacked_getdents64"),
				asciiExact("reptile_cmd"),
				asciiExact("MAGIC_PREFIX"),
				asciiExact("libpcap_hook"),
				asciiExact("/etc/ld.so.preload"),
			},
			MinAnyOf: 2,
			MaxSpan:  defaultYaraMaxSpan,
		},
		{
			Name:        "linux_memfd_fileless_exec",
			Severity:    "high",
			Category:    "fileless_execution",
			Technique:   "T1620",
			Description: "Linux fileless memfd_create / syscall(319) anonymous fd execution markers (T1620)",
			RequireGroups: [][]YaraLitePattern{
				{
					asciiExact("memfd_create"),
					asciiExact("syscall(319"),
				},
				{
					asciiExact("/proc/self/fd/"),
					asciiExact("/proc/%d/fd/"),
					asciiExact("fexecve"),
				},
			},
			MaxSpan: defaultYaraMaxSpan,
		},
	}
}

// ---------------------------------------------------------------------------
// Compilation & SIMD-accelerated literal matching
// ---------------------------------------------------------------------------

type compiledVariant struct {
	enc             string
	wide            bool
	caseInsensitive bool
	needle          []byte // exact needle for case-sensitive matching
	lower           []byte // ASCII lowercased characters for case-insensitive matching
	matchLen        int    // matched byte length in the memory buffer

	// Anchor fields for fast case-insensitive search via SIMD bytes.Index / IndexByte.
	anchorExact  []byte // exact byte slice (non-letter anchor) when non-empty
	anchorLo     byte   // lowercase anchor letter when anchorExact is empty
	anchorHi     byte   // uppercase anchor letter when anchorExact is empty
	anchorOffset int    // byte offset of anchor inside a candidate match
}

type compiledPattern struct {
	variants []compiledVariant
}

type compiledYaraRule struct {
	rule          YaraLiteRule
	requireAll    []compiledPattern
	requireGroups [][]compiledPattern
	anyOf         []compiledPattern
	minAnyOf      int
	maxSpan       int
}

type yaraMatch struct {
	rule            YaraLiteRule
	first           int64
	firstEnc        string
	context         string
	matchedPatterns int
	offsets         []int64
	seenOffsets     map[int64]bool
	count           int64
	encs            map[string]bool
}

func compileYaraLiteRules(rules []YaraLiteRule) []compiledYaraRule {
	if len(rules) == 0 {
		return nil
	}
	limit := len(rules)
	if limit > defaultMaxYaraRules {
		limit = defaultMaxYaraRules
	}
	out := make([]compiledYaraRule, 0, limit)
	seenNames := map[string]bool{}
	for i := 0; i < limit; i++ {
		r := rules[i]
		name := strings.TrimSpace(r.Name)
		if name == "" || seenNames[name] {
			continue
		}
		req := make([]compiledPattern, 0, len(r.RequireAll))
		valid := true
		for _, p := range r.RequireAll {
			cp, ok := compilePattern(p)
			if !ok {
				valid = false
				break
			}
			req = append(req, cp)
		}
		if !valid {
			continue
		}
		var reqGroups [][]compiledPattern
		for _, grp := range r.RequireGroups {
			cgrp := make([]compiledPattern, 0, len(grp))
			for _, p := range grp {
				if cp, ok := compilePattern(p); ok {
					cgrp = append(cgrp, cp)
				}
			}
			if len(cgrp) == 0 {
				valid = false
				break
			}
			reqGroups = append(reqGroups, cgrp)
		}
		if !valid {
			continue
		}
		anyP := make([]compiledPattern, 0, len(r.AnyOf))
		for _, p := range r.AnyOf {
			if cp, ok := compilePattern(p); ok {
				anyP = append(anyP, cp)
			}
		}
		if len(req) == 0 && len(reqGroups) == 0 && len(anyP) == 0 {
			continue
		}
		minAny := r.MinAnyOf
		if len(anyP) > 0 {
			if minAny <= 0 {
				minAny = 1
			}
			if minAny > len(anyP) {
				// Unsatisfiable rule; skip rather than silently matching.
				continue
			}
		} else {
			minAny = 0
		}
		maxSpan := r.MaxSpan
		if maxSpan <= 0 {
			maxSpan = defaultYaraMaxSpan
		}
		if r.Severity == "" {
			r.Severity = "medium"
		}
		if r.Category == "" {
			r.Category = "signature"
		}
		r.Name = name
		seenNames[name] = true
		out = append(out, compiledYaraRule{
			rule:          r,
			requireAll:    req,
			requireGroups: reqGroups,
			anyOf:         anyP,
			minAnyOf:      minAny,
			maxSpan:       maxSpan,
		})
	}
	return out
}

func compilePattern(p YaraLitePattern) (compiledPattern, bool) {
	if len(p.Literal) == 0 {
		return compiledPattern{}, false
	}
	var variants []compiledVariant
	if p.RawBytes {
		lit := append([]byte(nil), p.Literal...)
		variants = append(variants, compiledVariant{
			enc:      "bytes",
			needle:   lit,
			matchLen: len(lit),
		})
		return compiledPattern{variants: variants}, true
	}
	useASCII := p.ASCII || !p.Wide
	if useASCII {
		variants = append(variants, compileTextVariant(p.Literal, false, p.CaseInsensitive))
	}
	if p.Wide {
		variants = append(variants, compileTextVariant(p.Literal, true, p.CaseInsensitive))
	}
	return compiledPattern{variants: variants}, len(variants) > 0
}

func compileTextVariant(lit []byte, wide, ci bool) compiledVariant {
	enc := encASCII
	if wide {
		enc = encUTF16LE
	}
	if !ci {
		needle := lit
		if wide {
			needle = toUTF16LE(lit)
		} else {
			needle = append([]byte(nil), lit...)
		}
		return compiledVariant{
			enc:      enc,
			wide:     wide,
			needle:   needle,
			matchLen: len(needle),
		}
	}
	lower := make([]byte, len(lit))
	for i, c := range lit {
		lower[i] = lowerByte(c)
	}
	v := compiledVariant{
		enc:             enc,
		wide:            wide,
		caseInsensitive: true,
		lower:           lower,
		matchLen:        len(lower),
	}
	if wide {
		v.matchLen = len(lower) * 2
	}
	chooseCIAnchor(&v)
	return v
}

// chooseCIAnchor picks a fast SIMD anchor for a case-insensitive pattern.
// Non-ASCII-letter runs (like "::", ".dll" dot, "\\", "@", digits) have only
// one exact byte spelling, letting bytes.Index scan at full AVX2 speed.
func chooseCIAnchor(v *compiledVariant) {
	// Look for the longest contiguous non-letter run in v.lower.
	bestStart, bestLen := -1, 0
	for i := 0; i < len(v.lower); {
		if isASCIILetter(v.lower[i]) {
			i++
			continue
		}
		s := i
		for i < len(v.lower) && !isASCIILetter(v.lower[i]) {
			i++
		}
		if i-s > bestLen {
			bestStart, bestLen = s, i-s
		}
	}
	if bestLen > 0 {
		sub := v.lower[bestStart : bestStart+bestLen]
		if v.wide {
			v.anchorExact = toUTF16LE(sub)
			v.anchorOffset = bestStart * 2
		} else {
			v.anchorExact = append([]byte(nil), sub...)
			v.anchorOffset = bestStart
		}
		return
	}
	// All bytes are ASCII letters: pick the rarest letter.
	bestIdx := 0
	bestRarity := -1
	for i, c := range v.lower {
		if r := letterRarity(c); r > bestRarity {
			bestRarity = r
			bestIdx = i
		}
	}
	v.anchorLo = v.lower[bestIdx]
	v.anchorHi = v.lower[bestIdx] - 32
	if v.wide {
		v.anchorOffset = bestIdx * 2
	} else {
		v.anchorOffset = bestIdx
	}
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func letterRarity(c byte) int {
	// Higher score = rarer in typical English/code/memory text.
	const order = "etaoinshrdlcumwfgypbvkjxqz"
	for i := 0; i < len(order); i++ {
		if order[i] == c {
			return i
		}
	}
	return 26
}

func toUTF16LE(b []byte) []byte {
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = c
		out[i*2+1] = 0
	}
	return out
}

func (v *compiledVariant) findNext(b []byte, from int) int {
	if from < 0 {
		from = 0
	}
	if from+v.matchLen > len(b) {
		return -1
	}
	if !v.caseInsensitive {
		idx := bytes.Index(b[from:], v.needle)
		if idx < 0 {
			return -1
		}
		return from + idx
	}
	if len(v.anchorExact) > 0 {
		searchFrom := from + v.anchorOffset
		for searchFrom+len(v.anchorExact) <= len(b) {
			idx := bytes.Index(b[searchFrom:], v.anchorExact)
			if idx < 0 {
				return -1
			}
			hit := searchFrom + idx
			cand := hit - v.anchorOffset
			if cand >= from && cand+v.matchLen <= len(b) && v.matchesAt(b, cand) {
				return cand
			}
			searchFrom = hit + 1
		}
		return -1
	}
	// Dual-case single-letter anchor.
	searchFrom := from + v.anchorOffset
	for searchFrom < len(b) {
		iLo := bytes.IndexByte(b[searchFrom:], v.anchorLo)
		iHi := bytes.IndexByte(b[searchFrom:], v.anchorHi)
		var idx int
		switch {
		case iLo < 0 && iHi < 0:
			return -1
		case iLo < 0:
			idx = iHi
		case iHi < 0:
			idx = iLo
		case iLo < iHi:
			idx = iLo
		default:
			idx = iHi
		}
		hit := searchFrom + idx
		cand := hit - v.anchorOffset
		if cand >= from && cand+v.matchLen <= len(b) && v.matchesAt(b, cand) {
			return cand
		}
		searchFrom = hit + 1
	}
	return -1
}

func (v *compiledVariant) matchesAt(b []byte, pos int) bool {
	if pos < 0 || pos+v.matchLen > len(b) {
		return false
	}
	if !v.wide {
		for i, want := range v.lower {
			if lowerByte(b[pos+i]) != want {
				return false
			}
		}
		return true
	}
	for i, want := range v.lower {
		if b[pos+i*2+1] != 0 || lowerByte(b[pos+i*2]) != want {
			return false
		}
	}
	return true
}

type patternHit struct {
	pos      int
	matchLen int
	patIdx   int
	enc      string
	wide     bool
}

func (cp *compiledPattern) hasMatchIn(b []byte) bool {
	for i := range cp.variants {
		if cp.variants[i].findNext(b, 0) >= 0 {
			return true
		}
	}
	return false
}

func (cp *compiledPattern) collectHits(b []byte, patIdx int, maxHits int, dst []patternHit) []patternHit {
	for i := range cp.variants {
		v := &cp.variants[i]
		from := 0
		count := 0
		for count < maxHits {
			pos := v.findNext(b, from)
			if pos < 0 {
				break
			}
			dst = append(dst, patternHit{
				pos:      pos,
				matchLen: v.matchLen,
				patIdx:   patIdx,
				enc:      v.enc,
				wide:     v.wide,
			})
			count++
			from = pos + 1
		}
	}
	return dst
}

// ---------------------------------------------------------------------------
// Scanner integration
// ---------------------------------------------------------------------------

func (st *scanState) scanYaraLite(b []byte, lo, hi int, base int64) {
	if len(st.yaraRules) == 0 {
		return
	}
	for i := range st.yaraRules {
		st.evalYaraRule(&st.yaraRules[i], b, lo, hi, base)
	}
}

func (st *scanState) evalYaraRule(cr *compiledYaraRule, b []byte, lo, hi int, base int64) {
	if len(cr.requireAll) > 0 {
		st.evalRequireAllRule(cr, b, lo, hi, base)
		return
	}
	if len(cr.requireGroups) > 0 {
		st.evalRequireGroupsRule(cr, b, lo, hi, base)
		return
	}
	st.evalAnyOfRule(cr, b, lo, hi, base)
}

func groupHasMatchIn(grp []compiledPattern, b []byte) bool {
	for i := range grp {
		if grp[i].hasMatchIn(b) {
			return true
		}
	}
	return false
}

func (st *scanState) evalRequireGroupsRule(cr *compiledYaraRule, b []byte, lo, hi int, base int64) {
	// Fast path: collect hits for group 0; if absent from the entire window, skip immediately.
	var anchorHits []patternHit
	for i := range cr.requireGroups[0] {
		anchorHits = cr.requireGroups[0][i].collectHits(b, i, maxYaraPatternHitsPerWindow, anchorHits)
	}
	if len(anchorHits) == 0 {
		return
	}
	// Quick whole-window rejection for remaining required groups.
	for g := 1; g < len(cr.requireGroups); g++ {
		if !groupHasMatchIn(cr.requireGroups[g], b) {
			return
		}
	}
	// Quick whole-window rejection for AnyOf patterns if required.
	if cr.minAnyOf > 0 {
		present := 0
		for i := range cr.anyOf {
			if cr.anyOf[i].hasMatchIn(b) {
				present++
				if present >= cr.minAnyOf {
					break
				}
			}
		}
		if present < cr.minAnyOf {
			return
		}
	}

	sort.Slice(anchorHits, func(i, j int) bool { return anchorHits[i].pos < anchorHits[j].pos })
	for _, h := range anchorHits {
		// Ownership check: only the window owning the anchor offset records the hit.
		if h.pos < lo || h.pos >= hi {
			continue
		}
		if len(cr.requireGroups) == 1 && cr.minAnyOf == 0 {
			st.recordYaraMatch(cr.rule, base+int64(h.pos), h.enc, 1, buildRedactedYaraContext(b, h.pos, h.matchLen, h.wide))
			continue
		}
		ws := h.pos - cr.maxSpan
		if ws < 0 {
			ws = 0
		}
		we := h.pos + h.matchLen + cr.maxSpan
		if we > len(b) {
			we = len(b)
		}
		sub := b[ws:we]
		allGroupsOK := true
		for g := 1; g < len(cr.requireGroups); g++ {
			if !groupHasMatchIn(cr.requireGroups[g], sub) {
				allGroupsOK = false
				break
			}
		}
		if !allGroupsOK {
			continue
		}
		anyMatched := 0
		if cr.minAnyOf > 0 {
			for i := range cr.anyOf {
				if cr.anyOf[i].hasMatchIn(sub) {
					anyMatched++
				}
			}
			if anyMatched < cr.minAnyOf {
				continue
			}
		}
		matchedCount := len(cr.requireGroups) + anyMatched
		st.recordYaraMatch(cr.rule, base+int64(h.pos), h.enc, matchedCount, buildRedactedYaraContext(b, h.pos, h.matchLen, h.wide))
	}
}

func (st *scanState) evalRequireAllRule(cr *compiledYaraRule, b []byte, lo, hi int, base int64) {
	// Fast path: find hits of the first required pattern; if absent from the
	// entire window, skip all remaining patterns immediately.
	anchorHits := cr.requireAll[0].collectHits(b, 0, maxYaraPatternHitsPerWindow, nil)
	if len(anchorHits) == 0 {
		return
	}
	// Quick whole-window rejection for remaining required patterns.
	for i := 1; i < len(cr.requireAll); i++ {
		if !cr.requireAll[i].hasMatchIn(b) {
			return
		}
	}
	// Quick whole-window rejection for required groups if any.
	for g := range cr.requireGroups {
		if !groupHasMatchIn(cr.requireGroups[g], b) {
			return
		}
	}
	// Quick whole-window rejection for AnyOf patterns if required.
	if cr.minAnyOf > 0 {
		present := 0
		for i := range cr.anyOf {
			if cr.anyOf[i].hasMatchIn(b) {
				present++
				if present >= cr.minAnyOf {
					break
				}
			}
		}
		if present < cr.minAnyOf {
			return
		}
	}

	sort.Slice(anchorHits, func(i, j int) bool { return anchorHits[i].pos < anchorHits[j].pos })
	for _, h := range anchorHits {
		// Ownership check: only the window owning the anchor offset records the hit.
		if h.pos < lo || h.pos >= hi {
			continue
		}
		if len(cr.requireAll) == 1 && len(cr.requireGroups) == 0 && cr.minAnyOf == 0 {
			st.recordYaraMatch(cr.rule, base+int64(h.pos), h.enc, 1, buildRedactedYaraContext(b, h.pos, h.matchLen, h.wide))
			continue
		}
		ws := h.pos - cr.maxSpan
		if ws < 0 {
			ws = 0
		}
		we := h.pos + h.matchLen + cr.maxSpan
		if we > len(b) {
			we = len(b)
		}
		sub := b[ws:we]
		allOK := true
		for i := 1; i < len(cr.requireAll); i++ {
			if !cr.requireAll[i].hasMatchIn(sub) {
				allOK = false
				break
			}
		}
		if !allOK {
			continue
		}
		for g := range cr.requireGroups {
			if !groupHasMatchIn(cr.requireGroups[g], sub) {
				allOK = false
				break
			}
		}
		if !allOK {
			continue
		}
		anyMatched := 0
		if cr.minAnyOf > 0 {
			for i := range cr.anyOf {
				if cr.anyOf[i].hasMatchIn(sub) {
					anyMatched++
				}
			}
			if anyMatched < cr.minAnyOf {
				continue
			}
		}
		matchedCount := len(cr.requireAll) + len(cr.requireGroups) + anyMatched
		st.recordYaraMatch(cr.rule, base+int64(h.pos), h.enc, matchedCount, buildRedactedYaraContext(b, h.pos, h.matchLen, h.wide))
	}
}

func (st *scanState) evalAnyOfRule(cr *compiledYaraRule, b []byte, lo, hi int, base int64) {
	if cr.minAnyOf <= 1 {
		var hits []patternHit
		for i := range cr.anyOf {
			hits = cr.anyOf[i].collectHits(b, i, maxYaraPatternHitsPerWindow, hits)
		}
		if len(hits) == 0 {
			return
		}
		sort.Slice(hits, func(i, j int) bool { return hits[i].pos < hits[j].pos })
		for _, h := range hits {
			if h.pos < lo || h.pos >= hi {
				continue
			}
			st.recordYaraMatch(cr.rule, base+int64(h.pos), h.enc, 1, buildRedactedYaraContext(b, h.pos, h.matchLen, h.wide))
		}
		return
	}

	// Multi-token AnyOf (e.g. 2 of 6): collect hits per pattern, bail early if
	// fewer than minAnyOf distinct patterns appear anywhere in the window.
	var hits []patternHit
	distinctInWindow := 0
	for i := range cr.anyOf {
		before := len(hits)
		hits = cr.anyOf[i].collectHits(b, i, maxYaraPatternHitsPerWindow, hits)
		if len(hits) > before {
			distinctInWindow++
		}
	}
	if distinctInWindow < cr.minAnyOf {
		return
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].pos < hits[j].pos })

	// Sliding window over sorted hits to find co-occurring clusters within MaxSpan.
	patCounts := make([]int, len(cr.anyOf))
	distinct := 0
	left := 0
	lastRecordedClusterEnd := -1
	for right := 0; right < len(hits); right++ {
		if patCounts[hits[right].patIdx] == 0 {
			distinct++
		}
		patCounts[hits[right].patIdx]++
		for left < right && hits[right].pos-hits[left].pos > cr.maxSpan {
			patCounts[hits[left].patIdx]--
			if patCounts[hits[left].patIdx] == 0 {
				distinct--
			}
			left++
		}
		if distinct >= cr.minAnyOf {
			anchor := hits[left]
			if anchor.pos > lastRecordedClusterEnd {
				if anchor.pos >= lo && anchor.pos < hi {
					st.recordYaraMatch(cr.rule, base+int64(anchor.pos), anchor.enc, distinct,
						buildRedactedYaraContext(b, anchor.pos, anchor.matchLen, anchor.wide))
				}
				lastRecordedClusterEnd = hits[right].pos
			}
		}
	}
}

func (st *scanState) recordYaraMatch(rule YaraLiteRule, off int64, enc string, matchedPatterns int, ctxSnippet string) {
	if m, ok := st.yaraMatches[rule.Name]; ok {
		if m.seenOffsets[off] {
			return
		}
		m.seenOffsets[off] = true
		m.count++
		if matchedPatterns > m.matchedPatterns {
			m.matchedPatterns = matchedPatterns
		}
		if len(m.offsets) < maxSampleOffsets {
			m.offsets = append(m.offsets, off)
		}
		m.encs[enc] = true
		return
	}
	if len(st.yaraOrder) >= st.opts.MaxYaraMatches {
		st.rep.Capped[EventYaraMatch] = true
		return
	}
	m := &yaraMatch{
		rule:            rule,
		first:           off,
		firstEnc:        enc,
		context:         ctxSnippet,
		matchedPatterns: matchedPatterns,
		offsets:         []int64{off},
		seenOffsets:     map[int64]bool{off: true},
		count:           1,
		encs:            map[string]bool{enc: true},
	}
	st.yaraMatches[rule.Name] = m
	st.yaraOrder = append(st.yaraOrder, m)
}

func (st *scanState) emitYaraMatches() error {
	sort.Slice(st.yaraOrder, func(i, j int) bool {
		return st.yaraOrder[i].rule.Name < st.yaraOrder[j].rule.Name
	})
	for _, m := range st.yaraOrder {
		extra := st.baseExtra()
		extra["claim_scope"] = "memory_byte_signature_presence"
		extra["claim_note"] = "the byte signature was present in memory at acquisition; confirm with process, VAD, and disk context before concluding active execution"
		extra["yara_rule"] = m.rule.Name
		extra["yara_category"] = m.rule.Category
		extra["yara_severity"] = m.rule.Severity
		if m.rule.Technique != "" {
			extra["yara_technique"] = m.rule.Technique
			extra["technique"] = m.rule.Technique
		}
		if m.rule.Description != "" {
			extra["yara_description"] = m.rule.Description
		}
		extra["physical_offset"] = strconv.FormatInt(m.first, 10)
		extra["sample_offsets"] = joinOffsets(m.offsets)
		extra["offsets"] = joinOffsets(m.offsets)
		extra["occurrences"] = strconv.FormatInt(m.count, 10)
		extra["encoding"] = m.firstEnc
		extra["encodings"] = joinEncodings(m.encs)
		extra["matched_patterns"] = strconv.Itoa(m.matchedPatterns)
		extra["context"] = m.context

		conf := 0.85
		if strings.EqualFold(m.rule.Severity, "high") {
			conf = 0.90
		}
		e := modelEvent(st.snapshot, EventYaraMatch, "memscan:yara:"+m.rule.Name, conf)
		e.Extra = extra
		if err := st.emitOne(e); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Redacted short context snippet extraction
// ---------------------------------------------------------------------------

func buildRedactedYaraContext(b []byte, pos, matchLen int, wide bool) string {
	step := 1
	if wide {
		step = 2
	}
	matchChars := matchLen / step
	if matchChars <= 0 {
		matchChars = 1
	}
	lead := yaraContextLead
	if matchChars+lead > yaraContextMax {
		lead = yaraContextMax - matchChars
		if lead < 0 {
			lead = 0
		}
	}
	pre := make([]byte, 0, lead)
	for i := pos - step; i >= 0 && len(pre) < lead; i -= step {
		pre = append(pre, displayByte(b[i]))
	}
	for i, j := 0, len(pre)-1; i < j; i, j = i+1, j-1 {
		pre[i], pre[j] = pre[j], pre[i]
	}
	out := make([]byte, 0, yaraContextMax)
	out = append(out, pre...)
	for k := 0; k < matchChars && len(out) < yaraContextMax; k++ {
		idx := pos + k*step
		if idx >= len(b) {
			break
		}
		out = append(out, displayByte(b[idx]))
	}
	remaining := yaraContextMax - len(out)
	for k := 0; k < remaining; k++ {
		idx := pos + matchLen + k*step
		if idx >= len(b) {
			break
		}
		out = append(out, displayByte(b[idx]))
	}
	return clip(redactSensitiveSnippet(string(out)), yaraContextMax)
}

var secretKeyPrefixes = []string{
	"password=", "passwd=", "pwd=", "secret=", "api_key=", "apikey=",
	"access_token=", "token=", "authorization:", "bearer ",
}

// redactSensitiveSnippet masks inline credential values and long hex material
// (e.g. NTLM/SHA/AES keys >= 32 hex chars) inside a memory context snippet.
func redactSensitiveSnippet(s string) string {
	// Pass 1: mask key=value / bearer secret values.
	lower := strings.ToLower(s)
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		matchedPrefix := ""
		for _, p := range secretKeyPrefixes {
			if strings.HasPrefix(lower[i:], p) {
				matchedPrefix = p
				break
			}
		}
		if matchedPrefix != "" {
			b.WriteString(s[i : i+len(matchedPrefix)])
			i += len(matchedPrefix)
			for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
				b.WriteByte(s[i])
				i++
			}
			valStart := i
			for i < len(s) {
				c := s[i]
				if c == ' ' || c == '\t' || c == ';' || c == '&' || c == '"' || c == '\'' || c == ',' || c == '|' || c == ')' {
					break
				}
				if c == '.' && i+1 < len(s) && s[i+1] == '.' {
					break
				}
				i++
			}
			if i > valStart {
				b.WriteString("[REDACTED]")
			}
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	pass1 := b.String()

	// Pass 2: mask hex runs >= 32 chars (hashes / key material).
	var out strings.Builder
	out.Grow(len(pass1))
	for i := 0; i < len(pass1); {
		if !isHexByte(pass1[i]) {
			out.WriteByte(pass1[i])
			i++
			continue
		}
		start := i
		for i < len(pass1) && isHexByte(pass1[i]) {
			i++
		}
		if i-start >= 32 {
			out.WriteString("[REDACTED_HEX]")
		} else {
			out.WriteString(pass1[start:i])
		}
	}
	return out.String()
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
