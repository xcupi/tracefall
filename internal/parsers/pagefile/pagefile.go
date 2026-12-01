// Package pagefile implements a bounded, O(1)-RAM streaming triage scanner for
// Windows paging/hibernation files (pagefile.sys, swapfile.sys, hiberfil.sys)
// and macOS virtual memory sleep/swap images (sleepimage, swapfile0..N).
//
// It fast-skips all-zero 4 KiB pages and scans non-zero pages in 1 MiB chunks
// (with 4 KiB overlap) for:
//   - Built-in YARA-lite signatures (reusing memscan.DefaultYaraLiteRules())
//   - High-signal command fragments (ASCII and UTF-16LE), always redacted
//   - Cloud IMDS credential endpoints (AWS, Azure, GCP, Alibaba), always redacted
//   - macOS encrypted DMG headers ("encrcdsa" / "cdsaencr", FOR518 §5.7)
//   - Windows hiberfil.sys header metadata (recorded in ParseCoverage.Notes)
//
// Every emitted event is undated and explicitly scoped to page presence only.
package pagefile

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"tracefall/internal/cmdsem"
	"tracefall/internal/memscan"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName          = "pagefile@1"
	pageSize            = 4096
	defaultChunkSize    = 1 << 20   // 1 MiB read chunks
	defaultOverlapBytes = 4096      // 4 KiB overlap across contiguous non-zero chunks
	defaultMaxScanBytes = 512 << 20 // 512 MiB non-zero scan cap per file
	defaultMaxEvents    = 2000      // max deduplicated indicator events per file
	streamBatchSize     = 128
	maxSnippetLen       = 320
	maxIndicatorLen     = 240
	defaultYaraMaxSpan  = 64 << 10
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.StreamingParser.
type Parser struct {
	maxScanBytes int64
	maxEvents    int
	chunkSize    int
	yaraRules    []memscan.YaraLiteRule
}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.StreamingParser  = Parser{}
)

// New returns a pagefile/swapfile/hiberfil/sleepimage streaming parser with
// production defaults (512 MiB non-zero scan cap, 2,000 deduplicated events).
func New() *Parser {
	return &Parser{
		maxScanBytes: defaultMaxScanBytes,
		maxEvents:    defaultMaxEvents,
		chunkSize:    defaultChunkSize,
		yaraRules:    memscan.DefaultYaraLiteRules(),
	}
}

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsPagefile }

// Detect matches Windows pagefile.sys, swapfile.sys, hiberfil.sys, and macOS
// sleepimage and swapfile0..N by exact lowercased basename.
func (Parser) Detect(relPath string) bool {
	_, ok := classifySourceKind(relPath)
	return ok
}

func classifySourceKind(relPath string) (string, bool) {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	switch base {
	case "pagefile.sys":
		return "pagefile", true
	case "swapfile.sys":
		return "windows_swapfile", true
	case "hiberfil.sys":
		return "hiberfil", true
	case "sleepimage":
		return "macos_sleepimage", true
	}
	if strings.HasPrefix(base, "swapfile") && len(base) > len("swapfile") {
		digits := base[len("swapfile"):]
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				return "", false
			}
		}
		return "macos_swapfile", true
	}
	return "", false
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		out.Events = append(out.Events, batch.Events...)
		out.Raw = append(out.Raw, batch.Raw...)
		return nil
	})
	out.Coverage = cov
	if err != nil {
		return out, err
	}
	return out, nil
}

type indicatorHit struct {
	Kind      string
	RuleName  string
	Indicator string
	Snippet   string
	Offset    int64
}

type rawIndicator struct {
	SourceKind    string `json:"source_kind"`
	IndicatorKind string `json:"indicator_kind"`
	RuleName      string `json:"rule_name"`
	Indicator     string `json:"indicator"`
	Snippet       string `json:"snippet"`
	ByteOffset    int64  `json:"byte_offset"`
	ClaimScope    string `json:"claim_scope"`
}

func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}

	evidencePath := pc.EvidencePath
	if evidencePath == "" {
		evidencePath = filepath.Base(absPath)
	}
	sourceKind, ok := classifySourceKind(evidencePath)
	if !ok {
		sourceKind, ok = classifySourceKind(absPath)
		if !ok {
			sourceKind = "pagefile"
		}
	}

	maxScan := p.maxScanBytes
	if maxScan <= 0 {
		maxScan = defaultMaxScanBytes
	}
	maxEvents := p.maxEvents
	if maxEvents <= 0 {
		maxEvents = defaultMaxEvents
	}
	chunkSize := p.chunkSize
	if chunkSize < pageSize {
		chunkSize = defaultChunkSize
	}
	// Keep chunkSize page-aligned.
	if rem := chunkSize % pageSize; rem != 0 {
		chunkSize += pageSize - rem
	}

	yaraRules := p.yaraRules
	if len(yaraRules) == 0 {
		yaraRules = memscan.DefaultYaraLiteRules()
	}

	cov := &model.ParseCoverage{}

	// Inspect Windows hiberfil.sys leading header if applicable.
	if sourceKind == "hiberfil" && st.Size() >= 8 {
		var hdr [32]byte
		hn, _ := f.ReadAt(hdr[:], 0)
		if note := inspectHiberfilHeader(hdr[:hn]); note != "" {
			cov.Notes = append(cov.Notes, note)
		}
	}

	var batch parsers.ParseResult
	batch.Events = make([]model.Event, 0, streamBatchSize)
	batch.Raw = make([]model.RawEvidence, 0, streamBatchSize)

	flush := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		if err := sink(batch); err != nil {
			return err
		}
		batch.Events = batch.Events[:0]
		batch.Raw = batch.Raw[:0]
		return nil
	}

	seen := make(map[string]bool, 256)
	emitted := 0
	dedupSkipped := 0
	eventCapped := 0
	seqNo := 0

	emitHit := func(h indicatorHit) error {
		// Always redact indicator and snippet before deduplication or persistence.
		ind := clip(redactText(h.Indicator), maxIndicatorLen)
		snip := clip(redactText(h.Snippet), maxSnippetLen)
		if ind == "" {
			return nil
		}
		key := h.Kind + "|" + h.RuleName + "|" + strings.ToLower(ind)
		if seen[key] {
			cov.RecordsRead++
			cov.Unmapped++
			dedupSkipped++
			return nil
		}
		if emitted >= maxEvents {
			cov.RecordsRead++
			cov.Unmapped++
			eventCapped++
			return nil
		}
		seen[key] = true
		seqNo++
		ref := fmt.Sprintf("pagefile:%d:%s:%d", h.Offset, h.Kind, seqNo)

		extra := map[string]string{
			"source_kind":    sourceKind,
			"indicator_kind": h.Kind,
			"indicator":      ind,
			"rule_name":      h.RuleName,
			"snippet":        snip,
			"byte_offset":    strconv.FormatInt(h.Offset, 10),
			"claim_scope":    "pagefile_byte_presence",
			"claim_note":     "Observed in a non-zero page of a swap, page, or hibernation file; proves byte presence in paged RAM at capture only, not execution time, executing user, or active network transfer.",
		}
		ev := model.Event{
			// Undated: pagefile/swapfile/hiberfil pages carry no per-page timestamps.
			EventType:       model.EventPagefileIndicator,
			FilePath:        evidencePath,
			ArtifactType:    model.ArtifactWindowsPagefile,
			Parser:          parserName,
			Confidence:      0.65,
			SourceReference: ref,
			Extra:           extra,
		}
		rawObj := rawIndicator{
			SourceKind:    sourceKind,
			IndicatorKind: h.Kind,
			RuleName:      h.RuleName,
			Indicator:     ind,
			Snippet:       snip,
			ByteOffset:    h.Offset,
			ClaimScope:    "pagefile_byte_presence",
		}
		rawBytes, _ := json.Marshal(rawObj)

		batch.Events = append(batch.Events, ev)
		batch.Raw = append(batch.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             string(rawBytes),
		})
		emitted++
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++

		if len(batch.Events) >= streamBatchSize {
			return flush()
		}
		return nil
	}

	scanSpan := func(buf []byte, baseOff int64) error {
		if len(buf) == 0 {
			return nil
		}
		if err := scanYaraLite(buf, baseOff, yaraRules, emitHit); err != nil {
			return err
		}
		if err := scanCommandFragments(buf, baseOff, emitHit); err != nil {
			return err
		}
		if err := scanCloudIMDS(buf, baseOff, emitHit); err != nil {
			return err
		}
		if err := scanEncryptedDMGHeader(buf, baseOff, sourceKind, emitHit); err != nil {
			return err
		}
		return nil
	}

	readBuf := make([]byte, chunkSize)
	runBuf := make([]byte, 0, chunkSize+defaultOverlapBytes)
	var runStartOff int64
	var carry []byte
	var carryEndOff int64
	var fileOff int64
	var nonZeroScanned int64
	var zeroPagesSkipped int64
	scanCapped := false

	flushRun := func(keepCarry bool) error {
		if len(runBuf) == 0 {
			return nil
		}
		if err := scanSpan(runBuf, runStartOff); err != nil {
			return err
		}
		if keepCarry {
			ov := defaultOverlapBytes
			if ov > len(runBuf) {
				ov = len(runBuf)
			}
			carry = append(carry[:0], runBuf[len(runBuf)-ov:]...)
			carryEndOff = runStartOff + int64(len(runBuf))
		} else {
			carry = carry[:0]
			carryEndOff = 0
		}
		runBuf = runBuf[:0]
		return nil
	}

	for {
		if err := ctx.Err(); err != nil {
			return cov, err
		}
		n, readErr := io.ReadFull(f, readBuf)
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return cov, readErr
		}
		if n == 0 {
			break
		}

		for pageOff := 0; pageOff < n; pageOff += pageSize {
			pageEnd := pageOff + pageSize
			if pageEnd > n {
				pageEnd = n
			}
			page := readBuf[pageOff:pageEnd]
			absPageOff := fileOff + int64(pageOff)

			if isAllZero(page) {
				zeroPagesSkipped++
				if err := flushRun(false); err != nil {
					return cov, err
				}
				carry = carry[:0]
				carryEndOff = 0
				continue
			}

			if len(runBuf) == 0 {
				if len(carry) > 0 && carryEndOff == absPageOff {
					runStartOff = absPageOff - int64(len(carry))
					runBuf = append(runBuf, carry...)
				} else {
					runStartOff = absPageOff
				}
			}
			runBuf = append(runBuf, page...)
			nonZeroScanned += int64(len(page))

			if len(runBuf) >= chunkSize {
				if err := flushRun(true); err != nil {
					return cov, err
				}
			}
			if nonZeroScanned >= maxScan {
				scanCapped = true
				break
			}
		}

		fileOff += int64(n)
		if scanCapped || readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
	}

	if err := flushRun(false); err != nil {
		return cov, err
	}
	if err := flush(); err != nil {
		return cov, err
	}

	if zeroPagesSkipped > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("skipped %d all-zero 4 KiB pages during streaming scan", zeroPagesSkipped))
	}
	if scanCapped {
		cov.Notes = append(cov.Notes, fmt.Sprintf("non-zero byte scan cap (%d bytes) reached; remaining file bytes were not scanned", maxScan))
	}
	if eventCapped > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("indicator event cap (%d) reached (%d additional unique indicators omitted)", maxEvents, eventCapped))
	}
	if dedupSkipped > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("deduplicated %d repeated indicator hits", dedupSkipped))
	}
	return cov, nil
}

// isAllZero fast-checks whether a page contains only zero bytes using 8-byte words.
func isAllZero(b []byte) bool {
	i := 0
	for ; i+8 <= len(b); i += 8 {
		if binary.LittleEndian.Uint64(b[i:i+8]) != 0 {
			return false
		}
	}
	for ; i < len(b); i++ {
		if b[i] != 0 {
			return false
		}
	}
	return true
}

func inspectHiberfilHeader(hdr []byte) string {
	if len(hdr) < 8 {
		return ""
	}
	sig := string(hdr[0:4])
	switch sig {
	case "hibr", "HIBR", "wake", "WAKE":
		ver := binary.LittleEndian.Uint32(hdr[4:8])
		return fmt.Sprintf("hiberfil.sys PO_MEMORY_IMAGE header detected (signature=%s, version=%d); compressed hibernation pages (XPRESS/LZ77) may not expose plaintext strings without decompression", sig, ver)
	}
	return ""
}

// ---------------------------------------------------------------------------
// 1. YARA-lite scanner reusing memscan.DefaultYaraLiteRules()
// ---------------------------------------------------------------------------

type yaraPatHit struct {
	patIdx int
	pos    int
	length int
	wide   bool
}

func scanYaraLite(buf []byte, baseOff int64, rules []memscan.YaraLiteRule, emit func(indicatorHit) error) error {
	for _, rule := range rules {
		maxSpan := rule.MaxSpan
		if maxSpan <= 0 {
			maxSpan = defaultYaraMaxSpan
		}

		// Evaluate RequireAll patterns first (fast rejection if any is missing).
		reqPositions := make([][]yaraPatHit, len(rule.RequireAll))
		missingReq := false
		for i, p := range rule.RequireAll {
			hits := findYaraPattern(buf, p, i, 32)
			if len(hits) == 0 {
				missingReq = true
				break
			}
			reqPositions[i] = hits
		}
		if missingReq {
			continue
		}

		minAny := rule.MinAnyOf
		if len(rule.AnyOf) > 0 && minAny <= 0 {
			minAny = 1
		}

		// Collect AnyOf pattern hits.
		var anyHits []yaraPatHit
		distinctAny := 0
		for i, p := range rule.AnyOf {
			hits := findYaraPattern(buf, p, i, 32)
			if len(hits) > 0 {
				distinctAny++
				anyHits = append(anyHits, hits...)
			}
		}
		if len(rule.AnyOf) > 0 && distinctAny < minAny {
			continue
		}

		// Case A: RequireAll only.
		if len(rule.AnyOf) == 0 {
			if len(reqPositions) == 0 {
				continue
			}
			// Check co-occurrence within maxSpan of first required pattern.
			anchor, ok := findRequiredCluster(reqPositions, maxSpan)
			if ok {
				snip := extractContextSnippet(buf, anchor.pos, anchor.length, anchor.wide)
				if err := emit(indicatorHit{
					Kind:      "yara_lite",
					RuleName:  rule.Name,
					Indicator: rule.Name,
					Snippet:   snip,
					Offset:    baseOff + int64(anchor.pos),
				}); err != nil {
					return err
				}
			}
			continue
		}

		// Case B: AnyOf (optionally combined with RequireAll).
		sort.Slice(anyHits, func(i, j int) bool { return anyHits[i].pos < anyHits[j].pos })
		counts := make([]int, len(rule.AnyOf))
		distinct := 0
		left := 0
		matched := false
		for right := 0; right < len(anyHits) && !matched; right++ {
			if counts[anyHits[right].patIdx] == 0 {
				distinct++
			}
			counts[anyHits[right].patIdx]++
			for left < right && anyHits[right].pos-anyHits[left].pos > maxSpan {
				counts[anyHits[left].patIdx]--
				if counts[anyHits[left].patIdx] == 0 {
					distinct--
				}
				left++
			}
			if distinct >= minAny {
				anchor := anyHits[left]
				if len(reqPositions) == 0 || allReqNear(reqPositions, anchor.pos, anyHits[right].pos, maxSpan) {
					snip := extractContextSnippet(buf, anchor.pos, anchor.length, anchor.wide)
					if err := emit(indicatorHit{
						Kind:      "yara_lite",
						RuleName:  rule.Name,
						Indicator: rule.Name,
						Snippet:   snip,
						Offset:    baseOff + int64(anchor.pos),
					}); err != nil {
						return err
					}
					matched = true
				}
			}
		}
	}
	return nil
}

func findRequiredCluster(reqPositions [][]yaraPatHit, maxSpan int) (yaraPatHit, bool) {
	for _, a := range reqPositions[0] {
		ok := true
		for i := 1; i < len(reqPositions); i++ {
			found := false
			for _, b := range reqPositions[i] {
				diff := b.pos - a.pos
				if diff < 0 {
					diff = -diff
				}
				if diff <= maxSpan {
					found = true
					break
				}
			}
			if !found {
				ok = false
				break
			}
		}
		if ok {
			return a, true
		}
	}
	return yaraPatHit{}, false
}

func allReqNear(reqPositions [][]yaraPatHit, winStart, winEnd, maxSpan int) bool {
	for _, list := range reqPositions {
		found := false
		for _, h := range list {
			lo := winStart
			if h.pos < lo {
				lo = h.pos
			}
			hi := winEnd
			if h.pos > hi {
				hi = h.pos
			}
			if hi-lo <= maxSpan {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func findYaraPattern(buf []byte, p memscan.YaraLitePattern, patIdx, maxHits int) []yaraPatHit {
	if len(p.Literal) == 0 {
		return nil
	}
	var hits []yaraPatHit
	if p.RawBytes {
		return appendExactMatches(buf, p.Literal, patIdx, false, maxHits, hits)
	}
	doASCII := p.ASCII || !p.Wide
	if doASCII {
		if p.CaseInsensitive {
			hits = appendCIMatchesASCII(buf, p.Literal, patIdx, maxHits, hits)
		} else {
			hits = appendExactMatches(buf, p.Literal, patIdx, false, maxHits, hits)
		}
	}
	if p.Wide && len(hits) < maxHits {
		if p.CaseInsensitive {
			hits = appendCIMatchesWide(buf, p.Literal, patIdx, maxHits, hits)
		} else {
			wide := asciiToUTF16LE(p.Literal)
			hits = appendExactMatches(buf, wide, patIdx, true, maxHits, hits)
		}
	}
	return hits
}

func appendExactMatches(buf, needle []byte, patIdx int, wide bool, maxHits int, out []yaraPatHit) []yaraPatHit {
	if len(needle) == 0 || len(needle) > len(buf) {
		return out
	}
	off := 0
	for len(out) < maxHits && off <= len(buf)-len(needle) {
		idx := bytes.Index(buf[off:], needle)
		if idx < 0 {
			break
		}
		pos := off + idx
		out = append(out, yaraPatHit{patIdx: patIdx, pos: pos, length: len(needle), wide: wide})
		off = pos + len(needle)
	}
	return out
}

func appendCIMatchesASCII(buf, literal []byte, patIdx, maxHits int, out []yaraPatHit) []yaraPatHit {
	lower := bytes.ToLower(literal)
	if len(lower) == 0 || len(lower) > len(buf) {
		return out
	}
	firstLo := lower[0]
	firstHi := upperASCII(firstLo)
	for i := 0; i <= len(buf)-len(lower) && len(out) < maxHits; i++ {
		c := buf[i]
		if c != firstLo && c != firstHi {
			continue
		}
		if matchASCIIFold(buf[i:i+len(lower)], lower) {
			out = append(out, yaraPatHit{patIdx: patIdx, pos: i, length: len(lower), wide: false})
			i += len(lower) - 1
		}
	}
	return out
}

func appendCIMatchesWide(buf, literal []byte, patIdx, maxHits int, out []yaraPatHit) []yaraPatHit {
	lower := bytes.ToLower(literal)
	needLen := len(lower) * 2
	if needLen == 0 || needLen > len(buf) {
		return out
	}
	firstLo := lower[0]
	firstHi := upperASCII(firstLo)
	for i := 0; i <= len(buf)-needLen && len(out) < maxHits; i++ {
		if buf[i+1] != 0 {
			continue
		}
		c := buf[i]
		if c != firstLo && c != firstHi {
			continue
		}
		if matchWideFold(buf[i:i+needLen], lower) {
			out = append(out, yaraPatHit{patIdx: patIdx, pos: i, length: needLen, wide: true})
			i += needLen - 1
		}
	}
	return out
}

func asciiToUTF16LE(b []byte) []byte {
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = c
	}
	return out
}

func upperASCII(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - ('a' - 'A')
	}
	return c
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func matchASCIIFold(slice, lower []byte) bool {
	for i, want := range lower {
		if lowerASCII(slice[i]) != want {
			return false
		}
	}
	return true
}

func matchWideFold(slice, lower []byte) bool {
	for i, want := range lower {
		if slice[i*2+1] != 0 || lowerASCII(slice[i*2]) != want {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// 2. High-signal command fragment scanner (ASCII + UTF-16LE)
// ---------------------------------------------------------------------------

type cmdAnchorSpec struct {
	ruleName string
	needle   []byte // lowercase ASCII anchor
	verify   func(lowerLine string) bool
}

var commandAnchors = []cmdAnchorSpec{
	{
		ruleName: "powershell_encoded_or_iex",
		needle:   []byte("powershell"),
		verify: func(low string) bool {
			return strings.Contains(low, " -enc") ||
				strings.Contains(low, " -encodedcommand") ||
				strings.Contains(low, " /enc") ||
				strings.Contains(low, "iex") ||
				strings.Contains(low, "invoke-expression") ||
				strings.Contains(low, "downloadstring") ||
				strings.Contains(low, "frombase64string")
		},
	},
	{
		ruleName: "certutil_download_or_decode",
		needle:   []byte("certutil"),
		verify: func(low string) bool {
			return strings.Contains(low, "-urlcache") || strings.Contains(low, "/urlcache") ||
				strings.Contains(low, "-decode") || strings.Contains(low, "/decode")
		},
	},
	{
		ruleName: "sqlcmd_execution",
		needle:   []byte("sqlcmd "),
		verify: func(low string) bool {
			return strings.Contains(low, "sqlcmd ") && (strings.Contains(low, " -s") || strings.Contains(low, " -q") || strings.Contains(low, " -i") || strings.Contains(low, " -u") || strings.Contains(low, " -p"))
		},
	},
	{
		ruleName: "vssadmin_shadow_delete",
		needle:   []byte("vssadmin"),
		verify: func(low string) bool {
			return strings.Contains(low, "delete") && strings.Contains(low, "shadow")
		},
	},
	{
		ruleName: "procdump_command",
		needle:   []byte("procdump"),
		verify: func(low string) bool {
			return strings.Contains(low, "-ma") || strings.Contains(low, "lsass") || strings.Contains(low, "-accepteula")
		},
	},
	{
		ruleName: "comsvcs_minidump",
		needle:   []byte("comsvcs.dll"),
		verify: func(low string) bool {
			return strings.Contains(low, "minidump") || strings.Contains(low, "#24")
		},
	},
	{
		ruleName: "mimikatz_command",
		needle:   []byte("mimikatz"),
		verify: func(low string) bool {
			return len(low) >= 8
		},
	},
	{
		ruleName: "sekurlsa_command",
		needle:   []byte("sekurlsa"),
		verify: func(low string) bool {
			return strings.Contains(low, "::") || strings.Contains(low, "logonpasswords") || strings.Contains(low, "minidump")
		},
	},
	{
		ruleName: "rclone_transfer",
		needle:   []byte("rclone "),
		verify: func(low string) bool {
			return strings.Contains(low, " copy ") || strings.Contains(low, " sync ") || strings.Contains(low, " move ") || strings.Contains(low, "--config")
		},
	},
	{
		ruleName: "curl_download",
		needle:   []byte("curl "),
		verify: func(low string) bool {
			return strings.Contains(low, "http://") || strings.Contains(low, "https://")
		},
	},
	{
		ruleName: "wget_download",
		needle:   []byte("wget "),
		verify: func(low string) bool {
			return strings.Contains(low, "http://") || strings.Contains(low, "https://")
		},
	},
	{
		ruleName: "ncat_tunnel",
		needle:   []byte("ncat "),
		verify: func(low string) bool {
			return strings.Contains(low, " -e") || strings.Contains(low, " -l") || strings.Contains(low, " --") || hasIPOrPort(low)
		},
	},
	{
		ruleName: "chisel_tunnel",
		needle:   []byte("chisel "),
		verify: func(low string) bool {
			return strings.Contains(low, "client") || strings.Contains(low, "server") || strings.Contains(low, "r:")
		},
	},
	{
		ruleName: "ligolo_tunnel",
		needle:   []byte("ligolo"),
		verify: func(low string) bool {
			return strings.Contains(low, "-connect") || strings.Contains(low, "-selfcert") || strings.Contains(low, "agent") || strings.Contains(low, "proxy")
		},
	},
	{
		ruleName: "psexec_lateral",
		needle:   []byte("psexec"),
		verify: func(low string) bool {
			return strings.Contains(low, `\\`) || strings.Contains(low, "-s ") || strings.Contains(low, "-u ") || strings.Contains(low, "-accepteula")
		},
	},
	{
		ruleName: "wmic_process_create",
		needle:   []byte("wmic "),
		verify: func(low string) bool {
			return strings.Contains(low, "process") && strings.Contains(low, "call") && strings.Contains(low, "create")
		},
	},
	{
		ruleName: "schtasks_create",
		needle:   []byte("schtasks"),
		verify: func(low string) bool {
			return strings.Contains(low, "/create") || strings.Contains(low, "-create")
		},
	},
	{
		ruleName: "rundll32_exec",
		needle:   []byte("rundll32"),
		verify: func(low string) bool {
			return strings.Contains(low, "rundll32 ") || strings.Contains(low, "rundll32.exe ")
		},
	},
}

var ipPortRe = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)

func hasIPOrPort(s string) bool {
	return ipPortRe.MatchString(s)
}

func scanCommandFragments(buf []byte, baseOff int64, emit func(indicatorHit) error) error {
	for _, spec := range commandAnchors {
		// ASCII matches
		hits := appendCIMatchesASCII(buf, spec.needle, 0, 32, nil)
		for _, h := range hits {
			line := extractPrintableLineASCII(buf, h.pos, 512)
			if line == "" || !spec.verify(strings.ToLower(line)) {
				continue
			}
			if err := emit(indicatorHit{
				Kind:      "command_fragment",
				RuleName:  spec.ruleName,
				Indicator: line,
				Snippet:   line,
				Offset:    baseOff + int64(h.pos),
			}); err != nil {
				return err
			}
		}
		// UTF-16LE matches
		wideHits := appendCIMatchesWide(buf, spec.needle, 0, 32, nil)
		for _, h := range wideHits {
			line := extractPrintableLineWide(buf, h.pos, 512)
			if line == "" || !spec.verify(strings.ToLower(line)) {
				continue
			}
			if err := emit(indicatorHit{
				Kind:      "command_fragment",
				RuleName:  spec.ruleName,
				Indicator: line,
				Snippet:   line,
				Offset:    baseOff + int64(h.pos),
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 3. Cloud IMDS credential endpoint scanner (ASCII + UTF-16LE)
// ---------------------------------------------------------------------------

type imdsSpec struct {
	ruleName string
	needle   []byte
}

var cloudIMDSSpecs = []imdsSpec{
	{ruleName: "cloud_imds_aws", needle: []byte("169.254.169.254/latest/meta-data/iam/security-credentials")},
	{ruleName: "cloud_imds_azure", needle: []byte("169.254.169.254/metadata/identity/oauth2/token")},
	{ruleName: "cloud_imds_gcp", needle: []byte("metadata.google.internal/computeMetadata/v1/instance/service-accounts")},
	{ruleName: "cloud_imds_alibaba", needle: []byte("100.100.100.200/latest/meta-data/ram/security-credentials")},
}

func scanCloudIMDS(buf []byte, baseOff int64, emit func(indicatorHit) error) error {
	for _, spec := range cloudIMDSSpecs {
		for _, h := range appendCIMatchesASCII(buf, spec.needle, 0, 16, nil) {
			urlStr := extractURLASCII(buf, h.pos, 256)
			snip := extractPrintableLineASCII(buf, h.pos, maxSnippetLen)
			if err := emit(indicatorHit{
				Kind:      "cloud_imds",
				RuleName:  spec.ruleName,
				Indicator: urlStr,
				Snippet:   snip,
				Offset:    baseOff + int64(h.pos),
			}); err != nil {
				return err
			}
		}
		for _, h := range appendCIMatchesWide(buf, spec.needle, 0, 16, nil) {
			line := extractPrintableLineWide(buf, h.pos, maxSnippetLen)
			if err := emit(indicatorHit{
				Kind:      "cloud_imds",
				RuleName:  spec.ruleName,
				Indicator: extractFirstURLOrFallback(line, string(spec.needle)),
				Snippet:   line,
				Offset:    baseOff + int64(h.pos),
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 4. macOS encrypted DMG header scanner (FOR518 §5.7)
// ---------------------------------------------------------------------------

var (
	dmgMagicV2 = []byte("encrcdsa")
	dmgMagicV1 = []byte("cdsaencr")
)

func scanEncryptedDMGHeader(buf []byte, baseOff int64, sourceKind string, emit func(indicatorHit) error) error {
	isMacVM := sourceKind == "macos_sleepimage" || sourceKind == "macos_swapfile"
	for _, magic := range [][]byte{dmgMagicV2, dmgMagicV1} {
		off := 0
		for off <= len(buf)-len(magic) {
			idx := bytes.Index(buf[off:], magic)
			if idx < 0 {
				break
			}
			pos := off + idx
			absOff := baseOff + int64(pos)
			// Require 512-byte sector/page alignment on Windows pagefiles to avoid
			// random collisions, while allowing any offset in macOS sleepimage/swapfile.
			if isMacVM || absOff%512 == 0 {
				tag := string(magic)
				ver := "v2"
				if tag == "cdsaencr" {
					ver = "v1"
				}
				snip := fmt.Sprintf("macOS encrypted DMG header (%s, %s) at byte offset %d", tag, ver, absOff)
				if err := emit(indicatorHit{
					Kind:      "encrypted_dmg_header",
					RuleName:  "macos_encrypted_dmg_header",
					Indicator: tag,
					Snippet:   snip,
					Offset:    absOff,
				}); err != nil {
					return err
				}
			}
			off = pos + len(magic)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Bounded printable extraction & mandatory credential/token redaction
// ---------------------------------------------------------------------------

func isPrintableASCII(c byte) bool {
	return c >= 0x20 && c <= 0x7e
}

func extractPrintableLineASCII(buf []byte, pos, maxLen int) string {
	start := pos
	for start > 0 && pos-start < 64 && isPrintableASCII(buf[start-1]) {
		start--
	}
	end := pos
	for end < len(buf) && end-start < maxLen && isPrintableASCII(buf[end]) {
		end++
	}
	return strings.TrimSpace(string(buf[start:end]))
}

func extractPrintableLineWide(buf []byte, pos, maxLen int) string {
	start := pos
	for start >= 2 && (pos-start)/2 < 64 && buf[start-1] == 0 && isPrintableASCII(buf[start-2]) {
		start -= 2
	}
	end := pos
	for end+1 < len(buf) && (end-start)/2 < maxLen && buf[end+1] == 0 && isPrintableASCII(buf[end]) {
		end += 2
	}
	n := (end - start) / 2
	if n <= 0 {
		return ""
	}
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.LittleEndian.Uint16(buf[start+i*2 : start+i*2+2])
	}
	return strings.TrimSpace(string(utf16.Decode(u16)))
}

func extractURLASCII(buf []byte, pos, maxLen int) string {
	start := pos
	// Include leading http:// or https:// if immediately preceding.
	if start >= 8 && strings.EqualFold(string(buf[start-8:start]), "https://") {
		start -= 8
	} else if start >= 7 && strings.EqualFold(string(buf[start-7:start]), "http://") {
		start -= 7
	}
	end := pos
	for end < len(buf) && end-start < maxLen {
		c := buf[end]
		if !isPrintableASCII(c) || c == ' ' || c == '"' || c == '\'' || c == '<' || c == '>' || c == ')' || c == '}' {
			break
		}
		end++
	}
	return string(buf[start:end])
}

func extractFirstURLOrFallback(line, fallback string) string {
	for _, tok := range strings.Fields(line) {
		low := strings.ToLower(tok)
		if strings.Contains(low, strings.ToLower(fallback)) {
			return strings.Trim(tok, `"'()<>`)
		}
	}
	return fallback
}

func extractContextSnippet(buf []byte, pos, matchLen int, wide bool) string {
	step := 1
	if wide {
		step = 2
	}
	lead := 40
	start := pos
	for back := 0; back < lead && start >= step; back++ {
		prev := start - step
		if wide && buf[prev+1] != 0 {
			break
		}
		if !isPrintableASCII(buf[prev]) {
			break
		}
		start = prev
	}
	var out strings.Builder
	for i := start; i < len(buf) && out.Len() < maxSnippetLen; i += step {
		if wide && i+1 >= len(buf) {
			break
		}
		c := buf[i]
		if wide && buf[i+1] != 0 {
			if i >= pos+matchLen {
				break
			}
			out.WriteByte('.')
			continue
		}
		if isPrintableASCII(c) {
			out.WriteByte(c)
		} else {
			if i >= pos+matchLen {
				break
			}
			out.WriteByte('.')
		}
	}
	return strings.TrimSpace(out.String())
}

var (
	reBearerToken = regexp.MustCompile(`(?i)(\bBearer\s+)[A-Za-z0-9\-._~+/=]{8,}`)
	reAuthHeader  = regexp.MustCompile(`(?i)(\bAuthorization:\s*(?:Basic|Token|Bearer|Digest)\s+)[^\s;,"']+`)
	reJWT         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reAWSKey      = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reJSONSecret  = regexp.MustCompile(`(?i)("(?:AccessKeyId|SecretAccessKey|SecurityToken|SessionToken|Token|access_token|id_token|refresh_token|client_secret|password|passwd|api_key|apikey)"\s*:\s*")[^"]+(")`)
	reKVSecret    = regexp.MustCompile(`(?i)(\b(?:access_token|id_token|refresh_token|security_token|session_token|token|secret|api_key|apikey|client_secret|password|passwd|pwd)\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s&;,"')]+)`)
	reLongHex     = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
)

// redactText applies cmdsem.Redact plus Bearer/JWT/cloud-token/hex redaction
// so no raw credentials, password values, cloud tokens, or hashes persist in
// emitted events or raw evidence.
func redactText(s string) string {
	s = cmdsem.Redact(s)
	s = reBearerToken.ReplaceAllString(s, "${1}<redacted>")
	s = reAuthHeader.ReplaceAllString(s, "${1}<redacted>")
	s = reJWT.ReplaceAllString(s, "<redacted_jwt>")
	s = reAWSKey.ReplaceAllString(s, "<redacted_aws_key>")
	s = reJSONSecret.ReplaceAllString(s, "${1}<redacted>${2}")
	s = reKVSecret.ReplaceAllString(s, "${1}<redacted>")
	s = reLongHex.ReplaceAllString(s, "<redacted_hex>")
	return s
}

func clip(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
