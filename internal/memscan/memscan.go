// Package memscan reads a raw memory image without symbols, a page table
// walk, or any knowledge of the operating system's structures, and reports
// what is visibly present in the bytes: string indicators, plausible command
// lines, carved Windows Event Log records, and PE headers.
//
// # What a hit means
//
// Everything this package emits is a statement about the image AT THE MOMENT
// OF ACQUISITION. A URL in a heap page was in memory when the image was
// taken; it is not evidence that anything contacted it, and a command line
// fragment is not evidence that the command ran. That distinction is carried
// on the events themselves (Extra["claim_scope"]) so no downstream renderer
// can silently upgrade it.
//
// # What it reads
//
// The caller supplies extents -- the byte ranges that hold data rather than
// zero filling -- and the scanner reads ONLY those, in windows of ChunkSize
// plus a read-ahead Overlap so a string or a 64 KiB event-log chunk that
// straddles a window boundary is still read whole. On a 4.4 TB image whose
// first ~9.4 GiB holds data, the other 4.39 TB is never touched: Skipped
// counts it and the coverage event says "partial" rather than "complete".
//
// # False positives
//
// Memory is full of text that looks like an indicator and of bytes that look
// like a header. Every detector here is deliberately conservative:
//
//   - a domain needs a label ending in a known public suffix, so
//     "kernel32.dll" and "host.local" are not hostnames;
//   - an IPv4 address needs four valid octets, so "999.1.2.3" is not one;
//   - a command fragment needs a named binary AND a switch or argument that
//     makes the line a command, so "the powershell is a shell" is not one;
//   - a PE header needs a coherent COFF/optional header, not just "MZ";
//   - a carved EVTX chunk needs a matching chunk CRC before a single record
//     is believed.
//
// Where a detector cannot be sure, it stays quiet and (where it matters)
// records the omission in the report notes.
package memscan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

// Name is this scanner's identity, both as the memory.NativeScanner name and
// as the parser recorded on every event it emits.
const Name = "memscan@1"

// Event types. These strings are part of the cross-package contract; the
// model package does not yet declare them (that file is owned elsewhere), so
// they are declared here and must not be changed.
const (
	// EventImageCoverage is one summary per scan: what was read, what was
	// skipped, and what the scanner could not do. It is the event that makes
	// "complete" impossible to claim when bytes were never read.
	EventImageCoverage = "memory_image_coverage"
	// EventStringIndicator is one URL, domain, IPv4 address or email address,
	// deduplicated by (kind, indicator).
	EventStringIndicator = "memory_string_indicator"
	// EventCommandFragment is one plausible command line found in memory.
	EventCommandFragment = "memory_command_fragment"
	// EventEVTXRecord is one record carved out of a Windows Event Log chunk
	// that was resident in memory.
	EventEVTXRecord = "memory_evtx_record"
	// EventPEHeader is one PE image header found in memory.
	EventPEHeader = "memory_pe_header"
	// EventYaraMatch is one deduplicated YARA-lite byte-signature match found in memory.
	EventYaraMatch = "memory_yara_match"
	// EventPoolTagArtifact is a symbol-free carved Windows kernel pool-tag
	// structure (TcpE/TcpL network endpoint or Proc/Pro\xE3 EPROCESS stub).
	EventPoolTagArtifact = "memory_pooltag_artifact"
)

const (
	defaultChunkSize  = 16 << 20 // 16 MiB per read window
	defaultOverlap    = 64 << 10 // one EVTX chunk, so a straddling chunk is whole
	defaultMaxPerKind = 50_000
	defaultMaxPE      = 20_000

	maxTokenLen      = 512
	maxContext       = 200
	contextLead      = 60
	maxCommandLen    = 1024
	maxCommandScan   = 4096
	maxEncodedLen    = 16 << 10
	maxDecodedBytes  = 4096
	maxSampleOffsets = 20

	evtxChunkSize = 65536
	evtxFileHdr   = 4096
)

// Span is one byte range of the image that holds data. It mirrors
// memory.Extent so this package can be tested before that contract lands.
type Span struct{ Off, Len int64 }

// EmitFn receives every event. Returning an error stops the scan and is
// returned to the caller unchanged.
type EmitFn func(model.Event) error

// Report is what one scan managed to do. It mirrors memory.NativeReport.
type Report struct {
	Scanner    string
	Scanned    int64 // bytes actually read from the image
	Skipped    int64 // bytes not read: outside the extents, or unreadable
	ReadErrors int
	Counts     map[string]int  // per event_type
	Capped     map[string]bool // true when a per-type ceiling was reached
	Notes      []string
}

// Options configures a Scanner. The zero value is the production default.
type Options struct {
	// Snapshot is when the image was acquired, if the caller knows it. When
	// it is zero every event is emitted undated (Timestamp zero), which is
	// the model's existing undated mechanism. It is never guessed: a
	// remembered or invented time would be fabricated evidence.
	Snapshot time.Time

	ChunkSize int // read window; 0 uses 16 MiB
	Overlap   int // read-ahead; 0 uses 64 KiB, negative means none

	MaxIndicatorsPerKind int // distinct indicators per kind; 0 uses 50,000
	MaxCommandFragments  int // distinct command lines; 0 uses 50,000
	MaxEVTXRecords       int // carved records; 0 uses 50,000
	MaxPEHeaders         int // PE headers; 0 uses 20,000
	MaxYaraMatches       int // distinct YARA-lite rules; 0 uses 1,024

	// YaraLiteRules overrides the built-in YARA-lite rule set when non-nil.
	// Nil uses DefaultYaraLiteRules().
	YaraLiteRules []YaraLiteRule
	// ExtraYaraLiteRules appends additional custom rules to the active rule set.
	ExtraYaraLiteRules []YaraLiteRule
	// DisableYaraLite disables the YARA-lite signature pass completely.
	DisableYaraLite bool

	// MaxDeepCarvePerKind caps each deep-carving artifact kind (RAT configs,
	// Discord messages, scripts, credentials); 0 uses 512.
	MaxDeepCarvePerKind int
	// DisableDeepCarve disables the deep-carving pass completely.
	DisableDeepCarve bool
}

func (o Options) withDefaults() Options {
	if o.ChunkSize <= 0 {
		o.ChunkSize = defaultChunkSize
	}
	if o.Overlap == 0 {
		o.Overlap = defaultOverlap
	}
	if o.Overlap < 0 {
		o.Overlap = 0
	}
	if o.MaxIndicatorsPerKind <= 0 {
		o.MaxIndicatorsPerKind = defaultMaxPerKind
	}
	if o.MaxCommandFragments <= 0 {
		o.MaxCommandFragments = defaultMaxPerKind
	}
	if o.MaxEVTXRecords <= 0 {
		o.MaxEVTXRecords = defaultMaxPerKind
	}
	if o.MaxPEHeaders <= 0 {
		o.MaxPEHeaders = defaultMaxPE
	}
	if o.MaxYaraMatches <= 0 {
		o.MaxYaraMatches = defaultMaxYaraMatches
	}
	if o.MaxDeepCarvePerKind <= 0 {
		o.MaxDeepCarvePerKind = defaultMaxDeepCarvePerKind
	}
	return o
}

// Scanner is the native memory scanner.
type Scanner struct {
	opts      Options
	yaraRules []compiledYaraRule
}

// New returns a scanner with the given options; the zero Options is the
// production default.
func New(opts Options) *Scanner {
	o := opts.withDefaults()
	var compiled []compiledYaraRule
	if !o.DisableYaraLite {
		var rules []YaraLiteRule
		if o.YaraLiteRules != nil {
			rules = append(rules, o.YaraLiteRules...)
		} else {
			rules = append(rules, DefaultYaraLiteRules()...)
		}
		if len(o.ExtraYaraLiteRules) > 0 {
			rules = append(rules, o.ExtraYaraLiteRules...)
		}
		compiled = compileYaraLiteRules(rules)
	}
	return &Scanner{opts: o, yaraRules: compiled}
}

// Name implements the native scanner contract.
func (s *Scanner) Name() string { return Name }

// scanState carries everything one Scan accumulates.
type scanState struct {
	ctx      context.Context
	emit     EmitFn
	rep      *Report
	opts     Options
	snapshot time.Time

	inds      map[string]*indicator
	indByKind map[string][]*indicator
	indCapped map[string]bool
	cmds      map[string]*command
	cmdOrder  []*command

	// comh holds the distinct COM CLSID shell records of the whole scan and
	// windowCOMs the keys of the window being read, so a command fragment
	// recorded in that window can be labelled with the key beside it.
	comh       map[string]*comHijackHit
	comhOrder  []*comHijackHit
	windowCOMs []comHijackRef

	yaraRules   []compiledYaraRule
	yaraMatches map[string]*yaraMatch
	yaraOrder   []*yaraMatch

	poolHits   map[string]*poolTagHit
	poolOrder  []*poolTagHit
	poolCapped bool

	kuser       kuserInfo
	linuxBanner string

	deep deepCarveState

	evtxCRCok      int
	evtxCRCFailed  int
	evtxChunksSeen int
	// evtxUnusable counts carved records that were dropped because their
	// System block did not decode into coherent text (see
	// evtxRecordIdentityUsable). It is reported on the coverage event, not
	// only in the notes, so a reader of the numbers sees the loss.
	evtxUnusable int
	peCount      int
	ipv4Skipped  int64

	containerPath   string
	containerBroken bool
	notes           map[string]bool
	emitErr         error
}

// ScanImage scans img, whose size is size, reading only spans, and emits
// events through emit.
func (s *Scanner) ScanImage(ctx context.Context, img io.ReaderAt, size int64, spans []Span, emit EmitFn) (Report, error) {
	rep := Report{Scanner: Name, Counts: map[string]int{}, Capped: map[string]bool{}}
	if ctx == nil {
		ctx = context.Background()
	}
	if emit == nil {
		return rep, errors.New("memscan: nil emit function")
	}
	if img == nil {
		return rep, errors.New("memscan: nil image reader")
	}
	if size < 0 {
		size = 0
	}
	st := &scanState{
		ctx:         ctx,
		emit:        emit,
		rep:         &rep,
		opts:        s.opts,
		snapshot:    s.opts.Snapshot,
		inds:        map[string]*indicator{},
		indByKind:   map[string][]*indicator{},
		indCapped:   map[string]bool{},
		cmds:        map[string]*command{},
		comh:        map[string]*comHijackHit{},
		yaraRules:   s.yaraRules,
		yaraMatches: map[string]*yaraMatch{},
		poolHits:    map[string]*poolTagHit{},
		deep:        newDeepCarveState(s.opts.MaxDeepCarvePerKind),
		notes:       map[string]bool{},
	}
	chunk, overlap := s.opts.ChunkSize, s.opts.Overlap
	extents, notes := normalizeSpans(spans, size)
	for _, n := range notes {
		st.note(n)
	}
	st.note(fmt.Sprintf("extents: %d supplied, %d scanned after merging", len(spans), len(extents)))
	if len(extents) == 0 {
		st.note("no usable extent was supplied, so no byte of the image was read; the scan establishes nothing")
	}
	if overlap > 0 && overlap < evtxChunkSize {
		// A 64 KiB chunk that straddles a window boundary needs a full chunk
		// of read-ahead to be seen whole. Say so rather than let carving look
		// complete when it cannot be.
		st.note(fmt.Sprintf("EVTX carving is incomplete with an overlap of %d bytes: a 64 KiB chunk straddling a window boundary cannot be read whole, so such chunks are not carved", overlap))
	}

	start := time.Now()
	buf := make([]byte, chunk+2*overlap)
	defer st.cleanup()

	for _, e := range extents {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		end := e.Off + e.Len
		for pos := e.Off; pos < end; {
			if err := ctx.Err(); err != nil {
				return rep, err
			}
			primary := int64(chunk)
			if rem := end - pos; rem < primary {
				primary = rem
			}
			// Read back before pos as well as ahead of it. The lookbehind is
			// what lets a token that starts exactly at pos be classified:
			// without it, such a token is an unowned boundary, claimed by
			// neither this window (start not in its range) nor the previous
			// one (start at its edge).
			behind := int64(overlap)
			if rem := pos - e.Off; behind > rem {
				behind = rem
			}
			start := pos - behind
			readLen := behind + primary
			if pos+primary < end {
				readLen += int64(overlap)
				if rem := end - start; rem < readLen {
					readLen = rem
				}
			}
			b := buf[:readLen]
			n, rerr := img.ReadAt(b, start)
			if rerr != nil && (behind > 0 || readLen > primary) {
				// The read straddled an unreadable region. Retry the owned
				// range on its own, so one bad page does not cost every
				// window that happened to read across it.
				n2, rerr2 := img.ReadAt(buf[:primary], pos)
				if n2 > 0 {
					b = buf[:n2]
					start, behind, n, rerr = pos, 0, n2, rerr2
				}
			}
			if n > len(b) { // a broken ReaderAt must not corrupt accounting
				n = len(b)
			}
			if rerr != nil {
				rep.ReadErrors++
			}
			if int64(n) <= behind {
				// Not even the owned range is available: nothing of this
				// window can be claimed, and its bytes are counted as
				// skipped rather than silently treated as zero.
				if rerr != nil {
					st.noteReadError(pos, primary)
				}
				pos += primary
				continue
			}
			if int64(n) > behind {
				b = b[:n]
				covered := int64(n) - behind
				if covered > primary {
					covered = primary
				}
				rep.Scanned += covered
				if !allZero(b) {
					st.scanWindow(b, int(behind), int(behind+covered), start)
					if st.emitErr != nil {
						return rep, st.emitErr
					}
				}
			}
			pos += primary
		}
	}

	if rep.Scanned > size {
		rep.Scanned = size
	}
	rep.Skipped = size - rep.Scanned
	elapsed := time.Since(start)

	if err := st.emitIndicators(); err != nil {
		return rep, err
	}
	if err := st.emitCommands(); err != nil {
		return rep, err
	}
	if err := st.emitCOMHijacks(); err != nil {
		return rep, err
	}
	if err := st.emitYaraMatches(); err != nil {
		return rep, err
	}
	if err := st.emitPoolTagArtifacts(); err != nil {
		return rep, err
	}
	if err := st.emitDeepCarveArtifacts(); err != nil {
		return rep, err
	}
	st.addScanNotes(elapsed)
	if err := st.emitCoverage(size, len(extents), len(spans), elapsed); err != nil {
		return rep, err
	}
	return rep, nil
}

// scanWindow runs every detector over one read window. lo and hi delimit the
// bytes this window OWNS (base+lo is the first owned byte); bytes outside
// [lo,hi) are the lookbehind and read-ahead that make boundary tokens and
// 64 KiB chunks whole, and are owned by a neighbouring window.
//
// Real memory dumps frequently contain sparse non-zero pages inside 4 MiB read
// windows. Splitting a window into coalesced non-zero page spans (retaining a
// safety margin at least as wide as the largest multi-token locality window and
// EVTX chunk size) avoids scanning megabytes of zero padding across dozens of
// YARA-Lite and token passes without altering any match or boundary ownership.
func (st *scanState) scanWindow(b []byte, lo, hi int, base int64) {
	const pageSize = 4096
	// Margin must cover EVTX chunks (64 KiB) and the largest configured YARA span.
	pad := evtxChunkSize
	for i := range st.yaraRules {
		if st.yaraRules[i].maxSpan > pad {
			pad = st.yaraRules[i].maxSpan
		}
	}
	// If the window is small enough that splitting saves nothing, scan directly.
	if len(b) <= 3*pad {
		st.scanSlice(b, lo, hi, base)
		return
	}

	// Build coalesced non-zero page runs [runStart, runEnd).
	runStart, runEnd := -1, -1
	flush := func(rs, re int) {
		if rs < 0 || re <= rs {
			return
		}
		subLo := lo - rs
		if subLo < 0 {
			subLo = 0
		}
		subHi := hi - rs
		if subHi > re-rs {
			subHi = re - rs
		}
		if subLo >= subHi {
			// Entire non-zero span sits outside this window's owned [lo, hi) range.
			return
		}
		st.scanSlice(b[rs:re], subLo, subHi, base+int64(rs))
	}

	for off := 0; off < len(b); off += pageSize {
		end := off + pageSize
		if end > len(b) {
			end = len(b)
		}
		if allZero(b[off:end]) {
			continue
		}
		s := off - pad
		if s < 0 {
			s = 0
		}
		e := end + pad
		if e > len(b) {
			e = len(b)
		}
		if runStart < 0 {
			runStart, runEnd = s, e
		} else if s <= runEnd {
			if e > runEnd {
				runEnd = e
			}
		} else {
			flush(runStart, runEnd)
			if st.emitErr != nil {
				return
			}
			runStart, runEnd = s, e
		}
	}
	flush(runStart, runEnd)
}

func (st *scanState) scanSlice(b []byte, lo, hi int, base int64) {
	st.scanCOMHijack(b, lo, hi, base)
	st.scanASCIITokens(b, lo, hi, base)
	st.scanWideTokens(b, lo, hi, base)
	st.scanEVTXChunks(b, lo, hi, base)
	st.scanPEHeaders(b, lo, hi, base)
	st.scanYaraLite(b, lo, hi, base)
	st.scanPoolTags(b, lo, hi, base)
	st.scanKUserSharedData(b, lo, hi, base)
	st.scanLinuxTriage(b, lo, hi, base)
	st.scanDeepCarve(b, lo, hi, base)
}

// ---------------------------------------------------------------------------
// Emission
// ---------------------------------------------------------------------------

// emitOne checks for cancellation, hands the event to the sink and counts it.
func (st *scanState) emitOne(e model.Event) error {
	if err := st.ctx.Err(); err != nil {
		return err
	}
	if e.Extra == nil {
		e.Extra = map[string]string{}
	}
	e.Extra["native_scanner"] = Name
	if err := st.emit(e); err != nil {
		return err
	}
	st.rep.Counts[e.EventType]++
	return nil
}

// fail records the first sink error raised by a detector that cannot return
// one directly (carving runs inside the window loop); ScanImage re-raises it.
func (st *scanState) fail(err error) {
	if err != nil && st.emitErr == nil {
		st.emitErr = err
	}
}

// modelEvent builds an event with the provenance every native memory event
// carries. Timestamp stays zero when the acquisition time is unknown, which
// is the model's existing undated mechanism.
func modelEvent(ts time.Time, eventType, sourceRef string, confidence float64) model.Event {
	return model.Event{
		Timestamp:       ts,
		EventType:       eventType,
		ArtifactType:    model.ArtifactMemoryAnalysis,
		Parser:          Name,
		Confidence:      confidence,
		SourceReference: sourceRef,
	}
}

func (st *scanState) baseExtra() map[string]string {
	extra := map[string]string{
		"timestamp_basis": "unknown",
		"timestamp_note":  "no acquisition or system time was known; the event is retained undated rather than given an invented time",
	}
	if !st.snapshot.IsZero() {
		extra["timestamp_basis"] = "memory_snapshot"
		delete(extra, "timestamp_note")
	}
	return extra
}

func (st *scanState) note(s string) {
	if st.notes[s] {
		return
	}
	st.notes[s] = true
	st.rep.Notes = append(st.rep.Notes, s)
}

// noteReadError records a failed read window once per contiguous region
// rather than once per 16 MiB, so the notes stay readable.
func (st *scanState) noteReadError(off, length int64) {
	st.note(fmt.Sprintf("read error at offset %d over %d bytes: the window could not be read and is counted in Skipped, not treated as zero data", off, length))
}

func (st *scanState) cleanup() {
	if st.containerPath != "" {
		removeFile(st.containerPath)
		st.containerPath = ""
	}
}

func (st *scanState) addScanNotes(elapsed time.Duration) {
	secs := elapsed.Seconds()
	if secs <= 0 {
		secs = 1e-9
	}
	st.note(fmt.Sprintf("scan throughput: %.1f MiB/s over %d bytes read in %.2fs", float64(st.rep.Scanned)/(1<<20)/secs, st.rep.Scanned, secs))
	st.note("bytes outside the supplied extents were not read; they are counted in Skipped and their absence is not evidence that nothing is there")
	st.note("a string or command line in memory proves it was present at acquisition, not that it was used or executed")
	st.note("carved EVTX records come from chunks whose CRC matched; a chunk that fails its CRC is counted and not emitted")
	if st.containerBroken {
		st.note("no writable temporary file was available, so carved chunks were counted but their records were not parsed")
	}
	if st.evtxChunksSeen > 0 {
		st.note(fmt.Sprintf("EVTX carving: %d chunks seen, %d with a valid CRC and parsed, %d with a CRC mismatch and not emitted", st.evtxChunksSeen, st.evtxCRCok, st.evtxCRCFailed))
	}
	if st.evtxUnusable > 0 {
		st.note(fmt.Sprintf("%d carved EVTX record(s) were not emitted because their channel or provider is not printable text; the chunk CRC covers only the chunk header, so the contents of those records cannot be claimed", st.evtxUnusable))
	}
	if st.ipv4Skipped > 0 {
		st.note(fmt.Sprintf("%d IPv4 addresses were skipped as non-routable placeholders (0.0.0.0, broadcast, multicast, reserved)", st.ipv4Skipped))
	}
	for kind := range st.indCapped {
		st.note(fmt.Sprintf("indicator cap reached for kind %q: at most %d distinct %s indicators are reported; further distinct ones in memory are not reported and occurrences of the reported ones may be undercounted",
			kind, st.opts.MaxIndicatorsPerKind, kind))
	}
	if st.rep.Capped[EventCommandFragment] {
		st.note(fmt.Sprintf("command fragment cap reached: at most %d distinct command lines are reported; further distinct ones in memory are not reported", st.opts.MaxCommandFragments))
	}
	if st.rep.Capped[EventCOMHijack] {
		st.note(fmt.Sprintf("COM CLSID shell record cap reached: at most %d distinct CLSID shell keys are reported; further ones in memory are not reported", maxCOMHijack))
	}
	if st.rep.Capped[EventEVTXRecord] {
		st.note(fmt.Sprintf("carved EVTX record cap reached: at most %d records are reported; further intact chunks are counted but their records are not emitted", st.opts.MaxEVTXRecords))
	}
	if st.rep.Capped[EventPEHeader] {
		st.note(fmt.Sprintf("PE header cap reached: at most %d header events are reported; further MZ/PE headers in memory are not reported", st.opts.MaxPEHeaders))
	}
	if st.rep.Capped[EventYaraMatch] {
		st.note(fmt.Sprintf("YARA-lite match cap reached: at most %d distinct YARA-lite rules are reported; further matched rules are not reported", st.opts.MaxYaraMatches))
	}
}

// ---------------------------------------------------------------------------
// Extent handling
// ---------------------------------------------------------------------------

// normalizeSpans validates, clamps, sorts and merges the caller's extents. It
// never mutates the caller's slice, and an extent that lies outside the image
// is dropped rather than trusted.
func normalizeSpans(spans []Span, size int64) ([]Span, []string) {
	var notes []string
	var dropped, clamped, negative int
	out := make([]Span, 0, len(spans))
	for _, s := range spans {
		off, n := s.Off, s.Len
		if n <= 0 {
			dropped++
			continue
		}
		if off < 0 {
			n += off // the range [-5,95) covers image bytes [0,95)
			off = 0
			negative++
			if n <= 0 {
				dropped++
				continue
			}
		}
		if off >= size {
			dropped++
			continue
		}
		if off+n > size {
			n = size - off
			clamped++
		}
		out = append(out, Span{Off: off, Len: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Off < out[j].Off })
	merged := out[:0]
	for _, s := range out {
		if len(merged) > 0 {
			last := &merged[len(merged)-1]
			if s.Off <= last.Off+last.Len { // touching or overlapping
				if end := s.Off + s.Len; end > last.Off+last.Len {
					last.Len = end - last.Off
				}
				continue
			}
		}
		merged = append(merged, s)
	}
	if dropped > 0 {
		notes = append(notes, fmt.Sprintf("%d extent(s) were unusable (empty, negative, or starting past the image) and were ignored", dropped))
	}
	if clamped > 0 {
		notes = append(notes, fmt.Sprintf("%d extent(s) extended past the end of the image and were clamped to it", clamped))
	}
	if negative > 0 {
		notes = append(notes, fmt.Sprintf("%d extent(s) started before the image and were clamped to offset 0", negative))
	}
	return merged, notes
}

// allZero reports whether every byte is zero. It is word-at-a-time because it
// runs over every window of a multi-gigabyte image.
func allZero(b []byte) bool {
	i := 0
	for ; i+8 <= len(b); i += 8 {
		if binary.LittleEndian.Uint64(b[i:]) != 0 {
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

// ---------------------------------------------------------------------------
// Coverage
// ---------------------------------------------------------------------------

func (st *scanState) emitCoverage(size int64, usedExtents, suppliedExtents int, elapsed time.Duration) error {
	secs := elapsed.Seconds()
	if secs <= 0 {
		secs = 1e-9
	}
	status := "complete"
	if st.rep.Skipped > 0 || st.rep.ReadErrors > 0 {
		status = "partial"
	}
	extra := st.baseExtra()
	extra["event_role"] = "coverage_summary"
	extra["coverage_status"] = status
	extra["image_bytes"] = strconv.FormatInt(size, 10)
	extra["scanned_bytes"] = strconv.FormatInt(st.rep.Scanned, 10)
	extra["skipped_bytes"] = strconv.FormatInt(st.rep.Skipped, 10)
	extra["read_errors"] = strconv.Itoa(st.rep.ReadErrors)
	extra["extents_supplied"] = strconv.Itoa(suppliedExtents)
	extra["extents_used"] = strconv.Itoa(usedExtents)
	extra["scan_seconds"] = strconv.FormatFloat(secs, 'f', 3, 64)
	extra["throughput_mib_s"] = strconv.FormatFloat(float64(st.rep.Scanned)/(1<<20)/secs, 'f', 1, 64)
	extra["evtx_chunks_crc_ok"] = strconv.Itoa(st.evtxCRCok)
	extra["evtx_chunks_crc_failed"] = strconv.Itoa(st.evtxCRCFailed)
	extra["evtx_records_unusable"] = strconv.Itoa(st.evtxUnusable)
	extra["pe_headers"] = strconv.Itoa(st.peCount)
	extra["indicator_events"] = strconv.Itoa(st.rep.Counts[EventStringIndicator])
	extra["command_fragments"] = strconv.Itoa(st.rep.Counts[EventCommandFragment])
	extra["com_hijack_records"] = strconv.Itoa(st.rep.Counts[EventCOMHijack])
	extra["evtx_records"] = strconv.Itoa(st.rep.Counts[EventEVTXRecord])
	extra["yara_matches"] = strconv.Itoa(st.rep.Counts[EventYaraMatch])
	extra["rat_configs"] = strconv.Itoa(st.rep.Counts[EventRATConfig])
	extra["discord_messages"] = strconv.Itoa(st.rep.Counts[EventDiscordMessage])
	extra["carved_scripts"] = strconv.Itoa(st.rep.Counts[EventCarvedScript])
	extra["carved_credentials"] = strconv.Itoa(st.rep.Counts[EventCarvedCredential])
	if st.kuser.found {
		extra["kuser_system_time_utc"] = st.kuser.systemTimeUTC.Format(time.RFC3339Nano)
		extra["kuser_shared_data_offset"] = fmt.Sprintf("0x%x", st.kuser.offset)
		extra["kuser_nt_version"] = fmt.Sprintf("%d.%d", st.kuser.ntMajorVersion, st.kuser.ntMinorVersion)
		if st.kuser.ntBuildNumber > 0 {
			extra["kuser_nt_build_number"] = strconv.FormatUint(uint64(st.kuser.ntBuildNumber), 10)
		}
		extra["kuser_tz_bias_minutes"] = strconv.FormatInt(st.kuser.tzBiasMinutes, 10)
	}
	if st.linuxBanner != "" {
		extra["linux_kernel_banner"] = clip(st.linuxBanner, 256)
	}
	extra["scan_note"] = "the scan covers the supplied extents only; partial means bytes were never read, not that they are empty"
	if len(st.rep.Notes) > 0 {
		extra["coverage_notes"] = clip(strings.Join(st.rep.Notes, " | "), 2000)
	}
	return st.emitOne(model.Event{
		Timestamp:       st.snapshot,
		EventType:       EventImageCoverage,
		ArtifactType:    model.ArtifactMemoryAnalysis,
		Parser:          Name,
		Confidence:      1.0,
		SourceReference: "memscan:coverage",
		Extra:           extra,
	})
}

// clip shortens s to at most n bytes on a rune boundary, marking the cut.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - 3
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func isRuneStart(c byte) bool { return c&0xc0 != 0x80 }
