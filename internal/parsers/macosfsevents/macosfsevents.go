// Package macosfsevents parses native macOS FSEvents journal files stored under
// /.fseventsd/ (versions 1SLD and 2SLD), in both gzip-compressed (including
// concatenated multi-member gzip streams) and uncompressed binary forms.
//
// # Forensic and streaming invariants
//
//   - FSEvents records carry monotonic volume-scoped event_id counters rather
//     than wall-clock timestamps. Every emitted event carries a zero Timestamp
//     (counted in ParseCoverage.Undated) and an explicit claim_note; filesystem
//     mtimes are never fabricated as event times.
//   - ParseStream runs in bounded memory with strict caps on decompressed input
//     (512 MiB), per-page size (64 MiB), total emitted events (1,000,000), and
//     batch emission (256 events or 1 MiB per sink call), preserving exact
//     ParseCoverage and 1:1 Event/RawEvidence invariants.
package macosfsevents

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName              = "macosfsevents@1"
	provider                = "macOS FSEvents"
	artifactMacOSFSEvents   = "macos_fsevents"
	eventMacOSFSEventsEntry = "macos_fsevents_entry"

	defaultMaxDecompressedBytes int64  = 512 << 20 // 512 MiB
	defaultMaxEvents                   = 1_000_000
	maxPageSize                 uint32 = 64 << 20 // 64 MiB
	pageHeaderSize                     = 12
	streamBatchEvents                  = 256
	streamBatchBytes                   = 1 << 20 // 1 MiB
	sniffDecompressBytes               = 8 << 10 // 8 KiB
	maxPathBytes                       = 32 << 10

	sig1SLD = "1SLD"
	sig2SLD = "2SLD"

	claimNote = "macOS FSEvents journal record carries a monotonic volume event_id without a wall-clock timestamp; ordering is relative to the FSEvents stream and does not establish an actor or UTC time."
)

// Apple FSEvents bitmask flags.
const (
	flagFolderEvent          uint32 = 0x00000001
	flagMount                uint32 = 0x00000002
	flagUnmount              uint32 = 0x00000004
	flagEndOfTransaction     uint32 = 0x00000020
	flagLastHardLinkRemoved  uint32 = 0x00000040
	flagHardLink             uint32 = 0x00000080
	flagSymbolicLink         uint32 = 0x00000400
	flagFileEvent            uint32 = 0x00000800
	flagPermissionChange     uint32 = 0x00001000
	flagExtendedAttrModified uint32 = 0x00002000
	flagExtendedAttrRemoved  uint32 = 0x00004000
	flagDocumentRevisioning  uint32 = 0x00008000
	flagItemCloned           uint32 = 0x00010000
	flagCreated              uint32 = 0x00100000
	flagRemoved              uint32 = 0x00200000
	flagInodeMetaMod         uint32 = 0x00400000
	flagRenamed              uint32 = 0x00800000
	flagModified             uint32 = 0x01000000
	flagExchange             uint32 = 0x02000000
	flagFinderInfoMod        uint32 = 0x04000000
	flagFolderCreated        uint32 = 0x08000000
	flagIsFile               uint32 = 0x10000000
	flagIsDir                uint32 = 0x20000000
	flagIsSymLink            uint32 = 0x40000000
	flagHidden               uint32 = 0x80000000
)

type flagDef struct {
	mask uint32
	name string
}

var flagDefs = []flagDef{
	{flagFolderEvent, "FolderEvent"},
	{flagMount, "Mount"},
	{flagUnmount, "Unmount"},
	{flagEndOfTransaction, "EndOfTransaction"},
	{flagLastHardLinkRemoved, "LastHardLinkRemoved"},
	{flagHardLink, "HardLink"},
	{flagSymbolicLink, "SymbolicLink"},
	{flagFileEvent, "FileEvent"},
	{flagPermissionChange, "PermissionChange"},
	{flagExtendedAttrModified, "ExtendedAttrModified"},
	{flagExtendedAttrRemoved, "ExtendedAttrRemoved"},
	{flagDocumentRevisioning, "DocumentRevisioning"},
	{flagItemCloned, "ItemCloned"},
	{flagCreated, "Created"},
	{flagRemoved, "Removed"},
	{flagInodeMetaMod, "InodeMetaMod"},
	{flagRenamed, "Renamed"},
	{flagModified, "Modified"},
	{flagExchange, "Exchange"},
	{flagFinderInfoMod, "FinderInfoMod"},
	{flagFolderCreated, "FolderCreated"},
	{flagIsFile, "IsFile"},
	{flagIsDir, "IsDir"},
	{flagIsSymLink, "IsSymLink"},
	{flagHidden, "Hidden"},
}

var (
	// ErrInvalidFSEvents indicates the stream does not hold valid 1SLD/2SLD pages.
	ErrInvalidFSEvents = errors.New("macosfsevents: invalid FSEvents page structure")

	// ErrDecompressedLimit indicates decompressed stream size exceeded the safety limit.
	ErrDecompressedLimit = errors.New("macosfsevents: decompressed stream exceeds maximum size")

	// ErrEventLimit indicates emitted records reached the safety event cap.
	ErrEventLimit = errors.New("macosfsevents: event limit exceeded")
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, parsers.ContentConfirmer, and parsers.StreamingParser
// for native macOS FSEvents 1SLD/2SLD journal files.
type Parser struct {
	maxEvents            int
	maxDecompressedBytes int64
}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.StreamingParser  = Parser{}
)

// New returns a new macosfsevents@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactMacOSFSEvents }

// Detect matches files directly inside a .fseventsd/ directory (case-insensitive)
// whose basename is not fseventsd-uuid, not no_log, and does not start with "._".
func (Parser) Detect(relPath string) bool {
	s := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	if s == "" || strings.HasSuffix(s, "/") {
		return false
	}
	norm := strings.ToLower(strings.TrimLeft(s, "/"))
	if norm == "" {
		return false
	}
	p := "/" + norm
	dir := path.Dir(p)
	base := path.Base(p)

	parent := path.Base(dir)
	if parent != ".fseventsd" && parent != "fseventsd" && parent != "fsevents" {
		return false
	}
	if base == "" || base == "." || base == ".." {
		return false
	}
	if base == "fseventsd-uuid" || base == "no_log" || strings.HasPrefix(base, "._") {
		return false
	}
	return true
}

// DetectContent inspects either uncompressed bytes or up to 8 KiB of
// gzip-decompressed bytes for the exact 4-byte FSEvents page signature ("1SLD"
// or "2SLD") at offset 0 and a sane page_size (>= 12 and <= 64 MiB) when at
// least 12 bytes are available.
func (Parser) DetectContent(header []byte) bool {
	if len(header) < 4 {
		return false
	}
	sample := header
	if isGzipMagic(header) {
		gz, err := gzip.NewReader(bytes.NewReader(header))
		if err != nil {
			return false
		}
		defer gz.Close()

		// Discovery passes up to SniffLength (512) bytes, so a valid gzip
		// prefix frequently ends with io.ErrUnexpectedEOF after yielding
		// enough decompressed header bytes to verify the FSEvents signature.
		buf := make([]byte, sniffDecompressBytes)
		n, rerr := io.ReadFull(gz, buf)
		if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
			if n < 4 {
				return false
			}
		}
		sample = buf[:n]
	}
	return hasValidPageHeader(sample)
}

// ConfirmContent confirms a path-based match against the file header bytes.
func (p Parser) ConfirmContent(header []byte) bool {
	return p.DetectContent(header)
}

// Parse parses an FSEvents file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses an FSEvents file and collects all normalized events.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		out.Events = append(out.Events, batch.Events...)
		out.Raw = append(out.Raw, batch.Raw...)
		return nil
	})
	out.Coverage = cov
	if err != nil {
		return parsers.ParseResult{Coverage: cov}, err
	}
	return out, nil
}

// limitCheckReader bounds decompressed stream bytes strictly to limit.
type limitCheckReader struct {
	r        io.Reader
	read     int64
	limit    int64
	exceeded bool
}

func (l *limitCheckReader) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, ErrDecompressedLimit
	}
	rem := l.limit - l.read + 1
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		l.exceeded = true
		return 0, ErrDecompressedLimit
	}
	return n, err
}

// ParseStream streams macOS FSEvents 1SLD/2SLD records from uncompressed or
// single/multi-member gzip files in bounded memory.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	if err := ctx.Err(); err != nil {
		return &model.ParseCoverage{}, err
	}

	st, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	cov := &model.ParseCoverage{}
	if st.Size() == 0 {
		return cov, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	maxEv := p.maxEvents
	if maxEv <= 0 {
		maxEv = defaultMaxEvents
	}
	maxBytes := p.maxDecompressedBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxDecompressedBytes
	}

	sourceFile := resolveEvidencePath(absPath, pc.EvidencePath)

	fileReader := bufio.NewReaderSize(f, 64<<10)
	magic, peekErr := fileReader.Peek(2)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, bufio.ErrBufferFull) {
		return cov, peekErr
	}

	var src io.Reader = fileReader
	if isGzipMagic(magic) {
		gz, gzErr := gzip.NewReader(fileReader)
		if gzErr != nil {
			cov.ChunksFailed++
			return cov, fmt.Errorf("%w: gzip open: %v", ErrInvalidFSEvents, gzErr)
		}
		// Explicitly enable concatenated gzip streams (common in .fseventsd logs).
		gz.Multistream(true)
		defer gz.Close()
		src = gz
	}

	lr := &limitCheckReader{r: src, limit: maxBytes}
	br := bufio.NewReaderSize(lr, 64<<10)

	var batch parsers.ParseResult
	batch.Events = make([]model.Event, 0, streamBatchEvents)
	batch.Raw = make([]model.RawEvidence, 0, streamBatchEvents)
	batchBytes := 0

	flush := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		out := parsers.ParseResult{
			Events: batch.Events,
			Raw:    batch.Raw,
		}
		if err := sink(out); err != nil {
			return err
		}
		batch.Events = make([]model.Event, 0, streamBatchEvents)
		batch.Raw = make([]model.RawEvidence, 0, streamBatchEvents)
		batchBytes = 0
		return nil
	}

	var hdr [pageHeaderSize]byte
	pageIdx := 0

	for {
		if err := ctx.Err(); err != nil {
			return cov, err
		}

		n, rerr := io.ReadFull(br, hdr[:])
		if errors.Is(rerr, io.EOF) && n == 0 {
			break
		}
		if rerr != nil {
			if lr.exceeded || errors.Is(rerr, ErrDecompressedLimit) {
				cov.LimitReached = true
				cov.Notes = append(cov.Notes, fmt.Sprintf("fsevents decompressed size limit (%d bytes) reached", maxBytes))
				if ferr := flush(); ferr != nil {
					return cov, ferr
				}
				return cov, ErrDecompressedLimit
			}
			cov.ChunksFailed++
			return cov, fmt.Errorf("%w: reading page %d header: %v", ErrInvalidFSEvents, pageIdx+1, rerr)
		}

		sig := string(hdr[0:4])
		if sig != sig1SLD && sig != sig2SLD {
			cov.ChunksFailed++
			return cov, fmt.Errorf("%w: page %d unexpected signature %q", ErrInvalidFSEvents, pageIdx+1, sig)
		}
		pageSize := binary.LittleEndian.Uint32(hdr[8:12])
		if pageSize < pageHeaderSize || pageSize > maxPageSize {
			cov.ChunksFailed++
			return cov, fmt.Errorf("%w: page %d invalid page_size %d", ErrInvalidFSEvents, pageIdx+1, pageSize)
		}

		bodySize := int(pageSize) - pageHeaderSize
		body := make([]byte, bodySize)
		if bodySize > 0 {
			if _, berr := io.ReadFull(br, body); berr != nil {
				if lr.exceeded || errors.Is(berr, ErrDecompressedLimit) {
					cov.LimitReached = true
					cov.Notes = append(cov.Notes, fmt.Sprintf("fsevents decompressed size limit (%d bytes) reached", maxBytes))
					if ferr := flush(); ferr != nil {
						return cov, ferr
					}
					return cov, ErrDecompressedLimit
				}
				cov.ChunksFailed++
				return cov, fmt.Errorf("%w: reading page %d body (%d bytes): %v", ErrInvalidFSEvents, pageIdx+1, bodySize, berr)
			}
		}

		pageIdx++
		cov.ChunksRead++

		trailerLen := 12 // event_id (8) + flags (4)
		isV2 := sig == sig2SLD
		if isV2 {
			trailerLen = 20 // event_id (8) + flags (4) + node_id (8)
		}

		off := 0
		recIdx := 0
		for off < len(body) {
			if err := ctx.Err(); err != nil {
				return cov, err
			}

			nulRel := bytes.IndexByte(body[off:], 0)
			if nulRel < 0 {
				cov.RecordsRead++
				cov.Unmapped++
				cov.RecordsFailed++
				cov.Notes = appendNoteOnce(cov.Notes, fmt.Sprintf("page %d contained unterminated trailing bytes at offset %d", pageIdx, pageHeaderSize+off))
				break
			}
			recLen := nulRel + 1 + trailerLen
			if off+recLen > len(body) {
				cov.RecordsRead++
				cov.Unmapped++
				cov.RecordsFailed++
				cov.Notes = appendNoteOnce(cov.Notes, fmt.Sprintf("page %d contained truncated record at offset %d", pageIdx, pageHeaderSize+off))
				break
			}

			if cov.Mapped >= maxEv {
				cov.LimitReached = true
				cov.Notes = appendNoteOnce(cov.Notes, fmt.Sprintf("fsevents event limit (%d) reached; remaining records omitted", maxEv))
				if ferr := flush(); ferr != nil {
					return cov, ferr
				}
				return cov, ErrEventLimit
			}

			recIdx++
			cov.RecordsRead++

			rawPathBytes := body[off : off+nulRel]
			if len(rawPathBytes) > maxPathBytes {
				rawPathBytes = rawPathBytes[:maxPathBytes]
			}
			normPath := normalizeFSEventsPath(rawPathBytes)

			pos := off + nulRel + 1
			eventID := binary.LittleEndian.Uint64(body[pos : pos+8])
			flags := binary.LittleEndian.Uint32(body[pos+8 : pos+12])
			var nodeID uint64
			if isV2 {
				nodeID = binary.LittleEndian.Uint64(body[pos+12 : pos+20])
			}
			off += recLen

			ev, raw, estBytes := buildFSEventsRecord(sourceFile, pageIdx, recIdx, sig, isV2, normPath, eventID, flags, nodeID)

			batch.Events = append(batch.Events, ev)
			batch.Raw = append(batch.Raw, raw)
			batchBytes += estBytes
			cov.Mapped++
			cov.Undated++

			if len(batch.Events) >= streamBatchEvents || batchBytes >= streamBatchBytes {
				if ferr := flush(); ferr != nil {
					return cov, ferr
				}
			}
		}
	}

	if err := flush(); err != nil {
		return cov, err
	}
	return cov, nil
}

func buildFSEventsRecord(
	sourceFile string,
	pageIdx, recIdx int,
	version string,
	isV2 bool,
	normPath string,
	eventID uint64,
	flags uint32,
	nodeID uint64,
) (model.Event, model.RawEvidence, int) {
	decodedFlags := decodeFlags(flags)
	flagsCSV := strings.Join(decodedFlags, ",")
	eventIDDec := strconv.FormatUint(eventID, 10)
	eventIDHex := fmt.Sprintf("0x%016x", eventID)
	flagsHex := fmt.Sprintf("0x%08x", flags)

	isCreated := flags&(flagCreated|flagFolderCreated) != 0
	isRemoved := flags&flagRemoved != 0
	isRenamed := flags&flagRenamed != 0
	isModified := flags&(flagModified|flagInodeMetaMod|flagExtendedAttrModified) != 0
	isFile := flags&(flagFileEvent|flagIsFile) != 0
	isDir := flags&(flagFolderEvent|flagIsDir|flagFolderCreated) != 0

	extra := map[string]string{
		"fsevents_version": version,
		"event_id":         eventIDDec,
		"event_id_hex":     eventIDHex,
		"path":             normPath,
		"flags_hex":        flagsHex,
		"flags":            flagsCSV,
		"is_created":       strconv.FormatBool(isCreated),
		"is_removed":       strconv.FormatBool(isRemoved),
		"is_renamed":       strconv.FormatBool(isRenamed),
		"is_modified":      strconv.FormatBool(isModified),
		"is_file":          strconv.FormatBool(isFile),
		"is_dir":           strconv.FormatBool(isDir),
		"claim_note":       claimNote,
	}
	if isV2 {
		extra["node_id"] = strconv.FormatUint(nodeID, 10)
	}

	ref := fmt.Sprintf("page:%d:record:%d:eid:%s", pageIdx, recIdx, eventIDDec)
	ev := model.Event{
		Timestamp:       time.Time{},
		EventType:       eventMacOSFSEventsEntry,
		Provider:        provider,
		FilePath:        normPath,
		ArtifactType:    artifactMacOSFSEvents,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"source_file":      sourceFile,
		"page":             pageIdx,
		"record":           recIdx,
		"fsevents_version": version,
		"event_id":         eventID,
		"event_id_hex":     eventIDHex,
		"path":             normPath,
		"flags_hex":        flagsHex,
		"flags":            decodedFlags,
		"is_created":       isCreated,
		"is_removed":       isRemoved,
		"is_renamed":       isRenamed,
		"is_modified":      isModified,
		"is_file":          isFile,
		"is_dir":           isDir,
	}
	if isV2 {
		rawObj["node_id"] = nodeID
	}
	rawBytes, _ := json.Marshal(rawObj)
	rawStr := string(rawBytes)

	rawEv := model.RawEvidence{
		SourceReference: ref,
		Raw:             rawStr,
	}
	estBytes := len(rawStr) + len(normPath)*2 + 384
	return ev, rawEv, estBytes
}

func decodeFlags(flags uint32) []string {
	if flags == 0 {
		return nil
	}
	out := make([]string, 0, 6)
	for _, fd := range flagDefs {
		if flags&fd.mask != 0 {
			out = append(out, fd.name)
		}
	}
	return out
}

func normalizeFSEventsPath(raw []byte) string {
	s := string(raw)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return s
}

func hasValidPageHeader(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	sig := string(b[0:4])
	if sig != sig1SLD && sig != sig2SLD {
		return false
	}
	if len(b) >= pageHeaderSize {
		pageSize := binary.LittleEndian.Uint32(b[8:12])
		if pageSize < pageHeaderSize || pageSize > maxPageSize {
			return false
		}
	}
	return true
}

func isGzipMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func resolveEvidencePath(absPath, evidencePath string) string {
	if ep := strings.TrimSpace(evidencePath); ep != "" {
		return strings.ReplaceAll(ep, `\`, "/")
	}
	return filepath.ToSlash(absPath)
}

func appendNoteOnce(notes []string, msg string) []string {
	if len(notes) >= 25 {
		return notes
	}
	for _, n := range notes {
		if n == msg {
			return notes
		}
	}
	return append(notes, msg)
}
