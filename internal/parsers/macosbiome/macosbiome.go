// Package macosbiome parses native Apple Biome SEGB v1 and SEGB v2 binary
// stream files stored under /Users/<user>/Library/Biome/streams/ and
// /private/var/db/biome/streams/ (and iOS /private/var/mobile/Library/Biome/streams/).
//
// # Format support
//
//   - SEGB v1: 56-byte file header with ASCII "SEGB" magic at offset 52,
//     followed by sequential 8-byte-aligned records with 32-byte headers
//     (payloadSize, state, Cocoa creationTimestamp, Cocoa endTimestamp, CRC32,
//     reserved) and protobuf payloads.
//   - SEGB v2: 32-byte file header starting with ASCII "SEGB" at offset 0
//     (entryCount, Cocoa segmentCreationTimestamp), record payloads starting
//     at offset 32, and a 16-byte-per-entry trailer at EOF (endOffset, state,
//     Cocoa creationTimestamp).
//
// # Forensic and streaming invariants
//
//   - Protobuf payloads are decoded via a bounded, schema-less wire-format
//     walker (max depth 4, max 16 strings, max 256 runes each) that extracts
//     printable UTF-8 strings and reverse-DNS bundle identifiers while
//     redacting URL credentials, sensitive query tokens, and command secrets
//     before anything is stored in Event, Extra, or RawEvidence.
//   - ParseStream enforces strict bounds (128 MiB file ceiling, 200,000 record
//     cap, batched emission of 256 events / 1 MiB) and maintains exact
//     ParseCoverage and 1:1 Event/RawEvidence invariants.
package macosbiome

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"tracefall/internal/appleplist"
	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName           = "macosbiome@1"
	providerName         = "macOS Biome"
	artifactMacOSBiome   = "macos_biome"
	eventMacOSBiomeEntry = "macos_biome_entry"

	segbMagic             = "SEGB"
	segbV1HeaderSize      = 56
	segbV1MagicOffset     = 52
	segbV1RecordHdrSize   = 32
	segbV2HeaderSize      = 32
	segbV2TrailerItemSize = 16

	defaultMaxFileBytes int64  = 128 << 20 // 128 MiB
	defaultMaxRecords          = 200_000
	maxPayloadBytes     uint32 = 16 << 20 // 16 MiB per single record safety cap
	streamBatchEvents          = 256
	streamBatchBytes           = 1 << 20 // 1 MiB

	maxProtoDepth       = 4
	maxExtractedStrings = 16
	maxStringRunes      = 256

	claimScope = "bounded_protobuf_strings"
	claimNote  = "Biome SEGB record decoded via bounded schema-less protobuf UTF-8 string extraction in Cocoa epoch (2001-01-01); record_state distinguishes written and deleted entries."
)

var (
	// ErrInvalidSEGB indicates the file does not have a valid SEGB v1 or v2 structure.
	ErrInvalidSEGB = errors.New("macosbiome: invalid SEGB header or structure")
	// ErrTooLarge indicates the SEGB file exceeds the maximum supported size.
	ErrTooLarge = errors.New("macosbiome: file exceeds maximum supported size")
	// ErrRecordLimit indicates the SEGB file exceeded the record limit.
	ErrRecordLimit = errors.New("macosbiome: record limit exceeded")
)

var sensitiveQueryParams = map[string]struct{}{
	"token":                {},
	"access_token":         {},
	"refresh_token":        {},
	"id_token":             {},
	"auth_token":           {},
	"sig":                  {},
	"signature":            {},
	"key":                  {},
	"api_key":              {},
	"apikey":               {},
	"password":             {},
	"passwd":               {},
	"pwd":                  {},
	"secret":               {},
	"client_secret":        {},
	"auth":                 {},
	"session":              {},
	"session_id":           {},
	"sessionid":            {},
	"jwt":                  {},
	"code":                 {},
	"x-amz-signature":      {},
	"x-amz-security-token": {},
	"x-amz-credential":     {},
	"sas":                  {},
}

var (
	fallbackUserinfoRe = regexp.MustCompile(`(://)([^/@\s]+)@`)
	fallbackParamRe    = regexp.MustCompile(`(?i)([?&#])(token|access_token|refresh_token|id_token|auth_token|sig|signature|key|api_key|apikey|password|passwd|pwd|secret|client_secret|auth|session|session_id|sessionid|jwt|code|x-amz-signature|x-amz-security-token|x-amz-credential|sas)=([^&#\s]*)`)
	bearerSecretRe     = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"';,\\]+)`)
)

// reverseDNSPrefixes are common reverse-DNS bundle identifier root labels.
var reverseDNSPrefixes = map[string]struct{}{
	"com": {}, "org": {}, "net": {}, "io": {}, "app": {}, "dev": {},
	"edu": {}, "gov": {}, "co": {}, "me": {}, "ai": {}, "cloud": {},
	"apple": {}, "us": {}, "uk": {}, "de": {}, "fr": {}, "jp": {},
	"au": {}, "ca": {}, "ch": {}, "nl": {}, "se": {}, "no": {}, "eu": {},
}

// nonBundleEndings prevents normal hostnames/filenames from being misclassified
// as reverse-DNS bundle IDs.
var nonBundleEndings = map[string]struct{}{
	"com": {}, "org": {}, "net": {}, "html": {}, "htm": {}, "js": {},
	"json": {}, "plist": {}, "dmg": {}, "pkg": {}, "zip": {}, "txt": {},
	"log": {}, "db": {}, "sqlite": {},
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, parsers.ContentConfirmer, and parsers.StreamingParser
// for native Apple Biome SEGB v1/v2 stream files.
type Parser struct {
	maxRecords   int
	maxFileBytes int64
}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.StreamingParser  = Parser{}
)

// New returns a new macosbiome@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactMacOSBiome }

// Detect matches files located under /biome/streams/ (case-insensitive) while
// excluding AppleDouble metadata files (._*) and non-SEGB sidecars (.lock,
// .plist, .db, .sqlite, and SQLite journal/WAL files).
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
	idx := strings.Index(p, "/biome/streams/")
	if idx < 0 {
		return false
	}
	after := p[idx+len("/biome/streams/"):]
	if after == "" || strings.HasSuffix(after, "/") {
		return false
	}
	base := path.Base(p)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	for _, suffix := range []string{
		".lock", ".plist", ".db", ".sqlite",
		".db-wal", ".db-shm", ".db-journal",
		".sqlite-wal", ".sqlite-shm", ".sqlite-journal",
	} {
		if strings.HasSuffix(base, suffix) {
			return false
		}
	}
	return true
}

// DetectContent recognizes SEGB v1 ("SEGB" at offset 52, >= 56 bytes) and
// SEGB v2 ("SEGB" at offset 0, >= 32 bytes) headers, rejecting all other formats.
func (Parser) DetectContent(header []byte) bool {
	return detectSEGBVersion(header) != ""
}

// ConfirmContent confirms a path-based match against the SEGB header signature.
func (p Parser) ConfirmContent(header []byte) bool {
	return p.DetectContent(header)
}

func detectSEGBVersion(header []byte) string {
	if len(header) >= segbV2HeaderSize && string(header[0:4]) == segbMagic {
		return "v2"
	}
	if len(header) >= segbV1HeaderSize && string(header[segbV1MagicOffset:segbV1MagicOffset+4]) == segbMagic {
		return "v1"
	}
	return ""
}

// Parse reads a Biome SEGB file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a Biome SEGB file and collects all normalized events.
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

type streamBatcher struct {
	sink       parsers.RecordSink
	events     []model.Event
	raw        []model.RawEvidence
	batchBytes int
}

func newStreamBatcher(sink parsers.RecordSink) *streamBatcher {
	return &streamBatcher{
		sink:   sink,
		events: make([]model.Event, 0, streamBatchEvents),
		raw:    make([]model.RawEvidence, 0, streamBatchEvents),
	}
}

func (b *streamBatcher) add(ev model.Event, raw model.RawEvidence, estBytes int) error {
	b.events = append(b.events, ev)
	b.raw = append(b.raw, raw)
	b.batchBytes += estBytes
	if len(b.events) >= streamBatchEvents || b.batchBytes >= streamBatchBytes {
		return b.flush()
	}
	return nil
}

func (b *streamBatcher) flush() error {
	if len(b.events) == 0 {
		return nil
	}
	out := parsers.ParseResult{
		Events: b.events,
		Raw:    b.raw,
	}
	if err := b.sink(out); err != nil {
		return err
	}
	b.events = make([]model.Event, 0, streamBatchEvents)
	b.raw = make([]model.RawEvidence, 0, streamBatchEvents)
	b.batchBytes = 0
	return nil
}

// ParseStream streams records from a native Apple Biome SEGB v1 or SEGB v2
// file in bounded memory, preserving all Tracefall streaming coverage invariants.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	cov := &model.ParseCoverage{}
	if err := ctx.Err(); err != nil {
		return cov, err
	}

	st, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	maxBytes := p.maxFileBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxFileBytes
	}
	if st.Size() > maxBytes {
		return cov, fmt.Errorf("%w: %d bytes (limit %d)", ErrTooLarge, st.Size(), maxBytes)
	}
	if st.Size() < segbV2HeaderSize {
		return cov, fmt.Errorf("%w: file too small (%d bytes)", ErrInvalidSEGB, st.Size())
	}

	maxRec := p.maxRecords
	if maxRec <= 0 {
		maxRec = defaultMaxRecords
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	hdrLen := segbV1HeaderSize
	if st.Size() < int64(hdrLen) {
		hdrLen = int(st.Size())
	}
	hdr := make([]byte, hdrLen)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return cov, fmt.Errorf("%w: reading header: %v", ErrInvalidSEGB, err)
	}

	version := detectSEGBVersion(hdr)
	if version == "" {
		return cov, ErrInvalidSEGB
	}

	relPath := normalizeEvidencePath(pc.EvidencePath, absPath)
	user := macOSUserFromPath(pc.EvidencePath)
	streamName := biomeStreamFromPath(pc.EvidencePath)
	sourceName := filepath.Base(absPath)
	batcher := newStreamBatcher(sink)

	var parseErr error
	switch version {
	case "v1":
		parseErr = parseSEGBv1(ctx, f, st.Size(), maxRec, relPath, sourceName, user, streamName, cov, batcher)
	case "v2":
		parseErr = parseSEGBv2(ctx, f, hdr[:segbV2HeaderSize], st.Size(), maxRec, relPath, sourceName, user, streamName, cov, batcher)
	default:
		return cov, ErrInvalidSEGB
	}

	if parseErr != nil {
		return cov, parseErr
	}
	if err := batcher.flush(); err != nil {
		return cov, err
	}
	return cov, nil
}

func parseSEGBv1(
	ctx context.Context,
	f *os.File,
	fileSize int64,
	maxRec int,
	relPath, sourceName, user, streamName string,
	cov *model.ParseCoverage,
	batcher *streamBatcher,
) error {
	var recHdr [segbV1RecordHdrSize]byte
	offset := int64(segbV1HeaderSize)
	recIdx := 0

	for offset < fileSize {
		if err := ctx.Err(); err != nil {
			return err
		}

		remaining := fileSize - offset
		if remaining < segbV1RecordHdrSize {
			// A zero-filled tail is normal preallocated space; non-zero trailing
			// bytes shorter than a record header indicate truncation.
			tail := make([]byte, remaining)
			if _, err := f.ReadAt(tail, offset); err != nil {
				return fmt.Errorf("%w: reading v1 trailing bytes at offset %d: %v", ErrInvalidSEGB, offset, err)
			}
			if !allZeroBytes(tail) {
				cov.RecordsRead++
				cov.Unmapped++
				cov.RecordsFailed++
				cov.Notes = appendNoteOnce(cov.Notes, fmt.Sprintf("SEGB v1 truncated trailing bytes at offset %d", offset))
			}
			break
		}

		if _, err := f.ReadAt(recHdr[:], offset); err != nil {
			return fmt.Errorf("%w: reading v1 record header at offset %d: %v", ErrInvalidSEGB, offset, err)
		}

		payloadSize := binary.LittleEndian.Uint32(recHdr[0:4])
		state := binary.LittleEndian.Uint32(recHdr[4:8])
		creationRaw := math.Float64frombits(binary.LittleEndian.Uint64(recHdr[8:16]))
		endRaw := math.Float64frombits(binary.LittleEndian.Uint64(recHdr[16:24]))
		crcVal := binary.LittleEndian.Uint32(recHdr[24:28])

		// Stop cleanly at zero-filled preallocated tail.
		if payloadSize == 0 && state == 0 {
			break
		}

		if payloadSize > maxPayloadBytes || offset+segbV1RecordHdrSize+int64(payloadSize) > fileSize {
			cov.RecordsRead++
			cov.Unmapped++
			cov.RecordsFailed++
			cov.Notes = appendNoteOnce(cov.Notes, fmt.Sprintf("SEGB v1 record at offset %d has invalid or truncated payload size %d", offset, payloadSize))
			break
		}

		if cov.Mapped >= maxRec {
			cov.LimitReached = true
			cov.Notes = appendNoteOnce(cov.Notes, fmt.Sprintf("Biome SEGB record limit (%d) reached; remaining records omitted", maxRec))
			if ferr := batcher.flush(); ferr != nil {
				return ferr
			}
			return ErrRecordLimit
		}

		payload := make([]byte, payloadSize)
		if payloadSize > 0 {
			if _, err := f.ReadAt(payload, offset+segbV1RecordHdrSize); err != nil {
				return fmt.Errorf("%w: reading v1 payload at offset %d: %v", ErrInvalidSEGB, offset, err)
			}
		}

		recIdx++
		cov.RecordsRead++

		creationTime, hasCreation := parseCocoaFloat(creationRaw)
		endTime, hasEnd := parseCocoaFloat(endRaw)
		var ts time.Time
		switch {
		case hasCreation:
			ts = creationTime
		case hasEnd:
			ts = endTime
		default:
			cov.Undated++
		}

		extracted, bundleID := extractProtobufStrings(payload)
		ref := fmt.Sprintf("segb:v1:record:%d:off:%d", recIdx, offset)
		ev, raw, estBytes := buildBiomeEvent(
			"v1",
			relPath,
			sourceName,
			user,
			streamName,
			ref,
			ts,
			endTime,
			hasEnd,
			time.Time{},
			state,
			len(payload),
			crcVal,
			true,
			bundleID,
			extracted,
		)

		cov.Mapped++
		if err := batcher.add(ev, raw, estBytes); err != nil {
			return err
		}

		offset += segbV1RecordHdrSize + align8(int64(payloadSize))
	}

	return nil
}

type segbV2Entry struct {
	endOffset   uint32
	state       uint32
	creationRaw float64
}

func readSEGBv2TrailerEntry(f *os.File, off int64) (segbV2Entry, error) {
	var buf [segbV2TrailerItemSize]byte
	if _, err := f.ReadAt(buf[:], off); err != nil {
		return segbV2Entry{}, err
	}
	return segbV2Entry{
		endOffset:   binary.LittleEndian.Uint32(buf[0:4]),
		state:       binary.LittleEndian.Uint32(buf[4:8]),
		creationRaw: math.Float64frombits(binary.LittleEndian.Uint64(buf[8:16])),
	}, nil
}

func parseSEGBv2(
	ctx context.Context,
	f *os.File,
	hdr []byte,
	fileSize int64,
	maxRec int,
	relPath, sourceName, user, streamName string,
	cov *model.ParseCoverage,
	batcher *streamBatcher,
) error {
	entryCount := binary.LittleEndian.Uint32(hdr[4:8])
	segCreationRaw := math.Float64frombits(binary.LittleEndian.Uint64(hdr[8:16]))
	segCreationTime, _ := parseCocoaFloat(segCreationRaw)

	if entryCount == 0 {
		return nil
	}

	trailerSize := int64(entryCount) * segbV2TrailerItemSize
	trailerStart := fileSize - trailerSize
	if trailerStart < segbV2HeaderSize {
		return fmt.Errorf("%w: v2 trailer (%d entries, %d bytes) overlaps 32-byte header in %d-byte file", ErrInvalidSEGB, entryCount, trailerSize, fileSize)
	}

	firstEntry, err := readSEGBv2TrailerEntry(f, trailerStart)
	if err != nil {
		return fmt.Errorf("%w: reading first v2 trailer entry: %v", ErrInvalidSEGB, err)
	}
	lastEntry := firstEntry
	if entryCount > 1 {
		lastEntry, err = readSEGBv2TrailerEntry(f, fileSize-segbV2TrailerItemSize)
		if err != nil {
			return fmt.Errorf("%w: reading last v2 trailer entry: %v", ErrInvalidSEGB, err)
		}
	}

	// Real Apple SEGB v2 grows the trailer backwards from EOF (so the earliest
	// record may appear at EOF and the latest at trailerStart), whereas some
	// writers emit forward-ordered trailers. Support both cleanly.
	reversed := entryCount > 1 && firstEntry.endOffset > lastEntry.endOffset
	minEndEntry := firstEntry
	maxEndEntry := lastEntry
	if reversed {
		minEndEntry = lastEntry
		maxEndEntry = firstEntry
	}

	// Determine whether trailer endOffsets are relative to offset 32 (standard
	// Apple SEGB v2 data-section offset) or absolute file offsets in [32, trailerStart].
	dataSpan := trailerStart - segbV2HeaderSize
	var offsetBase int64
	switch {
	case int64(maxEndEntry.endOffset) > trailerStart:
		return fmt.Errorf("%w: v2 trailer endOffset %d exceeds trailerStart %d", ErrInvalidSEGB, maxEndEntry.endOffset, trailerStart)
	case int64(maxEndEntry.endOffset) > dataSpan:
		// Strictly within (trailerStart-32, trailerStart]: must be absolute.
		offsetBase = 0
	case int64(minEndEntry.endOffset) < segbV2HeaderSize:
		// First record ends below byte 32: must be relative to offset 32.
		offsetBase = segbV2HeaderSize
	case int64(maxEndEntry.endOffset) == dataSpan:
		// Exact tight fit for relative-to-32 layout.
		offsetBase = segbV2HeaderSize
	default:
		// Preallocated gap between last record and trailerStart: check whether
		// zero padding begins at 32+maxEnd (relative) vs maxEnd (absolute).
		if regionAllZero(f, segbV2HeaderSize+int64(maxEndEntry.endOffset), trailerStart) {
			offsetBase = segbV2HeaderSize
		} else {
			offsetBase = 0
		}
	}

	prevEnd := int64(segbV2HeaderSize)
	recIdx := 0

	for i := uint32(0); i < entryCount; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		trailerOff := trailerStart + int64(i)*segbV2TrailerItemSize
		if reversed {
			trailerOff = fileSize - int64(i+1)*segbV2TrailerItemSize
		}
		entry, err := readSEGBv2TrailerEntry(f, trailerOff)
		if err != nil {
			return fmt.Errorf("%w: reading v2 trailer entry %d: %v", ErrInvalidSEGB, i, err)
		}

		recEnd := offsetBase + int64(entry.endOffset)
		if recEnd < segbV2HeaderSize || recEnd > trailerStart || recEnd < prevEnd {
			cov.RecordsRead++
			cov.Unmapped++
			cov.RecordsFailed++
			cov.Notes = appendNoteOnce(cov.Notes, fmt.Sprintf("SEGB v2 trailer entry %d has out-of-bounds endOffset %d", i, entry.endOffset))
			continue
		}

		recStart := prevEnd
		rawLen := recEnd - recStart
		if rawLen > int64(maxPayloadBytes) {
			cov.RecordsRead++
			cov.Unmapped++
			cov.RecordsFailed++
			cov.Notes = appendNoteOnce(cov.Notes, fmt.Sprintf("SEGB v2 record %d exceeds max payload size (%d bytes)", i, rawLen))
			prevEnd = recEnd
			continue
		}

		if entry.state == 0 && rawLen == 0 {
			prevEnd = recEnd
			continue
		}

		if cov.Mapped >= maxRec {
			cov.LimitReached = true
			cov.Notes = appendNoteOnce(cov.Notes, fmt.Sprintf("Biome SEGB record limit (%d) reached; remaining records omitted", maxRec))
			if ferr := batcher.flush(); ferr != nil {
				return ferr
			}
			return ErrRecordLimit
		}

		recBytes := make([]byte, rawLen)
		if rawLen > 0 {
			if _, err := f.ReadAt(recBytes, recStart); err != nil {
				return fmt.Errorf("%w: reading v2 record %d at offset %d: %v", ErrInvalidSEGB, i, recStart, err)
			}
		}
		prevEnd = recEnd

		recIdx++
		cov.RecordsRead++

		payload, crcVal, hasCRC := extractV2Payload(recBytes, recStart)
		creationTime, hasCreation := parseCocoaFloat(entry.creationRaw)
		var ts time.Time
		if hasCreation {
			ts = creationTime
		} else {
			cov.Undated++
		}

		extracted, bundleID := extractProtobufStrings(payload)
		ref := fmt.Sprintf("segb:v2:record:%d:off:%d", recIdx, recStart)
		ev, raw, estBytes := buildBiomeEvent(
			"v2",
			relPath,
			sourceName,
			user,
			streamName,
			ref,
			ts,
			time.Time{},
			false,
			segCreationTime,
			entry.state,
			len(payload),
			crcVal,
			hasCRC,
			bundleID,
			extracted,
		)

		cov.Mapped++
		if err := batcher.add(ev, raw, estBytes); err != nil {
			return err
		}
	}

	return nil
}

// extractV2Payload unwraps optional 4-byte inter-record alignment padding and
// leading 4-byte CRC32 / frame header from a SEGB v2 record slice, returning
// the protobuf payload bytes.
func extractV2Payload(recBytes []byte, recStart int64) (payload []byte, crcVal uint32, hasCRC bool) {
	if len(recBytes) == 0 {
		return recBytes, 0, false
	}

	// 1. Check for a leading 4-byte IEEE CRC32 directly at recBytes[0:4].
	if len(recBytes) > 4 {
		candCRC := binary.LittleEndian.Uint32(recBytes[0:4])
		if matchesCRCWithOptionalAlignPad(candCRC, recBytes[4:]) {
			return trimTrailingZeroPad(recBytes[4:]), candCRC, true
		}
	}

	// 2. If recStart was not 4-byte aligned, the writer may have inserted 1-3
	// zero alignment bytes before the record's CRC32/protobuf header.
	if rem := recStart % 4; rem != 0 {
		pad := int(4 - rem)
		if len(recBytes) > pad && allZeroBytes(recBytes[:pad]) {
			shifted := recBytes[pad:]
			if len(shifted) > 4 {
				candCRC := binary.LittleEndian.Uint32(shifted[0:4])
				if matchesCRCWithOptionalAlignPad(candCRC, shifted[4:]) {
					return trimTrailingZeroPad(shifted[4:]), candCRC, true
				}
			}
			if isCleanProtobufMessage(shifted) {
				return shifted, 0, false
			}
			if len(shifted) > 4 && isCleanProtobufMessage(shifted[4:]) {
				return shifted[4:], binary.LittleEndian.Uint32(shifted[0:4]), true
			}
		}
	}

	// 3. Direct protobuf bytes without a 4-byte frame header.
	if isCleanProtobufMessage(recBytes) {
		return recBytes, 0, false
	}

	// 4. Non-IEEE 4-byte frame header followed by valid protobuf bytes.
	if len(recBytes) > 4 && isCleanProtobufMessage(recBytes[4:]) {
		return recBytes[4:], binary.LittleEndian.Uint32(recBytes[0:4]), true
	}

	return recBytes, 0, false
}

func matchesCRCWithOptionalAlignPad(expected uint32, body []byte) bool {
	if crc32.ChecksumIEEE(body) == expected {
		return true
	}
	trimmed := trimTrailingZeroPad(body)
	if len(trimmed) != len(body) && crc32.ChecksumIEEE(trimmed) == expected {
		return true
	}
	return false
}

// trimTrailingZeroPad removes up to 3 trailing 0x00 alignment bytes when the
// trimmed prefix is a valid protobuf message.
func trimTrailingZeroPad(b []byte) []byte {
	for n := 1; n <= 3 && n < len(b); n++ {
		if b[len(b)-n] != 0 {
			break
		}
		cand := b[:len(b)-n]
		if isCleanProtobufMessage(cand) {
			return cand
		}
	}
	return b
}

func buildBiomeEvent(
	version string,
	relPath, sourceName, user, streamName, ref string,
	ts, endTime time.Time,
	hasEnd bool,
	segCreationTime time.Time,
	state uint32,
	payloadBytes int,
	crcVal uint32,
	hasCRC bool,
	bundleID string,
	extracted []string,
) (model.Event, model.RawEvidence, int) {
	stateLabel := formatRecordState(state)

	extra := map[string]string{
		"segb_version":  version,
		"record_state":  stateLabel,
		"payload_bytes": strconv.Itoa(payloadBytes),
		"claim_scope":   claimScope,
		"claim_note":    claimNote,
	}
	if streamName != "" {
		extra["stream_name"] = streamName
	}
	if bundleID != "" {
		extra["bundle_id"] = bundleID
	}
	if len(extracted) > 0 {
		enc, _ := json.Marshal(extracted)
		extra["extracted_strings"] = string(enc)
	}
	if hasEnd && !endTime.IsZero() {
		extra["end_time"] = endTime.UTC().Format(time.RFC3339)
	}

	ev := model.Event{
		Timestamp:       ts,
		User:            user,
		EventType:       eventMacOSBiomeEntry,
		Provider:        providerName,
		FilePath:        relPath,
		ArtifactType:    artifactMacOSBiome,
		Parser:          parserName,
		Confidence:      0.9,
		SourceReference: ref,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"source_file":   sourceName,
		"segb_version":  version,
		"record_state":  stateLabel,
		"state_code":    state,
		"payload_bytes": payloadBytes,
		"claim_scope":   claimScope,
	}
	if streamName != "" {
		rawObj["stream_name"] = streamName
	}
	if bundleID != "" {
		rawObj["bundle_id"] = bundleID
	}
	if len(extracted) > 0 {
		rawObj["extracted_strings"] = extracted
	}
	if !ts.IsZero() {
		rawObj["creation_time"] = ts.UTC().Format(time.RFC3339Nano)
	}
	if hasEnd && !endTime.IsZero() {
		rawObj["end_time"] = endTime.UTC().Format(time.RFC3339Nano)
	}
	if !segCreationTime.IsZero() {
		rawObj["segment_creation_time"] = segCreationTime.UTC().Format(time.RFC3339Nano)
	}
	if hasCRC {
		rawObj["crc32"] = fmt.Sprintf("0x%08x", crcVal)
	}

	rawBytes, _ := json.Marshal(rawObj)
	rawStr := string(rawBytes)
	rawEv := model.RawEvidence{
		SourceReference: ref,
		Raw:             rawStr,
	}

	estBytes := len(rawStr) + len(relPath) + 384
	return ev, rawEv, estBytes
}

func formatRecordState(state uint32) string {
	switch state {
	case 0:
		return "empty"
	case 1:
		return "written"
	case 3:
		return "deleted"
	case 4:
		return "unknown"
	default:
		return fmt.Sprintf("state_%d", state)
	}
}

func align8(n int64) int64 {
	return (n + 7) &^ 7
}

func parseCocoaFloat(f float64) (time.Time, bool) {
	if f == 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return time.Time{}, false
	}
	t := appleplist.MacAbsoluteTime(f)
	if t.IsZero() || t.Year() < 1970 || t.Year() > 2200 {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// extractProtobufStrings performs a bounded, schema-less protobuf wire-format
// walk to extract unique, redacted printable UTF-8 strings (up to
// maxExtractedStrings strings, maxStringRunes runes each, maxProtoDepth
// nesting) and detects the first reverse-DNS bundle identifier if present.
func extractProtobufStrings(payload []byte) ([]string, string) {
	if len(payload) == 0 {
		return nil, ""
	}
	state := &protoExtractState{
		seen: make(map[string]struct{}, maxExtractedStrings),
	}
	walkProtobuf(payload, 0, state)
	return state.strings, state.bundleID
}

type protoExtractState struct {
	strings  []string
	seen     map[string]struct{}
	bundleID string
}

func (s *protoExtractState) addString(raw string) {
	if len(s.strings) >= maxExtractedStrings {
		return
	}
	cleaned := redactExtractedString(raw)
	cleaned = strings.TrimSpace(cleaned)
	if utf8.RuneCountInString(cleaned) < 2 {
		return
	}
	cleaned = truncateRunes(cleaned, maxStringRunes)
	if _, dup := s.seen[cleaned]; dup {
		return
	}
	s.seen[cleaned] = struct{}{}
	s.strings = append(s.strings, cleaned)
	if s.bundleID == "" && isReverseDNSBundleID(cleaned) {
		s.bundleID = cleaned
	}
}

func walkProtobuf(data []byte, depth int, out *protoExtractState) {
	if depth > maxProtoDepth || len(out.strings) >= maxExtractedStrings {
		return
	}
	off := 0
	for off < len(data) && len(out.strings) < maxExtractedStrings {
		tag, n := readVarint(data[off:])
		if n <= 0 || tag == 0 {
			return
		}
		off += n
		fieldNum := tag >> 3
		wireType := tag & 0x07
		if fieldNum == 0 {
			return
		}

		switch wireType {
		case 0: // varint
			_, vn := readVarint(data[off:])
			if vn <= 0 {
				return
			}
			off += vn
		case 1: // 64-bit fixed
			if off+8 > len(data) {
				return
			}
			off += 8
		case 2: // length-delimited
			length, ln := readVarint(data[off:])
			if ln <= 0 {
				return
			}
			off += ln
			if length > uint64(len(data)-off) {
				return
			}
			sub := data[off : off+int(length)]
			off += int(length)
			if len(sub) < 2 {
				continue
			}
			// Check if sub is a nested protobuf message before treating it as
			// a literal string (tags for fields 1..3 include \n, 0x12, 0x1a).
			if depth < maxProtoDepth && isCleanProtobufMessage(sub) {
				nested := &protoExtractState{
					seen: make(map[string]struct{}, maxExtractedStrings),
				}
				walkProtobuf(sub, depth+1, nested)
				if len(nested.strings) > 0 {
					for _, ns := range nested.strings {
						if len(out.strings) >= maxExtractedStrings {
							break
						}
						if _, dup := out.seen[ns]; !dup {
							out.seen[ns] = struct{}{}
							out.strings = append(out.strings, ns)
							if out.bundleID == "" && isReverseDNSBundleID(ns) {
								out.bundleID = ns
							}
						}
					}
					continue
				}
			}
			if isPrintableUTF8(sub) {
				out.addString(string(sub))
			} else if depth < maxProtoDepth {
				walkProtobuf(sub, depth+1, out)
			}
		case 5: // 32-bit fixed
			if off+4 > len(data) {
				return
			}
			off += 4
		default:
			// Wire types 3, 4 (deprecated groups), 6, 7 are invalid here.
			return
		}
	}
}

// isCleanProtobufMessage verifies whether data parses completely from byte 0
// to len(data) as well-formed protobuf fields (wire types 0, 1, 2, 5 with
// reasonable field numbers).
func isCleanProtobufMessage(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	off := 0
	fields := 0
	for off < len(data) {
		tag, n := readVarint(data[off:])
		if n <= 0 || tag == 0 {
			return false
		}
		off += n
		fieldNum := tag >> 3
		wireType := tag & 0x07
		if fieldNum == 0 || fieldNum > 100000 {
			return false
		}
		switch wireType {
		case 0:
			_, vn := readVarint(data[off:])
			if vn <= 0 {
				return false
			}
			off += vn
		case 1:
			if off+8 > len(data) {
				return false
			}
			off += 8
		case 2:
			length, ln := readVarint(data[off:])
			if ln <= 0 || length > uint64(len(data)-off-ln) {
				return false
			}
			off += ln + int(length)
		case 5:
			if off+4 > len(data) {
				return false
			}
			off += 4
		default:
			return false
		}
		fields++
		if fields > 4096 {
			return false
		}
	}
	return fields > 0 && off == len(data)
}

func readVarint(b []byte) (uint64, int) {
	var val uint64
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		if i == 9 && c > 1 {
			return 0, 0
		}
		val |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			return val, i + 1
		}
	}
	return 0, 0
}

func isPrintableUTF8(b []byte) bool {
	if len(b) < 2 || !utf8.Valid(b) {
		return false
	}
	hasVisible := false
	runeCount := 0
	for len(b) > 0 {
		r, sz := utf8.DecodeRune(b)
		if r == utf8.RuneError && sz == 1 {
			return false
		}
		b = b[sz:]
		runeCount++
		if r == 0 || r == 0x7f {
			return false
		}
		if r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if !unicode.IsPrint(r) {
			return false
		}
		if !unicode.IsSpace(r) {
			hasVisible = true
		}
	}
	return hasVisible && runeCount >= 2
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

func redactExtractedString(s string) string {
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		s = cmdsem.MapURLs(s, redactURL)
	}
	s = cmdsem.Redact(s)
	s = strings.ReplaceAll(s, "://<redacted>@", "://[REDACTED]@")
	s = bearerSecretRe.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}

func redactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme == "" && u.Host == "") {
		return fallbackRedactURL(raw)
	}

	var b strings.Builder
	if u.Scheme != "" {
		b.WriteString(u.Scheme)
		b.WriteByte(':')
	}
	if u.Opaque != "" {
		b.WriteString(u.Opaque)
	} else {
		if u.Scheme != "" || u.Host != "" || u.User != nil {
			if u.Host != "" || u.User != nil || strings.HasPrefix(raw, u.Scheme+"://") {
				b.WriteString("//")
			}
		}
		if u.User != nil {
			b.WriteString("[REDACTED]@")
		}
		b.WriteString(u.Host)
		if ep := u.EscapedPath(); ep != "" {
			b.WriteString(ep)
		}
	}
	if u.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(redactKVList(u.RawQuery))
	}
	if u.Fragment != "" {
		b.WriteByte('#')
		frag := u.EscapedFragment()
		if strings.Contains(frag, "=") {
			b.WriteString(redactKVList(frag))
		} else {
			b.WriteString(frag)
		}
	}
	return b.String()
}

func redactKVList(rawQuery string) string {
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			continue
		}
		rawKey := part[:eq]
		key := rawKey
		if unescaped, err := url.QueryUnescape(rawKey); err == nil {
			key = unescaped
		}
		if _, sensitive := sensitiveQueryParams[strings.ToLower(strings.TrimSpace(key))]; sensitive {
			parts[i] = rawKey + "=[REDACTED]"
		}
	}
	return strings.Join(parts, "&")
}

func fallbackRedactURL(raw string) string {
	out := fallbackUserinfoRe.ReplaceAllString(raw, "${1}[REDACTED]@")
	out = fallbackParamRe.ReplaceAllString(out, "${1}${2}=[REDACTED]")
	return out
}

// isReverseDNSBundleID reports whether s looks like an Apple reverse-DNS bundle
// identifier such as com.apple.Terminal, com.apple.installer, or org.example.App.
func isReverseDNSBundleID(s string) bool {
	if len(s) < 5 || len(s) > 200 {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n/:?#@\\") {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 3 {
		return false
	}
	if _, ok := reverseDNSPrefixes[strings.ToLower(parts[0])]; !ok {
		return false
	}
	if _, badEnd := nonBundleEndings[strings.ToLower(parts[len(parts)-1])]; badEnd {
		return false
	}
	for _, part := range parts {
		if len(part) == 0 {
			return false
		}
		for i, r := range part {
			isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			if i == 0 && !isAlphaNum {
				return false
			}
			if !isAlphaNum && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

// biomeStreamFromPath extracts the Biome stream name from an evidence path
// under Biome/streams/(public|restricted|private)/<stream_name>/...
func biomeStreamFromPath(evidencePath string) string {
	p := strings.ReplaceAll(strings.TrimSpace(evidencePath), `\`, "/")
	p = strings.TrimLeft(p, "/")
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "biome") && strings.EqualFold(parts[i+1], "streams") {
			next := i + 2
			if next >= len(parts)-1 {
				return ""
			}
			seg := strings.ToLower(parts[next])
			if seg == "public" || seg == "restricted" || seg == "private" {
				if next+1 < len(parts)-1 {
					return strings.TrimSpace(parts[next+1])
				}
				return ""
			}
			return strings.TrimSpace(parts[next])
		}
	}
	return ""
}

func normalizeEvidencePath(evidencePath, absPath string) string {
	p := strings.TrimSpace(evidencePath)
	if p == "" {
		return filepath.Base(absPath)
	}
	p = strings.ReplaceAll(p, `\`, "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	return p
}

// macOSUserFromPath extracts the username from an evidence path containing
// Users/<user>/... (with or without a leading slash). It never inspects the
// host filesystem path.
func macOSUserFromPath(evidencePath string) string {
	p := strings.ReplaceAll(strings.TrimSpace(evidencePath), `\`, "/")
	p = strings.TrimLeft(p, "/")
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	for i, part := range parts {
		if strings.EqualFold(part, "Users") && i+2 < len(parts) {
			name := strings.TrimSpace(parts[i+1])
			if name == "" ||
				strings.EqualFold(name, "Shared") ||
				strings.EqualFold(name, "Guest") ||
				strings.EqualFold(name, "Public") ||
				strings.EqualFold(name, "Default") {
				return ""
			}
			return name
		}
	}
	return ""
}

func allZeroBytes(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func regionAllZero(f *os.File, start, end int64) bool {
	if end <= start {
		return true
	}
	buf := make([]byte, 4096)
	pos := start
	for pos < end {
		toRead := int64(len(buf))
		if end-pos < toRead {
			toRead = end - pos
		}
		n, err := f.ReadAt(buf[:toRead], pos)
		if err != nil && !errors.Is(err, io.EOF) {
			return false
		}
		if n == 0 {
			return false
		}
		if !allZeroBytes(buf[:n]) {
			return false
		}
		pos += int64(n)
	}
	return true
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
