// Package gnometracker parses GNOME Tracker3 / Tracker SQLite database and
// Write-Ahead Log files (meta.db, FileSystem.db, *.db-wal).
//
// Real GNOME Tracker3 databases often fail standard database/sql opening due to
// cross-attached fts_view virtual tables ("malformed database schema (fts_view)").
// This parser therefore uses a resilient, pure-Go hybrid strategy:
//
//  1. Decode SQLite B-tree leaf cells page-by-page (for .db) and frame-by-frame
//     (for .db-wal, including historical pre-checkpoint frames) to recover exact
//     varint-length-delimited file:/// URIs without trailing record artifacts.
//  2. Scan uncovered page/frame slack and unallocated space (or raw streams)
//     with strict URI boundary rules to recover deleted or unindexed entries.
//
// # Forensic semantics
//
// Presence of a file:/// URI in Tracker3's database or WAL proves that GNOME
// Tracker indexed (or previously indexed) that path; it does not establish
// creation, modification, or execution timestamps. Emitted events therefore
// carry a zero Timestamp.
package gnometracker

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// ParserName identifies this parser and version for provenance.
	ParserName = "gnometracker@1"

	// ArtifactGnomeTracker is the artifact type string emitted by this parser.
	ArtifactGnomeTracker = "gnome_tracker"

	// EventGnomeTrackerIndexedFile is the event type for each unique indexed URI.
	EventGnomeTrackerIndexedFile = "gnome_tracker_indexed_file"

	maxFileBytes  = 64 << 20 // 64 MiB bounded ceiling
	maxEvents     = 50_000
	maxURILen     = 2048
	rawChunkSize  = 256 << 10
	rawOverlap    = 4 << 10
	walMagicLE    = uint32(0x377F0682)
	walMagicBE    = uint32(0x377F0683)
	walFormatVer  = uint32(3007000)
	walHeaderSize = 32
	walFrameHdr   = 24
)

var sqliteMagic = []byte("SQLite format 3\x00")

// ErrTooLarge indicates a Tracker database or WAL exceeded the 64 MiB ceiling.
var ErrTooLarge = errors.New("gnometracker: file exceeds maximum supported size")

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = (*Parser)(nil)
	_ parsers.ContextualParser = (*Parser)(nil)
	_ parsers.ContentConfirmer = (*Parser)(nil)
)

// New returns a new GNOME Tracker3 parser instance.
func New() *Parser { return &Parser{} }

func (*Parser) Name() string         { return ParserName }
func (*Parser) ArtifactType() string { return ArtifactGnomeTracker }

// Detect matches GNOME Tracker3 / Tracker SQLite database and WAL paths under
// tracker3/ or tracker/ directories.
func (*Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(relPath, `\`, "/"), "/"))
	if norm == "" {
		return false
	}
	p := "/" + norm
	if !strings.Contains(p, "/tracker3/") && !strings.Contains(p, "/tracker/") {
		return false
	}
	base := path.Base(p)
	if base == "" || base == "." || base == "/" || strings.HasPrefix(base, ".") {
		return false
	}
	return strings.HasSuffix(base, ".db") ||
		strings.HasSuffix(base, ".db-wal") ||
		strings.HasSuffix(base, "-wal")
}

// ConfirmContent verifies the file carries either a SQLite 3 database header
// or a valid SQLite Write-Ahead Log (WAL) header.
func (*Parser) ConfirmContent(header []byte) bool {
	return isSQLiteDBHeader(header) || isSQLiteWALHeader(header)
}

func isSQLiteDBHeader(header []byte) bool {
	return len(header) >= len(sqliteMagic) && bytes.Equal(header[:len(sqliteMagic)], sqliteMagic)
}

func isSQLiteWALHeader(header []byte) bool {
	if len(header) < 12 {
		return false
	}
	magic := binary.BigEndian.Uint32(header[0:4])
	if magic != walMagicLE && magic != walMagicBE {
		return false
	}
	if binary.BigEndian.Uint32(header[4:8]) != walFormatVer {
		return false
	}
	ps := binary.BigEndian.Uint32(header[8:12])
	return ps >= 512 && ps <= 65536 && (ps&(ps-1)) == 0
}

func parseSQLitePageSize(header []byte) int {
	if len(header) < 18 {
		return 0
	}
	raw := int(binary.BigEndian.Uint16(header[16:18]))
	if raw == 1 {
		return 65536
	}
	if raw >= 512 && raw <= 65536 && (raw&(raw-1)) == 0 {
		return raw
	}
	return 0
}

// Parse parses a GNOME Tracker3 database or WAL file without collection context.
func (p *Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a GNOME Tracker3 database or WAL file, using
// EvidencePath (when provided) for provenance and fallback user attribution.
func (p *Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, st.Size())
	}

	sourcePath := strings.ReplaceAll(strings.TrimSpace(ctx.EvidencePath), `\`, "/")
	if sourcePath == "" {
		sourcePath = strings.ReplaceAll(absPath, `\`, "/")
	}

	cov := &model.ParseCoverage{}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: cov}, nil
	}

	var hdr [100]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, err
	}
	header := hdr[:n]
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return parsers.ParseResult{}, err
	}

	acc := newURIAccumulator()
	switch {
	case isSQLiteDBHeader(header):
		ps := parseSQLitePageSize(header)
		if ps > 0 {
			if err := scanSQLiteDB(f, st.Size(), ps, acc); err != nil {
				return parsers.ParseResult{Coverage: cov}, err
			}
		} else {
			if err := scanRawStream(f, st.Size(), "raw_scan", acc); err != nil {
				return parsers.ParseResult{Coverage: cov}, err
			}
		}
	case isSQLiteWALHeader(header):
		ps := int(binary.BigEndian.Uint32(header[8:12]))
		if err := scanSQLiteWAL(f, st.Size(), ps, acc); err != nil {
			return parsers.ParseResult{Coverage: cov}, err
		}
	default:
		if err := scanRawStream(f, st.Size(), "raw_scan", acc); err != nil {
			return parsers.ParseResult{Coverage: cov}, err
		}
	}

	records := acc.records()
	parentDirs := buildParentDirSet(records)
	sourceUser := inferUserFromPath(sourcePath)

	var out parsers.ParseResult
	const claimNote = "GNOME Tracker3 database/WAL index entry records that this file URI was indexed by Tracker; presence does not establish creation or execution time."

	usedRefs := make(map[string]int, len(records))
	for _, rec := range records {
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		user := inferUserFromPath(rec.decodedPath)
		if user == "" {
			user = sourceUser
		}

		ref := "off:" + strconv.FormatInt(rec.offset, 10)
		usedRefs[ref]++
		if usedRefs[ref] > 1 {
			ref = fmt.Sprintf("%s:%d", ref, usedRefs[ref])
		}

		conf := 0.85
		if rec.exactCell {
			conf = 0.90
		}

		extra := map[string]string{
			"tracker_uri":           rec.rawURI,
			"tracker_source_db":     sourcePath,
			"tracker_source_region": rec.region,
			"timestamp_known":       "false",
			"timestamp_basis":       claimNote,
		}
		if suspicious, reasons := assessStagingHint(rec.decodedPath, parentDirs); suspicious {
			extra["suspicious_staging_hint"] = "true"
			extra["suspicious_staging_reasons"] = strings.Join(reasons, ",")
		}

		ev := model.Event{
			EventType:       EventGnomeTrackerIndexedFile,
			User:            user,
			FilePath:        rec.decodedPath,
			ArtifactType:    ArtifactGnomeTracker,
			Parser:          ParserName,
			SourceReference: ref,
			Confidence:      conf,
			Extra:           extra,
		}

		rawJSON, _ := json.Marshal(map[string]any{
			"tracker_uri":           rec.rawURI,
			"decoded_path":          rec.decodedPath,
			"tracker_source_db":     sourcePath,
			"tracker_source_region": rec.region,
			"file_offset":           rec.offset,
		})

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             string(rawJSON),
		})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

type uriRecord struct {
	rawURI      string
	decodedPath string
	region      string
	offset      int64
	exactCell   bool
}

type uriAccumulator struct {
	order []string
	byKey map[string]uriRecord
}

func newURIAccumulator() *uriAccumulator {
	return &uriAccumulator{
		byKey: make(map[string]uriRecord, 256),
	}
}

func (a *uriAccumulator) add(rawURI, region string, offset int64, exactCell bool) {
	decoded, ok := decodeFileURI(rawURI)
	if !ok {
		return
	}
	if prev, exists := a.byKey[decoded]; exists {
		// Upgrade a raw/unallocated hit to an exact SQLite cell extraction when available.
		if exactCell && !prev.exactCell {
			a.byKey[decoded] = uriRecord{
				rawURI:      rawURI,
				decodedPath: decoded,
				region:      region,
				offset:      offset,
				exactCell:   true,
			}
		}
		return
	}
	if len(a.order) >= maxEvents*2 {
		return
	}
	a.order = append(a.order, decoded)
	a.byKey[decoded] = uriRecord{
		rawURI:      rawURI,
		decodedPath: decoded,
		region:      region,
		offset:      offset,
		exactCell:   exactCell,
	}
}

func (a *uriAccumulator) records() []uriRecord {
	out := make([]uriRecord, 0, len(a.order))
	for _, k := range a.order {
		out = append(out, a.byKey[k])
	}
	return out
}

// ---------- SQLite DB page-by-page scanner ----------

func scanSQLiteDB(f *os.File, fileSize int64, pageSize int, acc *uriAccumulator) error {
	buf := make([]byte, pageSize)
	for pageIdx := int64(0); pageIdx*int64(pageSize) < fileSize; pageIdx++ {
		pageOff := pageIdx * int64(pageSize)
		toRead := pageSize
		if pageOff+int64(toRead) > fileSize {
			toRead = int(fileSize - pageOff)
		}
		n, err := io.ReadFull(f, buf[:toRead])
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		if n == 0 {
			break
		}
		hdrOff := 0
		if pageIdx == 0 {
			hdrOff = 100
		}
		scanSQLitePage(buf[:n], hdrOff, pageOff, "sqlite_cell", "sqlite_unallocated", acc)
	}
	return nil
}

// ---------- SQLite WAL frame-by-frame scanner ----------

func scanSQLiteWAL(f *os.File, fileSize int64, pageSize int, acc *uriAccumulator) error {
	if fileSize <= walHeaderSize {
		return nil
	}
	if _, err := f.Seek(walHeaderSize, io.SeekStart); err != nil {
		return err
	}
	frameSize := walFrameHdr + pageSize
	buf := make([]byte, frameSize)
	pos := int64(walHeaderSize)
	for pos < fileSize {
		toRead := frameSize
		if pos+int64(toRead) > fileSize {
			toRead = int(fileSize - pos)
		}
		n, err := io.ReadFull(f, buf[:toRead])
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		if n <= walFrameHdr {
			break
		}
		pageNo := binary.BigEndian.Uint32(buf[0:4])
		pageData := buf[walFrameHdr:n]
		hdrOff := 0
		if pageNo == 1 {
			hdrOff = 100
		}
		scanSQLitePage(pageData, hdrOff, pos+walFrameHdr, "wal_cell", "wal_unallocated", acc)
		pos += int64(n)
	}
	return nil
}

type byteRange struct {
	start int
	end   int
}

// scanSQLitePage extracts exact file:/// text columns from valid B-tree leaf
// cells first, then runs raw URI carving across uncovered slack/unallocated bytes.
func scanSQLitePage(page []byte, hdrOff int, pageFileOff int64, cellRegion, unallocRegion string, acc *uriAccumulator) {
	var covered []byteRange
	if hdrOff+8 <= len(page) {
		pageType := page[hdrOff]
		if pageType == 0x0d || pageType == 0x0a {
			cellCount := int(binary.BigEndian.Uint16(page[hdrOff+3 : hdrOff+5]))
			ptrStart := hdrOff + 8
			if ptrStart+cellCount*2 <= len(page) {
				for i := 0; i < cellCount; i++ {
					cellOff := int(binary.BigEndian.Uint16(page[ptrStart+i*2 : ptrStart+i*2+2]))
					if cellOff < ptrStart+cellCount*2 || cellOff >= len(page) {
						continue
					}
					covered = extractLeafCellURIs(page, cellOff, pageType == 0x0d, pageFileOff, cellRegion, acc, covered)
				}
			}
		}
	}
	scanBytesForFileURIs(page, pageFileOff, unallocRegion, covered, acc)
}

func extractLeafCellURIs(page []byte, cellOff int, isTableLeaf bool, pageFileOff int64, region string, acc *uriAccumulator, covered []byteRange) []byteRange {
	pos := cellOff
	payloadLen, n := readSQLiteVarint(page[pos:])
	if n == 0 || payloadLen == 0 {
		return covered
	}
	pos += n
	if isTableLeaf {
		_, rn := readSQLiteVarint(page[pos:])
		if rn == 0 {
			return covered
		}
		pos += rn
	}
	if pos >= len(page) {
		return covered
	}

	payloadEnd := pos + int(payloadLen)
	if payloadEnd > len(page) {
		payloadEnd = len(page)
	}
	rec := page[pos:payloadEnd]

	hdrLen, hn := readSQLiteVarint(rec)
	if hn == 0 || int(hdrLen) > len(rec) || int(hdrLen) < hn {
		return covered
	}

	var serialTypes []uint64
	hPos := hn
	for hPos < int(hdrLen) {
		st, sn := readSQLiteVarint(rec[hPos:hdrLen])
		if sn == 0 {
			return covered
		}
		serialTypes = append(serialTypes, st)
		hPos += sn
	}

	valPos := int(hdrLen)
	for _, st := range serialTypes {
		colLen, isText := sqliteSerialTypeLen(st)
		if colLen < 0 || valPos+colLen > len(rec) {
			break
		}
		if isText && colLen > len("file:///") {
			col := rec[valPos : valPos+colLen]
			if bytes.HasPrefix(col, []byte("file:///")) {
				startInPage := pos + valPos
				endInPage := startInPage + colLen
				covered = append(covered, byteRange{start: startInPage, end: endInPage})
				rawURI := string(col)
				if clean := trimControlBytes(rawURI); clean != "" {
					acc.add(clean, region, pageFileOff+int64(startInPage), true)
				}
			}
		}
		valPos += colLen
	}
	return covered
}

func readSQLiteVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	var v uint64
	for i := 0; i < 8 && i < len(b); i++ {
		c := b[i]
		v = (v << 7) | uint64(c&0x7f)
		if c&0x80 == 0 {
			return v, i + 1
		}
	}
	if len(b) < 9 {
		return 0, 0
	}
	v = (v << 8) | uint64(b[8])
	return v, 9
}

func sqliteSerialTypeLen(st uint64) (length int, isText bool) {
	switch st {
	case 0, 8, 9:
		return 0, false
	case 1:
		return 1, false
	case 2:
		return 2, false
	case 3:
		return 3, false
	case 4:
		return 4, false
	case 5:
		return 6, false
	case 6, 7:
		return 8, false
	case 10, 11:
		return -1, false
	default:
		if st >= 12 {
			if st%2 == 0 {
				return int((st - 12) / 2), false
			}
			return int((st - 13) / 2), true
		}
		return -1, false
	}
}

// ---------- Raw chunked stream & byte scanner ----------

func scanRawStream(f *os.File, fileSize int64, region string, acc *uriAccumulator) error {
	buf := make([]byte, rawChunkSize+rawOverlap)
	carry := 0
	var fileOff int64
	for fileOff < fileSize {
		toRead := rawChunkSize
		if fileOff+int64(toRead) > fileSize {
			toRead = int(fileSize - fileOff)
		}
		n, err := io.ReadFull(f, buf[carry:carry+toRead])
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		if n == 0 {
			break
		}
		window := buf[:carry+n]
		windowBaseOff := fileOff - int64(carry)
		scanBytesForFileURIs(window, windowBaseOff, region, nil, acc)

		fileOff += int64(n)
		if carry+n > rawOverlap {
			copy(buf[:rawOverlap], window[len(window)-rawOverlap:])
			carry = rawOverlap
		} else {
			carry = len(window)
		}
	}
	return nil
}

var (
	fileURIPrefix    = []byte("file:///")
	adjacentMarkers  = [][]byte{
		[]byte("file:///"),
		[]byte("http://"),
		[]byte("https://"),
		[]byte("urn:uuid:"),
		[]byte("inode/directory"),
		[]byte("application/"),
	}
)

func scanBytesForFileURIs(data []byte, baseFileOff int64, region string, covered []byteRange, acc *uriAccumulator) {
	searchFrom := 0
	for searchFrom < len(data) {
		rel := bytes.Index(data[searchFrom:], fileURIPrefix)
		if rel < 0 {
			return
		}
		start := searchFrom + rel
		searchFrom = start + len(fileURIPrefix)

		if isInsideCovered(start, covered) {
			continue
		}

		end := start + len(fileURIPrefix)
		limit := start + maxURILen
		if limit > len(data) {
			limit = len(data)
		}
		for end < limit {
			if isInsideCovered(end, covered) {
				break
			}
			b := data[end]
			if !isURIByte(b) {
				break
			}
			end++
		}

		cand := data[start:end]
		// Stop before any concatenated adjacent SQLite text column (e.g. another URI or MIME type).
		for _, marker := range adjacentMarkers {
			if idx := bytes.Index(cand[len(fileURIPrefix):], marker); idx >= 0 {
				cand = cand[:len(fileURIPrefix)+idx]
			}
		}

		rawURI := trimTrailingURIArtifacts(string(cand))
		if len(rawURI) > len("file:///") {
			acc.add(rawURI, region, baseFileOff+int64(start), false)
		}
		if start+len(cand) > searchFrom {
			searchFrom = start + len(cand)
		}
	}
}

func isInsideCovered(pos int, covered []byteRange) bool {
	for _, r := range covered {
		if pos >= r.start && pos < r.end {
			return true
		}
	}
	return false
}

func isURIByte(b byte) bool {
	if b <= 0x20 || b >= 0x7f {
		return false
	}
	switch b {
	case '"', '\'', '<', '>', '\\', '|', '`', '{', '}', '^':
		return false
	}
	return true
}

func trimControlBytes(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

func trimTrailingURIArtifacts(s string) string {
	// Trim trailing incomplete percent-escape (e.g. trailing "%" or "%2").
	for len(s) > len("file:///") {
		if strings.HasSuffix(s, "%") {
			s = s[:len(s)-1]
			continue
		}
		if len(s) >= 2 && s[len(s)-2] == '%' && isHexChar(s[len(s)-1]) {
			s = s[:len(s)-2]
			continue
		}
		break
	}
	// Trim trailing SQLite record delimiter artifacts (semicolons/commas) that
	// are rarely part of filenames.
	s = strings.TrimRight(s, ";,")
	return s
}

func isHexChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func decodeFileURI(rawURI string) (string, bool) {
	if !strings.HasPrefix(rawURI, "file:///") {
		return "", false
	}
	encodedPath := rawURI[len("file://"):] // keeps leading "/"
	if encodedPath == "" || encodedPath == "/" {
		return "", false
	}
	decoded, err := url.PathUnescape(encodedPath)
	if err != nil {
		decoded = tolerantPercentUnescape(encodedPath)
	}
	if decoded == "" || decoded == "/" {
		return "", false
	}
	for i := 0; i < len(decoded); i++ {
		if decoded[i] < 0x20 || decoded[i] == 0x7f {
			return "", false
		}
	}
	// Collapse redundant slashes while preserving leading "/".
	for strings.Contains(decoded, "//") {
		decoded = strings.ReplaceAll(decoded, "//", "/")
	}
	if !strings.HasPrefix(decoded, "/") || decoded == "/" {
		return "", false
	}
	if len(decoded) > 1 {
		decoded = strings.TrimRight(decoded, "/")
	}
	return decoded, true
}

func tolerantPercentUnescape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHexChar(s[i+1]) && isHexChar(s[i+2]) {
			hi := fromHex(s[i+1])
			lo := fromHex(s[i+2])
			b.WriteByte((hi << 4) | lo)
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func fromHex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// ---------- Suspicious staging hint classification ----------

var (
	archiveSuffixes = []string{
		".tar.gz",
		".tar.bz2",
		".tar.xz",
		".tgz",
		".tbz2",
		".txz",
		".zip",
		".tar",
		".7z",
		".rar",
	}

	executableSuffixes = []string{
		".sh",
		".bash",
		".elf",
		".bin",
		".py",
		".pl",
		".rb",
		".so",
		".out",
		".run",
		".exe",
		".appimage",
	}

	standardXDGHomeDirs = map[string]bool{
		"desktop":   true,
		"documents": true,
		"downloads": true,
		"music":     true,
		"pictures":  true,
		"public":    true,
		"templates": true,
		"videos":    true,
		"snap":      true,
	}

	benignHomeDotEntries = map[string]bool{
		".cache":                    true,
		".config":                   true,
		".local":                    true,
		".thumbnails":               true,
		".mozilla":                  true,
		".thunderbird":              true,
		".gnupg":                    true,
		".bashrc":                   true,
		".profile":                  true,
		".bash_logout":              true,
		".dmrc":                     true,
		".face":                     true,
		".xauthority":               true,
		".sudo_as_admin_successful": true,
	}

	benignTmpDotDirs = map[string]bool{
		".x11-unix":  true,
		".ice-unix":  true,
		".font-unix": true,
		".test-unix": true,
		".xim-unix":  true,
	}

	benignExtensionlessNames = map[string]bool{
		"readme":    true,
		"license":   true,
		"copying":   true,
		"makefile":  true,
		"changelog": true,
		"authors":   true,
		"todo":      true,
		"install":   true,
		"news":      true,
		"notice":    true,
	}
)

func buildParentDirSet(records []uriRecord) map[string]bool {
	parents := make(map[string]bool, len(records))
	for _, r := range records {
		cur := path.Dir(r.decodedPath)
		for cur != "/" && cur != "." && cur != "" {
			if parents[cur] {
				break
			}
			parents[cur] = true
			cur = path.Dir(cur)
		}
	}
	return parents
}

func assessStagingHint(decodedPath string, parentDirs map[string]bool) (bool, []string) {
	lp := strings.ToLower(decodedPath)
	base := strings.ToLower(path.Base(decodedPath))
	var reasons []string

	for _, ext := range archiveSuffixes {
		if strings.HasSuffix(base, ext) {
			reasons = append(reasons, "archive_file")
			break
		}
	}

	inHome := strings.HasPrefix(lp, "/home/")
	inTmp := strings.HasPrefix(lp, "/tmp/") || strings.HasPrefix(lp, "/var/tmp/") || strings.HasPrefix(lp, "/dev/shm/")

	if inHome || inTmp {
		if hasSuspiciousHiddenSegment(lp, inHome) {
			reasons = append(reasons, "hidden_path")
		}
		for _, ext := range executableSuffixes {
			if strings.HasSuffix(base, ext) {
				reasons = append(reasons, "executable_like")
				break
			}
		}
		if isExtensionlessBinaryCandidate(decodedPath, lp, base, inHome, parentDirs) {
			reasons = append(reasons, "extensionless_binary_candidate")
		}
	}

	return len(reasons) > 0, reasons
}

func hasSuspiciousHiddenSegment(lp string, inHome bool) bool {
	parts := strings.Split(strings.TrimPrefix(lp, "/"), "/")
	startIdx := 1 // skip "tmp" / "dev"
	if inHome {
		startIdx = 2 // skip "home", "<user>"
	}
	for i := startIdx; i < len(parts); i++ {
		seg := parts[i]
		if len(seg) < 2 || seg[0] != '.' || seg == ".." {
			continue
		}
		if inHome && i == 2 && benignHomeDotEntries[seg] {
			continue
		}
		if !inHome && benignTmpDotDirs[seg] {
			continue
		}
		return true
	}
	return false
}

func isExtensionlessBinaryCandidate(decodedPath, lp, base string, inHome bool, parentDirs map[string]bool) bool {
	if parentDirs[decodedPath] {
		return false
	}
	if base == "" || base[0] == '.' || strings.Contains(base, ".") {
		return false
	}
	if benignExtensionlessNames[base] {
		return false
	}
	if inHome {
		parts := strings.Split(strings.TrimPrefix(lp, "/"), "/")
		// "/home/<user>" itself is a home directory.
		if len(parts) <= 2 {
			return false
		}
		// Standard top-level XDG folder directly under "/home/<user>/" (e.g. Documents).
		if len(parts) == 3 && standardXDGHomeDirs[base] {
			return false
		}
	}
	return true
}

func inferUserFromPath(p string) string {
	norm := "/" + strings.TrimLeft(strings.ReplaceAll(p, `\`, "/"), "/")
	parts := strings.Split(strings.TrimPrefix(norm, "/"), "/")
	for i := 0; i < len(parts); i++ {
		seg := strings.ToLower(parts[i])
		if seg == "home" && i+1 < len(parts) && parts[i+1] != "" {
			return parts[i+1]
		}
		if seg == "root" {
			return "root"
		}
	}
	return ""
}
