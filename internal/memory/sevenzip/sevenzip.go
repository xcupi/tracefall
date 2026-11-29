// Package sevenzip reads the 7z container well enough to treat a stored
// (Copy-mode) archive as the file it holds, without extracting it.
//
// # Why this exists
//
// The memory image for the case this was written for is kept as a
// 4.4 TB 7z archive whose single entry is the raw image, stored with the
// Copy coder (no compression). The evidence share delivers ~100 MB/s and
// the local disk has ~328 GB free, so extracting it is not an option and
// the archive must be read in place: the raw image's bytes sit at offset 32
// of the archive and are addressed directly. The same is true of the
// multi-volume archive behind it (four volumes, 6.6 TB), which is one 7z
// stream split at fixed boundaries.
//
// # What is supported, and what is refused
//
// Only what those archives are: an uncompressed header, one Copy coder per
// folder, one packed stream per folder and one sub-stream per folder.
// Anything else -- an EncodedHeader (the header itself compressed), LZMA or
// any other coder, a complex coder, several sub-streams in a folder, an
// external header -- is refused with an error that says what was found and
// what is supported. Refusing is deliberate: a reader that guessed at a
// compressed stream would produce bytes that are not the image, and every
// hash and every finding after that would be wrong without saying so.
//
// # Integrity
//
// The reader checks the two CRC32s the format itself carries: the start
// header's CRC and the next header's CRC, so a damaged header is an error
// rather than a plausible-looking entry list. The per-entry CRC32 (when the
// header carries one) is exposed on Entry so a caller can verify the data in
// the same pass that hashes it; this package does not read the data on Open.
//
// # Multi-volume
//
// A split archive is one byte stream cut at fixed boundaries, so volumes are
// concatenated in numeric order and reads are split at the boundaries. The
// header's own arithmetic (32 + NextHeaderOffset + NextHeaderSize) must equal
// the summed volume sizes exactly: that single check proves no volume is
// missing, none is truncated, and nothing extra follows the archive. The
// numbering is checked too, so a missing .002 with a .003 present is reported
// as the missing volume it is.
package sevenzip

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Sentinel errors. Callers classify on them; every one is returned wrapped in
// a message that names the file or the number involved.
var (
	// ErrNotSevenZip means the file does not start with the 7z signature, or
	// its header is not the uncompressed header this reader understands.
	ErrNotSevenZip = errors.New("not a 7z archive")
	// ErrHeaderCRC means a header checksum does not match its bytes.
	ErrHeaderCRC = errors.New("7z header checksum mismatch")
	// ErrEncodedHeader means the header is itself a compressed stream.
	ErrEncodedHeader = errors.New("the 7z header is compressed (EncodedHeader)")
	// ErrUnsupportedCoder means the archive uses a coder other than Copy.
	ErrUnsupportedCoder = errors.New("the 7z archive uses a coder other than Copy")
	// ErrMissingVolume means a volume of a split archive is absent.
	ErrMissingVolume = errors.New("a 7z volume is missing")
	// ErrSizeMismatch means the volume sizes and the header disagree.
	ErrSizeMismatch = errors.New("the 7z volume sizes do not match the header")
	// ErrIncomplete means the part of the archive the start header points
	// at holds no header at all: the volumes have their final sizes but
	// the archive was never finished.
	ErrIncomplete = errors.New("the 7z archive is incomplete")
	// ErrCorrupt means the header is structurally malformed.
	ErrCorrupt = errors.New("the 7z header is malformed")
	// ErrNotImageArchive means the archive does not hold exactly one file,
	// so it is not a wrapped memory image.
	ErrNotImageArchive = errors.New("the archive does not hold exactly one file")
)

// signature is the 6-byte 7z magic.
var signature = []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}

// Entry is one file in the archive.
type Entry struct {
	// Name is the UTF-16 name the header carries.
	Name string
	// Index is the file's position in the header's file list.
	Index int
	// Offset is the entry's first byte as an offset into the archive
	// stream (the concatenation of its volumes), not into a volume.
	Offset int64
	// Size is the entry's length in bytes.
	Size int64
	// CRC32 is the CRC32 the header stores for this entry's bytes, when
	// HasCRC32 is true. For a Copy coder it is the CRC of the stored data,
	// which is the raw file.
	CRC32    uint32
	HasCRC32 bool
	// Stream is false for an entry with no data (a directory, or an empty
	// file recorded as an empty stream).
	Stream bool
}

// Volume is one file of a (possibly split) archive.
type Volume struct {
	Path string
	Size int64
}

// Archive is an opened 7z archive. It is read-only: no method writes.
type Archive struct {
	path    string
	volumes []Volume
	total   int64
	entries []Entry
	method  string

	stream *streamReader
}

// LooksLikeArchive reports whether path has the name of a 7z archive or of
// the first or a later volume of a split one.
func LooksLikeArchive(path string) bool {
	if strings.HasSuffix(strings.ToLower(path), ".7z") {
		return true
	}
	return volumeSuffix(path) != ""
}

// volumeSuffix returns ".NNN" when path is a split volume name
// (base.7z.NNN), else "".
func volumeSuffix(path string) string {
	i := strings.LastIndexByte(path, '.')
	if i < 0 || i == len(path)-1 {
		return ""
	}
	digits := path[i+1:]
	if len(digits) < 3 || len(digits) > 6 {
		return ""
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return ""
		}
	}
	if !strings.HasSuffix(strings.ToLower(path[:i]), ".7z") {
		return ""
	}
	if n, err := strconv.Atoi(path[i+1:]); err != nil || n < 1 {
		return ""
	}
	return path[i:]
}

var volumeNameRe = regexp.MustCompile(`^(.*\.7z)\.(\d{3,6})$`)

// VolumePaths returns the files that make up the archive at path, in order.
// path must be the archive itself (base.7z) or its first volume
// (base.7z.001); a later volume is refused with a message that names the
// first one. Numbering is validated: a gap is an error, not an end.
func VolumePaths(path string) ([]string, error) {
	if !LooksLikeArchive(path) {
		return nil, fmt.Errorf("%s: %w", path, ErrNotSevenZip)
	}
	sfx := volumeSuffix(path)
	if sfx == "" {
		// A single-file archive. It must exist; the caller's error should
		// name the path, so let os.Stat produce it.
		if _, err := os.Stat(path); err != nil {
			return nil, err
		}
		return []string{path}, nil
	}
	base := path[:len(path)-len(sfx)]
	n, err := strconv.Atoi(sfx[1:])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, ErrNotSevenZip)
	}
	if n != 1 {
		return nil, fmt.Errorf("%s is volume %03d of a split archive; open its first volume (%s.001) instead", path, n, base)
	}
	dir := filepath.Dir(base)
	prefix := filepath.Base(base) + "."
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	type vol struct {
		n    int
		path string
	}
	var vols []vol
	for _, de := range ents {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		digits := name[len(prefix):]
		if len(digits) < 3 || len(digits) > 6 {
			continue
		}
		m, err := strconv.Atoi(digits)
		if err != nil {
			continue
		}
		vols = append(vols, vol{n: m, path: filepath.Join(dir, name)})
	}
	if len(vols) == 0 {
		return nil, fmt.Errorf("%s: %w", path, os.ErrNotExist)
	}
	sort.Slice(vols, func(i, j int) bool { return vols[i].n < vols[j].n })
	for i, v := range vols {
		if v.n != i+1 {
			return nil, fmt.Errorf("%w: volume %03d is missing from %s (volume %03d is present)", ErrMissingVolume, i+1, base, v.n)
		}
	}
	out := make([]string, len(vols))
	for i, v := range vols {
		out[i] = v.path
	}
	return out, nil
}

// Open parses the archive at path (base.7z or base.7z.001) and returns it
// with its volumes open. It reads the signature header and the next header,
// never the file data.
func Open(path string) (*Archive, error) {
	paths, err := VolumePaths(path)
	if err != nil {
		return nil, err
	}
	a := &Archive{path: paths[0], method: "Copy"}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if st.IsDir() {
			return nil, fmt.Errorf("%s is a directory, not a 7z volume", p)
		}
		a.volumes = append(a.volumes, Volume{Path: p, Size: st.Size()})
		a.total += st.Size()
	}
	if len(a.volumes) > 1 {
		first := a.volumes[0].Size
		for i, v := range a.volumes {
			last := i == len(a.volumes)-1
			switch {
			case !last && v.Size != first:
				return nil, fmt.Errorf("%w: %s is %d bytes but %s is %d; every volume but the last must be the same size", ErrSizeMismatch, filepath.Base(v.Path), v.Size, filepath.Base(a.volumes[0].Path), first)
			case last && v.Size > first:
				return nil, fmt.Errorf("%w: the last volume %s is %d bytes, larger than the volume size %d", ErrSizeMismatch, filepath.Base(v.Path), v.Size, first)
			}
		}
	}

	s, err := openStream(a.volumes)
	if err != nil {
		return nil, err
	}
	a.stream = s

	var sig [32]byte
	if _, err := s.ReadAt(sig[:], 0); err != nil {
		return nil, fmt.Errorf("%s: reading the 7z signature header: %w", a.path, err)
	}
	if string(sig[:6]) != string(signature) {
		return nil, fmt.Errorf("%s: %w", a.path, ErrNotSevenZip)
	}
	if crc32Of(sig[12:32]) != le32(sig[8:12]) {
		return nil, fmt.Errorf("%w in the start header of %s", ErrHeaderCRC, a.path)
	}
	nextOff := int64(le64(sig[12:20]))
	nextSize := int64(le64(sig[20:28]))
	nextCRC := le32(sig[28:32])

	// The header's own arithmetic against the volume sizes is the check
	// that the whole archive is here.
	if want := 32 + nextOff + nextSize; want != a.total {
		return nil, fmt.Errorf("%w: the header describes %d bytes (32 + next header at %d of %d bytes) but the volume(s) hold %d; a volume is missing, truncated, or the archive has trailing data", ErrSizeMismatch, want, nextOff, nextSize, a.total)
	}
	if nextSize == 0 {
		a.entries = []Entry{}
		return a, nil
	}
	if nextSize > 64<<20 {
		return nil, fmt.Errorf("%w: the next header is %d bytes, which is implausible for a 7z header and is not read", ErrCorrupt, nextSize)
	}
	h := make([]byte, nextSize)
	if _, err := s.ReadAt(h, 32+nextOff); err != nil {
		return nil, fmt.Errorf("%s: reading the 7z next header: %w", a.path, err)
	}
	if allZero(h) {
		return nil, fmt.Errorf("%w: the next header at offset %d is %d zero bytes, so the volumes have their final sizes but the archive was never finished (or its last volume was not fully written)", ErrIncomplete, 32+nextOff, nextSize)
	}
	if crc32Of(h) != nextCRC {
		return nil, fmt.Errorf("%w in the next header of %s", ErrHeaderCRC, a.path)
	}
	entries, method, err := parseNextHeader(h)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", a.path, err)
	}
	a.entries = entries
	if method != "" {
		a.method = method
	}
	return a, nil
}

// Entries returns the archive's files in header order.
func (a *Archive) Entries() []Entry {
	out := make([]Entry, len(a.entries))
	copy(out, a.entries)
	return out
}

// Volumes returns the archive's files in order.
func (a *Archive) Volumes() []Volume {
	out := make([]Volume, len(a.volumes))
	copy(out, a.volumes)
	return out
}

// VolumePaths returns the paths of the archive's volumes in order.
func (a *Archive) VolumePaths() []string {
	out := make([]string, len(a.volumes))
	for i, v := range a.volumes {
		out[i] = v.Path
	}
	return out
}

// TotalBytes is the summed size of the volumes.
func (a *Archive) TotalBytes() int64 { return a.total }

// Method names the coder the archive uses for its file streams.
func (a *Archive) Method() string { return a.method }

// ImageEntry returns the archive's single file entry: the raw image a
// memory pipeline reads. An archive holding anything other than exactly one
// file with data is refused, because "read the image" is then ambiguous.
func (a *Archive) ImageEntry() (Entry, error) {
	var found []Entry
	for _, e := range a.entries {
		if e.Stream {
			found = append(found, e)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return Entry{}, fmt.Errorf("%w: it has no file with data", ErrNotImageArchive)
	default:
		return Entry{}, fmt.Errorf("%w: it has %d files with data (%s); a memory image archive holds one", ErrNotImageArchive, len(found), entryNames(found, 4))
	}
}

func entryNames(es []Entry, max int) string {
	var names []string
	for i, e := range es {
		if i == max {
			names = append(names, fmt.Sprintf("and %d more", len(es)-max))
			break
		}
		names = append(names, strconv.Quote(e.Name))
	}
	return strings.Join(names, ", ")
}

// ReaderAt returns a read-only view of one entry's bytes. The view is valid
// until Close.
func (a *Archive) ReaderAt(e Entry) io.ReaderAt {
	return entryReader{s: a.stream, base: e.Offset, size: e.Size}
}

// ReaderAt is ReaderAt for the archive's single file entry.
func (a *Archive) ImageReaderAt() (io.ReaderAt, Entry, error) {
	e, err := a.ImageEntry()
	if err != nil {
		return nil, Entry{}, err
	}
	return a.ReaderAt(e), e, nil
}

// Close releases the volumes.
func (a *Archive) Close() error {
	if a.stream == nil {
		return nil
	}
	err := a.stream.Close()
	a.stream = nil
	return err
}

// Probe reports whether path is a Copy-mode 7z archive holding exactly one
// file, and returns that entry. It reads only headers; a caller uses it to
// decide whether a file is a wrapped memory image.
func Probe(path string) (Entry, bool) {
	if !LooksLikeArchive(path) {
		return Entry{}, false
	}
	a, err := Open(path)
	if err != nil {
		return Entry{}, false
	}
	defer a.Close()
	e, err := a.ImageEntry()
	if err != nil {
		return Entry{}, false
	}
	return e, true
}

// entryReader reads an entry's bytes, translating offsets into the archive
// stream. Reads past the entry's end behave like a file's.
type entryReader struct {
	s    *streamReader
	base int64
	size int64
}

func (r entryReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("sevenzip: negative offset %d", off)
	}
	if off >= r.size {
		return 0, io.EOF
	}
	want := len(p)
	if int64(len(p)) > r.size-off {
		p = p[:r.size-off]
	}
	n, err := r.s.ReadAt(p, r.base+off)
	if err == nil && n < want {
		err = io.EOF
	}
	return n, err
}

// streamReader reads the concatenation of the volumes. Reads are split at
// volume boundaries; each part is read with its own ReadAt, so a request
// spanning three volumes stays three reads.
type streamReader struct {
	parts []streamPart
	files []*os.File
	total int64
}

type streamPart struct {
	off  int64
	size int64
	f    *os.File
}

func openStream(vols []Volume) (*streamReader, error) {
	s := &streamReader{}
	var off int64
	for _, v := range vols {
		f, err := os.Open(v.Path) // read-only; volumes are evidence
		if err != nil {
			s.Close()
			return nil, err
		}
		s.files = append(s.files, f)
		s.parts = append(s.parts, streamPart{off: off, size: v.Size, f: f})
		off += v.Size
	}
	s.total = off
	return s, nil
}

func (s *streamReader) Close() error {
	var first error
	for _, f := range s.files {
		if err := f.Close(); err != nil && first == nil {
			first = err
		}
	}
	s.files = nil
	s.parts = nil
	return first
}

// ReadAt implements io.ReaderAt over the concatenated volumes.
func (s *streamReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("sevenzip: negative offset %d", off)
	}
	if off >= s.total {
		return 0, io.EOF
	}
	want := len(p)
	if int64(want) > s.total-off {
		want = int(s.total - off)
	}
	n := 0
	for n < want {
		abs := off + int64(n)
		part := s.partFor(abs)
		if part == nil {
			return n, io.ErrUnexpectedEOF
		}
		rel := abs - part.off
		span := part.size - rel
		if span > int64(want-n) {
			span = int64(want - n)
		}
		got, err := part.f.ReadAt(p[n:n+int(span)], rel)
		n += got
		if err != nil {
			return n, err
		}
		if got != int(span) {
			return n, io.ErrUnexpectedEOF
		}
	}
	if want < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (s *streamReader) partFor(off int64) *streamPart {
	lo, hi := 0, len(s.parts)
	for lo < hi {
		mid := (lo + hi) / 2
		p := &s.parts[mid]
		switch {
		case off < p.off:
			hi = mid
		case off >= p.off+p.size:
			lo = mid + 1
		default:
			return p
		}
	}
	return nil
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func le64(b []byte) uint64 {
	var v uint64
	for i := 7; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v
}
