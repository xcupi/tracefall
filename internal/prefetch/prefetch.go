// Package prefetch reads raw Windows Prefetch (.pf) files directly from
// their binary form.
//
// Prefetch is one of the highest-value execution artifacts on a Windows
// system: it records that a program ran, how many times, when it last
// ran (and on Windows 8 and later, the last eight times), and which
// files and directories it touched while starting. Tracefall previously
// classified .pf as a recognized-but-unparsed artifact; this reads it.
//
// The format is implemented against libyal's "Windows Prefetch File (PF)
// format" specification. Supported format versions:
//
//	17  Windows XP / 2003
//	23  Windows Vista / 7
//	26  Windows 8.0 / 8.1
//	30  Windows 10   (both file-information variants)
//	31  Windows 11
//
// # Compression
//
// Windows 10 and 11 store Prefetch files LZXPRESS-Huffman compressed
// behind a "MAM\x04" header. Both forms are read natively: a compressed
// file is decompressed in memory (see internal/lzxpress) and the result
// is handed to the same SCCA parser the uncompressed form uses, so the
// two produce identical events for identical content. There is one
// parser, not two.
//
// Decompression is an in-memory parser step. The evidence on disk is
// never modified, never rewritten, and never replaced by its
// decompressed form -- the file's hash and provenance continue to
// describe the bytes as collected.
//
// A MAM container using some other compression method (the algorithm
// byte is not 0x04) is reported as a structured parse failure naming the
// reason, rather than guessed at.
//
// # Hostile input
//
// Every offset and count in the file is attacker-controlled. Each is
// bounds-checked against the actual file size before use, counts are
// capped, and strings are length-limited. A malformed file returns an
// error; it never panics, loops forever, or allocates without bound.
package prefetch

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/lzxpress"
)

var (
	// ErrNotPrefetch means the file carries no SCCA signature.
	ErrNotPrefetch = errors.New("prefetch: not a Windows Prefetch file (bad signature)")
	// ErrUnsupportedCompression means the MAM container declares a
	// compression method this package does not implement. Only LZXPRESS
	// Huffman (algorithm 0x04) is defined for Prefetch.
	ErrUnsupportedCompression = errors.New("prefetch: MAM container uses an unsupported compression method")
	// ErrDecompress means the MAM container is LZXPRESS Huffman but the
	// compressed stream could not be decompressed.
	ErrDecompress = errors.New("prefetch: MAM decompression failed")
	// ErrUnsupportedVersion means the SCCA signature is present but the
	// format version is one this package has no layout for.
	ErrUnsupportedVersion = errors.New("prefetch: unsupported Prefetch format version")
	// ErrCorrupt means the structure is invalid, truncated, or
	// self-inconsistent.
	ErrCorrupt = errors.New("prefetch: file is corrupt, truncated, or structurally invalid")
	// ErrLimitExceeded means a hard safety ceiling was reached.
	ErrLimitExceeded = errors.New("prefetch: file exceeds a safety limit")
)

const (
	headerSize = 84
	signature  = "SCCA"
	// mamMagic is the three-byte container tag; the fourth header byte
	// is the compression method, not part of the tag.
	mamMagic = "MAM"
	// mamCRCFlag, when set in the format byte, says a 4-byte CRC32 of
	// the decompressed data follows the size field -- so the header is
	// 12 bytes rather than 8.
	//
	// Verified against real Windows evidence rather than assumed: the
	// seven MAM\x84 containers in one image each decompressed to
	// EXACTLY their declared byte count when the stream was read from
	// offset 12, and to nothing at all from offset 8. Producing the
	// declared length by chance is not plausible.
	mamCRCFlag = 0x80
	// mamMethodMask isolates the compression method from the flags.
	mamMethodMask = 0x0F
	// mamXpressHuffman is the only compression method Windows uses for
	// Prefetch.
	mamXpressHuffman = 0x04
	// mamHeaderSize is the tag, format byte, and uncompressed size. A
	// container with the CRC flag set adds four more; see mamHeaderLen.
	mamHeaderSize = 8
)

// Limits bounds what one Prefetch file may consume.
type Limits struct {
	MaxFileBytes   int64
	MaxFilenames   int
	MaxVolumes     int
	MaxStringChars int
}

// DefaultLimits comfortably fit any real Prefetch file -- they are
// typically well under a megabyte and reference a few hundred files.
func DefaultLimits() Limits {
	return Limits{
		MaxFileBytes:   64 << 20, // 64 MiB
		MaxFilenames:   65536,
		MaxVolumes:     64,
		MaxStringChars: 32768,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = d.MaxFileBytes
	}
	if l.MaxFilenames <= 0 {
		l.MaxFilenames = d.MaxFilenames
	}
	if l.MaxVolumes <= 0 {
		l.MaxVolumes = d.MaxVolumes
	}
	if l.MaxStringChars <= 0 {
		l.MaxStringChars = d.MaxStringChars
	}
	return l
}

// Volume is one volume a prefetched executable touched.
type Volume struct {
	DevicePath   string
	SerialNumber uint32
	CreationTime time.Time
}

// Prefetch is one parsed .pf file.
type Prefetch struct {
	// Version is the SCCA format version (17/23/26/30/31).
	Version uint32
	// ExecutableName is the name recorded INSIDE the file, which is the
	// authoritative one -- the .pf filename can be renamed, this cannot.
	ExecutableName string
	// PrefetchHash is the path-hash component Windows puts in the .pf
	// filename. Reported as evidence, not recomputed.
	PrefetchHash uint32
	RunCount     uint32
	// LastRunTimes are the recorded execution times, most recent first.
	// Version 17 and 23 record one; 26 and later record up to eight.
	// Entries Windows left empty are dropped rather than reported as
	// year-1601 timestamps.
	LastRunTimes []time.Time
	// Filenames are the full paths the executable referenced while
	// starting, in the order the file lists them.
	Filenames []string
	Volumes   []Volume
	// ExecutablePath is the referenced filename that looks like the
	// executable itself, when one can be identified from the referenced
	// file list. Empty when it cannot -- never guessed.
	ExecutablePath string

	// Compressed records that the evidence was a MAM container that this
	// package decompressed. It describes HOW the file was stored, not
	// what it means: a compressed Prefetch file is neither more nor less
	// suspicious than an uncompressed one, and nothing downstream treats
	// it differently.
	Compressed bool
	// CompressedSize is the size of the original container, zero when the
	// file was not compressed. UncompressedSize is the size of the SCCA
	// data actually parsed.
	CompressedSize   int
	UncompressedSize int
}

// Sniff reports whether header looks like a Prefetch file. It matches
// both the plain SCCA form and the MAM-compressed wrapper, so a
// compressed file is still RECOGNIZED as Prefetch (and then reported as
// unreadable) rather than being mistaken for an unknown artifact.
func Sniff(header []byte) bool {
	if IsCompressed(header) {
		return true
	}
	return SniffUncompressed(header)
}

// SniffUncompressed reports whether header is a PLAIN Prefetch file --
// the SCCA signature at offset 4, after the version.
//
// This is the check content-based classification uses, and the
// distinction from Sniff matters. MAM is a general Windows compression
// container, not a Prefetch format: Windows wraps the application
// compatibility databases that live in the same directory
// (AgGlGlobalHistory.db, ResPriHMStaticDb.ebd and their siblings) in
// exactly the same container. Treating "MAM" as proof of Prefetch
// catalogued seven of those as Prefetch files in one real image and then
// failed every one of them, reporting an unsupported compression method
// for files that were never Prefetch to begin with.
//
// A compressed Prefetch file is still recognized -- by its .pf name,
// which is what actually distinguishes it -- and what is inside the
// container is checked after decompression, where it can be.
func SniffUncompressed(header []byte) bool {
	return len(header) >= 8 && string(header[4:8]) == signature
}

// IsCompressed reports whether header is the MAM-compressed variant.
//
// Matched on the three-byte tag alone, deliberately: a container using
// an unexpected compression method is still a compressed Prefetch file
// and must be reported as one, not mistaken for an unknown artifact.
func IsCompressed(header []byte) bool {
	return len(header) >= 4 && string(header[:3]) == mamMagic
}

// MAMHeaderLen returns the length of a MAM container's header, which
// depends on whether the format byte sets the CRC flag. Exported so a
// caller reading MAM containers directly does not have to re-derive it
// -- getting it wrong feeds the decompressor four bytes of CRC as if
// they were compressed data, which fails in a way that looks like a
// corrupt stream rather than a misread header.
func MAMHeaderLen(header []byte) int {
	if len(header) < 4 {
		return mamHeaderSize
	}
	return mamHeaderLen(header[3])
}

func mamHeaderLen(format byte) int {
	if format&mamCRCFlag != 0 {
		return mamHeaderSize + 4
	}
	return mamHeaderSize
}

// decompressMAM unwraps a MAM container into the SCCA bytes inside it.
//
// The declared uncompressed size in the header is attacker-controlled,
// so it is bounded by the same ceiling that bounds the file itself
// before a single byte is allocated.
func decompressMAM(data []byte, lim Limits) ([]byte, error) {
	if len(data) < mamHeaderSize {
		return nil, fmt.Errorf("%w: MAM header is %d bytes, need %d", ErrCorrupt, len(data), mamHeaderSize)
	}
	if method := data[3] & mamMethodMask; method != mamXpressHuffman {
		return nil, fmt.Errorf("%w: method 0x%02x", ErrUnsupportedCompression, method)
	}
	hdr := mamHeaderLen(data[3])
	if len(data) < hdr {
		return nil, fmt.Errorf("%w: MAM header is %d bytes, need %d", ErrCorrupt, len(data), hdr)
	}
	declared := int(binary.LittleEndian.Uint32(data[4:8]))
	if int64(declared) > lim.MaxFileBytes {
		return nil, fmt.Errorf("%w: MAM header declares %d decompressed bytes", ErrLimitExceeded, declared)
	}
	out, err := lzxpress.HuffmanDecompress(data[hdr:], declared, int(lim.MaxFileBytes))
	if err != nil {
		if errors.Is(err, lzxpress.ErrLimitExceeded) {
			return nil, fmt.Errorf("%w: %v", ErrLimitExceeded, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrDecompress, err)
	}
	return out, nil
}

// Parse reads one Prefetch file.
func Parse(path string, lim Limits) (p Prefetch, err error) {
	lim = lim.withDefaults()

	// The format is dense pointer-chasing over hostile bytes. Every read
	// is bounds-checked, but recovering here guarantees the package's
	// promise -- malformed evidence can never take the process down --
	// even if one of those checks is ever missed.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: recovered from %v", ErrCorrupt, r)
		}
	}()

	info, err := os.Stat(path)
	if err != nil {
		return Prefetch{}, err
	}
	if info.Size() > lim.MaxFileBytes {
		return Prefetch{}, fmt.Errorf("%w: file is %d bytes", ErrLimitExceeded, info.Size())
	}
	// Prefetch files are small; reading whole is simpler and safer than
	// seeking around a file whose own offsets cannot be trusted.
	data, err := os.ReadFile(path)
	if err != nil {
		return Prefetch{}, err
	}
	return ParseBytes(data, lim)
}

// ParseBytes parses an in-memory Prefetch file.
func ParseBytes(data []byte, lim Limits) (Prefetch, error) {
	lim = lim.withDefaults()

	// One parser, two containers. A MAM file is unwrapped here and the
	// SCCA bytes fall through to exactly the code an uncompressed file
	// takes, so compressed and uncompressed Prefetch cannot diverge.
	var compressed bool
	var compressedSize int
	if IsCompressed(data) {
		compressedSize = len(data)
		plain, err := decompressMAM(data, lim)
		if err != nil {
			return Prefetch{}, err
		}
		data = plain
		compressed = true
	}

	if len(data) < headerSize {
		return Prefetch{}, fmt.Errorf("%w: file is %d bytes, smaller than the 84-byte header", ErrCorrupt, len(data))
	}
	if string(data[4:8]) != signature {
		return Prefetch{}, ErrNotPrefetch
	}

	p := Prefetch{
		Version:          binary.LittleEndian.Uint32(data[0:4]),
		ExecutableName:   decodeUTF16(data[16:76]),
		PrefetchHash:     binary.LittleEndian.Uint32(data[76:80]),
		Compressed:       compressed,
		CompressedSize:   compressedSize,
		UncompressedSize: len(data),
	}

	fi := data[headerSize:]
	if len(fi) < 36 {
		return Prefetch{}, fmt.Errorf("%w: file information section is %d bytes, need at least 36", ErrCorrupt, len(fi))
	}
	metricsOffset := binary.LittleEndian.Uint32(fi[0:4])
	layout, ok := layoutFor(p.Version, metricsOffset)
	if !ok {
		return Prefetch{}, fmt.Errorf("%w: version %d", ErrUnsupportedVersion, p.Version)
	}
	if len(fi) < layout.minSize {
		return Prefetch{}, fmt.Errorf("%w: file information section is %d bytes, need %d", ErrCorrupt, len(fi), layout.minSize)
	}

	u32 := func(off int) uint32 { return binary.LittleEndian.Uint32(fi[off : off+4]) }

	filenameOffset := u32(16)
	filenameSize := u32(20)
	volumesOffset := u32(24)
	volumeCount := u32(28)
	volumesSize := u32(32)
	p.RunCount = u32(layout.runCountOffset)

	// Last run times.
	for i := 0; i < layout.runTimeCount; i++ {
		off := layout.runTimeOffset + i*8
		if off+8 > len(fi) {
			break
		}
		if t := fileTime(binary.LittleEndian.Uint64(fi[off : off+8])); !t.IsZero() {
			p.LastRunTimes = append(p.LastRunTimes, t)
		}
	}
	// Most recent first, and deduplicated: Windows repeats the newest
	// value into unused slots on some builds, and reporting the same
	// execution eight times would be inventing runs.
	sort.Slice(p.LastRunTimes, func(i, j int) bool { return p.LastRunTimes[i].After(p.LastRunTimes[j]) })
	p.LastRunTimes = dedupeTimes(p.LastRunTimes)

	// Referenced filenames: one NUL-terminated UTF-16 string after
	// another, within a bounded region.
	names, err := readFilenames(data, int(filenameOffset), int(filenameSize), lim)
	if err != nil {
		return Prefetch{}, err
	}
	p.Filenames = names
	p.ExecutablePath = findExecutablePath(p.ExecutableName, names)

	vols, err := readVolumes(data, int(volumesOffset), int(volumeCount), int(volumesSize), p.Version, lim)
	if err != nil {
		// A damaged volume section must not cost the execution evidence
		// that has already been read -- run count and last-run times are
		// the forensically important part.
		p.Volumes = nil
	} else {
		p.Volumes = vols
	}
	return p, nil
}

// fileInfoLayout captures the version-specific field positions.
type fileInfoLayout struct {
	minSize        int
	runTimeOffset  int
	runTimeCount   int
	runCountOffset int
}

// layoutFor returns the file-information layout for a format version.
//
// In Windows 10 1903+ (v30 variant 2, metricsOffset == 0x128 / 296) and
// Windows 11 24H2 (v31 / 0x1F, metricsOffset == 0x128 / 296), the file
// information section is 212 bytes and run_count sits at fi[116] (file offset
// 0xC8). In Windows 8/8.1 (v26) and Windows 10 pre-1903 (v30 variant 1,
// metricsOffset == 0x130 / 304), run_count sits at fi[124] (file offset 0xD0).
func layoutFor(version uint32, metricsOffset uint32) (fileInfoLayout, bool) {
	switch version {
	case 17:
		return fileInfoLayout{minSize: 68, runTimeOffset: 36, runTimeCount: 1, runCountOffset: 60}, true
	case 23:
		return fileInfoLayout{minSize: 156, runTimeOffset: 44, runTimeCount: 1, runCountOffset: 68}, true
	case 26:
		return fileInfoLayout{minSize: 212, runTimeOffset: 44, runTimeCount: 8, runCountOffset: 124}, true
	case 30:
		if metricsOffset == 0x128 {
			return fileInfoLayout{minSize: 212, runTimeOffset: 44, runTimeCount: 8, runCountOffset: 116}, true
		}
		return fileInfoLayout{minSize: 212, runTimeOffset: 44, runTimeCount: 8, runCountOffset: 124}, true
	case 31:
		if metricsOffset == 0x130 {
			return fileInfoLayout{minSize: 212, runTimeOffset: 44, runTimeCount: 8, runCountOffset: 124}, true
		}
		return fileInfoLayout{minSize: 212, runTimeOffset: 44, runTimeCount: 8, runCountOffset: 116}, true
	default:
		return fileInfoLayout{}, false
	}
}

// readFilenames decodes the filename strings section.
func readFilenames(data []byte, offset, size int, lim Limits) ([]string, error) {
	if size == 0 {
		return nil, nil
	}
	if offset < 0 || size < 0 || offset > len(data) || offset+size > len(data) {
		return nil, fmt.Errorf("%w: filename strings section (offset %d, size %d) is outside the file", ErrCorrupt, offset, size)
	}
	section := data[offset : offset+size]

	var out []string
	start := 0
	for i := 0; i+1 < len(section); i += 2 {
		if section[i] != 0 || section[i+1] != 0 {
			continue
		}
		if i > start {
			if s := decodeUTF16(section[start:i]); s != "" {
				out = append(out, s)
				if len(out) > lim.MaxFilenames {
					return nil, fmt.Errorf("%w: more than %d referenced filenames", ErrLimitExceeded, lim.MaxFilenames)
				}
			}
		}
		start = i + 2
	}
	// Ignore stray 1-3 byte alignment padding or truncated trailing UTF-16LE
	// code units after the final NUL-terminated string.
	if rem := len(section) - start; rem >= 4 {
		if s := decodeUTF16(section[start : start+(rem&^1)]); len(s) >= 2 {
			out = append(out, s)
		}
	}
	return out, nil
}

// readVolumes decodes the volume information entries.
func readVolumes(data []byte, offset, count, sectionSize int, version uint32, lim Limits) ([]Volume, error) {
	if count <= 0 || offset <= 0 {
		return nil, nil
	}
	if count > lim.MaxVolumes {
		count = lim.MaxVolumes
	}
	entrySize := 96
	switch version {
	case 17:
		entrySize = 40
	case 23, 26:
		entrySize = 104
	}
	if offset > len(data) {
		return nil, fmt.Errorf("%w: volume section outside the file", ErrCorrupt)
	}
	sectionEnd := len(data)
	if sectionSize > 0 && offset+sectionSize <= len(data) {
		sectionEnd = offset + sectionSize
	}

	out := make([]Volume, 0, count)
	for i := 0; i < count; i++ {
		base := offset + i*entrySize
		if base+entrySize > len(data) {
			break
		}
		e := data[base : base+entrySize]
		pathOffset := int(binary.LittleEndian.Uint32(e[0:4]))
		pathChars := int(binary.LittleEndian.Uint32(e[4:8]))
		v := Volume{
			CreationTime: fileTime(binary.LittleEndian.Uint64(e[8:16])),
			SerialNumber: binary.LittleEndian.Uint32(e[16:20]),
		}
		// The device path offset is relative to the START of the volume
		// information section, not to this entry.
		if pathChars > 0 && pathChars <= lim.MaxStringChars {
			s := offset + pathOffset
			n := pathChars * 2
			if s >= offset && s < len(data) {
				end := s + n
				if end > sectionEnd {
					end = sectionEnd
				}
				if end > len(data) {
					end = len(data)
				}
				if end > s {
					v.DevicePath = decodeUTF16(data[s:end])
				}
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// findExecutablePath picks the referenced file that IS the executable,
// by matching the name Windows recorded in the header. Returns "" when
// no referenced path matches -- the path is reported only when the
// evidence actually contains it.
func findExecutablePath(exeName string, filenames []string) string {
	if exeName == "" {
		return ""
	}
	want := "\\" + strings.ToUpper(exeName)
	for _, f := range filenames {
		if strings.HasSuffix(strings.ToUpper(f), want) {
			return f
		}
	}
	return ""
}

func dedupeTimes(times []time.Time) []time.Time {
	if len(times) == 0 {
		return nil
	}
	out := times[:1]
	for _, t := range times[1:] {
		if !t.Equal(out[len(out)-1]) {
			out = append(out, t)
		}
	}
	return out
}

// decodeUTF16 decodes little-endian UTF-16, stopping at the first NUL and
// discarding unpaired surrogates, BOMs, and non-printable control code units
// that can appear at truncated UTF-16LE string boundaries.
func decodeUTF16(b []byte) string {
	n := len(b) &^ 1
	u := make([]uint16, 0, n/2)
	for i := 0; i < n; i += 2 {
		c := binary.LittleEndian.Uint16(b[i : i+2])
		if c == 0 {
			break
		}
		// Handle UTF-16 surrogate pairs strictly so unpaired surrogates do not
		// become U+FFFD replacement characters.
		if c >= 0xD800 && c <= 0xDBFF {
			if i+3 < n {
				lo := binary.LittleEndian.Uint16(b[i+2 : i+4])
				if lo >= 0xDC00 && lo <= 0xDFFF {
					u = append(u, c, lo)
					i += 2
				}
			}
			continue
		}
		if c >= 0xDC00 && c <= 0xDFFF {
			continue
		}
		if c < 0x20 || c == 0x7F || c == 0xFEFF || c == 0xFFFD {
			continue
		}
		u = append(u, c)
	}
	return strings.TrimSpace(string(utf16.Decode(u)))
}

// fileTime converts a Windows FILETIME to a Go time, rejecting values
// outside a plausible range rather than placing an execution in 1601.
func fileTime(ft uint64) time.Time {
	if ft == 0 {
		return time.Time{}
	}
	const ticksPerSecond = 10_000_000
	const epochDelta = 11644473600
	t := time.Unix(int64(ft/ticksPerSecond)-epochDelta, int64(ft%ticksPerSecond)*100).UTC()
	if t.Year() < 1990 || t.Year() > 2200 {
		return time.Time{}
	}
	return t
}
