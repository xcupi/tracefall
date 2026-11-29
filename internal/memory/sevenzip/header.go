package sevenzip

import (
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"unicode/utf16"
)

// The 7z next header is a tree of properties. Only the parts that describe a
// stored file are interpreted; every other property is skipped by the length
// the format gives it, and a length that does not land exactly on the next
// property is an error. That is what makes an unknown-but-well-formed header
// readable and a malformed one refused.

// Property ids from the 7z format documentation.
const (
	kEnd            = 0x00
	kHeader         = 0x01
	kArchiveProps   = 0x02
	kAdditionalInfo = 0x03
	kMainStreams    = 0x04
	kFileInfo       = 0x05

	kPackInfo     = 0x06
	kUnpackInfo   = 0x07
	kSubStreams   = 0x08
	kSize         = 0x09
	kCRC          = 0x0A
	kFolder       = 0x0B
	kCodersUnpack = 0x0C
	kNumUnpack    = 0x0D

	// FilesInfo property ids. They are a different set from the streams
	// ids above, which is why they are named here rather than reused.
	kEmptyStream   = 0x0E
	kEmptyFile     = 0x0F
	kAnti          = 0x10
	kName          = 0x11
	kCTime         = 0x12
	kATime         = 0x13
	kMTime         = 0x14
	kWinAttributes = 0x15
	kComment       = 0x16
	kStartPos      = 0x18
	kDummy         = 0x19
	kEncodedHeader = 0x17
)

// parser walks the next header. Errors are recorded once and every method
// returns a zero value afterwards, so the parse reads as a straight sequence
// and a malformed header cannot index out of bounds.
type parser struct {
	b   []byte
	i   int
	err error
}

func (p *parser) fail(format string, args ...any) {
	if p.err == nil {
		p.err = fmt.Errorf(format, args...)
	}
}

func (p *parser) atEnd() bool { return p.i >= len(p.b) }

func (p *parser) byte() byte {
	if p.err != nil {
		return 0
	}
	if p.i >= len(p.b) {
		p.fail("%w: the header ends before its structure does", ErrCorrupt)
		return 0
	}
	v := p.b[p.i]
	p.i++
	return v
}

func (p *parser) bytes(n uint64) []byte {
	if p.err != nil {
		return nil
	}
	if n > uint64(len(p.b)-p.i) {
		p.fail("%w: the header ends before its structure does", ErrCorrupt)
		return nil
	}
	v := p.b[p.i : p.i+int(n)]
	p.i += int(n)
	return v
}

func (p *parser) skip(n uint64) {
	if p.err != nil {
		return
	}
	if n > uint64(len(p.b)-p.i) {
		p.fail("%w: a property length runs past the end of the header", ErrCorrupt)
		return
	}
	p.i += int(n)
}

// num reads a 7z variable-length number.
func (p *parser) num() uint64 {
	first := p.byte()
	if p.err != nil {
		return 0
	}
	var value uint64
	mask := byte(0x80)
	for i := 0; i < 8; i++ {
		if first&mask == 0 {
			return value | uint64(first&(mask-1))<<(8*i)
		}
		value |= uint64(p.byte()) << (8 * i)
		mask >>= 1
	}
	return value
}

func (p *parser) u32() uint32 {
	b := p.bytes(4)
	if b == nil {
		return 0
	}
	return le32(b)
}

// bits reads a most-significant-bit-first bit vector of n items.
func (p *parser) bits(n int) []bool {
	out := make([]bool, n)
	var b byte
	var mask byte
	for i := 0; i < n; i++ {
		if mask == 0 {
			b = p.byte()
			mask = 0x80
		}
		out[i] = b&mask != 0
		mask >>= 1
	}
	return out
}

// allDefined reads a "defined" byte followed, when zero, by a bit vector.
func (p *parser) allDefined(n int) []bool {
	switch p.byte() {
	case 1:
		out := make([]bool, n)
		for i := range out {
			out[i] = true
		}
		return out
	case 0:
		return p.bits(n)
	default:
		p.fail("%w: a defined-flags byte is neither 0 nor 1", ErrCorrupt)
		return make([]bool, n)
	}
}

func (p *parser) expect(id byte, what string) {
	if got := p.byte(); p.err == nil && got != id {
		p.fail("%w: expected %s (0x%02x), found 0x%02x", ErrCorrupt, what, id, got)
	}
}

type folder struct {
	// coderID is the single coder's id; Copy is the one-byte id 0x00.
	coderID []byte
	complex bool
	totalIn int
}

type streamInfo struct {
	packPos  int64
	packSize []uint64
	packCRC  []uint32
	hasPack  []bool

	folders     []folder
	unpackSize  []uint64
	folderCRC   []uint32
	hasFolder   []bool
	numSub      []int
	subSizes    [][]uint64
	subCRC      []uint32 // one slot per (folder, sub-stream) that needs one
	subCRCOK    []bool
	subCRCValid []bool
}

type fileInfo struct {
	names       []string
	emptyStream []bool
	emptyFile   []bool
}

// parseNextHeader parses an uncompressed next header and returns the file
// entries it describes.
func parseNextHeader(h []byte) ([]Entry, string, error) {
	p := &parser{b: h}
	switch id := p.byte(); {
	case p.err != nil:
		return nil, "", p.err
	case id == kEncodedHeader:
		return nil, "", fmt.Errorf("%w: the header itself is a packed stream, which this reader does not decode; only an uncompressed header is supported", ErrEncodedHeader)
	case id != kHeader:
		return nil, "", fmt.Errorf("%w: the next header starts with 0x%02x, not the header id 0x01", ErrNotSevenZip, id)
	}

	var si *streamInfo
	var fi *fileInfo
	for p.err == nil {
		id := p.byte()
		if p.err != nil {
			break
		}
		if id == kEnd {
			break
		}
		switch id {
		case kArchiveProps:
			for {
				prop := p.byte()
				if p.err != nil || prop == kEnd {
					break
				}
				p.skip(p.num())
			}
		case kAdditionalInfo:
			return nil, "", fmt.Errorf("%w: the archive carries additional streams (kAdditionalStreamsInfo), which are not part of a stored memory image", ErrUnsupportedCoder)
		case kMainStreams:
			si = p.streamsInfo()
		case kFileInfo:
			fi = p.filesInfo()
		default:
			p.fail("%w: unexpected header property 0x%02x", ErrCorrupt, id)
		}
	}
	if p.err != nil {
		return nil, "", p.err
	}
	if p.i != len(p.b) {
		return nil, "", fmt.Errorf("%w: %d byte(s) follow the header's end marker", ErrCorrupt, len(p.b)-p.i)
	}
	if fi == nil {
		return nil, "", fmt.Errorf("%w: the header carries no file information", ErrCorrupt)
	}
	return buildEntries(si, fi)
}

func (p *parser) streamsInfo() *streamInfo {
	si := &streamInfo{}
	for p.err == nil {
		id := p.byte()
		if p.err != nil {
			return si
		}
		if id == kEnd {
			return si
		}
		switch id {
		case kPackInfo:
			si.packPos = int64(p.num())
			n := int(p.num())
			if n < 0 || n > 1<<20 {
				p.fail("%w: %d packed streams", ErrCorrupt, n)
				return si
			}
			si.packSize = make([]uint64, n)
			si.packCRC = make([]uint32, n)
			si.hasPack = make([]bool, n)
			for {
				prop := p.byte()
				if p.err != nil || prop == kEnd {
					break
				}
				switch prop {
				case kSize:
					for i := 0; i < n; i++ {
						si.packSize[i] = p.num()
					}
				case kCRC:
					defined := p.allDefined(n)
					for i := 0; i < n; i++ {
						if defined[i] {
							si.packCRC[i] = p.u32()
							si.hasPack[i] = true
						}
					}
				default:
					p.skip(p.num())
				}
			}
		case kUnpackInfo:
			p.expect(kFolder, "the folder list")
			nf := int(p.num())
			if nf < 0 || nf > 1<<20 {
				p.fail("%w: %d folders", ErrCorrupt, nf)
				return si
			}
			if p.byte() != 0 {
				p.fail("%w: the folder list is stored outside the header", ErrUnsupportedCoder)
				return si
			}
			for i := 0; i < nf && p.err == nil; i++ {
				si.folders = append(si.folders, p.folder())
			}
			si.numSub = make([]int, nf)
			for i := range si.numSub {
				si.numSub[i] = 1 // the default when SubStreamsInfo is absent
			}
			p.expect(kCodersUnpack, "the folder unpack sizes")
			si.unpackSize = make([]uint64, nf)
			for i := 0; i < nf; i++ {
				si.unpackSize[i] = p.num()
			}
			si.folderCRC = make([]uint32, nf)
			si.hasFolder = make([]bool, nf)
			for {
				prop := p.byte()
				if p.err != nil || prop == kEnd {
					break
				}
				switch prop {
				case kCRC:
					defined := p.allDefined(nf)
					for i := 0; i < nf; i++ {
						if defined[i] {
							si.folderCRC[i] = p.u32()
							si.hasFolder[i] = true
						}
					}
				default:
					p.skip(p.num())
				}
			}
		case kSubStreams:
			p.subStreams(si)
		default:
			p.fail("%w: unexpected streams property 0x%02x", ErrCorrupt, id)
			return si
		}
	}
	return si
}

func (p *parser) folder() folder {
	f := folder{}
	n := int(p.num())
	if n < 0 || n > 32 {
		p.fail("%w: %d coders in one folder", ErrCorrupt, n)
		return f
	}
	totalIn, totalOut := 0, 0
	for i := 0; i < n; i++ {
		flags := p.byte()
		idSize := int(flags & 0x0f)
		f.complex = f.complex || flags&0x10 != 0
		id := p.bytes(uint64(idSize))
		if i == 0 {
			f.coderID = id
		}
		in, out := 1, 1
		if flags&0x10 != 0 {
			in, out = int(p.num()), int(p.num())
		}
		if flags&0x20 != 0 {
			p.skip(p.num())
		}
		totalIn += in
		totalOut += out
	}
	f.totalIn = totalIn
	// Bind pairs (one per output stream but the last) and, when a folder
	// has more than one packed stream, the packed-stream indices. They are
	// read so the cursor stays aligned; buildEntries refuses any shape but
	// one-in/one-out.
	numBind := totalOut - 1
	if numBind < 0 {
		numBind = 0
	}
	for i := 0; i < numBind; i++ {
		_ = p.num() // in index
		_ = p.num() // out index
	}
	if numPacked := totalIn - numBind; numPacked != 1 {
		for i := 0; i < numPacked && i >= 0; i++ {
			_ = p.num()
		}
	}
	return f
}

func (p *parser) subStreams(si *streamInfo) {
	nf := len(si.folders)
	si.numSub = make([]int, nf)
	for i := range si.numSub {
		si.numSub[i] = 1
	}
	for p.err == nil {
		id := p.byte()
		if p.err != nil || id == kEnd {
			return
		}
		switch id {
		case kNumUnpack:
			for i := 0; i < nf; i++ {
				si.numSub[i] = int(p.num())
			}
		case kSize:
			si.subSizes = make([][]uint64, nf)
			for i := 0; i < nf; i++ {
				if si.numSub[i] <= 1 {
					continue
				}
				for j := 0; j < si.numSub[i]-1; j++ {
					si.subSizes[i] = append(si.subSizes[i], p.num())
				}
			}
		case kCRC:
			var slots []int
			for i := 0; i < nf; i++ {
				if si.numSub[i] == 1 && i < len(si.hasFolder) && si.hasFolder[i] {
					continue
				}
				slots = append(slots, i)
			}
			defined := p.allDefined(len(slots))
			si.subCRC = make([]uint32, len(slots))
			si.subCRCOK = defined
			si.subCRCValid = make([]bool, len(slots))
			for j := range slots {
				if defined[j] {
					si.subCRC[j] = p.u32()
					si.subCRCValid[j] = true
				}
			}
		default:
			p.skip(p.num())
		}
	}
}

func (p *parser) filesInfo() *fileInfo {
	fi := &fileInfo{}
	n := int(p.num())
	if n < 0 || n > 1<<22 {
		p.fail("%w: %d files", ErrCorrupt, n)
		return fi
	}
	fi.emptyStream = make([]bool, n)
	fi.emptyFile = make([]bool, 0)
	seenNames := false
	for p.err == nil {
		id := p.byte()
		if p.err != nil || id == kEnd {
			break
		}
		size := p.num()
		start := p.i
		switch id {
		case kEmptyStream:
			fi.emptyStream = p.bits(n)
		case kEmptyFile:
			empty := 0
			for _, e := range fi.emptyStream {
				if e {
					empty++
				}
			}
			fi.emptyFile = p.bits(empty)
		case kAnti:
			empty := 0
			for _, e := range fi.emptyStream {
				if e {
					empty++
				}
			}
			p.bits(empty)
		case kName:
			if p.byte() != 0 {
				p.fail("%w: file names are stored outside the header", ErrUnsupportedCoder)
				return fi
			}
			fi.names = p.names(n, start+int(size))
			seenNames = true
		default:
			// Times, attributes, start positions, comments and the dummy
			// padding 7-Zip writes: the length the header gives is
			// authoritative, so skip exactly that many bytes.
			p.skip(size)
		}
		if p.err == nil && p.i != start+int(size) {
			p.fail("%w: the property 0x%02x declared %d bytes and consumed %d", ErrCorrupt, id, size, p.i-start)
		}
	}
	if p.err != nil {
		return fi
	}
	if !seenNames || len(fi.names) != n {
		p.fail("%w: the header names %d of %d files", ErrCorrupt, len(fi.names), n)
	}
	return fi
}

// names reads n UTF-16LE NUL-terminated names that must end exactly at end.
func (p *parser) names(n, end int) []string {
	out := make([]string, n)
	for i := 0; i < n; i++ {
		var units []uint16
		for {
			if p.i+2 > end {
				p.fail("%w: a file name runs past the name property", ErrCorrupt)
				return out
			}
			u := uint16(p.b[p.i]) | uint16(p.b[p.i+1])<<8
			p.i += 2
			if u == 0 {
				break
			}
			units = append(units, u)
		}
		out[i] = string(utf16.Decode(units))
	}
	return out
}

// buildEntries turns the parsed structures into file entries and refuses
// any shape this reader cannot address exactly.
func buildEntries(si *streamInfo, fi *fileInfo) ([]Entry, string, error) {
	if si == nil {
		if len(fi.names) == 0 {
			return []Entry{}, "Copy", nil
		}
		return nil, "", fmt.Errorf("%w: the header lists files but no streams", ErrCorrupt)
	}
	if len(si.packSize) != len(si.folders) {
		return nil, "", fmt.Errorf("%w: %d packed stream(s) for %d folder(s); only one stream per folder is supported", ErrUnsupportedCoder, len(si.packSize), len(si.folders))
	}
	for i, f := range si.folders {
		if f.complex || len(f.coderID) != 1 || f.coderID[0] != 0x00 {
			return nil, "", fmt.Errorf("%w: folder %d uses coder %s; only the Copy coder (single byte 0x00, stored data) is supported, so this archive must be extracted before it can be read in place", ErrUnsupportedCoder, i, quoteCoder(f.coderID))
		}
		if f.totalIn != 1 {
			return nil, "", fmt.Errorf("%w: folder %d has %d input streams; only one is supported", ErrUnsupportedCoder, i, f.totalIn)
		}
		if si.numSub[i] != 1 {
			return nil, "", fmt.Errorf("%w: folder %d holds %d sub-streams; only one per folder is supported", ErrUnsupportedCoder, i, si.numSub[i])
		}
		if int64(si.unpackSize[i]) != int64(si.packSize[i]) {
			return nil, "", fmt.Errorf("%w: folder %d unpacks to %d bytes from %d stored bytes with a Copy coder; the header contradicts itself", ErrCorrupt, i, si.unpackSize[i], si.packSize[i])
		}
	}
	// Offsets of the packed streams, relative to the data area after the
	// 32-byte signature header.
	off := int64(0)
	offsets := make([]int64, len(si.packSize))
	for i, sz := range si.packSize {
		offsets[i] = 32 + si.packPos + off
		off += int64(sz)
	}

	entries := make([]Entry, 0, len(fi.names))
	folderIdx := 0
	for i, name := range fi.names {
		e := Entry{Name: name, Index: i}
		if fi.emptyStream[i] {
			entries = append(entries, e)
			continue
		}
		if folderIdx >= len(si.folders) {
			return nil, "", fmt.Errorf("%w: file %q has no folder left to read it from", ErrCorrupt, name)
		}
		f := folderIdx
		folderIdx++
		e.Stream = true
		e.Offset = offsets[f]
		e.Size = int64(si.unpackSize[f])
		switch {
		case f < len(si.subCRC) && si.subCRCValid[f]:
			e.CRC32, e.HasCRC32 = si.subCRC[f], true
		case si.hasFolder[f]:
			e.CRC32, e.HasCRC32 = si.folderCRC[f], true
		case si.hasPack[f]:
			e.CRC32, e.HasCRC32 = si.packCRC[f], true
		}
		entries = append(entries, e)
	}
	if folderIdx != len(si.folders) {
		return nil, "", fmt.Errorf("%w: %d folder(s) but only %d file(s) with data", ErrCorrupt, len(si.folders), folderIdx)
	}
	return entries, "Copy", nil
}

func quoteCoder(id []byte) string {
	if len(id) == 0 {
		return "with no id"
	}
	const max = 8
	if len(id) > max {
		return "0x" + hex.EncodeToString(id[:max]) + "..."
	}
	return "0x" + hex.EncodeToString(id)
}

func crc32Of(b []byte) uint32 { return crc32.ChecksumIEEE(b) }

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
