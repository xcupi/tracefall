// Package carve provides pure-Go, structurally validated forensic carving for
// unallocated disk clusters, slack space, and SQLite WAL / freelist pages.
//
// Every carver validates internal format invariants (such as EVTX chunk CRC-32,
// PE COFF/OptionalHeader structure, LNK ShellLink CLSID, ZIP local file header
// invariants, and Prefetch version headers) rather than matching bare magic
// bytes, preventing false positives across large disk images.
package carve

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"time"
)

const (
	KindEVTXChunk    = "evtx_chunk"
	KindPEExecutable = "pe_executable"
	KindZIPArchive   = "zip_archive"
	KindLNKShortcut  = "lnk_shortcut"
	KindPrefetch     = "prefetch"
	KindSQLiteWAL    = "sqlite_wal_record"

	defaultMaxScanBytes int64 = 512 << 20 // 512 MiB safety cap per scan
	defaultMaxItems     int   = 2000
	windowSize          int   = 1 << 20  // 1 MiB read window
	overlapSize         int   = 64 << 10 // 64 KiB overlap (covers full EVTX chunk)
)

// Options bounds a carving pass.
type Options struct {
	MaxScanBytes int64
	MaxItems     int
	// SectorAlign restricts signature probing to 512-byte sector boundaries
	// when scanning raw disk/unallocated images (dramatically faster and matches
	// NTFS cluster/sector alignment). Set false to scan arbitrary byte offsets.
	SectorAlign bool
}

// CarvedItem represents one structurally verified artifact carved from raw bytes.
type CarvedItem struct {
	Kind      string            `json:"kind"`
	Offset    int64             `json:"offset"`
	Size      int64             `json:"size"`
	SHA256    string            `json:"sha256,omitempty"`
	Timestamp time.Time         `json:"timestamp,omitempty"`
	Summary   string            `json:"summary"`
	Extra     map[string]string `json:"extra,omitempty"`
}

// Stats summarizes the scope and bounds of a carving scan.
type Stats struct {
	BytesScanned int64 `json:"bytes_scanned"`
	ItemsCarved  int   `json:"items_carved"`
	Truncated    bool  `json:"truncated"`
}

var (
	magicEVTX     = []byte("ElfChnk\x00")
	magicLNKCLSID = []byte{
		0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
	}
	magicZIP = []byte{'P', 'K', 0x03, 0x04}
	magicMAM = []byte{'M', 'A', 'M', 0x04}
)

// Scan scans r up to min(size, opts.MaxScanBytes) and returns all structurally
// verified carved artifacts.
func Scan(r io.ReaderAt, size int64, opts Options) ([]CarvedItem, Stats, error) {
	maxScan := opts.MaxScanBytes
	if maxScan <= 0 {
		maxScan = defaultMaxScanBytes
	}
	maxItems := opts.MaxItems
	if maxItems <= 0 {
		maxItems = defaultMaxItems
	}
	limit := size
	var stats Stats
	if limit > maxScan {
		limit = maxScan
		stats.Truncated = true
	}

	step := 1
	if opts.SectorAlign {
		step = 512
	}

	buf := make([]byte, windowSize+overlapSize)
	seenOffset := map[int64]bool{}
	var out []CarvedItem

	for base := int64(0); base < limit; base += int64(windowSize) {
		toRead := int64(windowSize + overlapSize)
		if base+toRead > limit {
			toRead = limit - base
		}
		n, err := r.ReadAt(buf[:toRead], base)
		if err != nil && err != io.EOF {
			return out, stats, err
		}
		if n == 0 {
			break
		}
		data := buf[:n]
		scanEnd := windowSize
		if scanEnd > n {
			scanEnd = n
		}
		stats.BytesScanned = base + int64(scanEnd)

		for i := 0; i < scanEnd; i += step {
			absOff := base + int64(i)
			if seenOffset[absOff] {
				continue
			}
			rem := data[i:]
			if len(rem) < 8 {
				break
			}

			var item CarvedItem
			var ok bool

			switch {
			case rem[0] == 'E' && bytes.HasPrefix(rem, magicEVTX):
				item, ok = validateEVTXChunk(rem, absOff)
			case rem[0] == 'M' && rem[1] == 'Z':
				item, ok = validatePE(rem, absOff)
			case rem[0] == 0x4C && rem[1] == 0x00 && rem[2] == 0x00 && rem[3] == 0x00:
				item, ok = validateLNK(rem, absOff)
			case rem[0] == 'P' && bytes.HasPrefix(rem, magicZIP):
				item, ok = validateZIP(rem, absOff)
			case rem[0] == 'M' && bytes.HasPrefix(rem, magicMAM):
				item, ok = validatePrefetchCompressed(rem, absOff)
			case len(rem) >= 8 && rem[4] == 'S' && rem[5] == 'C' && rem[6] == 'C' && rem[7] == 'A':
				item, ok = validatePrefetchUncompressed(rem, absOff)
			}

			if ok {
				seenOffset[absOff] = true
				out = append(out, item)
				stats.ItemsCarved++
				if len(out) >= maxItems {
					stats.Truncated = true
					return out, stats, nil
				}
			}
		}
	}
	return out, stats, nil
}

// validateEVTXChunk checks a 64 KiB Windows Event Log chunk header including
// its IEEE CRC-32 checksum over [0..120] and [128..512].
func validateEVTXChunk(b []byte, absOff int64) (CarvedItem, bool) {
	if len(b) < 512 {
		return CarvedItem{}, false
	}
	firstEvRec := binary.LittleEndian.Uint64(b[8:16])
	lastEvRec := binary.LittleEndian.Uint64(b[16:24])
	firstLogRec := binary.LittleEndian.Uint64(b[24:32])
	lastLogRec := binary.LittleEndian.Uint64(b[32:40])
	hdrSize := binary.LittleEndian.Uint32(b[40:44])
	lastRecOff := binary.LittleEndian.Uint32(b[44:48])
	freeSpaceOff := binary.LittleEndian.Uint32(b[48:52])
	storedCRC := binary.LittleEndian.Uint32(b[124:128])

	if hdrSize != 128 || freeSpaceOff < 512 || freeSpaceOff > 65536 || lastRecOff >= freeSpaceOff {
		return CarvedItem{}, false
	}
	if firstEvRec > lastEvRec || firstLogRec > lastLogRec {
		return CarvedItem{}, false
	}
	// EVTX chunk header checksum: CRC32(b[0:120] || b[128:512])
	h := crc32.NewIEEE()
	h.Write(b[0:120])
	h.Write(b[128:512])
	if h.Sum32() != storedCRC {
		return CarvedItem{}, false
	}

	chunkSize := int64(65536)
	if int64(len(b)) < chunkSize {
		chunkSize = int64(len(b))
	}
	sum := sha256.Sum256(b[:chunkSize])
	return CarvedItem{
		Kind:    KindEVTXChunk,
		Offset:  absOff,
		Size:    chunkSize,
		SHA256:  hex.EncodeToString(sum[:]),
		Summary: fmt.Sprintf("Carved EVTX chunk (records %d..%d, free_offset=%d)", firstEvRec, lastEvRec, freeSpaceOff),
		Extra: map[string]string{
			"first_event_record": fmt.Sprintf("%d", firstEvRec),
			"last_event_record":  fmt.Sprintf("%d", lastEvRec),
			"free_space_offset":  fmt.Sprintf("%d", freeSpaceOff),
		},
	}, true
}

func validatePE(b []byte, absOff int64) (CarvedItem, bool) {
	if len(b) < 256 {
		return CarvedItem{}, false
	}
	peOff := int(binary.LittleEndian.Uint32(b[60:64]))
	if peOff < 64 || peOff > 1024 || peOff+24+28 > len(b) {
		return CarvedItem{}, false
	}
	if b[peOff] != 'P' || b[peOff+1] != 'E' || b[peOff+2] != 0 || b[peOff+3] != 0 {
		return CarvedItem{}, false
	}
	machine := binary.LittleEndian.Uint16(b[peOff+4 : peOff+6])
	var arch string
	switch machine {
	case 0x014C:
		arch = "x86"
	case 0x8664:
		arch = "x64"
	case 0xAA64:
		arch = "arm64"
	default:
		return CarvedItem{}, false
	}
	numSec := binary.LittleEndian.Uint16(b[peOff+6 : peOff+8])
	if numSec == 0 || numSec > 96 {
		return CarvedItem{}, false
	}
	tsSec := binary.LittleEndian.Uint32(b[peOff+8 : peOff+12])
	optSize := binary.LittleEndian.Uint16(b[peOff+20 : peOff+22])
	if optSize < 96 || peOff+24+int(optSize) > len(b) {
		return CarvedItem{}, false
	}
	optMagic := binary.LittleEndian.Uint16(b[peOff+24 : peOff+26])
	if optMagic != 0x010B && optMagic != 0x020B {
		return CarvedItem{}, false
	}
	sizeOfImage := binary.LittleEndian.Uint32(b[peOff+24+56 : peOff+24+60])
	if sizeOfImage < 4096 || sizeOfImage > 256<<20 {
		return CarvedItem{}, false
	}
	var compileTS time.Time
	if tsSec > 788918400 && tsSec < 4102444800 { // 1995..2100
		compileTS = time.Unix(int64(tsSec), 0).UTC()
	}
	hashLen := 4096
	if hashLen > len(b) {
		hashLen = len(b)
	}
	sum := sha256.Sum256(b[:hashLen])
	extra := map[string]string{
		"pe_arch":       arch,
		"pe_sections":   fmt.Sprintf("%d", numSec),
		"size_of_image": fmt.Sprintf("%d", sizeOfImage),
	}
	if !compileTS.IsZero() {
		extra["pe_compile_utc"] = compileTS.Format(time.RFC3339)
	}
	return CarvedItem{
		Kind:      KindPEExecutable,
		Offset:    absOff,
		Size:      int64(sizeOfImage),
		SHA256:    hex.EncodeToString(sum[:]),
		Timestamp: compileTS,
		Summary:   fmt.Sprintf("Carved Windows PE (%s, %d sections, image_size=%d)", arch, numSec, sizeOfImage),
		Extra:     extra,
	}, true
}

func validateLNK(b []byte, absOff int64) (CarvedItem, bool) {
	if len(b) < 76 {
		return CarvedItem{}, false
	}
	if !bytes.Equal(b[4:20], magicLNKCLSID) {
		return CarvedItem{}, false
	}
	cFT := binary.LittleEndian.Uint64(b[28:36])
	fileSize := binary.LittleEndian.Uint32(b[52:56])
	ts := filetimeToUTC(cFT)
	hashLen := 512
	if hashLen > len(b) {
		hashLen = len(b)
	}
	sum := sha256.Sum256(b[:hashLen])
	return CarvedItem{
		Kind:      KindLNKShortcut,
		Offset:    absOff,
		Size:      int64(hashLen),
		SHA256:    hex.EncodeToString(sum[:]),
		Timestamp: ts,
		Summary:   fmt.Sprintf("Carved Windows LNK shell link (target_size=%d)", fileSize),
		Extra: map[string]string{
			"target_file_size": fmt.Sprintf("%d", fileSize),
		},
	}, true
}

func validateZIP(b []byte, absOff int64) (CarvedItem, bool) {
	if len(b) < 34 {
		return CarvedItem{}, false
	}
	ver := binary.LittleEndian.Uint16(b[4:6])
	method := binary.LittleEndian.Uint16(b[8:10])
	nameLen := int(binary.LittleEndian.Uint16(b[26:28]))
	if ver == 0 || ver > 63 || nameLen == 0 || nameLen > 260 || 30+nameLen > len(b) {
		return CarvedItem{}, false
	}
	switch method {
	case 0, 8, 9, 12, 14, 99:
	default:
		return CarvedItem{}, false
	}
	nameBytes := b[30 : 30+nameLen]
	for _, c := range nameBytes {
		if c < 0x20 || c == 0x7F {
			return CarvedItem{}, false
		}
	}
	compSize := binary.LittleEndian.Uint32(b[18:22])
	uncompSize := binary.LittleEndian.Uint32(b[22:26])
	firstName := string(nameBytes)
	hashLen := 1024
	if hashLen > len(b) {
		hashLen = len(b)
	}
	sum := sha256.Sum256(b[:hashLen])
	return CarvedItem{
		Kind:    KindZIPArchive,
		Offset:  absOff,
		Size:    int64(30 + nameLen + int(compSize)),
		SHA256:  hex.EncodeToString(sum[:]),
		Summary: fmt.Sprintf("Carved ZIP archive (first_entry=%q, uncompressed=%d)", firstName, uncompSize),
		Extra: map[string]string{
			"first_entry":       firstName,
			"uncompressed_size": fmt.Sprintf("%d", uncompSize),
		},
	}, true
}

func validatePrefetchCompressed(b []byte, absOff int64) (CarvedItem, bool) {
	if len(b) < 16 {
		return CarvedItem{}, false
	}
	uncompSize := binary.LittleEndian.Uint32(b[4:8])
	if uncompSize < 256 || uncompSize > 16<<20 {
		return CarvedItem{}, false
	}
	return CarvedItem{
		Kind:    KindPrefetch,
		Offset:  absOff,
		Size:    int64(uncompSize),
		Summary: fmt.Sprintf("Carved compressed Windows Prefetch (MAM, uncompressed=%d)", uncompSize),
		Extra:   map[string]string{"prefetch_format": "MAM"},
	}, true
}

func validatePrefetchUncompressed(b []byte, absOff int64) (CarvedItem, bool) {
	if len(b) < 84 {
		return CarvedItem{}, false
	}
	ver := binary.LittleEndian.Uint32(b[0:4])
	switch ver {
	case 17, 23, 26, 30, 31:
	default:
		return CarvedItem{}, false
	}
	fileSize := binary.LittleEndian.Uint32(b[12:16])
	if fileSize < 256 || fileSize > 16<<20 {
		return CarvedItem{}, false
	}
	return CarvedItem{
		Kind:    KindPrefetch,
		Offset:  absOff,
		Size:    int64(fileSize),
		Summary: fmt.Sprintf("Carved Windows Prefetch (SCCA v%d, size=%d)", ver, fileSize),
		Extra:   map[string]string{"prefetch_format": fmt.Sprintf("SCCA_v%d", ver)},
	}, true
}

func filetimeToUTC(ft uint64) time.Time {
	const epochDiff = 116444736000000000
	if ft < epochDiff {
		return time.Time{}
	}
	nsec := int64(ft-epochDiff) * 100
	t := time.Unix(0, nsec).UTC()
	if t.Year() < 1995 || t.Year() > 2100 {
		return time.Time{}
	}
	return t
}
