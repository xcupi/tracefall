package memory

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// Coverage of a memory image: which byte ranges of it actually hold data,
// how much of it is zero, and the image's hashes -- all measured in ONE
// sequential pass.
//
// # Why one pass, and why it matters
//
// A memory image from a server is tens of gigabytes; the case this was
// written for is 4.4 TB (4,400,193,994,752 bytes), of which only the first
// ~9.42 GiB holds data and the rest is zero because the copy that produced
// it did not finish. Reading that image twice -- once to hash it for
// duplicate detection, once to find its data -- costs roughly a day at the
// ~100 MB/s an evidence share delivers. So the hash (both digests the rest
// of Tracefall records) and the extent map come out of the SAME read, and
// every block is hashed whether or not it holds data: hashing only the data
// would produce a value that is not the image's hash.
//
// # What "data" means here
//
// The map is block-granular: a block counts as data if ANY byte in it is
// non-zero. At the default 1 MiB granularity a 4 KiB structure inside a
// block makes the whole megabyte an extent, which is deliberate -- a scanner
// then reads a MiB, not a byte range per object, and the recorded
// DataBytes is exactly how many bytes a scan of this image will read. The
// block accounting is stated on every result (Granularity) so a caller
// never mistakes DataBytes for "count of non-zero bytes".
//
// A read that ends early is an ERROR, never a short hash: a hash covering
// fewer bytes than the file would be recorded as the image's identity while
// silently excluding the rest of it.

// DefaultGranularity is the extent block size the memory path uses: 1 MiB.
// It is the unit a native scanner reads, and the unit the coverage report
// counts in.
const DefaultGranularity int64 = 1 << 20

// Truncation thresholds. A memory image is expected to be one contiguous
// capture: if almost all of it is zero, or its data stops well before the
// end of the file, then the file is not the whole capture and the report
// must say so rather than let a scan of a fragment read as a scan of the
// machine.
const (
	// ZeroRatioWarn is the share of the image that may be zero before the
	// image is called into question.
	ZeroRatioWarn = 0.90
	// TailGapFraction: data must reach within this share of the end.
	TailGapFraction = 0.10
	// TailGapFloor is the smallest tail gap treated as "far before the
	// end", so a few stray zero megabytes at the end of a small image are
	// not reported as a truncated capture.
	TailGapFloor int64 = 64 << 20
)

// Extent (the byte range type) and its End method are declared in native.go:
// that file is the shared contract with the native scanner.

// Coverage is the result of one sequential pass over an image.
type Coverage struct {
	// Size is the image's size in bytes.
	Size int64 `json:"size"`
	// Granularity is the block size the extents are aligned to.
	Granularity int64 `json:"granularity"`
	// DataBytes is the number of bytes inside data blocks; ZeroBytes the
	// number inside all-zero blocks. They sum to Size.
	DataBytes int64 `json:"data_bytes"`
	ZeroBytes int64 `json:"zero_bytes"`
	// ZeroRatio is ZeroBytes/Size (0 when the image is empty).
	ZeroRatio float64 `json:"zero_ratio"`
	// LastDataEnd is the end of the last data block: how far into the
	// image the capture actually reaches.
	LastDataEnd int64 `json:"last_data_end"`
	// Extents are the data blocks, in order, adjacent blocks merged.
	Extents []Extent `json:"extents"`
	// SHA256 and SHA512 are the digests of the whole image, computed in
	// the same pass. SHA256 is the value the collection's duplicate
	// detection uses; SHA512 is its integrity record.
	SHA256 string `json:"sha256"`
	SHA512 string `json:"sha512"`
	// Archive describes the container when the image was read from a 7z
	// archive, including whether its stored CRC32 matched the bytes read
	// in this same pass. Nil for a plain file.
	Archive *ArchiveInfo `json:"archive,omitempty"`
	// Warning states, in the analyst's words, why this image must not be
	// read as a complete capture. Empty when nothing looked wrong.
	Warning string `json:"coverage_warning,omitempty"`
}

// Scan reads r from 0 to size in block-sized reads, hashing every byte and
// recording which blocks hold data. progress, when not nil, is called with
// (bytes read so far, total) before the first block and after each one, so
// a caller can report real progress rather than an estimate.
func Scan(ctx context.Context, r io.ReaderAt, size, granularity int64, progress func(read, total int64)) (Coverage, error) {
	return scan(ctx, r, size, granularity, progress, nil)
}

// scan is Scan with optional extra sinks that receive every byte in the same
// read. The archive CRC32 uses one, so verifying the container costs nothing
// beyond the pass that was already needed for the hashes and the extent map.
func scan(ctx context.Context, r io.ReaderAt, size, granularity int64, progress func(read, total int64), sink io.Writer, extra ...io.Writer) (Coverage, error) {
	if granularity <= 0 {
		granularity = DefaultGranularity
	}
	if size < 0 {
		return Coverage{}, fmt.Errorf("memory: image size %d is negative", size)
	}
	if r == nil {
		return Coverage{}, errors.New("memory: no reader for the image")
	}
	cov := Coverage{Size: size, Granularity: granularity, Extents: []Extent{}}
	h256, h512 := sha256.New(), sha512.New()
	writers := []io.Writer{h256, h512}
	if sink != nil {
		writers = append(writers, sink)
	}
	writers = append(writers, extra...)
	both := io.MultiWriter(writers...)
	buf := make([]byte, granularity)
	if progress != nil {
		progress(0, size)
	}
	var open *Extent
	closeOpen := func() {
		if open != nil {
			cov.Extents = append(cov.Extents, *open)
			open = nil
		}
	}
	for off := int64(0); off < size; {
		if err := ctx.Err(); err != nil {
			return Coverage{}, err
		}
		want := size - off
		if want > granularity {
			want = granularity
		}
		n, err := r.ReadAt(buf[:want], off)
		if n > 0 {
			_, _ = both.Write(buf[:n])
		}
		if int64(n) != want {
			if err == nil || errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return Coverage{}, fmt.Errorf("memory: reading the image at %d: %w (read %d of %d bytes; the image is not readable to its full length)", off, err, n, want)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return Coverage{}, fmt.Errorf("memory: reading the image at %d: %w", off, err)
		}
		if isZero(buf[:n]) {
			cov.ZeroBytes += int64(n)
			closeOpen()
		} else {
			cov.DataBytes += int64(n)
			cov.LastDataEnd = off + int64(n)
			if open != nil && open.End() == off {
				open.Len += int64(n)
			} else {
				closeOpen()
				open = &Extent{Off: off, Len: int64(n)}
			}
		}
		off += int64(n)
		if progress != nil {
			progress(off, size)
		}
	}
	closeOpen()
	cov.SHA256 = hex.EncodeToString(h256.Sum(nil))
	cov.SHA512 = hex.EncodeToString(h512.Sum(nil))
	if size > 0 {
		cov.ZeroRatio = float64(cov.ZeroBytes) / float64(size)
	}
	cov.Warning = coverageWarning(cov)
	return cov, nil
}

// ScanFile is Scan over an image on disk: a plain file or a Copy-mode 7z
// archive holding one. An archive is read in place; nothing is extracted.
func ScanFile(ctx context.Context, path string, granularity int64, progress func(read, total int64)) (Coverage, error) {
	img, err := OpenImage(path)
	if err != nil {
		return Coverage{}, err
	}
	defer img.Close()
	return ScanImage(ctx, img, granularity, progress)
}

// coverageWarning decides whether the measured image may be treated as a
// complete capture. Two shapes are reported, because they have different
// causes and both make a scan a scan of a fragment:
//
//   - almost all of it is zero (the copy stopped very early, or the image is
//     mostly holes);
//   - data stops well before the end of the file (the copy stopped part way).
//
// Anything this cannot prove stays unreported: an image that is all data, or
// whose data reaches the end, carries no warning -- a warning that fires on
// healthy images is noise an analyst learns to ignore.
func coverageWarning(cov Coverage) string {
	if cov.Size <= 0 {
		return ""
	}
	tailGap := cov.Size - cov.LastDataEnd
	farTail := tailGap > cov.Size/10 || tailGap > TailGapFloor
	mostlyZero := cov.ZeroRatio > ZeroRatioWarn
	if !mostlyZero && !farTail {
		return ""
	}
	var why string
	switch {
	case cov.DataBytes == 0:
		why = "no data was found in it at all"
	case mostlyZero && farTail:
		why = fmt.Sprintf("%s is zero and data stops at %s of %s", humanData(cov.ZeroBytes), humanData(cov.LastDataEnd), humanData(cov.Size))
	case mostlyZero:
		why = fmt.Sprintf("%s of %s is zero", humanData(cov.ZeroBytes), humanData(cov.Size))
	default:
		why = fmt.Sprintf("data ends at %s of %s", humanData(cov.LastDataEnd), humanData(cov.Size))
	}
	return fmt.Sprintf("the image looks incomplete or truncated: %s; analysis is limited to %s of data", why, humanData(cov.DataBytes))
}

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// humanData formats a byte count the way a report states it: GiB above a
// gibibyte, then MiB, then KiB. Never rounds a non-zero amount to "0".
func humanData(n int64) string {
	switch {
	case n >= 1<<40:
		return fmt.Sprintf("%.1f TiB", float64(n)/float64(1<<40))
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/float64(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
