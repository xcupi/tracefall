package memory

// Opening a memory image: a raw file, or a raw file stored inside a 7z
// archive.
//
// # Why the archive is opened rather than extracted
//
// The image this was written for is 4.4 TB and is kept as a 7z archive whose
// single entry is stored with the Copy coder, so the raw bytes sit at offset
// 32 and can be addressed in place. The evidence share delivers ~100 MB/s and
// the local disk holds ~328 GB free: extracting would take days and would not
// fit. Reading through this type therefore costs what reading the raw file
// costs, and nothing is written beside the archive -- the evidence share is
// left exactly as it was found.
//
// # What the caller may claim
//
// An opened Image says what it is: the entry's name, its size, how many
// volumes the archive was split into, and the CRC32 the header stores for the
// entry. It says nothing about what the bytes mean. A scan of those bytes
// supports the same claim as a scan of a raw file -- "present in memory when
// the image was acquired" -- and no more.

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"

	"tracefall/internal/memory/sevenzip"
)

// ErrArchiveCRC means the archive header's CRC32 for the entry does not match
// the bytes stored there. The archive is damaged or is not the file its
// header describes, so every hash and finding from it would describe
// something else; the pass fails instead of recording them.
var ErrArchiveCRC = errors.New("the 7z archive's stored CRC32 does not match the bytes it holds")

// ArchiveInfo records where an image came from when it is stored in an
// archive. Its numbers are measured, not assumed: Volumes and TotalBytes come
// from the volume files, the CRC32s from the header and from the bytes read.
type ArchiveInfo struct {
	// Entry is the name the archive's header gives the image.
	Entry string `json:"entry"`
	// EntryIndex is the entry's position in the archive's file list.
	EntryIndex int `json:"entry_index"`
	// Offset is where the entry's first byte sits in the volume
	// concatenation (32 for a normal archive).
	Offset int64 `json:"offset"`
	// Volumes is how many files the archive was split into (1 when whole).
	Volumes int `json:"volumes"`
	// TotalBytes is the summed size of the volumes.
	TotalBytes int64 `json:"total_bytes"`
	// Method is the coder the header names; this reader only opens Copy.
	Method string `json:"method"`
	// CRC32Stored is the CRC32 the header carries for the entry, hex, empty
	// when the header carries none.
	CRC32Stored string `json:"crc32_stored,omitempty"`
	// CRC32Computed is the CRC32 of the bytes actually read, hex, empty when
	// no pass ran.
	CRC32Computed string `json:"crc32_computed,omitempty"`
	// CRC32Verified is true only when a stored CRC existed and matched.
	CRC32Verified bool `json:"crc32_verified"`
}

// Image is an opened memory image. Reader addresses the image itself, size
// bytes from offset 0, whether it lives in a plain file or inside an archive.
type Image struct {
	// Reader is a read-only view of the image's bytes.
	Reader io.ReaderAt
	// Size is the image's size (the archive entry's size for an archive).
	Size int64
	// TotalBytes is the size of the file(s) that hold it: the plain file's
	// size, or the summed size of an archive's volumes.
	TotalBytes int64
	// Name is the image's name inside its container.
	Name string
	// Path is the path that was opened (the first volume for a split
	// archive).
	Path string
	// Archive is nil for a plain file and describes the container otherwise.
	Archive *ArchiveInfo

	close func() error
}

// LooksLikeArchive reports whether path names a 7z archive or one of the
// volumes of a split one. It is a name test; OpenImage checks the contents.
func LooksLikeArchive(path string) bool { return sevenzip.LooksLikeArchive(path) }

// OpenImage opens a memory image read-only. A path with a 7z name is opened
// as an archive and its single stored file becomes the image; any other path
// is opened as a plain file. Nothing is written in either case.
func OpenImage(path string) (*Image, error) {
	if sevenzip.LooksLikeArchive(path) {
		a, err := sevenzip.Open(path)
		if err != nil {
			return nil, err
		}
		e, err := a.ImageEntry()
		if err != nil {
			_ = a.Close()
			return nil, err
		}
		info := &ArchiveInfo{
			Entry: e.Name, EntryIndex: e.Index, Offset: e.Offset,
			Volumes: len(a.Volumes()), TotalBytes: a.TotalBytes(), Method: a.Method(),
		}
		if e.HasCRC32 {
			info.CRC32Stored = fmt.Sprintf("%08x", e.CRC32)
		}
		return &Image{
			Reader: a.ReaderAt(e), Size: e.Size, TotalBytes: a.TotalBytes(),
			Name: e.Name, Path: path, Archive: info, close: a.Close,
		}, nil
	}
	f, err := os.Open(path) // read-only; evidence is never written
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.IsDir() {
		f.Close()
		return nil, fmt.Errorf("memory: %s is a directory, not an image", path)
	}
	return &Image{
		Reader: f, Size: st.Size(), TotalBytes: st.Size(),
		Name: filepath.Base(path), Path: path, close: f.Close,
	}, nil
}

// Close releases the underlying file or volumes.
func (i *Image) Close() error {
	if i == nil || i.close == nil {
		return nil
	}
	return i.close()
}

// ScanImage runs the coverage pass over an opened image. For an archive it
// verifies the header's CRC32 for the entry in the same read that computes
// the hashes and the extent map, so verifying costs no second pass; a
// mismatch is an error and is recorded on the returned Coverage as well.
//
// extra writers receive every byte read in the same pass, which is how the
// watch adds MD5 and SHA-1 without reading the image twice.
func ScanImage(ctx context.Context, img *Image, granularity int64, progress func(read, total int64), extra ...io.Writer) (Coverage, error) {
	if img == nil {
		return Coverage{}, errors.New("memory: no image to scan")
	}
	if img.Archive == nil {
		return scan(ctx, img.Reader, img.Size, granularity, progress, nil, extra...)
	}
	h := crc32.NewIEEE()
	cov, err := scan(ctx, img.Reader, img.Size, granularity, progress, h, extra...)
	if err != nil {
		return cov, err
	}
	info := *img.Archive
	info.CRC32Computed = fmt.Sprintf("%08x", h.Sum32())
	info.CRC32Verified = info.CRC32Stored != "" && info.CRC32Computed == info.CRC32Stored
	cov.Archive = &info
	if info.CRC32Stored != "" && !info.CRC32Verified {
		return cov, fmt.Errorf("%w: the header stores %s for %q and the bytes read hash to %s; the archive is damaged or is not the file its header describes",
			ErrArchiveCRC, info.CRC32Stored, info.Entry, info.CRC32Computed)
	}
	return cov, nil
}
