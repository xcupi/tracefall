package memory

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
)

const (
	limeMagicLE    uint32 = 0x4C694D45 // "EMiL" in little-endian
	limeHeaderSize int64  = 32

	dump64HeaderSize   int64 = 8192 // sizeof(DUMP_HEADER64)
	dump64PhysDescOff  int64 = 0x88 // PHYSICAL_MEMORY_DESCRIPTOR64 offset in DUMP_HEADER64
	dump64PageSize     int64 = 4096
	maxContainerRuns   int   = 16384
	maxELFCoreSegments int   = 4096
)

// PhysicalSegment maps one contiguous physical-address range [PhysStart, PhysStart+Length)
// to file bytes at [FileOffset, FileOffset+Length).
type PhysicalSegment struct {
	PhysStart  int64
	FileOffset int64
	Length     int64
}

// PhysicalContainer exposes a structured memory container (LiME, Windows
// PAGEDU64 Full/Kernel Crash Dump, or ELF64 Core / vmcore) as a sparse
// physical-address io.ReaderAt alongside the exact list of populated Extents.
type PhysicalContainer struct {
	FormatName string
	Segments   []PhysicalSegment
	Backing    io.ReaderAt
	PhysSize   int64
	Notes      []string
}

// Extents returns the populated physical-memory spans suitable for memscan.
func (pc *PhysicalContainer) Extents() []Extent {
	out := make([]Extent, 0, len(pc.Segments))
	for _, s := range pc.Segments {
		if s.Length > 0 {
			out = append(out, Extent{Off: s.PhysStart, Len: s.Length})
		}
	}
	return out
}

// ReadAt reads physical memory bytes starting at physical address off. Gaps
// between physical segments read as zero bytes, matching standard physical RAM
// acquisition semantics.
func (pc *PhysicalContainer) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("memory: negative physical offset")
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off >= pc.PhysSize {
		return 0, io.EOF
	}

	toRead := int64(len(p))
	var retErr error
	if off+toRead > pc.PhysSize {
		toRead = pc.PhysSize - off
		retErr = io.EOF
	}
	clear(p[:toRead])

	// Binary search for first segment whose end > off.
	idx := sort.Search(len(pc.Segments), func(i int) bool {
		return pc.Segments[i].PhysStart+pc.Segments[i].Length > off
	})

	reqEnd := off + toRead
	for i := idx; i < len(pc.Segments); i++ {
		seg := pc.Segments[i]
		if seg.PhysStart >= reqEnd {
			break
		}
		segEnd := seg.PhysStart + seg.Length
		ovStart := max64(off, seg.PhysStart)
		ovEnd := min64(reqEnd, segEnd)
		if ovEnd <= ovStart {
			continue
		}
		dstOff := ovStart - off
		srcOff := seg.FileOffset + (ovStart - seg.PhysStart)
		n := ovEnd - ovStart
		if _, err := pc.Backing.ReadAt(p[dstOff:dstOff+n], srcOff); err != nil && !errors.Is(err, io.EOF) {
			return int(dstOff), err
		}
	}
	return int(toRead), retErr
}

// OpenLiME parses a Linux Memory Extractor (LiME) v1 container into a physical
// address PhysicalContainer reader.
func OpenLiME(r io.ReaderAt, fileSize int64) (*PhysicalContainer, error) {
	if fileSize < limeHeaderSize {
		return nil, errors.New("lime: file too small")
	}
	var hdr [32]byte
	var segs []PhysicalSegment
	var off int64
	var maxPhys int64

	for len(segs) < maxContainerRuns && off+limeHeaderSize <= fileSize {
		if _, err := r.ReadAt(hdr[:], off); err != nil {
			if len(segs) > 0 {
				break
			}
			return nil, fmt.Errorf("lime: read range header at %d: %w", off, err)
		}
		magic := binary.LittleEndian.Uint32(hdr[0:4])
		if magic != limeMagicLE {
			if len(segs) == 0 {
				return nil, fmt.Errorf("lime: invalid magic 0x%08x", magic)
			}
			break
		}
		version := binary.LittleEndian.Uint32(hdr[4:8])
		if version != 1 {
			return nil, fmt.Errorf("lime: unsupported version %d", version)
		}
		sAddr := binary.LittleEndian.Uint64(hdr[8:16])
		eAddr := binary.LittleEndian.Uint64(hdr[16:24])
		if eAddr < sAddr {
			return nil, fmt.Errorf("lime: invalid address range 0x%x..0x%x", sAddr, eAddr)
		}
		dataOff := off + limeHeaderSize
		segLen := int64(eAddr - sAddr + 1)
		if segLen <= 0 || dataOff+segLen > fileSize {
			// Truncated trailing segment: clamp to available file bytes.
			avail := fileSize - dataOff
			if avail <= 0 {
				break
			}
			segLen = avail
		}
		physStart := int64(sAddr)
		segs = append(segs, PhysicalSegment{
			PhysStart:  physStart,
			FileOffset: dataOff,
			Length:     segLen,
		})
		if end := physStart + segLen; end > maxPhys {
			maxPhys = end
		}
		off = dataOff + segLen
	}
	if len(segs) == 0 {
		return nil, errors.New("lime: no valid physical ranges found")
	}
	sortSegments(segs)
	return &PhysicalContainer{
		FormatName: "lime",
		Segments:   segs,
		Backing:    r,
		PhysSize:   maxPhys,
	}, nil
}

// OpenCrashDump64 parses a Windows x64 Full or Kernel Crash Dump ("PAGEDU64")
// header's PHYSICAL_MEMORY_DESCRIPTOR64 runs into a physical address reader.
func OpenCrashDump64(r io.ReaderAt, fileSize int64) (*PhysicalContainer, error) {
	if fileSize < dump64HeaderSize {
		return nil, errors.New("crashdump64: file smaller than 8 KiB DUMP_HEADER64")
	}
	hdr := make([]byte, dump64HeaderSize)
	if _, err := r.ReadAt(hdr, 0); err != nil {
		return nil, fmt.Errorf("crashdump64: read header: %w", err)
	}
	if string(hdr[0:8]) != "PAGEDU64" {
		return nil, fmt.Errorf("crashdump64: unexpected signature %q", string(hdr[0:8]))
	}
	numRuns := int(binary.LittleEndian.Uint32(hdr[dump64PhysDescOff : dump64PhysDescOff+4]))
	if numRuns <= 0 || numRuns > maxContainerRuns {
		return nil, fmt.Errorf("crashdump64: invalid NumberOfRuns %d", numRuns)
	}

	runTableOff := dump64PhysDescOff + 16 // NumberOfRuns (u32) + pad(4) + NumberOfPages (u64)
	filePos := dump64HeaderSize
	var segs []PhysicalSegment
	var maxPhys int64

	for i := 0; i < numRuns; i++ {
		entryOff := runTableOff + int64(i)*16
		if entryOff+16 > dump64HeaderSize {
			break
		}
		basePage := binary.LittleEndian.Uint64(hdr[entryOff : entryOff+8])
		pageCount := binary.LittleEndian.Uint64(hdr[entryOff+8 : entryOff+16])
		if pageCount == 0 {
			continue
		}
		byteLen := int64(pageCount) * dump64PageSize
		if filePos+byteLen > fileSize {
			avail := fileSize - filePos
			if avail <= 0 {
				break
			}
			byteLen = avail
		}
		physStart := int64(basePage) * dump64PageSize
		segs = append(segs, PhysicalSegment{
			PhysStart:  physStart,
			FileOffset: filePos,
			Length:     byteLen,
		})
		if end := physStart + byteLen; end > maxPhys {
			maxPhys = end
		}
		filePos += byteLen
	}
	if len(segs) == 0 {
		return nil, errors.New("crashdump64: no physical runs mapped")
	}
	sortSegments(segs)
	return &PhysicalContainer{
		FormatName: "windows_crashdump64",
		Segments:   segs,
		Backing:    r,
		PhysSize:   maxPhys,
	}, nil
}

// OpenELFCore parses a 64-bit ELF core dump (ET_CORE, e.g. Linux /proc/kcore,
// vmcore, or QEMU dump-guest-memory) using its PT_LOAD program headers.
func OpenELFCore(r io.ReaderAt, fileSize int64) (*PhysicalContainer, error) {
	if fileSize < 64 {
		return nil, errors.New("elfcore: file too small")
	}
	var ehdr [64]byte
	if _, err := r.ReadAt(ehdr[:], 0); err != nil {
		return nil, err
	}
	if ehdr[0] != 0x7F || ehdr[1] != 'E' || ehdr[2] != 'L' || ehdr[3] != 'F' {
		return nil, errors.New("elfcore: invalid ELF magic")
	}
	if ehdr[4] != 2 || ehdr[5] != 1 { // ELFCLASS64, ELFDATA2LSB
		return nil, errors.New("elfcore: only 64-bit little-endian ELF core supported")
	}
	eType := binary.LittleEndian.Uint16(ehdr[16:18])
	if eType != 4 { // ET_CORE
		return nil, fmt.Errorf("elfcore: ELF type %d is not ET_CORE (4)", eType)
	}
	phOff := int64(binary.LittleEndian.Uint64(ehdr[32:40]))
	phEntSize := int(binary.LittleEndian.Uint16(ehdr[54:56]))
	phNum := int(binary.LittleEndian.Uint16(ehdr[56:58]))
	if phEntSize < 56 || phNum <= 0 || phNum > maxELFCoreSegments {
		return nil, fmt.Errorf("elfcore: invalid program header table (entsize=%d num=%d)", phEntSize, phNum)
	}

	phBuf := make([]byte, phEntSize)
	var segs []PhysicalSegment
	var maxPhys int64
	for i := 0; i < phNum; i++ {
		off := phOff + int64(i)*int64(phEntSize)
		if off+56 > fileSize {
			break
		}
		if _, err := r.ReadAt(phBuf, off); err != nil {
			break
		}
		pType := binary.LittleEndian.Uint32(phBuf[0:4])
		if pType != 1 { // PT_LOAD
			continue
		}
		pOffset := int64(binary.LittleEndian.Uint64(phBuf[8:16]))
		pVaddr := binary.LittleEndian.Uint64(phBuf[16:24])
		pPaddr := binary.LittleEndian.Uint64(phBuf[24:32])
		pFileSz := int64(binary.LittleEndian.Uint64(phBuf[32:40]))
		if pFileSz <= 0 || pOffset < 0 || pOffset+pFileSz > fileSize {
			continue
		}
		phys := int64(pPaddr)
		if phys == 0 && pVaddr != 0 && pVaddr < (1<<62) {
			phys = int64(pVaddr)
		}
		segs = append(segs, PhysicalSegment{
			PhysStart:  phys,
			FileOffset: pOffset,
			Length:     pFileSz,
		})
		if end := phys + pFileSz; end > maxPhys {
			maxPhys = end
		}
	}
	if len(segs) == 0 {
		return nil, errors.New("elfcore: no PT_LOAD segments found")
	}
	sortSegments(segs)
	return &PhysicalContainer{
		FormatName: "elf64_core",
		Segments:   segs,
		Backing:    r,
		PhysSize:   maxPhys,
	}, nil
}

// OpenPhysicalView inspects the header of r and automatically wraps LiME,
// Windows PAGEDU64 crash dumps, or ELF64 core dumps into a PhysicalContainer.
// For raw memory dumps (or unrecognized headers) it returns nil, nil so callers
// read r directly.
func OpenPhysicalView(r io.ReaderAt, fileSize int64) (*PhysicalContainer, error) {
	if fileSize < 64 {
		return nil, nil
	}
	var head [16]byte
	if _, err := r.ReadAt(head[:], 0); err != nil {
		return nil, nil
	}
	if binary.LittleEndian.Uint32(head[0:4]) == limeMagicLE && binary.LittleEndian.Uint32(head[4:8]) == 1 {
		return OpenLiME(r, fileSize)
	}
	if string(head[0:8]) == "PAGEDU64" && fileSize >= dump64HeaderSize {
		return OpenCrashDump64(r, fileSize)
	}
	if head[0] == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F' && head[4] == 2 && head[5] == 1 {
		if pc, err := OpenELFCore(r, fileSize); err == nil {
			return pc, nil
		}
	}
	return nil, nil
}

func sortSegments(segs []PhysicalSegment) {
	sort.Slice(segs, func(i, j int) bool {
		return segs[i].PhysStart < segs[j].PhysStart
	})
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
