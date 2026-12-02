// Package vss provides a pure-Go, read-only parser for Windows NTFS Volume
// Shadow Copy Service (VSS) structures on raw/E01/VHDX disk volumes.
//
// It reads the VSS volume header at offset 0x1E00, walks the chained catalog
// blocks (16 KiB each), enumerates every historical shadow copy store with
// its GUID and creation timestamp, and builds a point-in-time io.ReaderAt
// (SnapshotReader) by resolving Copy-on-Write (CoW) 16 KiB block descriptors
// across the store chain. Because SnapshotReader implements io.ReaderAt,
// internal/ntfsvol can open historical NTFS snapshots directly without
// mounting or modifying the disk image.
package vss

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"
)

const (
	// HeaderOffset is the fixed byte offset of the VSS volume header on an NTFS volume.
	HeaderOffset int64 = 0x1E00
	// BlockSize is the standard VSS catalog / store block size (16 KiB).
	BlockSize int64 = 0x4000

	recordTypeVolumeHeader   uint32 = 1
	recordTypeCatalogBlock   uint32 = 2
	recordTypeStoreBlockList uint32 = 3

	catalogEntryUnused      uint64 = 0x00
	catalogEntryFree        uint64 = 0x01
	catalogEntryStoreDesc   uint64 = 0x02
	catalogEntryStoreHeader uint64 = 0x03

	flagForwarder uint32 = 0x01
	flagOverlay   uint32 = 0x02
	flagNotUsed   uint32 = 0x04

	maxCatalogBlocks   = 256
	maxBlockListBlocks = 8192
	maxSnapshots       = 64
)

// vssIdentifier is the fixed 16-byte VSS magic GUID {3808876b-c176-4e48-b7ae-04046e6cc752}.
var vssIdentifier = []byte{
	0x6B, 0x87, 0x08, 0x38, 0x76, 0xC1, 0x48, 0x4E,
	0xB7, 0xAE, 0x04, 0x04, 0x6E, 0x6C, 0xC7, 0x52,
}

var (
	ErrNoVSS   = errors.New("no Volume Shadow Copy metadata found on volume")
	ErrCorrupt = errors.New("Volume Shadow Copy metadata is corrupt")
)

// Snapshot describes one historical Volume Shadow Copy store.
type Snapshot struct {
	Index           int // 1-based chronological index (oldest = 1)
	StoreGUID       string
	CreatedUTC      time.Time
	VolumeSize      int64
	AllocatedBytes  int64
	SequenceID      uint64
	BlockListOffset int64
	BlocksMapped    int
	blockMap        map[int64]int64 // logical 16 KiB-aligned offset -> physical store offset
}

// Store holds all Volume Shadow Copy snapshots discovered on a single NTFS volume.
type Store struct {
	raw        io.ReaderAt
	volSize    int64
	VolumeGUID string
	Snapshots  []Snapshot // sorted oldest -> newest
	Warnings   []string
}

// Open inspects an NTFS volume for Volume Shadow Copy metadata at offset 0x1E00.
// Returns ErrNoVSS when the volume has no VSS header.
func Open(r io.ReaderAt, volSize int64) (*Store, error) {
	if volSize < HeaderOffset+512 {
		return nil, ErrNoVSS
	}
	var hdr [512]byte
	if _, err := r.ReadAt(hdr[:], HeaderOffset); err != nil {
		return nil, ErrNoVSS
	}
	if !bytes.Equal(hdr[0:16], vssIdentifier) {
		return nil, ErrNoVSS
	}
	version := binary.LittleEndian.Uint32(hdr[16:20])
	recType := binary.LittleEndian.Uint32(hdr[20:24])
	if version != 1 || recType != recordTypeVolumeHeader {
		return nil, fmt.Errorf("%w: unexpected VSS header version=%d type=%d", ErrCorrupt, version, recType)
	}
	catalogOff := int64(binary.LittleEndian.Uint64(hdr[40:48]))
	st := &Store{
		raw:        r,
		volSize:    volSize,
		VolumeGUID: formatGUID(hdr[56:72]),
	}
	if catalogOff <= 0 || catalogOff+BlockSize > volSize {
		// Volume had VSS initialized but catalog is empty/cleared.
		return st, nil
	}

	type rawDesc struct {
		guid       string
		volSize    int64
		seqID      uint64
		createdUTC time.Time
	}
	type rawHdr struct {
		guid        string
		blockList   int64
		allocatedSz int64
	}

	descs := map[string]rawDesc{}
	hdrs := map[string]rawHdr{}
	var order []string
	seenOrder := map[string]bool{}
	seenBlocks := map[int64]bool{}

	blk := make([]byte, BlockSize)
	curOff := catalogOff
	for step := 0; step < maxCatalogBlocks && curOff > 0; step++ {
		if seenBlocks[curOff] || curOff+BlockSize > volSize {
			break
		}
		seenBlocks[curOff] = true
		if _, err := r.ReadAt(blk, curOff); err != nil {
			st.Warnings = append(st.Warnings, fmt.Sprintf("catalog block read error at 0x%x: %v", curOff, err))
			break
		}
		if !bytes.Equal(blk[0:16], vssIdentifier) || binary.LittleEndian.Uint32(blk[20:24]) != recordTypeCatalogBlock {
			st.Warnings = append(st.Warnings, fmt.Sprintf("invalid catalog block signature at 0x%x", curOff))
			break
		}
		nextOff := int64(binary.LittleEndian.Uint64(blk[32:40]))

		// Catalog entries begin at byte 128, each 128 bytes.
		for off := 128; off+128 <= int(BlockSize); off += 128 {
			entry := blk[off : off+128]
			eType := binary.LittleEndian.Uint64(entry[0:8])
			switch eType {
			case catalogEntryUnused:
				// End of active entries in this block.
				off = int(BlockSize)
			case catalogEntryFree:
				continue
			case catalogEntryStoreDesc:
				vSz := int64(binary.LittleEndian.Uint64(entry[8:16]))
				guid := formatGUID(entry[16:32])
				seq := binary.LittleEndian.Uint64(entry[32:40])
				ft := binary.LittleEndian.Uint64(entry[48:56])
				if guid != "" {
					descs[guid] = rawDesc{
						guid:       guid,
						volSize:    vSz,
						seqID:      seq,
						createdUTC: filetimeToUTC(ft),
					}
					if !seenOrder[guid] {
						seenOrder[guid] = true
						order = append(order, guid)
					}
				}
			case catalogEntryStoreHeader:
				blOff := int64(binary.LittleEndian.Uint64(entry[8:16]))
				guid := formatGUID(entry[16:32])
				allocSz := int64(binary.LittleEndian.Uint64(entry[64:72]))
				if guid != "" {
					hdrs[guid] = rawHdr{
						guid:        guid,
						blockList:   blOff,
						allocatedSz: allocSz,
					}
					if !seenOrder[guid] {
						seenOrder[guid] = true
						order = append(order, guid)
					}
				}
			}
		}
		curOff = nextOff
	}

	for _, guid := range order {
		if len(st.Snapshots) >= maxSnapshots {
			st.Warnings = append(st.Warnings, fmt.Sprintf("snapshot count exceeded cap (%d); remaining stores omitted", maxSnapshots))
			break
		}
		d := descs[guid]
		h := hdrs[guid]
		snap := Snapshot{
			StoreGUID:       guid,
			CreatedUTC:      d.createdUTC,
			VolumeSize:      d.volSize,
			AllocatedBytes:  h.allocatedSz,
			SequenceID:      d.seqID,
			BlockListOffset: h.blockList,
			blockMap:        map[int64]int64{},
		}
		if snap.VolumeSize <= 0 || snap.VolumeSize > volSize {
			snap.VolumeSize = volSize
		}
		if h.blockList > 0 && h.blockList+BlockSize <= volSize {
			if err := loadBlockList(r, volSize, h.blockList, snap.blockMap); err != nil {
				st.Warnings = append(st.Warnings, fmt.Sprintf("snapshot %s block list warning: %v", guid, err))
			}
		}
		snap.BlocksMapped = len(snap.blockMap)
		st.Snapshots = append(st.Snapshots, snap)
	}

	// Order snapshots oldest -> newest by creation time (falling back to sequence ID / GUID).
	sort.SliceStable(st.Snapshots, func(i, j int) bool {
		a, b := st.Snapshots[i], st.Snapshots[j]
		if !a.CreatedUTC.Equal(b.CreatedUTC) {
			if a.CreatedUTC.IsZero() {
				return false
			}
			if b.CreatedUTC.IsZero() {
				return true
			}
			return a.CreatedUTC.Before(b.CreatedUTC)
		}
		if a.SequenceID != b.SequenceID {
			return a.SequenceID < b.SequenceID
		}
		return a.StoreGUID < b.StoreGUID
	})
	for i := range st.Snapshots {
		st.Snapshots[i].Index = i + 1
	}
	return st, nil
}

func loadBlockList(r io.ReaderAt, volSize, startOff int64, dst map[int64]int64) error {
	blk := make([]byte, BlockSize)
	seen := map[int64]bool{}
	cur := startOff
	for step := 0; step < maxBlockListBlocks && cur > 0; step++ {
		if seen[cur] || cur+BlockSize > volSize {
			break
		}
		seen[cur] = true
		if _, err := r.ReadAt(blk, cur); err != nil {
			return err
		}
		if !bytes.Equal(blk[0:16], vssIdentifier) || binary.LittleEndian.Uint32(blk[20:24]) != recordTypeStoreBlockList {
			return fmt.Errorf("invalid store block list header at 0x%x", cur)
		}
		nextOff := int64(binary.LittleEndian.Uint64(blk[32:40]))
		for off := 128; off+32 <= int(BlockSize); off += 32 {
			desc := blk[off : off+32]
			origOff := int64(binary.LittleEndian.Uint64(desc[0:8]))
			storeOff := int64(binary.LittleEndian.Uint64(desc[16:24]))
			flags := binary.LittleEndian.Uint32(desc[24:28])
			if origOff == 0 && storeOff == 0 && flags == 0 {
				break
			}
			if flags&flagNotUsed != 0 {
				continue
			}
			if flags&flagForwarder != 0 && storeOff == 0 {
				continue
			}
			if origOff < 0 || storeOff <= 0 || storeOff+BlockSize > volSize {
				continue
			}
			// In a store block list, later descriptors override earlier ones (overlay).
			if _, exists := dst[origOff]; !exists || flags&flagOverlay != 0 {
				dst[origOff] = storeOff
			}
		}
		cur = nextOff
	}
	return nil
}

// SnapshotReader presents a point-in-time read-only view of the volume at a
// chosen VSS snapshot index (0-based into Store.Snapshots).
type SnapshotReader struct {
	store    *Store
	snapIdx  int
	resolved map[int64]int64
	size     int64
}

// OpenSnapshot returns an io.ReaderAt reconstructing the NTFS volume as it
// existed when Store.Snapshots[idx] was created.
func (s *Store) OpenSnapshot(idx int) (*SnapshotReader, error) {
	if idx < 0 || idx >= len(s.Snapshots) {
		return nil, fmt.Errorf("snapshot index %d out of range [0,%d)", idx, len(s.Snapshots))
	}
	// Copy-on-Write resolution:
	// A snapshot captures blocks modified AFTER it was created. If a block was
	// not modified between snapshot idx and snapshot idx+1, snapshot idx+1's
	// CoW store may hold the pre-modification bytes for BOTH snapshots.
	// Therefore walk from newest (len-1) down to idx so the earliest store at
	// or after idx wins for any logical block offset.
	resolved := map[int64]int64{}
	for k := len(s.Snapshots) - 1; k >= idx; k-- {
		for origOff, storeOff := range s.Snapshots[k].blockMap {
			resolved[origOff] = storeOff
		}
	}
	sz := s.Snapshots[idx].VolumeSize
	if sz <= 0 || sz > s.volSize {
		sz = s.volSize
	}
	return &SnapshotReader{
		store:    s,
		snapIdx:  idx,
		resolved: resolved,
		size:     sz,
	}, nil
}

// Size returns the logical byte size of the snapshot volume.
func (sr *SnapshotReader) Size() int64 { return sr.size }

// Snapshot returns the metadata for this snapshot.
func (sr *SnapshotReader) Snapshot() Snapshot { return sr.store.Snapshots[sr.snapIdx] }

// ReadAt reads point-in-time bytes at logical volume offset off.
func (sr *SnapshotReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if off >= sr.size {
		return 0, io.EOF
	}
	want := len(p)
	eof := false
	if off+int64(want) > sr.size {
		want = int(sr.size - off)
		eof = true
	}

	written := 0
	for written < want {
		cur := off + int64(written)
		blkStart := (cur / BlockSize) * BlockSize
		inBlk := cur - blkStart
		chunk := BlockSize - inBlk
		if int64(want-written) < chunk {
			chunk = int64(want - written)
		}
		physStart := blkStart
		if mapped, ok := sr.resolved[blkStart]; ok {
			physStart = mapped
		}
		n, err := sr.store.raw.ReadAt(p[written:written+int(chunk)], physStart+inBlk)
		written += n
		if err != nil {
			return written, err
		}
	}
	if eof {
		return written, io.EOF
	}
	return written, nil
}

func formatGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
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
