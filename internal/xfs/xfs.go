// Package xfs reads XFS v4 and v5 file systems, read-only. It implements
// fsvol.Volume for listing in-use directory trees (shortform, block, leaf, and
// node directories), reading file content through extent lists and B+trees
// (with zero-filled sparse holes and unwritten extents), and parsing shortform
// extended attributes.
//
// All on-disk XFS structures are big-endian. Metadata checksums are not
// verified, and un-replayed journal transactions are not applied.
package xfs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/fsvol"
)

// ErrNotXFS means the bytes do not begin with a recognisable XFS superblock.
var ErrNotXFS = errors.New("not an XFS file system")

const (
	xfsMagic       = 0x58465342 // "XFSB"
	inodeMagic     = 0x494E     // "IN"
	bmapV4Magic    = 0x424D4150 // "BMAP"
	bmapV5Magic    = 0x424D4133 // "BMA3"
	dir2BlockMagic = 0x58443242 // "XD2B" (v4 single-block dir)
	dir2DataMagic  = 0x58443244 // "XD2D" (v4 data block)
	dir3BlockMagic = 0x58444233 // "XDB3" (v5 single-block dir)
	dir3DataMagic  = 0x58444433 // "XDD3" (v5 data block)
	dir2FreeTag    = 0xFFFF

	sbMinSizeV4 = 208
	sbMinSizeV5 = 264
	sbReadSize  = 512

	sbVerMoreBits     = 0x8000
	sbVer2Ftype       = 0x00000200
	featIncompatFtype = 0x00000001

	diFlag2Bigtime = 0x00000008

	fmtDev     = 0
	fmtLocal   = 1
	fmtExtents = 2
	fmtBtree   = 3

	modeTypeMask = 0xF000
	modeDir      = 0x4000
	modeReg      = 0x8000
	modeSymlink  = 0xA000

	xfsAttrRoot   = 0x02
	xfsAttrSecure = 0x04

	maxBtreeDepth  = 8
	maxExtents     = 4_000_000
	maxDirBlocks   = 65_536
	maxWalkEntries = 2_000_000
	dirDataMaxOff  = int64(32) << 30 // 32 GiB: directory data region upper bound
)

// Compile-time interface assertions.
var (
	_ fsvol.Volume = (*Volume)(nil)
	_ fsvol.Reader = (*Reader)(nil)
)

// Volume is an opened XFS v4 or v5 file system. It implements fsvol.Volume.
type Volume struct {
	r          io.ReaderAt
	size       int64
	info       fsvol.Info
	blockSize  int64
	dblocks    uint64
	rootIno    uint64
	agBlocks   uint32
	agCount    uint32
	sectSize   uint16
	inodeSize  int64
	inopBlock  uint16
	blockLog   uint8
	sectLog    uint8
	inodeLog   uint8
	inopbLog   uint8
	agBlkLog   uint8
	dirBlkLog  uint8
	dirBlkSize int64
	icount     uint64
	hasFtype   bool

	// Notes records non-fatal conditions observed while opening or reading.
	Notes []string
	// Version is "xfs4" or "xfs5".
	Version string
}

// Xattr represents one extended attribute name/value pair on an XFS inode.
type Xattr struct {
	Name  string
	Value []byte
}

// Open opens the XFS file system at the start of r, size bytes long.
func Open(r io.ReaderAt, size int64) (*Volume, error) {
	if size < sbMinSizeV4 {
		return nil, ErrNotXFS
	}
	readLen := int64(sbReadSize)
	if size < readLen {
		readLen = size
	}
	sb := make([]byte, readLen)
	if n, err := r.ReadAt(sb, 0); int64(n) < sbMinSizeV4 {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("reading XFS superblock: %w", err)
	} else {
		sb = sb[:n]
	}

	if u32(sb, 0) != xfsMagic {
		return nil, ErrNotXFS
	}

	blockSize := u32(sb, 4)
	if blockSize < 512 || blockSize > 65536 || blockSize&(blockSize-1) != 0 {
		return nil, corrupt("invalid block size %d", blockSize)
	}
	dblocks := u64(sb, 8)
	if dblocks == 0 || dblocks > uint64(math.MaxInt64)/uint64(blockSize) {
		return nil, corrupt("invalid data block count %d", dblocks)
	}
	rootIno := u64(sb, 56)
	if rootIno == 0 {
		return nil, corrupt("root inode is zero")
	}
	agBlocks := u32(sb, 84)
	agCount := u32(sb, 88)
	if agBlocks == 0 || agCount == 0 {
		return nil, corrupt("invalid AG geometry (agblocks=%d, agcount=%d)", agBlocks, agCount)
	}
	if uint64(agCount) > math.MaxUint64/uint64(agBlocks) || dblocks > uint64(agCount)*uint64(agBlocks) {
		return nil, corrupt("data blocks %d exceed AG capacity %d*%d", dblocks, agCount, agBlocks)
	}

	versionNum := u16(sb, 100)
	ver := versionNum & 0x000F
	var versionStr string
	switch ver {
	case 4:
		versionStr = "xfs4"
	case 5:
		if len(sb) < sbMinSizeV5 {
			return nil, corrupt("truncated XFS v5 superblock (%d bytes)", len(sb))
		}
		versionStr = "xfs5"
	case 1, 2, 3:
		return nil, fmt.Errorf("%w: XFS superblock version %d", fsvol.ErrUnsupported, ver)
	default:
		return nil, corrupt("unknown XFS superblock version %d", ver)
	}

	sectSize := u16(sb, 102)
	if sectSize < 512 || sectSize > 32768 || sectSize&(sectSize-1) != 0 {
		return nil, corrupt("invalid sector size %d", sectSize)
	}
	inodeSize := u16(sb, 104)
	if inodeSize < 256 || inodeSize > 2048 || inodeSize&(inodeSize-1) != 0 || uint32(inodeSize) > blockSize {
		return nil, corrupt("invalid inode size %d for block size %d", inodeSize, blockSize)
	}
	inopBlock := u16(sb, 106)
	if uint32(inopBlock) != blockSize/uint32(inodeSize) {
		return nil, corrupt("inopblock %d does not match blockSize/inodeSize (%d)", inopBlock, blockSize/uint32(inodeSize))
	}

	blockLog := sb[120]
	sectLog := sb[121]
	inodeLog := sb[122]
	inopbLog := sb[123]
	agBlkLog := sb[124]

	if blockLog < 9 || blockLog > 16 || (uint32(1)<<blockLog) != blockSize {
		return nil, corrupt("blocklog %d does not match block size %d", blockLog, blockSize)
	}
	if sectLog < 9 || sectLog > 15 || (uint16(1)<<sectLog) != sectSize {
		return nil, corrupt("sectlog %d does not match sector size %d", sectLog, sectSize)
	}
	if inodeLog < 8 || inodeLog > 11 || (uint16(1)<<inodeLog) != inodeSize {
		return nil, corrupt("inodelog %d does not match inode size %d", inodeLog, inodeSize)
	}
	if inopbLog != blockLog-inodeLog || (uint16(1)<<inopbLog) != inopBlock {
		return nil, corrupt("inopblog %d does not match inopblock %d", inopbLog, inopBlock)
	}
	if agBlkLog > 32 || (uint64(1)<<agBlkLog) < uint64(agBlocks) || uint(agBlkLog)+uint(inopbLog) >= 64 {
		return nil, corrupt("invalid agblklog %d for agblocks %d", agBlkLog, agBlocks)
	}

	dirBlkLog := sb[192]
	if dirBlkLog > 4 {
		return nil, corrupt("invalid dirblklog %d", dirBlkLog)
	}
	dirBlkSize := int64(blockSize) << dirBlkLog
	if dirBlkSize > 65536 {
		return nil, corrupt("directory block size %d exceeds 64 KiB", dirBlkSize)
	}

	hasFtype := false
	if ver == 5 {
		hasFtype = u32(sb, 216)&featIncompatFtype != 0
	} else if versionNum&sbVerMoreBits != 0 {
		hasFtype = u32(sb, 200)&sbVer2Ftype != 0
	}

	labelBytes := sb[108:120]
	if idx := strings.IndexByte(string(labelBytes), 0); idx >= 0 {
		labelBytes = labelBytes[:idx]
	}
	label := strings.ToValidUTF8(string(labelBytes), "\uFFFD")

	icount := u64(sb, 128)
	var records int64
	if icount <= math.MaxInt64 {
		records = int64(icount)
	}

	v := &Volume{
		r:          r,
		size:       size,
		blockSize:  int64(blockSize),
		dblocks:    dblocks,
		rootIno:    rootIno,
		agBlocks:   agBlocks,
		agCount:    agCount,
		sectSize:   sectSize,
		inodeSize:  int64(inodeSize),
		inopBlock:  inopBlock,
		blockLog:   blockLog,
		sectLog:    sectLog,
		inodeLog:   inodeLog,
		inopbLog:   inopbLog,
		agBlkLog:   agBlkLog,
		dirBlkLog:  dirBlkLog,
		dirBlkSize: dirBlkSize,
		icount:     icount,
		hasFtype:   hasFtype,
		Version:    versionStr,
	}

	if sb[126] != 0 {
		v.Notes = append(v.Notes, "sb_inprogress is set: file system creation may not have completed")
	}

	// Verify rootIno maps to a valid logical block within the superblock geometry.
	if _, err := v.inoToLogicalOffset(rootIno); err != nil {
		return nil, corrupt("root inode %d: %v", rootIno, err)
	}

	v.info = fsvol.Info{
		Label:       label,
		Version:     versionStr,
		Serial:      u64(sb, 32),
		ClusterSize: int(blockSize),
		Records:     records,
		VolumeBytes: int64(dblocks) * int64(blockSize),
	}
	return v, nil
}

// Info describes the opened XFS volume.
func (v *Volume) Info() fsvol.Info { return v.info }

func corrupt(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{fsvol.ErrCorrupt}, a...)...)
}

// ---- inode addressing & parsing

type inode struct {
	num      uint64
	mode     uint16
	version  uint8
	format   uint8
	nlink    uint32
	size     int64
	nextents uint32
	forkoff  uint8
	aformat  uint8
	atime    time.Time
	mtime    time.Time
	ctime    time.Time
	crtime   time.Time
	dataFork []byte
	attrFork []byte
}

func (in *inode) isDir() bool     { return in.mode&modeTypeMask == modeDir }
func (in *inode) isReg() bool     { return in.mode&modeTypeMask == modeReg }
func (in *inode) isSymlink() bool { return in.mode&modeTypeMask == modeSymlink }
func (in *inode) inUse() bool     { return in.mode != 0 && in.nlink > 0 }

func (v *Volume) inoToLogicalOffset(ino uint64) (int64, error) {
	if ino == 0 {
		return 0, corrupt("inode 0 is invalid")
	}
	shift := uint(v.agBlkLog) + uint(v.inopbLog)
	agNo := ino >> shift
	relIno := ino & ((uint64(1) << shift) - 1)
	agBlk := relIno >> uint(v.inopbLog)
	inoInBlk := relIno & ((uint64(1) << uint(v.inopbLog)) - 1)

	if agNo >= uint64(v.agCount) {
		return 0, corrupt("inode %d AG %d >= agcount %d", ino, agNo, v.agCount)
	}
	if agBlk >= uint64(v.agBlocks) {
		return 0, corrupt("inode %d AG block %d >= agblocks %d", ino, agBlk, v.agBlocks)
	}
	absBlk := agNo*uint64(v.agBlocks) + agBlk
	if absBlk >= v.dblocks {
		return 0, corrupt("inode %d block %d >= dblocks %d", ino, absBlk, v.dblocks)
	}
	off := int64(absBlk)*v.blockSize + int64(inoInBlk)*v.inodeSize
	if off < 0 {
		return 0, corrupt("inode %d offset overflow", ino)
	}
	return off, nil
}

func (v *Volume) readInode(ino uint64) (*inode, error) {
	off, err := v.inoToLogicalOffset(ino)
	if err != nil {
		return nil, err
	}
	if off+v.inodeSize > v.size {
		return nil, corrupt("inode %d at offset %d lies beyond volume size %d", ino, off, v.size)
	}
	raw := make([]byte, v.inodeSize)
	if n, err := v.r.ReadAt(raw, off); int64(n) < v.inodeSize {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, fmt.Errorf("reading inode %d: %w", ino, err)
	}
	return parseInode(ino, raw)
}

func parseInode(ino uint64, raw []byte) (*inode, error) {
	if len(raw) < 100 {
		return nil, corrupt("inode %d buffer too small (%d bytes)", ino, len(raw))
	}
	if u16(raw, 0) != inodeMagic {
		return nil, corrupt("inode %d bad magic 0x%04x", ino, u16(raw, 0))
	}
	ver := raw[4]
	var coreSize int
	switch ver {
	case 1, 2:
		coreSize = 100
	case 3:
		coreSize = 176
	default:
		return nil, corrupt("inode %d unsupported version %d", ino, ver)
	}
	if len(raw) < coreSize {
		return nil, corrupt("inode %d size %d smaller than v%d core %d", ino, len(raw), ver, coreSize)
	}

	var nlink uint32
	if ver == 1 {
		nlink = uint32(u16(raw, 6))
	} else {
		nlink = u32(raw, 16)
	}

	size := int64(u64(raw, 56))
	if size < 0 {
		return nil, corrupt("inode %d has negative size %d", ino, size)
	}

	bigtime := false
	if ver == 3 {
		bigtime = u64(raw, 120)&diFlag2Bigtime != 0
		if diIno := u64(raw, 152); diIno != 0 && diIno != ino {
			return nil, corrupt("inode %d self-number mismatch (%d)", ino, diIno)
		}
	}

	forkoff := raw[82]
	var dataFork, attrFork []byte
	if forkoff > 0 {
		attrStart := coreSize + int(forkoff)*8
		if attrStart > len(raw) {
			return nil, corrupt("inode %d forkoff %d exceeds inode size %d", ino, forkoff, len(raw))
		}
		dataFork = raw[coreSize:attrStart]
		attrFork = raw[attrStart:]
	} else {
		dataFork = raw[coreSize:]
	}

	in := &inode{
		num:      ino,
		mode:     u16(raw, 2),
		version:  ver,
		format:   raw[5],
		nlink:    nlink,
		size:     size,
		nextents: u32(raw, 76),
		forkoff:  forkoff,
		aformat:  raw[83],
		atime:    parseTimestamp(raw, 32, bigtime),
		mtime:    parseTimestamp(raw, 40, bigtime),
		ctime:    parseTimestamp(raw, 48, bigtime),
		dataFork: dataFork,
		attrFork: attrFork,
	}
	if ver == 3 {
		in.crtime = parseTimestamp(raw, 144, bigtime)
	}
	return in, nil
}

func parseTimestamp(b []byte, off int, bigtime bool) time.Time {
	if off+8 > len(b) {
		return time.Time{}
	}
	if bigtime {
		raw := u64(b, off)
		if raw == 0 {
			return time.Time{}
		}
		const epochOffset = int64(1) << 31
		sec := int64(raw/1_000_000_000) - epochOffset
		nsec := int64(raw % 1_000_000_000)
		return time.Unix(sec, nsec).UTC()
	}
	sec := int64(int32(u32(b, off)))
	nsec := int64(int32(u32(b, off+4)))
	if sec == 0 && nsec == 0 {
		return time.Time{}
	}
	if nsec < 0 || nsec >= 1_000_000_000 {
		nsec = 0
	}
	return time.Unix(sec, nsec).UTC()
}

// ---- extent unpacking & B+tree traversal

type extent struct {
	logical   uint64 // logical block offset
	physical  uint64 // linear physical block number
	count     uint64 // block count
	unwritten bool   // preallocated/unwritten extent (reads as zeros)
}

func (v *Volume) fsBlockToLinear(fsb uint64) (uint64, error) {
	agNo := fsb >> uint(v.agBlkLog)
	agRel := fsb & ((uint64(1) << uint(v.agBlkLog)) - 1)
	if agNo >= uint64(v.agCount) || agRel >= uint64(v.agBlocks) {
		return 0, corrupt("fsblock 0x%x (ag=%d blk=%d) out of range", fsb, agNo, agRel)
	}
	absBlk := agNo*uint64(v.agBlocks) + agRel
	if absBlk >= v.dblocks {
		return 0, corrupt("block %d >= dblocks %d", absBlk, v.dblocks)
	}
	return absBlk, nil
}

func (v *Volume) unpackExtent(rec []byte) (extent, error) {
	if len(rec) < 16 {
		return extent{}, corrupt("short extent record")
	}
	hi := u64(rec, 0)
	lo := u64(rec, 8)
	unwritten := (hi >> 63) != 0
	logical := (hi >> 9) & ((uint64(1) << 54) - 1)
	startBlock := ((hi & 0x1FF) << 43) | (lo >> 21)
	count := lo & ((uint64(1) << 21) - 1)
	if count == 0 {
		return extent{}, corrupt("extent has zero block count")
	}

	agNo := startBlock >> uint(v.agBlkLog)
	agRel := startBlock & ((uint64(1) << uint(v.agBlkLog)) - 1)
	if agNo >= uint64(v.agCount) || agRel >= uint64(v.agBlocks) || agRel+count > uint64(v.agBlocks) {
		return extent{}, corrupt("extent fsblock 0x%x+%d out of AG bounds", startBlock, count)
	}
	phys := agNo*uint64(v.agBlocks) + agRel
	if phys+count > v.dblocks {
		return extent{}, corrupt("extent blocks %d+%d exceed volume blocks %d", phys, count, v.dblocks)
	}
	return extent{
		logical:   logical,
		physical:  phys,
		count:     count,
		unwritten: unwritten,
	}, nil
}

func (v *Volume) dataExtents(in *inode) ([]extent, error) {
	var out []extent
	switch in.format {
	case fmtExtents:
		if uint64(in.nextents) > maxExtents || uint64(in.nextents)*16 > uint64(len(in.dataFork)) {
			return nil, corrupt("inode %d claims %d inline extents in %d bytes", in.num, in.nextents, len(in.dataFork))
		}
		out = make([]extent, 0, in.nextents)
		for i := uint32(0); i < in.nextents; i++ {
			e, err := v.unpackExtent(in.dataFork[i*16 : (i+1)*16])
			if err != nil {
				return nil, fmt.Errorf("inode %d extent %d: %w", in.num, i, err)
			}
			out = append(out, e)
		}
	case fmtBtree:
		if len(in.dataFork) < 4 {
			return nil, corrupt("inode %d B+tree root too short", in.num)
		}
		level := int(u16(in.dataFork, 0))
		numrecs := int(u16(in.dataFork, 2))
		if level == 0 || level > maxBtreeDepth {
			return nil, corrupt("inode %d B+tree root level %d invalid", in.num, level)
		}
		maxrecs := (len(in.dataFork) - 4) / 16
		if numrecs > maxrecs {
			return nil, corrupt("inode %d B+tree root claims %d records (max %d)", in.num, numrecs, maxrecs)
		}
		ptrOff := 4 + maxrecs*8
		visited := map[uint64]bool{}
		for i := 0; i < numrecs; i++ {
			ptr := u64(in.dataFork, ptrOff+i*8)
			if err := v.walkBmapNode(ptr, level-1, 1, visited, &out); err != nil {
				return nil, fmt.Errorf("inode %d bmap btree: %w", in.num, err)
			}
		}
	default:
		return nil, fmt.Errorf("%w: inode %d data format %d", fsvol.ErrUnsupported, in.num, in.format)
	}

	sort.Slice(out, func(i, j int) bool { return out[i].logical < out[j].logical })
	var prev uint64
	for i, e := range out {
		if i > 0 && e.logical < prev {
			return nil, corrupt("inode %d has overlapping extents at logical block %d", in.num, e.logical)
		}
		prev = e.logical + e.count
	}
	return out, nil
}

func (v *Volume) walkBmapNode(fsb uint64, wantLevel, depth int, visited map[uint64]bool, out *[]extent) error {
	if depth > maxBtreeDepth {
		return corrupt("B+tree depth exceeds %d", maxBtreeDepth)
	}
	phys, err := v.fsBlockToLinear(fsb)
	if err != nil {
		return err
	}
	if visited[phys] {
		return corrupt("B+tree cycle detected at block %d", phys)
	}
	visited[phys] = true

	off := int64(phys) * v.blockSize
	if off < 0 || off+v.blockSize > v.size {
		return corrupt("B+tree block %d beyond volume size", phys)
	}
	blk := make([]byte, v.blockSize)
	if n, err := v.r.ReadAt(blk, off); int64(n) < v.blockSize {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return fmt.Errorf("reading B+tree block %d: %w", phys, err)
	}

	var hdrLen int
	switch u32(blk, 0) {
	case bmapV4Magic:
		hdrLen = 24
	case bmapV5Magic:
		hdrLen = 72
	default:
		return corrupt("B+tree block %d bad magic 0x%08x", phys, u32(blk, 0))
	}
	if len(blk) < hdrLen {
		return corrupt("B+tree block %d shorter than header %d", phys, hdrLen)
	}

	level := int(u16(blk, 4))
	numrecs := int(u16(blk, 6))
	if level != wantLevel {
		return corrupt("B+tree block %d level %d != expected %d", phys, level, wantLevel)
	}

	if level == 0 {
		if hdrLen+numrecs*16 > len(blk) {
			return corrupt("B+tree leaf block %d claims %d extents", phys, numrecs)
		}
		for i := 0; i < numrecs; i++ {
			e, err := v.unpackExtent(blk[hdrLen+i*16 : hdrLen+(i+1)*16])
			if err != nil {
				return err
			}
			*out = append(*out, e)
			if len(*out) > maxExtents {
				return corrupt("more than %d extents", maxExtents)
			}
		}
		return nil
	}

	maxrecs := (len(blk) - hdrLen) / 16
	if numrecs > maxrecs {
		return corrupt("B+tree node block %d claims %d pointers (max %d)", phys, numrecs, maxrecs)
	}
	ptrOff := hdrLen + maxrecs*8
	for i := 0; i < numrecs; i++ {
		child := u64(blk, ptrOff+i*8)
		if err := v.walkBmapNode(child, wantLevel-1, depth+1, visited, out); err != nil {
			return err
		}
	}
	return nil
}

// ---- content reader

// Reader reads a single XFS file's data stream. It implements fsvol.Reader.
type Reader struct {
	v      *Volume
	size   int64
	ext    []extent
	inline []byte
}

// Size returns the file's logical byte length.
func (r *Reader) Size() int64 { return r.size }

// ReadAt reads file content at offset off. Sparse holes and unwritten extents
// read as zeros.
func (r *Reader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if off >= r.size {
		return 0, io.EOF
	}
	if r.inline != nil {
		n := copy(p, r.inline[off:])
		if n < len(p) {
			return n, io.EOF
		}
		return n, nil
	}

	want := int64(len(p))
	if off+want > r.size {
		want = r.size - off
	}
	bs := r.v.blockSize
	done := int64(0)
	for done < want {
		pos := off + done
		blk := uint64(pos / bs)
		k := sort.Search(len(r.ext), func(i int) bool { return r.ext[i].logical+r.ext[i].count > blk })
		var endBlk uint64
		hit := k < len(r.ext) && r.ext[k].logical <= blk
		if hit {
			endBlk = r.ext[k].logical + r.ext[k].count
		} else if k < len(r.ext) {
			endBlk = r.ext[k].logical
		} else {
			endBlk = uint64((r.size + bs - 1) / bs)
		}
		piece := int64(endBlk)*bs - pos
		if piece <= 0 || piece > want-done {
			piece = want - done
		}
		buf := p[done : done+piece]
		if hit && !r.ext[k].unwritten {
			phys := r.ext[k].physical + (blk - r.ext[k].logical)
			diskOff := int64(phys)*bs + pos%bs
			if diskOff < 0 || diskOff+int64(len(buf)) > r.v.size {
				return int(done), corrupt("data block %d lies beyond volume size", phys)
			}
			if n, err := r.v.r.ReadAt(buf, diskOff); n < len(buf) {
				if err == nil {
					err = io.ErrUnexpectedEOF
				}
				return int(done) + n, fmt.Errorf("reading block %d: %w", phys, err)
			}
		} else {
			clear(buf)
		}
		done += piece
	}
	if done < int64(len(p)) {
		return int(done), io.EOF
	}
	return int(done), nil
}

// AllocatedRanges lists the sorted, merged byte ranges of the file that hold
// stored (written) data. Everything outside them reads as zeros.
func (r *Reader) AllocatedRanges() [][2]int64 {
	if r.inline != nil {
		if r.size <= 0 {
			return nil
		}
		return [][2]int64{{0, r.size}}
	}
	var out [][2]int64
	for _, e := range r.ext {
		if e.unwritten {
			continue
		}
		if e.logical > uint64(math.MaxInt64)/uint64(r.v.blockSize) {
			continue
		}
		start := int64(e.logical) * r.v.blockSize
		if start >= r.size {
			continue
		}
		var end int64
		if e.logical+e.count > uint64(math.MaxInt64)/uint64(r.v.blockSize) {
			end = r.size
		} else {
			end = int64(e.logical+e.count) * r.v.blockSize
		}
		if end > r.size {
			end = r.size
		}
		if start >= end {
			continue
		}
		if k := len(out) - 1; k >= 0 && out[k][1] == start {
			out[k][1] = end
			continue
		}
		out = append(out, [2]int64{start, end})
	}
	return out
}

// OpenStream opens the unnamed data stream ("") of inode record.
func (v *Volume) OpenStream(record uint64, stream string) (fsvol.Reader, error) {
	if stream != "" {
		return nil, fmt.Errorf("%w: no named stream %q", fsvol.ErrNotFound, stream)
	}
	in, err := v.readInode(record)
	if err != nil {
		return nil, err
	}
	if in.isDir() {
		return nil, fmt.Errorf("%w: inode %d is a directory", fsvol.ErrNotFound, record)
	}
	if in.isSymlink() {
		return nil, fmt.Errorf("%w: inode %d is a symbolic link; its target is not read as content", fsvol.ErrUnsupported, record)
	}
	if !in.isReg() {
		return nil, fmt.Errorf("%w: inode %d is a special file with no content", fsvol.ErrUnsupported, record)
	}
	if in.format == fmtLocal {
		if in.size > int64(len(in.dataFork)) {
			return nil, corrupt("inode %d local size %d exceeds data fork %d", record, in.size, len(in.dataFork))
		}
		return &Reader{
			v:      v,
			size:   in.size,
			inline: append([]byte(nil), in.dataFork[:in.size]...),
		}, nil
	}
	ext, err := v.dataExtents(in)
	if err != nil {
		return nil, err
	}
	return &Reader{v: v, size: in.size, ext: ext}, nil
}

// ---- directory walking

type dirEntry struct {
	ino  uint64
	name string
}

// Walk traverses the directory tree starting at rootIno depth-first and calls
// fn for every reachable in-use entry. Corrupt directories or children are
// recorded in WalkStats and skipped so the walk can continue.
func (v *Volume) Walk(fn func(fsvol.File) error) (fsvol.WalkStats, error) {
	var st fsvol.WalkStats
	if v.icount <= math.MaxInt {
		st.Records = int(v.icount)
	}
	visited := map[uint64]bool{v.rootIno: true}
	type dirJob struct {
		ino  uint64
		path string
	}
	stack := []dirJob{{ino: v.rootIno, path: ""}}
	bad := func(ino uint64) {
		st.CorruptCount++
		if len(st.Corrupt) < 20 {
			st.Corrupt = append(st.Corrupt, ino)
		}
	}

	seenEntries := 0
	for len(stack) > 0 {
		job := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		dir, err := v.readInode(job.ino)
		if err != nil || !dir.isDir() {
			bad(job.ino)
			continue
		}
		entries, err := v.dirEntries(dir)
		if err != nil {
			bad(job.ino)
			continue
		}
		for _, de := range entries {
			if seenEntries >= maxWalkEntries {
				v.Notes = append(v.Notes, fmt.Sprintf("walk stopped after %d entries", maxWalkEntries))
				return st, nil
			}
			seenEntries++

			child, err := v.readInode(de.ino)
			if err != nil {
				bad(de.ino)
				continue
			}
			if !child.inUse() {
				continue
			}
			path := job.path + "/" + de.name
			sz := child.size
			if child.isDir() {
				sz = 0
			}
			f := fsvol.File{
				Record:     child.num,
				Parent:     job.ino,
				Name:       de.name,
				Path:       path,
				IsDir:      child.isDir(),
				InUse:      true,
				Size:       sz,
				Streams:    []fsvol.Stream{{Size: sz}},
				Attributes: uint32(child.mode),
				Created:    child.crtime,
				Modified:   child.mtime,
				Accessed:   child.atime,
				MFTChanged: child.ctime,
			}
			st.InUse++
			if err := fn(f); err != nil {
				return st, err
			}
			if child.isDir() && !visited[child.num] {
				visited[child.num] = true
				stack = append(stack, dirJob{ino: child.num, path: path})
			}
		}
	}
	return st, nil
}

func (v *Volume) dirEntries(dir *inode) ([]dirEntry, error) {
	switch dir.format {
	case fmtLocal:
		return v.parseShortformDir(dir)
	case fmtExtents, fmtBtree:
		return v.parseBlockDir(dir)
	default:
		return nil, corrupt("directory inode %d unsupported format %d", dir.num, dir.format)
	}
}

func (v *Volume) parseShortformDir(dir *inode) ([]dirEntry, error) {
	buf := dir.dataFork
	if dir.size > int64(len(buf)) {
		return nil, corrupt("shortform dir %d size %d exceeds data fork %d", dir.num, dir.size, len(buf))
	}
	if dir.size > 0 && dir.size < int64(len(buf)) {
		buf = buf[:dir.size]
	}
	if len(buf) < 6 {
		return nil, corrupt("shortform dir %d too small (%d bytes)", dir.num, len(buf))
	}
	count := int(buf[0])
	i8count := int(buf[1])
	inoLen := 4
	if i8count > 0 {
		inoLen = 8
	}
	pos := 2 + inoLen
	if pos > len(buf) {
		return nil, corrupt("shortform dir %d truncated header", dir.num)
	}
	ftypeLen := 0
	if v.hasFtype {
		ftypeLen = 1
	}

	out := make([]dirEntry, 0, count)
	for i := 0; i < count; i++ {
		if pos+3 > len(buf) {
			return nil, corrupt("shortform dir %d entry %d header truncated", dir.num, i)
		}
		nameLen := int(buf[pos])
		if nameLen == 0 {
			return nil, corrupt("shortform dir %d entry %d has zero name length", dir.num, i)
		}
		entryEnd := pos + 3 + nameLen + ftypeLen + inoLen
		if entryEnd > len(buf) {
			return nil, corrupt("shortform dir %d entry %d overruns buffer", dir.num, i)
		}
		name := string(buf[pos+3 : pos+3+nameLen])
		inoOff := pos + 3 + nameLen + ftypeLen
		var childIno uint64
		if inoLen == 4 {
			childIno = uint64(u32(buf, inoOff))
		} else {
			childIno = u64(buf, inoOff)
		}
		if childIno != 0 && name != "." && name != ".." {
			out = append(out, dirEntry{ino: childIno, name: cleanName(name)})
		}
		pos = entryEnd
	}
	return out, nil
}

func (v *Volume) parseBlockDir(dir *inode) ([]dirEntry, error) {
	ext, err := v.dataExtents(dir)
	if err != nil {
		return nil, err
	}
	maxDataBlk := uint64(dirDataMaxOff / v.blockSize)
	blksPerDirBlk := uint64(1) << uint(v.dirBlkLog)

	// Collect unique logical directory data block indices (< 32 GiB).
	seenIdx := map[uint64]bool{}
	var dirBlkIndices []uint64
	for _, e := range ext {
		if e.unwritten || e.logical >= maxDataBlk {
			continue
		}
		end := e.logical + e.count
		if end > maxDataBlk {
			end = maxDataBlk
		}
		for b := e.logical; b < end; {
			idx := b / blksPerDirBlk
			if !seenIdx[idx] {
				seenIdx[idx] = true
				dirBlkIndices = append(dirBlkIndices, idx)
				if len(dirBlkIndices) > maxDirBlocks {
					return nil, corrupt("directory %d exceeds %d data blocks", dir.num, maxDirBlocks)
				}
			}
			// Jump to the next directory block boundary.
			b = (idx + 1) * blksPerDirBlk
		}
	}
	sort.Slice(dirBlkIndices, func(i, j int) bool { return dirBlkIndices[i] < dirBlkIndices[j] })

	var out []dirEntry
	blk := make([]byte, v.dirBlkSize)
	for _, idx := range dirBlkIndices {
		rd := &Reader{
			v:    v,
			size: int64(idx+1) * v.dirBlkSize,
			ext:  ext,
		}
		if n, err := rd.ReadAt(blk, int64(idx)*v.dirBlkSize); n < len(blk) {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return nil, fmt.Errorf("reading directory %d data block %d: %w", dir.num, idx, err)
		}
		if err := v.parseDirDataBlock(blk, &out); err != nil {
			return nil, fmt.Errorf("directory %d data block %d: %w", dir.num, idx, err)
		}
	}
	return out, nil
}

func (v *Volume) parseDirDataBlock(blk []byte, out *[]dirEntry) error {
	if len(blk) < 16 {
		return corrupt("directory block too small (%d bytes)", len(blk))
	}
	var hdrLen int
	var isSingleBlock bool
	switch u32(blk, 0) {
	case dir2BlockMagic:
		hdrLen = 16
		isSingleBlock = true
	case dir2DataMagic:
		hdrLen = 16
	case dir3BlockMagic:
		hdrLen = 64
		isSingleBlock = true
	case dir3DataMagic:
		hdrLen = 64
	default:
		return corrupt("directory block bad magic 0x%08x", u32(blk, 0))
	}
	if len(blk) < hdrLen {
		return corrupt("directory block shorter than header %d", hdrLen)
	}

	endPos := len(blk)
	if isSingleBlock {
		if len(blk) < hdrLen+8 {
			return corrupt("single-block directory missing tail")
		}
		tailCount := u32(blk, len(blk)-8)
		tailBytes := uint64(8) + uint64(tailCount)*8
		if tailBytes > uint64(len(blk)-hdrLen) {
			return corrupt("single-block directory leaf tail (%d entries) overruns block", tailCount)
		}
		endPos = len(blk) - int(tailBytes)
	}

	ftypeLen := 0
	if v.hasFtype {
		ftypeLen = 1
	}

	for pos := hdrLen; pos < endPos; {
		if pos+4 > endPos {
			break
		}
		if u16(blk, pos) == dir2FreeTag {
			length := int(u16(blk, pos+2))
			if length < 4 || pos+length > endPos {
				return corrupt("directory unused entry at %d has invalid length %d", pos, length)
			}
			pos += length
			continue
		}
		if pos+11 > endPos {
			break
		}
		childIno := u64(blk, pos)
		if childIno == 0 {
			break
		}
		nameLen := int(blk[pos+8])
		if nameLen == 0 {
			return corrupt("directory entry at %d has zero name length", pos)
		}
		entryLen := (8 + 1 + nameLen + ftypeLen + 2 + 7) &^ 7
		if pos+entryLen > endPos {
			return corrupt("directory entry at %d (len %d) overruns data region %d", pos, entryLen, endPos)
		}
		name := string(blk[pos+9 : pos+9+nameLen])
		if name != "." && name != ".." {
			*out = append(*out, dirEntry{ino: childIno, name: cleanName(name)})
		}
		pos += entryLen
	}
	return nil
}

// ---- extended attributes

// ReadXattrs parses shortform extended attributes stored in inode ino's
// attribute fork, returning them sorted by full namespace-qualified Name
// ("user.", "trusted.", or "security.").
func (v *Volume) ReadXattrs(ino uint64) ([]Xattr, error) {
	in, err := v.readInode(ino)
	if err != nil {
		return nil, err
	}
	if in.forkoff == 0 || len(in.attrFork) == 0 {
		return nil, nil
	}
	if in.aformat != fmtLocal {
		return nil, fmt.Errorf("%w: inode %d attribute fork format %d", fsvol.ErrUnsupported, ino, in.aformat)
	}
	if len(in.attrFork) < 4 {
		return nil, corrupt("inode %d shortform xattr header truncated", ino)
	}
	totSize := int(u16(in.attrFork, 0))
	count := int(in.attrFork[2])
	if totSize < 4 || totSize > len(in.attrFork) {
		return nil, corrupt("inode %d shortform xattr totsize %d exceeds fork %d", ino, totSize, len(in.attrFork))
	}
	buf := in.attrFork[:totSize]
	pos := 4
	out := make([]Xattr, 0, count)
	for i := 0; i < count; i++ {
		if pos+3 > len(buf) {
			return nil, corrupt("inode %d shortform xattr entry %d header truncated", ino, i)
		}
		nameLen := int(buf[pos])
		valLen := int(buf[pos+1])
		flags := buf[pos+2]
		if nameLen == 0 || pos+3+nameLen+valLen > len(buf) {
			return nil, corrupt("inode %d shortform xattr entry %d overruns fork", ino, i)
		}
		var prefix string
		switch {
		case flags&xfsAttrSecure != 0:
			prefix = "security."
		case flags&xfsAttrRoot != 0:
			prefix = "trusted."
		default:
			prefix = "user."
		}
		name := prefix + string(buf[pos+3:pos+3+nameLen])
		val := make([]byte, valLen)
		copy(val, buf[pos+3+nameLen:pos+3+nameLen+valLen])
		out = append(out, Xattr{Name: name, Value: val})
		pos += 3 + nameLen + valLen
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ---- helpers

func cleanName(n string) string {
	if !utf8.ValidString(n) {
		n = strings.ToValidUTF8(n, "\uFFFD")
	}
	return strings.Map(func(r rune) rune {
		if r == '/' || r == 0 {
			return '_'
		}
		return r
	}, n)
}

func u16(b []byte, off int) uint16 { return binary.BigEndian.Uint16(b[off:]) }
func u32(b []byte, off int) uint32 { return binary.BigEndian.Uint32(b[off:]) }
func u64(b []byte, off int) uint64 { return binary.BigEndian.Uint64(b[off:]) }
