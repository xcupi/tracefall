package xfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"tracefall/internal/fsvol"
)

// synthXFS builds synthetic in-memory XFS v4 or v5 images for unit testing.
type synthXFS struct {
	version   int // 4 or 5
	hasFtype  bool
	blockSize uint32
	inodeSize uint16
	agBlocks  uint32
	agCount   uint32
	blockLog  uint8
	inodeLog  uint8
	inopbLog  uint8
	agBlkLog  uint8
	rootIno   uint64
	img       []byte
}

func newSynthXFS(version int, hasFtype bool, label string, agBlocks, agCount uint32) *synthXFS {
	const blockSize = 4096
	const inodeSize = 512
	const sectSize = 512
	const blockLog = 12
	const sectLog = 9
	const inodeLog = 9
	const inopbLog = 3 // 4096 / 512 = 8 = 1<<3

	var agBlkLog uint8
	for (uint32(1) << agBlkLog) < agBlocks {
		agBlkLog++
	}

	dblocks := uint64(agBlocks) * uint64(agCount)
	s := &synthXFS{
		version:   version,
		hasFtype:  hasFtype,
		blockSize: blockSize,
		inodeSize: inodeSize,
		agBlocks:  agBlocks,
		agCount:   agCount,
		blockLog:  blockLog,
		inodeLog:  inodeLog,
		inopbLog:  inopbLog,
		agBlkLog:  agBlkLog,
		rootIno:   64, // AG 0, block 8, slot 0
		img:       make([]byte, dblocks*blockSize),
	}

	sb := s.img[0:512]
	binary.BigEndian.PutUint32(sb[0:4], xfsMagic)
	binary.BigEndian.PutUint32(sb[4:8], blockSize)
	binary.BigEndian.PutUint64(sb[8:16], dblocks)
	// UUID / serial
	binary.BigEndian.PutUint64(sb[32:40], 0x1122334455667788)
	binary.BigEndian.PutUint64(sb[40:48], 0x99AABBCCDDEEFF00)
	binary.BigEndian.PutUint64(sb[56:64], s.rootIno)
	binary.BigEndian.PutUint32(sb[84:88], agBlocks)
	binary.BigEndian.PutUint32(sb[88:92], agCount)

	var verNum uint16
	if version == 5 {
		verNum = 0xB4A5
		var incompat uint32
		if hasFtype {
			incompat |= featIncompatFtype
		}
		binary.BigEndian.PutUint32(sb[216:220], incompat)
	} else {
		verNum = 0xB4A4
		if hasFtype {
			verNum |= sbVerMoreBits
			binary.BigEndian.PutUint32(sb[200:204], sbVer2Ftype)
		}
	}
	binary.BigEndian.PutUint16(sb[100:102], verNum)
	binary.BigEndian.PutUint16(sb[102:104], sectSize)
	binary.BigEndian.PutUint16(sb[104:106], inodeSize)
	binary.BigEndian.PutUint16(sb[106:108], uint16(blockSize/uint32(inodeSize)))
	copy(sb[108:120], label)
	sb[120] = blockLog
	sb[121] = sectLog
	sb[122] = inodeLog
	sb[123] = inopbLog
	sb[124] = agBlkLog
	binary.BigEndian.PutUint64(sb[128:136], 64) // sb_icount
	return s
}

func (s *synthXFS) makeIno(agNo, agBlk, slot uint64) uint64 {
	return (agNo << (uint(s.agBlkLog) + uint(s.inopbLog))) | (agBlk << uint(s.inopbLog)) | slot
}

func (s *synthXFS) makeFSBlock(agNo, agRelBlk uint64) uint64 {
	return (agNo << uint(s.agBlkLog)) | agRelBlk
}

func (s *synthXFS) blockBytes(agNo, agRelBlk uint64) []byte {
	absBlk := agNo*uint64(s.agBlocks) + agRelBlk
	off := absBlk * uint64(s.blockSize)
	return s.img[off : off+uint64(s.blockSize)]
}

func (s *synthXFS) inodeBytes(ino uint64) []byte {
	shift := uint(s.agBlkLog) + uint(s.inopbLog)
	agNo := ino >> shift
	rel := ino & ((uint64(1) << shift) - 1)
	agBlk := rel >> uint(s.inopbLog)
	slot := rel & ((uint64(1) << uint(s.inopbLog)) - 1)
	absBlk := agNo*uint64(s.agBlocks) + agBlk
	off := absBlk*uint64(s.blockSize) + slot*uint64(s.inodeSize)
	return s.img[off : off+uint64(s.inodeSize)]
}

func (s *synthXFS) coreSize() int {
	if s.version == 5 {
		return 176
	}
	return 100
}

type synthInodeOpts struct {
	mode     uint16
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
	bigtime  bool
	dataFork []byte
	attrFork []byte
}

func putTimestamp(b []byte, off int, t time.Time, bigtime bool) {
	if t.IsZero() {
		return
	}
	if bigtime {
		const epochOffset = int64(1) << 31
		raw := uint64(t.Unix()+epochOffset)*1_000_000_000 + uint64(t.Nanosecond())
		binary.BigEndian.PutUint64(b[off:off+8], raw)
		return
	}
	binary.BigEndian.PutUint32(b[off:off+4], uint32(int32(t.Unix())))
	binary.BigEndian.PutUint32(b[off+4:off+8], uint32(int32(t.Nanosecond())))
}

func (s *synthXFS) writeInode(ino uint64, opts synthInodeOpts) {
	raw := s.inodeBytes(ino)
	clear(raw)
	binary.BigEndian.PutUint16(raw[0:2], inodeMagic)
	binary.BigEndian.PutUint16(raw[2:4], opts.mode)
	if s.version == 5 {
		raw[4] = 3
	} else {
		raw[4] = 2
	}
	raw[5] = opts.format
	binary.BigEndian.PutUint32(raw[16:20], opts.nlink)
	putTimestamp(raw, 32, opts.atime, opts.bigtime)
	putTimestamp(raw, 40, opts.mtime, opts.bigtime)
	putTimestamp(raw, 48, opts.ctime, opts.bigtime)
	binary.BigEndian.PutUint64(raw[56:64], uint64(opts.size))
	binary.BigEndian.PutUint32(raw[76:80], opts.nextents)
	raw[82] = opts.forkoff
	raw[83] = opts.aformat

	if s.version == 5 {
		if opts.bigtime {
			binary.BigEndian.PutUint64(raw[120:128], diFlag2Bigtime)
		}
		putTimestamp(raw, 144, opts.crtime, opts.bigtime)
		binary.BigEndian.PutUint64(raw[152:160], ino)
	}

	cs := s.coreSize()
	copy(raw[cs:], opts.dataFork)
	if opts.forkoff > 0 && len(opts.attrFork) > 0 {
		attrStart := cs + int(opts.forkoff)*8
		copy(raw[attrStart:], opts.attrFork)
	}
}

func packExtent(logical, fsb, count uint64, unwritten bool) []byte {
	var hi, lo uint64
	if unwritten {
		hi |= 1 << 63
	}
	hi |= (logical & ((uint64(1) << 54) - 1)) << 9
	hi |= (fsb >> 43) & 0x1FF
	lo |= (fsb & ((uint64(1) << 43) - 1)) << 21
	lo |= count & ((uint64(1) << 21) - 1)
	out := make([]byte, 16)
	binary.BigEndian.PutUint64(out[0:8], hi)
	binary.BigEndian.PutUint64(out[8:16], lo)
	return out
}

type sfEntry struct {
	name  string
	ino   uint64
	ftype uint8
}

func buildShortformDir(parent uint64, entries []sfEntry, i8 bool, hasFtype bool) []byte {
	var buf bytes.Buffer
	buf.WriteByte(byte(len(entries)))
	if i8 {
		buf.WriteByte(byte(len(entries)))
		var p [8]byte
		binary.BigEndian.PutUint64(p[:], parent)
		buf.Write(p[:])
	} else {
		buf.WriteByte(0)
		var p [4]byte
		binary.BigEndian.PutUint32(p[:], uint32(parent))
		buf.Write(p[:])
	}
	off := uint16(64)
	for _, e := range entries {
		buf.WriteByte(byte(len(e.name)))
		var o [2]byte
		binary.BigEndian.PutUint16(o[:], off)
		buf.Write(o[:])
		buf.WriteString(e.name)
		if hasFtype {
			buf.WriteByte(e.ftype)
		}
		if i8 {
			var n [8]byte
			binary.BigEndian.PutUint64(n[:], e.ino)
			buf.Write(n[:])
		} else {
			var n [4]byte
			binary.BigEndian.PutUint32(n[:], uint32(e.ino))
			buf.Write(n[:])
		}
		off += 24
	}
	return buf.Bytes()
}

func writeDirDataBlock(blk []byte, magic uint32, hasFtype bool, entries []sfEntry, withUnused bool, leafTailCount uint32) {
	clear(blk)
	binary.BigEndian.PutUint32(blk[0:4], magic)
	hdrLen := 16
	if magic == dir3BlockMagic || magic == dir3DataMagic {
		hdrLen = 64
	}
	ftypeLen := 0
	if hasFtype {
		ftypeLen = 1
	}
	pos := hdrLen
	for i, e := range entries {
		if withUnused && i == 1 {
			// Insert a 24-byte unused slot between entries to test 0xFFFF skipping.
			binary.BigEndian.PutUint16(blk[pos:pos+2], dir2FreeTag)
			binary.BigEndian.PutUint16(blk[pos+2:pos+4], 24)
			binary.BigEndian.PutUint16(blk[pos+22:pos+24], uint16(pos))
			pos += 24
		}
		binary.BigEndian.PutUint64(blk[pos:pos+8], e.ino)
		blk[pos+8] = byte(len(e.name))
		copy(blk[pos+9:], e.name)
		if hasFtype {
			blk[pos+9+len(e.name)] = e.ftype
		}
		entryLen := (8 + 1 + len(e.name) + ftypeLen + 2 + 7) &^ 7
		binary.BigEndian.PutUint16(blk[pos+entryLen-2:pos+entryLen], uint16(pos))
		pos += entryLen
	}
	if magic == dir2BlockMagic || magic == dir3BlockMagic {
		tailBytes := int(8 + leafTailCount*8)
		endPos := len(blk) - tailBytes
		if endPos-pos >= 8 {
			rem := endPos - pos
			binary.BigEndian.PutUint16(blk[pos:pos+2], dir2FreeTag)
			binary.BigEndian.PutUint16(blk[pos+2:pos+4], uint16(rem))
		}
		binary.BigEndian.PutUint32(blk[len(blk)-8:len(blk)-4], leafTailCount)
		binary.BigEndian.PutUint32(blk[len(blk)-4:], 0)
	}
}

type sfXattrSpec struct {
	name  string
	value []byte
	flags uint8
}

func buildShortformXattrs(specs []sfXattrSpec) []byte {
	var body bytes.Buffer
	for _, sp := range specs {
		body.WriteByte(byte(len(sp.name)))
		body.WriteByte(byte(len(sp.value)))
		body.WriteByte(sp.flags)
		body.WriteString(sp.name)
		body.Write(sp.value)
	}
	tot := 4 + body.Len()
	out := make([]byte, tot)
	binary.BigEndian.PutUint16(out[0:2], uint16(tot))
	out[2] = byte(len(specs))
	out[3] = 0
	copy(out[4:], body.Bytes())
	return out
}

func TestOpenAndInfo_V4AndV5(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ver      int
		hasFtype bool
		wantVer  string
		label    string
	}{
		{"v4", 4, false, "xfs4", "synth-v4"},
		{"v5", 5, true, "xfs5", "synth-v5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSynthXFS(tc.ver, tc.hasFtype, tc.label, 32, 2)
			vol, err := Open(bytes.NewReader(s.img), int64(len(s.img)))
			if err != nil {
				t.Fatalf("Open(%s) failed: %v", tc.name, err)
			}
			if vol.Version != tc.wantVer {
				t.Errorf("Version = %q, want %q", vol.Version, tc.wantVer)
			}
			info := vol.Info()
			if info.Label != tc.label {
				t.Errorf("Label = %q, want %q", info.Label, tc.label)
			}
			if info.Version != tc.wantVer {
				t.Errorf("Info.Version = %q, want %q", info.Version, tc.wantVer)
			}
			if info.ClusterSize != 4096 {
				t.Errorf("ClusterSize = %d, want 4096", info.ClusterSize)
			}
			if info.VolumeBytes != int64(64*4096) {
				t.Errorf("VolumeBytes = %d, want %d", info.VolumeBytes, 64*4096)
			}
			if info.Serial != 0x1122334455667788 {
				t.Errorf("Serial = 0x%x, want 0x1122334455667788", info.Serial)
			}
			if info.Records != 64 {
				t.Errorf("Records = %d, want 64", info.Records)
			}
		})
	}
}

func TestWalk_ShortformAndBlockDirs_V5AndV4(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ver        int
		hasFtype   bool
		blockMagic uint32
		dataMagic  uint32
	}{
		{"xfs5_XDB3_XDD3", 5, true, dir3BlockMagic, dir3DataMagic},
		{"xfs4_XD2B_XD2D", 4, false, dir2BlockMagic, dir2DataMagic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSynthXFS(tc.ver, tc.hasFtype, "walktest", 64, 2)

			// Inodes across AG 0 and AG 1:
			// root (ino 64) -> shortform dir containing:
			//   - "etc" (ino 65, single-block XD2B/XDB3 dir)
			//   - "var" (ino 66, multi-block XD2D/XDD3 dir + leaf block at 32 GiB)
			//   - "nested" (ino 67, shortform dir with 8-byte inode numbers -> child in AG 1)
			//   - "hello.txt" (ino 68, regular file)
			inoRoot := s.rootIno
			inoEtc := s.makeIno(0, 8, 1)
			inoVar := s.makeIno(0, 8, 2)
			inoNested := s.makeIno(0, 8, 3)
			inoHello := s.makeIno(0, 8, 4)
			inoPasswd := s.makeIno(0, 8, 5)
			inoHosts := s.makeIno(0, 8, 6)
			inoLog := s.makeIno(0, 8, 7)
			inoAG1File := s.makeIno(1, 4, 2) // in AG 1!

			tCreated := time.Date(2025, 3, 14, 15, 9, 26, 0, time.UTC)
			tMod := time.Date(2025, 4, 1, 12, 0, 0, 500, time.UTC)

			rootSF := buildShortformDir(inoRoot, []sfEntry{
				{name: "etc", ino: inoEtc, ftype: 2},
				{name: "var", ino: inoVar, ftype: 2},
				{name: "nested", ino: inoNested, ftype: 2},
				{name: "hello.txt", ino: inoHello, ftype: 1},
			}, false, tc.hasFtype)
			s.writeInode(inoRoot, synthInodeOpts{
				mode: modeDir | 0755, format: fmtLocal, nlink: 5,
				size: int64(len(rootSF)), dataFork: rootSF,
			})

			// /etc -> single-block directory (XDB3/XD2B) with ".", "..", unused slot, and loop back to root
			etcBlk := s.blockBytes(0, 12)
			writeDirDataBlock(etcBlk, tc.blockMagic, tc.hasFtype, []sfEntry{
				{name: ".", ino: inoEtc, ftype: 2},
				{name: "..", ino: inoRoot, ftype: 2},
				{name: "passwd", ino: inoPasswd, ftype: 1},
				{name: "hosts", ino: inoHosts, ftype: 1},
				{name: "looproot", ino: inoRoot, ftype: 2}, // cycle test!
			}, true, 5)
			s.writeInode(inoEtc, synthInodeOpts{
				mode: modeDir | 0755, format: fmtExtents, nlink: 2,
				size: 4096, nextents: 1,
				dataFork: packExtent(0, s.makeFSBlock(0, 12), 1, false),
			})

			// /var -> multi-block directory (XDD3/XD2D) + leaf block at logical 32 GiB (block 8388608)
			varBlk := s.blockBytes(0, 13)
			writeDirDataBlock(varBlk, tc.dataMagic, tc.hasFtype, []sfEntry{
				{name: ".", ino: inoVar, ftype: 2},
				{name: "..", ino: inoRoot, ftype: 2},
				{name: "syslog", ino: inoLog, ftype: 1},
			}, false, 0)
			// Put non-data garbage in block 14 (simulating a leaf block at 32 GiB offset)
			copy(s.blockBytes(0, 14), []byte("XDL3leafblock"))
			varExt := append(
				packExtent(0, s.makeFSBlock(0, 13), 1, false),
				packExtent(uint64(dirDataMaxOff/4096), s.makeFSBlock(0, 14), 1, false)...,
			)
			s.writeInode(inoVar, synthInodeOpts{
				mode: modeDir | 0755, format: fmtExtents, nlink: 2,
				size: 4096, nextents: 2, dataFork: varExt,
			})

			// /nested -> shortform dir with 8-byte inode numbers referencing AG 1
			nestedSF := buildShortformDir(inoRoot, []sfEntry{
				{name: "ag1.bin", ino: inoAG1File, ftype: 1},
			}, true, tc.hasFtype)
			s.writeInode(inoNested, synthInodeOpts{
				mode: modeDir | 0755, format: fmtLocal, nlink: 2,
				size: int64(len(nestedSF)), dataFork: nestedSF,
			})

			// Regular files
			s.writeInode(inoHello, synthInodeOpts{
				mode: modeReg | 0644, format: fmtExtents, nlink: 1, size: 12,
				mtime: tMod, crtime: tCreated,
			})
			s.writeInode(inoPasswd, synthInodeOpts{
				mode: modeReg | 0644, format: fmtExtents, nlink: 1, size: 100,
			})
			s.writeInode(inoHosts, synthInodeOpts{
				mode: modeReg | 0644, format: fmtExtents, nlink: 1, size: 50,
			})
			s.writeInode(inoLog, synthInodeOpts{
				mode: modeReg | 0640, format: fmtExtents, nlink: 1, size: 256,
			})
			s.writeInode(inoAG1File, synthInodeOpts{
				mode: modeReg | 0600, format: fmtExtents, nlink: 1, size: 42,
				mtime: tMod, crtime: tCreated, bigtime: tc.ver == 5,
			})

			vol, err := Open(bytes.NewReader(s.img), int64(len(s.img)))
			if err != nil {
				t.Fatalf("Open: %v", err)
			}

			got := map[string]fsvol.File{}
			st, err := vol.Walk(func(f fsvol.File) error {
				got[f.Path] = f
				return nil
			})
			if err != nil {
				t.Fatalf("Walk: %v", err)
			}
			if st.CorruptCount != 0 {
				t.Errorf("CorruptCount = %d (corrupt=%v), want 0", st.CorruptCount, st.Corrupt)
			}

			wantPaths := []string{
				"/etc",
				"/etc/passwd",
				"/etc/hosts",
				"/etc/looproot",
				"/var",
				"/var/syslog",
				"/nested",
				"/nested/ag1.bin",
				"/hello.txt",
			}
			for _, p := range wantPaths {
				if _, ok := got[p]; !ok {
					t.Errorf("missing expected path %q (got keys: %v)", p, got)
				}
			}
			if got["/etc"].IsDir != true || got["/etc"].Size != 0 {
				t.Errorf("/etc entry = %+v", got["/etc"])
			}
			if got["/hello.txt"].Size != 12 || !got["/hello.txt"].Modified.Equal(tMod) {
				t.Errorf("/hello.txt = %+v", got["/hello.txt"])
			}
			if tc.ver == 5 {
				if !got["/hello.txt"].Created.Equal(tCreated) {
					t.Errorf("v5 crtime = %v, want %v", got["/hello.txt"].Created, tCreated)
				}
				if !got["/nested/ag1.bin"].Created.Equal(tCreated) || !got["/nested/ag1.bin"].Modified.Equal(tMod) {
					t.Errorf("v5 bigtime timestamps = cr=%v mod=%v, want cr=%v mod=%v",
						got["/nested/ag1.bin"].Created, got["/nested/ag1.bin"].Modified, tCreated, tMod)
				}
			}
			if got["/nested/ag1.bin"].Record != inoAG1File {
				t.Errorf("AG1 file record = %d, want %d", got["/nested/ag1.bin"].Record, inoAG1File)
			}
		})
	}
}

func TestOpenStream_MultiExtentSparseUnwrittenAndBtree(t *testing.T) {
	s := newSynthXFS(5, true, "extents", 64, 2)

	// File layout (logical size = 18000 bytes = 4 full blocks + 1616 bytes):
	//   logical block 0: written, AG 0 block 20 ("AAAA...")
	//   logical block 1: sparse hole (reads as zeros)
	//   logical block 2: unwritten preallocated extent, AG 0 block 21 (disk has 0xFF, must read as zeros!)
	//   logical blocks 3..4: written, AG 1 blocks 10..11 ("BBBB..." + "CCCC...")
	blk0 := s.blockBytes(0, 20)
	for i := range blk0 {
		blk0[i] = 'A'
	}
	blkUnwritten := s.blockBytes(0, 21)
	for i := range blkUnwritten {
		blkUnwritten[i] = 0xFF
	}
	blk3 := s.blockBytes(1, 10)
	for i := range blk3 {
		blk3[i] = 'B'
	}
	blk4 := s.blockBytes(1, 11)
	for i := range blk4 {
		blk4[i] = 'C'
	}

	ext0 := packExtent(0, s.makeFSBlock(0, 20), 1, false)
	ext1 := packExtent(2, s.makeFSBlock(0, 21), 1, true)
	ext2 := packExtent(3, s.makeFSBlock(1, 10), 2, false)

	// 1. Inline extents (di_format == 2)
	inoExt := s.makeIno(0, 8, 1)
	var inlineExts []byte
	inlineExts = append(inlineExts, ext0...)
	inlineExts = append(inlineExts, ext1...)
	inlineExts = append(inlineExts, ext2...)
	s.writeInode(inoExt, synthInodeOpts{
		mode: modeReg | 0644, format: fmtExtents, nlink: 1,
		size: 18000, nextents: 3, dataFork: inlineExts,
	})

	// 2. B+tree extents (di_format == 3) with 2 levels:
	//    root (level 2) -> internal BMA3 (AG 0 blk 30, level 1) -> two leaf BMA3 blocks (AG 0 blk 31 & AG 1 blk 15)
	leaf1 := s.blockBytes(0, 31)
	binary.BigEndian.PutUint32(leaf1[0:4], bmapV5Magic)
	binary.BigEndian.PutUint16(leaf1[4:6], 0) // level 0
	binary.BigEndian.PutUint16(leaf1[6:8], 2) // 2 recs
	copy(leaf1[72:], ext0)
	copy(leaf1[72+16:], ext1)

	leaf2 := s.blockBytes(1, 15)
	binary.BigEndian.PutUint32(leaf2[0:4], bmapV5Magic)
	binary.BigEndian.PutUint16(leaf2[4:6], 0)
	binary.BigEndian.PutUint16(leaf2[6:8], 1)
	copy(leaf2[72:], ext2)

	internal := s.blockBytes(0, 30)
	binary.BigEndian.PutUint32(internal[0:4], bmapV5Magic)
	binary.BigEndian.PutUint16(internal[4:6], 1) // level 1
	binary.BigEndian.PutUint16(internal[6:8], 2) // 2 children
	intMaxRecs := (len(internal) - 72) / 16
	intPtrOff := 72 + intMaxRecs*8
	binary.BigEndian.PutUint64(internal[intPtrOff:intPtrOff+8], s.makeFSBlock(0, 31))
	binary.BigEndian.PutUint64(internal[intPtrOff+8:intPtrOff+16], s.makeFSBlock(1, 15))

	dataForkLen := int(s.inodeSize) - s.coreSize()
	rootBuf := make([]byte, dataForkLen)
	binary.BigEndian.PutUint16(rootBuf[0:2], 2) // level 2
	binary.BigEndian.PutUint16(rootBuf[2:4], 1) // 1 child
	rootMaxRecs := (dataForkLen - 4) / 16
	rootPtrOff := 4 + rootMaxRecs*8
	binary.BigEndian.PutUint64(rootBuf[rootPtrOff:rootPtrOff+8], s.makeFSBlock(0, 30))

	inoBtree := s.makeIno(0, 8, 2)
	s.writeInode(inoBtree, synthInodeOpts{
		mode: modeReg | 0644, format: fmtBtree, nlink: 1,
		size: 18000, nextents: 3, dataFork: rootBuf,
	})

	// Also build a v4-style BMAP leaf block test on inode 3
	inoBmapV4 := s.makeIno(0, 8, 3)
	leafV4 := s.blockBytes(0, 32)
	binary.BigEndian.PutUint32(leafV4[0:4], bmapV4Magic)
	binary.BigEndian.PutUint16(leafV4[4:6], 0)
	binary.BigEndian.PutUint16(leafV4[6:8], 3)
	copy(leafV4[24:], ext0)
	copy(leafV4[24+16:], ext1)
	copy(leafV4[24+32:], ext2)
	rootV4 := make([]byte, dataForkLen)
	binary.BigEndian.PutUint16(rootV4[0:2], 1) // level 1
	binary.BigEndian.PutUint16(rootV4[2:4], 1)
	binary.BigEndian.PutUint64(rootV4[rootPtrOff:rootPtrOff+8], s.makeFSBlock(0, 32))
	s.writeInode(inoBmapV4, synthInodeOpts{
		mode: modeReg | 0644, format: fmtBtree, nlink: 1,
		size: 18000, nextents: 3, dataFork: rootV4,
	})

	// Build expected 18000-byte content.
	want := make([]byte, 18000)
	for i := 0; i < 4096; i++ {
		want[i] = 'A'
	}
	// [4096..12288) are zeros (hole + unwritten extent)
	for i := 12288; i < 16384; i++ {
		want[i] = 'B'
	}
	for i := 16384; i < 18000; i++ {
		want[i] = 'C'
	}
	wantRanges := [][2]int64{{0, 4096}, {12288, 18000}}

	vol, err := Open(bytes.NewReader(s.img), int64(len(s.img)))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	for _, tc := range []struct {
		name string
		ino  uint64
	}{
		{"inline_extents", inoExt},
		{"bma3_2level_btree", inoBtree},
		{"bmap_v4_btree", inoBmapV4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rd, err := vol.OpenStream(tc.ino, "")
			if err != nil {
				t.Fatalf("OpenStream: %v", err)
			}
			if rd.Size() != 18000 {
				t.Fatalf("Size = %d, want 18000", rd.Size())
			}
			if gotRanges := rd.AllocatedRanges(); !reflect.DeepEqual(gotRanges, wantRanges) {
				t.Errorf("AllocatedRanges = %v, want %v", gotRanges, wantRanges)
			}
			buf := make([]byte, 18000)
			n, err := rd.ReadAt(buf, 0)
			if err != nil || n != 18000 {
				t.Fatalf("ReadAt full = (%d, %v), want (18000, nil)", n, err)
			}
			if !bytes.Equal(buf, want) {
				t.Fatalf("full content mismatch")
			}

			// Mid-block read spanning written -> hole -> unwritten -> written.
			mid := make([]byte, 10000)
			n, err = rd.ReadAt(mid, 3000)
			if err != nil || n != 10000 {
				t.Fatalf("ReadAt mid = (%d, %v)", n, err)
			}
			if !bytes.Equal(mid, want[3000:13000]) {
				t.Fatalf("mid-block read mismatch")
			}

			// Read past EOF returns short count + io.EOF.
			tail := make([]byte, 100)
			n, err = rd.ReadAt(tail, 17950)
			if n != 50 || !errors.Is(err, io.EOF) {
				t.Fatalf("ReadAt tail = (%d, %v), want (50, io.EOF)", n, err)
			}
			if !bytes.Equal(tail[:50], want[17950:18000]) {
				t.Fatalf("tail content mismatch")
			}
		})
	}

	// Named streams and non-regular files return proper fsvol errors.
	if _, err := vol.OpenStream(inoExt, "ads"); !errors.Is(err, fsvol.ErrNotFound) {
		t.Errorf("named stream err = %v, want ErrNotFound", err)
	}
	s.writeInode(s.rootIno, synthInodeOpts{mode: modeDir | 0755, format: fmtLocal, nlink: 2})
	if _, err := vol.OpenStream(s.rootIno, ""); !errors.Is(err, fsvol.ErrNotFound) {
		t.Errorf("dir stream err = %v, want ErrNotFound", err)
	}
	inoSym := s.makeIno(0, 8, 4)
	s.writeInode(inoSym, synthInodeOpts{mode: modeSymlink | 0777, format: fmtLocal, nlink: 1, size: 4, dataFork: []byte("/bin")})
	if _, err := vol.OpenStream(inoSym, ""); !errors.Is(err, fsvol.ErrUnsupported) {
		t.Errorf("symlink stream err = %v, want ErrUnsupported", err)
	}
}

func TestReadXattrs_Shortform(t *testing.T) {
	s := newSynthXFS(5, true, "xattrs", 32, 1)
	ino := s.makeIno(0, 8, 1)

	capPayload := []byte{0x01, 0x00, 0x00, 0x02, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	selinuxPayload := []byte("system_u:object_r:bin_t:s0\x00")
	attrFork := buildShortformXattrs([]sfXattrSpec{
		{name: "selinux", value: selinuxPayload, flags: xfsAttrSecure | 0x01},
		{name: "capability", value: capPayload, flags: xfsAttrSecure},
		{name: "overlay.opaque", value: []byte("y"), flags: xfsAttrRoot},
		{name: "comment", value: []byte("synthetic"), flags: 0x00},
	})

	s.writeInode(ino, synthInodeOpts{
		mode: modeReg | 0755, format: fmtExtents, nlink: 1,
		forkoff: 4, aformat: fmtLocal, attrFork: attrFork,
	})

	inoNoXattr := s.makeIno(0, 8, 2)
	s.writeInode(inoNoXattr, synthInodeOpts{
		mode: modeReg | 0644, format: fmtExtents, nlink: 1,
	})

	inoLeafXattr := s.makeIno(0, 8, 3)
	s.writeInode(inoLeafXattr, synthInodeOpts{
		mode: modeReg | 0644, format: fmtExtents, nlink: 1,
		forkoff: 4, aformat: fmtExtents, attrFork: make([]byte, 32),
	})

	vol, err := Open(bytes.NewReader(s.img), int64(len(s.img)))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	got, err := vol.ReadXattrs(ino)
	if err != nil {
		t.Fatalf("ReadXattrs: %v", err)
	}
	want := []Xattr{
		{Name: "security.capability", Value: capPayload},
		{Name: "security.selinux", Value: selinuxPayload},
		{Name: "trusted.overlay.opaque", Value: []byte("y")},
		{Name: "user.comment", Value: []byte("synthetic")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ReadXattrs =\n%+v\nwant:\n%+v", got, want)
	}

	empty, err := vol.ReadXattrs(inoNoXattr)
	if err != nil || len(empty) != 0 {
		t.Errorf("ReadXattrs(no forkoff) = (%v, %v), want (nil, nil)", empty, err)
	}

	if _, err := vol.ReadXattrs(inoLeafXattr); !errors.Is(err, fsvol.ErrUnsupported) {
		t.Errorf("ReadXattrs(leaf format) err = %v, want ErrUnsupported", err)
	}
}

func TestCorruptAndHostileInputs_NoPanic(t *testing.T) {
	// 1. Empty / truncated / wrong magic -> ErrNotXFS
	if _, err := Open(bytes.NewReader(nil), 0); !errors.Is(err, ErrNotXFS) {
		t.Errorf("empty Open err = %v, want ErrNotXFS", err)
	}
	if _, err := Open(bytes.NewReader(make([]byte, 100)), 100); !errors.Is(err, ErrNotXFS) {
		t.Errorf("short Open err = %v, want ErrNotXFS", err)
	}
	badMagic := make([]byte, 512)
	copy(badMagic, "NOTX")
	if _, err := Open(bytes.NewReader(badMagic), int64(len(badMagic))); !errors.Is(err, ErrNotXFS) {
		t.Errorf("bad magic Open err = %v, want ErrNotXFS", err)
	}

	// 2. Superblock corruption cases -> ErrCorrupt or ErrUnsupported
	s := newSynthXFS(5, true, "bad", 32, 1)
	corruptCases := []struct {
		name    string
		mutate  func(b []byte)
		wantErr error
	}{
		{"bad blocksize", func(b []byte) { binary.BigEndian.PutUint32(b[4:8], 3000) }, fsvol.ErrCorrupt},
		{"zero dblocks", func(b []byte) { binary.BigEndian.PutUint64(b[8:16], 0) }, fsvol.ErrCorrupt},
		{"zero rootino", func(b []byte) { binary.BigEndian.PutUint64(b[56:64], 0) }, fsvol.ErrCorrupt},
		{"bad agblklog", func(b []byte) { b[124] = 63 }, fsvol.ErrCorrupt},
		{"unsupported v3", func(b []byte) { binary.BigEndian.PutUint16(b[100:102], 0x0003) }, fsvol.ErrUnsupported},
		{"invalid v9", func(b []byte) { binary.BigEndian.PutUint16(b[100:102], 0x0009) }, fsvol.ErrCorrupt},
		{"inconsistent inopblock", func(b []byte) { binary.BigEndian.PutUint16(b[106:108], 99) }, fsvol.ErrCorrupt},
	}
	for _, tc := range corruptCases {
		t.Run(tc.name, func(t *testing.T) {
			cp := append([]byte(nil), s.img...)
			tc.mutate(cp)
			if _, err := Open(bytes.NewReader(cp), int64(len(cp))); !errors.Is(err, tc.wantErr) {
				t.Errorf("Open(%s) err = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}

	// 3. Corrupt inode / overlapping extents / B+tree cycle / corrupt shortform xattr -> ErrCorrupt, no panic
	s2 := newSynthXFS(5, true, "corrupt", 32, 1)
	// Corrupt root inode magic -> Walk counts corrupt root and returns cleanly.
	rootRaw := s2.inodeBytes(s2.rootIno)
	copy(rootRaw[0:2], "XX")

	// Overlapping extents on ino 65
	inoOverlap := s2.makeIno(0, 8, 1)
	ov := append(packExtent(0, s2.makeFSBlock(0, 12), 2, false), packExtent(1, s2.makeFSBlock(0, 14), 1, false)...)
	s2.writeInode(inoOverlap, synthInodeOpts{
		mode: modeReg | 0644, format: fmtExtents, nlink: 1, size: 8192, nextents: 2, dataFork: ov,
	})

	// B+tree cycle: root level 2 -> block 15 (level 1) -> block 15 (cycle!)
	inoCycle := s2.makeIno(0, 8, 2)
	cycBlk := s2.blockBytes(0, 15)
	binary.BigEndian.PutUint32(cycBlk[0:4], bmapV5Magic)
	binary.BigEndian.PutUint16(cycBlk[4:6], 1)
	binary.BigEndian.PutUint16(cycBlk[6:8], 1)
	cycMax := (len(cycBlk) - 72) / 16
	binary.BigEndian.PutUint64(cycBlk[72+cycMax*8:], s2.makeFSBlock(0, 15))
	dfLen := int(s2.inodeSize) - s2.coreSize()
	rootCyc := make([]byte, dfLen)
	binary.BigEndian.PutUint16(rootCyc[0:2], 2)
	binary.BigEndian.PutUint16(rootCyc[2:4], 1)
	rootCycMax := (dfLen - 4) / 16
	binary.BigEndian.PutUint64(rootCyc[4+rootCycMax*8:], s2.makeFSBlock(0, 15))
	s2.writeInode(inoCycle, synthInodeOpts{
		mode: modeReg | 0644, format: fmtBtree, nlink: 1, size: 4096, dataFork: rootCyc,
	})

	// Corrupt xattr totsize exceeding attr fork
	inoBadXattr := s2.makeIno(0, 8, 3)
	badAttr := []byte{0xFF, 0xFF, 0x05, 0x00}
	s2.writeInode(inoBadXattr, synthInodeOpts{
		mode: modeReg | 0644, format: fmtExtents, nlink: 1, forkoff: 4, aformat: fmtLocal, attrFork: badAttr,
	})

	vol, err := Open(bytes.NewReader(s2.img), int64(len(s2.img)))
	if err != nil {
		t.Fatalf("Open(s2): %v", err)
	}
	st, err := vol.Walk(func(fsvol.File) error { return nil })
	if err != nil || st.CorruptCount != 1 {
		t.Errorf("Walk corrupt root = (st=%+v, err=%v), want CorruptCount=1, err=nil", st, err)
	}
	if _, err := vol.OpenStream(inoOverlap, ""); !errors.Is(err, fsvol.ErrCorrupt) {
		t.Errorf("overlapping extents err = %v, want ErrCorrupt", err)
	}
	if _, err := vol.OpenStream(inoCycle, ""); !errors.Is(err, fsvol.ErrCorrupt) {
		t.Errorf("btree cycle err = %v, want ErrCorrupt", err)
	}
	if _, err := vol.ReadXattrs(inoBadXattr); !errors.Is(err, fsvol.ErrCorrupt) {
		t.Errorf("bad xattr err = %v, want ErrCorrupt", err)
	}

	// 4. Randomized mutation stress test: must never panic.
	base := newSynthXFS(5, true, "fuzz", 16, 1)
	sf := buildShortformDir(base.rootIno, []sfEntry{{name: "f", ino: base.makeIno(0, 8, 1), ftype: 1}}, false, true)
	base.writeInode(base.rootIno, synthInodeOpts{mode: modeDir | 0755, format: fmtLocal, nlink: 2, size: int64(len(sf)), dataFork: sf})
	base.writeInode(base.makeIno(0, 8, 1), synthInodeOpts{
		mode: modeReg | 0644, format: fmtExtents, nlink: 1, size: 4096, nextents: 1,
		dataFork: packExtent(0, base.makeFSBlock(0, 10), 1, false),
		forkoff:  4, aformat: fmtLocal,
		attrFork: buildShortformXattrs([]sfXattrSpec{{name: "a", value: []byte("b"), flags: xfsAttrSecure}}),
	})

	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 200; i++ {
		mut := append([]byte(nil), base.img...)
		for k := 0; k < 1+rng.Intn(16); k++ {
			mut[rng.Intn(len(mut))] = byte(rng.Intn(256))
		}
		truncLen := int64(len(mut))
		if i%5 == 0 {
			truncLen = int64(rng.Intn(len(mut)))
		}
		v, err := Open(bytes.NewReader(mut[:truncLen]), truncLen)
		if err != nil {
			continue
		}
		_, _ = v.Walk(func(f fsvol.File) error {
			if !f.IsDir {
				if rd, err := v.OpenStream(f.Record, ""); err == nil {
					buf := make([]byte, 512)
					_, _ = rd.ReadAt(buf, 0)
					_ = rd.AllocatedRanges()
				}
			}
			_, _ = v.ReadXattrs(f.Record)
			return nil
		})
	}
}
