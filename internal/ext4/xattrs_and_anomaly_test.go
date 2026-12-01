package ext4

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"reflect"
	"testing"
	"time"
)

type synthXattr struct {
	nameIdx uint8
	name    string
	value   []byte
	valInum uint32 // optional non-zero e_value_inum for testing external-inode skip
}

// synthExt4 builds a minimal valid raw ext4 image in memory (4 KiB blocks,
// 256-byte inodes, 256 total inodes, 128 total blocks).
type synthExt4 struct {
	buf       []byte
	bs        int
	isize     int
	itableBlk int
	nextBlk   uint64
}

func newSynthExt4() *synthExt4 {
	const (
		bs        = 4096
		blocks    = 128
		inodes    = 256
		isize     = 256
		itableBlk = 4
	)
	s := &synthExt4{
		buf:       make([]byte, bs*blocks),
		bs:        bs,
		isize:     isize,
		itableBlk: itableBlk,
		nextBlk:   20, // blocks 4..19 hold 256 * 256B = 64 KiB inode table
	}
	sb := s.buf[superOffset : superOffset+superSize]
	binary.LittleEndian.PutUint32(sb[0:], inodes)                            // s_inodes_count
	binary.LittleEndian.PutUint32(sb[4:], blocks)                            // s_blocks_count_lo
	binary.LittleEndian.PutUint32(sb[20:], 0)                                // s_first_data_block
	binary.LittleEndian.PutUint32(sb[24:], 2)                                // s_log_block_size (4096)
	binary.LittleEndian.PutUint32(sb[32:], blocks)                           // s_blocks_per_group
	binary.LittleEndian.PutUint32(sb[40:], inodes)                           // s_inodes_per_group
	binary.LittleEndian.PutUint16(sb[56:], extMagic)                         // s_magic
	binary.LittleEndian.PutUint32(sb[76:], 1)                                // s_rev_level
	binary.LittleEndian.PutUint32(sb[84:], 11)                               // s_first_ino
	binary.LittleEndian.PutUint16(sb[88:], isize)                            // s_inode_size
	binary.LittleEndian.PutUint32(sb[96:], incompatFiletype|incompatExtents) // s_feature_incompat

	// Group 0 descriptor at block 1 (offset 4096).
	gdt := s.buf[bs : bs+32]
	binary.LittleEndian.PutUint32(gdt[8:], itableBlk) // bg_inode_table_lo
	return s
}

func (s *synthExt4) allocBlock() uint64 {
	blk := s.nextBlk
	s.nextBlk++
	return blk
}

func (s *synthExt4) inodeSlice(ino uint64) []byte {
	off := s.itableBlk*s.bs + int(ino-1)*s.isize
	return s.buf[off : off+s.isize]
}

func (s *synthExt4) writeInode(ino uint64, mode uint16, mtime, ctime, crtime uint32, dataBlk uint64, size uint32) {
	b := s.inodeSlice(ino)
	clear(b)
	binary.LittleEndian.PutUint16(b[0:], mode)
	binary.LittleEndian.PutUint32(b[4:], size)
	binary.LittleEndian.PutUint32(b[8:], mtime)  // atime
	binary.LittleEndian.PutUint32(b[12:], ctime) // ctime
	binary.LittleEndian.PutUint32(b[16:], mtime) // mtime
	binary.LittleEndian.PutUint16(b[26:], 1)     // links
	binary.LittleEndian.PutUint32(b[32:], flagExtents)

	// Extent header in i_block (offset 40).
	ib := b[40 : 40+iBlockSize]
	binary.LittleEndian.PutUint16(ib[0:], extentMagic)
	binary.LittleEndian.PutUint16(ib[4:], 4) // max entries
	binary.LittleEndian.PutUint16(ib[6:], 0) // depth 0 (leaf)
	if dataBlk != 0 {
		binary.LittleEndian.PutUint16(ib[2:], 1) // 1 entry
		binary.LittleEndian.PutUint32(ib[12:], 0)
		binary.LittleEndian.PutUint16(ib[16:], 1) // 1 block
		binary.LittleEndian.PutUint16(ib[18:], uint16(dataBlk>>32))
		binary.LittleEndian.PutUint32(ib[20:], uint32(dataBlk))
	}

	// Extra inode area: i_extra_isize = 32 (covers up to offset 160, including crtime at 144).
	binary.LittleEndian.PutUint16(b[128:], 32)
	binary.LittleEndian.PutUint32(b[144:], crtime)
}

func (s *synthExt4) writeDir(ino, parentIno uint64, mtime uint32, entries []dirEntry) {
	blk := s.allocBlock()
	s.writeInode(ino, modeDir|0o755, mtime, mtime, mtime, blk, uint32(s.bs))
	all := make([]dirEntry, 0, len(entries)+2)
	all = append(all, dirEntry{ino: ino, name: "."}, dirEntry{ino: parentIno, name: ".."})
	all = append(all, entries...)

	d := s.buf[int(blk)*s.bs : int(blk+1)*s.bs]
	pos := 0
	for i, de := range all {
		recLen := (8 + len(de.name) + 3) &^ 3
		if i == len(all)-1 {
			recLen = s.bs - pos
		}
		binary.LittleEndian.PutUint32(d[pos:], uint32(de.ino))
		binary.LittleEndian.PutUint16(d[pos+4:], uint16(recLen))
		d[pos+6] = byte(len(de.name))
		copy(d[pos+8:], de.name)
		pos += recLen
	}
}

func writeXattrRegion(buf []byte, entriesStart, valBase int, attrs []synthXattr) {
	pos := entriesStart
	valEnd := len(buf)
	for _, a := range attrs {
		valLen := len(a.value)
		paddedVal := (valLen + 3) &^ 3
		valEnd -= paddedVal
		copy(buf[valEnd:valEnd+valLen], a.value)

		buf[pos] = byte(len(a.name))
		buf[pos+1] = a.nameIdx
		binary.LittleEndian.PutUint16(buf[pos+2:], uint16(valEnd-valBase))
		binary.LittleEndian.PutUint32(buf[pos+4:], a.valInum)
		binary.LittleEndian.PutUint32(buf[pos+8:], uint32(valLen))
		copy(buf[pos+16:], a.name)
		pos += (16 + len(a.name) + 3) &^ 3
	}
	// 4-byte zero terminator.
	if pos+4 > valEnd {
		panic("synthetic xattr entries overlapped value region")
	}
	binary.LittleEndian.PutUint32(buf[pos:], 0)
}

func (s *synthExt4) writeInlineXattrs(ino uint64, attrs []synthXattr) {
	b := s.inodeSlice(ino)
	extraIsize := int(binary.LittleEndian.Uint16(b[128:]))
	base := 128 + extraIsize
	binary.LittleEndian.PutUint32(b[base:], XattrMagic)
	writeXattrRegion(b, base+4, base+4, attrs)
}

func (s *synthExt4) writeExternalXattrs(ino uint64, attrs []synthXattr) uint64 {
	blk := s.allocBlock()
	b := s.inodeSlice(ino)
	binary.LittleEndian.PutUint32(b[104:], uint32(blk))
	binary.LittleEndian.PutUint16(b[118:], uint16(blk>>32))

	xb := s.buf[int(blk)*s.bs : int(blk+1)*s.bs]
	binary.LittleEndian.PutUint32(xb[0:], XattrMagic)
	binary.LittleEndian.PutUint32(xb[4:], 1) // h_refcount
	binary.LittleEndian.PutUint32(xb[8:], 1) // h_blocks
	writeXattrRegion(xb, 32, 0, attrs)
	return blk
}

func encodeVfsCap(version int, effective bool, perm, inh uint64, rootID uint32) []byte {
	var magic uint32
	var sz int
	switch version {
	case 1:
		magic = vfsCapRevision1
		sz = 12
	case 2:
		magic = vfsCapRevision2
		sz = 20
	case 3:
		magic = vfsCapRevision3
		sz = 24
	default:
		panic("unsupported cap version in test")
	}
	if effective {
		magic |= vfsCapFlagsEffective
	}
	out := make([]byte, sz)
	binary.LittleEndian.PutUint32(out[0:], magic)
	binary.LittleEndian.PutUint32(out[4:], uint32(perm))
	binary.LittleEndian.PutUint32(out[8:], uint32(inh))
	if version >= 2 {
		binary.LittleEndian.PutUint32(out[12:], uint32(perm>>32))
		binary.LittleEndian.PutUint32(out[16:], uint32(inh>>32))
	}
	if version == 3 {
		binary.LittleEndian.PutUint32(out[20:], rootID)
	}
	return out
}

func (s *synthExt4) open(t *testing.T) *Volume {
	t.Helper()
	v, err := Open(memImage(s.buf), int64(len(s.buf)))
	if err != nil {
		t.Fatalf("Open synthetic ext4: %v", err)
	}
	return v
}

func TestReadXattrs_InlineAndExternalAndCapabilities(t *testing.T) {
	s := newSynthExt4()
	now := uint32(1700000000)

	// Inode 12: inline v2 capability + inline SELinux context.
	s.writeInode(12, modeReg|0o755, now, now, now, 0, 0)
	capV2 := encodeVfsCap(
		2,
		true,
		(1<<10)|(1<<13)|(1<<39), // cap_net_bind_service, cap_net_raw, cap_bpf
		1<<12,                   // cap_net_admin
		0,
	)
	selinuxCtx := []byte("u:r:bin_t:s0\x00")
	s.writeInlineXattrs(12, []synthXattr{
		{nameIdx: XattrIndexSecurity, name: "selinux", value: selinuxCtx},
		{nameIdx: XattrIndexSecurity, name: "capability", value: capV2},
	})

	// Inode 13: inline v3 capability with rootid.
	s.writeInode(13, modeReg|0o755, now, now, now, 0, 0)
	capV3 := encodeVfsCap(
		3,
		false,
		(1<<21)|(1<<38), // cap_sys_admin, cap_perfmon
		0,
		100000,
	)
	s.writeInlineXattrs(13, []synthXattr{
		{nameIdx: XattrIndexSecurity, name: "capability", value: capV3},
	})

	// Inode 14: both inline SELinux AND external xattr block with capability,
	// user.*, trusted.*, POSIX ACL, plus an external-inode entry (e_value_inum != 0) that must be skipped.
	s.writeInode(14, modeReg|0o755, now, now, now, 0, 0)
	s.writeInlineXattrs(14, []synthXattr{
		{nameIdx: XattrIndexSecurity, name: "selinux", value: []byte("unconfined_u:object_r:usr_t:s0\x00")},
	})
	capExt := encodeVfsCap(2, true, 1<<7, 0, 0) // cap_setuid
	s.writeExternalXattrs(14, []synthXattr{
		{nameIdx: XattrIndexSecurity, name: "capability", value: capExt},
		{nameIdx: XattrIndexUser, name: "tag", value: []byte("synthetic-marker")},
		{nameIdx: XattrIndexTrusted, name: "overlay.opaque", value: []byte("y")},
		{nameIdx: XattrIndexPosixACLAccess, name: "", value: []byte{2, 0, 0, 0}},
		{nameIdx: XattrIndexUser, name: "ea_inode_skip", value: []byte("ignored"), valInum: 99},
	})

	// Root directory with /usr/bin containing the files.
	s.writeDir(rootIno, rootIno, now, []dirEntry{{ino: 11, name: "usr"}})
	s.writeDir(11, rootIno, now, []dirEntry{{ino: 15, name: "bin"}})
	s.writeInode(16, modeReg|0o644, now, now, now, 0, 0) // plain file, no xattrs
	s.writeInode(17, modeSymlink|0o777, now, now, now, 0, 0)
	s.writeDir(15, 11, now, []dirEntry{
		{ino: 12, name: "ping"},
		{ino: 13, name: "nshelper"},
		{ino: 14, name: "extcap"},
		{ino: 16, name: "plain"},
		{ino: 17, name: "symlink"},
	})

	v := s.open(t)

	// 1. Check inline xattrs on inode 12 (sorted deterministically by Name).
	x12, err := v.ReadXattrs(12)
	if err != nil {
		t.Fatalf("ReadXattrs(12): %v", err)
	}
	if len(x12) != 2 || x12[0].Name != "security.capability" || x12[1].Name != "security.selinux" {
		t.Fatalf("inode 12 xattrs = %+v, want [security.capability, security.selinux]", x12)
	}
	if !bytes.Equal(x12[1].Value, selinuxCtx) {
		t.Errorf("inode 12 selinux = %q, want %q", x12[1].Value, selinuxCtx)
	}
	caps12, err := DecodeFileCapabilities(x12[0].Value)
	if err != nil {
		t.Fatalf("DecodeFileCapabilities v2: %v", err)
	}
	want12 := FileCapabilities{
		Version:     2,
		Effective:   true,
		Permitted:   []string{"cap_net_bind_service", "cap_net_raw", "cap_bpf"},
		Inheritable: []string{"cap_net_admin"},
	}
	if !reflect.DeepEqual(caps12, want12) {
		t.Errorf("caps12 = %+v, want %+v", caps12, want12)
	}

	// 2. Check v3 capability with rootid on inode 13.
	x13, err := v.ReadXattrs(13)
	if err != nil {
		t.Fatalf("ReadXattrs(13): %v", err)
	}
	if len(x13) != 1 || x13[0].Name != "security.capability" {
		t.Fatalf("inode 13 xattrs = %+v", x13)
	}
	caps13, err := DecodeFileCapabilities(x13[0].Value)
	if err != nil {
		t.Fatalf("DecodeFileCapabilities v3: %v", err)
	}
	want13 := FileCapabilities{
		Version:   3,
		Effective: false,
		Permitted: []string{"cap_sys_admin", "cap_perfmon"},
		RootID:    100000,
		HasRootID: true,
	}
	if !reflect.DeepEqual(caps13, want13) {
		t.Errorf("caps13 = %+v, want %+v", caps13, want13)
	}

	// 3. Check combined inline + external block xattrs on inode 14.
	x14, err := v.ReadXattrs(14)
	if err != nil {
		t.Fatalf("ReadXattrs(14): %v", err)
	}
	wantNames14 := []string{
		"security.capability",
		"security.selinux",
		"system.posix_acl_access",
		"trusted.overlay.opaque",
		"user.tag",
	}
	var gotNames14 []string
	for _, xa := range x14 {
		gotNames14 = append(gotNames14, xa.Name)
	}
	if !reflect.DeepEqual(gotNames14, wantNames14) {
		t.Fatalf("inode 14 xattr names = %v, want %v", gotNames14, wantNames14)
	}

	// 4. Check ScanCapabilities finds all 3 capability-bearing binaries in sorted order.
	hits, err := v.ScanCapabilities(0)
	if err != nil {
		t.Fatalf("ScanCapabilities: %v", err)
	}
	if len(hits) != 3 {
		t.Fatalf("ScanCapabilities found %d hits, want 3: %+v", len(hits), hits)
	}
	if hits[0].Path != "/usr/bin/extcap" || hits[0].SELinuxContext != "unconfined_u:object_r:usr_t:s0" {
		t.Errorf("hit[0] = %+v", hits[0])
	}
	if !reflect.DeepEqual(hits[0].Capabilities.Permitted, []string{"cap_setuid"}) {
		t.Errorf("hit[0] permitted = %v", hits[0].Capabilities.Permitted)
	}
	if hits[1].Path != "/usr/bin/nshelper" || !hits[1].Capabilities.HasRootID || hits[1].Capabilities.RootID != 100000 {
		t.Errorf("hit[1] = %+v", hits[1])
	}
	if hits[2].Path != "/usr/bin/ping" || hits[2].SELinuxContext != "u:r:bin_t:s0" {
		t.Errorf("hit[2] = %+v", hits[2])
	}

	// Verify maxFiles cap is honored.
	bounded, err := v.ScanCapabilities(1)
	if err != nil {
		t.Fatalf("ScanCapabilities(1): %v", err)
	}
	if len(bounded) > 1 {
		t.Errorf("ScanCapabilities(1) returned %d hits, want <= 1", len(bounded))
	}
}

func TestDecodeFileCapabilities_VersionsAndErrors(t *testing.T) {
	// v1 valid
	v1Raw := encodeVfsCap(1, true, (1<<0)|(1<<7), 1<<5, 0)
	c1, err := DecodeFileCapabilities(v1Raw)
	if err != nil {
		t.Fatalf("v1 decode failed: %v", err)
	}
	if c1.Version != 1 || !c1.Effective || c1.HasRootID ||
		!reflect.DeepEqual(c1.Permitted, []string{"cap_chown", "cap_setuid"}) ||
		!reflect.DeepEqual(c1.Inheritable, []string{"cap_kill"}) {
		t.Errorf("unexpected v1 caps: %+v", c1)
	}

	// Future bit (>40) formats deterministically as cap_<bit>
	futureRaw := encodeVfsCap(2, false, uint64(1)<<45, 0, 0)
	cf, err := DecodeFileCapabilities(futureRaw)
	if err != nil {
		t.Fatalf("future bit decode failed: %v", err)
	}
	if !reflect.DeepEqual(cf.Permitted, []string{"cap_45"}) {
		t.Errorf("future bit permitted = %v, want [cap_45]", cf.Permitted)
	}

	// Error cases
	for name, raw := range map[string][]byte{
		"empty":        nil,
		"short_header": {1, 2},
		"short_v1":     encodeVfsCap(1, false, 0, 0, 0)[:8],
		"short_v2":     encodeVfsCap(2, false, 0, 0, 0)[:16],
		"short_v3":     encodeVfsCap(3, false, 0, 0, 0)[:20],
		"unknown_rev":  {0, 0, 0, 0x09, 0, 0, 0, 0, 0, 0, 0, 0},
	} {
		if _, err := DecodeFileCapabilities(raw); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

func TestReadXattrs_CorruptAndHostileBoundsNeverPanic(t *testing.T) {
	s := newSynthExt4()
	now := uint32(1700000000)

	// Inode 20: bogus extraIsize = 0xFFFF.
	s.writeInode(20, modeReg|0o644, now, now, now, 0, 0)
	binary.LittleEndian.PutUint16(s.inodeSlice(20)[128:], 0xFFFF)

	// Inode 21: inline magic valid, entry claims absurd value offset & size.
	s.writeInode(21, modeReg|0o644, now, now, now, 0, 0)
	b21 := s.inodeSlice(21)
	binary.LittleEndian.PutUint32(b21[160:], XattrMagic)
	b21[164] = 4                                         // e_name_len
	b21[165] = XattrIndexUser                            // e_name_index
	binary.LittleEndian.PutUint16(b21[166:], 0xFFFF)     // e_value_offs out of bounds
	binary.LittleEndian.PutUint32(b21[172:], 0xFFFFFFFF) // e_value_size overflow
	copy(b21[180:], "evil")

	// Inode 22: inline entry name length overruns inode end.
	s.writeInode(22, modeReg|0o644, now, now, now, 0, 0)
	b22 := s.inodeSlice(22)
	binary.LittleEndian.PutUint32(b22[160:], XattrMagic)
	b22[164] = 250 // larger than remaining bytes in 256-byte inode
	b22[165] = XattrIndexSecurity

	// Inode 23: external xattr block filled with 0xFF (no terminator, bogus indices & offsets).
	s.writeInode(23, modeReg|0o644, now, now, now, 0, 0)
	badBlk := s.allocBlock()
	binary.LittleEndian.PutUint32(s.inodeSlice(23)[104:], uint32(badBlk))
	xb := s.buf[int(badBlk)*s.bs : int(badBlk+1)*s.bs]
	for i := range xb {
		xb[i] = 0xFF
	}
	binary.LittleEndian.PutUint32(xb[0:], XattrMagic)

	// Inode 24: out-of-range fileACL block (beyond v.blocks).
	s.writeInode(24, modeReg|0o644, now, now, now, 0, 0)
	binary.LittleEndian.PutUint32(s.inodeSlice(24)[104:], 999999)

	// Inode 25: unknown name index skipped, valid neighbor still parsed.
	s.writeInode(25, modeReg|0o644, now, now, now, 0, 0)
	s.writeInlineXattrs(25, []synthXattr{
		{nameIdx: 99, name: "bogus", value: []byte("skip")},
		{nameIdx: XattrIndexUser, name: "ok", value: []byte("good")},
	})

	s.writeDir(rootIno, rootIno, now, []dirEntry{
		{ino: 20, name: "c20"},
		{ino: 21, name: "c21"},
		{ino: 22, name: "c22"},
		{ino: 23, name: "c23"},
		{ino: 24, name: "c24"},
		{ino: 25, name: "c25"},
	})

	v := s.open(t)

	for _, ino := range []uint64{20, 21, 22, 23, 24} {
		xattrs, err := v.ReadXattrs(ino)
		if err != nil {
			t.Errorf("ReadXattrs(%d) unexpected err: %v", ino, err)
		}
		if len(xattrs) != 0 {
			t.Errorf("ReadXattrs(%d) = %+v, want empty for corrupt xattrs", ino, xattrs)
		}
	}
	x25, err := v.ReadXattrs(25)
	if err != nil {
		t.Fatalf("ReadXattrs(25): %v", err)
	}
	if len(x25) != 1 || x25[0].Name != "user.ok" || string(x25[0].Value) != "good" {
		t.Errorf("ReadXattrs(25) = %+v, want [user.ok=good]", x25)
	}

	// Random fuzz-like mutations of the xattr region must never panic.
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 200; i++ {
		buf := make([]byte, 128)
		rng.Read(buf)
		seen := make(map[string][]byte)
		parseXattrEntries(buf, rng.Intn(32), rng.Intn(32), seen)
	}
}

func TestScanInodeAnomalies_DetectsTimestompedTrojanAndIgnoresNormalBinaries(t *testing.T) {
	s := newSynthExt4()
	baseTime := uint32(1700000000)
	laterTime := baseTime + 30*24*3600 // +30 days

	// Build /usr/bin with 10 normal contiguous binaries (inodes 20..29) created
	// during initial OS install, plus 3 interesting outliers:
	//   - sshd (inode 210): out-of-sequence high inode, mtime backdated to baseTime
	//     while ctime & crtime are +30 days -> anomaly + TimestompSuspect=true.
	//   - newtool (inode 220): out-of-sequence high inode, legitimate fresh install
	//     where mtime == ctime == crtime == laterTime -> anomaly + TimestompSuspect=false.
	//   - touchr (inode 55): moderate high inode (median 26 + 29 > minJump/2=25, <= minJump=50)
	//     with mtime preceding ctime by >24h -> anomaly + TimestompSuspect=true.
	// Also build /sbin with only 3 files (below 5-file baseline) -> must be ignored.
	normalNames := []string{
		"awk", "cat", "chmod", "cp", "cut",
		"grep", "ls", "mv", "sed", "tr",
	}
	var usrBinEntries []dirEntry
	for i, name := range normalNames {
		ino := uint64(20 + i)
		s.writeInode(ino, modeReg|0o755, baseTime+uint32(i), baseTime+uint32(i), baseTime+uint32(i), 0, 1024)
		usrBinEntries = append(usrBinEntries, dirEntry{ino: ino, name: name})
	}

	// Out-of-sequence timestomped trojan /usr/bin/sshd.
	const sshdIno = 210
	s.writeInode(sshdIno, modeReg|0o755, baseTime, laterTime, laterTime, 0, 2048)
	usrBinEntries = append(usrBinEntries, dirEntry{ino: sshdIno, name: "sshd"})

	// Out-of-sequence legitimately installed binary /usr/bin/newtool.
	const newtoolIno = 220
	s.writeInode(newtoolIno, modeReg|0o755, laterTime, laterTime, laterTime, 0, 4096)
	usrBinEntries = append(usrBinEntries, dirEntry{ino: newtoolIno, name: "newtool"})

	// Moderately elevated inode with classic touch -r (mtime 48h behind ctime).
	const touchrIno = 55
	s.writeInode(touchrIno, modeReg|0o755, laterTime-48*3600, laterTime, laterTime, 0, 1536)
	usrBinEntries = append(usrBinEntries, dirEntry{ino: touchrIno, name: "touchr"})

	// /sbin has only 3 files (< 5 baseline), including a high inode that should not fire.
	s.writeInode(40, modeReg|0o755, baseTime, baseTime, baseTime, 0, 512)
	s.writeInode(41, modeReg|0o755, baseTime, baseTime, baseTime, 0, 512)
	s.writeInode(240, modeReg|0o755, baseTime, laterTime, laterTime, 0, 512)

	// Directory hierarchy: / -> usr (11), sbin (12); /usr -> bin (13).
	s.writeDir(rootIno, rootIno, baseTime, []dirEntry{
		{ino: 11, name: "usr"},
		{ino: 12, name: "sbin"},
	})
	s.writeDir(11, rootIno, baseTime, []dirEntry{{ino: 13, name: "bin"}})
	s.writeDir(13, 11, baseTime, usrBinEntries)
	s.writeDir(12, rootIno, baseTime, []dirEntry{
		{ino: 40, name: "init"},
		{ino: 41, name: "mount"},
		{ino: 240, name: "outlier_under_baseline"},
	})

	v := s.open(t)

	// Call with default dirs (DefaultSystemBinDirs). Missing dirs (bin, usr/sbin, lib, usr/lib) must be skipped cleanly.
	anomalies, err := v.ScanInodeAnomalies()
	if err != nil {
		t.Fatalf("ScanInodeAnomalies: %v", err)
	}

	byPath := map[string]InodeAnomaly{}
	for _, a := range anomalies {
		byPath[a.Path] = a
	}

	// Ensure no normal contiguous binary was falsely flagged.
	for _, name := range normalNames {
		if a, bad := byPath["/usr/bin/"+name]; bad {
			t.Errorf("normal binary %s falsely flagged: %+v", name, a)
		}
	}
	if a, bad := byPath["/sbin/outlier_under_baseline"]; bad {
		t.Errorf("/sbin has <5 files and should not be flagged: %+v", a)
	}

	if len(anomalies) != 3 {
		t.Fatalf("got %d anomalies, want 3: %+v", len(anomalies), anomalies)
	}

	// Check /usr/bin/sshd.
	sshd, ok := byPath["/usr/bin/sshd"]
	if !ok {
		t.Fatalf("/usr/bin/sshd not flagged; got %+v", anomalies)
	}
	if sshd.Inode != sshdIno || sshd.Directory != "/usr/bin" {
		t.Errorf("sshd metadata mismatch: %+v", sshd)
	}
	if !sshd.TimestompSuspect {
		t.Errorf("sshd expected TimestompSuspect=true, got false (%+v)", sshd)
	}
	if sshd.InodeDelta <= 100 {
		t.Errorf("sshd InodeDelta = %d, want > 100", sshd.InodeDelta)
	}
	if !sshd.MTime.Equal(time.Unix(int64(baseTime), 0).UTC()) {
		t.Errorf("sshd MTime = %v, want %v", sshd.MTime, time.Unix(int64(baseTime), 0).UTC())
	}
	if !sshd.CTime.Equal(time.Unix(int64(laterTime), 0).UTC()) {
		t.Errorf("sshd CTime = %v, want %v", sshd.CTime, time.Unix(int64(laterTime), 0).UTC())
	}
	if !sshd.CRTime.Equal(time.Unix(int64(laterTime), 0).UTC()) {
		t.Errorf("sshd CRTime = %v, want %v", sshd.CRTime, time.Unix(int64(laterTime), 0).UTC())
	}

	// Check /usr/bin/newtool (high inode, NOT timestomped).
	nt, ok := byPath["/usr/bin/newtool"]
	if !ok {
		t.Fatalf("/usr/bin/newtool not flagged")
	}
	if nt.TimestompSuspect {
		t.Errorf("newtool expected TimestompSuspect=false, got true (%+v)", nt)
	}

	// Check /usr/bin/touchr (moderate elevated inode + mtime >24h before ctime).
	tr, ok := byPath["/usr/bin/touchr"]
	if !ok {
		t.Fatalf("/usr/bin/touchr not flagged")
	}
	if !tr.TimestompSuspect {
		t.Errorf("touchr expected TimestompSuspect=true, got false (%+v)", tr)
	}

	// Deduplication check when caller passes duplicate/slashed paths.
	dupAnom, err := v.ScanInodeAnomalies("/usr/bin", "usr/bin/")
	if err != nil {
		t.Fatalf("ScanInodeAnomalies duplicate dirs: %v", err)
	}
	if len(dupAnom) != 3 {
		t.Errorf("duplicate dir args returned %d anomalies, want 3", len(dupAnom))
	}
}
