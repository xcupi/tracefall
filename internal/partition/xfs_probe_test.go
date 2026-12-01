package partition

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"testing"
)

func makeMinimalXFSSuperblock(blockSize uint32, inodeSize uint16, agBlocks, agCount uint32) []byte {
	sb := make([]byte, 512)
	binary.BigEndian.PutUint32(sb[0:4], 0x58465342) // "XFSB"
	binary.BigEndian.PutUint32(sb[4:8], blockSize)
	binary.BigEndian.PutUint64(sb[8:16], uint64(agBlocks)*uint64(agCount))
	binary.BigEndian.PutUint64(sb[56:64], 128) // sb_rootino
	binary.BigEndian.PutUint32(sb[84:88], agBlocks)
	binary.BigEndian.PutUint32(sb[88:92], agCount)
	binary.BigEndian.PutUint16(sb[100:102], 0xB4A5) // v5
	binary.BigEndian.PutUint16(sb[102:104], 512)
	binary.BigEndian.PutUint16(sb[104:106], inodeSize)
	if inodeSize > 0 {
		binary.BigEndian.PutUint16(sb[106:108], uint16(blockSize/uint32(inodeSize)))
	}
	return sb
}

func makeSyntheticGPTDiskWithXFS(partStartLBA, partSectors uint64, xfsSuper []byte) []byte {
	const ss = 512
	totalSectors := partStartLBA + partSectors + 64
	disk := make([]byte, totalSectors*ss)

	// Protective MBR at LBA 0.
	disk[446+4] = 0xEE
	binary.LittleEndian.PutUint32(disk[446+8:], 1)
	binary.LittleEndian.PutUint32(disk[446+12:], uint32(totalSectors-1))
	disk[510] = 0x55
	disk[511] = 0xAA

	// GPT partition entry array (128 entries * 128 bytes = 32 sectors) at LBA 2.
	const numEntries = 128
	const entrySize = 128
	entries := make([]byte, numEntries*entrySize)
	// Linux filesystem type GUID: 0FC63DAF-8483-4772-8E79-3D69D8477DE4
	typeGUID := []byte{
		0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
		0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
	}
	copy(entries[0:16], typeGUID)
	entries[16] = 0x01 // non-zero unique GUID
	binary.LittleEndian.PutUint64(entries[32:40], partStartLBA)
	binary.LittleEndian.PutUint64(entries[40:48], partStartLBA+partSectors-1)
	name := "xfs-root"
	for i, r := range name {
		binary.LittleEndian.PutUint16(entries[56+i*2:], uint16(r))
	}
	entriesCRC := crc32.ChecksumIEEE(entries)

	copy(disk[2*ss:], entries)
	backupEntriesLBA := totalSectors - 33
	copy(disk[backupEntriesLBA*ss:], entries)

	writeHeader := func(myLBA, altLBA, entLBA uint64) {
		h := disk[myLBA*ss : myLBA*ss+92]
		copy(h[0:8], "EFI PART")
		binary.LittleEndian.PutUint32(h[8:12], 0x00010000)
		binary.LittleEndian.PutUint32(h[12:16], 92)
		binary.LittleEndian.PutUint64(h[24:32], myLBA)
		binary.LittleEndian.PutUint64(h[32:40], altLBA)
		binary.LittleEndian.PutUint64(h[40:48], 34)
		binary.LittleEndian.PutUint64(h[48:56], totalSectors-34)
		h[56] = 0x42 // disk GUID
		binary.LittleEndian.PutUint64(h[72:80], entLBA)
		binary.LittleEndian.PutUint32(h[80:84], numEntries)
		binary.LittleEndian.PutUint32(h[84:88], entrySize)
		binary.LittleEndian.PutUint32(h[88:92], entriesCRC)
		binary.LittleEndian.PutUint32(h[16:20], 0)
		binary.LittleEndian.PutUint32(h[16:20], crc32.ChecksumIEEE(h))
	}
	writeHeader(1, totalSectors-1, 2)
	writeHeader(totalSectors-1, 1, backupEntriesLBA)

	// Place XFS superblock at the start of the partition.
	copy(disk[partStartLBA*ss:], xfsSuper)
	return disk
}

func TestGPT_DetectsXFSPartition(t *testing.T) {
	sb := makeMinimalXFSSuperblock(4096, 512, 1024, 2)
	disk := makeSyntheticGPTDiskWithXFS(2048, 256, sb)

	tb, err := Read(bytes.NewReader(disk), int64(len(disk)), 512)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if tb.Scheme != SchemeGPT {
		t.Fatalf("scheme = %q, want %q", tb.Scheme, SchemeGPT)
	}
	if len(tb.Partitions) != 1 {
		t.Fatalf("partitions = %d, want 1", len(tb.Partitions))
	}
	p := tb.Partitions[0]
	if p.FS != "xfs" {
		t.Errorf("partition FS = %q, want %q", p.FS, "xfs")
	}
	if p.StartLBA != 2048 || p.SectorCount != 256 || p.Name != "xfs-root" {
		t.Errorf("unexpected partition metadata: %+v", p)
	}
	if got := Probe(bytes.NewReader(disk), p); got != "xfs" {
		t.Errorf("Probe = %q, want xfs", got)
	}
}

func TestBareXFSVolume_DetectedAsSchemeNone(t *testing.T) {
	vol := make([]byte, 64*1024)
	copy(vol, makeMinimalXFSSuperblock(4096, 512, 16, 1))

	tb, err := Read(bytes.NewReader(vol), int64(len(vol)), 512)
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if tb.Scheme != SchemeNone {
		t.Fatalf("scheme = %q, want %q", tb.Scheme, SchemeNone)
	}
	if len(tb.Partitions) != 1 {
		t.Fatalf("partitions = %d, want 1", len(tb.Partitions))
	}
	p := tb.Partitions[0]
	if p.FS != "xfs" || p.StartByte != 0 || p.SizeBytes != int64(len(vol)) {
		t.Errorf("bare XFS partition = %+v", p)
	}
}

func TestXFSProbe_RejectsCorruptSuperblock(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(b []byte) []byte
	}{
		{
			name: "bad magic",
			mutate: func(b []byte) []byte {
				copy(b[0:4], "XFSA")
				return b
			},
		},
		{
			name: "non power of two blocksize",
			mutate: func(b []byte) []byte {
				binary.BigEndian.PutUint32(b[4:8], 3000)
				return b
			},
		},
		{
			name: "blocksize too small",
			mutate: func(b []byte) []byte {
				binary.BigEndian.PutUint32(b[4:8], 256)
				return b
			},
		},
		{
			name: "blocksize too large",
			mutate: func(b []byte) []byte {
				binary.BigEndian.PutUint32(b[4:8], 131072)
				return b
			},
		},
		{
			name: "invalid inode size",
			mutate: func(b []byte) []byte {
				binary.BigEndian.PutUint16(b[104:106], 128)
				return b
			},
		},
		{
			name: "non power of two inode size",
			mutate: func(b []byte) []byte {
				binary.BigEndian.PutUint16(b[104:106], 768)
				return b
			},
		},
		{
			name: "zero agblocks",
			mutate: func(b []byte) []byte {
				binary.BigEndian.PutUint32(b[84:88], 0)
				return b
			},
		},
		{
			name: "zero agcount",
			mutate: func(b []byte) []byte {
				binary.BigEndian.PutUint32(b[88:92], 0)
				return b
			},
		},
		{
			name: "truncated superblock",
			mutate: func(b []byte) []byte {
				return b[:100]
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sb := tc.mutate(makeMinimalXFSSuperblock(4096, 512, 1024, 1))
			got := Probe(bytes.NewReader(sb), Partition{StartByte: 0, SizeBytes: int64(len(sb))})
			if got != "unknown" {
				t.Errorf("Probe = %q, want unknown", got)
			}
			if len(sb) >= 512 {
				if _, err := Read(bytes.NewReader(sb), int64(len(sb)), 512); !errors.Is(err, ErrNoTable) {
					t.Errorf("Read error = %v, want ErrNoTable", err)
				}
			}
		})
	}
}
