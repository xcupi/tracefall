package carve

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"strings"
	"testing"
	"time"
)

func buildValidEVTXChunk(firstRec, lastRec uint64) []byte {
	chunk := make([]byte, 65536)
	copy(chunk[0:8], "ElfChnk\x00")
	binary.LittleEndian.PutUint64(chunk[8:16], firstRec)
	binary.LittleEndian.PutUint64(chunk[16:24], lastRec)
	binary.LittleEndian.PutUint64(chunk[24:32], firstRec)
	binary.LittleEndian.PutUint64(chunk[32:40], lastRec)
	binary.LittleEndian.PutUint32(chunk[40:44], 128)  // header size
	binary.LittleEndian.PutUint32(chunk[44:48], 512)  // last event record offset
	binary.LittleEndian.PutUint32(chunk[48:52], 4096) // free space offset
	h := crc32.NewIEEE()
	h.Write(chunk[0:120])
	h.Write(chunk[128:512])
	binary.LittleEndian.PutUint32(chunk[124:128], h.Sum32())
	return chunk
}

func buildValidPE(compileTime time.Time) []byte {
	b := make([]byte, 512)
	b[0], b[1] = 'M', 'Z'
	const peOff = 0x80
	binary.LittleEndian.PutUint32(b[60:64], peOff)
	copy(b[peOff:peOff+4], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(b[peOff+4:peOff+6], 0x8664) // x64
	binary.LittleEndian.PutUint16(b[peOff+6:peOff+8], 5)      // 5 sections
	binary.LittleEndian.PutUint32(b[peOff+8:peOff+12], uint32(compileTime.Unix()))
	binary.LittleEndian.PutUint16(b[peOff+20:peOff+22], 240)    // OptionalHeader64 size
	binary.LittleEndian.PutUint16(b[peOff+24:peOff+26], 0x020B) // PE32+
	binary.LittleEndian.PutUint32(b[peOff+24+56:peOff+24+60], 65536)
	return b
}

func buildValidLNK(targetSize uint32) []byte {
	b := make([]byte, 128)
	binary.LittleEndian.PutUint32(b[0:4], 0x4C)
	copy(b[4:20], magicLNKCLSID)
	// Creation FILETIME: 2026-01-15T10:00:00Z
	ft := uint64(time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC).UnixNano()/100) + 116444736000000000
	binary.LittleEndian.PutUint64(b[28:36], ft)
	binary.LittleEndian.PutUint32(b[52:56], targetSize)
	return b
}

func buildValidZIP(firstEntry string) []byte {
	b := make([]byte, 256)
	copy(b[0:4], magicZIP)
	binary.LittleEndian.PutUint16(b[4:6], 20)
	binary.LittleEndian.PutUint16(b[8:10], 8) // Deflate
	binary.LittleEndian.PutUint32(b[18:22], 1024)
	binary.LittleEndian.PutUint32(b[22:26], 4096)
	binary.LittleEndian.PutUint16(b[26:28], uint16(len(firstEntry)))
	copy(b[30:], firstEntry)
	return b
}

func TestScan_StructurallyValidatedCarvers(t *testing.T) {
	// Place artifacts at 512-byte sector boundaries inside a synthetic unallocated blob.
	blob := make([]byte, 256*1024)

	// 1. Valid EVTX chunk at sector 2 (offset 1024).
	evtx := buildValidEVTXChunk(100, 142)
	copy(blob[1024:], evtx)

	// 2. Corrupt EVTX chunk (bad CRC) at offset 70*1024 -- must be rejected.
	badEVTX := buildValidEVTXChunk(200, 210)
	badEVTX[124] ^= 0xFF
	copy(blob[70*1024:], badEVTX)

	// 3. Valid PE x64 at offset 140*1024.
	compileTS := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	copy(blob[140*1024:], buildValidPE(compileTS))

	// 4. Fake MZ (no PE header) at offset 144*1024 -- must be rejected.
	blob[144*1024], blob[144*1024+1] = 'M', 'Z'

	// 5. Valid LNK at offset 148*1024.
	copy(blob[148*1024:], buildValidLNK(49152))

	// 6. Fake LNK (wrong CLSID) at offset 150*1024 -- must be rejected.
	binary.LittleEndian.PutUint32(blob[150*1024:], 0x4C)

	// 7. Valid ZIP at offset 152*1024.
	copy(blob[152*1024:], buildValidZIP("exfil_bundle/finance.csv"))

	// 8. Valid compressed Prefetch (MAM) at offset 156*1024.
	copy(blob[156*1024:], magicMAM)
	binary.LittleEndian.PutUint32(blob[156*1024+4:], 16384)

	// 9. Valid uncompressed Prefetch (SCCA v30) at offset 160*1024.
	binary.LittleEndian.PutUint32(blob[160*1024:], 30)
	copy(blob[160*1024+4:], "SCCA")
	binary.LittleEndian.PutUint32(blob[160*1024+12:], 32768)

	items, stats, err := Scan(bytes.NewReader(blob), int64(len(blob)), Options{SectorAlign: true})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if stats.BytesScanned != int64(len(blob)) {
		t.Fatalf("BytesScanned = %d, want %d", stats.BytesScanned, len(blob))
	}

	kinds := map[string]int{}
	for _, it := range items {
		kinds[it.Kind]++
		if it.Kind == KindEVTXChunk && it.Offset != 1024 {
			t.Errorf("unexpected EVTX chunk offset %d (bad CRC should be rejected)", it.Offset)
		}
		if it.Kind == KindPEExecutable && !it.Timestamp.Equal(compileTS) {
			t.Errorf("PE compile timestamp = %v, want %v", it.Timestamp, compileTS)
		}
		if it.Kind == KindZIPArchive && it.Extra["first_entry"] != "exfil_bundle/finance.csv" {
			t.Errorf("ZIP first_entry = %q", it.Extra["first_entry"])
		}
	}
	if kinds[KindEVTXChunk] != 1 {
		t.Errorf("EVTX chunks = %d, want 1", kinds[KindEVTXChunk])
	}
	if kinds[KindPEExecutable] != 1 {
		t.Errorf("PE executables = %d, want 1", kinds[KindPEExecutable])
	}
	if kinds[KindLNKShortcut] != 1 {
		t.Errorf("LNK shortcuts = %d, want 1", kinds[KindLNKShortcut])
	}
	if kinds[KindZIPArchive] != 1 {
		t.Errorf("ZIP archives = %d, want 1", kinds[KindZIPArchive])
	}
	if kinds[KindPrefetch] != 2 {
		t.Errorf("Prefetch items = %d, want 2 (MAM + SCCA)", kinds[KindPrefetch])
	}
}

func TestCarveSQLiteWAL_ActiveHistoricalAndFreeblock(t *testing.T) {
	const pageSize = 4096
	const hdrSalt1 uint32 = 0x11223344
	const hdrSalt2 uint32 = 0x55667788

	var buf bytes.Buffer
	// 32-byte WAL header
	hdr := make([]byte, 32)
	binary.BigEndian.PutUint32(hdr[0:4], walMagicLE)
	binary.BigEndian.PutUint32(hdr[4:8], walFormat)
	binary.BigEndian.PutUint32(hdr[8:12], pageSize)
	binary.BigEndian.PutUint32(hdr[16:20], hdrSalt1)
	binary.BigEndian.PutUint32(hdr[20:24], hdrSalt2)
	buf.Write(hdr)

	// Frame 0: active frame (matching salt) with a leaf B-tree page containing a freeblock + URL.
	f0Hdr := make([]byte, 24)
	binary.BigEndian.PutUint32(f0Hdr[0:4], 2) // page 2
	binary.BigEndian.PutUint32(f0Hdr[4:8], 5) // commit_pages
	binary.BigEndian.PutUint32(f0Hdr[8:12], hdrSalt1)
	binary.BigEndian.PutUint32(f0Hdr[12:16], hdrSalt2)
	buf.Write(f0Hdr)

	p0 := make([]byte, pageSize)
	p0[0] = 0x0D                                 // leaf table B-tree page
	binary.BigEndian.PutUint16(p0[1:3], 512)     // first freeblock at offset 512
	binary.BigEndian.PutUint16(p0[3:5], 1)       // 1 active cell
	binary.BigEndian.PutUint16(p0[5:7], 2048)    // cell content area starts at 2048
	binary.BigEndian.PutUint16(p0[512:514], 0)   // next freeblock = 0
	binary.BigEndian.PutUint16(p0[514:516], 128) // freeblock size = 128
	copy(p0[516:], "deleted_freeblock_note=https://staging.example.org/drop.zip")
	copy(p0[2100:], "https://active.example.com/portal/login")
	buf.Write(p0)

	// Frame 1: historical pre-checkpoint frame (mismatched salt!) with attacker staging path.
	f1Hdr := make([]byte, 24)
	binary.BigEndian.PutUint32(f1Hdr[0:4], 3)
	binary.BigEndian.PutUint32(f1Hdr[4:8], 0)
	binary.BigEndian.PutUint32(f1Hdr[8:12], 0xAABBCCDD) // old salt1
	binary.BigEndian.PutUint32(f1Hdr[12:16], 0xEEFF0011)
	buf.Write(f1Hdr)

	p1 := make([]byte, pageSize)
	copy(p1[128:], `C:\Users\Public\Downloads\payload_stage.ps1`)
	copy(p1[300:], "https://old-tunnel.example.net/c2/beacon")
	buf.Write(p1)

	raw := buf.Bytes()
	recs, err := CarveSQLiteWAL(bytes.NewReader(raw), int64(len(raw)), 100)
	if err != nil {
		t.Fatalf("CarveSQLiteWAL failed: %v", err)
	}

	var sawFreeblock, sawActiveURL, sawHistoricalPath, sawHistoricalURL bool
	for _, r := range recs {
		switch {
		case r.Region == "wal_freeblock" && !r.Historical && strings.Contains(r.Text, "staging.example.org/drop.zip"):
			sawFreeblock = true
		case r.Region == "wal_frame" && !r.Historical && strings.Contains(r.Text, "active.example.com/portal/login"):
			sawActiveURL = true
		case r.Region == "wal_frame" && r.Historical && strings.Contains(r.Text, `C:\Users\Public\Downloads\payload_stage.ps1`):
			sawHistoricalPath = true
		case r.Region == "wal_frame" && r.Historical && strings.Contains(r.Text, "old-tunnel.example.net/c2/beacon"):
			sawHistoricalURL = true
		}
	}
	if !sawFreeblock || !sawActiveURL || !sawHistoricalPath || !sawHistoricalURL {
		t.Fatalf("missing carved WAL records: freeblock=%v activeURL=%v histPath=%v histURL=%v (total=%d)",
			sawFreeblock, sawActiveURL, sawHistoricalPath, sawHistoricalURL, len(recs))
	}
}

func TestCarveSQLiteFreeblocks(t *testing.T) {
	const pageSize = 4096
	db := make([]byte, pageSize*2)
	copy(db[0:16], "SQLite format 3\x00")
	binary.BigEndian.PutUint16(db[16:18], pageSize)

	// Page 2 (offset 4096): leaf table page with deleted string in unallocated gap.
	p2 := db[pageSize:]
	p2[0] = 0x0D
	binary.BigEndian.PutUint16(p2[3:5], 1)
	binary.BigEndian.PutUint16(p2[5:7], 1024)
	copy(p2[64:], "https://deleted-history.example.org/exfil.7z")

	recs, err := CarveSQLiteFreeblocks(bytes.NewReader(db), int64(len(db)), 50)
	if err != nil {
		t.Fatalf("CarveSQLiteFreeblocks failed: %v", err)
	}
	if len(recs) == 0 || !strings.Contains(recs[0].Text, "deleted-history.example.org/exfil.7z") {
		t.Fatalf("expected deleted-history URL from freeblock, got %+v", recs)
	}
	if recs[0].Region != "btree_freeblock" || !recs[0].Historical {
		t.Errorf("unexpected record metadata: %+v", recs[0])
	}
}
