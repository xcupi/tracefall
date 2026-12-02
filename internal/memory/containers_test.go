package memory

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestOpenLiME_PhysicalAddressMapping(t *testing.T) {
	var buf bytes.Buffer
	// Segment 1: phys 0x1000..0x1FFF (4096 bytes)
	h1 := make([]byte, 32)
	binary.LittleEndian.PutUint32(h1[0:4], limeMagicLE)
	binary.LittleEndian.PutUint32(h1[4:8], 1)
	binary.LittleEndian.PutUint64(h1[8:16], 0x1000)
	binary.LittleEndian.PutUint64(h1[16:24], 0x1FFF)
	buf.Write(h1)
	d1 := make([]byte, 4096)
	copy(d1[64:], "LIME_SEG1_LINUX_KERNEL_MARKER")
	buf.Write(d1)

	// Segment 2: phys 0x8000..0x8FFF (4096 bytes, gap at 0x2000..0x7FFF)
	h2 := make([]byte, 32)
	binary.LittleEndian.PutUint32(h2[0:4], limeMagicLE)
	binary.LittleEndian.PutUint32(h2[4:8], 1)
	binary.LittleEndian.PutUint64(h2[8:16], 0x8000)
	binary.LittleEndian.PutUint64(h2[16:24], 0x8FFF)
	buf.Write(h2)
	d2 := make([]byte, 4096)
	copy(d2[128:], "LIME_SEG2_IMPLANT_PAYLOAD")
	buf.Write(d2)

	raw := buf.Bytes()
	pc, err := OpenPhysicalView(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || pc == nil {
		t.Fatalf("OpenPhysicalView(LiME) failed: pc=%v err=%v", pc, err)
	}
	if pc.FormatName != "lime" || len(pc.Extents()) != 2 {
		t.Fatalf("unexpected container: format=%q extents=%d", pc.FormatName, len(pc.Extents()))
	}

	got1 := make([]byte, 29)
	if _, err := pc.ReadAt(got1, 0x1000+64); err != nil {
		t.Fatalf("ReadAt seg1: %v", err)
	}
	if string(got1) != "LIME_SEG1_LINUX_KERNEL_MARKER" {
		t.Fatalf("seg1 mismatch: %q", string(got1))
	}

	// Gap between 0x2000..0x7FFF must read as zero bytes.
	gap := make([]byte, 32)
	for i := range gap {
		gap[i] = 0xAA
	}
	if _, err := pc.ReadAt(gap, 0x4000); err != nil {
		t.Fatalf("ReadAt gap: %v", err)
	}
	for i, b := range gap {
		if b != 0 {
			t.Fatalf("gap byte %d = 0x%02x, want 0", i, b)
		}
	}

	got2 := make([]byte, 25)
	if _, err := pc.ReadAt(got2, 0x8000+128); err != nil {
		t.Fatalf("ReadAt seg2: %v", err)
	}
	if string(got2) != "LIME_SEG2_IMPLANT_PAYLOAD" {
		t.Fatalf("seg2 mismatch: %q", string(got2))
	}
}

func TestOpenCrashDump64_PhysicalRuns(t *testing.T) {
	hdr := make([]byte, dump64HeaderSize)
	copy(hdr[0:8], "PAGEDU64")
	// 2 runs: BasePage=1 (0x1000) Count=1, BasePage=5 (0x5000) Count=2
	binary.LittleEndian.PutUint32(hdr[dump64PhysDescOff:dump64PhysDescOff+4], 2)
	binary.LittleEndian.PutUint64(hdr[dump64PhysDescOff+8:dump64PhysDescOff+16], 3)
	binary.LittleEndian.PutUint64(hdr[dump64PhysDescOff+16:dump64PhysDescOff+24], 1)
	binary.LittleEndian.PutUint64(hdr[dump64PhysDescOff+24:dump64PhysDescOff+32], 1)
	binary.LittleEndian.PutUint64(hdr[dump64PhysDescOff+32:dump64PhysDescOff+40], 5)
	binary.LittleEndian.PutUint64(hdr[dump64PhysDescOff+40:dump64PhysDescOff+48], 2)

	pages := make([]byte, 3*dump64PageSize)
	copy(pages[0+100:], "CRASH_RUN1_DATA")
	copy(pages[dump64PageSize+200:], "CRASH_RUN2_DATA")

	raw := append(hdr, pages...)
	pc, err := OpenPhysicalView(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || pc == nil {
		t.Fatalf("OpenPhysicalView(PAGEDU64) failed: pc=%v err=%v", pc, err)
	}
	if pc.FormatName != "windows_crashdump64" || len(pc.Segments) != 2 {
		t.Fatalf("unexpected crashdump64 container: %+v", pc)
	}
	buf := make([]byte, 15)
	if _, err := pc.ReadAt(buf, 0x5000+200); err != nil {
		t.Fatalf("ReadAt run2: %v", err)
	}
	if string(buf) != "CRASH_RUN2_DATA" {
		t.Fatalf("run2 = %q, want CRASH_RUN2_DATA", string(buf))
	}
}

func TestOpenELFCore_PTLoadSegments(t *testing.T) {
	raw := make([]byte, 16384)
	copy(raw[0:4], []byte{0x7F, 'E', 'L', 'F'})
	raw[4] = 2                                   // ELFCLASS64
	raw[5] = 1                                   // ELFDATA2LSB
	binary.LittleEndian.PutUint16(raw[16:18], 4) // ET_CORE
	binary.LittleEndian.PutUint64(raw[32:40], 64)
	binary.LittleEndian.PutUint16(raw[54:56], 56)
	binary.LittleEndian.PutUint16(raw[56:58], 1)

	// PT_LOAD at phdr offset 64: file offset 4096, paddr 0x20000, filesz 4096
	binary.LittleEndian.PutUint32(raw[64:68], 1) // PT_LOAD
	binary.LittleEndian.PutUint64(raw[64+8:64+16], 4096)
	binary.LittleEndian.PutUint64(raw[64+16:64+24], 0xFFFF888000020000)
	binary.LittleEndian.PutUint64(raw[64+24:64+32], 0x20000)
	binary.LittleEndian.PutUint64(raw[64+32:64+40], 4096)
	copy(raw[4096+32:], "ELFCORE_KERNEL_BANNER")

	pc, err := OpenPhysicalView(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || pc == nil {
		t.Fatalf("OpenPhysicalView(ELFCore) failed: pc=%v err=%v", pc, err)
	}
	if pc.FormatName != "elf64_core" {
		t.Fatalf("format = %q", pc.FormatName)
	}
	out := make([]byte, 21)
	if _, err := pc.ReadAt(out, 0x20000+32); err != nil {
		t.Fatalf("ReadAt elfcore: %v", err)
	}
	if string(out) != "ELFCORE_KERNEL_BANNER" {
		t.Fatalf("elfcore payload = %q", string(out))
	}
}
