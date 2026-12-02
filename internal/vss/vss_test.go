package vss

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/ntfsvol"
)

func TestVSS_ReconstructHistoricalNTFSFromSnapshot(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "testdata", "images", "gpt.dd.gz"))
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := io.ReadAll(gz)
	gz.Close()
	if err != nil {
		t.Fatal(err)
	}
	origNTFS := append([]byte(nil), disk[2048*512:(2048+49152)*512]...)

	// Open the original NTFS volume and pick a non-empty regular file to tamper on the live image.
	nvOrig, err := ntfsvol.Open(bytes.NewReader(origNTFS), int64(len(origNTFS)))
	if err != nil {
		t.Fatal(err)
	}
	var targetPath string
	var targetRec uint64
	var origContent []byte
	if _, err := nvOrig.Walk(func(fi ntfsvol.File) error {
		if targetPath == "" && fi.InUse && !fi.IsDir && fi.Size >= 4 && fi.Size <= 65536 && fi.Path != "/$MFT" && !bytes.HasPrefix([]byte(fi.Path), []byte("/$")) {
			sr, err := nvOrig.OpenStream(fi.Record, "")
			if err != nil {
				return nil
			}
			n := fi.Size
			if n > 256 {
				n = 256
			}
			buf := make([]byte, n)
			if _, err := sr.ReadAt(buf, 0); err == nil && bytes.Index(origNTFS, buf) >= 0 {
				targetPath = fi.Path
				targetRec = fi.Record
				origContent = buf
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if targetPath == "" {
		t.Fatal("could not find sample file in NTFS fixture")
	}

	// Find where origContent lives in origNTFS so we can overwrite that 16 KiB block on the live volume
	// and preserve the original 16 KiB block inside a VSS CoW store!
	contentOff := bytes.Index(origNTFS, origContent)
	if contentOff < 0 {
		t.Fatalf("could not locate bytes of %s in raw volume", targetPath)
	}
	blkStart := (int64(contentOff) / BlockSize) * BlockSize
	savedBlock := append([]byte(nil), origNTFS[blkStart:blkStart+BlockSize]...)

	// Build a live volume image = origNTFS + 3 VSS blocks (catalog + block list + CoW data block).
	volLen := int64(len(origNTFS))
	catalogOff := volLen
	blockListOff := catalogOff + BlockSize
	cowDataOff := blockListOff + BlockSize
	liveVol := make([]byte, cowDataOff+BlockSize)
	copy(liveVol, origNTFS)

	// Overwrite target file bytes on the live volume (simulating attacker wiping/modifying evidence).
	wiped := bytes.Repeat([]byte{'X'}, len(origContent))
	copy(liveVol[contentOff:contentOff+len(origContent)], wiped)

	// Confirm the live volume now reads wiped bytes.
	nvLive, err := ntfsvol.Open(bytes.NewReader(liveVol), volLen)
	if err != nil {
		t.Fatal(err)
	}
	liveSR, err := nvLive.OpenStream(targetRec, "")
	if err != nil {
		t.Fatal(err)
	}
	liveRead := make([]byte, len(origContent))
	if _, err := liveSR.ReadAt(liveRead, 0); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(liveRead, origContent) {
		t.Fatalf("expected tampered bytes on live volume, still matched original")
	}

	// Write VSS Volume Header at 0x1E00.
	hdr := liveVol[HeaderOffset : HeaderOffset+512]
	copy(hdr[0:16], vssIdentifier)
	binary.LittleEndian.PutUint32(hdr[16:20], 1)
	binary.LittleEndian.PutUint32(hdr[20:24], recordTypeVolumeHeader)
	binary.LittleEndian.PutUint64(hdr[24:32], uint64(HeaderOffset))
	binary.LittleEndian.PutUint64(hdr[40:48], uint64(catalogOff))
	copy(hdr[56:72], []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})

	// Write VSS Catalog Block at catalogOff.
	cat := liveVol[catalogOff : catalogOff+BlockSize]
	copy(cat[0:16], vssIdentifier)
	binary.LittleEndian.PutUint32(cat[16:20], 1)
	binary.LittleEndian.PutUint32(cat[20:24], recordTypeCatalogBlock)
	binary.LittleEndian.PutUint64(cat[24:32], uint64(catalogOff))

	storeGUID := []byte{0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xA, 0xB, 0xC}
	// Entry 0 (type 2: store descriptor) at offset 128
	e0 := cat[128:256]
	binary.LittleEndian.PutUint64(e0[0:8], catalogEntryStoreDesc)
	binary.LittleEndian.PutUint64(e0[8:16], uint64(volLen))
	copy(e0[16:32], storeGUID)
	binary.LittleEndian.PutUint64(e0[32:40], 1)
	binary.LittleEndian.PutUint64(e0[48:56], 134222400000000000) // 2026-05-01 UTC

	// Entry 1 (type 3: store block header) at offset 256
	e1 := cat[256:384]
	binary.LittleEndian.PutUint64(e1[0:8], catalogEntryStoreHeader)
	binary.LittleEndian.PutUint64(e1[8:16], uint64(blockListOff))
	copy(e1[16:32], storeGUID)
	binary.LittleEndian.PutUint64(e1[64:72], uint64(BlockSize))

	// Write Store Block List at blockListOff mapping blkStart -> cowDataOff.
	bl := liveVol[blockListOff : blockListOff+BlockSize]
	copy(bl[0:16], vssIdentifier)
	binary.LittleEndian.PutUint32(bl[16:20], 1)
	binary.LittleEndian.PutUint32(bl[20:24], recordTypeStoreBlockList)
	binary.LittleEndian.PutUint64(bl[24:32], uint64(blockListOff))
	d0 := bl[128:160]
	binary.LittleEndian.PutUint64(d0[0:8], uint64(blkStart))
	binary.LittleEndian.PutUint64(d0[16:24], uint64(cowDataOff))
	binary.LittleEndian.PutUint32(d0[24:28], 0)

	// Write original saved 16 KiB block into CoW data slot.
	copy(liveVol[cowDataOff:cowDataOff+BlockSize], savedBlock)

	// Open VSS store, reconstruct snapshot 0, open NTFS inside snapshot, and verify pre-wipe content!
	st, err := Open(bytes.NewReader(liveVol), int64(len(liveVol)))
	if err != nil {
		t.Fatalf("vss.Open: %v", err)
	}
	if len(st.Snapshots) != 1 {
		t.Fatalf("want 1 snapshot, got %d", len(st.Snapshots))
	}
	if st.Snapshots[0].BlocksMapped != 1 {
		t.Fatalf("want 1 mapped CoW block, got %d", st.Snapshots[0].BlocksMapped)
	}
	sr, err := st.OpenSnapshot(0)
	if err != nil {
		t.Fatalf("OpenSnapshot: %v", err)
	}
	nvSnap, err := ntfsvol.Open(sr, sr.Size())
	if err != nil {
		t.Fatalf("ntfsvol.Open on VSS snapshot: %v", err)
	}
	snapStream, err := nvSnap.OpenStream(targetRec, "")
	if err != nil {
		t.Fatalf("OpenStream on VSS snapshot: %v", err)
	}
	recovered := make([]byte, len(origContent))
	if _, err := snapStream.ReadAt(recovered, 0); err != nil {
		t.Fatalf("ReadAt on VSS snapshot: %v", err)
	}
	if !bytes.Equal(recovered, origContent) {
		t.Fatalf("VSS snapshot did not recover original pre-wipe bytes of %s!", targetPath)
	}
}

func TestVSS_NoVSSReturnsErrNoVSS(t *testing.T) {
	empty := make([]byte, 0x4000)
	if _, err := Open(bytes.NewReader(empty), int64(len(empty))); err != ErrNoVSS {
		t.Fatalf("want ErrNoVSS, got %v", err)
	}
}
