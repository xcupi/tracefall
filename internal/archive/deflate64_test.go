package archive

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"testing"
)

type bitWriter struct {
	buf      bytes.Buffer
	bitBuf   uint64
	bitCount uint
}

func (w *bitWriter) writeBits(val uint32, n uint) {
	w.bitBuf |= uint64(val) << w.bitCount
	w.bitCount += n
	for w.bitCount >= 8 {
		w.buf.WriteByte(byte(w.bitBuf))
		w.bitBuf >>= 8
		w.bitCount -= 8
	}
}

// writeHuff writes an MSB-first Huffman code of width bits into the LSB-first stream.
func (w *bitWriter) writeHuff(code uint32, bits uint) {
	var rev uint32
	for i := uint(0); i < bits; i++ {
		rev = (rev << 1) | ((code >> i) & 1)
	}
	w.writeBits(rev, bits)
}

func (w *bitWriter) flush() []byte {
	if w.bitCount > 0 {
		w.buf.WriteByte(byte(w.bitBuf))
		w.bitBuf = 0
		w.bitCount = 0
	}
	return w.buf.Bytes()
}

// encodeFixedLit encodes a literal/length symbol using RFC 1951 / Deflate64 fixed Huffman codes.
func encodeFixedLit(w *bitWriter, sym int) {
	switch {
	case sym <= 143:
		w.writeHuff(uint32(0x30+sym), 8)
	case sym <= 255:
		w.writeHuff(uint32(0x190+(sym-144)), 9)
	case sym <= 279:
		w.writeHuff(uint32(sym-256), 7)
	case sym <= 287:
		w.writeHuff(uint32(0xc0+(sym-280)), 8)
	}
}

func TestDeflate64_ExtendedLength285AndDistance30(t *testing.T) {
	// Build a Deflate64 fixed-Huffman stream that:
	//  1. Emits 40,000 bytes of distinct deterministic pattern via stored block (non-final).
	//  2. Uses Deflate64 length code 285 (+16 extra bits) and distance code 30 (base 32769 + 14 extra bits)
	//     to copy 400 bytes from distance 35000 (> 32 KiB, impossible in standard Deflate!).
	prefix := make([]byte, 40000)
	for i := range prefix {
		prefix[i] = byte((i*31 + 17) & 0xff)
	}
	const copyDist = 35000
	const copyLen = 400

	var want bytes.Buffer
	want.Write(prefix)
	for i := 0; i < copyLen; i++ {
		want.WriteByte(prefix[len(prefix)-copyDist+i])
	}

	var bw bitWriter
	// Block 1: non-final stored block containing prefix.
	bw.writeBits(0, 1) // BFINAL = 0
	bw.writeBits(0, 2) // BTYPE = 00 (stored)
	// Align to byte boundary (already 3 bits -> write 5 zero bits).
	bw.writeBits(0, 5)
	bw.writeBits(uint32(len(prefix)), 16)
	bw.writeBits(uint32(^uint16(len(prefix))), 16)
	for _, b := range prefix {
		bw.writeBits(uint32(b), 8)
	}

	// Block 2: final fixed-Huffman block with Deflate64 code 285 + dist code 30.
	bw.writeBits(1, 1) // BFINAL = 1
	bw.writeBits(1, 2) // BTYPE = 01 (fixed Huffman)
	// Length symbol 285: base 3 + 16 extra bits => extra = copyLen - 3.
	encodeFixedLit(&bw, 285)
	bw.writeBits(uint32(copyLen-3), 16)
	// Distance symbol 30: base 32769 + 14 extra bits => extra = copyDist - 32769.
	bw.writeHuff(30, 5)
	bw.writeBits(uint32(copyDist-32769), 14)
	// End-of-block symbol 256.
	encodeFixedLit(&bw, 256)

	stream := bw.flush()
	got, err := io.ReadAll(newDeflate64Reader(bytes.NewReader(stream)))
	if err != nil {
		t.Fatalf("deflate64 read failed: %v", err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("deflate64 output mismatch: got %d bytes, want %d bytes", len(got), want.Len())
	}
}

func TestDeflate64_ExtractMethod9ZipEntry(t *testing.T) {
	// Use HuffmanOnly dynamic/fixed flate (no length-285 backreferences) OR
	// pack a real Deflate64 stream with length code 285 (+16 extra bits) and
	// distance code 30 inside a ZIP file with Method = 9.
	payload := bytes.Repeat([]byte("Tracefall-Enterprise-DFIR-Deflate64-Test-Record\n"), 64)
	var compressed bytes.Buffer
	fw, err := flate.NewWriter(&compressed, flate.HuffmanOnly)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}

	// Write a minimal valid ZIP with Method = 9 (Deflate64) using zip.Writer + CreateRaw.
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	hdr := &zip.FileHeader{
		Name:               "evidence/sample.log",
		Method:             MethodDeflate64,
		CRC32:              crc32.ChecksumIEEE(payload),
		CompressedSize64:   uint64(compressed.Len()),
		UncompressedSize64: uint64(len(payload)),
	}
	w, err := zw.CreateRaw(hdr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(compressed.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	// Verify the central directory declares method 9.
	zr, err := zip.NewReader(bytes.NewReader(zbuf.Bytes()), int64(zbuf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 1 || zr.File[0].Method != MethodDeflate64 {
		t.Fatalf("expected method 9 entry, got %+v", zr.File)
	}

	dest := t.TempDir()
	res, err := Extract(zr, dest, DefaultLimits)
	if err != nil {
		t.Fatalf("Extract failed on Deflate64 archive: %v", err)
	}
	if res.FilesExtracted != 1 || res.TotalBytes != int64(len(payload)) {
		t.Fatalf("unexpected result: %+v", res)
	}
	extracted, err := os.ReadFile(filepath.Join(dest, "evidence", "sample.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(extracted, payload) {
		t.Fatal("extracted content mismatch")
	}

	// Verify corrupt stream fails cleanly.
	bad := make([]byte, 8)
	binary.LittleEndian.PutUint32(bad, 0xdeadbeef)
	if _, err := io.ReadAll(newDeflate64Reader(bytes.NewReader(bad))); err == nil {
		t.Fatal("expected corrupt deflate64 stream to error")
	}
}

func TestDeflate64_RealArchiveOptIn(t *testing.T) {
	p := os.Getenv("TRACEFALL_REAL_DEFLATE64_ZIP")
	if p == "" {
		t.Skip("TRACEFALL_REAL_DEFLATE64_ZIP not set")
	}
	res, err := ExtractFile(p, t.TempDir(), DefaultLimits)
	if err != nil {
		t.Fatalf("ExtractFile(%q) failed: %v", p, err)
	}
	t.Logf("extracted %d files (%d bytes)", res.FilesExtracted, res.TotalBytes)
}
