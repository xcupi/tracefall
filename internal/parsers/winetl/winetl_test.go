package winetl

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
)

func putWindowsGUID(dst []byte, d1 uint32, d2, d3 uint16, tail [8]byte) {
	binary.LittleEndian.PutUint32(dst[0:4], d1)
	binary.LittleEndian.PutUint16(dst[4:6], d2)
	binary.LittleEndian.PutUint16(dst[6:8], d3)
	copy(dst[8:16], tail[:])
}

func toFiletime(t time.Time) uint64 {
	return uint64(t.UTC().UnixNano()/100 + filetimeEpoch)
}

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	if !p.Detect(`Windows\System32\LogFiles\WMI\NetTrace.etl`) {
		t.Fatal("expected Detect true for .etl")
	}
	if p.Detect(`Windows\System32\winevt\Logs\Security.evtx`) {
		t.Fatal("expected Detect false for .evtx")
	}
	if p.ConfirmContent([]byte("plain text not an etl file at all")) {
		t.Fatal("expected ConfirmContent false for plain text")
	}
}

func TestParseETLBuffers(t *testing.T) {
	const bufSize = 4096
	fileData := make([]byte, bufSize*2)

	// Buffer 0: _WMI_BUFFER_HEADER + logfile header system record (skipped) + 1 modern EVENT_HEADER
	b0 := fileData[0:bufSize]
	binary.LittleEndian.PutUint32(b0[0:4], bufSize)
	// Record 0 at offset 72: logfile header (0xC002, 40 bytes)
	pos := wmiBufHdrSize
	binary.LittleEndian.PutUint16(b0[pos:pos+2], 40)
	binary.LittleEndian.PutUint16(b0[pos+2:pos+4], 0xc002)
	pos += 40

	// Record 1 at offset 112: modern EVENT_HEADER (0xC011, 88 bytes) from Microsoft-Windows-Kernel-Process
	ts1 := time.Date(2026, 4, 15, 10, 20, 30, 0, time.UTC)
	binary.LittleEndian.PutUint16(b0[pos:pos+2], 88)
	binary.LittleEndian.PutUint16(b0[pos+2:pos+4], 0xc011)
	binary.LittleEndian.PutUint32(b0[pos+8:pos+12], 4444)  // TID
	binary.LittleEndian.PutUint32(b0[pos+12:pos+16], 1234) // PID
	binary.LittleEndian.PutUint64(b0[pos+16:pos+24], toFiletime(ts1))
	// 22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716
	putWindowsGUID(b0[pos+24:pos+40], 0x22fb2cd6, 0x0e7b, 0x422b, [8]byte{0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16})
	binary.LittleEndian.PutUint16(b0[pos+40:pos+42], 1) // EventID 1 (ProcessStart)
	b0[pos+44] = 4                                      // Level Info
	b0[pos+45] = 1                                      // Opcode Start
	pos += 88
	binary.LittleEndian.PutUint32(b0[48:52], uint32(pos))

	// Buffer 1: classic EVENT_TRACE_HEADER (0xC001, 56 bytes) from Microsoft-Windows-PowerShell
	b1 := fileData[bufSize : bufSize*2]
	binary.LittleEndian.PutUint32(b1[0:4], bufSize)
	pos1 := wmiBufHdrSize
	ts2 := time.Date(2026, 4, 15, 10, 21, 0, 0, time.UTC)
	binary.LittleEndian.PutUint16(b1[pos1:pos1+2], 56)
	binary.LittleEndian.PutUint16(b1[pos1+2:pos1+4], 0xc001)
	binary.LittleEndian.PutUint16(b1[pos1+4:pos1+6], 1)
	b1[pos1+6] = 2 // Opcode
	b1[pos1+7] = 4 // Level
	binary.LittleEndian.PutUint32(b1[pos1+8:pos1+12], 5555)
	binary.LittleEndian.PutUint32(b1[pos1+12:pos1+16], 2048)
	binary.LittleEndian.PutUint64(b1[pos1+16:pos1+24], toFiletime(ts2))
	// a0c1853b-5c40-4b15-8766-3cf1c58f985a
	putWindowsGUID(b1[pos1+24:pos1+40], 0xa0c1853b, 0x5c40, 0x4b15, [8]byte{0x87, 0x66, 0x3c, 0xf1, 0xc5, 0x8f, 0x98, 0x5a})
	pos1 += 56
	binary.LittleEndian.PutUint32(b1[48:52], uint32(pos1))

	dir := t.TempDir()
	fp := filepath.Join(dir, "trace.etl")
	if err := os.WriteFile(fp, fileData, 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	if !p.ConfirmContent(fileData[:128]) {
		t.Fatal("expected ConfirmContent true for valid synthetic ETL")
	}

	res, err := p.Parse(fp)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(res.Events) != 2 || len(res.Raw) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}

	ev0 := res.Events[0]
	if ev0.EventType != model.EventETWRecord || ev0.Provider != "Microsoft-Windows-Kernel-Process" || ev0.EventID != 1 || ev0.PID != 1234 {
		t.Fatalf("unexpected ev0: %+v", ev0)
	}
	if !ev0.Timestamp.Equal(ts1) {
		t.Fatalf("ev0 timestamp = %v, want %v", ev0.Timestamp, ts1)
	}

	ev1 := res.Events[1]
	if ev1.Provider != "Microsoft-Windows-PowerShell" || ev1.PID != 2048 || !ev1.Timestamp.Equal(ts2) {
		t.Fatalf("unexpected ev1: %+v", ev1)
	}
}
