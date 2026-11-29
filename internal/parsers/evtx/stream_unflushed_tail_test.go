package evtx_test

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	rawevtx "tracefall/internal/evtx"
	"tracefall/internal/evtx/evtxgen"
	"tracefall/internal/parsers"
	parser "tracefall/internal/parsers/evtx"
)

// TestStreamRecoversLiveUnflushedFinalChunkTail simulates a live-acquired EVTX
// file where Windows flushed the active final chunk's header before flushing
// the last dirty 4 KiB page(s), leaving the final record truncated into zeros
// with a mismatched records CRC and only zero preallocated chunks following.
func TestStreamRecoversLiveUnflushedFinalChunkTail(t *testing.T) {
	e1 := ev("Security", "Microsoft-Windows-Security-Auditing", 4624, map[string]string{"TargetUserName": "alice"})
	e1.RecordID = 1
	e2 := ev("Security", "Microsoft-Windows-Security-Auditing", 4624, map[string]string{"TargetUserName": "bob"})
	e2.RecordID = 2

	path := writeLog(t, []evtxgen.Event{e1, e2})
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	chunk := data[4096 : 4096+65536]
	rec1Size := int(binary.LittleEndian.Uint32(chunk[512+4 : 512+8]))
	rec2Off := 512 + rec1Size
	freeSpace := int(binary.LittleEndian.Uint32(chunk[48:52]))
	if rec2Off+28 > freeSpace {
		t.Fatalf("unexpected fixture layout: rec2Off=%d freeSpace=%d", rec2Off, freeSpace)
	}

	// Simulate an unflushed page boundary mid-way through record 2: keep the
	// record header (signature + size) intact, zero the second half of record 2
	// (including its trailing length field) through freeSpace, and leave the
	// chunk header CRC intact while the records CRC no longer matches.
	zeroFrom := rec2Off + 24
	clear(chunk[zeroFrom:freeSpace])

	// Append one zero-filled preallocated trailing chunk (normal on Windows).
	data = append(data, make([]byte, 65536)...)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	var got int
	cov, err := parser.New().ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		got += len(b.Events)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream rejected live unflushed tail: %v (cov=%+v)", err, cov)
	}
	if got != 1 || cov == nil || cov.RecordsRead != 1 || cov.Mapped != 1 || cov.RecordsFailed != 1 || cov.ChunksFailed != 0 {
		t.Fatalf("unexpected recovery coverage: got=%d cov=%+v", got, cov)
	}
	if cov.TruncatedTail == nil {
		t.Fatalf("expected TruncatedTail claim, got nil (cov=%+v)", cov)
	}
	wantStart := int64(4096 + rec2Off)
	wantUnread := int64(freeSpace - rec2Off)
	if cov.TruncatedTail.Records != 1 || cov.TruncatedTail.StartOffset != wantStart || cov.TruncatedTail.BytesUnread != wantUnread {
		t.Fatalf("TruncatedTail = %+v, want {Records:1 StartOffset:%d BytesUnread:%d}", *cov.TruncatedTail, wantStart, wantUnread)
	}
}

// TestStreamRejectsUnflushedTailFollowedByActiveChunk proves that an unflushed
// zero-tail inside a non-final chunk (when a later active chunk holds records)
// is still treated as mid-file corruption rather than a truncated tail.
func TestStreamRejectsUnflushedTailFollowedByActiveChunk(t *testing.T) {
	e1 := ev("Security", "Microsoft-Windows-Security-Auditing", 4624, map[string]string{"TargetUserName": "alice"})
	e1.RecordID = 1
	e2 := ev("Security", "Microsoft-Windows-Security-Auditing", 4624, map[string]string{"TargetUserName": "bob"})
	e2.RecordID = 2
	e3 := ev("Security", "Microsoft-Windows-Security-Auditing", 4624, map[string]string{"TargetUserName": "carol"})
	e3.RecordID = 3

	path := writeLog(t, []evtxgen.Event{e1, e2})
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	chunk := data[4096 : 4096+65536]
	rec1Size := int(binary.LittleEndian.Uint32(chunk[512+4 : 512+8]))
	rec2Off := 512 + rec1Size
	freeSpace := int(binary.LittleEndian.Uint32(chunk[48:52]))
	clear(chunk[rec2Off+24 : freeSpace])

	// Append a second active chunk after the damaged chunk.
	second := evtxgen.Build([]evtxgen.Event{e3})
	data = append(data, second[4096:]...)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	cov, err := parser.New().ParseStream(context.Background(), path, parsers.ParseContext{}, func(parsers.ParseResult) error { return nil })
	if !errors.Is(err, rawevtx.ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt for mid-file damaged chunk, got err=%v cov=%+v", err, cov)
	}
	if cov != nil && cov.TruncatedTail != nil {
		t.Fatalf("mid-file damage must not claim TruncatedTail: %+v", cov.TruncatedTail)
	}
}
