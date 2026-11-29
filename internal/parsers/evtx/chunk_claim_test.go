package evtx_test

// Chunk-claim tests at the parser boundary -- the level the product import
// path actually calls.
//
// internal/parsers/evtx.Parse is the compatibility whole-result API and uses
// the reader's header-claimed chunk count. ParseStream is what
// internal/ingest.ParseFileStream (and therefore ImportEvidence) calls for
// EVTX: it sets Limits.Strict, so every physically available chunk is read,
// zero-filled preallocated slots are noted, and a damaged chunk makes the
// parse fail instead of certifying a partial read as complete.
//
// These tests pin that difference, and the fail-closed behaviour on a damaged
// chunk that lies past the header's declared count.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	rawevtx "tracefall/internal/evtx"
	"tracefall/internal/evtx/evtxgen"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
	parser "tracefall/internal/parsers/evtx"
)

// claimedChunkLog builds a log of one-record chunks with the given ids and
// rewrites the file header so it declares only `claimed` chunks, with the
// stale next-record id a lagging metadata flush leaves behind (as seen in a
// real case, redacted). Chunk headers and CRCs are made self-consistent.
func writeRawLog(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "Claim.evtx")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func claimedChunkLog(t *testing.T, ids []uint64, claimed int) []byte {
	t.Helper()
	var chunks [][]byte
	for _, id := range ids {
		e := ev("Security", "Microsoft-Windows-Security-Auditing", 4624, map[string]string{"TargetUserName": "jdoe"})
		e.RecordID = id
		e.Timestamp = eventTime.Add(time.Duration(id) * time.Second)
		one := evtxgen.Build([]evtxgen.Event{e})
		c := append([]byte(nil), one[4096:]...)
		binary.LittleEndian.PutUint64(c[8:16], id)
		binary.LittleEndian.PutUint64(c[16:24], id)
		binary.LittleEndian.PutUint64(c[24:32], id)
		binary.LittleEndian.PutUint64(c[32:40], id)
		sum := crc32.Update(0, crc32.IEEETable, c[0:120])
		sum = crc32.Update(sum, crc32.IEEETable, c[128:512])
		binary.LittleEndian.PutUint32(c[124:128], sum)
		chunks = append(chunks, c)
	}

	out := make([]byte, 4096)
	copy(out[0:8], "ElfFile\x00")
	binary.LittleEndian.PutUint64(out[8:16], 0)
	binary.LittleEndian.PutUint64(out[16:24], uint64(claimed-1))
	binary.LittleEndian.PutUint64(out[24:32], ids[claimed-1])
	binary.LittleEndian.PutUint32(out[32:36], 128)
	binary.LittleEndian.PutUint16(out[36:38], 1)
	binary.LittleEndian.PutUint16(out[38:40], 3)
	binary.LittleEndian.PutUint16(out[40:42], 4096)
	binary.LittleEndian.PutUint32(out[42:46], uint32(claimed))
	binary.LittleEndian.PutUint32(out[120:124], 1) // dirty
	binary.LittleEndian.PutUint32(out[124:128], crc32.ChecksumIEEE(out[0:120]))
	for _, c := range chunks {
		out = append(out, c...)
	}
	return out
}

// The product path reads the records past the header claim; the compatibility
// API stops at the claim. The coverage counters make the difference visible.
func TestParseStream_ReadsRecordsInChunksPastHeaderClaim(t *testing.T) {
	path := writeRawLog(t, claimedChunkLog(t, []uint64{1, 2, 3, 4}, 2))

	// Compatibility whole-result API: header-declared chunks only.
	compat, err := parser.New().Parse(path)
	if err != nil {
		t.Fatalf("compat Parse: %v", err)
	}
	if compat.Coverage == nil || compat.Coverage.RecordsRead != 2 {
		t.Fatalf("compat coverage = %+v, want records_read=2 (only the declared chunks)", compat.Coverage)
	}
	if len(compat.Events) != 2 {
		t.Fatalf("compat events = %d, want 2", len(compat.Events))
	}
	gotCompat := []string{compat.Events[0].Extra["evtx_record_id"], compat.Events[1].Extra["evtx_record_id"]}
	if want := []string{"1", "2"}; !reflect.DeepEqual(gotCompat, want) {
		t.Fatalf("compat path emitted records %v, want %v (it must not read past the header claim)", gotCompat, want)
	}

	// Product/streaming API: every physical chunk.
	var refs []string
	cov, err := parser.New().ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		for i := range b.Events {
			refs = append(refs, b.Events[i].SourceReference)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if cov == nil {
		t.Fatal("ParseStream returned no coverage")
	}
	if cov.RecordsRead != 4 || cov.ChunksRead != 4 || cov.Mapped != 4 || cov.Unmapped != 0 {
		t.Errorf("stream coverage = %+v, want 4 records / 4 chunks / 4 mapped", cov)
	}
	if cov.ChunksFailed != 0 || cov.RecordsFailed != 0 || cov.LimitReached {
		t.Errorf("stream coverage reports failure: %+v", cov)
	}
	want := []string{"record:1", "record:2", "record:3", "record:4"}
	if !reflect.DeepEqual(refs, want) {
		t.Errorf("streamed records = %v, want %v", refs, want)
	}

	// The per-kind census counts every record the reader walked, which is how
	// a reader of Coverage can see that 4 records were read although the file
	// header declared 2 chunks.
	sum := 0
	for _, k := range cov.ByEvent {
		sum += k.Records
	}
	if sum != 4 {
		t.Errorf("coverage by_event records = %d, want 4", sum)
	}
}

// A damaged chunk past the header claim must fail the streaming import: the
// file cannot be certified complete. The compatibility API never sees it.
func TestParseStream_FailsClosedOnDamagedChunkPastHeaderClaim(t *testing.T) {
	data := claimedChunkLog(t, []uint64{1, 2, 3, 4}, 2)
	data[4096+3*65536+200] ^= 0xff // chunk header CRC covered region
	path := writeRawLog(t, data)

	var refs []string
	cov, err := parser.New().ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		for i := range b.Events {
			refs = append(refs, b.Events[i].SourceReference)
		}
		return nil
	})
	if !errors.Is(err, rawevtx.ErrCorrupt) {
		t.Fatalf("ParseStream error = %v, want ErrCorrupt (damaged chunk past the claim)", err)
	}
	if cov == nil || cov.ChunksFailed != 1 {
		t.Fatalf("coverage = %+v, want chunks_failed=1", cov)
	}
	// The failed stream reports what it read (3 good records) but must not
	// emit the damaged chunk's record as if it were complete.
	if cov.RecordsRead != 3 || cov.ChunksRead != 3 {
		t.Errorf("coverage = read %d / chunks %d, want 3/3", cov.RecordsRead, cov.ChunksRead)
	}
	for _, ref := range refs {
		if ref == "record:4" {
			t.Error("emitted the record from the damaged chunk past the header claim")
		}
	}

	// Compatibility mode succeeds and says nothing: this is why it is not the
	// product path.
	compat, err := parser.New().Parse(path)
	if err != nil {
		t.Fatalf("compat Parse: %v", err)
	}
	if len(compat.Events) != 2 || compat.Coverage.RecordsRead != 2 {
		t.Errorf("compat = %d events / read %d, want 2/2", len(compat.Events), compat.Coverage.RecordsRead)
	}
	if compat.Coverage.ChunksFailed != 0 {
		t.Errorf("compat coverage = %+v; it cannot see damage outside its claim", compat.Coverage)
	}
}

// Requirement: when the header count equals the physical chunk count, the two
// policies produce identical events and raw evidence (byte-identical output).
func TestParseStream_HeaderEqualToPhysicalIsByteIdentical(t *testing.T) {
	path := writeRawLog(t, claimedChunkLog(t, []uint64{1, 2, 3}, 3))

	compat, err := parser.New().Parse(path)
	if err != nil {
		t.Fatalf("compat Parse: %v", err)
	}
	var streamEvents []model.Event
	var streamRaw []model.RawEvidence
	if _, err := parser.New().ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		streamEvents = append(streamEvents, b.Events...)
		streamRaw = append(streamRaw, b.Raw...)
		return nil
	}); err != nil {
		t.Fatalf("ParseStream: %v", err)
	}

	compatJSON, err := json.Marshal(compat.Events)
	if err != nil {
		t.Fatal(err)
	}
	streamJSON, err := json.Marshal(streamEvents)
	if err != nil {
		t.Fatal(err)
	}
	if string(compatJSON) != string(streamJSON) {
		t.Errorf("events differ between policies on a fully declared file:\ncompat %s\nstream %s", compatJSON, streamJSON)
	}
	if len(compat.Raw) != len(streamRaw) {
		t.Fatalf("raw rows = %d compat / %d stream", len(compat.Raw), len(streamRaw))
	}
	for i := range compat.Raw {
		if compat.Raw[i] != streamRaw[i] {
			t.Errorf("raw record %d differs between policies", i)
		}
	}
}
