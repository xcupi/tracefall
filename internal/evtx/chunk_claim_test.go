package evtx_test

// Chunk-claim policy tests.
//
// A real .evtx file can carry valid chunks past the chunk count its file
// header declares: Windows flushes the header metadata less often than the
// chunk data, so an uncleanly stopped or live-acquired log leaves the header
// describing an earlier state (dirty flag set, next record id lagging even
// the last declared chunk). Files from a real case (redacted) are exactly
// that shape, and the records past the claim are the newest records,
// continuing the record-id sequence with valid chunk and records CRCs.
//
// Two policies exist in internal/evtx and this file pins both:
//
//   - Limits{Strict: true} (the import/product path): every physically
//     available chunk, zero-filled preallocated slots counted and skipped,
//     any damaged chunk counted as failed so the caller cannot certify a
//     partial read as complete.
//   - Limits{} (compatibility whole-result API): only the header-declared
//     chunks; chunks past the claim are not visited and nothing in Stats
//     mentions them.
//
// The compatibility policy is deliberately preserved for historical callers.
// The product import path never uses it: internal/parsers/evtx.ParseStream
// sets Strict, and cmd/tracefall/parse-worker only streams EVTX.

import (
	"encoding/binary"
	"hash/crc32"
	"reflect"
	"testing"
	"time"

	"tracefall/internal/evtx"
	"tracefall/internal/evtx/evtxgen"
)

// claimFixture builds a log whose physical chunks each hold exactly one
// record with the given id, then rewrites the 4096-byte file header the way a
// lagging metadata flush leaves it: the declared chunk count, last chunk
// number and next record id describe an earlier state than the bytes on disk.
// Chunk headers are made self-consistent (record number == record id) and
// both CRCs are recomputed, so the fixture differs from a real log only in
// ways the reader is entitled to ignore.
func claimFixture(t *testing.T, ids []uint64, claimed, zeroSlots int) []byte {
	t.Helper()
	if claimed < 1 || claimed > len(ids) {
		t.Fatalf("fixture: claimed %d outside 1..%d", claimed, len(ids))
	}

	var chunks [][]byte
	for _, id := range ids {
		e := logon4624()
		e.RecordID = id
		e.Timestamp = baseTime.Add(time.Duration(id) * time.Second)
		e.Data["TargetUserName"] = "claim-user"
		one := evtxgen.Build([]evtxgen.Event{e})
		c := append([]byte(nil), one[4096:]...)
		// The single-record fixture numbers its chunk 1..1; make the chunk
		// header carry the same sequential id a real chunk does.
		binary.LittleEndian.PutUint64(c[8:16], id)
		binary.LittleEndian.PutUint64(c[16:24], id)
		binary.LittleEndian.PutUint64(c[24:32], id)
		binary.LittleEndian.PutUint64(c[32:40], id)
		fixClaimChunkCRC(c)
		chunks = append(chunks, c)
	}

	out := make([]byte, 4096)
	copy(out[0:8], "ElfFile\x00")
	binary.LittleEndian.PutUint64(out[8:16], 0)                  // first chunk number
	binary.LittleEndian.PutUint64(out[16:24], uint64(claimed-1)) // last chunk number: stale claim
	binary.LittleEndian.PutUint64(out[24:32], ids[claimed-1])    // next record id: lags the data
	binary.LittleEndian.PutUint32(out[32:36], 128)               // header size
	binary.LittleEndian.PutUint16(out[36:38], 1)                 // minor version
	binary.LittleEndian.PutUint16(out[38:40], 3)                 // major version
	binary.LittleEndian.PutUint16(out[40:42], 4096)              // header block size
	binary.LittleEndian.PutUint32(out[42:46], uint32(claimed))   // declared chunk count
	binary.LittleEndian.PutUint32(out[120:124], 1)               // dirty file flag
	binary.LittleEndian.PutUint32(out[124:128], crc32.ChecksumIEEE(out[0:120]))

	for _, c := range chunks {
		out = append(out, c...)
	}
	for i := 0; i < zeroSlots; i++ {
		out = append(out, make([]byte, 65536)...)
	}
	return out
}

func fixClaimChunkCRC(c []byte) {
	sum := crc32.Update(0, crc32.IEEETable, c[0:120])
	sum = crc32.Update(sum, crc32.IEEETable, c[128:512])
	binary.LittleEndian.PutUint32(c[124:128], sum)
}

func walkIDs(t *testing.T, path string, lim evtx.Limits) ([]uint64, []evtx.Record, evtx.Stats) {
	t.Helper()
	f, err := evtx.Open(path, lim)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer f.Close()
	var ids []uint64
	var recs []evtx.Record
	stats, err := f.Walk(func(r evtx.Record) error {
		ids = append(ids, r.System.EventRecordID)
		recs = append(recs, r)
		return nil
	})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	return ids, recs, stats
}

// The compatibility API reads only the header-declared chunks and reports
// nothing about the rest; the strict import API reads every physical chunk.
// Pinning both is the point: the product path is the strict one.
func TestChunkClaim_StrictReadsPastHeaderClaimCompatibilityDoesNot(t *testing.T) {
	data := claimFixture(t, []uint64{1, 2, 3, 4}, 2, 0)
	path := writeLog(t, data)

	compatIDs, _, compatStats := walkIDs(t, path, evtx.Limits{})
	if want := []uint64{1, 2}; !reflect.DeepEqual(compatIDs, want) {
		t.Errorf("compatibility policy ids = %v, want %v (it must not read past the claim)", compatIDs, want)
	}
	if compatStats.ChunksRead != 2 || compatStats.RecordsRead != 2 {
		t.Errorf("compatibility stats = %+v, want 2 chunks / 2 records", compatStats)
	}
	if compatStats.Partial() || compatStats.LimitReached {
		t.Errorf("compatibility stats unexpectedly flag incompleteness: %+v (the policy is silent about the omitted tail)", compatStats)
	}

	strictIDs, strictRecs, strictStats := walkIDs(t, path, evtx.Limits{Strict: true})
	if want := []uint64{1, 2, 3, 4}; !reflect.DeepEqual(strictIDs, want) {
		t.Fatalf("strict ids = %v, want %v", strictIDs, want)
	}
	if strictStats.ChunksRead != 4 || strictStats.RecordsRead != 4 || strictStats.ChunksFailed != 0 || strictStats.RecordsFailed != 0 {
		t.Errorf("strict stats = %+v, want 4 chunks / 4 records / no failures", strictStats)
	}
	wantOffset := int64(4096) + 3*65536 + 512
	if got := strictRecs[3]; got.ChunkNumber != 3 || got.Offset != wantOffset {
		t.Errorf("tail record locator = chunk %d offset %d, want chunk 3 offset %d", got.ChunkNumber, got.Offset, wantOffset)
	}
}

// A chunk past the claim that fails its header CRC must be counted as failed
// in strict mode: the file cannot be certified complete. The compatibility
// mode never looks at it, so the same damage is invisible there. This is the
// fail-closed guarantee that makes "read the physical chunks" defensible.
func TestChunkClaim_StrictFailsClosedOnDamagedChunkPastHeaderClaim(t *testing.T) {
	data := claimFixture(t, []uint64{1, 2, 3, 4}, 2, 0)
	// Flip a byte the chunk header CRC covers (bytes 128..511) but that is
	// not itself parsed as a field the reader validates.
	data[4096+3*65536+200] ^= 0xff
	path := writeLog(t, data)

	strictIDs, _, strictStats := walkIDs(t, path, evtx.Limits{Strict: true})
	if want := []uint64{1, 2, 3}; !reflect.DeepEqual(strictIDs, want) {
		t.Errorf("strict ids = %v, want %v (the damaged chunk must be skipped, not guessed at)", strictIDs, want)
	}
	if strictStats.ChunksFailed != 1 || !strictStats.Partial() {
		t.Errorf("strict stats = %+v, want ChunksFailed=1 and Partial()=true", strictStats)
	}

	compatIDs, _, compatStats := walkIDs(t, path, evtx.Limits{})
	if want := []uint64{1, 2}; !reflect.DeepEqual(compatIDs, want) {
		t.Errorf("compatibility ids = %v, want %v", compatIDs, want)
	}
	if compatStats.Partial() {
		t.Errorf("compatibility stats flag damage outside its claim: %+v; the policy cannot see it", compatStats)
	}
}

// Zero-filled preallocated slots past the claim are normal, not damage: strict
// mode counts them separately, reads the chunks before them, and does not
// turn the file into a partial read.
func TestChunkClaim_StrictCountsZeroSlotsPastHeaderClaimWithoutFailure(t *testing.T) {
	data := claimFixture(t, []uint64{1, 2}, 1, 3)
	path := writeLog(t, data)

	strictIDs, _, stats := walkIDs(t, path, evtx.Limits{Strict: true})
	if want := []uint64{1, 2}; !reflect.DeepEqual(strictIDs, want) {
		t.Errorf("strict ids = %v, want %v", strictIDs, want)
	}
	if stats.ZeroChunks != 3 || stats.ChunksFailed != 0 || stats.Partial() {
		t.Errorf("strict stats = %+v, want ZeroChunks=3 and no failure", stats)
	}
	if stats.ChunksRead != 2 || stats.RecordsRead != 2 {
		t.Errorf("strict stats = %+v, want 2 chunks / 2 records", stats)
	}

	compatIDs, _, compatStats := walkIDs(t, path, evtx.Limits{})
	if want := []uint64{1}; !reflect.DeepEqual(compatIDs, want) {
		t.Errorf("compatibility ids = %v, want %v", compatIDs, want)
	}
	if compatStats.ZeroChunks != 0 {
		t.Errorf("compatibility ZeroChunks = %d, want 0 (it never looks past the claim)", compatStats.ZeroChunks)
	}
}

// Requirement: where the header count equals the physical chunk count, the two
// policies must be indistinguishable -- same records, same locators, same
// statistics. This is the byte-for-byte compatibility guarantee.
func TestChunkClaim_HeaderEqualToPhysicalIsIdenticalInBothPolicies(t *testing.T) {
	data := claimFixture(t, []uint64{1, 2, 3, 4}, 4, 0)
	path := writeLog(t, data)

	compatIDs, compatRecs, compatStats := walkIDs(t, path, evtx.Limits{})
	strictIDs, strictRecs, strictStats := walkIDs(t, path, evtx.Limits{Strict: true})

	if !reflect.DeepEqual(compatIDs, strictIDs) || !reflect.DeepEqual(compatRecs, strictRecs) {
		t.Fatalf("policies diverge on a fully declared file:\ncompat ids=%v\nstrict ids=%v", compatIDs, strictIDs)
	}
	if compatStats.ChunksRead != strictStats.ChunksRead ||
		compatStats.RecordsRead != strictStats.RecordsRead ||
		compatStats.RecordsFailed != strictStats.RecordsFailed ||
		compatStats.ChunksFailed != strictStats.ChunksFailed {
		t.Errorf("statistics diverge on a fully declared file:\ncompat %+v\nstrict %+v", compatStats, strictStats)
	}

	openChunks := func(lim evtx.Limits) int {
		f, err := evtx.Open(path, lim)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return f.ChunkCount()
	}
	if c, s := openChunks(evtx.Limits{}), openChunks(evtx.Limits{Strict: true}); c != 4 || s != 4 {
		t.Errorf("ChunkCount compat=%d strict=%d, want 4/4", c, s)
	}
}
