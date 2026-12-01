package macosbiome

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"tracefall/internal/appleplist"
	"tracefall/internal/parsers"
)

func toCocoa(t time.Time) float64 {
	return float64(t.UTC().Unix() - appleplist.MacEpochUnixOffset)
}

func appendVarint(dst []byte, v uint64) []byte {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], v)
	return append(dst, buf[:n]...)
}

func pbString(fieldNum uint64, s string) []byte {
	var b []byte
	b = appendVarint(b, (fieldNum<<3)|2)
	b = appendVarint(b, uint64(len(s)))
	return append(b, s...)
}

func pbBytes(fieldNum uint64, data []byte) []byte {
	var b []byte
	b = appendVarint(b, (fieldNum<<3)|2)
	b = appendVarint(b, uint64(len(data)))
	return append(b, data...)
}

func pbVarint(fieldNum uint64, v uint64) []byte {
	var b []byte
	b = appendVarint(b, (fieldNum<<3)|0)
	return appendVarint(b, v)
}

func pbFixed32(fieldNum uint64, v uint32) []byte {
	var b []byte
	b = appendVarint(b, (fieldNum<<3)|5)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], v)
	return append(b, tmp[:]...)
}

func pbFixed64(fieldNum uint64, v uint64) []byte {
	var b []byte
	b = appendVarint(b, (fieldNum<<3)|1)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], v)
	return append(b, tmp[:]...)
}

type v1TestRec struct {
	state      uint32
	creationTS float64
	endTS      float64
	payload    []byte
}

func buildSEGBv1(recs []v1TestRec, trailingZeros int) []byte {
	var buf bytes.Buffer
	var hdr [segbV1HeaderSize]byte
	copy(hdr[segbV1MagicOffset:segbV1MagicOffset+4], "SEGB")
	buf.Write(hdr[:])

	for _, r := range recs {
		var rh [segbV1RecordHdrSize]byte
		binary.LittleEndian.PutUint32(rh[0:4], uint32(len(r.payload)))
		binary.LittleEndian.PutUint32(rh[4:8], r.state)
		binary.LittleEndian.PutUint64(rh[8:16], math.Float64bits(r.creationTS))
		binary.LittleEndian.PutUint64(rh[16:24], math.Float64bits(r.endTS))
		binary.LittleEndian.PutUint32(rh[24:28], crc32.ChecksumIEEE(r.payload))
		buf.Write(rh[:])
		buf.Write(r.payload)
		pad := int(align8(int64(len(r.payload)))) - len(r.payload)
		if pad > 0 {
			buf.Write(make([]byte, pad))
		}
	}
	if trailingZeros > 0 {
		buf.Write(make([]byte, trailingZeros))
	}
	return buf.Bytes()
}

type v2TestRec struct {
	state      uint32
	creationTS float64
	payload    []byte
}

func buildSEGBv2(segCreation float64, recs []v2TestRec, withCRC, relativeOffsets, reverseTrailer bool) []byte {
	var dataBuf bytes.Buffer
	type trailerMeta struct {
		endOff     uint32
		state      uint32
		creationTS float64
	}
	metas := make([]trailerMeta, 0, len(recs))

	for _, r := range recs {
		if withCRC {
			var c [4]byte
			binary.LittleEndian.PutUint32(c[:], crc32.ChecksumIEEE(r.payload))
			dataBuf.Write(c[:])
		}
		dataBuf.Write(r.payload)
		// Align to 4 bytes when using CRC framing (real Apple SEGB v2 style).
		if withCRC {
			if rem := dataBuf.Len() % 4; rem != 0 {
				dataBuf.Write(make([]byte, 4-rem))
			}
		}
		endOff := uint32(dataBuf.Len())
		if !relativeOffsets {
			endOff += segbV2HeaderSize
		}
		metas = append(metas, trailerMeta{
			endOff:     endOff,
			state:      r.state,
			creationTS: r.creationTS,
		})
	}

	var out bytes.Buffer
	var hdr [segbV2HeaderSize]byte
	copy(hdr[0:4], "SEGB")
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(recs)))
	binary.LittleEndian.PutUint64(hdr[8:16], math.Float64bits(segCreation))
	out.Write(hdr[:])
	out.Write(dataBuf.Bytes())

	if reverseTrailer {
		for i := len(metas) - 1; i >= 0; i-- {
			var te [segbV2TrailerItemSize]byte
			binary.LittleEndian.PutUint32(te[0:4], metas[i].endOff)
			binary.LittleEndian.PutUint32(te[4:8], metas[i].state)
			binary.LittleEndian.PutUint64(te[8:16], math.Float64bits(metas[i].creationTS))
			out.Write(te[:])
		}
	} else {
		for _, m := range metas {
			var te [segbV2TrailerItemSize]byte
			binary.LittleEndian.PutUint32(te[0:4], m.endOff)
			binary.LittleEndian.PutUint32(te[4:8], m.state)
			binary.LittleEndian.PutUint64(te[8:16], math.Float64bits(m.creationTS))
			out.Write(te[:])
		}
	}

	return out.Bytes()
}

func TestDetectAndContentSniffing(t *testing.T) {
	p := New()

	if p.Name() != "macosbiome@1" {
		t.Fatalf("Name() = %q, want macosbiome@1", p.Name())
	}
	if p.ArtifactType() != "macos_biome" {
		t.Fatalf("ArtifactType() = %q, want macos_biome", p.ArtifactType())
	}

	positives := []string{
		"Users/alice/Library/Biome/streams/restricted/App.InFocus/local/712345678901234",
		"/private/var/db/biome/streams/public/App.Launch/local/00001",
		"private/var/mobile/Library/Biome/streams/private/Safari.History/local/712345678999",
		`Users\bob\Library\Biome\streams\restricted\Device.ScreenLocked\local\755001122`,
	}
	for _, rel := range positives {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	negatives := []string{
		"",
		"Users/alice/Library/Biome/streams/restricted/App.InFocus/local/",
		"Users/alice/Library/Biome/streams/restricted/App.InFocus/local/._712345678901234",
		"Users/alice/Library/Biome/streams/restricted/App.InFocus/local/stream.lock",
		"Users/alice/Library/Biome/streams/restricted/App.InFocus/local/metadata.plist",
		"Users/alice/Library/Biome/streams/restricted/App.InFocus/local/store.db",
		"Users/alice/Library/Biome/streams/restricted/App.InFocus/local/store.sqlite",
		"Users/alice/Library/Biome/streams/restricted/App.InFocus/local/store.db-wal",
		"Users/alice/Library/Logs/App.InFocus/712345678901234",
		"Users/alice/Library/Application Support/Knowledge/knowledgeC.db",
	}
	for _, rel := range negatives {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	// SEGB v1 header (56 bytes, SEGB at 52)
	v1Hdr := make([]byte, 56)
	copy(v1Hdr[52:56], "SEGB")
	if !p.DetectContent(v1Hdr) || !p.ConfirmContent(v1Hdr) {
		t.Error("expected SEGB v1 header to match DetectContent & ConfirmContent")
	}

	// SEGB v2 header (32 bytes, SEGB at 0)
	v2Hdr := make([]byte, 32)
	copy(v2Hdr[0:4], "SEGB")
	if !p.DetectContent(v2Hdr) || !p.ConfirmContent(v2Hdr) {
		t.Error("expected SEGB v2 header to match DetectContent & ConfirmContent")
	}

	// Non-SEGB formats must be cleanly rejected
	negHeaders := [][]byte{
		nil,
		[]byte("SEGB"), // too short (< 32)
		append(make([]byte, 52), []byte("SEG")...),              // truncated v1 (< 56)
		[]byte("SQLite format 3\x00" + strings.Repeat("a", 64)), // SQLite
		[]byte("bplist00" + strings.Repeat("b", 64)),            // binary plist
		[]byte(`<?xml version="1.0"?><plist version="1.0"></plist>`),
		[]byte(`{"event":"not_segb","ts":"2025-01-01T00:00:00Z"}`),
		[]byte("plain text log line with no SEGB binary magic at all 0123456789"),
	}
	for _, hdr := range negHeaders {
		if p.DetectContent(hdr) || p.ConfirmContent(hdr) {
			t.Errorf("unexpected positive content match for %q", hdr)
		}
	}
}

func TestParseSEGBv1(t *testing.T) {
	t1 := time.Date(2025, 4, 10, 8, 15, 0, 0, time.UTC)
	t1End := time.Date(2025, 4, 10, 8, 20, 0, 0, time.UTC)
	t2 := time.Date(2025, 4, 10, 9, 0, 0, 0, time.UTC)

	// Record 1: written, nested protobuf with bundle ID + URL containing secrets
	nested := append(pbString(1, "https://alice:hunter2@portal.example.com/view?token=secret123&tab=1"), pbVarint(2, 42)...)
	payload1 := bytes.Join([][]byte{
		pbVarint(1, 7),
		pbString(2, "com.apple.Terminal"),
		pbBytes(3, nested),
		pbFixed32(4, 0x12345678),
		pbFixed64(5, 0x1122334455667788),
	}, nil)

	// Record 2: deleted, bundle ID + command with password
	payload2 := bytes.Join([][]byte{
		pbString(1, "com.apple.installer"),
		pbString(2, "mysql -u admin -pTopSecret99"),
	}, nil)

	// Record 3: written, undated (zero Cocoa timestamps)
	payload3 := pbString(1, "com.apple.Safari")

	rawFile := buildSEGBv1([]v1TestRec{
		{state: 1, creationTS: toCocoa(t1), endTS: toCocoa(t1End), payload: payload1},
		{state: 3, creationTS: toCocoa(t2), endTS: 0, payload: payload2},
		{state: 1, creationTS: 0, endTS: 0, payload: payload3},
	}, 64)

	segPath := filepath.Join(t.TempDir(), "765432100000001")
	if err := os.WriteFile(segPath, rawFile, 0o600); err != nil {
		t.Fatal(err)
	}

	evPath := "Users/alice/Library/Biome/streams/restricted/App.InFocus/local/765432100000001"
	res, err := New().ParseWithContext(segPath, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatalf("ParseWithContext SEGB v1 failed: %v", err)
	}

	if len(res.Events) != 3 || len(res.Raw) != 3 {
		t.Fatalf("got %d events / %d raw, want 3 / 3", len(res.Events), len(res.Raw))
	}
	if res.Coverage.RecordsRead != 3 || res.Coverage.Mapped != 3 || res.Coverage.Unmapped != 0 || res.Coverage.Undated != 1 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	// Check Record 1
	ev0 := res.Events[0]
	raw0 := res.Raw[0].Raw
	if !ev0.Timestamp.Equal(t1) {
		t.Errorf("rec 0 Timestamp = %v, want %v", ev0.Timestamp, t1)
	}
	if ev0.User != "alice" || ev0.FilePath != evPath {
		t.Errorf("rec 0 User/FilePath = %q / %q", ev0.User, ev0.FilePath)
	}
	if ev0.ArtifactType != "macos_biome" || ev0.EventType != "macos_biome_entry" || ev0.Parser != "macosbiome@1" {
		t.Errorf("rec 0 identity mismatch: %+v", ev0)
	}
	if ev0.Extra["segb_version"] != "v1" || ev0.Extra["stream_name"] != "App.InFocus" || ev0.Extra["record_state"] != "written" {
		t.Errorf("rec 0 Extra metadata mismatch: %+v", ev0.Extra)
	}
	if ev0.Extra["bundle_id"] != "com.apple.Terminal" || ev0.Extra["claim_scope"] != "bounded_protobuf_strings" {
		t.Errorf("rec 0 bundle_id/claim_scope mismatch: %+v", ev0.Extra)
	}
	if ev0.Extra["end_time"] != "2025-04-10T08:20:00Z" {
		t.Errorf("rec 0 end_time = %q, want 2025-04-10T08:20:00Z", ev0.Extra["end_time"])
	}
	for _, secret := range []string{"hunter2", "secret123"} {
		if strings.Contains(ev0.Extra["extracted_strings"], secret) || strings.Contains(raw0, secret) {
			t.Errorf("rec 0 leaked secret %q: extra=%s raw=%s", secret, ev0.Extra["extracted_strings"], raw0)
		}
	}
	if !strings.Contains(ev0.Extra["extracted_strings"], "portal.example.com/view?token=[REDACTED]") {
		t.Errorf("rec 0 missing redacted URL in extracted_strings: %s", ev0.Extra["extracted_strings"])
	}

	// Check Record 2 (deleted + command redaction)
	ev1 := res.Events[1]
	raw1 := res.Raw[1].Raw
	if !ev1.Timestamp.Equal(t2) {
		t.Errorf("rec 1 Timestamp = %v, want %v", ev1.Timestamp, t2)
	}
	if ev1.Extra["record_state"] != "deleted" || ev1.Extra["bundle_id"] != "com.apple.installer" {
		t.Errorf("rec 1 state/bundle mismatch: %+v", ev1.Extra)
	}
	if strings.Contains(ev1.Extra["extracted_strings"], "TopSecret99") || strings.Contains(raw1, "TopSecret99") {
		t.Errorf("rec 1 leaked command secret: extra=%s raw=%s", ev1.Extra["extracted_strings"], raw1)
	}

	// Check Record 3 (undated)
	ev2 := res.Events[2]
	if !ev2.Timestamp.IsZero() {
		t.Errorf("rec 2 Timestamp = %v, want zero", ev2.Timestamp)
	}
	if ev2.Extra["bundle_id"] != "com.apple.Safari" {
		t.Errorf("rec 2 bundle_id = %q, want com.apple.Safari", ev2.Extra["bundle_id"])
	}
}

func TestParseSEGBv2(t *testing.T) {
	segTS := time.Date(2025, 5, 1, 12, 0, 0, 0, time.UTC)
	t1 := time.Date(2025, 5, 1, 12, 5, 0, 0, time.UTC)
	t2 := time.Date(2025, 5, 1, 12, 10, 0, 0, time.UTC)

	payload1 := bytes.Join([][]byte{
		pbString(1, "com.apple.Safari"),
		pbString(2, "https://docs.example.org/page?access_token=tok_xyz987&view=full"),
	}, nil)
	payload2 := pbString(1, "com.apple.Terminal")

	cases := []struct {
		name            string
		withCRC         bool
		relativeOffsets bool
		reverseTrailer  bool
		evidencePath    string
		wantStream      string
		wantUser        string
	}{
		{
			name:            "apple_crc_relative_reversed_trailer",
			withCRC:         true,
			relativeOffsets: true,
			reverseTrailer:  true,
			evidencePath:    "Users/bob/Library/Biome/streams/public/App.Launch/local/767793600000001",
			wantStream:      "App.Launch",
			wantUser:        "bob",
		},
		{
			name:            "direct_protobuf_absolute_forward_trailer",
			withCRC:         false,
			relativeOffsets: false,
			reverseTrailer:  false,
			evidencePath:    "private/var/db/biome/streams/private/Safari.History/local/767793600000002",
			wantStream:      "Safari.History",
			wantUser:        "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := buildSEGBv2(toCocoa(segTS), []v2TestRec{
				{state: 1, creationTS: toCocoa(t1), payload: payload1},
				{state: 3, creationTS: toCocoa(t2), payload: payload2},
			}, tc.withCRC, tc.relativeOffsets, tc.reverseTrailer)

			segPath := filepath.Join(t.TempDir(), "segment_v2")
			if err := os.WriteFile(segPath, data, 0o600); err != nil {
				t.Fatal(err)
			}

			res, err := New().ParseWithContext(segPath, parsers.ParseContext{EvidencePath: tc.evidencePath})
			if err != nil {
				t.Fatalf("ParseWithContext SEGB v2 failed: %v", err)
			}
			if len(res.Events) != 2 || len(res.Raw) != 2 {
				t.Fatalf("got %d events / %d raw, want 2 / 2", len(res.Events), len(res.Raw))
			}
			if res.Coverage.RecordsRead != 2 || res.Coverage.Mapped != 2 || res.Coverage.Unmapped != 0 || res.Coverage.Undated != 0 {
				t.Fatalf("unexpected coverage: %+v", res.Coverage)
			}

			ev0 := res.Events[0]
			if !ev0.Timestamp.Equal(t1) {
				t.Errorf("rec 0 Timestamp = %v, want %v", ev0.Timestamp, t1)
			}
			if ev0.User != tc.wantUser {
				t.Errorf("rec 0 User = %q, want %q", ev0.User, tc.wantUser)
			}
			if ev0.Extra["segb_version"] != "v2" || ev0.Extra["stream_name"] != tc.wantStream || ev0.Extra["record_state"] != "written" {
				t.Errorf("rec 0 Extra mismatch: %+v", ev0.Extra)
			}
			if ev0.Extra["bundle_id"] != "com.apple.Safari" {
				t.Errorf("rec 0 bundle_id = %q, want com.apple.Safari", ev0.Extra["bundle_id"])
			}
			if strings.Contains(ev0.Extra["extracted_strings"], "tok_xyz987") || strings.Contains(res.Raw[0].Raw, "tok_xyz987") {
				t.Errorf("rec 0 leaked access_token: extra=%s raw=%s", ev0.Extra["extracted_strings"], res.Raw[0].Raw)
			}
			if !strings.Contains(ev0.Extra["extracted_strings"], "access_token=[REDACTED]") {
				t.Errorf("rec 0 missing redacted token marker: %s", ev0.Extra["extracted_strings"])
			}

			ev1 := res.Events[1]
			if !ev1.Timestamp.Equal(t2) {
				t.Errorf("rec 1 Timestamp = %v, want %v", ev1.Timestamp, t2)
			}
			if ev1.Extra["record_state"] != "deleted" || ev1.Extra["bundle_id"] != "com.apple.Terminal" {
				t.Errorf("rec 1 state/bundle mismatch: %+v", ev1.Extra)
			}
		})
	}
}

func TestStreamingBatchingAndInvariants(t *testing.T) {
	baseTS := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	const totalRecords = 600
	recs := make([]v1TestRec, 0, totalRecords)
	for i := 0; i < totalRecords; i++ {
		ts := toCocoa(baseTS.Add(time.Duration(i) * time.Second))
		if i%50 == 0 {
			ts = 0 // 12 undated records
		}
		recs = append(recs, v1TestRec{
			state:      1,
			creationTS: ts,
			payload:    pbString(1, "com.apple.Terminal"),
		})
	}

	segPath := filepath.Join(t.TempDir(), "stream_batch_test")
	if err := os.WriteFile(segPath, buildSEGBv1(recs, 16), 0o600); err != nil {
		t.Fatal(err)
	}

	var batches, received, undated int
	cov, err := New().ParseStream(context.Background(), segPath, parsers.ParseContext{
		EvidencePath: "Users/alice/Library/Biome/streams/restricted/App.InFocus/local/770000000",
	}, func(batch parsers.ParseResult) error {
		batches++
		if len(batch.Events) != len(batch.Raw) {
			t.Fatalf("batch %d event/raw length mismatch: %d vs %d", batches, len(batch.Events), len(batch.Raw))
		}
		for i, ev := range batch.Events {
			if ev.SourceReference == "" || ev.SourceReference != batch.Raw[i].SourceReference {
				t.Fatalf("batch %d index %d SourceReference mismatch: %q vs %q", batches, i, ev.SourceReference, batch.Raw[i].SourceReference)
			}
			if ev.Timestamp.IsZero() {
				undated++
			}
		}
		received += len(batch.Events)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream failed: %v", err)
	}
	if batches < 3 {
		t.Errorf("expected at least 3 batches for 600 records (batch size %d), got %d", streamBatchEvents, batches)
	}
	if received != totalRecords || cov.Mapped != received || cov.Mapped+cov.Unmapped != cov.RecordsRead || cov.Undated != undated || undated != 12 {
		t.Fatalf("streaming invariants violated: received=%d undated=%d cov=%+v", received, undated, cov)
	}

	// Sink error must stop streaming immediately without reading remaining batches.
	sinkErr := errors.New("stop after first batch")
	seenBatches := 0
	_, err = New().ParseStream(context.Background(), segPath, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		seenBatches++
		return sinkErr
	})
	if !errors.Is(err, sinkErr) {
		t.Fatalf("expected sinkErr, got %v", err)
	}
	if seenBatches != 1 {
		t.Errorf("sink called %d times after error, want 1", seenBatches)
	}

	// Record cap enforcement.
	capped := Parser{maxRecords: 10}
	var cappedCount int
	capCov, err := capped.ParseStream(context.Background(), segPath, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		cappedCount += len(batch.Events)
		return nil
	})
	if !errors.Is(err, ErrRecordLimit) {
		t.Fatalf("expected ErrRecordLimit, got %v", err)
	}
	if cappedCount != 10 || !capCov.LimitReached || capCov.Mapped != 10 {
		t.Errorf("unexpected capped state: count=%d cov=%+v", cappedCount, capCov)
	}
}

func TestBoundedProtobufSafety(t *testing.T) {
	// 1. More than 16 strings -> capped at 16; string > 256 runes -> truncated to 256 runes.
	var payload bytes.Buffer
	longStr := strings.Repeat("a", 400)
	payload.Write(pbString(1, longStr))
	for i := 0; i < 25; i++ {
		payload.Write(pbString(uint64(i+2), "entry-"+string(rune('A'+i))+"-value"))
	}

	extracted, _ := extractProtobufStrings(payload.Bytes())
	if len(extracted) != maxExtractedStrings {
		t.Fatalf("len(extracted) = %d, want cap %d", len(extracted), maxExtractedStrings)
	}
	if gotRunes := utf8.RuneCountInString(extracted[0]); gotRunes != maxStringRunes {
		t.Errorf("long string runes = %d, want %d", gotRunes, maxStringRunes)
	}

	// 2. Deep nesting (> maxProtoDepth) must not panic or recurse infinitely.
	deep := pbString(1, "too-deep-leaf")
	for d := 0; d < 8; d++ {
		deep = pbBytes(1, deep)
	}
	// Should terminate cleanly without panicking.
	_, _ = extractProtobufStrings(deep)

	// 3. Invalid/truncated protobuf bytes should not panic.
	for _, corrupt := range [][]byte{
		{0x0a, 0xff, 0xff, 0xff}, // truncated length-delimited
		{0x08, 0x80, 0x80, 0x80}, // unterminated varint
		{0x0b, 0x01, 0x02},       // deprecated wire type 3
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	} {
		_, _ = extractProtobufStrings(corrupt)
	}

	// 4. Verify RawEvidence JSON is valid even when payload is binary garbage.
	segPath := filepath.Join(t.TempDir(), "corrupt_proto_v1")
	data := buildSEGBv1([]v1TestRec{
		{state: 1, creationTS: toCocoa(time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)), payload: []byte{0xff, 0x00, 0xfe, 0x01}},
	}, 0)
	if err := os.WriteFile(segPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := New().Parse(segPath)
	if err != nil {
		t.Fatalf("Parse binary payload failed: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(res.Raw[0].Raw), &m); err != nil {
		t.Errorf("RawEvidence invalid JSON: %v", err)
	}
}
