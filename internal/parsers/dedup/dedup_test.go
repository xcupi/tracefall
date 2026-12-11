package dedup

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"tracefall/internal/parsers"
)

func encodeUTF16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(units)*2)
	out[0], out[1] = 0xFF, 0xFE
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2+i*2:], u)
	}
	return out
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()
	if p.Name() != ParserName {
		t.Fatalf("Name() = %q, want %q", p.Name(), ParserName)
	}
	if p.ArtifactType() != ArtifactWindowsDedup {
		t.Fatalf("ArtifactType() = %q, want %q", p.ArtifactType(), ArtifactWindowsDedup)
	}

	detectCases := map[string]bool{
		`System Volume Information/Dedup/Settings/dedupConfig.00000001.xml`:                                                  true,
		`System Volume Information\Dedup\State\dedupStatistics.xml`:                                                          true,
		`System Volume Information/Dedup/State/chunkStoreStatistics.xml`:                                                     true,
		`System Volume Information/Dedup/State/optimizationState.xml`:                                                        true,
		`System Volume Information/Dedup/ChunkStore/{11223344-5566-7788-99aa-bbccddeeff00}.ddp/Stream/00010000.00000001.ccc`: true,
		`System Volume Information/Dedup/ChunkStore/{11223344-5566-7788-99aa-bbccddeeff00}.ddp/Data/00020000.00000001.ccc`:   true,
		`Windows/System32/config/SYSTEM`:                                                                                     false,
		`Users/alice/Documents/notes.xml`:                                                                                    false,
		`Users/alice/Documents/archive.ccc`:                                                                                  false,
	}
	for rel, want := range detectCases {
		if got := p.Detect(rel); got != want {
			t.Errorf("Detect(%q) = %v, want %v", rel, got, want)
		}
	}

	if !p.ConfirmContent([]byte("<?xml version=\"1.0\"?><DedupConfig/>")) {
		t.Error("expected UTF-8 XML to confirm")
	}
	if !p.ConfirmContent(encodeUTF16LE("<?xml version=\"1.0\" encoding=\"UTF-16\"?><DedupConfig/>")) {
		t.Error("expected UTF-16LE XML to confirm")
	}
	if !p.ConfirmContent([]byte("Cthr\x01\x00\x00\x00")) {
		t.Error("expected Cthr container header to confirm")
	}
	if p.ConfirmContent([]byte("random binary payload")) {
		t.Error("random bytes must not confirm")
	}
}

func TestParseDedupConfigXML_UTF16AndUTF8(t *testing.T) {
	xmlText := `<?xml version="1.0" encoding="UTF-16"?>
<DedupConfig version="2">
  <VolumeEnabled>true</VolumeEnabled>
  <UsageType>Default</UsageType>
  <MinimumFileAgeDays>3</MinimumFileAgeDays>
  <MinimumFileSize>32768</MinimumFileSize>
  <OptimizeInUseFiles>true</OptimizeInUseFiles>
  <NoCompress>false</NoCompress>
  <ExcludeFileExtensions>
    <Extension>tmp</Extension>
    <Extension>log</Extension>
  </ExcludeFileExtensions>
  <ExcludeFileExtensionsDefault>vhd,vhdx,cab</ExcludeFileExtensionsDefault>
  <ExcludeFolders>
    <Folder>\System Volume Information</Folder>
    <Folder>\Staging\Incoming</Folder>
  </ExcludeFolders>
  <LastModifiedTime>2025-04-10T08:15:00Z</LastModifiedTime>
</DedupConfig>`

	dir := t.TempDir()
	path := filepath.Join(dir, "dedupConfig.00000001.xml")
	if err := os.WriteFile(path, encodeUTF16LE(xmlText), 0o600); err != nil {
		t.Fatal(err)
	}

	evPath := "System Volume Information/Dedup/Settings/dedupConfig.00000001.xml"
	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events, %d raw; want 1/1", len(res.Events), len(res.Raw))
	}
	ev := res.Events[0]
	if ev.EventType != EventDedupConfig {
		t.Errorf("EventType = %q, want %q", ev.EventType, EventDedupConfig)
	}
	if ev.Timestamp.IsZero() || ev.Timestamp.Format("2006-01-02T15:04:05Z") != "2025-04-10T08:15:00Z" {
		t.Errorf("Timestamp = %v, want 2025-04-10T08:15:00Z", ev.Timestamp)
	}
	if ev.Extra["exclude_file_extensions"] != "tmp, log" {
		t.Errorf("exclude_file_extensions = %q, want 'tmp, log'", ev.Extra["exclude_file_extensions"])
	}
	if ev.Extra["exclude_file_extensions_default"] != "vhd, vhdx, cab" {
		t.Errorf("exclude_file_extensions_default = %q", ev.Extra["exclude_file_extensions_default"])
	}
	if !strings.Contains(ev.Extra["exclude_folders"], `\Staging\Incoming`) {
		t.Errorf("exclude_folders = %q, missing \\Staging\\Incoming", ev.Extra["exclude_folders"])
	}
	if ev.Extra["minimum_file_age_days"] != "3" {
		t.Errorf("minimum_file_age_days = %q, want 3", ev.Extra["minimum_file_age_days"])
	}
	if !strings.Contains(ev.Extra["policy_settings"], "optimizeInUseFiles=true") {
		t.Errorf("policy_settings = %q, missing optimizeInUseFiles=true", ev.Extra["policy_settings"])
	}
}

func TestParseStatisticsAndStateXML(t *testing.T) {
	dir := t.TempDir()

	// 1. dedupStatistics.xml with RFC3339 timestamp
	statsPath := filepath.Join(dir, "dedupStatistics.xml")
	statsXML := `<DedupStatistics optimizedFileCount="1450" inPolicyFileCount="1600" savedSpace="5368709120" savingsRate="42" lastOptimizationTime="2025-04-12T03:30:00Z" />`
	if err := os.WriteFile(statsPath, []byte(statsXML), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := New().Parse(statsPath)
	if err != nil {
		t.Fatalf("Parse(dedupStatistics.xml): %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != EventDedupStatistics || ev.Extra["dedup_file_kind"] != "dedup_statistics" {
		t.Errorf("unexpected type/kind: %q / %q", ev.EventType, ev.Extra["dedup_file_kind"])
	}
	if ev.Extra["optimized_file_count"] != "1450" || ev.Extra["in_policy_file_count"] != "1600" ||
		ev.Extra["saved_space_bytes"] != "5368709120" || ev.Extra["savings_rate"] != "42" {
		t.Errorf("unexpected stats extra: %+v", ev.Extra)
	}
	if ev.Timestamp.Format("2006-01-02T15:04:05Z") != "2025-04-12T03:30:00Z" {
		t.Errorf("Timestamp = %v", ev.Timestamp)
	}

	// 2. chunkStoreStatistics.xml with Windows FILETIME decimal ticks
	csPath := filepath.Join(dir, "chunkStoreStatistics.xml")
	// 133890000000000000 ticks -> valid UTC timestamp in 2025
	csXML := `<ChunkStoreStatistics><ChunkCount>8192</ChunkCount><ContainerCount>12</ContainerCount><SavedSpace>1073741824</SavedSpace><UpdateTime>133890000000000000</UpdateTime></ChunkStoreStatistics>`
	if err := os.WriteFile(csPath, []byte(csXML), 0o600); err != nil {
		t.Fatal(err)
	}
	csRes, err := New().Parse(csPath)
	if err != nil {
		t.Fatalf("Parse(chunkStoreStatistics.xml): %v", err)
	}
	csEv := csRes.Events[0]
	if csEv.Extra["chunk_count"] != "8192" || csEv.Extra["container_count"] != "12" {
		t.Errorf("unexpected chunk store stats: %+v", csEv.Extra)
	}
	if csEv.Timestamp.IsZero() || csEv.Timestamp.Year() != 2025 {
		t.Errorf("expected FILETIME decoded into 2025, got %v", csEv.Timestamp)
	}

	// 3. optimizationState.xml
	optPath := filepath.Join(dir, "optimizationState.xml")
	optXML := `<OptimizationState><OptimizedFileCount>25</OptimizedFileCount><InPolicyFileCount>30</InPolicyFileCount><LastOptimizationResult>0</LastOptimizationResult></OptimizationState>`
	if err := os.WriteFile(optPath, []byte(optXML), 0o600); err != nil {
		t.Fatal(err)
	}
	optRes, err := New().Parse(optPath)
	if err != nil {
		t.Fatalf("Parse(optimizationState.xml): %v", err)
	}
	if optRes.Events[0].Extra["dedup_file_kind"] != "optimization_state" || optRes.Events[0].Extra["optimized_file_count"] != "25" {
		t.Errorf("unexpected optimizationState extra: %+v", optRes.Events[0].Extra)
	}
}

func buildSyntheticCCC(containerType uint32, chunks []struct {
	chunkType uint32
	payload   []byte
	withSmap  bool
}) []byte {
	var buf bytes.Buffer
	// 32-byte Cthr container header.
	cthr := make([]byte, 32)
	copy(cthr[0:4], "Cthr")
	binary.LittleEndian.PutUint32(cthr[4:8], 2)
	binary.LittleEndian.PutUint32(cthr[8:12], containerType)
	binary.LittleEndian.PutUint32(cthr[12:16], 0x00010000)
	buf.Write(cthr)

	for i, ch := range chunks {
		hdr := make([]byte, 0x38)
		copy(hdr[0:4], "Ckhr")
		binary.LittleEndian.PutUint32(hdr[4:8], 2)
		binary.LittleEndian.PutUint32(hdr[8:12], ch.chunkType)
		binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(ch.payload)))
		binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(ch.payload)*2))
		binary.LittleEndian.PutUint32(hdr[20:24], 0x1)
		// Synthetic non-zero hash prefix.
		hdr[0x18] = byte(0xA0 + i)
		hdr[0x19] = 0x55
		buf.Write(hdr)
		if ch.withSmap {
			smap := make([]byte, 32)
			copy(smap[0:4], "Smap")
			binary.LittleEndian.PutUint32(smap[4:8], 1)
			binary.LittleEndian.PutUint32(smap[8:12], 4)   // 4 chunk references
			binary.LittleEndian.PutUint32(smap[12:16], 16) // 16 bytes of map entries
			buf.Write(smap)
		} else {
			buf.Write(ch.payload)
		}
	}
	return buf.Bytes()
}

func TestParseCCCStreamAndDataContainers(t *testing.T) {
	dir := t.TempDir()

	// 1. Stream container containing Cthr + Ckhr + Smap
	streamBytes := buildSyntheticCCC(2, []struct {
		chunkType uint32
		payload   []byte
		withSmap  bool
	}{
		{chunkType: 2, payload: make([]byte, 32), withSmap: true},
		{chunkType: 2, payload: make([]byte, 32), withSmap: true},
	})
	streamFile := filepath.Join(dir, "00010000.00000001.ccc")
	if err := os.WriteFile(streamFile, streamBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	evPath := `System Volume Information/Dedup/ChunkStore/{aabbccdd-1122-3344-5566-77889900aabb}.ddp/Stream/00010000.00000001.ccc`
	res, err := New().ParseWithContext(streamFile, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatalf("ParseWithContext(stream.ccc): %v", err)
	}
	ev := res.Events[0]
	if ev.EventType != EventDedupContainer {
		t.Errorf("EventType = %q, want %q", ev.EventType, EventDedupContainer)
	}
	if ev.Extra["container_type"] != "stream" {
		t.Errorf("container_type = %q, want stream", ev.Extra["container_type"])
	}
	if ev.Extra["chunk_store_guid"] != "aabbccdd-1122-3344-5566-77889900aabb" {
		t.Errorf("chunk_store_guid = %q", ev.Extra["chunk_store_guid"])
	}
	if ev.Extra["has_cthr_header"] != "true" || ev.Extra["ckhr_count"] != "2" || ev.Extra["smap_count"] != "2" {
		t.Errorf("unexpected stream counts: %+v", ev.Extra)
	}
	if ev.Extra["smap_offsets_sample"] == "" || ev.Extra["chunk_offsets_sample"] == "" {
		t.Errorf("expected chunk and smap offset samples: %+v", ev.Extra)
	}

	var raw cccContainerSummary
	if err := json.Unmarshal([]byte(res.Raw[0].Raw), &raw); err != nil {
		t.Fatalf("unmarshal raw summary: %v", err)
	}
	if raw.CkhrCount != 2 || raw.SmapCount != 2 || len(raw.SampledStreamMap) != 2 {
		t.Errorf("unexpected raw summary: %+v", raw)
	}

	// 2. Data container containing Cthr + 3 Ckhr chunks
	dataBytes := buildSyntheticCCC(1, []struct {
		chunkType uint32
		payload   []byte
		withSmap  bool
	}{
		{chunkType: 1, payload: bytes.Repeat([]byte{0x41}, 128)},
		{chunkType: 1, payload: bytes.Repeat([]byte{0x42}, 256)},
		{chunkType: 1, payload: bytes.Repeat([]byte{0x43}, 64)},
	})
	dataFile := filepath.Join(dir, "00020000.00000001.ccc")
	if err := os.WriteFile(dataFile, dataBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	dataEvPath := `System Volume Information/Dedup/ChunkStore/{aabbccdd-1122-3344-5566-77889900aabb}.ddp/Data/00020000.00000001.ccc`
	dataRes, err := New().ParseWithContext(dataFile, parsers.ParseContext{EvidencePath: dataEvPath})
	if err != nil {
		t.Fatalf("ParseWithContext(data.ccc): %v", err)
	}
	dEv := dataRes.Events[0]
	if dEv.Extra["container_type"] != "data" || dEv.Extra["ckhr_count"] != "3" || dEv.Extra["total_chunk_bytes"] != "448" {
		t.Errorf("unexpected data container extra: %+v", dEv.Extra)
	}
}

func TestParseCCC_MalformedBoundsSafe(t *testing.T) {
	dir := t.TempDir()

	// Container with Cthr header + malformed Ckhr claiming 0xFFFFFFFF data length + truncated Smap.
	buf := make([]byte, 80)
	copy(buf[0:4], "Cthr")
	copy(buf[32:36], "Ckhr")
	binary.LittleEndian.PutUint32(buf[32+12:32+16], 0xFFFFFFFF) // out-of-bounds length
	copy(buf[70:74], "Smap")                                    // truncated (< 16 bytes left)

	p := filepath.Join(dir, "malformed.ccc")
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := New().ParseWithContext(p, parsers.ParseContext{EvidencePath: "Dedup/ChunkStore/{00000000-0000-0000-0000-000000000001}.ddp/Data/malformed.ccc"})
	if err != nil {
		t.Fatalf("expected bounds-safe parse with Cthr header, got err=%v", err)
	}
	if res.Events[0].Extra["ckhr_count"] != "0" || res.Events[0].Extra["smap_count"] != "0" {
		t.Errorf("out-of-bounds records must be skipped safely, got %+v", res.Events[0].Extra)
	}

	// Completely invalid non-dedup binary must fail cleanly with ErrInvalidDedupArtifact.
	bad := filepath.Join(dir, "bad.ccc")
	if err := os.WriteFile(bad, []byte("not-a-dedup-container"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New().Parse(bad); !errors.Is(err, ErrInvalidDedupArtifact) {
		t.Fatalf("expected ErrInvalidDedupArtifact, got %v", err)
	}
}
