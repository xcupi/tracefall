package macosfsevents

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/parsers"
)

type syntheticRecord struct {
	path    string
	eventID uint64
	flags   uint32
	nodeID  uint64
}

func buildSyntheticPage(version string, unknown uint32, recs []syntheticRecord) []byte {
	var body bytes.Buffer
	isV2 := version == sig2SLD
	for _, r := range recs {
		body.WriteString(r.path)
		body.WriteByte(0)
		var buf [20]byte
		binary.LittleEndian.PutUint64(buf[0:8], r.eventID)
		binary.LittleEndian.PutUint32(buf[8:12], r.flags)
		if isV2 {
			binary.LittleEndian.PutUint64(buf[12:20], r.nodeID)
			body.Write(buf[:20])
		} else {
			body.Write(buf[:12])
		}
	}
	pageSize := uint32(pageHeaderSize + body.Len())
	var hdr [pageHeaderSize]byte
	copy(hdr[0:4], version)
	binary.LittleEndian.PutUint32(hdr[4:8], unknown)
	binary.LittleEndian.PutUint32(hdr[8:12], pageSize)

	out := make([]byte, 0, int(pageSize))
	out = append(out, hdr[:]...)
	out = append(out, body.Bytes()...)
	return out
}

func gzipCompress(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func writeTempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func TestDetectAndContentSniff(t *testing.T) {
	p := New()
	if p.Name() != "macosfsevents@1" {
		t.Fatalf("Name() = %q, want macosfsevents@1", p.Name())
	}
	if p.ArtifactType() != "macos_fsevents" {
		t.Fatalf("ArtifactType() = %q, want macos_fsevents", p.ArtifactType())
	}

	detectCases := []struct {
		relPath string
		want    bool
	}{
		{".fseventsd/0000000000001a2b", true},
		{"System/Volumes/Data/.fseventsd/0000000000009f01", true},
		{"Macintosh HD/.FSEVENTSD/000000000000CAFE", true},
		{`Volumes\Data\.fseventsd\0000000000004242`, true},
		{".fseventsd/fseventsd-uuid", false},
		{"System/Volumes/Data/.fseventsd/FSEVENTSD-UUID", false},
		{".fseventsd/no_log", false},
		{".fseventsd/._0000000000001a2b", false},
		{".fseventsd/nested/0000000000001a2b", false},
		{".fseventsd/", false},
		{"private/var/log/install.log", false},
		{"Library/Preferences/com.apple.alf.plist", false},
		{"", false},
	}
	for _, tc := range detectCases {
		if got := p.Detect(tc.relPath); got != tc.want {
			t.Errorf("Detect(%q) = %v, want %v", tc.relPath, got, tc.want)
		}
	}

	page1 := buildSyntheticPage(sig1SLD, 0, []syntheticRecord{
		{path: "Users/alice/Downloads/agent.pkg", eventID: 1001, flags: flagCreated | flagIsFile},
	})
	page2 := buildSyntheticPage(sig2SLD, 0, []syntheticRecord{
		{path: "Users/alice/Documents/report-example.org.pdf", eventID: 2002, flags: flagModified | flagIsFile, nodeID: 998877},
	})
	gzPage2 := gzipCompress(t, page2)

	// Also build a large gzip stream and slice to parsers.SniffLength (512 bytes) to verify truncated gzip sniffing.
	var bigRecs []syntheticRecord
	for i := 0; i < 80; i++ {
		bigRecs = append(bigRecs, syntheticRecord{
			path:    fmt.Sprintf("Users/alice/Work/example.com/project_%03d/file_%03d.txt", i, i),
			eventID: uint64(3000 + i),
			flags:   flagCreated | flagModified | flagIsFile,
			nodeID:  uint64(50000 + i),
		})
	}
	gzLarge := gzipCompress(t, buildSyntheticPage(sig2SLD, 0, bigRecs))
	if len(gzLarge) <= parsers.SniffLength {
		t.Fatalf("expected gzLarge > %d bytes, got %d", parsers.SniffLength, len(gzLarge))
	}
	truncatedGzipSniff := gzLarge[:parsers.SniffLength]

	badSizePage := append([]byte(nil), page1...)
	binary.LittleEndian.PutUint32(badSizePage[8:12], 8) // < 12 invalid

	oversizePage := append([]byte(nil), page1...)
	binary.LittleEndian.PutUint32(oversizePage[8:12], maxPageSize+1)

	gzNotFSEvents := gzipCompress(t, []byte("2026-05-10 14:22:01-07 host.example.com Installer[100]: Hello\n"))

	contentCases := []struct {
		name   string
		header []byte
		want   bool
	}{
		{"raw 1SLD", page1, true},
		{"raw 2SLD", page2, true},
		{"raw 4-byte 1SLD prefix", []byte("1SLD"), true},
		{"raw 4-byte 2SLD prefix", []byte("2SLD"), true},
		{"gzip 2SLD", gzPage2, true},
		{"truncated 512B gzip 2SLD", truncatedGzipSniff, true},
		{"invalid page_size < 12", badSizePage, false},
		{"invalid page_size > 64MiB", oversizePage, false},
		{"gzip non-fsevents", gzNotFSEvents, false},
		{"bplist00", []byte("bplist00\x00\x01"), false},
		{"plain text", []byte("hello world from example.com"), false},
		{"empty", nil, false},
		{"short 3 bytes", []byte("1SL"), false},
		{"corrupt gzip header", []byte{0x1f, 0x8b, 0xff, 0xff, 0xff}, false},
	}
	for _, tc := range contentCases {
		if got := p.DetectContent(tc.header); got != tc.want {
			t.Errorf("DetectContent(%s) = %v, want %v", tc.name, got, tc.want)
		}
		if got := p.ConfirmContent(tc.header); got != tc.want {
			t.Errorf("ConfirmContent(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseUncompressed1SLD(t *testing.T) {
	page := buildSyntheticPage(sig1SLD, 0x00000001, []syntheticRecord{
		{
			path:    "Users/alice/Downloads/payload-example.com.sh",
			eventID: 0x0000000000010001,
			flags:   flagCreated | flagModified | flagIsFile | flagFileEvent,
		},
		{
			path:    "/Users/alice/Staging",
			eventID: 0x0000000000010002,
			flags:   flagFolderCreated | flagIsDir | flagFolderEvent,
		},
		{
			path:    "",
			eventID: 0x0000000000010003,
			flags:   flagMount | flagIsDir,
		},
	})

	fp := writeTempFile(t, "0000000000010003", page)
	p := New()
	res, err := p.ParseWithContext(fp, parsers.ParseContext{
		EvidencePath: "System/Volumes/Data/.fseventsd/0000000000010003",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}

	if len(res.Events) != 3 || len(res.Raw) != 3 {
		t.Fatalf("got %d events / %d raw, want 3 / 3", len(res.Events), len(res.Raw))
	}
	if res.Coverage == nil {
		t.Fatal("Coverage is nil")
	}
	if res.Coverage.RecordsRead != 3 || res.Coverage.Mapped != 3 || res.Coverage.Unmapped != 0 || res.Coverage.Undated != 3 || res.Coverage.ChunksRead != 1 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	// Event 0: created + modified file without leading slash in raw stream.
	ev0 := res.Events[0]
	if !ev0.Timestamp.IsZero() {
		t.Errorf("ev0.Timestamp = %v, want zero", ev0.Timestamp)
	}
	if ev0.EventType != "macos_fsevents_entry" || ev0.ArtifactType != "macos_fsevents" {
		t.Errorf("ev0 types = %q / %q", ev0.EventType, ev0.ArtifactType)
	}
	if ev0.FilePath != "/Users/alice/Downloads/payload-example.com.sh" {
		t.Errorf("ev0.FilePath = %q", ev0.FilePath)
	}
	if ev0.Extra["fsevents_version"] != "1SLD" {
		t.Errorf("ev0 version = %q, want 1SLD", ev0.Extra["fsevents_version"])
	}
	if ev0.Extra["event_id"] != "65537" || ev0.Extra["event_id_hex"] != "0x0000000000010001" {
		t.Errorf("ev0 event_id = %q / %q", ev0.Extra["event_id"], ev0.Extra["event_id_hex"])
	}
	if _, hasNode := ev0.Extra["node_id"]; hasNode {
		t.Errorf("1SLD event should not have node_id, got %q", ev0.Extra["node_id"])
	}
	if ev0.Extra["is_created"] != "true" || ev0.Extra["is_modified"] != "true" || ev0.Extra["is_file"] != "true" || ev0.Extra["is_dir"] != "false" {
		t.Errorf("ev0 booleans mismatch: %+v", ev0.Extra)
	}
	for _, flagName := range []string{"FileEvent", "Created", "Modified", "IsFile"} {
		if !strings.Contains(ev0.Extra["flags"], flagName) {
			t.Errorf("ev0 flags %q missing %q", ev0.Extra["flags"], flagName)
		}
	}
	if ev0.Extra["claim_note"] == "" {
		t.Errorf("ev0 missing claim_note")
	}
	if res.Raw[0].SourceReference != ev0.SourceReference {
		t.Errorf("Raw[0].SourceReference = %q != Event[0].SourceReference = %q", res.Raw[0].SourceReference, ev0.SourceReference)
	}

	// Event 1: FolderCreated + IsDir.
	ev1 := res.Events[1]
	if ev1.Extra["is_created"] != "true" || ev1.Extra["is_dir"] != "true" || ev1.Extra["is_file"] != "false" {
		t.Errorf("ev1 booleans mismatch: %+v", ev1.Extra)
	}

	// Event 2: root volume "" -> "/" with Mount flag.
	ev2 := res.Events[2]
	if ev2.FilePath != "/" || ev2.Extra["path"] != "/" {
		t.Errorf("ev2 path = %q / %q, want /", ev2.FilePath, ev2.Extra["path"])
	}
	if !strings.Contains(ev2.Extra["flags"], "Mount") {
		t.Errorf("ev2 flags %q missing Mount", ev2.Extra["flags"])
	}
}

func TestParseGzip2SLDAndConcatenatedMultiStream(t *testing.T) {
	page1 := buildSyntheticPage(sig2SLD, 0, []syntheticRecord{
		{
			path:    "private/tmp/staging-example.org/dropper",
			eventID: 500001,
			flags:   flagCreated | flagIsFile | flagPermissionChange,
			nodeID:  11223344,
		},
		{
			path:    "private/tmp/staging-example.org/dropper.old",
			eventID: 500002,
			flags:   flagRenamed | flagRemoved | flagIsFile,
			nodeID:  11223344,
		},
	})
	page2 := buildSyntheticPage(sig2SLD, 0, []syntheticRecord{
		{
			path:    "Library/LaunchDaemons/org.example.agent.plist",
			eventID: 500003,
			flags:   flagCreated | flagInodeMetaMod | flagExtendedAttrModified | flagIsFile,
			nodeID:  55667788,
		},
		{
			path:    "Volumes/Backup-example.net",
			eventID: 500004,
			flags:   flagMount | flagIsDir | flagHidden,
			nodeID:  2,
		},
	})

	// Concatenate two independent gzip streams (standard macOS .fseventsd multi-member layout).
	concat := append(gzipCompress(t, page1), gzipCompress(t, page2)...)
	fp := writeTempFile(t, "000000000007a124", concat)

	p := New()
	var events []string
	received := 0
	undated := 0
	cov, err := p.ParseStream(context.Background(), fp, parsers.ParseContext{
		EvidencePath: ".fseventsd/000000000007a124",
	}, func(batch parsers.ParseResult) error {
		if len(batch.Events) != len(batch.Raw) {
			t.Fatalf("batch mismatch: %d events vs %d raw", len(batch.Events), len(batch.Raw))
		}
		for i, ev := range batch.Events {
			if ev.SourceReference == "" || ev.SourceReference != batch.Raw[i].SourceReference {
				t.Fatalf("source ref mismatch at %d: %q vs %q", i, ev.SourceReference, batch.Raw[i].SourceReference)
			}
			var rawMap map[string]any
			if err := json.Unmarshal([]byte(batch.Raw[i].Raw), &rawMap); err != nil {
				t.Fatalf("invalid raw json: %v", err)
			}
			received++
			if ev.Timestamp.IsZero() {
				undated++
			}
			events = append(events, ev.Extra["event_id"]+":"+ev.Extra["node_id"]+":"+ev.FilePath+":"+ev.Extra["flags"])
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}

	// Verify isolate_stream.go coverage invariants strictly.
	if cov.RecordsRead != 4 || cov.Mapped != 4 || cov.Unmapped != 0 || cov.Undated != 4 || cov.ChunksRead != 2 {
		t.Fatalf("unexpected coverage: %+v", cov)
	}
	if cov.Mapped != received || cov.Mapped+cov.Unmapped != cov.RecordsRead || cov.Undated != undated {
		t.Fatalf("coverage invariant failed: cov=%+v received=%d undated=%d", cov, received, undated)
	}

	if !strings.Contains(events[0], "500001:11223344:/private/tmp/staging-example.org/dropper:") || !strings.Contains(events[0], "PermissionChange") {
		t.Errorf("unexpected event[0]: %s", events[0])
	}
	if !strings.Contains(events[1], "500002:11223344:") || !strings.Contains(events[1], "Renamed") || !strings.Contains(events[1], "Removed") {
		t.Errorf("unexpected event[1]: %s", events[1])
	}
	if !strings.Contains(events[2], "500003:55667788:/Library/LaunchDaemons/org.example.agent.plist:") || !strings.Contains(events[2], "ExtendedAttrModified") {
		t.Errorf("unexpected event[2]: %s", events[2])
	}
	if !strings.Contains(events[3], "500004:2:/Volumes/Backup-example.net:") || !strings.Contains(events[3], "Mount") || !strings.Contains(events[3], "Hidden") {
		t.Errorf("unexpected event[3]: %s", events[3])
	}

	// Verify ParseWithContext matches streaming count.
	res, err := p.Parse(fp)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("Parse returned %d events, want 4", len(res.Events))
	}
	if res.Events[1].Extra["is_renamed"] != "true" || res.Events[1].Extra["is_removed"] != "true" {
		t.Errorf("ev1 renamed/removed flags mismatch: %+v", res.Events[1].Extra)
	}
	if res.Events[2].Extra["is_modified"] != "true" {
		t.Errorf("ev2 is_modified = %q, want true (InodeMetaMod|ExtendedAttrModified)", res.Events[2].Extra["is_modified"])
	}
}

func TestStreamBatchingSinkErrorCancellationAndLimits(t *testing.T) {
	// Generate 600 records across 2 pages to exercise batching (> 256 events).
	recsA := make([]syntheticRecord, 300)
	recsB := make([]syntheticRecord, 300)
	for i := 0; i < 300; i++ {
		recsA[i] = syntheticRecord{
			path:    fmt.Sprintf("Users/alice/example.com/a_%03d.dat", i),
			eventID: uint64(1000 + i),
			flags:   flagCreated | flagIsFile,
			nodeID:  uint64(10000 + i),
		}
		recsB[i] = syntheticRecord{
			path:    fmt.Sprintf("Users/alice/example.com/b_%03d.dat", i),
			eventID: uint64(2000 + i),
			flags:   flagModified | flagIsFile,
			nodeID:  uint64(20000 + i),
		}
	}
	data := append(buildSyntheticPage(sig2SLD, 0, recsA), buildSyntheticPage(sig2SLD, 0, recsB)...)
	fp := writeTempFile(t, "0000000000000600", gzipCompress(t, data))

	p := New()
	batches := 0
	total := 0
	cov, err := p.ParseStream(context.Background(), fp, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		batches++
		if len(batch.Events) > streamBatchEvents {
			t.Errorf("batch size %d exceeded %d", len(batch.Events), streamBatchEvents)
		}
		total += len(batch.Events)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if batches < 3 || total != 600 || cov.Mapped != 600 || cov.Undated != 600 || cov.RecordsRead != 600 {
		t.Fatalf("batching check failed: batches=%d total=%d cov=%+v", batches, total, cov)
	}

	// Sink error must stop immediately.
	stopErr := errors.New("stop-sink")
	calls := 0
	_, err = p.ParseStream(context.Background(), fp, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		calls++
		return stopErr
	})
	if !errors.Is(err, stopErr) || calls != 1 {
		t.Fatalf("sink error propagation failed: err=%v calls=%d", err, calls)
	}

	// Cancelled context stops cleanly before reading.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = p.ParseStream(ctx, fp, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		t.Fatal("sink should not be called on cancelled context")
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Bounded event limit.
	limitedParser := &Parser{maxEvents: 50}
	gotEv := 0
	cov, err = limitedParser.ParseStream(context.Background(), fp, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		gotEv += len(batch.Events)
		return nil
	})
	if !errors.Is(err, ErrEventLimit) {
		t.Fatalf("expected ErrEventLimit, got %v", err)
	}
	if !cov.LimitReached || gotEv != 50 || cov.Mapped != 50 {
		t.Fatalf("event limit state mismatch: gotEv=%d cov=%+v", gotEv, cov)
	}

	// Bounded decompressed byte limit.
	byteLimited := &Parser{maxDecompressedBytes: 256}
	cov, err = byteLimited.ParseStream(context.Background(), fp, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		return nil
	})
	if !errors.Is(err, ErrDecompressedLimit) {
		t.Fatalf("expected ErrDecompressedLimit, got %v", err)
	}
	if !cov.LimitReached {
		t.Fatalf("expected LimitReached=true on decompressed byte cap: %+v", cov)
	}
}
