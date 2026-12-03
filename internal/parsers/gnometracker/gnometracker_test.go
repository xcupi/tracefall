package gnometracker

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func encodeSQLiteVarint(v uint64) []byte {
	if v < 0x80 {
		return []byte{byte(v)}
	}
	var rev [9]byte
	n := 0
	for v > 0 && n < 8 {
		rev[n] = byte(v & 0x7f)
		v >>= 7
		n++
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		b := rev[n-1-i]
		if i < n-1 {
			b |= 0x80
		}
		out[i] = b
	}
	return out
}

// buildSQLiteTableLeafPage constructs a valid SQLite B-tree leaf table page
// (0x0d) containing (rowid, intID, textURI) cells plus optional raw bytes in
// unallocated free space to simulate deleted/freeblock records.
func buildSQLiteTableLeafPage(pageSize int, isPage1 bool, uris []string, unallocated []byte) []byte {
	page := make([]byte, pageSize)
	hdrOff := 0
	if isPage1 {
		copy(page[0:16], sqliteMagic)
		binary.BigEndian.PutUint16(page[16:18], uint16(pageSize))
		hdrOff = 100
	}

	page[hdrOff] = 0x0d // leaf table B-tree
	binary.BigEndian.PutUint16(page[hdrOff+3:hdrOff+5], uint16(len(uris)))

	cellEnd := pageSize
	ptrs := make([]uint16, 0, len(uris))
	for i, uri := range uris {
		serialText := uint64(len(uri)*2 + 13)
		// Record header: [hdrLen, serial_int1 (1), serial_text]
		stBytes := append([]byte{1}, encodeSQLiteVarint(serialText)...)
		hdrLen := uint64(1 + len(stBytes))
		recHdr := append(encodeSQLiteVarint(hdrLen), stBytes...)
		payload := make([]byte, 0, len(recHdr)+1+len(uri))
		payload = append(payload, recHdr...)
		payload = append(payload, byte(i+1))
		payload = append(payload, []byte(uri)...)

		cell := make([]byte, 0, len(payload)+8)
		cell = append(cell, encodeSQLiteVarint(uint64(len(payload)))...)
		cell = append(cell, encodeSQLiteVarint(uint64(i+1))...)
		cell = append(cell, payload...)

		cellEnd -= len(cell)
		copy(page[cellEnd:], cell)
		ptrs = append(ptrs, uint16(cellEnd))
	}

	binary.BigEndian.PutUint16(page[hdrOff+5:hdrOff+7], uint16(cellEnd))
	ptrPos := hdrOff + 8
	for _, ptr := range ptrs {
		binary.BigEndian.PutUint16(page[ptrPos:ptrPos+2], ptr)
		ptrPos += 2
	}

	if len(unallocated) > 0 && ptrPos+16+len(unallocated) < cellEnd {
		copy(page[ptrPos+16:], unallocated)
	}
	return page
}

// buildSQLiteWAL constructs a valid SQLite WAL file with a 32-byte header and
// one 24-byte-header + pageSize frame per provided page.
func buildSQLiteWAL(pageSize int, frames [][]byte) []byte {
	var wal []byte
	hdr := make([]byte, walHeaderSize)
	binary.BigEndian.PutUint32(hdr[0:4], walMagicLE)
	binary.BigEndian.PutUint32(hdr[4:8], walFormatVer)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(pageSize))
	binary.BigEndian.PutUint32(hdr[16:20], 0x11223344) // salt1
	binary.BigEndian.PutUint32(hdr[20:24], 0x55667788) // salt2
	wal = append(wal, hdr...)

	for idx, pg := range frames {
		fh := make([]byte, walFrameHdr)
		binary.BigEndian.PutUint32(fh[0:4], uint32(idx+2)) // page number >= 2
		binary.BigEndian.PutUint32(fh[4:8], uint32(len(frames)))
		// Vary salt on second frame to simulate historical pre-checkpoint WAL frame.
		if idx == 0 {
			binary.BigEndian.PutUint32(fh[8:12], 0x11223344)
			binary.BigEndian.PutUint32(fh[12:16], 0x55667788)
		} else {
			binary.BigEndian.PutUint32(fh[8:12], 0xAABBCCDD)
			binary.BigEndian.PutUint32(fh[12:16], 0xEEFF0011)
		}
		wal = append(wal, fh...)
		wal = append(wal, pg...)
	}
	return wal
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()
	if p.Name() != "gnometracker@1" {
		t.Fatalf("Name() = %q, want gnometracker@1", p.Name())
	}
	if p.ArtifactType() != ArtifactGnomeTracker {
		t.Fatalf("ArtifactType() = %q, want %q", p.ArtifactType(), ArtifactGnomeTracker)
	}

	for _, okPath := range []string{
		"home/alice/.cache/tracker3/meta.db",
		"home/alice/.cache/tracker3/meta.db-wal",
		"home/alice/.cache/tracker3/http%3A%2F%2Ftracker.api.gnome.org%2Fontology%2Fv3%2Ftracker%23FileSystem.db",
		"home/alice/.cache/tracker3/http%3A%2F%2Ftracker.api.gnome.org%2Fontology%2Fv3%2Ftracker%23FileSystem.db-wal",
		"root/.cache/tracker/meta.db",
		"tracker3/custom-wal",
	} {
		if !p.Detect(okPath) {
			t.Errorf("Detect(%q) = false, want true", okPath)
		}
	}

	for _, badPath := range []string{
		"home/alice/.cache/tracker3/meta.db-shm",
		"home/alice/.cache/tracker3/ontologies.gvdb",
		"home/alice/.cache/tracker3/.hidden.db",
		"home/alice/.config/app/meta.db",
		"var/lib/sqlite/meta.db-wal",
		"etc/tracker3/config.ini",
	} {
		if p.Detect(badPath) {
			t.Errorf("Detect(%q) = true, want false", badPath)
		}
	}

	sqliteHdr := make([]byte, 32)
	copy(sqliteHdr, sqliteMagic)
	if !p.ConfirmContent(sqliteHdr) {
		t.Error("ConfirmContent rejected valid SQLite header")
	}

	walHdr := make([]byte, 32)
	binary.BigEndian.PutUint32(walHdr[0:4], walMagicLE)
	binary.BigEndian.PutUint32(walHdr[4:8], walFormatVer)
	binary.BigEndian.PutUint32(walHdr[8:12], 4096)
	if !p.ConfirmContent(walHdr) {
		t.Error("ConfirmContent rejected valid SQLite WAL header")
	}

	for _, badHdr := range [][]byte{
		nil,
		[]byte("not a sqlite file"),
		{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00},
	} {
		if p.ConfirmContent(badHdr) {
			t.Errorf("ConfirmContent accepted invalid header %q", string(badHdr))
		}
	}
}

func TestParseSQLiteDBPagesAndUnallocatedDeletedEntries(t *testing.T) {
	const pageSize = 4096

	// Page 1: live cells (with printable ASCII right after in adjacent cells to verify exact length).
	liveURIs := []string{
		"file:///home/alice",
		"file:///home/alice/Documents",
		"file:///home/alice/Documents/Finance",
		"file:///home/alice/Documents/Finance/q4_report.pdf",
		"file:///home/alice/Downloads/staged%20backup.zip",
		"file:///home/alice/Downloads/scanner",
		"file:///home/alice/Downloads/deploy.sh",
	}
	// Unallocated free space on page 1 simulates deleted Tracker records with
	// trailing control bytes and adjacent concatenated URIs/schemes.
	unalloc := append([]byte(nil), []byte("\x00\x05file:///home/alice/.hidden_drop/exfil.tar.gz\x00\x03")...)
	unalloc = append(unalloc, []byte("file:///tmp/.agent_binhttp://tracker.api.gnome.org/ontology/v3/nfo#FileDataObject")...)
	unalloc = append(unalloc, []byte("\x00file:///home/alice/Downloads/staged%20backup.zip\x00")...) // duplicate of live cell

	p1 := buildSQLiteTableLeafPage(pageSize, true, liveURIs, unalloc)
	// Page 2: another table leaf with an archive in /tmp and a normal image file.
	p2 := buildSQLiteTableLeafPage(pageSize, false, []string{
		"file:///tmp/bundle.7z",
		"file:///home/alice/Pictures/vacation.jpg",
	}, nil)

	dbBytes := append(p1, p2...)
	rel := "home/alice/.cache/tracker3/http%3A%2F%2Ftracker.api.gnome.org%2Fontology%2Fv3%2Ftracker%23FileSystem.db"
	dir := t.TempDir()
	full := filepath.Join(dir, "FileSystem.db")
	if err := os.WriteFile(full, dbBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}

	// 7 live + 2 unique unallocated + 2 on page 2 = 11 unique paths (duplicate staged backup.zip deduplicated).
	if len(res.Events) != 11 {
		t.Fatalf("got %d events, want 11: %+v", len(res.Events), res.Events)
	}
	if len(res.Raw) != len(res.Events) {
		t.Fatalf("Raw len %d != Events len %d", len(res.Raw), len(res.Events))
	}
	if res.Coverage == nil || res.Coverage.Mapped != 11 || res.Coverage.Undated != 11 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	byPath := make(map[string]model.Event, len(res.Events))
	seenHashes := make(map[string]bool, len(res.Events))
	for _, ev := range res.Events {
		if ev.ArtifactType != ArtifactGnomeTracker {
			t.Errorf("ArtifactType = %q, want %q", ev.ArtifactType, ArtifactGnomeTracker)
		}
		if ev.EventType != EventGnomeTrackerIndexedFile {
			t.Errorf("EventType = %q, want %q", ev.EventType, EventGnomeTrackerIndexedFile)
		}
		if !ev.Timestamp.IsZero() {
			t.Errorf("event %q must have zero Timestamp", ev.FilePath)
		}
		if ev.Extra["tracker_source_db"] != rel {
			t.Errorf("tracker_source_db = %q, want %q", ev.Extra["tracker_source_db"], rel)
		}
		if ev.Extra["tracker_uri"] == "" {
			t.Errorf("event %q missing tracker_uri", ev.FilePath)
		}
		h := ev.ComputeDedupHash()
		if seenHashes[h] {
			t.Errorf("duplicate dedup hash for %q", ev.FilePath)
		}
		seenHashes[h] = true
		byPath[ev.FilePath] = ev
	}

	// Verify percent-decoding and exact cell preference on duplicate.
	zipEv, ok := byPath["/home/alice/Downloads/staged backup.zip"]
	if !ok {
		t.Fatalf("missing percent-decoded /home/alice/Downloads/staged backup.zip; got keys: %v", keysOf(byPath))
	}
	if zipEv.Extra["suspicious_staging_hint"] != "true" || !strings.Contains(zipEv.Extra["suspicious_staging_reasons"], "archive_file") {
		t.Errorf("zip event not flagged as archive staging hint: %+v", zipEv.Extra)
	}
	if zipEv.Extra["tracker_source_region"] != "sqlite_cell" {
		t.Errorf("expected sqlite_cell for live cell, got %q", zipEv.Extra["tracker_source_region"])
	}
	if zipEv.User != "alice" {
		t.Errorf("expected User=alice, got %q", zipEv.User)
	}

	// Verify unallocated deleted archive and adjacent-scheme trimming on /tmp/.agent_bin.
	deletedTar, ok := byPath["/home/alice/.hidden_drop/exfil.tar.gz"]
	if !ok {
		t.Fatalf("missing deleted unallocated tar.gz entry")
	}
	if deletedTar.Extra["suspicious_staging_hint"] != "true" ||
		!strings.Contains(deletedTar.Extra["suspicious_staging_reasons"], "archive_file") ||
		!strings.Contains(deletedTar.Extra["suspicious_staging_reasons"], "hidden_path") {
		t.Errorf("deleted tar.gz unexpected hints: %+v", deletedTar.Extra)
	}
	if deletedTar.Extra["tracker_source_region"] != "sqlite_unallocated" {
		t.Errorf("expected sqlite_unallocated, got %q", deletedTar.Extra["tracker_source_region"])
	}

	tmpHidden, ok := byPath["/tmp/.agent_bin"]
	if !ok {
		t.Fatalf("missing /tmp/.agent_bin (adjacent http:// scheme must be trimmed cleanly); keys=%v", keysOf(byPath))
	}
	if tmpHidden.Extra["suspicious_staging_hint"] != "true" {
		t.Errorf("expected /tmp/.agent_bin flagged suspicious: %+v", tmpHidden.Extra)
	}

	// Verify executable-like & extensionless binary candidates are flagged.
	for _, wantSusp := range []string{
		"/home/alice/Downloads/scanner",
		"/home/alice/Downloads/deploy.sh",
		"/tmp/bundle.7z",
	} {
		ev, ok := byPath[wantSusp]
		if !ok {
			t.Fatalf("missing expected path %q", wantSusp)
		}
		if ev.Extra["suspicious_staging_hint"] != "true" {
			t.Errorf("%q expected suspicious_staging_hint=true, got %+v", wantSusp, ev.Extra)
		}
	}

	// Verify benign directories and normal user documents are NOT flagged.
	for _, wantBenign := range []string{
		"/home/alice",
		"/home/alice/Documents",
		"/home/alice/Documents/Finance",
		"/home/alice/Documents/Finance/q4_report.pdf",
		"/home/alice/Pictures/vacation.jpg",
	} {
		ev, ok := byPath[wantBenign]
		if !ok {
			t.Fatalf("missing expected benign path %q", wantBenign)
		}
		if ev.Extra["suspicious_staging_hint"] != "" {
			t.Errorf("benign path %q unexpectedly flagged suspicious: %+v", wantBenign, ev.Extra)
		}
	}
}

func TestParseSQLiteWALDeletedArchivesAndBinaries(t *testing.T) {
	const pageSize = 4096

	// Frame 1 (active WAL salt): current indexed files.
	frame1 := buildSQLiteTableLeafPage(pageSize, false, []string{
		"file:///home/bob/Documents/readme.txt",
		"file:///home/bob/Downloads/export.tgz",
	}, nil)

	// Frame 2 (historical pre-checkpoint WAL salt): previously staged & deleted archive + binary!
	frame2Unalloc := []byte("\x00\x09file:///home/bob/.cache_stage/archive.rar\x00\x04file:///tmp/net_tool\x00")
	frame2 := buildSQLiteTableLeafPage(pageSize, false, []string{
		"file:///home/bob/Downloads/moved_payload.elf",
	}, frame2Unalloc)

	walBytes := buildSQLiteWAL(pageSize, [][]byte{frame1, frame2})
	rel := "home/bob/.cache/tracker3/meta.db-wal"
	dir := t.TempDir()
	full := filepath.Join(dir, "meta.db-wal")
	if err := os.WriteFile(full, walBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(full, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext WAL: %v", err)
	}
	if len(res.Events) != 5 {
		t.Fatalf("got %d events, want 5: %+v", len(res.Events), res.Events)
	}

	byPath := make(map[string]model.Event, len(res.Events))
	for _, ev := range res.Events {
		byPath[ev.FilePath] = ev
	}

	if ev, ok := byPath["/home/bob/Documents/readme.txt"]; !ok || ev.Extra["suspicious_staging_hint"] != "" {
		t.Errorf("readme.txt should be benign, got ok=%v ev=%+v", ok, ev)
	}
	for _, p := range []string{
		"/home/bob/Downloads/export.tgz",
		"/home/bob/Downloads/moved_payload.elf",
		"/home/bob/.cache_stage/archive.rar",
		"/tmp/net_tool",
	} {
		ev, ok := byPath[p]
		if !ok {
			t.Fatalf("missing expected WAL path %q; keys=%v", p, keysOf(byPath))
		}
		if ev.Extra["suspicious_staging_hint"] != "true" {
			t.Errorf("WAL path %q should have suspicious_staging_hint=true: %+v", p, ev.Extra)
		}
		if !strings.HasPrefix(ev.Extra["tracker_source_region"], "wal_") {
			t.Errorf("WAL path %q expected wal_* region, got %q", p, ev.Extra["tracker_source_region"])
		}
	}
}

func keysOf(m map[string]model.Event) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
