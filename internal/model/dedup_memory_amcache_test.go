package model

import (
	"maps"
	"testing"
	"time"
)

// amcacheRow builds an event the way internal/parsers/volatility's mapAmcache
// builds it. That function copies the plugin's "Path" column into both
// Event.FilePath and Extra["image_path"], derives ProcessName from it, and
// carries the plugin's remaining columns as extras.
//
// Column set (windows.registry.amcache.Amcache in Volatility 3.28.2):
// EntryType, Path, Company, LastModifyTime, LastModifyTime2, InstallTime,
// CompileTime, SHA1, Service, ProductName, ProductVersion. The plugin emits no
// per-entry key: program_id is used inside the plugin only to pair a Program
// row with its File rows and never reaches Tracefall.
func amcacheRow(at time.Time, extra map[string]string) Event {
	path := extra["image_path"]
	return Event{
		Timestamp: at, EventType: "memory_amcache", ArtifactType: ArtifactMemoryAnalysis,
		FilePath: path, ProcessName: pathBase(path), Extra: extra,
	}
}

// shimcacheRow builds an event the way mapShimcache builds it: "File Path"
// becomes Event.FilePath and Extra["image_path"], and the plugin's Order,
// timestamps, Exec Flag and File Size become extras.
func shimcacheRow(at time.Time, extra map[string]string) Event {
	path := extra["image_path"]
	return Event{
		Timestamp: at, EventType: "memory_shimcache", ArtifactType: ArtifactMemoryAnalysis,
		FilePath: path, ProcessName: pathBase(path), Extra: extra,
	}
}

func pathBase(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '\\' || path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}

// amcacheExtras is the full column set mapAmcache emits. Tests change one
// entry attribute at a time and leave the rest at their empty value.
func amcacheExtras() map[string]string {
	return map[string]string{
		"timestamp_basis": "memory_snapshot", "evidence_kind": "memory",
		"entry_type": "", "sha1": "", "company": "", "service": "",
		"product_name": "", "product_version": "",
		"last_modify_time": "", "last_modify_time2": "", "install_time": "", "compile_time": "",
		"image_path": "",
		"claim_note": "Amcache is an inventory of programs and files Windows recorded. " +
			"Its hash and metadata describe the recorded file, not one that was necessarily executed; an entry can outlive the file.",
	}
}

// An Amcache entry with no SHA-1 is common: program entries (Windows 8
// Root\Programs and Windows 10 InventoryApplication) have no SHA-1 at all,
// and some file rows have none either. sha1+entry_type alone makes every
// such entry of one type the same event, so a second program silently
// disappears at import. The fields below are the entry's recorded name and
// attribution, and every one is emitted by the parser.
func TestDedupHash_MemoryAmcacheEntriesWithoutSHA1StayDistinct(t *testing.T) {
	at := time.Date(2026, 2, 1, 9, 30, 0, 0, time.UTC)

	// A Windows 8 program entry: no Path column at all, no SHA-1, dated by
	// the program key's last write time (the parser's first usable time).
	program := func(product, version, company string) map[string]string {
		e := amcacheExtras()
		e["timestamp_basis"] = "amcache_last_modify"
		e["entry_type"] = "Program"
		e["last_modify_time"] = at.Format(time.RFC3339)
		e["product_name"], e["product_version"], e["company"] = product, version, company
		return e
	}

	// A driver entry: Path is the driver name, SHA-1 is usually present but
	// can be empty when the key name was not a hash and DriverId is missing.
	driver := func(service string) map[string]string {
		e := amcacheExtras()
		e["timestamp_basis"] = "amcache_compile"
		e["entry_type"] = "Driver"
		e["image_path"] = `\Driver\disk`
		e["service"] = service
		return e
	}

	// A file row; the guard below changes only its Path.
	file := func(product string) map[string]string {
		e := amcacheExtras()
		e["entry_type"] = "File"
		e["image_path"] = `C:\Program Files\Vendor\app.exe`
		e["product_name"] = product
		return e
	}

	for _, tc := range []struct {
		name string
		a, b map[string]string
	}{
		{"program name", program("Alpha", "1.0", "Contoso"), program("Beta", "1.0", "Contoso")},
		{"program version", program("Contoso Suite", "1.0", "Contoso"), program("Contoso Suite", "2.0", "Contoso")},
		{"program publisher", program("Contoso Suite", "1.0", "Contoso"), program("Contoso Suite", "1.0", "Fabrikam")},
		{"driver service", driver("disk"), driver("storport")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := amcacheRow(at, tc.a), amcacheRow(at, tc.b)
			// The only pre-existing identity fields (sha1, entry_type)
			// must be equal for this to be a real collapse test.
			if a.Extra["sha1"] != "" || b.Extra["sha1"] != "" || a.Extra["entry_type"] != b.Extra["entry_type"] {
				t.Fatalf("test setup: entries differ in sha1/entry_type, so the case is not the reported one: %+v / %+v", a.Extra, b.Extra)
			}
			if a.ComputeDedupHash() == b.ComputeDedupHash() {
				t.Fatalf("different Amcache entries with no SHA-1 collapsed into one identity")
			}
		})
	}

	// Different Path values already stay distinct through Event.FilePath.
	// This is the shape the parent review described; it is kept as a guard
	// because it is the common case and must not regress.
	first, second := file("Alpha"), file("Alpha")
	second["image_path"] = `C:\Program Files\Vendor\other.exe`
	if amcacheRow(at, first).ComputeDedupHash() == amcacheRow(at, second).ComputeDedupHash() {
		t.Fatal("Amcache entries with different Path values collapsed")
	}
}

// Re-importing the same image must not invent new Amcache events: renderer
// notes, provenance and the timestamp basis are not entry identity.
func TestDedupHash_MemoryAmcacheIdenticalEntriesStillCollapse(t *testing.T) {
	at := time.Date(2026, 2, 1, 9, 30, 0, 0, time.UTC)
	extra := amcacheExtras()
	extra["entry_type"], extra["product_name"] = "Program", "Contoso Suite"
	extra["sha1"], extra["company"] = "", "Contoso"
	a := amcacheRow(at, extra)

	b := amcacheRow(at, maps.Clone(extra))
	b.CollectionID, b.SourceFileID, b.SourceReference = "other-collection", "other-file", "windows.registry.amcache.Amcache row 99"
	b.Parser, b.RawEvidenceID, b.Confidence = "another-renderer", "another-raw", 0.1
	b.Extra["claim_note"] = "a different rendering of the same note"
	if a.ComputeDedupHash() != b.ComputeDedupHash() {
		t.Error("a recollection of the same Amcache entry produced a new event")
	}
}

// ShimcacheMem emits Order from one counter for the whole plugin run, so
// order is already unique per entry in an image, and "File Path" is already
// part of the base identity through FilePath. Two entries with the same order
// and different paths therefore stay distinct today; this is a guard, not a
// reproduction of a loss (see REPORT_ID.md).
func TestDedupHash_MemoryShimcacheSameOrderDifferentPathStaysDistinct(t *testing.T) {
	at := time.Date(2026, 2, 1, 9, 30, 0, 0, time.UTC)
	row := func(path string) Event {
		e := map[string]string{
			"timestamp_basis": "shimcache_last_update", "evidence_kind": "memory",
			"order": "1", "last_modified": "", "last_update": at.Format(time.RFC3339),
			"exec_flag": "true", "file_size": "0x1000", "image_path": path,
			"claim_note": "Shimcache is the application-compatibility cache.",
		}
		return shimcacheRow(at, e)
	}
	if row(`C:\Windows\a.exe`).ComputeDedupHash() == row(`C:\Windows\b.exe`).ComputeDedupHash() {
		t.Fatal("Shimcache entries with the same order but different paths collapsed")
	}
}

// The negative case: one Shimcache entry observed twice, with different
// provenance and renderer text, is still one event.
func TestDedupHash_MemoryShimcacheIdenticalEntriesStillCollapse(t *testing.T) {
	at := time.Date(2026, 2, 1, 9, 30, 0, 0, time.UTC)
	extra := map[string]string{
		"timestamp_basis": "shimcache_last_update", "evidence_kind": "memory",
		"order": "7", "last_modified": "", "last_update": at.Format(time.RFC3339),
		"exec_flag": "false", "file_size": "0x2000", "image_path": `C:\Windows\svchost.exe`,
		"claim_note": "Shimcache is the application-compatibility cache.",
	}
	a := shimcacheRow(at, extra)
	b := shimcacheRow(at, maps.Clone(extra))
	b.CollectionID, b.SourceFileID, b.SourceReference = "other-collection", "other-file", "windows.shimcachemem.ShimcacheMem row 3"
	b.Parser, b.RawEvidenceID, b.Confidence = "another-renderer", "another-raw", 0.1
	b.Extra["claim_note"] = "a different rendering of the same note"
	if a.ComputeDedupHash() != b.ComputeDedupHash() {
		t.Error("a recollection of the same Shimcache entry produced a new event")
	}
}
