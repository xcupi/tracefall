package model

import (
	"maps"
	"testing"
	"time"
)

func shimcacheTestEvent(at time.Time, path, pos, controlSet string) Event {
	return Event{
		Timestamp:    at,
		Host:         "HOST-A",
		EventType:    EventShimcacheEntry,
		ArtifactType: ArtifactShimcache,
		FilePath:     path,
		RegistryPath: `HKLM\SYSTEM\` + controlSet + `\Control\Session Manager\AppCompatCache\AppCompatCache`,
		Parser:       "registry@1",
		Extra: map[string]string{
			"cache_position":    pos,
			"control_set":       controlSet,
			"file_path":         path,
			"last_modified_utc": at.UTC().Format("2006-01-02T15:04:05Z"),
			"evidence_meaning":  "Windows AppCompatCache recorded this file path; presence alone does not prove execution",
			"timestamp_meaning": "File LastModified timestamp from NTFS at cache-write time, not execution time",
		},
	}
}

func TestDedupHash_ShimcacheSameTimestampSamePathDifferentPositionStayDistinct(t *testing.T) {
	at := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	a := shimcacheTestEvent(at, `C:\Windows\System32\cmd.exe`, "0", "ControlSet001")
	b := shimcacheTestEvent(at, `C:\Windows\System32\cmd.exe`, "4", "ControlSet001")
	if a.ComputeDedupHash() == b.ComputeDedupHash() {
		t.Fatal("shimcache entries with identical timestamp and path at different cache_position collapsed")
	}
}

func TestDedupHash_ShimcacheSameTimestampDifferentPathStayDistinct(t *testing.T) {
	at := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	a := shimcacheTestEvent(at, `C:\Windows\System32\cmd.exe`, "0", "ControlSet001")
	b := shimcacheTestEvent(at, `C:\Windows\System32\net.exe`, "0", "ControlSet001")
	if a.ComputeDedupHash() == b.ComputeDedupHash() {
		t.Fatal("shimcache entries with identical timestamp and position but different file_path collapsed")
	}
}

func TestDedupHash_ShimcacheSameSlotDifferentControlSetStayDistinct(t *testing.T) {
	at := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	a := shimcacheTestEvent(at, `C:\Windows\System32\cmd.exe`, "0", "ControlSet001")
	b := shimcacheTestEvent(at, `C:\Windows\System32\cmd.exe`, "0", "ControlSet002")
	// Even if RegistryPath were normalized identically, Extra["control_set"] must separate them.
	b.RegistryPath = a.RegistryPath
	if a.ComputeDedupHash() == b.ComputeDedupHash() {
		t.Fatal("shimcache entries from different control sets collapsed")
	}
}

func TestDedupHash_ShimcacheIdenticalRecollectionCollapses(t *testing.T) {
	at := time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC)
	a := shimcacheTestEvent(at, `C:\Windows\System32\cmd.exe`, "2", "ControlSet001")
	a.CollectionID = "col-1"
	a.SourceFileID = "sf-1"
	a.SourceReference = `shimcache:HKLM\SYSTEM\ControlSet001\Control\Session Manager\AppCompatCache\AppCompatCache#2`

	b := a
	b.Extra = maps.Clone(a.Extra)
	b.CollectionID = "col-2"
	b.SourceFileID = "sf-2"
	b.RawEvidenceID = "raw-2"

	if a.ComputeDedupHash() != b.ComputeDedupHash() {
		t.Error("recollection of the same shimcache entry produced a different dedup hash")
	}
}
