package model

import (
	"testing"
	"time"
)

// The context plugins emit several objects per process at the same snapshot
// time. Their object attributes are identity: without them a privilege list,
// a thread list or a SID list would collapse to one event on import.
func TestDedupHash_MemoryArtifactAttributesRemainDistinct(t *testing.T) {
	at := time.Date(2026, 2, 1, 9, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, typ, field, a, b string
	}{
		{"psxview object", "memory_psxview", "offset", "0x1000", "0x2000"},
		{"hollowing note", "memory_process_hollowing_signal", "notes", "no VAD", "unexpected protection"},
		{"ghosting file object", "memory_process_ghosting_signal", "file_object", "0x0", "0x1"},
		{"masquerade path", "memory_process_masquerade_signal", "peb_image_path", `C:\a.exe`, `C:\b.exe`},
		{"unlinked module base", "memory_unlinked_module", "base", "0x1000", "0x2000"},
		{"suspicious thread", "memory_suspicious_thread", "tid", "100", "200"},
		{"hidden service", "memory_hidden_service", "service_name", "A", "B"},
		{"driver", "memory_driver_without_module", "driver_name", `\Driver\A`, `\Driver\B`},
		{"session", "memory_session", "session_id", "1", "2"},
		{"sid list", "memory_process_sids", "sids", "S-1-5-18", "S-1-5-19"},
		{"privilege", "memory_privilege", "privilege", "SeDebugPrivilege", "SeImpersonatePrivilege"},
		{"dll base", "memory_dll", "base", "0x1000", "0x2000"},
		{"userassist entry", "memory_userassist", "name", `C:\a.exe`, `C:\b.exe`},
		{"scheduled task", "memory_scheduled_task", "task_name", `\A`, `\B`},
		{"shimcache entry", "memory_shimcache", "order", "1", "2"},
		{"amcache entry", "memory_amcache", "sha1", "aa", "bb"},
		{"hive", "memory_hive", "offset", "0x1000", "0x2000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := Event{EventType: tc.typ, ArtifactType: ArtifactMemoryAnalysis, PID: 600, Timestamp: at,
				Extra: map[string]string{tc.field: tc.a}}
			b := a
			b.Extra = map[string]string{tc.field: tc.b}
			if a.ComputeDedupHash() == b.ComputeDedupHash() {
				t.Fatalf("different %s collapsed at the same snapshot time", tc.name)
			}
		})
	}
}

// Re-importing the same analysis must still deduplicate: provenance and
// renderer details are not identity.
func TestDedupHash_MemoryArtifactRecollectionStillCollapses(t *testing.T) {
	at := time.Date(2026, 2, 1, 9, 30, 0, 0, time.UTC)
	a := Event{EventType: "memory_privilege", ArtifactType: ArtifactMemoryAnalysis, PID: 600, Timestamp: at,
		Extra: map[string]string{"privilege": "SeDebugPrivilege"}}
	b := a
	b.CollectionID, b.SourceFileID, b.SourceReference = "other-collection", "other-file", "row 99"
	b.Confidence = 0.1
	if a.ComputeDedupHash() != b.ComputeDedupHash() {
		t.Error("a recollection of the same privilege produced a new event")
	}
}
