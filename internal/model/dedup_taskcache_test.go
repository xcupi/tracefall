package model

import (
	"testing"
	"time"
)

func TestDedupHash_TaskCacheDistinguishedByGUIDAndPath(t *testing.T) {
	ts := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	base := Event{
		EventType:    EventTaskCacheEntry,
		ArtifactType: ArtifactTaskCache,
		Timestamp:    ts,
		Host:         "HOST-A",
		CommandLine:  `C:\Tools\worker.exe --run`,
		FilePath:     `C:\Tools\worker.exe`,
		RegistryPath: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks`,
		Extra: map[string]string{
			"task_guid": "{11111111-2222-3333-4444-555555555555}",
			"task_path": `\Custom\MaintenanceTask`,
		},
	}

	// Same task re-collected in another collection must deduplicate.
	recollected := base
	recollected.CaseID = "case-2"
	recollected.CollectionID = "col-2"
	recollected.SourceFileID = "sf-2"
	recollected.SourceReference = "taskcache:other"
	if base.ComputeDedupHash() != recollected.ComputeDedupHash() {
		t.Fatal("same TaskCache entry across collections produced different dedup hashes")
	}

	// Different task_guid with identical timestamp/command/path must stay distinct.
	diffGUID := base
	diffGUID.Extra = map[string]string{
		"task_guid": "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
		"task_path": `\Custom\MaintenanceTask`,
	}
	if base.ComputeDedupHash() == diffGUID.ComputeDedupHash() {
		t.Fatal("distinct task_guid values collapsed into the same dedup hash")
	}

	// Different task_path with identical GUID/timestamp/command must stay distinct.
	diffPath := base
	diffPath.Extra = map[string]string{
		"task_guid": "{11111111-2222-3333-4444-555555555555}",
		"task_path": `\Custom\BackupTask`,
	}
	if base.ComputeDedupHash() == diffPath.ComputeDedupHash() {
		t.Fatal("distinct task_path values collapsed into the same dedup hash")
	}
}
