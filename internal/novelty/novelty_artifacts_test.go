package novelty

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

// Memory artifact event types, as internal/parsers/volatility/artifacts.go
// declares them. They are spelled here rather than imported so this package
// keeps its single dependency on internal/model; the API fixture exercises the
// same literals through parser-shaped events.
const (
	memoryScheduledTaskName = "memory_scheduled_task"
	memoryHiddenServiceName = "memory_hidden_service"
	memoryAmcacheName       = "memory_amcache"
	memoryShimcacheName     = "memory_shimcache"
	memoryUserAssistName    = "memory_userassist"
	memoryDLLName           = "memory_dll"
	memorySessionName       = "memory_session"
	memoryPrivilegeName     = "memory_privilege"
	memoryProcessSIDsName   = "memory_process_sids"
	memoryPsXViewName       = "memory_psxview"
	memoryHollowingName     = "memory_process_hollowing_signal"
	memoryGhostingName      = "memory_process_ghosting_signal"
	memoryMasqueradeName    = "memory_process_masquerade_signal"
	memoryUnlinkedModule    = "memory_unlinked_module"
	memorySuspiciousThread  = "memory_suspicious_thread"
	memoryDriverNoModule    = "memory_driver_without_module"
	memoryHiveName          = "memory_hive"
)

func artifactMemEvent(id, eventType string, extra map[string]string) model.Event {
	e := memEvent(id, eventType, snapshotTime, extra)
	e.Host = "HOST-B"
	return e
}

func artifactDiskEvent(id, eventType, artifact string, extra map[string]string) model.Event {
	e := diskEvent(id, eventType, artifact, snapshotTime.Add(-time.Hour), extra)
	e.Host = "HOST-B"
	return e
}

// ---------------------------------------------------------------- tasks

func TestCompare_ScheduledTaskNameAndAction(t *testing.T) {
	mem := []model.Event{
		artifactMemEvent("m-task-yes", memoryScheduledTaskName, map[string]string{
			"task_name": `\Microsoft\Windows\UpdateOrchestrator\Schedule Scan`,
			"action":    `C:\Windows\System32\usoclient.exe`,
		}),
		artifactMemEvent("m-task-ghost", memoryScheduledTaskName, map[string]string{
			"task_name": `\Evil\Updater`,
			"action":    `C:\Users\Public\upd.exe`,
		}),
		artifactMemEvent("m-task-changed", memoryScheduledTaskName, map[string]string{
			"task_name": `\Contoso\Agent`,
			"action":    `C:\Program Files\Contoso\new.exe`,
		}),
	}
	disk := []model.Event{
		artifactDiskEvent("d-task-yes", model.EventScheduledTaskCreate, model.ArtifactScheduledTask, map[string]string{
			"task_name": "Schedule Scan",
			"task_path": `\Microsoft\Windows\UpdateOrchestrator\Schedule Scan`,
		}),
		artifactDiskEvent("d-task-changed", model.EventScheduledTaskCreate, model.ArtifactScheduledTask, map[string]string{
			"task_name": "Agent",
			"task_path": `\Contoso\Agent`,
		}),
	}
	disk[0].ProcessPath = `C:\Windows\System32\usoclient.exe`
	disk[0].CommandLine = `C:\Windows\System32\usoclient.exe StartScan`
	disk[1].ProcessPath = `C:\Program Files\Contoso\old.exe`
	disk[1].CommandLine = `C:\Program Files\Contoso\old.exe /run`

	got := Compare(mem, disk, Options{})

	yes := findResult(t, got, "m-task-yes")
	if yes.Kind != KindScheduledTask || yes.Status != StatusAlsoOnDisk {
		t.Fatalf("task with the same name and action = %+v, want kind %s also_on_disk", yes, KindScheduledTask)
	}
	if len(yes.DiskEventIDs) != 1 || yes.DiskEventIDs[0] != "d-task-yes" {
		t.Errorf("disk references = %v, want [d-task-yes]", yes.DiskEventIDs)
	}

	ghost := findResult(t, got, "m-task-ghost")
	if ghost.Status != StatusMemoryOnly {
		t.Errorf("task absent from disk = %s, want %s", ghost.Status, StatusMemoryOnly)
	}

	changed := findResult(t, got, "m-task-changed")
	if changed.Status != StatusNameOnDiskOtherTime {
		t.Fatalf("task whose name exists with a different action = %s, want %s", changed.Status, StatusNameOnDiskOtherTime)
	}
	if len(changed.DiskEventIDs) != 1 || changed.DiskEventIDs[0] != "d-task-changed" {
		t.Errorf("disk references = %v, want [d-task-changed]", changed.DiskEventIDs)
	}
	if note := strings.ToLower(changed.Note); !strings.Contains(note, "action") {
		t.Errorf("note %q does not say the action differed", changed.Note)
	}
}

func TestCompare_ScheduledTaskNameOnlyDiskRecord(t *testing.T) {
	mem := []model.Event{artifactMemEvent("m-task", memoryScheduledTaskName, map[string]string{
		"task_name": `\Microsoft\Windows\Foo`,
		"action":    `C:\Windows\foo.exe`,
	})}
	// A TaskScheduler operational record (106: registered) names the task but
	// carries no action path.
	disk := []model.Event{artifactDiskEvent("d-task-evtx", model.EventScheduledTaskChange, model.ArtifactWindowsEventLog, map[string]string{
		"task_name": `\Microsoft\Windows\Foo`,
	})}

	r := findResult(t, Compare(mem, disk, Options{}), "m-task")
	if r.Status != StatusAlsoOnDisk {
		t.Fatalf("task named only by an EVTX change record = %s, want %s", r.Status, StatusAlsoOnDisk)
	}
	if note := strings.ToLower(r.Note); !strings.Contains(note, "action") {
		t.Errorf("note %q does not say only the name could be compared", r.Note)
	}
}

func TestCompare_ScheduledTaskDeviceActionPath(t *testing.T) {
	mem := []model.Event{artifactMemEvent("m-task", memoryScheduledTaskName, map[string]string{
		"task_name": `\Acme\Updater`,
		"action":    `\Device\HarddiskVolume3\Windows\Temp\upd.exe`,
	})}
	disk := []model.Event{artifactDiskEvent("d-task", model.EventScheduledTaskCreate, model.ArtifactScheduledTask, map[string]string{
		"task_name": "Updater",
		"task_path": `\Acme\Updater`,
	})}
	disk[0].ProcessPath = `C:\Windows\Temp\upd.exe`

	r := findResult(t, Compare(mem, disk, Options{}), "m-task")
	if r.Status != StatusAlsoOnDisk {
		t.Fatalf("device-form action path = %s, want %s", r.Status, StatusAlsoOnDisk)
	}
	if note := strings.ToLower(r.Note); !strings.Contains(note, "device") || !strings.Contains(note, "c:") {
		t.Errorf("note %q does not say the device path was compared as C:", r.Note)
	}
}

func TestCompare_ScheduledTaskBaseNameAmbiguous(t *testing.T) {
	mem := []model.Event{artifactMemEvent("m-task", memoryScheduledTaskName, map[string]string{
		"task_name": "Updater",
		"action":    `C:\Users\Public\upd.exe`,
	})}
	disk := []model.Event{
		artifactDiskEvent("d-acme", model.EventScheduledTaskCreate, model.ArtifactScheduledTask, map[string]string{
			"task_name": "Updater", "task_path": `\Acme\Updater`,
		}),
		artifactDiskEvent("d-evil", model.EventScheduledTaskCreate, model.ArtifactScheduledTask, map[string]string{
			"task_name": "Updater", "task_path": `\Evil\Updater`,
		}),
	}
	r := findResult(t, Compare(mem, disk, Options{}), "m-task")
	if r.Status != StatusUncomparable {
		t.Fatalf("a base name shared by two disk tasks = %s, want %s (never a silent pick)", r.Status, StatusUncomparable)
	}
	note := strings.ToLower(r.Note)
	for _, want := range []string{`acme\updater`, `evil\updater`} {
		if !strings.Contains(note, want) {
			t.Errorf("ambiguous note %q does not list %q", r.Note, want)
		}
	}
}

func TestCompare_ServiceNameOnlyRow(t *testing.T) {
	mem := []model.Event{artifactMemEvent("m-svc", model.EventMemoryService, map[string]string{
		"service_name": "NoPathSvc",
	})}
	disk := []model.Event{artifactDiskEvent("d-svc", model.EventServiceInstall, model.ArtifactWindowsEventLog, map[string]string{
		"service_name": "NoPathSvc",
	})}
	disk[0].FilePath = `C:\Vendor\svc.exe`

	r := findResult(t, Compare(mem, disk, Options{}), "m-svc")
	if r.Status != StatusAlsoOnDisk {
		t.Fatalf("service named on disk with no memory binary path = %s, want %s", r.Status, StatusAlsoOnDisk)
	}
	if note := strings.ToLower(r.Note); !strings.Contains(note, "binary path") {
		t.Errorf("note %q does not say only the name was compared", r.Note)
	}
}

// ---------------------------------------------------------------- services

func TestCompare_ServiceNameAndImagePath(t *testing.T) {
	mem := []model.Event{
		artifactMemEvent("m-svc-yes", model.EventMemoryService, map[string]string{
			"service_name": "AcmeSvc",
			"binary":       `\Device\HarddiskVolume2\ProgramData\Acme\acme.exe -k netsvcs`,
		}),
		artifactMemEvent("m-svc-ghost", model.EventMemoryService, map[string]string{
			"service_name": "GhostSvc",
			"binary":       `C:\Ghost\ghost.exe`,
		}),
		artifactMemEvent("m-svc-changed", memoryHiddenServiceName, map[string]string{
			"service_name": "ChangedSvc",
			"image_path":   `C:\Vendor\new.exe`,
		}),
	}
	disk := []model.Event{
		artifactDiskEvent("d-svc-yes", model.EventServiceInstall, model.ArtifactWindowsEventLog, map[string]string{
			"service_name": "AcmeSvc",
		}),
		artifactDiskEvent("d-svc-changed", model.EventServiceInstall, model.ArtifactWindowsEventLog, map[string]string{
			"service_name": "ChangedSvc",
		}),
	}
	disk[0].FilePath = `C:\ProgramData\Acme\acme.exe -k netsvcs`
	disk[0].ProcessPath = disk[0].FilePath
	disk[1].FilePath = `C:\Vendor\old.exe`
	disk[1].ProcessPath = disk[1].FilePath

	got := Compare(mem, disk, Options{})

	yes := findResult(t, got, "m-svc-yes")
	if yes.Kind != KindService || yes.Status != StatusAlsoOnDisk {
		t.Fatalf("service with the same name and image path = %+v, want kind %s also_on_disk", yes, KindService)
	}
	if len(yes.DiskEventIDs) != 1 || yes.DiskEventIDs[0] != "d-svc-yes" {
		t.Errorf("disk references = %v, want [d-svc-yes]", yes.DiskEventIDs)
	}
	if note := strings.ToLower(yes.Note); !strings.Contains(note, "device") {
		t.Errorf("note %q does not say the device-form path was mapped to a drive", yes.Note)
	}

	if r := findResult(t, got, "m-svc-ghost"); r.Status != StatusMemoryOnly {
		t.Errorf("service absent from disk = %s, want %s", r.Status, StatusMemoryOnly)
	}
	changed := findResult(t, got, "m-svc-changed")
	if changed.Status != StatusNameOnDiskOtherTime {
		t.Fatalf("service whose name exists with a different image path = %s, want %s", changed.Status, StatusNameOnDiskOtherTime)
	}
	if note := strings.ToLower(changed.Note); !strings.Contains(note, "image path") && !strings.Contains(note, "binary") {
		t.Errorf("note %q does not say the binary differed", changed.Note)
	}
}

func TestCompare_ServiceRegistryImagePath(t *testing.T) {
	mem := []model.Event{artifactMemEvent("m-svc", memoryHiddenServiceName, map[string]string{
		"service_name": "RegSvc",
		"image_path":   `C:\Windows\regsvc.exe`,
	})}
	disk := []model.Event{artifactDiskEvent("d-svc-reg", model.EventRegistryPersistence, model.ArtifactRegistryHive, map[string]string{
		"registry_persistence_type": "service_image_path",
	})}
	disk[0].RegistryPath = `HKLM\SYSTEM\ControlSet001\Services\RegSvc\ImagePath`
	disk[0].FilePath = `C:\Windows\regsvc.exe`

	r := findResult(t, Compare(mem, disk, Options{}), "m-svc")
	if r.Status != StatusAlsoOnDisk {
		t.Fatalf("hidden service present in the SYSTEM Services key = %s, want %s", r.Status, StatusAlsoOnDisk)
	}
	if len(r.DiskEventIDs) != 1 || r.DiskEventIDs[0] != "d-svc-reg" {
		t.Errorf("disk references = %v, want [d-svc-reg]", r.DiskEventIDs)
	}
}

// ---------------------------------------------------------------- amcache

func TestCompare_AmcachePathAndHash(t *testing.T) {
	mem := []model.Event{
		artifactMemEvent("m-am-yes", memoryAmcacheName, map[string]string{
			"image_path": `C:\Program Files\Acme\acme.exe`, "sha1": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		}),
		artifactMemEvent("m-am-ghost", memoryAmcacheName, map[string]string{
			"image_path": `C:\Temp\ghost.exe`, "sha1": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
		}),
		artifactMemEvent("m-am-rehash", memoryAmcacheName, map[string]string{
			"image_path": `C:\Program Files\Acme\tool.exe`, "sha1": "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
		}),
		artifactMemEvent("m-am-moved", memoryAmcacheName, map[string]string{
			"image_path": `D:\Moved\acme.exe`, "sha1": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		}),
		artifactMemEvent("m-am-hashonly", memoryAmcacheName, map[string]string{
			"entry_type": "File", "sha1": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		}),
	}
	disk := []model.Event{
		artifactDiskEvent("d-am-yes", model.EventAmcacheApplication, model.ArtifactAmcache, map[string]string{
			"application_path": `C:\Program Files\Acme\Acme.exe`, "sha1": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		}),
		artifactDiskEvent("d-am-hash", model.EventAmcacheApplication, model.ArtifactAmcache, map[string]string{
			"application_path": `C:\Program Files\Acme\other.exe`, "sha1": "ffffffffffffffffffffffffffffffffffffffff",
		}),
		artifactDiskEvent("d-am-rehash", model.EventAmcacheApplication, model.ArtifactAmcache, map[string]string{
			"application_path": `C:\Program Files\Acme\tool.exe`, "sha1": "cccccccccccccccccccccccccccccccccccccccc",
		}),
	}
	disk[0].FilePath = `C:\Program Files\Acme\Acme.exe`
	disk[1].FilePath = `C:\Program Files\Acme\other.exe`
	disk[2].FilePath = `C:\Program Files\Acme\tool.exe`

	got := Compare(mem, disk, Options{})

	yes := findResult(t, got, "m-am-yes")
	if yes.Kind != KindAmcache || yes.Status != StatusAlsoOnDisk || len(yes.DiskEventIDs) != 1 || yes.DiskEventIDs[0] != "d-am-yes" {
		t.Fatalf("Amcache path with the same SHA-1 = %+v, want also_on_disk with d-am-yes", yes)
	}
	if r := findResult(t, got, "m-am-ghost"); r.Status != StatusMemoryOnly {
		t.Errorf("Amcache entry absent from disk = %s, want %s", r.Status, StatusMemoryOnly)
	}
	rehash := findResult(t, got, "m-am-rehash")
	if rehash.Status != StatusNameOnDiskOtherTime {
		t.Fatalf("same Amcache path with a different SHA-1 = %s, want %s", rehash.Status, StatusNameOnDiskOtherTime)
	}
	if note := strings.ToLower(rehash.Note); !strings.Contains(note, "sha-1") {
		t.Errorf("note %q does not say the SHA-1 differed", rehash.Note)
	}
	moved := findResult(t, got, "m-am-moved")
	if moved.Status != StatusAlsoOnDisk || len(moved.DiskEventIDs) != 1 || moved.DiskEventIDs[0] != "d-am-yes" {
		t.Fatalf("same SHA-1 at another path = %+v, want also_on_disk with d-am-yes", moved)
	}
	if note := strings.ToLower(moved.Note); !strings.Contains(note, "sha-1") || !strings.Contains(note, "path") {
		t.Errorf("note %q does not say the match came from the SHA-1 at another path", moved.Note)
	}
	hashOnly := findResult(t, got, "m-am-hashonly")
	if hashOnly.Status != StatusAlsoOnDisk || len(hashOnly.DiskEventIDs) != 1 || hashOnly.DiskEventIDs[0] != "d-am-yes" {
		t.Fatalf("Amcache entry with only a SHA-1 = %+v, want also_on_disk with d-am-yes", hashOnly)
	}
}

func TestCompare_ShimcacheWithoutDiskParserIsUncomparable(t *testing.T) {
	mem := []model.Event{artifactMemEvent("m-shim", memoryShimcacheName, map[string]string{
		"image_path": `C:\Temp\shimmed.exe`,
	})}
	mem[0].FilePath = `C:\Temp\shimmed.exe`

	r := findResult(t, Compare(mem, nil, Options{}), "m-shim")
	if r.Kind != KindShimcache {
		t.Errorf("kind = %q, want %q", r.Kind, KindShimcache)
	}
	if r.Status != StatusUncomparable {
		t.Fatalf("memory Shimcache entry = %s, want %s (Tracefall has no disk Shimcache parser)", r.Status, StatusUncomparable)
	}
	if note := strings.ToLower(r.Note); !strings.Contains(note, "shimcache") || !strings.Contains(note, "disk") {
		t.Errorf("note %q does not say there is no disk Shimcache parser", r.Note)
	}
}

// ---------------------------------------------------------------- userassist

func TestCompare_UserAssistNameAndTime(t *testing.T) {
	at := time.Date(2026, 10, 21, 9, 5, 40, 0, time.UTC)
	mem := []model.Event{
		artifactMemEvent("m-ua-yes", memoryUserAssistName, map[string]string{
			"name": `C:\Windows\System32\notepad.exe`, "timestamp_basis": "userassist_last_updated",
			"last_updated": at.Format(time.RFC3339),
		}),
		artifactMemEvent("m-ua-ghost", memoryUserAssistName, map[string]string{
			"name": `C:\Temp\evil.exe`, "timestamp_basis": "userassist_last_updated",
			"last_updated": at.Add(time.Minute).Format(time.RFC3339),
		}),
		artifactMemEvent("m-ua-other", memoryUserAssistName, map[string]string{
			"name": `C:\Tools\app.exe`, "timestamp_basis": "userassist_last_updated",
			"last_updated": at.Add(-time.Hour).Format(time.RFC3339),
		}),
		artifactMemEvent("m-ua-bare", memoryUserAssistName, map[string]string{
			"name": "calc.exe", "timestamp_basis": "memory_snapshot",
		}),
	}
	mem[0].Timestamp = at
	mem[1].Timestamp = at.Add(time.Minute)
	mem[2].Timestamp = at.Add(-time.Hour)
	mem[3].Timestamp = snapshotTime

	disk := []model.Event{
		artifactDiskEvent("d-ua-yes", model.EventUserAssistActivity, model.ArtifactUserAssist, map[string]string{
			"decoded_name": `C:\Windows\System32\notepad.exe`,
		}),
		artifactDiskEvent("d-ua-other", model.EventUserAssistActivity, model.ArtifactUserAssist, map[string]string{
			"decoded_name": `C:\Tools\app.exe`,
		}),
		artifactDiskEvent("d-ua-bare", model.EventUserAssistActivity, model.ArtifactUserAssist, map[string]string{
			"decoded_name": `C:\Windows\System32\calc.exe`,
		}),
	}
	disk[0].Timestamp = at
	disk[0].FilePath = `C:\Windows\System32\notepad.exe`
	disk[1].Timestamp = at
	disk[1].FilePath = `C:\Tools\app.exe`
	disk[2].FilePath = `C:\Windows\System32\calc.exe`

	got := Compare(mem, disk, Options{})

	yes := findResult(t, got, "m-ua-yes")
	if yes.Kind != KindUserAssist || yes.Status != StatusAlsoOnDisk {
		t.Fatalf("UserAssist entry with the same path and time = %+v, want also_on_disk", yes)
	}
	if r := findResult(t, got, "m-ua-ghost"); r.Status != StatusMemoryOnly {
		t.Errorf("UserAssist entry absent from disk = %s, want %s", r.Status, StatusMemoryOnly)
	}
	other := findResult(t, got, "m-ua-other")
	if other.Status != StatusNameOnDiskOtherTime {
		t.Fatalf("same UserAssist item at another time = %s, want %s", other.Status, StatusNameOnDiskOtherTime)
	}
	if note := strings.ToLower(other.Note); !strings.Contains(note, "time") && !strings.Contains(note, "window") {
		t.Errorf("note %q does not say the recorded time differed", other.Note)
	}
	bare := findResult(t, got, "m-ua-bare")
	if bare.Status != StatusAlsoOnDisk {
		t.Fatalf("bare UserAssist name matching a disk path basename = %s, want %s", bare.Status, StatusAlsoOnDisk)
	}
	if note := strings.ToLower(bare.Note); !strings.Contains(note, "name") {
		t.Errorf("note %q does not say only the name was compared", bare.Note)
	}
}

// ---------------------------------------------------------------- DLL

func TestCompare_DLLDevicePathAgainstDiskFileRecords(t *testing.T) {
	mem := []model.Event{
		artifactMemEvent("m-dll-mft", memoryDLLName, map[string]string{
			"image_path": `\Device\HarddiskVolume2\Users\Bob\AppData\Local\Temp\payload.dll`,
		}),
		artifactMemEvent("m-dll-usn", memoryDLLName, map[string]string{
			"image_path": `C:\Windows\Temp\b.dll`,
		}),
		artifactMemEvent("m-dll-amcache", memoryDLLName, map[string]string{
			"image_path": `C:\Windows\Temp\c.dll`,
		}),
		artifactMemEvent("m-dll-ghost", memoryDLLName, map[string]string{
			"image_path": `C:\Users\Bob\AppData\Roaming\ghost.dll`,
		}),
	}
	mem[0].FilePath = `\Device\HarddiskVolume2\Users\Bob\AppData\Local\Temp\payload.dll`
	mem[1].FilePath = `C:\Windows\Temp\b.dll`
	mem[2].FilePath = `C:\Windows\Temp\c.dll`
	mem[3].FilePath = `C:\Users\Bob\AppData\Roaming\ghost.dll`

	disk := []model.Event{
		artifactDiskEvent("d-mft", model.EventFilesystemModified, model.ArtifactMFT, map[string]string{}),
		artifactDiskEvent("d-usn", model.EventUsnModify, model.ArtifactUsnJournal, map[string]string{}),
		artifactDiskEvent("d-amy", model.EventAmcacheApplication, model.ArtifactAmcache, map[string]string{
			"application_path": `C:\Windows\Temp\c.dll`,
		}),
	}
	disk[0].FilePath = `C:\Users\bob\AppData\Local\Temp\PAYLOAD.DLL`
	disk[1].FilePath = `C:\Windows\Temp\b.dll`
	disk[2].FilePath = `C:\Windows\Temp\c.dll`

	got := Compare(mem, disk, Options{})

	mft := findResult(t, got, "m-dll-mft")
	if mft.Kind != KindDLL || mft.Status != StatusAlsoOnDisk || len(mft.DiskEventIDs) != 1 || mft.DiskEventIDs[0] != "d-mft" {
		t.Fatalf("device-form DLL path against $MFT = %+v, want also_on_disk with d-mft", mft)
	}
	if note := strings.ToLower(mft.Note); !strings.Contains(note, "device") {
		t.Errorf("note %q does not say the device path was normalized", mft.Note)
	}
	if r := findResult(t, got, "m-dll-usn"); r.Status != StatusAlsoOnDisk || r.DiskEventIDs[0] != "d-usn" {
		t.Errorf("DLL path against USN = %+v, want also_on_disk with d-usn", r)
	}
	if r := findResult(t, got, "m-dll-amcache"); r.Status != StatusAlsoOnDisk || r.DiskEventIDs[0] != "d-amy" {
		t.Errorf("DLL path against Amcache = %+v, want also_on_disk with d-amy", r)
	}
	if r := findResult(t, got, "m-dll-ghost"); r.Status != StatusMemoryOnly {
		t.Errorf("DLL path absent from disk = %s, want %s", r.Status, StatusMemoryOnly)
	}
}

func TestNormalizePathKey(t *testing.T) {
	cases := []struct {
		in     string
		want   string
		device bool
	}{
		{`\??\C:\Windows\Temp\x.dll`, `c:\windows\temp\x.dll`, false},
		{`\\?\C:\Windows\Temp\x.dll`, `c:\windows\temp\x.dll`, false},
		{`\Device\HarddiskVolume2\Users\Bob\x.dll`, `c:\users\bob\x.dll`, true},
		{`C:/Windows/Temp/X.DLL`, `c:\windows\temp\x.dll`, false},
		{`%SystemRoot%\System32\x.dll`, `c:\windows\system32\x.dll`, false},
		{`\SystemRoot\System32\x.dll`, `c:\windows\system32\x.dll`, false},
		{`"C:\Program Files\A\b.dll"`, `c:\program files\a\b.dll`, false},
		{``, ``, false},
		{`<unreadable>`, ``, false},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, device := normalizePathKey(tc.in)
			if got != tc.want || device != tc.device {
				t.Fatalf("normalizePathKey(%q) = (%q, %v), want (%q, %v)", tc.in, got, device, tc.want, tc.device)
			}
		})
	}
}

func TestExecutablePathKeyStripsArguments(t *testing.T) {
	cases := map[string]string{
		`"C:\Program Files\Acme\acme.exe" -k netsvcs`: `c:\program files\acme\acme.exe`,
		`C:\ProgramData\Acme\acme.exe -k netsvcs`:     `c:\programdata\acme\acme.exe`,
		`\??\C:\Windows\System32\svchost.exe -k x`:    `c:\windows\system32\svchost.exe`,
	}
	for in, want := range cases {
		if got, _ := executablePathKey(in); got != want {
			t.Errorf("executablePathKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------- no counterpart

func TestCompare_MemoryStateWithoutDiskCounterpartIsUncomparable(t *testing.T) {
	types := []string{
		memorySessionName, memoryPrivilegeName, memoryProcessSIDsName, memoryPsXViewName,
		memoryHollowingName, memoryGhostingName, memoryMasqueradeName, memoryUnlinkedModule,
		memorySuspiciousThread, memoryDriverNoModule, memoryHiveName,
	}
	for _, eventType := range types {
		t.Run(eventType, func(t *testing.T) {
			mem := []model.Event{artifactMemEvent("m", eventType, map[string]string{
				"service_name": "X", "privilege": "SeDebugPrivilege", "offset": "0xffff",
			})}
			mem[0].ProcessName = "x.exe"
			disk := []model.Event{artifactDiskEvent("d", model.EventProcessCreate, model.ArtifactWindowsEventLog, map[string]string{})}
			disk[0].ProcessName = "x.exe"

			r := findResult(t, Compare(mem, disk, Options{}), "m")
			if r.Status != StatusUncomparable {
				t.Fatalf("%s = %s, want %s (no disk counterpart), never %s", eventType, r.Status, StatusUncomparable, StatusMemoryOnly)
			}
			if strings.TrimSpace(r.Note) == "" {
				t.Errorf("%s uncomparable result carries no reason", eventType)
			}
			if r.Kind == "" || r.Kind == KindProcess {
				t.Errorf("%s kind = %q, want a memory-artifact kind", eventType, r.Kind)
			}
		})
	}
}

func TestCompare_AmcacheWithoutIdentityIsUncomparable(t *testing.T) {
	mem := []model.Event{artifactMemEvent("m", memoryAmcacheName, map[string]string{"entry_type": "Application"})}
	r := findResult(t, Compare(mem, nil, Options{}), "m")
	if r.Status != StatusUncomparable {
		t.Fatalf("Amcache entry with no path and no hash = %s, want %s", r.Status, StatusUncomparable)
	}
	if !strings.Contains(strings.ToLower(r.Note), "path") {
		t.Errorf("note %q does not say the row carries no path", r.Note)
	}
}

func TestCompare_ArtifactWithoutIdentityIsUncomparable(t *testing.T) {
	cases := map[string]model.Event{
		"scheduled task": artifactMemEvent("m", memoryScheduledTaskName, map[string]string{}),
		"service":        artifactMemEvent("m", model.EventMemoryService, map[string]string{}),
		"userassist":     artifactMemEvent("m", memoryUserAssistName, map[string]string{}),
		"dll":            artifactMemEvent("m", memoryDLLName, map[string]string{}),
	}
	for label, e := range cases {
		t.Run(label, func(t *testing.T) {
			r := findResult(t, Compare([]model.Event{e}, nil, Options{}), "m")
			if r.Status != StatusUncomparable {
				t.Fatalf("%s row with no identity = %s, want %s", label, r.Status, StatusUncomparable)
			}
			if strings.TrimSpace(r.Note) == "" {
				t.Errorf("%s uncomparable result carries no reason", label)
			}
		})
	}
}

func TestOptions_UserAssistWindowDefault(t *testing.T) {
	if got := (Options{}).withDefaults().UserAssistWindow; got != 2*time.Second {
		t.Errorf("UserAssistWindow default = %s, want 2s", got)
	}
}
