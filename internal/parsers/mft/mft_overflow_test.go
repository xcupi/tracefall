package mft

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/ntfs"
	"tracefall/internal/ntfs/mftgen"
	"tracefall/internal/parsers"
)

func overflowTimes() mftgen.Times {
	base := time.Date(2026, 4, 1, 9, 0, 0, 0, time.UTC)
	return mftgen.Times{
		Created:  base,
		Modified: base.Add(time.Minute),
		Changed:  base.Add(2 * time.Minute),
		Accessed: base.Add(3 * time.Minute),
	}
}

func TestParser_PriorityOverflowScanPreservesHighValueFilesPastCeiling(t *testing.T) {
	ts := overflowTimes()
	files := mftgen.SystemRecords(ts)
	// Directory structure:
	// 40: \Windows
	// 41: \Windows\WinSxS
	// 42: \Users
	// 43: \Users\admin
	// 44: \Users\admin\Documents
	// 45: \ProgramData
	// 46: \Windows\Temp
	files = append(files,
		mftgen.File{RecordNumber: 40, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Windows", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5}}},
		mftgen.File{RecordNumber: 41, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "WinSxS", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 42, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Users", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5}}},
		mftgen.File{RecordNumber: 43, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "admin", Namespace: mftgen.NamespaceWin32, ParentRef: 42, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 44, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Documents", Namespace: mftgen.NamespaceWin32, ParentRef: 43, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 45, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "ProgramData", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5}}},
		mftgen.File{RecordNumber: 46, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Temp", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1}}},
	)

	// Fill records before the ceiling.
	for i := 0; i < 10; i++ {
		files = append(files, mftgen.File{
			RecordNumber: uint64(60 + i), SequenceNumber: 1, InUse: true, SI: ts,
			Names:        []mftgen.Name{{Name: "ordinary.txt", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1}},
			ResidentData: []byte("ok"),
		})
	}

	// Late-table records well past maxEvents:
	files = append(files,
		// High-value: AD NTDS database copy in user Documents.
		mftgen.File{RecordNumber: 100, SequenceNumber: 1, InUse: true, SI: ts,
			Names:           []mftgen.Name{{Name: "ntds.dit", Namespace: mftgen.NamespaceWin32, ParentRef: 44, ParentSeq: 1}},
			NonResidentData: &mftgen.NonResident{AllocatedSize: 65536, RealSize: 65536, InitializedSize: 65536}},
		// High-value: SYSTEM hive copy in user Documents.
		mftgen.File{RecordNumber: 101, SequenceNumber: 1, InUse: true, SI: ts,
			Names:           []mftgen.Name{{Name: "SYSTEM", Namespace: mftgen.NamespaceWin32, ParentRef: 44, ParentSeq: 1}},
			NonResidentData: &mftgen.NonResident{AllocatedSize: 32768, RealSize: 32768, InitializedSize: 32768}},
		// High-value: memory dump in ProgramData.
		mftgen.File{RecordNumber: 102, SequenceNumber: 1, InUse: true, SI: ts,
			Names:        []mftgen.Name{{Name: "lsass.dmp", Namespace: mftgen.NamespaceWin32, ParentRef: 45, ParentSeq: 1}},
			ResidentData: []byte("MDMP")},
		// High-value: staged executable in Windows\Temp.
		mftgen.File{RecordNumber: 103, SequenceNumber: 1, InUse: true, SI: ts,
			Names:        []mftgen.Name{{Name: "stage.exe", Namespace: mftgen.NamespaceWin32, ParentRef: 46, ParentSeq: 1}},
			ResidentData: []byte("MZ")},
		// High-value: certificate file anywhere outside WinSxS.
		mftgen.File{RecordNumber: 104, SequenceNumber: 1, InUse: true, SI: ts,
			Names:        []mftgen.Name{{Name: "export.pfx", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1}},
			ResidentData: []byte("pfx")},
		// Excluded: WinSxS copy of ntds.dit and SYSTEM must be skipped in overflow.
		mftgen.File{RecordNumber: 105, SequenceNumber: 1, InUse: true, SI: ts,
			Names:        []mftgen.Name{{Name: "ntds.dit", Namespace: mftgen.NamespaceWin32, ParentRef: 41, ParentSeq: 1}},
			ResidentData: []byte("x")},
		mftgen.File{RecordNumber: 106, SequenceNumber: 1, InUse: true, SI: ts,
			Names:        []mftgen.Name{{Name: "SYSTEM", Namespace: mftgen.NamespaceWin32, ParentRef: 41, ParentSeq: 1}},
			ResidentData: []byte("x")},
		// Excluded: ordinary text file in user Documents (non-security extension).
		mftgen.File{RecordNumber: 107, SequenceNumber: 1, InUse: true, SI: ts,
			Names:        []mftgen.Name{{Name: "readme.txt", Namespace: mftgen.NamespaceWin32, ParentRef: 44, ParentSeq: 1}},
			ResidentData: []byte("notes")},
		// Excluded: ordinary executable under \Windows (not a user/staging path).
		mftgen.File{RecordNumber: 108, SequenceNumber: 1, InUse: true, SI: ts,
			Names:        []mftgen.Name{{Name: "calc.exe", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1}},
			ResidentData: []byte("MZ")},
	)

	path := filepath.Join(t.TempDir(), "$MFT")
	if err := os.WriteFile(path, mftgen.Build(files), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &Parser{limits: ntfs.DefaultLimits(), maxEvents: 60, maxOverflowEvents: 100}
	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	overflowPaths := map[string]int{}
	for _, ev := range res.Events {
		if ev.Extra["mft_overflow_priority"] == "true" {
			overflowPaths[strings.ToLower(ev.FilePath)]++
		}
	}

	wantIncluded := []string{
		`\users\admin\documents\ntds.dit`,
		`\users\admin\documents\system`,
		`\programdata\lsass.dmp`,
		`\windows\temp\stage.exe`,
		`\windows\export.pfx`,
	}
	for _, want := range wantIncluded {
		if overflowPaths[want] != 4 {
			t.Errorf("overflow events for %q = %d, want 4", want, overflowPaths[want])
		}
	}

	wantExcluded := []string{
		`\windows\winsxs\ntds.dit`,
		`\windows\winsxs\system`,
		`\users\admin\documents\readme.txt`,
		`\windows\calc.exe`,
	}
	for _, bad := range wantExcluded {
		if overflowPaths[bad] != 0 {
			t.Errorf("unexpected overflow events for excluded path %q: %d", bad, overflowPaths[bad])
		}
	}

	// Verify 1:1 event-to-raw pairing and parse report metadata.
	rawByRef := map[string]int{}
	var report map[string]any
	for _, r := range res.Raw {
		if r.SourceReference == "mft:parse-report" {
			if err := json.Unmarshal([]byte(r.Raw), &report); err != nil {
				t.Fatalf("unmarshal parse report: %v", err)
			}
			continue
		}
		rawByRef[r.SourceReference]++
	}
	for _, ev := range res.Events {
		if rawByRef[ev.SourceReference] != 1 {
			t.Errorf("event %q matched %d raw records, want 1", ev.SourceReference, rawByRef[ev.SourceReference])
		}
	}
	if report == nil || report["truncated"] != true {
		t.Fatalf("expected truncated parse report, got %v", report)
	}
	if got, _ := report["overflow_priority_events"].(float64); int(got) != len(wantIncluded)*4 {
		t.Errorf("overflow_priority_events = %v, want %d", report["overflow_priority_events"], len(wantIncluded)*4)
	}
}

func TestParser_PriorityOverflowScanRespectsCap(t *testing.T) {
	ts := overflowTimes()
	files := mftgen.SystemRecords(ts)
	files = append(files, mftgen.File{
		RecordNumber: 40, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
		Names: []mftgen.Name{{Name: "Temp", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5}},
	})
	for i := 0; i < 20; i++ {
		files = append(files, mftgen.File{
			RecordNumber: uint64(60 + i), SequenceNumber: 1, InUse: true, SI: ts,
			Names:        []mftgen.Name{{Name: "drop.exe", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1}},
			ResidentData: []byte("MZ"),
		})
	}
	path := filepath.Join(t.TempDir(), "$MFT")
	if err := os.WriteFile(path, mftgen.Build(files), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &Parser{limits: ntfs.DefaultLimits(), maxEvents: 16, maxOverflowEvents: 6}
	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	overflowCount := 0
	for _, ev := range res.Events {
		if ev.Extra["mft_overflow_priority"] == "true" {
			overflowCount++
		}
	}
	if overflowCount != 6 {
		t.Fatalf("overflowCount = %d, want exact cap 6", overflowCount)
	}
}

func TestParseStream_PriorityOverflowRetainsHighValueAndTimestompedPastThreshold(t *testing.T) {
	ts := overflowTimes()
	files := mftgen.SystemRecords(ts)
	files = append(files,
		mftgen.File{RecordNumber: 40, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Windows", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5}}},
		mftgen.File{RecordNumber: 41, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "WinSxS", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 42, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Temp", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1}}},
	)

	// Generate enough ordinary records so total emitted events exceed DefaultStreamPriorityThreshold (25,000):
	// 6,500 files * 4 timestamps = 26,000 events (plus system/dir records).
	const ordinaryCount = 6500
	for i := 0; i < ordinaryCount; i++ {
		files = append(files, mftgen.File{
			RecordNumber: uint64(60 + i), SequenceNumber: 1, InUse: true, SI: ts,
			Names:        []mftgen.Name{{Name: "ordinary.txt", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1}},
			ResidentData: []byte("ok"),
		})
	}

	// Late-table records well past DefaultStreamPriorityThreshold:
	// 1) High-priority staged executable in \Windows\Temp
	files = append(files, mftgen.File{
		RecordNumber: 7000, SequenceNumber: 1, InUse: true, SI: ts,
		Names:        []mftgen.Name{{Name: "late_implant.exe", Namespace: mftgen.NamespaceWin32, ParentRef: 42, ParentSeq: 1}},
		ResidentData: []byte("MZ"),
	})
	// 2) Timestomped file ($SI Created backdated 10 days before $FN Created) even in \Windows\ with .txt extension
	stompedSI := mftgen.Times{
		Created:  ts.Created.Add(-10 * 24 * time.Hour),
		Modified: ts.Modified,
		Changed:  ts.Changed,
		Accessed: ts.Accessed,
	}
	files = append(files, mftgen.File{
		RecordNumber: 7001, SequenceNumber: 1, InUse: true, SI: stompedSI,
		Names:        []mftgen.Name{{Name: "stomped.txt", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1, Times: ts}},
		ResidentData: []byte("stomped"),
	})
	// 3) Excluded: WinSxS file even if timestomped
	files = append(files, mftgen.File{
		RecordNumber: 7002, SequenceNumber: 1, InUse: true, SI: stompedSI,
		Names:        []mftgen.Name{{Name: "winsxs_noise.dll", Namespace: mftgen.NamespaceWin32, ParentRef: 41, ParentSeq: 1, Times: ts}},
		ResidentData: []byte("x"),
	})
	// 4) Excluded: ordinary non-stomped file past threshold
	files = append(files, mftgen.File{
		RecordNumber: 7003, SequenceNumber: 1, InUse: true, SI: ts,
		Names:        []mftgen.Name{{Name: "late_ordinary.txt", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1}},
		ResidentData: []byte("x"),
	})

	path := filepath.Join(t.TempDir(), "$MFT")
	if err := os.WriteFile(path, mftgen.Build(files), 0o600); err != nil {
		t.Fatal(err)
	}

	overflowPaths := map[string]int{}
	totalEmitted := 0
	cov, err := New().ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		for _, ev := range b.Events {
			totalEmitted++
			if ev.Extra["mft_overflow_priority"] == "true" {
				overflowPaths[strings.ToLower(ev.FilePath)]++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if cov.LimitReached {
		t.Fatalf("priority filtering must not set LimitReached: %+v", cov)
	}
	if overflowPaths[`\windows\temp\late_implant.exe`] != 4 {
		t.Errorf("late staged exe overflow events = %d, want 4", overflowPaths[`\windows\temp\late_implant.exe`])
	}
	if overflowPaths[`\windows\stomped.txt`] != 4 {
		t.Errorf("timestomped file overflow events = %d, want 4", overflowPaths[`\windows\stomped.txt`])
	}
	if overflowPaths[`\windows\winsxs\winsxs_noise.dll`] != 0 {
		t.Errorf("WinSxS file should be excluded from overflow, got %d", overflowPaths[`\windows\winsxs\winsxs_noise.dll`])
	}
	if overflowPaths[`\windows\late_ordinary.txt`] != 0 {
		t.Errorf("late ordinary file should be excluded from overflow, got %d", overflowPaths[`\windows\late_ordinary.txt`])
	}
	if totalEmitted != DefaultStreamPriorityThreshold+8 {
		t.Errorf("totalEmitted = %d, want %d (baseline %d + 8 overflow)", totalEmitted, DefaultStreamPriorityThreshold+8, DefaultStreamPriorityThreshold)
	}
	if !strings.Contains(strings.Join(cov.Notes, " "), "MFT forensic priority overflow mode") {
		t.Errorf("expected priority overflow note in coverage, got: %v", cov.Notes)
	}
	// Verify isolate_stream NTFS unmapped class sum invariant.
	unmappedSum := cov.Ntfs.UnmappedNonBase + cov.Ntfs.UnmappedNoName + cov.Ntfs.UnmappedNoTime + cov.Ntfs.UnmappedUndated + cov.Ntfs.UnmappedUnsupported
	if unmappedSum != cov.Unmapped || cov.Unmapped != cov.RecordsRead-cov.Mapped {
		t.Errorf("NTFS stream coverage invariant violated: unmappedSum=%d cov=%+v ntfs=%+v", unmappedSum, cov, cov.Ntfs)
	}
}

func TestPriorityOverflow_RetainsRecentHighRiskUserArtifactsAtHighRecordNumbers(t *testing.T) {
	oldBase := time.Date(2023, 5, 1, 9, 0, 0, 0, time.UTC)
	oldTimes := func(offset time.Duration) mftgen.Times {
		b := oldBase.Add(offset)
		return mftgen.Times{Created: b, Modified: b.Add(time.Minute), Changed: b.Add(2 * time.Minute), Accessed: b.Add(3 * time.Minute)}
	}
	recentBase := time.Date(2026, 4, 15, 14, 30, 0, 0, time.UTC)
	recentTimes := func(offset time.Duration) mftgen.Times {
		b := recentBase.Add(offset)
		return mftgen.Times{Created: b, Modified: b.Add(time.Minute), Changed: b.Add(2 * time.Minute), Accessed: b.Add(3 * time.Minute)}
	}

	ts := oldTimes(0)
	files := mftgen.SystemRecords(ts)
	// Directory tree:
	// 40: \Windows
	// 41: \Windows\System32
	// 42: \ProgramData
	// 43: \Users
	// 44: \Users\victim
	// 45: \Users\victim\Downloads
	// 46: \Users\victim\AppData
	// 47: \Users\victim\AppData\Local
	// 48: \Users\victim\AppData\Local\Temp
	// 49: \Users\victim\AppData\Local\Packages
	// 50: \Users\victim\AppData\Roaming
	// 51: \Users\victim\AppData\Roaming\Microsoft
	// 52: \Users\victim\AppData\Roaming\Microsoft\Windows
	// 53: \Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu
	// 54: \Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs
	// 55: \Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup
	files = append(files,
		mftgen.File{RecordNumber: 40, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Windows", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5}}},
		mftgen.File{RecordNumber: 41, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "System32", Namespace: mftgen.NamespaceWin32, ParentRef: 40, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 42, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "ProgramData", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5}}},
		mftgen.File{RecordNumber: 43, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Users", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5}}},
		mftgen.File{RecordNumber: 44, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "victim", Namespace: mftgen.NamespaceWin32, ParentRef: 43, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 45, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Downloads", Namespace: mftgen.NamespaceWin32, ParentRef: 44, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 46, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "AppData", Namespace: mftgen.NamespaceWin32, ParentRef: 44, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 47, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Local", Namespace: mftgen.NamespaceWin32, ParentRef: 46, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 48, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Temp", Namespace: mftgen.NamespaceWin32, ParentRef: 47, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 49, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Packages", Namespace: mftgen.NamespaceWin32, ParentRef: 47, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 50, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Roaming", Namespace: mftgen.NamespaceWin32, ParentRef: 46, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 51, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Microsoft", Namespace: mftgen.NamespaceWin32, ParentRef: 50, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 52, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Windows", Namespace: mftgen.NamespaceWin32, ParentRef: 51, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 53, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Start Menu", Namespace: mftgen.NamespaceWin32, ParentRef: 52, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 54, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Programs", Namespace: mftgen.NamespaceWin32, ParentRef: 53, ParentSeq: 1}}},
		mftgen.File{RecordNumber: 55, SequenceNumber: 1, InUse: true, IsDirectory: true, SI: ts,
			Names: []mftgen.Name{{Name: "Startup", Namespace: mftgen.NamespaceWin32, ParentRef: 54, ParentSeq: 1}}},
	)

	// 1) Older OS System32 files filling the baseline budget.
	nextRec := uint64(60)
	for i := 0; i < 40; i++ {
		files = append(files, mftgen.File{
			RecordNumber: nextRec, SequenceNumber: 1, InUse: true, SI: oldTimes(time.Duration(i) * time.Minute),
			Names:        []mftgen.Name{{Name: "os_file.dll", Namespace: mftgen.NamespaceWin32, ParentRef: 41, ParentSeq: 1}},
			ResidentData: []byte("MZ"),
		})
		nextRec++
	}

	// 2) Older ProgramData, AppData\Local\Packages, and stale Temp entries that
	//    far exceed the overflow budget (80 files * 4 = 320 overflow events vs cap 40).
	for i := 0; i < 30; i++ {
		files = append(files, mftgen.File{
			RecordNumber: nextRec, SequenceNumber: 1, InUse: true, SI: oldTimes(time.Duration(100+i) * time.Minute),
			Names:        []mftgen.Name{{Name: "old_pkg.dll", Namespace: mftgen.NamespaceWin32, ParentRef: 42, ParentSeq: 1}},
			ResidentData: []byte("MZ"),
		})
		nextRec++
	}
	for i := 0; i < 30; i++ {
		files = append(files, mftgen.File{
			RecordNumber: nextRec, SequenceNumber: 1, InUse: true, SI: oldTimes(time.Duration(200+i) * time.Minute),
			Names:        []mftgen.Name{{Name: "cached_store.js", Namespace: mftgen.NamespaceWin32, ParentRef: 49, ParentSeq: 1}},
			ResidentData: []byte("//"),
		})
		nextRec++
	}
	for i := 0; i < 20; i++ {
		files = append(files, mftgen.File{
			RecordNumber: nextRec, SequenceNumber: 1, InUse: true, SI: oldTimes(time.Duration(300+i) * time.Minute),
			Names:        []mftgen.Name{{Name: "stale_temp.exe", Namespace: mftgen.NamespaceWin32, ParentRef: 48, ParentSeq: 1}},
			ResidentData: []byte("MZ"),
		})
		nextRec++
	}

	// 3) Newly created attacker artifacts at high MFT record numbers (simulating #87728-#102577).
	highRecBase := uint64(500)
	files = append(files,
		mftgen.File{RecordNumber: highRecBase, SequenceNumber: 1, InUse: true, SI: recentTimes(0),
			Names:        []mftgen.Name{{Name: "invoice_dropper.js", Namespace: mftgen.NamespaceWin32, ParentRef: 45, ParentSeq: 1, Times: recentTimes(0)}},
			ResidentData: []byte("WScript.Shell")},
		mftgen.File{RecordNumber: highRecBase + 1, SequenceNumber: 1, InUse: true, SI: recentTimes(time.Minute),
			Names:        []mftgen.Name{{Name: "stage.bat", Namespace: mftgen.NamespaceWin32, ParentRef: 48, ParentSeq: 1, Times: recentTimes(time.Minute)}},
			ResidentData: []byte("@echo off")},
		mftgen.File{RecordNumber: highRecBase + 2, SequenceNumber: 1, InUse: true, SI: recentTimes(2 * time.Minute),
			Names:        []mftgen.Name{{Name: "persist.bat", Namespace: mftgen.NamespaceWin32, ParentRef: 55, ParentSeq: 1, Times: recentTimes(2 * time.Minute)}},
			ResidentData: []byte("@echo off")},
		mftgen.File{RecordNumber: highRecBase + 3, SequenceNumber: 1, InUse: true, SI: recentTimes(3 * time.Minute),
			Names:        []mftgen.Name{{Name: "run.bat", Namespace: mftgen.NamespaceWin32, ParentRef: 44, ParentSeq: 1, Times: recentTimes(3 * time.Minute)}},
			ResidentData: []byte("@echo off")},
	)

	path := filepath.Join(t.TempDir(), "$MFT")
	if err := os.WriteFile(path, mftgen.Build(files), 0o600); err != nil {
		t.Fatal(err)
	}

	wantRetained := []string{
		`\users\victim\downloads\invoice_dropper.js`,
		`\users\victim\appdata\local\temp\stage.bat`,
		`\users\victim\appdata\roaming\microsoft\windows\start menu\programs\startup\persist.bat`,
		`\users\victim\run.bat`,
	}

	// Test ParseStream with tight baseline (100 events) and overflow (40 events) budgets.
	p := &Parser{
		limits:                  ntfs.DefaultLimits(),
		maxEvents:               100,
		maxOverflowEvents:       40,
		streamPriorityThreshold: 100,
	}
	streamOverflow := map[string]int{}
	streamOverflowCount := 0
	cov, err := p.ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		if len(b.Events) > 128 {
			t.Errorf("stream batch exceeded 128 events: %d", len(b.Events))
		}
		if len(b.Events) != len(b.Raw) {
			t.Errorf("stream batch event/raw mismatch: %d vs %d", len(b.Events), len(b.Raw))
		}
		for _, ev := range b.Events {
			if ev.Extra["mft_overflow_priority"] == "true" {
				streamOverflowCount++
				streamOverflow[strings.ToLower(ev.FilePath)]++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if streamOverflowCount != 40 {
		t.Fatalf("ParseStream overflowCount = %d, want exact cap 40", streamOverflowCount)
	}
	for _, want := range wantRetained {
		if streamOverflow[want] != 4 {
			t.Errorf("ParseStream dropped recent high-risk path %q: got %d events, want 4", want, streamOverflow[want])
		}
	}
	if streamOverflow[`\programdata\old_pkg.dll`] != 0 {
		t.Errorf("ParseStream kept older lower-tier ProgramData entries when higher-tier/newer entries existed: %d", streamOverflow[`\programdata\old_pkg.dll`])
	}
	unmappedSum := cov.Ntfs.UnmappedNonBase + cov.Ntfs.UnmappedNoName + cov.Ntfs.UnmappedNoTime + cov.Ntfs.UnmappedUndated + cov.Ntfs.UnmappedUnsupported
	if unmappedSum != cov.Unmapped || cov.Unmapped != cov.RecordsRead-cov.Mapped {
		t.Errorf("NTFS stream coverage invariant violated: unmappedSum=%d cov=%+v ntfs=%+v", unmappedSum, cov, cov.Ntfs)
	}

	// Test legacy Parse with identical budgets.
	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	parseOverflow := map[string]int{}
	parseOverflowCount := 0
	for _, ev := range res.Events {
		if ev.Extra["mft_overflow_priority"] == "true" {
			parseOverflowCount++
			parseOverflow[strings.ToLower(ev.FilePath)]++
		}
	}
	if parseOverflowCount != 40 {
		t.Fatalf("Parse overflowCount = %d, want exact cap 40", parseOverflowCount)
	}
	for _, want := range wantRetained {
		if parseOverflow[want] != 4 {
			t.Errorf("Parse dropped recent high-risk path %q: got %d events, want 4", want, parseOverflow[want])
		}
	}
}

func TestClassifyMFTOverflowTier_ResidentScriptsUnderProgramFiles(t *testing.T) {
	// Small resident scripts staged under Program Files (e.g., by an MSI installer
	// or sideloaded browser extension) must receive HighRisk overflow retention.
	if got := classifyMFTOverflowTier(`\Program Files (x86)\Vendor\Install\run.cmd`, "run.cmd", false, false, true); got != mftOverflowTierHighRisk {
		t.Errorf("resident .cmd under Program Files (x86): got tier %d, want %d", got, mftOverflowTierHighRisk)
	}
	if got := classifyMFTOverflowTier(`\Program Files (x86)\Vendor\Install\ext\content.js`, "content.js", false, false, true); got != mftOverflowTierHighRisk {
		t.Errorf("resident .js under Program Files (x86): got tier %d, want %d", got, mftOverflowTierHighRisk)
	}
	// Non-resident generic DLL under Program Files should remain excluded in overflow mode.
	if got := classifyMFTOverflowTier(`\Program Files (x86)\Vendor\Install\lib.dll`, "lib.dll", false, false, false); got != mftOverflowTierNone {
		t.Errorf("non-resident .dll under Program Files (x86): got tier %d, want %d", got, mftOverflowTierNone)
	}
	// OS system directories and WinSxS must stay suppressed even for resident scripts.
	if got := classifyMFTOverflowTier(`\Windows\System32\helper.js`, "helper.js", false, false, true); got != mftOverflowTierNone {
		t.Errorf("resident .js under Windows\\System32: got tier %d, want %d", got, mftOverflowTierNone)
	}
	if got := classifyMFTOverflowTier(`\Windows\WinSxS\pkg\init.cmd`, "init.cmd", false, false, true); got != mftOverflowTierNone {
		t.Errorf("resident .cmd under WinSxS: got tier %d, want %d", got, mftOverflowTierNone)
	}
}
