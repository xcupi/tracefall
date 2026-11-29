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
