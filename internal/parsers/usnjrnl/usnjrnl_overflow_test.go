package usnjrnl

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/ntfs"
	"tracefall/internal/ntfs/mftgen"
	"tracefall/internal/parsers"
)

func overflowTestTime() time.Time {
	return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
}

func writeTestJournal(t *testing.T, entries []mftgen.UsnEntry) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "$UsnJrnl_$J")
	if err := os.WriteFile(p, mftgen.BuildUsnJournal(4096, entries), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParser_PriorityOverflowPreservesHighValueRecordsPastCeiling(t *testing.T) {
	ts := overflowTestTime()
	var entries []mftgen.UsnEntry
	usn := uint64(1)
	add := func(name string, reason uint32) {
		entries = append(entries, mftgen.UsnEntry{
			FileRecord: 64 + usn, FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
			Usn: usn, Timestamp: ts.Add(time.Duration(usn) * time.Second),
			Reason: reason, FileName: name,
		})
		usn++
	}

	// Fill baseline regular records up to maxEvents (10).
	for i := 0; i < 10; i++ {
		add(fmt.Sprintf("baseline-%d.txt", i), mftgen.ReasonFileCreate)
	}

	// Late-journal records past ceiling:
	// High-priority records that MUST be retained:
	add("dropper.exe", mftgen.ReasonFileCreate)
	add("stage.ps1", mftgen.ReasonDataExtend|mftgen.ReasonClose)
	add("exfil.7z", mftgen.ReasonFileCreate)
	add("ntds.dit", mftgen.ReasonDataOverwrite)
	add("SAM", mftgen.ReasonFileCreate)
	add("Security.evtx", mftgen.ReasonDataExtend)
	add("POWERSHELL.EXE-1234ABCD.pf", mftgen.ReasonFileCreate)
	add("lsass_dump.bin", mftgen.ReasonFileCreate)
	add("notes.txt", mftgen.ReasonFileDelete)
	add("renamed_old.dat", mftgen.ReasonRenameOldName)
	add("renamed_new.dat", mftgen.ReasonRenameNewName)

	// Routine low-value / junk churn that MUST be filtered:
	add("WMIEvent.etl", mftgen.ReasonDataExtend)
	add("trace.etl", mftgen.ReasonFileDelete)
	add("cache.tmp", mftgen.ReasonFileDelete)
	add("CryptnetUrlCache_001.bin", mftgen.ReasonFileDelete)
	add("registry.log1", mftgen.ReasonDataTruncation)
	add("ordinary.txt", mftgen.ReasonDataExtend)

	path := writeTestJournal(t, entries)
	p := &Parser{limits: ntfs.DefaultLimits(), maxEvents: 10, maxOverflowEvents: 50}
	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	overflowNames := map[string]int{}
	for _, ev := range res.Events {
		if ev.Extra["usn_overflow_priority"] == "true" {
			overflowNames[ev.FilePath]++
		}
	}

	wantIncluded := []string{
		"dropper.exe", "stage.ps1", "exfil.7z", "ntds.dit", "SAM",
		"Security.evtx", "POWERSHELL.EXE-1234ABCD.pf", "lsass_dump.bin",
		"notes.txt", "renamed_old.dat", "renamed_new.dat",
	}
	for _, want := range wantIncluded {
		if overflowNames[want] != 1 {
			t.Errorf("overflow count for %q = %d, want 1", want, overflowNames[want])
		}
	}

	wantExcluded := []string{
		"WMIEvent.etl", "trace.etl", "cache.tmp",
		"CryptnetUrlCache_001.bin", "registry.log1", "ordinary.txt",
	}
	for _, bad := range wantExcluded {
		if overflowNames[bad] != 0 {
			t.Errorf("unexpected overflow event for filtered churn %q", bad)
		}
	}

	// Verify 1:1 event-to-raw pairing and parse report metadata.
	rawByRef := map[string]int{}
	var report map[string]any
	for _, r := range res.Raw {
		if r.SourceReference == "usnjrnl:parse-report" {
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
	if got, _ := report["overflow_priority_events"].(float64); int(got) != len(wantIncluded) {
		t.Errorf("overflow_priority_events = %v, want %d", report["overflow_priority_events"], len(wantIncluded))
	}
	if got, _ := report["overflow_filtered_records"].(float64); int(got) != len(wantExcluded) {
		t.Errorf("overflow_filtered_records = %v, want %d", report["overflow_filtered_records"], len(wantExcluded))
	}
}

func TestParser_PriorityOverflowRespectsCap(t *testing.T) {
	ts := overflowTestTime()
	entries := make([]mftgen.UsnEntry, 0, 30)
	for i := 0; i < 30; i++ {
		entries = append(entries, mftgen.UsnEntry{
			FileRecord: uint64(100 + i), FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
			Usn: uint64(i + 1), Timestamp: ts.Add(time.Duration(i) * time.Second),
			Reason: mftgen.ReasonFileCreate, FileName: fmt.Sprintf("drop-%02d.exe", i),
		})
	}
	path := writeTestJournal(t, entries)

	p := &Parser{limits: ntfs.DefaultLimits(), maxEvents: 10, maxOverflowEvents: 5}
	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	overflowCount := 0
	for _, ev := range res.Events {
		if ev.Extra["usn_overflow_priority"] == "true" {
			overflowCount++
		}
	}
	if len(res.Events) != 15 || overflowCount != 5 {
		t.Fatalf("total=%d overflow=%d, want total=15 overflow=5", len(res.Events), overflowCount)
	}
}

func TestParseStream_UncappedBelowThresholdAndPriorityFilterAboveThreshold(t *testing.T) {
	ts := overflowTestTime()

	t.Run("default thresholds exceed legacy Parse ceiling without filtering", func(t *testing.T) {
		n := DefaultMaxEvents + 100
		rec := mftgen.BuildUsnRecord(mftgen.UsnEntry{
			FileRecord: 64, FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
			Usn: 1, Timestamp: ts, Reason: mftgen.ReasonFileCreate, FileName: "same.txt",
		})
		data := make([]byte, 0, n*len(rec))
		for i := 0; i < n; i++ {
			data = append(data, rec...)
		}
		path := filepath.Join(t.TempDir(), "$UsnJrnl_$J")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		emitted := 0
		cov, err := New().ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
			emitted += len(b.Events)
			return nil
		})
		if err != nil {
			t.Fatalf("ParseStream: %v", err)
		}
		if emitted != n || cov.Mapped != n || cov.Unmapped != 0 || cov.LimitReached {
			t.Fatalf("emitted=%d cov=%+v, want all %d records with no filtering", emitted, cov, n)
		}
	})

	t.Run("filters >25000 routine churn while retaining late malicious artifacts at record 30000", func(t *testing.T) {
		const churnRecords = 29_997
		churnRec := mftgen.BuildUsnRecord(mftgen.UsnEntry{
			FileRecord: 64, FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
			Usn: 1, Timestamp: ts, Reason: mftgen.ReasonDataExtend, FileName: "WindowsUpdate.etl",
		})
		lateExe := mftgen.BuildUsnRecord(mftgen.UsnEntry{
			FileRecord: 9001, FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
			Usn: 30001, Timestamp: ts.Add(time.Minute), Reason: mftgen.ReasonFileCreate, FileName: "beacon.exe",
		})
		latePS1 := mftgen.BuildUsnRecord(mftgen.UsnEntry{
			FileRecord: 9002, FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
			Usn: 30002, Timestamp: ts.Add(2 * time.Minute), Reason: mftgen.ReasonFileCreate, FileName: "collect.ps1",
		})
		lateNTDS := mftgen.BuildUsnRecord(mftgen.UsnEntry{
			FileRecord: 9003, FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
			Usn: 30003, Timestamp: ts.Add(3 * time.Minute), Reason: mftgen.ReasonFileCreate, FileName: "ntds.dit",
		})
		data := make([]byte, 0, churnRecords*len(churnRec)+len(lateExe)+len(latePS1)+len(lateNTDS))
		for i := 0; i < churnRecords; i++ {
			data = append(data, churnRec...)
		}
		data = append(data, lateExe...)
		data = append(data, latePS1...)
		data = append(data, lateNTDS...)

		path := filepath.Join(t.TempDir(), "$UsnJrnl_$J")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}

		retained := map[string]bool{}
		totalEmitted := 0
		cov, err := New().ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
			for _, ev := range b.Events {
				totalEmitted++
				if ev.Extra["usn_overflow_priority"] == "true" {
					retained[ev.FilePath] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("ParseStream: %v", err)
		}

		wantTotal := DefaultStreamPriorityThreshold + 3
		wantFiltered := churnRecords - DefaultStreamPriorityThreshold
		if totalEmitted != wantTotal {
			t.Fatalf("totalEmitted = %d, want %d", totalEmitted, wantTotal)
		}
		if cov.RecordsRead != churnRecords+3 || cov.Mapped != wantTotal || cov.Unmapped != wantFiltered {
			t.Fatalf("coverage mismatch: %+v", cov)
		}
		if cov.LimitReached {
			t.Fatalf("priority filtering must not trip LimitReached: %+v", cov)
		}
		for _, want := range []string{"beacon.exe", "collect.ps1", "ntds.dit"} {
			if !retained[want] {
				t.Errorf("late high-priority artifact %q was not retained in overflow", want)
			}
		}
		notes := strings.Join(cov.Notes, " ")
		if !strings.Contains(notes, "USN forensic priority overflow mode") {
			t.Errorf("expected priority overflow note in coverage, got: %v", cov.Notes)
		}
	})

	t.Run("ParseStream respects maxOverflowEvents hard safety cap", func(t *testing.T) {
		entries := make([]mftgen.UsnEntry, 0, 25)
		for i := 0; i < 25; i++ {
			entries = append(entries, mftgen.UsnEntry{
				FileRecord: uint64(200 + i), FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
				Usn: uint64(i + 1), Timestamp: ts.Add(time.Duration(i) * time.Second),
				Reason: mftgen.ReasonFileCreate, FileName: fmt.Sprintf("tool-%02d.exe", i),
			})
		}
		path := writeTestJournal(t, entries)
		p := &Parser{
			limits:                  ntfs.DefaultLimits(),
			maxEvents:               10,
			streamPriorityThreshold: 10,
			maxOverflowEvents:       4,
		}
		var got []model.Event
		cov, err := p.ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
			got = append(got, b.Events...)
			return nil
		})
		if err != nil {
			t.Fatalf("ParseStream: %v", err)
		}
		if len(got) != 14 || cov.Mapped != 14 || cov.Unmapped != 11 || cov.LimitReached {
			t.Fatalf("got=%d cov=%+v, want 14 emitted (10 baseline + 4 overflow)", len(got), cov)
		}
		unmappedSum := cov.Ntfs.UnmappedNonBase + cov.Ntfs.UnmappedNoName + cov.Ntfs.UnmappedNoTime + cov.Ntfs.UnmappedUndated + cov.Ntfs.UnmappedUnsupported
		if unmappedSum != cov.Unmapped || cov.Unmapped != cov.RecordsRead-cov.Mapped {
			t.Fatalf("NTFS stream coverage invariant violated: unmappedSum=%d cov=%+v ntfs=%+v", unmappedSum, cov, cov.Ntfs)
		}
	})

	t.Run("tail reservoir retains late-journal renames and dumps past heavy DLL overflow", func(t *testing.T) {
		entries := make([]mftgen.UsnEntry, 0, 120)
		// 10 baseline records.
		for i := 0; i < 10; i++ {
			entries = append(entries, mftgen.UsnEntry{
				FileRecord: uint64(100 + i), FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
				Usn: uint64(i + 1), Timestamp: ts.Add(time.Duration(i) * time.Second),
				Reason: mftgen.ReasonFileCreate, FileName: fmt.Sprintf("baseline-%02d.txt", i),
			})
		}
		// 60 noisy priority DLL records from OS/service updates that exceed maxOverflow=12.
		for i := 0; i < 60; i++ {
			entries = append(entries, mftgen.UsnEntry{
				FileRecord: uint64(200 + i), FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
				Usn: uint64(11 + i), Timestamp: ts.Add(time.Duration(10+i) * time.Second),
				Reason: mftgen.ReasonFileCreate, FileName: fmt.Sprintf("component-%02d.dll", i),
			})
		}
		// Late-journal incident records: anti-forensics rename pair + memory dump creation.
		entries = append(entries,
			mftgen.UsnEntry{
				FileRecord: 901, FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
				Usn: 1001, Timestamp: ts.Add(10 * time.Minute),
				Reason: mftgen.ReasonRenameOldName, FileName: "credtool.exe",
			},
			mftgen.UsnEntry{
				FileRecord: 901, FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
				Usn: 1002, Timestamp: ts.Add(10 * time.Minute),
				Reason: mftgen.ReasonRenameNewName, FileName: "sysview.exe",
			},
			mftgen.UsnEntry{
				FileRecord: 902, FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
				Usn: 1003, Timestamp: ts.Add(11 * time.Minute),
				Reason: mftgen.ReasonFileCreate, FileName: "lsass.dmp",
			},
		)
		// Another 30 trailing DLL records after the incident should not evict tier-1 renames/dumps.
		for i := 0; i < 30; i++ {
			entries = append(entries, mftgen.UsnEntry{
				FileRecord: uint64(400 + i), FileSequence: 1, ParentRecord: 5, ParentSeq: 1,
				Usn: uint64(1100 + i), Timestamp: ts.Add(12*time.Minute + time.Duration(i)*time.Second),
				Reason: mftgen.ReasonFileCreate, FileName: fmt.Sprintf("later-update-%02d.dll", i),
			})
		}
		path := writeTestJournal(t, entries)
		p := &Parser{
			limits:                  ntfs.DefaultLimits(),
			maxEvents:               10,
			streamPriorityThreshold: 10,
			maxOverflowEvents:       12, // 4 tier-1 + 8 tier-2
		}
		got := map[string]bool{}
		var total int
		cov, err := p.ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
			for _, ev := range b.Events {
				total++
				got[ev.FilePath] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("ParseStream: %v", err)
		}
		if total > 10+12 {
			t.Fatalf("total emitted = %d, exceeded baseline+maxOverflow (22)", total)
		}
		for _, want := range []string{"credtool.exe", "sysview.exe", "lsass.dmp", "later-update-29.dll"} {
			if !got[want] {
				t.Errorf("tail/tier-1 priority artifact %q was lost in overflow", want)
			}
		}
		if got["component-00.dll"] {
			t.Errorf("stale head overflow DLL component-00.dll should have been evicted in favor of tail records")
		}
		unmappedSum := cov.Ntfs.UnmappedNonBase + cov.Ntfs.UnmappedNoName + cov.Ntfs.UnmappedNoTime + cov.Ntfs.UnmappedUndated + cov.Ntfs.UnmappedUnsupported
		if unmappedSum != cov.Unmapped || cov.Unmapped != cov.RecordsRead-cov.Mapped {
			t.Fatalf("NTFS stream coverage invariant violated: unmappedSum=%d cov=%+v ntfs=%+v", unmappedSum, cov, cov.Ntfs)
		}
	})
}
