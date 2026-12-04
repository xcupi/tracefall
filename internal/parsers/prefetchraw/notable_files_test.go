package prefetchraw_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/parsers/prefetchraw"
	"tracefall/internal/prefetch/prefetchgen"
)

func TestParser_V31NotableFilesPreservedBeyondSampleTruncation(t *testing.T) {
	run := time.Date(2026, 6, 20, 9, 0, 0, 0, time.UTC)

	// Prepend 40 standard system DLLs so files_loaded_sample (500-char cap)
	// truncates long before reaching the high-signal user artifacts.
	var files []string
	for i := 0; i < 40; i++ {
		files = append(files, fmt.Sprintf(`\VOLUME{01da}\WINDOWS\SYSTEM32\SYSMODULE_%02d.DLL`, i))
	}
	files = append(files,
		`\VOLUME{01da}\USERS\ALICE\DOWNLOADS\STAGED_DATA.7Z`,
		`\VOLUME{01da}\USERS\ALICE\APPDATA\ROAMING\MICROSOFT\PROTECT\CREDHIST`,
		`\VOLUME{01da}\PROGRAMDATA\UTILITY\RUNNER.EXE`,
		`\VOLUME{01da}\USERS\ALICE\APPDATA\LOCAL\TEMP\COLLECT.PS1`,
	)

	raw := prefetchgen.Build(prefetchgen.File{
		Version:          31,
		ExecutableName:   "RUNNER.EXE",
		PrefetchHash:     0x55667788,
		RunCount:         4,
		LastRunTimes:     []time.Time{run},
		Filenames:        files,
		VolumeDevicePath: `\DEVICE\HARDDISKVOLUME3`,
		VolumeSerial:     0xAABBCCDD,
	})

	fp := filepath.Join(t.TempDir(), "RUNNER.EXE-55667788.pf")
	if err := os.WriteFile(fp, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := prefetchraw.New().Parse(fp)
	if err != nil {
		t.Fatalf("Parse v31: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Extra["prefetch_version"] != "31" || ev.Extra["run_count"] != "4" {
		t.Fatalf("unexpected v31 metadata: %+v", ev.Extra)
	}

	// Verify blind sample truncated out the user artifacts, while notable_files_loaded kept all 4.
	if strings.Contains(ev.Extra["files_loaded_sample"], "STAGED_DATA.7Z") {
		t.Fatalf("expected files_loaded_sample to truncate before user artifacts")
	}
	notable := ev.Extra["notable_files_loaded"]
	for _, want := range []string{"STAGED_DATA.7Z", "CREDHIST", "RUNNER.EXE", "COLLECT.PS1"} {
		if !strings.Contains(notable, want) {
			t.Errorf("notable_files_loaded missing %q: %q", want, notable)
		}
	}
	if ev.Extra["notable_files_count"] != "4" {
		t.Errorf("notable_files_count = %q, want 4", ev.Extra["notable_files_count"])
	}
}
