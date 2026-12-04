package prefetch_test

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/prefetch"
	"tracefall/internal/prefetch/prefetchgen"
)

func TestParse_Windows11_24H2_V31_ExactRunCountAndCleanUTF16(t *testing.T) {
	t1 := time.Date(2026, 6, 15, 14, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 15, 13, 0, 0, 0, time.UTC)

	raw := prefetchgen.Build(prefetchgen.File{
		Version:        31, // 0x1F Windows 11 24H2
		ExecutableName: "ARCHIVER.EXE",
		PrefetchHash:   0x1234ABCD,
		RunCount:       19,
		LastRunTimes:   []time.Time{t1, t2},
		Filenames: []string{
			`\VOLUME{01da}\WINDOWS\SYSTEM32\NTDLL.DLL`,
			`\VOLUME{01da}\USERS\JDOE\DOWNLOADS\ARCHIVE.7Z`,
			`\VOLUME{01da}\PROGRAM FILES\ARCHIVER\ARCHIVER.EXE`,
		},
		VolumeDevicePath: `\VOLUME{01da1111-2222-3333-4444-555555555555}`,
		VolumeSerial:     0xCAFEBABE,
		VolumeCreated:    t1.Add(-500 * time.Hour),
	})

	// Put a decoy non-zero value at legacy offset fi[124] (file offset 0xD0)
	// to prove v31 reads run_count from 0xC8 (fi[116]), not 0xD0.
	binary.LittleEndian.PutUint32(raw[84+124:84+128], 0xDEAD9999)

	got, err := prefetch.ParseBytes(raw, prefetch.Limits{})
	if err != nil {
		t.Fatalf("ParseBytes v31: %v", err)
	}
	if got.Version != 31 {
		t.Fatalf("Version = %d, want 31", got.Version)
	}
	if got.RunCount != 19 {
		t.Fatalf("RunCount = %d, want 19 (must read v31 offset 0xC8, not 0xD0)", got.RunCount)
	}
	if len(got.LastRunTimes) != 2 || !got.LastRunTimes[0].Equal(t1) || !got.LastRunTimes[1].Equal(t2) {
		t.Fatalf("LastRunTimes = %v, want [%v %v]", got.LastRunTimes, t1, t2)
	}
	if got.ExecutablePath != `\VOLUME{01da}\PROGRAM FILES\ARCHIVER\ARCHIVER.EXE` {
		t.Fatalf("ExecutablePath = %q", got.ExecutablePath)
	}
	if len(got.Volumes) != 1 || got.Volumes[0].DevicePath != `\VOLUME{01da1111-2222-3333-4444-555555555555}` || got.Volumes[0].SerialNumber != 0xCAFEBABE {
		t.Fatalf("Volumes = %+v", got.Volumes)
	}
}

func TestParse_V31_UTF16BoundaryNoiseEliminated(t *testing.T) {
	t1 := time.Date(2026, 6, 15, 15, 0, 0, 0, time.UTC)
	base := prefetchgen.Build(prefetchgen.File{
		Version:          31,
		ExecutableName:   "TOOL.EXE",
		PrefetchHash:     0xCAFE0001,
		RunCount:         3,
		LastRunTimes:     []time.Time{t1},
		Filenames:        []string{`\VOLUME{01da}\TOOLS\TOOL.EXE`},
		VolumeDevicePath: `\DEVICE\HARDDISKVOLUME3`,
		VolumeSerial:     0x11223344,
	})

	// Build a filename_strings section containing:
	// 1. A path with an unpaired surrogate injected at the end before NUL
	// 2. A clean user path
	// 3. Trailing 3-byte unaligned padding after the last NUL terminator
	var badSection []byte
	for _, u := range utf16.Encode([]rune(`\VOLUME{01da}\TOOLS\TOOL.EXE`)) {
		badSection = binary.LittleEndian.AppendUint16(badSection, u)
	}
	badSection = binary.LittleEndian.AppendUint16(badSection, 0xD800) // unpaired high surrogate
	badSection = binary.LittleEndian.AppendUint16(badSection, 0x0000)
	for _, u := range utf16.Encode([]rune(`\VOLUME{01da}\USERS\JDOE\TEMP\RUN.PS1`)) {
		badSection = binary.LittleEndian.AppendUint16(badSection, u)
	}
	badSection = binary.LittleEndian.AppendUint16(badSection, 0x0000)
	badSection = append(badSection, 0xAB, 0xCD, 0xEF) // 3-byte trailing alignment noise

	// Append badSection at end of file and point filenameOffset/Size to it.
	off := len(base)
	buf := append(append([]byte(nil), base...), badSection...)
	binary.LittleEndian.PutUint32(buf[84+16:84+20], uint32(off))
	binary.LittleEndian.PutUint32(buf[84+20:84+24], uint32(len(badSection)))

	got, err := prefetch.ParseBytes(buf, prefetch.Limits{})
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	if len(got.Filenames) != 2 {
		t.Fatalf("got %d filenames %v, want 2 (trailing padding must not create a 3rd)", len(got.Filenames), got.Filenames)
	}
	for _, f := range got.Filenames {
		if strings.ContainsRune(f, '\ufffd') {
			t.Fatalf("corrupted replacement rune found in filename %q", f)
		}
	}
	if got.Filenames[0] != `\VOLUME{01da}\TOOLS\TOOL.EXE` || got.Filenames[1] != `\VOLUME{01da}\USERS\JDOE\TEMP\RUN.PS1` {
		t.Fatalf("unexpected decoded filenames: %v", got.Filenames)
	}
}
