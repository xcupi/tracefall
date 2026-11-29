package memory

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// This test reads a real memory image only through TRACEFALL_REAL_MEMORY_RAW
// and is skipped when it is unset. The image used during development was a
// local sparse working copy of a multi-terabyte acquisition (read only); the
// leading extents hold the data and the rest are holes. Neither the image nor
// its size is part of this repository.
//
// The assertion is about the plugin contract, not about the case: whatever
// rows the plugin returns must carry the columns this repository's fixtures
// were written against, and a plugin that fails or returns nothing must do so
// as a recorded outcome rather than as invented events.
func TestRealSparseImage_HighValuePluginsMatchTheirColumnContract(t *testing.T) {
	image := os.Getenv("TRACEFALL_REAL_MEMORY_RAW")
	vol := os.Getenv("TRACEFALL_VOLATILITY")
	if image == "" || vol == "" {
		t.Skip("set TRACEFALL_REAL_MEMORY_RAW and TRACEFALL_VOLATILITY to run")
	}
	r, err := NewRunner(Config{
		Vol:              vol,
		SymbolDirs:       filepath.SplitList(os.Getenv("TRACEFALL_VOLATILITY_SYMBOLS")),
		CacheDir:         t.TempDir(),
		Timeout:          20 * time.Minute,
		PluginTimeout:    5 * time.Minute,
		AllowUnsandboxed: true,
	})
	if err != nil {
		t.Skipf("no usable runner: %v", err)
	}
	available, err := r.Plugins(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Identify(context.Background(), r, image); err != nil {
		t.Skipf("this image cannot be identified here, so the plugin set cannot be compared: %v", err)
	}
	cases := []struct {
		logical  string
		names    []string
		required []string
	}{
		{"sessions", []string{"windows.sessions.Sessions"}, []string{"Session ID", "Process ID", "Process", "User Name"}},
		{"privileges", []string{"windows.privileges.Privs"}, []string{"PID", "Process", "Privilege", "Attributes"}},
		{"getsids", []string{"windows.getsids.GetSIDs"}, []string{"PID", "Process", "SID", "Name"}},
		{"hivelist", []string{"windows.registry.hivelist.HiveList"}, []string{"Offset", "FileFullPath"}},
		{"userassist", []string{"windows.registry.userassist.UserAssist"}, []string{"Hive Name", "Type", "Name", "Last Updated"}},
	}
	for _, tc := range cases {
		name, ok := ResolvePlugin(available, tc.names...)
		if !ok {
			t.Logf("%s: this Volatility does not offer %v", tc.logical, tc.names)
			continue
		}
		raw, info, err := r.Run(context.Background(), image, name)
		if err != nil {
			t.Logf("%s: failed after %s (recorded, not invented): %v", tc.logical, info.Duration, err)
			continue
		}
		rows, err := ParseRows(raw)
		if err != nil {
			t.Fatalf("%s: %v", tc.logical, err)
		}
		if len(rows) == 0 {
			t.Logf("%s: returned 0 rows on this image; nothing is inferred from that", tc.logical)
			continue
		}
		for i, row := range rows {
			for _, key := range tc.required {
				if _, ok := row[key]; !ok {
					t.Fatalf("%s row %d has no %q column: %v", tc.logical, i, key, row)
				}
			}
		}
		t.Logf("%s: %d rows, all with the required columns", tc.logical, len(rows))
	}
}
