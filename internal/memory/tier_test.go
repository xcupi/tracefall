package memory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSelectTriageTier_SizeThresholds(t *testing.T) {
	t.Setenv(EnvMemoryMode, "")

	const gib int64 = 1 << 30
	const tib int64 = 1 << 40

	cases := []struct {
		name string
		size int64
		want string
	}{
		{"zero", 0, TierFull},
		{"4GiB workstation", 4 * gib, TierFull},
		{"64GiB minus 1", 64*gib - 1, TierFull},
		{"exact 64GiB", 64 * gib, TierHybrid},
		{"256GiB server", 256 * gib, TierHybrid},
		{"512GiB minus 1", 512*gib - 1, TierHybrid},
		{"exact 512GiB", 512 * gib, TierFastListWalk},
		{"4TiB db server", 4 * tib, TierFastListWalk},
		{"6.5TiB enterprise db", 6656 * gib, TierFastListWalk},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SelectTriageTier(tc.size); got != tc.want {
				t.Fatalf("SelectTriageTier(%d) = %q, want %q", tc.size, got, tc.want)
			}
		})
	}

	t.Setenv(EnvMemoryMode, "auto")
	if got := SelectTriageTier(4 * tib); got != TierFastListWalk {
		t.Fatalf("auto mode on 4 TiB = %q, want %q", got, TierFastListWalk)
	}
}

func TestSelectTriageTier_EnvOverrides(t *testing.T) {
	const gib int64 = 1 << 30
	const tib int64 = 1 << 40

	cases := []struct {
		mode string
		size int64
		want string
	}{
		{"full", 6 * tib, TierFull},
		{"FULL", 6 * tib, TierFull},
		{"hybrid", 8 * gib, TierHybrid},
		{"  hybrid ", 8 * gib, TierHybrid},
		{"fast", 8 * gib, TierFastListWalk},
		{"fast_listwalk", 8 * gib, TierFastListWalk},
		{"fast-listwalk", 8 * gib, TierFastListWalk},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			t.Setenv(EnvMemoryMode, tc.mode)
			if got := SelectTriageTier(tc.size); got != tc.want {
				t.Fatalf("mode=%q size=%d -> %q, want %q", tc.mode, tc.size, got, tc.want)
			}
		})
	}
}

func TestWindowsPlanForTier_PluginsAndOrdering(t *testing.T) {
	t.Setenv(EnvYARARules, "")
	t.Setenv(EnvYARARulesDir, "")
	t.Setenv(EnvMemoryCredAudit, "")

	indexOf := func(specs []pluginSpec, logical string) int {
		for i, sp := range specs {
			if sp.logical == logical {
				return i
			}
		}
		return -1
	}

	// TierFull (no YARA configured)
	fullPlan := WindowsPlanForTier(TierFull)
	for _, want := range []string{"pslist", "psscan", "malfind", "filescan", "crashinfo", "envars", "handles", "mutantscan"} {
		if indexOf(fullPlan, want) < 0 {
			t.Errorf("TierFull missing %q", want)
		}
	}
	if indexOf(fullPlan, "vadyarascan") >= 0 {
		t.Errorf("TierFull must not include vadyarascan when YARA rules are unset")
	}
	if skipped := SkippedPoolScansForTier(TierFull); len(skipped) != 0 {
		t.Errorf("TierFull skipped = %v, want empty", skipped)
	}

	// TierHybrid
	hybridPlan := WindowsPlanForTier(TierHybrid)
	for _, skipped := range []string{"filescan", "mutantscan"} {
		if indexOf(hybridPlan, skipped) >= 0 {
			t.Errorf("TierHybrid must skip %q", skipped)
		}
	}
	for _, want := range []string{"pslist", "pebmasquerade", "envars", "handles", "crashinfo", "psscan", "malfind", "netscan"} {
		if indexOf(hybridPlan, want) < 0 {
			t.Errorf("TierHybrid missing %q", want)
		}
	}
	// List-walk detection and context plugins must run before pool scans in TierHybrid.
	if indexOf(hybridPlan, "hivelist") > indexOf(hybridPlan, "psscan") {
		t.Errorf("TierHybrid should schedule list-walk context (hivelist=%d) before pool scans (psscan=%d)",
			indexOf(hybridPlan, "hivelist"), indexOf(hybridPlan, "psscan"))
	}
	if got := strings.Join(SkippedPoolScansForTier(TierHybrid), ","); got != "filescan,mutantscan,mftscan,mftscan_ads" {
		t.Errorf("TierHybrid skipped = %q, want filescan,mutantscan,mftscan,mftscan_ads", got)
	}

	// TierFastListWalk
	fastPlan := WindowsPlanForTier(TierFastListWalk)
	wantFast := []string{
		"pslist", "pebmasquerade", "hollowprocesses", "processghosting",
		"ldrmodules", "suspicious_threads",
		"callbacks", "ssdt", "modules", "unloadedmodules", "orphan_kernel_threads", "skeleton_key_check",
		"cmdline", "netstat", "sessions",
		"getsids", "privileges", "dlllist", "envars", "crashinfo",
		"userassist", "scheduled_tasks", "shimcachemem", "amcache", "hivelist",
		"certificates",
	}
	var gotFast []string
	for _, sp := range fastPlan {
		gotFast = append(gotFast, sp.logical)
	}
	if strings.Join(gotFast, ",") != strings.Join(wantFast, ",") {
		t.Fatalf("TierFastListWalk plan = %v\nwant %v", gotFast, wantFast)
	}
	wantFastSkipped := "psscan,psxview,malfind,svcdiff,drivermodule,netscan,svcscan,filescan,mutantscan,driverirp,timers,mftscan,mftscan_ads"
	if got := strings.Join(SkippedPoolScansForTier(TierFastListWalk), ","); got != wantFastSkipped {
		t.Errorf("TierFastListWalk skipped = %q, want %q", got, wantFastSkipped)
	}

	// Enabling YARA rules adds vadyarascan to TierFull and TierHybrid, never TierFastListWalk.
	t.Setenv(EnvYARARules, "builtin")
	if indexOf(WindowsPlanForTier(TierFull), "vadyarascan") < 0 {
		t.Errorf("TierFull should include vadyarascan when %s is set", EnvYARARules)
	}
	if indexOf(WindowsPlanForTier(TierHybrid), "vadyarascan") < 0 {
		t.Errorf("TierHybrid should include vadyarascan when %s is set", EnvYARARules)
	}
	if indexOf(WindowsPlanForTier(TierFastListWalk), "vadyarascan") >= 0 {
		t.Errorf("TierFastListWalk must not include vadyarascan even when %s is set", EnvYARARules)
	}
}

const fakeWave1VolPy = `#!/usr/bin/python3
import json, os, sys
a = sys.argv[1:]
PLUGINS = [
    "windows.info.Info", "windows.pslist.PsList", "windows.psscan.PsScan",
    "windows.cmdline.CmdLine", "windows.netscan.NetScan", "windows.malware.malfind.Malfind",
    "windows.svcscan.SvcScan", "windows.cmdscan.CmdScan", "windows.consoles.Consoles",
    "windows.filescan.FileScan", "windows.dumpfiles.DumpFiles",
    "windows.malware.psxview.PsXView", "windows.malware.hollowprocesses.HollowProcesses",
    "windows.malware.processghosting.ProcessGhosting", "windows.malware.pebmasquerade.PebMasquerade",
    "windows.malware.ldrmodules.LdrModules", "windows.malware.suspicious_threads.SuspiciousThreads",
    "windows.malware.svcdiff.SvcDiff", "windows.malware.drivermodule.DriverModule",
    "windows.netstat.NetStat", "windows.sessions.Sessions", "windows.getsids.GetSIDs",
    "windows.privileges.Privs", "windows.dlllist.DllList", "windows.registry.userassist.UserAssist",
    "windows.registry.scheduled_tasks.ScheduledTasks", "windows.shimcachemem.ShimcacheMem",
    "windows.registry.amcache.Amcache", "windows.registry.hivelist.HiveList",
    "windows.crashinfo.Crashinfo", "windows.envars.Envars", "windows.handles.Handles",
    "windows.mutantscan.MutantScan", "windows.vadyarascan.VadYaraScan",
]
if a and a[0] == "-h":
    print("Volatility 3 Framework 2.28.2")
    print("    plugin:")
    for p in PLUGINS:
        print("    " + p)
    sys.exit(0)
img = a[a.index("-f")+1]
plugin = [x for x in a if x.startswith("windows.")][0]
doc = json.load(open(img))
if plugin == "windows.vadyarascan.VadYaraScan":
    if "--yara-file" not in a:
        sys.stderr.write("missing --yara-file argument\n")
        sys.exit(2)
    yf = a[a.index("--yara-file")+1]
    content = open(yf).read()
    if "rule " not in content:
        sys.stderr.write("invalid yara file\n")
        sys.exit(2)
    print()
    print(json.dumps([{"PID": 4242, "Rule": "synthetic_demo_rule", "Component": "demo", "__children": []}]))
    sys.exit(0)
v = doc.get(plugin, [])
print()
print(json.dumps([dict(r, __children=[]) for r in v]))
`

func fakeWave1Image(t *testing.T) (*Runner, string) {
	t.Helper()
	dir := t.TempDir()
	vol := filepath.Join(dir, "vol")
	if err := os.WriteFile(vol, []byte(fakeWave1VolPy), 0o755); err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"windows.info.Info": rows(
			map[string]any{"Variable": "Kernel Base", "Value": "0xf80000000000"},
			map[string]any{"Variable": "NTBuildLab", "Value": "20348.1.amd64fre.fe_release.210507-1500"},
			map[string]any{"Variable": "Is64Bit", "Value": "True"},
			map[string]any{"Variable": "SystemTime", "Value": "2026-03-10 12:00:00+00:00"},
		),
		"windows.pslist.PsList":         rows(map[string]any{"PID": 4, "PPID": 0, "ImageFileName": "System"}),
		"windows.crashinfo.Crashinfo":   rows(map[string]any{"Majorversion": 15, "Minorversion": 20348}),
		"windows.envars.Envars":         rows(map[string]any{"PID": 4242, "Process": "demo.exe", "Variable": "COMPUTERNAME", "Value": "SYNTH-HOST-01"}),
		"windows.handles.Handles":       rows(map[string]any{"PID": 4242, "Type": "Mutant", "Name": `\BaseNamedObjects\SynthMutex01`}),
		"windows.mutantscan.MutantScan": rows(map[string]any{"Offset": 4096, "Name": `\BaseNamedObjects\SynthMutex01`}),
	}
	img := filepath.Join(t.TempDir(), "synthetic.raw")
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(img, b, 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := NewRunner(Config{Vol: vol, CacheDir: t.TempDir(), Timeout: 30 * time.Second, AllowUnsandboxed: true})
	if err != nil {
		t.Fatal(err)
	}
	return r, img
}

func TestCollect_TieredExecutionWithWave1Plugins(t *testing.T) {
	yaraDir := t.TempDir()
	yaraPath := filepath.Join(yaraDir, "synthetic.yar")
	const synthRule = `rule synthetic_demo_rule {
    strings:
        $a = "SYNTH_MARKER_ALPHA" ascii
    condition:
        $a
}
`
	if err := os.WriteFile(yaraPath, []byte(synthRule), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("full_with_yara", func(t *testing.T) {
		t.Setenv(EnvMemoryMode, TierFull)
		t.Setenv(EnvYARARules, yaraPath)
		t.Setenv(EnvYARARulesDir, "")

		r, img := fakeWave1Image(t)
		a, err := Collect(context.Background(), r, img, nil)
		if err != nil {
			t.Fatal(err)
		}
		if a.Info["memory_triage_tier"] != TierFull {
			t.Fatalf("memory_triage_tier = %q, want %q", a.Info["memory_triage_tier"], TierFull)
		}
		if a.Info["skipped_pool_scans"] != "" {
			t.Fatalf("skipped_pool_scans = %q, want empty", a.Info["skipped_pool_scans"])
		}
		byLogical := map[string]PluginResult{}
		for _, pr := range a.Plugins {
			byLogical[pr.Logical] = pr
			if pr.Status != StatusOK {
				t.Errorf("%s failed: %s", pr.Logical, pr.Error)
			}
		}
		for _, want := range []string{"crashinfo", "envars", "handles", "mutantscan", "vadyarascan"} {
			pr, ok := byLogical[want]
			if !ok {
				t.Errorf("Wave 1 plugin %q missing in full tier", want)
				continue
			}
			if len(pr.Rows) != 1 {
				t.Errorf("Wave 1 plugin %q rows = %d, want 1", want, len(pr.Rows))
			}
		}
	})

	t.Run("hybrid_skips_global_pool_scans", func(t *testing.T) {
		t.Setenv(EnvMemoryMode, TierHybrid)
		t.Setenv(EnvYARARules, "")
		t.Setenv(EnvYARARulesDir, yaraDir)

		r, img := fakeWave1Image(t)
		a, err := Collect(context.Background(), r, img, nil)
		if err != nil {
			t.Fatal(err)
		}
		if a.Info["memory_triage_tier"] != TierHybrid {
			t.Fatalf("memory_triage_tier = %q, want %q", a.Info["memory_triage_tier"], TierHybrid)
		}
		if a.Info["skipped_pool_scans"] != "filescan,mutantscan,mftscan,mftscan_ads" {
			t.Fatalf("skipped_pool_scans = %q, want filescan,mutantscan,mftscan,mftscan_ads", a.Info["skipped_pool_scans"])
		}
		byLogical := map[string]PluginResult{}
		for _, pr := range a.Plugins {
			byLogical[pr.Logical] = pr
		}
		for _, skipped := range []string{"filescan", "mutantscan"} {
			if _, ok := byLogical[skipped]; ok {
				t.Errorf("plugin %q must not run in hybrid tier", skipped)
			}
		}
		for _, want := range []string{"crashinfo", "envars", "handles", "vadyarascan", "psscan"} {
			if pr, ok := byLogical[want]; !ok || pr.Status != StatusOK {
				t.Errorf("expected %q ok in hybrid tier, got ok=%v pr=%+v", want, ok, pr)
			}
		}
	})

	t.Run("fast_listwalk_skips_all_pool_scans", func(t *testing.T) {
		t.Setenv(EnvMemoryMode, TierFastListWalk)
		t.Setenv(EnvYARARules, yaraPath)
		t.Setenv(EnvYARARulesDir, "")

		r, img := fakeWave1Image(t)
		a, err := Collect(context.Background(), r, img, nil)
		if err != nil {
			t.Fatal(err)
		}
		if a.Info["memory_triage_tier"] != TierFastListWalk {
			t.Fatalf("memory_triage_tier = %q, want %q", a.Info["memory_triage_tier"], TierFastListWalk)
		}
		wantSkipped := "psscan,psxview,malfind,svcdiff,drivermodule,netscan,svcscan,filescan,mutantscan,driverirp,timers,mftscan,mftscan_ads"
		if a.Info["skipped_pool_scans"] != wantSkipped {
			t.Fatalf("skipped_pool_scans = %q, want %q", a.Info["skipped_pool_scans"], wantSkipped)
		}
		byLogical := map[string]PluginResult{}
		for _, pr := range a.Plugins {
			byLogical[pr.Logical] = pr
		}
		for _, skipped := range strings.Split(wantSkipped, ",") {
			if _, ok := byLogical[skipped]; ok {
				t.Errorf("pool-scan plugin %q must not run in fast_listwalk tier", skipped)
			}
		}
		for _, excluded := range []string{"handles", "vadyarascan", "cmdscan", "consoles"} {
			if _, ok := byLogical[excluded]; ok {
				t.Errorf("plugin %q must not run in fast_listwalk tier", excluded)
			}
		}
		for _, want := range []string{"pslist", "envars", "crashinfo", "netstat", "hivelist"} {
			if pr, ok := byLogical[want]; !ok || pr.Status != StatusOK {
				t.Errorf("expected %q ok in fast_listwalk tier, got ok=%v pr=%+v", want, ok, pr)
			}
		}
	})
}
