package memory

import (
	"context"
	"strings"
	"testing"
)

var (
	wave2FastLogicals = []string{
		"callbacks", "ssdt", "modules", "unloadedmodules", "orphan_kernel_threads", "skeleton_key_check",
	}
	wave2BoundedLogicals = []string{
		"direct_system_calls", "indirect_system_calls", "unhooked_system_calls",
		"etwpatch", "driverirp", "timers", "vadinfo",
	}
	allWave2Logicals = []string{
		"callbacks", "ssdt", "modules", "unloadedmodules", "orphan_kernel_threads",
		"driverirp", "timers",
		"direct_system_calls", "indirect_system_calls", "unhooked_system_calls",
		"etwpatch", "skeleton_key_check", "vadinfo",
	}
)

func TestWave2WindowsPlugins_SpecsAndOptional(t *testing.T) {
	wantCandidates := map[string][]string{
		"callbacks":             {"windows.callbacks.Callbacks"},
		"ssdt":                  {"windows.ssdt.SSDT"},
		"modules":               {"windows.modules.Modules"},
		"unloadedmodules":       {"windows.unloadedmodules.UnloadedModules"},
		"orphan_kernel_threads": {"windows.malware.orphan_kernel_threads.Threads", "windows.orphan_kernel_threads.Threads"},
		"driverirp":             {"windows.driverirp.DriverIrp"},
		"timers":                {"windows.timers.Timers"},
		"direct_system_calls":   {"windows.malware.direct_system_calls.DirectSystemCalls", "windows.direct_system_calls.DirectSystemCalls"},
		"indirect_system_calls": {"windows.malware.indirect_system_calls.IndirectSystemCalls", "windows.indirect_system_calls.IndirectSystemCalls"},
		"unhooked_system_calls": {"windows.malware.unhooked_system_calls.UnhookedSystemCalls", "windows.unhooked_system_calls.UnhookedSystemCalls"},
		"etwpatch":              {"windows.etwpatch.ETWPatch", "windows.malware.etwpatch.ETWPatch"},
		"skeleton_key_check":    {"windows.malware.skeleton_key_check.Skeleton_Key_Check", "windows.skeleton_key_check.Skeleton_Key_Check"},
		"vadinfo":               {"windows.vadinfo.VadInfo"},
	}

	if len(wave2WindowsPlugins) != len(wantCandidates) {
		t.Fatalf("len(wave2WindowsPlugins) = %d, want %d", len(wave2WindowsPlugins), len(wantCandidates))
	}

	for _, sp := range wave2WindowsPlugins {
		if !sp.optional {
			t.Errorf("wave2WindowsPlugins[%q].optional = false, want true", sp.logical)
		}
		reg, ok := windowsSpecsByLogical[sp.logical]
		if !ok {
			t.Errorf("windowsSpecsByLogical missing %q", sp.logical)
			continue
		}
		if !reg.optional {
			t.Errorf("windowsSpecsByLogical[%q].optional = false, want true", sp.logical)
		}
		want, ok := wantCandidates[sp.logical]
		if !ok {
			t.Errorf("unexpected Wave 2 plugin %q", sp.logical)
			continue
		}
		if strings.Join(reg.candidates, ",") != strings.Join(want, ",") {
			t.Errorf("%s candidates = %v, want %v", sp.logical, reg.candidates, want)
		}
	}
}

func TestWave2PlanForTier_MembershipAndOrdering(t *testing.T) {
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

	assertNoDuplicates := func(t *testing.T, tier string, specs []pluginSpec) {
		t.Helper()
		seen := map[string]bool{}
		for _, sp := range specs {
			if seen[sp.logical] {
				t.Errorf("%s plan contains duplicate logical plugin %q", tier, sp.logical)
			}
			seen[sp.logical] = true
		}
	}

	// TierFull: includes all 13 Wave 2 plugins, all optional.
	fullPlan := WindowsPlanForTier(TierFull)
	assertNoDuplicates(t, TierFull, fullPlan)
	for _, logical := range allWave2Logicals {
		idx := indexOf(fullPlan, logical)
		if idx < 0 {
			t.Errorf("TierFull plan missing Wave 2 plugin %q", logical)
			continue
		}
		if !fullPlan[idx].optional {
			t.Errorf("TierFull plan plugin %q must be optional", logical)
		}
	}

	// TierHybrid: fast Wave 2 plugins run alongside fast detection/context before
	// hivelist/psscan; bounded Wave 2 plugins run in the bounded scan section after hivelist.
	hybridPlan := WindowsPlanForTier(TierHybrid)
	assertNoDuplicates(t, TierHybrid, hybridPlan)
	hivelistIdx := indexOf(hybridPlan, "hivelist")
	psscanIdx := indexOf(hybridPlan, "psscan")
	if hivelistIdx < 0 || psscanIdx < 0 || hivelistIdx >= psscanIdx {
		t.Fatalf("TierHybrid expected hivelist (%d) before psscan (%d)", hivelistIdx, psscanIdx)
	}
	for _, logical := range wave2FastLogicals {
		idx := indexOf(hybridPlan, logical)
		if idx < 0 {
			t.Errorf("TierHybrid plan missing fast Wave 2 plugin %q", logical)
			continue
		}
		if !hybridPlan[idx].optional {
			t.Errorf("TierHybrid fast Wave 2 plugin %q must be optional", logical)
		}
		if idx >= psscanIdx {
			t.Errorf("TierHybrid fast Wave 2 plugin %q (idx=%d) must run before psscan (idx=%d)", logical, idx, psscanIdx)
		}
	}
	for _, logical := range wave2BoundedLogicals {
		idx := indexOf(hybridPlan, logical)
		if idx < 0 {
			t.Errorf("TierHybrid plan missing bounded Wave 2 plugin %q", logical)
			continue
		}
		if !hybridPlan[idx].optional {
			t.Errorf("TierHybrid bounded Wave 2 plugin %q must be optional", logical)
		}
		if idx <= hivelistIdx {
			t.Errorf("TierHybrid bounded Wave 2 plugin %q (idx=%d) must run after list-walk context hivelist (idx=%d)", logical, idx, hivelistIdx)
		}
	}
	for _, skipped := range []string{"filescan", "mutantscan"} {
		if indexOf(hybridPlan, skipped) >= 0 {
			t.Errorf("TierHybrid must skip %q", skipped)
		}
	}
	if got := strings.Join(SkippedPoolScansForTier(TierHybrid), ","); got != "filescan,mutantscan,mftscan,mftscan_ads" {
		t.Errorf("TierHybrid skipped = %q, want filescan,mutantscan,mftscan,mftscan_ads", got)
	}

	// TierFastListWalk: includes ONLY the 6 fast Wave 2 plugins, excludes the 7 bounded/heavy ones,
	// and records driverirp and timers in SkippedPoolScansForTier alongside existing skipped pool scans.
	fastPlan := WindowsPlanForTier(TierFastListWalk)
	assertNoDuplicates(t, TierFastListWalk, fastPlan)
	for _, logical := range wave2FastLogicals {
		idx := indexOf(fastPlan, logical)
		if idx < 0 {
			t.Errorf("TierFastListWalk missing fast Wave 2 plugin %q", logical)
			continue
		}
		if !fastPlan[idx].optional {
			t.Errorf("TierFastListWalk Wave 2 plugin %q must be optional", logical)
		}
	}
	for _, logical := range wave2BoundedLogicals {
		if indexOf(fastPlan, logical) >= 0 {
			t.Errorf("TierFastListWalk must exclude Wave 2 plugin %q", logical)
		}
	}
	skippedSet := map[string]bool{}
	for _, s := range SkippedPoolScansForTier(TierFastListWalk) {
		skippedSet[s] = true
	}
	for _, wantSkipped := range []string{
		"psscan", "psxview", "malfind", "svcdiff", "drivermodule",
		"netscan", "svcscan", "filescan", "mutantscan", "driverirp", "timers",
	} {
		if !skippedSet[wantSkipped] {
			t.Errorf("TierFastListWalk SkippedPoolScansForTier missing %q", wantSkipped)
		}
	}
}

func TestCollect_Wave2GracefulOmissionWhenAbsentFromVolHelp(t *testing.T) {
	t.Setenv(EnvYARARules, "")
	t.Setenv(EnvYARARulesDir, "")

	for _, tier := range []string{TierFull, TierHybrid, TierFastListWalk} {
		t.Run(tier, func(t *testing.T) {
			t.Setenv(EnvMemoryMode, tier)
			r, img := fakeImage(t, allPluginsDoc())
			a, err := Collect(context.Background(), r, img, nil)
			if err != nil {
				t.Fatalf("Collect(%s) error: %v", tier, err)
			}
			byLogical := map[string]PluginResult{}
			for _, pr := range a.Plugins {
				byLogical[pr.Logical] = pr
				if pr.Status != StatusOK {
					t.Errorf("%s: unexpected plugin failure %s: %s", tier, pr.Logical, pr.Error)
				}
			}
			for _, logical := range allWave2Logicals {
				if _, exists := byLogical[logical]; exists {
					t.Errorf("%s: optional Wave 2 plugin %q should be omitted when absent from vol -h", tier, logical)
				}
			}
		})
	}
}

func wave2CanonicalPlugins() []string {
	return []string{
		"windows.info.Info", "windows.pslist.PsList", "windows.psscan.PsScan", "windows.cmdline.CmdLine",
		"windows.netscan.NetScan", "windows.malware.malfind.Malfind", "windows.svcscan.SvcScan",
		"windows.cmdscan.CmdScan", "windows.consoles.Consoles", "windows.filescan.FileScan", "windows.dumpfiles.DumpFiles",
		"windows.malware.psxview.PsXView", "windows.malware.hollowprocesses.HollowProcesses",
		"windows.malware.processghosting.ProcessGhosting", "windows.malware.pebmasquerade.PebMasquerade",
		"windows.malware.ldrmodules.LdrModules", "windows.malware.suspicious_threads.SuspiciousThreads",
		"windows.malware.svcdiff.SvcDiff", "windows.malware.drivermodule.DriverModule",
		"windows.netstat.NetStat", "windows.sessions.Sessions", "windows.getsids.GetSIDs",
		"windows.privileges.Privs", "windows.dlllist.DllList", "windows.registry.userassist.UserAssist",
		"windows.registry.scheduled_tasks.ScheduledTasks", "windows.shimcachemem.ShimcacheMem",
		"windows.registry.amcache.Amcache", "windows.registry.hivelist.HiveList",
		"windows.crashinfo.Crashinfo", "windows.envars.Envars", "windows.handles.Handles", "windows.mutantscan.MutantScan",
		// Canonical Wave 2 plugins (plus legacy names alongside to verify canonical preference).
		"windows.callbacks.Callbacks",
		"windows.ssdt.SSDT",
		"windows.modules.Modules",
		"windows.unloadedmodules.UnloadedModules",
		"windows.malware.orphan_kernel_threads.Threads",
		"windows.orphan_kernel_threads.Threads",
		"windows.driverirp.DriverIrp",
		"windows.timers.Timers",
		"windows.malware.direct_system_calls.DirectSystemCalls",
		"windows.direct_system_calls.DirectSystemCalls",
		"windows.malware.indirect_system_calls.IndirectSystemCalls",
		"windows.indirect_system_calls.IndirectSystemCalls",
		"windows.malware.unhooked_system_calls.UnhookedSystemCalls",
		"windows.unhooked_system_calls.UnhookedSystemCalls",
		"windows.etwpatch.ETWPatch",
		"windows.malware.etwpatch.ETWPatch",
		"windows.malware.skeleton_key_check.Skeleton_Key_Check",
		"windows.skeleton_key_check.Skeleton_Key_Check",
		"windows.vadinfo.VadInfo",
	}
}

func wave2SyntheticDoc() map[string]any {
	doc := allPluginsDoc()
	doc["windows.crashinfo.Crashinfo"] = rows(map[string]any{"Majorversion": 15, "Minorversion": 20348})
	doc["windows.envars.Envars"] = rows(map[string]any{"PID": 4100, "Process": "demo_app.exe", "Variable": "COMPUTERNAME", "Value": "SYNTH-HOST-02"})
	doc["windows.handles.Handles"] = rows(map[string]any{"PID": 4100, "Type": "Mutant", "Name": `\BaseNamedObjects\SynthLock02`})
	doc["windows.mutantscan.MutantScan"] = rows(map[string]any{"Offset": 8192, "Name": `\BaseNamedObjects\SynthLock02`})

	doc["windows.callbacks.Callbacks"] = rows(map[string]any{"Type": "PsSetCreateProcessNotifyRoutine", "Callback": uint64(0xfffff80010001000), "Module": "synthdrv.sys"})
	doc["windows.ssdt.SSDT"] = rows(map[string]any{"Index": 0, "Address": uint64(0xfffff80010002000), "Module": "ntoskrnl.exe", "Symbol": "NtAcceptConnectPort"})
	doc["windows.modules.Modules"] = rows(map[string]any{"Offset": uint64(0xfffff80010000000), "Base": uint64(0xfffff80010000000), "Size": 4096, "Name": "synthdrv.sys"})
	doc["windows.unloadedmodules.UnloadedModules"] = rows(map[string]any{"Name": "synth_old.sys", "StartAddress": uint64(0xfffff80020000000), "EndAddress": uint64(0xfffff80020004000)})
	doc["windows.malware.orphan_kernel_threads.Threads"] = rows(map[string]any{"TID": 412, "StartAddress": uint64(0xfffff80030001000), "StartPath": "UNKNOWN"})
	doc["windows.driverirp.DriverIrp"] = rows(map[string]any{"Driver Name": `\Driver\SynthDrv`, "IRP": "IRP_MJ_CREATE", "Address": uint64(0xfffff80010003000), "Module": "synthdrv.sys"})
	doc["windows.timers.Timers"] = rows(map[string]any{"Offset": uint64(0xfffff80040001000), "Routine": uint64(0xfffff80010004000), "Module": "synthdrv.sys"})
	doc["windows.malware.direct_system_calls.DirectSystemCalls"] = rows(map[string]any{"PID": 4100, "Process": "demo_app.exe", "Address": 0x00007ff700010000})
	doc["windows.malware.indirect_system_calls.IndirectSystemCalls"] = rows(map[string]any{"PID": 4100, "Process": "demo_app.exe", "Address": 0x00007ff700020000})
	doc["windows.malware.unhooked_system_calls.UnhookedSystemCalls"] = rows(map[string]any{"PID": 4100, "Process": "demo_app.exe", "Function": "NtAllocateVirtualMemory"})
	doc["windows.etwpatch.ETWPatch"] = rows(map[string]any{"PID": 4100, "Process": "demo_app.exe", "Function": "EtwEventWrite", "Patched": true})
	doc["windows.malware.skeleton_key_check.Skeleton_Key_Check"] = rows(map[string]any{"PID": 620, "Process": "lsass.exe", "Skeleton Key Found": false})
	doc["windows.vadinfo.VadInfo"] = rows(map[string]any{"PID": 4100, "Process": "demo_app.exe", "Start VPN": 0x00007ff700000000, "Protection": "PAGE_EXECUTE_READWRITE"})
	return doc
}

func TestCollect_Wave2CanonicalAndTieredExecution(t *testing.T) {
	t.Setenv(EnvYARARules, "")
	t.Setenv(EnvYARARulesDir, "")

	wantCanonical := map[string]string{
		"callbacks":             "windows.callbacks.Callbacks",
		"ssdt":                  "windows.ssdt.SSDT",
		"modules":               "windows.modules.Modules",
		"unloadedmodules":       "windows.unloadedmodules.UnloadedModules",
		"orphan_kernel_threads": "windows.malware.orphan_kernel_threads.Threads",
		"driverirp":             "windows.driverirp.DriverIrp",
		"timers":                "windows.timers.Timers",
		"direct_system_calls":   "windows.malware.direct_system_calls.DirectSystemCalls",
		"indirect_system_calls": "windows.malware.indirect_system_calls.IndirectSystemCalls",
		"unhooked_system_calls": "windows.malware.unhooked_system_calls.UnhookedSystemCalls",
		"etwpatch":              "windows.etwpatch.ETWPatch",
		"skeleton_key_check":    "windows.malware.skeleton_key_check.Skeleton_Key_Check",
		"vadinfo":               "windows.vadinfo.VadInfo",
	}

	t.Run("full_runs_all_wave2_canonical", func(t *testing.T) {
		t.Setenv(EnvMemoryMode, TierFull)
		r, img := fakeImageWithPlugins(t, wave2SyntheticDoc(), wave2CanonicalPlugins())
		a, err := Collect(context.Background(), r, img, nil)
		if err != nil {
			t.Fatal(err)
		}
		byLogical := map[string]PluginResult{}
		for _, pr := range a.Plugins {
			byLogical[pr.Logical] = pr
		}
		for logical, wantPlugin := range wantCanonical {
			pr, ok := byLogical[logical]
			if !ok {
				t.Errorf("TierFull missing Wave 2 plugin %q", logical)
				continue
			}
			if pr.Status != StatusOK || pr.Plugin != wantPlugin || len(pr.Rows) != 1 {
				t.Errorf("TierFull %s = {plugin:%q status:%s rows:%d err:%q}, want plugin=%q ok rows=1",
					logical, pr.Plugin, pr.Status, len(pr.Rows), pr.Error, wantPlugin)
			}
		}
	})

	t.Run("hybrid_runs_fast_and_bounded_wave2_skips_global_pool_scans", func(t *testing.T) {
		t.Setenv(EnvMemoryMode, TierHybrid)
		r, img := fakeImageWithPlugins(t, wave2SyntheticDoc(), wave2CanonicalPlugins())
		a, err := Collect(context.Background(), r, img, nil)
		if err != nil {
			t.Fatal(err)
		}
		byLogical := map[string]PluginResult{}
		for _, pr := range a.Plugins {
			byLogical[pr.Logical] = pr
		}
		for logical, wantPlugin := range wantCanonical {
			pr, ok := byLogical[logical]
			if !ok {
				t.Errorf("TierHybrid missing Wave 2 plugin %q", logical)
				continue
			}
			if pr.Status != StatusOK || pr.Plugin != wantPlugin {
				t.Errorf("TierHybrid %s = {plugin:%q status:%s err:%q}, want %q ok",
					logical, pr.Plugin, pr.Status, pr.Error, wantPlugin)
			}
		}
		for _, skipped := range []string{"filescan", "mutantscan"} {
			if _, ok := byLogical[skipped]; ok {
				t.Errorf("TierHybrid must not run %q", skipped)
			}
		}
	})

	t.Run("fast_listwalk_runs_only_fast_wave2_plugins", func(t *testing.T) {
		t.Setenv(EnvMemoryMode, TierFastListWalk)
		r, img := fakeImageWithPlugins(t, wave2SyntheticDoc(), wave2CanonicalPlugins())
		a, err := Collect(context.Background(), r, img, nil)
		if err != nil {
			t.Fatal(err)
		}
		byLogical := map[string]PluginResult{}
		for _, pr := range a.Plugins {
			byLogical[pr.Logical] = pr
		}
		for _, logical := range wave2FastLogicals {
			pr, ok := byLogical[logical]
			if !ok {
				t.Errorf("TierFastListWalk missing fast Wave 2 plugin %q", logical)
				continue
			}
			if pr.Status != StatusOK || pr.Plugin != wantCanonical[logical] {
				t.Errorf("TierFastListWalk %s = {plugin:%q status:%s err:%q}, want %q ok",
					logical, pr.Plugin, pr.Status, pr.Error, wantCanonical[logical])
			}
		}
		for _, excluded := range wave2BoundedLogicals {
			if _, ok := byLogical[excluded]; ok {
				t.Errorf("TierFastListWalk must not run Wave 2 plugin %q", excluded)
			}
		}
		if !strings.Contains(a.Info["skipped_pool_scans"], "driverirp") || !strings.Contains(a.Info["skipped_pool_scans"], "timers") {
			t.Errorf("TierFastListWalk skipped_pool_scans = %q, want driverirp and timers included", a.Info["skipped_pool_scans"])
		}
	})
}

func TestCollect_Wave2LegacyFallbackNames(t *testing.T) {
	t.Setenv(EnvMemoryMode, TierFull)
	t.Setenv(EnvYARARules, "")
	t.Setenv(EnvYARARulesDir, "")

	legacyFallbacks := map[string]string{
		"orphan_kernel_threads": "windows.orphan_kernel_threads.Threads",
		"direct_system_calls":   "windows.direct_system_calls.DirectSystemCalls",
		"indirect_system_calls": "windows.indirect_system_calls.IndirectSystemCalls",
		"unhooked_system_calls": "windows.unhooked_system_calls.UnhookedSystemCalls",
		"etwpatch":              "windows.malware.etwpatch.ETWPatch",
		"skeleton_key_check":    "windows.skeleton_key_check.Skeleton_Key_Check",
	}

	plugins := []string{
		"windows.info.Info", "windows.pslist.PsList", "windows.psscan.PsScan", "windows.cmdline.CmdLine",
		"windows.netscan.NetScan", "windows.malware.malfind.Malfind", "windows.svcscan.SvcScan",
		"windows.cmdscan.CmdScan", "windows.consoles.Consoles", "windows.filescan.FileScan", "windows.dumpfiles.DumpFiles",
		"windows.malware.psxview.PsXView", "windows.malware.hollowprocesses.HollowProcesses",
		"windows.malware.processghosting.ProcessGhosting", "windows.malware.pebmasquerade.PebMasquerade",
		"windows.malware.ldrmodules.LdrModules", "windows.malware.suspicious_threads.SuspiciousThreads",
		"windows.malware.svcdiff.SvcDiff", "windows.malware.drivermodule.DriverModule",
		"windows.netstat.NetStat", "windows.sessions.Sessions", "windows.getsids.GetSIDs",
		"windows.privileges.Privs", "windows.dlllist.DllList", "windows.registry.userassist.UserAssist",
		"windows.registry.scheduled_tasks.ScheduledTasks", "windows.shimcachemem.ShimcacheMem",
		"windows.registry.amcache.Amcache", "windows.registry.hivelist.HiveList",
	}
	doc := allPluginsDoc()
	for _, fallback := range legacyFallbacks {
		plugins = append(plugins, fallback)
		doc[fallback] = rows(map[string]any{"PID": 4100, "Synthetic": true})
	}

	r, img := fakeImageWithPlugins(t, doc, plugins)
	a, err := Collect(context.Background(), r, img, nil)
	if err != nil {
		t.Fatal(err)
	}
	byLogical := map[string]PluginResult{}
	for _, pr := range a.Plugins {
		byLogical[pr.Logical] = pr
	}
	for logical, wantFallback := range legacyFallbacks {
		pr, ok := byLogical[logical]
		if !ok {
			t.Errorf("fallback Wave 2 plugin %q missing", logical)
			continue
		}
		if pr.Status != StatusOK || pr.Plugin != wantFallback || len(pr.Rows) != 1 {
			t.Errorf("%s = {plugin:%q status:%s rows:%d err:%q}, want %q ok rows=1",
				logical, pr.Plugin, pr.Status, len(pr.Rows), pr.Error, wantFallback)
		}
	}
}
