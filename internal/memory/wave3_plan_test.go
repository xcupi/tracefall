package memory

import (
	"context"
	"strings"
	"testing"
)

func TestCredAuditEnabled(t *testing.T) {
	cases := []struct {
		val  string
		want bool
	}{
		{"", false},
		{"0", false},
		{"false", false},
		{"FALSE", false},
		{"no", false},
		{"off", false},
		{"2", false},
		{"enabled", false},
		{"1", true},
		{" 1 ", true},
		{"true", true},
		{"TRUE", true},
		{"Yes", true},
		{"on", true},
		{" ON ", true},
	}
	for _, tc := range cases {
		t.Run("val="+tc.val, func(t *testing.T) {
			t.Setenv(EnvMemoryCredAudit, tc.val)
			if got := CredAuditEnabled(); got != tc.want {
				t.Fatalf("CredAuditEnabled() with %s=%q = %v, want %v", EnvMemoryCredAudit, tc.val, got, tc.want)
			}
		})
	}
}

func TestWave3WindowsPlugins_SpecsAndOptional(t *testing.T) {
	wantCandidates := map[string][]string{
		"certificates": {"windows.registry.certificates.Certificates"},
		"mftscan":      {"windows.mftscan.MFTScan"},
		"mftscan_ads":  {"windows.mftscan.ADS"},
		"hashdump":     {"windows.registry.hashdump.Hashdump", "windows.hashdump.Hashdump"},
		"cachedump":    {"windows.registry.cachedump.Cachedump", "windows.cachedump.Cachedump"},
	}

	if len(wave3WindowsPlugins) != len(wantCandidates) {
		t.Fatalf("len(wave3WindowsPlugins) = %d, want %d", len(wave3WindowsPlugins), len(wantCandidates))
	}

	for _, sp := range wave3WindowsPlugins {
		if !sp.optional {
			t.Errorf("wave3WindowsPlugins[%q].optional = false, want true", sp.logical)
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
			t.Errorf("unexpected Wave 3 plugin %q", sp.logical)
			continue
		}
		if strings.Join(reg.candidates, ",") != strings.Join(want, ",") {
			t.Errorf("%s candidates = %v, want %v", sp.logical, reg.candidates, want)
		}
	}
}

func TestWave3PlanForTier_PlacementAndCredAuditOptIn(t *testing.T) {
	t.Setenv(EnvYARARules, "")
	t.Setenv(EnvYARARulesDir, "")

	indexOf := func(specs []pluginSpec, logical string) int {
		for i, sp := range specs {
			if sp.logical == logical {
				return i
			}
		}
		return -1
	}

	assertNoDuplicates := func(t *testing.T, label string, specs []pluginSpec) {
		t.Helper()
		seen := map[string]bool{}
		for _, sp := range specs {
			if seen[sp.logical] {
				t.Errorf("%s contains duplicate plugin %q", label, sp.logical)
			}
			seen[sp.logical] = true
		}
	}

	t.Run("default_cred_audit_off", func(t *testing.T) {
		t.Setenv(EnvMemoryCredAudit, "")

		// TierFull: includes certificates, mftscan, mftscan_ads; excludes hashdump/cachedump.
		fullPlan := WindowsPlanForTier(TierFull)
		assertNoDuplicates(t, "TierFull/off", fullPlan)
		for _, want := range []string{"certificates", "mftscan", "mftscan_ads"} {
			idx := indexOf(fullPlan, want)
			if idx < 0 {
				t.Errorf("TierFull missing %q", want)
			} else if !fullPlan[idx].optional {
				t.Errorf("TierFull %q must be optional", want)
			}
		}
		for _, excluded := range []string{"hashdump", "cachedump"} {
			if indexOf(fullPlan, excluded) >= 0 {
				t.Errorf("TierFull must NOT include %q when %s is unset", excluded, EnvMemoryCredAudit)
			}
		}
		if skipped := SkippedPoolScansForTier(TierFull); len(skipped) != 0 {
			t.Errorf("TierFull skipped = %v, want nil/empty", skipped)
		}

		// TierHybrid: includes certificates before psscan; skips mftscan/mftscan_ads; excludes hashdump/cachedump.
		hybridPlan := WindowsPlanForTier(TierHybrid)
		assertNoDuplicates(t, "TierHybrid/off", hybridPlan)
		certIdx := indexOf(hybridPlan, "certificates")
		psscanIdx := indexOf(hybridPlan, "psscan")
		if certIdx < 0 || psscanIdx < 0 || certIdx >= psscanIdx {
			t.Errorf("TierHybrid expected certificates (%d) in fast registry context before psscan (%d)", certIdx, psscanIdx)
		}
		for _, excluded := range []string{"mftscan", "mftscan_ads", "hashdump", "cachedump"} {
			if indexOf(hybridPlan, excluded) >= 0 {
				t.Errorf("TierHybrid must exclude %q when cred audit is off", excluded)
			}
		}
		if got := strings.Join(SkippedPoolScansForTier(TierHybrid), ","); got != "filescan,mutantscan,mftscan,mftscan_ads" {
			t.Errorf("TierHybrid skipped = %q, want filescan,mutantscan,mftscan,mftscan_ads", got)
		}

		// TierFastListWalk: includes certificates; skips mftscan/mftscan_ads; excludes hashdump/cachedump.
		fastPlan := WindowsPlanForTier(TierFastListWalk)
		assertNoDuplicates(t, "TierFastListWalk/off", fastPlan)
		if indexOf(fastPlan, "certificates") < 0 {
			t.Errorf("TierFastListWalk missing certificates")
		}
		for _, excluded := range []string{"mftscan", "mftscan_ads", "hashdump", "cachedump"} {
			if indexOf(fastPlan, excluded) >= 0 {
				t.Errorf("TierFastListWalk must exclude %q when cred audit is off", excluded)
			}
		}
		fastSkipped := strings.Join(SkippedPoolScansForTier(TierFastListWalk), ",")
		if !strings.HasSuffix(fastSkipped, "driverirp,timers,mftscan,mftscan_ads") {
			t.Errorf("TierFastListWalk skipped = %q, expected mftscan,mftscan_ads appended after driverirp,timers", fastSkipped)
		}
	})

	t.Run("cred_audit_falsy_never_includes_cred_plugins", func(t *testing.T) {
		for _, falsy := range []string{"0", "false", "no", "off"} {
			t.Setenv(EnvMemoryCredAudit, falsy)
			for _, tier := range []string{TierFull, TierHybrid, TierFastListWalk} {
				p := WindowsPlanForTier(tier)
				for _, cred := range []string{"hashdump", "cachedump"} {
					if indexOf(p, cred) >= 0 {
						t.Errorf("tier=%s env=%q must not include %q", tier, falsy, cred)
					}
				}
			}
		}
	})

	t.Run("cred_audit_opt_in_enabled", func(t *testing.T) {
		t.Setenv(EnvMemoryCredAudit, "1")

		for _, tier := range []string{TierFull, TierHybrid, TierFastListWalk} {
			p := WindowsPlanForTier(tier)
			assertNoDuplicates(t, tier+"/on", p)
			for _, cred := range []string{"hashdump", "cachedump"} {
				idx := indexOf(p, cred)
				if idx < 0 {
					t.Errorf("tier=%s missing opt-in plugin %q when %s=1", tier, cred, EnvMemoryCredAudit)
				} else if !p[idx].optional {
					t.Errorf("tier=%s plugin %q must be optional", tier, cred)
				}
			}
		}

		// Verify Hybrid still places hashdump/cachedump before pool scans and still excludes mftscan/mftscan_ads.
		hybridPlan := WindowsPlanForTier(TierHybrid)
		psscanIdx := indexOf(hybridPlan, "psscan")
		if indexOf(hybridPlan, "hashdump") >= psscanIdx || indexOf(hybridPlan, "cachedump") >= psscanIdx {
			t.Errorf("TierHybrid cred audit plugins should run in fast registry context before psscan")
		}
		if indexOf(hybridPlan, "mftscan") >= 0 || indexOf(hybridPlan, "mftscan_ads") >= 0 {
			t.Errorf("TierHybrid must still exclude mftscan/mftscan_ads even with cred audit enabled")
		}
		// Verify FastListWalk still excludes mftscan/mftscan_ads.
		fastPlan := WindowsPlanForTier(TierFastListWalk)
		if indexOf(fastPlan, "mftscan") >= 0 || indexOf(fastPlan, "mftscan_ads") >= 0 {
			t.Errorf("TierFastListWalk must still exclude mftscan/mftscan_ads even with cred audit enabled")
		}
	})
}

func wave3CanonicalPlugins() []string {
	return append(wave2CanonicalPlugins(),
		"windows.registry.certificates.Certificates",
		"windows.mftscan.MFTScan",
		"windows.mftscan.ADS",
		"windows.registry.hashdump.Hashdump",
		"windows.hashdump.Hashdump",
		"windows.registry.cachedump.Cachedump",
		"windows.cachedump.Cachedump",
	)
}

func wave3SyntheticDoc() map[string]any {
	doc := wave2SyntheticDoc()
	doc["windows.registry.certificates.Certificates"] = rows(map[string]any{
		"Certificate path":    `\Software\Microsoft\SystemCertificates\Root\Certificates\0011223344`,
		"Certificate section": "Root",
		"Certificate ID":      "SYNTH-ROOT-CA-01",
		"Certificate name":    "Synthetic Lab Root CA",
	})
	doc["windows.mftscan.MFTScan"] = rows(map[string]any{
		"Offset":        uint64(0x100000),
		"Record Number": 42,
		"Record Type":   "FILE",
		"Filename":      `C:\Temp\synth_artifact.txt`,
	})
	doc["windows.mftscan.ADS"] = rows(map[string]any{
		"Offset":        uint64(0x100400),
		"Record Number": 42,
		"Filename":      `C:\Temp\synth_artifact.txt`,
		"Stream Name":   "Zone.Identifier",
	})
	doc["windows.registry.hashdump.Hashdump"] = rows(map[string]any{
		"User":   "synth_user",
		"rid":    1001,
		"lmhash": "aad3b435b51404eeaad3b435b51404ee",
		"nthash": "31d6cfe0d16ae931b73c59d7e0c089c0",
	})
	doc["windows.registry.cachedump.Cachedump"] = rows(map[string]any{
		"Username": "synth_domain_user",
		"Domain":   "SYNTH.EXAMPLE",
		"Hash":     "00112233445566778899aabbccddeeff",
	})
	return doc
}

func TestCollect_Wave3GracefulOmissionWhenAbsentFromVolHelp(t *testing.T) {
	t.Setenv(EnvYARARules, "")
	t.Setenv(EnvYARARulesDir, "")
	t.Setenv(EnvMemoryCredAudit, "1")

	wave3Logicals := []string{"certificates", "mftscan", "mftscan_ads", "hashdump", "cachedump"}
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
			for _, logical := range wave3Logicals {
				if _, exists := byLogical[logical]; exists {
					t.Errorf("%s: optional Wave 3 plugin %q should be omitted when absent from vol -h", tier, logical)
				}
			}
		})
	}
}

func TestCollect_Wave3ExecutionAndCredAuditGate(t *testing.T) {
	t.Setenv(EnvYARARules, "")
	t.Setenv(EnvYARARulesDir, "")

	t.Run("full_default_no_cred_audit", func(t *testing.T) {
		t.Setenv(EnvMemoryMode, TierFull)
		t.Setenv(EnvMemoryCredAudit, "")

		r, img := fakeImageWithPlugins(t, wave3SyntheticDoc(), wave3CanonicalPlugins())
		a, err := Collect(context.Background(), r, img, nil)
		if err != nil {
			t.Fatal(err)
		}
		byLogical := map[string]PluginResult{}
		for _, pr := range a.Plugins {
			byLogical[pr.Logical] = pr
		}
		for logical, wantPlugin := range map[string]string{
			"certificates": "windows.registry.certificates.Certificates",
			"mftscan":      "windows.mftscan.MFTScan",
			"mftscan_ads":  "windows.mftscan.ADS",
		} {
			pr, ok := byLogical[logical]
			if !ok || pr.Status != StatusOK || pr.Plugin != wantPlugin || len(pr.Rows) != 1 {
				t.Errorf("TierFull %s = %+v (ok=%v), want %q ok rows=1", logical, pr, ok, wantPlugin)
			}
		}
		for _, cred := range []string{"hashdump", "cachedump"} {
			if _, ok := byLogical[cred]; ok {
				t.Errorf("TierFull must NOT run %q when %s is unset", cred, EnvMemoryCredAudit)
			}
		}
	})

	t.Run("hybrid_skips_mftscan_runs_certificates", func(t *testing.T) {
		t.Setenv(EnvMemoryMode, TierHybrid)
		t.Setenv(EnvMemoryCredAudit, "")

		r, img := fakeImageWithPlugins(t, wave3SyntheticDoc(), wave3CanonicalPlugins())
		a, err := Collect(context.Background(), r, img, nil)
		if err != nil {
			t.Fatal(err)
		}
		byLogical := map[string]PluginResult{}
		for _, pr := range a.Plugins {
			byLogical[pr.Logical] = pr
		}
		if pr, ok := byLogical["certificates"]; !ok || pr.Status != StatusOK {
			t.Errorf("TierHybrid expected certificates ok, got ok=%v pr=%+v", ok, pr)
		}
		for _, excluded := range []string{"mftscan", "mftscan_ads", "hashdump", "cachedump"} {
			if _, ok := byLogical[excluded]; ok {
				t.Errorf("TierHybrid must not run %q", excluded)
			}
		}
	})

	t.Run("fast_listwalk_with_cred_audit_enabled", func(t *testing.T) {
		t.Setenv(EnvMemoryMode, TierFastListWalk)
		t.Setenv(EnvMemoryCredAudit, "1")

		r, img := fakeImageWithPlugins(t, wave3SyntheticDoc(), wave3CanonicalPlugins())
		a, err := Collect(context.Background(), r, img, nil)
		if err != nil {
			t.Fatal(err)
		}
		byLogical := map[string]PluginResult{}
		for _, pr := range a.Plugins {
			byLogical[pr.Logical] = pr
		}
		for logical, wantPlugin := range map[string]string{
			"certificates": "windows.registry.certificates.Certificates",
			"hashdump":     "windows.registry.hashdump.Hashdump",
			"cachedump":    "windows.registry.cachedump.Cachedump",
		} {
			pr, ok := byLogical[logical]
			if !ok || pr.Status != StatusOK || pr.Plugin != wantPlugin || len(pr.Rows) != 1 {
				t.Errorf("TierFastListWalk %s = %+v (ok=%v), want %q ok rows=1", logical, pr, ok, wantPlugin)
			}
		}
		for _, excluded := range []string{"mftscan", "mftscan_ads"} {
			if _, ok := byLogical[excluded]; ok {
				t.Errorf("TierFastListWalk must not run %q", excluded)
			}
		}
	})

	t.Run("legacy_hashdump_and_cachedump_fallback", func(t *testing.T) {
		t.Setenv(EnvMemoryMode, TierFastListWalk)
		t.Setenv(EnvMemoryCredAudit, "true")

		legacyPlugins := []string{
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
			"windows.hashdump.Hashdump",
			"windows.cachedump.Cachedump",
		}
		doc := allPluginsDoc()
		doc["windows.hashdump.Hashdump"] = rows(map[string]any{"User": "synth_legacy", "rid": 1002})
		doc["windows.cachedump.Cachedump"] = rows(map[string]any{"Username": "synth_legacy_dom", "Domain": "SYNTH.EXAMPLE"})

		r, img := fakeImageWithPlugins(t, doc, legacyPlugins)
		a, err := Collect(context.Background(), r, img, nil)
		if err != nil {
			t.Fatal(err)
		}
		byLogical := map[string]PluginResult{}
		for _, pr := range a.Plugins {
			byLogical[pr.Logical] = pr
		}
		if pr, ok := byLogical["hashdump"]; !ok || pr.Status != StatusOK || pr.Plugin != "windows.hashdump.Hashdump" {
			t.Errorf("legacy hashdump = %+v (ok=%v)", pr, ok)
		}
		if pr, ok := byLogical["cachedump"]; !ok || pr.Status != StatusOK || pr.Plugin != "windows.cachedump.Cachedump" {
			t.Errorf("legacy cachedump = %+v (ok=%v)", pr, ok)
		}
	})
}
