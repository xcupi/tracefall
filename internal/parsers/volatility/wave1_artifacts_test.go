package volatility

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"tracefall/internal/memory"
	"tracefall/internal/model"
)

func TestParse_Wave1EnvarsFilteringAndSecretRedaction(t *testing.T) {
	a := withPlugins(ok("envars", "windows.envars.Envars",
		// Routine OS noise — must be filtered out.
		row{"PID": 600.0, "Process": "svchost.exe", "Block": 1.0e12, "Variable": "OS", "Value": "Windows_NT"},
		row{"PID": 600.0, "Process": "svchost.exe", "Block": 1.0e12, "Variable": "COMPUTERNAME", "Value": "WORKSTATION01"},
		row{"PID": 600.0, "Process": "svchost.exe", "Block": 1.0e12, "Variable": "NUMBER_OF_PROCESSORS", "Value": "8"},
		row{"PID": 600.0, "Process": "svchost.exe", "Block": 1.0e12, "Variable": "SystemRoot", "Value": `C:\Windows`},
		// Invalid rows — must be skipped.
		row{"PID": -1.0, "Process": "bad.exe", "Block": 1.0e12, "Variable": "COR_PROFILER", "Value": "{11111111-1111-1111-1111-111111111111}"},
		row{"PID": 600.0, "Process": "svchost.exe", "Block": 1.0e12, "Variable": "   ", "Value": "ignored"},
		// Security-relevant exact matches.
		row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "COR_PROFILER", "Value": "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "cor_enable_profiling", "Value": "1"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "DOTNET_STARTUP_HOOKS", "Value": `C:\Users\Public\hook.dll`},
		row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "COMSPEC", "Value": `C:\Windows\System32\cmd.exe`},
		// Value-based forensic match (temp path / URL).
		row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "CUSTOM_STAGE", "Value": `C:\Users\alice\AppData\Local\Temp\stage.bin`},
		row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "C2_ENDPOINT", "Value": "https://cdn.example.com/beacon"},
		// Proxy with embedded credentials — must be redacted via cmdsem.Redact.
		row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "HTTP_PROXY", "Value": "http://svcuser:SuperSecretProxy99@proxy.example.com:8080"},
		// Secret-named variables — value MUST become [REDACTED] with secret_redacted="true".
		row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "DB_PASSWORD", "Value": "hunter2-synthetic-pass"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "API_SECRET_KEY", "Value": "sk-synthetic-secret-value"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "AUTH_TOKEN", "Value": "tok-synthetic-bearer-999"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "APP_CRED", "Value": "cred-synthetic-value"},
	))

	res, err := New().Parse(writeAnalysis(t, a))
	if err != nil {
		t.Fatal(err)
	}
	evs := only(res.Events, model.EventMemoryProcessEnv)
	if len(evs) != 11 {
		t.Fatalf("got %d envars events, want 11: %+v", len(evs), evs)
	}

	byName := map[string]model.Event{}
	for _, e := range evs {
		byName[e.Extra["env_name"]] = e
		if e.ArtifactType != model.ArtifactMemoryAnalysis || e.Parser != parserName {
			t.Errorf("%s: artifact=%q parser=%q", e.Extra["env_name"], e.ArtifactType, e.Parser)
		}
		if e.Extra["memory_source"] != "windows.envars" {
			t.Errorf("%s: memory_source=%q", e.Extra["env_name"], e.Extra["memory_source"])
		}
		if e.Extra["pid"] != "4242" || e.PID != 4242 {
			t.Errorf("%s: pid=%d extra_pid=%q", e.Extra["env_name"], e.PID, e.Extra["pid"])
		}
		if e.Extra["evidence_kind"] != "memory" || e.Extra["claim_note"] == "" {
			t.Errorf("%s: missing memory contract extras: %+v", e.Extra["env_name"], e.Extra)
		}
	}

	for _, noise := range []string{"OS", "COMPUTERNAME", "NUMBER_OF_PROCESSORS", "SystemRoot"} {
		if _, found := byName[noise]; found {
			t.Errorf("routine OS env var %q should have been filtered out", noise)
		}
	}

	for _, secretName := range []string{"DB_PASSWORD", "API_SECRET_KEY", "AUTH_TOKEN", "APP_CRED"} {
		e, ok := byName[secretName]
		if !ok {
			t.Fatalf("secret env var %q was not emitted", secretName)
		}
		if e.Extra["env_value"] != "[REDACTED]" {
			t.Errorf("%s: env_value = %q, want [REDACTED]", secretName, e.Extra["env_value"])
		}
		if e.Extra["secret_redacted"] != "true" {
			t.Errorf("%s: secret_redacted = %q, want true", secretName, e.Extra["secret_redacted"])
		}
	}

	proxyEv := byName["HTTP_PROXY"]
	if strings.Contains(proxyEv.Extra["env_value"], "SuperSecretProxy99") {
		t.Errorf("HTTP_PROXY password was not redacted: %q", proxyEv.Extra["env_value"])
	}
	if proxyEv.Extra["secret_redacted"] != "true" {
		t.Errorf("HTTP_PROXY secret_redacted = %q, want true", proxyEv.Extra["secret_redacted"])
	}

	// Verify raw evidence rows also do not leak redacted secrets.
	for _, raw := range res.Raw {
		for _, leaked := range []string{"hunter2-synthetic-pass", "sk-synthetic-secret-value", "tok-synthetic-bearer-999", "cred-synthetic-value", "SuperSecretProxy99"} {
			if strings.Contains(raw.Raw, leaked) {
				t.Errorf("raw evidence %q leaked secret %q", raw.SourceReference, leaked)
			}
		}
	}
}

func TestParse_Wave1HandlesHighSignalFiltering(t *testing.T) {
	a := withPlugins(ok("handles", "windows.handles.Handles",
		// Noise handles — must be filtered out.
		row{"PID": 600.0, "Process": "svchost.exe", "Offset": 1.0e9, "HandleValue": 4.0, "Type": "Key", "GrantedAccess": 0x20019, "Name": `\REGISTRY\MACHINE\SYSTEM`},
		row{"PID": 600.0, "Process": "svchost.exe", "Offset": 1.1e9, "HandleValue": 8.0, "Type": "Event", "GrantedAccess": 0x1f0003, "Name": ""},
		row{"PID": 600.0, "Process": "svchost.exe", "Offset": 1.2e9, "HandleValue": 12.0, "Type": "Mutant", "GrantedAccess": 0x1f0001, "Name": ""},
		row{"PID": 600.0, "Process": "svchost.exe", "Offset": 1.3e9, "HandleValue": 16.0, "Type": "Mutant", "GrantedAccess": 0x1f0001, "Name": "-"},
		row{"PID": 600.0, "Process": "svchost.exe", "Offset": 1.4e9, "HandleValue": 20.0, "Type": "Process", "GrantedAccess": 0x101000, "Name": ""},
		row{"PID": 600.0, "Process": "svchost.exe", "Offset": 1.5e9, "HandleValue": 24.0, "Type": "File", "GrantedAccess": 0x120089, "Name": `\Device\HarddiskVolume2\Windows\System32\ntdll.dll`},
		row{"PID": 600.0, "Process": "svchost.exe", "Offset": 1.6e9, "HandleValue": 28.0, "Type": "File", "GrantedAccess": 0x120089, "Name": `\Device\HarddiskVolume2\Windows\Fonts\segoeui.ttf`},
		// High-signal handles — must be kept.
		row{"PID": 4242.0, "Process": "powershell.exe", "Offset": 2.0e9, "HandleValue": 0x120, "Type": "Process", "GrantedAccess": 0x1fffff, "Name": "lsass.exe Pid 672"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Offset": 2.1e9, "HandleValue": 0x124, "Type": "Process", "GrantedAccess": 0x1410, "Name": ""},
		row{"PID": 4242.0, "Process": "powershell.exe", "Offset": 2.2e9, "HandleValue": 0x128, "Type": "Mutant", "GrantedAccess": 0x1f0001, "Name": `\Sessions\1\BaseNamedObjects\Global\SyntheticLock01`},
		row{"PID": 4242.0, "Process": "powershell.exe", "Offset": 2.3e9, "HandleValue": 0x12c, "Type": "File", "GrantedAccess": 0x12019f, "Name": `\Device\NamedPipe\msagent_synthetic_42`},
		row{"PID": 4242.0, "Process": "powershell.exe", "Offset": 2.4e9, "HandleValue": 0x130, "Type": "File", "GrantedAccess": 0x12019f, "Name": `\Device\HarddiskVolume2\Windows\Temp\lsass.dmp`},
		row{"PID": 4242.0, "Process": "powershell.exe", "Offset": 2.5e9, "HandleValue": 0x134, "Type": "File", "GrantedAccess": 0x120089, "Name": `\Device\HarddiskVolume2\Users\Public\loader.dll`},
	))

	evs := only(parseAll(t, a), model.EventMemoryHandle)
	if len(evs) != 6 {
		t.Fatalf("got %d handle events, want 6: %+v", len(evs), evs)
	}

	var sawLsass, sawUnnamedHighProc, sawMutant, sawPipe, sawDmp, sawLoader bool
	for _, e := range evs {
		if e.Extra["memory_source"] != "windows.handles" {
			t.Errorf("memory_source = %q", e.Extra["memory_source"])
		}
		if e.Extra["pid"] != "4242" || e.ProcessName != "powershell.exe" {
			t.Errorf("unexpected process metadata: %+v", e)
		}
		switch {
		case e.Extra["handle_type"] == "Process" && strings.Contains(e.Extra["handle_name"], "lsass.exe"):
			sawLsass = true
			if e.Extra["granted_access"] != "0x1fffff" || e.FilePath != "" {
				t.Errorf("lsass handle = %+v", e)
			}
		case e.Extra["handle_type"] == "Process" && e.Extra["handle_name"] == "":
			sawUnnamedHighProc = true
			if e.Extra["granted_access"] != "0x1410" {
				t.Errorf("unnamed high proc handle = %+v", e)
			}
		case e.Extra["handle_type"] == "Mutant":
			sawMutant = true
			if !strings.Contains(e.Extra["handle_name"], "SyntheticLock01") || e.FilePath != "" {
				t.Errorf("mutant handle = %+v", e)
			}
		case e.Extra["handle_type"] == "File" && strings.Contains(e.Extra["handle_name"], "NamedPipe"):
			sawPipe = true
			if e.FilePath != `\Device\NamedPipe\msagent_synthetic_42` {
				t.Errorf("named pipe FilePath = %q", e.FilePath)
			}
		case e.Extra["handle_type"] == "File" && strings.HasSuffix(e.FilePath, "lsass.dmp"):
			sawDmp = true
		case e.Extra["handle_type"] == "File" && strings.HasSuffix(e.FilePath, "loader.dll"):
			sawLoader = true
		}
	}
	if !sawLsass || !sawUnnamedHighProc || !sawMutant || !sawPipe || !sawDmp || !sawLoader {
		t.Errorf("missing expected handles: lsass=%v unnamedProc=%v mutant=%v pipe=%v dmp=%v loader=%v",
			sawLsass, sawUnnamedHighProc, sawMutant, sawPipe, sawDmp, sawLoader)
	}
}

func TestParse_Wave1MutantScanSkipsEmptyNames(t *testing.T) {
	a := withPlugins(ok("mutantscan", "windows.mutantscan.MutantScan",
		row{"Offset": 3.0e9, "Name": ""},
		row{"Offset": 3.1e9, "Name": "   \t  "},
		row{"Offset": 3.2e9, "Name": nil},
		row{"Offset": 3.3e9, "Name": "N/A"},
		row{"Offset": 3.4e9, "Name": "Global\\SyntheticBeaconMutex01"},
		row{"Offset": 3.5e9, "Name": "BaseNamedObjects\\AppSingleInstance"},
	))

	evs := only(parseAll(t, a), model.EventMemoryMutant)
	if len(evs) != 2 {
		t.Fatalf("got %d mutant events, want 2: %+v", len(evs), evs)
	}
	if evs[0].Extra["mutant_name"] != `Global\SyntheticBeaconMutex01` {
		t.Errorf("mutant_name = %q", evs[0].Extra["mutant_name"])
	}
	if evs[0].Extra["offset"] == "" || evs[0].Extra["memory_source"] != "windows.mutantscan" {
		t.Errorf("mutant extras = %+v", evs[0].Extra)
	}
	if !strings.Contains(evs[0].SourceReference, "windows.mutantscan.MutantScan") {
		t.Errorf("SourceReference = %q", evs[0].SourceReference)
	}
}

func TestParse_Wave1CrashInfoFieldVariations(t *testing.T) {
	a := withPlugins(ok("crashinfo", "windows.crashinfo.Crashinfo",
		// Canonical Volatility field names.
		row{
			"DumpType":     "Full Dump",
			"BugCheckCode": 0x000000e2,
			"BugCheckP1":   0x0,
			"BugCheckP2":   0x0,
			"BugCheckP3":   0x0,
			"BugCheckP4":   0x0,
			"SystemTime":   "2026-02-01T09:29:55+00:00",
			"MajorVersion": 15.0,
			"MinorVersion": 19041.0,
			"Comment":      "Live acquisition forced crash",
		},
		// Spaced / alternate Volatility field names, no SystemTime (falls back to snapshot).
		row{
			"Dump Type":          "Bitmap Dump",
			"Bugcheck code":      "0xdeaddead",
			"BugCheckParameter1": "0x1111",
			"BugCheckParameter2": "0x2222",
			"BugCheckParameter3": "0x3333",
			"BugCheckParameter4": "0x4444",
			"Major Version":      "15",
			"Minor Version":      "22621",
		},
		// Empty row — must be skipped.
		row{},
	))

	evs := only(parseAll(t, a), model.EventMemoryCrashMetadata)
	if len(evs) != 2 {
		t.Fatalf("got %d crashinfo events, want 2: %+v", len(evs), evs)
	}

	first := evs[0]
	if first.Extra["dump_type"] != "Full Dump" || first.Extra["bugcheck_code"] != "0xe2" ||
		first.Extra["major_version"] != "15" || first.Extra["minor_version"] != "19041" ||
		first.Extra["memory_source"] != "windows.crashinfo" ||
		first.Extra["comment"] != "Live acquisition forced crash" {
		t.Errorf("first crashinfo extras = %+v", first.Extra)
	}
	wantTS := time.Date(2026, 2, 1, 9, 29, 55, 0, time.UTC)
	if !first.Timestamp.Equal(wantTS) || first.Extra["timestamp_basis"] != "crashdump_system_time" {
		t.Errorf("first crashinfo timestamp = %s basis = %q", first.Timestamp, first.Extra["timestamp_basis"])
	}

	second := evs[1]
	if second.Extra["dump_type"] != "Bitmap Dump" || second.Extra["bugcheck_code"] != "0xdeaddead" ||
		second.Extra["bugcheck_p1"] != "0x1111" || second.Extra["bugcheck_p4"] != "0x4444" ||
		second.Extra["major_version"] != "15" || second.Extra["minor_version"] != "22621" {
		t.Errorf("second crashinfo extras = %+v", second.Extra)
	}
	if second.Extra["timestamp_basis"] != "memory_snapshot" {
		t.Errorf("second crashinfo basis = %q, want memory_snapshot", second.Extra["timestamp_basis"])
	}
}

func TestParse_Wave1VadYaraScanAndYaraScan(t *testing.T) {
	a := withPlugins(
		ok("vadyarascan", "windows.vadyarascan.VadYaraScan",
			row{
				"PID":       4242.0,
				"Process":   "powershell.exe",
				"Offset":    0x7ff700010000,
				"Rule":      "Synthetic_Beacon_Config",
				"Component": "$c2_url",
				"Value":     "https://operator:TopSecretYaraPass@203.0.113.42/gate",
			},
			// Missing rule — must be skipped.
			row{"PID": 4242.0, "Process": "powershell.exe", "Offset": 0x1000, "Rule": "", "Component": "$x", "Value": "abc"},
			// Invalid PID — must be skipped.
			row{"PID": -5.0, "Process": "bad.exe", "Offset": 0x1000, "Rule": "BadPidRule", "Component": "$x", "Value": "abc"},
		),
		ok("yarascan", "windows.yarascan.YaraScan",
			// Physical/kernel scan row without PID/Process, using Hexdump fallback.
			row{
				"Offset":    0x1a2b3c00,
				"Rule":      "Synthetic_Kernel_Marker",
				"Component": "$sig1",
				"Hexdump":   "4d 5a 90 00 03 00 00 00",
			},
		),
	)

	res, err := New().Parse(writeAnalysis(t, a))
	if err != nil {
		t.Fatal(err)
	}
	evs := only(res.Events, model.EventMemoryYaraMatch)
	if len(evs) != 2 {
		t.Fatalf("got %d yara events, want 2: %+v", len(evs), evs)
	}

	vad := evs[0]
	if vad.PID != 4242 || vad.ProcessName != "powershell.exe" ||
		vad.Extra["pid"] != "4242" || vad.Extra["yara_rule"] != "Synthetic_Beacon_Config" ||
		vad.Extra["yara_component"] != "$c2_url" || vad.Extra["memory_source"] != "windows.vadyarascan" {
		t.Errorf("vadyarascan event = %+v", vad)
	}
	if strings.Contains(vad.Extra["match_snippet"], "TopSecretYaraPass") {
		t.Errorf("yara match_snippet leaked password: %q", vad.Extra["match_snippet"])
	}
	for _, raw := range res.Raw {
		if strings.Contains(raw.Raw, "TopSecretYaraPass") {
			t.Errorf("yara raw evidence leaked password: %s", raw.SourceReference)
		}
	}

	phys := evs[1]
	if phys.PID != 0 || phys.Extra["yara_rule"] != "Synthetic_Kernel_Marker" ||
		phys.Extra["match_snippet"] != "4d 5a 90 00 03 00 00 00" ||
		phys.Extra["memory_source"] != "windows.yarascan" {
		t.Errorf("yarascan event = %+v", phys)
	}
}

func TestParse_Wave1DeterminismAndNoSnapshotAccounting(t *testing.T) {
	a := withPlugins(
		ok("envars", "windows.envars.Envars",
			row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "COR_PROFILER", "Value": "{11111111-2222-3333-4444-555555555555}"},
			row{"PID": 4242.0, "Process": "powershell.exe", "Block": 2.0e12, "Variable": "API_TOKEN", "Value": "secret-tok-123"},
		),
		ok("handles", "windows.handles.Handles",
			row{"PID": 4242.0, "Process": "powershell.exe", "Offset": 2.0e9, "HandleValue": 0x120, "Type": "File", "GrantedAccess": 0x12019f, "Name": `\Device\NamedPipe\pipe_test`},
		),
		ok("mutantscan", "windows.mutantscan.MutantScan",
			row{"Offset": 3.0e9, "Name": `Global\TestMutex`},
		),
		ok("crashinfo", "windows.crashinfo.Crashinfo",
			row{"Dump Type": "Full Dump", "Bugcheck code": "0x000000e2", "Major Version": 15.0, "Minor Version": 19041.0},
		),
		ok("vadyarascan", "windows.vadyarascan.VadYaraScan",
			row{"PID": 4242.0, "Process": "powershell.exe", "Offset": 0x7ff700010000, "Rule": "RuleA", "Component": "$s", "Value": "http://198.51.100.10/a"},
		),
	)

	path := writeAnalysis(t, a)
	r1, err := New().Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := New().Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r1.Events, r2.Events) {
		t.Fatal("parsing the same Wave 1 analysis twice was not deterministic")
	}
	if !reflect.DeepEqual(r1.Raw, r2.Raw) {
		t.Fatal("raw evidence across two runs was not deterministic")
	}

	// Without a readable snapshot time, none of the snapshot-bound Wave 1 events
	// should emit and artifactRowCount must account for them.
	noSnap := memory.Analysis{
		Schema:  memory.AnalysisSchema,
		Info:    map[string]string{},
		Plugins: a.Plugins,
	}
	evsNoSnap := parseAll(t, noSnap)
	for _, et := range []string{
		model.EventMemoryProcessEnv,
		model.EventMemoryHandle,
		model.EventMemoryMutant,
		model.EventMemoryCrashMetadata,
		model.EventMemoryYaraMatch,
	} {
		if got := only(evsNoSnap, et); len(got) != 0 {
			t.Errorf("without SystemTime, %s emitted %d events, want 0", et, len(got))
		}
	}
}
