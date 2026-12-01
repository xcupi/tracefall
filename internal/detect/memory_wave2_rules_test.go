package detect

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestLOLDriversCorpus_CoverageAndLookup(t *testing.T) {
	if len(loldriversCorpus) < 30 {
		t.Fatalf("loldriversCorpus has %d entries, want at least 30", len(loldriversCorpus))
	}

	positives := []string{
		`RTCore64.sys`,
		`\SystemRoot\System32\drivers\dbutil_2_3.sys`,
		`C:\Users\Public\iqvw64e.sys`,
		`/drivers/zam64.sys`,
		`\Driver\RTCore64`,
		`PROCExp152.SYS`,
		`aswArPot.sys`,
		`ThrottleStop.sys`,
		`echo_driver.sys`,
		`mhyprot2.sys`,
	}
	for _, p := range positives {
		entry, ok := lookupLOLDriver(p)
		if !ok {
			t.Errorf("lookupLOLDriver(%q) = false, want true", p)
			continue
		}
		if entry.Name == "" || entry.Vendor == "" || entry.Capability == "" {
			t.Errorf("incomplete corpus entry for %q: %+v", p, entry)
		}
	}

	negatives := []string{
		"",
		"ntoskrnl.exe",
		`\SystemRoot\System32\drivers\wdfilter.sys`,
		`C:\Windows\System32\drivers\csagent.sys`,
		"rtcore64.dll",
	}
	for _, n := range negatives {
		if entry, ok := lookupLOLDriver(n); ok {
			t.Errorf("lookupLOLDriver(%q) = %+v, want false", n, entry)
		}
	}
}

func TestMemoryBYOVDVulnerableDriver(t *testing.T) {
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	rule := memoryBYOVDVulnerableDriver{}

	events := []model.Event{
		// Loaded BYOVD -> CRITICAL
		{
			ID: "m1", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelModule,
			Extra: map[string]string{
				"module_state":  "loaded",
				"driver_name":   "RTCore64.sys",
				"full_dll_name": `\SystemRoot\System32\drivers\RTCore64.sys`,
				"base":          "0xfffff80344000000",
				"size":          "0x9000",
			},
		},
		// Module-less BYOVD -> CRITICAL
		{
			ID: "m2", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base.Add(time.Minute), ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: memoryEventDriverNoModule,
			Extra: map[string]string{
				"driver_name": `\Driver\dbutil_2_3`,
			},
		},
		// Unloaded BYOVD -> HIGH
		{
			ID: "m3", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV02.example.com",
			Timestamp: base.Add(2 * time.Minute), ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelModule,
			Extra: map[string]string{
				"module_state":  "unloaded",
				"driver_name":   "zam64.sys",
				"full_dll_name": `\??\C:\Windows\Temp\zam64.sys`,
			},
		},
		// Benign drivers -> 0 findings
		{
			ID: "m4", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelModule,
			Extra: map[string]string{
				"module_state":  "loaded",
				"driver_name":   "ntfs.sys",
				"full_dll_name": `\SystemRoot\System32\drivers\ntfs.sys`,
			},
		},
		{
			ID: "m5", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV02.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelModule,
			Extra: map[string]string{
				"module_state":  "unloaded",
				"driver_name":   "csagent.sys",
				"full_dll_name": `\SystemRoot\System32\drivers\CrowdStrike\csagent.sys`,
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}

	byTitle := map[string]model.Finding{}
	for _, f := range fs {
		byTitle[strings.ToLower(f.Title)] = f
	}
	var gotRTCore, gotDBUtil, gotZam bool
	for _, f := range fs {
		low := strings.ToLower(f.Title)
		switch {
		case strings.Contains(low, "rtcore64.sys"):
			gotRTCore = true
			if f.Severity != model.SeverityCritical {
				t.Errorf("loaded rtcore64 severity = %q, want critical", f.Severity)
			}
		case strings.Contains(low, "dbutil_2_3.sys"):
			gotDBUtil = true
			if f.Severity != model.SeverityCritical {
				t.Errorf("module-less dbutil severity = %q, want critical", f.Severity)
			}
		case strings.Contains(low, "zam64.sys"):
			gotZam = true
			if f.Severity != model.SeverityHigh {
				t.Errorf("unloaded zam64 severity = %q, want high", f.Severity)
			}
		}
	}
	if !gotRTCore || !gotDBUtil || !gotZam {
		t.Fatalf("missing expected BYOVD findings: rtcore=%v dbutil=%v zam=%v", gotRTCore, gotDBUtil, gotZam)
	}
}

func TestMemoryKernelCallbackAnomaly(t *testing.T) {
	base := time.Date(2026, 5, 1, 11, 0, 0, 0, time.UTC)
	rule := memoryKernelCallbackAnomaly{}

	events := []model.Event{
		// Positive 1: unbacked / UNKNOWN module
		{
			ID: "cb1", CaseID: "case-w2", CollectionID: "col-1", Host: "DC01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelCallback,
			Extra: map[string]string{
				"callback_type":    "PspCreateProcessNotifyRoutine",
				"callback_address": "0xfffff80399911000",
				"module":           "UNKNOWN",
				"symbol":           "",
				"detail":           "unmapped kernel memory",
			},
		},
		// Positive 2: BYOVD-owned callback
		{
			ID: "cb2", CaseID: "case-w2", CollectionID: "col-1", Host: "DC01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelCallback,
			Extra: map[string]string{
				"callback_type":    "ObRegisterCallbacks",
				"callback_address": "0xfffff80388001200",
				"module":           "iqvw64e.sys",
				"symbol":           "iqvw64e+0x1200",
				"detail":           "",
			},
		},
		// Positive 3: Zeroed/tampered EDR callback (must NOT be suppressed by allowlist)
		{
			ID: "cb3", CaseID: "case-w2", CollectionID: "col-1", Host: "DC01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelCallback,
			Extra: map[string]string{
				"callback_type":    "PspCreateThreadNotifyRoutine",
				"callback_address": "0x0",
				"module":           "csagent.sys",
				"symbol":           "zeroed",
				"detail":           "callback entry zeroed",
			},
		},
		// Negative 1: Stock Windows kernel callback
		{
			ID: "cb4", CaseID: "case-w2", CollectionID: "col-1", Host: "DC01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelCallback,
			Extra: map[string]string{
				"callback_type":    "PspCreateProcessNotifyRoutine",
				"callback_address": "0xfffff80012345678",
				"module":           "ntoskrnl.exe",
				"symbol":           "nt!PspNotify",
			},
		},
		// Negative 2: Enterprise EDR callbacks (Defender, CrowdStrike, SentinelOne, Carbon Black)
		{
			ID: "cb5", CaseID: "case-w2", CollectionID: "col-1", Host: "DC01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelCallback,
			Extra: map[string]string{
				"callback_type":    "PspCreateProcessNotifyRoutine",
				"callback_address": "0xfffff80155001100",
				"module":           "WdFilter.sys",
				"symbol":           "WdFilter!MpCreateProcessNotify",
			},
		},
		{
			ID: "cb6", CaseID: "case-w2", CollectionID: "col-1", Host: "DC01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelCallback,
			Extra: map[string]string{
				"callback_type":    "PspLoadImageNotifyRoutine",
				"callback_address": "0xfffff80166002200",
				"module":           "csagent.sys",
				"symbol":           "csagent+0x2200",
			},
		},
		{
			ID: "cb7", CaseID: "case-w2", CollectionID: "col-1", Host: "DC01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelCallback,
			Extra: map[string]string{
				"callback_type":    "CmRegisterCallback",
				"callback_address": "0xfffff80177003300",
				"module":           "SentinelMonitor.sys",
				"symbol":           "SentinelMonitor+0x3300",
			},
		},
		// Negative 3: Benign resolved third-party driver callback
		{
			ID: "cb8", CaseID: "case-w2", CollectionID: "col-1", Host: "DC01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelCallback,
			Extra: map[string]string{
				"callback_type":    "PspCreateProcessNotifyRoutine",
				"callback_address": "0xfffff80188004400",
				"module":           "vendorbus.sys",
				"symbol":           "vendorbus!ProcessNotify",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityCritical {
			t.Errorf("finding %q severity = %q, want critical", f.Title, f.Severity)
		}
	}
}

func TestMemoryKernelIRPOrSSDTHook(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	rule := memoryKernelIRPOrSSDTHook{}

	events := []model.Event{
		// Positive 1: SSDT hook to UNKNOWN
		{
			ID: "hk1", CaseID: "case-w2", CollectionID: "col-1", Host: "APP01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelHook,
			Extra: map[string]string{
				"hook_kind":     "ssdt",
				"index":         "0x26",
				"target_module": "UNKNOWN",
				"symbol":        "NtOpenProcess",
				"address":       "0xfffff80500001000",
			},
		},
		// Positive 2: SSDT hook to non-kernel module
		{
			ID: "hk2", CaseID: "case-w2", CollectionID: "col-1", Host: "APP01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelHook,
			Extra: map[string]string{
				"hook_kind":     "ssdt",
				"index":         "0x35",
				"target_module": "hideme.sys",
				"symbol":        "NtQuerySystemInformation",
				"address":       "0xfffff80511002000",
			},
		},
		// Positive 3: DriverIRP hook outside owning driver (2 major functions grouped into 1 finding)
		{
			ID: "hk3", CaseID: "case-w2", CollectionID: "col-1", Host: "APP01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelHook,
			Extra: map[string]string{
				"hook_kind":      "driver_irp",
				"driver_name":    `\Driver\tcpip`,
				"major_function": "IRP_MJ_DEVICE_CONTROL",
				"target_module":  "stealthnet.sys",
				"symbol":         "stealthnet+0x410",
				"address":        "0xfffff80522000410",
			},
		},
		{
			ID: "hk4", CaseID: "case-w2", CollectionID: "col-1", Host: "APP01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelHook,
			Extra: map[string]string{
				"hook_kind":      "driver_irp",
				"driver_name":    `\Driver\tcpip`,
				"major_function": "IRP_MJ_INTERNAL_DEVICE_CONTROL",
				"target_module":  "stealthnet.sys",
				"symbol":         "stealthnet+0x480",
				"address":        "0xfffff80522000480",
			},
		},
		// Positive 4: DriverIRP hook to UNKNOWN
		{
			ID: "hk5", CaseID: "case-w2", CollectionID: "col-1", Host: "APP01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelHook,
			Extra: map[string]string{
				"hook_kind":      "driver_irp",
				"driver_name":    `\Driver\nsiproxy`,
				"major_function": "IRP_MJ_DEVICE_CONTROL",
				"target_module":  "UNKNOWN",
				"address":        "0xfffff80533000100",
			},
		},
		// Negatives: core Windows SSDT, owning driver IRP, OS forwarding modules, IopInvalidDeviceRequest
		{
			ID: "hk6", CaseID: "case-w2", CollectionID: "col-1", Host: "APP01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelHook,
			Extra: map[string]string{
				"hook_kind":     "ssdt",
				"index":         "0x1",
				"target_module": "ntoskrnl.exe",
				"symbol":        "NtCreateFile",
			},
		},
		{
			ID: "hk7", CaseID: "case-w2", CollectionID: "col-1", Host: "APP01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelHook,
			Extra: map[string]string{
				"hook_kind":     "ssdt",
				"index":         "0x1001",
				"target_module": "win32kfull.sys",
				"symbol":        "NtUserGetDC",
			},
		},
		{
			ID: "hk8", CaseID: "case-w2", CollectionID: "col-1", Host: "APP01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelHook,
			Extra: map[string]string{
				"hook_kind":      "driver_irp",
				"driver_name":    `\Driver\disk`,
				"major_function": "IRP_MJ_READ",
				"target_module":  "disk.sys",
			},
		},
		{
			ID: "hk9", CaseID: "case-w2", CollectionID: "col-1", Host: "APP01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelHook,
			Extra: map[string]string{
				"hook_kind":      "driver_irp",
				"driver_name":    `\Driver\disk`,
				"major_function": "IRP_MJ_CREATE",
				"target_module":  "classpnp.sys",
			},
		},
		{
			ID: "hk10", CaseID: "case-w2", CollectionID: "col-1", Host: "APP01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelHook,
			Extra: map[string]string{
				"hook_kind":      "driver_irp",
				"driver_name":    `\Driver\netadapter`,
				"major_function": "IRP_MJ_WRITE",
				"target_module":  "wdf01000.sys",
			},
		},
		{
			ID: "hk11", CaseID: "case-w2", CollectionID: "col-1", Host: "APP01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelHook,
			Extra: map[string]string{
				"hook_kind":      "driver_irp",
				"driver_name":    `\Driver\customdrv`,
				"major_function": "IRP_MJ_FLUSH_BUFFERS",
				"target_module":  "UNKNOWN",
				"symbol":         "nt!IopInvalidDeviceRequest",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 4 {
		t.Fatalf("got %d findings, want 4: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityCritical {
			t.Errorf("finding %q severity = %q, want critical", f.Title, f.Severity)
		}
	}
}

func TestMemoryOrphanKernelThread(t *testing.T) {
	base := time.Date(2026, 5, 1, 13, 0, 0, 0, time.UTC)
	rule := memoryOrphanKernelThread{}

	events := []model.Event{
		// Positive 1: Orphan kernel thread
		{
			ID: "ot1", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryOrphanKernelThread,
			Extra: map[string]string{
				"tid":           "8192",
				"start_address": "0xfffff80711220000",
				"start_path":    "UNKNOWN",
				"driver_name":   "",
				"notes":         "System thread outside loaded module list",
			},
		},
		// Positive 2: Unbacked kernel timer
		{
			ID: "kt1", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelTimer,
			Extra: map[string]string{
				"offset":   "0xffff9a0011223344",
				"due_time": "0x1234",
				"period":   "5000",
				"signaled": "false",
				"routine":  "0xfffff80711220800",
				"module":   "UNKNOWN",
			},
		},
		// Positive 3: BYOVD kernel timer
		{
			ID: "kt2", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelTimer,
			Extra: map[string]string{
				"offset":  "0xffff9a0011223388",
				"routine": "0xfffff80722330900",
				"module":  "gdrv.sys",
			},
		},
		// Negative: Benign resolved kernel timer
		{
			ID: "kt3", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryKernelTimer,
			Extra: map[string]string{
				"offset":  "0xffff9a00112233cc",
				"routine": "0xfffff80000112233",
				"module":  "ntoskrnl.exe",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityHigh {
			t.Errorf("finding %q severity = %q, want high", f.Title, f.Severity)
		}
	}
}

func TestMemoryEDRSyscallEvasion(t *testing.T) {
	base := time.Date(2026, 5, 1, 14, 0, 0, 0, time.UTC)
	rule := memoryEDRSyscallEvasion{}

	events := []model.Event{
		// Two direct_syscall hits in same PID -> grouped into 1 finding
		{
			ID: "sc1", CaseID: "case-w2", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemorySyscallEvasion, PID: 4120, ProcessName: "loader.exe",
			Extra: map[string]string{
				"evasion_kind": "direct_syscall",
				"dll":          "ntdll.dll",
				"function":     "NtAllocateVirtualMemory",
				"address":      "0x7ff611001000",
			},
		},
		{
			ID: "sc2", CaseID: "case-w2", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemorySyscallEvasion, PID: 4120, ProcessName: "loader.exe",
			Extra: map[string]string{
				"evasion_kind": "direct_syscall",
				"dll":          "ntdll.dll",
				"function":     "NtCreateThreadEx",
				"address":      "0x7ff611001040",
			},
		},
		// Separate indirect_syscall in same PID -> 2nd finding
		{
			ID: "sc3", CaseID: "case-w2", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemorySyscallEvasion, PID: 4120, ProcessName: "loader.exe",
			Extra: map[string]string{
				"evasion_kind":   "indirect_syscall",
				"dll":            "ntdll.dll",
				"function":       "NtWriteVirtualMemory",
				"target_address": "0x7ff9aa112233",
			},
		},
		// unhooked_syscall in another PID -> 3rd finding
		{
			ID: "sc4", CaseID: "case-w2", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemorySyscallEvasion,
			Extra: map[string]string{
				"evasion_kind": "unhooked_syscall",
				"pid":          "5500",
				"process":      "implant.exe",
				"dll":          "ntdll.dll",
				"detail":       "fresh ntdll .text section remapped from KnownDlls",
			},
		},
		// Negative: System PID 4 skipped
		{
			ID: "sc5", CaseID: "case-w2", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemorySyscallEvasion, PID: 4, ProcessName: "System",
			Extra: map[string]string{
				"evasion_kind": "direct_syscall",
				"dll":          "ntdll.dll",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityCritical {
			t.Errorf("finding %q severity = %q, want critical", f.Title, f.Severity)
		}
	}
}

func TestMemoryETWTelemetryTampering(t *testing.T) {
	base := time.Date(2026, 5, 1, 15, 0, 0, 0, time.UTC)
	rule := memoryETWTelemetryTampering{}

	events := []model.Event{
		{
			ID: "etw1", CaseID: "case-w2", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryETWPatch, PID: 6120, ProcessName: "powershell.exe",
			Extra: map[string]string{
				"dll":      "ntdll.dll",
				"function": "EtwEventWrite",
				"address":  "0x7ff9aa550100",
				"opcode":   "c3 (ret)",
				"detail":   "ETW stub patched to immediate return",
			},
		},
		{
			ID: "etw2", CaseID: "case-w2", CollectionID: "col-1", Host: "WKSTN-01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryETWPatch, PID: 6120, ProcessName: "powershell.exe",
			Extra: map[string]string{
				"dll":      "ntdll.dll",
				"function": "NtTraceEvent",
				"address":  "0x7ff9aa550200",
				"opcode":   "33 c0 c3 (xor eax, eax; ret)",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1 grouped finding: %+v", len(fs), fs)
	}
	if fs[0].Severity != model.SeverityCritical {
		t.Errorf("severity = %q, want critical", fs[0].Severity)
	}
	if !strings.Contains(fs[0].Description, "EtwEventWrite") || !strings.Contains(fs[0].Description, "NtTraceEvent") {
		t.Errorf("description missing patched functions: %s", fs[0].Description)
	}
}

func TestMemoryLSASSSkeletonKey(t *testing.T) {
	base := time.Date(2026, 5, 1, 16, 0, 0, 0, time.UTC)
	rule := memoryLSASSSkeletonKey{}

	events := []model.Event{
		// Positive 1: explicit skeleton_key_found=true
		{
			ID: "sk1", CaseID: "case-w2", CollectionID: "col-1", Host: "DC01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemorySkeletonKey, PID: 644, ProcessName: "lsass.exe",
			Extra: map[string]string{
				"skeleton_key_found":  "true",
				"rc4_hmac_initialize": "patched",
				"rc4_hmac_decrypt":    "hooked",
				"detail":              "cryptdll.dll RC4-HMAC routine diverted to unbacked memory",
			},
		},
		// Positive 2: rc4_hmac_decrypt tampered even when boolean flag is empty
		{
			ID: "sk2", CaseID: "case-w2", CollectionID: "col-2", Host: "DC02.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemorySkeletonKey, PID: 652, ProcessName: "lsass.exe",
			Extra: map[string]string{
				"skeleton_key_found":  "false",
				"rc4_hmac_initialize": "cryptdll.dll!rc4HmacInitialize",
				"rc4_hmac_decrypt":    "0xe9 jmp to unbacked shellcode",
			},
		},
		// Negative: clean LSASS check
		{
			ID: "sk3", CaseID: "case-w2", CollectionID: "col-3", Host: "DC03.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemorySkeletonKey, PID: 660, ProcessName: "lsass.exe",
			Extra: map[string]string{
				"skeleton_key_found":  "false",
				"rc4_hmac_initialize": "cryptdll.dll!rc4HmacInitialize",
				"rc4_hmac_decrypt":    "cryptdll.dll!rc4HmacDecrypt",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityCritical {
			t.Errorf("finding %q severity = %q, want critical", f.Title, f.Severity)
		}
		if len(f.Techniques) != 1 || f.Techniques[0] != "T1556.002" {
			t.Errorf("unexpected techniques: %v", f.Techniques)
		}
	}
}

func TestMemoryModuleStompingOrSleepObfuscation(t *testing.T) {
	base := time.Date(2026, 5, 1, 17, 0, 0, 0, time.UTC)
	rule := memoryModuleStompingOrSleepObfuscation{}

	events := []model.Event{
		// Positive 1: Module stomping on signed system DLL in svchost.exe
		{
			ID: "vad1", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryVADRegion, PID: 1200, ProcessName: "svchost.exe",
			Extra: map[string]string{
				"start_vpn":      "0x7ff911000000",
				"end_vpn":        "0x7ff911050000",
				"tag":            "Vad ",
				"protection":     "PAGE_EXECUTE_READWRITE",
				"private_memory": "0",
				"file_name":      `\Windows\System32\amsi.dll`,
				"vad_anomaly":    "module_stomping_candidate",
			},
		},
		// Negative 1: Module stomping allowlisted for chrome.exe
		{
			ID: "vad2", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryVADRegion, PID: 2200, ProcessName: "chrome.exe",
			Extra: map[string]string{
				"protection":  "PAGE_EXECUTE_READWRITE",
				"file_name":   `\Program Files\Google\Chrome\Application\chrome.dll`,
				"vad_anomaly": "module_stomping_candidate",
			},
		},
		// Positive 2: private_rwx in rundll32.exe corroborated by memory_suspicious_thread (same scope + PID)
		{
			ID: "vad3", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryVADRegion, PID: 3300, ProcessName: "rundll32.exe",
			Extra: map[string]string{
				"start_vpn":      "0x1a2b0000",
				"end_vpn":        "0x1a2f0000",
				"protection":     "PAGE_EXECUTE_READWRITE",
				"private_memory": "1",
				"vad_anomaly":    "private_rwx",
			},
		},
		{
			ID: "thr3", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemorySuspiciousThread, PID: 3300, ProcessName: "rundll32.exe",
			Extra: map[string]string{
				"tid": "3304",
			},
		},
		// Negative 2: private_rwx WITHOUT corroborating suspicious thread -> 0 findings
		{
			ID: "vad4", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryVADRegion, PID: 4400, ProcessName: "notepad.exe",
			Extra: map[string]string{
				"protection":  "PAGE_EXECUTE_READWRITE",
				"vad_anomaly": "private_rwx",
			},
		},
		// Negative 3: private_rwx in JIT runtime (java.exe) EVEN WITH suspicious thread -> 0 findings
		{
			ID: "vad5", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryVADRegion, PID: 5500, ProcessName: "java.exe",
			Extra: map[string]string{
				"protection":  "PAGE_EXECUTE_READWRITE",
				"vad_anomaly": "private_rwx",
			},
		},
		{
			ID: "thr5", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemorySuspiciousThread, PID: 5500, ProcessName: "java.exe",
			Extra: map[string]string{
				"tid": "5504",
			},
		},
		// Negative 4: unbacked_exec on host B with suspicious thread on host A (cross-host isolation)
		{
			ID: "vad6", CaseID: "case-w2", CollectionID: "col-1", Host: "SRV02.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryVADRegion, PID: 3300, ProcessName: "rundll32.exe",
			Extra: map[string]string{
				"protection":  "PAGE_EXECUTE_READ",
				"vad_anomaly": "unbacked_exec",
			},
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	var gotStomp, gotSleep bool
	for _, f := range fs {
		if f.Severity != model.SeverityHigh {
			t.Errorf("finding %q severity = %q, want high", f.Title, f.Severity)
		}
		if strings.Contains(strings.ToLower(f.Title), "module stomping") {
			gotStomp = true
		}
		if strings.Contains(strings.ToLower(f.Title), "sleep obfuscation") {
			gotSleep = true
			if len(f.SupportingEvents) != 2 {
				t.Errorf("sleep obfuscation finding should include both VAD and thread events, got %v", f.SupportingEvents)
			}
		}
	}
	if !gotStomp || !gotSleep {
		t.Fatalf("missing expected findings: stomp=%v sleep=%v", gotStomp, gotSleep)
	}
}

func TestMemoryCloudIMDSCredentialTheft(t *testing.T) {
	base := time.Date(2026, 5, 1, 18, 0, 0, 0, time.UTC)
	rule := memoryCloudIMDSCredentialTheft{}

	events := []model.Event{
		// Positive 1: AWS IMDSv2 + token redaction in console command
		{
			ID: "im1", CaseID: "case-w2", CollectionID: "col-1", Host: "EC2-WEB01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: model.EventMemoryConsole, PID: 2100, ProcessName: "cmd.exe",
			CommandLine: `curl -H "X-aws-ec2-metadata-token: SECRET_IMDS_TOKEN_99999" http://169.254.169.254/latest/meta-data/iam/security-credentials/prod-admin-role`,
		},
		// Positive 2: Azure IMDS OAuth2 token in memory process_create
		{
			ID: "im2", CaseID: "case-w2", CollectionID: "col-1", Host: "AZ-VM01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: model.EventProcessCreate, PID: 2200, ProcessName: "powershell.exe",
			CommandLine: `powershell -c "irm -Headers @{Metadata='true'; Authorization='Bearer SECRET_AZURE_JWT_88888'} 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/'"`,
		},
		// Positive 3: GCP Metadata service-account token in memory string indicator
		{
			ID: "im3", CaseID: "case-w2", CollectionID: "col-1", Host: "GCP-01.example.org",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: memoryEventStringIndicator,
			Extra: map[string]string{
				"indicator": "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
			},
		},
		// Positive 4: AWS ECS task credentials in Linux memory envvar
		{
			ID: "im4", CaseID: "case-w2", CollectionID: "col-1", Host: "ECS-01.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: memoryEventLinuxEnvar, PID: 1050, ProcessName: "python3",
			Extra: map[string]string{
				"env_value": "http://169.254.170.2/v2/credentials/synthetic-task-id",
			},
		},
		// Positive 5: Alibaba Cloud IMDS in command fragment
		{
			ID: "im5", CaseID: "case-w2", CollectionID: "col-1", Host: "ALI-01.example.org",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: memoryEventCommandFragment,
			Extra: map[string]string{
				"snippet": "curl http://100.100.100.200/latest/meta-data/ram/security-credentials/ecs-role",
			},
		},
		// Positive 6: Compromised cloud guest agent invoking curl -> MUST fire
		{
			ID: "im6", CaseID: "case-w2", CollectionID: "col-1", Host: "EC2-WEB02.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: model.EventProcessCreate, PID: 3100, ProcessName: "amazon-ssm-agent",
			CommandLine: "curl -X PUT http://169.254.169.254/latest/api/token",
		},
		// Negative 1: Legitimate cloud guest agents without shell/downloader -> 0 findings
		{
			ID: "im7", CaseID: "case-w2", CollectionID: "col-1", Host: "EC2-WEB03.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryProcessEnv, PID: 900, ProcessName: "amazon-ssm-agent",
			Extra: map[string]string{
				"env_value": "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
			},
		},
		{
			ID: "im8", CaseID: "case-w2", CollectionID: "col-1", Host: "AZ-VM02.example.com",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryProcessEnv, PID: 910, ProcessName: "waagent",
			Extra: map[string]string{
				"value": "http://169.254.169.254/metadata/identity/oauth2/token",
			},
		},
		{
			ID: "im9", CaseID: "case-w2", CollectionID: "col-1", Host: "GCP-02.example.org",
			Timestamp: base, ArtifactType: model.ArtifactMemoryAnalysis,
			EventType: eventMemoryProcessEnv, PID: 920, ProcessName: "google_guest_agent",
			Extra: map[string]string{
				"value": "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
			},
		},
		// Negative 2: Non-memory process_create event (Windows Event Log) -> must NOT fire
		{
			ID: "im10", CaseID: "case-w2", CollectionID: "col-1", Host: "EC2-WEB04.example.com",
			Timestamp: base, ArtifactType: model.ArtifactWindowsEventLog,
			EventType: model.EventProcessCreate, PID: 4100, ProcessName: "curl.exe",
			CommandLine: "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		},
	}

	fs := rule.Evaluate(events)
	if len(fs) != 6 {
		t.Fatalf("got %d findings, want 6: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityHigh {
			t.Errorf("finding %q severity = %q, want high", f.Title, f.Severity)
		}
		if strings.Contains(f.Description, "SECRET_IMDS_TOKEN_99999") || strings.Contains(f.Description, "SECRET_AZURE_JWT_88888") {
			t.Errorf("secret leaked unredacted in description: %s", f.Description)
		}
		if len(f.Techniques) != 1 || f.Techniques[0] != "T1552.005" {
			t.Errorf("unexpected techniques: %v", f.Techniques)
		}
	}
}

func TestMemoryWave2Rules_ZeroTimestampsInputsAndCatalogBands(t *testing.T) {
	// Construct one positive undated event (Timestamp = time.Time{}) for every Wave 2 rule.
	events := []model.Event{
		{
			ID: "u1", CaseID: "case-zero", CollectionID: "col-z", Host: "H1.example.com",
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryKernelModule,
			Extra: map[string]string{"module_state": "loaded", "driver_name": "rtcore64.sys"},
		},
		{
			ID: "u2", CaseID: "case-zero", CollectionID: "col-z", Host: "H1.example.com",
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryKernelCallback,
			Extra: map[string]string{"callback_type": "PspCreateProcessNotifyRoutine", "module": "UNKNOWN", "callback_address": "0xfffff80300001000"},
		},
		{
			ID: "u3", CaseID: "case-zero", CollectionID: "col-z", Host: "H1.example.com",
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryKernelHook,
			Extra: map[string]string{"hook_kind": "ssdt", "index": "0x26", "target_module": "UNKNOWN"},
		},
		{
			ID: "u4", CaseID: "case-zero", CollectionID: "col-z", Host: "H1.example.com",
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryOrphanKernelThread,
			Extra: map[string]string{"tid": "9000", "start_address": "0xfffff80399990000"},
		},
		{
			ID: "u5", CaseID: "case-zero", CollectionID: "col-z", Host: "H1.example.com",
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemorySyscallEvasion,
			PID: 4200, ProcessName: "implant.exe",
			Extra: map[string]string{"evasion_kind": "direct_syscall", "dll": "ntdll.dll", "function": "NtOpenProcess"},
		},
		{
			ID: "u6", CaseID: "case-zero", CollectionID: "col-z", Host: "H1.example.com",
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryETWPatch,
			PID: 4200, ProcessName: "implant.exe",
			Extra: map[string]string{"dll": "ntdll.dll", "function": "EtwEventWrite", "opcode": "c3"},
		},
		{
			ID: "u7", CaseID: "case-zero", CollectionID: "col-z", Host: "H1.example.com",
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemorySkeletonKey,
			PID: 644, ProcessName: "lsass.exe",
			Extra: map[string]string{"skeleton_key_found": "true"},
		},
		{
			ID: "u8", CaseID: "case-zero", CollectionID: "col-z", Host: "H1.example.com",
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: eventMemoryVADRegion,
			PID: 4300, ProcessName: "svchost.exe",
			Extra: map[string]string{"vad_anomaly": "module_stomping_candidate", "file_name": `\Windows\System32\amsi.dll`, "protection": "PAGE_EXECUTE_READWRITE"},
		},
		{
			ID: "u9", CaseID: "case-zero", CollectionID: "col-z", Host: "H1.example.com",
			ArtifactType: model.ArtifactMemoryAnalysis, EventType: model.EventMemoryConsole,
			PID: 4400, ProcessName: "cmd.exe",
			CommandLine: "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		},
	}

	rank := map[string]int{
		model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3, model.SeverityCritical: 4,
	}
	confRank := map[string]int{
		model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3,
	}

	src := model.SliceSource(events)
	for _, r := range memoryWave2Rules() {
		doc, ok := DocFor(r.ID())
		if !ok {
			t.Fatalf("rule %s missing from catalog", r.ID())
		}
		fullFindings := r.Evaluate(events)
		if len(fullFindings) == 0 {
			t.Errorf("rule %s produced 0 findings on synthetic positive fixture", r.ID())
		}

		// Verify Inputs() equivalence.
		inRule, ok := r.(interface{ Inputs() model.EventFilter })
		if !ok {
			t.Fatalf("rule %s does not implement Inputs()", r.ID())
		}
		filtered, err := src.Load(inRule.Inputs())
		if err != nil {
			t.Fatal(err)
		}
		gotJSON, _ := json.Marshal(withoutCreatedAt(r.Evaluate(filtered)))
		wantJSON, _ := json.Marshal(withoutCreatedAt(fullFindings))
		if string(gotJSON) != string(wantJSON) {
			t.Errorf("rule %s: Inputs() filtered findings differ from full set", r.ID())
		}

		for _, f := range fullFindings {
			if strings.Contains(f.Title+" "+f.Description, "0001-01-01") {
				t.Errorf("rule %s printed year 0001 on undated event: %s", r.ID(), f.Description)
			}
			if !f.FirstSeen.IsZero() || !f.LastSeen.IsZero() {
				t.Errorf("rule %s set non-zero window %v..%v on undated event", r.ID(), f.FirstSeen, f.LastSeen)
			}
			if rank[f.Severity] < rank[doc.BaseSeverity] || rank[f.Severity] > rank[doc.MaxSeverity] {
				t.Errorf("rule %s assigned severity %q outside catalog band %q..%q", r.ID(), f.Severity, doc.BaseSeverity, doc.MaxSeverity)
			}
			if confRank[f.Confidence] < confRank[doc.BaseConfidence] || confRank[f.Confidence] > confRank[doc.MaxConfidence] {
				t.Errorf("rule %s assigned confidence %q outside catalog band %q..%q", r.ID(), f.Confidence, doc.BaseConfidence, doc.MaxConfidence)
			}
		}
	}
}
