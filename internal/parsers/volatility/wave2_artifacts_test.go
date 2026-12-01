package volatility

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"tracefall/internal/memory"
	"tracefall/internal/model"
)

func TestParse_Wave2Callbacks(t *testing.T) {
	a := withPlugins(ok("callbacks", "windows.callbacks.Callbacks",
		// Standard Vol3 columns (kernel address encoded as numeric JSON value).
		row{
			"Type":     "PsSetCreateProcessNotifyRoutine",
			"Callback": uint64(0xfffff80012340000),
			"Module":   "SyntheticEdr.sys",
			"Symbol":   "EdrProcessNotify",
			"Detail":   "Process creation notify",
		},
		// Alternate Address column and unbacked UNKNOWN module.
		row{
			"Type":    "ObRegisterCallbacks",
			"Address": "0xfffff80099990100",
			"Module":  "UNKNOWN",
			"Symbol":  "N/A",
			"Detail":  "Unbacked object callback",
		},
		// Empty row — must be skipped.
		row{"Type": "", "Callback": nil, "Module": "ntoskrnl.exe"},
	))

	evs := only(parseAll(t, a), model.EventMemoryKernelCallback)
	if len(evs) != 2 {
		t.Fatalf("got %d callback events, want 2: %+v", len(evs), evs)
	}
	if evs[0].Extra["callback_type"] != "PsSetCreateProcessNotifyRoutine" ||
		evs[0].Extra["module"] != "SyntheticEdr.sys" ||
		evs[0].Extra["symbol"] != "EdrProcessNotify" ||
		evs[0].Extra["memory_source"] != "windows.callbacks" ||
		evs[0].Extra["evidence_kind"] != "memory" ||
		evs[0].Extra["claim_note"] == "" {
		t.Errorf("first callback extras = %+v", evs[0].Extra)
	}
	if evs[1].Extra["callback_type"] != "ObRegisterCallbacks" ||
		evs[1].Extra["callback_address"] != "0xfffff80099990100" ||
		evs[1].Extra["module"] != "UNKNOWN" ||
		evs[1].Extra["symbol"] != "" {
		t.Errorf("second callback extras = %+v", evs[1].Extra)
	}
}

func TestParse_Wave2SSDTNoiseFilter(t *testing.T) {
	a := withPlugins(ok("ssdt", "windows.ssdt.SSDT",
		// Core Windows kernel modules — MUST be filtered out.
		row{"Index": 0.0, "Address": "0xfffff80001000000", "Module": "ntoskrnl", "Symbol": "NtAcceptConnectPort"},
		row{"Index": 1.0, "Address": "0xfffff80001000010", "Module": "ntoskrnl.exe", "Symbol": "NtAccessCheck"},
		row{"Index": 2.0, "Address": "0xfffff80001000020", "Module": "ntkrnlmp.exe", "Symbol": "NtCreateFile"},
		row{"Index": 3.0, "Address": "0xfffff96000010000", "Module": "win32k", "Symbol": "NtGdiBitBlt"},
		row{"Index": 4.0, "Address": "0xfffff96000010010", "Module": "win32k.sys", "Symbol": "NtUserCallNoParam"},
		row{"Index": 5.0, "Address": "0xfffff96000020000", "Module": "win32kbase.sys", "Symbol": "NtUserGetDC"},
		row{"Index": 6.0, "Address": "0xfffff96000030000", "Module": "win32kfull.sys", "Symbol": "NtUserCreateWindowEx"},
		// Anomalous hooked SSDT entries — MUST be emitted.
		row{"Index": 55.0, "Address": "0xfffff800dead0000", "Module": "UNKNOWN", "Symbol": "NtQuerySystemInformation"},
		row{"Index": 56.0, "Address": "0xfffff800dead0100", "Module": "", "Symbol": "NtOpenProcess"},
		row{"Index": 57.0, "Address": "0xfffff800bad00200", "Module": "synthetic_rootkit.sys", "Symbol": "HookNtTerminateProcess"},
		// Empty row — skipped.
		row{},
	))

	evs := only(parseAll(t, a), model.EventMemoryKernelHook)
	if len(evs) != 3 {
		t.Fatalf("got %d SSDT hook events, want 3: %+v", len(evs), evs)
	}
	for _, e := range evs {
		if e.Extra["hook_kind"] != "ssdt" || e.Extra["driver_name"] != "ntoskrnl" || e.Extra["memory_source"] != "windows.ssdt" {
			t.Errorf("unexpected SSDT extras: %+v", e.Extra)
		}
	}
	if evs[0].Extra["index"] != "55" || evs[0].Extra["target_module"] != "UNKNOWN" {
		t.Errorf("ssdt[0] = %+v", evs[0].Extra)
	}
	if evs[1].Extra["index"] != "56" || evs[1].Extra["target_module"] != "" {
		t.Errorf("ssdt[1] = %+v", evs[1].Extra)
	}
	if evs[2].Extra["index"] != "57" || evs[2].Extra["target_module"] != "synthetic_rootkit.sys" {
		t.Errorf("ssdt[2] = %+v", evs[2].Extra)
	}
}

func TestParse_Wave2DriverIRPNoiseFilter(t *testing.T) {
	a := withPlugins(ok("driverirp", "windows.driverirp.DriverIrp",
		// Benign: own driver handler (with \Driver\ prefix vs .sys extension).
		row{"Offset": 0x1000, "Driver Name": `\Driver\Disk`, "IRP": "IRP_MJ_READ", "Address": "0xfffff80002000100", "Module": "disk.sys", "Symbol": "DiskRead"},
		// Benign: default invalid request handler in ntoskrnl.
		row{"Offset": 0x1000, "Driver Name": "Null", "IRP": "IRP_MJ_CREATE", "Address": "0xfffff80001000500", "Module": "ntoskrnl.exe", "Symbol": "IopInvalidDeviceRequest"},
		// Benign: WdfVersionBind symbol even if module is unusual.
		row{"Offset": 0x1000, "Driver Name": "CustomDev", "IRP": "IRP_MJ_DEVICE_CONTROL", "Address": "0xfffff80003000100", "Module": "helper.sys", "Symbol": "WdfVersionBind"},
		// Benign: standard OS forwarding frameworks.
		row{"Offset": 0x1000, "Driver Name": "Disk", "IRP": "IRP_MJ_PNP", "Address": "0xfffff80004000100", "Module": "classpnp.sys", "Symbol": "ClassDispatchPnp"},
		row{"Offset": 0x1000, "Driver Name": "StorNvme", "IRP": "IRP_MJ_SCSI", "Address": "0xfffff80004000200", "Module": "storport.sys", "Symbol": "RaDriverScsiIrp"},
		row{"Offset": 0x1000, "Driver Name": "e1i65x64", "IRP": "IRP_MJ_DEVICE_CONTROL", "Address": "0xfffff80004000300", "Module": "ndis.sys", "Symbol": "ndisDummyIrpHandler"},
		row{"Offset": 0x1000, "Driver Name": "WdfMini", "IRP": "IRP_MJ_CLOSE", "Address": "0xfffff80004000400", "Module": "Wdf01000.sys", "Symbol": "FxDevice::DispatchWithLock"},
		row{"Offset": 0x1000, "Driver Name": "UsbDev", "IRP": "IRP_MJ_INTERNAL_DEVICE_CONTROL", "Address": "0xfffff80004000500", "Module": "usbhub3.sys", "Symbol": "HubDispatch"},
		row{"Offset": 0x1000, "Driver Name": "Minifilt", "IRP": "IRP_MJ_CREATE", "Address": "0xfffff80004000600", "Module": "fltmgr.sys", "Symbol": "FltpCreate"},
		// Anomalous: UNKNOWN module (unbacked IRP hook).
		row{"Offset": 0x2000, "Driver Name": "Tcpip", "IRP": "IRP_MJ_DEVICE_CONTROL", "Address": "0xfffff800deadbeef", "Module": "UNKNOWN", "Symbol": "N/A"},
		// Anomalous: empty module.
		row{"Offset": 0x2100, "Driver Name": "nsiproxy", "IRP": "IRP_MJ_DEVICE_CONTROL", "Address": "0xfffff800deadc0de", "Module": "", "Symbol": ""},
		// Anomalous: third-party module hooking another driver's IRP.
		row{"Offset": 0x2200, "Driver Name": "ntfs", "IRP": "IRP_MJ_DIRECTORY_CONTROL", "Address": "0xfffff800bad00010", "Module": "synthetic_hook.sys", "Symbol": "StealthDirHook"},
	))

	evs := only(parseAll(t, a), model.EventMemoryKernelHook)
	if len(evs) != 3 {
		t.Fatalf("got %d DriverIRP hook events, want 3: %+v", len(evs), evs)
	}
	for _, e := range evs {
		if e.Extra["hook_kind"] != "driver_irp" || e.Extra["memory_source"] != "windows.driverirp" {
			t.Errorf("unexpected DriverIRP extras: %+v", e.Extra)
		}
	}
	if evs[0].Extra["driver_name"] != "Tcpip" || evs[0].Extra["major_function"] != "IRP_MJ_DEVICE_CONTROL" || evs[0].Extra["target_module"] != "UNKNOWN" {
		t.Errorf("driverirp[0] = %+v", evs[0].Extra)
	}
	if evs[1].Extra["driver_name"] != "nsiproxy" || evs[1].Extra["target_module"] != "" {
		t.Errorf("driverirp[1] = %+v", evs[1].Extra)
	}
	if evs[2].Extra["driver_name"] != "ntfs" || evs[2].Extra["target_module"] != "synthetic_hook.sys" || evs[2].Extra["symbol"] != "StealthDirHook" {
		t.Errorf("driverirp[2] = %+v", evs[2].Extra)
	}
}

func TestParse_Wave2ModulesAndUnloadedModules(t *testing.T) {
	a := withPlugins(
		ok("modules", "windows.modules.Modules",
			row{
				"Offset":      uint64(0xfffff80000100000),
				"Base":        uint64(0xfffff80010000000),
				"Size":        0x12000,
				"Name":        "synthetic_drv.sys",
				"Path":        `\SystemRoot\System32\drivers\synthetic_drv.sys`,
				"File output": "Disabled",
			},
			row{},
		),
		ok("unloadedmodules", "windows.unloadedmodules.UnloadedModules",
			row{
				"Name":         "byovd_temp.sys",
				"StartAddress": "0xfffff80050000000",
				"EndAddress":   "0xfffff80050008000",
				"Time":         "2026-02-01T09:15:00+00:00",
			},
			row{
				"Name":         "notime_temp.sys",
				"StartAddress": "0xfffff80060000000",
				"EndAddress":   "0xfffff80060004000",
				"Time":         "N/A",
			},
		),
	)

	evs := only(parseAll(t, a), model.EventMemoryKernelModule)
	if len(evs) != 3 {
		t.Fatalf("got %d kernel module events, want 3: %+v", len(evs), evs)
	}

	loaded := evs[0]
	if loaded.Extra["module_state"] != "loaded" ||
		loaded.Extra["driver_name"] != "synthetic_drv.sys" ||
		loaded.Extra["full_dll_name"] != `\SystemRoot\System32\drivers\synthetic_drv.sys` ||
		loaded.FilePath != `\SystemRoot\System32\drivers\synthetic_drv.sys` ||
		loaded.Extra["memory_source"] != "windows.modules" ||
		loaded.Extra["timestamp_basis"] != "memory_snapshot" {
		t.Errorf("loaded module = %+v", loaded)
	}

	unloadedDated := evs[1]
	wantUnload := time.Date(2026, 2, 1, 9, 15, 0, 0, time.UTC)
	if unloadedDated.Extra["module_state"] != "unloaded" ||
		unloadedDated.Extra["driver_name"] != "byovd_temp.sys" ||
		unloadedDated.Extra["base"] != "0xfffff80050000000" ||
		unloadedDated.Extra["end_address"] != "0xfffff80050008000" ||
		unloadedDated.Extra["memory_source"] != "windows.unloadedmodules" ||
		!unloadedDated.Timestamp.Equal(wantUnload) ||
		unloadedDated.Extra["timestamp_basis"] != "module_unload_time" {
		t.Errorf("unloaded dated module = %+v", unloadedDated)
	}

	unloadedSnap := evs[2]
	if unloadedSnap.Extra["module_state"] != "unloaded" ||
		unloadedSnap.Extra["driver_name"] != "notime_temp.sys" ||
		unloadedSnap.Extra["timestamp_basis"] != "memory_snapshot" {
		t.Errorf("unloaded snapshot module = %+v", unloadedSnap)
	}
}

func TestParse_Wave2OrphanKernelThreadsAndTimers(t *testing.T) {
	a := withPlugins(
		ok("orphan_kernel_threads", "windows.orphan_kernel_threads.Threads",
			row{
				"PID":          4.0,
				"TID":          888.0,
				"StartAddress": "0xfffff80077770000",
				"StartPath":    "",
				"Driver":       "UNKNOWN",
				"Symbol":       "N/A",
				"Notes":        "Thread start address not backed by any loaded module",
			},
			row{},
		),
		ok("timers", "windows.timers.Timers",
			// Benign core OS timers — MUST be filtered out.
			row{"Offset": 0x100, "DueTime": "0x1", "Period(ms)": 0.0, "Signaled": "-", "Routine": "0xfffff80001001000", "Module": "ntoskrnl.exe"},
			row{"Offset": 0x110, "DueTime": "0x2", "Period(ms)": 100.0, "Signaled": "-", "Routine": "0xfffff80002001000", "Module": "tcpip.sys"},
			row{"Offset": 0x120, "DueTime": "0x3", "Period(ms)": 500.0, "Signaled": "-", "Routine": "0xfffff80003001000", "Module": "ndis.sys"},
			row{"Offset": 0x130, "DueTime": "0x4", "Period(ms)": 1000.0, "Signaled": "-", "Routine": "0xfffff80004001000", "Module": "ntfs.sys"},
			// Anomalous timers — MUST be emitted.
			row{"Offset": 0x200, "DueTime": "0x5", "Period(ms)": 250.0, "Signaled": "Yes", "Routine": "0xfffff800dead1000", "Module": "UNKNOWN"},
			row{"Offset": 0x210, "DueTime": "0x6", "Period(ms)": 500.0, "Signaled": "-", "Routine": "0xfffff800dead2000", "Module": "N/A"},
			row{"Offset": 0x220, "DueTime": "0x7", "Period(ms)": 1000.0, "Signaled": "-", "Routine": "0xfffff800bad30000", "Module": "synthetic_rootkit.sys"},
		),
	)

	all := parseAll(t, a)
	orphans := only(all, model.EventMemoryOrphanKernelThread)
	if len(orphans) != 1 {
		t.Fatalf("got %d orphan kernel threads, want 1: %+v", len(orphans), orphans)
	}
	if orphans[0].PID != 4 || orphans[0].Extra["tid"] != "888" ||
		orphans[0].Extra["start_address"] != "0xfffff80077770000" ||
		orphans[0].Extra["driver_name"] != "UNKNOWN" ||
		orphans[0].Extra["memory_source"] != "windows.orphan_kernel_threads" {
		t.Errorf("orphan thread = %+v", orphans[0])
	}

	timers := only(all, model.EventMemoryKernelTimer)
	if len(timers) != 3 {
		t.Fatalf("got %d timer events, want 3: %+v", len(timers), timers)
	}
	if timers[0].Extra["module"] != "UNKNOWN" || timers[0].Extra["period"] != "250" || timers[0].Extra["memory_source"] != "windows.timers" {
		t.Errorf("timers[0] = %+v", timers[0].Extra)
	}
	if timers[1].Extra["module"] != "" || timers[1].Extra["routine"] != "0xfffff800dead2000" {
		t.Errorf("timers[1] = %+v", timers[1].Extra)
	}
	if timers[2].Extra["module"] != "synthetic_rootkit.sys" {
		t.Errorf("timers[2] = %+v", timers[2].Extra)
	}
}

func TestParse_Wave2SyscallEvasionETWAndSkeletonKey(t *testing.T) {
	a := withPlugins(
		ok("direct_system_calls", "windows.malware.direct_system_calls.DirectSystemCalls",
			row{
				"PID":      4242.0,
				"Process":  "loader.exe",
				"DLL":      "loader.exe",
				"Function": "NtAllocateVirtualMemory",
				"Address":  "0x7ff700011200",
				"Detail":   "mov r10, rcx; mov eax, 0x18; syscall",
			},
			// Invalid PID — skipped.
			row{"PID": -1.0, "Process": "bad.exe", "Function": "NtClose"},
		),
		ok("indirect_system_calls", "windows.malware.indirect_system_calls.IndirectSystemCalls",
			row{
				"PID":            4242.0,
				"Process":        "loader.exe",
				"Module":         "loader.exe",
				"API":            "NtProtectVirtualMemory",
				"VirtualAddress": "0x7ff700011400",
				"TargetAddress":  "0x7ffa11220512",
				"Notes":          "jmp into ntdll syscall gadget",
			},
		),
		ok("unhooked_system_calls", "windows.malware.unhooked_system_calls.UnhookedSystemCalls",
			row{
				"PID":     4242.0,
				"Process": "loader.exe",
				"Module":  "ntdll.dll",
				"Symbol":  "NtWriteVirtualMemory",
				"Address": "0x7ffa11220600",
				"Reason":  "Fresh ntdll copy mapped over hooked section",
			},
		),
		ok("etwpatch", "windows.etwpatch.EtwPatch",
			// Clean unpatched row — MUST be skipped.
			row{"PID": 600.0, "Process": "svchost.exe", "DLL": "ntdll.dll", "Function": "EtwEventWrite", "Address": "0x7ffa11220100", "Patched": false},
			row{"PID": 604.0, "Process": "services.exe", "DLL": "ntdll.dll", "Function": "EtwEventWrite", "Address": "0x7ffa11220100", "Patched": "False"},
			// Patched row — MUST be emitted.
			row{
				"PID":      4242.0,
				"Process":  "powershell.exe",
				"DLL":      "ntdll.dll",
				"Function": "EtwEventWrite",
				"Address":  "0x7ffa11220100",
				"Opcode":   "c3 (ret)",
				"Patched":  true,
				"Detail":   "First byte overwritten with RET",
			},
		),
		ok("skeleton_key_check", "windows.malware.skeleton_key_check.Skeleton_Key_Check",
			// Clean LSASS — MUST be skipped.
			row{
				"PID":                672.0,
				"Process":            "lsass.exe",
				"Skeleton Key Found": false,
				"rc4HmacInitialize":  "0x7ffa22001000",
				"rc4HmacDecrypt":     "0x7ffa22001200",
			},
			// Positive Skeleton Key hit — MUST be emitted.
			row{
				"PID":                672.0,
				"Process":            "lsass.exe",
				"Skeleton Key Found": true,
				"rc4HmacInitialize":  "0x7ffa22001000",
				"rc4HmacDecrypt":     "0x000001ab00010000",
				"Detail":             "rc4HmacDecrypt redirected outside cryptdll.dll",
			},
			// Patched function anomaly even if found flag is absent — MUST be emitted.
			row{
				"PID":                 676.0,
				"Process":             "lsass.exe",
				"skeleton_key_found":  "false",
				"rc4_hmac_initialize": "patched",
				"rc4_hmac_decrypt":    "0x7ffa22001200",
			},
		),
	)

	all := parseAll(t, a)

	syscalls := only(all, model.EventMemorySyscallEvasion)
	if len(syscalls) != 3 {
		t.Fatalf("got %d syscall evasion events, want 3: %+v", len(syscalls), syscalls)
	}
	if syscalls[0].Extra["evasion_kind"] != "direct_syscall" || syscalls[0].Extra["memory_source"] != "windows.direct_system_calls" || syscalls[0].Extra["function"] != "NtAllocateVirtualMemory" {
		t.Errorf("direct syscall = %+v", syscalls[0].Extra)
	}
	if syscalls[1].Extra["evasion_kind"] != "indirect_syscall" || syscalls[1].Extra["target_address"] != "0x7ffa11220512" || syscalls[1].Extra["memory_source"] != "windows.indirect_system_calls" {
		t.Errorf("indirect syscall = %+v", syscalls[1].Extra)
	}
	if syscalls[2].Extra["evasion_kind"] != "unhooked_syscall" || syscalls[2].Extra["dll"] != "ntdll.dll" || syscalls[2].Extra["memory_source"] != "windows.unhooked_system_calls" {
		t.Errorf("unhooked syscall = %+v", syscalls[2].Extra)
	}

	etws := only(all, model.EventMemoryETWPatch)
	if len(etws) != 1 {
		t.Fatalf("got %d ETW patch events, want 1: %+v", len(etws), etws)
	}
	if etws[0].PID != 4242 || etws[0].Extra["function"] != "EtwEventWrite" || etws[0].Extra["opcode"] != "c3 (ret)" || etws[0].Extra["memory_source"] != "windows.etwpatch" {
		t.Errorf("etwpatch = %+v", etws[0])
	}

	sks := only(all, model.EventMemorySkeletonKey)
	if len(sks) != 2 {
		t.Fatalf("got %d skeleton key events, want 2: %+v", len(sks), sks)
	}
	if sks[0].PID != 672 || sks[0].Extra["skeleton_key_found"] != "true" || sks[0].Extra["memory_source"] != "windows.skeleton_key_check" {
		t.Errorf("skeleton_key[0] = %+v", sks[0])
	}
	if sks[1].PID != 676 || sks[1].Extra["rc4_hmac_initialize"] != "patched" {
		t.Errorf("skeleton_key[1] = %+v", sks[1])
	}
}

func TestParse_Wave2VadInfoFilteringAndPerProcessCap(t *testing.T) {
	rows := []map[string]any{
		// Benign VADs — MUST all be filtered out.
		{"PID": 600.0, "Process": "svchost.exe", "Start VPN": "0x10000", "End VPN": "0x1ffff", "Tag": "VadS", "Protection": "PAGE_READONLY", "PrivateMemory": 1.0, "File": ""},
		{"PID": 600.0, "Process": "svchost.exe", "Start VPN": "0x20000", "End VPN": "0x2ffff", "Tag": "VadS", "Protection": "PAGE_READWRITE", "PrivateMemory": 1.0, "File": ""},
		{"PID": 600.0, "Process": "svchost.exe", "Start VPN": "0x30000", "End VPN": "0x3ffff", "Tag": "Vad ", "Protection": "PAGE_NOACCESS", "PrivateMemory": 0.0, "File": ""},
		// Standard Windows DLL mapping (file-backed PAGE_EXECUTE_WRITECOPY with PrivateMemory=0) — MUST be filtered out.
		{"PID": 600.0, "Process": "svchost.exe", "Start VPN": "0x7ffa0000", "End VPN": "0x7ffa9fff", "Tag": "Vad ", "Protection": "PAGE_EXECUTE_WRITECOPY", "PrivateMemory": 0.0, "File": `\Windows\System32\ntdll.dll`},
		// Standard file-backed RX DLL — MUST be filtered out.
		{"PID": 600.0, "Process": "svchost.exe", "Start VPN": "0x7ffb0000", "End VPN": "0x7ffb9fff", "Tag": "Vad ", "Protection": "PAGE_EXECUTE_READ", "PrivateMemory": 0.0, "File": `\Windows\System32\kernel32.dll`},
	}

	// Process 4242: generate 80 unbacked_exec regions BEFORE 2 module_stomping_candidate
	// and 3 private_rwx regions to verify the per-PID cap of 64 prefers higher-priority anomalies.
	for i := 0; i < 80; i++ {
		rows = append(rows, row{
			"PID":           4242.0,
			"Process":       "jit_host.exe",
			"Start VPN":     fmt.Sprintf("0x%x", 0x10000000+i*0x10000),
			"End VPN":       fmt.Sprintf("0x%x", 0x1000ffff+i*0x10000),
			"Tag":           "VadS",
			"Protection":    "PAGE_EXECUTE_READ",
			"PrivateMemory": 1.0,
			"File":          "N/A",
		})
	}
	for i := 0; i < 3; i++ {
		rows = append(rows, row{
			"PID":           4242.0,
			"Process":       "jit_host.exe",
			"Start VPN":     fmt.Sprintf("0x%x", 0x20000000+i*0x10000),
			"End VPN":       fmt.Sprintf("0x%x", 0x2000ffff+i*0x10000),
			"Tag":           "VadS",
			"Protection":    "PAGE_EXECUTE_READWRITE",
			"PrivateMemory": 1.0,
			"File":          "",
		})
	}
	rows = append(rows,
		row{
			"PID":           4242.0,
			"Process":       "jit_host.exe",
			"Start VPN":     "0x7ff810000000",
			"End VPN":       "0x7ff81005ffff",
			"Tag":           "Vad ",
			"Protection":    "PAGE_EXECUTE_READWRITE",
			"PrivateMemory": 0.0,
			"File":          `\Windows\System32\amsi.dll`,
		},
		row{
			"PID":           4242.0,
			"Process":       "jit_host.exe",
			"Start VPN":     "0x7ff820000000",
			"End VPN":       "0x7ff82005ffff",
			"Tag":           "Vad ",
			"Protection":    "PAGE_EXECUTE_WRITECOPY",
			"PrivateMemory": 1.0,
			"File":          `\Windows\System32\legit_target.dll`,
		},
	)

	a := withPlugins(ok("vadinfo", "windows.vadinfo.VadInfo", rows...))
	evs := only(parseAll(t, a), model.EventMemoryVADRegion)
	if len(evs) != maxVadRegionsPerPID {
		t.Fatalf("got %d VAD events, want cap %d", len(evs), maxVadRegionsPerPID)
	}

	counts := map[string]int{}
	for _, e := range evs {
		if e.PID != 4242 {
			t.Errorf("benign PID %d leaked into VAD events", e.PID)
		}
		if e.Extra["memory_source"] != "windows.vadinfo" {
			t.Errorf("memory_source = %q", e.Extra["memory_source"])
		}
		counts[e.Extra["vad_anomaly"]]++
	}
	if counts["module_stomping_candidate"] != 2 {
		t.Errorf("module_stomping_candidate count = %d, want 2", counts["module_stomping_candidate"])
	}
	if counts["private_rwx"] != 3 {
		t.Errorf("private_rwx count = %d, want 3", counts["private_rwx"])
	}
	if counts["unbacked_exec"] != maxVadRegionsPerPID-5 {
		t.Errorf("unbacked_exec count = %d, want %d", counts["unbacked_exec"], maxVadRegionsPerPID-5)
	}
	if !strings.HasSuffix(evs[0].FilePath, "amsi.dll") {
		t.Errorf("expected highest-priority module_stomping_candidate first, got %+v", evs[0])
	}
}

func TestParse_Wave2DeterminismAndNoSnapshotAccounting(t *testing.T) {
	a := withPlugins(
		ok("callbacks", "windows.callbacks.Callbacks",
			row{"Type": "PsSetCreateProcessNotifyRoutine", "Callback": "0xfffff800dead0000", "Module": "UNKNOWN"},
		),
		ok("ssdt", "windows.ssdt.SSDT",
			row{"Index": 12.0, "Address": "0xfffff800dead0010", "Module": "UNKNOWN", "Symbol": "NtOpenProcess"},
		),
		ok("driverirp", "windows.driverirp.DriverIrp",
			row{"Offset": 0x1000, "Driver Name": "Tcpip", "IRP": "IRP_MJ_DEVICE_CONTROL", "Address": "0xfffff800dead0020", "Module": "UNKNOWN"},
		),
		ok("modules", "windows.modules.Modules",
			row{"Offset": 0x1000, "Base": "0xfffff80010000000", "Size": 0x10000, "Name": "synth.sys", "Path": `\SystemRoot\System32\drivers\synth.sys`},
		),
		ok("unloadedmodules", "windows.unloadedmodules.UnloadedModules",
			row{"Name": "byovd.sys", "StartAddress": "0xfffff80020000000", "EndAddress": "0xfffff80020004000"},
		),
		ok("orphan_kernel_threads", "windows.orphan_kernel_threads.Threads",
			row{"PID": 4.0, "TID": 900.0, "StartAddress": "0xfffff800dead0030", "Driver": "UNKNOWN"},
		),
		ok("timers", "windows.timers.Timers",
			row{"Offset": 0x300, "DueTime": "0x1", "Period(ms)": 100.0, "Routine": "0xfffff800dead0040", "Module": "UNKNOWN"},
		),
		ok("direct_system_calls", "windows.malware.direct_system_calls.DirectSystemCalls",
			row{"PID": 4242.0, "Process": "loader.exe", "Function": "NtAllocateVirtualMemory", "Address": "0x7ff700010000"},
		),
		ok("indirect_system_calls", "windows.malware.indirect_system_calls.IndirectSystemCalls",
			row{"PID": 4242.0, "Process": "loader.exe", "Function": "NtProtectVirtualMemory", "Address": "0x7ff700010100", "TargetAddress": "0x7ffa11220512"},
		),
		ok("unhooked_system_calls", "windows.malware.unhooked_system_calls.UnhookedSystemCalls",
			row{"PID": 4242.0, "Process": "loader.exe", "DLL": "ntdll.dll", "Function": "NtWriteVirtualMemory", "Address": "0x7ffa11220600"},
		),
		ok("etwpatch", "windows.etwpatch.EtwPatch",
			row{"PID": 4242.0, "Process": "powershell.exe", "DLL": "ntdll.dll", "Function": "EtwEventWrite", "Address": "0x7ffa11220100", "Opcode": "c3"},
		),
		ok("skeleton_key_check", "windows.malware.skeleton_key_check.Skeleton_Key_Check",
			row{"PID": 672.0, "Process": "lsass.exe", "Skeleton Key Found": true, "rc4HmacInitialize": "0x1", "rc4HmacDecrypt": "0x2"},
		),
		ok("vadinfo", "windows.vadinfo.VadInfo",
			row{"PID": 4242.0, "Process": "loader.exe", "Start VPN": "0x20000000", "End VPN": "0x2000ffff", "Protection": "PAGE_EXECUTE_READWRITE", "PrivateMemory": 1.0, "File": ""},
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
		t.Fatal("parsing the same Wave 2 analysis twice was not deterministic")
	}
	if !reflect.DeepEqual(r1.Raw, r2.Raw) {
		t.Fatal("raw evidence across two Wave 2 runs was not deterministic")
	}

	wave2Types := []string{
		model.EventMemoryKernelCallback,
		model.EventMemoryKernelHook,
		model.EventMemoryKernelModule,
		model.EventMemoryOrphanKernelThread,
		model.EventMemoryKernelTimer,
		model.EventMemorySyscallEvasion,
		model.EventMemoryETWPatch,
		model.EventMemorySkeletonKey,
		model.EventMemoryVADRegion,
	}
	for _, et := range wave2Types {
		if got := only(r1.Events, et); len(got) == 0 {
			t.Errorf("expected at least 1 event of type %s", et)
		}
	}

	// Without a readable snapshot time, none of the snapshot-bound Wave 2 events
	// should emit and artifactRowCount must account for all 13 plugins.
	noSnap := memory.Analysis{
		Schema:  memory.AnalysisSchema,
		Info:    map[string]string{},
		Plugins: a.Plugins,
	}
	evsNoSnap := parseAll(t, noSnap)
	for _, et := range wave2Types {
		if got := only(evsNoSnap, et); len(got) != 0 {
			t.Errorf("without SystemTime, %s emitted %d events, want 0", et, len(got))
		}
	}
	rowsMap := map[string][]map[string]any{}
	for _, p := range a.Plugins {
		rowsMap[p.Logical] = p.Rows
	}
	if got := artifactRowCount(rowsMap); got != 13 {
		t.Errorf("artifactRowCount for 13 Wave 2 plugins = %d, want 13", got)
	}
}
