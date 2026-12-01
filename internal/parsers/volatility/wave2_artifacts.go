package volatility

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

const maxVadRegionsPerPID = 64

// coreSSDTModules are the core Windows kernel binaries expected to back valid
// SSDT entries. Anything outside this set (or empty/UNKNOWN) is emitted as a
// potential kernel hook.
var coreSSDTModules = map[string]bool{
	"ntoskrnl":       true,
	"ntoskrnl.exe":   true,
	"ntkrnlmp":       true,
	"ntkrnlmp.exe":   true,
	"win32k":         true,
	"win32k.sys":     true,
	"win32kbase":     true,
	"win32kbase.sys": true,
	"win32kfull":     true,
	"win32kfull.sys": true,
}

// standardIRPFrameworkModules are core Windows kernel and driver-framework
// modules that legitimately supply default or forwarded IRP major-function
// handlers for other drivers.
var standardIRPFrameworkModules = map[string]bool{
	"ntoskrnl":     true,
	"ntoskrnl.exe": true,
	"ntkrnlmp":     true,
	"ntkrnlmp.exe": true,
	"hal":          true,
	"hal.dll":      true,
	"wdf01000":     true,
	"wdf01000.sys": true,
	"classpnp":     true,
	"classpnp.sys": true,
	"storport":     true,
	"storport.sys": true,
	"ndis":         true,
	"ndis.sys":     true,
	"ks":           true,
	"ks.sys":       true,
	"portcls":      true,
	"portcls.sys":  true,
	"fltmgr":       true,
	"fltmgr.sys":   true,
	"usbhub":       true,
	"usbhub.sys":   true,
	"usbhub3":      true,
	"usbhub3.sys":  true,
	"pci":          true,
	"pci.sys":      true,
	"acpi":         true,
	"acpi.sys":     true,
}

// coreTimerModules are standard Windows OS kernel modules whose routine kernel
// timers are filtered out to keep SQLite compact while preserving unbacked and
// third-party/anomalous timer entries.
var coreTimerModules = map[string]bool{
	"ntoskrnl":     true,
	"ntoskrnl.exe": true,
	"ntkrnlmp":     true,
	"ntkrnlmp.exe": true,
	"hal":          true,
	"hal.dll":      true,
	"tcpip":        true,
	"tcpip.sys":    true,
	"ndis":         true,
	"ndis.sys":     true,
	"fltmgr":       true,
	"fltmgr.sys":   true,
	"dxgkrnl":      true,
	"dxgkrnl.sys":  true,
	"storport":     true,
	"storport.sys": true,
	"classpnp":     true,
	"classpnp.sys": true,
	"wdf01000":     true,
	"wdf01000.sys": true,
	"ksecdd":       true,
	"ksecdd.sys":   true,
	"cng":          true,
	"cng.sys":      true,
	"afd":          true,
	"afd.sys":      true,
	"http":         true,
	"http.sys":     true,
	"srv2":         true,
	"srv2.sys":     true,
	"mrxsmb":       true,
	"mrxsmb.sys":   true,
	"rdpdr":        true,
	"rdpdr.sys":    true,
	"clfs":         true,
	"clfs.sys":     true,
	"volmgr":       true,
	"volmgr.sys":   true,
	"mountmgr":     true,
	"mountmgr.sys": true,
	"ntfs":         true,
	"ntfs.sys":     true,
}

func firstHexNorm(r map[string]any, keys ...string) string {
	k, ok := lookupAnyField(r, keys...)
	if !ok {
		return ""
	}
	if h := hexOf(r, k); h != "" {
		return normalizePlaceholder(h)
	}
	// Windows x64 kernel virtual addresses (e.g. 0xfffff800...) exceed hexOf's
	// 1e18 guard when Volatility 3 emits them as JSON numbers.
	if v, ok := r[k].(float64); ok && v >= 0 && v < 0x1p64 {
		return "0x" + strconv.FormatUint(uint64(v), 16)
	}
	return ""
}

func firstPID(r map[string]any) (int64, bool) {
	k, ok := lookupAnyField(r, "PID", "Pid", "Process ID", "ProcessId")
	if !ok {
		return 0, false
	}
	pid, ok := intv(r, k)
	if !ok || pid < 0 || pid > 1<<32 {
		return 0, false
	}
	return pid, true
}

func isUnknownModule(m string) bool {
	n := strings.ToLower(normalizePlaceholder(m))
	switch n {
	case "", "unknown", "<unknown>", "(unknown)", "unmapped", "none":
		return true
	}
	return false
}

// normalizedDriverStem returns a lowercased driver/module basename with common
// Windows executable/driver extensions stripped so "\Driver\Disk" and
// "disk.sys" compare equal.
func normalizedDriverStem(s string) string {
	b := strings.ToLower(strings.TrimSpace(baseName(normalizePlaceholder(s))))
	for _, ext := range []string{".sys", ".exe", ".dll"} {
		if strings.HasSuffix(b, ext) {
			return strings.TrimSuffix(b, ext)
		}
	}
	return b
}

func isTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "1", "yes":
		return true
	}
	return false
}

func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "false", "0", "no":
		return true
	}
	return false
}

// ---- kernel callbacks

// mapCallbacks maps kernel notification callbacks from windows.callbacks.Callbacks.
func mapCallbacks(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.callbacks.Callbacks"
	}
	for i, r := range rows {
		cbType := normalizePlaceholder(firstStr(r, "Type", "CallbackType", "Callback Type"))
		cbAddr := firstHexNorm(r, "Callback", "Address", "VirtualAddress")
		if cbType == "" && cbAddr == "" {
			*skipped++
			continue
		}
		module := normalizePlaceholder(firstStr(r, "Module", "Owner", "Driver"))
		symbol := normalizePlaceholder(firstStr(r, "Symbol", "Function"))
		detail := normalizePlaceholder(firstStr(r, "Detail", "Details", "Notes"))

		extra := memoryExtra(snapshot)
		extra["callback_type"] = clip(cbType, 128)
		extra["callback_address"] = cbAddr
		extra["module"] = clip(module, 256)
		extra["symbol"] = clip(symbol, 256)
		extra["detail"] = clip(detail, 512)
		extra["memory_source"] = "windows.callbacks"
		extra["claim_note"] = "The kernel notification callback was registered in memory at capture. OS components, security products, and kernel drivers register callbacks routinely; an unbacked or unfamiliar callback target warrants inspection against loaded drivers."

		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryKernelCallback,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			Confidence:      0.75,
			SourceReference: sourceRef(plugin, i, 0),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// ---- kernel hooks (SSDT & Driver IRP)

// mapSSDT maps anomalous System Service Descriptor Table entries from
// windows.ssdt.SSDT, filtering out standard core Windows kernel targets.
func mapSSDT(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.ssdt.SSDT"
	}
	for i, r := range rows {
		index := normalizePlaceholder(firstStr(r, "Index"))
		addr := firstHexNorm(r, "Address")
		module := normalizePlaceholder(firstStr(r, "Module"))
		symbol := normalizePlaceholder(firstStr(r, "Symbol", "Function"))
		if index == "" && addr == "" && module == "" && symbol == "" {
			*skipped++
			continue
		}
		if !isUnknownModule(module) && coreSSDTModules[strings.ToLower(baseName(module))] {
			continue
		}

		extra := memoryExtra(snapshot)
		extra["hook_kind"] = "ssdt"
		extra["index"] = clip(index, 32)
		extra["driver_name"] = "ntoskrnl"
		extra["target_module"] = clip(module, 256)
		extra["symbol"] = clip(symbol, 256)
		extra["address"] = addr
		extra["memory_source"] = "windows.ssdt"
		extra["claim_note"] = "The System Service Descriptor Table (SSDT) entry resolved outside core Windows kernel modules at capture. Non-core or unbacked SSDT handlers can indicate a kernel rootkit hook, though legacy security products on older Windows builds may also hook SSDT entries."

		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryKernelHook,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			Confidence:      0.7,
			SourceReference: sourceRef(plugin, i, 0),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// mapDriverIRP maps anomalous driver IRP major-function handlers from
// windows.driverirp.DriverIrp, filtering out self-owned handlers and standard
// Windows IRP forwarding frameworks.
func mapDriverIRP(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.driverirp.DriverIrp"
	}
	for i, r := range rows {
		offset := firstHexNorm(r, "Offset")
		driverName := normalizePlaceholder(firstStr(r, "Driver Name", "Driver"))
		irp := normalizePlaceholder(firstStr(r, "IRP", "MajorFunction", "Major Function"))
		addr := firstHexNorm(r, "Address")
		module := normalizePlaceholder(firstStr(r, "Module"))
		symbol := normalizePlaceholder(firstStr(r, "Symbol"))
		if driverName == "" && irp == "" && addr == "" {
			*skipped++
			continue
		}

		lowerSym := strings.ToLower(symbol)
		if strings.Contains(lowerSym, "iopinvaliddevicerequest") || strings.Contains(lowerSym, "wdfversionbind") {
			continue
		}

		if !isUnknownModule(module) {
			if driverName == "" {
				continue
			}
			modBase := strings.ToLower(baseName(module))
			if standardIRPFrameworkModules[modBase] {
				continue
			}
			if normalizedDriverStem(driverName) == normalizedDriverStem(module) {
				continue
			}
		}

		extra := memoryExtra(snapshot)
		extra["hook_kind"] = "driver_irp"
		extra["major_function"] = clip(irp, 128)
		extra["driver_name"] = clip(driverName, 256)
		extra["target_module"] = clip(module, 256)
		extra["symbol"] = clip(symbol, 256)
		extra["address"] = addr
		extra["offset"] = offset
		extra["memory_source"] = "windows.driverirp"
		extra["claim_note"] = "The driver IRP major-function handler resolved outside its owning driver and standard Windows IRP forwarding frameworks at capture. Filter drivers and security software can legitimately redirect IRPs, while unbacked or unexpected targets can indicate a kernel hook."

		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryKernelHook,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			Confidence:      0.7,
			SourceReference: sourceRef(plugin, i, 0),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// ---- kernel modules (loaded & unloaded)

// mapModules maps loaded kernel modules from windows.modules.Modules.
func mapModules(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.modules.Modules"
	}
	for i, r := range rows {
		offset := firstHexNorm(r, "Offset")
		base := firstHexNorm(r, "Base")
		size := firstHexNorm(r, "Size")
		name := normalizePlaceholder(firstStr(r, "Name", "Driver Name"))
		fullPath := normalizePlaceholder(firstStr(r, "Path", "FullDllName", "FullName"))
		fileOut := normalizePlaceholder(firstStr(r, "File output", "FileOutput"))
		if name == "" && fullPath == "" && base == "" {
			*skipped++
			continue
		}
		if name == "" && fullPath != "" {
			name = baseName(fullPath)
		}

		extra := memoryExtra(snapshot)
		extra["module_state"] = "loaded"
		extra["driver_name"] = clip(name, 256)
		extra["full_dll_name"] = clip(fullPath, maxFieldLen)
		extra["base"] = base
		extra["size"] = size
		extra["end_address"] = ""
		if offset != "" {
			extra["offset"] = offset
		}
		if fileOut != "" {
			extra["file_output"] = clip(fileOut, 256)
		}
		extra["memory_source"] = "windows.modules"
		extra["claim_note"] = "The kernel module was present in the OS loaded-module list (PsLoadedModuleList) at capture. Presence in memory shows the driver was loaded at the snapshot, not when it was installed or whether it was malicious."

		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryKernelModule,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			FilePath:        clip(fullPath, maxFieldLen),
			Confidence:      0.85,
			SourceReference: sourceRef(plugin, i, 0),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// mapUnloadedModules maps recently unloaded kernel drivers from
// windows.unloadedmodules.UnloadedModules.
func mapUnloadedModules(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.unloadedmodules.UnloadedModules"
	}
	for i, r := range rows {
		name := normalizePlaceholder(firstStr(r, "Name", "Driver Name"))
		base := firstHexNorm(r, "StartAddress", "Start Address", "Base")
		endAddr := firstHexNorm(r, "EndAddress", "End Address")
		if name == "" && base == "" {
			*skipped++
			continue
		}

		ts := snapshot
		basis := "memory_snapshot"
		for _, timeKey := range []string{"Time", "UnloadTime", "TimeUnloaded"} {
			if k, ok := lookupAnyField(r, timeKey); ok {
				if t, ok := recordTime(r, "module_unload_time", k, &basis); ok {
					ts = t
					break
				}
			}
		}

		extra := memoryExtra(snapshot)
		extra["timestamp_basis"] = basis
		extra["timestamp"] = ts.Format(time.RFC3339Nano)
		extra["module_state"] = "unloaded"
		extra["driver_name"] = clip(name, 256)
		extra["full_dll_name"] = ""
		extra["base"] = base
		extra["size"] = ""
		extra["end_address"] = endAddr
		extra["memory_source"] = "windows.unloadedmodules"
		extra["claim_note"] = "The kernel module appeared in Windows' MmUnloadedDrivers ring buffer at capture, recording a driver that was loaded and subsequently unloaded. BYOVD loaders and legitimate installers alike load and unload temporary drivers."

		add(model.Event{
			Timestamp:       ts,
			EventType:       model.EventMemoryKernelModule,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			Confidence:      0.8,
			SourceReference: sourceRef(plugin, i, 0),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// ---- orphan kernel threads

// mapOrphanKernelThreads maps unbacked kernel threads reported by
// windows.orphan_kernel_threads.
func mapOrphanKernelThreads(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.orphan_kernel_threads.Threads"
	}
	for i, r := range rows {
		tid := normalizePlaceholder(firstStr(r, "TID", "ThreadId", "Thread ID"))
		startAddr := firstHexNorm(r, "StartAddress", "Start Address", "Address")
		if tid == "" && startAddr == "" {
			*skipped++
			continue
		}
		startPath := normalizePlaceholder(firstStr(r, "StartPath", "Start Path", "Path"))
		driver := normalizePlaceholder(firstStr(r, "Driver", "Module", "Owner"))
		symbol := normalizePlaceholder(firstStr(r, "Symbol", "Function"))
		notes := normalizePlaceholder(firstStr(r, "Notes", "Reason", "Detail"))
		pid, _ := firstPID(r)

		extra := memoryExtra(snapshot)
		extra["tid"] = clip(tid, 32)
		extra["start_address"] = startAddr
		extra["start_path"] = clip(startPath, maxFieldLen)
		extra["driver_name"] = clip(driver, 256)
		extra["symbol"] = clip(symbol, 256)
		extra["notes"] = clip(notes, 1024)
		extra["memory_source"] = "windows.orphan_kernel_threads"
		extra["claim_note"] = "The kernel thread's start address fell outside any loaded kernel module at capture. While manually mapped kernel code and rootkits exhibit this pattern, some anti-cheat and security drivers also allocate unbacked kernel stubs."

		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryOrphanKernelThread,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			PID:             pid,
			FilePath:        clip(startPath, maxFieldLen),
			Confidence:      0.75,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// ---- kernel timers

// mapTimers maps anomalous kernel timers (unbacked or non-core module timers)
// from windows.timers.Timers.
func mapTimers(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.timers.Timers"
	}
	for i, r := range rows {
		offset := firstHexNorm(r, "Offset")
		dueTime := normalizePlaceholder(firstStr(r, "DueTime", "Due Time"))
		period := normalizePlaceholder(firstStr(r, "Period(ms)", "Period", "Period (ms)"))
		signaled := normalizePlaceholder(firstStr(r, "Signaled"))
		routine := firstHexNorm(r, "Routine", "Address")
		module := normalizePlaceholder(firstStr(r, "Module", "Driver"))
		if offset == "" && routine == "" && module == "" {
			*skipped++
			continue
		}

		unknownMod := isUnknownModule(module)
		if !unknownMod {
			if routine == "" || coreTimerModules[strings.ToLower(baseName(module))] {
				continue
			}
		}

		extra := memoryExtra(snapshot)
		extra["offset"] = offset
		extra["due_time"] = clip(dueTime, 64)
		extra["period"] = clip(period, 32)
		extra["signaled"] = clip(signaled, 32)
		extra["routine"] = routine
		extra["module"] = clip(module, 256)
		extra["memory_source"] = "windows.timers"
		extra["claim_note"] = "The kernel timer (KTIMER) and DPC routine were active in memory at capture. Timers pointing into unbacked memory or unfamiliar drivers can indicate kernel persistence or periodic rootkit execution."

		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryKernelTimer,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			Confidence:      0.7,
			SourceReference: sourceRef(plugin, i, 0),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// ---- syscall evasion (direct / indirect / unhooked)

// mapSyscallEvasion maps direct, indirect, and unhooked system-call evasion
// findings from Volatility 3's syscall evasion plugins.
func mapSyscallEvasion(rows []map[string]any, plugin, memSource, evasionKind string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		switch evasionKind {
		case "direct_syscall":
			plugin = "windows.malware.direct_system_calls.DirectSystemCalls"
		case "indirect_syscall":
			plugin = "windows.malware.indirect_system_calls.IndirectSystemCalls"
		default:
			plugin = "windows.malware.unhooked_system_calls.UnhookedSystemCalls"
		}
	}
	for i, r := range rows {
		pid, ok := firstPID(r)
		if !ok {
			*skipped++
			continue
		}
		proc := normalizePlaceholder(firstStr(r, "Process", "ProcessName", "ImageFileName"))
		dll := normalizePlaceholder(firstStr(r, "DLL", "Module", "DllName", "Dll"))
		fn := normalizePlaceholder(firstStr(r, "Function", "API", "Symbol", "Syscall", "Name"))
		addr := firstHexNorm(r, "Address", "VirtualAddress", "Offset", "Base")
		targetAddr := firstHexNorm(r, "TargetAddress", "Target", "JumpTarget", "SyscallAddress")
		detail := normalizePlaceholder(firstStr(r, "Detail", "Notes", "Reason", "Disasm", "Disassembly"))
		if dll == "" && fn == "" && addr == "" && targetAddr == "" && detail == "" {
			*skipped++
			continue
		}

		extra := memoryExtra(snapshot)
		extra["evasion_kind"] = evasionKind
		extra["pid"] = strconv.FormatInt(pid, 10)
		extra["process"] = clip(proc, 256)
		extra["dll"] = clip(dll, 256)
		extra["function"] = clip(fn, 256)
		extra["address"] = addr
		extra["target_address"] = targetAddr
		extra["detail"] = clip(detail, 1024)
		extra["memory_source"] = memSource
		extra["claim_note"] = "The process memory exhibited system-call evasion indicators (direct, indirect, or unhooked syscalls) at capture. Adversaries use these techniques to bypass user-mode EDR hooks; some packers, security tools, or runtimes can produce similar instruction patterns."

		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemorySyscallEvasion,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			PID:             pid,
			ProcessName:     clip(proc, 256),
			Confidence:      0.75,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// ---- ETW patching

// mapETWPatch maps in-memory ETW telemetry patches from windows.etwpatch.EtwPatch.
func mapETWPatch(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.etwpatch.EtwPatch"
	}
	for i, r := range rows {
		pid, ok := firstPID(r)
		if !ok {
			*skipped++
			continue
		}
		patched := firstStr(r, "Patched", "IsPatched")
		if isFalsy(patched) {
			continue
		}
		proc := normalizePlaceholder(firstStr(r, "Process", "ProcessName", "ImageFileName"))
		dll := normalizePlaceholder(firstStr(r, "DLL", "Module", "Dll"))
		fn := normalizePlaceholder(firstStr(r, "Function", "Symbol", "API"))
		addr := firstHexNorm(r, "Address", "Offset", "VirtualAddress")
		opcode := normalizePlaceholder(firstStr(r, "Opcode", "Bytes", "Disasm", "Disassembly"))
		detail := normalizePlaceholder(firstStr(r, "Detail", "Notes", "Reason"))
		if detail == "" {
			detail = normalizePlaceholder(patched)
		}
		if fn == "" && addr == "" && opcode == "" && detail == "" {
			*skipped++
			continue
		}

		extra := memoryExtra(snapshot)
		extra["pid"] = strconv.FormatInt(pid, 10)
		extra["process"] = clip(proc, 256)
		extra["dll"] = clip(dll, 256)
		extra["function"] = clip(fn, 256)
		extra["address"] = addr
		extra["opcode"] = clip(opcode, 512)
		extra["detail"] = clip(detail, 1024)
		extra["memory_source"] = "windows.etwpatch"
		extra["claim_note"] = "An ETW telemetry function (such as EtwEventWrite) appeared patched in process memory at capture. Patching ETW in user mode is commonly used to suppress process telemetry, though verification of the modified bytes is required."

		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryETWPatch,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			PID:             pid,
			ProcessName:     clip(proc, 256),
			Confidence:      0.85,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// ---- Skeleton Key check

func isSkeletonKeyFuncAnomalous(val string) bool {
	low := strings.ToLower(normalizePlaceholder(val))
	if low == "" {
		return false
	}
	for _, kw := range []string{
		"patch", "hook", "not found", "notfound", "missing", "tamper",
		"modified", "mismatch", "unknown", "suspicious", "anomal", "false",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// mapSkeletonKey maps anomalous LSASS Skeleton Key findings from
// windows.malware.skeleton_key_check, skipping clean negative rows.
func mapSkeletonKey(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.malware.skeleton_key_check.Skeleton_Key_Check"
	}
	for i, r := range rows {
		pid, ok := firstPID(r)
		if !ok {
			*skipped++
			continue
		}
		proc := normalizePlaceholder(firstStr(r, "Process", "ProcessName"))
		found := normalizePlaceholder(firstStr(r, "Skeleton Key Found", "skeleton_key_found", "SkeletonKeyFound", "Found"))
		rc4Init := normalizePlaceholder(firstStr(r, "rc4HmacInitialize", "rc4_hmac_initialize", "Rc4HmacInitialize"))
		rc4Decrypt := normalizePlaceholder(firstStr(r, "rc4HmacDecrypt", "rc4_hmac_decrypt", "Rc4HmacDecrypt"))
		detail := normalizePlaceholder(firstStr(r, "Detail", "Notes", "Reason"))

		anomalous := isTruthy(found) || isSkeletonKeyFuncAnomalous(rc4Init) || isSkeletonKeyFuncAnomalous(rc4Decrypt)
		if !anomalous {
			continue
		}

		extra := memoryExtra(snapshot)
		extra["pid"] = strconv.FormatInt(pid, 10)
		extra["process"] = clip(proc, 256)
		extra["skeleton_key_found"] = clip(found, 32)
		extra["rc4_hmac_initialize"] = clip(rc4Init, 256)
		extra["rc4_hmac_decrypt"] = clip(rc4Decrypt, 256)
		extra["detail"] = clip(detail, 1024)
		extra["memory_source"] = "windows.skeleton_key_check"
		extra["claim_note"] = "Skeleton Key check inspects cryptdll.dll RC4-HMAC Kerberos functions inside LSASS for in-memory patching. An anomalous result is a high-severity credential-access indicator and requires verification against LSASS memory and domain controller security logs."

		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemorySkeletonKey,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			PID:             pid,
			ProcessName:     clip(proc, 256),
			Confidence:      0.9,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// ---- VAD info (high-signal anomalous regions only, capped per PID)

func looksLikePEFile(fileName string) bool {
	low := strings.ToLower(strings.TrimSpace(fileName))
	return strings.HasSuffix(low, ".dll") || strings.HasSuffix(low, ".exe") || strings.HasSuffix(low, ".ocx")
}

// classifyVadAnomaly classifies a VAD row into one of the three high-signal
// anomaly categories (with priority 0=highest) or returns "", -1 for benign
// regions that must be filtered out.
func classifyVadAnomaly(fileName, protection, privateMem string) (anomaly string, priority int, conf float64) {
	protUpper := strings.ToUpper(protection)
	isPrivate := isTruthy(privateMem)
	isExecRW := strings.Contains(protUpper, "EXECUTE_READWRITE")
	isExecWC := strings.Contains(protUpper, "EXECUTE_WRITECOPY")
	isExec := strings.Contains(protUpper, "EXECUTE")

	if fileName != "" && looksLikePEFile(fileName) && (isExecRW || isExecWC) && (isPrivate || isExecRW) {
		return "module_stomping_candidate", 0, 0.75
	}
	if isPrivate && isExecRW {
		return "private_rwx", 1, 0.65
	}
	if fileName == "" && isPrivate && isExec {
		return "unbacked_exec", 2, 0.55
	}
	return "", -1, 0
}

type vadCandidate struct {
	rowIdx     int
	row        map[string]any
	pid        int64
	proc       string
	startVPN   string
	endVPN     string
	tag        string
	protection string
	privateMem string
	fileName   string
	anomaly    string
	priority   int
	confidence float64
}

// mapVadInfo maps high-signal anomalous VAD regions from windows.vadinfo.VadInfo,
// filtering out routine mappings and capping emissions per process so JIT-heavy
// processes cannot flood storage.
func mapVadInfo(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.vadinfo.VadInfo"
	}

	var pidOrder []int64
	byPID := map[int64][]vadCandidate{}

	for i, r := range rows {
		pid, ok := firstPID(r)
		if !ok {
			*skipped++
			continue
		}
		protection := normalizePlaceholder(firstStr(r, "Protection"))
		if protection == "" {
			continue
		}
		privateMem := normalizePlaceholder(firstStr(r, "PrivateMemory", "Private Memory"))
		fileName := normalizePlaceholder(firstStr(r, "File", "FileName", "MappedPath"))

		anomaly, prio, conf := classifyVadAnomaly(fileName, protection, privateMem)
		if anomaly == "" {
			continue
		}

		if _, seen := byPID[pid]; !seen {
			pidOrder = append(pidOrder, pid)
		}
		byPID[pid] = append(byPID[pid], vadCandidate{
			rowIdx:     i,
			row:        r,
			pid:        pid,
			proc:       normalizePlaceholder(firstStr(r, "Process", "ProcessName")),
			startVPN:   firstHexNorm(r, "Start VPN", "StartVPN", "Start"),
			endVPN:     firstHexNorm(r, "End VPN", "EndVPN", "End"),
			tag:        normalizePlaceholder(firstStr(r, "Tag")),
			protection: protection,
			privateMem: privateMem,
			fileName:   fileName,
			anomaly:    anomaly,
			priority:   prio,
			confidence: conf,
		})
	}

	for _, pid := range pidOrder {
		cands := byPID[pid]
		if len(cands) > maxVadRegionsPerPID {
			sort.SliceStable(cands, func(i, j int) bool {
				return cands[i].priority < cands[j].priority
			})
			cands = cands[:maxVadRegionsPerPID]
		}
		for _, c := range cands {
			extra := memoryExtra(snapshot)
			extra["pid"] = strconv.FormatInt(c.pid, 10)
			extra["process"] = clip(c.proc, 256)
			extra["start_vpn"] = c.startVPN
			extra["end_vpn"] = c.endVPN
			extra["tag"] = clip(c.tag, 32)
			extra["protection"] = clip(c.protection, 64)
			extra["private_memory"] = clip(c.privateMem, 16)
			extra["file_name"] = clip(c.fileName, maxFieldLen)
			extra["vad_anomaly"] = c.anomaly
			extra["memory_source"] = "windows.vadinfo"
			extra["claim_note"] = "The Virtual Address Descriptor (VAD) region exhibited anomalous executable permissions or backing at capture. Private RWX, unbacked executable memory, and modified mapped modules are common in code injection and module stomping, though JIT runtimes and packers can also create executable private regions."

			add(model.Event{
				Timestamp:       snapshot,
				EventType:       model.EventMemoryVADRegion,
				ArtifactType:    model.ArtifactMemoryAnalysis,
				Parser:          parserName,
				PID:             c.pid,
				ProcessName:     clip(c.proc, 256),
				FilePath:        clip(c.fileName, maxFieldLen),
				Confidence:      c.confidence,
				SourceReference: sourceRef(plugin, c.rowIdx, c.pid),
				Extra:           extra,
			}, rawJSON(plugin, c.row))
		}
	}
}
