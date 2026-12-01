package volatility

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

// Event types for the high-value plugins that run beside the original
// process, service and file set. They are declared here, beside the code
// that produces them; internal/detect declares the same literals beside the
// rules that read them, and tests in both packages pin the strings.
const (
	// EventMemoryPsXView is one process as the four enumerations saw it.
	EventMemoryPsXView = "memory_psxview"
	// EventMemoryHollowing is a hollowprocesses note.
	EventMemoryHollowing = "memory_process_hollowing_signal"
	// EventMemoryGhosting is a process or section whose image file is
	// deleted or pending deletion.
	EventMemoryGhosting = "memory_process_ghosting_signal"
	// EventMemoryMasquerade is a process whose PEB path or command line
	// does not agree with the kernel's record of it.
	EventMemoryMasquerade = "memory_process_masquerade_signal"
	// EventMemoryUnlinkedModule is an MZ module present in memory but
	// absent from the loader's lists, or with no file behind it.
	EventMemoryUnlinkedModule = "memory_unlinked_module"
	// EventMemorySuspiciousThread is a thread whose start address is in an
	// unexpected region.
	EventMemorySuspiciousThread = "memory_suspicious_thread"
	// EventMemoryHiddenService is a service found by pool scanning but not
	// by walking the service list.
	EventMemoryHiddenService = "memory_hidden_service"
	// EventMemoryDriverWithoutModule is a driver whose start address does
	// not fall in any module the kernel lists.
	EventMemoryDriverWithoutModule = "memory_driver_without_module"
	// EventMemorySession is one process's session and logged-on user.
	EventMemorySession = "memory_session"
	// EventMemoryProcessSIDs is one process's token SIDs, summarised.
	EventMemoryProcessSIDs = "memory_process_sids"
	// EventMemoryPrivilege is one enabled, risky privilege a process holds.
	EventMemoryPrivilege = "memory_privilege"
	// EventMemoryDLL is one DLL a process had loaded from an unusual path.
	EventMemoryDLL = "memory_dll"
	// EventMemoryUserAssist is one UserAssist value entry. Explorer records
	// that a program was launched through the shell.
	EventMemoryUserAssist = "memory_userassist"
	// EventMemoryScheduledTask is one registered scheduled task.
	EventMemoryScheduledTask = "memory_scheduled_task"
	// EventMemoryShimcache is one application-compatibility cache entry.
	EventMemoryShimcache = "memory_shimcache"
	// EventMemoryAmcache is one Amcache inventory entry.
	EventMemoryAmcache = "memory_amcache"
	// EventMemoryHive is one registry hive the kernel had mounted.
	EventMemoryHive = "memory_hive"
)

// memoryRiskyPrivileges are the enabled privileges worth a review lead: they
// allow reading another process, impersonating a client, loading a driver,
// acting as the machine account or bypassing file ACLs. The set is explicit
// so a privilege outside it cannot leak in through a typo.
var memoryRiskyPrivileges = map[string]bool{
	"SeDebugPrivilege":              true,
	"SeImpersonatePrivilege":        true,
	"SeLoadDriverPrivilege":         true,
	"SeTcbPrivilege":                true,
	"SeBackupPrivilege":             true,
	"SeRestorePrivilege":            true,
	"SeTakeOwnershipPrivilege":      true,
	"SeCreateTokenPrivilege":        true,
	"SeAssignPrimaryTokenPrivilege": true,
}

// privilegedSIDs are the token groups whose presence is worth keeping in the
// compact per-process summary.
var privilegedSIDs = map[string]bool{
	"S-1-5-18":     true, // LOCAL SYSTEM
	"S-1-5-19":     true, // LOCAL SERVICE
	"S-1-5-20":     true, // NETWORK SERVICE
	"S-1-5-32-544": true, // Administrators
	"S-1-5-32-548": true, // Account Operators
	"S-1-5-32-549": true, // Server Operators
	"S-1-5-32-550": true, // Print Operators
	"S-1-5-32-551": true, // Backup Operators
	"S-1-5-32-552": true, // Replicators
}

// artifactEvents maps the high-value plugins' rows. It is only called when the
// image's system time could be read: every one of these is a state observed at
// the snapshot unless the plugin itself records a time.
func artifactEvents(rowsOf map[string][]map[string]any, pluginName map[string]string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	mapPsXView(rowsOf["psxview"], pluginName["psxview"], snapshot, add, skipped)
	mapHollowProcesses(rowsOf["hollowprocesses"], pluginName["hollowprocesses"], snapshot, add, skipped)
	mapProcessGhosting(rowsOf["processghosting"], pluginName["processghosting"], snapshot, add, skipped)
	mapPebMasquerade(rowsOf["pebmasquerade"], pluginName["pebmasquerade"], snapshot, add, skipped)
	mapLdrModules(rowsOf["ldrmodules"], pluginName["ldrmodules"], snapshot, add, skipped)
	mapSuspiciousThreads(rowsOf["suspicious_threads"], pluginName["suspicious_threads"], snapshot, add, skipped)
	mapSvcDiff(rowsOf["svcdiff"], pluginName["svcdiff"], snapshot, add, skipped)
	mapDriverModule(rowsOf["drivermodule"], pluginName["drivermodule"], snapshot, add, skipped)
	mapSessions(rowsOf["sessions"], pluginName["sessions"], snapshot, add, skipped)
	mapGetSIDs(rowsOf["getsids"], pluginName["getsids"], snapshot, add, skipped)
	mapPrivileges(rowsOf["privileges"], pluginName["privileges"], snapshot, add, skipped)
	mapDllList(rowsOf["dlllist"], pluginName["dlllist"], snapshot, add, skipped)
	mapUserAssist(rowsOf["userassist"], pluginName["userassist"], snapshot, add, skipped)
	mapScheduledTasks(rowsOf["scheduled_tasks"], pluginName["scheduled_tasks"], snapshot, add, skipped)
	mapShimcache(rowsOf["shimcachemem"], pluginName["shimcachemem"], snapshot, add, skipped)
	mapAmcache(rowsOf["amcache"], pluginName["amcache"], snapshot, add, skipped)
	mapHiveList(rowsOf["hivelist"], pluginName["hivelist"], snapshot, add, skipped)
	mapEnvars(rowsOf["envars"], pluginName["envars"], snapshot, add, skipped)
	mapHandles(rowsOf["handles"], pluginName["handles"], snapshot, add, skipped)
	mapMutantScan(rowsOf["mutantscan"], pluginName["mutantscan"], snapshot, add, skipped)
	mapCrashInfo(rowsOf["crashinfo"], pluginName["crashinfo"], snapshot, add, skipped)
	mapVadYaraScan(rowsOf["vadyarascan"], pluginName["vadyarascan"], "windows.vadyarascan", snapshot, add, skipped)
	mapVadYaraScan(rowsOf["yarascan"], pluginName["yarascan"], "windows.yarascan", snapshot, add, skipped)
	mapCallbacks(rowsOf["callbacks"], pluginName["callbacks"], snapshot, add, skipped)
	mapSSDT(rowsOf["ssdt"], pluginName["ssdt"], snapshot, add, skipped)
	mapDriverIRP(rowsOf["driverirp"], pluginName["driverirp"], snapshot, add, skipped)
	mapModules(rowsOf["modules"], pluginName["modules"], snapshot, add, skipped)
	mapUnloadedModules(rowsOf["unloadedmodules"], pluginName["unloadedmodules"], snapshot, add, skipped)
	mapOrphanKernelThreads(rowsOf["orphan_kernel_threads"], pluginName["orphan_kernel_threads"], snapshot, add, skipped)
	mapTimers(rowsOf["timers"], pluginName["timers"], snapshot, add, skipped)
	mapSyscallEvasion(rowsOf["direct_system_calls"], pluginName["direct_system_calls"], "windows.direct_system_calls", "direct_syscall", snapshot, add, skipped)
	mapSyscallEvasion(rowsOf["indirect_system_calls"], pluginName["indirect_system_calls"], "windows.indirect_system_calls", "indirect_syscall", snapshot, add, skipped)
	mapSyscallEvasion(rowsOf["unhooked_system_calls"], pluginName["unhooked_system_calls"], "windows.unhooked_system_calls", "unhooked_syscall", snapshot, add, skipped)
	mapETWPatch(rowsOf["etwpatch"], pluginName["etwpatch"], snapshot, add, skipped)
	mapSkeletonKey(rowsOf["skeleton_key_check"], pluginName["skeleton_key_check"], snapshot, add, skipped)
	mapVadInfo(rowsOf["vadinfo"], pluginName["vadinfo"], snapshot, add, skipped)
	mapCertificates(rowsOf["certificates"], pluginName["certificates"], snapshot, add, skipped)
	mapMFTScan(rowsOf["mftscan"], pluginName["mftscan"], snapshot, add, skipped)
	mapMFTScanADS(rowsOf["mftscan_ads"], pluginName["mftscan_ads"], snapshot, add, skipped)
	mapHashdumpPosture(rowsOf["hashdump"], pluginName["hashdump"], snapshot, add, skipped)
	mapCachedumpPosture(rowsOf["cachedump"], pluginName["cachedump"], snapshot, add, skipped)
}

// artifactRowCount is only used to report how many rows could not be mapped
// because the image carried no readable system time.
func artifactRowCount(rowsOf map[string][]map[string]any) int {
	n := 0
	for _, logical := range []string{
		"psxview", "hollowprocesses", "processghosting", "pebmasquerade", "ldrmodules",
		"suspicious_threads", "svcdiff", "drivermodule", "sessions", "getsids", "privileges",
		"dlllist", "userassist", "scheduled_tasks", "shimcachemem", "amcache", "hivelist",
		"envars", "handles", "mutantscan", "crashinfo", "vadyarascan", "yarascan",
		"callbacks", "ssdt", "driverirp", "modules", "unloadedmodules",
		"orphan_kernel_threads", "timers",
		"direct_system_calls", "indirect_system_calls", "unhooked_system_calls",
		"etwpatch", "skeleton_key_check", "vadinfo",
		"certificates", "mftscan", "mftscan_ads", "hashdump", "cachedump",
	} {
		n += len(rowsOf[logical])
	}
	return n
}

func validPID(r map[string]any) (int64, bool) {
	pid, ok := intv(r, "PID")
	if !ok || pid < 0 || pid > 1<<32 {
		return 0, false
	}
	return pid, true
}

func sourceRef(plugin string, row int, pid int64) string {
	if pid > 0 {
		return fmt.Sprintf("%s row %d pid %d", plugin, row, pid)
	}
	return fmt.Sprintf("%s row %d", plugin, row)
}

func memoryExtra(snapshot time.Time) map[string]string {
	return map[string]string{"timestamp_basis": "memory_snapshot", "timestamp": snapshot.Format(time.RFC3339Nano)}
}

// recordTime returns the plugin's own recorded time when it has a usable one.
func recordTime(r map[string]any, basisName, key string, basis *string) (time.Time, bool) {
	if t, ok := timeOf(r, key); ok {
		*basis = basisName
		return t, true
	}
	return time.Time{}, false
}

// ---- process-hiding plugins

// psxViewOffset reads the first column of psxview, whose header is
// "Offset(Virtual)" or "Offset(Physical)" depending on the plugin flag. The
// JSON key carries that exact header, so looking for "Offset" alone loses it.
func psxViewOffset(r map[string]any) string {
	for _, key := range []string{"Offset(Virtual)", "Offset(Physical)", "Offset"} {
		if v := hexOf(r, key); v != "" {
			return v
		}
	}
	return ""
}

func mapPsXView(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.malware.psxview.PsXView"
	}
	for i, r := range rows {
		pid, ok := validPID(r)
		if !ok {
			*skipped++
			continue
		}
		extra := memoryExtra(snapshot)
		extra["offset"] = psxViewOffset(r)
		extra["pslist"] = str(r, "pslist")
		extra["psscan"] = str(r, "psscan")
		extra["thrdscan"] = str(r, "thrdscan")
		extra["csrss"] = str(r, "csrss")
		extra["exit_time"] = clip(str(r, "Exit Time"), 64)
		extra["claim_note"] = "psxview compares four process enumerations. Absence from the active list can be an exited or smeared process as well as a hidden one; the row is a snapshot observation, not proof of hiding."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryPsXView, PID: pid,
			ProcessName: clip(str(r, "Name"), 256), Confidence: 0.5,
			SourceReference: sourceRef(plugin, i, pid), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

func mapHollowProcesses(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.malware.hollowprocesses.HollowProcesses"
	}
	for i, r := range rows {
		pid, ok := validPID(r)
		notes := strings.TrimSpace(str(r, "Notes"))
		if !ok || notes == "" {
			*skipped++
			continue
		}
		extra := memoryExtra(snapshot)
		extra["notes"] = notes
		extra["heuristic"] = "hollowprocesses compares the PEB image base and the VAD protection of the process executable; packers, protectors and some security products produce the same shape"
		extra["claim_note"] = "A hollowing note is a memory-layout discrepancy observed at capture, not proof that code was injected or run by an attacker."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryHollowing, PID: pid,
			ProcessName: clip(str(r, "Process"), 256), Confidence: 0.6,
			SourceReference: sourceRef(plugin, i, pid), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

func mapProcessGhosting(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.malware.processghosting.ProcessGhosting"
	}
	for i, r := range rows {
		pid, ok := validPID(r)
		if !ok {
			*skipped++
			continue
		}
		path := clip(str(r, "Path"), maxFieldLen)
		extra := memoryExtra(snapshot)
		extra["base"] = hexOf(r, "Base")
		extra["file_object"] = hexOf(r, "FILE_OBJECT")
		extra["delete_pending"] = str(r, "DeletePending")
		extra["delete_on_close"] = str(r, "DeleteOnClose")
		extra["image_path"] = path
		extra["claim_note"] = "A deleted or delete-pending image is how process ghosting works, but installers and updaters also delete their executables; the row shows the state at capture, not who created the file."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryGhosting, PID: pid,
			ProcessName: clip(str(r, "Process"), 256), FilePath: path, Confidence: 0.6,
			SourceReference: sourceRef(plugin, i, pid), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

func truncatedImageName(name string) bool {
	base := strings.ToLower(strings.TrimSpace(baseName(name)))
	if base == "" || strings.HasSuffix(base, ".exe") {
		return false
	}
	return len(base) == 14 || len(base) == 15
}

// imageNamesDiffer compares the kernel's ImageFileName with the PEB's path.
// The kernel field is a 15-byte buffer, so a 14/15-character name without
// .exe is compared as a prefix; everything else is compared whole.
func imageNamesDiffer(eprocess, pebPath string) bool {
	e := strings.ToLower(strings.TrimSpace(baseName(eprocess)))
	p := strings.ToLower(strings.TrimSpace(baseName(pebPath)))
	if e == "" || p == "" {
		return false
	}
	if truncatedImageName(e) {
		return !strings.HasPrefix(p, e)
	}
	return e != p
}

func mapPebMasquerade(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.malware.pebmasquerade.PebMasquerade"
	}
	for i, r := range rows {
		pid, ok := validPID(r)
		if !ok {
			*skipped++
			continue
		}
		eprocess := str(r, "EPROCESS_ImageFileName")
		pebPath := str(r, "PEB_ImageFilePath")
		pathSpoofed := str(r, "PEB_ImageFilePath_Spoofed") == "true"
		cmdSpoofed := str(r, "PEB_CommandLine_Spoofed") == "true"
		mismatch := imageNamesDiffer(eprocess, pebPath)
		if !pathSpoofed && !cmdSpoofed && !mismatch {
			continue
		}
		extra := memoryExtra(snapshot)
		extra["eprocess_image_file_name"] = clip(eprocess, 256)
		extra["seaudit_image_file_name"] = clip(str(r, "EPROCESS_SeAudit_ImageFileName"), maxFieldLen)
		extra["peb_image_path"] = clip(pebPath, maxFieldLen)
		extra["image_path_spoofed"] = strconv.FormatBool(pathSpoofed)
		extra["command_line_spoofed"] = strconv.FormatBool(cmdSpoofed)
		extra["name_mismatch"] = strconv.FormatBool(mismatch)
		extra["image_path"] = clip(pebPath, maxFieldLen)
		extra["claim_note"] = "The PEB is writable by the process. A spoofed or mismatched path is a real discrepancy in memory but can also come from a launcher, a compatibility shim or smeared pages; it is not proof of intent."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryMasquerade, PID: pid,
			ProcessName: clip(eprocess, 256), FilePath: clip(pebPath, maxFieldLen), Confidence: 0.55,
			SourceReference: sourceRef(plugin, i, pid), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

func mapLdrModules(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.malware.ldrmodules.LdrModules"
	}
	for i, r := range rows {
		pid, ok := intv(r, "Pid")
		if !ok || pid < 0 || pid > 1<<32 {
			*skipped++
			continue
		}
		inLoad := str(r, "InLoad") == "true"
		inInit := str(r, "InInit") == "true"
		inMem := str(r, "InMem") == "true"
		mapped := strings.TrimSpace(str(r, "MappedPath"))
		fileBacked := mapped != "" && !strings.EqualFold(mapped, "N/A") && !strings.HasPrefix(mapped, "<")
		unlinked := inMem && (!inLoad || !inInit)
		if !inMem || (!unlinked && fileBacked) {
			continue
		}
		extra := memoryExtra(snapshot)
		extra["base"] = hexOf(r, "Base")
		extra["in_load"] = strconv.FormatBool(inLoad)
		extra["in_init"] = strconv.FormatBool(inInit)
		extra["in_mem"] = strconv.FormatBool(inMem)
		extra["mapped_path"] = clip(mapped, maxFieldLen)
		extra["unlinked"] = strconv.FormatBool(unlinked)
		extra["file_backed"] = strconv.FormatBool(fileBacked)
		extra["image_path"] = clip(mapped, maxFieldLen)
		extra["claim_note"] = "ldrmodules compares the loader's load, initialisation and memory lists. A protector or packer can unlink a module legitimately; an MZ module with no file behind it is unusual but not by itself proof of a rootkit."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryUnlinkedModule, PID: pid,
			ProcessName: clip(str(r, "Process"), 256), FilePath: clip(mapped, maxFieldLen), Confidence: 0.5,
			SourceReference: sourceRef(plugin, i, pid), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

func mapSuspiciousThreads(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.malware.suspicious_threads.SuspiciousThreads"
	}
	for i, r := range rows {
		pid, ok := validPID(r)
		if !ok {
			*skipped++
			continue
		}
		extra := memoryExtra(snapshot)
		extra["tid"] = str(r, "TID")
		extra["context"] = clip(str(r, "Context"), 32)
		extra["address"] = hexOf(r, "Address")
		extra["vad_path"] = clip(str(r, "VAD Path"), maxFieldLen)
		extra["note"] = clip(str(r, "Note"), 1024)
		extra["heuristic"] = "JIT and .NET runtime threads commonly start in non-file-backed executable regions, so this shape is frequent in managed and scripting processes"
		extra["claim_note"] = "The thread's start address was in an unexpected region at capture. JIT and .NET runtime threads commonly start in non-file-backed executable regions; the thread may have been created by a runtime, a protector or malware."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemorySuspiciousThread, PID: pid,
			ProcessName: clip(str(r, "Process"), 256), Confidence: 0.4,
			SourceReference: sourceRef(plugin, i, pid), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

// ---- service and driver plugins

func mapSvcDiff(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.malware.svcdiff.SvcDiff"
	}
	for i, r := range rows {
		name := strings.TrimSpace(str(r, "Name"))
		if name == "" {
			*skipped++
			continue
		}
		pid := int64(0)
		if v, ok := intv(r, "PID"); ok && v >= 0 && v <= 1<<32 {
			pid = v
		}
		binary := str(r, "Binary")
		if binary == "" {
			binary = str(r, "Binary (Registry)")
		}
		extra := memoryExtra(snapshot)
		extra["service_name"] = clip(name, 256)
		extra["display_name"] = clip(str(r, "Display"), 256)
		extra["state"] = clip(str(r, "State"), 64)
		extra["start_type"] = clip(str(r, "Start"), 64)
		extra["service_type"] = clip(str(r, "Type"), 64)
		extra["binary_registry"] = clip(str(r, "Binary (Registry)"), 1024)
		extra["dll"] = clip(str(r, "Dll"), 1024)
		extra["offset"] = hexOf(r, "Offset")
		extra["hidden_from_service_list"] = "true"
		extra["image_path"] = clip(binary, maxFieldLen)
		extra["claim_note"] = "svcdiff reports a service record found by pool scanning that the service list walk did not reach. That is the signature of a hidden service, and also of a service being created or deleted while the image was captured."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryHiddenService, PID: pid,
			FilePath: clip(binary, maxFieldLen), Confidence: 0.6,
			SourceReference: sourceRef(plugin, i, pid), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

func mapDriverModule(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.malware.drivermodule.DriverModule"
	}
	for i, r := range rows {
		driver := strings.TrimSpace(str(r, "Driver Name"))
		service := strings.TrimSpace(str(r, "Service Key"))
		alt := strings.TrimSpace(str(r, "Alternative Name"))
		if driver == "" && service == "" && alt == "" {
			*skipped++
			continue
		}
		extra := memoryExtra(snapshot)
		extra["offset"] = hexOf(r, "Offset")
		extra["driver_name"] = clip(driver, 256)
		extra["service_key"] = clip(service, 512)
		extra["alternative_name"] = clip(alt, 256)
		extra["known_exception"] = str(r, "Known Exception")
		extra["claim_note"] = "The driver's start address fell outside every module the kernel lists. That can be a hidden module (a rootkit) or a driver whose code was paged out or smeared at capture; the known-exception rows are Windows' own drivers."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryDriverWithoutModule,
			Confidence:      0.5,
			SourceReference: sourceRef(plugin, i, 0), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

// ---- context plugins

func mapSessions(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.sessions.Sessions"
	}
	for i, r := range rows {
		pid, ok := intv(r, "Process ID")
		if !ok || pid < 0 || pid > 1<<32 {
			*skipped++
			continue
		}
		user := str(r, "User Name")
		if strings.EqualFold(user, "N/A") {
			user = ""
		}
		process := str(r, "Process")
		// On the sparse image sessions printed rows with every field null
		// and PID 0: the pages that would have carried the values were
		// missing. Such a row observes nothing and must not become an event.
		if pid == 0 && user == "" && process == "" {
			*skipped++
			continue
		}
		extra := memoryExtra(snapshot)
		extra["session_id"] = str(r, "Session ID")
		extra["session_type"] = clip(str(r, "Session Type"), 64)
		extra["create_time"] = clip(str(r, "Create Time"), 64)
		extra["claim_note"] = "The session and user name come from the process environment in memory. They describe the logon context at capture, not when or how the logon happened."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemorySession, PID: pid, User: clip(user, 256),
			ProcessName: clip(process, 256), Confidence: 0.7,
			SourceReference: sourceRef(plugin, i, pid), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

type sidSummary struct {
	process    string
	sids       []string
	privileged []string
}

func mapGetSIDs(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.getsids.GetSIDs"
	}
	order := []int64{}
	byPID := map[int64]*sidSummary{}
	rowsByPID := map[int64][]map[string]any{}
	for _, r := range rows {
		pid, ok := validPID(r)
		sid := strings.TrimSpace(str(r, "SID"))
		// "Token unreadable" is what getsids prints on a page-starved
		// image, with PID 0. It is not a SID and not an observation.
		if !ok || !strings.HasPrefix(strings.ToUpper(sid), "S-1-") {
			*skipped++
			continue
		}
		s := byPID[pid]
		if s == nil {
			s = &sidSummary{}
			byPID[pid] = s
			order = append(order, pid)
		}
		if s.process == "" {
			s.process = strings.TrimSpace(str(r, "Process"))
		}
		entry := strings.TrimSpace(str(r, "Name"))
		if entry == "" {
			entry = sid
		} else {
			entry += " (" + sid + ")"
		}
		s.sids = append(s.sids, entry)
		if privilegedSIDs[sid] {
			s.privileged = append(s.privileged, sid)
		}
		rowsByPID[pid] = append(rowsByPID[pid], r)
	}
	for _, pid := range order {
		s := byPID[pid]
		extra := memoryExtra(snapshot)
		extra["sid_count"] = strconv.Itoa(len(s.sids))
		extra["sids"] = strings.Join(s.sids, "; ")
		extra["privileged_sids"] = strings.Join(s.privileged, ",")
		extra["claim_note"] = "The SIDs are the groups the process token held at capture. They show token membership at the snapshot, not a logon event or who was using the account."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryProcessSIDs, PID: pid,
			ProcessName: clip(s.process, 256), Confidence: 0.8,
			SourceReference: fmt.Sprintf("%s pid %d", plugin, pid), Extra: extra,
		}, rawJSON(plugin, rowsByPID[pid]...))
	}
}

func attributeEnabled(attributes string) bool {
	for _, part := range strings.Split(attributes, ",") {
		if strings.EqualFold(strings.TrimSpace(part), "Enabled") {
			return true
		}
	}
	return false
}

func mapPrivileges(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.privileges.Privs"
	}
	for i, r := range rows {
		pid, ok := validPID(r)
		priv := strings.TrimSpace(str(r, "Privilege"))
		attributes := str(r, "Attributes")
		if !ok || priv == "" || !memoryRiskyPrivileges[priv] || !attributeEnabled(attributes) {
			*skipped++
			continue
		}
		extra := memoryExtra(snapshot)
		extra["privilege"] = clip(priv, 128)
		extra["attributes"] = clip(attributes, 128)
		extra["description"] = clip(str(r, "Description"), 256)
		extra["value"] = str(r, "Value")
		extra["risky"] = "true"
		extra["claim_note"] = "The process token held this privilege enabled at capture. Services, backup tools and installers hold several of these legitimately; the privilege is a capability, not evidence that it was used."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryPrivilege, PID: pid,
			ProcessName: clip(str(r, "Process"), 256), Confidence: 0.6,
			SourceReference: sourceRef(plugin, i, pid), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

// classifyDLLPath is the explicit, tested rule for "unusual" DLL locations.
// A system location is trusted by path; a user-writable or unknown location is
// reported. The kind feeds the event and the rule's wording.
func classifyDLLPath(raw string) (kind string, unusual bool) {
	p := strings.TrimSpace(strings.Trim(raw, `"`))
	if p == "" || strings.HasPrefix(p, "<") {
		return "", false
	}
	n := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	n = strings.TrimPrefix(n, `\??\`)
	n = strings.ReplaceAll(n, `%systemroot%`, `c:\windows`)
	n = strings.ReplaceAll(n, `\systemroot\`, `c:\windows\`)
	switch {
	case strings.Contains(n, `\temp\`):
		return "temp", true
	case strings.Contains(n, `\users\`):
		return "user", true
	case strings.Contains(n, `\programdata\`):
		return "programdata", true
	case strings.HasPrefix(n, `c:\windows\system32\`), strings.HasPrefix(n, `c:\windows\syswow64\`),
		strings.HasPrefix(n, `c:\windows\winsxs\`), strings.HasPrefix(n, `c:\windows\microsoft.net\`),
		strings.HasPrefix(n, `c:\windows\assembly\`), strings.HasPrefix(n, `c:\program files\`),
		strings.HasPrefix(n, `c:\program files (x86)\`):
		return "system", false
	}
	return "outside-system", true
}

func mapDllList(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.dlllist.DllList"
	}
	for i, r := range rows {
		pid, ok := validPID(r)
		path := strings.TrimSpace(str(r, "Path"))
		kind, unusual := classifyDLLPath(path)
		if !ok || !unusual {
			*skipped++
			continue
		}
		extra := memoryExtra(snapshot)
		extra["dll_name"] = clip(str(r, "Name"), 256)
		extra["base"] = hexOf(r, "Base")
		extra["size"] = hexOf(r, "Size")
		extra["load_count"] = str(r, "LoadCount")
		extra["load_time"] = clip(str(r, "LoadTime"), 64)
		extra["path_kind"] = kind
		extra["image_path"] = clip(path, maxFieldLen)
		extra["claim_note"] = "The DLL was in the process's loader list at capture. Updaters and per-user installs also load DLLs from user-writable paths; the path alone does not show that the file on disk was malicious."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryDLL, PID: pid,
			ProcessName: clip(str(r, "Process"), 256), FilePath: clip(path, maxFieldLen), Confidence: 0.4,
			SourceReference: sourceRef(plugin, i, pid), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

func userFromHivePath(path string) string {
	parts := strings.Split(strings.ReplaceAll(path, "/", `\`), `\`)
	for i, part := range parts {
		if strings.EqualFold(part, "Users") && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

func mapUserAssist(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.registry.userassist.UserAssist"
	}
	for i, r := range rows {
		if !strings.EqualFold(strings.TrimSpace(str(r, "Type")), "Value") {
			continue
		}
		name := strings.TrimSpace(str(r, "Name"))
		if name == "" {
			*skipped++
			continue
		}
		basis := "memory_snapshot"
		ts := snapshot
		if t, ok := recordTime(r, "userassist_last_updated", "Last Updated", &basis); ok {
			ts = t
		} else if t, ok := recordTime(r, "userassist_last_write", "Last Write Time", &basis); ok {
			ts = t
		}
		hive := str(r, "Hive Name")
		extra := map[string]string{
			"timestamp_basis": basis, "path": clip(str(r, "Path"), maxFieldLen), "hive_name": clip(hive, maxFieldLen),
			"hive_offset": hexOf(r, "Hive Offset"), "entry_type": "Value", "name": clip(name, maxFieldLen),
			"count": str(r, "Count"), "focus_count": str(r, "Focus Count"), "time_focused": clip(str(r, "Time Focused"), 64),
			"last_write_time": clip(str(r, "Last Write Time"), 64), "last_updated": clip(str(r, "Last Updated"), 64),
			"image_path": clip(name, maxFieldLen),
			"claim_note": "UserAssist records that Explorer launched a shell item and when it last did. It does not record arguments, the launching user, or whether the program did anything after it started.",
		}
		add(model.Event{
			Timestamp: ts, EventType: EventMemoryUserAssist, User: clip(userFromHivePath(hive), 128),
			ProcessName: clip(baseName(name), 256), FilePath: clip(name, maxFieldLen), Confidence: 0.6,
			SourceReference: fmt.Sprintf("%s row %d", plugin, i), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

func mapScheduledTasks(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.registry.scheduled_tasks.ScheduledTasks"
	}
	for i, r := range rows {
		task := strings.TrimSpace(str(r, "Task Name"))
		if task == "" {
			*skipped++
			continue
		}
		action := str(r, "Action")
		extra := memoryExtra(snapshot)
		for k, v := range map[string]string{
			"task_name": task, "principal_id": str(r, "Principal ID"), "display_name": str(r, "Display Name"),
			"enabled": str(r, "Enabled"), "creation_time": str(r, "Creation Time"), "last_run_time": str(r, "Last Run Time"),
			"last_successful_run_time": str(r, "Last Successful Run Time"), "trigger_type": str(r, "Trigger Type"),
			"trigger_description": str(r, "Trigger Description"), "action_type": str(r, "Action Type"),
			"action_arguments": str(r, "Action Arguments"), "action_context": str(r, "Action Context"),
			"action": action, "working_directory": str(r, "Working Directory"), "key_name": str(r, "Key Name"), "image_path": action,
		} {
			extra[k] = clip(v, maxFieldLen)
		}
		extra["claim_note"] = "The task was registered in memory at capture. Its recorded last-run time is the Task Scheduler's own value; it does not show that the action was reached, succeeded, or was intended by the account named in the principal."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryScheduledTask, FilePath: clip(action, maxFieldLen),
			Confidence: 0.7, SourceReference: fmt.Sprintf("%s row %d", plugin, i), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

func mapShimcache(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.shimcachemem.ShimcacheMem"
	}
	for i, r := range rows {
		path := strings.TrimSpace(str(r, "File Path"))
		if path == "" {
			*skipped++
			continue
		}
		basis := "memory_snapshot"
		ts := snapshot
		if t, ok := recordTime(r, "shimcache_last_update", "Last Update", &basis); ok {
			ts = t
		} else if t, ok := recordTime(r, "shimcache_last_modified", "Last Modified", &basis); ok {
			ts = t
		}
		extra := map[string]string{
			"timestamp_basis": basis, "order": str(r, "Order"), "last_modified": clip(str(r, "Last Modified"), 64),
			"last_update": clip(str(r, "Last Update"), 64), "exec_flag": str(r, "Exec Flag"),
			"file_size": hexOf(r, "File Size"), "image_path": clip(path, maxFieldLen),
			"claim_note": "Shimcache is the application-compatibility cache. An entry means the path was seen by the cache, not that the program ran; the Exec Flag is not a reliable execution record and Last Update is usually not an execution time.",
		}
		add(model.Event{
			Timestamp: ts, EventType: EventMemoryShimcache, FilePath: clip(path, maxFieldLen),
			ProcessName: clip(baseName(path), 256), Confidence: 0.5,
			SourceReference: fmt.Sprintf("%s row %d", plugin, i), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

func mapAmcache(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.registry.amcache.Amcache"
	}
	for i, r := range rows {
		path := strings.TrimSpace(str(r, "Path"))
		entry := strings.TrimSpace(str(r, "EntryType"))
		if path == "" && entry == "" {
			*skipped++
			continue
		}
		basis := "memory_snapshot"
		ts := snapshot
		for _, candidate := range []struct{ basis, key string }{
			{"amcache_last_modify", "LastModifyTime"}, {"amcache_last_modify2", "LastModifyTime2"},
			{"amcache_install", "InstallTime"}, {"amcache_compile", "CompileTime"},
		} {
			if t, ok := recordTime(r, candidate.basis, candidate.key, &basis); ok {
				ts = t
				break
			}
		}
		extra := map[string]string{
			"timestamp_basis": basis, "entry_type": clip(entry, 64), "company": clip(str(r, "Company"), 256),
			"sha1": clip(str(r, "SHA1"), 64), "service": clip(str(r, "Service"), 256),
			"product_name": clip(str(r, "ProductName"), 256), "product_version": clip(str(r, "ProductVersion"), 64),
			"last_modify_time": clip(str(r, "LastModifyTime"), 64), "last_modify_time2": clip(str(r, "LastModifyTime2"), 64),
			"install_time": clip(str(r, "InstallTime"), 64), "compile_time": clip(str(r, "CompileTime"), 64),
			"image_path": clip(path, maxFieldLen),
			"claim_note": "Amcache is an inventory of programs and files Windows recorded. Its hash and metadata describe the recorded file, not one that was necessarily executed; an entry can outlive the file.",
		}
		add(model.Event{
			Timestamp: ts, EventType: EventMemoryAmcache, FilePath: clip(path, maxFieldLen),
			ProcessName: clip(baseName(path), 256), Confidence: 0.6,
			SourceReference: fmt.Sprintf("%s row %d", plugin, i), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

func mapHiveList(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.registry.hivelist.HiveList"
	}
	for i, r := range rows {
		path := strings.TrimSpace(str(r, "FileFullPath"))
		if path == "" {
			*skipped++
			continue
		}
		extra := memoryExtra(snapshot)
		extra["offset"] = hexOf(r, "Offset")
		extra["hive_name"] = clip(baseName(path), 256)
		extra["image_path"] = clip(path, maxFieldLen)
		extra["claim_note"] = "The hive was mounted in the kernel at capture. The list does not show which process read or wrote it."
		add(model.Event{
			Timestamp: snapshot, EventType: EventMemoryHive, FilePath: clip(path, maxFieldLen), Confidence: 0.9,
			SourceReference: fmt.Sprintf("%s row %d", plugin, i), Extra: extra,
		}, rawJSON(plugin, r))
	}
}

// ---- sockets: one event per socket even when two plugins report it

type socketRow struct {
	plugin string
	index  int
	row    map[string]any
}

func socketIdentity(r map[string]any) string {
	return strings.Join([]string{
		strings.ToLower(strings.TrimSpace(str(r, "Proto"))),
		strings.ToLower(strings.TrimSpace(str(r, "LocalAddr"))),
		str(r, "LocalPort"),
		strings.ToLower(strings.TrimSpace(str(r, "ForeignAddr"))),
		str(r, "ForeignPort"),
		str(r, "PID"),
	}, "\x1f")
}

// mergeSocketRows merges netscan and netstat without losing the row that
// records a socket creation time. Rows that tie on the socket tuple are one
// socket; the first row with a usable Created wins, otherwise the first row.
func mergeSocketRows(netscan []map[string]any, netscanPlugin string, netstat []map[string]any, netstatPlugin string) []socketRow {
	var out []socketRow
	index := map[string]int{}
	addRow := func(plugin string, i int, r map[string]any) {
		if plugin == "" {
			return
		}
		key := socketIdentity(r)
		if key == "\x1f\x1f\x1f\x1f\x1f" {
			return
		}
		if at, ok := index[key]; ok {
			if _, have := timeOf(out[at].row, "Created"); !have {
				if _, candidate := timeOf(r, "Created"); candidate {
					out[at] = socketRow{plugin: plugin, index: i, row: r}
				}
			}
			return
		}
		index[key] = len(out)
		out = append(out, socketRow{plugin: plugin, index: i, row: r})
	}
	for i, r := range netscan {
		addRow(netscanPlugin, i, r)
	}
	for i, r := range netstat {
		addRow(netstatPlugin, i, r)
	}
	return out
}
