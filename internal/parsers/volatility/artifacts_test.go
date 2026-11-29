package volatility

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

// The event types the high-value plugins contribute. They are literals here
// on purpose: the plugin's column names and these type strings are the
// contract the detection rules and the UI read.
const (
	evPsXView        = "memory_psxview"
	evHollowing      = "memory_process_hollowing_signal"
	evGhosting       = "memory_process_ghosting_signal"
	evMasquerade     = "memory_process_masquerade_signal"
	evUnlinkedModule = "memory_unlinked_module"
	evSuspiciousThr  = "memory_suspicious_thread"
	evHiddenService  = "memory_hidden_service"
	evDriverNoModule = "memory_driver_without_module"
	evSession        = "memory_session"
	evProcessSIDs    = "memory_process_sids"
	evPrivilege      = "memory_privilege"
	evDLL            = "memory_dll"
	evUserAssist     = "memory_userassist"
	evScheduledTask  = "memory_scheduled_task"
	evShimcache      = "memory_shimcache"
	evAmcache        = "memory_amcache"
	evHive           = "memory_hive"
)

func only(evs []model.Event, typ string) []model.Event { return byType(evs, typ) }

func TestParse_PsXViewRowsBecomePerSourceObservations(t *testing.T) {
	// Columns: Offset(Virtual), Name, PID, pslist, psscan, thrdscan, csrss,
	// Exit Time (read from windows/malware/psxview.py in Volatility 3.28.2).
	a := withPlugins(ok("psxview", "windows.malware.psxview.PsXView",
		row{"Offset(Virtual)": 1.0e9, "Name": "svchost.exe", "PID": 600.0, "pslist": true, "psscan": true, "thrdscan": true, "csrss": false, "Exit Time": ""},
		row{"Offset(Virtual)": 2.0e9, "Name": "hidden.exe", "PID": 1337.0, "pslist": false, "psscan": true, "thrdscan": false, "csrss": false, "Exit Time": ""},
		row{"Offset(Virtual)": 3.0e9, "Name": "dead.exe", "PID": 999.0, "pslist": false, "psscan": true, "thrdscan": false, "csrss": false, "Exit Time": "2026-02-01T09:00:00+00:00"},
	))
	evs := only(parseAll(t, a), evPsXView)
	if len(evs) != 3 {
		t.Fatalf("%d psxview events, want 3", len(evs))
	}
	byPID := map[int64]model.Event{}
	for _, e := range evs {
		byPID[e.PID] = e
		if e.Extra["timestamp_basis"] != "memory_snapshot" {
			t.Errorf("pid %d: timestamp_basis = %q", e.PID, e.Extra["timestamp_basis"])
		}
		if !strings.Contains(e.SourceReference, "windows.malware.psxview.PsXView") {
			t.Errorf("pid %d: source reference %q does not name the plugin", e.PID, e.SourceReference)
		}
	}
	h := byPID[1337]
	if h.ProcessName != "hidden.exe" || h.Extra["pslist"] != "false" || h.Extra["psscan"] != "true" || h.Extra["exit_time"] != "" {
		t.Errorf("hidden row = %+v", h)
	}
	if h.Extra["offset"] == "" {
		t.Error("the Offset(Virtual) column was dropped: psxview names it dynamically, not \"Offset\"")
	}
	if d := byPID[999]; d.Extra["exit_time"] == "" {
		t.Error("the recorded exit time was dropped")
	}
}

func TestParse_HollowingGhostingAndMasqueradeBecomeSignals(t *testing.T) {
	a := withPlugins(
		ok("hollowprocesses", "windows.malware.hollowprocesses.HollowProcesses",
			row{"PID": 4242.0, "Process": "powershell.exe", "Notes": "There is no VAD starting at the base address of the process executable (0x7ff70000)"},
		),
		ok("processghosting", "windows.malware.processghosting.ProcessGhosting",
			row{"PID": 5150.0, "Process": "ghost.exe", "Base": 1.4e12, "FILE_OBJECT": 0.0, "DeletePending": 1.0, "DeleteOnClose": nil, "Path": `C:\Users\Public\ghost.exe`},
		),
		ok("pebmasquerade", "windows.malware.pebmasquerade.PebMasquerade",
			row{"PID": 600.0, "EPROCESS_ImageFileName": "svchost.exe", "EPROCESS_SeAudit_ImageFileName": `C:\Windows\System32\svchost.exe`, "PEB_ImageFilePath": `C:\Windows\System32\svchost.exe`, "PEB_ImageFilePath_Spoofed": false, "PEB_CommandLine_Spoofed": false},
			row{"PID": 4242.0, "EPROCESS_ImageFileName": "powershell.exe", "EPROCESS_SeAudit_ImageFileName": `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "PEB_ImageFilePath": `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "PEB_ImageFilePath_Spoofed": true, "PEB_CommandLine_Spoofed": false},
			row{"PID": 777.0, "EPROCESS_ImageFileName": "rundll32.exe", "EPROCESS_SeAudit_ImageFileName": `C:\Windows\System32\rundll32.exe`, "PEB_ImageFilePath": `C:\Windows\System32\svchost.exe`, "PEB_ImageFilePath_Spoofed": false, "PEB_CommandLine_Spoofed": false},
		),
	)
	evs := parseAll(t, a)
	hol := only(evs, evHollowing)
	if len(hol) != 1 || hol[0].PID != 4242 || !strings.Contains(hol[0].Extra["notes"], "no VAD") {
		t.Fatalf("hollowing events = %+v", hol)
	}
	ghost := only(evs, evGhosting)
	if len(ghost) != 1 || ghost[0].PID != 5150 || ghost[0].Extra["delete_pending"] != "1" || !strings.Contains(strings.ToLower(ghost[0].FilePath), "ghost.exe") {
		t.Fatalf("ghosting events = %+v", ghost)
	}
	masq := only(evs, evMasquerade)
	if len(masq) != 2 {
		t.Fatalf("%d masquerade events, want 2 (one flagged by the plugin, one by a name mismatch): %+v", len(masq), masq)
	}
	byPID := map[int64]model.Event{masq[0].PID: masq[0], masq[1].PID: masq[1]}
	if e := byPID[4242]; e.Extra["image_path_spoofed"] != "true" {
		t.Errorf("plugin-flagged row = %+v", e)
	}
	if e := byPID[777]; e.Extra["name_mismatch"] != "true" || !strings.HasSuffix(strings.ToLower(e.FilePath), "svchost.exe") {
		t.Errorf("name-mismatch row = %+v", e)
	}
	for _, e := range masq {
		if e.Extra["claim_note"] == "" {
			t.Errorf("pid %d: masquerade event has no claim note", e.PID)
		}
	}
}

func TestParse_LdrModulesKeepsOnlyUnlinkedOrUnbackedModules(t *testing.T) {
	a := withPlugins(ok("ldrmodules", "windows.malware.ldrmodules.LdrModules",
		row{"Pid": 600.0, "Process": "svchost.exe", "Base": 1.0e12, "InLoad": true, "InInit": true, "InMem": true, "MappedPath": `C:\Windows\System32\kernel32.dll`},
		row{"Pid": 4242.0, "Process": "powershell.exe", "Base": 2.0e12, "InLoad": false, "InInit": true, "InMem": true, "MappedPath": `C:\Windows\System32\hidden.dll`},
		row{"Pid": 4242.0, "Process": "powershell.exe", "Base": 2.1e12, "InLoad": true, "InInit": true, "InMem": true, "MappedPath": nil},
		row{"Pid": 4242.0, "Process": "powershell.exe", "Base": 2.2e12, "InLoad": false, "InInit": false, "InMem": false, "MappedPath": `C:\Windows\System32\notloaded.dll`},
	))
	evs := only(parseAll(t, a), evUnlinkedModule)
	if len(evs) != 2 {
		t.Fatalf("%d unlinked-module events, want 2: %+v", len(evs), evs)
	}
	var unlinked, unbacked bool
	for _, e := range evs {
		if e.PID != 4242 {
			t.Errorf("normal module was reported: %+v", e)
		}
		if e.Extra["unlinked"] == "true" && strings.Contains(strings.ToLower(e.FilePath), "hidden.dll") {
			unlinked = true
		}
		if e.Extra["file_backed"] == "false" {
			unbacked = true
		}
	}
	if !unlinked || !unbacked {
		t.Errorf("unlinked=%v unbacked=%v: %+v", unlinked, unbacked, evs)
	}
}

func TestParse_SuspiciousThreadsBecomeEvents(t *testing.T) {
	a := withPlugins(ok("suspicious_threads", "windows.malware.suspicious_threads.SuspiciousThreads",
		row{"Process": "powershell.exe", "PID": 4242.0, "TID": 4300.0, "Context": "Start", "Address": 1.5e12, "VAD Path": "<Non-File Backed Region>", "Note": "This thread started execution in the VAD starting at base address (0x15d00000000), which is not backed by a file"},
	))
	evs := only(parseAll(t, a), evSuspiciousThr)
	if len(evs) != 1 || evs[0].Extra["tid"] != "4300" || !strings.Contains(evs[0].Extra["note"], "not backed by a file") {
		t.Fatalf("suspicious thread events = %+v", evs)
	}
	if !strings.Contains(strings.ToLower(evs[0].Extra["claim_note"]), "jit") {
		t.Error("the event must say that JIT/.NET threads produce the same shape")
	}
}

func TestParse_SvcDiffRowsAreHiddenServices(t *testing.T) {
	a := withPlugins(ok("svcdiff", "windows.malware.svcdiff.SvcDiff",
		row{"Offset": 5.0e9, "Order": 1.0, "PID": 600.0, "Start": "SERVICE_AUTO_START", "State": "SERVICE_RUNNING", "Type": "SERVICE_WIN32_SHARE_PROCESS", "Name": "HidSvc", "Display": "Hidden", "Binary": `C:\Windows\System32\svchost.exe -k netsvcs`, "Binary (Registry)": `%SystemRoot%\System32\svchost.exe -k netsvcs`, "Dll": `C:\Windows\System32\hid.dll`},
	))
	evs := only(parseAll(t, a), evHiddenService)
	if len(evs) != 1 || evs[0].Extra["service_name"] != "HidSvc" || !strings.Contains(evs[0].FilePath, "svchost.exe") {
		t.Fatalf("hidden service events = %+v", evs)
	}
	if evs[0].Extra["hidden_from_service_list"] != "true" {
		t.Error("the svcdiff-only provenance is missing")
	}
}

func TestParse_DriverModuleRowsKeepThePluginKnownExceptionFlag(t *testing.T) {
	a := withPlugins(ok("drivermodule", "windows.malware.drivermodule.DriverModule",
		row{"Offset": 6.0e9, "Known Exception": false, "Driver Name": `\Driver\Evil`, "Service Key": `\Registry\Machine\System\CurrentControlSet\Services\evil`, "Alternative Name": "evil.sys"},
		row{"Offset": 6.1e9, "Known Exception": true, "Driver Name": "ACPI_HAL", "Service Key": nil, "Alternative Name": nil},
	))
	evs := only(parseAll(t, a), evDriverNoModule)
	if len(evs) != 2 {
		t.Fatalf("%d driver events, want 2", len(evs))
	}
	if evs[0].Extra["known_exception"] != "false" || evs[1].Extra["known_exception"] != "true" {
		t.Errorf("known-exception flags = %q, %q", evs[0].Extra["known_exception"], evs[1].Extra["known_exception"])
	}
}

func TestParse_NetStatRowsAreMergedWithNetScan(t *testing.T) {
	// baseAnalysis's netscan already has 10.0.0.5:49812 ->
	// 203.0.113.77:443 pid 4242. The duplicate below must not become a second
	// event; the new UDP socket must.
	a := withPlugins(ok("netstat", "windows.netstat.NetStat",
		row{"Offset": 9.0e9, "Proto": "TCPv4", "LocalAddr": "10.0.0.5", "LocalPort": 49812.0, "ForeignAddr": "203.0.113.77", "ForeignPort": 443.0, "State": "ESTABLISHED", "PID": 4242.0, "Owner": "powershell.exe", "Created": "2026-02-01T09:11:00+00:00"},
		row{"Offset": 9.1e9, "Proto": "UDPv4", "LocalAddr": "10.0.0.5", "LocalPort": 6000.0, "ForeignAddr": "198.51.100.20", "ForeignPort": 9999.0, "State": "", "PID": 4242.0, "Owner": "powershell.exe", "Created": nil},
	))
	evs := parseAll(t, a)
	n := 0
	for _, e := range evs {
		if e.EventType == model.EventNetworkConnection && e.NetworkDest == "203.0.113.77" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d events for one socket reported by netscan and netstat, want 1", n)
	}
	found := false
	for _, e := range evs {
		if e.EventType == model.EventNetworkConnection && e.NetworkDest == "198.51.100.20" && e.NetworkDestPort == 9999 {
			found = true
			if e.Extra["timestamp_basis"] != "memory_snapshot" {
				t.Errorf("netstat-only socket timestamp basis = %q", e.Extra["timestamp_basis"])
			}
		}
	}
	if !found {
		t.Error("the netstat-only socket was not mapped")
	}
}

func TestParse_SessionsAndSIDsAreMappedPerProcess(t *testing.T) {
	a := withPlugins(
		ok("sessions", "windows.sessions.Sessions",
			row{"Session ID": 1.0, "Session Type": "Console", "Process ID": 4242.0, "Process": "powershell.exe", "User Name": "CORP/alice", "Create Time": "2026-02-01T07:00:00+00:00"},
		),
		ok("getsids", "windows.getsids.GetSIDs",
			row{"PID": 4242.0, "Process": "powershell.exe", "SID": "S-1-5-21-100-200-300-1101", "Name": "CORP\\alice"},
			row{"PID": 4242.0, "Process": "powershell.exe", "SID": "S-1-5-32-544", "Name": "BUILTIN\\Administrators"},
			row{"PID": 600.0, "Process": "svchost.exe", "SID": "S-1-5-18", "Name": "NT AUTHORITY\\SYSTEM"},
		),
	)
	evs := parseAll(t, a)
	sess := only(evs, evSession)
	if len(sess) != 1 || sess[0].PID != 4242 || sess[0].User != "CORP/alice" || sess[0].Extra["session_id"] != "1" {
		t.Fatalf("session events = %+v", sess)
	}
	sids := only(evs, evProcessSIDs)
	if len(sids) != 2 {
		t.Fatalf("%d SID events, want one per process: %+v", len(sids), sids)
	}
	for _, e := range sids {
		switch e.PID {
		case 4242:
			if e.Extra["sid_count"] != "2" || !strings.Contains(e.Extra["sids"], "Administrators") || !strings.Contains(e.Extra["privileged_sids"], "S-1-5-32-544") {
				t.Errorf("4242 SIDs = %+v", e.Extra)
			}
		case 600:
			if e.Extra["sid_count"] != "1" || !strings.Contains(e.Extra["privileged_sids"], "S-1-5-18") {
				t.Errorf("600 SIDs = %+v", e.Extra)
			}
		}
	}
}

func TestParse_PrivilegesKeepsOnlyEnabledRiskyOnes(t *testing.T) {
	a := withPlugins(ok("privileges", "windows.privileges.Privs",
		row{"PID": 4242.0, "Process": "powershell.exe", "Value": 20.0, "Privilege": "SeDebugPrivilege", "Attributes": "Present,Enabled,Default", "Description": "Debug programs"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Value": 19.0, "Privilege": "SeShutdownPrivilege", "Attributes": "Present,Enabled", "Description": "Shut down the system"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Value": 20.0, "Privilege": "SeDebugPrivilege", "Attributes": "Present", "Description": "Debug programs"},
		row{"PID": 600.0, "Process": "svchost.exe", "Value": 29.0, "Privilege": "SeImpersonatePrivilege", "Attributes": "Enabled", "Description": "Impersonate a client after authentication"},
	))
	evs := only(parseAll(t, a), evPrivilege)
	if len(evs) != 2 {
		t.Fatalf("%d privilege events, want 2 (SeDebug enabled, SeImpersonate enabled): %+v", len(evs), evs)
	}
	for _, e := range evs {
		if e.Extra["privilege"] == "SeShutdownPrivilege" {
			t.Error("a privilege outside the risky set was reported")
		}
		if !strings.Contains(e.Extra["attributes"], "Enabled") {
			t.Errorf("a privilege that is not enabled was reported: %+v", e.Extra)
		}
	}
}

func TestParse_DllListKeepsOnlyUnusualPaths(t *testing.T) {
	a := withPlugins(ok("dlllist", "windows.dlllist.DllList",
		row{"PID": 4242.0, "Process": "powershell.exe", "Base": 1.0e12, "Size": 4096.0, "Name": "kernel32.dll", "Path": `C:\Windows\System32\kernel32.dll`, "LoadCount": 1.0, "LoadTime": nil, "File output": "Disabled"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Base": 1.1e12, "Size": 4096.0, "Name": "app.dll", "Path": `C:\Program Files\Vendor\app.dll`, "LoadCount": 1.0, "LoadTime": nil, "File output": "Disabled"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Base": 1.15e12, "Size": 4096.0, "Name": "mscorlib.dll", "Path": `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll`, "LoadCount": 1.0, "LoadTime": nil, "File output": "Disabled"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Base": 1.2e12, "Size": 4096.0, "Name": "evil.dll", "Path": `C:\Users\Public\evil.dll`, "LoadCount": 1.0, "LoadTime": "2026-02-01T09:00:00+00:00", "File output": "Disabled"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Base": 1.3e12, "Size": 4096.0, "Name": "tmp.dll", "Path": `C:\Windows\Temp\tmp.dll`, "LoadCount": 1.0, "LoadTime": nil, "File output": "Disabled"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Base": 1.4e12, "Size": 4096.0, "Name": "progdata.dll", "Path": `C:\ProgramData\Vendor\progdata.dll`, "LoadCount": 1.0, "LoadTime": nil, "File output": "Disabled"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Base": 1.5e12, "Size": 4096.0, "Name": "tool.dll", "Path": `D:\Tools\tool.dll`, "LoadCount": 1.0, "LoadTime": nil, "File output": "Disabled"},
		row{"PID": 4242.0, "Process": "powershell.exe", "Base": 1.6e12, "Size": 4096.0, "Name": "unknown.dll", "Path": nil, "LoadCount": 1.0, "LoadTime": nil, "File output": "Disabled"},
	))
	evs := only(parseAll(t, a), evDLL)
	if len(evs) != 4 {
		t.Fatalf("%d dll events, want 4 unusual paths: %+v", len(evs), evs)
	}
	wantKind := map[string]string{
		"evil.dll":     "user",
		"tmp.dll":      "temp",
		"progdata.dll": "programdata",
		"tool.dll":     "outside-system",
	}
	for _, e := range evs {
		if got := e.Extra["path_kind"]; got != wantKind[e.Extra["dll_name"]] {
			t.Errorf("%s: path kind %q, want %q", e.Extra["dll_name"], got, wantKind[e.Extra["dll_name"]])
		}
	}
}

func TestParse_UserAssistKeepsValueEntriesAndTheirRecordedTime(t *testing.T) {
	a := withPlugins(ok("userassist", "windows.registry.userassist.UserAssist",
		row{"Hive Offset": 4.0e9, "Hive Name": `\??\C:\Users\alice\NTUSER.DAT`, "Path": `\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count`, "Last Write Time": "2026-01-30T10:00:00+00:00", "Type": "Key", "Name": nil, "ID": nil, "Count": nil, "Focus Count": nil, "Time Focused": nil, "Last Updated": nil, "Raw Data": nil},
		row{"Hive Offset": 4.0e9, "Hive Name": `\??\C:\Users\alice\NTUSER.DAT`, "Path": `\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count`, "Last Write Time": "2026-01-30T10:00:00+00:00", "Type": "Value", "Name": `C:\Windows\System32\cmd.exe`, "ID": 0.0, "Count": 3.0, "Focus Count": nil, "Time Focused": nil, "Last Updated": "2026-01-31T22:00:00+00:00", "Raw Data": "00"},
	))
	evs := only(parseAll(t, a), evUserAssist)
	if len(evs) != 1 {
		t.Fatalf("%d userassist events, want only the Value row", len(evs))
	}
	e := evs[0]
	if !strings.HasSuffix(strings.ToLower(e.FilePath), `cmd.exe`) {
		t.Errorf("FilePath = %q, want the decoded program name", e.FilePath)
	}
	if !e.Timestamp.Equal(time.Date(2026, 1, 31, 22, 0, 0, 0, time.UTC)) || e.Extra["timestamp_basis"] != "userassist_last_updated" {
		t.Errorf("timestamp = %s (%s)", e.Timestamp, e.Extra["timestamp_basis"])
	}
	if e.Extra["count"] != "3" || e.Extra["hive_name"] == "" {
		t.Errorf("extras = %+v", e.Extra)
	}
}

func TestParse_ScheduledTasksAreConfigurationEvents(t *testing.T) {
	a := withPlugins(ok("scheduled_tasks", "windows.registry.scheduled_tasks.ScheduledTasks",
		row{"Task Name": `\Evil\Updater`, "Principal ID": "SYSTEM", "Display Name": "Updater", "Enabled": true,
			"Creation Time": "2026-01-20T10:00:00+00:00", "Last Run Time": "2026-02-01T09:00:00+00:00",
			"Last Successful Run Time": "2026-02-01T09:00:05+00:00", "Trigger Type": "Daily", "Trigger Description": "At 09:00",
			"Action Type": "Exec", "Action": `C:\Users\Public\updater.exe`, "Action Arguments": "/silent",
			"Action Context": "SYSTEM", "Working Directory": `C:\Users\Public`, "Key Name": `\Evil\Updater`},
	))
	evs := only(parseAll(t, a), evScheduledTask)
	if len(evs) != 1 {
		t.Fatalf("%d scheduled task events, want 1", len(evs))
	}
	e := evs[0]
	if e.Extra["task_name"] != `\Evil\Updater` || e.Extra["enabled"] != "true" || e.Extra["action_arguments"] != "/silent" {
		t.Errorf("extras = %+v", e.Extra)
	}
	if !strings.Contains(strings.ToLower(e.FilePath), "updater.exe") {
		t.Errorf("FilePath = %q, want the action path", e.FilePath)
	}
	if e.Extra["timestamp_basis"] != "memory_snapshot" {
		t.Errorf("a task observed in memory must be dated to the snapshot, got %q", e.Extra["timestamp_basis"])
	}
	if !strings.Contains(e.Extra["claim_note"], "registered") {
		t.Errorf("claim note = %q", e.Extra["claim_note"])
	}
}

func TestParse_ShimcacheAmcacheAndHiveListKeepPathsAndRecordedTimes(t *testing.T) {
	a := withPlugins(
		ok("shimcachemem", "windows.shimcachemem.ShimcacheMem",
			row{"Order": 1.0, "Last Modified": "2026-01-15T08:00:00+00:00", "Last Update": "2026-01-31T23:00:00+00:00", "Exec Flag": true, "File Size": 12345.0, "File Path": `C:\Users\Public\evil.exe`},
		),
		ok("amcache", "windows.registry.amcache.Amcache",
			row{"EntryType": "File", "Path": `C:\Users\Public\evil.exe`, "Company": "Evil Corp", "LastModifyTime": "2026-01-25T12:00:00+00:00", "LastModifyTime2": nil, "InstallTime": nil, "CompileTime": "2026-01-01T00:00:00+00:00", "SHA1": "00112233445566778899aabbccddeeff00112233", "Service": "", "ProductName": "evil", "ProductVersion": "1.0"},
			row{"EntryType": "Program", "Path": `C:\Program Files\Vendor\app.exe`, "Company": "Vendor", "LastModifyTime": nil, "LastModifyTime2": "2026-01-26T12:00:00+00:00", "InstallTime": "2026-01-20T00:00:00+00:00", "CompileTime": nil, "SHA1": "ffeeddccbbaa99887766554433221100ffeeddcc", "Service": "", "ProductName": "app", "ProductVersion": "2.0"},
		),
		ok("hivelist", "windows.registry.hivelist.HiveList",
			row{"Offset": 4.0e9, "FileFullPath": `\REGISTRY\MACHINE\SYSTEM`, "File output": "Disabled"},
		),
	)
	evs := parseAll(t, a)
	shim := only(evs, evShimcache)
	if len(shim) != 1 || !strings.HasSuffix(strings.ToLower(shim[0].FilePath), "evil.exe") || shim[0].Extra["exec_flag"] != "true" {
		t.Fatalf("shimcache events = %+v", shim)
	}
	if !shim[0].Timestamp.Equal(time.Date(2026, 1, 31, 23, 0, 0, 0, time.UTC)) || shim[0].Extra["timestamp_basis"] != "shimcache_last_update" {
		t.Errorf("shimcache time = %s (%s)", shim[0].Timestamp, shim[0].Extra["timestamp_basis"])
	}
	am := only(evs, evAmcache)
	if len(am) != 2 {
		t.Fatalf("%d amcache events, want 2", len(am))
	}
	for _, e := range am {
		if e.Extra["entry_type"] == "File" && (!strings.HasSuffix(strings.ToLower(e.FilePath), "evil.exe") || e.Extra["sha1"] == "") {
			t.Errorf("amcache file entry = %+v", e)
		}
	}
	hives := only(evs, evHive)
	if len(hives) != 1 || hives[0].FilePath != `\REGISTRY\MACHINE\SYSTEM` {
		t.Fatalf("hive events = %+v", hives)
	}
}

// The real sparse image (pages missing) makes sessions print rows with every
// field null and getsids print "Token unreadable" with PID 0. Those rows carry
// no observation, so they must not become events; otherwise an incomplete
// image would fill the timeline with empty processes.
func TestParse_UnreadablePluginRowsBecomeNoEvents(t *testing.T) {
	a := withPlugins(
		ok("sessions", "windows.sessions.Sessions",
			row{"Session ID": nil, "Session Type": nil, "Process ID": 0.0, "Process": "", "User Name": nil, "Create Time": nil},
			row{"Session ID": nil, "Session Type": nil, "Process ID": 0.0, "Process": "", "User Name": nil, "Create Time": nil},
		),
		ok("getsids", "windows.getsids.GetSIDs",
			row{"PID": 0.0, "Process": "", "SID": "Token unreadable", "Name": ""},
			row{"PID": 0.0, "Process": "", "SID": "Token unreadable", "Name": ""},
		),
	)
	evs := parseAll(t, a)
	if got := only(evs, evSession); len(got) != 0 {
		t.Errorf("%d session events from all-null rows, want 0: %+v", len(got), got)
	}
	if got := only(evs, evProcessSIDs); len(got) != 0 {
		t.Errorf("%d SID events from \"Token unreadable\" rows, want 0: %+v", len(got), got)
	}
}
func TestParse_EveryNewMemoryEventCarriesTheMemoryPresenceContract(t *testing.T) {
	a := withPlugins(ok("psxview", "windows.malware.psxview.PsXView",
		row{"Offset(Virtual)": 1.0e9, "Name": "a.exe", "PID": 1.0, "pslist": true, "psscan": true, "thrdscan": true, "csrss": false, "Exit Time": ""},
	))
	evs := parseAll(t, a)
	newTypes := map[string]bool{
		evPsXView: true, evHollowing: true, evGhosting: true, evMasquerade: true,
		evUnlinkedModule: true, evSuspiciousThr: true, evHiddenService: true, evDriverNoModule: true,
		evSession: true, evProcessSIDs: true, evPrivilege: true, evDLL: true,
		evUserAssist: true, evScheduledTask: true, evShimcache: true, evAmcache: true, evHive: true,
	}
	checked := 0
	for _, e := range evs {
		if !newTypes[e.EventType] {
			continue
		}
		checked++
		if e.Extra["evidence_kind"] != "memory" {
			t.Errorf("%s: evidence_kind = %q", e.EventType, e.Extra["evidence_kind"])
		}
		if strings.TrimSpace(e.Extra["claim_note"]) == "" {
			t.Errorf("%s: no claim_note", e.EventType)
		}
		if e.ArtifactType != model.ArtifactMemoryAnalysis {
			t.Errorf("%s: artifact type %q", e.EventType, e.ArtifactType)
		}
	}
	if checked == 0 {
		t.Fatal("no new memory events were parsed")
	}
}

// The path conventions internal/novelty reads for a memory image (ProcessPath,
// Extra["image_path"]) are carried by the artifact events that name an image
// or a file, so a later comparison does not need a second mapping.
func TestParse_ArtifactEventsCarryThePathsNoveltyReads(t *testing.T) {
	a := withPlugins(
		ok("dlllist", "windows.dlllist.DllList",
			row{"PID": 4242.0, "Process": "powershell.exe", "Base": 1.2e12, "Size": 4096.0, "Name": "evil.dll", "Path": `C:\Users\Public\evil.dll`, "LoadCount": 1.0, "LoadTime": nil, "File output": "Disabled"},
		),
		ok("scheduled_tasks", "windows.registry.scheduled_tasks.ScheduledTasks",
			row{"Task Name": `\Evil`, "Principal ID": "SYSTEM", "Display Name": "Evil", "Enabled": true, "Creation Time": "2026-01-20T10:00:00+00:00", "Last Run Time": nil, "Last Successful Run Time": nil, "Trigger Type": "Daily", "Trigger Description": "At 09:00", "Action Type": "Exec", "Action": `C:\Users\Public\evil.exe`, "Action Arguments": "", "Action Context": "SYSTEM", "Working Directory": `C:\Users\Public`, "Key Name": `\Evil`},
		),
	)
	evs := parseAll(t, a)
	for _, e := range evs {
		switch e.EventType {
		case evDLL, evScheduledTask, evShimcache, evAmcache:
			if strings.TrimSpace(e.FilePath) == "" || strings.TrimSpace(e.Extra["image_path"]) == "" {
				t.Errorf("%s: FilePath=%q image_path=%q; novelty's memoryImageName reads both", e.EventType, e.FilePath, e.Extra["image_path"])
			}
		}
	}
}
