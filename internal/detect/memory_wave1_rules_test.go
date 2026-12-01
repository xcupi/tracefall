package detect

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func memProcEvent(id, caseID, colID, sfID, host string, pid, ppid int64, name, path, cmd string, at time.Time, extra map[string]string) model.Event {
	if extra == nil {
		extra = map[string]string{}
	}
	if _, ok := extra["memory_source"]; !ok {
		extra["memory_source"] = "pslist+psscan"
	}
	return model.Event{
		ID:           id,
		CaseID:       caseID,
		CollectionID: colID,
		SourceFileID: sfID,
		Host:         host,
		Timestamp:    at,
		ArtifactType: model.ArtifactMemoryAnalysis,
		EventType:    model.EventProcessCreate,
		PID:          pid,
		PPID:         ppid,
		ProcessName:  name,
		ProcessPath:  path,
		CommandLine:  cmd,
		Extra:        extra,
	}
}

func normalWindowsServerTree(caseID, colID, sfID, host string, base time.Time) []model.Event {
	return []model.Event{
		memProcEvent(colID+"-p1", caseID, colID, sfID, host, 4, 0, "System", "", "", base, map[string]string{"session_id": "N/A"}),
		memProcEvent(colID+"-p2", caseID, colID, sfID, host, 360, 4, "smss.exe", `\SystemRoot\System32\smss.exe`, `\SystemRoot\System32\smss.exe`, base.Add(1*time.Second), map[string]string{"session_id": "N/A"}),
		// Note: wininit.exe, csrss.exe, and winlogon.exe typically have exited child smss.exe PIDs absent from snapshot.
		memProcEvent(colID+"-p3", caseID, colID, sfID, host, 480, 444, "csrss.exe", `%SystemRoot%\System32\csrss.exe`, `%SystemRoot%\system32\csrss.exe ObjectDirectory=\Windows`, base.Add(2*time.Second), map[string]string{"session_id": "0"}),
		memProcEvent(colID+"-p4", caseID, colID, sfID, host, 520, 444, "wininit.exe", `C:\Windows\System32\wininit.exe`, `wininit.exe`, base.Add(2*time.Second), map[string]string{"session_id": "0"}),
		memProcEvent(colID+"-p5", caseID, colID, sfID, host, 580, 560, "winlogon.exe", `C:\Windows\System32\winlogon.exe`, `winlogon.exe`, base.Add(3*time.Second), map[string]string{"session_id": "1"}),
		memProcEvent(colID+"-p6", caseID, colID, sfID, host, 620, 520, "services.exe", `\Device\HarddiskVolume2\Windows\System32\services.exe`, `C:\Windows\system32\services.exe`, base.Add(3*time.Second), map[string]string{"session_id": "0"}),
		memProcEvent(colID+"-p7", caseID, colID, sfID, host, 644, 520, "lsass.exe", `C:\Windows\System32\lsass.exe`, `C:\Windows\system32\lsass.exe`, base.Add(3*time.Second), map[string]string{"session_id": "0"}),
		memProcEvent(colID+"-p8", caseID, colID, sfID, host, 660, 520, "lsm.exe", `C:\Windows\System32\lsm.exe`, `C:\Windows\system32\lsm.exe`, base.Add(3*time.Second), map[string]string{"session_id": "0"}),
		memProcEvent(colID+"-p9", caseID, colID, sfID, host, 700, 520, "lsaiso.exe", `C:\Windows\System32\lsaiso.exe`, `C:\Windows\system32\lsaiso.exe`, base.Add(3*time.Second), map[string]string{"session_id": "0"}),
		memProcEvent(colID+"-p10", caseID, colID, sfID, host, 812, 620, "svchost.exe", `C:\Windows\System32\svchost.exe`, `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`, base.Add(4*time.Second), map[string]string{"session_id": "0"}),
		memProcEvent(colID+"-p11", caseID, colID, sfID, host, 900, 620, "spoolsv.exe", `C:\Windows\System32\spoolsv.exe`, `C:\Windows\System32\spoolsv.exe`, base.Add(5*time.Second), map[string]string{"session_id": "0"}),
		memProcEvent(colID+"-p12", caseID, colID, sfID, host, 1400, 1200, "explorer.exe", `C:\Windows\explorer.exe`, `C:\Windows\Explorer.EXE`, base.Add(10*time.Second), map[string]string{"session_id": "1"}),
		memProcEvent(colID+"-p13", caseID, colID, sfID, host, 1500, 812, "taskhostw.exe", `C:\Windows\System32\taskhostw.exe`, `taskhostw.exe`, base.Add(11*time.Second), map[string]string{"session_id": "1"}),
		memProcEvent(colID+"-p14", caseID, colID, sfID, host, 1510, 812, "taskhost.exe", `C:\Windows\System32\taskhost.exe`, `taskhost.exe`, base.Add(11*time.Second), map[string]string{"session_id": "1"}),
		memProcEvent(colID+"-p15", caseID, colID, sfID, host, 1520, 812, "taskhostex.exe", `C:\Windows\System32\taskhostex.exe`, `taskhostex.exe`, base.Add(11*time.Second), map[string]string{"session_id": "1"}),
		memProcEvent(colID+"-p16", caseID, colID, sfID, host, 1530, 812, "sihost.exe", `C:\Windows\System32\sihost.exe`, `sihost.exe`, base.Add(11*time.Second), map[string]string{"session_id": "1"}),
		memProcEvent(colID+"-p17", caseID, colID, sfID, host, 1600, 1400, "Ssms.exe", `C:\Program Files (x86)\Microsoft SQL Server Management Studio 19\Common7\IDE\Ssms.exe`, `Ssms.exe`, base.Add(12*time.Second), map[string]string{"session_id": "1"}),
	}
}

func TestMemoryCoreProcessAnomaly_BenignNormalServerAndMultiHostIsolation(t *testing.T) {
	base := time.Date(2026, 4, 1, 8, 0, 0, 0, time.UTC)
	var events []model.Event
	events = append(events, normalWindowsServerTree("case-01", "col-dc01", "sf-1", "WIN-DC01.example.com", base)...)
	events = append(events, normalWindowsServerTree("case-01", "col-app01", "sf-2", "WIN-APP01.example.com", base)...)
	// Exited historical lsass.exe in same snapshot must NOT cause singleton violation.
	events = append(events, memProcEvent("exited-lsass", "case-01", "col-dc01", "sf-1", "WIN-DC01.example.com", 999, 520, "lsass.exe", `C:\Windows\System32\lsass.exe`, "", base.Add(1*time.Minute), map[string]string{
		"session_id": "0",
		"exit_time":  "2026-04-01T08:01:30Z",
	}))
	// Linux memory processes must be skipped entirely.
	events = append(events, memProcEvent("lin-1", "case-01", "col-lin", "sf-3", "web01.example.com", 100, 1, "scvhost.exe", "/tmp/scvhost.exe", "", base, map[string]string{
		"memory_source": "linux.pslist",
	}))

	findings := (memoryCoreProcessAnomaly{}).Evaluate(events)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for clean multi-host Windows trees + Linux memory, got %d: %+v", len(findings), findings)
	}
}

func TestMemoryCoreProcessAnomaly_AllSixChecks(t *testing.T) {
	base := time.Date(2026, 4, 1, 9, 0, 0, 0, time.UTC)
	rule := memoryCoreProcessAnomaly{}

	t.Run("singleton_violation_critical", func(t *testing.T) {
		evs := normalWindowsServerTree("c1", "col1", "sf1", "SRV01.example.com", base)
		evs = append(evs, memProcEvent("dup-lsass", "c1", "col1", "sf1", "SRV01.example.com", 4040, 520, "lsass.exe", `C:\Windows\System32\lsass.exe`, "", base.Add(2*time.Minute), map[string]string{"session_id": "0"}))
		fs := rule.Evaluate(evs)
		if len(fs) != 1 {
			t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
		}
		if fs[0].Severity != model.SeverityCritical {
			t.Errorf("severity = %q, want %q", fs[0].Severity, model.SeverityCritical)
		}
		if !strings.Contains(strings.ToLower(fs[0].Title), "singleton") {
			t.Errorf("unexpected title: %s", fs[0].Title)
		}
	})

	t.Run("invalid_path_critical", func(t *testing.T) {
		evs := []model.Event{
			memProcEvent("bad-path", "c1", "col1", "sf1", "SRV01.example.com", 2100, 620, "svchost.exe", `C:\Users\Public\svchost.exe`, `C:\Users\Public\svchost.exe -k netsvcs`, base, map[string]string{"session_id": "0"}),
		}
		fs := rule.Evaluate(evs)
		if len(fs) != 1 || fs[0].Severity != model.SeverityCritical {
			t.Fatalf("expected 1 CRITICAL finding, got %+v", fs)
		}
		if !strings.Contains(fs[0].Description, "invalid image path") {
			t.Errorf("missing invalid path detail: %s", fs[0].Description)
		}
	})

	t.Run("invalid_session_high", func(t *testing.T) {
		evs := []model.Event{
			memProcEvent("bad-sess", "c1", "col1", "sf1", "SRV01.example.com", 2200, 520, "lsass.exe", `C:\Windows\System32\lsass.exe`, "", base, map[string]string{"session_id": "2"}),
		}
		fs := rule.Evaluate(evs)
		if len(fs) != 1 || fs[0].Severity != model.SeverityHigh {
			t.Fatalf("expected 1 HIGH finding, got %+v", fs)
		}
		if !strings.Contains(fs[0].Description, "invalid session ID") {
			t.Errorf("missing invalid session detail: %s", fs[0].Description)
		}
	})

	t.Run("invalid_parent_child_high_only_when_parent_present", func(t *testing.T) {
		evs := []model.Event{
			memProcEvent("cmd", "c1", "col1", "sf1", "SRV01.example.com", 3000, 1400, "cmd.exe", `C:\Windows\System32\cmd.exe`, "cmd.exe", base, map[string]string{"session_id": "1"}),
			memProcEvent("bad-svc", "c1", "col1", "sf1", "SRV01.example.com", 3010, 3000, "svchost.exe", `C:\Windows\System32\svchost.exe`, `svchost.exe -k netsvcs`, base.Add(time.Second), map[string]string{"session_id": "0"}),
			// Parent PID 9999 NOT in snapshot -> must NOT false positive!
			memProcEvent("exited-parent-lsass", "c1", "col1", "sf1", "SRV01.example.com", 3020, 9999, "lsass.exe", `C:\Windows\System32\lsass.exe`, "", base.Add(time.Second), map[string]string{"session_id": "0"}),
		}
		fs := rule.Evaluate(evs)
		if len(fs) != 1 || fs[0].Severity != model.SeverityHigh {
			t.Fatalf("expected 1 HIGH finding for svchost->cmd only, got %+v", fs)
		}
		if !strings.Contains(fs[0].Description, "unexpected parent cmd.exe") {
			t.Errorf("missing parent detail: %s", fs[0].Description)
		}
	})

	t.Run("svchost_missing_dash_k_high", func(t *testing.T) {
		evs := []model.Event{
			memProcEvent("svc", "c1", "col1", "sf1", "SRV01.example.com", 620, 520, "services.exe", `C:\Windows\System32\services.exe`, "", base, map[string]string{"session_id": "0"}),
			memProcEvent("bad-svchost", "c1", "col1", "sf1", "SRV01.example.com", 3100, 620, "svchost.exe", `C:\Windows\System32\svchost.exe`, `C:\Windows\System32\svchost.exe -s HiddenSvc`, base.Add(time.Second), map[string]string{"session_id": "0"}),
		}
		fs := rule.Evaluate(evs)
		if len(fs) != 1 || fs[0].Severity != model.SeverityHigh {
			t.Fatalf("expected 1 HIGH finding, got %+v", fs)
		}
		if !strings.Contains(fs[0].Description, "-k") {
			t.Errorf("missing -k detail: %s", fs[0].Description)
		}
	})

	t.Run("typosquatting_critical", func(t *testing.T) {
		typos := []string{"scvhost.exe", "svch0st.exe", "lsas.exe", "lssas.exe", "csrs.exe", "expl0rer.exe"}
		var evs []model.Event
		for i, name := range typos {
			evs = append(evs, memProcEvent("typo-"+itoa(i), "c1", "col1", "sf1", "SRV01.example.com", int64(4000+i), 1400, name, `C:\Users\Public\`+name, "", base, nil))
		}
		fs := rule.Evaluate(evs)
		if len(fs) != len(typos) {
			t.Fatalf("got %d findings for %d typosquats, want %d: %+v", len(fs), len(typos), len(typos), fs)
		}
		for _, f := range fs {
			if f.Severity != model.SeverityCritical {
				t.Errorf("typosquat finding %q severity = %q, want CRITICAL", f.Title, f.Severity)
			}
		}
	})
}

func TestMemoryLSASSHandleAccess(t *testing.T) {
	base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	mkHandle := func(id, proc string, pid int64, hType, hName, access string) model.Event {
		return model.Event{
			ID:           id,
			CaseID:       "case-02",
			CollectionID: "col-02",
			Host:         "WKSTN-01.example.com",
			Timestamp:    base,
			ArtifactType: model.ArtifactMemoryAnalysis,
			EventType:    eventMemoryHandle,
			ProcessName:  proc,
			PID:          pid,
			Extra: map[string]string{
				"handle_type":    hType,
				"handle_name":    hName,
				"granted_access": access,
			},
		}
	}

	events := []model.Event{
		// Positive: non-allowlisted dumper with 0x1010 and 0x143a (same PID -> grouped into 1 finding)
		mkHandle("h1", "procdump64.exe", 5120, "Process", "lsass.exe Pid 644", "0x1010"),
		mkHandle("h2", "procdump64.exe", 5120, "Process", "lsass (644)", "0x143a"),
		// Positive: second suspicious process with 0x1fffff
		mkHandle("h3", "rundll32.exe", 6100, "Process", "lsass.exe Pid 644", "0x1fffff"),
		// Negative: allowlisted Defender & CSRSS & Falcon
		mkHandle("h4", "MsMpEng.exe", 2048, "Process", "lsass.exe Pid 644", "0x1410"),
		mkHandle("h5", "csrss.exe", 480, "Process", "lsass.exe Pid 644", "0x1fffff"),
		mkHandle("h6", "CSFalconService.exe", 2300, "Process", "lsass.exe Pid 644", "0x1438"),
		// Negative: PROCESS_QUERY_LIMITED_INFORMATION only (no PROCESS_VM_READ 0x0010)
		mkHandle("h7", "monitoring.exe", 7000, "Process", "lsass.exe Pid 644", "0x1000"),
		// Negative: non-LSASS target
		mkHandle("h8", "procdump64.exe", 5120, "Process", "notepad.exe Pid 8800", "0x1fffff"),
	}

	fs := (memoryLSASSHandleAccess{}).Evaluate(events)
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityCritical {
			t.Errorf("finding %q severity = %q, want CRITICAL", f.Title, f.Severity)
		}
		if len(f.Techniques) != 1 || f.Techniques[0] != "T1003.001" {
			t.Errorf("unexpected techniques: %v", f.Techniques)
		}
	}
}

func TestMemorySuspiciousNamedPipe(t *testing.T) {
	base := time.Date(2026, 4, 1, 11, 0, 0, 0, time.UTC)
	mkPipe := func(id, proc string, pid int64, pipe string) model.Event {
		return model.Event{
			ID:           id,
			CaseID:       "case-03",
			CollectionID: "col-03",
			Host:         "APP01.example.com",
			Timestamp:    base,
			ArtifactType: model.ArtifactMemoryAnalysis,
			EventType:    eventMemoryHandle,
			ProcessName:  proc,
			PID:          pid,
			FilePath:     pipe,
			Extra: map[string]string{
				"handle_type": "File",
				"handle_name": pipe,
			},
		}
	}

	events := []model.Event{
		// Positives
		mkPipe("p1", "rundll32.exe", 4100, `\Device\NamedPipe\msse-4921-server`),
		mkPipe("p2", "dllhost.exe", 4200, `\Device\NamedPipe\postex_a1b2`),
		mkPipe("p3", "svchost.exe", 4300, `\Device\NamedPipe\status_7f3a`),
		mkPipe("p4", "svchost.exe", 4301, `\Device\NamedPipe\msagent_4e`),
		mkPipe("p5", "chrome.exe", 4400, `\Device\NamedPipe\mojo.5688.8052.183894939787088877`),
		mkPipe("p6", "PSEXESVC.exe", 4500, `\Device\NamedPipe\PSEXESVC`),
		mkPipe("p7", "implant.exe", 4600, `\Device\NamedPipe\sliver-beacon`),
		mkPipe("p8", "remcom.exe", 4700, `\Device\NamedPipe\RemCom_communicaton`),
		// Negatives (benign Windows RPC pipes + non-hex status pipe + normal file handle)
		mkPipe("n1", "lsass.exe", 644, `\Device\NamedPipe\lsarpc`),
		mkPipe("n2", "services.exe", 620, `\Device\NamedPipe\InitShutdown`),
		mkPipe("n3", "spoolsv.exe", 900, `\Device\NamedPipe\spoolss`),
		mkPipe("n4", "monitor.exe", 5000, `\Device\NamedPipe\status_monitor`),
		mkPipe("n5", "explorer.exe", 1400, `\Device\HarddiskVolume2\Windows\System32\psexesvc.exe`),
	}

	fs := (memorySuspiciousNamedPipe{}).Evaluate(events)
	if len(fs) != 8 {
		t.Fatalf("got %d findings, want 8: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityHigh {
			t.Errorf("finding %q severity = %q, want HIGH", f.Title, f.Severity)
		}
	}
}

func TestMemoryHijackedEnvVar(t *testing.T) {
	base := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	mkEnv := func(id, proc string, pid int64, k, v string) model.Event {
		return model.Event{
			ID:           id,
			CaseID:       "case-04",
			CollectionID: "col-04",
			Host:         "DEV01.example.com",
			Timestamp:    base,
			ArtifactType: model.ArtifactMemoryAnalysis,
			EventType:    eventMemoryProcessEnv,
			ProcessName:  proc,
			PID:          pid,
			Extra: map[string]string{
				"env_name":  k,
				"env_value": v,
			},
		}
	}

	events := []model.Event{
		// Positives
		mkEnv("e1", "w3wp.exe", 3100, "COR_PROFILER", "{11111111-2222-3333-4444-555555555555}"),
		mkEnv("e2", "w3wp.exe", 3100, "COR_PROFILER_PATH_64", `C:\Users\Public\prof.dll`),
		mkEnv("e3", "dotnet.exe", 3200, "DOTNET_STARTUP_HOOKS", `C:\ProgramData\hook.dll`),
		mkEnv("e4", "python.exe", 3300, "PYTHONSTARTUP", `C:\Users\alice\AppData\Local\Temp\init.py`),
		mkEnv("e5", "node.exe", 3400, "NODE_OPTIONS", `--require C:\Temp\preload.js`),
		mkEnv("e6", "cmd.exe", 3500, "COMSPEC", `C:\Users\Public\evil.exe`),
		// Negatives
		mkEnv("n1", "cmd.exe", 3600, "COMSPEC", `C:\Windows\System32\cmd.exe`),
		mkEnv("n2", "cmd.exe", 3601, "COMSPEC", `%SystemRoot%\System32\cmd.exe`),
		mkEnv("n3", "node.exe", 3700, "NODE_OPTIONS", `--max-old-space-size=4096`),
		mkEnv("n4", "dotnet.exe", 3800, "COR_PROFILER", ""),
		mkEnv("n5", "explorer.exe", 1400, "PATH", `C:\Windows\System32;C:\Windows`),
	}

	fs := (memoryHijackedEnvVar{}).Evaluate(events)
	if len(fs) != 6 {
		t.Fatalf("got %d findings, want 6: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityHigh {
			t.Errorf("finding %q severity = %q, want HIGH", f.Title, f.Severity)
		}
	}
}

func TestMemoryYaraSignatureMatch(t *testing.T) {
	base := time.Date(2026, 4, 1, 13, 0, 0, 0, time.UTC)
	mkYara := func(id, proc string, pid int64, ruleName, sev string) model.Event {
		return model.Event{
			ID:           id,
			CaseID:       "case-05",
			CollectionID: "col-05",
			Host:         "FIN01.example.com",
			Timestamp:    base,
			ArtifactType: model.ArtifactMemoryAnalysis,
			EventType:    eventMemoryYaraMatch,
			ProcessName:  proc,
			PID:          pid,
			Extra: map[string]string{
				"yara_rule":      ruleName,
				"yara_severity":  sev,
				"yara_component": "$mz_hdr",
			},
		}
	}

	events := []model.Event{
		// Two hits of same rule + PID -> grouped into 1 CRITICAL finding
		mkYara("y1", "rundll32.exe", 4000, "CobaltStrike_Beacon_x64", "high"),
		mkYara("y2", "rundll32.exe", 4000, "CobaltStrike_Beacon_x64", "high"),
		// Explicit critical metadata -> CRITICAL
		mkYara("y3", "loader.exe", 4100, "Custom_Reflective_Loader", "critical"),
		// Non-critical keyword + high severity -> HIGH
		mkYara("y4", "script.exe", 4200, "Suspicious_Obfuscated_Strings", "high"),
	}

	fs := (memoryYaraSignatureMatch{}).Evaluate(events)
	if len(fs) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(fs), fs)
	}
	byTitle := map[string]model.Finding{}
	for _, f := range fs {
		byTitle[f.Title] = f
	}
	for _, f := range fs {
		switch {
		case strings.Contains(f.Title, "CobaltStrike_Beacon_x64"):
			if f.Severity != model.SeverityCritical || len(f.SupportingEvents) != 2 {
				t.Errorf("cobalt finding = sev %q events %d, want critical/2", f.Severity, len(f.SupportingEvents))
			}
		case strings.Contains(f.Title, "Custom_Reflective_Loader"):
			if f.Severity != model.SeverityCritical {
				t.Errorf("custom critical finding = sev %q, want critical", f.Severity)
			}
		case strings.Contains(f.Title, "Suspicious_Obfuscated_Strings"):
			if f.Severity != model.SeverityHigh {
				t.Errorf("generic yara finding = sev %q, want high", f.Severity)
			}
		default:
			t.Errorf("unexpected finding: %+v", f)
		}
	}
}

func TestMemoryPatchGuardCrashAnomaly(t *testing.T) {
	base := time.Date(2026, 4, 1, 14, 0, 0, 0, time.UTC)
	mkCrash := func(id, sfID, code string) model.Event {
		return model.Event{
			ID:           id,
			CaseID:       "case-06",
			CollectionID: "col-06",
			SourceFileID: sfID,
			Host:         "DB01.example.com",
			Timestamp:    base,
			ArtifactType: model.ArtifactMemoryAnalysis,
			EventType:    eventMemoryCrashMetadata,
			Extra: map[string]string{
				"bugcheck_code": code,
			},
		}
	}

	events := []model.Event{
		mkCrash("c1", "sf-1", "0x00000109"),
		mkCrash("c2", "sf-2", "0x139"),
		// Benign / normal crash BugCheck codes must NOT fire.
		mkCrash("n1", "sf-3", "0x00000050"),
		mkCrash("n2", "sf-4", "0x000000D1"),
	}

	fs := (memoryPatchGuardCrashAnomaly{}).Evaluate(events)
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	for _, f := range fs {
		if f.Severity != model.SeverityHigh {
			t.Errorf("finding %q severity = %q, want HIGH", f.Title, f.Severity)
		}
	}
}
