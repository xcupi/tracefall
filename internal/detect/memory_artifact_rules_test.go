package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

// The memory artifact event types. Literals on purpose: the parser fixes them
// and a rename on either side must fail a test in both packages.
const (
	memEvPsXView        = "memory_psxview"
	memEvHollowing      = "memory_process_hollowing_signal"
	memEvGhosting       = "memory_process_ghosting_signal"
	memEvMasquerade     = "memory_process_masquerade_signal"
	memEvUnlinkedModule = "memory_unlinked_module"
	memEvSuspiciousThr  = "memory_suspicious_thread"
	memEvHiddenService  = "memory_hidden_service"
	memEvDriverNoModule = "memory_driver_without_module"
	memEvSession        = "memory_session"
	memEvProcessSIDs    = "memory_process_sids"
	memEvPrivilege      = "memory_privilege"
	memEvDLL            = "memory_dll"
	memEvUserAssist     = "memory_userassist"
	memEvScheduledTask  = "memory_scheduled_task"
	memEvShimcache      = "memory_shimcache"
	memEvAmcache        = "memory_amcache"
	memEvHive           = "memory_hive"
)

var memTestTime = time.Date(2026, 2, 1, 9, 30, 0, 0, time.UTC)

var memEventSeq int

func memEvent(typ string, pid int64, name string, extra map[string]string) model.Event {
	memEventSeq++
	if extra == nil {
		extra = map[string]string{}
	}
	extra["evidence_kind"] = "memory"
	return model.Event{
		ID: fmt.Sprintf("ev-%03d", memEventSeq), CaseID: "case", CollectionID: "col", Host: "HOST",
		Timestamp: memTestTime, EventType: typ, PID: pid, ProcessName: name,
		ArtifactType: model.ArtifactMemoryAnalysis, Extra: extra,
	}
}

func runMemoryRule(t *testing.T, rule Rule, events ...model.Event) []model.Finding {
	t.Helper()
	return rule.Evaluate(events)
}

func TestMemoryHiddenProcessPsXView_PositiveAndNegatives(t *testing.T) {
	readable := memEvent(model.EventProcessCreate, 600, "svchost.exe", map[string]string{"memory_source": "pslist"})
	hidden := memEvent(memEvPsXView, 1337, "hidden.exe", map[string]string{"pslist": "false", "psscan": "true", "exit_time": ""})
	if got := runMemoryRule(t, memoryHiddenProcessPsXView{}, readable, hidden); len(got) != 1 {
		t.Fatalf("%d findings, want 1: %+v", len(got), got)
	}
	if got := runMemoryRule(t, memoryHiddenProcessPsXView{}, hidden); len(got) != 0 {
		t.Errorf("%d findings without a readable pslist, want 0 (B3: an unread list is not an empty one)", len(got))
	}
	exited := memEvent(memEvPsXView, 999, "dead.exe", map[string]string{"pslist": "false", "psscan": "true", "exit_time": "2026-02-01T09:00:00Z"})
	if got := runMemoryRule(t, memoryHiddenProcessPsXView{}, readable, exited); len(got) != 0 {
		t.Errorf("an exited process was reported as hidden: %+v", got)
	}
	listed := memEvent(memEvPsXView, 600, "svchost.exe", map[string]string{"pslist": "true", "psscan": "true"})
	if got := runMemoryRule(t, memoryHiddenProcessPsXView{}, readable, listed); len(got) != 0 {
		t.Errorf("a listed process was reported as hidden: %+v", got)
	}
}

func TestMemoryInjectionSignals_PositiveAndNegative(t *testing.T) {
	hollow := memEvent(memEvHollowing, 4242, "powershell.exe", map[string]string{"notes": "There is no VAD starting at the base address of the process executable"})
	ghost := memEvent(memEvGhosting, 5150, "ghost.exe", map[string]string{"delete_pending": "1", "path": `C:\Users\Public\ghost.exe`})
	masq := memEvent(memEvMasquerade, 777, "rundll32.exe", map[string]string{"name_mismatch": "true", "peb_image_path": `C:\Windows\System32\svchost.exe`})
	got := runMemoryRule(t, memoryInjectionSignals{}, hollow, ghost, masq)
	if len(got) != 3 {
		t.Fatalf("%d findings, want one per process: %+v", len(got), got)
	}
	for _, f := range got {
		if f.RuleID != "memory-process-injection-signal" || len(f.SupportingEvents) != 1 {
			t.Errorf("finding = %+v", f)
		}
	}
	// Two independent signals for one process are one finding, not two.
	both := runMemoryRule(t, memoryInjectionSignals{}, hollow,
		memEvent(memEvGhosting, 4242, "powershell.exe", map[string]string{"delete_on_close": "1"}))
	if len(both) != 1 || !strings.Contains(strings.ToLower(both[0].Description), "two") {
		t.Errorf("corroborated finding = %+v", both)
	}
	notFlagged := memEvent(memEvMasquerade, 600, "svchost.exe", map[string]string{"name_mismatch": "false", "image_path_spoofed": "false", "command_line_spoofed": "false"})
	if got := runMemoryRule(t, memoryInjectionSignals{}, notFlagged); len(got) != 0 {
		t.Errorf("an unflagged masquerade row produced a finding: %+v", got)
	}
}

func TestMemoryUnlinkedModule_SkipsKnownEDRAndAgentProcesses(t *testing.T) {
	positive := memEvent(memEvUnlinkedModule, 4242, "powershell.exe", map[string]string{"unlinked": "true", "file_backed": "true", "mapped_path": `C:\Windows\System32\hidden.dll`})
	if got := runMemoryRule(t, memoryUnlinkedModule{}, positive); len(got) != 1 {
		t.Fatalf("%d findings, want 1", len(got))
	}
	for _, name := range []string{"MsMpEng.exe", "gc_worker.exe", "CSFalconService.exe"} {
		e := memEvent(memEvUnlinkedModule, 900, name, map[string]string{"unlinked": "true", "file_backed": "true", "mapped_path": `C:\ProgramData\Vendor\agent.dll`})
		if got := runMemoryRule(t, memoryUnlinkedModule{}, e); len(got) != 0 {
			t.Errorf("%s produced a finding; it is one of the known false-positive processes: %+v", name, got)
		}
	}
}

func TestMemoryHiddenService_PositiveAndNegative(t *testing.T) {
	pos := memEvent(memEvHiddenService, 600, "", map[string]string{"service_name": "HidSvc", "hidden_from_service_list": "true", "binary_registry": `C:\Windows\System32\svchost.exe -k netsvcs`})
	if got := runMemoryRule(t, memoryHiddenService{}, pos); len(got) != 1 {
		t.Fatalf("%d findings, want 1", len(got))
	}
	neg := memEvent(memEvHiddenService, 600, "", map[string]string{"service_name": "HidSvc", "hidden_from_service_list": "false"})
	if got := runMemoryRule(t, memoryHiddenService{}, neg); len(got) != 0 {
		t.Errorf("a service that is not scan-only produced a finding: %+v", got)
	}
}

func TestMemoryHiddenService_SmallCountVsPagedOutMassSummary(t *testing.T) {
	// Small count (3 hidden services in one snapshot): emit 3 individual HIGH findings.
	var small []model.Event
	for i := 0; i < 3; i++ {
		e := memEvent(memEvHiddenService, 600, "", map[string]string{
			"service_name":             fmt.Sprintf("HiddenSvc%02d", i),
			"hidden_from_service_list": "true",
			"state":                    "SERVICE_RUNNING",
			"start_type":               "SERVICE_AUTO_START",
		})
		e.CollectionID = "col-small"
		small = append(small, e)
	}
	gotSmall := runMemoryRule(t, memoryHiddenService{}, small...)
	if len(gotSmall) != 3 {
		t.Fatalf("small count: got %d findings, want 3: %+v", len(gotSmall), gotSmall)
	}
	for _, f := range gotSmall {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceMedium {
			t.Errorf("small count finding level = %s/%s, want high/medium", f.Severity, f.Confidence)
		}
		if len(f.SupportingEvents) != 1 {
			t.Errorf("small count supporting events = %d, want 1", len(f.SupportingEvents))
		}
	}

	// Mass paged-out count (60 unmatched services in one snapshot): suppress
	// individual HIGH alerts and emit a single LOW/LOW incomplete-walk summary.
	var mass []model.Event
	for i := 0; i < 60; i++ {
		e := memEvent(memEvHiddenService, 600, "", map[string]string{
			"service_name":             fmt.Sprintf("WinSvc%03d", i),
			"hidden_from_service_list": "true",
			"state":                    "SERVICE_RUNNING",
			"start_type":               "SERVICE_DEMAND_START",
		})
		e.CollectionID = "col-paged"
		mass = append(mass, e)
	}
	gotMass := runMemoryRule(t, memoryHiddenService{}, mass...)
	if len(gotMass) != 1 {
		t.Fatalf("mass paged-out: got %d findings, want 1 summary: %+v", len(gotMass), gotMass)
	}
	summary := gotMass[0]
	if summary.Severity != model.SeverityLow || summary.Confidence != model.ConfidenceLow {
		t.Errorf("mass summary level = %s/%s, want low/low", summary.Severity, summary.Confidence)
	}
	wantTitle := "Service list walk incomplete in memory snapshot (60 pool-scanned services unmatched)"
	if summary.Title != wantTitle {
		t.Errorf("mass summary title = %q, want %q", summary.Title, wantTitle)
	}
	if len(summary.SupportingEvents) != 5 {
		t.Errorf("mass summary supporting events = %d, want bounded sample of 5", len(summary.SupportingEvents))
	}
	if !strings.Contains(strings.ToLower(summary.Description), "paged out") {
		t.Errorf("mass summary description missing paged-out explanation: %s", summary.Description)
	}

	// Mixed collections in one evaluation stay isolated: col-paged collapses to
	// 1 LOW while col-small keeps its 3 HIGH findings.
	combined := append(append([]model.Event{}, mass...), small...)
	gotCombined := runMemoryRule(t, memoryHiddenService{}, combined...)
	if len(gotCombined) != 4 {
		t.Fatalf("combined collections: got %d findings, want 4 (1 LOW + 3 HIGH)", len(gotCombined))
	}
	var highs, lows int
	for _, f := range gotCombined {
		switch f.Severity {
		case model.SeverityHigh:
			highs++
		case model.SeverityLow:
			lows++
		}
	}
	if highs != 3 || lows != 1 {
		t.Errorf("combined severities: high=%d low=%d, want high=3 low=1", highs, lows)
	}

	// Empty CollectionID falls back to grouping by Host.
	var hostFallback []model.Event
	for i := 0; i < 45; i++ {
		e := memEvent(memEvHiddenService, 600, "", map[string]string{
			"service_name":             fmt.Sprintf("HostSvc%03d", i),
			"hidden_from_service_list": "true",
		})
		e.CollectionID = ""
		e.Host = "WKSTN-FALLBACK"
		hostFallback = append(hostFallback, e)
	}
	gotFallback := runMemoryRule(t, memoryHiddenService{}, hostFallback...)
	if len(gotFallback) != 1 || gotFallback[0].Severity != model.SeverityLow {
		t.Fatalf("host fallback mass count: got %+v, want 1 LOW summary", gotFallback)
	}
}

func TestMemoryDriverWithoutModule_SkipsKnownExceptions(t *testing.T) {
	pos := memEvent(memEvDriverNoModule, 0, "", map[string]string{"driver_name": `\Driver\Evil`, "known_exception": "false", "service_key": `\Registry\Machine\System\CurrentControlSet\Services\evil`})
	if got := runMemoryRule(t, memoryDriverWithoutModule{}, pos); len(got) != 1 {
		t.Fatalf("%d findings, want 1", len(got))
	}
	neg := memEvent(memEvDriverNoModule, 0, "", map[string]string{"driver_name": "ACPI_HAL", "known_exception": "true"})
	if got := runMemoryRule(t, memoryDriverWithoutModule{}, neg); len(got) != 0 {
		t.Errorf("a known Windows driver exception produced a finding: %+v", got)
	}
}

func TestMemoryRiskyPrivilege_SkipsSystemProcessesAndOrdinaryPrivileges(t *testing.T) {
	pos := memEvent(memEvPrivilege, 4242, "powershell.exe", map[string]string{"privilege": "SeDebugPrivilege", "attributes": "Present,Enabled"})
	if got := runMemoryRule(t, memoryRiskyPrivilege{}, pos); len(got) != 1 {
		t.Fatalf("%d findings, want 1", len(got))
	}
	system := memEvent(memEvPrivilege, 4, "System", map[string]string{"privilege": "SeDebugPrivilege", "attributes": "Enabled"})
	if got := runMemoryRule(t, memoryRiskyPrivilege{}, system); len(got) != 0 {
		t.Errorf("the System process produced a finding: %+v", got)
	}
	ordinary := memEvent(memEvPrivilege, 600, "svchost.exe", map[string]string{"privilege": "SeShutdownPrivilege", "attributes": "Enabled"})
	if got := runMemoryRule(t, memoryRiskyPrivilege{}, ordinary); len(got) != 0 {
		t.Errorf("an ordinary privilege produced a finding: %+v", got)
	}
}

func TestMemoryUnusualDLLPath_PositiveAndNegatives(t *testing.T) {
	pos := memEvent(memEvDLL, 4242, "powershell.exe", map[string]string{"dll_name": "evil.dll", "path_kind": "user"})
	pos.FilePath = `C:\Users\Public\evil.dll`
	if got := runMemoryRule(t, memoryUnusualDLLPath{}, pos); len(got) != 1 {
		t.Fatalf("%d findings, want 1", len(got))
	}
	system := memEvent(memEvDLL, 600, "svchost.exe", map[string]string{"dll_name": "kernel32.dll", "path_kind": "system"})
	system.FilePath = `C:\Windows\System32\kernel32.dll`
	if got := runMemoryRule(t, memoryUnusualDLLPath{}, system); len(got) != 0 {
		t.Errorf("a System32 DLL produced a finding: %+v", got)
	}
	dotnet := memEvent(memEvDLL, 4242, "powershell.exe", map[string]string{"dll_name": "mscorlib.dll", "path_kind": "system"})
	dotnet.FilePath = `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll`
	if got := runMemoryRule(t, memoryUnusualDLLPath{}, dotnet); len(got) != 0 {
		t.Errorf("a CLR runtime DLL produced a finding: %+v", got)
	}
	defender := memEvent(memEvDLL, 900, "MsMpEng.exe", map[string]string{"dll_name": "mp.dll", "path_kind": "programdata"})
	defender.FilePath = `C:\ProgramData\Microsoft\Windows Defender\mp.dll`
	if got := runMemoryRule(t, memoryUnusualDLLPath{}, defender); len(got) != 0 {
		t.Errorf("a Defender DLL produced a finding: %+v", got)
	}
}

// Every rule declares the event types it reads; the engine loads only those.
func TestMemoryArtifactRules_InputsNameEveryEventTheyRead(t *testing.T) {
	cases := []struct {
		rule Rule
		want []string
	}{
		{memoryHiddenProcessPsXView{}, []string{memEvPsXView, model.EventProcessCreate}},
		{memoryInjectionSignals{}, []string{memEvHollowing, memEvGhosting, memEvMasquerade}},
		{memoryUnlinkedModule{}, []string{memEvUnlinkedModule}},
		{memoryHiddenService{}, []string{memEvHiddenService}},
		{memoryDriverWithoutModule{}, []string{memEvDriverNoModule}},
		{memoryRiskyPrivilege{}, []string{memEvPrivilege}},
		{memoryUnusualDLLPath{}, []string{memEvDLL}},
	}
	for _, tc := range cases {
		in, ok := tc.rule.(interface{ Inputs() model.EventFilter })
		if !ok {
			t.Fatalf("%s has no Inputs", tc.rule.ID())
		}
		got := append([]string(nil), in.Inputs().Types...)
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s inputs = %v, want %v", tc.rule.ID(), got, tc.want)
		}
		if len(in.Inputs().Artifacts) != 1 || in.Inputs().Artifacts[0] != model.ArtifactMemoryAnalysis {
			t.Errorf("%s artifact filter = %v", tc.rule.ID(), in.Inputs().Artifacts)
		}
	}
}
