package detect

import (
	"testing"

	"tracefall/internal/model"
)

func TestPivotContainmentTargets_ExactBasenameBounded(t *testing.T) {
	targets := []string{`C:\Windows\Temp\tool1.exe`, `C:\w`, `C:\w\`, `C:\Windows\Temp\none.txt`}
	evs := []model.Event{
		{ID: "mft1", Host: "HOST-X", EventType: "file_record", FilePath: `C:\Windows\Temp\TOOL1.EXE`},
		{ID: "usn1", Host: "HOST-Y", EventType: "usn_change", FilePath: `D:\copy\tool1.exe`},
		{ID: "near", Host: "HOST-X", EventType: "file_record", FilePath: `C:\Windows\Temp\tool1.exe.bak`},
		{ID: "proc", Host: "HOST-X", EventType: model.EventProcessCreate, ProcessPath: `C:\Windows\Temp\tool1.exe`},
		{ID: "self", Host: "HOST-X", EventType: model.EventPowerShellScript, CommandLine: `tool1.exe`, FilePath: `C:\x\tool1.exe`},
		{ID: "dir", Host: "HOST-X", EventType: "file_record", FilePath: `C:\other\w`},
	}
	got := PivotContainmentTargets(targets, evs, 2)
	if len(got) != 4 {
		t.Fatalf("pivots=%d want one per target", len(got))
	}
	p := got[0]
	if p.Basename != "tool1.exe" || p.Total != 3 || len(p.EventIDs) != 2 || !p.Capped {
		t.Fatalf("tool1 pivot %+v (want 3 exact matches, 2 listed, capped; no near-miss, no script self-match)", p)
	}
	if got[1].Skipped == "" || got[2].Skipped == "" || len(got[1].EventIDs) != 0 {
		t.Fatalf("generic/empty basenames must be skipped, got %+v %+v", got[1], got[2])
	}
	if got[3].Total != 0 || got[3].Skipped != "" {
		t.Fatalf("none.txt %+v", got[3])
	}
}
