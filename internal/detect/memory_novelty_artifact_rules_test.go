package detect

import (
	"strings"
	"testing"

	"tracefall/internal/model"
)

// TestMemoryNoveltyRules_TaskServiceAmcache covers the rules added for the
// memory artifact types that have a disk counterpart: a memory-only scheduled
// task, a memory-only service (svcscan or svcdiff) and a memory-only Amcache
// entry. Each is a low/medium review lead and carries the mandatory caveat;
// an event labelled anything other than memory_only produces nothing.
func TestMemoryNoveltyRules_TaskServiceAmcache(t *testing.T) {
	task := noveltyEvent("t1", "memory_scheduled_task", map[string]string{
		"novelty_kind": "scheduled_task",
		"task_name":    `\Evil\Updater`,
	})
	task.FilePath = `C:\Users\Public\upd.exe`
	svc := noveltyEvent("s1", model.EventMemoryService, map[string]string{
		"novelty_kind": "service", "service_name": "GhostSvc", "image_path": `C:\Ghost\ghost.exe`,
	})
	hidden := noveltyEvent("s2", "memory_hidden_service", map[string]string{
		"novelty_kind": "service", "service_name": "HiddenSvc", "image_path": `C:\Hidden\h.exe`,
	})
	am := noveltyEvent("a1", "memory_amcache", map[string]string{
		"novelty_kind": "amcache", "image_path": `C:\Temp\dropper.exe`,
	})
	onDisk := noveltyEvent("t2", "memory_scheduled_task", map[string]string{
		"novelty_kind": "scheduled_task", "task_name": `\Contoso\Agent`,
	})
	onDisk.Extra["novelty"] = "also_on_disk"

	got := MemoryNoveltyFindings([]model.Event{task, svc, hidden, am, onDisk})
	byRule := findingsByRule(got)

	if n := len(byRule["memory-only-scheduled-task"]); n != 1 {
		t.Fatalf("memory-only-scheduled-task findings = %d, want 1 (the also_on_disk task must not fire)", n)
	}
	taskFinding := byRule["memory-only-scheduled-task"][0]
	if taskFinding.Severity != model.SeverityMedium {
		t.Errorf("scheduled-task severity = %q, want medium", taskFinding.Severity)
	}
	if !strings.Contains(taskFinding.Description, `\Evil\Updater`) {
		t.Errorf("scheduled-task description does not name the task: %q", taskFinding.Description)
	}
	if !strings.Contains(taskFinding.Description, noveltyTestCaveat) {
		t.Errorf("scheduled-task description lacks the caveat: %q", taskFinding.Description)
	}

	if n := len(byRule["memory-only-service"]); n != 2 {
		t.Fatalf("memory-only-service findings = %d, want 2 (svcscan and hidden service, grouped by name)", n)
	}
	for _, f := range byRule["memory-only-service"] {
		if f.Severity != model.SeverityMedium {
			t.Errorf("service severity = %q, want medium", f.Severity)
		}
		if !strings.Contains(f.Description, noveltyTestCaveat) {
			t.Errorf("service description lacks the caveat: %q", f.Description)
		}
		if strings.Contains(strings.ToLower(f.Description), "proves the service was hidden") {
			t.Errorf("service description overclaims hiding: %q", f.Description)
		}
	}

	if n := len(byRule["memory-only-amcache"]); n != 1 {
		t.Fatalf("memory-only-amcache findings = %d, want 1", n)
	}
	amFinding := byRule["memory-only-amcache"][0]
	if amFinding.Severity != model.SeverityLow {
		t.Errorf("Amcache severity = %q, want low", amFinding.Severity)
	}
	if !strings.Contains(amFinding.Description, noveltyTestCaveat) {
		t.Errorf("Amcache description lacks the caveat: %q", amFinding.Description)
	}
}

func TestMemoryNoveltyRules_NewRulesDeclareTheirInputs(t *testing.T) {
	cases := map[Rule][]string{
		memoryOnlyScheduledTask{}: {"memory_scheduled_task"},
		memoryOnlyService{}:       {model.EventMemoryService, "memory_hidden_service"},
		memoryOnlyAmcache{}:       {"memory_amcache"},
	}
	for rule, want := range cases {
		in, ok := rule.(interface{ Inputs() model.EventFilter })
		if !ok {
			t.Errorf("%s declares no Inputs() filter", rule.ID())
			continue
		}
		types := in.Inputs().Types
		if len(types) != len(want) {
			t.Errorf("%s input types = %v, want %v", rule.ID(), types, want)
			continue
		}
		for i := range want {
			if types[i] != want[i] {
				t.Errorf("%s input types = %v, want %v", rule.ID(), types, want)
				break
			}
		}
	}
}

func TestMemoryNoveltyRules_UnlabelledNewArtifactsProduceNothing(t *testing.T) {
	e := model.Event{
		ID: "u1", CaseID: "c1", CollectionID: "mem-1", Host: "HOST",
		EventType: "memory_scheduled_task", ArtifactType: model.ArtifactMemoryAnalysis,
		Extra: map[string]string{"task_name": `\No\Label`},
	}
	if fs := MemoryNoveltyFindings([]model.Event{e}); len(fs) != 0 {
		t.Fatalf("an unlabelled memory task produced %d findings: %+v", len(fs), fs)
	}
}
