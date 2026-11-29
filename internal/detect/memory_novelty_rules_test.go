package detect

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

const noveltyTestCaveat = "ada di memory saat akuisisi dan tidak ditemukan di bukti disk yang diimpor; " +
	"ketiadaan di disk bisa karena log terhapus/tidak dikumpulkan, bukan bukti tersembunyi"

func noveltyEvent(id, eventType string, extra map[string]string) model.Event {
	if extra == nil {
		extra = map[string]string{}
	}
	extra["novelty"] = "memory_only"
	return model.Event{
		ID: id, CaseID: "c1", CollectionID: "mem-1", Host: "HOST",
		Timestamp: time.Date(2026, 10, 21, 9, 5, 40, 0, time.UTC),
		EventType: eventType, ArtifactType: model.ArtifactMemoryAnalysis,
		Parser: "memscan@1", Confidence: 0.9, Extra: extra,
	}
}

func findingsByRule(fs []model.Finding) map[string][]model.Finding {
	out := map[string][]model.Finding{}
	for _, f := range fs {
		out[f.RuleID] = append(out[f.RuleID], f)
	}
	return out
}

func TestMemoryNoveltyRules_EachKindProducesACitedLowConfidenceFinding(t *testing.T) {
	proc := noveltyEvent("p1", model.EventProcessCreate, map[string]string{"novelty_kind": "process", "image_file_name": "curl.exe"})
	proc.ProcessName = "curl.exe"
	evtx := noveltyEvent("e1", memoryEventEVTXRecord, map[string]string{
		"novelty_kind": "evtx_record", "evtx_channel": "Security", "evtx_record_id": "250", "evtx_event_id": "4624"})
	burst1 := noveltyEvent("b1", model.EventNetworkConnection, map[string]string{"novelty_kind": "socket_burst", "burst_size": "50"})
	burst1.ProcessName = "sqlservr.exe"
	burst2 := noveltyEvent("b2", model.EventNetworkConnection, map[string]string{"novelty_kind": "socket_burst", "burst_size": "50"})
	burst2.ProcessName = "sqlservr.exe"
	ind := noveltyEvent("i1", memoryEventStringIndicator, map[string]string{"novelty_kind": "indicator", "kind": "domain", "indicator": "not-in-disk.example"})

	got := findingsByRule(MemoryNoveltyFindings([]model.Event{proc, evtx, burst1, burst2, ind}))

	for _, id := range []string{"memory-only-process", "memory-only-evtx-record", "memory-only-socket-burst", "memory-only-indicator"} {
		fs := got[id]
		if len(fs) == 0 {
			t.Errorf("%s produced no finding for a labelled memory-only event", id)
			continue
		}
		for _, f := range fs {
			if !strings.Contains(f.Description, noveltyTestCaveat) {
				t.Errorf("%s description lacks the mandatory caveat: %q", id, f.Description)
			}
			if f.Confidence != model.ConfidenceLow {
				t.Errorf("%s confidence = %s, want low", id, f.Confidence)
			}
			if f.Severity != model.SeverityLow && f.Severity != model.SeverityMedium {
				t.Errorf("%s severity = %s, want low or medium", id, f.Severity)
			}
			if len(f.SupportingEvents) == 0 {
				t.Errorf("%s finding has no supporting event", id)
			}
		}
	}
	if n := len(got["memory-only-socket-burst"]); n != 1 {
		t.Errorf("socket burst findings = %d, want 1 for one burst group", n)
	}
}

func TestMemoryNoveltyRules_NoLabelNoFinding(t *testing.T) {
	plain := model.Event{ID: "p", CaseID: "c1", CollectionID: "mem-1", EventType: model.EventProcessCreate,
		ArtifactType: model.ArtifactMemoryAnalysis, ProcessName: "curl.exe", Extra: map[string]string{}}
	if fs := MemoryNoveltyFindings([]model.Event{plain}); len(fs) != 0 {
		t.Fatalf("unlabelled memory event produced %d findings; novelty must be explicit", len(fs))
	}
}

func TestMemoryNoveltyRules_RegisteredAndDocumented(t *testing.T) {
	registered := map[string]bool{}
	for _, r := range All() {
		registered[r.ID()] = true
	}
	for _, id := range []string{"memory-only-process", "memory-only-evtx-record", "memory-only-socket-burst", "memory-only-indicator"} {
		if !registered[id] {
			t.Errorf("%s is not registered in All()", id)
		}
		if _, ok := DocFor(id); !ok {
			t.Errorf("%s has no catalog entry", id)
		}
	}
}
