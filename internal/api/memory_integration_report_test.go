package api

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/memory"
	"tracefall/internal/model"
	"tracefall/internal/report"
)

// A case with native memory evidence must say, in its report, what a memory
// image can and cannot show: the events are a snapshot, not an execution
// record, and a partial image cannot support an absence claim. The sentences
// live in internal/report.MemoryNativeLimitations; this test proves the API
// actually appends them (MEM-D could not: the caller was outside its files).
func TestMemoryIntegration_ReportStatesTheNativeMemoryCaveats(t *testing.T) {
	waitForMemoryScanGrace(t, 60*time.Second)
	svc := newTestService(t)
	svc.SetNativeScanner(&fakeNativeScanner{name: "memscan@test", events: []model.Event{
		{EventType: memory.EventMemoryStringIndicator, Extra: map[string]string{"kind": "url", "indicator": "http://abc.lhr.life/x"}},
	}})
	t.Cleanup(func() { svc.SetNativeScanner(nil) })

	c, err := svc.CreateCase("memory report", "")
	if err != nil {
		t.Fatal(err)
	}
	img := sparseMemoryImage(t, 60<<20, [2]int64{0, 4 << 20})
	res, err := svc.DiscoverEvidenceFromPath(c.ID, img)
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := svc.EvidenceFileIDs(c.ID, res.Collection.ID, EvidenceFilter{})
	if _, err := svc.ImportEvidence(c.ID, res.Collection.ID, ids); err != nil {
		t.Fatal(err)
	}

	html, _, err := svc.ReportHTML(c.ID)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	for _, want := range []string{
		"present in memory at the moment of acquisition",
		"snapshot, not an execution record",
		"not evidence of absence",
	} {
		if !strings.Contains(string(html), want) {
			t.Errorf("the report does not state %q; a memory finding would read as an execution record", want)
		}
	}

	// The caveats are case-specific: a case with no memory evidence gets
	// neither sentence. Otherwise every report would carry a memory caveat
	// about evidence it does not have.
	lim := svc.caseLimitations(report.Data{}, reportInputs{})
	for _, l := range lim {
		if strings.Contains(l, "present in memory at the moment of acquisition") || strings.Contains(l, "not evidence of absence") {
			t.Errorf("a case with no memory collection carries a memory caveat: %q", l)
		}
	}
}
