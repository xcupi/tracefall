package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"testing"

	"tracefall/internal/model"
)

func TestCaseSummaryAndInvestigationsCacheReuseAndInvalidation(t *testing.T) {
	s, id, path := investigationCacheFixture(t)

	sum1, err := s.CaseSummary(id)
	if err != nil {
		t.Fatal(err)
	}
	if sum1.Investigations != 1 {
		t.Fatalf("CaseSummary investigations = %d, want 1", sum1.Investigations)
	}
	if s.listInvestigations == nil || len(s.listInvestigations.models) == 0 {
		t.Fatal("CaseSummary did not populate listInvestigations cache")
	}

	// Second read via Investigations() must reuse the same cached models and
	// return caller-owned copies that cannot mutate the cache.
	invs1, err := s.Investigations(id)
	if err != nil || len(invs1) != 1 {
		t.Fatalf("Investigations = %d err=%v", len(invs1), err)
	}
	origHost := invs1[0].Hosts[0]
	invs1[0].Hosts[0] = "mutated-by-caller"

	invs2, err := s.Investigations(id)
	if err != nil || len(invs2) != 1 {
		t.Fatalf("second Investigations = %d err=%v", len(invs2), err)
	}
	if invs2[0].Hosts[0] != origHost {
		t.Fatalf("caller mutation leaked into cache: got %q want %q", invs2[0].Hosts[0], origHost)
	}

	// Mutating returned summary maps must never pollute summaryCache.
	origHigh := sum1.SeverityCounts[model.SeverityHigh]
	sum1.SeverityCounts[model.SeverityHigh] = 99999
	sumWarm, err := s.CaseSummary(id)
	if err != nil {
		t.Fatal(err)
	}
	if sumWarm.SeverityCounts[model.SeverityHigh] != origHigh {
		t.Fatalf("summary map mutation leaked into cache: got %d want %d", sumWarm.SeverityCounts[model.SeverityHigh], origHigh)
	}

	// Parity check against cold computation.
	cold := *s
	cold.listInvestigations = &investigationModelCache{}
	cold.summaryCache = &caseSummaryCache{}
	sumCold, err := cold.CaseSummary(id)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sumWarm, sumCold) {
		t.Fatalf("warm CaseSummary %+v != cold %+v", sumWarm, sumCold)
	}
	invsCold, err := cold.Investigations(id)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(invs2)
	b, _ := json.Marshal(invsCold)
	if string(a) != string(b) {
		t.Fatalf("warm Investigations JSON != cold:\nwarm=%s\ncold=%s", a, b)
	}

	// External DB write must invalidate via ChangeToken immediately.
	ext, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ext.Close()
	if _, err := ext.Exec(`UPDATE events SET host='host99' WHERE id='e'`); err != nil {
		t.Fatal(err)
	}
	invsAfterExt, err := s.Investigations(id)
	if err != nil || len(invsAfterExt) != 1 || invsAfterExt[0].Hosts[0] != "host99" {
		t.Fatalf("external write did not invalidate cache: %+v err=%v", invsAfterExt, err)
	}

	// Local write (ClearAnalysis) must also invalidate immediately.
	if err := s.store.ClearAnalysis(id); err != nil {
		t.Fatal(err)
	}
	sumCleared, err := s.CaseSummary(id)
	if err != nil {
		t.Fatal(err)
	}
	if sumCleared.Investigations != 0 {
		t.Fatalf("cleared CaseSummary investigations = %d, want 0", sumCleared.Investigations)
	}
	invsCleared, err := s.Investigations(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(invsCleared) != 0 {
		t.Fatalf("cleared Investigations = %d, want 0", len(invsCleared))
	}

	// Cancelled request context is honored cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.WithRequest(ctx).Investigations(id); err != context.Canceled {
		t.Fatalf("cancelled Investigations err = %v, want context.Canceled", err)
	}
}

func TestCaseSummaryZeroFindingsSkipsEventScan(t *testing.T) {
	s, id, _ := investigationCacheFixture(t)
	if err := s.store.ClearAnalysis(id); err != nil {
		t.Fatal(err)
	}
	sum, err := s.CaseSummary(id)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Investigations != 0 || sum.Findings != 0 || sum.Events != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	// Verify empty investigation severity counts map still has all 4 keys.
	for _, sev := range []string{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow} {
		if _, ok := sum.InvestigationSeverityCounts[sev]; !ok {
			t.Fatalf("missing severity key %q in summary", sev)
		}
	}
}
