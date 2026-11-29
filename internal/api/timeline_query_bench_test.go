package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/casefiles"
	"tracefall/internal/model"
	"tracefall/internal/store"
)

// newTestServiceB mirrors newTestService (api_test.go) for benchmarks, whose
// testing.B is not a *testing.T.
func newTestServiceB(b *testing.B) *Service {
	b.Helper()
	db, err := store.Open(filepath.Join(b.TempDir(), "test.db"))
	if err != nil {
		b.Fatalf("opening test store: %v", err)
	}
	b.Cleanup(func() { db.Close() })
	files := casefiles.NewStore(b.TempDir())
	return newPermissiveService(db, files)
}

// Benchmarks for the filtered timeline read path. They are evidence, not
// gates: the point is to state what a q scan costs per event, because the
// endpoint has no index and requirement 7 forbids adding one.
//
// Run with:
//
//	go test ./internal/api -run '^$' -bench '^BenchmarkTimelineQuery_' -benchtime=1x -benchmem

func benchmarkTimelineCase(b *testing.B, events int) (*Service, http.Handler) {
	b.Helper()
	svc := newTestServiceB(b)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := svc.store.CreateCase(model.Case{
		ID: "bench-case", Name: "timeline query benchmark", Status: model.CaseStatusIngested, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		b.Fatalf("creating case: %v", err)
	}
	if err := svc.store.SaveCollection(model.Collection{
		ID: "bench-col", CaseID: "bench-case", CreatedAt: now,
		SourceType: model.SourceTypeLocalPath, IngestionStatus: model.CollectionStatusIngested,
	}); err != nil {
		b.Fatalf("creating collection: %v", err)
	}
	if err := svc.store.SaveSourceFiles([]model.SourceFile{{
		ID: "bench-sf", CaseID: "bench-case", CollectionID: "bench-col",
		OriginalFilename: "bench.csv", Path: "bench.csv", ArtifactType: model.ArtifactWindowsEventLog,
		Parser: "bench@1", Supported: true, EventCount: events, SHA256: "bench",
		ImportStatus: model.SourceFileImported, DiscoveredAt: now, ImportedAt: &now,
	}}); err != nil {
		b.Fatalf("creating source file: %v", err)
	}
	base := time.Date(2021, 4, 29, 18, 0, 0, 0, time.UTC)
	batch := make([]model.Event, 0, 1000)
	for i := 0; i < events; i++ {
		cmd := fmt.Sprintf("ordinary command %06d", i)
		if i%100 == 0 {
			cmd = fmt.Sprintf("ordinary command %06d --marker BenchmarkNeedle", i)
		}
		batch = append(batch, model.Event{
			ID: fmt.Sprintf("bench-%06d", i), CaseID: "bench-case", CollectionID: "bench-col",
			Timestamp: base.Add(time.Duration(i) * time.Second),
			Host:      "BENCH-HOST", EventType: "process_start", CommandLine: cmd,
			ArtifactType: "windows_event", SourceFileID: "bench-sf", Parser: "bench@1", Confidence: 1,
		})
		if len(batch) == cap(batch) {
			if err := svc.store.SaveEvents(batch); err != nil {
				b.Fatalf("saving events: %v", err)
			}
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		if err := svc.store.SaveEvents(batch); err != nil {
			b.Fatalf("saving events: %v", err)
		}
	}
	return svc, routerFor(svc)
}

// BenchmarkTimelineQuery_Scan measures the filtered scan itself: every event
// is decoded and compared, only the matches are yielded.
func BenchmarkTimelineQuery_Scan(b *testing.B) {
	const events = 20000
	svc, _ := benchmarkTimelineCase(b, events)
	spec := timelineQuery{q: "benchmarkneedle"}
	spec.folded = timelineFoldLower(spec.q)
	spec.numericLike = timelineCouldMatchNumber(spec.q)

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		matched := 0
		err := svc.forEachTimelineMatch(context.Background(), "bench-case", "", spec, func(model.Event) error {
			matched++
			return nil
		})
		if err != nil {
			b.Fatalf("scan: %v", err)
		}
		if matched != events/100 {
			b.Fatalf("matched %d, want %d", matched, events/100)
		}
	}
	b.ReportMetric(float64(events), "events/op")
}

// BenchmarkTimelineQuery_HandlerLimit100 measures the whole request: scan,
// truncation decision, and the JSON body for limit=100. The body of a
// truncated answer is 100 events regardless of case size.
func BenchmarkTimelineQuery_HandlerLimit100(b *testing.B) {
	const events = 20000
	_, mux := benchmarkTimelineCase(b, events)
	path := "/api/cases/bench-case/timeline?q=benchmarkneedle&limit=100"

	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != http.StatusOK {
			b.Fatalf("status %d", rec.Code)
		}
		if got := rec.Header().Get("X-Tracefall-Truncated"); got != "true" {
			b.Fatalf("X-Tracefall-Truncated = %q, want true", got)
		}
	}
	b.ReportMetric(float64(events), "events/op")
}
