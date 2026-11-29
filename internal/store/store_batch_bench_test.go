package store_test

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/store"
)

func TestSaveEventsAndObservationsBatchBoundaries(t *testing.T) {
	for _, n := range []int{0, 1, 99, 100, 101, 249, 250, 251, 501} {
		t.Run(fmt.Sprintf("n=%d", n), func(t *testing.T) {
			s, err := store.Open(filepath.Join(t.TempDir(), "batch.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			if err := s.CreateCase(model.Case{ID: "c", Name: "c", CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
			if err := s.SaveCollection(model.Collection{ID: "col", CaseID: "c", CreatedAt: now, SourceType: model.SourceTypeLocalPath, IngestionStatus: model.CollectionStatusIngested}); err != nil {
				t.Fatal(err)
			}
			if err := s.SaveSourceFiles([]model.SourceFile{{ID: "sf", CaseID: "c", CollectionID: "col", Path: "a.csv", ImportStatus: model.SourceFileImported, DiscoveredAt: now}}); err != nil {
				t.Fatal(err)
			}

			raws := make([]model.RawEvidence, n)
			events := make([]model.Event, n)
			obs := make([]model.EventObservation, n)
			for i := 0; i < n; i++ {
				id := fmt.Sprintf("ev-%04d", i)
				rawID := fmt.Sprintf("raw-%04d", i)
				raws[i] = model.RawEvidence{
					ID: rawID, CaseID: "c", SourceFileID: "sf",
					SourceReference: id, Raw: fmt.Sprintf(`{"i":%d}`, i),
				}
				var extra map[string]string
				if i%3 == 1 {
					extra = map[string]string{}
				} else if i%3 == 2 {
					extra = map[string]string{"k": fmt.Sprintf("v-%d", i)}
				}
				events[i] = model.Event{
					ID: id, CaseID: "c", CollectionID: "col", SourceFileID: "sf",
					Timestamp: now.Add(time.Duration(i) * time.Second),
					Host:      "HOST-A", EventType: "process_create", ArtifactType: "windows_event",
					RawEvidenceID: rawID, DedupHash: id, Extra: extra,
				}
				obs[i] = model.EventObservation{
					ID: fmt.Sprintf("ob-%04d", i), EventID: id, CaseID: "c", CollectionID: "col", SourceFileID: "sf",
					RawEvidenceID: rawID,
				}
			}
			if err := s.SaveRawEvidence(raws); err != nil {
				t.Fatalf("SaveRawEvidence(%d): %v", n, err)
			}
			if err := s.SaveEvents(events); err != nil {
				t.Fatalf("SaveEvents(%d): %v", n, err)
			}
			if err := s.SaveEventObservations(obs); err != nil {
				t.Fatalf("SaveEventObservations(%d): %v", n, err)
			}
			gotCount, err := s.CountEvents("c")
			if err != nil {
				t.Fatal(err)
			}
			if gotCount != n {
				t.Fatalf("CountEvents = %d, want %d", gotCount, n)
			}
			gotObs, err := s.ListEventObservationsBySourceFile("sf")
			if err != nil {
				t.Fatal(err)
			}
			if len(gotObs) != n {
				t.Fatalf("observations = %d, want %d", len(gotObs), n)
			}
		})
	}
}

func BenchmarkSaveEvents_10k(b *testing.B) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	events := make([]model.Event, 10_000)
	for i := range events {
		id := fmt.Sprintf("ev-%06d", i)
		events[i] = model.Event{
			ID: id, CaseID: "c", CollectionID: "col", SourceFileID: "sf",
			Timestamp: now.Add(time.Duration(i) * time.Second),
			Host:      "HOST-A", EventType: "process_create", ArtifactType: "windows_event",
			CommandLine: "cmd.exe /c echo ok", DedupHash: id,
		}
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		s, err := store.Open(filepath.Join(b.TempDir(), "bench.db"))
		if err != nil {
			b.Fatal(err)
		}
		_ = s.CreateCase(model.Case{ID: "c", Name: "c", CreatedAt: now, UpdatedAt: now})
		_ = s.SaveCollection(model.Collection{ID: "col", CaseID: "c", CreatedAt: now, SourceType: model.SourceTypeLocalPath, IngestionStatus: model.CollectionStatusIngested})
		_ = s.SaveSourceFiles([]model.SourceFile{{ID: "sf", CaseID: "c", CollectionID: "col", Path: "a.csv", ImportStatus: model.SourceFileImported, DiscoveredAt: now}})
		b.StartTimer()
		if err := s.SaveEvents(events); err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		s.Close()
	}
}

func BenchmarkSaveEventObservations_10k(b *testing.B) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	events := make([]model.Event, 10_000)
	obs := make([]model.EventObservation, 10_000)
	for i := range events {
		id := fmt.Sprintf("ev-%06d", i)
		events[i] = model.Event{
			ID: id, CaseID: "c", CollectionID: "col", SourceFileID: "sf",
			Timestamp: now.Add(time.Duration(i) * time.Second),
			Host:      "HOST-A", EventType: "process_create", ArtifactType: "windows_event", DedupHash: id,
		}
		obs[i] = model.EventObservation{
			ID: fmt.Sprintf("ob-%06d", i), EventID: id, CaseID: "c", CollectionID: "col", SourceFileID: "sf",
		}
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		s, err := store.Open(filepath.Join(b.TempDir(), "bench.db"))
		if err != nil {
			b.Fatal(err)
		}
		_ = s.CreateCase(model.Case{ID: "c", Name: "c", CreatedAt: now, UpdatedAt: now})
		_ = s.SaveCollection(model.Collection{ID: "col", CaseID: "c", CreatedAt: now, SourceType: model.SourceTypeLocalPath, IngestionStatus: model.CollectionStatusIngested})
		_ = s.SaveSourceFiles([]model.SourceFile{{ID: "sf", CaseID: "c", CollectionID: "col", Path: "a.csv", ImportStatus: model.SourceFileImported, DiscoveredAt: now}})
		if err := s.SaveEvents(events); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		if err := s.SaveEventObservations(obs); err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		s.Close()
	}
}
