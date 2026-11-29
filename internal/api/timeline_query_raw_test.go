package api

import (
	"context"
	"net/url"
	"reflect"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestTimelineRawPreFilterMatchesFullDecode(t *testing.T) {
	svc := newTestService(t)
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	if err := svc.store.CreateCase(model.Case{ID: "c1", Name: "raw-prefilter", Status: model.CaseStatusIngested, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.SaveCollection(model.Collection{ID: "col1", CaseID: "c1", CreatedAt: now, SourceType: model.SourceTypeLocalPath, IngestionStatus: model.CollectionStatusIngested}); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.SaveSourceFiles([]model.SourceFile{{
		ID: "sf1", CaseID: "c1", CollectionID: "col1", OriginalFilename: "t.csv", Path: "t.csv",
		ArtifactType: model.ArtifactWindowsEventLog, Parser: "test@1", Supported: true,
		ImportStatus: model.SourceFileImported, DiscoveredAt: now, ImportedAt: &now,
	}}); err != nil {
		t.Fatal(err)
	}

	events := []model.Event{
		{ID: "e1", CaseID: "c1", CollectionID: "col1", SourceFileID: "sf1", Timestamp: now, Host: "HOST-A", EventType: "process_create", CommandLine: "plain.exe", ArtifactType: "windows_event", Parser: "t@1", Confidence: 1, Extra: nil},
		{ID: "e2", CaseID: "c1", CollectionID: "col1", SourceFileID: "sf1", Timestamp: now.Add(time.Second), Host: "HOST-A", EventType: "process_create", CommandLine: "other.exe", ArtifactType: "windows_event", Parser: "t@1", Confidence: 1, Extra: map[string]string{}},
		{ID: "e3", CaseID: "c1", CollectionID: "col1", SourceFileID: "sf1", Timestamp: now.Add(2 * time.Second), Host: "HOST-A", EventType: "process_create", CommandLine: "run.exe", ArtifactType: "windows_event", Parser: "t@1", Confidence: 1, Extra: map[string]string{"script_path": `C:\Temp\dropper.ps1`, "html_tag": `<script>alert("hi")</script>`}},
		{ID: "e4", CaseID: "c1", CollectionID: "col1", SourceFileID: "sf1", Timestamp: now.Add(3 * time.Second), Host: "HOST-A", EventType: "process_create", CommandLine: "uni.exe", ArtifactType: "windows_event", Parser: "t@1", Confidence: 1, Extra: map[string]string{"note": "Übung mit Öl", "plain_key": "PlainValue"}},
	}
	if err := svc.store.SaveEvents(events); err != nil {
		t.Fatal(err)
	}

	queries := []string{
		"plain.exe",
		`C:\Temp\dropper`,
		`<script>alert("hi")`,
		"plain_key",
		"PLAINVALUE",
		"übung",
		"not-present-anywhere",
	}
	for _, q := range queries {
		spec, err := parseTimelineQuery(url.Values{"q": {q}})
		if err != nil {
			t.Fatalf("parseTimelineQuery(%q): %v", q, err)
		}
		var gotIDs []string
		if err := svc.forEachTimelineMatch(context.Background(), "c1", "", spec, func(e model.Event) error {
			gotIDs = append(gotIDs, e.ID)
			return nil
		}); err != nil {
			t.Fatalf("forEachTimelineMatch(%q): %v", q, err)
		}
		var wantIDs []string
		if err := svc.ForEachTimelineEvent("c1", "", func(e model.Event) error {
			if eventMatchesTimelineQuery(e, spec) {
				wantIDs = append(wantIDs, e.ID)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(gotIDs, wantIDs) {
			t.Fatalf("q=%q: raw pre-filter got %v, want %v", q, gotIDs, wantIDs)
		}
	}
}
