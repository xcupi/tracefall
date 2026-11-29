package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/detect"
	"tracefall/internal/model"
)

func TestCustomRules_AnalyzeAndReportAppendixB(t *testing.T) {
	svc := newTestService(t)

	rulesDir := t.TempDir()
	ruleYAML := `
id: custom-suspicious-rclone-exfil
title: Rclone Cloud Exfiltration Command
description: Detects rclone invocation copying data to external remote storage.
basis: Authorized cloud sync jobs use backup-svc; interactive rclone transfers warrant triage.
severity: high
confidence: medium
attack_techniques:
  - T1567.002
event_types:
  - process_create
  - powershell_history_command
artifact_types: []
threshold: 1
match:
  command_line|contains:
    - rclone
  command_line|regex:
    - '(copy|sync|mega)'
exclude:
  user|equals:
    - backup-svc
`
	if err := os.WriteFile(filepath.Join(rulesDir, "rclone.yaml"), []byte(ruleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := detect.LoadCustomRulesDir(rulesDir)
	if err != nil {
		t.Fatalf("LoadCustomRulesDir: %v", err)
	}
	svc.SetCustomRules(loaded)

	// Verify CustomRules returns a defensive copy.
	gotRules := svc.CustomRules()
	if len(gotRules) != 1 || gotRules[0].ID() != "custom-suspicious-rclone-exfil" {
		t.Fatalf("unexpected CustomRules: %+v", gotRules)
	}
	gotRules[0] = nil
	if svc.CustomRules()[0] == nil {
		t.Fatal("mutating returned CustomRules slice mutated Service state")
	}

	// Verify SeverityModelReport publishes the custom rule tagged as source=custom.
	sm := svc.SeverityModelReport()
	foundInCatalog := false
	for _, rd := range sm.Rules {
		if rd.ID == "custom-suspicious-rclone-exfil" {
			foundInCatalog = true
			if rd.Source != detect.RuleSourceCustom {
				t.Errorf("catalog entry source = %q, want %q", rd.Source, detect.RuleSourceCustom)
			}
			if !strings.Contains(rd.Basis, "Custom declarative rule:") {
				t.Errorf("catalog entry basis missing custom prefix: %q", rd.Basis)
			}
		}
	}
	if !foundInCatalog {
		t.Fatal("SeverityModelReport did not include custom rule")
	}

	// Create case and insert real events into SQLite (exercising SQL EventFilter pushdown).
	c, err := svc.CreateCase("custom-rules-case", "Integration test for custom declarative rules")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	now := time.Date(2026, 8, 12, 14, 30, 0, 0, time.UTC)
	col := model.Collection{
		ID:                 "col-custom-1",
		CaseID:             c.ID,
		CreatedAt:          now,
		SourceType:         model.SourceTypeLocalPath,
		OriginalFilename:   "triage",
		ArchiveHash:        "custom-test-hash",
		IngestionStatus:    model.CollectionStatusIngested,
		FileCount:          1,
		SupportedFileCount: 1,
		ImportedFileCount:  1,
		ParsedEventCount:   2,
	}
	sf := model.SourceFile{
		ID:               "sf-custom-1",
		CaseID:           c.ID,
		CollectionID:     col.ID,
		OriginalFilename: "Security.evtx",
		Path:             "Windows/System32/winevt/Logs/Security.evtx",
		ArtifactType:     model.ArtifactWindowsEventLog,
		Parser:           "evtx@test",
		Supported:        true,
		ImportStatus:     model.SourceFileImported,
		EventCount:       2,
		DiscoveredAt:     now,
	}
	if err := svc.store.CreateCollectionWithSourceFiles(col, []model.SourceFile{sf}); err != nil {
		t.Fatalf("CreateCollectionWithSourceFiles: %v", err)
	}
	events := []model.Event{
		{
			ID:           "ev-rclone-match",
			CaseID:       c.ID,
			CollectionID: col.ID,
			SourceFileID: sf.ID,
			Timestamp:    now,
			Host:         "FILESRV-01",
			User:         "jdoe",
			EventType:    model.EventProcessCreate,
			ArtifactType: model.ArtifactWindowsEventLog,
			ProcessName:  "rclone.exe",
			CommandLine:  `C:\Temp\rclone.exe copy C:\Exports mega:drop`,
			Parser:       "evtx@test",
			Confidence:   1.0,
		},
		{
			ID:           "ev-rclone-excluded",
			CaseID:       c.ID,
			CollectionID: col.ID,
			SourceFileID: sf.ID,
			Timestamp:    now.Add(time.Minute),
			Host:         "FILESRV-01",
			User:         "backup-svc",
			EventType:    model.EventProcessCreate,
			ArtifactType: model.ArtifactWindowsEventLog,
			ProcessName:  "rclone.exe",
			CommandLine:  `rclone.exe sync C:\Data remote:backup`,
			Parser:       "evtx@test",
			Confidence:   1.0,
		},
	}
	if err := svc.store.SaveEvents(events); err != nil {
		t.Fatalf("SaveEvents: %v", err)
	}
	if err := svc.store.UpdateCaseStatus(c.ID, model.CaseStatusIngested); err != nil {
		t.Fatalf("UpdateCaseStatus: %v", err)
	}

	// Run analysis via Service.AnalyzeCase.
	res, err := svc.AnalyzeCase(c.ID)
	if err != nil {
		t.Fatalf("AnalyzeCase: %v", err)
	}
	var customFinding *model.Finding
	for i := range res.Findings {
		if res.Findings[i].RuleID == "custom-suspicious-rclone-exfil" {
			customFinding = &res.Findings[i]
			break
		}
	}
	if customFinding == nil {
		t.Fatalf("expected custom rule finding, got %+v", res.Findings)
	}
	if len(customFinding.SupportingEvents) != 1 || customFinding.SupportingEvents[0] != "ev-rclone-match" {
		t.Errorf("unexpected supporting events: %v", customFinding.SupportingEvents)
	}

	// Re-running AnalyzeCase must produce the exact same StableID.
	res2, err := svc.AnalyzeCase(c.ID)
	if err != nil {
		t.Fatalf("second AnalyzeCase: %v", err)
	}
	var secondID string
	for _, f := range res2.Findings {
		if f.RuleID == "custom-suspicious-rclone-exfil" {
			secondID = f.ID
		}
	}
	if secondID != customFinding.ID {
		t.Errorf("StableID changed across re-analysis: %q != %q", secondID, customFinding.ID)
	}

	// Finding detail explanation must resolve custom rule doc and basis.
	detail, err := svc.Finding(c.ID, customFinding.ID)
	if err != nil {
		t.Fatalf("Finding: %v", err)
	}
	if detail.Explanation.Rule == nil || detail.Explanation.Rule.Source != detect.RuleSourceCustom {
		t.Errorf("expected custom rule explanation metadata, got %+v", detail.Explanation.Rule)
	}

	// Render report.html and verify custom rule appears transparently in Appendix B.
	htmlBytes, _, err := svc.ReportHTML(c.ID)
	if err != nil {
		t.Fatalf("ReportHTML: %v", err)
	}
	html := string(htmlBytes)
	appendixIdx := strings.Index(html, "Appendix B")
	if appendixIdx < 0 {
		t.Fatal("report.html missing Appendix B")
	}
	appendixB := html[appendixIdx:]
	for _, want := range []string{
		"Rclone Cloud Exfiltration Command",
		"custom-suspicious-rclone-exfil",
		`<span class="badge sev-none">custom</span>`,
		"<strong>Source:</strong> custom",
		"Custom declarative rule: Authorized cloud sync jobs use backup-svc",
		"T1567.002",
	} {
		if !strings.Contains(appendixB, want) {
			t.Errorf("Appendix B missing %q", want)
		}
	}
}
