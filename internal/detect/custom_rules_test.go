package detect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

const sampleRcloneYAML = `
# Custom rule for rclone cloud exfiltration
id: custom-suspicious-rclone-exfil
title: Rclone Cloud Exfiltration Command
description: Detects rclone invocation copying data to external remote storage.
severity: high            # critical | high | medium | low
confidence: medium        # high | medium | low
attack_techniques:
  - T1567.002
event_types:
  - process_create
  - powershell_history_command
artifact_types: []        # optional
threshold: 1              # optional min matching events per (host, rule) group; default 1
match:                    # ALL listed match clauses must match (AND); values within a clause are OR
  process_name|endswith:
    - rclone.exe
    - rclone
  command_line|contains:
    - copy
    - sync
    - mega
exclude:                  # optional; if ANY exclude clause matches, event is skipped
  user|equals:
    - backup-svc
`

func TestYAMLSubsetParser_FeaturesAndEdgeCases(t *testing.T) {
	input := `
# Leading comment
---
id: custom-yaml-features
title: "Quoted: title with # hash and \"escapes\""
description: >
  Detects an operator's custom activity
  across multiple folded lines.
basis: |-
  Line one # not a comment
  Line two with 'apostrophe'
severity: medium # inline comment
confidence: high
attack_techniques: [T1059.001, "T1105"]
event_types:
- process_create
- network_connection
artifact_types: []
all_events: false
threshold: 2
match:
  command_line|contains:
    - 'C:\Users\Public\tool.exe'
    - 'it''s quoted'
  extra.tag|cs: "ExactTag#1"
---
# Second document in same stream
id: custom-yaml-second-doc
title: Second Document Rule
description: Second rule parsed via multi-document separator.
severity: low
confidence: low
event_types:
  - process_create
match:
  process_name: customtool.exe
...
`
	rules, err := ParseCustomRulesYAML([]byte(input))
	if err != nil {
		t.Fatalf("ParseCustomRulesYAML failed: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules from multi-doc YAML, got %d", len(rules))
	}

	r1 := rules[0].(*CustomRule)
	if r1.ID() != "custom-yaml-features" {
		t.Errorf("unexpected rule 1 id %q", r1.ID())
	}
	if r1.spec.Title != `Quoted: title with # hash and "escapes"` {
		t.Errorf("unexpected title %q", r1.spec.Title)
	}
	if !strings.Contains(r1.spec.Description, "operator's custom activity across multiple folded lines.") {
		t.Errorf("unexpected folded description %q", r1.spec.Description)
	}
	if !strings.Contains(r1.spec.Basis, "Line one # not a comment\nLine two with 'apostrophe'") {
		t.Errorf("unexpected literal basis %q", r1.spec.Basis)
	}
	if r1.threshold != 2 {
		t.Errorf("expected threshold 2, got %d", r1.threshold)
	}

	r2 := rules[1].(*CustomRule)
	if r2.ID() != "custom-yaml-second-doc" {
		t.Errorf("unexpected rule 2 id %q", r2.ID())
	}
}

func TestYAMLSubsetParser_ObjectListAndErrors(t *testing.T) {
	packYAML := `
name: analyst-pack
version: "1.0"
rules:
  - id: custom-pack-item-1
    title: Pack Item One
    description: First object in rules list.
    severity: low
    confidence: medium
    event_types:
      - process_create
    match:
      process_name|equals:
        - alpha.exe
  - id: custom-pack-item-2
    title: Pack Item Two
    description: Second object in rules list.
    severity: high
    confidence: high
    artifact_types:
      - powershell_history
    match:
      command_line|contains:
        - Invoke-Test
`
	rules, err := ParseCustomRulesYAML([]byte(packYAML))
	if err != nil {
		t.Fatalf("ParseCustomRulesYAML object list failed: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(rules))
	}

	// Tabs in indentation must be rejected.
	if _, err := ParseCustomRulesYAML([]byte("id: custom-tab\n\ttitle: bad\n")); err == nil || !strings.Contains(err.Error(), "tabs") {
		t.Errorf("expected tab indentation error, got %v", err)
	}

	// Duplicate keys must be rejected.
	dupYAML := `
id: custom-dup-key
title: First
title: Second
description: Desc
severity: low
confidence: low
event_types: [process_create]
match:
  process_name: foo.exe
`
	if _, err := ParseCustomRulesYAML([]byte(dupYAML)); err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Errorf("expected duplicate key error, got %v", err)
	}

	// Excessive nesting depth must be rejected.
	var deep strings.Builder
	for i := 0; i < 25; i++ {
		deep.WriteString(strings.Repeat("  ", i))
		deep.WriteString(fmt.Sprintf("k%d:\n", i))
	}
	deep.WriteString(strings.Repeat("  ", 25) + "leaf: val\n")
	if _, err := parseYAMLSubsetDocuments([]byte(deep.String())); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Errorf("expected nesting depth error, got %v", err)
	}
}

func TestJSONPackLoading_Formats(t *testing.T) {
	singleJSON := `{
		"id": "custom-json-single",
		"title": "Single JSON Rule",
		"description": "Single rule object.",
		"severity": "medium",
		"confidence": "high",
		"event_types": ["process_create"],
		"match": {"process_name|endswith": ["tool.exe"]}
	}`
	if rules, err := ParseCustomRulesJSON([]byte(singleJSON)); err != nil || len(rules) != 1 {
		t.Fatalf("single JSON failed: len=%d err=%v", len(rules), err)
	}

	arrayJSON := `[
		{
			"id": "custom-json-arr-1",
			"title": "Array Rule 1",
			"description": "First array rule.",
			"severity": "low",
			"confidence": "low",
			"event_types": ["process_create"],
			"match": {"process_name": "a.exe"}
		},
		{
			"id": "custom-json-arr-2",
			"title": "Array Rule 2",
			"description": "Second array rule.",
			"severity": "high",
			"confidence": "medium",
			"event_types": ["network_connection"],
			"match": {"dest_port": 8443}
		}
	]`
	if rules, err := ParseCustomRulesJSON([]byte(arrayJSON)); err != nil || len(rules) != 2 {
		t.Fatalf("array JSON failed: len=%d err=%v", len(rules), err)
	}

	packJSON := `{
		"name": "corp-detections",
		"version": "2.1",
		"rules": [
			{
				"id": "custom-json-pack-1",
				"title": "Pack Rule 1",
				"description": "Wrapped in rules array.",
				"severity": "critical",
				"confidence": "high",
				"attack_techniques": ["T1567.002"],
				"event_types": ["process_create"],
				"match": {"process_name|contains": ["rclone"]}
			}
		]
	}`
	if rules, err := ParseCustomRulesJSON([]byte(packJSON)); err != nil || len(rules) != 1 {
		t.Fatalf("pack JSON failed: len=%d err=%v", len(rules), err)
	}

	// Unknown top-level field must fail strict decoding.
	unknownFieldJSON := `{
		"id": "custom-unknown-field",
		"title": "Unknown Field",
		"description": "Has unknown key.",
		"severity": "low",
		"confidence": "low",
		"event_types": ["process_create"],
		"match": {"process_name": "a.exe"},
		"bogus_key": true
	}`
	if _, err := ParseCustomRulesJSON([]byte(unknownFieldJSON)); err == nil {
		t.Errorf("expected error for unknown JSON field, got nil")
	}
}

func TestCustomRules_AllOperatorsFieldsExcludeThreshold(t *testing.T) {
	base := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)

	// 1. Sample rclone YAML rule (endswith, contains, exclude, attack_techniques)
	rules, err := ParseCustomRulesYAML([]byte(sampleRcloneYAML))
	if err != nil {
		t.Fatalf("parse sampleRcloneYAML: %v", err)
	}
	rcloneRule := rules[0]

	events := []model.Event{
		{
			ID:           "ev-match-1",
			CaseID:       "case-1",
			Timestamp:    base,
			Host:         "WKSTN-01",
			User:         "jdoe",
			EventType:    model.EventProcessCreate,
			ArtifactType: model.ArtifactWindowsEventLog,
			ProcessName:  "RCLONE.EXE", // case-insensitive endswith
			CommandLine:  `C:\Temp\rclone.exe COPY C:\Finance mega:drop`,
		},
		{
			ID:           "ev-excluded-backup",
			CaseID:       "case-1",
			Timestamp:    base.Add(time.Minute),
			Host:         "WKSTN-01",
			User:         "BACKUP-SVC", // excluded case-insensitively
			EventType:    model.EventProcessCreate,
			ArtifactType: model.ArtifactWindowsEventLog,
			ProcessName:  "rclone.exe",
			CommandLine:  `rclone.exe sync C:\Data remote:backup`,
		},
		{
			ID:           "ev-wrong-cmd",
			CaseID:       "case-1",
			Timestamp:    base.Add(2 * time.Minute),
			Host:         "WKSTN-01",
			User:         "jdoe",
			EventType:    model.EventProcessCreate,
			ArtifactType: model.ArtifactWindowsEventLog,
			ProcessName:  "rclone.exe",
			CommandLine:  `rclone.exe version`,
		},
		{
			ID:           "ev-match-host2",
			CaseID:       "case-1",
			Timestamp:    base.Add(3 * time.Minute),
			Host:         "WKSTN-02",
			User:         "alice",
			EventType:    model.EventPowerShellHistoryCommand,
			ArtifactType: model.ArtifactPowerShellHistory,
			ProcessName:  "/usr/local/bin/rclone",
			CommandLine:  `rclone sync /srv/exports mega:bucket`,
		},
	}

	got := rcloneRule.Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("expected 2 findings (one per host), got %d: %+v", len(got), got)
	}
	if got[0].RuleID != "custom-suspicious-rclone-exfil" || len(got[0].SupportingEvents) != 1 || got[0].SupportingEvents[0] != "ev-match-1" {
		t.Errorf("unexpected host 1 finding: %+v", got[0])
	}
	if len(got[1].SupportingEvents) != 1 || got[1].SupportingEvents[0] != "ev-match-host2" {
		t.Errorf("unexpected host 2 finding: %+v", got[1])
	}

	// 2. Test startswith, regex, |cs, network fields, extra.<key>, and threshold=2
	netYAML := `
id: custom-all-fields-test
title: Custom Network and Extra Field Rule
description: Exercises startswith, regex, case-sensitive matching, network fields, and extra keys.
severity: medium
confidence: high
event_types:
  - network_connection
threshold: 2
match:
  artifact_type|equals: windows_event_log
  host|startswith: srv-
  user|cs: OpsAdmin
  process_path|startswith|cs: C:\Tools\
  parent_process|equals: cmd.exe
  file_path|endswith: .bin
  source_ip|startswith: 10.0.
  dest_ip|regex: '^198\.51\.100\.\d+$'
  dest_port|equals: 8443
  source_port|equals: 51234
  protocol|equals: tcp
  extra.tls_sni|regex|cs: '^C2-[A-Z0-9]+\.example\.invalid$'
`
	netRules, err := ParseCustomRulesYAML([]byte(netYAML))
	if err != nil {
		t.Fatalf("parse netYAML: %v", err)
	}
	mkNetEvent := func(id, host, user, sni string, off time.Duration) model.Event {
		return model.Event{
			ID:                id,
			CaseID:            "case-net",
			Timestamp:         base.Add(off),
			Host:              host,
			User:              user,
			EventType:         model.EventNetworkConnection,
			ArtifactType:      model.ArtifactWindowsEventLog,
			ProcessName:       "beacon.exe",
			ProcessPath:       `C:\Tools\beacon.exe`,
			ParentProcessName: "CMD.EXE",
			FilePath:          `C:\Tools\stage.bin`,
			NetworkSource:     "10.0.1.5",
			NetworkDest:       "198.51.100.42",
			NetworkDestPort:   8443,
			Extra: map[string]string{
				"source_port": "51234",
				"protocol":    "TCP",
				"tls_sni":     sni,
			},
		}
	}
	netEvents := []model.Event{
		mkNetEvent("n1", "SRV-APP01", "OpsAdmin", "C2-ALPHA1.example.invalid", 0),
		mkNetEvent("n2", "SRV-APP01", "OpsAdmin", "C2-BETA2.example.invalid", time.Minute),
		// Case mismatch on |cs user -> should NOT match
		mkNetEvent("n3", "SRV-APP02", "opsadmin", "C2-ALPHA1.example.invalid", 2*time.Minute),
		// Case mismatch on |cs regex -> should NOT match
		mkNetEvent("n4", "SRV-APP02", "OpsAdmin", "c2-alpha1.example.invalid", 3*time.Minute),
		// Only 1 match on SRV-APP03 -> below threshold=2
		mkNetEvent("n5", "SRV-APP03", "OpsAdmin", "C2-GAMMA3.example.invalid", 4*time.Minute),
	}
	netFindings := netRules[0].Evaluate(netEvents)
	if len(netFindings) != 1 {
		t.Fatalf("expected 1 finding meeting threshold=2, got %d: %+v", len(netFindings), netFindings)
	}
	if len(netFindings[0].SupportingEvents) != 2 || netFindings[0].SupportingEvents[0] != "n1" || netFindings[0].SupportingEvents[1] != "n2" {
		t.Errorf("unexpected supporting events: %v", netFindings[0].SupportingEvents)
	}
}

func TestCustomRules_InputsEventFilterPushdownAndParity(t *testing.T) {
	cases := []struct {
		name       string
		yaml       string
		wantAll    bool
		wantTypes  []string
		wantArt    []string
		wantWithin []string
	}{
		{
			name: "event_types only",
			yaml: `
id: custom-filter-types
title: Filter Types
description: Event types filter.
severity: low
confidence: low
event_types: [process_create, network_connection]
match: { process_name: a.exe }`,
			wantTypes: []string{"network_connection", "process_create"},
		},
		{
			name: "artifact_types only",
			yaml: `
id: custom-filter-artifacts
title: Filter Artifacts
description: Artifact types filter.
severity: low
confidence: low
artifact_types: [powershell_history]
match: { command_line|contains: foo }`,
			wantArt: []string{"powershell_history"},
		},
		{
			name: "event_types and artifact_types uses Types+Within",
			yaml: `
id: custom-filter-both
title: Filter Both
description: Both event and artifact types.
severity: low
confidence: low
event_types: [process_create]
artifact_types: [windows_event_log]
match: { process_name: a.exe }`,
			wantTypes:  []string{"process_create"},
			wantWithin: []string{"windows_event_log"},
		},
		{
			name: "explicit all_events",
			yaml: `
id: custom-filter-all
title: Filter All
description: Explicit full scan opt-in.
severity: low
confidence: low
all_events: true
match: { user: suspicious }`,
			wantAll: true,
		},
	}

	sampleEvents := []model.Event{
		{ID: "e1", CaseID: "c", Host: "h1", User: "suspicious", EventType: "process_create", ArtifactType: "windows_event_log", ProcessName: "a.exe"},
		{ID: "e2", CaseID: "c", Host: "h1", User: "normal", EventType: "process_create", ArtifactType: "memory_analysis", ProcessName: "a.exe"},
		{ID: "e3", CaseID: "c", Host: "h1", User: "normal", EventType: "powershell_history_command", ArtifactType: "powershell_history", CommandLine: "echo foo"},
	}
	src := model.SliceSource(sampleEvents)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules, err := ParseCustomRulesYAML([]byte(tc.yaml))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			inRule, ok := rules[0].(interface{ Inputs() model.EventFilter })
			if !ok {
				t.Fatal("custom rule does not implement Inputs() model.EventFilter")
			}
			f := inRule.Inputs()
			if f.All != tc.wantAll {
				t.Errorf("All=%v, want %v", f.All, tc.wantAll)
			}
			if strings.Join(f.Types, ",") != strings.Join(tc.wantTypes, ",") {
				t.Errorf("Types=%v, want %v", f.Types, tc.wantTypes)
			}
			if strings.Join(f.Artifacts, ",") != strings.Join(tc.wantArt, ",") {
				t.Errorf("Artifacts=%v, want %v", f.Artifacts, tc.wantArt)
			}
			if strings.Join(f.Within, ",") != strings.Join(tc.wantWithin, ",") {
				t.Errorf("Within=%v, want %v", f.Within, tc.wantWithin)
			}

			// Verify declared Inputs() produces identical findings to full event slice.
			filtered, err := src.Load(f)
			if err != nil {
				t.Fatalf("src.Load: %v", err)
			}
			want := mustJSON(t, withoutCreatedAt(rules[0].Evaluate(sampleEvents)))
			got := mustJSON(t, withoutCreatedAt(rules[0].Evaluate(filtered)))
			if want != got {
				t.Errorf("parity mismatch: full=%s filtered=%s", want, got)
			}
		})
	}
}

func TestCustomRules_ValidationAndSafetyGuardrails(t *testing.T) {
	badCases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "collides with built-in rule",
			yaml: `
id: office-spawns-powershell
title: Override Attempt
description: Must be rejected.
severity: high
confidence: high
event_types: [process_create]
match: { process_name: powershell.exe }`,
			wantErr: "collides with a built-in rule",
		},
		{
			name: "invalid id characters",
			yaml: `
id: Bad_ID_Uppercase
title: Bad ID
description: Desc
severity: low
confidence: low
event_types: [process_create]
match: { process_name: a.exe }`,
			wantErr: "invalid rule id",
		},
		{
			name: "id too short",
			yaml: `
id: ab
title: Short ID
description: Desc
severity: low
confidence: low
event_types: [process_create]
match: { process_name: a.exe }`,
			wantErr: "invalid rule id",
		},
		{
			name: "missing title",
			yaml: `
id: custom-no-title
title: ""
description: Desc
severity: low
confidence: low
event_types: [process_create]
match: { process_name: a.exe }`,
			wantErr: "title is required",
		},
		{
			name: "missing description",
			yaml: `
id: custom-no-desc
title: Title
description: "   "
severity: low
confidence: low
event_types: [process_create]
match: { process_name: a.exe }`,
			wantErr: "description is required",
		},
		{
			name: "invalid severity",
			yaml: `
id: custom-bad-sev
title: Title
description: Desc
severity: extreme
confidence: low
event_types: [process_create]
match: { process_name: a.exe }`,
			wantErr: "invalid severity",
		},
		{
			name: "invalid confidence",
			yaml: `
id: custom-bad-conf
title: Title
description: Desc
severity: high
confidence: certain
event_types: [process_create]
match: { process_name: a.exe }`,
			wantErr: "invalid confidence",
		},
		{
			name: "invalid attack technique",
			yaml: `
id: custom-bad-tech
title: Title
description: Desc
severity: high
confidence: low
attack_techniques: [ATTACK-123]
event_types: [process_create]
match: { process_name: a.exe }`,
			wantErr: "invalid attack_techniques",
		},
		{
			name: "no event_types or artifact_types without all_events",
			yaml: `
id: custom-unscoped
title: Unscoped Rule
description: Forces full scan unintentionally.
severity: low
confidence: low
match: { process_name: a.exe }`,
			wantErr: "event_types or artifact_types",
		},
		{
			name: "empty match",
			yaml: `
id: custom-empty-match
title: Empty Match
description: Desc
severity: low
confidence: low
event_types: [process_create]
match: {}`,
			wantErr: "match must contain at least one clause",
		},
		{
			name: "threshold zero",
			yaml: `
id: custom-zero-threshold
title: Zero Threshold
description: Desc
severity: low
confidence: low
event_types: [process_create]
threshold: 0
match: { process_name: a.exe }`,
			wantErr: "threshold must be >= 1",
		},
		{
			name: "unsupported field",
			yaml: `
id: custom-bad-field
title: Bad Field
description: Desc
severity: low
confidence: low
event_types: [process_create]
match: { mystery_field: foo }`,
			wantErr: "unsupported field",
		},
		{
			name: "unsupported operator",
			yaml: `
id: custom-bad-op
title: Bad Op
description: Desc
severity: low
confidence: low
event_types: [process_create]
match: { process_name|fuzzy: foo }`,
			wantErr: "unsupported operator",
		},
		{
			name: "malformed regex",
			yaml: `
id: custom-bad-regex
title: Bad Regex
description: Desc
severity: low
confidence: low
event_types: [process_create]
match: { command_line|regex: "[unclosed" }`,
			wantErr: "invalid regex",
		},
		{
			name: "regex exceeds 512 chars",
			yaml: fmt.Sprintf(`
id: custom-long-regex
title: Long Regex
description: Desc
severity: low
confidence: low
event_types: [process_create]
match:
  command_line|regex: "%s"`, strings.Repeat("a", MaxCustomRegexPatternLen+1)),
			wantErr: "exceeds maximum",
		},
		{
			name: "duplicate custom id in multi-doc",
			yaml: `
---
id: custom-dup-rule
title: One
description: Desc
severity: low
confidence: low
event_types: [process_create]
match: { process_name: a.exe }
---
id: custom-dup-rule
title: Two
description: Desc
severity: low
confidence: low
event_types: [process_create]
match: { process_name: b.exe }`,
			wantErr: "duplicate custom rule id",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCustomRulesYAML([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestLoadCustomRulesDir_LimitsAndDirectoryHandling(t *testing.T) {
	// Missing directory fails fast.
	if _, err := LoadCustomRulesDir(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Error("expected error for missing directory")
	}

	// Empty existing directory succeeds with 0 rules.
	emptyDir := t.TempDir()
	if rules, err := LoadCustomRulesDir(emptyDir); err != nil || len(rules) != 0 {
		t.Fatalf("empty dir: len=%d err=%v", len(rules), err)
	}

	// Valid directory with nested YAML + JSON + ignored README.md and .hidden.yaml.
	dir := t.TempDir()
	sub := filepath.Join(dir, "exfil")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Not a rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".ignored.yaml"), []byte("invalid: [yaml\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "rclone.yaml"), []byte(sampleRcloneYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	jsonRule := `{"id":"custom-dir-json","title":"Dir JSON","description":"Loaded from dir.","severity":"low","confidence":"medium","event_types":["process_create"],"match":{"process_name":"demo.exe"}}`
	if err := os.WriteFile(filepath.Join(dir, "demo.json"), []byte(jsonRule), 0o644); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadCustomRulesDir(dir)
	if err != nil {
		t.Fatalf("LoadCustomRulesDir: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(loaded))
	}
	// Lexical order: demo.json before exfil/rclone.yaml.
	if loaded[0].ID() != "custom-dir-json" || loaded[1].ID() != "custom-suspicious-rclone-exfil" {
		t.Errorf("unexpected load order: %s, %s", loaded[0].ID(), loaded[1].ID())
	}

	// Oversized file (> 2 MiB) must be rejected.
	bigDir := t.TempDir()
	bigContent := bytes.Repeat([]byte(" "), MaxCustomRuleFileBytes+10)
	if err := os.WriteFile(filepath.Join(bigDir, "huge.json"), bigContent, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCustomRulesDir(bigDir); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Errorf("expected oversized file error, got %v", err)
	}

	// Exceeding MaxCustomRulesPerDir (500) must be rejected.
	manyDir := t.TempDir()
	var specs []CustomRuleSpec
	for i := 0; i <= MaxCustomRulesPerDir; i++ {
		specs = append(specs, CustomRuleSpec{
			ID:          fmt.Sprintf("custom-bulk-%04d", i),
			Title:       "Bulk Rule",
			Description: "Generated for cap test.",
			Severity:    "low",
			Confidence:  "low",
			EventTypes:  []string{"process_create"},
			Match:       map[string]StringList{"process_name": {"x.exe"}},
		})
	}
	rawMany, err := json.Marshal(specs)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(manyDir, "bulk.json"), rawMany, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCustomRulesDir(manyDir); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Errorf("expected max rules cap error, got %v", err)
	}
}

func TestRunWithExtraRules_DeterministicAndNoShadowing(t *testing.T) {
	rules, err := ParseCustomRulesYAML([]byte(sampleRcloneYAML))
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID:           "ev-b",
			CaseID:       "case-det",
			Timestamp:    base.Add(2 * time.Minute),
			Host:         "HOST-B",
			User:         "bob",
			EventType:    model.EventProcessCreate,
			ArtifactType: model.ArtifactWindowsEventLog,
			ProcessName:  "rclone.exe",
			CommandLine:  "rclone.exe copy /data mega:out",
		},
		{
			ID:           "ev-a",
			CaseID:       "case-det",
			Timestamp:    base,
			Host:         "HOST-A",
			User:         "alice",
			EventType:    model.EventProcessCreate,
			ArtifactType: model.ArtifactWindowsEventLog,
			ProcessName:  "rclone.exe",
			CommandLine:  "rclone.exe sync /docs mega:out",
		},
	}

	first, err := RunWithExtraRules("case-det", events, rules)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	// Run again with reversed input slice order — output & StableIDs must be identical.
	reversed := []model.Event{events[1], events[0]}
	second, err := RunWithExtraRules("case-det", reversed, rules)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if mustJSON(t, withoutCreatedAt(first)) != mustJSON(t, withoutCreatedAt(second)) {
		t.Fatalf("non-deterministic output across runs:\nfirst=%+v\nsecond=%+v", first, second)
	}
	var customOnly []model.Finding
	for _, f := range first {
		if f.RuleID == "custom-suspicious-rclone-exfil" {
			customOnly = append(customOnly, f)
		}
	}
	if len(customOnly) != 2 || customOnly[0].ID == "" || customOnly[0].ID == customOnly[1].ID {
		t.Fatalf("unexpected custom findings: %+v (all=%+v)", customOnly, first)
	}

	// CatalogWithExtraRules and DocForWithExtraRules must distinguish builtin vs custom.
	doc, ok := DocForWithExtraRules("custom-suspicious-rclone-exfil", rules)
	if !ok {
		t.Fatal("DocForWithExtraRules did not find custom rule")
	}
	if doc.Source != RuleSourceCustom {
		t.Errorf("custom rule source = %q, want %q", doc.Source, RuleSourceCustom)
	}
	builtinDoc, ok := DocForWithExtraRules("office-spawns-powershell", rules)
	if !ok || builtinDoc.Source != RuleSourceBuiltin {
		t.Errorf("builtin rule doc = (%+v, %v), want source=%q", builtinDoc, ok, RuleSourceBuiltin)
	}
	cat := CatalogWithExtraRules(rules)
	if len(cat) != len(Catalog())+1 {
		t.Errorf("CatalogWithExtraRules len=%d, want %d", len(cat), len(Catalog())+1)
	}

	// Defensively verify RunFromWithExtraRules also rejects a synthetic rule colliding with built-in ID.
	shadow := &CustomRule{spec: CustomRuleSpec{ID: "office-spawns-powershell"}}
	if _, err := RunWithExtraRules("case-det", events, []Rule{shadow}); err == nil || !strings.Contains(err.Error(), "collides") {
		t.Errorf("expected collision error in RunWithExtraRules, got %v", err)
	}
}
