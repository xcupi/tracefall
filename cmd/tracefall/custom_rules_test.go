package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/api"
	"tracefall/internal/casefiles"
	"tracefall/internal/config"
	"tracefall/internal/store"
)

func TestConfig_RulesDirFlagAndEnv(t *testing.T) {
	// Default empty.
	cfg, err := config.Load(nil, func(string) string { return "" })
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfg.RulesDir != "" {
		t.Errorf("default RulesDir = %q, want empty", cfg.RulesDir)
	}

	// TRACEFALL_RULES_DIR env var.
	cfg, err = config.Load(nil, func(k string) string {
		if k == "TRACEFALL_RULES_DIR" {
			return "/etc/tracefall/rules.d"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("Load env: %v", err)
	}
	if cfg.RulesDir != "/etc/tracefall/rules.d" {
		t.Errorf("env RulesDir = %q, want /etc/tracefall/rules.d", cfg.RulesDir)
	}

	// --rules-dir flag overrides TRACEFALL_RULES_DIR.
	cfg, err = config.Load([]string{"--rules-dir", "/opt/rules"}, func(k string) string {
		if k == "TRACEFALL_RULES_DIR" {
			return "/etc/tracefall/rules.d"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("Load flag override: %v", err)
	}
	if cfg.RulesDir != "/opt/rules" {
		t.Errorf("flag RulesDir = %q, want /opt/rules", cfg.RulesDir)
	}
}

func TestApplyCustomRules_ValidAndFailFast(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()
	svc := api.NewService(db, casefiles.NewStore(t.TempDir()))

	// Empty path is a no-op.
	if n, err := applyCustomRules(svc, ""); err != nil || n != 0 {
		t.Fatalf("empty rulesDir: (%d, %v), want (0, nil)", n, err)
	}

	// Valid directory loads rules onto Service.
	goodDir := t.TempDir()
	ruleYAML := `
id: custom-startup-rule
title: Startup Test Rule
description: Loaded via applyCustomRules.
severity: medium
confidence: medium
event_types:
  - process_create
match:
  process_name|endswith:
    - rclone.exe
`
	if err := os.WriteFile(filepath.Join(goodDir, "startup.yaml"), []byte(ruleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	n, err := applyCustomRules(svc, goodDir)
	if err != nil {
		t.Fatalf("applyCustomRules valid dir: %v", err)
	}
	if n != 1 || len(svc.CustomRules()) != 1 || svc.CustomRules()[0].ID() != "custom-startup-rule" {
		t.Fatalf("expected 1 loaded rule, got n=%d rules=%+v", n, svc.CustomRules())
	}

	// Invalid rule file in directory fails fast with clear error.
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "broken.yaml"), []byte("id: bad\nseverity: bogus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := applyCustomRules(svc, badDir); err == nil || !strings.Contains(err.Error(), "broken.yaml") {
		t.Errorf("expected fail-fast error naming broken.yaml, got %v", err)
	}

	// Missing directory fails fast.
	if _, err := applyCustomRules(svc, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("expected fail-fast error for missing rules directory")
	}
}
