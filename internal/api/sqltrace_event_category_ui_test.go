package api

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The timeline's Category column is driven by EVENT_CATEGORIES in app.js.
// An event type with no entry silently renders as "Other", which tells an
// analyst nothing. The existing TestUI_EveryEventTypeIsCategorized only
// reads internal/model/model.go, so event types declared in the newer
// per-artifact model files were never checked.
//
// This test reads the event-type constants out of the model files that
// introduced them -- sqltrace.go (all 13 sql_trace_* classes), bam.go
// (BAM/DAM) and windows_events.go (including rdp_client_activity) -- and
// fails if any is missing from EVENT_CATEGORIES or maps to a category with
// no label. Other uncategorized types found in internal/model/*.go are
// reported, not fixed: this pass is scoped to the sqltrace artifact and its
// immediate neighbours.
func TestUI_SQLTraceAndNewEventTypesAreCategorized(t *testing.T) {
	src := string(appJS(t))
	categories := appEventCategories(t, src)
	labels := appEventCategoryLabels(t, src)

	required := []string{
		"../model/sqltrace.go",
		"../model/bam.go",
		"../model/windows_events.go",
	}
	checked := map[string]bool{}
	for _, path := range required {
		types := modelEventTypesIn(t, path)
		if len(types) == 0 {
			t.Fatalf("no event-type constants found in %s", path)
		}
		for _, et := range types {
			checked[et] = true
			category, ok := categories[et]
			if !ok {
				t.Errorf("event type %q from %s has no EVENT_CATEGORIES entry; it renders as \"Other\"", et, filepath.Base(path))
				continue
			}
			if !labels[category] {
				t.Errorf("event type %q maps to category %q, which has no EVENT_CATEGORY_LABELS entry", et, category)
			}
		}
	}

	// Report the remaining gaps without failing: container_* and grafana_*
	// predate this pass and are not part of the sqltrace fix.
	paths, err := filepath.Glob("../model/*.go")
	if err != nil {
		t.Fatal(err)
	}
	var reported []string
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		for _, et := range modelEventTypesIn(t, path) {
			if checked[et] {
				continue
			}
			if _, ok := categories[et]; !ok {
				reported = append(reported, et+" ("+filepath.Base(path)+")")
			}
		}
	}
	if len(reported) > 0 {
		sort.Strings(reported)
		t.Logf("uncategorized event types outside this pass (reported, not fixed): %s", strings.Join(reported, ", "))
	}
}

// appEventCategories reads the EVENT_CATEGORIES table from app.js.
func appEventCategories(t *testing.T, src string) map[string]string {
	t.Helper()
	start := strings.Index(src, "const EVENT_CATEGORIES")
	if start < 0 {
		t.Fatal("app.js has no EVENT_CATEGORIES table")
	}
	block := src[start:]
	end := strings.Index(block, "\n};")
	if end < 0 {
		t.Fatal("EVENT_CATEGORIES is not terminated")
	}
	block = block[:end]
	out := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^\s+([a-z0-9_]+):\s*"([a-z_]+)"`).FindAllStringSubmatch(block, -1) {
		out[m[1]] = m[2]
	}
	if len(out) == 0 {
		t.Fatal("could not read any entry from EVENT_CATEGORIES")
	}
	return out
}

// appEventCategoryLabels reads the categories that have a display label.
func appEventCategoryLabels(t *testing.T, src string) map[string]bool {
	t.Helper()
	start := strings.Index(src, "const EVENT_CATEGORY_LABELS")
	if start < 0 {
		t.Fatal("app.js has no EVENT_CATEGORY_LABELS table")
	}
	block := src[start:]
	end := strings.Index(block, "\n};")
	if end < 0 {
		t.Fatal("EVENT_CATEGORY_LABELS is not terminated")
	}
	block = block[:end]
	out := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s+([a-z0-9_]+):`).FindAllStringSubmatch(block, -1) {
		out[m[1]] = true
	}
	if len(out) == 0 {
		t.Fatal("could not read any entry from EVENT_CATEGORY_LABELS")
	}
	return out
}

// modelEventTypesIn returns the distinct event-type string constants
// declared in one model file, sorted.
func modelEventTypesIn(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range regexp.MustCompile(`(?m)^\s+Event[A-Za-z0-9]+\s*=\s*"([a-z0-9_]+)"`).FindAllStringSubmatch(string(raw), -1) {
		if seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		out = append(out, m[1])
	}
	sort.Strings(out)
	return out
}
