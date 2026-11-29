package report

import (
	"strings"
	"testing"
)

// Native memory events are a snapshot, and a partial image is a coverage
// limit. Both caveats must be available as fixed text so every report
// that includes native memory events says the same thing.
func TestMemoryNativeLimitations_StateWhatAMemorySnapshotCannotShow(t *testing.T) {
	if got := MemoryNativeLimitations(0, false); len(got) != 0 {
		t.Fatalf("no native memory evidence must produce no caveat, got %q", got)
	}

	text := strings.Join(MemoryNativeLimitations(4, false), " ")
	for _, want := range []string{
		"present in memory at the moment of acquisition",
		"does not show when",
		"executed",
		"snapshot, not an execution record",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("snapshot caveat lacks %q: %q", want, text)
		}
	}

	partial := strings.Join(MemoryNativeLimitations(4, true), " ")
	for _, want := range []string{
		"partial or zero-filled",
		"not evidence of absence",
		"readable regions",
	} {
		if !strings.Contains(partial, want) {
			t.Errorf("partial-image caveat lacks %q: %q", want, partial)
		}
	}

	// A partial image is a limit whatever produced the events, so the
	// coverage caveat stands on its own.
	onlyPartial := MemoryNativeLimitations(0, true)
	if len(onlyPartial) != 1 || !strings.Contains(onlyPartial[0], "not evidence of absence") {
		t.Errorf("a partial memory image must state its own caveat, got %q", onlyPartial)
	}

	// Both together, once each -- not repeated per event.
	both := MemoryNativeLimitations(120, true)
	if len(both) != 2 {
		t.Fatalf("both caveats must appear once each, got %d: %q", len(both), both)
	}
	if strings.Count(strings.Join(both, " "), "not evidence of absence") != 1 {
		t.Errorf("the coverage caveat is duplicated: %q", both)
	}
}

// The caveat text is only useful if the renderer prints it. This is the
// same Limitations list the API fills; the test holds the rendering half
// still while the caller integration is recorded in REPORT_ID.md.
func TestMemoryNativeLimitations_RenderInTheLimitationsSection(t *testing.T) {
	d := sampleData()
	d.Limitations = append(d.Limitations, MemoryNativeLimitations(3, true)...)
	html := render(t, d)
	for _, want := range []string{
		"present in memory at the moment of acquisition",
		"not evidence of absence",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("rendered report does not state %q", want)
		}
	}
}
