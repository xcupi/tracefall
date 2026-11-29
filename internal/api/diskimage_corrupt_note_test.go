package api

import (
	"strings"
	"testing"

	"tracefall/internal/fsvol"
)

// A real case (redacted): 600 unreadable MFT records on one host, the
// sampled ones not allocated. The report must not say live files are missing
// because deleted entries could not be resolved.
func TestCorruptRecordNote_SeparatesDeletedFromInUse(t *testing.T) {
	if got := corruptRecordNote(1, fsvol.WalkStats{}); got != "" {
		t.Errorf("no damage, note = %q", got)
	}
	all := corruptRecordNote(1, fsvol.WalkStats{CorruptCount: 600, CorruptNotInUse: 600})
	if strings.Contains(all, "are missing") || !strings.Contains(all, "not marked in use") || !strings.Contains(all, "600") {
		t.Errorf("deleted-only note = %q", all)
	}
	mixed := corruptRecordNote(1, fsvol.WalkStats{CorruptCount: 10, CorruptNotInUse: 7})
	if !strings.Contains(mixed, "3 MFT record(s) marked in use") || !strings.Contains(mixed, "7") {
		t.Errorf("mixed note = %q", mixed)
	}
	unknown := corruptRecordNote(2, fsvol.WalkStats{CorruptCount: 4})
	if !strings.Contains(unknown, "partition 2: 4 MFT record(s) marked in use") {
		t.Errorf("in-use note = %q", unknown)
	}
}
