package report

// Native memory provenance caveats.
//
// The memory work adds events recovered directly from a memory image: a
// string, a command fragment, a carved EVTX record, a PE header. All of
// them describe the image AT ACQUISITION. None of them is an execution
// record, and a partial image cannot support an absence claim. The two
// sentences below are the standard wording for that, kept here so every
// report that includes native memory evidence says the same thing.
//
// This file deliberately holds no rendering logic: the report package is
// a pure function of Data, and the caller decides whether the case has
// native memory events and whether its image coverage is incomplete.
// internal/api/report.go's reportLimitations is the place that appends
// these to Data.Limitations (see REPORT_ID.md for why that one line was
// not added here: that file belongs to another developer).

// memoryNativeSnapshotCaveat states what a memory string cannot show.
// "Present in memory" is a statement about a byte at one instant -- not
// about when it got there, what wrote it, or whether it was ever used.
const memoryNativeSnapshotCaveat = "Text and structures recovered from a memory image were present in memory at the moment of acquisition. " +
	"Their presence does not show when they were created, or whether a page, command or program was executed; " +
	"a memory image is a snapshot, not an execution record."

// memoryNativeCoverageCaveat states what a partial image cannot support.
// Zero-filled or truncated regions are unread space, not empty evidence.
const memoryNativeCoverageCaveat = "The memory image is partial or zero-filled, so only part of it was analysed. " +
	"Absence from the readable regions is not evidence of absence: an unread, zero-filled or truncated region may have held the item the analysis did not find."

// MemoryNativeLimitations returns the standard caveats that apply to a
// case with native memory evidence. nativeEvents counts events emitted by
// the native scanner (any memory_* native event type); imageCoverageIncomplete
// is true when the image's coverage record carries a warning. Both caveats
// are returned at most once, never per event.
func MemoryNativeLimitations(nativeEvents int, imageCoverageIncomplete bool) []string {
	var out []string
	if nativeEvents > 0 {
		out = append(out, memoryNativeSnapshotCaveat)
	}
	if imageCoverageIncomplete {
		out = append(out, memoryNativeCoverageCaveat)
	}
	return out
}
