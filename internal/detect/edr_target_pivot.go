package detect

import (
	"strings"

	"tracefall/internal/model"
)

// TargetPivot is the bounded, exact-basename lookup of one responder target
// across the other events of a case (MFT, USN, MPLog, Defender, process
// records, ...). A match says only that an event names a file with the same
// final path element -- not that it is the same file. Path, host and time
// must be checked by the analyst.
type TargetPivot struct {
	Target   string   `json:"target"`
	Basename string   `json:"basename"`
	Total    int      `json:"total_matches"`
	EventIDs []string `json:"event_ids,omitempty"`
	Capped   bool     `json:"capped,omitempty"`
	// Skipped explains why no lookup was made (empty or extension-less
	// basename such as a bare directory "w", which would match noise).
	Skipped string `json:"skipped,omitempty"`
}

func winBase(p string) string {
	p = strings.TrimSpace(p)
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		p = p[i+1:]
	}
	return strings.ToLower(p)
}

// PivotContainmentTargets matches each target's basename, case-insensitively
// and exactly, against FilePath, ProcessPath and ProcessName basenames. The
// PowerShell script-block records themselves are excluded (they are the
// responder's script). At most maxPerTarget event IDs are kept per target;
// Total still counts every match.
func PivotContainmentTargets(targets []string, events []model.Event, maxPerTarget int) []TargetPivot {
	out := make([]TargetPivot, len(targets))
	want := map[string][]int{}
	for i, t := range targets {
		b := winBase(t)
		out[i] = TargetPivot{Target: t, Basename: b}
		switch {
		case b == "":
			out[i].Skipped = "empty basename (target ends with a separator)"
		case !strings.Contains(strings.Trim(b, "."), "."):
			out[i].Skipped = "basename has no extension; too generic for an exact-name pivot"
		default:
			want[b] = append(want[b], i)
		}
	}
	if len(want) == 0 {
		return out
	}
	for _, e := range events {
		if e.EventType == model.EventPowerShellScript {
			continue
		}
		seen := map[string]bool{}
		for _, p := range []string{e.FilePath, e.ProcessPath, e.ProcessName} {
			b := winBase(p)
			if b == "" || seen[b] {
				continue
			}
			seen[b] = true
			for _, i := range want[b] {
				out[i].Total++
				if len(out[i].EventIDs) < maxPerTarget {
					out[i].EventIDs = append(out[i].EventIDs, e.ID)
				} else {
					out[i].Capped = true
				}
			}
		}
	}
	return out
}
