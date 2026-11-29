package correlate

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"tracefall/internal/model"
)

// Only name-only hypotheses have a proximity limit. An identified parent
// can legitimately have been running for days before creating its child.
const parentLookupWindow = 2 * time.Hour

const (
	// maxChainsPerSignature bounds repetitive identical (host, title) process
	// chains (e.g. collector loops spawning thousands of identical pairs).
	maxChainsPerSignature = 10
	// maxProcessChainsPerCase bounds total emitted process_chain correlations
	// per case so analysis stays fast and high-signal lineages stay visible.
	maxProcessChainsPerCase = 500
	maxChainDepthTraverse   = 32
)

type processChainCandidate struct {
	corr      model.Correlation
	parentID  string
	childID   string
	strong    bool
	selfSpawn bool
	origIdx   int
	chainLen  int
}

func processScope(e model.Event) string {
	return strings.Join([]string{e.CaseID, e.Host, e.CollectionID}, "\x00")
}
func processTime(e model.Event) bool {
	return !e.Timestamp.IsZero() && e.Extra["timestamp_basis"] != "memory_snapshot"
}

// BuildProcessChains uses recorded identity and observed lifetimes. Missing
// identity permits at most an explicitly hypothetical name relationship, never
// attribution to a particular PID. Contradictory identity is not a fallback.
func BuildProcessChains(caseID string, events []model.Event) []model.Correlation {
	events = chainHostKeys(events)
	creates := byType(events, model.EventProcessCreate)
	sort.Slice(creates, func(i, j int) bool {
		if !creates[i].Timestamp.Equal(creates[j].Timestamp) {
			return creates[i].Timestamp.Before(creates[j].Timestamp)
		}
		return creates[i].ID < creates[j].ID
	})
	byPID := map[string][]model.Event{}
	byGUID := map[string][]model.Event{}
	byName := map[string][]model.Event{}
	for _, e := range creates {
		scope := processScope(e)
		if e.PID > 0 {
			k := fmt.Sprintf("%s\x00%d", scope, e.PID)
			byPID[k] = append(byPID[k], e)
		}
		if g := e.Extra["process_guid"]; g != "" {
			k := scope + "\x00" + g
			byGUID[k] = append(byGUID[k], e)
		}
		k := scope + "\x00" + e.ProcessName
		byName[k] = append(byName[k], e)
	}
	var candidates []processChainCandidate
	sigCounts := map[string]int{}
	for _, child := range creates {
		if child.Host == "" || !processTime(child) || (child.PID > 0 && child.PID == child.PPID) || (child.CaseID != "" && child.CaseID != caseID) {
			continue
		}
		scope := processScope(child)
		pg := child.Extra["parent_process_guid"]
		identified := pg != "" || child.PPID > 0
		var parentCandidates []model.Event
		switch {
		case child.PPID > 0:
			parentCandidates = byPID[fmt.Sprintf("%s\x00%d", scope, child.PPID)]
		case pg != "":
			parentCandidates = byGUID[scope+"\x00"+pg]
		default:
			if child.ParentProcessName == "" || child.ArtifactType == model.ArtifactMemoryAnalysis {
				continue
			}
			parentCandidates = byName[scope+"\x00"+child.ParentProcessName]
		}
		var parent model.Event
		count := 0
		ambiguous := false
		for _, p := range parentCandidates {
			if p.ID == child.ID {
				continue
			}
			if !processTime(p) {
				if identified {
					ambiguous = true
				}
				continue
			}
			if !p.Timestamp.Before(child.Timestamp) {
				if identified && p.Timestamp.Equal(child.Timestamp) {
					ambiguous = true
				}
				continue
			}
			if !identified && (child.Timestamp.Sub(p.Timestamp) > parentLookupWindow || p.ArtifactType == model.ArtifactMemoryAnalysis) {
				continue
			}
			if identified {
				if count == 0 || p.Timestamp.After(parent.Timestamp) {
					parent = p
					count = 1
				} else if p.Timestamp.Equal(parent.Timestamp) {
					count++
				}
			} else {
				parent = p
				count++
			}
		}
		if ambiguous || count != 1 {
			continue
		}
		if pg != "" && parent.Extra["process_guid"] != pg {
			continue
		}
		if child.PPID > 0 && parent.PID != child.PPID {
			continue
		}
		if child.ParentProcessName != "" && parent.ProcessName != child.ParentProcessName {
			continue
		}
		if exit := parent.Extra["exit_time"]; exit != "" {
			end, err := time.Parse(time.RFC3339Nano, exit)
			if err != nil || !child.Timestamp.Before(end) {
				continue
			}
		}
		strong := identified && child.CaseID != "" && child.CollectionID != ""
		if !strong && (child.ArtifactType == model.ArtifactMemoryAnalysis || parent.ArtifactType == model.ArtifactMemoryAnalysis) {
			continue
		}
		title := fmt.Sprintf("%s -> %s", parent.ProcessName, child.ProcessName)
		label := func(e model.Event) string {
			s := e.ProcessName
			if e.PID > 0 {
				s += fmt.Sprintf(" (PID %d)", e.PID)
			}
			if g := e.Extra["process_guid"]; g != "" {
				s += " (GUID " + g + ")"
			}
			return s
		}
		desc := fmt.Sprintf("Recorded parent identity links %s to %s on host %s; the parent creation precedes the child and is compatible with available lifetime records. This is a recorded lineage, not proof of intent.", label(parent), label(child), child.Host)
		if strong && parent.Extra["exit_time"] == "" {
			desc += " The parent's exit is not recorded, so reuse of its PID by another process of the same name between the recorded creation and the child cannot be excluded."
		}
		if !strong {
			title = "Hypothetical: " + title
			desc = fmt.Sprintf("Hypothetical parent-name relationship: %s and %s on host %s have compatible names and ordered timestamps. Missing process or acquisition identity prevents attribution to a particular parent instance; causation is not established.", parent.ProcessName, child.ProcessName, child.Host)
		}
		sig := strings.ToLower(child.Host) + "|" + strings.ToLower(title)
		if sigCounts[sig] >= maxChainsPerSignature {
			continue
		}
		sigCounts[sig]++
		candidates = append(candidates, processChainCandidate{
			corr: model.Correlation{
				CaseID:      caseID,
				Type:        model.CorrelationProcessChain,
				Title:       title,
				Description: desc,
				EventIDs:    []string{parent.ID, child.ID},
				FirstSeen:   parent.Timestamp,
				LastSeen:    child.Timestamp,
			},
			parentID:  parent.ID,
			childID:   child.ID,
			strong:    strong,
			selfSpawn: strings.EqualFold(parent.ProcessName, child.ProcessName),
			origIdx:   len(candidates),
		})
	}
	return capProcessChainCandidates(candidates)
}

func capProcessChainCandidates(candidates []processChainCandidate) []model.Correlation {
	if len(candidates) == 0 {
		return nil
	}
	if len(candidates) > maxProcessChainsPerCase {
		parentOf := make(map[string]string, len(candidates))
		childrenOf := make(map[string][]string, len(candidates))
		for _, c := range candidates {
			parentOf[c.childID] = c.parentID
			childrenOf[c.parentID] = append(childrenOf[c.parentID], c.childID)
		}
		ancMemo := make(map[string]int, len(candidates))
		var ancDepth func(id string, depth int) int
		ancDepth = func(id string, depth int) int {
			if depth >= maxChainDepthTraverse {
				return 0
			}
			if v, ok := ancMemo[id]; ok {
				return v
			}
			p, ok := parentOf[id]
			if !ok || p == id {
				ancMemo[id] = 0
				return 0
			}
			ancMemo[id] = 0 // break any cycle
			v := 1 + ancDepth(p, depth+1)
			ancMemo[id] = v
			return v
		}
		descMemo := make(map[string]int, len(candidates))
		var descDepth func(id string, depth int) int
		descDepth = func(id string, depth int) int {
			if depth >= maxChainDepthTraverse {
				return 0
			}
			if v, ok := descMemo[id]; ok {
				return v
			}
			kids := childrenOf[id]
			if len(kids) == 0 {
				descMemo[id] = 0
				return 0
			}
			descMemo[id] = 0 // break any cycle
			best := 0
			for _, k := range kids {
				if k == id {
					continue
				}
				if d := 1 + descDepth(k, depth+1); d > best {
					best = d
				}
			}
			descMemo[id] = best
			return best
		}
		for i := range candidates {
			c := &candidates[i]
			c.chainLen = ancDepth(c.parentID, 0) + 1 + descDepth(c.childID, 0)
		}
		sort.Slice(candidates, func(i, j int) bool {
			a, b := candidates[i], candidates[j]
			if a.selfSpawn != b.selfSpawn {
				return !a.selfSpawn
			}
			if a.strong != b.strong {
				return a.strong
			}
			if a.chainLen != b.chainLen {
				return a.chainLen > b.chainLen
			}
			return a.origIdx < b.origIdx
		})
		candidates = candidates[:maxProcessChainsPerCase]
		sort.Slice(candidates, func(i, j int) bool {
			return candidates[i].origIdx < candidates[j].origIdx
		})
	}
	out := make([]model.Correlation, len(candidates))
	for i, c := range candidates {
		out[i] = c.corr
	}
	return out
}
