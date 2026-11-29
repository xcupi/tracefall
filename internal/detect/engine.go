package detect

import (
	"fmt"
	"sort"

	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

// Run evaluates every registered rule against events (expected sorted by
// timestamp ascending, as store.ListEvents returns them) and returns all
// resulting findings, assigned IDs and sorted by first-seen time so
// output ordering is stable across runs given the same input evidence.
//
// Finding IDs are content-derived (model.StableID), not random: the same
// rule firing on the same supporting events -- across two separate
// /analyze calls on unchanged evidence -- must produce the SAME finding
// ID both times. This is what lets Phase 6's analyst workflow state
// (status/notes/tags, stored in tables separate from findings
// specifically so re-analysis doesn't wipe them) survive a re-analysis
// that didn't actually change this finding, instead of silently
// orphaning every analyst assessment on every re-run. See
// docs/analyst-workflow.md.
// indexedSliceSource indexes an in-memory event slice once by event_type and
// artifact_type so Run's 50+ rules do not each linearly re-scan and re-copy
// the full slice. Output order and contents match model.SliceSource.Load
// identically.
type indexedSliceSource struct {
	all        []model.Event
	byType     map[string][]int
	byArtifact map[string][]int
	singleType map[string][]model.Event
}

func newIndexedSliceSource(events []model.Event) *indexedSliceSource {
	byType := make(map[string][]int)
	byArtifact := make(map[string][]int)
	for i := range events {
		byType[events[i].EventType] = append(byType[events[i].EventType], i)
		byArtifact[events[i].ArtifactType] = append(byArtifact[events[i].ArtifactType], i)
	}
	return &indexedSliceSource{
		all:        events,
		byType:     byType,
		byArtifact: byArtifact,
		singleType: make(map[string][]model.Event),
	}
}

func (s *indexedSliceSource) Load(f model.EventFilter) ([]model.Event, error) {
	if f.All {
		return s.all, nil
	}
	if len(f.Types) == 0 && len(f.Artifacts) == 0 {
		return nil, nil
	}
	// Fast path: single event type with no extra restrictions — build once and
	// reuse across every rule requesting that same type.
	if len(f.Types) == 1 && len(f.Artifacts) == 0 && len(f.Names) == 0 && len(f.Within) == 0 {
		t := f.Types[0]
		if cached, ok := s.singleType[t]; ok {
			return cached, nil
		}
		idxs := s.byType[t]
		if len(idxs) == 0 {
			s.singleType[t] = nil
			return nil, nil
		}
		out := make([]model.Event, len(idxs))
		for i, idx := range idxs {
			out[i] = s.all[idx]
		}
		s.singleType[t] = out
		return out, nil
	}

	// Collect unique matching indices in sorted order (preserving slice order).
	var idxs []int
	if len(f.Types) > 0 && len(f.Artifacts) == 0 {
		if len(f.Types) == 1 {
			idxs = s.byType[f.Types[0]]
		} else {
			seenType := make(map[string]bool, len(f.Types))
			total := 0
			for _, t := range f.Types {
				if !seenType[t] {
					seenType[t] = true
					total += len(s.byType[t])
				}
			}
			if total == 0 {
				return nil, nil
			}
			idxs = make([]int, 0, total)
			for t := range seenType {
				idxs = append(idxs, s.byType[t]...)
			}
			sort.Ints(idxs)
		}
	} else {
		seenIdx := map[int]bool{}
		for _, t := range f.Types {
			for _, idx := range s.byType[t] {
				if !seenIdx[idx] {
					seenIdx[idx] = true
					idxs = append(idxs, idx)
				}
			}
		}
		for _, a := range f.Artifacts {
			for _, idx := range s.byArtifact[a] {
				if !seenIdx[idx] {
					seenIdx[idx] = true
					idxs = append(idxs, idx)
				}
			}
		}
		if len(idxs) == 0 {
			return nil, nil
		}
		sort.Ints(idxs)
	}

	if len(idxs) == 0 {
		return nil, nil
	}
	names := f.NamesLower()
	var within map[string]bool
	if len(f.Within) > 0 {
		within = make(map[string]bool, len(f.Within))
		for _, w := range f.Within {
			within[w] = true
		}
	}
	out := make([]model.Event, 0, len(idxs))
	for _, idx := range idxs {
		e := s.all[idx]
		if len(f.Names) > 0 && !model.NamesMatch(e, names) {
			continue
		}
		if within != nil && !within[e.ArtifactType] {
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

func (s *indexedSliceSource) Each(needExtra func(string) bool, fn func(model.Event) error) error {
	return model.SliceSource(s.all).Each(needExtra, fn)
}

func (s *indexedSliceSource) Refs() ([]model.EventRef, error) {
	return model.SliceSource(s.all).Refs()
}

func Run(caseID string, events []model.Event) []model.Finding {
	findings, _ := RunFrom(caseID, newIndexedSliceSource(events))
	return findings
}

// RunFrom evaluates every rule against the events it reads, loading each
// rule's input from src and releasing it before the next rule runs. A rule
// that declares no inputs reads every event, which is the safe default for
// a rule added without a declaration; the regression tests check that a
// declared filter gives each rule the same findings as the full set.
//
// When src is not already an in-memory indexedSliceSource, RunFrom prefetches
// the exact union of EventTypes and ArtifactTypes shared by 2+ rules once and
// serves overlapping rules from that per-run index, avoiding redundant SQL
// scans across 60+ rules while keeping single-use types (such as bulk NTFS
// filesystem_created) scoped to the single rule that needs them.
func RunFrom(caseID string, src model.EventSource) ([]model.Finding, error) {
	return runFromRules(caseID, src, All())
}

func runFromRules(caseID string, src model.EventSource, rules []Rule) ([]model.Finding, error) {
	filters := make([]model.EventFilter, len(rules))
	anyAll := false
	for i, rule := range rules {
		if in, ok := rule.(interface{ Inputs() model.EventFilter }); ok {
			filters[i] = in.Inputs()
		} else {
			filters[i] = model.EventFilter{All: true}
		}
		if filters[i].All {
			anyAll = true
		}
	}

	var (
		sharedIdx       *indexedSliceSource
		sharedTypeSet   map[string]bool
		sharedArtSet    map[string]bool
		fullFallbackIdx *indexedSliceSource
	)
	if _, alreadyIndexed := src.(*indexedSliceSource); !alreadyIndexed {
		if anyAll {
			allEvents, err := src.Load(model.EventFilter{All: true})
			if err != nil {
				return nil, fmt.Errorf("loading full event set: %w", err)
			}
			fullFallbackIdx = newIndexedSliceSource(allEvents)
		} else {
			typeCounts := make(map[string]int)
			artCounts := make(map[string]int)
			for _, f := range filters {
				seenT := make(map[string]bool, len(f.Types))
				for _, t := range f.Types {
					if !seenT[t] {
						seenT[t] = true
						typeCounts[t]++
					}
				}
				seenA := make(map[string]bool, len(f.Artifacts))
				for _, a := range f.Artifacts {
					if !seenA[a] {
						seenA[a] = true
						artCounts[a]++
					}
				}
			}
			var sharedTypes, sharedArts []string
			for t, n := range typeCounts {
				if n >= 2 {
					sharedTypes = append(sharedTypes, t)
				}
			}
			for a, n := range artCounts {
				if n >= 2 {
					sharedArts = append(sharedArts, a)
				}
			}
			sort.Strings(sharedTypes)
			sort.Strings(sharedArts)
			if len(sharedTypes) > 0 || len(sharedArts) > 0 {
				sharedEvents, err := src.Load(model.EventFilter{Types: sharedTypes, Artifacts: sharedArts})
				if err != nil {
					return nil, fmt.Errorf("loading shared rule inputs: %w", err)
				}
				sharedIdx = newIndexedSliceSource(sharedEvents)
				sharedTypeSet = make(map[string]bool, len(sharedTypes))
				for _, t := range sharedTypes {
					sharedTypeSet[t] = true
				}
				sharedArtSet = make(map[string]bool, len(sharedArts))
				for _, a := range sharedArts {
					sharedArtSet[a] = true
				}
			}
		}
	}

	var findings []model.Finding
	var identity []model.Event
	identityLoaded := false
	for i, rule := range rules {
		filter := filters[i]
		var (
			events []model.Event
			err    error
		)
		switch {
		case fullFallbackIdx != nil:
			events, err = fullFallbackIdx.Load(filter)
		case sharedIdx != nil:
			events, err = loadWithSharedCache(src, sharedIdx, sharedTypeSet, sharedArtSet, filter)
		default:
			events, err = src.Load(filter)
		}
		if err != nil {
			return nil, fmt.Errorf("loading inputs for rule %s: %w", rule.ID(), err)
		}
		if in, ok := rule.(interface{ NeedsIdentityInventory() bool }); ok && in.NeedsIdentityInventory() {
			if !identityLoaded {
				inventory := hostid.Inventory{}
				// Prefer the store's distinct SQL identity projection when
				// available so large NTFS/USN cases avoid decoding every row's
				// Extra JSON in Go. Other EventSources fall back to Each.
				var idErr error
				if fast, ok := src.(interface {
					EachIdentity(func(model.Event) error) error
				}); ok {
					idErr = fast.EachIdentity(func(e model.Event) error {
						inventory.Add(e)
						return nil
					})
				} else {
					// Any normalized type may carry these identity facts. Each's
					// selector chooses event types, not individual Extra keys.
					idErr = src.Each(func(string) bool { return true }, func(e model.Event) error {
						inventory.Add(e)
						return nil
					})
				}
				if idErr != nil {
					return nil, fmt.Errorf("loading identity inventory for rule %s: %w", rule.ID(), idErr)
				}
				identity, identityLoaded = inventory.Events(), true
			}
			// Do not append into a source-owned backing array.
			if len(identity) > 0 {
				combined := make([]model.Event, len(events)+len(identity))
				copy(combined, events)
				copy(combined[len(events):], identity)
				events = combined
			}
		}
		findings = append(findings, rule.Evaluate(events)...)
	}
	taken := map[string]bool{}
	for i := range findings {
		if findings[i].CaseID == "" {
			findings[i].CaseID = caseID
		}
		idParts := append([]string{findings[i].CaseID, findings[i].RuleID}, findings[i].SupportingEvents...)
		id := model.StableID("finding", idParts...)
		// A rule can report several findings over the same events (one request
		// that resembles two kinds of attack). The identifier is derived from the
		// case, the rule and the events, so those would share it and the second
		// could not be stored. The identifier of a finding that is alone stays as
		// it was, so analyst decisions recorded against it are not orphaned; only
		// the colliding ones take their title into it.
		if taken[id] {
			id = model.StableID("finding", append(idParts, "title:"+findings[i].Title)...)
			for n := 2; taken[id]; n++ {
				id = model.StableID("finding", append(idParts, "title:"+findings[i].Title, fmt.Sprint(n))...)
			}
		}
		taken[id] = true
		findings[i].ID = id
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if !findings[i].FirstSeen.Equal(findings[j].FirstSeen) {
			return findings[i].FirstSeen.Before(findings[j].FirstSeen)
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	return findings, nil
}

// loadWithSharedCache serves filter from sharedIdx for any Types/Artifacts
// already prefetched in this run, and queries src only for the remaining
// single-use Types/Artifacts. Disjointness is exact by predicate exclusion,
// so no event is duplicated even if its ID is empty.
func loadWithSharedCache(src model.EventSource, sharedIdx *indexedSliceSource, sharedTypes, sharedArts map[string]bool, f model.EventFilter) ([]model.Event, error) {
	if f.All {
		return src.Load(f)
	}
	if len(f.Types) == 0 && len(f.Artifacts) == 0 {
		return nil, nil
	}
	var inTypes, extraTypes []string
	for _, t := range f.Types {
		if sharedTypes[t] {
			inTypes = append(inTypes, t)
		} else {
			extraTypes = append(extraTypes, t)
		}
	}
	var inArts, extraArts []string
	for _, a := range f.Artifacts {
		if sharedArts[a] {
			inArts = append(inArts, a)
		} else {
			extraArts = append(extraArts, a)
		}
	}
	if len(extraTypes) == 0 && len(extraArts) == 0 {
		return sharedIdx.Load(f)
	}
	if len(inTypes) == 0 && len(inArts) == 0 {
		return src.Load(f)
	}
	fromShared, err := sharedIdx.Load(model.EventFilter{
		Types:     inTypes,
		Artifacts: inArts,
		Names:     f.Names,
		Within:    f.Within,
	})
	if err != nil {
		return nil, err
	}
	fromExtra, err := src.Load(model.EventFilter{
		Types:     extraTypes,
		Artifacts: extraArts,
		Names:     f.Names,
		Within:    f.Within,
	})
	if err != nil {
		return nil, err
	}
	if len(fromExtra) == 0 {
		return fromShared, nil
	}
	inTypeSet := make(map[string]bool, len(inTypes))
	for _, t := range inTypes {
		inTypeSet[t] = true
	}
	inArtSet := make(map[string]bool, len(inArts))
	for _, a := range inArts {
		inArtSet[a] = true
	}
	disjointExtra := make([]model.Event, 0, len(fromExtra))
	for _, e := range fromExtra {
		if inTypeSet[e.EventType] || inArtSet[e.ArtifactType] {
			continue
		}
		disjointExtra = append(disjointExtra, e)
	}
	if len(disjointExtra) == 0 {
		return fromShared, nil
	}
	if len(fromShared) == 0 {
		return disjointExtra, nil
	}
	merged := make([]model.Event, 0, len(fromShared)+len(disjointExtra))
	merged = append(merged, fromShared...)
	merged = append(merged, disjointExtra...)
	sort.SliceStable(merged, func(i, j int) bool {
		if !merged[i].Timestamp.Equal(merged[j].Timestamp) {
			return merged[i].Timestamp.Before(merged[j].Timestamp)
		}
		return merged[i].ID < merged[j].ID
	})
	return merged, nil
}
