package detect

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/model"
)

// Memory novelty rules.
//
// These rules do not decide what is novel. That comparison needs both memory
// and disk evidence, and the detection engine runs one rule over one filtered
// event set, so the comparison is made by internal/novelty (called from the
// read-only memory-novelty endpoint) and the outcome is attached to the
// memory events as Extra["novelty"] = "memory_only" plus Extra["novelty_kind"].
//
// A rule therefore fires only on an explicitly labelled event. During an
// ordinary analysis run no label is present, and these rules produce nothing:
// they never guess that an unlabelled memory observation is unique.
const (
	// noveltyLabel is the event Extra key the comparison writes.
	noveltyLabel = "novelty"
	// noveltyMemoryOnly is the only label these rules act on.
	noveltyMemoryOnly = "memory_only"
	// noveltyKindKey names the observation kind on the event.
	noveltyKindKey = "novelty_kind"
	// noveltyKeyKey groups the events of one result (a socket burst).
	noveltyKeyKey = "novelty_key"
)

// noveltyCaveat is mandatory: a memory-only label is an absence from the
// imported disk evidence, not proof that anything was hidden.
const noveltyCaveat = "ada di memory saat akuisisi dan tidak ditemukan di bukti disk yang diimpor; " +
	"ketiadaan di disk bisa karena log terhapus/tidak dikumpulkan, bukan bukti tersembunyi"

func noveltyGroupKey(e model.Event, secondary string) string {
	return strings.Join([]string{e.CollectionID, strings.ToUpper(e.Host), secondary}, "\x00")
}

func noveltyLabelled(e model.Event) bool {
	return e.Extra[noveltyLabel] == noveltyMemoryOnly && e.ArtifactType == model.ArtifactMemoryAnalysis
}

type noveltyGroup struct {
	events []model.Event
	name   string
}

func noveltyGroups(events []model.Event, eventType string, nameFn func(model.Event) string, keyFn func(model.Event) string) []noveltyGroup {
	return noveltyGroupsIn(events, map[string]bool{eventType: true}, nameFn, keyFn)
}

// noveltyGroupsIn is noveltyGroups over more than one event type, so a
// service seen by svcscan and by svcdiff stays one finding per service name.
func noveltyGroupsIn(events []model.Event, types map[string]bool, nameFn func(model.Event) string, keyFn func(model.Event) string) []noveltyGroup {
	groups := map[string]*noveltyGroup{}
	for _, e := range events {
		if !types[e.EventType] || !noveltyLabelled(e) {
			continue
		}
		name := nameFn(e)
		key := keyFn(e)
		g := groups[key]
		if g == nil {
			g = &noveltyGroup{name: name}
			groups[key] = g
		}
		g.events = append(g.events, e)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]noveltyGroup, 0, len(keys))
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.events, func(i, j int) bool { return g.events[i].ID < g.events[j].ID })
		out = append(out, *g)
	}
	return out
}

// ---------- memory-only-process ----------

type memoryOnlyProcess struct{}

func (memoryOnlyProcess) ID() string { return "memory-only-process" }

func (r memoryOnlyProcess) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func (r memoryOnlyProcess) Evaluate(events []model.Event) []model.Finding {
	groups := noveltyGroups(events, model.EventProcessCreate,
		func(e model.Event) string { return e.ProcessName },
		func(e model.Event) string { return noveltyGroupKey(e, strings.ToLower(e.ProcessName)) })
	var out []model.Finding
	for _, g := range groups {
		e := g.events[0]
		desc := fmt.Sprintf("The process image %q was recovered from memory (PID %d, %s) and no disk record of the same image was found within the comparison window. "+
			"Being labelled memory-only means it was %s", truncate(g.name, 120), e.PID, fmtTime(e.Timestamp), noveltyCaveat)
		out = append(out, newFinding(e.CaseID, r.ID(), "Process recovered from memory only", model.SeverityLow, model.ConfidenceLow, desc, nil, g.events))
	}
	return out
}

// ---------- memory-only-evtx-record ----------

type memoryOnlyEVTXRecord struct{}

func (memoryOnlyEVTXRecord) ID() string { return "memory-only-evtx-record" }

func (r memoryOnlyEVTXRecord) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventEVTXRecord}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func (memoryOnlyEVTXRecord) Evaluate(events []model.Event) []model.Finding {
	groups := noveltyGroups(events, memoryEventEVTXRecord,
		func(e model.Event) string {
			return strings.TrimSpace(e.Extra["evtx_channel"] + " record " + e.Extra["evtx_record_id"] + " event " + e.Extra["evtx_event_id"])
		},
		func(e model.Event) string {
			return noveltyGroupKey(e, strings.Join([]string{e.Extra["evtx_channel"], e.Extra["evtx_record_id"], e.Extra["evtx_event_id"]}, "|"))
		})
	var out []model.Finding
	for _, g := range groups {
		e := g.events[0]
		desc := fmt.Sprintf("A Windows event record carved from memory (%s) was not found in the imported disk event logs. "+
			"A record missing from the log may have been overwritten, deleted or never collected, so this is a review lead. "+
			"It was %s", truncate(g.name, 200), noveltyCaveat)
		out = append(out, newFinding(e.CaseID, "memory-only-evtx-record", "Carved event record found only in memory", model.SeverityMedium, model.ConfidenceLow, desc, nil, g.events))
	}
	return out
}

// ---------- memory-only-socket-burst ----------

type memoryOnlySocketBurst struct{}

func (memoryOnlySocketBurst) ID() string { return "memory-only-socket-burst" }

func (r memoryOnlySocketBurst) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func (memoryOnlySocketBurst) Evaluate(events []model.Event) []model.Finding {
	groups := noveltyGroups(events, model.EventNetworkConnection,
		func(e model.Event) string { return e.ProcessName },
		func(e model.Event) string {
			if key := strings.TrimSpace(e.Extra[noveltyKeyKey]); key != "" {
				return noveltyGroupKey(e, key)
			}
			return noveltyGroupKey(e, strings.ToLower(e.ProcessName)+"|burst")
		})
	var out []model.Finding
	for _, g := range groups {
		if len(g.events) < 2 || g.events[0].Extra[noveltyKindKey] != "socket_burst" {
			continue
		}
		e := g.events[0]
		desc := fmt.Sprintf("A burst of %d sockets from %q was present in memory at acquisition and none of the sockets had a matching network event in the imported disk evidence. "+
			"Being labelled memory-only means the burst was %s", len(g.events), truncate(g.name, 120), noveltyCaveat)
		out = append(out, newFinding(e.CaseID, "memory-only-socket-burst", "Socket burst seen only in memory", model.SeverityMedium, model.ConfidenceLow, desc, []string{"T1071"}, g.events))
	}
	return out
}

// ---------- memory-only-indicator ----------

type memoryOnlyIndicator struct{}

func (memoryOnlyIndicator) ID() string { return "memory-only-indicator" }

func (r memoryOnlyIndicator) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventStringIndicator}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func (memoryOnlyIndicator) Evaluate(events []model.Event) []model.Finding {
	groups := noveltyGroups(events, memoryEventStringIndicator,
		func(e model.Event) string { return e.Extra["indicator"] },
		func(e model.Event) string {
			return noveltyGroupKey(e, strings.ToLower(e.Extra["kind"])+"|"+strings.ToLower(e.Extra["indicator"]))
		})
	var out []model.Finding
	for _, g := range groups {
		e := g.events[0]
		kind := e.Extra["kind"]
		if kind == "" {
			kind = "string"
		}
		desc := fmt.Sprintf("A %s indicator, %q, was present in memory at acquisition and was not found in the text of the imported disk events. "+
			"Memory text does not show that the indicator was contacted or used. It was %s", truncate(kind, 40), truncate(g.name, 200), noveltyCaveat)
		out = append(out, newFinding(e.CaseID, "memory-only-indicator", "Indicator found only in memory", model.SeverityLow, model.ConfidenceLow, desc, nil, g.events))
	}
	return out
}

// Memory artifact event types the novelty rules read, as
// internal/parsers/volatility/artifacts.go declares them.
const (
	memoryEventScheduledTask = "memory_scheduled_task"
	memoryEventAmcache       = "memory_amcache"
)

// ---------- memory-only-scheduled-task ----------

type memoryOnlyScheduledTask struct{}

func (memoryOnlyScheduledTask) ID() string { return "memory-only-scheduled-task" }

func (memoryOnlyScheduledTask) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventScheduledTask}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func (memoryOnlyScheduledTask) Evaluate(events []model.Event) []model.Finding {
	name := func(e model.Event) string {
		return strings.TrimSpace(e.Extra["task_name"])
	}
	groups := noveltyGroups(events, memoryEventScheduledTask, name,
		func(e model.Event) string { return noveltyGroupKey(e, strings.ToLower(name(e))) })
	var out []model.Finding
	for _, g := range groups {
		e := g.events[0]
		action := strings.TrimSpace(e.FilePath)
		if action == "" {
			action = strings.TrimSpace(e.Extra["action"])
		}
		desc := fmt.Sprintf("The scheduled task \"%s\" (action \"%s\") was registered in memory at capture and no disk Task Scheduler record of a task with that name and action was found. "+
			"A task definition present in memory is a persistence lead; it does not show that the task ran or who registered it. It was %s",
			truncate(g.name, 200), truncate(action, 200), noveltyCaveat)
		out = append(out, newFinding(e.CaseID, "memory-only-scheduled-task", "Scheduled task found only in memory", model.SeverityMedium, model.ConfidenceLow, desc, nil, g.events))
	}
	return out
}

// ---------- memory-only-service ----------

type memoryOnlyService struct{}

func (memoryOnlyService) ID() string { return "memory-only-service" }

func (memoryOnlyService) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{model.EventMemoryService, memoryEventHiddenService},
		Artifacts: []string{model.ArtifactMemoryAnalysis},
	}
}

func (memoryOnlyService) Evaluate(events []model.Event) []model.Finding {
	name := func(e model.Event) string {
		return strings.TrimSpace(e.Extra["service_name"])
	}
	groups := noveltyGroupsIn(events, map[string]bool{
		model.EventMemoryService: true,
		memoryEventHiddenService: true,
	}, name, func(e model.Event) string { return noveltyGroupKey(e, strings.ToLower(name(e))) })
	var out []model.Finding
	for _, g := range groups {
		e := g.events[0]
		binary := strings.TrimSpace(e.FilePath)
		if binary == "" {
			binary = strings.TrimSpace(e.Extra["image_path"])
		}
		desc := fmt.Sprintf("The service \"%s\" (binary \"%s\") was present in memory at capture and no disk service record with that name and binary was found in the imported evidence (System 7045 or the SYSTEM Services key). "+
			"An absent disk record can mean the install log was not collected; it does not show that the service was hidden. It was %s",
			truncate(g.name, 120), truncate(binary, 200), noveltyCaveat)
		out = append(out, newFinding(e.CaseID, "memory-only-service", "Service found only in memory", model.SeverityMedium, model.ConfidenceLow, desc, nil, g.events))
	}
	return out
}

// ---------- memory-only-amcache ----------

type memoryOnlyAmcache struct{}

func (memoryOnlyAmcache) ID() string { return "memory-only-amcache" }

func (memoryOnlyAmcache) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventAmcache}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func noveltyFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func (memoryOnlyAmcache) Evaluate(events []model.Event) []model.Finding {
	name := func(e model.Event) string {
		return strings.TrimSpace(noveltyFirstNonEmpty(e.Extra["image_path"], e.FilePath, e.Extra["sha1"]))
	}
	groups := noveltyGroups(events, memoryEventAmcache, name,
		func(e model.Event) string { return noveltyGroupKey(e, strings.ToLower(name(e))) })
	var out []model.Finding
	for _, g := range groups {
		e := g.events[0]
		desc := fmt.Sprintf("An Amcache entry for \"%s\" was present in memory at capture and no disk Amcache entry with the same path or SHA-1 was found. "+
			"Amcache records that Windows catalogued a file, not that it ran, and an entry can outlive the file. It was %s",
			truncate(g.name, 200), noveltyCaveat)
		out = append(out, newFinding(e.CaseID, "memory-only-amcache", "Amcache entry found only in memory", model.SeverityLow, model.ConfidenceLow, desc, nil, g.events))
	}
	return out
}

// MemoryNoveltyFindings evaluates the novelty rules over events the
// caller has already labelled. It exists so the read-only endpoint can return
// the findings for the same computation that produced the labels, without
// pretending they are part of a stored analysis run.
func MemoryNoveltyFindings(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, rule := range []Rule{
		memoryOnlyProcess{}, memoryOnlyEVTXRecord{}, memoryOnlySocketBurst{}, memoryOnlyIndicator{},
		memoryOnlyScheduledTask{}, memoryOnlyService{}, memoryOnlyAmcache{},
	} {
		out = append(out, rule.Evaluate(events)...)
	}
	return out
}
