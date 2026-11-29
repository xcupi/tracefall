package detect

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/model"
)

// Memory artifact rules: process hiding, injection, module hiding, hidden
// services, drivers without modules, risky privileges and DLLs from unusual
// paths. They read the events internal/parsers/volatility produces from the
// high-value plugins; the type strings are literals here, pinned by tests in
// both packages, and every finding states that a memory image records state
// at acquisition, not an execution.
const (
	memoryEventPsXView        = "memory_psxview"
	memoryEventHollowing      = "memory_process_hollowing_signal"
	memoryEventGhosting       = "memory_process_ghosting_signal"
	memoryEventMasquerade     = "memory_process_masquerade_signal"
	memoryEventUnlinkedModule = "memory_unlinked_module"
	memoryEventHiddenService  = "memory_hidden_service"
	memoryEventDriverNoModule = "memory_driver_without_module"
	memoryEventPrivilege      = "memory_privilege"
	memoryEventDLL            = "memory_dll"
)

// memoryArtifactKey groups the observations of one acquisition.
func memoryArtifactKey(e model.Event) string {
	return strings.Join([]string{e.CollectionID, strings.ToUpper(e.Host)}, "\x00")
}

func memoryProcessName(e model.Event) string {
	name := strings.TrimSpace(e.ProcessName)
	name = strings.ReplaceAll(name, `\`, "/")
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	return strings.ToLower(name)
}

// memoryBenignAgent names the processes whose memory layout routinely looks
// like the thing each rule looks for. The list is deliberately short and its
// reasons are stated: Defender's MsMpEng, CrowdStrike's Falcon processes and
// Azure Arc's gc_* agents are the common false positives from these plugins.
// A rootkit hiding in one of them would be missed, which is the price of not
// drowning the analysis in known noise; the events themselves stay on the
// timeline, only the finding is suppressed.
func memoryBenignAgent(name string) bool {
	n := memoryProcessName(model.Event{ProcessName: name})
	switch n {
	case "msmpeng.exe", "csfalconservice.exe", "csfalconcontainer.exe", "csfalcongateway.exe":
		return true
	}
	if strings.HasPrefix(n, "gc_") || strings.Contains(n, "azurearc") {
		return true
	}
	return false
}

// memorySystemProcess reports the kernel's own processes, whose tokens hold
// most privileges by construction.
func memorySystemProcess(e model.Event) bool {
	if e.PID <= 4 {
		return true
	}
	switch memoryProcessName(e) {
	case "system", "registry", "idle", "memory compression", "memcompression", "secure system":
		return true
	}
	return false
}

// ---------- hidden process (psxview) ----------

type memoryHiddenProcessPsXView struct{}

func (memoryHiddenProcessPsXView) ID() string { return "memory-hidden-process-psxview" }

func (r memoryHiddenProcessPsXView) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{memoryEventPsXView, model.EventProcessCreate},
		Artifacts: []string{model.ArtifactMemoryAnalysis},
	}
}

func (r memoryHiddenProcessPsXView) Evaluate(events []model.Event) []model.Finding {
	// A pslist that returned no storable row is not an empty process list.
	// The parser's B3 defect showed this on the real image: pslist "ok" with
	// two unusable rows must never make every pool-scan process look hidden.
	readable := map[string]bool{}
	for _, e := range events {
		if e.EventType == model.EventProcessCreate && e.ArtifactType == model.ArtifactMemoryAnalysis &&
			strings.Contains(e.Extra["memory_source"], "pslist") {
			readable[memoryArtifactKey(e)] = true
		}
	}
	var out []model.Finding
	for _, e := range events {
		if e.EventType != memoryEventPsXView || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		if !readable[memoryArtifactKey(e)] {
			continue
		}
		if e.Extra["pslist"] != "false" || e.Extra["psscan"] != "true" {
			continue
		}
		if e.Extra["exit_time"] != "" {
			// The kernel recorded an exit: the process is dead, not hidden.
			continue
		}
		desc := fmt.Sprintf("Process %s (PID %d) was found by the pool scan but not in the active process list, which psxview could read for this image. "+
			"No exit time was recorded for it. This is a review lead: a process that exited while its object was being torn down can look the same, and hiding is inferred from the discrepancy, not observed. "+
			"The row describes the snapshot, not when the process started or what it did.", truncate(e.ProcessName, 120), e.PID)
		out = append(out, newFinding(e.CaseID, r.ID(), fmt.Sprintf("Process absent from the active list in memory: %s (PID %d)", truncate(e.ProcessName, 120), e.PID),
			model.SeverityHigh, model.ConfidenceMedium, desc, []string{"T1014"}, []model.Event{e}))
	}
	return out
}

// ---------- injection: hollowing, ghosting, masquerade ----------

type memoryInjectionSignals struct{}

func (memoryInjectionSignals) ID() string { return "memory-process-injection-signal" }

func (r memoryInjectionSignals) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{memoryEventHollowing, memoryEventGhosting, memoryEventMasquerade},
		Artifacts: []string{model.ArtifactMemoryAnalysis},
	}
}

type injectionGroup struct {
	name   string
	events []model.Event
	kinds  map[string]bool
}

func (r memoryInjectionSignals) Evaluate(events []model.Event) []model.Finding {
	groups := map[string]*injectionGroup{}
	for _, e := range events {
		if e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		kind := ""
		switch e.EventType {
		case memoryEventHollowing:
			if strings.TrimSpace(e.Extra["notes"]) != "" {
				kind = "a hollowing note"
			}
		case memoryEventGhosting:
			if e.Extra["delete_pending"] == "1" || e.Extra["delete_on_close"] == "1" || e.Extra["file_object"] == "0x0" {
				kind = "a deleted or delete-pending image"
			}
		case memoryEventMasquerade:
			if e.Extra["image_path_spoofed"] == "true" || e.Extra["command_line_spoofed"] == "true" || e.Extra["name_mismatch"] == "true" {
				kind = "a PEB path or command line that does not match the kernel's record"
			}
		}
		if kind == "" {
			continue
		}
		key := memoryArtifactKey(e) + "\x00" + fmt.Sprint(e.PID)
		g := groups[key]
		if g == nil {
			g = &injectionGroup{name: e.ProcessName, kinds: map[string]bool{}}
			groups[key] = g
		}
		g.events = append(g.events, e)
		g.kinds[kind] = true
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.events, func(i, j int) bool { return g.events[i].ID < g.events[j].ID })
		var kinds []string
		for kind := range g.kinds {
			kinds = append(kinds, kind)
		}
		sort.Strings(kinds)
		severity, confidence := model.SeverityMedium, model.ConfidenceLow
		lead := "Two independent plugin checks agree"
		if len(kinds) > 1 {
			severity, confidence = model.SeverityHigh, model.ConfidenceMedium
		} else {
			lead = "One plugin check reports"
		}
		e := g.events[0]
		desc := fmt.Sprintf("Process %s (PID %d) was observed in memory with %s. %s. "+
			"Hollowing, ghosting and PEB manipulation are techniques malware uses, and packers, protectors and some security products produce the same memory layout. "+
			"The finding describes the snapshot; it does not show that code was injected, that anything ran, or who caused it.",
			truncate(g.name, 120), e.PID, strings.Join(kinds, " and "), lead)
		out = append(out, newFinding(e.CaseID, r.ID(), fmt.Sprintf("Process injection indicators in memory: %s (PID %d)", truncate(g.name, 120), e.PID),
			severity, confidence, desc, []string{"T1055", "T1055.012"}, g.events))
	}
	return out
}

// ---------- unlinked or unbacked module ----------

type memoryUnlinkedModule struct{}

func (memoryUnlinkedModule) ID() string { return "memory-unlinked-module" }

func (r memoryUnlinkedModule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventUnlinkedModule}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func (r memoryUnlinkedModule) Evaluate(events []model.Event) []model.Finding {
	groups := map[string]*injectionGroup{}
	for _, e := range events {
		if e.EventType != memoryEventUnlinkedModule || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		if memoryBenignAgent(e.ProcessName) {
			continue
		}
		if e.Extra["unlinked"] != "true" && e.Extra["file_backed"] != "false" {
			continue
		}
		key := memoryArtifactKey(e) + "\x00" + fmt.Sprint(e.PID)
		g := groups[key]
		if g == nil {
			g = &injectionGroup{name: e.ProcessName}
			groups[key] = g
		}
		g.events = append(g.events, e)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.events, func(i, j int) bool { return g.events[i].ID < g.events[j].ID })
		paths := []string{}
		severity := model.SeverityMedium
		for _, e := range g.events {
			path := truncate(e.FilePath, 200)
			if path == "" {
				path = "(no file behind the module)"
			}
			paths = append(paths, path)
			if memoryUnusualPathKind(e.FilePath) == "user" || memoryUnusualPathKind(e.FilePath) == "temp" || memoryUnusualPathKind(e.FilePath) == "programdata" {
				severity = model.SeverityHigh
			}
		}
		if len(paths) > 5 {
			paths = paths[:5]
		}
		e := g.events[0]
		desc := fmt.Sprintf("Process %s (PID %d) had %d MZ module(s) present in memory but absent from the loader's load or initialisation list, or with no file backing them: %s. "+
			"A protector or packer can unlink a module legitimately. The observation is of the snapshot; it does not prove a rootkit or that the module's code ran.",
			truncate(g.name, 120), e.PID, len(g.events), strings.Join(paths, ", "))
		out = append(out, newFinding(e.CaseID, r.ID(), fmt.Sprintf("Unlinked module in memory: %s (PID %d)", truncate(g.name, 120), e.PID),
			severity, model.ConfidenceMedium, desc, []string{"T1014", "T1574.002"}, g.events))
	}
	return out
}

// ---------- hidden service (svcdiff) ----------

const (
	// memoryHiddenServicePagedOutThreshold is the per-snapshot unmatched
	// service count at which svcdiff output indicates services.exe's linked
	// list was paged out or unreadable during acquisition rather than
	// dozens of individually hidden services.
	memoryHiddenServicePagedOutThreshold = 40
	memoryHiddenServiceSampleLimit       = 5
)

type memoryHiddenService struct{}

func (memoryHiddenService) ID() string { return "memory-hidden-service" }

func (r memoryHiddenService) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventHiddenService}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func memoryHiddenServiceScopeKey(e model.Event) string {
	scope := strings.TrimSpace(e.CollectionID)
	if scope == "" {
		scope = strings.ToUpper(strings.TrimSpace(e.Host))
	}
	return e.CaseID + "\x00" + scope
}

func (r memoryHiddenService) Evaluate(events []model.Event) []model.Finding {
	groups := map[string][]model.Event{}
	var order []string
	for _, e := range events {
		if e.EventType != memoryEventHiddenService || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		if e.Extra["hidden_from_service_list"] != "true" || strings.TrimSpace(e.Extra["service_name"]) == "" {
			continue
		}
		key := memoryHiddenServiceScopeKey(e)
		if _, exists := groups[key]; !exists {
			order = append(order, key)
		}
		groups[key] = append(groups[key], e)
	}
	sort.Strings(order)

	var out []model.Finding
	for _, key := range order {
		g := groups[key]
		if len(g) < memoryHiddenServicePagedOutThreshold {
			for _, e := range g {
				desc := fmt.Sprintf("Service %q (%s, %s) was found by scanning pool memory but not by walking the service list. "+
					"That is how a hidden service appears, and also how a service being created or deleted during acquisition can look. "+
					"The row is the service record at capture; it does not show when the service was installed or that it ran.",
					truncate(e.Extra["service_name"], 120), truncate(e.Extra["state"], 64), truncate(e.Extra["start_type"], 64))
				out = append(out, newFinding(e.CaseID, r.ID(), fmt.Sprintf("Service found only by pool scan in memory: %s", truncate(e.Extra["service_name"], 120)),
					model.SeverityHigh, model.ConfidenceMedium, desc, []string{"T1014", "T1543.003"}, []model.Event{e}))
			}
			continue
		}

		sort.Slice(g, func(i, j int) bool {
			if g[i].ID != g[j].ID {
				return g[i].ID < g[j].ID
			}
			return g[i].Extra["service_name"] < g[j].Extra["service_name"]
		})
		sample := g
		if len(sample) > memoryHiddenServiceSampleLimit {
			sample = sample[:memoryHiddenServiceSampleLimit]
		}
		names := make([]string, 0, len(sample))
		for _, e := range sample {
			names = append(names, truncate(e.Extra["service_name"], 120))
		}
		first := sample[0]
		title := fmt.Sprintf("Service list walk incomplete in memory snapshot (%d pool-scanned services unmatched)", len(g))
		desc := fmt.Sprintf(
			"Pool scanning recovered %d service records that were absent from the service list walk in this memory snapshot (sample: %s). "+
				"When %d or more services are unmatched at once, services.exe's linked service list was likely paged out or unreadable during memory acquisition rather than indicating hundreds of individually hidden services. "+
				"Per-service high-severity alerts were suppressed for this snapshot to prevent false-positive flooding; verify services.exe residency or corroborate individual service records against disk artifacts. "+
				"The rows describe memory state at capture and do not show when services were installed or whether they ran.",
			len(g), strings.Join(names, ", "), memoryHiddenServicePagedOutThreshold)
		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityLow, model.ConfidenceLow, desc, []string{"T1014", "T1543.003"}, sample))
	}
	return out
}

// ---------- driver with no module ----------

type memoryDriverWithoutModule struct{}

func (memoryDriverWithoutModule) ID() string { return "memory-driver-without-module" }

func (r memoryDriverWithoutModule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventDriverNoModule}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func (r memoryDriverWithoutModule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range events {
		if e.EventType != memoryEventDriverNoModule || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		if e.Extra["known_exception"] == "true" {
			continue
		}
		name := strings.TrimSpace(e.Extra["driver_name"])
		if name == "" {
			name = strings.TrimSpace(e.Extra["alternative_name"])
		}
		if name == "" {
			continue
		}
		desc := fmt.Sprintf("Driver %q is registered, but its start address does not fall inside any module the kernel lists. "+
			"A rootkit can hide a driver's module this way; a driver whose code was paged out or smeared at capture produces the same result. "+
			"The row describes the snapshot and does not prove the driver's code ran.", truncate(name, 120))
		out = append(out, newFinding(e.CaseID, r.ID(), fmt.Sprintf("Driver without a listed module in memory: %s", truncate(name, 120)),
			model.SeverityHigh, model.ConfidenceMedium, desc, []string{"T1014", "T1543.001"}, []model.Event{e}))
	}
	return out
}

// ---------- risky enabled privilege ----------

type memoryRiskyPrivilege struct{}

func (memoryRiskyPrivilege) ID() string { return "memory-risky-privilege" }

func (r memoryRiskyPrivilege) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventPrivilege}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

var memoryRiskyPrivilegeNames = map[string]bool{
	"SeDebugPrivilege":              true,
	"SeImpersonatePrivilege":        true,
	"SeLoadDriverPrivilege":         true,
	"SeTcbPrivilege":                true,
	"SeBackupPrivilege":             true,
	"SeRestorePrivilege":            true,
	"SeTakeOwnershipPrivilege":      true,
	"SeCreateTokenPrivilege":        true,
	"SeAssignPrimaryTokenPrivilege": true,
}

func (r memoryRiskyPrivilege) Evaluate(events []model.Event) []model.Finding {
	groups := map[string]*injectionGroup{}
	for _, e := range events {
		if e.EventType != memoryEventPrivilege || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		if memorySystemProcess(e) || !memoryRiskyPrivilegeNames[e.Extra["privilege"]] {
			continue
		}
		if !attributeEnabled(e.Extra["attributes"]) {
			continue
		}
		key := memoryArtifactKey(e) + "\x00" + fmt.Sprint(e.PID)
		g := groups[key]
		if g == nil {
			g = &injectionGroup{name: e.ProcessName}
			groups[key] = g
		}
		g.events = append(g.events, e)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.events, func(i, j int) bool { return g.events[i].ID < g.events[j].ID })
		var names []string
		for _, e := range g.events {
			names = append(names, e.Extra["privilege"])
		}
		e := g.events[0]
		desc := fmt.Sprintf("Process %s (PID %d) held %s enabled in its token at capture. "+
			"Services, backup software and installers hold these privileges legitimately; the privilege is a capability the process had, not evidence that it used it.",
			truncate(g.name, 120), e.PID, strings.Join(names, ", "))
		out = append(out, newFinding(e.CaseID, r.ID(), fmt.Sprintf("Risky privilege enabled in memory: %s (PID %d)", truncate(g.name, 120), e.PID),
			model.SeverityMedium, model.ConfidenceLow, desc, []string{"T1134"}, g.events))
	}
	return out
}

// ---------- DLL from an unusual path ----------

type memoryUnusualDLLPath struct{}

func (memoryUnusualDLLPath) ID() string { return "memory-unusual-dll-path" }

func (r memoryUnusualDLLPath) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventDLL}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

// memoryUnusualPathKind mirrors the parser's explicit path rule. It is
// repeated rather than imported so the rule still gates an event that was
// hand-built or produced by an older parser.
func memoryUnusualPathKind(raw string) string {
	p := strings.TrimSpace(strings.Trim(raw, `"`))
	if p == "" || strings.HasPrefix(p, "<") {
		return ""
	}
	n := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	n = strings.TrimPrefix(n, `\??\`)
	n = strings.ReplaceAll(n, `%systemroot%`, `c:\windows`)
	n = strings.ReplaceAll(n, `\systemroot\`, `c:\windows\`)
	switch {
	case strings.Contains(n, `\temp\`):
		return "temp"
	case strings.Contains(n, `\users\`):
		return "user"
	case strings.Contains(n, `\programdata\`):
		return "programdata"
	case strings.HasPrefix(n, `c:\windows\system32\`), strings.HasPrefix(n, `c:\windows\syswow64\`),
		strings.HasPrefix(n, `c:\windows\winsxs\`), strings.HasPrefix(n, `c:\windows\microsoft.net\`),
		strings.HasPrefix(n, `c:\windows\assembly\`), strings.HasPrefix(n, `c:\program files\`),
		strings.HasPrefix(n, `c:\program files (x86)\`):
		return "system"
	}
	return "outside-system"
}

func (r memoryUnusualDLLPath) Evaluate(events []model.Event) []model.Finding {
	groups := map[string]*injectionGroup{}
	for _, e := range events {
		if e.EventType != memoryEventDLL || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		if memoryBenignAgent(e.ProcessName) {
			continue
		}
		if kind := memoryUnusualPathKind(e.FilePath); kind == "" || kind == "system" {
			continue
		}
		key := memoryArtifactKey(e) + "\x00" + fmt.Sprint(e.PID)
		g := groups[key]
		if g == nil {
			g = &injectionGroup{name: e.ProcessName}
			groups[key] = g
		}
		g.events = append(g.events, e)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.events, func(i, j int) bool { return g.events[i].ID < g.events[j].ID })
		var paths []string
		severity := model.SeverityLow
		for _, e := range g.events {
			paths = append(paths, truncate(e.FilePath, 200))
			if kind := memoryUnusualPathKind(e.FilePath); kind == "temp" || kind == "programdata" || kind == "user" {
				severity = model.SeverityMedium
			}
		}
		if len(paths) > 5 {
			paths = paths[:5]
		}
		e := g.events[0]
		desc := fmt.Sprintf("Process %s (PID %d) had %d DLL(s) loaded from a user-writable or outside-system path: %s. "+
			"Updaters, per-user installs and some security agents load DLLs from these locations; the loader list shows the DLL was mapped at capture, not that the file on disk was malicious.",
			truncate(g.name, 120), e.PID, len(g.events), strings.Join(paths, ", "))
		out = append(out, newFinding(e.CaseID, r.ID(), fmt.Sprintf("DLL loaded from an unusual path in memory: %s (PID %d)", truncate(g.name, 120), e.PID),
			severity, model.ConfidenceLow, desc, []string{"T1574.001", "T1574.002"}, g.events))
	}
	return out
}

// attributeEnabled is shared with the parser's contract: Volatility joins the
// attribute names with commas, and only an exact "Enabled" is a live privilege.
func attributeEnabled(attributes string) bool {
	for _, part := range strings.Split(attributes, ",") {
		if strings.EqualFold(strings.TrimSpace(part), "Enabled") {
			return true
		}
	}
	return false
}
