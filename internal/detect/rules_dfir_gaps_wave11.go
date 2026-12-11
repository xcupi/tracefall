package detect

// Wave 11C Track 11C detection rules: memory-resident COM hijacking.
//
// A COM hijack is persistence that lives in a registry key: the CLSID of a
// shell or COM component is re-pointed at `shell\open\command` that runs
// something else. The Recycle Bin is the classic target because it is on the
// desktop of every host and its stock handler is an innocuous shell32 call,
// so replacing the handler is quiet and survives reboots without a file in a
// startup folder.
//
// The scanner (internal/memscan) reports each CLSID shell key it finds in the
// image, together with a separate statement of whether the bytes beside that
// record look like a download or an execution. This rule is the only place
// that decides whether the pair is worth a finding: the key alone never is,
// because every Windows install carries hundreds of CLSID keys and the
// Recycle Bin's own handler is a legitimate command.

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/model"
)

// memoryEventCOMHijack is emitted by internal/memscan for one CLSID shell
// key record. The string is a cross-package contract with that scanner.
const memoryEventCOMHijack = "memory_com_hijack"

// memoryCOMHijackSignals are the execution statements the scanner can record
// beside a CLSID shell key. They are listed in a fixed order so the finding
// text is stable across runs whatever order the event names them.
var memoryCOMHijackSignals = []string{"download_command", "powershell_execution", "cmd_execution", "staging_path"}

// memoryCOMHijackLineMarkers are the markers that make a *command fragment*
// labelled with a CLSID suspicious on its own. The fragment path exists for a
// key whose record could not be completed inside one window; without a marker
// in the line itself there is no evidence of download or execution, and the
// rule stays quiet rather than promoting a bare CommandLine.
var memoryCOMHijackLineMarkers = []string{
	"downloadstring", "downloadfile", "downloaddata", "net.webclient",
	"invoke-webrequest", "start-bitstransfer", "certutil", "-urlcache",
	"bitsadmin", "/transfer", "\\temp\\", "\\public\\", "\\appdata\\",
	"\\programdata\\", "/tmp/",
}

type memoryCOMHijackPersistenceRule struct{}

func (memoryCOMHijackPersistenceRule) ID() string { return "memory-com-hijack-persistence" }

func (r memoryCOMHijackPersistenceRule) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{memoryEventCOMHijack, memoryEventCommandFragment},
		Artifacts: []string{model.ArtifactMemoryAnalysis},
	}
}

// comHijackGroup is one CLSID on one host. The same hijacked key is often
// present several times in a memory image (the hive page plus the registry
// cache), so the events are merged instead of reported once per copy.
type comHijackGroup struct {
	clsid     string
	component string
	keyPath   string
	signals   []string
	samples   []string
	events    []model.Event
}

func (g *comHijackGroup) addSignal(s string) {
	for _, have := range g.signals {
		if have == s {
			return
		}
	}
	g.signals = append(g.signals, s)
}

func (g *comHijackGroup) addSample(s string) {
	s = strings.TrimSpace(s)
	if s == "" || len(g.samples) >= 2 {
		return
	}
	s = truncate(s, 200)
	for _, have := range g.samples {
		if have == s {
			return
		}
	}
	g.samples = append(g.samples, s)
}

// memoryCOMHijackSignalsIn parses the scanner's evidence list and keeps only
// the statements this rule acts on, in a fixed order.
func memoryCOMHijackSignalsIn(raw string) []string {
	if raw == "" {
		return nil
	}
	have := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		have[strings.ToLower(strings.TrimSpace(part))] = true
	}
	var out []string
	for _, want := range memoryCOMHijackSignals {
		if have[want] {
			out = append(out, want)
		}
	}
	return out
}

// memoryCOMHijackLineSuspicious reports whether a command line, found beside
// a CLSID shell key, itself names a download, a staging path, or cmd /c.
func memoryCOMHijackLineSuspicious(line string) (string, bool) {
	l := strings.ToLower(line)
	for _, marker := range memoryCOMHijackLineMarkers {
		if strings.Contains(l, marker) {
			return "download_or_staging_command", true
		}
	}
	if strings.Contains(l, "cmd") && strings.Contains(l, "/c") {
		return "cmd_execution", true
	}
	return "", false
}

func (r memoryCOMHijackPersistenceRule) Evaluate(events []model.Event) []model.Finding {
	groups := map[string]*comHijackGroup{}
	get := func(e model.Event, clsid string) *comHijackGroup {
		key := strings.Join([]string{e.CollectionID, strings.ToUpper(e.Host), clsid}, "\x00")
		g := groups[key]
		if g == nil {
			g = &comHijackGroup{clsid: clsid}
			groups[key] = g
		}
		return g
	}

	// Pass 1: the scanner's own records. A record whose neighbouring bytes did
	// not look like a download or an execution is not a hijack lead.
	for _, e := range events {
		if e.EventType != memoryEventCOMHijack || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		clsid := strings.ToUpper(strings.TrimSpace(e.Extra["com_clsid"]))
		if clsid == "" {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(e.Extra["com_suspicious"]), "true") {
			continue
		}
		signals := memoryCOMHijackSignalsIn(e.Extra["com_execution_evidence"])
		if len(signals) == 0 {
			continue
		}
		g := get(e, clsid)
		if c := strings.TrimSpace(e.Extra["com_component"]); c != "" && g.component == "" {
			g.component = c
		}
		if p := strings.TrimSpace(e.RegistryPath); p != "" {
			if g.keyPath == "" || len(p) < len(g.keyPath) {
				g.keyPath = p
			}
		}
		for _, s := range signals {
			g.addSignal(s)
		}
		g.events = append(g.events, e)
	}

	// Pass 2: command fragments the scanner labelled with a CLSID. They
	// corroborate a record, and they carry the finding on their own only when
	// the line names a download, a staging path or cmd /c -- a bare curl or
	// wscript line proves a command, not a hijack.
	for _, e := range events {
		if e.EventType != memoryEventCommandFragment || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		clsid := strings.ToUpper(strings.TrimSpace(e.Extra["com_clsid"]))
		if clsid == "" {
			continue
		}
		g := get(e, clsid)
		if c := strings.TrimSpace(e.Extra["com_component"]); c != "" && g.component == "" {
			g.component = c
		}
		g.addSample(e.CommandLine)
		triggered := len(g.events) > 0
		if signal, ok := memoryCOMHijackLineSuspicious(e.CommandLine); ok && !triggered {
			g.addSignal(signal)
			triggered = true
		}
		if triggered {
			g.events = append(g.events, e)
		}
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var findings []model.Finding
	for _, k := range keys {
		g := groups[k]
		if len(g.events) == 0 || len(g.signals) == 0 {
			continue
		}
		sort.Slice(g.events, func(i, j int) bool { return g.events[i].ID < g.events[j].ID })
		sort.Strings(g.signals)
		sort.Strings(g.samples)

		label := g.clsid
		if g.component != "" {
			label = fmt.Sprintf("%s (%s)", g.component, g.clsid)
		}
		desc := fmt.Sprintf("A COM CLSID shell key for %s was present in memory at acquisition, together with a command that would download or execute through it.", label)
		if g.keyPath != "" {
			desc += fmt.Sprintf(" The key path recorded was %s.", truncate(g.keyPath, 260))
		}
		desc += fmt.Sprintf(" The scanner's evidence beside that record: %s.", strings.Join(g.signals, ", "))
		if len(g.samples) > 0 {
			quoted := make([]string, 0, len(g.samples))
			for _, s := range g.samples {
				quoted = append(quoted, fmt.Sprintf("%q", s))
			}
			desc += fmt.Sprintf(" Command text recovered beside the key: %s.", strings.Join(quoted, "; "))
		}
		desc += " A CLSID shell key is not self-evidently malicious: every Windows install carries hundreds of them, and the Recycle Bin's own handler is a legitimate system command. The lead is the pair -- a shell component's handler re-pointed at a download or an execution -- and the pair is what an investigator should review in the image."
		if off := memoryFirstPhysicalOffset(g.events); off != "" {
			desc += fmt.Sprintf(" First recorded at physical offset %s in the image.", off)
		}
		desc += " " + memoryPresenceCaveat

		confidence := model.ConfidenceMedium
		if g.component != "" && len(g.signals) >= 2 {
			confidence = model.ConfidenceHigh
		}
		findings = append(findings, newFinding(
			g.events[0].CaseID,
			r.ID(),
			fmt.Sprintf("COM CLSID shell hijack indicator in memory: %s", truncate(label, 160)),
			model.SeverityHigh,
			confidence,
			desc,
			[]string{"T1546.015"},
			g.events,
		))
	}
	return findings
}

// dfirGapWave11Rules returns the Wave 11 detection rules.
func dfirGapWave11Rules() []Rule {
	return []Rule{
		memoryCOMHijackPersistenceRule{},
	}
}
