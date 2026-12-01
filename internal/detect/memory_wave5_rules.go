package detect

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// Memory Wave 5 (M17) FindEvil event type constant matching the shared
// ingestion/parser contract byte-for-byte. Kept local so internal/detect
// remains decoupled and compiles independently.
const (
	eventMemoryFindEvilHit = "memory_findevil_hit"
)

func memoryWave5Rules() []Rule {
	return []Rule{
		memoryFindEvilHighSignal{},
	}
}

// ---------- Rule: MemProcFS / Volatility FindEvil High-Signal Hit ----------

type memoryFindEvilHighSignal struct{}

func (memoryFindEvilHighSignal) ID() string { return "memory-findevil-high-signal" }

func (memoryFindEvilHighSignal) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryFindEvilHit}}
}

type findEvilClassification struct {
	severity      string
	confidence    string
	heuristicOnly bool // true only for RWX / PRIVATE_EXEC where JIT/browser allowlist applies
	summary       string
}

var findEvilClassifications = map[string]findEvilClassification{
	"PE_INJECT": {
		severity:   model.SeverityCritical,
		confidence: model.ConfidenceHigh,
		summary:    "injected PE image in private memory",
	},
	"PE_PATCHED": {
		severity:   model.SeverityCritical,
		confidence: model.ConfidenceHigh,
		summary:    "in-memory patched PE code section",
	},
	"PROC_HOLLOW": {
		severity:   model.SeverityCritical,
		confidence: model.ConfidenceHigh,
		summary:    "process hollowing indicator",
	},
	"YARA_HIT": {
		severity:   model.SeverityCritical,
		confidence: model.ConfidenceHigh,
		summary:    "FindEvil YARA signature match in memory",
	},
	"SLEEPING_BEACON": {
		severity:   model.SeverityCritical,
		confidence: model.ConfidenceHigh,
		summary:    "sleep-obfuscated C2 beacon indicator",
	},
	"DRIVER_UNLINKED": {
		severity:   model.SeverityCritical,
		confidence: model.ConfidenceHigh,
		summary:    "unlinked kernel driver in memory",
	},
	"NO_LINK_DLL": {
		severity:   model.SeverityCritical,
		confidence: model.ConfidenceHigh,
		summary:    "unlinked DLL hidden from PEB loader lists",
	},
	"KERNEL_PATCH": {
		severity:   model.SeverityCritical,
		confidence: model.ConfidenceHigh,
		summary:    "in-memory kernel code patch",
	},
	"THREAD_UNBACKED": {
		severity:   model.SeverityHigh,
		confidence: model.ConfidenceHigh,
		summary:    "thread executing from unbacked memory",
	},
	"PE_HDR_MOD": {
		severity:   model.SeverityHigh,
		confidence: model.ConfidenceHigh,
		summary:    "modified or erased in-memory PE header",
	},
	"UNBACKED_EXEC": {
		severity:   model.SeverityHigh,
		confidence: model.ConfidenceMedium,
		summary:    "unbacked executable memory region",
	},
	"RWX": {
		severity:      model.SeverityHigh,
		confidence:    model.ConfidenceMedium,
		heuristicOnly: true,
		summary:       "read-write-execute (RWX) memory page",
	},
	"PRIVATE_EXEC": {
		severity:      model.SeverityHigh,
		confidence:    model.ConfidenceMedium,
		heuristicOnly: true,
		summary:       "private executable memory page",
	},
}

// findEvilJITBrowserAllowlist suppresses heuristic RWX and PRIVATE_EXEC hits
// on enterprise browsers and JIT runtimes only. High-fidelity signals such as
// PE_INJECT, PE_PATCHED, PROC_HOLLOW, YARA_HIT, and SLEEPING_BEACON are never
// suppressed by this allowlist.
var findEvilJITBrowserAllowlist = map[string]bool{
	"chrome.exe":   true,
	"msedge.exe":   true,
	"firefox.exe":  true,
	"code.exe":     true,
	"teams.exe":    true,
	"java.exe":     true,
	"javaw.exe":    true,
	"node.exe":     true,
	"dotnet.exe":   true,
	"w3wp.exe":     true,
	"sqlservr.exe": true,
}

func (r memoryFindEvilHighSignal) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID       string
		host         string
		pid          int64
		findEvilType string
	}
	type group struct {
		cls       findEvilClassification
		addresses map[string]bool
		rules     map[string]bool
		details   map[string]bool
		sources   map[string]bool
		events    []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryFindEvilHit {
			continue
		}
		feType := strings.ToUpper(strings.TrimSpace(e.Extra["findevil_type"]))
		cls, ok := findEvilClassifications[feType]
		if !ok {
			continue
		}

		procBase := wave2ProcessBase(e)
		if cls.heuristicOnly && findEvilJITBrowserAllowlist[procBase] {
			continue
		}

		pid, _ := wave2EventPID(e)
		k := key{
			caseID:       e.CaseID,
			host:         wave3HostKey(e),
			pid:          pid,
			findEvilType: feType,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				cls:       cls,
				addresses: map[string]bool{},
				rules:     map[string]bool{},
				details:   map[string]bool{},
				sources:   map[string]bool{},
			}
			groups[k] = g
			keys = append(keys, k)
		}

		if addr := strings.TrimSpace(e.Extra["address"]); addr != "" && len(g.addresses) < 8 {
			span := addr
			if end := strings.TrimSpace(e.Extra["end_address"]); end != "" && end != addr {
				span += "-" + end
			}
			g.addresses[truncate(cmdsem.Redact(span), 64)] = true
		}
		if ruleName := strings.TrimSpace(e.Extra["rule_name"]); ruleName != "" && len(g.rules) < 8 {
			g.rules[truncate(cmdsem.Redact(ruleName), 80)] = true
		}
		if d := strings.TrimSpace(e.Extra["description"]); d != "" && len(g.details) < 4 {
			g.details[truncate(cmdsem.Redact(d), 160)] = true
		}
		if src := strings.TrimSpace(e.Extra["memory_source"]); src != "" && len(g.sources) < 4 {
			g.sources[truncate(cmdsem.Redact(src), 64)] = true
		}
		g.events = append(g.events, e)
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.pid != b.pid {
			return a.pid < b.pid
		}
		return a.findEvilType < b.findEvilType
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave3Events(g.events)
		first := g.events[0]

		procDisp := truncate(cmdsem.Redact(orDash(wave2ProcessDisplay(first))), 100)
		title := fmt.Sprintf("Memory FindEvil %s detected in %s (PID %d)", k.findEvilType, procDisp, k.pid)
		if len(g.events) > 1 {
			title = fmt.Sprintf("Memory FindEvil %s detected in %s (PID %d, %d hit(s))", k.findEvilType, procDisp, k.pid, len(g.events))
		}

		desc := fmt.Sprintf(
			"FindEvil memory triage on host %s (captured %s) reported %d %s hit(s) (%s) in process %s (PID %d).",
			orDash(first.Host), fmtTime(first.Timestamp), len(g.events), k.findEvilType, g.cls.summary, procDisp, k.pid)

		if len(g.addresses) > 0 {
			desc += fmt.Sprintf(" Address range(s): %s.", strings.Join(sortedMapKeys(g.addresses), ", "))
		}
		if len(g.rules) > 0 {
			desc += fmt.Sprintf(" Matched rule(s): %s.", strings.Join(sortedMapKeys(g.rules), ", "))
		}
		if len(g.details) > 0 {
			desc += fmt.Sprintf(" Detail(s): %s.", strings.Join(sortedMapKeys(g.details), "; "))
		}
		if len(g.sources) > 0 {
			desc += fmt.Sprintf(" Memory source(s): %s.", strings.Join(sortedMapKeys(g.sources), ", "))
		}
		desc += " FindEvil memory hits identify reflective PE injection, process hollowing, sleeping beacons, unlinked modules, or executable memory anomalies (T1055, T1055.012, T1620)."

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			g.cls.severity, g.cls.confidence, desc,
			[]string{"T1055", "T1055.012", "T1620"}, capEvents(g.events)))
	}
	return out
}
