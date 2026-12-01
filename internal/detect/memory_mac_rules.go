package detect

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// Memory Wave 4 (M16 + FOR518) macOS memory event type constants matching the
// shared ingestion/parser contract. Kept local so internal/detect remains
// decoupled from parser packages.
const (
	eventMemoryMacKernelHook      = "memory_mac_kernel_hook"
	eventMemoryMacFilterHook      = "memory_mac_filter_hook"
	eventMemoryMacMalfind         = "memory_mac_malfind"
	eventMemoryMacKernelExtension = "memory_mac_kext"
	eventMemoryMacFileHandle      = "memory_mac_file_handle"
	eventMemoryMacEnvar           = "memory_mac_envvar"
)

func macMemoryRules() []Rule {
	return []Rule{
		macMemorySyscallOrTrapHook{},
		macMemoryKauthOrSocketFilterHook{},
		macMemoryRWXInjection{},
		macMemoryHiddenOrDeletedBinary{},
		macMemorySuspiciousEnv{},
		macMemoryCoreProcessBaseline{},
	}
}

func isStandardMacKernelModule(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "__kernel__", "mach_kernel", "kernel":
		return true
	}
	return false
}

// ---------- Rule 1: macOS Syscall / Mach Trap / Sysctl Hook ----------

type macMemorySyscallOrTrapHook struct{}

func (macMemorySyscallOrTrapHook) ID() string { return "mac-memory-syscall-or-trap-hook" }

func (macMemorySyscallOrTrapHook) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryMacKernelHook}}
}

func (r macMemorySyscallOrTrapHook) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID   string
		host     string
		hookKind string
		module   string
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryMacKernelHook {
			continue
		}
		hookKind := strings.ToLower(strings.TrimSpace(e.Extra["hook_kind"]))
		switch hookKind {
		case "", "syscall", "trap_table", "sysctl":
		default:
			continue
		}
		if hookKind == "" {
			hookKind = "kernel_hook"
		}
		mod := strings.TrimSpace(e.Extra["module"])
		if !isUnknownOrEmpty(mod) && isStandardMacKernelModule(mod) {
			continue
		}
		modKey := strings.ToLower(mod)
		if isUnknownOrEmpty(mod) {
			modKey = "(unknown)"
		}
		k := key{
			caseID:   e.CaseID,
			host:     wave4HostKey(e),
			hookKind: hookKind,
			module:   modKey,
		}
		if _, exists := groups[k]; !exists {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], e)
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.hookKind != b.hookKind {
			return a.hookKind < b.hookKind
		}
		return a.module < b.module
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortWave4Events(evs)
		first := evs[0]

		entries := map[string]bool{}
		for _, e := range evs {
			entry := fmt.Sprintf("%s[%s] addr=%s sym=%s",
				orDash(strings.TrimSpace(e.Extra["table_name"])),
				orDash(strings.TrimSpace(e.Extra["index"])),
				orDash(strings.TrimSpace(e.Extra["handler_addr"])),
				orDash(strings.TrimSpace(e.Extra["symbol"])))
			entries[cmdsem.Redact(entry)] = true
		}
		samples := sortedMapKeys(entries)
		if len(samples) > 8 {
			samples = samples[:8]
		}

		modDisplay := k.module
		if rawMod := strings.TrimSpace(first.Extra["module"]); rawMod != "" && !isUnknownOrEmpty(rawMod) {
			modDisplay = cmdsem.Redact(rawMod)
		}
		title := fmt.Sprintf("macOS %s kernel hook in memory: module %s (%d entry/entries)", k.hookKind, truncate(modDisplay, 85), len(evs))
		desc := fmt.Sprintf(
			"macOS memory analysis on host %s (captured %s) detected %d %s entry/entries pointing outside __kernel__/mach_kernel to %q: %s. "+
				"Redirecting BSD syscall tables, Mach trap tables, or sysctl handlers to unknown or third-party memory is a direct macOS kernel rootkit indicator (T1014).",
			orDash(first.Host), fmtTime(first.Timestamp), len(evs), k.hookKind, truncate(modDisplay, 120), strings.Join(samples, ", "))

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh, desc, []string{"T1014"}, capEvents(evs)))
	}
	return out
}

// ---------- Rule 2: macOS Kauth Listener / Socket Filter / Kernel Timer Hook ----------

type macMemoryKauthOrSocketFilterHook struct{}

func (macMemoryKauthOrSocketFilterHook) ID() string { return "mac-memory-kauth-or-socket-filter-hook" }

func (macMemoryKauthOrSocketFilterHook) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryMacFilterHook}}
}

var macFilterKextAllowlistPrefixes = []string{
	"com.apple.",
	"com.crowdstrike.",
	"com.sentinelone.",
	"com.vmware.carbonblack.",
	"com.objective-see.",
	"com.microsoft.wdav.",
	"com.sophos.",
	"com.jamf.",
}

func isAllowlistedMacFilterModule(rawMod string) bool {
	mod := strings.ToLower(strings.TrimSpace(rawMod))
	if isUnknownOrEmpty(mod) {
		return false
	}
	if isStandardMacKernelModule(mod) {
		return true
	}
	for _, p := range macFilterKextAllowlistPrefixes {
		if strings.HasPrefix(mod, p) {
			return true
		}
	}
	return false
}

func isExplicitUnknownSymbol(sym string) bool {
	switch strings.ToLower(strings.TrimSpace(sym)) {
	case "unknown", "<unknown>", "unbacked", "unmapped":
		return true
	}
	return false
}

func (r macMemoryKauthOrSocketFilterHook) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID     string
		host       string
		filterKind string
		module     string
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryMacFilterHook {
			continue
		}
		filterKind := strings.ToLower(strings.TrimSpace(e.Extra["filter_kind"]))
		switch filterKind {
		case "", "kauth_listener", "socket_filter", "kernel_timer":
		default:
			continue
		}
		if filterKind == "" {
			filterKind = "kernel_filter"
		}
		mod := strings.TrimSpace(e.Extra["module"])
		sym := strings.TrimSpace(e.Extra["symbol"])
		if !isUnknownOrEmpty(mod) && !isExplicitUnknownSymbol(sym) && isAllowlistedMacFilterModule(mod) {
			continue
		}
		modKey := strings.ToLower(mod)
		if isUnknownOrEmpty(mod) {
			modKey = "(unknown)"
		}
		k := key{
			caseID:     e.CaseID,
			host:       wave4HostKey(e),
			filterKind: filterKind,
			module:     modKey,
		}
		if _, exists := groups[k]; !exists {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], e)
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.filterKind != b.filterKind {
			return a.filterKind < b.filterKind
		}
		return a.module < b.module
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortWave4Events(evs)
		first := evs[0]

		entries := map[string]bool{}
		for _, e := range evs {
			entry := fmt.Sprintf("name=%s scope=%s addr=%s sym=%s",
				orDash(strings.TrimSpace(e.Extra["name"])),
				orDash(strings.TrimSpace(e.Extra["scope"])),
				orDash(strings.TrimSpace(e.Extra["address"])),
				orDash(strings.TrimSpace(e.Extra["symbol"])))
			entries[cmdsem.Redact(entry)] = true
		}
		samples := sortedMapKeys(entries)
		if len(samples) > 8 {
			samples = samples[:8]
		}

		modDisplay := k.module
		if rawMod := strings.TrimSpace(first.Extra["module"]); rawMod != "" && !isUnknownOrEmpty(rawMod) {
			modDisplay = cmdsem.Redact(rawMod)
		}
		title := fmt.Sprintf("Anomalous macOS %s hook in memory: module %s (%d hook(s))", k.filterKind, truncate(modDisplay, 85), len(evs))
		desc := fmt.Sprintf(
			"macOS memory analysis on host %s (captured %s) identified %d %s hook(s) resolving to unbacked or non-allowlisted module %q: %s. "+
				"Stock Apple kernel extensions and recognized enterprise EDR kexts are excluded; rogue kauth listeners, socket filters, and kernel timers enable covert kernel interception and security blinding (T1014, T1562.001).",
			orDash(first.Host), fmtTime(first.Timestamp), len(evs), k.filterKind, truncate(modDisplay, 120), strings.Join(samples, ", "))

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh, desc, []string{"T1014", "T1562.001"}, capEvents(evs)))
	}
	return out
}

// ---------- Rule 3: macOS RWX Memory Injection ----------

type macMemoryRWXInjection struct{}

func (macMemoryRWXInjection) ID() string { return "mac-memory-rwx-injection" }

func (macMemoryRWXInjection) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryMacMalfind}}
}

var macRWXProcessAllowlist = map[string]bool{
	"safari":                       true,
	"com.apple.webkit.webcontent":  true,
	"google chrome":                true,
	"google chrome helper":         true,
	"firefox":                      true,
	"electron":                     true,
	"code helper":                  true,
	"java":                         true,
	"node":                         true,
	"python":                       true,
	"python3":                      true,
	"dotnet":                       true,
	"lldb":                         true,
}

func isMacRWXAllowlistedProcess(procBase string) bool {
	if procBase == "" {
		return false
	}
	if macRWXProcessAllowlist[procBase] {
		return true
	}
	return strings.HasPrefix(procBase, "python3.") ||
		strings.HasPrefix(procBase, "google chrome helper") ||
		strings.HasPrefix(procBase, "code helper")
}

func (r macMemoryRWXInjection) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID string
		host   string
		pid    int64
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryMacMalfind {
			continue
		}
		if !isRWXProtection(e.Extra["protection"]) {
			continue
		}
		procBase := wave2ProcessBase(e)
		if isMacRWXAllowlistedProcess(procBase) {
			continue
		}
		pid, _ := wave2EventPID(e)
		k := key{
			caseID: e.CaseID,
			host:   wave4HostKey(e),
			pid:    pid,
		}
		if _, exists := groups[k]; !exists {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], e)
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.pid < b.pid
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortWave4Events(evs)
		first := evs[0]

		proc := truncate(cmdsem.Redact(orDash(wave2ProcessDisplay(first))), 100)
		regionSet := map[string]bool{}
		for _, e := range evs {
			rStr := fmt.Sprintf("%s-%s(%s)",
				orDash(strings.TrimSpace(e.Extra["start_vpn"])),
				orDash(strings.TrimSpace(e.Extra["end_vpn"])),
				orDash(strings.TrimSpace(e.Extra["protection"])))
			regionSet[cmdsem.Redact(rStr)] = true
		}
		regions := sortedMapKeys(regionSet)
		if len(regions) > 6 {
			regions = regions[:6]
		}

		title := fmt.Sprintf("macOS RWX memory injection candidate: %s (PID %d, %d region(s))", proc, k.pid, len(evs))
		desc := fmt.Sprintf(
			"Non-JIT macOS process %s (PID %d) on host %s (captured %s) contained %d read-write-execute (RWX) memory region(s): %s.",
			proc, k.pid, orDash(first.Host), fmtTime(first.Timestamp), len(evs), strings.Join(regions, ", "))
		if hx := strings.TrimSpace(first.Extra["hexdump"]); hx != "" {
			desc += fmt.Sprintf(" Hexdump excerpt: %q.", truncate(cmdsem.Redact(hx), 120))
		}
		desc += " RWX anonymous mappings outside known macOS browsers and JIT runtimes indicate potential Mach-O reflective loading or shellcode injection (T1055)."

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1055"}, capEvents(evs)))
	}
	return out
}

// ---------- Rule 4: macOS Hidden, Deleted, or Temp-Executable File Handle ----------

type macMemoryHiddenOrDeletedBinary struct{}

func (macMemoryHiddenOrDeletedBinary) ID() string { return "mac-memory-hidden-or-deleted-binary" }

func (macMemoryHiddenOrDeletedBinary) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryMacFileHandle}}
}

func (r macMemoryHiddenOrDeletedBinary) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID  string
		host    string
		pid     int64
		anomaly string
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryMacFileHandle {
			continue
		}
		anomaly := strings.ToLower(strings.TrimSpace(e.Extra["anomaly"]))
		switch anomaly {
		case "deleted_binary", "hidden_path", "hidden_dot_executable", "temp_executable":
		default:
			continue
		}
		pid, _ := wave2EventPID(e)
		k := key{
			caseID:  e.CaseID,
			host:    wave4HostKey(e),
			pid:     pid,
			anomaly: anomaly,
		}
		if _, exists := groups[k]; !exists {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], e)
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
		return a.anomaly < b.anomaly
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortWave4Events(evs)
		first := evs[0]

		proc := truncate(cmdsem.Redact(orDash(wave2ProcessDisplay(first))), 100)
		pathSet := map[string]bool{}
		for _, e := range evs {
			p := strings.TrimSpace(firstNonEmptyStr(e.Extra["path"], e.FilePath))
			if p == "" {
				p = "(unknown path)"
			}
			entry := cmdsem.Redact(p)
			if fd := strings.TrimSpace(e.Extra["fd"]); fd != "" {
				entry += " (fd=" + cmdsem.Redact(fd) + ")"
			}
			pathSet[entry] = true
		}
		paths := sortedMapKeys(pathSet)
		if len(paths) > 8 {
			paths = paths[:8]
		}

		var label string
		switch k.anomaly {
		case "deleted_binary":
			label = "deleted binary handle"
		case "hidden_path", "hidden_dot_executable":
			label = "hidden-path handle"
		default:
			label = "temporary executable handle"
		}

		title := fmt.Sprintf("macOS %s in memory: %s (PID %d)", label, proc, k.pid)
		desc := fmt.Sprintf(
			"macOS process %s (PID %d) on host %s (captured %s) held %d anomalous file handle(s) (%s): %s. "+
				"Open handles referencing unlinked binaries, dot-hidden paths, or temporary staging executables are strong indicators of defense evasion and post-execution cleanup (T1564.001, T1070.004).",
			proc, k.pid, orDash(first.Host), fmtTime(first.Timestamp), len(evs), k.anomaly, strings.Join(paths, ", "))

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1564.001", "T1070.004"}, capEvents(evs)))
	}
	return out
}

// ---------- Rule 5: macOS Suspicious Process Environment Variable ----------

type macMemorySuspiciousEnv struct{}

func (macMemorySuspiciousEnv) ID() string { return "mac-memory-suspicious-env" }

func (macMemorySuspiciousEnv) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryMacEnvar}}
}

func macNodeOptionsSuspicious(val string) bool {
	if nodeOptionsHasRequire(val) {
		return true
	}
	for _, tok := range strings.Fields(val) {
		low := strings.ToLower(tok)
		if low == "--import" || strings.HasPrefix(low, "--import=") ||
			low == "--loader" || strings.HasPrefix(low, "--loader=") ||
			low == "--experimental-loader" || strings.HasPrefix(low, "--experimental-loader=") {
			return true
		}
	}
	return false
}

func classifyMacSuspiciousEnv(envKey, envVal string) (string, bool) {
	redacted := truncate(cmdsem.Redact(envVal), 180)
	switch envKey {
	case "DYLD_INSERT_LIBRARIES":
		return fmt.Sprintf("DYLD_INSERT_LIBRARIES=%q injects a dynamic library into process execution", redacted), true
	case "DYLD_FRAMEWORK_PATH":
		return fmt.Sprintf("DYLD_FRAMEWORK_PATH=%q overrides macOS framework search order", redacted), true
	case "DYLD_LIBRARY_PATH":
		return fmt.Sprintf("DYLD_LIBRARY_PATH=%q overrides macOS dynamic library search order", redacted), true
	case "DYLD_FORCE_FLAT_NAMESPACE":
		low := strings.ToLower(strings.TrimSpace(envVal))
		if low == "0" || low == "false" || low == "no" {
			return "", false
		}
		return fmt.Sprintf("DYLD_FORCE_FLAT_NAMESPACE=%q forces flat symbol namespace for dylib interposition", redacted), true
	case "PYTHONSTARTUP":
		return fmt.Sprintf("PYTHONSTARTUP=%q executes a startup script automatically when Python initializes", redacted), true
	case "NODE_OPTIONS":
		if macNodeOptionsSuspicious(envVal) {
			return fmt.Sprintf("NODE_OPTIONS=%q preloads an external module into Node.js", redacted), true
		}
	}
	return "", false
}

func (r macMemorySuspiciousEnv) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID string
		host   string
		pid    int64
		envKey string
	}
	type envGroup struct {
		events []model.Event
		reason string
	}
	groups := map[key]*envGroup{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryMacEnvar {
			continue
		}
		envKey := strings.ToUpper(strings.TrimSpace(e.Extra["env_key"]))
		envVal := strings.TrimSpace(e.Extra["env_value"])
		if envKey == "" || envVal == "" {
			continue
		}
		reason, ok := classifyMacSuspiciousEnv(envKey, envVal)
		if !ok {
			continue
		}
		pid, _ := wave2EventPID(e)
		k := key{
			caseID: e.CaseID,
			host:   wave4HostKey(e),
			pid:    pid,
			envKey: envKey,
		}
		g := groups[k]
		if g == nil {
			g = &envGroup{reason: reason}
			groups[k] = g
			keys = append(keys, k)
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
		return a.envKey < b.envKey
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave4Events(g.events)
		first := g.events[0]

		proc := truncate(cmdsem.Redact(orDash(wave2ProcessDisplay(first))), 100)
		title := fmt.Sprintf("Suspicious macOS environment variable %s in memory: %s (PID %d)", k.envKey, proc, k.pid)
		desc := fmt.Sprintf(
			"macOS process %s (PID %d) on host %s (captured %s) held suspicious environment variable %s in memory: %s. "+
				"Dynamic linker and runtime preload variables are widely used for macOS dylib injection and hijacking (T1574.006).",
			proc, k.pid, orDash(first.Host), fmtTime(first.Timestamp), k.envKey, g.reason)

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1574.006"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 6: FOR518 macOS Core Process Baseline ----------

type macMemoryCoreProcessBaseline struct{}

func (macMemoryCoreProcessBaseline) ID() string { return "mac-memory-core-process-baseline" }

func (macMemoryCoreProcessBaseline) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{model.EventProcessCreate},
		Artifacts: []string{model.ArtifactMemoryAnalysis},
	}
}

func macCorePID(e model.Event) int64 {
	if e.PID > 0 {
		return e.PID
	}
	if raw := strings.TrimSpace(e.Extra["pid"]); raw != "" {
		if v, err := strconv.ParseInt(raw, 0, 64); err == nil && v >= 0 {
			return v
		}
	}
	return 0
}

func macCorePPID(e model.Event) int64 {
	if e.PPID > 0 {
		return e.PPID
	}
	if raw := strings.TrimSpace(e.Extra["ppid"]); raw != "" {
		if v, err := strconv.ParseInt(raw, 0, 64); err == nil && v >= 0 {
			return v
		}
	}
	return 0
}

func (r macMemoryCoreProcessBaseline) Evaluate(events []model.Event) []model.Finding {
	snapshots := map[string][]model.Event{}
	var scopeKeys []string

	for _, e := range events {
		if e.EventType != model.EventProcessCreate || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(e.Extra["memory_os"]), "macos") {
			continue
		}
		sk := memorySnapshotScopeKey(e)
		if _, exists := snapshots[sk]; !exists {
			scopeKeys = append(scopeKeys, sk)
		}
		snapshots[sk] = append(snapshots[sk], e)
	}
	sort.Strings(scopeKeys)

	var out []model.Finding
	for _, sk := range scopeKeys {
		procs := snapshots[sk]
		sort.SliceStable(procs, func(i, j int) bool {
			pi, pj := macCorePID(procs[i]), macCorePID(procs[j])
			if pi != pj {
				return pi < pj
			}
			return procs[i].ID < procs[j].ID
		})

		// Check singleton invariants for kernel_task and launchd within one snapshot.
		// Deduplicate only when two distinct non-empty memory plugins report the exact
		// same (name, pid, path) tuple (e.g. mac.pslist + mac.psaux).
		type seenMeta struct {
			src  string
			path string
		}
		singletons := map[string][]model.Event{}
		seenByPID := map[string]map[int64]seenMeta{}
		for _, e := range procs {
			name := moduleBaseName(firstNonEmptyStr(e.ProcessName, e.Extra["process"], e.ProcessPath))
			if name != "kernel_task" && name != "launchd" {
				continue
			}
			pid := macCorePID(e)
			imgPath := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.ProcessPath, e.Extra["image_path"], e.Extra["path"], e.FilePath)))
			src := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["memory_source"], e.Extra["source_plugin"])))
			if seenByPID[name] == nil {
				seenByPID[name] = map[int64]seenMeta{}
			}
			if prev, exists := seenByPID[name][pid]; exists && src != "" && prev.src != "" && src != prev.src && imgPath == prev.path {
				continue
			}
			seenByPID[name][pid] = seenMeta{src: src, path: imgPath}
			singletons[name] = append(singletons[name], e)
		}

		for _, coreName := range []string{"kernel_task", "launchd"} {
			insts := singletons[coreName]
			if len(insts) <= 1 {
				continue
			}
			pids := make([]string, 0, len(insts))
			for _, inst := range insts {
				pids = append(pids, strconv.FormatInt(macCorePID(inst), 10))
			}
			first := insts[0]
			title := fmt.Sprintf("macOS core process singleton violation in memory: %d %s instances", len(insts), coreName)
			desc := fmt.Sprintf(
				"macOS memory snapshot on host %s (captured %s) contained %d distinct instances of singleton core process %s (PIDs: %s). "+
					"Under macOS (FOR518 baseline), kernel_task (PID 0) and launchd (PID 1) are strictly singletons; duplicate instances indicate process masquerading (T1036.005).",
				orDash(first.Host), fmtTime(first.Timestamp), len(insts), coreName, strings.Join(pids, ", "))
			out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1036.005"}, capEvents(insts)))
		}

		// Per-process FOR518 macOS core process checks.
		for _, e := range procs {
			name := moduleBaseName(firstNonEmptyStr(e.ProcessName, e.Extra["process"], e.ProcessPath))
			if name == "" {
				continue
			}
			pid := macCorePID(e)
			ppid := macCorePPID(e)
			imgPath := strings.TrimSpace(firstNonEmptyStr(e.ProcessPath, e.Extra["image_path"], e.Extra["path"], e.FilePath))

			var reasons []string
			switch name {
			case "kernel_task":
				if pid != 0 {
					reasons = append(reasons, fmt.Sprintf("kernel_task running at PID %d (expected PID 0)", pid))
				}
			case "launchd":
				if pid != 1 {
					reasons = append(reasons, fmt.Sprintf("launchd running at PID %d (expected PID 1)", pid))
				}
				if ppid != 0 {
					reasons = append(reasons, fmt.Sprintf("launchd has PPID %d (expected PPID 0)", ppid))
				}
				if imgPath != "" && !strings.EqualFold(imgPath, "/sbin/launchd") {
					reasons = append(reasons, fmt.Sprintf("launchd executing from %q (expected /sbin/launchd)", truncate(cmdsem.Redact(imgPath), 160)))
				}
			default:
				if pid == 1 {
					reasons = append(reasons, fmt.Sprintf("non-launchd process %q claiming PID 1 (expected /sbin/launchd)", truncate(cmdsem.Redact(name), 100)))
				}
			}

			if len(reasons) == 0 {
				continue
			}

			procDisp := truncate(cmdsem.Redact(orDash(firstNonEmptyStr(e.ProcessName, e.Extra["process"], e.ProcessPath))), 100)
			title := fmt.Sprintf("macOS core process baseline anomaly in memory: %s (PID %d)", procDisp, pid)
			desc := fmt.Sprintf(
				"macOS process %s (PID %d, PPID %d, created %s) on host %s violated FOR518 core process baseline check(s): %s. "+
					"On macOS, PID 0 is exclusively kernel_task and PID 1 is exclusively /sbin/launchd with PPID 0; deviations indicate process masquerading (T1036.005).",
				procDisp, pid, ppid, fmtTime(e.Timestamp), orDash(e.Host), strings.Join(reasons, "; "))
			out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1036.005"}, []model.Event{e}))
		}
	}

	sortFindingsDeterministic(out)
	return out
}
