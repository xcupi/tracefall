package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// Memory Wave 2 event type constants matching the shared ingestion/parser
// contract (M6 kernel integrity & BYOVD, M7 EDR/ETW/syscall evasion & LSASS
// Skeleton Key, M8 VAD module stomping / sleep obfuscation, and FOR509 cloud
// IMDS RAM enrichment). Kept local so internal/detect remains decoupled.
const (
	eventMemoryKernelCallback     = "memory_kernel_callback"
	eventMemoryKernelHook         = "memory_kernel_hook"
	eventMemoryKernelModule       = "memory_kernel_module"
	eventMemoryOrphanKernelThread = "memory_orphan_kernel_thread"
	eventMemoryKernelTimer        = "memory_kernel_timer"
	eventMemorySyscallEvasion     = "memory_syscall_evasion"
	eventMemoryETWPatch           = "memory_etw_patch"
	eventMemorySkeletonKey        = "memory_skeleton_key"
	eventMemoryVADRegion          = "memory_vad_region"
	eventMemorySuspiciousThread   = "memory_suspicious_thread"
)

func memoryWave2Rules() []Rule {
	return []Rule{
		memoryBYOVDVulnerableDriver{},
		memoryKernelCallbackAnomaly{},
		memoryKernelIRPOrSSDTHook{},
		memoryOrphanKernelThread{},
		memoryEDRSyscallEvasion{},
		memoryETWTelemetryTampering{},
		memoryLSASSSkeletonKey{},
		memoryModuleStompingOrSleepObfuscation{},
		memoryCloudIMDSCredentialTheft{},
	}
}

func memoryWave2HostKey(e model.Event) string {
	h := strings.ToLower(strings.TrimSpace(e.Host))
	if h == "" {
		return "\x00" + e.CollectionID
	}
	return h
}

func memoryWave2AcquisitionScope(e model.Event) string {
	return strings.Join([]string{
		e.CaseID,
		e.CollectionID,
		strings.ToLower(strings.TrimSpace(e.Host)),
	}, "\x00")
}

func wave2EventPID(e model.Event) (int64, bool) {
	if e.PID > 0 {
		return e.PID, true
	}
	if raw := strings.TrimSpace(e.Extra["pid"]); raw != "" {
		if v, err := strconv.ParseInt(raw, 0, 64); err == nil && v >= 0 {
			return v, true
		}
	}
	return 0, false
}

func wave2ProcessDisplay(e model.Event) string {
	return firstNonEmptyStr(e.ProcessName, e.Extra["process"], e.ProcessPath)
}

func wave2ProcessBase(e model.Event) string {
	return moduleBaseName(wave2ProcessDisplay(e))
}

func moduleBaseName(raw string) string {
	s := strings.TrimSpace(strings.Trim(raw, `"`))
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	if idx := strings.LastIndex(s, "/"); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func isUnknownOrEmpty(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "unknown", "<unknown>", "n/a", "none", "null", "-", "?", "unmapped", "unbacked":
		return true
	}
	return false
}

func isZeroHexAddress(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	v, ok := parseHexUint64(s)
	return ok && v == 0
}

func sortWave2Events(evs []model.Event) {
	sort.SliceStable(evs, func(i, j int) bool {
		if !evs[i].Timestamp.Equal(evs[j].Timestamp) {
			return evs[i].Timestamp.Before(evs[j].Timestamp)
		}
		return evs[i].ID < evs[j].ID
	})
}

func sortedMapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---------- Rule 1: BYOVD vulnerable kernel driver in memory ----------

type memoryBYOVDVulnerableDriver struct{}

func (memoryBYOVDVulnerableDriver) ID() string { return "memory-byovd-vulnerable-driver" }

func (memoryBYOVDVulnerableDriver) Inputs() model.EventFilter {
	return model.EventFilter{
		Types: []string{eventMemoryKernelModule, memoryEventDriverNoModule},
	}
}

func matchEventBYOVD(e model.Event) (loldriverEntry, string, bool) {
	candidates := []string{
		e.Extra["driver_name"],
		e.Extra["full_dll_name"],
		e.ProcessName,
		e.FilePath,
	}
	for _, cand := range candidates {
		if entry, ok := lookupLOLDriver(cand); ok {
			return entry, strings.TrimSpace(cand), true
		}
	}
	return loldriverEntry{}, "", false
}

func (r memoryBYOVDVulnerableDriver) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID     string
		host       string
		driverName string
	}
	type group struct {
		entry       loldriverEntry
		loaded      bool
		unloaded    bool
		noModule    bool
		observedRef string
		events      []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryKernelModule && e.EventType != memoryEventDriverNoModule {
			continue
		}
		entry, matchedRef, ok := matchEventBYOVD(e)
		if !ok {
			continue
		}
		k := key{
			caseID:     e.CaseID,
			host:       memoryWave2HostKey(e),
			driverName: strings.ToLower(entry.Name),
		}
		g := groups[k]
		if g == nil {
			g = &group{
				entry:       entry,
				observedRef: firstNonEmptyStr(e.Extra["full_dll_name"], e.FilePath, matchedRef),
			}
			groups[k] = g
			keys = append(keys, k)
		}
		if e.EventType == memoryEventDriverNoModule {
			g.loaded = true
			g.noModule = true
		} else if strings.EqualFold(strings.TrimSpace(e.Extra["module_state"]), "unloaded") {
			g.unloaded = true
		} else {
			g.loaded = true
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
		return a.driverName < b.driverName
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave2Events(g.events)
		first := g.events[0]

		sev := model.SeverityHigh
		stateLabel := "unloaded"
		if g.loaded {
			sev = model.SeverityCritical
			switch {
			case g.noModule && g.unloaded:
				stateLabel = "loaded without backing module and unloaded"
			case g.noModule:
				stateLabel = "loaded without backing module"
			case g.unloaded:
				stateLabel = "loaded and unloaded"
			default:
				stateLabel = "loaded"
			}
		}

		title := fmt.Sprintf("Vulnerable BYOVD kernel driver %s (%s) in memory", g.entry.Name, stateLabel)
		desc := fmt.Sprintf(
			"Known vulnerable signed driver %s (%s; %s; %s) was observed %s in kernel memory on host %s at %s (reference: %q). "+
				"Adversaries abuse this driver for %s to terminate EDR sensors or tamper with kernel security controls (T1068, T1562.001).",
			g.entry.Name, g.entry.Vendor, g.entry.CVE, g.entry.Category, stateLabel,
			orDash(first.Host), fmtTime(first.Timestamp), truncate(orDash(g.observedRef), 180), g.entry.Capability)
		if base := strings.TrimSpace(first.Extra["base"]); base != "" {
			desc += fmt.Sprintf(" Module base: %s", truncate(base, 40))
			if sz := strings.TrimSpace(first.Extra["size"]); sz != "" {
				desc += fmt.Sprintf(", size: %s", truncate(sz, 32))
			}
			desc += "."
		}

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1068", "T1562.001"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 2: Kernel notification callback anomaly ----------

type memoryKernelCallbackAnomaly struct{}

func (memoryKernelCallbackAnomaly) ID() string { return "memory-kernel-callback-anomaly" }

func (memoryKernelCallbackAnomaly) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryKernelCallback}}
}

var benignKernelCallbackModules = map[string]bool{
	"ntoskrnl.exe":        true,
	"ntkrnlmp.exe":        true,
	"hal.dll":             true,
	"ci.dll":              true,
	"cng.sys":             true,
	"fltmgr.sys":          true,
	"ndis.sys":            true,
	"tcpip.sys":           true,
	"wdfilter.sys":        true,
	"wdnisdrv.sys":        true,
	"mssecflt.sys":        true,
	"csagent.sys":         true,
	"cbdefense.sys":       true,
	"cbk7.sys":            true,
	"sentinelmonitor.sys": true,
	"sentinelone.sys":     true,
	"edrsensor.sys":       true,
	"cyoptics.sys":        true,
	"tmevtmgr.sys":        true,
	"sophosed.sys":        true,
	"hmpalert.sys":        true,
	"mfehidk.sys":         true,
	"mfeavfk.sys":         true,
	"klif.sys":            true,
	"eamonm.sys":          true,
}

func callbackSymbolSuspicious(sym string) bool {
	low := strings.ToLower(strings.TrimSpace(sym))
	if low == "" {
		return false
	}
	for _, kw := range []string{"patched", "zeroed", "unbacked", "unmapped", "unknown", "hooked", "tampered", "removed", "null"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func callbackDetailSuspicious(detail string) bool {
	low := strings.ToLower(strings.TrimSpace(detail))
	if low == "" {
		return false
	}
	for _, kw := range []string{"unknown", "unmapped", "unbacked", "patched", "zeroed", "tampered", "no module", "removed"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func (r memoryKernelCallbackAnomaly) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID       string
		host         string
		callbackType string
		moduleKey    string
	}
	type group struct {
		callbackType string
		moduleDisp   string
		reasons      map[string]bool
		addresses    map[string]bool
		events       []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryKernelCallback {
			continue
		}
		mod := strings.TrimSpace(e.Extra["module"])
		modBase := moduleBaseName(mod)
		addr := strings.TrimSpace(e.Extra["callback_address"])
		sym := strings.TrimSpace(e.Extra["symbol"])
		detail := strings.TrimSpace(e.Extra["detail"])
		cbType := strings.TrimSpace(e.Extra["callback_type"])
		if cbType == "" {
			cbType = "KernelCallback"
		}

		zeroAddr := isZeroHexAddress(addr)
		symSus := callbackSymbolSuspicious(sym)
		detSus := callbackDetailSuspicious(detail)
		unknownMod := isUnknownOrEmpty(mod)
		byovdEntry, isBYOVD := lookupLOLDriver(mod)

		if !unknownMod && benignKernelCallbackModules[modBase] && !zeroAddr && !symSus && !detSus {
			continue
		}

		var reasons []string
		if unknownMod {
			reasons = append(reasons, "callback points to unbacked/unknown module")
		}
		if zeroAddr {
			reasons = append(reasons, fmt.Sprintf("callback address zeroed (%s)", addr))
		}
		if symSus {
			reasons = append(reasons, fmt.Sprintf("anomalous symbol %q", truncate(sym, 120)))
		}
		if detSus {
			reasons = append(reasons, fmt.Sprintf("anomalous detail %q", truncate(cmdsem.Redact(detail), 140)))
		}
		if isBYOVD {
			reasons = append(reasons, fmt.Sprintf("callback owned by known BYOVD driver %s (%s)", byovdEntry.Name, byovdEntry.CVE))
		}
		if len(reasons) == 0 {
			continue
		}

		modKey := modBase
		modDisp := mod
		if unknownMod {
			modKey = "<unknown>"
			modDisp = "UNKNOWN"
		}
		k := key{
			caseID:       e.CaseID,
			host:         memoryWave2HostKey(e),
			callbackType: strings.ToLower(cbType),
			moduleKey:    modKey,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				callbackType: cbType,
				moduleDisp:   modDisp,
				reasons:      map[string]bool{},
				addresses:    map[string]bool{},
			}
			groups[k] = g
			keys = append(keys, k)
		}
		for _, rs := range reasons {
			g.reasons[rs] = true
		}
		if addr != "" {
			g.addresses[addr] = true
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
		if a.callbackType != b.callbackType {
			return a.callbackType < b.callbackType
		}
		return a.moduleKey < b.moduleKey
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave2Events(g.events)
		first := g.events[0]

		reasons := sortedMapKeys(g.reasons)
		addrs := sortedMapKeys(g.addresses)
		title := fmt.Sprintf("Anomalous kernel notification callback (%s -> %s)",
			truncate(g.callbackType, 80), truncate(g.moduleDisp, 80))
		desc := fmt.Sprintf(
			"Kernel callback table on host %s contained %d anomalous %s entry/entries targeting module %s at %s: %s.",
			orDash(first.Host), len(g.events), truncate(g.callbackType, 80),
			truncate(g.moduleDisp, 120), fmtTime(first.Timestamp), strings.Join(reasons, "; "))
		if len(addrs) > 0 {
			desc += fmt.Sprintf(" Callback address(es): %s.", truncate(strings.Join(addrs, ", "), 160))
		}
		desc += " Unbacked, patched, zeroed, or BYOVD-owned kernel callbacks are strong indicators of rootkits or EDR callback blinding (T1014, T1562.001)."

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1014", "T1562.001"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 3: Kernel SSDT or Driver IRP hook ----------

type memoryKernelIRPOrSSDTHook struct{}

func (memoryKernelIRPOrSSDTHook) ID() string { return "memory-kernel-irp-or-ssdt-hook" }

func (memoryKernelIRPOrSSDTHook) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryKernelHook}}
}

var standardIRPForwardingModules = map[string]bool{
	"ntoskrnl":     true,
	"ntoskrnl.exe": true,
	"ntkrnlmp.exe": true,
	"ntkrnlpa.exe": true,
	"ntkrpamp.exe": true,
	"wdf01000.sys": true,
	"fltmgr.sys":   true,
	"classpnp.sys": true,
	"ndis.sys":     true,
	"storport.sys": true,
	"ks.sys":       true,
	"portcls.sys":  true,
}

func isCoreWindowsSSDTModule(targetBase string) bool {
	return strings.HasPrefix(targetBase, "ntoskrnl") ||
		strings.HasPrefix(targetBase, "ntkrnl") ||
		strings.HasPrefix(targetBase, "win32k")
}

func stripDriverExt(name string) string {
	n := moduleBaseName(name)
	n = strings.TrimSuffix(n, ".sys")
	n = strings.TrimSuffix(n, ".exe")
	n = strings.TrimSuffix(n, ".dll")
	return n
}

func sameKernelDriver(driverName, targetMod string) bool {
	d := stripDriverExt(driverName)
	t := stripDriverExt(targetMod)
	return d != "" && t != "" && d == t
}

func (r memoryKernelIRPOrSSDTHook) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID     string
		host       string
		hookKind   string
		driverKey  string
		targetKey  string
	}
	type group struct {
		driverDisp string
		targetDisp string
		slots      map[string]bool
		symbols    map[string]bool
		events     []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryKernelHook {
			continue
		}
		hookKind := strings.ToLower(strings.TrimSpace(e.Extra["hook_kind"]))
		targetMod := strings.TrimSpace(e.Extra["target_module"])
		targetBase := moduleBaseName(targetMod)
		unknownTarget := isUnknownOrEmpty(targetMod)
		driverName := strings.TrimSpace(firstNonEmptyStr(e.Extra["driver_name"], e.ProcessName))
		driverBase := moduleBaseName(driverName)
		sym := strings.TrimSpace(e.Extra["symbol"])
		symLow := strings.ToLower(sym)

		matched := false
		slot := ""

		switch hookKind {
		case "ssdt":
			if unknownTarget || !isCoreWindowsSSDTModule(targetBase) {
				matched = true
				slot = firstNonEmptyStr(e.Extra["index"], sym, e.Extra["address"])
			}
		case "driver_irp":
			if strings.Contains(symLow, "iopinvaliddevicerequest") {
				continue
			}
			if !unknownTarget {
				if standardIRPForwardingModules[targetBase] || standardIRPForwardingModules[stripDriverExt(targetBase)] {
					continue
				}
				if driverBase != "" && sameKernelDriver(driverBase, targetBase) {
					continue
				}
			}
			if unknownTarget || (driverBase != "" && !sameKernelDriver(driverBase, targetBase)) {
				matched = true
				slot = firstNonEmptyStr(e.Extra["major_function"], sym, e.Extra["address"])
			}
		default:
			continue
		}

		if !matched {
			continue
		}

		targetDisp := targetMod
		targetKey := targetBase
		if unknownTarget {
			targetDisp = "UNKNOWN"
			targetKey = "<unknown>"
		}
		driverDisp := driverName
		driverKey := driverBase
		if hookKind == "ssdt" && driverDisp == "" {
			driverDisp = "SSDT"
			driverKey = "ssdt"
		}

		k := key{
			caseID:    e.CaseID,
			host:      memoryWave2HostKey(e),
			hookKind:  hookKind,
			driverKey: driverKey,
			targetKey: targetKey,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				driverDisp: orDash(driverDisp),
				targetDisp: targetDisp,
				slots:      map[string]bool{},
				symbols:    map[string]bool{},
			}
			groups[k] = g
			keys = append(keys, k)
		}
		if slot != "" {
			g.slots[slot] = true
		}
		if sym != "" {
			g.symbols[sym] = true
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
		if a.hookKind != b.hookKind {
			return a.hookKind < b.hookKind
		}
		if a.driverKey != b.driverKey {
			return a.driverKey < b.driverKey
		}
		return a.targetKey < b.targetKey
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave2Events(g.events)
		first := g.events[0]

		slots := sortedMapKeys(g.slots)
		syms := sortedMapKeys(g.symbols)

		var title, desc string
		if k.hookKind == "ssdt" {
			title = fmt.Sprintf("Kernel SSDT hook redirecting to %s", truncate(g.targetDisp, 80))
			desc = fmt.Sprintf(
				"System Service Descriptor Table (SSDT) on host %s had %d hooked entry/entries pointing outside core Windows kernel modules to %s at %s.",
				orDash(first.Host), len(g.events), truncate(g.targetDisp, 120), fmtTime(first.Timestamp))
			if len(slots) > 0 {
				desc += fmt.Sprintf(" SSDT index/entries: %s.", truncate(strings.Join(slots, ", "), 160))
			}
		} else {
			title = fmt.Sprintf("Kernel Driver IRP hook: %s redirected to %s",
				truncate(g.driverDisp, 70), truncate(g.targetDisp, 70))
			desc = fmt.Sprintf(
				"Driver %s on host %s had %d IRP dispatch handler(s) redirected outside the owning driver to %s at %s.",
				truncate(g.driverDisp, 100), orDash(first.Host), len(g.events),
				truncate(g.targetDisp, 120), fmtTime(first.Timestamp))
			if len(slots) > 0 {
				desc += fmt.Sprintf(" Major function(s): %s.", truncate(strings.Join(slots, ", "), 160))
			}
		}
		if len(syms) > 0 {
			desc += fmt.Sprintf(" Symbol(s): %s.", truncate(strings.Join(syms, ", "), 160))
		}
		desc += " SSDT and Driver IRP redirection are classic kernel-mode rootkit techniques used to hide files, processes, and network connections (T1014)."

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1014"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 4: Orphan kernel thread or unbacked kernel timer ----------

type memoryOrphanKernelThread struct{}

func (memoryOrphanKernelThread) ID() string { return "memory-orphan-kernel-thread" }

func (memoryOrphanKernelThread) Inputs() model.EventFilter {
	return model.EventFilter{
		Types: []string{eventMemoryOrphanKernelThread, eventMemoryKernelTimer},
	}
}

func (r memoryOrphanKernelThread) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID     string
		host       string
		kind       string
		identifier string
	}
	type group struct {
		byovd  *loldriverEntry
		events []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		switch e.EventType {
		case eventMemoryOrphanKernelThread:
			ident := firstNonEmptyStr(e.Extra["tid"], e.Extra["start_address"], e.ID)
			k := key{
				caseID:     e.CaseID,
				host:       memoryWave2HostKey(e),
				kind:       "orphan_thread",
				identifier: strings.ToLower(strings.TrimSpace(ident)),
			}
			g := groups[k]
			if g == nil {
				g = &group{}
				groups[k] = g
				keys = append(keys, k)
			}
			g.events = append(g.events, e)

		case eventMemoryKernelTimer:
			mod := strings.TrimSpace(e.Extra["module"])
			unknownMod := isUnknownOrEmpty(mod)
			byovdEntry, isBYOVD := lookupLOLDriver(mod)
			if !unknownMod && !isBYOVD {
				continue
			}
			ident := firstNonEmptyStr(e.Extra["routine"], e.Extra["offset"], e.ID)
			k := key{
				caseID:     e.CaseID,
				host:       memoryWave2HostKey(e),
				kind:       "kernel_timer",
				identifier: strings.ToLower(strings.TrimSpace(ident)),
			}
			g := groups[k]
			if g == nil {
				g = &group{}
				groups[k] = g
				keys = append(keys, k)
			}
			if isBYOVD {
				entryCopy := byovdEntry
				g.byovd = &entryCopy
			}
			g.events = append(g.events, e)
		}
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.kind != b.kind {
			return a.kind < b.kind
		}
		return a.identifier < b.identifier
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave2Events(g.events)
		first := g.events[0]

		var title, desc string
		if k.kind == "orphan_thread" {
			tid := orDash(first.Extra["tid"])
			startAddr := orDash(first.Extra["start_address"])
			title = fmt.Sprintf("Orphan kernel thread in memory (TID %s at %s)", truncate(tid, 32), truncate(startAddr, 40))
			desc = fmt.Sprintf(
				"Kernel memory on host %s contained an orphan System/kernel thread (TID %s, start address %s, driver %s, start path %s) at %s.",
				orDash(first.Host), truncate(tid, 32), truncate(startAddr, 40),
				truncate(orDash(first.Extra["driver_name"]), 80),
				truncate(orDash(first.Extra["start_path"]), 140),
				fmtTime(first.Timestamp))
			if notes := strings.TrimSpace(first.Extra["notes"]); notes != "" {
				desc += fmt.Sprintf(" Notes: %s.", truncate(cmdsem.Redact(notes), 180))
			}
			desc += " Kernel threads executing outside any loaded driver module indicate manually mapped unsigned drivers or kernel shellcode (T1014)."
		} else {
			routine := orDash(first.Extra["routine"])
			modDisp := first.Extra["module"]
			if isUnknownOrEmpty(modDisp) {
				modDisp = "UNKNOWN"
			}
			title = fmt.Sprintf("Suspicious kernel timer DPC targeting %s (%s)", truncate(modDisp, 60), truncate(routine, 40))
			desc = fmt.Sprintf(
				"Kernel timer object on host %s (offset %s, routine %s, module %s, period %s) was observed at %s.",
				orDash(first.Host), truncate(orDash(first.Extra["offset"]), 40),
				truncate(routine, 40), truncate(modDisp, 100),
				truncate(orDash(first.Extra["period"]), 32), fmtTime(first.Timestamp))
			if g.byovd != nil {
				desc += fmt.Sprintf(" Target module matches known BYOVD driver %s (%s).", g.byovd.Name, g.byovd.CVE)
			}
			desc += " Kernel timers pointing to unbacked memory or vulnerable drivers are used by rootkits to maintain periodic Ring-0 execution without a visible driver (T1014)."
		}

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1014"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 5: EDR direct/indirect/unhooked syscall evasion ----------

type memoryEDRSyscallEvasion struct{}

func (memoryEDRSyscallEvasion) ID() string { return "memory-edr-syscall-evasion" }

func (memoryEDRSyscallEvasion) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemorySyscallEvasion}}
}

func (r memoryEDRSyscallEvasion) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID      string
		host        string
		pid         int64
		evasionKind string
	}
	type group struct {
		functions map[string]bool
		dlls      map[string]bool
		events    []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemorySyscallEvasion {
			continue
		}
		evasionKind := strings.ToLower(strings.TrimSpace(e.Extra["evasion_kind"]))
		switch evasionKind {
		case "direct_syscall", "indirect_syscall", "unhooked_syscall":
		default:
			continue
		}

		pid, hasPID := wave2EventPID(e)
		procBase := wave2ProcessBase(e)
		if (hasPID && (pid == 0 || pid == 4)) || procBase == "system" {
			continue
		}

		k := key{
			caseID:      e.CaseID,
			host:        memoryWave2HostKey(e),
			pid:         pid,
			evasionKind: evasionKind,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				functions: map[string]bool{},
				dlls:      map[string]bool{},
			}
			groups[k] = g
			keys = append(keys, k)
		}
		if fn := strings.TrimSpace(e.Extra["function"]); fn != "" {
			g.functions[fn] = true
		}
		if dll := strings.TrimSpace(e.Extra["dll"]); dll != "" {
			g.dlls[dll] = true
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
		return a.evasionKind < b.evasionKind
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave2Events(g.events)
		first := g.events[0]

		procDisp := orDash(wave2ProcessDisplay(first))
		fns := sortedMapKeys(g.functions)
		dlls := sortedMapKeys(g.dlls)

		kindLabel := strings.ReplaceAll(k.evasionKind, "_", " ")
		title := fmt.Sprintf("EDR syscall evasion (%s) in %s (PID %d)",
			kindLabel, truncate(procDisp, 90), k.pid)
		desc := fmt.Sprintf(
			"Process %s (PID %d) on host %s exhibited %d %s indicator(s) in memory at %s.",
			truncate(procDisp, 120), k.pid, orDash(first.Host), len(g.events),
			kindLabel, fmtTime(first.Timestamp))
		if len(dlls) > 0 {
			desc += fmt.Sprintf(" Target DLL(s): %s.", truncate(strings.Join(dlls, ", "), 120))
		}
		if len(fns) > 0 {
			desc += fmt.Sprintf(" Function(s): %s.", truncate(strings.Join(fns, ", "), 160))
		}
		if detail := strings.TrimSpace(first.Extra["detail"]); detail != "" {
			desc += fmt.Sprintf(" Detail: %s.", truncate(cmdsem.Redact(detail), 180))
		}
		desc += " Direct, indirect, and unhooked syscalls bypass userland EDR ntdll.dll hooks during credential access and process injection (T1106, T1562.001)."

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1106", "T1562.001"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 6: ETW userland telemetry tampering ----------

type memoryETWTelemetryTampering struct{}

func (memoryETWTelemetryTampering) ID() string { return "memory-etw-telemetry-tampering" }

func (memoryETWTelemetryTampering) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryETWPatch}}
}

func (r memoryETWTelemetryTampering) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID   string
		host     string
		pid      int64
		procBase string
	}
	type group struct {
		functions map[string]bool
		opcodes   map[string]bool
		dlls      map[string]bool
		events    []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryETWPatch {
			continue
		}
		pid, _ := wave2EventPID(e)
		procBase := wave2ProcessBase(e)
		k := key{
			caseID:   e.CaseID,
			host:     memoryWave2HostKey(e),
			pid:      pid,
			procBase: procBase,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				functions: map[string]bool{},
				opcodes:   map[string]bool{},
				dlls:      map[string]bool{},
			}
			groups[k] = g
			keys = append(keys, k)
		}
		if fn := strings.TrimSpace(e.Extra["function"]); fn != "" {
			g.functions[fn] = true
		}
		if op := strings.TrimSpace(e.Extra["opcode"]); op != "" {
			g.opcodes[op] = true
		}
		if dll := strings.TrimSpace(e.Extra["dll"]); dll != "" {
			g.dlls[dll] = true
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
		return a.procBase < b.procBase
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave2Events(g.events)
		first := g.events[0]

		procDisp := orDash(wave2ProcessDisplay(first))
		fns := sortedMapKeys(g.functions)
		ops := sortedMapKeys(g.opcodes)
		dlls := sortedMapKeys(g.dlls)

		title := fmt.Sprintf("In-memory ETW telemetry tampering in %s (PID %d)", truncate(procDisp, 100), k.pid)
		desc := fmt.Sprintf(
			"Process %s (PID %d) on host %s contained %d patched ETW reporting stub(s) in memory at %s.",
			truncate(procDisp, 120), k.pid, orDash(first.Host), len(g.events), fmtTime(first.Timestamp))
		if len(dlls) > 0 {
			desc += fmt.Sprintf(" DLL(s): %s.", truncate(strings.Join(dlls, ", "), 120))
		}
		if len(fns) > 0 {
			desc += fmt.Sprintf(" Patched function(s): %s.", truncate(strings.Join(fns, ", "), 160))
		}
		if len(ops) > 0 {
			desc += fmt.Sprintf(" Observed patch opcode(s): %s.", truncate(strings.Join(ops, ", "), 120))
		}
		if detail := strings.TrimSpace(first.Extra["detail"]); detail != "" {
			desc += fmt.Sprintf(" Detail: %s.", truncate(cmdsem.Redact(detail), 180))
		}
		desc += " Patching EtwEventWrite/NtTraceEvent blinds Event Tracing for Windows telemetry for .NET, PowerShell, and EDR sensors (T1562.006)."

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1562.006"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 7: LSASS Skeleton Key authentication backdoor ----------

type memoryLSASSSkeletonKey struct{}

func (memoryLSASSSkeletonKey) ID() string { return "memory-lsass-skeleton-key" }

func (memoryLSASSSkeletonKey) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemorySkeletonKey}}
}

func isTruthyWave2Flag(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "yes", "1", "found", "detected":
		return true
	}
	return false
}

func isSkeletonKeyCryptoTampered(val string) bool {
	low := strings.ToLower(strings.TrimSpace(val))
	if low == "" {
		return false
	}
	for _, kw := range []string{"patched", "hooked", "modified", "tampered", "unbacked", "mismatch", "jmp", "jump", "0xe9", "skeleton", "malicious", "suspicious", "unknown"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func (r memoryLSASSSkeletonKey) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID string
		host   string
		pid    int64
	}
	type group struct {
		reasons map[string]bool
		events  []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemorySkeletonKey {
			continue
		}
		skFound := isTruthyWave2Flag(e.Extra["skeleton_key_found"])
		initVal := strings.TrimSpace(e.Extra["rc4_hmac_initialize"])
		decVal := strings.TrimSpace(e.Extra["rc4_hmac_decrypt"])
		initTampered := isSkeletonKeyCryptoTampered(initVal)
		decTampered := isSkeletonKeyCryptoTampered(decVal)

		if !skFound && !initTampered && !decTampered {
			continue
		}

		pid, _ := wave2EventPID(e)
		k := key{
			caseID: e.CaseID,
			host:   memoryWave2HostKey(e),
			pid:    pid,
		}
		g := groups[k]
		if g == nil {
			g = &group{reasons: map[string]bool{}}
			groups[k] = g
			keys = append(keys, k)
		}
		if skFound {
			g.reasons["skeleton_key_found=true"] = true
		}
		if initTampered {
			g.reasons[fmt.Sprintf("rc4_hmac_initialize=%q", truncate(initVal, 100))] = true
		}
		if decTampered {
			g.reasons[fmt.Sprintf("rc4_hmac_decrypt=%q", truncate(decVal, 100))] = true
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
		return a.pid < b.pid
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave2Events(g.events)
		first := g.events[0]

		procDisp := firstNonEmptyStr(wave2ProcessDisplay(first), "lsass.exe")
		reasons := sortedMapKeys(g.reasons)
		title := fmt.Sprintf("LSASS Skeleton Key backdoor detected in %s (PID %d)", truncate(procDisp, 80), k.pid)
		desc := fmt.Sprintf(
			"Memory inspection of %s (PID %d) on host %s detected Skeleton Key Kerberos/RC4-HMAC authentication tampering at %s (%s).",
			truncate(procDisp, 100), k.pid, orDash(first.Host), fmtTime(first.Timestamp), strings.Join(reasons, "; "))
		if detail := strings.TrimSpace(first.Extra["detail"]); detail != "" {
			desc += fmt.Sprintf(" Detail: %s.", truncate(cmdsem.Redact(detail), 180))
		}
		desc += " Skeleton Key patches LSASS cryptdll.dll RC4-HMAC routines in memory so an adversary can authenticate as any domain account using a master password (T1556.002)."

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1556.002"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 8: VAD module stomping or sleep obfuscation ----------

type memoryModuleStompingOrSleepObfuscation struct{}

func (memoryModuleStompingOrSleepObfuscation) ID() string {
	return "memory-module-stomping-or-sleep-obfuscation"
}

func (memoryModuleStompingOrSleepObfuscation) Inputs() model.EventFilter {
	return model.EventFilter{
		Types: []string{eventMemoryVADRegion, eventMemorySuspiciousThread},
	}
}

var moduleStompingBrowserIDEAllowlist = map[string]bool{
	"chrome.exe":  true,
	"msedge.exe":  true,
	"firefox.exe": true,
	"devenv.exe":  true,
}

var sleepObfuscationJITAllowlist = map[string]bool{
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
	"devenv.exe":   true,
}

func (r memoryModuleStompingOrSleepObfuscation) Evaluate(events []model.Event) []model.Finding {
	type threadKey struct {
		scope string
		pid   int64
	}
	susThreads := map[threadKey][]model.Event{}
	for _, e := range events {
		if e.EventType != eventMemorySuspiciousThread {
			continue
		}
		pid, ok := wave2EventPID(e)
		if !ok || pid <= 0 {
			continue
		}
		tk := threadKey{scope: memoryWave2AcquisitionScope(e), pid: pid}
		susThreads[tk] = append(susThreads[tk], e)
	}

	type groupKey struct {
		caseID      string
		scope       string
		pid         int64
		patternKind string
	}
	type group struct {
		files       map[string]bool
		protections map[string]bool
		ranges      map[string]bool
		vadEvents   []model.Event
		thrEvents   []model.Event
	}

	groups := map[groupKey]*group{}
	var keys []groupKey

	for _, e := range events {
		if e.EventType != eventMemoryVADRegion {
			continue
		}
		anomaly := strings.ToLower(strings.TrimSpace(e.Extra["vad_anomaly"]))
		pid, _ := wave2EventPID(e)
		procBase := wave2ProcessBase(e)
		scope := memoryWave2AcquisitionScope(e)

		var patternKind string
		var matchedThreads []model.Event

		switch anomaly {
		case "module_stomping_candidate":
			if moduleStompingBrowserIDEAllowlist[procBase] {
				continue
			}
			patternKind = "module_stomping"

		case "private_rwx", "unbacked_exec":
			if sleepObfuscationJITAllowlist[procBase] {
				continue
			}
			if pid <= 0 {
				continue
			}
			matchedThreads = susThreads[threadKey{scope: scope, pid: pid}]
			if len(matchedThreads) == 0 {
				continue
			}
			patternKind = "sleep_obfuscation"

		default:
			continue
		}

		gk := groupKey{
			caseID:      e.CaseID,
			scope:       scope,
			pid:         pid,
			patternKind: patternKind,
		}
		g := groups[gk]
		if g == nil {
			g = &group{
				files:       map[string]bool{},
				protections: map[string]bool{},
				ranges:      map[string]bool{},
				thrEvents:   matchedThreads,
			}
			groups[gk] = g
			keys = append(keys, gk)
		}
		if fn := strings.TrimSpace(firstNonEmptyStr(e.Extra["file_name"], e.FilePath)); fn != "" {
			g.files[fn] = true
		}
		if prot := strings.TrimSpace(e.Extra["protection"]); prot != "" {
			g.protections[prot] = true
		}
		if start := strings.TrimSpace(e.Extra["start_vpn"]); start != "" {
			rng := start
			if end := strings.TrimSpace(e.Extra["end_vpn"]); end != "" {
				rng += "-" + end
			}
			g.ranges[rng] = true
		}
		g.vadEvents = append(g.vadEvents, e)
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.scope != b.scope {
			return a.scope < b.scope
		}
		if a.pid != b.pid {
			return a.pid < b.pid
		}
		return a.patternKind < b.patternKind
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave2Events(g.vadEvents)
		first := g.vadEvents[0]
		procDisp := orDash(wave2ProcessDisplay(first))
		prots := sortedMapKeys(g.protections)
		ranges := sortedMapKeys(g.ranges)

		supporting := make([]model.Event, 0, len(g.vadEvents)+len(g.thrEvents))
		supporting = append(supporting, g.vadEvents...)
		if len(g.thrEvents) > 0 {
			thrs := append([]model.Event(nil), g.thrEvents...)
			sortWave2Events(thrs)
			supporting = append(supporting, thrs...)
		}

		var title, desc string
		if k.patternKind == "module_stomping" {
			files := sortedMapKeys(g.files)
			title = fmt.Sprintf("Module stomping candidate in %s (PID %d)", truncate(procDisp, 90), k.pid)
			desc = fmt.Sprintf(
				"Process %s (PID %d) on host %s contained %d file-backed VAD region(s) flagged as module_stomping_candidate at %s.",
				truncate(procDisp, 120), k.pid, orDash(first.Host), len(g.vadEvents), fmtTime(first.Timestamp))
			if len(files) > 0 {
				desc += fmt.Sprintf(" Backing module(s): %s.", truncate(strings.Join(files, ", "), 180))
			}
			if len(prots) > 0 {
				desc += fmt.Sprintf(" Protection(s): %s.", truncate(strings.Join(prots, ", "), 100))
			}
			if len(ranges) > 0 {
				desc += fmt.Sprintf(" VPN range(s): %s.", truncate(strings.Join(ranges, ", "), 140))
			}
			desc += " Overwriting a legitimately mapped DLL with RWX or dirty private executable pages is characteristic of module stomping / DLL hollowing (T1055.001, T1620, T1027)."
		} else {
			title = fmt.Sprintf("Sleep obfuscation or unbacked executable thread in %s (PID %d)", truncate(procDisp, 80), k.pid)
			desc = fmt.Sprintf(
				"Process %s (PID %d) on host %s combined %d private/unbacked executable VAD region(s) with %d suspicious thread indicator(s) at %s.",
				truncate(procDisp, 120), k.pid, orDash(first.Host), len(g.vadEvents), len(g.thrEvents), fmtTime(first.Timestamp))
			if len(prots) > 0 {
				desc += fmt.Sprintf(" Protection(s): %s.", truncate(strings.Join(prots, ", "), 100))
			}
			if len(ranges) > 0 {
				desc += fmt.Sprintf(" VPN range(s): %s.", truncate(strings.Join(ranges, ", "), 140))
			}
			desc += " Corroborated private RWX/unbacked executable regions with suspicious threads indicate reflective implants or sleep obfuscation (Ekko/Foliage/Beacon) while excluding common JIT runtimes (T1055.001, T1620, T1027)."
		}

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1055.001", "T1620", "T1027"}, capEvents(supporting)))
	}
	return out
}

// ---------- Rule 9: FOR509 Cloud IMDS credential theft in RAM ----------

type memoryCloudIMDSCredentialTheft struct{}

func (memoryCloudIMDSCredentialTheft) ID() string { return "memory-cloud-imds-credential-theft" }

func (memoryCloudIMDSCredentialTheft) Inputs() model.EventFilter {
	return model.EventFilter{
		Types: []string{
			model.EventProcessCreate,
			model.EventMemoryConsole,
			eventMemoryProcessEnv,
			memoryEventLinuxEnvar,
			memoryEventCommandFragment,
			memoryEventStringIndicator,
		},
	}
}

type cloudIMDSPattern struct {
	provider string
	label    string
	re       *regexp.Regexp
}

var cloudIMDSPatterns = []cloudIMDSPattern{
	{
		provider: "AWS",
		label:    "AWS IMDS IAM security-credentials",
		re:       regexp.MustCompile(`(?i)169\.254\.169\.254(?::\d+)?/latest/meta-data/iam/security-credentials`),
	},
	{
		provider: "AWS",
		label:    "AWS IMDSv2 session token endpoint",
		re:       regexp.MustCompile(`(?i)169\.254\.169\.254(?::\d+)?/latest/api/token`),
	},
	{
		provider: "AWS ECS",
		label:    "AWS ECS task credentials endpoint (169.254.170.2)",
		re:       regexp.MustCompile(`(?i)\b169\.254\.170\.2(?::\d+)?(?:/|\b)`),
	},
	{
		provider: "Azure",
		label:    "Azure IMDS managed identity OAuth2 token",
		re:       regexp.MustCompile(`(?i)169\.254\.169\.254(?::\d+)?/metadata/identity/oauth2/token`),
	},
	{
		provider: "GCP",
		label:    "GCP Metadata service-account credentials",
		re:       regexp.MustCompile(`(?i)(?:metadata\.google\.internal|169\.254\.169\.254)(?::\d+)?/computeMetadata/v1/instance/service-accounts`),
	},
	{
		provider: "Alibaba Cloud",
		label:    "Alibaba Cloud IMDS RAM security-credentials",
		re:       regexp.MustCompile(`(?i)100\.100\.100\.200(?::\d+)?/latest/meta-data/ram/security-credentials`),
	},
}

var legitimateCloudGuestAgents = map[string]bool{
	"amazon-ssm-agent":            true,
	"amazon-ssm-agent.exe":        true,
	"ssm-agent-worker":            true,
	"ssm-agent-worker.exe":        true,
	"waagent":                     true,
	"walinuxagent":                true,
	"windowsazureguestagent.exe":  true,
	"google_guest_agent":          true,
	"gce-guest-agent":             true,
	"cloud-init":                  true,
	"ec2config":                   true,
	"ec2config.exe":               true,
	"ec2launch":                   true,
	"ec2launch.exe":               true,
}

var reCloudShellOrDownloader = regexp.MustCompile(`(?i)(?:^|[\s"'/\\;|&])(?:curl(?:\.exe)?|wget(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?|invoke-webrequest|invoke-restmethod|iwr|irm|python3?(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?)(?:\b|$)`)

var (
	reRedactBearerToken   = regexp.MustCompile(`(?i)(\bBearer\s+)([^\s"';}]+)`)
	reRedactAWSMetaToken  = regexp.MustCompile(`(?i)(X-aws-ec2-metadata-token\s*[:=]\s*['"]?)([^\s"';}]+)`)
	reRedactCloudEnvToken = regexp.MustCompile(`(?i)((?:AWS_SESSION_TOKEN|AWS_SECRET_ACCESS_KEY|ACCESS_TOKEN|BEARER_TOKEN)\s*[=:]\s*['"]?)([^\s"';}]+)`)
)

func redactCloudSnippet(raw string) string {
	s := cmdsem.Redact(raw)
	s = reRedactBearerToken.ReplaceAllString(s, `${1}<redacted>`)
	s = reRedactAWSMetaToken.ReplaceAllString(s, `${1}<redacted>`)
	s = reRedactCloudEnvToken.ReplaceAllString(s, `${1}<redacted>`)
	return s
}

func isMemorySourcedIMDSCandidate(e model.Event) bool {
	if e.ArtifactType == model.ArtifactMemoryAnalysis || e.ArtifactType == "memory_raw" {
		return true
	}
	return strings.HasPrefix(e.EventType, "memory_") || e.EventType == model.EventMemoryConsole
}

func imdsCandidateTexts(e model.Event) []string {
	fields := []string{
		e.CommandLine,
		e.Extra["env_value"],
		e.Extra["value"],
		e.Extra["snippet"],
		e.Extra["indicator"],
		e.Extra["command"],
		e.Extra["line"],
	}
	var out []string
	for _, f := range fields {
		if s := strings.TrimSpace(f); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (r memoryCloudIMDSCredentialTheft) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID   string
		host     string
		provider string
		pid      int64
	}
	type group struct {
		labels  map[string]bool
		snippet string
		events  []model.Event
	}

	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		switch e.EventType {
		case model.EventProcessCreate, model.EventMemoryConsole, eventMemoryProcessEnv,
			memoryEventLinuxEnvar, memoryEventCommandFragment, memoryEventStringIndicator:
		default:
			continue
		}
		if !isMemorySourcedIMDSCandidate(e) {
			continue
		}

		procBase := wave2ProcessBase(e)
		isGuestAgent := legitimateCloudGuestAgents[procBase]

		texts := imdsCandidateTexts(e)
		if len(texts) == 0 {
			continue
		}

		var matchedProvider, matchedLabel, matchedText string
		for _, txt := range texts {
			for _, pat := range cloudIMDSPatterns {
				if pat.re.MatchString(txt) {
					matchedProvider = pat.provider
					matchedLabel = pat.label
					matchedText = txt
					break
				}
			}
			if matchedProvider != "" {
				break
			}
		}
		if matchedProvider == "" {
			continue
		}

		// Enterprise anti-FP: skip legitimate cloud instance guest agents unless
		// the command/snippet invokes a shell/downloader utility.
		if isGuestAgent && !reCloudShellOrDownloader.MatchString(matchedText) {
			continue
		}

		pid, _ := wave2EventPID(e)
		k := key{
			caseID:   e.CaseID,
			host:     memoryWave2HostKey(e),
			provider: matchedProvider,
			pid:      pid,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				labels:  map[string]bool{},
				snippet: truncate(redactCloudSnippet(matchedText), 200),
			}
			groups[k] = g
			keys = append(keys, k)
		}
		g.labels[matchedLabel] = true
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
		if a.provider != b.provider {
			return a.provider < b.provider
		}
		return a.pid < b.pid
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave2Events(g.events)
		first := g.events[0]

		labels := sortedMapKeys(g.labels)
		procDisp := wave2ProcessDisplay(first)
		procPart := "memory artifact"
		if procDisp != "" && k.pid > 0 {
			procPart = fmt.Sprintf("%s (PID %d)", truncate(procDisp, 80), k.pid)
		} else if procDisp != "" {
			procPart = truncate(procDisp, 80)
		}

		title := fmt.Sprintf("Cloud IMDS credential retrieval (%s) in %s", k.provider, procPart)
		desc := fmt.Sprintf(
			"Memory evidence on host %s (%s, capture %s) contained %d indicator(s) targeting %s: %q. "+
				"Querying cloud Instance Metadata Service (IMDS) credential endpoints from host memory indicates temporary IAM/managed-identity token theft for cloud privilege escalation or lateral movement (T1552.005).",
			orDash(first.Host), procPart, fmtTime(first.Timestamp), len(g.events),
			strings.Join(labels, ", "), g.snippet)

		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1552.005"}, capEvents(g.events)))
	}
	return out
}
