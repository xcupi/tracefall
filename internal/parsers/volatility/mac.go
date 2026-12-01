package volatility

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/memory"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	maxMacFilterHookEventsPerPlugin = 500
	maxMacFileHandleEvents          = 500
	maxMacEnvarEvents               = 2000
)

var macDyldInsertRE = regexp.MustCompile(`(?i)(?:^|\s)(DYLD_INSERT_LIBRARIES)=("([^"]*)"|'([^']*)'|(\S+))`)

var macSecurityEnvExact = map[string]bool{
	"HTTP_PROXY":        true,
	"HTTPS_PROXY":       true,
	"ALL_PROXY":         true,
	"NO_PROXY":          true,
	"PYTHONSTARTUP":     true,
	"PYTHONPATH":        true,
	"NODE_OPTIONS":      true,
	"JAVA_TOOL_OPTIONS": true,
	"BASH_ENV":          true,
	"ENV":               true,
	"PROMPT_COMMAND":    true,
	"HISTFILE":          true,
	"HISTCONTROL":       true,
	"SSH_CLIENT":        true,
	"SSH_CONNECTION":    true,
	"SUDO_USER":         true,
	"SUDO_COMMAND":      true,
}

func hasMacPlugins(rowsOf map[string][]map[string]any) bool {
	for k := range rowsOf {
		if strings.HasPrefix(k, "mac_") {
			return true
		}
	}
	return false
}

func parseMacAnalysis(
	a memory.Analysis,
	rowsOf map[string][]map[string]any,
	pluginName map[string]string,
	statuses, failed []string,
) (parsers.ParseResult, error) {
	snapshot, snapshotBasis, haveSnapshot := resolveMacSnapshotTime(a, rowsOf)

	var out parsers.ParseResult
	skipped := 0
	truncated := false
	add := func(ev model.Event, raw string) {
		if len(out.Events) >= maxEvents {
			truncated = true
			return
		}
		ev.ArtifactType, ev.Parser = model.ArtifactMemoryAnalysis, parserName
		if ev.Extra == nil {
			ev.Extra = map[string]string{}
		}
		ev.Extra["evidence_kind"] = "memory"
		ev.Extra["memory_os"] = "macos"
		for k, v := range ev.Extra {
			ev.Extra[k] = clip(v, maxExtraLen)
		}
		ev.ProcessName, ev.ProcessPath = clip(ev.ProcessName, maxFieldLen), clip(ev.ProcessPath, maxFieldLen)
		ev.ParentProcessName, ev.CommandLine = clip(ev.ParentProcessName, maxFieldLen), clip(ev.CommandLine, maxFieldLen)
		ev.NetworkSource, ev.NetworkDest, ev.FilePath = clip(ev.NetworkSource, 256), clip(ev.NetworkDest, 256), clip(ev.FilePath, maxFieldLen)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ev.SourceReference, Raw: raw})
	}

	// ---- 1. Processes (mac_pslist + mac_psaux + mac_pstree)
	pstreeRows := flattenTreeRows(rowsOf["mac_pstree"])
	psauxRows := rowsOf["mac_psaux"]
	pslistRows := rowsOf["mac_pslist"]

	argsByPID := map[int64]string{}
	for _, r := range psauxRows {
		pid, ok := firstPID(r)
		if !ok {
			continue
		}
		args := strings.TrimSpace(firstStr(r, "ARGS", "Args", "Command", "Command Line", "Cmdline"))
		if args != "" {
			if _, exists := argsByPID[pid]; !exists {
				argsByPID[pid] = args
			}
		}
	}

	ppidByPID := map[int64]int64{}
	nameByPID := map[int64]string{}
	collectProcMeta := func(rows []map[string]any) {
		for _, r := range rows {
			pid, ok := firstPID(r)
			if !ok {
				continue
			}
			if _, exists := nameByPID[pid]; !exists {
				if name := normalizePlaceholder(firstStr(r, "Process", "Name", "COMM", "Comm", "ImageFileName")); name != "" {
					nameByPID[pid] = name
				}
			}
			if _, exists := ppidByPID[pid]; !exists {
				if k, ok := lookupAnyField(r, "PPID", "Ppid", "Parent PID", "ParentPID"); ok {
					if ppid, ok := intv(r, k); ok && ppid >= 0 {
						ppidByPID[pid] = ppid
					}
				}
			}
		}
	}
	collectProcMeta(pslistRows)
	collectProcMeta(pstreeRows)
	collectProcMeta(psauxRows)

	emittedPID := map[int64]bool{}
	emitMacProcess := func(rows []map[string]any, plug, memSource string) {
		for i, r := range rows {
			pid, ok := firstPID(r)
			if !ok {
				skipped++
				continue
			}
			if emittedPID[pid] {
				continue
			}
			emittedPID[pid] = true

			ppid := ppidByPID[pid]
			if k, ok := lookupAnyField(r, "PPID", "Ppid", "Parent PID", "ParentPID"); ok {
				if v, ok := intv(r, k); ok && v >= 0 {
					ppid = v
				}
			}
			procName := normalizePlaceholder(firstStr(r, "Process", "Name", "COMM", "Comm", "ImageFileName"))
			if procName == "" {
				procName = nameByPID[pid]
			}
			ts := snapshot
			basis := snapshotBasis
			if ct, hasCT := firstTime(r, "Start Time", "CreateTime", "StartTime", "Creation Time", "CREATION TIME"); hasCT {
				ts = ct
				basis = "process_create_time"
			} else if !haveSnapshot {
				skipped++
				continue
			}

			rawCmd := argsByPID[pid]
			if rawCmd == "" {
				rawCmd = strings.TrimSpace(firstStr(r, "ARGS", "Args", "Command", "Command Line", "Cmdline"))
			}
			cleanCmd, cmdRedacted := redactSecretString(rawCmd)
			procPath := normalizePlaceholder(firstStr(r, "Path", "Process Path", "File Path"))
			if procPath == "" {
				if tok := firstToken(cleanCmd); strings.HasPrefix(tok, "/") {
					procPath = tok
				}
			}
			procPath, _ = redactSecretString(procPath)

			uidStr := normalizePlaceholder(firstStr(r, "UID", "Uid", "EUID", "Euid"))
			gidStr := normalizePlaceholder(firstStr(r, "GID", "Gid", "EGID", "Egid"))
			userStr := normalizePlaceholder(firstStr(r, "User", "Username"))
			if userStr == "" && uidStr != "" {
				userStr = uidStr
			}

			extra := map[string]string{
				"memory_source":   memSource,
				"timestamp_basis": basis,
				"comm":            clip(procName, 256),
				"uid":             clip(uidStr, 64),
				"gid":             clip(gidStr, 64),
				"offset":          firstHexNorm(r, "OFFSET", "Offset", "OFFSET (V)"),
			}
			if uidStr == "0" || strings.EqualFold(userStr, "root") {
				extra["is_root"] = "true"
			}
			if cmdRedacted {
				extra["secret_redacted"] = "true"
			}

			rawRow := sanitizeRowStrings(r)
			ev := model.Event{
				Timestamp:         ts,
				EventType:         model.EventProcessCreate,
				User:              clip(userStr, 256),
				PID:               pid,
				PPID:              ppid,
				ProcessName:       clip(procName, 256),
				ProcessPath:       clip(procPath, maxFieldLen),
				ParentProcessName: clip(nameByPID[ppid], 256),
				CommandLine:       clip(cleanCmd, maxFieldLen),
				Confidence:        0.9,
				SourceReference:   sourceRef(plug, i, pid),
				Extra:             extra,
			}
			add(ev, rawJSON(plug, rawRow))
		}
	}

	pslistPlugin := pluginName["mac_pslist"]
	if pslistPlugin == "" {
		pslistPlugin = "mac.pslist.PsList"
	}
	pstreePlugin := pluginName["mac_pstree"]
	if pstreePlugin == "" {
		pstreePlugin = "mac.pstree.PsTree"
	}
	psauxPlugin := pluginName["mac_psaux"]
	if psauxPlugin == "" {
		psauxPlugin = "mac.psaux.PsAux"
	}
	emitMacProcess(pslistRows, pslistPlugin, "mac.pslist")
	emitMacProcess(pstreeRows, pstreePlugin, "mac.pstree")
	emitMacProcess(psauxRows, psauxPlugin, "mac.psaux")

	// ---- 2. Network sockets (mac_netstat)
	netPlugin := pluginName["mac_netstat"]
	if netPlugin == "" {
		netPlugin = "mac.netstat.Netstat"
	}
	for i, r := range rowsOf["mac_netstat"] {
		if !haveSnapshot {
			skipped++
			continue
		}
		proto := normalizePlaceholder(firstStr(r, "Proto", "Protocol"))
		protoUpper := strings.ToUpper(proto)
		localIP := normalizePlaceholder(firstStr(r, "Local IP", "Local Addr", "LocalAddr", "Source Addr"))
		remoteIP := normalizePlaceholder(firstStr(r, "Remote IP", "Remote Addr", "ForeignAddr", "Destination Addr"))
		if strings.Contains(protoUpper, "UNIX") || strings.EqualFold(protoUpper, "LOCAL") {
			if localIP == "" || strings.HasPrefix(localIP, "/") {
				continue
			}
		}
		lport, _ := firstInt(r, "Local Port", "LocalPort", "Source Port")
		rport, _ := firstInt(r, "Remote Port", "RemotePort", "ForeignPort", "Destination Port")
		pid, _ := firstPID(r)
		procName := normalizePlaceholder(firstStr(r, "Process", "Process Name", "Owner", "COMM"))
		if procName == "" && pid > 0 {
			procName = nameByPID[pid]
		}
		state := normalizePlaceholder(firstStr(r, "State"))

		ev := model.Event{
			Timestamp:       snapshot,
			PID:             pid,
			ProcessName:     clip(procName, 256),
			NetworkSource:   localIP,
			Confidence:      0.85,
			SourceReference: fmt.Sprintf("%s row %d", netPlugin, i),
			Extra: map[string]string{
				"timestamp_basis": snapshotBasis,
				"protocol":        clip(proto, 32),
				"state":           clip(state, 32),
				"local_port":      strconv.FormatInt(lport, 10),
				"memory_source":   "mac.netstat",
			},
		}
		if strings.EqualFold(state, "LISTEN") || remoteIP == "" || remoteIP == "*" || remoteIP == "0.0.0.0" || remoteIP == "::" || rport <= 0 || rport > 65535 {
			ev.EventType = model.EventNetworkListener
		} else {
			ev.EventType = model.EventNetworkConnection
			ev.NetworkDest = remoteIP
			ev.NetworkDestPort = int(rport)
		}
		add(ev, rawJSON(netPlugin, sanitizeRowStrings(r)))
	}

	// ---- 3. Bash history in memory (mac_bash)
	bashPlugin := pluginName["mac_bash"]
	if bashPlugin == "" {
		bashPlugin = "mac.bash.Bash"
	}
	for i, r := range rowsOf["mac_bash"] {
		rawCmd := strings.TrimSpace(firstStr(r, "Command", "Cmd"))
		if rawCmd == "" {
			skipped++
			continue
		}
		pid, _ := firstPID(r)
		ts := snapshot
		basis := snapshotBasis
		cmdTimeRaw := firstStr(r, "CommandTime", "Time", "Timestamp")
		if ct, hasCT := parseTime(cmdTimeRaw); hasCT {
			ts = ct
			basis = "bash_history_command_time"
		} else if !haveSnapshot {
			skipped++
			continue
		}
		cleanCmd, cmdRedacted := redactSecretString(rawCmd)
		procName := normalizePlaceholder(firstStr(r, "Process", "Name", "COMM"))
		if procName == "" && pid > 0 {
			procName = nameByPID[pid]
		}
		extra := map[string]string{
			"timestamp_basis": basis,
			"console_source":  "mac.bash",
			"command_time":    clip(cmdTimeRaw, 64),
			"memory_source":   "mac.bash",
		}
		if cmdRedacted {
			extra["secret_redacted"] = "true"
		}
		add(model.Event{
			Timestamp:       ts,
			EventType:       model.EventMemoryConsole,
			PID:             pid,
			ProcessName:     clip(procName, 256),
			CommandLine:     clip(cleanCmd, maxFieldLen),
			Confidence:      0.9,
			SourceReference: sourceRef(bashPlugin, i, pid),
			Extra:           extra,
		}, rawJSON(bashPlugin, sanitizeRowStrings(r)))
	}

	// ---- 4. Loaded kernel extensions (mac_lsmod -> EventMemoryMacKernelExtension)
	lsmodPlugin := pluginName["mac_lsmod"]
	if lsmodPlugin == "" {
		lsmodPlugin = "mac.lsmod.Lsmod"
	}
	for i, r := range rowsOf["mac_lsmod"] {
		if !haveSnapshot {
			skipped++
			continue
		}
		kextName := normalizePlaceholder(firstStr(r, "Name", "Kext Name", "Module", "Module Name"))
		addr := firstHexNorm(r, "Offset", "Address", "Base", "Load Address")
		size := normalizePlaceholder(firstStr(r, "Size", "Code Size"))
		if kextName == "" && addr == "" {
			skipped++
			continue
		}
		isApple := strings.HasPrefix(strings.ToLower(kextName), "com.apple.")
		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"kext_name":       clip(kextName, 256),
			"address":         clip(addr, 64),
			"size":            clip(size, 64),
			"is_apple_kext":   strconv.FormatBool(isApple),
			"memory_source":   "mac.lsmod",
			"claim_note":      "Loaded macOS kernel extension (kext) observed in memory at capture. Third-party or unsigned kexts warrant review alongside Apple system extensions.",
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryMacKernelExtension,
			ProcessName:     clip(kextName, 256),
			Confidence:      0.9,
			SourceReference: fmt.Sprintf("%s row %d", lsmodPlugin, i),
			Extra:           extra,
		}, rawJSON(lsmodPlugin, sanitizeRowStrings(r)))
	}

	// ---- 5. Kernel table hooks (mac_check_syscall, mac_check_trap_table, mac_check_sysctl)
	mapMacKernelHooks(rowsOf["mac_check_syscall"], pluginName["mac_check_syscall"], "mac.check_syscall.Check_syscall", "mac.check_syscall", "syscall", snapshot, snapshotBasis, haveSnapshot, add, &skipped)
	mapMacKernelHooks(rowsOf["mac_check_trap_table"], pluginName["mac_check_trap_table"], "mac.check_trap_table.Check_trap_table", "mac.check_trap_table", "trap_table", snapshot, snapshotBasis, haveSnapshot, add, &skipped)
	mapMacKernelHooks(rowsOf["mac_check_sysctl"], pluginName["mac_check_sysctl"], "mac.check_sysctl.Check_sysctl", "mac.check_sysctl", "sysctl", snapshot, snapshotBasis, haveSnapshot, add, &skipped)

	// ---- 6. Kernel filter/timer hooks (mac_kauth_listeners, mac_socket_filters, mac_timers)
	mapMacFilterHooks(rowsOf["mac_kauth_listeners"], pluginName["mac_kauth_listeners"], "mac.kauth_listeners.Kauth_listeners", "mac.kauth_listeners", "kauth_listener", snapshot, snapshotBasis, haveSnapshot, add, &skipped)
	mapMacFilterHooks(rowsOf["mac_socket_filters"], pluginName["mac_socket_filters"], "mac.socket_filters.Socket_filters", "mac.socket_filters", "socket_filter", snapshot, snapshotBasis, haveSnapshot, add, &skipped)
	mapMacFilterHooks(rowsOf["mac_timers"], pluginName["mac_timers"], "mac.timers.Timers", "mac.timers", "timer", snapshot, snapshotBasis, haveSnapshot, add, &skipped)

	// ---- 7. mac_malfind -> EventMemoryMacMalfind
	mapMacMalfind(rowsOf["mac_malfind"], pluginName["mac_malfind"], snapshot, snapshotBasis, haveSnapshot, nameByPID, add, &skipped)

	// ---- 8. mac_lsof -> EventMemoryMacFileHandle (noise-filtered)
	mapMacLsof(rowsOf["mac_lsof"], pluginName["mac_lsof"], snapshot, snapshotBasis, haveSnapshot, nameByPID, add, &skipped)

	// ---- 9. mac_envars + DYLD_INSERT_LIBRARIES from mac_psaux -> EventMemoryMacEnvar
	mapMacEnvars(rowsOf["mac_envars"], pluginName["mac_envars"], psauxRows, psauxPlugin, snapshot, snapshotBasis, haveSnapshot, nameByPID, add, &skipped)

	// ---- 10. FOR518: mac_ifconfig -> host_ips on snapshot summary
	var hostIPs []string
	var promiscIfaces []string
	seenIP := map[string]bool{}
	seenPromisc := map[string]bool{}
	for _, r := range rowsOf["mac_ifconfig"] {
		iface := normalizePlaceholder(firstStr(r, "Interface", "Name", "Iface"))
		ip := normalizePlaceholder(firstStr(r, "IP Address", "IP", "Address"))
		if isTruthy(firstStr(r, "Promiscuous")) && iface != "" && !seenPromisc[iface] {
			seenPromisc[iface] = true
			promiscIfaces = append(promiscIfaces, iface)
		}
		if ip == "" || ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0" || strings.HasPrefix(ip, "127.") {
			continue
		}
		if strings.EqualFold(iface, "lo") || strings.EqualFold(iface, "lo0") {
			continue
		}
		entry := ip
		if iface != "" {
			entry = iface + ":" + ip
		}
		if seenIP[entry] {
			continue
		}
		seenIP[entry] = true
		hostIPs = append(hostIPs, entry)
	}
	sort.Strings(hostIPs)
	sort.Strings(promiscIfaces)

	// ---- 11. Snapshot summary event
	if haveSnapshot {
		darwinBanner := firstNonEmptyInfo(a.Info, "DarwinBanner", "MacBanner", "KernelBanner", "Banner", "OSVersion")
		extra := map[string]string{
			"timestamp_basis":    snapshotBasis,
			"memory_os":          "macos",
			"volatility_version": a.Volatility,
			"isolation":          a.Isolation,
			"image_name":         clip(a.ImageName, 256),
			"image_size":         strconv.FormatInt(a.ImageSize, 10),
			"darwin_banner":      clip(darwinBanner, 512),
			"plugins":            strings.Join(statuses, ","),
			"skipped_rows":       strconv.Itoa(skipped),
		}
		if len(hostIPs) > 0 {
			extra["host_ips"] = strings.Join(hostIPs, ", ")
		}
		if len(promiscIfaces) > 0 {
			extra["promiscuous_interfaces"] = strings.Join(promiscIfaces, ", ")
		}
		if len(failed) > 0 {
			sort.Strings(failed)
			extra["plugins_failed"] = strings.Join(failed, ",")
		}
		if truncated {
			extra["truncated"] = fmt.Sprintf("event cap %d reached", maxEvents)
		}
		ev := model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemorySnapshot,
			Confidence:      1.0,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			SourceReference: "mac.info",
			Extra:           extra,
		}
		ev.Extra["evidence_kind"] = "memory"
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: "mac.info", Raw: rawJSON("mac.info", infoRow(a.Info))})
	}

	return out, nil
}

// resolveMacSnapshotTime resolves the best honest UTC snapshot timestamp for a
// macOS memory analysis: latest valid timestamp from mac_bash or mac_pslist,
// falling back to a.CollectedAt (labelled memory_collected_at).
func resolveMacSnapshotTime(a memory.Analysis, rowsOf map[string][]map[string]any) (time.Time, string, bool) {
	var best time.Time
	basis := ""

	if t, ok := parseTime(a.Info["SystemTime"]); ok {
		best = t
		basis = "system_clock_in_image"
	}
	for _, r := range rowsOf["mac_bash"] {
		if t, ok := firstTime(r, "CommandTime", "Time", "Timestamp"); ok && t.After(best) {
			best = t
			basis = "mac_latest_bash_time"
		}
	}
	for _, r := range rowsOf["mac_pslist"] {
		if t, ok := firstTime(r, "Start Time", "CreateTime", "StartTime", "Creation Time", "CREATION TIME"); ok && t.After(best) {
			best = t
			basis = "mac_latest_process_time"
		}
	}
	if best.IsZero() && !a.CollectedAt.IsZero() {
		ct := a.CollectedAt.UTC()
		if ct.Year() >= 1990 && ct.Year() <= 2100 {
			return ct, "memory_collected_at", true
		}
	}
	if best.IsZero() {
		return time.Time{}, "", false
	}
	return best, basis, true
}

func firstNonEmptyInfo(info map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(info[k]); v != "" {
			return v
		}
	}
	return ""
}

func firstTime(r map[string]any, keys ...string) (time.Time, bool) {
	if k, ok := lookupAnyField(r, keys...); ok {
		return timeOf(r, k)
	}
	return time.Time{}, false
}

func firstInt(r map[string]any, keys ...string) (int64, bool) {
	if k, ok := lookupAnyField(r, keys...); ok {
		return intv(r, k)
	}
	return 0, false
}

func flattenTreeRows(rows []map[string]any) []map[string]any {
	if len(rows) == 0 {
		return nil
	}
	var out []map[string]any
	var walk func([]map[string]any)
	walk = func(list []map[string]any) {
		for _, r := range list {
			if r == nil {
				continue
			}
			out = append(out, r)
			if rawChildren, ok := r["__children"]; ok {
				switch ch := rawChildren.(type) {
				case []any:
					var sub []map[string]any
					for _, item := range ch {
						if m, ok := item.(map[string]any); ok {
							sub = append(sub, m)
						}
					}
					walk(sub)
				case []map[string]any:
					walk(ch)
				}
			}
		}
	}
	walk(rows)
	return out
}

func isCoreMacKernelModule(mod string) bool {
	m := strings.ToLower(normalizePlaceholder(mod))
	switch m {
	case "__kernel__", "mach_kernel", "kernel":
		return true
	}
	return false
}

func isMacSymbolAnomalous(sym string, requireNonEmpty bool) bool {
	s := strings.ToLower(normalizePlaceholder(sym))
	if s == "" {
		return requireNonEmpty
	}
	return strings.Contains(s, "unknown") || strings.Contains(s, "hooked")
}

func mapMacKernelHooks(
	rows []map[string]any,
	plugin string,
	defaultPlugin string,
	memSource string,
	hookType string,
	snapshot time.Time,
	snapshotBasis string,
	haveSnapshot bool,
	add func(model.Event, string),
	skipped *int,
) {
	if len(rows) == 0 {
		return
	}
	if !haveSnapshot {
		*skipped += len(rows)
		return
	}
	if plugin == "" {
		plugin = defaultPlugin
	}
	for i, r := range rows {
		mod := normalizePlaceholder(firstStr(r, "Module", "Handler Module", "Owner"))
		sym := normalizePlaceholder(firstStr(r, "Symbol", "Handler Symbol", "Handler", "Function"))
		addr := firstHexNorm(r, "Handler Address", "Address", "Table Address", "Offset")
		idx := normalizePlaceholder(firstStr(r, "Index", "Number", "Table Index"))
		name := normalizePlaceholder(firstStr(r, "Name", "Sysctl Name", "Table Name"))
		hooked := isTruthy(firstStr(r, "Hooked"))

		if mod == "" && sym == "" && addr == "" && idx == "" && name == "" {
			*skipped++
			continue
		}

		// Suppress benign core kernel entries whose module is __kernel__/mach_kernel/kernel
		// and whose symbol is valid and not marked HOOKED/UNKNOWN.
		if !hooked && isCoreMacKernelModule(mod) && !isMacSymbolAnomalous(sym, true) {
			continue
		}

		rawRow := sanitizeRowStrings(r)
		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"hook_type":       hookType,
			"table_name":      clip(normalizePlaceholder(firstStr(r, "Table Name")), 128),
			"name":            clip(name, 256),
			"index":           clip(idx, 64),
			"address":         clip(addr, 64),
			"module":          clip(mod, 256),
			"symbol":          clip(sym, 256),
			"memory_source":   memSource,
			"claim_note":      "Anomalous macOS kernel table entry observed in memory at capture (unbacked, non-core module, or flagged symbol). Syscall, Mach trap table, and sysctl hooks outside core kernel modules can indicate a macOS rootkit.",
		}
		if hooked {
			extra["hooked"] = "true"
		}
		procName := mod
		if procName == "" {
			procName = name
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryMacKernelHook,
			ProcessName:     clip(procName, 256),
			Confidence:      0.9,
			SourceReference: fmt.Sprintf("%s row %d", plugin, i),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
	}
}

func mapMacFilterHooks(
	rows []map[string]any,
	plugin string,
	defaultPlugin string,
	memSource string,
	filterType string,
	snapshot time.Time,
	snapshotBasis string,
	haveSnapshot bool,
	add func(model.Event, string),
	skipped *int,
) {
	if len(rows) == 0 {
		return
	}
	if !haveSnapshot {
		*skipped += len(rows)
		return
	}
	if plugin == "" {
		plugin = defaultPlugin
	}
	emitted := 0
	for i, r := range rows {
		if emitted >= maxMacFilterHookEventsPerPlugin {
			break
		}
		mod := normalizePlaceholder(firstStr(r, "Module", "Owner", "Kext"))
		sym := normalizePlaceholder(firstStr(r, "Symbol", "Function", "Callback", "Handler Symbol"))
		addr := firstHexNorm(r, "Callback Address", "Handler", "Handler Address", "Address", "Function Address")
		name := normalizePlaceholder(firstStr(r, "Name", "Filter Name", "Filter", "Scope"))
		hooked := isTruthy(firstStr(r, "Hooked"))

		if mod == "" && sym == "" && addr == "" && name == "" {
			*skipped++
			continue
		}

		// Suppress core kernel and Apple first-party kexts unless explicitly hooked/flagged.
		isAppleOrCore := isCoreMacKernelModule(mod) || strings.HasPrefix(strings.ToLower(mod), "com.apple.")
		if !hooked && !isUnknownModule(mod) && isAppleOrCore && !isMacSymbolAnomalous(sym, false) {
			continue
		}

		rawRow := sanitizeRowStrings(r)
		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"filter_type":     filterType,
			"name":            clip(name, 256),
			"address":         clip(addr, 64),
			"module":          clip(mod, 256),
			"symbol":          clip(sym, 256),
			"memory_source":   memSource,
			"claim_note":      "Anomalous macOS kernel callback/filter hook observed in memory at capture (unbacked/unknown module or non-Apple kernel extension). Kauth listeners, socket filters, and kernel timers can monitor or tamper with file, process, or network operations.",
		}
		if hooked {
			extra["hooked"] = "true"
		}
		procName := mod
		if procName == "" {
			procName = name
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryMacFilterHook,
			ProcessName:     clip(procName, 256),
			Confidence:      0.85,
			SourceReference: fmt.Sprintf("%s row %d", plugin, i),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
		emitted++
	}
}

func mapMacMalfind(
	rows []map[string]any,
	plugin string,
	snapshot time.Time,
	snapshotBasis string,
	haveSnapshot bool,
	nameByPID map[int64]string,
	add func(model.Event, string),
	skipped *int,
) {
	if len(rows) == 0 {
		return
	}
	if !haveSnapshot {
		*skipped += len(rows)
		return
	}
	if plugin == "" {
		plugin = "mac.malfind.Malfind"
	}
	seen := map[string]bool{}
	for i, r := range rows {
		pid, ok := firstPID(r)
		if !ok {
			*skipped++
			continue
		}
		procName := normalizePlaceholder(firstStr(r, "Process", "Name", "COMM"))
		if procName == "" && nameByPID != nil {
			procName = nameByPID[pid]
		}
		startVPN := firstHexNorm(r, "Start", "Start VPN", "Start Addr", "StartAddr")
		endVPN := firstHexNorm(r, "End", "End VPN", "End Addr", "EndAddr")
		key := strconv.FormatInt(pid, 10) + "|" + startVPN + "|" + endVPN
		if startVPN != "" && seen[key] {
			continue
		}
		seen[key] = true

		protection := normalizePlaceholder(firstStr(r, "Protection", "Flags", "Perms"))
		hexdump, _ := redactSecretString(strings.TrimSpace(firstStr(r, "Hexdump", "Hex")))
		disasm, _ := redactSecretString(strings.TrimSpace(firstStr(r, "Disasm", "Disassembly")))
		rawRow := sanitizeRowStrings(r)

		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"pid":             strconv.FormatInt(pid, 10),
			"process":         clip(procName, 256),
			"start_vpn":       clip(startVPN, 64),
			"end_vpn":         clip(endVPN, 64),
			"protection":      clip(protection, 64),
			"hexdump":         clip(hexdump, 400),
			"disasm":          clip(disasm, 600),
			"memory_source":   "mac.malfind",
			"claim_note":      "macOS malfind reported a private or suspicious executable memory region at capture. Private executable memory is a heuristic indicator that can reflect code injection or benign JIT-compiled code.",
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryMacMalfind,
			PID:             pid,
			ProcessName:     clip(procName, 256),
			Confidence:      0.6,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
	}
}

func classifyMacFileHandleAnomaly(rawPath string) string {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return ""
	}
	lower := strings.ToLower(p)

	// Skip obvious noisy/non-executable descriptors.
	for _, skip := range []string{"anon_inode", "/dev/null", "/dev/random", "/dev/urandom", "/var/log/"} {
		if strings.Contains(lower, skip) {
			return ""
		}
	}

	isDeleted := strings.HasSuffix(lower, "(deleted)")
	trimmed := strings.TrimSpace(strings.TrimSuffix(lower, "(deleted)"))
	base := path.Base(trimmed)

	// 1. Deleted binary / executable handle.
	if isDeleted {
		for _, skipExt := range []string{".db", ".sqlite", ".sqlite3", ".shm", ".wal", ".log", ".db-shm", ".db-wal"} {
			if strings.HasSuffix(trimmed, skipExt) {
				return ""
			}
		}
		return "deleted_binary"
	}

	inSuspiciousDir := hasAnyPrefix(trimmed, "/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/users/shared/")

	// 2. Hidden dot-executables (e.g., /tmp/.hidden, /var/tmp/.agent, or hidden dylib/script).
	if strings.HasPrefix(base, ".") && base != "." && base != ".." {
		switch base {
		case ".ds_store", ".localized", ".cfusertextencoding", ".trash",
			".x11-unix", ".x0-lock", ".font-unix", ".ice-unix":
			return ""
		}
		if inSuspiciousDir {
			return "hidden_dot_executable"
		}
		switch path.Ext(base) {
		case ".dylib", ".so", ".sh", ".py", ".pl", ".rb", ".command", ".macho", ".bin":
			return "hidden_dot_executable"
		}
	}

	// 3. Executables / scripts / dylibs in /tmp/, /var/tmp/, or /Users/Shared/.
	if inSuspiciousDir {
		ext := path.Ext(base)
		switch ext {
		case ".txt", ".log", ".json", ".xml", ".csv", ".png", ".jpg", ".jpeg", ".pdf",
			".tmp", ".lock", ".lck", ".pid", ".sock", ".plist", ".db", ".sqlite", ".sqlite3", ".cache", ".shm", ".wal":
			return ""
		case ".sh", ".py", ".pl", ".rb", ".dylib", ".so", ".command", ".pkg", ".dmg", ".app", ".bin", ".out", ".macho", "":
			return "temp_executable"
		}
	}

	return ""
}

func mapMacLsof(
	rows []map[string]any,
	plugin string,
	snapshot time.Time,
	snapshotBasis string,
	haveSnapshot bool,
	nameByPID map[int64]string,
	add func(model.Event, string),
	skipped *int,
) {
	if len(rows) == 0 {
		return
	}
	if !haveSnapshot {
		*skipped += len(rows)
		return
	}
	if plugin == "" {
		plugin = "mac.lsof.Lsof"
	}
	emitted := 0
	for i, r := range rows {
		if emitted >= maxMacFileHandleEvents {
			break
		}
		pid, ok := firstPID(r)
		if !ok {
			*skipped++
			continue
		}
		rawPath := normalizePlaceholder(firstStr(r, "File Path", "Path", "FilePath", "Name"))
		if rawPath == "" {
			continue
		}
		anomaly := classifyMacFileHandleAnomaly(rawPath)
		if anomaly == "" {
			continue
		}
		procName := normalizePlaceholder(firstStr(r, "Process", "Name", "COMM"))
		if procName == "" && nameByPID != nil {
			procName = nameByPID[pid]
		}
		fd := normalizePlaceholder(firstStr(r, "FD", "File Descriptor", "Fd"))
		cleanPath, _ := redactSecretString(rawPath)
		rawRow := sanitizeRowStrings(r)

		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"pid":             strconv.FormatInt(pid, 10),
			"process":         clip(procName, 256),
			"fd":              clip(fd, 64),
			"path":            clip(cleanPath, maxFieldLen),
			"anomaly":         anomaly,
			"memory_source":   "mac.lsof",
			"claim_note":      "Anomalous macOS open file handle observed in memory at capture (deleted binary, hidden dot-file executable, or executable in /tmp, /var/tmp, or /Users/Shared).",
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryMacFileHandle,
			PID:             pid,
			ProcessName:     clip(procName, 256),
			FilePath:        clip(cleanPath, maxFieldLen),
			Confidence:      0.85,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
		emitted++
	}
}

func isSecurityRelevantMacEnvar(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	if strings.HasPrefix(upper, "DYLD_") || strings.HasPrefix(upper, "LD_") {
		return true
	}
	if macSecurityEnvExact[upper] {
		return true
	}
	return isSecretEnvVarName(upper)
}

func redactMacEnvarRow(r map[string]any, valKey, outVal string) map[string]any {
	cp := make(map[string]any, len(r))
	for k, v := range r {
		cp[k] = v
	}
	if valKey != "" {
		cp[valKey] = outVal
	}
	return sanitizeRowStrings(cp)
}

func mapMacEnvars(
	rows []map[string]any,
	plugin string,
	psauxRows []map[string]any,
	psauxPlugin string,
	snapshot time.Time,
	snapshotBasis string,
	haveSnapshot bool,
	nameByPID map[int64]string,
	add func(model.Event, string),
	skipped *int,
) {
	if len(rows) == 0 && len(psauxRows) == 0 {
		return
	}
	if !haveSnapshot {
		*skipped += len(rows)
		return
	}
	if plugin == "" {
		plugin = "mac.envars.Envars"
	}
	emitted := 0
	seen := map[string]bool{}

	for i, r := range rows {
		if emitted >= maxMacEnvarEvents {
			break
		}
		pid, ok := firstPID(r)
		if !ok {
			*skipped++
			continue
		}
		key := normalizePlaceholder(firstStr(r, "Key", "KEY", "Variable", "Name"))
		if key == "" {
			*skipped++
			continue
		}
		if !isSecurityRelevantMacEnvar(key) {
			continue
		}
		valKey, _ := lookupAnyField(r, "Value", "VALUE", "Val")
		rawVal := ""
		if valKey != "" {
			rawVal = str(r, valKey)
		}

		redacted := false
		outVal := rawVal
		if isSecretEnvVarName(key) {
			outVal = "[REDACTED]"
			redacted = true
		} else {
			outVal, redacted = redactSecretString(rawVal)
		}

		dedupKey := strconv.FormatInt(pid, 10) + "|" + strings.ToUpper(key) + "|" + outVal
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		procName := normalizePlaceholder(firstStr(r, "Process", "Name", "COMM", "Comm"))
		if procName == "" && nameByPID != nil {
			procName = nameByPID[pid]
		}

		rawRow := sanitizeRowStrings(r)
		if redacted {
			rawRow = redactMacEnvarRow(r, valKey, outVal)
		}

		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"pid":             strconv.FormatInt(pid, 10),
			"process":         clip(procName, 256),
			"env_key":         clip(key, 256),
			"env_value":       clip(outVal, maxExtraLen),
			"memory_source":   "mac.envars",
			"claim_note":      "Security-relevant environment variable observed in macOS process memory at capture (DYLD_*, LD_*, proxy, runtime hooks, or secret-named variable with redacted value).",
		}
		if redacted {
			extra["secret_redacted"] = "true"
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryMacEnvar,
			PID:             pid,
			ProcessName:     clip(procName, 256),
			Confidence:      0.85,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
		emitted++
	}

	// Also extract DYLD_INSERT_LIBRARIES=<value> observed in mac_psaux command lines.
	if psauxPlugin == "" {
		psauxPlugin = "mac.psaux.PsAux"
	}
	for i, r := range psauxRows {
		if emitted >= maxMacEnvarEvents {
			break
		}
		pid, ok := firstPID(r)
		if !ok {
			continue
		}
		args := strings.TrimSpace(firstStr(r, "ARGS", "Args", "Command", "Command Line", "Cmdline"))
		if args == "" || !strings.Contains(strings.ToUpper(args), "DYLD_INSERT_LIBRARIES=") {
			continue
		}
		for _, m := range macDyldInsertRE.FindAllStringSubmatch(args, -1) {
			rawVal := m[3]
			if rawVal == "" {
				rawVal = m[4]
			}
			if rawVal == "" {
				rawVal = m[5]
			}
			outVal, redacted := redactSecretString(rawVal)
			dedupKey := strconv.FormatInt(pid, 10) + "|DYLD_INSERT_LIBRARIES|" + outVal
			if seen[dedupKey] {
				continue
			}
			seen[dedupKey] = true

			procName := normalizePlaceholder(firstStr(r, "Process", "Name", "COMM", "Comm"))
			if procName == "" && nameByPID != nil {
				procName = nameByPID[pid]
			}

			extra := map[string]string{
				"timestamp_basis": snapshotBasis,
				"pid":             strconv.FormatInt(pid, 10),
				"process":         clip(procName, 256),
				"env_key":         "DYLD_INSERT_LIBRARIES",
				"env_value":       clip(outVal, maxExtraLen),
				"memory_source":   "mac.psaux",
				"claim_note":      "DYLD_INSERT_LIBRARIES observed in macOS process arguments in memory at capture. Dynamic library injection via DYLD_INSERT_LIBRARIES can hijack process execution.",
			}
			if redacted {
				extra["secret_redacted"] = "true"
			}
			add(model.Event{
				Timestamp:       snapshot,
				EventType:       model.EventMemoryMacEnvar,
				PID:             pid,
				ProcessName:     clip(procName, 256),
				Confidence:      0.9,
				SourceReference: fmt.Sprintf("%s row %d pid %d dyld", psauxPlugin, i, pid),
				Extra:           extra,
			}, rawJSON(psauxPlugin, sanitizeRowStrings(r)))
			emitted++
		}
	}
}
