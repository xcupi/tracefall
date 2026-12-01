package volatility

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/memory"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// Event types emitted by Linux Volatility 3 plugins. Declared here beside the
// code that produces them and mirrored in internal/detect/memory_linux_rules.go.
const (
	EventMemoryLinuxHiddenModule   = "memory_linux_hidden_module"
	EventMemoryLinuxKernelModule   = "memory_linux_kernel_module"
	EventMemoryLinuxFtraceHook     = "memory_linux_ftrace_hook"
	EventMemoryLinuxTracepointHook = "memory_linux_tracepoint_hook"
	EventMemoryLinuxSyscallHook    = "memory_linux_syscall_hook"
	EventMemoryLinuxKmsg           = "memory_linux_kmsg"
	EventMemoryLinuxEnvar          = "memory_linux_envvar"
)

const (
	maxLinuxKmsgEvents  = 500
	maxLinuxEnvarEvents = 2000
)

func hasLinuxPlugins(rowsOf map[string][]map[string]any) bool {
	for k := range rowsOf {
		if strings.HasPrefix(k, "linux_") {
			return true
		}
	}
	return false
}

func parseLinuxAnalysis(
	a memory.Analysis,
	rowsOf map[string][]map[string]any,
	pluginName map[string]string,
	statuses, failed []string,
) (parsers.ParseResult, error) {
	bootTime, haveBoot := parseTime(a.Info["BootTime"])
	snapshot, snapshotBasis, haveSnapshot := resolveLinuxSnapshotTime(bootTime, haveBoot, rowsOf)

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
		ev.Extra["memory_os"] = "linux"
		for k, v := range ev.Extra {
			ev.Extra[k] = clip(v, maxExtraLen)
		}
		ev.ProcessName, ev.ProcessPath = clip(ev.ProcessName, maxFieldLen), clip(ev.ProcessPath, maxFieldLen)
		ev.ParentProcessName, ev.CommandLine = clip(ev.ParentProcessName, maxFieldLen), clip(ev.CommandLine, maxFieldLen)
		ev.NetworkSource, ev.NetworkDest, ev.FilePath = clip(ev.NetworkSource, 256), clip(ev.NetworkDest, 256), clip(ev.FilePath, maxFieldLen)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ev.SourceReference, Raw: raw})
	}

	// ---- 1. Processes (linux.pslist + linux.psaux)
	argsByPID := map[int64]string{}
	for _, r := range rowsOf["linux_psaux"] {
		pid, ok := intv(r, "PID")
		if !ok {
			continue
		}
		if args := strings.TrimSpace(str(r, "ARGS")); args != "" {
			if _, exists := argsByPID[pid]; !exists {
				argsByPID[pid] = args
			}
		}
	}
	commByPID := map[int64]string{}
	for _, r := range rowsOf["linux_pslist"] {
		if pid, ok := intv(r, "PID"); ok {
			if c := strings.TrimSpace(str(r, "COMM")); c != "" {
				commByPID[pid] = c
			}
		}
	}
	psPlugin := pluginName["linux_pslist"]
	if psPlugin == "" {
		psPlugin = "linux.pslist.PsList"
	}
	for i, r := range rowsOf["linux_pslist"] {
		pid, ok := intv(r, "PID")
		if !ok || pid < 0 || pid > 1<<32 {
			skipped++
			continue
		}
		ppid, _ := intv(r, "PPID")
		comm := clip(strings.TrimSpace(str(r, "COMM")), 256)
		ts := snapshot
		basis := snapshotBasis
		if ct, hasCT := timeOf(r, "CREATION TIME"); hasCT {
			ts = ct
			basis = "process_create_time"
		} else if !haveSnapshot {
			skipped++
			continue
		}
		cmd := argsByPID[pid]
		procPath := ""
		if tok := firstToken(cmd); strings.HasPrefix(tok, "/") {
			procPath = tok
		}
		extra := map[string]string{
			"memory_source":   "linux.pslist",
			"timestamp_basis": basis,
			"comm":            comm,
			"uid":             str(r, "UID"),
			"gid":             str(r, "GID"),
			"euid":            str(r, "EUID"),
			"egid":            str(r, "EGID"),
			"tid":             str(r, "TID"),
			"offset":          hexOf(r, "OFFSET (V)"),
		}
		if str(r, "UID") == "0" || str(r, "EUID") == "0" {
			extra["is_root"] = "true"
		}
		ev := model.Event{
			Timestamp:         ts,
			EventType:         model.EventProcessCreate,
			PID:               pid,
			PPID:              ppid,
			ProcessName:       comm,
			ProcessPath:       procPath,
			ParentProcessName: commByPID[ppid],
			CommandLine:       cmd,
			Confidence:        0.9,
			SourceReference:   fmt.Sprintf("%s row %d pid %d", psPlugin, i, pid),
			Extra:             extra,
		}
		add(ev, rawJSON(psPlugin, r))
	}

	// ---- 2. Network sockets (linux.sockstat — AF_INET & AF_INET6)
	sockPlugin := pluginName["linux_sockstat"]
	if sockPlugin == "" {
		sockPlugin = "linux.sockstat.Sockstat"
	}
	for i, r := range rowsOf["linux_sockstat"] {
		if !haveSnapshot {
			skipped++
			continue
		}
		fam := strings.ToUpper(strings.TrimSpace(str(r, "Family")))
		if fam != "AF_INET" && fam != "AF_INET6" {
			continue
		}
		pid, _ := intv(r, "PID")
		srcAddr := strings.TrimSpace(str(r, "Source Addr"))
		srcPort, _ := intv(r, "Source Port")
		dstAddr := strings.TrimSpace(str(r, "Destination Addr"))
		dstPort, _ := intv(r, "Destination Port")
		ev := model.Event{
			Timestamp:       snapshot,
			PID:             pid,
			ProcessName:     clip(strings.TrimSpace(str(r, "Process Name")), 256),
			NetworkSource:   srcAddr,
			Confidence:      0.85,
			SourceReference: fmt.Sprintf("%s row %d", sockPlugin, i),
			Extra: map[string]string{
				"timestamp_basis": snapshotBasis,
				"family":          fam,
				"socket_type":     clip(str(r, "Type"), 32),
				"protocol":        clip(str(r, "Proto"), 32),
				"state":           clip(str(r, "State"), 32),
				"local_port":      strconv.FormatInt(srcPort, 10),
				"fd":              str(r, "FD"),
				"netns":           str(r, "NetNS"),
				"sock_offset":     hexOf(r, "Sock Offset"),
			},
		}
		if flt := strings.TrimSpace(str(r, "Filter")); flt != "" {
			ev.Extra["filter"] = clip(flt, 256)
		}
		switch dstAddr {
		case "", "*", "0.0.0.0", "::", "N/A", "null":
			ev.EventType = model.EventNetworkListener
		default:
			if dstPort <= 0 || dstPort > 65535 {
				ev.EventType = model.EventNetworkListener
			} else {
				ev.EventType = model.EventNetworkConnection
				ev.NetworkDest = dstAddr
				ev.NetworkDestPort = int(dstPort)
			}
		}
		add(ev, rawJSON(sockPlugin, r))
	}

	// ---- 3. Bash history in memory (linux.bash.Bash)
	bashPlugin := pluginName["linux_bash"]
	if bashPlugin == "" {
		bashPlugin = "linux.bash.Bash"
	}
	for i, r := range rowsOf["linux_bash"] {
		cmd := strings.TrimSpace(str(r, "Command"))
		if cmd == "" {
			skipped++
			continue
		}
		pid, _ := intv(r, "PID")
		ts := snapshot
		basis := snapshotBasis
		if ct, hasCT := timeOf(r, "CommandTime"); hasCT {
			ts = ct
			basis = "bash_history_command_time"
		} else if !haveSnapshot {
			skipped++
			continue
		}
		ev := model.Event{
			Timestamp:       ts,
			EventType:       model.EventMemoryConsole,
			PID:             pid,
			ProcessName:     clip(strings.TrimSpace(str(r, "Process")), 256),
			CommandLine:     cmd,
			Confidence:      0.9,
			SourceReference: fmt.Sprintf("%s row %d pid %d", bashPlugin, i, pid),
			Extra: map[string]string{
				"timestamp_basis": basis,
				"console_source":  "linux.bash",
				"command_time":    str(r, "CommandTime"),
			},
		}
		add(ev, rawJSON(bashPlugin, r))
	}

	// ---- 4. Hidden kernel modules (linux.malware.hidden_modules + linux.malware.modxview)
	seenHidden := map[string]bool{}
	hiddenPlugin := pluginName["linux_hidden_modules"]
	if hiddenPlugin == "" {
		hiddenPlugin = "linux.malware.hidden_modules.Hidden_modules"
	}
	for i, r := range rowsOf["linux_hidden_modules"] {
		if !haveSnapshot {
			skipped++
			continue
		}
		modName := strings.TrimSpace(str(r, "Module Name"))
		off := hexOf(r, "Offset")
		if modName == "" && off == "" {
			skipped++
			continue
		}
		key := modName + "|" + off
		seenHidden[key] = true
		ev := model.Event{
			Timestamp:       snapshot,
			EventType:       EventMemoryLinuxHiddenModule,
			ProcessName:     clip(modName, 256),
			Confidence:      0.95,
			SourceReference: fmt.Sprintf("%s row %d", hiddenPlugin, i),
			Extra: map[string]string{
				"timestamp_basis": snapshotBasis,
				"module_name":     modName,
				"offset":          off,
				"code_size":       str(r, "Code Size"),
				"taints":          strings.TrimSpace(str(r, "Taints")),
				"load_arguments":  strings.TrimSpace(str(r, "Load Arguments")),
				"source_plugin":   hiddenPlugin,
			},
		}
		add(ev, rawJSON(hiddenPlugin, r))
	}

	modxPlugin := pluginName["linux_modxview"]
	if modxPlugin == "" {
		modxPlugin = "linux.malware.modxview.Modxview"
	}
	for i, r := range rowsOf["linux_modxview"] {
		if !haveSnapshot {
			skipped++
			continue
		}
		inProcfs := strings.EqualFold(str(r, "In procfs"), "true")
		inSysfs := strings.EqualFold(str(r, "In sysfs"), "true")
		if inProcfs && inSysfs {
			continue
		}
		modName := strings.TrimSpace(str(r, "Name"))
		addr := hexOf(r, "Address")
		if modName == "" && addr == "" {
			continue
		}
		key := modName + "|" + addr
		if seenHidden[key] {
			continue
		}
		seenHidden[key] = true
		ev := model.Event{
			Timestamp:       snapshot,
			EventType:       EventMemoryLinuxHiddenModule,
			ProcessName:     clip(modName, 256),
			Confidence:      0.9,
			SourceReference: fmt.Sprintf("%s row %d", modxPlugin, i),
			Extra: map[string]string{
				"timestamp_basis": snapshotBasis,
				"module_name":     modName,
				"offset":          addr,
				"in_procfs":       strconv.FormatBool(inProcfs),
				"in_sysfs":        strconv.FormatBool(inSysfs),
				"in_scan":         str(r, "In scan"),
				"taints":          strings.TrimSpace(str(r, "Taints")),
				"source_plugin":   modxPlugin,
			},
		}
		add(ev, rawJSON(modxPlugin, r))
	}

	// ---- 5. Loaded kernel modules (linux.lsmod)
	lsmodPlugin := pluginName["linux_lsmod"]
	if lsmodPlugin == "" {
		lsmodPlugin = "linux.lsmod.Lsmod"
	}
	for i, r := range rowsOf["linux_lsmod"] {
		if !haveSnapshot {
			skipped++
			continue
		}
		modName := strings.TrimSpace(str(r, "Module Name"))
		if modName == "" {
			continue
		}
		ev := model.Event{
			Timestamp:       snapshot,
			EventType:       EventMemoryLinuxKernelModule,
			ProcessName:     clip(modName, 256),
			Confidence:      0.9,
			SourceReference: fmt.Sprintf("%s row %d", lsmodPlugin, i),
			Extra: map[string]string{
				"timestamp_basis": snapshotBasis,
				"module_name":     modName,
				"offset":          hexOf(r, "Offset"),
				"code_size":       str(r, "Code Size"),
				"taints":          strings.TrimSpace(str(r, "Taints")),
				"load_arguments":  strings.TrimSpace(str(r, "Load Arguments")),
			},
		}
		add(ev, rawJSON(lsmodPlugin, r))
	}

	// ---- 6. ftrace hooks (linux.tracing.ftrace.CheckFtrace)
	ftracePlugin := pluginName["linux_check_ftrace"]
	if ftracePlugin == "" {
		ftracePlugin = "linux.tracing.ftrace.CheckFtrace"
	}
	for i, r := range rowsOf["linux_check_ftrace"] {
		if !haveSnapshot {
			skipped++
			continue
		}
		mod := strings.TrimSpace(str(r, "Module"))
		hooked := strings.TrimSpace(str(r, "Hooked symbols"))
		if mod == "" && hooked == "" {
			continue
		}
		ev := model.Event{
			Timestamp:       snapshot,
			EventType:       EventMemoryLinuxFtraceHook,
			ProcessName:     clip(mod, 256),
			Confidence:      0.9,
			SourceReference: fmt.Sprintf("%s row %d", ftracePlugin, i),
			Extra: map[string]string{
				"timestamp_basis":    snapshotBasis,
				"module":             mod,
				"module_address":     hexOf(r, "Module address"),
				"hooked_symbols":     hooked,
				"callback":           strings.TrimSpace(str(r, "Callback")),
				"callback_address":   hexOf(r, "Callback address"),
				"ftrace_ops_address": hexOf(r, "ftrace_ops address"),
			},
		}
		add(ev, rawJSON(ftracePlugin, r))
	}

	// ---- 7. Tracepoint hooks (linux.tracing.tracepoints.CheckTracepoints)
	tpPlugin := pluginName["linux_check_tracepoints"]
	if tpPlugin == "" {
		tpPlugin = "linux.tracing.tracepoints.CheckTracepoints"
	}
	for i, r := range rowsOf["linux_check_tracepoints"] {
		if !haveSnapshot {
			skipped++
			continue
		}
		tp := strings.TrimSpace(str(r, "tracepoint"))
		mod := strings.TrimSpace(str(r, "Module"))
		if tp == "" && mod == "" {
			continue
		}
		ev := model.Event{
			Timestamp:       snapshot,
			EventType:       EventMemoryLinuxTracepointHook,
			ProcessName:     clip(mod, 256),
			Confidence:      0.9,
			SourceReference: fmt.Sprintf("%s row %d", tpPlugin, i),
			Extra: map[string]string{
				"timestamp_basis":    snapshotBasis,
				"module":             mod,
				"module_address":     hexOf(r, "Module address"),
				"tracepoint":         tp,
				"tracepoint_address": hexOf(r, "tracepoint address"),
				"probe":              strings.TrimSpace(str(r, "Probe")),
				"probe_address":      hexOf(r, "Probe address"),
				"probe_priority":     str(r, "Probe priority"),
			},
		}
		add(ev, rawJSON(tpPlugin, r))
	}

	// ---- 8. Syscall table hooks (linux.malware.check_syscall — anomalous rows only)
	sysPlugin := pluginName["linux_check_syscall"]
	if sysPlugin == "" {
		sysPlugin = "linux.malware.check_syscall.Check_syscall"
	}
	for i, r := range rowsOf["linux_check_syscall"] {
		if !haveSnapshot {
			skipped++
			continue
		}
		sym := strings.TrimSpace(str(r, "Handler Symbol"))
		if isStandardSyscallSymbol(sym) {
			continue
		}
		ev := model.Event{
			Timestamp:       snapshot,
			EventType:       EventMemoryLinuxSyscallHook,
			Confidence:      0.85,
			SourceReference: fmt.Sprintf("%s row %d", sysPlugin, i),
			Extra: map[string]string{
				"timestamp_basis": snapshotBasis,
				"table_name":      strings.TrimSpace(str(r, "Table Name")),
				"table_address":   hexOf(r, "Table Address"),
				"syscall_index":   str(r, "Index"),
				"handler_address": hexOf(r, "Handler Address"),
				"handler_symbol":  sym,
			},
		}
		add(ev, rawJSON(sysPlugin, r))
	}

	// ---- 9. Kernel ring buffer (linux.kmsg — high-signal security/taint/module lines)
	kmsgPlugin := pluginName["linux_kmsg"]
	if kmsgPlugin == "" {
		kmsgPlugin = "linux.kmsg.Kmsg"
	}
	kmsgEmitted := 0
	for i, r := range rowsOf["linux_kmsg"] {
		if kmsgEmitted >= maxLinuxKmsgEvents {
			break
		}
		line := strings.TrimSpace(str(r, "line"))
		level := strings.ToLower(strings.TrimSpace(str(r, "level")))
		if line == "" || !isInterestingKmsgLine(line, level) {
			continue
		}
		offStr := strings.TrimSpace(str(r, "timestamp"))
		ts := snapshot
		basis := snapshotBasis
		if haveBoot {
			if sec, err := strconv.ParseFloat(offStr, 64); err == nil && !math.IsNaN(sec) && sec >= 0 {
				ts = bootTime.Add(time.Duration(sec * float64(time.Second))).UTC()
				basis = "linux_kmsg_boottime_offset"
			}
		} else if !haveSnapshot {
			continue
		}
		ev := model.Event{
			Timestamp:       ts,
			EventType:       EventMemoryLinuxKmsg,
			Confidence:      0.85,
			SourceReference: fmt.Sprintf("%s row %d", kmsgPlugin, i),
			Extra: map[string]string{
				"timestamp_basis": basis,
				"kmsg_offset_sec": offStr,
				"facility":        strings.TrimSpace(str(r, "facility")),
				"level":           level,
				"caller":          strings.TrimSpace(str(r, "caller")),
				"line":            clip(line, maxFieldLen),
			},
		}
		add(ev, rawJSON(kmsgPlugin, r))
		kmsgEmitted++
	}

	// ---- 10. Process environment variables (linux.envars — security-relevant & custom shell vars)
	envPlugin := pluginName["linux_envars"]
	if envPlugin == "" {
		envPlugin = "linux.envars.Envars"
	}
	envEmitted := 0
	for i, r := range rowsOf["linux_envars"] {
		if !haveSnapshot || envEmitted >= maxLinuxEnvarEvents {
			break
		}
		key := strings.TrimSpace(str(r, "KEY"))
		val := str(r, "VALUE")
		comm := strings.TrimSpace(str(r, "COMM"))
		if key == "" || !isInterestingLinuxEnvar(comm, key, val) {
			continue
		}
		pid, _ := intv(r, "PID")
		ppid, _ := intv(r, "PPID")
		ev := model.Event{
			Timestamp:       snapshot,
			EventType:       EventMemoryLinuxEnvar,
			PID:             pid,
			PPID:            ppid,
			ProcessName:     clip(comm, 256),
			Confidence:      0.85,
			SourceReference: fmt.Sprintf("%s row %d pid %d", envPlugin, i, pid),
			Extra: map[string]string{
				"timestamp_basis": snapshotBasis,
				"env_key":         clip(key, 256),
				"env_value":       clip(val, maxExtraLen),
			},
		}
		add(ev, rawJSON(envPlugin, r))
		envEmitted++
	}

	// ---- 10b. Wave 4 Linux plugins (eBPF, netfilter, malfind, maps/lsof/elfs, capabilities, ptrace, mountinfo, check_idt)
	mapLinuxWave4(rowsOf, pluginName, snapshot, snapshotBasis, haveSnapshot, commByPID, add, &skipped)

	// ---- 11. Host IP addresses from linux.ip.Addr
	var hostIPs []string
	seenIP := map[string]bool{}
	for _, r := range rowsOf["linux_ip_addr"] {
		ip := strings.TrimSpace(str(r, "IP"))
		scope := strings.ToLower(strings.TrimSpace(str(r, "Scope Type")))
		iface := strings.TrimSpace(str(r, "Interface"))
		if ip == "" || scope == "host" || ip == "127.0.0.1" || ip == "::1" || seenIP[ip] {
			continue
		}
		seenIP[ip] = true
		entry := ip
		if iface != "" {
			entry = iface + ":" + ip
		}
		hostIPs = append(hostIPs, entry)
	}
	sort.Strings(hostIPs)

	// ---- 12. Snapshot summary event
	if haveSnapshot {
		extra := map[string]string{
			"timestamp_basis":    snapshotBasis,
			"memory_os":          "linux",
			"volatility_version": a.Volatility,
			"isolation":          a.Isolation,
			"image_name":         clip(a.ImageName, 256),
			"image_size":         strconv.FormatInt(a.ImageSize, 10),
			"linux_banner":       clip(a.Info["LinuxBanner"], 512),
			"boot_time":          clip(a.Info["BootTime"], 64),
			"plugins":            strings.Join(statuses, ","),
			"skipped_rows":       strconv.Itoa(skipped),
		}
		if len(hostIPs) > 0 {
			extra["host_ips"] = strings.Join(hostIPs, ", ")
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
			SourceReference: "linux.boottime",
			Extra:           extra,
		}
		ev.Extra["evidence_kind"] = "memory"
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: "linux.boottime", Raw: rawJSON("linux.boottime", infoRow(a.Info))})
	}
	return out, nil
}

// resolveLinuxSnapshotTime determines the most accurate honest UTC snapshot
// time available in a Linux memory dump without fabricating wall-clock time.
func resolveLinuxSnapshotTime(bootTime time.Time, haveBoot bool, rowsOf map[string][]map[string]any) (time.Time, string, bool) {
	var best time.Time
	basis := ""

	if haveBoot {
		best = bootTime
		basis = "linux_boottime"
		maxOff := 0.0
		for _, r := range rowsOf["linux_kmsg"] {
			if sec, err := strconv.ParseFloat(strings.TrimSpace(str(r, "timestamp")), 64); err == nil && !math.IsNaN(sec) && sec > maxOff && sec < 1e9 {
				maxOff = sec
			}
		}
		if maxOff > 0 {
			t := bootTime.Add(time.Duration(maxOff * float64(time.Second))).UTC()
			if t.After(best) {
				best = t
				basis = "linux_kmsg_last_time"
			}
		}
	}

	for _, r := range rowsOf["linux_bash"] {
		if t, ok := timeOf(r, "CommandTime"); ok && t.After(best) {
			best = t
			basis = "linux_latest_bash_time"
		}
	}
	for _, r := range rowsOf["linux_pslist"] {
		if t, ok := timeOf(r, "CREATION TIME"); ok && t.After(best) {
			best = t
			basis = "linux_latest_process_time"
		}
	}
	if best.IsZero() {
		return time.Time{}, "", false
	}
	return best, basis, true
}

func isStandardSyscallSymbol(sym string) bool {
	if sym == "" {
		return false
	}
	lower := strings.ToLower(sym)
	if strings.Contains(lower, "hooked") || strings.Contains(lower, "unknown") {
		return false
	}
	for _, prefix := range []string{
		"__x64_sys_", "__ia32_sys_", "__x64_compat_sys_", "__ia32_compat_sys_",
		"sys_", "compat_sys_", "__se_sys_", "__do_sys_", "ptregs_", "stub_",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func isInterestingKmsgLine(line, level string) bool {
	lower := strings.ToLower(line)
	for _, kw := range []string{
		"taint", "out-of-tree", "verification failed", "module", "rootkit",
		"ftrace", "kprobe", "ebpf", "bpf", "audit", "apparmor", "selinux",
		"promiscuous", "segfault", "oom-killer", "killed process", "panic",
		"oops", "bug:", "linux version ", "command line:",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return level == "emerg" || level == "alert" || level == "crit" || level == "err"
}

var standardEnvKeys = map[string]bool{
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true, "SHELL": true,
	"TERM": true, "LANG": true, "LC_ALL": true, "LC_CTYPE": true, "PWD": true,
	"OLDPWD": true, "SHLVL": true, "LS_COLORS": true, "LESSCLOSE": true,
	"LESSOPEN": true, "XDG_SESSION_ID": true, "XDG_SESSION_TYPE": true,
	"XDG_SESSION_CLASS": true, "XDG_RUNTIME_DIR": true, "XDG_DATA_DIRS": true,
	"DBUS_SESSION_BUS_ADDRESS": true, "MOTD_SHOWN": true, "MAIL": true,
	"INVOCATION_ID": true, "JOURNAL_STREAM": true, "SYSTEMD_EXEC_PID": true,
	"MEMORY_PRESSURE_WATCH": true, "MEMORY_PRESSURE_WRITE": true,
	"BOOT_IMAGE": true, "INIT": true, "ROOTMNT": true, "NETWORK_SKIP_ENSLAVED": true,
	"DROP_CAPS": true, "NOTIFY_SOCKET": true, "LISTEN_PID": true, "LISTEN_FDS": true,
	"LISTEN_FDNAMES": true, "_": true, "COLUMNS": true, "LINES": true,
	"COLORTERM": true, "DISPLAY": true, "QT_ACCESSIBILITY": true,
}

var alwaysInterestingEnvKeys = map[string]bool{
	"LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "LD_AUDIT": true,
	"PROMPT_COMMAND": true, "HISTFILE": true, "HISTCONTROL": true,
	"HISTSIZE": true, "HISTFILESIZE": true, "SSH_CLIENT": true,
	"SSH_CONNECTION": true, "SSH_TTY": true, "SUDO_USER": true,
	"SUDO_COMMAND": true, "HTTP_PROXY": true, "HTTPS_PROXY": true,
	"ALL_PROXY": true, "BASH_ENV": true, "ENV": true, "PYTHONPATH": true,
}

func isInterestingLinuxEnvar(comm, key, val string) bool {
	upperKey := strings.ToUpper(key)
	if alwaysInterestingEnvKeys[upperKey] {
		return true
	}
	if standardEnvKeys[upperKey] {
		return false
	}
	// Preserve custom/non-standard environment variables on interactive shells
	// and scripting/network tools (e.g. rootkit magic trigger variables).
	lowerComm := strings.ToLower(comm)
	switch lowerComm {
	case "bash", "sh", "dash", "zsh", "ash", "ksh", "fish", "python", "python3", "perl", "ruby", "nc", "ncat", "socat":
		return val != ""
	}
	return false
}
