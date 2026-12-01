package volatility

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

const maxLinuxProcMapEventsPerPlugin = 500

var (
	linuxProcPIDMountRE = regexp.MustCompile(`^/proc/[0-9]+(?:/.*)?$`)

	linuxDangerousCapabilities = []string{
		"cap_sys_module",
		"cap_bpf",
		"cap_sys_admin",
		"cap_sys_ptrace",
		"cap_dac_override",
	}

	linuxStandardRootDaemons = map[string]bool{
		"systemd":          true,
		"kthreadd":         true,
		"dockerd":          true,
		"containerd":       true,
		"sshd":             true,
		"udevd":            true,
		"systemd-udevd":    true,
		"systemd-journald": true,
		"auditd":           true,
		"cron":             true,
		"rsyslogd":         true,
		"networkmanager":   true,
		"multipathd":       true,
		"irqbalance":       true,
	}
)

// mapLinuxWave4 maps the 10 Wave 4 Linux Volatility 3 plugins into normalized
// Tracefall events with noise filtering and secret redaction.
func mapLinuxWave4(
	rowsOf map[string][]map[string]any,
	pluginName map[string]string,
	snapshot time.Time,
	snapshotBasis string,
	haveSnapshot bool,
	commByPID map[int64]string,
	add func(model.Event, string),
	skipped *int,
) {
	mapLinuxEBPF(rowsOf["linux_ebpf"], pluginName["linux_ebpf"], snapshot, snapshotBasis, haveSnapshot, add, skipped)
	mapLinuxNetfilter(rowsOf["linux_netfilter"], pluginName["linux_netfilter"], snapshot, snapshotBasis, haveSnapshot, add, skipped)
	mapLinuxMalfind(rowsOf["linux_malfind"], pluginName["linux_malfind"], snapshot, snapshotBasis, haveSnapshot, commByPID, add, skipped)
	mapLinuxProcMap(rowsOf["linux_maps"], pluginName["linux_maps"], "maps", "linux.proc.Maps", "linux.proc.maps", snapshot, snapshotBasis, haveSnapshot, commByPID, add, skipped)
	mapLinuxProcMap(rowsOf["linux_lsof"], pluginName["linux_lsof"], "lsof", "linux.lsof.Lsof", "linux.lsof", snapshot, snapshotBasis, haveSnapshot, commByPID, add, skipped)
	mapLinuxProcMap(rowsOf["linux_elfs"], pluginName["linux_elfs"], "elfs", "linux.elfs.Elfs", "linux.elfs", snapshot, snapshotBasis, haveSnapshot, commByPID, add, skipped)
	mapLinuxCapabilities(rowsOf["linux_capabilities"], pluginName["linux_capabilities"], snapshot, snapshotBasis, haveSnapshot, commByPID, add, skipped)
	mapLinuxPtrace(rowsOf["linux_ptrace"], pluginName["linux_ptrace"], snapshot, snapshotBasis, haveSnapshot, commByPID, add, skipped)
	mapLinuxMountInfo(rowsOf["linux_mountinfo"], pluginName["linux_mountinfo"], snapshot, snapshotBasis, haveSnapshot, add, skipped)
	mapLinuxCheckIDT(rowsOf["linux_check_idt"], pluginName["linux_check_idt"], snapshot, snapshotBasis, haveSnapshot, add, skipped)
}

// redactSecretString applies cmdsem.Redact plus key=value redaction for
// secret-named tokens (PASS, SECRET, TOKEN, KEY, CRED) so credentials never
// persist in Event.Extra or RawEvidence.
func redactSecretString(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	out := cmdsem.Redact(s)
	// Also redact comma- or whitespace-delimited secret-named key=value pairs
	// (such as CIFS/NFS mount options like password=... or inline ENV=value).
	out = redactSecretKVInText(out)
	return out, out != s
}

var (
	secretKVRE       = regexp.MustCompile(`(?i)\b([A-Z0-9_.-]*(?:PASS(?:WORD|WD)?|SECRET|TOKEN|KEY|CRED(?:ENTIAL)?)[A-Z0-9_.-]*)=([^\s,;'"` + "`" + `]+)`)
	basicAuthFlagRE  = regexp.MustCompile(`(?i)((?:^|\s)(?:-u|--user)(?:\s+|=)[^\s:;'"` + "`" + `]+:)([^\s'"` + "`" + `]+)`)
	bearerAuthTextRE = regexp.MustCompile(`(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})`)
)

func redactSecretKVInText(s string) string {
	s = secretKVRE.ReplaceAllStringFunc(s, func(match string) string {
		idx := strings.IndexByte(match, '=')
		if idx < 0 {
			return match
		}
		k := match[:idx]
		v := match[idx+1:]
		if v == "[REDACTED]" || v == "<redacted>" {
			return match
		}
		return k + "=[REDACTED]"
	})
	s = basicAuthFlagRE.ReplaceAllString(s, `${1}[REDACTED]`)
	s = bearerAuthTextRE.ReplaceAllString(s, `${1}[REDACTED]`)
	return s
}

func sanitizeRowStrings(r map[string]any) map[string]any {
	if r == nil {
		return nil
	}
	var cp map[string]any
	for k, v := range r {
		s, ok := v.(string)
		if !ok || s == "" {
			continue
		}
		var red string
		var changed bool
		if isSecretEnvVarName(k) {
			red, changed = "[REDACTED]", s != "[REDACTED]"
		} else {
			red, changed = redactSecretString(s)
		}
		if changed {
			if cp == nil {
				cp = make(map[string]any, len(r))
				for ck, cv := range r {
					cp[ck] = cv
				}
			}
			cp[k] = red
		}
	}
	if cp != nil {
		return cp
	}
	return r
}

// ---- 1. linux_ebpf -> EventMemoryLinuxEBPF

func mapLinuxEBPF(
	rows []map[string]any,
	plugin string,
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
		plugin = "linux.ebpf.EBPF"
	}
	for i, r := range rows {
		progID := normalizePlaceholder(firstStr(r, "ID", "Prog ID", "Program ID", "ProgID"))
		progName := normalizePlaceholder(firstStr(r, "Name", "Prog Name", "Program Name"))
		progTag := normalizePlaceholder(firstStr(r, "Tag", "Prog Tag", "Program Tag"))
		progType := normalizePlaceholder(firstStr(r, "Type", "Prog Type", "Program Type"))
		attachType := normalizePlaceholder(firstStr(r, "Attach Type", "AttachType", "Attach"))

		if progID == "" && progName == "" && progTag == "" && progType == "" {
			*skipped++
			continue
		}
		progName, _ = redactSecretString(progName)
		rawRow := sanitizeRowStrings(r)

		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"prog_id":         clip(progID, 64),
			"prog_name":       clip(progName, 256),
			"prog_tag":        clip(progTag, 128),
			"prog_type":       clip(progType, 128),
			"attach_type":     clip(attachType, 128),
			"memory_source":   "linux.ebpf",
			"claim_note":      "Loaded eBPF program observed in Linux kernel memory at capture. While observability and container networking tools load legitimate eBPF programs, unexpected kprobe, tracepoint, XDP, or socket-filter programs can implement stealthy rootkits or traffic interception.",
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryLinuxEBPF,
			ProcessName:     clip(progName, 256),
			Confidence:      0.9,
			SourceReference: fmt.Sprintf("%s row %d", plugin, i),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
	}
}

// ---- 2. linux_netfilter -> EventMemoryLinuxNetfilterHook

func isStandardLinuxNetfilterModule(mod string) bool {
	m := strings.ToLower(strings.TrimSpace(mod))
	m = strings.TrimPrefix(m, "[")
	m = strings.TrimSuffix(m, "]")
	for _, ext := range []string{".ko.zst", ".ko.xz", ".ko.gz", ".ko"} {
		m = strings.TrimSuffix(m, ext)
	}
	switch m {
	case "kernel", "vmlinux", "ip_tables", "ip6_tables", "br_netfilter":
		return true
	}
	return strings.HasPrefix(m, "nf_") || strings.HasPrefix(m, "xt_") || strings.HasPrefix(m, "nft_")
}

func mapLinuxNetfilter(
	rows []map[string]any,
	plugin string,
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
		plugin = "linux.netfilter.Netfilter"
	}
	for i, r := range rows {
		netns := normalizePlaceholder(firstStr(r, "NetNS", "Netns", "Net NS"))
		proto := normalizePlaceholder(firstStr(r, "Proto", "Protocol"))
		priority := normalizePlaceholder(firstStr(r, "Priority"))
		hookName := normalizePlaceholder(firstStr(r, "Hook", "Hook Name", "HookName"))
		handlerAddr := firstHexNorm(r, "Handler", "Address", "Handler Address")
		if handlerAddr == "" {
			handlerAddr = normalizePlaceholder(firstStr(r, "Handler", "Address"))
		}
		module := normalizePlaceholder(firstStr(r, "Module"))
		hookedRaw := normalizePlaceholder(firstStr(r, "Hooked"))

		if netns == "" && proto == "" && hookName == "" && handlerAddr == "" && module == "" {
			*skipped++
			continue
		}

		hooked := isTruthy(hookedRaw)
		if !hooked && !isUnknownModule(module) && isStandardLinuxNetfilterModule(module) {
			continue
		}

		hookedStr := hookedRaw
		if hooked {
			hookedStr = "true"
		} else if isFalsy(hookedRaw) {
			hookedStr = "false"
		}

		rawRow := sanitizeRowStrings(r)
		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"netns":           clip(netns, 64),
			"protocol":        clip(proto, 64),
			"priority":        clip(priority, 64),
			"hook_name":       clip(hookName, 128),
			"handler_addr":    clip(handlerAddr, 64),
			"module":          clip(module, 256),
			"hooked":          clip(hookedStr, 32),
			"memory_source":   "linux.netfilter",
			"claim_note":      "Anomalous Linux Netfilter hook observed in kernel memory at capture (flagged as hooked, unbacked, or owned by a non-core kernel module). Non-standard Netfilter hooks can intercept, filter, hide, or redirect network traffic.",
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryLinuxNetfilterHook,
			ProcessName:     clip(module, 256),
			Confidence:      0.9,
			SourceReference: fmt.Sprintf("%s row %d", plugin, i),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
	}
}

// ---- 3. linux_malfind -> EventMemoryLinuxMalfind

func mapLinuxMalfind(
	rows []map[string]any,
	plugin string,
	snapshot time.Time,
	snapshotBasis string,
	haveSnapshot bool,
	commByPID map[int64]string,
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
		plugin = "linux.malware.malfind.Malfind"
	}
	seen := map[string]bool{}
	for i, r := range rows {
		pid, ok := firstPID(r)
		if !ok {
			*skipped++
			continue
		}
		procName := normalizePlaceholder(firstStr(r, "Process", "COMM", "Comm"))
		if procName == "" && commByPID != nil {
			procName = commByPID[pid]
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
			"memory_source":   "linux.malfind",
			"claim_note":      "Linux malfind reported an anonymous or suspicious executable memory region at capture. Private executable memory is a heuristic indicator that can reflect shellcode/ELF injection or benign JIT-compiled code.",
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryLinuxMalfind,
			PID:             pid,
			ProcessName:     clip(procName, 256),
			Confidence:      0.6,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
	}
}

// ---- 4. linux_maps / linux_lsof / linux_elfs -> EventMemoryLinuxProcMap

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func isNoisyLinuxDeletedPath(lower string) bool {
	for _, skip := range []string{"/var/log/", "/tmp/.x11", "/dev/zero", "anon_inode"} {
		if strings.Contains(lower, skip) {
			return true
		}
	}
	trimmed := strings.TrimSpace(strings.TrimSuffix(lower, "(deleted)"))
	for _, ext := range []string{".db", ".sqlite", ".sqlite3", ".shm", ".wal", ".db-shm", ".db-wal"} {
		if strings.HasSuffix(trimmed, ext) {
			return true
		}
	}
	return false
}

func looksLikeLinuxBinaryOrScript(lowerPath string) bool {
	if hasAnyPrefix(lowerPath, "/proc/", "/sys/", "/dev/") {
		return false
	}
	base := path.Base(lowerPath)
	if base == "" || base == "." || base == "/" {
		return false
	}
	if strings.Contains(base, ".so.") {
		return true
	}
	ext := path.Ext(base)
	switch ext {
	case ".sh", ".py", ".pl", ".rb", ".so", ".elf", ".bin", ".out", ".ko":
		return true
	case "":
		return true
	default:
		return false
	}
}

func classifyLinuxProcMapAnomaly(mapSource, rawPath, flags string) string {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return ""
	}
	lower := strings.ToLower(p)

	// 1. memfd fileless execution (check before deleted_executable because memfd
	// paths commonly end with " (deleted)").
	if strings.Contains(lower, "memfd:") {
		return "memfd_fileless"
	}

	hasExec := strings.Contains(strings.ToLower(flags), "x")
	isDeleted := strings.HasSuffix(lower, "(deleted)")
	trimmed := strings.TrimSpace(strings.TrimSuffix(lower, "(deleted)"))

	// 2. Deleted executable or deleted high-risk binary/script.
	if isDeleted && !isNoisyLinuxDeletedPath(lower) {
		inTempOrRun := hasAnyPrefix(trimmed, "/tmp/", "/dev/shm/", "/var/tmp/", "/run/")
		switch mapSource {
		case "maps":
			if hasExec || inTempOrRun {
				return "deleted_executable"
			}
		case "elfs":
			if inTempOrRun || hasAnyPrefix(trimmed, "/usr/", "/bin/", "/sbin/") || looksLikeLinuxBinaryOrScript(trimmed) {
				return "deleted_executable"
			}
		case "lsof":
			if inTempOrRun || hasAnyPrefix(trimmed, "/usr/", "/bin/", "/sbin/") || looksLikeLinuxBinaryOrScript(trimmed) {
				return "deleted_executable"
			}
		}
	}

	// 3. Shared object / executable / ELF mapped from a world-writable temp path.
	inTemp := hasAnyPrefix(trimmed, "/tmp/", "/dev/shm/", "/var/tmp/")
	isSO := strings.HasSuffix(trimmed, ".so") || strings.Contains(trimmed, ".so.")
	if inTemp && (hasExec || isSO || mapSource == "elfs") {
		return "temp_shared_object"
	}

	return ""
}

func mapLinuxProcMap(
	rows []map[string]any,
	plugin string,
	mapSource string,
	defaultPlugin string,
	memSource string,
	snapshot time.Time,
	snapshotBasis string,
	haveSnapshot bool,
	commByPID map[int64]string,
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
		if emitted >= maxLinuxProcMapEventsPerPlugin {
			break
		}
		pid, ok := firstPID(r)
		if !ok {
			*skipped++
			continue
		}
		rawPath := normalizePlaceholder(firstStr(r, "File Path", "Path", "FilePath", "File output", "Name"))
		if rawPath == "" {
			continue
		}
		flags := normalizePlaceholder(firstStr(r, "Flags", "Protection", "Perms"))
		anomaly := classifyLinuxProcMapAnomaly(mapSource, rawPath, flags)
		if anomaly == "" {
			continue
		}

		procName := normalizePlaceholder(firstStr(r, "Process", "COMM", "Comm"))
		if procName == "" && commByPID != nil {
			procName = commByPID[pid]
		}
		start := firstHexNorm(r, "Start", "Start VPN", "Start Addr", "StartAddr")
		end := firstHexNorm(r, "End", "End VPN", "End Addr", "EndAddr")
		fd := normalizePlaceholder(firstStr(r, "FD", "Fd", "File Descriptor"))

		cleanPath, _ := redactSecretString(rawPath)
		rawRow := sanitizeRowStrings(r)

		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"pid":             strconv.FormatInt(pid, 10),
			"process":         clip(procName, 256),
			"map_source":      mapSource,
			"path":            clip(cleanPath, maxFieldLen),
			"flags":           clip(flags, 64),
			"start":           clip(start, 64),
			"end":             clip(end, 64),
			"fd":              clip(fd, 64),
			"anomaly":         anomaly,
			"memory_source":   memSource,
			"claim_note":      "Anomalous Linux process memory mapping, open handle, or mapped ELF observed at capture (memfd fileless execution, deleted executable, or temp-directory shared object). Presence indicates an unusual backing object at acquisition, not proof of origin.",
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryLinuxProcMap,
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

// ---- 5. linux_capabilities -> EventMemoryLinuxCapability

func extractDangerousLinuxCapabilities(eff, perm string) []string {
	combined := strings.ToLower(eff + " " + perm)
	if strings.TrimSpace(combined) == "" {
		return nil
	}
	// Volatility 3 prints "full" when all capability bits are set.
	tokens := strings.FieldsFunc(combined, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == ';' || r == '|'
	})
	tokenSet := make(map[string]bool, len(tokens))
	for _, tok := range tokens {
		tokenSet[tok] = true
	}
	if tokenSet["full"] || tokenSet["all"] {
		out := make([]string, len(linuxDangerousCapabilities))
		copy(out, linuxDangerousCapabilities)
		sort.Strings(out)
		return out
	}
	var matched []string
	for _, capName := range linuxDangerousCapabilities {
		if tokenSet[capName] || strings.Contains(combined, capName) {
			matched = append(matched, capName)
		}
	}
	sort.Strings(matched)
	return matched
}

func mapLinuxCapabilities(
	rows []map[string]any,
	plugin string,
	snapshot time.Time,
	snapshotBasis string,
	haveSnapshot bool,
	commByPID map[int64]string,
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
		plugin = "linux.capabilities.Capabilities"
	}
	for i, r := range rows {
		pid, ok := firstPID(r)
		if !ok {
			*skipped++
			continue
		}
		procName := normalizePlaceholder(firstStr(r, "Process", "Name", "COMM", "Comm"))
		if procName == "" && commByPID != nil {
			procName = commByPID[pid]
		}
		eff := normalizePlaceholder(firstStr(r, "Effective", "CapEff", "Effective Caps"))
		perm := normalizePlaceholder(firstStr(r, "Permitted", "CapPrm", "Permitted Caps"))

		dangerous := extractDangerousLinuxCapabilities(eff, perm)
		if len(dangerous) == 0 {
			continue
		}

		uidStr := normalizePlaceholder(firstStr(r, "UID", "Uid", "EUID", "Euid"))
		nonZeroUID := false
		if uidStr != "" {
			if uidVal, err := strconv.ParseInt(uidStr, 0, 64); err == nil && uidVal != 0 {
				nonZeroUID = true
			}
		}

		// Suppress standard root kernel/init daemons unless running under non-zero UID.
		if !nonZeroUID && linuxStandardRootDaemons[strings.ToLower(procName)] {
			continue
		}

		rawRow := sanitizeRowStrings(r)
		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"pid":             strconv.FormatInt(pid, 10),
			"process":         clip(procName, 256),
			"uid":             clip(uidStr, 64),
			"effective_caps":  clip(eff, maxExtraLen),
			"permitted_caps":  clip(perm, maxExtraLen),
			"dangerous_caps":  strings.Join(dangerous, ","),
			"memory_source":   "linux.capabilities",
			"claim_note":      "Process held high-risk Linux kernel capabilities (e.g., cap_sys_module, cap_bpf, cap_sys_admin, cap_sys_ptrace, or cap_dac_override) in memory at capture. Non-standard processes or non-root UIDs holding these capabilities can load kernel code, attach eBPF programs, inject into processes, or escape containers.",
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryLinuxCapability,
			PID:             pid,
			ProcessName:     clip(procName, 256),
			Confidence:      0.9,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
	}
}

// ---- 6. linux_ptrace -> EventMemoryLinuxPtrace

func mapLinuxPtrace(
	rows []map[string]any,
	plugin string,
	snapshot time.Time,
	snapshotBasis string,
	haveSnapshot bool,
	commByPID map[int64]string,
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
		plugin = "linux.ptrace.Ptrace"
	}
	for i, r := range rows {
		tracerPIDStr := normalizePlaceholder(firstStr(r, "Tracer PID", "Tracer", "TracerPID"))
		tracerComm := normalizePlaceholder(firstStr(r, "Tracer Comm", "Tracer Name", "TracerComm", "Tracer Process"))
		traceePIDStr := normalizePlaceholder(firstStr(r, "Tracee PID", "Tracee", "PID", "Pid", "TraceePID"))
		traceeComm := normalizePlaceholder(firstStr(r, "Tracee Comm", "Tracee Name", "Process", "COMM", "Comm", "TraceeComm"))

		if tracerPIDStr == "" && traceePIDStr == "" && tracerComm == "" && traceeComm == "" {
			*skipped++
			continue
		}

		var tracerPID, traceePID int64
		if v, err := strconv.ParseInt(tracerPIDStr, 0, 64); err == nil && v >= 0 {
			tracerPID = v
		}
		if v, err := strconv.ParseInt(traceePIDStr, 0, 64); err == nil && v >= 0 {
			traceePID = v
		}
		if tracerComm == "" && tracerPID > 0 && commByPID != nil {
			tracerComm = commByPID[tracerPID]
		}
		if traceeComm == "" && traceePID > 0 && commByPID != nil {
			traceeComm = commByPID[traceePID]
		}

		evPID := tracerPID
		if evPID == 0 {
			evPID = traceePID
		}
		evProc := tracerComm
		if evProc == "" {
			evProc = traceeComm
		}

		rawRow := sanitizeRowStrings(r)
		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"tracer_pid":      clip(tracerPIDStr, 64),
			"tracer_comm":     clip(tracerComm, 256),
			"tracee_pid":      clip(traceePIDStr, 64),
			"tracee_comm":     clip(traceeComm, 256),
			"memory_source":   "linux.ptrace",
			"claim_note":      "Active ptrace attachment observed in Linux kernel memory at capture. While debuggers legitimately use ptrace, unexpected tracer processes can inject code into running binaries, dump credentials from memory, or tamper with process execution.",
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryLinuxPtrace,
			PID:             evPID,
			ProcessName:     clip(evProc, 256),
			Confidence:      0.9,
			SourceReference: sourceRef(plugin, i, evPID),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
	}
}

// ---- 7. linux_mountinfo -> EventMemoryLinuxMount

func classifyLinuxMountAnomaly(mountPoint, root, mountSource string) string {
	mp := strings.TrimSpace(mountPoint)
	if mp == "" {
		return ""
	}
	if linuxProcPIDMountRE.MatchString(mp) {
		return "proc_pid_bind_mount"
	}
	mpLower := strings.ToLower(mp)
	rootLower := strings.ToLower(strings.TrimSpace(root))
	srcLower := strings.ToLower(strings.TrimSpace(mountSource))

	for _, kw := range []string{"release_agent", "docker.sock", "hostfs", "/host/etc", "/host/proc", "/hostroot"} {
		if strings.Contains(mpLower, kw) {
			return "container_escape_mount"
		}
	}
	for _, kw := range []string{"release_agent", "docker.sock"} {
		if strings.Contains(rootLower, kw) || strings.Contains(srcLower, kw) {
			return "container_escape_mount"
		}
	}
	return ""
}

func mapLinuxMountInfo(
	rows []map[string]any,
	plugin string,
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
		plugin = "linux.mountinfo.MountInfo"
	}
	for i, r := range rows {
		mountPoint := normalizePlaceholder(firstStr(r, "MOUNT POINT", "Mount Point", "MountPoint"))
		if mountPoint == "" {
			*skipped++
			continue
		}
		root := normalizePlaceholder(firstStr(r, "ROOT", "Root"))
		mountSrc := normalizePlaceholder(firstStr(r, "MOUNT SRC", "Mount Source", "Source", "Device"))
		anomaly := classifyLinuxMountAnomaly(mountPoint, root, mountSrc)
		if anomaly == "" {
			continue
		}

		mountID := normalizePlaceholder(firstStr(r, "MOUNT ID", "Mount ID", "ID"))
		fsType := normalizePlaceholder(firstStr(r, "FS TYPE", "FSTYPE", "Filesystem Type", "FS Type", "Type"))
		mountOpts := normalizePlaceholder(firstStr(r, "MOUNT OPTIONS", "Mount Options", "Options", "Super Options"))

		cleanMountPoint, _ := redactSecretString(mountPoint)
		cleanMountSrc, srcRedacted := redactSecretString(mountSrc)
		cleanMountOpts, optsRedacted := redactSecretString(mountOpts)
		rawRow := sanitizeRowStrings(r)

		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"mount_id":        clip(mountID, 64),
			"mount_point":     clip(cleanMountPoint, maxFieldLen),
			"root":            clip(root, maxFieldLen),
			"fs_type":         clip(fsType, 128),
			"mount_source":    clip(cleanMountSrc, maxFieldLen),
			"mount_options":   clip(cleanMountOpts, maxExtraLen),
			"mount_anomaly":   anomaly,
			"memory_source":   "linux.mountinfo",
			"claim_note":      "Anomalous Linux mount entry observed in kernel memory at capture (/proc/<pid> bind mount used to conceal a process, or suspicious host/cgroup/docker.sock container-escape mount).",
		}
		if srcRedacted || optsRedacted {
			extra["secret_redacted"] = "true"
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryLinuxMount,
			FilePath:        clip(cleanMountPoint, maxFieldLen),
			Confidence:      0.9,
			SourceReference: fmt.Sprintf("%s row %d", plugin, i),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
	}
}

// ---- 8. linux_check_idt -> EventMemoryLinuxIDTHook

func mapLinuxCheckIDT(
	rows []map[string]any,
	plugin string,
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
		plugin = "linux.malware.check_idt.Check_idt"
	}
	for i, r := range rows {
		idx := normalizePlaceholder(firstStr(r, "Index", "Vector", "IDT Index"))
		addr := firstHexNorm(r, "Address", "Handler", "Handler Address")
		if addr == "" {
			addr = normalizePlaceholder(firstStr(r, "Address", "Handler"))
		}
		mod := normalizePlaceholder(firstStr(r, "Module"))
		sym := normalizePlaceholder(firstStr(r, "Symbol", "Handler Symbol"))

		if idx == "" && addr == "" && mod == "" && sym == "" {
			*skipped++
			continue
		}

		modLower := strings.ToLower(mod)
		isCoreKernel := modLower == "kernel" || modLower == "vmlinux"
		symLower := strings.ToLower(sym)
		symFlagged := strings.Contains(symLower, "unknown") || strings.Contains(symLower, "hooked")

		if !isUnknownModule(mod) && isCoreKernel && !symFlagged {
			continue
		}

		rawRow := sanitizeRowStrings(r)
		extra := map[string]string{
			"timestamp_basis": snapshotBasis,
			"index":           clip(idx, 64),
			"address":         clip(addr, 64),
			"module":          clip(mod, 256),
			"symbol":          clip(sym, 256),
			"memory_source":   "linux.check_idt",
			"claim_note":      "Anomalous Linux Interrupt Descriptor Table (IDT) handler observed in kernel memory at capture (unbacked, non-core module, or flagged symbol). Modified IDT entries can indicate kernel-level interrupt hijacking or rootkit activity.",
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryLinuxIDTHook,
			ProcessName:     clip(mod, 256),
			Confidence:      0.9,
			SourceReference: fmt.Sprintf("%s row %d", plugin, i),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
	}
}
