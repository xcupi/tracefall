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

// Memory Wave 4 (M14) modern Linux memory event type constants matching the
// shared ingestion/parser contract. Kept local so internal/detect remains
// decoupled from parser packages.
const (
	eventMemoryLinuxEBPF          = "memory_linux_ebpf"
	eventMemoryLinuxNetfilterHook = "memory_linux_netfilter_hook"
	eventMemoryLinuxMalfind       = "memory_linux_malfind"
	eventMemoryLinuxProcMap       = "memory_linux_proc_map"
	eventMemoryLinuxCapability    = "memory_linux_capability"
	eventMemoryLinuxPtrace        = "memory_linux_ptrace"
	eventMemoryLinuxMount         = "memory_linux_mount"
	eventMemoryLinuxIDTHook       = "memory_linux_idt_hook"
)

func linuxMemoryWave4Rules() []Rule {
	return []Rule{
		linuxMemoryEBPFRootkitSignal{},
		linuxMemoryNetfilterHook{},
		linuxMemoryFilelessMemfd{},
		linuxMemoryRWXInjection{},
		linuxMemoryProcBindMountHiding{},
		linuxMemoryPtraceInjection{},
		linuxMemoryDangerousCapabilities{},
		linuxMemoryIDTHook{},
	}
}

func wave4HostKey(e model.Event) string {
	h := strings.ToLower(strings.TrimSpace(e.Host))
	if h == "" {
		return "\x00" + e.CollectionID
	}
	return h
}

func sortWave4Events(evs []model.Event) {
	sort.SliceStable(evs, func(i, j int) bool {
		if !evs[i].Timestamp.Equal(evs[j].Timestamp) {
			return evs[i].Timestamp.Before(evs[j].Timestamp)
		}
		return evs[i].ID < evs[j].ID
	})
}

func isWave4Truthy(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes", "hooked":
		return true
	}
	return false
}

func isRWXProtection(prot string) bool {
	p := strings.ToLower(strings.TrimSpace(prot))
	if p == "" {
		return true
	}
	return strings.Contains(p, "rwx") ||
		strings.Contains(p, "execute_readwrite") ||
		(strings.Contains(p, "write") && strings.Contains(p, "exec")) ||
		(strings.Contains(p, "w") && strings.Contains(p, "x"))
}

func splitAlphaNumTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
}

func hasTokenExact(s, want string) bool {
	for _, tok := range splitAlphaNumTokens(s) {
		if tok == want {
			return true
		}
	}
	return false
}

// ---------- Rule 1: Linux eBPF Rootkit / Suspicious Program Signal ----------

type linuxMemoryEBPFRootkitSignal struct{}

func (linuxMemoryEBPFRootkitSignal) ID() string { return "linux-memory-ebpf-rootkit-signal" }

func (linuxMemoryEBPFRootkitSignal) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryLinuxEBPF}}
}

var highRiskEBPFProgTypes = map[string]bool{
	"KPROBE":         true,
	"TRACEPOINT":     true,
	"RAW_TRACEPOINT": true,
	"TRACING":        true,
	"LSM":            true,
	"XDP":            true,
	"FENTRY":         true,
	"FEXIT":          true,
	"KRETPROBE":      true,
	"UPROBE":         true,
}

var benignEBPFProgPrefixes = []string{
	"cilium_",
	"calico_",
	"falco_",
	"datadog_",
	"sysdig_",
	"systemd_",
	"bpftrace_",
	"tetragon_",
	"crowdstrike_",
	"edr_",
}

func normalizeEBPFProgType(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "BPF_PROG_TYPE_")
	s = strings.TrimPrefix(s, "BPF_TRACE_")
	s = strings.TrimPrefix(s, "BPF_")
	return s
}

func isBenignEBPFProgName(progName string) bool {
	low := strings.ToLower(strings.TrimSpace(progName))
	if low == "" {
		return false
	}
	for _, p := range benignEBPFProgPrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

func isHiddenEBPFProgName(progName string) bool {
	s := strings.TrimSpace(progName)
	if isUnknownOrEmpty(s) {
		return true
	}
	low := strings.ToLower(s)
	return low == "(hidden)" || low == "hidden" || strings.HasPrefix(low, ".")
}

func ebpfSecurityHookReason(normProgType, attachType, progName string) (string, bool) {
	if normProgType == "LSM" {
		return "LSM security hook program type", true
	}
	combined := strings.ToLower(progName + " " + attachType)
	switch {
	case strings.Contains(combined, "sys_enter"):
		return "syscall entry hook (sys_enter)", true
	case strings.Contains(combined, "sys_exit"):
		return "syscall exit hook (sys_exit)", true
	case strings.Contains(combined, "getdents"):
		return "directory-enumeration hook (getdents)", true
	case hasTokenExact(combined, "kill"):
		return "signal/process-control hook (kill)", true
	case hasTokenExact(combined, "lsm") || strings.Contains(combined, "lsm_") || strings.Contains(combined, "_lsm") || strings.Contains(combined, "security_"):
		return "Linux Security Module hook (lsm)", true
	}
	return "", false
}

func (r linuxMemoryEBPFRootkitSignal) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID   string
		host     string
		progKey  string
		progType string
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryLinuxEBPF {
			continue
		}
		rawType := strings.TrimSpace(e.Extra["prog_type"])
		normType := normalizeEBPFProgType(rawType)
		attachType := strings.TrimSpace(e.Extra["attach_type"])
		if normType == "" {
			normType = normalizeEBPFProgType(attachType)
		}
		if !highRiskEBPFProgTypes[normType] {
			continue
		}
		progName := strings.TrimSpace(e.Extra["prog_name"])
		if isBenignEBPFProgName(progName) {
			continue
		}
		progKey := firstNonEmptyStr(strings.TrimSpace(e.Extra["prog_id"]), strings.ToLower(progName), e.ID)
		k := key{
			caseID:   e.CaseID,
			host:     wave4HostKey(e),
			progKey:  progKey,
			progType: normType,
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
		if a.progType != b.progType {
			return a.progType < b.progType
		}
		return a.progKey < b.progKey
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortWave4Events(evs)
		first := evs[0]

		progName := strings.TrimSpace(first.Extra["prog_name"])
		progID := strings.TrimSpace(first.Extra["prog_id"])
		progTag := strings.TrimSpace(first.Extra["prog_tag"])
		attachType := strings.TrimSpace(first.Extra["attach_type"])

		sev, conf := model.SeverityHigh, model.ConfidenceMedium
		var escalations []string
		if isHiddenEBPFProgName(progName) {
			sev, conf = model.SeverityCritical, model.ConfidenceHigh
			escalations = append(escalations, "empty or hidden eBPF program name")
		}
		if reason, ok := ebpfSecurityHookReason(k.progType, attachType, progName); ok {
			sev, conf = model.SeverityCritical, model.ConfidenceHigh
			escalations = append(escalations, reason)
		}

		displayName := progName
		if displayName == "" {
			displayName = "(unnamed/hidden)"
		} else {
			displayName = cmdsem.Redact(displayName)
		}

		title := fmt.Sprintf("Suspicious Linux eBPF %s program in memory: %s", k.progType, truncate(displayName, 90))
		desc := fmt.Sprintf(
			"Linux memory analysis on host %s (captured %s) recovered a non-allowlisted %s eBPF program %q (prog_id=%s, tag=%s, attach_type=%s).",
			orDash(first.Host), fmtTime(first.Timestamp), k.progType,
			truncate(displayName, 120), orDash(progID), truncate(cmdsem.Redact(orDash(progTag)), 48),
			truncate(cmdsem.Redact(orDash(attachType)), 80))
		if len(escalations) > 0 {
			desc += " Escalated to critical due to: " + strings.Join(escalations, "; ") + "."
		}
		desc += " High-risk eBPF program types outside known CNI/EDR telemetry agents can intercept syscalls, hide processes or files, or manipulate network packets in kernel space (T1014)."

		out = append(out, newFinding(first.CaseID, r.ID(), title, sev, conf, desc, []string{"T1014"}, capEvents(evs)))
	}
	return out
}

// ---------- Rule 2: Linux Netfilter Kernel Hook ----------

type linuxMemoryNetfilterHook struct{}

func (linuxMemoryNetfilterHook) ID() string { return "linux-memory-netfilter-hook" }

func (linuxMemoryNetfilterHook) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryLinuxNetfilterHook}}
}

func isStandardLinuxNetfilterModule(raw string) bool {
	mod := strings.ToLower(strings.TrimSpace(raw))
	if isUnknownOrEmpty(mod) {
		return false
	}
	for _, suf := range []string{".ko.zst", ".ko.xz", ".ko.gz", ".ko"} {
		mod = strings.TrimSuffix(mod, suf)
	}
	switch mod {
	case "kernel", "__kernel__", "vmlinux", "ip_tables", "ip6_tables", "br_netfilter":
		return true
	}
	return strings.HasPrefix(mod, "nf_") || strings.HasPrefix(mod, "xt_") || strings.HasPrefix(mod, "nft_")
}

func (r linuxMemoryNetfilterHook) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID string
		host   string
		module string
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryLinuxNetfilterHook {
			continue
		}
		mod := strings.TrimSpace(e.Extra["module"])
		hooked := isWave4Truthy(e.Extra["hooked"])
		if !hooked && !isUnknownOrEmpty(mod) && isStandardLinuxNetfilterModule(mod) {
			continue
		}
		modKey := strings.ToLower(mod)
		if isUnknownOrEmpty(mod) {
			modKey = "(unknown)"
		}
		k := key{
			caseID: e.CaseID,
			host:   wave4HostKey(e),
			module: modKey,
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
		return a.module < b.module
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortWave4Events(evs)
		first := evs[0]

		hookDetails := map[string]bool{}
		for _, e := range evs {
			detail := fmt.Sprintf("%s/%s@%s",
				orDash(strings.TrimSpace(e.Extra["protocol"])),
				orDash(strings.TrimSpace(e.Extra["hook_name"])),
				orDash(strings.TrimSpace(e.Extra["handler_addr"])))
			if ns := strings.TrimSpace(e.Extra["netns"]); ns != "" {
				detail += "(netns=" + ns + ")"
			}
			hookDetails[cmdsem.Redact(detail)] = true
		}
		samples := sortedMapKeys(hookDetails)
		if len(samples) > 8 {
			samples = samples[:8]
		}

		modDisplay := k.module
		if rawMod := strings.TrimSpace(first.Extra["module"]); rawMod != "" && !isUnknownOrEmpty(rawMod) {
			modDisplay = cmdsem.Redact(rawMod)
		}
		title := fmt.Sprintf("Anomalous Linux Netfilter hook in memory: module %s (%d hook(s))", truncate(modDisplay, 90), len(evs))
		desc := fmt.Sprintf(
			"Linux memory analysis on host %s (captured %s) identified %d anomalous Netfilter hook(s) owned by module %q: %s. "+
				"Netfilter hooks flagged as hooked, resolving to unknown memory, or registered outside standard kernel netfilter modules are used by kernel rootkits for magic-packet backdoors and covert traffic interception (T1014).",
			orDash(first.Host), fmtTime(first.Timestamp), len(evs), truncate(modDisplay, 120), strings.Join(samples, ", "))

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh, desc, []string{"T1014"}, capEvents(evs)))
	}
	return out
}

// ---------- Rule 3: Linux Fileless memfd / Deleted Executable / Temp .so ----------

type linuxMemoryFilelessMemfd struct{}

func (linuxMemoryFilelessMemfd) ID() string { return "linux-memory-fileless-memfd" }

func (linuxMemoryFilelessMemfd) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryLinuxProcMap}}
}

var benignLinuxMemfdMarkers = []string{
	"memfd:pulseaudio",
	"memfd:wayland-cursor",
	"memfd:xshmfence",
	"memfd:gdk-wayland",
	"memfd:mozilla-ipc",
}

func isBenignLinuxMemfdPath(rawPath string) bool {
	low := strings.ToLower(strings.TrimSpace(rawPath))
	if low == "" {
		return false
	}
	for _, marker := range benignLinuxMemfdMarkers {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func (r linuxMemoryFilelessMemfd) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID  string
		host    string
		pid     int64
		anomaly string
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryLinuxProcMap {
			continue
		}
		anomaly := strings.ToLower(strings.TrimSpace(e.Extra["anomaly"]))
		switch anomaly {
		case "memfd_fileless", "deleted_executable", "temp_shared_object":
		default:
			continue
		}
		mapPath := strings.TrimSpace(firstNonEmptyStr(e.Extra["path"], e.FilePath))
		if isBenignLinuxMemfdPath(mapPath) {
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
				p = "(unmapped)"
			}
			entry := cmdsem.Redact(p)
			if flags := strings.TrimSpace(e.Extra["flags"]); flags != "" {
				entry += " [" + cmdsem.Redact(flags) + "]"
			}
			pathSet[entry] = true
		}
		paths := sortedMapKeys(pathSet)
		if len(paths) > 8 {
			paths = paths[:8]
		}

		var kindLabel string
		switch k.anomaly {
		case "memfd_fileless":
			kindLabel = "fileless memfd execution"
		case "deleted_executable":
			kindLabel = "deleted executable mapping"
		default:
			kindLabel = "temp-directory shared object mapping"
		}

		title := fmt.Sprintf("Linux %s in memory: %s (PID %d)", kindLabel, proc, k.pid)
		desc := fmt.Sprintf(
			"Process %s (PID %d) on host %s (captured %s) exhibited %d %s region(s) in memory (%s): %s. "+
				"Executing ELF payloads from anonymous memfd descriptors, unlinked binaries, or temporary shared objects is a primary Linux fileless execution and in-memory injection technique (T1620, T1055).",
			proc, k.pid, orDash(first.Host), fmtTime(first.Timestamp), len(evs), kindLabel, k.anomaly, strings.Join(paths, ", "))

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh, desc, []string{"T1620", "T1055"}, capEvents(evs)))
	}
	return out
}

// ---------- Rule 4: Linux RWX Anonymous VMA Injection ----------

type linuxMemoryRWXInjection struct{}

func (linuxMemoryRWXInjection) ID() string { return "linux-memory-rwx-injection" }

func (linuxMemoryRWXInjection) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryLinuxMalfind}}
}

var linuxRWXProcessAllowlist = map[string]bool{
	"java":     true,
	"node":     true,
	"nodejs":   true,
	"python":   true,
	"python3":  true,
	"dotnet":   true,
	"chrome":   true,
	"chromium": true,
	"firefox":  true,
	"beam.smp": true,
	"ruby":     true,
	"v8":       true,
	"go":       true,
	"code":     true,
	"electron": true,
}

func isLinuxRWXAllowlistedProcess(procBase string) bool {
	if procBase == "" {
		return false
	}
	if linuxRWXProcessAllowlist[procBase] {
		return true
	}
	return strings.HasPrefix(procBase, "python3.")
}

func (r linuxMemoryRWXInjection) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID string
		host   string
		pid    int64
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryLinuxMalfind {
			continue
		}
		if !isRWXProtection(e.Extra["protection"]) {
			continue
		}
		procBase := wave2ProcessBase(e)
		if isLinuxRWXAllowlistedProcess(procBase) {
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

		title := fmt.Sprintf("Linux RWX anonymous VMA injection candidate: %s (PID %d, %d region(s))", proc, k.pid, len(evs))
		desc := fmt.Sprintf(
			"Non-JIT process %s (PID %d) on host %s (captured %s) contained %d anonymous read-write-execute (RWX) memory region(s): %s.",
			proc, k.pid, orDash(first.Host), fmtTime(first.Timestamp), len(evs), strings.Join(regions, ", "))
		if disasm := strings.TrimSpace(first.Extra["disasm"]); disasm != "" {
			desc += fmt.Sprintf(" Disassembly excerpt: %q.", truncate(cmdsem.Redact(disasm), 160))
		} else if hx := strings.TrimSpace(first.Extra["hexdump"]); hx != "" {
			desc += fmt.Sprintf(" Hexdump excerpt: %q.", truncate(cmdsem.Redact(hx), 120))
		}
		desc += " Anonymous RWX VMAs outside known JIT/browser runtimes strongly indicate shellcode or reflective ELF injection (T1055)."

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1055"}, capEvents(evs)))
	}
	return out
}

// ---------- Rule 5: Linux /proc/<PID> Bind Mount Hiding & Container Escape Mount ----------

type linuxMemoryProcBindMountHiding struct{}

func (linuxMemoryProcBindMountHiding) ID() string { return "linux-memory-proc-bind-mount-hiding" }

func (linuxMemoryProcBindMountHiding) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryLinuxMount}}
}

var reLinuxProcPIDMount = regexp.MustCompile(`^/proc/[0-9]+(?:/.*)?$`)

func (r linuxMemoryProcBindMountHiding) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID     string
		host       string
		anomaly    string
		mountPoint string
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryLinuxMount {
			continue
		}
		anomaly := strings.ToLower(strings.TrimSpace(e.Extra["mount_anomaly"]))
		mountPoint := strings.TrimSpace(firstNonEmptyStr(e.Extra["mount_point"], e.FilePath))
		if anomaly == "" && reLinuxProcPIDMount.MatchString(mountPoint) {
			anomaly = "proc_pid_bind_mount"
		}
		if anomaly != "proc_pid_bind_mount" && anomaly != "container_escape_mount" {
			continue
		}
		k := key{
			caseID:     e.CaseID,
			host:       wave4HostKey(e),
			anomaly:    anomaly,
			mountPoint: strings.ToLower(mountPoint),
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
		if a.anomaly != b.anomaly {
			return a.anomaly < b.anomaly
		}
		return a.mountPoint < b.mountPoint
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortWave4Events(evs)
		first := evs[0]

		mpDisplay := truncate(cmdsem.Redact(orDash(firstNonEmptyStr(first.Extra["mount_point"], first.FilePath))), 160)
		srcDisplay := truncate(cmdsem.Redact(orDash(first.Extra["mount_source"])), 120)
		fsType := truncate(cmdsem.Redact(orDash(first.Extra["fs_type"])), 60)
		opts := truncate(cmdsem.Redact(orDash(first.Extra["mount_options"])), 120)

		var title, desc string
		techs := []string{"T1564.001"}
		if k.anomaly == "container_escape_mount" {
			techs = []string{"T1564.001", "T1611"}
			title = fmt.Sprintf("Linux container escape mount detected in memory: %s", mpDisplay)
			desc = fmt.Sprintf(
				"Linux kernel mount table in memory on host %s (captured %s) contains a container-escape mount at %q (fs_type=%s, source=%s, options=%s). "+
					"Mounting host filesystems, cgroup release_agent paths, or host devices into a container namespace enables container breakout (T1564.001, T1611).",
				orDash(first.Host), fmtTime(first.Timestamp), mpDisplay, fsType, srcDisplay, opts)
		} else {
			title = fmt.Sprintf("Linux /proc/<PID> bind-mount process hiding in memory: %s", mpDisplay)
			desc = fmt.Sprintf(
				"Linux kernel mount table in memory on host %s (captured %s) contains a bind mount over %q (fs_type=%s, source=%s, options=%s). "+
					"Over-mounting a /proc/<PID> directory conceals a running process from ps, top, and userland monitoring tools without modifying the kernel (T1564.001).",
				orDash(first.Host), fmtTime(first.Timestamp), mpDisplay, fsType, srcDisplay, opts)
		}

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh, desc, techs, capEvents(evs)))
	}
	return out
}

// ---------- Rule 6: Linux Ptrace Process Injection ----------

type linuxMemoryPtraceInjection struct{}

func (linuxMemoryPtraceInjection) ID() string { return "linux-memory-ptrace-injection" }

func (linuxMemoryPtraceInjection) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryLinuxPtrace}}
}

var linuxPtraceDebuggerAllowlist = map[string]bool{
	"gdb":              true,
	"strace":           true,
	"ltrace":           true,
	"lldb":             true,
	"perf":             true,
	"valgrind":         true,
	"rr":               true,
	"dlv":              true,
	"delve":            true,
	"systemd-coredump": true,
}

func (r linuxMemoryPtraceInjection) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID     string
		host       string
		tracerPID  string
		tracerComm string
		traceePID  string
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryLinuxPtrace {
			continue
		}
		tracerPID := strings.TrimSpace(e.Extra["tracer_pid"])
		if tracerPID == "0" {
			continue
		}
		tracerComm := strings.TrimSpace(firstNonEmptyStr(e.Extra["tracer_comm"], e.ProcessName))
		if linuxPtraceDebuggerAllowlist[moduleBaseName(tracerComm)] {
			continue
		}
		traceePID := strings.TrimSpace(e.Extra["tracee_pid"])
		k := key{
			caseID:     e.CaseID,
			host:       wave4HostKey(e),
			tracerPID:  tracerPID,
			tracerComm: strings.ToLower(tracerComm),
			traceePID:  traceePID,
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
		if a.tracerPID != b.tracerPID {
			return a.tracerPID < b.tracerPID
		}
		if a.tracerComm != b.tracerComm {
			return a.tracerComm < b.tracerComm
		}
		return a.traceePID < b.traceePID
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortWave4Events(evs)
		first := evs[0]

		tracerDisp := truncate(cmdsem.Redact(orDash(firstNonEmptyStr(first.Extra["tracer_comm"], first.ProcessName))), 100)
		traceeDisp := truncate(cmdsem.Redact(orDash(first.Extra["tracee_comm"])), 100)
		title := fmt.Sprintf("Suspicious Linux ptrace attachment in memory: %s (PID %s) -> %s (PID %s)",
			tracerDisp, orDash(k.tracerPID), traceeDisp, orDash(k.traceePID))
		desc := fmt.Sprintf(
			"Non-debugger process %s (PID %s) was actively ptrace-attached to %s (PID %s) on host %s (captured %s). "+
				"Standard debuggers and profilers are excluded; unauthorized ptrace attachment is used for Linux process memory injection and credential harvesting (T1055.008).",
			tracerDisp, orDash(k.tracerPID), traceeDisp, orDash(k.traceePID), orDash(first.Host), fmtTime(first.Timestamp))

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1055.008"}, capEvents(evs)))
	}
	return out
}

// ---------- Rule 7: Linux Dangerous Process Capabilities ----------

type linuxMemoryDangerousCapabilities struct{}

func (linuxMemoryDangerousCapabilities) ID() string { return "linux-memory-dangerous-capabilities" }

func (linuxMemoryDangerousCapabilities) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryLinuxCapability}}
}

var linuxDangerousCapsSet = map[string]string{
	"CAP_SYS_MODULE": "CAP_SYS_MODULE",
	"SYS_MODULE":     "CAP_SYS_MODULE",
	"CAP_BPF":        "CAP_BPF",
	"BPF":            "CAP_BPF",
	"CAP_SYS_ADMIN":  "CAP_SYS_ADMIN",
	"SYS_ADMIN":      "CAP_SYS_ADMIN",
	"CAP_SYS_PTRACE": "CAP_SYS_PTRACE",
	"SYS_PTRACE":     "CAP_SYS_PTRACE",
}

var linuxRootCapDaemonAllowlist = map[string]bool{
	"systemd":        true,
	"dockerd":        true,
	"containerd":     true,
	"sshd":           true,
	"udevd":          true,
	"systemd-udevd":  true,
	"auditd":         true,
	"cron":           true,
	"rsyslogd":       true,
	"networkmanager": true,
}

func extractLinuxDangerousCaps(e model.Event) []string {
	found := map[string]bool{}
	for _, field := range []string{e.Extra["dangerous_caps"], e.Extra["effective_caps"], e.Extra["permitted_caps"]} {
		if strings.TrimSpace(field) == "" {
			continue
		}
		toks := strings.FieldsFunc(field, func(r rune) bool {
			return r == ',' || r == ';' || r == '|' || r == ' ' || r == '\t' || r == '\n'
		})
		for _, tok := range toks {
			if canonical, ok := linuxDangerousCapsSet[strings.ToUpper(strings.TrimSpace(tok))]; ok {
				found[canonical] = true
			}
		}
	}
	return sortedMapKeys(found)
}

func parseLinuxUID(e model.Event) (int64, bool) {
	if raw := strings.TrimSpace(e.Extra["uid"]); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v >= 0 {
			return v, true
		}
	}
	if strings.EqualFold(strings.TrimSpace(e.User), "root") {
		return 0, true
	}
	return -1, false
}

func (r linuxMemoryDangerousCapabilities) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID   string
		host     string
		pid      int64
		procBase string
	}
	type capGroup struct {
		events []model.Event
		caps   map[string]bool
	}
	groups := map[key]*capGroup{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryLinuxCapability {
			continue
		}
		caps := extractLinuxDangerousCaps(e)
		if len(caps) == 0 {
			continue
		}
		procBase := wave2ProcessBase(e)
		uid, uidOK := parseLinuxUID(e)
		if uidOK && uid == 0 && linuxRootCapDaemonAllowlist[procBase] {
			continue
		}
		pid, _ := wave2EventPID(e)
		k := key{
			caseID:   e.CaseID,
			host:     wave4HostKey(e),
			pid:      pid,
			procBase: procBase,
		}
		g := groups[k]
		if g == nil {
			g = &capGroup{caps: map[string]bool{}}
			groups[k] = g
			keys = append(keys, k)
		}
		g.events = append(g.events, e)
		for _, c := range caps {
			g.caps[c] = true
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
		if a.pid != b.pid {
			return a.pid < b.pid
		}
		return a.procBase < b.procBase
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave4Events(g.events)
		first := g.events[0]

		proc := truncate(cmdsem.Redact(orDash(wave2ProcessDisplay(first))), 100)
		capsList := sortedMapKeys(g.caps)
		uidStr := strings.TrimSpace(first.Extra["uid"])
		if uidStr == "" {
			uidStr = orDash(first.User)
		}
		title := fmt.Sprintf("Linux process holds dangerous kernel capabilities: %s (PID %d)", proc, k.pid)
		desc := fmt.Sprintf(
			"Process %s (PID %d, uid=%s) on host %s (captured %s) held high-risk Linux capabilities: %s. "+
				"Known root system daemons are excluded; non-root or non-standard processes holding CAP_SYS_MODULE, CAP_BPF, CAP_SYS_ADMIN, or CAP_SYS_PTRACE can load kernel modules, inject code, or escape containers (T1611).",
			proc, k.pid, truncate(cmdsem.Redact(uidStr), 32), orDash(first.Host), fmtTime(first.Timestamp), strings.Join(capsList, ", "))

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1611"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 8: Linux Interrupt Descriptor Table (IDT) Hook ----------

type linuxMemoryIDTHook struct{}

func (linuxMemoryIDTHook) ID() string { return "linux-memory-idt-hook" }

func (linuxMemoryIDTHook) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryLinuxIDTHook}}
}

func isStandardLinuxKernelModule(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "kernel", "__kernel__", "vmlinux":
		return true
	}
	return false
}

func (r linuxMemoryIDTHook) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID string
		host   string
		module string
	}
	groups := map[key][]model.Event{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryLinuxIDTHook {
			continue
		}
		mod := strings.TrimSpace(e.Extra["module"])
		if !isUnknownOrEmpty(mod) && isStandardLinuxKernelModule(mod) {
			continue
		}
		modKey := strings.ToLower(mod)
		if isUnknownOrEmpty(mod) {
			modKey = "(unknown)"
		}
		k := key{
			caseID: e.CaseID,
			host:   wave4HostKey(e),
			module: modKey,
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
		return a.module < b.module
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortWave4Events(evs)
		first := evs[0]

		entries := map[string]bool{}
		for _, e := range evs {
			entry := fmt.Sprintf("idx=%s addr=%s sym=%s",
				orDash(strings.TrimSpace(e.Extra["index"])),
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
		title := fmt.Sprintf("Linux IDT hook detected in memory: module %s (%d vector(s))", truncate(modDisplay, 90), len(evs))
		desc := fmt.Sprintf(
			"Linux memory analysis on host %s (captured %s) detected %d Interrupt Descriptor Table (IDT) handler(s) pointing outside core kernel/vmlinux to %q: %s. "+
				"Redirecting IDT interrupt vectors to unbacked memory or third-party modules is a direct kernel rootkit hooking technique (T1014).",
			orDash(first.Host), fmtTime(first.Timestamp), len(evs), truncate(modDisplay, 120), strings.Join(samples, ", "))

		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh, desc, []string{"T1014"}, capEvents(evs)))
	}
	return out
}
