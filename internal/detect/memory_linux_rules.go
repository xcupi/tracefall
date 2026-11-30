package detect

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/model"
)

const (
	memoryEventLinuxHiddenModule   = "memory_linux_hidden_module"
	memoryEventLinuxFtraceHook     = "memory_linux_ftrace_hook"
	memoryEventLinuxTracepointHook = "memory_linux_tracepoint_hook"
	memoryEventLinuxSyscallHook    = "memory_linux_syscall_hook"
	memoryEventLinuxKmsg           = "memory_linux_kmsg"
	memoryEventLinuxEnvar          = "memory_linux_envvar"
)

func linuxMemoryRules() []Rule {
	return []Rule{
		linuxMemoryHiddenModule{},
		linuxMemoryKernelHook{},
		linuxMemorySuspiciousEnv{},
		linuxMemoryTaintedKernelLog{},
	}
}

// ---------- 1. Hidden Linux kernel module ----------

type linuxMemoryHiddenModule struct{}

func (linuxMemoryHiddenModule) ID() string { return "linux-memory-hidden-kernel-module" }

func (linuxMemoryHiddenModule) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{memoryEventLinuxHiddenModule},
		Artifacts: []string{model.ArtifactMemoryAnalysis},
	}
}

func (r linuxMemoryHiddenModule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range events {
		if e.EventType != memoryEventLinuxHiddenModule || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		name := strings.TrimSpace(e.Extra["module_name"])
		if name == "" {
			name = strings.TrimSpace(e.ProcessName)
		}
		if name == "" {
			name = "(unnamed module)"
		}
		taints := strings.TrimSpace(e.Extra["taints"])
		off := strings.TrimSpace(e.Extra["offset"])
		desc := fmt.Sprintf(
			"Linux kernel module %q (offset %s, taints %q) was recovered from memory by Volatility 3 hidden-module analysis (%s) but is absent from the active kernel module list (/proc/modules or /sys/module). "+
				"Unlinking a module from the kernel module list is a primary technique used by Linux kernel module (LKM) rootkits. Corroborate with ftrace/tracepoint hooks, kernel logs (kmsg), and process memory.",
			truncate(name, 120), orDash(off), taints, orDash(e.Extra["source_plugin"]))
		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Hidden Linux kernel module in memory: %s", truncate(name, 120)),
			model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1014", "T1547.006"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. Linux kernel hook (ftrace, tracepoint, or syscall table) ----------

type linuxMemoryKernelHook struct{}

func (linuxMemoryKernelHook) ID() string { return "linux-memory-kernel-hook" }

func (linuxMemoryKernelHook) Inputs() model.EventFilter {
	return model.EventFilter{
		Types: []string{
			memoryEventLinuxHiddenModule,
			memoryEventLinuxFtraceHook,
			memoryEventLinuxTracepointHook,
			memoryEventLinuxSyscallHook,
		},
		Artifacts: []string{model.ArtifactMemoryAnalysis},
	}
}

func (r linuxMemoryKernelHook) Evaluate(events []model.Event) []model.Finding {
	hiddenMods := map[string]bool{}
	type hookKey struct {
		scope  string
		kind   string
		module string
	}
	groups := map[hookKey][]model.Event{}
	for _, e := range events {
		if e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		scope := memoryArtifactKey(e)
		switch e.EventType {
		case memoryEventLinuxHiddenModule:
			if m := strings.ToLower(strings.TrimSpace(e.Extra["module_name"])); m != "" {
				hiddenMods[scope+"\x00"+m] = true
			}
		case memoryEventLinuxFtraceHook:
			mod := strings.TrimSpace(e.Extra["module"])
			if mod == "" {
				mod = "(unknown)"
			}
			// Built-in kernel subsystems (e.g. Ubuntu 6.8+ HID-BPF __hid_bpf_tail_call)
			// register resolved callbacks under "__kernel__"; skip resolved built-in
			// kernel callbacks unless unresolved to avoid false positives on stock kernels.
			if mod == "__kernel__" && strings.TrimSpace(e.Extra["callback"]) != "" {
				continue
			}
			k := hookKey{scope: scope, kind: "ftrace", module: mod}
			groups[k] = append(groups[k], e)
		case memoryEventLinuxTracepointHook:
			mod := strings.TrimSpace(e.Extra["module"])
			if mod == "" {
				mod = "(unknown)"
			}
			k := hookKey{scope: scope, kind: "tracepoint", module: mod}
			groups[k] = append(groups[k], e)
		case memoryEventLinuxSyscallHook:
			tbl := strings.TrimSpace(e.Extra["table_name"])
			if tbl == "" {
				tbl = "syscall_table"
			}
			k := hookKey{scope: scope, kind: "syscall", module: tbl}
			groups[k] = append(groups[k], e)
		}
	}
	keys := make([]hookKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].scope != keys[j].scope {
			return keys[i].scope < keys[j].scope
		}
		if keys[i].kind != keys[j].kind {
			return keys[i].kind < keys[j].kind
		}
		return keys[i].module < keys[j].module
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sort.Slice(evs, func(i, j int) bool { return evs[i].ID < evs[j].ID })
		first := evs[0]
		isHidden := hiddenMods[k.scope+"\x00"+strings.ToLower(k.module)]

		var targets []string
		unresolved := false
		for _, e := range evs {
			switch k.kind {
			case "ftrace":
				if s := strings.TrimSpace(e.Extra["hooked_symbols"]); s != "" {
					targets = append(targets, s)
				}
				if strings.TrimSpace(e.Extra["callback"]) == "" {
					unresolved = true
				}
			case "tracepoint":
				if s := strings.TrimSpace(e.Extra["tracepoint"]); s != "" {
					targets = append(targets, s)
				}
				if strings.TrimSpace(e.Extra["probe"]) == "" {
					unresolved = true
				}
			case "syscall":
				targets = append(targets, fmt.Sprintf("idx=%s (%s)", orDash(e.Extra["syscall_index"]), orDash(e.Extra["handler_symbol"])))
				unresolved = true
			}
		}
		sort.Strings(targets)
		sample := targets
		if len(sample) > 10 {
			sample = sample[:10]
		}

		sev, conf := model.SeverityMedium, model.ConfidenceMedium
		if isHidden || unresolved || k.kind == "syscall" {
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
		}

		var title, desc string
		switch k.kind {
		case "ftrace":
			title = fmt.Sprintf("Linux kernel ftrace hooks registered by module %s (%d symbol(s))", truncate(k.module, 100), len(evs))
			desc = fmt.Sprintf(
				"Volatility 3 CheckFtrace detected %d active ftrace hook(s) owned by module %q targeting: %s. "+
					"Active ftrace callbacks targeting system calls or network handlers (such as icmp_rcv, sys_bpf, or getdents) are a hallmark of modern Linux kernel rootkits. Hidden module match: %t.",
				len(evs), k.module, strings.Join(sample, ", "), isHidden)
		case "tracepoint":
			title = fmt.Sprintf("Linux kernel tracepoint probe registered by module %s (%d probe(s))", truncate(k.module, 100), len(evs))
			desc = fmt.Sprintf(
				"Volatility 3 CheckTracepoints detected %d kernel tracepoint probe(s) owned by module %q attached to: %s. "+
					"Tracepoint probes on process/scheduler events (such as sched_process_fork) allow kernel rootkits to track or hide newly spawned processes. Hidden module match: %t.",
				len(evs), k.module, strings.Join(sample, ", "), isHidden)
		default:
			title = fmt.Sprintf("Anomalous Linux syscall table handler(s) in %s (%d entry/entries)", truncate(k.module, 100), len(evs))
			desc = fmt.Sprintf(
				"Volatility 3 Check_syscall reported %d syscall table entry/entries in %q with non-standard or unresolved handler symbols: %s. "+
					"Direct syscall table modification is a classic kernel rootkit hooking technique.",
				len(evs), k.module, strings.Join(sample, ", "))
		}
		out = append(out, newFinding(
			first.CaseID, r.ID(), title, sev, conf, desc,
			[]string{"T1014"}, capEvents(evs),
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 3. Suspicious Linux process environment variable in memory ----------

type linuxMemorySuspiciousEnv struct{}

func (linuxMemorySuspiciousEnv) ID() string { return "linux-memory-suspicious-env" }

func (linuxMemorySuspiciousEnv) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{memoryEventLinuxEnvar},
		Artifacts: []string{model.ArtifactMemoryAnalysis},
	}
}

func (r linuxMemorySuspiciousEnv) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range events {
		if e.EventType != memoryEventLinuxEnvar || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(e.Extra["env_key"]))
		val := strings.TrimSpace(e.Extra["env_value"])
		lowerVal := strings.ToLower(val)

		var reason string
		sev, conf := model.SeverityMedium, model.ConfidenceMedium
		var techs []string
		switch key {
		case "LD_PRELOAD", "LD_AUDIT":
			if val == "" {
				continue
			}
			reason = fmt.Sprintf("%s=%q injects a shared library into process execution", key, truncate(val, 160))
			sev, conf = model.SeverityHigh, model.ConfidenceMedium
			techs = []string{"T1574.006"}
		case "HISTFILE":
			if lowerVal == "/dev/null" {
				reason = "HISTFILE=/dev/null suppresses persistent shell command history"
				techs = []string{"T1562.003"}
			}
		case "HISTSIZE", "HISTFILESIZE":
			if val == "0" {
				reason = fmt.Sprintf("%s=0 disables shell command history retention", key)
				techs = []string{"T1562.003"}
			}
		case "PROMPT_COMMAND":
			if strings.Contains(lowerVal, "curl") || strings.Contains(lowerVal, "wget") ||
				strings.Contains(lowerVal, "/dev/tcp/") || strings.Contains(lowerVal, "nc ") ||
				strings.Contains(lowerVal, "base64") {
				reason = fmt.Sprintf("PROMPT_COMMAND contains suspicious shell/network command %q", truncate(val, 160))
				sev = model.SeverityHigh
				techs = []string{"T1546.004"}
			}
		}
		if reason == "" {
			continue
		}
		title := fmt.Sprintf("Suspicious Linux environment variable %s in %s (PID %d)", key, orDash(e.ProcessName), e.PID)
		desc := fmt.Sprintf(
			"Process %s (PID %d) held environment variable %s in memory: %s. "+
				"This observation reflects process memory state at capture; review process lineage and loaded libraries to confirm authorization.",
			orDash(e.ProcessName), e.PID, key, reason)
		out = append(out, newFinding(e.CaseID, r.ID(), title, sev, conf, desc, techs, []model.Event{e}))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 4. Tainted kernel module load in Linux kmsg ----------

type linuxMemoryTaintedKernelLog struct{}

func (linuxMemoryTaintedKernelLog) ID() string { return "linux-memory-tainted-kernel-log" }

func (linuxMemoryTaintedKernelLog) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{memoryEventLinuxKmsg},
		Artifacts: []string{model.ArtifactMemoryAnalysis},
	}
}

var benignOOTModulePrefixes = []string{
	"vbox", "vmw", "vmhgfs", "vmmon", "vmnet", "nvidia", "zfs", "spl",
	"wireguard", "drbd", "openafs", "wl", "rtl", "r8168", "evdi",
	"v4l2loopback", "tp_smapi", "acpi_call", "dahdi", "xt_ndpi",
}

func isBenignOOTModuleLine(lowerLine string) bool {
	mod := lowerLine
	if idx := strings.IndexByte(mod, ':'); idx > 0 && idx < 40 {
		mod = strings.TrimSpace(mod[:idx])
	}
	for _, p := range benignOOTModulePrefixes {
		if strings.HasPrefix(mod, p) {
			return true
		}
	}
	return false
}

func (r linuxMemoryTaintedKernelLog) Evaluate(events []model.Event) []model.Finding {
	byScope := map[string][]model.Event{}
	for _, e := range events {
		if e.EventType != memoryEventLinuxKmsg || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		line := strings.TrimSpace(e.Extra["line"])
		lower := strings.ToLower(line)
		if !strings.Contains(lower, "loading out-of-tree module taints kernel") &&
			!strings.Contains(lower, "module verification failed: signature") {
			continue
		}
		if isBenignOOTModuleLine(lower) {
			continue
		}
		scope := memoryArtifactKey(e)
		byScope[scope] = append(byScope[scope], e)
	}
	scopes := make([]string, 0, len(byScope))
	for s := range byScope {
		scopes = append(scopes, s)
	}
	sort.Strings(scopes)

	var out []model.Finding
	for _, scope := range scopes {
		evs := byScope[scope]
		sort.Slice(evs, func(i, j int) bool { return evs[i].Timestamp.Before(evs[j].Timestamp) })
		first := evs[0]
		title := fmt.Sprintf("Out-of-tree or unsigned kernel module load logged in kmsg (%d message(s))", len(evs))
		desc := fmt.Sprintf(
			"The Linux kernel ring buffer (kmsg) recorded %d out-of-tree or unsigned kernel module taint message(s), first at %s: %q. "+
				"Known virtualization and GPU drivers are excluded; corroborate with lsmod, hidden_modules, and ftrace hooks to rule out an LKM rootkit.",
			len(evs), fmtTime(first.Timestamp), truncate(first.Extra["line"], 220))
		out = append(out, newFinding(
			first.CaseID, r.ID(), title,
			model.SeverityMedium, model.ConfidenceHigh,
			desc, []string{"T1014", "T1547.006"}, capEvents(evs),
		))
	}
	sortFindingsDeterministic(out)
	return out
}
