package memory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AnalysisSchema marks a document written by Collect.
const AnalysisSchema = "tracefall.memory-analysis/1"

// Triage tiers control how Volatility scans Windows memory images across
// workstation to multi-terabyte enterprise server sizes.
const (
	TierFull         = "full"
	TierHybrid       = "hybrid"
	TierFastListWalk = "fast_listwalk"

	tierHybridMinBytes int64 = 64 << 30  // 64 GiB
	tierFastMinBytes   int64 = 512 << 30 // 512 GiB

	// EnvMemoryMode optionally overrides automatic size-based tier selection.
	// Supported values: "auto" (default), "full", "hybrid", "fast", "fast_listwalk".
	EnvMemoryMode = "TRACEFALL_MEMORY_MODE"

	// EnvMemoryCredAudit is an opt-in gate for Windows credential-hash audit
	// plugins (hashdump, cachedump). Default OFF; enabled only when set to
	// "1", "true", "yes", or "on" (case-insensitive).
	EnvMemoryCredAudit = "TRACEFALL_MEMORY_CRED_AUDIT"
)

// Plugin statuses.
const (
	StatusOK     = "ok"
	StatusFailed = "failed"
)

// PluginResult is one Volatility plugin's outcome.
type PluginResult struct {
	// Logical is Tracefall's name for what was asked (pslist, netscan...).
	Logical string `json:"logical"`
	// Plugin is the Volatility plugin that actually ran.
	Plugin  string           `json:"plugin"`
	Status  string           `json:"status"`
	Error   string           `json:"error,omitempty"`
	Seconds float64          `json:"seconds"`
	Rows    []map[string]any `json:"rows"`
}

// Analysis is everything Volatility reported for one memory image, in one
// document. Keeping it as ONE file (not one per plugin) is deliberate:
// the events it yields join across plugins (a process from pslist with its
// command line from cmdline), and a join across separately imported files
// would depend on the order they happened to be extracted in.
type Analysis struct {
	Schema      string            `json:"schema"`
	Volatility  string            `json:"volatility_version"`
	Isolation   string            `json:"isolation"`
	ImageName   string            `json:"image_name"`
	ImageSize   int64             `json:"image_size"`
	CollectedAt time.Time         `json:"collected_at"`
	Info        map[string]string `json:"info"`
	Plugins     []PluginResult    `json:"plugins"`
	// Recovered is what was read back from files found in memory. It is empty
	// when recovery was off, the plugin was missing, or nothing qualified;
	// RecoveryNote says which.
	Recovered    []RecoveredFile `json:"recovered_files,omitempty"`
	RecoveryNote string          `json:"recovery_note,omitempty"`
}

// plan is the ordered set of plugins, by logical name, with the names
// each has had across Volatility releases.
//
// Detection plugins run FIRST. A memory sweep is bounded by a total budget
// (Config.Timeout); if a later context plugin is slow, the checks that look
// for hidden processes, injection, unlinked modules and hidden services must
// already have had their turn.
var detectionPlan = []struct {
	logical    string
	candidates []string
}{
	{"pslist", []string{"windows.pslist.PsList"}},
	{"psscan", []string{"windows.psscan.PsScan"}},
	// Cross-checks the four process enumerations against each other. A row
	// that is in the pool scan but not in the active list is a lead, not a
	// verdict: exited and smeared processes look the same (see the rule).
	{"psxview", []string{"windows.malware.psxview.PsXView", "windows.psxview.PsXView"}},
	{"malfind", []string{"windows.malware.malfind.Malfind", "windows.malfind.Malfind"}},
	{"hollowprocesses", []string{"windows.malware.hollowprocesses.HollowProcesses", "windows.hollowprocesses.HollowProcesses"}},
	{"processghosting", []string{"windows.malware.processghosting.ProcessGhosting", "windows.processghosting.ProcessGhosting"}},
	{"pebmasquerade", []string{"windows.malware.pebmasquerade.PebMasquerade"}},
	{"ldrmodules", []string{"windows.malware.ldrmodules.LdrModules", "windows.ldrmodules.LdrModules"}},
	{"suspicious_threads", []string{"windows.malware.suspicious_threads.SuspiciousThreads", "windows.suspicious_threads.SuspiciousThreads"}},
	{"svcdiff", []string{"windows.malware.svcdiff.SvcDiff", "windows.svcdiff.SvcDiff"}},
	{"drivermodule", []string{"windows.malware.drivermodule.DriverModule", "windows.drivermodule.DriverModule"}},
}

var contextPlan = []struct {
	logical    string
	candidates []string
}{
	{"cmdline", []string{"windows.cmdline.CmdLine"}},
	{"netscan", []string{"windows.netscan.NetScan"}},
	// NetStat walks the same tracking structures through PDB offsets. Its
	// rows are merged with netscan's, preferring the row that records a
	// creation time, so one socket is one event.
	{"netstat", []string{"windows.netstat.NetStat"}},
	{"sessions", []string{"windows.sessions.Sessions"}},
	{"getsids", []string{"windows.getsids.GetSIDs"}},
	{"privileges", []string{"windows.privileges.Privs"}},
	{"dlllist", []string{"windows.dlllist.DllList"}},
	{"svcscan", []string{"windows.svcscan.SvcScan"}},
	// What was typed into command prompts. Volatility 3 reads these from
	// conhost.exe, so an image of a Windows that hosted consoles elsewhere
	// yields no rows from either; the parser says so rather than implying
	// that nothing was typed.
	{"cmdscan", []string{"windows.cmdscan.CmdScan"}},
	{"consoles", []string{"windows.consoles.Consoles"}},
	// File objects the kernel still has: files that were open or cached at
	// capture, including some that no longer exist on disk.
	{"filescan", []string{"windows.filescan.FileScan"}},
	{"userassist", []string{"windows.registry.userassist.UserAssist"}},
	{"scheduled_tasks", []string{"windows.registry.scheduled_tasks.ScheduledTasks", "windows.scheduled_tasks.ScheduledTasks"}},
	{"shimcachemem", []string{"windows.shimcachemem.ShimcacheMem"}},
	{"amcache", []string{"windows.registry.amcache.Amcache"}},
	{"hivelist", []string{"windows.registry.hivelist.HiveList"}},
}

type pluginSpec struct {
	logical    string
	candidates []string
	// optional omits the plugin from Collect's results when Volatility's -h
	// output does not advertise any candidate, preserving backward compatibility
	// with older Volatility releases and baseline test harnesses.
	optional bool
}

var plan = append(append([]struct {
	logical    string
	candidates []string
}{}, detectionPlan...), contextPlan...)

// wave1WindowsPlugins are extended Windows plugins added in Memory Wave 1.
var wave1WindowsPlugins = []pluginSpec{
	{logical: "crashinfo", candidates: []string{"windows.crashinfo.Crashinfo"}, optional: true},
	{logical: "envars", candidates: []string{"windows.envars.Envars"}, optional: true},
	{logical: "handles", candidates: []string{"windows.handles.Handles"}, optional: true},
	{logical: "mutantscan", candidates: []string{"windows.mutantscan.MutantScan"}, optional: true},
	{logical: "vadyarascan", candidates: []string{"windows.vadyarascan.VadYaraScan"}, optional: true},
}

// wave2WindowsPlugins are extended Windows kernel integrity (M5) and modern
// userland evasion (M7) plugins added in Memory Wave 2. Prefers canonical
// Volatility 3 v2.28+ windows.malware.* namespaces with legacy windows.*
// fallbacks. All entries are optional so older Volatility releases and
// baseline harnesses skip missing plugins gracefully.
var wave2WindowsPlugins = []pluginSpec{
	// Kernel Integrity (M5).
	{logical: "callbacks", candidates: []string{"windows.callbacks.Callbacks"}, optional: true},
	{logical: "ssdt", candidates: []string{"windows.ssdt.SSDT"}, optional: true},
	{logical: "modules", candidates: []string{"windows.modules.Modules"}, optional: true},
	{logical: "unloadedmodules", candidates: []string{"windows.unloadedmodules.UnloadedModules"}, optional: true},
	{logical: "orphan_kernel_threads", candidates: []string{"windows.malware.orphan_kernel_threads.Threads", "windows.orphan_kernel_threads.Threads"}, optional: true},
	{logical: "driverirp", candidates: []string{"windows.driverirp.DriverIrp"}, optional: true},
	{logical: "timers", candidates: []string{"windows.timers.Timers"}, optional: true},
	// Modern Userland Evasion (M7).
	{logical: "direct_system_calls", candidates: []string{"windows.malware.direct_system_calls.DirectSystemCalls", "windows.direct_system_calls.DirectSystemCalls"}, optional: true},
	{logical: "indirect_system_calls", candidates: []string{"windows.malware.indirect_system_calls.IndirectSystemCalls", "windows.indirect_system_calls.IndirectSystemCalls"}, optional: true},
	{logical: "unhooked_system_calls", candidates: []string{"windows.malware.unhooked_system_calls.UnhookedSystemCalls", "windows.unhooked_system_calls.UnhookedSystemCalls"}, optional: true},
	{logical: "etwpatch", candidates: []string{"windows.etwpatch.ETWPatch", "windows.malware.etwpatch.ETWPatch"}, optional: true},
	{logical: "skeleton_key_check", candidates: []string{"windows.malware.skeleton_key_check.Skeleton_Key_Check", "windows.skeleton_key_check.Skeleton_Key_Check"}, optional: true},
	{logical: "vadinfo", candidates: []string{"windows.vadinfo.VadInfo"}, optional: true},
}

// wave3WindowsPlugins are Memory Wave 3 (M12) Windows plugins: fast registry
// certificate enumeration, heavy physical MFT/ADS pool scans, and opt-in-only
// credential-hash audit plugins (gated behind EnvMemoryCredAudit). All entries
// are optional for backward compatibility.
var wave3WindowsPlugins = []pluginSpec{
	{logical: "certificates", candidates: []string{"windows.registry.certificates.Certificates"}, optional: true},
	{logical: "mftscan", candidates: []string{"windows.mftscan.MFTScan"}, optional: true},
	{logical: "mftscan_ads", candidates: []string{"windows.mftscan.ADS"}, optional: true},
	{logical: "hashdump", candidates: []string{"windows.registry.hashdump.Hashdump", "windows.hashdump.Hashdump"}, optional: true},
	{logical: "cachedump", candidates: []string{"windows.registry.cachedump.Cachedump", "windows.cachedump.Cachedump"}, optional: true},
}

// CredAuditEnabled reports whether opt-in Windows credential-audit plugins
// (hashdump, cachedump) are explicitly enabled via TRACEFALL_MEMORY_CRED_AUDIT.
// Returns true only for "1", "true", "yes", or "on" (case-insensitive).
func CredAuditEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvMemoryCredAudit))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

var windowsSpecsByLogical = func() map[string]pluginSpec {
	m := make(map[string]pluginSpec, len(plan)+len(wave1WindowsPlugins)+len(wave2WindowsPlugins)+len(wave3WindowsPlugins))
	for _, p := range plan {
		m[p.logical] = pluginSpec{logical: p.logical, candidates: append([]string(nil), p.candidates...)}
	}
	for _, p := range wave1WindowsPlugins {
		m[p.logical] = pluginSpec{logical: p.logical, candidates: append([]string(nil), p.candidates...), optional: p.optional}
	}
	for _, p := range wave2WindowsPlugins {
		m[p.logical] = pluginSpec{logical: p.logical, candidates: append([]string(nil), p.candidates...), optional: p.optional}
	}
	for _, p := range wave3WindowsPlugins {
		m[p.logical] = pluginSpec{logical: p.logical, candidates: append([]string(nil), p.candidates...), optional: p.optional}
	}
	return m
}()

func specsForLogicals(logicals ...string) []pluginSpec {
	out := make([]pluginSpec, 0, len(logicals))
	for _, name := range logicals {
		if sp, ok := windowsSpecsByLogical[name]; ok {
			out = append(out, pluginSpec{
				logical:    sp.logical,
				candidates: append([]string(nil), sp.candidates...),
				optional:   sp.optional,
			})
		}
	}
	return out
}

// SelectTriageTier chooses the Windows memory triage tier based on
// TRACEFALL_MEMORY_MODE ("full", "hybrid", "fast"/"fast_listwalk", or
// "auto"/empty) and imageSize thresholds:
//   - < 64 GiB:            TierFull ("full")
//   - 64 GiB .. < 512 GiB: TierHybrid ("hybrid")
//   - >= 512 GiB:          TierFastListWalk ("fast_listwalk")
func SelectTriageTier(imageSize int64) string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvMemoryMode))) {
	case TierFull:
		return TierFull
	case TierHybrid:
		return TierHybrid
	case "fast", TierFastListWalk, "fast-listwalk":
		return TierFastListWalk
	case "", "auto":
		// Use size thresholds below.
	}
	switch {
	case imageSize >= tierFastMinBytes:
		return TierFastListWalk
	case imageSize >= tierHybridMinBytes:
		return TierHybrid
	default:
		return TierFull
	}
}

func normalizeTier(tier string) string {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case TierHybrid:
		return TierHybrid
	case "fast", TierFastListWalk, "fast-listwalk":
		return TierFastListWalk
	default:
		return TierFull
	}
}

// WindowsPlanForTier returns the ordered Volatility 3 Windows plugin plan for
// the requested triage tier:
//   - TierFull: all detection + context plugins + Wave 1 + Wave 2 + Wave 3 plugins (+ vadyarascan when YARA rules configured; hashdump/cachedump only when TRACEFALL_MEMORY_CRED_AUDIT is enabled).
//   - TierHybrid: fast kernel list-walk detection & context plugins FIRST, then bounded scans; skips heavy global pool scans (filescan, mutantscan, mftscan, mftscan_ads).
//   - TierFastListWalk: ONLY fast kernel list-walk/header/registry/targeted plugins; skips all physical brute-force pool scans and heavy userland scans.
func WindowsPlanForTier(tier string) []pluginSpec {
	hasYARA := ConfiguredYARARulesPath() != ""
	credAudit := CredAuditEnabled()
	switch normalizeTier(tier) {
	case TierFastListWalk:
		logicals := []string{
			// Fast kernel list-walk detection.
			"pslist", "pebmasquerade", "hollowprocesses", "processghosting",
			"ldrmodules", "suspicious_threads",
			// Fast kernel integrity & targeted Wave 2 checks.
			"callbacks", "ssdt", "modules", "unloadedmodules", "orphan_kernel_threads", "skeleton_key_check",
			// Fast kernel list-walk, header, and registry context.
			"cmdline", "netstat", "sessions", "getsids", "privileges", "dlllist",
			"envars", "crashinfo",
			"userassist", "scheduled_tasks", "shimcachemem", "amcache", "hivelist",
			"certificates",
		}
		if credAudit {
			logicals = append(logicals, "hashdump", "cachedump")
		}
		return specsForLogicals(logicals...)
	case TierHybrid:
		logicals := []string{
			// Kernel list-walk detection FIRST.
			"pslist", "pebmasquerade", "hollowprocesses", "processghosting",
			"ldrmodules", "suspicious_threads",
			// Fast kernel integrity & targeted Wave 2 checks.
			"callbacks", "ssdt", "modules", "unloadedmodules", "orphan_kernel_threads", "skeleton_key_check",
			// Kernel list-walk, header, and registry context NEXT.
			"crashinfo", "cmdline", "netstat", "sessions", "getsids", "privileges",
			"dlllist", "envars", "handles", "cmdscan", "consoles",
			"userassist", "scheduled_tasks", "shimcachemem", "amcache", "hivelist",
			"certificates",
		}
		if credAudit {
			logicals = append(logicals, "hashdump", "cachedump")
		}
		if hasYARA {
			logicals = append(logicals, "vadyarascan")
		}
		// Remaining bounded scan plugins LAST (heavy global pool scans filescan/mutantscan/mftscan/mftscan_ads skipped).
		logicals = append(logicals,
			"psscan", "psxview", "malfind", "svcdiff", "drivermodule",
			"netscan", "svcscan",
			"direct_system_calls", "indirect_system_calls", "unhooked_system_calls",
			"etwpatch", "driverirp", "timers", "vadinfo",
		)
		return specsForLogicals(logicals...)
	default: // TierFull
		out := make([]pluginSpec, 0, len(plan)+len(wave1WindowsPlugins)+len(wave2WindowsPlugins)+len(wave3WindowsPlugins))
		for _, p := range plan {
			out = append(out, pluginSpec{
				logical:    p.logical,
				candidates: append([]string(nil), p.candidates...),
			})
		}
		out = append(out, specsForLogicals("crashinfo", "envars", "handles", "mutantscan")...)
		if hasYARA {
			out = append(out, specsForLogicals("vadyarascan")...)
		}
		out = append(out, specsForLogicals(
			"callbacks", "ssdt", "modules", "unloadedmodules", "orphan_kernel_threads",
			"driverirp", "timers",
			"direct_system_calls", "indirect_system_calls", "unhooked_system_calls",
			"etwpatch", "skeleton_key_check", "vadinfo",
		)...)
		out = append(out, specsForLogicals("certificates", "mftscan", "mftscan_ads")...)
		if credAudit {
			out = append(out, specsForLogicals("hashdump", "cachedump")...)
		}
		return out
	}
}

// SkippedPoolScansForTier returns the logical names of heavy physical
// pool-scan plugins intentionally omitted by the selected triage tier.
func SkippedPoolScansForTier(tier string) []string {
	switch normalizeTier(tier) {
	case TierHybrid:
		return []string{"filescan", "mutantscan", "mftscan", "mftscan_ads"}
	case TierFastListWalk:
		return []string{
			"psscan", "psxview", "malfind", "svcdiff", "drivermodule",
			"netscan", "svcscan", "filescan", "mutantscan",
			"driverirp", "timers", "mftscan", "mftscan_ads",
		}
	default:
		return nil
	}
}

// linuxPlan is the ordered Volatility 3 Linux plugin set: rootkit/hook
// detection plugins first, then process, network, shell, module, kernel log,
// environment, interface, and Wave 4 extended context plugins. Prefers
// canonical v2.28+ linux.malware.* namespaces with legacy linux.* fallbacks.
var linuxPlan = []pluginSpec{
	// Detection plugins first.
	{logical: "linux_hidden_modules", candidates: []string{"linux.malware.hidden_modules.Hidden_modules", "linux.hidden_modules.Hidden_modules"}},
	{logical: "linux_modxview", candidates: []string{"linux.malware.modxview.Modxview", "linux.modxview.Modxview"}},
	{logical: "linux_check_ftrace", candidates: []string{"linux.tracing.ftrace.CheckFtrace"}},
	{logical: "linux_check_tracepoints", candidates: []string{"linux.tracing.tracepoints.CheckTracepoints"}},
	{logical: "linux_check_syscall", candidates: []string{"linux.malware.check_syscall.Check_syscall", "linux.check_syscall.Check_syscall"}},
	// Wave 4 Linux detection plugins (M13; optional for older Volatility builds).
	{logical: "linux_ebpf", candidates: []string{"linux.ebpf.EBPF"}, optional: true},
	{logical: "linux_netfilter", candidates: []string{"linux.malware.netfilter.Netfilter", "linux.netfilter.Netfilter"}, optional: true},
	{logical: "linux_malfind", candidates: []string{"linux.malware.malfind.Malfind", "linux.malfind.Malfind"}, optional: true},
	{logical: "linux_check_idt", candidates: []string{"linux.malware.check_idt.Check_idt", "linux.check_idt.Check_idt"}, optional: true},
	// Context plugins next.
	{logical: "linux_pslist", candidates: []string{"linux.pslist.PsList"}},
	{logical: "linux_psaux", candidates: []string{"linux.psaux.PsAux"}},
	{logical: "linux_sockstat", candidates: []string{"linux.sockstat.Sockstat"}},
	{logical: "linux_bash", candidates: []string{"linux.bash.Bash"}},
	{logical: "linux_lsmod", candidates: []string{"linux.lsmod.Lsmod"}},
	{logical: "linux_kmsg", candidates: []string{"linux.kmsg.Kmsg"}},
	{logical: "linux_envars", candidates: []string{"linux.envars.Envars"}},
	{logical: "linux_ip_addr", candidates: []string{"linux.ip.Addr"}},
	{logical: "linux_kthreads", candidates: []string{"linux.kthreads.Kthreads"}},
	// Wave 4 Linux context plugins (M13; optional for older Volatility builds).
	{logical: "linux_elfs", candidates: []string{"linux.elfs.Elfs"}, optional: true},
	{logical: "linux_lsof", candidates: []string{"linux.lsof.Lsof"}, optional: true},
	{logical: "linux_maps", candidates: []string{"linux.proc.Maps"}, optional: true},
	{logical: "linux_capabilities", candidates: []string{"linux.capabilities.Capabilities"}, optional: true},
	{logical: "linux_ptrace", candidates: []string{"linux.ptrace.Ptrace"}, optional: true},
	{logical: "linux_mountinfo", candidates: []string{"linux.mountinfo.MountInfo"}, optional: true},
}

// macPlan is the ordered Volatility 3 macOS plugin set (M15 + FOR518 mac.ifconfig):
// rootkit/hook/injection detection plugins first, then process, network,
// interface, open files, kernel extensions, shell history, kernel log, and
// environment context plugins.
var macPlan = []pluginSpec{
	// Detection plugins first.
	{logical: "mac_malfind", candidates: []string{"mac.malfind.Malfind"}, optional: true},
	{logical: "mac_check_syscall", candidates: []string{"mac.check_syscall.Check_syscall"}, optional: true},
	{logical: "mac_check_trap_table", candidates: []string{"mac.check_trap_table.Check_trap_table"}, optional: true},
	{logical: "mac_check_sysctl", candidates: []string{"mac.check_sysctl.Check_sysctl"}, optional: true},
	{logical: "mac_kauth_listeners", candidates: []string{"mac.kauth_listeners.Kauth_listeners"}, optional: true},
	{logical: "mac_socket_filters", candidates: []string{"mac.socket_filters.Socket_filters"}, optional: true},
	{logical: "mac_timers", candidates: []string{"mac.timers.Timers"}, optional: true},
	// Context plugins next.
	{logical: "mac_pslist", candidates: []string{"mac.pslist.PsList"}},
	{logical: "mac_psaux", candidates: []string{"mac.psaux.PsAux"}, optional: true},
	{logical: "mac_pstree", candidates: []string{"mac.pstree.PsTree"}, optional: true},
	{logical: "mac_netstat", candidates: []string{"mac.netstat.Netstat"}, optional: true},
	{logical: "mac_ifconfig", candidates: []string{"mac.ifconfig.Ifconfig"}, optional: true},
	{logical: "mac_lsof", candidates: []string{"mac.lsof.Lsof"}, optional: true},
	{logical: "mac_lsmod", candidates: []string{"mac.lsmod.Lsmod"}, optional: true},
	{logical: "mac_bash", candidates: []string{"mac.bash.Bash"}, optional: true},
	{logical: "mac_dmesg", candidates: []string{"mac.dmesg.Dmesg"}, optional: true},
	{logical: "mac_envars", candidates: []string{"mac.envars.Envars"}, optional: true},
}

// LinuxPlanLogicals returns the ordered logical plugin names in linuxPlan.
func LinuxPlanLogicals() []string {
	out := make([]string, len(linuxPlan))
	for i, sp := range linuxPlan {
		out[i] = sp.logical
	}
	return out
}

// MacPlanLogicals returns the ordered logical plugin names in macPlan.
func MacPlanLogicals() []string {
	out := make([]string, len(macPlan))
	for i, sp := range macPlan {
		out[i] = sp.logical
	}
	return out
}

const (
	infoPlugin          = "windows.info.Info"
	bannersPlugin       = "banners.Banners"
	linuxBoottimePlugin = "linux.boottime.Boottime"
	macPsListPlugin     = "mac.pslist.PsList"
	macBashPlugin       = "mac.bash.Bash"
)

// Identity is what Volatility says about an image before any analysis.
type Identity struct {
	Volatility string            `json:"volatility_version"`
	Isolation  string            `json:"isolation"`
	Info       map[string]string `json:"info"`
	available  map[string]bool
}

// Identify probes windows.info first (preserving Windows behavior), and if
// that fails and this Volatility offers Linux or macOS plugins, probes
// banners.Banners + linux.boottime.Boottime (Linux) and then banners.Banners
// + mac.pslist.PsList/mac.bash.Bash (macOS).
func Identify(ctx context.Context, r *Runner, image string) (Identity, error) {
	id := Identity{Isolation: string(r.Isolation()), Info: map[string]string{}}
	version, err := r.Version(ctx)
	if err != nil {
		return id, err
	}
	id.Volatility = version
	if id.available, err = r.Plugins(ctx); err != nil {
		return id, err
	}
	out, _, err := r.Run(ctx, image, infoPlugin)
	if err == nil {
		rows, parseErr := ParseRows(out)
		if parseErr != nil {
			return id, parseErr
		}
		for _, row := range rows {
			k, _ := row["Variable"].(string)
			v, _ := row["Value"].(string)
			if k != "" {
				id.Info[k] = v
			}
		}
		id.Info["OS"] = "windows"
		return id, nil
	}

	// Probe Linux memory image if this Volatility offers Linux plugins and
	// Windows identification failed due to missing/unmatched symbols or layer.
	if (errors.Is(err, ErrSymbols) || errors.Is(err, ErrUnrecognised)) && id.available[linuxBoottimePlugin] {
		linuxID, linuxErr, isLinux := identifyLinux(ctx, r, image, id)
		if isLinux {
			return linuxID, linuxErr
		}
	}

	// Probe macOS memory image only after both Windows and Linux did not match.
	if (errors.Is(err, ErrSymbols) || errors.Is(err, ErrUnrecognised)) &&
		(id.available[macPsListPlugin] || id.available[macBashPlugin]) {
		macID, macErr, isMac := identifyMac(ctx, r, image, id)
		if isMac {
			return macID, macErr
		}
	}
	return id, fmt.Errorf("identifying the image: %w", r.explainSymbolError(ctx, image, err))
}

func identifyLinux(ctx context.Context, r *Runner, image string, id Identity) (Identity, error, bool) {
	banner := ""
	if id.available[bannersPlugin] {
		if bout, _, berr := r.Run(ctx, image, bannersPlugin); berr == nil {
			if brows, perr := ParseRows(bout); perr == nil {
				banner = pickLinuxBanner(brows)
			}
		}
	}
	// If banners.Banners ran and found no Linux banner at all, avoid running
	// linux.boottime on non-Linux dumps (fast path for missing Windows symbols).
	if id.available[bannersPlugin] && banner == "" {
		return id, nil, false
	}
	out, _, err := r.Run(ctx, image, linuxBoottimePlugin)
	if err != nil {
		if banner != "" {
			if errors.Is(err, ErrSymbols) || errors.Is(err, ErrUnrecognised) {
				return id, fmt.Errorf("identifying Linux memory image: kernel banner %q matched no installed Volatility 3 ISF symbol table; place the matching Linux ISF (.json/.json.gz/.json.xz) beside the memory image or in TRACEFALL_VOLATILITY_SYMBOLS: %w", banner, ErrSymbols), true
			}
			return id, fmt.Errorf("identifying Linux memory image (%q): %w", banner, err), true
		}
		return id, nil, false
	}
	rows, parseErr := ParseRows(out)
	if parseErr != nil {
		return id, parseErr, true
	}
	id.Info["OS"] = "linux"
	if banner != "" {
		id.Info["LinuxBanner"] = banner
	}
	for _, row := range rows {
		if bt, ok := row["Boot Time"].(string); ok && strings.TrimSpace(bt) != "" {
			id.Info["BootTime"] = strings.TrimSpace(bt)
			break
		}
	}
	return id, nil, true
}

func pickLinuxBanner(rows []map[string]any) string {
	best := ""
	bestClean := false
	for _, r := range rows {
		b, _ := r["Banner"].(string)
		b = strings.TrimSpace(b)
		if !strings.HasPrefix(b, "Linux version ") || len(b) >= 400 {
			continue
		}
		clean := strings.Count(b, "(") == strings.Count(b, ")") && strings.Contains(b, "UTC")
		switch {
		case best == "":
			best, bestClean = b, clean
		case clean && !bestClean:
			best, bestClean = b, true
		case clean == bestClean && strings.Contains(b, "UTC") && !strings.Contains(best, "UTC"):
			best, bestClean = b, clean
		case clean && bestClean && len(b) < len(best):
			best = b
		}
	}
	return best
}

func identifyMac(ctx context.Context, r *Runner, image string, id Identity) (Identity, error, bool) {
	banner := ""
	bannersRan := false
	if id.available[bannersPlugin] {
		if bout, _, berr := r.Run(ctx, image, bannersPlugin); berr == nil {
			if brows, perr := ParseRows(bout); perr == nil {
				bannersRan = true
				banner = pickDarwinBanner(brows)
			}
		}
	}
	// If banners.Banners succeeded and found no Darwin kernel banner at all,
	// avoid running mac plugins on non-macOS error paths.
	if bannersRan && banner == "" {
		return id, nil, false
	}
	probePlugin := macPsListPlugin
	if !id.available[probePlugin] {
		probePlugin = macBashPlugin
	}
	out, _, err := r.Run(ctx, image, probePlugin)
	if err != nil {
		if banner != "" {
			if errors.Is(err, ErrSymbols) || errors.Is(err, ErrUnrecognised) {
				return id, fmt.Errorf("identifying macOS memory image: kernel banner %q matched no installed Volatility 3 ISF symbol table; place the matching macOS ISF (.json/.json.gz/.json.xz) beside the memory image or in TRACEFALL_VOLATILITY_SYMBOLS: %w", banner, ErrSymbols), true
			}
			return id, fmt.Errorf("identifying macOS memory image (%q): %w", banner, err), true
		}
		return id, nil, false
	}
	if _, parseErr := ParseRows(out); parseErr != nil {
		return id, parseErr, true
	}
	id.Info["OS"] = "macos"
	if banner != "" {
		id.Info["DarwinBanner"] = banner
	}
	return id, nil, true
}

func pickDarwinBanner(rows []map[string]any) string {
	best := ""
	bestClean := false
	for _, r := range rows {
		b, _ := r["Banner"].(string)
		b = strings.TrimSpace(b)
		if !strings.Contains(b, "Darwin Kernel Version") || len(b) >= 400 {
			continue
		}
		clean := strings.HasPrefix(b, "Darwin Kernel Version") && strings.Contains(b, "root:xnu-")
		switch {
		case best == "":
			best, bestClean = b, clean
		case clean && !bestClean:
			best, bestClean = b, true
		case clean == bestClean && strings.HasPrefix(b, "Darwin Kernel Version") && !strings.HasPrefix(best, "Darwin Kernel Version"):
			best, bestClean = b, clean
		case clean && bestClean && len(b) < len(best):
			best = b
		}
	}
	return best
}

// Collect runs the Windows plugin set against image.
//
// windows.info runs first and must succeed: if Volatility cannot identify
// the image, nothing else is attempted and the error says why. After that,
// a plugin that fails is recorded with its error and the rest continue,
// because plugins break independently across Windows builds and losing the
// process list to a netscan failure would be a worse outcome than a gap
// that is stated.
func Collect(ctx context.Context, r *Runner, image string, progress func(plugin string)) (Analysis, error) {
	if err := ctx.Err(); err != nil {
		return Analysis{}, err
	}
	img, err := OpenImage(image)
	if err != nil {
		return Analysis{}, err
	}
	imgSize, imgName := img.Size, filepath.Base(img.Name)
	if err := img.Close(); err != nil {
		return Analysis{}, err
	}
	id, err := Identify(ctx, r, image)
	a := Analysis{
		Schema: AnalysisSchema, Volatility: id.Volatility, Isolation: id.Isolation,
		ImageName: imgName, ImageSize: imgSize, CollectedAt: time.Now().UTC(),
		Info: id.Info, Plugins: []PluginResult{},
	}
	if a.Info == nil {
		a.Info = map[string]string{}
	}
	if fmtInfo, fmtErr := InspectImageFile(image); fmtErr == nil && fmtInfo.Kind != "" {
		a.Info["image_format"] = fmtInfo.Kind
		if fmtInfo.Note != "" {
			a.Info["image_format_note"] = fmtInfo.Note
		}
	}
	if err != nil {
		return a, err
	}
	version := id.Volatility
	available := id.available
	isLinux := strings.EqualFold(id.Info["OS"], "linux")
	isMac := strings.EqualFold(id.Info["OS"], "macos")
	if progress != nil {
		switch {
		case isLinux:
			progress(linuxBoottimePlugin)
		case isMac:
			progress(macPsListPlugin)
		default:
			progress(infoPlugin)
		}
	}

	var activePlan []pluginSpec
	switch {
	case isLinux:
		activePlan = append(make([]pluginSpec, 0, len(linuxPlan)), linuxPlan...)
	case isMac:
		activePlan = append(make([]pluginSpec, 0, len(macPlan)), macPlan...)
	default:
		tier := SelectTriageTier(imgSize)
		if a.Info == nil {
			a.Info = map[string]string{}
		}
		a.Info["memory_triage_tier"] = tier
		if skipped := SkippedPoolScansForTier(tier); len(skipped) > 0 {
			a.Info["skipped_pool_scans"] = strings.Join(skipped, ",")
		}
		activePlan = WindowsPlanForTier(tier)
	}

	// Prepare deterministic plugin result slots in plan order (detection
	// plugins first, then context plugins). Unavailable baseline plugins are
	// recorded immediately and skipped by the worker pool; optional Wave 1/Wave 2
	// plugins absent from Volatility's -h list are omitted so older releases
	// stay clean.
	results := make([]PluginResult, 0, len(activePlan))
	type pluginJob struct {
		idx     int
		logical string
		name    string
	}
	jobs := make([]pluginJob, 0, len(activePlan))
	for _, p := range activePlan {
		name, ok := ResolvePlugin(available, p.candidates...)
		if !ok {
			if p.optional {
				continue
			}
			results = append(results, PluginResult{
				Logical: p.logical,
				Plugin:  p.candidates[0],
				Status:  StatusFailed,
				Error:   fmt.Sprintf("this Volatility (%s) does not offer %s", version, p.candidates[0]),
				Rows:    []map[string]any{},
			})
			continue
		}
		idx := len(results)
		results = append(results, PluginResult{
			Logical: p.logical,
			Plugin:  name,
			Status:  StatusFailed,
			Rows:    []map[string]any{},
		})
		jobs = append(jobs, pluginJob{idx: idx, logical: p.logical, name: name})
	}

	workers := r.workers()
	if len(jobs) > 0 && workers > len(jobs) {
		workers = len(jobs)
	}
	cacheDirs, err := prepareWorkerCacheDirs(r.cfg.CacheDir, workers)
	if err != nil {
		return a, err
	}

	// One budget bounds the whole sweep; one bounds each plugin inside it.
	// A plugin that times out is recorded and the sweep continues, because a
	// netscan that needs an hour must not cost the process list, and one
	// slow plugin must not leave the remaining plugins unaccounted for.
	// Independent read-only plugins execute across up to Workers concurrent
	// slots, each with its own cache directory so Volatility's SQLite cache is
	// never contended across processes. Results are stored by plan index for
	// strictly deterministic output ordering.
	sweepCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()

	var (
		nextJob    int64 = -1
		progressMu sync.Mutex
		wg         sync.WaitGroup
	)
	notRunMsg := fmt.Sprintf("not run: the analysis time budget of %s was exhausted", r.cfg.Timeout)
	notCompletedMsg := fmt.Sprintf("not completed: the analysis time budget of %s was exhausted", r.cfg.Timeout)

	for slot := 0; slot < workers; slot++ {
		workerCache := cacheDirs[slot]
		wg.Add(1)
		go func(cacheDir string) {
			defer wg.Done()
			for {
				j := int(atomic.AddInt64(&nextJob, 1))
				if j >= len(jobs) {
					return
				}
				job := jobs[j]
				if ctx.Err() != nil {
					return
				}
				if sweepCtx.Err() != nil {
					results[job.idx].Error = notRunMsg
					continue
				}
				if progress != nil {
					progressMu.Lock()
					progress(job.name)
					progressMu.Unlock()
				}
				var extraArgs []string
				if job.logical == "vadyarascan" {
					yaraFile, _, yaraErr := prepareVolatilityYARAFile(cacheDir)
					if yaraErr != nil {
						res := results[job.idx]
						res.Error = yaraErr.Error()
						results[job.idx] = res
						continue
					}
					if yaraFile == "" {
						res := results[job.idx]
						res.Error = "no YARA rules configured"
						results[job.idx] = res
						continue
					}
					extraArgs = []string{"--yara-file", yaraFile}
				}
				pluginCtx, pluginCancel := context.WithTimeout(sweepCtx, r.cfg.PluginTimeout)
				start := time.Now()
				raw, _, runErr := r.runWithCache(pluginCtx, image, cacheDir, job.name, extraArgs...)
				elapsed := time.Since(start).Seconds()
				pluginDeadline := pluginCtx.Err()
				pluginCancel()

				res := results[job.idx]
				res.Seconds = elapsed
				if runErr != nil {
					if errors.Is(ctx.Err(), context.Canceled) {
						return
					}
					switch {
					case errors.Is(pluginDeadline, context.DeadlineExceeded) && sweepCtx.Err() != nil:
						// The plugin was killed by the sweep's total budget, not by
						// its own limit. Say which, and account for the rest.
						res.Error = notCompletedMsg
					case errors.Is(pluginDeadline, context.DeadlineExceeded):
						res.Error = fmt.Sprintf("timed out after %s (per-plugin limit)", r.cfg.PluginTimeout)
					default:
						res.Error = runErr.Error()
					}
					results[job.idx] = res
					continue
				}
				rows, parseErr := ParseRows(raw)
				if parseErr != nil {
					res.Error = parseErr.Error()
					results[job.idx] = res
					continue
				}
				res.Status, res.Rows = StatusOK, rows
				results[job.idx] = res
			}
		}(workerCache)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return a, err
	}
	a.Plugins = results
	for _, pr := range a.Plugins {
		if pr.Logical == "filescan" && pr.Status == StatusOK {
			if err := ctx.Err(); err != nil {
				return a, err
			}
			a.Recovered, a.RecoveryNote = r.Recover(ctx, image, pr.Rows, available, progress)
		}
	}
	return a, nil
}
