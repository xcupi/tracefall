package memory

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AnalysisSchema marks a document written by Collect.
const AnalysisSchema = "tracefall.memory-analysis/1"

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
}

var plan = append(append([]struct {
	logical    string
	candidates []string
}{}, detectionPlan...), contextPlan...)

// linuxPlan is the ordered Volatility 3 Linux plugin set: rootkit/hook
// detection plugins first, then process, network, shell, module, kernel log,
// environment, and interface context plugins. Prefers canonical v2.28+
// linux.malware.* namespaces with legacy linux.* fallbacks.
var linuxPlan = []pluginSpec{
	// Detection plugins first.
	{"linux_hidden_modules", []string{"linux.malware.hidden_modules.Hidden_modules", "linux.hidden_modules.Hidden_modules"}},
	{"linux_modxview", []string{"linux.malware.modxview.Modxview", "linux.modxview.Modxview"}},
	{"linux_check_ftrace", []string{"linux.tracing.ftrace.CheckFtrace"}},
	{"linux_check_tracepoints", []string{"linux.tracing.tracepoints.CheckTracepoints"}},
	{"linux_check_syscall", []string{"linux.malware.check_syscall.Check_syscall", "linux.check_syscall.Check_syscall"}},
	// Context plugins next.
	{"linux_pslist", []string{"linux.pslist.PsList"}},
	{"linux_psaux", []string{"linux.psaux.PsAux"}},
	{"linux_sockstat", []string{"linux.sockstat.Sockstat"}},
	{"linux_bash", []string{"linux.bash.Bash"}},
	{"linux_lsmod", []string{"linux.lsmod.Lsmod"}},
	{"linux_kmsg", []string{"linux.kmsg.Kmsg"}},
	{"linux_envars", []string{"linux.envars.Envars"}},
	{"linux_ip_addr", []string{"linux.ip.Addr"}},
	{"linux_kthreads", []string{"linux.kthreads.Kthreads"}},
}

const (
	infoPlugin          = "windows.info.Info"
	bannersPlugin       = "banners.Banners"
	linuxBoottimePlugin = "linux.boottime.Boottime"
)

// Identity is what Volatility says about an image before any analysis.
type Identity struct {
	Volatility string            `json:"volatility_version"`
	Isolation  string            `json:"isolation"`
	Info       map[string]string `json:"info"`
	available  map[string]bool
}

// Identify probes windows.info first (preserving Windows behavior), and if
// that fails and this Volatility offers Linux plugins, probes banners.Banners
// and linux.boottime.Boottime to identify Linux memory images.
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
	if err != nil {
		return a, err
	}
	version := id.Volatility
	available := id.available
	isLinux := strings.EqualFold(id.Info["OS"], "linux")
	if progress != nil {
		if isLinux {
			progress(linuxBoottimePlugin)
		} else {
			progress(infoPlugin)
		}
	}

	activePlan := make([]pluginSpec, 0, len(plan))
	if isLinux {
		activePlan = append(activePlan, linuxPlan...)
	} else {
		for _, p := range plan {
			activePlan = append(activePlan, pluginSpec{logical: p.logical, candidates: p.candidates})
		}
	}

	// Prepare deterministic plugin result slots in plan order (detection
	// plugins first, then context plugins). Unavailable plugins are recorded
	// immediately and skipped by the worker pool.
	results := make([]PluginResult, len(activePlan))
	type pluginJob struct {
		idx  int
		name string
	}
	jobs := make([]pluginJob, 0, len(activePlan))
	for i, p := range activePlan {
		res := PluginResult{Logical: p.logical, Status: StatusFailed, Rows: []map[string]any{}}
		name, ok := ResolvePlugin(available, p.candidates...)
		if !ok {
			res.Plugin = p.candidates[0]
			res.Error = fmt.Sprintf("this Volatility (%s) does not offer %s", version, p.candidates[0])
			results[i] = res
			continue
		}
		res.Plugin = name
		results[i] = res
		jobs = append(jobs, pluginJob{idx: i, name: name})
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
				pluginCtx, pluginCancel := context.WithTimeout(sweepCtx, r.cfg.PluginTimeout)
				start := time.Now()
				raw, _, runErr := r.runWithCache(pluginCtx, image, cacheDir, job.name)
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
