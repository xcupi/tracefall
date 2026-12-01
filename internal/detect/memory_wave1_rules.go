package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

// Memory Wave 1 event type constants matching the shared ingestion/parser
// contract. Kept local to avoid cross-package coupling while remaining
// byte-identical to the normalized EventType values.
const (
	eventMemoryProcessEnv    = "memory_process_env"
	eventMemoryHandle        = "memory_handle"
	eventMemoryMutant        = "memory_mutant"
	eventMemoryCrashMetadata = "memory_crash_metadata"
	eventMemoryYaraMatch     = "memory_yara_match"
)

func memoryWave1Rules() []Rule {
	return []Rule{
		memoryCoreProcessAnomaly{},
		memoryLSASSHandleAccess{},
		memorySuspiciousNamedPipe{},
		memoryHijackedEnvVar{},
		memoryYaraSignatureMatch{},
		memoryPatchGuardCrashAnomaly{},
	}
}

// ---------- Rule 1: SANS 6-step core Windows process baseline ----------

type memoryCoreProcessAnomaly struct{}

func (memoryCoreProcessAnomaly) ID() string { return "memory-core-process-anomaly" }

func (memoryCoreProcessAnomaly) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:  []string{model.EventProcessCreate},
		Within: []string{model.ArtifactMemoryAnalysis},
	}
}

var coreSingletonProcesses = map[string]bool{
	"lsass.exe":    true,
	"services.exe": true,
	"wininit.exe":  true,
	"lsm.exe":      true,
}

var coreSystem32Processes = map[string]bool{
	"lsass.exe":    true,
	"services.exe": true,
	"wininit.exe":  true,
	"smss.exe":     true,
	"csrss.exe":    true,
	"winlogon.exe": true,
	"lsm.exe":      true,
	"svchost.exe":  true,
}

var coreSessionZeroProcesses = map[string]bool{
	"lsass.exe":    true,
	"services.exe": true,
	"wininit.exe":  true,
	"smss.exe":     true,
	"lsm.exe":      true,
}

var coreTyposquatTargets = []string{
	"svchost.exe",
	"lsass.exe",
	"csrss.exe",
	"services.exe",
	"smss.exe",
	"wininit.exe",
	"winlogon.exe",
	"explorer.exe",
	"taskhostw.exe",
	"spoolsv.exe",
}

var coreTyposquatLegit = map[string]bool{
	"svchost.exe":       true,
	"lsass.exe":         true,
	"csrss.exe":         true,
	"services.exe":      true,
	"smss.exe":          true,
	"wininit.exe":       true,
	"winlogon.exe":      true,
	"explorer.exe":      true,
	"taskhostw.exe":     true,
	"spoolsv.exe":       true,
	"lsm.exe":           true,
	"lsaiso.exe":        true,
	"taskhost.exe":      true,
	"taskhostex.exe":    true,
	"services.msc":      true,
	"csrss.dll":         true,
	"explorerframe.dll": true,
	"ssms.exe":          true, // SQL Server Management Studio (transposition of smss.exe)
}

func memorySnapshotScopeKey(e model.Event) string {
	return strings.Join([]string{
		e.CaseID,
		e.CollectionID,
		e.SourceFileID,
		strings.ToLower(strings.TrimSpace(e.Host)),
	}, "\x00")
}

func isLinuxMemoryEvent(e model.Event) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(e.Extra["memory_source"])), "linux.") {
		return true
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(e.SourceReference)), "linux.") {
		return true
	}
	return false
}

func memoryEventPPID(e model.Event) (int64, bool) {
	if e.PPID > 0 {
		return e.PPID, true
	}
	if raw := strings.TrimSpace(e.Extra["ppid"]); raw != "" {
		if v, err := strconv.ParseInt(raw, 0, 64); err == nil && v >= 0 {
			return v, true
		}
	}
	return 0, false
}

func resolveSnapshotParent(child model.Event, byPID map[int64][]model.Event) (model.Event, bool) {
	ppid, ok := memoryEventPPID(child)
	if !ok || ppid == child.PID {
		return model.Event{}, false
	}
	candidates := byPID[ppid]
	if len(candidates) == 0 {
		return model.Event{}, false
	}
	var best model.Event
	found := false
	for _, c := range candidates {
		if !child.Timestamp.IsZero() && !c.Timestamp.IsZero() && c.Timestamp.After(child.Timestamp) {
			continue
		}
		if !found {
			best = c
			found = true
			continue
		}
		// Prefer the most recent parent created before the child; if undated, prefer a running parent.
		if !c.Timestamp.IsZero() && (best.Timestamp.IsZero() || c.Timestamp.After(best.Timestamp)) {
			best = c
		} else if c.Timestamp.IsZero() && best.Timestamp.IsZero() && strings.TrimSpace(c.Extra["exit_time"]) == "" && strings.TrimSpace(best.Extra["exit_time"]) != "" {
			best = c
		}
	}
	return best, found
}

// isWindowsSystem32Path reports whether raw resolves directly under Windows\System32\.
// It accepts drive-letter paths (C:\Windows\System32\...), \SystemRoot\System32\,
// %SystemRoot%\System32\, %windir%\System32\, \Windows\System32\, and
// \Device\HarddiskVolume*\Windows\System32\ (with optional \??\ or \\?\ prefix).
func isWindowsSystem32Path(raw string) bool {
	p := strings.TrimSpace(strings.Trim(raw, `"`))
	if p == "" {
		return false
	}
	n := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	if strings.Contains(n, "..") {
		return false
	}
	n = strings.TrimPrefix(n, `\??\`)
	n = strings.TrimPrefix(n, `\\?\`)

	var rest string
	switch {
	case strings.HasPrefix(n, `\systemroot\system32\`):
		rest = n[len(`\systemroot\system32\`):]
	case strings.HasPrefix(n, `%systemroot%\system32\`):
		rest = n[len(`%systemroot%\system32\`):]
	case strings.HasPrefix(n, `%windir%\system32\`):
		rest = n[len(`%windir%\system32\`):]
	case strings.HasPrefix(n, `\windows\system32\`):
		rest = n[len(`\windows\system32\`):]
	case len(n) >= len(`c:\windows\system32\`) && n[0] >= 'a' && n[0] <= 'z' && strings.HasPrefix(n[1:], `:\windows\system32\`):
		rest = n[len(`c:\windows\system32\`):]
	case strings.HasPrefix(n, `\device\harddiskvolume`):
		afterPrefix := n[len(`\device\harddiskvolume`):]
		sep := strings.IndexByte(afterPrefix, '\\')
		if sep < 0 {
			return false
		}
		tail := afterPrefix[sep:]
		if !strings.HasPrefix(tail, `\windows\system32\`) {
			return false
		}
		rest = tail[len(`\windows\system32\`):]
	default:
		return false
	}
	return rest != "" && !strings.Contains(rest, `\`)
}

func hasSvchostDashK(cmd string) bool {
	for _, tok := range strings.Fields(cmd) {
		if strings.EqualFold(tok, "-k") {
			return true
		}
	}
	return false
}

// damerauLevenshteinDistance computes optimal string alignment (Damerau-Levenshtein)
// distance so single-character insertions, deletions, substitutions, and adjacent
// transpositions (e.g., scvhost.exe <-> svchost.exe, lssas.exe <-> lsass.exe) all
// have edit distance 1.
func damerauLevenshteinDistance(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	if la-lb > 1 || lb-la > 1 {
		return 2
	}
	d := make([][]int, la+1)
	for i := range d {
		d[i] = make([]int, lb+1)
		d[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := d[i-1][j] + 1
			ins := d[i][j-1] + 1
			sub := d[i-1][j-1] + cost
			best := del
			if ins < best {
				best = ins
			}
			if sub < best {
				best = sub
			}
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				if tr := d[i-2][j-2] + 1; tr < best {
					best = tr
				}
			}
			d[i][j] = best
		}
	}
	return d[la][lb]
}

func matchCoreProcessTyposquat(procName string) string {
	if len(procName) < 4 || coreTyposquatLegit[procName] {
		return ""
	}
	for _, target := range coreTyposquatTargets {
		if damerauLevenshteinDistance(procName, target) == 1 {
			return target
		}
	}
	return ""
}

func (r memoryCoreProcessAnomaly) Evaluate(events []model.Event) []model.Finding {
	snapshots := map[string][]model.Event{}
	var scopeKeys []string
	for _, e := range events {
		if e.EventType != model.EventProcessCreate || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		if isLinuxMemoryEvent(e) {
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
			if procs[i].PID != procs[j].PID {
				return procs[i].PID < procs[j].PID
			}
			return procs[i].ID < procs[j].ID
		})

		byPID := make(map[int64][]model.Event, len(procs))
		for _, e := range procs {
			if e.PID > 0 {
				byPID[e.PID] = append(byPID[e.PID], e)
			}
		}

		// Step (a): Singleton violation — more than 1 running instance of a core singleton process.
		runningSingletons := map[string][]model.Event{}
		seenSingletonPID := map[string]map[int64]bool{}
		for _, e := range procs {
			if strings.TrimSpace(e.Extra["exit_time"]) != "" {
				continue
			}
			name := memoryProcessName(e)
			if !coreSingletonProcesses[name] {
				continue
			}
			if e.PID > 0 {
				if seenSingletonPID[name] == nil {
					seenSingletonPID[name] = map[int64]bool{}
				}
				if seenSingletonPID[name][e.PID] {
					continue
				}
				seenSingletonPID[name][e.PID] = true
			}
			runningSingletons[name] = append(runningSingletons[name], e)
		}
		singletonNames := make([]string, 0, len(runningSingletons))
		for name, insts := range runningSingletons {
			if len(insts) > 1 {
				singletonNames = append(singletonNames, name)
			}
		}
		sort.Strings(singletonNames)
		for _, name := range singletonNames {
			insts := runningSingletons[name]
			pids := make([]string, 0, len(insts))
			for _, inst := range insts {
				pids = append(pids, fmt.Sprintf("%d", inst.PID))
			}
			first := insts[0]
			title := fmt.Sprintf("Core Windows singleton violation in memory: %d running %s instances", len(insts), name)
			desc := fmt.Sprintf(
				"Memory snapshot on host %s contains %d active (non-exited) instances of core singleton process %s (PIDs: %s). "+
					"Windows runs at most one instance of %s per boot; additional instances strongly indicate process masquerading or credential-access tooling (SANS FOR526 baseline).",
				orDash(first.Host), len(insts), name, strings.Join(pids, ", "), name)
			out = append(out, newFinding(first.CaseID, r.ID(), title,
				model.SeverityCritical, model.ConfidenceHigh, desc,
				[]string{"T1036.005", "T1055"}, capEvents(insts)))
		}

		// Steps (b)-(f): Per-process SANS 6-step baseline checks.
		for _, e := range procs {
			name := memoryProcessName(e)
			if name == "" {
				continue
			}
			var reasons []string
			critical := false

			// Step (b): Invalid Path (CRITICAL).
			if coreSystem32Processes[name] {
				imgPath := strings.TrimSpace(firstNonEmptyStr(e.ProcessPath, e.Extra["image_path"]))
				if imgPath != "" && strings.ContainsAny(imgPath, `\/:`) && !isWindowsSystem32Path(imgPath) {
					reasons = append(reasons, fmt.Sprintf("invalid image path %q (expected under \\Windows\\System32\\)", truncate(imgPath, 180)))
					critical = true
				}
			}

			// Step (c): Invalid Session ID (HIGH).
			if coreSessionZeroProcesses[name] {
				sid := strings.TrimSpace(e.Extra["session_id"])
				if sid != "" && !strings.EqualFold(sid, "N/A") && sid != "-" &&
					!strings.EqualFold(sid, "null") && !strings.EqualFold(sid, "none") && sid != "0" {
					reasons = append(reasons, fmt.Sprintf("invalid session ID %q (expected Session 0)", truncate(sid, 32)))
				}
			}

			// Step (d): Invalid Parent-Child (HIGH) — only when parent PID IS found in the snapshot.
			if parent, ok := resolveSnapshotParent(e, byPID); ok {
				pName := memoryProcessName(parent)
				if pName != "" {
					switch name {
					case "lsass.exe":
						if pName != "wininit.exe" {
							reasons = append(reasons, fmt.Sprintf("unexpected parent %s (PID %d; expected wininit.exe)", truncate(parent.ProcessName, 120), parent.PID))
						}
					case "services.exe":
						if pName != "wininit.exe" {
							reasons = append(reasons, fmt.Sprintf("unexpected parent %s (PID %d; expected wininit.exe)", truncate(parent.ProcessName, 120), parent.PID))
						}
					case "svchost.exe":
						if pName != "services.exe" {
							reasons = append(reasons, fmt.Sprintf("unexpected parent %s (PID %d; expected services.exe)", truncate(parent.ProcessName, 120), parent.PID))
						}
					case "smss.exe":
						if parent.PID != 4 && pName != "system" && pName != "smss.exe" {
							reasons = append(reasons, fmt.Sprintf("unexpected parent %s (PID %d; expected System PID 4 or smss.exe)", truncate(parent.ProcessName, 120), parent.PID))
						}
					}
				}
			}

			// Step (e): svchost.exe missing -k flag (HIGH).
			if name == "svchost.exe" && strings.TrimSpace(e.CommandLine) != "" && !hasSvchostDashK(e.CommandLine) {
				reasons = append(reasons, fmt.Sprintf("svchost.exe command line lacks required -k service group flag (%q)", truncate(e.CommandLine, 180)))
			}

			// Step (f): Core process typosquatting (CRITICAL).
			if target := matchCoreProcessTyposquat(name); target != "" {
				reasons = append(reasons, fmt.Sprintf("process name %q is edit-distance 1 from core Windows binary %q (typosquatting)", truncate(name, 120), target))
				critical = true
			}

			if len(reasons) == 0 {
				continue
			}
			sev, conf := model.SeverityHigh, model.ConfidenceMedium
			if critical {
				sev, conf = model.SeverityCritical, model.ConfidenceHigh
			}
			title := fmt.Sprintf("Core Windows process baseline anomaly in memory: %s (PID %d)", truncate(e.ProcessName, 120), e.PID)
			desc := fmt.Sprintf(
				"Process %s (PID %d, created %s) on host %s violated SANS Windows core process baseline check(s): %s. "+
					"Core Windows system processes have strict invariants for singleton count, System32 path, Session 0 isolation, parent-child lineage, svchost -k invocation, and exact binary naming.",
				truncate(e.ProcessName, 120), e.PID, fmtTime(e.Timestamp), orDash(e.Host), strings.Join(reasons, "; "))
			out = append(out, newFinding(e.CaseID, r.ID(), title, sev, conf, desc,
				[]string{"T1036.005", "T1055"}, []model.Event{e}))
		}
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- Rule 2: LSASS process handle access in memory ----------

type memoryLSASSHandleAccess struct{}

func (memoryLSASSHandleAccess) ID() string { return "memory-lsass-handle-access" }

func (memoryLSASSHandleAccess) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryHandle}}
}

var lsassHandleAllowlist = map[string]bool{
	"csrss.exe":           true,
	"wininit.exe":         true,
	"services.exe":        true,
	"svchost.exe":         true,
	"lsass.exe":           true,
	"lsaiso.exe":          true,
	"wmiprvse.exe":        true,
	"taskmgr.exe":         true,
	"msmpeng.exe":         true,
	"csfalconservice.exe": true,
	"sentinelagent.exe":   true,
	"cb.exe":              true,
	"repux.exe":           true,
	"cyserver.exe":        true,
	"vmtoolsd.exe":        true,
}

func parseHexUint64(raw string) (uint64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if fields := strings.Fields(s); len(fields) > 0 {
		s = fields[0]
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 16, 64)
	return v, err == nil
}

func isLSASSHandleTarget(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false
	}
	return strings.Contains(n, "lsass.exe") || strings.Contains(n, "lsass (") ||
		strings.HasPrefix(n, "lsass ") || n == "lsass"
}

// isDangerousLSASSAccessMask reports whether mask grants PROCESS_VM_READ (0x0010)
// combined with PROCESS_QUERY_INFORMATION (0x0400), PROCESS_QUERY_LIMITED_INFORMATION
// (0x1000), or PROCESS_ALL_ACCESS (0x1f0fff / 0x1fffff).
func isDangerousLSASSAccessMask(mask uint64) bool {
	const (
		processVMRead                  = 0x0010
		processQueryInformation        = 0x0400
		processQueryLimitedInformation = 0x1000
		processAllAccess               = 0x1f0fff
	)
	if (mask & processVMRead) == 0 {
		return false
	}
	return (mask&processQueryInformation) != 0 ||
		(mask&processQueryLimitedInformation) != 0 ||
		(mask&processAllAccess) == processAllAccess
}

func (r memoryLSASSHandleAccess) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID string
		host   string
		holder string
		pid    int64
	}
	type group struct {
		events  []model.Event
		masks   map[string]bool
		targets map[string]bool
	}
	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryHandle {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(e.Extra["handle_type"]), "Process") {
			continue
		}
		target := strings.TrimSpace(firstNonEmptyStr(e.Extra["handle_name"], e.FilePath))
		if !isLSASSHandleTarget(target) {
			continue
		}
		rawMask := strings.TrimSpace(e.Extra["granted_access"])
		mask, ok := parseHexUint64(rawMask)
		if !ok || !isDangerousLSASSAccessMask(mask) {
			continue
		}
		holder := memoryProcessName(model.Event{ProcessName: firstNonEmptyStr(e.ProcessName, e.ProcessPath)})
		if lsassHandleAllowlist[holder] {
			continue
		}
		hostKey := strings.ToLower(strings.TrimSpace(e.Host))
		if hostKey == "" {
			hostKey = "\x00" + e.CollectionID
		}
		k := key{
			caseID: e.CaseID,
			host:   hostKey,
			holder: holder,
			pid:    e.PID,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				masks:   map[string]bool{},
				targets: map[string]bool{},
			}
			groups[k] = g
			keys = append(keys, k)
		}
		g.events = append(g.events, e)
		g.masks[fmt.Sprintf("0x%x", mask)] = true
		g.targets[target] = true
	}

	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.holder != b.holder {
			return a.holder < b.holder
		}
		return a.pid < b.pid
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.events, func(i, j int) bool {
			if !g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
				return g.events[i].Timestamp.Before(g.events[j].Timestamp)
			}
			return g.events[i].ID < g.events[j].ID
		})
		masks := make([]string, 0, len(g.masks))
		for m := range g.masks {
			masks = append(masks, m)
		}
		sort.Strings(masks)
		first := g.events[0]
		procDisplay := orDash(firstNonEmptyStr(first.ProcessName, first.ProcessPath))
		title := fmt.Sprintf("Suspicious process handle to LSASS in memory: %s (PID %d)", truncate(procDisplay, 120), first.PID)
		desc := fmt.Sprintf(
			"Non-allowlisted process %s (PID %d) on host %s held %d Process handle(s) targeting lsass.exe with credential-read access rights (%s) at capture (%s). "+
				"Access masks combining PROCESS_VM_READ (0x0010) with PROCESS_QUERY_INFORMATION (0x0400) or PROCESS_QUERY_LIMITED_INFORMATION (0x1000) are characteristic of LSASS memory credential dumping (T1003.001).",
			truncate(procDisplay, 120), first.PID, orDash(first.Host), len(g.events), strings.Join(masks, ", "), fmtTime(first.Timestamp))
		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1003.001"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 3: Suspicious C2 / post-exploitation named pipe handle ----------

type memorySuspiciousNamedPipe struct{}

func (memorySuspiciousNamedPipe) ID() string { return "memory-suspicious-named-pipe" }

func (memorySuspiciousNamedPipe) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryHandle}}
}

var benignWindowsPipes = map[string]bool{
	"lsarpc":            true,
	"samr":              true,
	"srvsvc":            true,
	"wkssvc":            true,
	"netlogon":          true,
	"spoolss":           true,
	"epmapper":          true,
	"initshutdown":      true,
	"ntsvcs":            true,
	"winreg":            true,
	"eventlog":          true,
	"atsvc":             true,
	"browser":           true,
	"scerpc":            true,
	"protected_storage": true,
	"trkwks":            true,
}

var (
	rePipeCobaltMSSE    = regexp.MustCompile(`(?i)^msse-[a-z0-9_.-]+-server$`)
	rePipeCobaltStatus  = regexp.MustCompile(`(?i)^status_[0-9a-f]{2,}$`)
	rePipeCobaltMSAgent = regexp.MustCompile(`(?i)^msagent_[0-9a-f]{2,}$`)
)

func extractNamedPipeName(e model.Event) (string, bool) {
	isFileHandle := strings.EqualFold(strings.TrimSpace(e.Extra["handle_type"]), "File")
	raw := strings.TrimSpace(firstNonEmptyStr(e.Extra["handle_name"], e.FilePath))
	if raw == "" {
		return "", false
	}
	norm := strings.ToLower(strings.ReplaceAll(raw, "/", `\`))
	hasPipeMarker := strings.Contains(norm, `\namedpipe\`) || strings.Contains(norm, `\pipe\`)
	if !isFileHandle && !hasPipeMarker {
		return "", false
	}
	if idx := strings.Index(norm, `\namedpipe\`); idx >= 0 {
		return strings.Trim(norm[idx+len(`\namedpipe\`):], `\`), true
	}
	if idx := strings.Index(norm, `\pipe\`); idx >= 0 {
		return strings.Trim(norm[idx+len(`\pipe\`):], `\`), true
	}
	// Reject ordinary disk/volume file handles when no named-pipe marker is present.
	if strings.Contains(norm, `\harddiskvolume`) || strings.Contains(norm, `:\`) {
		return "", false
	}
	return strings.TrimLeft(norm, `\`), true
}

func matchSuspiciousNamedPipe(pipeName string) (string, bool) {
	if pipeName == "" || benignWindowsPipes[pipeName] {
		return "", false
	}
	switch {
	case rePipeCobaltMSSE.MatchString(pipeName):
		return "Cobalt Strike SMB beacon (msse-*-server)", true
	case strings.HasPrefix(pipeName, "postex_") || strings.Contains(pipeName, "postex_"):
		return "Cobalt Strike post-exploitation (postex_*)", true
	case rePipeCobaltStatus.MatchString(pipeName):
		return "Cobalt Strike post-exploitation (status_<hex>)", true
	case rePipeCobaltMSAgent.MatchString(pipeName):
		return "Cobalt Strike SMB beacon (msagent_<hex>)", true
	case strings.Contains(pipeName, "mojo.5688.8052."):
		return "Cobalt Strike default Chromium impersonation (mojo.5688.8052.*)", true
	case strings.Contains(pipeName, "psexesvc"):
		return "PsExec remote execution service (psexesvc)", true
	case strings.Contains(pipeName, "gruntsvc"):
		return "Covenant C2 Grunt (gruntsvc)", true
	case strings.Contains(pipeName, "sliver"):
		return "Sliver C2 named pipe", true
	case strings.Contains(pipeName, "havoc"):
		return "Havoc C2 named pipe", true
	case strings.Contains(pipeName, "meterpreter"):
		return "Metasploit Meterpreter named pipe", true
	case strings.Contains(pipeName, "remcom_communicaton") || strings.Contains(pipeName, "remcom_communication"):
		return "RemCom remote execution (remcom_communicaton)", true
	case strings.Contains(pipeName, "csexecsvc"):
		return "CSExec remote execution (csexecsvc)", true
	case strings.Contains(pipeName, "paexec"):
		return "PAExec remote execution (paexec)", true
	}
	return "", false
}

func (r memorySuspiciousNamedPipe) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID string
		host   string
		pid    int64
		pipe   string
	}
	type group struct {
		family string
		raw    string
		events []model.Event
	}
	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryHandle {
			continue
		}
		pipeName, ok := extractNamedPipeName(e)
		if !ok {
			continue
		}
		family, matched := matchSuspiciousNamedPipe(pipeName)
		if !matched {
			continue
		}
		hostKey := strings.ToLower(strings.TrimSpace(e.Host))
		if hostKey == "" {
			hostKey = "\x00" + e.CollectionID
		}
		k := key{
			caseID: e.CaseID,
			host:   hostKey,
			pid:    e.PID,
			pipe:   pipeName,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				family: family,
				raw:    firstNonEmptyStr(e.Extra["handle_name"], e.FilePath),
			}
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
		return a.pipe < b.pipe
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.events, func(i, j int) bool {
			if !g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
				return g.events[i].Timestamp.Before(g.events[j].Timestamp)
			}
			return g.events[i].ID < g.events[j].ID
		})
		first := g.events[0]
		title := fmt.Sprintf("Suspicious C2/post-exploitation named pipe handle in memory: %s (%s PID %d)",
			truncate(k.pipe, 100), truncate(orDash(first.ProcessName), 80), first.PID)
		desc := fmt.Sprintf(
			"Process %s (PID %d) on host %s held %d open handle(s) to named pipe %q (%s) at capture (%s). "+
				"Well-known C2 frameworks and remote execution utilities use distinctive named pipes for SMB lateral movement and post-exploitation IPC (T1055, T1570).",
			truncate(orDash(first.ProcessName), 120), first.PID, orDash(first.Host), len(g.events),
			truncate(g.raw, 180), g.family, fmtTime(first.Timestamp))
		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1055", "T1570"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 4: Hijacked process environment variable in memory ----------

type memoryHijackedEnvVar struct{}

func (memoryHijackedEnvVar) ID() string { return "memory-hijacked-env-var" }

func (memoryHijackedEnvVar) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryProcessEnv}}
}

func nodeOptionsHasRequire(val string) bool {
	for _, tok := range strings.Fields(val) {
		low := strings.ToLower(tok)
		if low == "--require" || strings.HasPrefix(low, "--require=") ||
			low == "-r" || strings.HasPrefix(low, "-r=") {
			return true
		}
	}
	return false
}

func isNormalWindowsComSpec(val string) bool {
	p := strings.TrimSpace(strings.Trim(val, `"`))
	if p == "" {
		return false
	}
	if !isWindowsSystem32Path(p) {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	return strings.HasSuffix(norm, `\system32\cmd.exe`)
}

func classifyHijackedEnvVar(envName, envVal string) (string, bool) {
	switch envName {
	case "COR_PROFILER", "COR_PROFILER_PATH", "COR_PROFILER_PATH_32", "COR_PROFILER_PATH_64":
		return fmt.Sprintf(".NET CLR profiler hijacking variable %s=%q", envName, truncate(envVal, 180)), true
	case "DOTNET_STARTUP_HOOKS":
		return fmt.Sprintf(".NET startup hook injection variable DOTNET_STARTUP_HOOKS=%q", truncate(envVal, 180)), true
	case "PYTHONSTARTUP":
		return fmt.Sprintf("Python startup script hijacking variable PYTHONSTARTUP=%q", truncate(envVal, 180)), true
	case "NODE_OPTIONS":
		if nodeOptionsHasRequire(envVal) {
			return fmt.Sprintf("Node.js module preload via NODE_OPTIONS=%q (--require/-r)", truncate(envVal, 180)), true
		}
	case "COMSPEC":
		if !isNormalWindowsComSpec(envVal) {
			return fmt.Sprintf("COMSPEC redirected outside \\Windows\\System32\\cmd.exe to %q", truncate(envVal, 180)), true
		}
	}
	return "", false
}

func (r memoryHijackedEnvVar) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID  string
		host    string
		pid     int64
		envName string
	}
	type group struct {
		reason string
		events []model.Event
	}
	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryProcessEnv {
			continue
		}
		envName := strings.ToUpper(strings.TrimSpace(firstNonEmptyStr(e.Extra["env_name"], e.Extra["env_key"], e.Extra["variable"])))
		envVal := strings.TrimSpace(firstNonEmptyStr(e.Extra["env_value"], e.Extra["value"]))
		if envName == "" || envVal == "" {
			continue
		}
		reason, matched := classifyHijackedEnvVar(envName, envVal)
		if !matched {
			continue
		}
		hostKey := strings.ToLower(strings.TrimSpace(e.Host))
		if hostKey == "" {
			hostKey = "\x00" + e.CollectionID
		}
		k := key{
			caseID:  e.CaseID,
			host:    hostKey,
			pid:     e.PID,
			envName: envName,
		}
		g := groups[k]
		if g == nil {
			g = &group{reason: reason}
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
		return a.envName < b.envName
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.events, func(i, j int) bool {
			if !g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
				return g.events[i].Timestamp.Before(g.events[j].Timestamp)
			}
			return g.events[i].ID < g.events[j].ID
		})
		first := g.events[0]
		title := fmt.Sprintf("Hijacked process environment variable %s in %s (PID %d)",
			k.envName, truncate(orDash(first.ProcessName), 100), first.PID)
		desc := fmt.Sprintf(
			"Process %s (PID %d) on host %s held %s at capture (%s). "+
				"Runtime profiler/startup hook variables and redirected COMSPEC paths are abused for stealthy DLL/script injection and persistence (T1574.012, T1546.015).",
			truncate(orDash(first.ProcessName), 120), first.PID, orDash(first.Host), g.reason, fmtTime(first.Timestamp))
		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1574.012", "T1546.015"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 5: YARA signature match in memory ----------

type memoryYaraSignatureMatch struct{}

func (memoryYaraSignatureMatch) ID() string { return "memory-yara-signature-match" }

func (memoryYaraSignatureMatch) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryYaraMatch}}
}

var criticalYaraKeywords = []string{
	"cobalt",
	"sliver",
	"havoc",
	"meterpreter",
	"mimikatz",
	"sekurlsa",
	"softether",
	"beacon",
	"ransom",
	"rootkit",
}

func isCriticalYaraMatch(yaraRule, yaraSeverity string) bool {
	if strings.EqualFold(strings.TrimSpace(yaraSeverity), "critical") {
		return true
	}
	low := strings.ToLower(yaraRule)
	for _, kw := range criticalYaraKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func (r memoryYaraSignatureMatch) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID   string
		host     string
		yaraRule string
		pid      int64
	}
	type group struct {
		ruleDisplay string
		critical    bool
		events      []model.Event
	}
	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryYaraMatch {
			continue
		}
		ruleName := strings.TrimSpace(firstNonEmptyStr(e.Extra["yara_rule"], e.Extra["rule_name"], e.Extra["rule"]))
		if ruleName == "" {
			ruleName = "(unnamed)"
		}
		hostKey := strings.ToLower(strings.TrimSpace(e.Host))
		if hostKey == "" {
			hostKey = "\x00" + e.CollectionID
		}
		k := key{
			caseID:   e.CaseID,
			host:     hostKey,
			yaraRule: strings.ToLower(ruleName),
			pid:      e.PID,
		}
		g := groups[k]
		if g == nil {
			g = &group{ruleDisplay: ruleName}
			groups[k] = g
			keys = append(keys, k)
		}
		if isCriticalYaraMatch(ruleName, e.Extra["yara_severity"]) {
			g.critical = true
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
		if a.yaraRule != b.yaraRule {
			return a.yaraRule < b.yaraRule
		}
		return a.pid < b.pid
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.events, func(i, j int) bool {
			if !g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
				return g.events[i].Timestamp.Before(g.events[j].Timestamp)
			}
			return g.events[i].ID < g.events[j].ID
		})
		first := g.events[0]
		sev := model.SeverityHigh
		if g.critical {
			sev = model.SeverityCritical
		}
		procPart := fmt.Sprintf("%s (PID %d)", truncate(orDash(first.ProcessName), 100), first.PID)
		if first.PID <= 0 && strings.TrimSpace(first.ProcessName) == "" {
			procPart = "kernel/physical memory"
		}
		title := fmt.Sprintf("YARA memory signature match %s in %s", truncate(g.ruleDisplay, 120), procPart)
		desc := fmt.Sprintf(
			"YARA rule %q matched %d region(s) in %s on host %s at capture (%s). "+
				"In-memory YARA matches detect unpacked payloads, reflective implants, and obfuscated shells directly in RAM (T1055, T1027).",
			truncate(g.ruleDisplay, 120), len(g.events), procPart, orDash(first.Host), fmtTime(first.Timestamp))
		if comp := strings.TrimSpace(first.Extra["yara_component"]); comp != "" {
			desc += fmt.Sprintf(" Matched string/component: %s.", truncate(comp, 160))
		}
		out = append(out, newFinding(first.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1055", "T1027"}, capEvents(g.events)))
	}
	return out
}

// ---------- Rule 6: PatchGuard / Kernel Security Check crash anomaly ----------

type memoryPatchGuardCrashAnomaly struct{}

func (memoryPatchGuardCrashAnomaly) ID() string { return "memory-patchguard-crash-anomaly" }

func (memoryPatchGuardCrashAnomaly) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryCrashMetadata}}
}

func classifyPatchGuardBugCheck(e model.Event) (codeHex, label string, ok bool) {
	rawCode := strings.TrimSpace(e.Extra["bugcheck_code"])
	if rawCode != "" {
		if code, parsed := parseHexUint64(rawCode); parsed {
			switch code {
			case 0x109:
				return "0x00000109", "CRITICAL_STRUCTURE_CORRUPTION (PatchGuard / Kernel Patch Protection)", true
			case 0x139:
				return "0x00000139", "KERNEL_SECURITY_CHECK_FAILURE", true
			default:
				return "", "", false
			}
		}
	}
	upper := strings.ToUpper(rawCode + " " + e.Extra["bugcheck_name"])
	switch {
	case strings.Contains(upper, "CRITICAL_STRUCTURE_CORRUPTION"):
		return "0x00000109", "CRITICAL_STRUCTURE_CORRUPTION (PatchGuard / Kernel Patch Protection)", true
	case strings.Contains(upper, "KERNEL_SECURITY_CHECK_FAILURE"):
		return "0x00000139", "KERNEL_SECURITY_CHECK_FAILURE", true
	}
	return "", "", false
}

func (r memoryPatchGuardCrashAnomaly) Evaluate(events []model.Event) []model.Finding {
	type key struct {
		caseID       string
		host         string
		sourceFileID string
		codeHex      string
	}
	type group struct {
		label  string
		events []model.Event
	}
	groups := map[key]*group{}
	var keys []key

	for _, e := range events {
		if e.EventType != eventMemoryCrashMetadata {
			continue
		}
		codeHex, label, ok := classifyPatchGuardBugCheck(e)
		if !ok {
			continue
		}
		hostKey := strings.ToLower(strings.TrimSpace(e.Host))
		if hostKey == "" {
			hostKey = "\x00" + e.CollectionID
		}
		k := key{
			caseID:       e.CaseID,
			host:         hostKey,
			sourceFileID: e.SourceFileID,
			codeHex:      codeHex,
		}
		g := groups[k]
		if g == nil {
			g = &group{label: label}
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
		if a.sourceFileID != b.sourceFileID {
			return a.sourceFileID < b.sourceFileID
		}
		return a.codeHex < b.codeHex
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.events, func(i, j int) bool {
			if !g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
				return g.events[i].Timestamp.Before(g.events[j].Timestamp)
			}
			return g.events[i].ID < g.events[j].ID
		})
		first := g.events[0]
		title := fmt.Sprintf("Kernel integrity crash dump BugCheck %s (%s)", k.codeHex, g.label)
		desc := fmt.Sprintf(
			"Windows crash dump metadata on host %s recorded BugCheck %s — %s at %s. "+
				"BugCheck 0x109 (PatchGuard) and 0x139 (Kernel Security Check Failure) occur when critical kernel structures, SSDT/IDT hooks, or security cookies are tampered with by rootkits or vulnerable/malicious kernel drivers (BYOVD), though defective hardware or drivers can also trigger them (T1014, T1562.001).",
			orDash(first.Host), k.codeHex, g.label, fmtTime(first.Timestamp))
		out = append(out, newFinding(first.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1014", "T1562.001"}, capEvents(g.events)))
	}
	return out
}
