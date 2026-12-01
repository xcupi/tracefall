package volatility

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// wave1SecurityEnvExact lists environment variable names that carry high
// forensic or security value (CLR/.NET profiling hooks, script/runtime
// injection hooks, proxy redirection, command interpreter overrides).
var wave1SecurityEnvExact = map[string]bool{
	"COR_PROFILER":         true,
	"COR_ENABLE_PROFILING": true,
	"COR_PROFILER_PATH":    true,
	"DOTNET_STARTUP_HOOKS": true,
	"COMPLUS_VERSION":      true,
	"COMSPEC":              true,
	"HTTP_PROXY":           true,
	"HTTPS_PROXY":          true,
	"ALL_PROXY":            true,
	"NO_PROXY":             true,
	"PROMPT":               true,
	"PSMODULEPATH":         true,
	"LD_PRELOAD":           true,
	"PYTHONSTARTUP":        true,
	"NODE_OPTIONS":         true,
	"JAVA_TOOL_OPTIONS":    true,
}

// wave1SecurityEnvNameSubstrings match variable names likely carrying
// credentials, proxies, or runtime hooks.
var wave1SecurityEnvNameSubstrings = []string{
	"PASS", "SECRET", "TOKEN", "KEY", "CRED", "PROXY", "PROFILER", "HOOK",
}

// wave1SecretEnvNameSubstrings identify variable names whose values MUST be
// replaced with "[REDACTED]" so credentials never persist in SQLite or raw rows.
var wave1SecretEnvNameSubstrings = []string{
	"PASS", "SECRET", "TOKEN", "KEY", "CRED",
}

func isSecretEnvVarName(name string) bool {
	upper := strings.ToUpper(name)
	for _, sub := range wave1SecretEnvNameSubstrings {
		if strings.Contains(upper, sub) {
			return true
		}
	}
	return false
}

func isSecurityRelevantEnvar(name, value string) bool {
	upperName := strings.ToUpper(name)
	if wave1SecurityEnvExact[upperName] {
		return true
	}
	for _, sub := range wave1SecurityEnvNameSubstrings {
		if strings.Contains(upperName, sub) {
			return true
		}
	}
	lowerVal := strings.ToLower(value)
	for _, sub := range []string{"http://", "https://", "powershell", "cmd.exe"} {
		if strings.Contains(lowerVal, sub) {
			return true
		}
	}
	normVal := strings.ReplaceAll(lowerVal, "/", `\`)
	for _, sub := range []string{`\temp\`, `\appdata\`, `\programdata\`} {
		if strings.Contains(normVal, sub) {
			return true
		}
	}
	return false
}

func sanitizeRowCopy(r map[string]any, key, value string) map[string]any {
	cp := make(map[string]any, len(r))
	for k, v := range r {
		cp[k] = v
	}
	cp[key] = value
	return cp
}

// mapEnvars maps security-relevant Windows process environment variables from
// windows.envars.Envars while filtering routine OS noise and redacting secrets.
func mapEnvars(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.envars.Envars"
	}
	for i, r := range rows {
		pid, ok := validPID(r)
		variable := strings.TrimSpace(str(r, "Variable"))
		if !ok || variable == "" {
			*skipped++
			continue
		}
		rawVal := str(r, "Value")
		if !isSecurityRelevantEnvar(variable, rawVal) {
			continue
		}
		redacted := false
		outVal := rawVal
		if isSecretEnvVarName(variable) {
			outVal = "[REDACTED]"
			redacted = true
		} else {
			rVal := cmdsem.Redact(rawVal)
			if rVal != rawVal {
				outVal = rVal
				redacted = true
			}
		}

		extra := memoryExtra(snapshot)
		extra["pid"] = strconv.FormatInt(pid, 10)
		extra["env_name"] = clip(variable, 256)
		extra["env_value"] = clip(outVal, maxExtraLen)
		if blk := hexOf(r, "Block"); blk != "" {
			extra["block"] = blk
		}
		if redacted {
			extra["secret_redacted"] = "true"
		}
		extra["memory_source"] = "windows.envars"
		extra["claim_note"] = "The environment variable was read from the process PEB block in memory at capture. It shows the process environment at the snapshot, not who set it or whether the value was actively used."

		rawRow := r
		if redacted {
			rawRow = sanitizeRowCopy(r, "Value", outVal)
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryProcessEnv,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			PID:             pid,
			ProcessName:     clip(strings.TrimSpace(str(r, "Process")), 256),
			Confidence:      0.8,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
	}
}

func normalizePlaceholder(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" || strings.EqualFold(s, "N/A") || strings.EqualFold(s, "null") {
		return ""
	}
	return s
}

// isHighSignalProcessAccess checks whether a Windows Process handle access mask
// grants memory read/write, thread/process creation, handle duplication, or
// generic/full access rights (while excluding routine query-only masks).
func isHighSignalProcessAccess(r map[string]any) bool {
	mask, ok := intv(r, "GrantedAccess")
	if !ok || mask <= 0 {
		return false
	}
	const (
		// PROCESS_CREATE_THREAD (0x0002), PROCESS_VM_OPERATION (0x0008),
		// PROCESS_VM_READ (0x0010), PROCESS_VM_WRITE (0x0020),
		// PROCESS_DUP_HANDLE (0x0040), PROCESS_CREATE_PROCESS (0x0080).
		processHighRights = 0x00fa
		genericHighRights = 0xd0000000 // GENERIC_READ | GENERIC_WRITE | GENERIC_ALL
	)
	return (mask&processHighRights) != 0 || (mask&genericHighRights) != 0
}

func isHighSignalFileHandle(name string) bool {
	if name == "" {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(name, "/", `\`))
	if strings.Contains(norm, `\device\namedpipe\`) {
		return true
	}
	for _, ext := range []string{".dmp", ".mdmp", ".hdmp"} {
		if strings.HasSuffix(norm, ext) {
			return true
		}
	}
	for _, dir := range []string{
		`\temp\`, `\tmp\`, `\appdata\`, `\programdata\`, `\users\public\`, `\perflogs\`, `\$recycle.bin\`,
	} {
		if strings.Contains(norm, dir) {
			return true
		}
	}
	// Avoid routine OS/installed-program file handles when matching by extension.
	for _, sysDir := range []string{
		`\windows\system32\`, `\windows\syswow64\`, `\windows\winsxs\`,
		`\windows\microsoft.net\`, `\windows\assembly\`,
		`\program files\`, `\program files (x86)\`,
	} {
		if strings.Contains(norm, sysDir) {
			return false
		}
	}
	for _, ext := range []string{
		".exe", ".dll", ".sys", ".ps1", ".bat", ".cmd", ".vbs", ".vbe",
		".js", ".jse", ".hta", ".scr", ".pif", ".msi", ".zip", ".7z", ".rar", ".py", ".jar",
	} {
		if strings.HasSuffix(norm, ext) {
			return true
		}
	}
	return false
}

// mapHandles maps high-signal kernel handles from windows.handles.Handles
// (Process handles, named Mutants, NamedPipes, and suspicious File handles).
func mapHandles(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.handles.Handles"
	}
	for i, r := range rows {
		pid, ok := validPID(r)
		if !ok {
			*skipped++
			continue
		}
		handleType := strings.TrimSpace(str(r, "Type"))
		if handleType == "" {
			*skipped++
			continue
		}
		name := normalizePlaceholder(str(r, "Name"))

		keep := false
		isFile := false
		switch {
		case strings.EqualFold(handleType, "Process"):
			keep = name != "" || isHighSignalProcessAccess(r)
		case strings.EqualFold(handleType, "Mutant"):
			keep = name != ""
		case strings.EqualFold(handleType, "File"):
			isFile = true
			keep = isHighSignalFileHandle(name)
		}
		if !keep {
			continue
		}

		extra := memoryExtra(snapshot)
		extra["pid"] = strconv.FormatInt(pid, 10)
		extra["handle_type"] = clip(handleType, 64)
		extra["handle_name"] = clip(name, maxFieldLen)
		extra["granted_access"] = hexOf(r, "GrantedAccess")
		extra["handle_value"] = hexOf(r, "HandleValue")
		if off := hexOf(r, "Offset"); off != "" {
			extra["offset"] = off
		}
		extra["memory_source"] = "windows.handles"
		extra["claim_note"] = "The open handle was present in the process handle table at capture. Open handles show what kernel objects the process referenced at the snapshot, not what operations were performed through them."

		filePath := ""
		if isFile {
			filePath = clip(name, maxFieldLen)
		}
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryHandle,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			PID:             pid,
			ProcessName:     clip(strings.TrimSpace(str(r, "Process")), 256),
			FilePath:        filePath,
			Confidence:      0.75,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// mapMutantScan maps named mutant (mutex) objects from windows.mutantscan.MutantScan.
func mapMutantScan(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.mutantscan.MutantScan"
	}
	for i, r := range rows {
		name := normalizePlaceholder(str(r, "Name"))
		if name == "" {
			*skipped++
			continue
		}
		extra := memoryExtra(snapshot)
		extra["mutant_name"] = clip(name, 512)
		extra["offset"] = hexOf(r, "Offset")
		extra["memory_source"] = "windows.mutantscan"
		extra["claim_note"] = "The mutant (mutex) object was found by pool scanning memory at capture. Named mutants are used by both benign software and malware for single-instance locking; presence alone does not identify the owning process."
		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryMutant,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			Confidence:      0.7,
			SourceReference: sourceRef(plugin, i, 0),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

func normalizeFieldKey(k string) string {
	var b strings.Builder
	b.Grow(len(k))
	for _, r := range strings.ToLower(k) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// lookupAnyField finds a field by trying exact keys in priority order and then
// falling back to normalized (case/space/punctuation-insensitive) matching in
// deterministic sorted-key order.
func lookupAnyField(r map[string]any, keys ...string) (string, bool) {
	for _, k := range keys {
		if v, ok := r[k]; ok && v != nil {
			return k, true
		}
	}
	want := make(map[string]bool, len(keys))
	for _, k := range keys {
		want[normalizeFieldKey(k)] = true
	}
	rowKeys := make([]string, 0, len(r))
	for k := range r {
		rowKeys = append(rowKeys, k)
	}
	sort.Strings(rowKeys)
	for _, rk := range rowKeys {
		if r[rk] != nil && want[normalizeFieldKey(rk)] {
			return rk, true
		}
	}
	return "", false
}

func firstStr(r map[string]any, keys ...string) string {
	if k, ok := lookupAnyField(r, keys...); ok {
		return strings.TrimSpace(str(r, k))
	}
	return ""
}

func firstHex(r map[string]any, keys ...string) string {
	if k, ok := lookupAnyField(r, keys...); ok {
		return hexOf(r, k)
	}
	return ""
}

// mapCrashInfo maps Windows crash dump header metadata from windows.crashinfo.Crashinfo.
func mapCrashInfo(rows []map[string]any, plugin string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if plugin == "" {
		plugin = "windows.crashinfo.Crashinfo"
	}
	for i, r := range rows {
		dumpType := firstStr(r, "DumpType", "Dump Type", "DumpTypeName")
		bugCheckCode := firstHex(r, "BugCheckCode", "Bugcheck code", "BugCheck Code")
		p1 := firstHex(r, "BugCheckP1", "Bugcheck P1", "BugCheckParameter1", "Bugcheck parameter 1")
		p2 := firstHex(r, "BugCheckP2", "Bugcheck P2", "BugCheckParameter2", "Bugcheck parameter 2")
		p3 := firstHex(r, "BugCheckP3", "Bugcheck P3", "BugCheckParameter3", "Bugcheck parameter 3")
		p4 := firstHex(r, "BugCheckP4", "Bugcheck P4", "BugCheckParameter4", "Bugcheck parameter 4")
		sysTimeRaw := firstStr(r, "SystemTime", "System Time")
		majorVer := firstStr(r, "MajorVersion", "Major Version")
		minorVer := firstStr(r, "MinorVersion", "Minor Version")
		comment := firstStr(r, "Comment", "Comments")

		if dumpType == "" && bugCheckCode == "" && majorVer == "" && minorVer == "" && sysTimeRaw == "" && comment == "" {
			*skipped++
			continue
		}

		ts := snapshot
		extra := memoryExtra(snapshot)
		if t, ok := parseTime(sysTimeRaw); ok {
			ts = t
			extra["timestamp_basis"] = "crashdump_system_time"
			extra["timestamp"] = t.Format(time.RFC3339Nano)
		}
		extra["dump_type"] = clip(dumpType, 128)
		extra["bugcheck_code"] = bugCheckCode
		extra["bugcheck_p1"] = p1
		extra["bugcheck_p2"] = p2
		extra["bugcheck_p3"] = p3
		extra["bugcheck_p4"] = p4
		extra["major_version"] = clip(majorVer, 64)
		extra["minor_version"] = clip(minorVer, 64)
		if sysTimeRaw != "" {
			extra["system_time"] = clip(sysTimeRaw, 64)
		}
		if comment != "" {
			extra["comment"] = clip(cmdsem.Redact(comment), 512)
		}
		extra["memory_source"] = "windows.crashinfo"
		extra["claim_note"] = "Crash dump header metadata describes the Windows crash dump format, OS build, and bugcheck code recorded when the dump was generated; a manual or forced crash dump is common during live acquisition."

		add(model.Event{
			Timestamp:       ts,
			EventType:       model.EventMemoryCrashMetadata,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			Confidence:      0.9,
			SourceReference: sourceRef(plugin, i, 0),
			Extra:           extra,
		}, rawJSON(plugin, r))
	}
}

// mapVadYaraScan maps YARA signature hits from windows.vadyarascan.VadYaraScan
// and windows.yarascan.YaraScan / yarascan.YaraScan.
func mapVadYaraScan(rows []map[string]any, plugin, memSource string, snapshot time.Time, add func(model.Event, string), skipped *int) {
	if len(rows) == 0 {
		return
	}
	if memSource == "" {
		memSource = "windows.vadyarascan"
	}
	if plugin == "" {
		if memSource == "windows.yarascan" {
			plugin = "windows.yarascan.YaraScan"
		} else {
			plugin = "windows.vadyarascan.VadYaraScan"
		}
	}
	for i, r := range rows {
		rule := strings.TrimSpace(str(r, "Rule"))
		if rule == "" {
			*skipped++
			continue
		}
		var pid int64
		if r["PID"] != nil {
			v, ok := validPID(r)
			if !ok {
				*skipped++
				continue
			}
			pid = v
		}
		procName := strings.TrimSpace(str(r, "Process"))
		if procName == "" {
			procName = strings.TrimSpace(str(r, "Owner"))
		}
		component := strings.TrimSpace(str(r, "Component"))
		offset := hexOf(r, "Offset")

		valKey := "Value"
		rawSnippet := str(r, "Value")
		if rawSnippet == "" {
			if h := str(r, "Hexdump"); h != "" {
				valKey = "Hexdump"
				rawSnippet = h
			}
		}
		redactedSnippet := cmdsem.Redact(rawSnippet)
		rawRow := r
		if redactedSnippet != rawSnippet {
			rawRow = sanitizeRowCopy(r, valKey, redactedSnippet)
		}

		extra := memoryExtra(snapshot)
		extra["pid"] = strconv.FormatInt(pid, 10)
		extra["yara_rule"] = clip(rule, 256)
		extra["yara_component"] = clip(component, 256)
		extra["offset"] = offset
		extra["match_snippet"] = clip(redactedSnippet, 512)
		extra["memory_source"] = memSource
		extra["claim_note"] = "A YARA signature matched bytes in memory at capture. Signature matches can trigger on security tools, unpacked buffers, or generic strings and require analyst verification against surrounding context."

		add(model.Event{
			Timestamp:       snapshot,
			EventType:       model.EventMemoryYaraMatch,
			ArtifactType:    model.ArtifactMemoryAnalysis,
			Parser:          parserName,
			PID:             pid,
			ProcessName:     clip(procName, 256),
			Confidence:      0.75,
			SourceReference: sourceRef(plugin, i, pid),
			Extra:           extra,
		}, rawJSON(plugin, rawRow))
	}
}
