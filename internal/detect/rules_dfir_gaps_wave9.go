package detect

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

// Wave 9 Track 9D endpoint DFIR detection rules empirically proven against real
// enterprise Windows & Linux triage collections:
//  1. Active non-built-in local SAM account with empty/no stored NTLM password hash.
//  2. PowerShell in-memory AMSI/ETW patching via VirtualProtect/Marshal.Copy/DefineDynamicAssembly.
//  3. Windows Startup folder script or executable persistence.
//  4. Linux live-response shell interpreter holding an established external public socket.

func dfirGapWave9EndpointRules() []Rule {
	return []Rule{
		windowsSAMActiveEmptyPasswordAccountRule{},
		windowsPowerShellAMSIETWPatchRule{},
		windowsStartupFolderScriptPersistenceRule{},
		linuxLiveShellExternalSocketRule{},
	}
}

// ---------- Enterprise FP-Exclusion Helpers (for rules.go hookup) ----------

// isBenignIISOrOneDriveSvchostChild recognizes routine svchost.exe children
// observed on enterprise Windows hosts so suspicious-parent-child-lineage does
// not emit false positives:
//   - w3wp.exe spawned by svchost.exe (WAS / Windows Process Activation Service)
//     from canonical System32/SysWOW64\inetsrv\w3wp.exe (whose -h argument
//     routinely references C:\inetpub\temp\apppools\...).
//   - OneDriveLauncher.exe / OneDriveStandaloneUpdater.exe running from verified
//     Microsoft OneDrive paths with clean arguments.
func isBenignIISOrOneDriveSvchostChild(e model.Event) bool {
	proc := strings.ToLower(strings.TrimSpace(e.ProcessName))
	if proc == "" {
		proc = strings.ToLower(procBaseName(e.ProcessPath))
	}
	cmd := strings.TrimSpace(e.CommandLine)
	if cmd != "" {
		if len(indicatorsIn(cmd)) > 0 || strings.ContainsAny(cmd, ";&|`<>^\r\n") {
			return false
		}
	}

	switch proc {
	case "w3wp.exe":
		if strings.TrimSpace(e.ProcessPath) != "" {
			norm, ok := normalizeStrictExePath(e.ProcessPath, "w3wp.exe")
			if !ok {
				return false
			}
			rest := norm
			switch {
			case strings.HasPrefix(rest, "??/"):
				rest = rest[3:]
				if len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/' {
					rest = rest[3:]
				}
			case len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/':
				rest = rest[3:]
			default:
				rest = strings.TrimPrefix(rest, "/")
			}
			if rest != "windows/system32/inetsrv/w3wp.exe" && rest != "windows/syswow64/inetsrv/w3wp.exe" {
				return false
			}
		}
		return true

	case "onedrivelauncher.exe", "onedrivestandaloneupdater.exe":
		if !isVerifiedOneDriveBinaryPath(e.ProcessPath, proc) {
			return false
		}
		if cmd != "" {
			if strings.Contains(cmd, "..") {
				return false
			}
			_, args := splitRunTarget(cmd)
			if args != "" && strongUserWritablePath(args) {
				return false
			}
		}
		return true
	}
	return false
}

// isKnownDFIRAcquisitionTool recognizes standard DFIR forensic triage tools
// (KAPE / gKAPE) executed from collection/temp paths so live acquisition does
// not trigger high-severity network-after-execution malware C2 alerts.
func isKnownDFIRAcquisitionTool(e model.Event) bool {
	proc := strings.ToLower(strings.TrimSpace(e.ProcessName))
	if proc == "" {
		proc = strings.ToLower(procBaseName(e.ProcessPath))
	}
	switch proc {
	case "kape.exe", "gkape.exe":
	default:
		return false
	}
	cmd := strings.TrimSpace(e.CommandLine)
	if cmd != "" {
		if len(indicatorsIn(cmd)) > 0 || strings.ContainsAny(cmd, ";&|`<>^\r\n") {
			return false
		}
	}
	return true
}

// ---------- 1. Windows SAM Active Empty-Password Local Account ----------

type windowsSAMActiveEmptyPasswordAccountRule struct{}

func (windowsSAMActiveEmptyPasswordAccountRule) ID() string {
	return "windows-sam-active-empty-password-account"
}

func (windowsSAMActiveEmptyPasswordAccountRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventSAMLocalAccount}}
}

const emptyNTLMHash = "31d6cfe0d16ae931b73c59d7e0c089c0"

func parseSAMAccountRID(e model.Event) (uint64, bool) {
	if raw := strings.TrimSpace(e.Extra["rid"]); raw != "" {
		if v, err := strconv.ParseUint(raw, 10, 64); err == nil {
			return v, true
		}
	}
	if strings.HasPrefix(e.SourceReference, "sam:rid=") {
		if v, err := strconv.ParseUint(strings.TrimPrefix(e.SourceReference, "sam:rid="), 10, 64); err == nil {
			return v, true
		}
	}
	return 0, false
}

func (r windowsSAMActiveEmptyPasswordAccountRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventSAMLocalAccount) {
		rid, ok := parseSAMAccountRID(e)
		if !ok || rid < 1000 {
			// Built-in accounts (Administrator=500, Guest=501, DefaultAccount=503, WDAGUtilityAccount=504)
			continue
		}

		acctCtrl := strings.ToLower(strings.TrimSpace(e.Extra["account_control"]))
		if strings.EqualFold(strings.TrimSpace(e.Extra["account_disabled"]), "true") ||
			strings.Contains(acctCtrl, "account_disabled") {
			continue
		}

		hashStatus := strings.ToLower(strings.TrimSpace(e.Extra["ntlm_hash_status"]))
		ntlmHash := strings.ToLower(strings.TrimSpace(e.Extra["ntlm_hash"]))
		hasEmptyHash := hashStatus == "not_stored" || ntlmHash == emptyNTLMHash
		if !hasEmptyHash {
			continue
		}

		pwdLastSet := strings.ToLower(strings.TrimSpace(e.Extra["password_last_set"]))
		hasPwdNeverSet := pwdLastSet == "never"
		hasPwdNotReq := strings.Contains(acctCtrl, "password_not_required") || strings.Contains(acctCtrl, "password not required")
		if !hasPwdNeverSet && !hasPwdNotReq {
			continue
		}

		user := strings.TrimSpace(firstNonEmptyStr(e.User, e.Extra["account_name"]))
		key := fmt.Sprintf("%s|%s|%d|%s", e.CaseID, strings.ToLower(strings.TrimSpace(e.Host)), rid, strings.ToLower(user))
		if seen[key] {
			continue
		}
		seen[key] = true

		var reasons []string
		if hashStatus == "not_stored" {
			reasons = append(reasons, "ntlm_hash_status=not_stored")
		} else {
			reasons = append(reasons, "empty NTLM hash (31d6cfe0d16ae931b73c59d7e0c089c0)")
		}
		if hasPwdNeverSet {
			reasons = append(reasons, "password_last_set=never")
		}
		if hasPwdNotReq {
			reasons = append(reasons, "PASSWD_NOTREQD (password_not_required)")
		}

		title := fmt.Sprintf("Active local SAM account %q (RID %d) has no password set", orDash(user), rid)
		desc := fmt.Sprintf(
			"Local SAM account %q (RID %d) on host %s is active (account_disabled=false) with no password configured (%s). "+
				"Active non-built-in accounts without a stored password or with password_not_required enable unauthenticated local/remote persistence or privilege abuse (T1078.003).",
			orDash(user), rid, orDash(e.Host), strings.Join(reasons, ", "))
		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityMedium, model.ConfidenceHigh,
			desc, []string{"T1078.003"}, []model.Event{e},
		))
	}

	sortExtFindings(out)
	return out
}

// ---------- 2. PowerShell In-Memory AMSI / ETW Patching ----------

type windowsPowerShellAMSIETWPatchRule struct{}

func (windowsPowerShellAMSIETWPatchRule) ID() string {
	return "windows-powershell-amsi-etw-patch"
}

func (windowsPowerShellAMSIETWPatchRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventPowerShellScript,
		model.EventProcessCreate,
	}}
}

var (
	// Hex-encoded ASCII bytes for "amsi" (0x61, 0x6d, 0x73, 0x69).
	wave9HexAmsiASCIIRe = regexp.MustCompile(`(?i)0x61\s*,\s*0x6d\s*,\s*0x73\s*,\s*0x69`)
	// x64 return-stub patch bytes:
	//   - mov eax, 0; ret             -> 0xb8, 0x00, 0x00, 0x00, 0x00, 0xc3 (or 0x0)
	//   - mov eax, 0x80070057; ret    -> 0xb8, 0x57, 0x00, 0x07, 0x80, 0xc3 (E_INVALIDARG)
	wave9HexX64RetPatchRe = regexp.MustCompile(`(?i)0xb8\s*,\s*(?:0x0{1,2}\s*,\s*0x0{1,2}\s*,\s*0x0{1,2}\s*,\s*0x0{1,2}|0x57\s*,\s*0x0{1,2}\s*,\s*0x0?7\s*,\s*0x80)\s*,\s*0xc3`)
)

func matchPowerShellAMSIETWPatch(text string) ([]string, []string, bool) {
	if strings.TrimSpace(text) == "" {
		return nil, nil, false
	}
	low := strings.ToLower(text)

	var apis []string
	hasVirtualProtect := strings.Contains(low, "virtualprotect")
	if hasVirtualProtect {
		apis = append(apis, "VirtualProtect")
	}
	hasMarshalCopy := strings.Contains(low, "marshal.copy") ||
		strings.Contains(low, "marshal]::copy") ||
		(strings.Contains(low, "interopservices.marshal") &&
			(strings.Contains(low, "::copy(") || strings.Contains(low, "::writebyte(") || strings.Contains(low, "getdelegate")))
	if hasMarshalCopy {
		apis = append(apis, "Marshal.Copy")
	}
	hasDynamicGetProc := strings.Contains(low, "definedynamicassembly") &&
		(strings.Contains(low, "getprocaddress") || strings.Contains(low, "getdelegate") || strings.Contains(low, "forfunctionpointer"))
	if hasDynamicGetProc {
		apis = append(apis, "DefineDynamicAssembly+GetProcAddress")
	}
	if len(apis) == 0 {
		return nil, nil, false
	}

	var targets []string
	for _, spec := range []struct {
		needle string
		label  string
	}{
		{"amsiscanbuffer", "AmsiScanBuffer"},
		{"amsiinitialize", "AmsiInitialize"},
		{"amsi.dll", "amsi.dll"},
		{"etweventwrite", "EtwEventWrite"},
		{"nttraceevent", "NtTraceEvent"},
	} {
		if strings.Contains(low, spec.needle) {
			targets = append(targets, spec.label)
		}
	}
	if wave9HexAmsiASCIIRe.MatchString(low) {
		targets = append(targets, "hex-encoded amsi.dll byte array (0x61,0x6d,0x73,0x69)")
	}
	if (hasVirtualProtect || hasMarshalCopy || hasDynamicGetProc) && wave9HexX64RetPatchRe.MatchString(low) {
		targets = append(targets, "x64 mov eax/ret patch stub (0xb8,...,0xc3)")
	}

	if len(targets) == 0 {
		return nil, nil, false
	}
	return apis, targets, true
}

func (r windowsPowerShellAMSIETWPatchRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range events {
		if e.EventType != model.EventPowerShellScript && e.EventType != model.EventProcessCreate {
			continue
		}
		var parts []string
		for _, s := range []string{e.CommandLine, e.Extra["script_block_text"], e.Extra["message"]} {
			if st := strings.TrimSpace(s); st != "" {
				parts = append(parts, st)
			}
		}
		combined := strings.Join(parts, "\n")
		apis, targets, ok := matchPowerShellAMSIETWPatch(combined)
		if !ok {
			continue
		}

		dedupKey := e.CaseID + "|" + strings.ToLower(strings.TrimSpace(e.Host)) + "|" + e.EventType + "|" + firstNonEmptyStr(e.ID, strings.ToLower(combined))
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		title := fmt.Sprintf("In-memory AMSI/ETW patching detected in PowerShell telemetry on %s", orDash(e.Host))
		desc := fmt.Sprintf(
			"Telemetry event (%s) on host %s (user %s) at %s combines memory-patching APIs (%s) with AMSI/ETW bypass targets (%s). "+
				"Patching AmsiScanBuffer/AmsiInitialize or EtwEventWrite/NtTraceEvent in memory disables antimalware scanning and ETW telemetry (T1562.001).",
			e.EventType, orDash(e.Host), orDash(e.User), fmtTime(e.Timestamp),
			strings.Join(apis, ", "), strings.Join(targets, ", "))
		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh,
			desc, []string{"T1562.001"}, []model.Event{e},
		))
	}

	sortExtFindings(out)
	return out
}

// ---------- 3. Windows Startup Folder Script/Executable Persistence ----------

type windowsStartupFolderScriptPersistenceRule struct{}

func (windowsStartupFolderScriptPersistenceRule) ID() string {
	return "windows-startup-folder-script-persistence"
}

func (windowsStartupFolderScriptPersistenceRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventScriptTriage,
		model.EventFileCreate,
		model.EventFilesystemCreated,
	}}
}

var wave9StartupSuspiciousExts = map[string]bool{
	".bat": true,
	".cmd": true,
	".vbs": true,
	".vbe": true,
	".js":  true,
	".jse": true,
	".ps1": true,
	".hta": true,
	".exe": true,
	".scr": true,
	".pif": true,
	".wsf": true,
}

func isStartupFolderPath(raw string) bool {
	norm := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/")))
	if norm == "" {
		return false
	}
	return strings.Contains(norm, "/start menu/programs/startup/") ||
		strings.HasPrefix(norm, "start menu/programs/startup/")
}

func (r windowsStartupFolderScriptPersistenceRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range events {
		if e.EventType != model.EventScriptTriage &&
			e.EventType != model.EventFileCreate &&
			e.EventType != model.EventFilesystemCreated {
			continue
		}

		inStartup := strings.EqualFold(strings.TrimSpace(e.Extra["in_startup_folder"]), "true") ||
			isStartupFolderPath(e.FilePath) ||
			isStartupFolderPath(e.Extra["rel_path"]) ||
			isStartupFolderPath(e.Extra["target_path"])
		if !inStartup {
			continue
		}

		displayPath := firstNonEmptyStr(e.FilePath, e.Extra["rel_path"], e.Extra["target_path"])
		normPath := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(displayPath, `\`, "/")))
		base := path.Base(normPath)
		ext := strings.ToLower(path.Ext(base))

		// Always ignore benign desktop.ini / .ini metadata and standard .lnk shortcuts
		// unless explicitly flagged as suspicious by script triage indicators.
		if ext == ".ini" || base == "desktop.ini" {
			continue
		}
		if ext == ".lnk" {
			if e.EventType != model.EventScriptTriage || strings.TrimSpace(e.Extra["indicators"]) == "" {
				continue
			}
		} else if !wave9StartupSuspiciousExts[ext] {
			continue
		}

		key := e.CaseID + "|" + strings.ToLower(strings.TrimSpace(e.Host)) + "|" + normPath
		if seen[key] {
			continue
		}
		seen[key] = true

		title := fmt.Sprintf("Startup folder persistence script/executable detected: %s", orDash(path.Base(strings.ReplaceAll(displayPath, `\`, "/"))))
		desc := fmt.Sprintf(
			"Executable or script artifact %q (%s) was detected in the Windows Startup folder on host %s (user %s, event=%s). "+
				"Placing scripts or executables in Start Menu\\Programs\\Startup establishes automatic logon persistence (T1547.001).",
			displayPath, ext, orDash(e.Host), orDash(e.User), e.EventType)
		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1547.001"}, []model.Event{e},
		))
	}

	sortExtFindings(out)
	return out
}

// ---------- 4. Linux Live-Response Shell Holding External Public Socket ----------

type linuxLiveShellExternalSocketRule struct{}

func (linuxLiveShellExternalSocketRule) ID() string {
	return "linux-live-shell-external-socket"
}

func (linuxLiveShellExternalSocketRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}}
}

var wave9LinuxReverseShellProcs = map[string]bool{
	"sh":    true,
	"bash":  true,
	"dash":  true,
	"zsh":   true,
	"ash":   true,
	"ksh":   true,
	"nc":    true,
	"ncat":  true,
	"socat": true,
}

func extractSocketRemoteIP(dest string) string {
	raw := strings.TrimSpace(dest)
	if raw == "" || raw == "*" || raw == "*:*" {
		return ""
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	} else if strings.HasPrefix(raw, "[") {
		if end := strings.IndexByte(raw, ']'); end > 1 {
			host = raw[1:end]
		}
	} else if strings.Count(raw, ":") == 1 {
		// Unbracketed ipv4:port or host:port fallback
		if h, _, ok := strings.Cut(raw, ":"); ok {
			host = h
		}
	}
	// Strip IPv6 zone identifier if present (e.g. fe80::1%eth0)
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		host = host[:idx]
	}
	return strings.TrimSpace(host)
}

func isLinuxLiveSocketArtifact(e model.Event) bool {
	artLow := strings.ToLower(strings.TrimSpace(e.ArtifactType))
	if artLow == model.ArtifactLinuxLiveResponse ||
		artLow == model.ArtifactLinuxBPFFirewall ||
		strings.HasPrefix(artLow, "linux_live") ||
		strings.HasPrefix(artLow, "linux_bpf_firewall") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(e.Extra["evidence_kind"]), "live_response") &&
		strings.EqualFold(strings.TrimSpace(e.Extra["os"]), "linux") {
		return true
	}
	return false
}

func isEstablishedLiveSocket(e model.Event) bool {
	state := strings.ToUpper(strings.TrimSpace(firstNonEmptyStr(e.Extra["socket_state"], e.Extra["state"])))
	if state != "" {
		return state == "ESTAB" || state == "ESTABLISHED"
	}
	// When socket_state/state is omitted (e.g. minimal lsof/live socket record),
	// require an explicit live socket source marker.
	src := strings.ToLower(strings.TrimSpace(e.Extra["live_source"]))
	if src == "ss" || src == "netstat" || src == "lsof" {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(e.Extra["is_socket"]), "true")
}

func (r linuxLiveShellExternalSocketRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventNetworkConnection) {
		if !isLinuxLiveSocketArtifact(e) {
			continue
		}
		if !isEstablishedLiveSocket(e) {
			continue
		}

		procBase := strings.ToLower(strings.TrimLeft(procBaseName(firstNonEmptyStr(e.ProcessName, e.ProcessPath)), "-"))
		if !wave9LinuxReverseShellProcs[procBase] {
			continue
		}

		remoteIP := extractSocketRemoteIP(e.NetworkDest)
		if !isPublicIPv4OrV6(remoteIP) {
			continue
		}

		key := fmt.Sprintf("%s|%s|%s|%d|%s",
			e.CaseID, strings.ToLower(strings.TrimSpace(e.Host)), procBase, e.PID, strings.ToLower(strings.TrimSpace(e.NetworkDest)))
		if seen[key] {
			continue
		}
		seen[key] = true

		state := firstNonEmptyStr(e.Extra["socket_state"], e.Extra["state"], "ESTABLISHED")
		title := fmt.Sprintf("Linux shell %s (PID %d) holding established external socket to %s", procBase, e.PID, orDash(e.NetworkDest))
		desc := fmt.Sprintf(
			"Live Linux socket telemetry (%s) on host %s shows shell/network utility %q (PID %d) in state %s connected to external public endpoint %s (local %s). "+
				"Interactive shell interpreters holding live sockets to public IP addresses are high-confidence evidence of an active reverse shell or C2 session (T1059.004, T1071).",
			firstNonEmptyStr(e.Extra["live_source"], e.ArtifactType), orDash(e.Host), procBase, e.PID, state,
			orDash(e.NetworkDest), orDash(e.NetworkSource))
		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh,
			desc, []string{"T1059.004", "T1071"}, []model.Event{e},
		))
	}

	// Deterministic ordering.
	sort.Slice(out, func(i, j int) bool {
		if out[i].CaseID != out[j].CaseID {
			return out[i].CaseID < out[j].CaseID
		}
		if out[i].Title != out[j].Title {
			return out[i].Title < out[j].Title
		}
		return out[i].Description < out[j].Description
	})
	return out
}
