package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"tracefall/internal/authseq"
	"tracefall/internal/cmdsem"
	"tracefall/internal/hostid"
	"tracefall/internal/model"
	"tracefall/internal/procclass"
)

// All returns every registered detection rule, in a fixed order so
// Analyze output ordering is stable across runs.
func All() []Rule {
	rules := append([]Rule{
		officeSpawnsPowerShell{},
		powershellEncodedCommand{},
		newRegistryRunKey{},
		newScheduledTask{},
		suspiciousProcessChain{},
		bruteForceThenSuccess{},
		executionThenPersistence{},
		// Phase 4 additions -- see docs/detection-engine.md.
		officeSpawnsScriptInterpreter{},
		suspiciousParentChildLineage{},
		servicePersistence{},
		registryPersistenceExtended{},
		explicitCredentialUse{},
		privilegedLogonObserved{},
		networkAfterExecution{},
		remoteLogonObserved{},
		memoryProcessSignals{},
		// Native memory events (scanner path). See memory_native_rules.go.
		memoryIOCIndicator{},
		memoryEncodedPowerShell{},
		memoryDownloadCommand{},
		memoryCarvedEVTX{},
		memoryImageIncomplete{},
		// High-value memory plugins (psxview, injection, ldrmodules,
		// svcdiff, drivermodule, privileges, dlllist). See
		// memory_artifact_rules.go.
		memoryHiddenProcessPsXView{},
		memoryInjectionSignals{},
		memoryUnlinkedModule{},
		memoryHiddenService{},
		memoryDriverWithoutModule{},
		memoryRiskyPrivilege{},
		memoryUnusualDLLPath{},
		// Memory novelty (labelled by internal/novelty). See
		// memory_novelty_rules.go: the rules fire only on an explicit
		// memory-only label, never on an unlabelled observation.
		memoryOnlyProcess{},
		memoryOnlyEVTXRecord{},
		memoryOnlySocketBurst{},
		memoryOnlyIndicator{},
		memoryOnlyScheduledTask{},
		memoryOnlyService{},
		memoryOnlyAmcache{},
		// Linux and server logs. See rules_hostlogs.go.
		bruteForceSequence{},
		webAttackIndicators{},
		accountChangeObserved{},
		databaseInsecureAccount{},
		systemChangeCommand{},
		// Packet captures. See rules_network.go.
		rdpConnectionBurst{},
		executableFromBareAddress{},
		networkPortScan{},
		sshConnectionBurst{},
		smbLateralMovementCapture{},
		openWireRCECapture{},
		suspiciousHTTPPayloadCapture{},
		browserDownloadOffensiveTool{},
		edrContainmentActivity{}, // responder activity; see rules_edr_containment.go
	}, windowsServerRules()...)
	rules = append(rules, windowsServerExtRules()...)
	rules = append(rules, windowsServerEnterpriseRules()...)
	rules = append(rules, windowsADRules()...)
	rules = append(rules, windowsExfilCredRules()...)
	rules = append(rules, sqlRules()...)
	rules = append(rules, enterpriseSQLEDRRules()...)
	rules = append(rules, containerRules()...)
	rules = append(rules, windowsToolRules()...)
	rules = append(rules, newArtifactRules()...)
	rules = append(rules, linuxPostExploitRules()...)
	rules = append(rules, linuxMemoryRules()...)
	rules = append(rules, winPCARules()...)
	rules = append(rules, phpErrorRules()...)
	rules = append(rules, windowsWave1Rules()...)
	rules = append(rules, windowsWave2Rules()...)
	rules = append(rules, windowsWave3Rules()...)
	rules = append(rules, windowsWave4Rules()...)
	rules = append(rules, windowsWave5Rules()...)
	rules = append(rules, windowsEvasionHardeningRules()...)
	rules = append(rules, windowsFOR500FOR508Rules()...)
	rules = append(rules, for526For577For572Rules()...)
	rules = append(rules, mobileFOR585Rules()...)
	rules = append(rules, networkWave1Rules()...)
	rules = append(rules, networkWave2Rules()...)
	rules = append(rules, networkWave3Rules()...)
	rules = append(rules, networkWave4Rules()...)
	rules = append(rules, networkWave5Rules()...)
	rules = append(rules, memoryWave1Rules()...)
	rules = append(rules, memoryWave2Rules()...)
	rules = append(rules, memoryWave3Rules()...)
	rules = append(rules, linuxMemoryWave4Rules()...)
	rules = append(rules, macMemoryRules()...)
	rules = append(rules, memoryWave5Rules()...)
	rules = append(rules, linuxDeepWave1Rules()...)
	rules = append(rules, linuxDeepWave2Rules()...)
	rules = append(rules, linuxDeepWave3Rules()...)
	rules = append(rules, cloudAWSRules()...)
	rules = append(rules, cloudAzureM365Rules()...)
	rules = append(rules, cloudGCPGWSRules()...)
	rules = append(rules, cloudK8sRules()...)
	rules = append(rules, appleWave1Rules()...)
	rules = append(rules, appleWave2Rules()...)
	rules = append(rules, appleWave3Rules()...)
	rules = append(rules, appleWave4Rules()...)
	rules = append(rules, dfirGapWave1Rules()...)
	rules = append(rules, dfirGapWave2Rules()...)
	rules = append(rules, dfirGapWave3Rules()...)
	rules = append(rules, dfirGapWave4Rules()...)
	rules = append(rules, dfirGapWave5Rules()...)
	rules = append(rules, dfirGapWave6Rules()...)
	rules = append(rules, dfirGapWave7Rules()...)
	rules = append(rules, dfirGapWave8Rules()...)
	rules = append(rules, dfirGapWave9NetRules()...)
	rules = append(rules, dfirGapWave9EndpointRules()...)
	rules = append(rules, dfirGapWave10Rules()...)
	rules = append(rules, dfirGapWave11Rules()...)
	rules = append(rules, dfirGapWave12Rules()...)
	rules = append(rules, dfirGapWave13Rules()...)
	rules = append(rules, dfirGapWave14Rules()...)
	rules = append(rules, dfirGapWave15Rules()...)
	rules = append(rules, dfirGapWave16Rules()...)
	rules = append(rules, dfirGapWave17Rules()...)
	return rules
}

// ---------- Rule 1: Office application spawning PowerShell ----------

type officeSpawnsPowerShell struct{}

func (officeSpawnsPowerShell) ID() string { return "office-spawns-powershell" }

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r officeSpawnsPowerShell) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate}}
}

func (r officeSpawnsPowerShell) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventProcessCreate) {
		if !procclass.IsOffice(e.ParentProcessName) || !procclass.IsPowerShell(e.ProcessName) {
			continue
		}
		title := fmt.Sprintf("Office application %s spawned %s", e.ParentProcessName, e.ProcessName)
		desc := fmt.Sprintf(
			"%s launched %s (PID %d) at %s on host %s, user %s. Office applications spawning a scripting "+
				"interpreter is a common initial-execution pattern for malicious document macros/payloads.",
			e.ParentProcessName, e.ProcessName, e.PID, fmtTime(e.Timestamp), e.Host, orDash(e.User))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceMedium,
			desc, []string{"T1059.001", "T1204.002"}, []model.Event{e}))
	}
	return findings
}

// ---------- Rule 2: PowerShell with suspicious encoded command indicators ----------

type powershellEncodedCommand struct{}

func (powershellEncodedCommand) ID() string { return "powershell-encoded-command" }

var scriptSuspiciousIndicators = []struct {
	pattern *regexp.Regexp
	label   string
}{
	{regexp.MustCompile(`(?i)-enc\b|-encodedcommand\b`), "encoded command flag"},
	{regexp.MustCompile(`(?i)frombase64string`), "Base64 decode (FromBase64String)"},
	{regexp.MustCompile(`(?i)-w(indowstyle)?\s+hidden`), "hidden window style"},
	{regexp.MustCompile(`(?i)-nop\b|-noprofile\b`), "no-profile execution"},
	{regexp.MustCompile(`(?i)downloadstring|downloadfile|net\.webclient`), "network download cmdlet"},
	{regexp.MustCompile(`(?i)iex\b|invoke-expression`), "dynamic code execution (IEX)"},
	{regexp.MustCompile(`(?i)-bypass\b`), "execution policy bypass"},
}

// indicatorsIn returns the labels of every suspicious pattern found in s.
func indicatorsIn(s string) []string {
	var found []string
	for _, ind := range scriptSuspiciousIndicators {
		if ind.pattern.MatchString(s) {
			found = append(found, ind.label)
		}
	}
	return found
}

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r powershellEncodedCommand) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate, model.EventPowerShellScript}}
}

func (r powershellEncodedCommand) Evaluate(events []model.Event) []model.Finding {
	type psGroupKey struct {
		caseID, host, eventType, cmdSig, indSig string
	}
	type psGroup struct {
		events     []model.Event
		indicators []string
	}
	groups := map[psGroupKey]*psGroup{}

	addEvent := func(e model.Event, indicators []string) {
		h := strings.ToLower(strings.TrimSpace(e.Host))
		if h == "" {
			h = "\x00" + e.CollectionID
		}
		k := psGroupKey{
			caseID:    e.CaseID,
			host:      h,
			eventType: e.EventType,
			cmdSig:    strings.ToLower(strings.TrimSpace(e.CommandLine)),
			indSig:    strings.Join(indicators, "\x00"),
		}
		g := groups[k]
		if g == nil {
			g = &psGroup{indicators: indicators}
			groups[k] = g
		}
		g.events = append(g.events, e)
	}

	for _, e := range byType(events, model.EventProcessCreate) {
		if !procclass.IsPowerShell(e.ProcessName) {
			continue
		}
		indicators := conservativePowerShellIndicators(e.CommandLine, false)
		if len(indicators) == 0 {
			continue
		}
		addEvent(e, indicators)
	}

	for _, e := range byType(events, model.EventPowerShellScript) {
		indicators := conservativePowerShellIndicators(e.CommandLine, true)
		if len(indicators) == 0 {
			continue
		}
		addEvent(e, indicators)
	}

	keys := make([]psGroupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.eventType != b.eventType {
			return a.eventType < b.eventType
		}
		if a.cmdSig != b.cmdSig {
			return a.cmdSig < b.cmdSig
		}
		return a.indSig < b.indSig
	})

	findings := make([]model.Finding, 0, len(keys))
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.events, func(i, j int) bool {
			if !g.events[i].Timestamp.Equal(g.events[j].Timestamp) {
				return g.events[i].Timestamp.Before(g.events[j].Timestamp)
			}
			return g.events[i].ID < g.events[j].ID
		})
		if len(g.events) == 1 {
			findings = append(findings, r.finding(g.events[0], g.events[0].CommandLine, g.indicators))
		} else {
			findings = append(findings, r.aggregatedFinding(g.events, g.indicators))
		}
	}

	return orderInvocationFindings(findings)
}

func (r powershellEncodedCommand) finding(e model.Event, cmd string, indicators []string) model.Finding {
	title := "PowerShell command/script review"
	desc := fmt.Sprintf(
		"PowerShell activity on host %s (user %s) at %s matched %d review indicator(s): %s. The record does not establish successful execution, malicious intent or authorization. Command/script: %s",
		e.Host, orDash(e.User), fmtTime(e.Timestamp), len(indicators), strings.Join(indicators, ", "), truncate(cmdsem.Redact(cmd), 300))
	severity, confidence := powerShellEvidenceLevel(indicators)
	return newFinding(e.CaseID, r.ID(), title, severity, confidence, desc,
		[]string{"T1059.001", "T1027"}, []model.Event{e})
}

func (r powershellEncodedCommand) aggregatedFinding(evs []model.Event, indicators []string) model.Finding {
	first, last := evs[0], evs[len(evs)-1]
	title := fmt.Sprintf("PowerShell command/script review (%d observations)", len(evs))
	desc := fmt.Sprintf(
		"PowerShell activity on host %s (user %s) was observed %d time(s) (first seen %s, last seen %s) matching %d review indicator(s): %s. The record does not establish successful execution, malicious intent or authorization. Command/script: %s",
		first.Host, orDash(first.User), len(evs), fmtTime(first.Timestamp), fmtTime(last.Timestamp),
		len(indicators), strings.Join(indicators, ", "), truncate(cmdsem.Redact(first.CommandLine), 300))
	severity, confidence := powerShellEvidenceLevel(indicators)
	return newFinding(first.CaseID, r.ID(), title, severity, confidence, desc,
		[]string{"T1059.001", "T1027"}, capEvents(evs))
}

// ---------- Rule 3: New Registry Run Key persistence ----------

type newRegistryRunKey struct{}

func (newRegistryRunKey) ID() string { return "new-registry-run-key" }

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r newRegistryRunKey) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventRegistryRunKey}}
}

func runKeyValueName(e model.Event) string {
	if v := firstNonEmptyStr(e.Extra["value_name"], e.Extra["registry_value_name"]); v != "" {
		return v
	}
	p := strings.TrimRight(strings.TrimSpace(e.RegistryPath), `\/`)
	if p == "" {
		return ""
	}
	if idx := strings.LastIndexAny(p, `\/`); idx >= 0 {
		last := strings.TrimSpace(p[idx+1:])
		switch strings.ToLower(last) {
		case "", "run", "runonce", "runonceex", "runservices", "runservicesonce":
			return ""
		default:
			return last
		}
	}
	return ""
}

// isBenignEnterpriseTrayRunKey allowlists stock Microsoft and enterprise tray
// binaries (SecurityHealthSystray.exe, AzureArcSysTray.exe, BacsTray.exe) when
// strictly located under standard OS/Program Files directories with benign args.
func isBenignEnterpriseTrayRunKey(valueData string) bool {
	s := strings.TrimSpace(valueData)
	if s == "" || strings.ContainsAny(s, ";&|`<>^\r\n") || strings.Contains(s, "..") {
		return false
	}
	prog, args := splitRunTarget(s)
	if !isBenignSimpleSwitchArgs(args) {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(strings.Trim(strings.TrimSpace(prog), `"`), `\`, "/"))
	if norm == "" || strings.Contains(norm, "..") || strongUserWritablePath(prog) {
		return false
	}
	base := norm
	if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
		base = norm[idx+1:]
	}
	inSystem32 := func(p string) bool {
		return strings.HasPrefix(p, "%windir%/system32/") ||
			strings.HasPrefix(p, "%systemroot%/system32/") ||
			(len(p) >= 3 && p[0] >= 'a' && p[0] <= 'z' && p[1] == ':' && strings.HasPrefix(p[2:], "/windows/system32/"))
	}
	inProgramFiles := func(p string) bool {
		if strings.HasPrefix(p, "%programfiles%/") || strings.HasPrefix(p, "%programfiles(x86)%/") {
			return true
		}
		if len(p) >= 3 && p[0] >= 'a' && p[0] <= 'z' && p[1] == ':' {
			rest := p[2:]
			return strings.HasPrefix(rest, "/program files/") || strings.HasPrefix(rest, "/program files (x86)/")
		}
		return false
	}
	switch base {
	case "securityhealthsystray.exe":
		return inSystem32(norm)
	case "azurearcsystray.exe":
		return inProgramFiles(norm)
	case "bacstray.exe":
		return inProgramFiles(norm) || inSystem32(norm)
	case "vmtoolsd.exe":
		return inProgramFiles(norm) && strings.Contains(norm, "/vmware/vmware tools/vmtoolsd.exe")
	case "onedrivesetup.exe":
		return inSystem32(norm) ||
			strings.HasPrefix(norm, "%windir%/syswow64/") ||
			strings.HasPrefix(norm, "%systemroot%/syswow64/") ||
			(len(norm) >= 3 && norm[0] >= 'a' && norm[0] <= 'z' && norm[1] == ':' && strings.HasPrefix(norm[2:], "/windows/syswow64/"))
	default:
		return false
	}
}

// isBenignWindowsFeedsRunKey suppresses the stock Windows News & Interests
// RunOnce/Run value that sets HKCU\...\Feeds\ShellFeedsTaskbarViewMode.
func isBenignWindowsFeedsRunKey(valName, valData string) bool {
	if !strings.EqualFold(strings.TrimSpace(valName), "FeedsShellFeedsTaskbarViewMode") {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(valData))
	if strings.ContainsAny(low, ";&|`<>^\r\n") {
		return false
	}
	return strings.HasPrefix(low, "reg add ") &&
		strings.Contains(low, `\microsoft\windows\currentversion\feeds`) &&
		strings.Contains(low, "shellfeedstaskbarviewmode")
}

// isBenignUWPAppXDelegateHandler suppresses stock Windows UWP AppX file
// association DelegateExecute CLSID keys under HKCU\Software\Classes\AppX*.
func isBenignUWPAppXDelegateHandler(e model.Event) bool {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(e.RegistryPath), "/", `\`))
	valName := strings.TrimSpace(firstNonEmptyStr(e.Extra["value_name"], e.Extra["registry_value_name"]))
	if !strings.Contains(p, `\software\classes\appx`) {
		return false
	}
	isDelegate := strings.HasSuffix(p, `\shell\open\command\delegateexecute`) ||
		(strings.HasSuffix(p, `\shell\open\command`) && strings.EqualFold(valName, "DelegateExecute"))
	if !isDelegate {
		return false
	}
	val := strings.TrimSpace(firstNonEmptyStr(e.FilePath, e.Extra["value_data"], e.Extra["registry_value_data"]))
	if val == "" {
		return true
	}
	// A bare CLSID GUID {8-4-4-4-12} with no command chaining is standard UWP delegation.
	if len(val) == 38 && val[0] == '{' && val[37] == '}' && !strings.ContainsAny(val, " \t;&|`<>^\r\n") {
		return true
	}
	return false
}

// isBenignEdgeAutoLaunchOrCleanupRunKey suppresses stock Microsoft Edge
// per-user auto-launch (MicrosoftEdgeAutoLaunch_*) and browser cleanup
// (msedge_cleanup_*) Run keys pointing to standard Program Files msedge.exe,
// as well as OneDrive per-user Uninstall RunOnce entries.
func isBenignEdgeAutoLaunchOrCleanupRunKey(valName, valData string) bool {
	lowName := strings.ToLower(strings.TrimSpace(valName))
	s := strings.TrimSpace(valData)
	if s == "" || strings.ContainsAny(s, ";&|`<>^\r\n") || strings.Contains(s, "..") {
		return false
	}
	prog, args := splitRunTarget(s)
	norm := strings.ToLower(strings.ReplaceAll(strings.Trim(strings.TrimSpace(prog), `"`), `\`, "/"))
	if strings.HasPrefix(lowName, "microsoftedgeautolaunch_") || strings.HasPrefix(lowName, "msedge_cleanup_") {
		return (strings.Contains(norm, "/program files (x86)/microsoft/edge/application/msedge.exe") ||
			strings.Contains(norm, "/program files/microsoft/edge/application/msedge.exe")) &&
			!strongUserWritablePath(prog)
	}
	if strings.HasPrefix(lowName, "onedrive") && strings.Contains(strings.ToLower(args), "/uninstall") {
		return strings.HasSuffix(norm, "/onedrivesetup.exe")
	}
	return false
}

// isBenignSquirrelElectronAutoStartRunKey suppresses standard Squirrel.Windows
// desktop client Run keys (Slack, Teams, Discord, GitHub Desktop) when the
// value name, binary path under AppData\Local\<app>, and startup switches match
// the vendor convention with zero shell metacharacters or path traversal.
func isBenignSquirrelElectronAutoStartRunKey(valName, valData string) bool {
	lowName := strings.ToLower(strings.TrimSpace(valName))
	if !strings.HasPrefix(lowName, "com.squirrel.") {
		return false
	}
	s := strings.TrimSpace(valData)
	if s == "" || strings.ContainsAny(s, ";&|`<>^\r\n") || strings.Contains(s, "..") {
		return false
	}
	prog, args := splitRunTarget(s)
	norm := strings.ToLower(strings.ReplaceAll(strings.Trim(strings.TrimSpace(prog), `"`), `\`, "/"))
	if !strings.Contains(norm, "/appdata/local/") {
		return false
	}
	lowArgs := strings.ToLower(strings.TrimSpace(args))
	if lowArgs != "" &&
		!strings.HasPrefix(lowArgs, "--process-start-args") &&
		!strings.HasPrefix(lowArgs, "--processstart") &&
		!strings.HasPrefix(lowArgs, "--startup") {
		return false
	}
	allowed := map[string][]string{
		"com.squirrel.slack.slack":                 {"/appdata/local/slack/slack.exe", "/appdata/local/slack/update.exe"},
		"com.squirrel.teams.teams":                 {"/appdata/local/microsoft/teams/update.exe"},
		"com.squirrel.discord.discord":             {"/appdata/local/discord/update.exe"},
		"com.squirrel.githubdesktop.githubdesktop": {"/appdata/local/githubdesktop/update.exe"},
	}
	suffixes, ok := allowed[lowName]
	if !ok {
		return false
	}
	for _, suf := range suffixes {
		if strings.HasSuffix(norm, suf) {
			return true
		}
	}
	return false
}

func (r newRegistryRunKey) Evaluate(events []model.Event) []model.Finding {
	type key struct{ caseID, host, valueName, valueData string }
	groups := map[key][]model.Event{}
	for _, e := range byType(events, model.EventRegistryRunKey) {
		valName := runKeyValueName(e)
		valData := strings.TrimSpace(firstNonEmptyStr(e.Extra["value_data"], e.FilePath))
		if isBenignOneDriveCleanupRunKey(valData) ||
			isBenignOneDriveAutoStartRunKey(valData) ||
			isBenignTeamsAutoStartRunKey(valData) ||
			isBenignEdgeUpdateAutoStartRunKey(valData) ||
			isBenignEnterpriseTrayRunKey(valData) ||
			isBenignWindowsFeedsRunKey(valName, valData) ||
			isBenignEdgeAutoLaunchOrCleanupRunKey(valName, valData) ||
			isBenignSquirrelElectronAutoStartRunKey(valName, valData) {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(e.Host))
		if h == "" {
			h = "\x00" + e.CollectionID
		}
		k := key{
			caseID:    e.CaseID,
			host:      h,
			valueName: strings.ToLower(valName),
			valueData: strings.ToLower(valData),
		}
		groups[k] = append(groups[k], e)
	}

	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.valueName != b.valueName {
			return a.valueName < b.valueName
		}
		return a.valueData < b.valueData
	})

	var findings []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sort.SliceStable(evs, func(i, j int) bool {
			if !evs[i].Timestamp.Equal(evs[j].Timestamp) {
				return evs[i].Timestamp.Before(evs[j].Timestamp)
			}
			return evs[i].ID < evs[j].ID
		})
		first := evs[0]
		last := evs[len(evs)-1]
		valName := runKeyValueName(first)
		target := firstNonEmptyStr(first.FilePath, first.Extra["value_data"])
		suspicious, dataOnly := runKeyTargetSuspicious(target)
		severity, confidence := model.SeverityLow, model.ConfidenceLow
		if suspicious {
			severity, confidence = model.SeverityHigh, model.ConfidenceMedium
		}
		title := fmt.Sprintf("Registry Run Key persistence: %s", orDash(valName))
		if len(evs) > 1 {
			title += fmt.Sprintf(" (%d observations)", len(evs))
		}
		var desc string
		if len(evs) == 1 {
			desc = fmt.Sprintf(
				"A Run key entry %q pointing to %q was observed under %s on host %s at %s. A single Run key "+
					"is a weak indicator on its own -- this is reported as an observed persistence mechanism, "+
					"not a malware verdict; see correlated findings for corroborating execution evidence.",
				orDash(valName), orDash(target), first.RegistryPath, first.Host, fmtTime(first.Timestamp))
		} else {
			desc = fmt.Sprintf(
				"A Run key entry %q pointing to %q was observed %d time(s) under %s on host %s (first seen %s, last seen %s). "+
					"A Run key is a weak indicator on its own -- this is reported as an observed persistence mechanism, "+
					"not a malware verdict; see correlated findings for corroborating execution evidence.",
				orDash(valName), orDash(target), len(evs), first.RegistryPath, first.Host, fmtTime(first.Timestamp), fmtTime(last.Timestamp))
		}
		if suspicious {
			desc += " The target runs code from a user-writable/non-standard directory, which raises confidence."
		} else if dataOnly {
			desc += " Its arguments name user-writable data files (not code); that alone does not raise confidence."
		}
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, severity, confidence, desc,
			[]string{"T1547.001"}, capEvents(evs)))
	}
	return findings
}

// isBenignOneDriveCleanupRunKey matches Microsoft OneDrive's stock Run/RunOnce
// self-cleanup commands that delete a cached OneDrive updater/setup binary
// strictly under \Microsoft\OneDrive\ with no shell chaining or traversal.
func isBenignOneDriveCleanupRunKey(valueData string) bool {
	s := strings.TrimSpace(valueData)
	if s == "" || strings.ContainsAny(s, ";&|`<>^\r\n") || strings.Contains(s, "..") {
		return false
	}
	prog, rest := splitRunTarget(s)
	progNorm := strings.ToLower(strings.ReplaceAll(strings.Trim(prog, `"`), `\`, "/"))
	switch progNorm {
	case "cmd", "cmd.exe", "%comspec%", "c:/windows/system32/cmd.exe", "%systemroot%/system32/cmd.exe", "%windir%/system32/cmd.exe":
	default:
		return false
	}
	if rest == "" {
		return false
	}

	// Tokenize flags before the single target file path, preserving quoted path.
	tokens, ok := splitSimpleWindowsTokens(rest)
	if !ok || len(tokens) < 3 {
		return false
	}
	idx := 0
	sawC := false
	for idx < len(tokens) {
		t := strings.ToLower(tokens[idx])
		if t == "/c" {
			sawC = true
			idx++
			continue
		}
		if t == "/q" {
			idx++
			continue
		}
		break
	}
	if !sawC || idx >= len(tokens) {
		return false
	}
	if cmd := strings.ToLower(tokens[idx]); cmd != "del" && cmd != "erase" {
		return false
	}
	idx++
	for idx < len(tokens) {
		t := strings.ToLower(tokens[idx])
		if t == "/f" || t == "/q" {
			idx++
			continue
		}
		break
	}
	// Strictly ONE target path argument left, with no wildcards or traversal.
	if idx != len(tokens)-1 {
		return false
	}
	target := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(tokens[idx]), `\`, "/"))
	if strings.ContainsAny(target, "*?") || strings.Contains(target, "..") {
		return false
	}
	hasAllowedSuffix := strings.HasSuffix(target, "/microsoft/onedrive/standaloneupdater/onedrivestandaloneupdater.exe") ||
		strings.HasSuffix(target, "/microsoft/onedrive/standaloneupdater/onedrivesetup.exe") ||
		strings.HasSuffix(target, "/microsoft/onedrive/update/onedrivesetup.exe")
	if !hasAllowedSuffix {
		return false
	}
	return strings.HasPrefix(target, "%localappdata%/") ||
		hasUsersLocalAppDataPrefix(target)
}

// isBenignOneDriveAutoStartRunKey matches stock Microsoft OneDrive user Run
// entries (`...\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background`)
// strictly requiring no shell chaining, traversal, URLs, or secondary paths.
func isBenignOneDriveAutoStartRunKey(valueData string) bool {
	s := strings.TrimSpace(valueData)
	if s == "" || strings.ContainsAny(s, ";&|`<>^\r\n") || strings.Contains(s, "..") {
		return false
	}
	prog, args := splitRunTarget(s)
	if !isVerifiedOneDriveBinaryPath(prog, "onedrive.exe") {
		return false
	}
	return isBenignSimpleSwitchArgs(args)
}

// isBenignEdgeUpdateAutoStartRunKey matches Microsoft Edge Update's stock
// per-user Run entry (`...\AppData\Local\Microsoft\EdgeUpdate\<ver>\MicrosoftEdgeUpdateCore.exe`)
// strictly requiring no shell chaining, traversal, URLs, or suspicious arguments.
func isBenignEdgeUpdateAutoStartRunKey(valueData string) bool {
	s := strings.TrimSpace(valueData)
	if s == "" || strings.ContainsAny(s, ";&|`<>^\r\n") || strings.Contains(s, "..") {
		return false
	}
	prog, args := splitRunTarget(s)
	if !isVerifiedEdgeUpdateBinaryPath(prog, "microsoftedgeupdatecore.exe") {
		return false
	}
	return isBenignSimpleSwitchArgs(args)
}

// isBenignSimpleSwitchArgs reports whether args is empty or consists solely of
// benign switch flags (no URLs, drive paths, UNC paths, traversal, chaining,
// or PowerShell/LOLBin indicators).
func isBenignSimpleSwitchArgs(args string) bool {
	a := strings.TrimSpace(args)
	if a == "" {
		return true
	}
	if strings.ContainsAny(a, ";&|`<>^\r\n") || strings.Contains(a, "..") || len(indicatorsIn(a)) > 0 {
		return false
	}
	lower := strings.ToLower(a)
	if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") ||
		strings.Contains(lower, `\`) || strings.Contains(lower, ":") ||
		strongUserWritablePath(a) {
		return false
	}
	tokens, ok := splitSimpleWindowsTokens(a)
	if !ok {
		return false
	}
	for _, tok := range tokens {
		t := strings.ToLower(strings.TrimSpace(tok))
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "/") || strings.HasPrefix(t, "-") {
			continue
		}
		// Allow plain alphanumeric flag values (e.g. "scheduler" after /installsource)
		// while rejecting file extensions or paths.
		if strings.ContainsAny(t, `.\/:`) {
			return false
		}
	}
	return true
}

// isBenignTeamsAutoStartRunKey matches Microsoft Teams' stock Squirrel auto-start
// Run key (`...\AppData\Local\Microsoft\Teams\Update.exe --processStart ...`)
// strictly requiring no shell chaining, traversal, or secondary executables.
func isBenignTeamsAutoStartRunKey(valueData string) bool {
	s := strings.TrimSpace(valueData)
	if s == "" || strings.ContainsAny(s, ";&|`<>^\r\n") || strings.Contains(s, "..") {
		return false
	}
	prog, args := splitRunTarget(s)
	progNorm := strings.ToLower(strings.ReplaceAll(strings.Trim(prog, `"`), `\`, "/"))
	if !strings.HasSuffix(progNorm, "/microsoft/teams/update.exe") {
		return false
	}
	if !strings.HasPrefix(progNorm, "%localappdata%/") && !hasUsersLocalAppDataPrefix(progNorm) {
		return false
	}
	argsTrim := strings.TrimSpace(args)
	argsLower := strings.ToLower(argsTrim)
	if !strings.HasPrefix(argsLower, "--processstart") {
		return false
	}
	// Reject URLs, drive paths, UNC paths, or scripting interpreters in args.
	if strings.Contains(argsLower, "http://") || strings.Contains(argsLower, "https://") ||
		strings.Contains(argsLower, `\`) || strings.Contains(argsLower, ":") ||
		len(indicatorsIn(argsTrim)) > 0 {
		return false
	}
	return true
}

func hasUsersLocalAppDataPrefix(normLowerPath string) bool {
	rest := normLowerPath
	if len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/' {
		rest = rest[3:]
	} else {
		rest = strings.TrimPrefix(rest, "/")
	}
	if !strings.HasPrefix(rest, "users/") {
		return false
	}
	afterUsers := rest[len("users/"):]
	slash := strings.IndexByte(afterUsers, '/')
	if slash <= 0 {
		return false
	}
	return strings.HasPrefix(afterUsers[slash+1:], "appdata/local/")
}

func splitSimpleWindowsTokens(s string) ([]string, bool) {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case (c == ' ' || c == '\t') && !inQuote:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if inQuote {
		return nil, false
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out, true
}

// ---------- Rule 4: New Scheduled Task persistence ----------

type newScheduledTask struct{}

func (newScheduledTask) ID() string { return "new-scheduled-task" }

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r newScheduledTask) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventScheduledTaskCreate}}
}

func (r newScheduledTask) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventScheduledTaskCreate) {
		if isTaskSnapshotEvent(e) && isBenignMicrosoftUpdaterTask(e) {
			continue
		}
		severity, confidence, indicators := taskActionEvidence(e)
		if len(indicators) == 0 {
			if isTaskSnapshotEvent(e) && isBenignBuiltInWindowsTask(e) {
				continue
			}
			severity, confidence = "low", "low"
			reason := "configuration observation only; action interpretation uncertain or routine"
			if e.CommandLine == "" || e.ProcessName == "" {
				reason = "configuration observation only; normalized action missing"
			}
			indicators = []string{reason}
		}
		title := fmt.Sprintf("Scheduled Task action review: %s", orDash(e.Extra["task_name"]))
		when := "registration date is not recorded in the task file"
		if !e.Timestamp.IsZero() {
			when = "author-recorded registration date " + fmtTime(e.Timestamp)
		} else if local := e.Extra["timestamp_local"]; local != "" {
			when = "registration date " + local + " (local time, zone not recorded)"
		}
		desc := fmt.Sprintf(
			"Scheduled Task configuration %q (author/principal %s; %s) on host %s, action: %q. Action indicators: %s. "+
				"The configuration does not establish creation by an actor, execution, successful persistence or malicious intent. Any task-file date is author-recorded, not independently verified.",
			orDash(e.Extra["task_name"]), orDash(e.User), when, orDash(e.Host), truncate(cmdsem.Redact(e.CommandLine), 200), strings.Join(indicators, ", "))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, severity, confidence, desc,
			[]string{"T1053.005"}, []model.Event{e}))
	}
	return orderInvocationFindings(findings)
}

// ---------- Rule 5: Suspicious process execution chain ----------

type suspiciousProcessChain struct{}

func (suspiciousProcessChain) ID() string { return "suspicious-process-chain" }

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r suspiciousProcessChain) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate}}
}

func (r suspiciousProcessChain) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventProcessCreate) {
		parentIsInterpreter := procclass.IsPowerShell(e.ParentProcessName) || e.ParentProcessName == "cmd.exe"
		if !parentIsInterpreter {
			continue
		}
		if isKnownDFIRAcquisitionTool(e) {
			continue
		}
		// Self-nesting is common shell plumbing, including copied interpreters.
		// It establishes neither payload staging nor an authorization verdict.
		self := e.ParentProcessName == e.ProcessName || (procclass.IsPowerShell(e.ParentProcessName) && procclass.IsPowerShell(e.ProcessName))
		strong := self && strongNestedInvocation(e)
		severity, confidence := model.SeverityHigh, model.ConfidenceMedium
		if self && !strong {
			severity, confidence = model.SeverityLow, model.ConfidenceLow
		}
		childSuspicious := self || strong || procclass.HasSuspiciousPath(e.ProcessPath) || procclass.IsScriptHost(e.ProcessName)
		if !childSuspicious {
			continue
		}
		title := fmt.Sprintf("Suspicious execution chain: %s -> %s", e.ParentProcessName, e.ProcessName)
		desc := fmt.Sprintf(
			"%s is recorded as the parent of %s (PID %d, path %q) at %s on host %s. This is a process-ancestry review lead; "+
				"the relationship does not establish successful payload execution, malicious intent or authorization.",
			e.ParentProcessName, e.ProcessName, e.PID, orDash(e.ProcessPath), fmtTime(e.Timestamp), e.Host)
		if strong {
			desc += " Self-nesting priority was raised because the child command also has encoded/hidden or dynamic/download/decode invocation evidence."
		}
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, severity, confidence,
			desc, []string{"T1059", "T1059.001"}, []model.Event{e}))
	}
	return orderInvocationFindings(findings)
}

// ---------- Rule 6: Multiple failed logons followed by successful logon ----------

type bruteForceThenSuccess struct{}

func (bruteForceThenSuccess) ID() string { return "brute-force-then-success" }

const (
	bruteForceThreshold     = 3
	bruteForceGapWindow     = 10 * time.Minute // max gap between consecutive failures counted as one burst
	bruteForceSuccessWindow = 30 * time.Minute // max time from last failure to the success that follows
)

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r bruteForceThenSuccess) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLogonFailure, model.EventLogonSuccess}}
}

func (r bruteForceThenSuccess) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, chain := range authseq.BeforeSuccess(events, bruteForceThreshold, bruteForceGapWindow, bruteForceSuccessWindow) {
		s := chain[len(chain)-1]
		title := fmt.Sprintf("%d failed logons followed by success for %s", len(chain)-1, orDash(s.User))
		desc := fmt.Sprintf("User %q on host %s had %d failed logon attempts followed by a successful authentication. This temporal pattern is consistent with credential guessing; it does not establish that the attempts caused the success.", orDash(s.User), s.Host, len(chain)-1)
		findings = append(findings, newFinding(s.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1110", "T1078"}, chain))
	}
	return findings
}

// ---------- Rule 7: Execution -> persistence temporal correlation ----------

type executionThenPersistence struct{}

func (executionThenPersistence) ID() string { return "execution-persistence-temporal" }

const persistenceWindow = 15 * time.Minute

// Identity facts on unrelated types arrive as compact metadata, not full
// case observations. Only the six types below can support temporal findings.
func (executionThenPersistence) NeedsIdentityInventory() bool { return true }

func (r executionThenPersistence) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate, model.EventPrefetchExecution, model.EventRegistryRunKey, model.EventScheduledTaskCreate, model.EventRegistryPersistence, model.EventServiceInstall}}
}

func (r executionThenPersistence) Evaluate(events []model.Event) []model.Finding {
	// Only real execution/configuration observations require citation IDs;
	// identity-only inventory rows are not observations or candidates.
	observations, _ := model.SliceSource(events).Load(r.Inputs())
	counts := map[string]int{}
	for _, e := range observations {
		counts[e.ID]++
	}
	valid := make([]model.Event, 0, len(observations))
	for _, e := range observations {
		if e.ID != "" && counts[e.ID] == 1 {
			valid = append(valid, e)
		}
	}
	// Project metadata independently of source IDs. Metadata may legitimately
	// have empty/repeated IDs, and must neither replace an observation's
	// identity nor lose contradictory facts through an ID-keyed lookup.
	inventory := hostid.Inventory{}
	for _, e := range events {
		inventory.Add(e)
	}
	identityRows := inventory.Events()
	for i := range identityRows {
		identityRows[i].ID = fmt.Sprintf("identity:%d", i)
	}
	for i, e := range valid {
		e.ID = fmt.Sprintf("observation:%d", i)
		identityRows = append(identityRows, e)
	}
	resolved := hostid.AcquisitionNames(identityRows)
	names := map[string]string{}
	for i, e := range valid {
		names[e.ID] = resolved[fmt.Sprintf("observation:%d", i)]
	}
	execs := append(append([]model.Event{}, byType(valid, model.EventProcessCreate)...), byType(valid, model.EventPrefetchExecution)...)
	key := func(e model.Event) string { return eventKey(e.CaseID+"\x00"+names[e.ID], execTarget(e)) }
	indexed := indexEvents(execs, key)
	var persistence []model.Event
	for _, typ := range []string{model.EventRegistryRunKey, model.EventScheduledTaskCreate, model.EventRegistryPersistence, model.EventServiceInstall} {
		persistence = append(persistence, byType(valid, typ)...)
	}
	sort.Slice(persistence, func(i, j int) bool {
		if !persistence[i].Timestamp.Equal(persistence[j].Timestamp) {
			return persistence[i].Timestamp.Before(persistence[j].Timestamp)
		}
		return persistence[i].ID < persistence[j].ID
	})
	var findings []model.Finding
	seenSlots := map[string]bool{}
	lowTargetCounts := map[string]int{}
	for _, p := range persistence {
		target := persistenceTarget(p)
		if target == "" || names[p.ID] == "" || !temporalRecorded(p) {
			continue
		}
		if isRoutineWindowsSvchostService(p) || isRoutineBaselinePersistence(p) {
			continue
		}
		ex, ok := bestExecutionMatch(indexed[key(p)], p, target, names)
		if !ok {
			continue
		}
		path, _ := temporalTargetPath(p)
		exPath, _ := temporalTargetPath(ex)
		severity, confidence := model.SeverityLow, model.ConfidenceLow
		basis := "Only the basename matches; the full target identity is uncertain."
		if path != "" && exPath != "" {
			basis = "The recorded full target paths match case-insensitively; path equality does not prove file-content identity."
			if ex.EventType == model.EventProcessCreate {
				severity, confidence = model.SeverityMedium, model.ConfidenceMedium
			}
		}
		mechanism, techniques := persistenceMechanism(p)
		dedupKey := temporalPersistenceDedupKey(p.CaseID, names[p.ID], target, mechanism, p)
		if seenSlots[dedupKey] {
			continue
		}
		lowKey := strings.Join([]string{p.CaseID, names[p.ID], target, mechanism}, "\x00")
		if severity == model.SeverityLow && lowTargetCounts[lowKey] >= temporalLowPerTargetCap {
			continue
		}
		seenSlots[dedupKey] = true
		if severity == model.SeverityLow {
			lowTargetCounts[lowKey]++
		}
		observation := "process-start observation"
		if ex.EventType == model.EventPrefetchExecution {
			observation = "Prefetch approximate execution observation"
			basis += " Prefetch is approximate execution evidence, not a precise process-start instant."
		}
		title := fmt.Sprintf("%s: execution observation before %s configuration (temporal context)", target, mechanism)
		desc := fmt.Sprintf("A %s for %q is recorded at %s on host %s; %s configuration referencing that target is recorded at %s (%s later). %s This temporal context does not establish the configuration writer, intentional persistence, malice, or successful payload effects. Configuration time is not proof of execution or of when the setting took effect.", observation, target, fmtTime(ex.Timestamp), p.Host, mechanism, fmtTime(p.Timestamp), humanizeDuration(p.Timestamp.Sub(ex.Timestamp)), basis)
		findings = append(findings, newFinding(p.CaseID, r.ID(), title, severity, confidence, desc, techniques, []model.Event{ex, p}))
	}
	return findings
}

// Select context, not a process-instance or writer attribution. Prefer exact
// paths, then process starts over approximate Prefetch, then latest time/ID.
func bestExecutionMatch(execs []model.Event, p model.Event, target string, names map[string]string) (model.Event, bool) {
	var best model.Event
	found := false
	pp, conflict := temporalTargetPath(p)
	if conflict || !temporalRecorded(p) {
		return best, false
	}
	rank := func(e model.Event) int {
		path, _ := temporalTargetPath(e)
		n := 0
		if pp != "" && path != "" {
			n += 2
		}
		if e.EventType == model.EventProcessCreate {
			n++
		}
		return n
	}
	for _, ex := range execs {
		if names[ex.ID] == "" || names[ex.ID] != names[p.ID] || ex.CaseID != p.CaseID || execTarget(ex) != target || !temporalRecorded(ex) {
			continue
		}
		ep, bad := temporalTargetPath(ex)
		if bad || (ep != "" && pp != "" && ep != pp) {
			continue
		}
		exact := ep != "" && pp != ""
		if !exact && (p.CollectionID == "" || ex.CollectionID == "") {
			continue
		}
		// Cross-acquisition references require known scopes and exact full paths.
		// Basename-only uncertainty stays within its original acquisition.
		if ex.CollectionID != p.CollectionID && (!exact || ex.CollectionID == "" || p.CollectionID == "") {
			continue
		}
		if !p.Timestamp.After(ex.Timestamp) || !withinWindow(ex.Timestamp, p.Timestamp, persistenceWindow) {
			continue
		}
		if !found || rank(ex) > rank(best) || (rank(ex) == rank(best) && (ex.Timestamp.After(best.Timestamp) || (ex.Timestamp.Equal(best.Timestamp) && ex.ID < best.ID))) {
			best, found = ex, true
		}
	}
	return best, found
}

func temporalRecorded(e model.Event) bool {
	return !e.Timestamp.IsZero() && e.ArtifactType != model.ArtifactMemoryAnalysis && e.Extra["timestamp_basis"] != "memory_snapshot"
}

// persistenceMechanism names the persistence mechanism a persistence event
// represents and the ATT&CK technique(s) it maps to, for
// executionThenPersistence's finding text. Registry persistence is
// further split by regpersist's classification (stored in
// Extra["registry_persistence_type"] by the parser that produced it) so a
// Winlogon or IFEO configuration is named separately from a plain Run key;
// the location alone does not establish a malicious hijack.
func persistenceMechanism(p model.Event) (mechanism string, techniques []string) {
	switch p.EventType {
	case model.EventScheduledTaskCreate:
		return "scheduled task", []string{"T1053.005"}
	case model.EventServiceInstall:
		return "service installation", []string{"T1543.003"}
	case model.EventRegistryPersistence:
		switch p.Extra["registry_persistence_type"] {
		case "winlogon":
			return "Winlogon launch configuration", []string{"T1547.004"}
		case "ifeo":
			return "Image File Execution Options debugger configuration", []string{"T1546.012"}
		case "appinit_dlls":
			return "AppInit_DLLs", []string{"T1547.001"}
		case "service_image_path":
			return "service ImagePath modification", []string{"T1543.003"}
		default:
			return "registry persistence", []string{"T1547.001"}
		}
	default: // model.EventRegistryRunKey
		return "registry Run key", []string{"T1547.001"}
	}
}

// persistenceTarget extracts the executable basename a persistence event
// points at, for matching against prior execution events.
func persistenceTarget(e model.Event) string {
	if e.ProcessName != "" {
		return strings.ToLower(e.ProcessName)
	}
	return ""
}

func execTarget(e model.Event) string {
	return strings.ToLower(e.ProcessName)
}

// humanizeDuration renders a short elapsed-time phrase for finding
// descriptions, avoiding a misleading "0 minute(s) later" for gaps under
// a minute.
func humanizeDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d second(s)", int(d.Seconds()))
	}
	return fmt.Sprintf("%d minute(s)", int(d.Minutes()))
}

func orDash(s string) string {
	if s == "" {
		return "(unknown)"
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// =====================================================================
// Phase 4 rules -- "Expand Windows DFIR Triage Coverage". Each rule below
// exists because it was explicitly prioritized by that phase and is
// backed by a specific new event type from internal/parsers; none of them
// invent an indicator the underlying artifact doesn't actually carry. See
// docs/detection-engine.md for the full rationale per rule.
// =====================================================================

// ---------- Rule 8: Office application spawning a non-PowerShell script interpreter ----------

type officeSpawnsScriptInterpreter struct{}

func (officeSpawnsScriptInterpreter) ID() string { return "office-spawns-script-interpreter" }

var vbsExt = regexp.MustCompile(`(?i)\.vbs\b`)
var jsExt = regexp.MustCompile(`(?i)\.(js|jse)\b`)

// scriptTechniqueFor maps a child process (and, where the interpreter
// itself doesn't determine the scripting language, its command line) to
// the ATT&CK sub-technique the evidence actually supports. wscript.exe
// and cscript.exe can run either VBScript or JScript -- rather than
// guessing from the process name alone (explicitly disallowed -- "do not
// map ATT&CK based purely on process names"), the command line's script
// file extension is inspected; if that's inconclusive too, only the
// parent T1059 (Command and Scripting Interpreter) is returned, which
// doesn't claim a specific language.
func scriptTechniqueFor(processName, commandLine string) string {
	switch processName {
	case "cmd.exe":
		return "T1059.003"
	case "mshta.exe":
		return "T1218.005"
	case "wscript.exe", "cscript.exe":
		switch {
		case vbsExt.MatchString(commandLine):
			return "T1059.005"
		case jsExt.MatchString(commandLine):
			return "T1059.007"
		default:
			return "T1059"
		}
	default:
		return "T1059"
	}
}

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r officeSpawnsScriptInterpreter) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate}}
}

func (r officeSpawnsScriptInterpreter) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventProcessCreate) {
		if !procclass.IsOffice(e.ParentProcessName) {
			continue
		}
		if e.ProcessName != "cmd.exe" && e.ProcessName != "wscript.exe" && e.ProcessName != "cscript.exe" && e.ProcessName != "mshta.exe" {
			continue
		}
		technique := scriptTechniqueFor(e.ProcessName, e.CommandLine)
		title := fmt.Sprintf("Office application %s spawned %s", e.ParentProcessName, e.ProcessName)
		desc := fmt.Sprintf(
			"%s launched %s (PID %d) at %s on host %s, user %s, command line: %s. Office applications spawning a "+
				"scripting interpreter is a common initial-execution pattern for malicious document macros/payloads.",
			e.ParentProcessName, e.ProcessName, e.PID, fmtTime(e.Timestamp), e.Host, orDash(e.User), truncate(e.CommandLine, 300))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceMedium,
			desc, []string{technique, "T1204.002"}, []model.Event{e}))
	}
	return findings
}

// ---------- Rule 9: Suspicious parent/child process lineage beyond interpreter->LOLBin ----------

type suspiciousParentChildLineage struct{}

func (suspiciousParentChildLineage) ID() string { return "suspicious-parent-child-lineage" }

// corroborated reports whether a child process-create event has evidence
// beyond just "this parent is unusual for this child" -- a suspicious
// install path, or (for an interpreter child) a suspicious command-line
// indicator. Requiring corroboration before escalating severity is what
// keeps this rule from flagging every ordinary explorer.exe->cmd.exe an
// administrator opens (see this phase's explicit "do not flag every
// unusual process as malicious" instruction).
func corroborated(e model.Event) bool {
	if procclass.HasSuspiciousPath(e.ProcessPath) || procclass.HasSuspiciousPath(e.CommandLine) {
		return true
	}
	return len(indicatorsIn(e.CommandLine)) > 0
}

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r suspiciousParentChildLineage) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate}}
}

func (r suspiciousParentChildLineage) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventProcessCreate) {
		var reason string
		severity, confidence := model.SeverityLow, model.ConfidenceLow

		switch e.ParentProcessName {
		case "services.exe":
			// services.exe is the Service Control Manager's own process;
			// its direct children are the services it starts. A service
			// host from a non-standard path or invoking a script
			// interpreter is unusual -- legitimate services run signed
			// binaries from Program Files/System32.
			if isVerifiedDefenderPlatformChild(e, true) {
				continue
			}
			if !(procclass.HasSuspiciousPath(e.ProcessPath) || procclass.IsScriptHost(e.ProcessName) || procclass.IsPowerShell(e.ProcessName)) {
				continue
			}
			reason = "services.exe (the Service Control Manager) directly spawning a scripting interpreter or a process from a non-standard path"
			severity, confidence = model.SeverityHigh, model.ConfidenceMedium

		case "explorer.exe":
			// explorer.exe launching a script interpreter is routine
			// (a user or administrator double-clicking a script/shortcut)
			// -- reported as a low-confidence observation unless
			// corroborated by a suspicious path or command-line indicator.
			if !(procclass.IsScriptHost(e.ProcessName) || procclass.IsPowerShell(e.ProcessName)) {
				continue
			}
			reason = "explorer.exe (user-initiated) launching a scripting interpreter"
			if corroborated(e) {
				severity, confidence = model.SeverityMedium, model.ConfidenceMedium
			}

		case "svchost.exe":
			// Services legitimately create children (including via DCOM and
			// scheduled tasks). Parent name alone is not an anomaly, nor is
			// absence of a path evidence of an unusual installation path.
			if e.ProcessName == "" || !corroborated(e) {
				continue
			}
			if isVerifiedDefenderPlatformChild(e, true) || isVerifiedOneDriveFileCoAuth(e) || isBenignIISOrOneDriveSvchostChild(e) {
				continue
			}
			reason = "svchost.exe child with corroborating user-writable path or suspicious command indicators; lineage alone was not used"
			severity, confidence = model.SeverityHigh, model.ConfidenceMedium
			// ProgramData is a weak marker on its own: platform components
			// (Defender among them) install there. With no command indicator
			// and no other user-writable marker the event stays visible as a
			// low lead instead of a high one. This is not a trust decision
			// about the binary; its hash/signature were not checked.
			if len(indicatorsIn(e.CommandLine)) == 0 && !strongUserWritablePath(e.ProcessPath) && !strongUserWritablePath(e.CommandLine) {
				reason = "svchost.exe child whose only corroboration is a ProgramData path (also where platform components such as Defender install) with no command-line indicator; binary identity and signature not verified"
				severity, confidence = model.SeverityLow, model.ConfidenceLow
			}

		default:
			continue
		}

		title := fmt.Sprintf("Suspicious process lineage: %s -> %s", e.ParentProcessName, e.ProcessName)
		desc := fmt.Sprintf(
			"%s (PID %d) at %s on host %s: %s. Path: %q, command line: %s.",
			e.ProcessName, e.PID, fmtTime(e.Timestamp), e.Host, reason, orDash(e.ProcessPath), truncate(e.CommandLine, 300))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, severity, confidence,
			desc, []string{"T1059"}, []model.Event{e}))
	}
	return findings
}

// ---------- Rule 10: Service installation persistence ----------

type servicePersistence struct{}

func (servicePersistence) ID() string { return "service-persistence" }

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r servicePersistence) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventServiceInstall}}
}

func (r servicePersistence) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventServiceInstall) {
		if isBenignDefenderMpKslDriverService(e.Extra["service_name"], e.FilePath) ||
			isVerifiedDefenderPlatformServiceInstall(e.FilePath) ||
			isBenignStockHypervisorOrOSService(e.Extra["service_name"], e.FilePath) {
			continue
		}
		if isForensicAcquisitionDriver(e.Extra["service_name"], e.FilePath, e.ProcessName) {
			title := fmt.Sprintf("Forensic acquisition driver/service observed: %s", orDash(e.Extra["service_name"]))
			desc := fmt.Sprintf(
				"Service %q was installed on host %s at %s with image path %q (start type %s). "+
					"This matches a known DFIR forensic acquisition driver/tool (e.g., Magnet RAM Capture, WinPmem, DumpIt, or FTK) "+
					"and is downgraded to low severity as likely incident-response acquisition activity rather than malicious persistence; "+
					"confirm that the timestamp aligns with authorized evidence collection.",
				orDash(e.Extra["service_name"]), e.Host, fmtTime(e.Timestamp), orDash(cmdsem.Redact(e.FilePath)), orDash(e.Extra["start_type"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityLow, model.ConfidenceLow, desc,
				[]string{"T1543.003"}, []model.Event{e}))
			continue
		}
		winRootSusp := isSuspiciousWindowsRootServiceExe(e.FilePath)
		suspicious := procclass.HasSuspiciousPath(e.FilePath) || procclass.IsScriptHost(e.ProcessName) || procclass.IsPowerShell(e.ProcessName) || winRootSusp
		severity, confidence := model.SeverityLow, model.ConfidenceLow
		techniques := []string{"T1543.003"}
		if suspicious {
			severity, confidence = model.SeverityHigh, model.ConfidenceMedium
			if winRootSusp {
				confidence = model.ConfidenceHigh
				techniques = []string{"T1569.002", "T1543.003"}
			}
		}
		title := fmt.Sprintf("Service installed: %s", orDash(e.Extra["service_name"]))
		desc := fmt.Sprintf(
			"Service %q was installed on host %s at %s, image path %q, start type %s. A single service "+
				"installation is a weak indicator on its own -- reported as an observed persistence mechanism, "+
				"not a malware verdict; see correlated findings for corroborating evidence.",
			orDash(e.Extra["service_name"]), e.Host, fmtTime(e.Timestamp), orDash(cmdsem.Redact(e.FilePath)), orDash(e.Extra["start_type"]))
		if winRootSusp {
			desc += " The service binary is a non-standard executable placed directly in the Windows root directory (%SystemRoot%\\), a classic remote service execution signature (T1569.002)."
		} else if suspicious {
			desc += " The service binary is in a user-writable/non-standard location, or invokes a scripting interpreter -- both raise confidence."
		}
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, severity, confidence, desc,
			techniques, []model.Event{e}))
	}
	return findings
}

var benignWindowsRootServiceExes = map[string]bool{
	"sysmon.exe": true, "sysmon64.exe": true,
	"explorer.exe": true, "hh.exe": true, "regedit.exe": true,
	"notepad.exe": true, "winhlp32.exe": true, "splwow64.exe": true,
	"bfsvc.exe": true, "helppane.exe": true, "write.exe": true,
	"twunk_32.exe": true, "msiexec.exe": true,
}

// isSuspiciousWindowsRootServiceExe detects non-standard executables installed
// directly under %SystemRoot%\ or C:\Windows\ (with no subdirectory), a classic
// remote-execution service staging pattern used by PsExec/SMBExec frameworks.
func isSuspiciousWindowsRootServiceExe(imagePath string) bool {
	raw := strings.TrimSpace(imagePath)
	if raw == "" {
		return false
	}
	if strings.HasPrefix(raw, `"`) {
		if end := strings.Index(raw[1:], `"`); end > 0 {
			raw = raw[1 : 1+end]
		}
	} else if sp := strings.IndexByte(raw, ' '); sp > 0 {
		raw = raw[:sp]
	}
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), "/", `\`))
	var rest string
	switch {
	case strings.HasPrefix(norm, `%systemroot%\`):
		rest = norm[len(`%systemroot%\`):]
	case strings.HasPrefix(norm, `%windir%\`):
		rest = norm[len(`%windir%\`):]
	case len(norm) > len(`c:\windows\`) && norm[1:11] == `:\windows\`:
		rest = norm[11:]
	default:
		return false
	}
	// Must be directly in the Windows root folder (no subdirectory such as system32\).
	if rest == "" || strings.Contains(rest, `\`) || !strings.HasSuffix(rest, ".exe") {
		return false
	}
	return !benignWindowsRootServiceExes[rest]
}

// isBenignDefenderMpKslDriverService recognizes transient Microsoft Defender
// kernel-mode signature-update driver services (MpKsl*) whose image path is
// strictly MpKslDrv.sys under \ProgramData\Microsoft\Windows Defender\
// Definition Updates\ or Platform\, with no path traversal or command chaining.
func isBenignDefenderMpKslDriverService(serviceName, imagePath string) bool {
	svc := strings.ToLower(strings.TrimSpace(serviceName))
	if !strings.HasPrefix(svc, "mpksl") {
		return false
	}
	for _, r := range svc {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return false
		}
	}

	raw := strings.TrimSpace(imagePath)
	if raw == "" {
		return false
	}
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		raw = raw[1 : len(raw)-1]
	}
	if strings.ContainsAny(raw, "\"';&|`<>^\r\n") {
		return false
	}

	norm := strings.ToLower(strings.ReplaceAll(raw, `\`, "/"))
	if strings.Contains(norm, "..") {
		return false
	}
	if !strings.HasSuffix(norm, "/mpksldrv.sys") {
		return false
	}

	// Strip verified Windows drive / NT device / %ProgramData% prefixes.
	rest := norm
	switch {
	case strings.HasPrefix(rest, "/??/"):
		rest = rest[4:]
	case strings.HasPrefix(rest, "//?/"):
		rest = rest[4:]
	}
	switch {
	case strings.HasPrefix(rest, "%programdata%/"):
		rest = "programdata/" + rest[len("%programdata%/"):]
	case len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/':
		rest = rest[3:]
	default:
		rest = strings.TrimPrefix(rest, "/")
	}

	return strings.HasPrefix(rest, "programdata/microsoft/windows defender/definition updates/") ||
		strings.HasPrefix(rest, "programdata/microsoft/windows defender/platform/")
}

// ---------- Rule 11: Registry persistence beyond Run/RunOnce keys ----------

type registryPersistenceExtended struct{}

func (registryPersistenceExtended) ID() string { return "registry-persistence-extended" }

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r registryPersistenceExtended) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventRegistryPersistence}}
}

func (r registryPersistenceExtended) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventRegistryPersistence) {
		// LSA/WDigest tampering and advanced persistence mechanisms are owned
		// by dedicated rules with stock-Windows allowlists to avoid duplicate findings.
		switch e.Extra["registry_persistence_type"] {
		case "lsa_package", "wdigest", "active_setup", "netsh_helper", "appcert_dlls", "print_monitor":
			continue
		}
		// The stock Winlogon Shell and Userinit values are the operating
		// system's own configuration; they stay in the timeline but are
		// not a lead. Any other value there is.
		if e.Extra["registry_persistence_type"] == "winlogon" && isDefaultWinlogonValue(e.RegistryPath, e.FilePath) {
			continue
		}
		// A snapshot service ImagePath outside any suspicious location is
		// configuration: it stays in the timeline but is not a lead. (A
		// service dropped into a system directory therefore cannot be told
		// from a stock one without a baseline; that is a stated limit.)
		if e.Extra["persistence_lead"] == "false" {
			continue
		}
		// Routine Windows per-user session service clones (<BaseSvc>_<4-to-8-hex>)
		// pointing strictly at stock svchost.exe -k <group> with no shell chaining,
		// stock Defender service image paths, and standard Microsoft Office/OneDrive
		// protocol handlers when pointing to verified binaries (not hijacked).
		if isRoutinePerUserSessionService(e) || isStockDefenderServiceImagePath(e) || isBenignOfficeOneDriveProtocolHandler(e) || isBenignUWPAppXDelegateHandler(e) {
			continue
		}
		mechanism, techniques := persistenceMechanism(e)
		if isRegistrySnapshot(e) {
			findings = append(findings, registrySnapshotFinding(r.ID(), e, mechanism, techniques))
			continue
		}
		suspicious := procclass.HasSuspiciousPath(e.FilePath)
		severity, confidence := model.SeverityMedium, model.ConfidenceLow
		// Winlogon/IFEO hijacks are inherently more targeted than a Run
		// key (they require modifying a specific, narrow key that has no
		// legitimate everyday use for most software), so they start at a
		// higher baseline severity even without a suspicious path.
		if e.Extra["registry_persistence_type"] == "winlogon" || e.Extra["registry_persistence_type"] == "ifeo" {
			severity, confidence = model.SeverityHigh, model.ConfidenceMedium
		}
		if suspicious {
			severity, confidence = model.SeverityHigh, model.ConfidenceMedium
		}
		title := fmt.Sprintf("Registry persistence (%s): %s", mechanism, e.RegistryPath)
		desc := fmt.Sprintf(
			"A %s was observed at %s on host %s: %s set to %q. This location is not a plain Run/RunOnce key -- "+
				"%s is a less common autostart/hijack mechanism than a Run key, which raises baseline confidence "+
				"that this is intentional persistence rather than incidental configuration.",
			mechanism, fmtTime(e.Timestamp), e.Host, e.RegistryPath, orDash(e.FilePath), mechanism)
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, severity, confidence, desc,
			techniques, []model.Event{e}))
	}
	return findings
}

// ---------- Rule 12: Explicit credential use (4648) ----------

type explicitCredentialUse struct{}

func (explicitCredentialUse) ID() string { return "explicit-credential-use" }

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r explicitCredentialUse) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLogonExplicitCreds}}
}

func (r explicitCredentialUse) Evaluate(events []model.Event) []model.Finding {
	// One finding per (case, host, subject_user, target_user). Windows
	// regularly emits dozens or hundreds of identical 4648 records for
	// scheduled tasks, WinRM, and interactive credential refreshes; grouping
	// keeps the observation visible with true counts and first/last timestamps
	// without flooding triage.
	type key struct{ caseID, host, subject, target string }
	groups := map[key][]model.Event{}
	for _, e := range byType(events, model.EventLogonExplicitCreds) {
		subjLow := strings.ToLower(strings.TrimSpace(e.User))
		targLow := strings.ToLower(strings.TrimSpace(e.Extra["target_user_name"]))
		// Suppress routine Windows session-manager explicit credential logons
		// where the local machine account (HOST$) spawns Desktop Window Manager
		// (DWM-*) or User Mode Font Driver Host (UMFD-*) service sessions.
		if strings.HasSuffix(subjLow, "$") && (strings.HasPrefix(targLow, "dwm-") || strings.HasPrefix(targLow, "umfd-")) {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(e.Host))
		if h == "" {
			h = "\x00" + e.CollectionID
		}
		k := key{
			caseID:  e.CaseID,
			host:    h,
			subject: subjLow,
			target:  targLow,
		}
		groups[k] = append(groups[k], e)
	}

	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.subject != b.subject {
			return a.subject < b.subject
		}
		return a.target < b.target
	})

	var findings []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sort.SliceStable(evs, func(i, j int) bool {
			if !evs[i].Timestamp.Equal(evs[j].Timestamp) {
				return evs[i].Timestamp.Before(evs[j].Timestamp)
			}
			return evs[i].ID < evs[j].ID
		})
		first := evs[0]
		last := evs[len(evs)-1]

		serversSet := map[string]bool{}
		procsSet := map[string]bool{}
		for _, e := range evs {
			if s := strings.TrimSpace(e.Extra["target_server_name"]); s != "" {
				serversSet[s] = true
			}
			if p := strings.TrimSpace(e.ProcessPath); p != "" {
				procsSet[p] = true
			}
		}
		servers := sortedKeys(serversSet)
		if len(servers) > 5 {
			servers = append(servers[:5], fmt.Sprintf("(+%d more)", len(servers)-5))
		}
		procs := sortedKeys(procsSet)
		if len(procs) > 5 {
			procs = append(procs[:5], fmt.Sprintf("(+%d more)", len(procs)-5))
		}

		title := fmt.Sprintf("Explicit credential logon: %s -> %s", orDash(first.User), orDash(first.Extra["target_user_name"]))
		if len(evs) > 1 {
			title += fmt.Sprintf(" (%d events)", len(evs))
		}
		var desc string
		if len(evs) == 1 {
			desc = fmt.Sprintf(
				"Process %q on host %s used explicit credentials for user %q to access %q at %s. This is routine for "+
					"RunAs, scheduled tasks, and mapped drives with alternate credentials -- reported as an observation, "+
					"not a credential-theft verdict.",
				orDash(first.ProcessPath), first.Host, orDash(first.Extra["target_user_name"]), orDash(first.Extra["target_server_name"]), fmtTime(first.Timestamp))
		} else {
			procText := orDash(first.ProcessPath)
			if len(procs) > 0 {
				procText = strings.Join(procs, ", ")
			}
			srvText := orDash(first.Extra["target_server_name"])
			if len(servers) > 0 {
				srvText = strings.Join(servers, ", ")
			}
			desc = fmt.Sprintf(
				"Explicit credentials were used %d time(s) on host %s (%s -> %s, first seen %s, last seen %s; process(es): %s; target server(s): %s). "+
					"This is routine for RunAs, scheduled tasks, and mapped drives with alternate credentials -- reported as an observation, "+
					"not a credential-theft verdict.",
				len(evs), orDash(first.Host), orDash(first.User), orDash(first.Extra["target_user_name"]),
				fmtTime(first.Timestamp), fmtTime(last.Timestamp), procText, srvText)
			if len(evs) > supportingCap {
				desc += fmt.Sprintf(" Only the first and last %d events are cited here; all %d are in the timeline under event ID 4648.", supportingCap/2, len(evs))
			}
		}
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityLow, model.ConfidenceLow,
			desc, []string{"T1078"}, capEvents(evs)))
	}
	return findings
}

// ---------- Rule 13: Privileged logon observed (4672) ----------

type privilegedLogonObserved struct{}

func (privilegedLogonObserved) ID() string { return "privileged-logon-observed" }

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r privilegedLogonObserved) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventPrivilegedLogon}}
}

func (r privilegedLogonObserved) Evaluate(events []model.Event) []model.Finding {
	// One finding per (case, host, account). A domain controller records a
	// 4672 for every service and machine-account logon, so one finding per
	// event buries the few that matter; the count, window and privileges
	// state the whole run, and the cited events are its two ends.
	type key struct{ caseID, host, user string }
	groups := map[key][]model.Event{}
	for _, e := range byType(events, model.EventPrivilegedLogon) {
		// Events whose host is not recorded cannot be merged across
		// acquisitions: each collection keeps its own unknown host.
		h := strings.ToLower(e.Host)
		if h == "" {
			h = "\x00" + e.CollectionID
		}
		k := key{e.CaseID, h, strings.ToLower(e.User)}
		groups[k] = append(groups[k], e)
	}
	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.user < b.user
	})

	var findings []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sort.SliceStable(evs, func(i, j int) bool {
			if !evs[i].Timestamp.Equal(evs[j].Timestamp) {
				return evs[i].Timestamp.Before(evs[j].Timestamp)
			}
			return evs[i].ID < evs[j].ID
		})
		first := evs[0]
		logons := map[string]bool{}
		privs := map[string]bool{}
		for _, e := range evs {
			if id := e.Extra["logon_id"]; id != "" {
				logons[id] = true
			}
			for _, p := range strings.Fields(e.Extra["privilege_list"]) {
				privs[p] = true
			}
		}
		names := make([]string, 0, len(privs))
		for p := range privs {
			names = append(names, p)
		}
		sort.Strings(names)
		if len(names) > 12 {
			names = append(names[:12], fmt.Sprintf("(+%d more)", len(names)-12))
		}
		title := fmt.Sprintf("Privileged logon: %s on %s", orDash(first.User), orDash(first.Host))
		if len(evs) > 1 {
			title += fmt.Sprintf(" (%d logons)", len(evs))
		}
		desc := fmt.Sprintf(
			"User %q was assigned special/administrative privileges at logon on host %s: %d privileged logon(s) across %d logon session(s), first at %s, last at %s.",
			orDash(first.User), orDash(first.Host), len(evs), len(logons),
			fmtTime(first.Timestamp), fmtTime(evs[len(evs)-1].Timestamp))
		if len(names) > 0 {
			desc += " Privileges recorded: " + strings.Join(names, ", ") + "."
		}
		if len(evs) > supportingCap {
			desc += fmt.Sprintf(" Only the first and last %d events are cited here; all %d are in the timeline under event ID 4672 for this account.", supportingCap/2, len(evs))
		}
		desc += " Administrator-equivalent logons are routine for legitimate administrative and service activity -- reported as an observation; see brute-force/credential-abuse correlations for cases where this follows suspicious authentication activity."
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityLow, model.ConfidenceLow,
			desc, []string{"T1078"}, capEvents(evs)))
	}
	return findings
}

// ---------- Rule 14: Process execution immediately followed by network connection ----------

type networkAfterExecution struct{}

func (networkAfterExecution) ID() string { return "network-after-execution" }

const networkAfterExecWindow = 5 * time.Minute

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r networkAfterExecution) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate, model.EventNetworkConnection}}
}

func (r networkAfterExecution) Evaluate(events []model.Event) []model.Finding {
	execs := byType(events, model.EventProcessCreate)
	netConns := byType(events, model.EventNetworkConnection)
	netConnsByHostProc := indexEvents(netConns, func(e model.Event) string { return eventKey(e.Host, e.ProcessName) })

	var findings []model.Finding
	for _, ex := range execs {
		// Memory socket observations are evaluated by memory-process-signals,
		// with acquisition/PID/lifetime checks and explicit socket-state caveats.
		if ex.ArtifactType == model.ArtifactMemoryAnalysis {
			continue
		}
		if isBenignOneDriveSyncBinary(ex) || isBenignVendorUpdaterBinary(ex) || isVerifiedDefenderPlatformChild(ex, true) || isKnownDFIRAcquisitionTool(ex) {
			continue
		}
		// Gated on process behavior (a scripting interpreter/LOLBin, or a
		// process from a suspicious path), never on the network
		// destination or port -- see this phase's explicit "do not use
		// simplistic 'non-standard port = malicious'" instruction. Port
		// number plays no role in this rule at all.
		interpreter := procclass.IsPowerShell(ex.ProcessName) || procclass.IsScriptHost(ex.ProcessName)
		suspiciousExec := procclass.HasSuspiciousPath(ex.ProcessPath)
		if !interpreter && !suspiciousExec {
			continue
		}
		var conn model.Event
		found := false
		for _, n := range netConnsByHostProc[eventKey(ex.Host, ex.ProcessName)] {
			if n.Host != ex.Host || n.ProcessName != ex.ProcessName {
				continue
			}
			if ex.PID > 0 && n.PID > 0 && ex.PID != n.PID {
				continue
			}
			if n.Timestamp.IsZero() || ex.Timestamp.IsZero() {
				continue // no recorded time, no order
			}
			if n.Timestamp.Before(ex.Timestamp) || n.Timestamp.Sub(ex.Timestamp) > networkAfterExecWindow {
				continue
			}
			if !found || n.Timestamp.Before(conn.Timestamp) {
				conn, found = n, true
			}
		}
		if !found {
			continue
		}

		severity, confidence := model.SeverityMedium, model.ConfidenceLow
		techniques := []string{"T1071"}
		if interpreter {
			techniques = append(techniques, "T1059.001")
		}
		if suspiciousExec || len(indicatorsIn(ex.CommandLine)) > 0 {
			severity, confidence = model.SeverityHigh, model.ConfidenceMedium
		}

		title := fmt.Sprintf("%s made a network connection shortly after execution", ex.ProcessName)
		desc := fmt.Sprintf(
			"%q executed at %s on host %s, then made a network connection to %s at %s (%s later). Execution "+
				"immediately followed by outbound network activity from a scripting interpreter or "+
				"non-standard-path binary is consistent with payload retrieval or command-and-control, though "+
				"many legitimate administrative scripts also reach out to the network -- destination/port were "+
				"not used to assess severity here, only the executing process's own behavior.",
			ex.ProcessPath, fmtTime(ex.Timestamp), ex.Host, orDash(conn.NetworkDest), fmtTime(conn.Timestamp),
			humanizeDuration(conn.Timestamp.Sub(ex.Timestamp)))
		findings = append(findings, newFinding(ex.CaseID, r.ID(), title, severity, confidence, desc,
			techniques, []model.Event{ex, conn}))
	}
	return findings
}

// ---------- Rule 15: Remote interactive (RDP) logon observed ----------

type remoteLogonObserved struct{}

func (remoteLogonObserved) ID() string { return "remote-logon-observed" }

// windowsLogonTypeRemoteInteractive is Windows' LogonType 10 -- RDP (or
// another remote-desktop-protocol-compatible client). This is the one
// LogonType value unambiguous enough to map to a specific ATT&CK
// technique (T1021.001); LogonType 3 ("Network") is used by SMB, WinRM,
// and many other protocols and can't be disambiguated from the LogonType
// field alone, so it is deliberately not mapped to any T1021 sub-technique
// here.
const windowsLogonTypeRemoteInteractive = "10"

// Inputs names the event types this rule reads. Every event it can
// match is among them; the engine loads only these, so a rule's memory is
// bounded by what it reads, not by the case.
func (r remoteLogonObserved) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLogonSuccess}}
}

func (r remoteLogonObserved) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventLogonSuccess) {
		if e.Extra["logon_type"] != windowsLogonTypeRemoteInteractive {
			continue
		}
		title := fmt.Sprintf("Remote interactive (RDP) logon: %s", orDash(e.User))
		desc := fmt.Sprintf(
			"User %q logged on to host %s via a remote-interactive (RDP) session at %s, source %s. Remote "+
				"administration over RDP is routine in most environments -- reported as an observation, not a "+
				"lateral-movement verdict.",
			orDash(e.User), e.Host, fmtTime(e.Timestamp), orDash(e.NetworkSource))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityLow, model.ConfidenceLow,
			desc, []string{"T1021.001"}, []model.Event{e}))
	}
	return findings
}

// isDefaultWinlogonValue reports whether a Winlogon launch value holds the
// stock Windows setting: Shell is explorer.exe and Userinit is userinit.exe
// in the system directory (Windows writes a trailing comma).
func isDefaultWinlogonValue(registryPath, data string) bool {
	i := strings.LastIndex(registryPath, `\`)
	if i < 0 {
		return false
	}
	name := strings.ToLower(registryPath[i+1:])
	v := strings.ToLower(strings.TrimRight(strings.TrimSpace(data), ", "))
	switch name {
	case "shell":
		return v == "explorer.exe"
	case "userinit":
		return v == "userinit.exe" || v == `c:\windows\system32\userinit.exe` || v == `%systemroot%\system32\userinit.exe`
	case "vmapplet":
		return v == "systempropertiesperformance.exe /pagefile"
	}
	return false
}

// isVerifiedDefenderPlatformChild recognizes stock Microsoft Defender Platform
// service binaries under \ProgramData\Microsoft\Windows Defender\Platform\<ver>\
// with no path traversal or suspicious command-line indicators.
func isVerifiedDefenderPlatformChild(e model.Event, includeMpCmdRun bool) bool {
	proc := strings.ToLower(strings.TrimSpace(e.ProcessName))
	switch proc {
	case "msmpeng.exe", "mpdefendercoreservice.exe", "nissrv.exe":
	case "mpcmdrun.exe":
		if !includeMpCmdRun {
			return false
		}
	default:
		return false
	}
	rawPath := strings.TrimSpace(e.ProcessPath)
	if rawPath == "" {
		return false
	}
	if len(rawPath) >= 2 && rawPath[0] == '"' && rawPath[len(rawPath)-1] == '"' {
		rawPath = rawPath[1 : len(rawPath)-1]
	}
	if strings.ContainsAny(rawPath, "\"';&|`<>^\r\n") {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(rawPath, `\`, "/"))
	if strings.Contains(norm, "..") || !strings.HasSuffix(norm, "/"+proc) {
		return false
	}
	rest := norm
	switch {
	case strings.HasPrefix(rest, "/??/"):
		rest = rest[4:]
	case strings.HasPrefix(rest, "//?/"):
		rest = rest[4:]
	}
	switch {
	case strings.HasPrefix(rest, "%programdata%/"):
		rest = "programdata/" + rest[len("%programdata%/"):]
	case len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/':
		rest = rest[3:]
	default:
		rest = strings.TrimPrefix(rest, "/")
	}
	if !strings.HasPrefix(rest, "programdata/microsoft/windows defender/platform/") {
		return false
	}
	// Never suppress when command line has suspicious indicators, -DownloadFile,
	// shell chaining, or strong user-writable paths.
	cmd := strings.TrimSpace(e.CommandLine)
	if cmd != "" {
		cmdLower := strings.ToLower(cmd)
		if len(indicatorsIn(cmd)) > 0 || strongUserWritablePath(cmd) ||
			strings.Contains(cmdLower, "-downloadfile") || strings.Contains(cmdLower, "removedefinitions") ||
			strings.ContainsAny(cmd, ";&|`<>^\r\n") || strings.Contains(cmd, "..") {
			return false
		}
	}
	return true
}

// isVerifiedDefenderPlatformServiceInstall recognizes stock Microsoft Defender
// Platform service registrations (such as Microsoft Defender Core Service /
// WinDefend / WdNisSvc) whose ImagePath is strictly one of the four Defender
// Platform executables under \ProgramData\Microsoft\Windows Defender\Platform\
// with no extra arguments, path traversal, or shell chaining.
func isVerifiedDefenderPlatformServiceInstall(imagePath string) bool {
	raw := strings.TrimSpace(imagePath)
	if raw == "" {
		return false
	}
	if strings.ContainsAny(raw, ";&|`<>^\r\n") {
		return false
	}
	exe, args := splitRunTarget(raw)
	if args != "" {
		return false
	}
	if strings.ContainsAny(exe, "\"'") {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(exe, `\`, "/"))
	if strings.Contains(norm, "..") {
		return false
	}
	proc := ""
	for _, candidate := range []string{"msmpeng.exe", "mpdefendercoreservice.exe", "nissrv.exe", "mpcmdrun.exe"} {
		if strings.HasSuffix(norm, "/"+candidate) {
			proc = candidate
			break
		}
	}
	if proc == "" {
		return false
	}
	rest := norm
	switch {
	case strings.HasPrefix(rest, "/??/"):
		rest = rest[4:]
	case strings.HasPrefix(rest, "//?/"):
		rest = rest[4:]
	}
	switch {
	case strings.HasPrefix(rest, "%programdata%/"):
		rest = "programdata/" + rest[len("%programdata%/"):]
	case len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/':
		rest = rest[3:]
	default:
		rest = strings.TrimPrefix(rest, "/")
	}
	return strings.HasPrefix(rest, "programdata/microsoft/windows defender/platform/")
}

// isVerifiedOneDriveFileCoAuth recognizes Microsoft OneDrive's FileCoAuth.exe
// COM co-authoring helper launched by svchost.exe from
// \Users\<user>\AppData\Local\Microsoft\OneDrive\... with no suspicious args.
func isVerifiedOneDriveFileCoAuth(e model.Event) bool {
	if strings.ToLower(strings.TrimSpace(e.ProcessName)) != "filecoauth.exe" {
		return false
	}
	if !isVerifiedOneDriveBinaryPath(e.ProcessPath, "filecoauth.exe") {
		return false
	}
	cmd := strings.TrimSpace(e.CommandLine)
	if cmd == "" {
		return true
	}
	if len(indicatorsIn(cmd)) > 0 || strings.ContainsAny(cmd, ";&|`<>^\r\n") || strings.Contains(cmd, "..") {
		return false
	}
	_, args := splitRunTarget(cmd)
	if args != "" && strongUserWritablePath(args) {
		return false
	}
	return true
}

// isBenignOneDriveSyncBinary recognizes stock Microsoft OneDrive / SharePoint
// sync binaries running from \AppData\Local\Microsoft\OneDrive\ (or Program
// Files\Microsoft OneDrive) so routine sync/update traffic does not trigger
// network-after-execution false positives.
func isBenignOneDriveSyncBinary(e model.Event) bool {
	proc := strings.ToLower(strings.TrimSpace(e.ProcessName))
	switch proc {
	case "microsoft.sharepoint.exe", "onedrive.exe", "onedrivestandaloneupdater.exe", "onedrivesetup.exe", "filecoauth.exe":
	default:
		return false
	}
	if !isVerifiedOneDriveBinaryPath(e.ProcessPath, proc) {
		return false
	}
	cmd := strings.TrimSpace(e.CommandLine)
	if cmd != "" {
		if len(indicatorsIn(cmd)) > 0 || strings.ContainsAny(cmd, ";&|`<>^\r\n") || strings.Contains(cmd, "..") {
			return false
		}
		_, args := splitRunTarget(cmd)
		if args != "" && strongUserWritablePath(args) {
			return false
		}
	}
	return true
}

// isBenignVendorUpdaterBinary recognizes stock Microsoft Edge Update and Google
// Update binaries running from their canonical per-user LocalAppData or
// Program Files locations with no suspicious indicators or shell chaining.
func isBenignVendorUpdaterBinary(e model.Event) bool {
	proc := strings.ToLower(strings.TrimSpace(e.ProcessName))
	var ok bool
	switch proc {
	case "microsoftedgeupdate.exe", "microsoftedgeupdatecore.exe":
		ok = isVerifiedEdgeUpdateBinaryPath(e.ProcessPath, proc)
	case "googleupdate.exe":
		ok = isVerifiedGoogleUpdateBinaryPath(e.ProcessPath, proc)
	default:
		return false
	}
	if !ok {
		return false
	}
	cmd := strings.TrimSpace(e.CommandLine)
	if cmd != "" {
		if len(indicatorsIn(cmd)) > 0 || strings.ContainsAny(cmd, ";&|`<>^\r\n") || strings.Contains(cmd, "..") {
			return false
		}
		_, args := splitRunTarget(cmd)
		if args != "" && strongUserWritablePath(args) {
			return false
		}
	}
	return true
}

func isVerifiedOneDriveBinaryPath(rawPath, expectedBase string) bool {
	norm, ok := normalizeStrictExePath(rawPath, expectedBase)
	if !ok {
		return false
	}
	rest := norm
	switch {
	case strings.HasPrefix(rest, "%localappdata%/"):
		return strings.HasPrefix(rest[len("%localappdata%/"):], "microsoft/onedrive/")
	case hasUsersLocalAppDataPrefix(rest):
		idx := strings.Index(rest, "appdata/local/")
		return strings.HasPrefix(rest[idx+len("appdata/local/"):], "microsoft/onedrive/")
	default:
		pf, isPF := stripProgramFilesPrefix(rest)
		return isPF && strings.HasPrefix(pf, "microsoft onedrive/")
	}
}

func isVerifiedEdgeUpdateBinaryPath(rawPath, expectedBase string) bool {
	norm, ok := normalizeStrictExePath(rawPath, expectedBase)
	if !ok {
		return false
	}
	rest := norm
	switch {
	case strings.HasPrefix(rest, "%localappdata%/"):
		return strings.HasPrefix(rest[len("%localappdata%/"):], "microsoft/edgeupdate/")
	case hasUsersLocalAppDataPrefix(rest):
		idx := strings.Index(rest, "appdata/local/")
		return strings.HasPrefix(rest[idx+len("appdata/local/"):], "microsoft/edgeupdate/")
	default:
		pf, isPF := stripProgramFilesPrefix(rest)
		return isPF && strings.HasPrefix(pf, "microsoft/edgeupdate/")
	}
}

func isVerifiedGoogleUpdateBinaryPath(rawPath, expectedBase string) bool {
	norm, ok := normalizeStrictExePath(rawPath, expectedBase)
	if !ok {
		return false
	}
	rest := norm
	switch {
	case strings.HasPrefix(rest, "%localappdata%/"):
		return strings.HasPrefix(rest[len("%localappdata%/"):], "google/update/")
	case hasUsersLocalAppDataPrefix(rest):
		idx := strings.Index(rest, "appdata/local/")
		return strings.HasPrefix(rest[idx+len("appdata/local/"):], "google/update/")
	default:
		pf, isPF := stripProgramFilesPrefix(rest)
		return isPF && strings.HasPrefix(pf, "google/update/")
	}
}

func normalizeStrictExePath(rawPath, expectedBase string) (string, bool) {
	raw := strings.TrimSpace(rawPath)
	if raw == "" {
		return "", false
	}
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		raw = raw[1 : len(raw)-1]
	}
	if strings.ContainsAny(raw, "\"';&|`<>^\r\n") {
		return "", false
	}
	norm := strings.ToLower(strings.ReplaceAll(raw, `\`, "/"))
	if strings.Contains(norm, "..") || !strings.HasSuffix(norm, "/"+expectedBase) {
		return "", false
	}
	return norm, true
}

func stripProgramFilesPrefix(normLowerPath string) (string, bool) {
	rest := normLowerPath
	switch {
	case strings.HasPrefix(rest, "/??/"):
		rest = rest[4:]
	case strings.HasPrefix(rest, "//?/"):
		rest = rest[4:]
	}
	for _, envPrefix := range []string{"%programfiles%/", "%programfiles(x86)%/", "%programw6432%/"} {
		if strings.HasPrefix(rest, envPrefix) {
			return rest[len(envPrefix):], true
		}
	}
	if len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/' {
		rest = rest[3:]
	} else {
		rest = strings.TrimPrefix(rest, "/")
	}
	for _, pf := range []string{"program files/", "program files (x86)/"} {
		if strings.HasPrefix(rest, pf) {
			return rest[len(pf):], true
		}
	}
	return "", false
}

// isTaskSnapshotEvent reports whether an EventScheduledTaskCreate came from a
// static task definition snapshot (Task Scheduler XML or TaskCache registry)
// rather than a live Security 4698 audit event.
func isTaskSnapshotEvent(e model.Event) bool {
	return e.ArtifactType == model.ArtifactScheduledTask ||
		e.ArtifactType == model.ArtifactTaskCache ||
		e.Extra["evidence_kind"] == "task_configuration"
}

// isBenignMicrosoftUpdaterTask exempts stock per-user/machine Microsoft
// OneDrive and EdgeUpdate scheduled tasks strictly when BOTH the task name
// AND the verified binary path match standard vendor locations with benign
// switch-only arguments.
func isBenignMicrosoftUpdaterTask(e model.Event) bool {
	name := strings.ToLower(strings.TrimSpace(e.Extra["task_name"]))
	if name == "" {
		return false
	}
	cmd := strings.TrimSpace(e.CommandLine)
	if cmd == "" || strings.ContainsAny(cmd, ";&|`<>^\r\n") || strings.Contains(cmd, "..") || len(indicatorsIn(cmd)) > 0 {
		return false
	}
	prog, args := splitRunTarget(cmd)
	if !isBenignSimpleSwitchArgs(args) {
		return false
	}
	switch {
	case strings.HasPrefix(name, "onedrive startup task-s-1-5-"),
		strings.HasPrefix(name, "onedrive reporting task-s-1-5-"),
		strings.HasPrefix(name, "onedrive standalone update task-s-1-5-"):
		return isVerifiedOneDriveBinaryPath(prog, "onedrive.exe") ||
			isVerifiedOneDriveBinaryPath(prog, "onedrivestandaloneupdater.exe")
	case strings.HasPrefix(name, "microsoftedgeupdatetaskuser"),
		strings.HasPrefix(name, "microsoftedgeupdatetaskmachine"):
		if !strings.Contains(name, "core") && !strings.HasSuffix(name, "ua") && !strings.Contains(name, "ua{") {
			return false
		}
		return isVerifiedEdgeUpdateBinaryPath(prog, "microsoftedgeupdate.exe")
	case strings.HasPrefix(name, "googleupdatetaskmachine"):
		if !strings.Contains(name, "core") && !strings.HasSuffix(name, "ua") && !strings.Contains(name, "ua{") {
			return false
		}
		norm := strings.ToLower(strings.ReplaceAll(strings.Trim(strings.TrimSpace(prog), `"`), `\`, "/"))
		if rest, ok := stripProgramFilesPrefix(norm); ok && rest == "google/update/googleupdate.exe" {
			return true
		}
		return false
	default:
		return false
	}
}

var builtInTaskDisallowedBins = map[string]bool{
	"powershell": true, "pwsh": true, "cmd": true,
	"wscript": true, "cscript": true, "mshta": true,
	"rundll32": true, "regsvr32": true, "certutil": true,
	"bitsadmin": true, "curl": true, "wget": true,
	"msiexec": true, "forfiles": true, "pcalua": true,
	"bash": true, "wsl": true, "python": true,
	"python3": true, "py": true, "installutil": true,
	"msbuild": true, "regasm": true, "regsvcs": true,
	"cmstp": true, "odbcconf": true, "hh": true,
	"schtasks": true, "wmic": true, "ftp": true,
	"tftp": true, "ssh": true, "nc": true, "ncat": true,
}

var builtInTaskSuspiciousTokens = []string{
	"powershell", "pwsh", "cmd.exe", "wscript", "cscript", "mshta",
	"rundll32", "regsvr32", "certutil", "bitsadmin", "curl", "wget",
	"http://", "https://", "ftp://", `\\`, "base64", "encoded",
	"-enc", " -e ", " /e ", "appdata", `\temp\`, "%temp%", "%tmp%",
	"programdata", `\public\`, "downloads", "-downloadfile",
	"removedefinitions", "javascript:", "vbscript:",
}

var builtInTaskComSuspiciousTokens = []string{
	"http://", "https://", "powershell", "cmd.exe", "mshta", "rundll32",
	"regsvr32", "wscript", "cscript", `\appdata\`, `\temp\`, `\programdata\`,
	`\public\`, ".dll", ".ps1", ".vbs", ".js", ".bat", ".hta",
	"javascript:", "vbscript:",
}

// isBenignBuiltInWindowsTask recognizes stock OS scheduled task definitions
// under \Microsoft\{Windows,XblGameSave,Office,EdgeUpdate}\ whose action is a
// benign COM handler or a built-in OS/Program Files executable with no LOLBin,
// script interpreter, shell, URL, or user-writable path arguments. Callers
// MUST only invoke this when taskActionEvidence found zero suspicious indicators.
func isBenignBuiltInWindowsTask(e model.Event) bool {
	taskPath := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(e.Extra["task_path"]), "/", `\`))
	if taskPath == "" {
		return false
	}
	inStockFolder := strings.HasPrefix(taskPath, `\microsoft\windows\`) ||
		strings.HasPrefix(taskPath, `\microsoft\xblgamesave\`) ||
		strings.HasPrefix(taskPath, `\microsoft\office\`) ||
		strings.HasPrefix(taskPath, `\microsoft\edgeupdate\`)
	if !inStockFolder {
		return false
	}

	cmd := strings.TrimSpace(e.CommandLine)
	if cmd == "" && strings.TrimSpace(e.ProcessName) == "" {
		// Suppress only verified COM-handler definitions with no suspicious content.
		xmlLower := strings.ToLower(e.Extra["task_actions_xml"])
		isCOM := strings.TrimSpace(e.Extra["com_handler_clsid"]) != "" ||
			(strings.Contains(xmlLower, "<comhandler") && !strings.Contains(xmlLower, "<exec"))
		if !isCOM {
			return false
		}
		for _, bad := range builtInTaskComSuspiciousTokens {
			if strings.Contains(xmlLower, bad) {
				return false
			}
		}
		return true
	}

	if cmd == "" || strings.ContainsAny(cmd, ";&|`<>^\r\n") || strings.Contains(cmd, "..") || len(indicatorsIn(cmd)) > 0 {
		return false
	}
	prog, args := splitRunTarget(cmd)
	progTrim := strings.TrimSpace(strings.Trim(prog, `"`))
	if progTrim == "" {
		return false
	}
	base := strings.ToLower(progTrim)
	if idx := strings.LastIndexAny(base, `\/`); idx >= 0 {
		base = base[idx+1:]
	}
	baseNoExt := strings.TrimSuffix(base, ".exe")
	if baseNoExt == "rundll32" && strings.HasPrefix(taskPath, `\microsoft\windows\`) && isBenignBuiltInWindowsRundll32Task(progTrim, args) {
		return true
	}
	if builtInTaskDisallowedBins[baseNoExt] {
		return false
	}
	if procName := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(e.ProcessName)), ".exe"); procName != "" && builtInTaskDisallowedBins[procName] {
		return false
	}

	argsCheck := " " + strings.ToLower(args) + " "
	for _, tok := range builtInTaskSuspiciousTokens {
		if strings.Contains(argsCheck, tok) {
			return false
		}
	}

	if isStandardWindowsBuiltInTaskExePath(progTrim) {
		return true
	}
	if strings.HasPrefix(taskPath, `\microsoft\windows\`) && isStockWindowsBareTaskExe(progTrim) {
		return true
	}
	// Stock Windows Defender scheduled tasks under \Microsoft\Windows\Windows Defender\
	// invoke the Defender Platform MpCmdRun.exe (non-DownloadFile maintenance flags).
	if strings.HasPrefix(taskPath, `\microsoft\windows\windows defender\`) && isVerifiedDefenderPlatformServiceInstall(progTrim) {
		return true
	}
	return false
}

// isStockWindowsBareTaskExe matches a strict allowlist of built-in Windows
// maintenance executables invoked without a directory prefix in stock
// \Microsoft\Windows\* Task XML definitions.
func isStockWindowsBareTaskExe(prog string) bool {
	if strings.ContainsAny(prog, `/\"';&|`+"`<>^\r\n") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(prog)) {
	case "bthudtask.exe", "gpupdate.exe", "dfdts.exe", "cliprenew.exe",
		"lpremove.exe", "defrag.exe", "winsat.exe", "tzsync.exe",
		"sihclient.exe", "usoclient.exe", "devicecensus.exe",
		"compattelrunner.exe", "wermgr.exe", "cleanmgr.exe":
		return true
	default:
		return false
	}
}

var stockWindowsTaskRundll32DLLs = map[string]bool{
	"acproxy.dll": true, "aeinv.dll": true, "aepic.dll": true,
	"appxdeploymentclient.dll": true, "bfe.dll": true, "devobj.dll": true,
	"dfdts.dll": true, "diagtrack.dll": true, "dimsjob.dll": true,
	"ndfapi.dll": true, "netprofm.dll": true, "pcacli.dll": true,
	"pcadm.dll": true, "pnpui.dll": true, "provengine.dll": true,
	"scecli.dll": true, "shell32.dll": true, "srumsvc.dll": true,
	"storageusage.dll": true, "sysmain.dll": true, "upnphost.dll": true,
	"userenv.dll": true, "wdi.dll": true, "wininet.dll": true,
	"winsrv.dll": true, "wsclient.dll": true, "wscapi.dll": true,
	"startupcan.dll": true, "nduprov.dll": true, "winshfhc.dll": true,
}

// isBenignBuiltInWindowsRundll32Task strictly verifies stock Windows
// \Microsoft\Windows\* tasks that invoke System32 rundll32.exe against a known
// stock System32 DLL with no URLs, UNC paths, scripts, or user-writable paths.
func isBenignBuiltInWindowsRundll32Task(prog, args string) bool {
	normProg := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(prog), `\`, "/"))
	isSys32Rundll := normProg == "%windir%/system32/rundll32.exe" ||
		normProg == "%systemroot%/system32/rundll32.exe" ||
		normProg == "rundll32.exe" ||
		(len(normProg) >= 3 && normProg[0] >= 'a' && normProg[0] <= 'z' && normProg[1] == ':' && normProg[2:] == "/windows/system32/rundll32.exe")
	if !isSys32Rundll {
		return false
	}
	lowArgs := strings.ToLower(strings.TrimSpace(args))
	if lowArgs == "" || strings.ContainsAny(lowArgs, ";&|`<>^\r\n") || strings.Contains(lowArgs, "..") {
		return false
	}
	for _, bad := range builtInTaskSuspiciousTokens {
		if strings.Contains(" "+lowArgs+" ", bad) {
			return false
		}
	}
	// Strip optional leading "/d " flag used by stock Windows rundll32 tasks.
	rest := strings.TrimSpace(strings.TrimPrefix(lowArgs, "/d "))
	dllSpec, _, _ := strings.Cut(rest, ",")
	dllSpec = strings.Trim(strings.TrimSpace(dllSpec), `"`)
	if dllSpec == "" {
		return false
	}
	dllNorm := strings.ReplaceAll(dllSpec, `\`, "/")
	// Must be either a bare stock DLL name or strictly inside System32.
	if strings.Contains(dllNorm, "/") {
		okPrefix := strings.HasPrefix(dllNorm, "%windir%/system32/") ||
			strings.HasPrefix(dllNorm, "%systemroot%/system32/") ||
			(len(dllNorm) >= 3 && dllNorm[0] >= 'a' && dllNorm[0] <= 'z' && dllNorm[1] == ':' && strings.HasPrefix(dllNorm[2:], "/windows/system32/"))
		if !okPrefix {
			return false
		}
		dllNorm = dllNorm[strings.LastIndexByte(dllNorm, '/')+1:]
	}
	return stockWindowsTaskRundll32DLLs[dllNorm]
}

func isStandardWindowsBuiltInTaskExePath(rawPath string) bool {
	if strings.ContainsAny(rawPath, "\"';&|`<>^\r\n") {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(rawPath), `\`, "/"))
	if strings.Contains(norm, "..") {
		return false
	}
	if _, ok := stripProgramFilesPrefix(norm); ok {
		return true
	}
	for _, envPrefix := range []string{
		"%systemroot%/system32/", "%windir%/system32/",
		"%systemroot%/syswow64/", "%windir%/syswow64/",
		"%systemroot%/microsoft.net/", "%windir%/microsoft.net/",
		"%systemroot%/servicing/", "%windir%/servicing/",
		"%commonprogramfiles%/", "%commonprogramfiles(x86)%/",
	} {
		if strings.HasPrefix(norm, envPrefix) {
			return true
		}
	}
	rest := norm
	if len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/' {
		rest = rest[3:]
	} else {
		rest = strings.TrimPrefix(rest, "/")
	}
	for _, winPrefix := range []string{
		"windows/system32/",
		"windows/syswow64/",
		"windows/microsoft.net/",
		"windows/servicing/",
	} {
		if strings.HasPrefix(rest, winPrefix) {
			return true
		}
	}
	return false
}

var stockHypervisorDrivers = map[string]string{
	// VMware Tools kernel drivers
	"vmci.sys":          "vmware",
	"vmmouse.sys":       "vmware",
	"vmusbmouse.sys":    "vmware",
	"vsock.sys":         "vmware",
	"vmhgfs.sys":        "vmware",
	"vmmemctl.sys":      "vmware",
	"vmrawdsk.sys":      "vmware",
	"vmxnet3.sys":       "vmware",
	"vmxnet3n61x64.sys": "vmware",
	"pvscsi.sys":        "vmware",
	"vmgid.sys":         "vmware",
	"vmkbd.sys":         "vmware",
	"vmaudio.sys":       "vmware",
	// VirtualBox guest drivers
	"vboxguest.sys": "vbox",
	"vboxmouse.sys": "vbox",
	"vboxsf.sys":    "vbox",
	"vboxvideo.sys": "vbox",
	"vboxwddm.sys":  "vbox",
	// VirtIO guest drivers
	"vioscsi.sys":  "virtio",
	"viostor.sys":  "virtio",
	"netkvm.sys":   "virtio",
	"balloon.sys":  "virtio",
	"vioser.sys":   "virtio",
	"viorng.sys":   "virtio",
	"vioinput.sys": "virtio",
	"viogpudo.sys": "virtio",
	// Hyper-V guest drivers
	"vmbus.sys":      "hyperv",
	"hvservice.sys":  "hyperv",
	"vmbusr.sys":     "hyperv",
	"vmbkmcl.sys":    "hyperv",
	"storvsc.sys":    "hyperv",
	"netvsc.sys":     "hyperv",
	"hypervideo.sys": "hyperv",
	"hyperkbd.sys":   "hyperv",
	"hvsocket.sys":   "hyperv",
}

// isBenignStockHypervisorOrOSService recognizes stock hypervisor guest drivers
// and services (VMware Tools, VirtualBox, VirtIO, Hyper-V), Microsoft Edge
// elevation/update services, and stock svchost printer notification services.
// Both the service name AND canonical image path must match; any suspicious
// path, shell chaining, traversal, or scripting interpreter is never exempted.
func isBenignStockHypervisorOrOSService(serviceName, imagePath string) bool {
	svc := strings.ToLower(strings.TrimSpace(serviceName))
	raw := strings.TrimSpace(imagePath)
	if svc == "" || raw == "" {
		return false
	}
	if strings.ContainsAny(raw, ";&|`<>^\r\n") || strings.Contains(raw, "..") ||
		procclass.HasSuspiciousPath(raw) || len(indicatorsIn(raw)) > 0 {
		return false
	}

	exe, args := splitServiceImagePath(raw)
	if exe == "" || strings.ContainsAny(exe, "\"'") {
		return false
	}

	// 1. Stock System32\svchost.exe built-in printer notification service.
	if svc == "printnotify" || svc == "printer extensions and notifications" {
		return isStandardWindowsSvchostPath(exe) && isRoutineSvchostArgs(args)
	}

	// 2. Kernel hypervisor guest drivers strictly under System32\drivers\<name>.sys with no args.
	if drvBase, ok := extractSystem32DriverBase(exe); ok && args == "" {
		if family, known := stockHypervisorDrivers[drvBase]; known {
			return serviceNameMatchesHypervisorFamily(svc, family, strings.TrimSuffix(drvBase, ".sys"))
		}
		// Match versioned VMware display drivers (vm3dmp*.sys).
		if strings.HasPrefix(drvBase, "vm3dmp") && strings.HasSuffix(drvBase, ".sys") && isSafeDriverIdent(drvBase) {
			return serviceNameMatchesHypervisorFamily(svc, "vmware", "vm3dmp")
		}
		return false
	}

	norm := strings.ToLower(strings.ReplaceAll(exe, `\`, "/"))

	// 3. VMware Tools user-mode services under Program Files\VMware\.
	if pf, isPF := stripProgramFilesPrefix(norm); isPF {
		if strings.HasPrefix(pf, "vmware/vmware tools/") || strings.HasPrefix(pf, "common files/vmware/") {
			if !isBenignSimpleSwitchArgs(args) {
				return false
			}
			switch {
			case (svc == "vmtools" || svc == "vmware tools") && strings.HasSuffix(pf, "/vmtoolsd.exe"):
				return true
			case (svc == "vgauthservice" || svc == "vmware alias manager and ticket service") && strings.HasSuffix(pf, "/vgauthservice.exe"):
				return true
			case (svc == "vm3dservice" || svc == "vmware svga helper service") && strings.HasSuffix(pf, "/vm3dservice.exe"):
				return true
			case (svc == "vmvss" || svc == "vmware snapshot provider") && strings.HasSuffix(pf, "/vmwaresnapshotprovider.exe"):
				return true
			case (svc == "vmusbarbservice" || svc == "vmware usb arbitration service") && strings.HasSuffix(pf, "/vmware-usbarbitrator64.exe"):
				return true
			}
			return false
		}
		// 4. VirtualBox Guest Additions service under Program Files\Oracle\VirtualBox Guest Additions\.
		if strings.HasPrefix(pf, "oracle/virtualbox guest additions/") && strings.HasSuffix(pf, "/vboxservice.exe") {
			return (svc == "vboxservice" || svc == "virtualbox guest additions service") && isBenignSimpleSwitchArgs(args)
		}
		// 5. Microsoft Edge elevation / update services under Program Files (x86)\Microsoft\Edge...\
		if strings.HasPrefix(pf, "microsoft/edge/") || strings.HasPrefix(pf, "microsoft/edgeupdate/") {
			if !isBenignSimpleSwitchArgs(args) {
				return false
			}
			if (svc == "microsoftedgeelevationservice" || strings.HasPrefix(svc, "microsoft edge elevation service")) &&
				strings.HasSuffix(pf, "/elevation_service.exe") {
				return true
			}
			if (svc == "edgeupdate" || svc == "edgeupdatem" || strings.HasPrefix(svc, "microsoft edge update service")) &&
				strings.HasSuffix(pf, "/microsoftedgeupdate.exe") {
				return true
			}
			return false
		}
	}

	// 6. VirtualBox Guest Additions service installed directly in System32\VBoxService.exe.
	if (svc == "vboxservice" || svc == "virtualbox guest additions service") && isBenignSimpleSwitchArgs(args) {
		if strings.HasSuffix(norm, "/windows/system32/vboxservice.exe") ||
			norm == "system32/vboxservice.exe" ||
			norm == "%systemroot%/system32/vboxservice.exe" ||
			norm == "%windir%/system32/vboxservice.exe" ||
			norm == "/systemroot/system32/vboxservice.exe" {
			return true
		}
	}

	return false
}

func splitServiceImagePath(raw string) (exe, args string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if s[0] == '"' {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			return strings.TrimSpace(s[1 : 1+end]), strings.TrimSpace(s[2+end:])
		}
		return strings.Trim(s, `"`), ""
	}
	low := strings.ToLower(s)
	for _, ext := range []string{".exe", ".sys"} {
		if i := strings.Index(low, ext); i >= 0 {
			cut := i + len(ext)
			if cut == len(s) || s[cut] == ' ' || s[cut] == '\t' {
				return strings.TrimSpace(s[:cut]), strings.TrimSpace(s[cut:])
			}
		}
	}
	return splitWindowsImagePath(s)
}

func extractSystem32DriverBase(rawExe string) (string, bool) {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(rawExe), `\`, "/"))
	switch {
	case strings.HasPrefix(norm, "/??/"):
		norm = norm[4:]
	case strings.HasPrefix(norm, "//?/"):
		norm = norm[4:]
	}
	for _, prefix := range []string{
		"system32/drivers/",
		"/systemroot/system32/drivers/",
		"%systemroot%/system32/drivers/",
		"%windir%/system32/drivers/",
	} {
		if strings.HasPrefix(norm, prefix) {
			rest := norm[len(prefix):]
			if rest != "" && !strings.Contains(rest, "/") && strings.HasSuffix(rest, ".sys") {
				return rest, true
			}
			return "", false
		}
	}
	rest := norm
	if len(rest) >= 3 && rest[0] >= 'a' && rest[0] <= 'z' && rest[1] == ':' && rest[2] == '/' {
		rest = rest[3:]
	} else {
		rest = strings.TrimPrefix(rest, "/")
	}
	if strings.HasPrefix(rest, "windows/system32/drivers/") {
		base := rest[len("windows/system32/drivers/"):]
		if base != "" && !strings.Contains(base, "/") && strings.HasSuffix(base, ".sys") {
			return base, true
		}
	}
	return "", false
}

func isSafeDriverIdent(name string) bool {
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

func serviceNameMatchesHypervisorFamily(svc, family, driverStem string) bool {
	if svc == driverStem || strings.HasPrefix(svc, driverStem) {
		return true
	}
	switch family {
	case "vmware":
		return strings.Contains(svc, "vmware") || strings.HasPrefix(svc, "vm") || svc == "vsock" || svc == "pvscsi"
	case "vbox":
		return strings.HasPrefix(svc, "vbox") || strings.Contains(svc, "virtualbox")
	case "virtio":
		return strings.HasPrefix(svc, "vio") || strings.Contains(svc, "virtio") || svc == "netkvm" || svc == "balloon" || strings.Contains(svc, "redhat")
	case "hyperv":
		return strings.HasPrefix(svc, "hv") || strings.HasPrefix(svc, "vmbus") || strings.Contains(svc, "hyper-v") || svc == "storvsc" || svc == "netvsc"
	}
	return false
}

var perUserSessionServiceNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{1,40}_[0-9a-fA-F]{4,8}$`)

// isRoutinePerUserSessionService identifies Windows per-user session service
// clones (e.g. CDPUserSvc_127e03, OneSyncSvc_162cd05, WpnUserService_127e03)
// whose ImagePath is strictly standard svchost.exe with -k service group flags
// and no shell chaining or traversal.
func isRoutinePerUserSessionService(e model.Event) bool {
	if !strings.EqualFold(e.Extra["registry_persistence_type"], "service_image_path") {
		return false
	}
	svcName := extractServiceNameFromRegistry(e)
	if !perUserSessionServiceNameRe.MatchString(svcName) {
		return false
	}
	valData := strings.TrimSpace(firstNonEmptyStr(e.Extra["value_data"], e.Extra["registry_value_data"], e.FilePath))
	if valData == "" || strings.ContainsAny(valData, ";&|`<>^\r\n") || strings.Contains(valData, "..") {
		return false
	}
	exe, args := splitWindowsImagePath(valData)
	return isStandardWindowsSvchostPath(exe) && isRoutineSvchostArgs(args)
}

func extractServiceNameFromRegistry(e model.Event) string {
	if s := strings.TrimSpace(e.Extra["service_name"]); s != "" {
		return s
	}
	reg := strings.ReplaceAll(strings.TrimSpace(e.RegistryPath), "/", `\`)
	lower := strings.ToLower(reg)
	const marker = `\services\`
	idx := strings.Index(lower, marker)
	if idx < 0 {
		return ""
	}
	rest := reg[idx+len(marker):]
	if slash := strings.IndexByte(rest, '\\'); slash >= 0 {
		return rest[:slash]
	}
	return rest
}

// isStockDefenderServiceImagePath allowlists stock Microsoft Defender service
// ImagePaths (WinDefend and MDCoreSvc) strictly pointing to verified Defender
// Platform binaries under \ProgramData\Microsoft\Windows Defender\Platform\.
func isStockDefenderServiceImagePath(e model.Event) bool {
	if !strings.EqualFold(e.Extra["registry_persistence_type"], "service_image_path") {
		return false
	}
	svc := strings.ToLower(strings.TrimSpace(extractServiceNameFromRegistry(e)))
	if svc != "windefend" && svc != "mdcoresvc" {
		return false
	}
	valData := strings.TrimSpace(firstNonEmptyStr(e.FilePath, e.Extra["registry_value_data"], e.Extra["value_data"]))
	return isVerifiedDefenderPlatformServiceInstall(valData)
}

var forensicAcquisitionDriverRe = regexp.MustCompile(`(?i)(?:magnetramcapture|winpmem|\bpmem(?:_?(?:x64|x86|64|32|drv|driver))?(?:\.sys|\.exe)?\b|\bdumpit(?:\.sys|\.exe)?\b|\bftk(?:imager|driver|_?imager|[\s_-]|\b))`)

// isForensicAcquisitionDriver detects known DFIR memory/disk forensic
// acquisition drivers and services (MagnetRAMCapture Driver, WinPmem, pmem,
// DumpIt, FTK) while rejecting shell chaining or script-interpreter invocations.
func isForensicAcquisitionDriver(serviceName, imagePath, processName string) bool {
	if strings.ContainsAny(imagePath, ";&|`<>^\r\n") || strings.Contains(imagePath, "..") {
		return false
	}
	if procclass.IsPowerShell(processName) || procclass.IsScriptHost(processName) {
		return false
	}
	if len(indicatorsIn(imagePath)) > 0 {
		return false
	}
	return forensicAcquisitionDriverRe.MatchString(serviceName) || forensicAcquisitionDriverRe.MatchString(imagePath)
}
