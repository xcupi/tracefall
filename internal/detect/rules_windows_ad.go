package detect

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

func windowsADRules() []Rule {
	return []Rule{
		offensiveToolExecutionRule{},
		firewallSuspiciousRule{},
		ntdsVSSCredentialDumpRule{},
	}
}

// ---------- Rule 1: offensive-tool-execution ----------

type offensiveToolExecutionRule struct{}

func (offensiveToolExecutionRule) ID() string { return "offensive-tool-execution" }

func (offensiveToolExecutionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventPrefetchExecution,
		model.EventProcessCreate,
		model.EventShimcacheEntry,
		model.EventAmcacheApplication,
		model.EventUserAssistActivity,
		model.EventBAMActivity,
		model.EventDAMActivity,
	}}
}

type offensiveExecToolSpec struct {
	name            string
	category        string
	techniques      []string
	requireLSASSCmd bool
}

var offensiveExecToolSpecs = []offensiveExecToolSpec{
	{name: "mimikatz", category: "credential-dumping tool", techniques: []string{"T1003"}},
	{name: "rubeus", category: "Kerberos credential-abuse tool", techniques: []string{"T1558.003", "T1003"}},
	{name: "safetykatz", category: "credential-dumping tool", techniques: []string{"T1003"}},
	{name: "nanodump", category: "LSASS memory-dumping tool", techniques: []string{"T1003"}},
	{name: "lazagne", category: "credential-recovery tool", techniques: []string{"T1003"}},
	{name: "sharphound", category: "Active Directory reconnaissance collector", techniques: []string{"T1087.002"}},
	{name: "bloodhound", category: "Active Directory attack-path analysis tool", techniques: []string{"T1087.002"}},
	{name: "seatbelt", category: "host security situational-awareness tool", techniques: []string{"T1087.002"}},
	{name: "certify", category: "AD CS enumeration and abuse tool", techniques: []string{"T1003", "T1087.002"}},
	{name: "whisker", category: "Shadow Credentials abuse tool", techniques: []string{"T1003"}},
	{name: "kerbrute", category: "Kerberos account-enumeration and brute-force tool", techniques: []string{"T1087.002", "T1558.003"}},
	{name: "inveigh", category: "Windows spoofing and credential-capture tool", techniques: []string{"T1003"}},
	{name: "adpeas", category: "Active Directory reconnaissance script", techniques: []string{"T1087.002"}},
	{name: "winpeas", category: "Windows privilege-escalation reconnaissance tool", techniques: []string{"T1087.002"}},
	{name: "powerview", category: "Active Directory reconnaissance script", techniques: []string{"T1087.002"}},
	{name: "meterpreter", category: "post-exploitation implant", techniques: []string{"T1003"}},
	{name: "cobaltstrike", category: "command-and-control framework", techniques: []string{"T1003"}},
	{name: "psexesvc", category: "remote service execution binary", techniques: []string{"T1003"}},
	{name: "chisel", category: "tunneling utility", techniques: []string{"T1003"}},
	{name: "ligolo", category: "tunneling utility", techniques: []string{"T1003"}},
	{name: "procdump", category: "process memory-dump utility targeting LSASS", techniques: []string{"T1003"}, requireLSASSCmd: true},
}

var offensiveExecDocExts = map[string]bool{
	".txt": true, ".pdf": true, ".md": true, ".log": true,
	".doc": true, ".docx": true, ".csv": true, ".json": true,
	".xml": true, ".html": true, ".htm": true, ".png": true,
	".jpg": true, ".jpeg": true, ".evtx": true, ".yml": true, ".yaml": true,
}

var offensiveExecSuffixes = map[string]bool{
	"32": true, "64": true, "32s": true, "64s": true, "64a": true,
	"x64": true, "x86": true, "amd64": true, "arm64": true,
	"any": true, "net4": true, "net40": true, "net45": true, "net35": true,
	"v1": true, "v2": true, "v3": true, "v4": true, "v5": true,
	"ng": true, "ng64": true, "ng32": true, "bin": true,
}

func isExecutionArtifactEvent(eventType string) bool {
	switch eventType {
	case model.EventProcessCreate, model.EventPrefetchExecution,
		model.EventUserAssistActivity, model.EventBAMActivity, model.EventDAMActivity:
		return true
	default:
		return false
	}
}

func winPathBase(p string) string {
	s := strings.TrimSpace(p)
	s = strings.Trim(s, `"'`)
	if s == "" {
		return ""
	}
	if idx := strings.LastIndexAny(s, `\/`); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.TrimSpace(s)
}

func stripPrefetchHash(name string) string {
	lower := strings.ToLower(name)
	if !strings.HasSuffix(lower, ".pf") {
		return name
	}
	stem := name[:len(name)-3]
	if idx := strings.LastIndex(stem, "-"); idx > 0 && len(stem)-idx-1 == 8 {
		hexPart := stem[idx+1:]
		allHex := true
		for _, r := range hexPart {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				allHex = false
				break
			}
		}
		if allHex {
			return stem[:idx]
		}
	}
	return stem
}

func matchOffensiveExecBase(raw string, cmdLine string) (offensiveExecToolSpec, bool) {
	base := winPathBase(raw)
	if base == "" {
		return offensiveExecToolSpec{}, false
	}
	base = stripPrefetchHash(base)
	lower := strings.ToLower(base)

	// Reject obvious non-executable documentation or log files.
	if dot := strings.LastIndex(lower, "."); dot > 0 {
		if offensiveExecDocExts[lower[dot:]] {
			return offensiveExecToolSpec{}, false
		}
	}

	// Strip executable/script extensions.
	stem := lower
	for _, ext := range []string{".exe", ".com", ".bat", ".ps1", ".cmd", ".dll", ".msi"} {
		if strings.HasSuffix(stem, ext) {
			stem = strings.TrimSuffix(stem, ext)
			break
		}
	}
	if stem == "" {
		return offensiveExecToolSpec{}, false
	}

	cmdLower := strings.ToLower(cmdLine)
	for _, spec := range offensiveExecToolSpecs {
		if !matchesToolStem(stem, spec.name) {
			continue
		}
		if spec.requireLSASSCmd && !strings.Contains(cmdLower, "lsass") {
			continue
		}
		return spec, true
	}
	return offensiveExecToolSpec{}, false
}

func matchesToolStem(stem, tool string) bool {
	if stem == tool {
		return true
	}
	if !strings.HasPrefix(stem, tool) {
		return false
	}
	rest := stem[len(tool):]
	if rest == "" {
		return true
	}
	switch rest[0] {
	case '-', '_', '.', ' ':
		return true
	}
	// Accept compact architecture/version suffixes like procdump64, winpeasx64,
	// or winpeasx64_ofs.
	token := rest
	if sep := strings.IndexAny(rest, "-_. "); sep > 0 {
		token = rest[:sep]
	}
	return offensiveExecSuffixes[token]
}

func matchOffensiveExecEvent(e model.Event) (offensiveExecToolSpec, string, bool) {
	candidates := []string{
		e.ProcessName,
		e.ProcessPath,
		e.FilePath,
		e.Extra["executable"],
		e.Extra["file_name"],
		e.Extra["target"],
	}
	for _, c := range candidates {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if spec, ok := matchOffensiveExecBase(c, e.CommandLine); ok {
			displayPath := firstNonEmptyStr(e.ProcessPath, e.FilePath, e.Extra["target"], e.ProcessName, c)
			return spec, displayPath, true
		}
	}
	return offensiveExecToolSpec{}, "", false
}

type offensiveExecGroup struct {
	caseID      string
	host        string
	spec        offensiveExecToolSpec
	events      []model.Event
	paths       map[string]bool
	sources     map[string]bool
	maxRunCount int
	hasExec     bool
}

func (r offensiveToolExecutionRule) Evaluate(events []model.Event) []model.Finding {
	groups := map[string]*offensiveExecGroup{}
	var order []string

	allowed := map[string]bool{
		model.EventPrefetchExecution:  true,
		model.EventProcessCreate:      true,
		model.EventShimcacheEntry:     true,
		model.EventAmcacheApplication: true,
		model.EventUserAssistActivity: true,
		model.EventBAMActivity:        true,
		model.EventDAMActivity:        true,
	}

	for _, e := range events {
		if !allowed[e.EventType] {
			continue
		}
		spec, displayPath, ok := matchOffensiveExecEvent(e)
		if !ok {
			continue
		}
		normHost := strings.ToUpper(strings.TrimSpace(e.Host))
		key := strings.Join([]string{e.CaseID, normHost, spec.name}, "\x00")
		g := groups[key]
		if g == nil {
			g = &offensiveExecGroup{
				caseID:  e.CaseID,
				host:    strings.TrimSpace(e.Host),
				spec:    spec,
				paths:   map[string]bool{},
				sources: map[string]bool{},
			}
			groups[key] = g
			order = append(order, key)
		}
		if g.host == "" && strings.TrimSpace(e.Host) != "" {
			g.host = strings.TrimSpace(e.Host)
		}
		g.events = append(g.events, e)
		if displayPath != "" {
			g.paths[truncate(cmdsem.Redact(displayPath), 220)] = true
		}
		g.sources[e.EventType] = true
		if isExecutionArtifactEvent(e.EventType) {
			g.hasExec = true
		}
		if rc, err := strconv.Atoi(strings.TrimSpace(e.Extra["run_count"])); err == nil && rc > g.maxRunCount {
			g.maxRunCount = rc
		}
	}

	sort.Strings(order)
	var out []model.Finding
	for _, key := range order {
		g := groups[key]
		sortEventsChrono(g.events)

		paths := sortedKeys(g.paths)
		if len(paths) > 5 {
			paths = paths[:5]
		}
		sources := sortedKeys(g.sources)

		conf := model.ConfidenceMedium
		verb := "presence/evidence"
		if g.hasExec {
			conf = model.ConfidenceHigh
			verb = "execution"
		}

		runDetail := fmt.Sprintf("%d event(s)", len(g.events))
		if g.maxRunCount > 0 {
			runDetail += fmt.Sprintf(" (Prefetch recorded run count: %d)", g.maxRunCount)
		}

		title := fmt.Sprintf("Offensive tool %s observed: %s on %s", verb, g.spec.name, orDash(g.host))
		desc := fmt.Sprintf(
			"Forensic artifacts on host %s recorded %s of known offensive %s %q across %s from %s (%s to %s). "+
				"Observed path(s): %s. "+
				"While authorized red-team exercises or administrative troubleshooting can execute dual-use utilities, "+
				"execution of known credential-theft or AD attack tooling warrants immediate investigation and corroboration with surrounding authentication and file activity.",
			orDash(g.host), verb, g.spec.category, g.spec.name, runDetail,
			strings.Join(sources, ", "),
			fmtTime(g.events[0].Timestamp), fmtTime(g.events[len(g.events)-1].Timestamp),
			strings.Join(paths, "; "))

		out = append(out, newFinding(g.caseID, r.ID(), title, model.SeverityHigh, conf, desc, g.spec.techniques, capEvents(g.events)))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 2: firewall-suspicious-rule ----------

type firewallSuspiciousRule struct{}

func (firewallSuspiciousRule) ID() string { return "firewall-suspicious-rule" }

func (firewallSuspiciousRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventFirewallChange}}
}

var firewallOffensiveKeywords = []string{
	"metasploit", "meterpreter", "cobalt", "beacon",
	"bypass", "reverse shell", "backdoor", "netcat", "ncat",
	"chisel", "ligolo", "sliver",
}

var firewallC2Ports = map[string]bool{
	"4444":  true,
	"4445":  true,
	"5555":  true,
	"1337":  true,
	"31337": true,
	"6666":  true,
	"9001":  true,
	"9999":  true,
}

var firewallStagingDirs = []string{
	`\users\`,
	`\temp\`,
	`\programdata\`,
	`\perflogs\`,
	`\public\`,
}

var firewallBenignAppVendors = []string{
	"microsoft", "google", "mozilla", "edge", "teams",
	"onedrive", "zoom", "discord", "slack", "vscode",
	"visual studio code", "brave", "firefox", "chrome",
	"dropbox", "webex",
}

func isFirewallBlockAction(action string) bool {
	a := strings.ToLower(strings.TrimSpace(action))
	return a == "block" || a == "2"
}

func isFirewallRuleDisabled(enabled string) bool {
	v := strings.ToLower(strings.TrimSpace(enabled))
	return v == "false" || v == "0" || v == "no"
}

func matchFirewallOffensiveName(ruleName string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(ruleName))
	if lower == "" {
		return "", false
	}
	for _, kw := range firewallOffensiveKeywords {
		if strings.Contains(lower, kw) {
			return kw, true
		}
	}
	// Match "c2" only on clean word boundaries so strings like "ec2" or hex GUIDs do not match.
	if hasBoundedToken(lower, "c2") {
		return "c2", true
	}
	return "", false
}

func hasBoundedToken(s, token string) bool {
	if token == "" || len(s) < len(token) {
		return false
	}
	start := 0
	for {
		idx := strings.Index(s[start:], token)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := abs == 0 || !isAlphaNum(rune(s[abs-1]))
		rightPos := abs + len(token)
		rightOK := rightPos >= len(s) || !isAlphaNum(rune(s[rightPos]))
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func isAlphaNum(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func matchFirewallC2Port(portsRaw ...string) (string, bool) {
	for _, raw := range portsRaw {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		fields := strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t'
		})
		for _, f := range fields {
			if firewallC2Ports[f] {
				return f, true
			}
		}
	}
	return "", false
}

func isSuspiciousFirewallAppPath(appPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(appPath), "/", `\`))
	if norm == "" {
		return false
	}
	inStaging := false
	for _, dir := range firewallStagingDirs {
		if strings.Contains(norm, dir) {
			inStaging = true
			break
		}
	}
	if !inStaging {
		return false
	}
	for _, vendor := range firewallBenignAppVendors {
		if strings.Contains(norm, vendor) {
			return false
		}
	}
	return true
}

type firewallRuleGroup struct {
	caseID     string
	host       string
	ruleID     string
	ruleName   string
	severity   string
	confidence string
	reasons    map[string]bool
	events     []model.Event
}

func (r firewallSuspiciousRule) Evaluate(events []model.Event) []model.Finding {
	sevRank := map[string]int{model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3}
	confRank := map[string]int{model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3}

	groups := map[string]*firewallRuleGroup{}
	var order []string

	for _, e := range byType(events, model.EventFirewallChange) {
		action := strings.ToLower(strings.TrimSpace(e.Extra["action"]))
		ruleID := strings.TrimSpace(e.Extra["rule_id"])
		ruleName := strings.TrimSpace(e.Extra["rule_name"])
		appPath := strings.TrimSpace(firstNonEmptyStr(e.Extra["application_path"], e.FilePath))

		var sev, conf, reason, groupRuleKey string
		switch {
		case action == "firewall_all_rules_deleted" || e.EventID == 2033:
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
			reason = "all Windows Firewall rules deleted (Event 2033)"
			groupRuleKey = "all_rules_deleted"

		case e.EventID == 2004 || e.EventID == 2005 || action == "firewall_rule_added" || action == "firewall_rule_modified":
			if isFirewallRuleDisabled(e.Extra["enabled"]) {
				continue
			}
			var matchedReasons []string
			if kw, ok := matchFirewallOffensiveName(ruleName); ok {
				sev, conf = model.SeverityHigh, model.ConfidenceHigh
				matchedReasons = append(matchedReasons, fmt.Sprintf("offensive/bypass rule name keyword %q", kw))
			}
			if !isFirewallBlockAction(e.Extra["firewall_action"]) {
				if port, ok := matchFirewallC2Port(e.Extra["local_ports"], e.Extra["remote_ports"]); ok {
					if sevRank[model.SeverityHigh] > sevRank[sev] {
						sev = model.SeverityHigh
					}
					if conf == "" {
						conf = model.ConfidenceMedium
					}
					matchedReasons = append(matchedReasons, fmt.Sprintf("classic C2/implant port %s allowed", port))
				}
				if isSuspiciousFirewallAppPath(appPath) {
					if sev == "" {
						sev, conf = model.SeverityMedium, model.ConfidenceMedium
					}
					matchedReasons = append(matchedReasons, fmt.Sprintf("user-writable application path %q allowed", truncate(cmdsem.Redact(appPath), 180)))
				}
			}
			if len(matchedReasons) == 0 {
				continue
			}
			reason = strings.Join(matchedReasons, "; ")
			groupRuleKey = strings.ToLower(firstNonEmptyStr(ruleID, ruleName, appPath))

		default:
			continue
		}

		normHost := strings.ToUpper(strings.TrimSpace(e.Host))
		key := strings.Join([]string{e.CaseID, normHost, groupRuleKey}, "\x00")
		g := groups[key]
		if g == nil {
			g = &firewallRuleGroup{
				caseID:   e.CaseID,
				host:     strings.TrimSpace(e.Host),
				ruleID:   ruleID,
				ruleName: ruleName,
				reasons:  map[string]bool{},
			}
			groups[key] = g
			order = append(order, key)
		}
		if g.host == "" && strings.TrimSpace(e.Host) != "" {
			g.host = strings.TrimSpace(e.Host)
		}
		if g.ruleName == "" && ruleName != "" {
			g.ruleName = ruleName
		}
		if g.ruleID == "" && ruleID != "" {
			g.ruleID = ruleID
		}
		if sevRank[sev] > sevRank[g.severity] {
			g.severity = sev
		}
		if confRank[conf] > confRank[g.confidence] {
			g.confidence = conf
		}
		g.reasons[reason] = true
		g.events = append(g.events, e)
	}

	sort.Strings(order)
	var out []model.Finding
	for _, key := range order {
		g := groups[key]
		sortEventsChrono(g.events)
		reasons := sortedKeys(g.reasons)

		label := truncate(cmdsem.Redact(firstNonEmptyStr(g.ruleName, g.ruleID, "all rules deleted")), 120)
		title := fmt.Sprintf("Suspicious Windows Firewall rule change (%s) on %s", label, orDash(g.host))
		desc := fmt.Sprintf(
			"Windows Firewall Operational logs on host %s recorded %d suspicious firewall configuration change(s) for rule %q (%s to %s): %s. "+
				"Firewall rule tampering or allowing binaries in user-writable staging directories is commonly used to permit inbound remote access or C2 callbacks, "+
				"though administrators and custom software installers can also modify firewall rules. Corroborate with process execution and network telemetry.",
			orDash(g.host), len(g.events), label,
			fmtTime(g.events[0].Timestamp), fmtTime(g.events[len(g.events)-1].Timestamp),
			strings.Join(reasons, "; "))

		out = append(out, newFinding(g.caseID, r.ID(), title, g.severity, g.confidence, desc, []string{"T1562.004"}, capEvents(g.events)))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 3: ntds-vss-credential-dump ----------

type ntdsVSSCredentialDumpRule struct{}

func (ntdsVSSCredentialDumpRule) ID() string { return "ntds-vss-credential-dump" }

func (ntdsVSSCredentialDumpRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventFilesystemCreated,
		model.EventFilesystemModified,
		model.EventFileCreate,
		model.EventServiceMessage,
		model.EventAccountChange,
	}}
}

const minRegistryHiveSizeBytes = 16384

var hiveStagingDirs = []string{
	`\users\`,
	`\temp\`,
	`\windows\temp\`,
	`\programdata\`,
	`\perflogs\`,
	`\public\`,
}

var hiveLegitExcludedDirs = []string{
	`\windows\system32\config\`,
	`\windows\winsxs\`,
	`\windows\repair\`,
	`\windows\system32\regback\`,
}

func normalizeWinPath(p string) string {
	s := strings.TrimSpace(p)
	s = strings.Trim(s, `"'`)
	s = strings.ReplaceAll(s, "/", `\`)
	return s
}

func winDirOf(normPath string) string {
	idx := strings.LastIndex(normPath, `\`)
	if idx <= 0 {
		return ""
	}
	return strings.ToLower(normPath[:idx])
}

func isSuspiciousNTDSCopyPath(normPath string) bool {
	lower := strings.ToLower(normPath)
	base := strings.ToLower(winPathBase(lower))
	if base != "ntds.dit" {
		return false
	}
	if strings.Contains(lower, `\windows\ntds\`) || strings.Contains(lower, `\windows\winsxs\`) {
		return false
	}
	// Exact Windows OS template file at \Windows\System32\ntds.dit or C:\Windows\System32\ntds.dit.
	if lower == `\windows\system32\ntds.dit` ||
		(len(lower) == len(`c:\windows\system32\ntds.dit`) && lower[1] == ':' && strings.HasSuffix(lower, `:\windows\system32\ntds.dit`)) {
		return false
	}
	return true
}

func isSuspiciousHiveCopyPath(normPath string) (string, bool) {
	lower := strings.ToLower(normPath)
	base := strings.ToLower(winPathBase(lower))
	switch base {
	case "system", "sam", "security":
	default:
		return "", false
	}
	for _, ex := range hiveLegitExcludedDirs {
		if strings.Contains(lower, ex) {
			return "", false
		}
	}
	for _, dir := range hiveStagingDirs {
		if strings.Contains(lower, dir) {
			return strings.ToUpper(base), true
		}
	}
	return "", false
}

type credFileGroup struct {
	caseID   string
	host     string
	filePath string
	kind     string // "ntds" or hive name ("SYSTEM", "SAM", "SECURITY")
	events   []model.Event
}

type vssHostGroup struct {
	caseID         string
	host           string
	shadowMounts   []model.Event
	vssStarts      []model.Event
	vssGroupEnums  []model.Event
	shadowDevices  map[string]bool
	volumeGUIDs    map[string]bool
	vssPIDs        map[string]bool
	vssStartTimes  []string
	hasShadowMount bool
}

func (r ntdsVSSCredentialDumpRule) Evaluate(events []model.Event) []model.Finding {
	ntdsGroups := map[string]*credFileGroup{}
	ntdsDirs := map[string]bool{} // caseID + "\x00" + parentDir
	hiveCandidates := []model.Event{}
	vssByHost := map[string]*vssHostGroup{}

	getVSS := func(caseID, host string) *vssHostGroup {
		normHost := strings.ToUpper(strings.TrimSpace(host))
		key := caseID + "\x00" + normHost
		g := vssByHost[key]
		if g == nil {
			g = &vssHostGroup{
				caseID:        caseID,
				host:          strings.TrimSpace(host),
				shadowDevices: map[string]bool{},
				volumeGUIDs:   map[string]bool{},
				vssPIDs:       map[string]bool{},
			}
			vssByHost[key] = g
		}
		if g.host == "" && strings.TrimSpace(host) != "" {
			g.host = strings.TrimSpace(host)
		}
		return g
	}

	// Pass 1: collect suspicious ntds.dit copies, candidate hive copies, and VSS/NTFS telemetry.
	for _, e := range events {
		switch e.EventType {
		case model.EventFilesystemCreated, model.EventFilesystemModified, model.EventFileCreate:
			if strings.EqualFold(e.Extra["record_type"], "directory") {
				continue
			}
			normPath := normalizeWinPath(e.FilePath)
			if normPath == "" {
				continue
			}
			if isSuspiciousNTDSCopyPath(normPath) {
				normHost := strings.ToUpper(strings.TrimSpace(e.Host))
				key := strings.Join([]string{e.CaseID, normHost, strings.ToLower(normPath)}, "\x00")
				g := ntdsGroups[key]
				if g == nil {
					g = &credFileGroup{caseID: e.CaseID, host: strings.TrimSpace(e.Host), filePath: normPath, kind: "ntds"}
					ntdsGroups[key] = g
				}
				g.events = append(g.events, e)
				if dir := winDirOf(normPath); dir != "" {
					ntdsDirs[e.CaseID+"\x00"+dir] = true
				}
			} else if _, ok := isSuspiciousHiveCopyPath(normPath); ok {
				hiveCandidates = append(hiveCandidates, e)
			}

		case model.EventServiceMessage:
			dev := strings.TrimSpace(e.Extra["device_name"])
			isShadow := e.Extra["is_shadow_copy"] == "true" ||
				e.Extra["category"] == "ntfs_shadow_copy_mount" ||
				strings.Contains(strings.ToLower(dev), "harddiskvolumeshadowcopy")
			if isShadow {
				g := getVSS(e.CaseID, e.Host)
				g.shadowMounts = append(g.shadowMounts, e)
				g.hasShadowMount = true
				if dev != "" {
					g.shadowDevices[dev] = true
				}
				if guid := strings.TrimSpace(e.Extra["volume_guid"]); guid != "" {
					g.volumeGUIDs[guid] = true
				}
				continue
			}
			svc := strings.ToLower(strings.TrimSpace(e.Extra["service_name"]))
			state := strings.ToLower(strings.TrimSpace(e.Extra["service_state"]))
			if (svc == "volume shadow copy" || svc == "vss") && state == "running" {
				g := getVSS(e.CaseID, e.Host)
				g.vssStarts = append(g.vssStarts, e)
				if !e.Timestamp.IsZero() {
					g.vssStartTimes = append(g.vssStartTimes, fmtTime(e.Timestamp))
				}
			}

		case model.EventAccountChange:
			if e.Extra["action"] != "local_group_enumerated" {
				continue
			}
			proc := strings.ToLower(winPathBase(firstNonEmptyStr(e.ProcessName, e.ProcessPath, e.Extra["caller_process_name"])))
			if proc != "vssvc.exe" {
				continue
			}
			grp := strings.ToLower(strings.TrimSpace(e.Extra["object_name"]))
			if grp != "administrators" && grp != "backup operators" {
				continue
			}
			g := getVSS(e.CaseID, e.Host)
			g.vssGroupEnums = append(g.vssGroupEnums, e)
			if pid := strings.TrimSpace(e.Extra["caller_process_id"]); pid != "" {
				g.vssPIDs[pid] = true
			}
		}
	}

	// Pass 2: filter hive candidates using minimum hive size or co-location with ntds.dit.
	hiveGroups := map[string]*credFileGroup{}
	for _, e := range hiveCandidates {
		normPath := normalizeWinPath(e.FilePath)
		hiveName, ok := isSuspiciousHiveCopyPath(normPath)
		if !ok {
			continue
		}
		coLocated := false
		if dir := winDirOf(normPath); dir != "" {
			coLocated = ntdsDirs[e.CaseID+"\x00"+dir]
		}
		if rawSize := strings.TrimSpace(e.Extra["file_size_bytes"]); rawSize != "" {
			if sz, err := strconv.ParseInt(rawSize, 10, 64); err == nil && sz < minRegistryHiveSizeBytes && !coLocated {
				continue
			}
		}
		normHost := strings.ToUpper(strings.TrimSpace(e.Host))
		key := strings.Join([]string{e.CaseID, normHost, strings.ToLower(normPath)}, "\x00")
		g := hiveGroups[key]
		if g == nil {
			g = &credFileGroup{caseID: e.CaseID, host: strings.TrimSpace(e.Host), filePath: normPath, kind: hiveName}
			hiveGroups[key] = g
		}
		g.events = append(g.events, e)
	}

	// Track which (caseID, host) pairs have credential dump copies (empty host on MFT
	// matches any host within the same case).
	hasCredCopy := func(caseID, host string) (hasNTDS, hasHive bool) {
		for _, g := range ntdsGroups {
			if g.caseID == caseID && (g.host == "" || host == "" || strings.EqualFold(g.host, host)) {
				hasNTDS = true
				break
			}
		}
		for _, g := range hiveGroups {
			if g.caseID == caseID && (g.host == "" || host == "" || strings.EqualFold(g.host, host)) {
				hasHive = true
				break
			}
		}
		return hasNTDS, hasHive
	}

	var out []model.Finding

	// Emit deduplicated HIGH findings for suspicious ntds.dit copies.
	ntdsKeys := make([]string, 0, len(ntdsGroups))
	for k := range ntdsGroups {
		ntdsKeys = append(ntdsKeys, k)
	}
	sort.Strings(ntdsKeys)
	for _, k := range ntdsKeys {
		g := ntdsGroups[k]
		sortEventsChrono(g.events)
		safePath := truncate(cmdsem.Redact(g.filePath), 240)
		title := fmt.Sprintf("Suspicious NTDS.dit copy outside OS directory: %s", safePath)
		desc := fmt.Sprintf(
			"Filesystem telemetry observed an Active Directory database file (ntds.dit) at non-standard path %q on host %s (%d timestamp event(s), %s to %s). "+
				"Legitimate NTDS databases reside under \\Windows\\NTDS\\ (or the OS template at \\Windows\\System32\\ntds.dit); "+
				"a copy in a user or staging directory is a high-signal indicator of offline Active Directory credential extraction (ntdsutil IFM, vssadmin, or shadow-copy extraction).",
			safePath, orDash(g.host), len(g.events),
			fmtTime(g.events[0].Timestamp), fmtTime(g.events[len(g.events)-1].Timestamp))
		out = append(out, newFinding(g.caseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1003.003"}, capEvents(g.events)))
	}

	// Emit deduplicated HIGH findings for suspicious SYSTEM/SAM/SECURITY hive copies.
	hiveKeys := make([]string, 0, len(hiveGroups))
	for k := range hiveGroups {
		hiveKeys = append(hiveKeys, k)
	}
	sort.Strings(hiveKeys)
	for _, k := range hiveKeys {
		g := hiveGroups[k]
		sortEventsChrono(g.events)
		safePath := truncate(cmdsem.Redact(g.filePath), 240)
		title := fmt.Sprintf("Suspicious %s registry hive copy in staging directory: %s", g.kind, safePath)
		desc := fmt.Sprintf(
			"Filesystem telemetry observed a file matching registry hive %s at user/staging path %q on host %s (%d timestamp event(s), %s to %s). "+
				"Copying SYSTEM, SAM, or SECURITY hives outside \\Windows\\System32\\config\\ is commonly performed to extract local password hashes or decrypt an extracted NTDS.dit database. "+
				"Corroborate with Volume Shadow Copy activity, reg save commands, and co-located NTDS.dit copies.",
			g.kind, safePath, orDash(g.host), len(g.events),
			fmtTime(g.events[0].Timestamp), fmtTime(g.events[len(g.events)-1].Timestamp))
		out = append(out, newFinding(g.caseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1003.002", "T1003.003"}, capEvents(g.events)))
	}

	// Emit VSS / shadow copy mount findings, escalating to HIGH when credential copies exist.
	vssKeys := make([]string, 0, len(vssByHost))
	for k := range vssByHost {
		vssKeys = append(vssKeys, k)
	}
	sort.Strings(vssKeys)
	for _, k := range vssKeys {
		g := vssByHost[k]
		if !g.hasShadowMount && !(len(g.vssGroupEnums) > 0 && len(g.vssStarts) > 0) {
			continue
		}
		var combined []model.Event
		combined = append(combined, g.shadowMounts...)
		combined = append(combined, g.vssStarts...)
		combined = append(combined, g.vssGroupEnums...)
		sortEventsChrono(combined)

		hasNTDS, hasHive := hasCredCopy(g.caseID, g.host)
		sev, conf := model.SeverityMedium, model.ConfidenceMedium
		techs := []string{"T1003.003"}
		if hasNTDS || hasHive {
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
			if hasHive {
				techs = []string{"T1003.003", "T1003.002"}
			}
		}

		var details []string
		if devs := sortedKeys(g.shadowDevices); len(devs) > 0 {
			details = append(details, "shadow volume(s): "+strings.Join(devs, ", "))
		}
		if guids := sortedKeys(g.volumeGUIDs); len(guids) > 0 {
			details = append(details, "volume GUID(s): "+strings.Join(guids, ", "))
		}
		if pids := sortedKeys(g.vssPIDs); len(pids) > 0 {
			details = append(details, "VSSVC.exe PID(s): "+strings.Join(pids, ", "))
		}
		if len(g.vssStartTimes) > 0 {
			sort.Strings(g.vssStartTimes)
			details = append(details, "VSS service start(s): "+strings.Join(g.vssStartTimes, ", "))
		}
		detailText := "shadow copy telemetry observed"
		if len(details) > 0 {
			detailText = strings.Join(details, "; ")
		}

		title := fmt.Sprintf("Volume Shadow Copy activity and shadow volume mount observed on %s", orDash(g.host))
		desc := fmt.Sprintf(
			"Volume Shadow Copy activity was recorded on host %s between %s and %s (%s). "+
				"Volume Shadow Copies are legitimately used by backup software, but attackers frequently mount shadow volumes to extract locked Active Directory (ntds.dit) and registry hive (SYSTEM/SAM/SECURITY) files.",
			orDash(g.host), fmtTime(combined[0].Timestamp), fmtTime(combined[len(combined)-1].Timestamp), detailText)
		if hasNTDS || hasHive {
			desc += " Escalated to high because suspicious ntds.dit or registry hive copies were also observed in this case."
		}

		out = append(out, newFinding(g.caseID, r.ID(), title, sev, conf, desc, techs, capEvents(combined)))
	}

	sortExtFindings(out)
	return out
}

func sortEventsChrono(evs []model.Event) {
	sort.Slice(evs, func(i, j int) bool {
		if !evs[i].Timestamp.Equal(evs[j].Timestamp) {
			if evs[i].Timestamp.IsZero() {
				return false
			}
			if evs[j].Timestamp.IsZero() {
				return true
			}
			return evs[i].Timestamp.Before(evs[j].Timestamp)
		}
		return evs[i].ID < evs[j].ID
	})
}

func init() {
	ruleDocs["offensive-tool-execution"] = RuleDoc{
		Title:          "Known offensive security or credential-theft tool execution observed",
		Detects:        "Execution or presence artifacts (ProcessCreate, Prefetch, Shimcache, Amcache, UserAssist, BAM/DAM) whose executable basename matches well-known offensive or Active Directory attack utilities (such as Rubeus, Mimikatz, SharpHound, BloodHound, Certify, Seatbelt, Whisker, Nanodump, Chisel, Ligolo, Kerbrute, Inveigh, WinPEAS, PowerView, or ProcDump targeting LSASS) on clean token boundaries.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Tool observed in an execution artifact (ProcessCreate, Prefetch, BAM/DAM, or UserAssist) rather than only presence metadata (Shimcache/Amcache) (confidence to high)",
		},
		Basis:      "Known offensive credential-theft and AD enumeration binaries rarely appear on production endpoints outside intrusion activity or authorized security testing; clean token-boundary matching and LSASS command-line gating for dual-use ProcDump limit false positives.",
		Techniques: []string{"T1003", "T1558.003", "T1087.002"},
	}

	ruleDocs["firewall-suspicious-rule"] = RuleDoc{
		Title:          "Suspicious Windows Firewall rule addition, modification, or mass deletion",
		Detects:        "Windows Firewall Operational Event 2033 (all firewall rules deleted) or Event 2004/2005 rules whose rule name contains offensive/bypass keywords, allow classic C2/implant ports (4444, 4445, 5555, 1337, 31337, 6666, 9001, 9999), or allow executables located in user-writable staging paths outside known benign vendor directories.",
		BaseSeverity:   model.SeverityMedium,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"All firewall rules deleted (Event 2033), rule name matches offensive/bypass keywords, or rule allows a classic C2/implant port (severity to high)",
			"All firewall rules deleted (Event 2033) or offensive/bypass rule name keyword present (confidence to high)",
		},
		Basis:      "Allowing binaries from user-writable staging folders can occasionally come from custom tools and starts at medium; deleting all firewall rules, naming rules after offensive frameworks, or opening classic implant ports is high-signal defense evasion.",
		Techniques: []string{"T1562.004"},
	}

	ruleDocs["ntds-vss-credential-dump"] = RuleDoc{
		Title:          "NTDS.dit / registry hive extraction or Volume Shadow Copy credential-dump activity",
		Detects:        "Filesystem creation/modification of ntds.dit outside legitimate Windows NTDS/WinSxS/System32 template locations, SYSTEM/SAM/SECURITY hive copies in user-writable staging directories, or Volume Shadow Copy mount and VSSVC.exe privileged group-enumeration telemetry.",
		BaseSeverity:   model.SeverityMedium,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Suspicious ntds.dit copy outside OS directories or SYSTEM/SAM/SECURITY hive copy in a user/staging directory observed (severity and confidence to high)",
			"Volume Shadow Copy mount or VSS service/VSSVC.exe telemetry corroborated by suspicious ntds.dit or hive copies in the same case (severity and confidence to high)",
		},
		Basis:      "Volume Shadow Copy mounts alone can reflect legitimate backup software and start at medium; staging copies of ntds.dit or SYSTEM/SAM/SECURITY hives outside OS directories strongly indicate offline Active Directory or local credential dumping and escalate to high.",
		Techniques: []string{"T1003.003", "T1003.002"},
	}
}
