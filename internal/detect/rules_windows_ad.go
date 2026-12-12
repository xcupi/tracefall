package detect

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

func windowsADRules() []Rule {
	return []Rule{
		offensiveToolExecutionRule{},
		firewallSuspiciousRule{},
		ntdsVSSCredentialDumpRule{},
		asrepRoastingRC4TGTRule{},
		powershellSandboxVMEvasionRule{},
		suspiciousRunMRUCommandRule{},
		uacBypassRegistryRule{},
		adcsCertificateAbuseRuleAD{},
		dcsyncReplicationAbuseRule{},
		zerologonNetlogonAbuseRule{},
		bitsSuspiciousDownloadRule{},
		suspiciousLNKExecutionRule{},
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
		model.EventLnkTargetCreated,
		model.EventLnkTargetModified,
		model.EventLnkTargetAccessed,
		model.EventJumpListEntryAccess,
		model.EventJumpListTargetMetadata,
		model.EventLogCleared,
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
	{name: "secretsdump", category: "Active Directory credential-dumping tool", techniques: []string{"T1003.006", "T1003.003"}},
	{name: "pypykatz", category: "credential-dumping tool", techniques: []string{"T1003"}},
	{name: "credentialsfileview", category: "Windows credential-decryption utility", techniques: []string{"T1555"}},
	{name: "sharphound", category: "Active Directory reconnaissance collector", techniques: []string{"T1087.002"}},
	{name: "bloodhound", category: "Active Directory attack-path analysis tool", techniques: []string{"T1087.002"}},
	{name: "adexplorer", category: "Active Directory snapshot and enumeration utility", techniques: []string{"T1087.002"}},
	{name: "seatbelt", category: "host security situational-awareness tool", techniques: []string{"T1087.002"}},
	{name: "sharpup", category: "Windows privilege-escalation audit tool", techniques: []string{"T1082"}},
	{name: "sharpgpoabuse", category: "Active Directory GPO abuse tool", techniques: []string{"T1484.001"}},
	{name: "certify", category: "AD CS enumeration and abuse tool", techniques: []string{"T1649", "T1087.002"}},
	{name: "certipy", category: "AD CS enumeration and abuse tool", techniques: []string{"T1649", "T1087.002"}},
	{name: "whisker", category: "Shadow Credentials abuse tool", techniques: []string{"T1003"}},
	{name: "printspoofer", category: "SeImpersonate privilege-escalation tool", techniques: []string{"T1134.001"}},
	{name: "godpotato", category: "SeImpersonate privilege-escalation tool", techniques: []string{"T1134.001"}},
	{name: "sweetpotato", category: "SeImpersonate privilege-escalation tool", techniques: []string{"T1134.001"}},
	{name: "juicypotato", category: "SeImpersonate privilege-escalation tool", techniques: []string{"T1134.001"}},
	{name: "roguepotato", category: "SeImpersonate privilege-escalation tool", techniques: []string{"T1134.001"}},
	{name: "efspotato", category: "SeImpersonate privilege-escalation tool", techniques: []string{"T1134.001"}},
	{name: "semanagevolumeexploit", category: "SeManageVolumePrivilege escalation tool", techniques: []string{"T1068"}},
	{name: "kerbrute", category: "Kerberos account-enumeration and brute-force tool", techniques: []string{"T1087.002", "T1558.003"}},
	{name: "inveigh", category: "Windows spoofing and credential-capture tool", techniques: []string{"T1003"}},
	{name: "adpeas", category: "Active Directory reconnaissance script", techniques: []string{"T1087.002"}},
	{name: "winpeas", category: "Windows privilege-escalation reconnaissance tool", techniques: []string{"T1087.002"}},
	{name: "powerview", category: "Active Directory reconnaissance script", techniques: []string{"T1087.002"}},
	{name: "meterpreter", category: "post-exploitation implant", techniques: []string{"T1003"}},
	{name: "cobaltstrike", category: "command-and-control framework", techniques: []string{"T1003"}},
	{name: "psexec", category: "remote service execution utility", techniques: []string{"T1569.002"}},
	{name: "psexesvc", category: "remote service execution binary", techniques: []string{"T1569.002"}},
	{name: "chisel", category: "tunneling utility", techniques: []string{"T1572"}},
	{name: "ligolo", category: "tunneling utility", techniques: []string{"T1572"}},
	{name: "advanced_ip_scanner", category: "network discovery scanner", techniques: []string{"T1046"}},
	{name: "netscan", category: "network discovery scanner", techniques: []string{"T1046"}},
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

	// Strip outer .lnk suffix for shortcut filenames so ".txt.lnk" is still
	// caught by offensiveExecDocExts below while "Rubeus.exe.lnk" normalizes cleanly.
	lower = strings.TrimSuffix(lower, ".lnk")

	// Reject obvious non-executable documentation or log files.
	if dot := strings.LastIndex(lower, "."); dot > 0 {
		if offensiveExecDocExts[lower[dot:]] {
			return offensiveExecToolSpec{}, false
		}
	}

	// Strip executable/script extensions.
	stem := lower
	for _, ext := range []string{".exe", ".com", ".bat", ".ps1", ".cmd", ".dll", ".msi", ".py"} {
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
	isLNK := e.ArtifactType == model.ArtifactLNK ||
		e.EventType == model.EventLnkTargetCreated ||
		e.EventType == model.EventLnkTargetModified ||
		e.EventType == model.EventLnkTargetAccessed
	if isLNK {
		// For standalone .lnk files, inspect the shortcut's resolved target first
		// so a shortcut to a document (e.g. mimikatz_notes.txt) never false-positives.
		targetPath := firstNonEmptyStr(e.Extra["target_path"], e.Extra["local_base_path"], e.Extra["link_info_path"], e.Extra["id_list_path"])
		if targetPath != "" {
			if spec, ok := matchOffensiveExecBase(targetPath, firstNonEmptyStr(e.CommandLine, e.Extra["command_line_arguments"])); ok {
				return spec, targetPath, true
			}
			// If the target itself is a non-executable document, do not fall back to the .lnk name.
			base := strings.ToLower(winPathBase(targetPath))
			if dot := strings.LastIndex(base, "."); dot > 0 && offensiveExecDocExts[base[dot:]] {
				return offensiveExecToolSpec{}, "", false
			}
		}
	}
	candidates := []string{
		e.ProcessName,
		e.ProcessPath,
		e.Extra["target_path"],
		e.Extra["local_base_path"],
		e.FilePath,
		e.Extra["executable"],
		e.Extra["file_name"],
		e.Extra["target"],
		e.Extra["app"],
	}
	cmd := firstNonEmptyStr(e.CommandLine, e.Extra["command_line_arguments"])
	for _, c := range candidates {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if spec, ok := matchOffensiveExecBase(c, cmd); ok {
			displayPath := firstNonEmptyStr(e.ProcessPath, e.Extra["target_path"], e.FilePath, e.Extra["target"], e.Extra["app"], e.ProcessName, c)
			return spec, displayPath, true
		}
	}
	return offensiveExecToolSpec{}, "", false
}

func isReferenceOnlyArtifactEvent(eventType string) bool {
	switch eventType {
	case model.EventLnkTargetCreated, model.EventLnkTargetModified, model.EventLnkTargetAccessed,
		model.EventJumpListEntryAccess, model.EventJumpListTargetMetadata:
		return true
	default:
		return false
	}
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
	hasNonRef   bool
}

func (r offensiveToolExecutionRule) Evaluate(events []model.Event) []model.Finding {
	groups := map[string]*offensiveExecGroup{}
	var order []string

	// Track cases/hosts where Windows Event Logs were cleared (1102/104) so
	// reference-only LNK/Jump List evidence of offensive tools can surface
	// under cleared-EVTX conditions while standalone LNK/Jump Lists in clean
	// cases still respect the "reference artifact alone raises no finding" invariant.
	clearedCase := map[string]bool{}
	for _, e := range events {
		if e.EventType == model.EventLogCleared && e.Extra["outcome"] != "failure" {
			clearedCase[e.CaseID] = true
		}
	}

	allowed := map[string]bool{
		model.EventPrefetchExecution:      true,
		model.EventProcessCreate:          true,
		model.EventShimcacheEntry:         true,
		model.EventAmcacheApplication:     true,
		model.EventUserAssistActivity:     true,
		model.EventBAMActivity:            true,
		model.EventDAMActivity:            true,
		model.EventLnkTargetCreated:       true,
		model.EventLnkTargetModified:      true,
		model.EventLnkTargetAccessed:      true,
		model.EventJumpListEntryAccess:    true,
		model.EventJumpListTargetMetadata: true,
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
		if !isReferenceOnlyArtifactEvent(e.EventType) {
			g.hasNonRef = true
		}
		if rc, err := strconv.Atoi(strings.TrimSpace(e.Extra["run_count"])); err == nil && rc > g.maxRunCount {
			g.maxRunCount = rc
		}
	}

	sort.Strings(order)
	var out []model.Finding
	for _, key := range order {
		g := groups[key]
		if !g.hasNonRef && !clearedCase[g.caseID] {
			continue
		}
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
		if dot := strings.IndexByte(normHost, '.'); dot > 0 {
			normHost = normHost[:dot]
		}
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
		if len(strings.TrimSpace(e.Host)) > len(g.host) {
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
		model.EventFilesystemAccessed,
		model.EventFileCreate,
		model.EventServiceMessage,
		model.EventAccountChange,
		model.EventProcessCreate,
		model.EventPowerShellScript,
		model.EventDirectoryServiceAccess,
	}}
}

var (
	ntdsDumpCmdPatterns = []struct {
		re    *regexp.Regexp
		label string
	}{
		{regexp.MustCompile(`(?i)\bntdsutil(?:\.exe)?\b[^\r\n]*(?:\bifm\b|\bac(?:tivate)?\s+i(?:nstance)?\s+ntds\b|\bcreate\s+(?:full|sysprep)\b)`), "ntdsutil IFM"},
		{regexp.MustCompile(`(?i)\bvssadmin(?:\.exe)?\b[^\r\n]*\bcreate\s+shadow\b`), "vssadmin create shadow"},
		{regexp.MustCompile(`(?i)\bdiskshadow(?:\.exe)?\b[^\r\n]*(?:/s\b|\badd\s+volume\b|\bcreate\b|\bexpose\b)`), "diskshadow shadow copy"},
		{regexp.MustCompile(`(?i)\besentutl(?:\.exe)?\b[^\r\n]*(?:/vss\b|/y\b[^\r\n]*(?:ntds\.dit|\\config\\(?:sam|system|security)\b|harddiskvolumeshadowcopy))`), "esentutl VSS/credential copy"},
		{regexp.MustCompile(`(?i)\bwmic(?:\.exe)?\b[^\r\n]*\bshadowcopy\s+call\s+create\b`), "wmic shadowcopy call create"},
	}
)

func matchNTDSDumpCommand(cmd string) (string, bool) {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return "", false
	}
	for _, pat := range ntdsDumpCmdPatterns {
		if pat.re.MatchString(s) {
			return pat.label, true
		}
	}
	return "", false
}

func isSecurity4663CredentialAccess(e model.Event) (string, bool) {
	if e.EventID != 4663 {
		return "", false
	}
	raw := normalizeWinPath(firstNonEmptyStr(e.FilePath, e.Extra["object_name"]))
	if raw == "" {
		return "", false
	}
	lower := strings.ToLower(raw)
	base := strings.ToLower(winPathBase(lower))
	if base == "ntds.dit" {
		return raw, true
	}
	if base == "sam" || base == "system" || base == "security" {
		if strings.Contains(lower, `\system32\config\`) || strings.Contains(lower, "harddiskvolumeshadowcopy") {
			return raw, true
		}
	}
	return "", false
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
	caseID               string
	host                 string
	shadowMounts         []model.Event
	vssStarts            []model.Event
	vssGroupEnums        []model.Event
	esentEvents          []model.Event
	dumpCmds             []model.Event
	credObjectAccess     []model.Event
	shadowDevices        map[string]bool
	volumeGUIDs          map[string]bool
	vssPIDs              map[string]bool
	esentPaths           map[string]bool
	suspiciousESENTPaths map[string]bool
	dumpCmdLabels        map[string]bool
	credAccessPaths      map[string]bool
	esentTimes           []string
	vssStartTimes        []string
	hasShadowMount       bool
	hasSuspiciousESENT   bool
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
				caseID:               caseID,
				host:                 strings.TrimSpace(host),
				shadowDevices:        map[string]bool{},
				volumeGUIDs:          map[string]bool{},
				vssPIDs:              map[string]bool{},
				esentPaths:           map[string]bool{},
				suspiciousESENTPaths: map[string]bool{},
				dumpCmdLabels:        map[string]bool{},
				credAccessPaths:      map[string]bool{},
			}
			vssByHost[key] = g
		}
		if g.host == "" && strings.TrimSpace(host) != "" {
			g.host = strings.TrimSpace(host)
		}
		return g
	}

	// Pass 1: collect suspicious ntds.dit copies, candidate hive copies, explicit
	// credential-dump commands, Security 4663 credential object accesses, and
	// VSS/NTFS/ESENT telemetry.
	for _, e := range events {
		if objPath, ok := isSecurity4663CredentialAccess(e); ok {
			g := getVSS(e.CaseID, e.Host)
			g.credObjectAccess = append(g.credObjectAccess, e)
			g.credAccessPaths[objPath] = true
			continue
		}
		switch e.EventType {
		case model.EventProcessCreate, model.EventPowerShellScript:
			if label, ok := matchNTDSDumpCommand(e.CommandLine); ok {
				g := getVSS(e.CaseID, e.Host)
				g.dumpCmds = append(g.dumpCmds, e)
				g.dumpCmdLabels[label] = true
			}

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
			if e.Extra["category"] == "esent_ntds_activity" {
				g := getVSS(e.CaseID, e.Host)
				g.esentEvents = append(g.esentEvents, e)
				normPath := normalizeWinPath(e.FilePath)
				if normPath != "" {
					g.esentPaths[normPath] = true
					if isSuspiciousNTDSCopyPath(normPath) {
						g.hasSuspiciousESENT = true
						g.suspiciousESENTPaths[normPath] = true
						if dir := winDirOf(normPath); dir != "" {
							ntdsDirs[e.CaseID+"\x00"+dir] = true
						}
					}
				}
				if !e.Timestamp.IsZero() {
					g.esentTimes = append(g.esentTimes, fmtTime(e.Timestamp))
				}
				continue
			}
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

	// Emit VSS / ESENT / explicit dump-command / Security 4663 findings ONLY when
	// corroborating credential-dump evidence exists. Routine VSS service starts,
	// VSSVC.exe group checks, and generic HarddiskVolumeShadowCopy mounts alone
	// (e.g. backups, System Restore, or forensic triage collection) do not fire.
	vssKeys := make([]string, 0, len(vssByHost))
	for k := range vssByHost {
		vssKeys = append(vssKeys, k)
	}
	sort.Strings(vssKeys)
	for _, k := range vssKeys {
		g := vssByHost[k]
		hasNTDS, hasHive := hasCredCopy(g.caseID, g.host)
		hasVSSSignal := g.hasShadowMount || len(g.vssStarts) > 0 || len(g.vssGroupEnums) > 0
		hasESENTWithVSS := len(g.esentEvents) > 0 && hasVSSSignal
		hasDumpCmd := len(g.dumpCmds) > 0
		hasCred4663 := len(g.credObjectAccess) > 0
		if !g.hasSuspiciousESENT && !hasESENTWithVSS && !hasDumpCmd && !hasCred4663 {
			// Require both VSS telemetry and an observed NTDS/hive copy before
			// emitting a corroborated VSS finding.
			if !(hasVSSSignal && (hasNTDS || hasHive)) {
				continue
			}
		}

		var combined []model.Event
		combined = append(combined, g.shadowMounts...)
		combined = append(combined, g.vssStarts...)
		combined = append(combined, g.vssGroupEnums...)
		combined = append(combined, g.esentEvents...)
		combined = append(combined, g.dumpCmds...)
		combined = append(combined, g.credObjectAccess...)
		sortEventsChrono(combined)

		sev, conf := model.SeverityHigh, model.ConfidenceHigh
		techs := []string{"T1003.003"}
		if hasHive {
			techs = []string{"T1003.003", "T1003.002"}
		}

		var details []string
		if labels := sortedKeys(g.dumpCmdLabels); len(labels) > 0 {
			details = append(details, "extraction command(s): "+strings.Join(labels, ", "))
		}
		if cpaths := sortedKeys(g.credAccessPaths); len(cpaths) > 0 {
			safe := make([]string, 0, len(cpaths))
			for _, p := range cpaths {
				safe = append(safe, truncate(cmdsem.Redact(p), 220))
			}
			details = append(details, "Security 4663 accessed object(s): "+strings.Join(safe, ", "))
		}
		if spaths := sortedKeys(g.suspiciousESENTPaths); len(spaths) > 0 {
			safe := make([]string, 0, len(spaths))
			for _, p := range spaths {
				safe = append(safe, truncate(cmdsem.Redact(p), 220))
			}
			details = append(details, "ESENT/ntdsutil staged database path(s): "+strings.Join(safe, ", "))
		} else if epaths := sortedKeys(g.esentPaths); len(epaths) > 0 {
			safe := make([]string, 0, len(epaths))
			for _, p := range epaths {
				safe = append(safe, truncate(cmdsem.Redact(p), 220))
			}
			details = append(details, "ESENT NTDS database path(s): "+strings.Join(safe, ", "))
		}
		if len(g.esentTimes) > 0 {
			sort.Strings(g.esentTimes)
			details = append(details, "ESENT activity at: "+strings.Join(g.esentTimes, ", "))
		}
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
		detailText := "credential extraction telemetry observed"
		if len(details) > 0 {
			detailText = strings.Join(details, "; ")
		}

		var title, desc string
		switch {
		case g.hasSuspiciousESENT:
			firstPath := truncate(cmdsem.Redact(sortedKeys(g.suspiciousESENTPaths)[0]), 180)
			title = fmt.Sprintf("ESENT/ntdsutil IFM NTDS.dit database activity outside OS directory (%s) on %s", firstPath, orDash(g.host))
			desc = fmt.Sprintf(
				"Application/ESENT telemetry (Event 325/326/327) on host %s recorded NTDS database creation, attachment, or detachment outside \\Windows\\NTDS\\ between %s and %s (%s). "+
					"Staging an NTDS.dit database in a non-standard directory is a high-signal indicator of ntdsutil IFM (\"ac i ntds\" / \"ifm\") offline Active Directory credential extraction.",
				orDash(g.host), fmtTime(combined[0].Timestamp), fmtTime(combined[len(combined)-1].Timestamp), detailText)
		case hasDumpCmd:
			title = fmt.Sprintf("NTDS/VSS credential-dump command activity (%s) on %s", strings.Join(sortedKeys(g.dumpCmdLabels), ", "), orDash(g.host))
			desc = fmt.Sprintf(
				"Explicit Volume Shadow Copy / Active Directory credential-extraction command telemetry was recorded on host %s between %s and %s (%s). "+
					"Creating shadow copies via vssadmin/wmic/diskshadow or invoking ntdsutil IFM / esentutl against credential databases is a high-signal indicator of offline NTDS.dit or registry hive extraction.",
				orDash(g.host), fmtTime(combined[0].Timestamp), fmtTime(combined[len(combined)-1].Timestamp), detailText)
		case hasCred4663:
			title = fmt.Sprintf("Security 4663 object access on credential database/hive on %s", orDash(g.host))
			desc = fmt.Sprintf(
				"Security auditing (Event 4663) recorded direct access to Active Directory (ntds.dit) or registry hive (SAM/SYSTEM/SECURITY) files on host %s between %s and %s (%s).",
				orDash(g.host), fmtTime(combined[0].Timestamp), fmtTime(combined[len(combined)-1].Timestamp), detailText)
		case hasESENTWithVSS && !g.hasShadowMount:
			title = fmt.Sprintf("ESENT NTDS database activity correlated with Volume Shadow Copy on %s", orDash(g.host))
			desc = fmt.Sprintf(
				"Application/ESENT NTDS database lifecycle events (Event 325/326/327) combined with Volume Shadow Copy activity were recorded on host %s between %s and %s (%s). "+
					"ESENT NTDS database attach/detach alongside VSS activation or VSSVC.exe group enumeration is consistent with ntdsutil IFM or shadow-copy Active Directory database extraction; corroborate with backup schedules and process creation.",
				orDash(g.host), fmtTime(combined[0].Timestamp), fmtTime(combined[len(combined)-1].Timestamp), detailText)
		default:
			title = fmt.Sprintf("Volume Shadow Copy activity and shadow volume mount observed on %s", orDash(g.host))
			desc = fmt.Sprintf(
				"Volume Shadow Copy activity was recorded on host %s between %s and %s (%s). "+
					"Volume Shadow Copies are legitimately used by backup software, but attackers frequently mount shadow volumes to extract locked Active Directory (ntds.dit) and registry hive (SYSTEM/SAM/SECURITY) files.",
				orDash(g.host), fmtTime(combined[0].Timestamp), fmtTime(combined[len(combined)-1].Timestamp), detailText)
			if hasNTDS || hasHive {
				desc += " Corroborated by suspicious ntds.dit or registry hive copies observed in this case."
			} else if hasESENTWithVSS {
				desc += " Corroborated by ESENT NTDS database activity (Event 325/326/327) observed on this host."
			}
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

// ---------- Rule 4: asrep-roasting-rc4-tgt ----------

type asrepRoastingRC4TGTRule struct{}

func (asrepRoastingRC4TGTRule) ID() string { return "asrep-roasting-rc4-tgt" }

func (asrepRoastingRC4TGTRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventKerberosTGTRequest}}
}

func isPreAuthDisabled(raw string) bool {
	s := strings.TrimSpace(strings.ToLower(raw))
	return s == "0" || s == "0x0"
}

func (r asrepRoastingRC4TGTRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, host, user, srcIP string }
	groups := map[groupKey][]model.Event{}

	for _, e := range byType(events, model.EventKerberosTGTRequest) {
		if e.EventID != 0 && e.EventID != 4768 {
			continue
		}
		if e.ArtifactType != "" && e.ArtifactType != model.ArtifactWindowsEventLog {
			continue
		}
		if !isPreAuthDisabled(e.Extra["pre_auth_type"]) {
			continue
		}
		if !isRC4EncType(e.Extra["ticket_encryption_type"]) {
			continue
		}
		if !isZeroStatus(e.Extra["status"]) {
			continue
		}
		user := strings.TrimSpace(e.User)
		if user == "" || strings.HasSuffix(user, "$") {
			continue
		}
		k := groupKey{
			caseID: e.CaseID,
			host:   strings.ToUpper(strings.TrimSpace(e.Host)),
			user:   strings.ToLower(user),
			srcIP:  strings.ToLower(strings.TrimSpace(e.NetworkSource)),
		}
		groups[k] = append(groups[k], e)
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].caseID != keys[j].caseID {
			return keys[i].caseID < keys[j].caseID
		}
		if keys[i].host != keys[j].host {
			return keys[i].host < keys[j].host
		}
		if keys[i].user != keys[j].user {
			return keys[i].user < keys[j].user
		}
		return keys[i].srcIP < keys[j].srcIP
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortEventsChrono(evs)
		first, last := evs[0], evs[len(evs)-1]
		title := fmt.Sprintf("AS-REP Roasting suspected: RC4 TGT without Kerberos pre-authentication for %s on %s", orDash(first.User), orDash(first.Host))
		desc := fmt.Sprintf(
			"Security Event 4768 on host %s recorded %d successful RC4-encrypted (0x17) Kerberos TGT request(s) with PreAuthType=0 (Kerberos pre-authentication disabled) for non-machine account %q from %s (first seen %s, last seen %s). "+
				"Requesting an RC4-encrypted AS-REP for an account with DONT_REQ_PREAUTH enabled exposes the ticket material to offline credential guessing (AS-REP Roasting). "+
				"Verify whether this account intentionally requires pre-authentication to be disabled and investigate the source host for credential-theft activity.",
			orDash(first.Host), len(evs), strings.TrimSpace(first.User), orDash(first.NetworkSource),
			fmtTime(first.Timestamp), fmtTime(last.Timestamp))
		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1558.004"}, capEvents(evs)))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 5: powershell-sandbox-vm-evasion ----------

type powershellSandboxVMEvasionRule struct{}

func (powershellSandboxVMEvasionRule) ID() string { return "powershell-sandbox-vm-evasion" }

func (powershellSandboxVMEvasionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventPowerShellScript,
		model.EventPowerShellHistoryCommand,
		model.EventPowerShellTranscript,
	}}
}

var (
	psAntiVMExplicitFuncRe = regexp.MustCompile(`(?i)\b(check-vm|test-vm|detect-vm|get-vmcheck)\b`)
	psAntiVMHWQueryRe      = regexp.MustCompile(`(?i)(win32_computersystem|win32_bios|win32_baseboard|win32_diskdrive|hardware\\{1,2}description\\{1,2}system|systembiosversion|videobiosversion)`)
	psAntiVMVendorRe       = regexp.MustCompile(`(?i)\b(vmware|virtualbox|vbox|qemu|hyper-v|xen|bochs|parallels|sandboxie|virtual)\b`)
)

type psAntiVMHostGroup struct {
	caseID        string
	host          string
	events        []model.Event
	explicitFuncs map[string]bool
	hwQueries     map[string]bool
	vendors       map[string]bool
}

func (r powershellSandboxVMEvasionRule) Evaluate(events []model.Event) []model.Finding {
	allowed := map[string]bool{
		model.EventPowerShellScript:         true,
		model.EventPowerShellHistoryCommand: true,
		model.EventPowerShellTranscript:     true,
	}

	// Pre-scan multi-part 4104 ScriptBlocks so a WMI query in part 1 and vendor
	// checks in part 2 of the same script_block_id are correlated cleanly.
	type sbKey struct{ caseID, host, id string }
	sbHW := map[sbKey][]string{}
	sbVendors := map[sbKey][]string{}
	for _, e := range events {
		if !allowed[e.EventType] || strings.TrimSpace(e.CommandLine) == "" {
			continue
		}
		if sbid := strings.TrimSpace(e.Extra["script_block_id"]); sbid != "" {
			k := sbKey{e.CaseID, strings.ToUpper(strings.TrimSpace(e.Host)), sbid}
			if hw := psAntiVMHWQueryRe.FindAllString(e.CommandLine, -1); len(hw) > 0 {
				sbHW[k] = append(sbHW[k], hw...)
			}
			if v := psAntiVMVendorRe.FindAllString(e.CommandLine, -1); len(v) > 0 {
				sbVendors[k] = append(sbVendors[k], v...)
			}
		}
	}

	groups := map[string]*psAntiVMHostGroup{}
	var order []string
	getGroup := func(e model.Event) *psAntiVMHostGroup {
		normHost := strings.ToUpper(strings.TrimSpace(e.Host))
		key := e.CaseID + "\x00" + normHost
		g := groups[key]
		if g == nil {
			g = &psAntiVMHostGroup{
				caseID:        e.CaseID,
				host:          strings.TrimSpace(e.Host),
				explicitFuncs: map[string]bool{},
				hwQueries:     map[string]bool{},
				vendors:       map[string]bool{},
			}
			groups[key] = g
			order = append(order, key)
		}
		if g.host == "" && strings.TrimSpace(e.Host) != "" {
			g.host = strings.TrimSpace(e.Host)
		}
		return g
	}

	for _, e := range events {
		if !allowed[e.EventType] {
			continue
		}
		cmd := e.CommandLine
		if strings.TrimSpace(cmd) == "" {
			continue
		}
		funcs := psAntiVMExplicitFuncRe.FindAllString(cmd, -1)
		hw := psAntiVMHWQueryRe.FindAllString(cmd, -1)
		vendors := psAntiVMVendorRe.FindAllString(cmd, -1)

		matched := len(funcs) > 0 || (len(hw) > 0 && len(vendors) > 0)
		if !matched {
			if sbid := strings.TrimSpace(e.Extra["script_block_id"]); sbid != "" {
				k := sbKey{e.CaseID, strings.ToUpper(strings.TrimSpace(e.Host)), sbid}
				if len(sbHW[k]) > 0 && len(sbVendors[k]) > 0 && (len(hw) > 0 || len(vendors) > 0) {
					matched = true
				}
			}
		}
		if !matched {
			continue
		}

		g := getGroup(e)
		g.events = append(g.events, e)
		for _, fn := range funcs {
			g.explicitFuncs[strings.ToLower(fn)] = true
		}
		for _, q := range hw {
			g.hwQueries[strings.ToLower(strings.ReplaceAll(q, `\\`, `\`))] = true
		}
		for _, v := range vendors {
			g.vendors[strings.ToLower(v)] = true
		}
	}

	sort.Strings(order)
	var out []model.Finding
	for _, key := range order {
		g := groups[key]
		sortEventsChrono(g.events)

		funcs := sortedKeys(g.explicitFuncs)
		hw := sortedKeys(g.hwQueries)
		vendors := sortedKeys(g.vendors)

		sev, conf := model.SeverityMedium, model.ConfidenceMedium
		if len(funcs) > 0 || len(vendors) >= 2 {
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
		}

		var signals []string
		if len(funcs) > 0 {
			signals = append(signals, "anti-VM function(s): "+strings.Join(funcs, ", "))
		}
		if len(hw) > 0 {
			signals = append(signals, "hardware/BIOS query: "+strings.Join(hw, ", "))
		}
		if len(vendors) > 0 {
			signals = append(signals, "hypervisor vendor check(s): "+strings.Join(vendors, ", "))
		}

		title := fmt.Sprintf("PowerShell anti-VM / sandbox evasion checks observed on %s", orDash(g.host))
		desc := fmt.Sprintf(
			"PowerShell telemetry on host %s recorded %d script/command event(s) performing virtualization or sandbox fingerprinting (%s to %s): %s. "+
				"Malicious loaders and red-team implants routinely inspect BIOS, baseboard, disk, and computer-system metadata for hypervisor vendors to evade analysis sandboxes; "+
				"corroborate with surrounding PowerShell script blocks and process execution.",
			orDash(g.host), len(g.events), fmtTime(g.events[0].Timestamp), fmtTime(g.events[len(g.events)-1].Timestamp),
			strings.Join(signals, "; "))

		out = append(out, newFinding(g.caseID, r.ID(), title, sev, conf, desc, []string{"T1497.001"}, capEvents(g.events)))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 6: suspicious-runmru-command ----------

type suspiciousRunMRUCommandRule struct{}

func (suspiciousRunMRUCommandRule) ID() string { return "suspicious-runmru-command" }

func (suspiciousRunMRUCommandRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventRunMRUCommand}}
}

var (
	runMRUHighBinRe = regexp.MustCompile(`(?i)(?:^|[\s"'\\/;,&|])(mshta|curl|certutil|bitsadmin)(?:\.exe)?(?:$|[\s"'/;,&|])`)
	runMRUPSBinRe   = regexp.MustCompile(`(?i)(?:^|[\s"'\\/;,&|])(powershell|pwsh)(?:\.exe)?(?:$|[\s"'/;,&|])`)
	runMRUURLRe     = regexp.MustCompile(`(?i)https?://`)
)

func (r suspiciousRunMRUCommandRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, host, user, cmd string }
	type group struct {
		events     []model.Event
		indicators map[string]bool
		sev, conf  string
	}
	sevRank := map[string]int{model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3}
	confRank := map[string]int{model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3}

	groups := map[groupKey]*group{}
	for _, e := range byType(events, model.EventRunMRUCommand) {
		cmd := strings.TrimSpace(firstNonEmptyStr(e.CommandLine, e.Extra["value"]))
		if cmd == "" {
			continue
		}
		var inds []string
		hasURL := runMRUURLRe.MatchString(cmd)
		if hasURL {
			inds = append(inds, "URL (http/https)")
		}
		highBins := runMRUHighBinRe.FindAllStringSubmatch(cmd, -1)
		for _, m := range highBins {
			inds = append(inds, strings.ToLower(m[1]))
		}
		psBins := runMRUPSBinRe.FindAllStringSubmatch(cmd, -1)
		for _, m := range psBins {
			inds = append(inds, strings.ToLower(m[1]))
		}
		if len(inds) == 0 {
			continue
		}

		// Bare "powershell" / "powershell.exe" / "pwsh" without any arguments
		// is often a routine administrator Win+R launch; keep it at medium/low.
		// Any mshta/curl/certutil/bitsadmin, any URL, or powershell/pwsh with
		// arguments matches ClickFix / Fake CAPTCHA execution lures (HIGH).
		sev, conf := model.SeverityMedium, model.ConfidenceLow
		lowerTrim := strings.ToLower(strings.Trim(cmd, `"'`))
		isBarePS := lowerTrim == "powershell" || lowerTrim == "powershell.exe" || lowerTrim == "pwsh" || lowerTrim == "pwsh.exe"
		if hasURL || len(highBins) > 0 || !isBarePS {
			sev = model.SeverityHigh
			conf = model.ConfidenceMedium
			if hasURL || len(highBins) > 0 || len(indicatorsIn(cmd)) > 0 {
				conf = model.ConfidenceHigh
			}
		}

		k := groupKey{
			caseID: e.CaseID,
			host:   strings.ToUpper(strings.TrimSpace(e.Host)),
			user:   strings.ToLower(strings.TrimSpace(e.User)),
			cmd:    strings.ToLower(cmd),
		}
		g := groups[k]
		if g == nil {
			g = &group{indicators: map[string]bool{}}
			groups[k] = g
		}
		g.events = append(g.events, e)
		for _, ind := range inds {
			g.indicators[ind] = true
		}
		if sevRank[sev] > sevRank[g.sev] {
			g.sev = sev
		}
		if confRank[conf] > confRank[g.conf] {
			g.conf = conf
		}
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].caseID != keys[j].caseID {
			return keys[i].caseID < keys[j].caseID
		}
		if keys[i].host != keys[j].host {
			return keys[i].host < keys[j].host
		}
		if keys[i].user != keys[j].user {
			return keys[i].user < keys[j].user
		}
		return keys[i].cmd < keys[j].cmd
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortEventsChrono(g.events)
		first := g.events[0]
		inds := sortedKeys(g.indicators)
		redactedCmd := truncate(cmdsem.Redact(firstNonEmptyStr(first.CommandLine, first.Extra["value"])), 240)
		title := fmt.Sprintf("Suspicious Windows Run dialog (RunMRU) command by %s on %s", orDash(first.User), orDash(first.Host))
		desc := fmt.Sprintf(
			"Explorer RunMRU on host %s (user %s) recorded a suspicious Win+R command matching %s: %q. "+
				"Executing downloaders, mshta, URLs, or scripted PowerShell commands via the Windows Run dialog is the primary signature of ClickFix / Fake CAPTCHA social-engineering compromises. "+
				"Note: RunMRU proves the text was entered and accepted in the Run dialog, not confirmed process execution; corroborate with EVTX 4688, Sysmon, Prefetch, and network logs.",
			orDash(first.Host), orDash(first.User), strings.Join(inds, ", "), redactedCmd)
		out = append(out, newFinding(first.CaseID, r.ID(), title, g.sev, g.conf, desc, []string{"T1204.002", "T1059"}, capEvents(g.events)))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 7: uac-bypass-registry ----------

type uacBypassRegistryRule struct{}

func (uacBypassRegistryRule) ID() string { return "uac-bypass-registry" }

func (uacBypassRegistryRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventRegistryPersistence,
		model.EventRegistryRunKey,
		model.EventRegistryKeyLastWrite,
	}}
}

type uacBypassPattern struct {
	suffix string
	label  string
}

var uacBypassPatterns = []uacBypassPattern{
	{`ms-settings\shell\open\command`, "Fodhelper / ComputerDefaults (ms-settings)"},
	{`mscfile\shell\open\command`, "Eventvwr (mscfile)"},
	{`exefile\shell\open\command`, "sdclt (exefile)"},
	{`folder\shell\open\command`, "sdclt (Folder)"},
	{`appx82a6gwre4fdg3bt635tn5ctqjf8msdd2\shell\open\command`, "wsreset (AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2)"},
}

func matchUACBypassRegistryPath(paths ...string) (string, string, bool) {
	for _, raw := range paths {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		norm := strings.ToLower(strings.TrimRight(strings.ReplaceAll(s, "/", `\`), `\`))
		if strings.HasPrefix(norm, `hklm\`) ||
			strings.HasPrefix(norm, `hkey_local_machine\`) ||
			strings.HasPrefix(norm, `\registry\machine\`) {
			continue
		}
		// Strip trailing value name (e.g. \(Default) or \DelegateExecute) if present.
		keyCandidate := norm
		for _, valSuffix := range []string{`\(default)`, `\default`, `\delegateexecute`, `\isolatedcommand`} {
			if strings.HasSuffix(keyCandidate, valSuffix) {
				keyCandidate = strings.TrimSuffix(keyCandidate, valSuffix)
				break
			}
		}
		for _, pat := range uacBypassPatterns {
			if keyCandidate == pat.suffix ||
				strings.HasSuffix(keyCandidate, `\software\classes\`+pat.suffix) ||
				keyCandidate == `software\classes\`+pat.suffix ||
				strings.HasSuffix(keyCandidate, `_classes\`+pat.suffix) {
				return pat.label, s, true
			}
		}
	}
	return "", "", false
}

func isStockUACBypassRegistryEntry(e model.Event, label string) bool {
	valName := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["registry_value_name"], e.Extra["value_name"])))
	valData := strings.TrimSpace(firstNonEmptyStr(e.Extra["registry_value_data"], e.Extra["value_data"], e.FilePath))
	valLower := strings.ToLower(valData)
	regLower := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.RegistryPath, e.Extra["registry_key"])))

	// Stock Windows 10/11 UsrClass.dat creates the wsreset AppX launcher key
	// with DelegateExecute set to Microsoft's built-in COM CLSID
	// ({4ED3A719-CEA8-4BD9-910D-E252F997AFC2}). A genuine wsreset UAC bypass
	// clears DelegateExecute (empty string) and/or sets a custom (Default)
	// command. Suppress non-empty CLSID DelegateExecute entries on wsreset.
	if strings.Contains(strings.ToLower(label), "wsreset") || strings.Contains(regLower, "appx82a6gwre4fdg3bt635tn5ctqjf8msdd2") {
		if valName == "delegateexecute" || strings.HasSuffix(regLower, `\delegateexecute`) {
			if strings.HasPrefix(valData, "{") && strings.HasSuffix(valData, "}") && len(valData) >= 36 {
				return true
			}
		}
	}

	// Stock OS machine-wide defaults if a SOFTWARE hive path was recorded
	// without an explicit HKLM\ prefix.
	switch valLower {
	case `"%1" %*`, `%systemroot%\explorer.exe`, `%systemroot%\system32\mmc.exe "%1" %*`:
		return true
	}
	return false
}

func (r uacBypassRegistryRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, host, label string }
	type group struct {
		host      string
		label     string
		events    []model.Event
		paths     map[string]bool
		values    map[string]bool
		hasHighCf bool
	}
	groups := map[groupKey]*group{}
	var order []groupKey

	for _, e := range events {
		if e.EventType != model.EventRegistryPersistence &&
			e.EventType != model.EventRegistryRunKey &&
			e.EventType != model.EventRegistryKeyLastWrite {
			continue
		}
		if e.ArtifactType != "" &&
			e.ArtifactType != model.ArtifactRegistryHive &&
			e.ArtifactType != model.ArtifactRegistryRunKey &&
			e.ArtifactType != model.ArtifactWindowsEventLog {
			continue
		}
		label, matchedPath, ok := matchUACBypassRegistryPath(e.RegistryPath, e.Extra["registry_key"])
		if !ok && e.Extra["registry_persistence_type"] != "uac_bypass" {
			continue
		}
		if label == "" {
			label = "per-user Software\\Classes hijack"
			matchedPath = firstNonEmptyStr(e.RegistryPath, e.Extra["registry_key"])
		}
		if isStockUACBypassRegistryEntry(e, label) {
			continue
		}

		k := groupKey{
			caseID: e.CaseID,
			host:   strings.ToUpper(strings.TrimSpace(e.Host)),
			label:  label,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				host:   strings.TrimSpace(e.Host),
				label:  label,
				paths:  map[string]bool{},
				values: map[string]bool{},
			}
			groups[k] = g
			order = append(order, k)
		}
		if g.host == "" && strings.TrimSpace(e.Host) != "" {
			g.host = strings.TrimSpace(e.Host)
		}
		g.events = append(g.events, e)
		if matchedPath != "" {
			g.paths[truncate(cmdsem.Redact(matchedPath), 220)] = true
		}
		valData := strings.TrimSpace(firstNonEmptyStr(e.Extra["value_data"], e.Extra["registry_value_data"], e.FilePath))
		if valData != "" {
			g.values[truncate(cmdsem.Redact(valData), 220)] = true
			g.hasHighCf = true
		}
		if e.ArtifactType == model.ArtifactWindowsEventLog {
			g.hasHighCf = true
		}
	}

	sort.Slice(order, func(i, j int) bool {
		if order[i].caseID != order[j].caseID {
			return order[i].caseID < order[j].caseID
		}
		if order[i].host != order[j].host {
			return order[i].host < order[j].host
		}
		return order[i].label < order[j].label
	})

	var out []model.Finding
	for _, k := range order {
		g := groups[k]
		sortEventsChrono(g.events)
		conf := model.ConfidenceMedium
		if g.hasHighCf {
			conf = model.ConfidenceHigh
		}
		paths := sortedKeys(g.paths)
		valSummary := ""
		if vals := sortedKeys(g.values); len(vals) > 0 {
			valSummary = fmt.Sprintf(" Configured command/data: %s.", strings.Join(vals, "; "))
		}
		title := fmt.Sprintf("UAC bypass registry hijack (%s) on %s", g.label, orDash(g.host))
		desc := fmt.Sprintf(
			"Registry telemetry on host %s recorded %d UAC auto-elevation hijack entry/event(s) matching %s (%s to %s) at %s.%s "+
				"Writing per-user Software\\Classes\\...\\Shell\\Open\\command (or DelegateExecute) overrides the default handler consulted by auto-elevating Windows binaries to bypass User Account Control.",
			orDash(g.host), len(g.events), g.label,
			fmtTime(g.events[0].Timestamp), fmtTime(g.events[len(g.events)-1].Timestamp),
			strings.Join(paths, "; "), valSummary)
		out = append(out, newFinding(k.caseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1548.002"}, capEvents(g.events)))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 8: adcs-certificate-abuse ----------

type adcsCertificateAbuseRuleAD struct{}

func (adcsCertificateAbuseRuleAD) ID() string { return "adcs-certificate-abuse" }

func (adcsCertificateAbuseRuleAD) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventCertificateService,
		model.EventDirectoryServiceModify,
		model.EventWebRequest,
	}}
}

var (
	adcs5136AlwaysSensitiveAttrs = map[string]bool{
		"mspki-certificate-name-flag": true,
		"pkiextendedkeyusage":         true,
		"mspki-enrollment-flag":       true,
		"mspki-ra-signature":          true,
	}
	adcs5136TemplateContextAttrs = map[string]bool{
		"ntsecuritydescriptor": true,
		"pkikeyusage":          true,
		"flags":                true,
	}
	adcsTargetAdminRe = regexp.MustCompile(`(?i)(?:^|[\s,;&:=])(?:cn=administrator\b|upn=administrator@|administrator@)`)
	adcsTargetDCRe    = regexp.MustCompile(`(?i)(?:^|[\s,;&:=])(?:cn|dns|upn)=dc[0-9a-z_-]*(?:\.|@|$|[\s,;&])`)
)

func stripAccountDomain(user string) string {
	u := strings.TrimSpace(user)
	if idx := strings.LastIndex(u, `\`); idx >= 0 {
		u = u[idx+1:]
	}
	if idx := strings.Index(u, "@"); idx >= 0 {
		u = u[:idx]
	}
	return strings.TrimSpace(u)
}

func matchADCSCertRequestAbuse(e model.Event) (reason string, ok bool) {
	attrs := e.Extra["attributes"]
	attrsLower := strings.ToLower(attrs)
	subject := e.Extra["subject_name"]
	requester := strings.ToLower(stripAccountDomain(firstNonEmptyStr(e.User, e.Extra["requester"])))

	var reasons []string
	if sans := extractADCSExplicitSANs(attrs); len(sans) > 0 {
		reasons = append(reasons, "explicit SAN override ("+truncate(cmdsem.Redact(strings.Join(sans, ", ")), 160)+")")
	} else if e.Extra["san_present"] == "true" || strings.Contains(attrsLower, "san:") || strings.Contains(attrsLower, "upn=") {
		reasons = append(reasons, "explicit SAN/UPN attribute in certificate request")
	}
	if strings.Contains(attrsLower, "enrollee_supplies_subject") {
		reasons = append(reasons, "ENROLLEE_SUPPLIES_SUBJECT flag")
	}
	combined := attrs + "\n" + subject
	if adcsTargetAdminRe.MatchString(combined) && (len(reasons) > 0 || requester != "administrator") {
		reasons = append(reasons, "targets Administrator identity")
	}
	if adcsTargetDCRe.MatchString(combined) && (len(reasons) > 0 || !strings.HasSuffix(requester, "$")) {
		reasons = append(reasons, "targets Domain Controller identity")
	}
	if len(reasons) == 0 {
		return "", false
	}
	return strings.Join(reasons, "; "), true
}

func (r adcsCertificateAbuseRuleAD) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding

	// Group ESC8 web enrollment requests per (case, host, srcIP, endpoint).
	type esc8Key struct{ caseID, host, srcIP, endpoint string }
	type esc8Group struct {
		host     string
		srcIP    string
		endpoint string
		events   []model.Event
		has2xx   bool
	}
	esc8Groups := map[esc8Key]*esc8Group{}
	var esc8Order []esc8Key

	// Group 5136 template modifications per (case, host, objectDN, attr).
	type mod5136Key struct{ caseID, host, dn, attr string }
	mod5136Groups := map[mod5136Key][]model.Event{}
	var mod5136Order []mod5136Key

	for _, e := range events {
		switch e.EventType {
		case model.EventCertificateService:
			if e.ArtifactType != "" && e.ArtifactType != model.ArtifactWindowsEventLog {
				continue
			}
			action := strings.ToLower(strings.TrimSpace(e.Extra["action"]))
			switch {
			case e.EventID == 4899 || e.EventID == 4900 ||
				action == "certificate_template_updated" || action == "certificate_template_security_updated":
				tmpl := orDash(firstNonEmptyStr(e.Extra["template_name"], e.Extra["template"], e.Extra["template_oid"]))
				kind := "certificate template modified (Event 4899)"
				if e.EventID == 4900 || action == "certificate_template_security_updated" {
					kind = "certificate template security descriptor modified (Event 4900)"
				}
				title := fmt.Sprintf("ADCS %s: %s on %s", kind, tmpl, orDash(e.Host))
				desc := fmt.Sprintf(
					"ADCS on host %s at %s recorded %s for template %q (actor %s). "+
						"Modifying ADCS template configuration or permissions is a primary indicator of ESC4 template tampering to enable unauthorized certificate enrollment.",
					orDash(e.Host), fmtTime(e.Timestamp), kind, tmpl, orDash(e.User))
				out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1649"}, []model.Event{e}))

			case e.EventID == 4886 || e.EventID == 4887:
				reason, ok := matchADCSCertRequestAbuse(e)
				if !ok {
					continue
				}
				conf := model.ConfidenceMedium
				stage := "certificate request received (Event 4886)"
				if e.EventID == 4887 {
					conf = model.ConfidenceHigh
					stage = "certificate issued (Event 4887)"
				}
				requester := orDash(firstNonEmptyStr(e.User, e.Extra["requester"]))
				tmpl := orDash(firstNonEmptyStr(e.Extra["template"], e.Extra["template_name"]))
				title := fmt.Sprintf("ADCS certificate abuse indicator (%s) by %s on %s", stage, requester, orDash(e.Host))
				desc := fmt.Sprintf(
					"ADCS %s on host %s at %s (requester %s, template %s, request ID %s) matched abuse indicator(s): %s. "+
						"Enrollee-supplied SAN overrides or requests targeting privileged Administrator/Domain Controller identities indicate ADCS ESC1/ESC6 privilege escalation.",
					stage, orDash(e.Host), fmtTime(e.Timestamp), requester, tmpl, orDash(e.Extra["request_id"]), reason)
				out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1649"}, []model.Event{e}))
			}

		case model.EventDirectoryServiceModify:
			if e.EventID != 0 && e.EventID != 5136 {
				continue
			}
			objClass := strings.ToLower(strings.TrimSpace(e.Extra["object_class"]))
			objDN := strings.TrimSpace(firstNonEmptyStr(e.Extra["object_dn"], e.Extra["object_name"]))
			objDNLower := strings.ToLower(objDN)
			attr := strings.TrimSpace(e.Extra["attribute_name"])
			attrLower := strings.ToLower(attr)

			isTemplateObj := objClass == "pkicertificatetemplate" ||
				strings.Contains(objDNLower, "cn=certificate templates") ||
				strings.Contains(objDNLower, "cn=public key services")
			matched := adcs5136AlwaysSensitiveAttrs[attrLower] ||
				(isTemplateObj && (attrLower == "" || adcs5136TemplateContextAttrs[attrLower]))
			if !matched {
				continue
			}
			k := mod5136Key{
				caseID: e.CaseID,
				host:   strings.ToUpper(strings.TrimSpace(e.Host)),
				dn:     objDNLower,
				attr:   attrLower,
			}
			if _, exists := mod5136Groups[k]; !exists {
				mod5136Order = append(mod5136Order, k)
			}
			mod5136Groups[k] = append(mod5136Groups[k], e)

		case model.EventWebRequest:
			uri := firstNonEmptyStr(e.Extra["uri_stem"], e.Extra["uri"], e.Extra["url"], e.Extra["path"])
			lowerURI := strings.ToLower(uri)
			endpoint := ""
			switch {
			case strings.Contains(lowerURI, "/certsrv/certfnsh.asp"):
				endpoint = "/certsrv/certfnsh.asp"
			case strings.Contains(lowerURI, "/certsrv/certnew.cer"):
				endpoint = "/certsrv/certnew.cer"
			default:
				continue
			}
			k := esc8Key{
				caseID:   e.CaseID,
				host:     strings.ToUpper(strings.TrimSpace(e.Host)),
				srcIP:    strings.ToLower(strings.TrimSpace(e.NetworkSource)),
				endpoint: endpoint,
			}
			g := esc8Groups[k]
			if g == nil {
				g = &esc8Group{
					host:     strings.TrimSpace(e.Host),
					srcIP:    strings.TrimSpace(e.NetworkSource),
					endpoint: endpoint,
				}
				esc8Groups[k] = g
				esc8Order = append(esc8Order, k)
			}
			g.events = append(g.events, e)
			if strings.HasPrefix(strings.TrimSpace(e.Extra["status"]), "2") {
				g.has2xx = true
			}
		}
	}

	sort.Slice(mod5136Order, func(i, j int) bool {
		if mod5136Order[i].caseID != mod5136Order[j].caseID {
			return mod5136Order[i].caseID < mod5136Order[j].caseID
		}
		if mod5136Order[i].host != mod5136Order[j].host {
			return mod5136Order[i].host < mod5136Order[j].host
		}
		if mod5136Order[i].dn != mod5136Order[j].dn {
			return mod5136Order[i].dn < mod5136Order[j].dn
		}
		return mod5136Order[i].attr < mod5136Order[j].attr
	})
	for _, k := range mod5136Order {
		evs := mod5136Groups[k]
		sortEventsChrono(evs)
		first := evs[0]
		objDN := orDash(truncate(cmdsem.Redact(firstNonEmptyStr(first.Extra["object_dn"], first.Extra["object_name"])), 180))
		attr := orDash(first.Extra["attribute_name"])
		title := fmt.Sprintf("ADCS certificate template attribute modified via Directory Services (5136: %s) on %s", attr, orDash(first.Host))
		desc := fmt.Sprintf(
			"Security Event 5136 on host %s recorded %d modification(s) to ADCS certificate template object %q attribute %q by %s (%s to %s). "+
				"Modifying pKICertificateTemplate flags, Extended Key Usage, or nTSecurityDescriptor is a primary indicator of ESC4 certificate template abuse.",
			orDash(first.Host), len(evs), objDN, attr, orDash(first.User),
			fmtTime(evs[0].Timestamp), fmtTime(evs[len(evs)-1].Timestamp))
		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1649"}, capEvents(evs)))
	}

	sort.Slice(esc8Order, func(i, j int) bool {
		if esc8Order[i].caseID != esc8Order[j].caseID {
			return esc8Order[i].caseID < esc8Order[j].caseID
		}
		if esc8Order[i].host != esc8Order[j].host {
			return esc8Order[i].host < esc8Order[j].host
		}
		if esc8Order[i].srcIP != esc8Order[j].srcIP {
			return esc8Order[i].srcIP < esc8Order[j].srcIP
		}
		return esc8Order[i].endpoint < esc8Order[j].endpoint
	})
	for _, k := range esc8Order {
		g := esc8Groups[k]
		sortEventsChrono(g.events)
		conf := model.ConfidenceMedium
		if g.has2xx {
			conf = model.ConfidenceHigh
		}
		title := fmt.Sprintf("ADCS Web Enrollment (%s) access from %s (potential ESC8 NTLM relay)", g.endpoint, orDash(g.srcIP))
		desc := fmt.Sprintf(
			"Web server logs on host %s recorded %d request(s) to ADCS Web Enrollment endpoint %s from source %s (%s to %s). "+
				"HTTP requests to /certsrv/certfnsh.asp or /certsrv/certnew.cer are the primary server-side web signature of ADCS ESC8 NTLM relay attacks; corroborate with coerced authentication and issued certificates (Event 4887).",
			orDash(g.host), len(g.events), g.endpoint, orDash(g.srcIP),
			fmtTime(g.events[0].Timestamp), fmtTime(g.events[len(g.events)-1].Timestamp))
		out = append(out, newFinding(g.events[0].CaseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1649"}, capEvents(g.events)))
	}

	sortExtFindings(out)
	return out
}

// ---------- Rule 9: dcsync-replication-abuse ----------

type dcsyncReplicationAbuseRule struct{}

func (dcsyncReplicationAbuseRule) ID() string { return "dcsync-replication-abuse" }

func (dcsyncReplicationAbuseRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventDirectoryServiceAccess,
		model.EventAccountChange,
	}}
}

func isAnonymousLogonUser(user string) bool {
	u := strings.ToLower(stripAccountDomain(user))
	return u == "anonymous logon" || u == "anonymous"
}

func isServiceOrSystemPrincipal(user string) bool {
	u := strings.ToLower(stripAccountDomain(user))
	switch u {
	case "", "system", "local system", "local service", "network service":
		return true
	default:
		return false
	}
}

const zerologonCorroborationWindow = 10 * time.Minute

func withinTimeWindow(a, b time.Time, w time.Duration) bool {
	if a.IsZero() || b.IsZero() {
		return true
	}
	d := a.Sub(b)
	if d < 0 {
		d = -d
	}
	return d <= w
}

func isRemoteIPAddr(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || s == "-" || s == "127.0.0.1" || s == "::1" || strings.HasPrefix(strings.ToLower(s), "fe80:") {
		return false
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified()
}

func (r dcsyncReplicationAbuseRule) Evaluate(events []model.Event) []model.Finding {
	// Pass 1: collect Security 4742 computer-account modifications by
	// ANONYMOUS LOGON so machine-account ($) DS-Replication-Get-Changes-All
	// requests occurring within +/-10 minutes of a matching 4742 can be flagged
	// as a Zerologon-to-DCSync chain without false-positiving on routine
	// 30-day AD password rotations or routine DC-to-DC Get-Changes replication.
	type hostKey struct{ caseID, host string }
	anon4742ByHost := map[hostKey][]model.Event{}
	for _, e := range events {
		if e.EventType != model.EventAccountChange {
			continue
		}
		if e.EventID != 4742 && e.Extra["action"] != "computer_modified" {
			continue
		}
		if !isAnonymousLogonUser(e.User) {
			continue
		}
		hk := hostKey{e.CaseID, strings.ToUpper(strings.TrimSpace(e.Host))}
		anon4742ByHost[hk] = append(anon4742ByHost[hk], e)
	}

	type groupKey struct{ caseID, host, user string }
	type group struct {
		host            string
		user            string
		events          []model.Event
		rights          map[string]bool
		hasGetAll       bool
		zerologonLinked bool
		anon4742        []model.Event
	}
	groups := map[groupKey]*group{}
	var order []groupKey

	for _, e := range events {
		if e.EventType != model.EventDirectoryServiceAccess || e.EventID != 4662 {
			continue
		}
		if e.ArtifactType != "" && e.ArtifactType != model.ArtifactWindowsEventLog {
			continue
		}
		propsLower := strings.ToLower(e.Extra["properties"])
		hasGetChanges := strings.Contains(propsLower, "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")
		hasGetChangesAll := strings.Contains(propsLower, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")
		if !hasGetChanges && !hasGetChangesAll {
			continue
		}
		rawUser := strings.TrimSpace(e.User)
		if isServiceOrSystemPrincipal(rawUser) {
			continue
		}
		strippedUser := stripAccountDomain(rawUser)
		hk := hostKey{e.CaseID, strings.ToUpper(strings.TrimSpace(e.Host))}
		isMachine := strings.HasSuffix(strippedUser, "$")
		var matchedAnon4742 []model.Event
		if isMachine {
			// Routine DC-to-DC directory sync uses Get-Changes (1131f6aa).
			// Only flag a machine account when it invokes Get-Changes-All
			// (1131f6ad) within +/-10 minutes of an ANONYMOUS LOGON 4742 on
			// that same account/host.
			if !hasGetChangesAll {
				continue
			}
			for _, a := range anon4742ByHost[hk] {
				target := strings.ToLower(stripAccountDomain(firstNonEmptyStr(a.Extra["object_name"], a.Extra["target_user_name"])))
				if target != "" && target != strings.ToLower(strippedUser) {
					continue
				}
				if withinTimeWindow(e.Timestamp, a.Timestamp, zerologonCorroborationWindow) {
					matchedAnon4742 = append(matchedAnon4742, a)
				}
			}
			if len(matchedAnon4742) == 0 {
				continue
			}
		}

		gk := groupKey{
			caseID: e.CaseID,
			host:   hk.host,
			user:   strings.ToLower(rawUser),
		}
		g := groups[gk]
		if g == nil {
			g = &group{
				host:   strings.TrimSpace(e.Host),
				user:   rawUser,
				rights: map[string]bool{},
			}
			groups[gk] = g
			order = append(order, gk)
		}
		g.events = append(g.events, e)
		if hasGetChanges {
			g.rights["DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2)"] = true
		}
		if hasGetChangesAll {
			g.rights["DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)"] = true
			g.hasGetAll = true
		}
		if isMachine && len(matchedAnon4742) > 0 {
			g.zerologonLinked = true
			g.anon4742 = append(g.anon4742, matchedAnon4742...)
		}
	}

	sort.Slice(order, func(i, j int) bool {
		if order[i].caseID != order[j].caseID {
			return order[i].caseID < order[j].caseID
		}
		if order[i].host != order[j].host {
			return order[i].host < order[j].host
		}
		return order[i].user < order[j].user
	})

	var out []model.Finding
	for _, gk := range order {
		g := groups[gk]
		combined := append([]model.Event(nil), g.events...)
		if g.zerologonLinked {
			combined = append(combined, g.anon4742...)
		}
		sortEventsChrono(combined)
		conf := model.ConfidenceMedium
		if g.hasGetAll || g.zerologonLinked {
			conf = model.ConfidenceHigh
		}
		extraNote := ""
		if g.zerologonLinked {
			extraNote = " Machine-account replication was accompanied by a Security 4742 computer-account modification by ANONYMOUS LOGON (classic Zerologon-to-DCSync chain)."
		}
		title := fmt.Sprintf("DCSync Active Directory replication abuse by %s on %s", orDash(g.user), orDash(g.host))
		desc := fmt.Sprintf(
			"Security Event 4662 on host %s recorded %d directory replication access event(s) by principal %q (%s to %s) requesting: %s.%s "+
				"Non-DC principals (or compromised DC accounts following anonymous password reset) exercising replication rights strongly indicate DCSync credential extraction.",
			orDash(g.host), len(g.events), orDash(g.user),
			fmtTime(combined[0].Timestamp), fmtTime(combined[len(combined)-1].Timestamp),
			strings.Join(sortedKeys(g.rights), ", "), extraNote)
		out = append(out, newFinding(gk.caseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1003.006"}, capEvents(combined)))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 10: zerologon-netlogon-abuse ----------

type zerologonNetlogonAbuseRule struct{}

func (zerologonNetlogonAbuseRule) ID() string { return "zerologon-netlogon-abuse" }

func (zerologonNetlogonAbuseRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventAccountChange,
		model.EventServiceMessage,
		model.EventLogonSuccess,
		model.EventDirectoryServiceAccess,
	}}
}

const (
	zerologon5805Threshold = 5
	zerologon5805Window    = 5 * time.Minute
)

func isNetlogonSecureChannelEvent(e model.Event) bool {
	if e.EventType != model.EventServiceMessage {
		return false
	}
	if e.Extra["category"] == "netlogon_secure_channel" {
		return true
	}
	prov := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["event_provider"], e.Provider)))
	return prov == "netlogon" || prov == "microsoft-windows-netlogon"
}

func (r zerologonNetlogonAbuseRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding

	type hostKey struct{ caseID, host string }
	has4742Anon := map[hostKey]bool{}

	type vulnKey struct {
		caseID, host, acct string
		eventID            int
	}
	vulnGroups := map[vulnKey][]model.Event{}
	var vulnOrder []vulnKey

	type fail5805Key struct{ caseID, host, acct string }
	fail5805Groups := map[fail5805Key][]model.Event{}
	var fail5805Order []fail5805Key

	// Collect corroboration signals for Security 4742 by ANONYMOUS LOGON:
	// routine AD 30-day machine password rotations, dcpromo, and Linux SSSD
	// domain joins emit 4742 events by ANONYMOUS LOGON on every Domain
	// Controller. Require hard exploitation corroboration within +/-10 minutes
	// on the same host: remote NTLM 4624 logon as the modified machine account,
	// Netlogon 5805/5827-5829, or DCSync 4662 DS-Replication-Get-Changes-All.
	var anon4742Events []model.Event
	netlogonByHost := map[hostKey][]model.Event{}
	dcsyncAllByHost := map[hostKey][]model.Event{}
	remoteNTLMLogonByHost := map[hostKey][]model.Event{}

	for _, e := range events {
		hk := hostKey{e.CaseID, strings.ToUpper(strings.TrimSpace(e.Host))}
		switch e.EventType {
		case model.EventAccountChange:
			if (e.EventID == 4742 || e.Extra["action"] == "computer_modified") && isAnonymousLogonUser(e.User) {
				anon4742Events = append(anon4742Events, e)
			}

		case model.EventLogonSuccess:
			if e.EventID == 4624 && strings.EqualFold(strings.TrimSpace(e.Extra["auth_package"]), "NTLM") && isRemoteIPAddr(e.NetworkSource) {
				u := stripAccountDomain(e.User)
				if strings.HasSuffix(u, "$") {
					remoteNTLMLogonByHost[hk] = append(remoteNTLMLogonByHost[hk], e)
				}
			}

		case model.EventDirectoryServiceAccess:
			if e.EventID == 4662 && strings.Contains(strings.ToLower(e.Extra["properties"]), "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2") {
				dcsyncAllByHost[hk] = append(dcsyncAllByHost[hk], e)
			}

		case model.EventServiceMessage:
			if !isNetlogonSecureChannelEvent(e) {
				continue
			}
			acct := strings.TrimSpace(firstNonEmptyStr(e.Extra["machine_account"], e.Extra["computer_name"], e.User))
			switch e.EventID {
			case 5827, 5828, 5829:
				netlogonByHost[hk] = append(netlogonByHost[hk], e)
				vk := vulnKey{
					caseID:  e.CaseID,
					host:    hk.host,
					acct:    strings.ToLower(acct),
					eventID: e.EventID,
				}
				if _, exists := vulnGroups[vk]; !exists {
					vulnOrder = append(vulnOrder, vk)
				}
				vulnGroups[vk] = append(vulnGroups[vk], e)
			case 5805:
				netlogonByHost[hk] = append(netlogonByHost[hk], e)
				fk := fail5805Key{
					caseID: e.CaseID,
					host:   hk.host,
					acct:   strings.ToLower(acct),
				}
				if _, exists := fail5805Groups[fk]; !exists {
					fail5805Order = append(fail5805Order, fk)
				}
				fail5805Groups[fk] = append(fail5805Groups[fk], e)
			}
		}
	}

	for _, e := range anon4742Events {
		hk := hostKey{e.CaseID, strings.ToUpper(strings.TrimSpace(e.Host))}
		rawTarget := firstNonEmptyStr(e.Extra["object_name"], e.Extra["target_user_name"])
		targetLower := strings.ToLower(stripAccountDomain(rawTarget))

		var corrob []string
		supporting := []model.Event{e}
		for _, nl := range netlogonByHost[hk] {
			if withinTimeWindow(e.Timestamp, nl.Timestamp, zerologonCorroborationWindow) {
				corrob = append(corrob, fmt.Sprintf("Netlogon Event %d", nl.EventID))
				supporting = append(supporting, nl)
				break
			}
		}
		for _, lg := range remoteNTLMLogonByHost[hk] {
			if targetLower != "" && strings.ToLower(stripAccountDomain(lg.User)) != targetLower {
				continue
			}
			if withinTimeWindow(e.Timestamp, lg.Timestamp, zerologonCorroborationWindow) {
				corrob = append(corrob, fmt.Sprintf("remote NTLM 4624 logon as %s from %s", lg.User, lg.NetworkSource))
				supporting = append(supporting, lg)
				break
			}
		}
		for _, dc := range dcsyncAllByHost[hk] {
			if withinTimeWindow(e.Timestamp, dc.Timestamp, zerologonCorroborationWindow) {
				corrob = append(corrob, "DCSync 4662 DS-Replication-Get-Changes-All")
				supporting = append(supporting, dc)
				break
			}
		}
		if len(corrob) == 0 {
			continue
		}
		has4742Anon[hk] = true
		sortEventsChrono(supporting)
		target := orDash(rawTarget)
		title := fmt.Sprintf("Zerologon (CVE-2020-1472) indicator: ANONYMOUS LOGON modified computer account %s on %s", target, orDash(e.Host))
		desc := fmt.Sprintf(
			"Security Event 4742 on host %s at %s recorded computer account %q being modified by ANONYMOUS LOGON (PasswordLastSet: %s), corroborated within 10 minutes by: %s. "+
				"A Domain Controller computer account modified by ANONYMOUS LOGON paired with remote NTLM machine-account logon, DCSync replication, or Netlogon 5805/5827-5829 is a high-confidence signature of Zerologon (CVE-2020-1472).",
			orDash(e.Host), fmtTime(e.Timestamp), target, orDash(e.Extra["password_last_set"]), strings.Join(corrob, "; "))
		out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1068", "T1210"}, capEvents(supporting)))
	}

	sort.Slice(vulnOrder, func(i, j int) bool {
		if vulnOrder[i].caseID != vulnOrder[j].caseID {
			return vulnOrder[i].caseID < vulnOrder[j].caseID
		}
		if vulnOrder[i].host != vulnOrder[j].host {
			return vulnOrder[i].host < vulnOrder[j].host
		}
		if vulnOrder[i].eventID != vulnOrder[j].eventID {
			return vulnOrder[i].eventID < vulnOrder[j].eventID
		}
		return vulnOrder[i].acct < vulnOrder[j].acct
	})
	for _, vk := range vulnOrder {
		evs := vulnGroups[vk]
		sortEventsChrono(evs)
		first := evs[0]
		acct := orDash(firstNonEmptyStr(first.Extra["machine_account"], first.Extra["computer_name"], first.User))
		conf := model.ConfidenceMedium
		statusLabel := "denied vulnerable Netlogon secure channel"
		if vk.eventID == 5829 {
			conf = model.ConfidenceHigh
			statusLabel = "allowed vulnerable Netlogon secure channel"
		} else if has4742Anon[hostKey{vk.caseID, vk.host}] {
			conf = model.ConfidenceHigh
		}
		title := fmt.Sprintf("Netlogon %s (Event %d, CVE-2020-1472) for %s on %s", statusLabel, vk.eventID, acct, orDash(first.Host))
		desc := fmt.Sprintf(
			"System/NETLOGON Event %d on host %s recorded %d %s event(s) for account %q (%s to %s). "+
				"Netlogon Events 5827, 5828, and 5829 track vulnerable Netlogon secure-channel attempts associated with CVE-2020-1472 (Zerologon) exploitation or non-compliant legacy devices.",
			vk.eventID, orDash(first.Host), len(evs), statusLabel, acct,
			fmtTime(evs[0].Timestamp), fmtTime(evs[len(evs)-1].Timestamp))
		out = append(out, newFinding(vk.caseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1068", "T1210"}, capEvents(evs)))
	}

	sort.Slice(fail5805Order, func(i, j int) bool {
		if fail5805Order[i].caseID != fail5805Order[j].caseID {
			return fail5805Order[i].caseID < fail5805Order[j].caseID
		}
		if fail5805Order[i].host != fail5805Order[j].host {
			return fail5805Order[i].host < fail5805Order[j].host
		}
		return fail5805Order[i].acct < fail5805Order[j].acct
	})
	for _, fk := range fail5805Order {
		evs := fail5805Groups[fk]
		if len(evs) < zerologon5805Threshold {
			continue
		}
		sortEventsChrono(evs)
		var bestBurst []model.Event
		for i := range evs {
			j := i
			for j < len(evs) {
				if !evs[i].Timestamp.IsZero() && !evs[j].Timestamp.IsZero() && evs[j].Timestamp.Sub(evs[i].Timestamp) > zerologon5805Window {
					break
				}
				j++
			}
			if j-i > len(bestBurst) {
				bestBurst = evs[i:j]
			}
		}
		if len(bestBurst) < zerologon5805Threshold {
			continue
		}
		first := bestBurst[0]
		acct := orDash(firstNonEmptyStr(first.Extra["machine_account"], first.Extra["computer_name"], first.User))
		conf := model.ConfidenceMedium
		if len(bestBurst) >= 10 || has4742Anon[hostKey{fk.caseID, fk.host}] {
			conf = model.ConfidenceHigh
		}
		title := fmt.Sprintf("Burst of %d Netlogon 5805 session-setup failures for %s on %s (possible CVE-2020-1472)", len(bestBurst), acct, orDash(first.Host))
		desc := fmt.Sprintf(
			"System/NETLOGON recorded %d rapid Event 5805 session-setup failures for account %q on host %s within 5 minutes (%s to %s). "+
				"Rapid Netlogon 5805 bursts against a computer or Domain Controller account are a known brute-force signature of Zerologon (CVE-2020-1472) exploitation attempts.",
			len(bestBurst), acct, orDash(first.Host),
			fmtTime(bestBurst[0].Timestamp), fmtTime(bestBurst[len(bestBurst)-1].Timestamp))
		out = append(out, newFinding(fk.caseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1068", "T1210"}, capEvents(bestBurst)))
	}

	sortExtFindings(out)
	return out
}

// ---------- Rule 11: bits-suspicious-download ----------

type bitsSuspiciousDownloadRule struct{}

func (bitsSuspiciousDownloadRule) ID() string { return "bits-suspicious-download" }

func (bitsSuspiciousDownloadRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventBITSTransfer,
		model.EventNetworkConnection,
	}}
}

var bitsBenignDomains = []string{
	"windowsupdate.com",
	"microsoft.com",
	"msedge.net",
	"sfx.ms",
	"live.com",
	"msecnd.net",
	"msocdn.com",
	"office.net",
	"office.com",
	"visualstudio.com",
	"windows.net",
	"gvt1.com",
	"google.com",
	"mozilla.org",
	"digicert.com",
	"windows.com",
	"azureedge.net",
	"officecdn.microsoft.com",
}

var bitsSuspiciousExts = map[string]bool{
	".exe": true, ".dll": true, ".ps1": true, ".bat": true, ".cmd": true,
	".vbs": true, ".hta": true, ".msi": true, ".zip": true, ".7z": true,
	".rar": true, ".cab": true, ".iso": true, ".scr": true, ".pif": true,
	".lnk": true,
}

var bitsExecHighConfExts = map[string]bool{
	".exe": true, ".dll": true, ".ps1": true, ".bat": true, ".cmd": true,
	".vbs": true, ".hta": true, ".msi": true, ".scr": true, ".pif": true,
	".lnk": true,
}

func isBenignBITSHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" {
		return false
	}
	for _, dom := range bitsBenignDomains {
		if h == dom || strings.HasSuffix(h, "."+dom) {
			return true
		}
	}
	return false
}

func pathExtLower(p string) string {
	base := strings.ToLower(winPathBase(p))
	dot := strings.LastIndex(base, ".")
	if dot <= 0 {
		return ""
	}
	return base[dot:]
}

func (r bitsSuspiciousDownloadRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, host, url string }
	type group struct {
		host      string
		url       string
		events    []model.Event
		reasons   map[string]bool
		localPath string
		highConf  bool
	}
	groups := map[groupKey]*group{}
	var order []groupKey

	for _, e := range events {
		if e.EventType != model.EventBITSTransfer && e.Extra["bits_event_id"] == "" {
			continue
		}
		// Persistent qmgr.db / qmgr*.dat queue records are owned exclusively by
		// bits-qmgr-suspicious-job so NotifyCmdLine persistence and queue downloads
		// never duplicate findings with BITS-Client EVTX rules.
		if e.ArtifactType == model.ArtifactWindowsBITSQmgr {
			continue
		}
		remoteURL := strings.TrimSpace(firstNonEmptyStr(e.Extra["remote_url"], e.Extra["url"]))
		if remoteURL == "" {
			continue
		}
		u, err := url.Parse(remoteURL)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(u.Hostname()))
		if isBenignBITSHost(host) {
			continue
		}

		var reasons []string
		highConf := false

		urlExt := pathExtLower(u.Path)
		localPath := strings.TrimSpace(firstNonEmptyStr(e.Extra["local_path"], e.FilePath))
		localExt := pathExtLower(localPath)

		if bitsSuspiciousExts[urlExt] {
			reasons = append(reasons, fmt.Sprintf("downloads %s payload", urlExt))
			if bitsExecHighConfExts[urlExt] {
				highConf = true
			}
		} else if bitsSuspiciousExts[localExt] {
			reasons = append(reasons, fmt.Sprintf("writes %s local file", localExt))
			if bitsExecHighConfExts[localExt] {
				highConf = true
			}
		}

		if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
			reasons = append(reasons, fmt.Sprintf("fetches directly from raw IPv4 host %s", host))
			highConf = true
		}
		if port := strings.TrimSpace(u.Port()); port != "" && port != "80" && port != "443" {
			reasons = append(reasons, fmt.Sprintf("uses non-standard port %s", port))
		}
		if len(reasons) == 0 {
			continue
		}

		k := groupKey{
			caseID: e.CaseID,
			host:   strings.ToUpper(strings.TrimSpace(e.Host)),
			url:    strings.ToLower(remoteURL),
		}
		g := groups[k]
		if g == nil {
			g = &group{
				host:    strings.TrimSpace(e.Host),
				url:     remoteURL,
				reasons: map[string]bool{},
			}
			groups[k] = g
			order = append(order, k)
		}
		g.events = append(g.events, e)
		for _, rsn := range reasons {
			g.reasons[rsn] = true
		}
		if g.localPath == "" && localPath != "" {
			g.localPath = localPath
		}
		if highConf {
			g.highConf = true
		}
	}

	sort.Slice(order, func(i, j int) bool {
		if order[i].caseID != order[j].caseID {
			return order[i].caseID < order[j].caseID
		}
		if order[i].host != order[j].host {
			return order[i].host < order[j].host
		}
		return order[i].url < order[j].url
	})

	var out []model.Finding
	for _, k := range order {
		g := groups[k]
		sortEventsChrono(g.events)
		conf := model.ConfidenceMedium
		if g.highConf {
			conf = model.ConfidenceHigh
		}
		safeURL := truncate(cmdsem.Redact(g.url), 220)
		localNote := ""
		if g.localPath != "" {
			localNote = fmt.Sprintf(" Local path: %q.", truncate(cmdsem.Redact(g.localPath), 200))
		}
		title := fmt.Sprintf("Suspicious BITS background download (%s) on %s", safeURL, orDash(g.host))
		desc := fmt.Sprintf(
			"BITS-Client Operational logs on host %s recorded %d suspicious transfer event(s) for URL %q (%s to %s): %s.%s "+
				"Attackers routinely abuse BITS (bitsadmin / Start-BitsTransfer) to stealthily stage payloads from raw IP addresses, non-standard ports, or third-party servers.",
			orDash(g.host), len(g.events), safeURL,
			fmtTime(g.events[0].Timestamp), fmtTime(g.events[len(g.events)-1].Timestamp),
			strings.Join(sortedKeys(g.reasons), "; "), localNote)
		out = append(out, newFinding(k.caseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1197", "T1105"}, capEvents(g.events)))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 12: suspicious-lnk-execution ----------

type suspiciousLNKExecutionRule struct{}

func (suspiciousLNKExecutionRule) ID() string { return "suspicious-lnk-execution" }

func (suspiciousLNKExecutionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventLnkTargetCreated,
		model.EventLnkTargetModified,
		model.EventLnkTargetAccessed,
	}}
}

var lnkDoubleExtDecoys = []string{
	".pdf.lnk", ".doc.lnk", ".docx.lnk", ".xls.lnk", ".xlsx.lnk",
	".ppt.lnk", ".pptx.lnk", ".txt.lnk", ".jpg.lnk", ".jpeg.lnk",
	".png.lnk", ".mp4.lnk", ".zip.lnk", ".rtf.lnk",
}

var (
	lnkPSFlagRe        = regexp.MustCompile(`(?i)(?:^|\s)(?:-enc(?:odedcommand)?|-ec|-en|-e|-w(?:indowstyle)?\s+hidden|-ep\s+bypass|-exec(?:utionpolicy)?\s+bypass)(?:\s|$)`)
	lnkPSPayloadRe     = regexp.MustCompile(`(?i)(?:\biex\b|\binvoke-expression\b|\bdownloadstring\b|\bdownloadfile\b|\bfrombase64string\b|https?://)`)
	lnkAlwaysLOLBinSet = map[string]bool{
		"mshta.exe": true, "wscript.exe": true, "cscript.exe": true,
		"rundll32.exe": true, "regsvr32.exe": true, "certutil.exe": true,
		"bitsadmin.exe": true,
	}
	lnkArgLOLBinRe   = regexp.MustCompile(`(?i)(?:^|[\s"'\\/;,&|])(mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|forfiles)(?:\.exe)?(?:$|[\s"'/;,&|])`)
	lnkCmdFlagRe     = regexp.MustCompile(`(?i)(?:^|\s)/[ck](?:\s|$)`)
	lnkCmdSuspicious = regexp.MustCompile(`(?i)(?:https?://|ftp://|\\\\[^\s\\]+\\|\.(?:ps1|vbs|vbe|js|jse|hta|bat|cmd)\b|\b(?:powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|curl|wget|msiexec|forfiles|ssh)\b|\\temp\\|%temp%|%tmp%|\\public\\|\\appdata\\|%appdata%|%localappdata%|\\programdata\\|%programdata%)`)
)

func matchSuspiciousLNK(lnkName, target, args string) (reasons []string, highConf bool) {
	baseLNK := strings.ToLower(winPathBase(lnkName))
	targetBase := strings.ToLower(winPathBase(target))
	targetExt := pathExtLower(target)
	argsTrim := strings.TrimSpace(args)
	argsLower := strings.ToLower(argsTrim)

	// a) Double-extension masquerading (e.g. Invoice.pdf.lnk pointing at an
	// executable/LOLBin or carrying arguments, NOT a benign Windows Recent
	// folder shortcut pointing directly to a matching .pdf document with no args).
	for _, decoy := range lnkDoubleExtDecoys {
		if strings.HasSuffix(baseLNK, decoy) {
			decoyDocExt := strings.TrimSuffix(decoy, ".lnk")
			benignRecentDoc := argsTrim == "" && targetExt == decoyDocExt
			if !benignRecentDoc {
				reasons = append(reasons, fmt.Sprintf("double-extension masquerading (%s)", decoy))
				if target != "" || argsTrim != "" {
					highConf = true
				}
			}
			break
		}
	}

	// b) LOLBin / proxy / script execution in target or arguments.
	switch targetBase {
	case "ssh.exe", "ssh":
		if strings.Contains(argsLower, "permitlocalcommand") || strings.Contains(argsLower, "proxycommand") {
			reasons = append(reasons, "ssh.exe proxy/local-command execution")
			highConf = true
		}
	case "powershell.exe", "pwsh.exe", "powershell", "pwsh":
		if argsTrim != "" && (lnkPSFlagRe.MatchString(argsTrim) || lnkPSPayloadRe.MatchString(argsTrim) ||
			strings.Contains(argsLower, "hidden") || strings.Contains(argsLower, "bypass")) {
			reasons = append(reasons, "PowerShell obfuscated/hidden/download execution")
			highConf = true
		}
	case "msiexec.exe", "msiexec":
		if strings.Contains(argsLower, "http://") || strings.Contains(argsLower, "https://") {
			reasons = append(reasons, "msiexec remote URL installation")
			highConf = true
		}
	case "forfiles.exe", "forfiles":
		if argsTrim != "" {
			reasons = append(reasons, "forfiles LOLBin command execution")
			highConf = true
		}
	case "conhost.exe", "conhost":
		if strings.Contains(argsLower, "--headless") {
			reasons = append(reasons, "conhost --headless hidden execution")
			highConf = true
		}
	case "cmd.exe", "cmd":
		if lnkCmdFlagRe.MatchString(argsTrim) && lnkCmdSuspicious.MatchString(argsTrim) {
			reasons = append(reasons, "cmd.exe /c invoking script/URL/LOLBin/staging path")
			highConf = true
		}
	default:
		if lnkAlwaysLOLBinSet[targetBase] {
			reasons = append(reasons, fmt.Sprintf("LOLBin target %s", targetBase))
			highConf = true
		}
	}

	// Also catch LOLBins / ssh proxy / conhost --headless / scripted PowerShell
	// chained inside arguments regardless of the outer target binary.
	if argsTrim != "" && len(reasons) == 0 {
		switch {
		case strings.Contains(argsLower, "permitlocalcommand") || strings.Contains(argsLower, "proxycommand"):
			reasons = append(reasons, "ssh PermitLocalCommand/ProxyCommand in shortcut arguments")
			highConf = true
		case strings.Contains(argsLower, "--headless") && strings.Contains(argsLower, "conhost"):
			reasons = append(reasons, "conhost --headless in shortcut arguments")
			highConf = true
		case lnkArgLOLBinRe.MatchString(argsTrim):
			reasons = append(reasons, "LOLBin invocation in shortcut arguments")
			highConf = true
		case (strings.Contains(argsLower, "powershell") || strings.Contains(argsLower, "pwsh")) &&
			(lnkPSFlagRe.MatchString(argsTrim) || lnkPSPayloadRe.MatchString(argsTrim)):
			reasons = append(reasons, "scripted PowerShell invocation in shortcut arguments")
			highConf = true
		}
	}

	return reasons, highConf
}

func (r suspiciousLNKExecutionRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, host, lnk, target, args string }
	type group struct {
		host     string
		lnk      string
		target   string
		args     string
		events   []model.Event
		reasons  map[string]bool
		highConf bool
	}
	groups := map[groupKey]*group{}
	var order []groupKey

	for _, e := range events {
		if e.EventType != model.EventLnkTargetCreated &&
			e.EventType != model.EventLnkTargetModified &&
			e.EventType != model.EventLnkTargetAccessed {
			continue
		}
		if e.ArtifactType != "" && e.ArtifactType != model.ArtifactLNK {
			continue
		}
		lnkName := firstNonEmptyStr(e.Extra["lnk_path"], e.FilePath, e.Extra["source_file"])
		target := firstNonEmptyStr(e.Extra["target_path"], e.Extra["local_base_path"], e.Extra["link_info_path"], e.Extra["id_list_path"], e.Extra["relative_path"])
		args := strings.TrimSpace(firstNonEmptyStr(e.Extra["command_line_arguments"], e.CommandLine))

		reasons, highConf := matchSuspiciousLNK(lnkName, target, args)
		if len(reasons) == 0 {
			continue
		}

		k := groupKey{
			caseID: e.CaseID,
			host:   strings.ToUpper(strings.TrimSpace(e.Host)),
			lnk:    strings.ToLower(strings.TrimSpace(lnkName)),
			target: strings.ToLower(strings.TrimSpace(target)),
			args:   strings.ToLower(args),
		}
		g := groups[k]
		if g == nil {
			g = &group{
				host:    strings.TrimSpace(e.Host),
				lnk:     lnkName,
				target:  target,
				args:    args,
				reasons: map[string]bool{},
			}
			groups[k] = g
			order = append(order, k)
		}
		g.events = append(g.events, e)
		for _, rsn := range reasons {
			g.reasons[rsn] = true
		}
		if highConf {
			g.highConf = true
		}
	}

	sort.Slice(order, func(i, j int) bool {
		if order[i].caseID != order[j].caseID {
			return order[i].caseID < order[j].caseID
		}
		if order[i].host != order[j].host {
			return order[i].host < order[j].host
		}
		if order[i].lnk != order[j].lnk {
			return order[i].lnk < order[j].lnk
		}
		return order[i].target < order[j].target
	})

	var out []model.Finding
	for _, k := range order {
		g := groups[k]
		sortEventsChrono(g.events)
		conf := model.ConfidenceMedium
		if g.highConf {
			conf = model.ConfidenceHigh
		}
		safeLNK := orDash(truncate(cmdsem.Redact(g.lnk), 160))
		safeTarget := orDash(truncate(cmdsem.Redact(g.target), 200))
		argsNote := ""
		if g.args != "" {
			argsNote = fmt.Sprintf(" Arguments: %q.", truncate(cmdsem.Redact(g.args), 220))
		}
		title := fmt.Sprintf("Suspicious Windows shortcut (.lnk) payload: %s on %s", safeLNK, orDash(g.host))
		desc := fmt.Sprintf(
			"Windows shortcut %q on host %s targets %q and matched malicious shortcut indicator(s): %s.%s "+
				"Weaponized .lnk shortcuts masquerading as documents or invoking LOLBins/script interpreters are a common initial-access and execution-lure mechanism. "+
				"Note: .lnk metadata records shortcut configuration and target file timestamps, not proof of execution; corroborate with EVTX 4688, Sysmon, Prefetch, and UserAssist.",
			safeLNK, orDash(g.host), safeTarget, strings.Join(sortedKeys(g.reasons), "; "), argsNote)
		out = append(out, newFinding(k.caseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1204.002"}, capEvents(g.events)))
	}
	sortExtFindings(out)
	return out
}

func init() {
	ruleDocs["offensive-tool-execution"] = RuleDoc{
		Title:          "Known offensive security or credential-theft tool execution observed",
		Detects:        "Execution or presence artifacts (ProcessCreate, Prefetch, Shimcache, Amcache, UserAssist, BAM/DAM, Windows LNK shortcuts, and Jump Lists) whose executable basename matches well-known offensive or Active Directory attack utilities (such as Rubeus, Mimikatz, SharpHound, BloodHound, Certify, Certipy, SharpGPOAbuse, PrintSpoofer, GodPotato/SweetPotato/JuicyPotato/RoguePotato/EfsPotato, SeManageVolumeExploit, CredentialsFileView, SecretsDump, PyPyKatz, Seatbelt, SharpUp, ADExplorer, Whisker, Nanodump, LaZagne, PsExec/PsExeSvc, Chisel, Ligolo, Advanced_IP_Scanner, NetScan, Kerbrute, Inveigh, WinPEAS, PowerView, or ProcDump targeting LSASS) on clean token boundaries.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Tool observed in an execution artifact (ProcessCreate, Prefetch, BAM/DAM, or UserAssist) rather than only presence/reference metadata (Shimcache, Amcache, LNK, or Jump List) (confidence to high)",
		},
		Basis:      "Known offensive credential-theft, privilege-escalation, and AD attack binaries rarely appear on production endpoints outside intrusion activity or authorized security testing; clean token-boundary matching, document-extension filtering, and LSASS command-line gating for dual-use ProcDump limit false positives even when EVTX logs have been cleared.",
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
		Title:          "NTDS.dit / registry hive extraction, ESENT ntdsutil IFM, or Volume Shadow Copy credential-dump activity",
		Detects:        "Filesystem creation/modification of ntds.dit outside legitimate Windows NTDS/WinSxS/System32 template locations, SYSTEM/SAM/SECURITY hive copies in user-writable staging directories, explicit ntdsutil/vssadmin/diskshadow/esentutl/wmic shadow-creation commands, Security 4663 access to ntds.dit or SAM/SYSTEM/SECURITY hives, Application/ESENT 325/326/327 NTDS database activity outside \\Windows\\NTDS\\ or paired with VSS telemetry, or Volume Shadow Copy mounts corroborated by credential-dump artifacts.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceHigh,
		MaxConfidence:  model.ConfidenceHigh,
		Basis:          "Routine Volume Shadow Copy service starts and generic shadow mounts without credential-dump evidence are common in backups and forensic collection and are excluded; explicit shadow-creation/IFM commands, Security 4663 credential-file access, ESENT 325/326/327 NTDS IFM activity, and staged copies of ntds.dit or SYSTEM/SAM/SECURITY hives strongly indicate offline credential dumping.",
		Techniques:     []string{"T1003.003", "T1003.002"},
	}

	ruleDocs["asrep-roasting-rc4-tgt"] = RuleDoc{
		Title:          "Kerberos AS-REP Roasting (RC4 TGT without pre-authentication)",
		Detects:        "Security Event 4768 recording a successful RC4-encrypted (0x17) Kerberos TGT request with PreAuthType=0 (Kerberos pre-authentication disabled) for a non-machine account.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceHigh,
		MaxConfidence:  model.ConfidenceHigh,
		Basis:          "Successful RC4 TGT issuance with pre-authentication disabled for a user account is the direct Active Directory audit signature of AS-REP Roasting (offline credential cracking).",
		Techniques:     []string{"T1558.004"},
	}

	ruleDocs["powershell-sandbox-vm-evasion"] = RuleDoc{
		Title:          "PowerShell anti-VM / sandbox evasion checks observed",
		Detects:        "PowerShell script blocks (4104/4103), ConsoleHost history, or transcripts containing explicit anti-VM functions (Check-VM, Test-VM, Detect-VM, Get-VMCheck) or hardware/BIOS/registry fingerprinting (Win32_ComputerSystem, Win32_BIOS, Win32_BaseBoard, Win32_DiskDrive, HARDWARE\\DESCRIPTION\\System, SystemBiosVersion, VideoBiosVersion) combined with hypervisor vendor checks.",
		BaseSeverity:   model.SeverityMedium,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Explicit anti-VM helper function or multiple distinct hypervisor vendor checks (>= 2) observed (severity and confidence to high)",
		},
		Basis:      "Single hardware-plus-vendor checks can occasionally appear in IT inventory scripts and start at medium; explicit anti-VM functions or multi-hypervisor vendor checks are high-signal sandbox evasion.",
		Techniques: []string{"T1497.001"},
	}

	ruleDocs["suspicious-runmru-command"] = RuleDoc{
		Title:          "Suspicious Windows Run dialog (RunMRU) command (ClickFix / LOLBin execution lure)",
		Detects:        "Explorer RunMRU entries invoking mshta, powershell/pwsh, curl, certutil, bitsadmin, or HTTP/HTTPS URLs.",
		BaseSeverity:   model.SeverityMedium,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceLow,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Command invokes mshta, curl, certutil, bitsadmin, an HTTP/HTTPS URL, or PowerShell/pwsh with arguments (severity to high; confidence to medium or high)",
		},
		Basis:      "Bare PowerShell launches from Win+R can be routine administrative work and stay medium/low; URLs, downloaders, mshta, or scripted PowerShell commands typed into the Run dialog strongly indicate ClickFix / Fake CAPTCHA social-engineering compromise.",
		Techniques: []string{"T1204.002", "T1059"},
	}

	ruleDocs["uac-bypass-registry"] = RuleDoc{
		Title:          "UAC auto-elevation bypass registry hijack detected",
		Detects:        "Per-user Software\\Classes hijack keys (ms-settings, mscfile, exefile, Folder, or AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2 Shell\\Open\\command and DelegateExecute) in registry hives, RECmd exports, or Sysmon 12/13 events.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Hijack key carries explicit command value data or was captured in real-time Sysmon Event 12/13 telemetry (confidence to high)",
		},
		Basis:      "Per-user Software\\Classes handler overrides for fodhelper, eventvwr, sdclt, and wsreset have no legitimate everyday purpose and directly indicate UAC auto-elevation bypass attempts; machine-wide HKLM\\SOFTWARE\\Classes OS defaults are excluded.",
		Techniques: []string{"T1548.002"},
	}

	ruleDocs["adcs-certificate-abuse"] = RuleDoc{
		Title:          "Active Directory Certificate Services (ADCS) abuse indicator (ESC1/ESC4/ESC8)",
		Detects:        "ADCS template/security updates (Events 4899/4900 or Directory Service 5136 modifying pKICertificateTemplate / msPKI-Certificate-Name-Flag / pKIExtendedKeyUsage / nTSecurityDescriptor), certificate requests/issuance (Events 4886/4887) with explicit SAN/UPN overrides or targeting Administrator/DC identities, or web requests to /certsrv/certfnsh.asp or /certsrv/certnew.cer.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Certificate was issued (4887), template configuration/ACL was modified (4899/4900/5136), or ADCS Web Enrollment returned a 2xx HTTP response (confidence to high)",
		},
		Basis:      "Template misconfiguration tampering, enrollee-supplied SAN overrides targeting privileged accounts, and ADCS Web Enrollment relay requests are high-signal indicators of ADCS privilege escalation.",
		Techniques: []string{"T1649"},
	}

	ruleDocs["dcsync-replication-abuse"] = RuleDoc{
		Title:          "DCSync Active Directory directory replication abuse",
		Detects:        "Security Event 4662 accessing DS-Replication-Get-Changes (1131f6aa-9c07-11d1-f79f-00c04fc2dcd2) or DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2) by a non-SYSTEM, non-service, non-machine principal, or by a machine account accompanied by a Security 4742 computer-account modification by ANONYMOUS LOGON.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"DS-Replication-Get-Changes-All requested or machine-account replication corroborated by ANONYMOUS LOGON 4742 (confidence to high)",
		},
		Basis:      "Active Directory replication extended rights are normally exercised only by Domain Controllers and SYSTEM/service principals; non-DC principals or Zerologon-compromised machine accounts invoking replication strongly indicate DCSync credential extraction.",
		Techniques: []string{"T1003.006"},
	}

	ruleDocs["zerologon-netlogon-abuse"] = RuleDoc{
		Title:          "Zerologon (CVE-2020-1472) / vulnerable Netlogon secure channel abuse",
		Detects:        "Security Event 4742 computer-account modification by ANONYMOUS LOGON, System NETLOGON Events 5827/5828/5829 (vulnerable Netlogon secure channel denied or allowed), or rapid bursts of >= 5 NETLOGON Event 5805 session-setup failures for the same account within 5 minutes.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"ANONYMOUS LOGON modified a computer account (4742), a vulnerable Netlogon channel was allowed (5829), or 5805 burst reached >= 10 failures / paired with 4742 (confidence to high)",
		},
		Basis:      "Anonymous computer-account password changes and vulnerable Netlogon secure-channel telemetry are the direct Domain Controller signatures of CVE-2020-1472 (Zerologon).",
		Techniques: []string{"T1068", "T1210"},
	}

	ruleDocs["bits-suspicious-download"] = RuleDoc{
		Title:          "Suspicious BITS background file transfer",
		Detects:        "BITS-Client Operational events (3/4/59/60) retrieving executable, script, DLL, or archive payloads, fetching from a raw IPv4 address, or connecting over a non-standard port outside routine Microsoft/Google/Mozilla/DigiCert update domains.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Transfer retrieves an executable/script payload or fetches directly from a raw IPv4 address (confidence to high)",
		},
		Basis:      "Exempting routine OS and browser update CDNs removes background noise while flagging BITS transfers used to stage malware payloads.",
		Techniques: []string{"T1197", "T1105"},
	}

	ruleDocs["suspicious-lnk-execution"] = RuleDoc{
		Title:          "Suspicious Windows shortcut (.lnk) masquerading or LOLBin execution",
		Detects:        "Windows .lnk shortcut artifacts exhibiting double-extension document masquerading (such as .pdf.lnk or .docx.lnk pointing to an executable/LOLBin) or invoking ssh PermitLocalCommand/ProxyCommand, obfuscated/hidden/download PowerShell, mshta, wscript, cscript, rundll32, regsvr32, certutil, bitsadmin, msiexec with HTTP/HTTPS, forfiles, conhost --headless, or cmd.exe /c targeting scripts, URLs, or staging directories.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Shortcut invokes a LOLBin/script payload or pairs a decoy double extension with a recorded target or arguments (confidence to high)",
		},
		Basis:      "Ordinary Start Menu, desktop, and Windows Recent document shortcuts are excluded; weaponized .lnk files masquerading as documents or invoking LOLBins strongly indicate phishing/initial-access execution lures.",
		Techniques: []string{"T1204.002"},
	}
}
