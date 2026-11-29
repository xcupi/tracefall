package detect

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

func windowsServerEnterpriseRules() []Rule {
	return []Rule{
		defenderTamperingRule{},
		iisWebshellExecutionRule{},
		adcsCertificateAbuseRule{},
		dnsServerPluginTamperingRule{},
	}
}

// ---------- Rule 1: defender-tampering ----------

type defenderTamperingRule struct{}

func (defenderTamperingRule) ID() string { return "defender-tampering" }

func (defenderTamperingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventAntimalwareConfigChange}}
}

var defenderHighRiskExts = map[string]bool{
	"exe": true, "dll": true, "ps1": true, "psm1": true,
	"bat": true, "cmd": true, "vbs": true, "vbe": true,
	"js": true, "jse": true, "hta": true, "scr": true,
	"msi": true, "sys": true, "com": true, "pif": true,
}

var defenderHighRiskProcs = map[string]bool{
	"powershell.exe": true, "pwsh.exe": true, "cmd.exe": true,
	"wscript.exe": true, "cscript.exe": true, "mshta.exe": true,
	"rundll32.exe": true, "regsvr32.exe": true, "certutil.exe": true,
	"bitsadmin.exe": true, "wmic.exe": true,
}

var defenderDisableTogglePaths = map[string]string{
	`real-time protection\disablerealtimemonitoring`: "DisableRealtimeMonitoring",
	`disableantispyware`:                             "DisableAntiSpyware",
	`disableantivirus`:                               "DisableAntiVirus",
	`real-time protection\disablebehaviormonitoring`: "DisableBehaviorMonitoring",
	`real-time protection\disableonaccessprotection`: "DisableOnAccessProtection",
	`real-time protection\disableioavprotection`:     "DisableIOAVProtection",
	`real-time protection\disablescriptscanning`:     "DisableScriptScanning",
}

func (r defenderTamperingRule) Evaluate(events []model.Event) []model.Finding {
	type defender5007Key struct {
		caseID     string
		host       string
		kind       string
		normTarget string
	}
	type defender5007Entry struct {
		ev     model.Event
		target string
		newVal string
		sev    string
		conf   string
	}

	var out []model.Finding
	groups := map[defender5007Key][]defender5007Entry{}

	for _, e := range byType(events, model.EventAntimalwareConfigChange) {
		if e.ArtifactType != "" && e.ArtifactType != model.ArtifactWindowsEventLog {
			continue
		}
		if prov := e.Extra["event_provider"]; prov != "" && !strings.EqualFold(prov, "Microsoft-Windows-Windows Defender") {
			continue
		}
		if ch := e.Extra["event_channel"]; ch != "" && !strings.EqualFold(ch, "Microsoft-Windows-Windows Defender/Operational") {
			continue
		}

		switch e.EventID {
		case 5001, 5010, 5012:
			feature := "real-time protection"
			switch e.EventID {
			case 5010:
				feature = "spyware and unwanted software scanning"
			case 5012:
				feature = "virus scanning"
			}
			title := fmt.Sprintf("Windows Defender %s disabled (Event %d) on %s", feature, e.EventID, orDash(e.Host))
			desc := fmt.Sprintf(
				"Windows Defender Operational Event %d on host %s at %s recorded that %s was disabled. "+
					"Disabling endpoint protection is commonly associated with defense evasion prior to payload execution or ransomware deployment, "+
					"though authorized maintenance, Group Policy, or installation of third-party security software can also emit this event. "+
					"Corroborate with surrounding process-creation, PowerShell, and policy records.",
				e.EventID, orDash(e.Host), fmtTime(e.Timestamp), feature)
			out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1562.001"}, []model.Event{e}))

		case 5007:
			newVal := strings.TrimSpace(e.Extra["new_value"])
			kind, target, sev, conf, ok := classifyDefender5007Tampering(newVal)
			if !ok {
				continue
			}
			k := defender5007Key{
				caseID:     e.CaseID,
				host:       strings.ToLower(strings.TrimSpace(e.Host)),
				kind:       kind,
				normTarget: normalizeDefender5007Target(kind, target),
			}
			groups[k] = append(groups[k], defender5007Entry{
				ev:     e,
				target: target,
				newVal: newVal,
				sev:    sev,
				conf:   conf,
			})
		}
	}

	for k, entries := range groups {
		sort.Slice(entries, func(i, j int) bool {
			ti, tj := entries[i].ev.Timestamp, entries[j].ev.Timestamp
			if !ti.Equal(tj) {
				if ti.IsZero() {
					return false
				}
				if tj.IsZero() {
					return true
				}
				return ti.Before(tj)
			}
			if entries[i].ev.ID != entries[j].ev.ID {
				return entries[i].ev.ID < entries[j].ev.ID
			}
			return entries[i].newVal < entries[j].newVal
		})

		allEvents := make([]model.Event, len(entries))
		maxSev, maxConf := entries[0].sev, entries[0].conf
		for i, ent := range entries {
			allEvents[i] = ent.ev
			if defenderLevelRank(ent.sev) > defenderLevelRank(maxSev) {
				maxSev = ent.sev
			}
			if defenderConfRank(ent.conf) > defenderConfRank(maxConf) {
				maxConf = ent.conf
			}
		}

		rep := entries[0]
		first, last := timeRange(allEvents)
		safeTarget := truncate(cmdsem.Redact(rep.target), 200)
		safeNew := truncate(cmdsem.Redact(rep.newVal), 300)

		var title, desc string
		if len(allEvents) == 1 {
			title = fmt.Sprintf("Windows Defender tampering indicator (%s: %s) on %s", k.kind, safeTarget, orDash(rep.ev.Host))
			desc = fmt.Sprintf(
				"Windows Defender Operational Event 5007 on host %s at %s modified a security-sensitive Defender setting (%s: %q). "+
					"New recorded value: %s. "+
					"Adding exclusions or disabling real-time monitoring can impair malware detection, though authorized administrators and software deployment tools also configure exclusions. "+
					"This observation does not by itself establish who made the change or malicious intent.",
				orDash(rep.ev.Host), fmtTime(rep.ev.Timestamp), k.kind, safeTarget, safeNew)
		} else {
			title = fmt.Sprintf("Windows Defender tampering indicator (%s: %s) on %s (%d occurrences)", k.kind, safeTarget, orDash(rep.ev.Host), len(allEvents))
			desc = fmt.Sprintf(
				"Windows Defender Operational Event 5007 on host %s recorded %d occurrences of a security-sensitive Defender setting modification (%s: %q) between %s and %s. "+
					"Recorded value: %s. "+
					"Adding exclusions or disabling real-time monitoring can impair malware detection, though authorized administrators and software deployment tools also configure exclusions. "+
					"This observation does not by itself establish who made the change or malicious intent.",
				orDash(rep.ev.Host), len(allEvents), k.kind, safeTarget, fmtTime(first), fmtTime(last), safeNew)
		}

		f := newFinding(k.caseID, r.ID(), title, maxSev, maxConf, desc, []string{"T1562.001"}, capEvents(allEvents))
		f.FirstSeen, f.LastSeen = first, last
		out = append(out, f)
	}

	sortExtFindings(out)
	return out
}

func normalizeDefender5007Target(kind, target string) string {
	s := strings.ToLower(strings.TrimSpace(target))
	switch kind {
	case "path exclusion added", "policy path exclusion modified":
		s = strings.ReplaceAll(s, "/", `\`)
		if len(s) > 3 {
			s = strings.TrimRight(s, `\`)
		}
	case "extension exclusion added":
		s = strings.TrimPrefix(s, "*")
		s = strings.TrimPrefix(s, ".")
	case "process exclusion added":
		s = strings.ReplaceAll(s, "/", `\`)
	}
	return s
}

func defenderLevelRank(sev string) int {
	switch sev {
	case model.SeverityCritical:
		return 4
	case model.SeverityHigh:
		return 3
	case model.SeverityMedium:
		return 2
	case model.SeverityLow:
		return 1
	}
	return 0
}

func defenderConfRank(conf string) int {
	switch conf {
	case model.ConfidenceHigh:
		return 3
	case model.ConfidenceMedium:
		return 2
	case model.ConfidenceLow:
		return 1
	}
	return 0
}

func classifyDefender5007Tampering(newVal string) (kind, target, sev, conf string, ok bool) {
	if newVal == "" {
		return "", "", "", "", false
	}
	pathPart, valPart, _ := strings.Cut(newVal, "=")
	pathPart = strings.TrimSpace(pathPart)
	valPart = strings.TrimSpace(valPart)
	lowerPath := strings.ToLower(pathPart)

	// Only active HKLM Windows Defender registry values indicate an active exclusion
	// or disable toggle; "Default\..." indicates removal/reset to default.
	var rel, relLower string
	for _, root := range []string{
		`hklm\software\microsoft\windows defender\`,
		`hklm\software\policies\microsoft\windows defender\`,
	} {
		if strings.HasPrefix(lowerPath, root) {
			rel = pathPart[len(root):]
			relLower = lowerPath[len(root):]
			break
		}
	}
	if relLower == "" {
		return "", "", "", "", false
	}

	if label, found := defenderDisableTogglePaths[relLower]; found {
		if !isDefenderToggleEnabled(valPart) {
			return "", "", "", "", false
		}
		return "protection toggle disabled", label + "=" + valPart, model.SeverityHigh, model.ConfidenceHigh, true
	}
	if relLower == `features\tamperprotection` {
		if isDefenderTamperDisabled(valPart) {
			return "tamper protection disabled", "TamperProtection=" + valPart, model.SeverityHigh, model.ConfidenceHigh, true
		}
		return "", "", "", "", false
	}

	if strings.HasPrefix(relLower, `exclusions\paths\`) {
		excluded := strings.TrimSpace(rel[len(`exclusions\paths\`):])
		if excluded == "" {
			return "", "", "", "", false
		}
		sev = model.SeverityMedium
		if isBroadDefenderPathExclusion(excluded) {
			sev = model.SeverityHigh
		}
		return "path exclusion added", excluded, sev, model.ConfidenceMedium, true
	}
	if strings.HasPrefix(relLower, `exclusions\extensions\`) {
		excluded := strings.TrimSpace(rel[len(`exclusions\extensions\`):])
		if excluded == "" {
			return "", "", "", "", false
		}
		sev = model.SeverityMedium
		if isHighRiskDefenderExtension(excluded) {
			sev = model.SeverityHigh
		}
		return "extension exclusion added", excluded, sev, model.ConfidenceMedium, true
	}
	if strings.HasPrefix(relLower, `exclusions\processes\`) {
		excluded := strings.TrimSpace(rel[len(`exclusions\processes\`):])
		if excluded == "" {
			return "", "", "", "", false
		}
		sev = model.SeverityMedium
		if isHighRiskDefenderProcess(excluded) {
			sev = model.SeverityHigh
		}
		return "process exclusion added", excluded, sev, model.ConfidenceMedium, true
	}

	switch relLower {
	case `policy manager\excludedpaths`:
		if valPart == "" || isZeroHexOrDec(valPart) {
			return "", "", "", "", false
		}
		sev = model.SeverityMedium
		for _, tok := range splitPolicyExclusionTokens(valPart) {
			if isBroadDefenderPathExclusion(tok) {
				sev = model.SeverityHigh
				break
			}
		}
		return "policy path exclusion modified", valPart, sev, model.ConfidenceMedium, true
	case `policy manager\excludedextensions`:
		if valPart == "" || isZeroHexOrDec(valPart) {
			return "", "", "", "", false
		}
		sev = model.SeverityMedium
		for _, tok := range splitPolicyExclusionTokens(valPart) {
			if isHighRiskDefenderExtension(tok) {
				sev = model.SeverityHigh
				break
			}
		}
		return "policy extension exclusion modified", valPart, sev, model.ConfidenceMedium, true
	case `policy manager\excludedprocesses`:
		if valPart == "" || isZeroHexOrDec(valPart) {
			return "", "", "", "", false
		}
		sev = model.SeverityMedium
		for _, tok := range splitPolicyExclusionTokens(valPart) {
			if isHighRiskDefenderProcess(tok) {
				sev = model.SeverityHigh
				break
			}
		}
		return "policy process exclusion modified", valPart, sev, model.ConfidenceMedium, true
	}

	return "", "", "", "", false
}

func isDefenderToggleEnabled(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	if s == "1" || s == "true" {
		return true
	}
	if strings.HasPrefix(s, "0x") {
		trimmed := strings.TrimLeft(s[2:], "0")
		return trimmed == "1"
	}
	return false
}

func isDefenderTamperDisabled(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	if s == "0" || s == "4" || s == "false" {
		return true
	}
	if strings.HasPrefix(s, "0x") {
		trimmed := strings.TrimLeft(s[2:], "0")
		return trimmed == "" || trimmed == "4"
	}
	return false
}

func isZeroHexOrDec(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	if s == "0" {
		return true
	}
	if strings.HasPrefix(s, "0x") {
		return strings.TrimLeft(s[2:], "0") == ""
	}
	return false
}

func splitPolicyExclusionTokens(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool {
		return r == '|' || r == ';' || r == ','
	})
}

func isBroadDefenderPathExclusion(p string) bool {
	norm := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(p, "/", `\`)))
	norm = strings.TrimRight(norm, `\`)
	if norm == "" || norm == "*" || norm == "%systemdrive%" || norm == "%temp%" || norm == "%tmp%" || norm == "%userprofile%" {
		return true
	}
	// Bare drive roots such as "c:" or "d:"
	if len(norm) == 2 && norm[1] == ':' && norm[0] >= 'a' && norm[0] <= 'z' {
		return true
	}
	// Broad top-level or staging directories
	broadExact := []string{
		`c:\users`, `c:\users\public`, `c:\temp`, `c:\windows\temp`,
		`c:\programdata`, `c:\windows`, `c:\windows\system32`, `c:\perflogs`,
	}
	for _, b := range broadExact {
		if norm == b {
			return true
		}
	}
	broadSuffixes := []string{`\temp`, `\tmp`, `\users\public`, `\appdata`, `\appdata\local\temp`, `\programdata`}
	for _, suf := range broadSuffixes {
		if strings.HasSuffix(norm, suf) {
			return true
		}
	}
	return false
}

func isHighRiskDefenderExtension(ext string) bool {
	s := strings.ToLower(strings.TrimSpace(ext))
	s = strings.TrimPrefix(s, "*")
	s = strings.TrimPrefix(s, ".")
	return defenderHighRiskExts[s]
}

func isHighRiskDefenderProcess(proc string) bool {
	base := strings.ToLower(procBaseName(proc))
	return defenderHighRiskProcs[base]
}

// ---------- Rule 2: iis-webshell-execution ----------

type iisWebshellExecutionRule struct{}

func (iisWebshellExecutionRule) ID() string { return "iis-webshell-execution" }

func (iisWebshellExecutionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate}}
}

var webshellChildTools = map[string]bool{
	"cmd.exe":        true,
	"powershell.exe": true,
	"pwsh.exe":       true,
	"whoami.exe":     true,
	"net.exe":        true,
	"net1.exe":       true,
	"nltest.exe":     true,
	"certutil.exe":   true,
	"bitsadmin.exe":  true,
	"rundll32.exe":   true,
	"mshta.exe":      true,
	"wscript.exe":    true,
	"cscript.exe":    true,
	"curl.exe":       true,
	"wmic.exe":       true,
	"schtasks.exe":   true,
	"reg.exe":        true,
}

func procBaseName(p string) string {
	s := strings.TrimSpace(strings.Trim(p, `"`))
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	return filepath.Base(s)
}

func isWebServerWorkerProcess(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "w3wp.exe" || lower == "httpd.exe" {
		return true
	}
	return strings.HasPrefix(lower, "tomcat") && strings.HasSuffix(lower, ".exe")
}

func (r iisWebshellExecutionRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventProcessCreate) {
		parent := strings.ToLower(procBaseName(firstNonEmptyStr(e.ParentProcessName, e.ParentProcessPath)))
		if !isWebServerWorkerProcess(parent) {
			continue
		}
		child := strings.ToLower(procBaseName(firstNonEmptyStr(e.ProcessName, e.ProcessPath)))
		if !webshellChildTools[child] {
			continue
		}

		conf := model.ConfidenceMedium
		if strings.TrimSpace(e.CommandLine) != "" && e.ArtifactType != model.ArtifactMemoryAnalysis {
			conf = model.ConfidenceHigh
		}
		cmd := orDash(truncate(cmdsem.Redact(e.CommandLine), 300))
		title := fmt.Sprintf("Web server process %s spawned %s on %s", parent, child, orDash(e.Host))
		desc := fmt.Sprintf(
			"Web server worker process %s spawned %s (PID %d) on host %s (user %s) at %s. Command line: %s. "+
				"Web server processes launching shells, scripting engines, or recon/LOLBin utilities is a primary indicator of web shell execution or server-side command injection, "+
				"though specialized administrative web applications can occasionally spawn OS utilities. Corroborate with IIS/HTTP access logs and recently modified webroot files.",
			parent, child, e.PID, orDash(e.Host), orDash(e.User), fmtTime(e.Timestamp), cmd)
		out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1505.003"}, []model.Event{e}))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 3: adcs-certificate-abuse-indicator ----------

type adcsCertificateAbuseRule struct{}

func (adcsCertificateAbuseRule) ID() string { return "adcs-certificate-abuse-indicator" }

func (adcsCertificateAbuseRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventCertificateService}}
}

func extractADCSExplicitSANs(attrs string) []string {
	if strings.TrimSpace(attrs) == "" {
		return nil
	}
	lines := strings.FieldsFunc(attrs, func(r rune) bool {
		return r == '\r' || r == '\n' || r == ';'
	})
	var matched []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if !strings.HasPrefix(lower, "san:") {
			continue
		}
		val := strings.TrimSpace(trimmed[4:])
		if val == "" {
			continue
		}
		for _, part := range strings.Split(val, "&") {
			p := strings.TrimSpace(part)
			pl := strings.ToLower(p)
			if strings.HasPrefix(pl, "upn=") && strings.TrimSpace(p[4:]) != "" {
				matched = append(matched, p)
			} else if strings.HasPrefix(pl, "dns=") && strings.TrimSpace(p[4:]) != "" {
				matched = append(matched, p)
			}
		}
	}
	return matched
}

func (r adcsCertificateAbuseRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventCertificateService) {
		if e.EventID != 4886 && e.EventID != 4887 {
			continue
		}
		if e.ArtifactType != "" && e.ArtifactType != model.ArtifactWindowsEventLog {
			continue
		}
		sans := extractADCSExplicitSANs(e.Extra["attributes"])
		if len(sans) == 0 {
			continue
		}

		conf := model.ConfidenceMedium
		stage := "certificate request received (Event 4886)"
		if e.EventID == 4887 {
			conf = model.ConfidenceHigh
			stage = "certificate approved and issued (Event 4887)"
		}
		safeSAN := truncate(cmdsem.Redact(strings.Join(sans, ", ")), 200)
		tmpl := orDash(e.Extra["template"])
		reqID := orDash(e.Extra["request_id"])
		requester := orDash(firstNonEmptyStr(e.User, e.Extra["requester"]))

		title := fmt.Sprintf("ADCS explicit SAN override (%s) in %s by %s", safeSAN, stage, requester)
		desc := fmt.Sprintf(
			"ADCS %s on host %s at %s (request ID %s, requester %s, template %s) carried explicit Subject Alternative Name (SAN) attributes: %s. "+
				"Enrollee-supplied UPN or DNS SAN overrides on certificate requests are the primary server-side indicator of ADCS ESC1 privilege escalation, "+
				"though authorized web-server or service-certificate enrollments can also request custom DNS SANs. Verify whether the template permits enrollee-supplied subjects and whether %s was authorized for the requested identity.",
			stage, orDash(e.Host), fmtTime(e.Timestamp), reqID, requester, tmpl, safeSAN, requester)
		out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1649"}, []model.Event{e}))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 4: dns-server-plugin-tampering ----------

type dnsServerPluginTamperingRule struct{}

func (dnsServerPluginTamperingRule) ID() string { return "dns-server-plugin-tampering" }

func (dnsServerPluginTamperingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventDNSServerAudit}}
}

func (r dnsServerPluginTamperingRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventDNSServerAudit) {
		if e.EventID != 541 && e.EventID != 561 {
			continue
		}
		if e.ArtifactType != "" && e.ArtifactType != model.ArtifactWindowsEventLog {
			continue
		}
		setting := strings.TrimSpace(e.Extra["setting_name"])
		newVal := strings.TrimSpace(e.Extra["new_value"])
		oldVal := strings.TrimSpace(e.Extra["old_value"])
		if !strings.Contains(strings.ToLower(setting), "serverlevelplugindll") &&
			!strings.Contains(strings.ToLower(newVal), "serverlevelplugindll") {
			continue
		}
		// If an existing ServerLevelPluginDll value is being explicitly cleared, do not flag as plugin injection.
		if oldVal != "" && (newVal == "" || newVal == "-") {
			continue
		}

		conf := model.ConfidenceMedium
		if newVal != "" && newVal != "-" {
			conf = model.ConfidenceHigh
		}
		safeVal := orDash(truncate(cmdsem.Redact(newVal), 300))
		title := fmt.Sprintf("Windows DNS ServerLevelPluginDll modified (Event %d) on %s", e.EventID, orDash(e.Host))
		desc := fmt.Sprintf(
			"Windows DNS Server Audit Event %d on host %s at %s recorded modification of ServerLevelPluginDll to %q (actor %s). "+
				"Configuring ServerLevelPluginDll causes the Windows DNS Server service (typically running as SYSTEM on Domain Controllers) to load an arbitrary DLL on restart, a well-known privilege escalation and persistence technique. "+
				"Corroborate with DNS service restarts (System 7036/7045), dnscmd execution, and file creation at the target DLL path.",
			e.EventID, orDash(e.Host), fmtTime(e.Timestamp), safeVal, orDash(e.User))
		out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1574"}, []model.Event{e}))
	}
	sortExtFindings(out)
	return out
}
