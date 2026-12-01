package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

func windowsEvasionHardeningRules() []Rule {
	return []Rule{
		winDefenderOrLSAProtectionTampering{},
		winPowerShellAMSIOrHistoryEvasion{},
	}
}

// ---------- 1. Windows Defender, LSA Protection (RunAsPPL), or SafeBoot Tampering ----------

type winDefenderOrLSAProtectionTampering struct{}

func (winDefenderOrLSAProtectionTampering) ID() string {
	return "win-defender-or-lsa-protection-tampering"
}

func (winDefenderOrLSAProtectionTampering) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventPowerShellScript,
		model.EventPowerShellHistoryCommand,
		model.EventPowerShellTranscript,
		model.EventProcessCreate,
		model.EventRegistryPersistence,
		model.EventRegistryKeyLastWrite,
		model.EventRegistryRunKey,
	}}
}

var (
	winDefenderDisablePrefRe = regexp.MustCompile(`(?i)\bSet-MpPreference\b[^\r\n]*-(?:DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableBlockAtFirstSeen|DisableIOAVProtection|DisableScriptScanning|DisableIntrusionPreventionSystem|DisableArchiveScanning|DisableEmailScanning)\s+(?:\$true|1|true)\b`)
	winDefenderMAPSDisableRe = regexp.MustCompile(`(?i)\bSet-MpPreference\b[^\r\n]*(?:-MAPSReporting\s+(?:0|Disabled)\b|-SubmitSamplesConsent\s+(?:2|NeverSend)\b)`)
	winDefenderBroadExclRe   = regexp.MustCompile(`(?i)\b(?:Add|Set)-MpPreference\b[^\r\n]*-ExclusionPath\s+[^\r\n]*(?:["']?(?:[a-z]:\\(?:\s|$|["',;])|[a-z]:\\(?:windows|users|temp|programdata|perflogs|public)\b|\$env:(?:temp|tmp|appdata|localappdata|userprofile)|%(?:temp|tmp|appdata|localappdata|userprofile)%))`)
	winRunAsPPLDisableCmdRe  = regexp.MustCompile(`(?i)(?:Control\\Lsa\b[^\r\n]*\bRunAsPPL\b[^\r\n]*(?:/d\s+(?:0x)?0\b|-Value\s+(?:0x)?0\b|=\s*(?:0x)?0\b)|\bRunAsPPL\b[^\r\n]*(?:/d\s+(?:0x)?0\b|-Value\s+(?:0x)?0\b))`)
	winDefenderRegDisableRe  = regexp.MustCompile(`(?i)Windows Defender(?:\\Real-Time Protection)?\b[^\r\n]*(?:DisableAntiSpyware|DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableOnAccessProtection)\b[^\r\n]*(?:/d\s+(?:0x)?1\b|-Value\s+(?:0x)?1\b|=\s*(?:0x)?1\b)`)
	winBCDEditSafeBootSetRe  = regexp.MustCompile(`(?i)\bbcdedit(?:\.exe)?\b[^\r\n]*/set\b[^\r\n]*\bsafeboot\s+(?:network|minimal)\b`)
)

func matchDefenderOrLSATampering(text string) (reasons []string, critical bool) {
	if winDefenderDisablePrefRe.MatchString(text) {
		reasons = append(reasons, "Set-MpPreference disabling Windows Defender protection")
		critical = true
	}
	if winDefenderMAPSDisableRe.MatchString(text) {
		reasons = append(reasons, "Set-MpPreference disabling Defender cloud/MAPS reporting")
	}
	if winDefenderBroadExclRe.MatchString(text) {
		reasons = append(reasons, "MpPreference adding broad/staging exclusion path")
	}
	if winRunAsPPLDisableCmdRe.MatchString(text) {
		reasons = append(reasons, "LSA Protection (RunAsPPL) disabled via command")
		critical = true
	}
	if winDefenderRegDisableRe.MatchString(text) {
		reasons = append(reasons, "Windows Defender protection disabled via registry command")
		critical = true
	}
	if winBCDEditSafeBootSetRe.MatchString(text) {
		reasons = append(reasons, "bcdedit configured Safe Mode boot (safeboot) to bypass EDR/AV drivers")
		critical = true
	}
	return reasons, critical
}

func matchDefenderOrLSARegistryEvent(e model.Event) (reasons []string, critical bool) {
	regKey := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.RegistryPath, e.Extra["registry_key"], e.Extra["target_object"])))
	regVal := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["value_name"], e.Extra["registry_value"])))
	regData := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["registry_data"], e.Extra["details"], e.Extra["value_data"], e.Extra["data"])))

	if regKey == "" && regVal == "" {
		return nil, false
	}
	isZero := regData == "0" || regData == "0x0" || regData == "0x00000000" || regData == "dword (0x00000000)"
	isOne := regData == "1" || regData == "0x1" || regData == "0x00000001" || regData == "dword (0x00000001)"

	if strings.Contains(regKey, `control\lsa`) && (regVal == "runasppl" || strings.HasSuffix(regKey, `\runasppl`)) && isZero {
		return []string{"registry LSA Protection (Control\\Lsa\\RunAsPPL) set to 0"}, true
	}
	if strings.Contains(regKey, `windows defender`) && isOne {
		for _, tok := range []string{"disableantispyware", "disablerealtimemonitoring", "disablebehaviormonitoring", "disableonaccessprotection"} {
			if regVal == tok || strings.HasSuffix(regKey, `\`+tok) {
				return []string{fmt.Sprintf("registry Windows Defender setting %s set to 1", tok)}, true
			}
		}
	}
	return nil, false
}

func (r winDefenderOrLSAProtectionTampering) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct {
		caseID, host, reasonSig string
	}
	type group struct {
		events   []model.Event
		reasons  []string
		critical bool
		sample   string
	}
	groups := map[groupKey]*group{}

	for _, e := range events {
		var reasons []string
		var critical bool
		var sample string

		switch e.EventType {
		case model.EventPowerShellScript, model.EventPowerShellHistoryCommand, model.EventPowerShellTranscript, model.EventProcessCreate:
			text := strings.TrimSpace(firstNonEmptyStr(e.CommandLine, e.Extra["script_block"], e.Extra["command"]))
			if text == "" {
				continue
			}
			reasons, critical = matchDefenderOrLSATampering(text)
			sample = text
		case model.EventRegistryPersistence, model.EventRegistryKeyLastWrite, model.EventRegistryRunKey:
			reasons, critical = matchDefenderOrLSARegistryEvent(e)
			sample = firstNonEmptyStr(e.RegistryPath, e.Extra["target_object"]) + " " + firstNonEmptyStr(e.Extra["value_name"], e.Extra["registry_value"]) + "=" + firstNonEmptyStr(e.Extra["registry_data"], e.Extra["details"], e.Extra["value_data"])
		default:
			continue
		}
		if len(reasons) == 0 {
			continue
		}

		k := groupKey{
			caseID:    e.CaseID,
			host:      strings.ToLower(strings.TrimSpace(e.Host)),
			reasonSig: strings.Join(reasons, "|"),
		}
		g := groups[k]
		if g == nil {
			g = &group{reasons: reasons, critical: critical, sample: sample}
			groups[k] = g
		}
		if critical {
			g.critical = true
		}
		g.events = append(g.events, e)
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
		return keys[i].reasonSig < keys[j].reasonSig
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortEventsDeterministic(g.events)
		first, last := g.events[0], g.events[len(g.events)-1]
		sev := model.SeverityHigh
		if g.critical {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("Windows security control tampering: %s", g.reasons[0])
		desc := fmt.Sprintf(
			"Host %q%s (user %q) recorded %d event(s) matching %s. Sample: %q. "+
				"Disabling Windows Defender real-time/cloud protections, clearing LSA RunAsPPL protection, or forcing Safe Mode boot via bcdedit are high-confidence defense-evasion techniques used prior to credential dumping or payload deployment.",
			orUnknown(first.Host),
			formatEventSpan(first, last),
			orUnknown(first.User),
			len(g.events),
			strings.Join(g.reasons, "; "),
			clipText(cmdsem.Redact(g.sample), 240),
		)
		out = append(out, newFinding(
			first.CaseID, r.ID(), title, sev, model.ConfidenceHigh, desc,
			[]string{"T1562.001"}, capEvents(g.events),
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. Windows PowerShell AMSI Bypass or PSReadLine History Evasion ----------

type winPowerShellAMSIOrHistoryEvasion struct{}

func (winPowerShellAMSIOrHistoryEvasion) ID() string {
	return "win-powershell-amsi-or-history-evasion"
}

func (winPowerShellAMSIOrHistoryEvasion) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventPowerShellScript,
		model.EventPowerShellHistoryCommand,
		model.EventPowerShellTranscript,
		model.EventProcessCreate,
	}}
}

var (
	winAMSIReflectionRe     = regexp.MustCompile(`(?i)(?:amsiInitFailed|System\.Management\.Automation\.AmsiUtils|AmsiUtils[^\r\n]*GetField[^\r\n]*SetValue)`)
	winAMSIBufferMentionRe  = regexp.MustCompile(`(?i)(?:AmsiScanBuffer|AmsiOpenSession|amsi\.dll|amsi['"\s+]+(?:ScanBuffer|InitFailed|Utils))`)
	winAMSIMemPatchHelperRe = regexp.MustCompile(`(?i)(?:VirtualProtect|Marshal(?:::|\.)Copy|GetProcAddress|LoadLibrary|(?:0x)?b8\s*,\s*(?:0x)?57|(?:0x)?c3)`)
	winPSReadLineDisableRe  = regexp.MustCompile(`(?i)\bSet-PSReadLineOption\b[^\r\n]*-HistorySaveStyle\s+SaveNothing\b`)
	winPSHistoryDeleteRe    = regexp.MustCompile(`(?i)(?:\b(?:Remove-Item|ri|rm|del|erase)\b[^\r\n]*(?:ConsoleHost_history\.txt|HistorySavePath)|\bClear-History\b[^\r\n]*ConsoleHost_history\.txt)`)
)

func matchAMSIOrHistoryEvasion(text string) (reasons []string, techs []string, critical bool) {
	hasAMSI := false
	hasHist := false

	if winAMSIReflectionRe.MatchString(text) {
		reasons = append(reasons, "PowerShell AMSI reflection bypass (AmsiUtils/amsiInitFailed)")
		hasAMSI = true
		critical = true
	} else if winAMSIBufferMentionRe.MatchString(text) && winAMSIMemPatchHelperRe.MatchString(text) {
		reasons = append(reasons, "PowerShell AMSI in-memory patch (AmsiScanBuffer + VirtualProtect/Marshal.Copy)")
		hasAMSI = true
		critical = true
	}

	if winPSReadLineDisableRe.MatchString(text) {
		reasons = append(reasons, "PSReadLine command history saving disabled (-HistorySaveStyle SaveNothing)")
		hasHist = true
	}
	if winPSHistoryDeleteRe.MatchString(text) {
		reasons = append(reasons, "PowerShell ConsoleHost_history.txt deletion")
		hasHist = true
	}

	if hasAMSI {
		techs = append(techs, "T1562.001")
	}
	if hasHist {
		techs = append(techs, "T1562.003")
	}
	return reasons, techs, critical
}

func (r winPowerShellAMSIOrHistoryEvasion) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct {
		caseID, host, reasonSig string
	}
	type group struct {
		events   []model.Event
		reasons  []string
		techs    []string
		critical bool
		sample   string
	}
	groups := map[groupKey]*group{}

	for _, e := range events {
		switch e.EventType {
		case model.EventPowerShellScript, model.EventPowerShellHistoryCommand, model.EventPowerShellTranscript, model.EventProcessCreate:
		default:
			continue
		}
		text := strings.TrimSpace(firstNonEmptyStr(e.CommandLine, e.Extra["script_block"], e.Extra["command"]))
		if text == "" {
			continue
		}
		reasons, techs, critical := matchAMSIOrHistoryEvasion(text)
		if len(reasons) == 0 {
			continue
		}

		k := groupKey{
			caseID:    e.CaseID,
			host:      strings.ToLower(strings.TrimSpace(e.Host)),
			reasonSig: strings.Join(reasons, "|"),
		}
		g := groups[k]
		if g == nil {
			g = &group{reasons: reasons, techs: techs, critical: critical, sample: text}
			groups[k] = g
		}
		if critical {
			g.critical = true
		}
		g.events = append(g.events, e)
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
		return keys[i].reasonSig < keys[j].reasonSig
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortEventsDeterministic(g.events)
		first, last := g.events[0], g.events[len(g.events)-1]
		sev := model.SeverityHigh
		if g.critical {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("PowerShell defense evasion: %s", g.reasons[0])
		desc := fmt.Sprintf(
			"Host %q%s (user %q) recorded %d PowerShell event(s) matching %s. Sample: %q. "+
				"Patching AMSI in memory or suppressing PSReadLine history prevents antimalware inspection and eliminates interactive command audit trails.",
			orUnknown(first.Host),
			formatEventSpan(first, last),
			orUnknown(first.User),
			len(g.events),
			strings.Join(g.reasons, "; "),
			clipText(cmdsem.Redact(g.sample), 240),
		)
		out = append(out, newFinding(
			first.CaseID, r.ID(), title, sev, model.ConfidenceHigh, desc,
			g.techs, capEvents(g.events),
		))
	}
	sortFindingsDeterministic(out)
	return out
}
