package detect

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/procclass"
)

func windowsServerExtRules() []Rule {
	return []Rule{
		eventLogClearedRule{},
		shadowCopyDeletionRule{},
		ntfsTimestompingIndicatorRule{},
		kerberoastingRC4TicketRule{},
		dcsyncDirectoryReplicationRule{},
		winrmRemoteSessionRule{},
	}
}

func sortExtFindings(out []model.Finding) {
	sort.Slice(out, func(i, j int) bool {
		if !out[i].FirstSeen.Equal(out[j].FirstSeen) {
			return out[i].FirstSeen.Before(out[j].FirstSeen)
		}
		if len(out[i].SupportingEvents) > 0 && len(out[j].SupportingEvents) > 0 && out[i].SupportingEvents[0] != out[j].SupportingEvents[0] {
			return out[i].SupportingEvents[0] < out[j].SupportingEvents[0]
		}
		return out[i].Title < out[j].Title
	})
}

// ---------- Rule 1: event-log-cleared ----------

const logClearBurstWindow = 5 * time.Minute

type eventLogClearedRule struct{}

func (eventLogClearedRule) ID() string { return "event-log-cleared" }

func (eventLogClearedRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLogCleared}}
}

func clearedChannelFor(e model.Event) string {
	if e.EventID == 1102 {
		return firstNonEmptyStr(e.Extra["cleared_channel"], "Security")
	}
	return firstNonEmptyStr(e.Extra["cleared_channel"], "System")
}

func (r eventLogClearedRule) Evaluate(events []model.Event) []model.Finding {
	type scopeKey struct{ caseID, scope string }
	byScope := map[scopeKey][]model.Event{}

	for _, e := range byType(events, model.EventLogCleared) {
		if e.ArtifactType != "" && e.ArtifactType != model.ArtifactWindowsEventLog {
			continue
		}
		if e.Extra["outcome"] == "failure" {
			continue
		}
		prov := e.Extra["event_provider"]
		ch := e.Extra["event_channel"]

		switch e.EventID {
		case 1102:
			if prov != "" && !strings.EqualFold(prov, "Microsoft-Windows-Eventlog") {
				continue
			}
			if ch != "" && !strings.EqualFold(ch, "Security") {
				continue
			}
		case 104:
			if prov != "" && !strings.EqualFold(prov, "Microsoft-Windows-Eventlog") {
				continue
			}
			if ch != "" && !strings.EqualFold(ch, "System") {
				continue
			}
		default:
			continue
		}

		sk := scopeKey{caseID: e.CaseID, scope: avScope(e)}
		byScope[sk] = append(byScope[sk], e)
	}

	keys := make([]scopeKey, 0, len(byScope))
	for k := range byScope {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].caseID != keys[j].caseID {
			return keys[i].caseID < keys[j].caseID
		}
		return keys[i].scope < keys[j].scope
	})

	var out []model.Finding
	for _, sk := range keys {
		evs := byScope[sk]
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

		// Partition dated events into 5-minute clusters per host; undated events
		// stay singletons so zero timestamps never merge unrelated records.
		var clusters [][]model.Event
		for _, e := range evs {
			if len(clusters) == 0 || e.Timestamp.IsZero() || clusters[len(clusters)-1][0].Timestamp.IsZero() ||
				e.Timestamp.Sub(clusters[len(clusters)-1][0].Timestamp) > logClearBurstWindow {
				clusters = append(clusters, []model.Event{e})
			} else {
				clusters[len(clusters)-1] = append(clusters[len(clusters)-1], e)
			}
		}

		for _, cluster := range clusters {
			chanDisplay := map[string]string{}
			actorSeen := map[string]bool{}
			var actors []string
			for _, e := range cluster {
				ch := clearedChannelFor(e)
				key := strings.ToLower(strings.TrimSpace(ch))
				if _, exists := chanDisplay[key]; !exists {
					chanDisplay[key] = ch
				}
				if u := strings.TrimSpace(e.User); u != "" && !actorSeen[strings.ToLower(u)] {
					actorSeen[strings.ToLower(u)] = true
					actors = append(actors, u)
				}
			}

			if len(chanDisplay) >= 2 {
				channels := make([]string, 0, len(chanDisplay))
				for _, name := range chanDisplay {
					channels = append(channels, name)
				}
				sort.Strings(channels)
				sort.Strings(actors)
				actorText := "(unknown)"
				if len(actors) > 0 {
					actorText = strings.Join(actors, ", ")
				}
				first := cluster[0]
				last := cluster[len(cluster)-1]
				title := fmt.Sprintf("Multi-channel Windows event log clearing burst (%d channels) on %s", len(channels), orDash(first.Host))
				desc := fmt.Sprintf(
					"Windows Event Log recorded %d log-clearing events across %d distinct channels (%s) on host %s between %s and %s by actor(s) %s. "+
						"Clearing multiple event log channels in rapid succession is a high-signal indicator of anti-forensic log wiping, "+
						"though automated maintenance scripts can also clear multiple logs. This observation does not establish malicious intent or which prior records were lost; corroborate with change tickets and centralized log forwarding.",
					len(cluster), len(channels), strings.Join(channels, ", "), orDash(first.Host),
					fmtTime(first.Timestamp), fmtTime(last.Timestamp), actorText)
				out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1070.001"}, capEvents(cluster)))
				continue
			}

			// Not a multi-channel burst: escalate standalone Security 1102 clearing
			// and standalone System 104 clearing of security-control channels
			// (Windows Firewall, Windows Defender, Sysmon); other single-channel
			// System 104 clears and standalone 4719 remain covered by
			// windows-event-log-cleared / windows-audit-policy-changed without duplication.
			for _, e := range cluster {
				if e.EventID == 1102 {
					title := fmt.Sprintf("Windows Security event log cleared (Event 1102) on %s", orDash(e.Host))
					desc := fmt.Sprintf(
						"Windows Security event log clearing (Event ID 1102) was recorded on host %s at %s by actor %s. "+
							"Clearing the Security audit log can be used to remove intrusion evidence, though authorized maintenance also emits Event 1102. "+
							"This observation does not establish malicious intent or which prior records were lost; corroborate with change tickets and centralized log forwarding.",
						orDash(e.Host), fmtTime(e.Timestamp), orDash(e.User))
					out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1070.001"}, []model.Event{e}))
					continue
				}
				if e.EventID == 104 && isSecurityControlLogChannel(clearedChannelFor(e)) {
					ch := clearedChannelFor(e)
					title := fmt.Sprintf("Windows security-control event log cleared (%s) on %s", ch, orDash(e.Host))
					desc := fmt.Sprintf(
						"Windows Event Log recorded clearing of security-control channel %q (Event ID 104) on host %s at %s by actor %s. "+
							"Clearing Windows Firewall, Windows Defender, or Sysmon logs removes security telemetry that tracks defense tampering or execution, "+
							"though authorized maintenance can also emit Event 104. This observation does not establish malicious intent or which prior records were lost; corroborate with change tickets and centralized log forwarding.",
						ch, orDash(e.Host), fmtTime(e.Timestamp), orDash(e.User))
					out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1070.001"}, []model.Event{e}))
				}
			}
		}
	}

	sortExtFindings(out)
	return out
}

func isSecurityControlLogChannel(ch string) bool {
	lower := strings.ToLower(strings.TrimSpace(ch))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "windows firewall") ||
		strings.Contains(lower, "windows defender") ||
		strings.Contains(lower, "sysmon")
}

// ---------- Rule 2: shadow-copy-deletion ----------

type shadowCopyDeletionRule struct{}

func (shadowCopyDeletionRule) ID() string { return "shadow-copy-deletion" }

func (shadowCopyDeletionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate, model.EventPowerShellScript}}
}

var shadowCopyPatterns = []struct {
	pattern *regexp.Regexp
	label   string
}{
	{regexp.MustCompile(`(?i)\bvssadmin(?:\.exe)?\b[^\r\n]*\bdelete\s+shadows\b`), "vssadmin delete shadows"},
	{regexp.MustCompile(`(?i)\bwmic(?:\.exe)?\b[^\r\n]*\bshadowcopy\b[^\r\n]*\bdelete\b`), "wmic shadowcopy delete"},
	{regexp.MustCompile(`(?i)\bwbadmin(?:\.exe)?\b[^\r\n]*\bdelete\s+(?:catalog|systemstatebackup|backup)\b`), "wbadmin backup/catalog deletion"},
	{regexp.MustCompile(`(?i)\bbcdedit(?:\.exe)?\b[^\r\n]*\b(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)\b`), "bcdedit recovery disable"},
	{regexp.MustCompile(`(?i)\b(?:get-wmiobject|gwmi|get-ciminstance)\b[^\r\n]*\bwin32_shadowcopy\b[^\r\n]*\b(?:delete|remove-ciminstance)\b`), "PowerShell Win32_ShadowCopy deletion"},
}

func matchShadowCopyCommand(cmd string) []string {
	if strings.TrimSpace(cmd) == "" {
		return nil
	}
	var matched []string
	for _, p := range shadowCopyPatterns {
		if p.pattern.MatchString(cmd) {
			matched = append(matched, p.label)
		}
	}
	return matched
}

func (r shadowCopyDeletionRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range events {
		if e.EventType != model.EventProcessCreate && e.EventType != model.EventPowerShellScript {
			continue
		}
		matched := matchShadowCopyCommand(e.CommandLine)
		if len(matched) == 0 {
			continue
		}
		conf := model.ConfidenceMedium
		sourceNote := "PowerShell script/module log text (does not by itself prove successful completion)"
		if e.EventType == model.EventProcessCreate {
			conf = model.ConfidenceHigh
			sourceNote = "process-creation record"
		}
		title := fmt.Sprintf("Shadow copy or recovery inhibition command (%s) on %s", matched[0], orDash(e.Host))
		desc := fmt.Sprintf(
			"A %s on host %s (user %s, process %s) at %s matched system recovery inhibition indicator(s): %s. "+
				"Deleting volume shadow copies, backup catalogs, or disabling Windows Recovery Environment is strongly associated with ransomware and impact preparation, "+
				"though backup maintenance scripts can occasionally invoke these tools. Command: %s",
			sourceNote, orDash(e.Host), orDash(e.User), orDash(e.ProcessName), fmtTime(e.Timestamp),
			strings.Join(matched, ", "), truncate(cmdsem.Redact(e.CommandLine), 300))
		out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1490"}, []model.Event{e}))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 3: ntfs-timestomping-indicator ----------

type ntfsTimestompingIndicatorRule struct{}

func (ntfsTimestompingIndicatorRule) ID() string { return "ntfs-timestomping-indicator" }

func (ntfsTimestompingIndicatorRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventFilesystemCreated}}
}

const (
	timestompThreshold   = 24 * time.Hour
	maxTimestompFindings = 25
)

var routineTimestompPathFragments = []string{
	`\windows\servicing\`,
	`\windows\softwaredistribution\`,
	`\windows\installer\`,
	`\windows\assembly\`,
	`\windows\microsoft.net\`,
	`\windows\ime\`,
	`\windows\system32\driverstore\`,
	`\program files\windowsapps\`,
	`\appdata\local\packages\`,
	`\programdata\microsoft\windows defender\`,
	`\programdata\microsoft\identitycrl\`,
	`\programdata\microsoft\crypto\`,
	`\inetcache\`,
	`\$recycle.bin\`,
}

// isInstallerManagedDir reports whether path is rooted under \Program Files\,
// \Program Files (x86)\, or \Windows\WinSxS\. MSI/software installers and
// Windows component servicing legitimately preserve historical build timestamps
// in $STANDARD_INFORMATION earlier than $FILE_NAME creation time when laying
// down binaries in these directories. Anchoring to the volume root prevents
// attacker-controlled folders such as \Users\...\Program Files\ from matching.
func isInstallerManagedDir(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(path), "/", `\`))
	switch {
	case strings.HasPrefix(p, `\\?\`):
		p = p[4:]
	case strings.HasPrefix(p, `\??\`):
		p = p[4:]
	}
	if len(p) >= 2 && p[0] >= 'a' && p[0] <= 'z' && p[1] == ':' {
		p = p[2:]
	}
	p = strings.TrimPrefix(p, `.\`)
	p = strings.TrimLeft(p, `\`)
	return strings.HasPrefix(p, `program files\`) ||
		strings.HasPrefix(p, `program files (x86)\`) ||
		strings.HasPrefix(p, `windows\winsxs\`)
}

// osBinaryDirFragments are Windows OS system binary locations where Windows
// Setup/WIM extraction routinely produces $SI.Created < $FN.Created with
// non-zero sub-second timestamps. In these paths we only flag when $SI.Created
// has zeroed sub-seconds (.0000000) while $FN.Created retains sub-second
// precision — the classic Win32 SetFileTime / timestomp signature.
var osBinaryDirFragments = []string{
	`\windows\system32\`,
	`\windows\syswow64\`,
	`\windows\systemapps\`,
	`\windows\immersivecontrolpanel\`,
	`\windows\shellexperiences\`,
	`\windows\shellcomponents\`,
}

var timestompHighInterestExts = map[string]bool{
	".exe": true, ".dll": true, ".sys": true, ".scr": true, ".msi": true,
	".ps1": true, ".psm1": true, ".bat": true, ".cmd": true, ".vbs": true,
	".vbe": true, ".js": true, ".jse": true, ".hta": true, ".com": true,
	".pif": true, ".cpl": true,
}

func isRoutineMFTPath(path string) bool {
	lower := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	for _, frag := range routineTimestompPathFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

func isOSBinaryDir(path string) bool {
	lower := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	for _, frag := range osBinaryDirFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

func isMFTMetafile(path, fileName string) bool {
	base := fileName
	if base == "" {
		base = filepath.Base(strings.ReplaceAll(path, `\`, "/"))
	}
	return strings.HasPrefix(base, "$")
}

func isTimestompExecOrScript(path string) bool {
	ext := strings.ToLower(filepath.Ext(strings.ReplaceAll(path, `\`, "/")))
	return timestompHighInterestExts[ext]
}

func (r ntfsTimestompingIndicatorRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventFilesystemCreated) {
		if e.ArtifactType != model.ArtifactMFT || e.Timestamp.IsZero() {
			continue
		}
		if strings.EqualFold(e.Extra["record_type"], "directory") {
			continue
		}
		if isMFTMetafile(e.FilePath, e.Extra["file_name"]) || isRoutineMFTPath(e.FilePath) {
			continue
		}
		// Focus on executable/script payloads; data/schema/text files routinely
		// inherit older $SI timestamps from archives, UWP packages, and copies.
		if !isTimestompExecOrScript(e.FilePath) {
			continue
		}
		fnRaw := strings.TrimSpace(e.Extra["fn_created"])
		if fnRaw == "" {
			continue
		}
		fnCreated, err := time.Parse(time.RFC3339Nano, fnRaw)
		if err != nil || fnCreated.IsZero() {
			continue
		}

		backdateDiff := fnCreated.Sub(e.Timestamp)
		forwardDiff := e.Timestamp.Sub(fnCreated)
		installerDir := isInstallerManagedDir(e.FilePath)
		zeroedSubsec := e.Timestamp.Nanosecond() == 0 && fnCreated.Nanosecond() != 0

		subsecNote := ""
		if zeroedSubsec {
			subsecNote = " ($SI sub-second component is zeroed while $FN retains sub-second precision)"
		}

		var directionDesc string
		switch {
		case backdateDiff > timestompThreshold:
			// MSI/software installers and WinSxS servicing legitimately preserve
			// older build timestamps in $SI relative to $FN inside \Program Files\,
			// \Program Files (x86)\, and \Windows\WinSxS\.
			if installerDir {
				continue
			}
			if isOSBinaryDir(e.FilePath) && !zeroedSubsec {
				continue
			}
			directionDesc = fmt.Sprintf("$STANDARD_INFORMATION created time (%s) is %s EARLIER than $FILE_NAME created time (%s)%s",
				fmtTime(e.Timestamp), formatHourDelta(backdateDiff), fmtTime(fnCreated), subsecNote)

		case installerDir && forwardDiff > timestompThreshold:
			// Future-dated $SI relative to $FN in installer-managed directories is
			// NOT routine archive/MSI build-timestamp preservation.
			directionDesc = fmt.Sprintf("$STANDARD_INFORMATION created time (%s) is %s LATER (future-dated) than $FILE_NAME created time (%s)%s",
				fmtTime(e.Timestamp), formatHourDelta(forwardDiff), fmtTime(fnCreated), subsecNote)

		default:
			continue
		}

		severity, confidence := model.SeverityLow, model.ConfidenceLow
		if procclass.HasSuspiciousPath(e.FilePath) || zeroedSubsec {
			severity, confidence = model.SeverityMedium, model.ConfidenceMedium
		}

		title := fmt.Sprintf("NTFS $SI/$FN creation timestamp discrepancy: %s", orDash(e.FilePath))
		desc := fmt.Sprintf(
			"NTFS $MFT record %s for %q shows a timestamp discrepancy exceeding 24 hours: %s. "+
				"Backdating $STANDARD_INFORMATION creation timestamps relative to $FILE_NAME is a classic timestomping indicator, "+
				"though file moves across volumes, backup restores, and certain archive extractors can also create $SI/$FN skew. "+
				"This is a review indicator, not proof of intentional tampering; corroborate with $UsnJrnl, Prefetch, and execution logs.",
			orDash(e.Extra["mft_file_reference"]), orDash(e.FilePath), directionDesc)
		out = append(out, newFinding(e.CaseID, r.ID(), title, severity, confidence, desc, []string{"T1070.006"}, []model.Event{e}))
	}
	// Prioritize medium severity before low, then deterministic chronological/event order,
	// and cap per-evaluation findings so bulk archive extractions cannot flood a case.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity == model.SeverityMedium
		}
		if !out[i].FirstSeen.Equal(out[j].FirstSeen) {
			return out[i].FirstSeen.Before(out[j].FirstSeen)
		}
		if len(out[i].SupportingEvents) > 0 && len(out[j].SupportingEvents) > 0 && out[i].SupportingEvents[0] != out[j].SupportingEvents[0] {
			return out[i].SupportingEvents[0] < out[j].SupportingEvents[0]
		}
		return out[i].Title < out[j].Title
	})
	if len(out) > maxTimestompFindings {
		out = out[:maxTimestompFindings]
	}
	return out
}

func formatHourDelta(d time.Duration) string {
	hours := int(d / time.Hour)
	if hours >= 48 {
		return fmt.Sprintf("%d day(s) (%d hours)", hours/24, hours)
	}
	return fmt.Sprintf("%d hour(s)", hours)
}

// ---------- Rule 4: kerberoasting-rc4-ticket ----------

type kerberoastingRC4TicketRule struct{}

func (kerberoastingRC4TicketRule) ID() string { return "kerberoasting-rc4-ticket" }

func (kerberoastingRC4TicketRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventKerberosServiceTicket}}
}

const (
	kerberoastBurstThreshold = 3
	kerberoastBurstWindow    = 15 * time.Minute
)

func isRC4EncType(raw string) bool {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "0x") {
		v, err := strconv.ParseUint(s[2:], 16, 32)
		return err == nil && v == 0x17
	}
	v, err := strconv.ParseUint(s, 10, 32)
	return err == nil && v == 0x17
}

func isZeroStatus(raw string) bool {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" || s == "-" {
		return true
	}
	if strings.HasPrefix(s, "0x") {
		v, err := strconv.ParseUint(s[2:], 16, 64)
		return err == nil && v == 0
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return err == nil && v == 0
}

func isExcludedKerberosService(service string) bool {
	s := strings.TrimSpace(service)
	if s == "" || strings.HasSuffix(s, "$") {
		return true
	}
	lower := strings.ToLower(s)
	return lower == "krbtgt" || strings.HasPrefix(lower, "krbtgt/")
}

func (r kerberoastingRC4TicketRule) Evaluate(events []model.Event) []model.Finding {
	type actorKey struct{ caseID, host, user string }
	type groupKey struct{ caseID, host, user, service string }

	groups := map[groupKey][]model.Event{}
	byActor := map[actorKey][]model.Event{}

	for _, e := range byType(events, model.EventKerberosServiceTicket) {
		if e.EventID != 4769 {
			continue
		}
		if e.ArtifactType != "" && e.ArtifactType != model.ArtifactWindowsEventLog {
			continue
		}
		if !isRC4EncType(e.Extra["ticket_encryption_type"]) {
			continue
		}
		svc := strings.TrimSpace(e.Extra["service_name"])
		if isExcludedKerberosService(svc) {
			continue
		}
		if !isZeroStatus(e.Extra["status"]) {
			continue
		}
		ak := actorKey{e.CaseID, strings.ToUpper(strings.TrimSpace(e.Host)), strings.ToLower(strings.TrimSpace(e.User))}
		gk := groupKey{ak.caseID, ak.host, ak.user, strings.ToLower(svc)}
		groups[gk] = append(groups[gk], e)
		byActor[ak] = append(byActor[ak], e)
	}

	// Determine whether an actor requested RC4 tickets for >= 3 distinct
	// non-machine services within a 15-minute sliding window.
	actorBurstCount := map[actorKey]int{}
	for ak, evs := range byActor {
		if ak.user == "" {
			continue
		}
		sort.Slice(evs, func(i, j int) bool {
			if !evs[i].Timestamp.Equal(evs[j].Timestamp) {
				return evs[i].Timestamp.Before(evs[j].Timestamp)
			}
			return evs[i].ID < evs[j].ID
		})
		maxDistinct := 0
		for i := range evs {
			seen := map[string]bool{}
			for j := i; j < len(evs); j++ {
				if !evs[i].Timestamp.IsZero() && !evs[j].Timestamp.IsZero() && evs[j].Timestamp.Sub(evs[i].Timestamp) > kerberoastBurstWindow {
					break
				}
				seen[strings.ToLower(strings.TrimSpace(evs[j].Extra["service_name"]))] = true
			}
			if len(seen) > maxDistinct {
				maxDistinct = len(seen)
			}
		}
		actorBurstCount[ak] = maxDistinct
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
		return keys[i].service < keys[j].service
	})

	var out []model.Finding
	for _, gk := range keys {
		es := groups[gk]
		sort.Slice(es, func(i, j int) bool {
			if !es[i].Timestamp.Equal(es[j].Timestamp) {
				return es[i].Timestamp.Before(es[j].Timestamp)
			}
			return es[i].ID < es[j].ID
		})
		first := es[0]
		svc := strings.TrimSpace(first.Extra["service_name"])
		sev, conf := model.SeverityMedium, model.ConfidenceMedium
		ak := actorKey{gk.caseID, gk.host, gk.user}
		burst := actorBurstCount[ak]
		burstNote := ""
		if burst >= kerberoastBurstThreshold {
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
			burstNote = fmt.Sprintf(" The same account requested RC4 service tickets for %d distinct non-machine services within 15 minutes, elevating suspicion of automated Kerberoasting.", burst)
		}
		title := fmt.Sprintf("RC4 Kerberos service ticket requested for %s by %s", svc, orDash(first.User))
		desc := fmt.Sprintf(
			"Security Event 4769 on %s recorded %d RC4-encrypted (0x17) Kerberos TGS request(s) for non-machine service %q by %s from %s (first seen %s).%s "+
				"Requesting RC4-encrypted service tickets for user-backed SPNs is the primary indicator of Kerberoasting (offline credential recovery), "+
				"though legacy services configured without AES encryption can also trigger RC4 tickets. Corroborate whether the service account supports AES and whether the requester normally accesses this service.",
			orDash(first.Host), len(es), svc, orDash(first.User), orDash(first.NetworkSource), fmtTime(first.Timestamp), burstNote)
		out = append(out, newFinding(first.CaseID, r.ID(), title, sev, conf, desc, []string{"T1558.003"}, es))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 5: dcsync-directory-replication ----------

type dcsyncDirectoryReplicationRule struct{}

func (dcsyncDirectoryReplicationRule) ID() string { return "dcsync-directory-replication" }

func (dcsyncDirectoryReplicationRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventDirectoryServiceAccess}}
}

var dcSyncReplicationGUIDs = []struct {
	guid  string
	name  string
	isAll bool
}{
	{"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "DS-Replication-Get-Changes", false},
	{"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", "DS-Replication-Get-Changes-All", true},
	{"89e95b76-444d-4c62-991a-0facbeda640c", "DS-Replication-Get-Changes-In-Filtered-Set", false},
}

func isMachineOrSystemAccount(user string) bool {
	u := strings.TrimSpace(user)
	if u == "" || strings.HasSuffix(u, "$") {
		return true
	}
	lower := strings.ToLower(u)
	return lower == "system" || lower == `nt authority\system` || lower == "local system"
}

func (r dcsyncDirectoryReplicationRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventDirectoryServiceAccess) {
		if e.EventID != 4662 {
			continue
		}
		if e.ArtifactType != "" && e.ArtifactType != model.ArtifactWindowsEventLog {
			continue
		}
		if isMachineOrSystemAccount(e.User) {
			continue
		}
		propsLower := strings.ToLower(e.Extra["properties"])
		if propsLower == "" {
			continue
		}
		var matchedRights []string
		hasGetChangesAll := false
		for _, g := range dcSyncReplicationGUIDs {
			if strings.Contains(propsLower, g.guid) {
				matchedRights = append(matchedRights, fmt.Sprintf("%s (%s)", g.name, g.guid))
				if g.isAll {
					hasGetChangesAll = true
				}
			}
		}
		if len(matchedRights) == 0 {
			continue
		}
		conf := model.ConfidenceMedium
		if hasGetChangesAll {
			conf = model.ConfidenceHigh
		}
		title := fmt.Sprintf("Active Directory replication right requested by non-machine account %s", orDash(e.User))
		desc := fmt.Sprintf(
			"Security Event 4662 on %s at %s recorded non-machine account %q requesting Active Directory replication extended right(s): %s. "+
				"Non-DC accounts exercising directory replication rights is the primary server-side indicator of a DCSync credential-extraction attack. "+
				"Verify whether %q is an authorized directory synchronization account (such as Entra ID Connect / MSOL_*) or an unexpected principal.",
			orDash(e.Host), fmtTime(e.Timestamp), orDash(e.User), strings.Join(matchedRights, ", "), orDash(e.User))
		out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1003.006"}, []model.Event{e}))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 6: winrm-remote-session ----------

type winrmRemoteSessionRule struct{}

func (winrmRemoteSessionRule) ID() string { return "winrm-remote-session" }

func (winrmRemoteSessionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWinRMSession}}
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (r winrmRemoteSessionRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventWinRMSession) {
		if e.EventID != 6 && e.EventID != 91 && e.EventID != 169 {
			continue
		}
		remoteHost := firstNonEmptyStr(e.NetworkDest, e.NetworkSource, e.Extra["remote_host"])
		user := strings.TrimSpace(e.User)
		if remoteHost == "" && user == "" {
			continue
		}
		if e.EventID == 6 && (remoteHost == "" || isLoopbackHost(remoteHost)) {
			continue
		}
		if (e.EventID == 91 || e.EventID == 169) && remoteHost != "" && isLoopbackHost(remoteHost) {
			continue
		}

		sev := model.SeverityLow
		stage := "WinRM session activity"
		switch e.EventID {
		case 6:
			stage = "outbound WSMan session creation (Event 6)"
		case 91:
			sev = model.SeverityMedium
			stage = "inbound WSMan shell creation (Event 91)"
		case 169:
			stage = "inbound WinRM user authentication (Event 169)"
		}

		title := fmt.Sprintf("WinRM remote activity (%s) involving %s on %s",
			stage, firstNonEmptyStr(remoteHost, user, "(unknown)"), orDash(e.Host))
		desc := fmt.Sprintf(
			"WinRM Operational recorded %s on host %s at %s (user: %s, remote host: %s). "+
				"WinRM / PowerShell Remoting is commonly used for both legitimate Windows Server administration and lateral movement. "+
				"This finding is an activity lead, not a verdict; corroborate with Security 4624/4648 logons and PowerShell 4104 script blocks.",
			stage, orDash(e.Host), fmtTime(e.Timestamp), orDash(user), orDash(remoteHost))
		out = append(out, newFinding(e.CaseID, r.ID(), title, sev, model.ConfidenceMedium, desc, []string{"T1021.006"}, []model.Event{e}))
	}
	sortExtFindings(out)
	return out
}
