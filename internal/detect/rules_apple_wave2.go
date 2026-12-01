package detect

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

// Apple Wave 2 (FOR518) local event type constants matching the shared
// parser/ingestion contract byte-for-byte so internal/detect remains
// decoupled from parser packages.
const (
	eventMacOSUnifiedLogEntry = "macos_unified_log_entry"
	eventMacOSFSEventsEntry   = "macos_fsevents_entry"
	eventMacOSInstallALFEntry = "macos_install_alf_entry"
)

func appleWave2Rules() []Rule {
	return []Rule{
		macosGatekeeperOrXProtectAlert{},
		macosSudoOrAuthAbuse{},
		macosRemoteAccessSSHVNC{},
		macosFSEventsStagingAndDeletion{},
		macosALFFirewallDisabled{},
	}
}

func isMacOSTraceV3Header(e model.Event) bool {
	return strings.EqualFold(strings.TrimSpace(e.Extra["log_format"]), "tracev3_header")
}

func macosUnifiedLogProcessBase(e model.Event) string {
	for _, cand := range []string{
		e.Extra["process_name"],
		e.ProcessName,
		e.Extra["process_image_path"],
		e.ProcessPath,
		e.Extra["sender_image_path"],
	} {
		if s := strings.TrimSpace(cand); s != "" {
			return strings.ToLower(lastPathToken(s))
		}
	}
	return ""
}

// ---------- 1. macOS Gatekeeper / XProtect / MRT Alert ----------

type macosGatekeeperOrXProtectAlert struct{}

func (macosGatekeeperOrXProtectAlert) ID() string { return "macos-gatekeeper-or-xprotect-alert" }

func (macosGatekeeperOrXProtectAlert) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMacOSUnifiedLogEntry}}
}

var (
	macosMRTProcRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])mrt(?:agent|d)?(?:[^a-z0-9]|$)`)

	macosGKBenignRe        = regexp.MustCompile(`(?i)assessment\s+succeeded|\ballowed\b|\btrusted\b|assessments?\s+enabled|--master-enable|\bno\s+malware\b|\bno\s+threats?\b|\bclean\s+scan\b`)
	macosGKNoMalwareRe     = regexp.MustCompile(`(?i)\b(?:no|0|zero)\s+malware\b`)
	macosGKActiveHostileRe = regexp.MustCompile(`(?i)\byara\b|\bremediated\b|\bremediation\b|\bblocked\b|\brejected\b|\buntrusted\b|assessment\s+failed|\bdenied\b|\brevoked\b|\bbypass|master-disable|assessments?\s+disabled|\bdetected\b`)
	macosGKMalwareWordRe   = regexp.MustCompile(`(?i)\bmalware\b`)

	macosGKTriggerPatterns = []struct {
		re    *regexp.Regexp
		label string
	}{
		{regexp.MustCompile(`(?i)\bmalware\b`), "malware"},
		{regexp.MustCompile(`(?i)\bxprotect\b`), "xprotect"},
		{regexp.MustCompile(`(?i)\byara\b`), "yara"},
		{regexp.MustCompile(`(?i)\bremediat`), "remediation"},
		{regexp.MustCompile(`(?i)\bblocked\b`), "blocked"},
		{regexp.MustCompile(`(?i)\brejected\b`), "rejected"},
		{regexp.MustCompile(`(?i)\buntrusted\b`), "untrusted"},
		{regexp.MustCompile(`(?i)\bnotarization\b`), "notarization"},
		{regexp.MustCompile(`(?i)\bquarantine\b`), "quarantine"},
		{regexp.MustCompile(`(?i)assessment\s+failed`), "assessment failed"},
		{regexp.MustCompile(`(?i)\bspctl\b`), "spctl"},
		{regexp.MustCompile(`(?i)\bbypass`), "bypass"},
		{regexp.MustCompile(`(?i)\brevoked\b`), "revoked"},
		{regexp.MustCompile(`(?i)master-disable`), "master-disable"},
		{regexp.MustCompile(`(?i)assessments?\s+disabled`), "assessment disabled"},
	}

	macosGKEscalationPatterns = []struct {
		re    *regexp.Regexp
		label string
	}{
		{regexp.MustCompile(`(?i)\bxprotect\b`), "XProtect detection"},
		{regexp.MustCompile(`(?i)\bmalware\b`), "malware match"},
		{regexp.MustCompile(`(?i)\byara\b`), "YARA rule match"},
		{macosMRTProcRe, "MRT remediation/detection"},
		{regexp.MustCompile(`(?i)\bbypass`), "Gatekeeper bypass"},
		{regexp.MustCompile(`(?i)master-disable`), "Gatekeeper master-disable"},
		{regexp.MustCompile(`(?i)assessments?\s+disabled`), "Gatekeeper assessments disabled"},
	}
)

func isMacOSGatekeeperXProtectEvent(e model.Event) bool {
	if strings.EqualFold(strings.TrimSpace(e.Extra["security_domain"]), "gatekeeper_xprotect") {
		return true
	}
	for _, field := range []string{
		e.Extra["subsystem"],
		e.Extra["category"],
		e.Extra["process_name"],
		e.Extra["process_image_path"],
		e.Extra["sender_image_path"],
		e.ProcessName,
		e.ProcessPath,
	} {
		low := strings.ToLower(strings.TrimSpace(field))
		if low == "" {
			continue
		}
		if strings.Contains(low, "syspolicy") ||
			strings.Contains(low, "xprotect") ||
			strings.Contains(low, "gatekeeper") ||
			macosMRTProcRe.MatchString(low) {
			return true
		}
	}
	return false
}

func isBenignMacOSGatekeeperMessage(msg string) bool {
	if !macosGKBenignRe.MatchString(msg) {
		return false
	}
	if macosGKActiveHostileRe.MatchString(msg) {
		return false
	}
	if macosGKMalwareWordRe.MatchString(msg) && !macosGKNoMalwareRe.MatchString(msg) {
		return false
	}
	return true
}

func (r macosGatekeeperOrXProtectAlert) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventMacOSUnifiedLogEntry) {
		if isMacOSTraceV3Header(e) {
			continue
		}
		if !isMacOSGatekeeperXProtectEvent(e) {
			continue
		}
		msg := strings.TrimSpace(e.Extra["message"])
		if msg == "" || isBenignMacOSGatekeeperMessage(msg) {
			continue
		}

		var triggers []string
		for _, pat := range macosGKTriggerPatterns {
			if pat.label == "malware" && macosGKNoMalwareRe.MatchString(msg) {
				continue
			}
			if pat.re.MatchString(msg) {
				triggers = append(triggers, pat.label)
			}
		}
		if len(triggers) == 0 {
			continue
		}

		var escalations []string
		for _, pat := range macosGKEscalationPatterns {
			if pat.label == "malware match" && macosGKNoMalwareRe.MatchString(msg) {
				continue
			}
			if pat.re.MatchString(msg) {
				escalations = append(escalations, pat.label)
			}
		}

		sev := model.SeverityHigh
		escNote := ""
		if len(escalations) > 0 {
			sev = model.SeverityCritical
			escNote = fmt.Sprintf(" Escalated to critical due to: %s.", strings.Join(escalations, ", "))
		}

		proc := firstNonEmptyStr(e.Extra["process_name"], e.ProcessName, lastPathToken(e.Extra["process_image_path"]), lastPathToken(e.ProcessPath), e.Extra["subsystem"])
		subsystem := strings.TrimSpace(e.Extra["subsystem"])
		subNote := ""
		if subsystem != "" {
			subNote = fmt.Sprintf(", subsystem=%s", clipText(redactApplePreview(subsystem), 80))
		}

		title := fmt.Sprintf("macOS Gatekeeper/XProtect security alert (%s)", clipText(redactApplePreview(orUnknown(proc)), 48))
		desc := fmt.Sprintf(
			"Host %q%s (process=%s%s, user=%s) recorded a macOS Gatekeeper/XProtect/MRT security alert matching [%s].%s Message: %q. "+
				"XProtect/MRT detections, quarantine blocks, assessment denials, and Gatekeeper bypass events indicate malicious execution attempts or defense evasion.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			clipText(redactApplePreview(orUnknown(proc)), 64),
			subNote,
			orUnknown(e.User),
			strings.Join(triggers, ", "),
			escNote,
			clipText(redactApplePreview(msg), 240),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1204", "T1553.001"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. macOS Sudo / Auth Privilege Abuse ----------

type macosSudoOrAuthAbuse struct{}

func (macosSudoOrAuthAbuse) ID() string { return "macos-sudo-or-auth-abuse" }

func (macosSudoOrAuthAbuse) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMacOSUnifiedLogEntry}}
}

const (
	macosAuthFailureBurstWindow   = 10 * time.Minute
	macosAuthFailureBurstMinCount = 5
)

var (
	macosAuthSudoProcs = map[string]bool{
		"sudo":              true,
		"dscl":              true,
		"security":          true,
		"spctl":             true,
		"csrutil":           true,
		"opendirectoryd":    true,
		"authd":             true,
		"authorizationhost": true,
		"su":                true,
	}

	macosDSCLAppendPrivGroupRe = regexp.MustCompile(`(?i)(?:-?append\s+/groups/(?:admin|wheel)\b)`)
	macosDSCLMemberOrAddRe     = regexp.MustCompile(`(?i)\b(?:groupmembership|adduser)\b`)
	macosDSCLPrivGroupNameRe   = regexp.MustCompile(`(?i)\b(?:admin|wheel)\b`)
	macosDSCLReadOnlyRe        = regexp.MustCompile(`(?i)(?:^|\s)-?read\s+/groups/`)

	macosSecurityKeychainRe   = regexp.MustCompile(`(?i)\bsecurity\b[^;\n]*\b(?:dump-keychain|find-generic-password|find-internet-password)\b`)
	macosSecuritySubcmdOnlyRe = regexp.MustCompile(`(?i)\b(?:dump-keychain|find-generic-password|find-internet-password)\b`)

	macosSpctlMasterDisableRe = regexp.MustCompile(`(?i)\bspctl\b[^;\n]*--master-disable`)
	macosCsrutilDisableRe     = regexp.MustCompile(`(?i)\bcsrutil\b[^;\n]*\bdisable\b`)
	macosWordDisableRe        = regexp.MustCompile(`(?i)\bdisable\b`)
	macosWordEnableRe         = regexp.MustCompile(`(?i)\benable\b`)

	macosAuthFailureMsgRe = regexp.MustCompile(`(?i)incorrect\s+password|authentication\s+failure|not\s+in\s+sudoers|pam_authenticate\s+failed`)
)

func isMacOSAuthSudoEvent(e model.Event) bool {
	if strings.EqualFold(strings.TrimSpace(e.Extra["security_domain"]), "auth_sudo") {
		return true
	}
	return macosAuthSudoProcs[macosUnifiedLogProcessBase(e)]
}

func matchMacOSImmediateAuthAbuse(procBase, msg string) []string {
	msgLow := strings.ToLower(msg)
	var reasons []string

	// 1. dscl adding user to admin/wheel group.
	dsclReadOnly := macosDSCLReadOnlyRe.MatchString(msg) &&
		!strings.Contains(msgLow, "append") &&
		!strings.Contains(msgLow, "adduser") &&
		!strings.Contains(msgLow, "merge")
	if !dsclReadOnly {
		if macosDSCLAppendPrivGroupRe.MatchString(msg) ||
			((procBase == "dscl" || procBase == "opendirectoryd" || strings.Contains(msgLow, "dscl")) &&
				macosDSCLMemberOrAddRe.MatchString(msg) &&
				macosDSCLPrivGroupNameRe.MatchString(msg)) {
			reasons = append(reasons, "dscl privileged admin/wheel group membership modification")
		}
	}

	// 2. security keychain credential dumping / extraction.
	if macosSecurityKeychainRe.MatchString(msg) ||
		(procBase == "security" && macosSecuritySubcmdOnlyRe.MatchString(msg)) {
		reasons = append(reasons, "macOS Keychain dump or password extraction via security CLI")
	}

	// 3. spctl --master-disable or csrutil disable.
	if macosSpctlMasterDisableRe.MatchString(msg) ||
		(procBase == "spctl" && strings.Contains(msgLow, "--master-disable")) {
		reasons = append(reasons, "Gatekeeper disabled via spctl --master-disable")
	}
	if macosCsrutilDisableRe.MatchString(msg) ||
		(procBase == "csrutil" && macosWordDisableRe.MatchString(msg) && !macosWordEnableRe.MatchString(msg)) {
		reasons = append(reasons, "System Integrity Protection disabled via csrutil disable")
	}

	return reasons
}

func (r macosSudoOrAuthAbuse) Evaluate(events []model.Event) []model.Finding {
	type failKey struct {
		caseID  string
		hostKey string
		userKey string
	}
	type failGroup struct {
		hostDisplay string
		userDisplay string
		events      []model.Event
	}

	failGroups := map[failKey]*failGroup{}
	var out []model.Finding

	for _, e := range byType(events, eventMacOSUnifiedLogEntry) {
		if isMacOSTraceV3Header(e) {
			continue
		}
		if !isMacOSAuthSudoEvent(e) {
			continue
		}
		msg := strings.TrimSpace(e.Extra["message"])
		if msg == "" {
			continue
		}

		procBase := macosUnifiedLogProcessBase(e)
		if abuseReasons := matchMacOSImmediateAuthAbuse(procBase, msg); len(abuseReasons) > 0 {
			procDisplay := firstNonEmptyStr(e.Extra["process_name"], e.ProcessName, procBase)
			title := fmt.Sprintf("macOS privileged auth/security abuse (%s)", clipText(redactApplePreview(orUnknown(procDisplay)), 48))
			desc := fmt.Sprintf(
				"Host %q%s (user=%s, process=%s) recorded high-signal privilege/security abuse: %s. Message: %q. "+
					"Adding accounts to admin/wheel groups, extracting Keychain secrets, or disabling Gatekeeper/SIP indicates active privilege escalation or defense evasion.",
				orUnknown(e.Host),
				formatEventSpan(e, e),
				orUnknown(firstNonEmptyStr(e.User, e.Extra["uid"])),
				clipText(redactApplePreview(orUnknown(procDisplay)), 64),
				strings.Join(abuseReasons, "; "),
				clipText(redactApplePreview(msg), 240),
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityCritical, model.ConfidenceHigh, desc,
				[]string{"T1548.003"}, []model.Event{e},
			))
			continue
		}

		// Sliding-window burst of failed sudo/auth attempts (dated events only).
		if macosAuthFailureMsgRe.MatchString(msg) {
			if e.Timestamp.IsZero() {
				continue
			}
			hostDisp := strings.TrimSpace(e.Host)
			hostKey := strings.ToLower(hostDisp)
			if hostKey == "" {
				hostKey = "\x00" + e.CollectionID
			}
			userDisp := strings.TrimSpace(firstNonEmptyStr(e.User, e.Extra["uid"], "unknown"))
			k := failKey{
				caseID:  e.CaseID,
				hostKey: hostKey,
				userKey: strings.ToLower(userDisp),
			}
			g := failGroups[k]
			if g == nil {
				g = &failGroup{
					hostDisplay: hostDisp,
					userDisplay: userDisp,
				}
				failGroups[k] = g
			}
			g.events = append(g.events, e)
		}
	}

	keys := make([]failKey, 0, len(failGroups))
	for k := range failGroups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.hostKey != b.hostKey {
			return a.hostKey < b.hostKey
		}
		return a.userKey < b.userKey
	})

	for _, k := range keys {
		g := failGroups[k]
		for _, burst := range findCloudEventBursts(g.events, macosAuthFailureBurstWindow, macosAuthFailureBurstMinCount) {
			first, last := burst[0], burst[len(burst)-1]
			sampleMsg := clipText(redactApplePreview(strings.TrimSpace(first.Extra["message"])), 200)
			title := fmt.Sprintf("macOS sudo/auth failure burst: %d attempts for %s", len(burst), clipText(redactApplePreview(orUnknown(g.userDisplay)), 48))
			desc := fmt.Sprintf(
				"Host %q%s recorded %d failed sudo/authentication attempts for user %q within a 10-minute window. Sample message: %q. "+
					"Repeated sudo or PAM authentication failures indicate local password guessing or unauthorized privilege-escalation attempts.",
				orUnknown(g.hostDisplay),
				formatEventSpan(first, last),
				len(burst),
				clipText(redactApplePreview(orUnknown(g.userDisplay)), 64),
				sampleMsg,
			)
			out = append(out, newFinding(
				first.CaseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1548.003"}, capEvents(burst),
			))
		}
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 3. macOS Remote Access (SSH / VNC / Screen Sharing) ----------

type macosRemoteAccessSSHVNC struct{}

func (macosRemoteAccessSSHVNC) ID() string { return "macos-remote-access-ssh-vnc" }

func (macosRemoteAccessSSHVNC) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMacOSUnifiedLogEntry}}
}

var (
	macosRemoteFailRe     = regexp.MustCompile(`(?i)\b(?:failed|failure|rejected|denied|refused|invalid\s+user|incorrect\s+password|unauthorized|not\s+accepted|blocked|closed\s+by\s+authenticating|preauth|disconnected)\b`)
	macosRemoteAcceptRe   = regexp.MustCompile(`(?i)\b(?:accepted|authenticated|session\s+opened|connected|vnc)\b|(?i)screen\s*sharing`)
	macosRemoteGUIRe      = regexp.MustCompile(`(?i)\b(?:vnc|ard|ardagent|rfb)\b|(?i)screen\s*sharing`)
	macosRemotePrivUserRe = regexp.MustCompile(`(?i)\b(?:for(?:\s+user)?|user)\s+(root|admin)\b`)
)

func parseAppleSourceIP(raw string) net.IP {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return net.ParseIP(strings.Trim(host, "[]"))
	}
	return net.ParseIP(strings.Trim(s, "[]"))
}

// isApplePublicIP reports whether ip is a routable public IP address.
// RFC 1918 private, loopback, link-local, CGNAT (100.64.0.0/10), multicast,
// unspecified, and reserved ranges return false; RFC 5737 / RFC 3849 test
// documentation addresses remain public for deterministic synthetic testing.
func isApplePublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 || (v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) || v4[0] >= 240 {
			return false
		}
	}
	return true
}

func isMacOSRemoteAccessEvent(e model.Event) bool {
	if strings.EqualFold(strings.TrimSpace(e.Extra["security_domain"]), "remote_access") {
		return true
	}
	for _, field := range []string{
		e.Extra["subsystem"],
		e.Extra["category"],
		e.Extra["process_name"],
		e.Extra["process_image_path"],
		e.Extra["sender_image_path"],
		e.ProcessName,
		e.ProcessPath,
	} {
		low := strings.ToLower(strings.TrimSpace(field))
		if low == "" {
			continue
		}
		if strings.Contains(low, "sshd") ||
			strings.Contains(low, "screensharing") ||
			strings.Contains(low, "ardagent") ||
			strings.Contains(low, "remotemanagement") {
			return true
		}
	}
	return false
}

func isMacOSScreenSharingOrVNC(e model.Event, msg string) bool {
	if macosRemoteGUIRe.MatchString(msg) {
		return true
	}
	for _, field := range []string{
		e.Extra["subsystem"],
		e.Extra["category"],
		e.Extra["process_name"],
		e.Extra["process_image_path"],
		e.Extra["sender_image_path"],
		e.ProcessName,
		e.ProcessPath,
	} {
		low := strings.ToLower(strings.TrimSpace(field))
		if strings.Contains(low, "screensharing") ||
			strings.Contains(low, "ardagent") ||
			strings.Contains(low, "remotemanagement") ||
			strings.Contains(low, "vnc") {
			return true
		}
	}
	return false
}

func isMacOSPrivilegedRemoteUser(e model.Event, msg string) (bool, string) {
	u := strings.ToLower(strings.TrimSpace(e.User))
	if u == "root" || u == "admin" {
		return true, u
	}
	if m := macosRemotePrivUserRe.FindStringSubmatch(msg); len(m) >= 2 {
		return true, strings.ToLower(m[1])
	}
	return false, ""
}

func (r macosRemoteAccessSSHVNC) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventMacOSUnifiedLogEntry) {
		if isMacOSTraceV3Header(e) {
			continue
		}
		if !isMacOSRemoteAccessEvent(e) {
			continue
		}
		msg := strings.TrimSpace(e.Extra["message"])
		if msg == "" {
			continue
		}
		if macosRemoteFailRe.MatchString(msg) || !macosRemoteAcceptRe.MatchString(msg) {
			continue
		}

		srcRaw := strings.TrimSpace(firstNonEmptyStr(e.Extra["source_ip"], e.NetworkSource))
		ip := parseAppleSourceIP(srcRaw)
		if !isApplePublicIP(ip) {
			continue
		}
		srcDisplay := ip.String()

		isGUI := isMacOSScreenSharingOrVNC(e, msg)
		isPrivUser, privName := isMacOSPrivilegedRemoteUser(e, msg)

		var escalations []string
		if isGUI {
			escalations = append(escalations, "Screen Sharing/VNC/ARD graphical remote session")
		}
		if isPrivUser {
			escalations = append(escalations, fmt.Sprintf("privileged target account (%s)", privName))
		}

		sev := model.SeverityMedium
		escNote := ""
		if len(escalations) > 0 {
			sev = model.SeverityHigh
			escNote = fmt.Sprintf(" Escalated to high severity due to: %s.", strings.Join(escalations, "; "))
		}

		proto := "SSH"
		if isGUI {
			proto = "Screen Sharing/VNC/ARD"
		}
		proc := firstNonEmptyStr(e.Extra["process_name"], e.ProcessName, lastPathToken(e.Extra["process_image_path"]), lastPathToken(e.ProcessPath))
		targetUser := firstNonEmptyStr(e.User, privName)

		title := fmt.Sprintf("External macOS %s session from %s", proto, srcDisplay)
		desc := fmt.Sprintf(
			"Host %q%s (process=%s, user=%s) accepted an external macOS %s remote-access session from public IP %s.%s Message: %q. "+
				"Inbound SSH, VNC, Screen Sharing, or ARD sessions from public internet addresses warrant verification against authorized remote administration.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			clipText(redactApplePreview(orUnknown(proc)), 64),
			clipText(redactApplePreview(orUnknown(targetUser)), 64),
			proto,
			srcDisplay,
			escNote,
			clipText(redactApplePreview(msg), 240),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1021.004", "T1021.005"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 4. macOS FSEvents Staging and Deletion ----------

type macosFSEventsStagingAndDeletion struct{}

func (macosFSEventsStagingAndDeletion) ID() string { return "macos-fsevents-staging-and-deletion" }

func (macosFSEventsStagingAndDeletion) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMacOSFSEventsEntry}}
}

var macosFSEventsSuspiciousExts = map[string]bool{
	".sh":          true,
	".command":     true,
	".py":          true,
	".pl":          true,
	".rb":          true,
	".scpt":        true,
	".applescript": true,
	".plist":       true,
	".dmg":         true,
	".pkg":         true,
	".zip":         true,
	".tar":         true,
	".gz":          true,
	".tgz":         true,
	".7z":          true,
	".dylib":       true,
	".macho":       true,
	".bin":         true,
	".enc":         true,
	".out":         true,
}

func normalizeMacOSFSEventsPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	cleaned := path.Clean(s)
	if cleaned == "/" || cleaned == "." {
		return ""
	}
	return cleaned
}

func isMacOSFSEventsHighRiskDir(cleanPath string) bool {
	low := strings.ToLower(cleanPath)
	for _, pfx := range []string{
		"/tmp/",
		"/private/tmp/",
		"/var/tmp/",
		"/private/var/tmp/",
		"/users/shared/",
		"/library/launchagents/",
		"/library/launchdaemons/",
	} {
		if strings.HasPrefix(low, pfx) && len(low) > len(pfx) {
			return true
		}
	}
	if strings.HasPrefix(low, "/users/") {
		rest := low[len("/users/"):]
		slash := strings.IndexByte(rest, '/')
		if slash > 0 {
			afterUser := rest[slash:]
			const userLAPfx = "/library/launchagents/"
			if strings.HasPrefix(afterUser, userLAPfx) && len(afterUser) > len(userLAPfx) {
				return true
			}
		}
	}
	return false
}

func isMacOSFSEventsBenignTempOrAppleFile(cleanPath string) bool {
	base := path.Base(cleanPath)
	baseLow := strings.ToLower(base)
	if baseLow == "" || baseLow == "." || baseLow == ".." || baseLow == ".ds_store" || baseLow == ".localized" {
		return true
	}
	if strings.HasPrefix(baseLow, "com.apple.") || strings.HasPrefix(baseLow, ".com.apple.") {
		return true
	}
	for _, suf := range []string{".lock", ".tmp", ".swp", ".swo", ".part", ".log"} {
		if baseLow == suf || strings.HasSuffix(baseLow, suf) {
			return true
		}
	}
	return false
}

func matchMacOSFSEventsSuspiciousFile(cleanPath string) (string, bool) {
	if isMacOSFSEventsBenignTempOrAppleFile(cleanPath) {
		return "", false
	}
	base := path.Base(cleanPath)
	ext := strings.ToLower(path.Ext(base))
	if macosFSEventsSuspiciousExts[ext] {
		return "suspicious staging/script/archive/payload extension (" + ext + ")", true
	}
	if strings.HasPrefix(base, ".") && len(base) > 1 {
		return "hidden dotfile in high-risk directory", true
	}
	return "", false
}

func hasMacOSFSEventsFlag(flagsRaw, needle string) bool {
	return strings.Contains(strings.ToLower(flagsRaw), needle)
}

func sortMacOSFSEventsDeterministic(evs []model.Event) {
	sort.SliceStable(evs, func(i, j int) bool {
		if !evs[i].Timestamp.Equal(evs[j].Timestamp) {
			return evs[i].Timestamp.Before(evs[j].Timestamp)
		}
		eiStr := strings.TrimSpace(evs[i].Extra["event_id"])
		ejStr := strings.TrimSpace(evs[j].Extra["event_id"])
		if eiStr != ejStr {
			eiNum, errI := strconv.ParseUint(eiStr, 0, 64)
			ejNum, errJ := strconv.ParseUint(ejStr, 0, 64)
			if errI == nil && errJ == nil && eiNum != ejNum {
				return eiNum < ejNum
			}
			return eiStr < ejStr
		}
		return evs[i].ID < evs[j].ID
	})
}

func (r macosFSEventsStagingAndDeletion) Evaluate(events []model.Event) []model.Finding {
	type fsKey struct {
		caseID  string
		hostKey string
		pathKey string
	}
	type fsGroup struct {
		hostDisplay string
		pathDisplay string
		reason      string
		hasCreated  bool
		hasRemoved  bool
		coalesced   bool
		events      []model.Event
	}

	groups := map[fsKey]*fsGroup{}
	for _, e := range byType(events, eventMacOSFSEventsEntry) {
		cleanPath := normalizeMacOSFSEventsPath(firstNonEmptyStr(e.Extra["path"], e.FilePath))
		if cleanPath == "" || !isMacOSFSEventsHighRiskDir(cleanPath) {
			continue
		}
		reason, ok := matchMacOSFSEventsSuspiciousFile(cleanPath)
		if !ok {
			continue
		}

		created := isAppleWave1True(e.Extra["is_created"]) || hasMacOSFSEventsFlag(e.Extra["flags"], "created")
		removed := isAppleWave1True(e.Extra["is_removed"]) || hasMacOSFSEventsFlag(e.Extra["flags"], "removed")
		if !created && !removed {
			continue
		}

		hostDisp := strings.TrimSpace(e.Host)
		hostKey := strings.ToLower(hostDisp)
		if hostKey == "" {
			hostKey = "\x00" + e.CollectionID
		}
		k := fsKey{
			caseID:  e.CaseID,
			hostKey: hostKey,
			pathKey: strings.ToLower(cleanPath),
		}
		g := groups[k]
		if g == nil {
			g = &fsGroup{
				hostDisplay: hostDisp,
				pathDisplay: cleanPath,
				reason:      reason,
			}
			groups[k] = g
		}
		if created {
			g.hasCreated = true
		}
		if removed {
			g.hasRemoved = true
		}
		if created && removed {
			g.coalesced = true
		}
		g.events = append(g.events, e)
	}

	keys := make([]fsKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.hostKey != b.hostKey {
			return a.hostKey < b.hostKey
		}
		return a.pathKey < b.pathKey
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		if !g.hasCreated || !g.hasRemoved {
			continue
		}
		sortMacOSFSEventsDeterministic(g.events)
		first, last := g.events[0], g.events[len(g.events)-1]

		patternDesc := fmt.Sprintf("across %d FSEvents records", len(g.events))
		if len(g.events) == 1 && g.coalesced {
			patternDesc = "in a single coalesced FSEvents record"
		} else if g.coalesced {
			patternDesc = fmt.Sprintf("across %d FSEvents records (including coalesced Created+Removed flags)", len(g.events))
		}

		pathDisplay := clipText(redactApplePreview(g.pathDisplay), 180)
		baseDisplay := clipText(redactApplePreview(path.Base(g.pathDisplay)), 64)
		title := fmt.Sprintf("macOS FSEvents staging and deletion: %s", baseDisplay)
		desc := fmt.Sprintf(
			"Host %q%s recorded both file creation and removal %s for %q (%s). "+
				"Short-lived creation and deletion of scripts, archives, payloads, plists, or hidden files in staging or launchd directories is a classic macOS anti-forensic cleanup indicator.",
			orUnknown(g.hostDisplay),
			formatEventSpan(first, last),
			patternDesc,
			pathDisplay,
			g.reason,
		)

		out = append(out, newFinding(
			first.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1070.004"}, capEvents(g.events),
		))
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 5. macOS Application Firewall (ALF) Disabled or Risky Exception ----------

type macosALFFirewallDisabled struct{}

func (macosALFFirewallDisabled) ID() string { return "macos-alf-firewall-disabled" }

func (macosALFFirewallDisabled) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMacOSInstallALFEntry}}
}

func isMacOSStandardALFPath(p string) bool {
	norm := strings.ToLower(strings.TrimSpace(p))
	if norm == "" || strings.Contains(norm, "..") {
		return false
	}
	return strings.HasPrefix(norm, "/applications/") ||
		strings.HasPrefix(norm, "/system/") ||
		strings.HasPrefix(norm, "/library/apple/")
}

func (r macosALFFirewallDisabled) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventMacOSInstallALFEntry) {
		kind := strings.ToLower(strings.TrimSpace(e.Extra["record_kind"]))
		switch kind {
		case "alf_state":
			if strings.TrimSpace(e.Extra["global_state"]) != "0" {
				continue
			}
			stealth := strings.TrimSpace(e.Extra["stealth_enabled"])
			stealthNote := ""
			if stealth != "" {
				stealthNote = fmt.Sprintf(", stealth_enabled=%s", stealth)
			}
			title := "macOS Application Layer Firewall (ALF) disabled"
			desc := fmt.Sprintf(
				"Host %q%s has macOS Application Layer Firewall disabled (global_state=0%s). "+
					"Disabling the built-in macOS firewall exposes listening services and can indicate deliberate defense impairment.",
				orUnknown(e.Host),
				formatEventSpan(e, e),
				stealthNote,
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityMedium, model.ConfidenceHigh, desc,
				[]string{"T1562.004"}, []model.Event{e},
			))

		case "alf_exception":
			if strings.TrimSpace(e.Extra["alf_state"]) != "0" {
				continue
			}
			if isAppleWave1True(e.Extra["is_apple_vendor"]) {
				continue
			}
			appPath := strings.TrimSpace(firstNonEmptyStr(e.Extra["app_path"], e.FilePath))
			if appPath == "" || isMacOSStandardALFPath(appPath) {
				continue
			}

			bundleID := strings.TrimSpace(e.Extra["bundle_id"])
			bundleNote := ""
			if bundleID != "" {
				bundleNote = fmt.Sprintf(" (bundle_id=%s)", clipText(redactApplePreview(bundleID), 80))
			}

			title := fmt.Sprintf("macOS ALF inbound allow exception for non-standard binary: %s", clipText(redactApplePreview(lastPathToken(appPath)), 48))
			desc := fmt.Sprintf(
				"Host %q%s configures a macOS Application Firewall inbound allow exception (alf_state=0, is_apple_vendor=false) for %q%s outside /Applications/, /System/, and /Library/Apple/. "+
					"Allowing incoming connections to non-Apple binaries staged in user-writable or non-standard paths enables covert backdoors and C2 listeners.",
				orUnknown(e.Host),
				formatEventSpan(e, e),
				clipText(redactApplePreview(appPath), 180),
				bundleNote,
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1562.004"}, []model.Event{e},
			))
		}
	}
	sortFindingsDeterministic(out)
	return out
}
