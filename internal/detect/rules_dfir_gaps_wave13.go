package detect

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/parsers/archivetriage"
)

func dfirGapWave13Rules() []Rule {
	return []Rule{
		networkHTTPCommandInjectionRule{},
		powershellAMSIBypassRule{},
		packageSupplyChainInstallHookRule{},
		emailPhishingLinkOrMassDistributionRule{},
		scheduledTaskReverseShellOrEvasionRule{},
	}
}

// ---------- 1. HTTP Request-Body / URI OS Command Injection (T1190 / T1059.004) ----------

type networkHTTPCommandInjectionRule struct{}

func (networkHTTPCommandInjectionRule) ID() string { return "network-http-command-injection" }

func (networkHTTPCommandInjectionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}}
}

var (
	// Matches shell command substitution (`cmd`, $(cmd)) or command chaining (; | && ||)
	// immediately followed by a concrete OS/staging command token.
	reHTTPBacktickCmd = regexp.MustCompile("`([^`]{2,200})`")
	reHTTPSubshellCmd = regexp.MustCompile(`\$\(([^)]{2,200})\)`)
	reHTTPChainedCmd  = regexp.MustCompile(`(?:;|&&|\|\||\||%3b|%7c|%26%26)\s*(?:/bin/|/usr/bin/)?(whoami|id\b|uname\b|wget\b|curl\b|bash\b|sh\s+-i|nc\b|ncat\b|netcat\b|python[23]?\b|perl\b|chmod\b|cat\s+/etc/(?:passwd|shadow)|/dev/tcp/)`)
	reShellCmdToken   = regexp.MustCompile(`(?i)(?:^|[\s;/|&])(?:whoami|id(?:\s|$)|uname(?:\s|$)|wget\s+|curl\s+|bash\s+-|sh\s+-i|/bin/(?:ba)?sh|nc\s+|ncat\s+|python[23]?\s+-c|perl\s+-e|chmod\s+[+0-7]|cat\s+/etc/(?:passwd|shadow)|/dev/tcp/)`)
)

func extractHTTPCommandInjectionPayload(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	candidates := []string{raw}
	if dec, err := url.QueryUnescape(raw); err == nil && dec != raw {
		candidates = append(candidates, dec)
	}
	for _, s := range candidates {
		for _, m := range reHTTPBacktickCmd.FindAllStringSubmatch(s, 4) {
			if len(m) >= 2 && reShellCmdToken.MatchString(m[1]) {
				return "`" + strings.TrimSpace(m[1]) + "`"
			}
		}
		for _, m := range reHTTPSubshellCmd.FindAllStringSubmatch(s, 4) {
			if len(m) >= 2 && reShellCmdToken.MatchString(m[1]) {
				return "$(" + strings.TrimSpace(m[1]) + ")"
			}
		}
		if loc := reHTTPChainedCmd.FindString(s); loc != "" {
			return strings.TrimSpace(loc)
		}
	}
	return ""
}

func (r networkHTTPCommandInjectionRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, src, dst, uri string }
	type groupVal struct {
		evs      []model.Event
		payloads []string
		seenPay  map[string]bool
	}
	groups := map[groupKey]*groupVal{}

	for _, e := range byType(events, model.EventWebRequest) {
		body := firstNonEmptyStr(e.Extra["http_request_body"], e.Extra["request_body"], e.Extra["body"])
		uri := firstNonEmptyStr(e.Extra["http_uri"], e.Extra["uri"])
		hit := extractHTTPCommandInjectionPayload(body)
		if hit == "" {
			hit = extractHTTPCommandInjectionPayload(uri)
		}
		if hit == "" {
			continue
		}
		cleanURI := uri
		if q := strings.IndexByte(cleanURI, '?'); q >= 0 {
			cleanURI = cleanURI[:q]
		}
		gk := groupKey{
			caseID: e.CaseID,
			src:    e.NetworkSource,
			dst:    firstNonEmptyStr(e.NetworkDest, e.Extra["http_host"]),
			uri:    cleanURI,
		}
		g := groups[gk]
		if g == nil {
			g = &groupVal{seenPay: map[string]bool{}}
			groups[gk] = g
		}
		g.evs = append(g.evs, e)
		if !g.seenPay[hit] && len(g.payloads) < 6 {
			g.seenPay[hit] = true
			g.payloads = append(g.payloads, hit)
		}
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.src != b.src {
			return a.src < b.src
		}
		if a.dst != b.dst {
			return a.dst < b.dst
		}
		return a.uri < b.uri
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g.evs, func(i, j int) bool { return g.evs[i].Timestamp.Before(g.evs[j].Timestamp) })
		title := fmt.Sprintf("HTTP OS command injection targeting %s%s from %s", orDash(k.dst), k.uri, orDash(k.src))
		desc := fmt.Sprintf(
			"Network/web telemetry captured %d HTTP request(s) from %s to %s%s containing OS command injection payloads (%s). "+
				"Embedded shell substitution or command chaining in HTTP form parameters or URIs is a primary indicator of web/appliance RCE exploitation (T1190, T1059.004).",
			len(g.evs), orDash(k.src), orDash(k.dst), k.uri, strings.Join(g.payloads, "; "))
		out = append(out, newFinding(k.caseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1190", "T1059.004"}, capEvents(g.evs)))
	}
	return out
}

// ---------- 2. PowerShell Reflection / Memory-Patching AMSI Bypass (T1562.001) ----------

type powershellAMSIBypassRule struct{}

func (powershellAMSIBypassRule) ID() string { return "powershell-amsi-bypass" }

func (powershellAMSIBypassRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventPowerShellScript,
		model.EventPowerShellHistoryCommand,
		model.EventPowerShellTranscript,
	}}
}

func psEventText(e model.Event) string {
	return firstNonEmptyStr(e.CommandLine, e.Extra["script_block_text"], e.Extra["ScriptBlockText"])
}

func isDirectAMSIBypassText(low string) (string, bool) {
	switch {
	case strings.Contains(low, "amsiutils") && (strings.Contains(low, "amsiinitfailed") || strings.Contains(low, "setvalue") || strings.Contains(low, "getfield")):
		return "AmsiUtils reflection tampering", true
	case strings.Contains(low, "amsiinitfailed"):
		return "amsiInitFailed field override", true
	case strings.Contains(low, "amsiscanbuffer") && (strings.Contains(low, "virtualprotect") || strings.Contains(low, "marshal") || strings.Contains(low, "getprocaddress")):
		return "AmsiScanBuffer in-memory patching", true
	case strings.Contains(low, "amsicontext") && strings.Contains(low, "marshal"):
		return "amsiContext memory overwrite", true
	default:
		return "", false
	}
}

func (r powershellAMSIBypassRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}

	// Track split multi-line reflection bypass sequences per (case, host, user):
	// e.g. [Ref].Assembly.GetTypes() -> *iUtils -> GetFields('NonPublic,Static') -> *Failed -> SetValue($null,$true)
	type sessKey struct{ caseID, host, user, etype string }
	type sessAcc struct {
		hasRefTypes  bool
		hasIUtils    bool
		hasNonPublic bool
		hasFailedSet bool
		evs          []model.Event
	}
	sessions := map[sessKey]*sessAcc{}

	for _, e := range events {
		if e.EventType != model.EventPowerShellScript &&
			e.EventType != model.EventPowerShellHistoryCommand &&
			e.EventType != model.EventPowerShellTranscript {
			continue
		}
		txt := psEventText(e)
		if txt == "" {
			continue
		}
		low := strings.ToLower(txt)
		if reason, ok := isDirectAMSIBypassText(low); ok {
			key := strings.ToLower(e.Host) + "|" + strings.ToLower(e.User) + "|" + reason + "|" + e.EventType
			if !seen[key] {
				seen[key] = true
				title := fmt.Sprintf("PowerShell AMSI bypass attempt (%s) on %s", reason, orDash(e.Host))
				desc := fmt.Sprintf(
					"PowerShell telemetry (%s, user %s, host %s) recorded an Antimalware Scan Interface (AMSI) bypass technique (%s): %q. "+
						"Tampering with AMSI disables script inspection prior to loading offensive PowerShell toolkits (T1562.001).",
					e.EventType, orDash(e.User), orDash(e.Host), reason, truncate(txt, 260))
				out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc,
					[]string{"T1562.001", "T1059.001"}, []model.Event{e}))
			}
			continue
		}

		// Multi-line reflection sequence tracking.
		sk := sessKey{
			caseID: e.CaseID,
			host:   strings.ToLower(strings.TrimSpace(e.Host)),
			user:   strings.ToLower(strings.TrimSpace(e.User)),
			etype:  e.EventType,
		}
		acc := sessions[sk]
		matchedLine := false
		if strings.Contains(low, "[ref].assembly.gettypes") || strings.Contains(low, "[ref].assembly.gettype") {
			matchedLine = true
		}
		if strings.Contains(low, "iutils") || strings.Contains(low, "amsi") {
			matchedLine = true
		}
		if strings.Contains(low, "nonpublic") && strings.Contains(low, "static") && strings.Contains(low, "getfield") {
			matchedLine = true
		}
		if (strings.Contains(low, "failed") && strings.Contains(low, "-like")) ||
			(strings.Contains(low, ".setvalue(") && strings.Contains(low, "$true")) {
			matchedLine = true
		}
		if !matchedLine {
			continue
		}
		if acc == nil {
			acc = &sessAcc{}
			sessions[sk] = acc
		}
		if strings.Contains(low, "[ref].assembly.gettypes") || strings.Contains(low, "[ref].assembly.gettype") {
			acc.hasRefTypes = true
		}
		if strings.Contains(low, "iutils") {
			acc.hasIUtils = true
		}
		if strings.Contains(low, "nonpublic") && strings.Contains(low, "static") && strings.Contains(low, "getfield") {
			acc.hasNonPublic = true
		}
		if strings.Contains(low, ".setvalue(") && strings.Contains(low, "$true") {
			acc.hasFailedSet = true
		}
		if len(acc.evs) < 12 {
			acc.evs = append(acc.evs, e)
		}
	}

	// Emit findings for multi-line reflection bypasses (require >= 2 distinct stages including [Ref].Assembly + NonPublic/iUtils/SetValue).
	sks := make([]sessKey, 0, len(sessions))
	for k := range sessions {
		sks = append(sks, k)
	}
	sort.Slice(sks, func(i, j int) bool {
		a, b := sks[i], sks[j]
		if a.host != b.host {
			return a.host < b.host
		}
		if a.user != b.user {
			return a.user < b.user
		}
		return a.etype < b.etype
	})
	for _, k := range sks {
		acc := sessions[k]
		stages := 0
		if acc.hasRefTypes {
			stages++
		}
		if acc.hasIUtils {
			stages++
		}
		if acc.hasNonPublic {
			stages++
		}
		if acc.hasFailedSet {
			stages++
		}
		if !acc.hasRefTypes || stages < 2 {
			continue
		}
		first := acc.evs[0]
		title := fmt.Sprintf("PowerShell reflection AMSI bypass sequence on %s (%s)", orDash(first.Host), orDash(first.User))
		desc := fmt.Sprintf(
			"PowerShell telemetry (%s, user %s, host %s) recorded %d correlated reflection commands enumerating [Ref].Assembly.GetTypes() and modifying NonPublic,Static fields (consistent with obfuscated AmsiUtils/amsiInitFailed AMSI bypass, T1562.001).",
			first.EventType, orDash(first.User), orDash(first.Host), len(acc.evs))
		out = append(out, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1562.001", "T1059.001"}, acc.evs))
	}
	return out
}

// ---------- 3. Package Supply-Chain Install Hook / Publisher Mismatch (T1195.002) ----------

type packageSupplyChainInstallHookRule struct{}

func (packageSupplyChainInstallHookRule) ID() string { return "package-supply-chain-install-hook" }

func (packageSupplyChainInstallHookRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		archivetriage.EventArchiveSuspiciousEntry,
		archivetriage.EventArchiveInspected,
	}}
}

func (r packageSupplyChainInstallHookRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}

	for _, e := range events {
		if e.Extra["package_ecosystem"] != "nuget" {
			continue
		}
		hasHook := e.Extra["high_risk_reason"] == "nuget_install_script_hook" || e.Extra["nuget_install_hooks"] != ""
		mismatch := e.Extra["nuget_owner_author_mismatch"] == "true"
		if !hasHook && !mismatch {
			continue
		}
		pkgID := firstNonEmptyStr(e.Extra["package_id"], path.Base(strings.ReplaceAll(e.FilePath, `\`, "/")))
		key := strings.ToLower(e.Host + "|" + pkgID + "|" + e.Extra["package_version"])
		if seen[key] {
			continue
		}
		seen[key] = true

		reasons := []string{}
		if hooks := firstNonEmptyStr(e.Extra["nuget_install_hooks"], e.Extra["entry_name"]); hasHook && hooks != "" {
			reasons = append(reasons, fmt.Sprintf("embedded install/init script hook (%s)", hooks))
		}
		if mismatch {
			reasons = append(reasons, fmt.Sprintf("repository signature owner (%s) differs from .nuspec author (%s)",
				orDash(e.Extra["nuget_repository_owners"]), orDash(e.Extra["nuspec_authors"])))
		}
		title := fmt.Sprintf("Suspicious NuGet supply-chain package: %s (%s)", pkgID, orDash(e.Extra["package_version"]))
		desc := fmt.Sprintf(
			"Static package archive triage of %s identified a NuGet package (%s %s) with supply-chain risk indicators: %s. "+
				"Malicious or typosquatted NuGet packages commonly abuse tools/init.ps1 or install.ps1 hooks and spoof legitimate .nuspec author metadata (T1195.002).",
			orDash(e.FilePath), pkgID, orDash(e.Extra["package_version"]), strings.Join(reasons, "; "))
		out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1195.002", "T1059.001"}, []model.Event{e}))
	}
	return out
}

// ---------- 4. Mailbox Phishing Executable Link, Mass BCC Propagation, or Cloud Cred Exposure ----------

type emailPhishingLinkOrMassDistributionRule struct{}

func (emailPhishingLinkOrMassDistributionRule) ID() string {
	return "email-phishing-link-or-mass-distribution"
}

func (emailPhishingLinkOrMassDistributionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventEmailMessage}}
}

func (r emailPhishingLinkOrMassDistributionRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}

	for _, e := range byType(events, model.EventEmailMessage) {
		subj := orDash(e.Extra["mail_subject"])
		from := orDash(e.Extra["mail_from"])

		// Pattern A: Direct executable/script download URL in email body (T1566.002).
		if e.Extra["has_executable_url"] == "true" && e.Extra["executable_urls"] != "" {
			key := "execurl|" + strings.ToLower(from+"|"+subj+"|"+e.Extra["executable_urls"])
			if !seen[key] {
				seen[key] = true
				title := fmt.Sprintf("Phishing email with executable download link from %s", from)
				desc := fmt.Sprintf(
					"Mailbox %s contains message %q from %s (to %s) embedding direct executable/script download URL(s): %s (T1566.002).",
					orDash(e.FilePath), subj, from, orDash(e.Extra["mail_to"]), e.Extra["executable_urls"])
				out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc,
					[]string{"T1566.002"}, []model.Event{e}))
			}
		}

		// Pattern B: Automated mass BCC email distribution (>= 15 BCC recipients with attachment or URL).
		if bccCnt, err := strconv.Atoi(e.Extra["bcc_recipient_count"]); err == nil && bccCnt >= 15 {
			hasAttach := e.Extra["attachment_names"] != ""
			hasURL := e.Extra["body_urls"] != ""
			if hasAttach || hasURL {
				key := "massbcc|" + strings.ToLower(from+"|"+subj) + "|" + strconv.Itoa(bccCnt)
				if !seen[key] {
					seen[key] = true
					title := fmt.Sprintf("Mass BCC email distribution (%d recipients) from %s", bccCnt, from)
					desc := fmt.Sprintf(
						"Mailbox %s recorded message %q sent by %s to %d Bcc recipients with attachments (%s) / URLs (%s). "+
							"Bulk Bcc distribution from an endpoint mailbox is consistent with automated internal phishing propagation or email-worm behavior (T1534, T1566).",
						orDash(e.FilePath), subj, from, bccCnt, orDash(e.Extra["attachment_names"]), orDash(e.Extra["body_urls"]))
					out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc,
						[]string{"T1534", "T1566"}, []model.Event{e}))
				}
			}
		}

		// Pattern C: Plaintext cloud IAM credentials stored in mailbox message/draft (T1552.001).
		if e.Extra["cloud_credential_indicator"] == "true" && e.Extra["aws_access_key_ids"] != "" {
			key := "cloudcred|" + strings.ToLower(e.FilePath+"|"+e.Extra["aws_access_key_ids"])
			if !seen[key] {
				seen[key] = true
				title := fmt.Sprintf("Cloud IAM access key exposed in mailbox message %q", subj)
				desc := fmt.Sprintf(
					"Mailbox %s message %q contains plaintext AWS IAM access key identifier(s) (%s). "+
						"Credentials stored in local Outlook .ost/.pst caches are a high-value target for post-compromise credential harvesting and mailbox exfiltration (T1552.001).",
					orDash(e.FilePath), subj, e.Extra["aws_access_key_ids"])
				out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceHigh, desc,
					[]string{"T1552.001"}, []model.Event{e}))
			}
		}
	}
	return out
}

// ---------- 5. Scheduled Task / TaskCache Reverse-Shell or AV-Tampering Persistence ----------

type scheduledTaskReverseShellOrEvasionRule struct{}

func (scheduledTaskReverseShellOrEvasionRule) ID() string {
	return "scheduled-task-reverse-shell-or-evasion"
}

func (scheduledTaskReverseShellOrEvasionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventScheduledTaskCreate,
		model.EventTaskCacheEntry,
	}}
}

var (
	reTaskReverseShell = regexp.MustCompile(`(?i)(?:^|\s)(?:-e|-c|--exec)\s+["']?(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?|/bin/(?:ba)?sh)`)
	reTaskIPv4         = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reTaskDefenderOff  = regexp.MustCompile(`(?i)(?:set-mppreference|add-mppreference)\b.*?(?:-disablerealtimemonitoring|-disablebehaviormonitoring|-disableioavprotection|-exclusionpath|-exclusionprocess)`)
)

func hasPublicIPv4(s string) (string, bool) {
	for _, cand := range reTaskIPv4.FindAllString(s, 8) {
		ip := net.ParseIP(cand)
		if ip == nil {
			continue
		}
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		return cand, true
	}
	return "", false
}

func (r scheduledTaskReverseShellOrEvasionRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}

	for _, e := range events {
		if e.EventType != model.EventScheduledTaskCreate && e.EventType != model.EventTaskCacheEntry {
			continue
		}
		cmd := strings.TrimSpace(e.CommandLine)
		if cmd == "" {
			cmd = strings.TrimSpace(firstNonEmptyStr(e.Extra["action_path"]+" "+e.Extra["action_args"], e.Extra["task_actions_xml"]))
		}
		if cmd == "" {
			continue
		}

		taskName := firstNonEmptyStr(e.Extra["task_name"], e.Extra["task_path"], path.Base(strings.ReplaceAll(e.RegistryPath, `\`, "/")), "(unnamed task)")
		var reason string
		var techs []string
		if reTaskReverseShell.MatchString(cmd) {
			if pubIP, ok := hasPublicIPv4(cmd); ok {
				reason = fmt.Sprintf("reverse-shell execution arguments connecting to public IP %s", pubIP)
				techs = []string{"T1053.005", "T1059"}
			} else if reTaskIPv4.MatchString(cmd) {
				reason = "reverse-shell execution arguments with remote IP target"
				techs = []string{"T1053.005", "T1059"}
			}
		}
		if reason == "" && reTaskDefenderOff.MatchString(cmd) {
			reason = "repeated Windows Defender security-feature tampering via Set-MpPreference/Add-MpPreference"
			techs = []string{"T1053.005", "T1562.001"}
		}
		if reason == "" {
			continue
		}

		key := strings.ToLower(e.Host + "|" + taskName + "|" + cmd)
		if seen[key] {
			continue
		}
		seen[key] = true

		title := fmt.Sprintf("Malicious Scheduled Task persistence (%s): %s", reason, taskName)
		desc := fmt.Sprintf(
			"Scheduled Task / TaskCache record %q on host %s configures action %q (%s). "+
				"Persisting reverse-shell launchers or security-control disabling commands in Windows Task Scheduler is high-confidence attacker persistence.",
			taskName, orDash(e.Host), truncate(cmd, 240), reason)
		out = append(out, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, techs, []model.Event{e}))
	}
	return out
}
