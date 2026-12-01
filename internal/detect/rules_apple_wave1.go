package detect

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// Apple Wave 1 (FOR518) local event type constants matching the shared
// parser/ingestion contract byte-for-byte so internal/detect remains
// decoupled from parser packages.
const (
	eventMacOSLaunchdEntry    = "macos_launchd_entry"
	eventMacOSTCCGrant        = "macos_tcc_grant"
	eventMacOSQuarantineEvent = "macos_quarantine_event"
	eventMacOSUserAccount     = "macos_user_account"
)

func appleWave1Rules() []Rule {
	return []Rule{
		macosLaunchdSuspiciousPersistence{},
		macosTCCSensitivePermissionGrant{},
		macosTCCDirectInjectionAnomaly{},
		macosQuarantineSuspiciousDownload{},
		macosThirdPartyKextOrSysext{},
		macosDylibHijackOrPersistence{},
		macosHiddenLocalUser{},
	}
}

var (
	appleURLQuerySecretRe = regexp.MustCompile(`(?i)([?&](?:token|access_token|id_token|password|passwd|secret|api_key|key|auth|sig)=)([^&\s]+)`)
	appleURLUserInfoRe    = regexp.MustCompile(`(?i)(https?://)([^/\s@]+)@`)
	appleFlagSecretRe     = regexp.MustCompile(`(?i)(--?(?:password|passwd|token|secret|client-secret|api-key)(?:=|\s+))("[^"]*"|'[^']*'|\S+)`)
	appleBearerTokenRe    = regexp.MustCompile(`(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})`)
)

func isAppleWave1True(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), "true")
}

func redactApplePreview(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = appleURLUserInfoRe.ReplaceAllString(s, "${1}<redacted>@")
	s = appleURLQuerySecretRe.ReplaceAllString(s, "${1}<redacted>")
	s = appleBearerTokenRe.ReplaceAllString(s, "${1}<redacted>")
	s = appleFlagSecretRe.ReplaceAllString(s, "${1}<redacted>")
	return cmdsem.Redact(s)
}

func splitAppleShellTokens(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case ' ', '\t', '\r', '\n':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// ---------- 1. macOS Launchd / LoginItem Suspicious Persistence ----------

type macosLaunchdSuspiciousPersistence struct{}

func (macosLaunchdSuspiciousPersistence) ID() string { return "macos-launchd-suspicious-persistence" }

func (macosLaunchdSuspiciousPersistence) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMacOSLaunchdEntry}}
}

var macosLaunchdSuspiciousCmdPatterns = []struct {
	re    *regexp.Regexp
	label string
}{
	{regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])curl\s`), "curl"},
	{regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])wget\s`), "wget"},
	{regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])osascript(?:\s|$|['";|&)])`), "osascript"},
	{regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])python(?:3(?:\.[0-9]+)?)?\s+-[a-z]*c\b`), "python -c"},
	{regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])perl\s+-[a-z]*e\b`), "perl -e"},
	{regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])ruby\s+-[a-z]*e\b`), "ruby -e"},
	{regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])(?:bash|sh|zsh)\s+-[a-z]*c\b`), "shell -c"},
	{regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])base64(?:\s|$|['";|&)])`), "base64"},
	{regexp.MustCompile(`(?i)/dev/tcp/`), "/dev/tcp/"},
	{regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])nc\s`), "nc"},
	{regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])ncat\s`), "ncat"},
	{regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])mkfifo(?:\s|$|['";|&)])`), "mkfifo"},
}

func macosLaunchdEffectiveProgram(e model.Event) string {
	if p := strings.TrimSpace(firstNonEmptyStr(e.Extra["program"], e.ProcessPath)); p != "" {
		return p
	}
	for _, raw := range []string{e.Extra["command_line"], e.CommandLine, e.Extra["program_arguments"]} {
		toks := splitAppleShellTokens(raw)
		if len(toks) > 0 {
			return strings.TrimSpace(toks[0])
		}
	}
	return ""
}

func macosLaunchdCombinedExec(e model.Event) string {
	seen := map[string]bool{}
	var parts []string
	for _, raw := range []string{e.Extra["program"], e.ProcessPath, e.Extra["command_line"], e.CommandLine, e.Extra["program_arguments"]} {
		s := strings.TrimSpace(raw)
		if s != "" && !seen[s] {
			seen[s] = true
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " ")
}

func isMacOSAppleVendorSystemPath(p string) bool {
	norm := strings.ToLower(strings.Trim(strings.TrimSpace(p), `"'`))
	if norm == "" || strings.Contains(norm, "..") {
		return false
	}
	return strings.HasPrefix(norm, "/system/") ||
		strings.HasPrefix(norm, "/usr/") ||
		strings.HasPrefix(norm, "/library/apple/")
}

func isMacOSUserWritablePath(p string) bool {
	norm := strings.ToLower(strings.Trim(strings.TrimSpace(p), `"'`))
	if norm == "" {
		return false
	}
	return strings.HasPrefix(norm, "/users/") ||
		strings.HasPrefix(norm, "/tmp/") ||
		strings.HasPrefix(norm, "/var/tmp/") ||
		strings.HasPrefix(norm, "/private/tmp/")
}

func matchMacOSStagingOrHiddenPath(s string) string {
	low := strings.ToLower(s)
	for _, pfx := range []string{"/private/tmp/", "/tmp/", "/var/tmp/", "/users/shared/"} {
		if strings.Contains(low, pfx) {
			return pfx
		}
	}
	for _, tok := range splitAppleShellTokens(s) {
		if idx := strings.Index(tok, "/."); idx >= 0 && idx+2 < len(tok) && tok[idx+2] != '/' {
			return "/."
		}
	}
	return ""
}

func matchMacOSSuspiciousCmdPatterns(s string) []string {
	var matched []string
	for _, pat := range macosLaunchdSuspiciousCmdPatterns {
		if pat.re.MatchString(s) {
			matched = append(matched, pat.label)
		}
	}
	return matched
}

func (r macosLaunchdSuspiciousPersistence) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventMacOSLaunchdEntry) {
		kind := strings.ToLower(strings.TrimSpace(e.Extra["kind"]))
		switch kind {
		case "launch_agent", "launch_daemon", "login_item":
		default:
			continue
		}

		prog := macosLaunchdEffectiveProgram(e)
		combined := macosLaunchdCombinedExec(e)
		if combined == "" {
			continue
		}

		stagingPath := matchMacOSStagingOrHiddenPath(combined)
		cmdPatterns := matchMacOSSuspiciousCmdPatterns(combined)
		isAppleVendor := isAppleWave1True(e.Extra["is_apple_vendor"])

		// Anti-FP: allowlist stock Apple vendor entries pointing to protected
		// OS directories with no suspicious command or staging/hidden paths.
		if isAppleVendor && isMacOSAppleVendorSystemPath(prog) && stagingPath == "" && len(cmdPatterns) == 0 {
			continue
		}

		runAtLoad := isAppleWave1True(e.Extra["run_at_load"])
		keepAlive := isAppleWave1True(e.Extra["keep_alive"])
		userWritableAuto := runAtLoad && !isAppleVendor && isMacOSUserWritablePath(prog)

		var reasons []string
		if stagingPath != "" {
			reasons = append(reasons, fmt.Sprintf("references staging/temp/hidden path (%s)", stagingPath))
		}
		if len(cmdPatterns) > 0 {
			reasons = append(reasons, fmt.Sprintf("contains suspicious execution/download pattern(s) [%s]", strings.Join(cmdPatterns, ", ")))
		}
		if userWritableAuto {
			reasons = append(reasons, "non-Apple RunAtLoad entry executes from a user-writable directory")
		}
		if len(reasons) == 0 {
			continue
		}

		sev := model.SeverityHigh
		if (stagingPath != "" || len(cmdPatterns) > 0) && (runAtLoad || keepAlive || kind == "launch_daemon") {
			sev = model.SeverityCritical
		}

		label := strings.TrimSpace(e.Extra["label"])
		displayTarget := label
		if displayTarget == "" {
			displayTarget = lastPathToken(prog)
		}
		cmdDisplay := firstNonEmptyStr(e.Extra["command_line"], e.CommandLine, e.Extra["program_arguments"], prog)
		plistPath := strings.TrimSpace(firstNonEmptyStr(e.FilePath, e.Extra["origin_path"]))

		plistNote := ""
		if plistPath != "" {
			plistNote = fmt.Sprintf(" Plist/origin: %q.", clipText(redactApplePreview(plistPath), 160))
		}

		title := fmt.Sprintf("Suspicious macOS %s persistence: %s", kind, clipText(redactApplePreview(orUnknown(displayTarget)), 64))
		desc := fmt.Sprintf(
			"Host %q%s defines macOS %s %q (scope=%s, user=%s, run_at_load=%t, keep_alive=%t, is_apple_vendor=%t) that %s. "+
				"Command/program: %q.%s Launchd agents, daemons, and login items running staging binaries or shell/download cradles are a primary macOS persistence mechanism.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			kind,
			clipText(redactApplePreview(orUnknown(label)), 96),
			orUnknown(e.Extra["scope"]),
			orUnknown(firstNonEmptyStr(e.Extra["user_name"], e.User)),
			runAtLoad,
			keepAlive,
			isAppleVendor,
			strings.Join(reasons, "; "),
			clipText(redactApplePreview(cmdDisplay), 240),
			plistNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1543.001", "T1543.004"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. macOS TCC Sensitive Permission Grant ----------

type macosTCCSensitivePermissionGrant struct{}

func (macosTCCSensitivePermissionGrant) ID() string { return "macos-tcc-sensitive-permission-grant" }

func (macosTCCSensitivePermissionGrant) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMacOSTCCGrant}}
}

var macosSensitiveTCCServices = map[string]bool{
	"ktccservicesystempolicyallfiles":      true,
	"ktccservicescreencapture":             true,
	"ktccserviceaccessibility":             true,
	"ktccservicepostevent":                 true,
	"ktccservicelistenevent":               true,
	"ktccserviceappleevents":               true,
	"ktccserviceendpointsecurityclient":    true,
	"ktccservicesystempolicysysadminfiles": true,
}

var macosTCCLOLBinRunners = map[string]bool{
	"osascript":           true,
	"bash":                true,
	"zsh":                 true,
	"sh":                  true,
	"python":              true,
	"python3":             true,
	"perl":                true,
	"ruby":                true,
	"curl":                true,
	"ssh":                 true,
	"sshd-keygen-wrapper": true,
}

var macosTCCVersionedPythonRe = regexp.MustCompile(`^python(?:2|3)?(?:\.[0-9]+)+$`)

func isMacOSSensitiveTCCService(service string) bool {
	return macosSensitiveTCCServices[strings.ToLower(strings.TrimSpace(service))]
}

func isMacOSStandardTCCPath(p string) bool {
	norm := strings.ToLower(strings.TrimSpace(p))
	if norm == "" || strings.Contains(norm, "..") {
		return false
	}
	return strings.HasPrefix(norm, "/applications/") ||
		strings.HasPrefix(norm, "/system/") ||
		strings.HasPrefix(norm, "/library/apple/")
}

func isMacOSTCCLOLBin(client string) bool {
	base := strings.ToLower(strings.TrimSpace(lastPathToken(client)))
	if base == "" {
		return false
	}
	return macosTCCLOLBinRunners[base] || macosTCCVersionedPythonRe.MatchString(base)
}

func (r macosTCCSensitivePermissionGrant) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventMacOSTCCGrant) {
		if !strings.EqualFold(strings.TrimSpace(e.Extra["auth_status"]), "allowed") {
			continue
		}
		service := strings.TrimSpace(e.Extra["service"])
		if !isMacOSSensitiveTCCService(service) {
			continue
		}
		client := strings.TrimSpace(e.Extra["client"])
		if client == "" {
			continue
		}
		clientLower := strings.ToLower(client)
		clientType := strings.ToLower(strings.TrimSpace(e.Extra["client_type"]))
		isAbsPath := strings.HasPrefix(client, "/") || clientType == "absolute_path"

		// Anti-FP: skip stock Apple bundle IDs (e.g. com.apple.Terminal, com.apple.finder).
		if !isAbsPath && strings.HasPrefix(clientLower, "com.apple.") {
			continue
		}

		outsideStdDir := isAbsPath && !isMacOSStandardTCCPath(client)
		lolbinRunner := isMacOSTCCLOLBin(client)
		if !outsideStdDir && !lolbinRunner {
			continue
		}

		var reasons []string
		if lolbinRunner {
			reasons = append(reasons, fmt.Sprintf("script/shell/LOLBin runner (%s)", lastPathToken(client)))
		}
		if outsideStdDir {
			reasons = append(reasons, "absolute path outside /Applications/, /System/, and /Library/Apple/")
		}

		tccScope := orUnknown(e.Extra["tcc_scope"])
		reasonLabel := firstNonEmptyStr(e.Extra["auth_reason_label"], e.Extra["auth_reason"])

		title := fmt.Sprintf("macOS TCC %s granted to %s", service, clipText(redactApplePreview(client), 64))
		desc := fmt.Sprintf(
			"Host %q%s (scope=%s, user=%s) grants TCC permission %q (auth_status=allowed, auth_reason=%s) to client %q (%s). "+
				"Granting sensitive privacy/FDA/Accessibility permissions to shells, scripting interpreters, or binaries in non-standard paths enables stealthy data access and privilege abuse.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			tccScope,
			orUnknown(e.User),
			service,
			orUnknown(reasonLabel),
			clipText(redactApplePreview(client), 180),
			strings.Join(reasons, "; "),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1548"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 3. macOS TCC Direct Injection Anomaly ----------

type macosTCCDirectInjectionAnomaly struct{}

func (macosTCCDirectInjectionAnomaly) ID() string { return "macos-tcc-direct-injection-anomaly" }

func (macosTCCDirectInjectionAnomaly) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMacOSTCCGrant}}
}

func (r macosTCCDirectInjectionAnomaly) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventMacOSTCCGrant) {
		if !strings.EqualFold(strings.TrimSpace(e.Extra["auth_status"]), "allowed") {
			continue
		}
		service := strings.TrimSpace(e.Extra["service"])
		if !isMacOSSensitiveTCCService(service) {
			continue
		}

		client := strings.TrimSpace(e.Extra["client"])
		clientLower := strings.ToLower(client)
		authReason := strings.TrimSpace(e.Extra["auth_reason"])
		hasCSReq := strings.ToLower(strings.TrimSpace(e.Extra["has_csreq"]))

		isAppleClient := strings.HasPrefix(clientLower, "com.apple.")
		isMDMOrSystem := authReason == "4" || authReason == "5" || authReason == "6"

		var reasons []string
		if authReason == "0" {
			reasons = append(reasons, "auth_reason=0 (error/unspecified, hallmark of direct SQLite TCC.db insertion)")
		}
		if hasCSReq == "false" && !isAppleClient && !isMDMOrSystem {
			reasons = append(reasons, "missing code signing requirement blob (has_csreq=false) on non-Apple, non-MDM/system client")
		}
		if len(reasons) == 0 {
			continue
		}

		tccScope := orUnknown(e.Extra["tcc_scope"])
		reasonLabel := firstNonEmptyStr(e.Extra["auth_reason_label"], authReason)

		title := fmt.Sprintf("macOS TCC database tampering anomaly: %s -> %s", clipText(redactApplePreview(orUnknown(client)), 48), service)
		desc := fmt.Sprintf(
			"Host %q%s (tcc_scope=%s, user=%s) contains an allowed sensitive TCC entry for %q on service %q (auth_reason=%s, has_csreq=%s) exhibiting direct-injection indicators: %s. "+
				"Tampering directly with TCC.db bypasses macOS transparency and user-consent protections.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			tccScope,
			orUnknown(e.User),
			clipText(redactApplePreview(orUnknown(client)), 180),
			service,
			orUnknown(reasonLabel),
			orUnknown(hasCSReq),
			strings.Join(reasons, "; "),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1548", "T1562.001"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 4. macOS Quarantine Suspicious Download or Bypass ----------

type macosQuarantineSuspiciousDownload struct{}

func (macosQuarantineSuspiciousDownload) ID() string { return "macos-quarantine-suspicious-download" }

func (macosQuarantineSuspiciousDownload) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		eventMacOSQuarantineEvent,
		model.EventBashHistoryCommand,
		model.EventProcessCreate,
	}}
}

var macosQuarantineRiskyExts = map[string]bool{
	".dmg":         true,
	".pkg":         true,
	".mpkg":        true,
	".app":         true,
	".sh":          true,
	".command":     true,
	".scpt":        true,
	".applescript": true,
	".py":          true,
	".dylib":       true,
	".iso":         true,
	".zip":         true,
}

var macosQuarantineStagingSuffixes = []string{
	"trycloudflare.com",
	"serveo.net",
	"pastebin.com",
	"raw.githubusercontent.com",
	"cdn.discordapp.com",
	"discord.com",
	"transfer.sh",
	"file.io",
	"0x0.st",
	"paste.ee",
	"loca.lt",
}

func extractMacOSHostName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			return strings.TrimSpace(u.Hostname())
		}
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(strings.TrimSpace(host), "[]")
	}
	return strings.Trim(s, "[]")
}

func isMacOSRawIPHost(host string) bool {
	h := extractMacOSHostName(host)
	return h != "" && net.ParseIP(h) != nil
}

func matchMacOSStagingDomain(host string) string {
	h := strings.ToLower(strings.TrimSuffix(extractMacOSHostName(host), "."))
	if h == "" {
		return ""
	}
	for _, d := range macosQuarantineStagingSuffixes {
		if h == d || strings.HasSuffix(h, "."+d) {
			return d
		}
	}
	for _, lbl := range strings.Split(h, ".") {
		if lbl == "ngrok" || strings.HasPrefix(lbl, "ngrok-") {
			return "ngrok"
		}
		if lbl == "localtunnel" || strings.HasPrefix(lbl, "localtunnel-") {
			return "localtunnel"
		}
		if lbl == "anonfiles" {
			return "anonfiles"
		}
	}
	return ""
}

func macosQuarantineDownloadExt(e model.Event) string {
	if ext := strings.ToLower(strings.TrimSpace(e.Extra["download_ext"])); ext != "" {
		if !strings.HasPrefix(ext, ".") {
			ext = "." + ext
		}
		return ext
	}
	for _, cand := range []string{e.Extra["download_filename"], e.FilePath} {
		if s := strings.TrimSpace(cand); s != "" {
			if ext := strings.ToLower(path.Ext(s)); ext != "" {
				return ext
			}
		}
	}
	for _, rawURL := range []string{e.Extra["data_url"], e.Extra["origin_url"]} {
		if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Path != "" {
			if ext := strings.ToLower(path.Ext(u.Path)); ext != "" {
				return ext
			}
		}
	}
	return ""
}

func isMacOSXattrClearTarget(arg string) bool {
	a := strings.TrimSpace(arg)
	if a == "" {
		return false
	}
	low := strings.ToLower(a)
	for _, pfx := range []string{"/downloads/", "/tmp/", "/private/tmp/", "/var/tmp/", "/users/shared/", "/applications/"} {
		if strings.Contains(low, pfx) {
			return true
		}
	}
	if strings.HasPrefix(low, "~/downloads") || strings.HasPrefix(low, "$home/downloads") || strings.Contains(low, "/downloads") && strings.HasSuffix(low, "/downloads") {
		return true
	}
	ext := strings.ToLower(path.Ext(strings.TrimRight(low, "/")))
	if macosQuarantineRiskyExts[ext] || ext == ".bin" || ext == ".macho" || ext == ".exe" {
		return true
	}
	return false
}

func matchMacOSXattrQuarantineBypass(e model.Event, cmd string) string {
	procBase := strings.ToLower(lastPathToken(firstNonEmptyStr(e.ProcessName, e.ProcessPath)))
	for _, seg := range splitShellSegments(cmd) {
		toks := splitAppleShellTokens(seg)
		if len(toks) == 0 {
			continue
		}
		start := -1
		for i, tok := range toks {
			if strings.EqualFold(lastPathToken(tok), "xattr") {
				start = i + 1
				break
			}
		}
		if start == -1 {
			if procBase == "xattr" && e.EventType == model.EventProcessCreate {
				start = 0
			} else {
				continue
			}
		}

		hasDelete := false
		hasClear := false
		hasQuarantineAttr := false
		hasRiskyTarget := false

		for i := start; i < len(toks); i++ {
			t := toks[i]
			if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && len(t) > 1 {
				flags := t[1:]
				if strings.ContainsRune(flags, 'd') {
					hasDelete = true
				}
				if strings.ContainsRune(flags, 'c') {
					hasClear = true
				}
				continue
			}
			if strings.EqualFold(t, "com.apple.quarantine") {
				hasQuarantineAttr = true
			}
			if isMacOSXattrClearTarget(t) {
				hasRiskyTarget = true
			}
		}

		if hasDelete && hasQuarantineAttr {
			return "explicitly removes com.apple.quarantine extended attribute via xattr -d"
		}
		if hasClear && hasRiskyTarget {
			return "clears all extended attributes (including Gatekeeper quarantine) via xattr -c on executable/staging/Downloads target"
		}
	}
	return ""
}

func (r macosQuarantineSuspiciousDownload) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding

	// 1. Quarantine database downloads from raw IPs or staging/tunnel/paste domains.
	for _, e := range byType(events, eventMacOSQuarantineEvent) {
		ext := macosQuarantineDownloadExt(e)
		if !macosQuarantineRiskyExts[ext] {
			continue
		}

		var hosts []string
		seenHost := map[string]bool{}
		for _, raw := range []string{e.Extra["download_host"], e.Extra["data_url"], e.Extra["origin_url"], e.NetworkDest} {
			if h := extractMacOSHostName(raw); h != "" && !seenHost[strings.ToLower(h)] {
				seenHost[strings.ToLower(h)] = true
				hosts = append(hosts, h)
			}
		}

		var reasons []string
		matchedHost := ""
		for _, h := range hosts {
			if isMacOSRawIPHost(h) {
				reasons = append(reasons, fmt.Sprintf("downloaded directly from raw IP address (%s)", h))
				if matchedHost == "" {
					matchedHost = h
				}
				break
			}
		}
		for _, h := range hosts {
			if dom := matchMacOSStagingDomain(h); dom != "" {
				reasons = append(reasons, fmt.Sprintf("downloaded from tunneling/paste/staging domain (%s via %s)", dom, h))
				if matchedHost == "" {
					matchedHost = h
				}
				break
			}
		}
		if len(reasons) == 0 {
			continue
		}

		filename := firstNonEmptyStr(e.Extra["download_filename"], lastPathToken(e.FilePath), "unknown"+ext)
		agent := firstNonEmptyStr(e.Extra["agent_name"], e.Extra["agent_bundle_id"])
		dataURL := strings.TrimSpace(e.Extra["data_url"])
		originURL := strings.TrimSpace(e.Extra["origin_url"])

		urlNote := ""
		if dataURL != "" {
			urlNote += fmt.Sprintf(" Data URL: %q.", clipText(redactApplePreview(dataURL), 180))
		}
		if originURL != "" && originURL != dataURL {
			urlNote += fmt.Sprintf(" Origin URL: %q.", clipText(redactApplePreview(originURL), 180))
		}

		title := fmt.Sprintf("macOS quarantine suspicious download: %s from %s", clipText(redactApplePreview(filename), 48), clipText(redactApplePreview(orUnknown(matchedHost)), 48))
		desc := fmt.Sprintf(
			"Host %q%s (user=%s, agent=%s) recorded macOS Quarantine download of %q (%s) that %s.%s "+
				"Executable, installer, script, or archive payloads fetched from bare IP addresses or public tunneling/paste services are strong initial-access staging indicators.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			orUnknown(e.User),
			clipText(redactApplePreview(orUnknown(agent)), 64),
			clipText(redactApplePreview(filename), 120),
			ext,
			strings.Join(reasons, "; "),
			urlNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1105", "T1553.001"}, []model.Event{e},
		))
	}

	// 2. Quarantine attribute removal via xattr in shell history or process execution.
	for _, et := range []string{model.EventBashHistoryCommand, model.EventProcessCreate} {
		for _, e := range byType(events, et) {
			cmd := strings.TrimSpace(firstNonEmptyStr(e.CommandLine, e.Extra["command_line"]))
			if cmd == "" {
				continue
			}
			reason := matchMacOSXattrQuarantineBypass(e, cmd)
			if reason == "" {
				continue
			}

			title := "macOS Gatekeeper quarantine bypass via xattr"
			desc := fmt.Sprintf(
				"Host %q%s (user=%s, source=%s) recorded a command that %s. Command: %q. "+
					"Stripping com.apple.quarantine allows downloaded payloads to execute without Gatekeeper validation.",
				orUnknown(e.Host),
				formatEventSpan(e, e),
				orUnknown(e.User),
				e.EventType,
				reason,
				clipText(redactApplePreview(cmd), 240),
			)

			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1105", "T1553.001"}, []model.Event{e},
			))
		}
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 5. macOS Third-Party Kext or System Extension ----------

type macosThirdPartyKextOrSysext struct{}

func (macosThirdPartyKextOrSysext) ID() string { return "macos-third-party-kext-or-sysext" }

func (macosThirdPartyKextOrSysext) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMacOSLaunchdEntry}}
}

var macosInactiveSysextStates = map[string]bool{
	"terminated_uninstalled":          true,
	"uninstalled":                     true,
	"deactivated":                     true,
	"terminated_for_replacement":      true,
	"terminated_waiting_to_uninstall": true,
	"terminated_uninstalling":         true,
}

func isMacOSStandardSysextOrigin(p string) bool {
	norm := strings.ToLower(strings.TrimSpace(p))
	if norm == "" || strings.Contains(norm, "..") {
		return false
	}
	return strings.HasPrefix(norm, "/applications/") || strings.HasPrefix(norm, "/library/")
}

func (r macosThirdPartyKextOrSysext) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventMacOSLaunchdEntry) {
		if !strings.EqualFold(strings.TrimSpace(e.Extra["kind"]), "system_extension") {
			continue
		}
		if isAppleWave1True(e.Extra["is_apple_vendor"]) {
			continue
		}
		state := strings.TrimSpace(e.Extra["state"])
		if macosInactiveSysextStates[strings.ToLower(state)] {
			continue
		}

		label := strings.TrimSpace(firstNonEmptyStr(e.Extra["label"], lastPathToken(e.Extra["origin_path"])))
		teamID := strings.TrimSpace(e.Extra["team_id"])
		originPath := strings.TrimSpace(e.Extra["origin_path"])
		categories := strings.TrimSpace(e.Extra["categories"])

		var escalations []string
		if teamID == "" {
			escalations = append(escalations, "missing Apple Developer Team ID")
		}
		if originPath != "" && !isMacOSStandardSysextOrigin(originPath) {
			escalations = append(escalations, fmt.Sprintf("origin_path %q is outside /Applications/ and /Library/", clipText(redactApplePreview(originPath), 120)))
		}

		sev := model.SeverityMedium
		if len(escalations) > 0 {
			sev = model.SeverityHigh
		}

		escNote := ""
		if len(escalations) > 0 {
			escNote = " Escalated to high severity due to: " + strings.Join(escalations, "; ") + "."
		}
		catNote := ""
		if categories != "" {
			catNote = fmt.Sprintf(", categories=%s", clipText(redactApplePreview(categories), 80))
		}

		title := fmt.Sprintf("Third-party macOS system extension: %s", clipText(redactApplePreview(orUnknown(label)), 64))
		desc := fmt.Sprintf(
			"Host %q%s registers non-Apple macOS system extension %q (team_id=%s, state=%s%s, origin_path=%q).%s "+
				"Third-party system extensions operate with privileged system/network/endpoint-security access and should be verified against authorized enterprise tooling.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			clipText(redactApplePreview(orUnknown(label)), 96),
			orUnknown(teamID),
			orUnknown(state),
			catNote,
			clipText(redactApplePreview(orUnknown(originPath)), 180),
			escNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1547.006"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 6. macOS DYLD_INSERT_LIBRARIES Hijack or Persistence ----------

type macosDylibHijackOrPersistence struct{}

func (macosDylibHijackOrPersistence) ID() string { return "macos-dylib-hijack-or-persistence" }

func (macosDylibHijackOrPersistence) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMacOSLaunchdEntry}}
}

func (r macosDylibHijackOrPersistence) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventMacOSLaunchdEntry) {
		dyldVal := strings.TrimSpace(e.Extra["dyld_insert_libraries"])
		inlineCmd := ""
		for _, raw := range []string{e.Extra["command_line"], e.Extra["program_arguments"], e.CommandLine} {
			if strings.Contains(strings.ToUpper(raw), "DYLD_INSERT_LIBRARIES=") {
				inlineCmd = strings.TrimSpace(raw)
				break
			}
		}
		if dyldVal == "" && inlineCmd == "" {
			continue
		}

		label := strings.TrimSpace(e.Extra["label"])
		kind := orUnknown(e.Extra["kind"])
		var details []string
		if dyldVal != "" {
			details = append(details, fmt.Sprintf("EnvironmentVariables DYLD_INSERT_LIBRARIES=%q", clipText(redactApplePreview(dyldVal), 180)))
		}
		if inlineCmd != "" {
			details = append(details, fmt.Sprintf("inline command/arguments specify DYLD_INSERT_LIBRARIES (%q)", clipText(redactApplePreview(inlineCmd), 180)))
		}

		title := fmt.Sprintf("macOS DYLD_INSERT_LIBRARIES injection in %s: %s", kind, clipText(redactApplePreview(orUnknown(label)), 56))
		desc := fmt.Sprintf(
			"Host %q%s configures DYLD_INSERT_LIBRARIES on macOS %s %q (program=%q): %s. "+
				"Injecting dynamic libraries via DYLD_INSERT_LIBRARIES in launchd entries enables stealthy code execution, persistence, and TCC inheritance.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			kind,
			clipText(redactApplePreview(orUnknown(label)), 96),
			clipText(redactApplePreview(orUnknown(macosLaunchdEffectiveProgram(e))), 160),
			strings.Join(details, "; "),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1574.006"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 7. macOS Hidden Local User Account ----------

type macosHiddenLocalUser struct{}

func (macosHiddenLocalUser) ID() string { return "macos-hidden-local-user" }

func (macosHiddenLocalUser) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMacOSUserAccount}}
}

var macosInteractiveShells = map[string]bool{
	"/bin/zsh":               true,
	"/bin/bash":              true,
	"/bin/sh":                true,
	"/bin/tcsh":              true,
	"/bin/ksh":               true,
	"/usr/local/bin/zsh":     true,
	"/opt/homebrew/bin/zsh":  true,
	"/usr/local/bin/bash":    true,
	"/opt/homebrew/bin/bash": true,
}

func (r macosHiddenLocalUser) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventMacOSUserAccount) {
		if isAppleWave1True(e.Extra["is_system_account"]) {
			continue
		}
		username := strings.TrimSpace(firstNonEmptyStr(e.Extra["username"], e.User))
		userLower := strings.ToLower(username)
		if userLower == "" || strings.HasPrefix(userLower, "_") || userLower == "root" || userLower == "daemon" || userLower == "nobody" {
			continue
		}

		isHidden := isAppleWave1True(e.Extra["is_hidden"])
		uidStr := strings.TrimSpace(e.Extra["uid"])
		uidVal, uidErr := strconv.Atoi(uidStr)
		shell := strings.TrimSpace(e.Extra["shell"])
		lowUIDInteractive := uidErr == nil && uidVal >= 0 && uidVal < 500 && macosInteractiveShells[strings.ToLower(shell)]

		if !isHidden && !lowUIDInteractive {
			continue
		}

		var reasons []string
		if isHidden {
			reasons = append(reasons, "account has IsHidden=true (hidden from macOS login window and System Settings)")
		}
		if lowUIDInteractive {
			reasons = append(reasons, fmt.Sprintf("non-system account has sub-500 UID (%d) paired with interactive shell %q", uidVal, shell))
		}

		home := strings.TrimSpace(e.Extra["home"])
		gid := strings.TrimSpace(e.Extra["gid"])

		title := fmt.Sprintf("Hidden or stealth local macOS user account: %s", clipText(redactApplePreview(username), 48))
		desc := fmt.Sprintf(
			"Host %q%s defines local macOS account %q (uid=%s, gid=%s, home=%q, shell=%q, is_hidden=%t) matching stealth-account criteria: %s. "+
				"Hiding local accounts via IsHidden or assigning sub-500 UIDs with interactive login shells is a common macOS persistence technique.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			clipText(redactApplePreview(username), 64),
			orUnknown(uidStr),
			orUnknown(gid),
			clipText(redactApplePreview(orUnknown(home)), 120),
			clipText(redactApplePreview(orUnknown(shell)), 120),
			isHidden,
			strings.Join(reasons, "; "),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1136.001", "T1564.002"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}
