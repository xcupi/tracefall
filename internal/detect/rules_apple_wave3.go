package detect

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"tracefall/internal/model"
)

// Apple Wave 3 (FOR518) local event type constants matching the shared
// parser/ingestion contract byte-for-byte so internal/detect remains
// decoupled from parser packages. eventMacOSQuarantineEvent (Wave 1) and
// eventMacOSFSEventsEntry (Wave 2) are already declared in this package.
const (
	eventMacOSKnowledgeCEntry = "macos_knowledgec_entry"
	eventMacOSBiomeEntry      = "macos_biome_entry"
	eventMacOSSafariVisit     = "macos_safari_visit"
	eventMacOSSafariDownload  = "macos_safari_download"
)

func appleWave3Rules() []Rule {
	return []Rule{
		macosSuspiciousTerminalOrOSAScriptUsage{},
		macosDownloadToExecutionBurst{},
		macosKeychainOrCredentialHarvest{},
		macosEncryptedContainerStaging{},
	}
}

var (
	appleW3PassphraseFlagRe = regexp.MustCompile(`(?i)(--?passphrase(?:=|\s+))("[^"]*"|'[^']*'|\S+)`)
	appleW3StdinPipePassRe  = regexp.MustCompile(`(?i)(\b(?:echo|printf)\s+(?:-[neE]+\s+)?)("[^"]*"|'[^']*'|\S+)(\s*\|\s*(?:sudo\s+)?(?:[\w./-]*hdiutil|[\w./-]*openssl)\b)`)
	appleW3OpenSSLPassRe    = regexp.MustCompile(`(?i)(\bopenssl\b[^|;&\n]*?\s-pass\s+(?:"|')?pass:)([^"'\s]+)`)
	appleW3OpenSSLKeyRe     = regexp.MustCompile(`(?i)(\bopenssl\b[^|;&\n]*?\s-k\s+)("[^"]*"|'[^']*'|\S+)`)
	appleW3ZipPassRe        = regexp.MustCompile(`(\bzip\b[^|;&\n]*?\s-P\s+)("[^"]*"|'[^']*'|\S+)`)
	appleW37zPassRe         = regexp.MustCompile(`(?i)(\b7z[az]?\b[^|;&\n]*?\s-p)("[^"]*"|'[^']*'|\S+)`)
	appleW3SecurityExpPRe   = regexp.MustCompile(`(\bsecurity\b[^|;&\n]*?\s-P\s+)("[^"]*"|'[^']*'|\S+)`)
	appleW3SecurityUnlockRe = regexp.MustCompile(`(\bsecurity\b[^|;&\n]*?\sunlock-keychain\b[^|;&\n]*?\s-p\s+)("[^"]*"|'[^']*'|\S+)`)
	appleW3OSAPasswordRe    = regexp.MustCompile(`(?i)(\bpassword\s+)("[^"]*"|'[^']*')`)
)

// redactAppleWave3Preview masks macOS archive/container/keychain/osascript
// passwords and passphrases before delegating to redactApplePreview (and
// cmdsem.Redact) so secrets never leak into findings.
func redactAppleWave3Preview(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = appleW3PassphraseFlagRe.ReplaceAllString(s, "${1}<redacted>")
	s = appleW3StdinPipePassRe.ReplaceAllString(s, "${1}<redacted>${3}")
	s = appleW3OpenSSLPassRe.ReplaceAllString(s, "${1}<redacted>")
	s = appleW3OpenSSLKeyRe.ReplaceAllString(s, "${1}<redacted>")
	s = appleW3ZipPassRe.ReplaceAllString(s, "${1}<redacted>")
	s = appleW37zPassRe.ReplaceAllString(s, "${1}<redacted>")
	s = appleW3SecurityExpPRe.ReplaceAllString(s, "${1}<redacted>")
	s = appleW3SecurityUnlockRe.ReplaceAllString(s, "${1}<redacted>")
	s = appleW3OSAPasswordRe.ReplaceAllString(s, `${1}"<redacted>"`)
	return redactApplePreview(s)
}

func macosWave3CommandLine(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.CommandLine, e.Extra["command_line"]))
}

func macosWave3ProcBase(e model.Event) string {
	return strings.ToLower(lastPathToken(firstNonEmptyStr(e.ProcessName, e.ProcessPath)))
}

func macosWave3HasStagingPath(s string) string {
	low := strings.ToLower(s)
	for _, pfx := range []string{
		"/private/var/tmp/",
		"/private/tmp/",
		"/var/tmp/",
		"/tmp/",
		"/users/shared/",
	} {
		if strings.Contains(low, pfx) {
			return pfx
		}
	}
	return ""
}

// ---------- 1. macOS Suspicious Terminal or osascript Usage ----------

type macosSuspiciousTerminalOrOSAScriptUsage struct{}

func (macosSuspiciousTerminalOrOSAScriptUsage) ID() string {
	return "macos-suspicious-terminal-or-osascript-usage"
}

func (macosSuspiciousTerminalOrOSAScriptUsage) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventBashHistoryCommand,
		model.EventProcessCreate,
		eventMacOSKnowledgeCEntry,
		eventMacOSBiomeEntry,
	}}
}

var (
	macosW3OSAScriptRe      = regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])osascript(?:\s|$|['";|&)])`)
	macosW3DoShellScriptRe  = regexp.MustCompile(`(?i)\bdo\s+shell\s+script\b`)
	macosW3DisplayDialogRe  = regexp.MustCompile(`(?i)\bdisplay\s+dialog\b`)
	macosW3HiddenOrPassRe   = regexp.MustCompile(`(?i)\bhidden\s+answer\b|\bpassword\b`)
	macosW3NetOrBase64Re    = regexp.MustCompile(`(?i)\bcurl\b|https?://|\bbase64\b`)
	macosW3CurlWgetPipeRe   = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^;\n]*\|\s*(?:sudo\s+)?(?:/[\w./-]*/)?(osascript|sh|bash|zsh|python(?:3(?:\.[0-9]+)?)?)\b`)
	macosW3MacContextRe     = regexp.MustCompile(`(?i)\b(?:osascript|launchctl|xattr|dscl|plutil|defaults|pbpaste|screencapture|security)\b|com\.apple\.|/library/launch|/library/application|/users/shared/|/users/|/private/tmp/|\.(?:dmg|pkg|mpkg|command|scpt|applescript)\b`)
	macosW3LaunchctlLoadRe  = regexp.MustCompile(`(?i)\blaunchctl\b[^;\n]*\b(?:load|bootstrap)\b`)
	macosW3LoadBootstrapRe  = regexp.MustCompile(`(?i)\b(?:load|bootstrap)\b`)
	macosW3DSCLCreateRe     = regexp.MustCompile(`(?i)\bdscl\b[^;\n]*-?create\s+/Users/\S+`)
	macosW3DSCLAppendAdmRe  = regexp.MustCompile(`(?i)\bdscl\b[^;\n]*-?append\s+/Groups/(?:admin|wheel)\b`)
	macosW3DSCLHiddenRe     = regexp.MustCompile(`(?i)\bdscl\b[^;\n]*\bIsHidden\b`)
	macosW3DSCLSub500UIDRe  = regexp.MustCompile(`(?i)\bUniqueID\s+(?:[0-4]\d{2}|\d{1,2})\b`)
	macosW3DSCLReadOnlyRe   = regexp.MustCompile(`(?i)\bdscl\b[^;\n]*(?:-?read|-?list)\b`)
	macosW3SQLiteTCCRe      = regexp.MustCompile(`(?i)\bsqlite3\b[^;\n]*\bTCC\.db\b`)
	macosW3PlistLaunchdRe   = regexp.MustCompile(`(?i)\b(?:plutil|defaults\s+write)\b[^;\n]*\bLaunch(?:Agents|Daemons)\b`)
	macosW3PbpastePipeRe    = regexp.MustCompile(`(?i)\bpbpaste\s*\|`)
	macosW3ScreenCapQuietRe = regexp.MustCompile(`(?i)\bscreencapture\b[^;\n]*\s-[a-zA-Z]*x[a-zA-Z]*(?:\s|$)`)

	macosW3KBSuspiciousPatterns = []struct {
		re       *regexp.Regexp
		label    string
		critical bool
	}{
		{regexp.MustCompile(`(?i)\bdo\s+shell\s+script\b`), "do shell script", false},
		{regexp.MustCompile(`(?i)password`), "password", false},
		{regexp.MustCompile(`(?i)keychain`), "keychain", false},
		{regexp.MustCompile(`(?i)\bcurl\b`), "curl", false},
		{regexp.MustCompile(`(?i)\bwget\b`), "wget", false},
		{regexp.MustCompile(`(?i)\bbase64\b`), "base64", false},
		{regexp.MustCompile(`(?i)\bTCC\.db\b`), "TCC.db", true},
		{regexp.MustCompile(`(?i)/private/tmp/|/var/tmp/|/tmp/`), "/tmp/", false},
		{regexp.MustCompile(`(?i)/Users/Shared/`), "/Users/Shared/", false},
	}
)

func matchMacOSOffensiveCLI(e model.Event, cmd string) (reasons []string, escalations []string) {
	procBase := macosWave3ProcBase(e)
	isOSAScript := macosW3OSAScriptRe.MatchString(cmd) || procBase == "osascript"

	if isOSAScript {
		if macosW3DisplayDialogRe.MatchString(cmd) && macosW3HiddenOrPassRe.MatchString(cmd) {
			reasons = append(reasons, "osascript credential-phishing display dialog")
			escalations = append(escalations, "credential-phishing osascript display dialog")
		}
		if macosW3DoShellScriptRe.MatchString(cmd) {
			reasons = append(reasons, "osascript executing do shell script")
		}
		if macosW3NetOrBase64Re.MatchString(cmd) {
			reasons = append(reasons, "osascript combined with curl/HTTP/base64 staging")
		}
	}

	if m := macosW3CurlWgetPipeRe.FindStringSubmatch(cmd); len(m) >= 2 {
		interp := strings.ToLower(m[1])
		hasMacCtx := interp == "osascript" ||
			macosW3MacContextRe.MatchString(cmd) ||
			strings.Contains(strings.ToLower(e.ArtifactType), "macos")
		if hasMacCtx {
			reasons = append(reasons, fmt.Sprintf("curl/wget piped directly to %s in macOS context", interp))
		}
	}

	if macosW3LaunchctlLoadRe.MatchString(cmd) ||
		(procBase == "launchctl" && macosW3LoadBootstrapRe.MatchString(cmd)) {
		reasons = append(reasons, "launchctl load/bootstrap persistence activation")
	}

	dsclReadOnly := macosW3DSCLReadOnlyRe.MatchString(cmd) &&
		!macosW3DSCLCreateRe.MatchString(cmd) &&
		!macosW3DSCLAppendAdmRe.MatchString(cmd) &&
		!macosW3DSCLHiddenRe.MatchString(cmd)
	if !dsclReadOnly {
		if macosW3DSCLAppendAdmRe.MatchString(cmd) {
			reasons = append(reasons, "dscl adding user to privileged admin/wheel group")
			escalations = append(escalations, "dscl admin/wheel group membership modification")
		}
		if macosW3DSCLHiddenRe.MatchString(cmd) {
			reasons = append(reasons, "dscl configuring hidden local user (IsHidden)")
			escalations = append(escalations, "dscl hidden user creation")
		} else if macosW3DSCLCreateRe.MatchString(cmd) {
			reasons = append(reasons, "dscl local user creation")
			if strings.Contains(strings.ToLower(cmd), "/groups/admin") || macosW3DSCLSub500UIDRe.MatchString(cmd) {
				escalations = append(escalations, "dscl privileged/stealth user creation")
			}
		}
	}

	if macosW3SQLiteTCCRe.MatchString(cmd) ||
		(procBase == "sqlite3" && strings.Contains(strings.ToLower(cmd), "tcc.db")) {
		reasons = append(reasons, "sqlite3 accessing or modifying macOS TCC.db")
		escalations = append(escalations, "direct sqlite3 manipulation of TCC.db")
	}

	if macosW3PlistLaunchdRe.MatchString(cmd) {
		reasons = append(reasons, "plutil/defaults write targeting LaunchAgents/LaunchDaemons")
	}

	if macosW3PbpastePipeRe.MatchString(cmd) {
		reasons = append(reasons, "clipboard exfiltration/execution via pbpaste pipe")
	}

	if macosW3ScreenCapQuietRe.MatchString(cmd) {
		reasons = append(reasons, "silent screenshot capture via screencapture -x")
	}

	return reasons, escalations
}

func isMacOSScriptEditorOrOSABundle(bundle string) bool {
	b := strings.ToLower(strings.TrimSpace(bundle))
	return b == "com.apple.scripteditor2" ||
		b == "osascript" ||
		strings.HasSuffix(b, ".osascript")
}

func (r macosSuspiciousTerminalOrOSAScriptUsage) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding

	// 1. Offensive CLI patterns from shell history and process creation.
	for _, et := range []string{model.EventBashHistoryCommand, model.EventProcessCreate} {
		for _, e := range byType(events, et) {
			cmd := macosWave3CommandLine(e)
			if cmd == "" {
				continue
			}
			reasons, escalations := matchMacOSOffensiveCLI(e, cmd)
			if len(reasons) == 0 {
				continue
			}

			sev := model.SeverityHigh
			escNote := ""
			if len(escalations) > 0 {
				sev = model.SeverityCritical
				escNote = fmt.Sprintf(" Escalated to critical due to: %s.", strings.Join(escalations, "; "))
			}

			redacted := clipText(redactAppleWave3Preview(cmd), 240)
			title := fmt.Sprintf("macOS suspicious offensive CLI/osascript activity (%s)", clipText(reasons[0], 64))
			desc := fmt.Sprintf(
				"Host %q%s (user=%s, source=%s) recorded macOS offensive CLI/scripting activity matching [%s].%s Command: %q. "+
					"Abuse of osascript, launchctl, dscl, TCC.db, LaunchAgents/LaunchDaemons plists, pbpaste, or silent screencapture indicates active macOS post-exploitation or credential phishing.",
				orUnknown(e.Host),
				formatEventSpan(e, e),
				orUnknown(e.User),
				e.EventType,
				strings.Join(reasons, "; "),
				escNote,
				redacted,
			)

			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				sev, model.ConfidenceHigh, desc,
				[]string{"T1059.002"}, []model.Event{e},
			))
		}
	}

	// 2. KnowledgeC and Biome activity for ScriptEditor2 / osascript with suspicious payload indicators.
	for _, et := range []string{eventMacOSKnowledgeCEntry, eventMacOSBiomeEntry} {
		for _, e := range byType(events, et) {
			bundle := firstNonEmptyStr(e.Extra["bundle_id"], e.Extra["value_string"])
			if !isMacOSScriptEditorOrOSABundle(bundle) {
				continue
			}

			var payloadParts []string
			for _, field := range []string{e.Extra["title"], e.Extra["extracted_strings"], e.Extra["value_string"]} {
				s := strings.TrimSpace(field)
				if s != "" && !strings.EqualFold(s, strings.TrimSpace(bundle)) {
					payloadParts = append(payloadParts, s)
				}
			}
			payload := strings.Join(payloadParts, " | ")
			if payload == "" {
				continue
			}

			var matched []string
			var escalations []string
			if macosW3DisplayDialogRe.MatchString(payload) && macosW3HiddenOrPassRe.MatchString(payload) {
				matched = append(matched, "credential-phishing display dialog")
				escalations = append(escalations, "credential-phishing display dialog")
			}
			for _, pat := range macosW3KBSuspiciousPatterns {
				if pat.re.MatchString(payload) {
					matched = append(matched, pat.label)
					if pat.critical {
						escalations = append(escalations, pat.label)
					}
				}
			}
			if len(matched) == 0 {
				continue
			}

			sev := model.SeverityHigh
			escNote := ""
			if len(escalations) > 0 {
				sev = model.SeverityCritical
				escNote = fmt.Sprintf(" Escalated to critical due to: %s.", strings.Join(escalations, ", "))
			}

			title := fmt.Sprintf("macOS suspicious ScriptEditor/osascript artifact (%s)", clipText(redactAppleWave3Preview(bundle), 48))
			desc := fmt.Sprintf(
				"Host %q%s (user=%s, source=%s, bundle_id=%s) recorded AppleScript/osascript execution metadata containing suspicious indicators [%s].%s Details: %q. "+
					"KnowledgeC and Biome artifacts tying ScriptEditor2 or osascript to shell commands, credentials, Keychain, or staging directories corroborate malicious script execution.",
				orUnknown(e.Host),
				formatEventSpan(e, e),
				orUnknown(e.User),
				e.EventType,
				clipText(redactAppleWave3Preview(bundle), 64),
				strings.Join(matched, ", "),
				escNote,
				clipText(redactAppleWave3Preview(payload), 240),
			)

			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				sev, model.ConfidenceHigh, desc,
				[]string{"T1059.002"}, []model.Event{e},
			))
		}
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. macOS Download-to-Execution Burst ----------

type macosDownloadToExecutionBurst struct{}

func (macosDownloadToExecutionBurst) ID() string { return "macos-download-to-execution-burst" }

func (macosDownloadToExecutionBurst) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		eventMacOSSafariDownload,
		eventMacOSQuarantineEvent,
		eventMacOSKnowledgeCEntry,
		eventMacOSBiomeEntry,
	}}
}

const macosDownloadToExecWindow = 15 * time.Minute

var (
	macosW3ExecDownloadExts = map[string]bool{
		".dmg":         true,
		".pkg":         true,
		".mpkg":        true,
		".zip":         true,
		".app":         true,
		".sh":          true,
		".command":     true,
		".iso":         true,
		".scpt":        true,
		".applescript": true,
	}

	macosW3KnowledgeCFocusStreams = map[string]bool{
		"/app/infocus":  true,
		"/app/usage":    true,
		"/app/activity": true,
	}

	macosW3LauncherBundles = map[string]bool{
		"com.apple.installer":        true,
		"com.apple.diskimagemounter": true,
		"com.apple.terminal":         true,
		"com.googlecode.iterm2":      true,
		"com.apple.scripteditor2":    true,
		"com.apple.archiveutility":   true,
		"osascript":                  true,
		"com.apple.osascript":        true,
	}
)

func macosWave3DownloadExt(e model.Event) string {
	if ext := strings.ToLower(strings.TrimSpace(e.Extra["download_ext"])); ext != "" {
		if !strings.HasPrefix(ext, ".") {
			ext = "." + ext
		}
		return ext
	}
	for _, cand := range []string{e.Extra["download_filename"], e.Extra["download_path"], e.FilePath} {
		s := strings.TrimRight(strings.TrimSpace(cand), "/")
		if s != "" {
			if ext := strings.ToLower(path.Ext(s)); ext != "" {
				return ext
			}
		}
	}
	for _, rawURL := range []string{e.Extra["url"], e.Extra["data_url"], e.Extra["origin_url"]} {
		if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Path != "" {
			p := strings.TrimRight(u.Path, "/")
			if ext := strings.ToLower(path.Ext(p)); ext != "" {
				return ext
			}
		}
	}
	return ""
}

func macosWave3LauncherBundle(e model.Event) string {
	switch e.EventType {
	case eventMacOSKnowledgeCEntry:
		stream := strings.ToLower(strings.TrimSpace(e.Extra["stream_name"]))
		if !macosW3KnowledgeCFocusStreams[stream] {
			return ""
		}
	case eventMacOSBiomeEntry:
		if strings.EqualFold(strings.TrimSpace(e.Extra["record_state"]), "deleted") {
			return ""
		}
	default:
		return ""
	}
	cand := strings.TrimSpace(firstNonEmptyStr(e.Extra["bundle_id"], e.Extra["value_string"]))
	if cand == "" {
		return ""
	}
	low := strings.ToLower(cand)
	if macosW3LauncherBundles[low] || strings.HasSuffix(low, ".osascript") {
		return cand
	}
	return ""
}

func macosWave3CompatibleIdentity(a, b model.Event) bool {
	if a.CaseID != b.CaseID {
		return false
	}
	ha, hb := strings.TrimSpace(a.Host), strings.TrimSpace(b.Host)
	if ha != "" && hb != "" && !strings.EqualFold(ha, hb) {
		return false
	}
	ua, ub := strings.TrimSpace(a.User), strings.TrimSpace(b.User)
	if ua != "" && ub != "" && !strings.EqualFold(ua, ub) {
		return false
	}
	return true
}

func (r macosDownloadToExecutionBurst) Evaluate(events []model.Event) []model.Finding {
	type dlCandidate struct {
		ev  model.Event
		ext string
	}
	type launchCandidate struct {
		ev     model.Event
		bundle string
	}

	var downloads []dlCandidate
	for _, et := range []string{eventMacOSSafariDownload, eventMacOSQuarantineEvent} {
		for _, e := range byType(events, et) {
			if e.Timestamp.IsZero() {
				continue
			}
			ext := macosWave3DownloadExt(e)
			if !macosW3ExecDownloadExts[ext] {
				continue
			}
			downloads = append(downloads, dlCandidate{ev: e, ext: ext})
		}
	}

	var launches []launchCandidate
	for _, et := range []string{eventMacOSKnowledgeCEntry, eventMacOSBiomeEntry} {
		for _, e := range byType(events, et) {
			if e.Timestamp.IsZero() {
				continue
			}
			bundle := macosWave3LauncherBundle(e)
			if bundle == "" {
				continue
			}
			launches = append(launches, launchCandidate{ev: e, bundle: bundle})
		}
	}

	if len(downloads) == 0 || len(launches) == 0 {
		return nil
	}

	sort.SliceStable(downloads, func(i, j int) bool {
		if !downloads[i].ev.Timestamp.Equal(downloads[j].ev.Timestamp) {
			return downloads[i].ev.Timestamp.Before(downloads[j].ev.Timestamp)
		}
		return downloads[i].ev.ID < downloads[j].ev.ID
	})
	sort.SliceStable(launches, func(i, j int) bool {
		if !launches[i].ev.Timestamp.Equal(launches[j].ev.Timestamp) {
			return launches[i].ev.Timestamp.Before(launches[j].ev.Timestamp)
		}
		return launches[i].ev.ID < launches[j].ev.ID
	})

	// Merge corroborating download records (e.g. Safari Downloads.plist + LSQuarantineEventsV2)
	// for the exact same payload filename on the same host/user within ±2 minutes so one
	// user download produces a single consolidated download-to-execution finding.
	type mergedDownload struct {
		anchor   dlCandidate
		events   []model.Event
		sources  []string
		seenSrc  map[string]bool
		filename string
	}
	const macosDownloadMergeWindow = 2 * time.Minute
	var merged []mergedDownload
	for _, dl := range downloads {
		fname := firstNonEmptyStr(
			dl.ev.Extra["download_filename"],
			lastPathToken(dl.ev.Extra["download_path"]),
			lastPathToken(dl.ev.FilePath),
			"payload"+dl.ext,
		)
		fnameLow := strings.ToLower(strings.TrimSpace(fname))
		foundIdx := -1
		for idx := range merged {
			m := &merged[idx]
			if m.anchor.ev.CaseID != dl.ev.CaseID {
				continue
			}
			if strings.ToLower(strings.TrimSpace(m.filename)) != fnameLow {
				continue
			}
			if !macosWave3CompatibleIdentity(m.anchor.ev, dl.ev) {
				continue
			}
			delta := dl.ev.Timestamp.Sub(m.anchor.ev.Timestamp)
			if delta < 0 {
				delta = -delta
			}
			if delta <= macosDownloadMergeWindow {
				foundIdx = idx
				break
			}
		}
		if foundIdx >= 0 {
			m := &merged[foundIdx]
			m.events = append(m.events, dl.ev)
			if !m.seenSrc[dl.ev.EventType] {
				m.seenSrc[dl.ev.EventType] = true
				m.sources = append(m.sources, dl.ev.EventType)
			}
			continue
		}
		merged = append(merged, mergedDownload{
			anchor:   dl,
			events:   []model.Event{dl.ev},
			sources:  []string{dl.ev.EventType},
			seenSrc:  map[string]bool{dl.ev.EventType: true},
			filename: fname,
		})
	}

	var out []model.Finding
	for _, mdl := range merged {
		dl := mdl.anchor
		var matchedEvents []model.Event
		var bundleList []string
		seenBundles := map[string]bool{}
		for _, ln := range launches {
			if !macosWave3CompatibleIdentity(dl.ev, ln.ev) {
				continue
			}
			delta := ln.ev.Timestamp.Sub(dl.ev.Timestamp)
			if delta < 0 || delta > macosDownloadToExecWindow {
				continue
			}
			matchedEvents = append(matchedEvents, ln.ev)
			bLow := strings.ToLower(ln.bundle)
			if !seenBundles[bLow] {
				seenBundles[bLow] = true
				bundleList = append(bundleList, ln.bundle)
			}
		}
		if len(matchedEvents) == 0 {
			continue
		}

		supporting := make([]model.Event, 0, len(mdl.events)+len(matchedEvents))
		supporting = append(supporting, mdl.events...)
		supporting = append(supporting, matchedEvents...)

		filename := mdl.filename
		hostDisp := firstNonEmptyStr(dl.ev.Host, matchedEvents[0].Host)
		userDisp := firstNonEmptyStr(dl.ev.User, matchedEvents[0].User)
		dlURL := firstNonEmptyStr(dl.ev.Extra["url"], dl.ev.Extra["data_url"], dl.ev.Extra["origin_url"])
		if dlURL == "" {
			for _, dev := range mdl.events[1:] {
				dlURL = firstNonEmptyStr(dev.Extra["url"], dev.Extra["data_url"], dev.Extra["origin_url"])
				if dlURL != "" {
					break
				}
			}
		}
		urlNote := ""
		if dlURL != "" {
			urlNote = fmt.Sprintf(" Download URL: %q.", clipText(redactAppleWave3Preview(dlURL), 180))
		}
		sort.Strings(mdl.sources)

		firstLaunch := matchedEvents[0]
		lastLaunch := matchedEvents[len(matchedEvents)-1]
		delay := firstLaunch.Timestamp.Sub(dl.ev.Timestamp).Round(time.Second)

		title := fmt.Sprintf(
			"macOS download-to-execution burst: %s followed by %s",
			clipText(redactAppleWave3Preview(filename), 48),
			clipText(redactAppleWave3Preview(bundleList[0]), 40),
		)
		desc := fmt.Sprintf(
			"Host %q%s (user=%s) downloaded executable/installer/archive payload %q (%s, source=%s) and launched [%s] (%d event(s), first within %s) within the 15-minute execution window.%s "+
				"Rapid download of a disk image, installer, archive, or script followed immediately by DiskImageMounter, Installer, Archive Utility, Terminal, or ScriptEditor focus indicates user-executed initial-access payload delivery.",
			orUnknown(hostDisp),
			formatEventSpan(dl.ev, lastLaunch),
			orUnknown(userDisp),
			clipText(redactAppleWave3Preview(filename), 120),
			dl.ext,
			strings.Join(mdl.sources, "+"),
			strings.Join(bundleList, ", "),
			len(matchedEvents),
			delay,
			urlNote,
		)

		out = append(out, newFinding(
			dl.ev.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1204.002"}, capEvents(supporting),
		))
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 3. macOS Keychain or Credential Harvest ----------

type macosKeychainOrCredentialHarvest struct{}

func (macosKeychainOrCredentialHarvest) ID() string { return "macos-keychain-or-credential-harvest" }

func (macosKeychainOrCredentialHarvest) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventBashHistoryCommand,
		model.EventProcessCreate,
	}}
}

var (
	macosW3SecurityHarvestRe = regexp.MustCompile(`(?i)\bsecurity\b[^;\n]*\b(dump-keychain|find-generic-password|find-internet-password)\b`)
	macosW3SecuritySubOnlyRe = regexp.MustCompile(`(?i)\b(dump-keychain|find-generic-password|find-internet-password)\b`)
	macosW3SecurityExportRe  = regexp.MustCompile(`(?i)\bsecurity\b[^;\n]*(?:\bexport\b[^;\n]*(?:\s-k\b|keychain)|(?:\s-k\b|keychain)[^;\n]*\bexport\b)`)
	macosW3KeychainToolRe    = regexp.MustCompile(`(?i)(?:^|[\s/'"=;|&(])(chainbreaker(?:\.py)?|keychaindump)(?:\s|$|['";|&)])`)

	macosW3CredExfilToolRe = regexp.MustCompile(`(?i)(?:^|[\s;|&(])(?:sudo\s+)?(?:/[\w./-]*/)?(sqlite3|cp|tar|zip|base64|curl|scp|rsync|cat|strings|python(?:[23](?:\.[0-9]+)?)?)(?:\s|$)`)
	macosW3KeychainFileRe  = regexp.MustCompile(`(?i)(?:login\.keychain-db|login\.keychain\b|system\.keychain\b)`)
	macosW3SafariCookieRe  = regexp.MustCompile(`(?i)cookies\.binarycookies\b`)
	macosW3ChromeDirRe     = regexp.MustCompile(`(?i)library/application(?:\\|\s)+support/google/chrome`)
	macosW3ChromeCredRe    = regexp.MustCompile(`(?i)(?:login(?:\\|\s)+data\b|\bcookies\b)`)
	macosW3FirefoxDirRe    = regexp.MustCompile(`(?i)library/application(?:\\|\s)+support/firefox`)
	macosW3FirefoxCredRe   = regexp.MustCompile(`(?i)(?:logins\.json\b|key4\.db\b)`)
)

var macosW3CredExfilProcBases = map[string]bool{
	"sqlite3": true,
	"cp":      true,
	"tar":     true,
	"zip":     true,
	"base64":  true,
	"curl":    true,
	"scp":     true,
	"rsync":   true,
	"cat":     true,
	"strings": true,
	"python":  true,
	"python2": true,
	"python3": true,
}

func matchMacOSCredentialHarvest(e model.Event, cmd string) []string {
	procBase := macosWave3ProcBase(e)
	var reasons []string

	if m := macosW3SecurityHarvestRe.FindStringSubmatch(cmd); len(m) >= 2 {
		reasons = append(reasons, "security "+strings.ToLower(m[1])+" credential extraction")
	} else if procBase == "security" {
		if m := macosW3SecuritySubOnlyRe.FindStringSubmatch(cmd); len(m) >= 2 {
			reasons = append(reasons, "security "+strings.ToLower(m[1])+" credential extraction")
		}
	}

	if macosW3SecurityExportRe.MatchString(cmd) ||
		(procBase == "security" && strings.Contains(strings.ToLower(cmd), "export") &&
			(strings.Contains(cmd, " -k") || strings.Contains(strings.ToLower(cmd), "keychain"))) {
		reasons = append(reasons, "security export keychain extraction")
	}

	if m := macosW3KeychainToolRe.FindStringSubmatch(cmd); len(m) >= 2 {
		reasons = append(reasons, "macOS keychain dumping tool ("+strings.ToLower(m[1])+")")
	} else if procBase == "chainbreaker" || procBase == "chainbreaker.py" || procBase == "keychaindump" {
		reasons = append(reasons, "macOS keychain dumping tool ("+procBase+")")
	}

	hasExfilTool := macosW3CredExfilToolRe.MatchString(cmd) || macosW3CredExfilProcBases[procBase] || strings.HasPrefix(procBase, "python3.")
	if hasExfilTool {
		if macosW3KeychainFileRe.MatchString(cmd) {
			reasons = append(reasons, "direct extraction/reading of macOS Keychain database file")
		}
		if macosW3SafariCookieRe.MatchString(cmd) {
			reasons = append(reasons, "direct extraction/reading of Safari Cookies.binarycookies")
		}
		if macosW3ChromeDirRe.MatchString(cmd) && macosW3ChromeCredRe.MatchString(cmd) {
			reasons = append(reasons, "direct extraction/reading of macOS Chrome Login Data/Cookies")
		}
		if macosW3FirefoxDirRe.MatchString(cmd) && macosW3FirefoxCredRe.MatchString(cmd) {
			reasons = append(reasons, "direct extraction/reading of macOS Firefox logins.json/key4.db")
		}
	}

	return reasons
}

func (r macosKeychainOrCredentialHarvest) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, et := range []string{model.EventBashHistoryCommand, model.EventProcessCreate} {
		for _, e := range byType(events, et) {
			cmd := macosWave3CommandLine(e)
			if cmd == "" {
				continue
			}
			reasons := matchMacOSCredentialHarvest(e, cmd)
			if len(reasons) == 0 {
				continue
			}

			redacted := clipText(redactAppleWave3Preview(cmd), 240)
			title := fmt.Sprintf("macOS Keychain or browser credential harvest (%s)", clipText(reasons[0], 60))
			desc := fmt.Sprintf(
				"Host %q%s (user=%s, source=%s) executed a command matching macOS credential harvesting [%s]. Command: %q. "+
					"Dumping macOS Keychains or copying/querying Safari, Chrome, or Firefox credential and cookie stores is a critical credential-access indicator.",
				orUnknown(e.Host),
				formatEventSpan(e, e),
				orUnknown(e.User),
				e.EventType,
				strings.Join(reasons, "; "),
				redacted,
			)

			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityCritical, model.ConfidenceHigh, desc,
				[]string{"T1555.001"}, []model.Event{e},
			))
		}
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 4. macOS Encrypted Container Staging ----------

type macosEncryptedContainerStaging struct{}

func (macosEncryptedContainerStaging) ID() string { return "macos-encrypted-container-staging" }

func (macosEncryptedContainerStaging) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventBashHistoryCommand,
		model.EventProcessCreate,
		eventMacOSFSEventsEntry,
	}}
}

var (
	macosW3HdiutilCreateEncRe = regexp.MustCompile(`(?i)\bhdiutil\b[^;\n]*\bcreate\b[^;\n]*(?:-encryption(?:\s+(?:AES-128|AES-256))?|--?passphrase|-stdinpass)\b`)
	macosW3HdiutilAttachRe    = regexp.MustCompile(`(?i)\bhdiutil\b[^;\n]*\b(?:attach|mount)\b`)
	macosW3ZipEncryptedRe     = regexp.MustCompile(`(?i)\bzip\b[^;\n]*(?-i:\s-[a-zA-Z]*e[a-zA-Z]*(?:\s|$)|\s--encrypt(?:\s|$)|\s-P\s+)`)
	macosW3OpenSSLEncRe       = regexp.MustCompile(`(?i)\bopenssl\b[^;\n]*\benc\b`)
	macosW37zPassArchiveRe    = regexp.MustCompile(`(?i)\b7z[az]?\b[^;\n]*\ba\b[^;\n]*\s-p\S*`)

	macosW3SensitiveArchiveDirRe = regexp.MustCompile(`(?i)(?:keychains|login\.keychain|(?:^|[\s/~"'=])\.ssh(?:/|\b)|/documents(?:/|\b)|~/documents(?:/|\b)|/desktop(?:/|\b)|~/desktop(?:/|\b)|/users/)`)
	macosW3HighRiskCredTargetRe  = regexp.MustCompile(`(?i)(?:keychains|login\.keychain|(?:^|[\s/~"'=])\.ssh(?:/|\b)|\bcredentials?\b|\bcreds\b)`)

	macosW3FSEventsContainerExts = map[string]bool{
		".dmg":          true,
		".sparsebundle": true,
		".sparseimage":  true,
	}
)

func isMacOSWave3FSEventsStagingDir(cleanPath string) bool {
	low := strings.ToLower(cleanPath)
	for _, pfx := range []string{
		"/tmp/",
		"/private/tmp/",
		"/var/tmp/",
		"/private/var/tmp/",
		"/users/shared/",
	} {
		if strings.HasPrefix(low, pfx) && len(low) > len(pfx) {
			return true
		}
	}
	return false
}

func matchMacOSEncryptedContainerCmd(e model.Event, cmd string) (reasons []string, escalations []string) {
	stagingPath := macosWave3HasStagingPath(cmd)
	hasHighCred := macosW3HighRiskCredTargetRe.MatchString(cmd)
	hasSensDir := macosW3SensitiveArchiveDirRe.MatchString(cmd)

	if macosW3HdiutilCreateEncRe.MatchString(cmd) {
		reasons = append(reasons, "hdiutil create with encryption/passphrase")
		if stagingPath != "" {
			escalations = append(escalations, fmt.Sprintf("encrypted disk image staged in %s", stagingPath))
		}
		if hasHighCred {
			escalations = append(escalations, "targets Keychains/.ssh/credentials")
		}
	}

	if macosW3HdiutilAttachRe.MatchString(cmd) && stagingPath != "" {
		reasons = append(reasons, fmt.Sprintf("hdiutil attach targeting staging path (%s)", stagingPath))
		escalations = append(escalations, fmt.Sprintf("disk image mounted from staging path %s", stagingPath))
	}

	if macosW3ZipEncryptedRe.MatchString(cmd) && (hasSensDir || stagingPath != "") {
		reasons = append(reasons, "encrypted zip archive targeting sensitive or staging directory")
		if stagingPath != "" {
			escalations = append(escalations, fmt.Sprintf("staged in %s", stagingPath))
		}
		if hasHighCred {
			escalations = append(escalations, "archives Keychains/.ssh/credentials")
		}
	}

	if macosW3OpenSSLEncRe.MatchString(cmd) && (hasSensDir || stagingPath != "") {
		reasons = append(reasons, "openssl enc encryption targeting sensitive or staging directory")
		if stagingPath != "" {
			escalations = append(escalations, fmt.Sprintf("staged in %s", stagingPath))
		}
		if hasHighCred {
			escalations = append(escalations, "encrypts Keychains/.ssh/credentials")
		}
	}

	if macosW37zPassArchiveRe.MatchString(cmd) && (hasSensDir || stagingPath != "") {
		reasons = append(reasons, "password-protected 7z archive targeting sensitive or staging directory")
		if stagingPath != "" {
			escalations = append(escalations, fmt.Sprintf("staged in %s", stagingPath))
		}
		if hasHighCred {
			escalations = append(escalations, "archives Keychains/.ssh/credentials")
		}
	}

	return reasons, escalations
}

func (r macosEncryptedContainerStaging) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding

	// 1. CLI encrypted container/archive staging in shell history and process creation.
	for _, et := range []string{model.EventBashHistoryCommand, model.EventProcessCreate} {
		for _, e := range byType(events, et) {
			cmd := macosWave3CommandLine(e)
			if cmd == "" {
				continue
			}
			reasons, escalations := matchMacOSEncryptedContainerCmd(e, cmd)
			if len(reasons) == 0 {
				continue
			}

			sev := model.SeverityMedium
			escNote := ""
			if len(escalations) > 0 {
				sev = model.SeverityHigh
				escNote = fmt.Sprintf(" Escalated to high due to: %s.", strings.Join(escalations, "; "))
			}

			redacted := clipText(redactAppleWave3Preview(cmd), 240)
			title := fmt.Sprintf("macOS encrypted container/archive staging (%s)", clipText(reasons[0], 56))
			desc := fmt.Sprintf(
				"Host %q%s (user=%s, source=%s) recorded encrypted disk-image or archive staging matching [%s].%s Command: %q. "+
					"Creating encrypted DMG images or password-protected archives of sensitive directories is commonly used to stage data for covert exfiltration.",
				orUnknown(e.Host),
				formatEventSpan(e, e),
				orUnknown(e.User),
				e.EventType,
				strings.Join(reasons, "; "),
				escNote,
				redacted,
			)

			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				sev, model.ConfidenceHigh, desc,
				[]string{"T1560.001"}, []model.Event{e},
			))
		}
	}

	// 2. FSEvents creation of .dmg / .sparsebundle / .sparseimage in staging paths.
	for _, e := range byType(events, eventMacOSFSEventsEntry) {
		cleanPath := normalizeMacOSFSEventsPath(firstNonEmptyStr(e.Extra["path"], e.FilePath))
		if cleanPath == "" || !isMacOSWave3FSEventsStagingDir(cleanPath) {
			continue
		}
		created := isAppleWave1True(e.Extra["is_created"]) || hasMacOSFSEventsFlag(e.Extra["flags"], "created")
		if !created {
			continue
		}
		ext := strings.ToLower(path.Ext(strings.TrimRight(cleanPath, "/")))
		if !macosW3FSEventsContainerExts[ext] {
			continue
		}

		pathDisplay := clipText(redactAppleWave3Preview(cleanPath), 180)
		baseDisplay := clipText(redactAppleWave3Preview(path.Base(cleanPath)), 64)
		title := fmt.Sprintf("macOS disk image container created in staging path: %s", baseDisplay)
		desc := fmt.Sprintf(
			"Host %q%s recorded FSEvents creation of macOS container %q (%s) inside a temporary/shared staging directory. "+
				"Escalated to high due to container staging in /tmp or /Users/Shared. Creating disk images or sparse bundles in temp/shared directories indicates collection and staging prior to exfiltration.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			pathDisplay,
			ext,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1560.001"}, []model.Event{e},
		))
	}

	sortFindingsDeterministic(out)
	return out
}
