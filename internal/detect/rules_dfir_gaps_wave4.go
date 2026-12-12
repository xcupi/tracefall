package detect

import (
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

// Wave 4 enterprise DFIR detection rules covering:
// - Office maldocs (OLE2/OOXML VBA, Excel 4.0 XLM, DDE, external templates, docVars)
// - Microsoft Management Console (.msc) GrimResource (CVE-2024-43572) & XSLT abuse
// - Microsoft OneNote (.one) embedded payload carving & Unicode spoofing
// - RFC 5322 email phishing attachments & HTML smuggling
// - Standalone malicious scripts (.ps1/.sh/.hta/.vbs/.js/.bat) & KDE Plasma plasmoids
// - Web-root server-side webshells & HTML smuggling
// - WMI Repository permanent event consumer persistence
// - Hidden NTFS Alternate Data Streams (non-Zone.Identifier)
// - Network LDAP AD reconnaissance & sensitive attribute modification
// - Network Kerberos AS-REP Roasting (RC4/pre-auth disabled)
// - Network MySQL file write (INTO DUMPFILE/OUTFILE) & UDF abuse
// - Windows RDP Kerberos-to-NTLM downgrade & Pass-the-Hash
// - Windows rclone cloud exfiltration (EVTX process/file)
// - Git repository commit-history leaked credentials/tokens

func dfirGapWave4Rules() []Rule {
	return []Rule{
		officeMaliciousMacroOrTemplateRule{},
		mmcGrimResourceOrScriptAbuseRule{},
		oneNoteEmbeddedPayloadOrSpoofRule{},
		emailPhishingAttachmentOrSmugglingRule{},
		standaloneMaliciousScriptOrPlasmoidRule{},
		webrootWebshellOrHTMLSmugglingRule{},
		webshellConfirmedTrafficAndC2Rule{},
		wmiRepositorySuspiciousPersistenceRule{},
		ntfsHiddenADSPayloadRule{},
		networkLDAPADReconOrModifyRule{},
		networkKerberosASREPRoastingRule{},
		networkMySQLFileWriteOrUDFRule{},
		windowsRDPNTLMDowngradeOrPtHRule{},
		windowsRcloneCloudExfilRule{},
		gitRepositoryLeakedSecretRule{},
	}
}

// ---------- Shared QA FP-Tuning Helpers ----------

func isHexEncodedSubdomain(s string) bool {
	if len(s) < 16 {
		return false
	}
	hexCount := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			hexCount++
		}
	}
	return hexCount*10 >= len(s)*9
}

func isFirstPartyMicrosoftSNI(sni string) bool {
	low := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sni), "."))
	if low == "" {
		return false
	}
	for _, suf := range []string{
		".microsoft.com", ".live.com", ".office.com", ".office365.com",
		".officeapps.live.com", ".sfx.ms", ".windowsupdate.com",
		".msedge.net", ".microsoftonline.com", ".windows.com", ".bing.com",
		".azureedge.net", ".msecnd.net", ".msn.com", ".windows.net",
		".azure.com", ".msftncsi.com", ".digicert.com",
	} {
		if strings.HasSuffix(low, suf) || low == strings.TrimPrefix(suf, ".") {
			return true
		}
	}
	return false
}

func isFirstPartyBrowserNativeHost(hostName, hostPath string) bool {
	hn := strings.ToLower(strings.TrimSpace(hostName))
	hp := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(hostPath), `\`, "/"))
	// Legitimate first-party Microsoft OneDrive / SharePoint Native Messaging Host
	if strings.HasPrefix(hn, "com.microsoft.onedrive.") &&
		(strings.HasSuffix(hp, "microsoft.sharepoint.nativemessagingclient.exe") || strings.HasSuffix(hp, "onedrive.exe")) {
		return true
	}
	return false
}

func isVerifiedOSUpdateHost(httpHost string) bool {
	h := strings.ToLower(strings.TrimSpace(stripPort(httpHost)))
	if h == "" {
		return false
	}
	for _, suf := range []string{
		".windowsupdate.com", ".update.microsoft.com", "download.microsoft.com",
		".delivery.mp.microsoft.com", "archive.ubuntu.com", "security.ubuntu.com",
		".ubuntu.com", "deb.debian.org", "security.debian.org",
	} {
		if strings.HasSuffix(h, suf) || h == strings.TrimPrefix(suf, ".") {
			return true
		}
	}
	return false
}

func isBenignHighEntropyMediaOrPackage(magic, httpHost, filename, contentType string) bool {
	m := strings.ToLower(strings.TrimSpace(magic))
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	switch m {
	case "pdf", "jpeg", "jpg", "png", "gif", "webp", "ico", "woff", "woff2":
		return true
	}
	for _, tok := range []string{
		"pdf document", "jpeg image", "jpg image", "png image", "gif image",
		"webp", "ico image", "windows icon", "woff", "woff2",
	} {
		if strings.Contains(m, tok) {
			return true
		}
	}
	if strings.HasPrefix(m, "pdf ") || strings.HasPrefix(m, "jpeg ") ||
		strings.HasPrefix(m, "jpg ") || strings.HasPrefix(m, "png ") ||
		strings.HasPrefix(m, "gif ") || strings.HasPrefix(m, "ico ") {
		return true
	}
	if isVerifiedOSUpdateHost(httpHost) {
		return true
	}
	ext := strings.ToLower(path.Ext(strings.TrimSpace(filename)))
	// Standard compressed web fonts (WOFF/WOFF2) are natively high-entropy.
	if ext == ".woff2" || ext == ".woff" || ct == "font/woff2" || ct == "font/woff" ||
		ct == "application/font-woff" || ct == "application/font-woff2" {
		return true
	}
	// Standard HTTP Content-Encoding: gzip responses for web text/script/style
	// assets naturally exhibit ~7.9+ Shannon entropy (magic_mismatch is checked
	// before this helper, so masqueraded executables still fire Critical).
	if m == "gzip" || m == "gzip data" {
		switch ct {
		case "text/html", "text/css", "text/javascript", "application/javascript",
			"application/x-javascript", "application/json", "application/xml",
			"text/xml", "image/svg+xml":
			return true
		}
	}
	if (ext == ".deb" || ext == ".cab" || ext == ".msu") && isVerifiedOSUpdateHost(httpHost) {
		return true
	}
	return false
}

// ---------- 1. Office Malicious Macro, XLM4, DDE, or External Template ----------

type officeMaliciousMacroOrTemplateRule struct{}

func (officeMaliciousMacroOrTemplateRule) ID() string { return "office-malicious-macro-or-template" }
func (officeMaliciousMacroOrTemplateRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventOfficeMacro}}
}

func (r officeMaliciousMacroOrTemplateRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range byType(events, model.EventOfficeMacro) {
		key := e.Host + "|" + strings.ToLower(e.FilePath) + "|" + e.Extra["macro_type"]
		if seen[key] {
			continue
		}
		seen[key] = true

		hasAuto := strings.EqualFold(e.Extra["has_auto_exec"], "true")
		hasSink := strings.EqualFold(e.Extra["has_execution_sink"], "true")
		mtype := strings.ToLower(strings.TrimSpace(e.Extra["macro_type"]))
		obf := strings.TrimSpace(e.Extra["obfuscation_indicators"])
		extTargets := strings.TrimSpace(e.Extra["external_targets"])
		dde := strings.TrimSpace(e.Extra["dde_commands"])

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if (hasAuto && hasSink) || mtype == "xlm4" || mtype == "xlm_macro" || dde != "" || extTargets != "" || (hasSink && obf != "") {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		autoHooks := firstNonEmptyStr(e.Extra["auto_exec_hooks"], e.Extra["auto_exec"])
		xlmInfo := ""
		if vis := strings.TrimSpace(e.Extra["xlm_visibility"]); vis != "" {
			xlmInfo = fmt.Sprintf(", xlm_visibility=%s, xlm_sheets=%s", vis, orDash(e.Extra["xlm_sheets"]))
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Suspicious Office %s content in %s", orDash(strings.ToUpper(mtype)), orDash(path.Base(strings.ReplaceAll(e.FilePath, `\`, "/")))),
			sev, conf,
			fmt.Sprintf("Office document %s on host %s (%s/%s) contains suspicious active content (auto_exec=%s, sinks=%s, obfuscation=%s, external=%s, urls=%s%s). Office macros, Excel 4.0 XLM sheets, DDE fields, and remote template injections are primary initial-access execution vectors (T1566.001, T1204.002).",
				orDash(e.FilePath), orDash(e.Host), orDash(e.Extra["doc_format"]), orDash(mtype), orDash(autoHooks), orDash(e.Extra["execution_sinks"]), orDash(obf), orDash(extTargets), orDash(e.Extra["urls"]), xlmInfo),
			[]string{"T1566.001", "T1204.002"},
			[]model.Event{e},
		))
	}
	return out
}

// ---------- 2. MMC (.msc) GrimResource / XSLT / Script Abuse ----------

type mmcGrimResourceOrScriptAbuseRule struct{}

func (mmcGrimResourceOrScriptAbuseRule) ID() string { return "mmc-grimresource-or-script-abuse" }
func (mmcGrimResourceOrScriptAbuseRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventMMCConsole}}
}

func (r mmcGrimResourceOrScriptAbuseRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range byType(events, model.EventMMCConsole) {
		grim := strings.EqualFold(e.Extra["grimresource_detected"], "true")
		xslt := strings.EqualFold(e.Extra["xslt_abuse_detected"], "true")
		inds := strings.TrimSpace(e.Extra["script_indicators"])
		if !grim && !xslt && inds == "" {
			continue
		}
		key := e.Host + "|" + strings.ToLower(e.FilePath)
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if grim || xslt {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Malicious MMC console file (.msc) abuse: %s", orDash(path.Base(strings.ReplaceAll(e.FilePath, `\`, "/")))),
			sev, conf,
			fmt.Sprintf("Microsoft Management Console file %s on host %s contains active script/XSS execution indicators (grimresource=%t, xslt_abuse=%t, indicators=%s, urls=%s). GrimResource (CVE-2024-43572) and embedded XSLT/script payloads abuse mmc.exe for code execution (T1218.014).",
				orDash(e.FilePath), orDash(e.Host), grim, xslt, orDash(inds), orDash(e.Extra["urls"])),
			[]string{"T1218.014"},
			[]model.Event{e},
		))
	}
	return out
}

// ---------- 3. OneNote (.one) Embedded Payload or Unicode Spoofing ----------

type oneNoteEmbeddedPayloadOrSpoofRule struct{}

func (oneNoteEmbeddedPayloadOrSpoofRule) ID() string { return "onenote-embedded-payload-or-spoof" }
func (oneNoteEmbeddedPayloadOrSpoofRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventOneNoteAttachment}}
}

func (r oneNoteEmbeddedPayloadOrSpoofRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range byType(events, model.EventOneNoteAttachment) {
		isExec := strings.EqualFold(e.Extra["is_executable_or_script"], "true")
		spoof := strings.EqualFold(e.Extra["unicode_spoofing"], "true")
		inds := strings.TrimSpace(e.Extra["script_indicators"])
		if !isExec && !spoof && inds == "" {
			continue
		}
		key := e.Host + "|" + strings.ToLower(e.FilePath) + "|" + e.Extra["sha256"]
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityHigh
		conf := model.ConfidenceHigh
		if !isExec && !spoof {
			sev = model.SeverityMedium
			conf = model.ConfidenceMedium
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Embedded script/executable or spoofed attachment in OneNote: %s", orDash(path.Base(strings.ReplaceAll(e.FilePath, `\`, "/")))),
			sev, conf,
			fmt.Sprintf("OneNote file %s on host %s contains carved FileDataStoreObject (magic=%s, size=%s, sha256=%s, unicode_spoofing=%t, indicators=%s). Embedded scripts/executables inside .one notebooks bypass Mark-of-the-Web controls (T1566.001, T1036.007).",
				orDash(e.FilePath), orDash(e.Host), orDash(e.Extra["magic"]), orDash(e.Extra["byte_size"]), orDash(e.Extra["sha256"]), spoof, orDash(inds)),
			[]string{"T1566.001", "T1036.007"},
			[]model.Event{e},
		))
	}
	return out
}

// ---------- 4. Email Phishing Attachment / HTML Smuggling ----------

type emailPhishingAttachmentOrSmugglingRule struct{}

func (emailPhishingAttachmentOrSmugglingRule) ID() string {
	return "email-phishing-attachment-or-smuggling"
}
func (emailPhishingAttachmentOrSmugglingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventEmailAttachment, model.EventEmailMessage}}
}

func (r emailPhishingAttachmentOrSmugglingRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventEmailAttachment) {
		dblExt := strings.EqualFold(e.Extra["double_extension"], "true")
		dangExt := strings.EqualFold(e.Extra["is_dangerous_ext"], "true")
		scriptKind := strings.TrimSpace(e.Extra["script_kind"])
		scriptInd := strings.TrimSpace(e.Extra["script_indicators"])

		if !dblExt && scriptKind == "" && scriptInd == "" && !dangExt {
			continue
		}
		// Plain .html/.zip attachments without double-extension or script indicators are low-signal; skip.
		fnLow := strings.ToLower(strings.TrimSpace(e.Extra["filename"]))
		if !dblExt && scriptKind == "" && scriptInd == "" && (strings.HasSuffix(fnLow, ".html") || strings.HasSuffix(fnLow, ".htm") || strings.HasSuffix(fnLow, ".zip")) {
			continue
		}

		key := e.Host + "|" + strings.ToLower(e.FilePath) + "|" + fnLow + "|" + e.Extra["sha256"]
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if scriptKind != "" || scriptInd != "" || dblExt {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Suspicious email attachment %q in %s", orDash(e.Extra["filename"]), orDash(path.Base(strings.ReplaceAll(e.FilePath, `\`, "/")))),
			sev, conf,
			fmt.Sprintf("Email %s (From=%s, Subject=%q) carries suspicious attachment %q (type=%s, size=%s, sha256=%s, double_ext=%t, triage=%s, indicators=%s).",
				orDash(e.FilePath), orDash(e.Extra["mail_from"]), orDash(e.Extra["mail_subject"]), orDash(e.Extra["filename"]), orDash(e.Extra["content_type"]), orDash(e.Extra["byte_size"]), orDash(e.Extra["sha256"]), dblExt, orDash(scriptKind), orDash(scriptInd)),
			[]string{"T1566.001", "T1027.006"},
			[]model.Event{e},
		))
	}

	for _, e := range byType(events, model.EventEmailMessage) {
		if !strings.EqualFold(e.Extra["inline_html_smuggling"], "true") {
			continue
		}
		key := e.Host + "|inline|" + strings.ToLower(e.FilePath)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Inline HTML smuggling detected in email %s", orDash(path.Base(strings.ReplaceAll(e.FilePath, `\`, "/")))),
			model.SeverityHigh, model.ConfidenceHigh,
			fmt.Sprintf("Email %s (From=%s, Subject=%q) embeds inline HTML smuggling logic capable of reconstructing payloads client-side (T1566.001, T1027.006).",
				orDash(e.FilePath), orDash(e.Extra["mail_from"]), orDash(e.Extra["mail_subject"])),
			[]string{"T1566.001", "T1027.006"},
			[]model.Event{e},
		))
	}
	return out
}

// ---------- 5. Standalone Malicious Script / HTA / KDE Plasmoid ----------

type standaloneMaliciousScriptOrPlasmoidRule struct{}

func (standaloneMaliciousScriptOrPlasmoidRule) ID() string {
	return "standalone-malicious-script-or-plasmoid"
}
func (standaloneMaliciousScriptOrPlasmoidRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventScriptTriage}}
}

func isBrowserCacheOrPackagedFrontendPath(filePath string) bool {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(filePath), `\`, "/"))
	if p == "" {
		return false
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	// Browser HTTP/JS/Edge cache directories contain arbitrary cached third-party
	// web assets, not server-side webroots or standalone attacker scripts.
	cacheMarkers := []string{
		"/microsoftedge/cache/",
		"/inetcache/",
		"/cache_data/",
		"/code cache/",
		"/ac/#!001/microsoftedge/cache/",
		"/temporary internet files/",
	}
	for _, m := range cacheMarkers {
		if strings.Contains(p, m) {
			return true
		}
	}
	// Packaged Linux web-application frontend bundles (e.g. webpack/Monaco editor
	// chunks shipped under /usr/share/<app>/public/build/ or /public/lib/).
	if strings.Contains(p, "/usr/share/") &&
		(strings.Contains(p, "/public/build/") || strings.Contains(p, "/public/lib/") || strings.Contains(p, "/node_modules/")) &&
		strings.HasSuffix(p, ".js") {
		return true
	}
	return false
}

func isBenignBundledDiagnosticOrVendorScript(filePath, indicators string) bool {
	p := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(filePath), `\`, "/"))
	if p == "" {
		return false
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	indLow := strings.ToLower(indicators)
	// Never suppress scripts flagged as server-side webshells or reverse shells.
	if strings.Contains(indLow, "php_backtick_webshell") || strings.Contains(indLow, "php_reverse_shell") {
		return false
	}
	if isBrowserCacheOrPackagedFrontendPath(p) {
		return true
	}
	base := path.Base(p)
	// Microsoft OneDrive built-in per-user diagnostic scripts under AppData\Local\Microsoft\OneDrive\<ver>\.
	if strings.Contains(p, "/appdata/local/microsoft/onedrive/") &&
		(base == "collectsynclogs.bat" || base == "saveapplicationeventlogs.wsf") {
		return true
	}
	// Standard Cmder/ConEmu/Git-for-Windows bundled vendor scripts (never suppress cmder/config/).
	if strings.Contains(p, "/cmder/vendor/") &&
		!strings.Contains(indLow, "bat_powershell_encoded") {
		if base == "chocolateyabout.cmd" && strings.Contains(p, "/conemu/addons/") {
			return true
		}
		if !strings.Contains(indLow, "download") {
			return true
		}
	}
	return false
}

func (r standaloneMaliciousScriptOrPlasmoidRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range byType(events, model.EventScriptTriage) {
		if isBenignBundledDiagnosticOrVendorScript(e.FilePath, e.Extra["indicators"]) {
			continue
		}
		key := e.Host + "|" + strings.ToLower(e.FilePath)
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if strings.EqualFold(e.Extra["severity_hint"], "high") || strings.EqualFold(e.Extra["deobfuscation_applied"], "true") {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Malicious %s script artifact: %s", orDash(e.Extra["script_kind"]), orDash(path.Base(strings.ReplaceAll(e.FilePath, `\`, "/")))),
			sev, conf,
			fmt.Sprintf("Static script triage of %s on host %s (%s) surfaced high-signal indicators (%s; deobfuscated=%s, urls=%s, ips=%s).",
				orDash(e.FilePath), orDash(e.Host), orDash(e.Extra["script_kind"]), orDash(e.Extra["indicators"]), orDash(e.Extra["deobfuscation_stages"]), orDash(e.Extra["urls"]), orDash(e.Extra["ips"])),
			[]string{"T1059", "T1027"},
			[]model.Event{e},
		))
	}
	return out
}

// ---------- 6. Web-Root Server-Side Webshell or HTML Smuggling ----------

type webrootWebshellOrHTMLSmugglingRule struct{}

func (webrootWebshellOrHTMLSmugglingRule) ID() string { return "webroot-webshell-or-html-smuggling" }
func (webrootWebshellOrHTMLSmugglingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebShellFile}}
}

func (r webrootWebshellOrHTMLSmugglingRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range byType(events, model.EventWebShellFile) {
		if isBrowserCacheOrPackagedFrontendPath(e.FilePath) {
			continue
		}
		key := e.Host + "|" + strings.ToLower(e.FilePath)
		if seen[key] {
			continue
		}
		seen[key] = true

		kind := orDash(e.Extra["script_kind"])
		sev := model.SeverityHigh
		conf := model.ConfidenceHigh
		if strings.EqualFold(e.Extra["severity_hint"], "medium") {
			sev = model.SeverityMedium
			conf = model.ConfidenceMedium
		}

		smugInfo := ""
		if sf := strings.TrimSpace(e.Extra["smuggled_filename"]); sf != "" || strings.TrimSpace(e.Extra["smuggled_magic"]) != "" {
			smugInfo = fmt.Sprintf("; smuggled_file=%s, smuggled_magic=%s, smuggled_size=%s",
				orDash(sf), orDash(e.Extra["smuggled_magic"]), orDash(e.Extra["smuggled_size"]))
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Web-root %s detected: %s", kind, orDash(e.FilePath)),
			sev, conf,
			fmt.Sprintf("Static web-root inspection of %s on host %s identified %s indicators (%s; deobfuscated=%s, urls=%s, ips=%s%s).",
				orDash(e.FilePath), orDash(e.Host), kind, orDash(e.Extra["indicators"]), orDash(e.Extra["deobfuscation_stages"]), orDash(e.Extra["urls"]), orDash(e.Extra["ips"]), smugInfo),
			[]string{"T1505.003", "T1027.006"},
			[]model.Event{e},
		))
	}
	return out
}

// ---------- 7. WMI Repository Suspicious Permanent Persistence ----------

type wmiRepositorySuspiciousPersistenceRule struct{}

func (wmiRepositorySuspiciousPersistenceRule) ID() string {
	return "wmi-repository-suspicious-persistence"
}
func (wmiRepositorySuspiciousPersistenceRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWMISnapshot}}
}

var wmiSuspiciousCmdTokens = []string{
	"powershell", "pwsh", "cmd.exe", "cmd /c", "cmd /k", "mshta", "wscript",
	"cscript", "rundll32", "regsvr32", "certutil", "bitsadmin", "curl ",
	"wget ", "invoke-expression", "iex ", "-enc", "-encodedcommand",
	"-window hidden", "-w hidden", "frombase64string", "get-wmiobject",
	"[wmiclass]", "wscript.shell", "createobject(", "eval(", "execute(",
	"http://", "https://", `\appdata\`, `\temp\`, `\programdata\`, `\users\public\`,
}

func (r wmiRepositorySuspiciousPersistenceRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventWMISnapshot) {
		cmd := strings.TrimSpace(e.CommandLine)
		if cmd == "" {
			cmd = strings.TrimSpace(e.Extra["wmi_command_line"])
		}
		if cmd == "" {
			cmd = strings.TrimSpace(e.Extra["wmi_script_text"])
		}
		// Structural-only snapshots (no projected command/script) must never alert.
		if cmd == "" {
			continue
		}
		low := strings.ToLower(cmd)
		var matched []string
		for _, tok := range wmiSuspiciousCmdTokens {
			if strings.Contains(low, tok) {
				matched = append(matched, strings.TrimSpace(tok))
			}
		}
		if len(matched) == 0 {
			continue
		}

		consumer := orDash(e.Extra["wmi_consumer_name"])
		key := e.Host + "|" + strings.ToLower(consumer) + "|" + low
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityHigh
		conf := model.ConfidenceHigh
		if len(matched) == 1 && (matched[0] == "cmd /c" || matched[0] == "cmd.exe") {
			sev = model.SeverityMedium
			conf = model.ConfidenceMedium
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Suspicious WMI permanent event consumer in OBJECTS.DATA: %s", consumer),
			sev, conf,
			fmt.Sprintf("WMI Repository snapshot on host %s configures %s %q with suspicious command/script payload (indicators: %s). WMI permanent event subscriptions provide fileless SYSTEM-level persistence (T1546.003).",
				orDash(e.Host), orDash(e.Extra["wmi_consumer_type"]), consumer, strings.Join(matched, ", ")),
			[]string{"T1546.003"},
			[]model.Event{e},
		))
	}
	return out
}

// ---------- 8. Hidden NTFS Alternate Data Stream Payload ----------

type ntfsHiddenADSPayloadRule struct{}

func (ntfsHiddenADSPayloadRule) ID() string { return "ntfs-hidden-ads-payload" }
func (ntfsHiddenADSPayloadRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventDiskADS}}
}

var dangerousADSExts = map[string]bool{
	".ps1": true, ".vbs": true, ".vbe": true, ".js": true, ".jse": true,
	".hta": true, ".bat": true, ".cmd": true, ".exe": true, ".dll": true,
	".scr": true, ".pif": true, ".sh": true, ".py": true, ".msi": true,
}

func (r ntfsHiddenADSPayloadRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventDiskADS) {
		stream := strings.TrimSpace(e.Extra["ads_stream"])
		if stream == "" || strings.EqualFold(stream, "Zone.Identifier") || strings.EqualFold(stream, "$J") {
			continue
		}
		ext := strings.ToLower(path.Ext(stream))
		previewLow := strings.ToLower(e.Extra["ads_preview"])
		hasScriptOrPE := strings.HasPrefix(previewLow, "mz") ||
			strings.Contains(previewLow, "powershell") ||
			strings.Contains(previewLow, "function ") ||
			strings.Contains(previewLow, "invoke-") ||
			strings.Contains(previewLow, "wscript") ||
			strings.Contains(previewLow, "cmd.exe") ||
			strings.Contains(previewLow, "frombase64string")

		if !dangerousADSExts[ext] && !hasScriptOrPE {
			continue
		}
		key := e.Host + "|" + strings.ToLower(e.FilePath)
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityHigh
		conf := model.ConfidenceHigh
		if !dangerousADSExts[ext] {
			sev = model.SeverityMedium
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Hidden executable/script NTFS Alternate Data Stream: %s", orDash(e.FilePath)),
			sev, conf,
			fmt.Sprintf("NTFS volume on host %s contains hidden Alternate Data Stream %s (stream=%q, size=%s bytes, sha256=%s). Storing scripts or binaries in named NTFS ADS conceals payloads from standard directory listings (T1564.004).",
				orDash(e.Host), orDash(e.FilePath), stream, orDash(e.Extra["ads_size_bytes"]), orDash(e.Extra["ads_sha256"])),
			[]string{"T1564.004"},
			[]model.Event{e},
		))
	}
	return out
}

// ---------- 9. Network LDAP AD Recon & Sensitive Attribute Modification ----------

type networkLDAPADReconOrModifyRule struct{}

func (networkLDAPADReconOrModifyRule) ID() string { return "network-ldap-ad-recon-or-modification" }
func (networkLDAPADReconOrModifyRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkLDAP}}
}

var sensitiveLDAPAttrs = []string{
	"useraccountcontrol", "serviceprincipalname", "msds-allowedtodelegateto",
	"msds-allowedtoactonbehalfofotheridentity", "ntsecuritydescriptor",
	"unicodepwd", "sidhistory", "admincount", "member",
}

func (r networkLDAPADReconOrModifyRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventNetworkLDAP) {
		op := strings.ToLower(strings.TrimSpace(e.Extra["ldap_op"]))
		filterLow := strings.ToLower(e.Extra["ldap_filter"])
		attrsLow := strings.ToLower(e.Extra["ldap_attributes"])
		dn := strings.TrimSpace(e.Extra["ldap_dn"])

		var reason string
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium

		switch op {
		case "modify", "add", "delete":
			for _, a := range sensitiveLDAPAttrs {
				if strings.Contains(attrsLow, a) {
					reason = fmt.Sprintf("LDAP %s targeting sensitive AD attribute %s on %s", op, a, orDash(dn))
					sev = model.SeverityHigh
					conf = model.ConfidenceHigh
					break
				}
			}
			if reason == "" && op == "add" && dn != "" {
				reason = fmt.Sprintf("LDAP AddRequest creating directory object %s", dn)
				sev = model.SeverityMedium
				conf = model.ConfidenceMedium
			}
		case "search":
			switch {
			case strings.Contains(filterLow, "4194304"): // DONT_REQ_PREAUTH
				reason = "LDAP search enumerating AS-REP Roastable accounts (DONT_REQ_PREAUTH / 4194304)"
				sev, conf = model.SeverityHigh, model.ConfidenceHigh
			case strings.Contains(filterLow, "serviceprincipalname"):
				reason = "LDAP search enumerating Kerberoastable ServicePrincipalName accounts"
				sev, conf = model.SeverityMedium, model.ConfidenceHigh
			case strings.Contains(filterLow, "admincount=1") || strings.Contains(filterLow, "524288") || strings.Contains(filterLow, "16777216"):
				reason = "LDAP search enumerating privileged or delegation-enabled AD accounts"
				sev, conf = model.SeverityMedium, model.ConfidenceMedium
			}
		}

		if reason == "" {
			continue
		}
		key := fmt.Sprintf("%s|%s|%s|%s", e.NetworkSource, e.NetworkDest, op, reason)
		if seen[key] {
			continue
		}
		seen[key] = true

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Suspicious Active Directory LDAP %s from %s -> %s", op, orDash(e.NetworkSource), orDash(e.NetworkDest)),
			sev, conf,
			fmt.Sprintf("Packet capture %s recorded %s (filter=%s, attrs=%s). Cleartext LDAP queries for DONT_REQ_PREAUTH/SPNs or modifications to security-sensitive AD attributes indicate Active Directory enumeration or privilege manipulation (T1087.002, T1098).",
				orDash(e.FilePath), reason, orDash(e.Extra["ldap_filter"]), orDash(e.Extra["ldap_attributes"])),
			[]string{"T1087.002", "T1098"},
			[]model.Event{e},
		))
	}
	return out
}

// ---------- 10. Network Kerberos AS-REP Roasting ----------

type networkKerberosASREPRoastingRule struct{}

func (networkKerberosASREPRoastingRule) ID() string { return "network-kerberos-asrep-roasting" }
func (networkKerberosASREPRoastingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkKerberos}}
}

func (r networkKerberosASREPRoastingRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventNetworkKerberos) {
		msgType := strings.ToUpper(strings.TrimSpace(e.Extra["krb_msg_type"]))
		if msgType == "" {
			msgType = strings.ToUpper(strings.TrimSpace(e.Extra["msg_type"]))
		}
		if msgType != "AS-REP" && msgType != "AS_REP" {
			continue
		}
		weak := strings.EqualFold(e.Extra["krb_weak_encryption"], "true")
		cipherLow := strings.ToLower(e.Extra["krb_cipher"] + " " + e.Extra["cipher"] + " " + e.Extra["etype"])
		isRC4 := weak || strings.Contains(cipherLow, "rc4") || strings.Contains(cipherLow, "23")
		if !isRC4 {
			continue
		}
		user := strings.TrimSpace(e.User)
		if user == "" {
			user = orDash(e.Extra["krb_cname"])
		}
		// Skip machine accounts ending with '$'.
		if strings.HasSuffix(user, "$") {
			continue
		}

		key := fmt.Sprintf("%s|%s|%s", e.NetworkSource, e.NetworkDest, strings.ToLower(user))
		if seen[key] {
			continue
		}
		seen[key] = true

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Potential Kerberos AS-REP Roasting (RC4 AS-REP) for %s from %s", orDash(user), orDash(e.NetworkSource)),
			model.SeverityHigh, model.ConfidenceMedium,
			fmt.Sprintf("Packet capture %s recorded a Kerberos AS-REP using weak RC4/etype-23 encryption for user %s between %s and KDC %s. Requesting RC4-encrypted AS-REP tickets for accounts without Kerberos pre-authentication enables offline credential recovery (T1558.004).",
				orDash(e.FilePath), orDash(user), orDash(e.NetworkSource), orDash(e.NetworkDest)),
			[]string{"T1558.004"},
			[]model.Event{e},
		))
	}
	return out
}

// ---------- 11. Network MySQL File Write (INTO DUMPFILE/OUTFILE) & UDF Abuse ----------

type networkMySQLFileWriteOrUDFRule struct{}

func (networkMySQLFileWriteOrUDFRule) ID() string { return "network-mysql-file-write-or-udf-abuse" }
func (networkMySQLFileWriteOrUDFRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkMySQL}}
}

func (r networkMySQLFileWriteOrUDFRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventNetworkMySQL) {
		inds := strings.ToLower(strings.TrimSpace(e.Extra["mysql_indicators"]))
		if inds == "" {
			continue
		}
		hasCrit := strings.Contains(inds, "into_dumpfile") ||
			strings.Contains(inds, "into_outfile") ||
			strings.Contains(inds, "create_function_udf")
		hasMed := strings.Contains(inds, "load_file") ||
			(strings.Contains(inds, "hex_binary_staging") && strings.Contains(inds, "plugin_dir_probe"))

		if !hasCrit && !hasMed {
			continue
		}
		key := fmt.Sprintf("%s|%s|%s", e.NetworkSource, e.NetworkDest, inds)
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if hasCrit {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		stagedInfo := ""
		if magic := strings.TrimSpace(e.Extra["staged_binary_magic"]); magic != "" {
			ml := strings.ToLower(magic)
			if strings.HasPrefix(ml, "elf") || strings.Contains(ml, "pe executable") || ml == "pe" {
				sev = model.SeverityCritical
			}
			stagedInfo = fmt.Sprintf(" Reassembled staged binary: magic=%s size=%s sha256=%s urls=%s.",
				magic, orDash(e.Extra["staged_binary_size"]), orDash(e.Extra["staged_binary_sha256"]), orDash(e.Extra["staged_binary_urls"]))
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("MySQL file-write or UDF command execution attempt (%s -> %s)", orDash(e.NetworkSource), orDash(e.NetworkDest)),
			sev, conf,
			fmt.Sprintf("Packet capture %s recorded MySQL COM_QUERY indicators (%s) from %s to %s:%d.%s Writing binaries via INTO DUMPFILE/OUTFILE and loading User-Defined Functions (CREATE FUNCTION ... SONAME) is a well-known database-to-OS code execution vector (T1505, T1059).",
				orDash(e.FilePath), inds, orDash(e.NetworkSource), orDash(e.NetworkDest), e.NetworkDestPort, stagedInfo),
			[]string{"T1505", "T1059"},
			[]model.Event{e},
		))
	}
	return out
}

// ---------- 12. Windows RDP Kerberos-to-NTLM Downgrade & Pass-the-Hash ----------

type windowsRDPNTLMDowngradeOrPtHRule struct{}

func (windowsRDPNTLMDowngradeOrPtHRule) ID() string { return "windows-rdp-ntlm-downgrade-or-pth" }
func (windowsRDPNTLMDowngradeOrPtHRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLogonSuccess}}
}

func (r windowsRDPNTLMDowngradeOrPtHRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	logons := byType(events, model.EventLogonSuccess)

	// Index Type-3 NTLM logons by (host, user) so we can correlate CredSSP/NLA
	// Kerberos-to-NTLM downgrade where Windows records a Type 3 NtLmSsp/NTLM
	// 4624 (often with IpAddress="-") seconds before the RDP Type 10 4624.
	type ntlmKey struct{ host, user string }
	ntlmType3 := make(map[ntlmKey][]model.Event)
	for _, e := range logons {
		if e.EventID != 4624 && e.ArtifactType != model.ArtifactWindowsEventLog {
			continue
		}
		if strings.TrimSpace(e.Extra["logon_type"]) != "3" {
			continue
		}
		authPkg := strings.ToLower(strings.TrimSpace(e.Extra["auth_package"]))
		logonProc := strings.ToLower(strings.TrimSpace(e.Extra["logon_process"]))
		if !strings.Contains(authPkg, "ntlm") && !strings.Contains(logonProc, "ntlmssp") {
			continue
		}
		if e.NetworkSource != "" && e.NetworkSource != "-" && isLoopbackIP(e.NetworkSource) {
			continue
		}
		u := strings.ToLower(strings.TrimSpace(e.User))
		if u == "" || strings.HasSuffix(u, "$") || u == "anonymous logon" {
			continue
		}
		k := ntlmKey{strings.ToLower(e.Host), u}
		ntlmType3[k] = append(ntlmType3[k], e)
	}

	for _, e := range logons {
		if e.EventID != 4624 && e.ArtifactType != model.ArtifactWindowsEventLog {
			continue
		}
		lt := strings.TrimSpace(e.Extra["logon_type"])
		authPkg := strings.ToLower(strings.TrimSpace(e.Extra["auth_package"]))
		if authPkg == "" {
			authPkg = strings.ToLower(strings.TrimSpace(e.Extra["authentication_package"]))
		}
		logonProc := strings.ToLower(strings.TrimSpace(e.Extra["logon_process"]))
		lmPkg := strings.ToLower(strings.TrimSpace(e.Extra["lm_package_name"]))
		ws := strings.TrimSpace(e.Extra["workstation_name"])
		user := strings.TrimSpace(e.User)
		if user == "" || strings.HasSuffix(user, "$") || strings.EqualFold(user, "anonymous logon") {
			continue
		}

		isNTLM := strings.Contains(authPkg, "ntlm") || strings.Contains(logonProc, "ntlmssp")
		isRDP := lt == "10"
		isPtHType9 := lt == "9" && strings.Contains(logonProc, "seclogo") && strings.Contains(authPkg, "negotiate")
		isNTLMv1 := strings.Contains(lmPkg, "ntlm v1") || lmPkg == "lm"
		isRemoteNonLocal := e.NetworkSource != "" && e.NetworkSource != "-" && !isLoopbackIP(e.NetworkSource)

		// Check whether an RDP Type 10 logon was immediately preceded (within 15s)
		// by a Type 3 NTLM/NtLmSsp logon for the same (host, user) whose source
		// IP is blank ("-", standard CredSSP/NLA behavior) or matches e.NetworkSource.
		var corrNTLM *model.Event
		if isRDP && isRemoteNonLocal && !isNTLM {
			k := ntlmKey{strings.ToLower(e.Host), strings.ToLower(user)}
			for i := range ntlmType3[k] {
				cand := &ntlmType3[k][i]
				if cand.NetworkSource != "" && cand.NetworkSource != "-" && cand.NetworkSource != e.NetworkSource {
					continue
				}
				if e.Timestamp.IsZero() || cand.Timestamp.IsZero() {
					corrNTLM = cand
					break
				}
				delta := e.Timestamp.Sub(cand.Timestamp)
				if delta >= -2*1e9 && delta <= 15*1e9 {
					corrNTLM = cand
					break
				}
			}
		}

		var reason string
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		supporting := []model.Event{e}

		switch {
		case isPtHType9:
			reason = fmt.Sprintf("Logon Type 9 (NewCredentials / seclogo) consistent with Overpass-the-Hash / Pass-the-Hash for %s", user)
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
		case isRDP && isNTLM && isRemoteNonLocal:
			reason = fmt.Sprintf("RDP (Logon Type 10) authenticated via NTLM/NtLmSsp instead of Kerberos for %s from %s (workstation=%s, lm=%s)", user, e.NetworkSource, orDash(ws), orDash(lmPkg))
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
		case isRDP && corrNTLM != nil:
			cWS := orDash(corrNTLM.Extra["workstation_name"])
			cLM := orDash(corrNTLM.Extra["lm_package_name"])
			reason = fmt.Sprintf("RDP (Logon Type 10) immediately preceded by Type-3 NTLM/NtLmSsp negotiation for %s from %s (workstation=%s, lm=%s), indicating Kerberos-to-NTLM downgrade", user, e.NetworkSource, cWS, cLM)
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
			supporting = append(supporting, *corrNTLM)
		case isNTLMv1 && isRemoteNonLocal && (lt == "3" || lt == "10"):
			reason = fmt.Sprintf("Weak NTLMv1/LM authentication (Logon Type %s) for %s from %s", lt, user, e.NetworkSource)
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
		}

		if reason == "" {
			continue
		}
		key := fmt.Sprintf("%s|%s|%s|%s", e.Host, lt, strings.ToLower(user), e.NetworkSource)
		if seen[key] {
			continue
		}
		seen[key] = true

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Suspicious NTLM logon / RDP downgrade on %s (%s <- %s)", orDash(e.Host), user, orDash(e.NetworkSource)),
			sev, conf,
			fmt.Sprintf("Windows Security Event 4624 on host %s recorded %s. Forcing NTLM authentication over RDP or using Logon Type 9 seclogo is a primary indicator of Kerberos-to-NTLM downgrade or Pass-the-Hash lateral movement (T1550.002, T1021.001).",
				orDash(e.Host), reason),
			[]string{"T1550.002", "T1021.001"},
			supporting,
		))
	}
	return out
}

// ---------- 13. Windows rclone Cloud Exfiltration (EVTX) ----------

type windowsRcloneCloudExfilRule struct{}

func (windowsRcloneCloudExfilRule) ID() string { return "windows-rclone-cloud-exfiltration" }
func (windowsRcloneCloudExfilRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate, model.EventFileCreate}}
}

func isForensicCollectorRcloneSelfActivity(procLow, cmdLow string) bool {
	// Never suppress actual rclone binary execution.
	if strings.Contains(procLow, "rclone") {
		return false
	}
	normCmd := strings.ReplaceAll(cmdLow, `\`, "/")
	// UAC Linux forensic collector inspecting its own artifact YAML definitions,
	// e.g. /tmp/uac-2.8.0/artifacts/files/applications/rclone.yaml or
	// "dirname files/applications/rclone.yaml".
	if strings.Contains(normCmd, "files/applications/rclone.yaml") {
		return true
	}
	if strings.Contains(normCmd, "/uac-") && strings.Contains(normCmd, "rclone.yaml") {
		return true
	}
	// UAC/forensic find commands enumerating .config/rclone without running rclone.
	if (procLow == "find" || strings.Contains(normCmd, "find ")) && strings.Contains(normCmd, ".config/rclone") {
		if !strings.Contains(normCmd, "-exec") &&
			!strings.Contains(normCmd, "rclone copy") &&
			!strings.Contains(normCmd, "rclone sync") &&
			!strings.Contains(normCmd, "rclone move") &&
			!strings.Contains(normCmd, "rclone config") {
			return true
		}
	}
	return false
}

func (r windowsRcloneCloudExfilRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range events {
		if e.EventType == model.EventProcessCreate {
			procLow := strings.ToLower(e.ProcessName)
			cmdLow := strings.ToLower(e.CommandLine)
			if isForensicCollectorRcloneSelfActivity(procLow, cmdLow) {
				continue
			}
			isRcloneName := strings.Contains(procLow, "rclone") || strings.Contains(cmdLow, "rclone")
			isRcloneArgs := (strings.Contains(cmdLow, "config create ") && (strings.Contains(cmdLow, " mega ") || strings.Contains(cmdLow, " s3 ") || strings.Contains(cmdLow, " drive ") || strings.Contains(cmdLow, " dropbox ") || strings.Contains(cmdLow, " sftp ") || strings.Contains(cmdLow, " pass "))) ||
				((strings.Contains(cmdLow, " copy ") || strings.Contains(cmdLow, " sync ") || strings.Contains(cmdLow, " move ")) && (strings.Contains(cmdLow, "--transfers") || strings.Contains(cmdLow, "--max-transfer") || strings.Contains(cmdLow, "--ignore-existing") || strings.Contains(cmdLow, "--no-traverse") || strings.Contains(cmdLow, "remote:")))

			if !isRcloneName && !isRcloneArgs {
				continue
			}
			key := e.Host + "|proc|" + cmdLow
			if seen[key] {
				continue
			}
			seen[key] = true

			out = append(out, newFinding(
				e.CaseID, r.ID(),
				fmt.Sprintf("Cloud exfiltration tool (rclone) execution on %s", orDash(e.Host)),
				model.SeverityHigh, model.ConfidenceHigh,
				fmt.Sprintf("Process %s on host %s executed rclone-style cloud configuration or transfer command (%s). Threat actors frequently use rclone (including renamed binaries) to exfiltrate data to cloud storage (T1567.002).",
					orDash(e.ProcessName), orDash(e.Host), orDash(e.CommandLine)),
				[]string{"T1567.002"},
				[]model.Event{e},
			))
		} else if e.EventType == model.EventFileCreate {
			fpLow := strings.ToLower(strings.ReplaceAll(e.FilePath, `\`, "/"))
			if !strings.Contains(fpLow, "/rclone/rclone.conf") && !strings.HasSuffix(fpLow, "/rclone.conf") {
				continue
			}
			key := e.Host + "|file|" + fpLow
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, newFinding(
				e.CaseID, r.ID(),
				fmt.Sprintf("rclone configuration file created on %s", orDash(e.Host)),
				model.SeverityHigh, model.ConfidenceHigh,
				fmt.Sprintf("Process %s created rclone configuration file %s on host %s (T1567.002).",
					orDash(e.ProcessName), orDash(e.FilePath), orDash(e.Host)),
				[]string{"T1567.002"},
				[]model.Event{e},
			))
		}
	}
	return out
}

// ---------- 14. Git Repository Commit-History Leaked Secret ----------

type gitRepositoryLeakedSecretRule struct{}

func (gitRepositoryLeakedSecretRule) ID() string { return "git-repository-leaked-secret" }
func (gitRepositoryLeakedSecretRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventGitSecret}}
}

func (r gitRepositoryLeakedSecretRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventGitSecret) {
		kind := strings.TrimSpace(e.Extra["secret_kind"])
		sha := strings.TrimSpace(e.Extra["git_object_sha"])
		key := e.Host + "|" + sha + "|" + kind + "|" + e.Extra["secret_sha256"]
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityHigh
		conf := model.ConfidenceHigh
		if kind == "secret_removal_commit" || kind == "reflog_secret_removal" || kind == "reflog_history_rewrite" {
			sev = model.SeverityMedium
			conf = model.ConfidenceMedium
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Leaked credential or secret removal in Git history (%s)", orDash(kind)),
			sev, conf,
			fmt.Sprintf("Git repository object %s (%s) in %s surfaced %s (key=%s, hint=%s, preview=%s). Secrets committed to Git remain recoverable in loose objects and history even after deletion (T1552.001).",
				orDash(sha), orDash(e.Extra["git_object_type"]), orDash(e.FilePath), orDash(kind), orDash(e.Extra["matched_key"]), orDash(e.Extra["decoded_format_hint"]), orDash(e.Extra["secret_preview"])),
			[]string{"T1552.001"},
			[]model.Event{e},
		))
	}
	return out
}

// Ensure net and strconv stay referenced cleanly if refactored.
var (
	_ = net.ParseIP
	_ = strconv.Atoi
)
