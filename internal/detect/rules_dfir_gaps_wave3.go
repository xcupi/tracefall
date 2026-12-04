package detect

import (
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

// Wave 3 DFIR detection rules addressing browser/client crash exploitation
// minidumps, RFC 6455 WebSocket C2/exfiltration sessions, sideloaded
// high-privilege browser extensions, Native Messaging Host OS bridges, and
// plaintext HTTP script staging downloads.

func dfirGapWave3Rules() []Rule {
	return []Rule{
		browserExploitCrashMinidumpRule{},
		networkWebSocketC2Rule{},
		browserSideloadedMaliciousExtensionRule{},
		browserNativeMessagingHostAbuseRule{},
		networkHTTPPlaintextScriptStagingRule{},
	}
}

// 1. Browser / client memory-corruption crash captured in Windows Minidump.
type browserExploitCrashMinidumpRule struct{}

func (browserExploitCrashMinidumpRule) ID() string { return "browser-exploit-crash-minidump" }
func (browserExploitCrashMinidumpRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventMinidumpException, model.EventBrowserVisit}}
}

var memoryCorruptionCrashCodes = map[string]bool{
	"0xc0000005": true, // STATUS_ACCESS_VIOLATION
	"0xc0000409": true, // STATUS_STACK_BUFFER_OVERRUN
	"0xc0000374": true, // STATUS_HEAP_CORRUPTION
	"0xc000001d": true, // STATUS_ILLEGAL_INSTRUCTION
	"0x80000001": true, // STATUS_GUARD_PAGE_VIOLATION
}

var clientExploitTargetProcs = map[string]bool{
	"chrome.exe":   true,
	"msedge.exe":   true,
	"firefox.exe":  true,
	"brave.exe":    true,
	"opera.exe":    true,
	"vivaldi.exe":  true,
	"electron.exe": true,
	"acrord32.exe": true,
	"acrobat.exe":  true,
	"winword.exe":  true,
	"excel.exe":    true,
	"powerpnt.exe": true,
	"outlook.exe":  true,
}

func (r browserExploitCrashMinidumpRule) Evaluate(events []model.Event) []model.Finding {
	visits := byType(events, model.EventBrowserVisit)
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventMinidumpException) {
		code := strings.ToLower(strings.TrimSpace(e.Extra["exception_code"]))
		if !memoryCorruptionCrashCodes[code] {
			continue
		}
		proc := strings.ToLower(strings.TrimSpace(e.ProcessName))
		isClientApp := clientExploitTargetProcs[proc]
		hasRWX := strings.EqualFold(e.Extra["has_private_rwx"], "true")

		// Require either a high-value client/browser target or private RWX memory
		// so ordinary crashes of random desktop utilities do not create noise.
		if !isClientApp && !hasRWX {
			continue
		}

		key := e.Host + "|" + strings.ToLower(e.FilePath) + "|" + code
		if seen[key] {
			continue
		}
		seen[key] = true

		// Correlate the closest preceding browser visit within 90 seconds on
		// the same host (when timestamps are available).
		supporting := []model.Event{e}
		var precedingURL string
		if !e.Timestamp.IsZero() && isClientApp {
			var bestVisit *model.Event
			bestDelta := 91 * time.Second
			for i := range visits {
				v := &visits[i]
				if v.Timestamp.IsZero() {
					continue
				}
				if e.Host != "" && v.Host != "" && !strings.EqualFold(e.Host, v.Host) {
					continue
				}
				delta := e.Timestamp.Sub(v.Timestamp)
				if delta < -2*time.Second || delta > 90*time.Second {
					continue
				}
				absDelta := delta
				if absDelta < 0 {
					absDelta = -absDelta
				}
				if absDelta < bestDelta {
					bestDelta = absDelta
					bestVisit = v
				}
			}
			if bestVisit != nil {
				supporting = append(supporting, *bestVisit)
				precedingURL = strings.TrimSpace(bestVisit.Extra["url"])
				if precedingURL == "" {
					precedingURL = strings.TrimSpace(bestVisit.NetworkDest)
				}
			}
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if isClientApp && (hasRWX || precedingURL != "") {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		excName := orDash(e.Extra["exception_name"])
		faultLoc := orDash(e.Extra["faulting_location"])
		if faultLoc == "-" {
			faultLoc = orDash(e.Extra["exception_address"])
		}
		modVer := strings.TrimSpace(e.Extra["faulting_module_version"])
		verNote := ""
		if modVer != "" {
			verNote = fmt.Sprintf(" (v%s)", modVer)
		}
		targetNote := ""
		if tgt := strings.TrimSpace(e.Extra["faulting_target_address"]); tgt != "" {
			access := orDash(e.Extra["access_type"])
			targetNote = fmt.Sprintf(" attempting %s at %s", access, tgt)
		}
		urlNote := ""
		if precedingURL != "" {
			urlNote = fmt.Sprintf(" Preceding browser visit: %s.", precedingURL)
		}
		stackNote := ""
		if frames := strings.TrimSpace(e.Extra["stack_frames"]); frames != "" {
			parts := strings.Split(frames, ",")
			if len(parts) > 5 {
				parts = parts[:5]
			}
			stackNote = fmt.Sprintf(" Top stack frames: %s.", strings.Join(parts, ", "))
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Memory-corruption crash in %s: %s at %s", orDash(e.ProcessName), excName, faultLoc),
			sev, conf,
			fmt.Sprintf("Minidump %s on host %s recorded %s (%s) in %s at %s%s%s (private_rwx=%s).%s%s Memory-corruption crashes in browsers or document viewers paired with executable private memory or immediate prior navigation are primary forensic leads for client-side exploitation (T1203).",
				orDash(e.FilePath), orDash(e.Host), excName, code, orDash(e.ProcessName), faultLoc, verNote, targetNote, orDash(e.Extra["has_private_rwx"]), urlNote, stackNote),
			[]string{"T1203"},
			supporting,
		))
	}
	return out
}

// 2. Suspicious plaintext RFC 6455 WebSocket C2 / exfiltration session.
type networkWebSocketC2Rule struct{}

func (networkWebSocketC2Rule) ID() string { return "network-websocket-c2-session" }
func (networkWebSocketC2Rule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebSocketSession}}
}

func isLoopbackIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	return ip != nil && ip.IsLoopback()
}

func (r networkWebSocketC2Rule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventWebSocketSession) {
		dstIP := strings.TrimSpace(e.NetworkDest)
		dstPort := e.NetworkDestPort
		ipLiteral := strings.EqualFold(e.Extra["dst_is_ip_literal"], "true")
		nonStdPort := dstPort != 0 && dstPort != 80 && dstPort != 443

		if !ipLiteral && !nonStdPort {
			continue
		}

		framesC2S, _ := strconv.Atoi(e.Extra["ws_frames_c2s"])
		framesS2C, _ := strconv.Atoi(e.Extra["ws_frames_s2c"])
		bytesC2S, _ := strconv.ParseInt(e.Extra["ws_bytes_c2s"], 10, 64)
		bytesS2C, _ := strconv.ParseInt(e.Extra["ws_bytes_s2c"], 10, 64)
		b64Frames, _ := strconv.Atoi(e.Extra["ws_base64_frames"])
		entC2S, _ := strconv.ParseFloat(e.Extra["ws_entropy_c2s"], 64)
		entS2C, _ := strconv.ParseFloat(e.Extra["ws_entropy_s2c"], 64)

		highEntropy := entC2S >= 4.8 || entS2C >= 4.8
		hasB64 := b64Frames >= 2
		asymExfil := bytesC2S >= 4096 && bytesC2S > 2*bytesS2C
		totalFrames := framesC2S + framesS2C

		// Suppress benign localhost dev-server/HMR sockets unless strongly
		// anomalous (high-entropy/base64 exfiltration).
		if isLoopbackIP(dstIP) && !(hasB64 && highEntropy) {
			continue
		}
		if !highEntropy && !hasB64 && !asymExfil && totalFrames < 6 {
			continue
		}

		uri := orDash(e.Extra["http_uri"])
		key := fmt.Sprintf("%s|%s:%d|%s", e.NetworkSource, dstIP, dstPort, uri)
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		var reasons []string
		if ipLiteral {
			reasons = append(reasons, "bare IP Host header")
		}
		if nonStdPort {
			reasons = append(reasons, fmt.Sprintf("non-standard port %d", dstPort))
		}
		if hasB64 {
			reasons = append(reasons, fmt.Sprintf("%d Base64-encoded frames", b64Frames))
		}
		if highEntropy {
			reasons = append(reasons, fmt.Sprintf("high payload entropy (c2s=%.2f, s2c=%.2f)", entC2S, entS2C))
		}
		if asymExfil {
			reasons = append(reasons, fmt.Sprintf("asymmetric outbound transfer (%d B out vs %d B in)", bytesC2S, bytesS2C))
		}
		if hasB64 || highEntropy || asymExfil {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Suspicious plaintext WebSocket session to %s:%d (%s)", orDash(dstIP), dstPort, uri),
			sev, conf,
			fmt.Sprintf("Capture %s recorded an unencrypted RFC 6455 WebSocket session from %s to %s:%d%s (%d c2s / %d s2c frames; %d B out / %d B in; indicators: %s). Encrypted or Base64-framed payloads over plaintext ws:// to raw IPs or non-standard ports are commonly used by browser-extension and Mythic/Sliver-style WebSocket C2 implants.",
				orDash(e.FilePath), orDash(e.NetworkSource), orDash(dstIP), dstPort, uri, framesC2S, framesS2C, bytesC2S, bytesS2C, strings.Join(reasons, ", ")),
			[]string{"T1071.001"},
			[]model.Event{e},
		))
	}
	return out
}

// 3. Sideloaded / unpacked browser extension with high-risk capabilities.
type browserSideloadedMaliciousExtensionRule struct{}

func (browserSideloadedMaliciousExtensionRule) ID() string {
	return "browser-sideloaded-malicious-extension"
}
func (browserSideloadedMaliciousExtensionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventBrowserExtension}}
}

func (r browserSideloadedMaliciousExtensionRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventBrowserExtension) {
		if strings.EqualFold(e.Extra["is_builtin_component"], "true") {
			continue
		}
		sideloaded := strings.EqualFold(e.Extra["is_sideloaded"], "true")
		if !sideloaded {
			continue
		}

		hasNMH := strings.EqualFold(e.Extra["has_native_messaging"], "true")
		broadHost := strings.EqualFold(e.Extra["has_broad_host_access"], "true")
		sensPerms := strings.TrimSpace(e.Extra["sensitive_permissions"])
		userWritable := strings.EqualFold(e.Extra["path_is_user_writable"], "true")

		if !hasNMH && !broadHost && sensPerms == "" {
			continue
		}

		extID := strings.TrimSpace(e.Extra["extension_id"])
		extName := strings.TrimSpace(e.Extra["name"])
		dedupKey := e.Host + "|" + strings.ToLower(extID) + "|" + strings.ToLower(extName)
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		var caps []string
		if hasNMH {
			caps = append(caps, "nativeMessaging")
		}
		if broadHost {
			caps = append(caps, "broad host access (<all_urls>/*)")
		}
		if sensPerms != "" {
			caps = append(caps, "sensitive APIs ("+sensPerms+")")
		}
		if (hasNMH && (broadHost || sensPerms != "")) || (userWritable && (broadHost || sensPerms != "")) || (broadHost && sensPerms != "") {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		label := extName
		if label == "" {
			label = orDash(extID)
		}
		if extID != "" && extName != "" {
			label = fmt.Sprintf("%s (%s)", extName, extID)
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Sideloaded browser extension with high-risk permissions: %s", label),
			sev, conf,
			fmt.Sprintf("Browser extension %s v%s (source=%s, location=%s) on host %s was loaded outside official webstore distribution and requests high-risk capabilities: %s. Sideloaded or developer-mode extensions requesting nativeMessaging, cookies, scripting, or all-URL access enable credential/session theft and OS-level bridging (T1176).",
				label, orDash(e.Extra["version"]), orDash(e.Extra["source_kind"]), orDash(e.Extra["location_label"]), orDash(e.Host), strings.Join(caps, "; ")),
			[]string{"T1176"},
			[]model.Event{e},
		))
	}
	return out
}

// 4. Browser Native Messaging Host registration / OS-bridge abuse.
type browserNativeMessagingHostAbuseRule struct{}

func (browserNativeMessagingHostAbuseRule) ID() string { return "browser-native-messaging-host-abuse" }
func (browserNativeMessagingHostAbuseRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventBrowserNativeHost,
		model.EventRegistryPersistence,
		model.EventRegistryRunKey,
		model.EventRegistryKeyLastWrite,
		model.EventFileCreate,
		model.EventProcessCreate,
	}}
}

func hasUserWritablePathFragment(s string) bool {
	low := strings.ToLower(strings.ReplaceAll(s, `\`, "/"))
	for _, frag := range []string{
		"/downloads/", "/desktop/", "/appdata/", "/temp/", "/tmp/",
		"/users/public/", "/programdata/", "/dev/shm/", "/var/tmp/",
	} {
		if strings.Contains(low, frag) {
			return true
		}
	}
	return false
}

func (r browserNativeMessagingHostAbuseRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	// Part A: Parsed Native Messaging Host JSON manifests.
	for _, e := range byType(events, model.EventBrowserNativeHost) {
		userWritable := strings.EqualFold(e.Extra["path_is_user_writable"], "true")
		masquerade := strings.EqualFold(e.Extra["vendor_masquerade"], "true")
		ext := strings.ToLower(strings.TrimSpace(e.Extra["path_extension"]))
		isScript := ext == ".py" || ext == ".bat" || ext == ".cmd" || ext == ".ps1" || ext == ".vbs" || ext == ".sh"

		if !userWritable && !masquerade && !isScript {
			continue
		}

		hostName := orDash(e.Extra["host_name"])
		hostPath := orDash(e.Extra["host_path"])
		if isFirstPartyBrowserNativeHost(hostName, hostPath) {
			continue
		}
		key := e.Host + "|nmh|" + strings.ToLower(hostName) + "|" + strings.ToLower(hostPath)
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityMedium
		conf := model.ConfidenceHigh
		if masquerade || (userWritable && (isScript || ext == ".exe")) {
			sev = model.SeverityHigh
		}

		masqNote := ""
		if masquerade {
			masqNote = " Host name masquerades as a major software vendor while pointing into a user-writable directory."
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Suspicious browser Native Messaging Host manifest: %s -> %s", hostName, hostPath),
			sev, conf,
			fmt.Sprintf("Native Messaging Host manifest %s on host %s registers stdio bridge %q targeting %s for extension(s) %s.%s Browser extensions use Native Messaging Hosts to break out of the browser sandbox and execute local OS commands.",
				orDash(e.Extra["manifest_path"]), orDash(e.Host), hostName, hostPath, orDash(e.Extra["allowed_extension_ids"]), masqNote),
			[]string{"T1176", "T1546"},
			[]model.Event{e},
		))
	}

	// Part B: EVTX / Registry / Sysmon evidence of NativeMessagingHosts
	// registration or user-writable native_host manifest installation.
	for _, e := range events {
		if e.EventType == model.EventBrowserNativeHost {
			continue
		}
		combined := strings.ToLower(strings.Join([]string{
			e.FilePath,
			e.CommandLine,
			e.Extra["target_object"],
			e.Extra["registry_key"],
			e.Extra["value_data"],
			e.Extra["details"],
		}, " "))
		if combined == "" {
			continue
		}

		isNMHReg := strings.Contains(combined, "nativemessaginghosts") || strings.Contains(combined, "native-messaging-hosts")
		isNativeHostManifestCreate := e.EventType == model.EventFileCreate &&
			strings.HasSuffix(strings.ToLower(e.FilePath), ".json") &&
			(strings.Contains(strings.ToLower(e.FilePath), "native_host") || strings.Contains(strings.ToLower(e.FilePath), "nativemessaging")) &&
			hasUserWritablePathFragment(e.FilePath)
		isNativeHostInstallerCmd := e.EventType == model.EventProcessCreate &&
			strings.Contains(combined, "native_host") &&
			(strings.Contains(combined, "--extension") || strings.Contains(combined, "install"))

		if !isNMHReg && !isNativeHostManifestCreate && !isNativeHostInstallerCmd {
			continue
		}
		if isNMHReg && !hasUserWritablePathFragment(combined) && !strings.Contains(combined, ".json") {
			continue
		}

		target := e.FilePath
		if target == "" {
			target = e.Extra["target_object"]
		}
		if target == "" {
			target = e.CommandLine
		}
		key := e.Host + "|evtx-nmh|" + e.EventType + "|" + strings.ToLower(target)
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityHigh
		conf := model.ConfidenceMedium
		if isNMHReg || isNativeHostInstallerCmd {
			conf = model.ConfidenceHigh
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Browser Native Messaging Host registration activity on %s", orDash(e.Host)),
			sev, conf,
			fmt.Sprintf("Event %s (%s) on host %s recorded Native Messaging Host registration or installation activity (%s). Registering a Native Messaging Host in user-writable storage grants a browser extension persistent OS-level execution via stdio (T1176, T1546).",
				e.EventType, orDash(e.ProcessName), orDash(e.Host), orDash(target)),
			[]string{"T1176", "T1546"},
			[]model.Event{e},
		))
	}

	return out
}

// 5. Plaintext HTTP script / batch staging download in packet capture.
type networkHTTPPlaintextScriptStagingRule struct{}

func (networkHTTPPlaintextScriptStagingRule) ID() string {
	return "network-http-plaintext-script-staging"
}
func (networkHTTPPlaintextScriptStagingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}}
}

var stagingScriptExts = map[string]bool{
	".bat": true, ".cmd": true, ".ps1": true, ".vbs": true,
	".vbe": true, ".hta": true, ".sh": true, ".py": true,
}

var wshDropperScriptExts = map[string]bool{
	".js": true, ".jse": true, ".wsf": true,
}

var stagingScriptMIMEs = []string{
	"application/x-msdos-program",
	"application/x-bat",
	"application/x-cmd",
	"application/x-sh",
	"application/x-shellscript",
	"application/x-powershell",
}

var highRiskScriptIndicators = map[string]bool{
	"powershell":        true,
	"cmd.exe":           true,
	"python":            true,
	"invoke-expression": true,
	"mshta":             true,
	"certutil":          true,
	"bitsadmin":         true,
	"downloadstring":    true,
	"base64":            true,
	"wscript":           true,
	"cscript":           true,
	"activexobject":     true,
	"wscript.shell":     true,
	"regsvr32":          true,
	"rundll32":          true,
	"schtasks":          true,
}

var wshDropperHighRiskIndicators = []string{
	"powershell",
	"cmd.exe",
	"wscript",
	"cscript",
	"mshta",
	"activexobject",
	"wscript.shell",
	"invoke-expression",
	"downloadstring",
	"certutil",
	"bitsadmin",
}

var scriptClientUATokens = []string{
	"powershell",
	"curl",
	"wget",
	"python",
	"bits",
	"certutil",
	"winhttp",
	"msxml",
}

func isScriptOrCLIClientUA(ua string) bool {
	low := strings.ToLower(strings.TrimSpace(ua))
	if low == "" {
		return false
	}
	for _, tok := range scriptClientUATokens {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func matchWSHDropperIndicators(indicatorsRaw, bodyPreview string) []string {
	var matched []string
	seen := make(map[string]bool)
	indLow := strings.ToLower(indicatorsRaw)
	bodyLow := strings.ToLower(bodyPreview)
	for _, tok := range wshDropperHighRiskIndicators {
		if (indLow != "" && strings.Contains(indLow, tok)) || (bodyLow != "" && strings.Contains(bodyLow, tok)) {
			if !seen[tok] {
				seen[tok] = true
				matched = append(matched, tok)
			}
		}
	}
	return matched
}

func (r networkHTTPPlaintextScriptStagingRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)

	for _, e := range byType(events, model.EventWebRequest) {
		if e.ArtifactType != model.ArtifactNetworkCapture {
			continue
		}
		status := strings.TrimSpace(e.Extra["http_status"])
		if status == "" {
			status = strings.TrimSpace(e.Extra["status"])
		}
		if status != "" && !strings.HasPrefix(status, "2") {
			continue
		}

		uri := strings.TrimSpace(e.Extra["http_uri"])
		if uri == "" {
			uri = strings.TrimSpace(e.Extra["uri"])
		}
		filename := strings.TrimSpace(e.Extra["filename"])
		if filename == "" && uri != "" {
			cleanURI := uri
			if q := strings.IndexByte(cleanURI, '?'); q >= 0 {
				cleanURI = cleanURI[:q]
			}
			filename = path.Base(cleanURI)
		}
		ext := strings.ToLower(path.Ext(filename))
		ct := strings.ToLower(strings.TrimSpace(e.Extra["content_type"]))

		isScriptExt := stagingScriptExts[ext]
		isWSHExt := wshDropperScriptExts[ext]
		isScriptMIME := false
		for _, m := range stagingScriptMIMEs {
			if strings.Contains(ct, m) {
				isScriptMIME = true
				break
			}
		}
		if !isScriptExt && !isScriptMIME && !isWSHExt {
			continue
		}

		indicatorsRaw := strings.TrimSpace(e.Extra["script_indicators"])
		bodyPreview := strings.TrimSpace(e.Extra["body_preview"])
		hasHighRiskInd := false
		if indicatorsRaw != "" {
			for _, tok := range strings.Split(indicatorsRaw, ",") {
				if highRiskScriptIndicators[strings.ToLower(strings.TrimSpace(tok))] {
					hasHighRiskInd = true
					break
				}
			}
		}

		dstIP := strings.TrimSpace(e.NetworkDest)
		dstPort := e.NetworkDestPort
		httpHost := strings.TrimSpace(e.Extra["http_host"])
		hostNoPort := httpHost
		if h, _, err := net.SplitHostPort(httpHost); err == nil {
			hostNoPort = h
		}
		isIPLiteral := net.ParseIP(strings.Trim(hostNoPort, "[]")) != nil
		nonStdPort := dstPort != 0 && dstPort != 80 && dstPort != 443
		isScriptUA := isScriptOrCLIClientUA(e.Extra["user_agent"])

		if isWSHExt && !isScriptExt && !isScriptMIME {
			wshMatches := matchWSHDropperIndicators(indicatorsRaw, bodyPreview)
			if len(wshMatches) == 0 || (!nonStdPort && !isIPLiteral && !isScriptUA) {
				continue
			}
			hasHighRiskInd = true
			if indicatorsRaw == "" {
				indicatorsRaw = strings.Join(wshMatches, ",")
			}
		} else if !hasHighRiskInd && !isIPLiteral && !nonStdPort {
			continue
		}

		key := fmt.Sprintf("%s|%s:%d|%s", e.NetworkSource, dstIP, dstPort, strings.ToLower(filename))
		if seen[key] {
			continue
		}
		seen[key] = true

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if hasHighRiskInd {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		indNote := ""
		if indicatorsRaw != "" {
			indNote = fmt.Sprintf(" Body indicators: %s.", indicatorsRaw)
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Plaintext HTTP script download: %s from %s:%d", orDash(filename), orDash(dstIP), dstPort),
			sev, conf,
			fmt.Sprintf("Capture %s recorded a plaintext HTTP %s download of script payload %s (%s, %s bytes) from %s:%d (Host: %s, URI: %s).%s Downloading batch/shell/PowerShell staging scripts over unencrypted HTTP from non-standard ports or raw IPs is a common second-stage payload delivery technique (T1105).",
				orDash(e.FilePath), orDash(status), orDash(filename), orDash(ct), orDash(e.Extra["bytes"]), orDash(dstIP), dstPort, orDash(httpHost), orDash(uri), indNote),
			[]string{"T1105"},
			[]model.Event{e},
		))
	}
	return out
}
