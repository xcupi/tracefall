package detect

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

// Wave 2 DFIR detection rules addressing CRIU container checkpoints, POSIX
// capabilities, bodyfile ransomware/tampering, Okta MFA push-bombing, covert
// DNS hex-subdomain beaconing, non-standard RDP ports, Defender MPLog
// sideloading/infections, malicious Android APK triage, and raw-IP HTTP C2.
const (
	evCRIUGhostFile        = "criu_ghost_file"
	evCRIUNetworkEndpoint  = "criu_network_endpoint"
	evCRIUMemoryIndicator  = "criu_memory_indicator"
	evLinuxFileCapability  = "linux_file_capability"
	evLinuxRansomwareBurst = "linux_bodyfile_ransomware_burst"
	evLinuxSysBinAnomaly   = "linux_system_binary_anomaly"
	evOktaSystemEvent      = "okta_system_event"
	evAndroidAPKTriage     = "android_apk_triage"
)

func dfirGapWave2Rules() []Rule {
	return []Rule{
		criuDeletedBinaryRule{},
		criuCryptominerOrC2Rule{},
		linuxDangerousCapabilitiesRule{},
		linuxBodyfileRansomwareRule{},
		linuxSystemBinaryTamperingRule{},
		oktaMFAPushBombingRule{},
		dnsCovertHexSubdomainRule{},
		windowsNonStandardRDPPortRule{},
		defenderMPLogSideloadOrInfectionRule{},
		androidAPKMaliciousIndicatorsRule{},
		pcapHTTPRawIPC2BeaconRule{},
	}
}

// 1. CRIU container checkpoint deleted/ghost binary execution.
type criuDeletedBinaryRule struct{}

func (criuDeletedBinaryRule) ID() string { return "criu-deleted-binary-execution" }
func (criuDeletedBinaryRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{evCRIUGhostFile}}
}

func (r criuDeletedBinaryRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range byType(events, evCRIUGhostFile) {
		p := strings.TrimSpace(e.FilePath)
		low := strings.ToLower(p)
		isExecOrStaging := strings.HasPrefix(low, "/tmp/") ||
			strings.HasPrefix(low, "/dev/shm/") ||
			strings.HasPrefix(low, "/var/tmp/") ||
			strings.EqualFold(e.Extra["payload_kind"], "elf") ||
			strings.EqualFold(e.Extra["is_executable"], "true") ||
			strings.Contains(low, "/.")
		if !isExecOrStaging {
			continue
		}
		key := e.Host + "|" + low
		if seen[key] {
			continue
		}
		seen[key] = true
		sev := model.SeverityHigh
		if strings.EqualFold(e.Extra["payload_kind"], "elf") || strings.HasPrefix(low, "/dev/shm/") {
			sev = model.SeverityCritical
		}
		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Deleted/ghost executable captured in CRIU checkpoint: %s", orDash(p)),
			sev, model.ConfidenceHigh,
			fmt.Sprintf("CRIU container checkpoint retained deleted/unlinked file %s on host %s (kind=%s). Running unlinked binaries from /tmp or /dev/shm is a common container post-exploitation and fileless defense-evasion pattern.",
				orDash(p), orDash(e.Host), orDash(e.Extra["payload_kind"])),
			[]string{"T1070.004", "T1059"},
			[]model.Event{e},
		))
	}
	return out
}

// 2. CRIU container checkpoint crypto-miner pool, wallet, or external C2 socket.
type criuCryptominerOrC2Rule struct{}

func (criuCryptominerOrC2Rule) ID() string { return "criu-cryptominer-or-c2-endpoint" }
func (criuCryptominerOrC2Rule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{evCRIUNetworkEndpoint, evCRIUMemoryIndicator}}
}

func (r criuCryptominerOrC2Rule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range events {
		if e.EventType != evCRIUNetworkEndpoint && e.EventType != evCRIUMemoryIndicator {
			continue
		}
		indKind := strings.ToLower(e.Extra["indicator_kind"])
		endpoint := strings.TrimSpace(e.NetworkDest)
		if endpoint == "" {
			endpoint = strings.TrimSpace(e.Extra["endpoint"])
		}
		isMiner := strings.Contains(indKind, "miner") ||
			strings.Contains(indKind, "stratum") ||
			strings.Contains(indKind, "wallet") ||
			strings.Contains(strings.ToLower(e.CommandLine), "stratum") ||
			strings.Contains(strings.ToLower(endpoint), "pool")
		isExternalSocket := e.EventType == evCRIUNetworkEndpoint && isExternalIP(stripPort(endpoint))
		if !isMiner && !isExternalSocket {
			continue
		}
		key := e.Host + "|" + indKind + "|" + strings.ToLower(endpoint)
		if seen[key] {
			continue
		}
		seen[key] = true
		sev := model.SeverityHigh
		techs := []string{"T1071"}
		title := fmt.Sprintf("External network endpoint captured in CRIU checkpoint: %s", orDash(endpoint))
		if isMiner {
			sev = model.SeverityCritical
			techs = []string{"T1496", "T1071"}
			title = fmt.Sprintf("Cryptomining pool or wallet captured in CRIU checkpoint (%s)", orDash(indKind))
		}
		out = append(out, newFinding(
			e.CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			fmt.Sprintf("CRIU checkpoint artifact on %s surfaced indicator (%s) endpoint=%s.",
				orDash(e.Host), orDash(indKind), orDash(endpoint)),
			techs, []model.Event{e},
		))
	}
	return out
}

// 3. Linux dangerous POSIX file capabilities (UAC system/getcap.txt).
type linuxDangerousCapabilitiesRule struct{}

func (linuxDangerousCapabilitiesRule) ID() string { return "linux-dangerous-file-capabilities" }
func (linuxDangerousCapabilitiesRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{evLinuxFileCapability}}
}

func (r linuxDangerousCapabilitiesRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range byType(events, evLinuxFileCapability) {
		if !strings.EqualFold(e.Extra["has_dangerous_cap"], "true") {
			continue
		}
		key := e.Host + "|" + strings.ToLower(e.FilePath)
		if seen[key] {
			continue
		}
		seen[key] = true
		sev := model.SeverityHigh
		if strings.EqualFold(e.Extra["is_gtfobin"], "true") {
			sev = model.SeverityCritical
		}
		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Dangerous POSIX capabilities on %s (%s)", orDash(e.FilePath), orDash(e.Extra["capabilities"])),
			sev, model.ConfidenceHigh,
			fmt.Sprintf("Binary %s on host %s holds high-risk Linux file capabilities (%s; gtfobin=%s), enabling local privilege escalation to root.",
				orDash(e.FilePath), orDash(e.Host), orDash(e.Extra["capabilities"]), orDash(e.Extra["is_gtfobin"])),
			[]string{"T1548.001"},
			[]model.Event{e},
		))
	}
	return out
}

// 4. Linux bodyfile ransomware mass-encryption burst & ransom note drops.
type linuxBodyfileRansomwareRule struct{}

func (linuxBodyfileRansomwareRule) ID() string { return "linux-bodyfile-ransomware-burst" }
func (linuxBodyfileRansomwareRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{evLinuxRansomwareBurst}}
}

var benignRansomwareBurstExtensions = map[string]bool{
	".vm": true, ".soy": true, ".vmd": true, ".mod": true, ".dsh-also": true,
	".inc": true, ".cachedfile": true, ".cache": true, ".class": true, ".jar": true,
	".war": true, ".jsp": true, ".ftl": true, ".hbs": true, ".ejs": true,
	".twig": true, ".tmpl": true, ".tpl": true, ".mo": true, ".po": true,
	".pyc": true, ".pyo": true, ".so": true, ".ko": true, ".o": true,
	".a": true, ".h": true, ".hpp": true, ".png": true, ".svg": true,
	".woff": true, ".woff2": true, ".ttf": true, ".map": true, ".gz": true,
	".xz": true, ".bz2": true, ".zst": true, ".deb": true, ".rpm": true,
	".conf": true, ".cfg": true, ".ini": true, ".properties": true, ".xml": true,
	".json": true, ".yaml": true, ".yml": true, ".txt": true, ".md": true,
	".log": true, ".html": true, ".css": true, ".js": true, "(unknown)": true,
}

var knownRansomwareBurstExtensions = map[string]bool{
	".locked": true, ".enc": true, ".encrypted": true, ".crypt": true, ".crypted": true,
	".crypto": true, ".lockbit": true, ".blackcat": true, ".alphv": true, ".akira": true,
	".play": true, ".royal": true, ".babuk": true, ".conti": true, ".revil": true,
	".ryuk": true, ".clop": true, ".rhysida": true, ".bianlian": true, ".qilin": true,
	".medusa": true, ".ransom": true, ".rnsm": true, ".lock": true, ".blackbasta": true,
	".basta": true, ".hive": true, ".vice": true, ".wannacry": true, ".wnry": true,
	".wncry": true, ".locky": true, ".cerber": true, ".lck": true, ".encry": true,
	".encrptd": true,
}

var readOnlyPackageTreePrefixes = []string{
	"/usr/lib/grub",
	"/usr/share",
	"/boot/grub",
	"/opt/atlassian",
	"/var/lib/dpkg",
	"/etc/needrestart",
	"/etc/apt",
}

func isUnderReadOnlyPackageTree(rawPath string) bool {
	p := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(rawPath, `\`, "/")))
	if p == "" {
		return false
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for _, pref := range readOnlyPackageTreePrefixes {
		if p == pref || strings.HasPrefix(p, pref+"/") {
			return true
		}
	}
	return false
}

func isBenignLinuxBodyfileBurst(e model.Event) bool {
	mode := strings.ToLower(strings.TrimSpace(e.Extra["detection_mode"]))
	hasRansomNotes := strings.TrimSpace(e.Extra["ransom_note_filename"]) != "" || strings.Contains(mode, "ransom_notes")

	if hasRansomNotes {
		noteName := strings.ToLower(strings.TrimSpace(e.Extra["ransom_note_filename"]))
		// Suppress benign Linux package READMEs dropped inside OS/package config
		// directories (e.g. /etc/needrestart/*/README.needrestart).
		if strings.HasPrefix(noteName, "readme.") && !strings.Contains(noteName, "ransom") &&
			!strings.Contains(noteName, "decrypt") && !strings.Contains(noteName, "recover") {
			var notePaths []string
			if dirs := strings.TrimSpace(e.Extra["directories_affected"]); dirs != "" {
				for _, d := range strings.Split(dirs, ",") {
					if d = strings.TrimSpace(d); d != "" {
						notePaths = append(notePaths, d)
					}
				}
			}
			if len(notePaths) == 0 && strings.TrimSpace(e.FilePath) != "" {
				notePaths = append(notePaths, strings.TrimSpace(e.FilePath))
			}
			if len(notePaths) > 0 {
				allReadOnly := true
				for _, p := range notePaths {
					if !isUnderReadOnlyPackageTree(p) {
						allReadOnly = false
						break
					}
				}
				if allReadOnly {
					return true
				}
			}
		}
	}

	rawExt := strings.ToLower(strings.TrimSpace(e.Extra["extension"]))
	if rawExt == "" {
		// Standalone ransom-note drops carry no extension; keep them.
		// Extension bursts with missing/empty extension are noise.
		return !hasRansomNotes
	}
	normExt := rawExt
	if normExt != "(unknown)" && !strings.HasPrefix(normExt, ".") {
		normExt = "." + normExt
	}

	if benignRansomwareBurstExtensions[normExt] || normExt == ".-" {
		if !hasRansomNotes {
			return true
		}
	}

	if knownRansomwareBurstExtensions[normExt] || hasRansomNotes {
		return false
	}

	// Collect affected directory paths; if present and all fall within read-only
	// OS/package/app trees, suppress unknown non-ransomware extensions.
	var paths []string
	if dirs := strings.TrimSpace(e.Extra["directories_affected"]); dirs != "" {
		for _, d := range strings.Split(dirs, ",") {
			if d = strings.TrimSpace(d); d != "" {
				paths = append(paths, d)
			}
		}
	}
	if len(paths) == 0 && strings.TrimSpace(e.FilePath) != "" {
		paths = append(paths, strings.TrimSpace(e.FilePath))
	}
	if len(paths) > 0 {
		allReadOnly := true
		for _, p := range paths {
			if !isUnderReadOnlyPackageTree(p) {
				allReadOnly = false
				break
			}
		}
		if allReadOnly {
			return true
		}
	}
	return false
}

func (r linuxBodyfileRansomwareRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, evLinuxRansomwareBurst) {
		if isBenignLinuxBodyfileBurst(e) {
			continue
		}
		ext := orDash(e.Extra["extension"])
		cnt := orDash(e.Extra["file_count"])
		dirs := orDash(e.Extra["directories_affected_count"])
		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Linux ransomware encryption burst detected (ext=%s, files=%s)", ext, cnt),
			model.SeverityCritical, model.ConfidenceHigh,
			fmt.Sprintf("Bodyfile timeline on %s shows mass uniform-extension creation/ransom-note drops at %s (extension=%s, files=%s, directories=%s).",
				orDash(e.Host), fmtTime(e.Timestamp), ext, cnt, dirs),
			[]string{"T1486"},
			[]model.Event{e},
		))
	}
	return out
}

// 5. Linux system binary non-root ownership or lesspipe tampering anomaly.
type linuxSystemBinaryTamperingRule struct{}

func (linuxSystemBinaryTamperingRule) ID() string { return "linux-system-binary-tampering" }
func (linuxSystemBinaryTamperingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{evLinuxSysBinAnomaly}}
}

func (r linuxSystemBinaryTamperingRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range byType(events, evLinuxSysBinAnomaly) {
		key := e.Host + "|" + strings.ToLower(e.FilePath)
		if seen[key] {
			continue
		}
		seen[key] = true
		reason := orDash(e.Extra["anomaly_reason"])
		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Suspicious system binary ownership or tampering: %s", orDash(e.FilePath)),
			model.SeverityHigh, model.ConfidenceHigh,
			fmt.Sprintf("System file %s on %s exhibits anomalous metadata (%s; uid=%s gid=%s), indicating potential trojanized system binary or persistence tampering.",
				orDash(e.FilePath), orDash(e.Host), reason, orDash(e.Extra["uid"]), orDash(e.Extra["gid"])),
			[]string{"T1554", "T1036.005"},
			[]model.Event{e},
		))
	}
	return out
}

// 6. Okta MFA push-bombing (MFA fatigue) burst detection.
type oktaMFAPushBombingRule struct{}

func (oktaMFAPushBombingRule) ID() string { return "okta-mfa-push-bombing" }
func (oktaMFAPushBombingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{evOktaSystemEvent, model.EventLogonFailure, model.EventLogonSuccess}}
}

func (r oktaMFAPushBombingRule) Evaluate(events []model.Event) []model.Finding {
	type userBucket struct {
		failures  []model.Event
		approvals []model.Event
	}
	byUser := make(map[string]*userBucket)
	for _, e := range events {
		if !strings.EqualFold(e.Provider, "Okta-SystemLog") {
			continue
		}
		u := strings.ToLower(strings.TrimSpace(e.User))
		if u == "" {
			continue
		}
		isMFA := strings.Contains(strings.ToLower(e.Extra["okta_event_type"]), "mfa") ||
			e.Extra["mfa_outcome"] != "" ||
			strings.Contains(strings.ToLower(e.Extra["debug_factor"]), "push")
		if !isMFA {
			continue
		}
		b := byUser[u]
		if b == nil {
			b = &userBucket{}
			byUser[u] = b
		}
		outcome := strings.ToLower(e.Extra["mfa_outcome"])
		if outcome == "" {
			outcome = strings.ToLower(e.Extra["outcome_result"])
		}
		if e.EventType == model.EventLogonFailure || outcome == "failure" || outcome == "denied" || outcome == "challenge_denied" || outcome == "timeout" {
			b.failures = append(b.failures, e)
		} else if e.EventType == model.EventLogonSuccess || outcome == "success" || outcome == "allow" {
			b.approvals = append(b.approvals, e)
		}
	}

	users := make([]string, 0, len(byUser))
	for u := range byUser {
		users = append(users, u)
	}
	sort.Strings(users)

	var out []model.Finding
	for _, u := range users {
		b := byUser[u]
		if len(b.failures) < 3 {
			continue
		}
		sort.Slice(b.failures, func(i, j int) bool { return b.failures[i].Timestamp.Before(b.failures[j].Timestamp) })
		// Check 15-minute sliding window for >=3 MFA push failures.
		var burst []model.Event
		for i := 0; i < len(b.failures); i++ {
			j := i
			for j < len(b.failures) && b.failures[j].Timestamp.Sub(b.failures[i].Timestamp) <= 15*time.Minute {
				j++
			}
			if j-i >= 3 && j-i > len(burst) {
				burst = b.failures[i:j]
			}
		}
		if len(burst) < 3 {
			continue
		}
		evList := append([]model.Event(nil), burst...)
		sev := model.SeverityHigh
		approvedAfter := false
		burstStart := burst[0].Timestamp
		burstEnd := burst[len(burst)-1].Timestamp
		for _, ap := range b.approvals {
			if !ap.Timestamp.Before(burstStart) && ap.Timestamp.Sub(burstEnd) <= 30*time.Minute {
				approvedAfter = true
				evList = append(evList, ap)
				break
			}
		}
		title := fmt.Sprintf("Okta MFA push-bombing detected for %s (%d denied/failed prompts)", burst[0].User, len(burst))
		if approvedAfter {
			sev = model.SeverityCritical
			title = fmt.Sprintf("Okta MFA push-bombing followed by approval for %s (%d failures)", burst[0].User, len(burst))
		}
		out = append(out, newFinding(
			burst[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			fmt.Sprintf("User %s experienced %d Okta MFA failures/denials between %s and %s (approved_after=%t), matching MFA fatigue / push-bombing (T1621).",
				burst[0].User, len(burst), fmtTime(burstStart), fmtTime(burstEnd), approvedAfter),
			[]string{"T1621", "T1078.004"},
			evList,
		))
	}
	return out
}

// 7. Covert DNS hex-subdomain / high-entropy tunneling beacon detection.
type dnsCovertHexSubdomainRule struct{}

func (dnsCovertHexSubdomainRule) ID() string { return "dns-covert-hex-subdomain-beacon" }
func (dnsCovertHexSubdomainRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventDNSQuery}}
}

func (r dnsCovertHexSubdomainRule) Evaluate(events []model.Event) []model.Finding {
	type domainGroup struct {
		events []model.Event
		unique map[string]bool
	}
	groups := make(map[string]*domainGroup)
	for _, e := range byType(events, model.EventDNSQuery) {
		if !strings.EqualFold(e.Extra["covert_dns_suspect"], "true") &&
			!strings.EqualFold(e.Extra["is_hex_encoded_label"], "true") {
			continue
		}
		q := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e.NetworkDest), "."))
		if q == "" {
			continue
		}
		parts := strings.Split(q, ".")
		if len(parts) < 3 {
			continue
		}
		parent := strings.Join(parts[len(parts)-2:], ".")
		g := groups[parent]
		if g == nil {
			g = &domainGroup{unique: make(map[string]bool)}
			groups[parent] = g
		}
		if !g.unique[q] {
			g.unique[q] = true
			g.events = append(g.events, e)
		}
	}
	domains := make([]string, 0, len(groups))
	for d := range groups {
		domains = append(domains, d)
	}
	sort.Strings(domains)

	var out []model.Finding
	for _, d := range domains {
		g := groups[d]
		if len(g.events) < 3 {
			continue
		}
		sev := model.SeverityHigh
		if len(g.events) >= 10 {
			sev = model.SeverityCritical
		}
		sample := g.events
		if len(sample) > 25 {
			sample = sample[:25]
		}
		out = append(out, newFinding(
			g.events[0].CaseID, r.ID(),
			fmt.Sprintf("Covert DNS hex/high-entropy subdomain beaconing to %s (%d unique queries)", d, len(g.events)),
			sev, model.ConfidenceHigh,
			fmt.Sprintf("Observed %d unique hex-encoded or high-entropy subdomain queries under %s (first sample: %s), consistent with DNS C2 beaconing or data exfiltration.",
				len(g.events), d, g.events[0].NetworkDest),
			[]string{"T1071.004", "T1048.003"},
			sample,
		))
	}
	return out
}

// 8. Non-standard Windows RDP listening port in SYSTEM registry hive.
type windowsNonStandardRDPPortRule struct{}

func (windowsNonStandardRDPPortRule) ID() string { return "windows-nonstandard-rdp-port" }
func (windowsNonStandardRDPPortRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventRegistryKeyLastWrite}}
}

func (r windowsNonStandardRDPPortRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range byType(events, model.EventRegistryKeyLastWrite) {
		if e.Extra["category"] != "rdp_config" || !strings.EqualFold(e.Extra["is_nonstandard_port"], "true") {
			continue
		}
		port := orDash(e.Extra["rdp_port"])
		key := e.Host + "|" + port
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Windows RDP service configured on non-standard port %s", port),
			model.SeverityMedium, model.ConfidenceHigh,
			fmt.Sprintf("SYSTEM registry key %s on %s configures RDP-Tcp PortNumber=%s instead of default 3389. Correlate with Windows Firewall rules and inbound RDP authentication logs.",
				orDash(e.RegistryPath), orDash(e.Host), port),
			[]string{"T1021.001", "T1571"},
			[]model.Event{e},
		))
	}
	return out
}

// 9. Windows Defender MPLog behavioral DLL sideloading or trust-check infection.
type defenderMPLogSideloadOrInfectionRule struct{}

func (defenderMPLogSideloadOrInfectionRule) ID() string {
	return "defender-mplog-sideload-or-infection"
}
func (defenderMPLogSideloadOrInfectionRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventAntimalwareDetection}}
}

func (r defenderMPLogSideloadOrInfectionRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range byType(events, model.EventAntimalwareDetection) {
		if e.Provider != "Windows-Defender-MPLog" {
			continue
		}
		cat := e.Extra["category"]
		if cat != "bm_potential_sideload" && cat != "infected_file" {
			continue
		}
		key := e.Host + "|" + cat + "|" + strings.ToLower(e.FilePath) + "|" + e.SourceReference
		if seen[key] {
			continue
		}
		seen[key] = true
		title := fmt.Sprintf("Windows Defender MPLog flagged potential DLL sideloading (%s)", orDash(e.FilePath))
		sev := model.SeverityHigh
		techs := []string{"T1574.002"}
		if cat == "infected_file" {
			sev = model.SeverityCritical
			title = fmt.Sprintf("Windows Defender MPLog trust check found infected file (%s)", orDash(e.FilePath))
			techs = []string{"T1574.002", "T1204.002"}
		}
		out = append(out, newFinding(
			e.CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			fmt.Sprintf("Defender support log on %s recorded %s (%s) at %s.",
				orDash(e.Host), cat, orDash(e.Extra["message"]), fmtTime(e.Timestamp)),
			techs, []model.Event{e},
		))
	}
	return out
}

// 10. Malicious Android APK static triage indicators.
type androidAPKMaliciousIndicatorsRule struct{}

func (androidAPKMaliciousIndicatorsRule) ID() string { return "android-apk-malicious-indicators" }
func (androidAPKMaliciousIndicatorsRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{evAndroidAPKTriage}}
}

var knownAndroidSystemPackages = map[string]bool{
	"android":                                     true,
	"com.google.android.apps.messaging":           true,
	"com.google.android.gms":                      true,
	"com.google.android.gsf":                      true,
	"com.google.android.gsf.login":                true,
	"com.android.vending":                         true,
	"com.android.phone":                           true,
	"com.android.systemui":                        true,
	"com.android.settings":                        true,
	"com.android.mms":                             true,
	"com.android.mms.service":                     true,
	"com.android.dialer":                          true,
	"com.android.contacts":                        true,
	"com.android.chrome":                          true,
	"com.android.packageinstaller":                true,
	"com.android.permissioncontroller":            true,
	"com.android.shell":                           true,
	"com.android.bluetooth":                       true,
	"com.android.nfc":                             true,
	"com.android.telecom":                         true,
	"com.android.server.telecom":                  true,
	"com.android.cellbroadcastreceiver":           true,
	"com.android.emergency":                       true,
	"com.android.stk":                             true,
	"com.android.inputmethod.latin":               true,
	"com.android.launcher3":                       true,
	"com.google.android.dialer":                   true,
	"com.google.android.contacts":                 true,
	"com.google.android.packageinstaller":         true,
	"com.google.android.permissioncontroller":     true,
	"com.google.android.setupwizard":              true,
	"com.google.android.apps.nexuslauncher":       true,
	"com.google.android.apps.wellbeing":           true,
	"com.google.android.apps.safetyhub":           true,
	"com.google.android.apps.carrier.carrierwifi": true,
	"com.google.android.apps.turbo":               true,
	"com.google.android.apps.photos":              true,
	"com.google.android.apps.maps":                true,
	"com.google.android.apps.docs":                true,
	"com.google.android.gm":                       true,
	"com.google.android.googlequicksearchbox":     true,
	"com.google.android.inputmethod.latin":        true,
	"com.google.android.webview":                  true,
	"com.google.android.carrierservices":          true,
	"com.google.android.ims":                      true,
	"com.google.android.tts":                      true,
	"com.google.android.configupdater":            true,
	"com.google.android.networkstack":             true,
	"com.google.android.ext.services":             true,
	"com.google.android.ext.shared":               true,
	"com.google.android.marvin.talkback":          true,
}

var knownAndroidSystemPackagePrefixes = []string{
	"com.android.providers.",
	"com.google.android.providers.",
	"com.android.internal.",
	"com.google.android.modulemetadata",
	"com.google.android.cellbroadcast",
}

var trustedAndroidSystemAPKPathSegments = []string{
	"/system/",
	"/product/",
	"/system_ext/",
	"/vendor/",
	"/apex/",
	"/odm/",
	"/data/app/",
}

var highSignalAPKIndicatorTokens = []string{
	"dex_raw_ip",
	"typosquatted_system_package",
	"discord_webhook",
	"telegram_bot",
	"dynamic_dex",
	"reflection_abuse",
	"c2_url",
	"c2_endpoint",
	"c2_string",
	"suspicious_c2",
}

var highSignalAPKPayloadMarkers = []string{
	"discord.com/api/webhooks",
	"discordapp.com/api/webhooks",
	"api.telegram.org/bot",
	"telegram.org/bot",
	"dexclassloader",
	"inmemorydexclassloader",
	"dynamic_dex",
	"reflection_abuse",
	"ngrok-free.app",
	".ngrok.io",
	".trycloudflare.com",
	"pastebin.com/raw/",
	"c2_server",
	"c2_url",
}

var apkRawIPURLRe = regexp.MustCompile(`(?i)https?://((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?:[:/?#"'\s]|$)`)

func isKnownAndroidSystemPackage(pkg string) bool {
	low := strings.ToLower(strings.TrimSpace(pkg))
	if low == "" {
		return false
	}
	if knownAndroidSystemPackages[low] {
		return true
	}
	for _, pref := range knownAndroidSystemPackagePrefixes {
		if strings.HasPrefix(low, pref) {
			return true
		}
	}
	return false
}

func isTrustedAndroidSystemAPKPath(rawPath string) bool {
	p := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(rawPath, `\`, "/")))
	if p == "" {
		return false
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for _, seg := range trustedAndroidSystemAPKPathSegments {
		if strings.Contains(p, seg) {
			return true
		}
	}
	return false
}

func hasHighSignalAPKMalwareIndicator(e model.Event) bool {
	if strings.EqualFold(e.Extra["typosquatted_system_package"], "true") {
		return true
	}
	if n, err := strconv.Atoi(strings.TrimSpace(e.Extra["dex_raw_ips_count"])); err == nil && n > 0 {
		return true
	}
	indLow := strings.ToLower(e.Extra["suspicious_indicators"])
	for _, tok := range highSignalAPKIndicatorTokens {
		if strings.Contains(indLow, tok) {
			return true
		}
	}
	blob := strings.ToLower(strings.Join([]string{
		e.Extra["extra_json"],
		e.Extra["dex_urls"],
		e.Extra["dex_base64_urls"],
		e.Extra["dex_raw_ip_endpoints"],
		e.Extra["suspicious_indicators"],
		e.CommandLine,
	}, " "))
	for _, marker := range highSignalAPKPayloadMarkers {
		if strings.Contains(blob, marker) {
			return true
		}
	}
	for _, m := range apkRawIPURLRe.FindAllStringSubmatch(blob, 32) {
		if len(m) >= 2 && isExternalIP(m[1]) {
			return true
		}
	}
	return false
}

var knownAndroidConsumerPackages = map[string]bool{
	"com.discord":            true,
	"com.facebook.katana":    true,
	"com.facebook.orca":      true,
	"com.twitter.android":    true,
	"com.whatsapp":           true,
	"com.brave.browser":      true,
	"org.telegram.messenger": true,
	"org.mozilla.firefox":    true,
}

func isBenignAndroidConsumerAPK(e model.Event, pkg string, highSignal bool) bool {
	if highSignal {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(pkg))
	if !knownAndroidConsumerPackages[low] {
		return false
	}
	if n, err := strconv.Atoi(strings.TrimSpace(e.Extra["dex_base64_urls_count"])); err == nil && n > 0 {
		return false
	}
	if strings.Contains(strings.ToLower(e.Extra["suspicious_indicators"]), "accessibility_service") {
		return false
	}
	return true
}

func isBenignAndroidSystemAPK(e model.Event, pkg string, highSignal bool) bool {
	if highSignal {
		return false
	}
	if isKnownAndroidSystemPackage(pkg) && isTrustedAndroidSystemAPKPath(e.FilePath) {
		return true
	}
	return isBenignAndroidConsumerAPK(e, pkg, highSignal)
}

func (r androidAPKMaliciousIndicatorsRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	seen := make(map[string]bool)
	for _, e := range byType(events, evAndroidAPKTriage) {
		highSignal := hasHighSignalAPKMalwareIndicator(e)
		if !strings.EqualFold(e.Extra["suspicious"], "true") && !highSignal {
			continue
		}
		rawPkg := strings.TrimSpace(e.Extra["package_name"])
		if rawPkg == "" {
			rawPkg = strings.TrimSpace(e.ProcessName)
		}
		if isBenignAndroidSystemAPK(e, rawPkg, highSignal) {
			continue
		}
		pkg := orDash(rawPkg)
		key := e.Host + "|" + strings.ToLower(pkg) + "|" + strings.ToLower(e.FilePath)
		if seen[key] {
			continue
		}
		seen[key] = true
		sev := model.SeverityHigh
		if strings.EqualFold(e.Extra["typosquatted_system_package"], "true") ||
			(strings.EqualFold(e.Extra["has_accessibility_service"], "true") && strings.EqualFold(e.Extra["has_overlay_capability"], "true")) {
			sev = model.SeverityCritical
		}
		out = append(out, newFinding(
			e.CaseID, r.ID(),
			fmt.Sprintf("Suspicious Android APK static indicators in %s", pkg),
			sev, model.ConfidenceHigh,
			fmt.Sprintf("Static APK triage of %s (%s) flagged indicators [%s] (dangerous_perms=%s, typosquatted=%s, dex_raw_ips=%s, dex_b64_urls=%s).",
				pkg, orDash(e.FilePath), orDash(e.Extra["suspicious_indicators"]),
				orDash(e.Extra["dangerous_permissions_count"]), orDash(e.Extra["typosquatted_system_package"]),
				orDash(e.Extra["dex_raw_ips_count"]), orDash(e.Extra["dex_base64_urls_count"])),
			[]string{"T1417.002", "T1036.005"},
			[]model.Event{e},
		))
	}
	return out
}

// 11. PCAP raw-IP HTTP POST C2 beaconing / plaintext key exchange.
type pcapHTTPRawIPC2BeaconRule struct{}

func (pcapHTTPRawIPC2BeaconRule) ID() string { return "pcap-http-rawip-c2-beacon" }
func (pcapHTTPRawIPC2BeaconRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}}
}

func (r pcapHTTPRawIPC2BeaconRule) Evaluate(events []model.Event) []model.Finding {
	type endpointGroup struct {
		events          []model.Event
		keyExchange     bool
		uniqueURIs      map[string]bool
		staticAssetURIs map[string]bool
		postCount       int
		destIP          string
	}
	groups := make(map[string]*endpointGroup)
	hostGroups := make(map[string]*endpointGroup)
	for _, e := range byType(events, model.EventWebRequest) {
		if e.ArtifactType != model.ArtifactNetworkCapture {
			continue
		}
		method := strings.ToUpper(strings.TrimSpace(e.Extra["http_method"]))
		if method == "" {
			method = strings.ToUpper(strings.TrimSpace(e.Extra["method"]))
		}
		host := stripPort(strings.TrimSpace(e.Extra["http_host"]))
		if host == "" {
			host = stripPort(strings.TrimSpace(e.NetworkDest))
		}
		uri := strings.TrimSpace(e.Extra["http_uri"])
		if uri == "" {
			uri = strings.TrimSpace(e.Extra["uri"])
		}
		isBareIP := net.ParseIP(host) != nil
		nonStdPort := e.NetworkDestPort != 0 && e.NetworkDestPort != 80 && e.NetworkDestPort != 443
		if (isBareIP || nonStdPort) && !isLoopbackIP(e.NetworkDest) {
			hk := fmt.Sprintf("%s:%d", orDash(e.NetworkDest), e.NetworkDestPort)
			hg := hostGroups[hk]
			if hg == nil {
				hg = &endpointGroup{
					uniqueURIs:      make(map[string]bool),
					staticAssetURIs: make(map[string]bool),
					destIP:          stripPort(e.NetworkDest),
				}
				hostGroups[hk] = hg
			}
			hg.events = append(hg.events, e)
			if uri != "" {
				hg.uniqueURIs[uri] = true
				if isWebStaticAssetURI(uri) {
					hg.staticAssetURIs[uri] = true
				}
			}
			if method == "POST" {
				hg.postCount++
			}
		}
		if method != "POST" || !isExternalIP(host) {
			continue
		}
		key := host + "|" + uri
		g := groups[key]
		if g == nil {
			g = &endpointGroup{uniqueURIs: make(map[string]bool)}
			groups[key] = g
		}
		g.events = append(g.events, e)
		bodyLow := strings.ToLower(e.Extra["http_post_body"] + " " + e.CommandLine)
		if strings.Contains(bodyLow, "init_key") || strings.Contains(bodyLow, "aes_key") || strings.Contains(bodyLow, "session_key") {
			g.keyExchange = true
		}
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	alertedHosts := make(map[string]bool)
	for _, k := range keys {
		g := groups[k]
		if !g.keyExchange && len(g.events) < 5 {
			continue
		}
		sev := model.SeverityHigh
		if g.keyExchange && len(g.events) >= 3 {
			sev = model.SeverityCritical
		}
		sample := g.events
		if len(sample) > 20 {
			sample = sample[:20]
		}
		alertedHosts[fmt.Sprintf("%s:%d", orDash(g.events[0].NetworkDest), g.events[0].NetworkDestPort)] = true
		out = append(out, newFinding(
			g.events[0].CaseID, r.ID(),
			fmt.Sprintf("Raw-IP HTTP POST C2 beaconing to %s (%d requests)", strings.ReplaceAll(k, "|", ""), len(g.events)),
			sev, model.ConfidenceHigh,
			fmt.Sprintf("Network capture recorded %d HTTP POST requests to external raw IP endpoint %s (key_exchange=%t), matching mobile/host C2 API beaconing.",
				len(g.events), strings.ReplaceAll(k, "|", ""), g.keyExchange),
			[]string{"T1071.001", "T1573"},
			sample,
		))
	}

	hKeys := make([]string, 0, len(hostGroups))
	for hk := range hostGroups {
		hKeys = append(hKeys, hk)
	}
	sort.Strings(hKeys)
	for _, hk := range hKeys {
		if alertedHosts[hk] {
			continue
		}
		hg := hostGroups[hk]
		if len(hg.events) < 10 || len(hg.uniqueURIs) < 5 || hg.postCount < 2 {
			continue
		}
		// Internal/private web apps on dev/app ports (e.g. :3000, :8080) serve
		// static frontend assets (.css/.js/.png/.svg/.ico/.woff2) with mostly
		// GET traffic. Suppress routine internal web-app browsing to avoid FPs
		// while preserving detection on external raw-IP beacons and non-asset C2.
		if !isExternalIP(hg.destIP) && len(hg.staticAssetURIs) >= 2 && hg.postCount*2 < len(hg.events) {
			continue
		}
		sample := hg.events
		if len(sample) > 20 {
			sample = sample[:20]
		}
		out = append(out, newFinding(
			hg.events[0].CaseID, r.ID(),
			fmt.Sprintf("Rotating-URI HTTP C2 beaconing to %s (%d requests across %d URIs)", hk, len(hg.events), len(hg.uniqueURIs)),
			model.SeverityHigh, model.ConfidenceHigh,
			fmt.Sprintf("Network capture recorded %d HTTP requests (%d POST) across %d distinct rotating URIs to %s, matching malleable HTTP C2 beaconing.",
				len(hg.events), hg.postCount, len(hg.uniqueURIs), hk),
			[]string{"T1071.001", "T1573"},
			sample,
		))
	}
	return out
}

func stripPort(hostport string) string {
	s := strings.TrimSpace(hostport)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.Trim(s, "[]")
}

func isExternalIP(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return false
	}
	return true
}

func isWebStaticAssetURI(uri string) bool {
	u := strings.ToLower(strings.TrimSpace(uri))
	if q := strings.IndexByte(u, '?'); q >= 0 {
		u = u[:q]
	}
	for _, ext := range []string{".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp"} {
		if strings.HasSuffix(u, ext) {
			return true
		}
	}
	return strings.HasPrefix(u, "/static/") || strings.HasPrefix(u, "/assets/") || strings.HasPrefix(u, "/images/") || strings.HasPrefix(u, "/fonts/")
}
