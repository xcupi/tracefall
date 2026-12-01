package detect

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"tracefall/internal/model"
)

// Apple Wave 4 (A13b) local event type constants matching the shared
// parser/ingestion contract byte-for-byte so internal/detect remains
// decoupled from parser packages.
const (
	eventIOSBackupEntry        = "ios_backup_entry"
	eventAppleSysdiagnoseEntry = "apple_sysdiagnose_entry"
	eventAppleDMGMetadata      = "apple_dmg_metadata"
)

func appleWave4Rules() []Rule {
	return []Rule{
		appleIPSExploitCrashAnomaly{},
		appleEncryptedDMGStagingContainer{},
		iosBackupSuspiciousProfileOrJailbreak{},
	}
}

// ---------- 1. Apple .ips Exploit Crash Anomaly ----------

type appleIPSExploitCrashAnomaly struct{}

func (appleIPSExploitCrashAnomaly) ID() string { return "apple-ips-exploit-crash-anomaly" }

func (appleIPSExploitCrashAnomaly) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAppleSysdiagnoseEntry}}
}

const appleIPSCrashBurstWindow = 30 * time.Minute

var appleW4PACRe = regexp.MustCompile(`(?i)(?:^|[^a-z])pac(?:[^a-z]|$)`)

func appleW4IPSProcName(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(
		e.Extra["proc_name"],
		e.Extra["app_name"],
		e.ProcessName,
		lastPathToken(e.Extra["proc_path"]),
		lastPathToken(e.ProcessPath),
	))
}

func appleW4HasPACOrCodesigning(e model.Event) (bool, string) {
	fields := []string{e.Extra["exception_subtype"], e.Extra["termination_reason"]}
	for _, raw := range fields {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		upper := strings.ToUpper(s)
		if strings.Contains(upper, "CODESIGNING") || strings.Contains(upper, "CODE SIGNING") {
			return true, "CODESIGNING"
		}
		if appleW4PACRe.MatchString(s) {
			return true, "PAC"
		}
	}
	return false, ""
}

func (r appleIPSExploitCrashAnomaly) Evaluate(events []model.Event) []model.Finding {
	type crashKey struct {
		caseID string
		host   string
		proc   string
	}
	buckets := map[crashKey][]model.Event{}
	for _, e := range byType(events, eventAppleSysdiagnoseEntry) {
		if !strings.EqualFold(strings.TrimSpace(e.Extra["record_kind"]), "ips_crash") {
			continue
		}
		if !isAppleWave1True(e.Extra["is_memory_corruption"]) || !isAppleWave1True(e.Extra["is_high_risk_target"]) {
			continue
		}
		proc := appleW4IPSProcName(e)
		if proc == "" {
			proc = "unknown"
		}
		k := crashKey{
			caseID: e.CaseID,
			host:   strings.ToLower(strings.TrimSpace(e.Host)),
			proc:   strings.ToLower(proc),
		}
		buckets[k] = append(buckets[k], e)
	}

	if len(buckets) == 0 {
		return nil
	}

	keys := make([]crashKey, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.proc < b.proc
	})

	emitCluster := func(cluster []model.Event, dated bool) model.Finding {
		first := cluster[0]
		last := cluster[len(cluster)-1]
		procDisp := appleW4IPSProcName(first)
		if procDisp == "" {
			procDisp = "unknown"
		}

		sev := model.SeverityHigh
		var escalations []string
		seenEsc := map[string]bool{}
		for _, ev := range cluster {
			if ok, tag := appleW4HasPACOrCodesigning(ev); ok && !seenEsc[tag] {
				seenEsc[tag] = true
				escalations = append(escalations, fmt.Sprintf("%s authentication/signature failure", tag))
			}
		}
		if dated && len(cluster) >= 2 {
			escalations = append(escalations, fmt.Sprintf("%d memory-corruption crashes within 30 minutes", len(cluster)))
		}
		if len(escalations) > 0 {
			sev = model.SeverityCritical
		}

		excType := strings.TrimSpace(first.Extra["exception_type"])
		excSig := strings.TrimSpace(first.Extra["exception_signal"])
		excSub := strings.TrimSpace(first.Extra["exception_subtype"])
		termReason := strings.TrimSpace(first.Extra["termination_reason"])
		osVer := strings.TrimSpace(first.Extra["os_version"])
		incidentID := strings.TrimSpace(first.Extra["incident_id"])
		frames := strings.TrimSpace(first.Extra["faulting_frames"])
		procPath := strings.TrimSpace(firstNonEmptyStr(first.Extra["proc_path"], first.ProcessPath))

		var details []string
		if excType != "" {
			details = append(details, "exception="+clipText(redactApplePreview(excType), 64))
		}
		if excSig != "" {
			details = append(details, "signal="+clipText(redactApplePreview(excSig), 32))
		}
		if excSub != "" {
			details = append(details, "subtype="+clipText(redactApplePreview(excSub), 80))
		}
		if termReason != "" {
			details = append(details, "termination="+clipText(redactApplePreview(termReason), 80))
		}
		if procPath != "" {
			details = append(details, "path="+clipText(redactApplePreview(procPath), 120))
		}
		if osVer != "" {
			details = append(details, "os="+clipText(redactApplePreview(osVer), 48))
		}
		if incidentID != "" {
			details = append(details, "incident_id="+clipText(redactApplePreview(incidentID), 48))
		}
		detailText := ""
		if len(details) > 0 {
			detailText = " (" + strings.Join(details, ", ") + ")"
		}
		frameNote := ""
		if frames != "" {
			frameNote = fmt.Sprintf(" Faulting frames: %q.", clipText(redactApplePreview(frames), 180))
		}
		escNote := ""
		if len(escalations) > 0 {
			escNote = fmt.Sprintf(" Escalated to critical due to: %s.", strings.Join(escalations, "; "))
		}

		title := fmt.Sprintf("Apple .ips high-risk memory-corruption crash: %s", clipText(redactApplePreview(procDisp), 64))
		if len(cluster) > 1 {
			title = fmt.Sprintf("Apple .ips high-risk memory-corruption crash burst: %s (%d crashes)", clipText(redactApplePreview(procDisp), 56), len(cluster))
		}

		desc := fmt.Sprintf(
			"Host %q%s recorded %d Apple .ips memory-corruption crash report(s) for high-risk target process %q%s.%s%s "+
				"Memory-corruption crashes in exposed Apple parsers, messaging, media, or WebKit processes—especially PAC/CODESIGNING failures or repeated crash bursts—are a primary forensic indicator of zero-click or N-day exploit attempts.",
			orUnknown(first.Host),
			formatEventSpan(first, last),
			len(cluster),
			clipText(redactApplePreview(procDisp), 64),
			detailText,
			escNote,
			frameNote,
		)

		return newFinding(
			first.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1203", "T1400"}, capEvents(cluster),
		)
	}

	var out []model.Finding
	for _, k := range keys {
		evs := buckets[k]
		var dated, undated []model.Event
		for _, ev := range evs {
			if ev.Timestamp.IsZero() {
				undated = append(undated, ev)
			} else {
				dated = append(dated, ev)
			}
		}

		if len(dated) > 0 {
			sort.SliceStable(dated, func(i, j int) bool {
				if !dated[i].Timestamp.Equal(dated[j].Timestamp) {
					return dated[i].Timestamp.Before(dated[j].Timestamp)
				}
				return dated[i].ID < dated[j].ID
			})
			cluster := []model.Event{dated[0]}
			for _, ev := range dated[1:] {
				if ev.Timestamp.Sub(cluster[0].Timestamp) <= appleIPSCrashBurstWindow {
					cluster = append(cluster, ev)
				} else {
					out = append(out, emitCluster(cluster, true))
					cluster = []model.Event{ev}
				}
			}
			out = append(out, emitCluster(cluster, true))
		}

		if len(undated) > 0 {
			sort.SliceStable(undated, func(i, j int) bool {
				return undated[i].ID < undated[j].ID
			})
			out = append(out, emitCluster(undated, false))
		}
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. Apple Encrypted DMG Staging Container ----------

type appleEncryptedDMGStagingContainer struct{}

func (appleEncryptedDMGStagingContainer) ID() string { return "apple-encrypted-dmg-staging-container" }

func (appleEncryptedDMGStagingContainer) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAppleDMGMetadata}}
}

func matchAppleW4DMGStagingPath(rawPath string) string {
	norm := strings.ReplaceAll(strings.Trim(strings.TrimSpace(rawPath), `"'`), `\`, "/")
	if norm == "" {
		return ""
	}
	low := strings.ToLower(norm)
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
	// Check for hidden file or hidden directory segment ("/.name"), ignoring "/./" and "/../".
	for _, seg := range strings.Split(norm, "/") {
		if strings.HasPrefix(seg, ".") && len(seg) > 1 && seg != ".." {
			return "/."
		}
	}
	return ""
}

func (r appleEncryptedDMGStagingContainer) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventAppleDMGMetadata) {
		if !isAppleWave1True(e.Extra["is_encrypted"]) {
			continue
		}

		dmgPath := strings.TrimSpace(firstNonEmptyStr(e.FilePath, e.Extra["path"], e.Extra["dmg_path"]))
		stagingMatch := matchAppleW4DMGStagingPath(dmgPath)

		sev := model.SeverityMedium
		escNote := ""
		if stagingMatch != "" {
			sev = model.SeverityHigh
			escNote = fmt.Sprintf(" Escalated to high because the encrypted container resides in staging/temp/hidden location (%s).", stagingMatch)
		}

		dmgFormat := firstNonEmptyStr(e.Extra["dmg_format"], "encrcdsa")
		cipher := strings.TrimSpace(e.Extra["cipher_suite"])
		keyBits := strings.TrimSpace(e.Extra["key_bits"])
		dmgUUID := strings.TrimSpace(e.Extra["dmg_uuid"])
		dataSize := strings.TrimSpace(e.Extra["data_size_bytes"])
		fileSize := strings.TrimSpace(e.Extra["file_size_bytes"])

		var metaParts []string
		metaParts = append(metaParts, "format="+clipText(redactApplePreview(dmgFormat), 32))
		if cipher != "" {
			metaParts = append(metaParts, "cipher="+clipText(redactApplePreview(cipher), 48))
		}
		if keyBits != "" {
			metaParts = append(metaParts, "key_bits="+clipText(redactApplePreview(keyBits), 16))
		}
		if dmgUUID != "" {
			metaParts = append(metaParts, "uuid="+clipText(redactApplePreview(dmgUUID), 48))
		}
		if dataSize != "" {
			metaParts = append(metaParts, "data_bytes="+clipText(dataSize, 24))
		}
		if fileSize != "" {
			metaParts = append(metaParts, "file_bytes="+clipText(fileSize, 24))
		}

		nameDisp := lastPathToken(dmgPath)
		if nameDisp == "" {
			nameDisp = firstNonEmptyStr(dmgUUID, dmgFormat)
		}

		title := fmt.Sprintf("Encrypted Apple DMG container observed: %s", clipText(redactApplePreview(orUnknown(nameDisp)), 64))
		desc := fmt.Sprintf(
			"Host %q%s contains an encrypted Apple DMG container at %q (%s).%s "+
				"Password- or key-encrypted disk images (encrcdsa/cdsaencr) are frequently used on macOS to evade scanning and stage collected data or payloads prior to execution or exfiltration.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			clipText(redactApplePreview(orUnknown(dmgPath)), 180),
			strings.Join(metaParts, ", "),
			escNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1560.001"}, []model.Event{e},
		))
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 3. iOS Backup Suspicious Profile or Jailbreak/Implant ----------

type iosBackupSuspiciousProfileOrJailbreak struct{}

func (iosBackupSuspiciousProfileOrJailbreak) ID() string {
	return "ios-backup-suspicious-profile-or-jailbreak"
}

func (iosBackupSuspiciousProfileOrJailbreak) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventIOSBackupEntry}}
}

var iosBackupJailbreakIndicators = []string{
	"cydia",
	"sileo",
	"mobilesubstrate",
	"frida",
	"checkra1n",
	"unc0ver",
	"palera1n",
	"launchdaemons/",
}

func matchIOSBackupJailbreakPath(relLow string) string {
	for _, needle := range iosBackupJailbreakIndicators {
		if strings.Contains(relLow, needle) {
			return needle
		}
	}
	return ""
}

func isIOSDefaultAppleProfile(relLow string) bool {
	if relLow == "" {
		return false
	}
	base := path.Base(relLow)
	return strings.HasPrefix(base, "com.apple.") || strings.Contains(relLow, "/com.apple.")
}

func (r iosBackupSuspiciousProfileOrJailbreak) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventIOSBackupEntry) {
		if !strings.EqualFold(strings.TrimSpace(e.Extra["record_kind"]), "manifest_file") {
			continue
		}

		category := strings.ToLower(strings.TrimSpace(e.Extra["artifact_category"]))
		relPath := strings.TrimSpace(firstNonEmptyStr(e.Extra["relative_path"], e.FilePath))
		relLow := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
		domain := strings.TrimSpace(e.Extra["domain"])
		fileID := strings.TrimSpace(e.Extra["file_id"])

		jbMatch := matchIOSBackupJailbreakPath(relLow)
		isJailbreak := category == "jailbreak_or_implant" || jbMatch != ""

		isProfile := false
		if !isJailbreak && !isIOSDefaultAppleProfile(relLow) {
			if category == "profile" ||
				strings.HasSuffix(relLow, ".mobileconfig") ||
				strings.Contains(relLow, "configurationprofiles/payload") {
				isProfile = true
			}
		}

		if !isJailbreak && !isProfile {
			continue
		}

		sev := model.SeverityHigh
		kindLabel := "suspicious configuration profile"
		reason := "third-party iOS configuration profile (.mobileconfig or ConfigurationProfiles/Payload)"
		if isJailbreak {
			sev = model.SeverityCritical
			kindLabel = "jailbreak or implant artifact"
			if jbMatch != "" && category == "jailbreak_or_implant" {
				reason = fmt.Sprintf("classified as jailbreak_or_implant and matches path indicator %q", jbMatch)
			} else if jbMatch != "" {
				reason = fmt.Sprintf("matches known jailbreak/implant path indicator %q", jbMatch)
			} else {
				reason = "classified as artifact_category=jailbreak_or_implant"
			}
		}

		var deviceParts []string
		if dn := strings.TrimSpace(e.Extra["device_name"]); dn != "" {
			deviceParts = append(deviceParts, "device="+clipText(redactApplePreview(dn), 48))
		}
		if pt := strings.TrimSpace(e.Extra["product_type"]); pt != "" {
			deviceParts = append(deviceParts, "product="+clipText(redactApplePreview(pt), 32))
		}
		if pv := strings.TrimSpace(e.Extra["product_version"]); pv != "" {
			deviceParts = append(deviceParts, "ios="+clipText(redactApplePreview(pv), 24))
		}
		if domain != "" {
			deviceParts = append(deviceParts, "domain="+clipText(redactApplePreview(domain), 64))
		}
		if fileID != "" {
			deviceParts = append(deviceParts, "file_id="+clipText(redactApplePreview(fileID), 48))
		}
		if enc := strings.TrimSpace(e.Extra["is_encrypted"]); enc != "" {
			deviceParts = append(deviceParts, "encrypted="+enc)
		}
		metaText := ""
		if len(deviceParts) > 0 {
			metaText = " (" + strings.Join(deviceParts, ", ") + ")"
		}

		targetDisp := lastPathToken(relPath)
		if targetDisp == "" {
			targetDisp = firstNonEmptyStr(fileID, domain, "unknown")
		}

		title := fmt.Sprintf("iOS backup %s: %s", kindLabel, clipText(redactApplePreview(targetDisp), 56))
		desc := fmt.Sprintf(
			"Host %q%s iOS backup manifest entry %q%s triggered detection (%s). "+
				"Non-Apple configuration profiles and jailbreak, instrumentation (Frida/MobileSubstrate), or custom LaunchDaemons artifacts inside an iOS logical backup indicate unauthorized device management, surveillance, or persistent compromise.",
			orUnknown(e.Host),
			formatEventSpan(e, e),
			clipText(redactApplePreview(orUnknown(relPath)), 180),
			metaText,
			reason,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1406", "T1176"}, []model.Event{e},
		))
	}

	sortFindingsDeterministic(out)
	return out
}
