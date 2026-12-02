package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

func mobileFOR585Rules() []Rule {
	return []Rule{
		mobileIOSShutdownLogSpywareAnomaly{},
		mobileIOSHiddenProcessDataExfil{},
		mobileAndroidStalkerwareOrAccessibilityAbuse{},
		mobileADBBackupOrUnauthorizedDebugging{},
		mobileSmishingOrSpywareDeliveryLink{},
		mobileEvidenceDestructionOrEphemeralChat{},
		mobileAndroidSideloadedAPKDownload{},
	}
}

// ---------- 1. iOS shutdown.log Spyware Persistence Anomaly (MVT / FOR585.4) ----------

type mobileIOSShutdownLogSpywareAnomaly struct{}

func (mobileIOSShutdownLogSpywareAnomaly) ID() string {
	return "mobile-ios-shutdown-log-spyware-anomaly"
}

func (mobileIOSShutdownLogSpywareAnomaly) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventMobileSystemLifecycle}}
}

var (
	iosShutdownSuspPathRe = regexp.MustCompile(`(?i)^(?:/private/var/db/|/private/var/tmp/|/private/var/root/|/tmp/|/var/tmp/|/private/var/mobile/Library/Caches/)`)
	iosShutdownBenignRe   = regexp.MustCompile(`(?i)^(?:/usr/libexec/|/System/Library/|/usr/sbin/|/sbin/|/private/var/containers/Bundle/Application/)`)
)

func (r mobileIOSShutdownLogSpywareAnomaly) Evaluate(events []model.Event) []model.Finding {
	byHost := map[string][]model.Event{}
	for _, e := range byType(events, model.EventMobileSystemLifecycle) {
		if e.Extra["record_kind"] != "ios_shutdown_client" {
			continue
		}
		cp := firstNonEmptyStr(e.Extra["client_path"], e.ProcessPath, e.FilePath)
		if cp == "" || iosShutdownBenignRe.MatchString(cp) {
			continue
		}
		if !iosShutdownSuspPathRe.MatchString(cp) {
			continue
		}
		h := strings.ToUpper(strings.TrimSpace(e.Host))
		if h == "" {
			h = "IOS_DEVICE"
		}
		byHost[h] = append(byHost[h], e)
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Finding
	for _, h := range hosts {
		evs := byHost[h]
		title := fmt.Sprintf("Anomalous iOS shutdown.log process path (spyware persistence indicator) on %s", h)
		desc := fmt.Sprintf(
			"Detected %d lingering process(es) in iOS shutdown.log executing from non-standard staging paths (/private/var/db, /private/var/tmp, /tmp) on %s (%s). Persistent processes surviving SIGTERM from staging paths are a primary Pegasus/Reign iOS spyware indicator.",
			len(evs), h, formatEventsSpan(evs),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh,
			desc, []string{"T1628", "T1406"}, evs))
	}
	return out
}

// ---------- 2. iOS DataUsage / NetUsage Covert Process Data Exfiltration ----------

type mobileIOSHiddenProcessDataExfil struct{}

func (mobileIOSHiddenProcessDataExfil) ID() string { return "mobile-ios-hidden-process-data-exfil" }

func (mobileIOSHiddenProcessDataExfil) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventMobileNetworkUsage}}
}

var iosLegitDataProcRe = regexp.MustCompile(`(?i)^(?:com\.apple\.|nsurlsessiond|cloudd|apsd|mDNSResponder|identityservicesd|imagent|MobileMail|MobileSafari|WhatsApp|Telegram|Signal|Instagram|YouTube|Spotify|Zoom|Teams)`)

func (r mobileIOSHiddenProcessDataExfil) Evaluate(events []model.Event) []model.Finding {
	byHost := map[string][]model.Event{}
	reasonsByHost := map[string]map[string]bool{}
	critHost := map[string]bool{}

	for _, e := range byType(events, model.EventMobileNetworkUsage) {
		proc := firstNonEmptyStr(e.Extra["proc_name"], e.ProcessName)
		bundle := strings.TrimSpace(e.Extra["package_name"])
		totalOut, _ := strconv.ParseInt(e.Extra["total_out"], 10, 64)
		wwanOut, _ := strconv.ParseInt(e.Extra["wwan_out"], 10, 64)

		if totalOut < 10<<20 { // >= 10 MiB outbound
			continue
		}
		if (bundle != "" && iosLegitDataProcRe.MatchString(bundle)) || (proc != "" && iosLegitDataProcRe.MatchString(proc)) {
			continue
		}
		h := strings.ToUpper(strings.TrimSpace(e.Host))
		if h == "" {
			h = "IOS_DEVICE"
		}
		byHost[h] = append(byHost[h], e)
		if reasonsByHost[h] == nil {
			reasonsByHost[h] = map[string]bool{}
		}
		if bundle == "" {
			reasonsByHost[h][fmt.Sprintf("unbundled process %q transmitted %d MiB outbound (%d MiB WWAN)", proc, totalOut>>20, wwanOut>>20)] = true
		} else {
			reasonsByHost[h][fmt.Sprintf("process %q (bundle %q) transmitted %d MiB outbound (%d MiB WWAN)", proc, bundle, totalOut>>20, wwanOut>>20)] = true
		}
		if bundle == "" && totalOut >= 20<<20 {
			critHost[h] = true
		}
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Finding
	for _, h := range hosts {
		evs := byHost[h]
		sev := model.SeverityHigh
		if critHost[h] {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("Anomalous iOS process high outbound data usage (covert exfiltration) on %s", h)
		desc := fmt.Sprintf(
			"Detected %d DataUsage/NetUsage record(s) from non-standard or unbundled iOS process(es) on %s (%s): %s.",
			len(evs), h, formatEventsSpan(evs), strings.Join(sortedKeys(reasonsByHost[h]), "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1646", "T1041"}, evs))
	}
	return out
}

// ---------- 3. Android Stalkerware / Sideloaded Accessibility & Spyware Permissions ----------

type mobileAndroidStalkerwareOrAccessibilityAbuse struct{}

func (mobileAndroidStalkerwareOrAccessibilityAbuse) ID() string {
	return "mobile-android-stalkerware-or-accessibility-abuse"
}

func (mobileAndroidStalkerwareOrAccessibilityAbuse) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventMobilePackage}}
}

var knownStalkerwarePkgRe = regexp.MustCompile(`(?i)(?:mspy|flexispy|cerberus|cocospy|spyic|hoverwatch|thetruthspy|kidsguard|mobistealth|stealth\.monitor|android\.system\.update\.service)`)

func (r mobileAndroidStalkerwareOrAccessibilityAbuse) Evaluate(events []model.Event) []model.Finding {
	byHost := map[string][]model.Event{}
	reasonsByHost := map[string]map[string]bool{}
	critHost := map[string]bool{}

	for _, e := range byType(events, model.EventMobilePackage) {
		pkg := strings.TrimSpace(e.Extra["package_name"])
		if pkg == "" {
			continue
		}
		sideloaded := strings.EqualFold(e.Extra["sideloaded"], "true")
		perms := e.Extra["granted_high_risk"]
		permCount := 0
		if perms != "" {
			permCount = len(strings.Split(perms, ","))
		}
		hasAccOrAdmin := strings.Contains(perms, "BIND_ACCESSIBILITY_SERVICE") || strings.Contains(perms, "BIND_DEVICE_ADMIN")

		var hit string
		isCrit := false
		if knownStalkerwarePkgRe.MatchString(pkg) {
			hit = fmt.Sprintf("known stalkerware/spyware package name %q", pkg)
			isCrit = true
		} else if sideloaded && (hasAccOrAdmin || permCount >= 3) {
			hit = fmt.Sprintf("sideloaded APK %q granted %d high-risk surveillance permissions (%s)", pkg, permCount, perms)
			if hasAccOrAdmin && permCount >= 2 {
				isCrit = true
			}
		}
		if hit == "" {
			continue
		}
		h := strings.ToUpper(strings.TrimSpace(e.Host))
		if h == "" {
			h = "ANDROID_DEVICE"
		}
		byHost[h] = append(byHost[h], e)
		if reasonsByHost[h] == nil {
			reasonsByHost[h] = map[string]bool{}
		}
		reasonsByHost[h][hit] = true
		if isCrit {
			critHost[h] = true
		}
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Finding
	for _, h := range hosts {
		evs := byHost[h]
		sev := model.SeverityHigh
		if critHost[h] {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("Android stalkerware or sideloaded surveillance APK permissions on %s", h)
		desc := fmt.Sprintf(
			"Detected %d suspicious Android package record(s) on %s (%s): %s.",
			len(evs), h, formatEventsSpan(evs), strings.Join(sortedKeys(reasonsByHost[h]), "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1429", "T1417", "T1626"}, evs))
	}
	return out
}

// ---------- 4. Android Unencrypted ADB Backup or Unauthorized ADB Host Keys ----------

type mobileADBBackupOrUnauthorizedDebugging struct{}

func (mobileADBBackupOrUnauthorizedDebugging) ID() string {
	return "mobile-adb-backup-or-unauthorized-debugging"
}

func (mobileADBBackupOrUnauthorizedDebugging) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventMobileSystemLifecycle}}
}

func (r mobileADBBackupOrUnauthorizedDebugging) Evaluate(events []model.Event) []model.Finding {
	byHost := map[string][]model.Event{}
	reasonsByHost := map[string]map[string]bool{}

	for _, e := range byType(events, model.EventMobileSystemLifecycle) {
		rk := e.Extra["record_kind"]
		var hit string
		switch rk {
		case "adb_backup_header":
			if strings.EqualFold(e.Extra["encrypted"], "false") {
				hit = "unencrypted Android ADB backup (.ab) image present"
			}
		case "adb_authorized_key":
			hit = fmt.Sprintf("authorized ADB RSA debugging host key (%s)", orDash(e.Extra["adb_host"]))
		}
		if hit == "" {
			continue
		}
		h := strings.ToUpper(strings.TrimSpace(e.Host))
		if h == "" {
			h = "ANDROID_DEVICE"
		}
		byHost[h] = append(byHost[h], e)
		if reasonsByHost[h] == nil {
			reasonsByHost[h] = map[string]bool{}
		}
		reasonsByHost[h][hit] = true
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Finding
	for _, h := range hosts {
		evs := byHost[h]
		title := fmt.Sprintf("Android ADB debugging authorization or unencrypted backup on %s", h)
		desc := fmt.Sprintf(
			"Detected %d ADB exposure artifact(s) on %s (%s): %s. Authorized ADB host keys and unencrypted ADB backups allow covert APK sideloading and full app-data extraction.",
			len(evs), h, formatEventsSpan(evs), strings.Join(sortedKeys(reasonsByHost[h]), "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceHigh,
			desc, []string{"T1533", "T1630"}, evs))
	}
	return out
}

// ---------- 5. Mobile Smishing / Spyware Delivery Link (SMS, iMessage, WhatsApp, Telegram) ----------

type mobileSmishingOrSpywareDeliveryLink struct{}

func (mobileSmishingOrSpywareDeliveryLink) ID() string {
	return "mobile-smishing-or-spyware-delivery-link"
}

func (mobileSmishingOrSpywareDeliveryLink) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventMobileMessage}}
}

var mobileSuspLinkRe = regexp.MustCompile(`(?i)(?:\.(?:apk|mobileconfig|ipa|exe|zip)\b|trycloudflare\.com|ngrok\.(?:io|app)|lhr\.life|serveo\.net|https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/)`)

func (r mobileSmishingOrSpywareDeliveryLink) Evaluate(events []model.Event) []model.Finding {
	byApp := map[string][]model.Event{}
	for _, e := range byType(events, model.EventMobileMessage) {
		u := strings.TrimSpace(e.Extra["url"])
		body := strings.TrimSpace(e.Extra["body"])
		if !mobileSuspLinkRe.MatchString(u) && !mobileSuspLinkRe.MatchString(body) {
			continue
		}
		app := firstNonEmptyStr(e.Extra["app"], "mobile_messaging")
		k := strings.ToUpper(strings.TrimSpace(e.Host)) + "|" + app
		byApp[k] = append(byApp[k], e)
	}

	keys := make([]string, 0, len(byApp))
	for k := range byApp {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		evs := byApp[k]
		app := firstNonEmptyStr(evs[0].Extra["app"], "mobile_messaging")
		title := fmt.Sprintf("Smishing or mobile payload delivery link in %s", app)
		desc := fmt.Sprintf(
			"Detected %d %s message(s) carrying suspicious APK/mobileconfig, tunneling, or bare-IP delivery links (%s).",
			len(evs), app, formatEventsSpan(evs),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1660", "T1566.002"}, evs))
	}
	return out
}

// ---------- 6. Mobile Evidence Destruction: Bulk Revoked Messages or Ephemeral Timers (FOR585.4 §4.5) ----------

type mobileEvidenceDestructionOrEphemeralChat struct{}

func (mobileEvidenceDestructionOrEphemeralChat) ID() string {
	return "mobile-evidence-destruction-or-ephemeral-chat"
}

func (mobileEvidenceDestructionOrEphemeralChat) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventMobileMessage}}
}

func (r mobileEvidenceDestructionOrEphemeralChat) Evaluate(events []model.Event) []model.Finding {
	revokedByApp := map[string][]model.Event{}
	ephemeralByApp := map[string][]model.Event{}

	for _, e := range byType(events, model.EventMobileMessage) {
		app := firstNonEmptyStr(e.Extra["app"], "mobile_chat")
		k := strings.ToUpper(strings.TrimSpace(e.Host)) + "|" + app
		if strings.EqualFold(e.Extra["revoked"], "true") {
			revokedByApp[k] = append(revokedByApp[k], e)
		}
		if strings.EqualFold(e.Extra["ephemeral"], "true") {
			ephemeralByApp[k] = append(ephemeralByApp[k], e)
		}
	}

	allKeys := map[string]bool{}
	for k, evs := range revokedByApp {
		if len(evs) >= 3 {
			allKeys[k] = true
		}
	}
	for k, evs := range ephemeralByApp {
		if len(evs) >= 1 {
			allKeys[k] = true
		}
	}

	keys := sortedKeys(allKeys)
	var out []model.Finding
	for _, k := range keys {
		var evs []model.Event
		var reasons []string
		if rEvs := revokedByApp[k]; len(rEvs) >= 3 {
			evs = append(evs, rEvs...)
			reasons = append(reasons, fmt.Sprintf("%d revoked/deleted chat message placeholders", len(rEvs)))
		}
		if eEvs := ephemeralByApp[k]; len(eEvs) >= 1 {
			evs = append(evs, eEvs...)
			reasons = append(reasons, fmt.Sprintf("%d ephemeral/disappearing-timer message(s)", len(eEvs)))
		}
		app := firstNonEmptyStr(evs[0].Extra["app"], "mobile_chat")
		title := fmt.Sprintf("Mobile evidence destruction or ephemeral chat activity in %s", app)
		desc := fmt.Sprintf(
			"Detected %s in %s (%s). Revoked chat bursts and disappearing-message timers are key FOR585.4 indicators of deliberate evidence destruction.",
			strings.Join(reasons, " and "), app, formatEventsSpan(evs),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceHigh,
			desc, []string{"T1630.002", "T1070.004"}, dedupEventsByID(evs)))
	}
	return out
}

// ---------- 7. Android Sideloaded APK / Binary Download ----------

type mobileAndroidSideloadedAPKDownload struct{}

func (mobileAndroidSideloadedAPKDownload) ID() string {
	return "mobile-android-sideloaded-apk-download"
}

func (mobileAndroidSideloadedAPKDownload) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventMobileDownload}}
}

var androidDangerousDownloadRe = regexp.MustCompile(`(?i)\.(?:apk|xapk|apks|dex|so|sh)$`)

func (r mobileAndroidSideloadedAPKDownload) Evaluate(events []model.Event) []model.Finding {
	byHost := map[string][]model.Event{}
	for _, e := range byType(events, model.EventMobileDownload) {
		fname := strings.TrimSpace(e.Extra["filename"])
		mime := strings.ToLower(strings.TrimSpace(e.Extra["mime_type"]))
		u := strings.ToLower(strings.TrimSpace(e.Extra["url"]))
		if strings.Contains(u, "play.googleapis.com") || strings.Contains(u, "play.google.com") {
			continue
		}
		if !androidDangerousDownloadRe.MatchString(fname) && !strings.Contains(mime, "vnd.android.package-archive") {
			continue
		}
		h := strings.ToUpper(strings.TrimSpace(e.Host))
		if h == "" {
			h = "ANDROID_DEVICE"
		}
		byHost[h] = append(byHost[h], e)
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Finding
	for _, h := range hosts {
		evs := byHost[h]
		title := fmt.Sprintf("Android sideloaded APK or native payload downloaded outside Play Store on %s", h)
		desc := fmt.Sprintf(
			"Detected %d non-Play-Store APK/native binary download(s) in Android downloads.db on %s (%s).",
			len(evs), h, formatEventsSpan(evs),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1475", "T1105"}, evs))
	}
	return out
}
