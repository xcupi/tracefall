package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

func windowsFOR500FOR508Rules() []Rule {
	return []Rule{
		winVSSShadowDeletionOrGap{},
		winBitLockerRansomwareOrRecoveryAbuse{},
		winSQLiteWALDeletedRecordRecovery{},
		winOneDrivePersonalOrMassExfil{},
		winCollabSuspiciousDownloadOrPhishing{},
		winCollabExternalDataSharing{},
	}
}

// ---------- 1. Windows VSS Shadow Copy Deletion / Recovery Inhibition ----------

type winVSSShadowDeletionOrGap struct{}

func (winVSSShadowDeletionOrGap) ID() string { return "win-vss-shadow-deletion-or-gap" }

func (winVSSShadowDeletionOrGap) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventProcessCreate,
		model.EventPowerShellScript,
		model.EventPowerShellHistoryCommand,
		model.EventPowerShellTranscript,
	}}
}

var (
	vssAdminDeleteRe       = regexp.MustCompile(`(?i)\bvssadmin(?:\.exe)?\b[^\r\n]*\b(?:delete\s+shadows|resize\s+shadowstorage\b[^\r\n]*/maxsize\s*=\s*(?:401mb|300mb|1%))\b`)
	wmicShadowDeleteRe     = regexp.MustCompile(`(?i)\bwmic(?:\.exe)?\b[^\r\n]*\bshadowcopy\b[^\r\n]*\bdelete\b`)
	wbadminDeleteRe        = regexp.MustCompile(`(?i)\bwbadmin(?:\.exe)?\b[^\r\n]*\bdelete\s+(?:catalog|systemstatebackup|backup)\b`)
	for508PSShadowDeleteRe = regexp.MustCompile(`(?i)\bWin32_ShadowCopy\b[^\r\n]*(?:\.Delete\s*\(|Remove-CimInstance|Remove-WmiObject)`)
	bcdRecoveryDisRe       = regexp.MustCompile(`(?i)\bbcdedit(?:\.exe)?\b[^\r\n]*/set\b[^\r\n]*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)\b`)
)

func matchVSSInhibition(text string) (reasons []string, critical bool) {
	if vssAdminDeleteRe.MatchString(text) {
		reasons = append(reasons, "vssadmin shadow copy deletion or shadowstorage truncation")
		critical = true
	}
	if wmicShadowDeleteRe.MatchString(text) {
		reasons = append(reasons, "wmic shadowcopy deletion")
		critical = true
	}
	if wbadminDeleteRe.MatchString(text) {
		reasons = append(reasons, "wbadmin backup/catalog deletion")
		critical = true
	}
	if for508PSShadowDeleteRe.MatchString(text) {
		reasons = append(reasons, "PowerShell/WMI Win32_ShadowCopy deletion")
		critical = true
	}
	if bcdRecoveryDisRe.MatchString(text) {
		reasons = append(reasons, "bcdedit recovery disabled or boot failure policy suppressed")
		critical = true
	}
	return reasons, critical
}

func (r winVSSShadowDeletionOrGap) Evaluate(events []model.Event) []model.Finding {
	type hit struct {
		ev       model.Event
		reasons  []string
		critical bool
	}
	byHost := map[string][]hit{}
	for _, e := range events {
		switch e.EventType {
		case model.EventProcessCreate, model.EventPowerShellScript, model.EventPowerShellHistoryCommand, model.EventPowerShellTranscript:
		default:
			continue
		}
		text := strings.TrimSpace(strings.Join([]string{e.CommandLine, e.Extra["script_block"], e.Extra["command"]}, " "))
		if text == "" {
			continue
		}
		reasons, crit := matchVSSInhibition(text)
		if len(reasons) == 0 {
			continue
		}
		h := strings.ToUpper(strings.TrimSpace(e.Host))
		if h == "" {
			h = "UNKNOWN"
		}
		byHost[h] = append(byHost[h], hit{ev: e, reasons: reasons, critical: crit})
	}

	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var out []model.Finding
	for _, h := range hosts {
		hits := byHost[h]
		reasonSet := map[string]bool{}
		var evs []model.Event
		crit := false
		for _, item := range hits {
			evs = append(evs, item.ev)
			if item.critical {
				crit = true
			}
			for _, rs := range item.reasons {
				reasonSet[rs] = true
			}
		}
		reasons := sortedKeys(reasonSet)
		sev := model.SeverityHigh
		if crit {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("Windows Volume Shadow Copy deletion or recovery inhibition on %s", h)
		desc := fmt.Sprintf(
			"Detected %d recovery-inhibition event(s) on %s (%s): %s. Deleting VSS snapshots or disabling Windows recovery is a primary ransomware precursor.",
			len(evs), h, formatEventsSpan(evs), strings.Join(reasons, "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1490"}, evs))
	}
	return out
}

// ---------- 2. Windows BitLocker Ransomware Abuse or Recovery Key Tampering ----------

type winBitLockerRansomwareOrRecoveryAbuse struct{}

func (winBitLockerRansomwareOrRecoveryAbuse) ID() string {
	return "win-bitlocker-ransomware-or-recovery-abuse"
}

func (winBitLockerRansomwareOrRecoveryAbuse) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventProcessCreate,
		model.EventPowerShellScript,
		model.EventPowerShellHistoryCommand,
		model.EventPowerShellTranscript,
	}}
}

var (
	bdeEncryptRe       = regexp.MustCompile(`(?i)\b(?:manage-bde(?:\.exe)?\b[^\r\n]*\s-on\b|\bEnable-BitLocker\b)`)
	bdeRecoveryGetRe   = regexp.MustCompile(`(?i)(?:\bmanage-bde(?:\.exe)?\b[^\r\n]*-protectors\b[^\r\n]*-get\b|\bGet-BitLockerVolume\b[^\r\n]*KeyProtector)`)
	bdeDisableProtRe   = regexp.MustCompile(`(?i)(?:\bmanage-bde(?:\.exe)?\b[^\r\n]*-protectors\b[^\r\n]*-(?:disable|delete)\b|\bSuspend-BitLocker\b|\bDisable-BitLocker\b)`)
	bdeAddRecoverPwdRe = regexp.MustCompile(`(?i)(?:\bmanage-bde(?:\.exe)?\b[^\r\n]*-protectors\b[^\r\n]*-add\b[^\r\n]*-(?:rp|recoverypassword|pw)\b|\bAdd-BitLockerKeyProtector\b[^\r\n]*-RecoveryPasswordProtector)`)
)

func matchBitLockerAbuse(text string) (reasons []string, critical bool) {
	if bdeEncryptRe.MatchString(text) && (strings.Contains(strings.ToLower(text), "-rp") || strings.Contains(strings.ToLower(text), "-recoverypassword") || strings.Contains(strings.ToLower(text), "-usedspaceonly") || strings.Contains(strings.ToLower(text), "-skiphardwaretest") || strings.Contains(strings.ToLower(text), "-encryptionmethod")) {
		reasons = append(reasons, "forced BitLocker volume encryption command (potential BitLocker ransomware)")
		critical = true
	}
	if bdeAddRecoverPwdRe.MatchString(text) {
		reasons = append(reasons, "BitLocker recovery password/key protector added programmatically")
		critical = true
	}
	if bdeRecoveryGetRe.MatchString(text) {
		reasons = append(reasons, "BitLocker recovery key protector harvested")
	}
	if bdeDisableProtRe.MatchString(text) {
		reasons = append(reasons, "BitLocker key protectors disabled/suspended (ClearKey exposure)")
	}
	return reasons, critical
}

func (r winBitLockerRansomwareOrRecoveryAbuse) Evaluate(events []model.Event) []model.Finding {
	byHost := map[string][]model.Event{}
	hostReasons := map[string]map[string]bool{}
	hostCrit := map[string]bool{}
	for _, e := range events {
		switch e.EventType {
		case model.EventProcessCreate, model.EventPowerShellScript, model.EventPowerShellHistoryCommand, model.EventPowerShellTranscript:
		default:
			continue
		}
		text := strings.TrimSpace(strings.Join([]string{e.CommandLine, e.Extra["script_block"], e.Extra["command"]}, " "))
		if text == "" {
			continue
		}
		reasons, crit := matchBitLockerAbuse(text)
		if len(reasons) == 0 {
			continue
		}
		h := strings.ToUpper(strings.TrimSpace(e.Host))
		if h == "" {
			h = "UNKNOWN"
		}
		byHost[h] = append(byHost[h], e)
		if hostReasons[h] == nil {
			hostReasons[h] = map[string]bool{}
		}
		for _, rs := range reasons {
			hostReasons[h][rs] = true
		}
		if crit {
			hostCrit[h] = true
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
		if hostCrit[h] {
			sev = model.SeverityCritical
		}
		reasons := sortedKeys(hostReasons[h])
		title := fmt.Sprintf("BitLocker encryption abuse or recovery protector tampering on %s", h)
		desc := fmt.Sprintf(
			"Detected %d BitLocker abuse/tampering event(s) on %s (%s): %s. Native BitLocker encryption abuse and protector harvesting are used by ransomware operators and credential-access actors.",
			len(evs), h, formatEventsSpan(evs), strings.Join(reasons, "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1486", "T1562.001"}, evs))
	}
	return out
}

// ---------- 3. SQLite WAL Historical / Deleted Record Forensic Recovery ----------

type winSQLiteWALDeletedRecordRecovery struct{}

func (winSQLiteWALDeletedRecordRecovery) ID() string {
	return "win-sqlite-wal-deleted-record-recovery"
}

func (winSQLiteWALDeletedRecordRecovery) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventSQLiteWALCarved}}
}

var (
	walSuspiciousRe = regexp.MustCompile(`(?i)(?:trycloudflare\.com|ngrok\.(?:io|app)|lhr\.life|serveo\.net|pastebin\.com|mega\.nz|anonfiles|rclone|mimikatz|procdump|lsass|ntds\.dit|c:\\users\\public\\|c:\\programdata\\[^\s]+(?:\.exe|\.ps1|\.bat|\.zip|\.7z)|https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/|\.(?:ps1|exe|msi|iso|lnk|hta|7z|rar|kdbx|sql)\b)`)
)

func (r winSQLiteWALDeletedRecordRecovery) Evaluate(events []model.Event) []model.Finding {
	byDB := map[string][]model.Event{}
	for _, e := range byType(events, model.EventSQLiteWALCarved) {
		historical := strings.EqualFold(e.Extra["wal_historical"], "true")
		region := strings.ToLower(e.Extra["wal_region"])
		if !historical && region != "wal_freeblock" && region != "btree_freeblock" {
			continue
		}
		text := firstNonEmptyStr(e.Extra["extracted_text"], e.CommandLine)
		if !walSuspiciousRe.MatchString(text) {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(e.Host)) + "|" + firstNonEmptyStr(e.Extra["parent_database"], e.FilePath)
		byDB[key] = append(byDB[key], e)
	}

	keys := make([]string, 0, len(byDB))
	for k := range byDB {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		evs := byDB[k]
		dbName := firstNonEmptyStr(evs[0].Extra["parent_database"], evs[0].FilePath)
		title := fmt.Sprintf("High-signal deleted/historical records carved from SQLite WAL (%s)", dbName)
		desc := fmt.Sprintf(
			"Recovered %d suspicious historical or freeblock record(s) from %s (%s). Historical salt-mismatched WAL frames and B-tree freeblocks often retain attacker URLs, downloads, or staging paths after browser/app history deletion.",
			len(evs), dbName, formatEventsSpan(evs),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceHigh,
			desc, []string{"T1070.004"}, evs))
	}
	return out
}

// ---------- 4. OneDrive Personal Account or Bulk/Sensitive Cloud Sync Exfiltration ----------

type winOneDrivePersonalOrMassExfil struct{}

func (winOneDrivePersonalOrMassExfil) ID() string {
	return "win-onedrive-personal-or-mass-exfil"
}

func (winOneDrivePersonalOrMassExfil) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventCloudSyncConfig,
		model.EventCloudSyncActivity,
	}}
}

var sensitiveExfilFileRe = regexp.MustCompile(`(?i)(?:\.(?:7z|zip|rar|tar|gz|sql|bak|kdbx|pst|ost|dit|dmp|vmdk|vhdx)$|(?:payroll|finance|customer|dump|backup|secret|confidential|ntds|sam|credentials))`)

func (r winOneDrivePersonalOrMassExfil) Evaluate(events []model.Event) []model.Finding {
	type group struct {
		evs       []model.Event
		reasons   map[string]bool
		sensitive int
		personal  bool
		bulk      bool
	}
	groups := map[string]*group{}
	getGroup := func(e model.Event) *group {
		k := strings.ToUpper(strings.TrimSpace(e.Host)) + "|" + strings.ToLower(strings.TrimSpace(e.User))
		g := groups[k]
		if g == nil {
			g = &group{reasons: map[string]bool{}}
			groups[k] = g
		}
		return g
	}

	syncedCounts := map[string][]model.Event{}
	for _, e := range events {
		if e.EventType != model.EventCloudSyncConfig && e.EventType != model.EventCloudSyncActivity {
			continue
		}
		acct := strings.ToLower(e.Extra["account_type"])
		fname := firstNonEmptyStr(e.Extra["filename"], e.FilePath)
		shared := strings.EqualFold(e.Extra["shared_item"], "true")

		if acct == "personal" {
			g := getGroup(e)
			g.evs = append(g.evs, e)
			g.personal = true
			g.reasons["Personal OneDrive account configured/active on endpoint"] = true
		}
		if upStr := e.Extra["bytes_uploaded"]; upStr != "" {
			if upBytes, err := strconv.ParseInt(upStr, 10, 64); err == nil && upBytes >= 50<<20 {
				g := getGroup(e)
				g.evs = append(g.evs, e)
				g.bulk = true
				g.reasons[fmt.Sprintf("high OneDrive upload volume (%d MiB)", upBytes>>20)] = true
			}
		}
		if e.EventType == model.EventCloudSyncActivity {
			k := strings.ToUpper(strings.TrimSpace(e.Host)) + "|" + strings.ToLower(strings.TrimSpace(e.User))
			syncedCounts[k] = append(syncedCounts[k], e)
			if fname != "" && sensitiveExfilFileRe.MatchString(fname) && (acct == "personal" || shared || strings.HasSuffix(strings.ToLower(fname), ".7z") || strings.HasSuffix(strings.ToLower(fname), ".kdbx") || strings.HasSuffix(strings.ToLower(fname), ".dit")) {
				g := getGroup(e)
				g.evs = append(g.evs, e)
				g.sensitive++
				g.reasons["sensitive archive/database/credential file synced via OneDrive ("+fname+")"] = true
			}
		}
	}

	for k, evs := range syncedCounts {
		if len(evs) >= 15 {
			g := groups[k]
			if g == nil {
				g = &group{reasons: map[string]bool{}}
				groups[k] = g
			}
			g.evs = append(g.evs, evs...)
			g.bulk = true
			g.reasons[fmt.Sprintf("bulk OneDrive file synchronization (%d files)", len(evs))] = true
		}
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		if len(g.evs) == 0 {
			continue
		}
		sev := model.SeverityMedium
		if (g.personal && (g.sensitive > 0 || g.bulk)) || g.sensitive >= 2 {
			sev = model.SeverityHigh
		}
		reasons := sortedKeys(g.reasons)
		userLabel := orDash(g.evs[0].User)
		title := fmt.Sprintf("OneDrive Personal sync or suspicious cloud exfiltration activity (%s)", userLabel)
		desc := fmt.Sprintf(
			"Observed %d OneDrive sync artifact(s) for user %s (%s): %s. Unmanaged Personal OneDrive syncing or staging archives into cloud sync folders is a common data-exfiltration vector.",
			len(g.evs), userLabel, formatEventsSpan(g.evs), strings.Join(reasons, "; "),
		)
		out = append(out, newFinding(g.evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1567.002"}, dedupEventsByID(g.evs)))
	}
	return out
}

// ---------- 5. Collaboration App (Teams / Slack) Suspicious Download or Phishing Link ----------

type winCollabSuspiciousDownloadOrPhishing struct{}

func (winCollabSuspiciousDownloadOrPhishing) ID() string {
	return "win-collab-suspicious-download-or-phishing"
}

func (winCollabSuspiciousDownloadOrPhishing) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventCollabFileTransfer,
		model.EventCollabMessage,
	}}
}

var (
	collabDangerousExtRe = regexp.MustCompile(`(?i)\.(?:exe|msi|iso|img|vhd|vhdx|lnk|ps1|bat|cmd|vbs|vbe|js|jse|hta|scr|dll|zip|7z|rar)$`)
	collabPhishURLRe     = regexp.MustCompile(`(?i)(?:trycloudflare\.com|ngrok\.(?:io|app)|lhr\.life|serveo\.net|loca\.lt|https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/)`)
)

func (r winCollabSuspiciousDownloadOrPhishing) Evaluate(events []model.Event) []model.Finding {
	byAppUser := map[string][]model.Event{}
	reasonsByKey := map[string]map[string]bool{}
	highSev := map[string]bool{}

	for _, e := range events {
		if e.EventType != model.EventCollabFileTransfer && e.EventType != model.EventCollabMessage {
			continue
		}
		fname := strings.TrimSpace(e.Extra["filename"])
		u := strings.TrimSpace(e.Extra["url"])
		msg := strings.TrimSpace(firstNonEmptyStr(e.Extra["message"], e.CommandLine))
		extUser := strings.EqualFold(e.Extra["external_user"], "true")

		var hitReasons []string
		isHigh := false
		if fname != "" && collabDangerousExtRe.MatchString(fname) {
			hitReasons = append(hitReasons, "high-risk executable/script/container attachment ("+fname+")")
			if extUser || regexp.MustCompile(`(?i)\.(?:exe|msi|iso|lnk|ps1|hta|vbs|bat|scr)$`).MatchString(fname) {
				isHigh = true
			}
		}
		if collabPhishURLRe.MatchString(u) || collabPhishURLRe.MatchString(msg) {
			hitReasons = append(hitReasons, "tunneling or bare-IP delivery URL")
			isHigh = true
		}
		if len(hitReasons) == 0 {
			continue
		}

		app := firstNonEmptyStr(e.Extra["app"], "collab")
		k := strings.ToUpper(strings.TrimSpace(e.Host)) + "|" + app + "|" + strings.ToLower(strings.TrimSpace(e.User))
		byAppUser[k] = append(byAppUser[k], e)
		if reasonsByKey[k] == nil {
			reasonsByKey[k] = map[string]bool{}
		}
		for _, rs := range hitReasons {
			reasonsByKey[k][rs] = true
		}
		if isHigh {
			highSev[k] = true
		}
	}

	keys := make([]string, 0, len(byAppUser))
	for k := range byAppUser {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		evs := byAppUser[k]
		app := firstNonEmptyStr(evs[0].Extra["app"], "collaboration")
		sev := model.SeverityMedium
		if highSev[k] {
			sev = model.SeverityHigh
		}
		reasons := sortedKeys(reasonsByKey[k])
		title := fmt.Sprintf("Suspicious payload download or phishing link in %s (%s)", app, orDash(evs[0].User))
		desc := fmt.Sprintf(
			"Detected %d suspicious %s delivery artifact(s) for user %s (%s): %s. Social-engineering payload delivery via Teams/Slack is a leading enterprise initial-access technique.",
			len(evs), app, orDash(evs[0].User), formatEventsSpan(evs), strings.Join(reasons, "; "),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1566.002", "T1105", "T1204.002"}, evs))
	}
	return out
}

// ---------- 6. Collaboration App (Teams / Slack) External Sensitive Data Sharing ----------

type winCollabExternalDataSharing struct{}

func (winCollabExternalDataSharing) ID() string { return "win-collab-external-data-sharing" }

func (winCollabExternalDataSharing) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventCollabFileTransfer,
		model.EventCollabMessage,
	}}
}

func (r winCollabExternalDataSharing) Evaluate(events []model.Event) []model.Finding {
	byKey := map[string][]model.Event{}
	for _, e := range events {
		if e.EventType != model.EventCollabFileTransfer && e.EventType != model.EventCollabMessage {
			continue
		}
		if !strings.EqualFold(e.Extra["external_user"], "true") {
			continue
		}
		fname := strings.TrimSpace(e.Extra["filename"])
		msg := strings.TrimSpace(firstNonEmptyStr(e.Extra["message"], e.CommandLine))
		if !sensitiveExfilFileRe.MatchString(fname) && !sensitiveExfilFileRe.MatchString(msg) {
			continue
		}
		app := firstNonEmptyStr(e.Extra["app"], "collab")
		k := strings.ToUpper(strings.TrimSpace(e.Host)) + "|" + app + "|" + strings.ToLower(strings.TrimSpace(e.User))
		byKey[k] = append(byKey[k], e)
	}

	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []model.Finding
	for _, k := range keys {
		evs := byKey[k]
		app := firstNonEmptyStr(evs[0].Extra["app"], "collaboration")
		title := fmt.Sprintf("External/federated sharing of sensitive data in %s (%s)", app, orDash(evs[0].User))
		desc := fmt.Sprintf(
			"Detected %d event(s) in %s involving external/federated/Slack Connect participants and sensitive archive/database/credential content for user %s (%s).",
			len(evs), app, orDash(evs[0].User), formatEventsSpan(evs),
		)
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1567", "T1530"}, evs))
	}
	return out
}

func formatEventsSpan(evs []model.Event) string {
	if len(evs) == 0 {
		return "undated"
	}
	var first, last model.Event
	hasDated := false
	for _, e := range evs {
		if e.Timestamp.IsZero() {
			continue
		}
		if !hasDated {
			first, last = e, e
			hasDated = true
			continue
		}
		if e.Timestamp.Before(first.Timestamp) {
			first = e
		}
		if e.Timestamp.After(last.Timestamp) {
			last = e
		}
	}
	if !hasDated {
		return strings.TrimSpace(formatEventSpan(evs[0], evs[len(evs)-1]))
	}
	return strings.TrimSpace(formatEventSpan(first, last))
}

func dedupEventsByID(in []model.Event) []model.Event {
	seen := map[string]bool{}
	var out []model.Event
	for _, e := range in {
		id := e.ID
		if id == "" {
			id = e.SourceReference + "|" + e.CommandLine
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, e)
	}
	return out
}
