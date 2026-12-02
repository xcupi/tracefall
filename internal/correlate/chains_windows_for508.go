package correlate

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

const (
	corrCollabDeliveryToExecution = "collab_delivery_to_execution_chain"
	corrVSSTamperToRansomware     = "vss_tamper_to_ransomware_chain"

	maxFOR508ChainsPerType = 50
	collabExecLeadWindow   = 2 * time.Minute
	collabExecFollowWindow = 30 * time.Minute
	vssTamperLeadWindow    = 15 * time.Minute
	vssTamperFollowWindow  = 2 * time.Hour
)

var (
	for508SuspiciousExtRe = regexp.MustCompile(`(?i)\.(?:exe|msi|iso|img|lnk|ps1|bat|cmd|vbs|hta|js|zip|7z|rar)$`)
	for508VSSTamperRe     = regexp.MustCompile(`(?i)(?:\bvssadmin(?:\.exe)?\b[^\r\n]*\bdelete\s+shadows|\bwmic(?:\.exe)?\b[^\r\n]*\bshadowcopy\b[^\r\n]*\bdelete|\bwbadmin(?:\.exe)?\b[^\r\n]*\bdelete\s+(?:catalog|systemstatebackup)|\bWin32_ShadowCopy\b[^\r\n]*(?:\.Delete|Remove-CimInstance)|\bbcdedit(?:\.exe)?\b[^\r\n]*/set\b[^\r\n]*recoveryenabled\s+no)`)
	for508BitLockerRe     = regexp.MustCompile(`(?i)(?:\bmanage-bde(?:\.exe)?\b[^\r\n]*(?:-on\b|-protectors\b[^\r\n]*-(?:add|get|disable|delete))|\bEnable-BitLocker\b|\bSuspend-BitLocker\b|\bAdd-BitLockerKeyProtector\b)`)
	for508DefenderTampRe  = regexp.MustCompile(`(?i)(?:\bSet-MpPreference\b[^\r\n]*-Disable|\bAdd-MpPreference\b[^\r\n]*-ExclusionPath)`)
)

// BuildWindowsFOR508Chains builds two deterministic Windows FOR500/FOR508
// cross-artifact correlation chains:
//  1. collab_delivery_to_execution_chain: Teams/Slack suspicious download or
//     phishing payload linked to subsequent ProcessCreate, Prefetch, or
//     Defender detection on the same host/user within [-2m, +30m].
//  2. vss_tamper_to_ransomware_chain: VSS shadow-copy deletion linked to
//     BitLocker abuse, Defender tampering, carved historical SQLite WAL
//     evidence, or OneDrive Personal/bulk exfiltration within [-15m, +2h].
func BuildWindowsFOR508Chains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	var out []model.Correlation
	out = append(out, buildCollabDeliveryToExecutionChains(caseID, events, reg)...)
	out = append(out, buildVSSTamperToRansomwareChains(caseID, events, reg)...)
	return out
}

func buildCollabDeliveryToExecutionChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	var deliveries []model.Event
	var followups []model.Event

	for _, e := range events {
		switch e.EventType {
		case model.EventCollabFileTransfer, model.EventCollabMessage:
			if e.Timestamp.IsZero() {
				continue
			}
			fname := strings.TrimSpace(e.Extra["filename"])
			u := strings.ToLower(strings.TrimSpace(e.Extra["url"]))
			if for508SuspiciousExtRe.MatchString(fname) || strings.Contains(u, "trycloudflare") || strings.Contains(u, "ngrok") || strings.Contains(u, "lhr.life") {
				deliveries = append(deliveries, e)
			}
		case model.EventProcessCreate, model.EventPrefetchExecution, model.EventAntimalwareDetection:
			if !e.Timestamp.IsZero() {
				followups = append(followups, e)
			}
		}
	}
	if len(deliveries) == 0 || len(followups) == 0 {
		return nil
	}

	sort.SliceStable(deliveries, func(i, j int) bool { return deliveries[i].Timestamp.Before(deliveries[j].Timestamp) })
	sort.SliceStable(followups, func(i, j int) bool { return followups[i].Timestamp.Before(followups[j].Timestamp) })

	var out []model.Correlation
	for _, d := range deliveries {
		if len(out) >= maxFOR508ChainsPerType {
			break
		}
		dHost := canonicalHost(d, reg)
		dUser := strings.ToLower(strings.TrimSpace(d.User))
		dFile := strings.ToLower(strings.TrimSpace(d.Extra["filename"]))
		dStem := strings.TrimSuffix(dFile, path.Ext(dFile))

		var matched []model.Event
		for _, f := range followups {
			delta := f.Timestamp.Sub(d.Timestamp)
			if delta < -collabExecLeadWindow || delta > collabExecFollowWindow {
				continue
			}
			fHost := canonicalHost(f, reg)
			if dHost != "" && fHost != "" && dHost != fHost {
				continue
			}
			fUser := strings.ToLower(strings.TrimSpace(f.User))
			fBlob := strings.ToLower(strings.Join([]string{f.ProcessName, f.ProcessPath, f.FilePath, f.CommandLine}, " "))

			nameMatch := (dFile != "" && strings.Contains(fBlob, dFile)) || (len(dStem) >= 4 && strings.Contains(fBlob, dStem))
			userMatch := dUser != "" && fUser != "" && dUser == fUser && (f.EventType == model.EventAntimalwareDetection || strings.Contains(fBlob, "downloads") || strings.Contains(fBlob, "msiexec") || strings.Contains(fBlob, "powershell"))
			if !nameMatch && !userMatch {
				continue
			}
			matched = append(matched, f)
			if len(matched) >= 10 {
				break
			}
		}
		if len(matched) == 0 {
			continue
		}

		chainEvs := append([]model.Event{d}, matched...)
		first, last := chainRange(chainEvs...)
		ids := make([]string, 0, len(chainEvs))
		for _, ev := range chainEvs {
			ids = append(ids, ev.ID)
		}
		app := d.Extra["app"]
		if app == "" {
			app = "collab"
		}
		targetName := d.Extra["filename"]
		if targetName == "" {
			targetName = d.Extra["url"]
		}
		out = append(out, model.Correlation{
			CaseID: caseID,
			Type:   corrCollabDeliveryToExecution,
			Title:  fmt.Sprintf("Collaboration (%s) delivery of %s linked to host execution/detection", app, targetName),
			Description: fmt.Sprintf(
				"%s recorded delivery of %q at %s (user=%s), followed within %s by %d correlated execution/detection event(s).",
				app, targetName, d.Timestamp.UTC().Format(time.RFC3339), d.User, last.Timestamp.Sub(first.Timestamp).Round(time.Second), len(matched),
			),
			EventIDs:  ids,
			FirstSeen: first.Timestamp,
			LastSeen:  last.Timestamp,
		})
	}
	return out
}

func buildVSSTamperToRansomwareChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	var vssSeeds []model.Event
	var companions []model.Event

	for _, e := range events {
		text := strings.Join([]string{e.CommandLine, e.Extra["script_block"], e.Extra["command"]}, " ")
		switch e.EventType {
		case model.EventProcessCreate, model.EventPowerShellScript, model.EventPowerShellTranscript:
			if !e.Timestamp.IsZero() && for508VSSTamperRe.MatchString(text) {
				vssSeeds = append(vssSeeds, e)
				continue
			}
			if !e.Timestamp.IsZero() && (for508BitLockerRe.MatchString(text) || for508DefenderTampRe.MatchString(text)) {
				companions = append(companions, e)
			}
		case model.EventCloudSyncConfig, model.EventCloudSyncActivity:
			if strings.EqualFold(e.Extra["account_type"], "personal") || strings.EqualFold(e.Extra["shared_item"], "true") {
				companions = append(companions, e)
			}
		case model.EventSQLiteWALCarved:
			if strings.EqualFold(e.Extra["wal_historical"], "true") {
				companions = append(companions, e)
			}
		}
	}
	if len(vssSeeds) == 0 || len(companions) == 0 {
		return nil
	}

	sort.SliceStable(vssSeeds, func(i, j int) bool { return vssSeeds[i].Timestamp.Before(vssSeeds[j].Timestamp) })

	var out []model.Correlation
	for _, seed := range vssSeeds {
		if len(out) >= maxFOR508ChainsPerType {
			break
		}
		sHost := canonicalHost(seed, reg)
		var matched []model.Event
		for _, c := range companions {
			cHost := canonicalHost(c, reg)
			if sHost != "" && cHost != "" && sHost != cHost {
				continue
			}
			if !c.Timestamp.IsZero() {
				delta := c.Timestamp.Sub(seed.Timestamp)
				if delta < -vssTamperLeadWindow || delta > vssTamperFollowWindow {
					continue
				}
			}
			matched = append(matched, c)
			if len(matched) >= 12 {
				break
			}
		}
		if len(matched) == 0 {
			continue
		}
		chainEvs := append([]model.Event{seed}, matched...)
		var dated []model.Event
		ids := make([]string, 0, len(chainEvs))
		for _, ev := range chainEvs {
			ids = append(ids, ev.ID)
			if !ev.Timestamp.IsZero() {
				dated = append(dated, ev)
			}
		}
		first, last := chainRange(dated...)
		hostLabel := sHost
		if hostLabel == "" {
			hostLabel = seed.Host
		}
		out = append(out, model.Correlation{
			CaseID: caseID,
			Type:   corrVSSTamperToRansomware,
			Title:  fmt.Sprintf("VSS shadow-copy tampering correlated with ransomware/exfiltration staging on %s", hostLabel),
			Description: fmt.Sprintf(
				"Shadow copy deletion on %s at %s correlates with %d companion BitLocker, defense-evasion, cloud-sync exfiltration, or carved WAL event(s).",
				hostLabel, seed.Timestamp.UTC().Format(time.RFC3339), len(matched),
			),
			EventIDs:  ids,
			FirstSeen: first.Timestamp,
			LastSeen:  last.Timestamp,
		})
	}
	return out
}

func canonicalHost(e model.Event, reg *hostid.Registry) string {
	raw := strings.TrimSpace(e.Host)
	if reg != nil && raw != "" {
		if id := reg.ByName(raw); id != nil && strings.TrimSpace(id.Name) != "" {
			return strings.ToUpper(strings.TrimSpace(id.Name))
		}
	}
	return strings.ToUpper(raw)
}
