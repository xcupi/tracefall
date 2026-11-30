package detect

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/model"
)

func winPCARules() []Rule {
	return []Rule{
		windowsPCADriverBlocked{},
		windowsPCASuspiciousTool{},
	}
}

// ---------- 1. Windows 11 PCA blocked driver (BYOVD / HVCI / CET) ----------

type windowsPCADriverBlocked struct{}

func (windowsPCADriverBlocked) ID() string { return "windows-pca-driver-blocked" }

func (windowsPCADriverBlocked) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWindowsPCA}}
}

func (r windowsPCADriverBlocked) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventWindowsPCA) {
		if e.Extra["record_type"] != "1" && e.Extra["record_type_label"] != "driver_blocked" {
			continue
		}
		target := strings.TrimSpace(e.ProcessPath)
		if target == "" {
			target = strings.TrimSpace(e.FilePath)
		}
		msg := strings.TrimSpace(e.Extra["message"])
		title := fmt.Sprintf("Windows PCA blocked kernel driver load: %s", orDash(e.ProcessName))
		desc := fmt.Sprintf(
			"Windows 11 Program Compatibility Assistant (PcaGeneralDb) recorded a blocked driver event (RecordType=1) at %s for %q (reason: %q, ProgramId: %q). "+
				"Blocked driver dialogs (HVCI/CET/driver blocklist) can indicate a Bring Your Own Vulnerable Driver (BYOVD) attempt or an incompatible legacy driver; corroborate with System event logs and loaded drivers.",
			fmtTime(e.Timestamp), target, msg, e.Extra["program_id"])
		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1068", "T1562.001"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. Windows 11 PCA high-risk exfil / wiper / offensive tool ----------

type windowsPCASuspiciousTool struct{}

func (windowsPCASuspiciousTool) ID() string { return "windows-pca-suspicious-tool" }

func (windowsPCASuspiciousTool) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWindowsPCA}}
}

type pcaToolSpec struct {
	category   string
	severity   string
	techniques []string
}

// High-specificity exfiltration, secure-deletion, credential-dumping, and
// tunneling binaries commonly observed in ransomware / intrusion triage.
// Routine archivers and admin tools (7z, putty, winscp) are intentionally
// excluded to avoid false positives.
var pcaHighRiskTools = map[string]pcaToolSpec{
	"rclone.exe":     {category: "cloud exfiltration tool (rclone)", severity: model.SeverityHigh, techniques: []string{"T1567.002"}},
	"sdelete.exe":    {category: "secure file deletion tool (SDelete)", severity: model.SeverityHigh, techniques: []string{"T1070.004"}},
	"sdelete64.exe":  {category: "secure file deletion tool (SDelete)", severity: model.SeverityHigh, techniques: []string{"T1070.004"}},
	"eraser.exe":     {category: "secure file wiping tool (Eraser)", severity: model.SeverityHigh, techniques: []string{"T1070.004"}},
	"mimikatz.exe":   {category: "credential dumping tool (Mimikatz)", severity: model.SeverityHigh, techniques: []string{"T1003"}},
	"rubeus.exe":     {category: "Kerberos abuse tool (Rubeus)", severity: model.SeverityHigh, techniques: []string{"T1558"}},
	"sharphound.exe": {category: "AD reconnaissance collector (SharpHound)", severity: model.SeverityMedium, techniques: []string{"T1087.002"}},
	"bloodhound.exe": {category: "AD attack path tool (BloodHound)", severity: model.SeverityMedium, techniques: []string{"T1087.002"}},
	"adfind.exe":     {category: "Active Directory enumeration tool (AdFind)", severity: model.SeverityMedium, techniques: []string{"T1087.002"}},
	"chisel.exe":     {category: "HTTP/SOCKS tunneling tool (Chisel)", severity: model.SeverityHigh, techniques: []string{"T1572"}},
	"ligolo.exe":     {category: "tunneling proxy tool (Ligolo)", severity: model.SeverityHigh, techniques: []string{"T1572"}},
	"lazagne.exe":    {category: "credential recovery tool (LaZagne)", severity: model.SeverityHigh, techniques: []string{"T1555"}},
	"nanodump.exe":   {category: "LSASS minidump tool (NanoDump)", severity: model.SeverityHigh, techniques: []string{"T1003.001"}},
	"safetykatz.exe": {category: "credential dumping tool (SafetyKatz)", severity: model.SeverityHigh, techniques: []string{"T1003.001"}},
	"seatbelt.exe":   {category: "host enumeration tool (Seatbelt)", severity: model.SeverityMedium, techniques: []string{"T1082"}},
	"certify.exe":    {category: "ADCS abuse tool (Certify)", severity: model.SeverityHigh, techniques: []string{"T1649"}},
}

func (r windowsPCASuspiciousTool) Evaluate(events []model.Event) []model.Finding {
	type toolKey struct {
		host string
		tool string
	}
	groups := map[toolKey][]model.Event{}
	for _, e := range byType(events, model.EventWindowsPCA) {
		name := strings.ToLower(strings.TrimSpace(e.ProcessName))
		if _, ok := pcaHighRiskTools[name]; !ok {
			continue
		}
		k := toolKey{host: strings.ToUpper(strings.TrimSpace(e.Host)), tool: name}
		groups[k] = append(groups[k], e)
	}
	keys := make([]toolKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].host != keys[j].host {
			return keys[i].host < keys[j].host
		}
		return keys[i].tool < keys[j].tool
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sort.SliceStable(evs, func(i, j int) bool {
			if !evs[i].Timestamp.Equal(evs[j].Timestamp) {
				return evs[i].Timestamp.Before(evs[j].Timestamp)
			}
			return evs[i].ID < evs[j].ID
		})
		first := evs[0]
		spec := pcaHighRiskTools[k.tool]
		sev := spec.severity
		var paths []string
		seenPath := map[string]bool{}
		for _, e := range evs {
			p := strings.TrimSpace(e.ProcessPath)
			if p == "" {
				p = strings.TrimSpace(e.FilePath)
			}
			lowerPath := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
			if sev == model.SeverityMedium && (strings.Contains(lowerPath, `\users\`) || strings.Contains(lowerPath, `\temp\`) || strings.Contains(lowerPath, `\programdata\`)) {
				sev = model.SeverityHigh
			}
			if p != "" && !seenPath[p] {
				seenPath[p] = true
				paths = append(paths, p)
			}
		}
		title := fmt.Sprintf("High-risk tool recorded in Windows PCA: %s", first.ProcessName)
		if len(evs) > 1 {
			title += fmt.Sprintf(" (%d entries)", len(evs))
		}
		desc := fmt.Sprintf(
			"Windows 11 Program Compatibility Assistant recorded %d entry/entries for %s (paths: %s) between %s and %s UTC. "+
				"PCA execution entries confirm GUI launch or compatibility logging for the executable path; corroborate with Prefetch, Amcache, file timestamps, and network evidence to determine whether use was authorized.",
			len(evs), spec.category, strings.Join(paths, "; "), fmtTime(evs[0].Timestamp), fmtTime(evs[len(evs)-1].Timestamp))
		out = append(out, newFinding(
			first.CaseID, r.ID(), title,
			sev, model.ConfidenceMedium,
			desc, spec.techniques, capEvents(evs),
		))
	}
	sortFindingsDeterministic(out)
	return out
}
