package detect

import (
	"fmt"
	"path"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/payload"
)

const (
	eventGnomeTrackerIndexedFile = "gnome_tracker_indexed_file"
	eventBodyfileMassAccessBurst = "bodyfile_mass_access_burst"
	eventLinuxSUIDBinary         = "linux_suid_binary"
	eventLinuxSGIDBinary         = "linux_sgid_binary"
	eventArchiveSuspiciousEntry  = "archive_suspicious_entry"
	eventMemoryRATConfig         = "memory_rat_config"
	eventMemoryCarvedScript      = "memory_carved_script"
)

func sherlockGapWave1Rules() []Rule {
	return []Rule{
		linuxAPTHookPersistenceRule{},
		gnomeTrackerSuspiciousStagingRule{},
		bodyfileMassAccessBurstRule{},
		linuxNonStandardSUIDRule{},
		archiveADSTraversalExploitRule{},
		pcapCleartextReverseShellRule{},
		pcapMSSQLXPCmdShellRule{},
		pcapFlaskSessionForgeryRule{},
		memoryCarvedRATConfigRule{},
		scriptClickFixEtherHidingSquiblydooRule{},
	}
}

// 1. Linux APT Hook Persistence (DPkg::Post-Invoke / APT::Update::Post-Invoke)
type linuxAPTHookPersistenceRule struct{}

func (linuxAPTHookPersistenceRule) ID() string { return "linux-apt-hook-persistence" }

func (linuxAPTHookPersistenceRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{"linux_persistence_entry"}}
}

func (r linuxAPTHookPersistenceRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range events {
		if e.Extra["persistence_type"] != "apt_hook" || e.Extra["suspicious_apt_hook"] != "true" {
			continue
		}
		dir := orDash(e.Extra["apt_hook_directive"])
		reasons := orDash(e.Extra["suspicious_apt_hook_reasons"])
		desc := fmt.Sprintf("Suspicious APT hook persistence (%s) configured in %s on host %s: %s (reasons: %s).",
			dir, orDash(e.FilePath), orDash(e.Host), truncate(e.CommandLine, 260), reasons)
		out = append(out, newFinding(e.CaseID, r.ID(),
			"Linux APT hook persistence detected",
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1546", "T1053"}, []model.Event{e}))
	}
	return out
}

// 2. GNOME Tracker3 Suspicious Staging Archive or Binary
type gnomeTrackerSuspiciousStagingRule struct{}

func (gnomeTrackerSuspiciousStagingRule) ID() string { return "linux-gnome-tracker-staging" }

func (gnomeTrackerSuspiciousStagingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventGnomeTrackerIndexedFile}}
}

func (r gnomeTrackerSuspiciousStagingRule) Evaluate(events []model.Event) []model.Finding {
	var flagged []model.Event
	var paths []string
	seen := map[string]bool{}
	for _, e := range events {
		if e.Extra["suspicious_staging_hint"] != "true" {
			continue
		}
		flagged = append(flagged, e)
		if e.FilePath != "" && !seen[e.FilePath] {
			seen[e.FilePath] = true
			if len(paths) < 10 {
				paths = append(paths, e.FilePath)
			}
		}
	}
	if len(flagged) == 0 {
		return nil
	}
	desc := fmt.Sprintf("GNOME Tracker3 database indexed %d suspicious staging archive(s) or binary path(s) on host %s (which may have been deleted or moved after indexing): %s.",
		len(flagged), orDash(flagged[0].Host), strings.Join(paths, ", "))
	return []model.Finding{newFinding(flagged[0].CaseID, r.ID(),
		"GNOME Tracker3 indexed suspicious staging archive or binary",
		model.SeverityMedium, model.ConfidenceHigh, desc,
		[]string{"T1560.001", "T1074.001"}, capEvents(flagged))}
}

// 3. Bodyfile Mass-Access Exfiltration Burst
type bodyfileMassAccessBurstRule struct{}

func (bodyfileMassAccessBurstRule) ID() string { return "linux-bodyfile-exfil-burst" }

func (bodyfileMassAccessBurstRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventBodyfileMassAccessBurst}}
}

func (r bodyfileMassAccessBurstRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range events {
		if e.EventType != eventBodyfileMassAccessBurst {
			continue
		}
		sev := model.SeverityMedium
		tools := strings.TrimSpace(e.Extra["nearby_staging_tools"])
		if tools != "" {
			sev = model.SeverityHigh
		}
		desc := fmt.Sprintf("Filesystem bodyfile mass-access burst on host %s: %s regular files under %s accessed within %ss at %s (nearby staging/exfil tools: %s).",
			orDash(e.Host), orDash(e.Extra["burst_file_count"]), orDash(e.Extra["burst_root_prefix"]),
			orDash(e.Extra["burst_window_seconds"]), fmtTime(e.Timestamp), orDash(tools))
		out = append(out, newFinding(e.CaseID, r.ID(),
			"Linux bodyfile mass-access staging or exfiltration burst",
			sev, model.ConfidenceHigh, desc,
			[]string{"T1560", "T1048"}, []model.Event{e}))
	}
	return out
}

// 4. Non-Standard Linux SUID/SGID Binary (UAC special-bits inventory)
type linuxNonStandardSUIDRule struct{}

func (linuxNonStandardSUIDRule) ID() string { return "linux-nonstandard-suid-sgid" }

func (linuxNonStandardSUIDRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxSUIDBinary, eventLinuxSGIDBinary}}
}

var standardUbuntuSUIDHelperBasenames = map[string]bool{
	"xorg.wrap":                 true,
	"ssh-keysign":               true,
	"dbus-daemon-launch-helper": true,
	"snap-confine":              true,
	"vmware-user-suid-wrapper":  true,
	"pppd":                      true,
	"pam_extrausers_chkpwd":     true,
	"unix_chkpwd":               true,
	"mount.nfs":                 true,
	"fusermount3":               true,
	"pkexec":                    true,
	"ksu":                       true,
	"polkit-agent-helper-1":     true,
	"utempter":                  true,
	"write.ul":                  true,
}

func isAllowlistedLinuxSUIDPath(rawPath string) bool {
	p := strings.TrimSpace(strings.ReplaceAll(rawPath, `\`, "/"))
	if p == "" {
		return false
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	lp := strings.ToLower(path.Clean(p))
	if strings.HasPrefix(lp, "/snap/core") {
		return true
	}
	if lp == "/usr/libexec/polkit-agent-helper-1" ||
		strings.HasPrefix(lp, "/usr/lib/policykit-1/") ||
		strings.HasPrefix(lp, "/usr/lib/polkit-1/") {
		return true
	}
	inStdDir := false
	for _, pref := range []string{"/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/lib/", "/lib/", "/usr/libexec/"} {
		if strings.HasPrefix(lp, pref) {
			inStdDir = true
			break
		}
	}
	if !inStdDir {
		return false
	}
	base := path.Base(lp)
	if strings.HasPrefix(base, "camel-lock-helper-") {
		return true
	}
	return standardUbuntuSUIDHelperBasenames[base]
}

func (r linuxNonStandardSUIDRule) Evaluate(events []model.Event) []model.Finding {
	byPath := map[string][]model.Event{}
	var order []string
	for _, e := range events {
		if e.Extra["non_standard_special_bit"] != "true" {
			continue
		}
		if isLinuxDirectoryMode(e) || isAllowlistedLinuxSUIDPath(e.FilePath) {
			continue
		}
		key := e.Host + "|" + e.FilePath
		if _, ok := byPath[key]; !ok {
			order = append(order, key)
		}
		byPath[key] = append(byPath[key], e)
	}
	var out []model.Finding
	for _, k := range order {
		evs := byPath[k]
		e := evs[0]
		desc := fmt.Sprintf("Non-standard SUID/SGID binary %s discovered in Linux triage inventory on host %s.",
			orDash(e.FilePath), orDash(e.Host))
		out = append(out, newFinding(e.CaseID, r.ID(),
			"Non-standard Linux SUID/SGID binary detected",
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1548.001"}, capEvents(evs)))
	}
	return out
}

// 5. Archive Path Traversal / NTFS ADS Exploit (CVE-2025-8088, ZipSlip)
type archiveADSTraversalExploitRule struct{}

func (archiveADSTraversalExploitRule) ID() string { return "archive-ads-traversal-exploit" }

func (archiveADSTraversalExploitRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventArchiveSuspiciousEntry}}
}

func (r archiveADSTraversalExploitRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range events {
		isTrav := e.Extra["path_traversal"] == "true"
		isADS := e.Extra["ads_detected"] == "true"
		if !isTrav && !isADS {
			continue
		}
		sev := model.SeverityHigh
		if isTrav && isADS {
			sev = model.SeverityCritical
		}
		cve := strings.TrimSpace(e.Extra["cve_hint"])
		desc := fmt.Sprintf("Malicious %s archive entry in %s: entry=%q ads=%q traversal=%v ads_detected=%v high_risk=%v cve_hint=%s.",
			orDash(e.Extra["archive_format"]), orDash(e.FilePath), e.Extra["entry_name"],
			e.Extra["ads_stream"], isTrav, isADS, e.Extra["high_risk_target"] == "true", orDash(cve))
		out = append(out, newFinding(e.CaseID, r.ID(),
			"Archive path traversal or NTFS ADS exploit detected",
			sev, model.ConfidenceHigh, desc,
			[]string{"T1564.004", "T1204.002"}, []model.Event{e}))
	}
	return out
}

// 6. PCAP Cleartext Interactive Reverse Shell
type pcapCleartextReverseShellRule struct{}

func (pcapCleartextReverseShellRule) ID() string { return "pcap-cleartext-reverse-shell" }

func (pcapCleartextReverseShellRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{"tcp_reverse_shell"}}
}

func (r pcapCleartextReverseShellRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range events {
		if e.Extra["cleartext_reverse_shell"] != "true" {
			continue
		}
		desc := fmt.Sprintf("Cleartext interactive %s reverse shell session observed in PCAP (%s -> %s:%d) at %s. Commands/banner: %s",
			orDash(e.Extra["shell_os_hint"]), orDash(e.NetworkSource), orDash(e.NetworkDest), e.NetworkDestPort,
			fmtTime(e.Timestamp), truncate(firstNonEmptyStr(e.CommandLine, e.Extra["shell_banner"]), 260))
		out = append(out, newFinding(e.CaseID, r.ID(),
			"Cleartext interactive reverse shell observed in network capture",
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1059", "T1071"}, []model.Event{e}))
	}
	return out
}

// 7. PCAP MSSQL TDS xp_cmdshell / Attack Pattern
type pcapMSSQLXPCmdShellRule struct{}

func (pcapMSSQLXPCmdShellRule) ID() string { return "pcap-mssql-tds-exploitation" }

func (pcapMSSQLXPCmdShellRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}}
}

func (r pcapMSSQLXPCmdShellRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range events {
		if e.Extra["application"] != "mssql_tds" {
			continue
		}
		xp := e.Extra["mssql_xp_cmdshell"] == "true"
		pats := strings.TrimSpace(e.Extra["mssql_attack_patterns"])
		if !xp && pats == "" {
			continue
		}
		sev := model.SeverityHigh
		if xp {
			sev = model.SeverityCritical
		}
		desc := fmt.Sprintf("MSSQL TDS attack traffic (%s -> %s:%d) at %s matched patterns [%s]: %s",
			orDash(e.NetworkSource), orDash(e.NetworkDest), e.NetworkDestPort, fmtTime(e.Timestamp),
			orDash(pats), truncate(firstNonEmptyStr(e.CommandLine, e.Extra["tds_sql_query"]), 260))
		out = append(out, newFinding(e.CaseID, r.ID(),
			"MSSQL TDS command execution or exploitation in network capture",
			sev, model.ConfidenceHigh, desc,
			[]string{"T1505.001", "T1059"}, []model.Event{e}))
	}
	return out
}

// 8. PCAP Flask / Apache Superset Session Forgery
type pcapFlaskSessionForgeryRule struct{}

func (pcapFlaskSessionForgeryRule) ID() string { return "pcap-flask-session-forgery" }

func (pcapFlaskSessionForgeryRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWebRequest}}
}

func (r pcapFlaskSessionForgeryRule) Evaluate(events []model.Event) []model.Finding {
	var matched []model.Event
	for _, e := range events {
		if e.Extra["http_flask_session"] == "true" && strings.TrimSpace(e.Extra["cve_hint"]) != "" {
			matched = append(matched, e)
		}
	}
	if len(matched) == 0 {
		return nil
	}
	e := matched[0]
	desc := fmt.Sprintf("HTTP requests (%d observed) to %s carried Flask signed session cookies with vulnerability hint (%s), cookie user_id=%s.",
		len(matched), orDash(e.Extra["http_host"]), e.Extra["cve_hint"], orDash(e.Extra["cookie_user_id"]))
	return []model.Finding{newFinding(e.CaseID, r.ID(),
		"Flask/Superset signed session cookie exploitation indicator",
		model.SeverityHigh, model.ConfidenceMedium, desc,
		[]string{"T1190", "T1550.004"}, capEvents(matched))}
}

// 9. Memory-Carved .NET RAT Configuration or XOR Loader Script
type memoryCarvedRATConfigRule struct{}

func (memoryCarvedRATConfigRule) ID() string { return "memory-carved-rat-or-xor-loader" }

func (memoryCarvedRATConfigRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMemoryRATConfig, eventMemoryCarvedScript}}
}

func (r memoryCarvedRATConfigRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range events {
		switch e.EventType {
		case eventMemoryRATConfig:
			desc := fmt.Sprintf("Memory deep-carve extracted %s RAT configuration (version=%s, c2=%s:%s, pastebin=%s, mutex=%s) at offset %s.",
				orDash(e.Extra["rat_family"]), orDash(e.Extra["rat_version"]),
				orDash(e.Extra["c2_host"]), orDash(e.Extra["c2_port"]),
				orDash(e.Extra["pastebin_url"]), orDash(e.Extra["mutex"]), orDash(e.Extra["memory_offset"]))
			out = append(out, newFinding(e.CaseID, r.ID(),
				"Memory-carved RAT C2 configuration detected",
				model.SeverityCritical, model.ConfidenceHigh, desc,
				[]string{"T1071", "T1027"}, []model.Event{e}))
		case eventMemoryCarvedScript:
			if e.Extra["xor_key"] == "" && !strings.Contains(e.Extra["script_indicators"], "VirtualAlloc") && !strings.Contains(e.Extra["script_indicators"], "CreateFiber") {
				continue
			}
			desc := fmt.Sprintf("Memory deep-carve recovered obfuscated/XOR loader script (lang=%s, xor_key=%s, sha256=%s, indicators=%s) at offset %s.",
				orDash(e.Extra["script_language"]), orDash(e.Extra["xor_key"]),
				orDash(e.Extra["script_sha256"]), orDash(e.Extra["script_indicators"]), orDash(e.Extra["memory_offset"]))
			out = append(out, newFinding(e.CaseID, r.ID(),
				"Memory-carved XOR loader or shellcode injector script",
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1059.001", "T1055", "T1140"}, []model.Event{e}))
		}
	}
	return out
}

// 10. ClickFix / EtherHiding / Squiblydoo Script & Command Threat Detection
type scriptClickFixEtherHidingSquiblydooRule struct{}

func (scriptClickFixEtherHidingSquiblydooRule) ID() string {
	return "script-clickfix-etherhiding-squiblydoo"
}

func (scriptClickFixEtherHidingSquiblydooRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventPowerShellScript,
		model.EventProcessCreate,
		model.EventRegistryRunKey,
		"run_mru",
		"browser_cache",
	}}
}

func (r scriptClickFixEtherHidingSquiblydooRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range events {
		text := strings.TrimSpace(firstNonEmptyStr(e.CommandLine, e.Extra["script_block_text"], e.Extra["script_preview"]))
		if len(text) < 12 {
			continue
		}
		threats := payload.InspectScriptThreat(text)
		if len(threats) == 0 {
			continue
		}
		for _, th := range threats {
			sev := model.SeverityHigh
			if th.Kind == payload.ThreatKindEtherHiding || th.Kind == payload.ThreatKindSquiblydoo {
				sev = model.SeverityHigh
			}
			techs := []string{"T1059"}
			switch th.Kind {
			case payload.ThreatKindClickFix:
				techs = []string{"T1204.004", "T1059"}
			case payload.ThreatKindEtherHiding:
				techs = []string{"T1102", "T1059.007"}
			case payload.ThreatKindSquiblydoo:
				techs = []string{"T1218.010"}
			}
			desc := fmt.Sprintf("Static script triage detected %s activity on host %s at %s: %s (indicators: %s).",
				th.Kind, orDash(e.Host), fmtTime(e.Timestamp), th.Summary, strings.Join(th.Indicators, ", "))
			out = append(out, newFinding(e.CaseID, r.ID(),
				fmt.Sprintf("Script threat detected (%s)", th.Kind),
				sev, model.ConfidenceHigh, desc, techs, []model.Event{e}))
		}
	}
	return out
}
