package detect

import (
	"fmt"
	"net"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/procclass"
)

func windowsWave2Rules() []Rule {
	return []Rule{
		windowsWERSuspiciousCrashRule{},
		hostsFileTamperingRule{},
	}
}

// ---------- Rule 1: windows-wer-suspicious-crash ----------

type windowsWERSuspiciousCrashRule struct{}

func (windowsWERSuspiciousCrashRule) ID() string { return "windows-wer-suspicious-crash" }

func (windowsWERSuspiciousCrashRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventApplicationCrash}}
}

var werOffensiveBinaries = []string{
	"mimikatz", "rubeus", "safetykatz", "nanodump", "procdump", "lazagne",
	"sharphound", "certify", "certipy", "whisker", "printspoofer", "godpotato",
	"sweetpotato", "juicypotato", "roguepotato", "efspotato", "chisel", "ligolo",
	"psexec", "psexesvc", "sdelete", "rclone", "cobaltstrike", "meterpreter",
	"secretsdump", "seatbelt", "sharpup", "adexplorer", "inveigh",
}

func (r windowsWERSuspiciousCrashRule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	type werStagingKey struct{ caseID, host, app string }
	type werStagingGroup struct {
		caseID  string
		host    string
		appName string
		appPath string
		events  []model.Event
	}
	stagingGroups := map[werStagingKey]*werStagingGroup{}
	var stagingOrder []werStagingKey

	for _, e := range byType(events, model.EventApplicationCrash) {
		appPath := firstNonEmpty(e.ProcessPath, e.Extra["app_path"], e.FilePath)
		appName := firstNonEmpty(e.ProcessName, e.Extra["app_name"])
		nonSysMods := e.Extra["non_system_loaded_modules"]
		lowerName := strings.ToLower(strings.TrimSpace(appName))
		lowerPath := strings.ToLower(strings.ReplaceAll(appPath, "/", `\`))

		// 1. LSASS crash (frequent side-effect of aggressive credential dumping or injected SSP).
		if lowerName == "lsass.exe" || strings.HasSuffix(lowerPath, `\lsass.exe`) {
			title := fmt.Sprintf("LSASS process crash recorded in Windows Error Reporting (%s)", orDash(e.Extra["wer_event_type"]))
			desc := fmt.Sprintf(
				"Windows Error Reporting recorded a crash of %s at %s on host %s (faulting module: %s, exception: %s). "+
					"LSASS crashes commonly follow failed memory-dumping attempts, LSASS injection, or malicious LSA/SSP DLL loading.",
				orDash(appPath), fmtTime(e.Timestamp), orDash(e.Host),
				orDash(e.Extra["faulting_module"]), orDash(e.Extra["exception_code"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
				desc, []string{"T1003.001"}, []model.Event{e}))
			continue
		}

		// 2. Known offensive / credential / exfiltration binary crash.
		matchedTool := ""
		for _, tool := range werOffensiveBinaries {
			if strings.Contains(lowerName, tool) || strings.Contains(lowerPath, tool) {
				matchedTool = tool
				break
			}
		}
		if matchedTool != "" {
			title := fmt.Sprintf("Offensive or high-risk tool crash in WER: %s (%s)", orDash(appName), matchedTool)
			desc := fmt.Sprintf(
				"Windows Error Reporting recorded a crash of %s (path: %s) at %s on host %s (event: %s, faulting module: %s). "+
					"WER crash reports prove the binary executed even if it was subsequently deleted from disk.",
				orDash(appName), orDash(appPath), fmtTime(e.Timestamp), orDash(e.Host),
				orDash(e.Extra["wer_event_type"]), orDash(e.Extra["faulting_module"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
				desc, []string{"T1059", "T1003"}, []model.Event{e}))
			continue
		}

		// 3. Binary crashing from a user-writable staging directory (aggregated per host+binary).
		if isSuspiciousWERPath(lowerPath) {
			hk := strings.ToLower(strings.TrimSpace(e.Host))
			if i := strings.IndexByte(hk, '.'); i > 0 {
				hk = hk[:i]
			}
			k := werStagingKey{caseID: e.CaseID, host: hk, app: lowerName}
			g, ok := stagingGroups[k]
			if !ok {
				g = &werStagingGroup{caseID: e.CaseID, host: strings.TrimSpace(e.Host), appName: appName, appPath: appPath}
				stagingGroups[k] = g
				stagingOrder = append(stagingOrder, k)
			}
			if len(strings.TrimSpace(e.Host)) > len(g.host) {
				g.host = strings.TrimSpace(e.Host)
			}
			g.events = append(g.events, e)
			continue
		}

		// 4. System binary crashing with a DLL loaded from a user-writable staging path (DLL sideloading / hijacking).
		if nonSysMods != "" && isSuspiciousWERPath(strings.ToLower(strings.ReplaceAll(nonSysMods, "/", `\`))) {
			title := fmt.Sprintf("Application crash with staging-path DLL loaded in WER: %s", orDash(appName))
			desc := fmt.Sprintf(
				"Windows Error Reporting recorded a crash of %s at %s on host %s with non-system module(s) loaded from a staging directory: %s. "+
					"This pattern can indicate DLL sideloading or reflective/disk-staged DLL injection.",
				orDash(appName), fmtTime(e.Timestamp), orDash(e.Host), nonSysMods)
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceMedium,
				desc, []string{"T1574.002"}, []model.Event{e}))
		}
	}

	for _, k := range stagingOrder {
		g := stagingGroups[k]
		first := g.events[0]
		title := fmt.Sprintf("Suspicious staging-path binary crash in WER: %s", orDash(g.appName))
		if len(g.events) > 1 {
			title = fmt.Sprintf("Suspicious staging-path binary crash in WER: %s (%d crashes)", orDash(g.appName), len(g.events))
		}
		desc := fmt.Sprintf(
			"Windows Error Reporting recorded %d crash(es) of %s executed from a staging/user-writable location (%s) starting at %s on host %s (faulting module: %s, exception: %s).",
			len(g.events), orDash(g.appName), g.appPath, fmtTime(first.Timestamp), orDash(g.host),
			orDash(first.Extra["faulting_module"]), orDash(first.Extra["exception_code"]))
		findings = append(findings, newFinding(g.caseID, r.ID(), title, model.SeverityMedium, model.ConfidenceMedium,
			desc, []string{"T1204.002"}, g.events))
	}
	return findings
}

func isSuspiciousWERPath(lowerPath string) bool {
	if lowerPath == "" {
		return false
	}
	// Exclude standard per-user legitimate application installation folders.
	for _, benign := range []string{
		`\appdata\local\programs\`,
		`\appdata\local\microsoft\`,
		`\appdata\local\google\`,
		`\appdata\local\mozilla\`,
		`\appdata\local\packages\`,
		`\appdata\local\slack\`,
		`\appdata\local\discord\`,
		`\appdata\local\zoom\`,
		`\appdata\local\1password\`,
	} {
		if strings.Contains(lowerPath, benign) {
			return false
		}
	}
	if procclass.HasSuspiciousPath(lowerPath) {
		return true
	}
	for _, marker := range []string{
		`\users\public\`,
		`\windows\temp\`,
		`\appdata\local\temp\`,
		`\perflogs\`,
		`\$recycle.bin\`,
	} {
		if strings.Contains(lowerPath, marker) {
			return true
		}
	}
	return false
}

// ---------- Rule 2: hosts-file-tampering ----------

type hostsFileTamperingRule struct{}

func (hostsFileTamperingRule) ID() string { return "hosts-file-tampering" }

func (hostsFileTamperingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventHostsEntry}}
}

var securityAndUpdateDomainTokens = []string{
	"windowsupdate.com", "update.microsoft.com", "wdcp.microsoft.com",
	"definitionupdates.microsoft.com", "smartscreen.microsoft.com",
	"winatp", "securitycenter", "defender",
	"crowdstrike.com", "sentinelone.net", "sophos.com", "kaspersky.com",
	"symantec.com", "mcafee.com", "malwarebytes.com", "virustotal.com",
	"bitdefender.com", "eset.com", "carbonblack.io", "cylance.com",
	"trendmicro.com", "paloaltonetworks.com", "avast.com", "avg.com",
	"norton.com", "clamav.net", "ocsp.", "crl.",
}

var highValuePublicDomains = []string{
	"microsoft.com", "microsoftonline.com", "live.com", "office.com",
	"office365.com", "google.com", "googleapis.com", "github.com",
	"okta.com", "duo.com", "aws.amazon.com", "amazonaws.com",
	"azure.com", "cloudflare.com", "apple.com",
}

func (r hostsFileTamperingRule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventHostsEntry) {
		if e.Extra["hosts_baseline"] == "true" {
			continue
		}
		ipStr := strings.TrimSpace(e.NetworkDest)
		ip := net.ParseIP(ipStr)
		if ip == nil {
			continue
		}
		allHosts := strings.Fields(strings.ToLower(firstNonEmpty(e.Extra["all_hostnames"], e.Extra["hostname"])))
		if len(allHosts) == 0 {
			continue
		}

		isSinkhole := ip.IsLoopback() || ip.IsUnspecified()

		// 1. Security / AV / EDR / Windows Update / CRL domain sinkholed or redirected -> HIGH.
		if matched := matchDomainList(allHosts, securityAndUpdateDomainTokens); matched != "" {
			action := "redirected"
			techniques := []string{"T1562.001", "T1565.001"}
			if isSinkhole {
				action = "sinkholed to " + ipStr
			}
			title := fmt.Sprintf("Hosts file tampering: security/update domain %s %s", matched, action)
			desc := fmt.Sprintf(
				"System hosts file %s maps %s to %s on host %s. Overriding AV/EDR, certificate-revocation, or OS update domains in the hosts file is a classic defense-evasion technique to block telemetry and security updates.",
				orDash(e.Extra["hosts_file"]), matched, ipStr, orDash(e.Host))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
				desc, techniques, []model.Event{e}))
			continue
		}

		// 2. High-value public/identity/cloud domain overridden in hosts file -> HIGH.
		if matched := matchDomainList(allHosts, highValuePublicDomains); matched != "" {
			title := fmt.Sprintf("Hosts file DNS hijack: %s mapped to %s", matched, ipStr)
			desc := fmt.Sprintf(
				"System hosts file %s overrides %s to %s on host %s. Static hosts overrides for public identity, cloud, or software domains indicate potential traffic interception, credential phishing, or update blocking.",
				orDash(e.Extra["hosts_file"]), matched, ipStr, orDash(e.Host))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceMedium,
				desc, []string{"T1565.001", "T1557"}, []model.Event{e}))
			continue
		}

		// 3. Any public FQDN (non-intranet suffix) sinkholed to loopback/0.0.0.0 -> MEDIUM.
		if isSinkhole {
			for _, h := range allHosts {
				if isPublicFQDN(h) {
					title := fmt.Sprintf("Hosts file sinkhole entry: %s mapped to %s", h, ipStr)
					desc := fmt.Sprintf(
						"System hosts file %s maps external domain %s to %s on host %s. Verify whether this override is authorized or intended to block telemetry, licensing, or security endpoints.",
						orDash(e.Extra["hosts_file"]), h, ipStr, orDash(e.Host))
					findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceLow,
						desc, []string{"T1562.001"}, []model.Event{e}))
					break
				}
			}
		}
	}
	return findings
}

func matchDomainList(hosts, needles []string) string {
	for _, h := range hosts {
		for _, n := range needles {
			if strings.HasSuffix(n, ".") {
				if strings.HasPrefix(h, n) || strings.Contains(h, "."+n) {
					return h
				}
			} else if h == n || strings.HasSuffix(h, "."+n) || strings.Contains(h, n) {
				return h
			}
		}
	}
	return ""
}

func isPublicFQDN(h string) bool {
	if !strings.Contains(h, ".") {
		return false
	}
	for _, localSuffix := range []string{".local", ".localdomain", ".internal", ".lan", ".corp", ".home", ".test", ".localhost", ".example", ".invalid"} {
		if strings.HasSuffix(h, localSuffix) {
			return false
		}
	}
	return true
}
