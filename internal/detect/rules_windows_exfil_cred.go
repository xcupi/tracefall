package detect

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

func windowsExfilCredRules() []Rule {
	return []Rule{
		powershellOffensiveScriptBlockRule{},
		externalFTPExfiltrationRule{},
		processMemoryCredentialDumpRule{},
		doubleExtensionMasqueradingRule{},
	}
}

// ---------- Rule 1: powershell-offensive-scriptblock ----------

type powershellOffensiveScriptBlockRule struct{}

func (powershellOffensiveScriptBlockRule) ID() string { return "powershell-offensive-scriptblock" }

func (powershellOffensiveScriptBlockRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventPowerShellScript,
		model.EventPowerShellHistoryCommand,
		model.EventPowerShellTranscript,
	}}
}

type psOffensiveSignature struct {
	framework  string
	marker     string
	techniques []string
}

// Unmistakable offensive PowerShell framework signatures that catch renamed
// scripts (such as PowerView.ps1 saved under an innocuous filename) while
// avoiding false positives on routine administrative PowerShell scripts.
var psOffensiveSignatures = []psOffensiveSignature{
	{framework: "PowerView / PowerSploit", marker: "powersploit file: powerview", techniques: []string{"T1059.001", "T1087.002"}},
	{framework: "PowerView / PowerSploit", marker: "powerview.user.raw", techniques: []string{"T1059.001", "T1087.002"}},
	{framework: "PowerView / PowerSploit", marker: "powerview.computer.raw", techniques: []string{"T1059.001", "T1087.002"}},
	{framework: "PowerView / PowerSploit", marker: "powerview.domainobject", techniques: []string{"T1059.001", "T1087.002"}},
	{framework: "PowerView / PowerSploit", marker: "powerview.ps1", techniques: []string{"T1059.001", "T1087.002"}},
	{framework: "PowerSploit Invoke-Mimikatz", marker: "invoke-mimikatz", techniques: []string{"T1059.001", "T1003.001"}},
	{framework: "PowerSploit Invoke-Kerberoast", marker: "invoke-kerberoast", techniques: []string{"T1059.001", "T1558.003"}},
	{framework: "SharpHound / BloodHound", marker: "invoke-bloodhound", techniques: []string{"T1059.001", "T1087.002"}},
	{framework: "SharpHound / BloodHound", marker: "invoke-sharphound", techniques: []string{"T1059.001", "T1087.002"}},
	{framework: "PowerSploit ReflectivePEInjection", marker: "invoke-reflectivepeinjection", techniques: []string{"T1059.001", "T1055"}},
	{framework: "PowerSploit TokenManipulation", marker: "invoke-tokenmanipulation", techniques: []string{"T1059.001", "T1134"}},
	{framework: "PowerSploit Out-Minidump", marker: "out-minidump", techniques: []string{"T1059.001", "T1003.001"}},
	{framework: "PowerSploit Get-GPPPassword", marker: "get-gpppassword", techniques: []string{"T1059.001", "T1552.006"}},
	{framework: "PowerSploit Get-VaultCredential", marker: "get-vaultcredential", techniques: []string{"T1059.001", "T1555.004"}},
	{framework: "PowerUp", marker: "invoke-allchecks", techniques: []string{"T1059.001", "T1574"}},
	{framework: "Nishang Invoke-PowerShellTcp", marker: "invoke-powershelltcp", techniques: []string{"T1059.001", "T1071"}},
	{framework: "Inveigh", marker: "invoke-inveigh", techniques: []string{"T1059.001", "T1557.001"}},
	{framework: "Invoke-Rubeus", marker: "invoke-rubeus", techniques: []string{"T1059.001", "T1558"}},
	{framework: "Invoke-NinjaCopy", marker: "invoke-ninjacopy", techniques: []string{"T1059.001", "T1003.003"}},
	{framework: "Invoke-InternalMonologue", marker: "invoke-internalmonologue", techniques: []string{"T1059.001", "T1003"}},
	{framework: "Invoke-ConPtyShell", marker: "invoke-conptyshell", techniques: []string{"T1059.001", "T1071"}},
}

func matchOffensivePSScript(text string) (psOffensiveSignature, bool) {
	lower := strings.ToLower(text)
	if strings.TrimSpace(lower) == "" {
		return psOffensiveSignature{}, false
	}
	for _, sig := range psOffensiveSignatures {
		if strings.Contains(lower, sig.marker) {
			return sig, true
		}
	}
	return psOffensiveSignature{}, false
}

func (r powershellOffensiveScriptBlockRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, host, framework string }
	type group struct {
		host       string
		framework  string
		techniques []string
		markers    map[string]bool
		sources    map[string]bool
		events     []model.Event
		has4104    bool
	}
	groups := map[groupKey]*group{}
	var order []groupKey

	for _, e := range events {
		if e.EventType != model.EventPowerShellScript &&
			e.EventType != model.EventPowerShellHistoryCommand &&
			e.EventType != model.EventPowerShellTranscript {
			continue
		}
		text := firstNonEmptyStr(e.CommandLine, e.Extra["script_block_text"], e.Extra["message"])
		sig, ok := matchOffensivePSScript(text)
		if !ok {
			continue
		}
		k := groupKey{
			caseID:    e.CaseID,
			host:      strings.ToUpper(strings.TrimSpace(e.Host)),
			framework: sig.framework,
		}
		g := groups[k]
		if g == nil {
			g = &group{
				host:       strings.TrimSpace(e.Host),
				framework:  sig.framework,
				techniques: sig.techniques,
				markers:    map[string]bool{},
				sources:    map[string]bool{},
			}
			groups[k] = g
			order = append(order, k)
		}
		if g.host == "" && strings.TrimSpace(e.Host) != "" {
			g.host = strings.TrimSpace(e.Host)
		}
		g.events = append(g.events, e)
		g.markers[sig.marker] = true
		g.sources[e.EventType] = true
		if e.EventType == model.EventPowerShellScript {
			g.has4104 = true
		}
	}

	sort.Slice(order, func(i, j int) bool {
		if order[i].caseID != order[j].caseID {
			return order[i].caseID < order[j].caseID
		}
		if order[i].host != order[j].host {
			return order[i].host < order[j].host
		}
		return order[i].framework < order[j].framework
	})

	var out []model.Finding
	for _, k := range order {
		g := groups[k]
		sortEventsChrono(g.events)
		conf := model.ConfidenceMedium
		if g.has4104 {
			conf = model.ConfidenceHigh
		}
		title := fmt.Sprintf("Offensive PowerShell framework observed in script telemetry: %s on %s", g.framework, orDash(g.host))
		desc := fmt.Sprintf(
			"PowerShell telemetry (%s) on host %s recorded %d block/command event(s) matching known offensive framework %q (signatures: %s; %s to %s). "+
				"Script-block content matching detects offensive tooling such as PowerView/PowerSploit even when the script file has been renamed to evade filename checks.",
			strings.Join(sortedKeys(g.sources), ", "), orDash(g.host), len(g.events),
			g.framework, strings.Join(sortedKeys(g.markers), ", "),
			fmtTime(g.events[0].Timestamp), fmtTime(g.events[len(g.events)-1].Timestamp))
		out = append(out, newFinding(k.caseID, r.ID(), title, model.SeverityHigh, conf, desc, g.techniques, capEvents(g.events)))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 2: external-ftp-exfiltration ----------

type externalFTPExfiltrationRule struct{}

func (externalFTPExfiltrationRule) ID() string { return "external-ftp-exfiltration" }

func (externalFTPExfiltrationRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventNetworkConnection,
		model.EventFileZillaServerEntry,
	}}
}

const (
	ftpExfilMinBytes = 5 << 20 // 5 MiB outbound upload threshold
	ftpExfilMinRatio = 5       // outbound bytes must be >= 5x inbound bytes
)

func isPublicIPv4OrV6(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	// Exclude CGNAT 100.64.0.0/10 and documentation ranges.
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return false
		}
	}
	return true
}

func (r externalFTPExfiltrationRule) Evaluate(events []model.Event) []model.Finding {
	type ipKey struct{ caseID, ip string }
	ftpControlByIP := map[ipKey][]model.Event{}
	filezillaByIP := map[ipKey][]model.Event{}
	uploadsByIP := map[ipKey][]model.Event{}
	uploadBytesByIP := map[ipKey]int64{}

	for _, e := range events {
		switch e.EventType {
		case model.EventFileZillaServerEntry:
			dest := strings.TrimSpace(firstNonEmptyStr(e.NetworkDest, e.Extra["server_ipv4"], e.Extra["server_host"]))
			if !isPublicIPv4OrV6(dest) {
				continue
			}
			k := ipKey{e.CaseID, dest}
			filezillaByIP[k] = append(filezillaByIP[k], e)

		case model.EventNetworkConnection:
			if e.ArtifactType != "" && e.ArtifactType != model.ArtifactNetworkCapture {
				continue
			}
			dest := strings.TrimSpace(e.NetworkDest)
			if !isPublicIPv4OrV6(dest) {
				continue
			}
			k := ipKey{e.CaseID, dest}
			if e.NetworkDestPort == 21 {
				ftpControlByIP[k] = append(ftpControlByIP[k], e)
			}
			sent, errS := strconv.ParseInt(strings.TrimSpace(e.Extra["bytes_to_server"]), 10, 64)
			recv, _ := strconv.ParseInt(strings.TrimSpace(e.Extra["bytes_to_client"]), 10, 64)
			if errS == nil && sent >= ftpExfilMinBytes && (recv == 0 || sent >= recv*ftpExfilMinRatio) {
				uploadsByIP[k] = append(uploadsByIP[k], e)
				uploadBytesByIP[k] += sent
			}
		}
	}

	var keys []ipKey
	for k := range uploadsByIP {
		if len(ftpControlByIP[k]) > 0 || len(filezillaByIP[k]) > 0 {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].caseID != keys[j].caseID {
			return keys[i].caseID < keys[j].caseID
		}
		return keys[i].ip < keys[j].ip
	})

	var out []model.Finding
	for _, k := range keys {
		var combined []model.Event
		combined = append(combined, uploadsByIP[k]...)
		combined = append(combined, ftpControlByIP[k]...)
		combined = append(combined, filezillaByIP[k]...)
		sortEventsChrono(combined)

		var corrob []string
		if len(ftpControlByIP[k]) > 0 {
			corrob = append(corrob, fmt.Sprintf("%d FTP control connection(s) on port 21", len(ftpControlByIP[k])))
		}
		if len(filezillaByIP[k]) > 0 {
			var users []string
			seenUser := map[string]bool{}
			for _, fz := range filezillaByIP[k] {
				u := strings.TrimSpace(firstNonEmptyStr(fz.User, fz.Extra["server_username"]))
				if u != "" && !seenUser[u] {
					seenUser[u] = true
					users = append(users, u)
				}
			}
			sort.Strings(users)
			if len(users) > 0 {
				corrob = append(corrob, fmt.Sprintf("FileZilla client entry (user: %s)", strings.Join(users, ", ")))
			} else {
				corrob = append(corrob, "FileZilla client entry")
			}
		}

		totalMB := float64(uploadBytesByIP[k]) / (1024 * 1024)
		title := fmt.Sprintf("Large outbound FTP data exfiltration (%.1f MiB) to external host %s", totalMB, k.ip)
		desc := fmt.Sprintf(
			"Network capture recorded %.1f MiB (%d bytes) of asymmetric outbound data transfer to public IP %s across %d data flow(s), corroborated by %s. "+
				"Large one-way outbound uploads paired with FTP control traffic or FileZilla client artifacts strongly indicate bulk data exfiltration over an alternative protocol.",
			totalMB, uploadBytesByIP[k], k.ip, len(uploadsByIP[k]), strings.Join(corrob, " and "))
		out = append(out, newFinding(k.caseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1048.003", "T1041"}, capEvents(combined)))
	}
	sortExtFindings(out)
	return out
}

// ---------- Rule 3: process-memory-credential-dump ----------

type processMemoryCredentialDumpRule struct{}

func (processMemoryCredentialDumpRule) ID() string { return "process-memory-credential-dump" }

func (processMemoryCredentialDumpRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventFilesystemCreated,
		model.EventUsnCreate,
		model.EventLnkTargetCreated,
		model.EventLnkTargetModified,
		model.EventLnkTargetAccessed,
		model.EventAmcacheApplication,
		model.EventUserAssistActivity,
		model.EventPrefetchExecution,
		model.EventProcessCreate,
		model.EventServiceInstall,
	}}
}

// comsvcsMiniDumpCmdRe matches rundll32/LOLBin invocations of comsvcs.dll
// MiniDump (or export ordinal #24) regardless of optional commas, quotes, or
// spaces/tabs between comsvcs.dll and MiniDump/#24.
var comsvcsMiniDumpCmdRe = regexp.MustCompile(`(?i)\bcomsvcs(?:\.dll)?[\s,"']*(?:minidump|#24\b)`)

func isCrashDumpNoisePath(pathLower string) bool {
	return strings.Contains(pathLower, `\windows\minidump\`) ||
		strings.Contains(pathLower, `\crashdumps\`) ||
		strings.Contains(pathLower, `\wer\reportarchive\`) ||
		strings.Contains(pathLower, `\wer\reportqueue\`) ||
		strings.Contains(pathLower, `\livekernelreports\`)
}

func matchExplicitCredentialDumpFile(path string) (string, bool) {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(path), "/", `\`))
	if norm == "" || isCrashDumpNoisePath(norm) {
		return "", false
	}
	base := strings.TrimSuffix(strings.ToLower(winPathBase(norm)), ".lnk")
	if !strings.HasSuffix(base, ".dmp") {
		return "", false
	}
	switch {
	case strings.Contains(base, "lsass"):
		return "LSASS memory dump (" + winPathBase(path) + ")", true
	case strings.Contains(base, "keepass"):
		return "KeePass process memory dump (" + winPathBase(path) + ", CVE-2023-32784)", true
	default:
		return "", false
	}
}

func isProcessHackerArtifact(e model.Event) bool {
	for _, s := range []string{e.ProcessName, e.ProcessPath, e.FilePath, e.Extra["application_name"], e.Extra["decoded_name"], e.Extra["service_name"]} {
		l := strings.ToLower(strings.TrimSpace(s))
		if strings.Contains(l, "kprocesshacker") || strings.Contains(l, "processhacker") {
			return true
		}
	}
	return false
}

func isPIDOrGenericUserDumpFile(path string) (string, bool) {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(path), "/", `\`))
	if norm == "" || isCrashDumpNoisePath(norm) {
		return "", false
	}
	base := strings.TrimSuffix(strings.ToLower(winPathBase(norm)), ".lnk")
	if !strings.HasSuffix(base, ".dmp") {
		return "", false
	}
	return winPathBase(path), true
}

func (r processMemoryCredentialDumpRule) Evaluate(events []model.Event) []model.Finding {
	type caseKey struct{ caseID string }
	phByCase := map[caseKey][]model.Event{}
	kdbxByCase := map[caseKey][]model.Event{}
	explicitByCase := map[caseKey][]model.Event{}
	explicitLabels := map[caseKey]map[string]bool{}
	genericDumpsByCase := map[caseKey][]model.Event{}
	genericDumpNames := map[caseKey]map[string]bool{}

	for _, e := range events {
		ck := caseKey{e.CaseID}
		if isProcessHackerArtifact(e) {
			phByCase[ck] = append(phByCase[ck], e)
		}
		if e.CommandLine != "" && comsvcsMiniDumpCmdRe.MatchString(e.CommandLine) {
			explicitByCase[ck] = append(explicitByCase[ck], e)
			if explicitLabels[ck] == nil {
				explicitLabels[ck] = map[string]bool{}
			}
			explicitLabels[ck]["comsvcs.dll MiniDump LSASS credential dump command"] = true
			continue
		}
		for _, cand := range []string{e.FilePath, e.Extra["target_path"], e.Extra["local_base_path"]} {
			cl := strings.ToLower(strings.TrimSpace(cand))
			if cl == "" {
				continue
			}
			if strings.HasSuffix(strings.TrimSuffix(cl, ".lnk"), ".kdbx") {
				kdbxByCase[ck] = append(kdbxByCase[ck], e)
			}
			if label, ok := matchExplicitCredentialDumpFile(cand); ok {
				explicitByCase[ck] = append(explicitByCase[ck], e)
				if explicitLabels[ck] == nil {
					explicitLabels[ck] = map[string]bool{}
				}
				explicitLabels[ck][label] = true
				break
			}
			if dname, ok := isPIDOrGenericUserDumpFile(cand); ok {
				genericDumpsByCase[ck] = append(genericDumpsByCase[ck], e)
				if genericDumpNames[ck] == nil {
					genericDumpNames[ck] = map[string]bool{}
				}
				genericDumpNames[ck][dname] = true
				break
			}
		}
	}

	seenCases := map[caseKey]bool{}
	var order []caseKey
	for ck := range explicitByCase {
		if !seenCases[ck] {
			seenCases[ck] = true
			order = append(order, ck)
		}
	}
	for ck := range genericDumpsByCase {
		if len(phByCase[ck]) > 0 && !seenCases[ck] {
			seenCases[ck] = true
			order = append(order, ck)
		}
	}
	sort.Slice(order, func(i, j int) bool { return order[i].caseID < order[j].caseID })

	var out []model.Finding
	for _, ck := range order {
		var combined []model.Event
		combined = append(combined, explicitByCase[ck]...)
		if len(phByCase[ck]) > 0 {
			combined = append(combined, phByCase[ck]...)
			combined = append(combined, genericDumpsByCase[ck]...)
		}
		if len(kdbxByCase[ck]) > 0 {
			combined = append(combined, kdbxByCase[ck]...)
		}
		sortEventsChrono(combined)

		host := ""
		for _, ev := range combined {
			if strings.TrimSpace(ev.Host) != "" {
				host = strings.TrimSpace(ev.Host)
				break
			}
		}
		var details []string
		if lbls := sortedKeys(explicitLabels[ck]); len(lbls) > 0 {
			details = append(details, strings.Join(lbls, ", "))
		}
		if len(phByCase[ck]) > 0 {
			details = append(details, fmt.Sprintf("ProcessHacker/kprocesshacker telemetry (%d event(s))", len(phByCase[ck])))
		}
		if names := sortedKeys(genericDumpNames[ck]); len(names) > 0 && len(phByCase[ck]) > 0 {
			if len(names) > 5 {
				names = names[:5]
			}
			details = append(details, "user dump file(s): "+strings.Join(names, ", "))
		}
		if len(kdbxByCase[ck]) > 0 {
			details = append(details, "KeePass database (.kdbx) activity")
		}

		conf := model.ConfidenceMedium
		if len(explicitByCase[ck]) > 0 || (len(phByCase[ck]) > 0 && len(kdbxByCase[ck]) > 0) {
			conf = model.ConfidenceHigh
		}
		title := fmt.Sprintf("Process memory credential dump activity observed on %s", orDash(host))
		desc := fmt.Sprintf(
			"Host artifacts recorded process-memory credential dumping indicators (%s). "+
				"Creating LSASS or KeePass process memory dumps (or running ProcessHacker/kprocesshacker.sys alongside user-space .dmp files) strongly indicates credential harvesting such as LSASS dumping or KeePass master-password extraction (CVE-2023-32784).",
			strings.Join(details, "; "))
		out = append(out, newFinding(ck.caseID, r.ID(), title, model.SeverityHigh, conf, desc, []string{"T1003", "T1003.001", "T1555.005"}, capEvents(combined)))
	}
	sortExtFindings(out)
	return out
}

func init() {
	ruleDocs["powershell-offensive-scriptblock"] = RuleDoc{
		Title:          "Offensive PowerShell framework observed in script telemetry",
		Detects:        "PowerShell Script Block (4104), ConsoleHost history, or transcript telemetry containing unmistakable offensive framework signatures (PowerView/PowerSploit, Invoke-Mimikatz, Invoke-Kerberoast, Invoke-BloodHound/Invoke-SharpHound, Invoke-ReflectivePEInjection, Invoke-TokenManipulation, Out-Minidump, Get-GPPPassword, Get-VaultCredential, PowerUp Invoke-AllChecks, Nishang Invoke-PowerShellTcp, Inveigh, Invoke-Rubeus, Invoke-NinjaCopy, Invoke-InternalMonologue, or Invoke-ConPtyShell).",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Framework signature captured directly in PowerShell Event 4104 Script Block Logging (confidence to high)",
		},
		Basis:      "Content-based framework signature matching detects renamed offensive scripts that evade filename-only checks while keeping false positives near zero on legitimate administrative PowerShell.",
		Techniques: []string{"T1059.001", "T1087.002"},
	}

	ruleDocs["external-ftp-exfiltration"] = RuleDoc{
		Title:          "Large outbound FTP data exfiltration to external host",
		Detects:        "Network capture flows transferring >= 5 MiB asymmetrically outbound (outbound >= 5x inbound) to a public IP address corroborated by FTP control traffic (port 21) or a FileZilla client entry targeting the same external IP.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceHigh,
		MaxConfidence:  model.ConfidenceHigh,
		Basis:          "Requiring both a large one-way outbound upload to a public IP and corroboration from FTP control or FileZilla client artifacts distinguishes bulk FTP exfiltration from routine web traffic.",
		Techniques:     []string{"T1048.003", "T1041"},
	}

	ruleDocs["process-memory-credential-dump"] = RuleDoc{
		Title:          "Process memory credential dump activity observed",
		Detects:        "LSASS or KeePass process memory dump files (lsass*.dmp, keepass*.dmp), rundll32 comsvcs.dll MiniDump/#24 process-creation commands, or ProcessHacker/kprocesshacker.sys telemetry corroborated by user-space .dmp file artifacts outside standard Windows crash-dump directories.",
		BaseSeverity:   model.SeverityHigh,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Explicit LSASS/KeePass dump filename, comsvcs.dll MiniDump/#24 command, or ProcessHacker paired with KeePass .kdbx activity (confidence to high)",
		},
		Basis:      "Excluding Windows Error Reporting and Minidump/CrashDumps paths prevents routine crash-dump false positives while catching LSASS (including comsvcs.dll MiniDump/#24) and KeePass (CVE-2023-32784) credential dumps.",
		Techniques: []string{"T1003", "T1003.001", "T1555.005"},
	}

	ruleDocs["double-extension-masquerading"] = RuleDoc{
		Title:          "Double-extension executable masquerading as document or media file",
		Detects:        "Executable or script filenames carrying a deceptive document/media extension before an executable suffix (such as .pdf.exe, .docx.exe, .xlsx.exe, .jpg.exe, .pdf.scr, .pdf.js, .pdf.vbs, .pdf.bat, .pdf.hta) in browser downloads, execution telemetry (process creation, Prefetch, UserAssist, MuiCache), shortcuts, or file-creation records.",
		BaseSeverity:   model.SeverityMedium,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Escalates: []string{
			"Observed in execution telemetry (process creation, Prefetch, UserAssist, or MuiCache) rather than download or file creation alone (severity and confidence to high)",
		},
		Basis:      "Appending an executable extension after a document or image extension is a classic social-engineering masquerading technique (MITRE T1036.007) that rarely occurs in legitimate software outside OS component manifests.",
		Techniques: []string{"T1036.007"},
	}
}

// ---------- Rule 4: double-extension-masquerading ----------

type doubleExtensionMasqueradingRule struct{}

func (doubleExtensionMasqueradingRule) ID() string { return "double-extension-masquerading" }

func (doubleExtensionMasqueradingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventBrowserDownload,
		model.EventProcessCreate,
		model.EventPrefetchExecution,
		model.EventUserAssistActivity,
		model.EventMUICacheEntry,
		model.EventLnkTargetCreated,
		model.EventLnkTargetModified,
		model.EventLnkTargetAccessed,
		model.EventFileCreate,
		model.EventFilesystemCreated,
	}}
}

var (
	masqueradeDocExts = map[string]bool{
		".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
		".ppt": true, ".pptx": true, ".rtf": true, ".txt": true, ".csv": true,
		".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".bmp": true,
		".mp3": true, ".mp4": true, ".mov": true, ".avi": true,
	}
	masqueradeExecExts = map[string]bool{
		".exe": true, ".scr": true, ".bat": true, ".cmd": true, ".com": true,
		".pif": true, ".vbs": true, ".vbe": true, ".js": true, ".jse": true,
		".hta": true, ".wsf": true, ".ps1": true, ".msi": true,
	}
)

func isDoubleExtensionMasquerade(rawPath string) (string, bool) {
	p := strings.TrimSpace(strings.Trim(rawPath, `"'`))
	if p == "" {
		return "", false
	}
	low := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	if strings.Contains(low, `\windows\winsxs\`) || strings.Contains(low, `\windows\servicing\`) {
		return "", false
	}
	base := low
	if idx := strings.LastIndexByte(base, '\\'); idx >= 0 {
		base = base[idx+1:]
	}
	// Strip Prefetch hash suffix (e.g. IMF-INFO.PDF.EXE-1234ABCD.pf).
	if strings.HasSuffix(base, ".pf") {
		if dash := strings.LastIndexByte(base, '-'); dash > 0 {
			base = base[:dash]
		}
	}
	dot2 := strings.LastIndexByte(base, '.')
	if dot2 <= 0 {
		return "", false
	}
	ext2 := base[dot2:]
	if !masqueradeExecExts[ext2] {
		return "", false
	}
	stem := base[:dot2]
	dot1 := strings.LastIndexByte(stem, '.')
	if dot1 <= 0 {
		return "", false
	}
	ext1 := stem[dot1:]
	if !masqueradeDocExts[ext1] {
		return "", false
	}
	origBase := p
	if idx := strings.LastIndexAny(origBase, `\/`); idx >= 0 {
		origBase = origBase[idx+1:]
	}
	return origBase, true
}

func (r doubleExtensionMasqueradingRule) Evaluate(events []model.Event) []model.Finding {
	type key struct{ host, base string }
	groups := map[key][]model.Event{}
	displayName := map[key]string{}
	executed := map[key]bool{}

	for _, e := range events {
		cands := []string{e.FilePath, e.ProcessPath, e.ProcessName, e.Extra["target_path"], e.Extra["url"]}
		for _, c := range cands {
			name, ok := isDoubleExtensionMasquerade(c)
			if !ok {
				continue
			}
			k := key{host: strings.ToLower(e.Host), base: strings.ToLower(name)}
			groups[k] = append(groups[k], e)
			if displayName[k] == "" {
				displayName[k] = name
			}
			switch e.EventType {
			case model.EventProcessCreate, model.EventPrefetchExecution, model.EventUserAssistActivity, model.EventMUICacheEntry:
				executed[k] = true
			}
			break
		}
	}

	keys := make([]key, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].host != keys[j].host {
			return keys[i].host < keys[j].host
		}
		return keys[i].base < keys[j].base
	})

	var out []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sort.SliceStable(evs, func(i, j int) bool { return evs[i].Timestamp.Before(evs[j].Timestamp) })
		name := displayName[k]
		sev, conf := model.SeverityMedium, model.ConfidenceMedium
		statusNote := "observed in file/download telemetry"
		if executed[k] {
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
			statusNote = "observed in execution telemetry"
		}
		arts := map[string]bool{}
		for _, ev := range evs {
			if ev.ArtifactType != "" {
				arts[ev.ArtifactType] = true
			}
		}
		artList := make([]string, 0, len(arts))
		for a := range arts {
			artList = append(artList, a)
		}
		sort.Strings(artList)
		title := fmt.Sprintf("Double-extension executable masquerading: %s", name)
		desc := fmt.Sprintf(
			"File %q uses a deceptive document/media extension followed by an executable suffix and was %s (%d event(s) across %s). "+
				"Double extensions are commonly used in phishing and social-engineering lures to disguise executables as benign documents (MITRE T1036.007).",
			name, statusNote, len(evs), strings.Join(artList, ", "))
		out = append(out, newFinding(evs[0].CaseID, r.ID(), title, sev, conf, desc, []string{"T1036.007"}, capEvents(evs)))
	}
	return out
}
