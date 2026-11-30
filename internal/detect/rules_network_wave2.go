package detect

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

func networkWave2Rules() []Rule {
	return []Rule{
		networkCleartextProtocolOrFTPExfilRule{},
		networkICMPTunnelingOrARPSpoofRule{},
		networkDCERPCLateralOrDCSyncWireRule{},
	}
}

// ---------- Rule 1: network-cleartext-protocol-or-ftp-exfil ----------

type networkCleartextProtocolOrFTPExfilRule struct{}

func (networkCleartextProtocolOrFTPExfilRule) ID() string {
	return "network-cleartext-protocol-or-ftp-exfil"
}

func (networkCleartextProtocolOrFTPExfilRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkFileTransfer, model.EventNetworkConnection}}
}

var riskyTransferExts = map[string]bool{
	".exe": true, ".dll": true, ".ps1": true, ".vbs": true, ".js": true, ".jse": true,
	".hta": true, ".bat": true, ".cmd": true, ".scr": true, ".msi": true, ".iso": true,
	".lnk": true, ".zip": true, ".7z": true, ".rar": true, ".tar": true, ".gz": true,
	".tgz": true, ".sql": true, ".dit": true, ".dmp": true, ".kdbx": true,
}

func (r networkCleartextProtocolOrFTPExfilRule) Evaluate(events []model.Event) []model.Finding {
	seen := make(map[string]bool)
	var findings []model.Finding

	for _, e := range events {
		switch e.EventType {
		case model.EventNetworkFileTransfer:
			if strings.ToLower(e.Extra["application"]) != "ftp" {
				continue
			}
			cmd := strings.ToUpper(e.Extra["ftp_command"])
			fn := strings.TrimSpace(e.Extra["ftp_arg"])
			if fn == "" {
				fn = strings.TrimSpace(e.FilePath)
			}
			ext := strings.ToLower(filepath.Ext(fn))
			extDst := e.NetworkDest != "" && !isPrivateOrLocalIP(e.NetworkDest)

			var sev, conf, desc string
			var techs []string
			if cmd == "STOR" || cmd == "APPE" {
				sev, conf = model.SeverityMedium, model.ConfidenceMedium
				if extDst || riskyTransferExts[ext] {
					sev, conf = model.SeverityHigh, model.ConfidenceHigh
				}
				techs = []string{"T1048.003", "T1040"}
				desc = fmt.Sprintf(
					"Cleartext FTP upload (%s %q, user %s) from %s to %s:%d. Uploading data over unencrypted FTP (especially archives/dumps or to external hosts) indicates potential exfiltration (T1048.003).",
					cmd, orDash(fn), orDash(e.User), orDash(e.NetworkSource), orDash(e.NetworkDest), e.NetworkDestPort)
			} else if cmd == "RETR" && (riskyTransferExts[ext] || extDst) {
				sev, conf = model.SeverityMedium, model.ConfidenceMedium
				if riskyTransferExts[ext] && extDst {
					sev, conf = model.SeverityHigh, model.ConfidenceHigh
				}
				techs = []string{"T1105", "T1040"}
				desc = fmt.Sprintf(
					"Cleartext FTP download (%s %q, user %s) from %s to %s:%d. Retrieving executable, script, or archive payloads over unencrypted FTP indicates tool staging (T1105).",
					cmd, orDash(fn), orDash(e.User), orDash(e.NetworkSource), orDash(e.NetworkDest), e.NetworkDestPort)
			} else {
				continue
			}

			dk := fmt.Sprintf("ftp|%s|%s|%s|%s|%s", e.CaseID, e.NetworkSource, e.NetworkDest, cmd, strings.ToLower(fn))
			if seen[dk] {
				continue
			}
			seen[dk] = true
			title := fmt.Sprintf("Cleartext FTP %s transfer (%s) between %s and %s", cmd, orDash(fn), orDash(e.NetworkSource), orDash(e.NetworkDest))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf, desc, techs, []model.Event{e}))

		case model.EventNetworkConnection:
			if strings.ToLower(e.Extra["application"]) != "smtp" {
				continue
			}
			att := strings.TrimSpace(e.Extra["smtp_attachment"])
			if att == "" {
				continue
			}
			ext := strings.ToLower(filepath.Ext(att))
			if !riskyTransferExts[ext] {
				continue
			}
			dk := fmt.Sprintf("smtp|%s|%s|%s|%s", e.CaseID, e.NetworkSource, e.NetworkDest, strings.ToLower(att))
			if seen[dk] {
				continue
			}
			seen[dk] = true
			sev, conf := model.SeverityMedium, model.ConfidenceMedium
			if e.NetworkDest != "" && !isPrivateOrLocalIP(e.NetworkDest) {
				sev = model.SeverityHigh
			}
			title := fmt.Sprintf("SMTP mail with high-risk attachment %q (%s -> %s)", att, orDash(e.NetworkSource), orDash(e.NetworkDest))
			desc := fmt.Sprintf(
				"Observed SMTP transaction from %s to %s (MAIL FROM: %s, RCPT TO: %s, Subject: %q) carrying attachment %q. Executable, script, or archive email attachments indicate phishing delivery or SMTP exfiltration.",
				orDash(e.NetworkSource), orDash(e.NetworkDest), orDash(e.Extra["smtp_mailfrom"]), orDash(e.Extra["smtp_rcptto"]), orDash(e.Extra["smtp_subject"]), att)
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf, desc, []string{"T1566.001", "T1048.003"}, []model.Event{e}))
		}
	}
	return findings
}

// ---------- Rule 2: network-icmp-tunneling-or-arp-spoof ----------

type networkICMPTunnelingOrARPSpoofRule struct{}

func (networkICMPTunnelingOrARPSpoofRule) ID() string { return "network-icmp-tunneling-or-arp-spoof" }

func (networkICMPTunnelingOrARPSpoofRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}}
}

func (r networkICMPTunnelingOrARPSpoofRule) Evaluate(events []model.Event) []model.Finding {
	seen := make(map[string]bool)
	var findings []model.Finding

	for _, e := range byType(events, model.EventNetworkConnection) {
		app := strings.ToLower(e.Extra["application"])
		switch app {
		case "arp":
			if e.Extra["arp_conflict"] != "true" {
				continue
			}
			dk := fmt.Sprintf("arp|%s|%s|%s|%s", e.CaseID, e.NetworkSource, e.Extra["arp_previous_mac"], e.Extra["arp_mac"])
			if seen[dk] {
				continue
			}
			seen[dk] = true
			title := fmt.Sprintf("Potential ARP spoofing conflict for IP %s (%s -> %s)", orDash(e.NetworkSource), orDash(e.Extra["arp_previous_mac"]), orDash(e.Extra["arp_mac"]))
			desc := fmt.Sprintf(
				"IP address %s changed Ethernet MAC ownership on the wire from %s to %s (ARP %s). Multiple MAC addresses claiming the same IP is a primary indicator of ARP spoofing / Adversary-in-the-Middle interception (T1557.002).",
				orDash(e.NetworkSource), orDash(e.Extra["arp_previous_mac"]), orDash(e.Extra["arp_mac"]), orDash(e.Extra["arp_opcode"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh, desc, []string{"T1557.002"}, []model.Event{e}))

		case "icmp":
			maxPay, _ := strconv.Atoi(e.Extra["icmp_max_payload"])
			reqs, _ := strconv.ParseUint(e.Extra["icmp_echo_requests"], 10, 64)
			totalB, _ := strconv.ParseUint(e.Extra["icmp_total_bytes"], 10, 64)
			uniq, _ := strconv.Atoi(e.Extra["icmp_unique_payloads"])
			if maxPay < 128 {
				continue
			}
			if reqs < 5 && uniq < 4 && totalB < 4096 {
				continue
			}
			dk := fmt.Sprintf("icmp|%s|%s|%s", e.CaseID, e.NetworkSource, e.NetworkDest)
			if seen[dk] {
				continue
			}
			seen[dk] = true
			sev, conf := model.SeverityMedium, model.ConfidenceMedium
			if maxPay >= 256 || totalB >= 32768 || (uniq >= 5 && !isPrivateOrLocalIP(e.NetworkDest)) {
				sev, conf = model.SeverityHigh, model.ConfidenceHigh
			}
			title := fmt.Sprintf("Potential ICMP tunneling between %s and %s (max payload %d bytes)", orDash(e.NetworkSource), orDash(e.NetworkDest), maxPay)
			desc := fmt.Sprintf(
				"Observed ICMP Echo activity between %s and %s carrying oversized/varying payloads (requests=%d, max_payload=%d bytes, total=%d bytes, unique_payloads=%d). Standard ping uses fixed 32-56 byte payloads; oversized varying ICMP payloads indicate covert C2 or exfiltration tunneling (T1095 / T1048.003).",
				orDash(e.NetworkSource), orDash(e.NetworkDest), reqs, maxPay, totalB, uniq)
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf, desc, []string{"T1095", "T1048.003"}, []model.Event{e}))
		}
	}
	return findings
}

// ---------- Rule 3: network-dcerpc-lateral-or-dcsync-wire ----------

type networkDCERPCLateralOrDCSyncWireRule struct{}

func (networkDCERPCLateralOrDCSyncWireRule) ID() string {
	return "network-dcerpc-lateral-or-dcsync-wire"
}

func (networkDCERPCLateralOrDCSyncWireRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}}
}

func (r networkDCERPCLateralOrDCSyncWireRule) Evaluate(events []model.Event) []model.Finding {
	type group struct {
		caseID string
		src    string
		dst    string
		iface  string
		ops    map[string]bool
		sev    string
		conf   string
		techs  []string
		events []model.Event
	}
	groups := make(map[string]*group)
	var keys []string

	sevRank := map[string]int{model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3, model.SeverityCritical: 4}

	for _, e := range byType(events, model.EventNetworkConnection) {
		if strings.ToLower(e.Extra["application"]) != "dcerpc" {
			continue
		}
		iface := strings.ToUpper(strings.TrimSpace(e.Extra["dcerpc_interface"]))
		op := strings.TrimSpace(e.Extra["dcerpc_operation"])

		var sev, conf string
		var techs []string
		switch iface {
		case "DRSUAPI":
			if op == "IDL_DRSGetNCChanges" {
				sev, conf = model.SeverityCritical, model.ConfidenceHigh
			} else {
				sev, conf = model.SeverityHigh, model.ConfidenceMedium
			}
			techs = []string{"T1003.006"}
		case "EFSRPC":
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
			techs = []string{"T1187"}
		case "SVCCTL":
			if op == "RCreateServiceW" || op == "RCreateServiceA" || op == "RStartServiceW" {
				sev, conf = model.SeverityHigh, model.ConfidenceHigh
			} else {
				sev, conf = model.SeverityMedium, model.ConfidenceMedium
			}
			techs = []string{"T1569.002", "T1021.002"}
		case "ATSVC", "ITASKSCHEDULERSERVICE":
			if op == "SchRpcRegisterTask" || op == "NetrJobAdd" || op == "SchRpcRun" {
				sev, conf = model.SeverityHigh, model.ConfidenceHigh
			} else {
				sev, conf = model.SeverityMedium, model.ConfidenceMedium
			}
			techs = []string{"T1053.005", "T1021.002"}
		case "SPOOLSS", "SAMR", "WINREG", "LSARPC":
			sev, conf = model.SeverityMedium, model.ConfidenceMedium
			techs = []string{"T1021.002", "T1087.002"}
		default:
			continue
		}

		gk := fmt.Sprintf("%s|%s|%s|%s", e.CaseID, e.NetworkSource, e.NetworkDest, iface)
		g, ok := groups[gk]
		if !ok {
			g = &group{
				caseID: e.CaseID,
				src:    e.NetworkSource,
				dst:    e.NetworkDest,
				iface:  iface,
				ops:    make(map[string]bool),
				sev:    sev,
				conf:   conf,
				techs:  techs,
			}
			groups[gk] = g
			keys = append(keys, gk)
		}
		if sevRank[sev] > sevRank[g.sev] {
			g.sev = sev
			g.conf = conf
		}
		if op != "" {
			g.ops[op] = true
		}
		g.events = append(g.events, e)
	}

	sort.Strings(keys)
	var findings []model.Finding
	for _, k := range keys {
		g := groups[k]
		opList := make([]string, 0, len(g.ops))
		for op := range g.ops {
			opList = append(opList, op)
		}
		sort.Strings(opList)
		opSummary := "bind"
		if len(opList) > 0 {
			opSummary = strings.Join(opList, ", ")
		}

		title := fmt.Sprintf("Windows DCE/RPC %s activity (%s) from %s to %s", g.iface, opSummary, orDash(g.src), orDash(g.dst))
		desc := fmt.Sprintf(
			"Observed %d DCE/RPC PDU(s) targeting interface %s (operations: %s) from %s to %s. "+
				"Remote DRSUAPI (DCSync), EFSRPC (NTLM coercion), SVCCTL (remote service creation), and Task Scheduler RPC calls are primary lateral movement and AD credential theft mechanisms on the wire.",
			len(g.events), g.iface, opSummary, orDash(g.src), orDash(g.dst))
		findings = append(findings, newFinding(g.caseID, r.ID(), title, g.sev, g.conf, desc, g.techs, capEvents(g.events)))
	}
	return findings
}
