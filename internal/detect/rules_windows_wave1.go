package detect

import (
	"fmt"
	"sort"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/parsers/regpersist"
	"tracefall/internal/procclass"
)

func windowsWave1Rules() []Rule {
	return []Rule{
		smbAdminShareLateralMovementRule{},
		wmiPermanentSubscription5861Rule{},
		adShadowCredentials5136Rule{},
		adRBCDDelegation5136Rule{},
		adAdminSDHolderTampering5136Rule{},
		adGPOLinkAbuse5136Rule{},
		adSIDHistoryOrSPN5136Rule{},
		registryLSAWDigestTamperingRule{},
		registryAdvancedPersistenceRule{},
	}
}

// ---------- Rule 1: smb-admin-share-lateral-movement ----------

type smbAdminShareLateralMovementRule struct{}

func (smbAdminShareLateralMovementRule) ID() string { return "smb-admin-share-lateral-movement" }

func (smbAdminShareLateralMovementRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventSMBShareAccess}}
}

var (
	smbLateralPayloadExts = []string{
		".exe", ".dll", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".hta", ".msi", ".scr",
	}
	smbLateralPayloadTokens = []string{
		"psexesvc", "psexec", "paexec", "remcom", "csexec", "smbexec",
		"__output", "ntds.dit", "lsass.dmp", `\windows\temp\`, `\temp\`,
	}
	smbHighSignalPipes = map[string]bool{
		"svcctl":              true,
		"atsvc":               true,
		"psexesvc":            true,
		"remcom_communicaton": true,
		"csexecsvc":           true,
		"winreg":              true,
		"samr":                true,
		"lsarpc":              true,
		"drsuapi":             true,
		"efsrpc":              true,
		"spoolss":             true,
	}
)

func (r smbAdminShareLateralMovementRule) Evaluate(events []model.Event) []model.Finding {
	type smbGroupKey struct {
		host     string
		sourceIP string
		user     string
		share    string
		high     bool
	}
	groups := map[smbGroupKey][]model.Event{}
	groupReason := map[smbGroupKey]string{}

	for _, e := range byType(events, model.EventSMBShareAccess) {
		share := strings.TrimSpace(e.Extra["share_name"])
		shareUpper := strings.ToUpper(share)
		srcIP := strings.TrimSpace(e.NetworkSource)
		user := strings.TrimSpace(e.User)

		if isLocalOrEmptyIP(srcIP) {
			continue
		}
		if isMachineOrSystemAccount(user) {
			continue
		}

		isAdminShare := strings.HasSuffix(shareUpper, `\ADMIN$`) ||
			strings.HasSuffix(shareUpper, `\C$`) ||
			strings.HasSuffix(shareUpper, `\D$`) ||
			shareUpper == "ADMIN$" || shareUpper == "C$" || shareUpper == "D$"
		isIPCShare := strings.HasSuffix(shareUpper, `\IPC$`) || shareUpper == "IPC$"
		if !isAdminShare && !isIPCShare {
			continue
		}

		relTarget := strings.TrimSpace(firstNonEmpty(e.Extra["relative_target_name"], e.Extra["relative_target"]))
		relLower := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(relTarget, "/", `\`), `\`))

		high := false
		reason := ""
		switch e.EventID {
		case 5145:
			if isAdminShare && isSuspiciousAdminShareTarget(relLower) {
				high = true
				reason = fmt.Sprintf("accessed executable/staging object %q on administrative share %s", relTarget, share)
			} else if isIPCShare && isHighSignalNamedPipe(relLower) {
				high = true
				reason = fmt.Sprintf("accessed sensitive RPC/lateral-movement named pipe %q via %s", relTarget, share)
			} else {
				continue
			}
		case 5140:
			if !isAdminShare {
				continue
			}
			reason = fmt.Sprintf("connected remotely to administrative SMB share %s", share)
		default:
			if !isAdminShare {
				continue
			}
			reason = fmt.Sprintf("accessed administrative SMB share %s", share)
		}

		k := smbGroupKey{
			host:     e.Host,
			sourceIP: srcIP,
			user:     strings.ToLower(user),
			share:    shareUpper,
			high:     high,
		}
		groups[k] = append(groups[k], e)
		if groupReason[k] == "" {
			groupReason[k] = reason
		}
	}

	keys := make([]smbGroupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].host != keys[j].host {
			return keys[i].host < keys[j].host
		}
		if keys[i].sourceIP != keys[j].sourceIP {
			return keys[i].sourceIP < keys[j].sourceIP
		}
		if keys[i].share != keys[j].share {
			return keys[i].share < keys[j].share
		}
		return keys[i].user < keys[j].user
	})

	var findings []model.Finding
	for _, k := range keys {
		evs := groups[k]
		first := evs[0]
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		techniques := []string{"T1021.002"}
		if k.high {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
			techniques = []string{"T1021.002", "T1570"}
		}
		title := fmt.Sprintf("SMB administrative share lateral movement: %s accessed %s from %s",
			orDash(first.User), first.Extra["share_name"], first.NetworkSource)
		desc := fmt.Sprintf(
			"Account %s from remote IP %s %s on host %s (%d matching Security 5140/5145 event(s), first seen at %s). "+
				"Remote access to administrative shares or sensitive IPC$ named pipes is a primary indicator of SMB-based lateral movement (PsExec, WMIExec, SMBExec, Impacket).",
			orDash(first.User), first.NetworkSource, groupReason[k], orDash(first.Host), len(evs), fmtTime(first.Timestamp))
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, sev, conf, desc, techniques, evs))
	}
	return findings
}

func isLocalOrEmptyIP(ip string) bool {
	s := strings.TrimSpace(ip)
	return s == "" || s == "-" || s == "::1" || s == "127.0.0.1" || strings.EqualFold(s, "localhost")
}

func isSuspiciousAdminShareTarget(relLower string) bool {
	if relLower == "" || relLower == `\` {
		return false
	}
	for _, tok := range smbLateralPayloadTokens {
		if strings.Contains(relLower, tok) {
			return true
		}
	}
	for _, ext := range smbLateralPayloadExts {
		if strings.HasSuffix(relLower, ext) {
			return true
		}
	}
	return false
}

func isHighSignalNamedPipe(relLower string) bool {
	pipe := strings.TrimPrefix(relLower, `pipe\`)
	return smbHighSignalPipes[pipe]
}

// ---------- Rule 2: wmi-permanent-subscription-5861 ----------

type wmiPermanentSubscription5861Rule struct{}

func (wmiPermanentSubscription5861Rule) ID() string { return "wmi-permanent-subscription-5861" }

func (wmiPermanentSubscription5861Rule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventWMIActivity}}
}

func (r wmiPermanentSubscription5861Rule) Evaluate(events []model.Event) []model.Finding {
	type wmiKey struct {
		caseID  string
		host    string
		eventID int
		target  string
	}
	type wmiGroup struct {
		caseID string
		host   string
		evID   int
		target string
		events []model.Event
	}
	groups := map[wmiKey]*wmiGroup{}
	var order []wmiKey

	for _, e := range byType(events, model.EventWMIActivity) {
		if e.EventID != 5861 && e.EventID != 5859 {
			continue
		}
		if isStockWMISubscription(e) {
			continue
		}
		target := strings.TrimSpace(firstNonEmpty(e.Extra["consumer"], e.Extra["filter_name"], e.Extra["query"], e.Extra["possible_cause"], e.Extra["ess"], e.Extra["namespace"]))
		hostKey := strings.ToLower(strings.TrimSpace(e.Host))
		if i := strings.IndexByte(hostKey, '.'); i > 0 {
			hostKey = hostKey[:i]
		}
		k := wmiKey{caseID: e.CaseID, host: hostKey, eventID: e.EventID, target: strings.ToLower(target)}
		g, ok := groups[k]
		if !ok {
			g = &wmiGroup{caseID: e.CaseID, host: strings.TrimSpace(e.Host), evID: e.EventID, target: target}
			groups[k] = g
			order = append(order, k)
		}
		if len(strings.TrimSpace(e.Host)) > len(g.host) {
			g.host = strings.TrimSpace(e.Host)
		}
		g.events = append(g.events, e)
	}

	var findings []model.Finding
	for _, k := range order {
		g := groups[k]
		first := g.events[0]
		sev := model.SeverityHigh
		conf := model.ConfidenceHigh
		actionDesc := "permanent WMI event subscription binding (Event ID 5861)"
		if g.evID == 5859 {
			sev = model.SeverityMedium
			conf = model.ConfidenceMedium
			actionDesc = "permanent WMI event filter registration (Event ID 5859)"
		}
		title := fmt.Sprintf("WMI permanent event subscription registered on %s (Event %d)", orDash(g.host), g.evID)
		if len(g.events) > 1 {
			title = fmt.Sprintf("WMI permanent event subscription registered on %s (Event %d, %d observations)", orDash(g.host), g.evID, len(g.events))
		}
		desc := fmt.Sprintf(
			"WMI-Activity Operational logged %d %s event(s) starting at %s on host %s (user %s, namespace %s, details: %s). "+
				"Permanent WMI EventFilters and EventConsumers persist across reboots and execute payloads as SYSTEM.",
			len(g.events), actionDesc, fmtTime(first.Timestamp), orDash(g.host), orDash(first.User), orDash(first.Extra["namespace"]), orDash(g.target))
		findings = append(findings, newFinding(g.caseID, r.ID(), title, sev, conf, desc, []string{"T1546.003"}, g.events))
	}
	return findings
}

func isStockWMISubscription(e model.Event) bool {
	combined := strings.ToLower(strings.Join([]string{
		e.Extra["consumer"],
		e.Extra["possible_cause"],
		e.Extra["query"],
		e.Extra["filter_name"],
		e.Extra["ess"],
		e.Extra["operation"],
	}, " "))
	// Built-in Windows SCM and Build Verification Test WMI subscriptions.
	for _, benign := range []string{
		"scm event log consumer",
		"scm event log filter",
		"msft_scmeventlogevent",
		"bvtfilter",
		"bvtconsumer",
		"tslogonevents.vbs",
	} {
		if strings.Contains(combined, benign) {
			return true
		}
	}
	// NTEventLogEventConsumer alone (without script or command execution) is a
	// standard Windows event-logging consumer.
	if strings.Contains(combined, "nteventlogeventconsumer") &&
		!strings.Contains(combined, "commandlineeventconsumer") &&
		!strings.Contains(combined, "activescripteventconsumer") {
		return true
	}
	return false
}

// ---------- Rule 3: ad-shadow-credentials-5136 ----------

type adShadowCredentials5136Rule struct{}

func (adShadowCredentials5136Rule) ID() string { return "ad-shadow-credentials-5136" }

func (adShadowCredentials5136Rule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventDirectoryServiceModify}}
}

func (r adShadowCredentials5136Rule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventDirectoryServiceModify) {
		if !strings.EqualFold(strings.TrimSpace(e.Extra["attribute_name"]), "msDS-KeyCredentialLink") {
			continue
		}
		if isDSValueDeleted(e) {
			continue
		}
		title := fmt.Sprintf("AD Shadow Credentials (msDS-KeyCredentialLink) modified on %s", orDash(e.Extra["object_dn"]))
		desc := fmt.Sprintf(
			"Directory Service modification (Event ID 5136) added or updated msDS-KeyCredentialLink on %s at %s on host %s by %s. "+
				"Writing an attacker-controlled key credential to msDS-KeyCredentialLink enables PKINIT Kerberos authentication as the target account (Shadow Credentials).",
			orDash(e.Extra["object_dn"]), fmtTime(e.Timestamp), orDash(e.Host), orDash(e.User))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1556.006", "T1098"}, []model.Event{e}))
	}
	return findings
}

// ---------- Rule 4: ad-rbcd-delegation-5136 ----------

type adRBCDDelegation5136Rule struct{}

func (adRBCDDelegation5136Rule) ID() string { return "ad-rbcd-delegation-5136" }

func (adRBCDDelegation5136Rule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventDirectoryServiceModify}}
}

func (r adRBCDDelegation5136Rule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventDirectoryServiceModify) {
		if !strings.EqualFold(strings.TrimSpace(e.Extra["attribute_name"]), "msDS-AllowedToActOnBehalfOfOtherIdentity") {
			continue
		}
		if isDSValueDeleted(e) {
			continue
		}
		title := fmt.Sprintf("AD Resource-Based Constrained Delegation (RBCD) modified on %s", orDash(e.Extra["object_dn"]))
		desc := fmt.Sprintf(
			"Directory Service modification (Event ID 5136) updated msDS-AllowedToActOnBehalfOfOtherIdentity on %s at %s on host %s by %s. "+
				"Configuring RBCD allows an attacker-controlled computer account to impersonate privileged users to the target service via S4U2Self/S4U2Proxy.",
			orDash(e.Extra["object_dn"]), fmtTime(e.Timestamp), orDash(e.Host), orDash(e.User))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1134.001", "T1098"}, []model.Event{e}))
	}
	return findings
}

// ---------- Rule 5: ad-adminsdholder-tampering-5136 ----------

type adAdminSDHolderTampering5136Rule struct{}

func (adAdminSDHolderTampering5136Rule) ID() string { return "ad-adminsdholder-tampering-5136" }

func (adAdminSDHolderTampering5136Rule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventDirectoryServiceModify}}
}

func (r adAdminSDHolderTampering5136Rule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventDirectoryServiceModify) {
		dn := strings.TrimSpace(e.Extra["object_dn"])
		if !strings.Contains(strings.ToLower(dn), "cn=adminsdholder,") {
			continue
		}
		if isDSValueDeleted(e) {
			continue
		}
		attr := strings.TrimSpace(e.Extra["attribute_name"])
		sev := model.SeverityHigh
		if strings.EqualFold(attr, "nTSecurityDescriptor") {
			sev = model.SeverityCritical
		}
		title := fmt.Sprintf("AD AdminSDHolder container modified (%s) by %s", orDash(attr), orDash(e.User))
		desc := fmt.Sprintf(
			"Directory Service modification (Event ID 5136) altered attribute %s on %s at %s on host %s by %s. "+
				"SDProp propagates the AdminSDHolder ACL to all protected Active Directory accounts (including Domain Admins) every 60 minutes, creating durable domain persistence.",
			orDash(attr), dn, fmtTime(e.Timestamp), orDash(e.Host), orDash(e.User))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, model.ConfidenceHigh,
			desc, []string{"T1098", "T1484"}, []model.Event{e}))
	}
	return findings
}

// ---------- Rule 6: ad-gpo-link-abuse-5136 ----------

type adGPOLinkAbuse5136Rule struct{}

func (adGPOLinkAbuse5136Rule) ID() string { return "ad-gpo-link-abuse-5136" }

func (adGPOLinkAbuse5136Rule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventDirectoryServiceModify}}
}

var gpoAbuseAttrs = map[string]bool{
	"gplink":                   true,
	"gpcfilesyspath":           true,
	"gpcmachineextensionnames": true,
	"gpcuserextensionnames":    true,
}

func (r adGPOLinkAbuse5136Rule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventDirectoryServiceModify) {
		attr := strings.TrimSpace(e.Extra["attribute_name"])
		if !gpoAbuseAttrs[strings.ToLower(attr)] {
			continue
		}
		if isDSValueDeleted(e) {
			continue
		}
		conf := model.ConfidenceMedium
		val := strings.TrimSpace(e.Extra["attribute_value"])
		dnLower := strings.ToLower(e.Extra["object_dn"])
		if strings.EqualFold(attr, "gPCFileSysPath") && val != "" && !strings.Contains(strings.ToLower(val), `\sysvol\`) {
			conf = model.ConfidenceHigh
		} else if strings.Contains(dnLower, "ou=domain controllers,") {
			conf = model.ConfidenceHigh
		}
		title := fmt.Sprintf("Active Directory GPO attribute %s modified on %s", attr, orDash(e.Extra["object_dn"]))
		desc := fmt.Sprintf(
			"Directory Service modification (Event ID 5136) updated %s on %s (value: %s) at %s on host %s by %s. "+
				"Linking a rogue Group Policy Object or modifying GPO extension/SYSVOL paths can deploy scheduled tasks, scripts, or privilege grants across domain-joined systems.",
			attr, orDash(e.Extra["object_dn"]), orDash(val), fmtTime(e.Timestamp), orDash(e.Host), orDash(e.User))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, conf,
			desc, []string{"T1484.001"}, []model.Event{e}))
	}
	return findings
}

// ---------- Rule 7: ad-sidhistory-or-spn-5136 ----------

type adSIDHistoryOrSPN5136Rule struct{}

func (adSIDHistoryOrSPN5136Rule) ID() string { return "ad-sidhistory-or-spn-5136" }

func (adSIDHistoryOrSPN5136Rule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventDirectoryServiceModify}}
}

func (r adSIDHistoryOrSPN5136Rule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventDirectoryServiceModify) {
		if isDSValueDeleted(e) {
			continue
		}
		attr := strings.TrimSpace(e.Extra["attribute_name"])
		switch strings.ToLower(attr) {
		case "sidhistory":
			title := fmt.Sprintf("AD sIDHistory modified on %s by %s", orDash(e.Extra["object_dn"]), orDash(e.User))
			desc := fmt.Sprintf(
				"Directory Service modification (Event ID 5136) added sIDHistory (value: %s) to %s at %s on host %s by %s. "+
					"Injecting privileged SIDs into sIDHistory grants stealthy domain/enterprise privilege escalation.",
				orDash(e.Extra["attribute_value"]), orDash(e.Extra["object_dn"]), fmtTime(e.Timestamp), orDash(e.Host), orDash(e.User))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh,
				desc, []string{"T1134.005"}, []model.Event{e}))

		case "serviceprincipalname":
			// Routine computer accounts regularly self-register HOST/ or TERMSRV/ SPNs.
			// Focus on user-object SPN additions (Targeted Kerberoasting) and non-computer actors.
			objClass := strings.ToLower(strings.TrimSpace(e.Extra["object_class"]))
			if objClass == "computer" {
				continue
			}
			title := fmt.Sprintf("AD servicePrincipalName added to user %s (Targeted Kerberoasting risk)", orDash(e.Extra["object_dn"]))
			desc := fmt.Sprintf(
				"Directory Service modification (Event ID 5136) set servicePrincipalName=%q on %s (class: %s) at %s on host %s by %s. "+
					"Adding an SPN to a user account enables Targeted Kerberoasting to request a crackable TGS ticket.",
				orDash(e.Extra["attribute_value"]), orDash(e.Extra["object_dn"]), orDash(objClass),
				fmtTime(e.Timestamp), orDash(e.Host), orDash(e.User))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceMedium,
				desc, []string{"T1558.003", "T1098"}, []model.Event{e}))
		}
	}
	return findings
}

func isDSValueDeleted(e model.Event) bool {
	op := strings.ToLower(strings.TrimSpace(e.Extra["operation_type"]))
	return strings.Contains(op, "14675") || strings.Contains(op, "deleted")
}

// ---------- Rule 8: registry-lsa-wdigest-tampering ----------

type registryLSAWDigestTamperingRule struct{}

func (registryLSAWDigestTamperingRule) ID() string { return "registry-lsa-wdigest-tampering" }

func (registryLSAWDigestTamperingRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventRegistryPersistence}}
}

func (r registryLSAWDigestTamperingRule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventRegistryPersistence) {
		if e.Extra["persistence_lead"] == "false" {
			continue
		}
		kind := regpersist.Kind(e.Extra["registry_persistence_type"])
		if kind != regpersist.KindLSAPackage && kind != regpersist.KindWDigest {
			continue
		}
		valName := firstNonEmpty(e.Extra["registry_value_name"], e.Extra["value_name"])
		valData := firstNonEmpty(e.Extra["registry_value_data"], e.Extra["value_data"], e.FilePath)
		if isBaselineLSAPackageOrWDigest(kind, valName, valData) {
			continue
		}

		if kind == regpersist.KindWDigest {
			title := fmt.Sprintf("WDigest cleartext credential caching enabled (UseLogonCredential=%s)", orDash(valData))
			desc := fmt.Sprintf(
				"Registry key %s was set to %q at %s on host %s. Setting WDigest\\UseLogonCredential to a non-zero value "+
					"forces LSASS to retain cleartext passwords in memory for subsequent credential dumping.",
				e.RegistryPath, orDash(valData), fmtTime(e.Timestamp), orDash(e.Host))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
				desc, []string{"T1003.001", "T1112"}, []model.Event{e}))
			continue
		}

		title := fmt.Sprintf("Non-standard LSA authentication/security package registered: %s", e.RegistryPath)
		desc := fmt.Sprintf(
			"Registry key %s contained non-stock LSA package value %q at %s on host %s. "+
				"Adding a custom DLL to LSA Security Packages, Authentication Packages, or Notification Packages loads code into LSASS for credential interception and SYSTEM persistence.",
			e.RegistryPath, orDash(valData), fmtTime(e.Timestamp), orDash(e.Host))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1547.005", "T1003.001"}, []model.Event{e}))
	}
	return findings
}

// ---------- Rule 9: registry-advanced-persistence ----------

type registryAdvancedPersistenceRule struct{}

func (registryAdvancedPersistenceRule) ID() string { return "registry-advanced-persistence" }

func (registryAdvancedPersistenceRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventRegistryPersistence}}
}

func (r registryAdvancedPersistenceRule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventRegistryPersistence) {
		if e.Extra["persistence_lead"] == "false" {
			continue
		}
		kind := regpersist.Kind(e.Extra["registry_persistence_type"])
		var label string
		var techniques []string
		switch kind {
		case regpersist.KindActiveSetup:
			label = "Active Setup StubPath"
			techniques = []string{"T1547.014"}
		case regpersist.KindNetshHelper:
			label = "NetSh helper DLL"
			techniques = []string{"T1546.007"}
		case regpersist.KindAppCertDLLs:
			label = "AppCertDlls injection"
			techniques = []string{"T1546.009"}
		case regpersist.KindPrintMonitor:
			label = "Print Monitor driver DLL"
			techniques = []string{"T1547.010"}
		default:
			continue
		}

		valName := firstNonEmpty(e.Extra["registry_value_name"], e.Extra["value_name"])
		valData := firstNonEmpty(e.Extra["registry_value_data"], e.Extra["value_data"], e.FilePath)
		if regpersist.IsBaselinePersistenceValue(kind, valName, valData) {
			continue
		}

		sev := model.SeverityMedium
		conf := model.ConfidenceMedium
		if kind == regpersist.KindAppCertDLLs || procclass.HasSuspiciousPath(valData) {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		title := fmt.Sprintf("Advanced registry persistence (%s): %s", label, e.RegistryPath)
		desc := fmt.Sprintf(
			"Non-standard %s persistence entry observed at %s on host %s: %s = %q. "+
				"Attackers use %s to achieve stealthy execution outside standard Run keys.",
			label, fmtTime(e.Timestamp), orDash(e.Host), e.RegistryPath, orDash(valData), label)
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf, desc, techniques, []model.Event{e}))
	}
	return findings
}

// isBaselineLSAPackageOrWDigest wraps regpersist.IsBaselinePersistenceValue and
// extends the stock Windows LSA package allowlist with Microsoft Windows Server
// Failover Clustering's stock notification package (ClusAuthMgr).
func isBaselineLSAPackageOrWDigest(kind regpersist.Kind, valName, valData string) bool {
	if regpersist.IsBaselinePersistenceValue(kind, valName, valData) {
		return true
	}
	if kind != regpersist.KindLSAPackage {
		return false
	}
	// Strip only bare ClusAuthMgr / ClusAuthMgr.dll tokens (never full paths) and
	// verify every remaining entry is still a stock Windows LSA package.
	parts := strings.FieldsFunc(valData, func(r rune) bool {
		return r == ';' || r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	var remaining []string
	removed := false
	for _, tok := range parts {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		norm := strings.TrimSuffix(strings.ToLower(t), ".dll")
		if norm == "clusauthmgr" && !strings.ContainsAny(t, `\/`) {
			removed = true
			continue
		}
		remaining = append(remaining, t)
	}
	if !removed {
		return false
	}
	return regpersist.IsBaselinePersistenceValue(kind, valName, strings.Join(remaining, "; "))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
