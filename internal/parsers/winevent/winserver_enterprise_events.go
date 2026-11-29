package winevent

import (
	"regexp"
	"sort"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
)

const (
	adcsChannel            = "Microsoft-Windows-CertificationAuthority"
	adcsProvider           = "Microsoft-Windows-CertificationAuthority"
	dnsServerAuditChannel  = "Microsoft-Windows-DNSServer/Audit"
	dnsServerProvider      = "Microsoft-Windows-DNSServer"
	ntfsOperationalChannel = "Microsoft-Windows-Ntfs/Operational"
	ntfsProvider           = "Microsoft-Windows-Ntfs"
	applicationChannel     = "Application"
	esentProvider          = "ESENT"
	netlogonProvider       = "NETLOGON"
	netlogonProviderLong   = "Microsoft-Windows-Netlogon"
)

var (
	adcsTemplateAttrRe = regexp.MustCompile(`(?im)(?:^|[;\r\n])\s*CertificateTemplate\s*:\s*([^\r\n;]+)`)
	adcsSANAttrRe      = regexp.MustCompile(`(?im)(?:^|[;\r\n])\s*san\s*:\s*([^\r\n;]+)`)
	esentNTDSPathRe    = regexp.MustCompile(`(?i)(?:[a-z]:\\|\\\\[^\\\s"'<>|]+\\[^\\\s"'<>|]+\\|\\)[^"'\r\n<>|*?,;()]+?ntds\.dit`)
)

// normalizeWinServerEnterpriseEvent maps Windows Server 2016-2025 enterprise
// security & ransomware telemetry channels:
//
//   - Microsoft-Windows-Windows Defender/Operational: 5001, 5010, 5012 -> antimalware_configuration_change
//     (Note: 1116-1119 -> antimalware_detection/action and 1013/5004/5007 -> antimalware_history_deleted/configuration_change
//     are handled by normalizeDefenderEvent.)
//   - Active Directory Certificate Services (Security or Microsoft-Windows-CertificationAuthority):
//     4886, 4887, 4888 -> certificate_service
//   - Microsoft-Windows-DNSServer/Audit:
//     515, 541, 561, 562 -> dns_server_audit
//
// Dispatch is strictly gated by channel and provider so shared numeric Event IDs
// never collide with unrelated Windows event channels.
func normalizeWinServerEnterpriseEvent(ev *model.Event, in Input) (handled, mapped bool) {
	switch {
	case strings.EqualFold(in.Channel, defenderChannel):
		return normalizeDefenderDisableEvent(ev, in)
	case strings.EqualFold(in.Channel, dnsServerAuditChannel):
		return normalizeDNSServerAuditEvent(ev, in)
	case strings.EqualFold(in.Channel, ntfsOperationalChannel):
		return normalizeNTFSOperationalEvent(ev, in)
	case strings.EqualFold(in.Channel, applicationChannel) && (in.EventID == 325 || in.EventID == 326 || in.EventID == 327):
		return normalizeESENTNTDSEvent(ev, in)
	case in.EventID == 4799 && strings.EqualFold(in.Channel, "Security"):
		return normalizeLocalGroupEnumEvent(ev, in)
	case in.EventID == 4886 || in.EventID == 4887 || in.EventID == 4888:
		return normalizeADCSEvent(ev, in)
	case in.EventID == 4898 || in.EventID == 4899 || in.EventID == 4900:
		return normalizeADCSTemplateEvent(ev, in)
	case strings.EqualFold(in.Channel, "System") && (in.EventID == 5805 || in.EventID == 5827 || in.EventID == 5828 || in.EventID == 5829):
		return normalizeNetlogonEvent(ev, in)
	default:
		return false, false
	}
}

func normalizeDefenderDisableEvent(ev *model.Event, in Input) (handled, mapped bool) {
	switch in.EventID {
	case 5001, 5010, 5012:
	default:
		return false, false
	}
	if !strings.EqualFold(in.Provider, defenderProvider) {
		return true, false
	}
	p := in.Data
	ev.EventType = model.EventAntimalwareConfigChange
	ev.User = ""
	ev.Extra["config_category"] = "protection_disabled"
	ev.Extra["outcome"] = "observed"
	setExtra(ev, "product_name", truncateExtra(p["Product Name"], defenderConfigFieldBytes))
	setExtra(ev, "product_version", truncateExtra(p["Product Version"], defenderConfigFieldBytes))

	switch in.EventID {
	case 5001:
		ev.Extra["action"] = "realtime_protection_disabled"
		ev.Extra["config_setting"] = "Real-Time Protection"
		ev.Extra["evidence_meaning"] = "Microsoft Defender recorded that real-time protection was disabled."
	case 5010:
		ev.Extra["action"] = "antispyware_scanning_disabled"
		ev.Extra["config_setting"] = "Spyware and Unwanted Software Scanning"
		ev.Extra["evidence_meaning"] = "Microsoft Defender recorded that scanning for spyware and other potentially unwanted software was disabled."
	case 5012:
		ev.Extra["action"] = "antivirus_scanning_disabled"
		ev.Extra["config_setting"] = "Virus Scanning"
		ev.Extra["evidence_meaning"] = "Microsoft Defender recorded that scanning for viruses was disabled."
	}
	ev.Extra["limitations"] = "Records that Defender protection or scanning was disabled, not who disabled it, whether via Group Policy, third-party security software, administrator action, or malicious tampering, or whether protection was subsequently re-enabled."
	return true, true
}

func normalizeADCSEvent(ev *model.Event, in Input) (handled, mapped bool) {
	isSecurity := strings.EqualFold(in.Channel, "Security")
	isCA := strings.EqualFold(in.Channel, adcsChannel)
	if !isSecurity && !isCA {
		return false, false
	}
	validProvider := (isSecurity && strings.EqualFold(in.Provider, securityProvider)) ||
		(isCA && strings.EqualFold(in.Provider, adcsProvider))
	if !validProvider {
		return true, false
	}

	p := in.Data
	reqID := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["RequestId"], p["RequestID"])))
	requester := dashToEmpty(strings.TrimSpace(p["Requester"]))
	rawAttrs := dashToEmpty(strings.TrimSpace(p["Attributes"]))
	subject := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["Subject"], p["SubjectName"])))
	disposition := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["Disposition"], p["DispositionMessage"])))
	serial := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["SerialNumber"], p["Serial"])))
	template := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["CertificateTemplate"], p["Template"], extractADCSAttribute(rawAttrs, adcsTemplateAttrRe))))

	if reqID == "" && requester == "" && rawAttrs == "" && subject == "" && template == "" && serial == "" {
		return true, false
	}

	ev.EventType = model.EventCertificateService
	ev.User = firstNonEmpty(requester, ev.User)
	setExtra(ev, "request_id", reqID)
	setExtra(ev, "requester", requester)
	if serial != "" {
		setExtra(ev, "serial_number", truncateExtra(serial, winServerFieldBytes))
	}
	if rawAttrs != "" {
		v, cut := boundedRedacted(rawAttrs, winServerURLBytes)
		setExtra(ev, "attributes", v)
		if cut {
			ev.Extra["attributes_truncated"] = "true"
		}
		if adcsSANAttrRe.MatchString(rawAttrs) {
			ev.Extra["san_present"] = "true"
		}
	}
	if subject != "" {
		v, _ := boundedRedacted(subject, winServerFieldBytes)
		setExtra(ev, "subject_name", v)
	}
	if template != "" {
		v, _ := boundedRedacted(template, winServerFieldBytes)
		setExtra(ev, "template", v)
	}
	if disposition != "" {
		setExtra(ev, "disposition", truncateExtra(disposition, winServerFieldBytes))
	}

	switch in.EventID {
	case 4886:
		ev.Extra["action"] = "certificate_request_received"
		ev.Extra["outcome"] = "observed"
		ev.Extra["evidence_meaning"] = "Active Directory Certificate Services recorded receipt of a certificate request with the requester and request attributes shown."
	case 4887:
		ev.Extra["action"] = "certificate_issued"
		ev.Extra["outcome"] = "success"
		ev.Extra["evidence_meaning"] = "Active Directory Certificate Services approved a certificate request and issued a certificate."
	case 4888:
		ev.Extra["action"] = "certificate_denied"
		ev.Extra["outcome"] = "failure"
		ev.Extra["evidence_meaning"] = "Active Directory Certificate Services denied a certificate request."
	}
	ev.Extra["limitations"] = "Certificate Services audit record only; legitimate enrollment and multi-SAN service certificates also generate these events. Does not by itself establish unauthorized enrollment, template misconfiguration, or certificate authentication use."
	return true, true
}

func extractADCSAttribute(attrs string, re *regexp.Regexp) string {
	if attrs == "" {
		return ""
	}
	m := re.FindStringSubmatch(attrs)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func normalizeADCSTemplateEvent(ev *model.Event, in Input) (handled, mapped bool) {
	isSecurity := strings.EqualFold(in.Channel, "Security")
	isCA := strings.EqualFold(in.Channel, adcsChannel)
	if !isSecurity && !isCA {
		return false, false
	}
	validProvider := (isSecurity && strings.EqualFold(in.Provider, securityProvider)) ||
		(isCA && strings.EqualFold(in.Provider, adcsProvider))
	if !validProvider {
		return true, false
	}

	p := in.Data
	tmplName := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["TemplateName"], p["Template"], p["CertificateTemplate"])))
	tmplOID := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["TemplateOID"], p["OID"])))
	tmplContent := dashToEmpty(strings.TrimSpace(p["TemplateContent"]))
	oldContent := dashToEmpty(strings.TrimSpace(p["OldTemplateContent"]))
	newContent := dashToEmpty(strings.TrimSpace(p["NewTemplateContent"]))
	secDesc := dashToEmpty(strings.TrimSpace(p["SecurityDescriptor"]))
	oldSD := dashToEmpty(strings.TrimSpace(p["OldSecurityDescriptor"]))
	newSD := dashToEmpty(strings.TrimSpace(p["NewSecurityDescriptor"]))
	tmplDN := dashToEmpty(strings.TrimSpace(p["TemplateDSObjectFQDN"]))
	actor := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["SubjectUserName"], p["Requester"])))

	if tmplName == "" && tmplOID == "" && tmplContent == "" && oldContent == "" && newContent == "" && secDesc == "" && oldSD == "" && newSD == "" {
		return true, false
	}

	ev.EventType = model.EventCertificateService
	ev.User = firstNonEmpty(actor, ev.User)
	if tmplName != "" {
		v, _ := boundedRedacted(tmplName, winServerFieldBytes)
		setExtra(ev, "template_name", v)
		setExtra(ev, "template", v)
	}
	if tmplOID != "" {
		setExtra(ev, "template_oid", truncateExtra(tmplOID, winServerFieldBytes))
	}
	if tmplDN != "" {
		v, _ := boundedRedacted(tmplDN, winServerFieldBytes)
		setExtra(ev, "template_dn", v)
	}
	setExtra(ev, "actor_domain", p["SubjectDomainName"])
	setExtra(ev, "actor_sid", p["SubjectUserSid"])
	setExtra(ev, "logon_id", p["SubjectLogonId"])

	setBounded := func(key, raw string) {
		if raw == "" {
			return
		}
		v, cut := boundedRedacted(raw, winServerURLBytes)
		setExtra(ev, key, v)
		if cut {
			ev.Extra[key+"_truncated"] = "true"
		}
	}
	setBounded("template_content", tmplContent)
	setBounded("old_template_content", oldContent)
	setBounded("new_template_content", newContent)
	setBounded("security_descriptor", secDesc)
	setBounded("old_security_descriptor", oldSD)
	setBounded("new_security_descriptor", newSD)

	switch in.EventID {
	case 4898:
		ev.Extra["action"] = "certificate_template_loaded"
		ev.Extra["outcome"] = "observed"
		ev.Extra["evidence_meaning"] = "Active Directory Certificate Services recorded loading a certificate template."
	case 4899:
		ev.Extra["action"] = "certificate_template_updated"
		ev.Extra["outcome"] = "success"
		ev.Extra["evidence_meaning"] = "Active Directory Certificate Services recorded an update to a certificate template configuration."
	case 4900:
		ev.Extra["action"] = "certificate_template_security_updated"
		ev.Extra["outcome"] = "success"
		ev.Extra["evidence_meaning"] = "Active Directory Certificate Services recorded an update to a certificate template security descriptor."
	}
	ev.Extra["limitations"] = "Certificate Services template audit record only; authorized PKI administration also loads and modifies templates. Does not by itself establish unauthorized modification or certificate abuse."
	return true, true
}

func normalizeNetlogonEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if !strings.EqualFold(in.Provider, netlogonProvider) && !strings.EqualFold(in.Provider, netlogonProviderLong) {
		return true, false
	}
	p := in.Data
	ev.EventType = model.EventServiceMessage
	ev.Extra["category"] = "netlogon_secure_channel"

	switch in.EventID {
	case 5805:
		comp := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["ComputerName"], p["MachineName"], p["param1"], p["Data_0"])))
		acct := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["AccountName"], p["MachineSamAccountName"], p["param2"], comp)))
		status := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["Status"], p["ErrorCode"], p["param3"])))
		if comp == "" && acct == "" && status == "" && strings.TrimSpace(in.Description) == "" {
			return true, false
		}
		ev.User = firstNonEmpty(acct, comp, ev.User)
		ev.NetworkSource = firstNonEmpty(dashToEmpty(strings.TrimSpace(firstNonEmpty(p["ClientIPAddress"], p["IpAddress"]))), dashToEmpty(strings.TrimSpace(in.RemoteHost)))
		setExtra(ev, "computer_name", truncateExtra(comp, winServerFieldBytes))
		setExtra(ev, "machine_account", truncateExtra(acct, winServerFieldBytes))
		setExtra(ev, "status", truncateExtra(status, winServerFieldBytes))
		ev.Extra["action"] = "netlogon_session_setup_failed"
		ev.Extra["outcome"] = "failure"
		ev.Extra["evidence_meaning"] = "Netlogon recorded a failed secure-channel session setup from a computer account."
	case 5827, 5828, 5829:
		acct := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["MachineSamAccountName"], p["AccountName"], p["ComputerName"], p["param1"], p["Data_0"])))
		domain := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["DomainName"], p["param2"])))
		acctType := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["AccountType"], p["param3"])))
		osName := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["MachineOS"], p["param4"])))
		osBuild := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["MachineOSBuild"], p["param5"])))
		clientIP := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["ClientIPAddress"], p["IpAddress"], in.RemoteHost)))
		if acct == "" && domain == "" && acctType == "" && clientIP == "" && strings.TrimSpace(in.Description) == "" {
			return true, false
		}
		ev.User = firstNonEmpty(acct, ev.User)
		ev.NetworkSource = clientIP
		setExtra(ev, "machine_account", truncateExtra(acct, winServerFieldBytes))
		setExtra(ev, "domain_name", truncateExtra(domain, winServerFieldBytes))
		setExtra(ev, "account_type", truncateExtra(acctType, winServerFieldBytes))
		setExtra(ev, "machine_os", truncateExtra(osName, winServerFieldBytes))
		setExtra(ev, "machine_os_build", truncateExtra(osBuild, winServerFieldBytes))
		switch in.EventID {
		case 5827:
			ev.Extra["action"] = "netlogon_vulnerable_channel_denied"
			ev.Extra["outcome"] = "failure"
			ev.Extra["evidence_meaning"] = "Netlogon denied a vulnerable Netlogon secure channel connection from a machine account."
		case 5828:
			ev.Extra["action"] = "netlogon_vulnerable_trust_channel_denied"
			ev.Extra["outcome"] = "failure"
			ev.Extra["evidence_meaning"] = "Netlogon denied a vulnerable Netlogon secure channel connection from a trust account."
		case 5829:
			ev.Extra["action"] = "netlogon_vulnerable_channel_allowed"
			ev.Extra["outcome"] = "observed"
			ev.Extra["evidence_meaning"] = "Netlogon allowed a vulnerable Netlogon secure channel connection."
		}
	default:
		return false, false
	}
	ev.Extra["limitations"] = "Netlogon secure channel diagnostic record; non-compliant legacy devices and broken machine trust relationships can also generate these events. Corroborate with Security 4742 computer-account modifications and DC replication telemetry."
	return true, true
}

func normalizeDNSServerAuditEvent(ev *model.Event, in Input) (handled, mapped bool) {
	switch in.EventID {
	case 515, 541, 561, 562:
	default:
		return false, false
	}
	if !strings.EqualFold(in.Provider, dnsServerProvider) {
		return true, false
	}

	p := in.Data
	zone := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["Zone"], p["ZoneName"])))
	zoneScope := dashToEmpty(strings.TrimSpace(p["ZoneScope"]))
	actor := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["User"], p["SubjectUserName"], p["AccountName"])))

	switch in.EventID {
	case 515:
		recName := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["NAME"], p["Name"], p["RecordName"])))
		recType := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["Type"], p["RecordType"])))
		recData := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["RDATA"], p["RecordData"], p["Data"])))
		if zone == "" && recName == "" && recType == "" && recData == "" {
			return true, false
		}
		ev.EventType = model.EventDNSServerAudit
		ev.User = firstNonEmpty(actor, ev.User)
		setExtra(ev, "zone_name", truncateExtra(zone, winServerFieldBytes))
		setExtra(ev, "zone_scope", truncateExtra(zoneScope, winServerFieldBytes))
		setExtra(ev, "record_name", truncateExtra(recName, winServerFieldBytes))
		setExtra(ev, "record_type", recType)
		if recData != "" {
			v, cut := boundedRedacted(recData, winServerFieldBytes)
			setExtra(ev, "record_data", v)
			if cut {
				ev.Extra["record_data_truncated"] = "true"
			}
		}
		setExtra(ev, "ttl", p["TTL"])
		ev.Extra["action"] = "dns_record_added"
		ev.Extra["outcome"] = "success"
		ev.Extra["evidence_meaning"] = "Windows DNS Server Audit recorded addition of a DNS resource record in the zone shown."

	case 541, 561:
		setting := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["Setting"], p["PropertyName"], p["SettingName"], p["Property"], p["Name"])))
		oldVal := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["OldValue"], p["CurrentValue"])))
		newVal := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["NewValue"], p["Value"])))
		if setting == "" && newVal == "" && oldVal == "" && zone == "" {
			return true, false
		}
		ev.EventType = model.EventDNSServerAudit
		ev.User = firstNonEmpty(actor, ev.User)
		setExtra(ev, "zone_name", truncateExtra(zone, winServerFieldBytes))
		setExtra(ev, "zone_scope", truncateExtra(zoneScope, winServerFieldBytes))
		setExtra(ev, "setting_name", truncateExtra(setting, winServerFieldBytes))
		setExtra(ev, "context", truncateExtra(p["Context"], winServerFieldBytes))
		if oldVal != "" {
			v, cut := boundedRedacted(oldVal, winServerFieldBytes)
			setExtra(ev, "old_value", v)
			if cut {
				ev.Extra["old_value_truncated"] = "true"
			}
		}
		if newVal != "" {
			v, cut := boundedRedacted(newVal, winServerFieldBytes)
			setExtra(ev, "new_value", v)
			if cut {
				ev.Extra["new_value_truncated"] = "true"
			}
		}
		ev.Extra["outcome"] = "success"
		if in.EventID == 541 {
			ev.Extra["action"] = "dns_server_setting_modified"
			ev.Extra["evidence_meaning"] = "Windows DNS Server Audit recorded modification of a DNS server-level configuration setting."
		} else {
			ev.Extra["action"] = "dns_config_changed"
			ev.Extra["evidence_meaning"] = "Windows DNS Server Audit recorded a DNS zone or server configuration change."
		}

	case 562:
		if zone == "" {
			return true, false
		}
		ev.EventType = model.EventDNSServerAudit
		ev.User = firstNonEmpty(actor, ev.User)
		setExtra(ev, "zone_name", truncateExtra(zone, winServerFieldBytes))
		setExtra(ev, "zone_scope", truncateExtra(zoneScope, winServerFieldBytes))
		ev.Extra["action"] = "dns_zone_deleted"
		ev.Extra["outcome"] = "success"
		ev.Extra["evidence_meaning"] = "Windows DNS Server Audit recorded deletion of a DNS zone."
	}

	ev.Extra["limitations"] = "DNS Server audit record only; routine domain administration, dynamic DNS updates, and Active Directory replication also generate DNS audit events. Does not by itself establish unauthorized modification or malicious intent."
	return true, true
}

func normalizeNTFSOperationalEvent(ev *model.Event, in Input) (handled, mapped bool) {
	switch in.EventID {
	case 4, 9, 500:
	default:
		return false, false
	}
	if !strings.EqualFold(in.Provider, ntfsProvider) {
		return true, false
	}

	p := in.Data
	switch in.EventID {
	case 4, 9:
		deviceName := dashToEmpty(strings.TrimSpace(p["DeviceName"]))
		volumeGUID := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["VolumeCorrelationId"], p["VolumeGuid"])))
		volumeID := dashToEmpty(strings.TrimSpace(p["VolumeId"]))
		isBoot := dashToEmpty(strings.TrimSpace(p["IsBootVolume"]))
		if deviceName == "" && volumeGUID == "" && volumeID == "" {
			return true, false
		}
		ev.EventType = model.EventServiceMessage
		setExtra(ev, "device_name", truncateExtra(deviceName, winServerFieldBytes))
		setExtra(ev, "volume_guid", truncateExtra(volumeGUID, winServerFieldBytes))
		setExtra(ev, "volume_id", truncateExtra(volumeID, winServerFieldBytes))
		setExtra(ev, "is_boot_volume", isBoot)
		ev.Extra["outcome"] = "observed"
		if in.EventID == 4 {
			ev.Extra["action"] = "ntfs_volume_mounted"
			ev.Extra["evidence_meaning"] = "NTFS Operational log recorded that an NTFS volume was mounted."
		} else {
			ev.Extra["action"] = "ntfs_volume_opened"
			ev.Extra["evidence_meaning"] = "NTFS Operational log recorded that an NTFS volume was opened or initialized."
		}
		if strings.Contains(strings.ToLower(deviceName), "harddiskvolumeshadowcopy") {
			ev.Extra["is_shadow_copy"] = "true"
			ev.Extra["category"] = "ntfs_shadow_copy_mount"
		}
		ev.Extra["limitations"] = "Volume lifecycle record only; backups, system restore, and administrative tooling routinely mount and open NTFS and Volume Shadow Copy devices. Does not by itself establish unauthorized data access or credential extraction."
		return true, true

	case 500:
		volumeName := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["VolumeName"], p["DeviceName"])))
		journalID := dashToEmpty(strings.TrimSpace(p["JournalId"]))
		procName := dashToEmpty(strings.TrimSpace(p["ProcessName"]))
		if volumeName == "" && journalID == "" && procName == "" {
			return true, false
		}
		ev.EventType = model.EventServiceMessage
		ev.Extra["action"] = "ntfs_usn_journal"
		ev.Extra["outcome"] = "observed"
		setExtra(ev, "volume_name", truncateExtra(volumeName, winServerFieldBytes))
		setExtra(ev, "journal_id", truncateExtra(journalID, winServerFieldBytes))
		if procName != "" {
			ev.ProcessPath = procName
			ev.ProcessName = normalize.ProcessName(procName)
		}
		ev.Extra["evidence_meaning"] = "NTFS Operational log recorded USN change journal creation or activity on the volume shown."
		ev.Extra["limitations"] = "USN journal lifecycle record only; indexing, backup agents, and OS maintenance routinely create or query USN journals."
		return true, true
	}
	return false, false
}

func normalizeLocalGroupEnumEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if !strings.EqualFold(in.Provider, securityProvider) {
		return true, false
	}
	p := in.Data
	targetName := dashToEmpty(strings.TrimSpace(p["TargetUserName"]))
	targetSID := dashToEmpty(strings.TrimSpace(p["TargetSid"]))
	targetDomain := dashToEmpty(strings.TrimSpace(p["TargetDomainName"]))
	callerProc := dashToEmpty(strings.TrimSpace(p["CallerProcessName"]))
	callerPID := dashToEmpty(strings.TrimSpace(p["CallerProcessId"]))
	if targetName == "" && targetSID == "" && callerProc == "" {
		return true, false
	}
	ev.EventType = model.EventAccountChange
	ev.User = firstNonEmpty(dashToEmpty(strings.TrimSpace(p["SubjectUserName"])), ev.User)
	if callerProc != "" {
		ev.ProcessPath = callerProc
		ev.ProcessName = normalize.ProcessName(callerProc)
		setExtra(ev, "caller_process_name", callerProc)
	}
	ev.Extra["action"] = "local_group_enumerated"
	ev.Extra["object_type"] = "group"
	ev.Extra["outcome"] = "observed"
	setExtra(ev, "object_name", targetName)
	setExtra(ev, "object_sid", targetSID)
	setExtra(ev, "object_domain", targetDomain)
	setExtra(ev, "caller_process_id", callerPID)
	setExtra(ev, "actor_domain", dashToEmpty(strings.TrimSpace(p["SubjectDomainName"])))
	setExtra(ev, "actor_sid", dashToEmpty(strings.TrimSpace(p["SubjectUserSid"])))
	setExtra(ev, "logon_id", dashToEmpty(strings.TrimSpace(p["SubjectLogonId"])))
	ev.Extra["evidence_meaning"] = "Security auditing recorded enumeration of a security-enabled local group's membership by the caller process shown."
	ev.Extra["limitations"] = "Group-membership enumeration is routinely performed by system services and administrative tools (such as lsass.exe, svchost.exe, and vssvc.exe); it is not an account modification and does not by itself establish malicious reconnaissance or credential access."
	return true, true
}

func normalizeESENTNTDSEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if !strings.EqualFold(in.Provider, esentProvider) {
		return true, false
	}

	keys := make([]string, 0, len(in.Data))
	for k := range in.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parts []string
	for _, k := range keys {
		if v := dashToEmpty(strings.TrimSpace(in.Data[k])); v != "" {
			parts = append(parts, v)
		}
	}
	desc := strings.TrimSpace(in.Description)
	if desc != "" {
		parts = append(parts, desc)
	}
	if len(parts) == 0 {
		return true, false
	}

	combined := strings.Join(parts, " | ")
	lower := strings.ToLower(combined)
	if !strings.Contains(lower, "ntds.dit") && !strings.Contains(lower, `\ntds\`) && !strings.Contains(lower, "/ntds/") {
		return true, false
	}

	dbPath := extractESENTNTDSPath(parts, combined)
	ev.EventType = model.EventServiceMessage
	ev.User = ""
	if dbPath != "" {
		ev.FilePath = dbPath
	}
	ev.Extra["category"] = "esent_ntds_activity"
	ev.Extra["outcome"] = "observed"

	msgRaw := desc
	if msgRaw == "" {
		msgRaw = combined
	}
	msg, cut := boundedRedacted(msgRaw, winServerURLBytes)
	setExtra(ev, "message", msg)
	if cut {
		ev.Extra["message_truncated"] = "true"
	}

	switch in.EventID {
	case 325:
		ev.Extra["action"] = "esent_ntds_database_created"
		ev.Extra["evidence_meaning"] = "ESENT recorded creation of a new Active Directory (NTDS) ESE database file."
	case 326:
		ev.Extra["action"] = "esent_ntds_database_attached"
		ev.Extra["evidence_meaning"] = "ESENT recorded attachment of an Active Directory (NTDS) ESE database file."
	case 327:
		ev.Extra["action"] = "esent_ntds_database_detached"
		ev.Extra["evidence_meaning"] = "ESENT recorded detachment of an Active Directory (NTDS) ESE database file."
	}
	ev.Extra["limitations"] = "ESENT database lifecycle record only; normal Domain Controller startup, shutdown, maintenance, and backups also attach and detach \\Windows\\NTDS\\ntds.dit. Corroborate the database path and surrounding VSS/ntdsutil activity."
	return true, true
}

func extractESENTNTDSPath(parts []string, combined string) string {
	// First check individual data fields: ESENT positional Data fields often
	// carry the exact path (potentially containing spaces, e.g. Active Directory\ntds.dit).
	for _, p := range parts {
		cand := strings.TrimSpace(p)
		cand = strings.Trim(cand, `"',;.()`)
		low := strings.ToLower(cand)
		if strings.HasSuffix(low, "ntds.dit") && (strings.Contains(cand, `\`) || strings.Contains(cand, "/")) {
			if !strings.ContainsAny(cand, "\r\n|") {
				// Avoid capturing a full prose sentence ending in "ntds.dit".
				if m := esentNTDSPathRe.FindString(cand); m != "" {
					return strings.TrimSpace(m)
				}
				return cand
			}
		}
	}
	if m := esentNTDSPathRe.FindString(combined); m != "" {
		return strings.TrimSpace(m)
	}
	return ""
}
