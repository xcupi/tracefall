package winevent

import (
	"regexp"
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
)

var (
	adcsTemplateAttrRe = regexp.MustCompile(`(?im)(?:^|[;\r\n])\s*CertificateTemplate\s*:\s*([^\r\n;]+)`)
	adcsSANAttrRe      = regexp.MustCompile(`(?im)(?:^|[;\r\n])\s*san\s*:\s*([^\r\n;]+)`)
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
	case in.EventID == 4799 && strings.EqualFold(in.Channel, "Security"):
		return normalizeLocalGroupEnumEvent(ev, in)
	case in.EventID == 4886 || in.EventID == 4887 || in.EventID == 4888:
		return normalizeADCSEvent(ev, in)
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
	template := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["CertificateTemplate"], p["Template"], extractADCSAttribute(rawAttrs, adcsTemplateAttrRe))))

	if reqID == "" && requester == "" && rawAttrs == "" && subject == "" && template == "" {
		return true, false
	}

	ev.EventType = model.EventCertificateService
	ev.User = firstNonEmpty(requester, ev.User)
	setExtra(ev, "request_id", reqID)
	setExtra(ev, "requester", requester)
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
