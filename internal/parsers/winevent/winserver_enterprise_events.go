package winevent

import (
	"regexp"
	"strings"

	"tracefall/internal/model"
)

const (
	adcsChannel           = "Microsoft-Windows-CertificationAuthority"
	adcsProvider          = "Microsoft-Windows-CertificationAuthority"
	dnsServerAuditChannel = "Microsoft-Windows-DNSServer/Audit"
	dnsServerProvider     = "Microsoft-Windows-DNSServer"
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
