package winevent

import (
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
)

const (
	winrmProvider    = "Microsoft-Windows-WinRM"
	winrmChannel     = "Microsoft-Windows-WinRM/Operational"
	firewallProvider = "Microsoft-Windows-Windows Firewall With Advanced Security"
	firewallChannel  = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"
	ntlmProvider     = "Microsoft-Windows-NTLM"
	ntlmChannel      = "Microsoft-Windows-NTLM/Operational"
	bitsProvider     = "Microsoft-Windows-Bits-Client"
	bitsChannel      = "Microsoft-Windows-Bits-Client/Operational"
	openSSHProvider  = "OpenSSH"
	openSSHChannel   = "OpenSSH/Operational"
)

const (
	winServerFieldBytes = 512
	winServerURLBytes   = 2048
	openSSHMaxScanBytes = 4096
)

var openSSHAuthRe = regexp.MustCompile(`(?i)^(Accepted|Failed)\s+(\S+)\s+for\s+(?:(invalid user)\s+)?(.+?)\s+from\s+(\S+)(?:\s+port\s+(\d+))?(?:\s|$)`)

// normalizeWinServerExtEvent maps Windows Server 2016/2019/2022/2025 operational
// and Active Directory Security channels:
//
//   - Microsoft-Windows-WinRM/Operational: 6, 91, 169 -> winrm_session
//   - Microsoft-Windows-Windows Firewall With Advanced Security/Firewall: 2004, 2005, 2006, 2033 -> firewall_change
//   - Microsoft-Windows-NTLM/Operational: 8001, 8002, 8003, 8004 -> ntlm_authentication
//   - Microsoft-Windows-Bits-Client/Operational: 3, 4, 59, 60 -> bits_transfer
//   - OpenSSH/Operational: 4 (Accepted/Failed auth) -> logon_success / logon_failure
//   - Security: 4662 -> directory_service_access, 5136 -> directory_service_modify
//
// Dispatch is gated by channel and provider so shared numeric IDs (such as 3
// with Sysmon, 4 between BITS and OpenSSH, or 169 with RdpCoreTS) never collide.
func normalizeWinServerExtEvent(ev *model.Event, in Input) (handled, mapped bool) {
	switch {
	case strings.EqualFold(in.Channel, winrmChannel):
		return normalizeWinRMEvent(ev, in)
	case strings.EqualFold(in.Channel, firewallChannel):
		return normalizeFirewallEvent(ev, in)
	case strings.EqualFold(in.Channel, ntlmChannel):
		return normalizeNTLMOperationalEvent(ev, in)
	case strings.EqualFold(in.Channel, bitsChannel):
		return normalizeBITSEvent(ev, in)
	case strings.EqualFold(in.Channel, openSSHChannel):
		return normalizeOpenSSHEvent(ev, in)
	case in.EventID == 4662 || in.EventID == 5136:
		return normalizeDirectoryServiceEvent(ev, in)
	case in.EventID == 5140 || in.EventID == 5145:
		return normalizeSMBShareAccessEvent(ev, in)
	default:
		return false, false
	}
}

func normalizeWinRMEvent(ev *model.Event, in Input) (handled, mapped bool) {
	switch in.EventID {
	case 6, 91, 169:
	default:
		return false, false
	}
	if !strings.EqualFold(in.Provider, winrmProvider) {
		return true, false
	}
	p := in.Data
	ev.EventType = model.EventWinRMSession
	switch in.EventID {
	case 6:
		conn := strings.TrimSpace(firstNonEmpty(p["connection"], p["Connection"], p["Target"]))
		remote := firstNonEmpty(winrmRemoteHost(conn), dashToEmpty(strings.TrimSpace(in.RemoteHost)))
		if conn == "" && remote == "" {
			return true, false
		}
		ev.User = firstNonEmpty(dashToEmpty(strings.TrimSpace(firstNonEmpty(p["user"], p["UserName"], p["username"]))), ev.User)
		ev.NetworkDest = remote
		if conn != "" {
			v, cut := boundedRedacted(conn, winServerFieldBytes)
			setExtra(ev, "connection", v)
			if cut {
				ev.Extra["connection_truncated"] = "true"
			}
		}
		setExtra(ev, "remote_host", remote)
		ev.Extra["direction"] = "outbound"
		ev.Extra["action"] = "wsman_session_created"
		ev.Extra["outcome"] = "observed"
		ev.Extra["evidence_meaning"] = "WinRM client recorded creating a WSMan session to the target connection string shown."
		ev.Extra["limitations"] = "Client-side session creation attempt; does not by itself establish remote authentication success, command execution, or unauthorized activity. PowerShell Remoting and server management tools routinely create WSMan sessions."
	case 91:
		resourceURI := strings.TrimSpace(firstNonEmpty(p["resourceUri"], p["ResourceUri"]))
		shellID := strings.TrimSpace(firstNonEmpty(p["shellId"], p["ShellId"]))
		if resourceURI == "" && shellID == "" {
			return true, false
		}
		ev.User = firstNonEmpty(dashToEmpty(strings.TrimSpace(firstNonEmpty(p["user"], p["UserName"], p["username"]))), ev.User)
		ev.NetworkSource = firstNonEmpty(dashToEmpty(strings.TrimSpace(firstNonEmpty(p["clientIP"], p["ClientIP"], p["IpAddress"], p["ipAddress"]))), dashToEmpty(strings.TrimSpace(in.RemoteHost)))
		setExtra(ev, "resource_uri", truncateExtra(resourceURI, winServerFieldBytes))
		setExtra(ev, "shell_id", shellID)
		setExtra(ev, "remote_host", ev.NetworkSource)
		ev.Extra["direction"] = "inbound"
		ev.Extra["action"] = "wsman_shell_created"
		ev.Extra["outcome"] = "observed"
		ev.Extra["evidence_meaning"] = "WinRM server recorded creation of a WSMan shell with the resource URI and shell ID shown."
		ev.Extra["limitations"] = "Records shell creation, not which commands ran inside the shell or whether the session was unauthorized. Legitimate administration, PowerShell Remoting, and orchestration tools routinely create WSMan shells."
	case 169:
		user := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["username"], p["UserName"], p["user"])))
		mech := strings.TrimSpace(firstNonEmpty(p["authenticationMechanism"], p["AuthenticationMechanism"]))
		if user == "" && mech == "" {
			return true, false
		}
		ev.User = firstNonEmpty(user, ev.User)
		ev.NetworkSource = firstNonEmpty(dashToEmpty(strings.TrimSpace(firstNonEmpty(p["clientIP"], p["ClientIP"], p["IpAddress"], p["ipAddress"]))), dashToEmpty(strings.TrimSpace(in.RemoteHost)))
		setExtra(ev, "auth_mechanism", mech)
		setExtra(ev, "remote_host", ev.NetworkSource)
		ev.Extra["direction"] = "inbound"
		ev.Extra["action"] = "winrm_user_authenticated"
		ev.Extra["outcome"] = "success"
		ev.Extra["evidence_meaning"] = "WinRM server recorded successful user authentication over WinRM using the mechanism shown."
		ev.Extra["limitations"] = "Authentication record only; does not establish which commands were executed or whether access was unauthorized."
	}
	return true, true
}

func normalizeFirewallEvent(ev *model.Event, in Input) (handled, mapped bool) {
	switch in.EventID {
	case 2004, 2005, 2006, 2033:
	default:
		return false, false
	}
	if !strings.EqualFold(in.Provider, firewallProvider) {
		return true, false
	}
	p := in.Data
	if in.EventID != 2033 && strings.TrimSpace(p["RuleId"]) == "" && strings.TrimSpace(p["RuleName"]) == "" {
		return true, false
	}
	ev.EventType = model.EventFirewallChange
	ev.User = firstNonEmpty(dashToEmpty(strings.TrimSpace(p["ModifyingUser"])), ev.User)
	if modApp := dashToEmpty(strings.TrimSpace(p["ModifyingApplication"])); modApp != "" {
		ev.ProcessPath = modApp
		ev.ProcessName = normalize.ProcessName(modApp)
		setExtra(ev, "modifying_application", modApp)
	}
	if appPath := dashToEmpty(strings.TrimSpace(p["ApplicationPath"])); appPath != "" {
		ev.FilePath = appPath
		setExtra(ev, "application_path", appPath)
	}
	setExtra(ev, "rule_id", p["RuleId"])
	setExtra(ev, "rule_name", truncateExtra(p["RuleName"], winServerFieldBytes))
	setExtra(ev, "direction", p["Direction"])
	setExtra(ev, "firewall_action", p["Action"])
	setExtra(ev, "enabled", p["Enabled"])
	setExtra(ev, "profiles", p["Profiles"])
	setExtra(ev, "protocol", p["Protocol"])
	setExtra(ev, "local_ports", p["LocalPorts"])
	setExtra(ev, "remote_ports", p["RemotePorts"])
	setExtra(ev, "remote_addresses", truncateExtra(p["RemoteAddresses"], winServerFieldBytes))
	setExtra(ev, "service_name", p["ServiceName"])

	switch in.EventID {
	case 2004:
		ev.Extra["action"] = "firewall_rule_added"
		ev.Extra["evidence_meaning"] = "Windows Defender Firewall recorded that a firewall rule was added."
	case 2005:
		ev.Extra["action"] = "firewall_rule_modified"
		ev.Extra["evidence_meaning"] = "Windows Defender Firewall recorded that a firewall rule was modified."
	case 2006:
		ev.Extra["action"] = "firewall_rule_deleted"
		ev.Extra["evidence_meaning"] = "Windows Defender Firewall recorded that a firewall rule was deleted."
	case 2033:
		ev.Extra["action"] = "firewall_all_rules_deleted"
		ev.Extra["evidence_meaning"] = "Windows Defender Firewall recorded that all rules were deleted from the firewall configuration."
	}
	ev.Extra["outcome"] = "success"
	ev.Extra["limitations"] = "Configuration record only; installers, Group Policy, and administrators routinely modify firewall rules. Does not establish malicious intent or that network traffic traversed the rule."
	return true, true
}

func normalizeNTLMOperationalEvent(ev *model.Event, in Input) (handled, mapped bool) {
	switch in.EventID {
	case 8001, 8002, 8003, 8004:
	default:
		return false, false
	}
	if !strings.EqualFold(in.Provider, ntlmProvider) {
		return true, false
	}
	p := in.Data
	ev.EventType = model.EventNTLMAuth
	ev.Extra["auth_package"] = "NTLM"
	setExtra(ev, "mechanism_oid", p["MechanismOID"])
	ev.Extra["outcome"] = "observed"

	if proc := dashToEmpty(strings.TrimSpace(p["ProcessName"])); proc != "" {
		ev.ProcessPath = proc
		ev.ProcessName = normalize.ProcessName(proc)
	}
	if pid := strings.TrimSpace(p["CallerPID"]); pid != "" {
		ev.PID = normalize.Int64(hexOrDec(pid))
	}

	switch in.EventID {
	case 8001:
		user := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["UserName"], p["ClientUserName"])))
		target := dashToEmpty(strings.TrimSpace(p["TargetName"]))
		if user == "" && target == "" && ev.ProcessName == "" {
			return true, false
		}
		ev.User = firstNonEmpty(user, ev.User)
		ev.NetworkDest = extractHostFromSPNOrTarget(target)
		setExtra(ev, "target_name", target)
		setExtra(ev, "target_domain", firstNonEmpty(p["DomainName"], p["ClientDomainName"]))
		setExtra(ev, "logon_id", p["ClientLUID"])
		ev.Extra["direction"] = "outbound"
		ev.Extra["action"] = "ntlm_outgoing_client_auth"
		ev.Extra["evidence_meaning"] = "NTLM Operational log recorded outgoing NTLM authentication traffic initiated by this host toward the target shown."
	case 8002:
		user := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["ClientUserName"], p["UserName"])))
		if user == "" && ev.ProcessName == "" && strings.TrimSpace(p["ClientLUID"]) == "" {
			return true, false
		}
		ev.User = firstNonEmpty(user, ev.User)
		setExtra(ev, "target_domain", firstNonEmpty(p["ClientDomainName"], p["DomainName"]))
		setExtra(ev, "logon_id", p["ClientLUID"])
		ev.Extra["direction"] = "inbound"
		ev.Extra["action"] = "ntlm_incoming_auth"
		ev.Extra["evidence_meaning"] = "NTLM Operational log recorded incoming NTLM authentication traffic received by this host."
	case 8003:
		user := dashToEmpty(strings.TrimSpace(p["UserName"]))
		ws := dashToEmpty(strings.TrimSpace(p["Workstation"]))
		if user == "" && ws == "" && ev.ProcessName == "" {
			return true, false
		}
		ev.User = firstNonEmpty(user, ev.User)
		setExtra(ev, "target_domain", p["DomainName"])
		setExtra(ev, "workstation_name", ws)
		setExtra(ev, "logon_type", p["LogonType"])
		ev.Extra["direction"] = "inbound"
		ev.Extra["action"] = "ntlm_domain_auth"
		ev.Extra["evidence_meaning"] = "NTLM Operational log recorded an NTLM authentication audit event in the domain."
	case 8004:
		user := dashToEmpty(strings.TrimSpace(p["UserName"]))
		ws := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["WorkstationName"], p["Workstation"])))
		sc := dashToEmpty(strings.TrimSpace(p["SChannelName"]))
		if user == "" && ws == "" && sc == "" {
			return true, false
		}
		ev.User = firstNonEmpty(user, ev.User)
		setExtra(ev, "schannel_name", sc)
		setExtra(ev, "schannel_type", p["SChannelType"])
		setExtra(ev, "workstation_name", ws)
		setExtra(ev, "target_domain", p["DomainName"])
		ev.Extra["direction"] = "inbound"
		ev.Extra["action"] = "ntlm_dc_secure_channel_auth"
		ev.Extra["evidence_meaning"] = "NTLM Operational log recorded a domain controller NTLM authentication request over a secure channel."
	}
	ev.Extra["limitations"] = "NTLM audit record; indicates NTLM protocol usage or blocking policy evaluation, not necessarily unauthorized access or credential theft. Legacy services and fallback authentication produce these routinely."
	return true, true
}

func normalizeBITSEvent(ev *model.Event, in Input) (handled, mapped bool) {
	switch in.EventID {
	case 3, 4, 59, 60:
	default:
		return false, false
	}
	if !strings.EqualFold(in.Provider, bitsProvider) {
		return true, false
	}
	p := in.Data
	jobID := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["jobId"], p["JobId"], p["Id"])))
	jobTitle := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["jobTitle"], p["JobTitle"])))
	transferID := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["transferId"], p["TransferId"])))

	remoteURL := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["url"], p["URL"], p["remoteUrl"], p["RemoteUrl"], p["remoteName"], p["RemoteName"])))
	localPath := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["localName"], p["LocalName"], p["localPath"], p["LocalPath"], p["fileName"], p["FileName"])))
	if name := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["name"], p["Name"]))); name != "" {
		lower := strings.ToLower(name)
		if remoteURL == "" && (strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "ftp://") || strings.HasPrefix(lower, `\\`)) {
			remoteURL = name
		} else if localPath == "" {
			localPath = name
		}
	}

	if jobID == "" && jobTitle == "" && transferID == "" && remoteURL == "" && localPath == "" {
		return true, false
	}

	ev.EventType = model.EventBITSTransfer
	ev.Extra["bits_event_id"] = strconv.Itoa(in.EventID)
	ev.User = firstNonEmpty(dashToEmpty(strings.TrimSpace(firstNonEmpty(p["jobOwner"], p["JobOwner"], p["user"], p["User"]))), ev.User)
	if procPath := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["processPath"], p["ProcessPath"]))); procPath != "" {
		ev.ProcessPath = procPath
		ev.ProcessName = normalize.ProcessName(procPath)
	}
	if pidStr := strings.TrimSpace(firstNonEmpty(p["processId"], p["ProcessId"])); pidStr != "" {
		ev.PID = normalize.Int64(hexOrDec(pidStr))
	}
	if remoteURL != "" {
		ev.NetworkDest = extractURLHost(remoteURL)
		v, cut := boundedRedacted(remoteURL, winServerURLBytes)
		setExtra(ev, "remote_url", v)
		if cut {
			ev.Extra["remote_url_truncated"] = "true"
		}
	}
	if localPath != "" {
		ev.FilePath = localPath
		setExtra(ev, "local_path", localPath)
	}
	setExtra(ev, "job_id", jobID)
	setExtra(ev, "job_title", truncateExtra(jobTitle, winServerFieldBytes))
	setExtra(ev, "transfer_id", transferID)
	setExtra(ev, "bytes_total", firstNonEmpty(p["bytesTotal"], p["BytesTotal"]))
	setExtra(ev, "bytes_transferred", firstNonEmpty(p["bytesTransferred"], p["BytesTransferred"]))
	setExtra(ev, "file_count", firstNonEmpty(p["fileCount"], p["FileCount"]))

	switch in.EventID {
	case 3:
		ev.Extra["action"] = "bits_job_created"
		ev.Extra["outcome"] = "observed"
		ev.Extra["evidence_meaning"] = "BITS Client recorded creation of a background transfer job."
	case 4:
		ev.Extra["action"] = "bits_job_completed"
		ev.Extra["outcome"] = "success"
		ev.Extra["evidence_meaning"] = "BITS Client recorded completion of a background transfer job."
	case 59:
		ev.Extra["action"] = "bits_transfer_started"
		ev.Extra["outcome"] = "observed"
		ev.Extra["evidence_meaning"] = "BITS Client recorded starting a transfer for the URL/job shown."
	case 60:
		ev.Extra["action"] = "bits_transfer_stopped"
		ev.Extra["outcome"] = "observed"
		ev.Extra["evidence_meaning"] = "BITS Client recorded stopping or finishing a file transfer for the URL/job shown."
	}
	ev.Extra["limitations"] = "Windows Update, Defender, browsers, and software updaters use BITS routinely. A BITS transfer record does not establish that a downloaded file was executed or malicious."
	return true, true
}

func normalizeOpenSSHEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if in.EventID != 4 {
		return false, false
	}
	if !strings.EqualFold(in.Provider, openSSHProvider) {
		return true, false
	}
	p := in.Data
	raw := strings.TrimSpace(firstNonEmpty(p["payload"], p["Payload"], in.Description))
	if raw == "" {
		return true, false
	}
	if len(raw) > openSSHMaxScanBytes {
		raw = raw[:openSSHMaxScanBytes]
	}
	m := openSSHAuthRe.FindStringSubmatch(raw)
	if len(m) < 6 {
		// Non-authentication OpenSSH Operational Event ID 4 message (e.g., server
		// startup, disconnect, or banner); leave unmapped rather than fabricating
		// a logon event.
		return true, false
	}
	status := strings.ToLower(m[1])
	method := strings.TrimSpace(m[2])
	invalidUser := m[3] != ""
	user := strings.TrimSpace(m[4])
	srcIP := strings.TrimSpace(m[5])
	srcPort := ""
	if len(m) >= 7 {
		srcPort = strings.TrimSpace(m[6])
	}

	ev.User = user
	ev.NetworkSource = srcIP
	ev.Extra["auth_package"] = "OpenSSH"
	setExtra(ev, "auth_method", method)
	setExtra(ev, "source_port", srcPort)
	if invalidUser {
		ev.Extra["invalid_user"] = "true"
	}
	if proc := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["process"], p["Process"]))); proc != "" {
		ev.ProcessName = normalize.ProcessName(proc)
	}
	if status == "accepted" {
		ev.EventType = model.EventLogonSuccess
		ev.Extra["action"] = "openssh_logon_succeeded"
		ev.Extra["outcome"] = "success"
		ev.Extra["evidence_meaning"] = "Windows OpenSSH server recorded a successful SSH authentication for the user and source address shown."
		ev.Extra["limitations"] = "Authentication record only; does not establish which commands were run in the SSH session or whether access was unauthorized."
	} else {
		ev.EventType = model.EventLogonFailure
		ev.Extra["action"] = "openssh_logon_failed"
		ev.Extra["outcome"] = "failure"
		ev.Extra["failure_reason"] = "openssh_" + strings.ToLower(method) + "_failed"
		ev.Extra["evidence_meaning"] = "Windows OpenSSH server recorded a failed SSH authentication attempt for the user and source address shown."
		ev.Extra["limitations"] = "A failed authentication attempt; does not establish credential compromise or intent. Internet-exposed SSH services routinely receive automated scanning."
	}
	return true, true
}

func normalizeDirectoryServiceEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if !strings.EqualFold(in.Channel, "Security") || !strings.EqualFold(in.Provider, securityProvider) {
		return true, false
	}
	p := in.Data
	switch in.EventID {
	case 4662:
		if strings.TrimSpace(p["ObjectName"]) == "" && strings.TrimSpace(p["ObjectType"]) == "" && strings.TrimSpace(p["Properties"]) == "" && strings.TrimSpace(p["AccessMask"]) == "" {
			return true, false
		}
		// Filter noisy routine Security 4662 records so only DCSync replication
		// extended-right GUIDs or sensitive AD object classes (domainDNS,
		// pKICertificateTemplate, groupPolicyContainer) are emitted.
		if !isHighSignal4662(p["ObjectType"], p["ObjectName"], p["Properties"]) {
			return true, false
		}
		ev.EventType = model.EventDirectoryServiceAccess
		ev.User = firstNonEmpty(dashToEmpty(strings.TrimSpace(p["SubjectUserName"])), ev.User)
		setExtra(ev, "actor_domain", p["SubjectDomainName"])
		setExtra(ev, "actor_sid", p["SubjectUserSid"])
		setExtra(ev, "logon_id", p["SubjectLogonId"])
		setExtra(ev, "object_server", p["ObjectServer"])
		setExtra(ev, "object_type", p["ObjectType"])
		setExtra(ev, "object_name", p["ObjectName"])
		setExtra(ev, "operation_type", p["OperationType"])
		setExtra(ev, "access_mask", p["AccessMask"])
		setExtra(ev, "access_list", truncateExtra(p["AccessList"], winServerFieldBytes))
		setExtra(ev, "properties", truncateExtra(p["Properties"], winServerURLBytes))
		ev.Extra["action"] = "directory_service_object_accessed"
		ev.Extra["outcome"] = "observed"
		ev.Extra["evidence_meaning"] = "Security auditing recorded an operation on an Active Directory object with the access mask and properties shown."
		ev.Extra["limitations"] = "An audited directory operation; does not by itself establish unauthorized access, credential extraction, or malicious intent. Domain controllers, Entra ID Connect, and administrative tools perform directory operations routinely."
		return true, true
	case 5136:
		if strings.TrimSpace(p["ObjectDN"]) == "" && strings.TrimSpace(p["ObjectGUID"]) == "" && strings.TrimSpace(p["AttributeLDAPDisplayName"]) == "" {
			return true, false
		}
		ev.EventType = model.EventDirectoryServiceModify
		ev.User = firstNonEmpty(dashToEmpty(strings.TrimSpace(p["SubjectUserName"])), ev.User)
		setExtra(ev, "actor_domain", p["SubjectDomainName"])
		setExtra(ev, "actor_sid", p["SubjectUserSid"])
		setExtra(ev, "logon_id", p["SubjectLogonId"])
		setExtra(ev, "ds_name", p["DSName"])
		setExtra(ev, "ds_type", p["DSType"])
		setExtra(ev, "object_dn", p["ObjectDN"])
		setExtra(ev, "object_name", p["ObjectDN"])
		setExtra(ev, "object_guid", p["ObjectGUID"])
		setExtra(ev, "object_class", p["ObjectClass"])
		setExtra(ev, "attribute_name", p["AttributeLDAPDisplayName"])
		if val, ok := p["AttributeValue"]; ok && strings.TrimSpace(val) != "" {
			v, cut := boundedRedacted(val, 1024)
			setExtra(ev, "attribute_value", v)
			if cut {
				ev.Extra["attribute_value_truncated"] = "true"
			}
		}
		setExtra(ev, "operation_type", p["OperationType"])
		setExtra(ev, "op_correlation_id", p["OpCorrelationID"])
		ev.Extra["action"] = "directory_service_object_modified"
		ev.Extra["outcome"] = "success"
		ev.Extra["evidence_meaning"] = "Security auditing recorded a modification to an Active Directory object attribute."
		ev.Extra["limitations"] = "May be authorized directory administration or automated service updates. Does not establish malicious intent or the prior attribute value."
		return true, true
	default:
		return false, false
	}
}

// normalizeSMBShareAccessEvent maps Windows Security Event IDs 5140 (network
// share object accessed) and 5145 (detailed file share object access check).
func normalizeSMBShareAccessEvent(ev *model.Event, in Input) (handled, mapped bool) {
	ch := strings.ToLower(strings.TrimSpace(in.Channel))
	if ch != "" && ch != "security" {
		return false, false
	}
	p := in.Data
	shareName := strings.TrimSpace(firstNonEmpty(p["ShareName"], p["ShareLocalPath"]))
	relTarget := strings.TrimSpace(p["RelativeTargetName"])
	ip := dashToEmpty(strings.TrimSpace(firstNonEmpty(p["IpAddress"], p["SourceAddress"], in.RemoteHost)))
	if shareName == "" && relTarget == "" && ip == "" {
		return true, false
	}
	ev.EventType = model.EventSMBShareAccess
	ev.User = firstNonEmpty(dashToEmpty(strings.TrimSpace(p["SubjectUserName"])), ev.User)
	ev.NetworkSource = ip
	if relTarget != "" && shareName != "" {
		ev.FilePath = strings.TrimRight(shareName, `\`) + `\` + strings.TrimLeft(relTarget, `\`)
	} else {
		ev.FilePath = firstNonEmpty(shareName, relTarget)
	}
	setExtra(ev, "actor_domain", p["SubjectDomainName"])
	setExtra(ev, "actor_sid", p["SubjectUserSid"])
	setExtra(ev, "logon_id", p["SubjectLogonId"])
	setExtra(ev, "object_type", p["ObjectType"])
	setExtra(ev, "share_name", shareName)
	setExtra(ev, "share_local_path", p["ShareLocalPath"])
	setExtra(ev, "relative_target_name", truncateExtra(relTarget, winServerFieldBytes))
	setExtra(ev, "source_port", dashToEmpty(strings.TrimSpace(p["IpPort"])))
	setExtra(ev, "access_mask", p["AccessMask"])
	setExtra(ev, "access_list", truncateExtra(p["AccessList"], winServerFieldBytes))
	if in.EventID == 5145 {
		ev.Extra["action"] = "smb_share_object_checked"
		ev.Extra["evidence_meaning"] = "Security auditing recorded a detailed file-share object access check (5145) naming the share, relative file path, and client IP."
	} else {
		ev.Extra["action"] = "smb_share_accessed"
		ev.Extra["evidence_meaning"] = "Security auditing recorded a network share connection (5140) naming the share and client IP."
	}
	ev.Extra["outcome"] = "observed"
	ev.Extra["limitations"] = "Administrative tools, backup agents, and Group Policy access shares such as SYSVOL/IPC$/ADMIN$ routinely; corroborate with logon (4624), service creation (7045), or file creation."
	return true, true
}

var (
	highSignal4662PropGUIDs = []string{
		"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", // DS-Replication-Get-Changes
		"1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", // DS-Replication-Get-Changes-All
		"89e95b76-444d-4c62-991a-0facbeda640c", // DS-Replication-Get-Changes-In-Filtered-Set
	}
	highSignal4662ObjectClasses = []string{
		"domaindns",
		"19195a5b-6da0-11d0-afd3-00c04fd930c9", // domainDNS schema GUID
		"pkicertificatetemplate",
		"e5209ca2-3bba-11d2-90cc-00c04fd91ab1", // pKICertificateTemplate schema GUID
		"grouppolicycontainer",
		"f30e3bc2-9ff0-11d1-b603-0000f80367c1", // groupPolicyContainer schema GUID
	}
)

func isHighSignal4662(objectType, objectName, properties string) bool {
	propsLower := strings.ToLower(properties)
	for _, guid := range highSignal4662PropGUIDs {
		if strings.Contains(propsLower, guid) {
			return true
		}
	}
	typeLower := strings.ToLower(objectType)
	nameLower := strings.ToLower(objectName)
	for _, cls := range highSignal4662ObjectClasses {
		if strings.Contains(typeLower, cls) || strings.Contains(nameLower, cls) {
			return true
		}
	}
	return false
}

// winrmRemoteHost extracts the hostname or IP from a WinRM Event ID 6
// connection string such as "DC01.corp.local/wsman?PSVersion=5.1" or
// "https://10.0.0.5:5986/wsman".
func winrmRemoteHost(conn string) string {
	s := dashToEmpty(strings.TrimSpace(conn))
	if s == "" {
		return ""
	}
	candidate := s
	if !strings.Contains(candidate, "://") {
		candidate = "http://" + candidate
	}
	if u, err := url.Parse(candidate); err == nil && u.Hostname() != "" {
		return strings.TrimSpace(u.Hostname())
	}
	// Fallback: strip path/query and port manually.
	if i := strings.IndexAny(s, "/?"); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.TrimSpace(h)
	}
	return strings.Trim(s, "[] ")
}

func extractURLHost(raw string) string {
	s := dashToEmpty(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `\\`) {
		return uncHost(s)
	}
	if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return ""
}

func extractHostFromSPNOrTarget(target string) string {
	s := dashToEmpty(strings.TrimSpace(target))
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `\`) {
		return uncHost(s)
	}
	if _, after, ok := strings.Cut(s, "/"); ok {
		s = after
	}
	if i := strings.IndexAny(s, "/\\"); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.TrimSpace(h)
	}
	if strings.ContainsAny(s, " \t") {
		return ""
	}
	return strings.TrimSpace(s)
}
