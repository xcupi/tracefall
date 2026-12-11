package model

// Windows remote authentication and session transitions are deliberately not
// logon_success: authentication does not prove an unrestricted usable desktop,
// and reconnection/disconnection does not create/terminate the logon session.
const (
	EventRemoteAuthentication = "remote_authentication"
	EventSessionChange        = "session_change"
	// Task changes describe configuration, never successful execution.
	EventScheduledTaskChange = "scheduled_task_change"
	// Task Scheduler execution-side records (started/completed/process
	// launched/action started/action completed): observations, never merged.
	EventScheduledTaskRun = "scheduled_task_run"
	// Classic PowerShell engine/provider lifecycle records; not proof of
	// what was executed.
	EventPowerShellEngineLifecycle = "powershell_engine_lifecycle"
	// These are recorded actions, not findings of malicious intent.
	EventLogCleared        = "event_log_cleared"
	EventAuditPolicyChange = "audit_policy_change"

	// Defender configuration and history records (Operational 5004/5007/1013).
	// They record that the engine's configuration changed, or that its stored
	// detection history was deleted; neither names an actor or a cause.
	EventAntimalwareConfigChange   = "antimalware_configuration_change"
	EventAntimalwareHistoryDeleted = "antimalware_history_deleted"
	// WMI-Activity client failures and temporary event consumers (5858/5860):
	// attempt/registration evidence, never proof of execution or intent.
	EventWMIActivity = "wmi_activity"
	// Task Scheduler trigger/launch-request records (107/108/110/119/322).
	// Distinct from scheduled_task_run: a launch request that was ignored (322)
	// or a trigger firing is not a recorded task run.
	EventScheduledTaskLaunch = "scheduled_task_launch"
	// SMB server security audit records (551/1009).
	EventSMBSecurity = "smb_security_event"
	// Security 4703 (token privileges adjusted) and 4689 (process exited).
	EventTokenRightAdjusted = "token_right_adjusted"
	EventProcessExit        = "process_exit"
	// PowerShell 4100: an error raised while a pipeline executed.
	EventPowerShellPipelineError = "powershell_pipeline_error"
	// Remote Desktop CLIENT Operational records (1024/1026): a connection
	// attempt and a disconnection notification observed by the client. The
	// client writes what it did, not what the server accepted, so this is
	// never authentication success, connectivity success, logon, or logoff.
	EventRDPClientActivity = "rdp_client_activity"

	// Windows Server 2016-2025 extended operational & AD/DC audit records.
	// WinRM Operational (6/91/169): WSMan session/shell creation and user auth.
	EventWinRMSession = "winrm_session"
	// Windows Firewall With Advanced Security (2004/2005/2006/2033): firewall rule changes.
	EventFirewallChange = "firewall_change"
	// BITS Client Operational (3/4/59/60): background transfer job lifecycle.
	EventBITSTransfer = "bits_transfer"
	// Active Directory / Security 4662 (object access) and 5136 (object modified).
	EventDirectoryServiceAccess = "directory_service_access"
	EventDirectoryServiceModify = "directory_service_modify"
	// Active Directory Certificate Services (4886/4887/4888): certificate request lifecycle.
	EventCertificateService = "certificate_service"
	// Windows DNS Server Audit (515/541/561/562): record, setting, and zone changes.
	EventDNSServerAudit = "dns_server_audit"
	// Windows system clock change audit records (Security 4616, Kernel-General 1).
	EventSystemTimeChanged = "system_time_changed"
)

// windowsIdentityExtras returns the Extra keys that distinguish two records of
// the event types added for G02 when Windows events tie on time, host, user
// and process. The hash appends them ONLY for these types (and the two service
// termination IDs), so the identity of every historical Windows event is
// unchanged. The values are the fields that make one real record differ from
// another of the same kind; they are never source-file or collection identity.
func windowsIdentityExtras(e Event) []string {
	switch e.EventType {
	case EventAntimalwareConfigChange:
		return []string{"config_category", "config_setting", "old_value", "new_value", "feature_name", "configuration", "feature_id"}
	case EventAntimalwareHistoryDeleted:
		return []string{"history_deleted_time_recorded", "user_domain", "user_sid"}
	case EventWMIActivity:
		return []string{"action", "client_machine", "client_process_id", "namespace", "query", "operation_id", "operation", "result_code", "component", "possible_cause"}
	case EventScheduledTaskLaunch:
		return []string{"action", "task_name", "task_instance_id", "existing_instance_id", "user_context", "logon_user"}
	case EventSMBSecurity:
		return []string{"action", "session_id", "session_guid", "connection_guid", "client_name", "client_address_recorded", "status", "translated_status", "spn", "reason_code"}
	case EventTokenRightAdjusted:
		return []string{"target_logon_id", "enabled_privileges", "disabled_privileges"}
	case EventProcessExit:
		return []string{"exit_status", "process_path"}
	case EventPowerShellPipelineError:
		return []string{"severity", "host_name", "host_application", "command_name", "script_name", "pipeline_id", "runspace_id", "sequence_number", "error_message", "fully_qualified_error_id"}
	case EventServiceMessage:
		// Service Control Manager 7031/7024 and NTFS Operational 4/9/500 only;
		// 7036/7040 keep their identity.
		if e.EventID == 7031 || e.EventID == 7024 {
			return []string{"action", "service_name", "termination_count", "corrective_action_delay_ms", "recovery_action_code", "recovery_action", "service_error_ref"}
		}
		if (e.EventID == 4 || e.EventID == 9 || e.EventID == 500) && (e.Extra["action"] == "ntfs_volume_mounted" || e.Extra["action"] == "ntfs_volume_opened" || e.Extra["action"] == "ntfs_usn_journal") {
			return []string{"action", "device_name", "volume_guid", "volume_id", "volume_name", "journal_id"}
		}
		if (e.EventID == 325 || e.EventID == 326 || e.EventID == 327) && e.Extra["category"] == "esent_ntds_activity" {
			return []string{"action", "category", "message"}
		}
	case EventAccountChange:
		// Security 4799 local group enumeration only; historical account-change
		// events keep their identity.
		if e.EventID == 4799 && e.Extra["action"] == "local_group_enumerated" {
			return []string{"action", "object_name", "object_sid", "caller_process_id", "caller_process_name"}
		}
	case EventWinRMSession:
		return []string{"action", "direction", "connection", "remote_host", "resource_uri", "shell_id", "auth_mechanism"}
	case EventFirewallChange:
		return []string{"action", "rule_id", "rule_name", "direction", "firewall_action", "local_ports", "remote_ports", "protocol", "modifying_application"}
	case EventBITSTransfer:
		return []string{"action", "job_id", "transfer_id", "job_title", "remote_url", "local_path"}
	case EventDirectoryServiceAccess:
		return []string{"object_server", "object_type", "object_name", "operation_type", "access_mask", "properties"}
	case EventDirectoryServiceModify:
		return []string{"object_dn", "object_guid", "object_class", "attribute_name", "attribute_value", "operation_type", "op_correlation_id"}
	case EventCertificateService:
		return []string{"action", "request_id", "requester", "subject_name", "template", "attributes", "disposition"}
	case EventDNSServerAudit:
		return []string{"action", "zone_name", "record_name", "record_type", "record_data", "setting_name", "new_value"}
	case EventSystemTimeChanged:
		return []string{"previous_time", "new_time", "change_reason", "process_id"}
	case EventNTLMAuth:
		// NTLM Operational 8001-8004 only; historical Security 4776 keeps its identity.
		if e.EventID >= 8001 && e.EventID <= 8004 {
			return []string{"action", "target_name", "workstation_name", "schannel_name", "schannel_type", "mechanism_oid"}
		}
	case EventLogonSuccess, EventLogonFailure:
		// OpenSSH/Operational Event ID 4 only; historical Security 4624/4625 keep their identity.
		if e.Extra["auth_package"] == "OpenSSH" {
			return []string{"auth_package", "auth_method", "source_port"}
		}
	}
	return nil
}
