package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// unitSep is used to join identity fields before hashing. It's not a
// character normalized event field values can plausibly contain, which
// keeps the join unambiguous (unlike e.g. joining with "|", which a
// command line or file path could legitimately contain).
const unitSep = "\x1f"

// ComputeDedupHash computes a stable identity for an event based on the fields
// that describe *what happened*, not *where Tracefall heard about it
// from*: event type, timestamp, host, user, process (name, parent name,
// PID, PPID), file path, registry path, artifact type, Windows event ID,
// and network destination. Two normalized events with the same hash are
// treated as the same real-world observation.
//
// CaseID, CollectionID, source file identity, Parser and Confidence do not
// identify what happened and are excluded. Most Extra metadata is excluded
// too: renderer/recovery notes must not split recollections. Artifact-scoped
// exceptions below retain Windows record/session/object/script identity,
// task namespace/local registration readings, and memory object attributes.
// CommandLine is retained for Windows events and undated artifacts; unrelated
// timestamped artifacts preserve their historical identity unchanged.
func (e Event) ComputeDedupHash() string {
	parts := []string{
		e.EventType,
		e.Timestamp.UTC().Format("2006-01-02T15:04:05.000000000Z"),
		strings.ToUpper(strings.TrimSpace(e.Host)),
		e.User,
		e.ProcessName,
		e.ParentProcessName,
		strconv.FormatInt(e.PID, 10),
		strconv.FormatInt(e.PPID, 10),
		e.FilePath,
		e.RegistryPath,
		e.ArtifactType,
		strconv.Itoa(e.EventID),
		e.NetworkDest,
		strconv.Itoa(e.NetworkDestPort),
	}
	// Timestamp-less artifacts (Phase 10A).
	//
	// A timestamp can help distinguish executions. For an artifact that
	// records no timestamp at all, that assumption does not hold -- every
	// command in a PowerShell ConsoleHost_history file shares the same
	// (zero) time, the same host, the same user and the same event type,
	// so without the command text they would all collapse into a single
	// event and the rest of the history would be silently lost.
	//
	// This historical zero-time rule does not affect timestamped hashes.
	// Windows Event Logs separately require command/script content below.
	//
	// The source reference (the line or record number) is included too.
	// Without it a command typed twice in one history file -- "ls" eleven
	// times in one shell history -- collapses into a single
	// event, and 25 of its 95 lines were silently lost. Re-importing the
	// same file yields the same line numbers, so cross-collection
	// deduplication of the same artifact still holds; two different lines
	// that happen to read the same stay two events.
	if e.Timestamp.IsZero() {
		parts = append(parts, e.CommandLine, e.SourceReference)
	}
	// Windows records can tie on time, user and host. Keep the recorded
	// channel/record number and semantic object/session/fragment identity,
	// never CSV row position, source path or collection identity. Explicit
	// metadata keys avoid hashing renderer/recovery notes or native-only
	// System metadata. Unrelated artifact hashes remain unchanged.
	if e.ArtifactType == ArtifactWindowsEventLog {
		parts = append(parts, strings.ToLower(strings.TrimSpace(e.Provider)), e.NetworkSource, e.CommandLine)
		for _, key := range []string{
			"evtx_record_id", "target_domain", "subject_domain", "logon_id", "subject_logon_id",
			"target_user_sid", "target_user_name", "linked_logon_id", "logon_type",
			"object_type", "object_name", "object_domain", "object_sid", "member", "member_sid",
			"actor_domain", "actor_sid", "script_block_id", "message_number",
		} {
			parts = append(parts, e.Extra[key])
		}
		// Record-kind specific identity for event types added after the
		// historical hash was fixed (including G02 and Windows Server 2016-2025
		// extended EVTX channels; see windowsIdentityExtras).
		for _, key := range windowsIdentityExtras(e) {
			parts = append(parts, e.Extra[key])
		}
	}
	// msdb rows are zone-less, so the zero-time rule keeps the per-file
	// ordinal, and the byte location (page + slot) is what makes two rows of
	// one table distinct. It is stable across re-collections of the same
	// database file and unique within one. Job ids and schedule ids are
	// included where the event carries them, so a page-layout shift on a
	// later checkpoint cannot merge a job with its neighbour.
	if e.ArtifactType == ArtifactMSDB {
		parts = append(parts, e.SourceReference, e.Extra["job_id"], e.Extra["schedule_id"],
			e.Extra["instance_id"], e.Extra["backup_set_id"], e.Extra["media_set_id"],
			e.Extra["step_id"], e.Extra["package_id"])
	}
	// History identity is the recorded detection plus its complete stateful
	// source content, not a filename or collection. Keep identifiers literal:
	// parser GUIDs are canonical, while malformed synthetic IDs stay distinct.
	if e.ArtifactType == ArtifactWMIRepository {
		parts = append(parts, e.Extra["wmi_native_key"], e.Extra["wmi_repository_sha256"], e.Extra["wmi_record_sha256"])
	}
	if e.ArtifactType == ArtifactDefenderHistory {
		parts = append(parts, e.Extra["detection_id"], e.Extra["source_sha256"])
	}
	// A task namespace path identifies the configured object, not an import
	// path. Equal commands in distinct tasks are distinct configurations.
	if e.ArtifactType == ArtifactScheduledTask {
		parts = append(parts, e.Extra["task_path"], e.Extra["timestamp_local"])
		if e.Timestamp.IsZero() && e.Extra["timestamp_local"] == "" {
			parts = append(parts, e.Extra["timestamp_original"])
		}
	}
	// TaskCache registry entries can share timestamps (or be undated) and
	// identical actions across distinct tasks. The cached GUID and namespace
	// path identify the task object across recollections.
	if e.ArtifactType == ArtifactTaskCache || e.EventType == EventTaskCacheEntry {
		parts = append(parts, e.Extra["task_guid"], e.Extra["task_path"])
	}
	// SQL text records can tie on timestamps, including explicit instants.
	// Keep per-file ordinal and recorded source/message identity for SQL only.
	if e.ArtifactType == ArtifactMSSQLLog || e.ArtifactType == ArtifactSQLAgentLog {
		parts = append(parts, e.SourceReference, e.Extra["timestamp_local"], e.Extra["message"], e.Extra["instance"], e.Extra["sql_source"], e.Extra["agent_message_id"])
	}
	// Trace rows are zone-less, so the zero-time rule already keeps the
	// per-file ordinal. Two different trace files number their rows from 1,
	// and a rolled file reuses ordinals, so the byte offset of the record is
	// part of identity: it is stable across re-collections of the same file
	// and distinct between files.
	if e.ArtifactType == ArtifactSQLTrace {
		parts = append(parts, e.Extra["record_offset"])
	}
	// NTFS records can share names and timestamps, including reused MFT slots.
	// Recorded record/sequence (MFT) or USN/offset (journal) distinguishes them;
	// collection and storage path do not, so recollections still deduplicate.
	if e.ArtifactType == ArtifactMFT || e.ArtifactType == ArtifactUsnJournal {
		parts = append(parts, e.SourceReference, e.Extra["mft_file_reference"])
	}
	// Journal entries are timestamped at microsecond resolution, so two
	// entries from the same process in the same microsecond would collapse
	// under the timestamped rule above. The per-file sequence number is what
	// tells them apart; it is included for this artifact only.
	if e.ArtifactType == ArtifactJournal {
		parts = append(parts, e.SourceReference)
	}
	// grafana.db keeps whole seconds, so rows of one table tie on type, time,
	// user and file. The table row ("login_attempt:id=3") is the record's
	// identity; the same database collected twice yields the same rows.
	if e.ArtifactType == ArtifactGrafanaDB {
		parts = append(parts, e.SourceReference)
	}
	// SRUM writes a row per application per interval, and services and packages
	// have no process name, so rows tie on type, time and user. The row's table
	// and AutoIncId (the source reference) identify it, and they are the same
	// when the same database is collected again.
	if e.ArtifactType == ArtifactSRUM || e.ArtifactType == ArtifactWebCache {
		parts = append(parts, e.SourceReference)
	}
	// Most Extra fields are interpretation or renderer metadata, not identity.
	// Memory observations are the exception: a PID at snapshot time may own
	// many regions, services and sockets. Include their explicit object fields
	// (never the source row index), so distinct objects survive while genuine
	// repeated observations still deduplicate. The artifact guard leaves every
	// historical non-memory hash unchanged, including network log events.
	if e.ArtifactType == ArtifactMemoryAnalysis {
		switch e.EventType {
		case EventMemoryInjection:
			parts = append(parts, e.Extra["start_vpn"], e.Extra["end_vpn"])
		case EventMemoryFileContent:
			// Recovered file content from memory (windows.dumpfiles) can emit
			// multiple parts for the same FilePath (e.g. DataSectionObject vs
			// ImageSectionObject) or distinct FILE_OBJECTs sharing a path at
			// the same snapshot time. Keep the content hash, memory cache
			// section, and FILE_OBJECT offset emitted by the parser so distinct
			// files/parts stay distinct while identical re-imports deduplicate.
			parts = append(parts, e.Extra["sha256"], e.Extra["memory_cache"], e.Extra["file_object_offset"])
		case EventMemoryService:
			parts = append(parts, e.Extra["service_name"], e.Extra["state"],
				e.Extra["start_type"], e.Extra["service_type"], e.Extra["binary_registry"], e.Extra["dll"])
		case EventNetworkConnection, EventNetworkListener:
			parts = append(parts, e.NetworkSource, e.Extra["local_port"],
				e.Extra["protocol"], e.Extra["state"])
		// Events recovered by the native scanner (internal/memory/native.go's
		// event types). They share the snapshot time, host and artifact type
		// with every other object found in the same image, so without their
		// own identity the second string, command, record or header would be
		// dropped as a duplicate of the first -- on a real image that collapsed
		// tens of thousands of indicators into one event. The fields appended
		// here describe the object itself, so re-importing the same image
		// still deduplicates. The type strings are literals because this
		// package cannot import internal/memory (memory imports model).
		case "memory_string_indicator":
			parts = append(parts, e.Extra["kind"], e.Extra["indicator"])
		case "memory_command_fragment":
			parts = append(parts, e.CommandLine)
		case "memory_evtx_record":
			// A carved record's identity is the record in its channel; the
			// offset keeps two copies of one log at different addresses
			// distinct, because each is a separate observation in memory.
			parts = append(parts, e.Extra["evtx_record_id"], e.Extra["evtx_channel"], e.Extra["physical_offset"])
		case "memory_pe_header":
			parts = append(parts, e.Extra["physical_offset"])
		// High-value plugin events. Every one is one object observed at the
		// snapshot; without its own attribute the second privilege, thread,
		// module or SID list of the same process would collapse on import.
		// Literals because this package cannot import the parser.
		case "memory_psxview":
			parts = append(parts, e.Extra["offset"])
		case "memory_process_hollowing_signal":
			parts = append(parts, e.Extra["notes"])
		case "memory_process_ghosting_signal":
			parts = append(parts, e.Extra["file_object"], e.Extra["base"])
		case "memory_process_masquerade_signal":
			parts = append(parts, e.Extra["peb_image_path"], e.Extra["eprocess_image_file_name"])
		case "memory_unlinked_module":
			parts = append(parts, e.Extra["base"], e.Extra["mapped_path"])
		case "memory_suspicious_thread":
			parts = append(parts, e.Extra["tid"], e.Extra["address"])
		case "memory_hidden_service":
			parts = append(parts, e.Extra["service_name"], e.Extra["offset"])
		case "memory_driver_without_module":
			parts = append(parts, e.Extra["driver_name"], e.Extra["offset"])
		case "memory_session":
			parts = append(parts, e.Extra["session_id"])
		case "memory_process_sids":
			parts = append(parts, e.Extra["sids"])
		case "memory_privilege":
			parts = append(parts, e.Extra["privilege"])
		case "memory_dll":
			parts = append(parts, e.Extra["base"], e.Extra["dll_name"])
		case "memory_userassist":
			parts = append(parts, e.Extra["name"], e.Extra["last_updated"], e.Extra["path"])
		case "memory_scheduled_task":
			parts = append(parts, e.Extra["task_name"], e.Extra["action"])
		case "memory_shimcache":
			parts = append(parts, e.Extra["order"], e.Extra["last_update"])
		case "memory_amcache":
			// sha1+entry_type alone cannot identify an entry: Amcache
			// rows often carry no SHA-1, and the Windows 8 Root\Programs
			// entries carry no Path either, so every program of one type
			// collapsed into a single event on import. The plugin emits no
			// per-entry key (program_id is used inside the plugin only to
			// pair a Program row with its File rows), so identity is the
			// recorded name and attribution. The path is already in the
			// base hash through FilePath (and ProcessName), and one
			// recorded time is the event timestamp; these four fields are
			// the rest of what mapAmcache emits about the entry.
			parts = append(parts, e.Extra["sha1"], e.Extra["entry_type"],
				e.Extra["product_name"], e.Extra["product_version"],
				e.Extra["company"], e.Extra["service"])
		case "memory_hive":
			parts = append(parts, e.Extra["offset"])
		case EventMemoryConsole:
			// Linux Volatility 3 bash history entries carry real CommandTime
			// timestamps, so distinct commands in the same second need their
			// source reference and command text preserved.
			parts = append(parts, e.SourceReference, e.CommandLine)
		case "memory_linux_hidden_module", "memory_linux_kernel_module":
			parts = append(parts, e.Extra["module_name"], e.Extra["offset"])
		case "memory_linux_ftrace_hook":
			parts = append(parts, e.Extra["module"], e.Extra["hooked_symbols"], e.Extra["callback_address"], e.Extra["ftrace_ops_address"])
		case "memory_linux_tracepoint_hook":
			parts = append(parts, e.Extra["module"], e.Extra["tracepoint"], e.Extra["probe_address"])
		case "memory_linux_syscall_hook":
			parts = append(parts, e.Extra["table_name"], e.Extra["syscall_index"], e.Extra["handler_address"])
		case "memory_linux_kmsg":
			parts = append(parts, e.SourceReference, e.Extra["kmsg_offset_sec"], e.Extra["line"])
		case "memory_linux_envvar":
			parts = append(parts, e.Extra["env_key"], e.Extra["env_value"])
		}
	}
	// SQL configuration values and SQL-provider insertion data are evidence
	// identity, not renderer metadata. Leave unrelated historical hashes alone.
	if e.ArtifactType == ArtifactSQLInstance {
		parts = append(parts, e.Extra["registry_value_data"], e.Extra["instance_id"])
	}
	if e.ArtifactType == ArtifactWindowsEventLog && (e.EventType == EventSQLMessage || e.EventType == EventSQLAgentMessage || e.EventType == EventSQLLoginFailed || e.EventType == EventSQLLoginSuccess) {
		parts = append(parts, e.Extra["sql_record_data"])
	}
	// SQL observations can tie; preserve source content and ordinal/span.
	// Collection IDs and runtime/renderer notes do not split recollections.
	if e.ArtifactType == ArtifactMSSQLExtendedEvents || e.ArtifactType == ArtifactMSSQLAudit {
		parts = append(parts, e.SourceReference, e.Extra["sql_source_sha256"], e.Extra["sql_record_sha256"])
	}
	// Shimcache (AppCompatCache) entries can share the same LastModified
	// timestamp or repeat the same file path at different cache positions or
	// across control sets. Include cache position, recorded file path, and
	// control set so distinct slots never collapse while a recollection of the
	// same hive still deduplicates.
	if e.EventType == EventShimcacheEntry {
		parts = append(parts, e.Extra["cache_position"], e.Extra["file_path"], e.Extra["control_set"])
	}
	// PowerShell transcripts may be converted with a host TimeBasis (making
	// Timestamp non-zero) and can run identical commands within the same second.
	// Retain the command text, source reference, and recorded local wall-clock.
	if e.ArtifactType == ArtifactPowerShellTranscript {
		parts = append(parts, e.CommandLine, e.SourceReference, e.Extra["local_time_recorded"])
	}
	// Firewall logs record 1-second resolution and many flows per second. Keep
	// line reference, source endpoint, action, protocol, and local reading so
	// distinct packets never collapse while identical re-imports deduplicate.
	if e.ArtifactType == ArtifactWindowsFirewallLog {
		parts = append(parts, e.SourceReference, e.NetworkSource, e.Extra["source_port"], e.Extra["action"], e.Extra["protocol"], e.Extra["local_time_recorded"])
	}
	// Linux auditd assigns a unique epoch.ms:serial audit_id per kernel event.
	// Including audit_id, command line, and network source preserves distinct
	// records even within the same millisecond.
	if e.ArtifactType == ArtifactLinuxAuditLog {
		parts = append(parts, e.Extra["audit_id"], e.CommandLine, e.NetworkSource)
	}
	// Linux persistence config files are undated, so zero-time already mixes
	// CommandLine and SourceReference; also include key/unit/schedule identity
	// so distinct entries remain distinct across normalized files.
	switch e.ArtifactType {
	case ArtifactLinuxCron:
		parts = append(parts, e.Extra["schedule"], e.Extra["source_path"])
	case ArtifactLinuxSystemdUnit:
		parts = append(parts, e.Extra["unit_name"], e.Extra["exec_start_pre"], e.Extra["source_path"])
	case ArtifactLinuxSSHAuthorizedKeys:
		parts = append(parts, e.Extra["key_fingerprint_sha256"], e.Extra["key_options"], e.Extra["source_path"])
	case ArtifactMongoDBLog:
		parts = append(parts, e.SourceReference, e.NetworkSource, e.Extra["category"], e.Extra["connection_count"])
	case ArtifactPostgreSQLLog:
		parts = append(parts, e.SourceReference, e.CommandLine, e.Extra["level"], e.Extra["message"])
	case ArtifactSyslog:
		if e.Extra["sysmon_event_id"] != "" {
			parts = append(parts, e.Extra["event_record_id"], e.CommandLine, e.NetworkSource, e.Extra["source_port"])
		}
	case ArtifactWindowsNotification:
		parts = append(parts, e.SourceReference, e.Extra["handler_id"], e.Extra["notification_type"], e.Extra["payload_text"])
	case ArtifactNotepadPP:
		parts = append(parts, e.SourceReference, e.Extra["entry_kind"], e.Extra["backup_path"], e.Extra["search_term"], e.Extra["content_sha256"])
	case ArtifactEximLog:
		parts = append(parts, e.SourceReference, e.NetworkSource, e.Extra["queue_id"], e.Extra["direction"], e.Extra["message"])
	case ArtifactVelociraptor:
		parts = append(parts, e.SourceReference, e.CommandLine, e.NetworkSource, e.Extra["velociraptor_artifact"], e.Extra["velociraptor_flow_id"], e.Extra["unit"], e.Extra["state"])
	case ArtifactLinuxKdump:
		parts = append(parts, e.Extra["os_release"], e.Extra["crashtime"], e.Extra["kernel_offset"])
	case ArtifactWebAccessLog, ArtifactIISLog:
		// Standard Apache/Nginx (%t / $time_local) and IIS W3C logs record
		// timestamps at 1-second resolution without unique request IDs.
		// Distinct requests within the same second (e.g. credential stuffing,
		// scanning, or REST API bursts) must retain their per-file line
		// ordinal and request attributes so they never collapse, while
		// re-importing the same log file still deduplicates identically.
		parts = append(parts, e.SourceReference, e.NetworkSource, e.Extra["method"], e.Extra["uri"], e.Extra["status"], e.Extra["bytes"])
	case ArtifactWindowsPCA:
		parts = append(parts, e.SourceReference, e.Extra["pca_source"], e.Extra["record_type"], e.Extra["program_id"], e.Extra["message"])
	case ArtifactBodyfile:
		parts = append(parts, e.SourceReference, e.Extra["inode"], e.Extra["mode"], e.Extra["mtime"], e.Extra["crtime"])
	case ArtifactPHPErrorLog:
		parts = append(parts, e.SourceReference, e.Extra["php_level"], e.Extra["source_file"], e.Extra["source_line"], e.Extra["message"])
	case ArtifactUSBDevice:
		parts = append(parts, e.RegistryPath, e.Extra["device_serial"], e.Extra["device_name"], e.Extra["mount_target"])
	case ArtifactRDPClientMRU:
		parts = append(parts, e.RegistryPath, e.NetworkDest, e.Extra["username_hint"], e.Extra["mru_name"])
	case ArtifactWordWheelQuery:
		parts = append(parts, e.RegistryPath, e.Extra["search_term"], e.Extra["mru_position"])
	case ArtifactFeatureUsage:
		parts = append(parts, e.RegistryPath, e.Extra["feature_usage_kind"], e.Extra["app_identifier"], e.Extra["run_count"])
	case ArtifactWindowsWER:
		parts = append(parts, e.ProcessPath, e.Extra["wer_event_type"], e.Extra["faulting_module"], e.Extra["exception_code"], e.Extra["report_identifier"])
	case ArtifactWindowsSetupAPI:
		parts = append(parts, e.SourceReference, e.Extra["device_instance_id"], e.Extra["usb_serial"], e.Extra["local_time_recorded"])
	case ArtifactHostsFile:
		parts = append(parts, e.NetworkDest, e.Extra["hostname"], e.Extra["aliases"], e.Extra["hosts_file"])
	case ArtifactWindowsBITSQmgr:
		parts = append(parts, e.SourceReference, e.Extra["job_id"], e.Extra["remote_url"], e.Extra["local_path"], e.Extra["notify_cmdline"])
	case ArtifactWindowsSearchIndex:
		parts = append(parts, e.SourceReference, e.Extra["document_id"], e.Extra["item_url"], e.FilePath)
	case ArtifactWindowsSYSVOLGPO:
		parts = append(parts, e.SourceReference, e.Extra["gpo_guid"], e.Extra["gpo_file_kind"], e.Extra["policy_key"], e.Extra["policy_value"], e.Extra["policy_data"])
	case ArtifactWindowsNTDSDit:
		parts = append(parts, e.SourceReference, e.Extra["sam_account_name"], e.Extra["object_sid"], e.Extra["dnt"])
	case ArtifactWindowsThumbcache:
		parts = append(parts, e.SourceReference, e.Extra["thumbcache_id"], e.Extra["data_sha256"], e.Extra["identifier"])
	case ArtifactWindowsRDPBitmapCache:
		parts = append(parts, e.SourceReference, e.Extra["cache_sha256"], e.Extra["tile_count"])
	case ArtifactWindowsETL:
		parts = append(parts, e.SourceReference, e.Extra["provider_guid"], e.Extra["etw_event_id"], e.Extra["thread_id"])
	case ArtifactRMMLog:
		parts = append(parts, e.SourceReference, e.Extra["rmm_tool"], e.Extra["remote_id"], e.NetworkSource, e.Extra["rmm_action"])
	case ArtifactWindowsAppCompatSDB:
		parts = append(parts, e.SourceReference, e.Extra["sdb_database_id"], e.Extra["target_exe"], e.Extra["shim_name"], e.Extra["shim_dll"])
	case ArtifactZeekLog:
		parts = append(parts, e.SourceReference, e.Extra["zeek_log_type"], e.Extra["zeek_uid"], e.Extra["fuid"], e.Extra["dns_query"], e.Extra["ja3"], e.Extra["notice_note"])
	case ArtifactSuricataEVE:
		parts = append(parts, e.SourceReference, e.Extra["suricata_event_type"], e.Extra["flow_id"], e.Extra["signature_id"], e.Extra["dns_query"], e.Extra["ja3"])
	case ArtifactSquidLog:
		parts = append(parts, e.SourceReference, e.NetworkSource, e.Extra["method"], e.Extra["url"], e.Extra["status"], e.Extra["bytes"])
	case ArtifactNetFlow:
		parts = append(parts, e.SourceReference, e.Extra["flow_format"], e.NetworkSource, e.NetworkDest, e.Extra["bytes_to_server"], e.Extra["packets_to_server"])
	case ArtifactPerimeterFirewall:
		parts = append(parts, e.SourceReference, e.Extra["firewall_vendor"], e.NetworkSource, e.NetworkDest, e.Extra["firewall_action"], e.Extra["alert_signature"])
	case ArtifactSQLiteWAL:
		parts = append(parts, e.SourceReference, e.Extra["wal_region"], e.Extra["wal_historical"], e.Extra["wal_page"], e.Extra["extracted_text"])
	case ArtifactMSTeams, ArtifactSlackDesktop, ArtifactZoomDesktop:
		parts = append(parts, e.SourceReference, e.Extra["app"], e.Extra["record_kind"], e.Extra["url"], e.Extra["filename"], e.Extra["sender"], e.Extra["workspace"])
	case ArtifactOneDrive:
		parts = append(parts, e.SourceReference, e.Extra["account_type"], e.Extra["user_email"], e.Extra["sync_action"], e.Extra["filename"], e.Extra["library_scope"])
	case ArtifactLinuxShellHistory:
		parts = append(parts, e.SourceReference, e.Extra["shell_kind"], e.CommandLine)
	case ArtifactLinuxBPFFirewall:
		parts = append(parts, e.SourceReference, e.Extra["triage_kind"], e.Extra["bpf_id"], e.Extra["bpf_name"], e.Extra["bpf_tag"], e.Extra["rule_table"], e.Extra["rule_chain"], e.CommandLine)
	case ArtifactAndroidSystem, ArtifactAndroidDatabase, ArtifactIOSCore, ArtifactMobileMessaging:
		parts = append(parts, e.SourceReference, e.Extra["platform"], e.Extra["app"], e.Extra["record_kind"], e.Extra["package_name"], e.Extra["peer"], e.Extra["url"], e.CommandLine)
	}
	if e.EventType == EventNetworkHTTP2 {
		parts = append(parts, e.SourceReference, e.NetworkSource, e.NetworkDest, e.Extra["http2_stream_id"], e.Extra["method"], e.Extra["authority"], e.Extra["path"])
	}
	if e.EventType == EventNetworkTunnel {
		parts = append(parts, e.SourceReference, e.NetworkSource, e.NetworkDest, e.Extra["tunnel_protocol"], e.Extra["tunnel_target"])
	}
	if e.EventType == EventMemoryPoolTagArtifact {
		parts = append(parts, e.SourceReference, e.Extra["pool_tag"], e.Extra["pool_kind"], e.Extra["memory_offset"])
	}
	if e.EventType == EventTLSHandshake {
		parts = append(parts, e.NetworkSource, e.NetworkDest, e.Extra["tls_server_name"], e.Extra["ja3"], e.Extra["ja4"], e.Extra["cert_sha256"])
	}
	if e.EventType == EventSMBShareAccess {
		parts = append(parts, e.NetworkSource, e.Extra["share_name"], e.Extra["relative_target_name"], e.Extra["access_mask"])
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, unitSep)))
	return hex.EncodeToString(sum[:])
}
