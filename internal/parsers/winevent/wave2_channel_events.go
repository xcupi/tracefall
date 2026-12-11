package winevent

import (
	"regexp"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
)

const (
	channelSetup               = "Setup"
	providerServicing          = "Microsoft-Windows-Servicing"
	channelDedupOperational    = "Microsoft-Windows-Deduplication/Operational"
	channelDedupDiagnostic     = "Microsoft-Windows-Deduplication/Diagnostic"
	channelServerManagerDeploy = "Microsoft-Windows-ServerManager-DeploymentProvider/Operational"
	channelWLANAutoConfigOp    = "Microsoft-Windows-WLAN-AutoConfig/Operational"
	channelUACFileVirtOp       = "Microsoft-Windows-UAC-FileVirtualization/Operational"
	channelApplication         = "Application"
	providerMsiInstaller       = "MsiInstaller"
	providerApplicationError   = "Application Error"
	providerWindowsErrorReport = "Windows Error Reporting"
	wave2MaxFieldLen           = 1024
)

var (
	reQuickAssistRelay  = regexp.MustCompile(`(?i)\b([a-z0-9][a-z0-9.-]*\.(?:communication\.microsoft\.com|relay\.[a-z0-9.-]+|remoteassistance\.[a-z0-9.-]+|quickassist\.[a-z0-9.-]+))\b`)
	reQuickAssistSender = regexp.MustCompile(`(?i)(?:senderUserId["']?\s*[:=]\s*["']?|)(8:acs:[A-Za-z0-9_:-]+)`)
	reQuickAssistMode   = regexp.MustCompile(`(?i)(?:setsharingmode|sharingMode)["']?\s*[:=\s]+["']?([A-Za-z0-9_-]+)`)
	reMsiPathInText     = regexp.MustCompile(`(?i)([A-Za-z]:\\[^\r\n"'<>|]+?\.msi)\b`)
)

// normalizeWave2ChannelEvent maps additional Windows operational, setup,
// deduplication, deployment, and Application channel events (Quick Assist,
// MsiInstaller, Application Error, and Windows Error Reporting).
func normalizeWave2ChannelEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if h, m := normalizeSetupServicingEvent(ev, in); h {
		return h, m
	}
	if h, m := normalizeDeduplicationEvent(ev, in); h {
		return h, m
	}
	if h, m := normalizeServerManagerDeployEvent(ev, in); h {
		return h, m
	}
	if h, m := normalizeWLANAutoConfigEvent(ev, in); h {
		return h, m
	}
	if h, m := normalizeUACFileVirtualizationEvent(ev, in); h {
		return h, m
	}
	if h, m := normalizeApplicationChannelEvent(ev, in); h {
		return h, m
	}
	return false, false
}

// ---------------- Setup (Microsoft-Windows-Servicing) ----------------

func normalizeSetupServicingEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if !strings.EqualFold(in.Channel, channelSetup) {
		return false, false
	}
	if !strings.EqualFold(in.Provider, providerServicing) {
		return false, false
	}
	var action string
	switch in.EventID {
	case 2:
		action = "servicing_package_installed"
	case 4:
		action = "servicing_package_reboot_required"
	case 7:
		action = "servicing_package_changing"
	case 9:
		action = "servicing_update_state"
	default:
		return false, false
	}

	p := in.Data
	pkgID := firstNonEmpty(p["PackageIdentifier"], p["PackageName"])
	updateName := firstNonEmpty(p["UpdateName"], p["FeatureName"])
	errCode := p["ErrorCode"]

	ev.EventType = model.EventPackageChange
	ev.Extra["action"] = action
	ev.Extra["category"] = "windows_servicing"
	setExtra(ev, "package_identifier", truncateExtra(pkgID, wave2MaxFieldLen))
	setExtra(ev, "update_name", truncateExtra(updateName, wave2MaxFieldLen))
	setExtra(ev, "intended_package_state", p["IntendedPackageState"])
	setExtra(ev, "current_package_state", p["CurrentPackageState"])
	setExtra(ev, "error_code", errCode)
	setExtra(ev, "client", truncateExtra(p["Client"], wave2MaxFieldLen))
	ev.Extra["evidence_meaning"] = "Windows Servicing (Setup log) recorded a package or Windows feature state transition."
	return true, true
}

// ---------------- Microsoft-Windows-Deduplication ----------------

func normalizeDeduplicationEvent(ev *model.Event, in Input) (handled, mapped bool) {
	isOp := strings.EqualFold(in.Channel, channelDedupOperational)
	isDiag := strings.EqualFold(in.Channel, channelDedupDiagnostic)
	if !isOp && !isDiag {
		return false, false
	}

	var action string
	switch {
	case isOp && in.EventID == 6153:
		action = "dedup_optimization_completed"
	case isOp && in.EventID == 6157:
		action = "dedup_garbage_collection_completed"
	case isOp && in.EventID == 6158:
		action = "dedup_scrubbing_completed"
	case isOp && in.EventID == 6170:
		action = "dedup_job_status"
	case isDiag && in.EventID == 8243:
		action = "dedup_diagnostic"
	default:
		return false, false
	}

	p := in.Data
	ev.EventType = model.EventServiceMessage
	ev.Extra["category"] = "windows_deduplication"
	ev.Extra["action"] = action
	setExtra(ev, "volume_name", firstNonEmpty(p["VolumeName"], p["VolumePath"], p["VolumeGuidPath"], p["Volume"]))
	setExtra(ev, "job_id", firstNonEmpty(p["JobId"], p["JobID"]))
	setExtra(ev, "saved_space", p["SavedSpace"])
	setExtra(ev, "optimized_file_count", p["OptimizedFileCount"])
	setExtra(ev, "savings_rate", p["SavingsRate"])
	setExtra(ev, "in_policy_file_count", p["InPolicyFileCount"])
	setExtra(ev, "total_file_count", firstNonEmpty(p["TotalFiles"], p["TotalFileCount"]))
	setExtra(ev, "elapsed_time", firstNonEmpty(p["ElapsedTime"], p["Duration"]))
	setExtra(ev, "error_code", firstNonEmpty(p["ErrorCode"], p["Status"], p["HRESULT"]))
	setExtra(ev, "message", truncateExtra(firstNonEmpty(p["Message"], p["ErrorMessage"], in.Description), wave2MaxFieldLen))
	if fp := firstNonEmpty(p["FilePath"], p["FileName"]); fp != "" {
		ev.FilePath = fp
	}
	ev.Extra["evidence_meaning"] = "Windows Data Deduplication recorded an optimization, maintenance, or diagnostic event."
	return true, true
}

// ---------------- Microsoft-Windows-ServerManager-DeploymentProvider ----------------

func normalizeServerManagerDeployEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if !strings.EqualFold(in.Channel, channelServerManagerDeploy) {
		return false, false
	}
	var action string
	switch in.EventID {
	case 203:
		action = "server_feature_install_started"
	case 204:
		action = "server_feature_install_completed"
	default:
		return false, false
	}

	p := in.Data
	ev.EventType = model.EventPackageChange
	ev.Extra["category"] = "server_manager_deployment"
	ev.Extra["action"] = action
	setExtra(ev, "feature_name", truncateExtra(firstNonEmpty(p["FeatureName"], p["ComponentName"], p["Name"], p["DisplayName"], p["param1"]), wave2MaxFieldLen))
	setExtra(ev, "request_id", firstNonEmpty(p["RequestGuid"], p["RequestId"]))
	setExtra(ev, "status", firstNonEmpty(p["Status"], p["Result"], p["param2"]))
	setExtra(ev, "error_code", p["ErrorCode"])
	setExtra(ev, "target_machine", p["TargetMachine"])
	setExtra(ev, "message", truncateExtra(firstNonEmpty(p["Message"], in.Description), wave2MaxFieldLen))
	ev.Extra["evidence_meaning"] = "Windows Server Manager DeploymentProvider recorded a Windows role or feature deployment lifecycle event."
	return true, true
}

// ---------------- Application Channel (Quick Assist, MsiInstaller, Crash/WER) ----------------

func normalizeApplicationChannelEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if !strings.EqualFold(in.Channel, channelApplication) {
		return false, false
	}
	provLow := strings.ToLower(strings.TrimSpace(in.Provider))

	switch {
	case strings.Contains(provLow, "quickassist") || strings.Contains(provLow, "quick assist") || strings.Contains(provLow, "remotehelp"):
		return normalizeQuickAssistEvent(ev, in)
	case strings.EqualFold(in.Provider, providerMsiInstaller):
		return normalizeMsiInstallerEvent(ev, in)
	case strings.EqualFold(in.Provider, providerApplicationError) && in.EventID == 1000:
		return normalizeAppError1000(ev, in)
	case strings.EqualFold(in.Provider, providerWindowsErrorReport) && in.EventID == 1001:
		return normalizeWER1001(ev, in)
	default:
		return false, false
	}
}

func normalizeQuickAssistEvent(ev *model.Event, in Input) (handled, mapped bool) {
	p := in.Data
	blob := collectDataBlob(p, in.Description)
	low := strings.ToLower(blob)

	action := "quick_assist_activity"
	switch {
	case strings.Contains(low, "quickassist.exe launched") || strings.Contains(low, "launched"):
		action = "launched"
	case strings.Contains(low, "sharingsessionconnected"):
		action = "sharing_session_connected"
	case strings.Contains(low, "beginsharing"):
		action = "begin_sharing"
	case strings.Contains(low, "setsharingmode"):
		action = "set_sharing_mode"
	case strings.Contains(low, "endsharing"):
		action = "end_sharing"
	}

	relayHost := firstNonEmpty(p["RelayHost"], p["relayHost"], p["RelayHostname"])
	if relayHost == "" {
		if m := reQuickAssistRelay.FindStringSubmatch(blob); m != nil {
			relayHost = m[1]
		}
	}
	senderID := firstNonEmpty(p["senderUserId"], p["SenderUserId"])
	if senderID == "" {
		if m := reQuickAssistSender.FindStringSubmatch(blob); m != nil {
			senderID = m[1]
		}
	}
	sharingMode := firstNonEmpty(p["SharingMode"], p["sharingMode"])
	if sharingMode == "" {
		if m := reQuickAssistMode.FindStringSubmatch(blob); m != nil {
			sharingMode = m[1]
		}
	}

	ev.EventType = model.EventRMMSession
	ev.ProcessName = "quickassist.exe"
	if relayHost != "" {
		ev.NetworkDest = relayHost
	}
	ev.Extra["rmm_tool"] = "quick_assist"
	ev.Extra["rmm_action"] = action
	ev.Extra["action"] = action
	setExtra(ev, "relay_host", relayHost)
	setExtra(ev, "sender_user_id", senderID)
	setExtra(ev, "sharing_mode", sharingMode)
	setExtra(ev, "session_id", firstNonEmpty(p["SessionId"], p["sessionId"]))
	setExtra(ev, "message", truncateExtra(blob, wave2MaxFieldLen))
	ev.Extra["evidence_meaning"] = "Windows Quick Assist logged remote assistance lifecycle or sharing session telemetry in the Application event log."
	return true, true
}

// msiPositionalArgs extracts positional parameters for MsiInstaller events.
// Native Windows Application.evtx stores MsiInstaller positional strings as a
// single BinXML StringArray rendered into Data1 as comma-separated values
// (e.g. "Install, 3.32.3, 1033, 0, Vendor, (NULL)" or
// "C:\Users\alice\setup.msi, 9888, (NULL), (NULL), (NULL), (NULL)").
// EvtxECmd CSV exports and named payloads instead populate param1..param6 or
// Data1..Data6 separately.
func msiPositionalArgs(p map[string]string) []string {
	clean := func(v string) string {
		v = strings.TrimSpace(v)
		if strings.EqualFold(v, "(null)") {
			return ""
		}
		return v
	}
	if p["param2"] != "" || p["Data2"] != "" {
		return []string{
			clean(firstNonEmpty(p["param1"], p["Data1"])),
			clean(firstNonEmpty(p["param2"], p["Data2"])),
			clean(firstNonEmpty(p["param3"], p["Data3"])),
			clean(firstNonEmpty(p["param4"], p["Data4"])),
			clean(firstNonEmpty(p["param5"], p["Data5"])),
			clean(firstNonEmpty(p["param6"], p["Data6"])),
		}
	}
	raw := strings.TrimSpace(firstNonEmpty(p["Data1"], p["param1"]))
	if raw == "" {
		return nil
	}
	if strings.Contains(raw, ", (NULL)") || strings.Count(raw, ", ") >= 3 {
		parts := strings.Split(raw, ", ")
		out := make([]string, len(parts))
		for i, part := range parts {
			out[i] = clean(part)
		}
		return out
	}
	return []string{clean(raw)}
}

func msiArg(args []string, idx int) string {
	if idx < 0 || idx >= len(args) {
		return ""
	}
	return args[idx]
}

func extractMsi11707ProductName(s string) string {
	s = strings.TrimSpace(s)
	const prefix = "Product:"
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		rest := strings.TrimSpace(s[len(prefix):])
		if sep := strings.Index(rest, " -- "); sep > 0 {
			return strings.TrimSpace(rest[:sep])
		}
		return rest
	}
	return s
}

func normalizeMsiInstallerEvent(ev *model.Event, in Input) (handled, mapped bool) {
	var action string
	switch in.EventID {
	case 1033:
		action = "msi_product_installed"
	case 1040:
		action = "msi_transaction_begin"
	case 1042:
		action = "msi_transaction_end"
	case 11707:
		action = "msi_install_completed"
	default:
		return false, false
	}

	p := in.Data
	args := msiPositionalArgs(p)
	isStringArray := p["param2"] == "" && p["Data2"] == "" && len(args) >= 4

	ev.EventType = model.EventPackageChange
	ev.Extra["installer"] = "MsiInstaller"
	ev.Extra["action"] = action

	var productName, productVer, productLang, manufacturer, msiPath, status string
	var clientPID int64
	switch in.EventID {
	case 1033:
		productName = firstNonEmpty(p["ProductName"], msiArg(args, 0))
		productVer = firstNonEmpty(p["ProductVersion"], msiArg(args, 1))
		if isStringArray {
			// Native Windows MsiInstaller 1033 StringArray order:
			// %1=ProductName, %2=ProductVersion, %3=ProductLanguage,
			// %4=InstallationStatus, %5=Manufacturer
			productLang = msiArg(args, 2)
			status = firstNonEmpty(p["Status"], msiArg(args, 3))
			manufacturer = firstNonEmpty(p["Manufacturer"], msiArg(args, 4))
			msiPath = firstNonEmpty(p["MsiPath"], p["PackagePath"], msiArg(args, 5))
		} else {
			productLang = firstNonEmpty(p["ProductLanguage"], msiArg(args, 2))
			manufacturer = firstNonEmpty(p["Manufacturer"], p["param4"], p["Data4"])
			status = firstNonEmpty(p["Status"], p["param5"], p["Data5"])
			msiPath = firstNonEmpty(p["MsiPath"], p["PackagePath"], p["param6"])
		}
	case 1040, 1042:
		msiPath = firstNonEmpty(p["MsiPath"], p["PackagePath"], msiArg(args, 0))
		clientPID = normalize.Int64(firstNonEmpty(p["ClientProcessId"], msiArg(args, 1)))
		productName = p["ProductName"]
	case 11707:
		raw11707 := firstNonEmpty(p["ProductName"], msiArg(args, 0))
		productName = extractMsi11707ProductName(raw11707)
		productVer = p["ProductVersion"]
		msiPath = firstNonEmpty(p["MsiPath"], p["PackagePath"])
		status = "0"
	}
	if msiPath == "" && in.Description != "" {
		if m := reMsiPathInText.FindStringSubmatch(in.Description); m != nil {
			msiPath = m[1]
		}
	}

	if msiPath != "" {
		ev.FilePath = msiPath
	}
	if clientPID > 0 {
		ev.PID = clientPID
	}
	setExtra(ev, "product_name", truncateExtra(productName, wave2MaxFieldLen))
	setExtra(ev, "product_version", productVer)
	setExtra(ev, "product_language", productLang)
	setExtra(ev, "manufacturer", truncateExtra(manufacturer, wave2MaxFieldLen))
	setExtra(ev, "msi_path", truncateExtra(msiPath, wave2MaxFieldLen))
	setExtra(ev, "install_status", status)
	setExtra(ev, "message", truncateExtra(in.Description, wave2MaxFieldLen))
	ev.Extra["evidence_meaning"] = "Windows Installer (MsiInstaller) recorded an MSI package transaction or product installation event."
	return true, true
}

func normalizeAppError1000(ev *model.Event, in Input) (handled, mapped bool) {
	p := in.Data
	appName := firstNonEmpty(p["AppName"], p["ApplicationName"], p["param1"], p["Data1"])
	appVer := firstNonEmpty(p["AppVersion"], p["param2"], p["Data2"])
	modName := firstNonEmpty(p["ModuleName"], p["FaultingModuleName"], p["param4"], p["Data4"])
	modVer := firstNonEmpty(p["ModuleVersion"], p["param5"], p["Data5"])
	excCode := firstNonEmpty(p["ExceptionCode"], p["param7"], p["Data7"])
	offset := firstNonEmpty(p["Offset"], p["param8"], p["Data8"])
	pidStr := firstNonEmpty(p["ProcessId"], p["param9"], p["Data9"])
	appPath := firstNonEmpty(p["AppPath"], p["param11"], p["Data11"])
	modPath := firstNonEmpty(p["ModulePath"], p["param12"], p["Data12"])

	if appName == "" && appPath == "" && modName == "" {
		return true, false
	}

	ev.EventType = model.EventApplicationCrash
	ev.ProcessPath = appPath
	ev.ProcessName = normalize.ProcessName(firstNonEmpty(appPath, appName))
	ev.FilePath = firstNonEmpty(appPath, modPath, appName)
	ev.PID = normalize.Int64(hexOrDec(pidStr))
	ev.Extra["action"] = "application_error"
	setExtra(ev, "faulting_application", appName)
	setExtra(ev, "app_version", appVer)
	setExtra(ev, "faulting_module", modName)
	setExtra(ev, "module_version", modVer)
	setExtra(ev, "exception_code", excCode)
	setExtra(ev, "fault_offset", offset)
	setExtra(ev, "faulting_module_path", modPath)
	ev.Extra["evidence_meaning"] = "Windows Application Error (Event ID 1000) recorded an unhandled application crash with faulting module and exception code."
	return true, true
}

func normalizeWER1001(ev *model.Event, in Input) (handled, mapped bool) {
	p := in.Data
	bucketID := firstNonEmpty(p["BucketId"], p["param1"], p["Data1"])
	eventName := firstNonEmpty(p["EventName"], p["param3"], p["Data3"])
	appName := firstNonEmpty(p["P1"], p["AppName"], p["param6"], p["Data6"])
	appVer := firstNonEmpty(p["P2"], p["AppVersion"], p["param7"], p["Data7"])
	modName := firstNonEmpty(p["P4"], p["ModuleName"], p["param9"], p["Data9"])
	reportID := firstNonEmpty(p["ReportId"], p["param17"], p["Data17"])

	if appName == "" && eventName == "" && bucketID == "" {
		return true, false
	}

	ev.EventType = model.EventApplicationCrash
	if appName != "" {
		ev.ProcessName = normalize.ProcessName(appName)
		ev.FilePath = appName
	}
	ev.Extra["action"] = "windows_error_reporting"
	setExtra(ev, "wer_bucket_id", bucketID)
	setExtra(ev, "wer_event_name", eventName)
	setExtra(ev, "faulting_application", appName)
	setExtra(ev, "app_version", appVer)
	setExtra(ev, "faulting_module", modName)
	setExtra(ev, "wer_report_id", reportID)
	ev.Extra["evidence_meaning"] = "Windows Error Reporting (Event ID 1001) recorded a crash or fault telemetry report."
	return true, true
}

func collectDataBlob(p map[string]string, desc string) string {
	var parts []string
	for _, k := range []string{"Message", "Data", "param1", "Data1", "Value", "Payload", "Details"} {
		if v := strings.TrimSpace(p[k]); v != "" {
			parts = append(parts, v)
		}
	}
	if len(parts) == 0 {
		for _, v := range p {
			if s := strings.TrimSpace(v); s != "" {
				parts = append(parts, s)
			}
		}
	}
	if s := strings.TrimSpace(desc); s != "" {
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

// ---------------- Microsoft-Windows-WLAN-AutoConfig/Operational ----------------

func normalizeWLANAutoConfigEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if !strings.EqualFold(in.Channel, channelWLANAutoConfigOp) {
		return false, false
	}
	var action string
	switch in.EventID {
	case 8001:
		action = "wlan_connected"
	case 8002:
		action = "wlan_connection_failed"
	case 8003:
		action = "wlan_disconnected"
	case 11000:
		action = "wlan_association_started"
	case 11001:
		action = "wlan_association_succeeded"
	case 11002:
		action = "wlan_association_failed"
	case 11004:
		action = "wlan_security_started"
	case 11005:
		action = "wlan_security_succeeded"
	case 11006:
		action = "wlan_security_failed"
	case 11010:
		action = "wlan_security_8021x_started"
	default:
		return false, false
	}

	p := in.Data
	ssid := strings.TrimSpace(p["SSID"])
	profile := strings.TrimSpace(p["ProfileName"])
	auth := firstNonEmpty(p["AuthenticationAlgorithm"], p["AuthAlgorithm"], p["Auth"])
	cipher := firstNonEmpty(p["CipherAlgorithm"], p["Cipher"])
	localMAC := firstNonEmpty(p["LocalMac"], p["LocalMAC"], p["LocalMacAddress"])
	bssid := firstNonEmpty(p["BSSID"], p["MacAddress"], p["PeerMac"])

	ev.EventType = model.EventNetworkConnection
	ev.Extra["category"] = "windows_wlan"
	ev.Extra["action"] = action
	setExtra(ev, "ssid", truncateExtra(ssid, wave2MaxFieldLen))
	setExtra(ev, "profile_name", truncateExtra(profile, wave2MaxFieldLen))
	setExtra(ev, "auth_algorithm", truncateExtra(auth, wave2MaxFieldLen))
	setExtra(ev, "cipher_algorithm", truncateExtra(cipher, wave2MaxFieldLen))
	setExtra(ev, "local_mac", localMAC)
	setExtra(ev, "bssid", bssid)
	setExtra(ev, "interface_guid", p["InterfaceGuid"])
	setExtra(ev, "interface_description", truncateExtra(p["InterfaceDescription"], wave2MaxFieldLen))
	setExtra(ev, "connection_mode", truncateExtra(p["ConnectionMode"], wave2MaxFieldLen))
	setExtra(ev, "bss_type", p["BSSType"])
	setExtra(ev, "connection_id", p["ConnectionId"])
	setExtra(ev, "phy_type", p["PHYType"])
	setExtra(ev, "rssi", p["RSSI"])
	setExtra(ev, "reason", truncateExtra(p["Reason"], wave2MaxFieldLen))
	setExtra(ev, "reason_code", p["ReasonCode"])
	setExtra(ev, "failure_reason", truncateExtra(p["FailureReason"], wave2MaxFieldLen))
	if ssid != "" {
		ev.NetworkDest = ssid
	}
	if localMAC != "" {
		ev.NetworkSource = localMAC
	}
	ev.Extra["evidence_meaning"] = "Windows WLAN-AutoConfig Operational log recorded wireless network association, authentication, connection, or disconnection telemetry."
	return true, true
}

// ---------------- Microsoft-Windows-UAC-FileVirtualization/Operational ----------------

// normalizeUACFileVirtualizationEvent maps Windows UAC File Virtualization
// Operational events (notably Event ID 4000 and 5004), which record unelevated
// processes attempting to write or create files inside protected system paths
// (ProgramData, Program Files, Windows) that the kernel redirects to the user's
// VirtualStore. In environments without Sysmon or 4688, these events often
// provide critical ground truth linking a process image (e.g. LOLBin or
// ransomware payload) to modified/encrypted file paths.
func normalizeUACFileVirtualizationEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if !strings.EqualFold(in.Channel, channelUACFileVirtOp) {
		return false, false
	}

	var action string
	evType := model.EventFilesystemModified
	switch in.EventID {
	case 4000:
		action = "uac_file_virtualized"
	case 5004:
		action = "uac_create_virtualized"
		evType = model.EventFileCreate
	case 5000, 5001, 5002, 5003, 5005, 5006:
		action = "uac_virtualization_operation"
	default:
		return false, false
	}

	p := in.Data
	procPath := strings.TrimSpace(firstNonEmpty(p["ProcessImageNameBuffer"], p["ProcessImageName"]))
	filePath := strings.TrimSpace(firstNonEmpty(p["FileNameBuffer"], p["FileName"]))
	sid := strings.TrimSpace(p["Sid"])

	ev.EventType = evType
	if procPath != "" {
		ev.ProcessPath = truncateExtra(procPath, wave2MaxFieldLen)
		ev.ProcessName = normalize.ProcessName(procPath)
	}
	if filePath != "" {
		ev.FilePath = truncateExtra(filePath, wave2MaxFieldLen)
	}
	if sid != "" && ev.User == "" {
		ev.User = sid
	}
	ev.Extra["category"] = "uac_file_virtualization"
	ev.Extra["action"] = action
	setExtra(ev, "user_sid", sid)
	setExtra(ev, "virtualized_file", truncateExtra(filePath, wave2MaxFieldLen))
	setExtra(ev, "flags", p["Flags"])
	setExtra(ev, "create_options", p["CreateOptions"])
	setExtra(ev, "desired_access", p["DesiredAccess"])
	setExtra(ev, "irp_major_function", p["IrpMajorFunction"])
	ev.Extra["evidence_meaning"] = "Windows UAC File Virtualization redirected an unelevated process file operation targeting a protected system directory."
	return true, true
}
