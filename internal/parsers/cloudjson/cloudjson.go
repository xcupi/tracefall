// Package cloudjson parses enterprise cloud, identity, EDR, and SIEM telemetry
// exported as JSON arrays ([...]), NDJSON/JSONL streams, or standard wrapper
// envelopes ({"events":[...]}, {"alerts":[...]}, {"logs":[...]}).
//
// Supported telemetry schemas:
//   - Okta System Log JSON (authentication, MFA push/approval, lifecycle events)
//   - JSON-exported Windows Security & Sysmon events (flat or nested EventData)
//   - Microsoft Defender Alerts JSON (with nested evidence extraction)
//   - SharePoint / Microsoft 365 Audit JSON
//   - DNS Resolver Query JSON (with hex-label & Shannon entropy covert-channel metadata)
//   - NetFlow JSON (src_ip, dst_ip, ports, protocol, bytes, packets)
package cloudjson

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	// ParserName identifies this parser and version.
	ParserName = "cloudjson@1"
	// ArtifactTypeCloudJSONTelemetry is the artifact type produced by this parser.
	ArtifactTypeCloudJSONTelemetry = "cloud_json_telemetry"

	// EventOktaSystemEvent is emitted for non-authentication Okta System Log
	// administrative/policy events that do not map to logon/account_change.
	EventOktaSystemEvent = "okta_system_event"
	// EventWindowsEventJSON is emitted for JSON-exported Windows events whose
	// EventID does not have a more specific normalized event type.
	EventWindowsEventJSON = "windows_event_json"

	maxFileBytes = 256 << 20 // 256 MiB
	maxEvents    = 250_000
	maxRawBytes  = 32 << 10
	maxFieldLen  = 2048
)

var (
	// ErrNotCloudJSON indicates the file does not match any supported cloud/SIEM JSON schema.
	ErrNotCloudJSON = errors.New("cloudjson: unrecognized cloud/SIEM JSON telemetry format")

	reKeyOktaEventType = regexp.MustCompile(`"eventType"\s*:`)
	reKeyOktaSignal    = regexp.MustCompile(`"(?:actor|debugContext|authenticationContext|published|displayMessage)"\s*:`)

	reKeyWinEventID = regexp.MustCompile(`"(?:EventID|event_id)"\s*:`)
	reKeyWinSignal  = regexp.MustCompile(`"(?:TimeCreated|UtcTime|Computer|CommandLine|TargetUserName|SubjectUserName|Image|ProcessName|NewProcessName|ServiceName|ServiceFileName|EventData|Channel|Hashes)"\s*:`)

	reKeyDefenderID     = regexp.MustCompile(`"(?:AlertId|alertId|alertCreationTime|machineName|computerDnsName|deviceName)"\s*:`)
	reKeyDefenderSignal = regexp.MustCompile(`"(?:severity|Severity|category|Category|title|Title|evidence|Evidence|sha256|SHA256|fileName|FileName)"\s*:`)

	reKeySPOP     = regexp.MustCompile(`"Operation"\s*:`)
	reKeySPSignal = regexp.MustCompile(`"(?:SiteUrl|SourceFileName|ObjectId|UserId|ClientIP|SourceRelativeUrl)"\s*:`)

	reKeyDNSQuery  = regexp.MustCompile(`"(?:qname|query|QueryName)"\s*:`)
	reKeyDNSSignal = regexp.MustCompile(`"(?:qtype|query_type|rrtype|rcode|response_code|response|answers|client_ip|src_ip)"\s*:`)

	reKeyFlowSrc    = regexp.MustCompile(`"(?:src_ip|source_ip|srcaddr)"\s*:`)
	reKeyFlowDst    = regexp.MustCompile(`"(?:dst_ip|dest_ip|dstaddr)"\s*:`)
	reKeyFlowSignal = regexp.MustCompile(`"(?:src_port|dst_port|dest_port|source_port|protocol|proto|bytes|packets|in_bytes|octets)"\s*:`)

	// Exclusion patterns for formats owned by dedicated parsers so content
	// sniffing never steals files from specialized parsers.
	reExcludeSuricata    = regexp.MustCompile(`"flow_id"\s*:`)
	reExcludeCloudTrail  = regexp.MustCompile(`"eventVersion"\s*:`)
	reExcludeGuardDuty   = regexp.MustCompile(`"arn:aws:guardduty:`)
	reExcludeEntraCat    = regexp.MustCompile(`"category"\s*:\s*"(?:SignInLogs|NonInteractiveUserSignInLogs|ServicePrincipalSignInLogs|ManagedIdentitySignInLogs|AuditLogs)"`)
	reExcludeEntraUPN    = regexp.MustCompile(`"userPrincipalName"\s*:`)
	reExcludeM365FullUAL = regexp.MustCompile(`"OrganizationId"\s*:`)
	reExcludeM365RecType = regexp.MustCompile(`"RecordType"\s*:`)
	reExcludeNfdump      = regexp.MustCompile(`"src[46]_addr"\s*:`)
	reExcludeVeloci      = regexp.MustCompile(`"ClientId"\s*:`)
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, and parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

// New returns a new enterprise cloud & SIEM JSON telemetry parser.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return ParserName }
func (Parser) ArtifactType() string { return ArtifactTypeCloudJSONTelemetry }

// Detect matches common enterprise cloud/SIEM JSON export filenames.
// Every match is verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if !strings.HasSuffix(base, ".json") && !strings.HasSuffix(base, ".jsonl") && !strings.HasSuffix(base, ".ndjson") {
		return false
	}
	markers := []string{
		"okta",
		"defender_alert", "defender-alert", "mde_alert", "mde-alert", "defender_incidents",
		"sharepoint", "sp_audit", "m365_audit",
		"dns_log", "dns_query", "dns_queries", "dns_resolver", "resolver_log",
		"netflow", "flow_log",
		"sysmon", "security_event", "windows_event", "winlog", "winevent",
		"siem_", "cloudjson",
	}
	for _, m := range markers {
		if strings.Contains(base, m) {
			return true
		}
	}
	return false
}

// DetectContent identifies any of the six supported JSON telemetry schemas
// while deliberately declining formats owned by specialized parsers.
func (Parser) DetectContent(header []byte) bool {
	return sniffSchema(header) != ""
}

// ConfirmContent validates the header against the six supported JSON schemas.
func (Parser) ConfirmContent(header []byte) bool {
	return sniffSchema(header) != ""
}

func sniffSchema(header []byte) string {
	if len(header) < 16 || bytes.IndexByte(header, 0x00) >= 0 {
		return ""
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(header), "\xef\xbb\xbf"))
	if !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") {
		return ""
	}
	// Decline formats handled by dedicated parsers.
	if reExcludeSuricata.MatchString(text) && strings.Contains(text, `"event_type"`) {
		return ""
	}
	if reExcludeCloudTrail.MatchString(text) && strings.Contains(text, `"eventSource"`) {
		return ""
	}
	if reExcludeGuardDuty.MatchString(text) {
		return ""
	}
	if reExcludeEntraCat.MatchString(text) || (reExcludeEntraUPN.MatchString(text) && strings.Contains(text, `"conditionalAccessStatus"`)) {
		return ""
	}
	if strings.Contains(strings.ToLower(text), "/subscriptions/") {
		return ""
	}
	if reExcludeM365FullUAL.MatchString(text) && reExcludeM365RecType.MatchString(text) {
		return ""
	}
	if reExcludeNfdump.MatchString(text) {
		return ""
	}
	if reExcludeVeloci.MatchString(text) && strings.Contains(text, `"Artifact"`) {
		return ""
	}

	if reKeyOktaEventType.MatchString(text) && reKeyOktaSignal.MatchString(text) {
		return "okta"
	}
	if reKeyWinEventID.MatchString(text) && reKeyWinSignal.MatchString(text) {
		return "windows_json"
	}
	if reKeyDefenderID.MatchString(text) && reKeyDefenderSignal.MatchString(text) {
		return "defender_alert"
	}
	if reKeySPOP.MatchString(text) && reKeySPSignal.MatchString(text) {
		return "sharepoint_audit"
	}
	if reKeyDNSQuery.MatchString(text) && reKeyDNSSignal.MatchString(text) {
		return "dns_json"
	}
	if reKeyFlowSrc.MatchString(text) && reKeyFlowDst.MatchString(text) && reKeyFlowSignal.MatchString(text) {
		return "netflow_json"
	}
	return ""
}

// Parse parses a cloud/SIEM JSON file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext streams JSON arrays, NDJSON, or wrapped record objects into
// normalized Tracefall events.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("cloudjson: file exceeds %d bytes", maxFileBytes)
	}
	cov := &model.ParseCoverage{}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: cov}, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = filepath.Base(absPath)
	}

	br := bufio.NewReaderSize(f, 128*1024)
	if bom, berr := br.Peek(3); berr == nil && len(bom) == 3 && bom[0] == 0xef && bom[1] == 0xbb && bom[2] == 0xbf {
		_, _ = br.Discard(3)
	}

	dec := json.NewDecoder(br)
	dec.UseNumber()

	var res parsers.ParseResult
	res.Coverage = cov
	seq := 0

	handle := func(rec map[string]any) {
		if len(res.Events) >= maxEvents {
			cov.LimitReached = true
			return
		}
		seq++
		cov.RecordsRead++
		if len(rec) == 0 {
			cov.Unmapped++
			return
		}
		ev, ok := mapRecord(rec, seq, evPath)
		if !ok {
			cov.Unmapped++
			return
		}
		rawBytes, _ := json.Marshal(rec)
		rawStr := clip(string(rawBytes), maxRawBytes)
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ev.SourceReference,
			Raw:             rawStr,
		})
		cov.Mapped++
		if ev.Timestamp.IsZero() {
			cov.Undated++
		}
	}

	for {
		tok, terr := dec.Token()
		if errors.Is(terr, io.EOF) {
			break
		}
		if terr != nil {
			cov.RecordsFailed++
			return parsers.ParseResult{Coverage: cov}, fmt.Errorf("cloudjson: decode token: %w", terr)
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			cov.RecordsFailed++
			return parsers.ParseResult{Coverage: cov}, fmt.Errorf("cloudjson: unexpected top-level token %T", tok)
		}

		switch delim {
		case '[':
			for dec.More() {
				var rec map[string]any
				if derr := dec.Decode(&rec); derr != nil {
					cov.RecordsFailed++
					return parsers.ParseResult{Coverage: cov}, fmt.Errorf("cloudjson: decode array element: %w", derr)
				}
				handle(rec)
			}
			if _, cerr := dec.Token(); cerr != nil {
				cov.RecordsFailed++
				return parsers.ParseResult{Coverage: cov}, fmt.Errorf("cloudjson: closing array: %w", cerr)
			}

		case '{':
			obj, derr := decodeObject(dec)
			if derr != nil {
				cov.RecordsFailed++
				return parsers.ParseResult{Coverage: cov}, fmt.Errorf("cloudjson: decode object: %w", derr)
			}
			if items, wrapped := unwrapRecordSlice(obj); wrapped {
				for _, item := range items {
					if m, ok := item.(map[string]any); ok {
						handle(m)
					}
				}
			} else {
				handle(obj)
			}

		default:
			cov.RecordsFailed++
			return parsers.ParseResult{Coverage: cov}, fmt.Errorf("cloudjson: unexpected delimiter %q", delim)
		}
	}

	return res, nil
}

func decodeObject(dec *json.Decoder) (map[string]any, error) {
	out := make(map[string]any)
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := kt.(string)
		if !ok {
			return nil, fmt.Errorf("expected string key, got %T", kt)
		}
		var val any
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		out[key] = val
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return out, nil
}

func unwrapRecordSlice(obj map[string]any) ([]any, bool) {
	for _, key := range []string{"events", "Events", "records", "Records", "value", "Value", "logs", "Logs", "alerts", "Alerts", "data", "items"} {
		if raw, ok := obj[key]; ok {
			if sl, isSlice := raw.([]any); isSlice {
				return sl, true
			}
		}
	}
	return nil, false
}

func mapRecord(rec map[string]any, seq int, evPath string) (model.Event, bool) {
	// Classify record by its exact schema keys.
	if hasKey(rec, "eventType") && (hasKey(rec, "actor") || hasKey(rec, "outcome") || hasKey(rec, "debugContext") || hasKey(rec, "published")) {
		return mapOktaRecord(rec, seq)
	}
	if hasAnyKey(rec, "EventID", "event_id", "Id") && hasAnyKey(rec, "TimeCreated", "UtcTime", "Computer", "CommandLine", "TargetUserName", "SubjectUserName", "Image", "ProcessName", "NewProcessName", "ServiceName", "ServiceFileName", "EventData", "Channel", "Hashes", "host") {
		return mapWindowsJSONRecord(rec, seq)
	}
	if hasAnyKey(rec, "AlertId", "alertId", "alertCreationTime", "machineName", "computerDnsName", "deviceName") &&
		hasAnyKey(rec, "severity", "Severity", "category", "Category", "title", "Title", "evidence", "Evidence", "sha256", "SHA256", "fileName", "FileName") {
		return mapDefenderAlertRecord(rec, seq)
	}
	if hasKey(rec, "Operation") && hasAnyKey(rec, "SiteUrl", "SourceFileName", "ObjectId", "UserId", "ClientIP", "SourceRelativeUrl") {
		return mapSharePointAuditRecord(rec, seq)
	}
	if hasAnyKey(rec, "query", "qname", "QueryName") && hasAnyKey(rec, "qtype", "query_type", "rrtype", "rcode", "response_code", "response", "answers", "client_ip", "src_ip") {
		return mapDNSResolverRecord(rec, seq)
	}
	if hasAnyKey(rec, "src_ip", "source_ip", "srcaddr") && hasAnyKey(rec, "dst_ip", "dest_ip", "dstaddr") &&
		hasAnyKey(rec, "src_port", "dst_port", "dest_port", "source_port", "protocol", "proto", "bytes", "packets", "in_bytes", "octets") {
		return mapNetFlowJSONRecord(rec, seq)
	}
	_ = evPath
	return model.Event{}, false
}

// ---------------- 1. Okta System Log JSON ----------------

func mapOktaRecord(rec map[string]any, seq int) (model.Event, bool) {
	eventType := strVal(rec["eventType"])
	if eventType == "" {
		return model.Event{}, false
	}

	ts := parseTimestamp(firstNonEmpty(strVal(rec["published"]), strVal(rec["timestamp"])))
	actor := asMap(rec["actor"])
	client := asMap(rec["client"])
	outcome := asMap(rec["outcome"])
	debugCtx := asMap(rec["debugContext"])
	debugData := asMap(debugCtx["debugData"])
	authCtx := asMap(rec["authenticationContext"])

	user := firstNonEmpty(
		strVal(actor["alternateId"]),
		strVal(actor["displayName"]),
		strVal(actor["id"]),
	)
	clientIP := strVal(client["ipAddress"])
	outcomeResult := strings.ToUpper(strings.TrimSpace(strVal(outcome["result"])))
	outcomeReason := strVal(outcome["reason"])

	lowET := strings.ToLower(eventType)
	normType := EventOktaSystemEvent
	isMFA := strings.Contains(lowET, "mfa") || strings.Contains(lowET, "factor")
	switch {
	case strings.Contains(lowET, "user.authentication") || strings.Contains(lowET, "user.session.start") || isMFA || strings.Contains(lowET, "policy.evaluate_sign_on"):
		if outcomeResult == "FAILURE" || outcomeResult == "DENY" || outcomeResult == "SKIPPED" {
			normType = model.EventLogonFailure
		} else {
			normType = model.EventLogonSuccess
		}
	case strings.Contains(lowET, "user.session.end"):
		normType = model.EventLogoff
	case strings.Contains(lowET, "user.lifecycle") || strings.Contains(lowET, "group.user_membership") || strings.Contains(lowET, "user.account"):
		normType = model.EventAccountChange
	}

	extra := map[string]string{
		"telemetry_schema": "okta_system_log",
		"okta_event_type":  eventType,
	}
	setExtra(extra, "uuid", strVal(rec["uuid"]))
	setExtra(extra, "severity", strVal(rec["severity"]))
	setExtra(extra, "display_message", clip(strVal(rec["displayMessage"]), maxFieldLen))
	setExtra(extra, "actor_id", strVal(actor["id"]))
	setExtra(extra, "actor_type", strVal(actor["type"]))
	setExtra(extra, "actor_display_name", strVal(actor["displayName"]))
	setExtra(extra, "outcome_result", outcomeResult)
	setExtra(extra, "outcome_reason", clip(outcomeReason, maxFieldLen))
	if isMFA {
		extra["mfa_event"] = "true"
		if outcomeResult != "" {
			extra["mfa_outcome"] = strings.ToLower(outcomeResult)
		}
	}
	if ua := asMap(client["userAgent"]); ua != nil {
		setExtra(extra, "user_agent", clip(strVal(ua["rawUserAgent"]), maxFieldLen))
		setExtra(extra, "client_os", strVal(ua["os"]))
		setExtra(extra, "client_browser", strVal(ua["browser"]))
	}
	if geo := asMap(client["geographicalContext"]); geo != nil {
		setExtra(extra, "geo_country", strVal(geo["country"]))
		setExtra(extra, "geo_city", strVal(geo["city"]))
		setExtra(extra, "geo_state", strVal(geo["state"]))
	}
	setExtra(extra, "client_zone", strVal(client["zone"]))
	setExtra(extra, "client_device", strVal(client["device"]))
	setExtra(extra, "auth_provider", strVal(authCtx["authenticationProvider"]))
	setExtra(extra, "credential_type", strVal(authCtx["credentialType"]))

	if debugData != nil {
		setExtra(extra, "debug_factor", firstNonEmpty(strVal(debugData["factor"]), strVal(debugData["factorType"])))
		setExtra(extra, "debug_request_uri", clip(strVal(debugData["requestUri"]), maxFieldLen))
		setExtra(extra, "debug_threat_suspected", strVal(debugData["threatSuspected"]))
		setExtra(extra, "debug_behaviors", clip(strVal(debugData["behaviors"]), maxFieldLen))
		setExtra(extra, "debug_sign_on_mode", strVal(debugData["signOnMode"]))
		setExtra(extra, "debug_dt_hash", strVal(debugData["dtHash"]))
		if rawDD, err := json.Marshal(debugData); err == nil {
			setExtra(extra, "debug_context", clip(string(rawDD), maxFieldLen))
		}
	}
	if targets := asSlice(rec["target"]); len(targets) > 0 {
		var tNames []string
		for _, item := range targets {
			if tm := asMap(item); tm != nil {
				if n := firstNonEmpty(strVal(tm["alternateId"]), strVal(tm["displayName"]), strVal(tm["id"])); n != "" {
					tNames = append(tNames, n)
				}
			}
		}
		if len(tNames) > 0 {
			setExtra(extra, "targets", clip(strings.Join(tNames, ", "), maxFieldLen))
		}
	}

	ev := model.Event{
		Timestamp:       ts,
		Host:            "okta",
		User:            user,
		EventType:       normType,
		Provider:        "Okta-SystemLog",
		NetworkSource:   clientIP,
		ArtifactType:    ArtifactTypeCloudJSONTelemetry,
		SourceReference: fmt.Sprintf("record:%d", seq),
		Parser:          ParserName,
		Confidence:      0.95,
		Extra:           extra,
	}
	return ev, true
}

// ---------------- 2. JSON-exported Windows Security & Sysmon Events ----------------

func mapWindowsJSONRecord(rec map[string]any, seq int) (model.Event, bool) {
	// Merge optional nested EventData / System maps so both flat and structured
	// JSON exports resolve fields uniformly.
	ed := asMap(rec["EventData"])
	if ed == nil {
		ed = asMap(rec["event_data"])
	}
	if winlog := asMap(rec["winlog"]); winlog != nil && ed == nil {
		ed = asMap(winlog["event_data"])
	}
	sys := asMap(rec["System"])

	get := func(keys ...string) string {
		for _, k := range keys {
			if v := strings.TrimSpace(strVal(rec[k])); v != "" {
				return v
			}
			if ed != nil {
				if v := strings.TrimSpace(strVal(ed[k])); v != "" {
					return v
				}
			}
			if sys != nil {
				if v := strings.TrimSpace(strVal(sys[k])); v != "" {
					return v
				}
			}
		}
		return ""
	}

	eidStr := get("EventID", "event_id", "Id")
	eid, err := strconv.Atoi(eidStr)
	if err != nil || eid <= 0 {
		return model.Event{}, false
	}

	tsStr := get("TimeCreated", "UtcTime", "timestamp", "@timestamp", "Timestamp")
	if tsStr == "" && sys != nil {
		if tc := asMap(sys["TimeCreated"]); tc != nil {
			tsStr = firstNonEmpty(strVal(tc["SystemTime"]), strVal(tc["@SystemTime"]))
		}
	}
	ts := parseTimestamp(tsStr)

	host := get("Computer", "host", "Hostname", "ComputerName")
	channel := get("Channel", "channel")
	provider := get("Provider", "ProviderName", "provider")
	if provider == "" {
		if channel != "" {
			provider = channel
		} else {
			provider = "Windows-EventLog-JSON"
		}
	}

	image := get("Image", "NewProcessName", "ProcessName", "Application")
	parentImage := get("ParentImage", "ParentProcessName")
	cmdLine := get("CommandLine", "command_line")
	user := get("TargetUserName", "User", "SubjectUserName", "user", "AccountName")
	domain := get("TargetDomainName", "SubjectDomainName")
	if domain != "" && user != "" && !strings.Contains(user, `\`) && !strings.Contains(user, "@") {
		user = domain + `\` + user
	}
	srcIP := get("IpAddress", "SourceIp", "src_ip")
	dstIP := get("DestinationIp", "dst_ip")
	dstPort := parseInt(get("DestinationPort", "dst_port"))
	pid := parseInt64(get("NewProcessId", "ProcessId", "PID", "pid"))
	ppid := parseInt64(get("ParentProcessId", "PPID", "ppid"))
	serviceName := get("ServiceName", "service_name")
	serviceFile := get("ServiceFileName", "ImagePath", "service_file_name")
	hashes := get("Hashes", "hashes")
	targetFile := get("TargetFilename", "FileName")
	targetObj := get("TargetObject")
	queryName := get("QueryName")
	logonType := get("LogonType")
	status := get("Status")
	subStatus := get("SubStatus")
	taskName := get("TaskName")
	scriptBlock := get("ScriptBlockText")

	normType := EventWindowsEventJSON
	switch eid {
	case 1, 4688:
		normType = model.EventProcessCreate
	case 3:
		normType = model.EventNetworkConnection
	case 11:
		normType = model.EventFileCreate
	case 23, 26:
		normType = model.EventFileDelete
	case 22:
		normType = model.EventDNSQuery
	case 12, 13, 14:
		if strings.Contains(strings.ToLower(targetObj), `\currentversion\run`) {
			normType = model.EventRegistryRunKey
		} else {
			normType = model.EventRegistryPersistence
		}
	case 4624:
		normType = model.EventLogonSuccess
	case 4625:
		normType = model.EventLogonFailure
	case 4634, 4647:
		normType = model.EventLogoff
	case 4648:
		normType = model.EventLogonExplicitCreds
	case 4672:
		normType = model.EventPrivilegedLogon
	case 4768:
		normType = model.EventKerberosTGTRequest
	case 4769:
		normType = model.EventKerberosServiceTicket
	case 4776:
		normType = model.EventNTLMAuth
	case 7045, 4697:
		normType = model.EventServiceInstall
	case 4698, 106:
		normType = model.EventScheduledTaskCreate
	case 4104, 4103:
		normType = model.EventPowerShellScript
	case 4720, 4722, 4724, 4725, 4726, 4728, 4732, 4756:
		normType = model.EventAccountChange
	case 5140, 5145:
		normType = model.EventSMBShareAccess
	}

	if normType == model.EventPowerShellScript && cmdLine == "" && scriptBlock != "" {
		cmdLine = scriptBlock
	}
	filePath := firstNonEmpty(targetFile, serviceFile)
	if normType == model.EventServiceInstall && image == "" && serviceFile != "" {
		image = serviceFile
	}
	netDest := dstIP
	if normType == model.EventDNSQuery && queryName != "" {
		netDest = queryName
	}

	extra := map[string]string{
		"telemetry_schema": "windows_event_json",
	}
	setExtra(extra, "channel", channel)
	setExtra(extra, "logon_type", logonType)
	setExtra(extra, "status", status)
	setExtra(extra, "sub_status", subStatus)
	setExtra(extra, "service_name", serviceName)
	setExtra(extra, "service_file_name", serviceFile)
	setExtra(extra, "task_name", taskName)
	setExtra(extra, "dns_query", queryName)
	setExtra(extra, "query_results", clip(get("QueryResults"), maxFieldLen))
	setExtra(extra, "details", clip(get("Details"), maxFieldLen))
	setExtra(extra, "parent_command_line", clip(get("ParentCommandLine"), maxFieldLen))
	setExtra(extra, "integrity_level", get("IntegrityLevel"))
	setExtra(extra, "original_file_name", get("OriginalFileName"))
	setExtra(extra, "workstation_name", get("WorkstationName"))
	setExtra(extra, "target_server_name", get("TargetServerName"))
	if hashes != "" {
		setExtra(extra, "hashes", clip(hashes, maxFieldLen))
		for algo, val := range parseSysmonHashes(hashes) {
			setExtra(extra, algo, val)
		}
	}

	ev := model.Event{
		Timestamp:         ts,
		Host:              host,
		User:              user,
		EventType:         normType,
		Provider:          provider,
		EventID:           eid,
		ProcessPath:       image,
		ProcessName:       normalize.ProcessName(image),
		ParentProcessPath: parentImage,
		ParentProcessName: normalize.ProcessName(parentImage),
		PID:               pid,
		PPID:              ppid,
		CommandLine:       clip(cmdLine, 4096),
		FilePath:          filePath,
		RegistryPath:      targetObj,
		NetworkSource:     srcIP,
		NetworkDest:       netDest,
		NetworkDestPort:   dstPort,
		ArtifactType:      ArtifactTypeCloudJSONTelemetry,
		SourceReference:   fmt.Sprintf("record:%d", seq),
		Parser:            ParserName,
		Confidence:        0.95,
		Extra:             extra,
	}
	return ev, true
}

func parseSysmonHashes(raw string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		switch k {
		case "md5", "sha1", "sha256", "imphash":
			out[k] = v
		}
	}
	return out
}

// ---------------- 3. Microsoft Defender Alerts JSON ----------------

func mapDefenderAlertRecord(rec map[string]any, seq int) (model.Event, bool) {
	alertID := firstNonEmpty(strVal(rec["AlertId"]), strVal(rec["alertId"]), strVal(rec["id"]))
	title := firstNonEmpty(strVal(rec["title"]), strVal(rec["Title"]))
	severity := firstNonEmpty(strVal(rec["severity"]), strVal(rec["Severity"]))
	category := firstNonEmpty(strVal(rec["category"]), strVal(rec["Category"]))
	host := firstNonEmpty(strVal(rec["machineName"]), strVal(rec["computerDnsName"]), strVal(rec["deviceName"]), strVal(rec["machine_name"]))
	fileName := firstNonEmpty(strVal(rec["fileName"]), strVal(rec["FileName"]), strVal(rec["file_name"]))
	filePath := firstNonEmpty(strVal(rec["filePath"]), strVal(rec["folderPath"]), fileName)
	sha256 := firstNonEmpty(strVal(rec["sha256"]), strVal(rec["SHA256"]))
	sha1 := firstNonEmpty(strVal(rec["sha1"]), strVal(rec["SHA1"]))
	md5 := firstNonEmpty(strVal(rec["md5"]), strVal(rec["MD5"]))
	user := firstNonEmpty(strVal(rec["userName"]), strVal(rec["accountName"]), strVal(rec["user"]))
	procPath := firstNonEmpty(strVal(rec["processPath"]), strVal(rec["imagePath"]))
	cmdLine := firstNonEmpty(strVal(rec["processCommandLine"]), strVal(rec["commandLine"]))
	netDest := firstNonEmpty(strVal(rec["remoteIp"]), strVal(rec["ipAddress"]))

	ts := parseTimestamp(firstNonEmpty(
		strVal(rec["alertCreationTime"]),
		strVal(rec["createdDateTime"]),
		strVal(rec["firstEventTime"]),
		strVal(rec["lastEventTime"]),
		strVal(rec["timestamp"]),
	))

	// Extract details from Defender evidence array when top-level fields are absent.
	var evidenceCount int
	var evidenceEntities []string
	if evSlice := asSlice(rec["evidence"]); len(evSlice) > 0 {
		evidenceCount = len(evSlice)
		for _, item := range evSlice {
			em := asMap(item)
			if em == nil {
				continue
			}
			if fn := firstNonEmpty(strVal(em["fileName"]), strVal(em["filePath"])); fn != "" {
				if fileName == "" {
					fileName = strVal(em["fileName"])
				}
				if filePath == "" {
					filePath = fn
				}
				evidenceEntities = append(evidenceEntities, fn)
			}
			if sha256 == "" {
				sha256 = firstNonEmpty(strVal(em["sha256"]), strVal(em["SHA256"]))
			}
			if sha1 == "" {
				sha1 = firstNonEmpty(strVal(em["sha1"]), strVal(em["SHA1"]))
			}
			if cmdLine == "" {
				cmdLine = firstNonEmpty(strVal(em["processCommandLine"]), strVal(em["commandLine"]))
			}
			if procPath == "" {
				procPath = firstNonEmpty(strVal(em["imageFile"]), strVal(em["filePath"]))
			}
			if user == "" {
				user = firstNonEmpty(strVal(em["accountName"]), strVal(em["userPrincipalName"]))
			}
			if netDest == "" {
				netDest = firstNonEmpty(strVal(em["ipAddress"]), strVal(em["url"]))
			}
		}
	}

	extra := map[string]string{
		"telemetry_schema": "defender_alert_json",
	}
	setExtra(extra, "alert_id", alertID)
	setExtra(extra, "title", clip(title, maxFieldLen))
	setExtra(extra, "threat_name", clip(firstNonEmpty(strVal(rec["threatName"]), title), maxFieldLen))
	setExtra(extra, "severity", severity)
	setExtra(extra, "category", category)
	setExtra(extra, "status", strVal(rec["status"]))
	setExtra(extra, "classification", strVal(rec["classification"]))
	setExtra(extra, "determination", strVal(rec["determination"]))
	setExtra(extra, "description", clip(strVal(rec["description"]), maxFieldLen))
	setExtra(extra, "file_name", fileName)
	setExtra(extra, "sha256", sha256)
	setExtra(extra, "sha1", sha1)
	setExtra(extra, "md5", md5)
	if evidenceCount > 0 {
		extra["evidence_count"] = strconv.Itoa(evidenceCount)
	}
	if len(evidenceEntities) > 0 {
		setExtra(extra, "evidence_summary", clip(strings.Join(evidenceEntities, "; "), maxFieldLen))
	}
	if mitre := asSlice(rec["mitreTechniques"]); len(mitre) > 0 {
		var techs []string
		for _, t := range mitre {
			if s := strVal(t); s != "" {
				techs = append(techs, s)
			}
		}
		if len(techs) > 0 {
			extra["mitre_techniques"] = strings.Join(techs, ",")
		}
	}

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		User:            user,
		EventType:       model.EventAntimalwareDetection,
		Provider:        "Microsoft-Defender-Alert",
		ProcessPath:     procPath,
		ProcessName:     normalize.ProcessName(procPath),
		CommandLine:     clip(cmdLine, 4096),
		FilePath:        filePath,
		NetworkDest:     netDest,
		ArtifactType:    ArtifactTypeCloudJSONTelemetry,
		SourceReference: fmt.Sprintf("record:%d", seq),
		Parser:          ParserName,
		Confidence:      0.95,
		Extra:           extra,
	}
	return ev, true
}

// ---------------- 4. SharePoint / M365 Audit JSON ----------------

func mapSharePointAuditRecord(rec map[string]any, seq int) (model.Event, bool) {
	op := strVal(rec["Operation"])
	if op == "" {
		return model.Event{}, false
	}

	ts := parseTimestamp(firstNonEmpty(
		strVal(rec["CreationTime"]),
		strVal(rec["timestamp"]),
		strVal(rec["Timestamp"]),
	))
	userID := strVal(rec["UserId"])
	clientIP := strVal(rec["ClientIP"])
	objectID := strVal(rec["ObjectId"])
	sourceFileName := strVal(rec["SourceFileName"])
	siteURL := strVal(rec["SiteUrl"])
	workload := firstNonEmpty(strVal(rec["Workload"]), "SharePoint")

	host := "m365"
	if siteURL != "" {
		if u, err := url.Parse(siteURL); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
	}
	provider := "Microsoft-365-Audit"
	if strings.EqualFold(workload, "SharePoint") || strings.EqualFold(workload, "OneDrive") || siteURL != "" {
		provider = "SharePoint-Audit"
	}

	extra := map[string]string{
		"telemetry_schema": "sharepoint_m365_audit",
		"operation":        op,
		"workload":         workload,
	}
	setExtra(extra, "object_id", clip(objectID, maxFieldLen))
	setExtra(extra, "source_file_name", sourceFileName)
	setExtra(extra, "site_url", clip(siteURL, maxFieldLen))
	setExtra(extra, "source_relative_url", clip(strVal(rec["SourceRelativeUrl"]), maxFieldLen))
	setExtra(extra, "item_type", strVal(rec["ItemType"]))
	setExtra(extra, "event_source", strVal(rec["EventSource"]))
	setExtra(extra, "user_agent", clip(strVal(rec["UserAgent"]), maxFieldLen))
	setExtra(extra, "result_status", strVal(rec["ResultStatus"]))
	setExtra(extra, "target_user_or_group", strVal(rec["TargetUserOrGroupName"]))

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		User:            userID,
		EventType:       model.EventM365UALEntry,
		Provider:        provider,
		FilePath:        firstNonEmpty(sourceFileName, objectID),
		NetworkSource:   clientIP,
		ArtifactType:    ArtifactTypeCloudJSONTelemetry,
		SourceReference: fmt.Sprintf("record:%d", seq),
		Parser:          ParserName,
		Confidence:      0.95,
		Extra:           extra,
	}
	return ev, true
}

// ---------------- 5. DNS Resolver Query JSON ----------------

func mapDNSResolverRecord(rec map[string]any, seq int) (model.Event, bool) {
	qname := strings.TrimSuffix(strings.TrimSpace(firstNonEmpty(
		strVal(rec["query"]),
		strVal(rec["qname"]),
		strVal(rec["QueryName"]),
	)), ".")
	if qname == "" {
		return model.Event{}, false
	}

	ts := parseTimestamp(firstNonEmpty(
		strVal(rec["timestamp"]),
		strVal(rec["time"]),
		strVal(rec["@timestamp"]),
	))
	qtype := strings.ToUpper(firstNonEmpty(strVal(rec["qtype"]), strVal(rec["query_type"]), strVal(rec["rrtype"]), strVal(rec["type"])))
	clientIP := firstNonEmpty(strVal(rec["client_ip"]), strVal(rec["src_ip"]), strVal(rec["source_ip"]))
	rcode := strings.ToUpper(firstNonEmpty(strVal(rec["rcode"]), strVal(rec["response_code"]), strVal(rec["status"])))
	resp := formatResponseField(firstNonNil(rec["response"], rec["answers"], rec["answer"], rec["rdata"]))
	resolverIP := firstNonEmpty(strVal(rec["server_ip"]), strVal(rec["resolver_ip"]), strVal(rec["dst_ip"]))
	dstPort := parseInt(firstNonEmpty(strVal(rec["dst_port"]), strVal(rec["server_port"])))
	if dstPort == 0 {
		dstPort = 53
	}

	extra := map[string]string{
		"telemetry_schema": "dns_resolver_json",
		"dns_query":        qname,
		"qname":            qname,
	}
	setExtra(extra, "qtype", qtype)
	setExtra(extra, "rcode", rcode)
	setExtra(extra, "response", clip(resp, maxFieldLen))
	setExtra(extra, "resolver_ip", resolverIP)

	// Compute covert DNS channel indicators (hex-encoded labels & Shannon entropy).
	dnsMeta := analyzeSubdomainCovertChannel(qname)
	extra["subdomain_label_count"] = strconv.Itoa(dnsMeta.SubdomainLabelCount)
	extra["max_label_len"] = strconv.Itoa(dnsMeta.MaxLabelLen)
	extra["subdomain_len"] = strconv.Itoa(dnsMeta.SubdomainLen)
	extra["subdomain_entropy"] = fmt.Sprintf("%.3f", dnsMeta.SubdomainEntropy)
	if dnsMeta.IsHexLabel {
		extra["is_hex_encoded_label"] = "true"
	} else {
		extra["is_hex_encoded_label"] = "false"
	}
	if dnsMeta.HighEntropy {
		extra["high_entropy_subdomain"] = "true"
	} else {
		extra["high_entropy_subdomain"] = "false"
	}
	if dnsMeta.CovertSuspect {
		extra["covert_dns_suspect"] = "true"
	} else {
		extra["covert_dns_suspect"] = "false"
	}

	ev := model.Event{
		Timestamp:       ts,
		Host:            strVal(rec["host"]),
		EventType:       model.EventDNSQuery,
		Provider:        "DNS-Resolver-JSON",
		NetworkSource:   clientIP,
		NetworkDest:     qname,
		NetworkDestPort: dstPort,
		ArtifactType:    ArtifactTypeCloudJSONTelemetry,
		SourceReference: fmt.Sprintf("record:%d", seq),
		Parser:          ParserName,
		Confidence:      0.95,
		Extra:           extra,
	}
	return ev, true
}

type dnsCovertMetrics struct {
	SubdomainLabelCount int
	MaxLabelLen         int
	SubdomainLen        int
	SubdomainEntropy    float64
	IsHexLabel          bool
	HighEntropy         bool
	CovertSuspect       bool
}

func analyzeSubdomainCovertChannel(qname string) dnsCovertMetrics {
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(qname, ".")), ".")
	if len(labels) <= 2 {
		return dnsCovertMetrics{}
	}
	subLabels := labels[:len(labels)-2]
	var concat strings.Builder
	var m dnsCovertMetrics
	m.SubdomainLabelCount = len(subLabels)
	for _, lbl := range subLabels {
		if len(lbl) > m.MaxLabelLen {
			m.MaxLabelLen = len(lbl)
		}
		concat.WriteString(lbl)
		if len(lbl) >= 12 && isHexLabel(lbl) {
			m.IsHexLabel = true
		}
	}
	sub := concat.String()
	m.SubdomainLen = len(sub)
	m.SubdomainEntropy = shannonEntropy(sub)
	if (m.MaxLabelLen >= 16 && m.SubdomainEntropy >= 3.4) || (m.SubdomainLen >= 32 && m.SubdomainEntropy >= 3.4) {
		m.HighEntropy = true
	}
	if m.IsHexLabel || m.HighEntropy || m.MaxLabelLen >= 40 {
		m.CovertSuspect = true
	}
	return m
}

func isHexLabel(s string) bool {
	if len(s) == 0 {
		return false
	}
	hasDigit := false
	hasHexAlpha := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c >= 'a' && c <= 'f':
			hasHexAlpha = true
		default:
			return false
		}
	}
	return hasDigit && hasHexAlpha
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// ---------------- 6. NetFlow JSON ----------------

func mapNetFlowJSONRecord(rec map[string]any, seq int) (model.Event, bool) {
	srcIP := firstNonEmpty(strVal(rec["src_ip"]), strVal(rec["source_ip"]), strVal(rec["srcaddr"]))
	dstIP := firstNonEmpty(strVal(rec["dst_ip"]), strVal(rec["dest_ip"]), strVal(rec["dstaddr"]))
	if srcIP == "" || dstIP == "" {
		return model.Event{}, false
	}

	ts := parseTimestamp(firstNonEmpty(
		strVal(rec["timestamp"]),
		strVal(rec["start_time"]),
		strVal(rec["first_switched"]),
		strVal(rec["@timestamp"]),
	))
	srcPort := firstNonEmpty(strVal(rec["src_port"]), strVal(rec["source_port"]), strVal(rec["srcport"]))
	dstPortStr := firstNonEmpty(strVal(rec["dst_port"]), strVal(rec["dest_port"]), strVal(rec["dstport"]))
	dstPort := parseInt(dstPortStr)
	proto := normalizeProto(firstNonEmpty(strVal(rec["protocol"]), strVal(rec["proto"])))
	nBytes := firstNonEmpty(strVal(rec["bytes"]), strVal(rec["in_bytes"]), strVal(rec["octets"]))
	nPkts := firstNonEmpty(strVal(rec["packets"]), strVal(rec["in_packets"]), strVal(rec["pkts"]))

	extra := map[string]string{
		"telemetry_schema": "netflow_json",
	}
	setExtra(extra, "src_port", srcPort)
	setExtra(extra, "dst_port", dstPortStr)
	setExtra(extra, "protocol", proto)
	setExtra(extra, "bytes", nBytes)
	setExtra(extra, "bytes_to_server", nBytes)
	setExtra(extra, "packets", nPkts)
	setExtra(extra, "packets_to_server", nPkts)
	setExtra(extra, "out_bytes", strVal(rec["out_bytes"]))
	setExtra(extra, "out_packets", strVal(rec["out_packets"]))
	setExtra(extra, "duration", firstNonEmpty(strVal(rec["duration"]), strVal(rec["duration_ms"])))
	setExtra(extra, "tcp_flags", firstNonEmpty(strVal(rec["tcp_flags"]), strVal(rec["flags"])))
	setExtra(extra, "action", strVal(rec["action"]))

	ev := model.Event{
		Timestamp:       ts,
		Host:            strVal(rec["host"]),
		EventType:       model.EventNetworkConnection,
		Provider:        "NetFlow-JSON",
		NetworkSource:   srcIP,
		NetworkDest:     dstIP,
		NetworkDestPort: dstPort,
		ArtifactType:    ArtifactTypeCloudJSONTelemetry,
		SourceReference: fmt.Sprintf("record:%d", seq),
		Parser:          ParserName,
		Confidence:      0.95,
		Extra:           extra,
	}
	return ev, true
}

func normalizeProto(p string) string {
	switch strings.TrimSpace(p) {
	case "6":
		return "TCP"
	case "17":
		return "UDP"
	case "1":
		return "ICMP"
	case "58":
		return "ICMPv6"
	default:
		return strings.ToUpper(strings.TrimSpace(p))
	}
}

// ---------------- Shared helpers ----------------

func hasKey(m map[string]any, k string) bool {
	v, ok := m[k]
	return ok && v != nil
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if hasKey(m, k) {
			return true
		}
	}
	return false
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func firstNonNil(vals ...any) any {
	for _, v := range vals {
		if v != nil {
			return v
		}
	}
	return nil
}

func formatResponseField(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, item := range t {
			if s := strVal(item); s != "" {
				parts = append(parts, s)
			} else if m := asMap(item); m != nil {
				if r := firstNonEmpty(strVal(m["rdata"]), strVal(m["data"]), strVal(m["ip"]), strVal(m["value"])); r != "" {
					parts = append(parts, r)
				}
			}
		}
		return strings.Join(parts, ", ")
	default:
		return strVal(v)
	}
}

func strVal(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case json.Number:
		return t.String()
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		return ""
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func setExtra(m map[string]string, k, v string) {
	if s := strings.TrimSpace(v); s != "" {
		m[k] = s
	}
}

func parseInt(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func parseInt64(s string) int64 {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		n, _ := strconv.ParseInt(s[2:], 16, 64)
		return n
	}
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

var tsLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.999999999",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05.000",
	"2006-01-02 15:04:05",
}

func parseTimestamp(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range tsLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	// Numeric Unix epoch (seconds or milliseconds).
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		if f >= 1e12 && f < 1e15 {
			ms := int64(f)
			return time.Unix(ms/1000, (ms%1000)*int64(time.Millisecond)).UTC()
		}
		if f >= 946684800 && f < 4102444800 {
			sec := int64(f)
			nsec := int64(math.Round((f - float64(sec)) * 1e9))
			return time.Unix(sec, nsec).UTC()
		}
	}
	return time.Time{}
}
