package detect

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

const (
	eventAntimalwareLowfiCmdline = "antimalware_lowfi_cmdline"
	eventSoftEtherCascadeConfig  = "softether_cascade_config"
	eventEDRQuarantineScriptIOC  = "edr_quarantine_script_ioc"
)

func enterpriseSQLEDRRules() []Rule {
	return []Rule{
		smbOutboundAdminShareDeniedRule{},
		mssqlOLEAutomationActiveRule{},
		mssqlBulkReadTempErrorRule{},
		mssqlAuditBrokenRule{},
		mssqlNetworkContainmentRule{},
		srumSQLServiceLOLBinRule{},
		defenderLowfiSuspiciousCmdlineRule{},
		softEtherC2CascadeRule{},
		edrQuarantinedAttackerArtifactRule{},
	}
}

// ---------- shared helpers ----------

func isMSSQLErrorLogEvent(e model.Event) bool {
	return e.EventType == model.EventSQLMessage ||
		e.EventType == "mssql_error_log" ||
		e.ArtifactType == model.ArtifactMSSQLLog
}

func sqlMessageText(e model.Event) string {
	if s := sqlText(e); s != "" {
		return s
	}
	return strings.TrimSpace(e.CommandLine)
}

func normHostKey(e model.Event) string {
	if h := strings.ToLower(strings.TrimSpace(e.Host)); h != "" {
		return h
	}
	return "\x00" + e.CollectionID
}

func sortEventsDeterministic(evs []model.Event) {
	sort.SliceStable(evs, func(i, j int) bool {
		if !evs[i].Timestamp.Equal(evs[j].Timestamp) {
			return evs[i].Timestamp.Before(evs[j].Timestamp)
		}
		return evs[i].ID < evs[j].ID
	})
}

func extractUNCHost(share string) string {
	s := strings.TrimSpace(share)
	s = strings.TrimLeft(s, `\/`)
	if s == "" {
		return ""
	}
	if i := strings.IndexAny(s, `\/`); i > 0 {
		return s[:i]
	}
	return ""
}

// ---------- Rule 1: smb-outbound-admin-share-denied ----------

type smbOutboundAdminShareDeniedRule struct{}

func (smbOutboundAdminShareDeniedRule) ID() string { return "smb-outbound-admin-share-denied" }

func (smbOutboundAdminShareDeniedRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventSMBSecurity}}
}

func isSMBClient31010AccessDeniedAdminShare(e model.Event) (dest, share string, ok bool) {
	if e.EventType != model.EventSMBSecurity {
		return "", "", false
	}
	// Require Event ID 31010 (or action smb_client_share_connect_failed when EventID is omitted).
	if e.EventID != 0 && e.EventID != 31010 {
		return "", "", false
	}
	if e.EventID == 0 && e.Extra["evtx_event_id"] != "31010" && e.Extra["action"] != "smb_client_share_connect_failed" {
		return "", "", false
	}
	statusHex := strings.ToLower(strings.TrimSpace(e.Extra["status_hex"]))
	statusRaw := strings.ToLower(strings.TrimSpace(e.Extra["status"]))
	if statusHex != "0xc0000022" && statusRaw != "3221225506" && statusRaw != "0xc0000022" {
		return "", "", false
	}
	share = strings.TrimSpace(e.Extra["share_name"])
	if share == "" {
		return "", "", false
	}
	normShare := strings.ToLower(strings.ReplaceAll(strings.TrimRight(share, `\/`), "/", `\`))
	if !strings.HasSuffix(normShare, `\c$`) && !strings.HasSuffix(normShare, `\admin$`) {
		return "", "", false
	}
	dest = strings.TrimSpace(firstNonEmptyStr(e.NetworkDest, extractUNCHost(share)))
	return dest, share, true
}

func (r smbOutboundAdminShareDeniedRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct {
		caseID, host, dest, share string
	}
	type hostKey struct {
		caseID, host string
	}
	groups := map[groupKey][]model.Event{}
	hostTargets := map[hostKey]map[string]bool{}

	for _, e := range byType(events, model.EventSMBSecurity) {
		dest, share, ok := isSMBClient31010AccessDeniedAdminShare(e)
		if !ok {
			continue
		}
		hk := hostKey{caseID: e.CaseID, host: normHostKey(e)}
		gk := groupKey{
			caseID: e.CaseID,
			host:   hk.host,
			dest:   strings.ToLower(dest),
			share:  strings.ToLower(strings.ReplaceAll(strings.TrimRight(share, `\/`), "/", `\`)),
		}
		groups[gk] = append(groups[gk], e)
		if hostTargets[hk] == nil {
			hostTargets[hk] = map[string]bool{}
		}
		hostTargets[hk][gk.dest+"|"+gk.share] = true
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.dest != b.dest {
			return a.dest < b.dest
		}
		return a.share < b.share
	})

	var findings []model.Finding
	for _, k := range keys {
		evs := groups[k]
		distinctShares := len(hostTargets[hostKey{caseID: k.caseID, host: k.host}])
		if len(evs) < 2 && distinctShares < 2 {
			continue
		}
		sortEventsDeterministic(evs)
		first, last := evs[0], evs[len(evs)-1]
		dest := firstNonEmptyStr(first.NetworkDest, extractUNCHost(first.Extra["share_name"]))
		share := strings.TrimSpace(first.Extra["share_name"])

		title := fmt.Sprintf("Outbound SMB admin share access denied (%s) from %s (%d attempt(s))",
			orDash(share), orDash(first.Host), len(evs))
		burstNote := ""
		if distinctShares >= 2 {
			burstNote = fmt.Sprintf(" Host %s recorded access denials across %d distinct remote administrative shares in this case.",
				orDash(first.Host), distinctShares)
		}
		desc := fmt.Sprintf(
			"Microsoft-Windows-SmbClient/Security Event 31010 recorded %d outbound STATUS_ACCESS_DENIED (0xC0000022) connection failure(s) "+
				"from host %s to administrative share %q on target %s between %s and %s.%s "+
				"Repeated or multi-target outbound denials against remote C$ / ADMIN$ shares are a strong indicator of lateral movement scanning, "+
				"credential spraying, or remote service staging attempts (T1021.002 / T1046).",
			len(evs), orDash(first.Host), share, orDash(dest), fmtTime(first.Timestamp), fmtTime(last.Timestamp), burstNote)
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1021.002", "T1046"}, capEvents(evs)))
	}
	return findings
}

// ---------- Rule 2: mssql-ole-automation-active ----------

type mssqlOLEAutomationActiveRule struct{}

func (mssqlOLEAutomationActiveRule) ID() string { return "mssql-ole-automation-active" }

func (mssqlOLEAutomationActiveRule) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{model.EventSQLMessage, "mssql_error_log", model.EventMSSQLXE},
		Artifacts: []string{model.ArtifactMSSQLLog},
	}
}

var (
	oleExecIndicatorRe = regexp.MustCompile(`(?i)(?:wscript\.shell|\bcmd(?:\.exe)?\b|\bpowershell(?:\.exe)?\b|\bpwsh(?:\.exe)?\b|\bcurl(?:\.exe)?\b|\bcertutil(?:\.exe)?\b)`)
	xeXMLHostnameRe    = regexp.MustCompile(`(?i)\bhostname="([^"]+)"`)
	xeXMLLoginnameRe   = regexp.MustCompile(`(?i)\bloginname="([^"]+)"`)
	xeXMLSpidRe        = regexp.MustCompile(`(?i)\bspid="([^"]+)"`)
)

func xeExtractAttr(e model.Event, extraKeys []string, xmlRe *regexp.Regexp, blob string) string {
	for _, k := range extraKeys {
		if v := strings.TrimSpace(e.Extra[k]); v != "" {
			return v
		}
	}
	if blob != "" {
		if m := xmlRe.FindStringSubmatch(blob); m != nil {
			return strings.TrimSpace(m[1])
		}
	}
	return ""
}

func (r mssqlOLEAutomationActiveRule) Evaluate(events []model.Event) []model.Finding {
	type errKey struct{ caseID, host string }
	errGroups := map[errKey][]model.Event{}

	type xeKey struct{ caseID, host, hostname, login, spid, sig string }
	xeGroups := map[xeKey][]model.Event{}

	for _, e := range events {
		if isMSSQLErrorLogEvent(e) {
			txt := strings.ToLower(sqlMessageText(e))
			if strings.Contains(txt, "odsole70.dll") && strings.Contains(txt, "sp_oacreate") {
				k := errKey{caseID: e.CaseID, host: normHostKey(e)}
				errGroups[k] = append(errGroups[k], e)
			}
			continue
		}
		if e.EventType == model.EventMSSQLXE {
			combined := strings.Join([]string{
				e.CommandLine,
				e.Extra["sql_field_data"],
				e.Extra["sql_blocked_inputbuf"],
				e.Extra["sql_statement"],
				e.Extra["sql_field_sql_text"],
				e.Extra["sql_field_batch_text"],
			}, "\n")
			low := strings.ToLower(combined)
			if !strings.Contains(low, "sp_oacreate") || !oleExecIndicatorRe.MatchString(combined) {
				continue
			}
			fieldData := e.Extra["sql_field_data"]
			hostname := xeExtractAttr(e, []string{"sql_client_hostname", "sql_field_client_hostname", "hostname"}, xeXMLHostnameRe, fieldData)
			login := xeExtractAttr(e, []string{"sql_principal", "sql_field_server_principal_name", "loginname"}, xeXMLLoginnameRe, fieldData)
			if login == "" {
				login = strings.TrimSpace(e.User)
			}
			spid := xeExtractAttr(e, []string{"sql_spid", "sql_session_id", "sql_field_session_id", "spid"}, xeXMLSpidRe, fieldData)
			stmt := firstNonEmptyStr(e.Extra["sql_blocked_inputbuf"], e.CommandLine, e.Extra["sql_statement"], e.Extra["sql_field_sql_text"], fieldData)
			sig := strings.ToLower(strings.TrimSpace(truncate(stmt, 200)))
			k := xeKey{
				caseID:   e.CaseID,
				host:     normHostKey(e),
				hostname: strings.ToLower(hostname),
				login:    strings.ToLower(login),
				spid:     spid,
				sig:      sig,
			}
			xeGroups[k] = append(xeGroups[k], e)
		}
	}

	var findings []model.Finding

	// Emit ERRORLOG odsole70.dll + sp_OACreate findings (HIGH).
	errKeys := make([]errKey, 0, len(errGroups))
	for k := range errGroups {
		errKeys = append(errKeys, k)
	}
	sort.Slice(errKeys, func(i, j int) bool {
		if errKeys[i].caseID != errKeys[j].caseID {
			return errKeys[i].caseID < errKeys[j].caseID
		}
		return errKeys[i].host < errKeys[j].host
	})
	for _, k := range errKeys {
		evs := errGroups[k]
		sortEventsDeterministic(evs)
		first, last := evs[0], evs[len(evs)-1]
		title := fmt.Sprintf("SQL Server OLE Automation (odsole70.dll / sp_OACreate) active on %s", orDash(first.Host))
		desc := fmt.Sprintf(
			"SQL Server ERRORLOG on host %s recorded %d event(s) loading odsole70.dll for sp_OACreate between %s and %s. "+
				"Sample message: %s. "+
				"Active OLE Automation DLL loading is a high-signal indicator of SQL Server COM object execution (WScript.Shell) used to run OS commands without xp_cmdshell (T1505.001 / T1059).",
			orDash(first.Host), len(evs), sqlWhen(sqlPlace(first)), sqlWhen(sqlPlace(last)),
			truncate(cmdsem.Redact(sqlMessageText(first)), 280))
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1505.001", "T1059"}, capEvents(evs)))
	}

	// Emit Extended Events (.xel) sp_OACreate + OS execution findings (CRITICAL).
	xeKeys := make([]xeKey, 0, len(xeGroups))
	for k := range xeGroups {
		xeKeys = append(xeKeys, k)
	}
	sort.Slice(xeKeys, func(i, j int) bool {
		a, b := xeKeys[i], xeKeys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.hostname != b.hostname {
			return a.hostname < b.hostname
		}
		if a.login != b.login {
			return a.login < b.login
		}
		if a.spid != b.spid {
			return a.spid < b.spid
		}
		return a.sig < b.sig
	})
	for _, k := range xeKeys {
		evs := xeGroups[k]
		sortEventsDeterministic(evs)
		first, last := evs[0], evs[len(evs)-1]
		fieldData := first.Extra["sql_field_data"]
		hostname := xeExtractAttr(first, []string{"sql_client_hostname", "sql_field_client_hostname", "hostname"}, xeXMLHostnameRe, fieldData)
		login := xeExtractAttr(first, []string{"sql_principal", "sql_field_server_principal_name", "loginname"}, xeXMLLoginnameRe, fieldData)
		if login == "" {
			login = strings.TrimSpace(first.User)
		}
		spid := xeExtractAttr(first, []string{"sql_spid", "sql_session_id", "sql_field_session_id", "spid"}, xeXMLSpidRe, fieldData)
		stmt := firstNonEmptyStr(first.Extra["sql_blocked_inputbuf"], first.CommandLine, first.Extra["sql_statement"], first.Extra["sql_field_sql_text"], fieldData)

		title := fmt.Sprintf("SQL Server OLE Automation OS command execution (sp_OACreate) on %s", orDash(first.Host))
		desc := fmt.Sprintf(
			"SQL Server Extended Events (.xel) on host %s captured %d event(s) invoking sp_OACreate with OS command execution indicators "+
				"(client hostname=%s, loginname=%s, spid=%s) between %s and %s. "+
				"Statement snippet: %s. "+
				"Direct sp_OACreate COM execution combined with WScript.Shell/cmd/PowerShell/download utilities confirms SQL Server OS command execution (T1505.001 / T1059).",
			orDash(first.Host), len(evs), orDash(hostname), orDash(login), orDash(spid),
			fmtTime(first.Timestamp), fmtTime(last.Timestamp), truncate(cmdsem.Redact(stmt), 320))
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh,
			desc, []string{"T1505.001", "T1059"}, capEvents(evs)))
	}

	return findings
}

// ---------- Rule 3: mssql-bulk-read-temp-error ----------

type mssqlBulkReadTempErrorRule struct{}

func (mssqlBulkReadTempErrorRule) ID() string { return "mssql-bulk-read-temp-error" }

func (mssqlBulkReadTempErrorRule) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{model.EventSQLMessage, "mssql_error_log"},
		Artifacts: []string{model.ArtifactMSSQLLog},
	}
}

// Matches \temp\, /temp/, windows\temp, windows/temp, and mangled \t tab typo
// (e.g. "windows\temp" interpreted as "windows<TAB>emp\").
var mssqlTempPathRe = regexp.MustCompile(`(?i)(?:[\\/]temp(?:[\\/]|$)|windows[\\/\x09]t?emp(?:[\\/]|$)|\x09emp[\\/])`)

func (r mssqlBulkReadTempErrorRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, host string }
	groups := map[groupKey][]model.Event{}

	for _, e := range events {
		if !isMSSQLErrorLogEvent(e) {
			continue
		}
		txt := sqlMessageText(e)
		low := strings.ToLower(txt)
		hasBulkErr := e.Extra["error_number"] == "3634" ||
			strings.Contains(low, "error: 3634") ||
			strings.Contains(low, "svlpathdoespathexist") ||
			strings.Contains(low, "getnextstream")
		if !hasBulkErr {
			continue
		}
		if !mssqlTempPathRe.MatchString(txt) {
			continue
		}
		k := groupKey{caseID: e.CaseID, host: normHostKey(e)}
		groups[k] = append(groups[k], e)
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].caseID != keys[j].caseID {
			return keys[i].caseID < keys[j].caseID
		}
		return keys[i].host < keys[j].host
	})

	var findings []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortEventsDeterministic(evs)
		first, last := evs[0], evs[len(evs)-1]
		title := fmt.Sprintf("SQL Server bulk-read file access error referencing Temp directory on %s (%d event(s))",
			orDash(first.Host), len(evs))
		desc := fmt.Sprintf(
			"SQL Server ERRORLOG on host %s recorded %d bulk-read / OS file access error(s) (Error 3634 / SvlPathDoesPathExist / GetNextStream) "+
				"referencing a Temp directory path between %s and %s. Sample: %s. "+
				"Attackers exploiting SQL Server via sp_OACreate or xp_cmdshell frequently redirect OS command output to Windows\\Temp and read it back via BULK INSERT / OPENROWSET(BULK...) (T1005 / T1505.001).",
			orDash(first.Host), len(evs), sqlWhen(sqlPlace(first)), sqlWhen(sqlPlace(last)),
			truncate(cmdsem.Redact(sqlMessageText(first)), 280))
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1005", "T1505.001"}, capEvents(evs)))
	}
	return findings
}

// ---------- Rule 4: mssql-audit-broken ----------

type mssqlAuditBrokenRule struct{}

func (mssqlAuditBrokenRule) ID() string { return "mssql-audit-broken" }

func (mssqlAuditBrokenRule) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{model.EventSQLMessage, "mssql_error_log"},
		Artifacts: []string{model.ArtifactMSSQLLog},
	}
}

func (r mssqlAuditBrokenRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, host string }
	groups := map[groupKey][]model.Event{}

	for _, e := range events {
		if !isMSSQLErrorLogEvent(e) {
			continue
		}
		txt := sqlMessageText(e)
		low := strings.ToLower(txt)
		if e.Extra["error_number"] != "33206" &&
			!strings.Contains(low, "error: 33206") &&
			!strings.Contains(low, "target_creation_failed") {
			continue
		}
		k := groupKey{caseID: e.CaseID, host: normHostKey(e)}
		groups[k] = append(groups[k], e)
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].caseID != keys[j].caseID {
			return keys[i].caseID < keys[j].caseID
		}
		return keys[i].host < keys[j].host
	})

	var findings []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortEventsDeterministic(evs)
		first, last := evs[0], evs[len(evs)-1]
		title := fmt.Sprintf("SQL Server Audit target broken / blind spot on %s (%d event(s))",
			orDash(first.Host), len(evs))
		desc := fmt.Sprintf(
			"SQL Server ERRORLOG on host %s recorded %d audit failure event(s) (Error 33206 / TARGET_CREATION_FAILED) between %s and %s. "+
				"Sample: %s. "+
				"When SQL Server Audit cannot write to its target path, database audit telemetry is lost, creating a visibility blind spot or indicating audit tampering (T1562.001).",
			orDash(first.Host), len(evs), sqlWhen(sqlPlace(first)), sqlWhen(sqlPlace(last)),
			truncate(cmdsem.Redact(sqlMessageText(first)), 280))
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceHigh,
			desc, []string{"T1562.001"}, capEvents(evs)))
	}
	return findings
}

// ---------- Rule 5: mssql-network-containment ----------

type mssqlNetworkContainmentRule struct{}

func (mssqlNetworkContainmentRule) ID() string { return "mssql-network-containment" }

func (mssqlNetworkContainmentRule) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:     []string{model.EventSQLMessage, "mssql_error_log"},
		Artifacts: []string{model.ArtifactMSSQLLog},
	}
}

const (
	oleDBBurstMinCount = 5
	oleDBBurstWindow   = 60 * time.Second
)

func (r mssqlNetworkContainmentRule) Evaluate(events []model.Event) []model.Finding {
	type hostKey struct{ caseID, host string }
	sniGroups := map[hostKey][]model.Event{}
	oleByScope := map[string][]sqlPlaced{}

	for _, e := range events {
		if !isMSSQLErrorLogEvent(e) {
			continue
		}
		txt := sqlMessageText(e)
		low := strings.ToLower(txt)
		if (strings.Contains(low, "sni error") && strings.Contains(low, "10013")) ||
			strings.Contains(low, "wsaeacces") {
			hk := hostKey{caseID: e.CaseID, host: normHostKey(e)}
			sniGroups[hk] = append(sniGroups[hk], e)
		}
		if strings.Contains(low, "ole db provider") &&
			(strings.Contains(low, "communication link failure") || strings.Contains(low, "catastrophic failure")) {
			sc := sqlScope(e)
			oleByScope[sc] = append(oleByScope[sc], sqlPlace(e))
		}
	}

	var findings []model.Finding

	// 1) SNI error 10013 / WSAEACCES findings.
	hkList := make([]hostKey, 0, len(sniGroups))
	for k := range sniGroups {
		hkList = append(hkList, k)
	}
	sort.Slice(hkList, func(i, j int) bool {
		if hkList[i].caseID != hkList[j].caseID {
			return hkList[i].caseID < hkList[j].caseID
		}
		return hkList[i].host < hkList[j].host
	})
	for _, k := range hkList {
		evs := sniGroups[k]
		sortEventsDeterministic(evs)
		first, last := evs[0], evs[len(evs)-1]
		title := fmt.Sprintf("SQL Server socket permission denial / host network containment on %s (%d event(s))",
			orDash(first.Host), len(evs))
		desc := fmt.Sprintf(
			"SQL Server ERRORLOG on host %s recorded %d SNI 10013 / WSAEACCES socket access denial(s) between %s and %s. "+
				"Sample: %s. "+
				"WSAEACCES (10013) on SQL Server sockets typically marks the exact timestamp when an EDR agent or firewall enforced host network containment.",
			orDash(first.Host), len(evs), sqlWhen(sqlPlace(first)), sqlWhen(sqlPlace(last)),
			truncate(cmdsem.Redact(sqlMessageText(first)), 280))
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityLow, model.ConfidenceMedium,
			desc, []string{}, capEvents(evs)))
	}

	// 2) Burst (>= 5 within 60s) of OLE DB linked-server communication/catastrophic failures.
	for _, sc := range sqlSortedKeys(oleByScope) {
		list := oleByScope[sc]
		sort.Slice(list, func(i, j int) bool { return sqlLess(list[i], list[j]) })
		i := 0
		for i < len(list) {
			// Advance window end while within 60s of list[i].
			j := i + 1
			for j < len(list) {
				g, ok := sqlGap(list[i], list[j])
				if !ok || g > oleDBBurstWindow {
					break
				}
				j++
			}
			if j-i >= oleDBBurstMinCount {
				// Expand contiguous run while each step is within 60s of window start or previous burst tail.
				run := list[i:j]
				first, last := run[0], run[len(run)-1]
				title := fmt.Sprintf("SQL Server OLE DB linked-server failure burst (%d events in <=60s) on %s",
					len(run), orDash(first.ev.Host))
				desc := fmt.Sprintf(
					"SQL Server ERRORLOG on host %s recorded a burst of %d OLE DB provider Communication link / Catastrophic failures within 60 seconds (%s to %s). "+
						"Simultaneous failures across linked-server connections often mark host network isolation / EDR containment onset.",
					orDash(first.ev.Host), len(run), sqlWhen(first), sqlWhen(last))
				findings = append(findings, newFinding(first.ev.CaseID, r.ID(), title, model.SeverityLow, model.ConfidenceMedium,
					desc, []string{}, capEvents(sqlEvents(run))))
				i = j
				continue
			}
			i++
		}
	}

	return findings
}

// ---------- Rule 6: srum-sql-service-lolbin ----------

type srumSQLServiceLOLBinRule struct{}

func (srumSQLServiceLOLBinRule) ID() string { return "srum-sql-service-lolbin" }

func (srumSQLServiceLOLBinRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventSRUMAppUsage}}
}

var srumSQLLOLBins = map[string]bool{
	"cmd.exe":        true,
	"powershell.exe": true,
	"pwsh.exe":       true,
	"curl.exe":       true,
	"certutil.exe":   true,
	"sqlcmd.exe":     true,
	"wscript.exe":    true,
	"cscript.exe":    true,
	"mshta.exe":      true,
	"bitsadmin.exe":  true,
}

func srumAppBasename(e model.Event) string {
	if p := strings.TrimSpace(e.ProcessName); p != "" {
		if idx := strings.LastIndexAny(p, `\/`); idx >= 0 {
			p = p[idx+1:]
		}
		return strings.ToLower(p)
	}
	raw := firstNonEmptyStr(e.ProcessPath, e.Extra["app"])
	if raw == "" {
		return ""
	}
	if idx := strings.LastIndexAny(raw, `\/`); idx >= 0 {
		raw = raw[idx+1:]
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func srumUserSID(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["user_sid"], e.User))
}

func (r srumSQLServiceLOLBinRule) Evaluate(events []model.Event) []model.Finding {
	type sidKey struct{ caseID, host, sid string }
	sqlSIDs := map[sidKey]bool{}

	appEvents := byType(events, model.EventSRUMAppUsage)
	for _, e := range appEvents {
		sid := srumUserSID(e)
		if sid == "" {
			continue
		}
		if srumAppBasename(e) == "sqlservr.exe" {
			sqlSIDs[sidKey{caseID: e.CaseID, host: normHostKey(e), sid: strings.ToUpper(sid)}] = true
		}
	}
	if len(sqlSIDs) == 0 {
		return nil
	}

	lolbinGroups := map[sidKey][]model.Event{}
	for _, e := range appEvents {
		sid := srumUserSID(e)
		if sid == "" {
			continue
		}
		k := sidKey{caseID: e.CaseID, host: normHostKey(e), sid: strings.ToUpper(sid)}
		if !sqlSIDs[k] {
			continue
		}
		if srumSQLLOLBins[srumAppBasename(e)] {
			lolbinGroups[k] = append(lolbinGroups[k], e)
		}
	}

	keys := make([]sidKey, 0, len(lolbinGroups))
	for k := range lolbinGroups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.sid < b.sid
	})

	var findings []model.Finding
	for _, k := range keys {
		evs := lolbinGroups[k]
		sortEventsDeterministic(evs)
		first, last := evs[0], evs[len(evs)-1]

		counts := map[string]int{}
		for _, e := range evs {
			counts[srumAppBasename(e)]++
		}
		bins := make([]string, 0, len(counts))
		for b := range counts {
			bins = append(bins, b)
		}
		sort.Strings(bins)
		binSummary := make([]string, len(bins))
		for i, b := range bins {
			binSummary[i] = fmt.Sprintf("%s (%d)", b, counts[b])
		}

		sidDisp := srumUserSID(first)
		title := fmt.Sprintf("SRUM: SQL Server service SID %s executed LOLBin(s) (%s) on %s",
			sidDisp, strings.Join(bins, ", "), orDash(first.Host))
		desc := fmt.Sprintf(
			"SRUM application usage on host %s shows User SID %s (confirmed running sqlservr.exe) also executed %d anomalous LOLBin record(s) "+
				"between %s and %s: %s. "+
				"Command shells and download utilities running under the SQL Server service account SID provide durable execution evidence of SQL post-exploitation even when Security/Sysmon logs have rolled (T1505.001 / T1059).",
			orDash(first.Host), sidDisp, len(evs), fmtTime(first.Timestamp), fmtTime(last.Timestamp), strings.Join(binSummary, ", "))
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1505.001", "T1059"}, capEvents(evs)))
	}
	return findings
}

// ---------- Rule 7: defender-lowfi-suspicious-cmdline ----------

type defenderLowfiSuspiciousCmdlineRule struct{}

func (defenderLowfiSuspiciousCmdlineRule) ID() string { return "defender-lowfi-suspicious-cmdline" }

func (defenderLowfiSuspiciousCmdlineRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAntimalwareLowfiCmdline}}
}

var (
	lowfiHTTPIPv4Re = regexp.MustCompile(`(?i)http://(\d{1,3}(?:\.\d{1,3}){3})(?:[:/\s"']|$)`)
	lowfiTokenRules = []struct {
		substr string
		label  string
	}{
		{"iwr ", "iwr download cradle"},
		{"iwr\t", "iwr download cradle"},
		{"invoke-webrequest", "Invoke-WebRequest"},
		{"curl ", "curl utility"},
		{"curl.exe", "curl utility"},
		{"certutil", "certutil LOLBin"},
		{".lhr.life", "localhost.run tunnel domain (.lhr.life)"},
		{".ngrok", "ngrok tunnel domain"},
		{".trycloudflare", "Cloudflare quick tunnel (.trycloudflare)"},
		{"/rest/api/", "REST API recon/exploit path (/rest/api/)"},
		{"-outfile", "file output flag (-OutFile)"},
	}
)

func lowfiSuspiciousReasons(cmd string) []string {
	low := strings.ToLower(cmd)
	seen := map[string]bool{}
	var reasons []string
	add := func(lbl string) {
		if !seen[lbl] {
			seen[lbl] = true
			reasons = append(reasons, lbl)
		}
	}
	for _, r := range lowfiTokenRules {
		if strings.Contains(low, r.substr) {
			add(r.label)
		}
	}
	for _, m := range lowfiHTTPIPv4Re.FindAllStringSubmatch(cmd, -1) {
		ip := net.ParseIP(m[1])
		if ip != nil && ip.To4() != nil && !ip.IsLoopback() {
			add("cleartext HTTP to bare IPv4 (" + m[1] + ")")
		}
	}
	return reasons
}

func (r defenderLowfiSuspiciousCmdlineRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, host, cmdSig string }
	groups := map[groupKey][]model.Event{}
	reasonsByKey := map[groupKey][]string{}

	for _, e := range byType(events, eventAntimalwareLowfiCmdline) {
		cmd := strings.TrimSpace(firstNonEmptyStr(e.CommandLine, e.Extra["command_line"], e.Extra["resource"]))
		if cmd == "" {
			continue
		}
		reasons := lowfiSuspiciousReasons(cmd)
		if len(reasons) == 0 {
			continue
		}
		k := groupKey{caseID: e.CaseID, host: normHostKey(e), cmdSig: strings.ToLower(cmd)}
		groups[k] = append(groups[k], e)
		if _, ok := reasonsByKey[k]; !ok {
			reasonsByKey[k] = reasons
		}
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.cmdSig < b.cmdSig
	})

	var findings []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortEventsDeterministic(evs)
		first, last := evs[0], evs[len(evs)-1]
		cmd := strings.TrimSpace(firstNonEmptyStr(first.CommandLine, first.Extra["command_line"], first.Extra["resource"]))
		reasons := reasonsByKey[k]

		title := fmt.Sprintf("Defender lowfi (unblocked) suspicious command line on %s", orDash(first.Host))
		if len(evs) > 1 {
			title += fmt.Sprintf(" (%d observations)", len(evs))
		}
		desc := fmt.Sprintf(
			"Windows Defender MPLog recorded %d lowfi (NOT blocked — potential AV bypass) command-line telemetry event(s) on host %s between %s and %s "+
				"matching suspicious download/recon indicator(s): %s. Command line: %s. "+
				"Because Defender classified the activity as lowfi rather than blocking it, the command likely executed without AV prevention (T1105 / T1059 / T1562.001).",
			len(evs), orDash(first.Host), fmtTime(first.Timestamp), fmtTime(last.Timestamp),
			strings.Join(reasons, ", "), truncate(cmdsem.Redact(cmd), 320))
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1105", "T1059", "T1562.001"}, capEvents(evs)))
	}
	return findings
}

// ---------- Rule 8: softether-c2-cascade ----------

type softEtherC2CascadeRule struct{}

func (softEtherC2CascadeRule) ID() string { return "softether-c2-cascade" }

func (softEtherC2CascadeRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventSoftEtherCascadeConfig}}
}

func isLocalhostAddr(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "" {
		return true
	}
	if h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		return true
	}
	return false
}

func (r softEtherC2CascadeRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, host, dest, port, hub string }
	groups := map[groupKey][]model.Event{}

	for _, e := range byType(events, eventSoftEtherCascadeConfig) {
		dest := strings.TrimSpace(firstNonEmptyStr(e.NetworkDest, e.Extra["cascade_hostname"], e.Extra["hostname"]))
		if dest == "" || isLocalhostAddr(dest) {
			continue
		}
		port := firstNonEmptyStr(e.Extra["cascade_port"], e.Extra["port"])
		if port == "" && e.NetworkDestPort > 0 {
			port = strconv.Itoa(e.NetworkDestPort)
		}
		hub := firstNonEmptyStr(e.Extra["hub_name"], e.Extra["cascade_hub_name"], e.Extra["hubname"])
		k := groupKey{
			caseID: e.CaseID,
			host:   normHostKey(e),
			dest:   strings.ToLower(dest),
			port:   port,
			hub:    strings.ToLower(hub),
		}
		groups[k] = append(groups[k], e)
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		if a.dest != b.dest {
			return a.dest < b.dest
		}
		if a.port != b.port {
			return a.port < b.port
		}
		return a.hub < b.hub
	})

	var findings []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortEventsDeterministic(evs)
		first := evs[0]
		dest := strings.TrimSpace(firstNonEmptyStr(first.NetworkDest, first.Extra["cascade_hostname"], first.Extra["hostname"]))
		port := firstNonEmptyStr(first.Extra["cascade_port"], first.Extra["port"])
		if port == "" && first.NetworkDestPort > 0 {
			port = strconv.Itoa(first.NetworkDestPort)
		}
		hub := firstNonEmptyStr(first.Extra["hub_name"], first.Extra["cascade_hub_name"], first.Extra["hubname"])
		user := firstNonEmptyStr(first.User, first.Extra["username"], first.Extra["cascade_username"])
		certCN := firstNonEmptyStr(first.Extra["cert_cn"], first.Extra["cascade_cert_cn"], first.Extra["server_cert_cn"])

		title := fmt.Sprintf("SoftEther VPN C2 Cascade connection configured to %s on %s", dest, orDash(first.Host))
		desc := fmt.Sprintf(
			"SoftEther VPN Server/Bridge configuration on host %s defines an outbound Cascade connection to external C2 endpoint "+
				"Hostname=%s, Port=%s, HubName=%s, Username=%s, CertCN=%s (observed %d time(s)). "+
				"Threat actors routinely deploy SoftEther VPN with an outbound Cascade bridge to establish persistent Layer-2/TLS covert tunneling into compromised internal networks (T1572 / T1090).",
			orDash(first.Host), dest, orDash(port), orDash(hub), orDash(user), orDash(certCN), len(evs))
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh,
			desc, []string{"T1572", "T1090"}, capEvents(evs)))
	}
	return findings
}

// ---------- Rule 9: edr-quarantined-attacker-artifact ----------

type edrQuarantinedAttackerArtifactRule struct{}

func (edrQuarantinedAttackerArtifactRule) ID() string { return "edr-quarantined-attacker-artifact" }

func (edrQuarantinedAttackerArtifactRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventEDRQuarantineScriptIOC}}
}

func splitCSVOrList(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	}) {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (r edrQuarantinedAttackerArtifactRule) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct{ caseID, host, archive string }
	groups := map[groupKey][]model.Event{}

	for _, e := range byType(events, eventEDRQuarantineScriptIOC) {
		archive := firstNonEmptyStr(e.Extra["quarantine_archive"], e.Extra["archive"], e.Extra["archive_name"], e.Extra["nest_archive"], e.SourceFileID)
		k := groupKey{
			caseID:  e.CaseID,
			host:    normHostKey(e),
			archive: strings.ToLower(strings.TrimSpace(archive)),
		}
		groups[k] = append(groups[k], e)
	}

	keys := make([]groupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.host != b.host {
			return a.host < b.host
		}
		return a.archive < b.archive
	})

	var findings []model.Finding
	for _, k := range keys {
		evs := groups[k]
		sortEventsDeterministic(evs)
		first, last := evs[0], evs[len(evs)-1]
		archiveDisp := firstNonEmptyStr(first.Extra["quarantine_archive"], first.Extra["archive"], first.Extra["archive_name"], first.Extra["nest_archive"], first.SourceFileID)

		urlSet := map[string]bool{}
		ipSet := map[string]bool{}
		targetSet := map[string]bool{}

		for _, e := range evs {
			for _, keyName := range []string{"urls", "url", "extracted_urls", "ioc_url"} {
				for _, u := range splitCSVOrList(e.Extra[keyName]) {
					urlSet[cmdsem.Redact(u)] = true
				}
			}
			for _, keyName := range []string{"ips", "ip", "extracted_ips", "ioc_ip"} {
				for _, ip := range splitCSVOrList(e.Extra[keyName]) {
					ipSet[ip] = true
				}
			}
			if d := strings.TrimSpace(e.NetworkDest); d != "" {
				ipSet[d] = true
			}
			for _, keyName := range []string{"script_path", "original_path", "target", "targets", "artifact_path"} {
				for _, t := range splitCSVOrList(e.Extra[keyName]) {
					targetSet[t] = true
				}
			}
			if fp := strings.TrimSpace(e.FilePath); fp != "" {
				targetSet[fp] = true
			}
		}

		urls := sqlSortedKeys(urlSet)
		ips := sqlSortedKeys(ipSet)
		targets := sqlSortedKeys(targetSet)

		var details []string
		if len(targets) > 0 {
			details = append(details, fmt.Sprintf("targets/scripts (%d): %s", len(targets), strings.Join(limitSlice(targets, 10), ", ")))
		}
		if len(urls) > 0 {
			details = append(details, fmt.Sprintf("extracted URLs (%d): %s", len(urls), strings.Join(limitSlice(urls, 10), ", ")))
		}
		if len(ips) > 0 {
			details = append(details, fmt.Sprintf("extracted IPs (%d): %s", len(ips), strings.Join(limitSlice(ips, 10), ", ")))
		}
		detailStr := "no IOCs extracted"
		if len(details) > 0 {
			detailStr = strings.Join(details, "; ")
		}

		title := fmt.Sprintf("EDR quarantined attacker artifact(s) on %s (%d IOC record(s))", orDash(first.Host), len(evs))
		if archiveDisp != "" {
			title = fmt.Sprintf("EDR quarantined attacker artifact(s) in %s on %s (%d IOC record(s))", archiveDisp, orDash(first.Host), len(evs))
		}
		desc := fmt.Sprintf(
			"EDR quarantine archive %s on host %s yielded %d quarantined script/artifact IOC record(s) (%s to %s): %s. "+
				"Recovered payloads inside EDR quarantine containers preserve adversary scripts, staging URLs, and C2 infrastructure after host remediation (T1059 / T1105).",
			orDash(archiveDisp), orDash(first.Host), len(evs), fmtTime(first.Timestamp), fmtTime(last.Timestamp), detailStr)
		findings = append(findings, newFinding(first.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
			desc, []string{"T1059", "T1105"}, capEvents(evs)))
	}
	return findings
}

func limitSlice(in []string, max int) []string {
	if len(in) <= max {
		return in
	}
	out := append([]string(nil), in[:max]...)
	out = append(out, fmt.Sprintf("... (+%d more)", len(in)-max))
	return out
}
