package correlate

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

// Cloud Forensics Wave 4 (C12) correlation chain types and local event type
// constants matching Tracks A, B, and C byte-for-byte so internal/correlate
// compiles and tests independently of parser and detect packages.
const (
	corrM365BECToAzure         = "m365_bec_to_azure_controlplane_chain"
	corrCloudRemoteExecToHost  = "cloud_remote_exec_to_host_chain"
	corrK8sExecToLinuxImplant  = "k8s_pod_exec_to_linux_implant_chain"
	corrCloudKeyPersistToExfil = "cloud_key_persistence_to_exfil_chain"

	corrEventAWSCloudTrail   = "aws_cloudtrail_event"
	corrEventAWSGuardDuty    = "aws_guardduty_finding"
	corrEventM365UAL         = "m365_ual_entry"
	corrEventAzureEntra      = "azure_entra_event"
	corrEventAzureActivity   = "azure_activity_event"
	corrEventGCPAudit        = "gcp_audit_event"
	corrEventGWorkspaceAudit = "gworkspace_audit_event"
	corrEventK8sAudit        = "k8s_audit_event"
	corrEventDockerContainer = "dockercontainer"

	maxCloudChainsPerType = 50
	maxCloudChainEventIDs = 25

	cloudM365AzureLeadWindow   = 15 * time.Minute
	cloudM365AzureFollowWindow = 6 * time.Hour

	cloudRemoteExecLeadWindow   = 5 * time.Minute
	cloudRemoteExecFollowWindow = 2 * time.Hour

	cloudK8sExecLeadWindow   = 5 * time.Minute
	cloudK8sExecFollowWindow = 2 * time.Hour

	cloudKeyPersistFollowWindow = 24 * time.Hour

	cloudCorrSnippetMax = 180
)

// BuildCloudCorrelationChains constructs four deterministic, bounded
// multi-cloud and hybrid cloud-to-endpoint correlation chains:
//
//  1. m365_bec_to_azure_controlplane_chain
//  2. cloud_remote_exec_to_host_chain
//  3. k8s_pod_exec_to_linux_implant_chain
//  4. cloud_key_persistence_to_exfil_chain
//
// Every emitted correlation reports its exact identity, host/pod, or token
// pivot basis and timing delta, applies secret redaction to command/URI
// snippets, handles zero timestamps safely without emitting year 0001, caps
// chains per type and event IDs per chain, and never mutates the input slice.
func BuildCloudCorrelationChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	if len(events) == 0 {
		return nil
	}
	var out []model.Correlation
	out = append(out, buildM365BECToAzureChains(caseID, events)...)
	out = append(out, buildCloudRemoteExecToHostChains(caseID, events, reg)...)
	out = append(out, buildK8sExecToLinuxImplantChains(caseID, events, reg)...)
	out = append(out, buildCloudKeyPersistToExfilChains(caseID, events)...)
	return out
}

// ---------- Shared deterministic grouping & redaction helpers ----------

type cloudCorrGroup struct {
	key       string
	title     string
	desc      string
	events    []model.Event
	seenIDs   map[string]bool
	pinnedIDs map[string]bool
	firstSeen time.Time
	lastSeen  time.Time
}

func newCloudCorrGroup(key string) *cloudCorrGroup {
	return &cloudCorrGroup{
		key:       key,
		seenIDs:   map[string]bool{},
		pinnedIDs: map[string]bool{},
	}
}

func (g *cloudCorrGroup) add(pinned bool, evs ...model.Event) {
	for _, ev := range evs {
		if ev.ID == "" {
			continue
		}
		if pinned {
			g.pinnedIDs[ev.ID] = true
		}
		if g.seenIDs[ev.ID] {
			continue
		}
		g.seenIDs[ev.ID] = true
		g.events = append(g.events, ev)
		if !ev.Timestamp.IsZero() {
			if g.firstSeen.IsZero() || ev.Timestamp.Before(g.firstSeen) {
				g.firstSeen = ev.Timestamp
			}
			if g.lastSeen.IsZero() || ev.Timestamp.After(g.lastSeen) {
				g.lastSeen = ev.Timestamp
			}
		}
	}
}

func sortCloudCorrEvents(evs []model.Event) []model.Event {
	out := make([]model.Event, len(evs))
	copy(out, evs)
	sort.SliceStable(out, func(i, j int) bool {
		ai, aj := out[i], out[j]
		if ai.Timestamp.IsZero() != aj.Timestamp.IsZero() {
			return !ai.Timestamp.IsZero()
		}
		if !ai.Timestamp.Equal(aj.Timestamp) {
			return ai.Timestamp.Before(aj.Timestamp)
		}
		return ai.ID < aj.ID
	})
	return out
}

func finalizeCloudCorrGroups(caseID, corrType string, groups map[string]*cloudCorrGroup) []model.Correlation {
	if len(groups) == 0 {
		return nil
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]model.Correlation, 0, len(keys))
	for _, k := range keys {
		if len(out) >= maxCloudChainsPerType {
			break
		}
		g := groups[k]
		if len(g.events) < 2 {
			continue
		}
		sortedEvs := sortCloudCorrEvents(g.events)
		selected := sortedEvs
		if len(sortedEvs) > maxCloudChainEventIDs {
			selected = make([]model.Event, 0, maxCloudChainEventIDs)
			used := make(map[string]bool, maxCloudChainEventIDs)
			for _, ev := range sortedEvs {
				if g.pinnedIDs[ev.ID] && len(selected) < maxCloudChainEventIDs {
					selected = append(selected, ev)
					used[ev.ID] = true
				}
			}
			for _, ev := range sortedEvs {
				if len(selected) >= maxCloudChainEventIDs {
					break
				}
				if used[ev.ID] {
					continue
				}
				selected = append(selected, ev)
				used[ev.ID] = true
			}
			selected = sortCloudCorrEvents(selected)
		}

		ids := make([]string, 0, len(selected))
		var firstSeen, lastSeen time.Time
		for _, ev := range selected {
			ids = append(ids, ev.ID)
			if !ev.Timestamp.IsZero() {
				if firstSeen.IsZero() || ev.Timestamp.Before(firstSeen) {
					firstSeen = ev.Timestamp
				}
				if lastSeen.IsZero() || ev.Timestamp.After(lastSeen) {
					lastSeen = ev.Timestamp
				}
			}
		}
		if !g.firstSeen.IsZero() {
			firstSeen = g.firstSeen
		}
		if !g.lastSeen.IsZero() {
			lastSeen = g.lastSeen
		}

		out = append(out, model.Correlation{
			CaseID:      caseID,
			Type:        corrType,
			Title:       g.title,
			Description: g.desc,
			EventIDs:    ids,
			FirstSeen:   firstSeen,
			LastSeen:    lastSeen,
		})
	}
	return out
}

var (
	corrCloudBearerRe = regexp.MustCompile(`(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})`)
	corrCloudJWTRe    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	corrCloudQueryRe  = regexp.MustCompile(`(?i)([?&](?:token|access_token|id_token|password|secret|api_key|sig|key)=)([^&\s]+)`)
	corrCloudFlagRe   = regexp.MustCompile(`(?i)(--?(?:password|passwd|token|secret|client-secret|api-key)(?:=|\s+))("[^"]*"|'[^']*'|\S+)`)
	corrCloudJSONRe   = regexp.MustCompile(`(?i)("(?:password|newPassword|secretString|secretBinary|secretAccessKey|sessionToken|access_token|refresh_token|id_token|client_secret|api_key|authorization|private_key|privateKeyData)"\s*:\s*")((?:[^"\\]|\\.)*)(")`)
	corrCloudKVRe     = regexp.MustCompile(`(?i)\b(AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AccountKey|SharedAccessKey|SharedAccessSignature)\s*=\s*("[^"]*"|'[^']*'|[^;&\s]+)`)
	corrCloudGCPTokRe = regexp.MustCompile(`(?i)\b(ya29\.[0-9A-Za-z\-_.]+|AIza[0-9A-Za-z\-_]{20,}|1//[0-9A-Za-z\-_]{20,})\b`)
	corrEC2IDRe       = regexp.MustCompile(`(?i)\bi-[0-9a-f]{8,17}\b`)
)

func redactCloudCorrSnippet(raw string, maxLen int) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = corrCloudBearerRe.ReplaceAllString(s, "${1}<redacted>")
	s = corrCloudJWTRe.ReplaceAllString(s, "<redacted>")
	s = corrCloudQueryRe.ReplaceAllString(s, "${1}<redacted>")
	s = corrCloudFlagRe.ReplaceAllString(s, "${1}<redacted>")
	s = corrCloudJSONRe.ReplaceAllString(s, `${1}<redacted>${3}`)
	s = corrCloudKVRe.ReplaceAllString(s, `${1}=<redacted>`)
	s = corrCloudGCPTokRe.ReplaceAllString(s, "<redacted>")
	s = cmdsem.Redact(s)
	s = strings.Join(strings.Fields(s), " ")
	return truncateCorr(s, maxLen)
}

func corrIsTrue(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), "true")
}

func corrNonLoopbackIP(candidates ...string) string {
	for _, raw := range candidates {
		if ip, _, ok := isNonLoopbackRemoteIP(raw); ok {
			return ip
		}
	}
	return ""
}

func corrSplitList(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', ';', ' ', '\t', '\n', '\r', '[', ']', '"', '\'':
			return true
		default:
			return false
		}
	})
}

func corrExtractJSONField(raw, key string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	re := regexp.MustCompile(`(?i)"` + regexp.QuoteMeta(key) + `"\s*:\s*"([^"]+)"`)
	m := re.FindStringSubmatch(raw)
	if len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func corrIsM365Failed(e model.Event) bool {
	low := strings.ToLower(strings.TrimSpace(e.Extra["result_status"]))
	switch low {
	case "failed", "fail", "false", "partiallyfailed", "denied", "accessdenied", "unauthorized", "error":
		return true
	}
	return strings.Contains(low, "failed") || strings.Contains(low, "denied")
}

func corrIsEntraAuditFailed(e model.Event) bool {
	low := strings.ToLower(strings.TrimSpace(e.Extra["result"]))
	switch low {
	case "failure", "failed", "denied", "error", "timeout", "false":
		return true
	}
	return strings.Contains(low, "fail") || strings.Contains(low, "denied")
}

func corrIsAzureActivityFailed(e model.Event) bool {
	for _, raw := range []string{e.Extra["result_type"], e.Extra["status"]} {
		low := strings.ToLower(strings.TrimSpace(raw))
		switch low {
		case "failed", "failure", "denied", "forbidden", "unauthorized", "rejected", "canceled", "cancelled":
			return true
		}
		if strings.Contains(low, "failed") || strings.Contains(low, "denied") {
			return true
		}
	}
	return false
}

func corrIsGCPAuditSuccess(e model.Event) bool {
	code := strings.TrimSpace(e.Extra["status_code"])
	return code == "" || code == "0"
}

func corrGCPMethodMatches(method string, targets ...string) bool {
	low := strings.ToLower(strings.TrimSpace(method))
	if low == "" {
		return false
	}
	for _, t := range targets {
		tl := strings.ToLower(strings.TrimSpace(t))
		if tl != "" && (low == tl || strings.HasSuffix(low, "."+tl)) {
			return true
		}
	}
	return false
}

func corrIsK8sSuccess(e model.Event) bool {
	code := strings.TrimSpace(e.Extra["response_code"])
	if code == "" {
		return true
	}
	n, err := strconv.Atoi(code)
	if err != nil {
		return false
	}
	return n >= 200 && n < 300
}

func corrNormIdentity(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// ---------- Chain 1: m365_bec_to_azure_controlplane_chain ----------

var corrBenignAzureVMExtensions = map[string]bool{
	"azuremonitorlinuxagent":   true,
	"azuremonitorwindowsagent": true,
	"dependencyagentwindows":   true,
	"iaasantimalware":          true,
	"mde.windows":              true,
	"mde.linux":                true,
}

func isM365OrEntraBECAnchor(e model.Event) (label string, upn string, ip string, ok bool) {
	switch e.EventType {
	case corrEventAzureEntra:
		cat := strings.ToLower(strings.TrimSpace(e.Extra["category"]))
		op := strings.TrimSpace(e.Extra["operation_name"])
		opLow := strings.ToLower(op)
		upn = corrNormIdentity(firstNonEmptyStr(e.Extra["upn"], e.Extra["user_id"], e.User))
		ip = corrNonLoopbackIP(e.Extra["client_ip"], e.NetworkSource)

		// SignIn anomaly: risky sign-in, MFA challenge/failure, CA failure, or failed sign-in.
		if cat == "signinlogs" || cat == "noninteractiveusersigninlogs" || strings.Contains(cat, "signin") {
			riskLow := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(
				e.Extra["risk_level"],
				e.Extra["risk_level_during_signin"],
				e.Extra["risk_level_aggregated"],
				e.Extra["risk_state"],
			)))
			riskDetail := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["risk_detail"], e.Extra["risk_event_types"])))
			errCode := strings.TrimSpace(e.Extra["error_code"])
			failReason := strings.ToLower(strings.TrimSpace(e.Extra["failure_reason"]))
			caStatus := strings.ToLower(strings.TrimSpace(e.Extra["conditional_access_status"]))

			switch {
			case riskLow == "high" || riskLow == "medium" || riskLow == "atrisk" || riskLow == "confirmedcompromised" ||
				corrIsTrue(e.Extra["is_risky"]) || corrIsTrue(e.Extra["anomaly"]):
				return "Entra ID risky sign-in (" + orDashCorr(riskLow) + ")", upn, ip, true
			case riskDetail != "" && riskDetail != "none" && riskDetail != "hidden":
				return "Entra ID sign-in anomaly (" + redactCloudCorrSnippet(riskDetail, 48) + ")", upn, ip, true
			case errCode == "50074" || errCode == "500121" || errCode == "50076" ||
				strings.Contains(failReason, "mfa") || strings.Contains(failReason, "strong authentication"):
				return "Entra ID MFA challenge/failure (" + orDashCorr(errCode) + ")", upn, ip, true
			case caStatus == "failure" || (errCode != "" && errCode != "0") || corrIsEntraAuditFailed(e):
				return "Entra ID failed sign-in (" + orDashCorr(errCode) + ")", upn, ip, true
			}
			return "", "", "", false
		}

		// AuditLogs privileged role assignment, credential addition, or OAuth consent.
		if corrIsEntraAuditFailed(e) {
			return "", "", "", false
		}
		if corrIsTrue(e.Extra["credential_added"]) ||
			strings.Contains(opLow, "credentials") ||
			strings.Contains(opLow, "certificates and secrets") {
			return "Entra ID credential addition (" + orDashCorr(op) + ")", upn, ip, true
		}
		switch opLow {
		case "add member to role", "add eligible member to role", "add scoped member to role":
			role := strings.TrimSpace(e.Extra["role_name"])
			return "Entra ID role assignment (" + orDashCorr(role) + ")", upn, ip, true
		case "consent to application", "add delegated permission grant",
			"add app role assignment to service principal", "add oauth2permissiongrant":
			return "Entra ID OAuth consent (" + op + ")", upn, ip, true
		case "user registered security info", "admin registered security info":
			return "Entra ID MFA method registration (" + op + ")", upn, ip, true
		}
		return "", "", "", false

	case corrEventM365UAL:
		if corrIsM365Failed(e) {
			return "", "", "", false
		}
		op := strings.TrimSpace(e.Extra["operation"])
		opLow := strings.ToLower(op)
		upn = corrNormIdentity(firstNonEmptyStr(e.Extra["user_id"], e.Extra["upn"], e.User))
		ip = corrNonLoopbackIP(e.Extra["client_ip"], e.NetworkSource)

		switch opLow {
		case "new-inboxrule", "set-inboxrule", "enable-inboxrule", "updateinboxrules":
			combined := strings.ToLower(e.Extra["inbox_rule_actions"] + " " + e.Extra["audit_summary"])
			if strings.Contains(combined, "deletemessage") ||
				strings.Contains(combined, "softdeletemessage") ||
				strings.Contains(combined, "forwardto") ||
				strings.Contains(combined, "redirectto") ||
				strings.Contains(combined, "forwardasattachmentto") ||
				strings.Contains(combined, "rss feeds") ||
				strings.Contains(combined, "conversation history") ||
				strings.Contains(combined, "deleted items") ||
				strings.Contains(combined, "junk") ||
				strings.Contains(combined, "archive") {
				return "M365 BEC inbox rule (" + op + ")", upn, ip, true
			}
		case "add-mailboxpermission", "add-recipientpermission", "set-mailbox":
			combined := strings.ToLower(e.Extra["access_rights"] + " " + e.Extra["audit_summary"])
			if strings.Contains(combined, "fullaccess") ||
				strings.Contains(combined, "sendas") ||
				strings.Contains(combined, "grantsendonbehalfto") {
				return "M365 mailbox delegation (" + op + ")", upn, ip, true
			}
		case "consent to application", "add delegated permission grant",
			"add app role assignment to service principal", "add oauth2permissiongrant":
			return "M365 OAuth app consent (" + op + ")", upn, ip, true
		}
	}
	return "", "", "", false
}

func isAzureControlPlaneAction(e model.Event) (label string, caller string, ip string, ok bool) {
	if e.EventType != corrEventAzureActivity || corrIsAzureActivityFailed(e) {
		return "", "", "", false
	}
	op := strings.TrimSpace(e.Extra["operation_name"])
	opLow := strings.ToLower(op)
	caller = corrNormIdentity(firstNonEmptyStr(e.Extra["caller"], e.Extra["upn"], e.Extra["user_id"], e.User))
	ip = corrNonLoopbackIP(e.Extra["caller_ip"], e.Extra["client_ip"], e.NetworkSource)

	switch {
	case opLow == "microsoft.compute/virtualmachines/runcommand/action" || strings.Contains(opLow, "/runcommand/"):
		return "Azure VM RunCommand (" + op + ")", caller, ip, true
	case opLow == "microsoft.compute/virtualmachines/extensions/write":
		ext := strings.ToLower(strings.TrimSpace(e.Extra["extension_type"]))
		if ext != "" && corrBenignAzureVMExtensions[ext] {
			return "", "", "", false
		}
		return "Azure VM extension write (" + orDashCorr(e.Extra["extension_type"]) + ")", caller, ip, true
	case opLow == "microsoft.insights/diagnosticsettings/delete",
		opLow == "microsoft.insights/activitylogalerts/delete",
		opLow == "microsoft.insights/logprofiles/delete",
		opLow == "microsoft.security/automations/delete",
		opLow == "microsoft.operationalinsights/workspaces/delete":
		return "Azure logging/diagnostic deletion (" + op + ")", caller, ip, true
	case opLow == "microsoft.storage/storageaccounts/listkeys/action",
		opLow == "microsoft.storage/storageaccounts/listaccountsas/action",
		opLow == "microsoft.storage/storageaccounts/listservicesas/action":
		return "Azure Storage key/SAS harvest (" + op + ")", caller, ip, true
	case strings.Contains(opLow, "keyvault") || isAzureKVSecretSuffix(opLow):
		if isAzureKVSecretSuffix(opLow) || strings.Contains(opLow, "accesspolicies/write") || strings.Contains(opLow, "secrets/read") {
			return "Azure Key Vault access (" + op + ")", caller, ip, true
		}
	}
	return "", "", "", false
}

func isAzureKVSecretSuffix(opLow string) bool {
	suffix := opLow
	if idx := strings.LastIndex(suffix, "/"); idx >= 0 {
		suffix = suffix[idx+1:]
	}
	switch suffix {
	case "secretget", "keyget", "secretlist", "keylist":
		return true
	}
	return false
}

func buildM365BECToAzureChains(caseID string, events []model.Event) []model.Correlation {
	type becAnchor struct {
		ev    model.Event
		label string
		upn   string
		ip    string
	}
	type azTarget struct {
		ev     model.Event
		label  string
		caller string
		ip     string
	}

	var anchors []becAnchor
	var targets []azTarget
	for _, e := range events {
		if e.Timestamp.IsZero() {
			continue
		}
		if lbl, upn, ip, ok := isM365OrEntraBECAnchor(e); ok && (upn != "" || ip != "") {
			anchors = append(anchors, becAnchor{ev: e, label: lbl, upn: upn, ip: ip})
		}
		if lbl, caller, ip, ok := isAzureControlPlaneAction(e); ok && (caller != "" || ip != "") {
			targets = append(targets, azTarget{ev: e, label: lbl, caller: caller, ip: ip})
		}
	}
	if len(anchors) == 0 || len(targets) == 0 {
		return nil
	}

	// Deterministic order before grouping.
	sort.SliceStable(anchors, func(i, j int) bool {
		if !anchors[i].ev.Timestamp.Equal(anchors[j].ev.Timestamp) {
			return anchors[i].ev.Timestamp.Before(anchors[j].ev.Timestamp)
		}
		return anchors[i].ev.ID < anchors[j].ev.ID
	})
	sort.SliceStable(targets, func(i, j int) bool {
		if !targets[i].ev.Timestamp.Equal(targets[j].ev.Timestamp) {
			return targets[i].ev.Timestamp.Before(targets[j].ev.Timestamp)
		}
		return targets[i].ev.ID < targets[j].ev.ID
	})

	groups := map[string]*cloudCorrGroup{}
	for _, a := range anchors {
		for _, t := range targets {
			okWin, delta := withinAsymmetricWindow(a.ev.Timestamp, t.ev.Timestamp, cloudM365AzureLeadWindow, cloudM365AzureFollowWindow)
			if !okWin {
				continue
			}
			sameUser := a.upn != "" && t.caller != "" && a.upn == t.caller
			sameIP := a.ip != "" && t.ip != "" && a.ip == t.ip
			if !sameUser && !sameIP {
				continue
			}

			var pivotParts []string
			pivotKey := ""
			pivotDisplay := ""
			if sameUser {
				pivotParts = append(pivotParts, fmt.Sprintf("identity %q", redactCloudCorrSnippet(a.upn, 80)))
				pivotKey = "user:" + a.upn
				pivotDisplay = a.upn
			}
			if sameIP {
				pivotParts = append(pivotParts, fmt.Sprintf("source IP %s", redactCloudCorrSnippet(a.ip, 64)))
				if pivotKey == "" {
					pivotKey = "ip:" + a.ip
					pivotDisplay = a.ip
				}
			}

			g := groups[pivotKey]
			if g == nil {
				g = newCloudCorrGroup(pivotKey)
				resDisp := redactCloudCorrSnippet(orDashCorr(firstNonEmptyStr(t.ev.Extra["resource_id"], t.ev.Extra["vault_name"], t.ev.Extra["subscription_id"])), 96)
				g.title = fmt.Sprintf("M365/Entra compromise to Azure control-plane chain (%s)", truncateCorr(redactCloudCorrSnippet(pivotDisplay, 64), 48))
				g.desc = fmt.Sprintf(
					"Cross-plane M365/Entra to Azure correlation via %s: (1) %s at %s; "+
						"(2) %s targeting %q at %s (delta %s). "+
						"Compromised SaaS/identity sessions pivoting into Azure ARM or Key Vault control-plane actions indicate tenant-wide escalation.",
					strings.Join(pivotParts, " and "),
					redactCloudCorrSnippet(a.label, 80),
					fmtCorrTime(a.ev.Timestamp),
					redactCloudCorrSnippet(t.label, 80),
					resDisp,
					fmtCorrTime(t.ev.Timestamp),
					formatSignedDelta(delta),
				)
				groups[pivotKey] = g
				g.add(true, a.ev, t.ev)
			} else {
				g.add(false, a.ev, t.ev)
			}
		}
	}

	return finalizeCloudCorrGroups(caseID, corrM365BECToAzure, groups)
}

// ---------- Chain 2: cloud_remote_exec_to_host_chain ----------

var corrAWSRoutineSSMDocs = map[string]bool{
	"aws-gathersoftwareinventory": true,
	"aws-configureawspackage":     true,
	"aws-runpatchbaseline":        true,
	"aws-applypatchbaseline":      true,
	"aws-updatessmagent":          true,
	"aws-refreshassociation":      true,
}

var corrGCERiskyMetaRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_-])(windows-startup-script-ps1|startup-script-url|startup-script|ssh-keys|sshkeys)(?:$|[^a-z0-9_-])`)

type cloudRemoteExecAnchor struct {
	ev          model.Event
	provider    string
	opLabel     string
	instanceIDs map[string]bool // explicit EC2 i-... IDs
	hostTargets map[string]bool // VM / host names
	cmdTokens   map[string]bool
	cmdPreview  string
}

func extractAzureVMNameFromResourceID(resID string) string {
	parts := strings.Split(strings.TrimSpace(resID), "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "virtualmachines") && strings.TrimSpace(parts[i+1]) != "" {
			return strings.ToLower(strings.TrimSpace(parts[i+1]))
		}
	}
	return ""
}

func extractGCPInstanceNameFromResource(resName string) string {
	parts := strings.Split(strings.TrimSpace(resName), "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "instances") && strings.TrimSpace(parts[i+1]) != "" {
			return strings.ToLower(strings.TrimSpace(parts[i+1]))
		}
	}
	return ""
}

func parseCloudRemoteExecAnchor(e model.Event) (cloudRemoteExecAnchor, bool) {
	if e.Timestamp.IsZero() {
		return cloudRemoteExecAnchor{}, false
	}
	anc := cloudRemoteExecAnchor{
		ev:          e,
		instanceIDs: map[string]bool{},
		hostTargets: map[string]bool{},
	}

	addTarget := func(raw string) {
		for _, tok := range corrSplitList(raw) {
			low := strings.ToLower(strings.TrimSpace(tok))
			if low == "" || low == "-" {
				continue
			}
			if strings.HasPrefix(low, "i-") && corrEC2IDRe.MatchString(low) {
				anc.instanceIDs[low] = true
			} else {
				anc.hostTargets[low] = true
			}
		}
	}

	switch e.EventType {
	case corrEventAWSCloudTrail:
		if strings.TrimSpace(e.Extra["error_code"]) != "" {
			return cloudRemoteExecAnchor{}, false
		}
		evName := strings.TrimSpace(e.Extra["event_name"])
		evLow := strings.ToLower(evName)
		if evLow != "sendcommand" && evLow != "startsession" {
			return cloudRemoteExecAnchor{}, false
		}
		ssmDoc := strings.TrimSpace(e.Extra["ssm_document"])
		ssmCmds := strings.TrimSpace(firstNonEmptyStr(e.Extra["ssm_commands"], e.CommandLine))
		if evLow == "sendcommand" && ssmCmds == "" && corrAWSRoutineSSMDocs[strings.ToLower(ssmDoc)] {
			return cloudRemoteExecAnchor{}, false
		}
		anc.provider = "AWS"
		anc.opLabel = "AWS SSM " + evName
		addTarget(e.Extra["ssm_instances"])
		addTarget(e.Extra["instance_id"])
		addTarget(e.Extra["target_instance"])
		addTarget(e.Extra["target_host"])
		reqParams := e.Extra["request_params"]
		if tgt := corrExtractJSONField(reqParams, "target"); tgt != "" {
			addTarget(tgt)
		}
		for _, m := range corrEC2IDRe.FindAllString(reqParams, -1) {
			anc.instanceIDs[strings.ToLower(m)] = true
		}
		if h := strings.TrimSpace(e.Host); h != "" && !strings.EqualFold(h, strings.TrimSpace(e.Extra["account_id"])) {
			addTarget(h)
		}
		anc.cmdPreview = firstNonEmptyStr(ssmCmds, reqParams)
		anc.cmdTokens = extractDistinctiveCmdTokens(ssmCmds, e.CommandLine, reqParams)

	case corrEventAzureActivity:
		if corrIsAzureActivityFailed(e) {
			return cloudRemoteExecAnchor{}, false
		}
		op := strings.TrimSpace(e.Extra["operation_name"])
		opLow := strings.ToLower(op)
		isRun := opLow == "microsoft.compute/virtualmachines/runcommand/action" || strings.Contains(opLow, "/runcommand/")
		isExt := opLow == "microsoft.compute/virtualmachines/extensions/write"
		if !isRun && !isExt {
			return cloudRemoteExecAnchor{}, false
		}
		extType := strings.TrimSpace(e.Extra["extension_type"])
		if isExt && extType != "" && corrBenignAzureVMExtensions[strings.ToLower(extType)] {
			return cloudRemoteExecAnchor{}, false
		}
		anc.provider = "Azure"
		if isRun {
			anc.opLabel = "Azure VM RunCommand"
		} else {
			anc.opLabel = "Azure VM Extension (" + orDashCorr(extType) + ")"
		}
		if vm := extractAzureVMNameFromResourceID(e.Extra["resource_id"]); vm != "" {
			anc.hostTargets[vm] = true
		}
		addTarget(e.Extra["target_vm"])
		addTarget(e.Extra["target_host"])
		addTarget(e.Extra["instance_id"])
		if h := strings.TrimSpace(e.Host); h != "" && !strings.EqualFold(h, strings.TrimSpace(e.Extra["subscription_id"])) {
			addTarget(h)
		}
		cmdText := firstNonEmptyStr(e.CommandLine, e.Extra["command"], e.Extra["script"], e.Extra["request_summary"])
		anc.cmdPreview = cmdText
		anc.cmdTokens = extractDistinctiveCmdTokens(cmdText, e.Extra["properties"], extType)

	case corrEventGCPAudit:
		if !corrIsGCPAuditSuccess(e) {
			return cloudRemoteExecAnchor{}, false
		}
		method := strings.TrimSpace(e.Extra["method_name"])
		if !corrGCPMethodMatches(method, "setMetadata", "setCommonInstanceMetadata") {
			return cloudRemoteExecAnchor{}, false
		}
		metaCombined := e.Extra["metadata_keys"] + " " + e.Extra["request_summary"]
		if !corrGCERiskyMetaRe.MatchString(metaCombined) {
			return cloudRemoteExecAnchor{}, false
		}
		anc.provider = "GCP"
		anc.opLabel = "GCP GCE " + method
		if inst := extractGCPInstanceNameFromResource(e.Extra["resource_name"]); inst != "" {
			anc.hostTargets[inst] = true
		}
		addTarget(e.Extra["target_vm"])
		addTarget(e.Extra["target_host"])
		addTarget(e.Extra["instance_id"])
		if h := strings.TrimSpace(e.Host); h != "" && !strings.EqualFold(h, strings.TrimSpace(e.Extra["project_id"])) {
			addTarget(h)
		}
		cmdText := firstNonEmptyStr(e.CommandLine, e.Extra["request_summary"], e.Extra["command"], e.Extra["script"])
		anc.cmdPreview = cmdText
		anc.cmdTokens = extractDistinctiveCmdTokens(cmdText, e.Extra["metadata_values"])

	default:
		return cloudRemoteExecAnchor{}, false
	}

	if len(anc.instanceIDs) == 0 && len(anc.hostTargets) == 0 && len(anc.cmdTokens) == 0 {
		return cloudRemoteExecAnchor{}, false
	}
	return anc, true
}

func isHostRemoteExecTarget(e model.Event) bool {
	switch e.EventType {
	case model.EventProcessCreate, model.EventPowerShellScript, corrEventLinuxAuditTTY, model.EventServiceInstall:
		return true
	}
	return false
}

func buildCloudRemoteExecToHostChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	var anchors []cloudRemoteExecAnchor
	var hostEvs []model.Event
	for _, e := range events {
		if isHostRemoteExecTarget(e) {
			hostEvs = append(hostEvs, e)
			continue
		}
		if anc, ok := parseCloudRemoteExecAnchor(e); ok {
			anchors = append(anchors, anc)
		}
	}
	if len(anchors) == 0 || len(hostEvs) == 0 {
		return nil
	}

	sort.SliceStable(anchors, func(i, j int) bool {
		if !anchors[i].ev.Timestamp.Equal(anchors[j].ev.Timestamp) {
			return anchors[i].ev.Timestamp.Before(anchors[j].ev.Timestamp)
		}
		return anchors[i].ev.ID < anchors[j].ev.ID
	})
	hostEvs = sortCloudCorrEvents(hostEvs)

	groups := map[string]*cloudCorrGroup{}
	for _, anc := range anchors {
		ancInstList := sortedCorrKeys(anc.instanceIDs)
		ancHostList := sortedCorrKeys(anc.hostTargets)
		ancTokList := sortedCorrKeys(anc.cmdTokens)

		for _, he := range hostEvs {
			timeNote := ""
			if !he.Timestamp.IsZero() {
				okWin, delta := withinAsymmetricWindow(anc.ev.Timestamp, he.Timestamp, cloudRemoteExecLeadWindow, cloudRemoteExecFollowWindow)
				if !okWin {
					continue
				}
				timeNote = fmt.Sprintf("delta %s", formatSignedDelta(delta))
			} else if isMemorySourced(he) {
				timeNote = "undated endpoint memory artifact"
			} else {
				continue
			}

			heHostRaw := strings.TrimSpace(he.Host)
			heHostLow := strings.ToLower(heHostRaw)
			heInstIDs := map[string]bool{}
			for _, f := range []string{he.Extra["instance_id"], he.Extra["ec2_instance_id"], he.Extra["host_id"]} {
				low := strings.ToLower(strings.TrimSpace(f))
				if low != "" {
					heInstIDs[low] = true
				}
			}
			if strings.HasPrefix(heHostLow, "i-") && corrEC2IDRe.MatchString(heHostLow) {
				heInstIDs[heHostLow] = true
			}
			heVMNames := []string{heHostLow, strings.ToLower(strings.TrimSpace(he.Extra["vm_name"])), strings.ToLower(strings.TrimSpace(he.Extra["node_name"]))}

			hostBasis := ""
			for _, id := range ancInstList {
				if heInstIDs[id] || heHostLow == id {
					hostBasis = fmt.Sprintf("instance ID %s", id)
					break
				}
			}
			if hostBasis == "" {
				for _, tgt := range ancHostList {
					if ip := canonicalIP(tgt); ip != "" && reg != nil {
						if res := reg.ByIP(ip); res.Identity != nil && !res.Ambiguous && memSameHostName(res.Identity.Name, heHostRaw, reg) {
							hostBasis = fmt.Sprintf("target IP %s resolved to %s", ip, res.Identity.Name)
							break
						}
					}
					for _, hn := range heVMNames {
						if hn == "" {
							continue
						}
						if tgt == hn || memSameHostName(tgt, hn, reg) {
							hostBasis = fmt.Sprintf("host/VM %s", hn)
							break
						}
					}
					if hostBasis != "" {
						break
					}
				}
			}

			cmdMatch := ""
			if len(ancTokList) > 0 {
				haystack := strings.ToLower(strings.Join([]string{
					he.CommandLine,
					he.ProcessName,
					he.ProcessPath,
					he.FilePath,
					he.Extra["tty_input"],
					he.Extra["command"],
					he.Extra["service_name"],
					he.Extra["image_path"],
					he.Extra["script_block_text"],
				}, " "))
				for _, tok := range ancTokList {
					if strings.Contains(haystack, tok) {
						cmdMatch = tok
						break
					}
				}
			}

			if hostBasis == "" {
				if cmdMatch == "" {
					continue
				}
				// Reject command-only match when explicit instance IDs contradict.
				if len(anc.instanceIDs) > 0 && len(heInstIDs) > 0 {
					continue
				}
				// Reject command-only match when explicit VM/host names on both sides contradict.
				if len(anc.hostTargets) > 0 && heHostLow != "" {
					continue
				}
			}

			pivot := hostBasis
			if pivot != "" && cmdMatch != "" {
				pivot += fmt.Sprintf(" and shared command token %q", redactCloudCorrSnippet(cmdMatch, 48))
			} else if pivot == "" {
				pivot = fmt.Sprintf("shared command token %q", redactCloudCorrSnippet(cmdMatch, 48))
			}

			hostDisp := firstNonEmptyStr(heHostRaw, he.Extra["instance_id"], he.Extra["vm_name"], "unknown-host")
			hk := firstNonEmptyStr(canonicalHostKey(hostDisp, reg), strings.ToLower(hostDisp))
			gk := fmt.Sprintf("%s|%s", hk, strings.ToLower(anc.opLabel))

			g := groups[gk]
			if g == nil {
				g = newCloudCorrGroup(gk)
				g.title = fmt.Sprintf("Cloud remote execution (%s) to endpoint host chain on %s", anc.opLabel, truncateCorr(redactCloudCorrSnippet(hostDisp, 64), 48))
				endpointCmd := redactCloudCorrSnippet(firstNonEmptyStr(he.CommandLine, he.Extra["tty_input"], he.Extra["image_path"], he.ProcessName), cloudCorrSnippetMax)
				g.desc = fmt.Sprintf(
					"Hybrid cloud-to-host execution chain on %q correlated via %s (%s): (1) %s by %q at %s; "+
						"(2) endpoint %s (%s) at %s.",
					redactCloudCorrSnippet(hostDisp, 64),
					pivot,
					timeNote,
					anc.opLabel,
					redactCloudCorrSnippet(orDashCorr(firstNonEmptyStr(anc.ev.User, anc.ev.Extra["user_arn"], anc.ev.Extra["caller"], anc.ev.Extra["principal_email"])), 80),
					fmtCorrTime(anc.ev.Timestamp),
					he.EventType,
					orDashCorr(endpointCmd),
					fmtCorrTime(he.Timestamp),
				)
				if anc.cmdPreview != "" {
					g.desc += fmt.Sprintf(" Cloud command/payload: %q.", redactCloudCorrSnippet(anc.cmdPreview, cloudCorrSnippetMax))
				}
				groups[gk] = g
				g.add(true, anc.ev, he)
			} else {
				g.add(false, anc.ev, he)
			}
		}
	}

	return finalizeCloudCorrGroups(caseID, corrCloudRemoteExecToHost, groups)
}

// ---------- Chain 3: k8s_pod_exec_to_linux_implant_chain ----------

var corrK8sSensitiveHostPaths = []string{
	"/",
	"/etc",
	"/root",
	"/var/run/docker.sock",
	"/run/containerd/containerd.sock",
	"/var/run/crio/crio.sock",
	"/proc",
	"/sys",
	"/dev",
	"/var/lib/kubelet",
}

func corrHasK8sSensitiveHostPath(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	for _, tok := range corrSplitList(raw) {
		p := strings.TrimSpace(tok)
		if !strings.HasPrefix(p, "/") {
			continue
		}
		cleaned := path.Clean(p)
		for _, sens := range corrK8sSensitiveHostPaths {
			if sens == "/" {
				if cleaned == "/" {
					return true
				}
				continue
			}
			if cleaned == sens || strings.HasPrefix(cleaned, sens+"/") {
				return true
			}
		}
	}
	return false
}

func corrIsAllowlistedK8sSystemPod(ns, user string) bool {
	if !strings.EqualFold(strings.TrimSpace(ns), "kube-system") {
		return false
	}
	const pfx = "system:serviceaccount:kube-system:"
	low := strings.ToLower(strings.TrimSpace(user))
	if !strings.HasPrefix(low, pfx) {
		return false
	}
	switch strings.TrimPrefix(low, pfx) {
	case "daemon-set-controller", "replicaset-controller",
		"kube-proxy", "aws-node", "calico-node", "cilium", "coredns":
		return true
	}
	return false
}

type k8sExecAnchor struct {
	ev        model.Event
	action    string
	namespace string
	podName   string
	container string
	nodeName  string
	hostRaw   string
	cmdTokens map[string]bool
	cmdText   string
}

func parseK8sExecOrPrivAnchor(e model.Event) (k8sExecAnchor, bool) {
	if e.EventType != corrEventK8sAudit || !corrIsK8sSuccess(e) {
		return k8sExecAnchor{}, false
	}
	verbLow := strings.ToLower(strings.TrimSpace(e.Extra["verb"]))
	resLow := strings.ToLower(strings.TrimSpace(e.Extra["resource"]))
	subLow := strings.ToLower(strings.TrimSpace(e.Extra["subresource"]))
	ns := strings.TrimSpace(e.Extra["namespace"])
	user := firstNonEmptyStr(e.Extra["username"], e.User)

	action := ""
	switch {
	case (verbLow == "create" || verbLow == "get") && resLow == "pods" &&
		(subLow == "exec" || subLow == "attach" || subLow == "portforward" || subLow == "ephemeralcontainers"):
		action = "pods/" + subLow
	case (verbLow == "create" || verbLow == "update" || verbLow == "patch") &&
		(resLow == "pods" || resLow == "daemonsets" || resLow == "deployments" || resLow == "statefulsets" || resLow == "jobs" || resLow == "cronjobs"):
		if corrIsAllowlistedK8sSystemPod(ns, user) {
			return k8sExecAnchor{}, false
		}
		if corrIsTrue(e.Extra["pod_privileged"]) || corrIsTrue(e.Extra["pod_host_pid"]) || corrHasK8sSensitiveHostPath(e.Extra["host_paths"]) {
			action = "privileged/hostPath " + resLow + " " + verbLow
		}
	}
	if action == "" {
		return k8sExecAnchor{}, false
	}

	cmdText := strings.TrimSpace(firstNonEmptyStr(e.Extra["exec_command"], e.CommandLine))
	return k8sExecAnchor{
		ev:        e,
		action:    action,
		namespace: strings.ToLower(ns),
		podName:   strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["object_name"], e.Extra["pod_name"]))),
		container: strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["container_name"], e.Extra["container_id"]))),
		nodeName:  strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["node_name"], e.Extra["target_host"]))),
		hostRaw:   strings.TrimSpace(e.Host),
		cmdTokens: extractDistinctiveCmdTokens(cmdText, e.Extra["request_uri"]),
		cmdText:   cmdText,
	}, true
}

func isLinuxOrContainerTelemetryTarget(e model.Event) (allowUndated bool, ok bool) {
	switch e.EventType {
	case corrEventDockerContainer, model.EventContainerConfig, model.EventContainerHostConfig,
		corrEventLinuxPersistenceEntry, model.EventLinuxCronEntry, corrEventMemoryLinuxEBPF, corrEventMemoryLinuxProcMap,
		corrEventMemoryLinuxMalfind, corrEventLinuxELFTriage:
		return true, true
	case model.EventContainerLog, model.EventProcessCreate, corrEventLinuxAuditTTY:
		return isMemorySourced(e), true
	}
	return false, false
}

func looksLikeK8sClusterLabel(host string) bool {
	low := strings.ToLower(strings.TrimSpace(host))
	return strings.HasPrefix(low, "k8s:") || strings.Contains(low, "cluster") || strings.Contains(low, "eks") ||
		strings.Contains(low, "aks") || strings.Contains(low, "gke")
}

func buildK8sExecToLinuxImplantChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	var anchors []k8sExecAnchor
	type linuxTarget struct {
		ev           model.Event
		allowUndated bool
	}
	var targets []linuxTarget

	for _, e := range events {
		if anc, ok := parseK8sExecOrPrivAnchor(e); ok {
			anchors = append(anchors, anc)
			continue
		}
		if allowUndated, ok := isLinuxOrContainerTelemetryTarget(e); ok {
			targets = append(targets, linuxTarget{ev: e, allowUndated: allowUndated})
		}
	}
	if len(anchors) == 0 || len(targets) == 0 {
		return nil
	}

	sort.SliceStable(anchors, func(i, j int) bool {
		if anchors[i].ev.Timestamp.IsZero() != anchors[j].ev.Timestamp.IsZero() {
			return !anchors[i].ev.Timestamp.IsZero()
		}
		if !anchors[i].ev.Timestamp.Equal(anchors[j].ev.Timestamp) {
			return anchors[i].ev.Timestamp.Before(anchors[j].ev.Timestamp)
		}
		return anchors[i].ev.ID < anchors[j].ev.ID
	})
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].ev.Timestamp.IsZero() != targets[j].ev.Timestamp.IsZero() {
			return !targets[i].ev.Timestamp.IsZero()
		}
		if !targets[i].ev.Timestamp.Equal(targets[j].ev.Timestamp) {
			return targets[i].ev.Timestamp.Before(targets[j].ev.Timestamp)
		}
		return targets[i].ev.ID < targets[j].ev.ID
	})

	groups := map[string]*cloudCorrGroup{}
	for _, anc := range anchors {
		ancTokList := sortedCorrKeys(anc.cmdTokens)

		for _, lt := range targets {
			te := lt.ev
			timeNote := ""
			if !anc.ev.Timestamp.IsZero() && !te.Timestamp.IsZero() {
				okWin, delta := withinAsymmetricWindow(anc.ev.Timestamp, te.Timestamp, cloudK8sExecLeadWindow, cloudK8sExecFollowWindow)
				if !okWin {
					continue
				}
				timeNote = fmt.Sprintf("delta %s", formatSignedDelta(delta))
			} else if !anc.ev.Timestamp.IsZero() && te.Timestamp.IsZero() && lt.allowUndated {
				timeNote = "undated Linux/container snapshot"
			} else {
				continue
			}

			tNS := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(te.Extra["namespace"], te.Extra["k8s_namespace"], te.Extra["pod_namespace"])))
			tPod := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(te.Extra["pod_name"], te.Extra["k8s_pod"], te.Extra["object_name"])))
			tContName := strings.ToLower(strings.TrimSpace(te.Extra["container_name"]))
			tContID := strings.ToLower(strings.TrimSpace(te.Extra["container_id"]))
			tHostRaw := strings.TrimSpace(te.Host)
			tHostLow := strings.ToLower(tHostRaw)

			// Explicit namespace or pod contradictions always block matching.
			if anc.namespace != "" && tNS != "" && anc.namespace != tNS {
				continue
			}
			if anc.podName != "" && tPod != "" && anc.podName != tPod {
				continue
			}
			if anc.nodeName != "" && tHostLow != "" && anc.nodeName != tHostLow && !memSameHostName(anc.nodeName, tHostRaw, reg) {
				continue
			}

			var pivotReasons []string
			strongEntityMatch := false
			if anc.podName != "" && (tPod == anc.podName || (tContName != "" && strings.Contains(tContName, anc.podName))) {
				pivotReasons = append(pivotReasons, fmt.Sprintf("pod %q", redactCloudCorrSnippet(anc.podName, 64)))
				strongEntityMatch = true
			}
			if anc.container != "" && (tContName == anc.container || tContID == anc.container) {
				pivotReasons = append(pivotReasons, fmt.Sprintf("container %q", redactCloudCorrSnippet(anc.container, 64)))
				strongEntityMatch = true
			}
			if anc.nodeName != "" && tHostLow != "" && (anc.nodeName == tHostLow || memSameHostName(anc.nodeName, tHostRaw, reg)) {
				pivotReasons = append(pivotReasons, fmt.Sprintf("node %q", redactCloudCorrSnippet(tHostRaw, 64)))
				strongEntityMatch = true
			} else if anc.hostRaw != "" && !looksLikeK8sClusterLabel(anc.hostRaw) && tHostRaw != "" && memSameHostName(anc.hostRaw, tHostRaw, reg) {
				pivotReasons = append(pivotReasons, fmt.Sprintf("host %q", redactCloudCorrSnippet(tHostRaw, 64)))
				strongEntityMatch = true
			}
			if anc.namespace != "" && tNS != "" && anc.namespace == tNS {
				pivotReasons = append(pivotReasons, fmt.Sprintf("namespace %q", redactCloudCorrSnippet(anc.namespace, 48)))
				strongEntityMatch = true
			}

			cmdMatch := ""
			if len(ancTokList) > 0 {
				haystack := strings.ToLower(strings.Join([]string{
					te.CommandLine,
					te.ProcessName,
					te.ProcessPath,
					te.FilePath,
					te.Extra["command"],
					te.Extra["tty_input"],
					te.Extra["binary_path"],
					te.Extra["target"],
					te.Extra["prog_name"],
					te.Extra["map_path"],
					te.Extra["container_name"],
					te.Extra["image"],
				}, " "))
				for _, tok := range ancTokList {
					if strings.Contains(haystack, tok) {
						cmdMatch = tok
						break
					}
				}
			}
			if cmdMatch != "" {
				// Block command-only match across explicitly different non-cluster hosts.
				if !strongEntityMatch && anc.hostRaw != "" && !looksLikeK8sClusterLabel(anc.hostRaw) && tHostRaw != "" && !memSameHostName(anc.hostRaw, tHostRaw, reg) {
					continue
				}
				pivotReasons = append(pivotReasons, fmt.Sprintf("shared command/binary token %q", redactCloudCorrSnippet(cmdMatch, 48)))
			}

			if len(pivotReasons) == 0 {
				continue
			}

			scopeDisp := firstNonEmptyStr(anc.podName, tPod, tHostRaw, anc.namespace, "unknown-workload")
			gk := fmt.Sprintf("%s|%s|%s", anc.namespace, scopeDisp, anc.action)

			g := groups[gk]
			if g == nil {
				g = newCloudCorrGroup(gk)
				g.title = fmt.Sprintf("Kubernetes %s to Linux/container implant chain (%s)", anc.action, truncateCorr(redactCloudCorrSnippet(scopeDisp, 64), 48))
				teDetail := redactCloudCorrSnippet(firstNonEmptyStr(te.CommandLine, te.Extra["command"], te.Extra["tty_input"], te.FilePath, te.Extra["binary_path"], te.Extra["prog_name"], te.ProcessName, te.Extra["container_name"]), cloudCorrSnippetMax)
				g.desc = fmt.Sprintf(
					"Kubernetes-to-Linux correlation via %s (%s): (1) Kubernetes %s on %s/%s by %q at %s; "+
						"(2) Linux/container telemetry %s (%s) on host %q at %s.",
					strings.Join(pivotReasons, " and "),
					timeNote,
					anc.action,
					redactCloudCorrSnippet(orDashCorr(anc.namespace), 48),
					redactCloudCorrSnippet(orDashCorr(anc.podName), 64),
					redactCloudCorrSnippet(orDashCorr(firstNonEmptyStr(anc.ev.Extra["username"], anc.ev.User)), 80),
					fmtCorrTime(anc.ev.Timestamp),
					te.EventType,
					orDashCorr(teDetail),
					redactCloudCorrSnippet(orDashCorr(tHostRaw), 64),
					fmtCorrTime(te.Timestamp),
				)
				if anc.cmdText != "" {
					g.desc += fmt.Sprintf(" K8s exec command: %q.", redactCloudCorrSnippet(anc.cmdText, cloudCorrSnippetMax))
				}
				groups[gk] = g
				g.add(true, anc.ev, te)
			} else {
				g.add(false, anc.ev, te)
			}
		}
	}

	return finalizeCloudCorrGroups(caseID, corrK8sExecToLinuxImplant, groups)
}

// ---------- Chain 4: cloud_key_persistence_to_exfil_chain ----------

func addActorTokens(dst map[string]bool, rawValues ...string) {
	for _, raw := range rawValues {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" || s == "-" {
			continue
		}
		dst[s] = true
		// Extract short IAM username from ARN arn:aws:iam::123456789012:user/alice or assumed-role/role/session.
		if strings.HasPrefix(s, "arn:") {
			if idx := strings.LastIndex(s, "/"); idx >= 0 && idx+1 < len(s) {
				if short := strings.TrimSpace(s[idx+1:]); short != "" {
					dst[short] = true
				}
			}
		}
		// Extract GCP service account email from projects/.../serviceAccounts/<email>.
		if idx := strings.Index(s, "/serviceaccounts/"); idx >= 0 {
			rest := s[idx+len("/serviceaccounts/"):]
			if slash := strings.Index(rest, "/"); slash >= 0 {
				rest = rest[:slash]
			}
			if rest != "" {
				dst[rest] = true
			}
		}
	}
}

type cloudKeyPersistAnchor struct {
	ev      model.Event
	label   string
	actors  map[string]bool
	ip      string
	account string
}

func parseCloudKeyPersistAnchor(e model.Event) (cloudKeyPersistAnchor, bool) {
	if e.Timestamp.IsZero() {
		return cloudKeyPersistAnchor{}, false
	}
	anc := cloudKeyPersistAnchor{
		ev:     e,
		actors: map[string]bool{},
	}

	switch e.EventType {
	case corrEventAWSCloudTrail:
		if strings.TrimSpace(e.Extra["error_code"]) != "" {
			return cloudKeyPersistAnchor{}, false
		}
		evName := strings.TrimSpace(e.Extra["event_name"])
		switch strings.ToLower(evName) {
		case "createaccesskey", "createloginprofile":
		default:
			return cloudKeyPersistAnchor{}, false
		}
		anc.label = "AWS IAM " + evName
		targetUser := firstNonEmptyStr(e.Extra["target_user"], corrExtractJSONField(e.Extra["request_params"], "userName"))
		addActorTokens(anc.actors, e.Extra["user_arn"], e.User, e.Extra["principal_id"], targetUser)
		anc.ip = corrNonLoopbackIP(e.NetworkSource, e.Extra["remote_ip"])
		anc.account = strings.ToLower(strings.TrimSpace(e.Extra["account_id"]))

	case corrEventGCPAudit:
		if !corrIsGCPAuditSuccess(e) {
			return cloudKeyPersistAnchor{}, false
		}
		method := strings.TrimSpace(e.Extra["method_name"])
		if !corrGCPMethodMatches(method, "CreateServiceAccountKey") {
			return cloudKeyPersistAnchor{}, false
		}
		anc.label = "GCP " + method
		addActorTokens(anc.actors, e.Extra["principal_email"], e.User, e.Extra["resource_name"])
		anc.ip = corrNonLoopbackIP(e.Extra["caller_ip"], e.NetworkSource)
		anc.account = strings.ToLower(strings.TrimSpace(e.Extra["project_id"]))

	case corrEventAzureEntra:
		if corrIsEntraAuditFailed(e) || !corrIsTrue(e.Extra["credential_added"]) {
			return cloudKeyPersistAnchor{}, false
		}
		anc.label = "Entra ID credential added (" + orDashCorr(e.Extra["operation_name"]) + ")"
		addActorTokens(anc.actors, e.Extra["upn"], e.Extra["user_id"], e.User, e.Extra["target_resource"], e.Extra["app_id"], e.Extra["app_display_name"])
		anc.ip = corrNonLoopbackIP(e.Extra["client_ip"], e.NetworkSource)
		anc.account = strings.ToLower(strings.TrimSpace(e.Extra["tenant_id"]))

	default:
		return cloudKeyPersistAnchor{}, false
	}

	if len(anc.actors) == 0 && anc.ip == "" {
		return cloudKeyPersistAnchor{}, false
	}
	return anc, true
}

type cloudExfilTarget struct {
	ev      model.Event
	label   string
	actors  map[string]bool
	ip      string
	account string
}

func parseCloudExfilTarget(e model.Event) (cloudExfilTarget, bool) {
	if e.Timestamp.IsZero() {
		return cloudExfilTarget{}, false
	}
	tgt := cloudExfilTarget{
		ev:     e,
		actors: map[string]bool{},
	}

	switch e.EventType {
	case corrEventAWSCloudTrail:
		if strings.TrimSpace(e.Extra["error_code"]) != "" {
			return cloudExfilTarget{}, false
		}
		evName := strings.TrimSpace(e.Extra["event_name"])
		switch strings.ToLower(evName) {
		case "getsecretvalue", "batchgetsecretvalue":
			tgt.label = "AWS Secrets Manager " + evName
		case "getobject":
			tgt.label = "AWS S3 GetObject"
		case "putbucketpolicy", "putbucketacl", "putpublicaccessblock":
			if !corrIsTrue(e.Extra["public_access"]) {
				return cloudExfilTarget{}, false
			}
			tgt.label = "AWS S3 public exposure (" + evName + ")"
		case "modifysnapshotattribute", "modifyimageattribute":
			if !corrIsTrue(e.Extra["external_account"]) && !corrIsTrue(e.Extra["public_access"]) {
				return cloudExfilTarget{}, false
			}
			tgt.label = "AWS external snapshot/AMI share (" + evName + ")"
		default:
			return cloudExfilTarget{}, false
		}
		addActorTokens(tgt.actors, e.Extra["user_arn"], e.User, e.Extra["principal_id"])
		tgt.ip = corrNonLoopbackIP(e.NetworkSource, e.Extra["remote_ip"])
		tgt.account = strings.ToLower(strings.TrimSpace(e.Extra["account_id"]))

	case corrEventGCPAudit:
		if !corrIsGCPAuditSuccess(e) {
			return cloudExfilTarget{}, false
		}
		method := strings.TrimSpace(e.Extra["method_name"])
		switch {
		case corrGCPMethodMatches(method, "AccessSecretVersion"):
			tgt.label = "GCP Secret Manager AccessSecretVersion"
		case corrGCPMethodMatches(method, "storage.setIamPermissions", "storage.buckets.setIamPolicy", "storage.buckets.update"):
			membersLow := strings.ToLower(e.Extra["iam_members_added"])
			if !corrIsTrue(e.Extra["public_access"]) && !strings.Contains(membersLow, "allusers") && !strings.Contains(membersLow, "allauthenticatedusers") {
				return cloudExfilTarget{}, false
			}
			tgt.label = "GCP GCS public exposure (" + method + ")"
		default:
			return cloudExfilTarget{}, false
		}
		addActorTokens(tgt.actors, e.Extra["principal_email"], e.User)
		tgt.ip = corrNonLoopbackIP(e.Extra["caller_ip"], e.NetworkSource)
		tgt.account = strings.ToLower(strings.TrimSpace(e.Extra["project_id"]))

	case corrEventAzureActivity:
		if corrIsAzureActivityFailed(e) {
			return cloudExfilTarget{}, false
		}
		op := strings.TrimSpace(e.Extra["operation_name"])
		opLow := strings.ToLower(op)
		switch {
		case isAzureKVSecretSuffix(opLow):
			tgt.label = "Azure Key Vault " + op
		case opLow == "microsoft.storage/storageaccounts/listkeys/action",
			opLow == "microsoft.storage/storageaccounts/listaccountsas/action",
			opLow == "microsoft.storage/storageaccounts/listservicesas/action":
			tgt.label = "Azure Storage " + op
		default:
			return cloudExfilTarget{}, false
		}
		addActorTokens(tgt.actors, e.Extra["caller"], e.Extra["upn"], e.Extra["user_id"], e.User)
		tgt.ip = corrNonLoopbackIP(e.Extra["caller_ip"], e.Extra["client_ip"], e.NetworkSource)
		tgt.account = strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["tenant_id"], e.Extra["subscription_id"])))

	case corrEventM365UAL:
		if corrIsM365Failed(e) {
			return cloudExfilTarget{}, false
		}
		op := strings.TrimSpace(e.Extra["operation"])
		switch strings.ToLower(op) {
		case "filedownloaded", "filesyncdownloadedfull":
			tgt.label = "M365 " + op
		default:
			return cloudExfilTarget{}, false
		}
		addActorTokens(tgt.actors, e.Extra["user_id"], e.Extra["upn"], e.User)
		tgt.ip = corrNonLoopbackIP(e.Extra["client_ip"], e.NetworkSource)
		tgt.account = strings.ToLower(strings.TrimSpace(e.Extra["organization_id"]))

	case corrEventGWorkspaceAudit:
		if !strings.EqualFold(strings.TrimSpace(e.Extra["application_name"]), "drive") {
			return cloudExfilTarget{}, false
		}
		evName := strings.TrimSpace(e.Extra["event_name"])
		evLow := strings.ToLower(evName)
		switch evLow {
		case "download":
			tgt.label = "Google Workspace Drive download"
		case "change_document_visibility", "change_user_access", "change_document_access_scope":
			visLow := strings.ToLower(strings.TrimSpace(e.Extra["visibility"]))
			if !strings.Contains(visLow, "public") && !strings.Contains(visLow, "people_with_link") &&
				!strings.Contains(visLow, "external") && !strings.Contains(visLow, "shared_externally") {
				return cloudExfilTarget{}, false
			}
			tgt.label = "Google Workspace Drive external share (" + evName + ")"
		default:
			return cloudExfilTarget{}, false
		}
		addActorTokens(tgt.actors, e.Extra["actor_email"], e.User)
		tgt.ip = corrNonLoopbackIP(e.Extra["caller_ip"], e.NetworkSource)
		tgt.account = strings.ToLower(strings.TrimSpace(e.Extra["customer_id"]))

	default:
		return cloudExfilTarget{}, false
	}

	if len(tgt.actors) == 0 && tgt.ip == "" {
		return cloudExfilTarget{}, false
	}
	return tgt, true
}

func buildCloudKeyPersistToExfilChains(caseID string, events []model.Event) []model.Correlation {
	var anchors []cloudKeyPersistAnchor
	var targets []cloudExfilTarget

	for _, e := range events {
		if anc, ok := parseCloudKeyPersistAnchor(e); ok {
			anchors = append(anchors, anc)
		}
		if tgt, ok := parseCloudExfilTarget(e); ok {
			targets = append(targets, tgt)
		}
	}
	if len(anchors) == 0 || len(targets) == 0 {
		return nil
	}

	sort.SliceStable(anchors, func(i, j int) bool {
		if !anchors[i].ev.Timestamp.Equal(anchors[j].ev.Timestamp) {
			return anchors[i].ev.Timestamp.Before(anchors[j].ev.Timestamp)
		}
		return anchors[i].ev.ID < anchors[j].ev.ID
	})
	sort.SliceStable(targets, func(i, j int) bool {
		if !targets[i].ev.Timestamp.Equal(targets[j].ev.Timestamp) {
			return targets[i].ev.Timestamp.Before(targets[j].ev.Timestamp)
		}
		return targets[i].ev.ID < targets[j].ev.ID
	})

	groups := map[string]*cloudCorrGroup{}
	for _, a := range anchors {
		aActors := sortedCorrKeys(a.actors)
		for _, t := range targets {
			if a.ev.ID == t.ev.ID {
				continue
			}
			okWin, delta := withinAsymmetricWindow(a.ev.Timestamp, t.ev.Timestamp, 0, cloudKeyPersistFollowWindow)
			if !okWin {
				continue
			}

			matchedActor := ""
			for _, act := range aActors {
				if t.actors[act] {
					matchedActor = act
					break
				}
			}
			sameIP := a.ip != "" && t.ip != "" && a.ip == t.ip

			if matchedActor == "" && !sameIP {
				continue
			}

			var pivotParts []string
			pivotKey := ""
			pivotDisplay := ""
			if matchedActor != "" {
				pivotParts = append(pivotParts, fmt.Sprintf("actor/account %q", redactCloudCorrSnippet(matchedActor, 80)))
				pivotKey = "actor:" + matchedActor
				pivotDisplay = matchedActor
			}
			if sameIP {
				pivotParts = append(pivotParts, fmt.Sprintf("source IP %s", redactCloudCorrSnippet(a.ip, 64)))
				if pivotKey == "" {
					pivotKey = "ip:" + a.ip
					pivotDisplay = a.ip
				}
			}

			g := groups[pivotKey]
			if g == nil {
				g = newCloudCorrGroup(pivotKey)
				g.title = fmt.Sprintf("Cloud credential persistence to secret/data access chain (%s)", truncateCorr(redactCloudCorrSnippet(pivotDisplay, 64), 48))
				g.desc = fmt.Sprintf(
					"Cloud persistence-to-exfiltration correlation via %s: (1) %s at %s; "+
						"(2) %s at %s (delta %s). "+
						"Newly minted cloud access keys, service account keys, or application credentials followed by secret retrieval or external data exposure indicate active cloud data exfiltration.",
					strings.Join(pivotParts, " and "),
					redactCloudCorrSnippet(a.label, 80),
					fmtCorrTime(a.ev.Timestamp),
					redactCloudCorrSnippet(t.label, 80),
					fmtCorrTime(t.ev.Timestamp),
					formatSignedDelta(delta),
				)
				groups[pivotKey] = g
				g.add(true, a.ev, t.ev)
			} else {
				g.add(false, a.ev, t.ev)
			}
		}
	}

	return finalizeCloudCorrGroups(caseID, corrCloudKeyPersistToExfil, groups)
}
