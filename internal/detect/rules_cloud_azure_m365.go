package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// Cloud Forensics Wave 2 (M365, Entra ID & Azure) local event type constants
// matching the shared parser/ingestion contract byte-for-byte so
// internal/detect compiles and tests independently of parser packages.
const (
	eventM365UALEntry       = "m365_ual_entry"
	eventAzureEntraEntry    = "azure_entra_event"
	eventAzureActivityEntry = "azure_activity_event"
)

func cloudAzureM365Rules() []Rule {
	return []Rule{
		m365BECHiddenInboxRule{},
		m365MailboxDelegationAbuse{},
		m365MaliciousOAuthAppConsent{},
		m365SharePointOneDriveMassExfil{},
		entraPasswordSprayOrMFAFatigue{},
		entraPrivilegedRoleAssignment{},
		azureVMRunCommandOrExtension{},
		azureDiagnosticLoggingTampering{},
		azureKeyVaultOrStorageExfil{},
	}
}

// Azure/M365 connection string, SAS signature, and credential redaction applied
// alongside cmdsem.Redact and redactCloudPreview so tokens, keys, and secrets
// never leak into finding text.
var azureConnSecretRe = regexp.MustCompile(`(?i)\b(AccountKey|SharedAccessKey|SharedAccessSignature|client_secret|sig)\s*=\s*([^;&\s"']+)`)

func redactCloudAzurePreview(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = azureConnSecretRe.ReplaceAllString(s, `${1}=<redacted>`)
	s = cloudJSONSecretRe.ReplaceAllString(s, `${1}<redacted>${3}`)
	s = cloudKVSecretRe.ReplaceAllString(s, `${1}=<redacted>`)
	return cmdsem.Redact(s)
}

func isM365OperationFailed(e model.Event) bool {
	low := strings.ToLower(strings.TrimSpace(e.Extra["result_status"]))
	switch low {
	case "failed", "fail", "false", "partiallyfailed", "denied", "accessdenied", "unauthorized", "error":
		return true
	}
	return strings.Contains(low, "failed") || strings.Contains(low, "denied")
}

func isEntraAuditFailed(e model.Event) bool {
	low := strings.ToLower(strings.TrimSpace(e.Extra["result"]))
	switch low {
	case "failure", "failed", "denied", "error", "timeout", "false":
		return true
	}
	return strings.Contains(low, "fail") || strings.Contains(low, "denied")
}

func isAzureActivityFailed(e model.Event) bool {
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

func m365Org(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["organization_id"], e.Host))
}

func m365User(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["user_id"], e.User))
}

func m365ClientIP(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["client_ip"], e.NetworkSource))
}

func m365Meta(e model.Event) string {
	var parts []string
	if org := m365Org(e); org != "" {
		parts = append(parts, "org="+clipText(redactCloudAzurePreview(org), 48))
	}
	if wl := strings.TrimSpace(e.Extra["workload"]); wl != "" {
		parts = append(parts, "workload="+clipText(redactCloudAzurePreview(wl), 32))
	}
	if user := m365User(e); user != "" {
		parts = append(parts, "user="+clipText(redactCloudAzurePreview(user), 96))
	}
	if ip := m365ClientIP(e); ip != "" {
		parts = append(parts, "ip="+clipText(redactCloudAzurePreview(ip), 64))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func entraTenant(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["tenant_id"], e.Host))
}

func entraUPN(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["upn"], e.Extra["user_id"], e.User))
}

func entraClientIP(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["client_ip"], e.NetworkSource))
}

func entraMeta(e model.Event) string {
	var parts []string
	if tenant := entraTenant(e); tenant != "" {
		parts = append(parts, "tenant="+clipText(redactCloudAzurePreview(tenant), 48))
	}
	if upn := entraUPN(e); upn != "" {
		parts = append(parts, "upn="+clipText(redactCloudAzurePreview(upn), 96))
	}
	if ip := entraClientIP(e); ip != "" {
		parts = append(parts, "ip="+clipText(redactCloudAzurePreview(ip), 64))
	}
	if country := strings.TrimSpace(e.Extra["location_country"]); country != "" {
		parts = append(parts, "country="+clipText(redactCloudAzurePreview(country), 32))
	}
	if app := strings.TrimSpace(firstNonEmptyStr(e.Extra["app_display_name"], e.Extra["app_id"])); app != "" {
		parts = append(parts, "app="+clipText(redactCloudAzurePreview(app), 64))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func azureSub(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["subscription_id"], e.Host))
}

func azureCaller(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["caller"], e.User))
}

func azureCallerIP(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["caller_ip"], e.NetworkSource))
}

func azureActivityMeta(e model.Event) string {
	var parts []string
	if sub := azureSub(e); sub != "" {
		parts = append(parts, "subscription="+clipText(redactCloudAzurePreview(sub), 48))
	}
	if rg := strings.TrimSpace(e.Extra["resource_group"]); rg != "" {
		parts = append(parts, "rg="+clipText(redactCloudAzurePreview(rg), 48))
	}
	if caller := azureCaller(e); caller != "" {
		parts = append(parts, "caller="+clipText(redactCloudAzurePreview(caller), 96))
	}
	if ip := azureCallerIP(e); ip != "" {
		parts = append(parts, "ip="+clipText(redactCloudAzurePreview(ip), 64))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// ---------- 1. M365 BEC Hidden Inbox Rule ----------

type m365BECHiddenInboxRule struct{}

func (m365BECHiddenInboxRule) ID() string { return "m365-bec-hidden-inbox-rule" }

func (m365BECHiddenInboxRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventM365UALEntry}}
}

var (
	m365DisabledJSONParamRe = regexp.MustCompile(`(?i)\{\s*"Name"\s*:\s*"[^"]+"\s*,\s*"Value"\s*:\s*"?(?:false|0|null|none|)"?\s*\}`)
	m365EmailDomainRe       = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@([a-z0-9.\-]+\.[a-z]{2,})`)
	m365HiddenFolderRe      = regexp.MustCompile(`(?i)\b(rss\s+feeds|rss\s+subscriptions|conversation\s+history|junk\s+e-?mail|deleted\s+items|archive)\b`)
	m365MoveActionHintRe    = regexp.MustCompile(`(?i)\b(movetofolder|move\s+to\s+folder|moves?\b[^.;\n]{0,40}\bto)\b`)
)

func hasEnabledInboxAction(text, actionName string) bool {
	cleaned := m365DisabledJSONParamRe.ReplaceAllString(text, " ")
	re := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(actionName) + `\b(?:\s*([:=])\s*(?:"([^"]*)"|'([^']*)'|(\[\])|([^\s,;}\]]*)))?`)
	matches := re.FindAllStringSubmatch(cleaned, -1)
	for _, m := range matches {
		op := m[1]
		if op == "" {
			return true
		}
		val := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(m[2], m[3], m[4], m[5])))
		switch val {
		case "", "false", "0", "no", "none", "null", "[]":
			continue
		default:
			return true
		}
	}
	return false
}

func emailDomain(addr string) string {
	idx := strings.LastIndex(addr, "@")
	if idx < 0 || idx+1 >= len(addr) {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(addr[idx+1:]))
}

func detectExternalForwardDomains(userID, text string) []string {
	userDom := emailDomain(userID)
	if userDom == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, m := range m365EmailDomainRe.FindAllStringSubmatch(text, -1) {
		if len(m) < 2 {
			continue
		}
		dom := strings.ToLower(strings.TrimSpace(m[1]))
		if dom != "" && dom != userDom {
			seen[dom] = true
		}
	}
	return sortedKeys(seen)
}

func (r m365BECHiddenInboxRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventM365UALEntry) {
		if isM365OperationFailed(e) {
			continue
		}
		op := strings.TrimSpace(e.Extra["operation"])
		switch strings.ToLower(op) {
		case "new-inboxrule", "set-inboxrule", "enable-inboxrule", "updateinboxrules":
		default:
			continue
		}

		actions := strings.TrimSpace(e.Extra["inbox_rule_actions"])
		summary := strings.TrimSpace(e.Extra["audit_summary"])
		combined := strings.TrimSpace(actions + " " + summary)
		if combined == "" {
			continue
		}

		var indicators []string
		if hasEnabledInboxAction(combined, "DeleteMessage") {
			indicators = append(indicators, "DeleteMessage")
		}
		if hasEnabledInboxAction(combined, "SoftDeleteMessage") {
			indicators = append(indicators, "SoftDeleteMessage")
		}

		hasForward := false
		for _, act := range []string{"ForwardTo", "RedirectTo", "ForwardAsAttachmentTo"} {
			if hasEnabledInboxAction(combined, act) {
				indicators = append(indicators, act)
				hasForward = true
			}
		}

		if hasEnabledInboxAction(combined, "MoveToFolder") || m365MoveActionHintRe.MatchString(combined) {
			if m := m365HiddenFolderRe.FindStringSubmatch(combined); len(m) >= 2 {
				indicators = append(indicators, fmt.Sprintf("MoveToFolder(%s)", strings.TrimSpace(m[1])))
			}
		}

		if len(indicators) == 0 {
			continue
		}

		if hasEnabledInboxAction(combined, "MarkAsRead") {
			indicators = append(indicators, "MarkAsRead")
		}
		extDomains := []string(nil)
		if hasForward {
			extDomains = detectExternalForwardDomains(m365User(e), combined)
		}

		ruleName := strings.TrimSpace(e.Extra["inbox_rule_name"])
		ruleNote := ""
		if ruleName != "" {
			ruleNote = fmt.Sprintf(" rule %q", clipText(redactCloudAzurePreview(ruleName), 80))
		}
		extNote := ""
		if len(extDomains) > 0 {
			extNote = fmt.Sprintf(" External forwarding domain(s): %s.", clipText(redactCloudAzurePreview(strings.Join(extDomains, ", ")), 120))
		}
		detailPreview := firstNonEmptyStr(actions, summary)
		detailNote := ""
		if detailPreview != "" {
			detailNote = fmt.Sprintf(" Rule actions/summary: %q.", clipText(redactCloudAzurePreview(detailPreview), 240))
		}

		userDisplay := clipText(redactCloudAzurePreview(orUnknown(m365User(e))), 96)
		title := fmt.Sprintf("M365 BEC hidden/forwarding inbox rule (%s) for %s", op, clipText(userDisplay, 64))
		desc := fmt.Sprintf(
			"Microsoft 365%s recorded %s%s for user %q%s with high-risk BEC rule behavior [%s].%s%s "+
				"Malicious inbox rules that delete, externally forward/redirect, or conceal mail in low-visibility folders (such as RSS Feeds, Deleted Items, Junk Email, Conversation History, or Archive) are a primary Business Email Compromise persistence and collection indicator.",
			formatEventSpan(e, e),
			op,
			ruleNote,
			userDisplay,
			m365Meta(e),
			strings.Join(indicators, ", "),
			extNote,
			detailNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1114.003"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. M365 Mailbox Delegation Abuse ----------

type m365MailboxDelegationAbuse struct{}

func (m365MailboxDelegationAbuse) ID() string { return "m365-mailbox-delegation-abuse" }

func (m365MailboxDelegationAbuse) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventM365UALEntry}}
}

func (r m365MailboxDelegationAbuse) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventM365UALEntry) {
		if isM365OperationFailed(e) {
			continue
		}
		op := strings.TrimSpace(e.Extra["operation"])
		opLower := strings.ToLower(op)
		rightsRaw := strings.TrimSpace(e.Extra["access_rights"])
		summaryRaw := strings.TrimSpace(e.Extra["audit_summary"])
		rightsCombined := strings.ToLower(rightsRaw + " " + summaryRaw)

		grantKind := ""
		switch opLower {
		case "add-mailboxpermission":
			if strings.Contains(rightsCombined, "fullaccess") || strings.Contains(rightsCombined, "full access") {
				grantKind = "FullAccess"
			}
		case "add-recipientpermission":
			if strings.Contains(rightsCombined, "sendas") || strings.Contains(rightsCombined, "send as") {
				grantKind = "SendAs"
			}
		case "set-mailbox":
			if strings.Contains(rightsCombined, "grantsendonbehalfto") {
				grantKind = "GrantSendOnBehalfTo"
			}
		default:
			continue
		}
		if grantKind == "" {
			continue
		}

		mailbox := clipText(redactCloudAzurePreview(orUnknown(firstNonEmptyStr(e.Extra["object_id"], m365User(e)))), 96)
		delegate := clipText(redactCloudAzurePreview(orUnknown(e.Extra["delegate_user"])), 96)
		summaryNote := ""
		if summaryRaw != "" {
			summaryNote = fmt.Sprintf(" Audit summary: %q.", clipText(redactCloudAzurePreview(summaryRaw), 220))
		}

		title := fmt.Sprintf("M365 mailbox delegation abuse: %s granted %s to %s", op, grantKind, clipText(delegate, 48))
		desc := fmt.Sprintf(
			"Microsoft 365%s recorded successful %s granting %s permission on mailbox %q to delegate %q%s.%s "+
				"Granting FullAccess, SendAs, or GrantSendOnBehalfTo permissions allows an adversary to maintain covert mailbox access or impersonate executive accounts.",
			formatEventSpan(e, e),
			op,
			grantKind,
			mailbox,
			delegate,
			m365Meta(e),
			summaryNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1098.002"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 3. M365 / Entra ID Malicious OAuth App Consent ----------

type m365MaliciousOAuthAppConsent struct{}

func (m365MaliciousOAuthAppConsent) ID() string { return "m365-malicious-oauth-app-consent" }

func (m365MaliciousOAuthAppConsent) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventM365UALEntry, eventAzureEntraEntry}}
}

var m365HighRiskOAuthScopeMap = map[string]string{
	"mail.read":                          "Mail.Read",
	"mail.readwrite":                     "Mail.ReadWrite",
	"mail.send":                          "Mail.Send",
	"mailboxsettings.readwrite":          "MailboxSettings.ReadWrite",
	"files.read.all":                     "Files.Read.All",
	"files.readwrite.all":                "Files.ReadWrite.All",
	"sites.read.all":                     "Sites.Read.All",
	"sites.readwrite.all":                "Sites.ReadWrite.All",
	"rolemanagement.readwrite.directory": "RoleManagement.ReadWrite.Directory",
	"directory.readwrite.all":            "Directory.ReadWrite.All",
	"application.readwrite.all":          "Application.ReadWrite.All",
	"approleassignment.readwrite.all":    "AppRoleAssignment.ReadWrite.All",
	"full_access_as_app":                 "full_access_as_app",
}

func isOAuthConsentOperation(op string) bool {
	norm := strings.ToLower(strings.TrimSpace(op))
	norm = strings.ReplaceAll(norm, "-", " ")
	norm = strings.Join(strings.Fields(norm), " ")
	switch norm {
	case "consent to application",
		"add delegated permission grant",
		"add app role assignment to service principal",
		"add oauth2permissiongrant":
		return true
	default:
		return false
	}
}

func extractHighRiskOAuthScopes(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	tokens := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ' ', '\t', '\r', '\n', ',', ';', '"', '\'', '[', ']', '{', '}', '(', ')', '|', '=':
			return true
		}
		return false
	})
	matched := map[string]bool{}
	for _, tok := range tokens {
		tok = strings.Trim(tok, ".:")
		if tok == "" {
			continue
		}
		low := strings.ToLower(tok)
		if canonical, ok := m365HighRiskOAuthScopeMap[low]; ok {
			matched[canonical] = true
			continue
		}
		// Handle full resource URI scopes such as https://outlook.office365.com/full_access_as_app.
		if idx := strings.LastIndex(low, "/"); idx >= 0 && idx+1 < len(low) {
			if canonical, ok := m365HighRiskOAuthScopeMap[low[idx+1:]]; ok {
				matched[canonical] = true
			}
		}
	}
	return sortedKeys(matched)
}

func (r m365MaliciousOAuthAppConsent) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding

	evaluateOne := func(e model.Event, sourceLabel, op, permsRaw, appDisplay, meta string) {
		if !isOAuthConsentOperation(op) {
			return
		}
		risky := extractHighRiskOAuthScopes(permsRaw)
		if len(risky) == 0 {
			return
		}

		appName := clipText(redactCloudAzurePreview(orUnknown(appDisplay)), 80)
		permNote := ""
		if permsRaw != "" {
			permNote = fmt.Sprintf(" Granted permissions: %q.", clipText(redactCloudAzurePreview(permsRaw), 220))
		}
		title := fmt.Sprintf("High-risk OAuth app consent (%s) for app %s", op, clipText(appName, 48))
		desc := fmt.Sprintf(
			"%s%s recorded %s granting high-risk OAuth scope(s) [%s] to application %q%s.%s "+
				"Illicit OAuth consent grants persistent, MFA-independent API access to mail, files, or directory administration.",
			sourceLabel,
			formatEventSpan(e, e),
			op,
			strings.Join(risky, ", "),
			appName,
			meta,
			permNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1528", "T1550.001"}, []model.Event{e},
		))
	}

	for _, e := range byType(events, eventM365UALEntry) {
		if isM365OperationFailed(e) {
			continue
		}
		op := strings.TrimSpace(e.Extra["operation"])
		permsRaw := strings.TrimSpace(firstNonEmptyStr(e.Extra["oauth_permissions"], e.Extra["audit_summary"]))
		appDisplay := firstNonEmptyStr(e.Extra["oauth_app_id"], e.Extra["object_id"])
		evaluateOne(e, "Microsoft 365 UAL", op, permsRaw, appDisplay, m365Meta(e))
	}

	for _, e := range byType(events, eventAzureEntraEntry) {
		if isEntraAuditFailed(e) {
			continue
		}
		op := strings.TrimSpace(e.Extra["operation_name"])
		permsRaw := strings.TrimSpace(e.Extra["oauth_permissions"])
		appDisplay := firstNonEmptyStr(e.Extra["app_display_name"], e.Extra["app_id"], e.Extra["target_resource"])
		evaluateOne(e, "Entra ID AuditLogs", op, permsRaw, appDisplay, entraMeta(e))
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 4. M365 SharePoint / OneDrive Mass Exfiltration ----------

type m365SharePointOneDriveMassExfil struct{}

func (m365SharePointOneDriveMassExfil) ID() string { return "m365-sharepoint-onedrive-mass-exfil" }

func (m365SharePointOneDriveMassExfil) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventM365UALEntry}}
}

const (
	m365ExfilWindow           = 10 * time.Minute
	m365ExfilMinDistinctFiles = 25
	m365ExfilMinEventCount    = 30
)

func m365DownloadFileKey(e model.Event) string {
	return strings.ToLower(strings.TrimSpace(firstNonEmptyStr(
		e.Extra["object_id"],
		e.Extra["source_file_name"],
		e.FilePath,
	)))
}

func countDistinctNonEmpty(evs []model.Event, keyFn func(model.Event) string) int {
	seen := map[string]bool{}
	for _, ev := range evs {
		if k := keyFn(ev); k != "" {
			seen[k] = true
		}
	}
	return len(seen)
}

func findM365DownloadBursts(evs []model.Event, window time.Duration, minDistinctFiles, minEvents int) [][]model.Event {
	if len(evs) < minDistinctFiles && len(evs) < minEvents {
		return nil
	}
	sortCloudEventsByTimeID(evs)

	var bursts [][]model.Event
	for i := 0; i < len(evs); {
		j := i
		for j < len(evs) && evs[j].Timestamp.Sub(evs[i].Timestamp) <= window {
			j++
		}
		dist := countDistinctNonEmpty(evs[i:j], m365DownloadFileKey)
		if dist < minDistinctFiles && (j-i) < minEvents {
			i++
			continue
		}

		bestI, bestJ, bestDist := i, j, dist
		for cand := i + 1; cand < j; cand++ {
			end := bestJ
			if end < cand {
				end = cand
			}
			for end < len(evs) && evs[end].Timestamp.Sub(evs[cand].Timestamp) <= window {
				end++
			}
			candDist := countDistinctNonEmpty(evs[cand:end], m365DownloadFileKey)
			if (end-cand) > (bestJ-bestI) || ((end-cand) == (bestJ-bestI) && candDist > bestDist) {
				bestI, bestJ, bestDist = cand, end, candDist
			}
		}

		bursts = append(bursts, evs[bestI:bestJ])
		i = bestJ
	}
	return bursts
}

func (r m365SharePointOneDriveMassExfil) Evaluate(events []model.Event) []model.Finding {
	type dlGroupKey struct {
		caseID  string
		orgKey  string
		userKey string
	}
	type dlGroup struct {
		orgDisplay  string
		userDisplay string
		events      []model.Event
	}

	groups := map[dlGroupKey]*dlGroup{}
	for _, e := range byType(events, eventM365UALEntry) {
		if e.Timestamp.IsZero() || isM365OperationFailed(e) {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(e.Extra["operation"])) {
		case "filedownloaded", "filesyncdownloadedfull":
		default:
			continue
		}
		user := firstNonEmptyStr(m365User(e), m365ClientIP(e))
		if user == "" {
			continue
		}
		org := m365Org(e)
		orgKey := strings.ToLower(org)
		if orgKey == "" {
			orgKey = "\x00" + e.CollectionID
		}
		k := dlGroupKey{
			caseID:  e.CaseID,
			orgKey:  orgKey,
			userKey: strings.ToLower(user),
		}
		g := groups[k]
		if g == nil {
			g = &dlGroup{orgDisplay: org, userDisplay: user}
			groups[k] = g
		}
		g.events = append(g.events, e)
	}

	keys := make([]dlGroupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.orgKey != b.orgKey {
			return a.orgKey < b.orgKey
		}
		return a.userKey < b.userKey
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		for _, burst := range findM365DownloadBursts(g.events, m365ExfilWindow, m365ExfilMinDistinctFiles, m365ExfilMinEventCount) {
			first, last := burst[0], burst[len(burst)-1]
			distinctFiles := countDistinctNonEmpty(burst, m365DownloadFileKey)
			sampleSet := map[string]bool{}
			for _, ev := range burst {
				name := strings.TrimSpace(firstNonEmptyStr(ev.Extra["source_file_name"], ev.Extra["object_id"], ev.FilePath))
				if name != "" {
					sampleSet[clipText(redactCloudAzurePreview(name), 80)] = true
				}
			}
			samples := sortedKeys(sampleSet)
			if len(samples) > 8 {
				samples = append(samples[:8], fmt.Sprintf("(+%d more)", len(samples)-8))
			}
			sampleNote := ""
			if len(samples) > 0 {
				sampleNote = " Sample file(s): " + strings.Join(samples, ", ") + "."
			}

			orgDisplay := clipText(redactCloudAzurePreview(orUnknown(g.orgDisplay)), 48)
			userDisplay := clipText(redactCloudAzurePreview(g.userDisplay), 96)
			title := fmt.Sprintf("M365 SharePoint/OneDrive mass file exfiltration: %d files (%d events) by %s", distinctFiles, len(burst), clipText(userDisplay, 48))
			desc := fmt.Sprintf(
				"Microsoft 365 organization %q recorded %d SharePoint/OneDrive download event(s) covering %d distinct file(s) by %q%s (within a 10-minute window).%s "+
					"Rapid bulk FileDownloaded/FileSyncDownloadedFull activity indicates potential cloud repository exfiltration.",
				orgDisplay,
				len(burst),
				distinctFiles,
				userDisplay,
				formatEventSpan(first, last),
				sampleNote,
			)

			out = append(out, newFinding(
				k.caseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1213.002"}, capEvents(burst),
			))
		}
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 5. Entra ID Password Spray or MFA Fatigue ----------

type entraPasswordSprayOrMFAFatigue struct{}

func (entraPasswordSprayOrMFAFatigue) ID() string { return "entra-password-spray-or-mfa-fatigue" }

func (entraPasswordSprayOrMFAFatigue) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAzureEntraEntry}}
}

const (
	entraAuthBurstWindow        = 15 * time.Minute
	entraPasswordSprayMinUPNs   = 5
	entraMFAFatigueMinInterrupt = 5
)

func isEntraSignInCategory(cat string) bool {
	switch strings.ToLower(strings.TrimSpace(cat)) {
	case "signinlogs", "noninteractiveusersigninlogs":
		return true
	default:
		return false
	}
}

func isEntraSignInFailure(e model.Event) bool {
	code := strings.TrimSpace(e.Extra["error_code"])
	if code != "" {
		return code != "0"
	}
	return isEntraAuditFailed(e)
}

func isEntraMFAInterrupt(e model.Event) bool {
	code := strings.TrimSpace(e.Extra["error_code"])
	if code == "0" {
		return false
	}
	switch code {
	case "50074", "500121", "50076":
		return true
	}
	reason := strings.ToLower(strings.TrimSpace(e.Extra["failure_reason"]))
	if reason == "" {
		return false
	}
	return strings.Contains(reason, "mfa") ||
		strings.Contains(reason, "strong authentication") ||
		strings.Contains(reason, "multi-factor") ||
		strings.Contains(reason, "multifactor")
}

func findDistinctKeyBursts(evs []model.Event, window time.Duration, minDistinct int, keyFn func(model.Event) string) [][]model.Event {
	if len(evs) < minDistinct {
		return nil
	}
	sortCloudEventsByTimeID(evs)

	var bursts [][]model.Event
	for i := 0; i < len(evs); {
		j := i
		for j < len(evs) && evs[j].Timestamp.Sub(evs[i].Timestamp) <= window {
			j++
		}
		dist := countDistinctNonEmpty(evs[i:j], keyFn)
		if dist < minDistinct {
			i++
			continue
		}

		bestI, bestJ, bestDist := i, j, dist
		for cand := i + 1; cand < j; cand++ {
			end := bestJ
			if end < cand {
				end = cand
			}
			for end < len(evs) && evs[end].Timestamp.Sub(evs[cand].Timestamp) <= window {
				end++
			}
			candDist := countDistinctNonEmpty(evs[cand:end], keyFn)
			if candDist > bestDist || (candDist == bestDist && (end-cand) > (bestJ-bestI)) {
				bestI, bestJ, bestDist = cand, end, candDist
			}
		}

		bursts = append(bursts, evs[bestI:bestJ])
		i = bestJ
	}
	return bursts
}

func (r entraPasswordSprayOrMFAFatigue) Evaluate(events []model.Event) []model.Finding {
	type ipGroupKey struct {
		caseID    string
		tenantKey string
		ipKey     string
	}
	type ipGroup struct {
		tenantDisplay string
		ipDisplay     string
		events        []model.Event
	}
	type upnGroupKey struct {
		caseID    string
		tenantKey string
		upnKey    string
	}
	type upnGroup struct {
		tenantDisplay string
		upnDisplay    string
		events        []model.Event
	}

	sprayGroups := map[ipGroupKey]*ipGroup{}
	mfaGroups := map[upnGroupKey]*upnGroup{}

	for _, e := range byType(events, eventAzureEntraEntry) {
		if e.Timestamp.IsZero() || !isEntraSignInCategory(e.Extra["category"]) {
			continue
		}
		tenant := entraTenant(e)
		tenantKey := strings.ToLower(tenant)
		if tenantKey == "" {
			tenantKey = "\x00" + e.CollectionID
		}
		upn := entraUPN(e)
		ip := entraClientIP(e)

		if isEntraSignInFailure(e) && ip != "" && upn != "" {
			k := ipGroupKey{caseID: e.CaseID, tenantKey: tenantKey, ipKey: strings.ToLower(ip)}
			g := sprayGroups[k]
			if g == nil {
				g = &ipGroup{tenantDisplay: tenant, ipDisplay: ip}
				sprayGroups[k] = g
			}
			g.events = append(g.events, e)
		}

		if isEntraMFAInterrupt(e) && upn != "" {
			k := upnGroupKey{caseID: e.CaseID, tenantKey: tenantKey, upnKey: strings.ToLower(upn)}
			g := mfaGroups[k]
			if g == nil {
				g = &upnGroup{tenantDisplay: tenant, upnDisplay: upn}
				mfaGroups[k] = g
			}
			g.events = append(g.events, e)
		}
	}

	var out []model.Finding

	// Pattern (a): Password Spray (>= 5 distinct UPNs failing from one IP within 15m).
	sprayKeys := make([]ipGroupKey, 0, len(sprayGroups))
	for k := range sprayGroups {
		sprayKeys = append(sprayKeys, k)
	}
	sort.Slice(sprayKeys, func(i, j int) bool {
		a, b := sprayKeys[i], sprayKeys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.tenantKey != b.tenantKey {
			return a.tenantKey < b.tenantKey
		}
		return a.ipKey < b.ipKey
	})

	upnKeyFn := func(e model.Event) string { return strings.ToLower(entraUPN(e)) }
	for _, k := range sprayKeys {
		g := sprayGroups[k]
		for _, burst := range findDistinctKeyBursts(g.events, entraAuthBurstWindow, entraPasswordSprayMinUPNs, upnKeyFn) {
			first, last := burst[0], burst[len(burst)-1]
			upnSet := map[string]bool{}
			codeSet := map[string]bool{}
			for _, ev := range burst {
				if u := entraUPN(ev); u != "" {
					upnSet[clipText(redactCloudAzurePreview(u), 80)] = true
				}
				if c := strings.TrimSpace(ev.Extra["error_code"]); c != "" {
					codeSet[clipText(redactCloudAzurePreview(c), 24)] = true
				}
			}
			upns := sortedKeys(upnSet)
			distinctCount := len(upns)
			if len(upns) > 8 {
				upns = append(upns[:8], fmt.Sprintf("(+%d more)", len(upns)-8))
			}
			codeNote := ""
			if codes := sortedKeys(codeSet); len(codes) > 0 {
				codeNote = fmt.Sprintf(" Error code(s): %s.", strings.Join(codes, ", "))
			}

			tenantDisplay := clipText(redactCloudAzurePreview(orUnknown(g.tenantDisplay)), 48)
			ipDisplay := clipText(redactCloudAzurePreview(g.ipDisplay), 64)
			title := fmt.Sprintf("Entra ID password spray from %s targeting %d accounts", ipDisplay, distinctCount)
			desc := fmt.Sprintf(
				"Entra ID tenant %q recorded %d failed sign-in attempt(s) from client IP %s across %d distinct account(s)%s (within a 15-minute window).%s Targeted accounts: %s. "+
					"Broad sign-in failures from a single source IP across multiple accounts indicate a password spraying attack.",
				tenantDisplay,
				len(burst),
				ipDisplay,
				distinctCount,
				formatEventSpan(first, last),
				codeNote,
				strings.Join(upns, ", "),
			)

			out = append(out, newFinding(
				k.caseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1110.003"}, capEvents(burst),
			))
		}
	}

	// Pattern (b): MFA Fatigue / Bombing (>= 5 MFA denials/interrupts for one UPN within 15m).
	mfaKeys := make([]upnGroupKey, 0, len(mfaGroups))
	for k := range mfaGroups {
		mfaKeys = append(mfaKeys, k)
	}
	sort.Slice(mfaKeys, func(i, j int) bool {
		a, b := mfaKeys[i], mfaKeys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.tenantKey != b.tenantKey {
			return a.tenantKey < b.tenantKey
		}
		return a.upnKey < b.upnKey
	})

	for _, k := range mfaKeys {
		g := mfaGroups[k]
		for _, burst := range findCloudEventBursts(g.events, entraAuthBurstWindow, entraMFAFatigueMinInterrupt) {
			first, last := burst[0], burst[len(burst)-1]
			ipSet := map[string]bool{}
			codeSet := map[string]bool{}
			for _, ev := range burst {
				if ip := entraClientIP(ev); ip != "" {
					ipSet[clipText(redactCloudAzurePreview(ip), 64)] = true
				}
				if c := strings.TrimSpace(ev.Extra["error_code"]); c != "" {
					codeSet[clipText(redactCloudAzurePreview(c), 24)] = true
				}
			}
			ipNote := ""
			if ips := sortedKeys(ipSet); len(ips) > 0 {
				if len(ips) > 6 {
					ips = append(ips[:6], fmt.Sprintf("(+%d more)", len(ips)-6))
				}
				ipNote = " Source IP(s): " + strings.Join(ips, ", ") + "."
			}
			codeNote := ""
			if codes := sortedKeys(codeSet); len(codes) > 0 {
				codeNote = " Error code(s): " + strings.Join(codes, ", ") + "."
			}

			tenantDisplay := clipText(redactCloudAzurePreview(orUnknown(g.tenantDisplay)), 48)
			upnDisplay := clipText(redactCloudAzurePreview(g.upnDisplay), 96)
			title := fmt.Sprintf("Entra ID MFA fatigue/bombing against %s (%d prompts)", clipText(upnDisplay, 48), len(burst))
			desc := fmt.Sprintf(
				"Entra ID tenant %q recorded %d MFA denial/interrupt sign-in event(s) targeting account %q%s (within a 15-minute window).%s%s "+
					"Repeated MFA challenges in a short window indicate an adversary attempting MFA fatigue bombing with compromised primary credentials.",
				tenantDisplay,
				len(burst),
				upnDisplay,
				formatEventSpan(first, last),
				codeNote,
				ipNote,
			)

			out = append(out, newFinding(
				k.caseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1621"}, capEvents(burst),
			))
		}
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 6. Entra ID Privileged Role Assignment or App Credential Addition ----------

type entraPrivilegedRoleAssignment struct{}

func (entraPrivilegedRoleAssignment) ID() string { return "entra-privileged-role-assignment" }

func (entraPrivilegedRoleAssignment) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAzureEntraEntry}}
}

var entraPrivilegedRoleSet = map[string]string{
	"global administrator":                    "Global Administrator",
	"privileged role administrator":           "Privileged Role Administrator",
	"application administrator":               "Application Administrator",
	"cloud application administrator":         "Cloud Application Administrator",
	"authentication administrator":            "Authentication Administrator",
	"privileged authentication administrator": "Privileged Authentication Administrator",
	"exchange administrator":                  "Exchange Administrator",
	"security administrator":                  "Security Administrator",
	"hybrid identity administrator":           "Hybrid Identity Administrator",
	"user administrator":                      "User Administrator",
}

func isEntraRoleAssignmentOp(op string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "add member to role", "add eligible member to role", "add scoped member to role":
		return true
	default:
		return false
	}
}

func (r entraPrivilegedRoleAssignment) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventAzureEntraEntry) {
		if !strings.EqualFold(strings.TrimSpace(e.Extra["category"]), "AuditLogs") {
			continue
		}
		if isEntraAuditFailed(e) {
			continue
		}

		op := strings.TrimSpace(e.Extra["operation_name"])
		roleRaw := strings.TrimSpace(e.Extra["role_name"])
		canonicalRole, isPrivRole := entraPrivilegedRoleSet[strings.ToLower(roleRaw)]
		credAdded := strings.EqualFold(strings.TrimSpace(e.Extra["credential_added"]), "true")

		if isEntraRoleAssignmentOp(op) && isPrivRole {
			target := clipText(redactCloudAzurePreview(orUnknown(firstNonEmptyStr(e.Extra["target_resource"], e.Extra["app_display_name"]))), 96)
			title := fmt.Sprintf("Entra ID privileged role assignment: %s (%s)", canonicalRole, clipText(target, 48))
			desc := fmt.Sprintf(
				"Entra ID AuditLogs%s recorded %s assigning privileged directory role %q to target %q%s. "+
					"Assigning high-privilege Entra ID directory roles enables tenant-wide administrative takeover and persistence.",
				formatEventSpan(e, e),
				op,
				canonicalRole,
				target,
				entraMeta(e),
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityCritical, model.ConfidenceHigh, desc,
				[]string{"T1098.003"}, []model.Event{e},
			))
			continue
		}

		if credAdded {
			target := clipText(redactCloudAzurePreview(orUnknown(firstNonEmptyStr(e.Extra["target_resource"], e.Extra["app_display_name"], e.Extra["app_id"]))), 96)
			opDisplay := orUnknown(op)
			title := fmt.Sprintf("Entra ID application/service principal credential added: %s", clipText(target, 48))
			desc := fmt.Sprintf(
				"Entra ID AuditLogs%s recorded %s adding a new secret or certificate credential to application/service principal %q%s. "+
					"Adding credentials to an existing Entra ID application or service principal establishes stealthy, MFA-independent backdoor access.",
				formatEventSpan(e, e),
				opDisplay,
				target,
				entraMeta(e),
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityCritical, model.ConfidenceHigh, desc,
				[]string{"T1098.003"}, []model.Event{e},
			))
		}
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 7. Azure VM RunCommand or Malicious Extension Execution ----------

type azureVMRunCommandOrExtension struct{}

func (azureVMRunCommandOrExtension) ID() string { return "azure-vm-runcommand-or-extension" }

func (azureVMRunCommandOrExtension) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAzureActivityEntry}}
}

var azureBenignVMExtensions = map[string]bool{
	"azuremonitorlinuxagent":   true,
	"azuremonitorwindowsagent": true,
	"dependencyagentwindows":   true,
	"iaasantimalware":          true,
	"mde.windows":              true,
	"mde.linux":                true,
}

var azureHighRiskVMExtensions = map[string]bool{
	"customscriptextension": true,
	"customscriptforlinux":  true,
	"vmaccessagent":         true,
	"runcommandwindows":     true,
	"runcommandlinux":       true,
}

func (r azureVMRunCommandOrExtension) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventAzureActivityEntry) {
		if isAzureActivityFailed(e) {
			continue
		}
		op := strings.TrimSpace(e.Extra["operation_name"])
		opLower := strings.ToLower(op)

		isRunCmd := opLower == "microsoft.compute/virtualmachines/runcommand/action"
		isExtWrite := opLower == "microsoft.compute/virtualmachines/extensions/write"
		if !isRunCmd && !isExtWrite {
			continue
		}

		extType := strings.TrimSpace(e.Extra["extension_type"])
		if isExtWrite && extType != "" && azureBenignVMExtensions[strings.ToLower(extType)] {
			continue
		}

		resID := clipText(redactCloudAzurePreview(orUnknown(e.Extra["resource_id"])), 120)
		var title, desc string
		if isRunCmd {
			title = fmt.Sprintf("Azure VM RunCommand execution on %s", clipText(resID, 56))
			desc = fmt.Sprintf(
				"Azure Activity Log%s recorded successful %s targeting VM resource %q%s. "+
					"Azure VM RunCommand executes arbitrary OS commands with SYSTEM/root privileges via the control plane without direct SSH/RDP access.",
				formatEventSpan(e, e),
				op,
				resID,
				azureActivityMeta(e),
			)
		} else {
			extDisplay := clipText(redactCloudAzurePreview(orUnknown(extType)), 64)
			riskLabel := "VM extension deployment"
			if azureHighRiskVMExtensions[strings.ToLower(extType)] {
				riskLabel = "high-risk VM execution extension"
			}
			title = fmt.Sprintf("Azure %s (%s) on %s", riskLabel, extDisplay, clipText(resID, 48))
			desc = fmt.Sprintf(
				"Azure Activity Log%s recorded successful %s deploying extension %q onto VM resource %q%s. "+
					"VM extensions such as CustomScriptExtension, VMAccessAgent, and RunCommand extensions execute privileged scripts or reset credentials on Azure virtual machines.",
				formatEventSpan(e, e),
				op,
				extDisplay,
				resID,
				azureActivityMeta(e),
			)
		}

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1059"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 8. Azure Diagnostic & Logging Tampering ----------

type azureDiagnosticLoggingTampering struct{}

func (azureDiagnosticLoggingTampering) ID() string { return "azure-diagnostic-logging-tampering" }

func (azureDiagnosticLoggingTampering) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAzureActivityEntry}}
}

var azureLoggingTamperOps = map[string]string{
	"microsoft.insights/diagnosticsettings/delete":    "deleted Azure diagnostic settings",
	"microsoft.insights/activitylogalerts/delete":     "deleted an Azure Activity Log alert rule",
	"microsoft.insights/logprofiles/delete":           "deleted an Azure Monitor log profile",
	"microsoft.security/automations/delete":           "deleted a Microsoft Defender for Cloud security automation",
	"microsoft.operationalinsights/workspaces/delete": "deleted a Log Analytics workspace",
}

func (r azureDiagnosticLoggingTampering) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventAzureActivityEntry) {
		op := strings.TrimSpace(e.Extra["operation_name"])
		actionDesc, ok := azureLoggingTamperOps[strings.ToLower(op)]
		if !ok {
			continue
		}

		outcome := "succeeded"
		if isAzureActivityFailed(e) {
			outcome = "failed/denied"
		}
		resID := clipText(redactCloudAzurePreview(orUnknown(e.Extra["resource_id"])), 120)
		title := fmt.Sprintf("Azure diagnostic/logging tampering: %s", op)
		desc := fmt.Sprintf(
			"Azure Activity Log%s recorded %s (%s) targeting %q%s, which %s. "+
				"Deleting diagnostic settings, log profiles, activity log alerts, Defender automations, or Log Analytics workspaces blinds Azure cloud security monitoring.",
			formatEventSpan(e, e),
			op,
			outcome,
			resID,
			azureActivityMeta(e),
			actionDesc,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1562.008"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 9. Azure Key Vault Secret Burst or Storage Account Key/SAS Harvesting ----------

type azureKeyVaultOrStorageExfil struct{}

func (azureKeyVaultOrStorageExfil) ID() string { return "azure-keyvault-or-storage-exfil" }

func (azureKeyVaultOrStorageExfil) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAzureActivityEntry}}
}

const (
	azureKeyVaultBurstWindow   = 10 * time.Minute
	azureKeyVaultBurstMinCount = 5
)

func isAzureKeyVaultSecretReadOp(op string) bool {
	low := strings.ToLower(strings.TrimSpace(op))
	if idx := strings.LastIndex(low, "/"); idx >= 0 {
		low = low[idx+1:]
	}
	switch low {
	case "secretget", "keyget", "secretlist", "keylist":
		return true
	default:
		return false
	}
}

func isAzureStorageCredHarvestOp(op string) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "microsoft.storage/storageaccounts/listkeys/action",
		"microsoft.storage/storageaccounts/listaccountsas/action",
		"microsoft.storage/storageaccounts/listservicesas/action":
		return true
	default:
		return false
	}
}

func (r azureKeyVaultOrStorageExfil) Evaluate(events []model.Event) []model.Finding {
	type kvGroupKey struct {
		caseID    string
		subKey    string
		callerKey string
	}
	type kvGroup struct {
		subDisplay    string
		callerDisplay string
		events        []model.Event
	}

	kvGroups := map[kvGroupKey]*kvGroup{}
	var out []model.Finding

	for _, e := range byType(events, eventAzureActivityEntry) {
		if isAzureActivityFailed(e) {
			continue
		}
		op := strings.TrimSpace(e.Extra["operation_name"])

		if isAzureStorageCredHarvestOp(op) {
			resID := clipText(redactCloudAzurePreview(orUnknown(e.Extra["resource_id"])), 120)
			title := fmt.Sprintf("Azure Storage credential/SAS harvesting via %s", op)
			desc := fmt.Sprintf(
				"Azure Activity Log%s recorded successful %s targeting storage resource %q%s. "+
					"Enumerating storage account access keys or generating account/service SAS tokens enables direct data-plane exfiltration bypassing RBAC.",
				formatEventSpan(e, e),
				op,
				resID,
				azureActivityMeta(e),
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1530"}, []model.Event{e},
			))
			continue
		}

		if isAzureKeyVaultSecretReadOp(op) {
			if e.Timestamp.IsZero() {
				continue
			}
			caller := firstNonEmptyStr(azureCaller(e), azureCallerIP(e))
			if caller == "" {
				continue
			}
			sub := firstNonEmptyStr(azureSub(e), e.Extra["vault_name"])
			subKey := strings.ToLower(sub)
			if subKey == "" {
				subKey = "\x00" + e.CollectionID
			}
			k := kvGroupKey{
				caseID:    e.CaseID,
				subKey:    subKey,
				callerKey: strings.ToLower(caller),
			}
			g := kvGroups[k]
			if g == nil {
				g = &kvGroup{subDisplay: sub, callerDisplay: caller}
				kvGroups[k] = g
			}
			g.events = append(g.events, e)
		}
	}

	kvKeys := make([]kvGroupKey, 0, len(kvGroups))
	for k := range kvGroups {
		kvKeys = append(kvKeys, k)
	}
	sort.Slice(kvKeys, func(i, j int) bool {
		a, b := kvKeys[i], kvKeys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.subKey != b.subKey {
			return a.subKey < b.subKey
		}
		return a.callerKey < b.callerKey
	})

	for _, k := range kvKeys {
		g := kvGroups[k]
		for _, burst := range findCloudEventBursts(g.events, azureKeyVaultBurstWindow, azureKeyVaultBurstMinCount) {
			first, last := burst[0], burst[len(burst)-1]
			vaultSet := map[string]bool{}
			secretSet := map[string]bool{}
			for _, ev := range burst {
				if v := strings.TrimSpace(ev.Extra["vault_name"]); v != "" {
					vaultSet[clipText(redactCloudAzurePreview(v), 64)] = true
				}
				if s := strings.TrimSpace(ev.Extra["secret_name"]); s != "" {
					secretSet[clipText(redactCloudAzurePreview(s), 64)] = true
				}
			}
			vaultNote := ""
			if vaults := sortedKeys(vaultSet); len(vaults) > 0 {
				if len(vaults) > 6 {
					vaults = append(vaults[:6], fmt.Sprintf("(+%d more)", len(vaults)-6))
				}
				vaultNote = " Vault(s): " + strings.Join(vaults, ", ") + "."
			}
			secretNote := ""
			if secrets := sortedKeys(secretSet); len(secrets) > 0 {
				if len(secrets) > 8 {
					secrets = append(secrets[:8], fmt.Sprintf("(+%d more)", len(secrets)-8))
				}
				secretNote = " Secret/key(s): " + strings.Join(secrets, ", ") + "."
			}

			subDisplay := clipText(redactCloudAzurePreview(orUnknown(g.subDisplay)), 48)
			callerDisplay := clipText(redactCloudAzurePreview(g.callerDisplay), 96)
			title := fmt.Sprintf("Azure Key Vault secret/key retrieval burst: %d calls by %s", len(burst), clipText(callerDisplay, 48))
			desc := fmt.Sprintf(
				"Azure subscription/vault %q recorded %d Key Vault SecretGet/KeyGet/SecretList/KeyList calls by %q%s (within a 10-minute window).%s%s "+
					"Rapid bulk retrieval or enumeration of Key Vault secrets and keys indicates automated cloud credential harvesting.",
				subDisplay,
				len(burst),
				callerDisplay,
				formatEventSpan(first, last),
				vaultNote,
				secretNote,
			)
			out = append(out, newFinding(
				k.caseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1552.005"}, capEvents(burst),
			))
		}
	}

	sortFindingsDeterministic(out)
	return out
}
