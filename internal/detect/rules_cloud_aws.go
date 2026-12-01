package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// Cloud Forensics Wave 1 (AWS) local event type constants matching the shared
// parser/ingestion contract byte-for-byte so internal/detect remains decoupled
// from parser packages.
const (
	eventAWSCloudTrail       = "aws_cloudtrail_event"
	eventAWSGuardDutyFinding = "aws_guardduty_finding"
)

func cloudAWSRules() []Rule {
	return []Rule{
		awsCloudTrailTampering{},
		awsIAMAccessKeyPersistence{},
		awsIAMPrivilegeEscalation{},
		awsRootAccountActivity{},
		awsSSMRemoteExecution{},
		awsSecretsOrS3MassAccess{},
		awsEC2SnapshotOrGPUAbuse{},
		awsGuardDutyHighFinding{},
	}
}

func isCloudAWSTrue(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), "true")
}

func cloudAWSActor(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(
		e.Extra["user_arn"],
		e.User,
		e.Extra["principal_id"],
		e.Extra["access_key_id"],
	))
}

func cloudAWSAccount(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["account_id"], e.Host))
}

func cloudAWSSourceIP(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.NetworkSource, e.Extra["remote_ip"]))
}

// JSON secret redaction patterns applied alongside cmdsem.Redact so embedded
// credentials, tokens, or passwords in CloudTrail request parameters or
// GuardDuty descriptions never leak into finding text.
var (
	cloudJSONSecretRe = regexp.MustCompile(`(?i)("(?:password|newPassword|secretString|secretBinary|secretAccessKey|sessionToken|access_token|refresh_token|id_token|client_secret|api_key|authorization)"\s*:\s*")((?:[^"\\]|\\.)*)(")`)
	cloudKVSecretRe   = regexp.MustCompile(`(?i)\b(AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)\s*=\s*("[^"]*"|'[^']*'|\S+)`)
)

func redactCloudPreview(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = cloudJSONSecretRe.ReplaceAllString(s, `${1}<redacted>${3}`)
	s = cloudKVSecretRe.ReplaceAllString(s, `${1}=<redacted>`)
	return cmdsem.Redact(s)
}

func cloudAWSMeta(e model.Event) string {
	var parts []string
	if acct := strings.TrimSpace(e.Extra["account_id"]); acct != "" {
		parts = append(parts, "account="+clipText(redactCloudPreview(acct), 32))
	}
	if region := strings.TrimSpace(e.Extra["aws_region"]); region != "" {
		parts = append(parts, "region="+clipText(redactCloudPreview(region), 32))
	}
	if actor := cloudAWSActor(e); actor != "" {
		parts = append(parts, "actor="+clipText(redactCloudPreview(actor), 120))
	}
	if src := cloudAWSSourceIP(e); src != "" {
		parts = append(parts, "src="+clipText(redactCloudPreview(src), 64))
	}
	if ua := strings.TrimSpace(e.Extra["user_agent"]); ua != "" {
		parts = append(parts, "ua="+clipText(redactCloudPreview(ua), 80))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func formatCloudGroupSpan(evs []model.Event) string {
	var firstDated, lastDated model.Event
	for _, e := range evs {
		if e.Timestamp.IsZero() {
			continue
		}
		if firstDated.Timestamp.IsZero() || e.Timestamp.Before(firstDated.Timestamp) {
			firstDated = e
		}
		if lastDated.Timestamp.IsZero() || e.Timestamp.After(lastDated.Timestamp) {
			lastDated = e
		}
	}
	if !firstDated.Timestamp.IsZero() {
		return formatEventSpan(firstDated, lastDated)
	}
	if len(evs) > 0 {
		return formatEventSpan(evs[0], evs[len(evs)-1])
	}
	return ""
}

func extractJSONStringField(raw, key string) string {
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

func sortCloudEventsByTimeID(list []model.Event) {
	sort.SliceStable(list, func(i, j int) bool {
		if !list[i].Timestamp.Equal(list[j].Timestamp) {
			return list[i].Timestamp.Before(list[j].Timestamp)
		}
		return list[i].ID < list[j].ID
	})
}

func findCloudEventBursts(evs []model.Event, window time.Duration, minCount int) [][]model.Event {
	if len(evs) < minCount {
		return nil
	}
	sortCloudEventsByTimeID(evs)

	var bursts [][]model.Event
	for i := 0; i < len(evs); {
		j := i
		for j < len(evs) && evs[j].Timestamp.Sub(evs[i].Timestamp) <= window {
			j++
		}
		if j-i < minCount {
			i++
			continue
		}

		// Select the densest overlapping window so a continuous ramp-up is
		// reported as one cohesive burst rather than fragmented findings.
		bestI, bestJ := i, j
		for cand := i + 1; cand < j; cand++ {
			end := bestJ
			if end < cand {
				end = cand
			}
			for end < len(evs) && evs[end].Timestamp.Sub(evs[cand].Timestamp) <= window {
				end++
			}
			if end-cand > bestJ-bestI {
				bestI, bestJ = cand, end
			}
		}

		bursts = append(bursts, evs[bestI:bestJ])
		i = bestJ
	}
	return bursts
}

// ---------- 1. AWS CloudTrail Tampering ----------

type awsCloudTrailTampering struct{}

func (awsCloudTrailTampering) ID() string { return "aws-cloudtrail-tampering" }

func (awsCloudTrailTampering) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAWSCloudTrail}}
}

var awsCloudTrailTamperEvents = map[string]string{
	"stoplogging":          "stopped CloudTrail logging",
	"deletetrail":          "deleted a CloudTrail trail",
	"updatetrail":          "modified a CloudTrail trail configuration",
	"puteventselectors":    "altered CloudTrail event selectors",
	"putinsightselectors":  "altered CloudTrail Insights selectors",
	"deleteeventdatastore": "deleted a CloudTrail Lake event data store",
}

func (r awsCloudTrailTampering) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventAWSCloudTrail) {
		eventName := strings.TrimSpace(e.Extra["event_name"])
		actionDesc, ok := awsCloudTrailTamperEvents[strings.ToLower(eventName)]
		if !ok {
			continue
		}

		errCode := strings.TrimSpace(e.Extra["error_code"])
		errMsg := strings.TrimSpace(e.Extra["error_message"])
		reqParams := strings.TrimSpace(e.Extra["request_params"])

		sev := model.SeverityCritical
		outcome := "succeeded"
		outcomeNote := ""
		titlePrefix := "AWS CloudTrail tampering"
		if errCode != "" {
			sev = model.SeverityHigh
			outcome = "failed/denied"
			titlePrefix = "AWS CloudTrail tampering attempt (denied)"
			outcomeNote = fmt.Sprintf(" Call failed with error_code=%q", clipText(redactCloudPreview(errCode), 64))
			if errMsg != "" {
				outcomeNote += fmt.Sprintf(" (%q)", clipText(redactCloudPreview(errMsg), 160))
			}
			outcomeNote += "."
		}

		paramNote := ""
		if reqParams != "" {
			paramNote = fmt.Sprintf(" Request parameters: %q.", clipText(redactCloudPreview(reqParams), 240))
		}

		acct := orUnknown(cloudAWSAccount(e))
		title := fmt.Sprintf("%s: %s in account %s", titlePrefix, eventName, clipText(redactCloudPreview(acct), 64))
		desc := fmt.Sprintf(
			"AWS account %q%s recorded CloudTrail API %s (%s)%s that %s.%s%s "+
				"Disabling, deleting, or reconfiguring CloudTrail trails or event selectors is a primary cloud defense-evasion technique to blind audit telemetry.",
			clipText(redactCloudPreview(acct), 64),
			formatEventSpan(e, e),
			eventName, outcome,
			cloudAWSMeta(e),
			actionDesc,
			outcomeNote,
			paramNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1562.008"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. AWS IAM Access Key or Console Login Persistence ----------

type awsIAMAccessKeyPersistence struct{}

func (awsIAMAccessKeyPersistence) ID() string { return "aws-iam-accesskey-persistence" }

func (awsIAMAccessKeyPersistence) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAWSCloudTrail}}
}

func isCrossUserIAMCreation(e model.Event, targetUser string) bool {
	targetUser = strings.TrimSpace(targetUser)
	if targetUser == "" {
		return false
	}
	userARN := strings.TrimSpace(e.Extra["user_arn"])
	if userARN != "" {
		lowerARN := strings.ToLower(userARN)
		if strings.Contains(lowerARN, ":user/") {
			callerName := userARN[strings.LastIndex(userARN, "/")+1:]
			return !strings.EqualFold(strings.TrimSpace(callerName), targetUser)
		}
		// Assumed role, federated user, or root creating credentials for an IAM user.
		return true
	}
	caller := strings.TrimSpace(e.User)
	if caller == "" {
		return false
	}
	return !strings.EqualFold(caller, targetUser)
}

func (r awsIAMAccessKeyPersistence) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventAWSCloudTrail) {
		if strings.TrimSpace(e.Extra["error_code"]) != "" {
			continue
		}
		eventName := strings.TrimSpace(e.Extra["event_name"])
		switch strings.ToLower(eventName) {
		case "createaccesskey", "createloginprofile":
		default:
			continue
		}

		reqParams := strings.TrimSpace(e.Extra["request_params"])
		respSummary := strings.TrimSpace(e.Extra["response_summary"])
		targetUser := strings.TrimSpace(firstNonEmptyStr(
			e.Extra["target_user"],
			extractJSONStringField(reqParams, "userName"),
		))
		crossUser := isCrossUserIAMCreation(e, targetUser)

		actionLabel := "IAM access key creation"
		if strings.EqualFold(eventName, "CreateLoginProfile") {
			actionLabel = "IAM console login profile creation"
		}

		var title string
		crossNote := ""
		if crossUser {
			title = fmt.Sprintf("AWS IAM cross-user %s (%s) targeting %s", actionLabel, eventName, clipText(redactCloudPreview(targetUser), 64))
			crossNote = fmt.Sprintf(" Cross-user credential provisioning: caller %q created credentials for distinct target IAM user %q.",
				orUnknown(clipText(redactCloudPreview(cloudAWSActor(e)), 120)),
				clipText(redactCloudPreview(targetUser), 64),
			)
		} else if targetUser != "" {
			title = fmt.Sprintf("AWS IAM %s (%s) for %s", actionLabel, eventName, clipText(redactCloudPreview(targetUser), 64))
		} else {
			title = fmt.Sprintf("AWS IAM %s (%s) in account %s", actionLabel, eventName, clipText(redactCloudPreview(orUnknown(cloudAWSAccount(e))), 64))
		}

		paramNote := ""
		if reqParams != "" {
			paramNote = fmt.Sprintf(" Request parameters: %q.", clipText(redactCloudPreview(reqParams), 240))
		}
		respNote := ""
		if respSummary != "" {
			respNote = fmt.Sprintf(" Response summary: %q.", clipText(redactCloudPreview(respSummary), 180))
		}

		acct := orUnknown(cloudAWSAccount(e))
		desc := fmt.Sprintf(
			"AWS account %q%s recorded successful IAM API %s%s.%s%s%s "+
				"Adversaries create programmatic IAM access keys or console login profiles—especially for other IAM users—to establish durable cloud persistence.",
			clipText(redactCloudPreview(acct), 64),
			formatEventSpan(e, e),
			eventName,
			cloudAWSMeta(e),
			crossNote,
			paramNote,
			respNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1098.001"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 3. AWS IAM Privilege Escalation ----------

type awsIAMPrivilegeEscalation struct{}

func (awsIAMPrivilegeEscalation) ID() string { return "aws-iam-privilege-escalation" }

func (awsIAMPrivilegeEscalation) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAWSCloudTrail}}
}

var (
	awsHighPrivManagedPolicies = map[string]bool{
		"administratoraccess": true,
		"iamfullaccess":       true,
		"poweruseraccess":     true,
	}
	awsAdminGroupTokens = map[string]bool{
		"admin":          true,
		"admins":         true,
		"administrator":  true,
		"administrators": true,
		"superuser":      true,
		"superusers":     true,
		"superadmin":     true,
		"superadmins":    true,
	}
	awsPolicyEffectDenyRe     = regexp.MustCompile(`(?i)"Effect"\s*:\s*"Deny"`)
	awsPolicyEffectAllowRe    = regexp.MustCompile(`(?i)"Effect"\s*:\s*"Allow"`)
	awsWildcardActionRe       = regexp.MustCompile(`(?i)"Action"\s*:\s*(?:"\*"|\[\s*[^\]]*"\*"[^\]]*\])`)
	awsIAMWildcardActionRe    = regexp.MustCompile(`(?i)"Action"\s*:\s*(?:"iam:\*"|\[\s*[^\]]*"iam:\*"[^\]]*\])`)
	awsAssumeRoleActionRe     = regexp.MustCompile(`(?i)"Action"\s*:\s*(?:"sts:(?:AssumeRole|\*)"|\[\s*[^\]]*"sts:(?:AssumeRole|\*)"[^\]]*\])`)
	awsWildcardResourceRe     = regexp.MustCompile(`(?i)"Resource"\s*:\s*(?:"\*"|\[\s*[^\]]*"\*"[^\]]*\])`)
	awsWildcardPrincipalRe    = regexp.MustCompile(`(?i)"Principal"\s*:\s*"\*"`)
	awsWildcardAWSPrincipalRe = regexp.MustCompile(`(?i)"AWS"\s*:\s*(?:"\*"|\[\s*[^\]]*"\*"[^\]]*\])`)
)

func normalizeAWSPolicyParams(raw string) string {
	s := strings.ReplaceAll(raw, `\\"`, `"`)
	s = strings.ReplaceAll(s, `\"`, `"`)
	repl := strings.NewReplacer(
		"%22", `"`,
		"%2A", "*", "%2a", "*",
		"%3A", ":", "%3a", ":",
		"%5B", "[", "%5b", "[",
		"%5D", "]", "%5d", "]",
	)
	return repl.Replace(s)
}

func isHighPrivPolicyARN(policyARN string) bool {
	p := strings.TrimSpace(policyARN)
	if p == "" {
		return false
	}
	name := p
	if idx := strings.LastIndex(p, "/"); idx >= 0 {
		name = p[idx+1:]
	}
	return awsHighPrivManagedPolicies[strings.ToLower(strings.TrimSpace(name))]
}

func isAdminGroupName(groupName string) bool {
	g := strings.ToLower(strings.TrimSpace(groupName))
	if g == "" {
		return false
	}
	if awsAdminGroupTokens[g] {
		return true
	}
	for _, tok := range strings.FieldsFunc(g, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == '/' || r == ' ' || r == ':'
	}) {
		if awsAdminGroupTokens[tok] {
			return true
		}
	}
	return false
}

func (r awsIAMPrivilegeEscalation) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventAWSCloudTrail) {
		if strings.TrimSpace(e.Extra["error_code"]) != "" {
			continue
		}
		eventName := strings.TrimSpace(e.Extra["event_name"])
		eventLower := strings.ToLower(eventName)
		reqParams := strings.TrimSpace(e.Extra["request_params"])
		normParams := normalizeAWSPolicyParams(reqParams)

		var reason string
		var detailTag string

		switch eventLower {
		case "attachuserpolicy", "attachrolepolicy", "attachgrouppolicy":
			policyARN := strings.TrimSpace(firstNonEmptyStr(
				e.Extra["policy_arn"],
				extractJSONStringField(normParams, "policyArn"),
			))
			if !isHighPrivPolicyARN(policyARN) {
				continue
			}
			detailTag = lastPathToken(policyARN)
			reason = fmt.Sprintf("attached high-privilege managed policy %q", clipText(redactCloudPreview(policyARN), 160))

		case "putuserpolicy", "putrolepolicy", "createpolicyversion":
			if normParams == "" {
				continue
			}
			// Do not alert on explicit Deny-only guardrail policies.
			if awsPolicyEffectDenyRe.MatchString(normParams) && !awsPolicyEffectAllowRe.MatchString(normParams) {
				continue
			}
			var matched []string
			if awsWildcardActionRe.MatchString(normParams) {
				matched = append(matched, `wildcard Action:"*"`)
			}
			if awsIAMWildcardActionRe.MatchString(normParams) {
				matched = append(matched, `wildcard Action:"iam:*"`)
			}
			if awsAssumeRoleActionRe.MatchString(normParams) && awsWildcardResourceRe.MatchString(normParams) {
				matched = append(matched, `sts:AssumeRole on Resource:"*"`)
			}
			if len(matched) == 0 {
				continue
			}
			detailTag = "wildcard policy"
			reason = "granted over-privileged IAM policy statement (" + strings.Join(matched, ", ") + ")"

		case "updateassumerolepolicy":
			isPublicTrust := isCloudAWSTrue(e.Extra["public_access"]) ||
				awsWildcardPrincipalRe.MatchString(normParams) ||
				awsWildcardAWSPrincipalRe.MatchString(normParams)
			if !isPublicTrust {
				continue
			}
			detailTag = "wildcard trust policy"
			reason = `modified role trust policy to allow wildcard principal ("Principal":"*" / "AWS":"*")`

		case "addusertogroup":
			groupName := strings.TrimSpace(firstNonEmptyStr(
				e.Extra["group_name"],
				extractJSONStringField(normParams, "groupName"),
			))
			if !isAdminGroupName(groupName) {
				continue
			}
			detailTag = "admin group " + groupName
			reason = fmt.Sprintf("added IAM user to administrative group %q", clipText(redactCloudPreview(groupName), 64))

		default:
			continue
		}

		targetUser := strings.TrimSpace(firstNonEmptyStr(
			e.Extra["target_user"],
			extractJSONStringField(normParams, "userName"),
			extractJSONStringField(normParams, "roleName"),
		))
		targetNote := ""
		if targetUser != "" {
			targetNote = fmt.Sprintf(" Target principal: %q.", clipText(redactCloudPreview(targetUser), 96))
		}
		paramNote := ""
		if reqParams != "" {
			paramNote = fmt.Sprintf(" Request parameters: %q.", clipText(redactCloudPreview(reqParams), 240))
		}

		acct := orUnknown(cloudAWSAccount(e))
		title := fmt.Sprintf("AWS IAM privilege escalation via %s (%s)", eventName, clipText(redactCloudPreview(detailTag), 64))
		desc := fmt.Sprintf(
			"AWS account %q%s recorded successful IAM API %s%s that %s.%s%s "+
				"Attaching administrative managed policies, writing wildcard IAM policies, opening role trust policies to wildcard principals, or adding users to admin groups grants full or near-full account takeover.",
			clipText(redactCloudPreview(acct), 64),
			formatEventSpan(e, e),
			eventName,
			cloudAWSMeta(e),
			reason,
			targetNote,
			paramNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1098.003"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 4. AWS Root Account Activity ----------

type awsRootAccountActivity struct{}

func (awsRootAccountActivity) ID() string { return "aws-root-account-activity" }

func (awsRootAccountActivity) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAWSCloudTrail}}
}

func isPassiveInternalAWSRootEvent(e model.Event) bool {
	if !isCloudAWSTrue(e.Extra["read_only"]) {
		return false
	}
	ua := strings.ToLower(strings.TrimSpace(e.Extra["user_agent"]))
	return strings.Contains(ua, "aws-internal") || ua == "aws internal"
}

func (r awsRootAccountActivity) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct {
		caseID   string
		acctKey  string
		sourceIP string
	}
	type rootGroup struct {
		accountDisplay string
		ipDisplay      string
		events         []model.Event
	}

	groups := map[groupKey]*rootGroup{}
	for _, e := range byType(events, eventAWSCloudTrail) {
		if !strings.EqualFold(strings.TrimSpace(e.Extra["user_identity_type"]), "Root") {
			continue
		}
		if isPassiveInternalAWSRootEvent(e) {
			continue
		}

		acct := cloudAWSAccount(e)
		acctKey := strings.ToLower(acct)
		if acctKey == "" {
			acctKey = "\x00" + e.CollectionID
		}
		srcIP := cloudAWSSourceIP(e)
		k := groupKey{
			caseID:   e.CaseID,
			acctKey:  acctKey,
			sourceIP: strings.ToLower(srcIP),
		}
		g := groups[k]
		if g == nil {
			g = &rootGroup{
				accountDisplay: acct,
				ipDisplay:      srcIP,
			}
			groups[k] = g
		}
		g.events = append(g.events, e)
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
		if a.acctKey != b.acctKey {
			return a.acctKey < b.acctKey
		}
		return a.sourceIP < b.sourceIP
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortCloudEventsByTimeID(g.events)

		evNamesSet := map[string]bool{}
		regionsSet := map[string]bool{}
		uasSet := map[string]bool{}
		for _, ev := range g.events {
			if n := strings.TrimSpace(ev.Extra["event_name"]); n != "" {
				evNamesSet[n] = true
			}
			if reg := strings.TrimSpace(ev.Extra["aws_region"]); reg != "" {
				regionsSet[reg] = true
			}
			if ua := strings.TrimSpace(ev.Extra["user_agent"]); ua != "" {
				uasSet[clipText(redactCloudPreview(ua), 80)] = true
			}
		}

		evNames := sortedKeys(evNamesSet)
		if len(evNames) > 10 {
			evNames = append(evNames[:10], fmt.Sprintf("(+%d more)", len(evNames)-10))
		}
		regions := sortedKeys(regionsSet)
		uas := sortedKeys(uasSet)
		if len(uas) > 4 {
			uas = append(uas[:4], fmt.Sprintf("(+%d more)", len(uas)-4))
		}

		acctDisplay := clipText(redactCloudPreview(orUnknown(g.accountDisplay)), 64)
		ipDisplay := clipText(redactCloudPreview(orUnknown(g.ipDisplay)), 64)

		var meta []string
		meta = append(meta, "src="+ipDisplay)
		if len(regions) > 0 {
			meta = append(meta, "regions="+strings.Join(regions, ","))
		}
		if len(uas) > 0 {
			meta = append(meta, "ua="+strings.Join(uas, "; "))
		}

		actionsText := "unknown"
		if len(evNames) > 0 {
			actionsText = strings.Join(evNames, ", ")
		}

		title := fmt.Sprintf("AWS root account activity in %s from %s (%d event(s))", acctDisplay, ipDisplay, len(g.events))
		desc := fmt.Sprintf(
			"AWS account %q%s recorded %d CloudTrail event(s) executed by the AWS Root account (%s). API actions observed: %s. "+
				"Routine operations should never use the AWS Root account; interactive console or API root activity warrants immediate verification.",
			acctDisplay,
			formatCloudGroupSpan(g.events),
			len(g.events),
			strings.Join(meta, ", "),
			clipText(redactCloudPreview(actionsText), 240),
		)

		out = append(out, newFinding(
			k.caseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1078.004"}, capEvents(g.events),
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 5. AWS SSM Remote Command or Session Execution ----------

type awsSSMRemoteExecution struct{}

func (awsSSMRemoteExecution) ID() string { return "aws-ssm-remote-execution" }

func (awsSSMRemoteExecution) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAWSCloudTrail}}
}

var (
	awsRoutineSSMDocuments = map[string]bool{
		"aws-gathersoftwareinventory": true,
		"aws-configureawspackage":     true,
		"aws-runpatchbaseline":        true,
		"aws-applypatchbaseline":      true,
		"aws-updatessmagent":          true,
		"aws-refreshassociation":      true,
	}
	awsShellSSMDocuments = map[string]bool{
		"aws-runshellscript":      true,
		"aws-runpowershellscript": true,
	}
)

func (r awsSSMRemoteExecution) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventAWSCloudTrail) {
		if strings.TrimSpace(e.Extra["error_code"]) != "" {
			continue
		}
		eventName := strings.TrimSpace(e.Extra["event_name"])
		eventLower := strings.ToLower(eventName)

		ssmDoc := strings.TrimSpace(e.Extra["ssm_document"])
		ssmInstances := strings.TrimSpace(e.Extra["ssm_instances"])
		ssmCmds := strings.TrimSpace(e.Extra["ssm_commands"])
		if ssmCmds == "" {
			// Ignore the CloudTrail parser's synthetic summary ("SendCommand document=...")
			// so routine allowlisted documents (e.g. AWS-RunPatchBaseline) are not treated
			// as user-supplied shell commands.
			cmdFallback := strings.TrimSpace(e.CommandLine)
			if cmdFallback != "" && !strings.HasPrefix(strings.ToLower(cmdFallback), "sendcommand document=") {
				ssmCmds = cmdFallback
			}
		}
		reqParams := strings.TrimSpace(e.Extra["request_params"])

		var modeDesc string
		switch eventLower {
		case "sendcommand":
			docLower := strings.ToLower(ssmDoc)
			if ssmCmds == "" && awsRoutineSSMDocuments[docLower] {
				continue
			}
			if ssmCmds == "" && !awsShellSSMDocuments[docLower] {
				continue
			}
			modeDesc = fmt.Sprintf("SSM SendCommand using document %q", orUnknown(clipText(redactCloudPreview(ssmDoc), 96)))

		case "startsession":
			modeDesc = "interactive SSM StartSession shell"

		default:
			continue
		}

		if ssmInstances == "" {
			ssmInstances = extractJSONStringField(reqParams, "target")
		}

		targetNote := ""
		if ssmInstances != "" {
			targetNote = fmt.Sprintf(" Target instance(s): %s.", clipText(redactCloudPreview(ssmInstances), 160))
		}
		cmdNote := ""
		if ssmCmds != "" {
			cmdNote = fmt.Sprintf(" Commands: %q.", clipText(redactCloudPreview(ssmCmds), 240))
		} else if reqParams != "" {
			cmdNote = fmt.Sprintf(" Request parameters: %q.", clipText(redactCloudPreview(reqParams), 240))
		}

		acct := orUnknown(cloudAWSAccount(e))
		title := fmt.Sprintf("AWS SSM remote execution (%s) in account %s", eventName, clipText(redactCloudPreview(acct), 64))
		if ssmDoc != "" && eventLower == "sendcommand" {
			title = fmt.Sprintf("AWS SSM remote execution (%s: %s)", eventName, clipText(redactCloudPreview(ssmDoc), 64))
		}
		desc := fmt.Sprintf(
			"AWS account %q%s recorded successful %s%s.%s%s "+
				"Adversaries with IAM permissions abuse AWS Systems Manager SendCommand and StartSession to execute OS commands on EC2 fleets without SSH or RDP network exposure.",
			clipText(redactCloudPreview(acct), 64),
			formatEventSpan(e, e),
			modeDesc,
			cloudAWSMeta(e),
			targetNote,
			cmdNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1059"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 6. AWS Secrets Manager Burst or S3 Public/Mass Access ----------

type awsSecretsOrS3MassAccess struct{}

func (awsSecretsOrS3MassAccess) ID() string { return "aws-secrets-or-s3-mass-access" }

func (awsSecretsOrS3MassAccess) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAWSCloudTrail}}
}

const (
	awsDataAccessWindow    = 10 * time.Minute
	awsSecretBurstMinCount = 5
	awsS3GetObjectMinCount = 20
)

func (r awsSecretsOrS3MassAccess) Evaluate(events []model.Event) []model.Finding {
	type actorGroupKey struct {
		caseID   string
		acctKey  string
		actorKey string
	}
	type actorGroup struct {
		accountDisplay string
		actorDisplay   string
		events         []model.Event
	}

	secretGroups := map[actorGroupKey]*actorGroup{}
	s3GetGroups := map[actorGroupKey]*actorGroup{}

	addToGroup := func(m map[actorGroupKey]*actorGroup, e model.Event) {
		if e.Timestamp.IsZero() {
			return
		}
		actor := firstNonEmptyStr(cloudAWSActor(e), cloudAWSSourceIP(e))
		if actor == "" {
			return
		}
		acct := cloudAWSAccount(e)
		acctKey := strings.ToLower(acct)
		if acctKey == "" {
			acctKey = "\x00" + e.CollectionID
		}
		k := actorGroupKey{
			caseID:   e.CaseID,
			acctKey:  acctKey,
			actorKey: strings.ToLower(actor),
		}
		g := m[k]
		if g == nil {
			g = &actorGroup{accountDisplay: acct, actorDisplay: actor}
			m[k] = g
		}
		g.events = append(g.events, e)
	}

	var out []model.Finding

	for _, e := range byType(events, eventAWSCloudTrail) {
		if strings.TrimSpace(e.Extra["error_code"]) != "" {
			continue
		}
		eventName := strings.TrimSpace(e.Extra["event_name"])
		switch strings.ToLower(eventName) {
		case "getsecretvalue", "batchgetsecretvalue":
			addToGroup(secretGroups, e)

		case "putbucketpolicy", "putbucketacl", "putpublicaccessblock":
			if !isCloudAWSTrue(e.Extra["public_access"]) {
				continue
			}
			bucket := strings.TrimSpace(firstNonEmptyStr(
				e.Extra["bucket_name"],
				extractJSONStringField(e.Extra["request_params"], "bucketName"),
			))
			reqParams := strings.TrimSpace(e.Extra["request_params"])
			paramNote := ""
			if reqParams != "" {
				paramNote = fmt.Sprintf(" Request parameters: %q.", clipText(redactCloudPreview(reqParams), 240))
			}

			acct := orUnknown(cloudAWSAccount(e))
			bucketDisplay := clipText(redactCloudPreview(orUnknown(bucket)), 96)
			title := fmt.Sprintf("AWS S3 public exposure via %s on bucket %s", eventName, bucketDisplay)
			desc := fmt.Sprintf(
				"AWS account %q%s recorded successful %s exposing S3 bucket %q to public access%s.%s "+
					"Opening S3 bucket policies, ACLs, or weakening S3 Public Access Block settings enables unauthorized external data exfiltration.",
				clipText(redactCloudPreview(acct), 64),
				formatEventSpan(e, e),
				eventName,
				bucketDisplay,
				cloudAWSMeta(e),
				paramNote,
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1530"}, []model.Event{e},
			))

		case "getobject":
			addToGroup(s3GetGroups, e)
		}
	}

	sortActorKeys := func(m map[actorGroupKey]*actorGroup) []actorGroupKey {
		keys := make([]actorGroupKey, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := keys[i], keys[j]
			if a.caseID != b.caseID {
				return a.caseID < b.caseID
			}
			if a.acctKey != b.acctKey {
				return a.acctKey < b.acctKey
			}
			return a.actorKey < b.actorKey
		})
		return keys
	}

	// Pattern (a): Secrets Manager retrieval burst (>= 5 within 10 minutes).
	for _, k := range sortActorKeys(secretGroups) {
		g := secretGroups[k]
		for _, burst := range findCloudEventBursts(g.events, awsDataAccessWindow, awsSecretBurstMinCount) {
			first, last := burst[0], burst[len(burst)-1]
			actorDisplay := clipText(redactCloudPreview(g.actorDisplay), 120)
			acctDisplay := clipText(redactCloudPreview(orUnknown(g.accountDisplay)), 64)

			secretIDs := map[string]bool{}
			for _, ev := range burst {
				if sid := extractJSONStringField(ev.Extra["request_params"], "secretId"); sid != "" {
					secretIDs[clipText(redactCloudPreview(sid), 80)] = true
				}
			}
			secretList := sortedKeys(secretIDs)
			if len(secretList) > 8 {
				secretList = append(secretList[:8], fmt.Sprintf("(+%d more)", len(secretList)-8))
			}
			secretNote := ""
			if len(secretList) > 0 {
				secretNote = " Secrets accessed: " + strings.Join(secretList, ", ") + "."
			}

			title := fmt.Sprintf("AWS Secrets Manager retrieval burst: %d calls by %s", len(burst), clipText(actorDisplay, 64))
			desc := fmt.Sprintf(
				"AWS account %q recorded %d GetSecretValue/BatchGetSecretValue calls by %q%s (within a 10-minute window).%s "+
					"Rapid bulk retrieval of Secrets Manager values is a high-signal indicator of cloud credential harvesting.",
				acctDisplay,
				len(burst),
				actorDisplay,
				formatEventSpan(first, last),
				secretNote,
			)
			out = append(out, newFinding(
				k.caseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1552.005"}, capEvents(burst),
			))
		}
	}

	// Pattern (c): Mass S3 GetObject retrieval (>= 20 within 10 minutes).
	for _, k := range sortActorKeys(s3GetGroups) {
		g := s3GetGroups[k]
		for _, burst := range findCloudEventBursts(g.events, awsDataAccessWindow, awsS3GetObjectMinCount) {
			first, last := burst[0], burst[len(burst)-1]
			actorDisplay := clipText(redactCloudPreview(g.actorDisplay), 120)
			acctDisplay := clipText(redactCloudPreview(orUnknown(g.accountDisplay)), 64)

			bucketsSet := map[string]bool{}
			for _, ev := range burst {
				b := strings.TrimSpace(firstNonEmptyStr(
					ev.Extra["bucket_name"],
					extractJSONStringField(ev.Extra["request_params"], "bucketName"),
				))
				if b != "" {
					bucketsSet[clipText(redactCloudPreview(b), 80)] = true
				}
			}
			buckets := sortedKeys(bucketsSet)
			if len(buckets) > 8 {
				buckets = append(buckets[:8], fmt.Sprintf("(+%d more)", len(buckets)-8))
			}
			bucketNote := ""
			if len(buckets) > 0 {
				bucketNote = " Bucket(s): " + strings.Join(buckets, ", ") + "."
			}

			title := fmt.Sprintf("AWS S3 mass object retrieval: %d GetObject calls by %s", len(burst), clipText(actorDisplay, 64))
			desc := fmt.Sprintf(
				"AWS account %q recorded %d S3 GetObject calls by %q%s (within a 10-minute window).%s "+
					"High-rate S3 object reads by a single identity indicate potential cloud data staging or exfiltration.",
				acctDisplay,
				len(burst),
				actorDisplay,
				formatEventSpan(first, last),
				bucketNote,
			)
			out = append(out, newFinding(
				k.caseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1530"}, capEvents(burst),
			))
		}
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 7. AWS EC2 Snapshot/AMI Exfiltration or GPU Cryptojacking ----------

type awsEC2SnapshotOrGPUAbuse struct{}

func (awsEC2SnapshotOrGPUAbuse) ID() string { return "aws-ec2-snapshot-or-gpu-abuse" }

func (awsEC2SnapshotOrGPUAbuse) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAWSCloudTrail}}
}

var awsGPUInstancePrefixes = []string{
	"p3.", "p4d.", "p4de.", "p5.",
	"g4dn.", "g4ad.", "g5.", "g5g.", "g6.",
	"trn1.", "inf2.",
}

func isAWSGPUInstanceType(instType string) bool {
	low := strings.ToLower(strings.TrimSpace(instType))
	if low == "" {
		return false
	}
	for _, pfx := range awsGPUInstancePrefixes {
		if strings.HasPrefix(low, pfx) {
			return true
		}
	}
	return false
}

func (r awsEC2SnapshotOrGPUAbuse) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventAWSCloudTrail) {
		if strings.TrimSpace(e.Extra["error_code"]) != "" {
			continue
		}
		eventName := strings.TrimSpace(e.Extra["event_name"])
		eventLower := strings.ToLower(eventName)
		reqParams := strings.TrimSpace(e.Extra["request_params"])
		acct := clipText(redactCloudPreview(orUnknown(cloudAWSAccount(e))), 64)

		switch eventLower {
		case "modifysnapshotattribute", "modifyimageattribute":
			isExternal := isCloudAWSTrue(e.Extra["external_account"])
			isPublic := isCloudAWSTrue(e.Extra["public_access"])
			if !isExternal && !isPublic {
				continue
			}

			var exposure []string
			if isPublic {
				exposure = append(exposure, "public (all AWS accounts)")
			}
			if isExternal {
				exposure = append(exposure, "an external AWS account")
			}

			resID := strings.TrimSpace(firstNonEmptyStr(
				e.Extra["snapshot_id"],
				extractJSONStringField(reqParams, "snapshotId"),
				extractJSONStringField(reqParams, "imageId"),
			))
			resKind := "EBS snapshot"
			if eventLower == "modifyimageattribute" {
				resKind = "EC2 AMI"
			}
			resDisplay := clipText(redactCloudPreview(orUnknown(resID)), 64)
			paramNote := ""
			if reqParams != "" {
				paramNote = fmt.Sprintf(" Request parameters: %q.", clipText(redactCloudPreview(reqParams), 240))
			}

			title := fmt.Sprintf("AWS %s shared externally via %s (%s)", resKind, eventName, resDisplay)
			desc := fmt.Sprintf(
				"AWS account %q%s recorded successful %s sharing %s %q with %s%s.%s "+
					"Sharing EBS snapshots or AMIs publicly or to external AWS accounts allows adversaries to copy disk volumes and extract data or credentials offline.",
				acct,
				formatEventSpan(e, e),
				eventName,
				resKind,
				resDisplay,
				strings.Join(exposure, " and "),
				cloudAWSMeta(e),
				paramNote,
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1578.001"}, []model.Event{e},
			))

		case "runinstances":
			instType := strings.TrimSpace(firstNonEmptyStr(
				e.Extra["instance_type"],
				extractJSONStringField(reqParams, "instanceType"),
			))
			if !isAWSGPUInstanceType(instType) {
				continue
			}
			paramNote := ""
			if reqParams != "" {
				paramNote = fmt.Sprintf(" Request parameters: %q.", clipText(redactCloudPreview(reqParams), 240))
			}
			instDisplay := clipText(redactCloudPreview(instType), 32)
			title := fmt.Sprintf("AWS GPU/accelerated EC2 instance launch (%s) in account %s", instDisplay, acct)
			desc := fmt.Sprintf(
				"AWS account %q%s recorded successful EC2 RunInstances launching high-cost GPU/accelerated instance type %q%s.%s "+
					"Unauthorized provisioning of p3/p4/p5/g4/g5/g6/trn1/inf2 compute families is a hallmark of cloud resource hijacking and cryptojacking.",
				acct,
				formatEventSpan(e, e),
				instDisplay,
				cloudAWSMeta(e),
				paramNote,
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1496"}, []model.Event{e},
			))
		}
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 8. AWS GuardDuty High/Critical Finding Lift ----------

type awsGuardDutyHighFinding struct{}

func (awsGuardDutyHighFinding) ID() string { return "aws-guardduty-high-finding" }

func (awsGuardDutyHighFinding) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventAWSGuardDutyFinding}}
}

func guardDutyFindingSeverity(e model.Event) (string, float64, bool, bool) {
	rawScore := strings.TrimSpace(e.Extra["severity_score"])
	if rawScore != "" {
		if score, err := strconv.ParseFloat(rawScore, 64); err == nil {
			if score < 7.0 {
				return "", score, true, false
			}
			if score >= 8.0 {
				return model.SeverityCritical, score, true, true
			}
			return model.SeverityHigh, score, true, true
		}
	}
	switch strings.ToLower(strings.TrimSpace(e.Extra["severity_band"])) {
	case "critical":
		return model.SeverityCritical, 0, false, true
	case "high":
		return model.SeverityHigh, 0, false, true
	default:
		return "", 0, false, false
	}
}

func (r awsGuardDutyHighFinding) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventAWSGuardDutyFinding) {
		sev, score, hasScore, ok := guardDutyFindingSeverity(e)
		if !ok {
			continue
		}

		findingType := strings.TrimSpace(e.Extra["finding_type"])
		gdTitle := strings.TrimSpace(e.Extra["title"])
		gdDesc := strings.TrimSpace(e.Extra["description"])
		findingID := strings.TrimSpace(e.Extra["finding_id"])
		acct := orUnknown(cloudAWSAccount(e))
		region := strings.TrimSpace(e.Extra["aws_region"])
		resType := strings.TrimSpace(e.Extra["resource_type"])
		instID := strings.TrimSpace(e.Extra["instance_id"])
		principal := strings.TrimSpace(firstNonEmptyStr(e.Extra["principal"], e.User))
		remoteIP := strings.TrimSpace(firstNonEmptyStr(e.Extra["remote_ip"], e.NetworkSource))
		actionType := strings.TrimSpace(e.Extra["action_type"])

		var meta []string
		meta = append(meta, "account="+clipText(redactCloudPreview(acct), 32))
		if region != "" {
			meta = append(meta, "region="+clipText(redactCloudPreview(region), 32))
		}
		if hasScore {
			meta = append(meta, fmt.Sprintf("score=%.1f", score))
		} else if band := strings.TrimSpace(e.Extra["severity_band"]); band != "" {
			meta = append(meta, "band="+clipText(redactCloudPreview(band), 16))
		}
		if findingID != "" {
			meta = append(meta, "finding_id="+clipText(redactCloudPreview(findingID), 64))
		}
		if resType != "" {
			meta = append(meta, "resource="+clipText(redactCloudPreview(resType), 48))
		}
		if instID != "" {
			meta = append(meta, "instance="+clipText(redactCloudPreview(instID), 48))
		}
		if principal != "" {
			meta = append(meta, "principal="+clipText(redactCloudPreview(principal), 120))
		}
		if remoteIP != "" {
			meta = append(meta, "remote_ip="+clipText(redactCloudPreview(remoteIP), 64))
		}
		if actionType != "" {
			meta = append(meta, "action="+clipText(redactCloudPreview(actionType), 48))
		}

		headline := firstNonEmptyStr(findingType, gdTitle, "GuardDuty high-severity alert")
		title := fmt.Sprintf("AWS GuardDuty %s finding: %s", strings.ToUpper(sev), clipText(redactCloudPreview(headline), 120))

		detailNote := ""
		if gdTitle != "" {
			detailNote += fmt.Sprintf(" Title: %q.", clipText(redactCloudPreview(gdTitle), 180))
		}
		if gdDesc != "" {
			detailNote += fmt.Sprintf(" Detail: %q.", clipText(redactCloudPreview(gdDesc), 300))
		}

		desc := fmt.Sprintf(
			"AWS GuardDuty reported a %s finding (%s)%s (%s).%s",
			strings.ToUpper(sev),
			clipText(redactCloudPreview(orUnknown(findingType)), 120),
			formatEventSpan(e, e),
			strings.Join(meta, ", "),
			detailNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1078.004"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}
