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

// Cloud Forensics Wave 3 (GCP & Google Workspace) local event type constants
// matching the shared parser/ingestion contract byte-for-byte so
// internal/detect compiles and tests independently of parser packages.
const (
	eventGCPAuditEntry   = "gcp_audit_event"
	eventGWorkspaceEntry = "gworkspace_audit_event"
)

func cloudGCPGWSRules() []Rule {
	return []Rule{
		gcpServiceAccountKeyCreated{},
		gcpIAMPolicyPrivilegeEscalation{},
		gcpAuditSinkOrLoggingTamper{},
		gcpSecretManagerOrGCSExfil{},
		gcpGCEMetadataSSHKeyPersistence{},
		gwsOAuthTokenAbuse{},
		gwsDriveExternalMassShare{},
	}
}

// GCP and Google Workspace credential/token redaction applied alongside
// cmdsem.Redact so OAuth tokens, API keys, service account private keys,
// and embedded passwords never leak into finding text.
var (
	gcpTokenSecretRe = regexp.MustCompile(`(?i)\b(ya29\.[0-9A-Za-z\-_.]+|AIza[0-9A-Za-z\-_]{20,}|1//[0-9A-Za-z\-_]{20,})\b`)
	gcpJSONKeyRe     = regexp.MustCompile(`(?i)("(?:private_key|privateKeyData|oauth_token|token)"\s*:\s*")((?:[^"\\]|\\.)*)(")`)
)

func redactCloudGCPPreview(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = gcpTokenSecretRe.ReplaceAllString(s, "<redacted>")
	s = gcpJSONKeyRe.ReplaceAllString(s, `${1}<redacted>${3}`)
	s = cloudJSONSecretRe.ReplaceAllString(s, `${1}<redacted>${3}`)
	s = cloudKVSecretRe.ReplaceAllString(s, `${1}=<redacted>`)
	return cmdsem.Redact(s)
}

func isGCPAuditSuccess(e model.Event) bool {
	code := strings.TrimSpace(e.Extra["status_code"])
	return code == "" || code == "0"
}

func gcpMethodMatches(method string, targets ...string) bool {
	low := strings.ToLower(strings.TrimSpace(method))
	if low == "" {
		return false
	}
	for _, target := range targets {
		t := strings.ToLower(strings.TrimSpace(target))
		if t == "" {
			continue
		}
		if low == t || strings.HasSuffix(low, "."+t) {
			return true
		}
	}
	return false
}

func splitCloudListTokens(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', ';', ' ', '\t', '\n', '\r', '[', ']', '"', '\'':
			return true
		default:
			return false
		}
	})
}

func gcpProject(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["project_id"], e.Host))
}

func gcpPrincipal(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["principal_email"], e.User))
}

func gcpCallerIP(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["caller_ip"], e.NetworkSource))
}

func gcpMeta(e model.Event) string {
	var parts []string
	if proj := gcpProject(e); proj != "" {
		parts = append(parts, "project="+clipText(redactCloudGCPPreview(proj), 64))
	}
	if svc := strings.TrimSpace(e.Extra["service_name"]); svc != "" {
		parts = append(parts, "service="+clipText(redactCloudGCPPreview(svc), 48))
	}
	if principal := gcpPrincipal(e); principal != "" {
		parts = append(parts, "principal="+clipText(redactCloudGCPPreview(principal), 96))
	}
	if ip := gcpCallerIP(e); ip != "" {
		parts = append(parts, "ip="+clipText(redactCloudGCPPreview(ip), 64))
	}
	if ua := strings.TrimSpace(e.Extra["user_agent"]); ua != "" {
		parts = append(parts, "ua="+clipText(redactCloudGCPPreview(ua), 64))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func gwsCustomer(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["customer_id"], e.Host))
}

func gwsActor(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["actor_email"], e.User))
}

func gwsCallerIP(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.Extra["caller_ip"], e.NetworkSource))
}

func gwsMeta(e model.Event) string {
	var parts []string
	if cust := gwsCustomer(e); cust != "" {
		parts = append(parts, "customer="+clipText(redactCloudGCPPreview(cust), 48))
	}
	if app := strings.TrimSpace(e.Extra["application_name"]); app != "" {
		parts = append(parts, "application="+clipText(redactCloudGCPPreview(app), 32))
	}
	if actor := gwsActor(e); actor != "" {
		parts = append(parts, "actor="+clipText(redactCloudGCPPreview(actor), 96))
	}
	if ip := gwsCallerIP(e); ip != "" {
		parts = append(parts, "ip="+clipText(redactCloudGCPPreview(ip), 64))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// ---------- 1. GCP Service Account Key Created ----------

type gcpServiceAccountKeyCreated struct{}

func (gcpServiceAccountKeyCreated) ID() string { return "gcp-service-account-key-created" }

func (gcpServiceAccountKeyCreated) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventGCPAuditEntry}}
}

func (r gcpServiceAccountKeyCreated) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventGCPAuditEntry) {
		if !isGCPAuditSuccess(e) {
			continue
		}
		method := strings.TrimSpace(e.Extra["method_name"])
		if !gcpMethodMatches(method, "CreateServiceAccountKey") {
			continue
		}

		resource := clipText(redactCloudGCPPreview(orUnknown(e.Extra["resource_name"])), 120)
		reqNote := ""
		if req := strings.TrimSpace(e.Extra["request_summary"]); req != "" {
			reqNote = fmt.Sprintf(" Request summary: %q.", clipText(redactCloudGCPPreview(req), 220))
		}

		title := fmt.Sprintf("GCP service account key created for %s", clipText(resource, 64))
		desc := fmt.Sprintf(
			"GCP Cloud Audit Log%s recorded successful %s creating a user-managed key for service account resource %q%s.%s "+
				"Minting long-lived GCP service account JSON/P12 keys bypasses short-lived federation and is a primary cloud persistence technique.",
			formatEventSpan(e, e),
			method,
			resource,
			gcpMeta(e),
			reqNote,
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

// ---------- 2. GCP IAM Policy Privilege Escalation ----------

type gcpIAMPolicyPrivilegeEscalation struct{}

func (gcpIAMPolicyPrivilegeEscalation) ID() string { return "gcp-iam-policy-privilege-escalation" }

func (gcpIAMPolicyPrivilegeEscalation) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventGCPAuditEntry}}
}

var gcpHighPrivRoles = map[string]string{
	"roles/owner":                             "roles/owner",
	"roles/editor":                            "roles/editor",
	"roles/iam.securityadmin":                 "roles/iam.securityAdmin",
	"roles/iam.serviceaccounttokencreator":    "roles/iam.serviceAccountTokenCreator",
	"roles/iam.serviceaccountkeyadmin":        "roles/iam.serviceAccountKeyAdmin",
	"roles/iam.serviceaccountuser":            "roles/iam.serviceAccountUser",
	"roles/resourcemanager.organizationadmin": "roles/resourcemanager.organizationAdmin",
	"roles/resourcemanager.projectiamadmin":   "roles/resourcemanager.projectIamAdmin",
	"roles/compute.admin":                     "roles/compute.admin",
}

func extractGCPHighPrivRoles(raw string) []string {
	matched := map[string]bool{}
	for _, tok := range splitCloudListTokens(raw) {
		if canonical, ok := gcpHighPrivRoles[strings.ToLower(strings.TrimSpace(tok))]; ok {
			matched[canonical] = true
		}
	}
	return sortedKeys(matched)
}

func (r gcpIAMPolicyPrivilegeEscalation) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventGCPAuditEntry) {
		if !isGCPAuditSuccess(e) {
			continue
		}
		method := strings.TrimSpace(e.Extra["method_name"])
		if !gcpMethodMatches(method, "SetIamPolicy") {
			continue
		}
		roles := extractGCPHighPrivRoles(e.Extra["iam_roles_added"])
		if len(roles) == 0 {
			continue
		}

		resource := clipText(redactCloudGCPPreview(orUnknown(firstNonEmptyStr(e.Extra["resource_name"], gcpProject(e)))), 120)
		membersNote := ""
		if members := strings.TrimSpace(e.Extra["iam_members_added"]); members != "" {
			membersNote = fmt.Sprintf(" Added member(s): %q.", clipText(redactCloudGCPPreview(members), 180))
		}
		reqNote := ""
		if req := strings.TrimSpace(e.Extra["request_summary"]); req != "" {
			reqNote = fmt.Sprintf(" Request summary: %q.", clipText(redactCloudGCPPreview(req), 200))
		}

		title := fmt.Sprintf("GCP IAM privilege escalation: %s granted on %s", strings.Join(roles, ", "), clipText(resource, 48))
		desc := fmt.Sprintf(
			"GCP Cloud Audit Log%s recorded successful %s granting high-privilege IAM role(s) [%s] on resource %q%s.%s%s "+
				"Granting administrative or service-account impersonation IAM roles enables full GCP project or organization takeover.",
			formatEventSpan(e, e),
			method,
			strings.Join(roles, ", "),
			resource,
			gcpMeta(e),
			membersNote,
			reqNote,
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

// ---------- 3. GCP Audit Sink or Logging Tamper ----------

type gcpAuditSinkOrLoggingTamper struct{}

func (gcpAuditSinkOrLoggingTamper) ID() string { return "gcp-audit-sink-or-logging-tamper" }

func (gcpAuditSinkOrLoggingTamper) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventGCPAuditEntry}}
}

var gcpLoggingTamperMethods = []struct {
	suffix string
	action string
}{
	{"DeleteSink", "deleted a Cloud Logging export sink"},
	{"UpdateSink", "modified a Cloud Logging export sink"},
	{"DeleteExclusion", "deleted a Cloud Logging exclusion filter"},
	{"CreateExclusion", "created a Cloud Logging exclusion filter that can drop audit telemetry"},
	{"DeleteLog", "deleted a Cloud Logging log stream"},
}

func matchGCPLoggingTamperMethod(method string) (string, bool) {
	for _, entry := range gcpLoggingTamperMethods {
		if gcpMethodMatches(method, entry.suffix) {
			return entry.action, true
		}
	}
	return "", false
}

func (r gcpAuditSinkOrLoggingTamper) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventGCPAuditEntry) {
		method := strings.TrimSpace(e.Extra["method_name"])
		actionDesc, isLogTamper := matchGCPLoggingTamperMethod(method)
		isAuditConfigRemoved := gcpMethodMatches(method, "SetIamPolicy") &&
			strings.EqualFold(strings.TrimSpace(e.Extra["audit_config_removed"]), "true")

		if !isLogTamper && !isAuditConfigRemoved {
			continue
		}
		if isAuditConfigRemoved && !isLogTamper {
			actionDesc = "removed or disabled IAM auditLogConfigs telemetry"
		}

		outcome := "succeeded"
		if !isGCPAuditSuccess(e) {
			outcome = "failed/denied"
			if msg := strings.TrimSpace(e.Extra["status_message"]); msg != "" {
				outcome = fmt.Sprintf("failed/denied (%s)", clipText(redactCloudGCPPreview(msg), 80))
			}
		}

		resource := clipText(redactCloudGCPPreview(orUnknown(firstNonEmptyStr(e.Extra["resource_name"], gcpProject(e)))), 120)
		reqNote := ""
		if req := strings.TrimSpace(e.Extra["request_summary"]); req != "" {
			reqNote = fmt.Sprintf(" Request summary: %q.", clipText(redactCloudGCPPreview(req), 200))
		}

		title := fmt.Sprintf("GCP audit logging tampering: %s on %s", clipText(method, 64), clipText(resource, 48))
		desc := fmt.Sprintf(
			"GCP Cloud Audit Log%s recorded %s (%s) targeting %q%s, which %s.%s "+
				"Tampering with Cloud Logging sinks, exclusion filters, log streams, or IAM auditLogConfigs blinds GCP cloud forensic visibility.",
			formatEventSpan(e, e),
			method,
			outcome,
			resource,
			gcpMeta(e),
			actionDesc,
			reqNote,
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

// ---------- 4. GCP Secret Manager Burst or GCS Public Exposure ----------

type gcpSecretManagerOrGCSExfil struct{}

func (gcpSecretManagerOrGCSExfil) ID() string { return "gcp-secret-manager-or-gcs-exfil" }

func (gcpSecretManagerOrGCSExfil) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventGCPAuditEntry}}
}

const (
	gcpSecretBurstWindow   = 10 * time.Minute
	gcpSecretBurstMinCount = 5
)

func hasGCPPublicIAMMember(raw string) bool {
	for _, tok := range splitCloudListTokens(raw) {
		switch strings.ToLower(strings.TrimSpace(tok)) {
		case "allusers", "allauthenticatedusers":
			return true
		}
	}
	return false
}

func isGCSPublicExposureMethod(method string) bool {
	return gcpMethodMatches(method,
		"storage.setIamPermissions",
		"storage.buckets.setIamPolicy",
		"storage.buckets.update",
	)
}

func (r gcpSecretManagerOrGCSExfil) Evaluate(events []model.Event) []model.Finding {
	type secretGroupKey struct {
		caseID       string
		principalKey string
	}
	type secretGroup struct {
		principalDisplay string
		events           []model.Event
	}

	secretGroups := map[secretGroupKey]*secretGroup{}
	var out []model.Finding

	for _, e := range byType(events, eventGCPAuditEntry) {
		if !isGCPAuditSuccess(e) {
			continue
		}
		method := strings.TrimSpace(e.Extra["method_name"])

		if isGCSPublicExposureMethod(method) {
			isPublic := strings.EqualFold(strings.TrimSpace(e.Extra["public_access"]), "true") ||
				hasGCPPublicIAMMember(e.Extra["iam_members_added"])
			if !isPublic {
				continue
			}

			bucket := clipText(redactCloudGCPPreview(orUnknown(e.Extra["resource_name"])), 120)
			membersNote := ""
			if members := strings.TrimSpace(e.Extra["iam_members_added"]); members != "" {
				membersNote = fmt.Sprintf(" Added member(s): %q.", clipText(redactCloudGCPPreview(members), 160))
			}
			reqNote := ""
			if req := strings.TrimSpace(e.Extra["request_summary"]); req != "" {
				reqNote = fmt.Sprintf(" Request summary: %q.", clipText(redactCloudGCPPreview(req), 200))
			}

			title := fmt.Sprintf("GCP Cloud Storage public bucket exposure via %s on %s", method, clipText(bucket, 48))
			desc := fmt.Sprintf(
				"GCP Cloud Audit Log%s recorded successful %s exposing Cloud Storage bucket %q to public access (public_access/allUsers/allAuthenticatedUsers)%s.%s%s "+
					"Granting anonymous or global authenticated access to GCS buckets enables unauthorized cloud data exfiltration.",
				formatEventSpan(e, e),
				method,
				bucket,
				gcpMeta(e),
				membersNote,
				reqNote,
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1530"}, []model.Event{e},
			))
			continue
		}

		if gcpMethodMatches(method, "AccessSecretVersion") {
			if e.Timestamp.IsZero() {
				continue
			}
			principal := firstNonEmptyStr(gcpPrincipal(e), gcpCallerIP(e))
			if principal == "" {
				continue
			}
			k := secretGroupKey{
				caseID:       e.CaseID,
				principalKey: strings.ToLower(principal),
			}
			g := secretGroups[k]
			if g == nil {
				g = &secretGroup{principalDisplay: principal}
				secretGroups[k] = g
			}
			g.events = append(g.events, e)
		}
	}

	keys := make([]secretGroupKey, 0, len(secretGroups))
	for k := range secretGroups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		return a.principalKey < b.principalKey
	})

	for _, k := range keys {
		g := secretGroups[k]
		for _, burst := range findCloudEventBursts(g.events, gcpSecretBurstWindow, gcpSecretBurstMinCount) {
			first, last := burst[0], burst[len(burst)-1]
			projSet := map[string]bool{}
			secretSet := map[string]bool{}
			for _, ev := range burst {
				if p := gcpProject(ev); p != "" {
					projSet[clipText(redactCloudGCPPreview(p), 64)] = true
				}
				if s := strings.TrimSpace(firstNonEmptyStr(ev.Extra["secret_resource"], ev.Extra["resource_name"])); s != "" {
					secretSet[clipText(redactCloudGCPPreview(s), 96)] = true
				}
			}

			projNote := ""
			if projs := sortedKeys(projSet); len(projs) > 0 {
				if len(projs) > 6 {
					projs = append(projs[:6], fmt.Sprintf("(+%d more)", len(projs)-6))
				}
				projNote = " Project(s): " + strings.Join(projs, ", ") + "."
			}
			secretNote := ""
			if secrets := sortedKeys(secretSet); len(secrets) > 0 {
				if len(secrets) > 8 {
					secrets = append(secrets[:8], fmt.Sprintf("(+%d more)", len(secrets)-8))
				}
				secretNote = " Secret resource(s): " + strings.Join(secrets, ", ") + "."
			}

			principalDisplay := clipText(redactCloudGCPPreview(g.principalDisplay), 96)
			title := fmt.Sprintf("GCP Secret Manager bulk retrieval burst: %d calls by %s", len(burst), clipText(principalDisplay, 48))
			desc := fmt.Sprintf(
				"GCP Secret Manager recorded %d successful AccessSecretVersion calls by %q%s (within a 10-minute window).%s%s "+
					"Rapid bulk retrieval of Secret Manager payloads indicates automated cloud credential harvesting.",
				len(burst),
				principalDisplay,
				formatEventSpan(first, last),
				projNote,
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

// ---------- 5. GCP GCE Metadata SSH Key or Startup Script Persistence ----------

type gcpGCEMetadataSSHKeyPersistence struct{}

func (gcpGCEMetadataSSHKeyPersistence) ID() string { return "gcp-gce-metadata-sshkey-persistence" }

func (gcpGCEMetadataSSHKeyPersistence) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventGCPAuditEntry}}
}

var (
	gcpRiskyMetadataCanonical = map[string]string{
		"ssh-keys":                   "ssh-keys",
		"sshkeys":                    "sshKeys",
		"startup-script":             "startup-script",
		"startup-script-url":         "startup-script-url",
		"windows-startup-script-ps1": "windows-startup-script-ps1",
	}
	gcpRiskyMetadataRe = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_-])(windows-startup-script-ps1|startup-script-url|startup-script|ssh-keys|sshkeys)(?:$|[^a-z0-9_-])`)
)

func extractGCERiskyMetadataKeys(metadataKeys, requestSummary string) []string {
	matched := map[string]bool{}
	for _, tok := range splitCloudListTokens(metadataKeys) {
		if canonical, ok := gcpRiskyMetadataCanonical[strings.ToLower(strings.TrimSpace(tok))]; ok {
			matched[canonical] = true
		}
	}
	if strings.TrimSpace(requestSummary) != "" {
		for _, m := range gcpRiskyMetadataRe.FindAllStringSubmatch(requestSummary, -1) {
			if len(m) >= 2 {
				if canonical, ok := gcpRiskyMetadataCanonical[strings.ToLower(strings.TrimSpace(m[1]))]; ok {
					matched[canonical] = true
				}
			}
		}
	}
	return sortedKeys(matched)
}

func (r gcpGCEMetadataSSHKeyPersistence) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventGCPAuditEntry) {
		if !isGCPAuditSuccess(e) {
			continue
		}
		method := strings.TrimSpace(e.Extra["method_name"])
		if !gcpMethodMatches(method, "setMetadata", "setCommonInstanceMetadata") {
			continue
		}

		keys := extractGCERiskyMetadataKeys(e.Extra["metadata_keys"], e.Extra["request_summary"])
		if len(keys) == 0 {
			continue
		}

		resource := clipText(redactCloudGCPPreview(orUnknown(firstNonEmptyStr(e.Extra["resource_name"], gcpProject(e)))), 120)
		reqNote := ""
		if req := strings.TrimSpace(e.Extra["request_summary"]); req != "" {
			reqNote = fmt.Sprintf(" Request summary: %q.", clipText(redactCloudGCPPreview(req), 220))
		}

		title := fmt.Sprintf("GCP Compute Engine metadata persistence (%s) on %s", strings.Join(keys, ", "), clipText(resource, 48))
		desc := fmt.Sprintf(
			"GCP Cloud Audit Log%s recorded successful %s injecting sensitive GCE metadata key(s) [%s] on %q%s.%s "+
				"Modifying instance or project-wide ssh-keys or startup-script metadata provides root-level VM persistence and lateral movement without direct OS credentials.",
			formatEventSpan(e, e),
			method,
			strings.Join(keys, ", "),
			resource,
			gcpMeta(e),
			reqNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1098.004"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 6. Google Workspace OAuth Token Abuse ----------

type gwsOAuthTokenAbuse struct{}

func (gwsOAuthTokenAbuse) ID() string { return "gws-oauth-token-abuse" }

func (gwsOAuthTokenAbuse) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventGWorkspaceEntry}}
}

var gwsFirstPartyGoogleApps = map[string]bool{
	"google chrome":    true,
	"google workspace": true,
	"gmail":            true,
	"google drive":     true,
	"google calendar":  true,
	"android":          true,
	"ios":              true,
}

var gwsSensitiveOAuthScopes = []string{
	"mail.google.com",
	"gmail.readonly",
	"gmail.modify",
	"gmail.send",
	"auth/drive",
	"auth/admin.directory",
	"auth/cloud-platform",
	"auth/ediscovery",
}

func extractGWSSensitiveScopes(raw string) []string {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" {
		return nil
	}
	matched := map[string]bool{}
	for _, scope := range gwsSensitiveOAuthScopes {
		if strings.Contains(low, scope) {
			matched[scope] = true
		}
	}
	return sortedKeys(matched)
}

func (r gwsOAuthTokenAbuse) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventGWorkspaceEntry) {
		if !strings.EqualFold(strings.TrimSpace(e.Extra["application_name"]), "token") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(e.Extra["event_name"]), "authorize") {
			continue
		}

		appNameRaw := strings.TrimSpace(e.Extra["app_name"])
		if appNameRaw != "" && gwsFirstPartyGoogleApps[strings.ToLower(appNameRaw)] {
			continue
		}

		scopesRaw := strings.TrimSpace(e.Extra["oauth_scopes"])
		matchedScopes := extractGWSSensitiveScopes(scopesRaw)
		if len(matchedScopes) == 0 {
			continue
		}

		appDisplay := clipText(redactCloudGCPPreview(orUnknown(firstNonEmptyStr(appNameRaw, e.Extra["client_id"]))), 80)
		clientNote := ""
		if cid := strings.TrimSpace(e.Extra["client_id"]); cid != "" {
			clientNote = fmt.Sprintf(" Client ID: %q.", clipText(redactCloudGCPPreview(cid), 96))
		}
		scopeNote := fmt.Sprintf(" Granted scopes: %q.", clipText(redactCloudGCPPreview(scopesRaw), 220))
		paramsNote := ""
		if ps := strings.TrimSpace(e.Extra["params_summary"]); ps != "" {
			paramsNote = fmt.Sprintf(" Parameters: %q.", clipText(redactCloudGCPPreview(ps), 200))
		}

		title := fmt.Sprintf("Google Workspace high-risk OAuth token grant to %s", clipText(appDisplay, 48))
		desc := fmt.Sprintf(
			"Google Workspace Token Audit%s recorded OAuth authorize granting broad sensitive scope(s) [%s] to third-party/unrecognized app %q%s.%s%s%s "+
				"Illicit OAuth token grants give persistent, password- and MFA-independent access to Gmail, Google Drive, Workspace Directory, Cloud Platform, or Vault eDiscovery.",
			formatEventSpan(e, e),
			strings.Join(matchedScopes, ", "),
			appDisplay,
			gwsMeta(e),
			clientNote,
			scopeNote,
			paramsNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1528"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 7. Google Workspace Drive External Mass Share or Download ----------

type gwsDriveExternalMassShare struct{}

func (gwsDriveExternalMassShare) ID() string { return "gws-drive-external-mass-share" }

func (gwsDriveExternalMassShare) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventGWorkspaceEntry}}
}

const (
	gwsDriveBurstWindow        = 10 * time.Minute
	gwsDriveShareBurstMinCount = 5
	gwsDriveDownloadMinDocs    = 20
	gwsDriveDownloadMinEvents  = 25
)

func isGWSDriveExternalVisibility(vis string) bool {
	low := strings.ToLower(strings.TrimSpace(vis))
	if low == "" {
		return false
	}
	for _, marker := range []string{"public", "people_with_link", "external", "shared_externally"} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func isGWSDriveVisibilityEvent(eventName string) bool {
	switch strings.ToLower(strings.TrimSpace(eventName)) {
	case "change_document_visibility", "change_user_access", "change_document_access_scope":
		return true
	default:
		return false
	}
}

func gwsDriveDocKey(e model.Event) string {
	return strings.ToLower(strings.TrimSpace(e.Extra["doc_id"]))
}

func findGWSDriveDownloadBursts(evs []model.Event, window time.Duration, minDistinctDocs, minEvents int) [][]model.Event {
	if len(evs) < minDistinctDocs && len(evs) < minEvents {
		return nil
	}
	sortCloudEventsByTimeID(evs)

	var bursts [][]model.Event
	for i := 0; i < len(evs); {
		j := i
		for j < len(evs) && evs[j].Timestamp.Sub(evs[i].Timestamp) <= window {
			j++
		}
		dist := countDistinctNonEmpty(evs[i:j], gwsDriveDocKey)
		if dist < minDistinctDocs && (j-i) < minEvents {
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
			candDist := countDistinctNonEmpty(evs[cand:end], gwsDriveDocKey)
			if (end-cand) > (bestJ-bestI) || ((end-cand) == (bestJ-bestI) && candDist > bestDist) {
				bestI, bestJ, bestDist = cand, end, candDist
			}
		}

		bursts = append(bursts, evs[bestI:bestJ])
		i = bestJ
	}
	return bursts
}

func (r gwsDriveExternalMassShare) Evaluate(events []model.Event) []model.Finding {
	type driveGroupKey struct {
		caseID      string
		customerKey string
		actorKey    string
	}
	type driveGroup struct {
		customerDisplay string
		actorDisplay    string
		events          []model.Event
	}

	shareGroups := map[driveGroupKey]*driveGroup{}
	dlGroups := map[driveGroupKey]*driveGroup{}

	addToGroup := func(m map[driveGroupKey]*driveGroup, e model.Event) {
		actor := firstNonEmptyStr(gwsActor(e), gwsCallerIP(e))
		if actor == "" {
			return
		}
		cust := gwsCustomer(e)
		custKey := strings.ToLower(cust)
		if custKey == "" {
			custKey = "\x00" + e.CollectionID
		}
		k := driveGroupKey{
			caseID:      e.CaseID,
			customerKey: custKey,
			actorKey:    strings.ToLower(actor),
		}
		g := m[k]
		if g == nil {
			g = &driveGroup{customerDisplay: cust, actorDisplay: actor}
			m[k] = g
		}
		g.events = append(g.events, e)
	}

	for _, e := range byType(events, eventGWorkspaceEntry) {
		if e.Timestamp.IsZero() {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(e.Extra["application_name"]), "drive") {
			continue
		}
		evName := strings.TrimSpace(e.Extra["event_name"])
		if isGWSDriveVisibilityEvent(evName) && isGWSDriveExternalVisibility(e.Extra["visibility"]) {
			addToGroup(shareGroups, e)
			continue
		}
		if strings.EqualFold(evName, "download") {
			addToGroup(dlGroups, e)
		}
	}

	sortDriveKeys := func(m map[driveGroupKey]*driveGroup) []driveGroupKey {
		keys := make([]driveGroupKey, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := keys[i], keys[j]
			if a.caseID != b.caseID {
				return a.caseID < b.caseID
			}
			if a.customerKey != b.customerKey {
				return a.customerKey < b.customerKey
			}
			return a.actorKey < b.actorKey
		})
		return keys
	}

	formatDocSamples := func(burst []model.Event) string {
		sampleSet := map[string]bool{}
		for _, ev := range burst {
			label := strings.TrimSpace(firstNonEmptyStr(ev.Extra["doc_title"], ev.Extra["doc_id"]))
			if label != "" {
				sampleSet[clipText(redactCloudGCPPreview(label), 80)] = true
			}
		}
		samples := sortedKeys(sampleSet)
		if len(samples) > 8 {
			samples = append(samples[:8], fmt.Sprintf("(+%d more)", len(samples)-8))
		}
		if len(samples) == 0 {
			return ""
		}
		return " Sample document(s): " + strings.Join(samples, ", ") + "."
	}

	var out []model.Finding

	// Pattern (a): Burst of >= 5 external/public visibility changes within 10 minutes.
	for _, k := range sortDriveKeys(shareGroups) {
		g := shareGroups[k]
		for _, burst := range findCloudEventBursts(g.events, gwsDriveBurstWindow, gwsDriveShareBurstMinCount) {
			first, last := burst[0], burst[len(burst)-1]
			visSet := map[string]bool{}
			for _, ev := range burst {
				if v := strings.TrimSpace(ev.Extra["visibility"]); v != "" {
					visSet[clipText(redactCloudGCPPreview(v), 48)] = true
				}
			}
			visNote := ""
			if visList := sortedKeys(visSet); len(visList) > 0 {
				visNote = " Visibility setting(s): " + strings.Join(visList, ", ") + "."
			}

			custDisplay := clipText(redactCloudGCPPreview(orUnknown(g.customerDisplay)), 48)
			actorDisplay := clipText(redactCloudGCPPreview(g.actorDisplay), 96)
			title := fmt.Sprintf("Google Drive external/public mass share burst: %d events by %s", len(burst), clipText(actorDisplay, 48))
			desc := fmt.Sprintf(
				"Google Workspace customer %q recorded %d Drive external/public visibility change event(s) by %q%s (within a 10-minute window).%s%s "+
					"Rapidly exposing multiple Drive documents to public, link-accessible, or external audiences indicates cloud data exfiltration or unauthorized staging.",
				custDisplay,
				len(burst),
				actorDisplay,
				formatEventSpan(first, last),
				visNote,
				formatDocSamples(burst),
			)
			out = append(out, newFinding(
				k.caseID, r.ID(), title,
				model.SeverityHigh, model.ConfidenceHigh, desc,
				[]string{"T1530"}, capEvents(burst),
			))
		}
	}

	// Pattern (b): Mass Drive download burst (>= 20 distinct doc_id or >= 25 downloads within 10 minutes).
	for _, k := range sortDriveKeys(dlGroups) {
		g := dlGroups[k]
		for _, burst := range findGWSDriveDownloadBursts(g.events, gwsDriveBurstWindow, gwsDriveDownloadMinDocs, gwsDriveDownloadMinEvents) {
			first, last := burst[0], burst[len(burst)-1]
			distinctDocs := countDistinctNonEmpty(burst, gwsDriveDocKey)

			custDisplay := clipText(redactCloudGCPPreview(orUnknown(g.customerDisplay)), 48)
			actorDisplay := clipText(redactCloudGCPPreview(g.actorDisplay), 96)
			title := fmt.Sprintf("Google Drive mass download burst: %d downloads (%d distinct docs) by %s", len(burst), distinctDocs, clipText(actorDisplay, 48))
			desc := fmt.Sprintf(
				"Google Workspace customer %q recorded %d Drive download event(s) spanning %d distinct document ID(s) by %q%s (within a 10-minute window).%s "+
					"Rapid bulk Google Drive downloads strongly indicate cloud repository data exfiltration.",
				custDisplay,
				len(burst),
				distinctDocs,
				actorDisplay,
				formatEventSpan(first, last),
				formatDocSamples(burst),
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
