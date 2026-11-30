package detect

import (
	"fmt"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/procclass"
)

func windowsWave4Rules() []Rule {
	return []Rule{
		adSYSVOLGPOSuspiciousPolicyRule{},
		adNTDSSuspiciousAccountConfigRule{},
	}
}

// ---------- Rule 1: ad-sysvol-gpo-suspicious-policy ----------

type adSYSVOLGPOSuspiciousPolicyRule struct{}

func (adSYSVOLGPOSuspiciousPolicyRule) ID() string { return "ad-sysvol-gpo-suspicious-policy" }

func (adSYSVOLGPOSuspiciousPolicyRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventGPOPolicyEntry}}
}

var (
	gpoHighRiskPrivileges = map[string]bool{
		"sedebugprivilege":            true,
		"setakeownershipprivilege":    true,
		"seloaddriverprivilege":       true,
		"seenabledelegationprivilege": true,
		"sebackupprivilege":           true,
		"serestoreprivilege":          true,
		"seimpersonateprivilege":      true,
	}
	gpoScriptRiskTokens = []string{
		"powershell", "pwsh", "cmd.exe", "cmd /c", "mshta", "rundll32",
		"regsvr32", "wscript", "cscript", "certutil", "bitsadmin",
		"-enc", "-encodedcommand", "downloadstring", "invoke-expression",
		"iex ", "http://", "https://", "net localgroup", "net user",
	}
)

func (r adSYSVOLGPOSuspiciousPolicyRule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventGPOPolicyEntry) {
		kind := e.Extra["gpo_file_kind"]
		gpoGUID := orDash(e.Extra["gpo_guid"])

		// 1. MS14-025 GPP cpassword credential exposure -> CRITICAL.
		if e.Extra["gpp_has_cpassword"] == "true" {
			title := fmt.Sprintf("Active Directory GPP cpassword credential exposure (MS14-025) in GPO %s", gpoGUID)
			desc := fmt.Sprintf(
				"SYSVOL Group Policy Preferences file %s (GPO %s, item %q, user %q) contains an embedded cpassword attribute (MS14-025). "+
					"GPP cpassword values are encrypted with a publicly documented AES key and allow any authenticated domain user to recover the credential.",
				orDash(e.Extra["gpo_source_path"]), gpoGUID, orDash(e.Extra["policy_key"]), orDash(e.Extra["gpp_run_as"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh,
				desc, []string{"T1552.006", "T1484.001"}, []model.Event{e}))
			continue
		}

		switch kind {
		case "registry_pol":
			keyLower := strings.ToLower(e.Extra["policy_key"])
			valLower := strings.ToLower(e.Extra["policy_value"])
			dataLower := strings.ToLower(strings.TrimSpace(e.Extra["policy_data"]))

			reason := ""
			techs := []string{"T1484.001"}
			switch {
			case strings.Contains(keyLower, `\windows defender`) &&
				(valLower == "disableantispyware" || valLower == "disablerealtimemonitoring" || valLower == "disablebehaviormonitoring" || valLower == "disableioavprotection") &&
				dataLower == "1":
				reason = fmt.Sprintf("disables Windows Defender protection (%s=%s)", e.Extra["policy_value"], e.Extra["policy_data"])
				techs = append(techs, "T1562.001")
			case strings.Contains(keyLower, `\windows defender\exclusions\`):
				reason = fmt.Sprintf("adds Windows Defender exclusion (%s=%s)", e.Extra["policy_value"], e.Extra["policy_data"])
				techs = append(techs, "T1562.001")
			case strings.Contains(keyLower, `\securityproviders\wdigest`) && valLower == "uselogoncredential" && dataLower == "1":
				reason = "enables WDigest cleartext credential caching (UseLogonCredential=1)"
				techs = append(techs, "T1003.001")
			case strings.Contains(keyLower, `\policies\system`) && valLower == "localaccounttokenfilterpolicy" && dataLower == "1":
				reason = "disables UAC remote restrictions (LocalAccountTokenFilterPolicy=1)"
				techs = append(techs, "T1112")
			case strings.Contains(keyLower, `\currentversion\run`) && dataLower != "":
				reason = fmt.Sprintf("deploys Run key persistence (%s=%s)", e.Extra["policy_value"], e.Extra["policy_data"])
				techs = append(techs, "T1547.001")
			}
			if reason != "" {
				title := fmt.Sprintf("Suspicious SYSVOL GPO Registry.pol setting in GPO %s", gpoGUID)
				desc := fmt.Sprintf(
					"SYSVOL Registry.pol (%s, GPO %s) %s via %s.",
					orDash(e.Extra["gpo_source_path"]), gpoGUID, reason, orDash(e.RegistryPath))
				findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
					desc, techs, []model.Event{e}))
			}

		case "gpttmpl_inf":
			secLower := strings.ToLower(e.Extra["inf_section"])
			keyLower := strings.ToLower(e.Extra["policy_key"])
			data := strings.TrimSpace(e.Extra["policy_data"])
			dataLower := strings.ToLower(data)

			if secLower == "privilege rights" && gpoHighRiskPrivileges[keyLower] {
				// Stock Windows grants SeDebugPrivilege / SeBackupPrivilege / etc. to *S-1-5-32-544 (Administrators)
				// and *S-1-5-32-551 (Backup Operators) or *S-1-5-6 (Service). Flag only when additional principals are granted.
				if hasNonStockPrivilegeTrustee(data) {
					title := fmt.Sprintf("GPO Security Template grants %s to non-default principal (%s)", e.Extra["policy_key"], gpoGUID)
					desc := fmt.Sprintf(
						"SYSVOL GptTmpl.inf (%s, GPO %s) assigns %s = %q. Granting high-impact user rights to non-administrator principals enables domain-wide privilege escalation.",
						orDash(e.Extra["gpo_source_path"]), gpoGUID, e.Extra["policy_key"], data)
					findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceMedium,
						desc, []string{"T1484.001", "T1098"}, []model.Event{e}))
				}
			} else if secLower == "group membership" && strings.Contains(keyLower, "s-1-5-32-544") && strings.Contains(keyLower, "__members") {
				if dataLower != "" && dataLower != "*s-1-5-32-544" {
					title := fmt.Sprintf("GPO Restricted Groups modifies local Administrators membership (%s)", gpoGUID)
					desc := fmt.Sprintf(
						"SYSVOL GptTmpl.inf (%s, GPO %s) sets local Administrators Restricted Group membership (%s = %q).",
						orDash(e.Extra["gpo_source_path"]), gpoGUID, e.Extra["policy_key"], data)
					findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceMedium,
						desc, []string{"T1484.001", "T1098"}, []model.Event{e}))
				}
			}

		case "gpp_xml", "scripts_ini":
			cmd := strings.TrimSpace(firstNonEmpty(e.CommandLine, e.Extra["gpp_command"], e.Extra["policy_data"]))
			if cmd == "" {
				continue
			}
			cmdLower := strings.ToLower(cmd)
			suspicious := procclass.HasSuspiciousPath(cmd)
			if !suspicious {
				for _, tok := range gpoScriptRiskTokens {
					if strings.Contains(cmdLower, tok) {
						suspicious = true
						break
					}
				}
			}
			if suspicious {
				title := fmt.Sprintf("Suspicious GPO task/script execution in GPO %s (%s)", gpoGUID, kind)
				desc := fmt.Sprintf(
					"SYSVOL %s (%s, GPO %s, item %q) configures execution of %q across domain-joined targets.",
					kind, orDash(e.Extra["gpo_source_path"]), gpoGUID, orDash(e.Extra["policy_key"]), cmd)
				findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
					desc, []string{"T1484.001", "T1053.005"}, []model.Event{e}))
			}
		}
	}
	return findings
}

func hasNonStockPrivilegeTrustee(val string) bool {
	stock := map[string]bool{
		"*s-1-5-32-544":  true, // Administrators
		"*s-1-5-32-551":  true, // Backup Operators
		"*s-1-5-6":       true, // Service
		"*s-1-5-19":      true, // Local Service
		"*s-1-5-20":      true, // Network Service
		"*s-1-5-18":      true, // Local System
		"administrators": true,
	}
	for _, part := range strings.Split(val, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p == "" {
			continue
		}
		if !stock[p] {
			return true
		}
	}
	return false
}

// ---------- Rule 2: ad-ntds-suspicious-account-config ----------

type adNTDSSuspiciousAccountConfigRule struct{}

func (adNTDSSuspiciousAccountConfigRule) ID() string { return "ad-ntds-suspicious-account-config" }

func (adNTDSSuspiciousAccountConfigRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventADAccountRecord}}
}

func (r adNTDSSuspiciousAccountConfigRule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventADAccountRecord) {
		sam := firstNonEmpty(e.Extra["sam_account_name"], e.User)
		disabled := e.Extra["account_disabled"] == "true"
		isDC := e.Extra["is_dc"] == "true"
		isComputer := e.Extra["is_computer"] == "true"

		// 1. sIDHistory populated -> CRITICAL (T1134.005).
		if e.Extra["has_sid_history"] == "true" {
			title := fmt.Sprintf("NTDS.dit account %s carries sIDHistory (%s)", sam, orDash(e.Extra["sid_history"]))
			desc := fmt.Sprintf(
				"Offline NTDS.dit audit found sIDHistory=%q on Active Directory principal %s (SID: %s). "+
					"Privileged SIDs in sIDHistory grant stealthy persistence and cross-domain privilege escalation.",
				orDash(e.Extra["sid_history"]), sam, orDash(e.Extra["object_sid"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityCritical, model.ConfidenceHigh,
				desc, []string{"T1134.005"}, []model.Event{e}))
		}

		// 2. Shadow Credentials (msDS-KeyCredentialLink) -> HIGH (T1556.006).
		if e.Extra["has_shadow_credentials"] == "true" {
			title := fmt.Sprintf("NTDS.dit account %s has Shadow Credentials (msDS-KeyCredentialLink)", sam)
			desc := fmt.Sprintf(
				"Offline NTDS.dit audit found a populated msDS-KeyCredentialLink attribute on principal %s (SID: %s), enabling PKINIT Kerberos authentication without the account password.",
				sam, orDash(e.Extra["object_sid"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
				desc, []string{"T1556.006", "T1098"}, []model.Event{e}))
		}

		// 3. RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity) -> HIGH (T1134.001).
		if e.Extra["has_rbcd"] == "true" {
			title := fmt.Sprintf("NTDS.dit principal %s has RBCD configured (msDS-AllowedToActOnBehalfOfOtherIdentity)", sam)
			desc := fmt.Sprintf(
				"Offline NTDS.dit audit found Resource-Based Constrained Delegation configured on %s (SID: %s), permitting S4U2Self/S4U2Proxy user impersonation.",
				sam, orDash(e.Extra["object_sid"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
				desc, []string{"T1134.001", "T1098"}, []model.Event{e}))
		}

		if disabled {
			continue
		}

		// 4. AS-REP Roastable (DONT_REQ_PREAUTH) on enabled account -> HIGH (T1558.004).
		if e.Extra["dont_req_preauth"] == "true" {
			title := fmt.Sprintf("NTDS.dit enabled account %s has DONT_REQ_PREAUTH (AS-REP Roastable)", sam)
			desc := fmt.Sprintf(
				"Offline NTDS.dit audit found Kerberos pre-authentication disabled (DONT_REQ_PREAUTH) on enabled principal %s (SID: %s, UAC: %s).",
				sam, orDash(e.Extra["object_sid"]), orDash(e.Extra["uac_flags"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
				desc, []string{"T1558.004"}, []model.Event{e}))
		}

		// 5. Unconstrained Delegation (TRUSTED_FOR_DELEGATION) on non-DC enabled account -> HIGH (T1134.001).
		if e.Extra["trusted_for_delegation"] == "true" && !isDC {
			title := fmt.Sprintf("NTDS.dit non-DC principal %s has Unconstrained Delegation (TRUSTED_FOR_DELEGATION)", sam)
			desc := fmt.Sprintf(
				"Offline NTDS.dit audit found TRUSTED_FOR_DELEGATION on non-Domain-Controller principal %s (SID: %s). "+
					"Compromising a host with Unconstrained Delegation allows harvesting TGTs of authenticating Domain Admins.",
				sam, orDash(e.Extra["object_sid"]))
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityHigh, model.ConfidenceHigh,
				desc, []string{"T1134.001"}, []model.Event{e}))
		}

		// 6. Privileged Kerberoastable user account (adminCount=1 + SPN on non-computer, non-krbtgt user) -> MEDIUM (T1558.003).
		if !isComputer && !strings.EqualFold(sam, "krbtgt") && e.Extra["admin_count"] == "1" && e.Extra["spn_list"] != "" {
			title := fmt.Sprintf("NTDS.dit privileged user %s is Kerberoastable (adminCount=1 + SPN)", sam)
			desc := fmt.Sprintf(
				"Offline NTDS.dit audit found protected/privileged user account %s (adminCount=1) carrying SPN(s) %q, exposing it to Kerberoasting.",
				sam, e.Extra["spn_list"])
			findings = append(findings, newFinding(e.CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceMedium,
				desc, []string{"T1558.003"}, []model.Event{e}))
		}
	}
	return findings
}
