package detect

import (
	"testing"

	"tracefall/internal/model"
)

func TestWindowsWave4Rules(t *testing.T) {
	t.Run("ad-sysvol-gpo-suspicious-policy positive and stock baseline ignored", func(t *testing.T) {
		r := adSYSVOLGPOSuspiciousPolicyRule{}
		events := []model.Event{
			// Positive CRITICAL: MS14-025 cpassword
			{
				ID: "1", CaseID: "c1", EventType: model.EventGPOPolicyEntry,
				Extra: map[string]string{
					"gpo_file_kind":     "gpp_xml",
					"gpo_guid":          "{11111111-2222-3333-4444-555555555555}",
					"gpp_has_cpassword": "true",
					"policy_key":        "LocalAdmin",
				},
			},
			// Positive HIGH: Registry.pol disabling Defender
			{
				ID: "2", CaseID: "c1", EventType: model.EventGPOPolicyEntry,
				RegistryPath: `Software\Policies\Microsoft\Windows Defender\DisableAntiSpyware`,
				Extra: map[string]string{
					"gpo_file_kind": "registry_pol",
					"gpo_guid":      "{11111111-2222-3333-4444-555555555555}",
					"policy_key":    `Software\Policies\Microsoft\Windows Defender`,
					"policy_value":  "DisableAntiSpyware",
					"policy_data":   "1",
				},
			},
			// Positive HIGH: GptTmpl.inf granting SeDebugPrivilege to non-admin SID
			{
				ID: "3", CaseID: "c1", EventType: model.EventGPOPolicyEntry,
				Extra: map[string]string{
					"gpo_file_kind": "gpttmpl_inf",
					"inf_section":   "Privilege Rights",
					"policy_key":    "SeDebugPrivilege",
					"policy_data":   "*S-1-5-32-544,*S-1-5-21-100-200-300-1105",
				},
			},
			// Anti-FP: Stock Windows SeDebugPrivilege = *S-1-5-32-544 only
			{
				ID: "4", CaseID: "c1", EventType: model.EventGPOPolicyEntry,
				Extra: map[string]string{
					"gpo_file_kind": "gpttmpl_inf",
					"inf_section":   "Privilege Rights",
					"policy_key":    "SeDebugPrivilege",
					"policy_data":   "*S-1-5-32-544",
				},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 3 {
			t.Fatalf("got %d findings, want 3: %+v", len(got), got)
		}
		if got[0].Severity != model.SeverityCritical || got[1].Severity != model.SeverityHigh || got[2].Severity != model.SeverityHigh {
			t.Errorf("unexpected severities: %q, %q, %q", got[0].Severity, got[1].Severity, got[2].Severity)
		}
	})

	t.Run("ad-ntds-suspicious-account-config positive and stock DC/disabled ignored", func(t *testing.T) {
		r := adNTDSSuspiciousAccountConfigRule{}
		events := []model.Event{
			// Positive CRITICAL + HIGH: sIDHistory + DONT_REQ_PREAUTH on enabled user
			{
				ID: "1", CaseID: "c1", User: "svc_legacy", EventType: model.EventADAccountRecord,
				Extra: map[string]string{
					"sam_account_name":       "svc_legacy",
					"object_sid":             "S-1-5-21-100-200-300-1105",
					"account_disabled":       "false",
					"is_dc":                  "false",
					"is_computer":            "false",
					"has_sid_history":        "true",
					"sid_history":            "S-1-5-21-100-200-300-519",
					"dont_req_preauth":       "true",
					"has_shadow_credentials": "false",
					"has_rbcd":               "false",
				},
			},
			// Positive HIGH: Non-DC computer with Unconstrained Delegation
			{
				ID: "2", CaseID: "c1", User: "APP01$", EventType: model.EventADAccountRecord,
				Extra: map[string]string{
					"sam_account_name":       "APP01$",
					"account_disabled":       "false",
					"is_dc":                  "false",
					"is_computer":            "true",
					"trusted_for_delegation": "true",
				},
			},
			// Anti-FP: Domain Controller always has TRUSTED_FOR_DELEGATION -> MUST NOT alert
			{
				ID: "3", CaseID: "c1", User: "DC01$", EventType: model.EventADAccountRecord,
				Extra: map[string]string{
					"sam_account_name":       "DC01$",
					"account_disabled":       "false",
					"is_dc":                  "true",
					"is_computer":            "true",
					"trusted_for_delegation": "true",
				},
			},
			// Anti-FP: Disabled account with DONT_REQ_PREAUTH -> MUST NOT alert
			{
				ID: "4", CaseID: "c1", User: "old_disabled", EventType: model.EventADAccountRecord,
				Extra: map[string]string{
					"sam_account_name": "old_disabled",
					"account_disabled": "true",
					"dont_req_preauth": "true",
				},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 3 {
			t.Fatalf("got %d findings, want 3: %+v", len(got), got)
		}
		if got[0].Severity != model.SeverityCritical || got[1].Severity != model.SeverityHigh || got[2].Severity != model.SeverityHigh {
			t.Errorf("unexpected severities: %q, %q, %q", got[0].Severity, got[1].Severity, got[2].Severity)
		}
	})
}
