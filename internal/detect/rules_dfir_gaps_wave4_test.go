package detect

import (
	"fmt"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestDFIRGapsWave4Rules(t *testing.T) {
	ts := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	t.Run("office-malicious-macro-or-template", func(t *testing.T) {
		r := officeMaliciousMacroOrTemplateRule{}
		got := r.Evaluate([]model.Event{{
			ID: "e1", CaseID: "c1", Host: "WKSTN-1", FilePath: "docs/invoice.docm",
			EventType: model.EventOfficeMacro, ArtifactType: model.ArtifactOfficeDocument,
			Extra: map[string]string{
				"doc_format": "ooxml", "macro_type": "vba",
				"has_auto_exec": "true", "has_execution_sink": "true",
				"auto_exec_hooks": "AutoOpen", "execution_sinks": "Shell,powershell",
			},
		}})
		if len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("got %+v, want 1 high finding", got)
		}
	})

	t.Run("mmc-grimresource-or-script-abuse", func(t *testing.T) {
		r := mmcGrimResourceOrScriptAbuseRule{}
		got := r.Evaluate([]model.Event{{
			ID: "e2", CaseID: "c1", Host: "WKSTN-1", FilePath: "admin.msc",
			EventType: model.EventMMCConsole, ArtifactType: model.ArtifactMMCConsole,
			Extra: map[string]string{
				"grimresource_detected": "true", "xslt_abuse_detected": "true",
				"script_indicators": "apds.dll,res://,transformNode",
			},
		}})
		if len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("got %+v, want 1 high finding", got)
		}
	})

	t.Run("onenote-embedded-payload-or-spoof", func(t *testing.T) {
		r := oneNoteEmbeddedPayloadOrSpoofRule{}
		got := r.Evaluate([]model.Event{{
			ID: "e3", CaseID: "c1", Host: "WKSTN-1", FilePath: "notes.one",
			EventType: model.EventOneNoteAttachment, ArtifactType: model.ArtifactOneNoteDocument,
			Extra: map[string]string{
				"sha256": "abc123", "magic": "HTA/HTML", "byte_size": "2048",
				"is_executable_or_script": "true", "unicode_spoofing": "true",
			},
		}})
		if len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("got %+v, want 1 high finding", got)
		}
	})

	t.Run("email-phishing-attachment-or-smuggling", func(t *testing.T) {
		r := emailPhishingAttachmentOrSmugglingRule{}
		got := r.Evaluate([]model.Event{
			{
				ID: "e4a", CaseID: "c1", FilePath: "phish.eml",
				EventType: model.EventEmailAttachment, ArtifactType: model.ArtifactEmailMessage,
				Extra: map[string]string{
					"filename": "report.pdf.html", "double_extension": "true",
					"script_kind": "html_smuggling", "script_indicators": "Blob,createObjectURL",
					"sha256": "deadbeef",
				},
			},
			{
				ID: "e4b", CaseID: "c1", FilePath: "benign.eml",
				EventType: model.EventEmailAttachment, ArtifactType: model.ArtifactEmailMessage,
				Extra: map[string]string{
					"filename": "notes.txt", "double_extension": "false", "is_dangerous_ext": "false",
					"sha256": "1111",
				},
			},
		})
		if len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("got %+v, want 1 high finding", got)
		}
	})

	t.Run("standalone-script and webroot-webshell", func(t *testing.T) {
		rs := standaloneMaliciousScriptOrPlasmoidRule{}
		gotS := rs.Evaluate([]model.Event{{
			ID: "e5", CaseID: "c1", Host: "SRV-1", FilePath: "deploy.ps1",
			EventType: model.EventScriptTriage, ArtifactType: model.ArtifactScriptFile,
			Extra: map[string]string{"script_kind": "powershell", "severity_hint": "high", "indicators": "download_cradle,base64"},
		}})
		if len(gotS) != 1 || gotS[0].Severity != model.SeverityHigh {
			t.Fatalf("gotS=%+v", gotS)
		}
		rw := webrootWebshellOrHTMLSmugglingRule{}
		gotW := rw.Evaluate([]model.Event{{
			ID: "e6", CaseID: "c1", Host: "WEB-1", FilePath: "html/shell.php",
			EventType: model.EventWebShellFile, ArtifactType: model.ArtifactScriptFile,
			Extra: map[string]string{"script_kind": "php_webshell", "severity_hint": "high", "indicators": "eval_base64"},
		}})
		if len(gotW) != 1 || gotW[0].Severity != model.SeverityHigh {
			t.Fatalf("gotW=%+v", gotW)
		}
	})

	t.Run("wmi-repository-suspicious-persistence preserves benign zero", func(t *testing.T) {
		r := wmiRepositorySuspiciousPersistenceRule{}
		got := r.Evaluate([]model.Event{
			{
				ID: "e7-benign", CaseID: "c1", Host: "SRV-1",
				EventType: model.EventWMISnapshot, ArtifactType: model.ArtifactWMIRepository,
				CommandLine: "neutral-canary-value",
				Extra:       map[string]string{"wmi_consumer_name": "benign"},
			},
			{
				ID: "e7-evil", CaseID: "c1", Host: "SRV-1",
				EventType: model.EventWMISnapshot, ArtifactType: model.ArtifactWMIRepository,
				CommandLine: "cmd /C powershell.exe -Nop -Window Hidden -enc SQBFAFgA",
				Extra:       map[string]string{"wmi_consumer_name": "Updater", "wmi_consumer_type": "CommandLineEventConsumer"},
			},
		})
		if len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("got %+v, want 1 high finding", got)
		}
	})

	t.Run("ntfs-hidden-ads-payload", func(t *testing.T) {
		r := ntfsHiddenADSPayloadRule{}
		got := r.Evaluate([]model.Event{
			{
				ID: "e8-zi", CaseID: "c1", Host: "SRV-1", FilePath: `C:\Users\alice\file.zip:Zone.Identifier`,
				EventType: model.EventDiskADS, Extra: map[string]string{"ads_stream": "Zone.Identifier"},
			},
			{
				ID: "e8-ps1", CaseID: "c1", Host: "SRV-1", FilePath: `C:\Windows\Tasks\helper.dll:hidden.ps1`,
				EventType: model.EventDiskADS, Extra: map[string]string{"ads_stream": "hidden.ps1", "ads_size_bytes": "4096"},
			},
		})
		if len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("got %+v, want 1 high finding", got)
		}
	})

	t.Run("network-ldap, kerberos-asrep, mysql", func(t *testing.T) {
		rl := networkLDAPADReconOrModifyRule{}
		if got := rl.Evaluate([]model.Event{{
			ID: "e9", CaseID: "c1", NetworkSource: "10.0.0.5", NetworkDest: "10.0.0.2",
			EventType: model.EventNetworkLDAP,
			Extra: map[string]string{
				"ldap_op":     "search",
				"ldap_filter": "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))",
			},
		}}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("ldap got %+v", got)
		}

		rk := networkKerberosASREPRoastingRule{}
		if got := rk.Evaluate([]model.Event{{
			ID: "e10", CaseID: "c1", User: "alice", NetworkSource: "10.0.0.5", NetworkDest: "10.0.0.2",
			EventType: model.EventNetworkKerberos,
			Extra:     map[string]string{"krb_msg_type": "AS-REP", "krb_weak_encryption": "true", "krb_cipher": "rc4-hmac"},
		}}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("krb got %+v", got)
		}

		rm := networkMySQLFileWriteOrUDFRule{}
		if got := rm.Evaluate([]model.Event{{
			ID: "e11", CaseID: "c1", NetworkSource: "10.0.0.5", NetworkDest: "10.0.0.10", NetworkDestPort: 3306,
			EventType: model.EventNetworkMySQL,
			Extra:     map[string]string{"mysql_indicators": "into_dumpfile,create_function_udf"},
		}}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("mysql got %+v", got)
		}
	})

	t.Run("windows-rdp-ntlm-downgrade, rclone, git-secret", func(t *testing.T) {
		rr := windowsRDPNTLMDowngradeOrPtHRule{}
		if got := rr.Evaluate([]model.Event{{
			ID: "e12", CaseID: "c1", Host: "SRV01", EventID: 4624, User: "CORP\\Administrator",
			NetworkSource: "10.10.10.50", EventType: model.EventLogonSuccess, ArtifactType: model.ArtifactWindowsEventLog,
			Extra: map[string]string{"logon_type": "10", "auth_package": "NTLM", "logon_process": "NtLmSsp", "lm_package_name": "NTLM V2"},
		}}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("rdp ntlm got %+v", got)
		}

		rc := windowsRcloneCloudExfilRule{}
		if got := rc.Evaluate([]model.Event{{
			ID: "e13", CaseID: "c1", Host: "SRV01", ProcessName: "syncer.exe",
			CommandLine: `syncer.exe config create backup mega user ops@example.test pass secret`,
			EventType:   model.EventProcessCreate,
		}}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("rclone got %+v", got)
		}

		rg := gitRepositoryLeakedSecretRule{}
		if got := rg.Evaluate([]model.Event{{
			ID: "e14", CaseID: "c1", FilePath: "app/.git/objects/ab/cdef",
			EventType: model.EventGitSecret, ArtifactType: model.ArtifactGitRepository,
			Extra: map[string]string{"git_object_type": "blob", "git_object_sha": "abcdef", "secret_kind": "discord_bot_token", "secret_sha256": "1234"},
		}}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
			t.Fatalf("git got %+v", got)
		}
	})

	t.Run("QA FP tuning: hex DNS tunneling, SChannel Microsoft SNI, OneDrive NMH", func(t *testing.T) {
		// Hex DNS tunneling with entropy ~3.5 (< 3.6) must now trigger.
		var dnsEvs []model.Event
		for i := 0; i < 12; i++ {
			sub := fmt.Sprintf("0123456789abcdef0123456789%06x", i)
			dnsEvs = append(dnsEvs, model.Event{
				ID: fmt.Sprintf("dns-%d", i), CaseID: "c1", Timestamp: ts.Add(time.Duration(i) * time.Second),
				NetworkSource: "10.0.0.5", EventType: model.EventDNSQuery,
				Extra: map[string]string{"dns_query": sub + ".exfil.example.test", "query_type": "A"},
			})
		}
		if got := (networkDNSTunnelingOrDGARule{}).Evaluate(dnsEvs); len(got) != 1 {
			t.Fatalf("expected 1 hex DNS tunneling finding, got %d", len(got))
		}

		// Windows SChannel JA3 on first-party Microsoft SNI must NOT alert.
		if got := (networkSuspiciousTLSCertOrJA3Rule{}).Evaluate([]model.Event{{
			ID: "tls-ms", CaseID: "c1", NetworkSource: "10.0.0.5", NetworkDest: "20.190.159.0",
			EventType: model.EventTLSHandshake,
			Extra:     map[string]string{"ja3": "a0e9f5d64349fb13191bc781f81f42e1", "tls_server_name": "graph.microsoft.com"},
		}}); len(got) != 0 {
			t.Fatalf("expected 0 FP findings on first-party Microsoft SNI, got %d", len(got))
		}

		// First-party Microsoft OneDrive NMH must NOT alert.
		if got := (browserNativeMessagingHostAbuseRule{}).Evaluate([]model.Event{{
			ID: "nmh-od", CaseID: "c1", Host: "WKSTN-1",
			EventType: model.EventBrowserNativeHost,
			Extra: map[string]string{
				"host_name":             "com.microsoft.onedrive.nucleus.auth.provider",
				"host_path":             `C:\Users\alice\AppData\Local\Microsoft\OneDrive\24.0.0\Microsoft.SharePoint.NativeMessagingClient.exe`,
				"path_is_user_writable": "true",
				"vendor_masquerade":     "true",
			},
		}}); len(got) != 0 {
			t.Fatalf("expected 0 FP findings on first-party OneDrive NMH, got %d", len(got))
		}
	})
}
