package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWave2Rules_AllElevenRulesTriggerAndRespectNegatives(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	events := []model.Event{
		// 1. CRIU deleted binary
		{
			CaseID: "case-1", Host: "pod-1", EventType: evCRIUGhostFile, FilePath: "/tmp/.worker",
			Extra: map[string]string{"payload_kind": "elf"},
		},
		// 2. CRIU cryptominer
		{
			CaseID: "case-1", Host: "pod-1", EventType: evCRIUMemoryIndicator, NetworkDest: "pool.example.net:55555",
			Extra: map[string]string{"indicator_kind": "stratum_miner_pool"},
		},
		// 3. Dangerous POSIX capabilities
		{
			CaseID: "case-1", Host: "srv-1", EventType: evLinuxFileCapability, FilePath: "/usr/bin/gdb",
			Extra: map[string]string{"capabilities": "cap_setuid,cap_setgid=ep", "has_dangerous_cap": "true", "is_gtfobin": "true"},
		},
		// 4. Bodyfile ransomware burst
		{
			CaseID: "case-1", Host: "srv-1", Timestamp: now, EventType: evLinuxRansomwareBurst,
			Extra: map[string]string{"extension": ".locked", "file_count": "250", "directories_affected_count": "12"},
		},
		// 5. System binary tampering
		{
			CaseID: "case-1", Host: "srv-1", EventType: evLinuxSysBinAnomaly, FilePath: "/usr/bin/lesspipe",
			Extra: map[string]string{"anomaly_reason": "non_root_gid", "uid": "0", "gid": "1000"},
		},
		// 6. Okta MFA push-bombing (3 failures + 1 approval)
		{CaseID: "case-1", Host: "okta", User: "alice@example.com", Timestamp: now, EventType: model.EventLogonFailure, Provider: "Okta-SystemLog", Extra: map[string]string{"okta_event_type": "user.authentication.auth_via_mfa", "mfa_outcome": "failure"}},
		{CaseID: "case-1", Host: "okta", User: "alice@example.com", Timestamp: now.Add(20 * time.Second), EventType: model.EventLogonFailure, Provider: "Okta-SystemLog", Extra: map[string]string{"okta_event_type": "user.authentication.auth_via_mfa", "mfa_outcome": "denied"}},
		{CaseID: "case-1", Host: "okta", User: "alice@example.com", Timestamp: now.Add(40 * time.Second), EventType: model.EventLogonFailure, Provider: "Okta-SystemLog", Extra: map[string]string{"okta_event_type": "user.authentication.auth_via_mfa", "mfa_outcome": "failure"}},
		{CaseID: "case-1", Host: "okta", User: "alice@example.com", Timestamp: now.Add(60 * time.Second), EventType: model.EventLogonSuccess, Provider: "Okta-SystemLog", Extra: map[string]string{"okta_event_type": "user.authentication.auth_via_mfa", "mfa_outcome": "success"}},
		// 7. Covert DNS hex subdomain beacon (3 unique queries)
		{CaseID: "case-1", Host: "ws-1", Timestamp: now, EventType: model.EventDNSQuery, NetworkDest: "4a7b9c1d2e3f4a5b6c7d.cdn-sync.example", Extra: map[string]string{"covert_dns_suspect": "true", "is_hex_encoded_label": "true"}},
		{CaseID: "case-1", Host: "ws-1", Timestamp: now.Add(5 * time.Second), EventType: model.EventDNSQuery, NetworkDest: "8e9f0a1b2c3d4e5f6a7b.cdn-sync.example", Extra: map[string]string{"covert_dns_suspect": "true", "is_hex_encoded_label": "true"}},
		{CaseID: "case-1", Host: "ws-1", Timestamp: now.Add(10 * time.Second), EventType: model.EventDNSQuery, NetworkDest: "11223344556677889900.cdn-sync.example", Extra: map[string]string{"covert_dns_suspect": "true", "is_hex_encoded_label": "true"}},
		// 8. Non-standard RDP port
		{
			CaseID: "case-1", Host: "ws-1", EventType: model.EventRegistryKeyLastWrite,
			RegistryPath: `HKLM\SYSTEM\ControlSet001\Control\Terminal Server\WinStations\RDP-Tcp\PortNumber`,
			Extra:        map[string]string{"category": "rdp_config", "rdp_port": "17290", "is_nonstandard_port": "true"},
		},
		// 9. Defender MPLog sideloading
		{
			CaseID: "case-1", Host: "ws-1", Timestamp: now, EventType: model.EventAntimalwareDetection,
			Provider: "Windows-Defender-MPLog", FilePath: `C:\Users\alice\AppData\Local\App\version.dll`, SourceReference: "line:100",
			Extra: map[string]string{"category": "bm_potential_sideload", "message": "BM_IsPotentialSideLoad"},
		},
		// 10. Malicious Android APK
		{
			CaseID: "case-1", Host: "android-1", EventType: evAndroidAPKTriage, FilePath: "/data/app/base.apk",
			Extra: map[string]string{
				"suspicious":                  "true",
				"package_name":                "com.andorid.systemui",
				"typosquatted_system_package": "true",
				"has_accessibility_service":   "true",
				"has_overlay_capability":      "true",
				"suspicious_indicators":       "typosquatted_system_package,accessibility_service",
				"dangerous_permissions_count": "2",
				"dex_raw_ips_count":           "1",
				"dex_base64_urls_count":       "1",
			},
		},
		// 11. PCAP raw-IP HTTP POST C2 beacon
		{CaseID: "case-1", Host: "android-1", Timestamp: now, EventType: model.EventWebRequest, ArtifactType: model.ArtifactNetworkCapture, NetworkDest: "198.51.100.25", Extra: map[string]string{"http_method": "POST", "http_host": "198.51.100.25:8080", "http_uri": "/api", "http_post_body": `{"type":"init_key","key":"AAAA"}`}},
		{CaseID: "case-1", Host: "android-1", Timestamp: now.Add(30 * time.Second), EventType: model.EventWebRequest, ArtifactType: model.ArtifactNetworkCapture, NetworkDest: "198.51.100.25", Extra: map[string]string{"http_method": "POST", "http_host": "198.51.100.25:8080", "http_uri": "/api", "http_post_body": "ZW5jcnlwdGVkMQ=="}},
		{CaseID: "case-1", Host: "android-1", Timestamp: now.Add(60 * time.Second), EventType: model.EventWebRequest, ArtifactType: model.ArtifactNetworkCapture, NetworkDest: "198.51.100.25", Extra: map[string]string{"http_method": "POST", "http_host": "198.51.100.25:8080", "http_uri": "/api", "http_post_body": "ZW5jcnlwdGVkMg=="}},
	}

	got := make(map[string]model.Finding)
	for _, r := range sherlockGapWave2Rules() {
		for _, f := range r.Evaluate(events) {
			got[f.RuleID] = f
		}
	}

	want := []string{
		"criu-deleted-binary-execution",
		"criu-cryptominer-or-c2-endpoint",
		"linux-dangerous-file-capabilities",
		"linux-bodyfile-ransomware-burst",
		"linux-system-binary-tampering",
		"okta-mfa-push-bombing",
		"dns-covert-hex-subdomain-beacon",
		"windows-nonstandard-rdp-port",
		"defender-mplog-sideload-or-infection",
		"android-apk-malicious-indicators",
		"pcap-http-rawip-c2-beacon",
	}
	for _, id := range want {
		if _, ok := got[id]; !ok {
			t.Errorf("expected Wave 2 rule %q to fire, but it did not", id)
		}
	}

	// Negative check: private-IP HTTP POST & standard RDP port 3389 must NOT fire.
	benign := []model.Event{
		{
			CaseID: "case-1", Host: "ws-1", EventType: model.EventRegistryKeyLastWrite,
			Extra: map[string]string{"category": "rdp_config", "rdp_port": "3389", "is_nonstandard_port": "false"},
		},
		{
			CaseID: "case-1", Host: "ws-1", EventType: model.EventWebRequest, ArtifactType: model.ArtifactNetworkCapture,
			NetworkDest: "10.0.0.5", Extra: map[string]string{"http_method": "POST", "http_host": "10.0.0.5:8080", "http_uri": "/api", "http_post_body": `{"type":"init_key"}`},
		},
	}
	for _, r := range sherlockGapWave2Rules() {
		if fs := r.Evaluate(benign); len(fs) > 0 {
			t.Errorf("rule %q unexpectedly fired on benign events: %+v", r.ID(), fs)
		}
	}
}
