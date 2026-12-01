package correlate

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

func appleTestBaseTime() time.Time {
	return time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
}

// ---------- Chain 1: macos_delivery_to_persistence_chain ----------

func TestAppleDeliveryToPersistenceChain_PositivesAndNegatives(t *testing.T) {
	base := appleTestBaseTime()

	events := []model.Event{
		// Positive 1: Safari .dmg download -> mid-links (KnowledgeC, FSEvents undated, UnifiedLog, install.log) -> undated LaunchAgent on mac-a.
		{
			ID:        "dl-dmg-1",
			CaseID:    "case-apple-corr",
			Host:      "mac-a.example.com",
			User:      "alice",
			EventType: corrEventMacOSSafariDownload,
			Timestamp: base,
			Extra: map[string]string{
				"url":               "https://cdn.example.net/update.dmg?token=SecretDlTok123",
				"download_filename": "update.dmg",
				"download_ext":      ".dmg",
			},
		},
		{
			ID:        "mid-kc-1",
			CaseID:    "case-apple-corr",
			Host:      "mac-a.example.com",
			User:      "alice",
			EventType: corrEventMacOSKnowledgeCEntry,
			Timestamp: base.Add(2 * time.Minute),
			Extra: map[string]string{
				"stream_name": "/app/inFocus",
				"bundle_id":   "com.apple.DiskImageMounter",
			},
		},
		{
			ID:        "mid-fs-1",
			CaseID:    "case-apple-corr",
			Host:      "mac-a",
			User:      "alice",
			EventType: corrEventMacOSFSEventsEntry,
			Timestamp: time.Time{}, // undated static snapshot
			Extra: map[string]string{
				"path":       "/Users/alice/Library/LaunchAgents/com.evil.updater.plist",
				"is_created": "true",
			},
		},
		{
			ID:        "mid-ul-1",
			CaseID:    "case-apple-corr",
			Host:      "mac-a.example.com",
			User:      "alice",
			EventType: corrEventMacOSUnifiedLogEntry,
			Timestamp: base.Add(3 * time.Minute),
			Extra: map[string]string{
				"security_domain": "gatekeeper_xprotect",
				"subsystem":       "com.apple.syspolicy",
				"message":         "Gatekeeper evaluated /tmp/update.dmg",
			},
		},
		{
			ID:        "mid-inst-1",
			CaseID:    "case-apple-corr",
			Host:      "mac-a.example.com",
			EventType: corrEventMacOSInstallALFEntry,
			Timestamp: base.Add(4 * time.Minute),
			Extra: map[string]string{
				"record_kind":  "install_log",
				"package_name": "update.pkg",
			},
		},
		{
			ID:        "tgt-launchd-1",
			CaseID:    "case-apple-corr",
			Host:      "mac-a.example.com",
			User:      "alice",
			EventType: corrEventMacOSLaunchdEntry,
			Timestamp: time.Time{}, // undated static plist snapshot
			Extra: map[string]string{
				"kind":            "launch_agent",
				"scope":           "user",
				"label":           "com.evil.updater",
				"program":         "/Users/alice/.hidden/agent",
				"is_apple_vendor": "false",
			},
		},

		// Positive 2: Quarantine .pkg -> dated hidden user account on mac-b (+30m).
		{
			ID:        "dl-pkg-2",
			CaseID:    "case-apple-corr",
			Host:      "mac-b.example.com",
			User:      "bob",
			EventType: corrEventMacOSQuarantineEvent,
			Timestamp: base,
			Extra: map[string]string{
				"download_filename": "installer.pkg",
				"download_ext":      ".pkg",
			},
		},
		{
			ID:        "tgt-hidden-2",
			CaseID:    "case-apple-corr",
			Host:      "mac-b.example.com",
			User:      "stealth",
			EventType: corrEventMacOSUserAccount,
			Timestamp: base.Add(30 * time.Minute),
			Extra: map[string]string{
				"username":  "stealth",
				"uid":       "401",
				"shell":     "/bin/zsh",
				"is_hidden": "true",
			},
		},

		// Negative 1: Benign .pdf download (must not anchor).
		{
			ID:        "dl-neg-pdf",
			CaseID:    "case-apple-corr",
			Host:      "mac-a.example.com",
			User:      "alice",
			EventType: corrEventMacOSSafariDownload,
			Timestamp: base,
			Extra: map[string]string{
				"download_filename": "report.pdf",
				"download_ext":      ".pdf",
			},
		},
		// Negative 2: Apple vendor launchd entry (must not be target).
		{
			ID:        "tgt-neg-apple",
			CaseID:    "case-apple-corr",
			Host:      "mac-a.example.com",
			User:      "alice",
			EventType: corrEventMacOSLaunchdEntry,
			Timestamp: base.Add(5 * time.Minute),
			Extra: map[string]string{
				"kind":            "launch_agent",
				"label":           "com.apple.Finder",
				"program":         "/System/Library/CoreServices/Finder.app",
				"is_apple_vendor": "true",
			},
		},
		// Negative 3: Out-of-window dated target on mac-b (+7h).
		{
			ID:        "tgt-neg-late",
			CaseID:    "case-apple-corr",
			Host:      "mac-b.example.com",
			User:      "bob",
			EventType: corrEventMacOSLaunchdEntry,
			Timestamp: base.Add(7 * time.Hour),
			Extra: map[string]string{
				"kind":            "launch_daemon",
				"label":           "com.late.daemon",
				"is_apple_vendor": "false",
			},
		},
		// Negative 4: Cross-host target on mac-c (no downloads on mac-c).
		{
			ID:        "tgt-neg-hostc",
			CaseID:    "case-apple-corr",
			Host:      "mac-c.example.com",
			User:      "alice",
			EventType: corrEventMacOSLaunchdEntry,
			Timestamp: base.Add(10 * time.Minute),
			Extra: map[string]string{
				"kind":            "launch_agent",
				"label":           "com.otherhost.agent",
				"is_apple_vendor": "false",
			},
		},
	}

	corrs := BuildAppleCorrelationChains("case-apple-corr", events, hostid.Build(events))
	got := findCorrsByType(corrs, corrMacOSDeliveryToPersist)
	if len(got) != 2 {
		t.Fatalf("expected 2 %s chains, got %d: %+v", corrMacOSDeliveryToPersist, len(got), got)
	}

	for _, c := range got {
		if strings.Contains(c.Title+" "+c.Description, "0001") {
			t.Errorf("emitted year 0001: %s | %s", c.Title, c.Description)
		}
		if strings.Contains(c.Title+" "+c.Description, "SecretDlTok123") {
			t.Errorf("secret leaked into correlation: %s", c.Description)
		}
		for _, bad := range []string{"dl-neg-pdf", "tgt-neg-apple", "tgt-neg-late", "tgt-neg-hostc"} {
			if containsID(c.EventIDs, bad) {
				t.Errorf("unexpected negative event %q in %v", bad, c.EventIDs)
			}
		}
		// Verify cross-host isolation between mac-a and mac-b.
		if containsID(c.EventIDs, "dl-dmg-1") {
			if !containsID(c.EventIDs, "tgt-launchd-1") || !containsID(c.EventIDs, "mid-fs-1") || !containsID(c.EventIDs, "mid-kc-1") {
				t.Errorf("mac-a chain missing expected events: %v", c.EventIDs)
			}
			if containsID(c.EventIDs, "tgt-hidden-2") {
				t.Errorf("mac-a chain leaked mac-b target: %v", c.EventIDs)
			}
		}
		if containsID(c.EventIDs, "dl-pkg-2") {
			if !containsID(c.EventIDs, "tgt-hidden-2") {
				t.Errorf("mac-b chain missing hidden user target: %v", c.EventIDs)
			}
			if containsID(c.EventIDs, "tgt-launchd-1") {
				t.Errorf("mac-b chain leaked mac-a target: %v", c.EventIDs)
			}
		}
	}
}

// ---------- Chain 2: macos_tcc_tamper_to_exfil_chain ----------

func TestAppleTCCTamperToExfilChain_PositivesAndNegatives(t *testing.T) {
	base := appleTestBaseTime()

	events := []model.Event{
		// Positive 1: Direct-injected TCC grant -> bash staging + public-IP network connection on mac-tcc-1.
		{
			ID:        "tcc-inj-1",
			CaseID:    "case-apple-corr",
			Host:      "mac-tcc-1",
			User:      "alice",
			EventType: corrEventMacOSTCCGrant,
			Timestamp: base,
			Extra: map[string]string{
				"service":         "kTCCServiceSystemPolicyAllFiles",
				"client":          "com.apple.Terminal",
				"auth_status":     "allowed",
				"auth_reason":     "0",
				"has_csreq":       "false",
				"is_apple_vendor": "true",
			},
		},
		{
			ID:          "cmd-exfil-1",
			CaseID:      "case-apple-corr",
			Host:        "mac-tcc-1",
			User:        "alice",
			EventType:   model.EventBashHistoryCommand,
			Timestamp:   base.Add(10 * time.Minute),
			CommandLine: "hdiutil create -encryption AES-256 --passphrase TopSecretPass999 /tmp/out.dmg -srcfolder ~/Documents",
		},
		{
			ID:              "net-pub-1",
			CaseID:          "case-apple-corr",
			Host:            "mac-tcc-1",
			User:            "alice",
			EventType:       model.EventNetworkConnection,
			Timestamp:       base.Add(25 * time.Minute),
			NetworkDest:     "198.51.100.42",
			NetworkDestPort: 443,
		},

		// Positive 2: Undated non-Apple TCC grant -> undated sysdiagnose_netstat public IP on mac-tcc-2.
		{
			ID:        "tcc-undated-2",
			CaseID:    "case-apple-corr",
			Host:      "mac-tcc-2",
			EventType: corrEventMacOSTCCGrant,
			Timestamp: time.Time{},
			Extra: map[string]string{
				"service":         "kTCCServiceScreenCapture",
				"client":          "/tmp/spy_helper",
				"auth_status":     "allowed",
				"is_apple_vendor": "false",
			},
		},
		{
			ID:        "sysdiag-net-2",
			CaseID:    "case-apple-corr",
			Host:      "mac-tcc-2",
			EventType: corrEventAppleSysdiagnose,
			Timestamp: time.Time{},
			Extra: map[string]string{
				"record_kind": "sysdiagnose_netstat",
				"remote_ip":   "203.0.113.88",
				"remote_port": "8443",
				"state":       "ESTABLISHED",
			},
		},

		// Negative 1: Benign signed Apple TCC grant on mac-tcc-1 (must not anchor).
		{
			ID:        "tcc-neg-apple",
			CaseID:    "case-apple-corr",
			Host:      "mac-tcc-1",
			User:      "alice",
			EventType: corrEventMacOSTCCGrant,
			Timestamp: base,
			Extra: map[string]string{
				"service":         "kTCCServiceSystemPolicyAllFiles",
				"client":          "com.apple.Finder",
				"auth_status":     "allowed",
				"auth_reason":     "4",
				"has_csreq":       "true",
				"is_apple_vendor": "true",
			},
		},
		// Negative 2: Private IP connection on mac-tcc-1 (must not match as public exfil target).
		{
			ID:              "net-neg-priv",
			CaseID:          "case-apple-corr",
			Host:            "mac-tcc-1",
			User:            "alice",
			EventType:       model.EventNetworkConnection,
			Timestamp:       base.Add(5 * time.Minute),
			NetworkDest:     "10.10.10.5",
			NetworkDestPort: 443,
		},
		// Negative 3: Out-of-window public IP connection (+7h) on mac-tcc-1.
		{
			ID:              "net-neg-late",
			CaseID:          "case-apple-corr",
			Host:            "mac-tcc-1",
			User:            "alice",
			EventType:       model.EventNetworkConnection,
			Timestamp:       base.Add(7 * time.Hour),
			NetworkDest:     "198.51.100.99",
			NetworkDestPort: 443,
		},
	}

	corrs := BuildAppleCorrelationChains("case-apple-corr", events, hostid.Build(events))
	got := findCorrsByType(corrs, corrMacOSTCCToExfil)
	if len(got) != 2 {
		t.Fatalf("expected 2 %s chains, got %d: %+v", corrMacOSTCCToExfil, len(got), got)
	}
	for _, c := range got {
		if strings.Contains(c.Title+" "+c.Description, "0001") {
			t.Errorf("emitted year 0001: %s | %s", c.Title, c.Description)
		}
		if strings.Contains(c.Title+" "+c.Description, "TopSecretPass999") {
			t.Errorf("secret leaked into TCC chain: %s", c.Description)
		}
		for _, bad := range []string{"tcc-neg-apple", "net-neg-priv", "net-neg-late"} {
			if containsID(c.EventIDs, bad) {
				t.Errorf("unexpected negative event %q in %v", bad, c.EventIDs)
			}
		}
		if containsID(c.EventIDs, "tcc-undated-2") && !c.FirstSeen.IsZero() {
			t.Errorf("all-undated chain should have zero FirstSeen, got %v", c.FirstSeen)
		}
	}
}

// ---------- Chain 3: macos_memory_to_disk_chain ----------

func TestAppleMemoryToDiskChain_PositivesAndNegatives(t *testing.T) {
	events := []model.Event{
		// Positive 1: Undated generic macOS memory_malfind -> undated non-Apple LaunchDaemon + DYLD launchd on mac-mem-1.
		{
			ID:          "mem-malfind-1",
			CaseID:      "case-apple-corr",
			Host:        "mac-mem-1",
			EventType:   corrEventMemoryMalfind,
			Timestamp:   time.Time{},
			ProcessName: "implant_proc",
			Extra: map[string]string{
				"os":      "mac",
				"plugin":  "mac.malfind",
				"anomaly": "rwx_anonymous_mapping",
			},
		},
		{
			ID:        "disk-launchd-1",
			CaseID:    "case-apple-corr",
			Host:      "mac-mem-1",
			EventType: corrEventMacOSLaunchdEntry,
			Timestamp: time.Time{},
			Extra: map[string]string{
				"kind":                  "launch_daemon",
				"label":                 "com.rogue.daemon",
				"is_apple_vendor":       "false",
				"dyld_insert_libraries": "/tmp/inject.dylib",
			},
		},

		// Positive 2: Native Volatility macOS kernel hook -> injected TCC + suspicious ALF exception on mac-mem-2.
		{
			ID:        "mem-khook-2",
			CaseID:    "case-apple-corr",
			Host:      "mac-mem-2",
			EventType: corrEventMemoryMacKHook,
			Timestamp: time.Time{},
			Extra: map[string]string{
				"memory_os": "macos",
				"plugin":    "mac.check_syscall",
			},
		},
		{
			ID:        "disk-tcc-2",
			CaseID:    "case-apple-corr",
			Host:      "mac-mem-2",
			EventType: corrEventMacOSTCCGrant,
			Timestamp: time.Time{},
			Extra: map[string]string{
				"service":     "kTCCServiceSystemPolicyAllFiles",
				"client":      "/Users/Shared/implant",
				"auth_status": "allowed",
				"auth_reason": "0",
			},
		},
		{
			ID:        "disk-alf-2",
			CaseID:    "case-apple-corr",
			Host:      "mac-mem-2",
			EventType: corrEventMacOSInstallALFEntry,
			Timestamp: time.Time{},
			Extra: map[string]string{
				"record_kind":     "alf_exception",
				"alf_state":       "0",
				"is_apple_vendor": "false",
				"app_path":        "/Users/Shared/implant",
			},
		},

		// Negative 1: Explicitly Windows memory anomaly on mac-mem-1 (must NOT anchor macOS chain).
		{
			ID:        "mem-neg-win",
			CaseID:    "case-apple-corr",
			Host:      "mac-mem-1",
			EventType: corrEventMemoryKernelMod,
			Extra: map[string]string{
				"os":      "windows",
				"plugin":  "windows.modules",
				"anomaly": "unsigned_driver",
			},
		},
		// Negative 2: Benign ALF exception under /Applications/ on mac-mem-2.
		{
			ID:        "disk-neg-alf-app",
			CaseID:    "case-apple-corr",
			Host:      "mac-mem-2",
			EventType: corrEventMacOSInstallALFEntry,
			Extra: map[string]string{
				"record_kind":     "alf_exception",
				"alf_state":       "0",
				"is_apple_vendor": "false",
				"app_path":        "/Applications/Slack.app",
			},
		},
		// Negative 3: Cross-host target on mac-mem-3.
		{
			ID:        "disk-neg-host3",
			CaseID:    "case-apple-corr",
			Host:      "mac-mem-3",
			EventType: corrEventMacOSLaunchdEntry,
			Extra: map[string]string{
				"kind":            "launch_daemon",
				"label":           "com.host3.daemon",
				"is_apple_vendor": "false",
			},
		},
	}

	corrs := BuildAppleCorrelationChains("case-apple-corr", events, hostid.Build(events))
	got := findCorrsByType(corrs, corrMacOSMemoryToDisk)
	if len(got) != 2 {
		t.Fatalf("expected 2 %s chains, got %d: %+v", corrMacOSMemoryToDisk, len(got), got)
	}
	for _, c := range got {
		if strings.Contains(c.Title+" "+c.Description, "0001") {
			t.Errorf("emitted year 0001: %s | %s", c.Title, c.Description)
		}
		for _, bad := range []string{"mem-neg-win", "disk-neg-alf-app", "disk-neg-host3"} {
			if containsID(c.EventIDs, bad) {
				t.Errorf("unexpected negative event %q in %v", bad, c.EventIDs)
			}
		}
		if containsID(c.EventIDs, "mem-malfind-1") && containsID(c.EventIDs, "disk-tcc-2") {
			t.Errorf("cross-host leak between mac-mem-1 and mac-mem-2: %v", c.EventIDs)
		}
		if containsID(c.EventIDs, "mem-khook-2") {
			if !containsID(c.EventIDs, "disk-tcc-2") || !containsID(c.EventIDs, "disk-alf-2") {
				t.Errorf("mac-mem-2 chain missing expected disk targets: %v", c.EventIDs)
			}
		}
	}
}

// ---------- Chain 4: ios_sysdiagnose_exploit_chain ----------

func TestAppleIOSSysdiagnoseExploitChain_PositivesAndNegatives(t *testing.T) {
	base := appleTestBaseTime()

	events := []model.Event{
		// Positive 1: Dated high-risk memory corruption ips_crash -> undated sysdiagnose_netstat (public IP) + undated sysdiagnose_ps (suspicious_path) on iphone-1.
		{
			ID:        "ips-crash-1",
			CaseID:    "case-apple-corr",
			Host:      "iphone-1",
			EventType: corrEventAppleSysdiagnose,
			Timestamp: base,
			Extra: map[string]string{
				"record_kind":          "ips_crash",
				"proc_name":            "IMTranscoderAgent",
				"is_memory_corruption": "true",
				"is_high_risk_target":  "true",
			},
		},
		{
			ID:        "sysdiag-net-1",
			CaseID:    "case-apple-corr",
			Host:      "iphone-1",
			EventType: corrEventAppleSysdiagnose,
			Timestamp: time.Time{}, // undated snapshot
			Extra: map[string]string{
				"record_kind": "sysdiagnose_netstat",
				"remote_ip":   "203.0.113.55",
				"remote_port": "443",
				"state":       "ESTABLISHED",
			},
		},
		{
			ID:        "sysdiag-ps-1",
			CaseID:    "case-apple-corr",
			Host:      "iphone-1",
			EventType: corrEventAppleSysdiagnose,
			Timestamp: time.Time{}, // undated snapshot
			Extra: map[string]string{
				"record_kind":     "sysdiagnose_ps",
				"proc_name":       "roleaccountd",
				"proc_path":       "/private/var/db/com.apple.xpc.roleaccountd.staging/roleaccountd",
				"suspicious_path": "true",
			},
		},

		// Positive 2: Dated ips_crash -> dated public-IP network_connection within [-30m, +2h] on iphone-2.
		{
			ID:        "ips-crash-2",
			CaseID:    "case-apple-corr",
			Host:      "iphone-2",
			EventType: corrEventAppleSysdiagnose,
			Timestamp: base,
			Extra: map[string]string{
				"record_kind":          "ips_crash",
				"proc_name":            "BlastDoorService",
				"is_memory_corruption": "true",
				"is_high_risk_target":  "true",
			},
		},
		{
			ID:              "net-c2-2",
			CaseID:          "case-apple-corr",
			Host:            "iphone-2",
			EventType:       model.EventNetworkConnection,
			Timestamp:       base.Add(45 * time.Minute),
			NetworkDest:     "198.51.100.200",
			NetworkDestPort: 443,
		},

		// Negative 1: Non-memory-corruption crash (must not anchor).
		{
			ID:        "ips-neg-noncorr",
			CaseID:    "case-apple-corr",
			Host:      "iphone-1",
			EventType: corrEventAppleSysdiagnose,
			Timestamp: base,
			Extra: map[string]string{
				"record_kind":          "ips_crash",
				"proc_name":            "IMTranscoderAgent",
				"is_memory_corruption": "false",
				"is_high_risk_target":  "true",
			},
		},
		// Negative 2: Private IP netstat on iphone-1.
		{
			ID:        "sysdiag-neg-privnet",
			CaseID:    "case-apple-corr",
			Host:      "iphone-1",
			EventType: corrEventAppleSysdiagnose,
			Timestamp: time.Time{},
			Extra: map[string]string{
				"record_kind": "sysdiagnose_netstat",
				"remote_ip":   "192.168.1.10",
				"remote_port": "443",
			},
		},
		// Negative 3: Benign sysdiagnose_ps (suspicious_path=false) on iphone-1.
		{
			ID:        "sysdiag-neg-ps",
			CaseID:    "case-apple-corr",
			Host:      "iphone-1",
			EventType: corrEventAppleSysdiagnose,
			Timestamp: time.Time{},
			Extra: map[string]string{
				"record_kind":     "sysdiagnose_ps",
				"proc_name":       "SpringBoard",
				"suspicious_path": "false",
			},
		},
		// Negative 4: Out-of-window network connection (+3h) on iphone-2.
		{
			ID:              "net-neg-late-2",
			CaseID:          "case-apple-corr",
			Host:            "iphone-2",
			EventType:       model.EventNetworkConnection,
			Timestamp:       base.Add(3 * time.Hour),
			NetworkDest:     "198.51.100.201",
			NetworkDestPort: 443,
		},
	}

	corrs := BuildAppleCorrelationChains("case-apple-corr", events, hostid.Build(events))
	got := findCorrsByType(corrs, corrIOSSysdiagnoseExploit)
	if len(got) != 2 {
		t.Fatalf("expected 2 %s chains, got %d: %+v", corrIOSSysdiagnoseExploit, len(got), got)
	}
	for _, c := range got {
		if strings.Contains(c.Title+" "+c.Description, "0001") {
			t.Errorf("emitted year 0001: %s | %s", c.Title, c.Description)
		}
		for _, bad := range []string{"ips-neg-noncorr", "sysdiag-neg-privnet", "sysdiag-neg-ps", "net-neg-late-2"} {
			if containsID(c.EventIDs, bad) {
				t.Errorf("unexpected negative event %q in %v", bad, c.EventIDs)
			}
		}
		if containsID(c.EventIDs, "ips-crash-1") {
			if !containsID(c.EventIDs, "sysdiag-net-1") || !containsID(c.EventIDs, "sysdiag-ps-1") {
				t.Errorf("iphone-1 chain missing sysdiagnose targets: %v", c.EventIDs)
			}
			if containsID(c.EventIDs, "net-c2-2") {
				t.Errorf("cross-host leak from iphone-2 into iphone-1: %v", c.EventIDs)
			}
		}
	}
}

// ---------- Caps (50 chains / 25 EventIDs) + Anchor/Target Pinning ----------

func TestAppleCorrelationChains_CapsAndPinning(t *testing.T) {
	base := appleTestBaseTime()

	// 1. Test 50-chain cap with 60 distinct hosts/anchors.
	var manyHostEvents []model.Event
	for i := 0; i < 60; i++ {
		h := fmt.Sprintf("mac-cap-%03d", i)
		manyHostEvents = append(manyHostEvents,
			model.Event{
				ID:        fmt.Sprintf("dl-%03d", i),
				CaseID:    "case-cap",
				Host:      h,
				User:      "alice",
				EventType: corrEventMacOSSafariDownload,
				Timestamp: base.Add(time.Duration(i) * time.Minute),
				Extra:     map[string]string{"download_filename": "p.dmg", "download_ext": ".dmg"},
			},
			model.Event{
				ID:        fmt.Sprintf("ld-%03d", i),
				CaseID:    "case-cap",
				Host:      h,
				User:      "alice",
				EventType: corrEventMacOSLaunchdEntry,
				Timestamp: time.Time{},
				Extra:     map[string]string{"kind": "launch_agent", "label": "com.evil.cap", "is_apple_vendor": "false"},
			},
		)
	}
	capCorrs := BuildAppleCorrelationChains("case-cap", manyHostEvents, hostid.Build(manyHostEvents))
	delivCorrs := findCorrsByType(capCorrs, corrMacOSDeliveryToPersist)
	if len(delivCorrs) != maxAppleChainsPerType {
		t.Fatalf("expected %d capped chains, got %d", maxAppleChainsPerType, len(delivCorrs))
	}

	// 2. Test 25-EventID cap with primary anchor & undated primary target pinned even when 35 dated mid-links exist.
	pinEvents := []model.Event{
		{
			ID:        "z-anchor-dl",
			CaseID:    "case-pin",
			Host:      "mac-pin-01",
			User:      "alice",
			EventType: corrEventMacOSSafariDownload,
			Timestamp: base,
			Extra:     map[string]string{"download_filename": "stage.dmg", "download_ext": ".dmg"},
		},
		{
			ID:        "z-primary-tgt",
			CaseID:    "case-pin",
			Host:      "mac-pin-01",
			User:      "alice",
			EventType: corrEventMacOSLaunchdEntry,
			Timestamp: time.Time{}, // undated, would sort after all dated mid-links without pinning
			Extra:     map[string]string{"kind": "launch_agent", "label": "com.evil.pinned", "is_apple_vendor": "false"},
		},
	}
	for i := 0; i < 35; i++ {
		pinEvents = append(pinEvents, model.Event{
			ID:        fmt.Sprintf("a-mid-%02d", i),
			CaseID:    "case-pin",
			Host:      "mac-pin-01",
			User:      "alice",
			EventType: corrEventMacOSKnowledgeCEntry,
			Timestamp: base.Add(time.Duration(i+1) * time.Minute),
			Extra:     map[string]string{"bundle_id": "com.apple.Terminal"},
		})
	}
	pinCorrs := findCorrsByType(BuildAppleCorrelationChains("case-pin", pinEvents, hostid.Build(pinEvents)), corrMacOSDeliveryToPersist)
	if len(pinCorrs) != 1 {
		t.Fatalf("expected 1 pinned chain, got %d", len(pinCorrs))
	}
	if len(pinCorrs[0].EventIDs) != maxAppleChainEventIDs {
		t.Fatalf("expected %d EventIDs, got %d", maxAppleChainEventIDs, len(pinCorrs[0].EventIDs))
	}
	if !containsID(pinCorrs[0].EventIDs, "z-anchor-dl") || !containsID(pinCorrs[0].EventIDs, "z-primary-tgt") {
		t.Errorf("pinned anchor/target dropped when capping to 25 EventIDs: %v", pinCorrs[0].EventIDs)
	}
}

// ---------- End-to-End correlate.Run Integration & Determinism ----------

func TestAppleCorrelationChains_RunIntegrationAndDeterminism(t *testing.T) {
	base := appleTestBaseTime()

	events := []model.Event{
		// Chain 1
		{
			ID:        "e1-dl",
			CaseID:    "case-apple-e2e",
			Host:      "mac-e2e-1",
			User:      "alice",
			EventType: corrEventMacOSSafariDownload,
			Timestamp: base,
			Extra:     map[string]string{"download_filename": "drop.dmg", "download_ext": ".dmg"},
		},
		{
			ID:        "e1-ld",
			CaseID:    "case-apple-e2e",
			Host:      "mac-e2e-1",
			User:      "alice",
			EventType: corrEventMacOSLaunchdEntry,
			Timestamp: time.Time{},
			Extra:     map[string]string{"kind": "launch_agent", "label": "com.evil.e2e", "is_apple_vendor": "false"},
		},
		// Chain 2
		{
			ID:        "e2-tcc",
			CaseID:    "case-apple-e2e",
			Host:      "mac-e2e-2",
			User:      "bob",
			EventType: corrEventMacOSTCCGrant,
			Timestamp: base.Add(10 * time.Minute),
			Extra:     map[string]string{"service": "kTCCServiceSystemPolicyAllFiles", "client": "/tmp/agent", "auth_status": "allowed", "auth_reason": "0"},
		},
		{
			ID:              "e2-net",
			CaseID:          "case-apple-e2e",
			Host:            "mac-e2e-2",
			User:            "bob",
			EventType:       model.EventNetworkConnection,
			Timestamp:       base.Add(20 * time.Minute),
			NetworkDest:     "203.0.113.10",
			NetworkDestPort: 443,
		},
		// Chain 3
		{
			ID:        "e3-mem",
			CaseID:    "case-apple-e2e",
			Host:      "mac-e2e-3",
			EventType: corrEventMemoryMalfind,
			Timestamp: time.Time{},
			Extra:     map[string]string{"os": "mac", "plugin": "mac.malfind", "anomaly": "rwx_region"},
		},
		{
			ID:        "e3-alf",
			CaseID:    "case-apple-e2e",
			Host:      "mac-e2e-3",
			EventType: corrEventMacOSInstallALFEntry,
			Timestamp: time.Time{},
			Extra:     map[string]string{"record_kind": "alf_exception", "alf_state": "0", "is_apple_vendor": "false", "app_path": "/tmp/implant"},
		},
		// Chain 4
		{
			ID:        "e4-ips",
			CaseID:    "case-apple-e2e",
			Host:      "iphone-e2e-4",
			EventType: corrEventAppleSysdiagnose,
			Timestamp: base.Add(30 * time.Minute),
			Extra:     map[string]string{"record_kind": "ips_crash", "proc_name": "BlastDoorService", "is_memory_corruption": "true", "is_high_risk_target": "true"},
		},
		{
			ID:        "e4-ps",
			CaseID:    "case-apple-e2e",
			Host:      "iphone-e2e-4",
			EventType: corrEventAppleSysdiagnose,
			Timestamp: time.Time{},
			Extra:     map[string]string{"record_kind": "sysdiagnose_ps", "proc_name": "implant", "proc_path": "/private/var/tmp/implant", "suspicious_path": "true"},
		},
	}

	snapshot := make([]model.Event, len(events))
	copy(snapshot, events)

	reversed := make([]model.Event, len(events))
	for i := range events {
		reversed[len(events)-1-i] = events[i]
	}

	gotA := Run("case-apple-e2e", events)
	gotB := Run("case-apple-e2e", reversed)

	if !reflect.DeepEqual(events, snapshot) {
		t.Fatal("Run mutated the caller's events slice")
	}

	for _, wantType := range []string{
		corrMacOSDeliveryToPersist,
		corrMacOSTCCToExfil,
		corrMacOSMemoryToDisk,
		corrIOSSysdiagnoseExploit,
	} {
		a := findCorrsByType(gotA, wantType)
		b := findCorrsByType(gotB, wantType)
		if len(a) != 1 {
			t.Fatalf("Run expected 1 %s chain, got %d", wantType, len(a))
		}
		if !reflect.DeepEqual(a, b) {
			t.Errorf("non-deterministic %s output across reversed input:\nA=%+v\nB=%+v", wantType, a, b)
		}
		if a[0].ID == "" {
			t.Errorf("%s chain missing StableID", wantType)
		}
		if strings.Contains(a[0].Title+" "+a[0].Description, "0001") {
			t.Errorf("%s emitted year 0001: %s", wantType, a[0].Description)
		}
	}
}
