package detect

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func appleWave4BaseTime() time.Time {
	return time.Date(2026, 11, 2, 14, 0, 0, 0, time.UTC)
}

func mkAppleWave4Event(id, eventType string, at time.Time, filePath string, extra map[string]string) model.Event {
	cp := make(map[string]string, len(extra))
	for k, v := range extra {
		cp[k] = v
	}
	return model.Event{
		ID:        id,
		CaseID:    "case-apple-w4-syn",
		Host:      "iphone-w4-01.example.com",
		User:      "mobile",
		EventType: eventType,
		Timestamp: at,
		FilePath:  filePath,
		Extra:     cp,
	}
}

func TestAppleIPSExploitCrashAnomaly(t *testing.T) {
	base := appleWave4BaseTime()
	r := appleIPSExploitCrashAnomaly{}

	events := []model.Event{
		// High positive: single memory-corruption crash of high-risk process.
		mkAppleWave4Event("ips-high-single", eventAppleSysdiagnoseEntry, base, "/var/mobile/Library/Logs/CrashReporter/IMTranscoderAgent.ips", map[string]string{
			"record_kind":          "ips_crash",
			"app_name":             "IMTranscoderAgent",
			"proc_name":            "IMTranscoderAgent",
			"proc_path":            "/System/Library/PrivateFrameworks/IMTranscoding.framework/XPCServices/IMTranscoderAgent.xpc/IMTranscoderAgent",
			"pid":                  "412",
			"bug_type":             "309",
			"os_version":           "iPhone OS 17.4.1",
			"incident_id":          "INC-001",
			"exception_type":       "EXC_BAD_ACCESS",
			"exception_signal":     "SIGSEGV",
			"exception_subtype":    "KERN_INVALID_ADDRESS at 0x0000000041414141",
			"termination_reason":   "Namespace SIGNAL, Code 11",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "true",
			"faulting_frames":      "ImageIO!JBIG2Stream::readSymbolDictSeg + 0x44",
		}),

		// Critical positive 1: PAC authentication failure in exception_subtype.
		mkAppleWave4Event("ips-crit-pac", eventAppleSysdiagnoseEntry, base.Add(5*time.Minute), "/var/mobile/Library/Logs/CrashReporter/BlastDoorService.ips", map[string]string{
			"record_kind":          "ips_crash",
			"proc_name":            "BlastDoorService",
			"exception_type":       "EXC_BAD_ACCESS",
			"exception_signal":     "SIGSEGV",
			"exception_subtype":    "KERN_INVALID_ADDRESS (possible pointer authentication failure PAC)",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "true",
			"faulting_frames":      "libobjc.A.dylib!objc_msgSend + 0x10",
		}),

		// Critical positive 2: CODESIGNING in termination_reason.
		mkAppleWave4Event("ips-crit-codesign", eventAppleSysdiagnoseEntry, base.Add(8*time.Minute), "/var/mobile/Library/Logs/CrashReporter/mediaserverd.ips", map[string]string{
			"record_kind":          "ips_crash",
			"proc_name":            "mediaserverd",
			"exception_type":       "EXC_BAD_ACCESS",
			"exception_signal":     "SIGKILL",
			"termination_reason":   "Namespace CODESIGNING, Code 2 Invalid Page",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "true",
		}),

		// Critical positive 3: Burst of 2 crashes of same high-risk process within 30 minutes -> grouped into 1 critical finding.
		mkAppleWave4Event("ips-burst-1", eventAppleSysdiagnoseEntry, base.Add(10*time.Minute), "", map[string]string{
			"record_kind":          "ips_crash",
			"proc_name":            "com.apple.WebKit.WebContent",
			"exception_type":       "EXC_BAD_ACCESS",
			"exception_signal":     "SIGSEGV",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "true",
		}),
		mkAppleWave4Event("ips-burst-2", eventAppleSysdiagnoseEntry, base.Add(28*time.Minute), "", map[string]string{
			"record_kind":          "ips_crash",
			"proc_name":            "com.apple.WebKit.WebContent",
			"exception_type":       "EXC_BAD_ACCESS",
			"exception_signal":     "SIGBUS",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "true",
		}),
		// Separate crash of same process > 30m after burst start -> separate high finding.
		mkAppleWave4Event("ips-after-window", eventAppleSysdiagnoseEntry, base.Add(60*time.Minute), "", map[string]string{
			"record_kind":          "ips_crash",
			"proc_name":            "com.apple.WebKit.WebContent",
			"exception_type":       "EXC_BAD_ACCESS",
			"exception_signal":     "SIGSEGV",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "true",
		}),

		// Undated high-risk memory corruption crash -> high, never prints year 0001.
		mkAppleWave4Event("ips-undated-1", eventAppleSysdiagnoseEntry, time.Time{}, "", map[string]string{
			"record_kind":          "ips_crash",
			"proc_name":            "SpringBoard",
			"exception_type":       "EXC_BAD_ACCESS",
			"exception_signal":     "SIGSEGV",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "true",
		}),

		// Negatives (anti-FP):
		mkAppleWave4Event("ips-neg-not-memcorr", eventAppleSysdiagnoseEntry, base, "", map[string]string{
			"record_kind":          "ips_crash",
			"proc_name":            "IMTranscoderAgent",
			"exception_type":       "EXC_CRASH",
			"is_memory_corruption": "false",
			"is_high_risk_target":  "true",
		}),
		mkAppleWave4Event("ips-neg-not-highrisk", eventAppleSysdiagnoseEntry, base, "", map[string]string{
			"record_kind":          "ips_crash",
			"proc_name":            "Calculator",
			"exception_type":       "EXC_BAD_ACCESS",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "false",
		}),
		mkAppleWave4Event("ips-neg-ps", eventAppleSysdiagnoseEntry, base, "", map[string]string{
			"record_kind":          "sysdiagnose_ps",
			"proc_name":            "IMTranscoderAgent",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "true",
			"suspicious_path":      "true",
		}),
		mkAppleWave4Event("ips-neg-netstat", eventAppleSysdiagnoseEntry, base, "", map[string]string{
			"record_kind":          "sysdiagnose_netstat",
			"remote_ip":            "198.51.100.77",
			"remote_port":          "443",
			"state":                "ESTABLISHED",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "true",
		}),
	}

	got := r.Evaluate(events)
	if len(got) != 6 {
		t.Fatalf("expected 6 findings, got %d: %+v", len(got), got)
	}

	byFirstID := map[string]model.Finding{}
	for _, f := range got {
		if f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: expected high confidence, got %q", f.SupportingEvents, f.Confidence)
		}
		if !reflect.DeepEqual(f.Techniques, []string{"T1203", "T1400"}) {
			t.Errorf("%s: unexpected techniques %v", f.SupportingEvents, f.Techniques)
		}
		if strings.Contains(f.Title+" "+f.Description, "0001") {
			t.Errorf("printed year 0001: %s | %s", f.Title, f.Description)
		}
		byFirstID[f.SupportingEvents[0]] = f
	}

	if f, ok := byFirstID["ips-high-single"]; !ok || f.Severity != model.SeverityHigh {
		t.Errorf("ips-high-single: want high, got ok=%v sev=%q", ok, f.Severity)
	}
	if f, ok := byFirstID["ips-crit-pac"]; !ok || f.Severity != model.SeverityCritical {
		t.Errorf("ips-crit-pac: want critical, got ok=%v sev=%q", ok, f.Severity)
	}
	if f, ok := byFirstID["ips-crit-codesign"]; !ok || f.Severity != model.SeverityCritical {
		t.Errorf("ips-crit-codesign: want critical, got ok=%v sev=%q", ok, f.Severity)
	}
	if f, ok := byFirstID["ips-burst-1"]; !ok || f.Severity != model.SeverityCritical || len(f.SupportingEvents) != 2 {
		t.Errorf("ips-burst-1: want critical with 2 supporting events, got ok=%v sev=%q evs=%v", ok, f.Severity, f.SupportingEvents)
	}
	if f, ok := byFirstID["ips-after-window"]; !ok || f.Severity != model.SeverityHigh || len(f.SupportingEvents) != 1 {
		t.Errorf("ips-after-window: want high with 1 event, got ok=%v sev=%q evs=%v", ok, f.Severity, f.SupportingEvents)
	}
	if f, ok := byFirstID["ips-undated-1"]; !ok || f.Severity != model.SeverityHigh {
		t.Errorf("ips-undated-1: want high, got ok=%v sev=%q", ok, f.Severity)
	}
}

func TestAppleEncryptedDMGStagingContainer(t *testing.T) {
	base := appleWave4BaseTime()
	r := appleEncryptedDMGStagingContainer{}

	events := []model.Event{
		// Medium positive: encrypted DMG outside staging/temp/hidden paths.
		mkAppleWave4Event("dmg-med-docs", eventAppleDMGMetadata, base, "/Users/alice/Documents/vault.dmg", map[string]string{
			"dmg_format":      "encrcdsa",
			"is_encrypted":    "true",
			"cipher_suite":    "AES-256-CBC",
			"key_bits":        "256",
			"dmg_uuid":        "11111111-2222-3333-4444-555555555555",
			"data_size_bytes": "1048576",
			"file_size_bytes": "1052672",
		}),
		// High escalations: staging / temp / hidden locations.
		mkAppleWave4Event("dmg-high-tmp", eventAppleDMGMetadata, base.Add(time.Minute), "/tmp/stage.dmg", map[string]string{
			"dmg_format":   "encrcdsa",
			"is_encrypted": "true",
			"cipher_suite": "AES-128",
			"key_bits":     "128",
		}),
		mkAppleWave4Event("dmg-high-privtmp", eventAppleDMGMetadata, base.Add(2*time.Minute), "/private/tmp/drop.dmg", map[string]string{
			"dmg_format":   "cdsaencr",
			"is_encrypted": "true",
		}),
		mkAppleWave4Event("dmg-high-vartmp", eventAppleDMGMetadata, base.Add(3*time.Minute), "/var/tmp/exfil.dmg", map[string]string{
			"dmg_format":   "encrcdsa",
			"is_encrypted": "true",
		}),
		mkAppleWave4Event("dmg-high-shared", eventAppleDMGMetadata, base.Add(4*time.Minute), "/Users/Shared/bundle.dmg", map[string]string{
			"dmg_format":   "encrcdsa",
			"is_encrypted": "true",
		}),
		mkAppleWave4Event("dmg-high-hidden", eventAppleDMGMetadata, time.Time{}, "/Users/alice/.cache_stage/secret.dmg", map[string]string{
			"dmg_format":   "encrcdsa",
			"is_encrypted": "true",
		}),
		// Negatives (anti-FP): unencrypted UDIF .dmg.
		mkAppleWave4Event("dmg-neg-udif-false", eventAppleDMGMetadata, base, "/tmp/installer.dmg", map[string]string{
			"dmg_format":   "udif_koly",
			"is_encrypted": "false",
		}),
		mkAppleWave4Event("dmg-neg-udif-empty", eventAppleDMGMetadata, base, "/Users/alice/Downloads/app.dmg", map[string]string{
			"dmg_format": "udif_koly",
		}),
	}

	got := r.Evaluate(events)
	wantHigh := map[string]bool{
		"dmg-high-tmp":     true,
		"dmg-high-privtmp": true,
		"dmg-high-vartmp":  true,
		"dmg-high-shared":  true,
		"dmg-high-hidden":  true,
	}
	wantMed := map[string]bool{
		"dmg-med-docs": true,
	}

	if len(got) != len(wantHigh)+len(wantMed) {
		t.Fatalf("expected %d findings, got %d: %+v", len(wantHigh)+len(wantMed), len(got), got)
	}
	for _, f := range got {
		id := f.SupportingEvents[0]
		if f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: want high confidence, got %q", id, f.Confidence)
		}
		if !reflect.DeepEqual(f.Techniques, []string{"T1560.001"}) {
			t.Errorf("%s: unexpected techniques %v", id, f.Techniques)
		}
		if strings.Contains(f.Title+" "+f.Description, "0001") {
			t.Errorf("%s: emitted year 0001", id)
		}
		if wantHigh[id] {
			if f.Severity != model.SeverityHigh {
				t.Errorf("%s: want high, got %q", id, f.Severity)
			}
		} else if wantMed[id] {
			if f.Severity != model.SeverityMedium {
				t.Errorf("%s: want medium, got %q", id, f.Severity)
			}
		} else {
			t.Errorf("unexpected finding for %q", id)
		}
	}
}

func TestIOSBackupSuspiciousProfileOrJailbreak(t *testing.T) {
	base := appleWave4BaseTime()
	r := iosBackupSuspiciousProfileOrJailbreak{}

	events := []model.Event{
		// Critical positives: jailbreak_or_implant category and path indicators.
		mkAppleWave4Event("ios-crit-cat", eventIOSBackupEntry, base, "", map[string]string{
			"record_kind":       "manifest_file",
			"file_id":           "aa001122",
			"domain":            "RootDomain",
			"relative_path":     "Library/Mobile/custom_agent.dylib",
			"artifact_category": "jailbreak_or_implant",
			"device_name":       "Alice-iPhone",
			"product_type":      "iPhone15,2",
			"product_version":   "17.4.1",
			"is_encrypted":      "false",
		}),
		mkAppleWave4Event("ios-crit-frida", eventIOSBackupEntry, base.Add(time.Minute), "", map[string]string{
			"record_kind":   "manifest_file",
			"domain":        "RootDomain",
			"relative_path": "usr/sbin/frida-server",
		}),
		mkAppleWave4Event("ios-crit-cydia", eventIOSBackupEntry, base.Add(2*time.Minute), "", map[string]string{
			"record_kind":   "manifest_file",
			"domain":        "HomeDomain",
			"relative_path": "Library/Preferences/com.saurik.Cydia.plist",
		}),
		mkAppleWave4Event("ios-crit-sileo", eventIOSBackupEntry, base.Add(3*time.Minute), "", map[string]string{
			"record_kind":   "manifest_file",
			"domain":        "HomeDomain",
			"relative_path": "Library/Caches/org.coolstar.SileoStore/state.db",
		}),
		mkAppleWave4Event("ios-crit-substrate", eventIOSBackupEntry, base.Add(4*time.Minute), "", map[string]string{
			"record_kind":   "manifest_file",
			"domain":        "RootDomain",
			"relative_path": "Library/MobileSubstrate/DynamicLibraries/hook.dylib",
		}),
		mkAppleWave4Event("ios-crit-checkra1n", eventIOSBackupEntry, base.Add(5*time.Minute), "", map[string]string{
			"record_kind":   "manifest_file",
			"domain":        "RootDomain",
			"relative_path": "var/checkra1n/bootstrap.tar",
		}),
		mkAppleWave4Event("ios-crit-unc0ver", eventIOSBackupEntry, base.Add(6*time.Minute), "", map[string]string{
			"record_kind":   "manifest_file",
			"domain":        "HomeDomain",
			"relative_path": "Library/Preferences/science.xnu.unc0ver.plist",
		}),
		mkAppleWave4Event("ios-crit-palera1n", eventIOSBackupEntry, base.Add(7*time.Minute), "", map[string]string{
			"record_kind":   "manifest_file",
			"domain":        "RootDomain",
			"relative_path": "var/jb/palera1n/loader",
		}),
		mkAppleWave4Event("ios-crit-launchd", eventIOSBackupEntry, time.Time{}, "", map[string]string{
			"record_kind":   "manifest_file",
			"domain":        "RootDomain",
			"relative_path": "Library/LaunchDaemons/com.evil.implant.plist",
		}),

		// High positives: suspicious third-party profiles.
		mkAppleWave4Event("ios-high-prof-cat", eventIOSBackupEntry, base.Add(8*time.Minute), "", map[string]string{
			"record_kind":       "manifest_file",
			"domain":            "SysSharedContainerDomain",
			"relative_path":     "Library/ConfigurationProfiles/Payload/enterprise-mdm.plist",
			"artifact_category": "profile",
		}),
		mkAppleWave4Event("ios-high-mobileconfig", eventIOSBackupEntry, base.Add(9*time.Minute), "", map[string]string{
			"record_kind":   "manifest_file",
			"domain":        "HomeDomain",
			"relative_path": "Library/Profiles/rogue-vpn.mobileconfig",
		}),
		mkAppleWave4Event("ios-high-payload-dir", eventIOSBackupEntry, time.Time{}, "", map[string]string{
			"record_kind":   "manifest_file",
			"domain":        "SystemPreferencesDomain",
			"relative_path": "Library/ConfigurationProfiles/Payload/custom_root_ca.cer",
		}),

		// Negatives (anti-FP):
		mkAppleWave4Event("ios-neg-metadata", eventIOSBackupEntry, base, "", map[string]string{
			"record_kind":       "backup_metadata",
			"artifact_category": "jailbreak_or_implant",
			"relative_path":     "frida",
			"device_name":       "Alice-iPhone",
		}),
		mkAppleWave4Event("ios-neg-apple-profile", eventIOSBackupEntry, base, "", map[string]string{
			"record_kind":       "manifest_file",
			"domain":            "SystemPreferencesDomain",
			"relative_path":     "Library/ConfigurationProfiles/Payload/com.apple.managedclient.mobileconfig",
			"artifact_category": "profile",
		}),
		mkAppleWave4Event("ios-neg-safari", eventIOSBackupEntry, base, "", map[string]string{
			"record_kind":       "manifest_file",
			"domain":            "HomeDomain",
			"relative_path":     "Library/Safari/History.db",
			"artifact_category": "safari",
		}),
		mkAppleWave4Event("ios-neg-sms", eventIOSBackupEntry, base, "", map[string]string{
			"record_kind":       "manifest_file",
			"domain":            "HomeDomain",
			"relative_path":     "Library/SMS/sms.db",
			"artifact_category": "sms",
		}),
		mkAppleWave4Event("ios-neg-addr", eventIOSBackupEntry, base, "", map[string]string{
			"record_kind":       "manifest_file",
			"domain":            "HomeDomain",
			"relative_path":     "Library/AddressBook/AddressBook.sqlitedb",
			"artifact_category": "contacts",
		}),
		mkAppleWave4Event("ios-neg-tcc", eventIOSBackupEntry, base, "", map[string]string{
			"record_kind":       "manifest_file",
			"domain":            "HomeDomain",
			"relative_path":     "Library/TCC/TCC.db",
			"artifact_category": "tcc",
		}),
	}

	got := r.Evaluate(events)
	wantCrit := map[string]bool{
		"ios-crit-cat":       true,
		"ios-crit-frida":     true,
		"ios-crit-cydia":     true,
		"ios-crit-sileo":     true,
		"ios-crit-substrate": true,
		"ios-crit-checkra1n": true,
		"ios-crit-unc0ver":   true,
		"ios-crit-palera1n":  true,
		"ios-crit-launchd":   true,
	}
	wantHigh := map[string]bool{
		"ios-high-prof-cat":     true,
		"ios-high-mobileconfig": true,
		"ios-high-payload-dir":  true,
	}

	if len(got) != len(wantCrit)+len(wantHigh) {
		t.Fatalf("expected %d findings, got %d: %+v", len(wantCrit)+len(wantHigh), len(got), got)
	}
	for _, f := range got {
		id := f.SupportingEvents[0]
		if f.Confidence != model.ConfidenceHigh {
			t.Errorf("%s: want high confidence, got %q", id, f.Confidence)
		}
		if !reflect.DeepEqual(f.Techniques, []string{"T1406", "T1176"}) {
			t.Errorf("%s: unexpected techniques %v", id, f.Techniques)
		}
		if strings.Contains(f.Title+" "+f.Description, "0001") {
			t.Errorf("%s: emitted year 0001", id)
		}
		if wantCrit[id] {
			if f.Severity != model.SeverityCritical {
				t.Errorf("%s: want critical, got %q", id, f.Severity)
			}
		} else if wantHigh[id] {
			if f.Severity != model.SeverityHigh {
				t.Errorf("%s: want high, got %q", id, f.Severity)
			}
		} else {
			t.Errorf("unexpected finding for %q", id)
		}
	}
}

func TestAppleWave4_UndatedInputsDeterminismAndCatalog(t *testing.T) {
	base := appleWave4BaseTime()

	events := []model.Event{
		// Noise event to verify Inputs() filtering.
		mkAppleWave4Event("noise-visit", eventMacOSSafariVisit, base, "", map[string]string{
			"url": "https://example.com/",
		}),
		// Undated and dated triggers for all 3 Wave 4 rules.
		mkAppleWave4Event("w4-ips-u", eventAppleSysdiagnoseEntry, time.Time{}, "", map[string]string{
			"record_kind":          "ips_crash",
			"proc_name":            "BlastDoorService",
			"exception_type":       "EXC_BAD_ACCESS",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "true",
		}),
		mkAppleWave4Event("w4-ips-d", eventAppleSysdiagnoseEntry, base, "", map[string]string{
			"record_kind":          "ips_crash",
			"proc_name":            "IMTranscoderAgent",
			"exception_subtype":    "PAC failure",
			"is_memory_corruption": "true",
			"is_high_risk_target":  "true",
		}),
		mkAppleWave4Event("w4-dmg-u", eventAppleDMGMetadata, time.Time{}, "/tmp/undated_vault.dmg", map[string]string{
			"dmg_format":   "encrcdsa",
			"is_encrypted": "true",
		}),
		mkAppleWave4Event("w4-ios-u", eventIOSBackupEntry, time.Time{}, "", map[string]string{
			"record_kind":   "manifest_file",
			"relative_path": "usr/sbin/frida-server",
		}),
	}

	reversed := make([]model.Event, len(events))
	for i := range events {
		reversed[len(events)-1-i] = events[i]
	}

	registered := map[string]bool{}
	for _, r := range All() {
		registered[r.ID()] = true
	}

	rank := map[string]int{
		model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3, model.SeverityCritical: 4,
	}
	confRank := map[string]int{
		model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3,
	}

	stripCreatedAt := func(in []model.Finding) []model.Finding {
		cp := make([]model.Finding, len(in))
		copy(cp, in)
		for i := range cp {
			cp[i].CreatedAt = time.Time{}
		}
		return cp
	}

	type inputDeclarer interface {
		Inputs() model.EventFilter
	}

	for _, r := range appleWave4Rules() {
		if !registered[r.ID()] {
			t.Errorf("rule %s not registered in All()", r.ID())
		}
		full := r.Evaluate(events)
		if len(full) == 0 {
			t.Fatalf("rule %s produced 0 findings on combined test set", r.ID())
		}
		decl, ok := r.(inputDeclarer)
		if !ok {
			t.Fatalf("rule %s does not implement Inputs()", r.ID())
		}
		filtered, err := model.SliceSource(events).Load(decl.Inputs())
		if err != nil {
			t.Fatalf("Load(%s.Inputs()): %v", r.ID(), err)
		}
		narrow := r.Evaluate(filtered)
		if !reflect.DeepEqual(stripCreatedAt(full), stripCreatedAt(narrow)) {
			t.Errorf("rule %s Inputs() mismatch: full=%d narrow=%d", r.ID(), len(full), len(narrow))
		}
		revGot := r.Evaluate(reversed)
		if !reflect.DeepEqual(stripCreatedAt(full), stripCreatedAt(revGot)) {
			t.Errorf("rule %s not deterministic on reversed input", r.ID())
		}

		doc, ok := DocFor(r.ID())
		if !ok {
			t.Fatalf("rule %s missing from catalog", r.ID())
		}
		for _, f := range full {
			if strings.Contains(f.Title+" "+f.Description, "0001") {
				t.Errorf("rule %s emitted year 0001 on undated input: %s | %s", r.ID(), f.Title, f.Description)
			}
			if !f.FirstSeen.IsZero() && f.FirstSeen.Year() < 1900 {
				t.Errorf("rule %s FirstSeen year=%d", r.ID(), f.FirstSeen.Year())
			}
			if rank[f.Severity] < rank[doc.BaseSeverity] || rank[f.Severity] > rank[doc.MaxSeverity] {
				t.Errorf("rule %s severity %q outside catalog band %q..%q", r.ID(), f.Severity, doc.BaseSeverity, doc.MaxSeverity)
			}
			if confRank[f.Confidence] < confRank[doc.BaseConfidence] || confRank[f.Confidence] > confRank[doc.MaxConfidence] {
				t.Errorf("rule %s confidence %q outside catalog band %q..%q", r.ID(), f.Confidence, doc.BaseConfidence, doc.MaxConfidence)
			}
			if !reflect.DeepEqual(f.Techniques, doc.Techniques) {
				t.Errorf("rule %s techniques %v != catalog %v", r.ID(), f.Techniques, doc.Techniques)
			}
		}
	}
}
