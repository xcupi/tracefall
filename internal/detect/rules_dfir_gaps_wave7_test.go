package detect

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWave7_BrowserExtensionOrphanedOrSuspiciousSW(t *testing.T) {
	const caseID = "case-w7-ext"
	const colID = "col-w7-1"
	const installedID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const rogueID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	events := []model.Event{
		// Legitimate Chrome Web Store installed extension.
		{
			ID: "e-manifest-1", CaseID: caseID, CollectionID: colID, Host: "WORKSTATION-01",
			EventType: model.EventBrowserExtension, ArtifactType: model.ArtifactBrowserExtension,
			Extra: map[string]string{
				"source_kind":   "manifest_json",
				"extension_id":  installedID,
				"is_sideloaded": "false",
			},
		},
		{
			ID: "e-swdb-legit", CaseID: caseID, CollectionID: colID,
			EventType: model.EventBrowserExtension, ArtifactType: model.ArtifactBrowserExtension,
			Extra: map[string]string{
				"source_kind":  "service_worker_db",
				"extension_id": installedID,
				"script_url":   "chrome-extension://" + installedID + "/sw.js",
				"resource_id":  "10",
			},
		},
		{
			ID: "e-swscript-legit", CaseID: caseID, CollectionID: colID,
			EventType: model.EventBrowserExtension, ArtifactType: model.ArtifactBrowserExtension,
			Extra: map[string]string{
				"source_kind":       "service_worker_script",
				"resource_id":       "10",
				"script_indicators": "cookie_api_access,network_exfil_api",
			},
		},
		// Built-in component extension (must always be excluded).
		{
			ID: "e-builtin", CaseID: caseID, CollectionID: colID,
			EventType: model.EventBrowserExtension, ArtifactType: model.ArtifactBrowserExtension,
			Extra: map[string]string{
				"source_kind":  "service_worker_db",
				"extension_id": "ghbmnnjooekpmoecnnnilnnbdlolhkhi",
				"resource_id":  "11",
			},
		},
		// Orphaned rogue extension with Service Worker DB, suspicious ScriptCache JS,
		// Local Extension Settings LevelDB, 3rdparty policy, and PreferenceMAC.
		{
			ID: "e-swdb-rogue", CaseID: caseID, CollectionID: colID,
			EventType: model.EventBrowserExtension, ArtifactType: model.ArtifactBrowserExtension,
			Extra: map[string]string{
				"source_kind":  "service_worker_db",
				"extension_id": rogueID,
				"script_url":   "chrome-extension://" + rogueID + "/background.js",
				"scope_url":    "chrome-extension://" + rogueID + "/",
				"resource_id":  "42",
			},
		},
		{
			ID: "e-swscript-rogue", CaseID: caseID, CollectionID: colID,
			EventType: model.EventBrowserExtension, ArtifactType: model.ArtifactBrowserExtension,
			FilePath: "Default/Service Worker/ScriptCache/abc123_0",
			Extra: map[string]string{
				"source_kind":         "service_worker_script",
				"resource_id":         "42",
				"body_sha256":         "deadbeef",
				"script_indicators":   "cookie_api_access,managed_storage_access,wasm_or_obfuscation",
				"cookie_apis":         "chrome.cookies.getAll",
				"storage_apis":        "chrome.storage.managed",
				"obfuscation_signals": "WebAssembly",
			},
		},
		{
			ID: "e-settings-rogue", CaseID: caseID, CollectionID: colID,
			EventType: model.EventBrowserExtension, ArtifactType: model.ArtifactBrowserExtension,
			Extra: map[string]string{
				"source_kind":             "local_extension_settings",
				"extension_id":            rogueID,
				"storage_keys":            "session_cache",
				"has_sensitive_keys":      "true",
				"has_high_entropy_values": "true",
			},
		},
		{
			ID: "e-policy-rogue", CaseID: caseID, CollectionID: colID, Host: "WORKSTATION-01",
			EventType: model.EventRegistryPersistence, ArtifactType: model.ArtifactRegistryHive,
			Extra: map[string]string{
				"registry_persistence_type": "browser_extension_3rdparty_policy",
				"extension_id":              rogueID,
				"browser":                   "chrome",
				"policy_value_names":        "config_seed",
			},
		},
		{
			ID: "e-mac-rogue", CaseID: caseID, CollectionID: colID, Host: "WORKSTATION-01",
			EventType: model.EventRegistryPersistence, ArtifactType: model.ArtifactRegistryHive,
			Extra: map[string]string{
				"registry_persistence_type": "browser_extension_mac",
				"extension_id":              rogueID,
				"browser":                   "chrome",
				"persistence_lead":          "false",
			},
		},
	}

	findings := (browserExtensionOrphanedOrSuspiciousSWRule{}).Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding (rogue orphaned ext only), got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
		t.Fatalf("expected high/high, got %s/%s", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Title, rogueID) || !strings.Contains(f.Description, "background.js") {
		t.Fatalf("unexpected finding content: title=%q desc=%q", f.Title, f.Description)
	}
	if len(f.SupportingEvents) < 4 {
		t.Fatalf("expected correlated evidence events, got %v", f.SupportingEvents)
	}
}

func TestWave7_HTTPMultipartWebshellUpload(t *testing.T) {
	ts := time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID: "e-up-shell", CaseID: "c1", Timestamp: ts,
			EventType: model.EventNetworkFileTransfer, ArtifactType: model.ArtifactNetworkCapture,
			NetworkSource: "198.51.100.5", NetworkDest: "10.0.0.20", NetworkDestPort: 80,
			FilePath: "shell.aspx",
			Extra: map[string]string{
				"transfer_direction": "upload",
				"transfer_mechanism": "http_multipart",
				"http_method":        "POST",
				"http_host":          "10.0.0.20",
				"http_uri":           "/webapp/upload.aspx",
				"http_status":        "200",
				"filename":           "shell.aspx",
				"magic_type":         "script_aspx",
				"payload_size":       "1024",
				"script_markers":     "asp_code_block,dotnet_process_exec",
			},
		},
		{
			ID: "e-up-png", CaseID: "c1", Timestamp: ts.Add(time.Second),
			EventType: model.EventNetworkFileTransfer, ArtifactType: model.ArtifactNetworkCapture,
			NetworkSource: "198.51.100.5", NetworkDest: "10.0.0.20", NetworkDestPort: 80,
			FilePath: "avatar.png",
			Extra: map[string]string{
				"transfer_direction": "upload",
				"transfer_mechanism": "http_multipart",
				"http_method":        "POST",
				"http_uri":           "/profile/avatar",
				"http_status":        "200",
				"filename":           "avatar.png",
				"magic_type":         "png",
			},
		},
	}

	findings := (networkHTTPMultipartWebshellUploadRule{}).Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("expected 1 webshell upload finding, got %d", len(findings))
	}
	if findings[0].Severity != model.SeverityHigh || !strings.Contains(findings[0].Title, "shell.aspx") {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
}

func TestWave7_HTTPMultipartArchiveExfil(t *testing.T) {
	ts := time.Date(2026, 4, 4, 12, 0, 0, 0, time.UTC)
	events := []model.Event{
		// High-signal exfil: curl uploading ZIP to raw IP non-standard port.
		{
			ID: "e-exfil", CaseID: "c1", Timestamp: ts,
			EventType: model.EventNetworkFileTransfer, ArtifactType: model.ArtifactNetworkCapture,
			NetworkSource: "192.168.1.50", NetworkDest: "192.168.1.11", NetworkDestPort: 8000,
			FilePath: "bundle.zip",
			Extra: map[string]string{
				"transfer_direction": "upload",
				"transfer_mechanism": "http_multipart",
				"http_method":        "POST",
				"http_host":          "192.168.1.11:8000",
				"http_uri":           "/upload",
				"http_user_agent":    "curl/7.81.0",
				"http_status":        "200",
				"filename":           "bundle.zip",
				"magic_type":         "zip",
				"payload_size":       "4096",
			},
		},
		// Benign browser upload of ZIP to named corporate web app on standard port 443.
		{
			ID: "e-benign-zip", CaseID: "c1", Timestamp: ts.Add(time.Minute),
			EventType: model.EventNetworkFileTransfer, ArtifactType: model.ArtifactNetworkCapture,
			NetworkSource: "192.168.1.50", NetworkDest: "203.0.113.20", NetworkDestPort: 443,
			FilePath: "report.zip",
			Extra: map[string]string{
				"transfer_direction": "upload",
				"transfer_mechanism": "http_multipart",
				"http_method":        "POST",
				"http_host":          "portal.corp.example",
				"http_uri":           "/api/attachments",
				"http_user_agent":    "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
				"http_status":        "200",
				"filename":           "report.zip",
				"magic_type":         "zip",
			},
		},
	}

	findings := (networkHTTPMultipartArchiveExfilRule{}).Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("expected 1 archive exfil finding, got %d", len(findings))
	}
	if findings[0].Severity != model.SeverityHigh || !strings.Contains(findings[0].Title, "bundle.zip") {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
}

func TestWave7_BaselineRunKeyAndTemporalHygiene(t *testing.T) {
	if !isBenignEnterpriseTrayRunKey(`"C:\Program Files\VMware\VMware Tools\vmtoolsd.exe" -n vmusr`) {
		t.Fatal("expected stock VMware Tools vmtoolsd.exe Run key to be allowlisted")
	}
	if isBenignEnterpriseTrayRunKey(`"C:\Users\Public\vmtoolsd.exe" -n vmusr`) {
		t.Fatal("user-writable vmtoolsd.exe must NOT be allowlisted")
	}
	if !isRoutineBaselinePersistence(model.Event{
		EventType: model.EventRegistryPersistence,
		Extra: map[string]string{
			"registry_persistence_type": "service_image_path",
			"registry_value_data":       `%SystemRoot%\servicing\TrustedInstaller.exe`,
		},
	}) {
		t.Fatal("expected stock TrustedInstaller.exe service to be allowlisted for temporal noise")
	}
	if isRoutineBaselinePersistence(model.Event{
		EventType: model.EventRegistryPersistence,
		Extra: map[string]string{
			"registry_persistence_type": "service_image_path",
			"registry_value_data":       `C:\Temp\TrustedInstaller.exe`,
		},
	}) {
		t.Fatal("user-writable TrustedInstaller.exe must NOT be allowlisted")
	}
}
