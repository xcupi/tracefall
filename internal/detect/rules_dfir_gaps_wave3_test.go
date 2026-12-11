package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestDFIRGapsWave3Rules(t *testing.T) {
	baseTS := time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC)

	t.Run("browser-exploit-crash-minidump positive and correlated URL", func(t *testing.T) {
		r := browserExploitCrashMinidumpRule{}
		events := []model.Event{
			{
				ID: "ev-visit-1", CaseID: "c1", Host: "WORKSTATION-1",
				Timestamp: baseTS.Add(-5 * time.Second),
				EventType: model.EventBrowserVisit, ArtifactType: model.ArtifactBrowserHistory,
				Extra: map[string]string{"url": "http://example-staging.test:8000/poc.html"},
			},
			{
				ID: "ev-mdmp-1", CaseID: "c1", Host: "WORKSTATION-1",
				Timestamp: baseTS,
				EventType: model.EventMinidumpException, ArtifactType: model.ArtifactWindowsMinidump,
				ProcessName: "chrome.exe", FilePath: "Crashpad/reports/crash1.dmp",
				Extra: map[string]string{
					"exception_code":          "0xc0000005",
					"exception_name":          "STATUS_ACCESS_VIOLATION",
					"exception_address":       "0x00007ff812345678",
					"access_type":             "write",
					"faulting_target_address": "0x00007ff899990000",
					"faulting_module":         "chrome.dll",
					"faulting_module_version": "140.0.7000.10",
					"faulting_location":       "chrome.dll+0x123456",
					"has_private_rwx":         "true",
					"stack_frames":            "chrome.dll+0x123456,chrome.dll+0x234567",
				},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1", len(got))
		}
		if got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh {
			t.Errorf("got sev=%s conf=%s, want high/high", got[0].Severity, got[0].Confidence)
		}
		if len(got[0].SupportingEvents) != 2 {
			t.Errorf("expected correlated browser_visit supporting event, got %d", len(got[0].SupportingEvents))
		}
	})

	t.Run("browser-exploit-crash-minidump ignores benign non-client breakpoint", func(t *testing.T) {
		r := browserExploitCrashMinidumpRule{}
		events := []model.Event{
			{
				ID: "ev-mdmp-benign", CaseID: "c1", Host: "WORKSTATION-1",
				Timestamp: baseTS, EventType: model.EventMinidumpException,
				ProcessName: "notepad.exe", FilePath: "crash.dmp",
				Extra: map[string]string{
					"exception_code":  "0x80000003",
					"exception_name":  "STATUS_BREAKPOINT",
					"has_private_rwx": "false",
				},
			},
		}
		if got := r.Evaluate(events); len(got) != 0 {
			t.Fatalf("expected 0 findings for benign breakpoint, got %d", len(got))
		}
	})

	t.Run("network-websocket-c2-session positive and loopback negative", func(t *testing.T) {
		r := networkWebSocketC2Rule{}
		events := []model.Event{
			{
				ID: "ev-ws-c2", CaseID: "c1", Timestamp: baseTS,
				EventType: model.EventWebSocketSession, ArtifactType: model.ArtifactNetworkCapture,
				NetworkSource: "10.0.0.15", NetworkDest: "198.51.100.42", NetworkDestPort: 8081,
				FilePath: "capture.pcap",
				Extra: map[string]string{
					"http_host":         "198.51.100.42:8081",
					"http_uri":          "/socket",
					"dst_is_ip_literal": "true",
					"ws_frames_c2s":     "24",
					"ws_frames_s2c":     "22",
					"ws_bytes_c2s":      "38400",
					"ws_bytes_s2c":      "6400",
					"ws_base64_frames":  "20",
					"ws_entropy_c2s":    "5.910",
					"ws_entropy_s2c":    "5.820",
				},
			},
			{
				ID: "ev-ws-hmr", CaseID: "c1", Timestamp: baseTS,
				EventType: model.EventWebSocketSession, ArtifactType: model.ArtifactNetworkCapture,
				NetworkSource: "127.0.0.1", NetworkDest: "127.0.0.1", NetworkDestPort: 5173,
				FilePath: "capture.pcap",
				Extra: map[string]string{
					"http_host":         "127.0.0.1:5173",
					"http_uri":          "/hmr",
					"dst_is_ip_literal": "true",
					"ws_frames_c2s":     "8",
					"ws_frames_s2c":     "8",
					"ws_bytes_c2s":      "400",
					"ws_bytes_s2c":      "500",
					"ws_base64_frames":  "0",
					"ws_entropy_c2s":    "3.100",
					"ws_entropy_s2c":    "3.200",
				},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1", len(got))
		}
		if got[0].Severity != model.SeverityHigh {
			t.Errorf("got sev=%s, want high", got[0].Severity)
		}
	})

	t.Run("browser-sideloaded-malicious-extension positive and builtin negative", func(t *testing.T) {
		r := browserSideloadedMaliciousExtensionRule{}
		events := []model.Event{
			{
				ID: "ev-ext-builtin", CaseID: "c1", Host: "WORKSTATION-1",
				EventType: model.EventBrowserExtension, ArtifactType: model.ArtifactBrowserExtension,
				Extra: map[string]string{
					"extension_id":          "mhjfbmdgcfjbbpaeojofohoefgiehjai",
					"name":                  "Chrome PDF Viewer",
					"is_builtin_component":  "true",
					"is_sideloaded":         "false",
					"has_broad_host_access": "true",
				},
			},
			{
				ID: "ev-ext-evil", CaseID: "c1", Host: "WORKSTATION-1",
				EventType: model.EventBrowserExtension, ArtifactType: model.ArtifactBrowserExtension,
				Extra: map[string]string{
					"extension_id":          "abcdefghijklmnopabcdefghijklmnop",
					"name":                  "Helper Utility",
					"version":               "1.0.0",
					"source_kind":           "manifest_json",
					"location_label":        "unpacked",
					"is_builtin_component":  "false",
					"is_sideloaded":         "true",
					"has_native_messaging":  "true",
					"has_broad_host_access": "true",
					"sensitive_permissions": "cookies,nativeMessaging,scripting",
					"path_is_user_writable": "true",
				},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1", len(got))
		}
		if got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh {
			t.Errorf("got sev=%s conf=%s, want high/high", got[0].Severity, got[0].Confidence)
		}
	})

	t.Run("browser-native-messaging-host-abuse manifest and EVTX", func(t *testing.T) {
		r := browserNativeMessagingHostAbuseRule{}
		events := []model.Event{
			{
				ID: "ev-nmh-benign", CaseID: "c1", Host: "WORKSTATION-1",
				EventType: model.EventBrowserNativeHost, ArtifactType: model.ArtifactBrowserExtension,
				Extra: map[string]string{
					"host_name":             "com.example.corp.agent",
					"host_path":             `C:\Program Files\CorpAgent\agent.exe`,
					"path_extension":        ".exe",
					"path_is_user_writable": "false",
					"vendor_masquerade":     "false",
				},
			},
			{
				ID: "ev-nmh-evil", CaseID: "c1", Host: "WORKSTATION-1",
				EventType: model.EventBrowserNativeHost, ArtifactType: model.ArtifactBrowserExtension,
				Extra: map[string]string{
					"host_name":             "com.adobe.browser.helper",
					"host_path":             `C:\Users\alice\Downloads\ext\bridge.exe`,
					"manifest_path":         `Users/alice/Downloads/ext/com.adobe.browser.helper.json`,
					"allowed_extension_ids": "abcdefghijklmnopabcdefghijklmnop",
					"path_extension":        ".exe",
					"path_is_user_writable": "true",
					"vendor_masquerade":     "true",
				},
			},
			{
				ID: "ev-nmh-evtx", CaseID: "c1", Host: "WORKSTATION-1",
				EventType: model.EventFileCreate, ArtifactType: model.ArtifactWindowsEventLog,
				ProcessName: "python.exe",
				FilePath:    `C:\Users\alice\Downloads\tool\native_host\com.vendor.helper.json`,
			},
		}
		got := r.Evaluate(events)
		if len(got) != 2 {
			t.Fatalf("got %d findings, want 2", len(got))
		}
	})

	t.Run("network-http-plaintext-script-staging positive and benign negative", func(t *testing.T) {
		r := networkHTTPPlaintextScriptStagingRule{}
		events := []model.Event{
			{
				ID: "ev-http-bat", CaseID: "c1", Timestamp: baseTS,
				EventType: model.EventWebRequest, ArtifactType: model.ArtifactNetworkCapture,
				NetworkSource: "10.0.0.15", NetworkDest: "198.51.100.42", NetworkDestPort: 8000,
				FilePath: "capture.pcap",
				Extra: map[string]string{
					"http_status":       "200",
					"http_host":         "staging.example.test:8000",
					"http_uri":          "/setup.bat",
					"filename":          "setup.bat",
					"content_type":      "application/x-msdos-program",
					"bytes":             "512",
					"script_indicators": "powershell,python",
				},
			},
			{
				ID: "ev-http-html", CaseID: "c1", Timestamp: baseTS,
				EventType: model.EventWebRequest, ArtifactType: model.ArtifactNetworkCapture,
				NetworkSource: "10.0.0.15", NetworkDest: "93.184.216.34", NetworkDestPort: 80,
				FilePath: "capture.pcap",
				Extra: map[string]string{
					"http_status":  "200",
					"http_host":    "example.com",
					"http_uri":     "/index.html",
					"filename":     "index.html",
					"content_type": "text/html",
					"bytes":        "1024",
				},
			},
		}
		got := r.Evaluate(events)
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1", len(got))
		}
		if got[0].Severity != model.SeverityHigh || got[0].Confidence != model.ConfidenceHigh {
			t.Errorf("got sev=%s conf=%s, want high/high", got[0].Severity, got[0].Confidence)
		}
	})
}
