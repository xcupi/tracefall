package browserext

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func writeTempFile(t *testing.T, relPath, content string) string {
	t.Helper()
	full := filepath.Join(t.TempDir(), filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	return full
}

func TestParserMetadata(t *testing.T) {
	p := New()
	if got := p.Name(); got != "browserext@1" {
		t.Fatalf("Name() = %q, want %q", got, "browserext@1")
	}
	if got := p.ArtifactType(); got != model.ArtifactBrowserExtension {
		t.Fatalf("ArtifactType() = %q, want %q", got, model.ArtifactBrowserExtension)
	}
}

func TestDetect(t *testing.T) {
	p := New()
	cases := []struct {
		path string
		want bool
	}{
		{"Users/alice/AppData/Local/Google/Chrome/User Data/Default/Preferences", true},
		{"Users/alice/AppData/Local/Google/Chrome/User Data/Default/Secure Preferences", true},
		{`Users\alice\AppData\Local\Microsoft\Edge\User Data\Profile 1\Preferences`, true},
		{"Chrome/Data/profile/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json", true},
		{"Library/Application Support/Google/Chrome/NativeMessagingHosts/com.vendor.helper.json", true},
		{"etc/chromium/native-messaging-hosts/com.vendor.helper.json", true},
		{"Users/alice/Downloads/native_host/bridge.json", true},
		{"Users/alice/Downloads/com.vendor.helper.json", false},
		{"logs/okta_events.json", false},
		{"Users/alice/AppData/Local/Google/Chrome/User Data/Default/History", false},
		{"Users/alice/Downloads/._manifest.json", false},
		{"", false},
		{"Chrome/Extensions/", false},
	}
	for _, tc := range cases {
		if got := p.Detect(tc.path); got != tc.want {
			t.Errorf("Detect(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestConfirmContentAndDetectContent(t *testing.T) {
	p := New()

	prefsHeader := []byte(`{"extensions":{"settings":{}},"profile":{"name":"Default"}}`)
	securePrefsHeader := []byte(`{"protection":{"macs":{"extensions":{"settings":{}}},"super_mac":"ABC"}}`)
	mv3Manifest := []byte(`{"manifest_version":3,"name":"Helper","version":"1.0","permissions":["storage"],"background":{"service_worker":"bg.js"}}`)
	mv2Manifest := []byte(`{"manifest_version":2,"name":"Legacy","version":"2.0","browser_action":{"default_title":"Legacy"}}`)
	nativeHostChrome := []byte(`{"name":"com.example.host","description":"Native bridge","path":"C:\\Tools\\host.exe","type":"stdio","allowed_origins":["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]}`)
	nativeHostFirefox := []byte(`{"name":"org.example.host","description":"Firefox bridge","path":"/usr/local/bin/host","type":"stdio","allowed_extensions":["helper@example.org"]}`)

	// Negative cases: component updater manifests, report manifests, non-JSON, unrelated JSON.
	widevineManifest := []byte(`{"manifest_version":2,"name":"WidevineCdm","description":"Widevine Content Decryption Module","version":"4.10.2710.0","x-cdm-codecs":"vp8,vp09,avc1","os":"win","arch":"x64"}`)
	pkiMetadataManifest := []byte(`{"manifest_version":2,"name":"PKI Metadata","version":"1531"}`)
	tracefallReportManifest := []byte(`{"case_id":"case-001","generated_at":"2026-01-01T00:00:00Z","schema_version":"1.0","files":[{"path":"timeline.json"}]}`)
	nonJSONPrefs := []byte("[Settings]\nTheme=Dark\nAutoSave=1\n")
	unrelatedJSONPrefs := []byte(`{"theme":"dark","font_size":14,"recent_files":["a.txt"]}`)
	oktaTelemetry := []byte(`{"eventType":"user.session.start","actor":{"alternateId":"alice@example.com"},"published":"2026-01-01T00:00:00Z"}`)

	confirmCases := []struct {
		name   string
		header []byte
		want   bool
	}{
		{"chromium_preferences", prefsHeader, true},
		{"chromium_secure_preferences", securePrefsHeader, true},
		{"mv3_manifest", mv3Manifest, true},
		{"mv2_manifest", mv2Manifest, true},
		{"native_host_chrome", nativeHostChrome, true},
		{"native_host_firefox", nativeHostFirefox, true},
		{"widevine_component_manifest", widevineManifest, false},
		{"pki_metadata_manifest", pkiMetadataManifest, false},
		{"tracefall_report_manifest", tracefallReportManifest, false},
		{"non_json_preferences", nonJSONPrefs, false},
		{"unrelated_json_preferences", unrelatedJSONPrefs, false},
		{"okta_telemetry_json", oktaTelemetry, false},
		{"binary_nul_header", []byte("{\x00\"extensions\":{}}"), false},
		{"empty_header", nil, false},
	}
	for _, tc := range confirmCases {
		if got := p.ConfirmContent(tc.header); got != tc.want {
			t.Errorf("ConfirmContent(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	detectContentCases := []struct {
		name   string
		header []byte
		want   bool
	}{
		{"native_host_chrome", nativeHostChrome, true},
		{"native_host_firefox", nativeHostFirefox, true},
		{"chromium_preferences_not_content_detected", prefsHeader, false},
		{"mv3_manifest_not_content_detected", mv3Manifest, false},
		{"widevine_not_content_detected", widevineManifest, false},
		{"okta_not_content_detected", oktaTelemetry, false},
		{"native_host_missing_name", []byte(`{"type":"stdio","path":"/tmp/x","allowed_origins":["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]}`), false},
	}
	for _, tc := range detectContentCases {
		if got := p.DetectContent(tc.header); got != tc.want {
			t.Errorf("DetectContent(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseSecurePreferencesBuiltinComponents(t *testing.T) {
	// 13350000000000000 WebKit microseconds = 2024-01-17T21:20:00Z
	content := `{
		"protection": {"macs": {}, "super_mac": "DEADBEEF"},
		"extensions": {
			"settings": {
				"mhjfbmdgcfjbbpaeojofohoefgiehjai": {
					"location": 5,
					"from_webstore": false,
					"state": 1,
					"install_time": "13350000000000000",
					"path": "C:\\Program Files\\Google\\Chrome\\Application\\120.0\\resources\\pdf",
					"manifest": {
						"manifest_version": 2,
						"name": "Chrome PDF Viewer",
						"version": "1.0",
						"permissions": ["contentSettings"]
					}
				},
				"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {
					"location": 10,
					"from_webstore": false,
					"state": 1,
					"install_time": "13350000000000000",
					"path": "C:\\Program Files\\Google\\Chrome\\Application\\120.0\\resources\\ext_comp",
					"manifest": {
						"manifest_version": 3,
						"name": "Built-in External Component",
						"version": "2.1"
					}
				},
				"cccccccccccccccccccccccccccccccc": {
					"location": 1,
					"from_webstore": true,
					"state": 1,
					"install_time": "13350000000000000",
					"path": "cccccccccccccccccccccccccccccccc\\3.0.1_0",
					"manifest": {
						"manifest_version": 3,
						"name": "Standard Web Store Extension",
						"version": "3.0.1",
						"permissions": ["storage"]
					}
				}
			}
		}
	}`

	rel := "Users/alice/AppData/Local/Google/Chrome/User Data/Default/Secure Preferences"
	abs := writeTempFile(t, rel, content)

	p := New()
	res, err := p.ParseWithContext(abs, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext error: %v", err)
	}
	if len(res.Events) != 3 || len(res.Raw) != 3 {
		t.Fatalf("got %d events / %d raw, want 3 / 3", len(res.Events), len(res.Raw))
	}

	byID := map[string]model.Event{}
	for _, ev := range res.Events {
		byID[ev.Extra["extension_id"]] = ev
	}

	// Verify location=5 component extension.
	pdf := byID["mhjfbmdgcfjbbpaeojofohoefgiehjai"]
	if pdf.EventType != model.EventBrowserExtension {
		t.Errorf("pdf EventType = %q, want %q", pdf.EventType, model.EventBrowserExtension)
	}
	if pdf.User != "alice" {
		t.Errorf("pdf User = %q, want %q", pdf.User, "alice")
	}
	wantTime := time.Date(2024, 1, 17, 21, 20, 0, 0, time.UTC)
	if !pdf.Timestamp.Equal(wantTime) {
		t.Errorf("pdf Timestamp = %v, want %v", pdf.Timestamp, wantTime)
	}
	if pdf.Extra["source_kind"] != "preferences" {
		t.Errorf("source_kind = %q, want preferences", pdf.Extra["source_kind"])
	}
	if pdf.Extra["location"] != "5" || pdf.Extra["location_label"] != "component" {
		t.Errorf("location = (%q, %q), want (5, component)", pdf.Extra["location"], pdf.Extra["location_label"])
	}
	if pdf.Extra["is_builtin_component"] != "true" {
		t.Errorf("is_builtin_component = %q, want true", pdf.Extra["is_builtin_component"])
	}
	if pdf.Extra["is_sideloaded"] != "false" {
		t.Errorf("is_sideloaded = %q, want false", pdf.Extra["is_sideloaded"])
	}
	if pdf.Extra["path_is_user_writable"] != "false" {
		t.Errorf("path_is_user_writable = %q, want false", pdf.Extra["path_is_user_writable"])
	}

	// Verify location=10 external_component extension.
	extComp := byID["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
	if extComp.Extra["location"] != "10" || extComp.Extra["location_label"] != "external_component" {
		t.Errorf("extComp location = (%q, %q), want (10, external_component)", extComp.Extra["location"], extComp.Extra["location_label"])
	}
	if extComp.Extra["is_builtin_component"] != "true" || extComp.Extra["is_sideloaded"] != "false" {
		t.Errorf("extComp flags = builtin:%q sideloaded:%q, want true/false",
			extComp.Extra["is_builtin_component"], extComp.Extra["is_sideloaded"])
	}

	// Verify webstore extension (location=1, from_webstore=true).
	storeExt := byID["cccccccccccccccccccccccccccccccc"]
	if storeExt.Extra["from_webstore"] != "true" || storeExt.Extra["is_builtin_component"] != "false" || storeExt.Extra["is_sideloaded"] != "false" {
		t.Errorf("storeExt flags unexpected: from_webstore=%q builtin=%q sideloaded=%q",
			storeExt.Extra["from_webstore"], storeExt.Extra["is_builtin_component"], storeExt.Extra["is_sideloaded"])
	}
	if storeExt.Extra["path_is_user_writable"] != "false" {
		t.Errorf("storeExt relative profile path should not be marked user writable, got %q", storeExt.Extra["path_is_user_writable"])
	}
}

func TestParsePreferencesSideloadedUnpackedHighRisk(t *testing.T) {
	content := `{
		"profile": {"name": "Work"},
		"extensions": {
			"settings": {
				"dddddddddddddddddddddddddddddddd": {
					"location": 4,
					"from_webstore": false,
					"state": 1,
					"first_install_time": "1705526400",
					"path": "C:\\Users\\bob\\Downloads\\unpacked_ext",
					"active_permissions": {
						"api": ["nativeMessaging", "cookies", "tabs", {"fileSystem": ["write"]}],
						"explicit_host": ["<all_urls>"],
						"scriptable_host": ["https://*/*"]
					},
					"manifest": {
						"manifest_version": 3,
						"name": "Document Helper",
						"version": "0.9.0",
						"description": "Unpacked sideloaded helper",
						"permissions": ["nativeMessaging", "cookies", "scripting"],
						"host_permissions": ["<all_urls>"],
						"background": {
							"service_worker": "worker.js"
						}
					}
				}
			}
		}
	}`

	rel := "Users/bob/AppData/Local/Microsoft/Edge/User Data/Profile 1/Preferences"
	abs := writeTempFile(t, rel, content)

	p := New()
	res, err := p.ParseWithContext(abs, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext error: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}

	ev := res.Events[0]
	if ev.EventType != model.EventBrowserExtension {
		t.Errorf("EventType = %q, want %q", ev.EventType, model.EventBrowserExtension)
	}
	if ev.ProcessName != "msedge.exe" {
		t.Errorf("ProcessName = %q, want msedge.exe", ev.ProcessName)
	}
	if ev.User != "bob" {
		t.Errorf("User = %q, want bob", ev.User)
	}
	wantTime := time.Unix(1705526400, 0).UTC()
	if !ev.Timestamp.Equal(wantTime) {
		t.Errorf("Timestamp = %v, want %v", ev.Timestamp, wantTime)
	}
	if ev.Extra["location"] != "4" || ev.Extra["location_label"] != "unpacked" {
		t.Errorf("location = (%q, %q), want (4, unpacked)", ev.Extra["location"], ev.Extra["location_label"])
	}
	if ev.Extra["state"] != "enabled" || ev.Extra["state_code"] != "1" {
		t.Errorf("state = (%q, %q), want (enabled, 1)", ev.Extra["state"], ev.Extra["state_code"])
	}
	if ev.Extra["is_builtin_component"] != "false" {
		t.Errorf("is_builtin_component = %q, want false", ev.Extra["is_builtin_component"])
	}
	if ev.Extra["is_sideloaded"] != "true" {
		t.Errorf("is_sideloaded = %q, want true", ev.Extra["is_sideloaded"])
	}
	if ev.Extra["has_native_messaging"] != "true" {
		t.Errorf("has_native_messaging = %q, want true", ev.Extra["has_native_messaging"])
	}
	if ev.Extra["has_broad_host_access"] != "true" {
		t.Errorf("has_broad_host_access = %q, want true", ev.Extra["has_broad_host_access"])
	}
	if ev.Extra["path_is_user_writable"] != "true" {
		t.Errorf("path_is_user_writable = %q, want true", ev.Extra["path_is_user_writable"])
	}
	if ev.Extra["background_script"] != "worker.js" {
		t.Errorf("background_script = %q, want worker.js", ev.Extra["background_script"])
	}
	if ev.Extra["browser_profile"] != "Profile 1" {
		t.Errorf("browser_profile = %q, want Profile 1", ev.Extra["browser_profile"])
	}
	sens := ev.Extra["sensitive_permissions"]
	for _, wantPerm := range []string{"cookies", "nativeMessaging", "scripting", "tabs"} {
		if !strings.Contains(sens, wantPerm) {
			t.Errorf("sensitive_permissions %q missing %q", sens, wantPerm)
		}
	}
}

func TestParseExtensionManifestMV3(t *testing.T) {
	content := `{
		"manifest_version": 3,
		"name": "Workspace Sync Assistant",
		"version": "1.2.3",
		"description": "Syncs browser tabs with workspace notes",
		"permissions": ["nativeMessaging", "cookies", "storage"],
		"host_permissions": ["https://*/*", "http://localhost/*"],
		"optional_permissions": ["clipboardRead"],
		"background": {
			"service_worker": "js/background.js"
		},
		"content_scripts": [
			{
				"matches": ["https://*.example.com/*", "<all_urls>"],
				"js": ["js/inject.js", "js/dom.js"]
			}
		]
	}`

	rel := "Chrome/Data/profile/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/1.2.3_0/manifest.json"
	abs := writeTempFile(t, rel, content)

	p := New()
	if !p.Detect(rel) {
		t.Fatalf("Detect(%q) = false, want true", rel)
	}
	if !p.ConfirmContent([]byte(content)) {
		t.Fatalf("ConfirmContent(mv3 manifest) = false, want true")
	}

	res, err := p.ParseWithContext(abs, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext error: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1 / 1", len(res.Events), len(res.Raw))
	}

	ev := res.Events[0]
	if ev.EventType != model.EventBrowserExtension {
		t.Errorf("EventType = %q, want %q", ev.EventType, model.EventBrowserExtension)
	}
	if !ev.Timestamp.IsZero() {
		t.Errorf("manifest.json event should be undated, got %v", ev.Timestamp)
	}
	if ev.Extra["source_kind"] != "manifest_json" {
		t.Errorf("source_kind = %q, want manifest_json", ev.Extra["source_kind"])
	}
	if ev.Extra["extension_id"] != "abcdefghijklmnopabcdefghijklmnop" {
		t.Errorf("extension_id = %q, want abcdefghijklmnopabcdefghijklmnop", ev.Extra["extension_id"])
	}
	if ev.Extra["name"] != "Workspace Sync Assistant" {
		t.Errorf("name = %q", ev.Extra["name"])
	}
	if ev.Extra["version"] != "1.2.3" {
		t.Errorf("version = %q", ev.Extra["version"])
	}
	if ev.Extra["manifest_version"] != "3" {
		t.Errorf("manifest_version = %q, want 3", ev.Extra["manifest_version"])
	}
	if ev.Extra["background_script"] != "js/background.js" {
		t.Errorf("background_script = %q, want js/background.js", ev.Extra["background_script"])
	}
	if ev.Extra["content_script_files"] != "js/inject.js,js/dom.js" {
		t.Errorf("content_script_files = %q, want js/inject.js,js/dom.js", ev.Extra["content_script_files"])
	}
	if !strings.Contains(ev.Extra["host_permissions"], "https://*/*") {
		t.Errorf("host_permissions = %q, expected https://*/*", ev.Extra["host_permissions"])
	}
	if ev.Extra["is_sideloaded"] != "true" {
		t.Errorf("is_sideloaded = %q, want true (no update_url)", ev.Extra["is_sideloaded"])
	}
	if ev.Extra["has_native_messaging"] != "true" {
		t.Errorf("has_native_messaging = %q, want true", ev.Extra["has_native_messaging"])
	}
	if ev.Extra["has_broad_host_access"] != "true" {
		t.Errorf("has_broad_host_access = %q, want true", ev.Extra["has_broad_host_access"])
	}
	if !strings.Contains(ev.Extra["sensitive_permissions"], "clipboardRead") ||
		!strings.Contains(ev.Extra["sensitive_permissions"], "cookies") ||
		!strings.Contains(ev.Extra["sensitive_permissions"], "nativeMessaging") {
		t.Errorf("sensitive_permissions = %q, missing expected entries", ev.Extra["sensitive_permissions"])
	}
}

func TestParseExtensionManifestMV2AndStagingClassification(t *testing.T) {
	p := New()

	// Web Store MV2 extension with update_url in standard Extensions directory.
	webstoreContent := `{
		"manifest_version": 2,
		"name": "Tab Organizer",
		"version": "2.4.0",
		"update_url": "https://clients2.google.com/service/update2/crx",
		"permissions": ["storage", "tabs"],
		"background": {
			"scripts": ["bg_a.js", "bg_b.js"]
		}
	}`
	webstoreRel := "Users/alice/AppData/Local/Google/Chrome/User Data/Default/Extensions/fedcbafedcbafedcbafedcbafedcbafe/2.4.0_0/manifest.json"
	webstoreAbs := writeTempFile(t, webstoreRel, webstoreContent)
	res, err := p.ParseWithContext(webstoreAbs, parsers.ParseContext{EvidencePath: webstoreRel})
	if err != nil {
		t.Fatalf("ParseWithContext(webstore mv2) error: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Extra["manifest_version"] != "2" {
		t.Errorf("manifest_version = %q, want 2", ev.Extra["manifest_version"])
	}
	if ev.Extra["background_script"] != "bg_a.js,bg_b.js" {
		t.Errorf("background_script = %q, want bg_a.js,bg_b.js", ev.Extra["background_script"])
	}
	if ev.Extra["is_sideloaded"] != "false" {
		t.Errorf("is_sideloaded = %q, want false for webstore extension with update_url", ev.Extra["is_sideloaded"])
	}

	// Same manifest dropped into a Downloads staging path -> classified as sideloaded.
	stagingRel := "Users/alice/Downloads/unpacked_ext/manifest.json"
	stagingAbs := writeTempFile(t, stagingRel, webstoreContent)
	res2, err := p.ParseWithContext(stagingAbs, parsers.ParseContext{EvidencePath: stagingRel})
	if err != nil {
		t.Fatalf("ParseWithContext(staging mv2) error: %v", err)
	}
	if len(res2.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res2.Events))
	}
	if res2.Events[0].Extra["is_sideloaded"] != "true" {
		t.Errorf("staging is_sideloaded = %q, want true", res2.Events[0].Extra["is_sideloaded"])
	}
	if res2.Events[0].Extra["path_is_user_writable"] != "true" {
		t.Errorf("staging path_is_user_writable = %q, want true", res2.Events[0].Extra["path_is_user_writable"])
	}
}

func TestParseNonExtensionManifestsRejectedAndZeroEvents(t *testing.T) {
	p := New()

	cases := []struct {
		name    string
		rel     string
		content string
	}{
		{
			name: "widevine_component_manifest",
			rel:  "Chrome/User Data/WidevineCdm/4.10.2710.0/manifest.json",
			content: `{
				"manifest_version": 2,
				"name": "WidevineCdm",
				"description": "Widevine Content Decryption Module",
				"version": "4.10.2710.0",
				"x-cdm-module-versions": "4",
				"os": "win",
				"arch": "x64"
			}`,
		},
		{
			name: "tracefall_report_manifest",
			rel:  "export/manifest.json",
			content: `{
				"case_id": "case-123",
				"generated_at": "2026-01-15T12:00:00Z",
				"artifacts": ["timeline.json", "findings.json"]
			}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if p.ConfirmContent([]byte(tc.content)) {
				t.Fatalf("ConfirmContent(%s) = true, want false", tc.name)
			}
			abs := writeTempFile(t, tc.rel, tc.content)
			res, err := p.ParseWithContext(abs, parsers.ParseContext{EvidencePath: tc.rel})
			if err != nil {
				t.Fatalf("ParseWithContext(%s) unexpected error: %v", tc.name, err)
			}
			if len(res.Events) != 0 {
				t.Fatalf("ParseWithContext(%s) emitted %d events, want 0", tc.name, len(res.Events))
			}
		})
	}
}

func TestParseNativeMessagingHosts(t *testing.T) {
	p := New()

	t.Run("chrome_masquerade_user_writable", func(t *testing.T) {
		content := `{
			"name": "com.adobe.browser.helper",
			"description": "Browser bridge helper",
			"path": "C:\\Users\\alice\\Downloads\\helper\\bridge.exe",
			"type": "stdio",
			"allowed_origins": [
				"chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
				"chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba/"
			]
		}`
		// Standalone path without NativeMessagingHosts to verify DetectContent discovery.
		rel := "Users/alice/Downloads/helper/com.adobe.browser.helper.json"
		if p.Detect(rel) {
			t.Fatalf("Detect(%q) = true, want false (should rely on DetectContent)", rel)
		}
		if !p.DetectContent([]byte(content)) {
			t.Fatalf("DetectContent = false, want true")
		}
		abs := writeTempFile(t, rel, content)
		res, err := p.ParseWithContext(abs, parsers.ParseContext{EvidencePath: rel})
		if err != nil {
			t.Fatalf("ParseWithContext error: %v", err)
		}
		if len(res.Events) != 1 {
			t.Fatalf("got %d events, want 1", len(res.Events))
		}
		ev := res.Events[0]
		if ev.EventType != model.EventBrowserNativeHost {
			t.Errorf("EventType = %q, want %q", ev.EventType, model.EventBrowserNativeHost)
		}
		if ev.FilePath != `C:\Users\alice\Downloads\helper\bridge.exe` {
			t.Errorf("FilePath = %q, want host_path", ev.FilePath)
		}
		if ev.ProcessName != "bridge.exe" {
			t.Errorf("ProcessName = %q, want bridge.exe", ev.ProcessName)
		}
		if ev.User != "alice" {
			t.Errorf("User = %q, want alice", ev.User)
		}
		if ev.Extra["manifest_path"] != rel {
			t.Errorf("manifest_path = %q, want %q", ev.Extra["manifest_path"], rel)
		}
		if ev.Extra["host_name"] != "com.adobe.browser.helper" {
			t.Errorf("host_name = %q", ev.Extra["host_name"])
		}
		if ev.Extra["host_type"] != "stdio" {
			t.Errorf("host_type = %q, want stdio", ev.Extra["host_type"])
		}
		if ev.Extra["path_is_user_writable"] != "true" {
			t.Errorf("path_is_user_writable = %q, want true", ev.Extra["path_is_user_writable"])
		}
		if ev.Extra["vendor_masquerade"] != "true" {
			t.Errorf("vendor_masquerade = %q, want true", ev.Extra["vendor_masquerade"])
		}
		if ev.Extra["path_extension"] != ".exe" {
			t.Errorf("path_extension = %q, want .exe", ev.Extra["path_extension"])
		}
		wantIDs := "abcdefghijklmnopabcdefghijklmnop,ponmlkjihgfedcbaponmlkjihgfedcba"
		if ev.Extra["allowed_extension_ids"] != wantIDs {
			t.Errorf("allowed_extension_ids = %q, want %q", ev.Extra["allowed_extension_ids"], wantIDs)
		}
	})

	t.Run("firefox_allowed_extensions_relative_path", func(t *testing.T) {
		content := `{
			"name": "org.mozilla.companion.bridge",
			"description": "Companion host",
			"path": "scripts/companion.py",
			"type": "stdio",
			"allowed_extensions": [
				"companion@example.org",
				"{12345678-1234-1234-1234-1234567890ab}"
			]
		}`
		rel := "home/carol/.mozilla/native-messaging-hosts/org.mozilla.companion.bridge.json"
		if !p.Detect(rel) {
			t.Fatalf("Detect(%q) = false, want true", rel)
		}
		if !p.ConfirmContent([]byte(content)) {
			t.Fatalf("ConfirmContent = false, want true")
		}
		abs := writeTempFile(t, rel, content)
		res, err := p.ParseWithContext(abs, parsers.ParseContext{EvidencePath: rel})
		if err != nil {
			t.Fatalf("ParseWithContext error: %v", err)
		}
		if len(res.Events) != 1 {
			t.Fatalf("got %d events, want 1", len(res.Events))
		}
		ev := res.Events[0]
		if ev.EventType != model.EventBrowserNativeHost {
			t.Errorf("EventType = %q, want %q", ev.EventType, model.EventBrowserNativeHost)
		}
		if ev.Extra["path_is_user_writable"] != "true" {
			t.Errorf("relative path should be user writable, got %q", ev.Extra["path_is_user_writable"])
		}
		if ev.Extra["vendor_masquerade"] != "true" {
			t.Errorf("vendor_masquerade = %q, want true", ev.Extra["vendor_masquerade"])
		}
		if ev.Extra["path_extension"] != ".py" {
			t.Errorf("path_extension = %q, want .py", ev.Extra["path_extension"])
		}
		wantIDs := "companion@example.org,{12345678-1234-1234-1234-1234567890ab}"
		if ev.Extra["allowed_extension_ids"] != wantIDs {
			t.Errorf("allowed_extension_ids = %q, want %q", ev.Extra["allowed_extension_ids"], wantIDs)
		}
	})

	t.Run("benign_program_files_host", func(t *testing.T) {
		content := `{
			"name": "com.adobe.acrobat.chrome_webcapture",
			"description": "Adobe Acrobat Web Capture",
			"path": "C:\\Program Files\\Adobe\\Acrobat\\NativeMessagingHost\\host.exe",
			"type": "stdio",
			"allowed_origins": [
				"chrome-extension://efaidnbmnnnibpcajpcglclefindmkaj/"
			]
		}`
		rel := "Program Files/Adobe/Acrobat/NativeMessagingHosts/com.adobe.acrobat.chrome_webcapture.json"
		abs := writeTempFile(t, rel, content)
		res, err := p.ParseWithContext(abs, parsers.ParseContext{EvidencePath: rel})
		if err != nil {
			t.Fatalf("ParseWithContext error: %v", err)
		}
		if len(res.Events) != 1 {
			t.Fatalf("got %d events, want 1", len(res.Events))
		}
		ev := res.Events[0]
		if ev.Extra["path_is_user_writable"] != "false" {
			t.Errorf("path_is_user_writable = %q, want false", ev.Extra["path_is_user_writable"])
		}
		if ev.Extra["vendor_masquerade"] != "false" {
			t.Errorf("vendor_masquerade = %q, want false", ev.Extra["vendor_masquerade"])
		}
		if ev.Extra["allowed_extension_ids"] != "efaidnbmnnnibpcajpcglclefindmkaj" {
			t.Errorf("allowed_extension_ids = %q", ev.Extra["allowed_extension_ids"])
		}
	})
}

func TestPreferencesExtensionCapAndDedupSafety(t *testing.T) {
	// Verify that more than maxExtensions (512) entries are capped cleanly and
	// that multiple extensions without paths sharing a timestamp get unique dedup hashes.
	var sb strings.Builder
	sb.WriteString(`{"extensions":{"settings":{`)
	for i := 0; i < 520; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		id := fmt.Sprintf("ext%029d", i)
		fmt.Fprintf(&sb, `"%s":{"location":1,"from_webstore":true,"state":1,"install_time":"13350000000000000","manifest":{"manifest_version":3,"name":"Ext %d","version":"1.0"}}`, id, i)
	}
	sb.WriteString(`}}}`)

	rel := "Users/dave/AppData/Local/Google/Chrome/User Data/Default/Preferences"
	abs := writeTempFile(t, rel, sb.String())

	p := New()
	res, err := p.ParseWithContext(abs, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext error: %v", err)
	}
	if len(res.Events) != maxExtensions {
		t.Fatalf("got %d events, want cap %d", len(res.Events), maxExtensions)
	}
	if res.Coverage == nil || !res.Coverage.LimitReached {
		t.Fatalf("expected Coverage.LimitReached = true")
	}

	hashes := map[string]bool{}
	for _, ev := range res.Events {
		h := ev.ComputeDedupHash()
		if hashes[h] {
			t.Fatalf("duplicate DedupHash detected for %s", ev.SourceReference)
		}
		hashes[h] = true
	}
}

func TestParseChromiumTimestamps(t *testing.T) {
	want := time.Date(2024, 1, 17, 21, 20, 0, 0, time.UTC)
	cases := []struct {
		name string
		raw  string
		want time.Time
	}{
		{"webkit_us", "13350000000000000", want},
		{"windows_filetime", "133500000000000000", want},
		{"unix_us", "1705526400000000", want},
		{"unix_ms", "1705526400000", want},
		{"unix_sec", "1705526400", want},
		{"rfc3339", "2024-01-17T21:20:00Z", want},
		{"zero", "0", time.Time{}},
		{"empty", "", time.Time{}},
	}
	for _, tc := range cases {
		got := parseChromiumTimestamp(tc.raw)
		if !got.Equal(tc.want) {
			t.Errorf("parseChromiumTimestamp(%s=%q) = %v, want %v", tc.name, tc.raw, got, tc.want)
		}
	}
}

func TestConfirmContent512ByteWindowManifestVersionAfterKey(t *testing.T) {
	p := New()

	// Realistic Chrome Web Store manifest with alphabetically ordered keys where
	// "author", "description", "icons", and a 392-byte RSA public "key" push
	// "manifest_version" past byte 600 (well beyond parsers.SniffLength = 512).
	rsaPubKey := "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + strings.Repeat("AbCdEfGh01234567", 22) + "IDAQAB"
	if len(rsaPubKey) < 392 {
		t.Fatalf("expected RSA key >= 392 bytes, got %d", len(rsaPubKey))
	}

	raw := fmt.Sprintf(`{
  "author": "Example Productivity Team",
  "description": "Enterprise document annotation and collaboration companion for Chromium browsers with offline caching and tab synchronization.",
  "icons": {
    "16": "icons/icon16.png",
    "48": "icons/icon48.png",
    "128": "icons/icon128.png"
  },
  "key": "%s",
  "manifest_version": 3,
  "name": "Example Annotation Helper",
  "permissions": ["cookies", "storage"],
  "background": {
    "service_worker": "background.js"
  },
  "update_url": "https://clients2.google.com/service/update2/crx",
  "version": "2.1.0"
}`, rsaPubKey)

	mvPos := strings.Index(raw, `"manifest_version"`)
	if mvPos <= 600 {
		t.Fatalf("test setup error: manifest_version at byte %d, want > 600", mvPos)
	}
	if len(raw) <= parsers.SniffLength {
		t.Fatalf("test setup error: raw length %d <= SniffLength %d", len(raw), parsers.SniffLength)
	}

	header := []byte(raw[:parsers.SniffLength])
	if !p.ConfirmContent(header) {
		t.Fatalf("ConfirmContent(raw[:%d]) = false, want true when manifest_version sits at byte %d", parsers.SniffLength, mvPos)
	}

	rel := "Users/alice/AppData/Local/Google/Chrome/User Data/Default/Extensions/abcdefghijklmnopabcdefghijklmnop/2.1.0_0/manifest.json"
	abs := writeTempFile(t, rel, raw)
	res, err := p.ParseWithContext(abs, parsers.ParseContext{EvidencePath: rel})
	if err != nil {
		t.Fatalf("ParseWithContext error: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Extra["manifest_version"] != "3" || ev.Extra["name"] != "Example Annotation Helper" || ev.Extra["background_script"] != "background.js" {
		t.Errorf("unexpected parsed manifest event: %+v", ev.Extra)
	}

	// Also verify leading content_scripts pushing manifest_version past 512 bytes.
	csRaw := fmt.Sprintf(`{
  "content_scripts": [
    {
      "matches": ["https://*.example.com/*", "https://*.corp.example.org/*"],
      "js": ["%s/inject.js", "content/observer.js"]
    }
  ],
  "manifest_version": 3,
  "name": "Content Script First",
  "version": "1.0.0"
}`, strings.Repeat("nested/", 60))
	if strings.Index(csRaw, `"manifest_version"`) <= parsers.SniffLength {
		t.Fatalf("expected manifest_version past byte %d", parsers.SniffLength)
	}
	if !p.ConfirmContent([]byte(csRaw[:parsers.SniffLength])) {
		t.Fatalf("ConfirmContent(content_scripts[:512]) = false, want true")
	}

	// Ensure component updater manifest is still rejected even when truncated.
	widevine := []byte(`{"manifest_version":2,"name":"WidevineCdm","description":"Widevine Content Decryption Module","version":"4.10.2710.0","x-cdm-codecs":"vp8,vp09,avc1"}`)
	if p.ConfirmContent(widevine) {
		t.Fatalf("ConfirmContent(widevine) = true, want false")
	}
}
