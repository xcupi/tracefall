package macoslaunchd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/appleplist"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()

	if p.Name() != "macoslaunchd@1" {
		t.Fatalf("Name() = %q, want macoslaunchd@1", p.Name())
	}
	if p.ArtifactType() != model.ArtifactMacOSLaunchd {
		t.Fatalf("ArtifactType() = %q, want %q", p.ArtifactType(), model.ArtifactMacOSLaunchd)
	}

	wantMatch := []string{
		"Library/LaunchDaemons/com.example.agent.plist",
		"System/Library/LaunchAgents/com.apple.spotlight.plist",
		"Users/alice/Library/LaunchAgents/com.example.sync.plist",
		`Users\alice\Library\LaunchAgents\com.example.sync.plist`,
		"Library/SystemExtensions/db.plist",
		"SystemExtensions/db.plist",
		"Library/Preferences/com.apple.system_extension.plist",
		"Users/alice/Library/Preferences/com.apple.loginitems.plist",
		"Users/alice/Library/Preferences/com.apple.loginitems.example.plist",
		"Users/alice/Library/Application Support/com.apple.backgroundtaskmanagementagent/LoginItems/custom.plist",
	}
	for _, rel := range wantMatch {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	wantReject := []string{
		"private/var/db/dslocal/nodes/Default/users/alice.plist",
		"Users/alice/Library/Safari/Downloads.plist",
		"Applications/Example.app/Contents/Info.plist",
		"Library/Preferences/com.apple.alf.plist",
		"Library/Preferences/com.apple.finder.plist",
		"Library/LaunchDaemons/._com.example.agent.plist",
		"Library/LaunchDaemons/README.txt",
		"Windows/System32/config/SYSTEM",
		"etc/systemd/system/example.service",
		"",
	}
	for _, rel := range wantReject {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	if !p.ConfirmContent([]byte("bplist00\x00\x01")) {
		t.Error("ConfirmContent(bplist00) = false, want true")
	}
	if !p.ConfirmContent([]byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict/></plist>`)) {
		t.Error("ConfirmContent(xml plist) = false, want true")
	}
	if p.ConfirmContent([]byte(`{"not":"a plist"}`)) {
		t.Error("ConfirmContent(json) = true, want false")
	}
	if p.ConfirmContent([]byte("SQLite format 3\x00")) {
		t.Error("ConfirmContent(sqlite) = true, want false")
	}
	if p.ConfirmContent(nil) {
		t.Error("ConfirmContent(nil) = true, want false")
	}
}

func TestParseLaunchAgentBinary_DYLDAndSecretZeroLeak(t *testing.T) {
	const (
		secretEnvToken = "SUPER_SECRET_ENV_API_TOKEN_12345"
		secretEnvAWS   = "AWS_SENTINEL_SECRET_67890"
		secretCLIToken = "SECRET_CLI_TOKEN_999"
		secretURLPass  = "SUPER_SECRET_URL_PASS_888"
		dyldLibPath    = "/Users/Shared/libinject.dylib"
	)

	plistDict := map[string]any{
		"Label": "com.apple.fakeupdater",
		"ProgramArguments": []any{
			"/usr/bin/curl",
			"--token", secretCLIToken,
			"https://svcuser:" + secretURLPass + "@api.example.com/v1/checkin",
		},
		"RunAtLoad":         true,
		"KeepAlive":         map[string]any{"SuccessfulExit": false},
		"StartInterval":     int64(300),
		"WatchPaths":        []any{"/Users/alice/Documents", "/tmp/trigger"},
		"WorkingDirectory":  "/tmp",
		"StandardOutPath":   "/tmp/agent.out",
		"StandardErrorPath": "/tmp/agent.err",
		"EnvironmentVariables": map[string]any{
			"DYLD_INSERT_LIBRARIES": dyldLibPath,
			"API_TOKEN":             secretEnvToken,
			"AWS_SECRET_ACCESS_KEY": secretEnvAWS,
		},
	}

	rawBinary, err := appleplist.EncodeBinary(plistDict)
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}

	dir := t.TempDir()
	fpath := filepath.Join(dir, "com.apple.fakeupdater.plist")
	if err := os.WriteFile(fpath, rawBinary, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	p := New()
	res, err := p.ParseWithContext(fpath, parsers.ParseContext{
		EvidencePath: "Users/alice/Library/LaunchAgents/com.apple.fakeupdater.plist",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}

	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1 / 1", len(res.Events), len(res.Raw))
	}
	if res.Coverage == nil || res.Coverage.RecordsRead != 1 || res.Coverage.Mapped != 1 || res.Coverage.Undated != 1 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	ev := res.Events[0]
	if ev.EventType != model.EventMacOSLaunchdEntry {
		t.Errorf("EventType = %q, want %q", ev.EventType, model.EventMacOSLaunchdEntry)
	}
	if ev.ArtifactType != model.ArtifactMacOSLaunchd {
		t.Errorf("ArtifactType = %q, want %q", ev.ArtifactType, model.ArtifactMacOSLaunchd)
	}
	if !ev.Timestamp.IsZero() {
		t.Errorf("Timestamp = %v, want zero time", ev.Timestamp)
	}
	if ev.User != "alice" {
		t.Errorf("User = %q, want alice", ev.User)
	}
	if ev.ProcessPath != "/usr/bin/curl" {
		t.Errorf("ProcessPath = %q, want /usr/bin/curl", ev.ProcessPath)
	}
	if ev.ProcessName != "curl" {
		t.Errorf("ProcessName = %q, want curl", ev.ProcessName)
	}
	if ev.FilePath != "Users/alice/Library/LaunchAgents/com.apple.fakeupdater.plist" {
		t.Errorf("FilePath = %q", ev.FilePath)
	}

	wantExtra := map[string]string{
		"kind":                  "launch_agent",
		"scope":                 "user",
		"label":                 "com.apple.fakeupdater",
		"program":               "/usr/bin/curl",
		"run_at_load":           "true",
		"keep_alive":            "true",
		"start_interval":        "300",
		"watch_paths":           "/Users/alice/Documents,/tmp/trigger",
		"user_name":             "alice",
		"working_directory":     "/tmp",
		"standard_out_path":     "/tmp/agent.out",
		"standard_error_path":   "/tmp/agent.err",
		"dyld_insert_libraries": dyldLibPath,
		"env_var_keys":          "API_TOKEN,AWS_SECRET_ACCESS_KEY,DYLD_INSERT_LIBRARIES",
		"is_apple_vendor":       "false",
		"plist_format":          "bplist00",
	}
	for k, want := range wantExtra {
		if got := ev.Extra[k]; got != want {
			t.Errorf("Extra[%q] = %q, want %q", k, got, want)
		}
	}
	if ev.Extra["claim_note"] == "" {
		t.Error("Extra[claim_note] is empty")
	}

	// Verify 1:1 RawEvidence is valid JSON.
	var parsedRaw map[string]any
	if err := json.Unmarshal([]byte(res.Raw[0].Raw), &parsedRaw); err != nil {
		t.Fatalf("RawEvidence is not valid JSON: %v", err)
	}
	if res.Raw[0].SourceReference != ev.SourceReference {
		t.Errorf("Raw.SourceReference = %q, Event.SourceReference = %q", res.Raw[0].SourceReference, ev.SourceReference)
	}

	// Critical zero-secret-leakage verification across CommandLine, Extra, and RawEvidence.
	sentinels := []string{secretEnvToken, secretEnvAWS, secretCLIToken, secretURLPass}
	for _, s := range sentinels {
		if strings.Contains(ev.CommandLine, s) {
			t.Errorf("secret %q leaked into Event.CommandLine: %q", s, ev.CommandLine)
		}
		for k, v := range ev.Extra {
			if strings.Contains(v, s) {
				t.Errorf("secret %q leaked into Event.Extra[%q]: %q", s, k, v)
			}
		}
		if strings.Contains(res.Raw[0].Raw, s) {
			t.Errorf("secret %q leaked into RawEvidence: %q", s, res.Raw[0].Raw)
		}
	}
}

func TestParseLaunchDaemonXML_AppleVendorTrueVsFalse(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// 1. Legitimate Apple system LaunchDaemon -> is_apple_vendor = true.
	appleXML := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.apple.mDNSResponder</string>
	<key>Program</key>
	<string>/usr/sbin/mDNSResponder</string>
	<key>UserName</key>
	<string>_mdnsresponder</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
</dict>
</plist>`
	appleFile := filepath.Join(dir, "com.apple.mDNSResponder.plist")
	if err := os.WriteFile(appleFile, []byte(appleXML), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	resApple, err := p.ParseWithContext(appleFile, parsers.ParseContext{
		EvidencePath: "System/Library/LaunchDaemons/com.apple.mDNSResponder.plist",
	})
	if err != nil {
		t.Fatalf("ParseWithContext apple: %v", err)
	}
	evA := resApple.Events[0]
	if evA.Extra["kind"] != "launch_daemon" || evA.Extra["scope"] != "system" {
		t.Errorf("apple kind/scope = %q/%q, want launch_daemon/system", evA.Extra["kind"], evA.Extra["scope"])
	}
	if evA.Extra["is_apple_vendor"] != "true" {
		t.Errorf("apple is_apple_vendor = %q, want true", evA.Extra["is_apple_vendor"])
	}
	if evA.Extra["plist_format"] != "xml" {
		t.Errorf("apple plist_format = %q, want xml", evA.Extra["plist_format"])
	}
	if evA.User != "_mdnsresponder" {
		t.Errorf("apple User = %q, want _mdnsresponder", evA.User)
	}

	// 2. Masquerading LaunchDaemon with com.apple.* label pointing outside Apple system dirs -> is_apple_vendor = false.
	spoofXML := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.apple.securityhelper</string>
	<key>ProgramArguments</key>
	<array>
		<string>/Users/Shared/helper</string>
		<string>--beacon</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>`
	spoofFile := filepath.Join(dir, "com.apple.securityhelper.plist")
	if err := os.WriteFile(spoofFile, []byte(spoofXML), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	resSpoof, err := p.ParseWithContext(spoofFile, parsers.ParseContext{
		EvidencePath: "Library/LaunchDaemons/com.apple.securityhelper.plist",
	})
	if err != nil {
		t.Fatalf("ParseWithContext spoof: %v", err)
	}
	evS := resSpoof.Events[0]
	if evS.Extra["kind"] != "launch_daemon" || evS.Extra["scope"] != "global" {
		t.Errorf("spoof kind/scope = %q/%q, want launch_daemon/global", evS.Extra["kind"], evS.Extra["scope"])
	}
	if evS.Extra["is_apple_vendor"] != "false" {
		t.Errorf("spoof is_apple_vendor = %q, want false", evS.Extra["is_apple_vendor"])
	}
}

func TestParseSystemExtensionsDB(t *testing.T) {
	dbDict := map[string]any{
		"version": int64(1),
		"extensions": []any{
			map[string]any{
				"identifier": "com.apple.driver.example",
				"teamID":     "apple",
				"bundleVersion": map[string]any{
					"CFBundleShortVersionString": "1.0",
					"CFBundleVersion":            "100",
				},
				"state":      "activated_enabled",
				"originPath": "/System/Library/DriverExtensions/com.apple.driver.example.dext",
				"categories": []any{"com.apple.system_extension.driver_extension"},
			},
			map[string]any{
				"identifier":    "com.example.edr.netext",
				"teamID":        "EXAMP12345",
				"bundleVersion": "2.4.1",
				"state":         "activated_enabled",
				"originPath":    "/Applications/ExampleEDR.app/Contents/Library/SystemExtensions/com.example.edr.netext.systemextension",
				"categories":    []any{"com.apple.system_extension.network_extension", "com.apple.system_extension.endpoint_security"},
			},
		},
	}

	raw, err := appleplist.EncodeBinary(dbDict)
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}
	fpath := filepath.Join(t.TempDir(), "db.plist")
	if err := os.WriteFile(fpath, raw, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	p := New()
	res, err := p.ParseWithContext(fpath, parsers.ParseContext{
		EvidencePath: "Library/SystemExtensions/db.plist",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}

	if len(res.Events) != 2 || len(res.Raw) != 2 {
		t.Fatalf("got %d events / %d raw, want 2 / 2", len(res.Events), len(res.Raw))
	}
	if res.Coverage.RecordsRead != 2 || res.Coverage.Mapped != 2 || res.Coverage.Undated != 2 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	e0 := res.Events[0]
	if e0.Extra["kind"] != "system_extension" || e0.Extra["label"] != "com.apple.driver.example" ||
		e0.Extra["team_id"] != "apple" || e0.Extra["is_apple_vendor"] != "true" ||
		e0.Extra["bundle_version"] != "1.0 (100)" || e0.Extra["state"] != "activated_enabled" {
		t.Errorf("unexpected extension[0] Extra: %+v", e0.Extra)
	}
	if !e0.Timestamp.IsZero() {
		t.Errorf("extension[0] Timestamp = %v, want zero", e0.Timestamp)
	}

	e1 := res.Events[1]
	if e1.Extra["kind"] != "system_extension" || e1.Extra["label"] != "com.example.edr.netext" ||
		e1.Extra["team_id"] != "EXAMP12345" || e1.Extra["is_apple_vendor"] != "false" ||
		e1.Extra["bundle_version"] != "2.4.1" ||
		e1.Extra["categories"] != "com.apple.system_extension.network_extension,com.apple.system_extension.endpoint_security" {
		t.Errorf("unexpected extension[1] Extra: %+v", e1.Extra)
	}
	if e1.ProcessPath != "/Applications/ExampleEDR.app/Contents/Library/SystemExtensions/com.example.edr.netext.systemextension" {
		t.Errorf("extension[1] ProcessPath = %q", e1.ProcessPath)
	}
}

func TestParseLoginItems(t *testing.T) {
	loginXML := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>SessionItems</key>
	<dict>
		<key>CustomListItems</key>
		<array>
			<dict>
				<key>Name</key>
				<string>ExampleSync</string>
				<key>Path</key>
				<string>/Applications/ExampleSync.app</string>
			</dict>
			<dict>
				<key>Name</key>
				<string>AliasOnlyHelper</string>
				<key>Alias</key>
				<data>QUxJQVNfQklOQVJZX0RBVEE=</data>
			</dict>
		</array>
	</dict>
</dict>
</plist>`

	fpath := filepath.Join(t.TempDir(), "com.apple.loginitems.plist")
	if err := os.WriteFile(fpath, []byte(loginXML), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	p := New()
	res, err := p.ParseWithContext(fpath, parsers.ParseContext{
		EvidencePath: "Users/bob/Library/Preferences/com.apple.loginitems.plist",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 2 || len(res.Raw) != 2 {
		t.Fatalf("got %d events / %d raw, want 2 / 2", len(res.Events), len(res.Raw))
	}
	if res.Coverage.RecordsRead != 2 || res.Coverage.Mapped != 2 || res.Coverage.Undated != 2 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	e0 := res.Events[0]
	if e0.User != "bob" || e0.Extra["kind"] != "login_item" || e0.Extra["label"] != "ExampleSync" ||
		e0.Extra["program"] != "/Applications/ExampleSync.app" || e0.Extra["run_at_load"] != "true" ||
		e0.Extra["scope"] != "user" || e0.Extra["is_apple_vendor"] != "false" {
		t.Errorf("unexpected login_item[0]: user=%q extra=%+v", e0.User, e0.Extra)
	}

	e1 := res.Events[1]
	if e1.Extra["label"] != "AliasOnlyHelper" || !strings.HasPrefix(e1.Extra["program"], "alias(") {
		t.Errorf("unexpected login_item[1] Extra: %+v", e1.Extra)
	}
}

func TestParseRejectsUnrelatedPlist(t *testing.T) {
	raw, err := appleplist.EncodeBinary(map[string]any{
		"CFBundleIdentifier": "com.example.unrelated",
		"CFBundleName":       "UnrelatedApp",
	})
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}
	fpath := filepath.Join(t.TempDir(), "Info.plist")
	if err := os.WriteFile(fpath, raw, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	p := New()
	_, err = p.ParseWithContext(fpath, parsers.ParseContext{
		EvidencePath: "Applications/Unrelated.app/Contents/Info.plist",
	})
	if !errors.Is(err, ErrInvalidPlist) {
		t.Fatalf("ParseWithContext(unrelated) err = %v, want ErrInvalidPlist", err)
	}
}
