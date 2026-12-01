package macosinstalllog

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/appleplist"
	"tracefall/internal/parsers"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()
	if p.Name() != "macosinstalllog@1" {
		t.Fatalf("Name() = %q, want macosinstalllog@1", p.Name())
	}
	if p.ArtifactType() != "macos_install_alf" {
		t.Fatalf("ArtifactType() = %q, want macos_install_alf", p.ArtifactType())
	}

	detectCases := []struct {
		relPath string
		want    bool
	}{
		{"Library/Preferences/com.apple.alf.plist", true},
		{"Macintosh HD/Library/Preferences/COM.APPLE.ALF.PLIST", true},
		{"com.apple.alf.plist", true},
		{"private/var/log/install.log", true},
		{"var/log/install.log", true},
		{"private/var/log/install.log.0", true},
		{"private/var/log/install.log.0.gz", true},
		{"var/log/install.log.gz", true},
		{"install.log", true},
		{"install.log.gz", true},
		{"macos_install.log", true},
		{"triage/macos_install.log.0.gz", true},
		{"Library/Preferences/._com.apple.alf.plist", false},
		{"private/var/log/._install.log", false},
		{"Library/Preferences/com.apple.finder.plist", false},
		{"Windows/Temp/install.log", false},
		{"opt/app/install.log", false},
		{"private/var/log/system.log", false},
		{"", false},
	}
	for _, tc := range detectCases {
		if got := p.Detect(tc.relPath); got != tc.want {
			t.Errorf("Detect(%q) = %v, want %v", tc.relPath, got, tc.want)
		}
	}

	validXMLALF := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>globalstate</key><integer>0</integer><key>stealthenabled</key><integer>0</integer></dict></plist>`)

	unrelatedXMLPlist := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>ShowHardDrivesOnDesktop</key><true/></dict></plist>`)

	bplistHeader, err := appleplist.EncodeBinary(map[string]any{"globalstate": int64(1)})
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}

	validMacInstallLog := []byte("2026-05-10 14:22:01-07 macbook.example.com Installer[1234]: Opening package /Users/alice/Downloads/Agent.pkg\n")
	validMacInstallLogGZ := gzipBytes(t, []byte(strings.Repeat(string(validMacInstallLog), 30)))
	truncatedGZ := validMacInstallLogGZ
	if len(truncatedGZ) > parsers.SniffLength {
		truncatedGZ = truncatedGZ[:parsers.SniffLength]
	}

	windowsInstallLog := []byte("=== Verbose logging started: 5/10/2026 14:22:01 ===\nMSI (s) (10:20) [14:22:01:001]: Product: ExampleApp -- Installation completed successfully.\n")
	linuxDpkgLog := []byte("2026-05-10 14:22:01 startup archives unpack\n2026-05-10 14:22:02 install example-pkg:amd64 <none> 1.0.0\n")
	genericSyslog := []byte("2026-05-10 14:22:01-07 host.example.org sshd[999]: Accepted publickey for alice from 192.0.2.10\n")

	confirmCases := []struct {
		name   string
		header []byte
		want   bool
	}{
		{"xml ALF plist", validXMLALF, true},
		{"binary bplist00", bplistHeader, true},
		{"macOS install.log plain", validMacInstallLog, true},
		{"macOS install.log gzip", validMacInstallLogGZ, true},
		{"macOS install.log truncated 512B gzip", truncatedGZ, true},
		{"unrelated xml plist", unrelatedXMLPlist, false},
		{"windows MSI install.log", windowsInstallLog, false},
		{"linux dpkg install.log", linuxDpkgLog, false},
		{"generic syslog non-installer proc", genericSyslog, false},
		{"empty", nil, false},
		{"binary garbage", []byte{0x00, 0x01, 0x02, 0x03}, false},
	}
	for _, tc := range confirmCases {
		if got := p.ConfirmContent(tc.header); got != tc.want {
			t.Errorf("ConfirmContent(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseALFPlistBinaryAndXML(t *testing.T) {
	reqBlob := []byte("REQDATA_BINARY_SENTINEL_DO_NOT_LEAK_0xDEADBEEF")
	reqBlobB64 := base64.StdEncoding.EncodeToString(reqBlob)

	alfDict := map[string]any{
		"globalstate":                int64(0),
		"stealthenabled":             int64(0),
		"loggingenabled":             int64(1),
		"allowsignedenabled":         int64(1),
		"allowdownloadsignedenabled": int64(0),
		"applications": []any{
			map[string]any{
				"bundleid": "org.example.helper",
				"path":     "/tmp/helper",
				"state":    int64(0),
				"reqdata":  reqBlob,
			},
			map[string]any{
				"bundleid": "com.apple.sshd",
				"path":     "/usr/libexec/sshd-keygen-wrapper",
				"state":    int64(1),
				"reqdata":  reqBlob,
			},
		},
		"exceptions": []any{
			map[string]any{
				"path":  "/tmp/helper",
				"state": int64(0),
			},
			map[string]any{
				"path":  "/usr/libexec/ApplicationFirewall/socketfilterfw",
				"state": int64(0),
			},
		},
		"firewall": map[string]any{
			"Remote Login - SSH": map[string]any{
				"proc":            "sshd-keygen-wrapper",
				"servicebundleid": "com.apple.sshd",
				"state":           int64(0),
			},
		},
	}

	bplistData, err := appleplist.EncodeBinary(alfDict)
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}

	xmlData := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>globalstate</key>
	<integer>0</integer>
	<key>stealthenabled</key>
	<integer>0</integer>
	<key>loggingenabled</key>
	<integer>1</integer>
	<key>allowsignedenabled</key>
	<integer>1</integer>
	<key>allowdownloadsignedenabled</key>
	<integer>0</integer>
	<key>applications</key>
	<array>
		<dict>
			<key>bundleid</key>
			<string>org.example.helper</string>
			<key>path</key>
			<string>/tmp/helper</string>
			<key>state</key>
			<integer>0</integer>
			<key>reqdata</key>
			<data>` + reqBlobB64 + `</data>
		</dict>
		<dict>
			<key>bundleid</key>
			<string>com.apple.sshd</string>
			<key>path</key>
			<string>/usr/libexec/sshd-keygen-wrapper</string>
			<key>state</key>
			<integer>1</integer>
			<key>reqdata</key>
			<data>` + reqBlobB64 + `</data>
		</dict>
	</array>
	<key>exceptions</key>
	<array>
		<dict>
			<key>path</key>
			<string>/tmp/helper</string>
			<key>state</key>
			<integer>0</integer>
		</dict>
		<dict>
			<key>path</key>
			<string>/usr/libexec/ApplicationFirewall/socketfilterfw</string>
			<key>state</key>
			<integer>0</integer>
		</dict>
	</array>
	<key>firewall</key>
	<dict>
		<key>Remote Login - SSH</key>
		<dict>
			<key>proc</key>
			<string>sshd-keygen-wrapper</string>
			<key>servicebundleid</key>
			<string>com.apple.sshd</string>
			<key>state</key>
			<integer>0</integer>
		</dict>
	</dict>
</dict>
</plist>`)

	for _, tc := range []struct {
		name       string
		data       []byte
		wantFormat string
	}{
		{"binary_bplist00", bplistData, "bplist00"},
		{"xml_plist", xmlData, "xml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fp := writeFile(t, "com.apple.alf.plist", tc.data)
			res, err := New().ParseWithContext(fp, parsers.ParseContext{
				EvidencePath: "Library/Preferences/com.apple.alf.plist",
			})
			if err != nil {
				t.Fatalf("ParseWithContext: %v", err)
			}

			// 1 state + 2 applications + 2 exceptions + 1 firewall = 6 events.
			if len(res.Events) != 6 || len(res.Raw) != 6 {
				t.Fatalf("got %d events / %d raw, want 6 / 6", len(res.Events), len(res.Raw))
			}
			if res.Coverage == nil || res.Coverage.RecordsRead != 6 || res.Coverage.Mapped != 6 || res.Coverage.Unmapped != 0 || res.Coverage.Undated != 6 {
				t.Fatalf("unexpected coverage: %+v", res.Coverage)
			}

			// Verify state event.
			stateEv := res.Events[0]
			if !stateEv.Timestamp.IsZero() {
				t.Errorf("stateEv.Timestamp = %v, want zero", stateEv.Timestamp)
			}
			if stateEv.EventType != "macos_install_alf_entry" || stateEv.ArtifactType != "macos_install_alf" {
				t.Errorf("unexpected types: %q / %q", stateEv.EventType, stateEv.ArtifactType)
			}
			if stateEv.Extra["record_kind"] != "alf_state" ||
				stateEv.Extra["global_state"] != "0" ||
				stateEv.Extra["global_state_label"] != "off" ||
				stateEv.Extra["stealth_enabled"] != "false" ||
				stateEv.Extra["logging_enabled"] != "true" ||
				stateEv.Extra["allow_signed_enabled"] != "true" ||
				stateEv.Extra["allow_downloads_signed_enabled"] != "false" ||
				stateEv.Extra["plist_format"] != tc.wantFormat {
				t.Errorf("unexpected state Extra: %+v", stateEv.Extra)
			}

			// Verify third-party /tmp/helper application allowed entry.
			app0 := res.Events[1]
			if app0.Extra["record_kind"] != "alf_exception" ||
				app0.Extra["bundle_id"] != "org.example.helper" ||
				app0.Extra["app_path"] != "/tmp/helper" ||
				app0.Extra["alf_state"] != "0" ||
				app0.Extra["alf_state_label"] != "allow" ||
				app0.Extra["is_apple_vendor"] != "false" {
				t.Errorf("unexpected app0 Extra: %+v", app0.Extra)
			}

			// Verify Apple sshd blocked entry.
			app1 := res.Events[2]
			if app1.Extra["bundle_id"] != "com.apple.sshd" ||
				app1.Extra["alf_state"] != "1" ||
				app1.Extra["alf_state_label"] != "block" ||
				app1.Extra["is_apple_vendor"] != "true" {
				t.Errorf("unexpected app1 Extra: %+v", app1.Extra)
			}

			// Verify exceptions (/tmp/helper vs Apple socketfilterfw).
			exc0 := res.Events[3]
			if exc0.Extra["app_path"] != "/tmp/helper" || exc0.Extra["is_apple_vendor"] != "false" {
				t.Errorf("unexpected exc0 Extra: %+v", exc0.Extra)
			}
			exc1 := res.Events[4]
			if exc1.Extra["app_path"] != "/usr/libexec/ApplicationFirewall/socketfilterfw" || exc1.Extra["is_apple_vendor"] != "true" {
				t.Errorf("unexpected exc1 Extra: %+v", exc1.Extra)
			}

			// Verify firewall dict entry.
			fw0 := res.Events[5]
			if fw0.Extra["record_kind"] != "alf_exception" || fw0.Extra["bundle_id"] != "com.apple.sshd" || fw0.Extra["alf_state_label"] != "allow" {
				t.Errorf("unexpected fw0 Extra: %+v", fw0.Extra)
			}

			// Security invariant: reqdata bytes and base64 MUST NEVER leak anywhere!
			for i, ev := range res.Events {
				if !ev.Timestamp.IsZero() {
					t.Errorf("event[%d] expected zero timestamp, got %v", i, ev.Timestamp)
				}
				if ev.SourceReference == "" || ev.SourceReference != res.Raw[i].SourceReference {
					t.Errorf("event[%d] source ref mismatch: %q vs %q", i, ev.SourceReference, res.Raw[i].SourceReference)
				}
				for k, v := range ev.Extra {
					if strings.Contains(k, "reqdata") || strings.Contains(v, "REQDATA_BINARY_SENTINEL") || strings.Contains(v, reqBlobB64) {
						t.Errorf("reqdata leaked into event[%d].Extra[%q]=%q", i, k, v)
					}
				}
				if strings.Contains(res.Raw[i].Raw, "reqdata") || strings.Contains(res.Raw[i].Raw, "REQDATA_BINARY_SENTINEL") || strings.Contains(res.Raw[i].Raw, reqBlobB64) {
					t.Errorf("reqdata leaked into Raw[%d]: %s", i, res.Raw[i].Raw)
				}
			}
		})
	}
}

func TestParseInstallLogPlainAndGzip(t *testing.T) {
	logContent := strings.Join([]string{
		`2026-05-10 14:22:01-07 macbook.example.com Installer[1234]: Opening package /Users/alice/Downloads/AcmeAgent.pkg`,
		`2026-05-10 14:22:02-07 macbook.example.com Installer[1234]: Display sleep assertion acquired`,
		`2026-05-10 14:22:03-0700 macbook.example.com installd[512]: PackageKit: Extracting file:///Users/alice/Downloads/AcmeAgent.pkg#AcmeAgent.pkg (destination=/private/tmp/PKInstallSandbox.1234/Root, uid=0)`,
		`2026-05-10 14:22:05+0530 macbook.example.com package_script_service[890]: PackageKit: Executing script "./postinstall" in /private/tmp/PKInstallSandbox.1234/Scripts/org.example.agent.abcd --token=supersecretvalue123`,
		`2026-05-10 14:22:09-07 macbook.example.com Installer[1234]: Installed "Acme Agent" (2.1.0)`,
		`2026-05-10 14:22:10-07 macbook.example.com Installer[1234]: Install Succeeded`,
	}, "\n") + "\n"

	for _, tc := range []struct {
		name string
		file string
		data []byte
	}{
		{"plain", "install.log", []byte(logContent)},
		{"gzip", "install.log.0.gz", gzipBytes(t, []byte(logContent))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fp := writeFile(t, tc.file, tc.data)
			res, err := New().ParseWithContext(fp, parsers.ParseContext{
				EvidencePath: "private/var/log/" + tc.file,
			})
			if err != nil {
				t.Fatalf("ParseWithContext: %v", err)
			}

			// 6 total lines, 1 noise line filtered -> 5 lifecycle events mapped.
			if len(res.Events) != 5 || len(res.Raw) != 5 {
				t.Fatalf("got %d events / %d raw, want 5 / 5", len(res.Events), len(res.Raw))
			}
			if res.Coverage == nil || res.Coverage.RecordsRead != 6 || res.Coverage.Mapped != 5 || res.Coverage.Unmapped != 1 || res.Coverage.Undated != 0 {
				t.Fatalf("unexpected coverage: %+v", res.Coverage)
			}

			// Event 0: Opening package with -07 offset -> 21:22:01Z.
			ev0 := res.Events[0]
			wantTS0 := time.Date(2026, 5, 10, 21, 22, 1, 0, time.UTC)
			if !ev0.Timestamp.Equal(wantTS0) {
				t.Errorf("ev0.Timestamp = %v, want %v", ev0.Timestamp, wantTS0)
			}
			if ev0.Host != "macbook.example.com" || ev0.ProcessName != "Installer" || ev0.PID != 1234 {
				t.Errorf("ev0 host/proc/pid = %q/%q/%d", ev0.Host, ev0.ProcessName, ev0.PID)
			}
			if ev0.FilePath != "/Users/alice/Downloads/AcmeAgent.pkg" || ev0.Extra["package_path"] != "/Users/alice/Downloads/AcmeAgent.pkg" || ev0.Extra["package_name"] != "AcmeAgent.pkg" {
				t.Errorf("ev0 package metadata mismatch: path=%q extra=%+v", ev0.FilePath, ev0.Extra)
			}
			if ev0.Extra["record_kind"] != "install_log" || ev0.Extra["install_action"] != "package_open" {
				t.Errorf("ev0 record_kind/action = %q/%q", ev0.Extra["record_kind"], ev0.Extra["install_action"])
			}

			// Event 1: Extracting file:///...pkg with -0700 offset -> 21:22:03Z.
			ev1 := res.Events[1]
			wantTS1 := time.Date(2026, 5, 10, 21, 22, 3, 0, time.UTC)
			if !ev1.Timestamp.Equal(wantTS1) {
				t.Errorf("ev1.Timestamp = %v, want %v", ev1.Timestamp, wantTS1)
			}
			if ev1.Extra["install_action"] != "package_extract" || ev1.Extra["package_path"] != "/Users/alice/Downloads/AcmeAgent.pkg" {
				t.Errorf("ev1 mismatch: %+v", ev1.Extra)
			}

			// Event 2: postinstall script execution with +0530 offset -> 08:52:05Z and token redacted.
			ev2 := res.Events[2]
			wantTS2 := time.Date(2026, 5, 10, 8, 52, 5, 0, time.UTC)
			if !ev2.Timestamp.Equal(wantTS2) {
				t.Errorf("ev2.Timestamp = %v, want %v", ev2.Timestamp, wantTS2)
			}
			if ev2.Extra["install_action"] != "script_exec" || ev2.ProcessName != "package_script_service" || ev2.PID != 890 {
				t.Errorf("ev2 script_exec mismatch: proc=%q pid=%d extra=%+v", ev2.ProcessName, ev2.PID, ev2.Extra)
			}
			if ev2.Extra["package_path"] != "/private/tmp/PKInstallSandbox.1234/Scripts/org.example.agent.abcd/postinstall" {
				t.Errorf("ev2 script path = %q", ev2.Extra["package_path"])
			}
			if strings.Contains(ev2.Extra["message"], "supersecretvalue123") || strings.Contains(res.Raw[2].Raw, "supersecretvalue123") {
				t.Errorf("secret token was not redacted: msg=%q raw=%q", ev2.Extra["message"], res.Raw[2].Raw)
			}

			// Event 3: Installed "Acme Agent".
			ev3 := res.Events[3]
			if ev3.Extra["install_action"] != "package_installed" || ev3.Extra["package_name"] != "Acme Agent" {
				t.Errorf("ev3 mismatch: %+v", ev3.Extra)
			}

			// Event 4: Install Succeeded (FilePath falls back to evidence log path).
			ev4 := res.Events[4]
			if ev4.Extra["install_action"] != "install_succeeded" || ev4.FilePath != "private/var/log/"+tc.file {
				t.Errorf("ev4 mismatch: path=%q extra=%+v", ev4.FilePath, ev4.Extra)
			}
		})
	}
}

func TestParseRejectsNonMacOSLogsAndUnrelatedPlists(t *testing.T) {
	p := New()

	// Unrelated XML plist without ALF keys.
	badPlist := writeFile(t, "com.apple.finder.plist", []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>DesktopViewSettings</key><dict/></dict></plist>`))
	if _, err := p.Parse(badPlist); !errors.Is(err, ErrInvalidALFPlist) {
		t.Fatalf("Parse(unrelated xml plist) err = %v, want ErrInvalidALFPlist", err)
	}

	// Unrelated binary plist without ALF keys.
	badBPlistBytes, err := appleplist.EncodeBinary(map[string]any{"CFBundleIdentifier": "org.example.unrelated"})
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}
	badBPlist := writeFile(t, "unrelated.plist", badBPlistBytes)
	if _, err := p.Parse(badBPlist); !errors.Is(err, ErrInvalidALFPlist) {
		t.Fatalf("Parse(unrelated bplist) err = %v, want ErrInvalidALFPlist", err)
	}

	// Windows / Linux install.log rejected.
	winLog := writeFile(t, "install.log", []byte("MSI (s) (10:20) [14:22:01:001]: Installing ExampleApp\n"))
	if _, err := p.Parse(winLog); !errors.Is(err, ErrInvalidInstallLog) {
		t.Fatalf("Parse(windows install.log) err = %v, want ErrInvalidInstallLog", err)
	}

	linuxLog := writeFile(t, "install.log", []byte("2026-05-10 14:22:01 install curl:amd64 <none> 8.0.1\n"))
	if _, err := p.Parse(linuxLog); !errors.Is(err, ErrInvalidInstallLog) {
		t.Fatalf("Parse(linux install.log) err = %v, want ErrInvalidInstallLog", err)
	}
}
