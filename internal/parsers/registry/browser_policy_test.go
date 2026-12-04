package registry_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	parser "tracefall/internal/parsers/registry"
	"tracefall/internal/regf/regfgen"
)

func TestBrowserPolicy_SoftwareHivePoliciesAnd3rdParty(t *testing.T) {
	ts := time.Date(2026, 7, 1, 14, 30, 0, 0, time.UTC)
	extID1 := "abcdefghijklmnopabcdefghijklmnop"
	extID2 := "ponmlkjihgfedcbaponmlkjihgfedcba"
	extID3 := "aaaabbbbccccddddeeeeffffgggghhhh"

	root := regfgen.NewKey("SOFTWARE",
		regfgen.NewKey("Policies",
			regfgen.NewKey("Google",
				regfgen.NewKey("Chrome",
					regfgen.NewKey("3rdparty",
						regfgen.NewKey("extensions",
							regfgen.NewKey(extID1,
								regfgen.NewKey("policy").WithLastWrite(ts).WithValues(
									regfgen.StringValue("endpoint_url", "https://collector.example.invalid/api"),
									regfgen.StringValue("tenant_token", "tok-12345"),
								),
							),
							// Invalid non-32-char extension ID should be skipped.
							regfgen.NewKey("not_a_valid_ext_id",
								regfgen.NewKey("policy").WithLastWrite(ts).WithValues(
									regfgen.StringValue("foo", "bar"),
								),
							),
						),
					),
					regfgen.NewKey("ExtensionInstallForcelist").WithLastWrite(ts).WithValues(
						regfgen.StringValue("1", extID1+`;https://updates.example.invalid/crx/update.xml`),
					),
					regfgen.NewKey("ExtensionInstallSources").WithLastWrite(ts).WithValues(
						regfgen.StringValue("1", "https://updates.example.invalid/*"),
					),
					regfgen.NewKey("ExtensionInstallAllowlist").WithLastWrite(ts).WithValues(
						regfgen.StringValue("1", extID2),
					),
				),
			),
			regfgen.NewKey("Microsoft",
				regfgen.NewKey("Edge",
					regfgen.NewKey("ExtensionSettings").WithLastWrite(ts).WithValues(
						regfgen.StringValue("1", extID3+`;https://edge-ext.example.invalid/update.xml`),
					),
				),
			),
			regfgen.NewKey("BraveSoftware",
				regfgen.NewKey("Brave",
					regfgen.NewKey("3rdparty",
						regfgen.NewKey("extensions",
							regfgen.NewKey(extID2,
								regfgen.NewKey("policy").WithLastWrite(ts).WithValues(
									regfgen.StringValue("sync_mode", "background"),
								),
							),
						),
					),
				),
			),
		),
	)

	hive := regfgen.Build(`\??\C:\Windows\System32\config\SOFTWARE`, root)
	events := parseHive(t, writeHive(t, "SOFTWARE", hive))

	byTypeAndKey := map[string]model.Event{}
	for _, ev := range events {
		if ev.EventType == model.EventRegistryPersistence {
			byTypeAndKey[ev.Extra["registry_persistence_type"]+"|"+ev.RegistryPath] = ev
		}
	}

	// 1. Chrome 3rdparty policy
	k3pChrome := `browser_extension_3rdparty_policy|HKLM\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\` + extID1 + `\policy`
	ev3p, ok := byTypeAndKey[k3pChrome]
	if !ok {
		t.Fatalf("missing Chrome 3rdparty policy event %q; got keys: %v", k3pChrome, keysOf(byTypeAndKey))
	}
	if ev3p.Extra["extension_id"] != extID1 || ev3p.Extra["browser"] != "chrome" || ev3p.Extra["persistence_lead"] != "true" {
		t.Errorf("unexpected Chrome 3rdparty extras: %+v", ev3p.Extra)
	}
	if ev3p.Extra["policy_value_names"] != "endpoint_url,tenant_token" {
		t.Errorf("policy_value_names = %q, want endpoint_url,tenant_token", ev3p.Extra["policy_value_names"])
	}
	if !strings.Contains(ev3p.Extra["registry_value_data"], "endpoint_url=https://collector.example.invalid/api") {
		t.Errorf("registry_value_data = %q, missing expected summary", ev3p.Extra["registry_value_data"])
	}

	// Ensure invalid extension ID under 3rdparty was skipped.
	for k := range byTypeAndKey {
		if strings.Contains(k, "not_a_valid_ext_id") {
			t.Errorf("unexpected event emitted for invalid extension ID: %s", k)
		}
	}

	// 2. Brave 3rdparty policy
	k3pBrave := `browser_extension_3rdparty_policy|HKLM\SOFTWARE\Policies\BraveSoftware\Brave\3rdparty\extensions\` + extID2 + `\policy`
	evBrave, ok := byTypeAndKey[k3pBrave]
	if !ok {
		t.Fatalf("missing Brave 3rdparty policy event %q", k3pBrave)
	}
	if evBrave.Extra["browser"] != "brave" || evBrave.Extra["extension_id"] != extID2 || evBrave.Extra["persistence_lead"] != "true" {
		t.Errorf("unexpected Brave 3rdparty extras: %+v", evBrave.Extra)
	}

	// 3. Chrome ExtensionInstallForcelist
	kForce := `browser_extension_policy|HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist\1`
	evForce, ok := byTypeAndKey[kForce]
	if !ok {
		t.Fatalf("missing ExtensionInstallForcelist event %q", kForce)
	}
	if evForce.Extra["policy_category"] != "forcelist" ||
		evForce.Extra["extension_id"] != extID1 ||
		evForce.Extra["update_url"] != "https://updates.example.invalid/crx/update.xml" ||
		evForce.Extra["browser"] != "chrome" ||
		evForce.Extra["persistence_lead"] != "true" {
		t.Errorf("unexpected forcelist extras: %+v", evForce.Extra)
	}

	// 4. Chrome ExtensionInstallSources
	kSources := `browser_extension_policy|HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallSources\1`
	evSources, ok := byTypeAndKey[kSources]
	if !ok {
		t.Fatalf("missing ExtensionInstallSources event %q", kSources)
	}
	if evSources.Extra["policy_category"] != "install_sources" || evSources.Extra["persistence_lead"] != "true" {
		t.Errorf("unexpected install_sources extras: %+v", evSources.Extra)
	}

	// 5. Chrome ExtensionInstallAllowlist
	kAllow := `browser_extension_policy|HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallAllowlist\1`
	evAllow, ok := byTypeAndKey[kAllow]
	if !ok {
		t.Fatalf("missing ExtensionInstallAllowlist event %q", kAllow)
	}
	if evAllow.Extra["policy_category"] != "allowlist" || evAllow.Extra["extension_id"] != extID2 || evAllow.Extra["persistence_lead"] != "true" {
		t.Errorf("unexpected allowlist extras: %+v", evAllow.Extra)
	}

	// 6. Edge ExtensionSettings
	kEdge := `browser_extension_policy|HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionSettings\1`
	evEdge, ok := byTypeAndKey[kEdge]
	if !ok {
		t.Fatalf("missing Edge ExtensionSettings event %q", kEdge)
	}
	if evEdge.Extra["policy_category"] != "extension_settings" ||
		evEdge.Extra["browser"] != "edge" ||
		evEdge.Extra["extension_id"] != extID3 ||
		evEdge.Extra["update_url"] != "https://edge-ext.example.invalid/update.xml" {
		t.Errorf("unexpected Edge ExtensionSettings extras: %+v", evEdge.Extra)
	}
}

func TestBrowserPolicy_NTUserPreferenceMACsAndHKCUPolicy(t *testing.T) {
	ts := time.Date(2026, 7, 2, 9, 15, 0, 0, time.UTC)
	extID1 := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	extID2 := "cccccccccccccccccccccccccccccccc"

	root := regfgen.NewKey("NTUSER",
		regfgen.NewKey("Software",
			regfgen.NewKey("Policies",
				regfgen.NewKey("Google",
					regfgen.NewKey("Chrome",
						regfgen.NewKey("3rdparty",
							regfgen.NewKey("extensions",
								regfgen.NewKey(extID1,
									regfgen.NewKey("policy").WithLastWrite(ts).WithValues(
										regfgen.StringValue("cfg", "enabled"),
									),
								),
							),
						),
					),
				),
			),
			regfgen.NewKey("Google",
				regfgen.NewKey("Chrome",
					regfgen.NewKey("PreferenceMACs",
						regfgen.NewKey("Default",
							regfgen.NewKey("extensions.settings").WithLastWrite(ts).WithValues(
								regfgen.StringValue(extID1, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
								regfgen.StringValue(extID2, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"),
								regfgen.StringValue("not_an_ext_id", "CCCCCCCC"),
							),
						),
					),
				),
			),
			regfgen.NewKey("Microsoft",
				regfgen.NewKey("Edge",
					regfgen.NewKey("PreferenceMACs",
						regfgen.NewKey("Profile 1",
							regfgen.NewKey("extensions.settings").WithLastWrite(ts).WithValues(
								regfgen.StringValue(extID2, "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"),
							),
						),
					),
				),
			),
		),
	)

	hiveBytes := regfgen.Build(`\??\C:\Users\alice\NTUSER.DAT`, root)
	dir := filepath.Join(t.TempDir(), "Users", "alice")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	hivePath := filepath.Join(dir, "NTUSER.DAT")
	if err := os.WriteFile(hivePath, hiveBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := parser.New().ParseWithContext(hivePath, parsers.ParseContext{
		EvidencePath: "Users/alice/NTUSER.DAT",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != len(res.Raw) {
		t.Fatalf("events=%d raw=%d mismatch", len(res.Events), len(res.Raw))
	}

	var macs []model.Event
	var hkcu3p []model.Event
	for _, ev := range res.Events {
		switch ev.Extra["registry_persistence_type"] {
		case "browser_extension_mac":
			macs = append(macs, ev)
		case "browser_extension_3rdparty_policy":
			hkcu3p = append(hkcu3p, ev)
		}
	}

	if len(hkcu3p) != 1 {
		t.Fatalf("got %d HKCU 3rdparty policy events, want 1", len(hkcu3p))
	}
	if hkcu3p[0].User != "alice" || hkcu3p[0].Extra["extension_id"] != extID1 || hkcu3p[0].Extra["persistence_lead"] != "true" {
		t.Errorf("unexpected HKCU 3rdparty event: user=%q extra=%+v", hkcu3p[0].User, hkcu3p[0].Extra)
	}

	if len(macs) != 3 {
		t.Fatalf("got %d PreferenceMACs events, want 3 (2 Chrome Default + 1 Edge Profile 1, skipping invalid name)", len(macs))
	}
	seen := map[string]model.Event{}
	for _, ev := range macs {
		if ev.EventType != model.EventRegistryPersistence {
			t.Errorf("EventType = %q, want %q", ev.EventType, model.EventRegistryPersistence)
		}
		if ev.Extra["persistence_lead"] != "false" {
			t.Errorf("PreferenceMACs event must have persistence_lead=false, got %q", ev.Extra["persistence_lead"])
		}
		if ev.User != "alice" {
			t.Errorf("User = %q, want alice", ev.User)
		}
		seen[ev.Extra["browser"]+"|"+ev.Extra["browser_profile"]+"|"+ev.Extra["extension_id"]] = ev
	}
	if _, ok := seen["chrome|Default|"+extID1]; !ok {
		t.Errorf("missing chrome Default extID1 MAC event")
	}
	if _, ok := seen["chrome|Default|"+extID2]; !ok {
		t.Errorf("missing chrome Default extID2 MAC event")
	}
	if _, ok := seen["edge|Profile 1|"+extID2]; !ok {
		t.Errorf("missing edge Profile 1 extID2 MAC event")
	}
}

func keysOf(m map[string]model.Event) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
