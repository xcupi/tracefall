package registry_test

import (
	"encoding/binary"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/regf/regfgen"
)

func TestSecurityConfig_FirewallRulesAndRDPPort(t *testing.T) {
	ts := time.Date(2026, 6, 10, 11, 0, 0, 0, time.UTC)

	root := regfgen.NewKey("SYSTEM",
		regfgen.NewKey("Select").WithValues(
			regfgen.DWordValue("Current", 1),
		),
		regfgen.NewKey("ControlSet001",
			regfgen.NewKey("Control",
				regfgen.NewKey("ComputerName",
					regfgen.NewKey("ComputerName").WithValues(
						regfgen.StringValue("ComputerName", "SRV-TEST01"),
					),
				),
				regfgen.NewKey("Terminal Server",
					regfgen.NewKey("WinStations",
						regfgen.NewKey("RDP-Tcp").WithLastWrite(ts).WithValues(
							regfgen.DWordValue("PortNumber", 3390),
						),
					),
				),
			),
			regfgen.NewKey("Services",
				regfgen.NewKey("SharedAccess",
					regfgen.NewKey("Parameters",
						regfgen.NewKey("FirewallPolicy",
							regfgen.NewKey("FirewallRules").WithLastWrite(ts).WithValues(
								regfgen.StringValue("{AAAA-1111}", `v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3390|App=C:\Windows\System32\svchost.exe|Name=Custom RDP Rule|Profile=Public|`),
								regfgen.StringValue("{BBBB-2222}", `v2.31|Action=Block|Active=TRUE|Dir=Out|Protocol=17|RPort=5353|Name=Block mDNS|`),
							),
						),
					),
				),
			),
		),
	)

	hive := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`, root)
	events := parseHive(t, writeHive(t, "SYSTEM", hive))

	var fwRules []model.Event
	var rdpPorts []model.Event
	for _, ev := range events {
		if ev.EventType == model.EventFirewallChange {
			fwRules = append(fwRules, ev)
		}
		if ev.Extra["category"] == "rdp_config" {
			rdpPorts = append(rdpPorts, ev)
		}
	}

	if len(fwRules) != 2 {
		t.Fatalf("got %d firewall rules, want 2", len(fwRules))
	}
	if fwRules[0].Extra["rule_name"] != "Custom RDP Rule" || fwRules[0].Extra["port"] != "3390" || fwRules[0].Extra["protocol"] != "TCP" || fwRules[0].Extra["firewall_action"] != "Allow" || fwRules[0].Extra["direction"] != "In" {
		t.Fatalf("unexpected fwRules[0]: %+v", fwRules[0].Extra)
	}
	if fwRules[1].Extra["rule_name"] != "Block mDNS" || fwRules[1].Extra["port"] != "5353" || fwRules[1].Extra["protocol"] != "UDP" || fwRules[1].Extra["firewall_action"] != "Block" || fwRules[1].Extra["direction"] != "Out" {
		t.Fatalf("unexpected fwRules[1]: %+v", fwRules[1].Extra)
	}

	if len(rdpPorts) != 1 {
		t.Fatalf("got %d rdp_config events, want 1", len(rdpPorts))
	}
	if rdpPorts[0].Extra["rdp_port"] != "3390" || rdpPorts[0].Extra["is_nonstandard_port"] != "true" || rdpPorts[0].NetworkDestPort != 3390 {
		t.Fatalf("unexpected RDP port event: %+v", rdpPorts[0])
	}
}

func TestSecurityConfig_StandardRDPPortFlagFalse(t *testing.T) {
	root := regfgen.NewKey("SYSTEM",
		regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 1)),
		regfgen.NewKey("ControlSet001",
			regfgen.NewKey("Control",
				regfgen.NewKey("Terminal Server",
					regfgen.NewKey("WinStations",
						regfgen.NewKey("RDP-Tcp").WithValues(regfgen.DWordValue("PortNumber", 3389)),
					),
				),
			),
		),
	)
	hive := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`, root)
	events := parseHive(t, writeHive(t, "SYSTEM", hive))

	var found bool
	for _, ev := range events {
		if ev.Extra["category"] == "rdp_config" {
			found = true
			if ev.Extra["rdp_port"] != "3389" || ev.Extra["is_nonstandard_port"] != "false" {
				t.Fatalf("expected standard port 3389 with is_nonstandard_port=false, got: %+v", ev.Extra)
			}
		}
	}
	if !found {
		t.Fatal("expected rdp_config event for port 3389")
	}
}

func TestSecurityConfig_RemoteUtilitiesHostXML(t *testing.T) {
	ts := time.Date(2026, 6, 11, 8, 0, 0, 0, time.UTC)

	root := regfgen.NewKey("SOFTWARE",
		regfgen.NewKey("Usoris",
			regfgen.NewKey("Remote Utilities Host",
				regfgen.NewKey("Host",
					regfgen.NewKey("Parameters").WithLastWrite(ts).WithValues(
						regfgen.StringValue("Security", `<security><auth_kind>SinglePassword</auth_kind><single_password_hash>ABCDEF0123456789</single_password_hash></security>`),
						regfgen.StringValue("General", `<general><port>5650</port></general>`),
						regfgen.StringValue("InternetId", `<internet_id_cfg><callback_auto_connect>true</callback_auto_connect><internet_id>123-456-789-000</internet_id></internet_id_cfg>`),
					),
				),
			),
		),
	)

	hive := regfgen.Build(`\??\C:\Windows\System32\config\SOFTWARE`, root)
	events := parseHive(t, writeHive(t, "SOFTWARE", hive))

	seen := map[string]model.Event{}
	for _, ev := range events {
		if ev.EventType == model.EventRMMSession && ev.Extra["rmm_tool"] == "remote_utilities" {
			seen[ev.Extra["config_section"]] = ev
		}
	}
	if len(seen) != 3 {
		t.Fatalf("got %d Remote Utilities config events, want 3: %+v", len(seen), seen)
	}
	if seen["Security"].Extra["auth_kind"] != "SinglePassword" || seen["Security"].Extra["single_password_hash"] != "ABCDEF0123456789" {
		t.Fatalf("unexpected Security section: %+v", seen["Security"].Extra)
	}
	if seen["General"].Extra["port"] != "5650" || seen["General"].NetworkDestPort != 5650 {
		t.Fatalf("unexpected General section: %+v", seen["General"])
	}
	if seen["InternetId"].Extra["callback_auto_connect"] != "true" || seen["InternetId"].Extra["internet_id"] != "123-456-789-000" {
		t.Fatalf("unexpected InternetId section: %+v", seen["InternetId"].Extra)
	}
}

func TestTaskCache_ActionsV1DirectMagicHeader(t *testing.T) {
	created := time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC)
	const guid4 = "{33333333-4444-5555-6666-777777777777}"
	const guid3 = "{44444444-5555-6666-7777-888888888888}"

	// v1 header 01 00 66 66 with no Context BSTR (4 BSTRs: id, path, args, workDir).
	var act4 []byte
	act4 = binary.LittleEndian.AppendUint16(act4, 1)
	act4 = binary.LittleEndian.AppendUint16(act4, 0x6666)
	act4 = appendBSTR(act4, "")
	act4 = appendBSTR(act4, `C:\Windows\System32\cmd.exe`)
	act4 = appendBSTR(act4, `/c echo ok`)
	act4 = appendBSTR(act4, `C:\Temp`)

	// v1 header 01 00 66 66 with no Context BSTR and 3 BSTRs (path, args, workDir).
	var act3 []byte
	act3 = binary.LittleEndian.AppendUint16(act3, 1)
	act3 = binary.LittleEndian.AppendUint16(act3, 0x6666)
	act3 = appendBSTR(act3, `C:\Tools\sync.exe`)
	act3 = appendBSTR(act3, `--quiet`)
	act3 = appendBSTR(act3, `C:\Tools`)

	tree := []*regfgen.Key{
		regfgen.NewKey("V1TaskFour").WithValues(regfgen.StringValue("Id", guid4)),
		regfgen.NewKey("V1TaskThree").WithValues(regfgen.StringValue("Id", guid3)),
	}
	tasks := []*regfgen.Key{
		regfgen.NewKey(guid4).WithLastWrite(created).WithValues(
			regfgen.StringValue("Path", `\V1TaskFour`),
			regfgen.BinaryValue("Actions", act4),
		),
		regfgen.NewKey(guid3).WithLastWrite(created).WithValues(
			regfgen.StringValue("Path", `\V1TaskThree`),
			regfgen.BinaryValue("Actions", act3),
		),
	}

	hive := buildSoftwareTaskCacheHive(tree, tasks)
	events := taskCacheEvents(parseHive(t, writeHive(t, "SOFTWARE", hive)))
	if len(events) != 2 {
		t.Fatalf("got %d taskcache events, want 2", len(events))
	}
	byPath := map[string]model.Event{}
	for _, ev := range events {
		byPath[ev.Extra["task_path"]] = ev
	}

	e4 := byPath[`\V1TaskFour`]
	if e4.FilePath != `C:\Windows\System32\cmd.exe` || e4.CommandLine != `C:\Windows\System32\cmd.exe /c echo ok` || e4.Extra["warnings"] != "" {
		t.Fatalf("v1 4-BSTR task failed: path=%q cmd=%q warnings=%q", e4.FilePath, e4.CommandLine, e4.Extra["warnings"])
	}
	e3 := byPath[`\V1TaskThree`]
	if e3.FilePath != `C:\Tools\sync.exe` || e3.CommandLine != `C:\Tools\sync.exe --quiet` || e3.Extra["action_working_dir"] != `C:\Tools` || e3.Extra["warnings"] != "" {
		t.Fatalf("v1 3-BSTR task failed: path=%q cmd=%q workdir=%q warnings=%q", e3.FilePath, e3.CommandLine, e3.Extra["action_working_dir"], e3.Extra["warnings"])
	}
}

func TestSecurityConfig_SMBShares(t *testing.T) {
	ts := time.Date(2026, 7, 1, 8, 30, 0, 0, time.UTC)
	root := regfgen.NewKey("SYSTEM",
		regfgen.NewKey("Select").WithValues(regfgen.DWordValue("Current", 1)),
		regfgen.NewKey("ControlSet001",
			regfgen.NewKey("Control",
				regfgen.NewKey("ComputerName",
					regfgen.NewKey("ComputerName").WithValues(
						regfgen.StringValue("ComputerName", "FS-01"),
					),
				),
			),
			regfgen.NewKey("Services",
				regfgen.NewKey("LanmanServer",
					regfgen.NewKey("Shares").WithLastWrite(ts).WithValues(
						regfgen.MultiStringValue("Finance", []string{
							"CSCFlags=0",
							"MaxUses=4294967295",
							`Path=D:\Shares\Finance`,
							"Permissions=0",
							"Remark=Finance department files",
							"Type=0",
						}),
						regfgen.MultiStringValue("Staging", []string{
							`Path=C:\Staging`,
							"Type=0",
						}),
					),
				),
			),
		),
	)

	hive := regfgen.Build(`\??\C:\Windows\System32\config\SYSTEM`, root)
	events := parseHive(t, writeHive(t, "SYSTEM", hive))

	byShare := map[string]model.Event{}
	for _, ev := range events {
		if ev.EventType == model.EventSMBShareConfig {
			byShare[ev.Extra["share_name"]] = ev
		}
	}
	if len(byShare) != 2 {
		t.Fatalf("got %d smb_share_config events, want 2", len(byShare))
	}
	fin := byShare["Finance"]
	if fin.FilePath != `D:\Shares\Finance` || fin.Extra["share_remark"] != "Finance department files" || fin.Extra["share_type"] != "0" {
		t.Fatalf("unexpected Finance share event: %+v", fin)
	}
	stg := byShare["Staging"]
	if stg.FilePath != `C:\Staging` {
		t.Fatalf("unexpected Staging share event: %+v", stg)
	}
}
