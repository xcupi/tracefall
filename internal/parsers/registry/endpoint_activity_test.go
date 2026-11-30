package registry_test

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/regf/regfgen"
)

func utf16LEZ(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, (len(u)+1)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b
}

func TestSystemHive_USBAndMountedDevices(t *testing.T) {
	ts := time.Date(2026, 4, 15, 14, 0, 0, 0, time.UTC)

	mbrData := make([]byte, 12)
	binary.LittleEndian.PutUint32(mbrData[0:4], 0xAABBCCDD)
	binary.LittleEndian.PutUint64(mbrData[4:12], 1048576)

	hive := regfgen.Build("SYSTEM", regfgen.NewKey("ROOT",
		regfgen.NewKey("Select").WithValues(
			regfgen.DWordValue("Current", 1),
		),
		regfgen.NewKey("ControlSet001",
			regfgen.NewKey("Control",
				regfgen.NewKey("ComputerName",
					regfgen.NewKey("ComputerName").WithValues(
						regfgen.StringValue("ComputerName", "WKSTN-USB01"),
					),
				),
			),
			regfgen.NewKey("Enum",
				regfgen.NewKey("USBSTOR",
					regfgen.NewKey("Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00",
						regfgen.NewKey("4C53000123456789&0").WithLastWrite(ts).WithValues(
							regfgen.StringValue("FriendlyName", "SanDisk Ultra USB Device"),
							regfgen.StringValue("ParentIdPrefix", "7&1234abcd&0"),
						),
					),
				),
				regfgen.NewKey("USB",
					regfgen.NewKey("VID_0781&PID_5581",
						regfgen.NewKey("4C53000123456789").WithLastWrite(ts).WithValues(
							regfgen.StringValue("DeviceDesc", "USB Mass Storage Device"),
							regfgen.StringValue("Service", "USBSTOR"),
						),
					),
					regfgen.NewKey("ROOT_HUB30",
						regfgen.NewKey("4&1234").WithLastWrite(ts),
					),
				),
			),
		),
		regfgen.NewKey("MountedDevices").WithLastWrite(ts).WithValues(
			regfgen.BinaryValue(`\DosDevices\E:`, utf16LEZ(`_??_USBSTOR#Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00#4C53000123456789&0#{53f56307}`)),
			regfgen.BinaryValue(`\??\Volume{11111111-2222-3333-4444-555555555555}`, mbrData),
		),
	).WithLastWrite(ts))

	events := parseNamed(t, "SYSTEM", hive)

	var gotUSBSTOR, gotUSBEnum, gotDosDev, gotVolume bool
	for _, ev := range events {
		if ev.EventType != model.EventDeviceActivity || ev.ArtifactType != model.ArtifactUSBDevice {
			continue
		}
		switch ev.Extra["device_source"] {
		case "usbstor":
			gotUSBSTOR = true
			if ev.Extra["usb_vendor"] != "SanDisk" || ev.Extra["usb_product"] != "Ultra" || ev.Extra["usb_serial"] != "4C53000123456789" {
				t.Errorf("unexpected usbstor fields: %+v", ev.Extra)
			}
			if ev.Host != "WKSTN-USB01" {
				t.Errorf("Host = %q, want WKSTN-USB01", ev.Host)
			}
		case "usb_enum":
			gotUSBEnum = true
			if ev.Extra["usb_vid"] != "0781" || ev.Extra["usb_pid"] != "5581" {
				t.Errorf("unexpected usb_enum VID/PID: %+v", ev.Extra)
			}
		case "mounted_devices":
			if ev.Extra["drive_letter"] == "E:" {
				gotDosDev = true
			}
			if ev.Extra["volume_guid"] == "{11111111-2222-3333-4444-555555555555}" && ev.Extra["mbr_disk_signature"] == "0xAABBCCDD" {
				gotVolume = true
			}
		}
	}
	if !gotUSBSTOR || !gotUSBEnum || !gotDosDev || !gotVolume {
		t.Fatalf("missing expected SYSTEM USB/MountedDevices events: usbstor=%v usb_enum=%v dosdev=%v volume=%v",
			gotUSBSTOR, gotUSBEnum, gotDosDev, gotVolume)
	}
}

func TestNTUserHive_MountPoints2_RDP_WordWheel_FeatureUsage(t *testing.T) {
	ts := time.Date(2026, 4, 15, 16, 0, 0, 0, time.UTC)

	mruListEx := make([]byte, 8)
	binary.LittleEndian.PutUint32(mruListEx[0:4], 0)
	binary.LittleEndian.PutUint32(mruListEx[4:8], 0xFFFFFFFF)

	hive := regfgen.Build("NTUSER.DAT", regfgen.NewKey("ROOT",
		regfgen.NewKey("Software",
			regfgen.NewKey("Microsoft",
				regfgen.NewKey("Terminal Server Client",
					regfgen.NewKey("Default").WithLastWrite(ts).WithValues(
						regfgen.StringValue("MRU0", "10.20.30.40:3389"),
					),
					regfgen.NewKey("Servers",
						regfgen.NewKey("dc01.corp.local").WithLastWrite(ts).WithValues(
							regfgen.StringValue("UsernameHint", `CORP\admin`),
							regfgen.BinaryValue("CertHash", []byte{0x01, 0x02, 0x03}),
						),
					),
				),
				regfgen.NewKey("Windows",
					regfgen.NewKey("CurrentVersion",
						regfgen.NewKey("Explorer",
							regfgen.NewKey("MountPoints2",
								regfgen.NewKey("##filesrv01#finance").WithLastWrite(ts),
								regfgen.NewKey("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}").WithLastWrite(ts),
							),
							regfgen.NewKey("WordWheelQuery").WithLastWrite(ts).WithValues(
								regfgen.BinaryValue("MRUListEx", mruListEx),
								regfgen.BinaryValue("0", utf16LEZ("passwords.xlsx")),
							),
							regfgen.NewKey("FeatureUsage",
								regfgen.NewKey("AppSwitched").WithLastWrite(ts).WithValues(
									regfgen.DWordValue(`C:\Tools\rclone.exe`, 7),
								),
								regfgen.NewKey("AppLaunch").WithLastWrite(ts).WithValues(
									regfgen.DWordValue(`C:\Windows\System32\mstsc.exe`, 3),
								),
							),
						),
					),
				),
			),
		),
	).WithLastWrite(ts))

	events := parseNamed(t, "Users/alice/NTUSER.DAT", hive)

	var gotNetShare, gotVol, gotRDPMRU, gotRDPServer, gotSearch, gotAppSwitched, gotAppLaunch bool
	for _, ev := range events {
		switch ev.EventType {
		case model.EventDeviceActivity:
			if ev.Extra["device_source"] == "mountpoints2_network" && ev.Extra["network_share"] == `\\filesrv01\finance` {
				gotNetShare = true
			}
			if ev.Extra["device_source"] == "mountpoints2_volume" && ev.Extra["volume_guid"] == "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}" {
				gotVol = true
			}
		case model.EventRDPClientHistory:
			if ev.ArtifactType != model.ArtifactRDPClientMRU {
				t.Errorf("wrong artifact type for RDP history: %q", ev.ArtifactType)
			}
			if ev.Extra["rdp_source"] == "tsc_default_mru" && ev.NetworkDest == "10.20.30.40" {
				gotRDPMRU = true
			}
			if ev.Extra["rdp_source"] == "tsc_servers" && ev.Extra["username_hint"] == `CORP\admin` && ev.Extra["cert_hash_present"] == "true" {
				gotRDPServer = true
			}
		case model.EventUserSearchQuery:
			if ev.ArtifactType == model.ArtifactWordWheelQuery && ev.Extra["search_query"] == "passwords.xlsx" && ev.Extra["mru_position"] == "0" {
				gotSearch = true
			}
		case model.EventAppFeatureUsage:
			if ev.ArtifactType == model.ArtifactFeatureUsage && ev.Extra["feature_usage_category"] == "AppSwitched" && ev.Extra["usage_count"] == "7" {
				gotAppSwitched = true
			}
			if ev.ArtifactType == model.ArtifactFeatureUsage && ev.Extra["feature_usage_category"] == "AppLaunch" && ev.Extra["usage_count"] == "3" {
				gotAppLaunch = true
			}
		}
	}

	if !gotNetShare || !gotVol || !gotRDPMRU || !gotRDPServer || !gotSearch || !gotAppSwitched || !gotAppLaunch {
		t.Fatalf("missing NTUSER activity events: netShare=%v vol=%v rdpMRU=%v rdpServer=%v search=%v appSwitched=%v appLaunch=%v",
			gotNetShare, gotVol, gotRDPMRU, gotRDPServer, gotSearch, gotAppSwitched, gotAppLaunch)
	}
}
