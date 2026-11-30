package setupapi_test

import (
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/parsers"
	"tracefall/internal/parsers/setupapi"
)

const sampleSetupAPI = `[Device Install Log]
     OS Version = 10.0.19045
     Service Pack = 0.0

>>>  [Device Install (Hardware initiated) - PCI\VEN_8086&DEV_1234\0000]
>>>  Section start 2026/04/15 09:00:00.100
     dvi: Driver Description = Standard PCI Controller
<<<  Section end 2026/04/15 09:00:01.000
<<<  [Exit status: SUCCESS]

>>>  [Device Install (Hardware initiated) - USB\VID_0781&PID_5581\4C53000123456789]
>>>  Section start 2026/04/15 14:30:12.456
     dvi: Driver Description = USB Mass Storage Device
     dvi: Inf Name = usbstor.inf
<<<  Section end 2026/04/15 14:30:14.000
<<<  [Exit status: SUCCESS]

>>>  [Device Install (DiInstallDevice) - USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C53000123456789&0]
>>>  Section start 2026/04/15 14:30:15.100
     dvi: Driver Description = Disk drive
<<<  Section end 2026/04/15 14:30:16.200
<<<  [Exit status: SUCCESS]
`

func TestSetupAPI_USBInstallWithAndWithoutTimeBasis(t *testing.T) {
	p := setupapi.New()
	if !p.Detect(`Windows\INF\setupapi.dev.log`) {
		t.Fatal("Detect failed for setupapi.dev.log")
	}
	if p.Detect(`Windows\INF\setupapi.dev.log.gz`) {
		t.Fatal("Detect must not claim .gz")
	}
	if !p.ConfirmContent([]byte(sampleSetupAPI)) {
		t.Fatal("ConfirmContent returned false")
	}

	path := filepath.Join(t.TempDir(), "setupapi.dev.log")
	if err := os.WriteFile(path, []byte(sampleSetupAPI), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Without TimeBasis: timestamps stay zero, local wall-clock preserved.
	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	// PCI section skipped; 2 USB sections emitted.
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}
	if !res.Events[0].Timestamp.IsZero() {
		t.Errorf("expected zero UTC timestamp without TimeBasis, got %s", res.Events[0].Timestamp)
	}
	if res.Events[0].Extra["local_time_recorded"] != "2026/04/15 14:30:12.456" {
		t.Errorf("local_time_recorded = %q", res.Events[0].Extra["local_time_recorded"])
	}
	if res.Events[0].Extra["usb_vid"] != "0781" || res.Events[0].Extra["usb_pid"] != "5581" || res.Events[0].Extra["usb_serial"] != "4C53000123456789" {
		t.Errorf("unexpected USB VID/PID/serial: %+v", res.Events[0].Extra)
	}
	if res.Events[1].Extra["usb_vendor"] != "SanDisk" || res.Events[1].Extra["usb_product"] != "Ultra" || res.Events[1].Extra["usb_serial"] != "4C53000123456789" {
		t.Errorf("unexpected USBSTOR fields: %+v", res.Events[1].Extra)
	}
	if res.Events[0].Extra["exit_status"] != "SUCCESS" {
		t.Errorf("exit_status = %q", res.Events[0].Extra["exit_status"])
	}

	// 2. With TimeBasis (UTC-05:00 => ActiveBiasMinutes = +300 => UTC = local + 5h).
	resTZ, err := p.ParseWithContext(path, parsers.ParseContext{
		TimeBasis: &parsers.TimeBasis{
			KeyName:           "Eastern Standard Time",
			ActiveBiasMinutes: 300,
			Source:            `SYSTEM\ControlSet001\Control\TimeZoneInformation`,
		},
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if got := resTZ.Events[0].Timestamp.UTC().Format("2006-01-02T15:04:05.000Z"); got != "2026-04-15T19:30:12.456Z" {
		t.Errorf("converted UTC timestamp = %q, want 2026-04-15T19:30:12.456Z", got)
	}
	if resTZ.Events[0].Extra["timestamp_known"] != "true" {
		t.Errorf("timestamp_known = %q, want true", resTZ.Events[0].Extra["timestamp_known"])
	}
}
