package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWave17Rules_USBHID_CVE20244577_Havoc(t *testing.T) {
	ts := time.Date(2025, 3, 1, 10, 0, 0, 0, time.UTC)

	events := []model.Event{
		{
			CaseID: "c1", Timestamp: ts, EventType: model.EventUSBHIDKeyboard,
			FilePath: "usb_badusb.pcapng", CommandLine: "powershell -enc ...",
			Extra: map[string]string{
				"usb_device_id":   "1.3.81",
				"report_count":    "120",
				"keystroke_count": "45",
				"special_keys":    "GUI+r",
				"usb_indicators":  "gui_run_shortcut,powershell_command",
			},
		},
		{
			CaseID: "c1", Timestamp: ts, EventType: model.EventWebRequest,
			NetworkSource: "198.51.100.5", NetworkDest: "10.0.0.10", NetworkDestPort: 80,
			Extra: map[string]string{
				"uri":                      "/php-cgi/php-cgi.exe?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input",
				"cve_hint":                 "CVE-2024-4577 (PHP-CGI Argument Injection)",
				"req_body_indicators":      "cve_2024_4577_php_cgi,<?php,system(",
				"decoded_response_preview": "uid=0(root)",
			},
		},
		{
			CaseID: "c1", Timestamp: ts, EventType: model.EventWebRequest,
			NetworkSource: "10.0.0.20", NetworkDest: "203.0.113.50", NetworkDestPort: 80,
			Extra: map[string]string{
				"havoc_agent_id":      "dead1234",
				"havoc_command_id":    "0063",
				"req_body_indicators": "havoc_demon_beacon",
			},
		},
		{
			CaseID: "c1", Timestamp: ts.Add(5 * time.Second), EventType: model.EventWebRequest,
			NetworkSource: "10.0.0.20", NetworkDest: "203.0.113.50", NetworkDestPort: 80,
			Extra: map[string]string{
				"havoc_agent_id":      "dead1234",
				"havoc_command_id":    "0001",
				"req_body_indicators": "havoc_demon_beacon",
			},
		},
	}

	findings := Run("c1", events)
	byRule := map[string]model.Finding{}
	for _, f := range findings {
		byRule[f.RuleID] = f
	}

	if f, ok := byRule["pcap-usb-hid-keystroke-injection"]; !ok || f.Severity != model.SeverityHigh {
		t.Fatalf("pcap-usb-hid-keystroke-injection finding = %+v (ok=%v), want high", f, ok)
	}
	if f, ok := byRule["web-php-cgi-argument-injection"]; !ok || f.Severity != model.SeverityCritical {
		t.Fatalf("web-php-cgi-argument-injection finding = %+v (ok=%v), want critical", f, ok)
	}
	if f, ok := byRule["pcap-havoc-c2-beacon"]; !ok || f.Severity != model.SeverityCritical {
		t.Fatalf("pcap-havoc-c2-beacon finding = %+v (ok=%v), want critical", f, ok)
	}
}

func TestWave17_RelativePathOneDriveDiagnosticFPSuppressed(t *testing.T) {
	ev := []model.Event{{
		CaseID: "c2", Timestamp: time.Now().UTC(), EventType: model.EventScriptTriage,
		FilePath: `AppData\Local\Microsoft\OneDrive\22.077.0410.0007\CollectSyncLogs.bat`,
		Extra: map[string]string{
			"script_kind":   "batch",
			"indicators":    "cmd_hidden_exec",
			"severity_hint": "high",
		},
	}}
	for _, f := range Run("c2", ev) {
		if f.RuleID == "standalone-malicious-script-or-plasmoid" {
			t.Fatalf("expected relative-path Microsoft OneDrive CollectSyncLogs.bat to be suppressed, got finding: %+v", f)
		}
	}
}
