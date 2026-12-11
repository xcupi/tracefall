package detect

import (
	"fmt"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWindowsSystemTimeTamperingRule(t *testing.T) {
	base := time.Date(2024, 6, 15, 12, 0, 0, 0, time.UTC)
	rule := windowsSystemTimeTamperingRule{}

	// Benign time sync services must produce 0 findings.
	benign := []model.Event{
		{
			ID:          "b1",
			Timestamp:   base,
			Host:        "WS-01",
			User:        "LOCAL SERVICE",
			EventType:   model.EventSystemTimeChanged,
			EventID:     4616,
			ProcessName: "svchost.exe",
			ProcessPath: `C:\Windows\System32\svchost.exe`,
			Extra: map[string]string{
				"previous_time": "2024-06-15T12:00:00Z",
				"new_time":      "2024-06-15T12:02:00Z",
			},
		},
		{
			ID:          "b2",
			Timestamp:   base.Add(time.Second),
			Host:        "WS-01",
			User:        "SYSTEM",
			EventType:   model.EventSystemTimeChanged,
			EventID:     4616,
			ProcessName: "vmtoolsd.exe",
			ProcessPath: `C:\Program Files\VMware\VMware Tools\vmtoolsd.exe`,
			Extra: map[string]string{
				"previous_time": "2024-06-15T12:00:00Z",
				"new_time":      "2024-06-15T12:05:00Z",
			},
		},
	}
	if got := rule.Evaluate(benign); len(got) != 0 {
		t.Fatalf("expected 0 findings for benign time sync, got %d: %+v", len(got), got)
	}

	// Scripting process burst must produce 1 consolidated High finding.
	var burst []model.Event
	for i := 0; i < 6; i++ {
		burst = append(burst, model.Event{
			ID:          fmt.Sprintf("ps-%d", i),
			Timestamp:   base.Add(time.Duration(i) * time.Second),
			Host:        "WS-01",
			User:        "analyst",
			EventType:   model.EventSystemTimeChanged,
			EventID:     4616,
			ProcessName: "powershell.exe",
			ProcessPath: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			Extra: map[string]string{
				"previous_time": "2024-06-15T12:00:00Z",
				"new_time":      "2024-06-15T11:45:00Z",
			},
		})
	}
	got := rule.Evaluate(burst)
	if len(got) != 1 {
		t.Fatalf("expected 1 finding for powershell time tampering burst, got %d", len(got))
	}
	if got[0].Severity != model.SeverityHigh || len(got[0].SupportingEvents) != 6 {
		t.Fatalf("unexpected finding: sev=%q eventIDs=%d", got[0].Severity, len(got[0].SupportingEvents))
	}
}

func TestNetworkPortKnockingSequenceRule(t *testing.T) {
	base := time.Date(2024, 6, 15, 14, 0, 0, 0, time.UTC)
	rule := networkPortKnockingSequenceRule{}

	mkProbe := func(id string, offset time.Duration, port int) model.Event {
		return model.Event{
			ID:              id,
			Timestamp:       base.Add(offset),
			EventType:       model.EventNetworkConnection,
			NetworkSource:   "192.0.2.50",
			NetworkDest:     "198.51.100.10",
			NetworkDestPort: port,
			Extra: map[string]string{
				"protocol":          "tcp",
				"packets_to_server": "1",
				"bytes_to_server":   "0",
				"bytes_to_client":   "0",
				"established":       "0",
			},
		}
	}

	// Positive: 3 distinct knocks followed 1s later by established high-port FTP session.
	pos := []model.Event{
		mkProbe("k1", 0, 29999),
		mkProbe("k2", 500*time.Millisecond, 50234),
		mkProbe("k3", 1000*time.Millisecond, 45087),
		{
			ID:              "est1",
			Timestamp:       base.Add(2 * time.Second),
			EventType:       model.EventNetworkConnection,
			NetworkSource:   "192.0.2.50",
			NetworkDest:     "198.51.100.10",
			NetworkDestPort: 24456,
			Extra: map[string]string{
				"protocol":          "tcp",
				"application":       "ftp",
				"packets_to_server": "12",
				"bytes_to_server":   "320",
				"bytes_to_client":   "890",
				"established":       "1",
			},
		},
	}
	got := rule.Evaluate(pos)
	if len(got) != 1 {
		t.Fatalf("expected 1 port-knocking finding, got %d", len(got))
	}
	if got[0].Severity != model.SeverityHigh || len(got[0].SupportingEvents) != 4 {
		t.Fatalf("unexpected finding: %+v", got[0])
	}

	// Negative: broad 40-port scan followed by established connection must NOT fire.
	var scan []model.Event
	for p := 0; p < 40; p++ {
		scan = append(scan, mkProbe(fmt.Sprintf("s%d", p), time.Duration(p)*100*time.Millisecond, 10000+p))
	}
	scan = append(scan, pos[3])
	if gotScan := rule.Evaluate(scan); len(gotScan) != 0 {
		t.Fatalf("broad port scan must not trigger port-knocking rule, got %d", len(gotScan))
	}

	// Negative: undated events must NOT fire.
	undated := make([]model.Event, len(pos))
	copy(undated, pos)
	for i := range undated {
		undated[i].Timestamp = time.Time{}
	}
	if gotUndated := rule.Evaluate(undated); len(gotUndated) != 0 {
		t.Fatalf("undated events must not trigger port-knocking rule, got %d", len(gotUndated))
	}
}

func TestWave4BrowserCacheAndPackagedFrontendSuppression(t *testing.T) {
	ts := time.Date(2024, 6, 15, 10, 0, 0, 0, time.UTC)
	scriptRule := standaloneMaliciousScriptOrPlasmoidRule{}
	webRule := webrootWebshellOrHTMLSmugglingRule{}

	suppressed := []model.Event{
		{
			ID:        "edge-js",
			Timestamp: ts,
			EventType: model.EventScriptTriage,
			FilePath:  `C:\Users\analyst\AppData\Local\Packages\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\AC\#!001\MicrosoftEdge\Cache\ABCD1234\index[1].js`,
			Extra: map[string]string{
				"script_kind":   "jscript",
				"indicators":    "wsh_xmlhttp_stager",
				"severity_hint": "high",
			},
		},
		{
			ID:        "grafana-js",
			Timestamp: ts,
			EventType: model.EventScriptTriage,
			FilePath:  `/usr/share/grafana/public/build/1234.bundle.js`,
			Extra: map[string]string{
				"script_kind":   "jscript",
				"indicators":    "wsh_xmlhttp_stager",
				"severity_hint": "high",
			},
		},
		{
			ID:        "edge-htm",
			Timestamp: ts,
			EventType: model.EventWebShellFile,
			FilePath:  `C:\Users\analyst\AppData\Local\Packages\Microsoft.MicrosoftEdge_8wekyb3d8bbwe\AC\#!001\MicrosoftEdge\Cache\ABCD1234\search[1].htm`,
			Extra: map[string]string{
				"script_kind":   "html_smuggling",
				"indicators":    "html_smuggling",
				"severity_hint": "high",
			},
		},
	}
	if got := scriptRule.Evaluate(suppressed); len(got) != 0 {
		t.Fatalf("expected 0 script findings for browser cache / packaged frontend JS, got %d: %+v", len(got), got)
	}
	if got := webRule.Evaluate(suppressed); len(got) != 0 {
		t.Fatalf("expected 0 webroot findings for Edge cache HTML, got %d: %+v", len(got), got)
	}
}
