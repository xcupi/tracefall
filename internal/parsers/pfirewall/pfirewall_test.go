package pfirewall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const sampleLocalLog = `#Version: 1.5
#Software: Microsoft Windows Firewall
#Time Format: Local
#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path

2026-03-15 14:23:10 ALLOW TCP 10.0.0.15 203.0.113.42 51234 443 0 - 0 0 0 - - SEND C:\Windows\System32\svchost.exe
2026-03-15 14:23:10 DROP UDP 198.51.100.7 10.0.0.15 5353 5353 128 - - - - - - RECEIVE -
2026-03-15 14:23:15 ALLOW TCP 10.0.0.15 198.51.100.99 51400 8080 0 - 0 0 0 - - SEND C:\Program Files\My App\client.exe
`

const sampleUTCLog = `#Version: 1.5
#Software: Microsoft Windows Firewall
#Time Format: UTC
#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info

2026-03-15 14:23:10 DROP TCP 198.51.100.9 10.0.0.15 44444 3389 60 S 100 0 8192 - - RECEIVE
`

func writeTemp(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetectAndNonCollisionWithIIS(t *testing.T) {
	p := New()

	for _, okPath := range []string{
		"Windows/System32/LogFiles/Firewall/pfirewall.log",
		"Windows/System32/LogFiles/Firewall/pfirewall.log.old",
		"Logs/pfirewall_domain.log",
	} {
		if !p.Detect(okPath) {
			t.Errorf("Detect(%q) = false, want true", okPath)
		}
	}
	for _, badPath := range []string{
		"inetpub/logs/LogFiles/W3SVC1/u_ex260315.log",
		"Windows/Logs/CBS/CBS.log",
	} {
		if p.Detect(badPath) {
			t.Errorf("Detect(%q) = true, want false", badPath)
		}
	}

	if !p.DetectContent([]byte(sampleLocalLog)) {
		t.Error("DetectContent failed on valid pfirewall header")
	}
	if !p.ConfirmContent([]byte(sampleUTCLog)) {
		t.Error("ConfirmContent failed on valid pfirewall header")
	}

	iisHeader := "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status\n"
	if p.DetectContent([]byte(iisHeader)) {
		t.Error("DetectContent must not match IIS W3C logs")
	}
	if p.ConfirmContent([]byte("plain text not a firewall log\n")) {
		t.Error("ConfirmContent must reject plain text")
	}
}

func TestParseLocalAndSpacesInPath(t *testing.T) {
	path := writeTemp(t, "pfirewall.log", sampleLocalLog)
	p := New()

	res, err := p.ParseWithContext(path, parsers.ParseContext{
		EvidencePath: "Windows/System32/LogFiles/Firewall/pfirewall.log",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 3 || len(res.Raw) != 3 {
		t.Fatalf("got %d events / %d raw, want 3", len(res.Events), len(res.Raw))
	}

	e0 := res.Events[0]
	if e0.EventType != model.EventFirewallConnection {
		t.Errorf("EventType = %q", e0.EventType)
	}
	if !e0.Timestamp.IsZero() {
		t.Errorf("Timestamp = %v, want zero for Local log without TimeBasis", e0.Timestamp)
	}
	if e0.Extra["local_time_recorded"] != "2026-03-15 14:23:10" {
		t.Errorf("local_time_recorded = %q", e0.Extra["local_time_recorded"])
	}
	if e0.Extra["action"] != "ALLOW" || e0.Extra["protocol"] != "TCP" {
		t.Errorf("action=%q protocol=%q", e0.Extra["action"], e0.Extra["protocol"])
	}
	if e0.NetworkSource != "10.0.0.15" || e0.NetworkDest != "203.0.113.42" || e0.NetworkDestPort != 443 {
		t.Errorf("network = %s -> %s:%d", e0.NetworkSource, e0.NetworkDest, e0.NetworkDestPort)
	}
	if e0.ProcessPath != `C:\Windows\System32\svchost.exe` || e0.ProcessName != "svchost.exe" {
		t.Errorf("process = %q / %q", e0.ProcessPath, e0.ProcessName)
	}

	// Row with "-" path has empty ProcessPath.
	if res.Events[1].ProcessPath != "" || res.Events[1].Extra["action"] != "DROP" {
		t.Errorf("event 1 = %+v", res.Events[1])
	}

	// Row with spaces in ProcessPath must preserve the full path!
	e2 := res.Events[2]
	if e2.ProcessPath != `C:\Program Files\My App\client.exe` || e2.ProcessName != "client.exe" {
		t.Errorf("spaced ProcessPath = %q, ProcessName = %q", e2.ProcessPath, e2.ProcessName)
	}

	// Distinct DedupHashes for same-second entries.
	if res.Events[0].ComputeDedupHash() == res.Events[1].ComputeDedupHash() {
		t.Error("same-second distinct firewall rows must have distinct DedupHashes")
	}

	// With TimeBasis (UTC+7 -> ActiveBiasMinutes = -420).
	basis := &parsers.TimeBasis{ActiveBiasMinutes: -420, KeyName: "SE Asia Standard Time", Source: "SYSTEM"}
	resTZ, err := p.ParseWithContext(path, parsers.ParseContext{TimeBasis: basis})
	if err != nil {
		t.Fatalf("ParseWithContext with TimeBasis: %v", err)
	}
	wantUTC := time.Date(2026, 3, 15, 7, 23, 10, 0, time.UTC)
	if !resTZ.Events[0].Timestamp.Equal(wantUTC) {
		t.Errorf("converted UTC = %v, want %v", resTZ.Events[0].Timestamp, wantUTC)
	}
}

func TestParseUTCHeaderAndMalformedRows(t *testing.T) {
	body := sampleUTCLog + "bad truncated row\n2026-99-99 99:99:99 DROP TCP 1.2.3.4 5.6.7.8 1 2 0 - - - - - - - RECEIVE\n"
	path := writeTemp(t, "pfirewall.log", body)
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	wantUTC := time.Date(2026, 3, 15, 14, 23, 10, 0, time.UTC)
	if !res.Events[0].Timestamp.Equal(wantUTC) {
		t.Errorf("UTC Timestamp = %v, want %v", res.Events[0].Timestamp, wantUTC)
	}
	if res.Coverage == nil || res.Coverage.Mapped != 1 || res.Coverage.Unmapped != 2 || res.Coverage.RecordsRead != 3 {
		t.Errorf("Coverage = %+v, want read=3 mapped=1 unmapped=2", res.Coverage)
	}
}

func TestParseStreamBoundedBatchesAndCancellation(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("#Software: Microsoft Windows Firewall\n#Time Format: UTC\n#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info\n")
	for i := 0; i < 600; i++ {
		fmt.Fprintf(&sb, "2026-03-15 14:23:%02d ALLOW TCP 10.0.0.1 198.51.100.1 %d 443 0 - 0 0 0 - - SEND\n", i%60, 10000+i)
	}
	path := writeTemp(t, "pfirewall.log", sb.String())

	p := New()
	batches := 0
	total := 0
	cov, err := p.ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		batches++
		total += len(b.Events)
		if len(b.Events) > batchEvents {
			t.Errorf("batch size %d exceeded limit %d", len(b.Events), batchEvents)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if total != 600 || batches < 3 || cov.Mapped != 600 || cov.RecordsRead != 600 {
		t.Errorf("total=%d batches=%d cov=%+v", total, batches, cov)
	}

	// Sink error stops stream on first batch.
	stopErr := errors.New("halt")
	calls := 0
	if _, err := p.ParseStream(context.Background(), path, parsers.ParseContext{}, func(parsers.ParseResult) error {
		calls++
		return stopErr
	}); !errors.Is(err, stopErr) || calls != 1 {
		t.Errorf("sink stop: err=%v calls=%d", err, calls)
	}

	// Cancelled context stops cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if cov, err := p.ParseStream(ctx, path, parsers.ParseContext{}, func(parsers.ParseResult) error {
		t.Fatal("sink called on cancelled ctx")
		return nil
	}); !errors.Is(err, context.Canceled) || !cov.LimitReached {
		t.Errorf("cancelled: err=%v cov=%+v", err, cov)
	}
}
