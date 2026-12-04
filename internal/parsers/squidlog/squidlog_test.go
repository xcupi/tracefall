package squidlog

import (
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/model"
)

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	if !p.Detect("var/log/squid/access.log") || !p.Detect("squid_access.log") ||
		!p.Detect("proxy_access_log.txt") || !p.Detect("network/proxy/access.txt") {
		t.Fatal("expected Detect true for Squid and proxy access logs")
	}
	if p.Detect("var/log/nginx/access.log") {
		t.Fatal("expected Detect false for nginx access.log")
	}
	apacheLine := `10.0.0.5 - - [15/Apr/2026:10:00:00 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "curl/8.0"`
	if p.DetectContent([]byte(apacheLine)) {
		t.Fatal("Squid must not match Apache combined log")
	}
	commentedSquid := "# Squid access log export\n1776247200.123 245 10.0.0.5 TCP_TUNNEL/200 18432 CONNECT 198.51.100.44:443 alice HIER_DIRECT/198.51.100.44 -\n"
	if !p.ConfirmContent([]byte(commentedSquid)) {
		t.Fatal("expected ConfirmContent true for commented Squid proxy_access_log.txt")
	}
}

func TestParseSquidNativeLog(t *testing.T) {
	logData := "" +
		"1776247200.123    245 10.0.0.5 TCP_TUNNEL/200 18432 CONNECT 198.51.100.44:443 alice HIER_DIRECT/198.51.100.44 -\n" +
		"1776247210.500     88 10.0.0.5 TCP_MISS/200 524288 GET http://203.0.113.9:8080/stage/beacon.exe alice HIER_DIRECT/203.0.113.9 application/x-dosexec\n" +
		"1776247215.000      2 10.0.0.5 TCP_DENIED/403 3981 GET http://blocked.example/test - HIER_NONE/- text/html\n"

	dir := t.TempDir()
	fp := filepath.Join(dir, "access.log")
	if err := os.WriteFile(fp, []byte(logData), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	if !p.DetectContent([]byte(logData)) || !p.ConfirmContent([]byte(logData)) {
		t.Fatal("expected DetectContent & ConfirmContent true")
	}

	res, err := p.Parse(fp)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("got %d events, want 3", len(res.Events))
	}

	ev0 := res.Events[0]
	if ev0.EventType != model.EventWebRequest || ev0.NetworkSource != "10.0.0.5" || ev0.NetworkDest != "198.51.100.44" || ev0.NetworkDestPort != 443 || ev0.User != "alice" {
		t.Fatalf("unexpected ev0: %+v", ev0)
	}
	if ev0.Extra["method"] != "CONNECT" || ev0.Extra["proxy_action"] != "TCP_TUNNEL" {
		t.Fatalf("unexpected ev0 extra: %+v", ev0.Extra)
	}

	ev1 := res.Events[1]
	if ev1.NetworkDest != "203.0.113.9" || ev1.NetworkDestPort != 8080 || ev1.Extra["content_type"] != "application/x-dosexec" || ev1.Extra["uri"] != "/stage/beacon.exe" {
		t.Fatalf("unexpected ev1: %+v", ev1)
	}
}
