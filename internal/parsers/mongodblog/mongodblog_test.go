package mongodblog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func writeTempLog(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()
	for _, ok := range []string{
		"mongod.log",
		"var/log/mongodb/mongod.log",
		"var/log/mongodb/mongodb.log",
		"var/log/mongodb/mongod.log.1",
		"var/log/mongodb/mongod.log-20251229",
		"var/log/mongodb/mongodb.log.2",
		"MONGOD.LOG",
	} {
		if !p.Detect(ok) {
			t.Errorf("Detect(%q) = false, want true", ok)
		}
	}
	for _, no := range []string{
		"mongod.log.gz",
		"mongod.log.1.gz",
		"mongod.log.bak",
		"mongodb.conf",
		"syslog",
		"application.log",
	} {
		if p.Detect(no) {
			t.Errorf("Detect(%q) = true, want false", no)
		}
	}
	if p.DetectContent([]byte(`{"t":{"$date":"2025-12-29T05:10:00.123+00:00"},"s":"I","c":"CONTROL","id":23403,"msg":"Build Info"}` + "\n")) {
		t.Error("DetectContent must return false; MongoDB logs use name match + ConfirmContent")
	}

	good := []byte(`{"t":{"$date":"2025-12-29T05:10:00.123+00:00"},"s":"I","c":"CONTROL","id":23403,"ctx":"initandlisten","msg":"Build Info","attr":{"buildInfo":{"version":"8.0.4"}}}` + "\n")
	if !p.ConfirmContent(good) {
		t.Error("ConfirmContent rejected valid MongoDB JSON log header")
	}
	for _, bad := range [][]byte{
		{},
		[]byte("2025-12-29T05:10:00+00:00 host-01 mongod[1]: plain text\n"),
		[]byte(`{"level":"info","message":"not mongodb"}` + "\n"),
		{0x1f, 0x8b, 0x08, 0x00, 0x00},
	} {
		if p.ConfirmContent(bad) {
			t.Errorf("ConfirmContent(%q) = true, want false", string(bad))
		}
	}
}

func TestParse_LifecycleAuthAndBoundedConnectionBursts(t *testing.T) {
	var b strings.Builder
	// Lifecycle lines.
	b.WriteString(`{"t":{"$date":"2025-12-29T05:00:00.100+00:00"},"s":"I","c":"CONTROL","id":20722,"ctx":"initandlisten","msg":"MongoDB starting","attr":{"pid":812,"port":27017,"host":"db-01"}}` + "\n")
	b.WriteString(`{"t":{"$date":"2025-12-29T05:00:00.250+00:00"},"s":"I","c":"CONTROL","id":23403,"ctx":"initandlisten","msg":"Build Info","attr":{"buildInfo":{"version":"8.0.4"}}}` + "\n")

	// Auth failure + success.
	b.WriteString(`{"t":{"$date":"2025-12-29T05:01:00.000+00:00"},"s":"I","c":"ACCESS","id":5286307,"ctx":"conn1","msg":"Authentication failed","attr":{"remote":"198.51.100.50:40001","principalName":"admin","mechanism":"SCRAM-SHA-256"}}` + "\n")
	b.WriteString(`{"t":{"$date":"2025-12-29T05:01:05.000+00:00"},"s":"I","c":"ACCESS","id":20250,"ctx":"conn2","msg":"Successfully authenticated","attr":{"client":"203.0.113.20:41001","principalName":"appuser","authenticationDatabase":"admin","mechanism":"SCRAM-SHA-256"}}` + "\n")

	// IPv4 unauthenticated flood: 30 accepted, 28 ended (above threshold of 25).
	base := time.Date(2025, 12, 29, 5, 10, 0, 0, time.UTC)
	for i := 0; i < 30; i++ {
		ts := base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano)
		fmt.Fprintf(&b, `{"t":{"$date":"%s"},"s":"I","c":"NETWORK","id":22943,"ctx":"listener","msg":"Connection accepted","attr":{"remote":"198.51.100.99:%d"}}`+"\n", ts, 50000+i)
	}
	for i := 0; i < 28; i++ {
		ts := base.Add(time.Duration(i)*time.Second + 500*time.Millisecond).Format(time.RFC3339Nano)
		fmt.Fprintf(&b, `{"t":{"$date":"%s"},"s":"I","c":"NETWORK","id":22944,"ctx":"conn%d","msg":"Connection ended","attr":{"remote":"198.51.100.99:%d"}}`+"\n", ts, i+1, 50000+i)
	}

	// IPv6 authenticated burst: 26 accepted + 1 auth success above.
	for i := 0; i < 26; i++ {
		ts := base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano)
		fmt.Fprintf(&b, `{"t":{"$date":"%s"},"s":"I","c":"NETWORK","id":22943,"ctx":"listener","msg":"Connection accepted","attr":{"remote":"[2001:db8::1]:%d"}}`+"\n", ts, 60000+i)
	}
	// Authenticated IPv4 burst: 25 accepted (matches auth success above for 203.0.113.20).
	for i := 0; i < 25; i++ {
		ts := base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano)
		fmt.Fprintf(&b, `{"t":{"$date":"%s"},"s":"I","c":"NETWORK","id":22943,"ctx":"listener","msg":"Connection accepted","attr":{"remote":"203.0.113.20:%d"}}`+"\n", ts, 41000+i)
	}

	// Below-threshold IP (10 connections): must NOT produce a burst event.
	for i := 0; i < 10; i++ {
		ts := base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano)
		fmt.Fprintf(&b, `{"t":{"$date":"%s"},"s":"I","c":"NETWORK","id":22943,"ctx":"listener","msg":"Connection accepted","attr":{"remote":"192.0.2.5:%d"}}`+"\n", ts, 30000+i)
	}

	res, err := New().Parse(writeTempLog(t, "mongod.log", b.String()))
	if err != nil {
		t.Fatal(err)
	}
	// Expect: 2 lifecycle + 2 auth + 3 burst summaries = 7 events.
	if len(res.Events) != 7 || len(res.Raw) != 7 {
		t.Fatalf("events=%d raw=%d, want 7/7", len(res.Events), len(res.Raw))
	}

	// Verify lifecycle events.
	if res.Events[0].EventType != model.EventServiceMessage || res.Events[0].Extra["category"] != "database_lifecycle" || res.Events[0].Host != "DB-01" || res.Events[0].PID != 812 {
		t.Errorf("event 0 = %+v", res.Events[0])
	}
	if res.Events[1].Extra["mongodb_version"] != "8.0.4" {
		t.Errorf("build info version = %q, want 8.0.4", res.Events[1].Extra["mongodb_version"])
	}

	// Verify auth events.
	if res.Events[2].EventType != model.EventLogonFailure || res.Events[2].User != "admin" || res.Events[2].NetworkSource != "198.51.100.50" {
		t.Errorf("auth failure = %+v", res.Events[2])
	}
	if res.Events[3].EventType != model.EventLogonSuccess || res.Events[3].User != "appuser" || res.Events[3].NetworkSource != "203.0.113.20" {
		t.Errorf("auth success = %+v", res.Events[3])
	}

	// Verify deterministic burst ordering (accepted desc: 30, 26, 25).
	b0, b1, b2 := res.Events[4], res.Events[5], res.Events[6]
	if b0.NetworkSource != "198.51.100.99" || b0.Extra["category"] != "database_connection_burst" || b0.Extra["connection_count"] != "30" || b0.Extra["ended_count"] != "28" || b0.Extra["authenticated_count"] != "0" || b0.Extra["service"] != "mongodb" {
		t.Errorf("burst 0 = %+v", b0)
	}
	if b0.Extra["first_seen"] != "2025-12-29T05:10:00Z" || b0.Extra["last_seen"] != "2025-12-29T05:10:29Z" {
		t.Errorf("burst 0 span = %s .. %s", b0.Extra["first_seen"], b0.Extra["last_seen"])
	}
	if b1.NetworkSource != "2001:db8::1" || b1.Extra["connection_count"] != "26" || b1.Extra["authenticated_count"] != "0" {
		t.Errorf("burst 1 (IPv6) = %+v", b1)
	}
	if b2.NetworkSource != "203.0.113.20" || b2.Extra["connection_count"] != "25" || b2.Extra["authenticated_count"] != "1" {
		t.Errorf("burst 2 (authed) = %+v", b2)
	}
}

func TestParse_CapsBurstEventsAtTop50IPs(t *testing.T) {
	var b strings.Builder
	base := time.Date(2025, 12, 29, 6, 0, 0, 0, time.UTC).Format(time.RFC3339)
	for ipIdx := 1; ipIdx <= 60; ipIdx++ {
		count := 25 + ipIdx
		for j := 0; j < count; j++ {
			fmt.Fprintf(&b, `{"t":{"$date":"%s"},"s":"I","c":"NETWORK","id":22943,"msg":"Connection accepted","attr":{"remote":"198.51.100.%d:%d"}}`+"\n", base, ipIdx, 10000+j)
		}
	}
	res, err := New().Parse(writeTempLog(t, "mongod.log", b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != maxBurstEvents {
		t.Fatalf("burst events = %d, want cap %d", len(res.Events), maxBurstEvents)
	}
	if res.Events[0].NetworkSource != "198.51.100.60" || res.Events[0].Extra["connection_count"] != "85" {
		t.Errorf("top burst = %+v", res.Events[0])
	}
}
