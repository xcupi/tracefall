package awsvpcflow

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestDetect(t *testing.T) {
	p := New()
	wantTrue := []string{
		"aws/vpcflow.log",
		"logs/vpc-flow-us-east-1.txt",
		"exports/vpc_flow_2026.csv",
		"s3/123456789012_vpcflow_20260115.log.gz",
		"s3/flowlog_eni01.txt.gz",
		"s3/aws_flow_log.csv.gz",
	}
	for _, rel := range wantTrue {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}
	wantFalse := []string{
		"Windows/System32/LogFiles/Firewall/pfirewall.log",
		"network/netflow.csv",
		"network/squid_access.log",
		"aws/vpcflow.json",
		"aws/cloudtrail.json.gz",
		"var/log/syslog.log",
	}
	for _, rel := range wantFalse {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}
}

func TestConfirmAndDetectContent(t *testing.T) {
	p := New()

	v2Header := []byte("version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n2 123456789012 eni-0a1b2c3d4e5f67890 192.0.2.10 198.51.100.20 54321 443 6 12 4096 1736935200 1736935260 ACCEPT OK\n")
	v5CSVHeader := []byte("vpc-id,subnet-id,instance-id,version,account-id,interface-id,srcaddr,dstaddr,srcport,dstport,protocol,packets,bytes,start,end,action,log-status,flow-direction\nvpc-01234567,subnet-01234567,i-0123456789abcdef0,5,123456789012,eni-0a1b2c3d4e5f67890,192.0.2.10,203.0.113.50,51500,443,6,20,8192,1736935200,1736935260,ACCEPT,OK,egress\n")
	headerlessV2 := []byte("2 123456789012 eni-0a1b2c3d4e5f67890 192.0.2.10 198.51.100.20 54321 443 6 12 4096 1736935200 1736935260 ACCEPT OK\n")
	headerlessReject := []byte("2 - eni-0a1b2c3d4e5f67890 198.51.100.99 192.0.2.10 41234 22 6 3 180 1736935200 1736935260 REJECT OK\n")
	gzFull := gzipBytes(t, v2Header)
	gzTrunc := gzFull
	if len(gzTrunc) > 128 {
		gzTrunc = gzTrunc[:128]
	}

	for name, sample := range map[string][]byte{
		"v2_header":         v2Header,
		"v5_csv_header":     v5CSVHeader,
		"headerless_v2":     headerlessV2,
		"headerless_reject": headerlessReject,
		"gzip_full":         gzFull,
		"gzip_truncated":    gzTrunc,
	} {
		if !p.ConfirmContent(sample) {
			t.Errorf("ConfirmContent(%s) = false, want true", name)
		}
		if !p.DetectContent(sample) {
			t.Errorf("DetectContent(%s) = false, want true", name)
		}
	}

	negatives := map[string][]byte{
		"pfirewall": []byte("#Version: 1.5\n#Software: Microsoft Windows Firewall\n#Time Format: UTC\n#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path\n2026-01-15 10:00:00 ALLOW TCP 192.0.2.10 198.51.100.20 54321 443 60 - - - - - - SEND -\n"),
		"netflow":   []byte("ts,te,td,sa,da,sp,dp,pr,flg,fwd,stos,ipkt,ibyt,opkt,obyt\n2026-01-15 10:00:00,2026-01-15 10:01:00,60.000,192.0.2.10,198.51.100.20,54321,443,TCP,.A..S.,0,0,10,2048,8,1024\n"),
		"squid":     []byte("1736935200.123    150 192.0.2.10 TCP_TUNNEL/200 4096 CONNECT example.com:443 - HIER_DIRECT/198.51.100.20 -\n"),
		"suricata":  []byte(`{"timestamp":"2026-01-15T10:00:00.000000+0000","flow_id":12345,"event_type":"flow","src_ip":"192.0.2.10","dest_ip":"198.51.100.20"}` + "\n"),
		"csv_other": []byte("timestamp,src_ip,dst_ip,bytes,action\n2026-01-15T10:00:00Z,192.0.2.10,198.51.100.20,512,ALLOW\n"),
		"binary":    []byte{0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x67, 0x87, 0x80, 0x00},
	}
	for name, sample := range negatives {
		if p.ConfirmContent(sample) {
			t.Errorf("ConfirmContent(%s) = true, want false", name)
		}
		if p.DetectContent(sample) {
			t.Errorf("DetectContent(%s) = true, want false", name)
		}
	}
}

func TestParseDefaultV2(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "123456789012_vpcflow.log")
	content := "" +
		"2 123456789012 eni-0a1b2c3d4e5f67890 192.0.2.10 198.51.100.20 54321 443 6 12 4096 1736935200 1736935260 ACCEPT OK\n" +
		"2 123456789012 eni-0a1b2c3d4e5f67890 192.0.2.10 203.0.113.53 51200 53 17 2 164 1736935261 1736935262 ACCEPT OK\n" +
		"2 123456789012 eni-0a1b2c3d4e5f67890 198.51.100.77 192.0.2.10 0 0 1 1 84 1736935265 1736935265 REJECT OK\n" +
		"2 123456789012 eni-0a1b2c3d4e5f67890 2001:db8::1 2001:db8::2 0 0 58 1 64 1736935270 1736935270 ACCEPT OK\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	res, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: "aws/123456789012_vpcflow.log"})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if len(res.Events) != 4 || len(res.Raw) != 4 {
		t.Fatalf("got %d events / %d raw, want 4 / 4", len(res.Events), len(res.Raw))
	}
	if res.Coverage == nil || res.Coverage.RecordsRead != 4 || res.Coverage.Mapped != 4 || res.Coverage.Unmapped != 0 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	ev := res.Events[0]
	if ev.EventType != model.EventNetworkConnection {
		t.Errorf("EventType = %q, want %q", ev.EventType, model.EventNetworkConnection)
	}
	if ev.ArtifactType != model.ArtifactAWSVPCFlow {
		t.Errorf("ArtifactType = %q, want %q", ev.ArtifactType, model.ArtifactAWSVPCFlow)
	}
	if ev.Parser != "awsvpcflow@1" {
		t.Errorf("Parser = %q, want awsvpcflow@1", ev.Parser)
	}
	wantTS := time.Unix(1736935200, 0).UTC()
	if !ev.Timestamp.Equal(wantTS) {
		t.Errorf("Timestamp = %v, want %v", ev.Timestamp, wantTS)
	}
	if ev.Host != "eni-0a1b2c3d4e5f67890" {
		t.Errorf("Host = %q, want eni-0a1b2c3d4e5f67890", ev.Host)
	}
	if ev.NetworkSource != "192.0.2.10:54321" {
		t.Errorf("NetworkSource = %q, want 192.0.2.10:54321", ev.NetworkSource)
	}
	if ev.NetworkDest != "198.51.100.20:443" {
		t.Errorf("NetworkDest = %q, want 198.51.100.20:443", ev.NetworkDest)
	}
	if ev.NetworkDestPort != 443 {
		t.Errorf("NetworkDestPort = %d, want 443", ev.NetworkDestPort)
	}
	wantExtra := map[string]string{
		"cloud_provider":   "aws",
		"vpc_flow_version": "2",
		"account_id":       "123456789012",
		"interface_id":     "eni-0a1b2c3d4e5f67890",
		"src_ip":           "192.0.2.10",
		"src_port":         "54321",
		"dst_ip":           "198.51.100.20",
		"dst_port":         "443",
		"protocol":         "TCP",
		"packets":          "12",
		"bytes":            "4096",
		"action":           "ACCEPT",
		"log_status":       "OK",
	}
	for k, want := range wantExtra {
		if got := ev.Extra[k]; got != want {
			t.Errorf("Extra[%q] = %q, want %q", k, got, want)
		}
	}
	if ev.Extra["claim_note"] == "" {
		t.Error("expected non-empty claim_note")
	}

	if res.Events[1].Extra["protocol"] != "UDP" {
		t.Errorf("row 1 protocol = %q, want UDP", res.Events[1].Extra["protocol"])
	}
	if res.Events[2].Extra["protocol"] != "ICMP" || res.Events[2].Extra["action"] != "REJECT" {
		t.Errorf("row 2 protocol/action = %q/%q, want ICMP/REJECT", res.Events[2].Extra["protocol"], res.Events[2].Extra["action"])
	}
	if res.Events[3].Extra["protocol"] != "ICMPv6" {
		t.Errorf("row 3 protocol = %q, want ICMPv6", res.Events[3].Extra["protocol"])
	}
	for i := range res.Events {
		if res.Events[i].SourceReference == "" || res.Events[i].SourceReference != res.Raw[i].SourceReference {
			t.Errorf("row %d source ref mismatch: event=%q raw=%q", i, res.Events[i].SourceReference, res.Raw[i].SourceReference)
		}
	}
}

func TestParseCustomV5HeaderAndCSV(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vpc_flow_v5.csv")
	// Deliberately reordered custom v5 columns in CSV format.
	content := "" +
		"flow-direction,instance-id,vpc-id,subnet-id,dstaddr,srcaddr,dstport,srcport,protocol,bytes,packets,start,end,action,log-status,interface-id,account-id,version\n" +
		"egress,i-0123456789abcdef0,vpc-0a1b2c3d,subnet-01234567,203.0.113.88,192.0.2.15,8443,49152,6,16384,25,1736936000,1736936060,ACCEPT,OK,eni-0fedcba9876543210,123456789012,5\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Host != "eni-0fedcba9876543210" {
		t.Errorf("Host = %q, want eni-0fedcba9876543210", ev.Host)
	}
	if ev.NetworkSource != "192.0.2.15:49152" || ev.NetworkDest != "203.0.113.88:8443" {
		t.Errorf("endpoints = %q -> %q", ev.NetworkSource, ev.NetworkDest)
	}
	checks := map[string]string{
		"vpc_flow_version": "5",
		"vpc_id":           "vpc-0a1b2c3d",
		"subnet_id":        "subnet-01234567",
		"instance_id":      "i-0123456789abcdef0",
		"flow_direction":   "egress",
		"protocol":         "TCP",
		"bytes":            "16384",
		"packets":          "25",
	}
	for k, want := range checks {
		if got := ev.Extra[k]; got != want {
			t.Errorf("Extra[%q] = %q, want %q", k, got, want)
		}
	}
}

func TestParseGzipLogGZ(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "123456789012_vpcflow_us-east-1.log.gz")
	plain := "" +
		"version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status vpc-id subnet-id instance-id flow-direction\n" +
		"5 123456789012 eni-0a1b2c3d4e5f67890 192.0.2.25 198.51.100.40 50001 443 6 10 2048 1736937000 1736937060 ACCEPT OK vpc-00112233 subnet-00112233 i-00112233445566778 egress\n"
	gz := gzipBytes(t, []byte(plain))
	if err := os.WriteFile(path, gz, 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	if !p.Detect(path) {
		t.Fatalf("Detect(%q) = false, want true", path)
	}
	if !p.ConfirmContent(gz) {
		t.Fatal("ConfirmContent(gz) = false, want true")
	}

	res, err := p.ParseWithContext(path, parsers.ParseContext{EvidencePath: "aws/123456789012_vpcflow_us-east-1.log.gz"})
	if err != nil {
		t.Fatalf("ParseWithContext gzip failed: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	if res.Events[0].Extra["vpc_id"] != "vpc-00112233" || res.Events[0].Extra["instance_id"] != "i-00112233445566778" {
		t.Errorf("unexpected v5 extras: %+v", res.Events[0].Extra)
	}
}

func TestParseNoDataAndSkipDataCoverage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vpc-flow.log")
	content := "" +
		"version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n" +
		"2 123456789012 eni-0a1b2c3d4e5f67890 192.0.2.10 198.51.100.20 54321 443 6 12 4096 1736935200 1736935260 ACCEPT OK\n" +
		"2 123456789012 eni-0a1b2c3d4e5f67890 - - - - - - - 1736935260 1736935320 - NODATA\n" +
		"2 123456789012 eni-0a1b2c3d4e5f67890 - - - - - - - 1736935320 1736935380 - SKIPDATA\n" +
		"2 123456789012 eni-0a1b2c3d4e5f67890 192.0.2.11 203.0.113.44 49155 80 6 4 512 1736935380 1736935440 REJECT OK\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}
	if res.Coverage == nil {
		t.Fatal("nil coverage")
	}
	if res.Coverage.RecordsRead != 4 || res.Coverage.Mapped != 2 || res.Coverage.Unmapped != 2 {
		t.Errorf("coverage = %+v, want RecordsRead=4 Mapped=2 Unmapped=2", res.Coverage)
	}
	if res.Coverage.RecordsRead != res.Coverage.Mapped+res.Coverage.Unmapped {
		t.Errorf("RecordsRead (%d) != Mapped (%d) + Unmapped (%d)", res.Coverage.RecordsRead, res.Coverage.Mapped, res.Coverage.Unmapped)
	}
	if len(res.Coverage.Notes) == 0 {
		t.Error("expected coverage note for skipped NODATA/SKIPDATA rows")
	}
}

func TestParseStreamInvariantsAndCancel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "flowlog.log")
	content := "" +
		"version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n" +
		"2 123456789012 eni-0a1b2c3d4e5f67890 192.0.2.10 198.51.100.20 54321 443 6 12 4096 1736935200 1736935260 ACCEPT OK\n" +
		"2 123456789012 eni-0a1b2c3d4e5f67890 - - - - - - - 1736935260 1736935320 - NODATA\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	received := 0
	undated := 0
	cov, err := p.ParseStream(context.Background(), path, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		if len(batch.Events) != len(batch.Raw) {
			t.Fatalf("batch len mismatch: %d vs %d", len(batch.Events), len(batch.Raw))
		}
		for i, ev := range batch.Events {
			if ev.SourceReference == "" || ev.SourceReference != batch.Raw[i].SourceReference {
				t.Fatalf("source reference mismatch at %d", i)
			}
			if ev.Timestamp.IsZero() {
				undated++
			}
		}
		received += len(batch.Events)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream failed: %v", err)
	}
	if cov == nil || cov.Mapped != received || cov.Undated != undated || cov.RecordsRead != cov.Mapped+cov.Unmapped {
		t.Fatalf("stream invariants failed: cov=%+v received=%d undated=%d", cov, received, undated)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cov2, err2 := p.ParseStream(ctx, path, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
		return nil
	})
	if !errors.Is(err2, context.Canceled) || cov2 == nil || !cov2.LimitReached {
		t.Errorf("cancelled stream got err=%v cov=%+v, want context.Canceled + LimitReached", err2, cov2)
	}
}
