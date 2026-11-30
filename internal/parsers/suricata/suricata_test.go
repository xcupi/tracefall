package suricata

import (
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/model"
)

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	if !p.Detect("var/log/suricata/eve.json") || !p.Detect("eve-2026-04-15.json") {
		t.Fatal("expected Detect true for Suricata eve.json")
	}
	if p.Detect("var/lib/docker/containers/abc/abc-json.log") {
		t.Fatal("expected Detect false for Docker container log")
	}
	// Must reject Zeek JSON and Docker JSON
	zeekLine := `{"ts":1776247200.5,"uid":"C1","id.orig_h":"10.0.0.1","id.resp_h":"1.1.1.1"}`
	if p.DetectContent([]byte(zeekLine)) {
		t.Fatal("Suricata must not match Zeek JSON")
	}
	dockerLine := `{"log":"hello\n","stream":"stdout","time":"2026-04-15T10:00:00Z"}`
	if p.DetectContent([]byte(dockerLine)) {
		t.Fatal("Suricata must not match Docker JSON")
	}
}

func TestParseSuricataEVE(t *testing.T) {
	eve := "" +
		`{"timestamp":"2026-04-15T10:00:01.123456+0000","flow_id":1001,"event_type":"alert","src_ip":"10.0.0.5","src_port":50123,"dest_ip":"198.51.100.77","dest_port":443,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2024897,"rev":1,"signature":"ET MALWARE Cobalt Strike Beacon","category":"A Network Trojan was detected","severity":1}}` + "\n" +
		`{"timestamp":"2026-04-15T10:00:02.000000+0000","flow_id":1002,"event_type":"dns","src_ip":"10.0.0.5","src_port":54000,"dest_ip":"10.0.0.2","dest_port":53,"proto":"UDP","dns":{"type":"query","rrname":"a8f92e1b7c3d4f0a.tunnel.example.net","rrtype":"TXT"}}` + "\n" +
		`{"timestamp":"2026-04-15T10:00:03.000000+0000","flow_id":1001,"event_type":"tls","src_ip":"10.0.0.5","src_port":50123,"dest_ip":"198.51.100.77","dest_port":443,"proto":"TCP","tls":{"sni":"c2.example.net","version":"TLS 1.2","subject":"CN=Major Cobalt Strike","issuerdn":"CN=Major Cobalt Strike","ja3":{"hash":"72a589da586844d7f0818ce684948eea"},"ja4":"t12d1516h2_8daaf6152771_b186095e22b6"}}` + "\n" +
		`{"timestamp":"2026-04-15T10:00:04.000000+0000","flow_id":1003,"event_type":"krb5","src_ip":"10.0.0.5","src_port":51200,"dest_ip":"10.0.0.10","dest_port":88,"proto":"TCP","krb5":{"msg_type":"TGS-REQ","cname":"alice","realm":"CORP.LOCAL","sname":"MSSQLSvc/db01.corp.local","encryption":"rc4-hmac","weak_encryption":true}}` + "\n" +
		`{"timestamp":"2026-04-15T10:00:05.000000+0000","flow_id":1004,"event_type":"flow","src_ip":"10.0.0.5","src_port":52000,"dest_ip":"203.0.113.9","dest_port":443,"proto":"TCP","app_proto":"tls","flow":{"pkts_toserver":9000,"pkts_toclient":120,"bytes_toserver":15728640,"bytes_toclient":12000,"state":"closed"}}` + "\n" +
		`{"timestamp":"2026-04-15T10:00:06.000000+0000","event_type":"stats","stats":{"uptime":120}}` + "\n"

	dir := t.TempDir()
	fp := filepath.Join(dir, "eve.json")
	if err := os.WriteFile(fp, []byte(eve), 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	if !p.DetectContent([]byte(eve[:200])) || !p.ConfirmContent([]byte(eve[:200])) {
		t.Fatal("expected DetectContent & ConfirmContent true for Suricata EVE")
	}

	res, err := p.Parse(fp)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(res.Events) != 5 {
		t.Fatalf("got %d events, want 5 (stats skipped)", len(res.Events))
	}

	if res.Events[0].EventType != model.EventNetworkAlert || res.Events[0].Extra["signature_id"] != "2024897" || res.Events[0].Extra["alert_severity"] != "high" {
		t.Fatalf("unexpected alert event: %+v", res.Events[0])
	}
	if res.Events[1].EventType != model.EventDNSQuery || res.Events[1].NetworkDest != "a8f92e1b7c3d4f0a.tunnel.example.net" {
		t.Fatalf("unexpected dns event: %+v", res.Events[1])
	}
	if res.Events[2].EventType != model.EventTLSHandshake || res.Events[2].Extra["cert_self_signed"] != "true" || res.Events[2].Extra["ja3"] != "72a589da586844d7f0818ce684948eea" {
		t.Fatalf("unexpected tls event: %+v", res.Events[2])
	}
	if res.Events[3].EventType != model.EventNetworkKerberos || res.Events[3].Extra["krb_weak_encryption"] != "true" {
		t.Fatalf("unexpected krb5 event: %+v", res.Events[3])
	}
	if res.Events[4].EventType != model.EventNetworkConnection || res.Events[4].Extra["bytes_to_server"] != "15728640" {
		t.Fatalf("unexpected flow event: %+v", res.Events[4])
	}
}
