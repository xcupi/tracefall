package zeek

import (
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	if !p.Detect("zeek/conn.log") || !p.Detect("dns.2026-04-15.log") {
		t.Fatal("expected Detect true for Zeek logs")
	}
	if p.Detect("Windows/System32/winevt/Logs/Security.evtx") {
		t.Fatal("expected Detect false for Security.evtx")
	}
	// Must not claim Suricata EVE JSON
	suriLine := `{"timestamp":"2026-04-15T10:00:00Z","flow_id":12345,"event_type":"alert","src_ip":"10.0.0.1","dest_ip":"198.51.100.1"}`
	if p.DetectContent([]byte(suriLine)) {
		t.Fatal("Zeek parser must not match Suricata EVE JSON")
	}
}

func TestParseZeekTSVLogs(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// 1. conn.log TSV
	connTSV := "#separator \\x09\n" +
		"#set_separator\t,\n" +
		"#empty_field\t(empty)\n" +
		"#unset_field\t-\n" +
		"#path\tconn\n" +
		"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\thistory\n" +
		"1776247200.500000\tC12345\t10.0.0.5\t51000\t198.51.100.20\t443\ttcp\tssl\t12.5\t20971520\t4096\tSF\tShADadFf\n"
	fp := filepath.Join(dir, "conn.log")
	if err := os.WriteFile(fp, []byte(connTSV), 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.DetectContent([]byte(connTSV)) {
		t.Fatal("expected DetectContent true for Zeek TSV")
	}
	res, err := p.ParseWithContext(fp, parsers.ParseContext{EvidencePath: "zeek/conn.log"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventNetworkConnection || ev.NetworkSource != "10.0.0.5" || ev.NetworkDest != "198.51.100.20" || ev.NetworkDestPort != 443 {
		t.Fatalf("unexpected conn event: %+v", ev)
	}
	if ev.Extra["zeek_uid"] != "C12345" || ev.Extra["bytes_to_server"] != "20971520" || ev.Extra["conn_state"] != "SF" {
		t.Fatalf("unexpected conn extra: %+v", ev.Extra)
	}

	// 2. kerberos.log TSV
	krbTSV := "#separator \\x09\n" +
		"#path\tkerberos\n" +
		"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\trequest_type\tclient\tservice\tsuccess\tcipher\n" +
		"1776247210.000000\tCKRB1\t10.0.0.5\t51001\t10.0.0.10\t88\tTGS\talice/CORP.LOCAL\tMSSQLSvc/db01.corp.local\tT\tarcfour-hmac-md5\n"
	fpKrb := filepath.Join(dir, "kerberos.log")
	if err := os.WriteFile(fpKrb, []byte(krbTSV), 0o600); err != nil {
		t.Fatal(err)
	}
	resKrb, err := p.Parse(fpKrb)
	if err != nil {
		t.Fatal(err)
	}
	if len(resKrb.Events) != 1 || resKrb.Events[0].EventType != model.EventNetworkKerberos || resKrb.Events[0].Extra["krb_cipher"] != "arcfour-hmac-md5" {
		t.Fatalf("unexpected kerberos event: %+v", resKrb.Events)
	}

	// 3. ftp.log TSV — verify PASS argument is redacted!
	ftpTSV := "#separator \\x09\n" +
		"#path\tftp\n" +
		"#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tuser\tcommand\targ\treply_code\n" +
		"1776247220.000000\tCFTP1\t10.0.0.5\t51002\t198.51.100.30\t21\tftpuser\tPASS\tSuperSecret123\t230\n" +
		"1776247221.000000\tCFTP1\t10.0.0.5\t51002\t198.51.100.30\t21\tftpuser\tSTOR\texfil.7z\t226\n"
	fpFtp := filepath.Join(dir, "ftp.log")
	if err := os.WriteFile(fpFtp, []byte(ftpTSV), 0o600); err != nil {
		t.Fatal(err)
	}
	resFtp, err := p.Parse(fpFtp)
	if err != nil {
		t.Fatal(err)
	}
	if len(resFtp.Events) != 2 {
		t.Fatalf("got %d ftp events, want 2", len(resFtp.Events))
	}
	if resFtp.Events[0].Extra["ftp_arg"] != "" {
		t.Fatalf("expected FTP PASS argument redacted, got %q", resFtp.Events[0].Extra["ftp_arg"])
	}
	if resFtp.Events[1].EventType != model.EventNetworkFileTransfer || resFtp.Events[1].FilePath != "exfil.7z" {
		t.Fatalf("unexpected FTP STOR event: %+v", resFtp.Events[1])
	}
}

func TestParseZeekJSONLogs(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// JSON ssl.log + notice.log
	sslJSON := `{"ts":1776247300.25,"uid":"CSSL1","id.orig_h":"10.0.0.5","id.orig_p":52000,"id.resp_h":"203.0.113.50","id.resp_p":443,"version":"TLSv12","cipher":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","server_name":"c2.bad.example","subject":"CN=Major Cobalt Strike","issuer":"CN=Major Cobalt Strike","validation_status":"self signed certificate","ja3":"72a589da586844d7f0818ce684948eea"}` + "\n"
	fpSSL := filepath.Join(dir, "ssl.log")
	if err := os.WriteFile(fpSSL, []byte(sslJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.DetectContent([]byte(sslJSON)) {
		t.Fatal("expected DetectContent true for Zeek JSON ssl.log")
	}
	res, err := p.Parse(fpSSL)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 || res.Events[0].EventType != model.EventTLSHandshake || res.Events[0].Extra["cert_self_signed"] != "true" || res.Events[0].Extra["ja3"] != "72a589da586844d7f0818ce684948eea" {
		t.Fatalf("unexpected ssl JSON event: %+v", res.Events)
	}

	noticeJSON := `{"ts":1776247310.0,"uid":"CNOT1","id.orig_h":"10.0.0.5","id.resp_h":"203.0.113.50","id.resp_p":443,"note":"Intel::Notice","msg":"Matched C2 indicator","sub":"203.0.113.50"}` + "\n"
	fpNotice := filepath.Join(dir, "notice.log")
	if err := os.WriteFile(fpNotice, []byte(noticeJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	resN, err := p.Parse(fpNotice)
	if err != nil {
		t.Fatal(err)
	}
	if len(resN.Events) != 1 || resN.Events[0].EventType != model.EventNetworkAlert || resN.Events[0].Extra["alert_severity"] != "high" {
		t.Fatalf("unexpected notice JSON event: %+v", resN.Events)
	}
}
