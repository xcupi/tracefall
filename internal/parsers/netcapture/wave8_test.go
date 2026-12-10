package netcapture

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWave8_PJL_SIP_HTTPBasicAuth_FTPResponses(t *testing.T) {
	type step = struct {
		fromClient bool
		dt         time.Duration
		payload    []byte
	}
	const (
		httpSecret   = "SecretHTTPBasicPass!99"
		ftpFailPass  = "BadFTPPass01!"
		ftpOKPass    = "GoodFTPPass02!"
		sipDigestRes = "99887766554433221100aabbccddeeff"
	)

	var all []frame

	// 1. JetDirect / PJL session (TCP/9100): INFO ID + model response + FSUPLOAD /etc/passwd + RDYMSG
	all = append(all, makeTestTCPFlow("10.10.1.15", "10.10.1.250", 51001, 9100, t0, []step{
		{true, 10 * time.Millisecond, []byte("\x1b%-12345X@PJL INFO ID\r\n")},
		{false, 20 * time.Millisecond, []byte("@PJL INFO ID\r\n\"HP LaserJet 4250\"\r\n\x0c")},
		{true, 30 * time.Millisecond, []byte("@PJL FSUPLOAD NAME=\"/etc/passwd\" OFFSET=0 SIZE=4096\r\n")},
		{true, 40 * time.Millisecond, []byte("@PJL RDYMSG DISPLAY=\"HACKED\"\r\n")},
	})...)

	// 2. SIP / VoIP UDP signaling: OPTIONS + REGISTER w/ Digest + 200 OK w/ SDP
	sipBase := t0.Add(time.Second)
	all = append(all,
		frame{sipBase, ipv4("198.51.100.70", "10.10.2.10", 17, udp(5062, 5060, []byte(
			"OPTIONS sip:100@10.10.2.10 SIP/2.0\r\n"+
				"From: <sip:scan@198.51.100.70>\r\n"+
				"To: <sip:100@10.10.2.10>\r\n"+
				"Call-ID: opt-1@scan\r\n"+
				"CSeq: 1 OPTIONS\r\n"+
				"User-Agent: friendly-scanner\r\n"+
				"Content-Length: 0\r\n\r\n")))},
		frame{sipBase.Add(10 * time.Millisecond), ipv4("10.10.2.50", "10.10.2.10", 17, udp(5060, 5060, []byte(
			"REGISTER sip:pbx.local SIP/2.0\r\n"+
				"From: <sip:alice@pbx.local>\r\n"+
				"To: <sip:alice@pbx.local>\r\n"+
				"Call-ID: reg-2@alice\r\n"+
				"CSeq: 2 REGISTER\r\n"+
				"User-Agent: Zoiper/5\r\n"+
				"Authorization: Digest username=\"alice\", realm=\"pbx.local\", nonce=\"n1\", uri=\"sip:pbx.local\", response=\""+sipDigestRes+"\"\r\n"+
				"Content-Length: 0\r\n\r\n")))},
		frame{sipBase.Add(20 * time.Millisecond), ipv4("10.10.2.10", "10.10.2.50", 17, udp(5060, 5060, []byte(
			"SIP/2.0 200 OK\r\n"+
				"From: <sip:alice@pbx.local>\r\n"+
				"To: <sip:bob@pbx.local>\r\n"+
				"Call-ID: call-3@alice\r\n"+
				"CSeq: 10 INVITE\r\n"+
				"Content-Type: application/sdp\r\n"+
				"Content-Length: 52\r\n\r\n"+
				"v=0\r\nc=IN IP4 10.10.2.99\r\nm=audio 49170 RTP/AVP 0\r\n")))},
	)

	// 3. HTTP Basic Auth request (username decoded, password NEVER stored)
	basicB64 := base64.StdEncoding.EncodeToString([]byte("netadmin:" + httpSecret))
	httpReq := []byte(fmt.Sprintf("GET /panel HTTP/1.1\r\nHost: switch.corp.local\r\nAuthorization: Basic %s\r\nUser-Agent: curl/8.4\r\n\r\n", basicB64))
	httpResp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	all = append(all, makeTestTCPFlow("10.10.3.5", "10.10.3.1", 52000, 80, t0.Add(2*time.Second), []step{
		{true, 10 * time.Millisecond, httpReq},
		{false, 20 * time.Millisecond, httpResp},
	})...)

	// 4. FTP session with 530 failure + 230 success + 226 transfer
	all = append(all, makeTestTCPFlow("10.10.4.5", "10.10.4.20", 53000, 21, t0.Add(3*time.Second), []step{
		{false, 5 * time.Millisecond, []byte("220 FTP Ready\r\n")},
		{true, 10 * time.Millisecond, []byte("USER svc_ftp\r\n")},
		{false, 15 * time.Millisecond, []byte("331 Password required\r\n")},
		{true, 20 * time.Millisecond, []byte("PASS " + ftpFailPass + "\r\n")},
		{false, 25 * time.Millisecond, []byte("530 Login incorrect.\r\n")},
		{true, 30 * time.Millisecond, []byte("USER svc_ftp\r\n")},
		{false, 35 * time.Millisecond, []byte("331 Password required\r\n")},
		{true, 40 * time.Millisecond, []byte("PASS " + ftpOKPass + "\r\n")},
		{false, 45 * time.Millisecond, []byte("230 Login successful.\r\n")},
		{true, 50 * time.Millisecond, []byte("RETR backup.zip\r\n")},
		{false, 55 * time.Millisecond, []byte("226 Transfer complete.\r\n")},
	})...)

	pcapPath := filepath.Join(t.TempDir(), "wave8.pcap")
	if err := os.WriteFile(pcapPath, capture(all), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := New().Parse(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	ev := res.Events

	// Assert unique SourceReference and ZERO credential leakage across every event & raw record.
	seenRef := map[string]bool{}
	for i, e := range ev {
		if seenRef[e.SourceReference] {
			t.Errorf("duplicate SourceReference %q", e.SourceReference)
		}
		seenRef[e.SourceReference] = true
		evDump := fmt.Sprintf("%+v %s", e, res.Raw[i].Raw)
		for _, secret := range []string{httpSecret, basicB64, ftpFailPass, ftpOKPass, sipDigestRes} {
			if strings.Contains(evDump, secret) {
				t.Fatalf("event %d (%s) leaked secret %q: %s", i, e.SourceReference, secret, evDump)
			}
		}
	}

	// ---- Verify PJL events
	pjlEvs := ofType(ev, model.EventNetworkPJL)
	if len(pjlEvs) != 4 {
		t.Fatalf("got %d EventNetworkPJL events, want 4: %+v", len(pjlEvs), pjlEvs)
	}
	var checkedInfoResp, checkedUpload, checkedRdy bool
	for _, pe := range pjlEvs {
		if pe.ArtifactType != model.ArtifactNetworkCapture || pe.Extra["protocol"] != "pjl" || pe.NetworkDestPort != 9100 {
			t.Errorf("PJL event envelope mismatch: %+v", pe)
		}
		switch {
		case pe.Extra["pjl_command"] == "INFO ID" && pe.Extra["pjl_direction"] == "response":
			if pe.Extra["pjl_detail"] != "HP LaserJet 4250" || pe.FilePath != "wave8.pcap" {
				t.Errorf("PJL INFO ID response mismatch: file=%q extra=%+v", pe.FilePath, pe.Extra)
			}
			checkedInfoResp = true
		case pe.Extra["pjl_command"] == "FSUPLOAD":
			if pe.FilePath != "/etc/passwd" || pe.Extra["pjl_path"] != "/etc/passwd" || pe.Extra["pjl_size"] != "4096" || pe.Extra["pjl_direction"] != "request" {
				t.Errorf("PJL FSUPLOAD mismatch: file=%q extra=%+v", pe.FilePath, pe.Extra)
			}
			checkedUpload = true
		case pe.Extra["pjl_command"] == "RDYMSG":
			if pe.Extra["pjl_detail"] != "HACKED" || pe.FilePath != "wave8.pcap" {
				t.Errorf("PJL RDYMSG mismatch: file=%q extra=%+v", pe.FilePath, pe.Extra)
			}
			checkedRdy = true
		}
	}
	if !checkedInfoResp || !checkedUpload || !checkedRdy {
		t.Fatalf("missing expected PJL events (infoResp=%v upload=%v rdy=%v)", checkedInfoResp, checkedUpload, checkedRdy)
	}

	// ---- Verify SIP events
	sipEvs := ofType(ev, model.EventNetworkSIP)
	if len(sipEvs) != 3 {
		t.Fatalf("got %d EventNetworkSIP events, want 3: %+v", len(sipEvs), sipEvs)
	}
	if s0 := sipEvs[0]; s0.Extra["protocol"] != "sip" || s0.Extra["sip_method"] != "OPTIONS" ||
		s0.Extra["sip_request_uri"] != "sip:100@10.10.2.10" || s0.Extra["sip_user_agent"] != "friendly-scanner" ||
		s0.Extra["sip_call_id"] != "opt-1@scan" || s0.NetworkDestPort != 5060 {
		t.Errorf("SIP OPTIONS event mismatch: %+v", s0)
	}
	if s1 := sipEvs[1]; s1.User != "alice" || s1.Extra["sip_method"] != "REGISTER" ||
		s1.Extra["sip_auth_user"] != "alice" || s1.Extra["sip_from"] != "<sip:alice@pbx.local>" ||
		s1.Extra["sip_to"] != "<sip:alice@pbx.local>" {
		t.Errorf("SIP REGISTER event mismatch: %+v", s1)
	}
	if s2 := sipEvs[2]; s2.Extra["sip_status"] != "200" || s2.Extra["sdp_media_ip"] != "10.10.2.99" ||
		s2.Extra["sdp_media_port"] != "49170" || s2.NetworkSource != "10.10.2.50" || s2.NetworkDest != "10.10.2.10" {
		t.Errorf("SIP 200 OK SDP event mismatch: %+v", s2)
	}

	// ---- Verify HTTP Basic Auth event
	webEvs := ofType(ev, model.EventWebRequest)
	if len(webEvs) != 1 {
		t.Fatalf("got %d web_request events, want 1", len(webEvs))
	}
	if w := webEvs[0]; w.User != "netadmin" || w.Extra["http_basic_auth_present"] != "true" || w.Extra["http_basic_auth_user"] != "netadmin" {
		t.Errorf("HTTP Basic Auth event mismatch: user=%q extra=%+v", w.User, w.Extra)
	}

	// ---- Verify FTP response code & auth status events
	var foundFTPAuthFail, foundFTPAuthOK, foundFTPRetr bool
	for _, e := range ev {
		if e.Extra["application"] != "ftp" {
			continue
		}
		switch e.Extra["ftp_command"] {
		case "AUTH_FAIL":
			if e.User != "svc_ftp" || e.Extra["ftp_response_code"] != "530" || e.Extra["ftp_auth_status"] != "failure" {
				t.Errorf("FTP AUTH_FAIL mismatch: user=%q extra=%+v", e.User, e.Extra)
			}
			foundFTPAuthFail = true
		case "AUTH_OK":
			if e.User != "svc_ftp" || e.Extra["ftp_response_code"] != "230" || e.Extra["ftp_auth_status"] != "success" {
				t.Errorf("FTP AUTH_OK mismatch: user=%q extra=%+v", e.User, e.Extra)
			}
			foundFTPAuthOK = true
		case "RETR":
			if e.EventType != model.EventNetworkFileTransfer || e.Extra["ftp_response_code"] != "226" || e.Extra["filename"] != "backup.zip" {
				t.Errorf("FTP RETR mismatch: type=%q extra=%+v", e.EventType, e.Extra)
			}
			foundFTPRetr = true
		}
	}
	if !foundFTPAuthFail || !foundFTPAuthOK || !foundFTPRetr {
		t.Fatalf("missing FTP events (fail=%v ok=%v retr=%v)", foundFTPAuthFail, foundFTPAuthOK, foundFTPRetr)
	}
}
