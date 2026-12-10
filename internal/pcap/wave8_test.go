package pcap

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestWave8_PJLDissectorCommandsSegmentedAndResponse(t *testing.T) {
	// 1. Standard JetDirect TCP/9100 session with INFO ID + server model response,
	//    FSDIRLIST, FSUPLOAD, FSDOWNLOAD, FSDELETE, FSQUERY, FSMKDIR, RDYMSG, SET PASSWORD.
	k := newConn("10.0.1.50", "10.0.1.200", 54100, 9100)
	k.data(true, []byte("\x1b%-12345X@PJL INFO ID\r\n"))
	k.data(false, []byte("@PJL INFO ID\r\n\"HP LaserJet Pro MFP M428fdw\"\r\n\x0c"))
	k.data(true, []byte("@PJL FSDIRLIST NAME=\"0:\\\" ENTRY=1 COUNT=99\r\n"))
	k.data(true, []byte("@PJL FSUPLOAD NAME=\"/etc/passwd\" OFFSET=0 SIZE=4096\r\n"))
	k.data(true, []byte("@PJL FSDOWNLOAD FORMAT:BINARY SIZE=512 NAME=\"0:\\saveDevice\\payload.ps\"\r\n%!PS-Adobe-3.0\r\n"))
	k.data(true, []byte("\x1b%-12345X@PJL FSDELETE NAME=\"0:\\saveDevice\\job.pcl\"\r\n"))
	k.data(true, []byte("@PJL FSQUERY NAME=\"0:\\\"\r\n"))
	k.data(true, []byte("@PJL FSMKDIR NAME=\"0:\\tmp\"\r\n"))
	k.data(true, []byte("@PJL RDYMSG DISPLAY=\"INSERT COIN\"\r\n"))
	k.data(true, []byte("@PJL SET PASSWORD=SuperSecretPin999\r\n"))

	// 2. Segmented TCP stream on non-9100 port detected via UEL/@PJL signature.
	k2 := newConn("10.0.1.51", "10.0.1.201", 54101, 9105)
	k2.at = t0.Add(time.Second)
	k2.data(true, []byte("\x1b%-12345X@PJL FSUPL"))
	k2.data(true, []byte("OAD NAME=\"/etc/shadow\" OFF"))
	k2.data(true, []byte("SET=16 SIZE=2048\r\n"))
	k2.data(false, []byte("@PJL INFO ID\r\n"))
	k2.data(false, []byte("\"Xerox WorkCentre 6515\"\r\n\x0c"))

	all := append([]frame(nil), k.frames...)
	all = append(all, k2.frames...)
	an := analyze(t, all)

	if len(an.PJL) != 12 {
		t.Fatalf("got %d PJL records, want 12: %+v", len(an.PJL), an.PJL)
	}

	// Verify conversation application classification on both ports.
	apps := map[uint16]string{}
	for _, c := range an.Conversations {
		apps[c.ServerPort] = c.Application
	}
	if apps[9100] != "pjl" || apps[9105] != "pjl" {
		t.Errorf("expected Application=pjl on ports 9100 and 9105, got %+v", apps)
	}

	// Helper to find by command + direction + path/detail.
	find := func(cmd, dir string) *PJLRecord {
		for i := range an.PJL {
			if an.PJL[i].Command == cmd && an.PJL[i].Direction == dir {
				return &an.PJL[i]
			}
		}
		return nil
	}

	if r := find("INFO ID", "request"); r == nil || r.ServerPort != 9100 {
		t.Errorf("missing INFO ID request: %+v", r)
	}
	if r := find("INFO ID", "response"); r == nil || r.Detail != "HP LaserJet Pro MFP M428fdw" {
		t.Errorf("unexpected INFO ID response: %+v", r)
	}
	if r := find("FSDIRLIST", "request"); r == nil || r.Path != `0:\` {
		t.Errorf("unexpected FSDIRLIST record: %+v", r)
	}
	if r := find("FSUPLOAD", "request"); r == nil || r.Path != "/etc/passwd" || r.Size != 4096 || r.Offset != 0 {
		t.Errorf("unexpected FSUPLOAD record: %+v", r)
	}
	if r := find("FSDOWNLOAD", "request"); r == nil || r.Path != `0:\saveDevice\payload.ps` || r.Size != 512 {
		t.Errorf("unexpected FSDOWNLOAD record: %+v", r)
	}
	if r := find("FSDELETE", "request"); r == nil || r.Path != `0:\saveDevice\job.pcl` {
		t.Errorf("unexpected FSDELETE record: %+v", r)
	}
	if r := find("FSQUERY", "request"); r == nil || r.Path != `0:\` {
		t.Errorf("unexpected FSQUERY record: %+v", r)
	}
	if r := find("FSMKDIR", "request"); r == nil || r.Path != `0:\tmp` {
		t.Errorf("unexpected FSMKDIR record: %+v", r)
	}
	if r := find("RDYMSG", "request"); r == nil || r.Detail != "INSERT COIN" {
		t.Errorf("unexpected RDYMSG record: %+v", r)
	}
	if r := find("SET", "request"); r == nil || strings.Contains(r.Detail, "SuperSecretPin999") || !strings.Contains(r.Detail, "[REDACTED]") {
		t.Errorf("SET PASSWORD must be redacted, got %+v", r)
	}

	// Verify segmented stream records on port 9105.
	var foundSegUpload, foundSegModel bool
	for _, r := range an.PJL {
		if r.ServerPort == 9105 && r.Command == "FSUPLOAD" && r.Path == "/etc/shadow" && r.Offset == 16 && r.Size == 2048 && r.Direction == "request" {
			foundSegUpload = true
		}
		if r.ServerPort == 9105 && r.Command == "INFO ID" && r.Detail == "Xerox WorkCentre 6515" && r.Direction == "response" {
			foundSegModel = true
		}
	}
	if !foundSegUpload {
		t.Errorf("missing segmented FSUPLOAD /etc/shadow record on port 9105: %+v", an.PJL)
	}
	if !foundSegModel {
		t.Errorf("missing segmented INFO ID response on port 9105: %+v", an.PJL)
	}

	// Verify no false-positive reverse shell detection on PJL stream.
	if len(an.ReverseShells) != 0 {
		t.Errorf("PJL stream must not trigger ReverseShells, got %+v", an.ReverseShells)
	}
}

func TestWave8_PJLLimitEnforced(t *testing.T) {
	k := newConn("10.0.1.50", "10.0.1.200", 54110, 9100)
	k.data(true, []byte("@PJL INFO ID\r\n@PJL INFO STATUS\r\n@PJL FSDIRLIST NAME=\"0:\\\"\r\n"))

	lim := DefaultLimits()
	lim.MaxPJL = 2
	rd, err := NewReader(bytes.NewReader(writePcap(k.frames, false, binary.LittleEndian)))
	if err != nil {
		t.Fatal(err)
	}
	an := Analyze(rd, lim)
	if len(an.PJL) != 2 {
		t.Fatalf("got %d PJL records, want 2", len(an.PJL))
	}
	if !strings.Contains(strings.Join(an.Notes, ";"), "PJL record limit reached") {
		t.Errorf("expected PJL limit note, got %v", an.Notes)
	}
}

func TestWave8_SIPDissectorUDPAndTCPAndSDPAndDigestSafety(t *testing.T) {
	const (
		digestHash  = "deadbeef1234567890cafebabe001122"
		digestNonce = "nonce9876543210secret"
	)

	at := t0
	var frames []frame
	addUDP := func(src, dst string, sp, dp uint16, payload string) {
		frames = append(frames, frame{
			t:    at,
			data: ether(ipv4Packet(src, dst, ProtoUDP, udpDgram(sp, dp, []byte(payload)))),
		})
		at = at.Add(15 * time.Millisecond)
	}

	// 1. SIP OPTIONS probe (friendly-scanner)
	addUDP("198.51.100.40", "10.0.2.10", 5062, 5060,
		"OPTIONS sip:100@10.0.2.10 SIP/2.0\r\n"+
			"Via: SIP/2.0/UDP 198.51.100.40:5062;branch=z9hG4bK-1\r\n"+
			"From: \"scanner\" <sip:100@198.51.100.40>;tag=111\r\n"+
			"To: <sip:100@10.0.2.10>\r\n"+
			"Call-ID: opt-call-1@198.51.100.40\r\n"+
			"CSeq: 1 OPTIONS\r\n"+
			"User-Agent: friendly-scanner\r\n"+
			"Content-Length: 0\r\n\r\n")

	// 2. SIP REGISTER (unauthenticated) -> 401 Unauthorized -> authenticated REGISTER with Digest username="alice"
	addUDP("10.0.2.50", "10.0.2.10", 5060, 5060,
		"REGISTER sip:pbx.corp.local SIP/2.0\r\n"+
			"From: <sip:alice@pbx.corp.local>;tag=a1\r\n"+
			"To: <sip:alice@pbx.corp.local>\r\n"+
			"Call-ID: reg-call-2@10.0.2.50\r\n"+
			"CSeq: 1 REGISTER\r\n"+
			"User-Agent: Linphone/5.0\r\n"+
			"Content-Length: 0\r\n\r\n")

	addUDP("10.0.2.10", "10.0.2.50", 5060, 5060,
		"SIP/2.0 401 Unauthorized\r\n"+
			"From: <sip:alice@pbx.corp.local>;tag=a1\r\n"+
			"To: <sip:alice@pbx.corp.local>;tag=srv1\r\n"+
			"Call-ID: reg-call-2@10.0.2.50\r\n"+
			"CSeq: 1 REGISTER\r\n"+
			"WWW-Authenticate: Digest realm=\"pbx.corp.local\", nonce=\""+digestNonce+"\"\r\n"+
			"Server: Asterisk PBX 18.0\r\n"+
			"Content-Length: 0\r\n\r\n")

	addUDP("10.0.2.50", "10.0.2.10", 5060, 5060,
		"REGISTER sip:pbx.corp.local SIP/2.0\r\n"+
			"From: <sip:alice@pbx.corp.local>;tag=a1\r\n"+
			"To: <sip:alice@pbx.corp.local>\r\n"+
			"Call-ID: reg-call-2@10.0.2.50\r\n"+
			"CSeq: 2 REGISTER\r\n"+
			"User-Agent: Linphone/5.0\r\n"+
			"Authorization: Digest realm=\"pbx.corp.local\", username=\"alice\", nonce=\""+digestNonce+"\", uri=\"sip:pbx.corp.local\", response=\""+digestHash+"\", algorithm=MD5\r\n"+
			"Content-Length: 0\r\n\r\n")

	// 3. SIP INVITE + 200 OK with SDP media IP & audio port (on non-standard UDP port 5070 to verify payload detection!)
	sdpOffer := "v=0\r\no=alice 100 100 IN IP4 10.0.2.50\r\ns=Call\r\nc=IN IP4 10.0.2.50\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n"
	addUDP("10.0.2.50", "10.0.2.10", 51000, 5070,
		fmt.Sprintf("INVITE sip:bob@pbx.corp.local SIP/2.0\r\n"+
			"From: <sip:alice@pbx.corp.local>;tag=inv1\r\n"+
			"To: <sip:bob@pbx.corp.local>\r\n"+
			"Call-ID: inv-call-3@10.0.2.50\r\n"+
			"CSeq: 101 INVITE\r\n"+
			"User-Agent: Linphone/5.0\r\n"+
			"Content-Type: application/sdp\r\n"+
			"Content-Length: %d\r\n\r\n%s", len(sdpOffer), sdpOffer))

	sdpAnswer := "v=0\r\no=bob 200 200 IN IP4 10.0.2.99\r\ns=Call\r\nc=IN IP4 10.0.2.99\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0\r\n"
	addUDP("10.0.2.10", "10.0.2.50", 5070, 51000,
		fmt.Sprintf("SIP/2.0 200 OK\r\n"+
			"From: <sip:alice@pbx.corp.local>;tag=inv1\r\n"+
			"To: <sip:bob@pbx.corp.local>;tag=bob1\r\n"+
			"Call-ID: inv-call-3@10.0.2.50\r\n"+
			"CSeq: 101 INVITE\r\n"+
			"Content-Type: application/sdp\r\n"+
			"Content-Length: %d\r\n\r\n%s", len(sdpAnswer), sdpAnswer))

	// 4. Segmented TCP SIP INVITE on TCP/5060.
	k := newConn("10.0.2.60", "10.0.2.10", 55200, 5060)
	k.at = at
	tcpSDP := "v=0\r\nc=IN IP4 10.0.2.60\r\nm=audio 50004 RTP/AVP 8\r\n"
	tcpMsg := fmt.Sprintf("INVITE sips:carol@pbx.corp.local SIP/2.0\r\n"+
		"From: <sip:dave@pbx.corp.local>\r\n"+
		"To: <sip:carol@pbx.corp.local>\r\n"+
		"Call-ID: tcp-call-4@10.0.2.60\r\n"+
		"CSeq: 1 INVITE\r\n"+
		"Proxy-Authorization: Digest username=\"dave\", response=\"%s\"\r\n"+
		"Content-Type: application/sdp\r\n"+
		"Content-Length: %d\r\n\r\n%s", digestHash, len(tcpSDP), tcpSDP)
	k.data(true, []byte(tcpMsg[:60]))
	k.data(true, []byte(tcpMsg[60:]))
	frames = append(frames, k.frames...)

	an := analyze(t, frames)

	if len(an.SIP) != 7 {
		t.Fatalf("got %d SIP records, want 7: %+v", len(an.SIP), an.SIP)
	}

	// Ensure digest hash / nonce NEVER appear in any SIPRecord field.
	for i, r := range an.SIP {
		dump := fmt.Sprintf("%+v", r)
		if strings.Contains(dump, digestHash) || strings.Contains(dump, digestNonce) {
			t.Fatalf("SIP record %d leaked digest secret: %s", i, dump)
		}
	}

	// Record 0: OPTIONS
	if r := an.SIP[0]; r.IsResponse || r.Method != "OPTIONS" || r.RequestURI != "sip:100@10.0.2.10" ||
		r.UserAgent != "friendly-scanner" || r.Proto != ProtoUDP || r.ServerPort != 5060 {
		t.Errorf("unexpected OPTIONS record: %+v", r)
	}
	// Record 2: 401 Unauthorized (verify same-port 5060<->5060 response orientation!)
	if r := an.SIP[2]; !r.IsResponse || r.StatusCode != 401 || r.Reason != "Unauthorized" ||
		r.Client.String() != "10.0.2.50" || r.Server.String() != "10.0.2.10" || r.CSeq != "1 REGISTER" {
		t.Errorf("unexpected 401 record: %+v", r)
	}
	// Record 3: authenticated REGISTER with AuthUser="alice"
	if r := an.SIP[3]; r.IsResponse || r.Method != "REGISTER" || r.AuthUser != "alice" || r.CSeq != "2 REGISTER" {
		t.Errorf("unexpected authenticated REGISTER record: %+v", r)
	}
	// Record 4: UDP INVITE on non-standard port 5070 with SDP offer
	if r := an.SIP[4]; r.IsResponse || r.Method != "INVITE" || r.SDPMediaIP != "10.0.2.50" || r.SDPMediaPort != 40000 || r.ServerPort != 5070 {
		t.Errorf("unexpected INVITE SDP record: %+v", r)
	}
	// Record 5: UDP 200 OK on non-standard port 5070 with SDP answer
	if r := an.SIP[5]; !r.IsResponse || r.StatusCode != 200 || r.Reason != "OK" ||
		r.SDPMediaIP != "10.0.2.99" || r.SDPMediaPort != 49170 || r.Client.String() != "10.0.2.50" || r.Server.String() != "10.0.2.10" {
		t.Errorf("unexpected 200 OK SDP record: %+v", r)
	}
	// Record 6: Segmented TCP SIP INVITE
	if r := an.SIP[6]; r.Proto != ProtoTCP || r.IsResponse || r.Method != "INVITE" || r.RequestURI != "sips:carol@pbx.corp.local" ||
		r.AuthUser != "dave" || r.SDPMediaIP != "10.0.2.60" || r.SDPMediaPort != 50004 {
		t.Errorf("unexpected TCP SIP record: %+v", r)
	}
}

func TestWave8_SIPLimitEnforced(t *testing.T) {
	msg := []byte("OPTIONS sip:100@10.0.2.10 SIP/2.0\r\nCall-ID: lim-1\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
	frames := []frame{
		{t0, ether(ipv4Packet("10.0.2.1", "10.0.2.10", ProtoUDP, udpDgram(5060, 5060, msg)))},
		{t0.Add(time.Millisecond), ether(ipv4Packet("10.0.2.1", "10.0.2.10", ProtoUDP, udpDgram(5060, 5060, msg)))},
		{t0.Add(2 * time.Millisecond), ether(ipv4Packet("10.0.2.1", "10.0.2.10", ProtoUDP, udpDgram(5060, 5060, msg)))},
	}
	lim := DefaultLimits()
	lim.MaxSIP = 2
	rd, err := NewReader(bytes.NewReader(writePcap(frames, false, binary.LittleEndian)))
	if err != nil {
		t.Fatal(err)
	}
	an := Analyze(rd, lim)
	if len(an.SIP) != 2 {
		t.Fatalf("got %d SIP records, want 2", len(an.SIP))
	}
	if !strings.Contains(strings.Join(an.Notes, ";"), "SIP record limit reached") {
		t.Errorf("expected SIP limit note, got %v", an.Notes)
	}
}

func TestWave8_HTTPBasicAuthDecodesUserNeverStoresPassword(t *testing.T) {
	const (
		user = "ops-admin"
		pass = "UltraSecretBasicPass!2026"
	)
	b64 := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))

	req1 := []byte(fmt.Sprintf(
		"GET /admin/config HTTP/1.1\r\nHost: router.corp.local\r\nAuthorization: Basic %s\r\nUser-Agent: curl/8.0\r\n\r\n",
		b64,
	))
	resp1 := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

	// Also test case-insensitive "basic" scheme on a request with no response (endFlow path).
	kNoResp := newConn("10.0.3.11", "10.0.3.1", 52111, 80)
	b64Lower := base64.StdEncoding.EncodeToString([]byte("jdoe:AnotherSecretPass42"))
	kNoResp.data(true, []byte(fmt.Sprintf(
		"GET /metrics HTTP/1.1\r\nHost: router.corp.local\r\nAuthorization: basic %s\r\n\r\n",
		b64Lower,
	)))

	all := tcpHTTPExchange("10.0.3.10", "10.0.3.1", 52110, 80, req1, resp1)
	all = append(all, kNoResp.frames...)
	an := analyze(t, all)

	if len(an.HTTP) != 2 {
		t.Fatalf("got %d HTTP transactions, want 2: %+v", len(an.HTTP), an.HTTP)
	}

	tx0 := an.HTTP[0]
	if !tx0.BasicAuthPresent || tx0.BasicAuthUser != user {
		t.Errorf("tx0 BasicAuth mismatch: present=%v user=%q", tx0.BasicAuthPresent, tx0.BasicAuthUser)
	}
	tx1 := an.HTTP[1]
	if !tx1.BasicAuthPresent || tx1.BasicAuthUser != "jdoe" {
		t.Errorf("tx1 BasicAuth mismatch: present=%v user=%q", tx1.BasicAuthPresent, tx1.BasicAuthUser)
	}

	// Strictly assert NO password or base64 credential token exists anywhere in HTTPTransaction.
	for i, tx := range an.HTTP {
		dump := fmt.Sprintf("%+v", tx)
		for _, secret := range []string{pass, "AnotherSecretPass42", b64, b64Lower} {
			if strings.Contains(dump, secret) {
				t.Fatalf("HTTPTransaction[%d] leaked Basic Auth secret %q: %s", i, secret, dump)
			}
		}
	}
}

func TestWave8_FTPServerResponseTrackingAndPasswordSafety(t *testing.T) {
	const (
		wrongPass = "WrongFTPPass111!"
		rightPass = "RightFTPPass999!"
	)
	k := newConn("10.0.4.10", "10.0.4.20", 53000, 21)
	k.data(false, []byte("220 ProFTPD Server ready.\r\n"))
	k.data(true, []byte("USER backup\r\n"))
	k.data(false, []byte("331 Password required for backup\r\n"))
	k.data(true, []byte("PASS "+wrongPass+"\r\n"))
	k.data(false, []byte("530 Login incorrect.\r\n"))
	k.data(true, []byte("USER backup\r\n"))
	k.data(false, []byte("331 Password required for backup\r\n"))
	k.data(true, []byte("PASS "+rightPass+"\r\n"))
	k.data(false, []byte("230 User backup logged in.\r\n"))
	k.data(true, []byte("RETR archive.tar.gz\r\n"))
	k.data(false, []byte("226 Transfer complete.\r\n"))
	k.data(true, []byte("RETR missing.bin\r\n"))
	k.data(false, []byte("550 Failed to open file.\r\n"))

	an := analyze(t, k.frames)

	// Strictly assert passwords NEVER appear in any FTPRecord.
	for i, r := range an.FTP {
		dump := fmt.Sprintf("%+v", r)
		if strings.Contains(dump, wrongPass) || strings.Contains(dump, rightPass) {
			t.Fatalf("FTPRecord[%d] leaked password: %s", i, dump)
		}
	}

	var foundFail, foundOK, foundRetrOK, foundRetrErr bool
	for _, r := range an.FTP {
		switch {
		case r.Command == "AUTH_FAIL":
			if r.ResponseCode != 530 || r.User != "backup" || r.Arg != "Login incorrect." || r.ResponseMsg != "Login incorrect." {
				t.Errorf("unexpected AUTH_FAIL record: %+v", r)
			}
			foundFail = true
		case r.Command == "AUTH_OK":
			if r.ResponseCode != 230 || r.User != "backup" || r.Arg != "User backup logged in." || r.ResponseMsg != "User backup logged in." {
				t.Errorf("unexpected AUTH_OK record: %+v", r)
			}
			foundOK = true
		case r.Command == "RETR" && r.Arg == "archive.tar.gz":
			if r.ResponseCode != 226 || r.ResponseMsg != "Transfer complete." {
				t.Errorf("expected RETR archive.tar.gz to carry 226, got %+v", r)
			}
			foundRetrOK = true
		case r.Command == "RETR" && r.Arg == "missing.bin":
			if r.ResponseCode != 550 || r.ResponseMsg != "Failed to open file." {
				t.Errorf("expected RETR missing.bin to carry 550, got %+v", r)
			}
			foundRetrErr = true
		case r.Command == "PASS":
			if r.Arg != "" {
				t.Errorf("PASS Arg must be empty, got %+v", r)
			}
		}
	}
	if !foundFail || !foundOK || !foundRetrOK || !foundRetrErr {
		t.Fatalf("missing expected FTP records (fail=%v ok=%v retrOK=%v retrErr=%v): %+v",
			foundFail, foundOK, foundRetrOK, foundRetrErr, an.FTP)
	}
}
