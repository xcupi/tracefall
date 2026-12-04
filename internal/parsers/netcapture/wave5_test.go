package netcapture

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
)

func testWave5UTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:], v)
	}
	return out
}

func testWave5NetBIOS(smb []byte) []byte {
	return append([]byte{0x00, byte(len(smb) >> 16), byte(len(smb) >> 8), byte(len(smb))}, smb...)
}

func testWave5SMB2Header(cmd uint16, flags, status uint32, msgID uint64) []byte {
	h := make([]byte, 64)
	copy(h[0:4], []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(h[4:6], 64)
	binary.LittleEndian.PutUint32(h[8:12], status)
	binary.LittleEndian.PutUint16(h[12:14], cmd)
	binary.LittleEndian.PutUint32(h[16:20], flags)
	binary.LittleEndian.PutUint64(h[24:32], msgID)
	return h
}

func testWave5NTLMSSPType2(target string) []byte {
	tb := testWave5UTF16LE(target)
	b := make([]byte, 32+len(tb))
	copy(b[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], 2)
	binary.LittleEndian.PutUint16(b[12:14], uint16(len(tb)))
	binary.LittleEndian.PutUint16(b[14:16], uint16(len(tb)))
	binary.LittleEndian.PutUint32(b[16:20], 32)
	binary.LittleEndian.PutUint32(b[20:24], 0x00000001)
	copy(b[32:], tb)
	return b
}

func testWave5NTLMSSPType3(domain, user, workstation string) []byte {
	domB := testWave5UTF16LE(domain)
	usrB := testWave5UTF16LE(user)
	wksB := testWave5UTF16LE(workstation)
	offDom := uint32(64)
	offUsr := offDom + uint32(len(domB))
	offWks := offUsr + uint32(len(usrB))
	b := make([]byte, int(offWks)+len(wksB))
	copy(b[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], 3)
	putSec := func(pos, ln int, off uint32) {
		binary.LittleEndian.PutUint16(b[pos:pos+2], uint16(ln))
		binary.LittleEndian.PutUint16(b[pos+2:pos+4], uint16(ln))
		binary.LittleEndian.PutUint32(b[pos+4:pos+8], off)
	}
	putSec(28, len(domB), offDom)
	putSec(36, len(usrB), offUsr)
	putSec(44, len(wksB), offWks)
	binary.LittleEndian.PutUint32(b[60:64], 0x00000001)
	copy(b[offDom:], domB)
	copy(b[offUsr:], usrB)
	copy(b[offWks:], wksB)
	return b
}

func testWave5SPNEGOWrap(inner []byte) []byte {
	octet := append([]byte{0x04, 0x82, byte(len(inner) >> 8), byte(len(inner))}, inner...)
	ctx2 := append([]byte{0xa2, 0x82, byte(len(octet) >> 8), byte(len(octet))}, octet...)
	seq := append([]byte{0x30, 0x82, byte(len(ctx2) >> 8), byte(len(ctx2))}, ctx2...)
	return append([]byte{0xa1, 0x82, byte(len(seq) >> 8), byte(len(seq))}, seq...)
}

func testWave5SMB2SessionSetupReq(msgID uint64, domain, user, workstation string) []byte {
	h := testWave5SMB2Header(0x0001, 0, 0, msgID)
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:2], 25)
	return testWave5NetBIOS(append(append(h, body...), testWave5NTLMSSPType3(domain, user, workstation)...))
}

func testWave5SMB2SessionSetupResp(msgID uint64, status uint32, payload []byte) []byte {
	h := testWave5SMB2Header(0x0001, 0x00000001, status, msgID)
	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:2], 9)
	return testWave5NetBIOS(append(append(h, body...), payload...))
}

func TestWave5_EndToEndNetcaptureEvents(t *testing.T) {
	type step = struct {
		fromClient bool
		dt         time.Duration
		payload    []byte
	}
	var all []frame

	// 1. SMB2 SESSION_SETUP with STATUS_MORE_PROCESSING_REQUIRED (ignored),
	//    STATUS_LOGON_FAILURE (0xC000006D), STATUS_ACCESS_DENIED (0xC0000022),
	//    and STATUS_SUCCESS (0x00000000).
	all = append(all, makeTestTCPFlow("10.0.0.15", "10.0.0.200", 52100, 445, t0, []step{
		{false, 10 * time.Millisecond, testWave5SMB2SessionSetupResp(1, 0xC0000016, testWave5NTLMSSPType2("FILESRV02"))},
		{true, 20 * time.Millisecond, testWave5SMB2SessionSetupReq(2, "CORP", "jdoe", "WKSTN-04")},
		{false, 30 * time.Millisecond, testWave5SMB2SessionSetupResp(2, 0xC000006D, nil)},
		{false, 40 * time.Millisecond, testWave5SMB2SessionSetupResp(3, 0xC0000016, testWave5NTLMSSPType2("FILESRV02"))},
		{true, 50 * time.Millisecond, testWave5SMB2SessionSetupReq(4, "CORP", "opsuser", "WKSTN-04")},
		{false, 60 * time.Millisecond, testWave5SMB2SessionSetupResp(4, 0xC0000022, nil)},
		{false, 70 * time.Millisecond, testWave5SMB2SessionSetupResp(5, 0xC0000016, testWave5NTLMSSPType2("FILESRV02"))},
		{true, 80 * time.Millisecond, testWave5SMB2SessionSetupReq(6, "CORP", "svcadmin", "WKSTN-04")},
		{false, 90 * time.Millisecond, testWave5SMB2SessionSetupResp(6, 0x00000000, nil)},
	})...)

	// 2. HTTP POST /wsman on TCP/5985 with Authorization: Negotiate <SPNEGO+NTLMSSP Type 3>
	//    and User-Agent: Ruby WinRM Client.
	spnegoB64 := base64.StdEncoding.EncodeToString(testWave5SPNEGOWrap(testWave5NTLMSSPType3("CORP", "winrmsvc", "MGMT-01")))
	winrmReq := fmt.Sprintf(
		"POST /wsman HTTP/1.1\r\nHost: 10.0.0.50:5985\r\nUser-Agent: Ruby WinRM Client\r\nAuthorization: Negotiate %s\r\nContent-Length: 0\r\n\r\n",
		spnegoB64,
	)
	all = append(all, makeTestTCPFlow("10.0.0.15", "10.0.0.50", 53001, 5985, t0.Add(time.Second), []step{
		{true, 10 * time.Millisecond, []byte(winrmReq)},
		{false, 20 * time.Millisecond, []byte("HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 2\r\n\r\nok")},
	})...)

	// 3. HTTP executable transfer verifying http_host on EventNetworkFileTransfer.
	peBody := body(2048)
	dlReq := "GET /releases/updater.exe HTTP/1.1\r\nHost: dl.update.example.com\r\nUser-Agent: Updater/1.0\r\n\r\n"
	dlResp := append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(peBody))), peBody...)
	all = append(all, makeTestTCPFlow("10.0.0.15", "198.51.100.80", 54001, 80, t0.Add(2*time.Second), []step{
		{true, 10 * time.Millisecond, []byte(dlReq)},
		{false, 20 * time.Millisecond, dlResp},
	})...)

	ev := parse(t, all)

	// Verify unique SourceReference across all events.
	seenRef := map[string]bool{}
	for _, e := range ev {
		if seenRef[e.SourceReference] {
			t.Errorf("duplicate SourceReference %q", e.SourceReference)
		}
		seenRef[e.SourceReference] = true
	}

	// 1. Verify SMB2 SESSION_SETUP responses.
	var smbResps []model.Event
	for _, e := range ofType(ev, model.EventNetworkConnection) {
		if e.Extra["smb_event"] == "true" && e.Extra["smb_action"] == "session_setup_response" {
			smbResps = append(smbResps, e)
		}
	}
	if len(smbResps) != 3 {
		t.Fatalf("got %d SMB session_setup_response events, want 3: %+v", len(smbResps), smbResps)
	}
	wantSMB := []struct {
		user, domain, wks, ntstatus, statusName string
	}{
		{"jdoe", "CORP", "WKSTN-04", "0xc000006d", "STATUS_LOGON_FAILURE"},
		{"opsuser", "CORP", "WKSTN-04", "0xc0000022", "STATUS_ACCESS_DENIED"},
		{"svcadmin", "CORP", "WKSTN-04", "0x00000000", "STATUS_SUCCESS"},
	}
	for i, w := range wantSMB {
		e := smbResps[i]
		if e.User != w.user ||
			e.Extra["smb_command"] != "SESSION_SETUP" ||
			e.Extra["smb_ntstatus"] != w.ntstatus ||
			e.Extra["smb_status_name"] != w.statusName ||
			e.Extra["ntlm_user"] != w.user ||
			e.Extra["ntlm_domain"] != w.domain ||
			e.Extra["ntlm_workstation"] != w.wks {
			t.Errorf("smbResps[%d] mismatch: user=%q extra=%v", i, e.User, e.Extra)
		}
	}

	// 2. Verify WinRM EventWebRequest NTLM & User-Agent fields.
	var foundWinRM bool
	for _, e := range ofType(ev, model.EventWebRequest) {
		if e.NetworkDestPort == 5985 && e.Extra["uri"] == "/wsman" {
			foundWinRM = true
			if e.User != "winrmsvc" ||
				e.Extra["ntlm_user"] != "winrmsvc" ||
				e.Extra["ntlm_domain"] != "CORP" ||
				e.Extra["ntlm_workstation"] != "MGMT-01" ||
				e.Extra["user_agent"] != "Ruby WinRM Client" {
				t.Errorf("WinRM web_request mismatch: user=%q extra=%v", e.User, e.Extra)
			}
		}
	}
	if !foundWinRM {
		t.Fatal("missing WinRM POST /wsman web_request event on port 5985")
	}

	// 3. Verify http_host on EventNetworkFileTransfer.
	xfers := ofType(ev, model.EventNetworkFileTransfer)
	if len(xfers) != 1 {
		t.Fatalf("got %d network_file_transfer events, want 1: %+v", len(xfers), xfers)
	}
	if x := xfers[0]; x.Extra["http_host"] != "dl.update.example.com" || x.Extra["filename"] != "updater.exe" || x.Extra["protocol"] != "http" {
		t.Errorf("unexpected network_file_transfer Extra: %v", x.Extra)
	}
}
