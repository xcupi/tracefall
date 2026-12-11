package pcap

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"
)

func buildSMB2SessionSetupResponse(status uint32, msgID uint64, payload []byte) []byte {
	h := buildSMB2Header(smb2CmdSessSetup, smb2FlagResponse)
	binary.LittleEndian.PutUint32(h[8:12], status)
	binary.LittleEndian.PutUint64(h[24:32], msgID)
	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:2], 9) // StructureSize
	return netbiosWrap(append(append(h, body...), payload...))
}

func buildSMB2SessionSetupAuthWithMsgID(msgID uint64, domain, user, workstation string) []byte {
	h := buildSMB2Header(smb2CmdSessSetup, 0)
	binary.LittleEndian.PutUint64(h[24:32], msgID)
	ntlm := buildRawNTLMSSPType3(domain, user, workstation, true)
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:2], 25) // StructureSize
	return netbiosWrap(append(append(h, body...), ntlm...))
}

func buildRawNTLMSSPType1() []byte {
	b := make([]byte, 32)
	copy(b[0:8], ntlmsspMagic)
	binary.LittleEndian.PutUint32(b[8:12], 1)           // Type 1 Negotiate
	binary.LittleEndian.PutUint32(b[12:16], 0x00000001) // NTLMSSP_NEGOTIATE_UNICODE
	return b
}

func buildRawNTLMSSPType2(target string) []byte {
	tBytes := utf16LEBytes(target)
	ntlm := make([]byte, 32+len(tBytes))
	copy(ntlm[0:8], ntlmsspMagic)
	binary.LittleEndian.PutUint32(ntlm[8:12], 2) // Type 2 Challenge
	binary.LittleEndian.PutUint16(ntlm[12:14], uint16(len(tBytes)))
	binary.LittleEndian.PutUint16(ntlm[14:16], uint16(len(tBytes)))
	binary.LittleEndian.PutUint32(ntlm[16:20], 32)
	binary.LittleEndian.PutUint32(ntlm[20:24], 0x00000001) // NTLMSSP_NEGOTIATE_UNICODE
	copy(ntlm[32:], tBytes)
	return ntlm
}

func buildRawNTLMSSPType3(domain, user, workstation string, unicode bool) []byte {
	var domB, usrB, wksB []byte
	if unicode {
		domB = utf16LEBytes(domain)
		usrB = utf16LEBytes(user)
		wksB = utf16LEBytes(workstation)
	} else {
		domB = []byte(domain)
		usrB = []byte(user)
		wksB = []byte(workstation)
	}
	offDom := uint32(64)
	offUsr := offDom + uint32(len(domB))
	offWks := offUsr + uint32(len(usrB))
	ntlm := make([]byte, int(offWks)+len(wksB))
	copy(ntlm[0:8], ntlmsspMagic)
	binary.LittleEndian.PutUint32(ntlm[8:12], 3) // Type 3 Authenticate
	putSec := func(pos int, ln int, off uint32) {
		binary.LittleEndian.PutUint16(ntlm[pos:pos+2], uint16(ln))
		binary.LittleEndian.PutUint16(ntlm[pos+2:pos+4], uint16(ln))
		binary.LittleEndian.PutUint32(ntlm[pos+4:pos+8], off)
	}
	putSec(28, len(domB), offDom)
	putSec(36, len(usrB), offUsr)
	putSec(44, len(wksB), offWks)
	if unicode {
		binary.LittleEndian.PutUint32(ntlm[60:64], 0x00000001) // NTLMSSP_NEGOTIATE_UNICODE
	}
	copy(ntlm[offDom:], domB)
	copy(ntlm[offUsr:], usrB)
	copy(ntlm[offWks:], wksB)
	return ntlm
}

// wrapSPNEGONegTokenResp wraps an inner mechanism token (such as NTLMSSP Type 3)
// inside a minimal ASN.1 SPNEGO NegTokenResp envelope.
func wrapSPNEGONegTokenResp(inner []byte) []byte {
	// OCTET STRING wrapping inner
	octet := append([]byte{0x04, 0x82, byte(len(inner) >> 8), byte(len(inner))}, inner...)
	// [2] responseToken
	ctx2 := append([]byte{0xa2, 0x82, byte(len(octet) >> 8), byte(len(octet))}, octet...)
	// SEQUENCE { [2] responseToken }
	seq := append([]byte{0x30, 0x82, byte(len(ctx2) >> 8), byte(len(ctx2))}, ctx2...)
	// [1] NegTokenResp
	return append([]byte{0xa1, 0x82, byte(len(seq) >> 8), byte(len(seq))}, seq...)
}

func TestWave5_SMB2StatusNameTable(t *testing.T) {
	cases := []struct {
		code uint32
		want string
	}{
		{0x00000000, "STATUS_SUCCESS"},
		{0xC0000016, "STATUS_MORE_PROCESSING_REQUIRED"},
		{0xC000006D, "STATUS_LOGON_FAILURE"},
		{0xC000006E, "STATUS_ACCOUNT_RESTRICTION"},
		{0xC000006F, "STATUS_INVALID_LOGON_HOURS"},
		{0xC0000070, "STATUS_INVALID_WORKSTATION"},
		{0xC0000071, "STATUS_PASSWORD_EXPIRED"},
		{0xC0000072, "STATUS_ACCOUNT_DISABLED"},
		{0xC0000022, "STATUS_ACCESS_DENIED"},
		{0xC0000234, "STATUS_ACCOUNT_LOCKED_OUT"},
		{0xC0000099, ""},
	}
	for _, tc := range cases {
		if got := smb2StatusName(tc.code); got != tc.want {
			t.Errorf("smb2StatusName(0x%08x) = %q, want %q", tc.code, got, tc.want)
		}
	}
}

func TestWave5_SMB2SessionSetupNTSTATUS(t *testing.T) {
	at := t0
	var frames []frame
	seqC, seqS := uint32(1000), uint32(5000)
	add := func(toServer bool, flags byte, p []byte) {
		if toServer {
			frames = append(frames, frame{at, ether(ipv4Packet("10.0.0.15", "10.0.0.200", ProtoTCP, tcpSeg(52100, 445, seqC, seqS, flags, p)))})
			seqC += uint32(len(p))
			if flags&FlagSYN != 0 {
				seqC++
			}
		} else {
			frames = append(frames, frame{at, ether(ipv4Packet("10.0.0.200", "10.0.0.15", ProtoTCP, tcpSeg(445, 52100, seqS, seqC, flags, p)))})
			seqS += uint32(len(p))
			if flags&FlagSYN != 0 {
				seqS++
			}
		}
		at = at.Add(10 * time.Millisecond)
	}

	add(true, FlagSYN, nil)
	add(false, FlagSYN|FlagACK, nil)
	add(true, FlagACK, nil)

	// Intermediate NTLM Challenge (STATUS_MORE_PROCESSING_REQUIRED) must NOT emit a session_setup_response.
	add(false, 0x18, buildSMB2SessionSetupResponse(0xC0000016, 1, buildRawNTLMSSPType2("FILESRV02")))

	// Attempt 1: jdoe -> STATUS_LOGON_FAILURE (0xC000006D)
	add(true, 0x18, buildSMB2SessionSetupAuthWithMsgID(2, "CORP", "jdoe", "WKSTN-04"))
	failResp := buildSMB2SessionSetupResponse(0xC000006D, 2, nil)
	add(false, 0x18, failResp)
	// Duplicate/retransmitted response with same msgID must be deduplicated.
	add(false, 0x18, failResp)

	// Attempt 2: opsuser -> STATUS_ACCESS_DENIED (0xC0000022)
	add(false, 0x18, buildSMB2SessionSetupResponse(0xC0000016, 3, buildRawNTLMSSPType2("FILESRV02")))
	add(true, 0x18, buildSMB2SessionSetupAuthWithMsgID(4, "CORP", "opsuser", "WKSTN-04"))
	add(false, 0x18, buildSMB2SessionSetupResponse(0xC0000022, 4, nil))

	// Attempt 3: svcadmin -> STATUS_SUCCESS (0x00000000)
	add(false, 0x18, buildSMB2SessionSetupResponse(0xC0000016, 5, buildRawNTLMSSPType2("FILESRV02")))
	add(true, 0x18, buildSMB2SessionSetupAuthWithMsgID(6, "CORP", "svcadmin", "WKSTN-04"))
	add(false, 0x18, buildSMB2SessionSetupResponse(0x00000000, 6, nil))

	an := analyze(t, frames)

	var resps []SMBRecord
	for _, r := range an.SMB {
		if r.Action == "session_setup_response" {
			resps = append(resps, r)
		}
	}
	if len(resps) != 3 {
		t.Fatalf("got %d session_setup_response records, want 3: %+v", len(resps), resps)
	}

	want := []struct {
		user, domain, wks string
		code              uint32
		name              string
	}{
		{"jdoe", "CORP", "WKSTN-04", 0xC000006D, "STATUS_LOGON_FAILURE"},
		{"opsuser", "CORP", "WKSTN-04", 0xC0000022, "STATUS_ACCESS_DENIED"},
		{"svcadmin", "CORP", "WKSTN-04", 0x00000000, "STATUS_SUCCESS"},
	}
	for i, w := range want {
		got := resps[i]
		if !got.HasStatus || got.StatusCode != w.code || got.StatusName != w.name ||
			got.Command != "SESSION_SETUP" || got.User != w.user || got.Domain != w.domain || got.Workstation != w.wks {
			t.Errorf("resps[%d] = %+v, want user=%s domain=%s wks=%s status=0x%08x (%s)",
				i, got, w.user, w.domain, w.wks, w.code, w.name)
		}
	}
}

func TestWave5_HTTPAuthorizationNTLMAndNegotiate(t *testing.T) {
	// 1. WinRM POST /wsman on TCP/5985 with Type 1 Negotiate (ignored) followed by SPNEGO+NTLMSSP Type 3.
	t1B64 := base64.StdEncoding.EncodeToString(wrapSPNEGONegTokenResp(buildRawNTLMSSPType1()))
	t3B64 := base64.StdEncoding.EncodeToString(wrapSPNEGONegTokenResp(buildRawNTLMSSPType3("CORP", "winrmsvc", "MGMT-01", true)))

	req1 := fmt.Sprintf("POST /wsman HTTP/1.1\r\nHost: 10.0.0.50:5985\r\nUser-Agent: Ruby WinRM Client\r\nAuthorization: Negotiate %s\r\nContent-Length: 0\r\n\r\n", t1B64)
	resp1 := "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n"
	req2 := fmt.Sprintf("POST /wsman HTTP/1.1\r\nHost: 10.0.0.50:5985\r\nUser-Agent: Ruby WinRM Client\r\nAuthorization: Negotiate %s\r\nContent-Length: 0\r\n\r\n", t3B64)
	resp2 := "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 2\r\n\r\nok"

	at := t0
	var frames []frame
	seqC, seqS := uint32(1000), uint32(5000)
	add := func(c bool, flags byte, p []byte) {
		if c {
			frames = append(frames, frame{at, ether(ipv4Packet("10.0.0.15", "10.0.0.50", ProtoTCP, tcpSeg(53001, 5985, seqC, seqS, flags, p)))})
			seqC += uint32(len(p))
			if flags&FlagSYN != 0 {
				seqC++
			}
		} else {
			frames = append(frames, frame{at, ether(ipv4Packet("10.0.0.50", "10.0.0.15", ProtoTCP, tcpSeg(5985, 53001, seqS, seqC, flags, p)))})
			seqS += uint32(len(p))
			if flags&FlagSYN != 0 {
				seqS++
			}
		}
		at = at.Add(10 * time.Millisecond)
	}
	add(true, FlagSYN, nil)
	add(false, FlagSYN|FlagACK, nil)
	add(true, FlagACK, nil)
	add(true, 0x18, []byte(req1))
	add(false, 0x18, []byte(resp1))
	add(true, 0x18, []byte(req2))
	add(false, 0x18, []byte(resp2))

	an := analyze(t, frames)
	if len(an.HTTP) != 2 {
		t.Fatalf("got %d HTTP tx, want 2: %+v", len(an.HTTP), an.HTTP)
	}
	if an.HTTP[0].NTLMUser != "" || an.HTTP[0].NTLMDomain != "" || an.HTTP[0].NTLMWorkstation != "" {
		t.Errorf("Type 1 Negotiate should not set NTLM Type 3 fields: %+v", an.HTTP[0])
	}
	tx := an.HTTP[1]
	if tx.Method != "POST" || tx.URI != "/wsman" || tx.ServerPort != 5985 ||
		tx.UserAgent != "Ruby WinRM Client" ||
		tx.NTLMUser != "winrmsvc" || tx.NTLMDomain != "CORP" || tx.NTLMWorkstation != "MGMT-01" {
		t.Errorf("unexpected WinRM HTTPTransaction: %+v", tx)
	}

	// 2. Direct case-insensitive "ntlm" scheme with OEM/ASCII Type 3 payload.
	rawOEMB64 := base64.StdEncoding.EncodeToString(buildRawNTLMSSPType3("ENG", "deploy", "BUILD-02", false))
	reqNTLM := []byte(fmt.Sprintf("GET /api/status HTTP/1.1\r\nHost: intranet.example.org\r\nAuthorization: ntlm %s\r\n\r\n", rawOEMB64))
	respOK := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	an2 := analyze(t, tcpHTTPExchange("10.0.0.15", "10.0.0.60", 53002, 80, reqNTLM, respOK))
	if len(an2.HTTP) != 1 || an2.HTTP[0].NTLMUser != "deploy" || an2.HTTP[0].NTLMDomain != "ENG" || an2.HTTP[0].NTLMWorkstation != "BUILD-02" {
		t.Errorf("unexpected raw NTLM HTTPTransaction: %+v", an2.HTTP)
	}

	// 3. Oversized (> 8 KiB) token and non-NTLM schemes must be safely ignored.
	oversized := "Negotiate " + strings.Repeat("A", maxAuthHeaderBytes+64)
	if _, _, _, ok := parseHTTPAuthorizationNTLM(oversized); ok {
		t.Errorf("oversized Authorization token should be rejected")
	}
	if _, _, _, ok := parseHTTPAuthorizationNTLM("Basic dXNlcjpwYXNz"); ok {
		t.Errorf("Basic Authorization scheme should be ignored")
	}
}

func TestWave5_ExtractedObjectHTTPHost(t *testing.T) {
	mz := make([]byte, 2048)
	copy(mz, "MZ\x90\x00")
	for i := 4; i < len(mz); i++ {
		mz[i] = byte((i * 19) & 0xff)
	}
	req := []byte("GET /releases/patch.exe HTTP/1.1\r\nHost: updates.cdn.example.net\r\nUser-Agent: Updater/2.0\r\n\r\n")
	resp := append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(mz))), mz...)
	an := analyze(t, tcpHTTPExchange("10.0.0.20", "198.51.100.80", 54001, 80, req, resp))
	if len(an.Objects) != 1 {
		t.Fatalf("got %d extracted objects, want 1", len(an.Objects))
	}
	if an.Objects[0].Host != "updates.cdn.example.net" || an.Objects[0].Filename != "patch.exe" {
		t.Errorf("unexpected ExtractedObject: %+v", an.Objects[0])
	}
}
