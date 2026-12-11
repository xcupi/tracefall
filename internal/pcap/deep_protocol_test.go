package pcap

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"
)

func makeFlaskCookie(t *testing.T, jsonPayload string, compress bool) string {
	t.Helper()
	raw := []byte(jsonPayload)
	prefix := ""
	if compress {
		var zbuf bytes.Buffer
		zw := zlib.NewWriter(&zbuf)
		if _, err := zw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		raw = zbuf.Bytes()
		prefix = "."
	}
	payloadSeg := base64.RawURLEncoding.EncodeToString(raw)
	// 4-byte itsdangerous timestamp + 20-byte HMAC-SHA1 signature
	tsSeg := base64.RawURLEncoding.EncodeToString([]byte{0x66, 0x1a, 0x2b, 0x3c})
	sigSeg := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 20))
	return prefix + payloadSeg + "." + tsSeg + "." + sigSeg
}

func TestHTTP_FlaskSessionCookiesAndPOSTBody(t *testing.T) {
	uncompCookie := makeFlaskCookie(t, `{"_user_id":1,"user_id":1}`, false)
	compCookie := makeFlaskCookie(t, `{"_fresh":true,"_user_id":"admin","locale":"en","csrf_token":"abc1234567890"}`, true)

	// 1. Uncompressed forged Superset Flask session + JSON POST body + Host:port + User-Agent
	postBody1 := `{"database_id":1,"sql":"EXEC xp_cmdshell 'whoami'"}`
	req1 := fmt.Sprintf(
		"POST /superset/sqllab/ HTTP/1.1\r\n"+
			"Host: 10.10.0.20:8088\r\n"+
			"User-Agent: python-requests/2.31.0\r\n"+
			"Cookie: session=%s\r\n"+
			"Content-Type: application/json\r\n"+
			"Content-Length: %d\r\n\r\n%s",
		uncompCookie, len(postBody1), postBody1,
	)
	resp1 := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}"

	k1 := newConn("10.0.0.5", "10.10.0.20", 51100, 8088)
	k1.data(true, []byte(req1))
	k1.data(false, []byte(resp1))

	// 2. Zlib-compressed Flask session (.eJw...) + form POST body on /api/v1/security/login
	postBody2 := "username=admin&password=redacted_test&cmd=id%3Bcat+%2Fetc%2Fpasswd"
	req2 := fmt.Sprintf(
		"POST /api/v1/security/login HTTP/1.1\r\n"+
			"Host: superset.internal:8088\r\n"+
			"User-Agent: curl/8.4.0\r\n"+
			"Cookie: lang=en; session=%s\r\n"+
			"Content-Type: application/x-www-form-urlencoded\r\n"+
			"Content-Length: %d\r\n\r\n%s",
		compCookie, len(postBody2), postBody2,
	)
	resp2 := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"

	k2 := newConn("10.0.0.5", "10.10.0.20", 51101, 8088)
	k2.at = t0.Add(time.Second)
	k2.data(true, []byte(req2))
	k2.data(false, []byte(resp2))

	// 3. Long POST body (>1024 bytes) capped cleanly at 1024 + JWT cookie must NOT trigger Flask detection
	longBody := strings.Repeat("A", 1500)
	jwtCookie := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"1234567890","name":"Alice","iat":1700000000}`)) + "." +
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x55}, 32))
	req3 := fmt.Sprintf(
		"PUT /api/v1/items HTTP/1.1\r\n"+
			"Host: app.example:9000\r\n"+
			"User-Agent: Mozilla/5.0\r\n"+
			"Cookie: auth=%s\r\n"+
			"Content-Length: %d\r\n\r\n%s",
		jwtCookie, len(longBody), longBody,
	)
	resp3 := "HTTP/1.1 204 No Content\r\n\r\n"

	k3 := newConn("10.0.0.5", "10.10.0.21", 51102, 9000)
	k3.at = t0.Add(2 * time.Second)
	k3.data(true, []byte(req3))
	k3.data(false, []byte(resp3))

	// 4. Binary POST body (PNG) safely yields empty preview
	binBody := append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, bytes.Repeat([]byte{0x00, 0xff}, 32)...)
	req4 := append([]byte(fmt.Sprintf(
		"PATCH /upload HTTP/1.1\r\nHost: files.example\r\nContent-Length: %d\r\n\r\n",
		len(binBody),
	)), binBody...)
	k4 := newConn("10.0.0.5", "10.10.0.22", 51103, 80)
	k4.at = t0.Add(3 * time.Second)
	k4.data(true, req4)
	k4.data(false, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))

	var frames []frame
	frames = append(frames, k1.frames...)
	frames = append(frames, k2.frames...)
	frames = append(frames, k3.frames...)
	frames = append(frames, k4.frames...)

	an := analyze(t, frames)
	if len(an.HTTP) != 4 {
		t.Fatalf("got %d HTTP transactions, want 4", len(an.HTTP))
	}

	tx1 := an.HTTP[0]
	if !tx1.FlaskSession || tx1.FlaskCookieCompressed {
		t.Errorf("tx1 FlaskSession=%v compressed=%v, want true/false", tx1.FlaskSession, tx1.FlaskCookieCompressed)
	}
	if tx1.CookieUserID != "1" {
		t.Errorf("tx1 CookieUserID=%q, want 1", tx1.CookieUserID)
	}
	if !strings.Contains(tx1.CookiePayloadPreview, `"_user_id":1`) {
		t.Errorf("tx1 CookiePayloadPreview=%q", tx1.CookiePayloadPreview)
	}
	if !strings.Contains(tx1.CVEHint, "CVE-2023-27524") {
		t.Errorf("tx1 CVEHint=%q, want CVE-2023-27524", tx1.CVEHint)
	}
	if tx1.RequestBodyPreview != postBody1 {
		t.Errorf("tx1 RequestBodyPreview=%q, want %q", tx1.RequestBodyPreview, postBody1)
	}
	if tx1.Host != "10.10.0.20:8088" || tx1.UserAgent != "python-requests/2.31.0" {
		t.Errorf("tx1 host=%q ua=%q", tx1.Host, tx1.UserAgent)
	}

	tx2 := an.HTTP[1]
	if !tx2.FlaskSession || !tx2.FlaskCookieCompressed {
		t.Errorf("tx2 FlaskSession=%v compressed=%v, want true/true", tx2.FlaskSession, tx2.FlaskCookieCompressed)
	}
	if tx2.CookieUserID != "admin" {
		t.Errorf("tx2 CookieUserID=%q, want admin", tx2.CookieUserID)
	}
	if !strings.Contains(tx2.CookiePayloadPreview, `"_user_id":"admin"`) {
		t.Errorf("tx2 CookiePayloadPreview=%q", tx2.CookiePayloadPreview)
	}
	if !strings.Contains(tx2.CVEHint, "CVE-2023-27524") {
		t.Errorf("tx2 CVEHint=%q, want CVE-2023-27524", tx2.CVEHint)
	}
	if tx2.RequestBodyPreview != postBody2 {
		t.Errorf("tx2 RequestBodyPreview=%q, want %q", tx2.RequestBodyPreview, postBody2)
	}

	tx3 := an.HTTP[2]
	if tx3.FlaskSession {
		t.Errorf("JWT cookie must not be misclassified as Flask session: %+v", tx3)
	}
	if len(tx3.RequestBodyPreview) != maxReqBodyPreview {
		t.Errorf("tx3 RequestBodyPreview len=%d, want %d", len(tx3.RequestBodyPreview), maxReqBodyPreview)
	}

	tx4 := an.HTTP[3]
	if tx4.RequestBodyPreview != "" {
		t.Errorf("binary PNG body must produce empty preview, got %q", tx4.RequestBodyPreview)
	}
}

func makeTDSAllHeaders22() []byte {
	var b bytes.Buffer
	// Standard TDS 7.2+ ALL_HEADERS: TotalLength=22, HeaderLength=18, HeaderType=0x0002 (TransactionDescriptor)
	_ = binary.Write(&b, binary.LittleEndian, uint32(22))
	_ = binary.Write(&b, binary.LittleEndian, uint32(18))
	_ = binary.Write(&b, binary.LittleEndian, uint16(0x0002))
	b.Write(make([]byte, 8))                             // TransactionDescriptor
	_ = binary.Write(&b, binary.LittleEndian, uint32(1)) // OutstandingRequestCount
	return b.Bytes()
}

func TestTDS_SQLBatchAllHeadersAndAttackPatterns(t *testing.T) {
	tBase := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	k := newConn("10.0.0.5", "10.0.0.20", 52000, 1433)
	k.at = tBase

	// 1. TDS 7.2+ SQLBatch with 22-byte ALL_HEADERS + EXEC xp_cmdshell 'dir C:\'
	tExec := tBase.Add(5 * time.Second)
	k.at = tExec
	sql1 := `EXEC xp_cmdshell 'dir C:\'`
	batch1 := append(makeTDSAllHeaders22(), encodeTDSUTF16(sql1)...)
	k.data(true, wrapTDSPacket(tdsTypeSQLBatch, batch1))

	// 2. TDS SQLBatch with empty ALL_HEADERS (TotalLength=4) + sp_configure
	tCfg := tBase.Add(10 * time.Second)
	k.at = tCfg
	sql2 := "EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;"
	var batch2 bytes.Buffer
	_ = binary.Write(&batch2, binary.LittleEndian, uint32(4))
	batch2.Write(encodeTDSUTF16(sql2))
	k.data(true, wrapTDSPacket(tdsTypeSQLBatch, batch2.Bytes()))

	// 3. Multi-packet TDS SQLBatch (EOM=0 then EOM=1) with linked server + nested xp_cmdshell + BULK INSERT + OPENROWSET + sp_OACreate + sp_addlinkedserver
	tMulti := tBase.Add(15 * time.Second)
	k.at = tMulti
	sql3 := "EXEC sp_addlinkedserver 'DC01'; EXEC ('EXEC xp_cmdshell ''whoami /all''') AT [DC01]; SELECT * FROM OPENROWSET(BULK 'C:\\secret.txt', SINGLE_CLOB) x; BULK INSERT tmp FROM '\\\\10.0.0.5\\s\\a'; EXEC sp_OACreate 'WScript.Shell', @o OUT;"
	fullBody3 := append(makeTDSAllHeaders22(), encodeTDSUTF16(sql3)...)
	mid := len(fullBody3) / 2
	pkt3a := wrapTDSPacket(tdsTypeSQLBatch, fullBody3[:mid])
	pkt3a[1] = 0x00 // not EOM
	pkt3b := wrapTDSPacket(tdsTypeSQLBatch, fullBody3[mid:])
	pkt3b[6] = 2 // PacketID 2
	k.data(true, pkt3a)
	k.at = tMulti.Add(200 * time.Millisecond)
	k.data(true, pkt3b)

	// 4. TDS RPC with ALL_HEADERS + ProcID 10 (sp_executesql) containing multiline UTF-16LE SQL
	tRPC := tBase.Add(20 * time.Second)
	k.at = tRPC
	var rpcBody bytes.Buffer
	rpcBody.Write(makeTDSAllHeaders22())
	_ = binary.Write(&rpcBody, binary.LittleEndian, uint16(0xffff))
	_ = binary.Write(&rpcBody, binary.LittleEndian, uint16(10)) // sp_executesql
	rpcBody.Write([]byte{0x00, 0x00, 0xe7, 0x40, 0x00})
	rpcBody.Write(encodeTDSUTF16("DECLARE @c VARCHAR(200);\nEXEC master..xp_cmdshell 'net user'"))
	k.data(true, wrapTDSPacket(tdsTypeRPC, rpcBody.Bytes()))

	an := analyze(t, k.frames)
	if len(an.TDS) != 4 {
		t.Fatalf("got %d TDS records, want 4: %+v", len(an.TDS), an.TDS)
	}

	r0 := an.TDS[0]
	if r0.Statement != sql1 {
		t.Errorf("r0 Statement=%q, want exact %q (ALL_HEADERS must not mangle SQL)", r0.Statement, sql1)
	}
	if !r0.XPCmdshell || r0.XPCmdshellCmd != `dir C:\` {
		t.Errorf("r0 XPCmdshell=%v cmd=%q, want true / dir C:\\", r0.XPCmdshell, r0.XPCmdshellCmd)
	}
	if !r0.Time.Equal(tExec) {
		t.Errorf("r0 Time=%v, want exact packet UTC %v", r0.Time, tExec)
	}

	r1 := an.TDS[1]
	if r1.Statement != sql2 {
		t.Errorf("r1 Statement=%q, want %q", r1.Statement, sql2)
	}
	if !containsStr(r1.AttackPatterns, "sp_configure") {
		t.Errorf("r1 AttackPatterns=%v, want sp_configure", r1.AttackPatterns)
	}

	r2 := an.TDS[2]
	if !r2.Time.Equal(tMulti) {
		t.Errorf("multi-packet TDS Time=%v, want first packet time %v", r2.Time, tMulti)
	}
	if !r2.XPCmdshell || r2.XPCmdshellCmd != "whoami /all" {
		t.Errorf("r2 nested xp_cmdshell=%v cmd=%q, want true / whoami /all", r2.XPCmdshell, r2.XPCmdshellCmd)
	}
	for _, wantPat := range []string{"xp_cmdshell", "sp_OACreate", "OPENROWSET", "BULK INSERT", "sp_addlinkedserver", "EXEC_AT"} {
		if !containsStr(r2.AttackPatterns, wantPat) {
			t.Errorf("r2 missing attack pattern %q in %v", wantPat, r2.AttackPatterns)
		}
	}

	r3 := an.TDS[3]
	if r3.ProcName != "sp_executesql" || !r3.XPCmdshell || r3.XPCmdshellCmd != "net user" {
		t.Errorf("r3 RPC=%+v, want sp_executesql with xp_cmdshell 'net user'", r3)
	}
	if !r3.Time.Equal(tRPC) {
		t.Errorf("r3 Time=%v, want %v", r3.Time, tRPC)
	}
}

func TestRevShell_WindowsLinuxAndNegatives(t *testing.T) {
	tBase := time.Date(2026, 6, 10, 8, 30, 0, 0, time.UTC)

	// 1. Windows cmd.exe reverse shell on port 4444 (victim -> attacker)
	kWin := newConn("10.0.0.15", "198.51.100.44", 53001, 4444)
	tWinBanner := tBase.Add(2 * time.Second)
	kWin.at = tWinBanner
	kWin.data(true, []byte("Microsoft Windows [Version 10.0.19045.3803]\r\n(c) Microsoft Corporation. All rights reserved.\r\n\r\nC:\\Users\\victim>"))
	kWin.at = tWinBanner.Add(500 * time.Millisecond)
	kWin.data(false, []byte("whoami\r\nipconfig /all\r\n"))
	kWin.at = tWinBanner.Add(700 * time.Millisecond)
	kWin.data(true, []byte("corp\\victim\r\n\r\nWindows IP Configuration\r\nC:\\Users\\victim>"))

	// 2. Linux interactive reverse shell on port 1337 (bare nc: attacker types command first)
	kLin := newConn("10.0.0.16", "198.51.100.44", 53002, 1337)
	tLinCmd := tBase.Add(10 * time.Second)
	kLin.at = tLinCmd
	kLin.data(false, []byte("id\n"))
	kLin.at = tLinCmd.Add(100 * time.Millisecond)
	kLin.data(true, []byte("uid=0(root) gid=0(root) groups=0(root)\n"))
	kLin.at = tLinCmd.Add(300 * time.Millisecond)
	kLin.data(false, []byte("uname -a\ncat /etc/passwd\n"))
	kLin.at = tLinCmd.Add(400 * time.Millisecond)
	kLin.data(true, []byte("Linux web01 5.15.0-91-generic x86_64 GNU/Linux\nroot:x:0:0:root:/root:/bin/bash\n"))

	// 3. Negative: normal HTTP response containing Windows cmd banner & uid=0(root)
	kHTTP := newConn("10.0.0.17", "203.0.113.10", 53003, 80)
	kHTTP.at = tBase.Add(20 * time.Second)
	kHTTP.data(true, []byte("GET /docs/shell.txt HTTP/1.1\r\nHost: docs.example\r\n\r\n"))
	httpBody := "Microsoft Windows [Version 10.0.19045]\r\nC:\\Users\\victim>whoami\r\nuid=0(root) gid=0(root)\n"
	kHTTP.data(false, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(httpBody), httpBody)))

	// 4. Negative: TLS ClientHello + binary payload on port 443
	kTLS := newConn("10.0.0.18", "203.0.113.20", 53004, 443)
	kTLS.at = tBase.Add(25 * time.Second)
	kTLS.data(true, buildTestClientHello("safe.example", "http/1.1", true))
	kTLS.data(false, []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00})

	// 5. Negative: SSH stream
	kSSH := newConn("10.0.0.19", "203.0.113.30", 53005, 22)
	kSSH.at = tBase.Add(30 * time.Second)
	kSSH.data(false, []byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"))
	kSSH.data(true, []byte("SSH-2.0-OpenSSH_9.0\r\n"))

	// 6. Negative: benign non-shell cleartext protocol on port 5555
	kBenign := newConn("10.0.0.20", "10.0.0.21", 53006, 5555)
	kBenign.at = tBase.Add(35 * time.Second)
	kBenign.data(true, []byte("PING 1\r\nHELLO\r\n"))
	kBenign.data(false, []byte("PONG 1\r\nOK\r\n"))

	var frames []frame
	for _, k := range []*conn{kWin, kLin, kHTTP, kTLS, kSSH, kBenign} {
		frames = append(frames, k.frames...)
	}

	an := analyze(t, frames)
	if len(an.ReverseShells) != 2 {
		t.Fatalf("got %d reverse shells, want exactly 2 (Windows + Linux): %+v", len(an.ReverseShells), an.ReverseShells)
	}

	win := an.ReverseShells[0]
	if win.OSHint != "windows" {
		t.Errorf("win OSHint=%q, want windows", win.OSHint)
	}
	if !win.Time.Equal(tWinBanner) {
		t.Errorf("win Time=%v, want exact first banner UTC %v", win.Time, tWinBanner)
	}
	if !strings.Contains(win.Banner, "Microsoft Windows [Version 10.0.19045.3803]") {
		t.Errorf("win Banner=%q", win.Banner)
	}
	if !strings.Contains(win.CommandsSample, "whoami") || !strings.Contains(win.CommandsSample, "ipconfig /all") {
		t.Errorf("win CommandsSample=%q", win.CommandsSample)
	}
	if win.ServerPort != 4444 {
		t.Errorf("win ServerPort=%d, want 4444", win.ServerPort)
	}

	lin := an.ReverseShells[1]
	if lin.OSHint != "linux" {
		t.Errorf("lin OSHint=%q, want linux", lin.OSHint)
	}
	if !lin.Time.Equal(tLinCmd) {
		t.Errorf("lin Time=%v, want exact first command UTC %v", lin.Time, tLinCmd)
	}
	if !strings.Contains(lin.Banner, "uid=0(root)") {
		t.Errorf("lin Banner=%q", lin.Banner)
	}
	if !strings.Contains(lin.CommandsSample, "id") || !strings.Contains(lin.CommandsSample, "cat /etc/passwd") {
		t.Errorf("lin CommandsSample=%q", lin.CommandsSample)
	}
	if lin.ServerPort != 1337 {
		t.Errorf("lin ServerPort=%d, want 1337", lin.ServerPort)
	}
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}
