package pcap

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestWave9_HTTPRespBodyPreview_TextJSONXMLAndBinaryExclusion(t *testing.T) {
	var all []frame

	// 1. JSON-RPC API response (application/json)
	jsonReq := `{"jsonrpc":"2.0","id":42}`
	jsonBody := `{"jsonrpc":"2.0","id":42,"result":{"host":"srv-app01","status":"ok"}}`
	k1 := newConn("10.0.5.10", "10.0.5.20", 55001, 8080)
	k1.data(true, []byte(fmt.Sprintf("POST /rpc HTTP/1.1\r\nHost: api.corp.local\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(jsonReq), jsonReq)))
	k1.data(false, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", len(jsonBody), jsonBody)))
	all = append(all, k1.frames...)

	// 2. XML API response (application/xml)
	xmlBody := `<?xml version="1.0" encoding="UTF-8"?><response><account>svc_backup</account><role>reader</role></response>`
	k2 := newConn("10.0.5.10", "10.0.5.21", 55002, 80)
	k2.at = t0.Add(time.Second)
	k2.data(true, []byte("GET /api/v1/whoami.xml HTTP/1.1\r\nHost: xml.corp.local\r\n\r\n"))
	k2.data(false, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: %d\r\n\r\n%s", len(xmlBody), xmlBody)))
	all = append(all, k2.frames...)

	// 3. Webshell plain-text response with NO Content-Type header + stray control char (\x07)
	shellBody := "uid=33(www-data) gid=33(www-data)\x07\n/var/www/html\n"
	k3 := newConn("10.0.5.10", "10.0.5.22", 55003, 80)
	k3.at = t0.Add(2 * time.Second)
	k3.data(true, []byte("GET /uploads/cmd.php?c=id HTTP/1.1\r\nHost: web.corp.local\r\n\r\n"))
	k3.data(false, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(shellBody), shellBody)))
	all = append(all, k3.frames...)

	// 4. Large chunked JSON response (> 2048 bytes) -> bounded <= 2048 bytes and valid UTF-8
	largeJSON := `{"items":"` + strings.Repeat("aé", 1200) + `"}`
	k4 := newConn("10.0.5.10", "10.0.5.23", 55004, 80)
	k4.at = t0.Add(3 * time.Second)
	k4.data(true, []byte("GET /api/large HTTP/1.1\r\nHost: api.corp.local\r\n\r\n"))
	chunked := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(largeJSON), largeJSON)
	k4.data(false, []byte(chunked))
	all = append(all, k4.frames...)

	// 5. Reflected auth/cookie headers in debug text response -> secrets redacted
	debugBody := "Echo headers:\nAuthorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig\nSet-Cookie: session=supersecretcookie123; HttpOnly\nstatus=ok"
	k5 := newConn("10.0.5.10", "10.0.5.24", 55005, 80)
	k5.at = t0.Add(4 * time.Second)
	k5.data(true, []byte("GET /debug/echo HTTP/1.1\r\nHost: debug.corp.local\r\n\r\n"))
	k5.data(false, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(debugBody), debugBody)))
	all = append(all, k5.frames...)

	// 6. Binary PE response (application/octet-stream) -> RespBodyPreview MUST be empty
	peBody := append([]byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"), bytes.Repeat([]byte{0x00, 0x90, 0xcc, 0xfe}, 32)...)
	k6 := newConn("10.0.5.10", "10.0.5.25", 55006, 80)
	k6.at = t0.Add(5 * time.Second)
	k6.data(true, []byte("GET /drop/implant.exe HTTP/1.1\r\nHost: dl.corp.local\r\n\r\n"))
	k6.data(false, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(peBody))))
	k6.data(false, peBody)
	all = append(all, k6.frames...)

	// 7. Masqueraded PE binary claiming Content-Type: text/plain -> RespBodyPreview MUST be empty
	k7 := newConn("10.0.5.10", "10.0.5.26", 55007, 80)
	k7.at = t0.Add(6 * time.Second)
	k7.data(true, []byte("GET /fake.txt HTTP/1.1\r\nHost: dl.corp.local\r\n\r\n"))
	k7.data(false, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n", len(peBody))))
	k7.data(false, peBody)
	all = append(all, k7.frames...)

	// 8. Gzipped JSON response (Content-Encoding: gzip) -> RespBodyPreview MUST be empty
	gzBody := []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xab, 0x56, 0xca, 0x4c, 0x51, 0xb2, 0x32, 0xac, 0x05, 0x00}
	k8 := newConn("10.0.5.10", "10.0.5.27", 55008, 80)
	k8.at = t0.Add(7 * time.Second)
	k8.data(true, []byte("GET /api/gz HTTP/1.1\r\nHost: api.corp.local\r\n\r\n"))
	k8.data(false, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(gzBody))))
	k8.data(false, gzBody)
	all = append(all, k8.frames...)

	// 9. Non-NUL low-printability binary payload -> RespBodyPreview MUST be empty
	binNoNull := bytes.Repeat([]byte{0x01, 0x02, 0x03, 0x81, 0x82, 0xfe, 0xff, 'A'}, 16)
	k9 := newConn("10.0.5.10", "10.0.5.28", 55009, 80)
	k9.at = t0.Add(8 * time.Second)
	k9.data(true, []byte("GET /bin/stream HTTP/1.1\r\nHost: bin.corp.local\r\n\r\n"))
	k9.data(false, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(binNoNull))))
	k9.data(false, binNoNull)
	all = append(all, k9.frames...)

	an := analyze(t, all)
	byURI := map[string]HTTPTransaction{}
	for _, tx := range an.HTTP {
		byURI[tx.URI] = tx
	}

	if tx, ok := byURI["/rpc"]; !ok || tx.RespBodyPreview != jsonBody {
		t.Errorf("/rpc RespBodyPreview = %q, want %q", tx.RespBodyPreview, jsonBody)
	}
	if tx, ok := byURI["/api/v1/whoami.xml"]; !ok || tx.RespBodyPreview != xmlBody {
		t.Errorf("/api/v1/whoami.xml RespBodyPreview = %q, want %q", tx.RespBodyPreview, xmlBody)
	}
	if tx, ok := byURI["/uploads/cmd.php?c=id"]; !ok || !strings.Contains(tx.RespBodyPreview, "uid=33(www-data)") || strings.ContainsRune(tx.RespBodyPreview, '\x07') {
		t.Errorf("/uploads/cmd.php RespBodyPreview = %q, want sanitized shell output without BEL", tx.RespBodyPreview)
	}
	if tx, ok := byURI["/api/large"]; !ok {
		t.Fatalf("missing /api/large transaction")
	} else {
		if len(tx.RespBodyPreview) == 0 || len(tx.RespBodyPreview) > maxRespTextPreview {
			t.Errorf("/api/large RespBodyPreview len = %d, want 1..%d", len(tx.RespBodyPreview), maxRespTextPreview)
		}
		if !utf8.ValidString(tx.RespBodyPreview) {
			t.Errorf("/api/large RespBodyPreview is not valid UTF-8")
		}
		if !strings.HasPrefix(tx.RespBodyPreview, `{"items":"aé`) {
			t.Errorf("/api/large RespBodyPreview unexpected prefix: %q", tx.RespBodyPreview[:min(32, len(tx.RespBodyPreview))])
		}
	}
	if tx, ok := byURI["/debug/echo"]; !ok {
		t.Fatalf("missing /debug/echo transaction")
	} else {
		if strings.Contains(tx.RespBodyPreview, "eyJhbGciOi") || strings.Contains(tx.RespBodyPreview, "supersecretcookie123") {
			t.Errorf("/debug/echo RespBodyPreview leaked secret: %q", tx.RespBodyPreview)
		}
		if !strings.Contains(tx.RespBodyPreview, "[REDACTED]") || !strings.Contains(tx.RespBodyPreview, "status=ok") {
			t.Errorf("/debug/echo RespBodyPreview missing redaction or body: %q", tx.RespBodyPreview)
		}
	}
	for _, binURI := range []string{"/drop/implant.exe", "/fake.txt", "/api/gz", "/bin/stream"} {
		tx, ok := byURI[binURI]
		if !ok {
			t.Fatalf("missing transaction for %s", binURI)
		}
		if tx.RespBodyPreview != "" {
			t.Errorf("%s expected empty RespBodyPreview for binary/compressed response, got %q", binURI, tx.RespBodyPreview)
		}
	}
}
