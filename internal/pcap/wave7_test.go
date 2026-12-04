package pcap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestWave7_HTTPMultipartWebshellUploadASPX(t *testing.T) {
	boundary := "----WebKitFormBoundary123"
	aspxBody := []byte(`<%@ Page Language="C#" %><% System.Diagnostics.Process.Start("cmd.exe"); %>`)
	var mp bytes.Buffer
	fmt.Fprintf(&mp, "--%s\r\n", boundary)
	fmt.Fprintf(&mp, "Content-Disposition: form-data; name=\"csrf\"\r\n\r\ntoken123\r\n")
	fmt.Fprintf(&mp, "--%s\r\n", boundary)
	fmt.Fprintf(&mp, "Content-Disposition: form-data; name=\"file\"; filename=\"handler.aspx\"\r\n")
	fmt.Fprintf(&mp, "Content-Type: application/octet-stream\r\n\r\n")
	mp.Write(aspxBody)
	fmt.Fprintf(&mp, "\r\n--%s--\r\n", boundary)

	req := append([]byte(fmt.Sprintf(
		"POST /webapp/upload.aspx HTTP/1.1\r\nHost: portal.corp.example\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: multipart/form-data; boundary=%s\r\nContent-Length: %d\r\n\r\n",
		boundary, mp.Len(),
	)), mp.Bytes()...)
	resp := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8\r\n\r\nuploaded")

	an := analyze(t, tcpHTTPExchange("198.51.100.77", "10.0.10.25", 51234, 80, req, resp))
	if len(an.Objects) != 1 {
		t.Fatalf("got %d Objects, want 1: %+v", len(an.Objects), an.Objects)
	}
	obj := an.Objects[0]
	if obj.Direction != "upload" || obj.Mechanism != "http_multipart" ||
		obj.HTTPMethod != "POST" || obj.HTTPURI != "/webapp/upload.aspx" ||
		obj.HTTPHost != "portal.corp.example" || obj.HTTPUserAgent != "Mozilla/5.0" ||
		obj.HTTPStatus != 200 || obj.Filename != "handler.aspx" ||
		obj.ContentType != "application/octet-stream" || obj.MagicType != "script_aspx" ||
		obj.Size != uint64(len(aspxBody)) || obj.SHA256 != sha256Hex(aspxBody) {
		t.Fatalf("unexpected upload ExtractedObject: %+v", obj)
	}
	for _, want := range []string{"asp_code_block", "dotnet_process_exec"} {
		if !slices.Contains(obj.ScriptMarkers, want) {
			t.Errorf("ScriptMarkers=%v missing %q", obj.ScriptMarkers, want)
		}
	}
}

func TestWave7_HTTPMultipartArchiveExfilCurlRawIP(t *testing.T) {
	boundary := "------------------------a1b2c3d4e5f6"
	zipPayload := append([]byte("PK\x03\x04\x14\x00\x00\x00\x08\x00"), bytes.Repeat([]byte{0x41, 0x42, 0x43, 0x44}, 64)...)

	var mp bytes.Buffer
	fmt.Fprintf(&mp, "--%s\r\n", boundary)
	fmt.Fprintf(&mp, "Content-Disposition: form-data; name=\"file\"; filename=\"archive.zip\"\r\n")
	fmt.Fprintf(&mp, "Content-Type: application/zip\r\n\r\n")
	mp.Write(zipPayload)
	fmt.Fprintf(&mp, "\r\n--%s--\r\n", boundary)

	req := append([]byte(fmt.Sprintf(
		"POST /upload HTTP/1.1\r\nHost: 198.51.100.10:8000\r\nUser-Agent: curl/7.81.0\r\nContent-Type: multipart/form-data; boundary=%s\r\nContent-Length: %d\r\n\r\n",
		boundary, mp.Len(),
	)), mp.Bytes()...)
	resp := []byte("HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok")

	an := analyze(t, tcpHTTPExchange("10.0.20.14", "198.51.100.10", 54321, 8000, req, resp))
	if len(an.Objects) != 1 {
		t.Fatalf("got %d Objects, want 1: %+v", len(an.Objects), an.Objects)
	}
	obj := an.Objects[0]
	if obj.Direction != "upload" || obj.Mechanism != "http_multipart" ||
		obj.Filename != "archive.zip" || obj.MagicType != "zip" ||
		obj.HTTPUserAgent != "curl/7.81.0" || obj.HTTPHost != "198.51.100.10:8000" ||
		obj.HTTPURI != "/upload" || obj.HTTPMethod != "POST" || obj.HTTPStatus != 201 ||
		obj.ServerPort != 8000 || obj.Size != uint64(len(zipPayload)) ||
		obj.SHA256 != sha256Hex(zipPayload) {
		t.Fatalf("unexpected curl upload ExtractedObject: %+v", obj)
	}
	if len(obj.ScriptMarkers) != 0 {
		t.Errorf("binary zip upload should have no ScriptMarkers, got %v", obj.ScriptMarkers)
	}
}

func TestWave7_HTTPMultipartTruncatedStreamRecovery(t *testing.T) {
	boundary := "----TruncatedBoundary999"
	partialZip := []byte("PK\x03\x04\x14\x00\x00\x00\x08\x00truncated-archive-bytes-without-closing-boundary")

	// Case 1: In-flight POST whose Content-Length exceeds the captured bytes (no closing --boundary-- and no response).
	var mp1 bytes.Buffer
	fmt.Fprintf(&mp1, "--%s\r\n", boundary)
	fmt.Fprintf(&mp1, "Content-Disposition: form-data; name=\"bundle\"; filename=\"staged_dump.zip\"\r\n")
	fmt.Fprintf(&mp1, "Content-Type: application/zip\r\n\r\n")
	mp1.Write(partialZip)

	req1 := append([]byte(fmt.Sprintf(
		"POST /api/upload HTTP/1.1\r\nHost: 203.0.113.55:8080\r\nUser-Agent: python-requests/2.31.0\r\nContent-Type: multipart/form-data; boundary=\"%s\"\r\nContent-Length: %d\r\n\r\n",
		boundary, mp1.Len()+4096,
	)), mp1.Bytes()...)

	at := t0
	var frames []frame
	seqC, seqS := uint32(1000), uint32(5000)
	add := func(toServer bool, flags byte, p []byte) {
		if toServer {
			frames = append(frames, frame{at, ether(ipv4Packet("10.0.0.99", "203.0.113.55", ProtoTCP, tcpSeg(55100, 8080, seqC, seqS, flags, p)))})
			seqC += uint32(len(p))
			if flags&FlagSYN != 0 {
				seqC++
			}
		} else {
			frames = append(frames, frame{at, ether(ipv4Packet("203.0.113.55", "10.0.0.99", ProtoTCP, tcpSeg(8080, 55100, seqS, seqC, flags, p)))})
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
	add(true, 0x18, req1)

	an1 := analyze(t, frames)
	if len(an1.Objects) != 1 {
		t.Fatalf("truncated in-flight stream: got %d Objects, want 1: %+v", len(an1.Objects), an1.Objects)
	}
	o1 := an1.Objects[0]
	if o1.Direction != "upload" || o1.Mechanism != "http_multipart" ||
		o1.Filename != "staged_dump.zip" || o1.MagicType != "zip" ||
		o1.Size != uint64(len(partialZip)) || o1.SHA256 != sha256Hex(partialZip) {
		t.Fatalf("truncated in-flight ExtractedObject mismatch: %+v", o1)
	}

	// Case 2: Content-Length matches captured bytes, but payload itself lacks closing --boundary--.
	req2 := append([]byte(fmt.Sprintf(
		"POST /api/upload HTTP/1.1\r\nHost: 203.0.113.55:8080\r\nContent-Type: multipart/form-data; boundary=%s\r\nContent-Length: %d\r\n\r\n",
		boundary, mp1.Len(),
	)), mp1.Bytes()...)
	resp2 := []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
	an2 := analyze(t, tcpHTTPExchange("10.0.0.99", "203.0.113.55", 55101, 8080, req2, resp2))
	if len(an2.Objects) != 1 {
		t.Fatalf("truncated body missing closing boundary: got %d Objects, want 1: %+v", len(an2.Objects), an2.Objects)
	}
	if o2 := an2.Objects[0]; o2.Filename != "staged_dump.zip" || o2.MagicType != "zip" || o2.HTTPStatus != 400 {
		t.Fatalf("truncated body ExtractedObject mismatch: %+v", o2)
	}
}

func TestWave7_HTTPMultipartTextFieldsOnlyNoSpuriousTransfer(t *testing.T) {
	boundary := "----TextOnlyFormBoundary"
	var mp bytes.Buffer
	fmt.Fprintf(&mp, "--%s\r\n", boundary)
	fmt.Fprintf(&mp, "Content-Disposition: form-data; name=\"username\"\r\n\r\nalice\r\n")
	fmt.Fprintf(&mp, "--%s\r\n", boundary)
	fmt.Fprintf(&mp, "Content-Disposition: form-data; name=\"comment\"\r\n\r\nQuarterly review notes\r\n")
	fmt.Fprintf(&mp, "--%s\r\n", boundary)
	fmt.Fprintf(&mp, "Content-Disposition: form-data; name=\"attachment\"; filename=\"\"\r\nContent-Type: application/octet-stream\r\n\r\n\r\n")
	fmt.Fprintf(&mp, "--%s--\r\n", boundary)

	req := append([]byte(fmt.Sprintf(
		"POST /profile/update HTTP/1.1\r\nHost: intranet.corp.example\r\nContent-Type: multipart/form-data; boundary=%s\r\nContent-Length: %d\r\n\r\n",
		boundary, mp.Len(),
	)), mp.Bytes()...)
	resp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

	an := analyze(t, tcpHTTPExchange("10.0.1.20", "10.0.1.5", 56000, 80, req, resp))
	if len(an.Objects) != 0 {
		t.Fatalf("regular multipart text form fields should emit 0 Objects, got %d: %+v", len(an.Objects), an.Objects)
	}
}

func TestWave7_HTTPMultipartPUTQuotedFilenameStarAndScriptMarkers(t *testing.T) {
	boundary := "QuotedBound_42"
	phpPayload := []byte(`<?php if (isset($_POST['c'])) { @eval($_REQUEST['e']); system($_GET['c']); } ?>`)
	jspPayload := []byte(`<%@ page import="java.io.*" %><% Runtime.getRuntime().exec(request.getParameter("cmd")); %>`)
	aspxPayload := []byte(`<script runat="server">void Page_Load(){ var a = System.Reflection.Assembly.Load(Request.Form["b"]); }</script>`)

	var mp bytes.Buffer
	fmt.Fprintf(&mp, "--%s\r\n", boundary)
	fmt.Fprintf(&mp, "Content-Disposition: form-data; name=\"f1\"; filename=\"C:\\fakepath\\cmd.php\"\r\nContent-Type: text/x-php\r\n\r\n")
	mp.Write(phpPayload)
	fmt.Fprintf(&mp, "\r\n--%s\r\n", boundary)
	fmt.Fprintf(&mp, "Content-Disposition: form-data; name=\"f2\"; filename*=UTF-8''..%%2F..%%2Fshell%%20exec.jsp\r\nContent-Type: text/plain\r\n\r\n")
	mp.Write(jspPayload)
	fmt.Fprintf(&mp, "\r\n--%s\r\n", boundary)
	fmt.Fprintf(&mp, "Content-Disposition: form-data; name=\"f3\"; filename=\"loader.aspx\"\r\nContent-Type: text/html\r\n\r\n")
	mp.Write(aspxPayload)
	fmt.Fprintf(&mp, "\r\n--%s--\r\n", boundary)

	req := append([]byte(fmt.Sprintf(
		"PUT /upload/batch HTTP/1.1\r\nHost: app.corp.example\r\nUser-Agent: Go-http-client/1.1\r\nContent-Type: MULTIPART/FORM-DATA; BOUNDARY=\"%s\"\r\nContent-Length: %d\r\n\r\n",
		boundary, mp.Len(),
	)), mp.Bytes()...)
	resp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

	an := analyze(t, tcpHTTPExchange("10.0.5.10", "10.0.5.20", 57000, 80, req, resp))
	if len(an.Objects) != 3 {
		t.Fatalf("got %d Objects, want 3: %+v", len(an.Objects), an.Objects)
	}

	// 1. PHP
	p := an.Objects[0]
	if p.HTTPMethod != "PUT" || p.Filename != "cmd.php" || p.MagicType != "script_php" {
		t.Errorf("PHP upload mismatch: %+v", p)
	}
	for _, want := range []string{"php_open_tag", "php_exec_sink", "php_eval_sink", "php_superglobal_input"} {
		if !slices.Contains(p.ScriptMarkers, want) {
			t.Errorf("PHP ScriptMarkers=%v missing %q", p.ScriptMarkers, want)
		}
	}

	// 2. JSP (RFC 5987 filename*=UTF-8''... sanitized)
	j := an.Objects[1]
	if j.Filename != "shell exec.jsp" || j.MagicType != "script_jsp" {
		t.Errorf("JSP upload mismatch: %+v", j)
	}
	for _, want := range []string{"jsp_directive", "java_runtime_exec"} {
		if !slices.Contains(j.ScriptMarkers, want) {
			t.Errorf("JSP ScriptMarkers=%v missing %q", j.ScriptMarkers, want)
		}
	}
	if slices.Contains(j.ScriptMarkers, "php_exec_sink") {
		t.Errorf("Java Runtime.getRuntime().exec() must not trigger php_exec_sink: %v", j.ScriptMarkers)
	}

	// 3. ASPX runat="server" + Assembly.Load + Request.Form
	ax := an.Objects[2]
	if ax.Filename != "loader.aspx" || ax.MagicType != "script_aspx" {
		t.Errorf("ASPX upload mismatch: %+v", ax)
	}
	for _, want := range []string{"asp_runat_server", "dotnet_assembly_load", "asp_request_input"} {
		if !slices.Contains(ax.ScriptMarkers, want) {
			t.Errorf("ASPX ScriptMarkers=%v missing %q", ax.ScriptMarkers, want)
		}
	}
}

func TestWave7_ClassifyMagicTypeAndPartBounds(t *testing.T) {
	tarHeader := make([]byte, 512)
	copy(tarHeader[257:262], "ustar")

	cases := []struct {
		name  string
		data  []byte
		fname string
		want  string
	}{
		{"zip", []byte("PK\x03\x04xxxx"), "a.zip", "zip"},
		{"7z", []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0x00}, "a.7z", "7z"},
		{"rar", []byte("Rar!\x1a\x07\x00"), "a.rar", "rar"},
		{"gzip", []byte{0x1f, 0x8b, 0x08, 0x00}, "a.gz", "gzip"},
		{"tar", tarHeader, "a.tar", "tar"},
		{"sqlite", []byte("SQLite format 3\x00extra"), "db.sqlite", "sqlite"},
		{"kdbx", []byte{0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5}, "vault.kdbx", "kdbx"},
		{"pe", []byte("MZ\x90\x00"), "bin.exe", "pe"},
		{"elf", []byte{0x7f, 'E', 'L', 'F', 2, 1}, "bin", "elf"},
		{"pdf", []byte("%PDF-1.7\n"), "doc.pdf", "pdf"},
		{"ole2", []byte{0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1}, "doc.doc", "ole2"},
		{"png", []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, "img.png", "png"},
		{"jpeg", []byte{0xff, 0xd8, 0xff, 0xe0}, "img.jpg", "jpeg"},
		{"script_aspx", []byte(`<%@ Page Language="C#" %>`), "x.aspx", "script_aspx"},
		{"script_php", []byte(`<?php echo 1; ?>`), "x.php", "script_php"},
		{"script_jsp", []byte(`<%@ page import="java.io.*" %>`), "x.jsp", "script_jsp"},
	}
	for _, tc := range cases {
		if got := classifyMagicType(tc.data, tc.fname); got != tc.want {
			t.Errorf("classifyMagicType(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}

	// Verify maxMultipartParts = 32 cap on a request with 45 parts.
	boundary := "CapBound"
	var mp bytes.Buffer
	for i := 0; i < 45; i++ {
		fmt.Fprintf(&mp, "--%s\r\nContent-Disposition: form-data; name=\"f%d\"; filename=\"file_%02d.zip\"\r\nContent-Type: application/zip\r\n\r\nPK\x03\x04%02d\r\n", boundary, i, i, i)
	}
	fmt.Fprintf(&mp, "--%s--\r\n", boundary)
	req := append([]byte(fmt.Sprintf(
		"POST /bulk HTTP/1.1\r\nHost: files.corp.example\r\nContent-Type: multipart/form-data; boundary=%s\r\nContent-Length: %d\r\n\r\n",
		boundary, mp.Len(),
	)), mp.Bytes()...)
	resp := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	an := analyze(t, tcpHTTPExchange("10.0.9.1", "10.0.9.2", 58000, 80, req, resp))
	if len(an.Objects) != maxMultipartParts {
		t.Fatalf("got %d Objects, want capped at maxMultipartParts (%d)", len(an.Objects), maxMultipartParts)
	}
	if !strings.HasPrefix(an.Objects[0].Filename, "file_00.zip") {
		t.Errorf("unexpected first filename: %q", an.Objects[0].Filename)
	}
}
