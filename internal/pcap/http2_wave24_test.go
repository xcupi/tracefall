package pcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestHTTP2DataPreviewRangeAndDisclosure(t *testing.T) {
	makeFrame := func(ftype, flags byte, sid uint32, payload []byte) []byte {
		hdr := make([]byte, 9)
		hdr[0] = byte(len(payload) >> 16)
		hdr[1] = byte(len(payload) >> 8)
		hdr[2] = byte(len(payload))
		hdr[3] = ftype
		hdr[4] = flags
		binary.BigEndian.PutUint32(hdr[5:9], sid)
		return append(hdr, payload...)
	}
	litHeader := func(idx byte, val string) []byte {
		var b []byte
		if idx < 15 {
			b = append(b, idx)
		} else {
			b = append(b, 0x0f, idx-15)
		}
		b = append(b, byte(len(val)))
		b = append(b, []byte(val)...)
		return b
	}

	// Stream 1: POST /api/status with JSON request body and benign JSON response.
	var c1 []byte
	c1 = append(c1, 0x83) // :method POST (static 3)
	c1 = append(c1, litHeader(4, "/api/status")...)
	c1 = append(c1, litHeader(1, "portal.corp.example")...)

	var s1 []byte
	s1 = append(s1, 0x88) // :status 200 (static 8)
	s1 = append(s1, litHeader(31, "application/json")...)

	// Stream 3: GET /index.html with multi-range header (206 multipart/byteranges OOB read leaking web.config after NUL padding).
	var c3 []byte
	c3 = append(c3, 0x82) // :method GET (static 2)
	c3 = append(c3, 0x85) // :path /index.html (static 5)
	c3 = append(c3, litHeader(1, "portal.corp.example")...)
	c3 = append(c3, litHeader(50, "bytes=4096-,1024-")...) // static 50 = range

	var s3 []byte
	s3 = append(s3, 0x8a) // :status 206 (static 10)
	s3 = append(s3, litHeader(31, "multipart/byteranges; boundary=BOUND")...)

	// Padded DATA frame on stream 1 request.
	reqJSON := []byte(`{"service":"inventory","action":"ping"}`)
	paddedReq := append([]byte{4}, reqJSON...)
	paddedReq = append(paddedReq, 0, 0, 0, 0)

	// Server DATA on stream 3: HTML fragment + 512 NUL bytes + leaked XML web.config.
	var leakPayload bytes.Buffer
	leakPayload.WriteString("--BOUND\r\nContent-Type: text/html\r\n\r\n<html><body>Portal Home</body></html>")
	leakPayload.Write(bytes.Repeat([]byte{0x00}, 512))
	leakPayload.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n  <appSettings>\n    <add key=\"ExportDir\" value=\"C:\\ProgramData\\Corp\\Exports\" />\n  </appSettings>\n</configuration>\n")

	var cPlain, sPlain []byte
	cPlain = append(cPlain, http2ClientPreface...)
	cPlain = append(cPlain, makeFrame(0x1, 0x4, 1, c1)...)
	cPlain = append(cPlain, makeFrame(0x0, 0x8|0x1, 1, paddedReq)...)
	cPlain = append(cPlain, makeFrame(0x1, 0x5, 3, c3)...)

	sPlain = append(sPlain, makeFrame(0x1, 0x4, 1, s1)...)
	sPlain = append(sPlain, makeFrame(0x0, 0x1, 1, []byte(`{"ok":true}`))...)
	sPlain = append(sPlain, makeFrame(0x1, 0x4, 3, s3)...)
	sPlain = append(sPlain, makeFrame(0x0, 0x1, 3, leakPayload.Bytes())...)

	a := &analyzer{lim: DefaultLimits(), an: &Analysis{}}
	f := &flow{
		first:  time.Date(2026, 6, 15, 10, 0, 0, 0, time.UTC),
		client: endpoint{ip: netip.MustParseAddr("198.51.100.25"), port: 51234},
		server: endpoint{ip: netip.MustParseAddr("10.20.30.40"), port: 443},
	}
	a.parseHTTP2Buffers(f, cPlain, sPlain, true)

	if len(a.an.HTTP2) != 2 {
		t.Fatalf("got %d HTTP/2 records, want 2", len(a.an.HTTP2))
	}

	r1 := a.an.HTTP2[0]
	if r1.RequestBodyPreview != string(reqJSON) {
		t.Errorf("stream 1 RequestBodyPreview = %q, want %q", r1.RequestBodyPreview, string(reqJSON))
	}
	if r1.ResponsePreview != `{"ok":true}` {
		t.Errorf("stream 1 ResponsePreview = %q, want %q", r1.ResponsePreview, `{"ok":true}`)
	}
	if r1.DisclosurePreview != "" || r1.NullByteCount != 0 {
		t.Errorf("benign stream 1 should have no disclosure/NULs, got disclosure=%q nulls=%d", r1.DisclosurePreview, r1.NullByteCount)
	}

	r3 := a.an.HTTP2[1]
	if r3.Status != "206" || r3.RangeHeader != "bytes=4096-,1024-" {
		t.Errorf("stream 3 headers = (status=%q range=%q), want (206, bytes=4096-,1024-)", r3.Status, r3.RangeHeader)
	}
	if !strings.Contains(r3.ContentType, "multipart/byteranges") {
		t.Errorf("stream 3 ContentType = %q, want multipart/byteranges", r3.ContentType)
	}
	if r3.NullByteCount != 512 {
		t.Errorf("stream 3 NullByteCount = %d, want 512", r3.NullByteCount)
	}
	if !strings.Contains(r3.DisclosurePreview, "<configuration>") || !strings.Contains(r3.DisclosurePreview, `ExportDir`) {
		t.Errorf("stream 3 DisclosurePreview = %q, want leaked XML configuration snippet", r3.DisclosurePreview)
	}
	if !strings.Contains(r3.ResponsePreview, "Portal Home") {
		t.Errorf("stream 3 ResponsePreview = %q, want leading HTML preview", r3.ResponsePreview)
	}
}

func TestReverseShellOutputSampleCapture(t *testing.T) {
	ts := time.Date(2026, 6, 15, 10, 5, 0, 0, time.UTC)
	var victimOut, attackerCmd revShellDir
	victimPayload := "Microsoft Windows [Version 10.0.20348.2031]\r\n(c) Microsoft Corporation. All rights reserved.\r\n\r\nC:\\Windows\\System32>whoami\r\n\x1b[32mnt authority\\system\x1b[0m\r\n\r\nC:\\Windows\\System32>sqlcmd -Q \"SELECT COUNT(*) FROM Records\"\r\n-----------\r\n        120\r\n"
	victimOut.append(100, ts, []byte(victimPayload))
	attackerCmd.append(200, ts.Add(time.Second), []byte("whoami\r\nsqlcmd -Q \"SELECT COUNT(*) FROM Records\"\r\n"))

	m := matchShellOrientation(&victimOut, &attackerCmd)
	if m.score < 2 || m.osHint != "windows" {
		t.Fatalf("unexpected shell match: %+v", m)
	}
	if !strings.Contains(m.output, "nt authority\\system") || !strings.Contains(m.output, "120") {
		t.Errorf("expected cleaned stdout containing command output, got %q", m.output)
	}
	if strings.Contains(m.output, "\x1b[") {
		t.Errorf("expected ANSI escape sequences stripped from output, got %q", m.output)
	}
	if len(m.output) > maxRevShellOutputBytes {
		t.Errorf("output exceeded cap: %d > %d", len(m.output), maxRevShellOutputBytes)
	}
}
