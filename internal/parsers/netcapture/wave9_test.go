package netcapture

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWave9_HTTPResponseBodyPreview(t *testing.T) {
	type step = struct {
		fromClient bool
		dt         time.Duration
		payload    []byte
	}

	jsonResp := `{"jsonrpc":"2.0","id":7,"result":{"token_scope":"read","ok":true}}`
	xmlResp := `<?xml version="1.0"?><reply><code>200</code><msg>accepted</msg></reply>`
	peBody := append([]byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"), bytes.Repeat([]byte{0x00, 0x90, 0xcc, 0xfe}, 24)...)
	gzBody := []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xab, 0x56, 0xca, 0x4c, 0x51, 0xb2, 0x32, 0xac, 0x05, 0x00}

	var all []frame
	// 1. JSON API response
	jsonReq := `{"jsonrpc":"2.0","id":7}`
	all = append(all, makeTestTCPFlow("10.20.1.5", "10.20.1.10", 54001, 8080, t0, []step{
		{true, 10 * time.Millisecond, []byte(fmt.Sprintf("POST /api/rpc HTTP/1.1\r\nHost: api.internal\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(jsonReq), jsonReq))},
		{false, 20 * time.Millisecond, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(jsonResp), jsonResp))},
	})...)

	// 2. XML API response
	all = append(all, makeTestTCPFlow("10.20.1.5", "10.20.1.11", 54002, 80, t0.Add(time.Second), []step{
		{true, 10 * time.Millisecond, []byte("GET /status.xml HTTP/1.1\r\nHost: status.internal\r\n\r\n")},
		{false, 20 * time.Millisecond, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: %d\r\n\r\n%s", len(xmlResp), xmlResp))},
	})...)

	// 3. Binary PE download
	all = append(all, makeTestTCPFlow("10.20.1.5", "10.20.1.12", 54003, 80, t0.Add(2*time.Second), []step{
		{true, 10 * time.Millisecond, []byte("GET /bin/agent.exe HTTP/1.1\r\nHost: dl.internal\r\n\r\n")},
		{false, 20 * time.Millisecond, append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(peBody))), peBody...)},
	})...)

	// 4. Gzipped JSON response
	all = append(all, makeTestTCPFlow("10.20.1.5", "10.20.1.13", 54004, 80, t0.Add(3*time.Second), []step{
		{true, 10 * time.Millisecond, []byte("GET /api/compressed HTTP/1.1\r\nHost: api.internal\r\n\r\n")},
		{false, 20 * time.Millisecond, append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n", len(gzBody))), gzBody...)},
	})...)

	pcapPath := filepath.Join(t.TempDir(), "wave9_http_resp.pcap")
	if err := os.WriteFile(pcapPath, capture(all), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := New().Parse(pcapPath)
	if err != nil {
		t.Fatal(err)
	}

	webEvs := ofType(res.Events, model.EventWebRequest)
	byURI := map[string]model.Event{}
	for _, ev := range webEvs {
		byURI[ev.Extra["uri"]] = ev
	}

	if ev, ok := byURI["/api/rpc"]; !ok || ev.Extra["http_response_body"] != jsonResp {
		t.Errorf("/api/rpc http_response_body = %q, want %q", ev.Extra["http_response_body"], jsonResp)
	}
	if ev, ok := byURI["/status.xml"]; !ok || ev.Extra["http_response_body"] != xmlResp {
		t.Errorf("/status.xml http_response_body = %q, want %q", ev.Extra["http_response_body"], xmlResp)
	}
	if ev, ok := byURI["/bin/agent.exe"]; !ok {
		t.Fatalf("missing /bin/agent.exe web_request event")
	} else if got, present := ev.Extra["http_response_body"]; present || got != "" {
		t.Errorf("/bin/agent.exe expected no http_response_body for PE binary, got %q", got)
	}
	if ev, ok := byURI["/api/compressed"]; !ok {
		t.Fatalf("missing /api/compressed web_request event")
	} else if got, present := ev.Extra["http_response_body"]; present || got != "" {
		t.Errorf("/api/compressed expected no http_response_body for gzipped response, got %q", got)
	}
}
