package netcapture

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
)

func makeTestFlaskCookie(t *testing.T, jsonPayload string, compress bool) string {
	t.Helper()
	raw := []byte(jsonPayload)
	prefix := ""
	if compress {
		var zb bytes.Buffer
		zw := zlib.NewWriter(&zb)
		if _, err := zw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		raw = zb.Bytes()
		prefix = "."
	}
	seg0 := base64.RawURLEncoding.EncodeToString(raw)
	seg1 := base64.RawURLEncoding.EncodeToString([]byte{0x66, 0x20, 0x10, 0x05})
	seg2 := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0xcd}, 20))
	return prefix + seg0 + "." + seg1 + "." + seg2
}

func makeTestTCPFlow(src, dst string, sp, dp uint16, start time.Time, steps []struct {
	fromClient bool
	dt         time.Duration
	payload    []byte
}) []frame {
	var fr []frame
	cseq, sseq := uint32(1000), uint32(5000)
	fr = append(fr,
		frame{start, ipv4(src, dst, 6, tcp(sp, dp, cseq, 0, 0x02, nil))},
		frame{start.Add(time.Millisecond), ipv4(dst, src, 6, tcp(dp, sp, sseq, cseq+1, 0x12, nil))},
		frame{start.Add(2 * time.Millisecond), ipv4(src, dst, 6, tcp(sp, dp, cseq+1, sseq+1, 0x10, nil))},
	)
	cseq++
	sseq++
	for _, st := range steps {
		ts := start.Add(st.dt)
		if st.fromClient {
			fr = append(fr, frame{ts, ipv4(src, dst, 6, tcp(sp, dp, cseq, sseq, 0x18, st.payload))})
			cseq += uint32(len(st.payload))
		} else {
			fr = append(fr, frame{ts, ipv4(dst, src, 6, tcp(dp, sp, sseq, cseq, 0x18, st.payload))})
			sseq += uint32(len(st.payload))
		}
	}
	return fr
}

func encodeTestUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

func wrapTestTDS(pktType byte, body []byte) []byte {
	hdr := make([]byte, 8)
	hdr[0] = pktType
	hdr[1] = 0x01 // EOM
	binary.BigEndian.PutUint16(hdr[2:4], uint16(8+len(body)))
	hdr[6] = 1
	return append(hdr, body...)
}

func TestParse_HTTPFlaskSessionAndPOSTBody(t *testing.T) {
	uncomp := makeTestFlaskCookie(t, `{"_user_id":1,"user_id":1}`, false)
	comp := makeTestFlaskCookie(t, `{"_user_id":"admin","locale":"en","_fresh":true}`, true)

	body1 := `{"sql":"SELECT 1; EXEC xp_cmdshell 'whoami'"}`
	req1 := []byte(fmt.Sprintf(
		"POST /superset/sqllab/ HTTP/1.1\r\n"+
			"Host: 10.10.1.50:8088\r\n"+
			"User-Agent: python-requests/2.31.0\r\n"+
			"Cookie: session=%s\r\n"+
			"Content-Type: application/json\r\n"+
			"Content-Length: %d\r\n\r\n%s",
		uncomp, len(body1), body1,
	))
	resp1 := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")

	body2 := "username=admin&provider=db"
	req2 := []byte(fmt.Sprintf(
		"POST /api/v1/security/login HTTP/1.1\r\n"+
			"Host: bi.corp.local:8088\r\n"+
			"User-Agent: SupersetExploit/1.0\r\n"+
			"Cookie: session=%s\r\n"+
			"Content-Type: application/x-www-form-urlencoded\r\n"+
			"Content-Length: %d\r\n\r\n%s",
		comp, len(body2), body2,
	))
	resp2 := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")

	var frames []frame
	frames = append(frames, makeTestTCPFlow("198.51.100.9", "10.10.1.50", 54001, 8088, t0, []struct {
		fromClient bool
		dt         time.Duration
		payload    []byte
	}{
		{true, 10 * time.Millisecond, req1},
		{false, 20 * time.Millisecond, resp1},
	})...)
	frames = append(frames, makeTestTCPFlow("198.51.100.9", "10.10.1.50", 54002, 8088, t0.Add(time.Second), []struct {
		fromClient bool
		dt         time.Duration
		payload    []byte
	}{
		{true, 10 * time.Millisecond, req2},
		{false, 20 * time.Millisecond, resp2},
	})...)

	ev := parse(t, frames)
	web := ofType(ev, model.EventWebRequest)
	if len(web) != 2 {
		t.Fatalf("got %d web_request events, want 2", len(web))
	}

	e0 := web[0]
	for k, want := range map[string]string{
		"http_host":          "10.10.1.50:8088",
		"user_agent":         "python-requests/2.31.0",
		"http_request_body":  body1,
		"http_flask_session": "true",
		"cookie_compressed":  "false",
		"cookie_user_id":     "1",
	} {
		if e0.Extra[k] != want {
			t.Errorf("e0 Extra[%s]=%q, want %q", k, e0.Extra[k], want)
		}
	}
	if !strings.Contains(e0.Extra["cookie_payload_preview"], `"_user_id":1`) {
		t.Errorf("e0 cookie_payload_preview=%q", e0.Extra["cookie_payload_preview"])
	}
	if !strings.Contains(e0.Extra["cve_hint"], "CVE-2023-27524") {
		t.Errorf("e0 cve_hint=%q", e0.Extra["cve_hint"])
	}

	e1 := web[1]
	for k, want := range map[string]string{
		"http_host":          "bi.corp.local:8088",
		"user_agent":         "SupersetExploit/1.0",
		"http_request_body":  body2,
		"http_flask_session": "true",
		"cookie_compressed":  "true",
		"cookie_user_id":     "admin",
	} {
		if e1.Extra[k] != want {
			t.Errorf("e1 Extra[%s]=%q, want %q", k, e1.Extra[k], want)
		}
	}
	if !strings.Contains(e1.Extra["cve_hint"], "CVE-2023-27524") {
		t.Errorf("e1 cve_hint=%q", e1.Extra["cve_hint"])
	}
}

func TestParse_TDSSQLBatchXPCmdshell(t *testing.T) {
	// TDS 7.2+ ALL_HEADERS (22 bytes TransactionDescriptor) + UTF-16LE SQLBatch
	var allHdr bytes.Buffer
	_ = binary.Write(&allHdr, binary.LittleEndian, uint32(22))
	_ = binary.Write(&allHdr, binary.LittleEndian, uint32(18))
	_ = binary.Write(&allHdr, binary.LittleEndian, uint16(0x0002))
	allHdr.Write(make([]byte, 8))
	_ = binary.Write(&allHdr, binary.LittleEndian, uint32(1))

	sqlStmt := `EXEC xp_cmdshell 'dir C:\'`
	batchPkt := wrapTestTDS(0x01, append(allHdr.Bytes(), encodeTestUTF16LE(sqlStmt)...))

	tExec := t0.Add(42 * time.Second)
	frames := makeTestTCPFlow("10.0.0.5", "10.0.0.20", 55100, 1433, t0, []struct {
		fromClient bool
		dt         time.Duration
		payload    []byte
	}{
		{true, 42 * time.Second, batchPkt},
	})

	ev := parse(t, frames)
	var found *model.Event
	for i := range ev {
		if ev[i].Extra["tds_packet_type"] == "sql_batch" {
			found = &ev[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("expected TDS sql_batch event, got events: %+v", ev)
	}
	if !found.Timestamp.Equal(tExec) {
		t.Errorf("TDS Timestamp=%v, want exact packet UTC %v", found.Timestamp, tExec)
	}
	if found.CommandLine != `dir C:\` {
		t.Errorf("TDS CommandLine=%q, want %q", found.CommandLine, `dir C:\`)
	}
	if found.Extra["tds_sql_query"] != sqlStmt {
		t.Errorf("TDS tds_sql_query=%q, want %q", found.Extra["tds_sql_query"], sqlStmt)
	}
	if found.Extra["mssql_xp_cmdshell"] != "true" {
		t.Errorf("TDS mssql_xp_cmdshell=%q, want true", found.Extra["mssql_xp_cmdshell"])
	}
	if !strings.Contains(found.Extra["mssql_attack_patterns"], "xp_cmdshell") {
		t.Errorf("TDS mssql_attack_patterns=%q", found.Extra["mssql_attack_patterns"])
	}
}

func TestParse_CleartextReverseShellEventsAndNegatives(t *testing.T) {
	tWin := t0.Add(5 * time.Second)
	winFrames := makeTestTCPFlow("10.0.0.30", "198.51.100.77", 56001, 4444, t0, []struct {
		fromClient bool
		dt         time.Duration
		payload    []byte
	}{
		{true, 5 * time.Second, []byte("Microsoft Windows [Version 10.0.19045.4046]\r\n(c) Microsoft Corporation. All rights reserved.\r\n\r\nC:\\Users\\analyst>")},
		{false, 6 * time.Second, []byte("whoami\r\nnet user\r\n")},
		{true, 7 * time.Second, []byte("corp\\analyst\r\n\r\nC:\\Users\\analyst>")},
	})

	tLin := t0.Add(15 * time.Second)
	linFrames := makeTestTCPFlow("10.0.0.31", "198.51.100.77", 56002, 9001, t0.Add(10*time.Second), []struct {
		fromClient bool
		dt         time.Duration
		payload    []byte
	}{
		{true, 5 * time.Second, []byte("/bin/sh: 0: can't access tty; job control turned off\nroot@web01:/var/www# ")},
		{false, 6 * time.Second, []byte("id\nls /etc/passwd\n")},
		{true, 7 * time.Second, []byte("uid=0(root) gid=0(root) groups=0(root)\n/etc/passwd\nroot@web01:/var/www# ")},
	})

	// Negative: normal HTTP stream containing shell strings must NOT emit tcp_reverse_shell
	httpFramesList := makeTestTCPFlow("10.0.0.32", "203.0.113.80", 56003, 80, t0.Add(30*time.Second), []struct {
		fromClient bool
		dt         time.Duration
		payload    []byte
	}{
		{true, 10 * time.Millisecond, []byte("GET /blog HTTP/1.1\r\nHost: blog.example\r\n\r\n")},
		{false, 20 * time.Millisecond, []byte("HTTP/1.1 200 OK\r\nContent-Length: 58\r\n\r\nMicrosoft Windows [Version 10.0]\nuid=0(root) gid=0(root)\n")},
	})

	var all []frame
	all = append(all, winFrames...)
	all = append(all, linFrames...)
	all = append(all, httpFramesList...)

	ev := parse(t, all)

	// Verify unique source references across all emitted events.
	seenRef := map[string]bool{}
	for _, e := range ev {
		if seenRef[e.SourceReference] {
			t.Errorf("duplicate source reference %q", e.SourceReference)
		}
		seenRef[e.SourceReference] = true
	}

	shells := ofType(ev, "tcp_reverse_shell")
	if len(shells) != 2 {
		t.Fatalf("got %d tcp_reverse_shell events, want 2: %+v", len(shells), shells)
	}

	w := shells[0]
	if !w.Timestamp.Equal(tWin) {
		t.Errorf("win Timestamp=%v, want %v", w.Timestamp, tWin)
	}
	if w.NetworkSource != "10.0.0.30" || w.NetworkDest != "198.51.100.77" || w.NetworkDestPort != 4444 {
		t.Errorf("win endpoints %s -> %s:%d", w.NetworkSource, w.NetworkDest, w.NetworkDestPort)
	}
	if w.Extra["shell_os_hint"] != "windows" || w.Extra["cleartext_reverse_shell"] != "true" {
		t.Errorf("win extras: %v", w.Extra)
	}
	if !strings.Contains(w.Extra["shell_banner"], "Microsoft Windows [Version") {
		t.Errorf("win banner=%q", w.Extra["shell_banner"])
	}
	if !strings.Contains(w.CommandLine, "whoami") || !strings.Contains(w.Extra["shell_commands_sample"], "net user") {
		t.Errorf("win cmd=%q sample=%q", w.CommandLine, w.Extra["shell_commands_sample"])
	}

	l := shells[1]
	if !l.Timestamp.Equal(tLin) {
		t.Errorf("linux Timestamp=%v, want %v", l.Timestamp, tLin)
	}
	if l.NetworkSource != "10.0.0.31" || l.NetworkDest != "198.51.100.77" || l.NetworkDestPort != 9001 {
		t.Errorf("linux endpoints %s -> %s:%d", l.NetworkSource, l.NetworkDest, l.NetworkDestPort)
	}
	if l.Extra["shell_os_hint"] != "linux" || l.Extra["cleartext_reverse_shell"] != "true" {
		t.Errorf("linux extras: %v", l.Extra)
	}
	if !strings.Contains(l.Extra["shell_banner"], "/bin/sh:") {
		t.Errorf("linux banner=%q", l.Extra["shell_banner"])
	}
	if !strings.Contains(l.CommandLine, "id") || !strings.Contains(l.Extra["shell_commands_sample"], "ls /etc/passwd") {
		t.Errorf("linux cmd=%q sample=%q", l.CommandLine, l.Extra["shell_commands_sample"])
	}
}
