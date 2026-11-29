package webaccess

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetect_ByName(t *testing.T) {
	p := New()
	for _, ok := range []string{
		"access.log", "access_log", "site-access.log", "other_vhosts_access.log",
		"access.log.1", "ACCESS.LOG", `[root]\var\log\apache2\access.log`,
		"conf_access_log.2024-01-25.log", "localhost_access_log.2024-01-25.txt",
		"tomcat_access_log.txt",
	} {
		if !p.Detect(ok) {
			t.Errorf("Detect(%q) = false", ok)
		}
	}
	for _, no := range []string{"access", "access.log.gz", "access.log.bz2", "error.log", "accessibility.log", "access.log.bak", "auth.log"} {
		if p.Detect(no) {
			t.Errorf("Detect(%q) = true", no)
		}
	}
}

func TestDetectContent_NeedsAWholeFirstLineInTheLayout(t *testing.T) {
	p := New()
	good := "198.51.100.4 - - [19/Apr/2010:06:36:15 -0700] \"GET / HTTP/1.1\" 200 12\nrest"
	if !p.DetectContent([]byte(good)) {
		t.Error("a Common Log Format first line should be recognised")
	}
	if p.DetectContent([]byte("198.51.100.4 - - [19/Apr/2010:06:36:15 -0700] \"GET / HTTP/1.1\" 200 12")) {
		t.Error("a header with no line end may be cut mid-line; do not judge it")
	}
	if p.DetectContent([]byte("Mar 20 11:26:22 host01 sshd[1]: Failed password for alice\nrest")) {
		t.Error("syslog is not an access log")
	}
}

func TestParse_CombinedWithTrailingFields(t *testing.T) {
	body := `203.0.113.7 - alice [19/Apr/2010:06:36:15 -0700] "GET /feed/?a=1 HTTP/1.1" 200 16605 "http://ref.example/" "Agent/1.0 (x)" C4nE4goAAQ4 3822005` + "\n"
	res, err := New().Parse(write(t, "access.log", body))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("events %d raw %d", len(res.Events), len(res.Raw))
	}
	e := res.Events[0]
	want := time.Date(2010, 4, 19, 13, 36, 15, 0, time.UTC)
	if !e.Timestamp.Equal(want) {
		t.Errorf("timestamp %v, want %v (06:36:15 at -0700 is 13:36:15 UTC)", e.Timestamp, want)
	}
	if e.EventType != model.EventWebRequest || e.NetworkSource != "203.0.113.7" || e.User != "alice" {
		t.Errorf("event %+v", e)
	}
	for k, v := range map[string]string{
		"method": "GET", "uri": "/feed/?a=1", "protocol": "HTTP/1.1", "status": "200", "bytes": "16605",
		"referrer": "http://ref.example/", "user_agent": "Agent/1.0 (x)", "trailing_fields": "C4nE4goAAQ4 3822005",
		"log_utc_offset": "-0700",
	} {
		if e.Extra[k] != v {
			t.Errorf("Extra[%s] = %q, want %q", k, e.Extra[k], v)
		}
	}
	if e.SourceReference != "line:1" {
		t.Errorf("reference %q", e.SourceReference)
	}
}

func TestParse_CommonFormatMalformedRequestAndUnparsedLines(t *testing.T) {
	body := "" +
		"198.51.100.4 - - [02/Jan/2020:00:00:01 +0000] \"-\" 408 -\n" +
		"not a log line at all\n" +
		"198.51.100.4 - - [02/Jan/2020:00:00:02 +0000] \"GET /a\\\"b HTTP/1.0\" 404 209\n" +
		"198.51.100.4 - - [31/Feb/2020:00:00:02 +0000] \"GET / HTTP/1.0\" 200 1\n"
	res, err := New().Parse(write(t, "access.log", body))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2 (a non-log line and an impossible date are not events)", len(res.Events))
	}
	if res.Events[0].Extra["uri"] != "-" || res.Events[0].Extra["status"] != "408" || res.Events[0].Extra["bytes"] != "" {
		t.Errorf("garbage request kept as text: %v", res.Events[0].Extra)
	}
	if res.Events[1].Extra["uri"] != `/a"b` {
		t.Errorf("escaped quote: %q", res.Events[1].Extra["uri"])
	}
	if res.Events[0].Extra["unparsed_lines"] != "2" {
		t.Errorf("unparsed_lines = %q, want 2", res.Events[0].Extra["unparsed_lines"])
	}
}

func TestParse_AFileOfAnotherFormatYieldsNothing(t *testing.T) {
	res, err := New().Parse(write(t, "access.log", "[Tue Apr 20 00:00:35 2010] [error] [client 203.0.113.9] request failed\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("an error-log line must not become a request: %d events", len(res.Events))
	}
}

func TestDetectContent_LeadingBlankLinesAndBOM(t *testing.T) {
	p := New()
	entry := `192.0.2.10 - - [01/Apr/2025:11:37:17 +0000] "GET / HTTP/1.1" 200 8486 "-" "Mozilla/5.0 (X11; Linux x86_64)"` + "\n"

	for _, tc := range []struct {
		name   string
		header []byte
		want   bool
	}{
		{"single leading LF", []byte("\n" + entry), true},
		{"multiple leading CRLF and spaces", []byte("\r\n   \r\n\t\n" + entry), true},
		{"UTF-8 BOM directly before entry", append([]byte{0xEF, 0xBB, 0xBF}, []byte(entry)...), true},
		{"UTF-8 BOM followed by blank lines", append([]byte{0xEF, 0xBB, 0xBF}, []byte("\r\n\n"+entry)...), true},
		{"valid entry within first 10 non-empty lines", []byte("# rotated header\n# note\n" + entry), true},
		{"valid entry after 10 non-empty non-matching lines", []byte("1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n" + entry), false},
		{"blank lines only", []byte("\n\r\n   \n\t\r\n"), false},
		{"binary with NUL byte", append([]byte{0x7f, 'E', 'L', 'F', 0x00, '\n'}, []byte(entry)...), false},
		{"non-access-log text", []byte("\n{\"level\":\"info\",\"msg\":\"started\"}\n<html><body>ok</body></html>\n"), false},
		{"leading blank line then truncated entry without newline", []byte("\n" + entry[:len(entry)-1]), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.DetectContent(tc.header); got != tc.want {
				t.Errorf("DetectContent(%s) = %v, want %v", tc.name, got, tc.want)
			}
			if got := p.ConfirmContent(tc.header); got != tc.want {
				t.Errorf("ConfirmContent(%s) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestParse_LeadingBlankLinesAndBOM(t *testing.T) {
	p := New()
	body := "\uFEFF\r\n\n" +
		`192.0.2.10 - - [01/Apr/2025:11:37:17 +0000] "GET / HTTP/1.1" 200 8486 "-" "Mozilla/5.0"` + "\r\n" +
		"\n" +
		`192.0.2.11 - alice [01/Apr/2025:11:37:18 +0000] "POST /login HTTP/1.1" 302 0 "https://example.test/" "curl/8.5.0"` + "\n"

	res, err := p.Parse(write(t, "access.log", body))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}
	if res.Events[0].NetworkSource != "192.0.2.10" {
		t.Errorf("first NetworkSource = %q, want 192.0.2.10 (BOM must be stripped)", res.Events[0].NetworkSource)
	}
	if res.Events[0].SourceReference != "line:3" {
		t.Errorf("first SourceReference = %q, want line:3", res.Events[0].SourceReference)
	}
	if res.Events[1].SourceReference != "line:5" || res.Events[1].User != "alice" {
		t.Errorf("second event = %+v", res.Events[1])
	}

	// Also verify UTF-8 BOM directly attached to line 1 (no blank line) does not leak into NetworkSource.
	bomDirect := "\uFEFF" + `192.0.2.12 - - [01/Apr/2025:11:37:19 +0000] "GET /ok HTTP/1.1" 200 10` + "\n"
	res2, err := p.Parse(write(t, "bom-access.log", bomDirect))
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Events) != 1 || res2.Events[0].NetworkSource != "192.0.2.12" {
		t.Fatalf("BOM direct parse got %+v", res2.Events)
	}
}

func TestParse_ISO8601NodeAndTomcatAtlassianFormats(t *testing.T) {
	p := New()

	isoBody := "" +
		`2025-03-01T03:43:36.169Z ::ffff:172.18.10.1 302 "GET /common/signin" - "Mozilla/5.0 (X11; Linux x86_64)"` + "\n" +
		`2025-03-01T03:44:10.500+00:00 ::FFFF:198.51.100.7 200 "POST /api/login HTTP/1.1" 512 "https://app.example/signin" "curl/8.5.0"` + "\n"

	if !p.DetectContent([]byte(isoBody)) || !p.ConfirmContent([]byte(isoBody)) {
		t.Fatal("ISO-8601 access log failed content detection/confirmation")
	}
	resISO, err := p.Parse(write(t, "access.log", isoBody))
	if err != nil {
		t.Fatal(err)
	}
	if len(resISO.Events) != 2 {
		t.Fatalf("ISO events = %d, want 2", len(resISO.Events))
	}
	e0 := resISO.Events[0]
	wantTS0 := time.Date(2025, 3, 1, 3, 43, 36, 169000000, time.UTC)
	if !e0.Timestamp.Equal(wantTS0) || e0.NetworkSource != "172.18.10.1" || e0.Extra["status"] != "302" || e0.Extra["method"] != "GET" || e0.Extra["uri"] != "/common/signin" || e0.Extra["protocol"] != "" || e0.Extra["referrer"] != "" || e0.Extra["user_agent"] != "Mozilla/5.0 (X11; Linux x86_64)" {
		t.Errorf("ISO event 0 = %+v", e0)
	}
	e1 := resISO.Events[1]
	if e1.NetworkSource != "198.51.100.7" || e1.Extra["method"] != "POST" || e1.Extra["uri"] != "/api/login" || e1.Extra["protocol"] != "HTTP/1.1" || e1.Extra["bytes"] != "512" || e1.Extra["referrer"] != "https://app.example/signin" || e1.Extra["user_agent"] != "curl/8.5.0" {
		t.Errorf("ISO event 1 = %+v", e1)
	}

	tomcatBody := "" +
		`[25/Jan/2024:11:41:26 +0000] - http-nio-8090-exec-8 198.51.100.42 POST /template/aui/text-inline.vm HTTP/1.1 200 260ms 6909 - python-requests/2.28.2` + "\n" +
		`[25/Jan/2024:11:42:00 +0000] admin http-nio-8090-exec-9 ::ffff:203.0.113.15 GET /admin/pluginUpload.html HTTP/1.1 200 1234 https://ci.example/ Mozilla/5.0 (Windows NT 10.0)` + "\n"

	if !p.DetectContent([]byte(tomcatBody)) || !p.ConfirmContent([]byte(tomcatBody)) {
		t.Fatal("Tomcat/Atlassian access log failed content detection/confirmation")
	}
	resTC, err := p.Parse(write(t, "conf_access_log.2024-01-25.log", tomcatBody))
	if err != nil {
		t.Fatal(err)
	}
	if len(resTC.Events) != 2 {
		t.Fatalf("Tomcat events = %d, want 2", len(resTC.Events))
	}
	t0 := resTC.Events[0]
	wantTC0 := time.Date(2024, 1, 25, 11, 41, 26, 0, time.UTC)
	if !t0.Timestamp.Equal(wantTC0) || t0.User != "" || t0.NetworkSource != "198.51.100.42" || t0.Extra["method"] != "POST" || t0.Extra["uri"] != "/template/aui/text-inline.vm" || t0.Extra["protocol"] != "HTTP/1.1" || t0.Extra["status"] != "200" || t0.Extra["duration"] != "260ms" || t0.Extra["bytes"] != "6909" || t0.Extra["referrer"] != "" || t0.Extra["user_agent"] != "python-requests/2.28.2" {
		t.Errorf("Tomcat event 0 = %+v", t0)
	}
	t1 := resTC.Events[1]
	if t1.User != "admin" || t1.NetworkSource != "203.0.113.15" || t1.Extra["method"] != "GET" || t1.Extra["uri"] != "/admin/pluginUpload.html" || t1.Extra["bytes"] != "1234" || t1.Extra["referrer"] != "https://ci.example/" || t1.Extra["user_agent"] != "Mozilla/5.0 (Windows NT 10.0)" {
		t.Errorf("Tomcat event 1 = %+v", t1)
	}
}
