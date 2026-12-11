package netcapture

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func testBERWrap(tag byte, content []byte) []byte {
	out := []byte{tag}
	n := len(content)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n <= 0xff:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, content...)
}

func testBERInt(v int) []byte      { return testBERWrap(0x02, []byte{byte(v)}) }
func testBEROctet(s string) []byte { return testBERWrap(0x04, []byte(s)) }
func testBEREnum(v byte) []byte    { return testBERWrap(0x0A, []byte{v}) }
func testBERBool(v bool) []byte {
	if v {
		return testBERWrap(0x01, []byte{0xff})
	}
	return testBERWrap(0x01, []byte{0x00})
}

func testLDAPMsg(id int, opTag byte, body []byte) []byte {
	return testBERWrap(0x30, append(testBERInt(id), testBERWrap(opTag, body)...))
}

func testMySQLQuery(sql string) []byte {
	payload := append([]byte{0x03}, []byte(sql)...)
	n := len(payload)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), 0x00}, payload...)
}

func TestWave4_EndToEndNetcaptureEvents(t *testing.T) {
	type step = struct {
		fromClient bool
		dt         time.Duration
		payload    []byte
	}
	var all []frame

	// 1. SMTP folded headers + RFC 2231 split filename*0/filename*1
	smtpData := "EHLO mailer.corp.local\r\n" +
		"MAIL FROM:<ops@corp.local>\r\n" +
		"RCPT TO:<collector@example.org>\r\n" +
		"DATA\r\n" +
		"From: ops@corp.local\r\n" +
		"To: collector@example.org\r\n" +
		"Subject: Folded\r\n" +
		" Report\r\n" +
		"Content-Disposition: attachment;\r\n" +
		" filename*0=\"export_\";\r\n" +
		" filename*1=\"2026.tar.gz\"\r\n\r\n" +
		"body\r\n.\r\n"
	all = append(all, makeTestTCPFlow("10.0.0.10", "198.51.100.25", 51001, 25, t0, []step{
		{true, 10 * time.Millisecond, []byte(smtpData)},
	})...)

	// 2. LDAP Bind + Search + Modify on TCP/389
	bindBody := append(testBERInt(3), testBEROctet("cn=svc,dc=corp,dc=local")...)
	bindBody = append(bindBody, testBERWrap(0x80, []byte("BindSecretNeverLogged"))...)
	ldapBind := testLDAPMsg(1, 0x60, bindBody)

	var searchBody []byte
	searchBody = append(searchBody, testBEROctet("dc=corp,dc=local")...)
	searchBody = append(searchBody, testBEREnum(2)...)
	searchBody = append(searchBody, testBEREnum(0)...)
	searchBody = append(searchBody, testBERInt(0)...)
	searchBody = append(searchBody, testBERInt(0)...)
	searchBody = append(searchBody, testBERBool(false)...)
	searchBody = append(searchBody, testBERWrap(0x87, []byte("servicePrincipalName"))...)
	searchBody = append(searchBody, testBERWrap(0x30, testBEROctet("servicePrincipalName"))...)
	ldapSearch := testLDAPMsg(2, 0x63, searchBody)

	partAttr := testBERWrap(0x30, append(testBEROctet("userAccountControl"), testBERWrap(0x31, testBEROctet("4194304"))...))
	change := testBERWrap(0x30, append(testBEREnum(2), partAttr...))
	modBody := append(testBEROctet("CN=target,CN=Users,DC=corp,DC=local"), testBERWrap(0x30, change)...)
	ldapMod := testLDAPMsg(3, 0x66, modBody)

	all = append(all, makeTestTCPFlow("10.0.0.10", "10.0.0.2", 51002, 389, t0.Add(time.Second), []step{
		{true, 10 * time.Millisecond, ldapBind},
		{true, 20 * time.Millisecond, ldapSearch},
		{true, 30 * time.Millisecond, ldapMod},
	})...)

	// 3. MySQL COM_QUERY with INTO DUMPFILE + UNHEX + CREATE FUNCTION UDF on TCP/3306
	mysqlQ1 := testMySQLQuery("SELECT UNHEX('7f454c4602010100') INTO DUMPFILE '/usr/lib/mysql/plugin/mod.so'")
	mysqlQ2 := testMySQLQuery("CREATE FUNCTION exec_fn RETURNS INTEGER SONAME 'mod.so'")
	all = append(all, makeTestTCPFlow("10.0.0.10", "10.0.0.3", 51003, 3306, t0.Add(2*time.Second), []step{
		{true, 10 * time.Millisecond, mysqlQ1},
		{true, 20 * time.Millisecond, mysqlQ2},
	})...)

	// 4. TCP/53 reverse shell AND legitimate TCP/53 DNS
	all = append(all, makeTestTCPFlow("10.0.0.10", "198.51.100.53", 51004, 53, t0.Add(3*time.Second), []step{
		{true, 10 * time.Millisecond, []byte("/bin/sh: 0: can't access tty\nroot@node01:/# ")},
		{false, 20 * time.Millisecond, []byte("whoami\nuname -a\n")},
		{true, 30 * time.Millisecond, []byte("uid=0(root) gid=0(root)\nroot@node01:/# ")},
	})...)

	var dnsMsg bytes.Buffer
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(0x9001))
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(0x0100))
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(1))
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(0))
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(0))
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(0))
	dnsMsg.Write([]byte{3, 'n', 's', '1', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0})
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(1))
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(1))
	var tcpDNS bytes.Buffer
	_ = binary.Write(&tcpDNS, binary.BigEndian, uint16(dnsMsg.Len()))
	tcpDNS.Write(dnsMsg.Bytes())
	all = append(all, makeTestTCPFlow("10.0.0.10", "10.0.0.53", 51005, 53, t0.Add(4*time.Second), []step{
		{true, 10 * time.Millisecond, tcpDNS.Bytes()},
	})...)

	// 5a. HTTP POST with Spring4Shell/ProcessBuilder & php://input indicators + preview > 512 bytes
	postPayload := "class.module.classLoader.resources.context.parent=1&code=<?php system('id'); ?>&pad=" + strings.Repeat("Z", 700)
	reqPost := fmt.Sprintf("POST /run.php?src=php://input HTTP/1.1\r\nHost: app.example.org\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(postPayload), postPayload)
	all = append(all, makeTestTCPFlow("10.0.0.10", "203.0.113.20", 51006, 80, t0.Add(5*time.Second), []step{
		{true, 10 * time.Millisecond, []byte(reqPost)},
		{false, 20 * time.Millisecond, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")},
	})...)

	// 5b. HTTP large PNG POST (>= 64 KiB) + response delivering text-in-image masquerade (< 4096 bytes)
	largePNG := make([]byte, 66_000)
	copy(largePNG, []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})
	for i := 8; i < len(largePNG); i++ {
		largePNG[i] = byte((i*47 + 3) & 0xff)
	}
	reqBig := append([]byte(fmt.Sprintf("POST /upload/avatar.png HTTP/1.1\r\nHost: app.example.org\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n", len(largePNG))), largePNG...)
	fakeImgBody := "function stage(){ eval(atob('" + base64.StdEncoding.EncodeToString([]byte("powershell -nop -enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAFMAeQBzAHQAZQBtAC4ATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAA=")) + "')); }"
	respFakeImg := []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n%s", len(fakeImgBody), fakeImgBody))

	var bigSteps []step
	dt := 10 * time.Millisecond
	for off := 0; off < len(reqBig); off += 8192 {
		end := min(off+8192, len(reqBig))
		bigSteps = append(bigSteps, step{true, dt, reqBig[off:end]})
		dt += time.Millisecond
	}
	bigSteps = append(bigSteps, step{false, dt + 10*time.Millisecond, respFakeImg})
	all = append(all, makeTestTCPFlow("10.0.0.10", "203.0.113.21", 51007, 80, t0.Add(6*time.Second), bigSteps)...)

	// 5c. HTTP XOR-in-text/html + SQL dump download
	xorHTML := make([]byte, 1024)
	for i := range xorHTML {
		v := byte(i % 128)
		if v >= 0x20 {
			v += 0x60
		}
		xorHTML[i] = v
	}
	all = append(all, makeTestTCPFlow("10.0.0.10", "203.0.113.22", 51008, 80, t0.Add(7*time.Second), []step{
		{true, 10 * time.Millisecond, []byte("GET /static/page.html HTTP/1.1\r\nHost: web.example.org\r\n\r\n")},
		{false, 20 * time.Millisecond, append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n", len(xorHTML))), xorHTML...)},
	})...)

	sqlBody := strings.Repeat("INSERT INTO users VALUES (1, 'alice@corp.local');\n", 100)
	all = append(all, makeTestTCPFlow("10.0.0.10", "203.0.113.23", 51009, 80, t0.Add(8*time.Second), []step{
		{true, 10 * time.Millisecond, []byte("GET /export/dump.sql HTTP/1.1\r\nHost: db.example.org\r\n\r\n")},
		{false, 20 * time.Millisecond, []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/x-sql\r\nContent-Length: %d\r\n\r\n%s", len(sqlBody), sqlBody))},
	})...)

	ev := parse(t, all)

	// Verify unique SourceReference across all events
	seenRef := map[string]bool{}
	for _, e := range ev {
		if seenRef[e.SourceReference] {
			t.Errorf("duplicate SourceReference %q", e.SourceReference)
		}
		seenRef[e.SourceReference] = true
	}

	// Verify SMTP folded + RFC 2231 event
	var foundSMTP bool
	for _, e := range ev {
		if e.Extra["application"] == "smtp" && e.Extra["smtp_attachment"] == "export_2026.tar.gz" {
			foundSMTP = true
			if e.Extra["smtp_subject"] != "Folded Report" {
				t.Errorf("smtp_subject = %q, want %q", e.Extra["smtp_subject"], "Folded Report")
			}
		}
	}
	if !foundSMTP {
		t.Fatal("missing SMTP event with folded RFC 2231 attachment export_2026.tar.gz")
	}

	// Verify LDAP events
	ldapEvs := ofType(ev, model.EventNetworkLDAP)
	if len(ldapEvs) != 3 {
		t.Fatalf("got %d network_ldap events, want 3", len(ldapEvs))
	}
	if e := ldapEvs[0]; e.Extra["protocol"] != "ldap" || e.Extra["ldap_op"] != "bind" ||
		e.Extra["ldap_dn"] != "cn=svc,dc=corp,dc=local" || e.Extra["ldap_auth"] != "simple" ||
		e.Extra["evidence_clock"] != "capture" || e.Extra["capture_file"] == "" ||
		e.Extra["client_port"] != "51002" || e.Extra["server_port"] != "389" {
		t.Errorf("unexpected ldap bind event Extra: %v", e.Extra)
	}
	if strings.Contains(fmt.Sprintf("%+v", ldapEvs[0]), "BindSecretNeverLogged") {
		t.Fatal("LDAP bind password leaked into event")
	}
	if e := ldapEvs[1]; e.Extra["ldap_op"] != "search" || e.Extra["ldap_filter"] != "(servicePrincipalName=*)" ||
		e.Extra["ldap_attributes"] != "servicePrincipalName" {
		t.Errorf("unexpected ldap search event Extra: %v", e.Extra)
	}
	if e := ldapEvs[2]; e.Extra["ldap_op"] != "modify" || e.Extra["ldap_dn"] != "CN=target,CN=Users,DC=corp,DC=local" ||
		e.Extra["ldap_attributes"] != "userAccountControl" {
		t.Errorf("unexpected ldap modify event Extra: %v", e.Extra)
	}

	// Verify MySQL events
	mysqlEvs := ofType(ev, model.EventNetworkMySQL)
	if len(mysqlEvs) != 2 {
		t.Fatalf("got %d network_mysql events, want 2", len(mysqlEvs))
	}
	if e := mysqlEvs[0]; e.Extra["protocol"] != "mysql" || e.Extra["mysql_command"] != "COM_QUERY" ||
		e.Extra["evidence_clock"] != "capture" || e.Extra["capture_file"] == "" ||
		e.Extra["client_port"] != "51003" || e.Extra["server_port"] != "3306" ||
		e.Extra["query_bytes"] == "" || e.Extra["sql_query"] == "" ||
		e.Extra["mysql_indicators"] != "into_dumpfile,hex_binary_staging" {
		t.Errorf("unexpected mysql[0] event Extra: %v", e.Extra)
	}
	if e := mysqlEvs[1]; e.Extra["mysql_indicators"] != "create_function_udf" {
		t.Errorf("unexpected mysql[1] indicators: %v", e.Extra)
	}

	// Verify TCP/53 reverse shell caught & legit TCP/53 DNS not falsely flagged
	shells := ofType(ev, "tcp_reverse_shell")
	if len(shells) != 1 || shells[0].Extra["server_port"] != "53" {
		t.Fatalf("got %d tcp_reverse_shell events, want 1 on port 53: %+v", len(shells), shells)
	}
	dnsEvs := ofType(ev, model.EventDNSQuery)
	if len(dnsEvs) != 1 || dnsEvs[0].Extra["dns_query"] != "ns1.example.org" {
		t.Fatalf("expected 1 legit dns-tcp event, got %+v", dnsEvs)
	}

	// Verify HTTP POST body indicators, preview <= 512, req_bytes, large PNG POST magic & entropy
	webEvs := ofType(ev, model.EventWebRequest)
	if len(webEvs) != 4 {
		t.Fatalf("got %d web_request events, want 4", len(webEvs))
	}
	w0 := webEvs[0]
	for _, want := range []string{"php://input", "<?php", "system(", "class.module.classLoader"} {
		if !strings.Contains(w0.Extra["req_body_indicators"], want) {
			t.Errorf("w0 req_body_indicators=%q missing %q", w0.Extra["req_body_indicators"], want)
		}
	}
	if len(w0.Extra["req_body_preview"]) == 0 || len(w0.Extra["req_body_preview"]) > 512 {
		t.Errorf("w0 req_body_preview len=%d, want 1..512", len(w0.Extra["req_body_preview"]))
	}
	if w0.Extra["req_bytes"] != fmt.Sprintf("%d", len(postPayload)) {
		t.Errorf("w0 req_bytes=%q, want %d", w0.Extra["req_bytes"], len(postPayload))
	}

	w1 := webEvs[1]
	if w1.Extra["req_body_magic"] != "PNG image" || w1.Extra["req_body_entropy"] == "" || w1.Extra["req_bytes"] != "66000" {
		t.Errorf("w1 large POST metadata wrong: magic=%q entropy=%q bytes=%q",
			w1.Extra["req_body_magic"], w1.Extra["req_body_entropy"], w1.Extra["req_bytes"])
	}

	// Verify extracted file transfer objects (text_or_script_in_image, binary_or_xor_in_text, sql_or_data_dump)
	xfers := ofType(ev, model.EventNetworkFileTransfer)
	byName := map[string]model.Event{}
	for _, x := range xfers {
		byName[x.Extra["filename"]] = x
	}
	if x, ok := byName["avatar.png"]; !ok || x.Extra["magic_mismatch"] != "true" || x.Extra["magic_type"] != "text_or_script_in_image" {
		t.Errorf("missing/wrong text_or_script_in_image event: ok=%v extra=%v", ok, x.Extra)
	}
	if x, ok := byName["page.html"]; !ok || x.Extra["magic_mismatch"] != "true" || x.Extra["magic_type"] != "binary_or_xor_in_text" {
		t.Errorf("missing/wrong binary_or_xor_in_text event: ok=%v extra=%v", ok, x.Extra)
	}
	if x, ok := byName["dump.sql"]; !ok || x.Extra["magic_type"] != "sql_or_data_dump" {
		t.Errorf("missing/wrong sql_or_data_dump event: ok=%v extra=%v", ok, x.Extra)
	}
}
