package mysqllog

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func writeTempFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetect(t *testing.T) {
	p := New()
	wantTrue := []string{
		"var/log/mysqld.log",
		"var/log/mariadb.log",
		"var/log/mysql-slow.log",
		"var/log/mariadb-slow.log",
		"var/log/mysql-general.log",
		"var/log/mysql/error.log",
		"var/log/mysql/general.log",
		"var/log/mysql/slow.log",
		"var/log/mysql/mysql.log",
		"var/log/mariadb/error.log.1",
		"var/log/mysqld.log-20260401",
	}
	for _, path := range wantTrue {
		if !p.Detect(path) {
			t.Errorf("Detect(%q) = false, want true", path)
		}
	}

	wantFalse := []string{
		"var/log/mysqld.log.gz",
		"var/log/mysql/error.log.xz",
		"var/log/mysql-slow.log.zip",
		"var/log/nginx/error.log",
		"var/log/apache2/error.log",
		"var/log/postgresql.log",
		"tmp/random.txt",
	}
	for _, path := range wantFalse {
		if p.Detect(path) {
			t.Errorf("Detect(%q) = true, want false", path)
		}
	}
}

func TestConfirmAndDetectContent(t *testing.T) {
	p := New()

	validHeaders := map[string]string{
		"error_iso8601": "2026-04-01T10:15:22.123456Z 42 [Warning] [MY-010926] [Server] Access denied for user 'root'@'192.0.2.50' (using password: YES)\n",
		"error_mariadb": "2026-04-01 10:15:22 0 [Note] /usr/sbin/mariadbd: ready for connections.\n",
		"error_legacy":  "260401  9:05:11 [Note] InnoDB: Buffer pool(s) load completed\n",
		"general_hdr":   "/usr/sbin/mysqld, Version: 8.0.36 (Ubuntu). started with:\nTcp port: 3306  Unix socket: /run/mysqld/mysqld.sock\nTime                 Id Command    Argument\n",
		"general_row":   "2026-04-01T10:15:22.123456Z\t   42 Query\tSELECT 1\n",
		"slow_log":      "# Time: 2026-04-01T10:15:22.123456Z\n# User@Host: webapp[webapp] @  [192.0.2.10]  Id:    42\n# Query_time: 1.500000  Lock_time: 0.000100 Rows_sent: 1  Rows_examined: 100\nSELECT 1;\n",
	}
	for name, hdr := range validHeaders {
		if !p.ConfirmContent([]byte(hdr)) {
			t.Errorf("ConfirmContent(%s) = false, want true", name)
		}
		if !p.DetectContent([]byte(hdr)) {
			t.Errorf("DetectContent(%s) = false, want true", name)
		}
	}

	invalidHeaders := map[string]string{
		"empty":         "",
		"binary_nul":    "2026-04-01T10:15:22Z 1 [Note] mysqld\x00binary",
		"json":          `{"t":{"$date":"2026-04-01T10:00:00Z"},"msg":"mysqld"}`,
		"generic_error": "2026-04-01 10:15:22 12 [Warning] Generic application worker timed out\n",
		"plain_text":    "This is an ordinary readme file about databases.\n",
	}
	for name, hdr := range invalidHeaders {
		if p.ConfirmContent([]byte(hdr)) {
			t.Errorf("ConfirmContent(%s) = true, want false", name)
		}
		if p.DetectContent([]byte(hdr)) {
			t.Errorf("DetectContent(%s) = true, want false", name)
		}
	}
}

func TestParseErrorLog(t *testing.T) {
	content := strings.Join([]string{
		"2026-04-01T10:15:22.123456Z 42 [Warning] [MY-010926] [Server] Access denied for user 'root'@'192.0.2.50' (using password: YES)",
		"2026-04-01T10:15:25.000000Z 43 [Note] [MY-010914] [Server] Aborted connection 43 to db: 'appdb' user: 'webapp' host: '198.51.100.15' (Got an error reading communication packets)",
		"2026-04-01 10:16:00 7 [ERROR] Can't open shared library 'evil_udf.so' (errno: 2)",
		"260401  9:05:11 [Note] /usr/sbin/mysqld: ready for connections.",
	}, "\n") + "\n"

	dir := t.TempDir()
	fp := writeTempFile(t, dir, "var/log/mysql/error.log", content)

	res, err := New().ParseWithContext(fp, parsers.ParseContext{EvidencePath: "var/log/mysql/error.log"})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("got %d events, want 4", len(res.Events))
	}
	if len(res.Raw) != 4 {
		t.Fatalf("got %d raw records, want 4", len(res.Raw))
	}

	ev0 := res.Events[0]
	if ev0.EventType != model.EventMySQLLogEntry || ev0.ArtifactType != model.ArtifactMySQLLog {
		t.Errorf("unexpected type/artifact: %q / %q", ev0.EventType, ev0.ArtifactType)
	}
	if ev0.User != "root" || ev0.NetworkSource != "192.0.2.50" {
		t.Errorf("ev0 attribution = user:%q net:%q, want root / 192.0.2.50", ev0.User, ev0.NetworkSource)
	}
	if ev0.Extra["log_kind"] != "error" || ev0.Extra["severity"] != "warning" || ev0.Extra["thread_id"] != "42" ||
		ev0.Extra["command_type"] != "Error" || ev0.Extra["auth_failed"] != "true" ||
		ev0.Extra["mysql_user"] != "root" || ev0.Extra["client_host"] != "192.0.2.50" ||
		ev0.Extra["suspicious_sql"] != "none" || ev0.Extra["claim_note"] == "" {
		t.Errorf("ev0 unexpected extra: %+v", ev0.Extra)
	}
	if ev0.Timestamp.Location() != time.UTC || ev0.Timestamp.Year() != 2026 || ev0.Timestamp.Minute() != 15 {
		t.Errorf("ev0 timestamp = %v, want 2026-04-01T10:15:22.123456Z", ev0.Timestamp)
	}

	ev1 := res.Events[1]
	if ev1.User != "webapp" || ev1.NetworkSource != "198.51.100.15" || ev1.Extra["database"] != "appdb" || ev1.Extra["auth_failed"] != "false" {
		t.Errorf("ev1 unexpected fields: user=%q net=%q extra=%+v", ev1.User, ev1.NetworkSource, ev1.Extra)
	}

	ev3 := res.Events[3]
	if ev3.Timestamp.IsZero() || ev3.Timestamp.Hour() != 9 || ev3.Timestamp.Minute() != 5 {
		t.Errorf("ev3 legacy single-digit hour timestamp = %v, want 09:05:11 UTC", ev3.Timestamp)
	}
}

func TestParseGeneralQueryLogSuspiciousSQLAndRedaction(t *testing.T) {
	secret1 := "Sup3rS3cr3tSQLPass!"
	secret2 := "GrantBackd00rPass99"
	content := strings.Join([]string{
		"/usr/sbin/mysqld, Version: 8.0.36 (Ubuntu). started with:",
		"Tcp port: 3306  Unix socket: /run/mysqld/mysqld.sock",
		"Time                 Id Command    Argument",
		"2026-04-01T11:00:00.100000Z\t   42 Connect\troot@192.0.2.77 on appdb using TCP/IP",
		"2026-04-01T11:00:01.200000Z\t   42 Init DB\tprod_cms",
		"2026-04-01T11:00:02.300000Z\t   42 Query\tSELECT '<?php echo 1; ?>' INTO OUTFILE '/var/www/html/shell.php'",
		"2026-04-01T11:00:03.400000Z\t   42 Execute\tCREATE FUNCTION sys_exec RETURNS int SONAME 'lib_mysqludf_sys.so'",
		"\t\t   42 Query\tSELECT LOAD_FILE('/etc/shadow')",
		"2026-04-01T11:00:04.500000Z\t   42 Query\tCREATE USER 'backdoor'@'%' IDENTIFIED BY '" + secret1 + "'",
		"2026-04-01T11:00:05.600000Z\t   42 Query\tGRANT ALL PRIVILEGES ON *.* TO 'backdoor'@'%' IDENTIFIED BY '" + secret2 + "' WITH GRANT OPTION",
		"2026-04-01T11:00:06.700000Z\t   42 Quit\t",
		"2026-04-01T11:00:07.800000Z\t   43 Connect\tAccess denied for user 'admin'@'203.0.113.88' (using password: YES)",
	}, "\n") + "\n"

	dir := t.TempDir()
	fp := writeTempFile(t, dir, "var/log/mysql/general.log", content)

	var (
		received []model.Event
		raws     []model.RawEvidence
		undated  int
	)
	cov, err := New().ParseStream(context.Background(), fp, parsers.ParseContext{EvidencePath: "var/log/mysql/general.log"}, func(b parsers.ParseResult) error {
		if len(b.Events) != len(b.Raw) {
			t.Fatalf("batch event/raw length mismatch: %d vs %d", len(b.Events), len(b.Raw))
		}
		for i, ev := range b.Events {
			if ev.SourceReference == "" || ev.SourceReference != b.Raw[i].SourceReference {
				t.Fatalf("source ref mismatch at %d: %q vs %q", i, ev.SourceReference, b.Raw[i].SourceReference)
			}
			if ev.Timestamp.IsZero() {
				undated++
			}
		}
		received = append(received, b.Events...)
		raws = append(raws, b.Raw...)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream failed: %v", err)
	}

	// Verify isolate_stream.go coverage invariants strictly.
	if len(received) != cov.Mapped {
		t.Errorf("emitted(%d) != cov.Mapped(%d)", len(received), cov.Mapped)
	}
	if cov.Mapped+cov.Unmapped != cov.RecordsRead {
		t.Errorf("cov.Mapped(%d) + cov.Unmapped(%d) != cov.RecordsRead(%d)", cov.Mapped, cov.Unmapped, cov.RecordsRead)
	}
	if cov.Undated != undated {
		t.Errorf("cov.Undated(%d) != undated(%d)", cov.Undated, undated)
	}

	// Expected 8 mapped events (3 banner lines + 1 Quit unmapped = 4 unmapped).
	if len(received) != 8 {
		t.Fatalf("got %d events, want 8", len(received))
	}
	if cov.Unmapped != 4 || cov.RecordsRead != 12 {
		t.Errorf("coverage = %+v, want Mapped=8 Unmapped=4 RecordsRead=12", cov)
	}

	// Check suspicious_sql classifications and session inheritance.
	checks := []struct {
		idx     int
		cmdType string
		susp    string
		db      string
		user    string
		host    string
		authF   string
	}{
		{0, "Connect", "none", "appdb", "root", "192.0.2.77", "false"},
		{1, "Init DB", "none", "prod_cms", "root", "192.0.2.77", "false"},
		{2, "Query", "into_outfile", "prod_cms", "root", "192.0.2.77", "false"},
		{3, "Execute", "udf_create", "prod_cms", "root", "192.0.2.77", "false"},
		{4, "Query", "load_file", "prod_cms", "root", "192.0.2.77", "false"},
		{5, "Query", "user_create", "prod_cms", "root", "192.0.2.77", "false"},
		{6, "Query", "priv_grant", "prod_cms", "root", "192.0.2.77", "false"},
		{7, "Connect", "none", "", "admin", "203.0.113.88", "true"},
	}
	for _, c := range checks {
		ev := received[c.idx]
		if ev.Extra["log_kind"] != "general_query" {
			t.Errorf("ev[%d] log_kind=%q, want general_query", c.idx, ev.Extra["log_kind"])
		}
		if ev.Extra["command_type"] != c.cmdType {
			t.Errorf("ev[%d] command_type=%q, want %q", c.idx, ev.Extra["command_type"], c.cmdType)
		}
		if ev.Extra["suspicious_sql"] != c.susp {
			t.Errorf("ev[%d] suspicious_sql=%q, want %q", c.idx, ev.Extra["suspicious_sql"], c.susp)
		}
		if ev.Extra["database"] != c.db {
			t.Errorf("ev[%d] database=%q, want %q", c.idx, ev.Extra["database"], c.db)
		}
		if ev.User != c.user || ev.Extra["mysql_user"] != c.user {
			t.Errorf("ev[%d] user=%q/%q, want %q", c.idx, ev.User, ev.Extra["mysql_user"], c.user)
		}
		if ev.NetworkSource != c.host || ev.Extra["client_host"] != c.host {
			t.Errorf("ev[%d] host=%q/%q, want %q", c.idx, ev.NetworkSource, ev.Extra["client_host"], c.host)
		}
		if ev.Extra["auth_failed"] != c.authF {
			t.Errorf("ev[%d] auth_failed=%q, want %q", c.idx, ev.Extra["auth_failed"], c.authF)
		}
	}

	// Verify continuation timestamp inherited from event 3 on event 4.
	if !received[4].Timestamp.Equal(received[3].Timestamp) {
		t.Errorf("ev[4] continuation timestamp %v != ev[3] %v", received[4].Timestamp, received[3].Timestamp)
	}

	// Verify ZERO SQL password leakage across ALL Events and ALL RawEvidence.
	for i, ev := range received {
		for _, sec := range []string{secret1, secret2} {
			if strings.Contains(ev.CommandLine, sec) || strings.Contains(ev.Extra["statement"], sec) {
				t.Errorf("ev[%d] leaked SQL password %q", i, sec)
			}
			if strings.Contains(raws[i].Raw, sec) {
				t.Errorf("raw[%d] leaked SQL password %q", i, sec)
			}
		}
	}
	if !strings.Contains(received[5].Extra["statement"], "IDENTIFIED BY '[REDACTED]'") {
		t.Errorf("ev[5] statement missing redacted placeholder: %q", received[5].Extra["statement"])
	}
	if !strings.Contains(raws[5].Raw, "IDENTIFIED BY '[REDACTED]'") {
		t.Errorf("raw[5] missing redacted placeholder: %q", raws[5].Raw)
	}
}

func TestParseSlowQueryLog(t *testing.T) {
	secret := "SlowQuerySecret42!"
	content := strings.Join([]string{
		"/usr/sbin/mysqld, Version: 8.0.36 (Ubuntu). started with:",
		"Tcp port: 3306  Unix socket: /run/mysqld/mysqld.sock",
		"Time                 Id Command    Argument",
		"# Time: 2026-04-01T12:30:00.500000Z",
		"# User@Host: webapp[webapp] @  [192.0.2.90]  Id:    77",
		"# Query_time: 2.123456  Lock_time: 0.000200 Rows_sent: 1  Rows_examined: 100000",
		"use shopdb;",
		"SET timestamp=1775046600;",
		"SELECT 'payload'",
		"INTO OUTFILE '/tmp/out.txt';",
		"# User@Host: dba[dba] @ dbclient.example.com [198.51.100.22]  Id:    78",
		"# Query_time: 0.850000  Lock_time: 0.000100 Rows_sent: 0  Rows_examined: 0",
		"SET timestamp=1775046660;",
		"ALTER USER 'svc'@'%' IDENTIFIED BY '" + secret + "';",
	}, "\n") + "\n"

	dir := t.TempDir()
	fp := writeTempFile(t, dir, "var/log/mysql-slow.log", content)

	res, err := New().ParseWithContext(fp, parsers.ParseContext{EvidencePath: "var/log/mysql-slow.log"})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2", len(res.Events))
	}

	ev0 := res.Events[0]
	if ev0.Extra["log_kind"] != "slow_query" || ev0.Extra["suspicious_sql"] != "into_outfile" ||
		ev0.Extra["database"] != "shopdb" || ev0.Extra["thread_id"] != "77" ||
		ev0.User != "webapp" || ev0.NetworkSource != "192.0.2.90" {
		t.Errorf("ev0 unexpected: user=%q net=%q extra=%+v", ev0.User, ev0.NetworkSource, ev0.Extra)
	}
	if ev0.Timestamp.Unix() != 1775046600 {
		t.Errorf("ev0 timestamp=%v, want unix 1775046600", ev0.Timestamp)
	}

	ev1 := res.Events[1]
	if ev1.Extra["suspicious_sql"] != "user_create" || ev1.Extra["database"] != "shopdb" ||
		ev1.User != "dba" || ev1.NetworkSource != "198.51.100.22" {
		t.Errorf("ev1 unexpected: user=%q net=%q extra=%+v", ev1.User, ev1.NetworkSource, ev1.Extra)
	}
	if strings.Contains(ev1.CommandLine, secret) || strings.Contains(res.Raw[1].Raw, secret) {
		t.Errorf("slow query log leaked secret in event or raw")
	}
	if !strings.Contains(ev1.Extra["statement"], "IDENTIFIED BY '[REDACTED]'") {
		t.Errorf("ev1 statement missing redacted placeholder: %q", ev1.Extra["statement"])
	}
}
