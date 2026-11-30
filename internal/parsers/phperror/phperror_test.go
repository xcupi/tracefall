package phperror

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
)

func TestParser_DetectAndConfirmContent(t *testing.T) {
	p := New()
	if !p.Detect("/var/www/html/site/wp-content/debug.log") {
		t.Error("expected debug.log to match Detect")
	}
	if !p.Detect("/var/log/php_errors.log") {
		t.Error("expected php_errors.log to match Detect")
	}
	if p.Detect("/var/log/debug.log.gz") {
		t.Error("compressed log should not match Detect")
	}

	phpHeader := []byte("[31-Jul-2026 09:09:23 UTC] PHP Notice:  Undefined variable $foo in /var/www/html/index.php on line 12\n")
	if !p.ConfirmContent(phpHeader) {
		t.Error("valid PHP error_log header was rejected")
	}

	nonPHPHeader := []byte("2026-07-31 09:09:23,123 DEBUG subiquity: starting installer\n")
	if p.ConfirmContent(nonPHPHeader) {
		t.Error("non-PHP debug.log header was misclassified as PHP error log")
	}
}

func TestParser_MultiLineSQLiAndHexLiteralDecoding(t *testing.T) {
	sample := strings.Join([]string{
		"[31-Jul-2026 09:15:14 UTC] PHP Warning:  Undefined array key 2 in /var/www/html/app/rest-server.php on line 1836",
		"[31-Jul-2026 09:16:04 UTC] WordPress database error You have an error in your SQL syntax; check the manual near ')))",
		" LIMIT 0, 500' at line 4 for query SELECT SQL_CALC_FOUND_ROWS wp_posts.*",
		" FROM wp_posts",
		" WHERE 1=1 AND wp_posts.post_author NOT IN (1) AND 1=0 UNION ALL SELECT 0,1,0x323032302d30312d30312030303a30303a3030,0x74726967676572 -- -)",
		" LIMIT 0, 500 made by WP_REST_Server->serve_batch_request_v1, WP_Query->get_posts",
		"[31-Jul-2026 09:16:05 UTC] PHP Fatal error:  Uncaught Error: Call to undefined function foo() in /var/www/html/app/test.php on line 7",
	}, "\n") + "\n"

	dir := t.TempDir()
	path := filepath.Join(dir, "debug.log")
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("got %d events, want 3", len(res.Events))
	}
	if res.Coverage == nil || res.Coverage.RecordsRead != 3 || res.Coverage.Mapped != 3 || res.Coverage.Unmapped != 0 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	// Entry 1: warning with source file and line
	e0 := res.Events[0]
	if e0.EventType != model.EventPHPError || e0.ArtifactType != model.ArtifactPHPErrorLog {
		t.Errorf("e0 types = %q / %q", e0.EventType, e0.ArtifactType)
	}
	if e0.Extra["php_level"] != "warning" || e0.Extra["source_file"] != "/var/www/html/app/rest-server.php" || e0.Extra["source_line"] != "1836" {
		t.Errorf("e0 metadata = %+v", e0.Extra)
	}

	// Entry 2: multi-line database error with hex-encoded SQL literals decoded
	e1 := res.Events[1]
	if e1.Extra["php_level"] != "database_error" {
		t.Errorf("e1 php_level = %q, want database_error", e1.Extra["php_level"])
	}
	if !strings.Contains(e1.Extra["sql_query"], "UNION ALL SELECT") {
		t.Errorf("e1 sql_query missing UNION ALL SELECT: %q", e1.Extra["sql_query"])
	}
	if !strings.Contains(e1.Extra["call_stack"], "serve_batch_request_v1") {
		t.Errorf("e1 call_stack = %q", e1.Extra["call_stack"])
	}
	if e1.Extra["decoded_hex_timestamps"] != "2020-01-01 00:00:00" {
		t.Errorf("e1 decoded_hex_timestamps = %q, want 2020-01-01 00:00:00", e1.Extra["decoded_hex_timestamps"])
	}
	if !strings.Contains(e1.Extra["decoded_hex_literals"], "2020-01-01 00:00:00") ||
		!strings.Contains(e1.Extra["decoded_hex_literals"], "trigger") {
		t.Errorf("e1 decoded_hex_literals = %q", e1.Extra["decoded_hex_literals"])
	}

	// Entry 3: fatal error
	if res.Events[2].Extra["php_level"] != "fatal_error" {
		t.Errorf("e2 php_level = %q, want fatal_error", res.Events[2].Extra["php_level"])
	}
}
