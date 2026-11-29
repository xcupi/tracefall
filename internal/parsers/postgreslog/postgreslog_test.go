package postgreslog

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func writePG(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()
	for _, ok := range []string{
		"postgresql.log", "var/log/postgresql/postgresql-12-main.log",
		"var/log/postgresql/postgresql-14-main.log.1", "postgresql.log.2",
		"postgresql-2024-10-24.log",
	} {
		if !p.Detect(ok) {
			t.Errorf("Detect(%q) = false, want true", ok)
		}
	}
	for _, no := range []string{
		"postgresql-12-main.log.1.gz", "postgresql.log.bz2", "postgresql.conf",
		"postgres.txt", "syslog", "mongod.log",
	} {
		if p.Detect(no) {
			t.Errorf("Detect(%q) = true, want false", no)
		}
	}

	good := "2024-10-24 06:49:37.710 UTC [69316] postgres@postgres STATEMENT:  SELECT 1;\n"
	if !p.ConfirmContent([]byte(good)) || !p.DetectContent([]byte(good)) {
		t.Error("valid PostgreSQL log line rejected")
	}
	for _, bad := range [][]byte{
		nil,
		[]byte("Mar 21 16:25:01 host CRON[1]: (root) CMD (true)\n"),
		[]byte("ordinary text file\n"),
		{0x7f, 'E', 'L', 'F', 0x00},
	} {
		if p.ConfirmContent(bad) || p.DetectContent(bad) {
			t.Errorf("non-PostgreSQL content accepted: %q", string(bad))
		}
	}
}

func TestParse_StatementsErrorsFatalsAndLifecycle(t *testing.T) {
	body := strings.Join([]string{
		`2024-10-24 06:49:30.001 UTC [1001] LOG:  database system is ready to accept connections`,
		`2024-10-24 06:49:35.120 UTC [69316] [unknown]@[unknown] LOG:  connection received: host=198.51.100.25 port=54321`,
		`2024-10-24 06:49:35.250 UTC [69316] appuser@mydb FATAL:  password authentication failed for user "appuser"`,
		`2024-10-24 06:49:36.500 UTC [69317] appuser@mydb ERROR:  permission denied for table secrets`,
		`2024-10-24 06:49:37.710 UTC [69317] postgres@postgres STATEMENT:  COPY cmd_exec`,
		`	FROM PROGRAM 'id';`,
		`2024-10-24 06:49:37.711 UTC [69317] postgres@postgres DETAIL:  some detail line skipped`,
		`2024-10-24 06:49:38.000 +0000 [69317] postgres@postgres LOG:  statement: ALTER USER appuser WITH SUPERUSER;`,
		`2024-10-24 06:49:40.000 UTC [69317] postgres@postgres LOG:  disconnection: session time: 0:00:05.000 user=postgres database=postgres host=198.51.100.25 port=54322`,
	}, "\n") + "\n"

	res, err := New().Parse(writePG(t, "postgresql-12-main.log", body))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 7 {
		t.Fatalf("events = %d, want 7 (DETAIL skipped)", len(res.Events))
	}

	// Lifecycle
	e0 := res.Events[0]
	wantTS0 := time.Date(2024, 10, 24, 6, 49, 30, 1000000, time.UTC)
	if e0.EventType != model.EventDatabaseQuery || e0.ArtifactType != model.ArtifactPostgreSQLLog || !e0.Timestamp.Equal(wantTS0) || e0.PID != 1001 || e0.Extra["category"] != "postgresql_lifecycle" {
		t.Errorf("event 0 = %+v", e0)
	}

	// Connection received with host + port
	e1 := res.Events[1]
	if e1.NetworkSource != "198.51.100.25" || e1.Extra["source_port"] != "54321" || e1.User != "" || e1.Extra["category"] != "postgresql_connection" {
		t.Errorf("event 1 = %+v", e1)
	}

	// FATAL auth failure
	e2 := res.Events[2]
	if e2.User != "appuser" || e2.Extra["database"] != "mydb" || e2.Extra["category"] != "postgresql_auth_failure" || e2.Extra["level"] != "FATAL" {
		t.Errorf("event 2 = %+v", e2)
	}

	// ERROR permission denied
	e3 := res.Events[3]
	if e3.Extra["category"] != "postgresql_permission_denied" || e3.Extra["level"] != "ERROR" {
		t.Errorf("event 3 = %+v", e3)
	}

	// Multiline STATEMENT
	e4 := res.Events[4]
	if e4.Extra["category"] != "postgresql_statement" || e4.CommandLine != "COPY cmd_exec\nFROM PROGRAM 'id';" || e4.User != "postgres" {
		t.Errorf("event 4 = %+v", e4)
	}

	// LOG: statement: ...
	e5 := res.Events[5]
	if e5.Extra["category"] != "postgresql_statement" || e5.CommandLine != "ALTER USER appuser WITH SUPERUSER;" || e5.Timestamp.IsZero() {
		t.Errorf("event 5 = %+v", e5)
	}

	// Disconnection
	e6 := res.Events[6]
	if e6.Extra["category"] != "postgresql_connection" || e6.NetworkSource != "198.51.100.25" {
		t.Errorf("event 6 = %+v", e6)
	}
}

func TestParseStream_CancelAndSinkError(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 400; i++ {
		sb.WriteString("2024-10-24 06:49:37.710 UTC [69316] postgres@postgres STATEMENT:  SELECT 1;\n")
	}
	path := writePG(t, "postgresql.log", sb.String())

	stopErr := errors.New("stop")
	calls := 0
	cov, err := New().ParseStream(context.Background(), path, parsers.ParseContext{}, func(parsers.ParseResult) error {
		calls++
		return stopErr
	})
	if !errors.Is(err, stopErr) || calls != 1 || cov == nil {
		t.Fatalf("sink error failed: err=%v calls=%d cov=%+v", err, calls, cov)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cov, err = New().ParseStream(ctx, path, parsers.ParseContext{}, func(parsers.ParseResult) error {
		t.Fatal("sink invoked after cancel")
		return nil
	})
	if !errors.Is(err, context.Canceled) || cov == nil || !cov.LimitReached {
		t.Fatalf("cancel failed: err=%v cov=%+v", err, cov)
	}
}
