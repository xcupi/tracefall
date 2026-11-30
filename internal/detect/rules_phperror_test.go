package detect

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestPHPBackendSQLInjection_DetectsSQLiAndIgnoresBenignWarnings(t *testing.T) {
	ts := time.Date(2026, 7, 31, 9, 16, 4, 0, time.UTC)
	events := []model.Event{
		{
			ID:           "ev-warn",
			Timestamp:    ts,
			Host:         "web01",
			EventType:    model.EventPHPError,
			ArtifactType: model.ArtifactPHPErrorLog,
			Extra: map[string]string{
				"php_level": "warning",
				"log_file":  "debug.log",
				"message":   "PHP Warning: Undefined array key 2 in /var/www/html/index.php on line 10",
			},
		},
		{
			ID:           "ev-sqli",
			Timestamp:    ts,
			Host:         "web01",
			EventType:    model.EventPHPError,
			ArtifactType: model.ArtifactPHPErrorLog,
			Extra: map[string]string{
				"php_level":              "database_error",
				"log_file":               "debug.log",
				"sql_query":              "SELECT * FROM wp_posts WHERE post_author NOT IN (1) AND 1=0 UNION ALL SELECT 0,1,0x323032302d30312d30312030303a30303a3030",
				"decoded_hex_timestamps": "2020-01-01 00:00:00",
			},
		},
	}

	findings := (phpBackendSQLInjection{}).Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	f := findings[0]
	if f.Severity != model.SeverityHigh || len(f.Techniques) == 0 || f.Techniques[0] != "T1190" {
		t.Errorf("unexpected severity/MITRE: %s / %v", f.Severity, f.Techniques)
	}
	if len(f.SupportingEvents) != 1 || f.SupportingEvents[0] != "ev-sqli" {
		t.Errorf("unexpected evidence IDs: %v", f.SupportingEvents)
	}
	if !strings.Contains(f.Description, "2020-01-01 00:00:00") {
		t.Errorf("description should surface decoded hex timestamp: %q", f.Description)
	}
}
