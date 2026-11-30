package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWebAttack_CredentialStuffingAndWPBatch207(t *testing.T) {
	base := time.Date(2026, 7, 31, 9, 10, 4, 0, time.UTC)
	var events []model.Event
	for i := 0; i < 15; i++ {
		events = append(events, model.Event{
			ID:              fmt.Sprintf("ev-login-%d", i),
			CaseID:          "c1",
			Timestamp:       base,
			EventType:       model.EventWebRequest,
			ArtifactType:    model.ArtifactWebAccessLog,
			NetworkSource:   "198.51.100.42",
			SourceReference: fmt.Sprintf("line:%d", 500+i),
			Extra: map[string]string{
				"method":     "POST",
				"uri":        "/wp-login.php",
				"status":     "200",
				"bytes":      "2525",
				"user_agent": "Mozilla/5.0",
			},
		})
	}
	events = append(events, model.Event{
		ID:              "ev-batch-1",
		CaseID:          "c1",
		Timestamp:       base.Add(5 * time.Second),
		EventType:       model.EventWebRequest,
		ArtifactType:    model.ArtifactWebAccessLog,
		NetworkSource:   "198.51.100.42",
		SourceReference: "line:600",
		Extra: map[string]string{
			"method":     "POST",
			"uri":        "/?rest_route=/batch/v1",
			"status":     "207",
			"bytes":      "512",
			"user_agent": "Mozilla/5.0",
		},
	})

	findings := Run("c1", events)
	sawStuffing := false
	sawBatch := false
	for _, f := range findings {
		if f.RuleID != "web-attack-indicators" {
			continue
		}
		if strings.Contains(strings.ToLower(f.Title), "credential stuffing") {
			sawStuffing = true
			if f.Severity != model.SeverityHigh {
				t.Errorf("expected HIGH severity for 15 login POSTs, got %s", f.Severity)
			}
		}
		if strings.Contains(strings.ToLower(f.Title), "batch") {
			sawBatch = true
			if f.Severity != model.SeverityHigh {
				t.Errorf("expected HIGH severity for WP REST batch 207 paired with other attack category, got %s", f.Severity)
			}
		}
	}
	if !sawStuffing {
		t.Fatalf("expected credential stuffing finding, got: %+v", findings)
	}
	if !sawBatch {
		t.Fatalf("expected WP REST batch 207 finding, got: %+v", findings)
	}
}
