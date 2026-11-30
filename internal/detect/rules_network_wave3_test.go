package detect

import (
	"testing"

	"tracefall/internal/model"
)

func TestNetworkProxyTunnelOrSuspiciousDownloadRule(t *testing.T) {
	r := networkProxyTunnelOrSuspiciousDownloadRule{}
	events := []model.Event{
		{
			ID:              "sq-1",
			CaseID:          "c1",
			EventType:       model.EventWebRequest,
			ArtifactType:    model.ArtifactSquidLog,
			User:            "alice",
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "198.51.100.44",
			NetworkDestPort: 443,
			Extra: map[string]string{
				"proxy":        "squid",
				"proxy_action": "TCP_TUNNEL",
				"method":       "CONNECT",
				"http_host":    "198.51.100.44",
				"status":       "200",
				"bytes":        "18432",
			},
		},
		{
			ID:              "sq-2",
			CaseID:          "c1",
			EventType:       model.EventWebRequest,
			ArtifactType:    model.ArtifactSquidLog,
			User:            "alice",
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "203.0.113.9",
			NetworkDestPort: 8080,
			Extra: map[string]string{
				"proxy":        "squid",
				"proxy_action": "TCP_MISS",
				"method":       "GET",
				"http_host":    "203.0.113.9",
				"uri":          "/stage/beacon.exe",
				"status":       "200",
				"content_type": "application/x-dosexec",
				"bytes":        "524288",
			},
		},
		{
			// Benign HTTPS CONNECT to standard domain:443 must NOT fire
			ID:              "sq-benign",
			CaseID:          "c1",
			EventType:       model.EventWebRequest,
			ArtifactType:    model.ArtifactSquidLog,
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "www.example.com",
			NetworkDestPort: 443,
			Extra: map[string]string{
				"proxy":        "squid",
				"proxy_action": "TCP_TUNNEL",
				"method":       "CONNECT",
				"http_host":    "www.example.com",
				"status":       "200",
			},
		},
	}

	findings := r.Evaluate(events)
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	if findings[0].Severity != model.SeverityHigh || findings[1].Severity != model.SeverityHigh {
		t.Fatalf("expected 2 HIGH findings, got %+v", findings)
	}
}
