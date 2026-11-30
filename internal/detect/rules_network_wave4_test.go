package detect

import (
	"testing"

	"tracefall/internal/model"
)

func TestNetworkEncryptedDNSDoHOrDoTRule(t *testing.T) {
	r := networkEncryptedDNSDoHOrDoTRule{}
	events := []model.Event{
		{
			// Explicit decrypted TLS / proxy RFC 8484 /dns-query -> HIGH
			ID:              "doh-1",
			CaseID:          "c1",
			EventType:       model.EventWebRequest,
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "1.1.1.1",
			NetworkDestPort: 443,
			Extra: map[string]string{
				"http_host":     "cloudflare-dns.com",
				"uri":           "/dns-query",
				"content_type":  "application/dns-message",
				"tls_decrypted": "true",
			},
		},
		{
			// QUIC Initial handshake to dns.google -> MEDIUM
			ID:              "doh-quic",
			CaseID:          "c1",
			EventType:       model.EventTLSHandshake,
			NetworkSource:   "10.0.0.6",
			NetworkDest:     "8.8.8.8",
			NetworkDestPort: 443,
			Extra: map[string]string{
				"tls_transport":   "quic",
				"tls_server_name": "dns.google",
				"tls_alpn":        "h3",
			},
		},
		{
			// Bare-IP DoT port 853 with self-signed cert -> HIGH
			ID:              "dot-1",
			CaseID:          "c1",
			EventType:       model.EventTLSHandshake,
			NetworkSource:   "10.0.0.7",
			NetworkDest:     "198.51.100.53",
			NetworkDestPort: 853,
			Extra: map[string]string{
				"tls_transport":    "tcp",
				"cert_self_signed": "true",
			},
		},
		{
			// Benign standard HTTPS TLS handshake -> must NOT fire
			ID:              "https-benign",
			CaseID:          "c1",
			EventType:       model.EventTLSHandshake,
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "93.184.216.34",
			NetworkDestPort: 443,
			Extra: map[string]string{
				"tls_transport":   "tcp",
				"tls_server_name": "www.example.com",
			},
		},
	}

	findings := r.Evaluate(events)
	if len(findings) != 3 {
		t.Fatalf("got %d findings, want 3: %+v", len(findings), findings)
	}
	if findings[0].Severity != model.SeverityHigh || findings[1].Severity != model.SeverityMedium || findings[2].Severity != model.SeverityHigh {
		t.Fatalf("unexpected severities: %s, %s, %s", findings[0].Severity, findings[1].Severity, findings[2].Severity)
	}
}
