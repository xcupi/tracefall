package detect

import (
	"fmt"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestNetworkDNSTunnelingRule(t *testing.T) {
	r := networkDNSTunnelingOrDGARule{}
	subs := []string{
		"a8f92e1b7c3d4f0a91b2", "c7e3019f4b2a8d6e105f", "9f4b2a8d6e105fc7e301",
		"5fc7e3019f4b2a8d6e10", "e105fc7e3019f4b2a8d6", "8d6e105fc7e3019f4b2a",
		"4b2a8d6e105fc7e3019f", "3019f4b2a8d6e105fc7e", "7e3019f4b2a8d6e105fc",
	}
	var events []model.Event
	for i, s := range subs {
		events = append(events, model.Event{
			ID:            fmt.Sprintf("dns-%d", i),
			CaseID:        "c1",
			EventType:     model.EventDNSQuery,
			NetworkSource: "10.0.0.5",
			NetworkDest:   s + ".exfil-c2.example",
			Extra:         map[string]string{"dns_query": s + ".exfil-c2.example", "query_type": "TXT"},
		})
	}
	// Benign Microsoft subdomain must be ignored
	events = append(events, model.Event{
		ID:            "dns-benign",
		CaseID:        "c1",
		EventType:     model.EventDNSQuery,
		NetworkSource: "10.0.0.5",
		NetworkDest:   "a8f92e1b7c3d4f0a91b2c7e3019f4b2a8d6e105fc7e3019f4b2a8d6e10.microsoft.com",
		Extra:         map[string]string{"dns_query": "a8f92e1b7c3d4f0a91b2c7e3019f4b2a8d6e105fc7e3019f4b2a8d6e10.microsoft.com", "query_type": "A"},
	})

	findings := r.Evaluate(events)
	if len(findings) != 1 || findings[0].Severity != model.SeverityHigh {
		t.Fatalf("got %d findings: %+v", len(findings), findings)
	}
}

func TestNetworkC2BeaconingPeriodicRule(t *testing.T) {
	r := networkC2BeaconingPeriodicRule{}
	base := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	var events []model.Event
	// 16 periodic connections every 60s (+/- 1s jitter) to external 198.51.100.20:443
	for i := 0; i < 16; i++ {
		jitter := time.Duration(i%2) * time.Second
		events = append(events, model.Event{
			ID:              fmt.Sprintf("conn-%d", i),
			CaseID:          "c1",
			Timestamp:       base.Add(time.Duration(i)*60*time.Second + jitter),
			EventType:       model.EventNetworkConnection,
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "198.51.100.20",
			NetworkDestPort: 443,
			Extra:           map[string]string{"protocol": "tcp"},
		})
		// Periodic NTP traffic on port 123 must NOT alert
		events = append(events, model.Event{
			ID:              fmt.Sprintf("ntp-%d", i),
			CaseID:          "c1",
			Timestamp:       base.Add(time.Duration(i) * 60 * time.Second),
			EventType:       model.EventNetworkConnection,
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "198.51.100.123",
			NetworkDestPort: 123,
			Extra:           map[string]string{"protocol": "udp"},
		})
	}

	findings := r.Evaluate(events)
	if len(findings) != 1 || findings[0].Severity != model.SeverityHigh || findings[0].Confidence != model.ConfidenceHigh {
		t.Fatalf("expected 1 HIGH/HIGH beacon finding, got %+v", findings)
	}
}

func TestNetworkSuspiciousTLSCertOrJA3Rule(t *testing.T) {
	r := networkSuspiciousTLSCertOrJA3Rule{}
	events := []model.Event{
		{
			ID:              "tls-1",
			CaseID:          "c1",
			EventType:       model.EventTLSHandshake,
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "198.51.100.20",
			NetworkDestPort: 443,
			Extra: map[string]string{
				"ja3":              "72a589da586844d7f0818ce684948eea",
				"cert_subject":     "CN=Major Cobalt Strike",
				"cert_self_signed": "true",
			},
		},
		{
			ID:              "tls-2",
			CaseID:          "c1",
			EventType:       model.EventTLSHandshake,
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "203.0.113.44",
			NetworkDestPort: 8443,
			Extra: map[string]string{
				"cert_subject":     "CN=selfsigned",
				"cert_self_signed": "true",
			},
		},
	}
	findings := r.Evaluate(events)
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	if findings[0].Severity != model.SeverityHigh || findings[1].Severity != model.SeverityHigh {
		t.Fatalf("expected HIGH for both offensive JA3 and bare-IP self-signed TLS, got %+v", findings)
	}
}

func TestNetworkDataExfiltrationAsymmetryRule(t *testing.T) {
	r := networkDataExfiltrationAsymmetryRule{}
	events := []model.Event{
		{
			ID:              "exfil-ext",
			CaseID:          "c1",
			EventType:       model.EventNetworkConnection,
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "203.0.113.99",
			NetworkDestPort: 443,
			Extra: map[string]string{
				"bytes_to_server": "62914560", // 60 MiB
				"bytes_to_client": "50000",
			},
		},
		{
			// Internal RFC1918 backup must NOT fire
			ID:              "backup-int",
			CaseID:          "c1",
			EventType:       model.EventNetworkConnection,
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "10.0.0.200",
			NetworkDestPort: 445,
			Extra: map[string]string{
				"bytes_to_server": "524288000",
				"bytes_to_client": "10000",
			},
		},
	}
	findings := r.Evaluate(events)
	if len(findings) != 1 || findings[0].Severity != model.SeverityHigh {
		t.Fatalf("expected 1 HIGH exfil finding, got %+v", findings)
	}
}

func TestNetworkIDSAlertAndKerberosWireRoastingRules(t *testing.T) {
	rAlert := networkIDSHighSeverityAlertRule{}
	aFindings := rAlert.Evaluate([]model.Event{
		{
			ID:            "al-1",
			CaseID:        "c1",
			Provider:      "Suricata-EVE",
			EventType:     model.EventNetworkAlert,
			NetworkSource: "10.0.0.5",
			NetworkDest:   "198.51.100.77",
			Extra: map[string]string{
				"alert_signature": "ET MALWARE Cobalt Strike Beacon",
				"alert_category":  "A Network Trojan was detected",
				"alert_severity":  "high",
			},
		},
		{
			ID:            "al-low",
			CaseID:        "c1",
			Provider:      "Suricata-EVE",
			EventType:     model.EventNetworkAlert,
			NetworkSource: "10.0.0.5",
			NetworkDest:   "198.51.100.77",
			Extra: map[string]string{
				"alert_signature": "ET INFO Generic",
				"alert_severity":  "low",
			},
		},
	})
	if len(aFindings) != 1 || aFindings[0].Severity != model.SeverityHigh {
		t.Fatalf("expected 1 HIGH IDS alert finding, got %+v", aFindings)
	}

	rKrb := networkKerberosWireRoastingRule{}
	kFindings := rKrb.Evaluate([]model.Event{
		{
			ID:            "k1",
			CaseID:        "c1",
			EventType:     model.EventNetworkKerberos,
			NetworkSource: "10.0.0.5",
			NetworkDest:   "10.0.0.10",
			Extra:         map[string]string{"krb_request_type": "TGS-REQ", "krb_client": "alice", "krb_service": "MSSQLSvc/db01.corp.local", "krb_cipher": "rc4-hmac"},
		},
		{
			ID:            "k2",
			CaseID:        "c1",
			EventType:     model.EventNetworkKerberos,
			NetworkSource: "10.0.0.5",
			NetworkDest:   "10.0.0.10",
			Extra:         map[string]string{"krb_request_type": "TGS-REQ", "krb_client": "alice", "krb_service": "HTTP/web01.corp.local", "krb_cipher": "arcfour-hmac-md5"},
		},
		{
			ID:            "k3",
			CaseID:        "c1",
			EventType:     model.EventNetworkKerberos,
			NetworkSource: "10.0.0.5",
			NetworkDest:   "10.0.0.10",
			Extra:         map[string]string{"krb_request_type": "TGS-REQ", "krb_client": "alice", "krb_service": "CIFS/fs01.corp.local", "krb_weak_encryption": "true"},
		},
	})
	if len(kFindings) != 1 || kFindings[0].Severity != model.SeverityHigh {
		t.Fatalf("expected 1 HIGH Kerberoasting wire finding, got %+v", kFindings)
	}
}
