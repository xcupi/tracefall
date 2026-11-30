package correlate

import (
	"strings"
	"testing"
	"time"

	"tracefall/internal/hostid"
	"tracefall/internal/model"
)

func TestBuildNetworkToEndpoint_DHCPAttributionAndProcessPivot(t *testing.T) {
	base := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID:            "dhcp-1",
			Timestamp:     base,
			ArtifactType:  model.ArtifactNetworkCapture,
			EventType:     model.EventNetworkConnection,
			NetworkSource: "10.0.0.1",
			NetworkDest:   "10.0.0.55",
			Extra: map[string]string{
				"application":      "dhcp",
				"dhcp_assigned_ip": "10.0.0.55",
				"dhcp_hostname":    "WS-01",
				"dhcp_mac":         "aa:bb:cc:dd:ee:ff",
			},
		},
		{
			ID:              "zeek-tls-1",
			Timestamp:       base.Add(30 * time.Second),
			ArtifactType:    model.ArtifactZeekLog,
			EventType:       model.EventTLSHandshake,
			NetworkSource:   "10.0.0.55",
			NetworkDest:     "198.51.100.20",
			NetworkDestPort: 443,
			Extra:           map[string]string{"tls_server_name": "c2.example.org", "ja3": "72a589da586844d7f0818ce684948eea"},
		},
		{
			ID:              "sysmon-3",
			Timestamp:       base.Add(32 * time.Second),
			ArtifactType:    model.ArtifactWindowsEventLog,
			EventType:       model.EventNetworkConnection,
			Host:            "WS-01.corp.local",
			User:            "alice",
			ProcessName:     "beacon.exe",
			PID:             4242,
			NetworkSource:   "10.0.0.55",
			NetworkDest:     "198.51.100.20",
			NetworkDestPort: 443,
		},
		{
			ID:            "pcap-dns-1",
			Timestamp:     base.Add(25 * time.Second),
			ArtifactType:  model.ArtifactNetworkCapture,
			EventType:     model.EventDNSQuery,
			NetworkSource: "10.0.0.55",
			NetworkDest:   "c2.example.org",
			Extra:         map[string]string{"dns_query": "c2.example.org"},
		},
		{
			ID:           "sysmon-22",
			Timestamp:    base.Add(26 * time.Second),
			ArtifactType: model.ArtifactWindowsEventLog,
			EventType:    model.EventDNSQuery,
			Host:         "WS-01",
			ProcessName:  "beacon.exe",
			PID:          4242,
			NetworkDest:  "c2.example.org",
			Extra:        map[string]string{"dns_query": "c2.example.org"},
		},
		{
			ID:              "suri-alert-1",
			Timestamp:       base.Add(40 * time.Second),
			ArtifactType:    model.ArtifactSuricataEVE,
			EventType:       model.EventNetworkAlert,
			NetworkSource:   "10.0.0.99",
			NetworkDest:     "10.0.0.55",
			NetworkDestPort: 445,
			Extra:           map[string]string{"alert_signature": "ET EXPLOIT SMB"},
		},
		{
			ID:            "evtx-4624",
			Timestamp:     base.Add(42 * time.Second),
			ArtifactType:  model.ArtifactWindowsEventLog,
			EventType:     model.EventLogonSuccess,
			Host:          "WS-01",
			User:          "admin",
			NetworkSource: "10.0.0.99",
		},
	}

	reg := hostid.Build(events)
	corrs := BuildNetworkToEndpoint("case1", events, reg)
	if len(corrs) != 3 {
		t.Fatalf("got %d correlations, want 3: %+v", len(corrs), corrs)
	}

	foundConn, foundDNS, foundAuth := false, false, false
	for _, c := range corrs {
		if c.Type != model.CorrelationNetworkToEndpoint {
			t.Fatalf("unexpected correlation type %q", c.Type)
		}
		if strings.Contains(c.Title, "beacon.exe") && strings.Contains(c.Title, "198.51.100.20:443") {
			foundConn = true
			if !strings.Contains(c.Description, "DHCP lease") {
				t.Errorf("expected DHCP lease attribution in conn description: %s", c.Description)
			}
		}
		if strings.Contains(c.Title, "c2.example.org") && strings.Contains(c.Title, "DNS query") {
			foundDNS = true
		}
		if strings.Contains(c.Title, "10.0.0.99") && strings.Contains(c.Title, "logon_success") {
			foundAuth = true
		}
	}
	if !foundConn || !foundDNS || !foundAuth {
		t.Fatalf("missing expected correlations: conn=%v dns=%v auth=%v", foundConn, foundDNS, foundAuth)
	}
}
