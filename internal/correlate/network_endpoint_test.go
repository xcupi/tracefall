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

func TestBuildNetworkToEndpoint_DHCPRequestBindsClientNotServerIP(t *testing.T) {
	base := time.Date(2026, 4, 15, 11, 0, 0, 0, time.UTC)
	events := []model.Event{
		// Regression: DHCP REQUEST from client 192.0.2.129 to DHCP server
		// 192.0.2.254:67 with dhcp_hostname="WORKSTATION-01" and empty dhcp_assigned_ip.
		{
			ID:              "dhcp-req-client",
			Timestamp:       base,
			ArtifactType:    model.ArtifactNetworkCapture,
			EventType:       model.EventNetworkConnection,
			Host:            "WORKSTATION-01",
			NetworkSource:   "192.0.2.129",
			NetworkDest:     "192.0.2.254",
			NetworkDestPort: 67,
			Extra: map[string]string{
				"application":      "dhcp",
				"dhcp_msg_type":    "REQUEST",
				"dhcp_assigned_ip": "",
				"dhcp_hostname":    "WORKSTATION-01",
				"dhcp_mac":         "00:50:56:aa:bb:cc",
			},
		},
		// Client outbound traffic from 192.0.2.129 (must attribute to WORKSTATION-01).
		{
			ID:              "pcap-client-c2",
			Timestamp:       base.Add(20 * time.Second),
			ArtifactType:    model.ArtifactNetworkCapture,
			EventType:       model.EventNetworkConnection,
			NetworkSource:   "192.0.2.129",
			NetworkDest:     "198.51.100.44",
			NetworkDestPort: 443,
		},
		{
			ID:              "sysmon-client-c2",
			Timestamp:       base.Add(21 * time.Second),
			ArtifactType:    model.ArtifactWindowsEventLog,
			EventType:       model.EventNetworkConnection,
			Host:            "WORKSTATION-01",
			User:            "analyst",
			ProcessName:     "implant.exe",
			PID:             1337,
			NetworkDest:     "198.51.100.44",
			NetworkDestPort: 443,
		},
		// DHCP server traffic from 192.0.2.254 (must NEVER attribute to WORKSTATION-01).
		{
			ID:              "pcap-dhcp-server-traffic",
			Timestamp:       base.Add(30 * time.Second),
			ArtifactType:    model.ArtifactNetworkCapture,
			EventType:       model.EventNetworkConnection,
			NetworkSource:   "192.0.2.254",
			NetworkDest:     "203.0.113.88",
			NetworkDestPort: 443,
		},
		{
			ID:              "sysmon-same-dst-different-src",
			Timestamp:       base.Add(31 * time.Second),
			ArtifactType:    model.ArtifactWindowsEventLog,
			EventType:       model.EventNetworkConnection,
			Host:            "WORKSTATION-01",
			User:            "analyst",
			ProcessName:     "browser.exe",
			PID:             2222,
			NetworkDest:     "203.0.113.88",
			NetworkDestPort: 443,
		},
		// Inbound network alert targeting DHCP server 192.0.2.254 (must NEVER match WORKSTATION-01 logon).
		{
			ID:              "suri-to-dhcp-server",
			Timestamp:       base.Add(40 * time.Second),
			ArtifactType:    model.ArtifactSuricataEVE,
			EventType:       model.EventNetworkAlert,
			NetworkSource:   "192.0.2.99",
			NetworkDest:     "192.0.2.254",
			NetworkDestPort: 445,
		},
		{
			ID:            "evtx-4624-wkstn",
			Timestamp:     base.Add(41 * time.Second),
			ArtifactType:  model.ArtifactWindowsEventLog,
			EventType:     model.EventLogonSuccess,
			Host:          "WORKSTATION-01",
			User:          "admin",
			NetworkSource: "192.0.2.99",
		},
	}

	corrs := BuildNetworkToEndpoint("case-dhcp", events, hostid.Build(events))
	if len(corrs) != 1 {
		t.Fatalf("expected exactly 1 correlation (client IP 192.0.2.129 only), got %d: %+v", len(corrs), corrs)
	}
	c := corrs[0]
	if !strings.Contains(c.Description, "192.0.2.129") || !strings.Contains(c.Description, "DHCP lease for 192.0.2.129") {
		t.Errorf("expected WORKSTATION-01 bound to 192.0.2.129, got: %s", c.Description)
	}
	if strings.Contains(c.Title+" "+c.Description, "192.0.2.254") {
		t.Errorf("DHCP server IP 192.0.2.254 leaked into WORKSTATION-01 correlation: %s | %s", c.Title, c.Description)
	}
	if !containsID(c.EventIDs, "dhcp-req-client") || !containsID(c.EventIDs, "pcap-client-c2") || !containsID(c.EventIDs, "sysmon-client-c2") {
		t.Errorf("unexpected EventIDs: %v", c.EventIDs)
	}
}

func TestResolveDHCPLeaseIP_EdgeCases(t *testing.T) {
	cases := []struct {
		name string
		ev   model.Event
		want string
	}{
		{
			name: "request_port_67_no_assigned_ip",
			ev: model.Event{
				NetworkSource: "192.0.2.129", NetworkDest: "192.0.2.254", NetworkDestPort: 67,
				Extra: map[string]string{"application": "dhcp", "dhcp_msg_type": "REQUEST", "dhcp_hostname": "WORKSTATION-01"},
			},
			want: "192.0.2.129",
		},
		{
			name: "port_67_without_msg_type_never_uses_dest",
			ev: model.Event{
				NetworkSource: "192.0.2.129", NetworkDest: "192.0.2.254", NetworkDestPort: 67,
				Extra: map[string]string{"application": "dhcp", "dhcp_hostname": "WORKSTATION-01"},
			},
			want: "192.0.2.129",
		},
		{
			name: "initial_broadcast_discover_0_0_0_0_skipped",
			ev: model.Event{
				NetworkSource: "0.0.0.0", NetworkDest: "255.255.255.255", NetworkDestPort: 67,
				Extra: map[string]string{"application": "dhcp", "dhcp_msg_type": "DISCOVER", "dhcp_hostname": "WORKSTATION-01"},
			},
			want: "",
		},
		{
			name: "zero_src_to_unicast_dhcp_server_skipped",
			ev: model.Event{
				NetworkSource: "0.0.0.0", NetworkDest: "192.0.2.254", NetworkDestPort: 67,
				Extra: map[string]string{"application": "dhcp", "dhcp_msg_type": "REQUEST", "dhcp_hostname": "WORKSTATION-01"},
			},
			want: "",
		},
		{
			name: "ipv6_unspecified_src_skipped",
			ev: model.Event{
				NetworkSource: "::", NetworkDest: "192.0.2.254", NetworkDestPort: 67,
				Extra: map[string]string{"application": "dhcp", "dhcp_msg_type": "REQUEST", "dhcp_hostname": "WORKSTATION-01"},
			},
			want: "",
		},
		{
			name: "explicit_assigned_ip_wins",
			ev: model.Event{
				NetworkSource: "192.0.2.254", NetworkDest: "192.0.2.254", NetworkDestPort: 67,
				Extra: map[string]string{"application": "dhcp", "dhcp_msg_type": "ACK", "dhcp_assigned_ip": "192.0.2.129"},
			},
			want: "192.0.2.129",
		},
		{
			name: "server_to_client_port_68_unicast_dest_allowed",
			ev: model.Event{
				NetworkSource: "192.0.2.254", NetworkDest: "192.0.2.129", NetworkDestPort: 68,
				Extra: map[string]string{"application": "dhcp", "dhcp_msg_type": "ACK"},
			},
			want: "192.0.2.129",
		},
		{
			name: "server_to_client_port_68_broadcast_dest_rejected",
			ev: model.Event{
				NetworkSource: "192.0.2.254", NetworkDest: "255.255.255.255", NetworkDestPort: 68,
				Extra: map[string]string{"application": "dhcp", "dhcp_msg_type": "OFFER"},
			},
			want: "",
		},
		{
			name: "server_ack_port_67_without_assigned_ip_rejected",
			ev: model.Event{
				NetworkSource: "192.0.2.254", NetworkDest: "192.0.2.254", NetworkDestPort: 67,
				Extra: map[string]string{"application": "dhcp", "dhcp_msg_type": "ACK"},
			},
			want: "",
		},
		{
			name: "dhcp_nak_rejected",
			ev: model.Event{
				NetworkSource: "192.0.2.254", NetworkDest: "192.0.2.129", NetworkDestPort: 68,
				Extra: map[string]string{"application": "dhcp", "dhcp_msg_type": "NAK", "dhcp_assigned_ip": "192.0.2.129"},
			},
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveDHCPLeaseIP(tc.ev); got != tc.want {
				t.Errorf("resolveDHCPLeaseIP() = %q, want %q", got, tc.want)
			}
		})
	}
}
