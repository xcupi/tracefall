package winevent_test

import (
	"strings"
	"testing"

	"tracefall/internal/parsers/winevent"
)

// The RDP Core TS Operational channel is written by the server side of the
// Remote Desktop protocol stack. Every ID below has a documented record
// message (detection.wiki's RemoteDesktopServices-RdpCoreTS table, which
// quotes the provider manifest text; 131 is additionally corroborated by
// Microsoft-facing RDS/DFIR write-ups as "The server accepted a new TCP
// connection from client <IP:port>"). None of them is authentication,
// logon, a usable desktop, or an attack.
const (
	rdpCoreTSProvider = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS"
	rdpCoreTSChannel  = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"
)

func rdpCoreTSInput(eventID int, data map[string]string) winevent.Input {
	if data == nil {
		data = map[string]string{}
	}
	return winevent.Input{Channel: rdpCoreTSChannel, Provider: rdpCoreTSProvider, EventID: eventID, Data: data}
}

func TestRdpCoreTS_MapsDocumentedConnectionRecords(t *testing.T) {
	cases := []struct {
		name string
		id   int
		data map[string]string
		src  string
		want map[string]string
	}{
		{"33 RemoteFX guest mode", 33, nil, "", map[string]string{"action": "remotefx_guest_mode_selected"}},
		{"65 connection created", 65, map[string]string{"ConnectionName": "RDP-Tcp#0"}, "", map[string]string{"action": "connection_created", "connection_name": "RDP-Tcp#0"}},
		{"66 connection assigned", 66, map[string]string{"ConnectionName": "RDP-Tcp#0", "SessionID": "5"}, "", map[string]string{"action": "connection_assigned_to_session", "connection_name": "RDP-Tcp#0", "session_id": "5"}},
		{"71 display driver", 71, map[string]string{"ConnectionName": "RDP-Tcp#0", "DisplayDriverName": "RDPUDD"}, "", map[string]string{"action": "connection_display_driver", "connection_name": "RDP-Tcp#0", "display_driver": "RDPUDD"}},
		{"98 tcp established", 98, nil, "", map[string]string{"action": "tcp_connection_established"}},
		{"100 multitransport capability", 100, nil, "", map[string]string{"action": "multi_transport_capability_confirmed"}},
		{"101 characteristics disabled", 101, map[string]string{"ReasonString": "Reason Code: 2(Server Configuration)."}, "", map[string]string{"action": "network_characteristics_detection_disabled", "reason_string": "Reason Code: 2(Server Configuration)."}},
		{"102 main connection terminated", 102, nil, "", map[string]string{"action": "main_connection_terminated"}},
		{"103 disconnect reason", 103, map[string]string{"ReasonCode": "4408"}, "", map[string]string{"action": "disconnect_reason", "reason_code": "4408"}},
		{"104 client timezone", 104, map[string]string{"TimezoneBiasHour": "[7]"}, "", map[string]string{"action": "client_timezone", "timezone_bias_hour": "[7]"}},
		{"107 disconnect provider indication", 107, nil, "", map[string]string{"action": "disconnect_provider_indication_received"}},
		{"131 tcp accepted", 131, map[string]string{"ClientIP": "203.0.113.45:49703", "ConnType": "TCP"}, "203.0.113.45", map[string]string{"action": "tcp_connection_accepted", "client_address": "203.0.113.45", "client_port": "49703", "transport": "TCP"}},
		{"135 multitransport finished", 135, map[string]string{"TransportType": "TCP: Reason Code: 1 (No Client UDP Support)", "TunnelID": "1"}, "", map[string]string{"action": "multi_transport_finished", "transport_type": "TCP: Reason Code: 1 (No Client UDP Support)", "tunnel_id": "1"}},
		{"142 tcp read failed", 142, map[string]string{"error": "121"}, "", map[string]string{"action": "tcp_read_failed", "error_code": "121"}},
		{"143 tcp write failed", 143, map[string]string{"error": "64"}, "", map[string]string{"action": "tcp_write_failed", "error_code": "64"}},
		{"144 tcp gracefully terminated", 144, nil, "", map[string]string{"action": "tcp_socket_gracefully_terminated"}},
		{"145 idle connection", 145, map[string]string{"IdleSeconds": "605", "IdleSeconds1": "0", "IdleSeconds2": "0"}, "", map[string]string{"action": "no_data_or_graphics_idle", "idle_seconds": "605", "idle_seconds1": "0", "idle_seconds2": "0"}},
		{"162 client graphics", 162, map[string]string{"AvcEnabled": "1", "ClientMode": "2", "ProfileIdNum": "2", "ServerName": "SRV-TEST", "Version": "0xa0400"}, "", map[string]string{"action": "client_graphics_capability", "avc_enabled": "1", "client_mode": "2", "profile_id": "2", "server_name": "SRV-TEST", "version": "0xa0400"}},
		{"163 client supports RDP7", 163, map[string]string{"ServerName": "SRV-TEST"}, "", map[string]string{"action": "client_supports_rdp7", "server_name": "SRV-TEST"}},
		{"168 client resolution", 168, map[string]string{"MonitorHeight": "948", "MonitorNum": "0", "MonitorWidth": "1512", "MonitorX": "0", "MonitorY": "0", "ServerName": "SRV-TEST"}, "", map[string]string{"action": "client_display_resolution", "monitor_height": "948", "monitor_num": "0", "monitor_width": "1512", "monitor_x": "0", "monitor_y": "0", "server_name": "SRV-TEST"}},
		{"169 client OS type", 169, map[string]string{"MajorType": "1", "MinorType": "3", "ServerName": "SRV-TEST"}, "", map[string]string{"action": "client_os_type", "major_type": "1", "minor_type": "3", "server_name": "SRV-TEST"}},
		{"226 state transition error", 226, map[string]string{"ErrorCode": "0x80070079", "Event": "43", "EventName": "Event_Disconnect", "NewState": "21", "NewStateName": "StateDisconnected", "PreviousState": "23", "PreviousStateName": "StateUnknown", "StateTransition": "RDP_TCP"}, "", map[string]string{"action": "state_transition_error", "error_code": "0x80070079", "event": "43", "event_name": "Event_Disconnect", "new_state": "21", "new_state_name": "StateDisconnected", "previous_state": "23", "previous_state_name": "StateUnknown", "state_transition": "RDP_TCP"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := rdpCoreTSInput(tc.id, tc.data)
			e, ok := g02Direct(in)
			if !ok {
				t.Fatalf("%d from the RdpCoreTS provider/channel was not mapped", tc.id)
			}
			g02Expect(t, e, "session_change", "", tc.src, tc.want)
			if e.User != "" {
				t.Errorf("User = %q; these records carry no account name", e.User)
			}
			for _, forbidden := range []string{"logon_success", "logon_failure", "remote_authentication", "network_connection"} {
				if e.EventType == forbidden {
					t.Errorf("%d typed as %q", tc.id, forbidden)
				}
			}
			g02Gate(t, in)
		})
	}
}

// 131 records the client exactly as "address:port" and, in some real logs,
// as a bracketed IPv6 literal. The address is split for querying but both
// halves are kept verbatim; nothing validates or resolves it.
func TestRdpCoreTS131_ClientAddressAndPort(t *testing.T) {
	for _, tc := range []struct{ recorded, host, port string }{
		{"203.0.113.45:49703", "203.0.113.45", "49703"},
		{"[2001:db8::17]:52678", "2001:db8::17", "52678"},
	} {
		e, ok := g02Direct(rdpCoreTSInput(131, map[string]string{"ClientIP": tc.recorded, "ConnType": "TCP"}))
		if !ok {
			t.Fatalf("131 %q not mapped", tc.recorded)
		}
		if e.NetworkSource != tc.host || e.Extra["client_address"] != tc.host || e.Extra["client_port"] != tc.port {
			t.Errorf("131 %q -> source=%q address=%q port=%q, want %q/%q", tc.recorded, e.NetworkSource, e.Extra["client_address"], e.Extra["client_port"], tc.host, tc.port)
		}
	}
}

// A record without the field its documented message names is not turned
// into an event: the ID stays counted unmapped instead of being guessed.
func TestRdpCoreTS_UnderSpecifiedRecordsStayUnmapped(t *testing.T) {
	for _, tc := range []struct {
		id   int
		data map[string]string
	}{
		{65, map[string]string{}},
		{66, map[string]string{"SessionID": "5"}},
		{71, map[string]string{"ConnectionName": "RDP-Tcp#0"}},
		{101, map[string]string{"ReasonString": "  "}},
		{103, map[string]string{}},
		{104, map[string]string{}},
		{131, map[string]string{"ConnType": "TCP"}},
		{135, map[string]string{"TunnelID": "1"}},
		{142, map[string]string{}},
		{143, map[string]string{"error": ""}},
		{145, map[string]string{}},
		{162, map[string]string{}},
		{168, map[string]string{"ServerName": "SRV-TEST"}},
		{169, map[string]string{"MajorType": "1"}},
		{226, map[string]string{"EventName": "Event_Disconnect"}},
	} {
		e, ok := g02Direct(rdpCoreTSInput(tc.id, tc.data))
		if ok || e.EventType != "" {
			t.Errorf("%d with %v mapped as %q", tc.id, tc.data, e.EventType)
		}
	}
}

// IDs whose records this change deliberately leaves alone: internal call
// tracing (72), virtual-channel attach/detach plumbing (132/148), the
// PerfCounter session marker (141), and a custom-level string with no
// documented meaning beyond its own label (229).
func TestRdpCoreTS_PlumbingIDsStayUnmapped(t *testing.T) {
	for _, in := range []winevent.Input{
		rdpCoreTSInput(72, map[string]string{"MethodName": "OnDisconnected"}),
		rdpCoreTSInput(132, map[string]string{"ChannelName": "rdpcmd", "TunnelID": "0"}),
		rdpCoreTSInput(141, map[string]string{"InstanceID": "0"}),
		rdpCoreTSInput(148, map[string]string{"ChannelName": "rdpcmd", "TunnelID": "0"}),
		rdpCoreTSInput(229, map[string]string{"CustomLevel": "ICEPairInactivated", "Name": "ICEPair"}),
	} {
		e, ok := g02Direct(in)
		if ok || e.EventType != "" {
			t.Errorf("plumbing id %d mapped as %q", in.EventID, e.EventType)
		}
	}
}

// The mapping lives in the one shared table, so a record read from a raw EVTX
// file and the same record flattened by EvtxECmd normalizes identically.
func TestNewMappings_CrossSourceParity(t *testing.T) {
	for _, in := range []winevent.Input{
		rdpCoreTSInput(131, map[string]string{"ClientIP": "203.0.113.45:49703", "ConnType": "TCP"}),
		rcmInput(20521, map[string]string{"Param1": "RDP-Tcp"}),
		psOpInput(53504, map[string]string{"param1": "98188", "param2": "DefaultAppDomain"}),
	} {
		g02Parity(t, in)
	}
}

// Only the named EventData keys are copied; an unexpected secret-bearing key
// never reaches Extra.
func TestRdpCoreTS_SecretBearingFieldsNotCopied(t *testing.T) {
	in := rdpCoreTSInput(131, map[string]string{"ClientIP": "203.0.113.45:49703", "ConnType": "TCP", "Password": "FakeSecret123!"})
	e, ok := g02Direct(in)
	if !ok {
		t.Fatal("131 not mapped")
	}
	for k, v := range e.Extra {
		if k == "Password" || strings.Contains(v, "FakeSecret123!") {
			t.Errorf("secret-bearing payload leaked into extra[%s] = %q", k, v)
		}
	}
}
