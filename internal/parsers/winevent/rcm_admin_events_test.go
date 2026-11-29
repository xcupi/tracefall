package winevent_test

import (
	"testing"

	"tracefall/internal/parsers/winevent"
)

// The RemoteConnectionManager Admin channel is the listener/connection
// manager, not the per-user session manager: its records describe a
// connection's configuration or a connection that did not complete. They do
// not say who authenticated, whether a desktop became usable, or why.
const (
	rcmProvider = "Microsoft-Windows-TerminalServices-RemoteConnectionManager"
	rcmChannel  = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Admin"
)

func rcmInput(eventID int, data map[string]string) winevent.Input {
	if data == nil {
		data = map[string]string{}
	}
	return winevent.Input{Channel: rcmChannel, Provider: rcmProvider, EventID: eventID, Data: data}
}

func TestRCMAdmin_MapsConnectionManagerRecords(t *testing.T) {
	cases := []struct {
		name string
		id   int
		data map[string]string
		want map[string]string
	}{
		{"20498 connection timeout", 20498, nil, map[string]string{"action": "connection_completion_timed_out"}},
		{"20521 config loaded", 20521, map[string]string{"Param1": "RDP-Tcp"}, map[string]string{"action": "user_config_loaded_from_local_machine", "connection_name": "RDP-Tcp"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := rcmInput(tc.id, tc.data)
			e, ok := g02Direct(in)
			if !ok {
				t.Fatalf("%d from the RCM Admin provider/channel was not mapped", tc.id)
			}
			g02Expect(t, e, "session_change", "", "", tc.want)
			if e.User != "" {
				t.Errorf("User = %q; these records carry no account name", e.User)
			}
			for _, forbidden := range []string{"logon_success", "logon_failure", "remote_authentication"} {
				if e.EventType == forbidden {
					t.Errorf("%d typed as %q", tc.id, forbidden)
				}
			}
			g02Gate(t, in)
		})
	}
}

func TestRCMAdmin_20521WithoutConnectionNameStaysUnmapped(t *testing.T) {
	for _, data := range []map[string]string{{}, {"Param1": "   "}} {
		e, ok := g02Direct(rcmInput(20521, data))
		if ok || e.EventType != "" {
			t.Errorf("20521 with %v mapped as %q", data, e.EventType)
		}
	}
}

// 1149 belongs to the Operational channel and stays owned by
// normalizeServerEvent; the Admin mapper must not reinterpret it, and other
// Admin IDs it does not understand stay counted unmapped.
func TestRCMAdmin_OtherIDsKeepPriorBehavior(t *testing.T) {
	for _, in := range []winevent.Input{
		rcmInput(1149, map[string]string{"Param1": "alice", "Param2": "DOMAIN", "Param3": "203.0.113.9"}),
		rcmInput(1158, map[string]string{"Param1": "203.0.113.9"}),
		rcmInput(261, map[string]string{"listenerName": "RDP-Tcp"}),
	} {
		e, ok := g02Direct(in)
		if ok || e.EventType != "" {
			t.Errorf("RCM Admin id %d mapped as %q", in.EventID, e.EventType)
		}
	}
}
