package winevent_test

import (
	"strings"
	"testing"

	"tracefall/internal/parsers/winevent"
)

// RDP client Operational records. Verified against the provider manifest as
// it appears in a real log's XML: the provider is ClientActiveXCore (NOT
// "...-RDPClient"), the channel is the RDPClient Operational channel, and
// 1024/1026 carry the generic {Name,Value,CustomLevel} EventData shape.
const (
	rdpClientChannel  = "Microsoft-Windows-TerminalServices-RDPClient/Operational"
	rdpClientProvider = "Microsoft-Windows-TerminalServices-ClientActiveXCore"
)

func rdpClientInput(eventID int, name, value string) winevent.Input {
	return winevent.Input{
		Channel:  rdpClientChannel,
		Provider: rdpClientProvider,
		EventID:  eventID,
		Data:     map[string]string{"Name": name, "Value": value, "CustomLevel": "Info"},
	}
}

// 1024 is a client-side connection ATTEMPT. The recorded target literal is
// preserved, and the event is not typed as a successful network connection or
// authentication.
func TestRDPClient1024_ConnectionAttemptKeepsRecordedTarget(t *testing.T) {
	in := rdpClientInput(1024, "Server Name", "192.0.2.10")
	e, ok := g02Direct(in)
	if !ok {
		t.Fatal("1024 from the RDP client provider/channel was not mapped")
	}
	g02Expect(t, e, "rdp_client_activity", "", "", map[string]string{
		"action":        "client_connection_attempt",
		"target_server": "192.0.2.10",
		"custom_level":  "Info",
	})
	if e.NetworkDest != "" || e.NetworkSource != "" {
		t.Errorf("a connection attempt must not populate network endpoints: dest=%q source=%q", e.NetworkDest, e.NetworkSource)
	}
	if e.EventType == "logon_success" || e.EventType == "network_connection" || e.EventType == "remote_authentication" {
		t.Errorf("1024 classified as %q", e.EventType)
	}
	g02Gate(t, in)
}

// 1026 is a client disconnection notification. The reason is kept as the raw
// recorded value; no meaning is invented for it, and it is not a logoff.
func TestRDPClient1026_DisconnectReasonRetainedRaw(t *testing.T) {
	for _, reason := range []string{"263", "3", "0x107"} {
		in := rdpClientInput(1026, "Disconnect Reason", reason)
		e, ok := g02Direct(in)
		if !ok {
			t.Fatalf("1026 reason %q was not mapped", reason)
		}
		g02Expect(t, e, "rdp_client_activity", "", "", map[string]string{
			"action":            "client_disconnect_notification",
			"disconnect_reason": reason,
			"custom_level":      "Info",
		}, "target_server")
		if e.EventType == "logoff" || e.EventType == "session_change" {
			t.Errorf("1026 classified as %q", e.EventType)
		}
		g02Gate(t, in)
	}
}

// Missing, oversized or mislabelled fields are not invented into a record:
// the input stays unmapped and the event is left untouched apart from the
// provider/channel annotations Normalize always makes.
func TestRDPClient_UnderSpecifiedRecordsStayUnmapped(t *testing.T) {
	long := ""
	for len(long) < 513 {
		long += "a"
	}
	for _, tc := range []struct {
		name string
		in   winevent.Input
	}{
		{"1024 no value", rdpClientInput(1024, "Server Name", "")},
		{"1024 blank value", rdpClientInput(1024, "Server Name", "   ")},
		{"1024 wrong label", rdpClientInput(1024, "Disconnect Reason", "192.0.2.10")},
		{"1024 oversized", rdpClientInput(1024, "Server Name", long)},
		{"1026 no value", rdpClientInput(1026, "Disconnect Reason", "")},
		{"1026 wrong label", rdpClientInput(1026, "Server Name", "263")},
		{"1026 oversized", rdpClientInput(1026, "Disconnect Reason", long)},
	} {
		e, ok := g02Direct(tc.in)
		if ok || e.EventType != "" {
			t.Errorf("%s: mapped as %q", tc.name, e.EventType)
		}
		if len(e.Extra) != 2 {
			t.Errorf("%s: unmapped input mutated extras: %v", tc.name, e.Extra)
		}
	}
}

// Only 1024 and 1026 from this provider/channel are mapped. Every other ID the
// channel carries, and every unrelated provider sharing the numeric ID, keeps
// its prior behavior: parsed, counted unmapped, never emitted.
func TestRDPClient_OtherIDsAndProvidersKeepPriorBehavior(t *testing.T) {
	for _, id := range []int{226, 1025, 1028, 1029, 1102, 1103, 1105, 1401, 1402} {
		e, ok := g02Direct(rdpClientInput(id, "Server Name", "192.0.2.10"))
		if ok || e.EventType != "" {
			t.Errorf("RDPClient id %d mapped as %q", id, e.EventType)
		}
	}
	for name, in := range map[string]winevent.Input{
		"Security": {Channel: "Security", Provider: "Microsoft-Windows-Security-Auditing", EventID: 1024, Data: map[string]string{"Name": "Server Name", "Value": "192.0.2.10"}},
		"System":   {Channel: "System", Provider: "Microsoft-Windows-Eventlog", EventID: 1026, Data: map[string]string{"Name": "Disconnect Reason", "Value": "263"}},
		"misnamed provider": {Channel: rdpClientChannel, Provider: "Microsoft-Windows-TerminalServices-RDPClient", EventID: 1024,
			Data: map[string]string{"Name": "Server Name", "Value": "192.0.2.10"}},
		"misnamed channel": {Channel: "Microsoft-Windows-TerminalServices-ClientActiveXCore/Operational", Provider: rdpClientProvider, EventID: 1026,
			Data: map[string]string{"Name": "Disconnect Reason", "Value": "263"}},
	} {
		e, ok := g02Direct(in)
		if ok || e.EventType != "" {
			t.Errorf("%s: mapped as %q", name, e.EventType)
		}
		if len(e.Extra) != 2 {
			t.Errorf("%s: unmapped input mutated extras: %v", name, e.Extra)
		}
	}
}

// The mapping copies only the fields it names. A secret-bearing payload key
// that a tampered or unrelated template might carry never reaches Extra.
func TestRDPClient_SecretBearingFieldsNotCopied(t *testing.T) {
	in := rdpClientInput(1024, "Server Name", "192.0.2.10")
	in.Data["Password"] = "FakeSecret123!"
	in.Data["ScriptBlockText"] = "Invoke-Expression 'FakeSecret123!'"
	e, ok := g02Direct(in)
	if !ok {
		t.Fatal("1024 not mapped")
	}
	for k, v := range e.Extra {
		if k == "Password" || k == "ScriptBlockText" || strings.Contains(v, "FakeSecret123!") || strings.Contains(v, "Invoke-Expression") {
			t.Errorf("secret-bearing payload leaked into extra[%s] = %q", k, v)
		}
	}
}
