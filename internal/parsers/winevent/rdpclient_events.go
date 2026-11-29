package winevent

import (
	"strings"

	"tracefall/internal/model"
)

// The Remote Desktop CLIENT Operational channel is written by the client
// process, not the server. Its provider is ClientActiveXCore; the string
// "RDPClient" appears only in the channel name. Both gates are required:
// the same numeric IDs are used by unrelated providers.
const (
	rdpClientProvider = "Microsoft-Windows-TerminalServices-ClientActiveXCore"
	rdpClientChannel  = "Microsoft-Windows-TerminalServices-RDPClient/Operational"
)

// rdpClientMaxFieldBytes bounds a recorded target or reason code. Values
// beyond it are not treated as a usable record field (the record is counted
// unmapped rather than stored as an unbounded blob).
const rdpClientMaxFieldBytes = 512

// normalizeRDPClientEvent maps Remote Desktop client Operational records.
//
// 1024 is a client connection ATTEMPT and 1026 a client disconnection
// notification. The client records what it did, not what the server
// accepted, so neither is authentication, logon, connectivity success, or
// logoff. The emitting process and its Security UserID belong to the client
// process that logged the record, not to the account used against the target;
// the native EVTX parser keeps those in evtx_process_id and
// evtx_security_user_id, and this mapping does not turn either into the
// event's user.
func normalizeRDPClientEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if in.EventID != 1024 && in.EventID != 1026 {
		return false, false
	}
	if !strings.EqualFold(in.Channel, rdpClientChannel) || !strings.EqualFold(in.Provider, rdpClientProvider) {
		return true, false
	}
	p := in.Data
	recorded := p["Value"]
	if strings.TrimSpace(recorded) == "" || len(recorded) > rdpClientMaxFieldBytes {
		return true, false
	}
	var wantName, action string
	switch in.EventID {
	case 1024:
		wantName, action = "Server Name", "client_connection_attempt"
	case 1026:
		wantName, action = "Disconnect Reason", "client_disconnect_notification"
	}
	if strings.TrimSpace(p["Name"]) != wantName {
		return true, false
	}
	ev.EventType = model.EventRDPClientActivity
	setExtra(ev, "custom_level", p["CustomLevel"])
	ev.Extra["action"] = action
	switch in.EventID {
	case 1024:
		ev.Extra["target_server"] = recorded
		ev.Extra["evidence_meaning"] = "The Remote Desktop client recorded an attempt to connect to the target shown."
		ev.Extra["limitations"] = "A client-side connection attempt only: it does not establish that the target was reachable, that authentication succeeded, that a session was created, or that anyone logged on. The target is retained as recorded. The process ID and Security UserID on this record belong to the client process that logged it, not to the account used against the target."
	case 1026:
		ev.Extra["disconnect_reason"] = recorded
		ev.Extra["evidence_meaning"] = "The Remote Desktop client recorded a disconnection notification with the reason code shown."
		ev.Extra["limitations"] = "The reason is retained exactly as recorded, without interpretation; its meaning depends on the client build and is not decoded here. A client disconnection notification does not establish who or what disconnected, that the server session ended, or that the user logged off."
	}
	return true, true
}
