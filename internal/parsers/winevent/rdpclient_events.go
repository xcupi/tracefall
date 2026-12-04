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

// normalizeRDPClientEvent maps Remote Desktop client Operational records:
//   - 1024: client connection attempt (Server Name)
//   - 1025: client connected to server
//   - 1026: client disconnect notification (Disconnect Reason)
//   - 1027: client connected to domain with SessionId
//   - 1029: client Base64(SHA-256(UserName)) hash
//   - 1102: client multi-transport connection (ServerAddress / Value)
//
// The emitting process and its Security UserID belong to the client process
// that logged the record, not to the account used against the target; the
// native EVTX parser keeps those in evtx_process_id and evtx_security_user_id,
// and this mapping does not turn either into the event's user.
func normalizeRDPClientEvent(ev *model.Event, in Input) (handled, mapped bool) {
	switch in.EventID {
	case 1024, 1026:
		if !strings.EqualFold(in.Channel, rdpClientChannel) || !strings.EqualFold(in.Provider, rdpClientProvider) {
			return true, false
		}
	case 1025, 1027, 1029, 1102:
		// Never intercept unrelated channels (notably Security 1102 audit-log-cleared).
		if !strings.EqualFold(in.Channel, rdpClientChannel) {
			return false, false
		}
		if !strings.EqualFold(in.Provider, rdpClientProvider) {
			return true, false
		}
	default:
		return false, false
	}

	p := in.Data
	switch in.EventID {
	case 1024, 1026:
		recorded := p["Value"]
		if strings.TrimSpace(recorded) == "" || len(recorded) > rdpClientMaxFieldBytes {
			return true, false
		}
		var wantName, action string
		if in.EventID == 1024 {
			wantName, action = "Server Name", "client_connection_attempt"
		} else {
			wantName, action = "Disconnect Reason", "client_disconnect_notification"
		}
		if strings.TrimSpace(p["Name"]) != wantName {
			return true, false
		}
		ev.EventType = model.EventRDPClientActivity
		setExtra(ev, "custom_level", p["CustomLevel"])
		ev.Extra["action"] = action
		if in.EventID == 1024 {
			ev.Extra["target_server"] = recorded
			ev.Extra["evidence_meaning"] = "The Remote Desktop client recorded an attempt to connect to the target shown."
			ev.Extra["limitations"] = "A client-side connection attempt only: it does not establish that the target was reachable, that authentication succeeded, that a session was created, or that anyone logged on. The target is retained as recorded. The process ID and Security UserID on this record belong to the client process that logged it, not to the account used against the target."
		} else {
			ev.Extra["disconnect_reason"] = recorded
			ev.Extra["evidence_meaning"] = "The Remote Desktop client recorded a disconnection notification with the reason code shown."
			ev.Extra["limitations"] = "The reason is retained exactly as recorded, without interpretation; its meaning depends on the client build and is not decoded here. A client disconnection notification does not establish who or what disconnected, that the server session ended, or that the user logged off."
		}
		return true, true

	case 1025:
		server := firstNonEmpty(p["ServerName"], p["ServerAddress"])
		if server == "" && strings.EqualFold(strings.TrimSpace(p["Name"]), "Server Name") {
			server = p["Value"]
		}
		if len(server) > rdpClientMaxFieldBytes {
			return true, false
		}
		ev.EventType = model.EventRDPClientActivity
		setExtra(ev, "custom_level", p["CustomLevel"])
		ev.Extra["action"] = "client_connected_server"
		setExtra(ev, "target_server", server)
		if val := strings.TrimSpace(p["Value"]); val != "" && server == "" && len(val) <= rdpClientMaxFieldBytes {
			setExtra(ev, "recorded_value", val)
		}
		ev.Extra["evidence_meaning"] = "The Remote Desktop client recorded establishing a connection to the remote server."
		return true, true

	case 1027:
		domain := firstNonEmpty(p["DomainName"], p["Domain"], p["Value"])
		sessionID := firstNonEmpty(p["SessionId"], p["SessionID"])
		if strings.TrimSpace(domain) == "" && strings.TrimSpace(sessionID) == "" {
			return true, false
		}
		if len(domain) > rdpClientMaxFieldBytes || len(sessionID) > rdpClientMaxFieldBytes {
			return true, false
		}
		ev.EventType = model.EventRDPClientActivity
		setExtra(ev, "custom_level", p["CustomLevel"])
		ev.Extra["action"] = "client_connected_domain"
		setExtra(ev, "target_domain", domain)
		setExtra(ev, "session_id", sessionID)
		ev.Extra["evidence_meaning"] = "The Remote Desktop client recorded connecting to a domain with a remote session identifier."
		return true, true

	case 1029:
		hashVal := firstNonEmpty(p["TraceMessage"], p["UserNameHash"], p["Value"])
		if strings.TrimSpace(hashVal) == "" || len(hashVal) > rdpClientMaxFieldBytes {
			return true, false
		}
		ev.EventType = model.EventRDPClientActivity
		setExtra(ev, "custom_level", p["CustomLevel"])
		ev.Extra["action"] = "client_username_hash"
		ev.Extra["username_sha256_b64"] = strings.TrimSpace(hashVal)
		ev.Extra["evidence_meaning"] = "The Remote Desktop client recorded the Base64-encoded SHA-256 hash of the UTF-16LE username used for the connection."
		return true, true

	case 1102:
		addr := firstNonEmpty(p["ServerAddress"], p["ServerName"], p["Value"])
		if strings.TrimSpace(addr) == "" || len(addr) > rdpClientMaxFieldBytes {
			return true, false
		}
		ev.EventType = model.EventRDPClientActivity
		setExtra(ev, "custom_level", p["CustomLevel"])
		ev.Extra["action"] = "client_multitransport_connect"
		ev.Extra["server_address"] = strings.TrimSpace(addr)
		ev.Extra["target_server"] = strings.TrimSpace(addr)
		ev.Extra["evidence_meaning"] = "The Remote Desktop client initiated a multi-transport connection to the recorded server address."
		return true, true
	}
	return false, false
}
