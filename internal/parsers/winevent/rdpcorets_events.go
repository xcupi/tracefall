package winevent

import (
	"strings"

	"tracefall/internal/model"
)

// The Remote Desktop SERVER-side protocol stack writes this channel. The
// record meanings below are the provider's own message text as published in
// the RemoteDesktopServices-RdpCoreTS event table (detection.wiki), and 131
// is independently described by Microsoft-facing RDS/DFIR write-ups as "The
// server accepted a new TCP connection from client <address:port>".
//
// These are connection/transport observations. None of them records an
// account, authentication, a usable desktop, a logon, or an attack; the
// normalizer therefore never sets User and never types one as logon_success,
// logon_failure, remote_authentication or network_connection.
const (
	rdpCoreTSProvider = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS"
	rdpCoreTSChannel  = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"
)

// IDs that no other mapper in this package claims. They are reserved for this
// provider/channel even when the gate fails, so an unrelated provider using
// the same number is never reinterpreted. 100, 102, 104, 107, 142 and 169 are
// NOT in this set: they are also Task Scheduler, Eventlog and WinRM IDs and
// must fall through to those mappers.
func rdpCoreTSReserved(id int) bool {
	switch id {
	case 33, 65, 66, 71, 98, 101, 103, 131, 135, 143, 144, 145, 162, 163, 168, 226:
		return true
	}
	return false
}

func rdpCoreTSHandled(id int) bool {
	switch id {
	case 33, 65, 66, 71, 98, 100, 101, 102, 103, 104, 107, 131, 135, 142, 143, 144, 145, 162, 163, 168, 169, 226:
		return true
	}
	return false
}

// normalizeRdpCoreTSEvent maps the RdpCoreTS Operational connection records
// whose meaning is documented and whose EventData carries enough to identify
// the record. Plumbing records (method-call tracing, virtual-channel
// attach/detach, the PerfCounter marker, and the undocumented ICE custom
// level) are deliberately left unmapped and counted.
func normalizeRdpCoreTSEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if !rdpCoreTSHandled(in.EventID) {
		return false, false
	}
	if !strings.EqualFold(in.Channel, rdpCoreTSChannel) || !strings.EqualFold(in.Provider, rdpCoreTSProvider) {
		return rdpCoreTSReserved(in.EventID), false
	}
	p := in.Data
	need := func(keys ...string) bool {
		for _, k := range keys {
			if strings.TrimSpace(dashToEmpty(p[k])) == "" {
				return false
			}
		}
		return true
	}
	switch in.EventID {
	case 33:
		ev.Extra["action"] = "remotefx_guest_mode_selected"
		ev.Extra["evidence_meaning"] = "The RDP server recorded that it will use the RemoteFX guest-mode graphics module for this connection."
		ev.Extra["limitations"] = "A graphics-module selection, not a session, a logon, or proof that graphics were delivered. It does not identify the client."
	case 65:
		if !need("ConnectionName") {
			return true, false
		}
		ev.Extra["action"] = "connection_created"
		ev.Extra["connection_name"] = strings.TrimSpace(p["ConnectionName"])
		ev.Extra["evidence_meaning"] = "The RDP server recorded that it created the named connection object."
		ev.Extra["limitations"] = "A connection object was created; this is not an accepted transport, an authenticated user, a session, or a usable desktop."
	case 66:
		if !need("ConnectionName", "SessionID") {
			return true, false
		}
		ev.Extra["action"] = "connection_assigned_to_session"
		ev.Extra["connection_name"] = strings.TrimSpace(p["ConnectionName"])
		ev.Extra["session_id"] = strings.TrimSpace(p["SessionID"])
		ev.Extra["evidence_meaning"] = "The RDP server assigned the named connection to the session id shown."
		ev.Extra["limitations"] = "The assignment is recorded by the server; it is not proof of who owns the session, that authentication succeeded, or that the desktop was usable. Session ids are reused over time."
	case 71:
		if !need("ConnectionName", "DisplayDriverName") {
			return true, false
		}
		ev.Extra["action"] = "connection_display_driver"
		ev.Extra["connection_name"] = strings.TrimSpace(p["ConnectionName"])
		ev.Extra["display_driver"] = strings.TrimSpace(p["DisplayDriverName"])
		ev.Extra["evidence_meaning"] = "The RDP server recorded which display driver the named connection uses."
		ev.Extra["limitations"] = "A driver selection for the connection, not evidence of what was displayed or of any user action."
	case 98:
		ev.Extra["action"] = "tcp_connection_established"
		ev.Extra["evidence_meaning"] = "The RDP server recorded that a TCP connection was successfully established."
		ev.Extra["limitations"] = "Transport only: the peer, the account, authentication and any session are not recorded here. A later record is required to say what became of the connection."
	case 100:
		ev.Extra["action"] = "multi_transport_capability_confirmed"
		ev.Extra["evidence_meaning"] = "The RDP server recorded that the client's multi-transport capability was confirmed."
		ev.Extra["limitations"] = "A capability confirmation, not a connection, a session, or an authenticated user; it does not establish that a second transport was used."
	case 101:
		if !need("ReasonString") {
			return true, false
		}
		ev.Extra["action"] = "network_characteristics_detection_disabled"
		ev.Extra["reason_string"] = strings.TrimSpace(p["ReasonString"])
		ev.Extra["evidence_meaning"] = "The RDP server recorded that network-characteristics detection was disabled, with the reason text shown."
		ev.Extra["limitations"] = "The reason is kept exactly as recorded and is not interpreted. Disabled detection says nothing about the client's intent, the connection's success, or a user."
	case 102:
		ev.Extra["action"] = "main_connection_terminated"
		ev.Extra["evidence_meaning"] = "The RDP server recorded that it terminated the main RDP connection with the client."
		ev.Extra["limitations"] = "A termination record, not a logoff, not proof of why it ended, and not proof that a session was destroyed. The reason, if recorded, is a separate record."
	case 103:
		if !need("ReasonCode") {
			return true, false
		}
		ev.Extra["action"] = "disconnect_reason"
		ev.Extra["reason_code"] = strings.TrimSpace(p["ReasonCode"])
		ev.Extra["evidence_meaning"] = "The RDP server recorded the disconnect reason code shown."
		ev.Extra["limitations"] = "The code is retained exactly as recorded, without interpretation; its meaning depends on the protocol and build. A reason code does not establish who or what disconnected."
	case 104:
		if !need("TimezoneBiasHour") {
			return true, false
		}
		ev.Extra["action"] = "client_timezone"
		ev.Extra["timezone_bias_hour"] = strings.TrimSpace(p["TimezoneBiasHour"])
		ev.Extra["evidence_meaning"] = "The RDP server recorded the client's timezone bias as shown."
		ev.Extra["limitations"] = "A client-reported configuration value retained verbatim; it is not a location finding and does not identify the client."
	case 107:
		ev.Extra["action"] = "disconnect_provider_indication_received"
		ev.Extra["evidence_meaning"] = "The RDP server recorded that it received a disconnect-provider indication from the client."
		ev.Extra["limitations"] = "The indication came from the peer; it does not by itself prove who initiated the disconnect or that a session ended."
	case 131:
		addr, port, ok := splitClientAddress(p["ClientIP"])
		if !ok {
			return true, false
		}
		ev.Extra["action"] = "tcp_connection_accepted"
		ev.Extra["client_address"] = addr
		setExtra(ev, "client_port", port)
		setExtra(ev, "transport", p["ConnType"])
		ev.NetworkSource = addr
		ev.Extra["evidence_meaning"] = "The RDP server recorded that it accepted a new TCP connection from the client address shown."
		ev.Extra["limitations"] = "An accepted transport connection: it does not establish authentication, a logon, a session, a usable desktop, or that the peer was hostile. The address is retained as recorded and is not resolved or validated."
	case 135:
		if !need("TransportType") {
			return true, false
		}
		ev.Extra["action"] = "multi_transport_finished"
		ev.Extra["transport_type"] = strings.TrimSpace(p["TransportType"])
		setExtra(ev, "tunnel_id", p["TunnelID"])
		ev.Extra["evidence_meaning"] = "The RDP server recorded that the multi-transport attempt for the tunnel finished, with the resulting transport type shown."
		ev.Extra["limitations"] = "The transport text is retained verbatim, including its embedded reason. It does not establish which transport actually carried the session or that the connection succeeded."
	case 142, 143:
		if !need("error") {
			return true, false
		}
		if in.EventID == 142 {
			ev.Extra["action"] = "tcp_read_failed"
			ev.Extra["evidence_meaning"] = "The RDP server recorded that a TCP socket read operation failed with the error shown."
		} else {
			ev.Extra["action"] = "tcp_write_failed"
			ev.Extra["evidence_meaning"] = "The RDP server recorded that a TCP socket write operation failed with the error shown."
		}
		ev.Extra["error_code"] = strings.TrimSpace(p["error"])
		ev.Extra["limitations"] = "An operational socket error retained as recorded. It does not establish the peer's intent, a cause, packet loss, or that the connection ended."
	case 144:
		ev.Extra["action"] = "tcp_socket_gracefully_terminated"
		ev.Extra["evidence_meaning"] = "The RDP server recorded that the TCP socket was gracefully terminated."
		ev.Extra["limitations"] = "A graceful socket close, not a logoff or a session end, and not evidence of who closed it."
	case 145:
		if !need("IdleSeconds") {
			return true, false
		}
		ev.Extra["action"] = "no_data_or_graphics_idle"
		ev.Extra["idle_seconds"] = strings.TrimSpace(p["IdleSeconds"])
		setRecorded(ev, "idle_seconds1", p, "IdleSeconds1")
		setRecorded(ev, "idle_seconds2", p, "IdleSeconds2")
		ev.Extra["evidence_meaning"] = "The RDP server recorded that it had not sent data or a graphics update for the idle interval shown."
		ev.Extra["limitations"] = "An idle-connection observation; it does not prove nobody was at the client, that the session was unused, or that the connection ended."
	case 162:
		if !need("ServerName") {
			return true, false
		}
		ev.Extra["action"] = "client_graphics_capability"
		setRecorded(ev, "avc_enabled", p, "AvcEnabled")
		setRecorded(ev, "client_mode", p, "ClientMode")
		setRecorded(ev, "profile_id", p, "ProfileIdNum")
		ev.Extra["server_name"] = strings.TrimSpace(p["ServerName"])
		setRecorded(ev, "version", p, "Version")
		ev.Extra["evidence_meaning"] = "The RDP server recorded the graphics protocol version and client mode the client supports."
		ev.Extra["limitations"] = "Client-reported capability values retained verbatim; they do not prove the feature was used or identify the client."
	case 163:
		if !need("ServerName") {
			return true, false
		}
		ev.Extra["action"] = "client_supports_rdp7"
		ev.Extra["server_name"] = strings.TrimSpace(p["ServerName"])
		ev.Extra["evidence_meaning"] = "The RDP server recorded that the client supports RDP 7."
		ev.Extra["limitations"] = "A negotiated capability, not a successful session or an authenticated user."
	case 168:
		if !need("MonitorWidth", "MonitorHeight") {
			return true, false
		}
		ev.Extra["action"] = "client_display_resolution"
		setRecorded(ev, "monitor_num", p, "MonitorNum")
		ev.Extra["monitor_width"] = strings.TrimSpace(p["MonitorWidth"])
		ev.Extra["monitor_height"] = strings.TrimSpace(p["MonitorHeight"])
		setRecorded(ev, "monitor_x", p, "MonitorX")
		setRecorded(ev, "monitor_y", p, "MonitorY")
		setExtra(ev, "server_name", p["ServerName"])
		ev.Extra["evidence_meaning"] = "The RDP server recorded the display resolution and origin the client requested."
		ev.Extra["limitations"] = "A requested display configuration, not proof of what was displayed or by whom."
	case 169:
		if !need("MajorType", "MinorType") {
			return true, false
		}
		ev.Extra["action"] = "client_os_type"
		ev.Extra["major_type"] = strings.TrimSpace(p["MajorType"])
		ev.Extra["minor_type"] = strings.TrimSpace(p["MinorType"])
		setExtra(ev, "server_name", p["ServerName"])
		ev.Extra["evidence_meaning"] = "The RDP server recorded the client operating-system type as the numeric pair shown."
		ev.Extra["limitations"] = "The numeric pair is retained as recorded and is not decoded here; it is client-reported and does not identify a host or a user."
	case 226:
		if !need("ErrorCode") {
			return true, false
		}
		ev.Extra["action"] = "state_transition_error"
		ev.Extra["error_code"] = strings.TrimSpace(p["ErrorCode"])
		setRecorded(ev, "event", p, "Event")
		setRecorded(ev, "event_name", p, "EventName")
		setRecorded(ev, "new_state", p, "NewState")
		setRecorded(ev, "new_state_name", p, "NewStateName")
		setRecorded(ev, "previous_state", p, "PreviousState")
		setRecorded(ev, "previous_state_name", p, "PreviousStateName")
		setRecorded(ev, "state_transition", p, "StateTransition")
		ev.Extra["evidence_meaning"] = "The RDP server recorded an error while its protocol state machine transitioned between the states shown."
		ev.Extra["limitations"] = "An internal state-machine error retained with its recorded state names and code. It does not establish a cause, a user, an attack, or that the connection failed or succeeded overall."
	default:
		return rdpCoreTSReserved(in.EventID), false
	}
	ev.EventType = model.EventSessionChange
	ev.Extra["outcome"] = "observed"
	return true, true
}

// splitClientAddress splits the recorded "<address>:<port>" client literal
// ("203.0.113.45:49703" or "[2001:db8::17]:52678"). Both halves are kept
// verbatim; nothing is resolved or validated. A value with no port is not a
// usable 131 record.
func splitClientAddress(v string) (addr, port string, ok bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", "", false
	}
	if strings.HasPrefix(v, "[") {
		end := strings.Index(v, "]")
		if end < 0 || end+1 >= len(v) || v[end+1] != ':' {
			return "", "", false
		}
		addr, port = v[1:end], v[end+2:]
	} else {
		i := strings.LastIndex(v, ":")
		if i < 0 || i+1 >= len(v) {
			return "", "", false
		}
		addr, port = v[:i], v[i+1:]
	}
	if strings.TrimSpace(addr) == "" || strings.TrimSpace(port) == "" {
		return "", "", false
	}
	return addr, port, true
}
