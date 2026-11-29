package winevent

import (
	"strings"

	"tracefall/internal/model"
)

// The RemoteConnectionManager Admin channel belongs to the listener and
// connection manager. It is not LocalSessionManager: these records describe a
// connection's configuration or a connection that did not complete, and they
// carry no account name.
const (
	rcmAdminProvider = "Microsoft-Windows-TerminalServices-RemoteConnectionManager"
	rcmAdminChannel  = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Admin"
)

// normalizeRCMAdminEvent maps the two documented Admin records present in the
// case logs:
//
//	20498 "Remote Desktop Services has taken too long to complete the client connection"
//	20521 "User config info will be loaded from local machine for this <connection> connection."
//
// 20521 is written during connection setup. It is not authentication success
// and does not prove a session: Microsoft-facing write-ups that treat it as a
// "successful RDP connection" are describing connection setup, not logon.
func normalizeRCMAdminEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if in.EventID != 20498 && in.EventID != 20521 {
		return false, false
	}
	if !strings.EqualFold(in.Channel, rcmAdminChannel) || !strings.EqualFold(in.Provider, rcmAdminProvider) {
		return true, false
	}
	p := in.Data
	switch in.EventID {
	case 20498:
		ev.Extra["action"] = "connection_completion_timed_out"
		ev.Extra["evidence_meaning"] = "Remote Desktop Services recorded that completing the client connection took too long."
		ev.Extra["limitations"] = "A timeout warning from the connection manager. It does not establish the peer, an account, a cause, that the connection failed permanently, or that it was malicious; the record carries no fields beyond its System block."
	case 20521:
		name := strings.TrimSpace(dashToEmpty(p["Param1"]))
		if name == "" {
			return true, false
		}
		ev.Extra["action"] = "user_config_loaded_from_local_machine"
		ev.Extra["connection_name"] = name
		ev.Extra["evidence_meaning"] = "Remote Desktop Services recorded that user configuration for the named connection will be loaded from the local machine."
		ev.Extra["limitations"] = "A connection-configuration step, not authentication success, a logon, or a usable session. The connection name is a listener/connection label (for example RDP-Tcp), not a user or a host."
	default:
		return true, false
	}
	ev.EventType = model.EventSessionChange
	ev.Extra["outcome"] = "observed"
	return true, true
}
