package winevent

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"tracefall/internal/model"
)

const smbServerProvider = "Microsoft-Windows-SMBServer"
const smbServerChannel = "Microsoft-Windows-SMBServer/Security"

// normalizeSMBServerEvent maps two SMB server audit-failure records of the
// Microsoft-Windows-SMBServer/Security log. Their UserData root is named
// EventData and the reader flattens its children:
//
//	551   "SMB Session Authentication Failure": Status, TranslatedStatus,
//	      ClientAddress, SessionId, UserName, ClientName, SPN,
//	      SPNValidationPolicy, ReasonCode (SessionGUID, ConnectionGUID)
//	1009  "The server denied anonymous access to the client": ClientAddress,
//	      ClientName, SessionID (SessionGUID, ConnectionGUID)
//
// Note the two spell the session id differently (SessionId / SessionID) and
// each reads only its own spelling.
//
// The SMB client IDs 31001/31002/31010 are routed to normalizeSMBClientEvent
// from here so the single dispatch call site covers both SMB logs.
func normalizeSMBServerEvent(ev *model.Event, in Input) (handled, mapped bool) {
	switch in.EventID {
	case 551, 1009:
	case 31001, 31002, 31010:
		return normalizeSMBClientEvent(ev, in)
	default:
		return false, false
	}
	if !strings.EqualFold(in.Provider, smbServerProvider) || !strings.EqualFold(in.Channel, smbServerChannel) {
		return true, false
	}
	p := in.Data
	blank := func(k string) bool { return strings.TrimSpace(p[k]) == "" }
	if in.EventID == 551 && blank("ClientAddress") && blank("ClientName") && blank("UserName") {
		return true, false
	}
	if in.EventID == 1009 && blank("ClientAddress") && blank("ClientName") && blank("SessionID") {
		return true, false
	}
	ev.EventType = model.EventSMBSecurity
	ev.User = ""
	if in.EventID == 551 {
		ev.User = dashToEmpty(strings.TrimSpace(p["UserName"]))
	}
	if raw, ok := p["ClientAddress"]; ok {
		ev.Extra["client_address_recorded"] = raw
		if ip, port, decoded := decodeClientAddress(raw); decoded {
			ev.NetworkSource = ip
			if port != "" {
				ev.Extra["source_port"] = port
			}
		}
	}
	setRecorded(ev, "client_name", p, "ClientName")
	setRecorded(ev, "session_guid", p, "SessionGUID")
	setRecorded(ev, "connection_guid", p, "ConnectionGUID")
	ev.Extra["outcome"] = "failure"
	switch in.EventID {
	case 551:
		setRecorded(ev, "session_id", p, "SessionId")
		setRecorded(ev, "status", p, "Status")
		setRecorded(ev, "translated_status", p, "TranslatedStatus")
		setRecorded(ev, "spn", p, "SPN")
		setRecorded(ev, "spn_validation_policy", p, "SPNValidationPolicy")
		setRecorded(ev, "reason_code", p, "ReasonCode")
		ev.Extra["action"] = "smb_session_authentication_failed"
		ev.Extra["evidence_meaning"] = "The SMB server audit log recorded an SMB session authentication failure for the client and account shown, with the status values shown."
		ev.Extra["limitations"] = "An audit-failure record of one rejected session setup: not a logon, and it does not establish that the account exists, that credentials were guessed, or intent; anonymous and misconfigured clients and scanners produce these routinely. Status values are retained as recorded without interpretation. The client address and name are as the SMB server saw them and may be a NAT or proxy address."
	case 1009:
		setRecorded(ev, "session_id", p, "SessionID")
		ev.Extra["action"] = "smb_anonymous_access_denied"
		ev.Extra["evidence_meaning"] = "The SMB server audit log recorded that the server denied anonymous access to the client shown."
		ev.Extra["limitations"] = "A denied connection attempt: not a logon, and it does not establish what the client wanted, that credentials were guessed, or intent; clients that offer no credentials produce these routinely. The client address and name are as the SMB server saw them and may be a NAT or proxy address."
	}
	return true, true
}

const smbClientProvider = "Microsoft-Windows-SMBClient"
const smbClientChannel = "Microsoft-Windows-SmbClient/Security"

// normalizeSMBClientEvent maps three failure records of the
// Microsoft-Windows-SmbClient/Security log, written on the machine that
// INITIATED the SMB connection. The layouts were verified against real records
// (two Windows Server hosts, read by internal/evtx); every field is flat
// EventData:
//
//	31001 (Reason 10): Status, SecurityStatus, UserNameLength, UserName,
//	      LogonId, ServerNameLength, ServerName, PrincipalNameLength,
//	      PrincipalName
//	31002 (Reason 11): Status, ServerNameLength, ServerName
//	31010 (Reason 12): Status, ShareNameLength, ShareName, ObjectNameLength,
//	      ObjectName
//
// Status and SecurityStatus are recorded as decimal integers; the hex
// rendering is added only when the value parses as a decimal uint32. Server
// and share names are recorded with ONE leading backslash (\host or
// \host\share); NetworkDest is the host component only when that shape holds.
func normalizeSMBClientEvent(ev *model.Event, in Input) (handled, mapped bool) {
	if !strings.EqualFold(in.Provider, smbClientProvider) || !strings.EqualFold(in.Channel, smbClientChannel) {
		return true, false
	}
	p := in.Data
	blank := func(k string) bool { return strings.TrimSpace(p[k]) == "" }
	switch in.EventID {
	case 31001:
		if blank("ServerName") && blank("PrincipalName") {
			return true, false
		}
	case 31002:
		if blank("ServerName") {
			return true, false
		}
	case 31010:
		if blank("ShareName") {
			return true, false
		}
	}
	ev.EventType = model.EventSMBSecurity
	ev.User = ""
	ev.Extra["outcome"] = "failure"
	ev.Extra["direction"] = "outbound"
	setRecorded(ev, "reason_code", p, "Reason")
	setRecorded(ev, "status", p, "Status")
	setDecimalStatusHex(ev, "status_hex", p["Status"])
	const common = " The record is written by the SMB client on the machine that initiated the connection; the target is the name the client used, as recorded, and was not resolved. Status values are kept as recorded (decimal) with a hex rendering only."
	switch in.EventID {
	case 31001:
		ev.User = dashToEmpty(strings.TrimSpace(p["UserName"]))
		setRecorded(ev, "user_name", p, "UserName")
		setRecorded(ev, "logon_id", p, "LogonId")
		setRecorded(ev, "server_name", p, "ServerName")
		setRecorded(ev, "principal_name", p, "PrincipalName")
		setRecorded(ev, "security_status", p, "SecurityStatus")
		setDecimalStatusHex(ev, "security_status_hex", p["SecurityStatus"])
		ev.NetworkDest = uncHost(p["ServerName"])
		ev.Extra["action"] = "smb_client_authentication_failed"
		ev.Extra["evidence_meaning"] = "The SMB client security log recorded that authentication (security context initialization) from this machine to the SMB server shown failed, with the status, security status, logon session and principal name shown."
		ev.Extra["limitations"] = "A failed outbound authentication: not a logon, not an access and not lateral movement; it does not establish who or what process initiated it, that credentials were wrong or guessed, or intent. Kerberos SPN/DNS problems, expired machine or service credentials and cluster/witness or domain-controller traffic produce these routinely. An empty user name means none was recorded." + common
	case 31002:
		setRecorded(ev, "server_name", p, "ServerName")
		ev.NetworkDest = uncHost(p["ServerName"])
		ev.Extra["action"] = "smb_client_outbound_authentication_failed"
		ev.Extra["evidence_meaning"] = "The SMB client security log recorded an outbound authentication failure to the SMB server shown, with the status shown."
		ev.Extra["limitations"] = "A failed outbound authentication: not a logon, not an access and not lateral movement; it does not establish the account, the initiating process, or intent. Delegation (double-hop) configurations and routine service traffic produce these. The event data records no user, share or initiating process (the System ProcessID, when non-zero, is kept separately as evtx_process_id)." + common
	case 31010:
		setRecorded(ev, "share_name", p, "ShareName")
		setRecorded(ev, "object_name", p, "ObjectName")
		ev.NetworkDest = uncHost(p["ShareName"])
		ev.Extra["action"] = "smb_client_share_connect_failed"
		ev.Extra["evidence_meaning"] = "The SMB client security log recorded that this machine failed to connect to the share shown, with the status shown."
		ev.Extra["limitations"] = "A failed share connection: not a logon, not an access and not lateral movement; it does not establish the account, the initiating process, that anything on the share was read or written, or intent. Backup, monitoring, management and inventory software routinely probe administrative shares (C$, ADMIN$) and produce these. The event data records no user or initiating process (the System ProcessID, when non-zero, is kept separately as evtx_process_id)." + common
	}
	return true, true
}

// setDecimalStatusHex adds a 0x%08x rendering of a decimal uint32 status;
// anything else (hex text, negative, overflow) gets no rendering.
func setDecimalStatusHex(ev *model.Event, k, raw string) {
	if n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 32); err == nil {
		ev.Extra[k] = fmt.Sprintf("0x%08x", n)
	}
}

// uncHost returns the host of a recorded \host or \host\share name (one or two
// leading backslashes), or "" when the value does not have that shape.
func uncHost(raw string) string {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, `\`) {
		return ""
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, `\`), `\`)
	host, _, _ := strings.Cut(s, `\`)
	if host == "" || strings.ContainsAny(host, " /") {
		return ""
	}
	return host
}

// decodeClientAddress turns the SMB server's ClientAddress into an IP and a
// port. The manifest types it as a SOCKADDR, so the record carries the bytes of
// a SOCKADDR_IN (16 bytes, family 2) or SOCKADDR_IN6 (28 bytes, family 23); a
// text address, with or without port, is also accepted. Anything else is not
// decoded and is never guessed.
func decodeClientAddress(raw string) (ip, port string, ok bool) {
	s := strings.TrimSpace(raw)
	if len(s) == 32 || len(s) == 56 {
		if b, err := hex.DecodeString(s); err == nil {
			family := binary.LittleEndian.Uint16(b[0:2])
			p := strconv.Itoa(int(binary.BigEndian.Uint16(b[2:4])))
			switch {
			case family == 2 && len(b) == 16:
				return net.IP(b[4:8]).String(), p, true
			case family == 23 && len(b) == 28:
				return net.IP(b[8:24]).String(), p, true
			}
			return "", "", false
		}
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().String(), strconv.Itoa(int(ap.Port())), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String(), "", true
	}
	return "", "", false
}
