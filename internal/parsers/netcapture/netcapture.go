// Package netcapture parses packet captures (pcap and pcapng) into events.
//
// The analysis itself lives in package pcap; this package only maps its
// results to Tracefall's event model and states what each event does and does
// not prove.
//
// # What is emitted
//
//   - network_connection: one per conversation (a client, a server address, a
//     server port and a protocol, however many connections that took), with
//     packet and byte counts both ways. A conversation is called RDP, HTTP,
//     TLS, DNS or NTP only when its bytes were parsed as that protocol; a port
//     number alone appears as service_hint and proves nothing. One further
//     event per Remote Desktop connection that carried real traffic, with its
//     client port.
//   - dns_query: one per lookup (DNS, mDNS and LLMNR) with the answers. NetworkDest
//     is the name asked about, as for Sysmon's DNS events.
//   - web_request: one per HTTP transaction, with the response body's SHA-256
//     and size and what the body is by its magic number. The hash is present
//     only when every byte of the body was in the capture.
//   - clock_observation: one per NTP packet and per HTTP Date header, input to
//     package clockskew.
//   - capture_summary: one, describing the capture and every limit it reached.
//
// # Time
//
// Every timestamp is the capturing machine's clock. It is not the clock of
// any host that appears in the capture, and nothing here corrects it.
//
// # What a capture does not show
//
// Encrypted traffic (TLS, the body of an RDP session) is not read; only its
// metadata is. An HTTP object is identified by hash and type and is not
// stored. A capture taken on one machine shows only what reached that
// machine's interface.
package netcapture

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/pcap"
)

const parserName = "netcapture@1"

const eventTCPReverseShell = "tcp_reverse_shell"

const maxFileBytes = 8 << 30

// maxConversationEvents bounds the conversation events of a scan-heavy
// capture. The busiest conversations are kept and the rest are counted in the
// summary event.
const maxConversationEvents = 50_000

// Parser implements parsers.ArtifactParser.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactNetworkCapture }

// Detect matches the usual capture extensions.
func (Parser) Detect(relPath string) bool {
	switch strings.ToLower(filepath.Ext(strings.ReplaceAll(relPath, `\`, "/"))) {
	case ".pcap", ".pcapng", ".cap":
		return true
	}
	return false
}

// DetectContent recognises a capture by its magic number.
func (Parser) DetectContent(header []byte) bool { return hasMagic(header) }

// ConfirmContent confirms a name match: a file called .pcap that does not
// begin with a capture magic number is not handed to this parser.
func (Parser) ConfirmContent(header []byte) bool { return hasMagic(header) }

func hasMagic(h []byte) bool {
	if len(h) < 4 {
		return false
	}
	switch [4]byte{h[0], h[1], h[2], h[3]} {
	case [4]byte{0xd4, 0xc3, 0xb2, 0xa1}, [4]byte{0xa1, 0xb2, 0xc3, 0xd4}, // classic, microsecond
		[4]byte{0x4d, 0x3c, 0xb2, 0xa1}, [4]byte{0xa1, 0xb2, 0x3c, 0x4d}: // classic, nanosecond
		return true
	case [4]byte{0x0a, 0x0d, 0x0d, 0x0a}: // pcapng section header; its byte-order magic follows
		return len(h) >= 12 && (string(h[8:12]) == "\x4d\x3c\x2b\x1a" || string(h[8:12]) == "\x1a\x2b\x3c\x4d")
	}
	return false
}

// Parse reads a capture with no evidence path.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads the capture as a stream.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("netcapture: file exceeds %d bytes", int64(maxFileBytes))
	}
	rd, err := pcap.NewReader(f)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("netcapture: %w", err)
	}
	lim := pcap.DefaultLimits()
	if kl := loadBundleKeyLog(ctx); kl != nil {
		lim.KeyLog = kl
	}
	an := pcap.Analyze(rd, lim)
	return mapAnalysis(an, filepath.Base(absPath)), nil
}

func loadBundleKeyLog(ctx parsers.ParseContext) *pcap.KeyLog {
	if ctx.EvidenceRoot == "" || len(ctx.BundleFiles) == 0 {
		return nil
	}
	rootClean := filepath.Clean(ctx.EvidenceRoot)
	var kl *pcap.KeyLog
	for _, bf := range ctx.BundleFiles {
		if !strings.EqualFold(bf.Role, "sslkeylog") || bf.Path == "" {
			continue
		}
		target := filepath.Clean(filepath.Join(rootClean, filepath.FromSlash(bf.Path)))
		if !strings.HasPrefix(target, rootClean+string(os.PathSeparator)) {
			continue
		}
		kf, err := os.Open(target)
		if err != nil {
			continue
		}
		if kl == nil {
			kl = pcap.ParseKeyLog(kf)
		} else {
			kl.Merge(kf)
		}
		_ = kf.Close()
	}
	return kl
}

type builder struct {
	out    parsers.ParseResult
	source string
}

func (b *builder) add(ev model.Event, ref, raw string) {
	ev.ArtifactType, ev.Parser, ev.SourceReference = model.ArtifactNetworkCapture, parserName, ref
	if ev.FilePath == "" {
		ev.FilePath = b.source
	}
	if ev.Confidence == 0 {
		ev.Confidence = 0.95
	}
	if ev.Extra == nil {
		ev.Extra = map[string]string{}
	}
	ev.Extra["evidence_clock"] = "capture"
	ev.Extra["capture_file"] = b.source
	b.out.Events = append(b.out.Events, ev)
	b.out.Raw = append(b.out.Raw, model.RawEvidence{SourceReference: ref, Raw: raw})
}

func rfc(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func port(p uint16) string { return strconv.Itoa(int(p)) }

func proto(p uint8) string {
	switch p {
	case pcap.ProtoTCP:
		return "tcp"
	case pcap.ProtoUDP:
		return "udp"
	}
	return strconv.Itoa(int(p))
}

func mapAnalysis(an *pcap.Analysis, source string) parsers.ParseResult {
	b := &builder{source: source}

	// ---- summary first: it carries the limits that qualify everything below
	convs := an.Conversations
	omitted := 0
	if len(convs) > maxConversationEvents {
		sorted := append([]*pcap.Conversation(nil), convs...)
		sort.SliceStable(sorted, func(i, j int) bool {
			return sorted[i].PktsToServer+sorted[i].PktsToClient > sorted[j].PktsToServer+sorted[j].PktsToClient
		})
		omitted = len(convs) - maxConversationEvents
		convs = sorted[:maxConversationEvents]
		sort.SliceStable(convs, func(i, j int) bool { return convs[i].First.Before(convs[j].First) })
	}
	links := make([]string, 0, len(an.Stats.LinkTypes))
	for lt, n := range an.Stats.LinkTypes {
		links = append(links, fmt.Sprintf("%d:%d", lt, n))
	}
	sort.Strings(links)
	sum := map[string]string{
		"packets": strconv.FormatUint(an.Stats.Packets, 10), "wire_bytes": strconv.FormatUint(an.Stats.Bytes, 10),
		"first_packet_utc": rfc(an.Stats.First), "last_packet_utc": rfc(an.Stats.Last),
		"link_types":             strings.Join(links, ","),
		"not_decoded":            strconv.FormatUint(an.Stats.NotDecoded, 10),
		"ip_fragments_unread":    strconv.FormatUint(an.Stats.Fragments, 10),
		"truncated_frames":       strconv.FormatUint(an.Stats.Truncated, 10),
		"tcp_connections":        strconv.Itoa(an.Stats.TCPFlows),
		"conversations":          strconv.Itoa(len(an.Conversations)),
		"http_transactions":      strconv.Itoa(len(an.HTTP)),
		"dns_lookups":            strconv.Itoa(len(an.DNS)),
		"clock_observations":     strconv.Itoa(len(an.Clock)),
		"http_streams_abandoned": strconv.Itoa(an.Stats.HTTPBroken),
		"timestamps_are":         "the capturing machine's clock; not corrected and not the clock of any host in the capture",
	}
	if len(an.ReverseShells) > 0 {
		sum["reverse_shells"] = strconv.Itoa(len(an.ReverseShells))
	}
	if len(an.WebSockets) > 0 {
		sum["websocket_sessions"] = strconv.Itoa(len(an.WebSockets))
	}
	if len(an.LDAP) > 0 {
		sum["ldap_operations"] = strconv.Itoa(len(an.LDAP))
	}
	if len(an.MySQL) > 0 {
		sum["mysql_queries"] = strconv.Itoa(len(an.MySQL))
	}
	if len(an.USBKeyboards) > 0 {
		sum["usb_keyboard_sessions"] = strconv.Itoa(len(an.USBKeyboards))
	}
	if len(an.Redis) > 0 {
		sum["redis_commands"] = strconv.Itoa(len(an.Redis))
	}
	if len(an.PJL) > 0 {
		sum["pjl_commands"] = strconv.Itoa(len(an.PJL))
	}
	if len(an.SIP) > 0 {
		sum["sip_messages"] = strconv.Itoa(len(an.SIP))
	}
	if omitted > 0 {
		sum["conversations_omitted"] = strconv.Itoa(omitted)
	}
	if len(an.Notes) > 0 {
		sum["limits_reached"] = strings.Join(an.Notes, "; ")
	}
	if an.Err != nil {
		sum["read_stopped_early"] = an.Err.Error()
	}
	if an.Stats.Packets > 0 {
		b.add(model.Event{Timestamp: an.Stats.First.UTC(), EventType: model.EventCaptureSummary, Extra: sum}, "summary",
			fmt.Sprintf("capture %s: %d packets, %s to %s", source, an.Stats.Packets, rfc(an.Stats.First), rfc(an.Stats.Last)))
	}

	// ---- conversations
	for i, c := range convs {
		ref := fmt.Sprintf("conversation:%d", i+1)
		ex := map[string]string{
			"protocol": proto(c.Proto), "last_seen_utc": rfc(c.Last),
			"packets_to_server": strconv.FormatUint(c.PktsToServer, 10), "packets_to_client": strconv.FormatUint(c.PktsToClient, 10),
			"bytes_to_server": strconv.FormatUint(c.BytesToServer, 10), "bytes_to_client": strconv.FormatUint(c.BytesToClient, 10),
			"connections": strconv.Itoa(c.Connections), "established": strconv.Itoa(c.Established),
			"meaning": "traffic between this client and this server port was seen; a count of packets is not a count of successful sessions",
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("application", c.Application)
		set("service_hint", c.ServiceHint)
		set("rdp_cookie_user", c.RDPCookie)
		set("rdp_protocols_requested", c.RDPProtocols)
		set("tls_server_name", c.TLSServerName)
		set("ja3", c.TLSJA3)
		set("ja4", c.TLSJA4)
		set("ja3s", c.TLSJA3S)
		set("ssh_client", c.SSHClientBanner)
		set("ssh_server", c.SSHServerBanner)
		set("hassh", c.HASSH)
		set("hassh_server", c.HASSHServer)
		if c.SMBReadBytes > 0 {
			ex["smb_read_bytes"] = strconv.FormatUint(c.SMBReadBytes, 10)
		}
		if c.SMBWriteBytes > 0 {
			ex["smb_write_bytes"] = strconv.FormatUint(c.SMBWriteBytes, 10)
		}
		set("openwire_class", c.OpenWireClass)
		set("openwire_url", c.OpenWireURL)
		if c.Application == "rdp" {
			ex["rdp_note"] = "the cookie is the user name the client sent in its connection request: a hint written by the client, not an authenticated identity"
		}
		b.add(model.Event{
			Timestamp: c.First.UTC(), EventType: model.EventNetworkConnection,
			NetworkSource: c.Client.String(), NetworkDest: c.Server.String(), NetworkDestPort: int(c.ServerPort), Extra: ex,
		}, ref, fmt.Sprintf("%s %s -> %s:%d pkts=%d/%d bytes=%d/%d", proto(c.Proto), c.Client, c.Server, c.ServerPort,
			c.PktsToServer, c.PktsToClient, c.BytesToServer, c.BytesToClient))
		for _, s := range c.Sessions {
			sref := fmt.Sprintf("%s:session:%d", ref, s.ClientPort)
			b.add(model.Event{
				Timestamp: s.First.UTC(), EventType: model.EventNetworkConnection,
				NetworkSource: c.Client.String(), NetworkDest: c.Server.String(), NetworkDestPort: int(c.ServerPort),
				Extra: map[string]string{
					"protocol": "tcp", "application": c.Application, "session": "true",
					"client_port": port(s.ClientPort), "last_seen_utc": rfc(s.Last),
					"packets": strconv.FormatUint(s.Packets, 10), "bytes": strconv.FormatUint(s.Bytes, 10),
					"meaning": "one TCP connection that carried real traffic; its client port is what a logon event naming the same port refers to",
				},
			}, sref, fmt.Sprintf("tcp %s:%d -> %s:%d pkts=%d", c.Client, s.ClientPort, c.Server, c.ServerPort, s.Packets))
		}
	}

	// ---- DNS
	for i, d := range an.DNS {
		ex := map[string]string{
			"dns_query": d.Name, "query_type": d.QType, "protocol": d.Protocol, "resolver": d.Resolver.String(),
			"answered": strconv.FormatBool(d.Responded),
			"meaning":  "a lookup seen on the wire; the answers are what the resolver returned then, not what the name resolves to now",
		}
		if len(d.Answers) > 0 {
			ex["answers"] = strings.Join(d.Answers, ",")
		}
		if d.Responded {
			ex["rcode"] = strconv.Itoa(d.RCode)
			ex["response_utc"] = rfc(d.ResponseAt)
		}
		if d.QueryAbsent {
			ex["query_in_capture"] = "false: only the response was captured"
		}
		b.add(model.Event{
			Timestamp: d.Time.UTC(), EventType: model.EventDNSQuery, NetworkSource: d.Client.String(), NetworkDest: d.Name, Extra: ex,
		}, fmt.Sprintf("dns:%d", i+1), fmt.Sprintf("%s %s? %s -> %s", d.Protocol, d.QType, d.Name, strings.Join(d.Answers, ",")))
	}

	// ---- HTTP
	for i, h := range an.HTTP {
		ex := map[string]string{
			"method": h.Method, "uri": h.URI, "http_uri": h.URI, "status": statusText(h.Status), "http_status": statusText(h.Status),
			"http_host": h.Host, "user_agent": h.UserAgent,
			"client_port": port(h.ClientPort), "server_port": port(h.ServerPort),
			"records_outcome": "false: the capture shows the status the server returned, not what the client or the application did with the response",
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("referrer", h.Referrer)
		set("ntlm_user", h.NTLMUser)
		set("ntlm_domain", h.NTLMDomain)
		set("ntlm_workstation", h.NTLMWorkstation)
		if h.BasicAuthPresent {
			ex["http_basic_auth_present"] = "true"
			set("http_basic_auth_user", h.BasicAuthUser)
		}
		set("content_type", h.ContentType)
		set("content_encoding", h.ContentEncoding)
		set("filename", firstNonEmpty(h.Disposition, urlFileName(h.URI)))
		if h.Disposition != "" {
			ex["has_content_disposition"] = "true"
		}
		set("server_date", rfc(h.ServerDate))
		set("response_utc", rfc(h.ResponseAt))
		set("file_signature", h.Signature)
		if h.Decrypted {
			ex["tls_decrypted"] = "true"
		}
		if h.BodyIsText {
			ex["body_is_text"] = "true"
		}
		set("body_preview", h.ResponseBodyPreview)
		set("http_response_body", h.RespBodyPreview)
		if len(h.ScriptIndicators) > 0 {
			ex["script_indicators"] = strings.Join(h.ScriptIndicators, ",")
		}
		if h.RequestBodySize > 0 {
			ex["request_body_size"] = strconv.FormatUint(h.RequestBodySize, 10)
			ex["req_bytes"] = strconv.FormatUint(h.RequestBodySize, 10)
			set("request_body_sha256", h.RequestBodySHA256)
		}
		set("http_request_body", h.RequestBodyPreview)
		if h.RequestBodyPreview != "" {
			ex["req_body_preview"] = clipUTF8(h.RequestBodyPreview, 512)
		}
		if len(h.RequestBodyIndicators) > 0 {
			ex["req_body_indicators"] = strings.Join(h.RequestBodyIndicators, ",")
		}
		set("req_body_magic", h.RequestBodyMagic)
		if h.RequestBodyEntropy > 0 {
			ex["req_body_entropy"] = fmt.Sprintf("%.3f", h.RequestBodyEntropy)
		}
		if h.FlaskSession {
			ex["http_flask_session"] = "true"
			set("cookie_name", h.FlaskCookieName)
			ex["cookie_compressed"] = strconv.FormatBool(h.FlaskCookieCompressed)
			set("cookie_user_id", h.CookieUserID)
			set("cookie_payload_preview", h.CookiePayloadPreview)
		}
		set("cve_hint", h.CVEHint)
		set("havoc_agent_id", h.HavocAgentID)
		set("havoc_command_id", h.HavocCommandID)
		set("decoded_response_preview", h.DecodedRespPreview)
		switch {
		case h.ResponseAbsent:
			ex["reassembly"] = "no_response"
		case h.Complete:
			ex["reassembly"] = "complete"
			ex["bytes"] = strconv.FormatUint(h.BodySize, 10)
			ex["response_size"] = strconv.FormatUint(h.BodySize, 10)
			ex["response_sha256"] = h.BodySHA256
		default:
			ex["reassembly"] = "incomplete"
			ex["bytes_seen"] = strconv.FormatUint(h.BodySize, 10)
		}
		set("reassembly_note", h.Incomplete)
		if h.RequestAbsent {
			ex["request_in_capture"] = "false: only the response was captured"
		}
		if h.Status == 206 && h.Complete {
			ex["partial_content"] = "true"
			ex["hash_of"] = "a byte range of the object (HTTP 206), not the whole object; it will not match the object's own hash"
		}
		if h.ContentEncoding != "" && h.Complete {
			ex["hash_of"] = "the body as sent, still " + h.ContentEncoding + "-encoded"
		}
		ts := h.RequestAt
		if ts.IsZero() {
			ts = h.ResponseAt
		}
		evUser := h.NTLMUser
		if evUser == "" && h.BasicAuthPresent && h.BasicAuthUser != "" {
			evUser = h.BasicAuthUser
		}
		b.add(model.Event{
			Timestamp: ts.UTC(), EventType: model.EventWebRequest,
			User:          evUser,
			NetworkSource: h.Client.String(), NetworkDest: h.Server.String(), NetworkDestPort: int(h.ServerPort), Extra: ex,
		}, fmt.Sprintf("http:%d", i+1),
			fmt.Sprintf("%s %s%s -> %d %s sha256=%s", h.Method, h.Host, h.URI, h.Status, h.Signature, h.BodySHA256))
	}

	// ---- SMB2 operations
	for i, sm := range an.SMB {
		meaning := "an SMB2 protocol operation or NTLM message observed on the wire; the capture does not show whether the server granted access"
		if sm.HasStatus {
			meaning = "an SMB2 SESSION_SETUP server response status observed on the wire"
		}
		ex := map[string]string{
			"protocol":    "tcp",
			"application": "smb2",
			"smb_event":   "true",
			"smb_action":  sm.Action,
			"client_port": port(sm.ClientPort),
			"meaning":     meaning,
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("smb_command", sm.Command)
		set("smb_share", sm.Share)
		set("smb_file", sm.File)
		set("smb_user", sm.User)
		set("smb_domain", sm.Domain)
		set("smb_workstation", sm.Workstation)
		set("smb_target", sm.Target)
		set("ntlm_user", sm.User)
		set("ntlm_domain", sm.Domain)
		set("ntlm_workstation", sm.Workstation)
		if sm.HasStatus {
			ex["smb_ntstatus"] = fmt.Sprintf("0x%08x", sm.StatusCode)
			set("smb_status_name", sm.StatusName)
		}
		raw := fmt.Sprintf("smb2 %s %s:%d -> %s:%d", sm.Action, sm.Client, sm.ClientPort, sm.Server, sm.ServerPort)
		switch sm.Action {
		case "tree_connect":
			raw += " share=" + sm.Share
		case "file_create":
			raw += " file=" + sm.File
		case "ntlm_auth":
			if sm.Domain != "" || sm.User != "" {
				raw += fmt.Sprintf(" user=%s\\%s", sm.Domain, sm.User)
			}
			if sm.Workstation != "" {
				raw += " workstation=" + sm.Workstation
			}
			if sm.Target != "" {
				raw += " target=" + sm.Target
			}
		case "session_setup_response":
			raw += fmt.Sprintf(" status=0x%08x", sm.StatusCode)
			if sm.StatusName != "" {
				raw += "(" + sm.StatusName + ")"
			}
			if sm.Domain != "" || sm.User != "" {
				raw += fmt.Sprintf(" user=%s\\%s", sm.Domain, sm.User)
			}
			if sm.Workstation != "" {
				raw += " workstation=" + sm.Workstation
			}
		}
		b.add(model.Event{
			Timestamp:       sm.Time.UTC(),
			EventType:       model.EventNetworkConnection,
			NetworkSource:   sm.Client.String(),
			NetworkDest:     sm.Server.String(),
			NetworkDestPort: int(sm.ServerPort),
			User:            sm.User,
			FilePath:        firstNonEmpty(sm.File, sm.Share),
			Extra:           ex,
		}, fmt.Sprintf("smb:%d", i+1), raw)
	}

	// ---- TLS & QUIC Initial handshakes (JA3, JA4, JA3S, ALPN, X.509 leaf certificate)
	for i, tl := range an.TLS {
		transport := tl.Transport
		if transport == "" {
			transport = "tcp"
		}
		protoStr := "tcp"
		appStr := "tls"
		if transport == "quic" {
			protoStr = "udp"
			appStr = "quic"
		}
		ex := map[string]string{
			"protocol":      protoStr,
			"application":   appStr,
			"tls_transport": transport,
			"client_port":   port(tl.ClientPort),
			"server_port":   port(tl.ServerPort),
		}
		if tl.Decrypted {
			ex["tls_decrypted"] = "true"
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("tls_version", tl.Version)
		set("tls_server_name", tl.ServerName)
		set("tls_alpn", tl.ALPN)
		set("ja3", tl.JA3)
		set("ja4", tl.JA4)
		set("ja3s", tl.JA3S)
		set("tls_cipher", tl.ChosenCipher)
		if tl.HasCert {
			set("cert_subject", tl.CertSubject)
			set("cert_issuer", tl.CertIssuer)
			set("cert_serial", tl.CertSerial)
			set("cert_not_before", rfc(tl.CertNotBefore))
			set("cert_not_after", rfc(tl.CertNotAfter))
			ex["cert_self_signed"] = strconv.FormatBool(tl.CertSelfSigned)
			set("cert_sha256", tl.CertSHA256)
		}
		b.add(model.Event{
			Timestamp:       tl.Time.UTC(),
			EventType:       model.EventTLSHandshake,
			NetworkSource:   tl.Client.String(),
			NetworkDest:     tl.Server.String(),
			NetworkDestPort: int(tl.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("tls:%d", i+1),
			fmt.Sprintf("tls %s:%d -> %s:%d sni=%s ja3=%s ja4=%s ja3s=%s", tl.Client, tl.ClientPort, tl.Server, tl.ServerPort, tl.ServerName, tl.JA3, tl.JA4, tl.JA3S))
	}

	// ---- FTP commands & auth responses (PASS arguments are never stored)
	for i, ft := range an.FTP {
		evType := model.EventNetworkConnection
		if ft.Command == "RETR" || ft.Command == "STOR" || ft.Command == "APPE" {
			evType = model.EventNetworkFileTransfer
		}
		ex := map[string]string{
			"protocol":    "tcp",
			"application": "ftp",
			"client_port": port(ft.ClientPort),
			"ftp_command": ft.Command,
		}
		if ft.Arg != "" {
			ex["ftp_arg"] = ft.Arg
			if evType == model.EventNetworkFileTransfer {
				ex["filename"] = ft.Arg
			}
		}
		if ft.RemoteDir != "" {
			ex["ftp_remote_dir"] = ft.RemoteDir
		}
		if ft.DataPort > 0 {
			ex["ftp_data_port"] = strconv.Itoa(int(ft.DataPort))
		}
		if ft.DataBytes > 0 {
			ex["ftp_data_bytes"] = strconv.FormatUint(ft.DataBytes, 10)
		}
		if ft.DataMagic != "" {
			ex["ftp_data_magic"] = ft.DataMagic
		}
		if ft.ResponseCode > 0 {
			ex["ftp_response_code"] = strconv.Itoa(ft.ResponseCode)
		}
		if ft.ResponseMsg != "" {
			ex["ftp_response_msg"] = ft.ResponseMsg
		}
		switch ft.Command {
		case "AUTH_OK":
			ex["ftp_auth_status"] = "success"
		case "AUTH_FAIL":
			ex["ftp_auth_status"] = "failure"
		}
		filePath := ft.Arg
		if ft.Command == "AUTH_OK" || ft.Command == "AUTH_FAIL" {
			filePath = ""
		}
		raw := fmt.Sprintf("ftp %s:%d -> %s:%d user=%s cmd=%s arg=%s", ft.Client, ft.ClientPort, ft.Server, ft.ServerPort, ft.User, ft.Command, ft.Arg)
		if ft.ResponseCode > 0 {
			raw += fmt.Sprintf(" code=%d", ft.ResponseCode)
		}
		b.add(model.Event{
			Timestamp:       ft.Time.UTC(),
			User:            ft.User,
			EventType:       evType,
			FilePath:        filePath,
			NetworkSource:   ft.Client.String(),
			NetworkDest:     ft.Server.String(),
			NetworkDestPort: int(ft.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("ftp:%d", i+1), raw)
	}

	// ---- SMTP mail transactions
	for i, sm := range an.SMTP {
		ex := map[string]string{
			"protocol":    "tcp",
			"application": "smtp",
			"client_port": port(sm.ClientPort),
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("smtp_helo", sm.Helo)
		set("smtp_mailfrom", sm.MailFrom)
		if len(sm.RcptTo) > 0 {
			ex["smtp_rcptto"] = strings.Join(sm.RcptTo, ",")
		}
		set("smtp_from", sm.From)
		set("smtp_to", sm.To)
		set("smtp_subject", sm.Subject)
		set("smtp_msg_id", sm.MessageID)
		set("smtp_mailer", sm.Mailer)
		set("smtp_attachment", sm.Attachment)
		b.add(model.Event{
			Timestamp:       sm.Time.UTC(),
			EventType:       model.EventNetworkConnection,
			FilePath:        sm.Attachment,
			NetworkSource:   sm.Client.String(),
			NetworkDest:     sm.Server.String(),
			NetworkDestPort: int(sm.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("smtp:%d", i+1),
			fmt.Sprintf("smtp %s -> %s from=%s to=%s subject=%q", sm.Client, sm.Server, sm.MailFrom, strings.Join(sm.RcptTo, ","), sm.Subject))
	}

	// ---- Kerberos v5 (port 88 UDP/TCP)
	for i, kb := range an.Kerberos {
		ex := map[string]string{
			"application":      "kerberos",
			"client_port":      port(kb.ClientPort),
			"krb_request_type": kb.MsgType,
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("krb_client", kb.CName)
		set("krb_realm", kb.Realm)
		set("krb_service", kb.SName)
		set("krb_cipher", kb.Cipher)
		set("krb_error_msg", kb.ErrorCode)
		if kb.WeakEncryption {
			ex["krb_weak_encryption"] = "true"
		}
		b.add(model.Event{
			Timestamp:       kb.Time.UTC(),
			User:            kb.CName,
			EventType:       model.EventNetworkKerberos,
			NetworkSource:   kb.Client.String(),
			NetworkDest:     kb.Server.String(),
			NetworkDestPort: int(kb.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("krb5:%d", i+1),
			fmt.Sprintf("krb5 %s %s -> %s client=%s service=%s cipher=%s err=%s", kb.MsgType, kb.Client, kb.Server, kb.CName, kb.SName, kb.Cipher, kb.ErrorCode))
	}

	// ---- DCE/RPC over SMB2 pipes or direct TCP
	for i, rp := range an.DCERPC {
		ex := map[string]string{
			"protocol":         "tcp",
			"application":      "dcerpc",
			"client_port":      port(rp.ClientPort),
			"dcerpc_transport": rp.Transport,
			"dcerpc_pdu":       rp.PDUType,
			"dcerpc_uuid":      rp.UUID,
			"dcerpc_interface": rp.Interface,
		}
		if rp.HasOpnum {
			ex["dcerpc_opnum"] = strconv.Itoa(rp.Opnum)
		}
		if rp.Operation != "" {
			ex["dcerpc_operation"] = rp.Operation
		}
		b.add(model.Event{
			Timestamp:       rp.Time.UTC(),
			EventType:       model.EventNetworkConnection,
			NetworkSource:   rp.Client.String(),
			NetworkDest:     rp.Server.String(),
			NetworkDestPort: int(rp.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("dcerpc:%d", i+1),
			fmt.Sprintf("dcerpc %s %s %s:%d -> %s:%d iface=%s op=%s", rp.Transport, rp.PDUType, rp.Client, rp.ClientPort, rp.Server, rp.ServerPort, rp.Interface, rp.Operation))
	}

	// ---- DHCP host attribution
	for i, dh := range an.DHCP {
		ex := map[string]string{
			"protocol":      "udp",
			"application":   "dhcp",
			"dhcp_msg_type": dh.MessageType,
			"dhcp_mac":      dh.MAC,
		}
		if dh.AssignedIP.IsValid() && !dh.AssignedIP.IsUnspecified() {
			ex["dhcp_assigned_ip"] = dh.AssignedIP.String()
		}
		if dh.Hostname != "" {
			ex["dhcp_hostname"] = dh.Hostname
		}
		if dh.LeaseSec > 0 {
			ex["dhcp_lease_time"] = strconv.FormatUint(uint64(dh.LeaseSec), 10)
		}
		dst := dh.ServerIP.String()
		if dh.AssignedIP.IsValid() && !dh.AssignedIP.IsUnspecified() {
			dst = dh.AssignedIP.String()
		}
		b.add(model.Event{
			Timestamp:       dh.Time.UTC(),
			Host:            dh.Hostname,
			EventType:       model.EventNetworkConnection,
			NetworkSource:   dh.ClientIP.String(),
			NetworkDest:     dst,
			NetworkDestPort: 67,
			Extra:           ex,
		}, fmt.Sprintf("dhcp:%d", i+1),
			fmt.Sprintf("dhcp %s mac=%s ip=%s host=%s", dh.MessageType, dh.MAC, ex["dhcp_assigned_ip"], dh.Hostname))
	}

	// ---- ARP mappings & spoofing conflicts
	for i, ar := range an.ARP {
		ex := map[string]string{
			"protocol":    "arp",
			"application": "arp",
			"arp_opcode":  ar.Opcode,
			"arp_mac":     ar.SenderMAC,
		}
		if ar.Conflict {
			ex["arp_conflict"] = "true"
			ex["arp_previous_mac"] = ar.PreviousMAC
		}
		b.add(model.Event{
			Timestamp:     ar.Time.UTC(),
			EventType:     model.EventNetworkConnection,
			NetworkSource: ar.SenderIP.String(),
			NetworkDest:   ar.TargetIP.String(),
			Extra:         ex,
		}, fmt.Sprintf("arp:%d", i+1),
			fmt.Sprintf("arp %s %s is-at %s conflict=%v prev=%s", ar.Opcode, ar.SenderIP, ar.SenderMAC, ar.Conflict, ar.PreviousMAC))
	}

	// ---- ICMP Echo summaries
	for i, ic := range an.ICMP {
		ex := map[string]string{
			"protocol":             "icmp",
			"application":          "icmp",
			"last_seen_utc":        rfc(ic.Last),
			"icmp_echo_requests":   strconv.FormatUint(ic.EchoRequests, 10),
			"icmp_echo_replies":    strconv.FormatUint(ic.EchoReplies, 10),
			"icmp_max_payload":     strconv.Itoa(ic.MaxPayload),
			"icmp_total_bytes":     strconv.FormatUint(ic.TotalBytes, 10),
			"icmp_unique_payloads": strconv.Itoa(ic.UniquePayloads),
		}
		b.add(model.Event{
			Timestamp:     ic.First.UTC(),
			EventType:     model.EventNetworkConnection,
			NetworkSource: ic.Src.String(),
			NetworkDest:   ic.Dst.String(),
			Extra:         ex,
		}, fmt.Sprintf("icmp:%d", i+1),
			fmt.Sprintf("icmp %s -> %s req=%d rep=%d max_payload=%d total_bytes=%d", ic.Src, ic.Dst, ic.EchoRequests, ic.EchoReplies, ic.MaxPayload, ic.TotalBytes))
	}

	// ---- Wireless 802.11 management & EAPOL observations
	for i, wf := range an.WiFi {
		ex := map[string]string{
			"protocol":        "802.11",
			"application":     "wifi",
			"wifi_event_kind": wf.Kind,
			"last_seen_utc":   rfc(wf.Last),
			"frame_count":     strconv.FormatUint(wf.Count, 10),
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("wifi_ssid", wf.SSID)
		set("wifi_bssid", wf.BSSID)
		set("wifi_client_mac", wf.ClientMAC)
		set("wifi_security", wf.Security)
		if wf.Channel > 0 {
			ex["wifi_channel"] = strconv.Itoa(wf.Channel)
		}
		if wf.Kind == "deauth_flood" {
			ex["wifi_deauth_count"] = strconv.FormatUint(wf.Count, 10)
			ex["wifi_reason_code"] = strconv.Itoa(int(wf.ReasonCode))
		}
		if wf.EAPOLMessages != "" {
			ex["wifi_eapol_messages"] = wf.EAPOLMessages
		}
		if wf.EvilTwinConflict {
			ex["wifi_evil_twin_conflict"] = "true"
		}
		b.add(model.Event{
			Timestamp:     wf.First.UTC(),
			EventType:     model.EventNetworkConnection,
			NetworkSource: firstNonEmpty(wf.ClientMAC, wf.BSSID),
			NetworkDest:   firstNonEmpty(wf.BSSID, wf.SSID),
			Extra:         ex,
		}, fmt.Sprintf("wifi:%d", i+1),
			fmt.Sprintf("802.11 %s ssid=%q bssid=%s client=%s count=%d", wf.Kind, wf.SSID, wf.BSSID, wf.ClientMAC, wf.Count))
	}

	// ---- Microsoft SQL Server [MS-TDS] wire traffic (TCP/1433)
	for i, td := range an.TDS {
		ex := map[string]string{
			"protocol":        "tcp",
			"application":     "mssql_tds",
			"client_port":     port(td.ClientPort),
			"tds_packet_type": td.PacketType,
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("tds_user", td.User)
		set("tds_client_host", td.ClientHost)
		set("tds_app_name", td.AppName)
		set("tds_server_name", td.ServerName)
		set("tds_database", td.Database)
		set("tds_proc_name", td.ProcName)
		set("tds_statement", td.Statement)
		set("tds_sql_query", td.Statement)
		if td.XPCmdshell {
			ex["mssql_xp_cmdshell"] = "true"
		}
		set("mssql_xp_cmdshell_cmd", td.XPCmdshellCmd)
		if len(td.AttackPatterns) > 0 {
			ex["mssql_attack_patterns"] = strings.Join(td.AttackPatterns, ",")
		}
		cmdLine := td.XPCmdshellCmd
		if cmdLine == "" && len(td.AttackPatterns) > 0 {
			cmdLine = td.Statement
		}
		b.add(model.Event{
			Timestamp:       td.Time.UTC(),
			User:            td.User,
			EventType:       model.EventNetworkConnection,
			CommandLine:     cmdLine,
			NetworkSource:   td.Client.String(),
			NetworkDest:     td.Server.String(),
			NetworkDestPort: int(td.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("tds:%d", i+1),
			fmt.Sprintf("tds %s %s:%d -> %s:%d user=%s proc=%s stmt=%q", td.PacketType, td.Client, td.ClientPort, td.Server, td.ServerPort, td.User, td.ProcName, td.Statement))
	}

	// ---- Cleartext interactive reverse-shell TCP sessions
	for i, rs := range an.ReverseShells {
		ex := map[string]string{
			"protocol":                "tcp",
			"application":             "cleartext_shell_session",
			"cleartext_reverse_shell": "true",
			"shell_os_hint":           rs.OSHint,
			"client_port":             port(rs.ClientPort),
			"server_port":             port(rs.ServerPort),
		}
		if rs.Banner != "" {
			ex["shell_banner"] = rs.Banner
		}
		if rs.CommandsSample != "" {
			ex["shell_commands_sample"] = rs.CommandsSample
		}
		if rs.OutputSample != "" {
			ex["shell_output_sample"] = rs.OutputSample
		}
		b.add(model.Event{
			Timestamp:       rs.Time.UTC(),
			EventType:       eventTCPReverseShell,
			CommandLine:     rs.CommandsSample,
			NetworkSource:   rs.Client.String(),
			NetworkDest:     rs.Server.String(),
			NetworkDestPort: int(rs.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("revshell:%d", i+1),
			fmt.Sprintf("tcp_reverse_shell os=%s %s:%d -> %s:%d banner=%q cmds=%q", rs.OSHint, rs.Client, rs.ClientPort, rs.Server, rs.ServerPort, rs.Banner, rs.CommandsSample))
	}

	// ---- clocks
	for i, c := range an.Clock {
		ex := map[string]string{
			"source": c.Source, "role": c.Role, "subject_ip": c.Subject.String(), "peer_ip": c.Peer.String(),
			"observed_utc": rfc(c.Observed), "capture_utc": rfc(c.CaptureAt),
			"meaning": "the subject's own clock as it wrote it, seen at the capture time shown; the difference includes network delay and the second-level resolution of the value",
		}
		if c.Source == "ntp" {
			ex["ntp_version"] = strconv.Itoa(c.Version)
			ex["stratum"] = strconv.Itoa(c.Stratum)
			if c.HasOrigin {
				ex["origin_utc"] = rfc(c.Origin)
				ex["receive_utc"] = rfc(c.Receive)
				ex["transmit_utc"] = rfc(c.Transmit)
			}
			if !c.RequestAt.IsZero() {
				ex["request_capture_utc"] = rfc(c.RequestAt)
			}
		}
		b.add(model.Event{
			Timestamp: c.CaptureAt.UTC(), EventType: model.EventClockObservation,
			NetworkSource: c.Subject.String(), NetworkDest: c.Peer.String(), Extra: ex,
		}, fmt.Sprintf("clock:%d", i+1), fmt.Sprintf("%s %s %s clock=%s seen=%s", c.Source, c.Role, c.Subject, rfc(c.Observed), rfc(c.CaptureAt)))
	}
	for i, h2 := range an.HTTP2 {
		ex := map[string]string{
			"http2_stream_id": strconv.FormatUint(uint64(h2.StreamID), 10),
			"method":          h2.Method,
			"scheme":          h2.Scheme,
			"authority":       h2.Authority,
			"path":            h2.Path,
			"user_agent":      h2.UserAgent,
			"server_header":   h2.ServerHeader,
			"status":          h2.Status,
			"data_bytes":      strconv.FormatUint(h2.DataBytes, 10),
			"decrypted":       strconv.FormatBool(h2.Decrypted),
			"http2_reset":     strconv.FormatBool(h2.Reset),
		}
		if h2.Reset {
			ex["http2_reset_error_code"] = strconv.FormatUint(uint64(h2.ResetErrorCode), 10)
			ex["http2_reset_error"] = h2.ResetErrorName
		}
		if h2.ContentType != "" {
			ex["content_type"] = h2.ContentType
		}
		if h2.ContentEncoding != "" {
			ex["content_encoding"] = h2.ContentEncoding
		}
		if h2.RangeHeader != "" {
			ex["range_header"] = h2.RangeHeader
		}
		if h2.ContentRange != "" {
			ex["content_range"] = h2.ContentRange
		}
		if h2.RequestBytes > 0 {
			ex["request_bytes"] = strconv.FormatUint(h2.RequestBytes, 10)
		}
		if h2.ResponseBytes > 0 {
			ex["response_bytes"] = strconv.FormatUint(h2.ResponseBytes, 10)
		}
		if h2.RequestBodyPreview != "" {
			ex["request_body_preview"] = h2.RequestBodyPreview
		}
		if h2.ResponsePreview != "" {
			ex["response_preview"] = h2.ResponsePreview
		}
		if h2.DisclosurePreview != "" {
			ex["disclosure_preview"] = h2.DisclosurePreview
		}
		if h2.NullByteCount > 0 {
			ex["response_null_bytes"] = strconv.Itoa(h2.NullByteCount)
		}
		summary := fmt.Sprintf("HTTP/2 stream=%d %s %s%s status=%s bytes=%d", h2.StreamID, h2.Method, h2.Authority, h2.Path, h2.Status, h2.DataBytes)
		if h2.Reset {
			summary += fmt.Sprintf(" rst=%s", h2.ResetErrorName)
		}
		b.add(model.Event{
			Timestamp:       h2.Time.UTC(),
			EventType:       model.EventNetworkHTTP2,
			NetworkSource:   h2.Client.String(),
			NetworkDest:     h2.Server.String(),
			NetworkDestPort: int(h2.ServerPort),
			CommandLine:     summary,
			Extra:           ex,
		}, fmt.Sprintf("http2:%d:stream:%d", i+1, h2.StreamID), summary)
	}
	for i, tun := range an.Tunnels {
		protoName := "tcp"
		if tun.Proto == pcap.ProtoUDP {
			protoName = "udp"
		}
		ex := map[string]string{
			"tunnel_protocol": tun.Protocol,
			"tunnel_target":   tun.Target,
			"transport_proto": protoName,
			"detail":          tun.Detail,
		}
		summary := fmt.Sprintf("Tunnel %s %s:%d -> %s:%d target=%s", tun.Protocol, tun.Client, tun.ClientPort, tun.Server, tun.ServerPort, tun.Target)
		b.add(model.Event{
			Timestamp:       tun.Time.UTC(),
			EventType:       model.EventNetworkTunnel,
			NetworkSource:   tun.Client.String(),
			NetworkDest:     tun.Server.String(),
			NetworkDestPort: int(tun.ServerPort),
			CommandLine:     summary,
			Extra:           ex,
		}, fmt.Sprintf("tunnel:%d:%s", i+1, tun.Protocol), summary)
	}
	for i, obj := range an.Objects {
		uri := firstNonEmpty(obj.URI, obj.HTTPURI)
		httpHost := firstNonEmpty(obj.HTTPHost, obj.Host)
		sizeStr := strconv.FormatUint(obj.Size, 10)
		ex := map[string]string{
			"protocol":       obj.Protocol,
			"filename":       obj.Filename,
			"uri":            uri,
			"content_type":   obj.ContentType,
			"magic_type":     obj.MagicType,
			"byte_size":      sizeStr,
			"payload_size":   sizeStr,
			"sha256":         obj.SHA256,
			"entropy":        fmt.Sprintf("%.3f", obj.Entropy),
			"magic_mismatch": strconv.FormatBool(obj.MagicMismatch),
		}
		if obj.Direction != "" {
			ex["transfer_direction"] = obj.Direction
		}
		if obj.Mechanism != "" {
			ex["transfer_mechanism"] = obj.Mechanism
		}
		if obj.HTTPMethod != "" {
			ex["http_method"] = obj.HTTPMethod
		}
		if uri != "" {
			ex["http_uri"] = uri
		}
		if httpHost != "" {
			ex["http_host"] = httpHost
		}
		if obj.HTTPUserAgent != "" {
			ex["http_user_agent"] = obj.HTTPUserAgent
		}
		if obj.HTTPStatus > 0 {
			ex["http_status"] = strconv.Itoa(obj.HTTPStatus)
		}
		if len(obj.ScriptMarkers) > 0 {
			ex["script_markers"] = strings.Join(obj.ScriptMarkers, ",")
		}
		summary := fmt.Sprintf("PCAP %s object %q magic=%s ct=%s size=%d entropy=%.3f mismatch=%t sha256=%s",
			obj.Protocol, obj.Filename, obj.MagicType, obj.ContentType, obj.Size, obj.Entropy, obj.MagicMismatch, obj.SHA256)
		if obj.Direction == "upload" {
			summary = fmt.Sprintf("PCAP %s upload %q via %s %s%s magic=%s ct=%s size=%d sha256=%s",
				obj.Protocol, obj.Filename, obj.HTTPMethod, httpHost, uri, obj.MagicType, obj.ContentType, obj.Size, obj.SHA256)
		}
		b.add(model.Event{
			Timestamp:       obj.Time.UTC(),
			EventType:       model.EventNetworkFileTransfer,
			NetworkSource:   obj.Client.String(),
			NetworkDest:     obj.Server.String(),
			NetworkDestPort: int(obj.ServerPort),
			FilePath:        obj.Filename,
			CommandLine:     summary,
			Extra:           ex,
		}, fmt.Sprintf("object:%d:%s", i+1, obj.Protocol), summary)
	}
	// ---- RFC 6455 WebSocket sessions upgraded from HTTP 101
	for i, ws := range an.WebSockets {
		durMs := ws.LastTS.Sub(ws.FirstTS).Milliseconds()
		if durMs < 0 {
			durMs = 0
		}
		ex := map[string]string{
			"protocol":          "websocket",
			"application":       "websocket",
			"client_port":       port(ws.SrcPort),
			"server_port":       port(ws.DstPort),
			"http_host":         ws.Host,
			"http_uri":          ws.URI,
			"user_agent":        ws.UserAgent,
			"ws_frames_c2s":     strconv.FormatUint(ws.FramesC2S, 10),
			"ws_frames_s2c":     strconv.FormatUint(ws.FramesS2C, 10),
			"ws_bytes_c2s":      strconv.FormatUint(ws.BytesC2S, 10),
			"ws_bytes_s2c":      strconv.FormatUint(ws.BytesS2C, 10),
			"ws_text_frames":    strconv.FormatUint(ws.TextFrames, 10),
			"ws_binary_frames":  strconv.FormatUint(ws.BinaryFrames, 10),
			"ws_control_frames": strconv.FormatUint(ws.ControlFrames, 10),
			"ws_entropy_c2s":    fmt.Sprintf("%.3f", ws.EntropyC2S),
			"ws_entropy_s2c":    fmt.Sprintf("%.3f", ws.EntropyS2C),
			"ws_base64_frames":  strconv.FormatUint(ws.Base64FrameCount, 10),
			"ws_json_frames":    strconv.FormatUint(ws.JSONFrameCount, 10),
			"ws_duration_ms":    strconv.FormatInt(durMs, 10),
			"dst_is_ip_literal": strconv.FormatBool(hostIsIPLiteral(ws.Host)),
			"last_seen_utc":     rfc(ws.LastTS),
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("ws_origin", ws.Origin)
		set("ws_sec_key", ws.SecWebSocketKey)
		set("ws_first_c2s_preview", ws.FirstC2SPreview)
		set("ws_first_s2c_preview", ws.FirstS2CPreview)
		summary := fmt.Sprintf("websocket %s:%d -> %s:%d host=%s uri=%s frames=%d/%d bytes=%d/%d",
			ws.SrcIP, ws.SrcPort, ws.DstIP, ws.DstPort, ws.Host, ws.URI, ws.FramesC2S, ws.FramesS2C, ws.BytesC2S, ws.BytesS2C)
		b.add(model.Event{
			Timestamp:       ws.FirstTS.UTC(),
			EventType:       model.EventWebSocketSession,
			NetworkSource:   ws.SrcIP.String(),
			NetworkDest:     ws.DstIP.String(),
			NetworkDestPort: int(ws.DstPort),
			Extra:           ex,
		}, fmt.Sprintf("websocket:%d", i+1), summary)
	}

	// ---- LDAP operations (TCP/389 & TCP/3268)
	for i, ld := range an.LDAP {
		ex := map[string]string{
			"protocol":    "ldap",
			"ldap_op":     ld.Op,
			"client_port": port(ld.ClientPort),
			"server_port": port(ld.ServerPort),
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("ldap_dn", ld.DN)
		set("ldap_auth", ld.Auth)
		set("ldap_scope", ld.Scope)
		set("ldap_filter", ld.Filter)
		if len(ld.Attributes) > 0 {
			ex["ldap_attributes"] = strings.Join(ld.Attributes, ",")
		}
		summary := fmt.Sprintf("ldap %s %s:%d -> %s:%d dn=%q filter=%q attrs=%s",
			ld.Op, ld.Client, ld.ClientPort, ld.Server, ld.ServerPort, ld.DN, ld.Filter, strings.Join(ld.Attributes, ","))
		b.add(model.Event{
			Timestamp:       ld.Time.UTC(),
			EventType:       model.EventNetworkLDAP,
			NetworkSource:   ld.Client.String(),
			NetworkDest:     ld.Server.String(),
			NetworkDestPort: int(ld.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("ldap:%d", i+1), summary)
	}

	// ---- MySQL/MariaDB COM_QUERY wire statements (TCP/3306)
	for i, mq := range an.MySQL {
		ex := map[string]string{
			"protocol":      "mysql",
			"mysql_command": mq.Command,
			"sql_query":     mq.Query,
			"query_bytes":   strconv.FormatUint(mq.QueryBytes, 10),
			"client_port":   port(mq.ClientPort),
			"server_port":   port(mq.ServerPort),
		}
		if len(mq.Indicators) > 0 {
			ex["mysql_indicators"] = strings.Join(mq.Indicators, ",")
		}
		if mq.StagedBinaryMagic != "" {
			ex["staged_binary_magic"] = mq.StagedBinaryMagic
		}
		if mq.StagedBinarySHA256 != "" {
			ex["staged_binary_sha256"] = mq.StagedBinarySHA256
		}
		if mq.StagedBinarySize > 0 {
			ex["staged_binary_size"] = strconv.FormatUint(mq.StagedBinarySize, 10)
		}
		if len(mq.StagedBinaryURLs) > 0 {
			ex["staged_binary_urls"] = strings.Join(mq.StagedBinaryURLs, ",")
		}
		summary := fmt.Sprintf("mysql %s %s:%d -> %s:%d bytes=%d indicators=%s query=%q",
			mq.Command, mq.Client, mq.ClientPort, mq.Server, mq.ServerPort, mq.QueryBytes, strings.Join(mq.Indicators, ","), mq.Query)
		b.add(model.Event{
			Timestamp:       mq.Time.UTC(),
			EventType:       model.EventNetworkMySQL,
			CommandLine:     mq.Query,
			NetworkSource:   mq.Client.String(),
			NetworkDest:     mq.Server.String(),
			NetworkDestPort: int(mq.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("mysql:%d", i+1), summary)
	}

	// ---- Redis RESP administrative & abuse commands (TCP/6379 or confirmed RESP2)
	for i, rd := range an.Redis {
		ex := map[string]string{
			"protocol":      "redis",
			"redis_command": rd.Command,
			"client_port":   port(rd.ClientPort),
			"server_port":   port(rd.ServerPort),
		}
		if rd.Args != "" {
			ex["redis_args"] = rd.Args
		}
		if len(rd.Indicators) > 0 {
			ex["redis_indicators"] = strings.Join(rd.Indicators, ",")
		}
		cmdLine := rd.Command
		if rd.Args != "" {
			cmdLine = rd.Command + " " + rd.Args
		}
		summary := fmt.Sprintf("redis %s %s:%d -> %s:%d indicators=%s args=%q",
			rd.Command, rd.Client, rd.ClientPort, rd.Server, rd.ServerPort, strings.Join(rd.Indicators, ","), rd.Args)
		b.add(model.Event{
			Timestamp:       rd.Time.UTC(),
			EventType:       model.EventNetworkRedis,
			CommandLine:     cmdLine,
			NetworkSource:   rd.Client.String(),
			NetworkDest:     rd.Server.String(),
			NetworkDestPort: int(rd.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("redis:%d", i+1), summary)
	}

	// ---- JetDirect / PJL commands & printer responses (TCP/9100 or UEL/@PJL)
	for i, pj := range an.PJL {
		ex := map[string]string{
			"protocol":      "pjl",
			"client_port":   port(pj.ClientPort),
			"server_port":   port(pj.ServerPort),
			"pjl_command":   pj.Command,
			"pjl_direction": pj.Direction,
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("pjl_path", pj.Path)
		if pj.Size > 0 {
			ex["pjl_size"] = strconv.FormatInt(pj.Size, 10)
		}
		if pj.Offset > 0 {
			ex["pjl_offset"] = strconv.FormatInt(pj.Offset, 10)
		}
		set("pjl_detail", pj.Detail)
		cmdLine := pj.Command
		if pj.Path != "" {
			cmdLine += " " + pj.Path
		} else if pj.Detail != "" {
			cmdLine += " " + pj.Detail
		}
		summary := fmt.Sprintf("pjl %s %s %s:%d -> %s:%d path=%q size=%d detail=%q",
			pj.Direction, pj.Command, pj.Client, pj.ClientPort, pj.Server, pj.ServerPort, pj.Path, pj.Size, pj.Detail)
		b.add(model.Event{
			Timestamp:       pj.Time.UTC(),
			EventType:       model.EventNetworkPJL,
			FilePath:        pj.Path,
			CommandLine:     cmdLine,
			NetworkSource:   pj.Client.String(),
			NetworkDest:     pj.Server.String(),
			NetworkDestPort: int(pj.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("pjl:%d", i+1), summary)
	}

	// ---- SIP / VoIP signaling messages (UDP/TCP 5060/5061 or SIP signature)
	for i, sp := range an.SIP {
		ex := map[string]string{
			"protocol":        "sip",
			"transport_proto": proto(sp.Proto),
			"client_port":     port(sp.ClientPort),
			"server_port":     port(sp.ServerPort),
			"sip_is_response": strconv.FormatBool(sp.IsResponse),
		}
		set := func(k, v string) {
			if v != "" {
				ex[k] = v
			}
		}
		set("sip_method", sp.Method)
		if sp.StatusCode > 0 {
			ex["sip_status"] = strconv.Itoa(sp.StatusCode)
		}
		set("sip_reason", sp.Reason)
		set("sip_request_uri", sp.RequestURI)
		set("sip_from", sp.From)
		set("sip_to", sp.To)
		set("sip_call_id", sp.CallID)
		set("sip_user_agent", sp.UserAgent)
		set("sip_cseq", sp.CSeq)
		set("sip_auth_user", sp.AuthUser)
		set("sdp_media_ip", sp.SDPMediaIP)
		if sp.SDPMediaPort > 0 {
			ex["sdp_media_port"] = port(sp.SDPMediaPort)
		}
		var summary string
		if sp.IsResponse {
			summary = fmt.Sprintf("sip/%s %d %s %s:%d <- %s:%d from=%q to=%q call_id=%q",
				proto(sp.Proto), sp.StatusCode, sp.Reason, sp.Client, sp.ClientPort, sp.Server, sp.ServerPort, sp.From, sp.To, sp.CallID)
		} else {
			summary = fmt.Sprintf("sip/%s %s %s %s:%d -> %s:%d from=%q to=%q call_id=%q",
				proto(sp.Proto), sp.Method, sp.RequestURI, sp.Client, sp.ClientPort, sp.Server, sp.ServerPort, sp.From, sp.To, sp.CallID)
		}
		b.add(model.Event{
			Timestamp:       sp.Time.UTC(),
			EventType:       model.EventNetworkSIP,
			User:            sp.AuthUser,
			NetworkSource:   sp.Client.String(),
			NetworkDest:     sp.Server.String(),
			NetworkDestPort: int(sp.ServerPort),
			Extra:           ex,
		}, fmt.Sprintf("sip:%d", i+1), summary)
	}

	// ---- USB HID keyboard sessions (USBMon / USBPcap boot-protocol keystroke reconstruction)
	for i, kb := range an.USBKeyboards {
		ex := map[string]string{
			"protocol":        "usb_hid",
			"usb_device_id":   kb.DeviceID,
			"report_count":    strconv.FormatUint(kb.ReportCount, 10),
			"keystroke_count": strconv.FormatUint(kb.KeystrokeCount, 10),
			"first_seen":      rfc(kb.First),
			"last_seen":       rfc(kb.Last),
		}
		if kb.Text != "" {
			ex["reconstructed_text"] = clipUTF8(kb.Text, 4096)
		}
		if len(kb.SpecialKeys) > 0 {
			ex["special_keys"] = strings.Join(kb.SpecialKeys, ",")
		}
		if len(kb.Indicators) > 0 {
			ex["usb_indicators"] = strings.Join(kb.Indicators, ",")
		}
		summary := fmt.Sprintf("usb_hid keyboard device=%s reports=%d keystrokes=%d specials=%s indicators=%s",
			kb.DeviceID, kb.ReportCount, kb.KeystrokeCount, strings.Join(kb.SpecialKeys, ","), strings.Join(kb.Indicators, ","))
		b.add(model.Event{
			Timestamp:   kb.First.UTC(),
			EventType:   model.EventUSBHIDKeyboard,
			CommandLine: clipUTF8(kb.Text, 1024),
			Extra:       ex,
		}, fmt.Sprintf("usb_hid:%d", i+1), summary)
	}
	return b.out
}

func clipUTF8(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	b := []byte(s[:maxLen])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

func hostIsIPLiteral(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return true
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	_, err := netip.ParseAddr(h)
	return err == nil
}

func statusText(code int) string {
	if code == 0 {
		return ""
	}
	return strconv.Itoa(code)
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// urlFileName is the last path element of a request URL, without its query.
func urlFileName(uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		uri = uri[:i]
	}
	if strings.HasSuffix(uri, "/") {
		return ""
	}
	n := path.Base(uri)
	if n == "." || n == "/" || len(n) > 255 {
		return ""
	}
	return n
}
