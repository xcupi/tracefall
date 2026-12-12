package pcap

import (
	"bytes"
	"io"
	"net/netip"
	"sort"
	"time"
)

// Limits bound every table. A capture is untrusted and can be gigabytes of
// scanning noise; reaching a limit is reported in Analysis.Notes, never
// silent.
type Limits struct {
	MaxFlows         int // concurrent TCP flows tracked
	MaxConversations int
	MaxDNS           int
	MaxHTTP          int
	MaxClock         int
	MaxPendingDNS    int
	MaxSMB           int
	MaxTLS           int
	MaxFTP           int
	MaxSMTP          int
	MaxKerberos      int
	MaxDCERPC        int
	MaxDHCP          int
	MaxARP           int
	MaxICMP          int
	MaxTDS           int
	MaxHTTP2         int
	MaxTunnels       int
	MaxObjects       int
	MaxReverseShells int
	MaxWebSockets    int
	MaxLDAPOps       int
	MaxMySQL         int
	MaxRedis         int
	MaxPJL           int
	MaxSIP           int
	KeyLog           *KeyLog // optional read-only SSLKEYLOGFILE secrets
}

// DefaultLimits suit a capture of a few hundred megabytes.
func DefaultLimits() Limits {
	return Limits{
		MaxFlows: 200_000, MaxConversations: 200_000, MaxDNS: 200_000, MaxHTTP: 100_000,
		MaxClock: 50_000, MaxPendingDNS: 20_000, MaxSMB: defaultMaxSMB, MaxTLS: defaultMaxTLS,
		MaxFTP: defaultMaxFTP, MaxSMTP: defaultMaxSMTP, MaxKerberos: defaultMaxKerberos,
		MaxDCERPC: defaultMaxDCERPC, MaxDHCP: defaultMaxDHCP, MaxARP: defaultMaxARP, MaxICMP: defaultMaxICMP,
		MaxTDS: defaultMaxTDS, MaxHTTP2: defaultMaxHTTP2, MaxTunnels: defaultMaxTunnels, MaxObjects: defaultMaxObjects,
		MaxReverseShells: defaultMaxRevShells, MaxWebSockets: defaultMaxWebSockets,
		MaxLDAPOps: defaultMaxLDAPOps, MaxMySQL: defaultMaxMySQL, MaxRedis: defaultMaxRedis,
		MaxPJL: defaultMaxPJL, MaxSIP: defaultMaxSIP,
	}
}

// Conversation is all traffic between one client and one service: the same
// client address, server address, server port and protocol, however many
// connections that took.
type Conversation struct {
	Proto       uint8
	Client      netip.Addr
	Server      netip.Addr
	ServerPort  uint16
	First, Last time.Time

	PktsToServer, PktsToClient   uint64
	BytesToServer, BytesToClient uint64 // transport payload bytes
	Connections                  int    // distinct TCP connections (SYNs seen, or flows begun mid-stream)
	Established                  int    // connections whose SYN-ACK was seen

	// Application is set only from the content of the traffic: the bytes
	// were parsed as that protocol. ServiceHint comes from the port alone
	// and proves nothing.
	Application string
	ServiceHint string

	// Sessions are the Remote Desktop connections that carried real traffic
	// (not a bare handshake or a probe), each with its client port, which is
	// what ties a connection to a logon event that names the same port.
	Sessions        []Session
	RDPCookie       string // mstshash from the connection request, if present
	RDPProtocols    string // protocols the client offered
	TLSServerName   string // SNI from the first client hello seen
	TLSJA3          string // JA3 from the first client hello seen
	TLSJA4          string // JA4 from the first client hello seen
	TLSJA3S         string // JA3S from the first server hello seen
	SSHClientBanner string // SSH client identification string
	SSHServerBanner string // SSH server identification string
	HASSH           string // SSH client KEXINIT MD5 fingerprint
	HASSHServer     string // SSH server KEXINIT MD5 fingerprint
	SMBReadBytes    uint64 // cumulative SMB2_READ response payload bytes
	SMBWriteBytes   uint64 // cumulative SMB2_WRITE request payload bytes
	OpenWireClass   string // Apache ActiveMQ OpenWire exploit class name, if observed
	OpenWireURL     string // URL accompanying an OpenWire exploit payload, if observed

	order int // creation order, for stable output
}

// Session is one TCP connection.
type Session struct {
	ClientPort  uint16
	First, Last time.Time
	Packets     uint64
	Bytes       uint64
}

// recordSession writes a finished Remote Desktop connection that carried real
// traffic into its conversation, once.
func (a *analyzer) recordSession(f *flow) {
	if f.recorded {
		return
	}
	f.recorded = true
	if f.rdp && f.conv != nil && f.pkts >= minSessionPackets && len(f.conv.Sessions) < maxSessions*4 {
		f.conv.Sessions = append(f.conv.Sessions, Session{ClientPort: f.client.port, First: f.first, Last: f.last, Packets: f.pkts, Bytes: f.bytes})
	}
	if f.smtpCur != nil {
		a.flushSMTP(f)
	}
	if f.tlsDec != nil {
		a.flushDecryptedTLS(f)
	}
	if f.isHTTP2 {
		a.flushHTTP2(f)
	}
	if f.revShell != nil {
		a.flushRevShell(f)
	}
	if f.ws != nil {
		a.flushWebSocket(f)
	}
	if f.mysql != nil {
		a.flushMySQL(f)
	}
	if f.redis != nil {
		a.flushRedis(f)
	}
	if f.pjl != nil {
		a.flushPJL(f)
	}
	if f.sip != nil {
		a.flushSIP(f)
	}
	if f.ftpDataRecPlus1 > 0 {
		a.flushFTPDataFlow(f)
	}
	if f.tlsRec != nil {
		if isKnownDoHHost(f.tlsRec.ServerName) {
			a.recordTunnel(TunnelRecord{
				Time: f.tlsRec.Time, Proto: ProtoTCP,
				Client: f.tlsRec.Client, Server: f.tlsRec.Server,
				ClientPort: f.tlsRec.ClientPort, ServerPort: f.tlsRec.ServerPort,
				Protocol: "doh", Target: f.tlsRec.ServerName,
				Detail: "TLS connection to known DNS-over-HTTPS (DoH) resolver SNI",
			})
		}
		maxTLS := a.lim.MaxTLS
		if maxTLS <= 0 {
			maxTLS = defaultMaxTLS
		}
		if len(a.an.TLS) < maxTLS {
			a.an.TLS = append(a.an.TLS, *f.tlsRec)
		} else {
			a.note("TLS handshake limit reached: further handshakes are not recorded")
		}
	}
}

// finishFlow ends a connection that a newer one on the same four-tuple has
// replaced.
func (a *analyzer) finishFlow(f *flow, t time.Time, why string) {
	a.endFlow(f, f.last, why)
	a.recordSession(f)
}

// minSessionPackets separates a connection that did something from a
// handshake or a probe.
const minSessionPackets = 20

const maxSessions = 512

// DNSRecord is one name lookup.
type DNSRecord struct {
	Time        time.Time // the query; the response time when the query is not in the capture
	Client      netip.Addr
	Resolver    netip.Addr
	Protocol    string // dns, mdns, llmnr
	ID          uint16
	Name        string
	QType       string
	Answers     []string
	RCode       int
	Responded   bool
	ResponseAt  time.Time
	QueryAbsent bool // a response whose query is not in the capture
}

// HTTPTransaction is one request and the response that answered it.
type HTTPTransaction struct {
	RequestAt  time.Time
	ResponseAt time.Time
	Client     netip.Addr
	Server     netip.Addr
	ClientPort uint16
	ServerPort uint16

	Method, URI, Host, UserAgent, Referrer string
	NTLMUser                               string // NTLMSSP Type 3 username from Authorization: NTLM/Negotiate
	NTLMDomain                             string // NTLMSSP Type 3 domain from Authorization: NTLM/Negotiate
	NTLMWorkstation                        string // NTLMSSP Type 3 workstation from Authorization: NTLM/Negotiate
	BasicAuthUser                          string // decoded username from Authorization: Basic (password is never stored)
	BasicAuthPresent                       bool   // true when an Authorization: Basic header was observed
	RequestBodySize                        uint64
	RequestBodySHA256                      string
	RequestBodyPreview                     string   // printable text/JSON/form-urlencoded preview for POST/PUT/PATCH (<= 1024 bytes)
	RequestBodyIndicators                  []string // high-risk request body indicators detected in bounded POST/PUT/PATCH inspection
	RequestBodyMagic                       string   // sniffed magic signature for large (>= 64 KiB) request bodies
	RequestBodyEntropy                     float64  // Shannon entropy for large (>= 64 KiB) request bodies

	FlaskSession          bool   // true when a Flask/Werkzeug/itsdangerous signed session cookie was decoded
	FlaskCookieName       string // cookie name (e.g. "session")
	FlaskCookieCompressed bool   // true when leading "." zlib-compressed itsdangerous format was used
	CookieUserID          string // user_id / _user_id / username extracted from Flask session JSON
	CookiePayloadPreview  string // decoded Flask session JSON preview (<= 512 bytes)
	CVEHint               string // vulnerability hint (e.g. CVE-2023-27524, CVE-2024-4577)
	HavocAgentID          string // Havoc C2 Demon 32-bit hex Agent ID when 0xDEADBEEF framing is observed
	HavocCommandID        string // Havoc C2 Demon 32-bit hex Command ID when 0xDEADBEEF framing is observed

	Status              int
	ContentType         string
	ContentEncoding     string
	Disposition         string // filename from Content-Disposition, if any
	ServerDate          time.Time
	BodySize            uint64
	BodySHA256          string
	Signature           string   // what the first bytes of the body are, by magic number
	BodyIsText          bool     // true when the sniffed response prefix is printable UTF-8/ASCII text with no binary signature
	ResponseBodyPreview string   // bounded printable preview (<= 512 bytes) for plaintext HTTP script downloads
	RespBodyPreview     string   // bounded printable text/JSON/XML response body preview (<= 2048 bytes)
	DecodedRespPreview  string   // bounded decoded preview when response body carries base64+deflate/zlib payload
	ScriptIndicators    []string // detected interpreter/staging tokens in plaintext HTTP script downloads
	Complete            bool     // body fully reassembled; false after a gap or when the capture ended
	Incomplete          string   // why not
	ResponseAbsent      bool     // request without a response
	RequestAbsent       bool     // response without a request
	Decrypted           bool     // true when extracted from TLS decrypted via SSLKEYLOGFILE / PCAPNG DSB
}

// ClockObservation is a clock value seen on the wire together with the
// capture time of the packet that carried it.
type ClockObservation struct {
	Source    string // "ntp" or "http_date"
	Role      string // "client" or "server" for ntp; "server" for http_date
	Subject   netip.Addr
	Peer      netip.Addr
	CaptureAt time.Time // capture clock
	Observed  time.Time // the subject's clock as it wrote it
	Version   int
	Stratum   int
	Origin    time.Time // ntp reply: the client's transmit time, echoed
	Receive   time.Time // ntp reply: when the server received the request
	Transmit  time.Time
	HasOrigin bool
	RequestAt time.Time // ntp reply: capture time of the request it answers, when seen
}

// Stats counts what the capture held.
type Stats struct {
	Packets        uint64
	Bytes          uint64
	First, Last    time.Time
	LinkTypes      map[int]uint64
	NotDecoded     uint64 // frames that were not IP or whose link type is unsupported
	Fragments      uint64
	Truncated      uint64 // frames captured shorter than on the wire
	TCPFlows       int
	HTTPBroken     int // HTTP flows abandoned after a gap or a malformed message
	OutOfOrderLost uint64
}

// Analysis is everything extracted from one capture.
type Analysis struct {
	Stats         Stats
	Conversations []*Conversation
	DNS           []DNSRecord
	HTTP          []HTTPTransaction
	SMB           []SMBRecord
	TLS           []TLSRecord
	FTP           []FTPRecord
	SMTP          []SMTPRecord
	Kerberos      []KerberosRecord
	DCERPC        []DCERPCRecord
	DHCP          []DHCPRecord
	ARP           []ARPRecord
	ICMP          []ICMPRecord
	WiFi          []WiFiRecord
	TDS           []TDSRecord
	HTTP2         []HTTP2Record
	Tunnels       []TunnelRecord
	Objects       []ExtractedObject
	ReverseShells []ReverseShellRecord
	WebSockets    []WebSocketSession
	LDAP          []LDAPRecord
	MySQL         []MySQLRecord
	Redis         []RedisRecord
	PJL           []PJLRecord
	SIP           []SIPRecord
	USBKeyboards  []USBKeyboardSession
	Clock         []ClockObservation
	Notes         []string
	Err           error // set when the read ended early; everything before it is valid
}

type pair struct{ a, b endpoint }

type endpoint struct {
	ip   netip.Addr
	port uint16
}

func less(x, y endpoint) bool {
	if c := x.ip.Compare(y.ip); c != 0 {
		return c < 0
	}
	return x.port < y.port
}

func tupleKey(src, dst endpoint) pair {
	if less(src, dst) {
		return pair{src, dst}
	}
	return pair{dst, src}
}

type convKey struct {
	proto      uint8
	client     netip.Addr
	server     netip.Addr
	serverPort uint16
}

type flow struct {
	conv               *Conversation
	client             endpoint
	server             endpoint
	checked            bool // first client payload examined for RDP / TLS / HTTP
	isHTTP             bool
	httpBroken         bool
	req, resp          *httpDir
	reqs               []*pendingRequest
	ws                 *wsSessionState
	finC, finS         bool
	ended              bool
	rdp                bool
	isSMB              bool
	smbSeen            map[string]bool
	smbLastUser        string
	smbLastDomain      string
	smbLastWorkstation string
	isTLS              bool
	tlsRec             *TLSRecord
	tlsSrvBuf          []byte
	tlsSrvDone         bool
	tlsHasClientHello  bool
	tlsClientRand      [32]byte
	tlsHasServerHello  bool
	tlsServerRand      [32]byte
	tlsChosenCipher    uint16
	tlsNegVer          uint16
	tlsDec             *tlsDecryptState
	isSSH              bool
	isFTP              bool
	ftpSaw220          bool
	ftpUser            string
	ftpCWD             string
	ftpPasvIP          netip.Addr
	ftpPasvPort        uint16
	ftpLastRecPlus1    int // 1-based index into a.an.FTP for the last client command on this flow
	ftpDataRecPlus1    int // 1-based index into a.an.FTP when this flow is a correlated FTP PASV data channel
	ftpDataUpload      bool
	ftpDataBytes       uint64
	ftpDataHead        [32]byte
	ftpDataHeadLen     int
	isSMTP             bool
	smtpHelo           string
	smtpInData         bool
	smtpLineBuf        []byte
	smtpPendingHdr     string
	smtpCur            *SMTPRecord
	isLDAP             bool
	ldapBuf            []byte
	isMySQL            bool
	mysql              *mysqlState
	isRedis            bool
	redis              *redisState
	isPJL              bool
	pjl                *pjlState
	isSIP              bool
	sip                *sipState
	isDNSTCP           bool
	isKerberos         bool
	rpcCtx             map[uint16]rpcBoundIface
	rpcSeen            map[string]bool
	isTDS              bool
	tdsBuf             []byte
	tdsMsgBuf          []byte
	tdsMsgType         byte
	tdsMsgTime         time.Time
	isHTTP2            bool
	h2ClientBuf        []byte
	h2ServerBuf        []byte
	revShell           *revShellState
	socks5Greeted      bool
	socks5Confirmed    bool
	openWireProbes     int
	recorded           bool // its session, if any, has been written to the conversation
	hasSyn             bool
	synSeq             uint32
	first              time.Time
	last               time.Time
	pkts               uint64
	bytes              uint64
}

type analyzer struct {
	lim          Limits
	an           *Analysis
	convs        map[convKey]*Conversation
	flows        map[pair]*flow
	pendDNS      map[dnsKey]*DNSRecord
	pendOrder    []dnsKey
	ntpReq       map[ntpKey]time.Time
	arpTable     map[netip.Addr]string
	icmpPairs    map[icmpKey]*ICMPRecord
	wifi         *wifiState
	usbHID       *usbHIDState
	keyLog       *KeyLog
	tunnelSeen   map[string]bool
	wgInitSeen   map[convKey]uint32
	ftpDataWatch map[ftpDataKey]int
	notes        map[string]bool
}

type ftpDataKey struct {
	client netip.Addr
	server netip.Addr
	port   uint16
}

// Analyze reads the whole capture. A read error after some packets does not
// discard them: the Analysis is returned with Err set.
func Analyze(rd *Reader, lim Limits) *Analysis {
	a := &analyzer{
		lim:     lim,
		an:      &Analysis{Stats: Stats{LinkTypes: map[int]uint64{}}},
		convs:   map[convKey]*Conversation{},
		flows:   map[pair]*flow{},
		pendDNS: map[dnsKey]*DNSRecord{},
		ntpReq:  map[ntpKey]time.Time{},
		keyLog:  lim.KeyLog,
		notes:   map[string]bool{},
	}
	var lastDSBLen int
	for {
		pkt, err := rd.Next()
		if len(rd.keyLogData) > lastDSBLen {
			chunk := rd.keyLogData[lastDSBLen:]
			lastDSBLen = len(rd.keyLogData)
			if a.keyLog == nil {
				a.keyLog = ParseKeyLog(bytes.NewReader(chunk))
			} else {
				a.keyLog.Merge(bytes.NewReader(chunk))
			}
		}
		if err != nil {
			if err != io.EOF {
				a.an.Err = err
			}
			break
		}
		a.packet(pkt)
	}
	a.finish()
	return a.an
}

func (a *analyzer) note(s string) {
	if !a.notes[s] {
		a.notes[s] = true
		a.an.Notes = append(a.an.Notes, s)
	}
}

func (a *analyzer) packet(p Packet) {
	st := &a.an.Stats
	st.Packets++
	st.Bytes += uint64(p.OrigLen)
	if st.First.IsZero() || p.Time.Before(st.First) {
		st.First = p.Time
	}
	if p.Time.After(st.Last) {
		st.Last = p.Time
	}
	st.LinkTypes[p.LinkType]++
	if p.OrigLen > len(p.Data) {
		st.Truncated++
	}
	if p.LinkType == LinkIEEE80211 || p.LinkType == LinkIEEE80211Radiotap {
		if !a.inspectWiFi(p.Time, p.LinkType, p.Data) {
			st.NotDecoded++
		}
		return
	}
	if isUSBLinkType(p.LinkType) {
		if !a.inspectUSB(p.Time, p.LinkType, p.Data) {
			st.NotDecoded++
		}
		return
	}
	d, ok := Decode(p.LinkType, p.Data)
	if !ok {
		if l3, et, stripped := stripLink(p.LinkType, p.Data); stripped && et == 0x0806 {
			a.inspectARP(p.Time, l3)
			return
		}
		st.NotDecoded++
		return
	}
	if d.Fragment {
		st.Fragments++
		return
	}
	switch d.Proto {
	case ProtoTCP:
		a.tcp(p.Time, d)
	case ProtoUDP:
		a.udp(p.Time, d)
	case ProtoICMP, ProtoICMPv6:
		a.icmp(p.Time, d)
	}
}

var udpServerPorts = map[uint16]bool{
	53: true, 67: true, 68: false, 123: true, 137: true, 138: true, 161: true, 389: true, 443: true, 500: true,
	514: true, 1900: true, 4500: true, 5060: true, 5061: true, 5353: true, 5355: true,
}

var tcpServerPorts = map[uint16]bool{
	20: true, 21: true, 22: true, 23: true, 25: true, 53: true, 80: true, 88: true, 110: true, 135: true, 139: true,
	143: true, 389: true, 443: true, 445: true, 465: true, 587: true, 636: true, 993: true, 995: true, 1433: true,
	3268: true, 3306: true, 3389: true, 5060: true, 5061: true, 5432: true, 5985: true, 5986: true, 6379: true, 8080: true, 8443: true, 9100: true,
}

func hintFor(proto uint8, port uint16) string {
	names := map[uint16]string{
		22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 88: "kerberos", 110: "pop3", 123: "ntp", 135: "msrpc",
		137: "netbios-ns", 139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 636: "ldaps", 1433: "mssql",
		3268: "ldap-gc", 3306: "mysql", 3389: "rdp", 5060: "sip", 5061: "sips", 5353: "mdns", 5355: "llmnr", 5432: "postgres", 5985: "winrm", 5986: "winrm-tls", 6379: "redis", 8080: "http-alt", 9100: "jetdirect",
	}
	return names[port]
}

// serverSide decides which end of a UDP packet is the service, from the ports
// alone, symmetrically: both directions of an exchange give the same answer.
func serverSide(src, dst endpoint) (client, server endpoint) {
	sKnown, dKnown := udpServerPorts[src.port], udpServerPorts[dst.port]
	switch {
	case dKnown && !sKnown:
		return src, dst
	case sKnown && !dKnown:
		return dst, src
	case src.port < dst.port:
		return dst, src
	case dst.port < src.port:
		return src, dst
	}
	return src, dst
}

func (a *analyzer) conversation(t time.Time, proto uint8, client, server endpoint) *Conversation {
	k := convKey{proto, client.ip, server.ip, server.port}
	c := a.convs[k]
	if c != nil {
		return c
	}
	if len(a.convs) >= a.lim.MaxConversations {
		a.note("conversation table full: further conversations are counted in packets and bytes only")
		return nil
	}
	c = &Conversation{Proto: proto, Client: client.ip, Server: server.ip, ServerPort: server.port, First: t, Last: t,
		ServiceHint: hintFor(proto, server.port), order: len(a.convs)}
	a.convs[k] = c
	a.an.Conversations = append(a.an.Conversations, c)
	return c
}

func (c *Conversation) add(t time.Time, toServer bool, payload int) {
	if t.Before(c.First) {
		c.First = t
	}
	if t.After(c.Last) {
		c.Last = t
	}
	if toServer {
		c.PktsToServer++
		c.BytesToServer += uint64(payload)
	} else {
		c.PktsToClient++
		c.BytesToClient += uint64(payload)
	}
}

func (a *analyzer) udp(t time.Time, d Decoded) {
	src, dst := endpoint{d.Src, d.SrcPort}, endpoint{d.Dst, d.DstPort}
	cl, sv := serverSide(src, dst)
	if c := a.conversation(t, ProtoUDP, cl, sv); c != nil {
		c.add(t, src == cl, len(d.Payload))
		switch sv.port {
		case 53, 5353, 5355:
			if a.dns(t, d, cl, sv) {
				c.Application = map[uint16]string{53: "dns", 5353: "mdns", 5355: "llmnr"}[sv.port]
			}
		case 123:
			if a.ntp(t, d) {
				c.Application = "ntp"
			}
		case 67, 68:
			if a.dhcp(t, d) {
				c.Application = "dhcp"
			}
		case 88:
			a.inspectKerberosUDP(t, cl, sv, c, d.Payload)
		case 443, 8443, 853:
			a.inspectQUICInitial(t, cl, sv, c, d.Payload)
		}
		a.inspectWireGuard(t, cl, sv, c, d.Payload)
		a.inspectSIPUDP(t, src, dst, c, d.Payload)
	}
}

func (a *analyzer) finish() {
	// Close-delimited HTTP bodies end with the capture.
	for _, f := range a.flows {
		a.endFlow(f, f.last, "the capture ended before the response ended")
	}
	for _, k := range a.pendOrder {
		if r, ok := a.pendDNS[k]; ok {
			a.emitDNS(r)
			delete(a.pendDNS, k)
		}
	}
	a.an.Stats.TCPFlows = len(a.flows)
	for _, f := range a.flows {
		a.recordSession(f)
	}
	for _, c := range a.an.Conversations {
		sort.Slice(c.Sessions, func(i, j int) bool {
			if !c.Sessions[i].First.Equal(c.Sessions[j].First) {
				return c.Sessions[i].First.Before(c.Sessions[j].First)
			}
			return c.Sessions[i].ClientPort < c.Sessions[j].ClientPort
		})
		if len(c.Sessions) > maxSessions {
			// Keep the busiest: a long session is what a reader needs, and a
			// run of short probes must not push it out.
			sort.SliceStable(c.Sessions, func(i, j int) bool { return c.Sessions[i].Packets > c.Sessions[j].Packets })
			c.Sessions = c.Sessions[:maxSessions]
			sort.Slice(c.Sessions, func(i, j int) bool {
				if !c.Sessions[i].First.Equal(c.Sessions[j].First) {
					return c.Sessions[i].First.Before(c.Sessions[j].First)
				}
				return c.Sessions[i].ClientPort < c.Sessions[j].ClientPort
			})
			a.note("more Remote Desktop sessions than the limit: the busiest are kept")
		}
	}
	for _, rec := range a.icmpPairs {
		a.an.ICMP = append(a.an.ICMP, *rec)
	}
	a.finalizeWiFi()
	a.finalizeUSBHID()
	sort.SliceStable(a.an.HTTP, func(i, j int) bool { return a.an.HTTP[i].RequestAt.Before(a.an.HTTP[j].RequestAt) })
	sort.SliceStable(a.an.SMB, func(i, j int) bool { return a.an.SMB[i].Time.Before(a.an.SMB[j].Time) })
	sort.SliceStable(a.an.TLS, func(i, j int) bool { return a.an.TLS[i].Time.Before(a.an.TLS[j].Time) })
	sort.SliceStable(a.an.FTP, func(i, j int) bool { return a.an.FTP[i].Time.Before(a.an.FTP[j].Time) })
	sort.SliceStable(a.an.SMTP, func(i, j int) bool { return a.an.SMTP[i].Time.Before(a.an.SMTP[j].Time) })
	sort.SliceStable(a.an.Kerberos, func(i, j int) bool { return a.an.Kerberos[i].Time.Before(a.an.Kerberos[j].Time) })
	sort.SliceStable(a.an.DCERPC, func(i, j int) bool { return a.an.DCERPC[i].Time.Before(a.an.DCERPC[j].Time) })
	sort.SliceStable(a.an.DHCP, func(i, j int) bool { return a.an.DHCP[i].Time.Before(a.an.DHCP[j].Time) })
	sort.SliceStable(a.an.ARP, func(i, j int) bool { return a.an.ARP[i].Time.Before(a.an.ARP[j].Time) })
	sort.SliceStable(a.an.TDS, func(i, j int) bool { return a.an.TDS[i].Time.Before(a.an.TDS[j].Time) })
	sort.SliceStable(a.an.HTTP2, func(i, j int) bool { return a.an.HTTP2[i].Time.Before(a.an.HTTP2[j].Time) })
	sort.SliceStable(a.an.Tunnels, func(i, j int) bool { return a.an.Tunnels[i].Time.Before(a.an.Tunnels[j].Time) })
	sort.SliceStable(a.an.Objects, func(i, j int) bool { return a.an.Objects[i].Time.Before(a.an.Objects[j].Time) })
	sort.SliceStable(a.an.ReverseShells, func(i, j int) bool { return a.an.ReverseShells[i].Time.Before(a.an.ReverseShells[j].Time) })
	sort.SliceStable(a.an.WebSockets, func(i, j int) bool { return a.an.WebSockets[i].FirstTS.Before(a.an.WebSockets[j].FirstTS) })
	sort.SliceStable(a.an.LDAP, func(i, j int) bool { return a.an.LDAP[i].Time.Before(a.an.LDAP[j].Time) })
	sort.SliceStable(a.an.MySQL, func(i, j int) bool { return a.an.MySQL[i].Time.Before(a.an.MySQL[j].Time) })
	sort.SliceStable(a.an.Redis, func(i, j int) bool { return a.an.Redis[i].Time.Before(a.an.Redis[j].Time) })
	sort.SliceStable(a.an.PJL, func(i, j int) bool { return a.an.PJL[i].Time.Before(a.an.PJL[j].Time) })
	sort.SliceStable(a.an.SIP, func(i, j int) bool { return a.an.SIP[i].Time.Before(a.an.SIP[j].Time) })
	sort.SliceStable(a.an.ICMP, func(i, j int) bool {
		if !a.an.ICMP[i].First.Equal(a.an.ICMP[j].First) {
			return a.an.ICMP[i].First.Before(a.an.ICMP[j].First)
		}
		return a.an.ICMP[i].Src.Compare(a.an.ICMP[j].Src) < 0
	})
	sort.SliceStable(a.an.DNS, func(i, j int) bool { return a.an.DNS[i].Time.Before(a.an.DNS[j].Time) })
	sort.SliceStable(a.an.Clock, func(i, j int) bool { return a.an.Clock[i].CaptureAt.Before(a.an.Clock[j].CaptureAt) })
	sort.SliceStable(a.an.Conversations, func(i, j int) bool {
		x, y := a.an.Conversations[i], a.an.Conversations[j]
		if !x.First.Equal(y.First) {
			return x.First.Before(y.First)
		}
		return x.order < y.order
	})
	sort.Strings(a.an.Notes)
}
