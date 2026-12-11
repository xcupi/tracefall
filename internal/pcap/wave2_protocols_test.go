package pcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func buildSSHKexInit(kex, hostKey, encC2S, encS2C, macC2S, macS2C, compC2S, compS2C string) []byte {
	var body bytes.Buffer
	body.WriteByte(sshMsgKexInit)
	body.Write(make([]byte, 16)) // cookie
	for _, s := range []string{kex, hostKey, encC2S, encS2C, macC2S, macS2C, compC2S, compS2C} {
		_ = binary.Write(&body, binary.BigEndian, uint32(len(s)))
		body.WriteString(s)
	}
	padLen := byte(8)
	pktLen := uint32(1 + body.Len() + int(padLen))
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, pktLen)
	out.WriteByte(padLen)
	out.Write(body.Bytes())
	out.Write(make([]byte, padLen))
	return out.Bytes()
}

func TestSSHBannerAndHASSH(t *testing.T) {
	a := &analyzer{lim: DefaultLimits(), an: &Analysis{Stats: Stats{LinkTypes: map[int]uint64{}}}}
	conv := &Conversation{}
	f := &flow{conv: conv, client: endpoint{netip.MustParseAddr("10.0.0.5"), 51000}, server: endpoint{netip.MustParseAddr("10.0.0.10"), 22}}

	a.inspectSSH(f, true, []byte("SSH-2.0-OpenSSH_8.9p1\r\n"))
	a.inspectSSH(f, false, []byte("SSH-2.0-OpenSSH_9.6\r\n"))
	kexClient := buildSSHKexInit("curve25519-sha256", "ssh-ed25519", "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "none", "none")
	kexServer := buildSSHKexInit("curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "none", "zlib")
	a.inspectSSH(f, true, kexClient)
	a.inspectSSH(f, false, kexServer)

	if conv.Application != "ssh" || conv.SSHClientBanner != "SSH-2.0-OpenSSH_8.9p1" || conv.SSHServerBanner != "SSH-2.0-OpenSSH_9.6" {
		t.Fatalf("unexpected SSH banners: %+v", conv)
	}
	if len(conv.HASSH) != 32 || len(conv.HASSHServer) != 32 || conv.HASSH == conv.HASSHServer {
		t.Fatalf("expected distinct 32-char HASSH/HASSHServer, got %q / %q", conv.HASSH, conv.HASSHServer)
	}
}

func TestFTPAndSMTPAndDNSTCP(t *testing.T) {
	a := &analyzer{
		lim:     DefaultLimits(),
		an:      &Analysis{Stats: Stats{LinkTypes: map[int]uint64{}}},
		pendDNS: map[dnsKey]*DNSRecord{},
	}
	now := time.Date(2026, 4, 15, 10, 0, 0, 0, time.UTC)

	// FTP with PASS redaction
	fFTP := &flow{conv: &Conversation{}, client: endpoint{netip.MustParseAddr("10.0.0.5"), 52000}, server: endpoint{netip.MustParseAddr("198.51.100.30"), 21}}
	a.inspectFTP(fFTP, true, now, []byte("USER backup\r\nPASS TopSecretPassword\r\nSTOR dump.7z\r\n"))
	if len(a.an.FTP) != 3 {
		t.Fatalf("got %d FTP records, want 3", len(a.an.FTP))
	}
	if a.an.FTP[1].Command != "PASS" || a.an.FTP[1].Arg != "" {
		t.Fatalf("expected PASS redacted, got %+v", a.an.FTP[1])
	}
	if a.an.FTP[2].Command != "STOR" || a.an.FTP[2].Arg != "dump.7z" || a.an.FTP[2].User != "backup" {
		t.Fatalf("unexpected STOR record: %+v", a.an.FTP[2])
	}

	// SMTP
	fSMTP := &flow{conv: &Conversation{}, client: endpoint{netip.MustParseAddr("10.0.0.5"), 52001}, server: endpoint{netip.MustParseAddr("198.51.100.25"), 25}}
	smtpPayload := "EHLO client.corp.local\r\nMAIL FROM:<alice@corp.local>\r\nRCPT TO:<drop@evil.example>\r\nDATA\r\nFrom: alice@corp.local\r\nTo: drop@evil.example\r\nSubject: Q4 Export\r\nContent-Disposition: attachment; filename=\"invoice.zip\"\r\n\r\nbody\r\n.\r\n"
	a.inspectSMTP(fSMTP, true, now, []byte(smtpPayload))
	if len(a.an.SMTP) != 1 || a.an.SMTP[0].MailFrom != "alice@corp.local" || a.an.SMTP[0].Subject != "Q4 Export" || a.an.SMTP[0].Attachment != "invoice.zip" {
		t.Fatalf("unexpected SMTP records: %+v", a.an.SMTP)
	}

	// DNS over TCP (AXFR query for corp.local)
	var dnsMsg bytes.Buffer
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(0x4242)) // ID
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(0x0100)) // standard query
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(1))      // qdcount
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(0))      // ancount
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(0))
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(0))
	dnsMsg.Write([]byte{4, 'c', 'o', 'r', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0})
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(252)) // AXFR
	_ = binary.Write(&dnsMsg, binary.BigEndian, uint16(1))   // IN
	var tcpDNS bytes.Buffer
	_ = binary.Write(&tcpDNS, binary.BigEndian, uint16(dnsMsg.Len()))
	tcpDNS.Write(dnsMsg.Bytes())
	ok := a.dnsTCP(now, tcpDNS.Bytes(), endpoint{netip.MustParseAddr("10.0.0.5"), 53000}, endpoint{netip.MustParseAddr("10.0.0.2"), 53})
	if !ok {
		t.Fatal("expected dnsTCP true")
	}
	a.finish()
	if len(a.an.DNS) != 1 || a.an.DNS[0].Protocol != "dns-tcp" || a.an.DNS[0].QType != "AXFR" || a.an.DNS[0].Name != "corp.local" {
		t.Fatalf("unexpected DNS-over-TCP record: %+v", a.an.DNS)
	}
}

func TestFTPNonStandardPortAndNoSMTPFalsePositive(t *testing.T) {
	a := &analyzer{
		lim: DefaultLimits(),
		an:  &Analysis{Stats: Stats{LinkTypes: map[int]uint64{}}},
	}
	now := time.Date(2026, 4, 15, 10, 5, 0, 0, time.UTC)

	// Non-standard port FTP with vsFTPd 220 banner -> USER/PASS/230/RETR parsed.
	fHigh := &flow{conv: &Conversation{}, client: endpoint{netip.MustParseAddr("192.0.2.10"), 51234}, server: endpoint{netip.MustParseAddr("198.51.100.77"), 24456}}
	a.inspectFTP(fHigh, false, now, []byte("220 (vsFTPd 3.0.5)\r\n"))
	a.inspectFTP(fHigh, true, now.Add(time.Second), []byte("USER svc_transfer\r\nPASS SecretPass123\r\nRETR archive.zip\r\n"))
	a.inspectFTP(fHigh, false, now.Add(2*time.Second), []byte("230 Login successful.\r\n"))
	if !fHigh.isFTP || fHigh.conv.Application != "ftp" {
		t.Fatalf("expected non-standard port flow promoted to FTP, got isFTP=%v app=%q", fHigh.isFTP, fHigh.conv.Application)
	}
	if len(a.an.FTP) != 4 {
		t.Fatalf("got %d FTP records on non-standard port, want 4: %+v", len(a.an.FTP), a.an.FTP)
	}
	if a.an.FTP[1].Command != "PASS" || a.an.FTP[1].Arg != "" {
		t.Fatalf("PASS must be redacted: %+v", a.an.FTP[1])
	}
	if a.an.FTP[2].Command != "RETR" || a.an.FTP[2].Arg != "archive.zip" {
		t.Fatalf("unexpected RETR record: %+v", a.an.FTP[2])
	}

	// SMTP 220 banner on an alternate port (2525) must NOT be misclassified as FTP.
	fMail := &flow{conv: &Conversation{}, client: endpoint{netip.MustParseAddr("192.0.2.10"), 51235}, server: endpoint{netip.MustParseAddr("198.51.100.78"), 2525}}
	a.inspectFTP(fMail, false, now, []byte("220 mail.example.org ESMTP Postfix\r\n"))
	if fMail.isFTP || fMail.ftpSaw220 {
		t.Fatalf("SMTP banner must not set FTP state: isFTP=%v saw220=%v", fMail.isFTP, fMail.ftpSaw220)
	}
}

func asn1Wrap(tag byte, content []byte) []byte {
	out := []byte{tag}
	if len(content) < 128 {
		out = append(out, byte(len(content)))
	} else {
		out = append(out, 0x82, byte(len(content)>>8), byte(len(content)))
	}
	return append(out, content...)
}

func TestKerberosASN1AndDCERPCAndInfra(t *testing.T) {
	a := &analyzer{lim: DefaultLimits(), an: &Analysis{Stats: Stats{LinkTypes: map[int]uint64{}}}}
	now := time.Date(2026, 4, 15, 11, 0, 0, 0, time.UTC)

	// 1. Kerberos TGS-REQ (APPLICATION 12 = 0x6c) with RC4 etype 23 only
	snameStr := asn1Wrap(0x30, append(asn1Wrap(0x1b, []byte("MSSQLSvc")), asn1Wrap(0x1b, []byte("db01.corp.local"))...))
	sname := asn1Wrap(0xa3, asn1Wrap(0x30, asn1Wrap(0xa1, snameStr)))
	realm := asn1Wrap(0xa2, asn1Wrap(0x1b, []byte("CORP.LOCAL")))
	etypes := asn1Wrap(0xa8, asn1Wrap(0x30, asn1Wrap(0x02, []byte{23})))
	reqBody := asn1Wrap(0xa4, asn1Wrap(0x30, append(append(realm, sname...), etypes...)))
	tgsReq := asn1Wrap(0x6c, asn1Wrap(0x30, reqBody))

	var tcpKrb bytes.Buffer
	_ = binary.Write(&tcpKrb, binary.BigEndian, uint32(len(tgsReq)))
	tcpKrb.Write(tgsReq)

	fKrb := &flow{conv: &Conversation{}, client: endpoint{netip.MustParseAddr("10.0.0.5"), 54000}, server: endpoint{netip.MustParseAddr("10.0.0.10"), 88}}
	if !a.inspectKerberosTCP(fKrb, now, tcpKrb.Bytes()) {
		t.Fatal("expected inspectKerberosTCP true")
	}
	if len(a.an.Kerberos) != 1 || a.an.Kerberos[0].MsgType != "TGS-REQ" || !a.an.Kerberos[0].WeakEncryption || a.an.Kerberos[0].SName != "MSSQLSvc/db01.corp.local" {
		t.Fatalf("unexpected Kerberos record: %+v", a.an.Kerberos)
	}

	// 2. DCE/RPC DRSUAPI Bind + Request Opnum 3 (IDL_DRSGetNCChanges = DCSync)
	// UUID e3514235-4b06-11d1-ab04-00c04fc2dcd2 in little-endian wire order
	bindPDU := make([]byte, 72)
	bindPDU[0] = 5    // rpc_vers
	bindPDU[1] = 0    // minor
	bindPDU[2] = 11   // Bind
	bindPDU[3] = 0x03 // flags
	bindPDU[4] = 0x10 // little-endian drep
	binary.LittleEndian.PutUint16(bindPDU[8:10], 72)
	bindPDU[24] = 1                                  // n_context_elem
	binary.LittleEndian.PutUint16(bindPDU[28:30], 0) // context_id = 0
	bindPDU[30] = 1                                  // n_transfer_syn
	drsuapiLE := []byte{0x35, 0x42, 0x51, 0xe3, 0x06, 0x4b, 0xd1, 0x11, 0xab, 0x04, 0x00, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2}
	copy(bindPDU[32:48], drsuapiLE)

	reqPDU := make([]byte, 32)
	reqPDU[0] = 5
	reqPDU[2] = 0 // Request
	reqPDU[4] = 0x10
	binary.LittleEndian.PutUint16(reqPDU[8:10], 32)
	binary.LittleEndian.PutUint16(reqPDU[20:22], 0) // ctx 0
	binary.LittleEndian.PutUint16(reqPDU[22:24], 3) // opnum 3 = IDL_DRSGetNCChanges

	fRPC := &flow{conv: &Conversation{}, client: endpoint{netip.MustParseAddr("10.0.0.5"), 55000}, server: endpoint{netip.MustParseAddr("10.0.0.10"), 49668}}
	if !a.inspectDCERPC(fRPC, now, "tcp_rpc", bindPDU) || !a.inspectDCERPC(fRPC, now, "tcp_rpc", reqPDU) {
		t.Fatal("expected DRSUAPI bind + request parsed")
	}
	if len(a.an.DCERPC) != 2 || a.an.DCERPC[1].Interface != "DRSUAPI" || a.an.DCERPC[1].Operation != "IDL_DRSGetNCChanges" {
		t.Fatalf("unexpected DCERPC records: %+v", a.an.DCERPC)
	}

	// 3. DHCP ACK
	dhcpPkt := make([]byte, 280)
	dhcpPkt[0] = 2                             // BOOTREPLY
	dhcpPkt[1] = 1                             // Ethernet
	dhcpPkt[2] = 6                             // hlen
	copy(dhcpPkt[16:20], []byte{10, 0, 0, 55}) // yiaddr
	copy(dhcpPkt[28:34], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(dhcpPkt[236:240], dhcpMagicCookie)
	opts := []byte{53, 1, 5, 12, 6, 'w', 's', '-', '0', '0', '1', 255}
	copy(dhcpPkt[240:], opts)
	if !a.dhcp(now, Decoded{Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("10.0.0.55"), SrcPort: 67, DstPort: 68, Payload: dhcpPkt}) {
		t.Fatal("expected dhcp parsed")
	}
	if len(a.an.DHCP) != 1 || a.an.DHCP[0].Hostname != "ws-001" || a.an.DHCP[0].MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected DHCP record: %+v", a.an.DHCP)
	}

	// 4. ARP Spoofing Conflict (same IP 10.0.0.1 claimed by two different MACs)
	makeARP := func(mac [6]byte, ip [4]byte) []byte {
		b := make([]byte, 28)
		binary.BigEndian.PutUint16(b[0:2], 1)
		binary.BigEndian.PutUint16(b[2:4], 0x0800)
		b[4], b[5] = 6, 4
		binary.BigEndian.PutUint16(b[6:8], 2) // reply
		copy(b[8:14], mac[:])
		copy(b[14:18], ip[:])
		copy(b[24:28], []byte{10, 0, 0, 5})
		return b
	}
	a.inspectARP(now, makeARP([6]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, [4]byte{10, 0, 0, 1}))
	a.inspectARP(now.Add(time.Second), makeARP([6]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}, [4]byte{10, 0, 0, 1}))
	if len(a.an.ARP) != 2 || !a.an.ARP[1].Conflict || a.an.ARP[1].PreviousMAC != "00:11:22:33:44:55" {
		t.Fatalf("expected ARP conflict recorded, got %+v", a.an.ARP)
	}

	// 5. ICMP Echo tunneling (large varying payloads)
	for i := 0; i < 6; i++ {
		icmpPkt := make([]byte, 8+300)
		icmpPkt[0] = 8 // Echo Request
		icmpPkt[8] = byte(i + 1)
		a.icmp(now.Add(time.Duration(i)*time.Second), Decoded{Proto: ProtoICMP, Src: netip.MustParseAddr("10.0.0.5"), Dst: netip.MustParseAddr("198.51.100.88"), Payload: icmpPkt})
	}
	a.finish()
	if len(a.an.ICMP) != 1 || a.an.ICMP[0].EchoRequests != 6 || a.an.ICMP[0].MaxPayload != 300 || a.an.ICMP[0].UniquePayloads != 6 {
		t.Fatalf("unexpected ICMP record: %+v", a.an.ICMP)
	}
}
