package pcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func buildPCAPBytes(pkts [][]byte, base time.Time) []byte {
	var buf bytes.Buffer
	// Classic PCAP global header (microsecond, Ethernet link type 1)
	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], 65535)
	binary.LittleEndian.PutUint32(gh[20:24], 1)
	buf.Write(gh[:])
	for i, frame := range pkts {
		ts := base.Add(time.Duration(i) * time.Second)
		var ph [16]byte
		binary.LittleEndian.PutUint32(ph[0:4], uint32(ts.Unix()))
		binary.LittleEndian.PutUint32(ph[4:8], 0)
		binary.LittleEndian.PutUint32(ph[8:12], uint32(len(frame)))
		binary.LittleEndian.PutUint32(ph[12:16], uint32(len(frame)))
		buf.Write(ph[:])
		buf.Write(frame)
	}
	return buf.Bytes()
}

func makeEthIPv4TCP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, seq uint32, flags byte, payload []byte) []byte {
	eth := make([]byte, 14)
	eth[12], eth[13] = 0x08, 0x00 // IPv4

	ipLen := 20 + 20 + len(payload)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = 6 // TCP
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 0x50
	tcp[13] = flags

	out := append(eth, ip...)
	out = append(out, tcp...)
	return append(out, payload...)
}

func makeEthIPv4UDP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	eth := make([]byte, 14)
	eth[12], eth[13] = 0x08, 0x00

	ipLen := 20 + 8 + len(payload)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = 17 // UDP
	copy(ip[12:16], srcIP[:])
	copy(ip[16:20], dstIP[:])

	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))

	out := append(eth, ip...)
	out = append(out, udp...)
	return append(out, payload...)
}

func makeH2Frame(ftype, flags byte, sid uint32, payload []byte) []byte {
	hdr := make([]byte, 9)
	n := len(payload)
	hdr[0] = byte(n >> 16)
	hdr[1] = byte(n >> 8)
	hdr[2] = byte(n)
	hdr[3] = ftype
	hdr[4] = flags
	binary.BigEndian.PutUint32(hdr[5:9], sid&0x7FFFFFFF)
	return append(hdr, payload...)
}

func TestFOR572_HTTP2_SOCKS5_WireGuard_And_DisguisedPEObject(t *testing.T) {
	t0 := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	cIP := [4]byte{192, 0, 2, 10}
	sIP := [4]byte{198, 51, 100, 50}
	var pkts [][]byte

	// 1. HTTP/2 h2c stream: POST /c2/beacon to 198.51.100.50:8080 with DATA payload
	var hpackBlock bytes.Buffer
	hpackBlock.WriteByte(0x83) // indexed :method = POST
	hpackBlock.WriteByte(0x41) // literal :authority (static idx 1)
	auth := "c2.example.org"
	hpackBlock.WriteByte(byte(len(auth)))
	hpackBlock.WriteString(auth)
	hpackBlock.WriteByte(0x44) // literal :path (static idx 4)
	pStr := "/api/v2/beacon"
	hpackBlock.WriteByte(byte(len(pStr)))
	hpackBlock.WriteString(pStr)
	h2Payload := append([]byte{}, http2ClientPreface...)
	h2Payload = append(h2Payload, makeH2Frame(0x1, 0x4, 1, hpackBlock.Bytes())...)
	h2Payload = append(h2Payload, makeH2Frame(0x0, 0x1, 1, bytes.Repeat([]byte("A"), 512))...)

	pkts = append(pkts,
		makeEthIPv4TCP(cIP, sIP, 41001, 8080, 100, FlagSYN, nil),
		makeEthIPv4TCP(sIP, cIP, 8080, 41001, 200, FlagSYN|FlagACK, nil),
		makeEthIPv4TCP(cIP, sIP, 41001, 8080, 101, FlagACK|0x08, h2Payload),
	)

	// 2. SOCKS5 pivot proxy handshake targeting internal DC 192.0.2.200:445
	socksReq := []byte{0x05, 0x01, 0x00, 0x01, 192, 0, 2, 200, 0x01, 0xBD} // port 445
	pkts = append(pkts,
		makeEthIPv4TCP(cIP, sIP, 41002, 1080, 300, FlagSYN, nil),
		makeEthIPv4TCP(sIP, cIP, 1080, 41002, 400, FlagSYN|FlagACK, nil),
		makeEthIPv4TCP(cIP, sIP, 41002, 1080, 301, FlagACK|0x08, []byte{0x05, 0x01, 0x00}),
		makeEthIPv4TCP(sIP, cIP, 1080, 41002, 401, FlagACK|0x08, []byte{0x05, 0x00}),
		makeEthIPv4TCP(cIP, sIP, 41002, 1080, 304, FlagACK|0x08, socksReq),
	)

	// 3. WireGuard bidirectional handshake on non-standard UDP port 53530
	wgInit := make([]byte, 148)
	wgInit[0] = 1
	binary.LittleEndian.PutUint32(wgInit[4:8], 0x12345678)
	wgResp := make([]byte, 92)
	wgResp[0] = 2
	binary.LittleEndian.PutUint32(wgResp[4:8], 0x99887766)
	binary.LittleEndian.PutUint32(wgResp[8:12], 0x12345678)
	pkts = append(pkts,
		makeEthIPv4UDP(cIP, sIP, 55001, 53530, wgInit),
		makeEthIPv4UDP(sIP, cIP, 53530, 55001, wgResp),
	)

	// 4. HTTP response delivering a PE executable masquerading as logo.png (image/png)
	peBody := make([]byte, 256)
	peBody[0], peBody[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(peBody[60:64], 0x80)
	copy(peBody[0x80:0x84], []byte{'P', 'E', 0, 0})
	httpReq := "GET /assets/logo.png HTTP/1.1\r\nHost: cdn.example.org\r\n\r\n"
	httpResp := append([]byte("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 256\r\n\r\n"), peBody...)
	pkts = append(pkts,
		makeEthIPv4TCP(cIP, sIP, 41003, 80, 500, FlagSYN, nil),
		makeEthIPv4TCP(sIP, cIP, 80, 41003, 600, FlagSYN|FlagACK, nil),
		makeEthIPv4TCP(cIP, sIP, 41003, 80, 501, FlagACK|0x08, []byte(httpReq)),
		makeEthIPv4TCP(sIP, cIP, 80, 41003, 601, FlagACK|0x08, httpResp),
	)

	rawPCAP := buildPCAPBytes(pkts, t0)
	rd, err := NewReader(bytes.NewReader(rawPCAP))
	if err != nil {
		t.Fatalf("NewReader failed: %v", err)
	}
	an := Analyze(rd, DefaultLimits())

	// Verify HTTP/2
	if len(an.HTTP2) != 1 || an.HTTP2[0].Method != "POST" || an.HTTP2[0].Path != "/api/v2/beacon" || an.HTTP2[0].DataBytes != 512 {
		t.Fatalf("unexpected HTTP2 records: %+v", an.HTTP2)
	}
	// Verify SOCKS5 and WireGuard tunnels
	var sawSOCKS5, sawWG bool
	for _, tun := range an.Tunnels {
		if tun.Protocol == "socks5" && tun.Target == "192.0.2.200:445" {
			sawSOCKS5 = true
		}
		if tun.Protocol == "wireguard" && tun.Server == netip.MustParseAddr("198.51.100.50") {
			sawWG = true
		}
	}
	if !sawSOCKS5 || !sawWG {
		t.Fatalf("missing expected tunnels: socks5=%v wireguard=%v (all=%+v)", sawSOCKS5, sawWG, an.Tunnels)
	}
	// Verify disguised PE object extraction
	if len(an.Objects) != 1 || !an.Objects[0].MagicMismatch || an.Objects[0].Filename != "logo.png" || an.Objects[0].SHA256 == "" {
		t.Fatalf("unexpected extracted objects: %+v", an.Objects)
	}
}
