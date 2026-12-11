package pcap

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestHPACKHuffmanAndRSTStream(t *testing.T) {
	// RFC 7541 Appendix C.4.1: "www.example.com" Huffman-encoded bytes.
	huffAuthority := []byte{0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff}
	got, ok := decodeHPACKHuffman(huffAuthority)
	if !ok || got != "www.example.com" {
		t.Fatalf("decodeHPACKHuffman = (%q, %v), want (%q, true)", got, ok, "www.example.com")
	}

	// Build client HTTP/2 preface + HEADERS (indexed :method GET + literal Huffman :authority) + RST_STREAM (CANCEL=0x8).
	var hblock []byte
	hblock = append(hblock, 0x82)       // :method GET (static 2)
	hblock = append(hblock, 0x84)       // :path / (static 4)
	hblock = append(hblock, 0x41)       // literal incremental indexing :authority (static 1)
	hblock = append(hblock, 0x80|byte(len(huffAuthority)))
	hblock = append(hblock, huffAuthority...)

	makeFrame := func(ftype, flags byte, sid uint32, payload []byte) []byte {
		hdr := make([]byte, 9)
		hdr[0] = byte(len(payload) >> 16)
		hdr[1] = byte(len(payload) >> 8)
		hdr[2] = byte(len(payload))
		hdr[3] = ftype
		hdr[4] = flags
		binary.BigEndian.PutUint32(hdr[5:9], sid)
		return append(hdr, payload...)
	}

	var cPlain []byte
	cPlain = append(cPlain, http2ClientPreface...)
	cPlain = append(cPlain, makeFrame(0x1, 0x4, 1, hblock)...)
	rst := make([]byte, 4)
	binary.BigEndian.PutUint32(rst, 0x8) // CANCEL
	cPlain = append(cPlain, makeFrame(0x3, 0x0, 1, rst)...)

	// Stream 3 reuses dynamic table entry 62 (:authority www.example.com)!
	var hblock2 []byte
	hblock2 = append(hblock2, 0x82) // :method GET
	hblock2 = append(hblock2, 0xbe) // index 62 (0x80 | 62) -> dynamic table[0]
	cPlain = append(cPlain, makeFrame(0x1, 0x4, 3, hblock2)...)

	a := &analyzer{lim: DefaultLimits(), an: &Analysis{}}
	f := &flow{
		first:  time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC),
		client: endpoint{ip: netip.MustParseAddr("198.51.100.1"), port: 54321},
		server: endpoint{ip: netip.MustParseAddr("203.0.113.10"), port: 443},
	}
	a.parseHTTP2Buffers(f, cPlain, nil, true)
	if len(a.an.HTTP2) != 2 {
		t.Fatalf("got %d HTTP2 records, want 2", len(a.an.HTTP2))
	}
	r1 := a.an.HTTP2[0]
	if r1.Authority != "www.example.com" || r1.Method != "GET" || !r1.Reset || r1.ResetErrorCode != 8 || r1.ResetErrorName != "CANCEL" {
		t.Errorf("unexpected stream 1 record: %+v", r1)
	}
	r2 := a.an.HTTP2[1]
	if r2.Authority != "www.example.com" || r2.Reset {
		t.Errorf("unexpected stream 3 dynamic-table record: %+v", r2)
	}
}
