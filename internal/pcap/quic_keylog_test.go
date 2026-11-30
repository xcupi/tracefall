package pcap

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func buildEncryptedQUICInitial(t *testing.T, ver uint32, dcid []byte, clientHelloHS []byte) []byte {
	t.Helper()
	var salt []byte
	var keyLbl, ivLbl, hpLbl string
	var firstByte byte
	if ver == quicVersion1 {
		salt, keyLbl, ivLbl, hpLbl = quicV1Salt, "quic key", "quic iv", "quic hp"
		firstByte = 0xc0 // Long header, fixed=1, type=0 (Initial), pnLen=1 byte
	} else {
		salt, keyLbl, ivLbl, hpLbl = quicV2Salt, "quicv2 key", "quicv2 iv", "quicv2 hp"
		firstByte = 0xd0 // Long header, fixed=1, type=1 (Initial v2), pnLen=1 byte
	}

	// CRYPTO frame: type=0x06, offset=0, length=varint(len), data + padding to ensure sample >= 16 bytes
	var frames bytes.Buffer
	frames.WriteByte(0x06)
	frames.WriteByte(0x00) // offset 0
	// 2-byte varint length (0x4000 | len)
	_ = binary.Write(&frames, binary.BigEndian, uint16(0x4000|len(clientHelloHS)))
	frames.Write(clientHelloHS)
	for frames.Len() < 32 {
		frames.WriteByte(0x00)
	}

	initSecret := hkdfExtract(sha256.New, salt, dcid)
	clientSecret := hkdfExpandLabel(sha256.New, initSecret, "client in", nil, 32)
	key := hkdfExpandLabel(sha256.New, clientSecret, keyLbl, nil, 16)
	iv := hkdfExpandLabel(sha256.New, clientSecret, ivLbl, nil, 12)
	hpKey := hkdfExpandLabel(sha256.New, clientSecret, hpLbl, nil, 16)

	pn := byte(1)
	payloadLen := 1 + frames.Len() + 16 // pn(1) + plain + tag(16)

	var hdr bytes.Buffer
	hdr.WriteByte(firstByte)
	_ = binary.Write(&hdr, binary.BigEndian, ver)
	hdr.WriteByte(byte(len(dcid)))
	hdr.Write(dcid)
	hdr.WriteByte(0) // scid len
	hdr.WriteByte(0) // token len
	_ = binary.Write(&hdr, binary.BigEndian, uint16(0x4000|payloadLen))
	pnOffset := hdr.Len()
	hdr.WriteByte(pn)

	aad := hdr.Bytes()
	nonce := make([]byte, 12)
	copy(nonce, iv)
	nonce[11] ^= pn

	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}
	ct := gcm.Seal(nil, nonce, frames.Bytes(), aad)

	pkt := make([]byte, len(aad)+len(ct))
	copy(pkt, aad)
	copy(pkt[len(aad):], ct)

	// Apply Header Protection
	hpBlk, err := aes.NewCipher(hpKey)
	if err != nil {
		t.Fatal(err)
	}
	var mask [16]byte
	hpBlk.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= (mask[0] & 0x0f)
	pkt[pnOffset] ^= mask[1]
	return pkt
}

func TestQUICv1Andv2InitialDissector(t *testing.T) {
	chRec := buildTestClientHello("dns.google", "h3", true)
	chHS := chRec[5:] // strip 5-byte TCP TLS record header
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

	for _, ver := range []uint32{quicVersion1, quicVersion2} {
		pkt := buildEncryptedQUICInitial(t, ver, dcid, chHS)
		ch, verLabel, ok := parseQUICInitialClientHello(pkt)
		if !ok {
			t.Fatalf("ver 0x%08x: expected parseQUICInitialClientHello ok", ver)
		}
		if ch.SNI != "dns.google" || ch.ALPN != "h3" {
			t.Fatalf("ver 0x%08x: unexpected SNI/ALPN: %+v", ver, ch)
		}
		if !strings.HasPrefix(ch.JA4, "q13d0206h3_") {
			t.Fatalf("ver 0x%08x: expected JA4 starting with q13d0206h3_, got %q", ver, ch.JA4)
		}
		if ver == quicVersion1 && verLabel != "QUIC v1" {
			t.Fatalf("expected QUIC v1, got %q", verLabel)
		}
		if ver == quicVersion2 && verLabel != "QUIC v2" {
			t.Fatalf("expected QUIC v2, got %q", verLabel)
		}
	}
}

func TestTLS12AndTLS13KeyLogDecryption(t *testing.T) {
	now := time.Date(2026, 4, 15, 14, 0, 0, 0, time.UTC)

	// ---- 1. TLS 1.2 AES-128-GCM (0xc02f) with CLIENT_RANDOM ----
	var cr12, sr12 [32]byte
	for i := 0; i < 32; i++ {
		cr12[i] = byte(0x10 + i)
		sr12[i] = byte(0x80 + i)
	}
	master := make([]byte, 48)
	for i := range master {
		master[i] = byte(0xa0 + i)
	}
	klLine12 := fmt.Sprintf("CLIENT_RANDOM %s %s\n", hex.EncodeToString(cr12[:]), hex.EncodeToString(master))

	// ---- 2. TLS 1.3 AES-128-GCM (0x1301) with CLIENT_TRAFFIC_SECRET_0 / SERVER_TRAFFIC_SECRET_0 ----
	var cr13 [32]byte
	for i := 0; i < 32; i++ {
		cr13[i] = byte(0x40 + i)
	}
	cSec13 := make([]byte, 32)
	sSec13 := make([]byte, 32)
	for i := 0; i < 32; i++ {
		cSec13[i] = byte(0x55 + i)
		sSec13[i] = byte(0x99 + i)
	}
	klLine13 := fmt.Sprintf("CLIENT_TRAFFIC_SECRET_0 %s %s\nSERVER_TRAFFIC_SECRET_0 %s %s\n",
		hex.EncodeToString(cr13[:]), hex.EncodeToString(cSec13),
		hex.EncodeToString(cr13[:]), hex.EncodeToString(sSec13))

	kl := ParseKeyLog(strings.NewReader(klLine12 + klLine13))
	if kl == nil || kl.Empty() {
		t.Fatal("expected parsed KeyLog")
	}

	// Encrypt TLS 1.2 client HTTP request
	seed := append(append([]byte(nil), sr12[:]...), cr12[:]...)
	kb := tls12PRF(sha256.New, master, "key expansion", seed, 40)
	cKey12, cIV12 := kb[0:16], kb[32:36]
	cBlk12, _ := aes.NewCipher(cKey12)
	cGCM12, _ := cipher.NewGCM(cBlk12)

	reqPlain := []byte("GET /dns-query?dns=AAABAAAB HTTP/1.1\r\nHost: dns.google\r\nUser-Agent: test-agent\r\n\r\n")
	expNonce := []byte{0, 0, 0, 0, 0, 0, 0, 1}
	nonce12 := append(append([]byte(nil), cIV12...), expNonce...)
	var aad12 [13]byte
	binary.BigEndian.PutUint64(aad12[0:8], 0) // seq 0
	aad12[8], aad12[9], aad12[10] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(aad12[11:13], uint16(len(reqPlain)))
	ct12 := cGCM12.Seal(nil, nonce12, reqPlain, aad12[:])
	recBody12 := append(expNonce, ct12...)

	var wire12 bytes.Buffer
	// ChangeCipherSpec record
	wire12.Write([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01})
	// ApplicationData record
	wire12.Write([]byte{0x17, 0x03, 0x03})
	_ = binary.Write(&wire12, binary.BigEndian, uint16(len(recBody12)))
	wire12.Write(recBody12)

	a := &analyzer{lim: DefaultLimits(), an: &Analysis{Stats: Stats{LinkTypes: map[int]uint64{}}}, keyLog: kl}
	f12 := &flow{
		first: now, last: now,
		client: endpoint{netip.MustParseAddr("10.0.0.5"), 50000},
		server: endpoint{netip.MustParseAddr("8.8.8.8"), 443},
		isTLS:  true, tlsHasClientHello: true, tlsClientRand: cr12,
		tlsHasServerHello: true, tlsServerRand: sr12,
		tlsChosenCipher: 0xc02f, tlsNegVer: 0x0303,
		tlsRec: &TLSRecord{Time: now, Client: netip.MustParseAddr("10.0.0.5"), Server: netip.MustParseAddr("8.8.8.8"), ServerPort: 443},
	}
	a.feedTLSDecrypt(f12, true, wire12.Bytes())
	a.flushDecryptedTLS(f12)

	if !f12.tlsRec.Decrypted || len(a.an.HTTP) != 1 || !a.an.HTTP[0].Decrypted || a.an.HTTP[0].URI != "/dns-query?dns=AAABAAAB" || a.an.HTTP[0].Host != "dns.google" {
		t.Fatalf("TLS 1.2 decryption failed: decrypted=%v http=%+v", f12.tlsRec.Decrypted, a.an.HTTP)
	}

	// Encrypt TLS 1.3 client request + server response
	cKey13 := hkdfExpandLabel(sha256.New, cSec13, "key", nil, 16)
	cIV13 := hkdfExpandLabel(sha256.New, cSec13, "iv", nil, 12)
	sKey13 := hkdfExpandLabel(sha256.New, sSec13, "key", nil, 16)
	sIV13 := hkdfExpandLabel(sha256.New, sSec13, "iv", nil, 12)

	sealTLS13 := func(key, iv, innerPlain []byte) []byte {
		blk, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(blk)
		pt := append(append([]byte(nil), innerPlain...), 0x17) // inner content type = AppData
		recLen := len(pt) + gcm.Overhead()
		hdr := []byte{0x17, 0x03, 0x03, byte(recLen >> 8), byte(recLen)}
		ct := gcm.Seal(nil, iv, pt, hdr)
		return append(hdr, ct...)
	}
	wire13C := sealTLS13(cKey13, cIV13, []byte("POST /dns-query HTTP/1.1\r\nHost: cloudflare-dns.com\r\n\r\n"))
	wire13S := sealTLS13(sKey13, sIV13, []byte("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\nABCD"))

	f13 := &flow{
		first: now, last: now,
		client: endpoint{netip.MustParseAddr("10.0.0.5"), 50001},
		server: endpoint{netip.MustParseAddr("1.1.1.1"), 443},
		isTLS:  true, tlsHasClientHello: true, tlsClientRand: cr13,
		tlsHasServerHello: true, tlsChosenCipher: 0x1301, tlsNegVer: 0x0304,
		tlsRec: &TLSRecord{Time: now, Client: netip.MustParseAddr("10.0.0.5"), Server: netip.MustParseAddr("1.1.1.1"), ServerPort: 443},
	}
	a.feedTLSDecrypt(f13, true, wire13C)
	a.feedTLSDecrypt(f13, false, wire13S)
	a.flushDecryptedTLS(f13)

	if !f13.tlsRec.Decrypted || len(a.an.HTTP) != 2 || a.an.HTTP[1].Status != 200 || a.an.HTTP[1].ContentType != "application/dns-message" || !a.an.HTTP[1].Decrypted {
		t.Fatalf("TLS 1.3 decryption failed: decrypted=%v http=%+v", f13.tlsRec.Decrypted, a.an.HTTP)
	}
}
