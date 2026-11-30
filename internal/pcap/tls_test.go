package pcap

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func buildTestClientHello(sni, alpn string, tls13 bool) []byte {
	var exts bytes.Buffer
	// GREASE extension 0x0a0a (must be filtered by JA3/JA4)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0a0a))
	_ = binary.Write(&exts, binary.BigEndian, uint16(0))

	// SNI (0x0000)
	if sni != "" {
		var sniBuf bytes.Buffer
		_ = binary.Write(&sniBuf, binary.BigEndian, uint16(len(sni)+3))
		sniBuf.WriteByte(0)
		_ = binary.Write(&sniBuf, binary.BigEndian, uint16(len(sni)))
		sniBuf.WriteString(sni)
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
		_ = binary.Write(&exts, binary.BigEndian, uint16(sniBuf.Len()))
		exts.Write(sniBuf.Bytes())
	}
	// supported_groups (0x000a)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x000a))
	_ = binary.Write(&exts, binary.BigEndian, uint16(6))
	_ = binary.Write(&exts, binary.BigEndian, uint16(4))
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x001d))
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0017))
	// ec_point_formats (0x000b)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x000b))
	_ = binary.Write(&exts, binary.BigEndian, uint16(2))
	exts.Write([]byte{1, 0})
	// signature_algorithms (0x000d)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x000d))
	_ = binary.Write(&exts, binary.BigEndian, uint16(6))
	_ = binary.Write(&exts, binary.BigEndian, uint16(4))
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0403))
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0804))
	// ALPN (0x0010)
	if alpn != "" {
		var alpnBuf bytes.Buffer
		_ = binary.Write(&alpnBuf, binary.BigEndian, uint16(len(alpn)+1))
		alpnBuf.WriteByte(byte(len(alpn)))
		alpnBuf.WriteString(alpn)
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x0010))
		_ = binary.Write(&exts, binary.BigEndian, uint16(alpnBuf.Len()))
		exts.Write(alpnBuf.Bytes())
	}
	// supported_versions (0x002b)
	if tls13 {
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x002b))
		_ = binary.Write(&exts, binary.BigEndian, uint16(5))
		exts.WriteByte(4)
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x0304))
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x0303))
	}

	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0303)) // TLS 1.2 legacy
	body.Write(make([]byte, 32))                              // random
	body.WriteByte(0)                                         // session id len
	// Ciphers: GREASE 0x1a1a + 0x1301 + 0xc02f
	_ = binary.Write(&body, binary.BigEndian, uint16(6))
	_ = binary.Write(&body, binary.BigEndian, uint16(0x1a1a))
	_ = binary.Write(&body, binary.BigEndian, uint16(0x1301))
	_ = binary.Write(&body, binary.BigEndian, uint16(0xc02f))
	body.Write([]byte{1, 0}) // compression
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	l := body.Len()
	hs.Write([]byte{byte(l >> 16), byte(l >> 8), byte(l)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func buildTestServerHelloAndCert(t *testing.T, cn string) []byte {
	t.Helper()
	// ServerHello (TLS 1.2, cipher 0xc02f)
	var shBody bytes.Buffer
	_ = binary.Write(&shBody, binary.BigEndian, uint16(0x0303))
	shBody.Write(make([]byte, 32))
	shBody.WriteByte(0) // session id
	_ = binary.Write(&shBody, binary.BigEndian, uint16(0xc02f))
	shBody.WriteByte(0) // compression
	// extensions: renegotiation_info (0xff01)
	_ = binary.Write(&shBody, binary.BigEndian, uint16(5))
	_ = binary.Write(&shBody, binary.BigEndian, uint16(0xff01))
	_ = binary.Write(&shBody, binary.BigEndian, uint16(1))
	shBody.WriteByte(0)

	var sh bytes.Buffer
	sh.WriteByte(0x02)
	sl := shBody.Len()
	sh.Write([]byte{byte(sl >> 16), byte(sl >> 8), byte(sl)})
	sh.Write(shBody.Bytes())

	// Self-signed ECDSA leaf cert
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x123456),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var certBody bytes.Buffer
	totalList := len(der) + 3
	certBody.Write([]byte{byte(totalList >> 16), byte(totalList >> 8), byte(totalList)})
	certBody.Write([]byte{byte(len(der) >> 16), byte(len(der) >> 8), byte(len(der))})
	certBody.Write(der)

	var cm bytes.Buffer
	cm.WriteByte(0x0b)
	cl := certBody.Len()
	cm.Write([]byte{byte(cl >> 16), byte(cl >> 8), byte(cl)})
	cm.Write(certBody.Bytes())

	var out bytes.Buffer
	out.Write([]byte{0x16, 0x03, 0x03})
	_ = binary.Write(&out, binary.BigEndian, uint16(sh.Len()))
	out.Write(sh.Bytes())
	out.Write([]byte{0x16, 0x03, 0x03})
	_ = binary.Write(&out, binary.BigEndian, uint16(cm.Len()))
	out.Write(cm.Bytes())
	return out.Bytes()
}

func TestTLSClientHelloServerHelloAndCert(t *testing.T) {
	ch := buildTestClientHello("c2.example.org", "h2", true)
	info, ok := parseClientHello(ch)
	if !ok {
		t.Fatal("expected parseClientHello ok")
	}
	if info.SNI != "c2.example.org" || info.ALPN != "h2" {
		t.Fatalf("unexpected SNI/ALPN: %+v", info)
	}
	if len(info.Ciphers) != 2 {
		t.Fatalf("expected 2 non-GREASE ciphers, got %d", len(info.Ciphers))
	}
	if len(info.JA3) != 32 {
		t.Fatalf("expected 32-char JA3 MD5, got %q", info.JA3)
	}
	if !strings.HasPrefix(info.JA4, "t13d0206h2_") || len(strings.Split(info.JA4, "_")) != 3 {
		t.Fatalf("unexpected JA4 format: %q", info.JA4)
	}

	// Simulate TLS server response across 2 TCP segments
	srvData := buildTestServerHelloAndCert(t, "Major Cobalt Strike")
	a := &analyzer{
		lim: DefaultLimits(),
		an:  &Analysis{Stats: Stats{LinkTypes: map[int]uint64{}}},
	}
	rec := &TLSRecord{
		Time:       time.Now().UTC(),
		Client:     netip.MustParseAddr("10.0.0.5"),
		Server:     netip.MustParseAddr("198.51.100.20"),
		ClientPort: 50000,
		ServerPort: 443,
		ServerName: info.SNI,
		JA3:        info.JA3,
		JA4:        info.JA4,
	}
	f := &flow{isTLS: true, tlsRec: rec}
	mid := len(srvData) / 2
	a.feedTLSServer(f, srvData[:mid])
	a.feedTLSServer(f, srvData[mid:])

	if len(rec.JA3S) != 32 || rec.ChosenCipher != "0xc02f" || rec.Version != "TLS 1.2" {
		t.Fatalf("unexpected ServerHello parse: %+v", rec)
	}
	if !rec.HasCert || !rec.CertSelfSigned || !strings.Contains(rec.CertSubject, "Major Cobalt Strike") || len(rec.CertSHA256) != 64 {
		t.Fatalf("unexpected Cert parse: %+v", rec)
	}
}
