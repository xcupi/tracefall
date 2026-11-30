package pcap

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"time"
)

const (
	quicVersion1 uint32 = 0x00000001 // RFC 9000 / RFC 9001
	quicVersion2 uint32 = 0x6b3343cf // RFC 9369
)

var (
	// RFC 9001 section 5.2 (public initial salt for QUIC v1).
	quicV1Salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	// RFC 9369 section 3.3.1 (public initial salt for QUIC v2).
	quicV2Salt = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// inspectQUICInitial attempts to decrypt a QUIC v1/v2 Initial packet (RFC 9001
// public initial salt derived from the packet's Destination Connection ID) and
// extracts the embedded TLS 1.3 ClientHello SNI, ALPN, JA3, and JA4 ("q...").
func (a *analyzer) inspectQUICInitial(t time.Time, cl, sv endpoint, conv *Conversation, p []byte) bool {
	ch, verLabel, ok := parseQUICInitialClientHello(p)
	if !ok {
		return false
	}
	if conv != nil {
		if conv.Application == "" {
			conv.Application = "quic"
		}
		if conv.TLSServerName == "" && ch.SNI != "" {
			conv.TLSServerName = ch.SNI
		}
		if conv.TLSJA3 == "" {
			conv.TLSJA3 = ch.JA3
		}
		if conv.TLSJA4 == "" {
			conv.TLSJA4 = ch.JA4
		}
	}

	maxTLS := a.lim.MaxTLS
	if maxTLS <= 0 {
		maxTLS = defaultMaxTLS
	}
	if len(a.an.TLS) < maxTLS {
		a.an.TLS = append(a.an.TLS, TLSRecord{
			Time:       t,
			Client:     cl.ip,
			Server:     sv.ip,
			ClientPort: cl.port,
			ServerPort: sv.port,
			Transport:  "quic",
			Version:    verLabel,
			ServerName: ch.SNI,
			ALPN:       ch.ALPN,
			JA3:        ch.JA3,
			JA4:        ch.JA4,
		})
	} else {
		a.note("TLS handshake limit reached: further handshakes are not recorded")
	}
	return true
}

func parseQUICInitialClientHello(pkt []byte) (clientHelloInfo, string, bool) {
	// Long header requires form bit (0x80) + fixed bit (0x40) and at least 32 bytes.
	if len(pkt) < 32 || (pkt[0]&0xc0) != 0xc0 {
		return clientHelloInfo{}, "", false
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	longType := (pkt[0] >> 4) & 0x03

	var (
		salt     []byte
		keyLbl   string
		ivLbl    string
		hpLbl    string
		verLabel string
	)
	switch ver {
	case quicVersion1:
		if longType != 0x00 { // Initial = 0 in v1
			return clientHelloInfo{}, "", false
		}
		salt = quicV1Salt
		keyLbl, ivLbl, hpLbl = "quic key", "quic iv", "quic hp"
		verLabel = "QUIC v1"
	case quicVersion2:
		if longType != 0x01 { // Initial = 1 in v2 (RFC 9369)
			return clientHelloInfo{}, "", false
		}
		salt = quicV2Salt
		keyLbl, ivLbl, hpLbl = "quicv2 key", "quicv2 iv", "quicv2 hp"
		verLabel = "QUIC v2"
	default:
		return clientHelloInfo{}, "", false
	}

	pos := 5
	if pos >= len(pkt) {
		return clientHelloInfo{}, "", false
	}
	dcidLen := int(pkt[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen >= len(pkt) {
		return clientHelloInfo{}, "", false
	}
	dcid := pkt[pos : pos+dcidLen]
	pos += dcidLen

	scidLen := int(pkt[pos])
	pos++
	if scidLen > 20 || pos+scidLen >= len(pkt) {
		return clientHelloInfo{}, "", false
	}
	pos += scidLen

	tokenLen, n, ok := readQUICVarInt(pkt[pos:])
	if !ok || tokenLen > 4096 || pos+n+int(tokenLen) >= len(pkt) {
		return clientHelloInfo{}, "", false
	}
	pos += n + int(tokenLen)

	payloadLen, n, ok := readQUICVarInt(pkt[pos:])
	if !ok || payloadLen < 20 || pos+n+int(payloadLen) > len(pkt) {
		return clientHelloInfo{}, "", false
	}
	pos += n
	pnOffset := pos
	pktEnd := pnOffset + int(payloadLen)

	// Header protection sample is 16 bytes starting at pnOffset + 4.
	if pnOffset+20 > pktEnd {
		return clientHelloInfo{}, "", false
	}

	// Derive client Initial keys per RFC 9001 section 5.2.
	initSecret := hkdfExtract(sha256.New, salt, dcid)
	clientInitSecret := hkdfExpandLabel(sha256.New, initSecret, "client in", nil, 32)
	key := hkdfExpandLabel(sha256.New, clientInitSecret, keyLbl, nil, 16)
	iv := hkdfExpandLabel(sha256.New, clientInitSecret, ivLbl, nil, 12)
	hpKey := hkdfExpandLabel(sha256.New, clientInitSecret, hpLbl, nil, 16)

	// Remove Header Protection (AES-128-ECB of 16-byte sample).
	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return clientHelloInfo{}, "", false
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])

	firstByte := pkt[0] ^ (mask[0] & 0x0f)
	pnLen := int(firstByte&0x03) + 1
	if pnOffset+pnLen+16 > pktEnd {
		return clientHelloInfo{}, "", false
	}

	// Reconstruct unmasked AAD header and packet number.
	aad := make([]byte, pnOffset+pnLen)
	copy(aad, pkt[:pnOffset])
	aad[0] = firstByte
	var pn uint64
	for i := 0; i < pnLen; i++ {
		b := pkt[pnOffset+i] ^ mask[1+i]
		aad[pnOffset+i] = b
		pn = (pn << 8) | uint64(b)
	}

	// Nonce = IV XOR big-endian 64-bit packet number (in final 8 bytes).
	nonce := make([]byte, 12)
	copy(nonce, iv)
	var pnBE [8]byte
	binary.BigEndian.PutUint64(pnBE[:], pn)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pnBE[i]
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return clientHelloInfo{}, "", false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return clientHelloInfo{}, "", false
	}
	plain, err := gcm.Open(nil, nonce, pkt[pnOffset+pnLen:pktEnd], aad)
	if err != nil {
		return clientHelloInfo{}, "", false
	}

	// Extract CRYPTO frame(s) (frame type 0x06) at offset 0.
	cryptoData := extractQUICCrypto(plain)
	if len(cryptoData) < 38 {
		return clientHelloInfo{}, "", false
	}
	ch, ok := parseClientHelloHandshake(cryptoData, 'q')
	if !ok {
		return clientHelloInfo{}, "", false
	}
	return ch, verLabel, true
}

func extractQUICCrypto(frames []byte) []byte {
	var out []byte
	pos := 0
	for pos < len(frames) {
		ft := frames[pos]
		pos++
		switch ft {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x06: // CRYPTO frame: offset(varint), length(varint), data
			off, n1, ok1 := readQUICVarInt(frames[pos:])
			if !ok1 {
				return out
			}
			pos += n1
			ln, n2, ok2 := readQUICVarInt(frames[pos:])
			if !ok2 || pos+n2+int(ln) > len(frames) {
				return out
			}
			pos += n2
			if off == 0 && len(out) == 0 {
				out = append(out, frames[pos:pos+int(ln)]...)
			} else if int(off) == len(out) {
				out = append(out, frames[pos:pos+int(ln)]...)
			}
			pos += int(ln)
		default:
			// Stop walking unknown/non-Initial frame types once CRYPTO is collected.
			return out
		}
	}
	return out
}

func readQUICVarInt(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	ln := 1 << prefix
	if len(b) < ln {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < ln; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, ln, true
}

func hkdfExtract(h func() hash.Hash, salt, ikm []byte) []byte {
	mac := hmac.New(h, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpand(h func() hash.Hash, prk, info []byte, length int) []byte {
	hashLen := h().Size()
	out := make([]byte, 0, length)
	var prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(h, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		take := length - len(out)
		if take > hashLen {
			take = hashLen
		}
		out = append(out, prev[:take]...)
	}
	return out
}

// hkdfExpandLabel implements TLS 1.3 / RFC 8446 HKDF-Expand-Label.
func hkdfExpandLabel(h func() hash.Hash, secret []byte, label string, context []byte, length int) []byte {
	fullLabel := "tls13 " + label
	hkdfLabel := make([]byte, 0, 2+1+len(fullLabel)+1+len(context))
	hkdfLabel = append(hkdfLabel, byte(length>>8), byte(length))
	hkdfLabel = append(hkdfLabel, byte(len(fullLabel)))
	hkdfLabel = append(hkdfLabel, fullLabel...)
	hkdfLabel = append(hkdfLabel, byte(len(context)))
	hkdfLabel = append(hkdfLabel, context...)
	return hkdfExpand(h, secret, hkdfLabel, length)
}
