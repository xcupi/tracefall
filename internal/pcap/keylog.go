package pcap

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"io"
	"strings"
)

const maxTLSPlaintextBuf = 256 * 1024

// KeyLog stores TLS session secrets parsed read-only from an SSLKEYLOGFILE or
// PCAPNG Decryption Secrets Block (DSB). Secrets remain strictly in memory and
// are never emitted into events or raw evidence.
type KeyLog struct {
	clientRandom map[[32]byte][]byte // TLS 1.2 master_secret (48 bytes)
	clientApp0   map[[32]byte][]byte // TLS 1.3 CLIENT_TRAFFIC_SECRET_0
	serverApp0   map[[32]byte][]byte // TLS 1.3 SERVER_TRAFFIC_SECRET_0
}

// ParseKeyLog reads NSS/OpenSSL/Go SSLKEYLOGFILE lines into a KeyLog.
func ParseKeyLog(r io.Reader) *KeyLog {
	kl := &KeyLog{
		clientRandom: make(map[[32]byte][]byte),
		clientApp0:   make(map[[32]byte][]byte),
		serverApp0:   make(map[[32]byte][]byte),
	}
	kl.Merge(r)
	if kl.Empty() {
		return nil
	}
	return kl
}

// Merge appends keylog lines from r into kl.
func (kl *KeyLog) Merge(r io.Reader) {
	if kl == nil || r == nil {
		return
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 16*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		crBytes, err1 := hex.DecodeString(fields[1])
		secBytes, err2 := hex.DecodeString(fields[2])
		if err1 != nil || err2 != nil || len(crBytes) != 32 {
			continue
		}
		var cr [32]byte
		copy(cr[:], crBytes)
		switch fields[0] {
		case "CLIENT_RANDOM":
			if len(secBytes) == 48 {
				kl.clientRandom[cr] = secBytes
			}
		case "CLIENT_TRAFFIC_SECRET_0":
			if len(secBytes) == 32 || len(secBytes) == 48 {
				kl.clientApp0[cr] = secBytes
			}
		case "SERVER_TRAFFIC_SECRET_0":
			if len(secBytes) == 32 || len(secBytes) == 48 {
				kl.serverApp0[cr] = secBytes
			}
		}
	}
}

// Empty reports whether no TLS decryption secrets are loaded.
func (kl *KeyLog) Empty() bool {
	return kl == nil || (len(kl.clientRandom) == 0 && len(kl.clientApp0) == 0 && len(kl.serverApp0) == 0)
}

type tlsDirCipher struct {
	aead     cipher.AEAD
	iv       []byte // 4 bytes (TLS 1.2) or 12 bytes (TLS 1.3)
	seq      uint64
	isTLS13  bool
	ccsSeen  bool
	recBuf   []byte
	plainBuf []byte
}

type tlsDecryptState struct {
	c2s *tlsDirCipher
	s2c *tlsDirCipher
}

func (a *analyzer) tryInitTLSDecrypt(f *flow) {
	if f.tlsDec != nil || a.keyLog.Empty() || !f.tlsHasClientHello || !f.tlsHasServerHello {
		return
	}
	if f.tlsNegVer >= 0x0304 {
		// TLS 1.3: AES_128_GCM_SHA256 (0x1301) or AES_256_GCM_SHA384 (0x1302)
		var hFn func() hash.Hash
		var keyLen int
		switch f.tlsChosenCipher {
		case 0x1301:
			hFn, keyLen = sha256.New, 16
		case 0x1302:
			hFn, keyLen = sha512.New384, 32
		default:
			return
		}
		cSec := a.keyLog.clientApp0[f.tlsClientRand]
		sSec := a.keyLog.serverApp0[f.tlsClientRand]
		if len(cSec) == 0 && len(sSec) == 0 {
			return
		}
		st := &tlsDecryptState{}
		if len(cSec) > 0 {
			st.c2s = newTLS13DirCipher(hFn, cSec, keyLen)
		}
		if len(sSec) > 0 {
			st.s2c = newTLS13DirCipher(hFn, sSec, keyLen)
		}
		if st.c2s != nil || st.s2c != nil {
			f.tlsDec = st
		}
		return
	}

	// TLS 1.2: AES-128-GCM-SHA256 or AES-256-GCM-SHA384
	var hFn func() hash.Hash
	var keyLen int
	switch f.tlsChosenCipher {
	case 0xc02f, 0xc02b, 0x009c: // AES_128_GCM_SHA256
		hFn, keyLen = sha256.New, 16
	case 0xc030, 0xc02c, 0x009d: // AES_256_GCM_SHA384
		hFn, keyLen = sha512.New384, 32
	default:
		return
	}
	master := a.keyLog.clientRandom[f.tlsClientRand]
	if len(master) != 48 {
		return
	}
	seed := make([]byte, 64)
	copy(seed[0:32], f.tlsServerRand[:])
	copy(seed[32:64], f.tlsClientRand[:])
	keyBlock := tls12PRF(hFn, master, "key expansion", seed, 2*keyLen+8)
	cKey := keyBlock[0:keyLen]
	sKey := keyBlock[keyLen : 2*keyLen]
	cIV := keyBlock[2*keyLen : 2*keyLen+4]
	sIV := keyBlock[2*keyLen+4 : 2*keyLen+8]

	cBlk, err1 := aes.NewCipher(cKey)
	sBlk, err2 := aes.NewCipher(sKey)
	if err1 != nil || err2 != nil {
		return
	}
	cGCM, err1 := cipher.NewGCM(cBlk)
	sGCM, err2 := cipher.NewGCM(sBlk)
	if err1 != nil || err2 != nil {
		return
	}
	f.tlsDec = &tlsDecryptState{
		c2s: &tlsDirCipher{aead: cGCM, iv: cIV},
		s2c: &tlsDirCipher{aead: sGCM, iv: sIV},
	}
}

func newTLS13DirCipher(hFn func() hash.Hash, secret []byte, keyLen int) *tlsDirCipher {
	key := hkdfExpandLabel(hFn, secret, "key", nil, keyLen)
	iv := hkdfExpandLabel(hFn, secret, "iv", nil, 12)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil
	}
	return &tlsDirCipher{aead: gcm, iv: iv, isTLS13: true, ccsSeen: true}
}

func tls12PRF(hFn func() hash.Hash, secret []byte, label string, seed []byte, outLen int) []byte {
	lSeed := make([]byte, len(label)+len(seed))
	copy(lSeed, label)
	copy(lSeed[len(label):], seed)
	out := make([]byte, 0, outLen)
	a := lSeed
	for len(out) < outLen {
		m1 := hmac.New(hFn, secret)
		m1.Write(a)
		a = m1.Sum(nil)
		m2 := hmac.New(hFn, secret)
		m2.Write(a)
		m2.Write(lSeed)
		out = append(out, m2.Sum(nil)...)
	}
	return out[:outLen]
}

// feedTLSDecrypt feeds encrypted TLS TCP payloads into the optional read-only
// SSLKEYLOGFILE decryptor.
func (a *analyzer) feedTLSDecrypt(f *flow, toServer bool, payload []byte) {
	if a.keyLog.Empty() || len(payload) == 0 {
		return
	}
	a.tryInitTLSDecrypt(f)
	if f.tlsDec == nil {
		return
	}
	var dc *tlsDirCipher
	if toServer {
		dc = f.tlsDec.c2s
	} else {
		dc = f.tlsDec.s2c
	}
	if dc == nil || len(dc.plainBuf) >= maxTLSPlaintextBuf {
		return
	}
	if len(dc.recBuf)+len(payload) > maxTLSPlaintextBuf*2 {
		return
	}
	dc.recBuf = append(dc.recBuf, payload...)

	for len(dc.recBuf) >= 5 {
		ct := dc.recBuf[0]
		ver := dc.recBuf[1:3]
		recLen := int(binary.BigEndian.Uint16(dc.recBuf[3:5]))
		if recLen <= 0 || recLen > 18432 {
			dc.recBuf = nil
			return
		}
		if len(dc.recBuf) < 5+recLen {
			return // wait for rest of TLS record
		}
		hdr := dc.recBuf[0:5]
		body := dc.recBuf[5 : 5+recLen]
		dc.recBuf = dc.recBuf[5+recLen:]

		if ct == 0x14 { // ChangeCipherSpec
			if !dc.isTLS13 {
				dc.ccsSeen = true
				dc.seq = 0
			}
			continue
		}
		if ct != 0x17 || !dc.ccsSeen {
			// Skip plaintext handshake records (TLS 1.2) or alerts.
			// Note: In TLS 1.2 Finished is encrypted type 0x16 after CCS and consumes seq 0!
			if ct == 0x16 && !dc.isTLS13 && dc.ccsSeen {
				dc.seq++
			}
			continue
		}

		var plain []byte
		var err error
		if dc.isTLS13 {
			if len(body) < 17 {
				continue
			}
			nonce := make([]byte, 12)
			copy(nonce, dc.iv)
			var seqBE [8]byte
			binary.BigEndian.PutUint64(seqBE[:], dc.seq)
			for i := 0; i < 8; i++ {
				nonce[4+i] ^= seqBE[i]
			}
			plain, err = dc.aead.Open(nil, nonce, body, hdr)
			if err != nil {
				// Could be a TLS 1.3 encrypted handshake record before app traffic; do not advance app seq.
				continue
			}
			dc.seq++
			// Strip trailing zero padding and inner content type.
			end := len(plain)
			for end > 0 && plain[end-1] == 0 {
				end--
			}
			if end == 0 || plain[end-1] != 0x17 {
				continue
			}
			plain = plain[:end-1]
		} else {
			// TLS 1.2 AES-GCM: 8-byte explicit nonce + ciphertext + 16-byte tag
			if len(body) < 24 {
				continue
			}
			nonce := make([]byte, 12)
			copy(nonce[0:4], dc.iv)
			copy(nonce[4:12], body[0:8])
			ctext := body[8:]
			plainLen := len(ctext) - dc.aead.Overhead()
			if plainLen < 0 {
				continue
			}
			var aad [13]byte
			binary.BigEndian.PutUint64(aad[0:8], dc.seq)
			aad[8] = ct
			aad[9] = ver[0]
			aad[10] = ver[1]
			binary.BigEndian.PutUint16(aad[11:13], uint16(plainLen))
			plain, err = dc.aead.Open(nil, nonce, ctext, aad[:])
			if err != nil {
				continue
			}
			dc.seq++
		}

		if len(plain) > 0 {
			remain := maxTLSPlaintextBuf - len(dc.plainBuf)
			if len(plain) > remain {
				plain = plain[:remain]
			}
			dc.plainBuf = append(dc.plainBuf, plain...)
			if f.tlsRec != nil {
				f.tlsRec.Decrypted = true
			}
		}
	}
}

// flushDecryptedTLS parses decrypted HTTP/1.x requests/responses from a TLS
// flow when SSLKEYLOGFILE / PCAPNG DSB secrets succeeded.
func (a *analyzer) flushDecryptedTLS(f *flow) {
	if f.tlsDec == nil {
		return
	}
	var cPlain, sPlain []byte
	if f.tlsDec.c2s != nil {
		cPlain = f.tlsDec.c2s.plainBuf
	}
	if f.tlsDec.s2c != nil {
		sPlain = f.tlsDec.s2c.plainBuf
	}
	if len(cPlain) == 0 {
		return
	}
	if bytes.HasPrefix(cPlain, http2ClientPreface) {
		a.parseHTTP2Buffers(f, cPlain, sPlain, true)
		return
	}
	if !looksLikeRequest(cPlain) {
		return
	}

	reqLineEnd := bytes.Index(cPlain, []byte("\r\n"))
	if reqLineEnd <= 0 {
		return
	}
	parts := strings.SplitN(string(cPlain[:reqLineEnd]), " ", 3)
	if len(parts) < 2 {
		return
	}
	hdrEnd := bytes.Index(cPlain, []byte("\r\n\r\n"))
	if hdrEnd < 0 {
		hdrEnd = len(cPlain)
	}
	tx := HTTPTransaction{
		RequestAt:  f.first,
		ResponseAt: f.last,
		Client:     f.client.ip,
		Server:     f.server.ip,
		ClientPort: f.client.port,
		ServerPort: f.server.port,
		Method:     parts[0],
		URI:        parts[1],
		Decrypted:  true,
	}
	var cookieHdr string
	for _, raw := range strings.Split(string(cPlain[reqLineEnd+2:hdrEnd]), "\r\n") {
		k, v, ok := strings.Cut(raw, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "host":
			tx.Host = v
		case "user-agent":
			tx.UserAgent = v
		case "referer":
			tx.Referrer = v
		case "cookie":
			if cookieHdr == "" {
				cookieHdr = clipBounded(v, maxCookieHeaderBytes)
			} else if len(cookieHdr)+2 < maxCookieHeaderBytes {
				cookieHdr = clipBounded(cookieHdr+"; "+v, maxCookieHeaderBytes)
			}
		}
	}
	var reqBody []byte
	if hdrEnd+4 <= len(cPlain) {
		reqBody = cPlain[hdrEnd+4:]
		tx.RequestBodySize = uint64(len(reqBody))
		if len(reqBody) > 0 {
			sum := sha256.Sum256(reqBody)
			tx.RequestBodySHA256 = hex.EncodeToString(sum[:])
		}
	}
	applyHTTPRequestDeepInspection(&tx, cookieHdr, reqBody)

	if len(sPlain) > 0 && bytes.HasPrefix(sPlain, []byte("HTTP/1.")) {
		sLineEnd := bytes.Index(sPlain, []byte("\r\n"))
		if sLineEnd > 0 {
			sp := strings.SplitN(string(sPlain[:sLineEnd]), " ", 3)
			if len(sp) >= 2 {
				for _, ch := range sp[1] {
					if ch >= '0' && ch <= '9' {
						tx.Status = tx.Status*10 + int(ch-'0')
					}
				}
			}
			sHdrEnd := bytes.Index(sPlain, []byte("\r\n\r\n"))
			if sHdrEnd > sLineEnd {
				for _, raw := range strings.Split(string(sPlain[sLineEnd+2:sHdrEnd]), "\r\n") {
					k, v, ok := strings.Cut(raw, ":")
					if !ok {
						continue
					}
					v = strings.TrimSpace(v)
					switch strings.ToLower(strings.TrimSpace(k)) {
					case "content-type":
						tx.ContentType = v
					case "content-encoding":
						tx.ContentEncoding = v
					}
				}
				body := sPlain[sHdrEnd+4:]
				tx.BodySize = uint64(len(body))
				tx.Complete = true
				if len(body) > 0 {
					sum := sha256.Sum256(body)
					tx.BodySHA256 = hex.EncodeToString(sum[:])
					tx.RespBodyPreview = extractHTTPRespTextPreview(tx.ContentType, tx.ContentEncoding, "", body)
				}
			}
		}
	} else {
		tx.ResponseAbsent = true
	}

	if len(a.an.HTTP) < a.lim.MaxHTTP {
		a.an.HTTP = append(a.an.HTTP, tx)
	}
}
