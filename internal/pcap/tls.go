package pcap

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultMaxTLS       = 50_000
	maxTLSReassembleBuf = 64 * 1024
)

// TLSRecord holds ClientHello, ServerHello, and leaf X.509 certificate metadata
// observed on a single TCP or QUIC/UDP connection.
type TLSRecord struct {
	Time       time.Time
	Client     netip.Addr
	Server     netip.Addr
	ClientPort uint16
	ServerPort uint16
	Transport  string // "tcp" or "quic"

	Version      string // negotiated or offered TLS/QUIC version (e.g. "TLS 1.3", "QUIC v1")
	ServerName   string // ClientHello SNI
	ALPN         string // first ClientHello ALPN protocol (e.g. "h2", "h3", "http/1.1")
	JA3          string // MD5 hex of ClientHello JA3 string
	JA4          string // FoxIO JA4 fingerprint (BSD-3 specification)
	JA3S         string // MD5 hex of ServerHello JA3S string
	ChosenCipher string // hex cipher suite selected by ServerHello (e.g. "0x1301")
	Decrypted    bool   // true when SSLKEYLOGFILE/DSB keys decrypted application data

	CertSubject    string
	CertIssuer     string
	CertSerial     string
	CertNotBefore  time.Time
	CertNotAfter   time.Time
	CertSelfSigned bool
	CertSHA256     string
	HasCert        bool
}

type clientHelloInfo struct {
	RecordVersion uint16
	ClientVersion uint16
	MaxVersion    uint16
	ClientRandom  [32]byte
	SNI           string
	ALPN          string
	Ciphers       []uint16
	Extensions    []uint16
	Groups        []uint16
	ECFormats     []uint8
	SigAlgs       []uint16
	JA3           string
	JA4           string
}

type serverHelloInfo struct {
	ServerVersion uint16
	NegotiatedVer uint16
	ServerRandom  [32]byte
	ChosenCipher  uint16
	Extensions    []uint16
	JA3S          string
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func tlsVersionName(v uint16) string {
	switch v {
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		if v == 0 {
			return ""
		}
		return fmt.Sprintf("0x%04x", v)
	}
}

func ja4VersionCode(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	default:
		return "00"
	}
}

// parseClientHello parses a TLS ClientHello record (starting at the 5-byte TLS
// record header) and computes SNI, ALPN, TLS version, JA3, and JA4.
func parseClientHello(p []byte) (clientHelloInfo, bool) {
	if len(p) < 43 || p[0] != 0x16 || p[1] != 0x03 || p[5] != 0x01 {
		return clientHelloInfo{}, false
	}
	recLen := int(binary.BigEndian.Uint16(p[3:5]))
	if recLen < 38 {
		return clientHelloInfo{}, false
	}
	hsEnd := 5 + recLen
	if hsEnd > len(p) {
		hsEnd = len(p)
	}
	info, ok := parseClientHelloHandshake(p[5:hsEnd], 't')
	if !ok {
		return clientHelloInfo{}, false
	}
	info.RecordVersion = binary.BigEndian.Uint16(p[1:3])
	return info, true
}

// parseClientHelloHandshake parses a TLS Handshake ClientHello message starting
// at the 4-byte handshake header (type 0x01 + 3-byte length). Used by both TCP
// TLS (transportPrefix 't') and QUIC Initial CRYPTO frames (transportPrefix 'q').
func parseClientHelloHandshake(hs []byte, transportPrefix byte) (clientHelloInfo, bool) {
	if len(hs) < 38 || hs[0] != 0x01 {
		return clientHelloInfo{}, false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen < 34 {
		return clientHelloInfo{}, false
	}
	bodyEnd := 4 + hsLen
	if bodyEnd > len(hs) {
		bodyEnd = len(hs)
	}
	body := hs[4:bodyEnd]
	if len(body) < 34 {
		return clientHelloInfo{}, false
	}

	info := clientHelloInfo{
		ClientVersion: binary.BigEndian.Uint16(body[0:2]),
	}
	copy(info.ClientRandom[:], body[2:34])
	info.MaxVersion = info.ClientVersion

	b := body[34:] // skip version (2) + random (32)
	// Session ID
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return clientHelloInfo{}, false
	}
	b = b[1+int(b[0]):]

	// Cipher Suites
	if len(b) < 2 {
		return clientHelloInfo{}, false
	}
	csLen := int(binary.BigEndian.Uint16(b[0:2]))
	if csLen%2 != 0 || len(b) < 2+csLen {
		return clientHelloInfo{}, false
	}
	for i := 0; i < csLen; i += 2 {
		c := binary.BigEndian.Uint16(b[2+i : 4+i])
		if !isGREASE(c) {
			info.Ciphers = append(info.Ciphers, c)
		}
	}
	b = b[2+csLen:]

	// Compression Methods
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return clientHelloInfo{}, false
	}
	b = b[1+int(b[0]):]

	// Extensions (optional)
	if len(b) >= 2 {
		extTotal := int(binary.BigEndian.Uint16(b[0:2]))
		b = b[2:]
		if extTotal < len(b) {
			b = b[:extTotal]
		}
		for len(b) >= 4 {
			typ := binary.BigEndian.Uint16(b[0:2])
			ln := int(binary.BigEndian.Uint16(b[2:4]))
			if len(b) < 4+ln {
				break
			}
			ext := b[4 : 4+ln]
			b = b[4+ln:]
			if isGREASE(typ) {
				continue
			}
			info.Extensions = append(info.Extensions, typ)
			switch typ {
			case 0x0000: // server_name (SNI)
				if len(ext) >= 5 && ext[2] == 0 {
					nlen := int(binary.BigEndian.Uint16(ext[3:5]))
					if len(ext) >= 5+nlen && nlen > 0 && nlen <= 253 {
						info.SNI = string(ext[5 : 5+nlen])
					}
				}
			case 0x000a: // supported_groups
				if len(ext) >= 2 {
					glen := int(binary.BigEndian.Uint16(ext[0:2]))
					if glen%2 == 0 && len(ext) >= 2+glen {
						for i := 0; i < glen; i += 2 {
							g := binary.BigEndian.Uint16(ext[2+i : 4+i])
							if !isGREASE(g) {
								info.Groups = append(info.Groups, g)
							}
						}
					}
				}
			case 0x000b: // ec_point_formats
				if len(ext) >= 1 {
					flen := int(ext[0])
					if len(ext) >= 1+flen {
						info.ECFormats = append(info.ECFormats, ext[1:1+flen]...)
					}
				}
			case 0x000d: // signature_algorithms
				if len(ext) >= 2 {
					slen := int(binary.BigEndian.Uint16(ext[0:2]))
					if slen%2 == 0 && len(ext) >= 2+slen {
						for i := 0; i < slen; i += 2 {
							sa := binary.BigEndian.Uint16(ext[2+i : 4+i])
							if !isGREASE(sa) {
								info.SigAlgs = append(info.SigAlgs, sa)
							}
						}
					}
				}
			case 0x0010: // ALPN
				if len(ext) >= 3 {
					listLen := int(binary.BigEndian.Uint16(ext[0:2]))
					if listLen > 0 && len(ext) >= 2+listLen {
						pLen := int(ext[2])
						if pLen > 0 && 3+pLen <= len(ext) {
							info.ALPN = string(ext[3 : 3+pLen])
						}
					}
				}
			case 0x002b: // supported_versions
				if len(ext) >= 1 {
					vlen := int(ext[0])
					if vlen%2 == 0 && len(ext) >= 1+vlen {
						for i := 0; i < vlen; i += 2 {
							v := binary.BigEndian.Uint16(ext[1+i : 3+i])
							if !isGREASE(v) && v > info.MaxVersion && v <= 0x0304 {
								info.MaxVersion = v
							}
						}
					}
				}
			}
		}
	}

	info.JA3 = computeJA3(info)
	info.JA4 = computeJA4(info, transportPrefix)
	return info, true
}

func computeJA3(info clientHelloInfo) string {
	join16 := func(vals []uint16) string {
		if len(vals) == 0 {
			return ""
		}
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = strconv.Itoa(int(v))
		}
		return strings.Join(parts, "-")
	}
	join8 := func(vals []uint8) string {
		if len(vals) == 0 {
			return ""
		}
		parts := make([]string, len(vals))
		for i, v := range vals {
			parts[i] = strconv.Itoa(int(v))
		}
		return strings.Join(parts, "-")
	}
	raw := fmt.Sprintf("%d,%s,%s,%s,%s",
		info.ClientVersion,
		join16(info.Ciphers),
		join16(info.Extensions),
		join16(info.Groups),
		join8(info.ECFormats),
	)
	sum := md5.Sum([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func computeJA4(info clientHelloInfo, transportPrefix byte) string {
	if transportPrefix == 0 {
		transportPrefix = 't'
	}
	sniFlag := "i"
	if info.SNI != "" {
		sniFlag = "d"
	}
	cCount := len(info.Ciphers)
	if cCount > 99 {
		cCount = 99
	}
	eCount := len(info.Extensions)
	if eCount > 99 {
		eCount = 99
	}
	alpnCode := "00"
	if len(info.ALPN) > 0 {
		first := info.ALPN[0]
		last := info.ALPN[len(info.ALPN)-1]
		if isASCIIAlphaNum(first) && isASCIIAlphaNum(last) {
			alpnCode = string([]byte{first, last})
		} else {
			alpnCode = fmt.Sprintf("%x%x", first>>4, last&0x0f)
		}
	}
	aPart := fmt.Sprintf("%c%s%s%02d%02d%s", transportPrefix, ja4VersionCode(info.MaxVersion), sniFlag, cCount, eCount, alpnCode)

	bPart := "000000000000"
	if len(info.Ciphers) > 0 {
		cSorted := append([]uint16(nil), info.Ciphers...)
		sort.Slice(cSorted, func(i, j int) bool { return cSorted[i] < cSorted[j] })
		hexList := make([]string, len(cSorted))
		for i, c := range cSorted {
			hexList[i] = fmt.Sprintf("%04x", c)
		}
		h := sha256.Sum256([]byte(strings.Join(hexList, ",")))
		bPart = hex.EncodeToString(h[:])[:12]
	}

	var filteredExts []uint16
	for _, e := range info.Extensions {
		if e != 0x0000 && e != 0x0010 { // exclude SNI & ALPN per JA4 spec
			filteredExts = append(filteredExts, e)
		}
	}
	cPart := "000000000000"
	if len(filteredExts) > 0 || len(info.SigAlgs) > 0 {
		sort.Slice(filteredExts, func(i, j int) bool { return filteredExts[i] < filteredExts[j] })
		extHex := make([]string, len(filteredExts))
		for i, e := range filteredExts {
			extHex[i] = fmt.Sprintf("%04x", e)
		}
		cInput := strings.Join(extHex, ",")
		if len(info.SigAlgs) > 0 {
			sigHex := make([]string, len(info.SigAlgs))
			for i, sa := range info.SigAlgs {
				sigHex[i] = fmt.Sprintf("%04x", sa)
			}
			cInput += "_" + strings.Join(sigHex, ",")
		}
		h := sha256.Sum256([]byte(cInput))
		cPart = hex.EncodeToString(h[:])[:12]
	}

	return aPart + "_" + bPart + "_" + cPart
}

func isASCIIAlphaNum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// parseServerHello parses a ServerHello handshake body (starting after the
// 4-byte handshake header) and computes JA3S.
func parseServerHello(body []byte) (serverHelloInfo, bool) {
	if len(body) < 38 {
		return serverHelloInfo{}, false
	}
	info := serverHelloInfo{
		ServerVersion: binary.BigEndian.Uint16(body[0:2]),
	}
	copy(info.ServerRandom[:], body[2:34])
	info.NegotiatedVer = info.ServerVersion

	b := body[34:] // version (2) + random (32)
	if len(b) < 1 || len(b) < 1+int(b[0])+3 {
		return serverHelloInfo{}, false
	}
	b = b[1+int(b[0]):]
	info.ChosenCipher = binary.BigEndian.Uint16(b[0:2])
	b = b[3:] // cipher (2) + compression (1)

	if len(b) >= 2 {
		extTotal := int(binary.BigEndian.Uint16(b[0:2]))
		b = b[2:]
		if extTotal < len(b) {
			b = b[:extTotal]
		}
		for len(b) >= 4 {
			typ := binary.BigEndian.Uint16(b[0:2])
			ln := int(binary.BigEndian.Uint16(b[2:4]))
			if len(b) < 4+ln {
				break
			}
			ext := b[4 : 4+ln]
			b = b[4+ln:]
			if isGREASE(typ) {
				continue
			}
			info.Extensions = append(info.Extensions, typ)
			if typ == 0x002b && len(ext) == 2 {
				v := binary.BigEndian.Uint16(ext)
				if !isGREASE(v) {
					info.NegotiatedVer = v
				}
			}
		}
	}

	extParts := make([]string, len(info.Extensions))
	for i, e := range info.Extensions {
		extParts[i] = strconv.Itoa(int(e))
	}
	raw := fmt.Sprintf("%d,%d,%s", info.ServerVersion, info.ChosenCipher, strings.Join(extParts, "-"))
	sum := md5.Sum([]byte(raw))
	info.JA3S = hex.EncodeToString(sum[:])
	return info, true
}

// feedTLSServer accumulates bounded TLS server handshake records to extract
// ServerHello (JA3S, chosen cipher, negotiated version) and TLS 1.2 leaf X.509
// certificate metadata.
func (a *analyzer) feedTLSServer(f *flow, payload []byte) {
	if f.tlsRec == nil || f.tlsSrvDone || len(payload) == 0 {
		return
	}
	remain := maxTLSReassembleBuf - len(f.tlsSrvBuf)
	if remain <= 0 {
		f.tlsSrvDone = true
		return
	}
	if len(payload) > remain {
		payload = payload[:remain]
	}
	f.tlsSrvBuf = append(f.tlsSrvBuf, payload...)

	// Walk complete TLS records in tlsSrvBuf, collecting handshake stream bytes.
	var hsStream []byte
	pos := 0
	for pos+5 <= len(f.tlsSrvBuf) {
		ct := f.tlsSrvBuf[pos]
		if ct != 0x16 && ct != 0x14 && ct != 0x15 && ct != 0x17 {
			f.tlsSrvDone = true
			return
		}
		recLen := int(binary.BigEndian.Uint16(f.tlsSrvBuf[pos+3 : pos+5]))
		if recLen <= 0 || recLen > 18432 {
			f.tlsSrvDone = true
			return
		}
		if pos+5+recLen > len(f.tlsSrvBuf) {
			break // wait for more TCP segments
		}
		if ct == 0x16 {
			hsStream = append(hsStream, f.tlsSrvBuf[pos+5:pos+5+recLen]...)
		} else if ct == 0x14 || ct == 0x17 {
			// ChangeCipherSpec or ApplicationData means cleartext handshake messages are over.
			f.tlsSrvDone = true
		}
		pos += 5 + recLen
	}

	// Parse handshake messages within hsStream.
	hpos := 0
	for hpos+4 <= len(hsStream) {
		htype := hsStream[hpos]
		hlen := int(hsStream[hpos+1])<<16 | int(hsStream[hpos+2])<<8 | int(hsStream[hpos+3])
		if hpos+4+hlen > len(hsStream) {
			break // wait for full Certificate message
		}
		body := hsStream[hpos+4 : hpos+4+hlen]
		hpos += 4 + hlen

		switch htype {
		case 0x02: // ServerHello
			if f.tlsRec.JA3S == "" {
				if sh, ok := parseServerHello(body); ok {
					f.tlsRec.JA3S = sh.JA3S
					f.tlsRec.ChosenCipher = fmt.Sprintf("0x%04x", sh.ChosenCipher)
					f.tlsServerRand = sh.ServerRandom
					f.tlsChosenCipher = sh.ChosenCipher
					f.tlsNegVer = sh.NegotiatedVer
					f.tlsHasServerHello = true
					if vn := tlsVersionName(sh.NegotiatedVer); vn != "" {
						f.tlsRec.Version = vn
					}
					if f.conv != nil && f.conv.TLSJA3S == "" {
						f.conv.TLSJA3S = sh.JA3S
					}
					// In TLS 1.3 the Certificate message is encrypted.
					if sh.NegotiatedVer >= 0x0304 {
						f.tlsSrvDone = true
					}
				}
			}
		case 0x0b: // Certificate (TLS 1.2)
			if !f.tlsRec.HasCert && len(body) >= 6 {
				listLen := int(body[0])<<16 | int(body[1])<<8 | int(body[2])
				if listLen >= 3 && 3+listLen <= len(body) {
					certLen := int(body[3])<<16 | int(body[4])<<8 | int(body[5])
					if certLen > 0 && 6+certLen <= len(body) {
						der := body[6 : 6+certLen]
						if cert, err := x509.ParseCertificate(der); err == nil {
							sum := sha256.Sum256(cert.Raw)
							f.tlsRec.HasCert = true
							f.tlsRec.CertSubject = cert.Subject.String()
							f.tlsRec.CertIssuer = cert.Issuer.String()
							if cert.SerialNumber != nil {
								f.tlsRec.CertSerial = cert.SerialNumber.Text(16)
							}
							f.tlsRec.CertNotBefore = cert.NotBefore.UTC()
							f.tlsRec.CertNotAfter = cert.NotAfter.UTC()
							f.tlsRec.CertSelfSigned = bytes.Equal(cert.RawSubject, cert.RawIssuer)
							f.tlsRec.CertSHA256 = hex.EncodeToString(sum[:])
							f.tlsSrvDone = true
						}
					}
				}
			}
		case 0x0e: // ServerHelloDone
			f.tlsSrvDone = true
		}
	}
}
