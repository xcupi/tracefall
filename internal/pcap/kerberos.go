package pcap

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const defaultMaxKerberos = 25_000

// KerberosRecord captures one Kerberos v5 message (RFC 4120) parsed directly
// from UDP or TCP port 88 ASN.1 DER payloads.
type KerberosRecord struct {
	Time           time.Time
	Client         netip.Addr
	Server         netip.Addr
	ClientPort     uint16
	ServerPort     uint16
	MsgType        string // AS-REQ, AS-REP, TGS-REQ, TGS-REP, KRB-ERROR
	CName          string
	Realm          string
	SName          string
	Cipher         string // e.g. "rc4-hmac", "aes256-cts-hmac-sha1-96"
	WeakEncryption bool
	ErrorCode      string
}

var krbETypeNames = map[int]string{
	1:  "des-cbc-crc",
	3:  "des-cbc-md5",
	17: "aes128-cts-hmac-sha1-96",
	18: "aes256-cts-hmac-sha1-96",
	23: "rc4-hmac",
	24: "rc4-hmac-exp",
}

var krbErrorNames = map[int]string{
	6:  "KDC_ERR_C_PRINCIPAL_UNKNOWN",
	7:  "KDC_ERR_S_PRINCIPAL_UNKNOWN",
	12: "KDC_ERR_POLICY",
	14: "KDC_ERR_ETYPE_NOSUPP",
	18: "KDC_ERR_CLIENT_REVOKED",
	23: "KDC_ERR_KEY_EXPIRED",
	24: "KDC_ERR_PREAUTH_FAILED",
	25: "KDC_ERR_PREAUTH_REQUIRED",
	37: "KRB_AP_ERR_SKEW",
}

// inspectKerberosTCP parses 4-byte length-prefixed Kerberos v5 messages on TCP port 88.
func (a *analyzer) inspectKerberosTCP(f *flow, t time.Time, p []byte) bool {
	if len(p) < 16 {
		return false
	}
	recLen := int(binary.BigEndian.Uint32(p[0:4]))
	if recLen < 12 || recLen > 65536 || 4+recLen > len(p) {
		return false
	}
	return a.parseKerberosBytes(t, f.client, f.server, f.conv, p[4:4+recLen])
}

// inspectKerberosUDP parses a raw ASN.1 Kerberos v5 message on UDP port 88.
func (a *analyzer) inspectKerberosUDP(t time.Time, cl, sv endpoint, conv *Conversation, p []byte) bool {
	return a.parseKerberosBytes(t, cl, sv, conv, p)
}

func (a *analyzer) parseKerberosBytes(t time.Time, cl, sv endpoint, conv *Conversation, p []byte) bool {
	tag, body, _, ok := readASN1TLV(p)
	if !ok || len(body) < 8 {
		return false
	}
	var msgType string
	switch tag {
	case 0x6a: // [APPLICATION 10] AS-REQ
		msgType = "AS-REQ"
	case 0x6b: // [APPLICATION 11] AS-REP
		msgType = "AS-REP"
	case 0x6c: // [APPLICATION 12] TGS-REQ
		msgType = "TGS-REQ"
	case 0x6d: // [APPLICATION 13] TGS-REP
		msgType = "TGS-REP"
	case 0x7e: // [APPLICATION 30] KRB-ERROR
		msgType = "KRB-ERROR"
	default:
		return false
	}

	// Inner SEQUENCE (0x30)
	seqTag, seqBody, _, ok := readASN1TLV(body)
	if !ok || seqTag != 0x30 {
		return false
	}

	rec := KerberosRecord{
		Time:       t,
		Client:     cl.ip,
		Server:     sv.ip,
		ClientPort: cl.port,
		ServerPort: sv.port,
		MsgType:    msgType,
	}

	switch msgType {
	case "AS-REQ", "TGS-REQ":
		parseKDCReq(seqBody, &rec)
	case "AS-REP", "TGS-REP":
		parseKDCRep(seqBody, &rec)
	case "KRB-ERROR":
		parseKRBError(seqBody, &rec)
	}

	if rec.CName == "" && rec.SName == "" && rec.Realm == "" && rec.ErrorCode == "" {
		return false
	}
	if conv != nil && conv.Application == "" {
		conv.Application = "kerberos"
	}

	maxK := a.lim.MaxKerberos
	if maxK <= 0 {
		maxK = defaultMaxKerberos
	}
	if len(a.an.Kerberos) < maxK {
		a.an.Kerberos = append(a.an.Kerberos, rec)
	} else {
		a.note("Kerberos record limit reached: further Kerberos messages are not recorded")
	}
	return true
}

func parseKDCReq(seq []byte, rec *KerberosRecord) {
	walkASN1(seq, func(tag byte, val []byte) {
		if tag == 0xa4 { // [4] req-body KDC-REQ-BODY
			sTag, sBody, _, ok := readASN1TLV(val)
			if !ok || sTag != 0x30 {
				return
			}
			var etypes []int
			walkASN1(sBody, func(btag byte, bval []byte) {
				switch btag {
				case 0xa1: // [1] cname PrincipalName
					rec.CName = parsePrincipalName(bval)
				case 0xa2: // [2] realm GeneralString
					rec.Realm = parseASN1String(bval)
				case 0xa3: // [3] sname PrincipalName
					rec.SName = parsePrincipalName(bval)
				case 0xa8: // [8] etype SEQUENCE OF Int32
					eTag, eBody, _, ok := readASN1TLV(bval)
					if ok && eTag == 0x30 {
						walkASN1(eBody, func(itag byte, ival []byte) {
							if itag == 0x02 {
								etypes = append(etypes, parseASN1Int(ival))
							}
						})
					}
				}
			})
			applyETypes(etypes, rec)
		}
	})
}

func parseKDCRep(seq []byte, rec *KerberosRecord) {
	walkASN1(seq, func(tag byte, val []byte) {
		switch tag {
		case 0xa3: // [3] crealm
			rec.Realm = parseASN1String(val)
		case 0xa4: // [4] cname
			rec.CName = parsePrincipalName(val)
		case 0xa5: // [5] ticket ([APPLICATION 1] SEQUENCE { [0] tkt-vno, [1] realm, [2] sname, [3] enc-part })
			tTag, tBody, _, ok := readASN1TLV(val)
			if ok && tTag == 0x61 {
				sTag, sBody, _, ok2 := readASN1TLV(tBody)
				if ok2 && sTag == 0x30 {
					walkASN1(sBody, func(ftag byte, fval []byte) {
						switch ftag {
						case 0xa2:
							rec.SName = parsePrincipalName(fval)
						case 0xa3: // enc-part EncryptedData { [0] etype }
							eTag, eBody, _, ok3 := readASN1TLV(fval)
							if ok3 && eTag == 0x30 {
								walkASN1(eBody, func(etag2 byte, eval2 []byte) {
									if etag2 == 0xa0 {
										if it, iv, _, ok4 := readASN1TLV(eval2); ok4 && it == 0x02 {
											applyETypes([]int{parseASN1Int(iv)}, rec)
										}
									}
								})
							}
						}
					})
				}
			}
		}
	})
}

func parseKRBError(seq []byte, rec *KerberosRecord) {
	walkASN1(seq, func(tag byte, val []byte) {
		switch tag {
		case 0xa6: // [6] error-code
			if it, iv, _, ok := readASN1TLV(val); ok && it == 0x02 {
				code := parseASN1Int(iv)
				if name, ok := krbErrorNames[code]; ok {
					rec.ErrorCode = name
				} else {
					rec.ErrorCode = "KRB_ERR_" + strconv.Itoa(code)
				}
			}
		case 0xa7: // [7] crealm
			if rec.Realm == "" {
				rec.Realm = parseASN1String(val)
			}
		case 0xa8: // [8] cname
			rec.CName = parsePrincipalName(val)
		case 0xa9: // [9] realm
			if rec.Realm == "" {
				rec.Realm = parseASN1String(val)
			}
		case 0xaa: // [10] sname
			rec.SName = parsePrincipalName(val)
		}
	})
}

func applyETypes(etypes []int, rec *KerberosRecord) {
	if len(etypes) == 0 {
		return
	}
	hasRC4OrDES := false
	hasAES := false
	for _, e := range etypes {
		if e == 23 || e == 24 || e == 1 || e == 3 {
			hasRC4OrDES = true
		}
		if e == 17 || e == 18 {
			hasAES = true
		}
	}
	chosen := etypes[0]
	if hasRC4OrDES && !hasAES {
		rec.WeakEncryption = true
		for _, e := range etypes {
			if e == 23 || e == 24 || e == 1 || e == 3 {
				chosen = e
				break
			}
		}
	}
	if name, ok := krbETypeNames[chosen]; ok {
		rec.Cipher = name
	} else {
		rec.Cipher = strconv.Itoa(chosen)
	}
}

func parsePrincipalName(b []byte) string {
	sTag, sBody, _, ok := readASN1TLV(b)
	if !ok || sTag != 0x30 {
		return ""
	}
	var parts []string
	walkASN1(sBody, func(tag byte, val []byte) {
		if tag == 0xa1 { // [1] name-string SEQUENCE OF KerberosString
			lTag, lBody, _, ok := readASN1TLV(val)
			if ok && lTag == 0x30 {
				walkASN1(lBody, func(stag byte, sval []byte) {
					if stag == 0x1b || stag == 0x0c || stag == 0x16 {
						if s := strings.TrimSpace(string(sval)); s != "" {
							parts = append(parts, s)
						}
					}
				})
			}
		}
	})
	return strings.Join(parts, "/")
}

func parseASN1String(b []byte) string {
	tag, val, _, ok := readASN1TLV(b)
	if !ok {
		return ""
	}
	if tag == 0x1b || tag == 0x0c || tag == 0x16 || tag == 0x13 {
		return strings.TrimSpace(string(val))
	}
	return ""
}

func parseASN1Int(b []byte) int {
	if len(b) == 0 || len(b) > 4 {
		return 0
	}
	v := 0
	for _, x := range b {
		v = (v << 8) | int(x)
	}
	return v
}

func readASN1TLV(b []byte) (tag byte, val []byte, consumed int, ok bool) {
	if len(b) < 2 {
		return 0, nil, 0, false
	}
	tag = b[0]
	lbyte := b[1]
	pos := 2
	var length int
	if lbyte&0x80 == 0 {
		length = int(lbyte)
	} else {
		numOctets := int(lbyte & 0x7f)
		if numOctets == 0 || numOctets > 3 || len(b) < 2+numOctets {
			return 0, nil, 0, false
		}
		for i := 0; i < numOctets; i++ {
			length = (length << 8) | int(b[pos])
			pos++
		}
	}
	if length < 0 || pos+length > len(b) {
		return 0, nil, 0, false
	}
	return tag, b[pos : pos+length], pos + length, true
}

func walkASN1(b []byte, fn func(tag byte, val []byte)) {
	for len(b) > 0 {
		tag, val, n, ok := readASN1TLV(b)
		if !ok || n <= 0 {
			return
		}
		fn(tag, val)
		b = b[n:]
	}
}
