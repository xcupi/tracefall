package pcap

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultMaxLDAPOps   = 512
	maxLDAPBufBytes     = 64 << 10
	maxLDAPFilterBytes  = 512
	maxLDAPDNBytes      = 512
	maxLDAPAttrCount    = 64
	maxLDAPFilterDepth  = 16
)

// LDAPRecord captures one client-to-server LDAPv3 operation (RFC 4511) decoded
// from ASN.1/BER envelopes on TCP/389 or TCP/3268 (Global Catalog).
// Plaintext bind passwords and attribute values for sensitive modifications are
// never stored.
type LDAPRecord struct {
	Time       time.Time
	Client     netip.Addr
	Server     netip.Addr
	ClientPort uint16
	ServerPort uint16
	MessageID  int
	Op         string   // "bind", "search", "modify", "add", "delete"
	DN         string   // bind DN, search baseObject, or modify/add/delete target DN
	Auth       string   // for bind: "simple" or "sasl" / "sasl:<mechanism>"
	Scope      string   // for search: "base", "one", "sub"
	Filter     string   // for search: RFC 4515 string filter (<= 512 bytes)
	Attributes []string // search requested attributes or modify/add attribute names
}

type berStatus uint8

const (
	berInvalid berStatus = iota
	berIncomplete
	berOK
)

// readBER parses one bounded ASN.1 BER tag-length-value element.
// Indefinite lengths and multi-byte high tags are rejected cleanly.
func readBER(b []byte) (tag byte, val []byte, rest []byte, st berStatus) {
	if len(b) < 2 {
		return 0, nil, nil, berIncomplete
	}
	tag = b[0]
	if tag&0x1f == 0x1f {
		return 0, nil, nil, berInvalid
	}
	lb := b[1]
	var length int
	var hdr int
	if lb < 0x80 {
		length = int(lb)
		hdr = 2
	} else {
		nBytes := int(lb & 0x7f)
		if nBytes == 0 || nBytes > 4 {
			return 0, nil, nil, berInvalid
		}
		if len(b) < 2+nBytes {
			return 0, nil, nil, berIncomplete
		}
		for i := 0; i < nBytes; i++ {
			length = (length << 8) | int(b[2+i])
			if length > maxLDAPBufBytes {
				return 0, nil, nil, berInvalid
			}
		}
		hdr = 2 + nBytes
	}
	if length < 0 || length > maxLDAPBufBytes {
		return 0, nil, nil, berInvalid
	}
	if len(b) < hdr+length {
		return 0, nil, nil, berIncomplete
	}
	return tag, b[hdr : hdr+length], b[hdr+length:], berOK
}

func decodeBERInt(val []byte) (int, bool) {
	if len(val) == 0 || len(val) > 4 {
		return 0, false
	}
	var out int
	if val[0]&0x80 != 0 {
		out = -1
	}
	for _, c := range val {
		out = (out << 8) | int(c)
	}
	return out, true
}

func (a *analyzer) inspectLDAP(f *flow, toServer bool, t time.Time, p []byte) bool {
	if !toServer || len(p) == 0 {
		return false
	}
	if !f.isLDAP && f.server.port != 389 && f.server.port != 3268 {
		return false
	}

	var buf []byte
	if len(f.ldapBuf) > 0 {
		if len(f.ldapBuf)+len(p) > maxLDAPBufBytes {
			f.ldapBuf = nil
			return false
		}
		f.ldapBuf = append(f.ldapBuf, p...)
		buf = f.ldapBuf
	} else {
		buf = p
	}

	matched := false
	for len(buf) >= 2 {
		if buf[0] != 0x30 {
			// Non-BER framing (e.g., SASL-sealed/encrypted LDAP after bind).
			f.ldapBuf = nil
			return matched
		}
		_, msgBody, rest, st := readBER(buf)
		if st == berIncomplete {
			f.ldapBuf = append([]byte(nil), buf...)
			return matched
		}
		if st != berOK {
			f.ldapBuf = nil
			return matched
		}

		rec, validLDAP, emit := parseLDAPMessage(msgBody)
		if !validLDAP {
			f.ldapBuf = nil
			return matched
		}
		matched = true
		f.isLDAP = true
		if f.conv != nil && f.conv.Application == "" {
			f.conv.Application = "ldap"
		}
		if emit {
			rec.Time = t.UTC()
			rec.Client = f.client.ip
			rec.Server = f.server.ip
			rec.ClientPort = f.client.port
			rec.ServerPort = f.server.port
			a.recordLDAP(rec)
		}
		buf = rest
	}

	if len(buf) > 0 {
		f.ldapBuf = append([]byte(nil), buf...)
	} else {
		f.ldapBuf = nil
	}
	return matched
}

func (a *analyzer) recordLDAP(rec LDAPRecord) {
	maxOps := a.lim.MaxLDAPOps
	if maxOps <= 0 {
		maxOps = defaultMaxLDAPOps
	}
	if len(a.an.LDAP) >= maxOps {
		a.note("LDAP operation limit reached: further LDAP requests are not recorded")
		return
	}
	a.an.LDAP = append(a.an.LDAP, rec)
}

func parseLDAPMessage(msgBody []byte) (rec LDAPRecord, validLDAP bool, emit bool) {
	// Field 1: messageID INTEGER (tag 0x02)
	idTag, idVal, rest, st := readBER(msgBody)
	if st != berOK || idTag != 0x02 {
		return LDAPRecord{}, false, false
	}
	msgID, ok := decodeBERInt(idVal)
	if !ok || msgID < 0 {
		return LDAPRecord{}, false, false
	}

	// Field 2: protocolOp
	opTag, opVal, _, st := readBER(rest)
	if st != berOK {
		return LDAPRecord{}, false, false
	}
	rec.MessageID = msgID

	switch opTag {
	case 0x60: // BindRequest [APPLICATION 0]
		if !parseLDAPBindRequest(&rec, opVal) {
			return LDAPRecord{}, false, false
		}
		return rec, true, true
	case 0x63: // SearchRequest [APPLICATION 3]
		if !parseLDAPSearchRequest(&rec, opVal) {
			return LDAPRecord{}, false, false
		}
		return rec, true, true
	case 0x66: // ModifyRequest [APPLICATION 6]
		if !parseLDAPModifyRequest(&rec, opVal) {
			return LDAPRecord{}, false, false
		}
		return rec, true, true
	case 0x68: // AddRequest [APPLICATION 8]
		if !parseLDAPAddRequest(&rec, opVal) {
			return LDAPRecord{}, false, false
		}
		return rec, true, true
	case 0x4A: // DelRequest [APPLICATION 10] (primitive OCTET STRING)
		rec.Op = "delete"
		rec.DN = sanitizeLDAPString(opVal, maxLDAPDNBytes)
		return rec, true, true
	case 0x42, 0x50, 0x6C, 0x6E, 0x77:
		// Valid client LDAP operations we acknowledge without emitting a record:
		// UnbindRequest (0x42), AbandonRequest (0x50), ModifyDNRequest (0x6C),
		// CompareRequest (0x6E), ExtendedRequest (0x77).
		return LDAPRecord{}, true, false
	default:
		return LDAPRecord{}, false, false
	}
}

func parseLDAPBindRequest(rec *LDAPRecord, body []byte) bool {
	// version INTEGER (0x02)
	tag, val, rest, st := readBER(body)
	if st != berOK || tag != 0x02 {
		return false
	}
	ver, ok := decodeBERInt(val)
	if !ok || ver < 1 || ver > 3 {
		return false
	}
	// name LDAPDN (0x04)
	tag, val, rest, st = readBER(rest)
	if st != berOK || tag != 0x04 {
		return false
	}
	dn := sanitizeLDAPString(val, maxLDAPDNBytes)

	// authentication AuthenticationChoice (never log simple password bytes!)
	authTag, authVal, _, st := readBER(rest)
	if st != berOK {
		return false
	}
	var authChoice string
	switch authTag {
	case 0x80: // simple [0] OCTET STRING -- deliberately ignore authVal
		authChoice = "simple"
	case 0xA3: // sasl [3] SaslCredentials SEQUENCE { mechanism 0x04, credentials 0x04 OPTIONAL }
		authChoice = "sasl"
		if mTag, mVal, _, mst := readBER(authVal); mst == berOK && mTag == 0x04 {
			if mech := sanitizeLDAPString(mVal, 64); mech != "" {
				authChoice = "sasl:" + mech
			}
		}
	case 0x89, 0x8A, 0x8B: // Microsoft Sicily NTLM bind choices
		authChoice = "sasl:sicily"
	default:
		authChoice = fmt.Sprintf("choice_0x%02x", authTag)
	}

	rec.Op = "bind"
	rec.DN = dn
	rec.Auth = authChoice
	return true
}

func parseLDAPSearchRequest(rec *LDAPRecord, body []byte) bool {
	// 1. baseObject LDAPDN (0x04)
	tag, val, rest, st := readBER(body)
	if st != berOK || tag != 0x04 {
		return false
	}
	dn := sanitizeLDAPString(val, maxLDAPDNBytes)

	// 2. scope ENUMERATED (0x0A)
	tag, val, rest, st = readBER(rest)
	if st != berOK || tag != 0x0A {
		return false
	}
	scopeNum, ok := decodeBERInt(val)
	if !ok || scopeNum < 0 || scopeNum > 2 {
		return false
	}
	scopeName := map[int]string{0: "base", 1: "one", 2: "sub"}[scopeNum]

	// 3. derefAliases ENUMERATED (0x0A)
	tag, _, rest, st = readBER(rest)
	if st != berOK || tag != 0x0A {
		return false
	}
	// 4. sizeLimit INTEGER (0x02)
	tag, _, rest, st = readBER(rest)
	if st != berOK || tag != 0x02 {
		return false
	}
	// 5. timeLimit INTEGER (0x02)
	tag, _, rest, st = readBER(rest)
	if st != berOK || tag != 0x02 {
		return false
	}
	// 6. typesOnly BOOLEAN (0x01)
	tag, _, rest, st = readBER(rest)
	if st != berOK || tag != 0x01 {
		return false
	}
	// 7. filter Filter
	fTag, fVal, rest, st := readBER(rest)
	if st != berOK {
		return false
	}
	filterStr := decodeLDAPFilter(fTag, fVal, 0)
	if len(filterStr) > maxLDAPFilterBytes {
		filterStr = clipBounded(filterStr, maxLDAPFilterBytes)
	}

	// 8. attributes AttributeSelection (0x30 SEQUENCE OF 0x04)
	var attrs []string
	if len(rest) >= 2 {
		aTag, aVal, _, ast := readBER(rest)
		if ast == berOK && aTag == 0x30 {
			seen := map[string]bool{}
			for len(aVal) >= 2 && len(attrs) < maxLDAPAttrCount {
				et, ev, next, est := readBER(aVal)
				if est != berOK {
					break
				}
				if et == 0x04 {
					if name := sanitizeLDAPString(ev, 128); name != "" && !seen[name] {
						seen[name] = true
						attrs = append(attrs, name)
					}
				}
				aVal = next
			}
		}
	}

	rec.Op = "search"
	rec.DN = dn
	rec.Scope = scopeName
	rec.Filter = filterStr
	rec.Attributes = attrs
	return true
}

func parseLDAPModifyRequest(rec *LDAPRecord, body []byte) bool {
	// 1. object LDAPDN (0x04)
	tag, val, rest, st := readBER(body)
	if st != berOK || tag != 0x04 {
		return false
	}
	dn := sanitizeLDAPString(val, maxLDAPDNBytes)

	// 2. changes SEQUENCE OF SEQUENCE { operation ENUM, modification SEQUENCE { type 0x04, vals 0x31 } }
	cTag, cVal, _, st := readBER(rest)
	if st != berOK || cTag != 0x30 {
		return false
	}
	var attrs []string
	seen := map[string]bool{}
	for len(cVal) >= 2 && len(attrs) < maxLDAPAttrCount {
		chTag, chVal, nextCh, cst := readBER(cVal)
		if cst != berOK {
			break
		}
		cVal = nextCh
		if chTag != 0x30 {
			continue
		}
		// skip operation ENUMERATED (0x0A)
		opT, _, modRest, mst := readBER(chVal)
		if mst != berOK || opT != 0x0A {
			continue
		}
		// modification PartialAttribute SEQUENCE (0x30)
		mTag, mVal, _, mst := readBER(modRest)
		if mst != berOK || mTag != 0x30 {
			continue
		}
		// type AttributeDescription OCTET STRING (0x04) -- never read vals!
		tTag, tVal, _, tst := readBER(mVal)
		if tst == berOK && tTag == 0x04 {
			if name := sanitizeLDAPString(tVal, 128); name != "" && !seen[name] {
				seen[name] = true
				attrs = append(attrs, name)
			}
		}
	}

	rec.Op = "modify"
	rec.DN = dn
	rec.Attributes = attrs
	return true
}

func parseLDAPAddRequest(rec *LDAPRecord, body []byte) bool {
	// 1. entry LDAPDN (0x04)
	tag, val, rest, st := readBER(body)
	if st != berOK || tag != 0x04 {
		return false
	}
	dn := sanitizeLDAPString(val, maxLDAPDNBytes)

	// 2. attributes AttributeList (0x30 SEQUENCE OF Attribute 0x30)
	aTag, aVal, _, st := readBER(rest)
	if st != berOK || aTag != 0x30 {
		return false
	}
	var attrs []string
	seen := map[string]bool{}
	addAttr := func(s string) {
		if s == "" || seen[s] || len(attrs) >= maxLDAPAttrCount {
			return
		}
		seen[s] = true
		attrs = append(attrs, s)
	}
	for len(aVal) >= 2 && len(attrs) < maxLDAPAttrCount {
		itemTag, itemVal, next, ist := readBER(aVal)
		if ist != berOK {
			break
		}
		aVal = next
		if itemTag != 0x30 {
			continue
		}
		tTag, tVal, vRest, tst := readBER(itemVal)
		if tst != berOK || tTag != 0x04 {
			continue
		}
		name := sanitizeLDAPString(tVal, 128)
		if name == "" {
			continue
		}
		if strings.EqualFold(name, "objectClass") {
			// Record objectClass values (e.g. computer, user, organizationalUnit) for DFIR context.
			var classes []string
			if sTag, sVal, _, sst := readBER(vRest); sst == berOK && sTag == 0x31 {
				for len(sVal) >= 2 && len(classes) < 8 {
					vt, vv, vNext, vst := readBER(sVal)
					if vst != berOK {
						break
					}
					if vt == 0x04 {
						if cls := sanitizeLDAPString(vv, 64); cls != "" {
							classes = append(classes, cls)
						}
					}
					sVal = vNext
				}
			}
			if len(classes) > 0 {
				addAttr("objectClass=" + strings.Join(classes, "/"))
			} else {
				addAttr(name)
			}
			continue
		}
		// Only record attribute name for all other attributes (never values).
		addAttr(name)
	}

	rec.Op = "add"
	rec.DN = dn
	rec.Attributes = attrs
	return true
}

// decodeLDAPFilter recursively renders an RFC 4511 BER Filter into RFC 4515
// human-readable filter syntax, bounded in depth and output length.
func decodeLDAPFilter(tag byte, val []byte, depth int) string {
	if depth >= maxLDAPFilterDepth {
		return "(...)"
	}
	switch tag {
	case 0xA0, 0xA1: // AND / OR
		op := "&"
		if tag == 0xA1 {
			op = "|"
		}
		var b strings.Builder
		b.WriteByte('(')
		b.WriteString(op)
		cur := val
		for len(cur) >= 2 && b.Len() < maxLDAPFilterBytes {
			ct, cv, next, st := readBER(cur)
			if st != berOK {
				break
			}
			b.WriteString(decodeLDAPFilter(ct, cv, depth+1))
			cur = next
		}
		b.WriteByte(')')
		return b.String()

	case 0xA2: // NOT
		ct, cv, _, st := readBER(val)
		if st != berOK {
			return "(!)"
		}
		return "(!" + decodeLDAPFilter(ct, cv, depth+1) + ")"

	case 0xA3, 0xA5, 0xA6, 0xA8: // equality, >=, <=, ~=
		op := "="
		switch tag {
		case 0xA5:
			op = ">="
		case 0xA6:
			op = "<="
		case 0xA8:
			op = "~="
		}
		aTag, aVal, rest, st := readBER(val)
		if st != berOK || aTag != 0x04 {
			return ""
		}
		vTag, vVal, _, st := readBER(rest)
		if st != berOK || vTag != 0x04 {
			return ""
		}
		return "(" + sanitizeLDAPString(aVal, 128) + op + formatLDAPAssertionValue(vVal, 192) + ")"

	case 0xA4: // SubstringFilter
		aTag, aVal, rest, st := readBER(val)
		if st != berOK || aTag != 0x04 {
			return ""
		}
		sTag, sVal, _, st := readBER(rest)
		if st != berOK || sTag != 0x30 {
			return ""
		}
		var initPart, finalPart string
		var anyParts []string
		for len(sVal) >= 2 {
			pt, pv, next, pst := readBER(sVal)
			if pst != berOK {
				break
			}
			sVal = next
			switch pt {
			case 0x80:
				initPart = formatLDAPAssertionValue(pv, 128)
			case 0x81:
				anyParts = append(anyParts, formatLDAPAssertionValue(pv, 128))
			case 0x82:
				finalPart = formatLDAPAssertionValue(pv, 128)
			}
		}
		var expr strings.Builder
		expr.WriteString(initPart)
		expr.WriteByte('*')
		for _, ap := range anyParts {
			expr.WriteString(ap)
			expr.WriteByte('*')
		}
		expr.WriteString(finalPart)
		return "(" + sanitizeLDAPString(aVal, 128) + "=" + expr.String() + ")"

	case 0x87: // present [7] AttributeDescription (primitive)
		return "(" + sanitizeLDAPString(val, 128) + "=*)"

	case 0xA9: // extensibleMatch [9] MatchingRuleAssertion
		var matchingRule, attrType, matchVal string
		var dnAttrs bool
		cur := val
		for len(cur) >= 2 {
			ct, cv, next, st := readBER(cur)
			if st != berOK {
				break
			}
			cur = next
			switch ct {
			case 0x81:
				matchingRule = sanitizeLDAPString(cv, 128)
			case 0x82:
				attrType = sanitizeLDAPString(cv, 128)
			case 0x83:
				matchVal = formatLDAPAssertionValue(cv, 192)
			case 0x84:
				if len(cv) > 0 && cv[0] != 0 {
					dnAttrs = true
				}
			}
		}
		var b strings.Builder
		b.WriteByte('(')
		b.WriteString(attrType)
		if dnAttrs {
			b.WriteString(":dn")
		}
		if matchingRule != "" {
			b.WriteByte(':')
			b.WriteString(matchingRule)
		}
		b.WriteString(":=")
		b.WriteString(matchVal)
		b.WriteByte(')')
		return b.String()
	}
	return ""
}

func formatLDAPAssertionValue(b []byte, maxLen int) string {
	if len(b) == 0 {
		return ""
	}
	var out strings.Builder
	for i := 0; i < len(b) && out.Len() < maxLen; i++ {
		c := b[i]
		if c >= 0x20 && c <= 0x7e && c != '(' && c != ')' && c != '*' && c != '\\' {
			out.WriteByte(c)
		} else {
			out.WriteByte('\\')
			if c < 0x10 {
				out.WriteByte('0')
			}
			out.WriteString(strconv.FormatUint(uint64(c), 16))
		}
	}
	return out.String()
}

func sanitizeLDAPString(b []byte, maxLen int) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > maxLen {
		b = b[:maxLen]
	}
	var out strings.Builder
	out.Grow(len(b))
	for len(b) > 0 {
		r, sz := utf8.DecodeRune(b)
		if r == utf8.RuneError && sz == 1 {
			b = b[1:]
			continue
		}
		if r >= 0x20 && r != 0x7f {
			out.WriteRune(r)
		}
		b = b[sz:]
	}
	return strings.TrimSpace(out.String())
}
