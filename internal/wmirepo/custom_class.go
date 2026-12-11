package wmirepo

import (
	"encoding/base64"
	"encoding/binary"
	"sort"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// CustomClassPayload records a non-standard WMI class definition whose static
// default string property carries a suspicious or encoded execution payload
// (fileless WMI class storage persistence, MITRE T1546.003 / T1027).
type CustomClassPayload struct {
	NamespaceID    string
	Class          string
	Property       string
	NativeKey      string
	RawValue       string
	DecodedPayload string
	Encoding       string
	Record         Record
}

var standardWMIClassPrefixes = []string{
	"__",
	"cim_",
	"win32_",
	"win32reg_",
	"msft_",
	"meta_",
	"wmi_",
	"ms_",
	"iis_",
	"ps_",
	"dns_",
	"dhcp_",
	"ad_",
	"mdm_",
	"omi_",
	"rsop_",
	"ccm_",
	"sms_",
	"wsp_",
	"dfsr",
	"ntfrs",
	"perfrawdata",
	"perfformatteddata",
	"stdregprov",
	"bcd",
	"nettcpip",
}

func isStandardWMIClass(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return true
	}
	for _, p := range standardWMIClassPrefixes {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

// ScanCustomClassPayloads inspects active CD_* class definitions across all
// namespaces for non-standard static WMI classes storing suspicious or
// Base64-encoded command/script payloads in default string properties.
// It is strictly bounded and never fails the snapshot on unsupported system
// classes.
func (s SemanticReader) ScanCustomClassPayloads() []CustomClassPayload {
	if s.ReadRecord == nil || len(s.Keys) == 0 || len(s.Keys) > 250000 {
		return nil
	}
	var cdKeys []struct {
		ns  string
		key string
	}
	for _, k := range s.Keys {
		parts := strings.Split(k.Key, "/")
		if len(parts) != 2 || !strings.HasPrefix(parts[0], "NS_") {
			continue
		}
		id := strings.Split(parts[1], ".")[0]
		if !hashID(id, "CD_") {
			continue
		}
		cdKeys = append(cdKeys, struct {
			ns  string
			key string
		}{ns: parts[0], key: k.Key})
	}
	sort.Slice(cdKeys, func(i, j int) bool { return cdKeys[i].key < cdKeys[j].key })

	const (
		maxRecordSize = 256 << 10
		maxScanBytes  = 64 << 20
		maxFindings   = 64
	)
	var (
		scanned int
		out     []CustomClassPayload
	)
	for _, item := range cdKeys {
		if len(out) >= maxFindings || scanned >= maxScanBytes {
			break
		}
		rec, err := s.ReadRecord(item.key)
		if err != nil || len(rec.Bytes) == 0 || len(rec.Bytes) > maxRecordSize {
			continue
		}
		scanned += len(rec.Bytes)
		cls, err := DecodeClass(rec, item.key)
		if err != nil || isStandardWMIClass(cls.Name) || len(cls.Properties) == 0 {
			continue
		}
		// Only inspect root/custom classes with dense packed defaults (no
		// superclass or simple defaults layout).
		if cls.Super != "" {
			continue
		}
		bitmapLen := (len(cls.Properties) + 3) / 4
		if len(cls.Defaults) < bitmapLen {
			continue
		}
		for _, prop := range cls.Properties {
			if prop.Type.Code != 8 || prop.Type.Array { // CIM_STRING scalar
				continue
			}
			// Check nullness bit (bit 0 of 2-bit pair for prop.Index).
			byteIdx := prop.Index / 4
			bitShift := uint((prop.Index % 4) * 2)
			if byteIdx >= bitmapLen {
				continue
			}
			flags := (cls.Defaults[byteIdx] >> bitShift) & 0x3
			if flags&0x1 != 0 { // null / unset
				continue
			}
			slotStart := bitmapLen + prop.Offset
			if slotStart < bitmapLen || slotStart+4 > len(cls.Defaults) {
				continue
			}
			val, err := DecodeValue(cls.Region, cls.Defaults[slotStart:slotStart+4], prop.Type)
			if err != nil {
				continue
			}
			rawStr, ok := val.Value.(string)
			if !ok {
				continue
			}
			rawStr = strings.TrimSpace(rawStr)
			if len(rawStr) < 12 || len(rawStr) > 16384 {
				continue
			}
			decoded, enc := inspectWMIPropertyPayload(rawStr)
			if enc == "" {
				continue
			}
			out = append(out, CustomClassPayload{
				NamespaceID:    item.ns,
				Class:          cls.Name,
				Property:       prop.Name,
				NativeKey:      item.key,
				RawValue:       rawStr,
				DecodedPayload: decoded,
				Encoding:       enc,
				Record:         rec,
			})
			if len(out) >= maxFindings {
				break
			}
		}
	}
	return out
}

func inspectWMIPropertyPayload(s string) (decoded string, encoding string) {
	// 1. Check Base64-encoded UTF-16LE or ASCII command/URL payload.
	if len(s) >= 20 && len(s)%4 == 0 && isBase64Token(s) {
		if raw, err := base64.StdEncoding.DecodeString(s); err == nil && len(raw) >= 8 {
			if u16, ok := decodeUTF16LEPrintable(raw); ok && hasSuspiciousPayloadMarker(u16) {
				return u16, "base64_utf16le"
			}
			if utf8.Valid(raw) && isMostlyPrintable(string(raw)) && hasSuspiciousPayloadMarker(string(raw)) {
				return strings.TrimSpace(string(raw)), "base64_ascii"
			}
		}
	}
	// 2. Check cleartext execution/staging command payload.
	if hasSuspiciousPayloadMarker(s) {
		return s, "cleartext"
	}
	return "", ""
}

func isBase64Token(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
			continue
		}
		return false
	}
	return true
}

func decodeUTF16LEPrintable(b []byte) (string, bool) {
	if len(b) < 8 || len(b)%2 != 0 {
		return "", false
	}
	zeros := 0
	for i := 1; i < len(b); i += 2 {
		if b[i] == 0 {
			zeros++
		}
	}
	if zeros < len(b)/4 {
		return "", false
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	s := strings.TrimRight(string(utf16.Decode(units)), "\x00")
	s = strings.TrimSpace(s)
	if len(s) < 6 || !isMostlyPrintable(s) {
		return "", false
	}
	return s, true
}

func isMostlyPrintable(s string) bool {
	if len(s) == 0 {
		return false
	}
	printable := 0
	total := 0
	for _, r := range s {
		total++
		if (r >= 0x20 && r <= 0x7e) || r == '\t' || r == '\r' || r == '\n' {
			printable++
		}
	}
	return total > 0 && printable*100/total >= 90
}

func hasSuspiciousPayloadMarker(s string) bool {
	low := strings.ToLower(s)
	// Ignore standard schema/XML/copyright URIs.
	for _, benign := range []string{"schemas.microsoft.com", "www.w3.org", "dmtf.org", "schemas.xmlsoap.org", "microsoft corporation"} {
		if strings.Contains(low, benign) {
			return false
		}
	}
	markers := []string{
		"cmd /c", "cmd.exe /c", "mshta ", "mshta.exe",
		"powershell", "pwsh ", " -enc ", " -encodedcommand",
		"rundll32", "regsvr32", "wscript", "cscript",
		"certutil ", "bitsadmin", "invoke-expression", "iex(", "iex ",
		"downloadstring", "frombase64string", "virtualalloc",
		"http://", "https://",
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}
