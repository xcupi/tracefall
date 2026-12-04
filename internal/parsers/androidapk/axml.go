package androidapk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Android Binary XML (AXML / ResChunk) chunk types.
const (
	resNullType           = 0x0000
	resStringPoolType     = 0x0001
	resXMLType            = 0x0003
	resXMLStartNamespace  = 0x0100
	resXMLEndNamespace    = 0x0101
	resXMLStartElement    = 0x0102
	resXMLEndElement      = 0x0103
	resXMLCDATA           = 0x0104
	resXMLResourceMapType = 0x0180

	stringPoolUTF8Flag = 0x00000100

	resValueTypeReference = 0x01
	resValueTypeString    = 0x03
	resValueTypeIntDec    = 0x10
	resValueTypeIntHex    = 0x11
	resValueTypeIntBool   = 0x12

	maxAXMLBytes     = 8 << 20 // 8 MiB safety cap for AndroidManifest.xml
	maxAXMLStrings   = 100_000
	maxAXMLChunks    = 100_000
	maxAXMLAttrs     = 512
)

// Standard Android framework attribute resource IDs used as fallback when an
// obfuscated/stripped AXML omits attribute names from the string pool.
var androidAttrResourceNames = map[uint32]string{
	0x01010001: "label",
	0x01010003: "name",
	0x01010006: "permission",
	0x01010010: "exported",
	0x0101021b: "versionCode",
	0x0101021c: "versionName",
}

// ErrInvalidAXML indicates AndroidManifest.xml is not valid Android Binary XML.
var ErrInvalidAXML = errors.New("androidapk: invalid Android binary XML")

type manifestInfo struct {
	PackageName            string
	VersionName            string
	VersionCode            string
	Permissions            []string
	Services               []string
	Activities             []string
	Receivers              []string
	ServicePermissions     []string
	AccessibilityIntent    bool
	BootCompletedReceiver  bool
	SMSReceivedReceiver    bool
	DeviceAdminReceiver    bool
}

// parseAXML decodes Android Binary XML (AXML) manifest chunks into manifestInfo.
func parseAXML(data []byte) (*manifestInfo, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("%w: truncated header (%d bytes)", ErrInvalidAXML, len(data))
	}
	if len(data) > maxAXMLBytes {
		data = data[:maxAXMLBytes]
	}

	rootType := binary.LittleEndian.Uint16(data[0:2])
	rootHdrSize := binary.LittleEndian.Uint16(data[2:4])
	rootSize := binary.LittleEndian.Uint32(data[4:8])
	if rootType != resXMLType || rootHdrSize < 8 || int(rootHdrSize) > len(data) {
		return nil, fmt.Errorf("%w: unexpected root chunk type 0x%04x", ErrInvalidAXML, rootType)
	}
	limit := len(data)
	if int(rootSize) > int(rootHdrSize) && int(rootSize) < limit {
		limit = int(rootSize)
	}

	var stringsPool []string
	var resMap []uint32
	info := &manifestInfo{}

	seenPerm := map[string]bool{}
	seenSvc := map[string]bool{}
	seenAct := map[string]bool{}
	seenRcv := map[string]bool{}
	seenSvcPerm := map[string]bool{}

	var tagStack []string

	off := int(rootHdrSize)
	chunks := 0
	for off+8 <= limit && chunks < maxAXMLChunks {
		chunks++
		cType := binary.LittleEndian.Uint16(data[off : off+2])
		cHdrSize := int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
		cSize := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		if cSize < 8 || cHdrSize < 8 || cHdrSize > cSize || off+cSize > limit {
			break
		}
		chunk := data[off : off+cSize]

		switch cType {
		case resStringPoolType:
			pool, err := decodeStringPool(chunk, cHdrSize)
			if err == nil {
				stringsPool = pool
			}
		case resXMLResourceMapType:
			resMap = decodeResourceMap(chunk, cHdrSize)
		case resXMLStartElement:
			tag, attrs, ok := decodeStartElement(chunk, cHdrSize, stringsPool, resMap)
			if ok {
				tagLower := strings.ToLower(tag)
				tagStack = append(tagStack, tagLower)
				processStartElement(info, tagStack, tagLower, attrs, seenPerm, seenSvc, seenAct, seenRcv, seenSvcPerm)
			}
		case resXMLEndElement:
			if len(tagStack) > 0 {
				tagStack = tagStack[:len(tagStack)-1]
			}
		case resXMLStartNamespace, resXMLEndNamespace, resXMLCDATA, resNullType:
			// Recognized AXML structural chunks; no fields needed.
		}

		off += cSize
	}

	if info.PackageName == "" && len(stringsPool) == 0 {
		return nil, fmt.Errorf("%w: no string pool or manifest element found", ErrInvalidAXML)
	}
	return info, nil
}

func decodeStringPool(chunk []byte, hdrSize int) ([]string, error) {
	if len(chunk) < 28 || hdrSize < 28 || hdrSize > len(chunk) {
		return nil, fmt.Errorf("%w: truncated string pool header", ErrInvalidAXML)
	}
	strCount := int(binary.LittleEndian.Uint32(chunk[8:12]))
	flags := binary.LittleEndian.Uint32(chunk[16:20])
	stringsStart := int(binary.LittleEndian.Uint32(chunk[20:24]))
	isUTF8 := (flags & stringPoolUTF8Flag) != 0

	if strCount < 0 || strCount > maxAXMLStrings {
		return nil, fmt.Errorf("%w: implausible string count %d", ErrInvalidAXML, strCount)
	}
	offsetsEnd := hdrSize + strCount*4
	if offsetsEnd > len(chunk) || stringsStart > len(chunk) {
		return nil, fmt.Errorf("%w: string pool offsets out of bounds", ErrInvalidAXML)
	}

	out := make([]string, strCount)
	for i := 0; i < strCount; i++ {
		relOff := int(binary.LittleEndian.Uint32(chunk[hdrSize+i*4 : hdrSize+i*4+4]))
		pos := stringsStart + relOff
		if pos < 0 || pos >= len(chunk) {
			continue
		}
		if isUTF8 {
			out[i] = decodeAXMLUTF8(chunk[pos:])
		} else {
			out[i] = decodeAXMLUTF16(chunk[pos:])
		}
	}
	return out, nil
}

func decodeAXMLUTF8(b []byte) string {
	pos := 0
	// First length: UTF-16 code unit count (1 or 2 bytes).
	if pos >= len(b) {
		return ""
	}
	if b[pos]&0x80 != 0 {
		pos += 2
	} else {
		pos++
	}
	// Second length: UTF-8 byte length (1 or 2 bytes).
	if pos >= len(b) {
		return ""
	}
	byteLen := int(b[pos])
	if byteLen&0x80 != 0 {
		if pos+1 >= len(b) {
			return ""
		}
		byteLen = ((byteLen & 0x7F) << 8) | int(b[pos+1])
		pos += 2
	} else {
		pos++
	}
	if pos+byteLen > len(b) {
		byteLen = len(b) - pos
	}
	if byteLen <= 0 {
		return ""
	}
	return strings.ToValidUTF8(string(b[pos:pos+byteLen]), "")
}

func decodeAXMLUTF16(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	pos := 0
	charLen := int(binary.LittleEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if charLen&0x8000 != 0 {
		if pos+2 > len(b) {
			return ""
		}
		lo := int(binary.LittleEndian.Uint16(b[pos : pos+2]))
		charLen = ((charLen & 0x7FFF) << 16) | lo
		pos += 2
	}
	if charLen <= 0 {
		return ""
	}
	maxUnits := (len(b) - pos) / 2
	if charLen > maxUnits {
		charLen = maxUnits
	}
	units := make([]uint16, charLen)
	for i := 0; i < charLen; i++ {
		units[i] = binary.LittleEndian.Uint16(b[pos+i*2 : pos+i*2+2])
	}
	return string(utf16.Decode(units))
}

func decodeResourceMap(chunk []byte, hdrSize int) []uint32 {
	if hdrSize >= len(chunk) {
		return nil
	}
	n := (len(chunk) - hdrSize) / 4
	if n > maxAXMLStrings {
		n = maxAXMLStrings
	}
	out := make([]uint32, n)
	for i := 0; i < n; i++ {
		out[i] = binary.LittleEndian.Uint32(chunk[hdrSize+i*4 : hdrSize+i*4+4])
	}
	return out
}

func decodeStartElement(chunk []byte, hdrSize int, pool []string, resMap []uint32) (string, map[string]string, bool) {
	if hdrSize+20 > len(chunk) {
		return "", nil, false
	}
	ext := chunk[hdrSize:]
	nameIdx := int(int32(binary.LittleEndian.Uint32(ext[4:8])))
	attrStart := int(binary.LittleEndian.Uint16(ext[8:10]))
	attrSize := int(binary.LittleEndian.Uint16(ext[10:12]))
	attrCount := int(binary.LittleEndian.Uint16(ext[12:14]))

	tagName := poolString(pool, nameIdx)
	if tagName == "" {
		return "", nil, false
	}

	if attrSize < 20 {
		attrSize = 20
	}
	if attrCount > maxAXMLAttrs {
		attrCount = maxAXMLAttrs
	}

	attrs := make(map[string]string, attrCount)
	for i := 0; i < attrCount; i++ {
		aOff := attrStart + i*attrSize
		if aOff < 0 || aOff+20 > len(ext) {
			break
		}
		aNameIdx := int(int32(binary.LittleEndian.Uint32(ext[aOff+4 : aOff+8])))
		rawValIdx := int(int32(binary.LittleEndian.Uint32(ext[aOff+8 : aOff+12])))
		valType := ext[aOff+15]
		valData := binary.LittleEndian.Uint32(ext[aOff+16 : aOff+20])

		attrName := poolString(pool, aNameIdx)
		if attrName == "" && aNameIdx >= 0 && aNameIdx < len(resMap) {
			attrName = androidAttrResourceNames[resMap[aNameIdx]]
		}
		if attrName == "" {
			continue
		}

		var val string
		if rawValIdx >= 0 && rawValIdx < len(pool) {
			val = pool[rawValIdx]
		} else {
			switch valType {
			case resValueTypeString:
				val = poolString(pool, int(valData))
			case resValueTypeIntDec:
				val = fmt.Sprintf("%d", int32(valData))
			case resValueTypeIntBool:
				if valData != 0 {
					val = "true"
				} else {
					val = "false"
				}
			case resValueTypeIntHex, resValueTypeReference:
				val = fmt.Sprintf("0x%08x", valData)
			}
		}
		attrs[strings.ToLower(attrName)] = val
	}
	return tagName, attrs, true
}

func poolString(pool []string, idx int) string {
	if idx < 0 || idx >= len(pool) {
		return ""
	}
	return pool[idx]
}

func processStartElement(
	info *manifestInfo,
	tagStack []string,
	tag string,
	attrs map[string]string,
	seenPerm, seenSvc, seenAct, seenRcv, seenSvcPerm map[string]bool,
) {
	switch tag {
	case "manifest":
		if v := strings.TrimSpace(attrs["package"]); v != "" {
			info.PackageName = v
		}
		if v := strings.TrimSpace(attrs["versionname"]); v != "" {
			info.VersionName = v
		}
		if v := strings.TrimSpace(attrs["versioncode"]); v != "" {
			info.VersionCode = v
		}
	case "uses-permission", "uses-permission-sdk-23":
		if p := strings.TrimSpace(attrs["name"]); p != "" && !seenPerm[p] {
			seenPerm[p] = true
			info.Permissions = append(info.Permissions, p)
		}
	case "service":
		if n := resolveComponentName(info.PackageName, attrs["name"]); n != "" && !seenSvc[n] {
			seenSvc[n] = true
			info.Services = append(info.Services, n)
		}
		if p := strings.TrimSpace(attrs["permission"]); p != "" && !seenSvcPerm[p] {
			seenSvcPerm[p] = true
			info.ServicePermissions = append(info.ServicePermissions, p)
		}
	case "activity", "activity-alias":
		if n := resolveComponentName(info.PackageName, attrs["name"]); n != "" && !seenAct[n] {
			seenAct[n] = true
			info.Activities = append(info.Activities, n)
		}
	case "receiver":
		if n := resolveComponentName(info.PackageName, attrs["name"]); n != "" && !seenRcv[n] {
			seenRcv[n] = true
			info.Receivers = append(info.Receivers, n)
		}
	case "action":
		actionName := strings.TrimSpace(attrs["name"])
		if actionName == "" {
			return
		}
		lowerAction := strings.ToLower(actionName)
		if strings.Contains(lowerAction, "accessibilityservice") && stackContains(tagStack, "service") {
			info.AccessibilityIntent = true
		}
		if stackContains(tagStack, "receiver") {
			switch {
			case strings.HasSuffix(lowerAction, ".boot_completed") || strings.HasSuffix(lowerAction, ".locked_boot_completed"):
				info.BootCompletedReceiver = true
			case strings.HasSuffix(lowerAction, ".sms_received") || strings.HasSuffix(lowerAction, ".sms_deliver"):
				info.SMSReceivedReceiver = true
			case strings.HasSuffix(lowerAction, ".device_admin_enabled"):
				info.DeviceAdminReceiver = true
			}
		}
	}
}

func resolveComponentName(pkg, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, ".") && pkg != "" {
		return pkg + raw
	}
	return raw
}

func stackContains(stack []string, target string) bool {
	for _, s := range stack {
		if s == target {
			return true
		}
	}
	return false
}
