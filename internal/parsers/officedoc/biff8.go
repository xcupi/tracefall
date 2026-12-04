package officedoc

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// BIFF5/BIFF8 (MS-XLS) record identifiers relevant to Excel 4.0 XLM macro triage.
const (
	biffRecBOF        uint16 = 0x0809
	biffRecBOF4       uint16 = 0x0409
	biffRecBOF3       uint16 = 0x0209
	biffRecBOF2       uint16 = 0x0009
	biffRecEOF        uint16 = 0x000A
	biffRecFORMULA    uint16 = 0x0006
	biffRecNAME       uint16 = 0x0018
	biffRecCONTINUE   uint16 = 0x003C
	biffRecBOUNDSHEET uint16 = 0x0085
	biffRecSST        uint16 = 0x00FC
	biffRecLABEL      uint16 = 0x0204
	biffRecSTRING     uint16 = 0x0207

	biffVersionBIFF5 uint16 = 0x0500
	biffVersionBIFF8 uint16 = 0x0600

	biffSheetTypeWorksheet byte = 0x00
	biffSheetTypeXLMMacro  byte = 0x01
	biffSheetTypeChart     byte = 0x02
	biffSheetTypeVBModule  byte = 0x06

	biffVisVisible    byte = 0x00
	biffVisHidden     byte = 0x01
	biffVisVeryHidden byte = 0x02

	biffMaxRecords       = 500000
	biffMaxSSTStrings    = 100000
	biffMaxRecordStrings = 200000
)

type biffSheetInfo struct {
	name       string
	lbPlyPos   uint32
	hsState    byte
	visibility string
	sheetType  byte
}

type biffWorkbookResult struct {
	isBIFF           bool
	xlmSheets        []biffSheetInfo
	veryHiddenSheets []string
	autoExecNames    []string
	structuredStrs   []string
	otherRecordStrs  []string
}

func isBIFFBOFRecord(recType uint16) bool {
	return recType == biffRecBOF || recType == biffRecBOF4 || recType == biffRecBOF3 || recType == biffRecBOF2
}

func biffVisibilityString(hsState byte) string {
	switch hsState & 0x03 {
	case biffVisVisible:
		return "visible"
	case biffVisHidden:
		return "hidden"
	case biffVisVeryHidden:
		return "very_hidden"
	default:
		return "hidden"
	}
}

func biffVisibilityRank(vis string) int {
	switch vis {
	case "very_hidden":
		return 3
	case "hidden":
		return 2
	case "visible":
		return 1
	default:
		return 0
	}
}

// parseBIFFWorkbook walks a BIFF5/BIFF8 Workbook/Book stream with strict bounds
// and record-count caps. It extracts BOUNDSHEET metadata (Excel 4.0 XLM macro
// sheets and sheet concealment states), NAME/DEFINEDNAME auto-exec hooks
// (including built-in 1-byte Auto_Open/Auto_Close codes), and cell/formula
// strings for downstream XLM triage.
func parseBIFFWorkbook(data []byte) biffWorkbookResult {
	var res biffWorkbookResult
	if len(data) < 4 {
		return res
	}

	firstType := binary.LittleEndian.Uint16(data[0:2])
	firstLen := int(binary.LittleEndian.Uint16(data[2:4]))
	if !isBIFFBOFRecord(firstType) || firstLen > len(data)-4 {
		return res
	}

	res.isBIFF = true
	isBIFF5 := false
	if firstType == biffRecBOF && firstLen >= 2 {
		vers := binary.LittleEndian.Uint16(data[4:6])
		if vers == biffVersionBIFF5 {
			isBIFF5 = true
		}
	}

	seenAutoExec := make(map[string]bool)
	seenVeryHidden := make(map[string]bool)
	xlmSheetCount := 0
	var prevRecType uint16

	appendStructured := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || len(res.structuredStrs) >= biffMaxRecordStrings {
			return
		}
		res.structuredStrs = append(res.structuredStrs, s)
	}
	appendOther := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || len(res.otherRecordStrs) >= biffMaxRecordStrings {
			return
		}
		res.otherRecordStrs = append(res.otherRecordStrs, s)
	}

	records := 0
	for off := 0; off+4 <= len(data) && records < biffMaxRecords; records++ {
		recType := binary.LittleEndian.Uint16(data[off : off+2])
		recLen := int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
		dataStart := off + 4
		if recLen > len(data)-dataStart {
			// Truncated record at EOF; stop cleanly.
			break
		}
		payload := data[dataStart : dataStart+recLen]
		off = dataStart + recLen

		switch recType {
		case biffRecBOUNDSHEET:
			if sheet, ok := parseBIFFBoundSheet(payload, isBIFF5); ok {
				if sheet.sheetType == biffSheetTypeXLMMacro {
					xlmSheetCount++
					if sheet.name == "" {
						sheet.name = fmt.Sprintf("xlm_sheet_%d", xlmSheetCount)
					}
					res.xlmSheets = append(res.xlmSheets, sheet)
				} else if sheet.hsState == biffVisVeryHidden {
					name := sheet.name
					if name == "" {
						name = fmt.Sprintf("very_hidden_sheet_%d", len(res.veryHiddenSheets)+1)
					}
					if !seenVeryHidden[name] {
						seenVeryHidden[name] = true
						res.veryHiddenSheets = append(res.veryHiddenSheets, name)
					}
				}
			}

		case biffRecNAME:
			if autoName, ok := parseBIFFDefinedNameAutoExec(payload, isBIFF5); ok {
				if !seenAutoExec[autoName] {
					seenAutoExec[autoName] = true
					res.autoExecNames = append(res.autoExecNames, autoName)
				}
			}

		case biffRecSTRING:
			if s, ok := parseBIFFStringRecord(payload, isBIFF5); ok && s != "" {
				appendStructured(s)
			} else if len(payload) >= 5 {
				for _, s := range extractBIFFPayloadStrings(payload, 5) {
					appendStructured(s)
				}
			}

		case biffRecLABEL:
			if s, ok := parseBIFFLabelRecord(payload, isBIFF5); ok && s != "" {
				appendStructured(s)
			}

		case biffRecSST:
			for _, s := range parseBIFFSSTRecord(payload) {
				appendStructured(s)
			}

		case biffRecFORMULA:
			for _, s := range parseBIFFFormulaStrings(payload, isBIFF5) {
				appendStructured(s)
			}

		case biffRecCONTINUE:
			if prevRecType == biffRecSST || prevRecType == biffRecSTRING || prevRecType == biffRecLABEL || prevRecType == biffRecFORMULA {
				for _, s := range extractBIFFPayloadStrings(payload, 5) {
					appendStructured(s)
				}
			} else if len(payload) >= 8 {
				for _, s := range extractBIFFPayloadStrings(payload, 8) {
					appendOther(s)
				}
			}

		default:
			if len(payload) >= 8 {
				for _, s := range extractBIFFPayloadStrings(payload, 8) {
					appendOther(s)
				}
			}
		}

		if recType != biffRecCONTINUE {
			prevRecType = recType
		}
	}

	return res
}

// parseBIFFBoundSheet parses a BIFF8/BIFF5 BOUNDSHEET (0x0085) record payload.
func parseBIFFBoundSheet(payload []byte, isBIFF5 bool) (biffSheetInfo, bool) {
	if isBIFF5 {
		if len(payload) < 7 {
			return biffSheetInfo{}, false
		}
	} else if len(payload) < 8 {
		return biffSheetInfo{}, false
	}

	lbPlyPos := binary.LittleEndian.Uint32(payload[0:4])
	hsState := payload[4] & 0x03
	dt := payload[5]
	cch := int(payload[6])

	var name string
	if isBIFF5 && len(payload) == 7+cch {
		name = decodeWindows1252(payload[7 : 7+cch])
	} else if len(payload) >= 8 {
		name = decodeBIFFShortXLUnicodeString(payload[6:])
	}

	name = sanitizePreview(name, 256)

	return biffSheetInfo{
		name:       name,
		lbPlyPos:   lbPlyPos,
		hsState:    hsState,
		visibility: biffVisibilityString(hsState),
		sheetType:  dt,
	}, true
}

// decodeBIFFShortXLUnicodeString decodes a BIFF8 ShortXLUnicodeString
// ([cch:uint8][grbit:uint8][optional rich/ext][chars...]).
func decodeBIFFShortXLUnicodeString(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	cch := int(b[0])
	if cch == 0 {
		return ""
	}
	grbit := b[1]
	isUTF16 := (grbit & 0x01) != 0
	hasExt := (grbit & 0x04) != 0
	hasRich := (grbit & 0x08) != 0

	charBytes := cch
	if isUTF16 {
		charBytes = 2 * cch
	}

	pos := 2
	if hasRich || hasExt {
		altPos := pos
		if hasRich && altPos+2 <= len(b) {
			altPos += 2
		}
		if hasExt && altPos+4 <= len(b) {
			altPos += 4
		}
		if altPos+charBytes <= len(b) {
			pos = altPos
		}
	}

	if pos >= len(b) {
		return ""
	}
	avail := len(b) - pos
	if charBytes < avail {
		avail = charBytes
	}
	if isUTF16 {
		avail = (avail / 2) * 2
		if avail <= 0 {
			return ""
		}
		return decodeUTF16LE(b[pos : pos+avail])
	}
	return decodeWindows1252(b[pos : pos+avail])
}

// parseBIFFDefinedNameAutoExec parses a BIFF8/BIFF5 NAME/DEFINEDNAME (0x0018)
// record and returns canonical auto-exec names (Auto_Open, Auto_Close,
// Auto_Activate, Auto_Deactivate) when present.
func parseBIFFDefinedNameAutoExec(payload []byte, isBIFF5 bool) (string, bool) {
	if isBIFF5 {
		if len(payload) < 14 {
			return "", false
		}
	} else if len(payload) < 15 {
		return "", false
	}

	grbit := binary.LittleEndian.Uint16(payload[0:2])
	fBuiltin := (grbit & 0x0020) != 0
	cch := int(payload[3])
	if cch == 0 {
		return "", false
	}

	if isBIFF5 {
		if fBuiltin && cch == 1 {
			if len(payload) < 15 {
				return "", false
			}
			return biffBuiltinAutoExecName(uint16(payload[14]))
		}
		avail := len(payload) - 14
		if cch < avail {
			avail = cch
		}
		if avail <= 0 {
			return "", false
		}
		return matchBIFFAutoExecName(decodeWindows1252(payload[14 : 14+avail]))
	}

	grbitStr := payload[14]
	isUTF16 := (grbitStr & 0x01) != 0

	if fBuiltin && cch == 1 {
		var code uint16
		if isUTF16 {
			if len(payload) < 17 {
				return "", false
			}
			code = binary.LittleEndian.Uint16(payload[15:17])
		} else {
			if len(payload) < 16 {
				return "", false
			}
			code = uint16(payload[15])
		}
		return biffBuiltinAutoExecName(code)
	}

	avail := len(payload) - 15
	if avail <= 0 {
		return "", false
	}
	var decoded string
	if isUTF16 {
		need := 2 * cch
		if need > avail {
			need = (avail / 2) * 2
		}
		if need <= 0 {
			return "", false
		}
		decoded = decodeUTF16LE(payload[15 : 15+need])
	} else {
		need := cch
		if need > avail {
			need = avail
		}
		decoded = decodeWindows1252(payload[15 : 15+need])
	}
	return matchBIFFAutoExecName(decoded)
}

func biffBuiltinAutoExecName(code uint16) (string, bool) {
	switch code {
	case 0x01:
		return "Auto_Open", true
	case 0x02:
		return "Auto_Close", true
	case 0x03:
		return "Auto_Activate", true
	case 0x04:
		return "Auto_Deactivate", true
	default:
		return "", false
	}
}

func matchBIFFAutoExecName(name string) (string, bool) {
	norm := strings.ToLower(strings.TrimSpace(name))
	norm = strings.TrimPrefix(norm, "_xlnm.")
	switch norm {
	case "auto_open":
		return "Auto_Open", true
	case "auto_close":
		return "Auto_Close", true
	case "auto_activate":
		return "Auto_Activate", true
	case "auto_deactivate":
		return "Auto_Deactivate", true
	default:
		return "", false
	}
}

// decodeBIFFXLUnicodeString decodes a BIFF8 XLUnicodeString / XLUnicodeRichExtendedString
// starting with uint16 cch + uint8 grbit. Returns the decoded string, bytes consumed,
// and whether the full record entry fit cleanly within b.
func decodeBIFFXLUnicodeString(b []byte) (string, int, bool) {
	if len(b) < 3 {
		return "", 0, false
	}
	cch := int(binary.LittleEndian.Uint16(b[0:2]))
	grbit := b[2]
	isUTF16 := (grbit & 0x01) != 0
	hasExt := (grbit & 0x04) != 0
	hasRich := (grbit & 0x08) != 0

	pos := 3
	var cRun uint16
	if hasRich {
		if pos+2 > len(b) {
			return "", 0, false
		}
		cRun = binary.LittleEndian.Uint16(b[pos : pos+2])
		pos += 2
	}
	var cbExt uint32
	if hasExt {
		if pos+4 > len(b) {
			return "", 0, false
		}
		cbExt = binary.LittleEndian.Uint32(b[pos : pos+4])
		pos += 4
	}

	charBytes := cch
	if isUTF16 {
		charBytes = 2 * cch
	}
	rem := len(b) - pos
	if charBytes > rem {
		// Truncated or split across CONTINUE; recover complete prefix characters.
		var partial string
		if isUTF16 {
			avail := (rem / 2) * 2
			if avail > 0 {
				partial = decodeUTF16LE(b[pos : pos+avail])
			}
		} else if rem > 0 {
			partial = decodeWindows1252(b[pos : pos+rem])
		}
		return partial, len(b), false
	}

	var str string
	if cch > 0 {
		if isUTF16 {
			str = decodeUTF16LE(b[pos : pos+charBytes])
		} else {
			str = decodeWindows1252(b[pos : pos+charBytes])
		}
	}
	pos += charBytes

	tail := uint64(cRun)*4 + uint64(cbExt)
	if tail > uint64(len(b)-pos) {
		return str, len(b), false
	}
	pos += int(tail)
	return str, pos, true
}

func parseBIFFStringRecord(payload []byte, isBIFF5 bool) (string, bool) {
	if isBIFF5 {
		if len(payload) < 2 {
			return "", false
		}
		cch := int(binary.LittleEndian.Uint16(payload[0:2]))
		avail := len(payload) - 2
		if cch < avail {
			avail = cch
		}
		if avail <= 0 {
			return "", false
		}
		return decodeWindows1252(payload[2 : 2+avail]), true
	}
	str, _, ok := decodeBIFFXLUnicodeString(payload)
	if str != "" {
		return str, true
	}
	return "", ok
}

func parseBIFFLabelRecord(payload []byte, isBIFF5 bool) (string, bool) {
	if len(payload) < 8 {
		return "", false
	}
	return parseBIFFStringRecord(payload[6:], isBIFF5)
}

func parseBIFFSSTRecord(payload []byte) []string {
	if len(payload) < 8 {
		return nil
	}
	cstUnique := binary.LittleEndian.Uint32(payload[4:8])
	limit := int(cstUnique)
	if limit <= 0 {
		return nil
	}
	if limit > biffMaxSSTStrings {
		limit = biffMaxSSTStrings
	}

	var out []string
	pos := 8
	for i := 0; i < limit && pos < len(payload); i++ {
		s, consumed, ok := decodeBIFFXLUnicodeString(payload[pos:])
		if s != "" {
			out = append(out, s)
		}
		if !ok || consumed <= 0 {
			break
		}
		pos += consumed
	}
	return out
}

// parseBIFFFormulaStrings extracts literal string operands (PtgStr 0x17) and
// any uncovered printable ASCII/UTF-16LE runs from a BIFF8/BIFF5 FORMULA
// (0x0006) record's RPN token stream (rgce).
func parseBIFFFormulaStrings(payload []byte, isBIFF5 bool) []string {
	if len(payload) < 22 {
		return nil
	}
	cce := int(binary.LittleEndian.Uint16(payload[20:22]))
	if cce <= 0 {
		return nil
	}
	rgceEnd := 22 + cce
	if rgceEnd > len(payload) {
		rgceEnd = len(payload)
	}
	rgce := payload[22:rgceEnd]

	var out []string
	covered := make([]bool, len(rgce))

	for i := 0; i < len(rgce); i++ {
		if rgce[i] != 0x17 { // PtgStr
			continue
		}
		if isBIFF5 {
			if i+2 > len(rgce) {
				continue
			}
			cch := int(rgce[i+1])
			if cch == 0 || i+2+cch > len(rgce) {
				continue
			}
			s := decodeWindows1252(rgce[i+2 : i+2+cch])
			if isCleanBIFFLiteral(s) {
				out = append(out, s)
				for k := i; k < i+2+cch; k++ {
					covered[k] = true
				}
				i += 1 + cch
			}
			continue
		}

		if i+3 > len(rgce) {
			continue
		}
		cch := int(rgce[i+1])
		grbit := rgce[i+2]
		if cch == 0 || (grbit != 0x00 && grbit != 0x01) {
			continue
		}
		charBytes := cch
		if grbit == 0x01 {
			charBytes = 2 * cch
		}
		if i+3+charBytes > len(rgce) {
			continue
		}
		var s string
		if grbit == 0x01 {
			s = decodeUTF16LE(rgce[i+3 : i+3+charBytes])
		} else {
			s = decodeWindows1252(rgce[i+3 : i+3+charBytes])
		}
		if isCleanBIFFLiteral(s) {
			out = append(out, s)
			for k := i; k < i+3+charBytes; k++ {
				covered[k] = true
			}
			i += 2 + charBytes
		}
	}

	// Scan any uncovered spans of rgce for printable ASCII/UTF-16LE strings
	// without bleeding into adjacent decoded PtgStr tokens.
	spanStart := -1
	flushSpan := func(end int) {
		if spanStart < 0 || end-spanStart < 5 {
			spanStart = -1
			return
		}
		out = append(out, extractBIFFPayloadStrings(rgce[spanStart:end], 5)...)
		spanStart = -1
	}
	for i := 0; i < len(rgce); i++ {
		if covered[i] {
			flushSpan(i)
		} else if spanStart < 0 {
			spanStart = i
		}
	}
	flushSpan(len(rgce))

	return out
}

func isCleanBIFFLiteral(s string) bool {
	if len(s) == 0 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == utf8.RuneError {
			return false
		}
		if r != '\t' && r != '\r' && r != '\n' && !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func extractBIFFPayloadStrings(data []byte, minLen int) []string {
	ascii := extractPrintableASCII(data, minLen)
	u16 := extractPrintableUTF16LE(data, minLen)
	if len(ascii) == 0 {
		return u16
	}
	if len(u16) == 0 {
		return ascii
	}
	out := make([]string, 0, len(ascii)+len(u16))
	out = append(out, ascii...)
	out = append(out, u16...)
	return out
}

// inspectBIFF8Workbook parses a legacy Excel Workbook/Book BIFF stream and
// merges XLM macro sheet metadata, built-in Auto_Open hooks, execution sinks,
// and extracted URLs into tf. Returns true if data was recognized as a valid
// BIFF stream.
func inspectBIFF8Workbook(streamName string, data []byte, tf *triageFindings) bool {
	res := parseBIFFWorkbook(data)
	if !res.isBIFF {
		return false
	}

	if len(res.veryHiddenSheets) > 0 {
		tf.veryHiddenSheets = append(tf.veryHiddenSheets, res.veryHiddenSheets...)
	}

	hasXLM := len(res.xlmSheets) > 0
	if hasXLM {
		tf.hasXLM4 = true
		tf.indicators["xlm_macro_sheet"] = true

		seenSheets := make(map[string]bool)
		for _, sh := range res.xlmSheets {
			if !seenSheets[sh.name] {
				seenSheets[sh.name] = true
				tf.xlmSheets = append(tf.xlmSheets, sh.name)
				tf.macroModules[sh.name] = true
			}
			if biffVisibilityRank(sh.visibility) > biffVisibilityRank(tf.xlmVisibility) {
				tf.xlmVisibility = sh.visibility
			}
			switch sh.hsState {
			case biffVisVeryHidden:
				tf.indicators["very_hidden_xlm_sheet"] = true
				tf.obfuscationIndicators["very_hidden_xlm_sheet"] = true
			case biffVisHidden:
				tf.indicators["hidden_xlm_sheet"] = true
				tf.obfuscationIndicators["hidden_xlm_sheet"] = true
			}
		}

		for _, autoName := range res.autoExecNames {
			tf.autoExecHooks[autoName] = true
			switch autoName {
			case "Auto_Open":
				tf.indicators["xlm_auto_open"] = true
			case "Auto_Close":
				tf.indicators["xlm_auto_close"] = true
			case "Auto_Activate":
				tf.indicators["xlm_auto_activate"] = true
			case "Auto_Deactivate":
				tf.indicators["xlm_auto_deactivate"] = true
			}
		}
	} else if tf.hasVBA {
		for _, autoName := range res.autoExecNames {
			tf.autoExecHooks[autoName] = true
		}
	}

	allStrings := make([]string, 0, len(res.structuredStrs)+len(res.otherRecordStrs))
	allStrings = append(allStrings, res.structuredStrs...)
	allStrings = append(allStrings, res.otherRecordStrs...)

	for _, s := range allStrings {
		if hasXLM || tf.hasVBA {
			beforeSinks := len(tf.executionSinks)
			beforeURLs := len(tf.urls)
			beforeAuto := len(tf.autoExecHooks)
			analyzeXLMText(s, tf)
			analyzeScriptText(s, tf)
			if len(tf.executionSinks) > beforeSinks || len(tf.urls) > beforeURLs || len(tf.autoExecHooks) > beforeAuto {
				tf.addSnippet("biff8:"+streamName, s)
			}
		}

		if reDDEField.MatchString(s) {
			tf.hasDDE = true
			tf.ddeCommands = append(tf.ddeCommands, clip(s, maxFieldLen))
			analyzeScriptText(s, tf)
			tf.addSnippet(streamName, s)
			continue
		}
		if reSuspiciousCmd.MatchString(s) {
			tf.hasOLEEmbeddedPayload = true
			analyzeScriptText(s, tf)
			tf.addSnippet(streamName, s)
			continue
		}
		if reAltTextRef.MatchString(s) {
			tf.obfuscationIndicators["alt_text_staging"] = true
			tf.hasSuspiciousAltText = true
			tf.addSnippet(streamName, s)
			continue
		}
		for _, u := range reURL.FindAllString(s, 8) {
			u = strings.TrimRight(u, ".,;:\"')")
			if !isBenignSchemaURL(u) {
				addURL(tf.urls, u)
			}
		}
	}

	if hasXLM && tf.snippetPreview == "" {
		tf.addSnippet("biff8:"+streamName, fmt.Sprintf("Excel 4.0 XLM macro sheets: %s (%s)", strings.Join(tf.xlmSheets, ","), tf.xlmVisibility))
	}

	return true
}
