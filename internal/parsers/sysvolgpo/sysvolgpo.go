// Package sysvolgpo parses Active Directory SYSVOL Group Policy Object (GPO)
// files:
//
//  1. Registry.pol ([MS-GPREG] binary "PReg" v1 policy registry files)
//  2. GptTmpl.inf (Security Template INI: [Privilege Rights], [Group Membership],
//     [Registry Values], [Service General Setting])
//  3. Group Policy Preferences (GPP) XML (ScheduledTasks.xml, Groups.xml,
//     Services.xml, DataSources.xml, Drives.xml, Printers.xml, Registry.xml),
//     including MS14-025 cpassword presence flagging without decrypting or
//     retaining credential material
//  4. scripts.ini / psscripts.ini (Startup/Shutdown/Logon/Logoff scripts)
//
// All files are static policy configuration snapshots without per-entry edit
// timestamps; file modification times are never fabricated as policy edit times.
package sysvolgpo

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "sysvolgpo@1"
	maxFileBytes = 16 << 20 // 16 MiB
	maxEntries   = 25_000
	maxFieldLen  = 1024
)

var (
	pregHeader = []byte{'P', 'R', 'e', 'g', 0x01, 0x00, 0x00, 0x00}
	gpoGUIDRe  = regexp.MustCompile(`(?i)\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}`)
)

type gpoKind int

const (
	kindUnknown gpoKind = iota
	kindRegistryPol
	kindGptTmplInf
	kindGPPXML
	kindScriptsIni
)

var gppXMLNames = map[string]bool{
	"scheduledtasks.xml": true,
	"groups.xml":         true,
	"services.xml":       true,
	"datasources.xml":    true,
	"drives.xml":         true,
	"printers.xml":       true,
	"registry.xml":       true,
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, and parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsSYSVOLGPO }

// Detect matches SYSVOL GPO artifact paths strictly to prevent colliding with
// unrelated INI, INF, or XML files.
func (Parser) Detect(relPath string) bool {
	return classifyPath(relPath) != kindUnknown
}

// DetectContent claims binary [MS-GPREG] Registry.pol files by their exact
// 8-byte "PReg\x01\x00\x00\x00" magic header even if renamed.
func (Parser) DetectContent(header []byte) bool {
	return len(header) >= 8 && bytes.Equal(header[:8], pregHeader)
}

// ConfirmContent verifies that a matched GPO file carries the expected format
// signature for Registry.pol, GptTmpl.inf, GPP XML, or scripts.ini.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) >= 8 && bytes.Equal(header[:8], pregHeader) {
		return true
	}
	text, ok := decodeText(header)
	if !ok {
		return false
	}
	lower := strings.ToLower(text)
	// GptTmpl.inf markers.
	if strings.Contains(lower, "[privilege rights]") ||
		strings.Contains(lower, "[group membership]") ||
		(strings.Contains(lower, "[unicode]") && (strings.Contains(lower, "[system access]") || strings.Contains(lower, "[registry values]") || strings.Contains(lower, "[version]"))) {
		return true
	}
	// scripts.ini / psscripts.ini markers.
	if (strings.Contains(lower, "[startup]") || strings.Contains(lower, "[shutdown]") || strings.Contains(lower, "[logon]") || strings.Contains(lower, "[logoff]")) &&
		strings.Contains(lower, "cmdline=") {
		return true
	}
	// GPP XML root tags.
	for _, root := range []string{"<scheduledtasks", "<groups", "<ntservices", "<datasources", "<drives", "<printers", "<registrysettings"} {
		if strings.Contains(lower, root) {
			return true
		}
	}
	return false
}

func classifyPath(relPath string) gpoKind {
	norm := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(relPath, `\`, "/"), "/"))
	base := filepath.Base(norm)
	switch {
	case base == "registry.pol":
		return kindRegistryPol
	case base == "gpttmpl.inf":
		return kindGptTmplInf
	case (base == "scripts.ini" || base == "psscripts.ini") &&
		(strings.Contains("/"+norm, "/scripts/") || strings.Contains("/"+norm, "/policies/") || strings.Contains("/"+norm, "/sysvol/")):
		return kindScriptsIni
	case gppXMLNames[base] &&
		(strings.Contains("/"+norm, "/preferences/") || strings.Contains("/"+norm, "/policies/") || strings.Contains("/"+norm, "/sysvol/")):
		return kindGPPXML
	default:
		return kindUnknown
	}
}

// Parse parses a SYSVOL GPO file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext dispatches based on magic header and path classification.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("sysvolgpo: file exceeds %d bytes", maxFileBytes)
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	sourcePath := ctx.EvidencePath
	if sourcePath == "" {
		sourcePath = filepath.ToSlash(absPath)
	}
	gpoGUID := extractGPOGUID(sourcePath)

	if len(data) >= 8 && bytes.Equal(data[:8], pregHeader) {
		return parseRegistryPol(data, sourcePath, gpoGUID)
	}

	kind := classifyPath(sourcePath)
	if kind == kindUnknown {
		kind = classifyPath(absPath)
	}
	switch kind {
	case kindGptTmplInf:
		return parseGptTmplInf(data, sourcePath, gpoGUID)
	case kindGPPXML:
		return parseGPPXML(data, sourcePath, gpoGUID)
	case kindScriptsIni:
		return parseScriptsIni(data, sourcePath, gpoGUID)
	default:
		return parsers.ParseResult{}, fmt.Errorf("sysvolgpo: unrecognized GPO file %q", sourcePath)
	}
}

// ---------------- 1. Registry.pol ([MS-GPREG]) ----------------

func parseRegistryPol(data []byte, sourcePath, gpoGUID string) (parsers.ParseResult, error) {
	if len(data) < 8 || !bytes.Equal(data[:8], pregHeader) {
		return parsers.ParseResult{}, errors.New("sysvolgpo: invalid PReg header")
	}

	var out parsers.ParseResult
	off := 8
	seq := 0
	for off+2 <= len(data) && len(out.Events) < maxEntries {
		// Entry starts with UTF-16LE '[' (0x5B, 0x00).
		if binary.LittleEndian.Uint16(data[off:off+2]) != '[' {
			off += 2
			continue
		}
		off += 2

		key, next, ok := readUTF16ZUntil(data, off)
		if !ok || !expectUTF16Char(data, next, ';') {
			break
		}
		off = next + 2

		valName, next, ok := readUTF16ZUntil(data, off)
		if !ok || !expectUTF16Char(data, next, ';') {
			break
		}
		off = next + 2

		if off+4+2+4+2 > len(data) {
			break
		}
		regType := binary.LittleEndian.Uint32(data[off : off+4])
		off += 4
		if !expectUTF16Char(data, off, ';') {
			break
		}
		off += 2

		valSize := binary.LittleEndian.Uint32(data[off : off+4])
		off += 4
		if !expectUTF16Char(data, off, ';') {
			break
		}
		off += 2

		if uint64(off)+uint64(valSize)+2 > uint64(len(data)) {
			break
		}
		valData := data[off : off+int(valSize)]
		off += int(valSize)
		if expectUTF16Char(data, off, ']') {
			off += 2
		}

		rendered := renderRegPolData(regType, valData)
		typeName := regTypeName(regType)
		fullReg := key
		if valName != "" {
			fullReg = key + `\` + valName
		}

		seq++
		ref := fmt.Sprintf("gpo:regpol:%s:%d", filepath.Base(sourcePath), seq)
		extra := map[string]string{
			"gpo_file_kind":    "registry_pol",
			"gpo_source_path":  sourcePath,
			"policy_key":       clip(key, maxFieldLen),
			"policy_value":     clip(valName, maxFieldLen),
			"policy_type":      typeName,
			"policy_data":      clip(rendered, maxFieldLen),
			"timestamp_known":  "false",
			"evidence_meaning": "Active Directory Group Policy Registry.pol ([MS-GPREG]) setting deployed via SYSVOL.",
		}
		if gpoGUID != "" {
			extra["gpo_guid"] = gpoGUID
		}

		ev := model.Event{
			EventType:       model.EventGPOPolicyEntry,
			RegistryPath:    clip(fullReg, maxFieldLen),
			FilePath:        clip(rendered, maxFieldLen),
			ArtifactType:    model.ArtifactWindowsSYSVOLGPO,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBlob, _ := json.Marshal(extra)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBlob)})
	}
	return out, nil
}

// ---------------- 2. GptTmpl.inf ----------------

var securityTemplateSections = map[string]bool{
	"privilege rights":        true,
	"group membership":        true,
	"registry values":         true,
	"service general setting": true,
	"system access":           true,
}

func parseGptTmplInf(data []byte, sourcePath, gpoGUID string) (parsers.ParseResult, error) {
	text, ok := decodeText(data)
	if !ok {
		return parsers.ParseResult{}, errors.New("sysvolgpo: unreadable GptTmpl.inf encoding")
	}

	var out parsers.ParseResult
	curSection := ""
	seq := 0

	for _, rawLine := range strings.Split(text, "\n") {
		if len(out.Events) >= maxEntries {
			break
		}
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r\x00"))
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			curSection = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if !securityTemplateSections[strings.ToLower(curSection)] {
			continue
		}
		k, v, hasEq := strings.Cut(line, "=")
		if !hasEq {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k == "" || v == "" {
			continue
		}

		seq++
		ref := fmt.Sprintf("gpo:gpttmpl:%s:%d", filepath.Base(sourcePath), seq)
		extra := map[string]string{
			"gpo_file_kind":    "gpttmpl_inf",
			"gpo_source_path":  sourcePath,
			"inf_section":      curSection,
			"policy_key":       clip(k, maxFieldLen),
			"policy_data":      clip(v, maxFieldLen),
			"timestamp_known":  "false",
			"evidence_meaning": "Active Directory Group Policy Security Template (GptTmpl.inf) privilege, group membership, or registry enforcement entry.",
		}
		if gpoGUID != "" {
			extra["gpo_guid"] = gpoGUID
		}

		ev := model.Event{
			EventType:       model.EventGPOPolicyEntry,
			RegistryPath:    clip(curSection+`\`+k, maxFieldLen),
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactWindowsSYSVOLGPO,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBlob, _ := json.Marshal(extra)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBlob)})
	}
	return out, nil
}

// ---------------- 3. GPP XML (ScheduledTasks, Groups, Services, ...) ----------------

func parseGPPXML(data []byte, sourcePath, gpoGUID string) (parsers.ParseResult, error) {
	text, ok := decodeText(data)
	if !ok {
		return parsers.ParseResult{}, errors.New("sysvolgpo: unreadable GPP XML encoding")
	}

	dec := xml.NewDecoder(strings.NewReader(text))
	var out parsers.ParseResult
	var stack []string
	var curItem map[string]string
	seq := 0

	flushItem := func() {
		if curItem == nil || len(out.Events) >= maxEntries {
			curItem = nil
			return
		}
		seq++
		ref := fmt.Sprintf("gpo:gpp:%s:%d", filepath.Base(sourcePath), seq)
		extra := map[string]string{
			"gpo_file_kind":    "gpp_xml",
			"gpo_source_path":  sourcePath,
			"gpp_file_name":    filepath.Base(sourcePath),
			"timestamp_known":  "false",
			"evidence_meaning": "Active Directory Group Policy Preferences (GPP) XML item deployed via SYSVOL; any cpassword attribute is flagged for MS14-025 presence without decrypting or storing secrets.",
		}
		if gpoGUID != "" {
			extra["gpo_guid"] = gpoGUID
		}
		for k, v := range curItem {
			if strings.TrimSpace(v) != "" {
				extra[k] = clip(v, maxFieldLen)
			}
		}

		cmdLine := strings.TrimSpace(extra["gpp_command"] + " " + extra["gpp_arguments"])
		ev := model.Event{
			EventType:       model.EventGPOPolicyEntry,
			CommandLine:     clip(cmdLine, maxFieldLen),
			FilePath:        firstNonEmpty(extra["gpp_command"], sourcePath),
			User:            extra["gpp_run_as"],
			ArtifactType:    model.ArtifactWindowsSYSVOLGPO,
			Parser:          parserName,
			Confidence:      0.95,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBlob, _ := json.Marshal(extra)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBlob)})
		curItem = nil
	}

	var curElem string
	itemDepth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			lower := strings.ToLower(name)
			stack = append(stack, lower)
			curElem = lower

			switch lower {
			case "task", "taskv2", "immediatetask", "immediatetaskv2", "group", "user", "ntservice", "drive", "datasource", "printer", "registry":
				if curItem == nil {
					itemDepth = len(stack)
					curItem = map[string]string{
						"gpp_item_type": name,
					}
					for _, a := range t.Attr {
						al := strings.ToLower(a.Name.Local)
						switch al {
						case "name":
							curItem["policy_key"] = a.Value
						case "status":
							curItem["gpp_status"] = a.Value
						}
					}
				}
			case "properties":
				if curItem == nil {
					curItem = map[string]string{"gpp_item_type": filepath.Base(sourcePath)}
				}
				for _, a := range t.Attr {
					al := strings.ToLower(a.Name.Local)
					switch al {
					case "cpassword":
						if strings.TrimSpace(a.Value) != "" {
							// Flag MS14-025 cpassword presence WITHOUT storing or decrypting the secret.
							curItem["gpp_has_cpassword"] = "true"
							curItem["cpassword_length"] = strconv.Itoa(len(strings.TrimSpace(a.Value)))
						}
					case "action":
						curItem["gpp_action"] = a.Value
					case "name", "groupname", "servicename", "username", "runas":
						if al == "runas" || al == "username" {
							if curItem["gpp_run_as"] == "" {
								curItem["gpp_run_as"] = a.Value
							}
						}
						if curItem["policy_key"] == "" {
							curItem["policy_key"] = a.Value
						}
					case "appname", "imagepath", "path":
						if curItem["gpp_command"] == "" {
							curItem["gpp_command"] = a.Value
						}
					case "args", "arguments":
						if curItem["gpp_arguments"] == "" {
							curItem["gpp_arguments"] = a.Value
						}
					case "key":
						curItem["policy_key"] = a.Value
					case "value":
						curItem["policy_data"] = a.Value
					}
				}
			case "member":
				if curItem != nil {
					for _, a := range t.Attr {
						if strings.EqualFold(a.Name.Local, "name") && a.Value != "" {
							if curItem["gpp_members"] != "" {
								curItem["gpp_members"] += "; " + a.Value
							} else {
								curItem["gpp_members"] = a.Value
							}
						}
					}
				}
			}

		case xml.CharData:
			if curItem != nil {
				val := strings.TrimSpace(string(t))
				if val != "" {
					switch curElem {
					case "command":
						if curItem["gpp_command"] == "" {
							curItem["gpp_command"] = val
						}
					case "arguments":
						if curItem["gpp_arguments"] == "" {
							curItem["gpp_arguments"] = val
						}
					case "userid":
						if curItem["gpp_run_as"] == "" {
							curItem["gpp_run_as"] = val
						}
					}
				}
			}

		case xml.EndElement:
			closingDepth := len(stack)
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			curElem = ""
			if curItem != nil && closingDepth == itemDepth {
				flushItem()
				itemDepth = 0
			}
		}
	}
	flushItem()
	return out, nil
}

// ---------------- 4. scripts.ini / psscripts.ini ----------------

func parseScriptsIni(data []byte, sourcePath, gpoGUID string) (parsers.ParseResult, error) {
	text, ok := decodeText(data)
	if !ok {
		return parsers.ParseResult{}, errors.New("sysvolgpo: unreadable scripts.ini encoding")
	}

	type scriptEntry struct {
		stage  string
		index  int
		cmd    string
		params string
	}
	entries := map[string]*scriptEntry{}
	curStage := ""

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r\x00"))
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			curStage = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if curStage == "" {
			continue
		}
		k, v, hasEq := strings.Cut(line, "=")
		if !hasEq {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		lowerK := strings.ToLower(k)
		var numStr string
		isCmd := false
		switch {
		case strings.HasSuffix(lowerK, "cmdline"):
			numStr = strings.TrimSuffix(lowerK, "cmdline")
			isCmd = true
		case strings.HasSuffix(lowerK, "parameters"):
			numStr = strings.TrimSuffix(lowerK, "parameters")
		default:
			continue
		}
		idx, err := strconv.Atoi(numStr)
		if err != nil {
			continue
		}
		key := fmt.Sprintf("%s:%04d", curStage, idx)
		se := entries[key]
		if se == nil {
			se = &scriptEntry{stage: curStage, index: idx}
			entries[key] = se
		}
		if isCmd {
			se.cmd = v
		} else {
			se.params = v
		}
	}

	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out parsers.ParseResult
	for i, k := range keys {
		se := entries[k]
		if se.cmd == "" {
			continue
		}
		fullCmd := se.cmd
		if se.params != "" {
			fullCmd = se.cmd + " " + se.params
		}
		ref := fmt.Sprintf("gpo:scripts:%s:%d", filepath.Base(sourcePath), i+1)
		extra := map[string]string{
			"gpo_file_kind":    "scripts_ini",
			"gpo_source_path":  sourcePath,
			"script_stage":     se.stage,
			"policy_key":       se.stage + `\` + strconv.Itoa(se.index),
			"policy_data":      clip(fullCmd, maxFieldLen),
			"gpp_command":      clip(se.cmd, maxFieldLen),
			"gpp_arguments":    clip(se.params, maxFieldLen),
			"timestamp_known":  "false",
			"evidence_meaning": "Active Directory Group Policy Startup/Shutdown/Logon/Logoff script entry from scripts.ini.",
		}
		if gpoGUID != "" {
			extra["gpo_guid"] = gpoGUID
		}
		ev := model.Event{
			EventType:       model.EventGPOPolicyEntry,
			CommandLine:     clip(fullCmd, maxFieldLen),
			FilePath:        clip(se.cmd, maxFieldLen),
			ArtifactType:    model.ArtifactWindowsSYSVOLGPO,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBlob, _ := json.Marshal(extra)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBlob)})
	}
	return out, nil
}

// ---------------- Helpers ----------------

func extractGPOGUID(p string) string {
	return strings.ToUpper(gpoGUIDRe.FindString(p))
}

func readUTF16ZUntil(b []byte, start int) (string, int, bool) {
	var u []uint16
	for off := start; off+2 <= len(b); off += 2 {
		c := binary.LittleEndian.Uint16(b[off : off+2])
		if c == 0 {
			return string(utf16.Decode(u)), off + 2, true
		}
		u = append(u, c)
		if len(u) > 4096 {
			return "", 0, false
		}
	}
	return "", 0, false
}

func expectUTF16Char(b []byte, off int, want uint16) bool {
	return off+2 <= len(b) && binary.LittleEndian.Uint16(b[off:off+2]) == want
}

func renderRegPolData(regType uint32, b []byte) string {
	switch regType {
	case 1, 2: // REG_SZ, REG_EXPAND_SZ
		return strings.TrimRight(decodeUTF16LE(b), "\x00")
	case 4: // REG_DWORD
		if len(b) >= 4 {
			return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[:4])), 10)
		}
	case 7: // REG_MULTI_SZ
		raw := strings.TrimRight(decodeUTF16LE(b), "\x00")
		parts := strings.Split(raw, "\x00")
		var clean []string
		for _, p := range parts {
			if p != "" {
				clean = append(clean, p)
			}
		}
		return strings.Join(clean, "; ")
	case 11: // REG_QWORD
		if len(b) >= 8 {
			return strconv.FormatUint(binary.LittleEndian.Uint64(b[:8]), 10)
		}
	}
	n := len(b)
	if n > 32 {
		n = 32
	}
	return "0x" + hex.EncodeToString(b[:n])
}

func regTypeName(t uint32) string {
	switch t {
	case 1:
		return "REG_SZ"
	case 2:
		return "REG_EXPAND_SZ"
	case 3:
		return "REG_BINARY"
	case 4:
		return "REG_DWORD"
	case 7:
		return "REG_MULTI_SZ"
	case 11:
		return "REG_QWORD"
	default:
		return fmt.Sprintf("REG_%d", t)
	}
}

func decodeText(b []byte) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		return decodeUTF16LE(b[2:]), true
	}
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		n := (len(b) - 2) / 2
		u := make([]uint16, 0, n)
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, binary.BigEndian.Uint16(b[i:i+2]))
		}
		return string(utf16.Decode(u)), true
	}
	if len(b) >= 6 && b[1] == 0 && b[3] == 0 && b[5] == 0 && b[0] >= 0x20 && b[0] < 0x7F {
		return decodeUTF16LE(b), true
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return "", false
	}
	body := bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	for trim := 0; trim <= 3 && trim <= len(body); trim++ {
		if utf8.Valid(body[:len(body)-trim]) {
			return string(body[:len(body)-trim]), true
		}
	}
	return "", false
}

func decodeUTF16LE(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:i+2]))
	}
	return string(utf16.Decode(u))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
