// Package appcompatsdb parses Windows Application Compatibility Shim Database
// (.sdb, "sdbf") binary files natively in Go (zero external dependencies).
//
// Custom .sdb databases registered via sdbinst.exe (typically stored under
// C:\Windows\AppPatch\Custom\ or C:\Windows\AppPatch\Custom\Custom64\) can
// inject arbitrary DLLs or in-memory patches into target executables on launch
// (MITRE ATT&CK T1546.011).
package appcompatsdb

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName      = "appcompatsdb@1"
	maxFileBytes    = 64 << 20 // 64 MiB
	maxCustomEvents = 10_000
	maxStockEvents  = 500
	sdbHeaderSize   = 12
	filetimeEpoch   = 116444736000000000
	minValidFT      = 125911584000000000 // 2000-01-01 UTC
	maxValidFT      = 157469184000000000 // 2100-01-01 UTC

	// Tag type masks (high nibble of uint16 tag).
	tagTypeMask      = 0xf000
	tagTypeNull      = 0x1000
	tagTypeByte      = 0x2000
	tagTypeWord      = 0x3000
	tagTypeDWord     = 0x4000
	tagTypeQWord     = 0x5000
	tagTypeStringRef = 0x6000
	tagTypeList      = 0x7000
	tagTypeString    = 0x8000
	tagTypeBinary    = 0x9000

	// Well-known SDB tags (Microsoft Application Compatibility SDB format).
	tagDatabase        = 0x7001
	tagLibrary         = 0x7002
	tagShim            = 0x7004
	tagPatch           = 0x7005
	tagExe             = 0x7007
	tagShimRef         = 0x7009
	tagPatchRef        = 0x700a
	tagStringTable     = 0x7801
	tagStringTableItem = 0x8801

	tagName        = 0x6001
	tagVendor      = 0x6005
	tagAppName     = 0x6006
	tagCommandLine = 0x6008
	tagDLLFile     = 0x600a
	tagTime        = 0x5001
	tagExeID       = 0x9004
	tagDatabaseID  = 0x9007
)

var (
	sdbfMagic = []byte{'s', 'd', 'b', 'f'}

	// Stock Windows system SDB filenames (only treated as stock when not in a Custom directory).
	stockSDBNames = map[string]bool{
		"sysmain.sdb":  true,
		"drvmain.sdb":  true,
		"msimain.sdb":  true,
		"aclayers.sdb": true,
		"frxmain.sdb":  true,
		"pcamain.sdb":  true,
		"apphelp.sdb":  true,
		"merge.sdb":    true,
	}
)

// ErrNotSDB indicates the file does not carry a valid "sdbf" shim database header.
var ErrNotSDB = errors.New("appcompatsdb: invalid SDB header")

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
func (Parser) ArtifactType() string { return model.ArtifactWindowsAppCompatSDB }

// Detect matches *.sdb files.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	return strings.HasSuffix(base, ".sdb")
}

// DetectContent identifies a renamed SDB file by its "sdbf" magic and version bounds.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeSDB(header)
}

// ConfirmContent validates the 12-byte SDB file header before parsing.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeSDB(header)
}

func looksLikeSDB(header []byte) bool {
	if len(header) < sdbHeaderSize {
		return false
	}
	if !bytes.Equal(header[8:12], sdbfMagic) {
		return false
	}
	major := binary.LittleEndian.Uint32(header[0:4])
	minor := binary.LittleEndian.Uint32(header[4:8])
	return major >= 1 && major <= 10 && minor <= 10
}

// Parse reads a .sdb database without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses the SDB string table, library shims/patches, and EXE
// shim/patch references, emitting one EventAppCompatShim per binding.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() < sdbHeaderSize {
		return parsers.ParseResult{}, ErrNotSDB
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("appcompatsdb: file exceeds %d bytes", maxFileBytes)
	}

	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if !looksLikeSDB(data) {
		return parsers.ParseResult{}, ErrNotSDB
	}

	major := binary.LittleEndian.Uint32(data[0:4])
	minor := binary.LittleEndian.Uint32(data[4:8])
	sdbVersion := fmt.Sprintf("%d.%d", major, minor)

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = filepath.Base(absPath)
	}
	isStock := isStockSDBPath(evPath)
	limit := maxCustomEvents
	if isStock {
		limit = maxStockEvents
	}

	// Pass 1: Locate TAG_STRINGTABLE (0x7801) and build offset -> string map.
	strTable := make(map[uint32]string)
	var dbBodies [][]byte
	walkTLV(data[sdbHeaderSize:], func(tag uint16, payload []byte) {
		switch tag {
		case tagStringTable:
			parseStringTable(payload, strTable)
		case tagDatabase:
			dbBodies = append(dbBodies, payload)
		}
	})

	resolveStr := func(tag uint16, payload []byte) string {
		switch tag & tagTypeMask {
		case tagTypeStringRef:
			if len(payload) == 4 {
				off := binary.LittleEndian.Uint32(payload)
				return strTable[off]
			}
		case tagTypeString:
			return decodeUTF16LE(payload)
		}
		return ""
	}

	var res parsers.ParseResult
	entryIdx := 0

	for _, dbBody := range dbBodies {
		var (
			dbName    string
			dbID      string
			compileTS time.Time
			shimDLLs  = make(map[string]string) // lower(shimName) -> dllFile
			libShims  []shimDef
			libPatch  []string
			exes      []exeEntry
		)

		walkTLV(dbBody, func(tag uint16, payload []byte) {
			switch tag {
			case tagName:
				dbName = resolveStr(tag, payload)
			case tagTime:
				if len(payload) == 8 {
					ft := int64(binary.LittleEndian.Uint64(payload))
					if ft >= minValidFT && ft <= maxValidFT {
						compileTS = time.Unix(0, (ft-filetimeEpoch)*100).UTC()
					}
				}
			case tagDatabaseID:
				if len(payload) == 16 {
					dbID = formatWindowsGUID(payload)
				}
			case tagLibrary:
				walkTLV(payload, func(ltag uint16, lpay []byte) {
					switch ltag {
					case tagShim:
						var s shimDef
						walkTLV(lpay, func(stag uint16, spay []byte) {
							switch stag {
							case tagName:
								s.Name = resolveStr(stag, spay)
							case tagDLLFile:
								s.DLL = resolveStr(stag, spay)
							}
						})
						if s.Name != "" || s.DLL != "" {
							libShims = append(libShims, s)
							if s.Name != "" && s.DLL != "" {
								shimDLLs[strings.ToLower(s.Name)] = s.DLL
							}
						}
					case tagPatch:
						walkTLV(lpay, func(ptag uint16, ppay []byte) {
							if ptag == tagName {
								if n := resolveStr(ptag, ppay); n != "" {
									libPatch = append(libPatch, n)
								}
							}
						})
					}
				})
			case tagExe:
				var ex exeEntry
				walkTLV(payload, func(etag uint16, epay []byte) {
					switch etag {
					case tagName:
						ex.TargetExe = resolveStr(etag, epay)
					case tagAppName:
						ex.AppName = resolveStr(etag, epay)
					case tagVendor:
						ex.Vendor = resolveStr(etag, epay)
					case tagExeID:
						if len(epay) == 16 {
							ex.ExeID = formatWindowsGUID(epay)
						}
					case tagShimRef:
						var sr shimRef
						sr.Kind = "shim_ref"
						walkTLV(epay, func(rtag uint16, rpay []byte) {
							switch rtag {
							case tagName:
								sr.Name = resolveStr(rtag, rpay)
							case tagCommandLine:
								sr.CommandLine = resolveStr(rtag, rpay)
							}
						})
						if sr.Name != "" {
							ex.Refs = append(ex.Refs, sr)
						}
					case tagPatchRef:
						var pr shimRef
						pr.Kind = "patch_ref"
						walkTLV(epay, func(rtag uint16, rpay []byte) {
							if rtag == tagName {
								pr.Name = resolveStr(rtag, rpay)
							}
						})
						if pr.Name != "" {
							ex.Refs = append(ex.Refs, pr)
						}
					}
				})
				if ex.TargetExe != "" {
					exes = append(exes, ex)
				}
			}
		})

		emit := func(targetExe, appName, vendor, shimKind, shimName, shimDLL, cmdLine string) {
			if len(res.Events) >= limit {
				return
			}
			entryIdx++
			extra := map[string]string{
				"sdb_version": sdbVersion,
				"sdb_stock":   strconv.FormatBool(isStock),
				"sdb_path":    evPath,
				"shim_type":   shimKind,
			}
			if dbName != "" {
				extra["sdb_name"] = dbName
			}
			if dbID != "" {
				extra["sdb_database_id"] = dbID
			}
			if targetExe != "" {
				extra["target_exe"] = targetExe
			}
			if appName != "" {
				extra["app_name"] = appName
			}
			if vendor != "" {
				extra["vendor_name"] = vendor
			}
			if shimName != "" {
				extra["shim_name"] = shimName
			}
			if shimDLL != "" {
				extra["shim_dll"] = shimDLL
			}
			if !compileTS.IsZero() {
				extra["compile_time"] = compileTS.Format(time.RFC3339)
			}

			rawObj := map[string]any{
				"source":          evPath,
				"sdb_version":     sdbVersion,
				"sdb_stock":       isStock,
				"sdb_name":        dbName,
				"sdb_database_id": dbID,
				"target_exe":      targetExe,
				"app_name":        appName,
				"vendor_name":     vendor,
				"shim_type":       shimKind,
				"shim_name":       shimName,
				"shim_dll":        shimDLL,
				"command_line":    cmdLine,
			}
			rawBytes, _ := json.Marshal(rawObj)

			ref := fmt.Sprintf("sdb:%d", entryIdx)
			ev := model.Event{
				Timestamp:       compileTS,
				EventType:       model.EventAppCompatShim,
				Provider:        "Windows-AppCompat-SDB",
				ProcessName:     targetExe,
				CommandLine:     cmdLine,
				FilePath:        evPath,
				ArtifactType:    model.ArtifactWindowsAppCompatSDB,
				SourceReference: ref,
				Parser:          parserName,
				Confidence:      0.95,
				Extra:           extra,
			}
			res.Events = append(res.Events, ev)
			res.Raw = append(res.Raw, model.RawEvidence{
				SourceReference: ref,
				Raw:             string(rawBytes),
			})
		}

		for _, ex := range exes {
			if len(ex.Refs) == 0 {
				emit(ex.TargetExe, ex.AppName, ex.Vendor, "exe_entry", "", "", "")
				continue
			}
			for _, r := range ex.Refs {
				dll := shimDLLs[strings.ToLower(r.Name)]
				emit(ex.TargetExe, ex.AppName, ex.Vendor, r.Kind, r.Name, dll, r.CommandLine)
			}
		}

		// If a custom SDB defines library shims/patches without EXE entries, still surface them.
		if len(exes) == 0 && !isStock {
			for _, ls := range libShims {
				emit("", "", "", "library_shim", ls.Name, ls.DLL, "")
			}
			for _, lp := range libPatch {
				emit("", "", "", "library_patch", lp, "", "")
			}
		}
	}

	return res, nil
}

type shimDef struct {
	Name string
	DLL  string
}

type shimRef struct {
	Kind        string
	Name        string
	CommandLine string
}

type exeEntry struct {
	TargetExe string
	AppName   string
	Vendor    string
	ExeID     string
	Refs      []shimRef
}

func isStockSDBPath(p string) bool {
	norm := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	if strings.Contains(norm, "/custom/") || strings.Contains(norm, "/customsdb/") || strings.Contains(norm, "custom64/") {
		return false
	}
	base := filepath.Base(norm)
	return stockSDBNames[base]
}

func parseStringTable(table []byte, out map[uint32]string) {
	pos := 0
	for pos+2 <= len(table) {
		itemOff := uint32(pos)
		tag := binary.LittleEndian.Uint16(table[pos : pos+2])
		pos += 2
		if tag == tagStringTableItem || (tag&tagTypeMask) == tagTypeString {
			if pos+4 > len(table) {
				break
			}
			sz := int(binary.LittleEndian.Uint32(table[pos : pos+4]))
			pos += 4
			if sz < 0 || pos+sz > len(table) {
				break
			}
			out[itemOff] = decodeUTF16LE(table[pos : pos+sz])
			pos += sz
		} else {
			// Skip unexpected tag cleanly.
			next, ok := skipTagPayload(tag, table, pos)
			if !ok {
				break
			}
			pos = next
		}
	}
}

func walkTLV(buf []byte, fn func(tag uint16, payload []byte)) {
	pos := 0
	for pos+2 <= len(buf) {
		tag := binary.LittleEndian.Uint16(buf[pos : pos+2])
		pos += 2
		switch tag & tagTypeMask {
		case tagTypeNull:
			fn(tag, nil)
		case tagTypeByte:
			if pos+1 > len(buf) {
				return
			}
			fn(tag, buf[pos:pos+1])
			pos++
		case tagTypeWord:
			if pos+2 > len(buf) {
				return
			}
			fn(tag, buf[pos:pos+2])
			pos += 2
		case tagTypeDWord, tagTypeStringRef:
			if pos+4 > len(buf) {
				return
			}
			fn(tag, buf[pos:pos+4])
			pos += 4
		case tagTypeQWord:
			if pos+8 > len(buf) {
				return
			}
			fn(tag, buf[pos:pos+8])
			pos += 8
		case tagTypeList, tagTypeString, tagTypeBinary:
			if pos+4 > len(buf) {
				return
			}
			sz := int(binary.LittleEndian.Uint32(buf[pos : pos+4]))
			pos += 4
			if sz < 0 || pos+sz > len(buf) {
				return
			}
			fn(tag, buf[pos:pos+sz])
			pos += sz
		default:
			return
		}
	}
}

func skipTagPayload(tag uint16, buf []byte, pos int) (int, bool) {
	switch tag & tagTypeMask {
	case tagTypeNull:
		return pos, true
	case tagTypeByte:
		if pos+1 > len(buf) {
			return pos, false
		}
		return pos + 1, true
	case tagTypeWord:
		if pos+2 > len(buf) {
			return pos, false
		}
		return pos + 2, true
	case tagTypeDWord, tagTypeStringRef:
		if pos+4 > len(buf) {
			return pos, false
		}
		return pos + 4, true
	case tagTypeQWord:
		if pos+8 > len(buf) {
			return pos, false
		}
		return pos + 8, true
	case tagTypeList, tagTypeString, tagTypeBinary:
		if pos+4 > len(buf) {
			return pos, false
		}
		sz := int(binary.LittleEndian.Uint32(buf[pos : pos+4]))
		pos += 4
		if sz < 0 || pos+sz > len(buf) {
			return pos, false
		}
		return pos + sz, true
	default:
		return pos, false
	}
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	for len(u16) > 0 && u16[len(u16)-1] == 0 {
		u16 = u16[:len(u16)-1]
	}
	return strings.TrimSpace(strings.ReplaceAll(string(utf16.Decode(u16)), "\x00", ""))
}

func formatWindowsGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}
