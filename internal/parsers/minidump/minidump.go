// Package minidump parses Windows process and kernel minidump (MDMP) files
// natively in pure Go using bounded io.ReaderAt stream reads.
//
// It inspects only header metadata, SystemInfoStream, MiscInfoStream,
// ThreadListStream, ModuleListStream, ExceptionStream, MemoryInfoListStream,
// and bounded stack slices from MemoryListStream/Memory64ListStream — never
// reading full memory payloads into RAM — and emits summary, crash exception,
// high-interest module, and anomalous committed private executable memory
// region events, including LSASS credential-dump module fingerprints.
package minidump

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const parserName = "minidump@1"

const (
	mdmpMagic             = uint32(0x504D444D) // "MDMP" little-endian
	mdmpStandardVersion   = uint16(0xA793)     // 42899
	mdmpHeaderSize        = 32
	mdmpDirectorySize     = 12
	mdmpModuleRecordSize  = 108
	mdmpMemInfoHeaderSize = 16
	mdmpMemInfoEntrySize  = 48

	streamTypeThreadList     = uint32(3)
	streamTypeModuleList     = uint32(4)
	streamTypeSystemInfo     = uint32(7)
	streamTypeMiscInfo       = uint32(15)
	streamTypeMemoryInfoList = uint32(16)

	miscInfoFlagProcessID    = uint32(0x1)
	miscInfoFlagProcessTimes = uint32(0x2)

	memCommit  = uint32(0x1000)
	memPrivate = uint32(0x20000)

	pageExecute          = uint32(0x10)
	pageExecuteRead      = uint32(0x20)
	pageExecuteReadWrite = uint32(0x40)
	pageExecuteWriteCopy = uint32(0x80)

	maxStreams        = 256
	maxModulesRead    = 2048
	maxEmittedModules = 128
	maxMemRegionsRead = 4096
	maxEmittedRegions = 64
	maxStringBytes    = 2048
)

// ErrInvalidMinidump is returned when a file does not carry a valid Windows
// Minidump (MDMP) header.
var ErrInvalidMinidump = errors.New("minidump: invalid or unsupported MDMP header")

// lsassAuthModules are the authentication-package DLLs loaded inside lsass.exe
// alongside lsasrv.dll.
var lsassAuthModules = map[string]bool{
	"msv1_0.dll":   true,
	"kerberos.dll": true,
	"wdigest.dll":  true,
	"tspkg.dll":    true,
	"cryptdll.dll": true,
	"samsrv.dll":   true,
}

var lsassCoreModules = map[string]bool{
	"lsasrv.dll":   true,
	"msv1_0.dll":   true,
	"kerberos.dll": true,
	"wdigest.dll":  true,
	"tspkg.dll":    true,
	"cryptdll.dll": true,
	"samsrv.dll":   true,
}

var suspiciousModulePathFragments = []string{
	`\temp\`,
	`\tmp\`,
	`\appdata\`,
	`\programdata\`,
	`\users\public\`,
	`\perflogs\`,
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentConfirmer, and parsers.ContentDetector.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContentDetector  = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsMinidump }

// Detect matches .dmp, .mdmp, and .hdmp files (case-insensitive).
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	ext := filepath.Ext(base)
	return ext == ".dmp" || ext == ".mdmp" || ext == ".hdmp"
}

// ConfirmContent verifies the leading bytes carry a valid MDMP header.
func (Parser) ConfirmContent(header []byte) bool {
	return hasValidHeader(header)
}

// DetectContent recognizes renamed Windows Minidump files strictly by their
// MDMP magic, standard version (0xA793), and bounded stream count.
func (Parser) DetectContent(header []byte) bool {
	return hasValidHeader(header)
}

func hasValidHeader(header []byte) bool {
	if len(header) < mdmpHeaderSize {
		return false
	}
	if binary.LittleEndian.Uint32(header[0:4]) != mdmpMagic {
		return false
	}
	version := binary.LittleEndian.Uint32(header[4:8])
	if uint16(version&0xFFFF) != mdmpStandardVersion {
		return false
	}
	numStreams := binary.LittleEndian.Uint32(header[8:12])
	if numStreams == 0 || numStreams > maxStreams {
		return false
	}
	dirRva := binary.LittleEndian.Uint32(header[12:16])
	return dirRva >= mdmpHeaderSize
}

type mdmpHeader struct {
	Version            uint32
	NumberOfStreams    uint32
	StreamDirectoryRva uint32
	CheckSum           uint32
	TimeDateStamp      uint32
	Flags              uint64
}

type mdmpDirectory struct {
	StreamType uint32
	DataSize   uint32
	Rva        uint32
}

type mdmpSystemInfo struct {
	Present               bool
	ProcessorArchitecture uint16
	ArchName              string
	MajorVersion          uint32
	MinorVersion          uint32
	BuildNumber           uint32
}

type mdmpMiscInfo struct {
	Present           bool
	HasProcessID      bool
	ProcessID         uint32
	HasProcessCreate  bool
	ProcessCreateTime time.Time
}

type mdmpModule struct {
	Index           int    `json:"index"`
	Name            string `json:"module_name"`
	Path            string `json:"module_path"`
	BaseOfImage     uint64 `json:"base_of_image"`
	SizeOfImage     uint32 `json:"size_of_image"`
	CheckSum        uint32 `json:"checksum"`
	TimeDateStamp   uint32 `json:"time_date_stamp"`
	FileVersion     string `json:"module_version,omitempty"`
	SuspiciousPath  bool   `json:"suspicious_path"`
	LSASSCoreModule bool   `json:"lsass_core_module"`
	HighInterest    bool   `json:"high_interest"`
}

type mdmpMemoryRegion struct {
	Index         int    `json:"index"`
	BaseAddress   uint64 `json:"base_address"`
	RegionSize    uint64 `json:"region_size"`
	State         uint32 `json:"state"`
	Protect       uint32 `json:"protect"`
	MemoryType    uint32 `json:"memory_type"`
	RegionAnomaly string `json:"region_anomaly"`
}

type summaryRaw struct {
	DumpFormat            string   `json:"dump_format"`
	OSMajor               uint32   `json:"os_major,omitempty"`
	OSMinor               uint32   `json:"os_minor,omitempty"`
	OSBuild               uint32   `json:"os_build,omitempty"`
	ProcessorArch         string   `json:"processor_arch,omitempty"`
	ProcessID             int64    `json:"process_id,omitempty"`
	ProcessCreateTime     string   `json:"process_create_time,omitempty"`
	DumpTime              string   `json:"dump_time,omitempty"`
	ModuleCount           int      `json:"module_count"`
	ThreadCount           int      `json:"thread_count"`
	MemoryRegionCount     int      `json:"memory_region_count"`
	RWXRegionCount        int      `json:"rwx_region_count"`
	AnomalousRegions      int      `json:"anomalous_region_count"`
	LSASSSignatureMatch   bool     `json:"lsass_signature_match"`
	LSASSMatchedModules   []string `json:"lsass_matched_modules,omitempty"`
	ExceptionCode         string   `json:"exception_code,omitempty"`
	ExceptionName         string   `json:"exception_name,omitempty"`
	ExceptionAddress      string   `json:"exception_address,omitempty"`
	FaultingModule        string   `json:"faulting_module,omitempty"`
	FaultingModuleRVA     string   `json:"faulting_module_rva,omitempty"`
	FaultingModuleVersion string   `json:"faulting_module_version,omitempty"`
	FileSizeBytes         int64    `json:"file_size_bytes"`
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	fileSize := st.Size()

	var hdrBuf [mdmpHeaderSize]byte
	if _, err := readExactAt(f, hdrBuf[:], 0, fileSize); err != nil {
		return parsers.ParseResult{}, ErrInvalidMinidump
	}
	if !hasValidHeader(hdrBuf[:]) {
		return parsers.ParseResult{}, ErrInvalidMinidump
	}

	hdr := mdmpHeader{
		Version:            binary.LittleEndian.Uint32(hdrBuf[4:8]),
		NumberOfStreams:    binary.LittleEndian.Uint32(hdrBuf[8:12]),
		StreamDirectoryRva: binary.LittleEndian.Uint32(hdrBuf[12:16]),
		CheckSum:           binary.LittleEndian.Uint32(hdrBuf[16:20]),
		TimeDateStamp:      binary.LittleEndian.Uint32(hdrBuf[20:24]),
		Flags:              binary.LittleEndian.Uint64(hdrBuf[24:32]),
	}

	dumpTime := unixTimeOrZero(hdr.TimeDateStamp)

	dirs, err := readDirectory(f, fileSize, hdr)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	var sysInfo mdmpSystemInfo
	var miscInfo mdmpMiscInfo
	var threadCount int
	var totalModules int
	var modules []mdmpModule
	var totalMemRegions int
	var rwxRegionCount int
	var anomalousRegions []mdmpMemoryRegion
	var excDir *mdmpDirectory
	var memListDir *mdmpDirectory
	var mem64ListDir *mdmpDirectory
	var notes []string

	for i := range dirs {
		d := dirs[i]
		if d.DataSize == 0 || int64(d.Rva) >= fileSize {
			continue
		}
		switch d.StreamType {
		case streamTypeSystemInfo:
			if si, ok := parseSystemInfoStream(f, fileSize, d); ok {
				sysInfo = si
			}
		case streamTypeMiscInfo:
			if mi, ok := parseMiscInfoStream(f, fileSize, d); ok {
				miscInfo = mi
			}
		case streamTypeThreadList:
			if tc, ok := parseThreadListCount(f, fileSize, d); ok {
				threadCount = tc
			}
		case streamTypeModuleList:
			total, mods, truncated := parseModuleListStream(f, fileSize, d)
			totalModules = total
			modules = mods
			if truncated {
				notes = append(notes, fmt.Sprintf("module list truncated to %d of %d modules", len(mods), total))
			}
		case streamTypeMemoryList:
			if memListDir == nil {
				dirCopy := d
				memListDir = &dirCopy
			}
		case streamTypeException:
			if excDir == nil {
				dirCopy := d
				excDir = &dirCopy
			}
		case streamTypeMemory64List:
			if mem64ListDir == nil {
				dirCopy := d
				mem64ListDir = &dirCopy
			}
		case streamTypeMemoryInfoList:
			total, rwx, anom, truncated := parseMemoryInfoListStream(f, fileSize, d)
			totalMemRegions = total
			rwxRegionCount = rwx
			anomalousRegions = anom
			if truncated {
				notes = append(notes, fmt.Sprintf("memory info list scan bounded to %d of %d regions", maxMemRegionsRead, total))
			}
		}
	}

	var crashCtx mdmpCrashContext
	var hasCrashCtx bool
	if excDir != nil {
		crashCtx, hasCrashCtx = resolveCrashContext(f, fileSize, excDir, memListDir, mem64ListDir, sysInfo, modules)
		if !hasCrashCtx {
			notes = append(notes, "exception stream truncated or unreadable")
		} else {
			if crashCtx.StackScanTruncated {
				notes = append(notes, fmt.Sprintf("stack memory descriptor scan bounded to %d descriptors", maxMemoryListDescriptors))
			}
			if crashCtx.FaultingModuleIdx >= 0 && crashCtx.FaultingModuleIdx < len(modules) {
				modules[crashCtx.FaultingModuleIdx].HighInterest = true
			}
		}
	}

	// Evaluate LSASS credential-dump fingerprint.
	lsassMatch, lsassMatched := detectLSASSFingerprint(modules)

	var mainProcName, mainProcPath string
	if len(modules) > 0 {
		mainProcName = modules[0].Name
		mainProcPath = modules[0].Path
	}

	var pid int64
	if miscInfo.HasProcessID {
		pid = int64(miscInfo.ProcessID)
	}

	evidencePath := pc.EvidencePath
	if evidencePath == "" {
		evidencePath = filepath.Base(absPath)
	}

	// Build summary event.
	summaryExtra := map[string]string{
		"dump_format":           "mdmp",
		"module_count":          strconv.Itoa(totalModules),
		"thread_count":          strconv.Itoa(threadCount),
		"memory_region_count":   strconv.Itoa(totalMemRegions),
		"rwx_region_count":      strconv.Itoa(rwxRegionCount),
		"lsass_signature_match": strconv.FormatBool(lsassMatch),
		"lsass_matched_modules": strings.Join(lsassMatched, ","),
		"file_size_bytes":       strconv.FormatInt(fileSize, 10),
		"claim_note":            "Metadata extracted directly from Windows Minidump (MDMP) binary streams without loading full memory pages; module and region records reflect process state at dump capture, not execution or credential extraction proof.",
	}
	if sysInfo.Present {
		summaryExtra["os_major"] = strconv.FormatUint(uint64(sysInfo.MajorVersion), 10)
		summaryExtra["os_minor"] = strconv.FormatUint(uint64(sysInfo.MinorVersion), 10)
		summaryExtra["os_build"] = strconv.FormatUint(uint64(sysInfo.BuildNumber), 10)
		summaryExtra["processor_arch"] = sysInfo.ArchName
	}
	if miscInfo.HasProcessID {
		summaryExtra["process_id"] = strconv.FormatUint(uint64(miscInfo.ProcessID), 10)
	}
	if miscInfo.HasProcessCreate && !miscInfo.ProcessCreateTime.IsZero() {
		summaryExtra["process_create_time"] = miscInfo.ProcessCreateTime.Format(time.RFC3339)
	}
	if hasCrashCtx {
		summaryExtra["exception_code"] = crashCtx.Exception.ExceptionCodeHex
		summaryExtra["exception_name"] = crashCtx.Exception.ExceptionName
		summaryExtra["exception_address"] = crashCtx.Exception.ExceptionAddressHex
		if crashCtx.FaultingModule != nil {
			summaryExtra["faulting_module"] = crashCtx.FaultingModule.Name
			summaryExtra["faulting_module_rva"] = fmt.Sprintf("0x%x", crashCtx.FaultingModuleRVA)
			if crashCtx.FaultingModule.FileVersion != "" {
				summaryExtra["faulting_module_version"] = crashCtx.FaultingModule.FileVersion
			}
		}
	}

	sRaw := summaryRaw{
		DumpFormat:          "mdmp",
		OSMajor:             sysInfo.MajorVersion,
		OSMinor:             sysInfo.MinorVersion,
		OSBuild:             sysInfo.BuildNumber,
		ProcessorArch:       sysInfo.ArchName,
		ProcessID:           pid,
		ModuleCount:         totalModules,
		ThreadCount:         threadCount,
		MemoryRegionCount:   totalMemRegions,
		RWXRegionCount:      rwxRegionCount,
		AnomalousRegions:    len(anomalousRegions),
		LSASSSignatureMatch: lsassMatch,
		LSASSMatchedModules: lsassMatched,
		FileSizeBytes:       fileSize,
	}
	if hasCrashCtx {
		sRaw.ExceptionCode = crashCtx.Exception.ExceptionCodeHex
		sRaw.ExceptionName = crashCtx.Exception.ExceptionName
		sRaw.ExceptionAddress = crashCtx.Exception.ExceptionAddressHex
		if crashCtx.FaultingModule != nil {
			sRaw.FaultingModule = crashCtx.FaultingModule.Name
			sRaw.FaultingModuleRVA = fmt.Sprintf("0x%x", crashCtx.FaultingModuleRVA)
			sRaw.FaultingModuleVersion = crashCtx.FaultingModule.FileVersion
		}
	}
	if !dumpTime.IsZero() {
		sRaw.DumpTime = dumpTime.Format(time.RFC3339)
	}
	if miscInfo.HasProcessCreate && !miscInfo.ProcessCreateTime.IsZero() {
		sRaw.ProcessCreateTime = miscInfo.ProcessCreateTime.Format(time.RFC3339)
	}
	sRawBytes, _ := json.Marshal(sRaw)

	extraCap := 1
	if hasCrashCtx {
		extraCap = 2
	}
	events := make([]model.Event, 0, extraCap+min(len(modules), maxEmittedModules)+min(len(anomalousRegions), maxEmittedRegions))
	raws := make([]model.RawEvidence, 0, cap(events))

	summaryEv := model.Event{
		Timestamp:       dumpTime,
		EventType:       model.EventMinidumpSummary,
		PID:             pid,
		ProcessName:     mainProcName,
		ProcessPath:     mainProcPath,
		FilePath:        evidencePath,
		ArtifactType:    model.ArtifactWindowsMinidump,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: "mdmp:header",
		Extra:           summaryExtra,
	}
	events = append(events, summaryEv)
	raws = append(raws, model.RawEvidence{
		SourceReference: summaryEv.SourceReference,
		Raw:             string(sRawBytes),
	})

	if hasCrashCtx {
		excEv, excRaw := buildExceptionEvent(crashCtx, dumpTime, pid, mainProcName, mainProcPath, evidencePath, rwxRegionCount)
		events = append(events, excEv)
		raws = append(raws, excRaw)
	}

	// Select modules to emit, prioritizing LSASS core, odsole70.dll, and
	// suspicious-path modules first, capped at maxEmittedModules.
	selectedMods, modsOmitted := selectModules(modules, maxEmittedModules)
	if modsOmitted > 0 {
		notes = append(notes, fmt.Sprintf("emitted %d prioritized modules (%d additional modules omitted)", len(selectedMods), modsOmitted))
	}
	for _, m := range selectedMods {
		tsStr := ""
		if mt := unixTimeOrZero(m.TimeDateStamp); !mt.IsZero() {
			tsStr = mt.Format(time.RFC3339)
		} else if m.TimeDateStamp != 0 {
			tsStr = strconv.FormatUint(uint64(m.TimeDateStamp), 10)
		}
		modExtra := map[string]string{
			"module_name":       m.Name,
			"module_path":       m.Path,
			"base_address":      fmt.Sprintf("0x%x", m.BaseOfImage),
			"size_of_image":     strconv.FormatUint(uint64(m.SizeOfImage), 10),
			"checksum":          fmt.Sprintf("0x%08x", m.CheckSum),
			"time_date_stamp":   tsStr,
			"suspicious_path":   strconv.FormatBool(m.SuspiciousPath),
			"lsass_core_module": strconv.FormatBool(m.LSASSCoreModule),
			"claim_note":        "Module recorded in the minidump ModuleListStream at dump capture; presence shows the DLL/executable was mapped in the dumped process, not how or when it was loaded.",
		}
		if m.FileVersion != "" {
			modExtra["module_version"] = m.FileVersion
		}
		ref := fmt.Sprintf("mdmp:module:%d", m.Index)
		ev := model.Event{
			Timestamp:       dumpTime,
			EventType:       model.EventMinidumpModule,
			PID:             pid,
			ProcessName:     mainProcName,
			FilePath:        m.Path,
			ArtifactType:    model.ArtifactWindowsMinidump,
			Parser:          parserName,
			Confidence:      0.95,
			SourceReference: ref,
			Extra:           modExtra,
		}
		rawBytes, _ := json.Marshal(m)
		events = append(events, ev)
		raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)})
	}

	// Prioritize private_rwx ahead of unbacked_exec, capped at maxEmittedRegions.
	selectedRegions, regionsOmitted := selectMemoryRegions(anomalousRegions, maxEmittedRegions)
	if regionsOmitted > 0 {
		notes = append(notes, fmt.Sprintf("emitted %d anomalous executable memory regions (%d additional regions omitted)", len(selectedRegions), regionsOmitted))
	}
	for _, reg := range selectedRegions {
		regExtra := map[string]string{
			"base_address":   fmt.Sprintf("0x%x", reg.BaseAddress),
			"region_size":    strconv.FormatUint(reg.RegionSize, 10),
			"state":          formatMemState(reg.State),
			"protect":        formatPageProtect(reg.Protect),
			"memory_type":    formatMemType(reg.MemoryType),
			"region_anomaly": reg.RegionAnomaly,
			"claim_note":     "Committed private executable memory region recorded in MemoryInfoListStream at dump capture. Private RWX/RX regions can indicate shellcode injection or reflective loading, but JIT engines and packers also allocate them.",
		}
		ref := fmt.Sprintf("mdmp:meminfo:%d", reg.Index)
		ev := model.Event{
			Timestamp:       dumpTime,
			EventType:       model.EventMinidumpMemoryRegion,
			PID:             pid,
			ProcessName:     mainProcName,
			FilePath:        evidencePath,
			ArtifactType:    model.ArtifactWindowsMinidump,
			Parser:          parserName,
			Confidence:      0.85,
			SourceReference: ref,
			Extra:           regExtra,
		}
		rawBytes, _ := json.Marshal(reg)
		events = append(events, ev)
		raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawBytes)})
	}

	undated := 0
	for _, ev := range events {
		if ev.Timestamp.IsZero() {
			undated++
		}
	}

	cov := &model.ParseCoverage{
		RecordsRead: len(events),
		Mapped:      len(events),
		Undated:     undated,
		Notes:       notes,
	}
	return parsers.ParseResult{
		Coverage: cov,
		Events:   events,
		Raw:      raws,
	}, nil
}

func readExactAt(r io.ReaderAt, buf []byte, off, fileSize int64) (int, error) {
	if off < 0 || off >= fileSize || int64(len(buf)) > fileSize-off {
		return 0, io.ErrUnexpectedEOF
	}
	n, err := r.ReadAt(buf, off)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, err
	}
	if n < len(buf) {
		return n, io.ErrUnexpectedEOF
	}
	return n, nil
}

func readDirectory(r io.ReaderAt, fileSize int64, hdr mdmpHeader) ([]mdmpDirectory, error) {
	count := int(hdr.NumberOfStreams)
	if count > maxStreams {
		count = maxStreams
	}
	dirBytes := int64(count) * mdmpDirectorySize
	if int64(hdr.StreamDirectoryRva) >= fileSize {
		return nil, ErrInvalidMinidump
	}
	if dirBytes > fileSize-int64(hdr.StreamDirectoryRva) {
		// Clamp to available full directory entries.
		avail := (fileSize - int64(hdr.StreamDirectoryRva)) / mdmpDirectorySize
		if avail <= 0 {
			return nil, ErrInvalidMinidump
		}
		count = int(avail)
		dirBytes = int64(count) * mdmpDirectorySize
	}
	buf := make([]byte, dirBytes)
	if _, err := readExactAt(r, buf, int64(hdr.StreamDirectoryRva), fileSize); err != nil {
		return nil, ErrInvalidMinidump
	}
	dirs := make([]mdmpDirectory, 0, count)
	for i := 0; i < count; i++ {
		off := i * mdmpDirectorySize
		dirs = append(dirs, mdmpDirectory{
			StreamType: binary.LittleEndian.Uint32(buf[off : off+4]),
			DataSize:   binary.LittleEndian.Uint32(buf[off+4 : off+8]),
			Rva:        binary.LittleEndian.Uint32(buf[off+8 : off+12]),
		})
	}
	return dirs, nil
}

func parseSystemInfoStream(r io.ReaderAt, fileSize int64, d mdmpDirectory) (mdmpSystemInfo, bool) {
	if d.DataSize < 20 {
		return mdmpSystemInfo{}, false
	}
	var buf [20]byte
	if _, err := readExactAt(r, buf[:], int64(d.Rva), fileSize); err != nil {
		return mdmpSystemInfo{}, false
	}
	arch := binary.LittleEndian.Uint16(buf[0:2])
	return mdmpSystemInfo{
		Present:               true,
		ProcessorArchitecture: arch,
		ArchName:              formatProcessorArch(arch),
		MajorVersion:          binary.LittleEndian.Uint32(buf[8:12]),
		MinorVersion:          binary.LittleEndian.Uint32(buf[12:16]),
		BuildNumber:           binary.LittleEndian.Uint32(buf[16:20]),
	}, true
}

func formatProcessorArch(arch uint16) string {
	switch arch {
	case 0:
		return "x86"
	case 5:
		return "ARM"
	case 6:
		return "IA64"
	case 9:
		return "x64"
	case 12:
		return "ARM64"
	default:
		return fmt.Sprintf("unknown(%d)", arch)
	}
}

func parseMiscInfoStream(r io.ReaderAt, fileSize int64, d mdmpDirectory) (mdmpMiscInfo, bool) {
	if d.DataSize < 12 {
		return mdmpMiscInfo{}, false
	}
	readLen := 16
	if d.DataSize < 16 {
		readLen = 12
	}
	buf := make([]byte, readLen)
	if _, err := readExactAt(r, buf, int64(d.Rva), fileSize); err != nil {
		return mdmpMiscInfo{}, false
	}
	flags1 := binary.LittleEndian.Uint32(buf[4:8])
	mi := mdmpMiscInfo{Present: true}
	if flags1&miscInfoFlagProcessID != 0 {
		mi.HasProcessID = true
		mi.ProcessID = binary.LittleEndian.Uint32(buf[8:12])
	}
	if readLen >= 16 && flags1&miscInfoFlagProcessTimes != 0 {
		if ts := unixTimeOrZero(binary.LittleEndian.Uint32(buf[12:16])); !ts.IsZero() {
			mi.HasProcessCreate = true
			mi.ProcessCreateTime = ts
		}
	}
	return mi, true
}

func parseThreadListCount(r io.ReaderAt, fileSize int64, d mdmpDirectory) (int, bool) {
	if d.DataSize < 4 {
		return 0, false
	}
	var buf [4]byte
	if _, err := readExactAt(r, buf[:], int64(d.Rva), fileSize); err != nil {
		return 0, false
	}
	return int(binary.LittleEndian.Uint32(buf[0:4])), true
}

func parseModuleListStream(r io.ReaderAt, fileSize int64, d mdmpDirectory) (int, []mdmpModule, bool) {
	if d.DataSize < 4 {
		return 0, nil, false
	}
	var cntBuf [4]byte
	if _, err := readExactAt(r, cntBuf[:], int64(d.Rva), fileSize); err != nil {
		return 0, nil, false
	}
	total := int(binary.LittleEndian.Uint32(cntBuf[0:4]))
	if total <= 0 {
		return 0, nil, false
	}
	availByStream := int((uint64(d.DataSize) - 4) / mdmpModuleRecordSize)
	availByFile := int((fileSize - (int64(d.Rva) + 4)) / mdmpModuleRecordSize)
	limit := total
	if availByStream < limit {
		limit = availByStream
	}
	if availByFile < limit {
		limit = availByFile
	}
	truncated := false
	if limit > maxModulesRead {
		limit = maxModulesRead
		truncated = true
	}
	if limit <= 0 {
		return total, nil, truncated
	}

	rawBuf := make([]byte, limit*mdmpModuleRecordSize)
	if _, err := readExactAt(r, rawBuf, int64(d.Rva)+4, fileSize); err != nil {
		return total, nil, truncated
	}

	mods := make([]mdmpModule, 0, limit)
	for i := 0; i < limit; i++ {
		rec := rawBuf[i*mdmpModuleRecordSize : (i+1)*mdmpModuleRecordSize]
		baseAddr := binary.LittleEndian.Uint64(rec[0:8])
		sizeOfImg := binary.LittleEndian.Uint32(rec[8:12])
		checksum := binary.LittleEndian.Uint32(rec[12:16])
		tds := binary.LittleEndian.Uint32(rec[16:20])
		nameRva := binary.LittleEndian.Uint32(rec[20:24])
		fileVer := parseVSFixedFileInfo(rec)

		modPath := readMinidumpString(r, fileSize, nameRva)
		modName := winBaseName(modPath)
		lowerName := strings.ToLower(modName)
		suspPath := isSuspiciousModulePath(modPath)
		isLSASSCore := lsassCoreModules[lowerName]
		highInterest := isLSASSCore || lowerName == "lsass.exe" || lowerName == "odsole70.dll" || suspPath

		mods = append(mods, mdmpModule{
			Index:           i,
			Name:            modName,
			Path:            modPath,
			BaseOfImage:     baseAddr,
			SizeOfImage:     sizeOfImg,
			CheckSum:        checksum,
			TimeDateStamp:   tds,
			FileVersion:     fileVer,
			SuspiciousPath:  suspPath,
			LSASSCoreModule: isLSASSCore,
			HighInterest:    highInterest,
		})
	}
	return total, mods, truncated
}

func readMinidumpString(r io.ReaderAt, fileSize int64, rva uint32) string {
	if rva == 0 || int64(rva)+4 > fileSize {
		return ""
	}
	var lenBuf [4]byte
	if _, err := readExactAt(r, lenBuf[:], int64(rva), fileSize); err != nil {
		return ""
	}
	byteLen := int64(binary.LittleEndian.Uint32(lenBuf[0:4]))
	if byteLen <= 0 {
		return ""
	}
	if byteLen > maxStringBytes {
		byteLen = maxStringBytes
	}
	if int64(rva)+4+byteLen > fileSize {
		byteLen = fileSize - (int64(rva) + 4)
	}
	// UTF-16LE requires an even byte length.
	byteLen &^= 1
	if byteLen <= 0 {
		return ""
	}
	raw := make([]byte, byteLen)
	if _, err := readExactAt(r, raw, int64(rva)+4, fileSize); err != nil {
		return ""
	}
	u16 := make([]uint16, byteLen/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
	}
	// Strip trailing NUL terminators.
	for len(u16) > 0 && u16[len(u16)-1] == 0 {
		u16 = u16[:len(u16)-1]
	}
	return strings.TrimSpace(string(utf16.Decode(u16)))
}

func parseMemoryInfoListStream(r io.ReaderAt, fileSize int64, d mdmpDirectory) (total int, rwxCount int, anomalies []mdmpMemoryRegion, truncated bool) {
	if d.DataSize < mdmpMemInfoHeaderSize {
		return 0, 0, nil, false
	}
	var hdr [mdmpMemInfoHeaderSize]byte
	if _, err := readExactAt(r, hdr[:], int64(d.Rva), fileSize); err != nil {
		return 0, 0, nil, false
	}
	sizeOfHeader := binary.LittleEndian.Uint32(hdr[0:4])
	sizeOfEntry := binary.LittleEndian.Uint32(hdr[4:8])
	numEntries := binary.LittleEndian.Uint64(hdr[8:16])
	if sizeOfHeader < mdmpMemInfoHeaderSize || sizeOfEntry < mdmpMemInfoEntrySize || numEntries == 0 {
		return 0, 0, nil, false
	}

	entriesStart := int64(d.Rva) + int64(sizeOfHeader)
	if entriesStart >= fileSize {
		return 0, 0, nil, false
	}

	availStream := uint64(0)
	if uint64(d.DataSize) > uint64(sizeOfHeader) {
		availStream = (uint64(d.DataSize) - uint64(sizeOfHeader)) / uint64(sizeOfEntry)
	}
	availFile := uint64(fileSize-entriesStart) / uint64(sizeOfEntry)

	limit := numEntries
	if availStream < limit {
		limit = availStream
	}
	if availFile < limit {
		limit = availFile
	}
	if limit > maxMemRegionsRead {
		limit = maxMemRegionsRead
		truncated = true
	}

	// Report bounded total count (fitting safely in int).
	if numEntries > uint64(1<<30) {
		total = int(limit)
	} else {
		total = int(numEntries)
	}

	var entryBuf [mdmpMemInfoEntrySize]byte
	for i := uint64(0); i < limit; i++ {
		off := entriesStart + int64(i)*int64(sizeOfEntry)
		if _, err := readExactAt(r, entryBuf[:], off, fileSize); err != nil {
			break
		}
		baseAddr := binary.LittleEndian.Uint64(entryBuf[0:8])
		regionSize := binary.LittleEndian.Uint64(entryBuf[24:32])
		state := binary.LittleEndian.Uint32(entryBuf[32:36])
		protect := binary.LittleEndian.Uint32(entryBuf[36:40])
		memType := binary.LittleEndian.Uint32(entryBuf[40:44])

		if state != memCommit || memType != memPrivate {
			continue
		}
		baseProt := protect & 0xFF
		var anomaly string
		switch baseProt {
		case pageExecuteReadWrite:
			anomaly = "private_rwx"
			rwxCount++
		case pageExecuteRead, pageExecute, pageExecuteWriteCopy:
			anomaly = "unbacked_exec"
		default:
			continue
		}
		anomalies = append(anomalies, mdmpMemoryRegion{
			Index:         int(i),
			BaseAddress:   baseAddr,
			RegionSize:    regionSize,
			State:         state,
			Protect:       protect,
			MemoryType:    memType,
			RegionAnomaly: anomaly,
		})
	}
	return total, rwxCount, anomalies, truncated
}

func detectLSASSFingerprint(modules []mdmpModule) (bool, []string) {
	matchedSet := map[string]bool{}
	hasLsasrv := false
	otherAuthCount := 0
	mainIsLsass := len(modules) > 0 && strings.EqualFold(modules[0].Name, "lsass.exe")

	for _, m := range modules {
		lower := strings.ToLower(m.Name)
		if lower == "lsasrv.dll" {
			hasLsasrv = true
			matchedSet[lower] = true
		} else if lsassAuthModules[lower] {
			if !matchedSet[lower] {
				otherAuthCount++
			}
			matchedSet[lower] = true
		}
	}

	match := hasLsasrv && (otherAuthCount >= 2 || mainIsLsass)
	if !match {
		return false, nil
	}
	if mainIsLsass {
		matchedSet["lsass.exe"] = true
	}
	matched := make([]string, 0, len(matchedSet))
	for name := range matchedSet {
		matched = append(matched, name)
	}
	sort.Strings(matched)
	return true, matched
}

func selectModules(modules []mdmpModule, capN int) ([]mdmpModule, int) {
	if len(modules) <= capN {
		out := make([]mdmpModule, 0, len(modules))
		for _, m := range modules {
			if m.HighInterest {
				out = append(out, m)
			}
		}
		for _, m := range modules {
			if !m.HighInterest {
				out = append(out, m)
			}
		}
		return out, 0
	}
	out := make([]mdmpModule, 0, capN)
	for _, m := range modules {
		if m.HighInterest {
			out = append(out, m)
			if len(out) >= capN {
				return out, len(modules) - len(out)
			}
		}
	}
	for _, m := range modules {
		if !m.HighInterest {
			out = append(out, m)
			if len(out) >= capN {
				break
			}
		}
	}
	return out, len(modules) - len(out)
}

func selectMemoryRegions(regions []mdmpMemoryRegion, capN int) ([]mdmpMemoryRegion, int) {
	if len(regions) == 0 {
		return nil, 0
	}
	ordered := make([]mdmpMemoryRegion, 0, len(regions))
	for _, r := range regions {
		if r.RegionAnomaly == "private_rwx" {
			ordered = append(ordered, r)
		}
	}
	for _, r := range regions {
		if r.RegionAnomaly != "private_rwx" {
			ordered = append(ordered, r)
		}
	}
	if len(ordered) <= capN {
		return ordered, 0
	}
	return ordered[:capN], len(ordered) - capN
}

func isSuspiciousModulePath(p string) bool {
	if p == "" {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	for _, frag := range suspiciousModulePathFragments {
		if strings.Contains(norm, frag) {
			return true
		}
	}
	return false
}

func winBaseName(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	norm := strings.ReplaceAll(p, "/", `\`)
	if idx := strings.LastIndexByte(norm, '\\'); idx >= 0 {
		return norm[idx+1:]
	}
	return norm
}

func unixTimeOrZero(sec uint32) time.Time {
	if sec == 0 {
		return time.Time{}
	}
	t := time.Unix(int64(sec), 0).UTC()
	if t.Year() < 1980 || t.Year() > 2100 {
		return time.Time{}
	}
	return t
}

func formatMemState(state uint32) string {
	switch state {
	case 0x1000:
		return "MEM_COMMIT"
	case 0x2000:
		return "MEM_RESERVE"
	case 0x10000:
		return "MEM_FREE"
	default:
		return fmt.Sprintf("0x%x", state)
	}
}

func formatMemType(t uint32) string {
	switch t {
	case 0x20000:
		return "MEM_PRIVATE"
	case 0x40000:
		return "MEM_MAPPED"
	case 0x1000000:
		return "MEM_IMAGE"
	default:
		return fmt.Sprintf("0x%x", t)
	}
}

func formatPageProtect(prot uint32) string {
	base := prot & 0xFF
	var name string
	switch base {
	case 0x01:
		name = "PAGE_NOACCESS"
	case 0x02:
		name = "PAGE_READONLY"
	case 0x04:
		name = "PAGE_READWRITE"
	case 0x08:
		name = "PAGE_WRITECOPY"
	case 0x10:
		name = "PAGE_EXECUTE"
	case 0x20:
		name = "PAGE_EXECUTE_READ"
	case 0x40:
		name = "PAGE_EXECUTE_READWRITE"
	case 0x80:
		name = "PAGE_EXECUTE_WRITECOPY"
	default:
		return fmt.Sprintf("0x%x", prot)
	}
	if prot&0x100 != 0 {
		name += "|PAGE_GUARD"
	}
	return name
}
