package minidump

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

const (
	streamTypeMemoryList   = uint32(5)
	streamTypeException    = uint32(6)
	streamTypeMemory64List = uint32(9)

	mdmpExceptionStreamSize  = 168
	mdmpMemoryDescSize       = 16
	mdmpMemory64HeaderSize   = 16
	mdmpMemory64DescSize     = 16
	mdmpAMD64ContextMinSize  = 256
	mdmpAMD64ContextFlag     = uint32(0x00100000)
	mdmpArchAMD64            = uint16(9)
	vsFixedFileInfoSignature = uint32(0xFEEF04BD)

	maxMemoryListDescriptors = 4096
	stackScanBytes           = 4096
	maxStackFrames           = 24

	statusAccessViolation = uint32(0xC0000005)
)

type mdmpException struct {
	Present                bool     `json:"-"`
	ThreadID               uint32   `json:"exception_thread_id"`
	ExceptionCode          uint32   `json:"exception_code_raw"`
	ExceptionCodeHex       string   `json:"exception_code"`
	ExceptionName          string   `json:"exception_name"`
	ExceptionFlags         uint32   `json:"exception_flags"`
	NestedExceptionRecord  uint64   `json:"nested_exception_record,omitempty"`
	ExceptionAddress       uint64   `json:"exception_address_raw"`
	ExceptionAddressHex    string   `json:"exception_address"`
	NumberParameters       uint32   `json:"number_parameters"`
	ExceptionInformation   []uint64 `json:"exception_information,omitempty"`
	HasAccessViolationInfo bool     `json:"-"`
	AccessType             string   `json:"access_type,omitempty"`
	FaultingTargetAddress  uint64   `json:"-"`
	FaultingTargetHex      string   `json:"faulting_target_address,omitempty"`
	ThreadContextSize      uint32   `json:"-"`
	ThreadContextRva       uint32   `json:"-"`
}

type mdmpAMD64Context struct {
	Present      bool   `json:"-"`
	ContextFlags uint32 `json:"context_flags"`
	Rax          uint64 `json:"rax"`
	Rcx          uint64 `json:"rcx"`
	Rdx          uint64 `json:"rdx"`
	Rbx          uint64 `json:"rbx"`
	Rsp          uint64 `json:"rsp"`
	Rbp          uint64 `json:"rbp"`
	Rsi          uint64 `json:"rsi"`
	Rdi          uint64 `json:"rdi"`
	R8           uint64 `json:"r8"`
	R9           uint64 `json:"r9"`
	R10          uint64 `json:"r10"`
	R11          uint64 `json:"r11"`
	R12          uint64 `json:"r12"`
	R13          uint64 `json:"r13"`
	R14          uint64 `json:"r14"`
	R15          uint64 `json:"r15"`
	Rip          uint64 `json:"rip"`
}

type mdmpStackFrame struct {
	StackOffset string `json:"stack_offset"`
	Address     string `json:"address"`
	Module      string `json:"module"`
	RVA         string `json:"rva"`
	Location    string `json:"location"`
}

type mdmpCrashContext struct {
	Exception          mdmpException
	FaultingModuleIdx  int
	FaultingModule     *mdmpModule
	FaultingModuleRVA  uint64
	ThreadContext      mdmpAMD64Context
	StackFrames        []mdmpStackFrame
	StackScanTruncated bool
}

type exceptionRaw struct {
	Exception             mdmpException     `json:"exception"`
	FaultingModule        string            `json:"faulting_module,omitempty"`
	FaultingModulePath    string            `json:"faulting_module_path,omitempty"`
	FaultingModuleBase    string            `json:"faulting_module_base,omitempty"`
	FaultingModuleRVA     string            `json:"faulting_module_rva,omitempty"`
	FaultingModuleVersion string            `json:"faulting_module_version,omitempty"`
	FaultingLocation      string            `json:"faulting_location,omitempty"`
	ThreadContext         *mdmpAMD64Context `json:"thread_context,omitempty"`
	StackFrames           []mdmpStackFrame  `json:"stack_frames,omitempty"`
	StackFrameCount       int               `json:"stack_frame_count"`
	HasPrivateRWX         bool              `json:"has_private_rwx"`
	PrivateRWXCount       int               `json:"private_rwx_count"`
}

// parseVSFixedFileInfo extracts major.minor.build.revision from the embedded
// 52-byte VS_FIXEDFILEINFO block at offset 24..75 of a 108-byte MINIDUMP_MODULE
// record. Returns empty string when signature is absent or version is zero.
func parseVSFixedFileInfo(rec []byte) string {
	if len(rec) < 40 {
		return ""
	}
	sig := binary.LittleEndian.Uint32(rec[24:28])
	if sig != vsFixedFileInfoSignature {
		return ""
	}
	ms := binary.LittleEndian.Uint32(rec[32:36])
	ls := binary.LittleEndian.Uint32(rec[36:40])
	if ms == 0 && ls == 0 {
		return ""
	}
	major := ms >> 16
	minor := ms & 0xFFFF
	build := ls >> 16
	rev := ls & 0xFFFF
	return fmt.Sprintf("%d.%d.%d.%d", major, minor, build, rev)
}

func formatExceptionCode(code uint32) string {
	switch code {
	case 0xC0000005:
		return "STATUS_ACCESS_VIOLATION"
	case 0xC0000409:
		return "STATUS_STACK_BUFFER_OVERRUN"
	case 0xC0000374:
		return "STATUS_HEAP_CORRUPTION"
	case 0xC000001D:
		return "STATUS_ILLEGAL_INSTRUCTION"
	case 0xC0000096:
		return "STATUS_PRIVILEGED_INSTRUCTION"
	case 0x80000001:
		return "STATUS_GUARD_PAGE_VIOLATION"
	case 0x80000003:
		return "STATUS_BREAKPOINT"
	case 0xC00000FD:
		return "STATUS_STACK_OVERFLOW"
	case 0xC0000094:
		return "STATUS_INTEGER_DIVIDE_BY_ZERO"
	case 0xC0000006:
		return "STATUS_IN_PAGE_ERROR"
	default:
		return fmt.Sprintf("0x%08x", code)
	}
}

func formatAccessViolationType(param0 uint64) string {
	switch param0 {
	case 0:
		return "read"
	case 1:
		return "write"
	case 8:
		return "execute_dep"
	default:
		return fmt.Sprintf("0x%x", param0)
	}
}

func parseExceptionStream(r io.ReaderAt, fileSize int64, d mdmpDirectory) (mdmpException, bool) {
	if d.DataSize < mdmpExceptionStreamSize {
		return mdmpException{}, false
	}
	var buf [mdmpExceptionStreamSize]byte
	if _, err := readExactAt(r, buf[:], int64(d.Rva), fileSize); err != nil {
		return mdmpException{}, false
	}

	threadID := binary.LittleEndian.Uint32(buf[0:4])
	excCode := binary.LittleEndian.Uint32(buf[8:12])
	excFlags := binary.LittleEndian.Uint32(buf[12:16])
	nestedRec := binary.LittleEndian.Uint64(buf[16:24])
	excAddr := binary.LittleEndian.Uint64(buf[24:32])
	numParams := binary.LittleEndian.Uint32(buf[32:36])

	paramCount := int(numParams)
	if paramCount > 15 {
		paramCount = 15
	}
	var params []uint64
	if paramCount > 0 {
		params = make([]uint64, paramCount)
		for i := 0; i < paramCount; i++ {
			off := 40 + i*8
			params[i] = binary.LittleEndian.Uint64(buf[off : off+8])
		}
	}

	ctxSize := binary.LittleEndian.Uint32(buf[160:164])
	ctxRva := binary.LittleEndian.Uint32(buf[164:168])

	exc := mdmpException{
		Present:               true,
		ThreadID:              threadID,
		ExceptionCode:         excCode,
		ExceptionCodeHex:      fmt.Sprintf("0x%08x", excCode),
		ExceptionName:         formatExceptionCode(excCode),
		ExceptionFlags:        excFlags,
		NestedExceptionRecord: nestedRec,
		ExceptionAddress:      excAddr,
		ExceptionAddressHex:   fmt.Sprintf("0x%016x", excAddr),
		NumberParameters:      numParams,
		ExceptionInformation:  params,
		ThreadContextSize:     ctxSize,
		ThreadContextRva:      ctxRva,
	}

	if excCode == statusAccessViolation && len(params) >= 2 {
		exc.HasAccessViolationInfo = true
		exc.AccessType = formatAccessViolationType(params[0])
		exc.FaultingTargetAddress = params[1]
		exc.FaultingTargetHex = fmt.Sprintf("0x%016x", params[1])
	}

	return exc, true
}

func parseAMD64ThreadContext(r io.ReaderAt, fileSize int64, dataSize, rva uint32, sysInfo mdmpSystemInfo) (mdmpAMD64Context, bool) {
	if dataSize < mdmpAMD64ContextMinSize || rva < mdmpHeaderSize || int64(rva) >= fileSize {
		return mdmpAMD64Context{}, false
	}
	if sysInfo.Present && sysInfo.ProcessorArchitecture != mdmpArchAMD64 {
		return mdmpAMD64Context{}, false
	}
	var buf [mdmpAMD64ContextMinSize]byte
	if _, err := readExactAt(r, buf[:], int64(rva), fileSize); err != nil {
		return mdmpAMD64Context{}, false
	}
	flags := binary.LittleEndian.Uint32(buf[0x30:0x34])
	if (!sysInfo.Present || sysInfo.ProcessorArchitecture != mdmpArchAMD64) && flags&mdmpAMD64ContextFlag == 0 {
		return mdmpAMD64Context{}, false
	}
	return mdmpAMD64Context{
		Present:      true,
		ContextFlags: flags,
		Rax:          binary.LittleEndian.Uint64(buf[0x78:0x80]),
		Rcx:          binary.LittleEndian.Uint64(buf[0x80:0x88]),
		Rdx:          binary.LittleEndian.Uint64(buf[0x88:0x90]),
		Rbx:          binary.LittleEndian.Uint64(buf[0x90:0x98]),
		Rsp:          binary.LittleEndian.Uint64(buf[0x98:0xA0]),
		Rbp:          binary.LittleEndian.Uint64(buf[0xA0:0xA8]),
		Rsi:          binary.LittleEndian.Uint64(buf[0xA8:0xB0]),
		Rdi:          binary.LittleEndian.Uint64(buf[0xB0:0xB8]),
		R8:           binary.LittleEndian.Uint64(buf[0xB8:0xC0]),
		R9:           binary.LittleEndian.Uint64(buf[0xC0:0xC8]),
		R10:          binary.LittleEndian.Uint64(buf[0xC8:0xD0]),
		R11:          binary.LittleEndian.Uint64(buf[0xD0:0xD8]),
		R12:          binary.LittleEndian.Uint64(buf[0xD8:0xE0]),
		R13:          binary.LittleEndian.Uint64(buf[0xE0:0xE8]),
		R14:          binary.LittleEndian.Uint64(buf[0xE8:0xF0]),
		R15:          binary.LittleEndian.Uint64(buf[0xF0:0xF8]),
		Rip:          binary.LittleEndian.Uint64(buf[0xF8:0x100]),
	}, true
}

func findModuleForAddress(modules []mdmpModule, addr uint64) (int, *mdmpModule) {
	for i := range modules {
		m := &modules[i]
		if m.SizeOfImage == 0 {
			continue
		}
		if addr >= m.BaseOfImage && addr-m.BaseOfImage < uint64(m.SizeOfImage) {
			return i, m
		}
	}
	return -1, nil
}

// scanStackReturnAddresses inspects only the memory descriptors overlapping
// [rsp, rsp+4096) from MemoryListStream (type 5) and/or Memory64ListStream
// (type 9), never loading full dump memory, and collects up to 24 deduplicated
// candidate module+0xRVA return addresses from 8-byte aligned QWORD slots.
func scanStackReturnAddresses(
	r io.ReaderAt,
	fileSize int64,
	rsp uint64,
	modules []mdmpModule,
	memListDir *mdmpDirectory,
	mem64ListDir *mdmpDirectory,
) ([]mdmpStackFrame, bool) {
	if rsp == 0 || len(modules) == 0 || (memListDir == nil && mem64ListDir == nil) {
		return nil, false
	}

	scanStart := rsp
	scanEnd := uint64(math.MaxUint64)
	if rsp <= math.MaxUint64-stackScanBytes {
		scanEnd = rsp + stackScanBytes
	}

	var stackBuf [stackScanBytes]byte
	var stackValid [stackScanBytes]bool
	var anyValid bool

	copyOverlap := func(rangeStart, rangeSize, rangeFileOff uint64) {
		if rangeSize == 0 || rangeFileOff < mdmpHeaderSize {
			return
		}
		rangeEnd := uint64(math.MaxUint64)
		if rangeSize <= math.MaxUint64-rangeStart {
			rangeEnd = rangeStart + rangeSize
		}
		if rangeEnd <= scanStart || rangeStart >= scanEnd {
			return
		}
		overlapStart := scanStart
		if rangeStart > overlapStart {
			overlapStart = rangeStart
		}
		overlapEnd := scanEnd
		if rangeEnd < overlapEnd {
			overlapEnd = rangeEnd
		}
		if overlapStart >= overlapEnd {
			return
		}
		copyLen := overlapEnd - overlapStart
		delta := overlapStart - rangeStart
		if delta > math.MaxUint64-rangeFileOff {
			return
		}
		fileOff := rangeFileOff + delta
		if fileOff >= uint64(fileSize) {
			return
		}
		if avail := uint64(fileSize) - fileOff; copyLen > avail {
			copyLen = avail
		}
		if copyLen == 0 {
			return
		}
		tmp := make([]byte, copyLen)
		if _, err := readExactAt(r, tmp, int64(fileOff), fileSize); err != nil {
			return
		}
		dstStart := overlapStart - scanStart
		for i := uint64(0); i < copyLen; i++ {
			idx := dstStart + i
			if !stackValid[idx] {
				stackBuf[idx] = tmp[i]
				stackValid[idx] = true
				anyValid = true
			}
		}
	}

	truncated := false

	if memListDir != nil && memListDir.DataSize >= 4 && int64(memListDir.Rva)+4 <= fileSize {
		var cntBuf [4]byte
		if _, err := readExactAt(r, cntBuf[:], int64(memListDir.Rva), fileSize); err == nil {
			numRanges := uint64(binary.LittleEndian.Uint32(cntBuf[0:4]))
			availStream := (uint64(memListDir.DataSize) - 4) / mdmpMemoryDescSize
			availFile := uint64(fileSize-(int64(memListDir.Rva)+4)) / mdmpMemoryDescSize
			limit := numRanges
			if availStream < limit {
				limit = availStream
			}
			if availFile < limit {
				limit = availFile
			}
			if limit > maxMemoryListDescriptors {
				limit = maxMemoryListDescriptors
				truncated = true
			}
			if limit > 0 {
				descBuf := make([]byte, limit*mdmpMemoryDescSize)
				if _, err := readExactAt(r, descBuf, int64(memListDir.Rva)+4, fileSize); err == nil {
					for i := uint64(0); i < limit; i++ {
						off := i * mdmpMemoryDescSize
						start := binary.LittleEndian.Uint64(descBuf[off : off+8])
						size := uint64(binary.LittleEndian.Uint32(descBuf[off+8 : off+12]))
						rva := uint64(binary.LittleEndian.Uint32(descBuf[off+12 : off+16]))
						copyOverlap(start, size, rva)
					}
				}
			}
		}
	}

	if mem64ListDir != nil && mem64ListDir.DataSize >= mdmpMemory64HeaderSize && int64(mem64ListDir.Rva)+mdmpMemory64HeaderSize <= fileSize {
		var hdrBuf [mdmpMemory64HeaderSize]byte
		if _, err := readExactAt(r, hdrBuf[:], int64(mem64ListDir.Rva), fileSize); err == nil {
			numRanges := binary.LittleEndian.Uint64(hdrBuf[0:8])
			baseRva := binary.LittleEndian.Uint64(hdrBuf[8:16])
			availStream := (uint64(mem64ListDir.DataSize) - mdmpMemory64HeaderSize) / mdmpMemory64DescSize
			availFile := uint64(fileSize-(int64(mem64ListDir.Rva)+mdmpMemory64HeaderSize)) / mdmpMemory64DescSize
			limit := numRanges
			if availStream < limit {
				limit = availStream
			}
			if availFile < limit {
				limit = availFile
			}
			if limit > maxMemoryListDescriptors {
				limit = maxMemoryListDescriptors
				truncated = true
			}
			if limit > 0 {
				descBuf := make([]byte, limit*mdmpMemory64DescSize)
				if _, err := readExactAt(r, descBuf, int64(mem64ListDir.Rva)+mdmpMemory64HeaderSize, fileSize); err == nil {
					curRva := baseRva
					for i := uint64(0); i < limit; i++ {
						off := i * mdmpMemory64DescSize
						start := binary.LittleEndian.Uint64(descBuf[off : off+8])
						size := binary.LittleEndian.Uint64(descBuf[off+8 : off+16])
						copyOverlap(start, size, curRva)
						if size > math.MaxUint64-curRva {
							break
						}
						curRva += size
					}
				}
			}
		}
	}

	if !anyValid {
		return nil, truncated
	}

	startOff := uint64(0)
	if rem := rsp % 8; rem != 0 {
		startOff = 8 - rem
	}

	frames := make([]mdmpStackFrame, 0, maxStackFrames)
	for off := startOff; off+8 <= stackScanBytes; off += 8 {
		validSlot := true
		for b := uint64(0); b < 8; b++ {
			if !stackValid[off+b] {
				validSlot = false
				break
			}
		}
		if !validSlot {
			continue
		}
		val := binary.LittleEndian.Uint64(stackBuf[off : off+8])
		_, mod := findModuleForAddress(modules, val)
		if mod == nil {
			continue
		}
		rva := val - mod.BaseOfImage
		loc := fmt.Sprintf("%s+0x%x", mod.Name, rva)
		if len(frames) > 0 && frames[len(frames)-1].Location == loc {
			continue
		}
		frames = append(frames, mdmpStackFrame{
			StackOffset: fmt.Sprintf("rsp+0x%x", off),
			Address:     fmt.Sprintf("0x%016x", val),
			Module:      mod.Name,
			RVA:         fmt.Sprintf("0x%x", rva),
			Location:    loc,
		})
		if len(frames) >= maxStackFrames {
			break
		}
	}

	return frames, truncated
}

func resolveCrashContext(
	r io.ReaderAt,
	fileSize int64,
	excDir *mdmpDirectory,
	memListDir *mdmpDirectory,
	mem64ListDir *mdmpDirectory,
	sysInfo mdmpSystemInfo,
	modules []mdmpModule,
) (mdmpCrashContext, bool) {
	if excDir == nil {
		return mdmpCrashContext{}, false
	}
	exc, ok := parseExceptionStream(r, fileSize, *excDir)
	if !ok {
		return mdmpCrashContext{}, false
	}

	cc := mdmpCrashContext{
		Exception:         exc,
		FaultingModuleIdx: -1,
	}

	if idx, mod := findModuleForAddress(modules, exc.ExceptionAddress); mod != nil {
		cc.FaultingModuleIdx = idx
		cc.FaultingModule = mod
		cc.FaultingModuleRVA = exc.ExceptionAddress - mod.BaseOfImage
	}

	if ctx, ok := parseAMD64ThreadContext(r, fileSize, exc.ThreadContextSize, exc.ThreadContextRva, sysInfo); ok {
		cc.ThreadContext = ctx
		frames, trunc := scanStackReturnAddresses(r, fileSize, ctx.Rsp, modules, memListDir, mem64ListDir)
		cc.StackFrames = frames
		cc.StackScanTruncated = trunc
	}

	return cc, true
}

func buildExceptionEvent(
	cc mdmpCrashContext,
	dumpTime time.Time,
	pid int64,
	mainProcName string,
	mainProcPath string,
	evidencePath string,
	rwxRegionCount int,
) (model.Event, model.RawEvidence) {
	exc := cc.Exception
	extra := map[string]string{
		"exception_code":      exc.ExceptionCodeHex,
		"exception_name":      exc.ExceptionName,
		"exception_thread_id": strconv.FormatUint(uint64(exc.ThreadID), 10),
		"exception_address":   exc.ExceptionAddressHex,
		"stack_frame_count":   strconv.Itoa(len(cc.StackFrames)),
		"has_private_rwx":     strconv.FormatBool(rwxRegionCount > 0),
		"private_rwx_count":   strconv.Itoa(rwxRegionCount),
		"claim_note":          "Crash exception record, CPU thread context, and bounded raw stack return-address candidates extracted directly from Windows Minidump streams. Raw stack QWORD matches into loaded modules are heuristic return-address candidates without unwind metadata or symbols.",
	}

	if exc.HasAccessViolationInfo {
		extra["access_type"] = exc.AccessType
		extra["faulting_target_address"] = exc.FaultingTargetHex
	}

	eRaw := exceptionRaw{
		Exception:       exc,
		StackFrames:     cc.StackFrames,
		StackFrameCount: len(cc.StackFrames),
		HasPrivateRWX:   rwxRegionCount > 0,
		PrivateRWXCount: rwxRegionCount,
	}

	var faultLoc string
	if cc.FaultingModule != nil {
		mod := cc.FaultingModule
		rvaHex := fmt.Sprintf("0x%x", cc.FaultingModuleRVA)
		baseHex := fmt.Sprintf("0x%016x", mod.BaseOfImage)
		faultLoc = fmt.Sprintf("%s+%s", mod.Name, rvaHex)

		extra["faulting_module"] = mod.Name
		extra["faulting_module_path"] = mod.Path
		extra["faulting_module_base"] = baseHex
		extra["faulting_module_rva"] = rvaHex
		extra["faulting_location"] = faultLoc
		if mod.FileVersion != "" {
			extra["faulting_module_version"] = mod.FileVersion
		}

		eRaw.FaultingModule = mod.Name
		eRaw.FaultingModulePath = mod.Path
		eRaw.FaultingModuleBase = baseHex
		eRaw.FaultingModuleRVA = rvaHex
		eRaw.FaultingModuleVersion = mod.FileVersion
		eRaw.FaultingLocation = faultLoc
	}

	if cc.ThreadContext.Present {
		tc := cc.ThreadContext
		extra["reg_rip"] = fmt.Sprintf("0x%016x", tc.Rip)
		extra["reg_rsp"] = fmt.Sprintf("0x%016x", tc.Rsp)
		extra["reg_rbp"] = fmt.Sprintf("0x%016x", tc.Rbp)
		extra["reg_rax"] = fmt.Sprintf("0x%016x", tc.Rax)
		extra["reg_rcx"] = fmt.Sprintf("0x%016x", tc.Rcx)
		extra["reg_rdx"] = fmt.Sprintf("0x%016x", tc.Rdx)
		extra["reg_rbx"] = fmt.Sprintf("0x%016x", tc.Rbx)
		extra["reg_rsi"] = fmt.Sprintf("0x%016x", tc.Rsi)
		extra["reg_rdi"] = fmt.Sprintf("0x%016x", tc.Rdi)
		tcCopy := tc
		eRaw.ThreadContext = &tcCopy
	}

	if len(cc.StackFrames) > 0 {
		locs := make([]string, len(cc.StackFrames))
		for i, sf := range cc.StackFrames {
			locs[i] = sf.Location
		}
		extra["stack_frames"] = strings.Join(locs, ",")
	}

	// Build concise forensic summary string.
	var sb strings.Builder
	sb.WriteString(exc.ExceptionName)
	sb.WriteString(" (")
	sb.WriteString(exc.ExceptionCodeHex)
	sb.WriteString(")")
	if exc.HasAccessViolationInfo {
		sb.WriteString(" ")
		sb.WriteString(exc.AccessType)
		sb.WriteString(" at ")
		sb.WriteString(exc.FaultingTargetHex)
	}
	if faultLoc != "" {
		sb.WriteString(" in ")
		sb.WriteString(faultLoc)
		if cc.FaultingModule.FileVersion != "" {
			sb.WriteString(" (")
			sb.WriteString(cc.FaultingModule.FileVersion)
			sb.WriteString(")")
		}
	} else {
		sb.WriteString(" at ")
		sb.WriteString(exc.ExceptionAddressHex)
	}
	extra["summary"] = sb.String()

	const ref = "mdmp:exception"
	ev := model.Event{
		Timestamp:       dumpTime,
		EventType:       model.EventMinidumpException,
		PID:             pid,
		ProcessName:     mainProcName,
		ProcessPath:     mainProcPath,
		FilePath:        evidencePath,
		ArtifactType:    model.ArtifactWindowsMinidump,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: ref,
		Extra:           extra,
	}
	rawBytes, _ := json.Marshal(eRaw)
	rawEv := model.RawEvidence{
		SourceReference: ref,
		Raw:             string(rawBytes),
	}
	return ev, rawEv
}
