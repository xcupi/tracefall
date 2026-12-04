package minidump

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

type synthModule struct {
	Path        string
	Base        uint64
	Size        uint32
	CheckSum    uint32
	TimeStamp   uint32
	HasVersion  bool
	FileVersion [4]uint16
}

type synthMemRegion struct {
	Base    uint64
	Size    uint64
	State   uint32
	Protect uint32
	Type    uint32
}

type synthAMD64Context struct {
	ContextFlags uint32
	Rax          uint64
	Rcx          uint64
	Rdx          uint64
	Rbx          uint64
	Rsp          uint64
	Rbp          uint64
	Rsi          uint64
	Rdi          uint64
	Rip          uint64
}

type synthException struct {
	ThreadID       uint32
	Code           uint32
	Flags          uint32
	Address        uint64
	Params         []uint64
	Context        *synthAMD64Context
	TruncatedBytes int // if > 0, emit only this many bytes for ExceptionStream
}

type synthMemoryRange struct {
	Start uint64
	Data  []byte
}

type synthMDMP struct {
	TimeDateStamp     uint32
	Arch              uint16
	SkipSystemInfo    bool
	OSMajor           uint32
	OSMinor           uint32
	OSBuild           uint32
	HasMisc           bool
	PID               uint32
	CreateTime        uint32
	Threads           uint32
	Modules           []synthModule
	Regions           []synthMemRegion
	Exception         *synthException
	PutExceptionFirst bool
	MemoryRanges      []synthMemoryRange
	Memory64Ranges    []synthMemoryRange
}

func buildSyntheticMDMP(spec synthMDMP) []byte {
	// Build streams in order and compute offsets cleanly.
	type streamBlob struct {
		streamType uint32
		data       []byte
	}
	var streams []streamBlob

	excStreamIdx := -1
	addExceptionStream := func() {
		if spec.Exception == nil {
			return
		}
		excBuf := make([]byte, mdmpExceptionStreamSize)
		binary.LittleEndian.PutUint32(excBuf[0:4], spec.Exception.ThreadID)
		binary.LittleEndian.PutUint32(excBuf[8:12], spec.Exception.Code)
		binary.LittleEndian.PutUint32(excBuf[12:16], spec.Exception.Flags)
		binary.LittleEndian.PutUint64(excBuf[24:32], spec.Exception.Address)
		binary.LittleEndian.PutUint32(excBuf[32:36], uint32(len(spec.Exception.Params)))
		for i, p := range spec.Exception.Params {
			if i >= 15 {
				break
			}
			binary.LittleEndian.PutUint64(excBuf[40+i*8:48+i*8], p)
		}
		if spec.Exception.TruncatedBytes > 0 && spec.Exception.TruncatedBytes < len(excBuf) {
			excBuf = excBuf[:spec.Exception.TruncatedBytes]
		}
		excStreamIdx = len(streams)
		streams = append(streams, streamBlob{streamType: streamTypeException, data: excBuf})
	}

	if spec.PutExceptionFirst {
		addExceptionStream()
	}

	// SystemInfoStream (type 7)
	if !spec.SkipSystemInfo {
		sysBuf := make([]byte, 56)
		binary.LittleEndian.PutUint16(sysBuf[0:2], spec.Arch)
		binary.LittleEndian.PutUint32(sysBuf[8:12], spec.OSMajor)
		binary.LittleEndian.PutUint32(sysBuf[12:16], spec.OSMinor)
		binary.LittleEndian.PutUint32(sysBuf[16:20], spec.OSBuild)
		streams = append(streams, streamBlob{streamType: streamTypeSystemInfo, data: sysBuf})
	}

	// MiscInfoStream (type 15)
	if spec.HasMisc {
		miscBuf := make([]byte, 24)
		binary.LittleEndian.PutUint32(miscBuf[0:4], 24)
		flags := miscInfoFlagProcessID
		if spec.CreateTime != 0 {
			flags |= miscInfoFlagProcessTimes
		}
		binary.LittleEndian.PutUint32(miscBuf[4:8], flags)
		binary.LittleEndian.PutUint32(miscBuf[8:12], spec.PID)
		binary.LittleEndian.PutUint32(miscBuf[12:16], spec.CreateTime)
		streams = append(streams, streamBlob{streamType: streamTypeMiscInfo, data: miscBuf})
	}

	// ThreadListStream (type 3)
	if spec.Threads > 0 {
		thrBuf := make([]byte, 4)
		binary.LittleEndian.PutUint32(thrBuf[0:4], spec.Threads)
		streams = append(streams, streamBlob{streamType: streamTypeThreadList, data: thrBuf})
	}

	// MemoryInfoListStream (type 16)
	if len(spec.Regions) > 0 {
		memBuf := make([]byte, mdmpMemInfoHeaderSize+len(spec.Regions)*mdmpMemInfoEntrySize)
		binary.LittleEndian.PutUint32(memBuf[0:4], mdmpMemInfoHeaderSize)
		binary.LittleEndian.PutUint32(memBuf[4:8], mdmpMemInfoEntrySize)
		binary.LittleEndian.PutUint64(memBuf[8:16], uint64(len(spec.Regions)))
		for i, reg := range spec.Regions {
			off := mdmpMemInfoHeaderSize + i*mdmpMemInfoEntrySize
			binary.LittleEndian.PutUint64(memBuf[off:off+8], reg.Base)
			binary.LittleEndian.PutUint64(memBuf[off+8:off+16], reg.Base)
			binary.LittleEndian.PutUint32(memBuf[off+16:off+20], reg.Protect)
			binary.LittleEndian.PutUint64(memBuf[off+24:off+32], reg.Size)
			binary.LittleEndian.PutUint32(memBuf[off+32:off+36], reg.State)
			binary.LittleEndian.PutUint32(memBuf[off+36:off+40], reg.Protect)
			binary.LittleEndian.PutUint32(memBuf[off+40:off+44], reg.Type)
		}
		streams = append(streams, streamBlob{streamType: streamTypeMemoryInfoList, data: memBuf})
	}

	// Reserve space for ModuleListStream if present (we patch name RVAs after string pool offset is known).
	modStreamIdx := -1
	if len(spec.Modules) > 0 {
		modBuf := make([]byte, 4+len(spec.Modules)*mdmpModuleRecordSize)
		binary.LittleEndian.PutUint32(modBuf[0:4], uint32(len(spec.Modules)))
		modStreamIdx = len(streams)
		streams = append(streams, streamBlob{streamType: streamTypeModuleList, data: modBuf})
	}

	// Reserve space for MemoryListStream (type 5) if present.
	memListStreamIdx := -1
	if len(spec.MemoryRanges) > 0 {
		mlBuf := make([]byte, 4+len(spec.MemoryRanges)*mdmpMemoryDescSize)
		binary.LittleEndian.PutUint32(mlBuf[0:4], uint32(len(spec.MemoryRanges)))
		memListStreamIdx = len(streams)
		streams = append(streams, streamBlob{streamType: streamTypeMemoryList, data: mlBuf})
	}

	// Reserve space for Memory64ListStream (type 9) if present.
	mem64ListStreamIdx := -1
	if len(spec.Memory64Ranges) > 0 {
		m64Buf := make([]byte, mdmpMemory64HeaderSize+len(spec.Memory64Ranges)*mdmpMemory64DescSize)
		binary.LittleEndian.PutUint64(m64Buf[0:8], uint64(len(spec.Memory64Ranges)))
		mem64ListStreamIdx = len(streams)
		streams = append(streams, streamBlob{streamType: streamTypeMemory64List, data: m64Buf})
	}

	if !spec.PutExceptionFirst {
		addExceptionStream()
	}

	dirRva := uint32(mdmpHeaderSize)
	dataStart := dirRva + uint32(len(streams)*mdmpDirectorySize)

	streamRVAs := make([]uint32, len(streams))
	cur := dataStart
	for i, s := range streams {
		streamRVAs[i] = cur
		cur += uint32(len(s.data))
	}

	// Append auxiliary blobs (strings, thread context, memory payloads) after streams.
	var auxPool bytes.Buffer
	if modStreamIdx >= 0 {
		modBuf := streams[modStreamIdx].data
		for i, m := range spec.Modules {
			nameRva := cur + uint32(auxPool.Len())
			u16 := utf16.Encode([]rune(m.Path))
			byteLen := uint32(len(u16) * 2)
			var lb [4]byte
			binary.LittleEndian.PutUint32(lb[:], byteLen)
			auxPool.Write(lb[:])
			for _, cu := range u16 {
				var cb [2]byte
				binary.LittleEndian.PutUint16(cb[:], cu)
				auxPool.Write(cb[:])
			}
			// NUL terminator
			auxPool.Write([]byte{0, 0})

			rec := modBuf[4+i*mdmpModuleRecordSize : 4+(i+1)*mdmpModuleRecordSize]
			binary.LittleEndian.PutUint64(rec[0:8], m.Base)
			binary.LittleEndian.PutUint32(rec[8:12], m.Size)
			binary.LittleEndian.PutUint32(rec[12:16], m.CheckSum)
			binary.LittleEndian.PutUint32(rec[16:20], m.TimeStamp)
			binary.LittleEndian.PutUint32(rec[20:24], nameRva)
			if m.HasVersion {
				binary.LittleEndian.PutUint32(rec[24:28], vsFixedFileInfoSignature)
				binary.LittleEndian.PutUint32(rec[28:32], 0x00010000)
				ms := (uint32(m.FileVersion[0]) << 16) | uint32(m.FileVersion[1])
				ls := (uint32(m.FileVersion[2]) << 16) | uint32(m.FileVersion[3])
				binary.LittleEndian.PutUint32(rec[32:36], ms)
				binary.LittleEndian.PutUint32(rec[36:40], ls)
			}
		}
	}

	// Write AMD64 ThreadContext into auxPool and patch ExceptionStream.
	if excStreamIdx >= 0 && spec.Exception != nil && spec.Exception.Context != nil && len(streams[excStreamIdx].data) >= mdmpExceptionStreamSize {
		ctxRva := cur + uint32(auxPool.Len())
		ctxBuf := make([]byte, 1232) // Windows AMD64 CONTEXT size
		c := spec.Exception.Context
		binary.LittleEndian.PutUint32(ctxBuf[0x30:0x34], c.ContextFlags)
		binary.LittleEndian.PutUint64(ctxBuf[0x78:0x80], c.Rax)
		binary.LittleEndian.PutUint64(ctxBuf[0x80:0x88], c.Rcx)
		binary.LittleEndian.PutUint64(ctxBuf[0x88:0x90], c.Rdx)
		binary.LittleEndian.PutUint64(ctxBuf[0x90:0x98], c.Rbx)
		binary.LittleEndian.PutUint64(ctxBuf[0x98:0xA0], c.Rsp)
		binary.LittleEndian.PutUint64(ctxBuf[0xA0:0xA8], c.Rbp)
		binary.LittleEndian.PutUint64(ctxBuf[0xA8:0xB0], c.Rsi)
		binary.LittleEndian.PutUint64(ctxBuf[0xB0:0xB8], c.Rdi)
		binary.LittleEndian.PutUint64(ctxBuf[0xF8:0x100], c.Rip)
		auxPool.Write(ctxBuf)

		excBuf := streams[excStreamIdx].data
		binary.LittleEndian.PutUint32(excBuf[160:164], uint32(len(ctxBuf)))
		binary.LittleEndian.PutUint32(excBuf[164:168], ctxRva)
	}

	// Write MemoryListStream payloads and patch descriptors.
	if memListStreamIdx >= 0 {
		mlBuf := streams[memListStreamIdx].data
		for i, mr := range spec.MemoryRanges {
			dataRva := cur + uint32(auxPool.Len())
			auxPool.Write(mr.Data)
			desc := mlBuf[4+i*mdmpMemoryDescSize : 4+(i+1)*mdmpMemoryDescSize]
			binary.LittleEndian.PutUint64(desc[0:8], mr.Start)
			binary.LittleEndian.PutUint32(desc[8:12], uint32(len(mr.Data)))
			binary.LittleEndian.PutUint32(desc[12:16], dataRva)
		}
	}

	// Write Memory64ListStream payloads contiguously and patch header/descriptors.
	if mem64ListStreamIdx >= 0 {
		m64Buf := streams[mem64ListStreamIdx].data
		baseRva := uint64(cur) + uint64(auxPool.Len())
		binary.LittleEndian.PutUint64(m64Buf[8:16], baseRva)
		for i, mr := range spec.Memory64Ranges {
			auxPool.Write(mr.Data)
			desc := m64Buf[mdmpMemory64HeaderSize+i*mdmpMemory64DescSize : mdmpMemory64HeaderSize+(i+1)*mdmpMemory64DescSize]
			binary.LittleEndian.PutUint64(desc[0:8], mr.Start)
			binary.LittleEndian.PutUint64(desc[8:16], uint64(len(mr.Data)))
		}
	}

	var out bytes.Buffer
	// Header (32 bytes)
	hdr := make([]byte, mdmpHeaderSize)
	binary.LittleEndian.PutUint32(hdr[0:4], mdmpMagic)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(mdmpStandardVersion)|(0x61b1<<16))
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(streams)))
	binary.LittleEndian.PutUint32(hdr[12:16], dirRva)
	binary.LittleEndian.PutUint32(hdr[20:24], spec.TimeDateStamp)
	out.Write(hdr)

	// Directory
	for i, s := range streams {
		var dir [mdmpDirectorySize]byte
		binary.LittleEndian.PutUint32(dir[0:4], s.streamType)
		binary.LittleEndian.PutUint32(dir[4:8], uint32(len(s.data)))
		binary.LittleEndian.PutUint32(dir[8:12], streamRVAs[i])
		out.Write(dir[:])
	}
	// Stream payloads
	for _, s := range streams {
		out.Write(s.data)
	}
	// Auxiliary payloads (strings, contexts, memory ranges)
	out.Write(auxPool.Bytes())
	return out.Bytes()
}

func TestDetectAndContentConfirmation(t *testing.T) {
	p := New()

	for _, rel := range []string{"dumps/lsass.dmp", "C/Windows/Minidump/crash.MDMP", "capture.hdmp"} {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}
	for _, rel := range []string{"memory.raw", "pagefile.sys", "notes.txt"} {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	valid := buildSyntheticMDMP(synthMDMP{Arch: 9, OSMajor: 10, OSBuild: 19045})
	if !p.ConfirmContent(valid[:64]) || !p.DetectContent(valid[:64]) {
		t.Fatal("valid MDMP header was rejected")
	}

	// Must reject full crash dumps (PAGEDUMP / PAGEDU64) and text files.
	rejects := [][]byte{
		[]byte("PAGEDUMP" + strings.Repeat("\x00", 64)),
		[]byte("PAGEDU64" + strings.Repeat("\x00", 64)),
		[]byte("plain text crash dump notes\n" + strings.Repeat("A", 64)),
		[]byte("MDMP\x00\x00\x00\x00\x01\x00\x00\x00\x20\x00\x00\x00" + strings.Repeat("\x00", 16)), // bad version
		[]byte("MDMP\x93\xa7\x00\x00\x00\x00\x00\x00\x20\x00\x00\x00" + strings.Repeat("\x00", 16)), // 0 streams
		[]byte("MDMP\x93\xa7\x00\x00\x01\x01\x00\x00\x20\x00\x00\x00" + strings.Repeat("\x00", 16)), // 257 streams
		[]byte("MDMP\x93\xa7"), // too short
	}
	for i, hdr := range rejects {
		if p.ConfirmContent(hdr) || p.DetectContent(hdr) {
			t.Errorf("reject[%d] was accepted as MDMP", i)
		}
	}
}

func TestParse_LSASSDumpAndAnomalousRegions(t *testing.T) {
	dumpTS := time.Date(2026, 3, 15, 14, 22, 10, 0, time.UTC)
	createTS := time.Date(2026, 3, 14, 8, 0, 0, 0, time.UTC)

	raw := buildSyntheticMDMP(synthMDMP{
		TimeDateStamp: uint32(dumpTS.Unix()),
		Arch:          9, // x64
		OSMajor:       10,
		OSMinor:       0,
		OSBuild:       19045,
		HasMisc:       true,
		PID:           684,
		CreateTime:    uint32(createTS.Unix()),
		Threads:       14,
		Modules: []synthModule{
			{Path: `C:\Windows\System32\lsass.exe`, Base: 0x7ff610000000, Size: 0x18000, CheckSum: 0x11223344, TimeStamp: uint32(createTS.Unix())},
			{Path: `C:\Windows\System32\lsasrv.dll`, Base: 0x7ff920000000, Size: 0x190000, CheckSum: 0x22334455},
			{Path: `C:\Windows\System32\msv1_0.dll`, Base: 0x7ff921000000, Size: 0x80000},
			{Path: `C:\Windows\System32\kerberos.dll`, Base: 0x7ff922000000, Size: 0x110000},
			{Path: `C:\Windows\System32\wdigest.dll`, Base: 0x7ff923000000, Size: 0x45000},
			{Path: `C:\Users\Public\Temp\synthetic_inject.dll`, Base: 0x7ff999000000, Size: 0x12000},
		},
		Regions: []synthMemRegion{
			// Benign image region — should NOT emit region event.
			{Base: 0x7ff610000000, Size: 0x10000, State: memCommit, Protect: pageExecuteRead, Type: 0x1000000},
			// Benign private RW heap — should NOT emit region event.
			{Base: 0x000001a00000, Size: 0x4000, State: memCommit, Protect: 0x04, Type: memPrivate},
			// Anomalous private RWX region — MUST emit as private_rwx.
			{Base: 0x000002b00000, Size: 0x8000, State: memCommit, Protect: pageExecuteReadWrite, Type: memPrivate},
			// Anomalous private RX region — MUST emit as unbacked_exec.
			{Base: 0x000003c00000, Size: 0x5000, State: memCommit, Protect: pageExecuteRead, Type: memPrivate},
		},
	})

	path := filepath.Join(t.TempDir(), "renamed_capture.dmp")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "Dumps/renamed_capture.dmp"})
	if err != nil {
		t.Fatalf("ParseWithContext error: %v", err)
	}
	if len(res.Events) != len(res.Raw) {
		t.Fatalf("event/raw mismatch: %d vs %d", len(res.Events), len(res.Raw))
	}
	for i := range res.Events {
		if res.Events[i].SourceReference == "" || res.Events[i].SourceReference != res.Raw[i].SourceReference {
			t.Errorf("event[%d] source ref mismatch: %q vs %q", i, res.Events[i].SourceReference, res.Raw[i].SourceReference)
		}
	}

	var summaries, mods, regs []model.Event
	for _, ev := range res.Events {
		switch ev.EventType {
		case model.EventMinidumpSummary:
			summaries = append(summaries, ev)
		case model.EventMinidumpModule:
			mods = append(mods, ev)
		case model.EventMinidumpMemoryRegion:
			regs = append(regs, ev)
		default:
			t.Errorf("unexpected event type: %q", ev.EventType)
		}
	}
	if len(summaries) != 1 {
		t.Fatalf("summaries = %d, want 1", len(summaries))
	}
	s := summaries[0]
	if !s.Timestamp.Equal(dumpTS) {
		t.Errorf("dump timestamp = %v, want %v", s.Timestamp, dumpTS)
	}
	if s.PID != 684 || s.ProcessName != "lsass.exe" {
		t.Errorf("summary pid=%d proc=%q", s.PID, s.ProcessName)
	}
	wantExtra := map[string]string{
		"dump_format":           "mdmp",
		"os_major":              "10",
		"os_minor":              "0",
		"os_build":              "19045",
		"processor_arch":        "x64",
		"process_id":            "684",
		"module_count":          "6",
		"thread_count":          "14",
		"memory_region_count":   "4",
		"rwx_region_count":      "1",
		"lsass_signature_match": "true",
		"lsass_matched_modules": "kerberos.dll,lsasrv.dll,lsass.exe,msv1_0.dll,wdigest.dll",
	}
	for k, want := range wantExtra {
		if got := s.Extra[k]; got != want {
			t.Errorf("summary Extra[%q] = %q, want %q", k, got, want)
		}
	}

	if len(mods) != 6 {
		t.Fatalf("modules = %d, want 6", len(mods))
	}
	var sawSuspicious, sawLSASSCore bool
	for _, m := range mods {
		if m.Extra["module_name"] == "synthetic_inject.dll" && m.Extra["suspicious_path"] == "true" {
			sawSuspicious = true
		}
		if m.Extra["module_name"] == "lsasrv.dll" && m.Extra["lsass_core_module"] == "true" {
			sawLSASSCore = true
		}
	}
	if !sawSuspicious || !sawLSASSCore {
		t.Errorf("expected suspicious module (%v) and lsass core module (%v)", sawSuspicious, sawLSASSCore)
	}

	if len(regs) != 2 {
		t.Fatalf("anomalous regions = %d, want 2", len(regs))
	}
	if regs[0].Extra["region_anomaly"] != "private_rwx" || regs[0].Extra["protect"] != "PAGE_EXECUTE_READWRITE" {
		t.Errorf("region[0] = %+v", regs[0].Extra)
	}
	if regs[1].Extra["region_anomaly"] != "unbacked_exec" || regs[1].Extra["protect"] != "PAGE_EXECUTE_READ" {
		t.Errorf("region[1] = %+v", regs[1].Extra)
	}
}

func TestParse_NonLSASSCapsAndUndated(t *testing.T) {
	// Build >128 modules (with odsole70.dll and a suspicious DLL at the end)
	// and >64 anomalous regions (with a private_rwx at the end) to verify
	// prioritization and caps.
	mods := make([]synthModule, 0, 150)
	mods = append(mods, synthModule{Path: `C:\Program Files\App\worker.exe`, Base: 0x400000, Size: 0x10000})
	for i := 0; i < 147; i++ {
		mods = append(mods, synthModule{
			Path: fmt.Sprintf(`C:\Windows\System32\mod_%03d.dll`, i),
			Base: 0x7ff800000000 + uint64(i)*0x10000,
			Size: 0x8000,
		})
	}
	mods = append(mods, synthModule{Path: `C:\Program Files\SQL\odsole70.dll`, Base: 0x7ff900000000, Size: 0x20000})
	mods = append(mods, synthModule{Path: `C:\ProgramData\staging\dropper.dll`, Base: 0x7ff901000000, Size: 0x5000})

	regs := make([]synthMemRegion, 0, 80)
	for i := 0; i < 78; i++ {
		regs = append(regs, synthMemRegion{
			Base:    0x10000000 + uint64(i)*0x10000,
			Size:    0x1000,
			State:   memCommit,
			Protect: pageExecuteRead,
			Type:    memPrivate,
		})
	}
	regs = append(regs, synthMemRegion{
		Base:    0x20000000,
		Size:    0x4000,
		State:   memCommit,
		Protect: pageExecuteReadWrite,
		Type:    memPrivate,
	})

	raw := buildSyntheticMDMP(synthMDMP{
		TimeDateStamp: 0, // undated
		Arch:          12,
		OSMajor:       10,
		OSMinor:       0,
		OSBuild:       22621,
		HasMisc:       true,
		PID:           4242,
		Threads:       3,
		Modules:       mods,
		Regions:       regs,
	})
	path := filepath.Join(t.TempDir(), "worker.mdmp")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}

	var modCount, regCount int
	var sawOdsole, sawDropper, sawRWX bool
	for _, ev := range res.Events {
		switch ev.EventType {
		case model.EventMinidumpSummary:
			if ev.Extra["lsass_signature_match"] != "false" {
				t.Errorf("non-LSASS dump matched LSASS: %+v", ev.Extra)
			}
			if ev.Extra["processor_arch"] != "ARM64" {
				t.Errorf("arch = %q, want ARM64", ev.Extra["processor_arch"])
			}
		case model.EventMinidumpModule:
			modCount++
			if ev.Extra["module_name"] == "odsole70.dll" {
				sawOdsole = true
			}
			if ev.Extra["module_name"] == "dropper.dll" && ev.Extra["suspicious_path"] == "true" {
				sawDropper = true
			}
		case model.EventMinidumpMemoryRegion:
			regCount++
			if ev.Extra["region_anomaly"] == "private_rwx" {
				sawRWX = true
			}
		}
	}
	if modCount != maxEmittedModules {
		t.Errorf("emitted modules = %d, want cap %d", modCount, maxEmittedModules)
	}
	if !sawOdsole || !sawDropper {
		t.Errorf("prioritized modules missing: odsole=%v dropper=%v", sawOdsole, sawDropper)
	}
	if regCount != maxEmittedRegions {
		t.Errorf("emitted regions = %d, want cap %d", regCount, maxEmittedRegions)
	}
	if !sawRWX {
		t.Error("private_rwx region was not prioritized ahead of unbacked_exec cap")
	}
	if res.Coverage.Undated != len(res.Events) {
		t.Errorf("undated = %d, want %d", res.Coverage.Undated, len(res.Events))
	}
}

func TestParse_ExceptionAccessViolationWithContextAndStack(t *testing.T) {
	dumpTS := time.Date(2026, 4, 10, 18, 30, 0, 0, time.UTC)

	const (
		appBase    = uint64(0x00007ff610000000)
		engineBase = uint64(0x00007ff940000000)
		ntdllBase  = uint64(0x00007ff980000000)
		faultRVA   = uint64(0x24680)
		faultAddr  = engineBase + faultRVA
		rspVal     = uint64(0x000000c41234f800)
	)

	// Build a stack page containing QWORD return addresses, consecutive duplicate,
	// non-module stack values, and frames across multiple loaded modules.
	stackBytes := make([]byte, 256)
	binary.LittleEndian.PutUint64(stackBytes[0:8], 0x00000000deadbeef)       // non-module value
	binary.LittleEndian.PutUint64(stackBytes[8:16], engineBase+0x1234)       // frame 1
	binary.LittleEndian.PutUint64(stackBytes[16:24], engineBase+0x1234)      // consecutive dup -> deduplicated
	binary.LittleEndian.PutUint64(stackBytes[24:32], 0x000001a000001000)     // heap pointer -> ignored
	binary.LittleEndian.PutUint64(stackBytes[32:40], appBase+0x5500)         // frame 2
	binary.LittleEndian.PutUint64(stackBytes[40:48], ntdllBase+0x7abc0)      // frame 3
	binary.LittleEndian.PutUint64(stackBytes[48:56], engineBase+0x1234)      // non-consecutive repeat -> kept as frame 4

	// Unrelated heap memory descriptor that should not be read into the stack window.
	unrelatedHeap := make([]byte, 128)
	binary.LittleEndian.PutUint64(unrelatedHeap[0:8], appBase+0x9999)

	raw := buildSyntheticMDMP(synthMDMP{
		TimeDateStamp:     uint32(dumpTS.Unix()),
		Arch:              mdmpArchAMD64,
		OSMajor:           10,
		OSMinor:           0,
		OSBuild:           22631,
		HasMisc:           true,
		PID:               8192,
		Threads:           9,
		PutExceptionFirst: true, // verify stream-order independence
		Modules: []synthModule{
			{
				Path:        `C:\Program Files\SampleApp\app.exe`,
				Base:        appBase,
				Size:        0x40000,
				HasVersion:  true,
				FileVersion: [4]uint16{12, 4, 300, 1},
			},
			{
				Path:        `C:\Program Files\SampleApp\render_engine.dll`,
				Base:        engineBase,
				Size:        0x800000,
				HasVersion:  true,
				FileVersion: [4]uint16{144, 0, 7559, 133},
			},
			{
				Path:        `C:\Windows\System32\ntdll.dll`,
				Base:        ntdllBase,
				Size:        0x200000,
				HasVersion:  true,
				FileVersion: [4]uint16{10, 0, 22621, 3527},
			},
			{
				Path:       `C:\Program Files\SampleApp\unversioned.dll`,
				Base:       0x00007ff990000000,
				Size:       0x10000,
				HasVersion: false,
			},
		},
		Regions: []synthMemRegion{
			{Base: 0x000002b00000, Size: 0x8000, State: memCommit, Protect: pageExecuteReadWrite, Type: memPrivate},
		},
		Exception: &synthException{
			ThreadID: 4412,
			Code:     statusAccessViolation,
			Flags:    0,
			Address:  faultAddr,
			Params:   []uint64{1, 0x0000000000000018}, // write AV at 0x18
			Context: &synthAMD64Context{
				ContextFlags: 0x0010000B, // CONTEXT_AMD64 | CONTEXT_FULL
				Rax:          0x0000000000000018,
				Rcx:          0x000001a000004000,
				Rdx:          0x0000000000000040,
				Rbx:          0x00007ff940001000,
				Rsp:          rspVal,
				Rbp:          rspVal + 0x40,
				Rsi:          0x0000000000000001,
				Rdi:          0x000001a000008000,
				Rip:          faultAddr,
			},
		},
		MemoryRanges: []synthMemoryRange{
			{Start: 0x000001a000000000, Data: unrelatedHeap},
			{Start: rspVal, Data: stackBytes},
		},
	})

	path := filepath.Join(t.TempDir(), "app_crash.dmp")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "CrashDumps/app_crash.dmp"})
	if err != nil {
		t.Fatalf("ParseWithContext error: %v", err)
	}
	if len(res.Events) != len(res.Raw) {
		t.Fatalf("event/raw mismatch: %d vs %d", len(res.Events), len(res.Raw))
	}

	var summaryEv, excEv *model.Event
	var excRaw string
	modVersions := map[string]string{}
	for i := range res.Events {
		ev := &res.Events[i]
		if ev.SourceReference != res.Raw[i].SourceReference {
			t.Errorf("event[%d] source ref mismatch: %q vs %q", i, ev.SourceReference, res.Raw[i].SourceReference)
		}
		switch ev.EventType {
		case model.EventMinidumpSummary:
			summaryEv = ev
		case model.EventMinidumpException:
			excEv = ev
			excRaw = res.Raw[i].Raw
		case model.EventMinidumpModule:
			modVersions[ev.Extra["module_name"]] = ev.Extra["module_version"]
		}
	}

	if summaryEv == nil {
		t.Fatal("missing EventMinidumpSummary")
	}
	if excEv == nil {
		t.Fatal("missing EventMinidumpException")
	}

	// Verify VS_FIXEDFILEINFO module versions on module events.
	if modVersions["render_engine.dll"] != "144.0.7559.133" {
		t.Errorf("render_engine.dll version = %q, want 144.0.7559.133", modVersions["render_engine.dll"])
	}
	if modVersions["app.exe"] != "12.4.300.1" {
		t.Errorf("app.exe version = %q, want 12.4.300.1", modVersions["app.exe"])
	}
	if modVersions["unversioned.dll"] != "" {
		t.Errorf("unversioned.dll version = %q, want empty", modVersions["unversioned.dll"])
	}

	// Verify concise exception summary fields on minidump_summary.
	wantSummary := map[string]string{
		"exception_code":          "0xc0000005",
		"exception_name":          "STATUS_ACCESS_VIOLATION",
		"exception_address":       "0x00007ff940024680",
		"faulting_module":         "render_engine.dll",
		"faulting_module_rva":     "0x24680",
		"faulting_module_version": "144.0.7559.133",
	}
	for k, want := range wantSummary {
		if got := summaryEv.Extra[k]; got != want {
			t.Errorf("summary Extra[%q] = %q, want %q", k, got, want)
		}
	}

	// Verify EventMinidumpException top-level fields.
	if excEv.ArtifactType != model.ArtifactWindowsMinidump {
		t.Errorf("exc ArtifactType = %q", excEv.ArtifactType)
	}
	if excEv.ProcessName != "app.exe" || excEv.PID != 8192 {
		t.Errorf("exc proc=%q pid=%d", excEv.ProcessName, excEv.PID)
	}
	if excEv.FilePath != "CrashDumps/app_crash.dmp" {
		t.Errorf("exc FilePath = %q", excEv.FilePath)
	}
	if !excEv.Timestamp.Equal(dumpTS) {
		t.Errorf("exc Timestamp = %v, want %v", excEv.Timestamp, dumpTS)
	}

	// Verify EventMinidumpException Extra fields.
	wantExc := map[string]string{
		"exception_code":          "0xc0000005",
		"exception_name":          "STATUS_ACCESS_VIOLATION",
		"exception_thread_id":     "4412",
		"exception_address":       "0x00007ff940024680",
		"access_type":             "write",
		"faulting_target_address": "0x0000000000000018",
		"faulting_module":         "render_engine.dll",
		"faulting_module_path":    `C:\Program Files\SampleApp\render_engine.dll`,
		"faulting_module_base":    "0x00007ff940000000",
		"faulting_module_rva":     "0x24680",
		"faulting_module_version": "144.0.7559.133",
		"faulting_location":       "render_engine.dll+0x24680",
		"reg_rip":                 "0x00007ff940024680",
		"reg_rsp":                 "0x000000c41234f800",
		"reg_rbp":                 "0x000000c41234f840",
		"reg_rax":                 "0x0000000000000018",
		"reg_rcx":                 "0x000001a000004000",
		"reg_rdx":                 "0x0000000000000040",
		"reg_rbx":                 "0x00007ff940001000",
		"reg_rsi":                 "0x0000000000000001",
		"reg_rdi":                 "0x000001a000008000",
		"stack_frames":            "render_engine.dll+0x1234,app.exe+0x5500,ntdll.dll+0x7abc0,render_engine.dll+0x1234",
		"stack_frame_count":       "4",
		"has_private_rwx":         "true",
		"private_rwx_count":       "1",
	}
	for k, want := range wantExc {
		if got := excEv.Extra[k]; got != want {
			t.Errorf("exc Extra[%q] = %q, want %q", k, got, want)
		}
	}
	if !strings.Contains(excEv.Extra["summary"], "STATUS_ACCESS_VIOLATION") || !strings.Contains(excEv.Extra["summary"], "render_engine.dll+0x24680") {
		t.Errorf("exc summary = %q, want exception name and faulting location", excEv.Extra["summary"])
	}

	// Verify RawEvidence JSON includes stack_offset values.
	var parsedRaw exceptionRaw
	if err := json.Unmarshal([]byte(excRaw), &parsedRaw); err != nil {
		t.Fatalf("failed to unmarshal exception raw JSON: %v", err)
	}
	if len(parsedRaw.StackFrames) != 4 || parsedRaw.StackFrames[0].StackOffset != "rsp+0x8" {
		t.Errorf("raw stack frames = %+v", parsedRaw.StackFrames)
	}
}

func TestParse_ExceptionMemory64ListAndStackBounds(t *testing.T) {
	const (
		modBase = uint64(0x00007ff800000000)
		rspVal  = uint64(0x000000f000010000)
	)

	// First descriptor precedes stack (verify contiguous Memory64List RVA math).
	prefixData := make([]byte, 512)
	// Stack range spans 8192 bytes (>4096 cap) with 30 distinct frames inside [0, 4096)
	// plus another frame at offset 4096 (outside scan window).
	stackData := make([]byte, 8192)
	for i := 0; i < 30; i++ {
		binary.LittleEndian.PutUint64(stackData[i*8:(i+1)*8], modBase+uint64(0x1000+i*0x10))
	}
	binary.LittleEndian.PutUint64(stackData[4096:4104], modBase+0x9999)

	raw := buildSyntheticMDMP(synthMDMP{
		SkipSystemInfo: true, // verify AMD64 ContextFlags fallback when SystemInfoStream is absent
		HasMisc:        true,
		PID:            1337,
		Modules: []synthModule{
			{Path: `C:\Apps\host.exe`, Base: modBase, Size: 0x20000},
		},
		Exception: &synthException{
			ThreadID: 2001,
			Code:     statusAccessViolation,
			Address:  modBase + 0x200,
			Params:   []uint64{8, modBase + 0x200}, // execute_dep
			Context: &synthAMD64Context{
				ContextFlags: mdmpAMD64ContextFlag | 0x0B,
				Rsp:          rspVal,
				Rip:          modBase + 0x200,
			},
		},
		Memory64Ranges: []synthMemoryRange{
			{Start: 0x000000a000000000, Data: prefixData},
			{Start: rspVal, Data: stackData},
		},
	})

	path := filepath.Join(t.TempDir(), "mem64_crash.dmp")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}

	var excEv *model.Event
	for i := range res.Events {
		if res.Events[i].EventType == model.EventMinidumpException {
			excEv = &res.Events[i]
			break
		}
	}
	if excEv == nil {
		t.Fatal("missing EventMinidumpException")
	}
	if excEv.Extra["access_type"] != "execute_dep" {
		t.Errorf("access_type = %q, want execute_dep", excEv.Extra["access_type"])
	}
	if excEv.Extra["stack_frame_count"] != "24" {
		t.Errorf("stack_frame_count = %q, want cap 24", excEv.Extra["stack_frame_count"])
	}
	if strings.Contains(excEv.Extra["stack_frames"], "0x9999") {
		t.Errorf("stack scan read beyond 4096-byte window: %q", excEv.Extra["stack_frames"])
	}
	if excEv.Extra["has_private_rwx"] != "false" || excEv.Extra["private_rwx_count"] != "0" {
		t.Errorf("rwx flags = (%q, %q), want (false, 0)", excEv.Extra["has_private_rwx"], excEv.Extra["private_rwx_count"])
	}
}

func TestParse_ExceptionNonAVHeapCorruptionAndMissingMemoryStream(t *testing.T) {
	raw := buildSyntheticMDMP(synthMDMP{
		Arch:    mdmpArchAMD64,
		OSMajor: 10,
		OSBuild: 19045,
		HasMisc: true,
		PID:     5050,
		Modules: []synthModule{
			{Path: `C:\Windows\System32\svchost.exe`, Base: 0x7ff620000000, Size: 0x20000},
		},
		Exception: &synthException{
			ThreadID: 5051,
			Code:     0xC0000374, // STATUS_HEAP_CORRUPTION
			Flags:    1,
			Address:  0x000002a000001234, // unbacked address outside any loaded module
			Params:   []uint64{0x00007ff980100000},
			Context: &synthAMD64Context{
				ContextFlags: 0x0010000B,
				Rsp:          0x0000008000100000,
				Rip:          0x000002a000001234,
			},
		},
	})

	path := filepath.Join(t.TempDir(), "heap_corrupt.dmp")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}

	var excEv *model.Event
	for i := range res.Events {
		if res.Events[i].EventType == model.EventMinidumpException {
			excEv = &res.Events[i]
			break
		}
	}
	if excEv == nil {
		t.Fatal("missing EventMinidumpException")
	}
	if excEv.Extra["exception_code"] != "0xc0000374" || excEv.Extra["exception_name"] != "STATUS_HEAP_CORRUPTION" {
		t.Errorf("exception code/name = (%q, %q)", excEv.Extra["exception_code"], excEv.Extra["exception_name"])
	}
	if excEv.Extra["access_type"] != "" || excEv.Extra["faulting_target_address"] != "" {
		t.Errorf("non-AV exception should not populate AV fields: access_type=%q target=%q", excEv.Extra["access_type"], excEv.Extra["faulting_target_address"])
	}
	if excEv.Extra["faulting_module"] != "" || excEv.Extra["faulting_location"] != "" {
		t.Errorf("unbacked exception address should not match a module: mod=%q loc=%q", excEv.Extra["faulting_module"], excEv.Extra["faulting_location"])
	}
	if excEv.Extra["stack_frame_count"] != "0" || excEv.Extra["stack_frames"] != "" {
		t.Errorf("missing memory stream should yield 0 stack frames: count=%q frames=%q", excEv.Extra["stack_frame_count"], excEv.Extra["stack_frames"])
	}
	if excEv.Extra["reg_rip"] != "0x000002a000001234" {
		t.Errorf("reg_rip = %q", excEv.Extra["reg_rip"])
	}
}

func TestParse_TruncatedExceptionStream(t *testing.T) {
	raw := buildSyntheticMDMP(synthMDMP{
		Arch:    mdmpArchAMD64,
		OSMajor: 10,
		OSBuild: 19045,
		Modules: []synthModule{
			{Path: `C:\Apps\tool.exe`, Base: 0x7ff600000000, Size: 0x10000},
		},
		Exception: &synthException{
			ThreadID:       99,
			Code:           statusAccessViolation,
			Address:        0x7ff600001000,
			TruncatedBytes: 64, // < 168-byte MINIDUMP_EXCEPTION_STREAM
		},
	})

	path := filepath.Join(t.TempDir(), "truncated_exc.dmp")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse error on truncated exception stream: %v", err)
	}
	for _, ev := range res.Events {
		if ev.EventType == model.EventMinidumpException {
			t.Fatal("truncated exception stream must not emit EventMinidumpException")
		}
		if ev.EventType == model.EventMinidumpSummary && ev.Extra["exception_code"] != "" {
			t.Errorf("truncated exception stream should not populate summary exception_code: %q", ev.Extra["exception_code"])
		}
	}
	var sawNote bool
	for _, note := range res.Coverage.Notes {
		if strings.Contains(note, "exception stream truncated") {
			sawNote = true
		}
	}
	if !sawNote {
		t.Errorf("expected truncation coverage note, got %v", res.Coverage.Notes)
	}
}

func TestFormatExceptionCodeAndAccessTypes(t *testing.T) {
	codes := map[uint32]string{
		0xC0000005: "STATUS_ACCESS_VIOLATION",
		0xC0000409: "STATUS_STACK_BUFFER_OVERRUN",
		0xC0000374: "STATUS_HEAP_CORRUPTION",
		0xC000001D: "STATUS_ILLEGAL_INSTRUCTION",
		0xC0000096: "STATUS_PRIVILEGED_INSTRUCTION",
		0x80000001: "STATUS_GUARD_PAGE_VIOLATION",
		0x80000003: "STATUS_BREAKPOINT",
		0xC00000FD: "STATUS_STACK_OVERFLOW",
		0xC0000094: "STATUS_INTEGER_DIVIDE_BY_ZERO",
		0xC0000006: "STATUS_IN_PAGE_ERROR",
		0xE06D7363: "0xe06d7363",
	}
	for code, want := range codes {
		if got := formatExceptionCode(code); got != want {
			t.Errorf("formatExceptionCode(0x%08x) = %q, want %q", code, got, want)
		}
	}

	accessTypes := map[uint64]string{
		0:    "read",
		1:    "write",
		8:    "execute_dep",
		0x99: "0x99",
	}
	for p0, want := range accessTypes {
		if got := formatAccessViolationType(p0); got != want {
			t.Errorf("formatAccessViolationType(%d) = %q, want %q", p0, got, want)
		}
	}
}
