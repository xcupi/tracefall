package minidump

import (
	"bytes"
	"encoding/binary"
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
	Path      string
	Base      uint64
	Size      uint32
	CheckSum  uint32
	TimeStamp uint32
}

type synthMemRegion struct {
	Base    uint64
	Size    uint64
	State   uint32
	Protect uint32
	Type    uint32
}

type synthMDMP struct {
	TimeDateStamp uint32
	Arch          uint16
	OSMajor       uint32
	OSMinor       uint32
	OSBuild       uint32
	HasMisc       bool
	PID           uint32
	CreateTime    uint32
	Threads       uint32
	Modules       []synthModule
	Regions       []synthMemRegion
}

func buildSyntheticMDMP(spec synthMDMP) []byte {
	// Build streams in order and compute offsets cleanly.
	type streamBlob struct {
		streamType uint32
		data       []byte
	}
	var streams []streamBlob

	// SystemInfoStream (type 7)
	sysBuf := make([]byte, 56)
	binary.LittleEndian.PutUint16(sysBuf[0:2], spec.Arch)
	binary.LittleEndian.PutUint32(sysBuf[8:12], spec.OSMajor)
	binary.LittleEndian.PutUint32(sysBuf[12:16], spec.OSMinor)
	binary.LittleEndian.PutUint32(sysBuf[16:20], spec.OSBuild)
	streams = append(streams, streamBlob{streamType: streamTypeSystemInfo, data: sysBuf})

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

	dirRva := uint32(mdmpHeaderSize)
	dataStart := dirRva + uint32(len(streams)*mdmpDirectorySize)

	streamRVAs := make([]uint32, len(streams))
	cur := dataStart
	for i, s := range streams {
		streamRVAs[i] = cur
		cur += uint32(len(s.data))
	}

	// Append UTF-16LE MINIDUMP_STRING pool after all streams and patch ModuleListStream.
	var strPool bytes.Buffer
	if modStreamIdx >= 0 {
		modBuf := streams[modStreamIdx].data
		for i, m := range spec.Modules {
			nameRva := cur + uint32(strPool.Len())
			u16 := utf16.Encode([]rune(m.Path))
			byteLen := uint32(len(u16) * 2)
			var lb [4]byte
			binary.LittleEndian.PutUint32(lb[:], byteLen)
			strPool.Write(lb[:])
			for _, cu := range u16 {
				var cb [2]byte
				binary.LittleEndian.PutUint16(cb[:], cu)
				strPool.Write(cb[:])
			}
			// NUL terminator
			strPool.Write([]byte{0, 0})

			rec := modBuf[4+i*mdmpModuleRecordSize : 4+(i+1)*mdmpModuleRecordSize]
			binary.LittleEndian.PutUint64(rec[0:8], m.Base)
			binary.LittleEndian.PutUint32(rec[8:12], m.Size)
			binary.LittleEndian.PutUint32(rec[12:16], m.CheckSum)
			binary.LittleEndian.PutUint32(rec[16:20], m.TimeStamp)
			binary.LittleEndian.PutUint32(rec[20:24], nameRva)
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
	// String pool
	out.Write(strPool.Bytes())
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
