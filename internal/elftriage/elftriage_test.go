package elftriage

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type synthELFSpec struct {
	elfType       elf.Type
	machine       elf.Machine
	entry         uint64
	progs         []elf.Prog64
	sectionless   bool
	includeSymtab bool
	initArray     bool
	initArrayDyn  bool
	rpath         string
	runpath       string
	neededLibs    []string
	importedSyms  []string
	extraPayload  []byte
}

// buildSyntheticELF64 constructs a valid minimal ELF64 little-endian binary in
// pure Go (zero external compiler dependency) for deterministic unit testing.
func buildSyntheticELF64(spec synthELFSpec) []byte {
	if spec.elfType == 0 {
		spec.elfType = elf.ET_EXEC
	}
	if spec.machine == 0 {
		spec.machine = elf.EM_X86_64
	}
	if spec.entry == 0 {
		spec.entry = 0x401000
	}

	const (
		ehdrSize = 64
		phdrSize = 56
		shdrSize = 64
	)

	var buf bytes.Buffer
	// Reserve space for ELF64 header.
	buf.Write(make([]byte, ehdrSize))

	// Write program headers right after the ELF header.
	var phoff uint64
	if len(spec.progs) > 0 {
		phoff = uint64(buf.Len())
		for _, p := range spec.progs {
			_ = binary.Write(&buf, binary.LittleEndian, p)
		}
	}

	// Optional trailing payload bytes (e.g., UPX marker).
	if len(spec.extraPayload) > 0 {
		buf.Write(spec.extraPayload)
	}

	// Sectionless ELF: e_shoff = 0, e_shnum = 0, e_shstrndx = 0.
	if spec.sectionless {
		out := buf.Bytes()
		writeELF64Header(out, spec.elfType, spec.machine, spec.entry, phoff, 0, uint16(len(spec.progs)), 0, 0)
		return out
	}

	// Build section table with .shstrtab, .text, and optional sections.
	type secDef struct {
		name      string
		shType    elf.SectionType
		flags     elf.SectionFlag
		addr      uint64
		data      []byte
		linkName  string
		entsize   uint64
		addralign uint64
	}

	// Prepare .dynstr, .dynamic, and .dynsym if any dynamic metadata is requested.
	hasDynamic := spec.rpath != "" || spec.runpath != "" || len(spec.neededLibs) > 0 || spec.initArrayDyn
	hasDynSym := len(spec.importedSyms) > 0

	var dynstr bytes.Buffer
	dynstr.WriteByte(0)
	addDynStr := func(s string) uint64 {
		off := uint64(dynstr.Len())
		dynstr.WriteString(s)
		dynstr.WriteByte(0)
		return off
	}

	var dynBuf bytes.Buffer
	if hasDynamic {
		for _, lib := range spec.neededLibs {
			off := addDynStr(lib)
			_ = binary.Write(&dynBuf, binary.LittleEndian, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: off})
		}
		if spec.rpath != "" {
			off := addDynStr(spec.rpath)
			_ = binary.Write(&dynBuf, binary.LittleEndian, elf.Dyn64{Tag: int64(elf.DT_RPATH), Val: off})
		}
		if spec.runpath != "" {
			off := addDynStr(spec.runpath)
			_ = binary.Write(&dynBuf, binary.LittleEndian, elf.Dyn64{Tag: int64(elf.DT_RUNPATH), Val: off})
		}
		if spec.initArrayDyn {
			_ = binary.Write(&dynBuf, binary.LittleEndian, elf.Dyn64{Tag: int64(elf.DT_INIT_ARRAY), Val: 0x402000})
		}
		_ = binary.Write(&dynBuf, binary.LittleEndian, elf.Dyn64{Tag: int64(elf.DT_NULL), Val: 0})
	}

	var dynsymBuf bytes.Buffer
	if hasDynSym {
		// Index 0: STN_UNDEF.
		_ = binary.Write(&dynsymBuf, binary.LittleEndian, elf.Sym64{})
		for _, name := range spec.importedSyms {
			off := addDynStr(name)
			_ = binary.Write(&dynsymBuf, binary.LittleEndian, elf.Sym64{
				Name:  uint32(off),
				Info:  elf.ST_INFO(elf.STB_GLOBAL, elf.STT_FUNC),
				Other: 0,
				Shndx: uint16(elf.SHN_UNDEF),
			})
		}
	}

	secs := []secDef{
		{name: "", shType: elf.SHT_NULL},
		{name: ".text", shType: elf.SHT_PROGBITS, flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, addr: 0x401000, data: []byte{0xc3}, addralign: 16},
	}
	if spec.includeSymtab {
		secs = append(secs, secDef{
			name:      ".symtab",
			shType:    elf.SHT_SYMTAB,
			data:      make([]byte, 24),
			entsize:   24,
			addralign: 8,
		})
	}
	if spec.initArray {
		initData := make([]byte, 8)
		binary.LittleEndian.PutUint64(initData, 0x401000)
		secs = append(secs, secDef{
			name:      ".init_array",
			shType:    elf.SHT_INIT_ARRAY,
			flags:     elf.SHF_WRITE | elf.SHF_ALLOC,
			addr:      0x402000,
			data:      initData,
			entsize:   8,
			addralign: 8,
		})
	}
	if hasDynamic || hasDynSym {
		secs = append(secs, secDef{
			name:      ".dynstr",
			shType:    elf.SHT_STRTAB,
			flags:     elf.SHF_ALLOC,
			data:      dynstr.Bytes(),
			addralign: 1,
		})
	}
	if hasDynamic {
		secs = append(secs, secDef{
			name:      ".dynamic",
			shType:    elf.SHT_DYNAMIC,
			flags:     elf.SHF_WRITE | elf.SHF_ALLOC,
			data:      dynBuf.Bytes(),
			linkName:  ".dynstr",
			entsize:   16,
			addralign: 8,
		})
	}
	if hasDynSym {
		secs = append(secs, secDef{
			name:      ".dynsym",
			shType:    elf.SHT_DYNSYM,
			flags:     elf.SHF_ALLOC,
			data:      dynsymBuf.Bytes(),
			linkName:  ".dynstr",
			entsize:   24,
			addralign: 8,
		})
	}

	// Build .shstrtab as the final section.
	var shstrtab bytes.Buffer
	shstrtab.WriteByte(0)
	nameOffsets := make([]uint32, len(secs)+1)
	secIndex := make(map[string]uint32, len(secs)+1)
	for i, s := range secs {
		secIndex[s.name] = uint32(i)
		if s.name == "" {
			nameOffsets[i] = 0
			continue
		}
		nameOffsets[i] = uint32(shstrtab.Len())
		shstrtab.WriteString(s.name)
		shstrtab.WriteByte(0)
	}
	shstrIdx := uint16(len(secs))
	nameOffsets[shstrIdx] = uint32(shstrtab.Len())
	shstrtab.WriteString(".shstrtab")
	shstrtab.WriteByte(0)
	secs = append(secs, secDef{
		name:      ".shstrtab",
		shType:    elf.SHT_STRTAB,
		data:      shstrtab.Bytes(),
		addralign: 1,
	})

	// Write section payloads and construct headers.
	shdrs := make([]elf.Section64, len(secs))
	for i, s := range secs {
		if i == 0 {
			continue
		}
		// Align section data to 8 bytes.
		for buf.Len()%8 != 0 {
			buf.WriteByte(0)
		}
		off := uint64(buf.Len())
		buf.Write(s.data)

		var link uint32
		if s.linkName != "" {
			link = secIndex[s.linkName]
		}
		shdrs[i] = elf.Section64{
			Name:      nameOffsets[i],
			Type:      uint32(s.shType),
			Flags:     uint64(s.flags),
			Addr:      s.addr,
			Off:       off,
			Size:      uint64(len(s.data)),
			Link:      link,
			Addralign: s.addralign,
			Entsize:   s.entsize,
		}
	}

	for buf.Len()%8 != 0 {
		buf.WriteByte(0)
	}
	shoff := uint64(buf.Len())
	for _, sh := range shdrs {
		_ = binary.Write(&buf, binary.LittleEndian, sh)
	}

	out := buf.Bytes()
	writeELF64Header(out, spec.elfType, spec.machine, spec.entry, phoff, shoff, uint16(len(spec.progs)), uint16(len(shdrs)), shstrIdx)
	return out
}

func writeELF64Header(dst []byte, elfType elf.Type, machine elf.Machine, entry, phoff, shoff uint64, phnum, shnum, shstrndx uint16) {
	hdr := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{
			0x7f, 'E', 'L', 'F',
			byte(elf.ELFCLASS64),
			byte(elf.ELFDATA2LSB),
			byte(elf.EV_CURRENT),
		},
		Type:      uint16(elfType),
		Machine:   uint16(machine),
		Version:   uint32(elf.EV_CURRENT),
		Entry:     entry,
		Phoff:     phoff,
		Shoff:     shoff,
		Ehsize:    64,
		Phentsize: 56,
		Phnum:     phnum,
		Shentsize: 64,
		Shnum:     shnum,
		Shstrndx:  shstrndx,
	}
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, hdr)
	copy(dst[:64], b.Bytes())
}

func TestIsELFMagic(t *testing.T) {
	if !IsELFMagic([]byte{0x7f, 'E', 'L', 'F', 2, 1}) {
		t.Fatal("expected valid ELF magic to return true")
	}
	for _, bad := range [][]byte{
		nil,
		{},
		{0x7f, 'E', 'L'},
		[]byte("#!/bin/sh\n"),
		[]byte("MZ\x90\x00"),
	} {
		if IsELFMagic(bad) {
			t.Fatalf("expected IsELFMagic(%q) = false", bad)
		}
	}
}

func TestInspectBytesCleanELF64(t *testing.T) {
	bin := buildSyntheticELF64(synthELFSpec{
		elfType:       elf.ET_EXEC,
		machine:       elf.EM_X86_64,
		entry:         0x401080,
		includeSymtab: true,
		progs: []elf.Prog64{
			{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Align: 0x1000},
			{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_W), Align: 0x1000},
		},
		neededLibs: []string{"libc.so.6"},
	})

	rep, err := InspectBytes(bin, "/usr/bin/synthetic_clean")
	if err != nil {
		t.Fatalf("InspectBytes failed: %v", err)
	}

	wantHash := sha256.Sum256(bin)
	if rep.SHA256 != hex.EncodeToString(wantHash[:]) {
		t.Fatalf("SHA256 mismatch: got %q", rep.SHA256)
	}
	if rep.FileSize != int64(len(bin)) {
		t.Fatalf("FileSize = %d, want %d", rep.FileSize, len(bin))
	}
	if rep.Class != "ELF64" {
		t.Fatalf("Class = %q, want ELF64", rep.Class)
	}
	if rep.Machine != "EM_X86_64" {
		t.Fatalf("Machine = %q, want EM_X86_64", rep.Machine)
	}
	if rep.Type != "ET_EXEC" {
		t.Fatalf("Type = %q, want ET_EXEC", rep.Type)
	}
	if rep.EntryPoint != 0x401080 {
		t.Fatalf("EntryPoint = %#x, want 0x401080", rep.EntryPoint)
	}
	if rep.ProgramCount != 2 {
		t.Fatalf("ProgramCount = %d, want 2", rep.ProgramCount)
	}
	if rep.IsStripped {
		t.Fatal("expected IsStripped = false when .symtab is present")
	}
	if rep.HasRWXLoad || rep.IsUPXPacked || rep.IsSectionless || rep.HasInitArray {
		t.Fatalf("unexpected anomaly flags set: %+v", rep)
	}
	if !reflect.DeepEqual(rep.NeededLibs, []string{"libc.so.6"}) {
		t.Fatalf("NeededLibs = %v, want [libc.so.6]", rep.NeededLibs)
	}
	if len(rep.Anomalies) != 0 {
		t.Fatalf("expected 0 anomalies for clean ELF64, got %v", rep.Anomalies)
	}
}

func TestInspectBytesRWXPTLoad(t *testing.T) {
	bin := buildSyntheticELF64(synthELFSpec{
		progs: []elf.Prog64{
			{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_W | elf.PF_X), Align: 0x1000},
		},
	})

	rep, err := InspectBytes(bin, "/tmp/rwx_sample")
	if err != nil {
		t.Fatalf("InspectBytes failed: %v", err)
	}
	if !rep.HasRWXLoad {
		t.Fatal("expected HasRWXLoad = true")
	}
	if !rep.IsStripped {
		t.Fatal("expected IsStripped = true when .symtab absent")
	}
	if !reflect.DeepEqual(rep.Anomalies, []string{"rwx_pt_load"}) {
		t.Fatalf("Anomalies = %v, want [rwx_pt_load]", rep.Anomalies)
	}
}

func TestInspectBytesUPXPacked(t *testing.T) {
	bin := buildSyntheticELF64(synthELFSpec{
		progs: []elf.Prog64{
			{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Align: 0x1000},
		},
		extraPayload: []byte("padding-UPX!-marker-bytes"),
	})

	rep, err := InspectBytes(bin, "/tmp/packed")
	if err != nil {
		t.Fatalf("InspectBytes failed: %v", err)
	}
	if !rep.IsUPXPacked {
		t.Fatal("expected IsUPXPacked = true")
	}
	if !reflect.DeepEqual(rep.Anomalies, []string{"upx_packed"}) {
		t.Fatalf("Anomalies = %v, want [upx_packed]", rep.Anomalies)
	}
}

func TestInspectBytesSectionless(t *testing.T) {
	bin := buildSyntheticELF64(synthELFSpec{
		sectionless: true,
		progs: []elf.Prog64{
			{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Align: 0x1000},
		},
	})

	rep, err := InspectBytes(bin, "/tmp/sectionless")
	if err != nil {
		t.Fatalf("InspectBytes failed: %v", err)
	}
	if !rep.IsSectionless {
		t.Fatal("expected IsSectionless = true")
	}
	if rep.SectionCount != 0 {
		t.Fatalf("SectionCount = %d, want 0", rep.SectionCount)
	}
	if !reflect.DeepEqual(rep.Anomalies, []string{"sectionless_elf"}) {
		t.Fatalf("Anomalies = %v, want [sectionless_elf]", rep.Anomalies)
	}
}

func TestInspectBytesSuspiciousRPath(t *testing.T) {
	cases := []struct {
		name  string
		rpath string
		want  bool
	}{
		{"tmp_dir", "/tmp/evil", true},
		{"var_tmp", "/usr/lib:/var/tmp/stage", true},
		{"dev_shm", "/dev/shm/lib", true},
		{"home_dir", "/home/user/libs", true},
		{"root_dir", "/root/lib", true},
		{"dot_cwd", ".", true},
		{"empty_colon_leading", ":/usr/lib", true},
		{"empty_colon_double", "/usr/lib::/opt/lib", true},
		{"clean_system_path", "/usr/lib:/opt/app/lib", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bin := buildSyntheticELF64(synthELFSpec{
				rpath: tc.rpath,
			})
			rep, err := InspectBytes(bin, "/tmp/rpath_test")
			if err != nil {
				t.Fatalf("InspectBytes failed: %v", err)
			}
			hasAnomaly := containsString(rep.Anomalies, "suspicious_rpath")
			if hasAnomaly != tc.want {
				t.Fatalf("rpath=%q: suspicious_rpath=%v, want %v (anomalies=%v)", tc.rpath, hasAnomaly, tc.want, rep.Anomalies)
			}
		})
	}
}

func TestInspectBytesTempSharedObjectCtor(t *testing.T) {
	bin := buildSyntheticELF64(synthELFSpec{
		elfType:   elf.ET_DYN,
		initArray: true,
	})

	// Under /dev/shm/ -> anomaly expected.
	rep, err := InspectBytes(bin, "/dev/shm/libhook.so")
	if err != nil {
		t.Fatalf("InspectBytes failed: %v", err)
	}
	if !rep.HasInitArray {
		t.Fatal("expected HasInitArray = true")
	}
	if !reflect.DeepEqual(rep.Anomalies, []string{"temp_shared_object_ctor"}) {
		t.Fatalf("Anomalies = %v, want [temp_shared_object_ctor]", rep.Anomalies)
	}

	// Under standard system library path -> should NOT trigger temp_shared_object_ctor.
	cleanRep, err := InspectBytes(bin, "/usr/lib/x86_64-linux-gnu/libbenign.so")
	if err != nil {
		t.Fatalf("InspectBytes failed: %v", err)
	}
	if containsString(cleanRep.Anomalies, "temp_shared_object_ctor") {
		t.Fatalf("did not expect temp_shared_object_ctor for /usr/lib path, got %v", cleanRep.Anomalies)
	}
}

func TestInspectBytesPAMNetworkImplantHint(t *testing.T) {
	bin := buildSyntheticELF64(synthELFSpec{
		elfType:      elf.ET_DYN,
		neededLibs:   []string{"libpam.so.0", "libc.so.6"},
		importedSyms: []string{"socket", "connect", "pam_get_authtok"},
	})

	rep, err := InspectBytes(bin, "/tmp/pam_custom.so")
	if err != nil {
		t.Fatalf("InspectBytes failed: %v", err)
	}
	if !reflect.DeepEqual(rep.Anomalies, []string{"pam_network_implant_hint"}) {
		t.Fatalf("Anomalies = %v, want [pam_network_implant_hint]", rep.Anomalies)
	}
}

func TestInspectBytesNonELF(t *testing.T) {
	for _, sample := range [][]byte{
		nil,
		[]byte(""),
		[]byte("plain text note in /tmp"),
		[]byte{0x7f, 'E', 'L', 'F', 99, 99, 99}, // corrupted truncated ELF header
	} {
		_, err := InspectBytes(sample, "/tmp/not_elf")
		if err == nil {
			t.Fatalf("expected error for invalid sample %q", sample)
		}
	}
	if _, err := InspectBytes([]byte("hello"), "/tmp/hello"); !errors.Is(err, ErrNotELF) {
		t.Fatalf("expected ErrNotELF, got %v", err)
	}
}

func TestInspectFile(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "sample.elf")
	bin := buildSyntheticELF64(synthELFSpec{
		elfType: elf.ET_DYN,
		progs: []elf.Prog64{
			{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_W | elf.PF_X), Align: 0x1000},
		},
		initArray:    true,
		extraPayload: []byte("UPX!"),
	})
	if err := os.WriteFile(binPath, bin, 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	rep, err := InspectFile(binPath, "/dev/shm/libhook.so")
	if err != nil {
		t.Fatalf("InspectFile failed: %v", err)
	}
	wantAnomalies := []string{"rwx_pt_load", "temp_shared_object_ctor", "upx_packed"}
	if !reflect.DeepEqual(rep.Anomalies, wantAnomalies) {
		t.Fatalf("Anomalies = %v, want %v (must be sorted and deduplicated)", rep.Anomalies, wantAnomalies)
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
