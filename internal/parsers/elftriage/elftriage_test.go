package elftriage

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	et "tracefall/internal/elftriage"
	"tracefall/internal/parsers"
)

func TestParserMetadata(t *testing.T) {
	p := New()
	if p.Name() != "elftriage@1" {
		t.Fatalf("Name() = %q, want elftriage@1", p.Name())
	}
	if p.ArtifactType() != "linux_elf_binary" {
		t.Fatalf("ArtifactType() = %q, want linux_elf_binary", p.ArtifactType())
	}
}

func TestDetectAntiNoise(t *testing.T) {
	p := New()

	rejectPaths := []string{
		"/usr/bin/ls",
		"usr/bin/ls",
		"/bin/bash",
		"/sbin/init",
		"/usr/sbin/sshd",
		"/lib/x86_64-linux-gnu/libc.so.6",
		"lib/x86_64-linux-gnu/libc.so.6",
		"/usr/lib/x86_64-linux-gnu/libssl.so.3",
		"/lib64/ld-linux-x86-64.so.2",
		"/usr/lib64/libz.so.1",
		"/usr/lib/python3/samples/helper.so",
		"/etc/passwd",
		"var/log/syslog",
		"home/analyst/notes.txt",
		"triage/notes.txt",
		"",
		"/tmp/",
		".elf",
	}
	for _, rel := range rejectPaths {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false (anti-noise rejection)", rel)
		}
	}

	acceptPaths := []string{
		"/tmp/dropper",
		"tmp/dropper",
		"host01/tmp/dropper",
		"var/tmp/stage2",
		"/var/tmp/loader",
		"/dev/shm/libhook.so",
		"dev/shm/libhook.so",
		"quarantine/implant.elf",
		"quarantine/recovered_bin",
		"recovered/payload",
		"samples/bin01",
		"malware/beacon",
		"triage/binaries/dropper",
		"host01/triage/binaries/agent",
		"suspicious/implant",
		"standalone_implant.elf",
		`quarantine\implant.elf`,
	}
	for _, rel := range acceptPaths {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}
}

func TestConfirmContent(t *testing.T) {
	p := New()

	// Text/script files in /tmp/ match Detect by directory, but MUST be rejected by ConfirmContent.
	if !p.Detect("/tmp/notes.txt") {
		t.Fatal("expected Detect(/tmp/notes.txt) = true before content confirmation")
	}
	if p.ConfirmContent([]byte("just plain text notes in /tmp/notes.txt\n")) {
		t.Fatal("expected ConfirmContent to reject plain text in /tmp/notes.txt")
	}
	if p.ConfirmContent([]byte("#!/bin/bash\necho hello\n")) {
		t.Fatal("expected ConfirmContent to reject shell script")
	}
	if p.ConfirmContent([]byte("MZ\x90\x00")) {
		t.Fatal("expected ConfirmContent to reject PE header")
	}
	if p.ConfirmContent([]byte{0x7f, 'E', 'L'}) {
		t.Fatal("expected ConfirmContent to reject truncated magic")
	}
	if p.ConfirmContent(nil) {
		t.Fatal("expected ConfirmContent(nil) = false")
	}

	// Valid ELF header must be confirmed.
	if !p.ConfirmContent([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}) {
		t.Fatal("expected ConfirmContent to accept ELF magic header")
	}
}

func TestParseWithContextEndToEnd(t *testing.T) {
	dir := t.TempDir()
	elfBytes := buildTestELF64SharedWithAnomalies()
	binPath := filepath.Join(dir, "libhook.so")
	if err := os.WriteFile(binPath, elfBytes, 0o600); err != nil {
		t.Fatalf("write synthetic ELF: %v", err)
	}

	p := New()
	res, err := p.ParseWithContext(binPath, parsers.ParseContext{
		EvidencePath: "dev/shm/libhook.so",
	})
	if err != nil {
		t.Fatalf("ParseWithContext failed: %v", err)
	}

	if len(res.Events) != 1 {
		t.Fatalf("len(Events) = %d, want 1", len(res.Events))
	}
	if len(res.Raw) != 1 {
		t.Fatalf("len(Raw) = %d, want 1", len(res.Raw))
	}
	if res.Coverage == nil || res.Coverage.RecordsRead != 1 || res.Coverage.Mapped != 1 {
		t.Fatalf("unexpected Coverage: %+v", res.Coverage)
	}

	ev := res.Events[0]
	if ev.EventType != "linux_elf_triage" {
		t.Fatalf("EventType = %q, want linux_elf_triage", ev.EventType)
	}
	if ev.ArtifactType != "linux_elf_binary" {
		t.Fatalf("ArtifactType = %q, want linux_elf_binary", ev.ArtifactType)
	}
	if ev.Parser != "elftriage@1" {
		t.Fatalf("Parser = %q, want elftriage@1", ev.Parser)
	}
	if !ev.Timestamp.IsZero() {
		t.Fatalf("Timestamp = %v, want zero time for static binary triage", ev.Timestamp)
	}
	if ev.FilePath != "dev/shm/libhook.so" {
		t.Fatalf("FilePath = %q, want dev/shm/libhook.so", ev.FilePath)
	}

	// Verify every required Extra key is present.
	requiredKeys := []string{
		"file_path",
		"sha256",
		"elf_class",
		"machine",
		"elf_type",
		"entry_point",
		"section_count",
		"has_rwx_load",
		"is_upx_packed",
		"is_stripped",
		"is_sectionless",
		"rpath",
		"runpath",
		"needed_libs",
		"has_init_array",
		"anomalies",
		"file_size",
		"claim_note",
	}
	for _, k := range requiredKeys {
		if _, ok := ev.Extra[k]; !ok {
			t.Errorf("missing required Extra key %q", k)
		}
	}

	wantSum := sha256.Sum256(elfBytes)
	wantHash := hex.EncodeToString(wantSum[:])
	if ev.Extra["sha256"] != wantHash {
		t.Errorf("Extra[sha256] = %q, want %q", ev.Extra["sha256"], wantHash)
	}
	if ev.Extra["file_path"] != "dev/shm/libhook.so" {
		t.Errorf("Extra[file_path] = %q, want dev/shm/libhook.so", ev.Extra["file_path"])
	}
	if ev.Extra["elf_class"] != "ELF64" {
		t.Errorf("Extra[elf_class] = %q, want ELF64", ev.Extra["elf_class"])
	}
	if ev.Extra["machine"] != "EM_X86_64" {
		t.Errorf("Extra[machine] = %q, want EM_X86_64", ev.Extra["machine"])
	}
	if ev.Extra["elf_type"] != "ET_DYN" {
		t.Errorf("Extra[elf_type] = %q, want ET_DYN", ev.Extra["elf_type"])
	}
	if ev.Extra["entry_point"] != "0x401000" {
		t.Errorf("Extra[entry_point] = %q, want 0x401000", ev.Extra["entry_point"])
	}
	if ev.Extra["has_rwx_load"] != "true" {
		t.Errorf("Extra[has_rwx_load] = %q, want true", ev.Extra["has_rwx_load"])
	}
	if ev.Extra["is_upx_packed"] != "false" {
		t.Errorf("Extra[is_upx_packed] = %q, want false", ev.Extra["is_upx_packed"])
	}
	if ev.Extra["is_stripped"] != "true" {
		t.Errorf("Extra[is_stripped] = %q, want true", ev.Extra["is_stripped"])
	}
	if ev.Extra["is_sectionless"] != "false" {
		t.Errorf("Extra[is_sectionless] = %q, want false", ev.Extra["is_sectionless"])
	}
	if ev.Extra["rpath"] != "/tmp/evil" {
		t.Errorf("Extra[rpath] = %q, want /tmp/evil", ev.Extra["rpath"])
	}
	if ev.Extra["needed_libs"] != "libc.so.6" {
		t.Errorf("Extra[needed_libs] = %q, want libc.so.6", ev.Extra["needed_libs"])
	}
	if ev.Extra["has_init_array"] != "true" {
		t.Errorf("Extra[has_init_array] = %q, want true", ev.Extra["has_init_array"])
	}
	if ev.Extra["anomalies"] != "rwx_pt_load,suspicious_rpath,temp_shared_object_ctor" {
		t.Errorf("Extra[anomalies] = %q, want rwx_pt_load,suspicious_rpath,temp_shared_object_ctor", ev.Extra["anomalies"])
	}
	if ev.Extra["file_size"] != strconv.Itoa(len(elfBytes)) {
		t.Errorf("Extra[file_size] = %q, want %d", ev.Extra["file_size"], len(elfBytes))
	}
	if ev.Extra["claim_note"] == "" {
		t.Error("Extra[claim_note] must be non-empty")
	}

	// Verify RawEvidence decodes back into elftriage.Report cleanly.
	var decoded et.Report
	if err := json.Unmarshal([]byte(res.Raw[0].Raw), &decoded); err != nil {
		t.Fatalf("RawEvidence is not valid JSON Report: %v", err)
	}
	if decoded.SHA256 != wantHash || !decoded.HasRWXLoad || !decoded.HasInitArray {
		t.Fatalf("decoded raw report mismatch: %+v", decoded)
	}
}

func TestParseNonELFReturnsError(t *testing.T) {
	dir := t.TempDir()
	txtPath := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(txtPath, []byte("not an elf binary"), 0o600); err != nil {
		t.Fatalf("write text file: %v", err)
	}
	p := New()
	if _, err := p.Parse(txtPath); err == nil {
		t.Fatal("expected Parse to fail on non-ELF file")
	}
}

// buildTestELF64SharedWithAnomalies creates a synthetic minimal ELF64 ET_DYN
// binary with an RWX PT_LOAD segment, .init_array section, DT_RPATH=/tmp/evil,
// and DT_NEEDED=libc.so.6.
func buildTestELF64SharedWithAnomalies() []byte {
	var buf bytes.Buffer
	buf.Write(make([]byte, 64)) // ELF64 header placeholder

	phoff := uint64(buf.Len())
	_ = binary.Write(&buf, binary.LittleEndian, elf.Prog64{
		Type:  uint32(elf.PT_LOAD),
		Flags: uint32(elf.PF_R | elf.PF_W | elf.PF_X),
		Align: 0x1000,
	})

	var dynstr bytes.Buffer
	dynstr.WriteByte(0)
	libcOff := uint64(dynstr.Len())
	dynstr.WriteString("libc.so.6")
	dynstr.WriteByte(0)
	rpathOff := uint64(dynstr.Len())
	dynstr.WriteString("/tmp/evil")
	dynstr.WriteByte(0)

	var dyn bytes.Buffer
	_ = binary.Write(&dyn, binary.LittleEndian, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: libcOff})
	_ = binary.Write(&dyn, binary.LittleEndian, elf.Dyn64{Tag: int64(elf.DT_RPATH), Val: rpathOff})
	_ = binary.Write(&dyn, binary.LittleEndian, elf.Dyn64{Tag: int64(elf.DT_NULL), Val: 0})

	initData := make([]byte, 8)
	binary.LittleEndian.PutUint64(initData, 0x401000)

	type sec struct {
		name    string
		typ     elf.SectionType
		flags   elf.SectionFlag
		data    []byte
		link    uint32
		entsize uint64
	}

	secs := []sec{
		{name: "", typ: elf.SHT_NULL},
		{name: ".init_array", typ: elf.SHT_INIT_ARRAY, flags: elf.SHF_WRITE | elf.SHF_ALLOC, data: initData, entsize: 8},
		{name: ".dynstr", typ: elf.SHT_STRTAB, flags: elf.SHF_ALLOC, data: dynstr.Bytes()},
		{name: ".dynamic", typ: elf.SHT_DYNAMIC, flags: elf.SHF_WRITE | elf.SHF_ALLOC, data: dyn.Bytes(), link: 2, entsize: 16},
	}

	var shstrtab bytes.Buffer
	shstrtab.WriteByte(0)
	nameOffs := make([]uint32, len(secs)+1)
	for i, s := range secs {
		if s.name == "" {
			continue
		}
		nameOffs[i] = uint32(shstrtab.Len())
		shstrtab.WriteString(s.name)
		shstrtab.WriteByte(0)
	}
	shstrIdx := uint16(len(secs))
	nameOffs[shstrIdx] = uint32(shstrtab.Len())
	shstrtab.WriteString(".shstrtab")
	shstrtab.WriteByte(0)
	secs = append(secs, sec{name: ".shstrtab", typ: elf.SHT_STRTAB, data: shstrtab.Bytes()})

	shdrs := make([]elf.Section64, len(secs))
	for i, s := range secs {
		if i == 0 {
			continue
		}
		for buf.Len()%8 != 0 {
			buf.WriteByte(0)
		}
		off := uint64(buf.Len())
		buf.Write(s.data)
		shdrs[i] = elf.Section64{
			Name:      nameOffs[i],
			Type:      uint32(s.typ),
			Flags:     uint64(s.flags),
			Off:       off,
			Size:      uint64(len(s.data)),
			Link:      s.link,
			Addralign: 8,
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

	hdr := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{
			0x7f, 'E', 'L', 'F',
			byte(elf.ELFCLASS64),
			byte(elf.ELFDATA2LSB),
			byte(elf.EV_CURRENT),
		},
		Type:      uint16(elf.ET_DYN),
		Machine:   uint16(elf.EM_X86_64),
		Version:   uint32(elf.EV_CURRENT),
		Entry:     0x401000,
		Phoff:     phoff,
		Shoff:     shoff,
		Ehsize:    64,
		Phentsize: 56,
		Phnum:     1,
		Shentsize: 64,
		Shnum:     uint16(len(shdrs)),
		Shstrndx:  shstrIdx,
	}
	var hdrBuf bytes.Buffer
	_ = binary.Write(&hdrBuf, binary.LittleEndian, hdr)
	out := buf.Bytes()
	copy(out[:64], hdrBuf.Bytes())
	return out
}
