// Package elftriage performs bounded, read-only static triage of Linux ELF
// binaries using Go's standard library debug/elf package.
//
// Inspected binaries are NEVER executed. Analysis is strictly bounded to
// MaxInspectBytes (64 MiB) and extracts structural headers, dynamic-linker
// metadata, and high-signal static forensic anomalies.
package elftriage

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

// MaxInspectBytes is the maximum binary size (64 MiB) inspected in memory.
const MaxInspectBytes int64 = 64 << 20

var (
	// ErrNotELF indicates the provided bytes do not begin with the ELF magic header.
	ErrNotELF = errors.New("elftriage: not an ELF binary")
	// ErrTooLarge indicates the binary exceeds MaxInspectBytes.
	ErrTooLarge = errors.New("elftriage: file exceeds maximum inspect size")
)

// Report holds static structural metadata and forensic anomaly indicators
// extracted from a single ELF binary.
type Report struct {
	SHA256        string   `json:"sha256"`
	FileSize      int64    `json:"file_size"`
	Class         string   `json:"elf_class"` // "ELF64" | "ELF32"
	Machine       string   `json:"machine"`
	Type          string   `json:"elf_type"` // "ET_EXEC" | "ET_DYN" | "ET_REL" | ...
	EntryPoint    uint64   `json:"entry_point"`
	SectionCount  int      `json:"section_count"`
	ProgramCount  int      `json:"program_count"`
	HasRWXLoad    bool     `json:"has_rwx_load"`
	IsUPXPacked   bool     `json:"is_upx_packed"`
	IsStripped    bool     `json:"is_stripped"`
	IsSectionless bool     `json:"is_sectionless"`
	RPath         []string `json:"rpath,omitempty"`
	RunPath       []string `json:"runpath,omitempty"`
	NeededLibs    []string `json:"needed_libs,omitempty"`
	HasInitArray  bool     `json:"has_init_array"`
	Anomalies     []string `json:"anomalies,omitempty"`
}

// IsELFMagic reports whether header starts with the 4-byte ELF magic signature
// (0x7f 'E' 'L' 'F').
func IsELFMagic(header []byte) bool {
	return len(header) >= 4 &&
		header[0] == 0x7f &&
		header[1] == 'E' &&
		header[2] == 'L' &&
		header[3] == 'F'
}

// InspectFile performs bounded read-only static triage of the ELF binary at
// absPath, using logicalPath (falling back to absPath when empty) for
// path-sensitive heuristics such as staged shared-object constructors and PAM
// module filename matching.
func InspectFile(absPath, logicalPath string) (Report, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return Report{}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return Report{}, err
	}
	if info.IsDir() {
		return Report{}, fmt.Errorf("elftriage: path %q is a directory", absPath)
	}
	if info.Size() > MaxInspectBytes {
		return Report{}, fmt.Errorf("%w: %d bytes (max %d)", ErrTooLarge, info.Size(), MaxInspectBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxInspectBytes+1))
	if err != nil {
		return Report{}, err
	}
	if int64(len(data)) > MaxInspectBytes {
		return Report{}, fmt.Errorf("%w: exceeds %d bytes", ErrTooLarge, MaxInspectBytes)
	}

	if logicalPath == "" {
		logicalPath = absPath
	}
	return InspectBytes(data, logicalPath)
}

// InspectBytes performs static read-only triage of an in-memory ELF binary.
// filePath is the logical evidence path used for path-sensitive heuristics.
func InspectBytes(data []byte, filePath string) (Report, error) {
	if int64(len(data)) > MaxInspectBytes {
		return Report{}, fmt.Errorf("%w: %d bytes (max %d)", ErrTooLarge, len(data), MaxInspectBytes)
	}
	if !IsELFMagic(data) {
		return Report{}, ErrNotELF
	}

	ef, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return Report{}, fmt.Errorf("elftriage: parsing ELF: %w", err)
	}
	defer ef.Close()

	sum := sha256.Sum256(data)
	rep := Report{
		SHA256:       hex.EncodeToString(sum[:]),
		FileSize:     int64(len(data)),
		Class:        formatClass(ef.Class),
		Machine:      ef.Machine.String(),
		Type:         ef.Type.String(),
		EntryPoint:   ef.Entry,
		SectionCount: len(ef.Sections),
		ProgramCount: len(ef.Progs),
	}

	anomalySet := make(map[string]struct{})
	addAnomaly := func(name string) {
		anomalySet[name] = struct{}{}
	}

	// 1. Check PT_LOAD program headers for RWX (PF_R|PF_W|PF_X).
	const rwxMask = elf.PF_R | elf.PF_W | elf.PF_X
	for _, p := range ef.Progs {
		if p != nil && p.Type == elf.PT_LOAD && (p.Flags&rwxMask) == rwxMask {
			rep.HasRWXLoad = true
			addAnomaly("rwx_pt_load")
			break
		}
	}

	// 2. Check UPX packer signatures in raw bytes or section names.
	if hasUPXSignature(data, ef.Sections) {
		rep.IsUPXPacked = true
		addAnomaly("upx_packed")
	}

	// 3. Check sectionless ELF (e_shnum == 0).
	if len(ef.Sections) == 0 {
		rep.IsSectionless = true
		addAnomaly("sectionless_elf")
	}

	// 4. Check stripped status (.symtab absent). Normal for distro binaries —
	// intentionally NOT flagged as an anomaly on its own.
	hasSymtab := ef.Section(".symtab") != nil || ef.SectionByType(elf.SHT_SYMTAB) != nil
	rep.IsStripped = !hasSymtab

	// 5. Read dynamic tags: DT_NEEDED, DT_RPATH, DT_RUNPATH.
	if needed, err := ef.DynString(elf.DT_NEEDED); err == nil && len(needed) > 0 {
		rep.NeededLibs = needed
	}
	if rpaths, err := ef.DynString(elf.DT_RPATH); err == nil && len(rpaths) > 0 {
		rep.RPath = rpaths
	}
	if runpaths, err := ef.DynString(elf.DT_RUNPATH); err == nil && len(runpaths) > 0 {
		rep.RunPath = runpaths
	}

	for _, entry := range rep.RPath {
		if isSuspiciousRPath(entry) {
			addAnomaly("suspicious_rpath")
			break
		}
	}
	for _, entry := range rep.RunPath {
		if isSuspiciousRPath(entry) {
			addAnomaly("suspicious_rpath")
			break
		}
	}

	// 6. Check .init_array section or DT_INIT_ARRAY dynamic tag.
	if ef.Section(".init_array") != nil || ef.SectionByType(elf.SHT_INIT_ARRAY) != nil {
		rep.HasInitArray = true
	} else if vals, err := ef.DynValue(elf.DT_INIT_ARRAY); err == nil && len(vals) > 0 {
		rep.HasInitArray = true
	}
	if rep.HasInitArray && rep.Type == "ET_DYN" && isSuspiciousStagingPath(filePath) {
		addAnomaly("temp_shared_object_ctor")
	}

	// 7. Check PAM module / libpam consumer importing network exfiltration calls.
	if referencesPAM(rep.NeededLibs, filePath) {
		if syms, err := ef.ImportedSymbols(); err == nil {
			var hasSocket, hasNetOut bool
			for _, s := range syms {
				name := s.Name
				if at := strings.IndexByte(name, '@'); at >= 0 {
					name = name[:at]
				}
				switch name {
				case "socket":
					hasSocket = true
				case "connect", "sendto", "getaddrinfo":
					hasNetOut = true
				}
			}
			if hasSocket && hasNetOut {
				addAnomaly("pam_network_implant_hint")
			}
		}
	}

	if len(anomalySet) > 0 {
		anomalies := make([]string, 0, len(anomalySet))
		for k := range anomalySet {
			anomalies = append(anomalies, k)
		}
		sort.Strings(anomalies)
		rep.Anomalies = anomalies
	}

	return rep, nil
}

func formatClass(c elf.Class) string {
	switch c {
	case elf.ELFCLASS64:
		return "ELF64"
	case elf.ELFCLASS32:
		return "ELF32"
	default:
		return c.String()
	}
}

func hasUPXSignature(data []byte, sections []*elf.Section) bool {
	for _, sig := range [][]byte{[]byte("UPX!"), []byte("UPX0"), []byte("UPX1")} {
		if bytes.Contains(data, sig) {
			return true
		}
	}
	for _, s := range sections {
		if s == nil {
			continue
		}
		if strings.Contains(s.Name, "UPX!") || strings.Contains(s.Name, "UPX0") || strings.Contains(s.Name, "UPX1") {
			return true
		}
	}
	return false
}

func isSuspiciousRPath(raw string) bool {
	if raw == "" {
		return true
	}
	for _, part := range strings.Split(raw, ":") {
		if part == "" || part == "." || strings.HasPrefix(part, "./") {
			return true
		}
		lower := strings.ToLower(part)
		for _, prefix := range []string{"/tmp", "/var/tmp", "/dev/shm", "/home", "/root"} {
			if lower == prefix || strings.HasPrefix(lower, prefix+"/") {
				return true
			}
		}
	}
	return false
}

func isSuspiciousStagingPath(filePath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(filePath), `\`, "/"))
	norm = strings.TrimLeft(norm, "/")
	if norm == "" {
		return false
	}
	wrapped := "/" + norm
	for _, dir := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/"} {
		if strings.Contains(wrapped, dir) {
			return true
		}
	}
	return false
}

func referencesPAM(needed []string, filePath string) bool {
	for _, lib := range needed {
		if strings.Contains(strings.ToLower(lib), "libpam") {
			return true
		}
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(filePath, `\`, "/")))
	return strings.Contains(base, "pam_")
}
