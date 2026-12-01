// Package elftriage implements the elftriage@1 parser for read-only static
// triage of Linux ELF binaries located in explicit staging, quarantine,
// recovered, or binary-triage directories (or explicitly named *.elf).
//
// # Anti-noise scope
//
// Standard OS binary and library trees (/usr/bin, /bin, /sbin, /lib, /usr/lib,
// /lib64) are deliberately excluded from Detect so full filesystem images do
// not flood cases with thousands of benign distro binaries. ConfirmContent
// requires the 4-byte ELF magic signature so scripts, notes, and text files
// sitting in /tmp or /dev/shm are never claimed.
//
// # Forensic invariants
//
//   - Inspected binaries are NEVER executed and reads are bounded to 64 MiB.
//   - Emitted events ALWAYS carry a zero Timestamp: static binary headers do
//     not establish execution time, and filesystem mtimes are never fabricated
//     as execution timestamps.
package elftriage

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	et "tracefall/internal/elftriage"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName             = "elftriage@1"
	artifactLinuxELFBinary = "linux_elf_binary"
	eventLinuxELFTriage    = "linux_elf_triage"
)

var allowedTriageDirs = []string{
	"/tmp/",
	"/var/tmp/",
	"/dev/shm/",
	"/quarantine/",
	"/recovered/",
	"/samples/",
	"/malware/",
	"/triage/binaries/",
	"/suspicious/",
}

var excludedSystemDirs = []string{
	"/usr/bin/",
	"/usr/sbin/",
	"/bin/",
	"/sbin/",
	"/lib/",
	"/usr/lib/",
	"/lib64/",
	"/usr/lib64/",
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

// New returns a new elftriage@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactLinuxELFBinary }

// Detect claims only files located inside explicit triage/staging/quarantine/
// recovered directories or carrying an explicit .elf extension. Standard system
// binary and library trees are never claimed.
func (Parser) Detect(relPath string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}

	cleaned := path.Clean("/" + strings.TrimLeft(norm, "/"))
	if cleaned == "/" {
		return false
	}
	lower := strings.ToLower(cleaned)
	base := path.Base(lower)
	if base == "" || base == "." || base == ".." || base == "/" {
		return false
	}

	// Explicit .elf extension is always accepted (content-confirmed via ELF magic).
	if strings.HasSuffix(base, ".elf") && len(base) > len(".elf") {
		return true
	}

	// Never claim arbitrary binaries under standard OS binary/library trees.
	for _, sysDir := range excludedSystemDirs {
		if strings.Contains(lower, sysDir) {
			return false
		}
	}

	// Only claim files inside explicit triage/staging/quarantine/recovered directories.
	for _, dir := range allowedTriageDirs {
		if strings.Contains(lower, dir) {
			return true
		}
	}
	return false
}

// ConfirmContent confirms that the file begins with the 4-byte ELF magic
// signature (0x7f 'E' 'L' 'F') so text/script files in staging directories
// such as /tmp/ are never claimed.
func (Parser) ConfirmContent(header []byte) bool {
	return et.IsELFMagic(header)
}

// Parse inspects absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext performs bounded read-only static ELF triage of absPath and
// emits a single undated linux_elf_triage event with structured metadata.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	logicalPath := pc.EvidencePath
	if logicalPath == "" {
		logicalPath = filepath.ToSlash(absPath)
	}

	rep, err := et.InspectFile(absPath, logicalPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	extra := map[string]string{
		"file_path":      logicalPath,
		"sha256":         rep.SHA256,
		"elf_class":      rep.Class,
		"machine":        rep.Machine,
		"elf_type":       rep.Type,
		"entry_point":    fmt.Sprintf("0x%x", rep.EntryPoint),
		"section_count":  strconv.Itoa(rep.SectionCount),
		"has_rwx_load":   strconv.FormatBool(rep.HasRWXLoad),
		"is_upx_packed":  strconv.FormatBool(rep.IsUPXPacked),
		"is_stripped":    strconv.FormatBool(rep.IsStripped),
		"is_sectionless": strconv.FormatBool(rep.IsSectionless),
		"rpath":          strings.Join(rep.RPath, ","),
		"runpath":        strings.Join(rep.RunPath, ","),
		"needed_libs":    strings.Join(rep.NeededLibs, ","),
		"has_init_array": strconv.FormatBool(rep.HasInitArray),
		"anomalies":      strings.Join(rep.Anomalies, ","),
		"file_size":      strconv.FormatInt(rep.FileSize, 10),
		"claim_note":     "Static read-only ELF binary metadata triage; does not prove execution or establish execution time.",
	}

	ev := model.Event{
		Timestamp:       time.Time{}, // Static binary analysis: never fabricate execution time.
		EventType:       eventLinuxELFTriage,
		FilePath:        logicalPath,
		ArtifactType:    artifactLinuxELFBinary,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: "elf:0",
		Extra:           extra,
	}

	rawBytes, _ := json.Marshal(rep)
	return parsers.ParseResult{
		Coverage: &model.ParseCoverage{
			RecordsRead: 1,
			Mapped:      1,
		},
		Events: []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ev.SourceReference,
			Raw:             string(rawBytes),
		}},
	}, nil
}
