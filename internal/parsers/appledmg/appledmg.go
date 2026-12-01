// Package appledmg parses macOS Disk Image (.dmg / .sparseimage) headers and
// trailers without reading the full disk image payload:
//
//  1. Encrypted DMG v2 ("encrcdsa" at offset 0): extracts version, IV size,
//     key bits / cipher suite (AES-128 / AES-256), UUID, block size, encrypted
//     data size, and data offset.
//  2. Encrypted DMG v1 ("cdsaencr" at offset 0 or EOF trailer): reports legacy
//     AES-128 encrypted disk image metadata.
//  3. Unencrypted UDIF v4 ("koly" 512-byte trailer at EOF - 512): verifies
//     signature, version == 4, and headerSize == 512, extracting flags, data
//     fork length, optional segment UUID, and sector count.
//
// # Bounded I/O and cryptographic safety
//
// Only the first 512 bytes and last 512 bytes of a file are read, allowing
// instant inspection of multi-gigabyte disk images. Raw keyblobs, KDF salts,
// iteration parameters, and wrapped encryption keys are NEVER copied into
// Event.Extra or RawEvidence.
package appledmg

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName                = "appledmg@1"
	providerName              = "macOS Disk Image"
	artifactAppleEncryptedDMG = "apple_encrypted_dmg"
	eventAppleDMGMetadata     = "apple_dmg_metadata"

	magicEncrV2 = "encrcdsa"
	magicEncrV1 = "cdsaencr"
	magicUDIF   = "koly"

	maxInspectWindow   = 512
	encrV2MinHeaderLen = 72
	udifTrailerSize    = 512
	udifExpectedVer    = 4
	udifExpectedHdrLen = 512

	claimNoteEncrypted = "Apple encrypted DMG header metadata (encrcdsa/cdsaencr); cryptographic keyblobs, KDF salts, and wrapped keys are omitted; DMG headers carry no creation or mount timestamps."
	claimNoteUDIF      = "Apple unencrypted UDIF v4 disk image (koly) trailer metadata; UDIF trailers carry no creation or mount timestamps."
)

// ErrNotAppleDMG indicates the file lacks a recognized Apple encrypted DMG
// ("encrcdsa"/"cdsaencr") header/trailer or valid UDIF v4 ("koly") trailer.
var ErrNotAppleDMG = errors.New("appledmg: file is not a recognized Apple encrypted DMG or UDIF v4 disk image")

// Parser implements parsers.ArtifactParser, parsers.ContentDetector,
// parsers.ContentConfirmer, and parsers.ContextualParser for Apple DMG images.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContextualParser = Parser{}
)

// New returns a new appledmg@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactAppleEncryptedDMG }

// Detect matches .dmg and .sparseimage files case-insensitively while rejecting
// AppleDouble (._*) resource fork sidecar files.
func (Parser) Detect(relPath string) bool {
	norm := normalizeLowerPath(relPath)
	if norm == "" {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == "/" || strings.HasPrefix(base, "._") {
		return false
	}
	return strings.HasSuffix(base, ".dmg") || strings.HasSuffix(base, ".sparseimage")
}

// DetectContent strictly matches ONLY the 8-byte Apple encrypted DMG magic
// ("encrcdsa" v2 or "cdsaencr" v1) at offset 0 so unrelated files are never
// claimed by content sniffing.
func (Parser) DetectContent(header []byte) bool {
	if len(header) < 8 {
		return false
	}
	sig := string(header[:8])
	return sig == magicEncrV2 || sig == magicEncrV1
}

// ConfirmContent accepts encrypted DMG magic at offset 0 or binary disk image
// leading bytes while rejecting obvious non-DMG headers (text, JSON, XML,
// SQLite, ELF, PE, Mach-O, ZIP, bplist00). Full header/EOF trailer validation
// is performed in ParseWithContext.
func (p Parser) ConfirmContent(header []byte) bool {
	if p.DetectContent(header) {
		return true
	}
	if len(header) < 4 {
		return false
	}
	return !isObviousNonDMGHeader(header)
}

// Parse inspects an Apple DMG header/trailer without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext inspects at most the first 512 bytes and last 512 bytes of
// absPath to classify encrypted v2 ("encrcdsa"), encrypted v1 ("cdsaencr"), or
// unencrypted UDIF v4 ("koly") disk images.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.IsDir() {
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrNotAppleDMG)
	}
	fileSize := st.Size()
	if fileSize < 8 {
		return parsers.ParseResult{}, fmt.Errorf("%w: file too small (%d bytes)", ErrNotAppleDMG, fileSize)
	}

	headLen := int64(maxInspectWindow)
	if fileSize < headLen {
		headLen = fileSize
	}
	head := make([]byte, headLen)
	if _, err := f.ReadAt(head, 0); err != nil {
		return parsers.ParseResult{}, err
	}

	tailLen := int64(maxInspectWindow)
	if fileSize < tailLen {
		tailLen = fileSize
	}
	tailOffset := fileSize - tailLen
	tail := make([]byte, tailLen)
	if _, err := f.ReadAt(tail, tailOffset); err != nil {
		return parsers.ParseResult{}, err
	}

	normPath := normalizeEvidencePath(ctx.EvidencePath, absPath)
	user := macOSUserFromPath(ctx.EvidencePath)

	// 1. Encrypted DMG v2 ("encrcdsa" at offset 0).
	if bytes.HasPrefix(head, []byte(magicEncrV2)) {
		if len(head) < encrV2MinHeaderLen {
			return parsers.ParseResult{}, fmt.Errorf("%w: truncated encrcdsa v2 header (%d bytes)", ErrNotAppleDMG, len(head))
		}
		return buildEncrV2Result(head, fileSize, normPath, user), nil
	}

	// 2. Encrypted DMG v1 ("cdsaencr" at offset 0 or EOF trailer).
	if bytes.HasPrefix(head, []byte(magicEncrV1)) ||
		bytes.HasPrefix(tail, []byte(magicEncrV1)) ||
		bytes.HasSuffix(tail, []byte(magicEncrV1)) {
		ref := "dmg:header"
		if !bytes.HasPrefix(head, []byte(magicEncrV1)) {
			ref = "dmg:trailer"
		}
		return buildEncrV1Result(fileSize, normPath, user, ref), nil
	}

	// 3. Unencrypted UDIF v4 ("koly" 512-byte trailer at EOF - 512).
	if fileSize >= udifTrailerSize && len(tail) == udifTrailerSize && string(tail[0:4]) == magicUDIF {
		version := binary.BigEndian.Uint32(tail[4:8])
		headerSize := binary.BigEndian.Uint32(tail[8:12])
		if version == udifExpectedVer && headerSize == udifExpectedHdrLen {
			return buildUDIFV4Result(tail, fileSize, normPath, user), nil
		}
		return parsers.ParseResult{}, fmt.Errorf("%w: invalid koly trailer (version=%d, headerSize=%d)", ErrNotAppleDMG, version, headerSize)
	}

	return parsers.ParseResult{}, ErrNotAppleDMG
}

func buildEncrV2Result(head []byte, fileSize int64, normPath, user string) parsers.ParseResult {
	version := binary.BigEndian.Uint32(head[8:12])
	encIVSize := binary.BigEndian.Uint32(head[12:16])
	keyBits := binary.BigEndian.Uint32(head[24:28])
	dmgUUID := formatUUID(head[32:48])
	blockSize := binary.BigEndian.Uint32(head[48:52])
	dataSize := binary.BigEndian.Uint64(head[56:64])
	dataOffset := binary.BigEndian.Uint64(head[64:72])

	cipherSuite := cipherSuiteForKeyBits(keyBits)

	extra := map[string]string{
		"dmg_format":        "encrypted_v2_encrcdsa",
		"is_encrypted":      "true",
		"cipher_suite":      cipherSuite,
		"key_bits":          strconv.FormatUint(uint64(keyBits), 10),
		"dmg_uuid":          dmgUUID,
		"data_size_bytes":   strconv.FormatUint(dataSize, 10),
		"file_size_bytes":   strconv.FormatInt(fileSize, 10),
		"sector_count":      "",
		"header_version":    strconv.FormatUint(uint64(version), 10),
		"enc_iv_size":       strconv.FormatUint(uint64(encIVSize), 10),
		"block_size":        strconv.FormatUint(uint64(blockSize), 10),
		"data_offset_bytes": strconv.FormatUint(dataOffset, 10),
		"claim_note":        claimNoteEncrypted,
	}

	ref := "dmg:header"
	rawObj := map[string]any{
		"source_file":       normPath,
		"dmg_format":        "encrypted_v2_encrcdsa",
		"is_encrypted":      true,
		"cipher_suite":      cipherSuite,
		"key_bits":          keyBits,
		"dmg_uuid":          dmgUUID,
		"header_version":    version,
		"enc_iv_size":       encIVSize,
		"block_size":        blockSize,
		"data_size_bytes":   dataSize,
		"data_offset_bytes": dataOffset,
		"file_size_bytes":   fileSize,
	}
	return wrapSingleMetadataEvent(normPath, user, ref, extra, rawObj)
}

func buildEncrV1Result(fileSize int64, normPath, user, ref string) parsers.ParseResult {
	extra := map[string]string{
		"dmg_format":      "encrypted_v1_cdsaencr",
		"is_encrypted":    "true",
		"cipher_suite":    "AES-128",
		"key_bits":        "128",
		"dmg_uuid":        "",
		"data_size_bytes": "",
		"file_size_bytes": strconv.FormatInt(fileSize, 10),
		"sector_count":    "",
		"claim_note":      claimNoteEncrypted,
	}

	rawObj := map[string]any{
		"source_file":     normPath,
		"dmg_format":      "encrypted_v1_cdsaencr",
		"is_encrypted":    true,
		"cipher_suite":    "AES-128",
		"key_bits":        128,
		"file_size_bytes": fileSize,
	}
	return wrapSingleMetadataEvent(normPath, user, ref, extra, rawObj)
}

func buildUDIFV4Result(tail []byte, fileSize int64, normPath, user string) parsers.ParseResult {
	version := binary.BigEndian.Uint32(tail[4:8])
	headerSize := binary.BigEndian.Uint32(tail[8:12])
	flags := binary.BigEndian.Uint32(tail[12:16])
	dataForkLength := binary.BigEndian.Uint64(tail[32:40])
	sectorCount := binary.BigEndian.Uint64(tail[492:500])

	dmgUUID := ""
	if !isAllZero(tail[64:80]) {
		dmgUUID = formatUUID(tail[64:80])
	}

	extra := map[string]string{
		"dmg_format":      "udif_v4_koly",
		"is_encrypted":    "false",
		"cipher_suite":    "none",
		"key_bits":        "0",
		"dmg_uuid":        dmgUUID,
		"data_size_bytes": strconv.FormatUint(dataForkLength, 10),
		"file_size_bytes": strconv.FormatInt(fileSize, 10),
		"sector_count":    strconv.FormatUint(sectorCount, 10),
		"header_version":  strconv.FormatUint(uint64(version), 10),
		"udif_flags":      fmt.Sprintf("0x%08x", flags),
		"claim_note":      claimNoteUDIF,
	}

	ref := "dmg:trailer"
	rawObj := map[string]any{
		"source_file":     normPath,
		"dmg_format":      "udif_v4_koly",
		"is_encrypted":    false,
		"cipher_suite":    "none",
		"key_bits":        0,
		"header_version":  version,
		"header_size":     headerSize,
		"udif_flags":      fmt.Sprintf("0x%08x", flags),
		"data_size_bytes": dataForkLength,
		"file_size_bytes": fileSize,
		"sector_count":    sectorCount,
	}
	if dmgUUID != "" {
		rawObj["dmg_uuid"] = dmgUUID
	}
	return wrapSingleMetadataEvent(normPath, user, ref, extra, rawObj)
}

func wrapSingleMetadataEvent(normPath, user, ref string, extra map[string]string, rawObj map[string]any) parsers.ParseResult {
	ev := model.Event{
		Timestamp:       time.Time{},
		User:            user,
		EventType:       eventAppleDMGMetadata,
		Provider:        providerName,
		FilePath:        normPath,
		ArtifactType:    artifactAppleEncryptedDMG,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: ref,
		Extra:           extra,
	}
	rawBytes, _ := json.Marshal(rawObj)
	cov := &model.ParseCoverage{
		RecordsRead: 1,
		Mapped:      1,
		Undated:     1,
	}
	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw:      []model.RawEvidence{{SourceReference: ref, Raw: string(rawBytes)}},
	}
}

func cipherSuiteForKeyBits(bits uint32) string {
	switch bits {
	case 128:
		return "AES-128"
	case 256:
		return "AES-256"
	case 0:
		return "unknown"
	default:
		return fmt.Sprintf("AES-%d", bits)
	}
}

func formatUUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func isAllZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// isObviousNonDMGHeader rejects SQLite, ELF, PE, Mach-O, ZIP, bplist00, JSON,
// XML/HTML, and pure printable ASCII/UTF-8 plain-text files from ConfirmContent.
func isObviousNonDMGHeader(header []byte) bool {
	if len(header) < 4 {
		return true
	}

	// SQLite 3
	if bytes.HasPrefix(header, []byte("SQLite format 3\x00")) {
		return true
	}
	// Binary plist
	if bytes.HasPrefix(header, []byte("bplist00")) {
		return true
	}
	// ELF
	if bytes.HasPrefix(header, []byte{0x7f, 'E', 'L', 'F'}) {
		return true
	}
	// PE / MZ
	if header[0] == 'M' && header[1] == 'Z' {
		return true
	}
	// ZIP
	if bytes.HasPrefix(header, []byte{'P', 'K', 0x03, 0x04}) ||
		bytes.HasPrefix(header, []byte{'P', 'K', 0x05, 0x06}) ||
		bytes.HasPrefix(header, []byte{'P', 'K', 0x07, 0x08}) {
		return true
	}
	// Mach-O 32/64 and Universal/Fat (big and little endian)
	magic32 := binary.BigEndian.Uint32(header[:4])
	switch magic32 {
	case 0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe,
		0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca:
		return true
	}

	// JSON / XML / HTML after optional UTF-8 BOM and ASCII whitespace
	trimmed := bytes.TrimPrefix(header, []byte{0xEF, 0xBB, 0xBF})
	trimmed = bytes.TrimLeft(trimmed, " \t\r\n")
	if len(trimmed) > 0 {
		switch trimmed[0] {
		case '{', '[':
			return true
		case '<':
			lower := bytes.ToLower(trimmed)
			if bytes.HasPrefix(lower, []byte("<?xml")) ||
				bytes.HasPrefix(lower, []byte("<!doctype")) ||
				bytes.HasPrefix(lower, []byte("<html")) ||
				bytes.HasPrefix(lower, []byte("<plist")) {
				return true
			}
		}
	}

	// Pure printable UTF-8 text (e.g., plain text masquerading as .dmg)
	if isPurePrintableText(header) {
		return true
	}
	return false
}

func isPurePrintableText(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func normalizeLowerPath(p string) string {
	return strings.ToLower(strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"), "/"))
}

func normalizeEvidencePath(evidencePath, absPath string) string {
	p := strings.TrimSpace(evidencePath)
	if p == "" {
		return filepath.Base(absPath)
	}
	p = strings.ReplaceAll(p, `\`, "/")
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	return p
}

func macOSUserFromPath(evidencePath string) string {
	p := strings.ReplaceAll(strings.TrimSpace(evidencePath), `\`, "/")
	p = strings.TrimLeft(p, "/")
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	for i, part := range parts {
		if strings.EqualFold(part, "Users") && i+2 < len(parts) {
			name := strings.TrimSpace(parts[i+1])
			if name == "" ||
				strings.EqualFold(name, "Shared") ||
				strings.EqualFold(name, "Guest") ||
				strings.EqualFold(name, "Public") ||
				strings.EqualFold(name, "Default") {
				return ""
			}
			return name
		}
	}
	return ""
}
