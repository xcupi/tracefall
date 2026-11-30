// Package thumbcache parses Windows Explorer thumbnail cache databases
// (thumbcache_*.db / iconcache_*.db, "CMMM" versions 20, 21, 30, 31, and 32).
//
// Each CMMM entry preserves a file's thumbnail cache identifier (64-bit hash),
// UTF-16LE identifier string, optional Vista extension, CRC-64 data/header
// checksums, detected image format (PNG/JPEG/BMP), and SHA-256 of the cached
// image bytes -- allowing investigators to corroborate visual file presence
// even after the original file has been deleted from disk.
package thumbcache

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "thumbcache@1"
	maxFileBytes = 512 << 20 // 512 MiB
	maxEntries   = 25_000
	headerSize   = 24
)

var cmmmMagic = []byte{'C', 'M', 'M', 'M'}

// ErrNotThumbcache indicates the file does not have a valid CMMM header.
var ErrNotThumbcache = errors.New("thumbcache: invalid CMMM thumbnail cache header")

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
func (Parser) ArtifactType() string { return model.ArtifactWindowsThumbcache }

// Detect matches Windows Explorer thumbcache_*.db and iconcache_*.db files.
// thumbcache_idx.db ("IMMM") is excluded by filename and rejected by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	if base == "thumbcache_idx.db" || base == "iconcache_idx.db" {
		return false
	}
	return (strings.HasPrefix(base, "thumbcache_") || strings.HasPrefix(base, "iconcache_")) &&
		strings.HasSuffix(base, ".db")
}

// DetectContent identifies a renamed CMMM thumbnail cache database by magic,
// supported Windows format version (20/21/30/31/32), and header offset sanity.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeCMMM(header)
}

// ConfirmContent validates the CMMM header before parsing.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeCMMM(header)
}

func looksLikeCMMM(header []byte) bool {
	if len(header) < headerSize || !bytes.Equal(header[0:4], cmmmMagic) {
		return false
	}
	ver := binary.LittleEndian.Uint32(header[4:8])
	if !isSupportedVersion(ver) {
		return false
	}
	firstOff := firstEntryOffset(header, ver)
	return firstOff >= headerSize && firstOff <= 65536
}

func isSupportedVersion(ver uint32) bool {
	switch ver {
	case 20, 21, 30, 31, 32:
		return true
	default:
		return false
	}
}

func firstEntryOffset(hdr []byte, ver uint32) uint32 {
	if ver <= 21 {
		return binary.LittleEndian.Uint32(hdr[12:16])
	}
	return binary.LittleEndian.Uint32(hdr[16:20])
}

func versionLabel(ver uint32) string {
	switch ver {
	case 20:
		return "20 (Vista)"
	case 21:
		return "21 (Windows 7)"
	case 30:
		return "30 (Windows 8)"
	case 31:
		return "31 (Windows 8.1)"
	case 32:
		return "32 (Windows 10/11)"
	default:
		return strconv.FormatUint(uint64(ver), 10)
	}
}

// Parse reads a thumbcache_*.db file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext walks all CMMM entries sequentially from firstEntryOffset
// and emits one EventThumbcacheEntry per populated thumbnail record.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() < headerSize {
		return parsers.ParseResult{}, ErrNotThumbcache
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("thumbcache: file exceeds %d bytes", maxFileBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	var hdr [headerSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return parsers.ParseResult{}, ErrNotThumbcache
	}
	if !looksLikeCMMM(hdr[:]) {
		return parsers.ParseResult{}, ErrNotThumbcache
	}

	ver := binary.LittleEndian.Uint32(hdr[4:8])
	cacheType := binary.LittleEndian.Uint32(hdr[8:12])
	offset := int64(firstEntryOffset(hdr[:], ver))
	if offset >= st.Size() {
		return parsers.ParseResult{}, nil
	}

	user := extractUserFromPath(ctx.EvidencePath)
	if user == "" {
		user = extractUserFromPath(absPath)
	}
	srcName := filepath.Base(absPath)
	if ctx.EvidencePath != "" {
		srcName = ctx.EvidencePath
	}

	var res parsers.ParseResult
	entryIdx := 0
	minFixed := entryFixedHeaderSize(ver)

	for offset+int64(minFixed) <= st.Size() && len(res.Events) < maxEntries {
		fixed := make([]byte, minFixed)
		if _, err := f.ReadAt(fixed, offset); err != nil {
			break
		}
		if !bytes.Equal(fixed[0:4], cmmmMagic) {
			break
		}
		entrySize := binary.LittleEndian.Uint32(fixed[4:8])
		if uint64(entrySize) < uint64(minFixed) || offset+int64(entrySize) > st.Size() {
			break
		}

		entryHash := binary.LittleEndian.Uint64(fixed[8:16])
		var (
			extStr         string
			identLen       uint32
			padLen         uint32
			dataLen        uint32
			dataChecksum   uint64
			headerChecksum uint64
		)
		switch ver {
		case 20:
			extStr = decodeUTF16LE(fixed[16:24])
			identLen = binary.LittleEndian.Uint32(fixed[24:28])
			padLen = binary.LittleEndian.Uint32(fixed[28:32])
			dataLen = binary.LittleEndian.Uint32(fixed[32:36])
			dataChecksum = binary.LittleEndian.Uint64(fixed[36:44])
			headerChecksum = binary.LittleEndian.Uint64(fixed[44:52])
		case 21:
			identLen = binary.LittleEndian.Uint32(fixed[16:20])
			padLen = binary.LittleEndian.Uint32(fixed[20:24])
			dataLen = binary.LittleEndian.Uint32(fixed[24:28])
			dataChecksum = binary.LittleEndian.Uint64(fixed[28:36])
			headerChecksum = binary.LittleEndian.Uint64(fixed[36:44])
		default: // 30, 31, 32
			identLen = binary.LittleEndian.Uint32(fixed[16:20])
			padLen = binary.LittleEndian.Uint32(fixed[20:24])
			dataLen = binary.LittleEndian.Uint32(fixed[24:28])
			// bytes 28..32: unknown uint32
			dataChecksum = binary.LittleEndian.Uint64(fixed[32:40])
			headerChecksum = binary.LittleEndian.Uint64(fixed[40:48])
		}

		needed := uint64(minFixed) + uint64(identLen) + uint64(padLen) + uint64(dataLen)
		if needed > uint64(entrySize) {
			// Corrupt or truncated entry; advance by entrySize to avoid infinite loop.
			offset += int64(entrySize)
			continue
		}

		var ident string
		if identLen > 0 && identLen <= 4096 {
			identBuf := make([]byte, identLen)
			if _, err := f.ReadAt(identBuf, offset+int64(minFixed)); err == nil {
				ident = decodeUTF16LE(identBuf)
			}
		}

		var dataHash string
		imgFmt := "empty"
		if dataLen > 0 {
			dataOff := offset + int64(minFixed) + int64(identLen) + int64(padLen)
			dataBuf := make([]byte, dataLen)
			if _, err := f.ReadAt(dataBuf, dataOff); err == nil {
				sum := sha256.Sum256(dataBuf)
				dataHash = hex.EncodeToString(sum[:])
				imgFmt = sniffImageFormat(dataBuf)
			}
		}

		// Skip completely empty/zeroed placeholder slots.
		if entryHash == 0 && ident == "" && dataLen == 0 {
			offset += int64(entrySize)
			continue
		}

		entryIdx++
		thumbID := fmt.Sprintf("%016x", entryHash)
		extra := map[string]string{
			"thumbcache_id":   thumbID,
			"cache_version":   versionLabel(ver),
			"cache_type":      strconv.FormatUint(uint64(cacheType), 10),
			"image_format":    imgFmt,
			"data_size":       strconv.FormatUint(uint64(dataLen), 10),
			"entry_offset":    strconv.FormatInt(offset, 10),
			"data_checksum":   fmt.Sprintf("%016x", dataChecksum),
			"header_checksum": fmt.Sprintf("%016x", headerChecksum),
		}
		if ident != "" {
			extra["identifier"] = ident
		}
		if dataHash != "" {
			extra["data_sha256"] = dataHash
		}
		if extStr != "" {
			extra["extension"] = extStr
		}
		if dataLen == 0 {
			extra["is_blank"] = "true"
		}

		rawObj := map[string]any{
			"source":          srcName,
			"entry_index":     entryIdx,
			"offset":          offset,
			"entry_size":      entrySize,
			"version":         ver,
			"cache_type":      cacheType,
			"thumbcache_id":   thumbID,
			"identifier":      ident,
			"extension":       extStr,
			"image_format":    imgFmt,
			"data_size":       dataLen,
			"data_sha256":     dataHash,
			"data_checksum":   extra["data_checksum"],
			"header_checksum": extra["header_checksum"],
		}
		rawBytes, _ := json.Marshal(rawObj)

		ref := fmt.Sprintf("entry:%d@0x%x", entryIdx, offset)
		ev := model.Event{
			User:            user,
			EventType:       model.EventThumbcacheEntry,
			Provider:        "Windows-Explorer-Thumbcache",
			FilePath:        ident,
			ArtifactType:    model.ArtifactWindowsThumbcache,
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

		offset += int64(entrySize)
	}

	return res, nil
}

func entryFixedHeaderSize(ver uint32) int {
	switch ver {
	case 20:
		return 52
	case 21:
		return 44
	default:
		return 48
	}
}

func sniffImageFormat(b []byte) string {
	switch {
	case len(b) >= 8 && bytes.Equal(b[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}):
		return "png"
	case len(b) >= 3 && b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff:
		return "jpeg"
	case len(b) >= 2 && b[0] == 'B' && b[1] == 'M':
		return "bmp"
	case len(b) == 0:
		return "empty"
	default:
		return "unknown"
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

func extractUserFromPath(p string) string {
	norm := strings.ReplaceAll(p, `\`, "/")
	parts := strings.Split(norm, "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "users") && parts[i+1] != "" {
			u := parts[i+1]
			if !strings.EqualFold(u, "public") && !strings.EqualFold(u, "default") && !strings.EqualFold(u, "all users") {
				return u
			}
		}
	}
	return ""
}
