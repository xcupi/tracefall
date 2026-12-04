// Package rdpcache parses Windows Remote Desktop client (mstsc.exe) persistent
// bitmap cache files:
//   - Windows 8/10/11: Cache*.bin ("RDP8bmp\x00" header + 32-bit BGRA tiles)
//   - Legacy Windows XP/Vista/7: bcache*.bmc (16-byte tile headers + pixel data)
//
// Bitmap caches preserve visual fragments of remote desktop sessions (such as
// lateral movement screens) even when remote Event Logs are unavailable.
package rdpcache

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

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "rdpcache@1"
	maxFileBytes = 256 << 20 // 256 MiB
	maxTiles     = 200_000
	rdp8HdrSize  = 12
)

var rdp8Magic = []byte{'R', 'D', 'P', '8', 'b', 'm', 'p', 0x00}

// ErrNotRDPCache indicates the file is neither an RDP8bmp cache nor a valid legacy BMC cache.
var ErrNotRDPCache = errors.New("rdpcache: unrecognized RDP bitmap cache format")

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
func (Parser) ArtifactType() string { return model.ArtifactWindowsRDPBitmapCache }

// Detect matches MSTSC persistent bitmap cache files:
//   - bcache*.bmc
//   - Cache*.bin under Terminal Server Client/Cache/
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if strings.HasPrefix(base, "bcache") && strings.HasSuffix(base, ".bmc") {
		return true
	}
	if strings.HasPrefix(base, "cache") && strings.HasSuffix(base, ".bin") {
		return strings.Contains(norm, "terminal server client/cache/")
	}
	return false
}

// DetectContent identifies renamed Windows 8/10/11 RDP8bmp cache files by exact
// 8-byte signature ("RDP8bmp\x00"). Legacy .bmc files lack a unique global magic
// and are matched by Detect + ConfirmContent instead.
func (Parser) DetectContent(header []byte) bool {
	return isRDP8Header(header)
}

// ConfirmContent verifies either an RDP8bmp header or a valid legacy BMC tile header.
func (Parser) ConfirmContent(header []byte) bool {
	if isRDP8Header(header) {
		return true
	}
	_, ok := detectLegacyBMCOffset(header)
	return ok
}

func isRDP8Header(header []byte) bool {
	return len(header) >= rdp8HdrSize && bytes.Equal(header[0:8], rdp8Magic)
}

func isValidBMCDim(d uint16) bool {
	switch d {
	case 16, 32, 64, 128, 256:
		return true
	default:
		return false
	}
}

// detectLegacyBMCOffset checks whether a header begins with a legacy BMC tile
// header at offset 0 or after a 12-byte file header.
func detectLegacyBMCOffset(buf []byte) (int64, bool) {
	for _, start := range []int{0, 12} {
		if len(buf) < start+16 {
			continue
		}
		w := binary.LittleEndian.Uint16(buf[start+8 : start+10])
		h := binary.LittleEndian.Uint16(buf[start+10 : start+12])
		sz := binary.LittleEndian.Uint16(buf[start+12 : start+14])
		if isValidBMCDim(w) && isValidBMCDim(h) && sz > 0 && uint32(sz) <= uint32(w)*uint32(h)*4 {
			return int64(start), true
		}
	}
	return 0, false
}

// Parse inspects an RDP bitmap cache file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

type cacheSummary struct {
	Format          string
	Version         uint32
	TileCount       int
	DistinctKeys    int
	NonBlankTiles   int
	TextLikeTiles   int
	MinW, MinH      uint16
	MaxW, MaxH      uint16
	TotalPixelBytes int64
	SampleKeys      []string
}

// ParseWithContext validates and inventories all bitmap tiles in a Cache*.bin
// or bcache*.bmc file, returning an EventRDPBitmapCache summary with file hash,
// tile counts, dimensions, and sample tile keys.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() < rdp8HdrSize {
		return parsers.ParseResult{}, ErrNotRDPCache
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("rdpcache: file exceeds %d bytes", maxFileBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	// Hash the whole cache file for deduplication and provenance.
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return parsers.ParseResult{}, err
	}
	cacheSHA := hex.EncodeToString(hasher.Sum(nil))

	var head [64]byte
	n, _ := f.ReadAt(head[:], 0)
	hdr := head[:n]

	var sum cacheSummary
	if isRDP8Header(hdr) {
		sum, err = parseRDP8(f, st.Size(), binary.LittleEndian.Uint32(hdr[8:12]))
		if err != nil {
			return parsers.ParseResult{}, err
		}
	} else if startOff, ok := detectLegacyBMCOffset(hdr); ok {
		sum, err = parseLegacyBMC(f, st.Size(), startOff)
		if err != nil {
			return parsers.ParseResult{}, err
		}
	} else {
		return parsers.ParseResult{}, ErrNotRDPCache
	}

	if sum.TileCount == 0 {
		return parsers.ParseResult{}, nil
	}

	user := extractUserFromPath(ctx.EvidencePath)
	if user == "" {
		user = extractUserFromPath(absPath)
	}
	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = filepath.Base(absPath)
	}

	minDims := fmt.Sprintf("%dx%d", sum.MinW, sum.MinH)
	maxDims := fmt.Sprintf("%dx%d", sum.MaxW, sum.MaxH)

	extra := map[string]string{
		"cache_format":       sum.Format,
		"format_version":     strconv.FormatUint(uint64(sum.Version), 10),
		"tile_count":         strconv.Itoa(sum.TileCount),
		"distinct_tile_keys": strconv.Itoa(sum.DistinctKeys),
		"non_blank_tiles":    strconv.Itoa(sum.NonBlankTiles),
		"text_like_tiles":    strconv.Itoa(sum.TextLikeTiles),
		"min_tile_dims":      minDims,
		"max_tile_dims":      maxDims,
		"total_pixel_bytes":  strconv.FormatInt(sum.TotalPixelBytes, 10),
		"cache_sha256":       cacheSHA,
	}
	if len(sum.SampleKeys) > 0 {
		extra["sample_tile_keys"] = strings.Join(sum.SampleKeys, ",")
	}

	rawObj := map[string]any{
		"source":             evPath,
		"cache_format":       sum.Format,
		"format_version":     sum.Version,
		"file_size":          st.Size(),
		"cache_sha256":       cacheSHA,
		"tile_count":         sum.TileCount,
		"distinct_tile_keys": sum.DistinctKeys,
		"non_blank_tiles":    sum.NonBlankTiles,
		"text_like_tiles":    sum.TextLikeTiles,
		"min_tile_dims":      minDims,
		"max_tile_dims":      maxDims,
		"total_pixel_bytes":  sum.TotalPixelBytes,
		"sample_tile_keys":   sum.SampleKeys,
	}
	rawBytes, _ := json.Marshal(rawObj)

	ref := fmt.Sprintf("%s:tiles=%d", filepath.Base(evPath), sum.TileCount)
	ev := model.Event{
		User:            user,
		EventType:       model.EventRDPBitmapCache,
		Provider:        "Windows-RDP-BitmapCache",
		FilePath:        evPath,
		ArtifactType:    model.ArtifactWindowsRDPBitmapCache,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}

	return parsers.ParseResult{
		Events: []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             string(rawBytes),
		}},
	}, nil
}

func parseRDP8(r io.ReaderAt, fileSize int64, ver uint32) (cacheSummary, error) {
	sum := cacheSummary{
		Format:  "rdp8_bin",
		Version: ver,
	}
	seenKeys := make(map[uint64]struct{})
	var tileHdr [12]byte
	var sampleBuf [256]byte
	offset := int64(rdp8HdrSize)

	for offset+12 <= fileSize && sum.TileCount < maxTiles {
		if _, err := r.ReadAt(tileHdr[:], offset); err != nil {
			break
		}
		key := binary.LittleEndian.Uint64(tileHdr[0:8])
		w := binary.LittleEndian.Uint16(tileHdr[8:10])
		h := binary.LittleEndian.Uint16(tileHdr[10:12])
		if w == 0 || h == 0 || w > 512 || h > 512 {
			break
		}
		pixelBytes := int64(w) * int64(h) * 4
		if offset+12+pixelBytes > fileSize {
			break
		}

		updateSummary(&sum, seenKeys, key, w, h, pixelBytes, r, offset+12, sampleBuf[:])
		offset += 12 + pixelBytes
	}
	sum.DistinctKeys = len(seenKeys)
	return sum, nil
}

func parseLegacyBMC(r io.ReaderAt, fileSize int64, startOff int64) (cacheSummary, error) {
	sum := cacheSummary{
		Format:  "legacy_bmc",
		Version: 1,
	}
	seenKeys := make(map[uint64]struct{})
	var tileHdr [16]byte
	var sampleBuf [256]byte
	offset := startOff

	for offset+16 <= fileSize && sum.TileCount < maxTiles {
		if _, err := r.ReadAt(tileHdr[:], offset); err != nil {
			break
		}
		key := binary.LittleEndian.Uint64(tileHdr[0:8])
		w := binary.LittleEndian.Uint16(tileHdr[8:10])
		h := binary.LittleEndian.Uint16(tileHdr[10:12])
		sz := binary.LittleEndian.Uint16(tileHdr[12:14])
		if w == 0 || h == 0 || w > 512 || h > 512 || sz == 0 || uint32(sz) > uint32(w)*uint32(h)*4 {
			break
		}
		pixelBytes := int64(sz)
		if offset+16+pixelBytes > fileSize {
			break
		}

		updateSummary(&sum, seenKeys, key, w, h, pixelBytes, r, offset+16, sampleBuf[:])
		offset += 16 + pixelBytes
	}
	sum.DistinctKeys = len(seenKeys)
	return sum, nil
}

func updateSummary(sum *cacheSummary, seen map[uint64]struct{}, key uint64, w, h uint16, pixelBytes int64, r io.ReaderAt, pixOff int64, sampleBuf []byte) {
	sum.TileCount++
	sum.TotalPixelBytes += pixelBytes
	if sum.MinW == 0 || w < sum.MinW {
		sum.MinW = w
	}
	if sum.MinH == 0 || h < sum.MinH {
		sum.MinH = h
	}
	if w > sum.MaxW {
		sum.MaxW = w
	}
	if h > sum.MaxH {
		sum.MaxH = h
	}
	if _, ok := seen[key]; !ok {
		seen[key] = struct{}{}
		if len(sum.SampleKeys) < 8 {
			sum.SampleKeys = append(sum.SampleKeys, fmt.Sprintf("%016x", key))
		}
	}
	toRead := len(sampleBuf)
	if int64(toRead) > pixelBytes {
		toRead = int(pixelBytes)
	}
	nonBlank := false
	if toRead > 0 {
		n, _ := r.ReadAt(sampleBuf[:toRead], pixOff)
		if isNonBlank(sampleBuf[:n]) {
			sum.NonBlankTiles++
			nonBlank = true
		}
	}
	// Score full uncompressed 32-bit BGRA/RGBA tiles for high-contrast text-like content.
	expected32 := int64(w) * int64(h) * 4
	if pixelBytes == expected32 && pixelBytes <= maxScoredTileBytes {
		pix := make([]byte, pixelBytes)
		if _, err := r.ReadAt(pix, pixOff); err == nil {
			if !nonBlank && isNonBlank(pix) {
				sum.NonBlankTiles++
			}
			if _, isText := ScoreTextLikeTile(pix, int(w), int(h)); isText {
				sum.TextLikeTiles++
			}
		}
	}
}

func isNonBlank(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	first := b[0]
	for _, v := range b[1:] {
		if v != first {
			return true
		}
	}
	return false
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
