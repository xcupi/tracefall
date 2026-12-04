package rdpcache

import (
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"sort"
)

const (
	// maxScoredTileBytes bounds per-tile pixel buffer allocation (512x512x4 = 1 MiB).
	maxScoredTileBytes = 512 * 512 * 4
	defaultContactCols = 8
	contactTilePad     = 2
)

// DecodedTile holds one decoded 32-bit BGRA/RGBA RDP bitmap tile alongside its
// high-contrast text-likeness score.
type DecodedTile struct {
	Key       uint64
	Width     int
	Height    int
	Pixels    []byte
	TextScore float64
}

// ScoreTextLikeTile evaluates a 32-bit BGRA/RGBA bitmap tile for high-contrast
// bimodal pixel distributions and sharp stroke edges typical of Notepad, CMD,
// PowerShell, or terminal windows.
//
// Returns a normalized score in [0.0, 1.0] and whether the tile classifies as
// text-like.
func ScoreTextLikeTile(pixels []byte, width, height int) (float64, bool) {
	if width <= 0 || height <= 0 {
		return 0, false
	}
	totalPixels := width * height
	if len(pixels) < totalPixels*4 {
		return 0, false
	}

	lum := make([]uint8, totalPixels)
	var brightCount, darkCount int

	for i := 0; i < totalPixels; i++ {
		off := i * 4
		// BGRA (and RGBA for grayscale/high-contrast text) luminance approximation:
		// Y = (114*B + 587*G + 299*R) / 1000
		b := int(pixels[off])
		g := int(pixels[off+1])
		r := int(pixels[off+2])
		y := (114*b + 587*g + 299*r) / 1000
		if y > 255 {
			y = 255
		}
		lum[i] = uint8(y)
		if y >= 190 {
			brightCount++
		} else if y <= 70 {
			darkCount++
		}
	}

	fTotal := float64(totalPixels)
	brightRatio := float64(brightCount) / fTotal
	darkRatio := float64(darkCount) / fTotal
	bimodalRatio := brightRatio + darkRatio

	// Must have meaningful amounts of BOTH bright and dark pixels, with the
	// majority of the tile in those high-contrast extremes (filtering out solid
	// fills and smooth gradients/photos).
	if brightRatio < 0.03 || darkRatio < 0.03 || bimodalRatio < 0.55 {
		return 0, false
	}

	// Count sharp high-contrast horizontal and vertical edges (glyph strokes).
	var strongEdges int
	var edgePairs int
	for y := 0; y < height; y++ {
		row := y * width
		for x := 0; x < width; x++ {
			cur := int(lum[row+x])
			if x+1 < width {
				edgePairs++
				diff := cur - int(lum[row+x+1])
				if diff < 0 {
					diff = -diff
				}
				if diff >= 100 {
					strongEdges++
				}
			}
			if y+1 < height {
				edgePairs++
				diff := cur - int(lum[row+width+x])
				if diff < 0 {
					diff = -diff
				}
				if diff >= 100 {
					strongEdges++
				}
			}
		}
	}
	if edgePairs == 0 {
		return 0, false
	}
	edgeRatio := float64(strongEdges) / float64(edgePairs)

	// Text tiles have substantial stroke transitions (unlike a two-tone solid
	// rectangle split which has very few edges).
	if edgeRatio < 0.025 {
		return 0, false
	}

	// Score combines bimodal contrast coverage (0..0.5) and edge density (0..0.5).
	edgeScore := edgeRatio * 2.5
	if edgeScore > 0.5 {
		edgeScore = 0.5
	}
	score := bimodalRatio*0.5 + edgeScore
	if score > 1.0 {
		score = 1.0
	}
	return score, true
}

// ExtractTextLikeTiles reads an RDP8bmp (Cache*.bin) or uncompressed 32-bit
// legacy BMC cache file, scores every tile for high-contrast text-like content,
// and returns up to maxCount highest-scoring text-like tiles sorted descending
// by TextScore.
func ExtractTextLikeTiles(absPath string, maxCount int) ([]DecodedTile, error) {
	if maxCount <= 0 {
		maxCount = 64
	}
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	if st.Size() < rdp8HdrSize {
		return nil, ErrNotRDPCache
	}
	if st.Size() > maxFileBytes {
		return nil, fmt.Errorf("rdpcache: file exceeds %d bytes", maxFileBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var head [64]byte
	n, _ := f.ReadAt(head[:], 0)
	hdr := head[:n]

	var tiles []DecodedTile
	if isRDP8Header(hdr) {
		tiles = scanTextTilesRDP8(f, st.Size())
	} else if startOff, ok := detectLegacyBMCOffset(hdr); ok {
		tiles = scanTextTilesLegacyBMC(f, st.Size(), startOff)
	} else {
		return nil, ErrNotRDPCache
	}

	sort.SliceStable(tiles, func(i, j int) bool {
		if tiles[i].TextScore != tiles[j].TextScore {
			return tiles[i].TextScore > tiles[j].TextScore
		}
		return tiles[i].Key < tiles[j].Key
	})
	if len(tiles) > maxCount {
		tiles = tiles[:maxCount]
	}
	return tiles, nil
}

func scanTextTilesRDP8(r io.ReaderAt, fileSize int64) []DecodedTile {
	var out []DecodedTile
	var tileHdr [12]byte
	offset := int64(rdp8HdrSize)
	count := 0

	for offset+12 <= fileSize && count < maxTiles {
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
		count++
		if pixelBytes <= maxScoredTileBytes {
			pix := make([]byte, pixelBytes)
			if _, err := r.ReadAt(pix, offset+12); err == nil {
				if score, ok := ScoreTextLikeTile(pix, int(w), int(h)); ok {
					out = append(out, DecodedTile{
						Key:       key,
						Width:     int(w),
						Height:    int(h),
						Pixels:    pix,
						TextScore: score,
					})
				}
			}
		}
		offset += 12 + pixelBytes
	}
	return out
}

func scanTextTilesLegacyBMC(r io.ReaderAt, fileSize int64, startOff int64) []DecodedTile {
	var out []DecodedTile
	var tileHdr [16]byte
	offset := startOff
	count := 0

	for offset+16 <= fileSize && count < maxTiles {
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
		count++
		// Only score uncompressed 32-bit BGRA legacy tiles.
		if pixelBytes == int64(w)*int64(h)*4 && pixelBytes <= maxScoredTileBytes {
			pix := make([]byte, pixelBytes)
			if _, err := r.ReadAt(pix, offset+16); err == nil {
				if score, ok := ScoreTextLikeTile(pix, int(w), int(h)); ok {
					out = append(out, DecodedTile{
						Key:       key,
						Width:     int(w),
						Height:    int(h),
						Pixels:    pix,
						TextScore: score,
					})
				}
			}
		}
		offset += 16 + pixelBytes
	}
	return out
}

// RenderTextTileContactSheet arranges decoded BGRA bitmap tiles into a grid
// contact sheet and encodes it as a PNG to out.
func RenderTextTileContactSheet(tiles []DecodedTile, columns int, out io.Writer) error {
	if out == nil {
		return errors.New("rdpcache: nil output writer")
	}
	if len(tiles) == 0 {
		return errors.New("rdpcache: no tiles to render")
	}
	if columns <= 0 {
		columns = defaultContactCols
	}
	if columns > len(tiles) {
		columns = len(tiles)
	}

	cellW, cellH := 0, 0
	for _, t := range tiles {
		if t.Width > cellW {
			cellW = t.Width
		}
		if t.Height > cellH {
			cellH = t.Height
		}
	}
	if cellW <= 0 || cellH <= 0 {
		return errors.New("rdpcache: invalid tile dimensions")
	}

	rows := (len(tiles) + columns - 1) / columns
	sheetW := columns*cellW + (columns+1)*contactTilePad
	sheetH := rows*cellH + (rows+1)*contactTilePad

	canvas := image.NewNRGBA(image.Rect(0, 0, sheetW, sheetH))
	bg := color.NRGBA{R: 32, G: 32, B: 36, A: 255}
	for y := 0; y < sheetH; y++ {
		for x := 0; x < sheetW; x++ {
			canvas.SetNRGBA(x, y, bg)
		}
	}

	for idx, t := range tiles {
		col := idx % columns
		row := idx / columns
		ox := contactTilePad + col*(cellW+contactTilePad)
		oy := contactTilePad + row*(cellH+contactTilePad)

		for y := 0; y < t.Height; y++ {
			for x := 0; x < t.Width; x++ {
				off := (y*t.Width + x) * 4
				if off+3 >= len(t.Pixels) {
					continue
				}
				// RDP8 tiles are 32-bit BGRA (alpha channel often 0x00, so render opaque).
				canvas.SetNRGBA(ox+x, oy+y, color.NRGBA{
					R: t.Pixels[off+2],
					G: t.Pixels[off+1],
					B: t.Pixels[off],
					A: 255,
				})
			}
		}
	}

	return png.Encode(out, canvas)
}

// RenderContactSheetFromFile extracts high-contrast text-like tiles from an
// RDP bitmap cache file and writes a PNG contact sheet to out, returning the
// number of rendered tiles.
func RenderContactSheetFromFile(absPath string, maxCount, columns int, out io.Writer) (int, error) {
	tiles, err := ExtractTextLikeTiles(absPath, maxCount)
	if err != nil {
		return 0, err
	}
	if len(tiles) == 0 {
		return 0, nil
	}
	if err := RenderTextTileContactSheet(tiles, columns, out); err != nil {
		return 0, err
	}
	return len(tiles), nil
}
