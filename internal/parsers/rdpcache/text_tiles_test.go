package rdpcache

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

// makeTextTile synthesizes a 64x64 32-bit BGRA bitmap simulating crisp text
// strokes (either dark text on bright Notepad background, or bright text on
// dark CMD/PowerShell background).
func makeTextTile(darkBackground bool) []byte {
	const w, h = 64, 64
	pix := make([]byte, w*h*4)
	bgVal := byte(250)
	fgVal := byte(12)
	if darkBackground {
		bgVal, fgVal = 12, 240
	}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			val := bgVal
			// Draw crisp synthetic glyph rows & columns (resembling monospace text).
			if (y%10 >= 2 && y%10 <= 7) && (x%6 == 1 || x%6 == 3) {
				val = fgVal
			}
			off := (y*w + x) * 4
			pix[off] = val
			pix[off+1] = val
			pix[off+2] = val
			pix[off+3] = 255
		}
	}
	return pix
}

// makeSolidOrGradientTile synthesizes a non-text smooth gradient tile.
func makeGradientTile() []byte {
	const w, h = 64, 64
	pix := make([]byte, w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			v := byte(90 + (x+y)/2)
			off := (y*w + x) * 4
			pix[off] = v
			pix[off+1] = v
			pix[off+2] = v
			pix[off+3] = 255
		}
	}
	return pix
}

func TestScoreTextLikeTileAndContactSheetPNG(t *testing.T) {
	notepadPix := makeTextTile(false)
	cmdPix := makeTextTile(true)
	gradPix := makeGradientTile()
	blankPix := make([]byte, 64*64*4)

	if score, ok := ScoreTextLikeTile(notepadPix, 64, 64); !ok || score < 0.5 {
		t.Fatalf("expected Notepad-style tile to score text-like, got ok=%v score=%f", ok, score)
	}
	if score, ok := ScoreTextLikeTile(cmdPix, 64, 64); !ok || score < 0.5 {
		t.Fatalf("expected CMD-style tile to score text-like, got ok=%v score=%f", ok, score)
	}
	if _, ok := ScoreTextLikeTile(gradPix, 64, 64); ok {
		t.Fatal("expected smooth gradient tile NOT to score text-like")
	}
	if _, ok := ScoreTextLikeTile(blankPix, 64, 64); ok {
		t.Fatal("expected blank tile NOT to score text-like")
	}

	// Build a synthetic RDP8bmp cache containing 2 text-like tiles + 1 gradient + 1 blank.
	var buf bytes.Buffer
	buf.Write(rdp8Magic)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
	entries := []struct {
		key uint64
		pix []byte
	}{
		{0x0001, notepadPix},
		{0x0002, gradPix},
		{0x0003, cmdPix},
		{0x0004, blankPix},
	}
	for _, e := range entries {
		_ = binary.Write(&buf, binary.LittleEndian, e.key)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(64))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(64))
		buf.Write(e.pix)
	}

	fp := filepath.Join(t.TempDir(), "Cache0001.bin")
	if err := os.WriteFile(fp, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify parser emits text_like_tiles == "2" in Extra.
	res, err := New().Parse(fp)
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	if res.Events[0].Extra["text_like_tiles"] != "2" {
		t.Fatalf("text_like_tiles = %q, want 2 (extra=%+v)", res.Events[0].Extra["text_like_tiles"], res.Events[0].Extra)
	}

	// Verify exported contact sheet renderer produces a valid PNG of the 2 text-like tiles.
	var pngBuf bytes.Buffer
	rendered, err := RenderContactSheetFromFile(fp, 16, 2, &pngBuf)
	if err != nil {
		t.Fatalf("RenderContactSheetFromFile: %v", err)
	}
	if rendered != 2 {
		t.Fatalf("rendered = %d, want 2", rendered)
	}
	img, err := png.Decode(&pngBuf)
	if err != nil {
		t.Fatalf("decoded contact sheet PNG invalid: %v", err)
	}
	b := img.Bounds()
	wantW := 2*64 + 3*contactTilePad
	wantH := 1*64 + 2*contactTilePad
	if b.Dx() != wantW || b.Dy() != wantH {
		t.Fatalf("contact sheet bounds = %dx%d, want %dx%d", b.Dx(), b.Dy(), wantW, wantH)
	}
}
