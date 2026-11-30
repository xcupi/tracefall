package rdpcache

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func buildRDP8Cache(tiles []struct {
	key   uint64
	w, h  uint16
	blank bool
}) []byte {
	var buf bytes.Buffer
	buf.Write(rdp8Magic)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
	for _, t := range tiles {
		_ = binary.Write(&buf, binary.LittleEndian, t.key)
		_ = binary.Write(&buf, binary.LittleEndian, t.w)
		_ = binary.Write(&buf, binary.LittleEndian, t.h)
		pix := make([]byte, int(t.w)*int(t.h)*4)
		if !t.blank {
			for i := range pix {
				pix[i] = byte(i % 251)
			}
		}
		buf.Write(pix)
	}
	return buf.Bytes()
}

func buildLegacyBMC(tiles []struct {
	key  uint64
	w, h uint16
	size uint16
}) []byte {
	var buf bytes.Buffer
	for _, t := range tiles {
		_ = binary.Write(&buf, binary.LittleEndian, t.key)
		_ = binary.Write(&buf, binary.LittleEndian, t.w)
		_ = binary.Write(&buf, binary.LittleEndian, t.h)
		_ = binary.Write(&buf, binary.LittleEndian, t.size)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
		pix := make([]byte, t.size)
		for i := range pix {
			pix[i] = byte((i * 7) % 255)
		}
		buf.Write(pix)
	}
	return buf.Bytes()
}

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	if !p.Detect(`Users\bob\AppData\Local\Microsoft\Terminal Server Client\Cache\Cache0000.bin`) {
		t.Fatal("expected Detect true for Terminal Server Client Cache0000.bin")
	}
	if !p.Detect(`Users\bob\AppData\Local\Microsoft\Terminal Server Client\Cache\bcache24.bmc`) {
		t.Fatal("expected Detect true for bcache24.bmc")
	}
	if p.Detect(`Users\bob\AppData\Local\Google\Chrome\Cache0000.bin`) {
		t.Fatal("expected Detect false for unrelated Cache0000.bin")
	}
	if p.ConfirmContent([]byte("not an rdp bitmap cache file")) {
		t.Fatal("expected ConfirmContent false for plain text")
	}
}

func TestParseRDP8AndLegacyBMC(t *testing.T) {
	p := New()

	// Modern RDP8bmp Cache0000.bin
	rdp8 := buildRDP8Cache([]struct {
		key   uint64
		w, h  uint16
		blank bool
	}{
		{key: 0x1111222233334444, w: 64, h: 64, blank: false},
		{key: 0x5555666677778888, w: 64, h: 64, blank: true},
		{key: 0x1111222233334444, w: 32, h: 32, blank: false},
	})
	dir := t.TempDir()
	fp := filepath.Join(dir, "Cache0000.bin")
	if err := os.WriteFile(fp, rdp8, 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.DetectContent(rdp8[:32]) || !p.ConfirmContent(rdp8[:32]) {
		t.Fatal("expected DetectContent & ConfirmContent true for RDP8bmp")
	}
	res, err := p.ParseWithContext(fp, parsers.ParseContext{
		EvidencePath: "Users/bob/AppData/Local/Microsoft/Terminal Server Client/Cache/Cache0000.bin",
	})
	if err != nil {
		t.Fatalf("ParseWithContext rdp8 error: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("expected 1 summary event, got %d", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventRDPBitmapCache || ev.User != "bob" {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if ev.Extra["cache_format"] != "rdp8_bin" || ev.Extra["tile_count"] != "3" || ev.Extra["distinct_tile_keys"] != "2" || ev.Extra["non_blank_tiles"] != "2" {
		t.Fatalf("unexpected extra: %+v", ev.Extra)
	}
	if ev.Extra["min_tile_dims"] != "32x32" || ev.Extra["max_tile_dims"] != "64x64" {
		t.Fatalf("unexpected dims: %+v", ev.Extra)
	}

	// Legacy bcache24.bmc
	bmc := buildLegacyBMC([]struct {
		key  uint64
		w, h uint16
		size uint16
	}{
		{key: 0xaaaabbbbccccdddd, w: 64, h: 64, size: 8192},
		{key: 0x1234123412341234, w: 64, h: 64, size: 8192},
	})
	fp2 := filepath.Join(dir, "bcache24.bmc")
	if err := os.WriteFile(fp2, bmc, 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.ConfirmContent(bmc[:32]) {
		t.Fatal("expected ConfirmContent true for legacy BMC")
	}
	res2, err := p.ParseWithContext(fp2, parsers.ParseContext{
		EvidencePath: "Users/charlie/AppData/Local/Microsoft/Terminal Server Client/Cache/bcache24.bmc",
	})
	if err != nil {
		t.Fatalf("ParseWithContext bmc error: %v", err)
	}
	if len(res2.Events) != 1 || res2.Events[0].Extra["cache_format"] != "legacy_bmc" || res2.Events[0].Extra["tile_count"] != "2" {
		t.Fatalf("unexpected legacy BMC result: %+v", res2.Events)
	}
}
