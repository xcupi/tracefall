package thumbcache

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

func buildCMMMFile(t *testing.T, ver uint32, cacheType uint32, entries []struct {
	hash uint64
	ext  string
	id   string
	data []byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	hdr := make([]byte, 24)
	copy(hdr[0:4], "CMMM")
	binary.LittleEndian.PutUint32(hdr[4:8], ver)
	binary.LittleEndian.PutUint32(hdr[8:12], cacheType)
	if ver <= 21 {
		binary.LittleEndian.PutUint32(hdr[12:16], 24)
		binary.LittleEndian.PutUint32(hdr[16:20], 24)
		binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(entries)))
	} else {
		binary.LittleEndian.PutUint32(hdr[12:16], 0)
		binary.LittleEndian.PutUint32(hdr[16:20], 24)
		binary.LittleEndian.PutUint32(hdr[20:24], 24)
	}
	buf.Write(hdr)

	for _, e := range entries {
		idBytes := encodeUTF16LE(e.id)
		padBytes := []byte{0, 0}
		fixedLen := entryFixedHeaderSize(ver)
		entrySize := uint32(fixedLen + len(idBytes) + len(padBytes) + len(e.data))

		fh := make([]byte, fixedLen)
		copy(fh[0:4], "CMMM")
		binary.LittleEndian.PutUint32(fh[4:8], entrySize)
		binary.LittleEndian.PutUint64(fh[8:16], e.hash)
		switch ver {
		case 20:
			extB := encodeUTF16LE(e.ext)
			copy(fh[16:24], extB)
			binary.LittleEndian.PutUint32(fh[24:28], uint32(len(idBytes)))
			binary.LittleEndian.PutUint32(fh[28:32], uint32(len(padBytes)))
			binary.LittleEndian.PutUint32(fh[32:36], uint32(len(e.data)))
			binary.LittleEndian.PutUint64(fh[36:44], 0x1122334455667788)
			binary.LittleEndian.PutUint64(fh[44:52], 0xaabbccddeeff0011)
		case 21:
			binary.LittleEndian.PutUint32(fh[16:20], uint32(len(idBytes)))
			binary.LittleEndian.PutUint32(fh[20:24], uint32(len(padBytes)))
			binary.LittleEndian.PutUint32(fh[24:28], uint32(len(e.data)))
			binary.LittleEndian.PutUint64(fh[28:36], 0x1122334455667788)
			binary.LittleEndian.PutUint64(fh[36:44], 0xaabbccddeeff0011)
		default:
			binary.LittleEndian.PutUint32(fh[16:20], uint32(len(idBytes)))
			binary.LittleEndian.PutUint32(fh[20:24], uint32(len(padBytes)))
			binary.LittleEndian.PutUint32(fh[24:28], uint32(len(e.data)))
			binary.LittleEndian.PutUint32(fh[28:32], 0)
			binary.LittleEndian.PutUint64(fh[32:40], 0x1122334455667788)
			binary.LittleEndian.PutUint64(fh[40:48], 0xaabbccddeeff0011)
		}
		buf.Write(fh)
		buf.Write(idBytes)
		buf.Write(padBytes)
		buf.Write(e.data)
	}
	return buf.Bytes()
}

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	if !p.Detect(`Users\alice\AppData\Local\Microsoft\Windows\Explorer\thumbcache_256.db`) {
		t.Fatal("expected Detect true for thumbcache_256.db")
	}
	if p.Detect(`Users\alice\AppData\Local\Microsoft\Windows\Explorer\thumbcache_idx.db`) {
		t.Fatal("expected Detect false for thumbcache_idx.db")
	}
	if p.Detect(`Users\alice\Documents\notes.db`) {
		t.Fatal("expected Detect false for unrelated .db")
	}
	if p.ConfirmContent([]byte("IMMM\x20\x00\x00\x00\x00\x00\x00\x00\x18\x00\x00\x00\x18\x00\x00\x00\x00\x00\x00\x00")) {
		t.Fatal("expected ConfirmContent false for IMMM index header")
	}
}

func TestParseVersions(t *testing.T) {
	pngSample := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00}
	jpgSample := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10}

	for _, ver := range []uint32{20, 21, 32} {
		data := buildCMMMFile(t, ver, 2, []struct {
			hash uint64
			ext  string
			id   string
			data []byte
		}{
			{hash: 0x0123456789abcdef, ext: ".png", id: "123456789abcdef", data: pngSample},
			{hash: 0xfedcba9876543210, ext: ".jpg", id: "secret_scan.jpg", data: jpgSample},
		})

		dir := t.TempDir()
		fp := filepath.Join(dir, "thumbcache_256.db")
		if err := os.WriteFile(fp, data, 0o600); err != nil {
			t.Fatal(err)
		}

		p := New()
		if !p.ConfirmContent(data[:24]) {
			t.Fatalf("ver %d: expected ConfirmContent true", ver)
		}
		res, err := p.ParseWithContext(fp, parsers.ParseContext{
			EvidencePath: "Users/alice/AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db",
		})
		if err != nil {
			t.Fatalf("ver %d: ParseWithContext error: %v", ver, err)
		}
		if len(res.Events) != 2 || len(res.Raw) != 2 {
			t.Fatalf("ver %d: got %d events, want 2", ver, len(res.Events))
		}
		ev0 := res.Events[0]
		if ev0.EventType != model.EventThumbcacheEntry || ev0.ArtifactType != model.ArtifactWindowsThumbcache {
			t.Fatalf("ver %d: unexpected types %s/%s", ver, ev0.ArtifactType, ev0.EventType)
		}
		if ev0.User != "alice" {
			t.Fatalf("ver %d: expected user alice, got %q", ver, ev0.User)
		}
		if ev0.Extra["thumbcache_id"] != "0123456789abcdef" || ev0.Extra["image_format"] != "png" || ev0.Extra["data_sha256"] == "" {
			t.Fatalf("ver %d: unexpected ev0 extra: %+v", ver, ev0.Extra)
		}
		if ver == 20 && ev0.Extra["extension"] != ".png" {
			t.Fatalf("ver 20: expected extension .png, got %q", ev0.Extra["extension"])
		}
		ev1 := res.Events[1]
		if ev1.Extra["image_format"] != "jpeg" || ev1.Extra["identifier"] != "secret_scan.jpg" {
			t.Fatalf("ver %d: unexpected ev1 extra: %+v", ver, ev1.Extra)
		}
	}
}
