package memory

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeFiletime(t time.Time) uint64 {
	return uint64(t.UTC().Unix())*10000000 + uint64(t.UTC().Nanosecond()/100) + filetimeEpochDiff
}

func makeHiberHeader(sig string, version, lengthSelf, pageSelf, pageSize, imageType uint32, ft uint64) []byte {
	buf := make([]byte, 64)
	copy(buf[0:4], sig)
	binary.LittleEndian.PutUint32(buf[4:8], version)
	binary.LittleEndian.PutUint32(buf[8:12], lengthSelf)
	binary.LittleEndian.PutUint32(buf[12:16], pageSelf)
	binary.LittleEndian.PutUint32(buf[16:20], pageSize)
	binary.LittleEndian.PutUint32(buf[20:24], imageType)
	binary.LittleEndian.PutUint64(buf[24:32], ft)
	return buf
}

func makeMachOHeader(bigEndian bool, cpuType, fileType, ncmds uint32) []byte {
	buf := make([]byte, 32)
	var bo binary.ByteOrder = binary.LittleEndian
	if bigEndian {
		bo = binary.BigEndian
		binary.BigEndian.PutUint32(buf[0:4], machoMagic64BE)
	} else {
		binary.BigEndian.PutUint32(buf[0:4], machoMagic64LE)
	}
	bo.PutUint32(buf[4:8], cpuType)
	bo.PutUint32(buf[8:12], 3) // cpusubtype
	bo.PutUint32(buf[12:16], fileType)
	bo.PutUint32(buf[16:20], ncmds)
	return buf
}

func TestInspectImageHeader_Hiberfil(t *testing.T) {
	ts := time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)
	ft := makeFiletime(ts)

	t.Run("win7_hibr_full_fields", func(t *testing.T) {
		hdr := makeHiberHeader("hibr", 0, 4096, 1, 4096, 0, ft)
		got := InspectImageHeader(hdr, "hiberfil.sys")
		if got.Kind != "hiberfil_win7" {
			t.Fatalf("Kind = %q, want hiberfil_win7", got.Kind)
		}
		if got.OSHint != "windows" || !got.Compressed || got.Compression != "xpress" {
			t.Fatalf("unexpected metadata: %+v", got)
		}
		if got.Details["version"] != "0" || got.Details["length_self"] != "4096" ||
			got.Details["page_self"] != "1" || got.Details["page_size"] != "4096" ||
			got.Details["image_type"] != "0" {
			t.Errorf("unexpected details: %+v", got.Details)
		}
		if got.Details["system_time"] != "2026-03-10T12:00:00Z" {
			t.Errorf("system_time = %q, want 2026-03-10T12:00:00Z", got.Details["system_time"])
		}
		if !strings.Contains(strings.ToLower(got.Note), "volatility") {
			t.Errorf("Note = %q, expected Volatility 3 native support note", got.Note)
		}
	})

	t.Run("win7_wake_zero_filetime", func(t *testing.T) {
		hdr := makeHiberHeader("wake", 0, 4096, 1, 4096, 0, 0)
		got := InspectImageHeader(hdr, "hiberfil.sys")
		if got.Kind != "hiberfil_win7" || got.Compression != "xpress" {
			t.Fatalf("got %+v, want hiberfil_win7/xpress", got)
		}
		if _, exists := got.Details["system_time"]; exists {
			t.Errorf("zero FILETIME must not populate system_time, got %q", got.Details["system_time"])
		}
	})

	t.Run("win8plus_uppercase_HIBR", func(t *testing.T) {
		hdr := makeHiberHeader("HIBR", 0, 4096, 1, 4096, 1, ft)
		got := InspectImageHeader(hdr, "hiberfil.sys")
		if got.Kind != "hiberfil_win8plus" || got.OSHint != "windows" || !got.Compressed || got.Compression != "xpress_huffman_or_lznt1" {
			t.Fatalf("got %+v, want hiberfil_win8plus/xpress_huffman_or_lznt1", got)
		}
		if !strings.Contains(strings.ToLower(got.Note), "huffman") {
			t.Errorf("Note = %q, expected Xpress Huffman note", got.Note)
		}
	})

	t.Run("win8plus_bumped_version_and_WAKE", func(t *testing.T) {
		for _, hdr := range [][]byte{
			makeHiberHeader("hibr", 2, 4096, 1, 4096, 1, 0),
			makeHiberHeader("WAKE", 1, 4096, 1, 4096, 1, 0),
		} {
			got := InspectImageHeader(hdr, "hiberfil.sys")
			if got.Kind != "hiberfil_win8plus" {
				t.Errorf("sig=%q got Kind=%q, want hiberfil_win8plus", string(hdr[:4]), got.Kind)
			}
		}
	})

	t.Run("hiberfil_truncated_4_bytes", func(t *testing.T) {
		got7 := InspectImageHeader([]byte("hibr"), "hiberfil.sys")
		if got7.Kind != "hiberfil_win7" {
			t.Errorf("truncated hibr Kind = %q, want hiberfil_win7", got7.Kind)
		}
		got8 := InspectImageHeader([]byte("HIBR"), "hiberfil.sys")
		if got8.Kind != "hiberfil_win8plus" {
			t.Errorf("truncated HIBR Kind = %q, want hiberfil_win8plus", got8.Kind)
		}
	})

	t.Run("hiberfil_zeroed_4k_header", func(t *testing.T) {
		zeros := make([]byte, 4096)
		for _, name := range []string{"hiberfil.sys", "/evidence/HIBERFIL.SYS", `C:\hiberfil.sys`} {
			got := InspectImageHeader(zeros, name)
			if got.Kind != "hiberfil_zeroed_header" || got.OSHint != "windows" {
				t.Errorf("name=%q got %+v, want hiberfil_zeroed_header/windows", name, got)
			}
			if got.Note == "" {
				t.Errorf("name=%q expected transparent note for zeroed header", name)
			}
		}
		// Non-hiberfil filename with all zeroes stays raw.
		if got := InspectImageHeader(zeros, "synthetic.raw"); got.Kind != "raw" {
			t.Errorf("all-zero raw image got Kind=%q, want raw", got.Kind)
		}
		// Non-zero byte in first 4 KiB of hiberfil.sys without valid signature stays raw.
		dirty := make([]byte, 4096)
		dirty[1024] = 0x42
		if got := InspectImageHeader(dirty, "hiberfil.sys"); got.Kind != "raw" {
			t.Errorf("dirty hiberfil.sys got Kind=%q, want raw", got.Kind)
		}
	})
}

func TestInspectImageHeader_AVMLAndLiME(t *testing.T) {
	t.Run("avml_v2", func(t *testing.T) {
		buf := make([]byte, 32)
		copy(buf[0:4], "AVML")
		binary.LittleEndian.PutUint32(buf[4:8], 2)
		binary.LittleEndian.PutUint64(buf[8:16], 0x1000)
		binary.LittleEndian.PutUint64(buf[16:24], 0x3fffffff)

		got := InspectImageHeader(buf, "linux_synth.lime")
		if got.Kind != "avml" || got.OSHint != "linux" || !got.Compressed || got.Compression != "snappy" {
			t.Fatalf("got %+v, want avml/linux/snappy", got)
		}
		if got.Details["version"] != "2" || got.Details["s_addr"] != "0x1000" || got.Details["e_addr"] != "0x3fffffff" {
			t.Errorf("unexpected details: %+v", got.Details)
		}
	})

	t.Run("avml_truncated", func(t *testing.T) {
		got := InspectImageHeader([]byte("AVML"), "dump.avml")
		if got.Kind != "avml" || got.OSHint != "linux" || !got.Compressed {
			t.Fatalf("got %+v, want avml/linux/compressed", got)
		}
	})

	t.Run("lime_full_and_truncated", func(t *testing.T) {
		buf := make([]byte, 32)
		binary.LittleEndian.PutUint32(buf[0:4], 0x4C694D45) // "EMiL"
		binary.LittleEndian.PutUint32(buf[4:8], 1)
		binary.LittleEndian.PutUint64(buf[8:16], 0x00001000)
		binary.LittleEndian.PutUint64(buf[16:24], 0x7fffffff)

		got := InspectImageHeader(buf, "synth.lime")
		if got.Kind != "lime" || got.OSHint != "linux" || got.Compressed || got.Compression != "none" {
			t.Fatalf("got %+v, want lime/linux/uncompressed", got)
		}
		if got.Details["version"] != "1" || got.Details["s_addr"] != "0x1000" || got.Details["e_addr"] != "0x7fffffff" {
			t.Errorf("unexpected details: %+v", got.Details)
		}

		trunc := InspectImageHeader(buf[:8], "synth.lime")
		if trunc.Kind != "lime" || trunc.Details["version"] != "1" {
			t.Fatalf("truncated lime got %+v", trunc)
		}
		if _, ok := trunc.Details["s_addr"]; ok {
			t.Errorf("truncated lime must not populate s_addr")
		}
	})
}

func TestInspectImageHeader_MacOSFormats(t *testing.T) {
	t.Run("macho_ram_le_x86_64", func(t *testing.T) {
		hdr := makeMachOHeader(false, machoCPUTypeX64, machoFileTypeCore, 14)
		got := InspectImageHeader(hdr, "osxpmem_synth.macho")
		if got.Kind != "macho_ram" || got.OSHint != "macos" || got.Compressed {
			t.Fatalf("got %+v, want macho_ram/macos", got)
		}
		if got.Details["cputype"] != "x86_64" || got.Details["ncmds"] != "14" || got.Details["endian"] != "little" {
			t.Errorf("unexpected details: %+v", got.Details)
		}
	})

	t.Run("macho_ram_le_arm64", func(t *testing.T) {
		hdr := makeMachOHeader(false, machoCPUTypeARM64, machoFileTypeCore, 9)
		got := InspectImageHeader(hdr, "apple_silicon_synth.macho")
		if got.Kind != "macho_ram" || got.Details["cputype"] != "arm64" || got.Details["ncmds"] != "9" {
			t.Fatalf("got %+v, want macho_ram/arm64/ncmds=9", got)
		}
	})

	t.Run("macho_ram_be", func(t *testing.T) {
		hdr := makeMachOHeader(true, machoCPUTypeX64, machoFileTypeCore, 5)
		got := InspectImageHeader(hdr, "be_synth.macho")
		if got.Kind != "macho_ram" || got.Details["cputype"] != "x86_64" || got.Details["endian"] != "big" || got.Details["ncmds"] != "5" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("macho_non_core_is_raw", func(t *testing.T) {
		hdr := makeMachOHeader(false, machoCPUTypeX64, 2 /* MH_EXECUTE */, 10)
		if got := InspectImageHeader(hdr, "binary"); got.Kind != "raw" {
			t.Errorf("non-MH_CORE Mach-O got Kind=%q, want raw", got.Kind)
		}
		// Truncated Mach-O magic (< 16 bytes) must not panic or misclassify.
		if got := InspectImageHeader(hdr[:8], "trunc"); got.Kind != "raw" {
			t.Errorf("truncated Mach-O got Kind=%q, want raw", got.Kind)
		}
	})

	t.Run("encrypted_dmg_v1_and_v2", func(t *testing.T) {
		v2 := InspectImageHeader([]byte("encrcdsa\x00\x00\x00\x02"), "vault.dmg")
		if v2.Kind != "encrypted_dmg" || v2.OSHint != "macos" || !v2.Compressed || v2.Details["dmg_encryption_version"] != "2" {
			t.Fatalf("v2 got %+v", v2)
		}
		if !strings.Contains(strings.ToLower(v2.Note), "passphrase") {
			t.Errorf("v2 Note = %q, expected key/passphrase note", v2.Note)
		}

		v1 := InspectImageHeader([]byte("cdsaencr\x00\x00\x00\x01"), "legacy.dmg")
		if v1.Kind != "encrypted_dmg" || v1.OSHint != "macos" || !v1.Compressed || v1.Details["dmg_encryption_version"] != "1" {
			t.Fatalf("v1 got %+v", v1)
		}
	})
}

func TestInspectImageHeader_WindowsCrashDumpMinidumpAndRaw(t *testing.T) {
	dmp32 := InspectImageHeader([]byte("PAGEDUMP\x0f\x00\x00\x00"), "memory.dmp")
	if dmp32.Kind != "windows_crashdump" || dmp32.OSHint != "windows" || dmp32.Details["arch"] != "x86" {
		t.Fatalf("PAGEDUMP got %+v", dmp32)
	}

	dmp64 := InspectImageHeader([]byte("PAGEDU64\x0f\x00\x00\x00"), "memory.dmp")
	if dmp64.Kind != "windows_crashdump" || dmp64.OSHint != "windows" || dmp64.Details["arch"] != "x64" {
		t.Fatalf("PAGEDU64 got %+v", dmp64)
	}

	mdmp := make([]byte, 16)
	copy(mdmp[0:4], "MDMP")
	binary.LittleEndian.PutUint16(mdmp[4:6], 0xa793)
	binary.LittleEndian.PutUint32(mdmp[8:12], 12)
	gotMDMP := InspectImageHeader(mdmp, "proc_synth.dmp")
	if gotMDMP.Kind != "windows_minidump" || gotMDMP.OSHint != "windows" || gotMDMP.Details["number_of_streams"] != "12" {
		t.Fatalf("MDMP got %+v", gotMDMP)
	}
	if !strings.Contains(gotMDMP.Note, "minidump@1") {
		t.Errorf("MDMP Note = %q, expected native minidump@1 reference", gotMDMP.Note)
	}

	// Truncated / empty / unknown headers default cleanly to raw.
	for _, hdr := range [][]byte{nil, {}, {0xde, 0xad}, []byte("UNKNOWN_HEADER_DATA")} {
		got := InspectImageHeader(hdr, "unknown.raw")
		if got.Kind != "raw" || got.OSHint != "unknown" || got.Compressed {
			t.Errorf("hdr=%x got %+v, want raw/unknown", hdr, got)
		}
	}
}

func TestInspectImageFile_BoundedReadAndCollectIntegration(t *testing.T) {
	dir := t.TempDir()

	avmlPath := filepath.Join(dir, "synth.avml")
	avmlBuf := make([]byte, 8192)
	copy(avmlBuf[0:4], "AVML")
	binary.LittleEndian.PutUint32(avmlBuf[4:8], 2)
	if err := os.WriteFile(avmlPath, avmlBuf, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := InspectImageFile(avmlPath)
	if err != nil {
		t.Fatalf("InspectImageFile(avml): %v", err)
	}
	if got.Kind != "avml" || got.Details["version"] != "2" {
		t.Fatalf("InspectImageFile(avml) = %+v", got)
	}

	zeroHiberPath := filepath.Join(dir, "hiberfil.sys")
	if err := os.WriteFile(zeroHiberPath, make([]byte, 8192), 0o644); err != nil {
		t.Fatal(err)
	}
	gotZero, err := InspectImageFile(zeroHiberPath)
	if err != nil {
		t.Fatalf("InspectImageFile(zero hiberfil): %v", err)
	}
	if gotZero.Kind != "hiberfil_zeroed_header" {
		t.Fatalf("InspectImageFile(zero hiberfil) = %+v", gotZero)
	}

	emptyPath := filepath.Join(dir, "empty.raw")
	if err := os.WriteFile(emptyPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	gotEmpty, err := InspectImageFile(emptyPath)
	if err != nil {
		t.Fatalf("InspectImageFile(empty): %v", err)
	}
	if gotEmpty.Kind != "raw" {
		t.Fatalf("InspectImageFile(empty) = %+v", gotEmpty)
	}

	if _, err := InspectImageFile(filepath.Join(dir, "does_not_exist.raw")); err == nil {
		t.Errorf("expected error for missing file")
	}
	if _, err := InspectImageFile(dir); err == nil {
		t.Errorf("expected error for directory path")
	}

	// Verify Collect records image_format on Analysis.Info.
	t.Setenv(EnvMemoryMode, TierFastListWalk)
	t.Setenv(EnvMemoryCredAudit, "")
	r, img := fakeImage(t, allPluginsDoc())
	a, err := Collect(context.Background(), r, img, nil)
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if a.Info["image_format"] != "raw" {
		t.Errorf("a.Info[image_format] = %q, want raw", a.Info["image_format"])
	}
}
