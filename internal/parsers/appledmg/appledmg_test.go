package appledmg

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/parsers"
)

func TestDetectDetectContentAndConfirmContent(t *testing.T) {
	p := New()
	if p.Name() != "appledmg@1" {
		t.Fatalf("Name() = %q, want appledmg@1", p.Name())
	}
	if p.ArtifactType() != "apple_encrypted_dmg" {
		t.Fatalf("ArtifactType() = %q, want apple_encrypted_dmg", p.ArtifactType())
	}

	detectCases := []struct {
		path string
		want bool
	}{
		{"Users/alice/Downloads/SecretVault.dmg", true},
		{"Users/alice/Documents/archive.DMG", true},
		{"Users/alice/Desktop/vault.sparseimage", true},
		{"Users/alice/Desktop/vault.SPARSEIMAGE", true},
		{"Users/alice/Downloads/._SecretVault.dmg", false},
		{"Users/alice/Downloads/._vault.sparseimage", false},
		{"Users/alice/Downloads/installer.pkg", false},
		{"Users/alice/Downloads/archive.zip", false},
		{"Users/alice/Downloads/disk.iso", false},
	}
	for _, tc := range detectCases {
		if got := p.Detect(tc.path); got != tc.want {
			t.Errorf("Detect(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}

	// DetectContent: strictly encrcdsa or cdsaencr at offset 0.
	if !p.DetectContent([]byte("encrcdsa\x00\x00\x00\x02")) {
		t.Error("DetectContent rejected encrcdsa")
	}
	if !p.DetectContent([]byte("cdsaencr\x00\x00\x00\x01")) {
		t.Error("DetectContent rejected cdsaencr")
	}
	for _, nonMagic := range [][]byte{
		[]byte("koly\x00\x00\x00\x04"),
		[]byte("SQLite format 3\x00"),
		[]byte("\x7fELF\x02\x01\x01\x00"),
		[]byte("MZ\x90\x00\x03\x00\x00\x00"),
		[]byte("PK\x03\x04\x14\x00\x00\x00"),
		[]byte("bplist00\x00\x01"),
		[]byte(`{"hello":"world"}`),
		[]byte("encrcds"), // too short
		nil,
	} {
		if p.DetectContent(nonMagic) {
			t.Errorf("DetectContent falsely matched %q", nonMagic)
		}
	}

	// ConfirmContent: accepts encrcdsa/cdsaencr and binary disk image headers, rejects non-DMG formats.
	if !p.ConfirmContent([]byte("encrcdsa\x00\x00\x00\x02")) {
		t.Error("ConfirmContent rejected encrcdsa")
	}
	if !p.ConfirmContent([]byte("cdsaencr\x00\x00\x00\x01")) {
		t.Error("ConfirmContent rejected cdsaencr")
	}
	if !p.ConfirmContent([]byte{0x00, 0x00, 0x00, 0x00, 0x78, 0x9c, 0x01, 0x02}) {
		t.Error("ConfirmContent rejected binary UDIF leading bytes")
	}
	for _, reject := range [][]byte{
		[]byte("SQLite format 3\x00"),
		[]byte("\x7fELF\x02\x01\x01\x00"),
		[]byte("MZ\x90\x00\x03\x00\x00\x00"),
		{0xfe, 0xed, 0xfa, 0xcf, 0x00, 0x00, 0x00, 0x00}, // Mach-O 64 BE
		{0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00, 0x00, 0x00}, // Mach-O 64 LE
		[]byte("PK\x03\x04\x14\x00\x00\x00"),
		[]byte("bplist00\x00\x00"),
		[]byte(`{"not":"a dmg"}`),
		[]byte(`<?xml version="1.0"?><plist/>`),
		[]byte("This is plain text pretending to be a DMG file\n"),
		[]byte{0x00, 0x01, 0x02}, // too short (<4)
	} {
		if p.ConfirmContent(reject) {
			t.Errorf("ConfirmContent falsely accepted non-DMG header %x", reject)
		}
	}
}

func makeSyntheticEncrV2(keyBits uint32, uuid [16]byte, dataSize, dataOffset uint64, keyblobSentinel string) []byte {
	buf := make([]byte, 1024)
	copy(buf[0:8], "encrcdsa")
	binary.BigEndian.PutUint32(buf[8:12], 2)           // version
	binary.BigEndian.PutUint32(buf[12:16], 16)         // enc_iv_size
	binary.BigEndian.PutUint32(buf[16:20], 1)          // unk1
	binary.BigEndian.PutUint32(buf[20:24], 5)          // unk2
	binary.BigEndian.PutUint32(buf[24:28], keyBits)    // key_bits
	binary.BigEndian.PutUint32(buf[28:32], 0x91)       // unk4
	copy(buf[32:48], uuid[:])                          // uuid
	binary.BigEndian.PutUint32(buf[48:52], 4096)       // block_size
	binary.BigEndian.PutUint64(buf[56:64], dataSize)   // data_size
	binary.BigEndian.PutUint64(buf[64:72], dataOffset) // data_offset
	// Place sensitive keyblob/KDF salt sentinel after offset 72.
	copy(buf[128:], keyblobSentinel)
	return buf
}

func TestParseEncryptedDMGv2AES256AndAES128(t *testing.T) {
	const keyblobSentinel = "KEYBLOB_KDF_SALT_WRAPPED_KEY_SECRET_SENTINEL"
	uuid := [16]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	wantUUID := "01020304-0506-0708-090a-0b0c0d0e0f10"

	dir := t.TempDir()
	p := New()

	// AES-256
	aes256Path := filepath.Join(dir, "vault256.dmg")
	aes256Data := makeSyntheticEncrV2(256, uuid, 104857600, 4096, keyblobSentinel)
	if err := os.WriteFile(aes256Path, aes256Data, 0600); err != nil {
		t.Fatalf("write aes256.dmg: %v", err)
	}

	res256, err := p.ParseWithContext(aes256Path, parsers.ParseContext{
		EvidencePath: "Users/alice/Downloads/vault256.dmg",
	})
	if err != nil {
		t.Fatalf("ParseWithContext AES-256: %v", err)
	}
	if len(res256.Events) != 1 || len(res256.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1", len(res256.Events), len(res256.Raw))
	}
	ev := res256.Events[0]
	raw := res256.Raw[0].Raw

	if !ev.Timestamp.IsZero() {
		t.Errorf("expected zero timestamp, got %v", ev.Timestamp)
	}
	if res256.Coverage.Undated != 1 || res256.Coverage.Mapped != 1 || res256.Coverage.RecordsRead != 1 {
		t.Errorf("unexpected coverage: %+v", res256.Coverage)
	}
	if ev.EventType != "apple_dmg_metadata" || ev.ArtifactType != "apple_encrypted_dmg" || ev.Parser != "appledmg@1" {
		t.Errorf("unexpected event identity: %+v", ev)
	}
	if ev.FilePath != "Users/alice/Downloads/vault256.dmg" || ev.User != "alice" {
		t.Errorf("unexpected FilePath=%q User=%q", ev.FilePath, ev.User)
	}
	if ev.Extra["dmg_format"] != "encrypted_v2_encrcdsa" ||
		ev.Extra["is_encrypted"] != "true" ||
		ev.Extra["cipher_suite"] != "AES-256" ||
		ev.Extra["key_bits"] != "256" ||
		ev.Extra["dmg_uuid"] != wantUUID ||
		ev.Extra["data_size_bytes"] != "104857600" ||
		ev.Extra["file_size_bytes"] != "1024" {
		t.Errorf("unexpected AES-256 Extra: %+v", ev.Extra)
	}

	// Verify ZERO keyblob/salt leakage in Extra and RawEvidence.
	if strings.Contains(raw, keyblobSentinel) {
		t.Fatalf("RawEvidence leaked keyblob sentinel: %s", raw)
	}
	for k, v := range ev.Extra {
		if strings.Contains(v, keyblobSentinel) {
			t.Fatalf("Extra[%q] leaked keyblob sentinel", k)
		}
	}
	var parsedRaw map[string]any
	if err := json.Unmarshal([]byte(raw), &parsedRaw); err != nil {
		t.Fatalf("RawEvidence invalid JSON: %v", err)
	}

	// AES-128
	aes128Path := filepath.Join(dir, "vault128.sparseimage")
	aes128Data := makeSyntheticEncrV2(128, uuid, 52428800, 4096, keyblobSentinel)
	if err := os.WriteFile(aes128Path, aes128Data, 0600); err != nil {
		t.Fatalf("write aes128.sparseimage: %v", err)
	}
	res128, err := p.Parse(aes128Path)
	if err != nil {
		t.Fatalf("Parse AES-128: %v", err)
	}
	ev128 := res128.Events[0]
	if ev128.Extra["cipher_suite"] != "AES-128" ||
		ev128.Extra["key_bits"] != "128" ||
		ev128.Extra["dmg_uuid"] != wantUUID ||
		ev128.Extra["data_size_bytes"] != "52428800" {
		t.Errorf("unexpected AES-128 Extra: %+v", ev128.Extra)
	}
	if strings.Contains(res128.Raw[0].Raw, keyblobSentinel) {
		t.Fatalf("AES-128 RawEvidence leaked keyblob sentinel")
	}
}

func TestParseEncryptedDMGv1(t *testing.T) {
	dir := t.TempDir()
	p := New()

	// Offset-0 cdsaencr variant
	v1HeadPath := filepath.Join(dir, "legacy_head.dmg")
	v1Head := make([]byte, 512)
	copy(v1Head[0:8], "cdsaencr")
	copy(v1Head[64:], "LEGACY_V1_KEYBLOB_SECRET")
	if err := os.WriteFile(v1HeadPath, v1Head, 0600); err != nil {
		t.Fatalf("write v1 head: %v", err)
	}
	resHead, err := p.Parse(v1HeadPath)
	if err != nil {
		t.Fatalf("Parse v1 head: %v", err)
	}
	if resHead.Events[0].Extra["dmg_format"] != "encrypted_v1_cdsaencr" ||
		resHead.Events[0].Extra["is_encrypted"] != "true" ||
		resHead.Events[0].Extra["cipher_suite"] != "AES-128" {
		t.Errorf("unexpected v1 head Extra: %+v", resHead.Events[0].Extra)
	}
	if strings.Contains(resHead.Raw[0].Raw, "LEGACY_V1_KEYBLOB_SECRET") {
		t.Fatalf("v1 head RawEvidence leaked keyblob")
	}

	// EOF trailer cdsaencr variant (standard Apple v1 trailer ends with "cdsaencr")
	v1TailPath := filepath.Join(dir, "legacy_tail.dmg")
	v1Tail := make([]byte, 2048)
	copy(v1Tail[len(v1Tail)-8:], "cdsaencr")
	if err := os.WriteFile(v1TailPath, v1Tail, 0600); err != nil {
		t.Fatalf("write v1 tail: %v", err)
	}
	resTail, err := p.Parse(v1TailPath)
	if err != nil {
		t.Fatalf("Parse v1 tail: %v", err)
	}
	if resTail.Events[0].Extra["dmg_format"] != "encrypted_v1_cdsaencr" ||
		resTail.Events[0].Extra["is_encrypted"] != "true" ||
		resTail.Events[0].Extra["cipher_suite"] != "AES-128" ||
		resTail.Events[0].SourceReference != "dmg:trailer" {
		t.Errorf("unexpected v1 tail result: %+v", resTail.Events[0])
	}
}

func TestParseUnencryptedUDIFKolyV4(t *testing.T) {
	dir := t.TempDir()
	dmgPath := filepath.Join(dir, "Installer.dmg")

	// 1024-byte body + 512-byte UDIF v4 "koly" trailer at EOF.
	data := make([]byte, 1536)
	trailer := data[len(data)-512:]
	copy(trailer[0:4], "koly")
	binary.BigEndian.PutUint32(trailer[4:8], 4)         // version == 4
	binary.BigEndian.PutUint32(trailer[8:12], 512)      // headerSize == 512
	binary.BigEndian.PutUint32(trailer[12:16], 1)       // flags
	binary.BigEndian.PutUint64(trailer[32:40], 1048576) // dataForkLength
	segUUID := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xab, 0xcd}
	copy(trailer[64:80], segUUID[:])
	binary.BigEndian.PutUint64(trailer[492:500], 2048) // sectorCount

	if err := os.WriteFile(dmgPath, data, 0600); err != nil {
		t.Fatalf("write koly dmg: %v", err)
	}

	p := New()
	res, err := p.ParseWithContext(dmgPath, parsers.ParseContext{
		EvidencePath: "Users/bob/Downloads/Installer.dmg",
	})
	if err != nil {
		t.Fatalf("ParseWithContext UDIF koly: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1", len(res.Events), len(res.Raw))
	}
	ev := res.Events[0]
	if !ev.Timestamp.IsZero() || res.Coverage.Undated != 1 {
		t.Errorf("expected undated event, ts=%v cov=%+v", ev.Timestamp, res.Coverage)
	}
	if ev.Extra["dmg_format"] != "udif_v4_koly" ||
		ev.Extra["is_encrypted"] != "false" ||
		ev.Extra["cipher_suite"] != "none" ||
		ev.Extra["key_bits"] != "0" ||
		ev.Extra["data_size_bytes"] != "1048576" ||
		ev.Extra["file_size_bytes"] != "1536" ||
		ev.Extra["sector_count"] != "2048" ||
		ev.Extra["dmg_uuid"] != "aabbccdd-1122-3344-5566-77889900abcd" {
		t.Errorf("unexpected UDIF koly Extra: %+v", ev.Extra)
	}
}

func TestRejectNonDMGFiles(t *testing.T) {
	dir := t.TempDir()
	p := New()

	// 1. Plain text renamed .dmg
	txtPath := filepath.Join(dir, "fake.dmg")
	if err := os.WriteFile(txtPath, []byte("not really a dmg file at all"), 0600); err != nil {
		t.Fatalf("write fake.dmg: %v", err)
	}
	if _, err := p.Parse(txtPath); !errors.Is(err, ErrNotAppleDMG) {
		t.Errorf("plain text: expected ErrNotAppleDMG, got %v", err)
	}

	// 2. Truncated encrcdsa header (< 72 bytes)
	truncPath := filepath.Join(dir, "trunc.dmg")
	if err := os.WriteFile(truncPath, []byte("encrcdsa\x00\x00\x00\x02short"), 0600); err != nil {
		t.Fatalf("write trunc.dmg: %v", err)
	}
	if _, err := p.Parse(truncPath); !errors.Is(err, ErrNotAppleDMG) {
		t.Errorf("truncated encrcdsa: expected ErrNotAppleDMG, got %v", err)
	}

	// 3. Invalid koly version / headerSize
	badKolyPath := filepath.Join(dir, "badkoly.dmg")
	badKoly := make([]byte, 512)
	copy(badKoly[0:4], "koly")
	binary.BigEndian.PutUint32(badKoly[4:8], 3)    // wrong version
	binary.BigEndian.PutUint32(badKoly[8:12], 256) // wrong headerSize
	if err := os.WriteFile(badKolyPath, badKoly, 0600); err != nil {
		t.Fatalf("write badkoly.dmg: %v", err)
	}
	if _, err := p.Parse(badKolyPath); !errors.Is(err, ErrNotAppleDMG) {
		t.Errorf("bad koly: expected ErrNotAppleDMG, got %v", err)
	}

	// 4. Random binary without magic
	binPath := filepath.Join(dir, "random.dmg")
	if err := os.WriteFile(binPath, make([]byte, 1024), 0600); err != nil {
		t.Fatalf("write random.dmg: %v", err)
	}
	if _, err := p.Parse(binPath); !errors.Is(err, ErrNotAppleDMG) {
		t.Errorf("zero binary: expected ErrNotAppleDMG, got %v", err)
	}
}
