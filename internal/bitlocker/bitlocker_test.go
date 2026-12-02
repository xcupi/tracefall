package bitlocker

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"tracefall/internal/ntfsvol"
)

func buildFVEKeyPayload(rawKey []byte) []byte {
	// 8-byte FVE entry header + 4-byte key header + rawKey
	buf := make([]byte, 12+len(rawKey))
	binary.LittleEndian.PutUint16(buf[0:2], uint16(len(buf)))
	binary.LittleEndian.PutUint16(buf[2:4], 0x0000)
	binary.LittleEndian.PutUint16(buf[4:6], valTypeKey)
	binary.LittleEndian.PutUint16(buf[6:8], 0x0001)
	copy(buf[12:], rawKey)
	return buf
}

func wrapFVEEntry(eType, vType uint16, payload []byte) []byte {
	buf := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint16(buf[0:2], uint16(len(buf)))
	binary.LittleEndian.PutUint16(buf[2:4], eType)
	binary.LittleEndian.PutUint16(buf[4:6], vType)
	binary.LittleEndian.PutUint16(buf[6:8], 0x0001)
	copy(buf[8:], payload)
	return buf
}

func makeAESCCMSubEntry(key, nonce, plain []byte) []byte {
	ct, tag, err := encryptAESCCM(key, nonce, plain)
	if err != nil {
		panic(err)
	}
	val := make([]byte, 12+16+len(ct))
	copy(val[0:12], nonce)
	copy(val[12:28], tag)
	copy(val[28:], ct)
	return wrapFVEEntry(0x0000, valTypeAESCCMEncrypted, val)
}

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, (len(u)+1)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:(i+1)*2], c)
	}
	return b
}

// buildSyntheticBitLocker encrypts plainVol into a compliant BitLocker v2
// volume image with both a Recovery Password protector and (optionally) a
// ClearKey protector, relocating the first 16 sectors (8192B) into the
// Volume Header Block.
func buildSyntheticBitLocker(t *testing.T, plainVol []byte, method uint16, fvek, vmk, recRaw16, salt []byte, includeClearKey bool) []byte {
	t.Helper()
	const sectorSize = 512
	const hdrBlockSize = 16 * sectorSize // 8192 bytes

	// Append space at the end for FVE metadata block (64 KiB) + encrypted Volume Header Block (8 KiB).
	metaOff := uint64(len(plainVol))
	hdrOff := metaOff + 65536
	totalSize := int(hdrOff) + hdrBlockSize
	out := make([]byte, totalSize)

	var xts *xtsCipher
	var cbcKey []byte
	var err error
	switch method {
	case EncXTSAES128, EncXTSAES256:
		xts, err = newXTSCipher(fvek)
		if err != nil {
			t.Fatal(err)
		}
	case EncAES128CBC, EncAES256CBC:
		cbcKey = fvek
	default:
		t.Fatalf("unsupported test method 0x%x", method)
	}
	cbcBlk, _ := aes.NewCipher(cbcKey)

	encSec := func(dst, src []byte, byteOff uint64) {
		if xts != nil {
			if err := xts.encryptSector(dst, src, byteOff/sectorSize); err != nil {
				t.Fatal(err)
			}
			return
		}
		if err := encryptSectorCBC(cbcBlk, dst, src, byteOff); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Encrypt body sectors [hdrBlockSize .. len(plainVol)) in place.
	for off := hdrBlockSize; off+sectorSize <= len(plainVol); off += sectorSize {
		encSec(out[off:off+sectorSize], plainVol[off:off+sectorSize], uint64(off))
	}

	// 2. Encrypt original first 16 sectors into relocated Volume Header Block at hdrOff.
	for off := 0; off < hdrBlockSize; off += sectorSize {
		encSec(out[int(hdrOff)+off:int(hdrOff)+off+sectorSize], plainVol[off:off+sectorSize], hdrOff+uint64(off))
	}

	// 3. Build BitLocker boot sector at offset 0.
	out[0], out[1], out[2] = 0xEB, 0x58, 0x90
	copy(out[3:11], fveSignature)
	binary.LittleEndian.PutUint16(out[11:13], sectorSize)
	out[510], out[511] = 0x55, 0xAA
	// Volume GUID at 0xA0
	volGUID := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01}
	copy(out[0xA0:0xB0], volGUID)
	binary.LittleEndian.PutUint64(out[0xB0:0xB8], metaOff)

	// 4. Build FVE metadata entries.
	var entries bytes.Buffer

	// Description entry
	entries.Write(wrapFVEEntry(entryTypeDescription, valTypeUnicodeString, encodeUTF16LE("LAB-WKSTN-01 C: 2026-05-01")))

	// Volume Header Block entry
	vhb := make([]byte, 16)
	binary.LittleEndian.PutUint64(vhb[0:8], hdrOff)
	binary.LittleEndian.PutUint64(vhb[8:16], hdrBlockSize)
	entries.Write(wrapFVEEntry(entryTypeVolumeHeaderBlock, valTypeVolumeHeader, vhb))

	// Recovery Password VMK protector
	kek, err := DeriveStretchedKey(recRaw16, salt)
	if err != nil {
		t.Fatal(err)
	}
	vmkNonce := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	encVMKSub := makeAESCCMSubEntry(kek, vmkNonce, buildFVEKeyPayload(vmk))
	stretchPayload := make([]byte, 4+16+len(encVMKSub))
	copy(stretchPayload[4:20], salt)
	copy(stretchPayload[20:], encVMKSub)
	stretchEntry := wrapFVEEntry(0x0000, valTypeStretchKey, stretchPayload)

	vmkHeader := make([]byte, 28)
	copy(vmkHeader[0:16], []byte{0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	binary.LittleEndian.PutUint16(vmkHeader[26:28], ProtectRecoveryPassword)
	entries.Write(wrapFVEEntry(entryTypeVMK, valTypeVMK, append(vmkHeader, stretchEntry...)))

	// Optional Clear Key protector (suspended BitLocker)
	if includeClearKey {
		ckHeader := make([]byte, 28)
		binary.LittleEndian.PutUint16(ckHeader[26:28], ProtectClearKey)
		ckSub := buildFVEKeyPayload(vmk)
		entries.Write(wrapFVEEntry(entryTypeVMK, valTypeVMK, append(ckHeader, ckSub...)))
	}

	// Encrypted FVEK entry (wrapped by VMK)
	fvekNonce := []byte{12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	fvekCT, fvekTag, err := encryptAESCCM(vmk, fvekNonce, buildFVEKeyPayload(fvek))
	if err != nil {
		t.Fatal(err)
	}
	fvekVal := make([]byte, 12+16+len(fvekCT))
	copy(fvekVal[0:12], fvekNonce)
	copy(fvekVal[12:28], fvekTag)
	copy(fvekVal[28:], fvekCT)
	entries.Write(wrapFVEEntry(entryTypeFVEK, valTypeAESCCMEncrypted, fvekVal))

	// Assemble FVE Block Header (64B) + FVE Metadata Header (48B) + entries
	blockLen := 112 + entries.Len()
	mb := out[metaOff : metaOff+uint64(blockLen)]
	copy(mb[0:8], fveSignature)
	binary.LittleEndian.PutUint16(mb[8:10], uint16((blockLen+15)/16))
	binary.LittleEndian.PutUint16(mb[10:12], 2) // BitLocker v2
	copy(mb[32:48], volGUID)

	binary.LittleEndian.PutUint32(mb[64:68], uint32(blockLen))
	binary.LittleEndian.PutUint32(mb[68:72], 1)
	binary.LittleEndian.PutUint32(mb[72:76], 48)
	binary.LittleEndian.PutUint32(mb[76:80], uint32(blockLen))
	copy(mb[80:96], volGUID)
	binary.LittleEndian.PutUint16(mb[100:102], method)
	// FILETIME for 2026-05-01 00:00:00 UTC
	binary.LittleEndian.PutUint64(mb[104:112], 134222400000000000)
	copy(mb[112:], entries.Bytes())

	return out
}

func TestParseAndFormatRecoveryPassword(t *testing.T) {
	raw := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10}
	pw, err := FormatRecoveryPassword(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseRecoveryPassword(pw)
	if err != nil {
		t.Fatalf("ParseRecoveryPassword(%q): %v", pw, err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("round-trip mismatch: got %x want %x", got, raw)
	}
	// Corrupt one digit to fail mod-11 check.
	bad := pw[:5] + string('0'+((pw[5]-'0'+1)%10)) + pw[6:]
	if _, err := ParseRecoveryPassword(bad); err == nil {
		t.Fatalf("expected mod-11 failure for %q", bad)
	}
}

func TestBitLocker_FullNTFSInsideXTS256AndCBC256(t *testing.T) {
	// Reduce stretch rounds in unit test for millisecond speed; full 2^20 stretch is tested separately.
	oldIter := stretchIterations
	stretchIterations = 64
	t.Cleanup(func() { stretchIterations = oldIter })

	// Load real NTFS fixture from testdata/images/gpt.dd.gz (partition 1 at 2048*512).
	f, err := os.Open(filepath.Join("..", "..", "testdata", "images", "gpt.dd.gz"))
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	disk, err := io.ReadAll(gz)
	gz.Close()
	if err != nil {
		t.Fatal(err)
	}
	ntfsPlain := disk[2048*512 : (2048+49152)*512]

	vmk := bytes.Repeat([]byte{0x42}, 32)
	recRaw := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01}
	recPW, err := FormatRecoveryPassword(recRaw)
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{0x5A}, 16)

	for _, tc := range []struct {
		name     string
		method   uint16
		fvek     []byte
		clearKey bool
		unlock   UnlockOptions
		wantMode string
	}{
		{
			name:     "XTS-AES-256 via RecoveryPassword",
			method:   EncXTSAES256,
			fvek:     bytes.Repeat([]byte{0x77}, 64),
			unlock:   UnlockOptions{RecoveryPassword: recPW},
			wantMode: "recovery_password",
		},
		{
			name:     "XTS-AES-128 via ClearKey (Suspended)",
			method:   EncXTSAES128,
			fvek:     bytes.Repeat([]byte{0x33}, 32),
			clearKey: true,
			unlock:   UnlockOptions{},
			wantMode: "clear_key",
		},
		{
			name:     "AES-CBC-256 via direct FVEK hex",
			method:   EncAES256CBC,
			fvek:     bytes.Repeat([]byte{0x55}, 32),
			unlock:   UnlockOptions{FVEKHex: hex.EncodeToString(bytes.Repeat([]byte{0x55}, 32))},
			wantMode: "fvek",
		},
		{
			name:     "XTS-AES-256 via VMK hex",
			method:   EncXTSAES256,
			fvek:     bytes.Repeat([]byte{0x88}, 64),
			unlock:   UnlockOptions{VMKHex: hex.EncodeToString(vmk)},
			wantMode: "vmk",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encVol := buildSyntheticBitLocker(t, ntfsPlain, tc.method, tc.fvek, vmk, recRaw, salt, tc.clearKey)

			// 1. Probe without keys must return full forensic metadata.
			meta, err := Probe(bytes.NewReader(encVol), int64(len(encVol)))
			if err != nil {
				t.Fatalf("Probe: %v", err)
			}
			if meta.Description != "LAB-WKSTN-01 C: 2026-05-01" {
				t.Errorf("unexpected description: %q", meta.Description)
			}
			if meta.EncryptionMethod != tc.method {
				t.Errorf("method got 0x%x want 0x%x", meta.EncryptionMethod, tc.method)
			}
			if !tc.clearKey {
				if _, err := Open(bytes.NewReader(encVol), int64(len(encVol)), UnlockOptions{}); err == nil {
					t.Fatal("locked volume without key must fail Open")
				}
			}

			// 2. Unlock and mount the inner NTFS volume directly via ntfsvol.Open!
			vol, err := Open(bytes.NewReader(encVol), int64(len(encVol)), tc.unlock)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if vol.UnlockMode != tc.wantMode {
				t.Errorf("unlock mode got %q want %q", vol.UnlockMode, tc.wantMode)
			}
			nv, err := ntfsvol.Open(vol, int64(len(ntfsPlain)))
			if err != nil {
				t.Fatalf("ntfsvol.Open on decrypted BitLocker volume: %v", err)
			}
			var fileCount int
			if _, err := nv.Walk(func(f ntfsvol.File) error {
				if f.InUse && !f.IsDir {
					fileCount++
				}
				return nil
			}); err != nil {
				t.Fatalf("ntfsvol.Walk: %v", err)
			}
			if fileCount < 3 {
				t.Fatalf("expected real NTFS files inside decrypted BitLocker volume, got %d", fileCount)
			}
		})
	}
}
