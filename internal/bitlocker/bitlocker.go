// Package bitlocker provides pure-Go forensic inspection and read-only
// decryption of Windows BitLocker Full-Disk Encryption (-FVE-FS-) volumes.
//
// Even without a key, Probe extracts rich forensic metadata from the FVE
// metadata blocks: volume GUID, BitLocker version, encryption cipher,
// creation timestamp, UTF-16LE volume description, and every configured VMK
// key protector (Clear Key / suspended, TPM, Recovery Password, External Key,
// Passphrase).
//
// When unlocked (automatically via a Clear Key on a suspended volume, or via
// a 48-digit Recovery Password, raw VMK hex, or raw FVEK hex), Volume
// implements io.ReaderAt so internal/ntfsvol can open the decrypted NTFS
// filesystem directly without modifying or copying the image.
package bitlocker

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	fveSignature = "-FVE-FS-"

	// BitLocker encryption method codes stored in FVE metadata.
	EncAES128CBCDiffuser uint16 = 0x8000
	EncAES256CBCDiffuser uint16 = 0x8001
	EncAES128CBC         uint16 = 0x8002
	EncAES256CBC         uint16 = 0x8003
	EncXTSAES128         uint16 = 0x8004
	EncXTSAES256         uint16 = 0x8005

	// FVE metadata entry types.
	entryTypeVMK               uint16 = 0x0002
	entryTypeFVEK              uint16 = 0x0003
	entryTypeDescription       uint16 = 0x0007
	entryTypeVolumeHeaderBlock uint16 = 0x000B

	// FVE metadata value types.
	valTypeKey             uint16 = 0x0001
	valTypeUnicodeString   uint16 = 0x0002
	valTypeStretchKey      uint16 = 0x0003
	valTypeAESCCMEncrypted uint16 = 0x0005
	valTypeVMK             uint16 = 0x0008
	valTypeVolumeHeader    uint16 = 0x000F

	// VMK protection types.
	ProtectClearKey         uint16 = 0x0000
	ProtectTPM              uint16 = 0x0100
	ProtectStartupKey       uint16 = 0x0200
	ProtectTPMAndPIN        uint16 = 0x0300
	ProtectRecoveryPassword uint16 = 0x0800
	ProtectPassword         uint16 = 0x2000
	ProtectExternalKey      uint16 = 0x0500
)

var (
	ErrNotBitLocker      = errors.New("not a BitLocker (-FVE-FS-) volume")
	ErrCorruptMetadata   = errors.New("BitLocker FVE metadata block is corrupt")
	ErrLocked            = errors.New("BitLocker volume is locked (provide recovery password, VMK, or FVEK)")
	ErrUnsupportedCipher = errors.New("BitLocker encryption cipher is not supported")
)

// Protector summarizes one BitLocker VMK key protector entry.
type Protector struct {
	GUID           string
	ProtectionType uint16
	TypeName       string
	Salt           []byte // 16-byte salt for StretchKey (RecoveryPassword / Passphrase)
	Nonce          []byte // 12-byte AES-CCM nonce
	MAC            []byte // 16-byte AES-CCM tag
	Ciphertext     []byte // encrypted VMK payload
	ClearKey       []byte // populated when ProtectionType == ProtectClearKey
}

// Metadata describes a BitLocker-encrypted volume extracted without requiring a key.
type Metadata struct {
	Version            uint16
	SectorSize         int
	VolumeGUID         string
	Description        string
	CreatedUTC         time.Time
	EncryptionMethod   uint16
	EncryptionName     string
	MetadataOffsets    [3]uint64
	ActiveMetadataOff  uint64
	VolumeHeaderOffset uint64 // byte offset on encrypted volume holding encrypted original boot sectors
	VolumeHeaderSize   uint64 // byte size (typically 8192 = 16 sectors)
	Protectors         []Protector
	HasClearKey        bool
	fvekNonce          []byte
	fvekMAC            []byte
	fvekCiphertext     []byte
}

// UnlockOptions supplies optional key material to unlock a BitLocker volume.
type UnlockOptions struct {
	RecoveryPassword string // 48-digit BitLocker recovery password
	VMKHex           string // 32-byte (64 hex chars) Volume Master Key
	FVEKHex          string // 32-byte or 64-byte raw Full Volume Encryption Key
}

// UnlockOptionsFromEnv reads optional BitLocker unlock material from
// environment variables:
//   - TRACEFALL_BITLOCKER_RECOVERY_KEY
//   - TRACEFALL_BITLOCKER_VMK
//   - TRACEFALL_BITLOCKER_FVEK
//
// Each variable accepts either a single global value or comma/semicolon-separated
// per-partition mappings ("vol2=123456-...,vol3=...").
func UnlockOptionsFromEnv(partitionIndex int) UnlockOptions {
	return UnlockOptions{
		RecoveryPassword: pickPartitionEnv("TRACEFALL_BITLOCKER_RECOVERY_KEY", partitionIndex),
		VMKHex:           pickPartitionEnv("TRACEFALL_BITLOCKER_VMK", partitionIndex),
		FVEKHex:          pickPartitionEnv("TRACEFALL_BITLOCKER_FVEK", partitionIndex),
	}
}

func pickPartitionEnv(envName string, partitionIndex int) string {
	raw := strings.TrimSpace(os.Getenv(envName))
	if raw == "" {
		return ""
	}
	wantKey := fmt.Sprintf("vol%d=", partitionIndex)
	if !strings.Contains(raw, "=") {
		return raw
	}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';'
	}) {
		p := strings.TrimSpace(part)
		if len(p) > len(wantKey) && strings.EqualFold(p[:len(wantKey)], wantKey) {
			return strings.TrimSpace(p[len(wantKey):])
		}
	}
	return ""
}

// EncryptionMethodName returns a human-readable name for a BitLocker cipher ID.
func EncryptionMethodName(m uint16) string {
	switch m {
	case EncAES128CBCDiffuser:
		return "AES-CBC-128 + Elephant Diffuser"
	case EncAES256CBCDiffuser:
		return "AES-CBC-256 + Elephant Diffuser"
	case EncAES128CBC:
		return "AES-CBC-128"
	case EncAES256CBC:
		return "AES-CBC-256"
	case EncXTSAES128:
		return "XTS-AES-128"
	case EncXTSAES256:
		return "XTS-AES-256"
	default:
		return fmt.Sprintf("unknown(0x%04x)", m)
	}
}

// ProtectionTypeName returns a human-readable label for a VMK protector type.
func ProtectionTypeName(pt uint16) string {
	switch pt {
	case ProtectClearKey:
		return "ClearKey (Suspended)"
	case ProtectTPM:
		return "TPM"
	case ProtectStartupKey:
		return "StartupKey"
	case ProtectTPMAndPIN:
		return "TPM+PIN"
	case ProtectExternalKey:
		return "ExternalKey"
	case ProtectRecoveryPassword:
		return "RecoveryPassword"
	case ProtectPassword:
		return "Passphrase"
	default:
		return fmt.Sprintf("Protector(0x%04x)", pt)
	}
}

// Probe inspects the first sector and FVE metadata blocks of a BitLocker volume
// without requiring decryption keys.
func Probe(r io.ReaderAt, size int64) (*Metadata, error) {
	if size < 512 {
		return nil, ErrNotBitLocker
	}
	var boot [512]byte
	if _, err := r.ReadAt(boot[:], 0); err != nil {
		return nil, err
	}
	if string(boot[3:11]) != fveSignature {
		return nil, ErrNotBitLocker
	}
	sectorSize := int(binary.LittleEndian.Uint16(boot[11:13]))
	if sectorSize < 512 || sectorSize > 4096 || sectorSize&(sectorSize-1) != 0 {
		sectorSize = 512
	}

	meta := &Metadata{
		SectorSize: sectorSize,
		VolumeGUID: formatWindowsGUID(boot[0xA0:0xB0]),
	}
	// Windows 7+ (v2) stores 3 redundant 64-bit FVE metadata block offsets at 0xB0, 0xB8, 0xC0.
	meta.MetadataOffsets[0] = binary.LittleEndian.Uint64(boot[0xB0:0xB8])
	meta.MetadataOffsets[1] = binary.LittleEndian.Uint64(boot[0xB8:0xC0])
	meta.MetadataOffsets[2] = binary.LittleEndian.Uint64(boot[0xC0:0xC8])

	var lastErr error
	for _, off := range meta.MetadataOffsets {
		if off == 0 || int64(off)+112 > size {
			continue
		}
		if err := parseMetadataBlock(r, size, off, meta); err == nil {
			meta.ActiveMetadataOff = off
			return meta, nil
		} else {
			lastErr = err
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("%w: no readable FVE metadata block found", ErrCorruptMetadata)
}

func parseMetadataBlock(r io.ReaderAt, volSize int64, off uint64, meta *Metadata) error {
	// FVE Block Header (64 bytes) + FVE Metadata Header (48 bytes) = 112 bytes.
	var hdr [112]byte
	if _, err := r.ReadAt(hdr[:], int64(off)); err != nil {
		return err
	}
	if string(hdr[0:8]) != fveSignature {
		return fmt.Errorf("%w: missing -FVE-FS- signature at offset %d", ErrCorruptMetadata, off)
	}
	blockSize := uint32(binary.LittleEndian.Uint16(hdr[8:10])) * 16
	version := binary.LittleEndian.Uint16(hdr[10:12])
	if version >= 2 {
		// BitLocker v2 stores 32-bit metadata block size in metadata header [64:68].
		if sz32 := binary.LittleEndian.Uint32(hdr[64:68]); sz32 >= 112 && sz32 <= 1<<20 {
			blockSize = sz32
		}
	}
	if blockSize < 112 || blockSize > 1<<20 || int64(off)+int64(blockSize) > volSize {
		return fmt.Errorf("%w: invalid FVE metadata size %d at offset %d", ErrCorruptMetadata, blockSize, off)
	}

	raw := make([]byte, blockSize)
	if _, err := r.ReadAt(raw, int64(off)); err != nil {
		return err
	}
	meta.Version = version
	if g := formatWindowsGUID(raw[32:48]); g != "" && !strings.HasPrefix(g, "00000000-0000-0000-0000-000000000000") {
		meta.VolumeGUID = g
	}
	// FVE Metadata Header starts at byte 64:
	//   +0  (4B): metadata size
	//   +4  (4B): version
	//   +8  (4B): header size (typically 48)
	//   +12 (4B): copy size
	//   +16 (16B): volume GUID
	//   +32 (4B): next nonce counter
	//   +36 (2B): encryption method (0x8000..0x8005)
	//   +38 (2B): flags
	//   +40 (8B): creation FILETIME
	metaHdrSize := binary.LittleEndian.Uint32(raw[72:76])
	if metaHdrSize < 48 || 64+metaHdrSize > blockSize {
		metaHdrSize = 48
	}
	if g := formatWindowsGUID(raw[80:96]); g != "" && !strings.HasPrefix(g, "00000000-0000-0000-0000-000000000000") {
		meta.VolumeGUID = g
	}
	meta.EncryptionMethod = binary.LittleEndian.Uint16(raw[100:102])
	meta.EncryptionName = EncryptionMethodName(meta.EncryptionMethod)
	if ft := binary.LittleEndian.Uint64(raw[104:112]); ft > 0 {
		if t := filetimeToUTC(ft); !t.IsZero() {
			meta.CreatedUTC = t
		}
	}

	// Walk FVE metadata entries starting right after the FVE metadata header.
	pos := int(64 + metaHdrSize)
	end := int(blockSize)
	for pos+8 <= end {
		eSize := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
		eType := binary.LittleEndian.Uint16(raw[pos+2 : pos+4])
		vType := binary.LittleEndian.Uint16(raw[pos+4 : pos+6])
		// raw[pos+6:pos+8] = version
		if eSize < 8 || pos+eSize > end {
			break
		}
		payload := raw[pos+8 : pos+eSize]
		switch {
		case eType == entryTypeDescription && vType == valTypeUnicodeString:
			meta.Description = decodeUTF16LEZ(payload)
		case eType == entryTypeVolumeHeaderBlock && vType == valTypeVolumeHeader && len(payload) >= 16:
			meta.VolumeHeaderOffset = binary.LittleEndian.Uint64(payload[0:8])
			meta.VolumeHeaderSize = binary.LittleEndian.Uint64(payload[8:16])
		case eType == entryTypeVMK && vType == valTypeVMK:
			if p, ok := parseVMKEntry(payload); ok {
				if p.ProtectionType == ProtectClearKey && len(p.ClearKey) > 0 {
					meta.HasClearKey = true
				}
				meta.Protectors = append(meta.Protectors, p)
			}
		case eType == entryTypeFVEK && vType == valTypeAESCCMEncrypted:
			if nonce, mac, ct, ok := parseAESCCMValue(payload); ok {
				meta.fvekNonce = nonce
				meta.fvekMAC = mac
				meta.fvekCiphertext = ct
			}
		}
		pos += eSize
	}
	return nil
}

func parseVMKEntry(b []byte) (Protector, bool) {
	// VMK value header: 16B GUID + 8B last-modified FILETIME + 2B reserved + 2B protection type = 28 bytes.
	if len(b) < 28 {
		return Protector{}, false
	}
	p := Protector{
		GUID:           formatWindowsGUID(b[0:16]),
		ProtectionType: binary.LittleEndian.Uint16(b[26:28]),
	}
	p.TypeName = ProtectionTypeName(p.ProtectionType)

	// Walk nested sub-properties (StretchKey, AES-CCM Encrypted Key, or raw Key for ClearKey).
	parseNestedVMKProps(b[28:], &p)
	return p, true
}

func parseNestedVMKProps(b []byte, p *Protector) {
	pos := 0
	for pos+8 <= len(b) {
		sSize := int(binary.LittleEndian.Uint16(b[pos : pos+2]))
		vType := binary.LittleEndian.Uint16(b[pos+4 : pos+6])
		if sSize < 8 || pos+sSize > len(b) {
			break
		}
		sub := b[pos+8 : pos+sSize]
		switch vType {
		case valTypeStretchKey:
			// StretchKey: 4B encryption method/header + 16B salt + nested AES-CCM entry.
			if len(sub) >= 20 {
				p.Salt = append([]byte(nil), sub[4:20]...)
				parseNestedVMKProps(sub[20:], p)
			}
		case valTypeAESCCMEncrypted:
			if nonce, mac, ct, ok := parseAESCCMValue(sub); ok {
				p.Nonce = nonce
				p.MAC = mac
				p.Ciphertext = ct
			}
		case valTypeKey:
			// Raw key entry: 4B key type/header + key bytes.
			if len(sub) >= 20 {
				p.ClearKey = append([]byte(nil), sub[4:]...)
			}
		}
		pos += sSize
	}
}

func parseAESCCMValue(b []byte) (nonce, mac, ct []byte, ok bool) {
	// BitLocker AES-CCM value layout: 12-byte nonce + 16-byte MAC + ciphertext.
	if len(b) < 29 {
		return nil, nil, nil, false
	}
	nonce = append([]byte(nil), b[0:12]...)
	mac = append([]byte(nil), b[12:28]...)
	ct = append([]byte(nil), b[28:]...)
	return nonce, mac, ct, true
}

// Volume is an unlocked, read-only io.ReaderAt view over a BitLocker partition.
type Volume struct {
	raw        io.ReaderAt
	size       int64
	Meta       *Metadata
	sectorSize int
	xts        *xtsCipher
	cbc        cipher.Block
	hdrPlain   []byte // decrypted original NTFS boot/header sectors (served at offset 0)
	UnlockMode string // "clear_key", "recovery_password", "vmk", "fvek"
}

// Size returns the byte size of the volume.
func (v *Volume) Size() int64 { return v.size }

// Open probes and decrypts a BitLocker volume using either an embedded Clear Key
// (suspended BitLocker) or caller-provided UnlockOptions (FVEK, VMK, or 48-digit
// Recovery Password).
func Open(r io.ReaderAt, size int64, opts UnlockOptions) (*Volume, error) {
	meta, err := Probe(r, size)
	if err != nil {
		return nil, err
	}

	var fvek []byte
	var unlockMode string

	// Priority 1: Direct FVEK hex (bypass VMK/stretch entirely).
	if strings.TrimSpace(opts.FVEKHex) != "" {
		rawKey, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(opts.FVEKHex), "-", ""))
		if err != nil {
			return nil, fmt.Errorf("decoding BitLocker FVEK hex: %w", err)
		}
		fvek = rawKey
		unlockMode = "fvek"
	}

	// Priority 2: Direct VMK hex -> unwrap FVEK.
	if len(fvek) == 0 && strings.TrimSpace(opts.VMKHex) != "" {
		vmk, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(opts.VMKHex), "-", ""))
		if err != nil {
			return nil, fmt.Errorf("decoding BitLocker VMK hex: %w", err)
		}
		fvek, err = unwrapFVEK(meta, vmk)
		if err != nil {
			return nil, fmt.Errorf("unwrapping FVEK with VMK: %w", err)
		}
		unlockMode = "vmk"
	}

	// Priority 3: 48-digit Recovery Password -> stretch -> unwrap VMK -> unwrap FVEK.
	if len(fvek) == 0 && strings.TrimSpace(opts.RecoveryPassword) != "" {
		recKey, err := ParseRecoveryPassword(opts.RecoveryPassword)
		if err != nil {
			return nil, err
		}
		var lastUnlockErr error
		for _, p := range meta.Protectors {
			if p.ProtectionType != ProtectRecoveryPassword || len(p.Salt) != 16 || len(p.Ciphertext) == 0 {
				continue
			}
			kek, err := DeriveStretchedKey(recKey, p.Salt)
			if err != nil {
				lastUnlockErr = err
				continue
			}
			vmkPlain, err := decryptAESCCM(kek, p.Nonce, p.Ciphertext, p.MAC)
			if err != nil {
				lastUnlockErr = err
				continue
			}
			vmkKey := extractKeyFromFVEKeyEntry(vmkPlain)
			unwrapped, err := unwrapFVEK(meta, vmkKey)
			if err != nil {
				lastUnlockErr = err
				continue
			}
			fvek = unwrapped
			unlockMode = "recovery_password"
			break
		}
		if len(fvek) == 0 {
			if lastUnlockErr != nil {
				return nil, fmt.Errorf("%w: recovery password failed (%v)", ErrLocked, lastUnlockErr)
			}
			return nil, fmt.Errorf("%w: no recovery-password protector present on volume", ErrLocked)
		}
	}

	// Priority 4: Embedded Clear Key (suspended BitLocker — unlocks automatically).
	if len(fvek) == 0 && meta.HasClearKey {
		for _, p := range meta.Protectors {
			if p.ProtectionType == ProtectClearKey && len(p.ClearKey) >= 16 {
				if unwrapped, err := unwrapFVEK(meta, p.ClearKey); err == nil {
					fvek = unwrapped
					unlockMode = "clear_key"
					break
				}
			}
		}
	}

	if len(fvek) == 0 {
		return nil, ErrLocked
	}

	v := &Volume{
		raw:        r,
		size:       size,
		Meta:       meta,
		sectorSize: meta.SectorSize,
		UnlockMode: unlockMode,
	}

	switch meta.EncryptionMethod {
	case EncXTSAES128:
		if len(fvek) < 32 {
			return nil, fmt.Errorf("%w: XTS-AES-128 requires 32-byte FVEK (got %d)", ErrCorruptMetadata, len(fvek))
		}
		v.xts, err = newXTSCipher(fvek[:32])
	case EncXTSAES256:
		if len(fvek) < 64 {
			return nil, fmt.Errorf("%w: XTS-AES-256 requires 64-byte FVEK (got %d)", ErrCorruptMetadata, len(fvek))
		}
		v.xts, err = newXTSCipher(fvek[:64])
	case EncAES128CBC:
		if len(fvek) < 16 {
			return nil, fmt.Errorf("%w: AES-CBC-128 requires 16-byte FVEK (got %d)", ErrCorruptMetadata, len(fvek))
		}
		v.cbc, err = aes.NewCipher(fvek[:16])
	case EncAES256CBC:
		if len(fvek) < 32 {
			return nil, fmt.Errorf("%w: AES-CBC-256 requires 32-byte FVEK (got %d)", ErrCorruptMetadata, len(fvek))
		}
		v.cbc, err = aes.NewCipher(fvek[:32])
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedCipher, meta.EncryptionName)
	}
	if err != nil {
		return nil, err
	}

	// Decrypt the relocated Volume Header Block (original NTFS boot sector + IPL,
	// typically 16 sectors = 8192 bytes) if present in metadata.
	if meta.VolumeHeaderOffset > 0 && meta.VolumeHeaderSize >= uint64(v.sectorSize) &&
		meta.VolumeHeaderSize <= 1<<20 && int64(meta.VolumeHeaderOffset+meta.VolumeHeaderSize) <= size {
		encHdr := make([]byte, meta.VolumeHeaderSize)
		if _, err := r.ReadAt(encHdr, int64(meta.VolumeHeaderOffset)); err != nil {
			return nil, fmt.Errorf("reading encrypted volume header block: %w", err)
		}
		plainHdr := make([]byte, meta.VolumeHeaderSize)
		for off := uint64(0); off < meta.VolumeHeaderSize; off += uint64(v.sectorSize) {
			sectorOff := meta.VolumeHeaderOffset + off
			if err := v.decryptOneSector(plainHdr[off:off+uint64(v.sectorSize)], encHdr[off:off+uint64(v.sectorSize)], sectorOff); err != nil {
				return nil, err
			}
		}
		v.hdrPlain = plainHdr
	}

	return v, nil
}

func unwrapFVEK(meta *Metadata, vmk []byte) ([]byte, error) {
	if len(meta.fvekCiphertext) == 0 {
		return nil, fmt.Errorf("%w: volume has no encrypted FVEK entry", ErrCorruptMetadata)
	}
	if len(vmk) > 32 {
		vmk = vmk[:32]
	}
	plain, err := decryptAESCCM(vmk, meta.fvekNonce, meta.fvekCiphertext, meta.fvekMAC)
	if err != nil {
		return nil, err
	}
	return extractKeyFromFVEKeyEntry(plain), nil
}

// extractKeyFromFVEKeyEntry strips the 12-byte FVE key entry header
// (8B FVE entry header + 4B key type/version) when present, or returns raw bytes.
func extractKeyFromFVEKeyEntry(b []byte) []byte {
	if len(b) >= 12 {
		eSize := int(binary.LittleEndian.Uint16(b[0:2]))
		vType := binary.LittleEndian.Uint16(b[4:6])
		if vType == valTypeKey && eSize >= 28 && eSize <= len(b) {
			return b[12:eSize]
		}
	}
	return b
}

func (v *Volume) decryptOneSector(dst, src []byte, byteOffset uint64) error {
	if v.xts != nil {
		return v.xts.decryptSector(dst, src, byteOffset/uint64(v.sectorSize))
	}
	if v.cbc != nil {
		return decryptSectorCBC(v.cbc, dst, src, byteOffset)
	}
	return ErrUnsupportedCipher
}

// ReadAt reads and transparently decrypts bytes at logical volume offset off.
func (v *Volume) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if off >= v.size {
		return 0, io.EOF
	}
	want := len(p)
	eof := false
	if off+int64(want) > v.size {
		want = int(v.size - off)
		eof = true
	}

	written := 0
	ss := int64(v.sectorSize)
	encBuf := make([]byte, ss)
	decBuf := make([]byte, ss)

	for written < want {
		cur := off + int64(written)
		// Serve decrypted Volume Header Block for the initial boot region (0..len(hdrPlain)).
		if cur < int64(len(v.hdrPlain)) {
			n := copy(p[written:want], v.hdrPlain[cur:])
			written += n
			continue
		}
		secStart := (cur / ss) * ss
		inSec := int(cur - secStart)
		readLen := ss
		if secStart+readLen > v.size {
			readLen = v.size - secStart
		}
		if readLen < ss {
			// Tail partial sector cannot be AES-decrypted; read raw.
			n, err := v.raw.ReadAt(p[written:want], cur)
			written += n
			if err != nil {
				return written, err
			}
			break
		}
		if _, err := v.raw.ReadAt(encBuf, secStart); err != nil {
			return written, err
		}
		if err := v.decryptOneSector(decBuf, encBuf, uint64(secStart)); err != nil {
			return written, err
		}
		n := copy(p[written:want], decBuf[inSec:])
		written += n
	}
	if eof {
		return written, io.EOF
	}
	return written, nil
}

func formatWindowsGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func filetimeToUTC(ft uint64) time.Time {
	const epochDiff = 116444736000000000
	if ft < epochDiff {
		return time.Time{}
	}
	nsec := int64(ft-epochDiff) * 100
	t := time.Unix(0, nsec).UTC()
	if t.Year() < 1995 || t.Year() > 2100 {
		return time.Time{}
	}
	return t
}

func decodeUTF16LEZ(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i : i+2])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return strings.TrimSpace(string(utf16.Decode(u)))
}

// Suppress unused import warning if bytes is used only by tests.
var _ = bytes.Equal
