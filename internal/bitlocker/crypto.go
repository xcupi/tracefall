package bitlocker

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// stretchIterations is the BitLocker SHA-256 key-stretching round count (2^20).
// Exposed as a package variable so unit tests can also exercise fast round-trip
// proofs without waiting 1M iterations per subtest, while still testing the full
// 1,048,576-round standard derivation directly.
var stretchIterations = 1048576

// ParseRecoveryPassword validates a 48-digit BitLocker recovery password
// (8 groups of 6 digits, optionally separated by hyphens or spaces) and returns
// its 16-byte raw key representation per Microsoft's BitLocker specification.
func ParseRecoveryPassword(pw string) ([]byte, error) {
	cleaned := strings.TrimSpace(pw)
	if cleaned == "" {
		return nil, errors.New("empty BitLocker recovery password")
	}
	var groups []string
	if strings.ContainsAny(cleaned, "- ") {
		fields := strings.FieldsFunc(cleaned, func(r rune) bool {
			return r == '-' || r == ' ' || r == '\t'
		})
		groups = fields
	} else if len(cleaned) == 48 {
		groups = make([]string, 8)
		for i := 0; i < 8; i++ {
			groups[i] = cleaned[i*6 : (i+1)*6]
		}
	} else {
		return nil, fmt.Errorf("BitLocker recovery password must contain 8 groups of 6 digits (got length %d)", len(cleaned))
	}
	if len(groups) != 8 {
		return nil, fmt.Errorf("BitLocker recovery password must contain 8 groups of 6 digits (got %d groups)", len(groups))
	}

	out := make([]byte, 16)
	for i, g := range groups {
		if len(g) != 6 {
			return nil, fmt.Errorf("BitLocker recovery password group %d must be 6 digits (got %q)", i+1, g)
		}
		v, err := strconv.ParseUint(g, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("BitLocker recovery password group %d is non-numeric: %w", i+1, err)
		}
		if v%11 != 0 {
			return nil, fmt.Errorf("BitLocker recovery password group %d failed mod-11 checksum", i+1)
		}
		val := v / 11
		if val > 0xFFFF {
			return nil, fmt.Errorf("BitLocker recovery password group %d out of uint16 range", i+1)
		}
		// Verify digit-level check digit (5th digit == (d0-d1+d2-d3+d4) mod 11 is implied by v%11==0).
		binary.LittleEndian.PutUint16(out[i*2:(i+1)*2], uint16(val))
	}
	return out, nil
}

// FormatRecoveryPassword formats a 16-byte raw recovery key into its canonical
// 48-digit hyphen-separated BitLocker recovery password string.
func FormatRecoveryPassword(raw16 []byte) (string, error) {
	if len(raw16) != 16 {
		return "", fmt.Errorf("recovery key must be 16 bytes (got %d)", len(raw16))
	}
	parts := make([]string, 8)
	for i := 0; i < 8; i++ {
		val := uint32(binary.LittleEndian.Uint16(raw16[i*2 : (i+1)*2]))
		parts[i] = fmt.Sprintf("%06d", val*11)
	}
	return strings.Join(parts, "-"), nil
}

// DeriveStretchedKey derives the 32-byte BitLocker Key Encryption Key (KEK)
// from an initial key (16-byte parsed recovery password or UTF-16LE passphrase)
// and a 16-byte salt using BitLocker's iterative SHA-256 stretching chain.
func DeriveStretchedKey(initialKey, salt []byte) ([]byte, error) {
	if len(initialKey) == 0 {
		return nil, errors.New("empty initial key")
	}
	if len(salt) != 16 {
		return nil, fmt.Errorf("BitLocker stretch salt must be 16 bytes (got %d)", len(salt))
	}
	// BitLocker Recovery Password hashes the 16-byte key once with SHA-256 first.
	initHash := sha256.Sum256(initialKey)
	return stretchHash(initHash[:], salt, stretchIterations), nil
}

// stretchHash runs the BitLocker chain:
//
//	buf = [32B prevHash][32B initialHash][16B salt][8B le64(iter)]
//	prevHash = SHA256(buf)  for iter = 0 .. rounds-1
func stretchHash(initialHash, salt []byte, rounds int) []byte {
	var buf [88]byte
	copy(buf[32:64], initialHash)
	copy(buf[64:80], salt)
	for i := 0; i < rounds; i++ {
		binary.LittleEndian.PutUint64(buf[80:88], uint64(i))
		h := sha256.Sum256(buf[:])
		copy(buf[0:32], h[:])
	}
	out := make([]byte, 32)
	copy(out, buf[0:32])
	return out
}

// decryptAESCCM implements RFC 3610 AES-CCM authenticated decryption as used
// by BitLocker FVE metadata entries (12-byte nonce, 16-byte MAC tag, L=3, no AAD).
func decryptAESCCM(key, nonce, ciphertext, tag []byte) ([]byte, error) {
	if len(key) != 16 && len(key) != 32 {
		return nil, fmt.Errorf("AES-CCM key must be 16 or 32 bytes (got %d)", len(key))
	}
	if len(nonce) != 12 {
		return nil, fmt.Errorf("BitLocker AES-CCM nonce must be 12 bytes (got %d)", len(nonce))
	}
	if len(tag) != 16 {
		return nil, fmt.Errorf("BitLocker AES-CCM MAC tag must be 16 bytes (got %d)", len(tag))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// L = 15 - len(nonce) = 3; flags for CTR blocks = L - 1 = 2.
	const L = 3
	var ctr [16]byte
	ctr[0] = L - 1
	copy(ctr[1:13], nonce)

	// S_0 masks the CBC-MAC tag.
	var s0 [16]byte
	block.Encrypt(s0[:], ctr[:])

	// Decrypt ciphertext using CTR starting at counter = 1.
	plain := make([]byte, len(ciphertext))
	var keystream [16]byte
	for off := 0; off < len(ciphertext); off += 16 {
		incCCMCounter(&ctr)
		block.Encrypt(keystream[:], ctr[:])
		n := 16
		if len(ciphertext)-off < n {
			n = len(ciphertext) - off
		}
		for i := 0; i < n; i++ {
			plain[off+i] = ciphertext[off+i] ^ keystream[i]
		}
	}

	// Compute CBC-MAC over B_0 || plain (padded with zeros to 16-byte boundary).
	// B_0 flags: Adata=0, M'=(16-2)/2=7 -> (7<<3), L'=L-1=2 -> 0x3A.
	var x [16]byte
	var b0 [16]byte
	b0[0] = ((16 - 2) / 2 << 3) | (L - 1)
	copy(b0[1:13], nonce)
	pLen := len(plain)
	b0[13] = byte(pLen >> 16)
	b0[14] = byte(pLen >> 8)
	b0[15] = byte(pLen)
	block.Encrypt(x[:], b0[:])

	var blk [16]byte
	for off := 0; off < len(plain); off += 16 {
		clear(blk[:])
		copy(blk[:], plain[off:])
		for i := 0; i < 16; i++ {
			x[i] ^= blk[i]
		}
		block.Encrypt(x[:], x[:])
	}

	var computedTag [16]byte
	for i := 0; i < 16; i++ {
		computedTag[i] = x[i] ^ s0[i]
	}
	if subtle.ConstantTimeCompare(computedTag[:], tag) != 1 {
		return nil, errors.New("AES-CCM authentication tag mismatch (wrong key or corrupt FVE entry)")
	}
	return plain, nil
}

// encryptAESCCM implements RFC 3610 AES-CCM encryption matching decryptAESCCM
// (used for cryptographic test vector generation and round-trip verification).
func encryptAESCCM(key, nonce, plaintext []byte) (ciphertext, tag []byte, err error) {
	if len(key) != 16 && len(key) != 32 {
		return nil, nil, fmt.Errorf("AES-CCM key must be 16 or 32 bytes (got %d)", len(key))
	}
	if len(nonce) != 12 {
		return nil, nil, fmt.Errorf("BitLocker AES-CCM nonce must be 12 bytes (got %d)", len(nonce))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	const L = 3
	var x [16]byte
	var b0 [16]byte
	b0[0] = ((16 - 2) / 2 << 3) | (L - 1)
	copy(b0[1:13], nonce)
	pLen := len(plaintext)
	b0[13] = byte(pLen >> 16)
	b0[14] = byte(pLen >> 8)
	b0[15] = byte(pLen)
	block.Encrypt(x[:], b0[:])

	var blk [16]byte
	for off := 0; off < len(plaintext); off += 16 {
		clear(blk[:])
		copy(blk[:], plaintext[off:])
		for i := 0; i < 16; i++ {
			x[i] ^= blk[i]
		}
		block.Encrypt(x[:], x[:])
	}

	var ctr [16]byte
	ctr[0] = L - 1
	copy(ctr[1:13], nonce)
	var s0 [16]byte
	block.Encrypt(s0[:], ctr[:])

	tag = make([]byte, 16)
	for i := 0; i < 16; i++ {
		tag[i] = x[i] ^ s0[i]
	}

	ciphertext = make([]byte, len(plaintext))
	var keystream [16]byte
	for off := 0; off < len(plaintext); off += 16 {
		incCCMCounter(&ctr)
		block.Encrypt(keystream[:], ctr[:])
		n := 16
		if len(plaintext)-off < n {
			n = len(plaintext) - off
		}
		for i := 0; i < n; i++ {
			ciphertext[off+i] = plaintext[off+i] ^ keystream[i]
		}
	}
	return ciphertext, tag, nil
}

func incCCMCounter(ctr *[16]byte) {
	for i := 15; i >= 13; i-- {
		ctr[i]++
		if ctr[i] != 0 {
			break
		}
	}
}

// xtsCipher implements IEEE 1619 XTS-AES-128 (32-byte key) and XTS-AES-256
// (64-byte key) sector encryption/decryption in pure Go.
type xtsCipher struct {
	data  cipher.Block
	tweak cipher.Block
}

func newXTSCipher(key []byte) (*xtsCipher, error) {
	if len(key) != 32 && len(key) != 64 {
		return nil, fmt.Errorf("XTS-AES key must be 32 or 64 bytes (got %d)", len(key))
	}
	half := len(key) / 2
	d, err := aes.NewCipher(key[:half])
	if err != nil {
		return nil, err
	}
	tw, err := aes.NewCipher(key[half:])
	if err != nil {
		return nil, err
	}
	return &xtsCipher{data: d, tweak: tw}, nil
}

func gf128MulAlpha(t *[16]byte) {
	var carry byte
	for i := 0; i < 16; i++ {
		nextCarry := t[i] >> 7
		t[i] = (t[i] << 1) | carry
		carry = nextCarry
	}
	if carry != 0 {
		t[0] ^= 0x87
	}
}

func (x *xtsCipher) decryptSector(dst, src []byte, sectorNum uint64) error {
	if len(src) != len(dst) || len(src) < 16 || len(src)%16 != 0 {
		return fmt.Errorf("XTS sector length must be a positive multiple of 16 (got %d)", len(src))
	}
	var tweak [16]byte
	binary.LittleEndian.PutUint64(tweak[0:8], sectorNum)
	x.tweak.Encrypt(tweak[:], tweak[:])

	var tmp [16]byte
	for off := 0; off < len(src); off += 16 {
		for i := 0; i < 16; i++ {
			tmp[i] = src[off+i] ^ tweak[i]
		}
		x.data.Decrypt(tmp[:], tmp[:])
		for i := 0; i < 16; i++ {
			dst[off+i] = tmp[i] ^ tweak[i]
		}
		gf128MulAlpha(&tweak)
	}
	return nil
}

func (x *xtsCipher) encryptSector(dst, src []byte, sectorNum uint64) error {
	if len(src) != len(dst) || len(src) < 16 || len(src)%16 != 0 {
		return fmt.Errorf("XTS sector length must be a positive multiple of 16 (got %d)", len(src))
	}
	var tweak [16]byte
	binary.LittleEndian.PutUint64(tweak[0:8], sectorNum)
	x.tweak.Encrypt(tweak[:], tweak[:])

	var tmp [16]byte
	for off := 0; off < len(src); off += 16 {
		for i := 0; i < 16; i++ {
			tmp[i] = src[off+i] ^ tweak[i]
		}
		x.data.Encrypt(tmp[:], tmp[:])
		for i := 0; i < 16; i++ {
			dst[off+i] = tmp[i] ^ tweak[i]
		}
		gf128MulAlpha(&tweak)
	}
	return nil
}

// decryptSectorCBC decrypts one BitLocker AES-CBC sector (without Elephant diffuser)
// where IV = AES_ECB(key, uint128_le(sectorByteOffset)).
func decryptSectorCBC(block cipher.Block, dst, src []byte, sectorByteOffset uint64) error {
	if len(src) != len(dst) || len(src) < 16 || len(src)%16 != 0 {
		return fmt.Errorf("CBC sector length must be a positive multiple of 16 (got %d)", len(src))
	}
	var iv [16]byte
	binary.LittleEndian.PutUint64(iv[0:8], sectorByteOffset)
	block.Encrypt(iv[:], iv[:])
	mode := cipher.NewCBCDecrypter(block, iv[:])
	mode.CryptBlocks(dst, src)
	return nil
}

func encryptSectorCBC(block cipher.Block, dst, src []byte, sectorByteOffset uint64) error {
	if len(src) != len(dst) || len(src) < 16 || len(src)%16 != 0 {
		return fmt.Errorf("CBC sector length must be a positive multiple of 16 (got %d)", len(src))
	}
	var iv [16]byte
	binary.LittleEndian.PutUint64(iv[0:8], sectorByteOffset)
	block.Encrypt(iv[:], iv[:])
	mode := cipher.NewCBCEncrypter(block, iv[:])
	mode.CryptBlocks(dst, src)
	return nil
}
