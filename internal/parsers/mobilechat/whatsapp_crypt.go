package mobilechat

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"tracefall/internal/parsers"
)

const (
	// EventMobileChatMessage is emitted for decrypted WhatsApp backup messages
	// (including historical/recovered messages deleted from live msgstore.db).
	EventMobileChatMessage = "mobile_chat_message"

	whatsappKeyFileLen   = 158
	whatsappKeyOffset    = 126
	whatsappAESKeyLen    = 32
	maxCryptKeyFileBytes = 4096
)

var (
	// ErrWhatsAppKeyNotFound indicates no sibling WhatsApp key file was located.
	ErrWhatsAppKeyNotFound = errors.New("mobilechat: sibling WhatsApp key file not found")
	// ErrWhatsAppDecryptFailed indicates AES-256-GCM decryption or zlib decompression failed.
	ErrWhatsAppDecryptFailed = errors.New("mobilechat: WhatsApp crypt backup decryption failed")
)

type cryptHeaderCandidate struct {
	iv            []byte
	payloadOffset int
	keyType       uint64
}

// isWhatsAppCryptBase reports whether a lowercase basename is a WhatsApp
// .crypt14 or .crypt15 database backup (e.g. msgstore.db.crypt14 or
// msgstore-2026-02-10.1.db.crypt14).
func isWhatsAppCryptBase(base string) (matched bool, isCrypt15 bool) {
	if !strings.HasPrefix(base, "msgstore") {
		return false, false
	}
	switch {
	case strings.HasSuffix(base, ".db.crypt14"):
		return true, false
	case strings.HasSuffix(base, ".db.crypt15"):
		return true, true
	default:
		return false, false
	}
}

// looksLikeWhatsAppCryptHeader validates that header begins with a plausible
// WhatsApp .crypt14 / .crypt15 protobuf header containing a 12-to-16 byte IV.
func looksLikeWhatsAppCryptHeader(header []byte) bool {
	return len(parseWhatsAppCryptHeader(header)) > 0
}

// parseWhatsAppCryptHeader extracts candidate (IV, payloadOffset) pairs from
// WhatsApp .crypt14/.crypt15 binary headers.
//
// WhatsApp crypt14/crypt15 files begin with a 1-byte protobuf length prefix
// (optionally followed by a 1-byte feature flag 0x01/0x00 before the protobuf
// message), followed by BackupMetadata protobuf carrying C14Cipher (field 2 ->
// field 5 IV) or C15IV (field 3 -> field 1 IV).
func parseWhatsAppCryptHeader(data []byte) []cryptHeaderCandidate {
	if len(data) < 20 {
		return nil
	}
	protoLen := int(data[0])
	if protoLen < 14 {
		return nil
	}

	var candidates []cryptHeaderCandidate
	seen := map[int]bool{}

	// Try both standard WhatsApp framings:
	//   - Framing with 1-byte feature flag at data[1] (proto at data[2 : 2+protoLen])
	//   - Direct protobuf framing (proto at data[1 : 1+protoLen])
	offsets := []int{1, 2}
	if data[1] == 0x01 || data[1] == 0x00 {
		offsets = []int{2, 1}
	}

	for _, start := range offsets {
		end := start + protoLen
		if end > len(data) {
			continue
		}
		iv, keyType, ok := extractIVFromBackupMetadata(data[start:end])
		if ok && !seen[end] {
			seen[end] = true
			candidates = append(candidates, cryptHeaderCandidate{
				iv:            iv,
				payloadOffset: end,
				keyType:       keyType,
			})
		}
	}
	return candidates
}

// extractIVFromBackupMetadata parses a minimal subset of WhatsApp's
// BackupMetadata protobuf message without external dependencies.
func extractIVFromBackupMetadata(proto []byte) ([]byte, uint64, bool) {
	pos := 0
	var keyType uint64
	var iv []byte
	validFields := 0

	for pos < len(proto) {
		tag, n := decodeVarint(proto[pos:])
		if n <= 0 || tag == 0 {
			return nil, 0, false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x07

		switch wireType {
		case 0: // varint
			val, vn := decodeVarint(proto[pos:])
			if vn <= 0 {
				return nil, 0, false
			}
			pos += vn
			validFields++
			if fieldNum == 1 {
				keyType = val
			}
		case 1: // 64-bit fixed
			if pos+8 > len(proto) {
				return nil, 0, false
			}
			pos += 8
			validFields++
		case 2: // length-delimited
			l, ln := decodeVarint(proto[pos:])
			if ln <= 0 || l > uint64(len(proto)-pos-ln) {
				return nil, 0, false
			}
			pos += ln
			sub := proto[pos : pos+int(l)]
			pos += int(l)
			validFields++

			switch fieldNum {
			case 2: // C14Cipher submessage -> field 5 is encryption_iv (12 or 16 bytes)
				if extracted := extractNestedBytesField(sub, 5); isPlausibleIV(extracted) {
					iv = extracted
				}
			case 3: // C15IV submessage -> field 1 is iv (12 or 16 bytes)
				if extracted := extractNestedBytesField(sub, 1); isPlausibleIV(extracted) {
					iv = extracted
				}
			}
		case 5: // 32-bit fixed
			if pos+4 > len(proto) {
				return nil, 0, false
			}
			pos += 4
			validFields++
		default:
			return nil, 0, false
		}
	}

	if validFields == 0 || !isPlausibleIV(iv) {
		return nil, 0, false
	}
	ivCopy := make([]byte, len(iv))
	copy(ivCopy, iv)
	return ivCopy, keyType, true
}

func extractNestedBytesField(sub []byte, wantField uint64) []byte {
	pos := 0
	for pos < len(sub) {
		tag, n := decodeVarint(sub[pos:])
		if n <= 0 || tag == 0 {
			return nil
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x07
		switch wireType {
		case 0:
			_, vn := decodeVarint(sub[pos:])
			if vn <= 0 {
				return nil
			}
			pos += vn
		case 1:
			if pos+8 > len(sub) {
				return nil
			}
			pos += 8
		case 2:
			l, ln := decodeVarint(sub[pos:])
			if ln <= 0 || l > uint64(len(sub)-pos-ln) {
				return nil
			}
			pos += ln
			val := sub[pos : pos+int(l)]
			pos += int(l)
			if fieldNum == wantField {
				return val
			}
		case 5:
			if pos+4 > len(sub) {
				return nil
			}
			pos += 4
		default:
			return nil
		}
	}
	return nil
}

func decodeVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		v |= uint64(c&0x7F) << (7 * uint(i))
		if c&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}

func isPlausibleIV(b []byte) bool {
	return len(b) == 12 || len(b) == 16
}

// DeriveCrypt15Key derives the 32-byte WhatsApp crypt15 AES-256-GCM encryption
// key from a 32-byte root key using WhatsApp's two-step HMAC-SHA256 derivation.
func DeriveCrypt15Key(rootKey []byte) []byte {
	zeroSalt := make([]byte, 32)
	m1 := hmac.New(sha256.New, zeroSalt)
	m1.Write(rootKey)
	intermediate := m1.Sum(nil)

	m2 := hmac.New(sha256.New, intermediate)
	m2.Write([]byte("backup encryption\x01"))
	return m2.Sum(nil)
}

// extractRawWhatsAppKey extracts the 32-byte key material from:
//   - a standard 158-byte Android WhatsApp key file (bytes 126:158),
//   - a raw 32-byte key file (e.g. encrypted_backup.key), or
//   - a 64-character hex-encoded key string.
func extractRawWhatsAppKey(keyData []byte) ([]byte, bool) {
	if len(keyData) == whatsappKeyFileLen {
		out := make([]byte, whatsappAESKeyLen)
		copy(out, keyData[whatsappKeyOffset:whatsappKeyOffset+whatsappAESKeyLen])
		return out, true
	}
	if len(keyData) == whatsappAESKeyLen {
		out := make([]byte, whatsappAESKeyLen)
		copy(out, keyData)
		return out, true
	}
	trimmed := bytes.TrimSpace(keyData)
	if len(trimmed) == whatsappAESKeyLen*2 {
		if decoded, err := hex.DecodeString(string(trimmed)); err == nil && len(decoded) == whatsappAESKeyLen {
			return decoded, true
		}
	}
	return nil, false
}

// DecryptWhatsAppCrypt decrypts a WhatsApp .crypt14 or .crypt15 backup payload
// using AES-256-GCM and zlib decompression, returning the raw SQLite bytes.
func DecryptWhatsAppCrypt(cryptData, keyData []byte, isCrypt15 bool) ([]byte, error) {
	rawKey, ok := extractRawWhatsAppKey(keyData)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported key length %d", ErrWhatsAppDecryptFailed, len(keyData))
	}

	candidates := parseWhatsAppCryptHeader(cryptData)
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w: unrecognized crypt protobuf header", ErrWhatsAppDecryptFailed)
	}

	var keys [][]byte
	if isCrypt15 {
		keys = [][]byte{DeriveCrypt15Key(rawKey), rawKey}
	} else {
		keys = [][]byte{rawKey, DeriveCrypt15Key(rawKey)}
	}

	for _, cand := range candidates {
		// If the protobuf explicitly marks key_type=1 (E2E/crypt15), try derived first.
		orderedKeys := keys
		if cand.keyType == 1 && !isCrypt15 {
			orderedKeys = [][]byte{DeriveCrypt15Key(rawKey), rawKey}
		}

		// Try standard tail lengths: 0 (ciphertext+tag), 20 (WhatsApp crypt14 checksum trailer), 16 (MD5 trailer).
		for _, tailLen := range []int{0, 20, 16} {
			encEnd := len(cryptData) - tailLen
			if encEnd <= cand.payloadOffset+16 {
				continue
			}
			enc := cryptData[cand.payloadOffset:encEnd]

			for _, k := range orderedKeys {
				block, err := aes.NewCipher(k)
				if err != nil {
					continue
				}

				nonces := [][]byte{cand.iv}
				if len(cand.iv) > 12 {
					nonces = append(nonces, cand.iv[:12])
				}

				for _, nonce := range nonces {
					aead, err := cipher.NewGCMWithNonceSize(block, len(nonce))
					if err != nil {
						continue
					}
					plain, err := aead.Open(nil, nonce, enc, nil)
					if err != nil {
						continue
					}
					if sqliteBytes, ok := inflateOrValidateSQLite(plain); ok {
						return sqliteBytes, nil
					}
				}
			}
		}
	}

	return nil, ErrWhatsAppDecryptFailed
}

func inflateOrValidateSQLite(plain []byte) ([]byte, bool) {
	if len(plain) >= len(sqliteMagic) && string(plain[:len(sqliteMagic)]) == sqliteMagic {
		return plain, true
	}
	zr, err := zlib.NewReader(bytes.NewReader(plain))
	if err != nil {
		return nil, false
	}
	defer zr.Close()

	decompressed, err := io.ReadAll(io.LimitReader(zr, maxFileBytes+1))
	if err != nil || len(decompressed) > maxFileBytes {
		return nil, false
	}
	if len(decompressed) >= len(sqliteMagic) && string(decompressed[:len(sqliteMagic)]) == sqliteMagic {
		return decompressed, true
	}
	return nil, false
}

// FindWhatsAppKey locates a sibling WhatsApp key file (com.whatsapp/files/key
// or encrypted_backup.key) in the evidence bundle or relative parent tree.
func FindWhatsAppKey(absPath string, ctx parsers.ParseContext, isCrypt15 bool) (string, []byte, error) {
	// 1. Check explicitly admitted BundleFiles first.
	for _, bf := range ctx.BundleFiles {
		norm := strings.ToLower(strings.ReplaceAll(bf.Path, `\`, "/"))
		isCandidate := strings.HasSuffix(norm, "/com.whatsapp/files/key") ||
			strings.HasSuffix(norm, "/files/key") ||
			(isCrypt15 && strings.HasSuffix(norm, "encrypted_backup.key"))
		if !isCandidate {
			continue
		}
		candidatePath := bf.Path
		if !filepath.IsAbs(candidatePath) && ctx.EvidenceRoot != "" {
			candidatePath = filepath.Join(ctx.EvidenceRoot, filepath.FromSlash(bf.Path))
		}
		if raw, ok := readValidWhatsAppKeyFile(candidatePath); ok {
			return bf.Path, raw, nil
		}
	}

	relPatterns := []string{
		filepath.Join("data", "data", "com.whatsapp", "files", "key"),
		filepath.Join("data", "user", "0", "com.whatsapp", "files", "key"),
		filepath.Join("com.whatsapp", "files", "key"),
		filepath.Join("files", "key"),
		"key",
	}
	if isCrypt15 {
		crypt15Patterns := []string{
			filepath.Join("data", "data", "com.whatsapp", "files", "encrypted_backup.key"),
			filepath.Join("data", "user", "0", "com.whatsapp", "files", "encrypted_backup.key"),
			filepath.Join("com.whatsapp", "files", "encrypted_backup.key"),
			filepath.Join("files", "encrypted_backup.key"),
			"encrypted_backup.key",
		}
		relPatterns = append(crypt15Patterns, relPatterns...)
	}

	// 2. Check ctx.EvidenceRoot directly if provided.
	if ctx.EvidenceRoot != "" {
		for _, rel := range relPatterns {
			cand := filepath.Join(ctx.EvidenceRoot, rel)
			if raw, ok := readValidWhatsAppKeyFile(cand); ok {
				return filepath.ToSlash(rel), raw, nil
			}
		}
	}

	// 3. Auto-discover from relative parent directories of absPath (bounded depth).
	curDir := filepath.Dir(absPath)
	cleanRoot := ""
	if ctx.EvidenceRoot != "" {
		cleanRoot = filepath.Clean(ctx.EvidenceRoot)
	}
	for depth := 0; depth < 8 && curDir != ""; depth++ {
		for _, rel := range relPatterns {
			cand := filepath.Join(curDir, rel)
			if raw, ok := readValidWhatsAppKeyFile(cand); ok {
				display := filepath.ToSlash(cand)
				if cleanRoot != "" {
					if relDisplay, err := filepath.Rel(cleanRoot, cand); err == nil && !strings.HasPrefix(relDisplay, "..") {
						display = filepath.ToSlash(relDisplay)
					}
				}
				return display, raw, nil
			}
		}
		if cleanRoot != "" && filepath.Clean(curDir) == cleanRoot {
			break
		}
		parent := filepath.Dir(curDir)
		if parent == curDir {
			break
		}
		curDir = parent
	}

	return "", nil, ErrWhatsAppKeyNotFound
}

func readValidWhatsAppKeyFile(path string) ([]byte, bool) {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() || st.Size() <= 0 || st.Size() > maxCryptKeyFileBytes {
		return nil, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	if _, ok := extractRawWhatsAppKey(raw); !ok {
		return nil, false
	}
	return raw, true
}
