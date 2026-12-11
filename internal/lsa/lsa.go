// Package lsa decodes Windows SECURITY hive Local Security Authority (LSA)
// forensic structures directly from the binary REGF hive:
//
//   - Policy domain identity (PolPrDmN, PolDnDDN, PolAcDmS, PolPrDmS)
//   - Cached domain logon credentials (Cache\NL$1..NL$10 / MS Cache v2 DCC2)
//   - LSA secret inventory metadata (Policy\Secrets\*)
//
// # WHAT THIS PACKAGE IS NOT
//
// Like internal/sam, this package never cracks passwords and never recovers
// plaintext user passwords from credential hashes. When the collection's
// SYSTEM hive supplies the machine boot key (SysKey), unwrapping PolEKList ->
// NL$KM -> Cache\NL$* recovers the cached domain logon metadata (username,
// domain, DNS domain, UPN, RID, last-write timestamp) and the stored DCC2
// password hash exactly as Windows cached it. Service account and AutoLogon
// LSA secrets under Policy\Secrets\* are inventoried by metadata and
// non-empty status only; plaintext secret values are never emitted.
//
// Without a matching SYSTEM hive, the unencrypted NL_RECORD headers (RID,
// primary group RID, last-write timestamp, cache slot) and LSA secret key
// inventory are still reported with hash_status explicitly marked as
// present-but-encrypted rather than absent.
package lsa

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"tracefall/internal/regf"
	"tracefall/internal/sam"
)

const (
	policyKey        = `Policy`
	policySecretsKey = `Policy\Secrets`
	cacheKey         = `Cache`

	defaultDCC2Iterations = 10240
	nlRecordHeaderSize    = 96
	nlPlainStringsOffset  = 0x48
	maxCachedEntries      = 64
	maxSecretInventory    = 256
)

// ErrNotSecurity reports that a valid REGF hive does not contain Windows
// SECURITY hive structures (Policy or Cache).
var ErrNotSecurity = errors.New("lsa: hive does not contain SECURITY LSA structures")

// DomainPolicy records domain identity metadata from Policy\Pol*.
type DomainPolicy struct {
	PrimaryDomain    string // Policy\PolPrDmN (NetBIOS domain name)
	DNSDomain        string // Policy\PolDnDDN or PolDnDmN
	AccountDomainSID string // Policy\PolAcDmS
	PrimaryDomainSID string // Policy\PolPrDmS
}

// CachedLogon represents one populated Cache\NL$* entry in the SECURITY hive.
type CachedLogon struct {
	Slot               string    // e.g. "NL$1"
	Username           string    // decrypted UTF-16LE account name (empty if encrypted)
	DomainName         string    // decrypted NetBIOS domain name
	DNSDomainName      string    // decrypted DNS domain name
	UPN                string    // decrypted User Principal Name (when present)
	EffectiveName      string    // decrypted effective name (when present)
	FullName           string    // decrypted display/full name (when present)
	LogonScript        string    // decrypted logon script (when present)
	ProfilePath        string    // decrypted profile path (when present)
	HomeDirectory      string    // decrypted home directory (when present)
	HomeDirectoryDrive string    // decrypted home drive (when present)
	LogonDomainName    string    // decrypted logon domain name (when present)
	UserID             uint32    // RID from unencrypted NL_RECORD header
	PrimaryGroupID     uint32    // Primary group RID from header (e.g. 513 Domain Users)
	GroupCount         uint32    // Number of cached group RIDs
	GroupRIDs          []uint32  // Decrypted cached group RIDs (8 bytes each: RID u32 + Attrs u32)
	PrivilegedGroups   []string  // Well-known privileged AD group names matched in GroupRIDs
	Revision           uint32    // NL_RECORD revision
	Flags              uint32    // Bit 0 indicates encrypted payload
	LastWrite          time.Time // NL_RECORD.LastWrite FILETIME (UTC)
	IterationCount     uint32    // PBKDF2 iteration count for DCC2
	VistaStyle         bool      // true = MS Cache v2 (DCC2), false = legacy DCC1

	HashStatus sam.HashStatus
	HashFormat string // "DCC2 (MS Cache v2)" or "DCC1 (MS Cache v1)"
	DCC2Hash   string // "$DCC2$<iter>#<user>#<32-hex>" (or legacy hex), only when decoded
	HashNote   string // human explanation when not decoded
}

// SecretEntry inventories one subkey under Policy\Secrets\* without emitting
// plaintext secret material.
type SecretEntry struct {
	Name         string
	Category     string // machine_account, dpapi_system, cached_logon_key, service_credential, autologon_password, gmsa, other
	KeyLastWrite time.Time
	HasCurrVal   bool
	HasOldVal    bool
	CurrValBytes int
	// Populated is set when the secret could be unwrapped with the LSA key
	// (currently evaluated for autologon DefaultPassword to distinguish empty
	// placeholder keys from configured AutoLogon credentials). Plaintext is
	// never stored.
	PopulatedKnown bool
	Populated      bool
}

// Result is the structured decode of one Windows SECURITY hive.
type Result struct {
	Policy           DomainPolicy
	CachedLogons     []CachedLogon
	Secrets          []SecretEntry
	BootKey          sam.BootKeyResult
	VistaStyle       bool
	IterationCount   uint32
	HashesDecodable  bool
	LSAKeyDecrypted  bool
	NLKMDecrypted    bool
	KeyDecryptReason string
}

// Detect reports whether h has the structural layout of a Windows SECURITY
// hive without consulting its filename.
func Detect(h *regf.Hive) bool {
	if h == nil {
		return false
	}
	for _, p := range []string{
		`Policy\PolEKList`,
		`Policy\PolSecretEncryptionKey`,
		`Policy\Secrets`,
		`Cache`,
	} {
		if _, err := h.OpenKey(p); err == nil {
			return true
		}
	}
	return false
}

// Parse reads domain policy, cached domain logons, and LSA secret inventory
// from a Windows SECURITY hive.
func Parse(h *regf.Hive, boot sam.BootKeyResult) (Result, error) {
	if !Detect(h) {
		return Result{}, ErrNotSecurity
	}

	res := Result{
		BootKey:        boot,
		IterationCount: defaultDCC2Iterations,
	}

	// 1. Domain identity policy values (unencrypted).
	res.Policy = readDomainPolicy(h)

	// 2. Determine Vista+ vs legacy LSA encryption style and unwrap LSA key + NL$KM.
	var lsaKey []byte
	var nlkmKey []byte
	vistaStyle := true
	if _, err := h.OpenKey(`Policy\PolEKList`); err == nil {
		vistaStyle = true
	} else if _, err := h.OpenKey(`Policy\PolSecretEncryptionKey`); err == nil {
		vistaStyle = false
	}
	res.VistaStyle = vistaStyle

	if boot.OK() {
		var lerr error
		lsaKey, lerr = decryptLSAKey(h, boot.Key, vistaStyle)
		if lerr != nil {
			res.KeyDecryptReason = lerr.Error()
		} else {
			res.LSAKeyDecrypted = true
			nlkm, nerr := decryptNLKM(h, lsaKey, vistaStyle)
			if nerr != nil {
				res.KeyDecryptReason = nerr.Error()
			} else {
				nlkmKey = nlkm
				res.NLKMDecrypted = true
				res.HashesDecodable = true
			}
		}
	} else {
		res.KeyDecryptReason = bootKeyReasonText(boot)
	}

	// 3. Cached domain logons under Cache\NL$1..NL$*.
	if ck, err := h.OpenKey(cacheKey); err == nil {
		res.IterationCount = readIterationCount(ck)
		res.CachedLogons = parseCachedLogons(ck, nlkmKey, res.IterationCount, vistaStyle, boot, res.KeyDecryptReason)
	}

	// 4. LSA Secrets inventory under Policy\Secrets\*.
	res.Secrets = readSecretInventory(h, lsaKey, vistaStyle)

	return res, nil
}

func readDomainPolicy(h *regf.Hive) DomainPolicy {
	var p DomainPolicy
	if data, ok := defaultValue(h, `Policy\PolPrDmN`); ok {
		p.PrimaryDomain = decodeLSAUnicodeString(data)
	}
	for _, key := range []string{`Policy\PolDnDDN`, `Policy\PolDnDmN`} {
		if data, ok := defaultValue(h, key); ok {
			if s := decodeLSAUnicodeString(data); s != "" {
				p.DNSDomain = s
				break
			}
		}
	}
	if data, ok := defaultValue(h, `Policy\PolAcDmS`); ok {
		p.AccountDomainSID = decodeBinarySID(data)
	}
	if data, ok := defaultValue(h, `Policy\PolPrDmS`); ok {
		p.PrimaryDomainSID = decodeBinarySID(data)
	}
	return p
}

// decodeLSAUnicodeString decodes an LSA_UNICODE_STRING binary value as stored
// in Policy\PolPrDmN and Policy\PolDnDDN:
//
//	u16 Length (bytes)
//	u16 MaximumLength (bytes)
//	u32 BufferOffset / Pointer (typically 8)
//	UTF-16LE string data
func decodeLSAUnicodeString(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	if len(b) >= 8 {
		byteLen := int(binary.LittleEndian.Uint16(b[0:2]))
		off := int(binary.LittleEndian.Uint32(b[4:8]))
		if off >= 8 && off+byteLen <= len(b) && byteLen > 0 {
			return cleanString(decodeUTF16LE(b[off : off+byteLen]))
		}
		// Some Windows versions store the string directly at offset 8 regardless of pointer value.
		if byteLen > 0 && 8+byteLen <= len(b) {
			return cleanString(decodeUTF16LE(b[8 : 8+byteLen]))
		}
	}
	return cleanString(decodeUTF16LE(b))
}

func decodeBinarySID(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	rev := b[0]
	subCount := int(b[1])
	if rev != 1 || subCount == 0 || 8+subCount*4 > len(b) {
		return ""
	}
	var auth uint64
	for i := 2; i < 8; i++ {
		auth = (auth << 8) | uint64(b[i])
	}
	var sb strings.Builder
	sb.WriteString("S-1-")
	sb.WriteString(strconv.FormatUint(auth, 10))
	for i := 0; i < subCount; i++ {
		sub := binary.LittleEndian.Uint32(b[8+i*4 : 12+i*4])
		sb.WriteByte('-')
		sb.WriteString(strconv.FormatUint(uint64(sub), 10))
	}
	return sb.String()
}

// decryptLSAKey unwraps Policy\PolEKList (Vista+) or Policy\PolSecretEncryptionKey (XP/2003).
func decryptLSAKey(h *regf.Hive, bootKey []byte, vistaStyle bool) ([]byte, error) {
	if len(bootKey) != 16 {
		return nil, errors.New("machine boot key is not 16 bytes")
	}
	if vistaStyle {
		raw, ok := defaultValue(h, `Policy\PolEKList`)
		if !ok || len(raw) < 28+32+16 {
			return nil, errors.New("Policy\\PolEKList is absent or truncated")
		}
		// LSA_SECRET header: Version(4) + EncKeyID(16) + EncAlgorithm(4) + Flags(4) = 28 bytes.
		enc := raw[28:]
		tmpKey := sha256Rounds(bootKey, enc[:32], 1000)
		plain, err := decryptAESECB(tmpKey, enc[32:])
		if err != nil {
			return nil, err
		}
		blob, err := parseLSASecretBlob(plain)
		if err != nil {
			return nil, fmt.Errorf("PolEKList decryption failed (mismatched SYSTEM boot key or corrupt LSA key): %w", err)
		}
		if len(blob) < 84 {
			return nil, fmt.Errorf("PolEKList secret blob too short (%d bytes; mismatched boot key)", len(blob))
		}
		out := make([]byte, 32)
		copy(out, blob[52:84])
		return out, nil
	}

	raw, ok := defaultValue(h, `Policy\PolSecretEncryptionKey`)
	if !ok || len(raw) < 76 {
		return nil, errors.New("Policy\\PolSecretEncryptionKey is absent or truncated")
	}
	md := md5.New()
	md.Write(bootKey)
	for i := 0; i < 1000; i++ {
		md.Write(raw[60:76])
	}
	rc4Key := md.Sum(nil)
	c, err := rc4.NewCipher(rc4Key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, 48)
	c.XORKeyStream(plain, raw[12:60])
	out := make([]byte, 16)
	copy(out, plain[0x10:0x20])
	return out, nil
}

// decryptNLKM unwraps Policy\Secrets\NL$KM\CurrVal to obtain the 64-byte NL$KM
// key material used to protect Cache\NL$1..NL$10.
func decryptNLKM(h *regf.Hive, lsaKey []byte, vistaStyle bool) ([]byte, error) {
	raw, ok := defaultValue(h, `Policy\Secrets\NL$KM\CurrVal`)
	if !ok {
		return nil, errors.New("Policy\\Secrets\\NL$KM\\CurrVal is not present")
	}
	blob, err := decryptLSASecretValue(raw, lsaKey, vistaStyle)
	if err != nil {
		return nil, fmt.Errorf("NL$KM decryption failed: %w", err)
	}
	if len(blob) < 16 {
		return nil, fmt.Errorf("decrypted NL$KM key is too short (%d bytes)", len(blob))
	}
	return blob, nil
}

func decryptLSASecretValue(raw, lsaKey []byte, vistaStyle bool) ([]byte, error) {
	if vistaStyle {
		if len(raw) < 28+32+16 {
			return nil, errors.New("LSA secret value is truncated")
		}
		enc := raw[28:]
		tmpKey := sha256Rounds(lsaKey, enc[:32], 1000)
		plain, err := decryptAESECB(tmpKey, enc[32:])
		if err != nil {
			return nil, err
		}
		return parseLSASecretBlob(plain)
	}
	return nil, errors.New("legacy XP/2003 DES LSA secret decryption is not required for Vista+ hives")
}

// parseLSASecretBlob validates and returns the Secret payload from an
// LSA_SECRET_BLOB (Length u32 LE + 12 bytes padding + Secret[Length]).
func parseLSASecretBlob(plain []byte) ([]byte, error) {
	if len(plain) < 16 {
		return nil, errors.New("LSA secret blob shorter than 16-byte header")
	}
	secLen := binary.LittleEndian.Uint32(plain[0:4])
	if int(secLen) > len(plain)-16 {
		return nil, fmt.Errorf("LSA secret length %d exceeds decrypted buffer %d", secLen, len(plain)-16)
	}
	out := make([]byte, secLen)
	copy(out, plain[16:16+secLen])
	return out, nil
}

func sha256Rounds(key, salt []byte, rounds int) []byte {
	h := sha256.New()
	h.Write(key)
	for i := 0; i < rounds; i++ {
		h.Write(salt)
	}
	return h.Sum(nil)
}

// decryptAESECB decrypts each 16-byte block independently with AES (matching
// Windows' per-block zero-IV AES-256-CBC used in PolEKList and LSA secrets).
func decryptAESECB(key, ciphertext []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	paddedLen := ((len(ciphertext) + 15) / 16) * 16
	out := make([]byte, paddedLen)
	var buf [16]byte
	for off := 0; off < len(ciphertext); off += 16 {
		buf = [16]byte{}
		copy(buf[:], ciphertext[off:])
		blk.Decrypt(out[off:off+16], buf[:])
	}
	return out, nil
}

func decryptAESCBC(key, iv, ciphertext []byte) ([]byte, error) {
	if len(iv) != aes.BlockSize {
		return nil, errors.New("invalid AES CBC IV length")
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	paddedLen := ((len(ciphertext) + aes.BlockSize - 1) / aes.BlockSize) * aes.BlockSize
	src := make([]byte, paddedLen)
	copy(src, ciphertext)
	out := make([]byte, paddedLen)
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, src)
	return out, nil
}

func readIterationCount(ck regf.Key) uint32 {
	for _, v := range ck.Values {
		if strings.EqualFold(v.Name, "NL$IterationCount") && len(v.Data) >= 4 {
			raw := binary.LittleEndian.Uint32(v.Data[:4])
			if raw == 0 {
				return defaultDCC2Iterations
			}
			if raw > defaultDCC2Iterations {
				return raw & 0xFFFFFC00
			}
			return raw * 1024
		}
	}
	return defaultDCC2Iterations
}

func parseCachedLogons(ck regf.Key, nlkmKey []byte, iters uint32, vistaStyle bool, boot sam.BootKeyResult, keyErr string) []CachedLogon {
	// Sort values deterministically: NL$1, NL$2, ..., NL$10.
	type slotVal struct {
		num int
		v   regf.Value
	}
	var slots []slotVal
	for _, v := range ck.Values {
		up := strings.ToUpper(v.Name)
		if !strings.HasPrefix(up, "NL$") || up == "NL$CONTROL" || up == "NL$ITERATIONCOUNT" {
			continue
		}
		num, err := strconv.Atoi(up[3:])
		if err != nil || num <= 0 {
			continue
		}
		slots = append(slots, slotVal{num: num, v: v})
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i].num < slots[j].num })
	if len(slots) > maxCachedEntries {
		slots = slots[:maxCachedEntries]
	}

	var out []CachedLogon
	for _, sv := range slots {
		entry, ok := parseOneNLRecord(sv.v.Name, sv.v.Data, nlkmKey, iters, vistaStyle, boot, keyErr)
		if ok {
			out = append(out, entry)
		}
	}
	return out
}

func parseOneNLRecord(slot string, data, nlkmKey []byte, iters uint32, vistaStyle bool, boot sam.BootKeyResult, keyErr string) (CachedLogon, bool) {
	if len(data) < nlRecordHeaderSize {
		return CachedLogon{}, false
	}
	userLen := int(binary.LittleEndian.Uint16(data[0:2]))
	domLen := int(binary.LittleEndian.Uint16(data[2:4]))
	effLen := int(binary.LittleEndian.Uint16(data[4:6]))
	fullLen := int(binary.LittleEndian.Uint16(data[6:8]))
	scriptLen := int(binary.LittleEndian.Uint16(data[8:10]))
	profLen := int(binary.LittleEndian.Uint16(data[10:12]))
	homeLen := int(binary.LittleEndian.Uint16(data[12:14]))
	homeDrvLen := int(binary.LittleEndian.Uint16(data[14:16]))
	userID := binary.LittleEndian.Uint32(data[16:20])
	primaryGroupID := binary.LittleEndian.Uint32(data[20:24])
	groupCount := binary.LittleEndian.Uint32(data[24:28])
	logonDomLen := int(binary.LittleEndian.Uint16(data[28:30]))
	lastWriteFT := binary.LittleEndian.Uint64(data[32:40])
	revision := binary.LittleEndian.Uint32(data[40:44])
	flags := binary.LittleEndian.Uint32(data[48:52])
	dnsDomLen := int(binary.LittleEndian.Uint16(data[60:62]))
	upnLen := int(binary.LittleEndian.Uint16(data[62:64]))
	iv := data[64:80]
	encData := data[nlRecordHeaderSize:]

	// Empty cache slots have an all-zero IV and zero UserLength.
	if isAllZero(iv) && userLen == 0 {
		return CachedLogon{}, false
	}

	entry := CachedLogon{
		Slot:           slot,
		UserID:         userID,
		PrimaryGroupID: primaryGroupID,
		GroupCount:     groupCount,
		Revision:       revision,
		Flags:          flags,
		LastWrite:      fileTime(lastWriteFT),
		IterationCount: iters,
		VistaStyle:     vistaStyle,
	}

	encrypted := (flags & 1) == 1
	if !encrypted {
		entry.HashStatus = sam.HashNotStored
		entry.HashNote = "Cache slot does not have the encrypted-credential flag set."
		return entry, true
	}

	if len(nlkmKey) < 16 || len(encData) < nlPlainStringsOffset {
		entry.HashStatus = encryptedStatusFromBoot(boot)
		entry.HashNote = firstNonEmpty(keyErr, bootKeyReasonText(boot))
		if vistaStyle {
			entry.HashFormat = "DCC2 (MS Cache v2)"
		} else {
			entry.HashFormat = "DCC1 (MS Cache v1)"
		}
		return entry, true
	}

	var plain []byte
	var derr error
	if vistaStyle {
		plain, derr = decryptAESCBC(nlkmKey[:16], iv, encData)
	} else {
		mac := hmac.New(md5.New, nlkmKey)
		mac.Write(iv)
		rc4Key := mac.Sum(nil)
		c, cerr := rc4.NewCipher(rc4Key)
		if cerr != nil {
			derr = cerr
		} else {
			plain = make([]byte, len(encData))
			c.XORKeyStream(plain, encData)
		}
	}
	if derr != nil || len(plain) < nlPlainStringsOffset {
		entry.HashStatus = sam.HashEncryptedSystemUnusable
		entry.HashNote = "Cached domain logon record could not be decrypted with the derived NL$KM key."
		return entry, true
	}

	hashBytes := plain[:16]
	pos := nlPlainStringsOffset
	readPadded := func(byteLen int) string {
		if byteLen <= 0 || pos+byteLen > len(plain) {
			pos += pad4(byteLen)
			return ""
		}
		s := decodeUTF16LE(plain[pos : pos+byteLen])
		pos += pad4(byteLen)
		return cleanString(s)
	}

	// Standard NL_RECORD sequence inside decrypted payload (0x48+):
	// Username, DomainName, DnsDomainName, UPN, EffectiveName, FullName,
	// LogonScript, ProfilePath, HomeDirectory, HomeDirectoryDrive,
	// GroupMembership (GroupCount * 8 bytes: u32 RID + u32 Attributes),
	// LogonDomainName.
	username := readPadded(userLen)
	domainName := readPadded(domLen)
	dnsDomain := readPadded(dnsDomLen)
	upn := readPadded(upnLen)
	effectiveName := readPadded(effLen)
	fullName := readPadded(fullLen)
	logonScript := readPadded(scriptLen)
	profilePath := readPadded(profLen)
	homeDir := readPadded(homeLen)
	homeDrive := readPadded(homeDrvLen)

	var groupRIDs []uint32
	var privGroups []string
	if groupCount > 0 && groupCount <= 1024 && pos+int(groupCount)*8 <= len(plain) {
		groupRIDs = make([]uint32, 0, groupCount)
		seenPriv := make(map[uint32]bool)
		for i := uint32(0); i < groupCount; i++ {
			rid := binary.LittleEndian.Uint32(plain[pos : pos+4])
			pos += 8
			groupRIDs = append(groupRIDs, rid)
			if name, ok := privilegedGroupRIDName(rid); ok && !seenPriv[rid] {
				seenPriv[rid] = true
				privGroups = append(privGroups, fmt.Sprintf("%s (%d)", name, rid))
			}
		}
	}
	logonDom := readPadded(logonDomLen)

	if !isPlausibleAccountName(username) {
		entry.HashStatus = sam.HashEncryptedSystemUnusable
		entry.HashNote = "Decrypted cached domain logon failed username sanity check (mismatched SYSTEM boot key or corrupt NL$* record)."
		return entry, true
	}

	entry.Username = username
	entry.DomainName = domainName
	entry.DNSDomainName = dnsDomain
	entry.UPN = upn
	entry.EffectiveName = effectiveName
	entry.FullName = fullName
	entry.LogonScript = logonScript
	entry.ProfilePath = profilePath
	entry.HomeDirectory = homeDir
	entry.HomeDirectoryDrive = homeDrive
	entry.GroupRIDs = groupRIDs
	entry.PrivilegedGroups = privGroups
	entry.LogonDomainName = logonDom
	entry.HashStatus = sam.HashDecoded
	hashHex := hex.EncodeToString(hashBytes)
	if vistaStyle {
		entry.HashFormat = "DCC2 (MS Cache v2)"
		entry.DCC2Hash = fmt.Sprintf("$DCC2$%d#%s#%s", iters, username, hashHex)
	} else {
		entry.HashFormat = "DCC1 (MS Cache v1)"
		entry.DCC2Hash = hashHex
	}
	return entry, true
}

func readSecretInventory(h *regf.Hive, lsaKey []byte, vistaStyle bool) []SecretEntry {
	children, err := h.ChildKeys(policySecretsKey)
	if err != nil {
		return nil
	}
	sort.Slice(children, func(i, j int) bool {
		return strings.ToLower(children[i].Name) < strings.ToLower(children[j].Name)
	})
	if len(children) > maxSecretInventory {
		children = children[:maxSecretInventory]
	}

	out := make([]SecretEntry, 0, len(children))
	for _, k := range children {
		se := SecretEntry{
			Name:         k.Name,
			Category:     classifySecretName(k.Name),
			KeyLastWrite: k.LastWrite,
		}
		currPath := policySecretsKey + `\` + k.Name + `\CurrVal`
		if data, ok := defaultValue(h, currPath); ok && len(data) > 0 {
			se.HasCurrVal = true
			se.CurrValBytes = len(data)
			// Only inspect populated/non-empty status for DefaultPassword
			// (never storing or exposing the plaintext secret value).
			if se.Category == "autologon_password" && len(lsaKey) > 0 && vistaStyle {
				if plain, derr := decryptLSASecretValue(data, lsaKey, vistaStyle); derr == nil {
					se.PopulatedKnown = true
					se.Populated = len(bytes.TrimRight(plain, "\x00")) > 0
				}
			}
		}
		oldPath := policySecretsKey + `\` + k.Name + `\OldVal`
		if data, ok := defaultValue(h, oldPath); ok && len(data) > 0 {
			se.HasOldVal = true
		}
		out = append(out, se)
	}
	return out
}

func privilegedGroupRIDName(rid uint32) (string, bool) {
	switch rid {
	case 512:
		return "Domain Admins", true
	case 516:
		return "Domain Controllers", true
	case 518:
		return "Schema Admins", true
	case 519:
		return "Enterprise Admins", true
	case 520:
		return "Group Policy Creator Owners", true
	case 544:
		return "Administrators", true
	case 548:
		return "Account Operators", true
	case 549:
		return "Server Operators", true
	case 551:
		return "Backup Operators", true
	default:
		return "", false
	}
}

func classifySecretName(name string) string {
	up := strings.ToUpper(strings.TrimSpace(name))
	switch {
	case up == "$MACHINE.ACC":
		return "machine_account"
	case up == "DPAPI_SYSTEM":
		return "dpapi_system"
	case up == "NL$KM":
		return "cached_logon_key"
	case up == "DEFAULTPASSWORD":
		return "autologon_password"
	case strings.HasPrefix(up, "_SC_"):
		return "service_credential"
	case strings.HasPrefix(up, "G$_"):
		return "gmsa"
	default:
		return "other"
	}
}

func defaultValue(h *regf.Hive, keyPath string) ([]byte, bool) {
	k, err := h.OpenKey(keyPath)
	if err != nil {
		return nil, false
	}
	for _, v := range k.Values {
		if v.Name == "" || strings.EqualFold(v.Name, "(default)") {
			return v.Data, true
		}
	}
	return nil, false
}

func pad4(n int) int {
	if n <= 0 {
		return 0
	}
	return (n + 3) &^ 3
}

func isAllZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return strings.TrimRight(string(utf16.Decode(u)), "\x00")
}

func cleanString(s string) string {
	s = strings.TrimRight(s, "\x00")
	if !utf8.ValidString(s) {
		return ""
	}
	return strings.TrimSpace(s)
}

func isPlausibleAccountName(s string) bool {
	if s == "" || len(s) > 256 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == unicode.ReplacementChar || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func fileTime(ft uint64) time.Time {
	if ft == 0 {
		return time.Time{}
	}
	const ticksPerSec = 10_000_000
	const epochDelta = 11644473600
	sec := int64(ft/ticksPerSec) - epochDelta
	nsec := int64(ft%ticksPerSec) * 100
	t := time.Unix(sec, nsec).UTC()
	if t.Year() < 1990 || t.Year() > 2200 {
		return time.Time{}
	}
	return t
}

func encryptedStatusFromBoot(boot sam.BootKeyResult) sam.HashStatus {
	if boot.Status == sam.BootKeyUnusable {
		return sam.HashEncryptedSystemUnusable
	}
	return sam.HashEncryptedSystemMissing
}

func bootKeyReasonText(boot sam.BootKeyResult) string {
	if boot.Reason != "" {
		return boot.Reason
	}
	return "No SYSTEM hive supplied the machine boot key needed to unwrap Policy\\PolEKList and NL$KM."
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
