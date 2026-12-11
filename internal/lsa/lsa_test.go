package lsa_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/lsa"
	"tracefall/internal/regf"
	"tracefall/internal/regf/regfgen"
	"tracefall/internal/sam"
)

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

func encodeLSAUnicodeString(s string) []byte {
	raw := encodeUTF16LE(s)
	out := make([]byte, 8+len(raw)+2)
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(raw)))
	binary.LittleEndian.PutUint16(out[2:4], uint16(len(raw)+2))
	binary.LittleEndian.PutUint32(out[4:8], 8)
	copy(out[8:], raw)
	return out
}

func pad4(n int) int {
	return (n + 3) &^ 3
}

func sha256Rounds(key, salt []byte, rounds int) []byte {
	h := sha256.New()
	h.Write(key)
	for i := 0; i < rounds; i++ {
		h.Write(salt)
	}
	return h.Sum(nil)
}

func encryptAESECB(key, plaintext []byte) []byte {
	blk, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	padded := ((len(plaintext) + 15) / 16) * 16
	src := make([]byte, padded)
	copy(src, plaintext)
	out := make([]byte, padded)
	for off := 0; off < padded; off += 16 {
		blk.Encrypt(out[off:off+16], src[off:off+16])
	}
	return out
}

func encryptAESCBC(key, iv, plaintext []byte) []byte {
	blk, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	padded := ((len(plaintext) + 15) / 16) * 16
	src := make([]byte, padded)
	copy(src, plaintext)
	out := make([]byte, padded)
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, src)
	return out
}

func wrapLSASecret(key, salt, secret []byte) []byte {
	// LSA_SECRET_BLOB: Length(4) + Unknown(12) + Secret
	blob := make([]byte, 16+len(secret))
	binary.LittleEndian.PutUint32(blob[0:4], uint32(len(secret)))
	copy(blob[16:], secret)

	tmpKey := sha256Rounds(key, salt, 1000)
	enc := encryptAESECB(tmpKey, blob)

	// LSA_SECRET header: Version(4) + EncKeyID(16) + EncAlgorithm(4) + Flags(4) + salt(32) + enc
	out := make([]byte, 28+32+len(enc))
	binary.LittleEndian.PutUint32(out[0:4], 1)
	copy(out[28:60], salt)
	copy(out[60:], enc)
	return out
}

func buildNLRecord(nlkmKey, iv, hash16 []byte, user, dom, dnsDom string, rid, primaryGroup uint32, groupRIDs []uint32, ts time.Time) []byte {
	userB := encodeUTF16LE(user)
	domB := encodeUTF16LE(dom)
	dnsB := encodeUTF16LE(dnsDom)

	var plain bytes.Buffer
	plain.Write(hash16)
	plain.Write(make([]byte, 0x48-16))
	writePadded := func(b []byte) {
		plain.Write(b)
		if rem := pad4(len(b)) - len(b); rem > 0 {
			plain.Write(make([]byte, rem))
		}
	}
	writePadded(userB)
	writePadded(domB)
	writePadded(dnsB)
	for _, g := range groupRIDs {
		var entry [8]byte
		binary.LittleEndian.PutUint32(entry[0:4], g)
		binary.LittleEndian.PutUint32(entry[4:8], 7)
		plain.Write(entry[:])
	}

	enc := encryptAESCBC(nlkmKey[:16], iv, plain.Bytes())
	hdr := make([]byte, 96+len(enc))
	binary.LittleEndian.PutUint16(hdr[0:2], uint16(len(userB)))
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(domB)))
	binary.LittleEndian.PutUint32(hdr[16:20], rid)
	binary.LittleEndian.PutUint32(hdr[20:24], primaryGroup)
	binary.LittleEndian.PutUint32(hdr[24:28], uint32(len(groupRIDs)))
	ft := uint64(ts.Unix()+11644473600) * 10_000_000
	binary.LittleEndian.PutUint64(hdr[32:40], ft)
	binary.LittleEndian.PutUint32(hdr[40:44], 2)
	binary.LittleEndian.PutUint32(hdr[48:52], 1) // Flags bit 0 = encrypted
	binary.LittleEndian.PutUint16(hdr[60:62], uint16(len(dnsB)))
	copy(hdr[64:80], iv)
	copy(hdr[96:], enc)
	return hdr
}

func buildSyntheticSecurityHive(t *testing.T, bootKey []byte, autoLogonSecret string) (*regf.Hive, string, string) {
	t.Helper()

	lsaKey := bytes.Repeat([]byte{0x42}, 32)
	polSecret := make([]byte, 84)
	copy(polSecret[52:84], lsaKey)
	polEKList := wrapLSASecret(bootKey, bytes.Repeat([]byte{0x11}, 32), polSecret)

	nlkm := make([]byte, 64)
	for i := range nlkm {
		nlkm[i] = byte(0x80 + i)
	}
	nlkmCurr := wrapLSASecret(lsaKey, bytes.Repeat([]byte{0x22}, 32), nlkm)

	hashAdmin, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	hashUser, _ := hex.DecodeString("fedcba98765432100123456789abcdef")

	ts1 := time.Date(2026, 2, 10, 9, 30, 0, 0, time.UTC)
	ts2 := time.Date(2026, 2, 11, 14, 45, 0, 0, time.UTC)

	nl1 := buildNLRecord(nlkm, bytes.Repeat([]byte{0xA1}, 16), hashAdmin, "Administrator", "CORP", "CORP.EXAMPLE", 500, 513, []uint32{513, 512, 519}, ts1)
	nl2 := buildNLRecord(nlkm, bytes.Repeat([]byte{0xB2}, 16), hashUser, "j.analyst", "CORP", "CORP.EXAMPLE", 1105, 513, []uint32{513}, ts2)
	nlEmpty := make([]byte, 96)

	// Binary SID S-1-5-21-100-200-300
	sid := []byte{
		1, 4, 0, 0, 0, 0, 0, 5,
		21, 0, 0, 0,
		100, 0, 0, 0,
		200, 0, 0, 0,
		44, 1, 0, 0,
	}

	var defaultPwCurr []byte
	if autoLogonSecret != "" {
		defaultPwCurr = wrapLSASecret(lsaKey, bytes.Repeat([]byte{0x33}, 32), encodeUTF16LE(autoLogonSecret))
	} else {
		defaultPwCurr = wrapLSASecret(lsaKey, bytes.Repeat([]byte{0x33}, 32), nil)
	}

	secrets := []*regfgen.Key{
		regfgen.NewKey("NL$KM",
			regfgen.NewKey("CurrVal").WithValues(regfgen.BinaryValue("", nlkmCurr)),
		).WithLastWrite(ts1),
		regfgen.NewKey("_SC_BackupAgent",
			regfgen.NewKey("CurrVal").WithValues(regfgen.BinaryValue("", wrapLSASecret(lsaKey, bytes.Repeat([]byte{0x44}, 32), encodeUTF16LE("ServiceSecret!123")))),
		).WithLastWrite(ts2),
		regfgen.NewKey("DefaultPassword",
			regfgen.NewKey("CurrVal").WithValues(regfgen.BinaryValue("", defaultPwCurr)),
		).WithLastWrite(ts2),
	}

	root := regfgen.NewKey("SECURITY",
		regfgen.NewKey("Policy",
			regfgen.NewKey("PolPrDmN").WithValues(regfgen.BinaryValue("", encodeLSAUnicodeString("CORP"))),
			regfgen.NewKey("PolDnDDN").WithValues(regfgen.BinaryValue("", encodeLSAUnicodeString("CORP.EXAMPLE"))),
			regfgen.NewKey("PolAcDmS").WithValues(regfgen.BinaryValue("", sid)),
			regfgen.NewKey("PolEKList").WithValues(regfgen.BinaryValue("", polEKList)),
			regfgen.NewKey("Secrets", secrets...),
		),
		regfgen.NewKey("Cache").WithValues(
			regfgen.DWordValue("NL$IterationCount", 10), // 10 * 1024 = 10240
			regfgen.BinaryValue("NL$1", nl1),
			regfgen.BinaryValue("NL$2", nl2),
			regfgen.BinaryValue("NL$3", nlEmpty),
		),
	)

	hiveBytes := regfgen.Build("SECURITY", root)
	p := filepath.Join(t.TempDir(), "SECURITY")
	if err := os.WriteFile(p, hiveBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := regf.Open(p, regf.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h, "$DCC2$10240#Administrator#00112233445566778899aabbccddeeff", "$DCC2$10240#j.analyst#fedcba98765432100123456789abcdef"
}

func TestLSA_ParseVistaCachedLogonsAndSecrets(t *testing.T) {
	bootKey := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	secretSentinel := "SENTINEL_AUTOLOGON_SECRET_DO_NOT_LEAK"
	h, wantAdmin, wantUser := buildSyntheticSecurityHive(t, bootKey, secretSentinel)

	if !lsa.Detect(h) {
		t.Fatal("Detect returned false for synthetic SECURITY hive")
	}

	res, err := lsa.Parse(h, sam.BootKeyResult{
		Key:        bootKey,
		Status:     sam.BootKeyDerived,
		Source:     "SYSTEM",
		ControlSet: 1,
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if res.Policy.PrimaryDomain != "CORP" || res.Policy.DNSDomain != "CORP.EXAMPLE" {
		t.Errorf("unexpected domain policy: %+v", res.Policy)
	}
	if res.Policy.AccountDomainSID != "S-1-5-21-100-200-300" {
		t.Errorf("AccountDomainSID = %q", res.Policy.AccountDomainSID)
	}
	if !res.HashesDecodable || res.IterationCount != 10240 {
		t.Fatalf("HashesDecodable=%v IterationCount=%d", res.HashesDecodable, res.IterationCount)
	}
	if len(res.CachedLogons) != 2 {
		t.Fatalf("got %d cached logons, want 2 (empty NL$3 skipped)", len(res.CachedLogons))
	}

	if res.CachedLogons[0].Username != "Administrator" || res.CachedLogons[0].UserID != 500 ||
		res.CachedLogons[0].DNSDomainName != "CORP.EXAMPLE" || res.CachedLogons[0].DCC2Hash != wantAdmin ||
		len(res.CachedLogons[0].PrivilegedGroups) != 2 {
		t.Errorf("NL$1 mismatch: %+v", res.CachedLogons[0])
	}
	if res.CachedLogons[1].Username != "j.analyst" || res.CachedLogons[1].UserID != 1105 ||
		res.CachedLogons[1].DCC2Hash != wantUser || len(res.CachedLogons[1].PrivilegedGroups) != 0 {
		t.Errorf("NL$2 mismatch: %+v", res.CachedLogons[1])
	}

	// Verify secret inventory records metadata + populated flag, NEVER plaintext.
	rawJSON, _ := json.Marshal(res)
	if strings.Contains(string(rawJSON), secretSentinel) || strings.Contains(string(rawJSON), "ServiceSecret!123") {
		t.Fatal("LSA secret plaintext leaked into lsa.Result")
	}
	foundDefPw := false
	for _, s := range res.Secrets {
		if s.Name == "DefaultPassword" {
			foundDefPw = true
			if !s.PopulatedKnown || !s.Populated || s.Category != "autologon_password" {
				t.Errorf("DefaultPassword metadata mismatch: %+v", s)
			}
		}
	}
	if !foundDefPw {
		t.Error("DefaultPassword missing from secret inventory")
	}
}

func TestLSA_WithoutSystemHiveReportsEncryptedNotMissing(t *testing.T) {
	bootKey := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	h, _, _ := buildSyntheticSecurityHive(t, bootKey, "")

	res, err := lsa.Parse(h, sam.BootKeyResult{Status: sam.BootKeyNoSystemHive})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.CachedLogons) != 2 {
		t.Fatalf("got %d cached logons, want 2 header-only entries", len(res.CachedLogons))
	}
	for _, cl := range res.CachedLogons {
		if cl.DCC2Hash != "" {
			t.Errorf("slot %s emitted hash without SYSTEM hive: %q", cl.Slot, cl.DCC2Hash)
		}
		if cl.HashStatus != sam.HashEncryptedSystemMissing {
			t.Errorf("slot %s status = %q, want encrypted_system_hive_missing", cl.Slot, cl.HashStatus)
		}
		if cl.UserID == 0 || cl.LastWrite.IsZero() {
			t.Errorf("slot %s missing unencrypted header metadata: %+v", cl.Slot, cl)
		}
	}
}

func TestLSA_WrongBootKeyNeverProducesFalseHash(t *testing.T) {
	realKey := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	wrongKey := []byte{16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1}
	h, _, _ := buildSyntheticSecurityHive(t, realKey, "")

	res, err := lsa.Parse(h, sam.BootKeyResult{Key: wrongKey, Status: sam.BootKeyDerived})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if res.HashesDecodable {
		t.Fatal("wrong boot key should not mark HashesDecodable=true")
	}
	for _, cl := range res.CachedLogons {
		if cl.DCC2Hash != "" || cl.Username != "" {
			t.Errorf("wrong boot key produced bogus data: %+v", cl)
		}
	}
}
