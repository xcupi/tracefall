package registry_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/registry"
	"tracefall/internal/regf/regfgen"
	"tracefall/internal/sam"
	"tracefall/internal/sam/samgen"
)

func lsaUTF16(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

func lsaWrap(key, salt, secret []byte) []byte {
	blob := make([]byte, 16+len(secret))
	binary.LittleEndian.PutUint32(blob[0:4], uint32(len(secret)))
	copy(blob[16:], secret)

	h := sha256.New()
	h.Write(key)
	for i := 0; i < 1000; i++ {
		h.Write(salt)
	}
	tmpKey := h.Sum(nil)
	blk, _ := aes.NewCipher(tmpKey)
	padded := ((len(blob) + 15) / 16) * 16
	src := make([]byte, padded)
	copy(src, blob)
	enc := make([]byte, padded)
	for off := 0; off < padded; off += 16 {
		blk.Encrypt(enc[off:off+16], src[off:off+16])
	}
	out := make([]byte, 28+32+len(enc))
	binary.LittleEndian.PutUint32(out[0:4], 1)
	copy(out[28:60], salt)
	copy(out[60:], enc)
	return out
}

func writeTestSecurityHive(t *testing.T, dir string, bootKey []byte) string {
	t.Helper()
	lsaKey := bytes.Repeat([]byte{0x55}, 32)
	polSecret := make([]byte, 84)
	copy(polSecret[52:84], lsaKey)
	polEK := lsaWrap(bootKey, bytes.Repeat([]byte{0x12}, 32), polSecret)

	nlkm := bytes.Repeat([]byte{0x77}, 64)
	nlkmCurr := lsaWrap(lsaKey, bytes.Repeat([]byte{0x23}, 32), nlkm)

	hash16, _ := hex.DecodeString("aabbccddeeff00112233445566778899")
	userB := lsaUTF16("Administrator")
	domB := lsaUTF16("CORP")
	dnsB := lsaUTF16("CORP.LOCAL")
	pad4 := func(n int) int { return (n + 3) &^ 3 }

	var plain bytes.Buffer
	plain.Write(hash16)
	plain.Write(make([]byte, 0x48-16))
	for _, b := range [][]byte{userB, domB, dnsB} {
		plain.Write(b)
		if rem := pad4(len(b)) - len(b); rem > 0 {
			plain.Write(make([]byte, rem))
		}
	}
	var grp [8]byte
	binary.LittleEndian.PutUint32(grp[0:4], 512)
	binary.LittleEndian.PutUint32(grp[4:8], 7)
	plain.Write(grp[:])

	iv := bytes.Repeat([]byte{0xCC}, 16)
	blk, _ := aes.NewCipher(nlkm[:16])
	padded := ((plain.Len() + 15) / 16) * 16
	src := make([]byte, padded)
	copy(src, plain.Bytes())
	enc := make([]byte, padded)
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(enc, src)

	ts := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)
	hdr := make([]byte, 96+len(enc))
	binary.LittleEndian.PutUint16(hdr[0:2], uint16(len(userB)))
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(domB)))
	binary.LittleEndian.PutUint32(hdr[16:20], 500)
	binary.LittleEndian.PutUint32(hdr[20:24], 513)
	binary.LittleEndian.PutUint32(hdr[24:28], 1)
	binary.LittleEndian.PutUint64(hdr[32:40], uint64(ts.Unix()+11644473600)*10_000_000)
	binary.LittleEndian.PutUint32(hdr[48:52], 1)
	binary.LittleEndian.PutUint16(hdr[60:62], uint16(len(dnsB)))
	copy(hdr[64:80], iv)
	copy(hdr[96:], enc)

	root := regfgen.NewKey("SECURITY",
		regfgen.NewKey("Policy",
			regfgen.NewKey("PolEKList").WithValues(regfgen.BinaryValue("", polEK)),
			regfgen.NewKey("Secrets",
				regfgen.NewKey("NL$KM",
					regfgen.NewKey("CurrVal").WithValues(regfgen.BinaryValue("", nlkmCurr)),
				).WithLastWrite(ts),
			),
		),
		regfgen.NewKey("Cache").WithValues(
			regfgen.BinaryValue("NL$1", hdr),
		),
	)
	secPath := filepath.Join(dir, "SECURITY")
	if err := os.WriteFile(secPath, regfgen.Build("SECURITY", root), 0o600); err != nil {
		t.Fatal(err)
	}
	return secPath
}

func TestRegistry_SecurityCachedDomainLogons(t *testing.T) {
	bootKey := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	dir := t.TempDir()
	secPath := writeTestSecurityHive(t, dir, bootKey)
	if err := os.WriteFile(filepath.Join(dir, "SYSTEM"), samgen.SystemHive(bootKey), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. With collection-scoped ParseContext boot key.
	res, err := registry.New().ParseWithContext(secPath, parsers.ParseContext{
		BootKey:           bootKey,
		BootKeyStatus:     string(sam.BootKeyDerived),
		BootKeySource:     "Windows/System32/config/SYSTEM",
		BootKeyControlSet: 1,
	})
	if err != nil {
		t.Fatalf("ParseWithContext SECURITY: %v", err)
	}
	var cached *model.Event
	var secret *model.Event
	for i := range res.Events {
		switch res.Events[i].EventType {
		case model.EventCachedDomainLogon:
			cached = &res.Events[i]
		case model.EventLSASecretInventory:
			secret = &res.Events[i]
		}
	}
	if cached == nil {
		t.Fatal("missing EventCachedDomainLogon")
	}
	if cached.ArtifactType != model.ArtifactCachedDomainLogon {
		t.Errorf("ArtifactType = %q", cached.ArtifactType)
	}
	if cached.Extra["dcc2_hash"] != "$DCC2$10240#Administrator#aabbccddeeff00112233445566778899" {
		t.Errorf("dcc2_hash = %q", cached.Extra["dcc2_hash"])
	}
	if cached.Extra["is_privileged_domain_account"] != "true" || cached.Extra["privileged_groups"] != "Domain Admins (512)" {
		t.Errorf("privileged metadata mismatch: %+v", cached.Extra)
	}
	if secret == nil || secret.Extra["lsa_secret_kind"] != "cached_logon_key" {
		t.Errorf("missing/unexpected LSA secret inventory event: %+v", secret)
	}

	// 2. Fallback sibling SYSTEM hive discovery via Parse() without context.
	resFallback, err := registry.New().Parse(secPath)
	if err != nil {
		t.Fatalf("Parse fallback SECURITY: %v", err)
	}
	foundDecoded := false
	for _, ev := range resFallback.Events {
		if ev.EventType == model.EventCachedDomainLogon && ev.Extra["dcc2_hash_status"] == "decoded" {
			foundDecoded = true
		}
	}
	if !foundDecoded {
		t.Error("fallback sibling SYSTEM hive did not decode SECURITY cached logon")
	}
}
