package mobilechat

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"tracefall/internal/parsers"
)

func pbAppendVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func pbAppendBytes(dst []byte, fieldNum uint64, val []byte) []byte {
	dst = pbAppendVarint(dst, (fieldNum<<3)|2)
	dst = pbAppendVarint(dst, uint64(len(val)))
	return append(dst, val...)
}

func pbAppendVarintField(dst []byte, fieldNum, val uint64) []byte {
	dst = pbAppendVarint(dst, (fieldNum<<3)|0)
	return pbAppendVarint(dst, val)
}

func buildSyntheticWhatsAppSQLite(t *testing.T) []byte {
	t.Helper()
	p := filepath.Join(t.TempDir(), "plain_msgstore.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
		CREATE TABLE jid (_id INTEGER PRIMARY KEY, user TEXT, server TEXT, raw_string TEXT);
		CREATE TABLE jid_map (lid_row_id INTEGER PRIMARY KEY, jid_row_id INTEGER);
		CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER, subject TEXT);
		CREATE TABLE message (
			_id INTEGER PRIMARY KEY,
			from_me INTEGER,
			timestamp INTEGER,
			text_data TEXT,
			message_type INTEGER,
			sender_jid_row_id INTEGER,
			chat_row_id INTEGER
		);
		INSERT INTO jid VALUES (10, '15550110', 's.whatsapp.net', '15550110@s.whatsapp.net');
		INSERT INTO jid VALUES (20, '99887766', 'lid', '99887766@lid');
		INSERT INTO jid VALUES (30, '15550130', 's.whatsapp.net', '15550130@s.whatsapp.net');
		INSERT INTO jid_map VALUES (20, 10);
		INSERT INTO chat VALUES (1, 30, NULL);
		INSERT INTO message VALUES (101, 0, 1770715200000, 'Recovered deleted backup msg: https://sync.example.test/update.apk', 0, 20, 0);
		INSERT INTO message VALUES (102, 1, 1770715260000, 'Confirmed receipt via backup archive', 0, 0, 1);
	`)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func encryptSyntheticCrypt14(t *testing.T, sqliteBytes, key32, iv16 []byte) []byte {
	t.Helper()
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	if _, err := zw.Write(sqliteBytes); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	block, err := aes.NewCipher(key32)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithNonceSize(block, len(iv16))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := aead.Seal(nil, iv16, zbuf.Bytes(), nil)

	// Build C14Cipher submessage (field 5 = 16-byte IV).
	var c14 []byte
	c14 = pbAppendBytes(c14, 1, []byte("1"))
	c14 = pbAppendBytes(c14, 2, []byte("1"))
	c14 = pbAppendBytes(c14, 3, bytes.Repeat([]byte{0x11}, 32))
	c14 = pbAppendBytes(c14, 4, bytes.Repeat([]byte{0x22}, 16))
	c14 = pbAppendBytes(c14, 5, iv16)

	// Build BackupMetadata protobuf (field 1 = key_type 0, field 2 = C14Cipher).
	var meta []byte
	meta = pbAppendVarintField(meta, 1, 0)
	meta = pbAppendBytes(meta, 2, c14)

	var out bytes.Buffer
	out.WriteByte(byte(len(meta)))
	out.WriteByte(0x01) // feature flag byte
	out.Write(meta)
	out.Write(ciphertext)
	out.Write(bytes.Repeat([]byte{0xAA}, 20)) // 20-byte WhatsApp trailer
	return out.Bytes()
}

func encryptSyntheticCrypt15(t *testing.T, sqliteBytes, rootKey32, iv16 []byte) []byte {
	t.Helper()
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	if _, err := zw.Write(sqliteBytes); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	derivedKey := DeriveCrypt15Key(rootKey32)
	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCMWithNonceSize(block, len(iv16))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := aead.Seal(nil, iv16, zbuf.Bytes(), nil)

	// Build C15IV submessage (field 1 = 16-byte IV) inside BackupMetadata (field 1 = 1, field 3 = C15IV).
	c15iv := pbAppendBytes(nil, 1, iv16)
	var meta []byte
	meta = pbAppendVarintField(meta, 1, 1)
	meta = pbAppendBytes(meta, 3, c15iv)

	var out bytes.Buffer
	out.WriteByte(byte(len(meta)))
	out.WriteByte(0x01)
	out.Write(meta)
	out.Write(ciphertext)
	return out.Bytes()
}

func TestMobileChat_WhatsAppCrypt14_EndToEndAutoKeyDiscovery(t *testing.T) {
	p := New()
	root := t.TempDir()

	// Build synthetic 158-byte WhatsApp key file with 32-byte AES key at offset 126:158.
	keyFile := make([]byte, 158)
	key32 := bytes.Repeat([]byte{0x3A, 0x7C}, 16)
	copy(keyFile[126:158], key32)

	keyPath := filepath.Join(root, "data", "data", "com.whatsapp", "files", "key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyFile, 0o600); err != nil {
		t.Fatal(err)
	}

	sqliteBytes := buildSyntheticWhatsAppSQLite(t)
	iv16 := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x00, 0x00, 0x00, 0x00}
	crypt14 := encryptSyntheticCrypt14(t, sqliteBytes, key32, iv16)

	relCrypt := "sdcard/Android/media/com.whatsapp/WhatsApp/Databases/msgstore.db.crypt14"
	cryptPath := filepath.Join(root, filepath.FromSlash(relCrypt))
	if err := os.MkdirAll(filepath.Dir(cryptPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cryptPath, crypt14, 0o600); err != nil {
		t.Fatal(err)
	}

	if !p.Detect(relCrypt) {
		t.Fatalf("Detect(%q) = false, want true", relCrypt)
	}
	if !p.Detect("sdcard/WhatsApp/Databases/msgstore-2026-02-10.1.db.crypt14") {
		t.Fatal("Detect missed dated crypt14 backup")
	}
	if !p.ConfirmContent(crypt14[:min(len(crypt14), parsers.SniffLength)]) {
		t.Fatal("ConfirmContent rejected valid crypt14 protobuf header")
	}

	// Parse WITHOUT passing EvidenceRoot to prove relative parent-directory auto-discovery works.
	res, err := p.ParseWithContext(cryptPath, parsers.ParseContext{
		EvidencePath: relCrypt,
	})
	if err != nil {
		t.Fatalf("ParseWithContext crypt14 failed: %v", err)
	}
	if len(res.Events) != 2 || len(res.Raw) != 2 {
		t.Fatalf("got %d events / %d raw, want 2", len(res.Events), len(res.Raw))
	}

	ev0 := res.Events[0]
	if ev0.EventType != EventMobileChatMessage {
		t.Errorf("EventType = %q, want %q", ev0.EventType, EventMobileChatMessage)
	}
	if ev0.Extra["decrypted"] != "true" || ev0.Extra["backup_format"] != "crypt14" {
		t.Errorf("unexpected backup metadata: %+v", ev0.Extra)
	}
	// sender_jid_row_id=20 (LID) must resolve via jid_map -> jid._id=10 -> 15550110@s.whatsapp.net.
	if ev0.Extra["peer"] != "15550110@s.whatsapp.net" {
		t.Errorf("LID jid_map peer = %q, want 15550110@s.whatsapp.net", ev0.Extra["peer"])
	}
	if ev0.Extra["url"] != "https://sync.example.test/update.apk" {
		t.Errorf("url = %q", ev0.Extra["url"])
	}

	ev1 := res.Events[1]
	// sender_jid_row_id=0, chat_row_id=1 must resolve via chat -> jid._id=30 -> 15550130@s.whatsapp.net.
	if ev1.Extra["peer"] != "15550130@s.whatsapp.net" || ev1.Extra["direction"] != "sent" {
		t.Errorf("chat_row_id peer/dir = %q/%q, want 15550130@s.whatsapp.net/sent", ev1.Extra["peer"], ev1.Extra["direction"])
	}
}

func TestMobileChat_WhatsAppCrypt15_And_MissingOrWrongKey(t *testing.T) {
	p := New()
	root := t.TempDir()

	rootKey32 := bytes.Repeat([]byte{0x5B, 0x91}, 16)
	keyPath := filepath.Join(root, "data", "data", "com.whatsapp", "files", "encrypted_backup.key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, rootKey32, 0o600); err != nil {
		t.Fatal(err)
	}

	sqliteBytes := buildSyntheticWhatsAppSQLite(t)
	iv16 := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0x00, 0x00, 0x00, 0x00}
	crypt15 := encryptSyntheticCrypt15(t, sqliteBytes, rootKey32, iv16)

	relCrypt15 := "sdcard/WhatsApp/Databases/msgstore.db.crypt15"
	crypt15Path := filepath.Join(root, filepath.FromSlash(relCrypt15))
	if err := os.MkdirAll(filepath.Dir(crypt15Path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crypt15Path, crypt15, 0o600); err != nil {
		t.Fatal(err)
	}

	if !p.Detect(relCrypt15) || !p.ConfirmContent(crypt15[:min(len(crypt15), parsers.SniffLength)]) {
		t.Fatal("failed to detect/confirm crypt15 backup")
	}
	res15, err := p.ParseWithContext(crypt15Path, parsers.ParseContext{
		EvidenceRoot: root,
		EvidencePath: relCrypt15,
	})
	if err != nil {
		t.Fatalf("ParseWithContext crypt15 failed: %v", err)
	}
	if len(res15.Events) != 2 || res15.Events[0].Extra["backup_format"] != "crypt15" || res15.Events[0].Extra["decrypted"] != "true" {
		t.Fatalf("unexpected crypt15 result: %+v", res15.Events)
	}

	// Wrong key must return ErrWhatsAppDecryptFailed cleanly.
	wrongKey := make([]byte, 158)
	if _, err := DecryptWhatsAppCrypt(crypt15, wrongKey, true); !errors.Is(err, ErrWhatsAppDecryptFailed) {
		t.Errorf("expected ErrWhatsAppDecryptFailed for wrong key, got %v", err)
	}

	// Missing sibling key must emit honest encrypted_backup metadata without error.
	orphanDir := t.TempDir()
	orphanPath := filepath.Join(orphanDir, "msgstore.db.crypt14")
	if err := os.WriteFile(orphanPath, crypt15, 0o600); err != nil {
		t.Fatal(err)
	}
	resOrphan, err := p.ParseWithContext(orphanPath, parsers.ParseContext{
		EvidenceRoot: orphanDir,
		EvidencePath: "msgstore.db.crypt14",
	})
	if err != nil {
		t.Fatalf("missing-key parse returned unexpected error: %v", err)
	}
	if len(resOrphan.Events) != 1 || resOrphan.Events[0].Extra["decryption_status"] != "key_not_found" {
		t.Fatalf("expected key_not_found metadata event, got: %+v", resOrphan.Events)
	}
}
