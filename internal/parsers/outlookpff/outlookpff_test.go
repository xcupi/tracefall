package outlookpff

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
)

// encodeUTF16LE encodes s as UTF-16LE with trailing NUL.
func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, (len(u)+1)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

func utcToFiletime(t time.Time) uint64 {
	const epochDiff = 116444736000000000
	return uint64(t.UTC().Unix()*10_000_000+int64(t.UTC().Nanosecond()/100)) + epochDiff
}

// buildHNPC builds a single-block Heap-on-Node (HN) containing a Property
// Context (PC) with the supplied MAPI properties.
func buildHNPC(props []struct {
	id    uint16
	ptype uint16
	val   []byte
	subID uint32
}) []byte {
	// HN header = 12 bytes: ibHnpm(2), bSig(0xEC), bClientSig(0xBC), hidUserRoot(4), rgbFillLevel(4)
	// Allocations (1-based HIDs: hid = (idx << 5)):
	//   idx=1 (HID=0x20): BTHHEADER (8 bytes: bType=0xB5, cbKey=2, cbEnt=6, bIdxLevels=0, hidRoot=0x40)
	//   idx=2 (HID=0x40): BTH leaf array (len(props) * 8 bytes)
	//   idx=3..N: property value blobs
	allocs := make([][]byte, 0, 2+len(props))
	bthHdr := []byte{0xB5, 2, 6, 0, 0x40, 0x00, 0x00, 0x00}
	allocs = append(allocs, bthHdr)

	leaf := make([]byte, len(props)*8)
	allocs = append(allocs, leaf) // placeholder, filled below

	for i, p := range props {
		binary.LittleEndian.PutUint16(leaf[i*8:], p.id)
		binary.LittleEndian.PutUint16(leaf[i*8+2:], p.ptype)
		if p.subID != 0 {
			binary.LittleEndian.PutUint32(leaf[i*8+4:], p.subID)
			continue
		}
		idx := uint32(len(allocs) + 1)
		hid := idx << 5
		allocs = append(allocs, p.val)
		binary.LittleEndian.PutUint32(leaf[i*8+4:], hid)
	}

	var buf bytes.Buffer
	buf.Write(make([]byte, 12)) // HN header placeholder
	offsets := make([]uint16, 0, len(allocs)+1)
	for _, a := range allocs {
		offsets = append(offsets, uint16(buf.Len()))
		buf.Write(a)
	}
	offsets = append(offsets, uint16(buf.Len()))
	ibHnpm := uint16(buf.Len())

	// HNPAGEMAP: cAlloc(2), cFree(2), rgib[cAlloc+1](2 each)
	var pm bytes.Buffer
	_ = binary.Write(&pm, binary.LittleEndian, uint16(len(allocs)))
	_ = binary.Write(&pm, binary.LittleEndian, uint16(0))
	for _, off := range offsets {
		_ = binary.Write(&pm, binary.LittleEndian, off)
	}
	buf.Write(pm.Bytes())

	raw := buf.Bytes()
	binary.LittleEndian.PutUint16(raw[0:2], ibHnpm)
	raw[2] = 0xEC
	raw[3] = 0xBC
	binary.LittleEndian.PutUint32(raw[4:8], 0x20) // hidUserRoot = idx 1
	return raw
}

func zlibCompress(b []byte) []byte {
	var out bytes.Buffer
	zw := zlib.NewWriter(&out)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return out.Bytes()
}

// buildSyntheticPFF constructs a valid minimal Outlook OST v36 (4096B pages,
// zlib compressed) or Unicode PST v23 (512B pages, permute-encoded) database.
func buildSyntheticPFF(t *testing.T, wVer uint16, crypt byte, msgPC []byte, subSL []byte, extraBlocks map[uint64][]byte) string {
	t.Helper()
	pageSize := 512
	if wVer == wVerOST2013 {
		pageSize = 4096
	}

	// Build forward permutation table (inverse of mpbbR) for crypt==1 tests.
	var fwdPerm [256]byte
	for i, v := range mpbbR {
		fwdPerm[v] = byte(i)
	}
	encodeData := func(b []byte, internal bool) []byte {
		if internal {
			return b
		}
		if wVer == wVerOST2013 {
			return zlibCompress(b)
		}
		if crypt == 1 {
			enc := make([]byte, len(b))
			for i, x := range b {
				enc[i] = fwdPerm[x]
			}
			return enc
		}
		return b
	}

	// Layout:
	// [0..pageSize): Header
	// [pageSize..2*pageSize): BBT leaf page
	// [2*pageSize..3*pageSize): NBT leaf page
	// [3*pageSize..): data blocks
	var img bytes.Buffer
	img.Write(make([]byte, 3*pageSize))

	type bbtRec struct {
		bid uint64
		ib  uint64
		cb  uint16
	}
	var bbtRecs []bbtRec

	writeBlock := func(bid uint64, payload []byte, internal bool) {
		enc := encodeData(payload, internal)
		ib := uint64(img.Len())
		img.Write(enc)
		// Align to 64 bytes
		for img.Len()%64 != 0 {
			img.WriteByte(0)
		}
		bbtRecs = append(bbtRecs, bbtRec{bid: bid, ib: ib, cb: uint16(len(enc))})
	}

	const msgBID = uint64(0x100)
	const subBID = uint64(0x102) // bit 1 set => internal SLBLOCK
	writeBlock(msgBID, msgPC, false)
	if len(subSL) > 0 {
		writeBlock(subBID, subSL, true)
	}
	for bid, blk := range extraBlocks {
		writeBlock(bid, blk, (bid&2) != 0)
	}

	raw := img.Bytes()
	// Header
	copy(raw[0:4], pffMagic)
	binary.LittleEndian.PutUint16(raw[10:12], wVer)
	binary.LittleEndian.PutUint64(raw[216:224], 0x20)               // nbt bid
	binary.LittleEndian.PutUint64(raw[224:232], uint64(2*pageSize)) // nbt ib
	binary.LittleEndian.PutUint64(raw[232:240], 0x10)               // bbt bid
	binary.LittleEndian.PutUint64(raw[240:248], uint64(1*pageSize)) // bbt ib
	raw[513] = crypt

	// BBT page @ 1*pageSize (cbEnt = 24)
	bbtOff := pageSize
	for i, r := range bbtRecs {
		o := bbtOff + i*24
		binary.LittleEndian.PutUint64(raw[o:o+8], r.bid)
		binary.LittleEndian.PutUint64(raw[o+8:o+16], r.ib)
		binary.LittleEndian.PutUint16(raw[o+16:o+18], r.cb)
	}
	if wVer == wVerOST2013 {
		binary.LittleEndian.PutUint16(raw[bbtOff+4056:], uint16(len(bbtRecs)))
		binary.LittleEndian.PutUint16(raw[bbtOff+4058:], 169)
		raw[bbtOff+4060] = 24
		raw[bbtOff+4061] = 0
	} else {
		raw[bbtOff+488] = byte(len(bbtRecs))
		raw[bbtOff+489] = 20
		raw[bbtOff+490] = 24
		raw[bbtOff+491] = 0
	}

	// NBT page @ 2*pageSize (cbEnt = 32): 1 normal message NID (0x200024) + 1 empty contact (0x200044)
	nbtOff := 2 * pageSize
	binary.LittleEndian.PutUint64(raw[nbtOff:nbtOff+8], 0x200024)
	binary.LittleEndian.PutUint64(raw[nbtOff+8:nbtOff+16], msgBID)
	if len(subSL) > 0 {
		binary.LittleEndian.PutUint64(raw[nbtOff+16:nbtOff+24], subBID)
	}
	if wVer == wVerOST2013 {
		binary.LittleEndian.PutUint16(raw[nbtOff+4056:], 1)
		binary.LittleEndian.PutUint16(raw[nbtOff+4058:], 126)
		raw[nbtOff+4060] = 32
		raw[nbtOff+4061] = 0
	} else {
		raw[nbtOff+488] = 1
		raw[nbtOff+489] = 15
		raw[nbtOff+490] = 32
		raw[nbtOff+491] = 0
	}

	ext := ".pst"
	if wVer == wVerOST2013 {
		ext = ".ost"
	}
	p := filepath.Join(t.TempDir(), "mailbox"+ext)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOutlookPFF_OSTv36_MessageURLsBccCredsAndAttachment(t *testing.T) {
	ts := time.Date(2025, 2, 10, 14, 22, 5, 0, time.UTC)
	ftBytes := make([]byte, 8)
	binary.LittleEndian.PutUint64(ftBytes, utcToFiletime(ts))

	hdrStr := "From: sender@external.example\r\n" +
		"To: victim@corp.example\r\n" +
		"Bcc: u1@corp.example, u2@corp.example, u3@corp.example\r\n" +
		"Subject: Quarterly Review\r\n" +
		"Date: Mon, 10 Feb 2025 14:22:05 +0000\r\n"
	htmlBody := `<html><body>Download <a href="http://198.51.100.42:9000/invoice.pdf.exe">document</a>. Key: AKIAIOSFODNN7EXAMPLE</body></html>`

	// Build attachment subnode (NID 0x8005)
	attData := []byte("stub attachment payload bytes")
	attPC := buildHNPC([]struct {
		id    uint16
		ptype uint16
		val   []byte
		subID uint32
	}{
		{0x3707, 0x001F, encodeUTF16LE("report.pdf.exe"), 0},
		{0x370E, 0x001F, encodeUTF16LE("application/octet-stream"), 0},
		{0x3701, 0x0102, attData, 0},
	})
	const attBID = uint64(0x200)
	const htmlSubNID = uint32(0x905F)
	const htmlBID = uint64(0x210)

	// SLBLOCK with 2 subnodes: htmlSubNID and 0x8005 (attachment)
	var sl bytes.Buffer
	sl.Write([]byte{0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00})
	// Entry 1: html subnode (high 32 bits non-zero to test 32-bit mask!)
	_ = binary.Write(&sl, binary.LittleEndian, uint64(0x00200FF90000905F))
	_ = binary.Write(&sl, binary.LittleEndian, htmlBID)
	_ = binary.Write(&sl, binary.LittleEndian, uint64(0))
	// Entry 2: attachment subnode (NID type 0x05)
	_ = binary.Write(&sl, binary.LittleEndian, uint64(0x8005))
	_ = binary.Write(&sl, binary.LittleEndian, attBID)
	_ = binary.Write(&sl, binary.LittleEndian, uint64(0))

	msgPC := buildHNPC([]struct {
		id    uint16
		ptype uint16
		val   []byte
		subID uint32
	}{
		{0x0037, 0x001F, encodeUTF16LE("Quarterly Review"), 0},
		{0x0039, 0x0040, ftBytes, 0},
		{0x007D, 0x001F, encodeUTF16LE(hdrStr), 0},
		{0x0C1F, 0x001F, encodeUTF16LE("sender@external.example"), 0},
		{0x0E04, 0x001F, encodeUTF16LE("victim@corp.example"), 0},
		{0x1013, 0x0102, nil, htmlSubNID},
	})

	ostPath := buildSyntheticPFF(t, wVerOST2013, 0, msgPC, sl.Bytes(), map[uint64][]byte{
		attBID:  attPC,
		htmlBID: []byte(htmlBody),
	})

	p := New()
	if !p.Detect(ostPath) {
		t.Fatal("Detect failed for .ost")
	}
	hdr, _ := os.ReadFile(ostPath)
	if !p.ConfirmContent(hdr[:64]) {
		t.Fatal("ConfirmContent failed for OST v36")
	}

	res, err := p.Parse(ostPath)
	if err != nil {
		t.Fatalf("Parse OST v36: %v", err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2 (1 message + 1 attachment)", len(res.Events))
	}

	msgEv := res.Events[0]
	if msgEv.EventType != model.EventEmailMessage || msgEv.ArtifactType != model.ArtifactOutlookMailbox {
		t.Fatalf("unexpected msg event: type=%s artifact=%s", msgEv.EventType, msgEv.ArtifactType)
	}
	if !msgEv.Timestamp.Equal(ts) {
		t.Errorf("Timestamp = %s, want %s", msgEv.Timestamp, ts)
	}
	if msgEv.Extra["mail_from"] != "sender@external.example" {
		t.Errorf("mail_from = %q", msgEv.Extra["mail_from"])
	}
	if msgEv.Extra["bcc_recipient_count"] != "3" {
		t.Errorf("bcc_recipient_count = %q, want 3", msgEv.Extra["bcc_recipient_count"])
	}
	if msgEv.Extra["has_executable_url"] != "true" || !strings.Contains(msgEv.Extra["executable_urls"], "invoice.pdf.exe") {
		t.Errorf("expected executable_urls with invoice.pdf.exe, got %+v", msgEv.Extra)
	}
	if msgEv.Extra["cloud_credential_indicator"] != "true" || msgEv.Extra["aws_access_key_ids"] != "AKIAIOSFODNN7EXAMPLE" {
		t.Errorf("expected AWS key indicator, got %+v", msgEv.Extra)
	}

	attEv := res.Events[1]
	if attEv.EventType != model.EventEmailAttachment || attEv.Extra["filename"] != "report.pdf.exe" || attEv.Extra["double_extension"] != "true" {
		t.Errorf("unexpected attachment event: %+v", attEv.Extra)
	}
}

func TestOutlookPFF_PSTv23_PermutableCipher(t *testing.T) {
	ts := time.Date(2025, 1, 5, 8, 0, 0, 0, time.UTC)
	ftBytes := make([]byte, 8)
	binary.LittleEndian.PutUint64(ftBytes, utcToFiletime(ts))

	msgPC := buildHNPC([]struct {
		id    uint16
		ptype uint16
		val   []byte
		subID uint32
	}{
		{0x0037, 0x001F, encodeUTF16LE("Security Alert"), 0},
		{0x0039, 0x0040, ftBytes, 0},
		{0x0C1F, 0x001F, encodeUTF16LE("soc@corp.example"), 0},
		{0x0E04, 0x001F, encodeUTF16LE("ops@corp.example"), 0},
		{0x1000, 0x001F, encodeUTF16LE("Review https://portal.corp.example/case/104"), 0},
	})

	pstPath := buildSyntheticPFF(t, wVerUnicode, 1, msgPC, nil, nil)
	res, err := New().Parse(pstPath)
	if err != nil {
		t.Fatalf("Parse PST v23 permute: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Extra["mail_subject"] != "Security Alert" || ev.Extra["mail_from"] != "soc@corp.example" {
		t.Errorf("unexpected extra: %+v", ev.Extra)
	}
	if !strings.Contains(ev.Extra["body_urls"], "https://portal.corp.example/case/104") {
		t.Errorf("missing body_urls: %+v", ev.Extra)
	}
}

func TestOutlookPFF_RejectsMalformedAndNonPFF(t *testing.T) {
	p := New()
	if p.ConfirmContent([]byte("not a pff file header")) {
		t.Fatal("ConfirmContent accepted non-PFF header")
	}
	bad := filepath.Join(t.TempDir(), "corrupt.ost")
	buf := make([]byte, 1024)
	copy(buf[:4], pffMagic)
	binary.LittleEndian.PutUint16(buf[10:12], wVerOST2013)
	_ = os.WriteFile(bad, buf, 0o600)
	if _, err := p.Parse(bad); err == nil {
		t.Fatal("expected error for empty/corrupt OST")
	}
}
