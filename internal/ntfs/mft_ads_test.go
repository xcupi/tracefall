package ntfs_test

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"tracefall/internal/ntfs"
	"tracefall/internal/ntfs/mftgen"
)

// buildNamedResidentDataAttr constructs a resident $DATA (0x80) attribute with
// a UTF-16LE stream name and resident payload bytes.
func buildNamedResidentDataAttr(streamName string, payload []byte) []byte {
	nameUnits := utf16.Encode([]rune(streamName))
	nameBytes := len(nameUnits) * 2
	const nameOff = 0x18
	contentOff := (nameOff + nameBytes + 7) &^ 7
	totalLen := (contentOff + len(payload) + 7) &^ 7

	b := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(b[0x00:0x04], 0x80) // $DATA
	binary.LittleEndian.PutUint32(b[0x04:0x08], uint32(totalLen))
	b[0x08] = 0 // resident
	b[0x09] = byte(len(nameUnits))
	binary.LittleEndian.PutUint16(b[0x0A:0x0C], nameOff)
	binary.LittleEndian.PutUint32(b[0x10:0x14], uint32(len(payload)))
	binary.LittleEndian.PutUint16(b[0x14:0x16], uint16(contentOff))
	for i, u := range nameUnits {
		binary.LittleEndian.PutUint16(b[nameOff+i*2:], u)
	}
	copy(b[contentOff:], payload)
	return b
}

// injectAttributeBeforeEnd appends rawAttr immediately before the 0xFFFFFFFF
// end marker in a 1024-byte MFT FILE record and refreshes its USA fixup array.
func injectAttributeBeforeEnd(t *testing.T, rec []byte, rawAttr []byte) {
	t.Helper()
	if len(rec) != 1024 || string(rec[:4]) != "FILE" {
		t.Fatalf("unexpected record size or signature")
	}
	usaOff := int(binary.LittleEndian.Uint16(rec[4:6]))
	usaCount := int(binary.LittleEndian.Uint16(rec[6:8]))
	usn := binary.LittleEndian.Uint16(rec[usaOff : usaOff+2])
	// Restore original sector tail bytes before mutating attributes.
	for i := 1; i < usaCount; i++ {
		tail := i*512 - 2
		copy(rec[tail:tail+2], rec[usaOff+i*2:usaOff+i*2+2])
	}

	firstAttr := int(binary.LittleEndian.Uint16(rec[20:22]))
	off := firstAttr
	for off+4 <= len(rec) {
		attrType := binary.LittleEndian.Uint32(rec[off : off+4])
		if attrType == 0xFFFFFFFF {
			break
		}
		attrLen := int(binary.LittleEndian.Uint32(rec[off+4 : off+8]))
		if attrLen <= 0 || off+attrLen > len(rec) {
			t.Fatalf("malformed attribute walk at %d", off)
		}
		off += attrLen
	}
	if off+len(rawAttr)+8 > len(rec) {
		t.Fatalf("insufficient room in 1024B record for ADS attribute")
	}
	copy(rec[off:], rawAttr)
	endOff := off + len(rawAttr)
	binary.LittleEndian.PutUint32(rec[endOff:endOff+4], 0xFFFFFFFF)
	binary.LittleEndian.PutUint32(rec[24:28], uint32(endOff+8)) // usedSize

	// Re-apply USA fixup markers.
	for i := 1; i < usaCount; i++ {
		tail := i*512 - 2
		copy(rec[usaOff+i*2:usaOff+i*2+2], rec[tail:tail+2])
		binary.LittleEndian.PutUint16(rec[tail:tail+2], usn)
	}
}

func TestParseRecord_ResidentZoneIdentifierADS(t *testing.T) {
	table := mftgen.Build(append(mftgen.SystemRecords(si()), mftgen.File{
		RecordNumber:   64,
		SequenceNumber: 3,
		InUse:          true,
		HardLinks:      1,
		SI:             si(),
		Names: []mftgen.Name{
			{Name: "invoice.iso", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5, LogicalSize: 65536},
		},
		NonResidentData: &mftgen.NonResident{AllocatedSize: 65536, RealSize: 65536, InitializedSize: 65536},
	}))

	motw := "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://mail.example.com/inbox\r\nHostUrl=https://cdn.evil.test/invoice.iso\r\n"
	adsAttr := buildNamedResidentDataAttr("Zone.Identifier", []byte(motw))
	recSlice := table[64*1024 : 65*1024]
	injectAttributeBeforeEnd(t, recSlice, adsAttr)

	rec, ok, err := ntfs.ParseRecord(recSlice, 64, ntfs.DefaultLimits())
	if err != nil {
		t.Fatalf("ParseRecord: %v", err)
	}
	if !ok {
		t.Fatal("expected valid record")
	}
	if len(rec.Warnings) != 0 {
		t.Errorf("unexpected warnings: %v", rec.Warnings)
	}
	// Primary unnamed $DATA size must remain untouched (65536, not len(motw)).
	if rec.LogicalSize != 65536 || rec.DataResident {
		t.Errorf("primary data overwritten: size=%d resident=%v", rec.LogicalSize, rec.DataResident)
	}
	if len(rec.ADSNames) != 1 || rec.ADSNames[0] != "Zone.Identifier" {
		t.Errorf("ADSNames = %v, want [Zone.Identifier]", rec.ADSNames)
	}
	if rec.ZoneID != "3" {
		t.Errorf("ZoneID = %q, want 3", rec.ZoneID)
	}
	if rec.HostURL != "https://cdn.evil.test/invoice.iso" {
		t.Errorf("HostURL = %q", rec.HostURL)
	}
	if rec.ReferrerURL != "https://mail.example.com/inbox" {
		t.Errorf("ReferrerURL = %q", rec.ReferrerURL)
	}
}
