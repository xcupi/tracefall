package ntfs_test

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/ntfs"
	"tracefall/internal/ntfs/mftgen"
)

func buildDedupReparsePayload(major, minor uint8, guid [16]byte, containerID, containerGen, offset, length uint32) []byte {
	payload := make([]byte, 0x48)
	payload[0] = minor
	payload[1] = major
	binary.LittleEndian.PutUint16(payload[2:4], 0x0001) // flags
	binary.LittleEndian.PutUint32(payload[4:8], uint32(len(payload)))
	copy(payload[0x28:0x38], guid[:])
	binary.LittleEndian.PutUint32(payload[0x38:0x3C], containerID)
	binary.LittleEndian.PutUint32(payload[0x3C:0x40], containerGen)
	binary.LittleEndian.PutUint32(payload[0x40:0x44], offset)
	binary.LittleEndian.PutUint32(payload[0x44:0x48], length)

	buf := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint32(buf[0:4], ntfs.ReparseTagDedup)
	binary.LittleEndian.PutUint16(buf[4:6], uint16(len(payload)))
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	copy(buf[8:], payload)
	return buf
}

func buildSymlinkReparsePayload(tag uint32, target string) []byte {
	units := utf16.Encode([]rune(target))
	strBytes := make([]byte, len(units)*2)
	for i, u := range units {
		binary.LittleEndian.PutUint16(strBytes[i*2:], u)
	}
	hdrSize := 8
	if tag == ntfs.ReparseTagSymlink {
		hdrSize = 12
	}
	payload := make([]byte, hdrSize+len(strBytes))
	binary.LittleEndian.PutUint16(payload[0:2], 0)
	binary.LittleEndian.PutUint16(payload[2:4], uint16(len(strBytes)))
	binary.LittleEndian.PutUint16(payload[4:6], 0)
	binary.LittleEndian.PutUint16(payload[6:8], uint16(len(strBytes)))
	copy(payload[hdrSize:], strBytes)

	buf := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint32(buf[0:4], tag)
	binary.LittleEndian.PutUint16(buf[4:6], uint16(len(payload)))
	copy(buf[8:], payload)
	return buf
}

func TestParseRecord_FileAttributesAndDedupReparsePoint(t *testing.T) {
	ts := time.Date(2025, 3, 14, 9, 26, 53, 0, time.UTC)
	times := mftgen.Times{Created: ts, Modified: ts, Changed: ts, Accessed: ts}

	// Synthetic Windows mixed-endian GUID: 11223344-5566-7788-99aa-bbccddeeff00
	guid := [16]byte{
		0x44, 0x33, 0x22, 0x11,
		0x66, 0x55,
		0x88, 0x77,
		0x99, 0xaa,
		0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
	}
	wantGUID := "11223344-5566-7788-99aa-bbccddeeff00"

	attrs := ntfs.FileAttrArchive | ntfs.FileAttrSparseFile | ntfs.FileAttrReparsePoint | ntfs.FileAttrHidden | ntfs.FileAttrSystem
	recBytes := mftgen.BuildRecord(mftgen.File{
		RecordNumber:     42,
		SequenceNumber:   2,
		InUse:            true,
		HardLinks:        1,
		SI:               times,
		FileAttributes:   attrs,
		Names:            []mftgen.Name{{Name: "archive.bin", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5}},
		ReparsePointData: buildDedupReparsePayload(2, 2, guid, 0x00000007, 0x00000001, 0x1234, 0x200),
	})

	rec, ok, err := ntfs.ParseRecord(recBytes, 42, ntfs.DefaultLimits())
	if err != nil || !ok {
		t.Fatalf("ParseRecord: ok=%v err=%v", ok, err)
	}
	if len(rec.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", rec.Warnings)
	}
	if !rec.HasFileAttributes || rec.FileAttributes != attrs {
		t.Fatalf("FileAttributes = (has=%v, 0x%x), want 0x%x", rec.HasFileAttributes, rec.FileAttributes, attrs)
	}
	decodedAttrs := strings.Join(ntfs.FormatFileAttributes(rec.FileAttributes), ", ")
	for _, want := range []string{
		"FILE_ATTRIBUTE_HIDDEN",
		"FILE_ATTRIBUTE_SYSTEM",
		"FILE_ATTRIBUTE_ARCHIVE",
		"FILE_ATTRIBUTE_SPARSE_FILE",
		"FILE_ATTRIBUTE_REPARSE_POINT",
	} {
		if !strings.Contains(decodedAttrs, want) {
			t.Errorf("FormatFileAttributes(%#x) = %q, missing %s", attrs, decodedAttrs, want)
		}
	}

	if rec.ReparsePoint == nil {
		t.Fatal("expected ReparsePoint to be populated")
	}
	rp := rec.ReparsePoint
	if rp.Tag != ntfs.ReparseTagDedup || rp.TagName != "IO_REPARSE_TAG_DEDUP" {
		t.Errorf("reparse tag = (0x%x, %q), want (0x80000013, IO_REPARSE_TAG_DEDUP)", rp.Tag, rp.TagName)
	}
	expectedAbs := uint64(42)*uint64(mftgen.RecordSize) + uint64(rp.AttrRelOffset)
	if rp.AttrRelOffset == 0 || rp.AttrAbsOffset != expectedAbs {
		t.Errorf("reparse offsets rel=%#x abs=%#x, want abs=%#x", rp.AttrRelOffset, rp.AttrAbsOffset, expectedAbs)
	}
	if rp.Dedup == nil {
		t.Fatal("expected DedupReparseInfo to be decoded")
	}
	if rp.Dedup.MajorVersion != 2 || rp.Dedup.MinorVersion != 2 {
		t.Errorf("dedup version = %d.%d, want 2.2", rp.Dedup.MajorVersion, rp.Dedup.MinorVersion)
	}
	if rp.Dedup.ChunkStoreGUID != wantGUID {
		t.Errorf("ChunkStoreGUID = %q, want %q", rp.Dedup.ChunkStoreGUID, wantGUID)
	}
	if rp.Dedup.StreamMapContainerID != 0x00000007 || rp.Dedup.StreamMapOffset != 0x1234 || rp.Dedup.StreamMapLength != 0x200 {
		t.Errorf("dedup stream map = %+v, want container=7 offset=0x1234 len=0x200", rp.Dedup)
	}
}

func TestParseRecord_SymlinkAndMountPointReparseTags(t *testing.T) {
	ts := time.Date(2025, 3, 14, 10, 0, 0, 0, time.UTC)
	times := mftgen.Times{Created: ts, Modified: ts, Changed: ts, Accessed: ts}

	for _, tc := range []struct {
		name     string
		tag      uint32
		wantName string
		target   string
	}{
		{"symlink", ntfs.ReparseTagSymlink, "IO_REPARSE_TAG_SYMLINK", `C:\Tools\bin\tool.exe`},
		{"mount_point", ntfs.ReparseTagMountPoint, "IO_REPARSE_TAG_MOUNT_POINT", `\??\Volume{00000000-0000-0000-0000-000000000001}\`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recBytes := mftgen.BuildRecord(mftgen.File{
				RecordNumber:     50,
				SequenceNumber:   1,
				InUse:            true,
				HardLinks:        1,
				SI:               times,
				FileAttributes:   ntfs.FileAttrReparsePoint,
				Names:            []mftgen.Name{{Name: "link.dat", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5}},
				ReparsePointData: buildSymlinkReparsePayload(tc.tag, tc.target),
			})
			rec, ok, err := ntfs.ParseRecord(recBytes, 50, ntfs.DefaultLimits())
			if err != nil || !ok || rec.ReparsePoint == nil {
				t.Fatalf("ParseRecord: ok=%v err=%v rp=%+v", ok, err, rec.ReparsePoint)
			}
			if rec.ReparsePoint.Tag != tc.tag || rec.ReparsePoint.TagName != tc.wantName {
				t.Errorf("tag=(0x%x,%q), want (0x%x,%q)", rec.ReparsePoint.Tag, rec.ReparsePoint.TagName, tc.tag, tc.wantName)
			}
			if rec.ReparsePoint.TargetPath != tc.target {
				t.Errorf("TargetPath = %q, want %q", rec.ReparsePoint.TargetPath, tc.target)
			}
		})
	}
}
