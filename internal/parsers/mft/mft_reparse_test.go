package mft_test

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/ntfs"
	"tracefall/internal/ntfs/mftgen"
	"tracefall/internal/parsers/mft"
)

func TestParse_FileAttributesAndDedupReparseExtraFields(t *testing.T) {
	ts := time.Date(2025, 5, 1, 12, 0, 0, 0, time.UTC)
	times := mftgen.Times{Created: ts, Modified: ts, Changed: ts, Accessed: ts}

	guid := [16]byte{
		0x78, 0x56, 0x34, 0x12,
		0xbc, 0x9a,
		0xf0, 0xde,
		0x11, 0x22,
		0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
	}
	payload := make([]byte, 0x48)
	payload[0] = 2 // minor
	payload[1] = 2 // major
	binary.LittleEndian.PutUint16(payload[2:4], 0x0001)
	binary.LittleEndian.PutUint32(payload[4:8], uint32(len(payload)))
	copy(payload[0x28:0x38], guid[:])
	binary.LittleEndian.PutUint32(payload[0x38:0x3C], 0x00000003) // container ID
	binary.LittleEndian.PutUint32(payload[0x3C:0x40], 0x00000001) // container gen
	binary.LittleEndian.PutUint32(payload[0x40:0x44], 0x00002400) // stream map offset
	binary.LittleEndian.PutUint32(payload[0x44:0x48], 0x00000180) // stream map length

	rpBuf := make([]byte, 8+len(payload))
	binary.LittleEndian.PutUint32(rpBuf[0:4], ntfs.ReparseTagDedup)
	binary.LittleEndian.PutUint16(rpBuf[4:6], uint16(len(payload)))
	copy(rpBuf[8:], payload)

	fileAttrs := ntfs.FileAttrArchive | ntfs.FileAttrSparseFile | ntfs.FileAttrReparsePoint
	files := append(mftgen.SystemRecords(times), mftgen.File{
		RecordNumber:     64,
		SequenceNumber:   4,
		InUse:            true,
		HardLinks:        1,
		SI:               times,
		FileAttributes:   fileAttrs,
		Names:            []mftgen.Name{{Name: "dedup_sample.dat", Namespace: mftgen.NamespaceWin32, ParentRef: 5, ParentSeq: 5}},
		ReparsePointData: rpBuf,
	})

	table := mftgen.Build(files)
	mftPath := filepath.Join(t.TempDir(), "$MFT")
	if err := os.WriteFile(mftPath, table, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := mft.New().Parse(mftPath)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	found := false
	for i, ev := range res.Events {
		if ev.Extra["file_name"] != "dedup_sample.dat" {
			continue
		}
		found = true
		if ev.Extra["file_attributes_hex"] != "0x00000620" {
			t.Errorf("file_attributes_hex = %q, want 0x00000620", ev.Extra["file_attributes_hex"])
		}
		for _, flag := range []string{"FILE_ATTRIBUTE_ARCHIVE", "FILE_ATTRIBUTE_SPARSE_FILE", "FILE_ATTRIBUTE_REPARSE_POINT"} {
			if !strings.Contains(ev.Extra["file_attributes"], flag) {
				t.Errorf("file_attributes = %q, missing %s", ev.Extra["file_attributes"], flag)
			}
		}
		if !strings.HasPrefix(ev.Extra["reparse_attr_offset"], "0x10") {
			// Record 64 starts at 64 * 1024 = 0x10000, so attribute sits at 0x10xxx.
			t.Errorf("reparse_attr_offset = %q, want 0x10xxx", ev.Extra["reparse_attr_offset"])
		}
		if ev.Extra["reparse_tag"] != "0x80000013" {
			t.Errorf("reparse_tag = %q, want 0x80000013", ev.Extra["reparse_tag"])
		}
		if ev.Extra["reparse_tag_name"] != "IO_REPARSE_TAG_DEDUP" {
			t.Errorf("reparse_tag_name = %q, want IO_REPARSE_TAG_DEDUP", ev.Extra["reparse_tag_name"])
		}
		if ev.Extra["dedup_major_version"] != "2" || ev.Extra["dedup_minor_version"] != "2" {
			t.Errorf("dedup version = %s.%s, want 2.2", ev.Extra["dedup_major_version"], ev.Extra["dedup_minor_version"])
		}
		if ev.Extra["dedup_chunk_store_guid"] != "12345678-9abc-def0-1122-334455667788" {
			t.Errorf("dedup_chunk_store_guid = %q", ev.Extra["dedup_chunk_store_guid"])
		}
		if ev.Extra["dedup_stream_map_container_id"] != "0x00000003" {
			t.Errorf("dedup_stream_map_container_id = %q, want 0x00000003", ev.Extra["dedup_stream_map_container_id"])
		}
		if ev.Extra["dedup_stream_map_offset"] != "0x2400" {
			t.Errorf("dedup_stream_map_offset = %q, want 0x2400", ev.Extra["dedup_stream_map_offset"])
		}
		if ev.Extra["dedup_stream_map_length"] != "384" {
			t.Errorf("dedup_stream_map_length = %q, want 384", ev.Extra["dedup_stream_map_length"])
		}

		// Verify raw provenance JSON also carries reparse_point and file_attributes_hex.
		var raw map[string]any
		if err := json.Unmarshal([]byte(res.Raw[i].Raw), &raw); err != nil {
			t.Fatalf("unmarshal raw: %v", err)
		}
		if raw["file_attributes_hex"] != "0x00000620" {
			t.Errorf("raw file_attributes_hex = %v", raw["file_attributes_hex"])
		}
		if raw["reparse_point"] == nil {
			t.Errorf("raw reparse_point missing")
		}
		break
	}
	if !found {
		t.Fatal("dedup_sample.dat event not found in MFT parse result")
	}
}
