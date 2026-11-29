package ntfsvol

import (
	"testing"
)

// Images from a real case (redacted) report hundreds of unreadable MFT records.
// Sleuth Kit shows the sampled ones are NOT allocated: deleted base records
// whose attribute lists point at extension records that were reused. Those
// are not damage to the live file system, so the walk must say which of the
// unreadable records were marked in use and which were not.
func TestWalk_UnreadableRecordsAreSplitByInUseFlag(t *testing.T) {
	data, _ := load(t)
	clean := openVol(t, data)
	files, _ := walkAll(t, clean)
	victim := files["/hello.txt"]
	off := int64(clean.mftByteOffsetForTest(victim.Record))

	tear := func(inUse bool) []byte {
		bad := append([]byte(nil), data...)
		if !inUse {
			// Clear the in-use bit in the record header (offset 22, not a
			// fixup position), as on a deleted record.
			bad[off+22] &^= recInUse
		}
		bad[off+510] ^= 0xff // break the sector-1 update-sequence check
		bad[off+511] ^= 0xff
		return bad
	}

	_, st := walkAll(t, openVol(t, tear(true)))
	if st.CorruptCount != 1 || st.CorruptNotInUse != 0 {
		t.Errorf("torn in-use record: CorruptCount=%d CorruptNotInUse=%d; want 1/0", st.CorruptCount, st.CorruptNotInUse)
	}
	_, st = walkAll(t, openVol(t, tear(false)))
	if st.CorruptCount != 1 || st.CorruptNotInUse != 1 {
		t.Errorf("torn deleted record: CorruptCount=%d CorruptNotInUse=%d; want 1/1", st.CorruptCount, st.CorruptNotInUse)
	}
}
