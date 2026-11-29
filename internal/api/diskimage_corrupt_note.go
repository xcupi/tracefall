package api

import (
	"fmt"
	"strings"

	"tracefall/internal/fsvol"
)

// corruptRecordNote describes the MFT records a walk could not read. Records
// not marked in use are deleted entries whose metadata could not be resolved
// (for example because their extension records were reused): they are not
// damage to the live file system, and saying "files are missing" for them
// would overstate it. In-use records that cannot be read do hide live files.
func corruptRecordNote(partition int, st fsvol.WalkStats) string {
	if st.CorruptCount <= 0 {
		return ""
	}
	notInUse := st.CorruptNotInUse
	if notInUse > st.CorruptCount {
		notInUse = st.CorruptCount
	}
	inUse := st.CorruptCount - notInUse
	var parts []string
	if inUse > 0 {
		parts = append(parts, fmt.Sprintf("%d MFT record(s) marked in use could not be read; files described only by them are missing", inUse))
	}
	if notInUse > 0 {
		parts = append(parts, fmt.Sprintf("%d unreadable MFT record(s) were not marked in use (deleted entries whose metadata could not be resolved); they are not part of the live file system, and any deleted-file metadata they held is not listed", notInUse))
	}
	return fmt.Sprintf("partition %d: %s", partition, strings.Join(parts, "; "))
}
