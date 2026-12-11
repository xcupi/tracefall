package memscan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"
)

// kuserInfo captures the Windows kernel KUSER_SHARED_DATA acquisition clock
// and OS version fields when a coherent page-aligned KUSER_SHARED_DATA page
// is observed in a physical memory dump.
type kuserInfo struct {
	found          bool
	offset         int64
	systemTimeUTC  time.Time
	ntMajorVersion uint32
	ntMinorVersion uint32
	ntBuildNumber  uint32
	tzBiasMinutes  int64
}

var (
	kuserSysRootUpper = []byte{'C', 0, ':', 0, '\\', 0, 'W', 0, 'I', 0, 'N', 0, 'D', 0, 'O', 0, 'W', 0, 'S', 0}
	kuserSysRootMixed = []byte{'C', 0, ':', 0, '\\', 0, 'W', 0, 'i', 0, 'n', 0, 'd', 0, 'o', 0, 'w', 0, 's', 0}
)

// scanKUserSharedData locates the page-aligned Windows KUSER_SHARED_DATA page
// (NtSystemRoot UTF-16LE at +0x30, NtMajorVersion at +0x26C, NtMinorVersion at
// +0x270, and coherent KSYSTEM_TIME SystemTime at +0x14 where High1Time ==
// High2Time). It stops as soon as one valid page is found.
func (st *scanState) scanKUserSharedData(b []byte, lo, hi int, base int64) {
	if st.kuser.found || hi <= lo {
		return
	}
	const (
		kuserSysRootOff = 0x30
		kuserSysTimeOff = 0x14
		kuserTZBiasOff  = 0x20
		kuserBuildOff   = 0x260
		kuserMajorOff   = 0x26C
		kuserMinorOff   = 0x270
		kuserMinPageLen = 0x280
		minFT           = uint64(124333920000000000) // 1995-01-01 UTC
		maxFT           = uint64(135379296000000000) // 2030-01-01 UTC
		unixDiff        = uint64(116444736000000000)
	)
	for _, needle := range [][]byte{kuserSysRootUpper, kuserSysRootMixed} {
		pos := lo
		for pos < hi {
			idx := bytes.Index(b[pos:hi], needle)
			if idx < 0 {
				break
			}
			at := pos + idx
			pos = at + 16
			absAt := base + int64(at)
			if (absAt & 0xfff) != kuserSysRootOff {
				continue
			}
			pageStart := at - kuserSysRootOff
			if pageStart < 0 || pageStart+kuserMinPageLen > len(b) {
				continue
			}
			// Require NUL termination right after "C:\WINDOWS".
			if binary.LittleEndian.Uint16(b[at+len(needle):at+len(needle)+2]) != 0 {
				continue
			}
			major := binary.LittleEndian.Uint32(b[pageStart+kuserMajorOff : pageStart+kuserMajorOff+4])
			minor := binary.LittleEndian.Uint32(b[pageStart+kuserMinorOff : pageStart+kuserMinorOff+4])
			if major < 5 || major > 11 || minor > 4 {
				continue
			}
			low := binary.LittleEndian.Uint32(b[pageStart+kuserSysTimeOff : pageStart+kuserSysTimeOff+4])
			hi1 := binary.LittleEndian.Uint32(b[pageStart+kuserSysTimeOff+4 : pageStart+kuserSysTimeOff+8])
			hi2 := binary.LittleEndian.Uint32(b[pageStart+kuserSysTimeOff+8 : pageStart+kuserSysTimeOff+12])
			if hi1 != hi2 {
				continue
			}
			ft := (uint64(hi1) << 32) | uint64(low)
			if ft < minFT || ft > maxFT {
				continue
			}
			ts := time.Unix(0, int64(ft-unixDiff)*100).UTC()
			tzLow := binary.LittleEndian.Uint32(b[pageStart+kuserTZBiasOff : pageStart+kuserTZBiasOff+4])
			tzHi1 := binary.LittleEndian.Uint32(b[pageStart+kuserTZBiasOff+4 : pageStart+kuserTZBiasOff+8])
			tzHi2 := binary.LittleEndian.Uint32(b[pageStart+kuserTZBiasOff+8 : pageStart+kuserTZBiasOff+12])
			var tzMin int64
			if tzHi1 == tzHi2 {
				rawTZ := int64((uint64(tzHi1) << 32) | uint64(tzLow))
				tzMin = rawTZ / 600_000_000
			}
			build := binary.LittleEndian.Uint32(b[pageStart+kuserBuildOff : pageStart+kuserBuildOff+4])
			if build < 1000 || build > 100000 {
				build = 0
			}
			st.kuser = kuserInfo{
				found:          true,
				offset:         base + int64(pageStart),
				systemTimeUTC:  ts,
				ntMajorVersion: major,
				ntMinorVersion: minor,
				ntBuildNumber:  build,
				tzBiasMinutes:  tzMin,
			}
			if build > 0 {
				st.note(fmt.Sprintf("KUSER_SHARED_DATA acquisition clock: %s (Windows %d.%d build %d, offset 0x%x)", ts.Format(time.RFC3339), major, minor, build, st.kuser.offset))
			} else {
				st.note(fmt.Sprintf("KUSER_SHARED_DATA acquisition clock: %s (Windows %d.%d, offset 0x%x)", ts.Format(time.RFC3339), major, minor, st.kuser.offset))
			}
			return
		}
	}
}
