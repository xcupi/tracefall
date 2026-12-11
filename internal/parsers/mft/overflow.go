package mft

import (
	"container/heap"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"tracefall/internal/ntfs"
)

// Priority tiers for bounded MFT overflow retention. Higher tiers always
// survive over lower tiers; within the same tier, newer timestamps (and then
// higher MFT record numbers) evict older entries so recently created high-risk
// files at high MFT record numbers are never dropped behind older OS/AppData
// clutter.
const (
	mftOverflowTierNone     uint8 = 0
	mftOverflowTierStandard uint8 = 1
	mftOverflowTierUserData uint8 = 2
	mftOverflowTierHighRisk uint8 = 3
)

var (
	mftHighRiskGlobalExts = map[string]bool{
		".dit":    true,
		".dmp":    true,
		".mdmp":   true,
		".kdbx":   true,
		".pfx":    true,
		".p12":    true,
		".kirbi":  true,
		".ccache": true,
	}
	mftResidentScriptExts = map[string]bool{
		".cmd":  true,
		".bat":  true,
		".ps1":  true,
		".psm1": true,
		".vbs":  true,
		".vbe":  true,
		".js":   true,
		".jse":  true,
		".hta":  true,
		".wsf":  true,
	}
	mftHighRiskDirs = []string{
		`\startup\`,
		`\downloads\`,
		`\desktop\`,
		`\temp\`,
		`\windows\temp\`,
		`\inetpub\`,
		`\windows\system32\tasks\`,
		`\windows\tasks\`,
		`\tasks\`,
		`\perflogs\`,
		`\$recycle.bin\`,
		`\users\public\`,
		`\documents\`,
	}
)

// classifyMFTOverflowTier assigns an overflow priority tier (0 = ineligible,
// 1..3 = increasing retention priority) for a non-directory MFT record.
func classifyMFTOverflowTier(fullPath, fileName string, timestomped, hasMotWURL, dataResident bool) uint8 {
	normPath := strings.ToLower(strings.ReplaceAll(fullPath, "/", `\`))
	if strings.Contains(normPath, `\windows\winsxs\`) {
		return mftOverflowTierNone
	}
	if timestomped || hasMotWURL {
		return mftOverflowTierHighRisk
	}
	lowerName := strings.ToLower(strings.TrimSpace(fileName))
	if lowerName == "" {
		return mftOverflowTierNone
	}
	if mftPriorityExactNames[lowerName] {
		return mftOverflowTierHighRisk
	}
	ext := strings.ToLower(filepath.Ext(lowerName))
	if mftHighRiskGlobalExts[ext] {
		return mftOverflowTierHighRisk
	}
	if dataResident && mftResidentScriptExts[ext] &&
		!strings.Contains(normPath, `\windows\system32\`) &&
		!strings.Contains(normPath, `\windows\syswow64\`) &&
		!strings.Contains(normPath, `\windows\servicing\`) &&
		!strings.Contains(normPath, `\windows\installer\`) {
		// Small resident script payloads (e.g. .cmd/.bat/.ps1/.js/.vbs staged
		// under Program Files or third-party app directories by installers or
		// sideloaded extensions) carry high DFIR value and embed their full
		// content directly inside the $MFT record.
		return mftOverflowTierHighRisk
	}
	if mftPriorityGlobalExts[ext] {
		// e.g. .evtx logs: keep in overflow, but do not let older event logs
		// crowd out active user/startup/temp/downloads staging artifacts.
		return mftOverflowTierUserData
	}
	if !mftPriorityStagingExts[ext] {
		return mftOverflowTierNone
	}
	for _, dir := range mftHighRiskDirs {
		if strings.Contains(normPath, dir) {
			return mftOverflowTierHighRisk
		}
	}
	if isDirectUserProfileFile(normPath) {
		return mftOverflowTierHighRisk
	}
	for _, dir := range mftPriorityStagingDirs {
		if strings.Contains(normPath, dir) {
			return mftOverflowTierUserData
		}
	}
	return mftOverflowTierNone
}

// isDirectUserProfileFile reports whether normPath (lowercased, backslash
// normalized) sits directly inside \users\<username>\<file> (for example,
// \users\alice\run.bat) rather than deep inside AppData caches.
func isDirectUserProfileFile(normPath string) bool {
	idx := strings.Index(normPath, `\users\`)
	if idx < 0 {
		return false
	}
	rest := normPath[idx+len(`\users\`):]
	// Expect exactly "<username>\<filename>" (one backslash separating user
	// directory and filename, neither empty).
	sep := strings.IndexByte(rest, '\\')
	if sep <= 0 || sep+1 >= len(rest) {
		return false
	}
	return strings.IndexByte(rest[sep+1:], '\\') < 0
}

// mftRecordRecency returns the newest meaningful modification/creation time on
// an MFT record so recency-based eviction favors newly created or modified
// files (including timestomped files whose $FILE_NAME times are recent).
func mftRecordRecency(r ntfs.Record, name ntfs.FileName) time.Time {
	var newest time.Time
	consider := func(t time.Time) {
		if !t.IsZero() && t.After(newest) {
			newest = t
		}
	}
	consider(r.SI.Created)
	consider(r.SI.Modified)
	consider(r.SI.Changed)
	consider(name.Times.Created)
	consider(name.Times.Modified)
	consider(name.Times.Changed)
	if newest.IsZero() {
		consider(r.SI.Accessed)
		consider(name.Times.Accessed)
	}
	return newest
}

// countSIEvents returns how many timeline events eventsFor will emit for r.
func countSIEvents(r ntfs.Record) int {
	n := 0
	if !r.SI.Created.IsZero() {
		n++
	}
	if !r.SI.Modified.IsZero() {
		n++
	}
	if !r.SI.Changed.IsZero() {
		n++
	}
	if !r.SI.Accessed.IsZero() {
		n++
	}
	return n
}

type overflowItem struct {
	rec        ntfs.Record
	name       ntfs.FileName
	fullPath   string
	complete   bool
	tier       uint8
	recency    time.Time
	eventCount int
	keepEvents int // set during Drain when the lowest-priority survivor is trimmed to hit exact cap
}

// overflowItemLess reports whether a has lower retention priority than b
// (meaning a should be evicted before b).
func overflowItemLess(a, b overflowItem) bool {
	if a.tier != b.tier {
		return a.tier < b.tier
	}
	if !a.recency.Equal(b.recency) {
		return a.recency.Before(b.recency)
	}
	return a.rec.RecordNumber < b.rec.RecordNumber
}

type overflowMinHeap []overflowItem

func (h overflowMinHeap) Len() int           { return len(h) }
func (h overflowMinHeap) Less(i, j int) bool { return overflowItemLess(h[i], h[j]) }
func (h overflowMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }

func (h *overflowMinHeap) Push(x any) {
	*h = append(*h, x.(overflowItem))
}

func (h *overflowMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// overflowReservoir keeps the highest-priority, most-recent MFT overflow
// records within a strict event budget (maxEvents).
type overflowReservoir struct {
	maxEvents   int
	totalEvents int
	h           overflowMinHeap
}

func newOverflowReservoir(maxEvents int) *overflowReservoir {
	return &overflowReservoir{maxEvents: maxEvents}
}

func (r *overflowReservoir) Len() int { return len(r.h) }

// Offer considers one candidate record for retention. It returns whether the
// candidate entered the reservoir and how many older/lower-priority records
// were evicted to stay bounded.
func (r *overflowReservoir) Offer(item overflowItem) (admitted bool, evicted int) {
	if r.maxEvents <= 0 || item.eventCount <= 0 {
		return false, 0
	}
	if r.totalEvents >= r.maxEvents && len(r.h) > 0 {
		if !overflowItemLess(r.h[0], item) {
			return false, 0
		}
	}
	heap.Push(&r.h, item)
	r.totalEvents += item.eventCount
	// Evict lowest-priority items as long as removing the minimum still keeps
	// totalEvents at or above maxEvents. This keeps the reservoir strictly
	// bounded to at most maxEvents + 3 events while still allowing Drain to
	// hit the exact maxEvents cap when maxEvents is not divisible by 4.
	for len(r.h) > 0 && r.totalEvents-r.h[0].eventCount >= r.maxEvents {
		popped := heap.Pop(&r.h).(overflowItem)
		r.totalEvents -= popped.eventCount
		evicted++
	}
	return true, evicted
}

// Drain finalizes the retained records, trims at most one lowest-priority
// boundary record if totalEvents exceeds maxEvents, and returns all survivors
// sorted deterministically by MFT record number along with any dropped count.
func (r *overflowReservoir) Drain() ([]overflowItem, int) {
	if len(r.h) == 0 {
		return nil, 0
	}
	dropped := 0
	// If totalEvents slightly exceeds maxEvents (by 1..3 events on a boundary
	// record), trim only the lowest-priority survivor at the root of the
	// min-heap so higher-priority / newer records keep all their timestamps.
	for r.totalEvents > r.maxEvents && len(r.h) > 0 {
		excess := r.totalEvents - r.maxEvents
		if excess >= r.h[0].eventCount {
			popped := heap.Pop(&r.h).(overflowItem)
			r.totalEvents -= popped.eventCount
			dropped++
			continue
		}
		r.h[0].keepEvents = r.h[0].eventCount - excess
		r.totalEvents = r.maxEvents
		break
	}
	items := make([]overflowItem, len(r.h))
	copy(items, r.h)
	for i := range items {
		if items[i].keepEvents == 0 {
			items[i].keepEvents = items[i].eventCount
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].rec.RecordNumber < items[j].rec.RecordNumber
	})
	r.h = nil
	r.totalEvents = 0
	return items, dropped
}
