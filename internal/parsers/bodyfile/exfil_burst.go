package bodyfile

import (
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

const (
	// EventBodyfileMassAccessBurst is emitted when a bodyfile shows >= 50
	// regular user-data files sharing atime within a 3-second sliding window.
	EventBodyfileMassAccessBurst = "bodyfile_mass_access_burst"

	burstMinFiles            = 50
	burstWindowMaxDeltaSec   = 3
	burstToolWindowSec       = 15 * 60 // +/- 15 minutes
	maxBurstPrefixesPerSec   = 32
	maxBurstSummaryEvents    = 200
)

var (
	burstUserDataPrefixes = []string{
		"/home/",
		"/root/",
		"/var/www/",
		"/srv/",
		"/opt/",
		"/data/",
	}

	stagingToolExactPaths = map[string]bool{
		"/usr/bin/zip":             true,
		"/usr/bin/tar":             true,
		"/bin/tar":                 true,
		"/usr/bin/gzip":            true,
		"/bin/gzip":                true,
		"/usr/bin/7z":              true,
		"/usr/bin/7za":             true,
		"/usr/bin/7zz":             true,
		"/usr/bin/curl":            true,
		"/usr/bin/wget":            true,
		"/usr/bin/scp":             true,
		"/usr/bin/rsync":           true,
		"/usr/bin/nc":              true,
		"/bin/nc":                  true,
		"/usr/bin/nc.openbsd":      true,
		"/usr/bin/nc.traditional":  true,
		"/usr/bin/ncat":            true,
		"/usr/local/bin/zip":       true,
		"/usr/local/bin/tar":       true,
		"/usr/local/bin/gzip":      true,
		"/usr/local/bin/7z":        true,
		"/usr/local/bin/curl":      true,
		"/usr/local/bin/wget":      true,
		"/usr/local/bin/scp":       true,
		"/usr/local/bin/rsync":     true,
		"/usr/local/bin/nc":        true,
	}
)

type burstSecondBucket struct {
	count      int
	rootCounts map[string]int
}

type stagingToolAccess struct {
	toolPath string
	atimeSec int64
}

type burstTracker struct {
	buckets map[int64]*burstSecondBucket
	tools   []stagingToolAccess
}

func newBurstTracker() *burstTracker {
	return &burstTracker{
		buckets: make(map[int64]*burstSecondBucket),
	}
}

// observe inspects a raw bodyfile line for mass-access burst statistics and
// staging/transfer tool atimes. It runs across all valid lines regardless of
// event caps so large bodyfiles never drop burst or tool signals.
func (bt *burstTracker) observe(line string) {
	fields := splitBodyfileFields(line)
	if len(fields) != 11 {
		return
	}
	rawName := unescapePercentHex(fields[1])
	mode := strings.TrimSpace(fields[3])
	if rawName == "" || mode == "" {
		return
	}

	filePath := rawName
	if idx := strings.Index(rawName, " -> "); idx > 0 {
		filePath = rawName[:idx]
	}

	atime, hasA := parseEpoch(fields[7])
	if !hasA {
		return
	}

	norm := strings.ReplaceAll(filePath, `\`, "/")
	if !strings.HasPrefix(norm, "/") {
		norm = "/" + norm
	}
	lp := strings.ToLower(norm)
	sec := atime.Unix()

	if stagingToolExactPaths[lp] {
		bt.tools = append(bt.tools, stagingToolAccess{
			toolPath: norm,
			atimeSec: sec,
		})
	}

	pm := parseModeString(mode)
	if !pm.isRegular || pm.isSymlink {
		return
	}

	rootPrefix, ok := extractUserDataRootPrefix(norm, lp)
	if !ok {
		return
	}

	b := bt.buckets[sec]
	if b == nil {
		b = &burstSecondBucket{
			rootCounts: make(map[string]int, 4),
		}
		bt.buckets[sec] = b
	}
	b.count++
	if _, exists := b.rootCounts[rootPrefix]; exists || len(b.rootCounts) < maxBurstPrefixesPerSec {
		b.rootCounts[rootPrefix]++
	}
}

func extractUserDataRootPrefix(norm, lp string) (string, bool) {
	for _, pref := range burstUserDataPrefixes {
		if !strings.HasPrefix(lp, pref) {
			continue
		}
		if pref == "/home/" {
			// Group by /home/<user> when available.
			rest := strings.TrimPrefix(norm, "/")
			parts := strings.Split(rest, "/")
			if len(parts) >= 3 && parts[1] != "" {
				return "/" + parts[0] + "/" + parts[1], true
			}
			return "/home", true
		}
		return strings.TrimRight(pref, "/"), true
	}
	return "", false
}

func (bt *burstTracker) buildSummaryEvents() ([]model.Event, []model.RawEvidence) {
	if len(bt.buckets) == 0 {
		return nil, nil
	}

	secs := make([]int64, 0, len(bt.buckets))
	for s := range bt.buckets {
		secs = append(secs, s)
	}
	sort.Slice(secs, func(i, j int) bool { return secs[i] < secs[j] })

	var events []model.Event
	var raws []model.RawEvidence

	i := 0
	for i < len(secs) && len(events) < maxBurstSummaryEvents {
		// Compute 3-second sliding window starting at secs[i].
		j := i
		winCount := 0
		for j < len(secs) && secs[j]-secs[i] <= burstWindowMaxDeltaSec {
			winCount += bt.buckets[secs[j]].count
			j++
		}
		if winCount < burstMinFiles {
			i++
			continue
		}

		// Merge overlapping qualifying 3-second windows into a single continuous burst.
		startIdx := i
		endIdx := j - 1
		for k := i + 1; k <= endIdx; k++ {
			m := k
			kCount := 0
			for m < len(secs) && secs[m]-secs[k] <= burstWindowMaxDeltaSec {
				kCount += bt.buckets[secs[m]].count
				m++
			}
			if kCount >= burstMinFiles && m-1 > endIdx {
				endIdx = m - 1
			}
		}

		total := 0
		for idx := startIdx; idx <= endIdx; idx++ {
			total += bt.buckets[secs[idx]].count
		}

		// Trim sparse single/isolated boundary outliers separated by >1s when
		// the core burst still satisfies burstMinFiles.
		for startIdx < endIdx &&
			secs[startIdx+1]-secs[startIdx] > 1 &&
			bt.buckets[secs[startIdx]].count < 5 &&
			total-bt.buckets[secs[startIdx]].count >= burstMinFiles {
			total -= bt.buckets[secs[startIdx]].count
			startIdx++
		}
		for endIdx > startIdx &&
			secs[endIdx]-secs[endIdx-1] > 1 &&
			bt.buckets[secs[endIdx]].count < 5 &&
			total-bt.buckets[secs[endIdx]].count >= burstMinFiles {
			total -= bt.buckets[secs[endIdx]].count
			endIdx--
		}

		prefixCounts := make(map[string]int)
		for idx := startIdx; idx <= endIdx; idx++ {
			for pref, cnt := range bt.buckets[secs[idx]].rootCounts {
				prefixCounts[pref] += cnt
			}
		}
		dominantPrefix := pickDominantPrefix(prefixCounts)

		startSec := secs[startIdx]
		endSec := secs[endIdx]
		windowSec := int(endSec-startSec) + 1
		startTS := time.Unix(startSec, 0).UTC()
		endTS := time.Unix(endSec, 0).UTC()

		nearbyTools := bt.findNearbyStagingTools(startSec, endSec)

		ref := fmt.Sprintf("burst:%d:%d", startSec, endSec)
		extra := map[string]string{
			"timestamp_basis":      "bodyfile_atime_burst_start",
			"burst_file_count":     strconv.Itoa(total),
			"burst_root_prefix":    dominantPrefix,
			"burst_window_seconds": strconv.Itoa(windowSec),
			"burst_start":          startTS.Format(time.RFC3339),
			"burst_end":            endTS.Format(time.RFC3339),
		}
		if len(nearbyTools) > 0 {
			extra["nearby_staging_tools"] = strings.Join(nearbyTools, ",")
		}

		ev := model.Event{
			Timestamp:       startTS,
			EventType:       EventBodyfileMassAccessBurst,
			FilePath:        dominantPrefix,
			ArtifactType:    model.ArtifactBodyfile,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.90,
			Extra:           extra,
		}

		rawObj := map[string]any{
			"event_type":           EventBodyfileMassAccessBurst,
			"burst_start":          startTS.Format(time.RFC3339),
			"burst_end":            endTS.Format(time.RFC3339),
			"burst_file_count":     total,
			"burst_root_prefix":    dominantPrefix,
			"burst_window_seconds": windowSec,
			"nearby_staging_tools": nearbyTools,
		}
		rawJSON, _ := json.Marshal(rawObj)

		events = append(events, ev)
		raws = append(raws, model.RawEvidence{
			SourceReference: ref,
			Raw:             string(rawJSON),
		})

		i = endIdx + 1
	}

	return events, raws
}

func pickDominantPrefix(counts map[string]int) string {
	bestPref := ""
	bestCnt := -1
	for pref, cnt := range counts {
		if cnt > bestCnt || (cnt == bestCnt && pref < bestPref) {
			bestPref = pref
			bestCnt = cnt
		}
	}
	return bestPref
}

func (bt *burstTracker) findNearbyStagingTools(startSec, endSec int64) []string {
	if len(bt.tools) == 0 {
		return nil
	}
	lo := startSec - burstToolWindowSec
	hi := endSec + burstToolWindowSec
	seen := make(map[string]bool)
	var out []string
	for _, ta := range bt.tools {
		if ta.atimeSec >= lo && ta.atimeSec <= hi {
			if !seen[ta.toolPath] {
				seen[ta.toolPath] = true
				out = append(out, ta.toolPath)
			}
		}
	}
	sort.Strings(out)
	return out
}

// isStagingToolPath reports whether p is a tracked archive/transfer utility.
// Exported internally for testing/reuse.
func isStagingToolPath(p string) bool {
	norm := "/" + strings.TrimLeft(strings.ReplaceAll(strings.ToLower(p), `\`, "/"), "/")
	if stagingToolExactPaths[norm] {
		return true
	}
	return stagingToolExactPaths["/usr/bin/"+path.Base(norm)] && strings.HasPrefix(norm, "/usr/bin/")
}
