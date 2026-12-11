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
	// EventLinuxSystemBinaryAnomaly is emitted when a bodyfile reveals non-root
	// UID/GID (>= 1000) ownership on system paths (/usr/bin, /usr/sbin, /bin,
	// /sbin, /etc) or a modified /usr/bin/lesspipe binary/script.
	EventLinuxSystemBinaryAnomaly = "linux_system_binary_anomaly"

	systemAnomalyMinNonRootID   = 1000
	maxSystemAnomalyEvents      = 500
	maxUsrBinBaselineSamples    = 10_000
	lesspipeOutlierDeltaSeconds = 24 * 3600 // 24 hours newer than median /usr/bin/ mtime
)

var systemBinaryWatchedPrefixes = []string{
	"/usr/bin/",
	"/usr/sbin/",
	"/bin/",
	"/sbin/",
	"/etc/",
}

type systemAnomalyCandidate struct {
	lineNo     int
	filePath   string
	mode       string
	uid        int64
	gid        int64
	sizeStr    string
	ts         time.Time
	mtime      time.Time
	hasM       bool
	crtime     time.Time
	hasB       bool
	reasons    []string
	isLesspipe bool
}

type systemAnomalyTracker struct {
	anomalies      []systemAnomalyCandidate
	lesspipeRecs   []systemAnomalyCandidate
	usrBinMtimes   []int64
	seenAnomalyKey map[string]bool
}

func newSystemAnomalyTracker() *systemAnomalyTracker {
	return &systemAnomalyTracker{
		seenAnomalyKey: make(map[string]bool),
	}
}

func (st *systemAnomalyTracker) observe(line string, lineNo int) {
	fields := splitBodyfileFields(line)
	if len(fields) != 11 {
		return
	}
	rawName := unescapePercentHex(fields[1])
	mode := strings.TrimSpace(fields[3])
	if rawName == "" || mode == "" {
		return
	}
	pm := parseModeString(mode)
	if !pm.isRegular || pm.isSymlink {
		return
	}

	filePath := rawName
	if idx := strings.Index(rawName, " -> "); idx > 0 {
		filePath = rawName[:idx]
	}
	norm := "/" + strings.TrimLeft(strings.ReplaceAll(filePath, `\`, "/"), "/")
	lp := strings.ToLower(norm)
	if !hasAnyPrefix(lp, systemBinaryWatchedPrefixes) {
		return
	}

	uid, uidErr := strconv.ParseInt(strings.TrimSpace(fields[4]), 10, 64)
	gid, gidErr := strconv.ParseInt(strings.TrimSpace(fields[5]), 10, 64)
	if uidErr != nil || gidErr != nil {
		return
	}

	atime, hasA := parseEpoch(fields[7])
	mtime, hasM := parseEpoch(fields[8])
	ctime, hasC := parseEpoch(fields[9])
	crtime, hasB := parseEpoch(fields[10])

	var ts time.Time
	switch {
	case hasM:
		ts = mtime
	case hasB:
		ts = crtime
	case hasC:
		ts = ctime
	case hasA:
		ts = atime
	}

	isLesspipe := lp == "/usr/bin/lesspipe" || lp == "/bin/lesspipe"

	// Record baseline /usr/bin/ mtimes (excluding lesspipe itself) so we can detect
	// post-install tampering of /usr/bin/lesspipe even when uid=0, gid=0.
	if strings.HasPrefix(lp, "/usr/bin/") && !isLesspipe && hasM && len(st.usrBinMtimes) < maxUsrBinBaselineSamples {
		st.usrBinMtimes = append(st.usrBinMtimes, mtime.Unix())
	}

	var reasons []string
	if uid >= systemAnomalyMinNonRootID {
		reasons = append(reasons, "non_root_uid")
	}
	if gid >= systemAnomalyMinNonRootID {
		reasons = append(reasons, "non_root_gid")
	}

	if isLesspipe {
		if hasM && hasB && mtime.After(crtime.Add(time.Second)) {
			reasons = append(reasons, "lesspipe_modified_after_creation")
		}
		if modeIsGroupOrWorldWritable(mode) || pm.isSUID || pm.isSGID {
			reasons = append(reasons, "lesspipe_writable_or_special_mode")
		}
		st.lesspipeRecs = append(st.lesspipeRecs, systemAnomalyCandidate{
			lineNo:     lineNo,
			filePath:   norm,
			mode:       mode,
			uid:        uid,
			gid:        gid,
			sizeStr:    strings.TrimSpace(fields[6]),
			ts:         ts,
			mtime:      mtime,
			hasM:       hasM,
			crtime:     crtime,
			hasB:       hasB,
			reasons:    reasons,
			isLesspipe: true,
		})
		return
	}

	if len(reasons) == 0 || len(st.anomalies) >= maxSystemAnomalyEvents {
		return
	}
	key := fmt.Sprintf("%s|%d|%d", norm, uid, gid)
	if st.seenAnomalyKey[key] {
		return
	}
	st.seenAnomalyKey[key] = true

	st.anomalies = append(st.anomalies, systemAnomalyCandidate{
		lineNo:   lineNo,
		filePath: norm,
		mode:     mode,
		uid:      uid,
		gid:      gid,
		sizeStr:  strings.TrimSpace(fields[6]),
		ts:       ts,
		mtime:    mtime,
		hasM:     hasM,
		crtime:   crtime,
		hasB:     hasB,
		reasons:  reasons,
	})
}

func modeIsGroupOrWorldWritable(mode string) bool {
	m := strings.TrimRight(strings.TrimSpace(mode), ".+")
	if slash := strings.IndexByte(m, '/'); slash >= 0 {
		m = m[slash+1:]
	}
	var perm string
	if len(m) >= 10 {
		perm = m[1:10]
	} else if len(m) == 9 {
		perm = m
	}
	if len(perm) != 9 {
		return false
	}
	return perm[4] == 'w' || perm[7] == 'w'
}

func (st *systemAnomalyTracker) buildSummaryEvents() ([]model.Event, []model.RawEvidence) {
	// Finalize lesspipe tampering checks using /usr/bin/ baseline median mtime.
	var hasMedian bool
	var medianUsrBin int64
	if len(st.usrBinMtimes) >= 3 {
		sort.Slice(st.usrBinMtimes, func(i, j int) bool { return st.usrBinMtimes[i] < st.usrBinMtimes[j] })
		medianUsrBin = st.usrBinMtimes[len(st.usrBinMtimes)/2]
		hasMedian = true
	}

	all := make([]systemAnomalyCandidate, 0, len(st.anomalies)+len(st.lesspipeRecs))
	all = append(all, st.anomalies...)
	for _, lr := range st.lesspipeRecs {
		reasons := append([]string(nil), lr.reasons...)
		if hasMedian && lr.hasM && lr.mtime.Unix() > medianUsrBin+lesspipeOutlierDeltaSeconds {
			reasons = append(reasons, "lesspipe_mtime_outlier")
		}
		if len(reasons) > 0 {
			lr.reasons = reasons
			all = append(all, lr)
		}
	}

	if len(all) == 0 {
		return nil, nil
	}

	sort.Slice(all, func(i, j int) bool {
		if all[i].lineNo != all[j].lineNo {
			return all[i].lineNo < all[j].lineNo
		}
		return all[i].filePath < all[j].filePath
	})
	if len(all) > maxSystemAnomalyEvents {
		all = all[:maxSystemAnomalyEvents]
	}

	events := make([]model.Event, 0, len(all))
	raws := make([]model.RawEvidence, 0, len(all))

	for _, c := range all {
		sort.Strings(c.reasons)
		ref := fmt.Sprintf("sys_anomaly:line:%d", c.lineNo)
		extra := map[string]string{
			"timestamp_basis": "bodyfile_system_binary_anomaly",
			"anomaly_reasons": strings.Join(c.reasons, ","),
			"uid":             strconv.FormatInt(c.uid, 10),
			"gid":             strconv.FormatInt(c.gid, 10),
			"mode":            clip(c.mode, 32),
			"size_bytes":      clip(c.sizeStr, 32),
			"line_number":     strconv.Itoa(c.lineNo),
		}
		if c.isLesspipe {
			extra["is_lesspipe"] = "true"
		}
		if c.hasM {
			extra["mtime"] = c.mtime.Format(time.RFC3339Nano)
		}
		if c.hasB {
			extra["crtime"] = c.crtime.Format(time.RFC3339Nano)
		}
		if c.ts.IsZero() {
			extra["timestamp_known"] = "false"
		}

		ev := model.Event{
			Timestamp:       c.ts,
			EventType:       EventLinuxSystemBinaryAnomaly,
			ProcessName:     path.Base(c.filePath),
			FilePath:        clip(c.filePath, maxFieldLen),
			ArtifactType:    model.ArtifactBodyfile,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.90,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"event_type":      EventLinuxSystemBinaryAnomaly,
			"file_path":       c.filePath,
			"uid":             c.uid,
			"gid":             c.gid,
			"mode":            c.mode,
			"size_bytes":      c.sizeStr,
			"line_number":     c.lineNo,
			"anomaly_reasons": c.reasons,
			"is_lesspipe":     c.isLesspipe,
		})
		events = append(events, ev)
		raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
	}

	return events, raws
}
