package linuxlive

// CatScale and standard Linux live-response text artifact extensions for
// linuxlive@1:
//
//   - CatScale filename prefix normalization (<host>-<YYYYMMDD>-<HHMM>-<name>)
//     so processes-axwwSo.txt, ss-anepo.txt, lsmod.txt, mount.txt, last-*.txt,
//     lastlog.txt, and Setuid-Setguid-tools.txt are discovered and parsed
//     while automatically preserving the acquisition hostname.
//   - last / lastb text login history (last-wtmp.txt, last-btmp.txt,
//     last-utmp.txt, last.txt, lastb.txt) -> EventLogonSuccess / EventLogonFailure.
//   - lastlog text snapshot (lastlog.txt) -> EventLinuxLastLog.
//   - SUID / SGID inventory (Setuid-Setguid-tools.txt) -> EventLinuxLiveMetadata
//     (emitted only for anomalous/non-standard or GTFOBins/shell SUID paths so
//     stock OS SUID helpers generate zero alert noise).

import (
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

var (
	// CatScale names every output file "<hostname>-<YYYYMMDD>-<HHMM>-<artifact>".
	catScalePrefixRe = regexp.MustCompile(`^([a-z0-9][a-z0-9._-]{0,63})-([0-9]{8})-([0-9]{4})-(.+)$`)

	catScalePSFileRe = regexp.MustCompile(`^processes[-a-z0-9_]*\.txt$`)
	catScaleSSFileRe = regexp.MustCompile(`^(?:ss|netstat)[-_][a-z0-9_-]+\.txt$`)

	// Full timestamped `last -F` line:
	//   user  pts/0  Thu Oct 24 06:42:52 2024 - Thu Oct 24 07:02:48 2024 (00:19) 10.10.2.55
	//   user  pts/0  Thu Oct 24 07:42:57 2024   still logged in                  10.10.0.1
	lastFullLineRe = regexp.MustCompile(
		`^(\S+)\s+(\S+)\s+((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+[ 0-9]{1,2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}\s+[0-9]{4})(.*)$`,
	)
	lastBeginsRe = regexp.MustCompile(`^(?:wtmp|btmp|utmp)\s+begins\s+(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+`)
	lastDurRe    = regexp.MustCompile(`\(([0-9+]+:[0-9]{2})\)`)
	lastEndTSRe  = regexp.MustCompile(`^\s*-\s*((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+[ 0-9]{1,2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}\s+[0-9]{4})`)

	// `lastlog` line with timestamp:
	//   username   pts/0   10.10.2.55   Thu Oct 24 06:42:52 +0000 2024
	lastlogTSRe = regexp.MustCompile(
		`((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+[A-Z][a-z]{2}\s+[ 0-9]{1,2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}\s+(?:[+-][0-9]{4}|[A-Z]{2,5})\s+[0-9]{4})\s*$`,
	)
)

// stripCatScalePrefix removes a leading "<host>-<YYYYMMDD>-<HHMM>-" prefix from
// a lowercased basename if present and returns (host, strippedName, true).
func stripCatScalePrefix(base string) (string, string, bool) {
	m := catScalePrefixRe.FindStringSubmatch(base)
	if m == nil {
		return "", base, false
	}
	return m[1], m[4], true
}

func catScaleHostFromPath(relPath string) string {
	norm := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(relPath, `\`, "/"), "/"))
	host, _, ok := stripCatScalePrefix(path.Base(norm))
	if ok {
		return host
	}
	return ""
}

func looksLikeLastOutput(lines []string) bool {
	for i := 0; i < len(lines) && i < 16; i++ {
		if lastFullLineRe.MatchString(lines[i]) || lastBeginsRe.MatchString(lines[i]) {
			return true
		}
	}
	return false
}

func looksLikeLastlogHeader(line string) bool {
	fields := strings.Fields(line)
	return len(fields) >= 4 &&
		fields[0] == "Username" &&
		fields[1] == "Port" &&
		fields[2] == "From" &&
		fields[3] == "Latest"
}

func looksLikeSUIDList(lines []string) bool {
	if len(lines) == 0 {
		return false
	}
	checked := 0
	for i := 0; i < len(lines) && i < 12; i++ {
		l := strings.TrimSpace(lines[i])
		if l == "" {
			continue
		}
		if !strings.HasPrefix(l, "/") || strings.ContainsAny(l, " \t") {
			return false
		}
		checked++
	}
	return checked >= 1
}

// ---------- 6. last / lastb text output ----------

func parseLastOutput(text, sourcePath, host string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	lowBase := strings.ToLower(path.Base(strings.ReplaceAll(sourcePath, `\`, "/")))
	isBTMP := strings.Contains(lowBase, "btmp") || strings.Contains(lowBase, "lastb")
	liveSource := "last_wtmp"
	evType := model.EventLogonSuccess
	if isBTMP {
		liveSource = "last_btmp"
		evType = model.EventLogonFailure
	} else if strings.Contains(lowBase, "utmp") {
		liveSource = "last_utmp"
	}

	for idx, rl := range strings.Split(text, "\n") {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if trimmed == "" || lastBeginsRe.MatchString(trimmed) {
			continue
		}
		m := lastFullLineRe.FindStringSubmatch(trimmed)
		if m == nil {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		user := strings.TrimSpace(m[1])
		tty := strings.TrimSpace(m[2])
		startRaw := strings.TrimSpace(m[3])
		rest := strings.TrimSpace(m[4])

		// Skip system pseudo-entries (reboot, runlevel, shutdown).
		lowUser := strings.ToLower(user)
		if lowUser == "reboot" || lowUser == "runlevel" || lowUser == "shutdown" || lowUser == "wtmp" || lowUser == "btmp" || lowUser == "utmp" {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}

		ts, ok := parseLastTimestamp(startRaw)
		if !ok {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		var srcIP, logoutTS, duration string
		fields := strings.Fields(rest)
		if len(fields) > 0 {
			lastTok := fields[len(fields)-1]
			if ip := net.ParseIP(strings.Trim(lastTok, "[]")); ip != nil {
				if !ip.IsUnspecified() {
					srcIP = ip.String()
				}
			}
		}
		if em := lastEndTSRe.FindStringSubmatch(rest); em != nil {
			if endT, eok := parseLastTimestamp(em[1]); eok {
				logoutTS = endT.Format(time.RFC3339)
			}
		}
		if dm := lastDurRe.FindStringSubmatch(rest); dm != nil {
			duration = dm[1]
		}

		ref := "line:" + strconv.Itoa(lineNo)
		extra := map[string]string{
			"evidence_kind":   "live_response",
			"os":              "linux",
			"live_source":     liveSource,
			"tty":             tty,
			"timestamp_known": "true",
			"claim_note":      "Live-response Linux `last` login history text output; reflects utmp/wtmp/btmp session records captured at collection time.",
		}
		if srcIP != "" {
			extra["source_ip"] = srcIP
		}
		if logoutTS != "" {
			extra["logout_time"] = logoutTS
		}
		if duration != "" {
			extra["session_duration"] = duration
		}
		if strings.Contains(strings.ToLower(rest), "still logged in") {
			extra["session_state"] = "still_logged_in"
		}

		ev := model.Event{
			Timestamp:       ts,
			Host:            host,
			User:            user,
			EventType:       evType,
			FilePath:        sourcePath,
			NetworkSource:   srcIP,
			ArtifactType:    model.ArtifactLinuxLiveResponse,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.92,
			Extra:           extra,
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             clip(cmdsem.Redact(trimmed), maxRawBytes),
		})
		cov.RecordsRead++
		cov.Mapped++
	}

	out.Coverage = cov
	return out, nil
}

func parseLastTimestamp(s string) (time.Time, bool) {
	// Normalize multiple spaces (e.g., "Wed Oct  9 17:22:32 2024").
	clean := strings.Join(strings.Fields(s), " ")
	for _, layout := range []string{
		"Mon Jan 2 15:04:05 2006",
		"Mon Jan 2 15:04:05 -0700 2006",
		"Mon Jan 2 15:04:05 MST 2006",
	} {
		if ts, err := time.Parse(layout, clean); err == nil {
			return ts.UTC(), true
		}
	}
	return time.Time{}, false
}

// ---------- 7. lastlog text output ----------

func parseLastlogOutput(text, sourcePath, host string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	foundHead := false
	for idx, rl := range strings.Split(text, "\n") {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if trimmed == "" {
			continue
		}
		if !foundHead && looksLikeLastlogHeader(trimmed) {
			foundHead = true
			continue
		}
		if strings.Contains(trimmed, "**Never logged in**") {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		tm := lastlogTSRe.FindStringSubmatchIndex(trimmed)
		if tm == nil {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		tsRaw := strings.TrimSpace(trimmed[tm[2]:tm[3]])
		prefix := strings.TrimSpace(trimmed[:tm[0]])
		fields := strings.Fields(prefix)
		if len(fields) == 0 {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		ts, ok := parseLastTimestamp(tsRaw)
		if !ok {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		user := fields[0]
		var port, from string
		if len(fields) >= 2 {
			port = fields[1]
		}
		if len(fields) >= 3 {
			from = fields[2]
		}
		srcIP := ""
		if ip := net.ParseIP(strings.Trim(from, "[]")); ip != nil && !ip.IsUnspecified() {
			srcIP = ip.String()
		}

		ref := "line:" + strconv.Itoa(lineNo)
		extra := map[string]string{
			"evidence_kind":   "live_response",
			"os":              "linux",
			"live_source":     "lastlog",
			"timestamp_known": "true",
			"claim_note":      "Live-response Linux `lastlog` snapshot recording each account's most recent interactive login.",
		}
		if port != "" {
			extra["tty"] = port
		}
		if from != "" {
			extra["from_host"] = from
		}

		ev := model.Event{
			Timestamp:       ts,
			Host:            host,
			User:            user,
			EventType:       model.EventLinuxLastLog,
			FilePath:        sourcePath,
			NetworkSource:   srcIP,
			ArtifactType:    model.ArtifactLinuxLiveResponse,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.92,
			Extra:           extra,
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             clip(cmdsem.Redact(trimmed), maxRawBytes),
		})
		cov.RecordsRead++
		cov.Mapped++
	}

	out.Coverage = cov
	return out, nil
}

// ---------- 8. SUID / SGID inventory ----------

var suspiciousSUIDPrefixes = []string{
	"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/",
	"/var/www/", "/srv/", "/run/", "/opt/",
}

var dangerousSUIDBinaries = map[string]bool{
	"bash": true, "sh": true, "dash": true, "zsh": true, "ash": true, "ksh": true,
	"python": true, "python2": true, "python2.7": true, "python3": true,
	"perl": true, "ruby": true, "php": true, "lua": true, "node": true,
	"nc": true, "ncat": true, "netcat": true, "socat": true, "nmap": true,
	"vim": true, "vi": true, "nano": true, "less": true, "more": true,
	"find": true, "awk": true, "gawk": true, "mawk": true, "sed": true,
	"tar": true, "zip": true, "unzip": true, "curl": true, "wget": true,
	"gcc": true, "gdb": true, "strace": true, "env": true, "cp": true,
	"dd": true, "base64": true, "docker": true, "kubectl": true,
}

func classifySUIDAnomaly(p string) string {
	low := strings.ToLower(strings.TrimSpace(p))
	for _, pref := range suspiciousSUIDPrefixes {
		if strings.HasPrefix(low, pref) {
			return "writable_or_unusual_path"
		}
	}
	base := path.Base(low)
	if dangerousSUIDBinaries[base] || strings.HasPrefix(base, "python3.") {
		return "shell_or_gtfobin_suid"
	}
	return ""
}

func parseSUIDList(text, sourcePath, host string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	for idx, rl := range strings.Split(text, "\n") {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
			continue
		}
		anomaly := classifySUIDAnomaly(trimmed)
		if anomaly == "" {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		ref := "line:" + strconv.Itoa(lineNo)
		cleanPath := clip(cmdsem.Redact(trimmed), maxFieldLen)
		ev := model.Event{
			Host:            host,
			EventType:       model.EventLinuxLiveMetadata,
			FilePath:        cleanPath,
			ProcessName:     path.Base(cleanPath),
			ArtifactType:    model.ArtifactLinuxLiveResponse,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.92,
			Extra: map[string]string{
				"evidence_kind":   "live_response",
				"os":              "linux",
				"live_source":     "suid_inventory",
				"live_kind":       "suid_binary",
				"suid_anomaly":    anomaly,
				"source_file":     sourcePath,
				"timestamp_known": "false",
				"claim_note":      "Anomalous Linux SUID/SGID binary recorded in live-response inventory (user-writable/unusual directory or shell/interpreter with SUID bit set).",
			},
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             clip(cmdsem.Redact(trimmed), maxRawBytes),
		})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}
