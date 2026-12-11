package macosunifiedlog

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pierrec/lz4/v4"

	"tracefall/internal/model"
)

const (
	maxTraceV3ChunkBytes      = 4 << 20 // 4 MiB per compressed 0x600d chunk
	maxTraceV3DecompBytes     = 4 << 20 // 4 MiB per decompressed bv41 block
	maxTraceV3ExtractedEvents = 2000    // bounded high-signal security records per .tracev3 file
	maxTraceV3StringLen       = 1024
)

var (
	reTraceV3SudoLine    = regexp.MustCompile(`(?i)(?:^|\b)(?:TTY=[^\s;]+\s*;\s*)?PWD=([^\r\n;]+?)\s*;\s*USER=([^\s;]+)\s*;\s*COMMAND=(.+)$`)
	reTraceV3HighSignal  = regexp.MustCompile(`(?i)(?:COMMAND=|TCCDProcess|kTCCService|AppTranslocation|sysadminctl|MMDeleteUserAccount|MMCreateUserAccount|dscl\b|OSLaunchdJob|LaunchDaemons|LaunchAgents|Gatekeeper|XProtect|System Policy|com\.apple\.security|sshd(?:\[|:|\s)|sudo(?:\[|:|\s)|AuthorizationExecuteWithPrivileges|quarantine|com\.apple\.quarantine|screen\s*sharing|screensharingd|RemoteManagement|ARDAgent|dseditgroup|security\s+(?:add-trusted-cert|dump-keychain|find-generic-password)|osascript|curl\s+http|wget\s+http)`)
	reTraceV3PathOrToken = regexp.MustCompile(`^/[A-Za-z0-9._/@ -]{3,}$`)
)

// decompressTraceV3BV41 decodes one or more Apple bv41 LZ4 blocks inside a
// 0x600d chunk_data payload. Non-bv41 payloads return (nil, false).
func decompressTraceV3BV41(chunk []byte) ([]byte, bool) {
	if len(chunk) < 12 {
		return nil, false
	}
	pos := bytes.Index(chunk[:minInt(len(chunk), 32)], []byte("bv41"))
	if pos < 0 {
		return nil, false
	}
	var out []byte
	for pos+4 <= len(chunk) {
		magic := string(chunk[pos : pos+4])
		if magic == "bv4$" {
			break
		}
		if magic == "bv4-" {
			// Uncompressed block: 4-byte size follows.
			if pos+8 > len(chunk) {
				break
			}
			rawSz := int(binary.LittleEndian.Uint32(chunk[pos+4 : pos+8]))
			pos += 8
			if rawSz <= 0 || rawSz > maxTraceV3DecompBytes || pos+rawSz > len(chunk) {
				break
			}
			if len(out)+rawSz > maxTraceV3DecompBytes*2 {
				break
			}
			out = append(out, chunk[pos:pos+rawSz]...)
			pos += rawSz
			continue
		}
		if magic != "bv41" {
			break
		}
		if pos+12 > len(chunk) {
			break
		}
		uncompSz := int(binary.LittleEndian.Uint32(chunk[pos+4 : pos+8]))
		compSz := int(binary.LittleEndian.Uint32(chunk[pos+8 : pos+12]))
		pos += 12
		if uncompSz <= 0 || uncompSz > maxTraceV3DecompBytes || compSz <= 0 || pos+compSz > len(chunk) {
			break
		}
		if len(out)+uncompSz > maxTraceV3DecompBytes*2 {
			break
		}
		dst := make([]byte, uncompSz)
		n, err := lz4.UncompressBlock(chunk[pos:pos+compSz], dst)
		if err != nil || n <= 0 {
			break
		}
		out = append(out, dst[:n]...)
		pos += compSz
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

// computeTraceV3UTC converts a Mach continuous-time tick into UTC using the
// .tracev3 header wall-clock anchor and mach_timebase_info (numer/denom).
func computeTraceV3UTC(meta traceV3HeaderMeta, ct uint64) time.Time {
	if meta.WallClockUTC.IsZero() || ct == 0 || meta.ContinuousTime == 0 {
		return time.Time{}
	}
	numer := uint64(meta.TimebaseNumer)
	denom := uint64(meta.TimebaseDenom)
	if numer == 0 || denom == 0 {
		numer, denom = 1, 1
	}

	var diff uint64
	neg := false
	if ct >= meta.ContinuousTime {
		diff = ct - meta.ContinuousTime
	} else {
		diff = meta.ContinuousTime - ct
		neg = true
	}

	// Guard against bogus deltas (> 10 years) caused by corrupted ticks.
	// Use big.Int to avoid uint64 overflow when multiplying diff * numer.
	nsBig := new(big.Int).SetUint64(diff)
	nsBig.Mul(nsBig, new(big.Int).SetUint64(numer))
	nsBig.Div(nsBig, new(big.Int).SetUint64(denom))
	const maxTenYearsNS = int64(10 * 366 * 24 * time.Hour)
	if !nsBig.IsInt64() || nsBig.Int64() > maxTenYearsNS {
		return time.Time{}
	}
	delta := time.Duration(nsBig.Int64())
	if neg {
		return meta.WallClockUTC.Add(-delta).UTC()
	}
	return meta.WallClockUTC.Add(delta).UTC()
}

// extractTraceV3ChunkRecords parses decompressed 0x600d subchunks (0x6001
// Firehose v2 and 0x6002 Simpledump) and appends high-signal security/forensic
// records into outEvents/outRaw up to remainingCap.
func extractTraceV3ChunkRecords(
	decomp []byte,
	meta traceV3HeaderMeta,
	normRelPath string,
	chunkIdx int,
	remainingCap int,
	seenDedup map[string]struct{},
	seq *int,
) (events []model.Event, raw []model.RawEvidence) {
	if remainingCap <= 0 || len(decomp) < 16 {
		return nil, nil
	}

	pos := 0
	for pos+16 <= len(decomp) && len(events) < remainingCap {
		subTag := binary.LittleEndian.Uint32(decomp[pos : pos+4])
		subSize := binary.LittleEndian.Uint64(decomp[pos+8 : pos+16])
		pos += 16
		if subSize == 0 || subSize > uint64(len(decomp)-pos) {
			break
		}
		body := decomp[pos : pos+int(subSize)]
		pos += int(subSize)
		if rem := pos % 8; rem != 0 {
			pos += 8 - rem
		}

		switch subTag {
		case traceV3TagSimpleDump: // 0x6001 Firehose v2 subchunk
			evs, raws := parseTraceV3FirehoseSubchunk(body, meta, normRelPath, chunkIdx, remainingCap-len(events), seenDedup, seq)
			events = append(events, evs...)
			raw = append(raw, raws...)
		case traceV3TagStateDump: // 0x6002 Simpledump subchunk
			evs, raws := parseTraceV3SimpleDumpSubchunk(body, meta, normRelPath, chunkIdx, remainingCap-len(events), seenDedup, seq)
			events = append(events, evs...)
			raw = append(raw, raws...)
		}
	}
	return events, raw
}

// parseTraceV3FirehoseSubchunk inspects an Apple 0x6001 Firehose v2 subchunk.
// Layout:
//
//	[0:8]   proc_id_hi (u64)
//	[8:16]  proc_id_lo (u64)
//	[16:18] chunk_len (u16, tracepoint section ends at 16 + chunk_len)
//	[18:20] priv_off (u16)
//	[20:24] flags (u32)
//	[24:32] base_ct (u64 continuous time)
//	[32..16+chunk_len] tracepoints (each 24-byte header + dsize payload, 8B aligned)
//	[16+chunk_len..]   private strings table (NUL-terminated UTF-8 strings)
func parseTraceV3FirehoseSubchunk(
	body []byte,
	meta traceV3HeaderMeta,
	normRelPath string,
	chunkIdx int,
	capLeft int,
	seenDedup map[string]struct{},
	seq *int,
) (events []model.Event, raw []model.RawEvidence) {
	if len(body) < 32 || capLeft <= 0 {
		return nil, nil
	}
	procPID := int64(binary.LittleEndian.Uint32(body[8:12]))
	chunkLen := int(binary.LittleEndian.Uint16(body[16:18]))
	baseCT := binary.LittleEndian.Uint64(body[24:32])
	baseTS := computeTraceV3UTC(meta, baseCT)

	tpEnd := 16 + chunkLen
	if tpEnd < 32 || tpEnd > len(body) {
		tpEnd = len(body)
	}

	// Track the latest tracepoint timestamp so private-area strings that have
	// no inline timestamp fall back to the subchunk's continuous-time window.
	lastTPTS := baseTS
	tpOff := 32
	for tpOff+24 <= tpEnd && len(events) < capLeft {
		dsize := int(binary.LittleEndian.Uint16(body[tpOff+22 : tpOff+24]))
		if tpOff+24+dsize > tpEnd {
			break
		}
		ctLo := uint64(binary.LittleEndian.Uint32(body[tpOff+16 : tpOff+20]))
		ctHi := uint64(binary.LittleEndian.Uint16(body[tpOff+20 : tpOff+22]))
		ct := baseCT + (ctLo | (ctHi << 32))
		ts := computeTraceV3UTC(meta, ct)
		if !ts.IsZero() {
			lastTPTS = ts
		} else {
			ts = baseTS
		}

		payload := body[tpOff+24 : tpOff+24+dsize]
		if len(payload) >= 8 {
			for _, s := range extractTraceV3PrintableStrings(payload) {
				if len(events) >= capLeft {
					break
				}
				if ev, r, ok := buildTraceV3RecordEvent(s, ts, procPID, "firehose", normRelPath, chunkIdx, seenDedup, seq); ok {
					events = append(events, ev)
					raw = append(raw, r)
				}
			}
		}

		step := 24 + dsize
		if rem := step % 8; rem != 0 {
			step += 8 - rem
		}
		if step <= 0 {
			break
		}
		tpOff += step
	}

	// Scan the private string area (after 16 + chunk_len), which holds sudo
	// command lines, TCCD grants, Gatekeeper/AppTranslocation paths, and
	// sysadminctl/account strings referenced by Firehose tracepoints.
	if tpEnd < len(body) && len(events) < capLeft {
		privTS := baseTS
		if privTS.IsZero() {
			privTS = lastTPTS
		}
		for _, s := range extractTraceV3PrintableStrings(body[tpEnd:]) {
			if len(events) >= capLeft {
				break
			}
			if ev, r, ok := buildTraceV3RecordEvent(s, privTS, procPID, "firehose_private", normRelPath, chunkIdx, seenDedup, seq); ok {
				events = append(events, ev)
				raw = append(raw, r)
			}
		}
	}

	return events, raw
}

// parseTraceV3SimpleDumpSubchunk inspects an Apple 0x6002 Simpledump subchunk.
// Layout: [0:8] proc_id_hi, [8:16] proc_id_lo, [16:24] ct (u64), followed by
// fixed header fields and NUL-terminated sender/subsystem/message strings.
func parseTraceV3SimpleDumpSubchunk(
	body []byte,
	meta traceV3HeaderMeta,
	normRelPath string,
	chunkIdx int,
	capLeft int,
	seenDedup map[string]struct{},
	seq *int,
) (events []model.Event, raw []model.RawEvidence) {
	if len(body) < 40 || capLeft <= 0 {
		return nil, nil
	}
	procPID := int64(binary.LittleEndian.Uint32(body[8:12]))
	ct := binary.LittleEndian.Uint64(body[16:24])
	ts := computeTraceV3UTC(meta, ct)
	if ts.IsZero() {
		ts = meta.WallClockUTC
	}

	for _, s := range extractTraceV3PrintableStrings(body[32:]) {
		if len(events) >= capLeft {
			break
		}
		if ev, r, ok := buildTraceV3RecordEvent(s, ts, procPID, "simpledump", normRelPath, chunkIdx, seenDedup, seq); ok {
			events = append(events, ev)
			raw = append(raw, r)
		}
	}
	return events, raw
}

func extractTraceV3PrintableStrings(b []byte) []string {
	var out []string
	start := -1
	for i, c := range b {
		isPrintable := (c >= 0x20 && c <= 0x7e) || c == '\t'
		if isPrintable {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			if i-start >= 10 {
				s := strings.TrimSpace(string(b[start:i]))
				if len(s) >= 10 {
					out = append(out, clipUTF8(s, maxTraceV3StringLen))
				}
			}
			start = -1
		}
	}
	if start >= 0 && len(b)-start >= 10 {
		s := strings.TrimSpace(string(b[start:]))
		if len(s) >= 10 {
			out = append(out, clipUTF8(s, maxTraceV3StringLen))
		}
	}
	return out
}

func buildTraceV3RecordEvent(
	rawStr string,
	ts time.Time,
	pid int64,
	subchunkKind string,
	normRelPath string,
	chunkIdx int,
	seenDedup map[string]struct{},
	seq *int,
) (model.Event, model.RawEvidence, bool) {
	if !reTraceV3HighSignal.MatchString(rawStr) {
		return model.Event{}, model.RawEvidence{}, false
	}
	// Reject bare filesystem paths that merely contain a keyword without context
	// (e.g. a lone "/System/Library/LaunchDaemons" string table fragment).
	if reTraceV3PathOrToken.MatchString(rawStr) && !strings.Contains(strings.ToLower(rawStr), "apptranslocation") {
		return model.Event{}, model.RawEvidence{}, false
	}

	redacted := redactStringSecrets(rawStr)
	dedupKey := ts.Truncate(time.Second).Format(time.RFC3339) + "|" + redacted
	if _, dup := seenDedup[dedupKey]; dup {
		return model.Event{}, model.RawEvidence{}, false
	}
	seenDedup[dedupKey] = struct{}{}

	*seq++
	ref := fmt.Sprintf("tracev3:chunk:%d:rec:%d", chunkIdx, *seq)
	evType := eventMacOSUnifiedLogEntry
	procName := ""
	user := ""
	cmdLine := ""

	extra := map[string]string{
		"log_format":    "tracev3_" + subchunkKind,
		"subchunk_kind": subchunkKind,
		"chunk_index":   strconv.Itoa(chunkIdx),
		"message":       clipUTF8(redacted, maxMessageLen),
	}

	if m := reTraceV3SudoLine.FindStringSubmatch(redacted); m != nil {
		evType = model.EventSudoCommand
		procName = "sudo"
		extra["working_dir"] = strings.TrimSpace(m[1])
		extra["target_user"] = strings.TrimSpace(m[2])
		cmdLine = strings.TrimSpace(m[3])
		if u := extractUser(nil, "sudo", redacted); u != "" {
			user = u
		}
		extra["security_domain"] = "privilege_escalation"
	} else {
		low := strings.ToLower(redacted)
		switch {
		case strings.Contains(low, "tccdprocess") || strings.Contains(low, "ktccservice"):
			procName = "tccd"
			extra["security_domain"] = "tcc_privacy"
		case strings.Contains(low, "apptranslocation") || strings.Contains(low, "gatekeeper") || strings.Contains(low, "xprotect") || strings.Contains(low, "system policy"):
			extra["security_domain"] = "gatekeeper_execution"
		case strings.Contains(low, "sysadminctl") || strings.Contains(low, "mmdeleteuseraccount") || strings.Contains(low, "mmcreateuseraccount") || strings.Contains(low, "dseditgroup"):
			extra["security_domain"] = "account_management"
		case strings.Contains(low, "oslaunchdjob") || strings.Contains(low, "launchdaemons") || strings.Contains(low, "launchagents"):
			extra["security_domain"] = "launchd_persistence"
		case strings.Contains(low, "sshd"):
			procName = "sshd"
			extra["security_domain"] = "ssh_access"
		case strings.Contains(low, "screensharing") || strings.Contains(low, "ardagent") || strings.Contains(low, "remotemanagement"):
			extra["security_domain"] = "remote_access"
		default:
			extra["security_domain"] = "security_telemetry"
		}
		if u := extractUser(nil, procName, redacted); u != "" {
			user = u
		}
	}

	if ip := extractRemoteIP(redacted); ip != "" {
		extra["remote_ip"] = ip
	}
	extra["claim_note"] = "Extracted from compressed macOS .tracev3 " + subchunkKind + " subchunk (LZ4 bv41); full format-string expansion remains available via Apple 'log show --style ndjson' or Mandiant macos-UnifiedLogs."

	ev := model.Event{
		Timestamp:       ts,
		EventType:       evType,
		Provider:        providerMacOSUnifiedLog,
		User:            user,
		ProcessName:     procName,
		CommandLine:     clipUTF8(cmdLine, maxFieldLen),
		FilePath:        normRelPath,
		ArtifactType:    artifactMacOSUnifiedLog,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      0.85,
		Extra:           extra,
	}
	if pid > 0 && pid < 1_000_000 {
		ev.PID = pid
	}

	rawObj := map[string]any{
		"log_format":    "tracev3_" + subchunkKind,
		"chunk_index":   chunkIdx,
		"subchunk_kind": subchunkKind,
		"message":       clipUTF8(redacted, maxMessageLen),
	}
	if !ts.IsZero() {
		rawObj["timestamp_utc"] = ts.Format(time.RFC3339Nano)
	}
	if pid > 0 && pid < 1_000_000 {
		rawObj["pid"] = pid
	}
	if cmdLine != "" {
		rawObj["command_line"] = clipUTF8(cmdLine, maxFieldLen)
	}
	rawBytes, _ := json.Marshal(rawObj)

	return ev, model.RawEvidence{
		SourceReference: ref,
		Raw:             clipUTF8(string(rawBytes), maxRawBytes),
	}, true
}
