package registry

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/regf"
)

// Shimcache (AppCompatCache) extraction from a SYSTEM hive.
//
// Windows stores the Application Compatibility Cache as a single REG_BINARY
// value named "AppCompatCache" under:
//
//	ControlSetNNN\Control\Session Manager\AppCompatCache
//
// This decoder implements the Windows 10 and Windows Server 2016/2019/2022/2025
// "10ts" format:
//
//	Header:
//	  offset 0  uint32  header size / entry start offset:
//	                    0x30 (48 bytes) on Windows 10 pre-1703 / Server 2016
//	                    0x34 (52 bytes) on Windows 10 1703+ / Server 2019/2022/2025
//
//	Repeated entries starting at offset == header size:
//	  +0   4 bytes  signature ("10ts")
//	  +4   4 bytes  unknown / flags (uint32 LE)
//	  +8   4 bytes  entry_data_size (uint32 LE; bytes following this 12-byte header)
//	  +12  2 bytes  path_byte_len (uint16 LE; byte length of UTF-16LE path)
//	       N bytes  UTF-16LE file path (N == path_byte_len)
//	       8 bytes  LastModified FILETIME (uint64 LE, 100 ns ticks since 1601 UTC)
//	       4 bytes  data_size (uint32 LE)
//	       M bytes  opaque data blob (M == data_size)
//
// Forensic semantics are deliberately narrow:
//   - Presence in AppCompatCache records that Windows observed the file path;
//     presence alone does not prove execution.
//   - The recorded timestamp is the file's NTFS LastModified time at
//     cache-write time, not an execution time.
//   - Process fields (ProcessName, ProcessPath, CommandLine, PID, PPID) and
//     User are always left empty.

const (
	shimcacheKeySuffix      = `\Control\Session Manager\AppCompatCache`
	shimcacheValueName      = "AppCompatCache"
	shimcacheHeaderSizeV1   = 0x30 // 48 bytes (Windows 10 pre-1703 / Server 2016)
	shimcacheHeaderSizeV2   = 0x34 // 52 bytes (Windows 10 1703+ / Server 2019/2022/2025)
	shimcacheEntryMagic     = "10ts"
	shimcacheEntryHeaderLen = 12 // 4B magic + 4B unknown/flags + 4B entry_data_size
	shimcacheEntryMinData   = 14 // 2B path_byte_len + 8B FILETIME + 4B data_size

	// Bounds prevent excessive memory allocation or CPU work on malformed or
	// adversarial blobs while easily accommodating real Windows Server hives
	// (default CacheMaxEntries is 1024).
	shimcacheMaxBlobBytes = 16 * 1024 * 1024
	shimcacheMaxPathBytes = 8192
	shimcacheMaxEntries   = 10000

	shimcacheEvidenceMeaning  = "Windows AppCompatCache recorded this file path; presence alone does not prove execution"
	shimcacheTimestampMeaning = "File LastModified timestamp from NTFS at cache-write time, not execution time"
)

type shimcacheEntry struct {
	Position       int
	Path           string
	LastModified   time.Time
	LastModifiedFT uint64
	Flags          uint32
	DataSize       uint32
}

type shimcacheDecodeResult struct {
	HeaderSize   uint32
	Entries      []shimcacheEntry
	Skipped      int
	Truncated    bool
	LimitReached bool
	Note         string
}

type shimcacheRead struct {
	Events       []model.Event
	Raw          []model.RawEvidence
	Skipped      int
	LimitReached bool
	Notes        []string
}

// annotate records rejection, truncation, and limit notes in parse coverage so
// malformed or unsupported AppCompatCache blobs are never silently dropped.
func (r shimcacheRead) annotate(out *parsers.ParseResult) {
	if r.Skipped == 0 && !r.LimitReached && len(r.Notes) == 0 {
		return
	}
	if out.Coverage == nil {
		out.Coverage = &model.ParseCoverage{}
	}
	for _, n := range r.Notes {
		out.Coverage.Notes = append(out.Coverage.Notes, truncate(n, 600))
	}
	if r.Skipped > 0 {
		out.Coverage.Notes = append(out.Coverage.Notes, truncate(
			fmt.Sprintf("shimcache: skipped %d malformed or empty AppCompatCache entry(s)", r.Skipped), 600))
	}
	if r.LimitReached {
		out.Coverage.LimitReached = true
	}
}

// shimcacheEvents extracts AppCompatCache entries from a SYSTEM hive.
//
// A non-SYSTEM hive or a SYSTEM hive without an AppCompatCache key returns no
// events and no error.
func (p Parser) shimcacheEvents(h *regf.Hive, hiveType HiveType, host string) shimcacheRead {
	if hiveType != HiveSystem {
		return shimcacheRead{}
	}
	cs, reason := selectedControlSet(h)
	if cs != "" {
		return p.shimcacheEventsInControlSet(h, cs, "selected", `SYSTEM\Select\Current`, host, shimcacheMaxEntries)
	}

	// Select\Current is missing or unusable. Scan the control sets present and
	// qualify each emitted entry as unresolved rather than guessing an active
	// control set.
	var combined shimcacheRead
	sets := controlSetNames(h)
	for _, set := range sets {
		budget := shimcacheMaxEntries - len(combined.Events)
		if budget <= 0 {
			combined.LimitReached = true
			combined.Notes = append(combined.Notes, fmt.Sprintf("shimcache: stopped at bounded entry limit (%d entries)", shimcacheMaxEntries))
			break
		}
		part := p.shimcacheEventsInControlSet(h, set, "unresolved", reason, host, budget)
		combined.Events = append(combined.Events, part.Events...)
		combined.Raw = append(combined.Raw, part.Raw...)
		combined.Skipped += part.Skipped
		combined.Notes = append(combined.Notes, part.Notes...)
		if part.LimitReached {
			combined.LimitReached = true
			break
		}
	}
	if len(combined.Events) > 0 {
		combined.Notes = append(combined.Notes, fmt.Sprintf(
			"shimcache: Select\\Current is unresolved (%s); records were read from the control sets present (%d scanned) and are qualified as unresolved, not as the active set",
			reason, len(sets)))
	}
	return combined
}

func (p Parser) shimcacheEventsInControlSet(h *regf.Hive, cs, csStatus, csBasis, host string, eventBudget int) shimcacheRead {
	var read shimcacheRead
	relKey := cs + shimcacheKeySuffix
	k, err := h.OpenKey(relKey)
	if err != nil {
		return read
	}
	rootedKey := rootedPath(HiveSystem, relKey)

	for _, v := range k.Values {
		if !strings.EqualFold(v.Name, shimcacheValueName) {
			continue
		}
		if v.Type != regf.RegBinary {
			read.Notes = append(read.Notes, fmt.Sprintf("shimcache: %s\\%s has type %s (expected REG_BINARY); skipped fail-closed", rootedKey, v.Name, v.TypeName()))
			continue
		}
		decoded := decodeShimcache10ts(v.Data, eventBudget-len(read.Events))
		read.Skipped += decoded.Skipped
		if decoded.Note != "" {
			read.Notes = append(read.Notes, decoded.Note)
		}
		if decoded.LimitReached {
			read.LimitReached = true
		}
		if len(decoded.Entries) == 0 {
			continue
		}
		sum := sha256.Sum256(v.Data)
		valueSHA256 := hex.EncodeToString(sum[:])
		for _, entry := range decoded.Entries {
			ev, raw := shimcacheEvent(entry, decoded.HeaderSize, k.LastWrite, rootedKey, v.Name, valueSHA256, cs, csStatus, csBasis, host)
			read.Events = append(read.Events, ev)
			read.Raw = append(read.Raw, raw)
		}
		if read.LimitReached {
			break
		}
	}
	return read
}

// decodeShimcache10ts parses a Windows 10 / Windows Server 2016/2019/2022/2025
// AppCompatCache ("10ts") binary blob with strict bounds checking.
//
// Any truncated, malformed, or out-of-bounds length stops decoding fail-closed
// without panicking or over-allocating.
func decodeShimcache10ts(data []byte, maxEntries int) shimcacheDecodeResult {
	if len(data) == 0 {
		return shimcacheDecodeResult{Note: "shimcache: AppCompatCache value is empty"}
	}
	if len(data) > shimcacheMaxBlobBytes {
		return shimcacheDecodeResult{
			Note: fmt.Sprintf("shimcache: AppCompatCache value (%d bytes) exceeds bounded limit (%d bytes); rejected fail-closed", len(data), shimcacheMaxBlobBytes),
		}
	}
	if len(data) < shimcacheHeaderSizeV1 {
		return shimcacheDecodeResult{
			Truncated: true,
			Note:      fmt.Sprintf("shimcache: AppCompatCache header truncated (%d bytes, minimum %d); rejected fail-closed", len(data), shimcacheHeaderSizeV1),
		}
	}

	headerSize := binary.LittleEndian.Uint32(data[0:4])
	if headerSize != shimcacheHeaderSizeV1 && headerSize != shimcacheHeaderSizeV2 {
		return shimcacheDecodeResult{
			HeaderSize: headerSize,
			Note:       fmt.Sprintf("shimcache: unsupported AppCompatCache header size/signature 0x%08x (expected 0x30 or 0x34 for Windows 10/Server 2016+ 10ts format)", headerSize),
		}
	}
	if len(data) < int(headerSize) {
		return shimcacheDecodeResult{
			HeaderSize: headerSize,
			Truncated:  true,
			Note:       fmt.Sprintf("shimcache: AppCompatCache header truncated (%d bytes, header declares %d); rejected fail-closed", len(data), headerSize),
		}
	}

	limit := maxEntries
	if limit <= 0 || limit > shimcacheMaxEntries {
		limit = shimcacheMaxEntries
	}

	res := shimcacheDecodeResult{HeaderSize: headerSize}
	offset := int(headerSize)
	position := 0

	for offset < len(data) {
		if len(res.Entries) >= limit {
			res.LimitReached = true
			res.Note = fmt.Sprintf("shimcache: stopped at bounded entry limit (%d entries)", limit)
			break
		}
		if len(data)-offset < shimcacheEntryHeaderLen {
			res.Truncated = true
			res.Note = fmt.Sprintf("shimcache: truncated entry header at byte offset %d (%d bytes remaining); stopped fail-closed", offset, len(data)-offset)
			break
		}
		if string(data[offset:offset+4]) != shimcacheEntryMagic {
			res.Truncated = true
			res.Note = fmt.Sprintf("shimcache: unexpected entry signature 0x%x at byte offset %d (expected 10ts); stopped fail-closed", data[offset:offset+4], offset)
			break
		}

		flags := binary.LittleEndian.Uint32(data[offset+4 : offset+8])
		entryDataSize := binary.LittleEndian.Uint32(data[offset+8 : offset+12])
		if entryDataSize < shimcacheEntryMinData {
			res.Truncated = true
			res.Note = fmt.Sprintf("shimcache: corrupt entry_data_size %d at byte offset %d (minimum %d); stopped fail-closed", entryDataSize, offset, shimcacheEntryMinData)
			break
		}

		payloadStart := offset + shimcacheEntryHeaderLen
		if uint64(entryDataSize) > uint64(len(data)-payloadStart) {
			res.Truncated = true
			res.Note = fmt.Sprintf("shimcache: entry_data_size %d exceeds remaining %d bytes at byte offset %d; stopped fail-closed", entryDataSize, len(data)-payloadStart, offset)
			break
		}
		payload := data[payloadStart : payloadStart+int(entryDataSize)]

		pathByteLen := int(binary.LittleEndian.Uint16(payload[0:2]))
		if pathByteLen%2 != 0 {
			res.Truncated = true
			res.Note = fmt.Sprintf("shimcache: odd UTF-16LE path_byte_len %d at byte offset %d; stopped fail-closed", pathByteLen, offset)
			break
		}
		if pathByteLen > shimcacheMaxPathBytes {
			res.Truncated = true
			res.Note = fmt.Sprintf("shimcache: path_byte_len %d exceeds bounded limit (%d) at byte offset %d; stopped fail-closed", pathByteLen, shimcacheMaxPathBytes, offset)
			break
		}
		if 2+pathByteLen+8+4 > len(payload) {
			res.Truncated = true
			res.Note = fmt.Sprintf("shimcache: path_byte_len %d overflows entry_data_size %d at byte offset %d; stopped fail-closed", pathByteLen, entryDataSize, offset)
			break
		}

		ftOffset := 2 + pathByteLen
		lastModFT := binary.LittleEndian.Uint64(payload[ftOffset : ftOffset+8])
		dataSize := binary.LittleEndian.Uint32(payload[ftOffset+8 : ftOffset+12])
		blobAvail := len(payload) - (ftOffset + 12)
		if uint64(dataSize) > uint64(blobAvail) {
			res.Truncated = true
			res.Note = fmt.Sprintf("shimcache: data_size %d exceeds remaining entry payload %d at byte offset %d; stopped fail-closed", dataSize, blobAvail, offset)
			break
		}

		// Advance offset unconditionally before any entry-level skip so every
		// iteration makes strictly positive progress.
		offset = payloadStart + int(entryDataSize)

		decodedPath := decodeUTF16LE(payload[2 : 2+pathByteLen])
		if strings.TrimSpace(decodedPath) == "" {
			res.Skipped++
			position++
			continue
		}

		var lastMod time.Time
		if lastModFT != 0 {
			ts, ok := filetimeUTC(lastModFT)
			if !ok {
				res.Skipped++
				position++
				continue
			}
			lastMod = ts
		}

		res.Entries = append(res.Entries, shimcacheEntry{
			Position:       position,
			Path:           decodedPath,
			LastModified:   lastMod,
			LastModifiedFT: lastModFT,
			Flags:          flags,
			DataSize:       dataSize,
		})
		position++
	}

	return res
}

// decodeUTF16LE decodes a bounded little-endian UTF-16 byte slice, stopping at
// the first NUL code unit if present.
func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u16 := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		v := binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return string(utf16.Decode(u16))
}

func shimcacheEvent(entry shimcacheEntry, headerSize uint32, keyLastWrite time.Time, rootedKey, valueName, valueSHA256, cs, csStatus, csBasis, host string) (model.Event, model.RawEvidence) {
	valuePath := rootedKey + `\` + valueName
	lastModStr := ""
	if !entry.LastModified.IsZero() {
		lastModStr = entry.LastModified.UTC().Format("2006-01-02T15:04:05Z")
	}

	extra := map[string]string{
		"artifact_class":               "shimcache",
		"cache_position":               strconv.Itoa(entry.Position),
		"control_set":                  cs,
		"file_path":                    entry.Path,
		"last_modified_utc":            lastModStr,
		"evidence_meaning":             shimcacheEvidenceMeaning,
		"timestamp_meaning":            shimcacheTimestampMeaning,
		"shimcache_format":             shimcacheEntryMagic,
		"shimcache_header_size":        fmt.Sprintf("0x%x", headerSize),
		"shimcache_control_set_status": csStatus,
		"shimcache_control_set_basis":  csBasis,
		"shimcache_data_size":          strconv.FormatUint(uint64(entry.DataSize), 10),
		"registry_hive":                string(HiveSystem),
		"registry_hive_type":           string(HiveSystem),
		"registry_key":                 rootedKey,
		"registry_value_name":          valueName,
		"registry_value_sha256":        valueSHA256,
		"registry_last_write":          keyLastWrite.UTC().Format("2006-01-02T15:04:05Z"),
	}

	var ts time.Time
	if !entry.LastModified.IsZero() {
		ts = entry.LastModified.UTC()
	}

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		EventType:       model.EventShimcacheEntry,
		FilePath:        entry.Path,
		RegistryPath:    valuePath,
		ArtifactType:    model.ArtifactShimcache,
		Parser:          parserName,
		Confidence:      0.9,
		SourceReference: fmt.Sprintf("shimcache:%s#%d", valuePath, entry.Position),
		Extra:           extra,
	}

	rawJSON, _ := json.Marshal(map[string]any{
		"hive_type":              string(HiveSystem),
		"key_path":               rootedKey,
		"value_name":             valueName,
		"value_sha256":           valueSHA256,
		"control_set":            cs,
		"control_set_status":     csStatus,
		"control_set_basis":      csBasis,
		"format":                 shimcacheEntryMagic,
		"header_size":            fmt.Sprintf("0x%x", headerSize),
		"cache_position":         entry.Position,
		"file_path":              entry.Path,
		"last_modified_utc":      lastModStr,
		"last_modified_filetime": strconv.FormatUint(entry.LastModifiedFT, 10),
		"flags":                  entry.Flags,
		"data_size":              entry.DataSize,
		"key_last_write":         keyLastWrite.UTC(),
	})
	return ev, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)}
}
