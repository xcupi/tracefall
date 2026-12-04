// Package dedup parses Windows Server Data Deduplication forensic artifacts
// stored under System Volume Information\Dedup:
//
//   - Settings / configuration XML: dedupConfig.*.xml (volume exclusions,
//     excluded extensions, excluded folders, minimum file age, policy flags)
//   - Statistics & optimization state XML: dedupStatistics.xml,
//     chunkStoreStatistics.xml, optimizationState.xml
//   - ChunkStore binary containers: ChunkStore\{GUID}.ddp\Stream\*.ccc and
//     Data\*.ccc (Cthr container headers, Ckhr chunk headers, and Smap stream
//     map metadata, parsed safely with strict bounds checks)
package dedup

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// ParserName identifies this parser and its version for provenance.
	ParserName = "windows_dedup@1"

	// ArtifactWindowsDedup is the artifact type string emitted by this parser.
	ArtifactWindowsDedup = "windows_dedup"

	// Event types emitted by this parser.
	EventDedupConfig     = "windows_dedup_config"
	EventDedupStatistics = "windows_dedup_statistics"
	EventDedupContainer  = "windows_dedup_container"

	maxXMLBytes        = 8 << 20  // 8 MiB ceiling for XML config/stats files
	maxCCCScanBytes    = 32 << 20 // 32 MiB bounded scan ceiling for .ccc containers
	maxSampledChunks   = 64
	maxChunkScanCount  = 50_000
	ckhrMinHeaderBytes = 24
	smapMinHeaderBytes = 16
)

var (
	magicCthr = []byte("Cthr")
	magicCkhr = []byte("Ckhr")
	magicSmap = []byte("Smap")

	chunkStoreGUIDRe = regexp.MustCompile(`(?i)\{?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\}?\.ddp`)
)

// ErrInvalidDedupArtifact indicates a file does not match any supported Windows
// Server Data Deduplication XML or ChunkStore container format.
var ErrInvalidDedupArtifact = errors.New("windows_dedup: unrecognized or malformed deduplication artifact")

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = (*Parser)(nil)
	_ parsers.ContextualParser = (*Parser)(nil)
	_ parsers.ContentConfirmer = (*Parser)(nil)
)

// New returns a new Windows Server Data Deduplication parser instance.
func New() *Parser { return &Parser{} }

func (*Parser) Name() string         { return ParserName }
func (*Parser) ArtifactType() string { return ArtifactWindowsDedup }

type dedupFileKind int

const (
	kindUnknown dedupFileKind = iota
	kindConfigXML
	kindDedupStatsXML
	kindChunkStoreStatsXML
	kindOptimizationStateXML
	kindChunkContainerCCC
)

func classifyPath(relPath string) dedupFileKind {
	norm := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(relPath, `\`, "/"), "/"))
	if norm == "" {
		return kindUnknown
	}
	base := path.Base(norm)
	p := "/" + norm

	if (strings.HasPrefix(base, "dedupconfig.") || base == "dedupconfig.xml") && strings.HasSuffix(base, ".xml") {
		return kindConfigXML
	}
	switch base {
	case "dedupstatistics.xml":
		return kindDedupStatsXML
	case "chunkstorestatistics.xml":
		return kindChunkStoreStatsXML
	case "optimizationstate.xml":
		return kindOptimizationStateXML
	}
	if strings.HasSuffix(base, ".ccc") {
		if strings.Contains(p, "/chunkstore/") || strings.Contains(p, "/dedup/") ||
			(strings.Contains(p, ".ddp/") && (strings.Contains(p, "/stream/") || strings.Contains(p, "/data/"))) {
			return kindChunkContainerCCC
		}
	}
	return kindUnknown
}

// Detect matches Windows Server Data Deduplication config/statistics XML files
// and ChunkStore Stream/Data .ccc container files.
func (*Parser) Detect(relPath string) bool {
	return classifyPath(relPath) != kindUnknown
}

// ConfirmContent verifies that a name-matched file begins with plausible XML
// (UTF-8 or UTF-16) or ChunkStore binary container signatures (Cthr/Ckhr/Smap).
func (*Parser) ConfirmContent(header []byte) bool {
	if len(header) < 4 {
		return false
	}
	if bytes.HasPrefix(header, magicCthr) || bytes.Contains(header, magicCkhr) || bytes.Contains(header, magicSmap) {
		return true
	}
	decoded := decodeXMLBytes(header)
	trimmed := bytes.TrimSpace(decoded)
	return bytes.HasPrefix(trimmed, []byte("<"))
}

func (p *Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p *Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = absPath
	}
	kind := classifyPath(evPath)
	if kind == kindUnknown {
		kind = classifyPath(absPath)
	}
	if kind == kindUnknown {
		// Sniff bytes as a fallback when parsed standalone by an unrecognized path.
		f, err := os.Open(absPath)
		if err != nil {
			return parsers.ParseResult{}, err
		}
		head := make([]byte, 512)
		n, _ := f.Read(head)
		_ = f.Close()
		head = head[:n]
		if bytes.HasPrefix(head, magicCthr) || bytes.Contains(head, magicCkhr) || bytes.Contains(head, magicSmap) {
			kind = kindChunkContainerCCC
		} else if bytes.HasPrefix(bytes.TrimSpace(decodeXMLBytes(head)), []byte("<")) {
			kind = kindConfigXML
		} else {
			return parsers.ParseResult{}, ErrInvalidDedupArtifact
		}
	}

	switch kind {
	case kindConfigXML:
		return p.parseConfigXML(absPath, evPath)
	case kindDedupStatsXML:
		return p.parseStatsXML(absPath, evPath, "dedup_statistics")
	case kindChunkStoreStatsXML:
		return p.parseStatsXML(absPath, evPath, "chunk_store_statistics")
	case kindOptimizationStateXML:
		return p.parseStatsXML(absPath, evPath, "optimization_state")
	case kindChunkContainerCCC:
		return p.parseCCCContainer(absPath, evPath)
	default:
		return parsers.ParseResult{}, ErrInvalidDedupArtifact
	}
}

func readBoundedFile(absPath string, maxBytes int64) ([]byte, int64, bool, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, 0, false, err
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, st.Size(), false, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, st.Size(), false, err
	}
	return data, st.Size(), st.Size() > maxBytes, nil
}

// xmlKV holds flattened element/attribute values collected from a dedup XML file.
type xmlKV struct {
	rootName string
	scalars  map[string]string   // lowercased field name -> first non-empty scalar
	lists    map[string][]string // lowercased container name -> ordered list values
}

func parseGenericXML(raw []byte) (xmlKV, error) {
	utf8Data := decodeXMLBytes(raw)
	dec := xml.NewDecoder(bytes.NewReader(utf8Data))
	dec.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }

	res := xmlKV{
		scalars: map[string]string{},
		lists:   map[string][]string{},
	}
	var stack []string
	var textBuf strings.Builder

	addScalar := func(k, v string) {
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if k == "" || v == "" {
			return
		}
		if _, exists := res.scalars[k]; !exists {
			res.scalars[k] = v
		}
	}
	addListItem := func(container, v string) {
		container = strings.ToLower(strings.TrimSpace(container))
		v = strings.TrimSpace(v)
		if container == "" || v == "" {
			return
		}
		res.lists[container] = append(res.lists[container], v)
	}

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return xmlKV{}, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.TrimSpace(t.Name.Local)
			if res.rootName == "" {
				res.rootName = name
			}
			stack = append(stack, name)
			textBuf.Reset()
			for _, attr := range t.Attr {
				addScalar(attr.Name.Local, attr.Value)
				// Also record parent-qualified attribute key (e.g. policy.nocompress).
				addScalar(name+"."+attr.Name.Local, attr.Value)
			}
		case xml.CharData:
			textBuf.Write(t)
		case xml.EndElement:
			val := strings.TrimSpace(textBuf.String())
			if len(stack) > 0 {
				cur := stack[len(stack)-1]
				if val != "" {
					addScalar(cur, val)
					// If nested inside a known list container (e.g. <ExcludeFolders><Folder>...</Folder></ExcludeFolders>),
					// collect the item under the parent list key too.
					if len(stack) >= 2 {
						parent := strings.ToLower(stack[len(stack)-2])
						if isListContainerName(parent) {
							addListItem(parent, val)
						}
					}
					if isListContainerName(strings.ToLower(cur)) {
						for _, part := range splitListValue(val) {
							addListItem(cur, part)
						}
					}
				}
				stack = stack[:len(stack)-1]
			}
			textBuf.Reset()
		}
	}
	if res.rootName == "" {
		return xmlKV{}, ErrInvalidDedupArtifact
	}
	return res, nil
}

func isListContainerName(lower string) bool {
	switch lower {
	case "excludefileextensions", "excludefileextensionsdefault",
		"excludefolders", "nocompressionfiletypes",
		"exclude_file_extensions", "exclude_folders":
		return true
	}
	return false
}

func splitListValue(s string) []string {
	raw := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func (kv xmlKV) getList(keys ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, k := range keys {
		kl := strings.ToLower(k)
		for _, item := range kv.lists[kl] {
			if !seen[item] {
				seen[item] = true
				out = append(out, item)
			}
		}
		if s := kv.scalars[kl]; s != "" {
			for _, item := range splitListValue(s) {
				if !seen[item] {
					seen[item] = true
					out = append(out, item)
				}
			}
		}
	}
	return out
}

func (kv xmlKV) getFirst(keys ...string) string {
	for _, k := range keys {
		if v := kv.scalars[strings.ToLower(k)]; v != "" {
			return v
		}
	}
	return ""
}

func (p *Parser) parseConfigXML(absPath, evPath string) (parsers.ParseResult, error) {
	raw, _, _, err := readBoundedFile(absPath, maxXMLBytes)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	kv, err := parseGenericXML(raw)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: %v", ErrInvalidDedupArtifact, err)
	}

	exclExts := kv.getList("excludeFileExtensions")
	exclExtsDef := kv.getList("excludeFileExtensionsDefault")
	exclFolders := kv.getList("excludeFolders")
	noCompTypes := kv.getList("noCompressionFileTypes")

	minAge := kv.getFirst("minimumFileAgeDays", "minimumFileAge", "minFileAgeDays")
	minSize := kv.getFirst("minimumFileSize", "minFileSize")
	guid := extractGUIDFromPathOrKV(evPath, kv)

	policyPairs := []string{}
	policyKeys := []string{
		"volumeEnabled", "enabled", "usageType", "optimizeInUseFiles",
		"optimizePartialFiles", "noCompress", "disableDataAccess",
		"verify", "chunkRedundancyThreshold", "inputOutputThrottleLevel",
	}
	for _, pk := range policyKeys {
		if v := kv.getFirst(pk); v != "" {
			policyPairs = append(policyPairs, pk+"="+v)
		}
	}
	if len(noCompTypes) > 0 {
		policyPairs = append(policyPairs, "noCompressionFileTypes="+strings.Join(noCompTypes, ","))
	}

	ts, tsRaw := extractBestTimestamp(kv, "lastModifiedTime", "modifiedTime", "updateTime", "timestamp", "createdTime")

	extra := map[string]string{
		"dedup_file_kind": "config",
		"xml_root":        kv.rootName,
		"source_file":     filepath.Base(absPath),
	}
	if guid != "" {
		extra["chunk_store_guid"] = guid
	}
	if len(exclExts) > 0 {
		extra["exclude_file_extensions"] = strings.Join(exclExts, ", ")
	}
	if len(exclExtsDef) > 0 {
		extra["exclude_file_extensions_default"] = strings.Join(exclExtsDef, ", ")
	}
	if len(exclFolders) > 0 {
		extra["exclude_folders"] = strings.Join(exclFolders, ", ")
	}
	if minAge != "" {
		extra["minimum_file_age_days"] = minAge
	}
	if minSize != "" {
		extra["minimum_file_size"] = minSize
	}
	if len(policyPairs) > 0 {
		extra["policy_settings"] = strings.Join(policyPairs, "; ")
	}
	if tsRaw != "" {
		extra["timestamp_original"] = tsRaw
	}

	ref := "dedup:config:" + filepath.Base(absPath)
	ev := model.Event{
		Timestamp:       ts,
		EventType:       EventDedupConfig,
		FilePath:        evPath,
		ArtifactType:    ArtifactWindowsDedup,
		Parser:          ParserName,
		Confidence:      0.95,
		SourceReference: ref,
		Extra:           extra,
	}
	return parsers.ParseResult{
		Events: []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             string(decodeXMLBytes(raw)),
		}},
	}, nil
}

func (p *Parser) parseStatsXML(absPath, evPath, kindLabel string) (parsers.ParseResult, error) {
	raw, _, _, err := readBoundedFile(absPath, maxXMLBytes)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	kv, err := parseGenericXML(raw)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: %v", ErrInvalidDedupArtifact, err)
	}

	ts, tsRaw := extractBestTimestamp(
		kv,
		"lastOptimizationTime",
		"updateTime",
		"timestamp",
		"endTime",
		"lastGarbageCollectionTime",
		"lastScrubbingTime",
		"startTime",
	)

	extra := map[string]string{
		"dedup_file_kind": kindLabel,
		"xml_root":        kv.rootName,
		"source_file":     filepath.Base(absPath),
	}
	if guid := extractGUIDFromPathOrKV(evPath, kv); guid != "" {
		extra["chunk_store_guid"] = guid
	}

	fieldMap := []struct {
		extraKey string
		xmlKeys  []string
	}{
		{"optimized_file_count", []string{"optimizedFileCount"}},
		{"in_policy_file_count", []string{"inPolicyFileCount"}},
		{"saved_space_bytes", []string{"savedSpace", "savedSpaceBytes"}},
		{"savings_rate", []string{"savingsRate", "savingsRatePercent"}},
		{"optimized_file_size_bytes", []string{"optimizedFileSize"}},
		{"in_policy_file_size_bytes", []string{"inPolicyFileSize"}},
		{"used_space_bytes", []string{"usedSpace", "chunkStoreSize"}},
		{"free_space_bytes", []string{"freeSpace"}},
		{"chunk_count", []string{"chunkCount", "totalChunkCount"}},
		{"container_count", []string{"containerCount", "totalContainerCount"}},
		{"referenced_chunk_count", []string{"referencedChunkCount"}},
		{"unreferenced_chunk_count", []string{"unreferencedChunkCount"}},
		{"last_optimization_result", []string{"lastOptimizationResult", "lastOptimizationResultMessage"}},
		{"last_optimization_time", []string{"lastOptimizationTime"}},
		{"last_gc_time", []string{"lastGarbageCollectionTime"}},
		{"last_scrubbing_time", []string{"lastScrubbingTime"}},
	}
	for _, fm := range fieldMap {
		if v := kv.getFirst(fm.xmlKeys...); v != "" {
			extra[fm.extraKey] = v
		}
	}
	if tsRaw != "" {
		extra["timestamp_original"] = tsRaw
	}

	ref := fmt.Sprintf("dedup:%s:%s", kindLabel, filepath.Base(absPath))
	ev := model.Event{
		Timestamp:       ts,
		EventType:       EventDedupStatistics,
		FilePath:        evPath,
		ArtifactType:    ArtifactWindowsDedup,
		Parser:          ParserName,
		Confidence:      0.95,
		SourceReference: ref,
		Extra:           extra,
	}
	return parsers.ParseResult{
		Events: []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             string(decodeXMLBytes(raw)),
		}},
	}, nil
}

// cccChunkEntry captures bounded metadata for one Ckhr chunk header.
type cccChunkEntry struct {
	Offset           int64  `json:"offset"`
	ChunkType        uint32 `json:"chunk_type"`
	DataLength       uint32 `json:"data_length"`
	UncompressedSize uint32 `json:"uncompressed_size,omitempty"`
	Flags            uint32 `json:"flags,omitempty"`
	HashPrefix       string `json:"hash_prefix,omitempty"`
}

// cccSmapEntry captures bounded metadata for one Smap stream map block.
type cccSmapEntry struct {
	Offset     int64  `json:"offset"`
	Version    uint32 `json:"version"`
	EntryCount uint32 `json:"entry_count,omitempty"`
	DataLength uint32 `json:"data_length,omitempty"`
}

type cccContainerSummary struct {
	FileName         string          `json:"file_name"`
	FileSizeBytes    int64           `json:"file_size_bytes"`
	TruncatedScan    bool            `json:"truncated_scan,omitempty"`
	ChunkStoreGUID   string          `json:"chunk_store_guid,omitempty"`
	ContainerType    string          `json:"container_type"`
	HasCthrHeader    bool            `json:"has_cthr_header"`
	CthrVersion      uint32          `json:"cthr_version,omitempty"`
	CthrContainerID  uint32          `json:"cthr_container_id,omitempty"`
	CkhrCount        int             `json:"ckhr_count"`
	SmapCount        int             `json:"smap_count"`
	TotalChunkBytes  uint64          `json:"total_chunk_bytes"`
	SampledChunks    []cccChunkEntry `json:"sampled_chunks,omitempty"`
	SampledStreamMap []cccSmapEntry  `json:"sampled_stream_maps,omitempty"`
}

func (p *Parser) parseCCCContainer(absPath, evPath string) (parsers.ParseResult, error) {
	buf, totalSize, truncated, err := readBoundedFile(absPath, maxCCCScanBytes)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if len(buf) < 4 {
		return parsers.ParseResult{}, fmt.Errorf("%w: container too small (%d bytes)", ErrInvalidDedupArtifact, len(buf))
	}

	summary := cccContainerSummary{
		FileName:       filepath.Base(absPath),
		FileSizeBytes:  totalSize,
		TruncatedScan:  truncated,
		ChunkStoreGUID: extractGUIDFromPath(evPath),
		ContainerType:  inferContainerTypeFromPath(evPath),
	}

	scanStart := 0
	if bytes.HasPrefix(buf, magicCthr) {
		summary.HasCthrHeader = true
		if len(buf) >= 16 {
			summary.CthrVersion = binary.LittleEndian.Uint32(buf[4:8])
			cthrType := binary.LittleEndian.Uint32(buf[8:12])
			summary.CthrContainerID = binary.LittleEndian.Uint32(buf[12:16])
			if summary.ContainerType == "unknown" {
				switch cthrType {
				case 1:
					summary.ContainerType = "data"
				case 2:
					summary.ContainerType = "stream"
				}
			}
		}
		scanStart = 4
	}

	// Scan safely for Ckhr (chunk header) and Smap (stream map) structures with
	// strict bounds checks.
	pos := scanStart
	for pos+4 <= len(buf) && (summary.CkhrCount+summary.SmapCount) < maxChunkScanCount {
		idxCkhr := bytes.Index(buf[pos:], magicCkhr)
		idxSmap := bytes.Index(buf[pos:], magicSmap)
		if idxCkhr < 0 && idxSmap < 0 {
			break
		}

		isCkhr := false
		var nextOff int
		switch {
		case idxCkhr >= 0 && (idxSmap < 0 || idxCkhr <= idxSmap):
			isCkhr = true
			nextOff = pos + idxCkhr
		default:
			nextOff = pos + idxSmap
		}

		if isCkhr {
			if nextOff+ckhrMinHeaderBytes <= len(buf) {
				chunkType := binary.LittleEndian.Uint32(buf[nextOff+8 : nextOff+12])
				dataLen := binary.LittleEndian.Uint32(buf[nextOff+12 : nextOff+16])
				uncompLen := binary.LittleEndian.Uint32(buf[nextOff+16 : nextOff+20])
				flags := binary.LittleEndian.Uint32(buf[nextOff+20 : nextOff+24])

				// Sanity-check payload length against remaining container size.
				maxRem := uint64(len(buf) - nextOff)
				if uint64(dataLen) > maxRem {
					// Not a valid bounded chunk record; advance past magic and continue.
					pos = nextOff + 4
					continue
				}

				entry := cccChunkEntry{
					Offset:           int64(nextOff),
					ChunkType:        chunkType,
					DataLength:       dataLen,
					UncompressedSize: uncompLen,
					Flags:            flags,
				}
				if nextOff+0x38 <= len(buf) {
					hashSlice := buf[nextOff+0x18 : nextOff+0x38]
					if hasNonZeroBytes(hashSlice) {
						entry.HashPrefix = hex.EncodeToString(hashSlice[:8])
					}
				}
				summary.CkhrCount++
				summary.TotalChunkBytes += uint64(dataLen)
				if len(summary.SampledChunks) < maxSampledChunks {
					summary.SampledChunks = append(summary.SampledChunks, entry)
				}

				// Advance past the header (and data payload if well-formed and
				// strictly within bounds) while guaranteeing forward progress.
				step := ckhrMinHeaderBytes
				if dataLen > 0 && nextOff+ckhrMinHeaderBytes+int(dataLen) <= len(buf) {
					// Keep scanning inside payload only if this is a stream
					// container where an Smap can live immediately inside the
					// chunk payload.
					if summary.ContainerType != "stream" && chunkType != 2 {
						step = ckhrMinHeaderBytes + int(dataLen)
					}
				}
				pos = nextOff + step
				continue
			}
			pos = nextOff + 4
			continue
		}

		// Smap record.
		if nextOff+smapMinHeaderBytes <= len(buf) {
			ver := binary.LittleEndian.Uint32(buf[nextOff+4 : nextOff+8])
			entryCount := binary.LittleEndian.Uint32(buf[nextOff+8 : nextOff+12])
			dataLen := binary.LittleEndian.Uint32(buf[nextOff+12 : nextOff+16])
			if uint64(dataLen) <= uint64(len(buf)-nextOff) {
				summary.SmapCount++
				if len(summary.SampledStreamMap) < maxSampledChunks {
					summary.SampledStreamMap = append(summary.SampledStreamMap, cccSmapEntry{
						Offset:     int64(nextOff),
						Version:    ver,
						EntryCount: entryCount,
						DataLength: dataLen,
					})
				}
				step := smapMinHeaderBytes
				if dataLen > 0 && nextOff+smapMinHeaderBytes+int(dataLen) <= len(buf) {
					step = smapMinHeaderBytes + int(dataLen)
				}
				pos = nextOff + step
				continue
			}
		}
		pos = nextOff + 4
	}

	if !summary.HasCthrHeader && summary.CkhrCount == 0 && summary.SmapCount == 0 {
		return parsers.ParseResult{}, fmt.Errorf("%w: no Cthr, Ckhr, or Smap signatures found", ErrInvalidDedupArtifact)
	}
	if summary.ContainerType == "unknown" {
		if summary.SmapCount > 0 {
			summary.ContainerType = "stream"
		} else {
			summary.ContainerType = "data"
		}
	}

	extra := map[string]string{
		"dedup_file_kind":   "chunk_container",
		"container_type":    summary.ContainerType,
		"container_file":    summary.FileName,
		"file_size_bytes":   strconv.FormatInt(summary.FileSizeBytes, 10),
		"has_cthr_header":   strconv.FormatBool(summary.HasCthrHeader),
		"ckhr_count":        strconv.Itoa(summary.CkhrCount),
		"smap_count":        strconv.Itoa(summary.SmapCount),
		"total_chunk_bytes": strconv.FormatUint(summary.TotalChunkBytes, 10),
	}
	if summary.ChunkStoreGUID != "" {
		extra["chunk_store_guid"] = summary.ChunkStoreGUID
	}
	if summary.CthrContainerID != 0 {
		extra["cthr_container_id"] = fmt.Sprintf("0x%08x", summary.CthrContainerID)
	}
	if summary.TruncatedScan {
		extra["scan_truncated"] = "true"
	}
	if len(summary.SampledChunks) > 0 {
		offs := make([]string, 0, minInt(len(summary.SampledChunks), 8))
		lens := make([]string, 0, minInt(len(summary.SampledChunks), 8))
		for i := 0; i < len(summary.SampledChunks) && i < 8; i++ {
			offs = append(offs, fmt.Sprintf("0x%x", summary.SampledChunks[i].Offset))
			lens = append(lens, strconv.FormatUint(uint64(summary.SampledChunks[i].DataLength), 10))
		}
		extra["chunk_offsets_sample"] = strings.Join(offs, ", ")
		extra["chunk_lengths_sample"] = strings.Join(lens, ", ")
	}
	if len(summary.SampledStreamMap) > 0 {
		offs := make([]string, 0, minInt(len(summary.SampledStreamMap), 8))
		counts := make([]string, 0, minInt(len(summary.SampledStreamMap), 8))
		for i := 0; i < len(summary.SampledStreamMap) && i < 8; i++ {
			offs = append(offs, fmt.Sprintf("0x%x", summary.SampledStreamMap[i].Offset))
			counts = append(counts, strconv.FormatUint(uint64(summary.SampledStreamMap[i].EntryCount), 10))
		}
		extra["smap_offsets_sample"] = strings.Join(offs, ", ")
		extra["smap_entry_counts_sample"] = strings.Join(counts, ", ")
	}

	rawJSON, _ := json.Marshal(summary)
	ref := fmt.Sprintf("dedup:ccc:%s:%s", summary.ContainerType, summary.FileName)
	ev := model.Event{
		EventType:       EventDedupContainer,
		FilePath:        evPath,
		ArtifactType:    ArtifactWindowsDedup,
		Parser:          ParserName,
		Confidence:      0.95,
		SourceReference: ref,
		Extra:           extra,
	}
	return parsers.ParseResult{
		Events: []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ref,
			Raw:             string(rawJSON),
		}},
	}, nil
}

func inferContainerTypeFromPath(p string) string {
	norm := "/" + strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	switch {
	case strings.Contains(norm, "/stream/"):
		return "stream"
	case strings.Contains(norm, "/data/"):
		return "data"
	default:
		return "unknown"
	}
}

func extractGUIDFromPath(p string) string {
	m := chunkStoreGUIDRe.FindStringSubmatch(p)
	if len(m) == 2 {
		return strings.ToLower(m[1])
	}
	return ""
}

func extractGUIDFromPathOrKV(p string, kv xmlKV) string {
	if g := extractGUIDFromPath(p); g != "" {
		return g
	}
	g := kv.getFirst("chunkStoreGuid", "chunkStoreId", "volumeId", "storeGuid")
	g = strings.Trim(strings.TrimSpace(g), "{}")
	return strings.ToLower(g)
}

func extractBestTimestamp(kv xmlKV, keys ...string) (time.Time, string) {
	for _, k := range keys {
		raw := kv.getFirst(k)
		if raw == "" {
			continue
		}
		if t, ok := parseDedupTimestamp(raw); ok {
			return t, raw
		}
	}
	// Deterministic fallback: scan sorted keys containing "time" if none matched.
	var timeKeys []string
	for k := range kv.scalars {
		if strings.Contains(k, "time") {
			timeKeys = append(timeKeys, k)
		}
	}
	sort.Strings(timeKeys)
	for _, k := range timeKeys {
		raw := kv.scalars[k]
		if t, ok := parseDedupTimestamp(raw); ok {
			return t, raw
		}
	}
	return time.Time{}, ""
}

func parseDedupTimestamp(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.9999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05Z",
		"2006-01-02 15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			if t.Year() >= 1990 && t.Year() <= 2200 {
				return t.UTC(), true
			}
		}
	}
	// Windows 64-bit FILETIME decimal ticks (100ns intervals since 1601-01-01).
	if ft, err := strconv.ParseUint(s, 10, 64); err == nil && ft > 116444736000000000 {
		const ticksPerSecond = 10_000_000
		const epochDelta = 11644473600
		t := time.Unix(int64(ft/ticksPerSecond)-epochDelta, int64(ft%ticksPerSecond)*100).UTC()
		if t.Year() >= 1990 && t.Year() <= 2200 {
			return t, true
		}
	}
	return time.Time{}, false
}

func decodeXMLBytes(data []byte) []byte {
	// Strip UTF-8 BOM.
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return data[3:]
	}
	var little bool
	switch {
	case len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE:
		little = true
	case len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF:
		little = false
	default:
		return data
	}
	body := data[2:]
	units := make([]uint16, 0, len(body)/2)
	for i := 0; i+1 < len(body); i += 2 {
		if little {
			units = append(units, uint16(body[i])|uint16(body[i+1])<<8)
		} else {
			units = append(units, uint16(body[i])<<8|uint16(body[i+1]))
		}
	}
	return []byte(string(utf16.Decode(units)))
}

func hasNonZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
