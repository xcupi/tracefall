package chromiumsw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	levelDBBlockSize          = 32768
	levelDBHeaderSize         = 7
	levelDBTableMagic         = uint64(0xdb4775248b80fb57)
	maxLevelDBFileBytes       = 16 << 20 // 16 MiB
	maxDecompressedBlockBytes = 4 << 20  // 4 MiB
	maxLevelDBRecords         = 100_000
	maxLevelDBBlocks          = 4096
)

const (
	walRecordZero   = 0
	walRecordFull   = 1
	walRecordFirst  = 2
	walRecordMiddle = 3
	walRecordLast   = 4
)

const (
	levelDBTypeDeletion = 0x00
	levelDBTypeValue    = 0x01

	levelDBNoCompression     = 0x00
	levelDBSnappyCompression = 0x01
)

var (
	errSnappyCorrupt  = errors.New("chromiumsw: corrupt snappy block")
	errSnappyTooLarge = errors.New("chromiumsw: snappy block exceeds size cap")
)

type kvRecord struct {
	Key     []byte
	Value   []byte
	Deleted bool
}

type swEntry struct {
	ExtensionID string
	ScriptURL   string
	ScopeURL    string
	ResourceIDs []string
}

// snappyDecode decompresses a raw Snappy-compressed block (as used by LevelDB
// SSTables) using pure Go stdlib with a strict output size cap.
func snappyDecode(src []byte, maxOut int) ([]byte, error) {
	if len(src) == 0 {
		return nil, errSnappyCorrupt
	}
	uncompLen, n := binary.Uvarint(src)
	if n <= 0 {
		return nil, errSnappyCorrupt
	}
	if uncompLen > uint64(maxOut) {
		return nil, errSnappyTooLarge
	}

	target := int(uncompLen)
	initCap := target
	if capLimit := len(src) * 8; capLimit < initCap {
		initCap = capLimit
	}
	if initCap < 64 && target > 0 {
		initCap = min(target, 64)
	}
	dst := make([]byte, 0, initCap)

	pos := n
	for pos < len(src) {
		tag := src[pos]
		pos++

		switch tag & 0x03 {
		case 0: // Literal
			litLen := int(tag>>2) + 1
			if litLen > 60 {
				extra := litLen - 60 // 1..4 bytes
				if pos+extra > len(src) {
					return nil, errSnappyCorrupt
				}
				var v uint32
				for i := 0; i < extra; i++ {
					v |= uint32(src[pos+i]) << (8 * i)
				}
				pos += extra
				litLen = int(v) + 1
			}
			if litLen <= 0 || pos+litLen > len(src) || len(dst)+litLen > maxOut || len(dst)+litLen > target {
				return nil, errSnappyCorrupt
			}
			dst = append(dst, src[pos:pos+litLen]...)
			pos += litLen

		case 1: // Copy with 1-byte offset
			if pos >= len(src) {
				return nil, errSnappyCorrupt
			}
			length := int((tag>>2)&0x07) + 4
			offset := (int(tag&0xe0) << 3) | int(src[pos])
			pos++
			var err error
			dst, err = snappyCopy(dst, offset, length, target, maxOut)
			if err != nil {
				return nil, err
			}

		case 2: // Copy with 2-byte offset
			if pos+2 > len(src) {
				return nil, errSnappyCorrupt
			}
			length := int(tag>>2) + 1
			offset := int(binary.LittleEndian.Uint16(src[pos : pos+2]))
			pos += 2
			var err error
			dst, err = snappyCopy(dst, offset, length, target, maxOut)
			if err != nil {
				return nil, err
			}

		case 3: // Copy with 4-byte offset
			if pos+4 > len(src) {
				return nil, errSnappyCorrupt
			}
			length := int(tag>>2) + 1
			offset := int(binary.LittleEndian.Uint32(src[pos : pos+4]))
			pos += 4
			var err error
			dst, err = snappyCopy(dst, offset, length, target, maxOut)
			if err != nil {
				return nil, err
			}
		}
	}

	if len(dst) != target {
		return nil, errSnappyCorrupt
	}
	return dst, nil
}

func snappyCopy(dst []byte, offset, length, target, maxOut int) ([]byte, error) {
	if offset <= 0 || offset > len(dst) || length <= 0 {
		return nil, errSnappyCorrupt
	}
	if len(dst)+length > maxOut || len(dst)+length > target {
		return nil, errSnappyCorrupt
	}
	start := len(dst) - offset
	if offset >= length {
		return append(dst, dst[start:start+length]...), nil
	}
	// Overlapping RLE-style copy must expand sequentially.
	for i := 0; i < length; i++ {
		dst = append(dst, dst[start+i])
	}
	return dst, nil
}

// parseLevelDBLog parses a LevelDB WAL (.log) file arranged in 32 KiB blocks
// with 7-byte physical record headers [crc32(4), len(2), type(1)].
func parseLevelDBLog(data []byte) ([]kvRecord, [][]byte, bool) {
	if len(data) < levelDBHeaderSize {
		return nil, nil, false
	}

	var records []kvRecord
	var rawPayloads [][]byte
	var assembled []byte
	inFragment := false
	validRecords := 0

	for blockStart := 0; blockStart < len(data); blockStart += levelDBBlockSize {
		blockEnd := blockStart + levelDBBlockSize
		if blockEnd > len(data) {
			blockEnd = len(data)
		}
		pos := blockStart
		for pos+levelDBHeaderSize <= blockEnd {
			recLen := int(binary.LittleEndian.Uint16(data[pos+4 : pos+6]))
			recType := data[pos+6]

			if recType == walRecordZero && recLen == 0 {
				// Preallocated zero padding for the remainder of this 32 KiB block.
				break
			}
			if recType < walRecordFull || recType > walRecordLast {
				// Invalid record type in this block; advance to next 32 KiB block.
				inFragment = false
				assembled = assembled[:0]
				break
			}
			if pos+levelDBHeaderSize+recLen > blockEnd {
				inFragment = false
				assembled = assembled[:0]
				break
			}

			payload := data[pos+levelDBHeaderSize : pos+levelDBHeaderSize+recLen]
			pos += levelDBHeaderSize + recLen
			validRecords++

			switch recType {
			case walRecordFull:
				inFragment = false
				assembled = assembled[:0]
				rawPayloads = append(rawPayloads, payload)
				records = appendWriteBatch(records, payload)
			case walRecordFirst:
				assembled = append(assembled[:0], payload...)
				inFragment = len(assembled) <= maxDecompressedBlockBytes
			case walRecordMiddle:
				if inFragment {
					if len(assembled)+len(payload) > maxDecompressedBlockBytes {
						inFragment = false
						assembled = assembled[:0]
					} else {
						assembled = append(assembled, payload...)
					}
				}
			case walRecordLast:
				if inFragment {
					if len(assembled)+len(payload) <= maxDecompressedBlockBytes {
						assembled = append(assembled, payload...)
						cp := make([]byte, len(assembled))
						copy(cp, assembled)
						rawPayloads = append(rawPayloads, cp)
						records = appendWriteBatch(records, cp)
					}
				}
				inFragment = false
				assembled = assembled[:0]
			}
			if len(records) >= maxLevelDBRecords {
				return records, rawPayloads, validRecords > 0
			}
		}
	}

	return records, rawPayloads, validRecords > 0
}

// appendWriteBatch decodes a LevelDB WriteBatch payload:
//
//	[seq uint64 LE][count uint32 LE][entries...]
func appendWriteBatch(dst []kvRecord, batch []byte) []kvRecord {
	if len(batch) < 12 {
		return dst
	}
	count := binary.LittleEndian.Uint32(batch[8:12])
	pos := 12

	for i := uint32(0); i < count && pos < len(batch) && len(dst) < maxLevelDBRecords; i++ {
		valType := batch[pos]
		pos++

		switch valType {
		case levelDBTypeValue:
			k, next, ok := readLenPrefixedBytes(batch, pos)
			if !ok {
				return dst
			}
			pos = next
			v, next, ok := readLenPrefixedBytes(batch, pos)
			if !ok {
				return dst
			}
			pos = next
			dst = append(dst, kvRecord{Key: k, Value: v, Deleted: false})

		case levelDBTypeDeletion:
			k, next, ok := readLenPrefixedBytes(batch, pos)
			if !ok {
				return dst
			}
			pos = next
			dst = append(dst, kvRecord{Key: k, Deleted: true})

		default:
			return dst
		}
	}
	return dst
}

func readLenPrefixedBytes(buf []byte, pos int) ([]byte, int, bool) {
	length, n := binary.Uvarint(buf[pos:])
	if n <= 0 {
		return nil, pos, false
	}
	pos += n
	if length > uint64(len(buf)-pos) {
		return nil, pos, false
	}
	end := pos + int(length)
	return buf[pos:end], end, true
}

// parseLevelDBTable parses a LevelDB SSTable (.ldb) file via its 48-byte footer,
// index block, and (uncompressed or Snappy-compressed) data blocks.
func parseLevelDBTable(data []byte) ([]kvRecord, [][]byte, bool) {
	if len(data) < 48 {
		return nil, nil, false
	}
	footer := data[len(data)-48:]
	if binary.LittleEndian.Uint64(footer[40:48]) != levelDBTableMagic {
		return nil, nil, false
	}

	// Footer holds two varint BlockHandles: metaindex_handle, index_handle.
	_, _, n1, ok := readBlockHandle(footer[:40])
	if !ok {
		return nil, nil, false
	}
	idxOff, idxSize, _, ok := readBlockHandle(footer[n1:40])
	if !ok {
		return nil, nil, false
	}

	indexBlock, err := readLevelDBBlock(data, idxOff, idxSize)
	if err != nil {
		return nil, nil, true // Valid SSTable magic, unreadable index block
	}

	indexEntries := decodeLevelDBBlock(indexBlock)
	var records []kvRecord
	var rawBlocks [][]byte

	for bi, ie := range indexEntries {
		if bi >= maxLevelDBBlocks || len(records) >= maxLevelDBRecords {
			break
		}
		blkOff, blkSize, _, ok := readBlockHandle(ie.Value)
		if !ok {
			continue
		}
		blockBytes, err := readLevelDBBlock(data, blkOff, blkSize)
		if err != nil {
			continue
		}
		rawBlocks = append(rawBlocks, blockBytes)

		entries := decodeLevelDBBlock(blockBytes)
		for _, e := range entries {
			if len(records) >= maxLevelDBRecords {
				break
			}
			// InternalKey = userKey || 8-byte little-endian ((seq << 8) | type).
			if len(e.Key) >= 8 {
				tag := binary.LittleEndian.Uint64(e.Key[len(e.Key)-8:])
				valType := byte(tag & 0xff)
				userKey := e.Key[:len(e.Key)-8]
				records = append(records, kvRecord{
					Key:     userKey,
					Value:   e.Value,
					Deleted: valType == levelDBTypeDeletion,
				})
			} else {
				records = append(records, kvRecord{
					Key:   e.Key,
					Value: e.Value,
				})
			}
		}
	}

	return records, rawBlocks, true
}

func readBlockHandle(b []byte) (offset, size uint64, consumed int, ok bool) {
	off, n1 := binary.Uvarint(b)
	if n1 <= 0 {
		return 0, 0, 0, false
	}
	sz, n2 := binary.Uvarint(b[n1:])
	if n2 <= 0 {
		return 0, 0, 0, false
	}
	return off, sz, n1 + n2, true
}

func readLevelDBBlock(data []byte, offset, size uint64) ([]byte, error) {
	if size > maxDecompressedBlockBytes {
		return nil, fmt.Errorf("chromiumsw: block size %d exceeds cap", size)
	}
	if offset > uint64(len(data)) || size+5 > uint64(len(data))-offset {
		return nil, errors.New("chromiumsw: block out of bounds")
	}
	raw := data[offset : offset+size]
	compType := data[offset+size]
	switch compType {
	case levelDBNoCompression:
		return raw, nil
	case levelDBSnappyCompression:
		return snappyDecode(raw, maxDecompressedBlockBytes)
	default:
		return nil, fmt.Errorf("chromiumsw: unsupported block compression type %d", compType)
	}
}

type blockEntry struct {
	Key   []byte
	Value []byte
}

func decodeLevelDBBlock(block []byte) []blockEntry {
	if len(block) < 4 {
		return nil
	}
	numRestarts := binary.LittleEndian.Uint32(block[len(block)-4:])
	restartBytes := uint64(numRestarts) * 4
	if restartBytes+4 > uint64(len(block)) {
		return nil
	}
	dataEnd := len(block) - 4 - int(restartBytes)

	var out []blockEntry
	var prevKey []byte
	pos := 0

	for pos < dataEnd && len(out) < maxLevelDBRecords {
		shared, n1 := binary.Uvarint(block[pos:dataEnd])
		if n1 <= 0 {
			break
		}
		pos += n1

		nonShared, n2 := binary.Uvarint(block[pos:dataEnd])
		if n2 <= 0 {
			break
		}
		pos += n2

		valLen, n3 := binary.Uvarint(block[pos:dataEnd])
		if n3 <= 0 {
			break
		}
		pos += n3

		if shared > uint64(len(prevKey)) || nonShared+valLen > uint64(dataEnd-pos) {
			break
		}

		fullKey := make([]byte, int(shared)+int(nonShared))
		copy(fullKey, prevKey[:shared])
		copy(fullKey[shared:], block[pos:pos+int(nonShared)])
		pos += int(nonShared)

		val := block[pos : pos+int(valLen)]
		pos += int(valLen)

		out = append(out, blockEntry{Key: fullKey, Value: val})
		prevKey = fullKey
	}
	return out
}

// ---------------- Chromium Service Worker Database Extraction ----------------

type swAcc struct {
	extID       string
	scriptURL   string
	scopeURL    string
	resourceIDs map[string]bool
}

// extractServiceWorkerEntries recovers chrome-extension:// Service Worker
// registrations and resource records from parsed LevelDB KV records and a safe
// fallback scan over decompressed SSTable blocks / WAL payloads.
func extractServiceWorkerEntries(records []kvRecord, rawBufs [][]byte) []swEntry {
	byKey := map[string]*swAcc{}
	scopeByExt := map[string]string{}
	extHasScript := map[string]bool{}

	recordEntry := func(extID, scriptURL, scopeURL, resID string) {
		if !isChromiumExtensionID(extID) {
			return
		}
		if scopeURL != "" && scopeByExt[extID] == "" {
			scopeByExt[extID] = scopeURL
		}
		if scriptURL != "" {
			extHasScript[extID] = true
			k := extID + "\x00" + scriptURL
			acc := byKey[k]
			if acc == nil {
				acc = &swAcc{
					extID:       extID,
					scriptURL:   scriptURL,
					scopeURL:    scopeURL,
					resourceIDs: map[string]bool{},
				}
				byKey[k] = acc
			}
			if acc.scopeURL == "" && scopeURL != "" {
				acc.scopeURL = scopeURL
			}
			if isDecimalID(resID) {
				acc.resourceIDs[resID] = true
			}
		}
	}

	// Pass 1: Structured LevelDB key/value records (REG: / RES: / PRES: / etc.).
	for _, rec := range records {
		if len(rec.Value) == 0 {
			continue
		}
		keyResID := parseResourceIDFromKey(rec.Key)

		// Decode protobuf fields from Value.
		pbResID, pbScope, pbScript := decodeServiceWorkerProtobuf(rec.Value)
		if pbScript != "" {
			if extID, isScript := splitChromeExtensionURL(pbScript); extID != "" && isScript {
				recordEntry(extID, pbScript, pbScope, pbResID)
				if keyResID != "" {
					recordEntry(extID, pbScript, pbScope, keyResID)
				}
			}
		}
		if pbScope != "" {
			if extID, isScript := splitChromeExtensionURL(pbScope); extID != "" {
				if isScript {
					recordEntry(extID, pbScope, "chrome-extension://"+extID+"/", pbResID)
					if keyResID != "" {
						recordEntry(extID, pbScope, "chrome-extension://"+extID+"/", keyResID)
					}
				} else if scopeByExt[extID] == "" {
					scopeByExt[extID] = pbScope
				}
			}
		}

		// Also scan the Value buffer directly if protobuf had nested/unknown fields.
		scanBufferForServiceWorkerURLs(rec.Value, keyResID, recordEntry, scopeByExt)
	}

	// Pass 2: Safe fallback scan over reassembled WAL payloads & decompressed SSTable blocks.
	for _, buf := range rawBufs {
		scanBufferForServiceWorkerURLs(buf, "", recordEntry, scopeByExt)
	}

	// Emit scope-only entries for extensions that had a scope registration with
	// no distinct script_url recovered.
	for extID, scopeURL := range scopeByExt {
		if !extHasScript[extID] {
			k := extID + "\x00"
			byKey[k] = &swAcc{
				extID:       extID,
				scopeURL:    scopeURL,
				resourceIDs: map[string]bool{},
			}
		}
	}

	out := make([]swEntry, 0, len(byKey))
	for _, acc := range byKey {
		scope := acc.scopeURL
		if scope == "" {
			if s := scopeByExt[acc.extID]; s != "" {
				scope = s
			} else {
				scope = "chrome-extension://" + acc.extID + "/"
			}
		}
		out = append(out, swEntry{
			ExtensionID: acc.extID,
			ScriptURL:   acc.scriptURL,
			ScopeURL:    scope,
			ResourceIDs: sortedDecimalIDs(acc.resourceIDs),
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].ExtensionID != out[j].ExtensionID {
			return out[i].ExtensionID < out[j].ExtensionID
		}
		return out[i].ScriptURL < out[j].ScriptURL
	})
	return out
}

// parseResourceIDFromKey extracts the trailing decimal resource_id from
// Chromium Service Worker LevelDB keys such as:
//   - "RES:<reg_id>:<resource_id>"
//   - "RES:<version_id>\x00<resource_id>"
//   - "PRES:<version_id>\x00<resource_id>"
//   - "UNCOMMITTED_RES:<resource_id>"
func parseResourceIDFromKey(key []byte) string {
	s := string(key)
	var rest string
	switch {
	case strings.HasPrefix(s, "RES:"):
		rest = s[len("RES:"):]
	case strings.HasPrefix(s, "PRES:"):
		rest = s[len("PRES:"):]
	case strings.HasPrefix(s, "UNCOMMITTED_RES:"):
		rest = s[len("UNCOMMITTED_RES:"):]
	default:
		return ""
	}
	// Take the last segment after ':' or '\x00'.
	idx := strings.LastIndexAny(rest, ":\x00")
	candidate := rest
	if idx >= 0 {
		candidate = rest[idx+1:]
	}
	candidate = strings.TrimSpace(candidate)
	if isDecimalID(candidate) {
		return candidate
	}
	return ""
}

// decodeServiceWorkerProtobuf decodes wire-format fields from Chromium
// ServiceWorkerResourceRecord (field 1=resource_id, field 2=url) and
// ServiceWorkerRegistrationData (field 2=scope_url, field 3=script_url).
func decodeServiceWorkerProtobuf(b []byte) (resID, scopeURL, scriptURL string) {
	pos := 0
	var field1 uint64
	var hasField1 bool
	var field2, field3 string

	for pos < len(b) {
		tag, n := binary.Uvarint(b[pos:])
		if n <= 0 || tag == 0 {
			return "", "", ""
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x07

		switch wireType {
		case 0: // Varint
			val, m := binary.Uvarint(b[pos:])
			if m <= 0 {
				return "", "", ""
			}
			pos += m
			if fieldNum == 1 && !hasField1 {
				field1 = val
				hasField1 = true
			}
		case 1: // 64-bit
			if pos+8 > len(b) {
				return "", "", ""
			}
			pos += 8
		case 2: // Length-delimited
			length, m := binary.Uvarint(b[pos:])
			if m <= 0 || length > uint64(len(b)-pos-m) {
				return "", "", ""
			}
			pos += m
			seg := b[pos : pos+int(length)]
			pos += int(length)
			if fieldNum == 2 && field2 == "" && bytes.HasPrefix(seg, []byte("chrome-extension://")) {
				field2 = string(seg)
			} else if fieldNum == 3 && field3 == "" && bytes.HasPrefix(seg, []byte("chrome-extension://")) {
				field3 = string(seg)
			}
		case 5: // 32-bit
			if pos+4 > len(b) {
				return "", "", ""
			}
			pos += 4
		default:
			return "", "", ""
		}
	}

	if field3 != "" {
		// ServiceWorkerRegistrationData: field 2 = scope_url, field 3 = script_url
		return "", field2, field3
	}
	if field2 != "" {
		// ServiceWorkerResourceRecord: field 1 = resource_id, field 2 = url
		if hasField1 && field1 > 0 && field1 < (1<<53) {
			resID = strconv.FormatUint(field1, 10)
		}
		if _, isScript := splitChromeExtensionURL(field2); isScript {
			return resID, "", field2
		}
		return resID, field2, ""
	}
	return "", "", ""
}

// scanBufferForServiceWorkerURLs scans raw LevelDB/WAL/SSTable payload bytes
// for chrome-extension://<32-char-id>/... URLs and checks preceding protobuf
// wire headers (field 1 varint resource_id before field 2 string url).
func scanBufferForServiceWorkerURLs(
	buf []byte,
	hintResID string,
	record func(extID, scriptURL, scopeURL, resID string),
	scopeByExt map[string]string,
) {
	const prefix = "chrome-extension://"
	prefixBytes := []byte(prefix)
	offset := 0

	for offset < len(buf) {
		idx := bytes.Index(buf[offset:], prefixBytes)
		if idx < 0 {
			break
		}
		start := offset + idx
		afterScheme := start + len(prefix)
		if afterScheme+33 > len(buf) {
			offset = afterScheme
			continue
		}
		extID := strings.ToLower(string(buf[afterScheme : afterScheme+32]))
		if !isChromiumExtensionID(extID) || buf[afterScheme+32] != '/' {
			offset = afterScheme
			continue
		}

		// Read URL path characters until a delimiter or non-URL byte.
		end := afterScheme + 33
		for end < len(buf) && end-start < 512 && isURLPathByte(buf[end]) {
			end++
		}
		fullURL := prefix + extID + string(buf[afterScheme+32:end])
		offset = end

		// Check whether a protobuf ServiceWorkerResourceRecord header
		// (0x08 <varint res_id> 0x12 <varint url_len>) immediately precedes start.
		pbResID := extractPrecedingProtobufResourceID(buf, start, end-start)
		if pbResID == "" {
			pbResID = hintResID
		}

		_, isScript := splitChromeExtensionURL(fullURL)
		if isScript {
			record(extID, fullURL, "", pbResID)
		} else if scopeByExt[extID] == "" {
			scopeByExt[extID] = fullURL
		}
	}
}

// extractPrecedingProtobufResourceID checks if the bytes immediately before
// urlStart match protobuf field 1 (tag 0x08, varint resource_id) followed by
// field 2 (tag 0x12, varint urlLen).
func extractPrecedingProtobufResourceID(buf []byte, urlStart, urlLen int) string {
	// Find tag 0x12 + varint(urlLen) ending exactly at urlStart.
	field2TagPos := -1
	maxLenVarint := min(urlStart, 5)
	for back := 2; back <= maxLenVarint+1 && urlStart-back >= 0; back++ {
		p := urlStart - back
		if buf[p] != 0x12 {
			continue
		}
		l, n := binary.Uvarint(buf[p+1 : urlStart])
		if n > 0 && p+1+n == urlStart && int(l) == urlLen {
			field2TagPos = p
			break
		}
	}
	if field2TagPos < 2 {
		return ""
	}

	// Look back for tag 0x08 + varint(resource_id) ending exactly at field2TagPos.
	maxBack := min(field2TagPos, 11)
	for back := 2; back <= maxBack; back++ {
		p := field2TagPos - back
		if buf[p] != 0x08 {
			continue
		}
		val, n := binary.Uvarint(buf[p+1 : field2TagPos])
		if n > 0 && p+1+n == field2TagPos && val > 0 && val < (1<<53) {
			return strconv.FormatUint(val, 10)
		}
	}
	return ""
}

func splitChromeExtensionURL(u string) (extID string, isScript bool) {
	const prefix = "chrome-extension://"
	if !strings.HasPrefix(u, prefix) {
		return "", false
	}
	rest := u[len(prefix):]
	if len(rest) < 33 || rest[32] != '/' {
		return "", false
	}
	extID = strings.ToLower(rest[:32])
	if !isChromiumExtensionID(extID) {
		return "", false
	}
	pathPart := rest[33:]
	return extID, pathPart != ""
}

func isURLPathByte(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '/', '.', '-', '_', '~', '?', '&', '=', '%', '+', ':', '@', '!':
		return true
	}
	return false
}

func isDecimalID(s string) bool {
	if len(s) == 0 || len(s) > 20 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func sortedDecimalIDs(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool {
		ni, err1 := strconv.ParseUint(out[i], 10, 64)
		nj, err2 := strconv.ParseUint(out[j], 10, 64)
		if err1 == nil && err2 == nil {
			return ni < nj
		}
		return out[i] < out[j]
	})
	return out
}
