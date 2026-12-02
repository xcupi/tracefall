package carve

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	walMagicLE uint32 = 0x377F0682
	walMagicBE uint32 = 0x377F0683
	walFormat  uint32 = 3007000
	walHdrSize int64  = 32
	walFrmHdr  int64  = 24

	maxWALFrames = 50000
)

// WALRecord represents one forensic artifact string/record carved from a
// SQLite Write-Ahead Log (-wal) frame (including historical/overwritten
// pre-checkpoint frames) or a SQLite leaf B-tree freeblock/unallocated region.
type WALRecord struct {
	FrameIndex  int    `json:"frame_index"`
	PageNumber  uint32 `json:"page_number"`
	CommitPages uint32 `json:"commit_pages"`
	Historical  bool   `json:"historical"` // true if frame salt differs from current WAL header salt (pre-reset historical frame)
	Region      string `json:"region"`     // "wal_frame", "wal_freeblock", "btree_freeblock"
	Offset      int64  `json:"offset"`
	Text        string `json:"text"`
}

var interestingWALRe = regexp.MustCompile(`(?i)(?:https?://[^\s"'<>]{6,}|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|(?:[a-z]:\\|\\\\[a-z0-9._-]+\\|/users/|/home/)[^\s"'<>]{4,})`)

// CarveSQLiteWAL parses a SQLite Write-Ahead Log (-wal) file and recovers
// forensic strings/URLs/emails/paths from both active and historical
// (salt-mismatched / overwritten) WAL frames as well as B-tree freeblocks.
func CarveSQLiteWAL(r io.ReaderAt, size int64, maxRecords int) ([]WALRecord, error) {
	if size < walHdrSize {
		return nil, errors.New("file too small to be a SQLite WAL")
	}
	if maxRecords <= 0 {
		maxRecords = 5000
	}
	var hdr [32]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	magic := binary.BigEndian.Uint32(hdr[0:4])
	if magic != walMagicLE && magic != walMagicBE {
		return nil, fmt.Errorf("invalid SQLite WAL magic: 0x%08x", magic)
	}
	format := binary.BigEndian.Uint32(hdr[4:8])
	if format != walFormat {
		return nil, fmt.Errorf("unsupported SQLite WAL format %d", format)
	}
	pageSize := int64(binary.BigEndian.Uint32(hdr[8:12]))
	if pageSize < 512 || pageSize > 65536 || pageSize&(pageSize-1) != 0 {
		return nil, fmt.Errorf("invalid SQLite WAL page size %d", pageSize)
	}
	hdrSalt1 := binary.BigEndian.Uint32(hdr[16:20])
	hdrSalt2 := binary.BigEndian.Uint32(hdr[20:24])

	frameSize := walFrmHdr + pageSize
	frameBuf := make([]byte, frameSize)
	var out []WALRecord
	seen := map[string]bool{}

	for idx := 0; idx < maxWALFrames; idx++ {
		off := walHdrSize + int64(idx)*frameSize
		if off+frameSize > size {
			break
		}
		if _, err := r.ReadAt(frameBuf, off); err != nil {
			break
		}
		pageNum := binary.BigEndian.Uint32(frameBuf[0:4])
		commitPages := binary.BigEndian.Uint32(frameBuf[4:8])
		salt1 := binary.BigEndian.Uint32(frameBuf[8:12])
		salt2 := binary.BigEndian.Uint32(frameBuf[12:16])
		if pageNum == 0 {
			continue
		}
		historical := (salt1 != hdrSalt1 || salt2 != hdrSalt2)
		page := frameBuf[walFrmHdr:]

		// 1. Inspect B-tree leaf table freeblocks & unallocated space if page type == 0x0D.
		if page[0] == 0x0D {
			for _, rec := range extractBTreeFreeblockStrings(page) {
				key := fmt.Sprintf("fb|%d|%t|%s", pageNum, historical, rec)
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, WALRecord{
					FrameIndex:  idx,
					PageNumber:  pageNum,
					CommitPages: commitPages,
					Historical:  historical,
					Region:      "wal_freeblock",
					Offset:      off + walFrmHdr,
					Text:        rec,
				})
				if len(out) >= maxRecords {
					return out, nil
				}
			}
		}

		// 2. Extract high-signal forensic strings (URLs, emails, paths) from the WAL page.
		for _, tok := range extractPrintableTokens(page) {
			if !interestingWALRe.MatchString(tok) {
				continue
			}
			key := fmt.Sprintf("fr|%d|%t|%s", pageNum, historical, tok)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, WALRecord{
				FrameIndex:  idx,
				PageNumber:  pageNum,
				CommitPages: commitPages,
				Historical:  historical,
				Region:      "wal_frame",
				Offset:      off + walFrmHdr,
				Text:        tok,
			})
			if len(out) >= maxRecords {
				return out, nil
			}
		}
	}
	return out, nil
}

// CarveSQLiteFreeblocks scans a standard SQLite3 database file ("SQLite format 3\x00")
// for deleted records residing inside B-tree leaf table freeblocks and unallocated
// cell-content gaps.
func CarveSQLiteFreeblocks(r io.ReaderAt, size int64, maxRecords int) ([]WALRecord, error) {
	if size < 100 {
		return nil, errors.New("file too small to be SQLite3")
	}
	if maxRecords <= 0 {
		maxRecords = 5000
	}
	var hdr [100]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, err
	}
	if string(hdr[0:16]) != "SQLite format 3\x00" {
		return nil, errors.New("not a SQLite3 database")
	}
	pageSize := int64(binary.BigEndian.Uint16(hdr[16:18]))
	if pageSize == 1 {
		pageSize = 65536
	}
	if pageSize < 512 || pageSize > 65536 || pageSize&(pageSize-1) != 0 {
		return nil, fmt.Errorf("invalid SQLite3 page size %d", pageSize)
	}

	page := make([]byte, pageSize)
	numPages := size / pageSize
	if numPages > maxWALFrames {
		numPages = maxWALFrames
	}
	var out []WALRecord
	seen := map[string]bool{}
	for p := int64(1); p < numPages; p++ {
		off := p * pageSize
		if _, err := r.ReadAt(page, off); err != nil {
			break
		}
		if page[0] != 0x0D {
			continue
		}
		for _, rec := range extractBTreeFreeblockStrings(page) {
			key := fmt.Sprintf("db|%d|%s", p+1, rec)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, WALRecord{
				PageNumber: uint32(p + 1),
				Historical: true,
				Region:     "btree_freeblock",
				Offset:     off,
				Text:       rec,
			})
			if len(out) >= maxRecords {
				return out, nil
			}
		}
	}
	return out, nil
}

// extractBTreeFreeblockStrings extracts printable deleted content from both
// linked freeblocks and the unallocated gap between the cell pointer array and
// the start of the active cell content area of a leaf table page (type 0x0D).
func extractBTreeFreeblockStrings(page []byte) []string {
	if len(page) < 16 || page[0] != 0x0D {
		return nil
	}
	firstFree := int(binary.BigEndian.Uint16(page[1:3]))
	cellCount := int(binary.BigEndian.Uint16(page[3:5]))
	cellStart := int(binary.BigEndian.Uint16(page[5:7]))
	if cellStart == 0 {
		cellStart = len(page)
	}

	var regions [][]byte
	// Unallocated gap between cell pointer array (8 + 2*cellCount) and cellStart.
	ptrEnd := 8 + 2*cellCount
	if ptrEnd < cellStart && cellStart <= len(page) {
		regions = append(regions, page[ptrEnd:cellStart])
	}
	// Walk linked freeblocks (max 128 hops to prevent loops on corrupt pages).
	cur := firstFree
	seenFB := map[int]bool{}
	for hops := 0; hops < 128 && cur >= 8 && cur+4 <= len(page); hops++ {
		if seenFB[cur] {
			break
		}
		seenFB[cur] = true
		next := int(binary.BigEndian.Uint16(page[cur : cur+2]))
		fbSize := int(binary.BigEndian.Uint16(page[cur+2 : cur+4]))
		if fbSize < 4 || cur+fbSize > len(page) {
			break
		}
		regions = append(regions, page[cur+4:cur+fbSize])
		cur = next
	}

	var out []string
	for _, reg := range regions {
		for _, tok := range extractPrintableTokens(reg) {
			if len(tok) >= 8 {
				out = append(out, tok)
			}
		}
	}
	return out
}

func extractPrintableTokens(b []byte) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() >= 8 {
			s := strings.TrimSpace(cur.String())
			if len(s) >= 8 {
				if len(s) > 300 {
					s = s[:300]
				}
				out = append(out, s)
			}
		}
		cur.Reset()
	}
	for _, c := range b {
		if c >= 0x20 && c <= 0x7E {
			cur.WriteByte(c)
		} else {
			flush()
		}
	}
	flush()
	return out
}
