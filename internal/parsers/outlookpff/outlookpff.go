// Package outlookpff implements the outlookpff@1 read-only pure-Go parser for
// Microsoft Outlook Personal Folder Format (.pst) and Offline Storage Table
// (.ost) mailbox databases (Unicode 64-bit wVer=23 and Outlook 2013+ OST
// wVer=36).
//
// It walks the Node B-Tree (NBT) and Block B-Tree (BBT) via bounded io.ReaderAt
// page reads, decodes XBLOCK/XXBLOCK data trees, subnode B-trees, Heap-on-Node
// (HN), BTree-on-Heap (BTH), and MAPI Property Contexts (PC) to extract email
// metadata (sender, recipients including Bcc, subject, submit/delivery
// timestamps, transport headers, body URLs, cloud credential indicators, and
// attachments) as normalized email_message and email_attachment events.
package outlookpff

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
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
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName = "outlookpff@1"

	maxFileBytes       int64 = 512 << 20 // 512 MiB bounded cap
	maxDecompressBytes int64 = 8 << 20   // 8 MiB per zlib-compressed block
	maxBTreeDepth            = 12
	maxBTreePages            = 200_000
	maxMessages              = 10_000
	maxAttachmentsPer        = 32
	maxBodyURLs              = 64
	maxFieldLen              = 1024
	maxBodyPreview           = 1024
	maxRawBytes              = 8192

	pffMagic      = "!BDN"
	wVerUnicode   = 23
	wVerOST2013   = 36
	nidTypeMsg    = 0x04
	nidTypeAttach = 0x05
)

var (
	// ErrNotPFF indicates the file is not a supported Outlook Unicode PST/OST file.
	ErrNotPFF = errors.New("outlookpff: not a supported Unicode Outlook PST/OST file")
	// ErrTooLarge indicates the mailbox exceeds the bounded size ceiling.
	ErrTooLarge = errors.New("outlookpff: file exceeds maximum allowed size")
)

// Official [MS-PST] section 5.1 reverse permutation table (mpbbR) for
// NDB_CRYPT_PERMUTE (bCryptMethod == 1).
var mpbbR = [256]byte{
	0x41, 0x36, 0x13, 0x62, 0xa8, 0x21, 0x6e, 0xbb, 0xf4, 0x16, 0xcc, 0x04, 0x7f, 0x64, 0xe8, 0x5d,
	0x1e, 0xf2, 0xcb, 0x2a, 0x74, 0xc5, 0x5e, 0x35, 0xd2, 0x95, 0x47, 0x9e, 0x96, 0x2d, 0x9a, 0x88,
	0x4c, 0x7d, 0x84, 0x3f, 0xdb, 0xac, 0x31, 0xb6, 0x48, 0x5f, 0xf6, 0xc4, 0xd8, 0x39, 0x8b, 0xe7,
	0x23, 0x3b, 0x38, 0x8e, 0xc8, 0xc1, 0xdf, 0x25, 0xb1, 0x20, 0xa5, 0x46, 0x60, 0x4e, 0x9c, 0xfb,
	0xaa, 0xd3, 0x56, 0x51, 0x45, 0x7c, 0x55, 0x00, 0x07, 0xc9, 0x2b, 0x9d, 0x85, 0x9b, 0x09, 0xa0,
	0x8f, 0xad, 0xb3, 0x0f, 0x63, 0xab, 0x89, 0x4b, 0xd7, 0xa7, 0x15, 0x5a, 0x71, 0x66, 0x42, 0xbf,
	0x26, 0x4a, 0x6b, 0x98, 0xfa, 0xea, 0x77, 0x53, 0xb2, 0x70, 0x05, 0x2c, 0xfd, 0x59, 0x3a, 0x86,
	0x7e, 0xce, 0x06, 0xeb, 0x82, 0x78, 0x57, 0xc7, 0x8d, 0x43, 0xaf, 0xb4, 0x1c, 0xd4, 0x5b, 0xcd,
	0xe2, 0xe9, 0x27, 0x4f, 0xc3, 0x08, 0x72, 0x80, 0xcf, 0xb0, 0xef, 0xf5, 0x28, 0x6d, 0xbe, 0x30,
	0x4d, 0x34, 0x92, 0xd5, 0x0e, 0x3c, 0x22, 0x32, 0xe5, 0xe4, 0xf9, 0x9f, 0xc2, 0xd1, 0x0a, 0x81,
	0x12, 0xe1, 0xee, 0x91, 0x83, 0x76, 0xe3, 0x97, 0xe6, 0x61, 0x8a, 0x17, 0x79, 0xa4, 0xb7, 0xdc,
	0x90, 0x7a, 0x5c, 0x8c, 0x02, 0xa6, 0xca, 0x69, 0xde, 0x50, 0x1a, 0x11, 0x93, 0xb9, 0x52, 0x87,
	0x58, 0xfc, 0xed, 0x1d, 0x37, 0x49, 0x1b, 0x6a, 0xe0, 0x29, 0x33, 0x99, 0xbd, 0x6c, 0xd9, 0x94,
	0xf3, 0x40, 0x54, 0x6f, 0xf0, 0xc6, 0x73, 0xb8, 0xd6, 0x3e, 0x65, 0x18, 0x44, 0x1f, 0xdd, 0x67,
	0x10, 0xf1, 0x0c, 0x19, 0xec, 0xae, 0x03, 0xa1, 0x14, 0x7b, 0xa9, 0x0b, 0xff, 0xf8, 0xa3, 0xc0,
	0xa2, 0x01, 0xf7, 0x2e, 0xbc, 0x24, 0x68, 0x75, 0x0d, 0xfe, 0xba, 0x2f, 0xb5, 0xd0, 0xda, 0x3d,
}

var (
	reURL           = regexp.MustCompile(`https?://[^\s"'<>()]+`)
	reEmailAddr     = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	reAWSAccessKey  = regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`)
	reHTMLStyleTag  = regexp.MustCompile(`(?is)<style[^>]*>.*?</style>`)
	reHTMLScriptTag = regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`)
	reHTMLTag       = regexp.MustCompile(`<[^>]+>`)
	reWhitespace    = regexp.MustCompile(`\s+`)

	execURLExts = map[string]bool{
		".exe": true, ".msi": true, ".scr": true, ".bat": true, ".cmd": true,
		".ps1": true, ".vbs": true, ".vbe": true, ".js": true, ".jse": true,
		".hta": true, ".wsf": true, ".iso": true, ".img": true, ".lnk": true,
		".dll": true, ".com": true, ".pif": true,
	}
	dangerousAttachExts = map[string]bool{
		".exe": true, ".msi": true, ".scr": true, ".bat": true, ".cmd": true,
		".ps1": true, ".vbs": true, ".vbe": true, ".js": true, ".jse": true,
		".hta": true, ".wsf": true, ".iso": true, ".img": true, ".lnk": true,
		".dll": true, ".docm": true, ".xlsm": true, ".pptm": true, ".one": true,
		".chm": true, ".jar": true,
	}
	benignURLDomains = []string{
		"schemas.microsoft.com",
		"www.w3.org",
		"w3.org",
		"purl.org",
	}
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer for Microsoft Outlook .ost and .pst mailboxes.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

// New returns a new outlookpff@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactOutlookMailbox }

// Detect matches Microsoft Outlook .ost and .pst mailbox files.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	ext := path.Ext(base)
	return ext == ".ost" || ext == ".pst"
}

// ConfirmContent checks for the 4-byte "!BDN" PFF signature and a supported
// Unicode 64-bit format version (wVer 23 or 36).
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) < 12 || string(header[:4]) != pffMagic {
		return false
	}
	wVer := binary.LittleEndian.Uint16(header[10:12])
	return wVer == wVerUnicode || wVer == wVerOST2013
}

// Parse reads an Outlook .ost/.pst file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses an Outlook .ost or .pst database via bounded
// io.ReaderAt reads and emits email_message and email_attachment events.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (res parsers.ParseResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			res = parsers.ParseResult{}
			err = fmt.Errorf("%w: recovered from %v", ErrNotPFF, r)
		}
	}()

	logicalPath := ctx.EvidencePath
	if logicalPath == "" {
		logicalPath = filepath.ToSlash(absPath)
	}
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.IsDir() {
		return parsers.ParseResult{}, fmt.Errorf("%w: path is a directory", ErrNotPFF)
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes exceeds %d byte cap", ErrTooLarge, st.Size(), maxFileBytes)
	}
	if st.Size() < 564 {
		return parsers.ParseResult{}, fmt.Errorf("%w: file too small (%d bytes)", ErrNotPFF, st.Size())
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	db, err := openPFF(f, st.Size())
	if err != nil {
		return parsers.ParseResult{}, err
	}

	user := normalize.UserFromEvidencePath(logicalPath)
	cov := &model.ParseCoverage{}

	// Collect and sort all normal message NIDs deterministically.
	msgNIDs := make([]uint64, 0)
	for nid := range db.nbt {
		if (nid & 0x1F) == nidTypeMsg {
			msgNIDs = append(msgNIDs, nid)
		}
	}
	sort.Slice(msgNIDs, func(i, j int) bool { return msgNIDs[i] < msgNIDs[j] })

	var out parsers.ParseResult
	skippedEmptyContacts := 0

	for _, nid := range msgNIDs {
		cov.RecordsRead++
		if len(out.Events) >= maxMessages {
			cov.LimitReached = true
			cov.Unmapped++
			continue
		}
		entry := db.nbt[nid]
		blocks := db.readDataBlocks(entry.bidData, 0)
		subs := db.readSubnodes(entry.bidSub, 0)
		props := db.parsePC(blocks, subs)
		if len(props) == 0 {
			cov.Unmapped++
			continue
		}

		msg := extractMessage(db, props, subs)
		if msg.isEmptyContactCard() {
			skippedEmptyContacts++
			cov.Unmapped++
			continue
		}

		msgRef := fmt.Sprintf("pff:nid:0x%x", nid)
		ts := msg.bestTimestamp()
		extra := msg.toExtra(db.wVer)

		out.Events = append(out.Events, model.Event{
			Timestamp:       ts,
			User:            user,
			EventType:       model.EventEmailMessage,
			FilePath:        logicalPath,
			ArtifactType:    model.ArtifactOutlookMailbox,
			SourceReference: msgRef,
			Parser:          parserName,
			Confidence:      0.95,
			Extra:           extra,
		})
		rawBlob, _ := json.Marshal(map[string]any{
			"nid":               fmt.Sprintf("0x%x", nid),
			"pff_version":       db.wVer,
			"from":              msg.from,
			"to":                msg.to,
			"cc":                msg.cc,
			"bcc_count":         len(msg.bccAddrs),
			"bcc":               msg.bccAddrs,
			"subject":           msg.subject,
			"submit_time":       fmtOptTime(msg.submitTime),
			"delivery_time":     fmtOptTime(msg.deliveryTime),
			"body_urls":         msg.bodyURLs,
			"executable_urls":   msg.execURLs,
			"attachments":       msg.attachNames(),
			"aws_access_keys":   msg.awsKeyIDs,
			"body_preview":      msg.bodyPreview,
			"transport_headers": clip(msg.headers, 2048),
		})
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: msgRef,
			Raw:             clip(string(rawBlob), maxRawBytes),
		})
		cov.Mapped++
		if ts.IsZero() {
			cov.Undated++
		}

		// Emit attachment events for every decoded attachment subnode.
		for aidx, att := range msg.attachments {
			attRef := fmt.Sprintf("pff:nid:0x%x:att:%d", nid, aidx)
			dblExt := hasDoubleExtension(att.filename)
			dangExt := isDangerousAttachExt(att.filename)
			attExtra := map[string]string{
				"filename":         clip(att.filename, maxFieldLen),
				"content_type":     clip(att.mimeType, 256),
				"sha256":           att.sha256,
				"byte_size":        strconv.Itoa(att.size),
				"double_extension": strconv.FormatBool(dblExt),
				"is_dangerous_ext": strconv.FormatBool(dangExt),
				"mail_from":        clip(msg.from, maxFieldLen),
				"mail_subject":     clip(msg.subject, maxFieldLen),
				"pff_nid":          fmt.Sprintf("0x%x", nid),
			}
			out.Events = append(out.Events, model.Event{
				Timestamp:       ts,
				User:            user,
				EventType:       model.EventEmailAttachment,
				FilePath:        logicalPath,
				ArtifactType:    model.ArtifactOutlookMailbox,
				SourceReference: attRef,
				Parser:          parserName,
				Confidence:      0.95,
				Extra:           attExtra,
			})
			attRaw, _ := json.Marshal(attExtra)
			out.Raw = append(out.Raw, model.RawEvidence{
				SourceReference: attRef,
				Raw:             string(attRaw),
			})
			cov.Mapped++
		}
	}

	if skippedEmptyContacts > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("outlookpff: skipped %d non-message/contact entries with no mail headers, timestamps, body, or attachments", skippedEmptyContacts))
	}
	if cov.LimitReached {
		cov.Notes = append(cov.Notes, fmt.Sprintf("outlookpff: reached bounded ceiling of %d emitted events", maxMessages))
	}
	out.Coverage = cov
	return out, nil
}

// ---------------- Low-level MS-PST / MS-OST Reader ----------------

type bbtEntry struct {
	ib         uint64
	cb         uint32
	isInternal bool
}

type nbtEntry struct {
	bidData   uint64
	bidSub    uint64
	nidParent uint32
}

type pffDB struct {
	r           io.ReaderAt
	size        int64
	wVer        uint16
	cryptMethod byte
	pageSize    int
	bbt         map[uint64]bbtEntry
	nbt         map[uint64]nbtEntry
	pagesRead   int
	visitedBBT  map[uint64]bool
	visitedNBT  map[uint64]bool
}

func openPFF(r io.ReaderAt, size int64) (*pffDB, error) {
	var hdr [564]byte
	if _, err := r.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("%w: reading header: %v", ErrNotPFF, err)
	}
	if string(hdr[:4]) != pffMagic {
		return nil, ErrNotPFF
	}
	wVer := binary.LittleEndian.Uint16(hdr[10:12])
	if wVer != wVerUnicode && wVer != wVerOST2013 {
		return nil, fmt.Errorf("%w: unsupported PFF version %d", ErrNotPFF, wVer)
	}

	pageSize := 512
	if wVer == wVerOST2013 {
		pageSize = 4096
	}
	nbtIB := binary.LittleEndian.Uint64(hdr[224:232])
	bbtIB := binary.LittleEndian.Uint64(hdr[240:248])
	cryptMethod := hdr[513]

	db := &pffDB{
		r:           r,
		size:        size,
		wVer:        wVer,
		cryptMethod: cryptMethod,
		pageSize:    pageSize,
		bbt:         make(map[uint64]bbtEntry),
		nbt:         make(map[uint64]nbtEntry),
		visitedBBT:  make(map[uint64]bool),
		visitedNBT:  make(map[uint64]bool),
	}
	if bbtIB > 0 {
		db.walkBBT(bbtIB, 0)
	}
	if nbtIB > 0 {
		db.walkNBT(nbtIB, 0)
	}
	if len(db.bbt) == 0 && len(db.nbt) == 0 {
		return nil, fmt.Errorf("%w: empty or unreadable BBT/NBT tables", ErrNotPFF)
	}
	return db, nil
}

func (db *pffDB) readPage(ib uint64) ([]byte, bool) {
	if db.pagesRead >= maxBTreePages {
		return nil, false
	}
	if ib+uint64(db.pageSize) > uint64(db.size) {
		return nil, false
	}
	buf := make([]byte, db.pageSize)
	if _, err := db.r.ReadAt(buf, int64(ib)); err != nil {
		return nil, false
	}
	db.pagesRead++
	return buf, true
}

func (db *pffDB) pageFooter(page []byte) (cEnt, cbEnt, cLevel int, ok bool) {
	if db.wVer == wVerOST2013 {
		if len(page) < 4062 {
			return 0, 0, 0, false
		}
		cEnt = int(binary.LittleEndian.Uint16(page[4056:4058]))
		cbEnt = int(page[4060])
		cLevel = int(page[4061])
		if cbEnt <= 0 || cEnt*cbEnt > 4056 {
			return 0, 0, 0, false
		}
		return cEnt, cbEnt, cLevel, true
	}
	// Unicode wVer == 23: 512-byte page, entries in [0..488), footer at 488.
	if len(page) < 492 {
		return 0, 0, 0, false
	}
	cEnt = int(page[488])
	cbEnt = int(page[490])
	cLevel = int(page[491])
	if cbEnt <= 0 || cEnt*cbEnt > 488 {
		return 0, 0, 0, false
	}
	return cEnt, cbEnt, cLevel, true
}

func (db *pffDB) walkBBT(ib uint64, depth int) {
	if depth > maxBTreeDepth || db.visitedBBT[ib] {
		return
	}
	db.visitedBBT[ib] = true
	page, ok := db.readPage(ib)
	if !ok {
		return
	}
	cEnt, cbEnt, cLevel, ok := db.pageFooter(page)
	if !ok {
		return
	}
	for i := 0; i < cEnt; i++ {
		off := i * cbEnt
		if cLevel == 0 {
			if off+18 > len(page) {
				break
			}
			bid := binary.LittleEndian.Uint64(page[off : off+8])
			blkIB := binary.LittleEndian.Uint64(page[off+8 : off+16])
			cb := uint32(binary.LittleEndian.Uint16(page[off+16 : off+18]))
			db.bbt[bid&^uint64(1)] = bbtEntry{
				ib:         blkIB,
				cb:         cb,
				isInternal: (bid & 1) != 0,
			}
		} else {
			if off+24 > len(page) {
				break
			}
			childIB := binary.LittleEndian.Uint64(page[off+16 : off+24])
			db.walkBBT(childIB, depth+1)
		}
	}
}

func (db *pffDB) walkNBT(ib uint64, depth int) {
	if depth > maxBTreeDepth || db.visitedNBT[ib] {
		return
	}
	db.visitedNBT[ib] = true
	page, ok := db.readPage(ib)
	if !ok {
		return
	}
	cEnt, cbEnt, cLevel, ok := db.pageFooter(page)
	if !ok {
		return
	}
	for i := 0; i < cEnt; i++ {
		off := i * cbEnt
		if cLevel == 0 {
			if off+28 > len(page) {
				break
			}
			nid := binary.LittleEndian.Uint64(page[off : off+8])
			bidData := binary.LittleEndian.Uint64(page[off+8 : off+16])
			bidSub := binary.LittleEndian.Uint64(page[off+16 : off+24])
			nidParent := binary.LittleEndian.Uint32(page[off+24 : off+28])
			db.nbt[nid] = nbtEntry{bidData: bidData, bidSub: bidSub, nidParent: nidParent}
		} else {
			if off+24 > len(page) {
				break
			}
			childIB := binary.LittleEndian.Uint64(page[off+16 : off+24])
			db.walkNBT(childIB, depth+1)
		}
	}
}

func (db *pffDB) readRawBlock(bid uint64) []byte {
	ent, ok := db.bbt[bid&^uint64(1)]
	if !ok || ent.cb == 0 || ent.ib+uint64(ent.cb) > uint64(db.size) {
		return nil
	}
	raw := make([]byte, ent.cb)
	if _, err := db.r.ReadAt(raw, int64(ent.ib)); err != nil {
		return nil
	}
	// Internal blocks (XBLOCK/XXBLOCK/SLBLOCK/SIBLOCK) are never encrypted or zlib-compressed.
	if (bid&2) != 0 || ent.isInternal {
		return raw
	}
	if db.wVer == wVerOST2013 {
		if len(raw) >= 2 && raw[0] == 0x78 && (raw[1] == 0x01 || raw[1] == 0x5e || raw[1] == 0x9c || raw[1] == 0xda) {
			if zr, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
				dec, derr := io.ReadAll(io.LimitReader(zr, maxDecompressBytes))
				_ = zr.Close()
				if derr == nil && len(dec) > 0 {
					return dec
				}
			}
		}
	}
	if db.cryptMethod == 1 {
		for i, b := range raw {
			raw[i] = mpbbR[b]
		}
	}
	return raw
}

func (db *pffDB) readDataBlocks(bid uint64, depth int) [][]byte {
	if bid == 0 || depth > 4 {
		return nil
	}
	raw := db.readRawBlock(bid)
	if len(raw) == 0 {
		return nil
	}
	if (bid&2) != 0 && len(raw) >= 8 && raw[0] == 0x01 {
		cLevel := raw[1]
		cEnt := int(binary.LittleEndian.Uint16(raw[2:4]))
		var out [][]byte
		for i := 0; i < cEnt; i++ {
			off := 8 + i*8
			if off+8 > len(raw) {
				break
			}
			subBID := binary.LittleEndian.Uint64(raw[off : off+8])
			if cLevel == 1 {
				if blk := db.readRawBlock(subBID); len(blk) > 0 {
					out = append(out, blk)
				}
			} else {
				out = append(out, db.readDataBlocks(subBID, depth+1)...)
			}
		}
		return out
	}
	return [][]byte{raw}
}

func (db *pffDB) readDataTree(bid uint64) []byte {
	blks := db.readDataBlocks(bid, 0)
	if len(blks) == 0 {
		return nil
	}
	if len(blks) == 1 {
		return blks[0]
	}
	total := 0
	for _, b := range blks {
		total += len(b)
		if int64(total) > maxDecompressBytes {
			break
		}
	}
	var buf bytes.Buffer
	buf.Grow(total)
	for _, b := range blks {
		if int64(buf.Len()+len(b)) > maxDecompressBytes {
			rem := int(maxDecompressBytes) - buf.Len()
			if rem > 0 {
				buf.Write(b[:rem])
			}
			break
		}
		buf.Write(b)
	}
	return buf.Bytes()
}

type subnodeEntry struct {
	bidData uint64
	bidSub  uint64
}

func (db *pffDB) readSubnodes(bidSub uint64, depth int) map[uint32]subnodeEntry {
	out := make(map[uint32]subnodeEntry)
	if bidSub == 0 || depth > 4 {
		return out
	}
	raw := db.readRawBlock(bidSub)
	if len(raw) < 8 || raw[0] != 0x02 {
		return out
	}
	cLevel := raw[1]
	cEnt := int(binary.LittleEndian.Uint16(raw[2:4]))
	switch cLevel {
	case 0: // SLBLOCK: nid(8), bidData(8), bidSub(8) = 24 bytes
		for i := 0; i < cEnt; i++ {
			off := 8 + i*24
			if off+24 > len(raw) {
				break
			}
			snid := binary.LittleEndian.Uint64(raw[off : off+8])
			sbd := binary.LittleEndian.Uint64(raw[off+8 : off+16])
			sbs := binary.LittleEndian.Uint64(raw[off+16 : off+24])
			out[uint32(snid&0xFFFFFFFF)] = subnodeEntry{bidData: sbd, bidSub: sbs}
		}
	case 1: // SIBLOCK: nid(8), bid(8) = 16 bytes
		for i := 0; i < cEnt; i++ {
			off := 8 + i*16
			if off+16 > len(raw) {
				break
			}
			sbid := binary.LittleEndian.Uint64(raw[off+8 : off+16])
			for k, v := range db.readSubnodes(sbid, depth+1) {
				out[k] = v
			}
		}
	}
	return out
}

func hnGet(blocks [][]byte, hid uint32) []byte {
	if hid == 0 || (hid&0x1F) != 0 {
		return nil
	}
	idx := int((hid >> 5) & 0x7FF)
	blkIdx := int(hid >> 16)
	if blkIdx < 0 || blkIdx >= len(blocks) {
		return nil
	}
	blk := blocks[blkIdx]
	if len(blk) < 4 {
		return nil
	}
	ibHnpm := int(binary.LittleEndian.Uint16(blk[0:2]))
	if ibHnpm+4 > len(blk) {
		return nil
	}
	cAlloc := int(binary.LittleEndian.Uint16(blk[ibHnpm : ibHnpm+2]))
	if idx <= 0 || idx > cAlloc {
		return nil
	}
	rgibOff := ibHnpm + 4 + (idx-1)*2
	if rgibOff+4 > len(blk) {
		return nil
	}
	start := int(binary.LittleEndian.Uint16(blk[rgibOff : rgibOff+2]))
	end := int(binary.LittleEndian.Uint16(blk[rgibOff+2 : rgibOff+4]))
	if start > end || end > len(blk) {
		return nil
	}
	return blk[start:end]
}

type propVal struct {
	ptype uint16
	str   string
	raw   []byte
	ts    time.Time
	u32   uint32
}

func (db *pffDB) parsePC(blocks [][]byte, subs map[uint32]subnodeEntry) map[uint16]propVal {
	out := make(map[uint16]propVal)
	if len(blocks) == 0 || len(blocks[0]) < 12 {
		return out
	}
	if blocks[0][2] != 0xEC || blocks[0][3] != 0xBC {
		return out
	}
	hidUserRoot := binary.LittleEndian.Uint32(blocks[0][4:8])
	bth := hnGet(blocks, hidUserRoot)
	if len(bth) < 8 {
		return out
	}
	cbKey := int(bth[1])
	cbEnt := int(bth[2])
	bIdxLevels := int(bth[3])
	hidRoot := binary.LittleEndian.Uint32(bth[4:8])
	if cbKey != 2 || cbEnt != 6 || bIdxLevels > 8 {
		return out
	}

	type rawProp struct {
		id    uint16
		ptype uint16
		hnid  uint32
	}
	var rawProps []rawProp
	var walkBTH func(hid uint32, level int)
	walkBTH = func(hid uint32, level int) {
		node := hnGet(blocks, hid)
		if len(node) == 0 {
			return
		}
		if level == 0 {
			recSize := cbKey + cbEnt
			for i := 0; i+recSize <= len(node); i += recSize {
				pid := binary.LittleEndian.Uint16(node[i : i+2])
				pt := binary.LittleEndian.Uint16(node[i+2 : i+4])
				val := binary.LittleEndian.Uint32(node[i+4 : i+8])
				rawProps = append(rawProps, rawProp{id: pid, ptype: pt, hnid: val})
			}
			return
		}
		recSize := cbKey + 4
		for i := 0; i+recSize <= len(node); i += recSize {
			childHID := binary.LittleEndian.Uint32(node[i+cbKey : i+recSize])
			walkBTH(childHID, level-1)
		}
	}
	walkBTH(hidRoot, bIdxLevels)

	for _, rp := range rawProps {
		switch rp.ptype {
		case 0x0002, 0x0003, 0x000B:
			out[rp.id] = propVal{ptype: rp.ptype, u32: rp.hnid}
		case 0x0040: // PT_SYSTIME (FILETIME)
			if raw := hnGet(blocks, rp.hnid); len(raw) >= 8 {
				ft := binary.LittleEndian.Uint64(raw[:8])
				if t, ok := filetimeToUTC(ft); ok {
					out[rp.id] = propVal{ptype: rp.ptype, ts: t}
				}
			}
		case 0x001F, 0x001E, 0x0102:
			var raw []byte
			if (rp.hnid & 0x1F) == 0 {
				raw = hnGet(blocks, rp.hnid)
			} else if sub, ok := subs[rp.hnid]; ok {
				raw = db.readDataTree(sub.bidData)
			}
			if raw == nil {
				continue
			}
			switch rp.ptype {
			case 0x001F:
				out[rp.id] = propVal{ptype: rp.ptype, str: decodeUTF16LE(raw)}
			case 0x001E:
				out[rp.id] = propVal{ptype: rp.ptype, str: strings.TrimRight(string(raw), "\x00")}
			case 0x0102:
				out[rp.id] = propVal{ptype: rp.ptype, raw: raw}
			}
		}
	}
	return out
}

// ---------------- MAPI Message Extraction ----------------

type parsedAttachment struct {
	filename string
	mimeType string
	size     int
	sha256   string
}

type parsedMessage struct {
	from         string
	to           string
	cc           string
	bcc          string
	bccAddrs     []string
	subject      string
	headers      string
	submitTime   time.Time
	deliveryTime time.Time
	createTime   time.Time
	bodyPreview  string
	bodyURLs     []string
	execURLs     []string
	awsKeyIDs    []string
	attachments  []parsedAttachment
}

func extractMessage(db *pffDB, props map[uint16]propVal, subs map[uint32]subnodeEntry) parsedMessage {
	var m parsedMessage
	m.subject = strings.TrimSpace(props[0x0037].str)
	m.from = firstNonEmpty(
		strings.TrimSpace(props[0x0C1F].str),
		strings.TrimSpace(props[0x0065].str),
		strings.TrimSpace(props[0x0C1A].str),
	)
	m.to = strings.TrimSpace(props[0x0E04].str)
	m.cc = strings.TrimSpace(props[0x0E03].str)
	m.bcc = strings.TrimSpace(props[0x0E02].str)
	m.headers = props[0x007D].str
	m.submitTime = props[0x0039].ts
	m.deliveryTime = props[0x0E06].ts
	m.createTime = props[0x3007].ts

	// Parse RFC 5322 transport headers if present (enriches From/To/Cc/Bcc/Date).
	if strings.TrimSpace(m.headers) != "" {
		if parsed, err := mail.ReadMessage(strings.NewReader(m.headers + "\r\n\r\n")); err == nil {
			if m.from == "" {
				m.from = strings.TrimSpace(parsed.Header.Get("From"))
			}
			if m.to == "" {
				m.to = strings.TrimSpace(parsed.Header.Get("To"))
			}
			if m.cc == "" {
				m.cc = strings.TrimSpace(parsed.Header.Get("Cc"))
			}
			if hdrBcc := strings.TrimSpace(parsed.Header.Get("Bcc")); hdrBcc != "" {
				if m.bcc == "" {
					m.bcc = hdrBcc
				}
				m.bccAddrs = uniqueEmails(hdrBcc)
			}
			if m.submitTime.IsZero() {
				if dt, err := parsed.Header.Date(); err == nil {
					m.submitTime = dt.UTC()
				}
			}
		}
	}
	if len(m.bccAddrs) == 0 && m.bcc != "" {
		m.bccAddrs = uniqueEmails(m.bcc)
	}

	// Body text & HTML inspection for URLs and cloud credential indicators.
	plainBody := props[0x1000].str
	htmlBody := string(props[0x1013].raw)
	if htmlBody == "" {
		htmlBody = props[0x1013].str
	}

	urlSet := make(map[string]bool)
	execSet := make(map[string]bool)
	for _, src := range []string{plainBody, htmlBody} {
		for _, rawURL := range reURL.FindAllString(src, maxBodyURLs) {
			u := strings.TrimRight(rawURL, ".,;)>'\"")
			if u == "" || isBenignSchemaURL(u) {
				continue
			}
			urlSet[u] = true
			if isExecutableURL(u) {
				execSet[u] = true
			}
		}
	}
	m.bodyURLs = sortedMapKeys(urlSet, maxBodyURLs)
	m.execURLs = sortedMapKeys(execSet, maxBodyURLs)

	cleanBody := strings.TrimSpace(plainBody)
	if cleanBody == "" && htmlBody != "" {
		cleanBody = stripHTML(htmlBody)
	}
	m.bodyPreview = clip(cleanBody, maxBodyPreview)

	keySet := make(map[string]bool)
	for _, match := range reAWSAccessKey.FindAllStringSubmatch(cleanBody, 8) {
		if len(match) >= 2 {
			keySet[match[1]] = true
		}
	}
	m.awsKeyIDs = sortedMapKeys(keySet, 8)

	// Extract attachment subnodes deterministically.
	attNIDs := make([]uint32, 0)
	for snid := range subs {
		if (snid & 0x1F) == nidTypeAttach {
			attNIDs = append(attNIDs, snid)
		}
	}
	sort.Slice(attNIDs, func(i, j int) bool { return attNIDs[i] < attNIDs[j] })
	for _, snid := range attNIDs {
		if len(m.attachments) >= maxAttachmentsPer {
			break
		}
		sub := subs[snid]
		ablks := db.readDataBlocks(sub.bidData, 0)
		asubs := db.readSubnodes(sub.bidSub, 0)
		ap := db.parsePC(ablks, asubs)
		fn := firstNonEmpty(strings.TrimSpace(ap[0x3707].str), strings.TrimSpace(ap[0x3704].str))
		if fn == "" {
			continue
		}
		data := ap[0x3701].raw
		sum := sha256.Sum256(data)
		m.attachments = append(m.attachments, parsedAttachment{
			filename: fn,
			mimeType: strings.TrimSpace(ap[0x370E].str),
			size:     len(data),
			sha256:   hex.EncodeToString(sum[:]),
		})
	}
	return m
}

func (m parsedMessage) isEmptyContactCard() bool {
	return m.from == "" &&
		m.to == "" &&
		m.cc == "" &&
		m.bcc == "" &&
		strings.TrimSpace(m.headers) == "" &&
		m.submitTime.IsZero() &&
		m.deliveryTime.IsZero() &&
		m.bodyPreview == "" &&
		len(m.bodyURLs) == 0 &&
		len(m.attachments) == 0
}

func (m parsedMessage) bestTimestamp() time.Time {
	if !m.submitTime.IsZero() {
		return m.submitTime
	}
	if !m.deliveryTime.IsZero() {
		return m.deliveryTime
	}
	return m.createTime
}

func (m parsedMessage) attachNames() []string {
	out := make([]string, 0, len(m.attachments))
	for _, a := range m.attachments {
		out = append(out, a.filename)
	}
	return out
}

func (m parsedMessage) toExtra(wVer uint16) map[string]string {
	ex := map[string]string{
		"mailbox_format":   fmt.Sprintf("outlook_pff_v%d", wVer),
		"attachment_count": strconv.Itoa(len(m.attachments)),
	}
	setIfNotEmpty(ex, "mail_from", clip(m.from, maxFieldLen))
	setIfNotEmpty(ex, "mail_to", clip(m.to, maxFieldLen))
	setIfNotEmpty(ex, "mail_cc", clip(m.cc, maxFieldLen))
	setIfNotEmpty(ex, "mail_bcc", clip(m.bcc, maxFieldLen))
	if len(m.bccAddrs) > 0 {
		ex["bcc_recipient_count"] = strconv.Itoa(len(m.bccAddrs))
	}
	setIfNotEmpty(ex, "mail_subject", clip(m.subject, maxFieldLen))
	setIfNotEmpty(ex, "mail_submit_time", fmtOptTime(m.submitTime))
	setIfNotEmpty(ex, "mail_delivery_time", fmtOptTime(m.deliveryTime))
	if names := m.attachNames(); len(names) > 0 {
		ex["attachment_names"] = clip(strings.Join(names, ","), maxFieldLen)
	}
	if len(m.bodyURLs) > 0 {
		ex["body_urls"] = clip(strings.Join(m.bodyURLs, ","), maxFieldLen)
	}
	if len(m.execURLs) > 0 {
		ex["executable_urls"] = clip(strings.Join(m.execURLs, ","), maxFieldLen)
		ex["has_executable_url"] = "true"
	}
	if len(m.awsKeyIDs) > 0 {
		ex["cloud_credential_indicator"] = "true"
		ex["aws_access_key_ids"] = strings.Join(m.awsKeyIDs, ",")
	}
	setIfNotEmpty(ex, "body_preview", m.bodyPreview)
	return ex
}

// ---------------- Helpers ----------------

func filetimeToUTC(ft uint64) (time.Time, bool) {
	// Windows FILETIME: 100-ns intervals since 1601-01-01 UTC.
	// Accept plausible range 1980-01-01 .. 2100-01-01.
	const (
		epochDiff = 116444736000000000
		minFT     = 119600064000000000 // ~1980
		maxFT     = 157469184000000000 // ~2100
	)
	if ft < minFT || ft > maxFT {
		return time.Time{}, false
	}
	unix100ns := int64(ft - epochDiff)
	sec := unix100ns / 10_000_000
	nsec := (unix100ns % 10_000_000) * 100
	return time.Unix(sec, nsec).UTC(), true
}

func decodeUTF16LE(raw []byte) string {
	n := len(raw) / 2
	if n == 0 {
		return ""
	}
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
	}
	for len(u16) > 0 && u16[len(u16)-1] == 0 {
		u16 = u16[:len(u16)-1]
	}
	return string(utf16.Decode(u16))
}

func stripHTML(s string) string {
	s = reHTMLStyleTag.ReplaceAllString(s, " ")
	s = reHTMLScriptTag.ReplaceAllString(s, " ")
	s = reHTMLTag.ReplaceAllString(s, " ")
	s = strings.ReplaceAll(s, "&nbsp;", " ")
	s = strings.ReplaceAll(s, "&amp;", "&")
	s = strings.ReplaceAll(s, "&lt;", "<")
	s = strings.ReplaceAll(s, "&gt;", ">")
	s = strings.ReplaceAll(s, "&#39;", "'")
	s = strings.ReplaceAll(s, "&quot;", `"`)
	return strings.TrimSpace(reWhitespace.ReplaceAllString(s, " "))
}

func uniqueEmails(s string) []string {
	matches := reEmailAddr.FindAllString(s, 512)
	seen := make(map[string]bool, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		low := strings.ToLower(m)
		if !seen[low] {
			seen[low] = true
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

func isBenignSchemaURL(u string) bool {
	low := strings.ToLower(u)
	for _, dom := range benignURLDomains {
		if strings.Contains(low, "://"+dom+"/") || strings.HasSuffix(low, "://"+dom) {
			return true
		}
	}
	return false
}

func isExecutableURL(u string) bool {
	clean := u
	if q := strings.IndexAny(clean, "?#"); q >= 0 {
		clean = clean[:q]
	}
	ext := strings.ToLower(path.Ext(clean))
	return execURLExts[ext]
}

func hasDoubleExtension(fn string) bool {
	low := strings.ToLower(strings.TrimSpace(fn))
	ext1 := path.Ext(low)
	if !dangerousAttachExts[ext1] {
		return false
	}
	stem := strings.TrimSuffix(low, ext1)
	ext2 := path.Ext(stem)
	switch ext2 {
	case ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
		".txt", ".rtf", ".jpg", ".jpeg", ".png", ".gif", ".tif", ".tiff", ".bmp":
		return true
	}
	return false
}

func isDangerousAttachExt(fn string) bool {
	return dangerousAttachExts[strings.ToLower(path.Ext(strings.TrimSpace(fn)))]
}

func sortedMapKeys(m map[string]bool, max int) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func setIfNotEmpty(m map[string]string, k, v string) {
	if v != "" {
		m[k] = v
	}
}

func fmtOptTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}
