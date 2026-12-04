package ad1

import (
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// EntryType mirrors AD1's on-disk FileEntry.type enum.
type EntryType uint32

const (
	EntryTypeFile        EntryType = 0x0
	EntryTypeUnknownFile EntryType = 0x1
	EntryTypeDeleted     EntryType = 0x2
	EntryTypeDirectory   EntryType = 0x5
)

// Metadata type IDs this package reads. AD1 carries dozens more (NTFS
// attributes, ACLs, MFT record numbers, ...) that Tracefall's catalog has
// no use for -- see the package doc comment on scope.
const (
	MetaFileSize     = 0x3
	MetaDateAccessed = 0x7
	MetaDateCreated  = 0x8
	MetaDateModified = 0x9
	MetaMD5          = 0x5001
	MetaSHA1         = 0x5002
)

// Entry is one file or directory cataloged from an AD1 image -- the unit
// internal/api turns into a model.SourceFile row (see docs/ad1-ingestion.md).
type Entry struct {
	Path  string // forward-slash path from the image's declared root (Container.RootName), e.g. "C:/Users/jdoe/NTUSER.DAT"
	Name  string // basename
	IsDir bool

	// SizeBytes is the FileSize metadata value if present, else the raw
	// FileEntry.size field (0 for directories and files with no
	// recorded size). Never guessed beyond that fallback.
	SizeBytes int64

	// MD5/SHA1 are the hash AD1 itself recorded during acquisition, if
	// FTK Imager was configured to compute one -- often absent. This is
	// a hash AD1 *reported*, not one Tracefall independently verified;
	// see internal/model.SourceFile.EmbeddedHash's doc comment for how
	// this is surfaced and why it's kept clearly distinct from the
	// SHA-256 Tracefall computes itself once a file is actually
	// imported.
	MD5, SHA1 string

	// Timestamps default to the zero time.Time (never fabricated) when
	// the corresponding metadata item is absent.
	AccessedAt, CreatedAt, ModifiedAt time.Time

	// entryOffset/childOffset are internal, used by Extract to relocate
	// this entry's chunk table without re-walking the whole tree.
	entryOffset int64
	zlibMeta    uint64
	rawSize     uint64
}

// rawFileEntry is the fixed-size-prefix portion of FileEntry (see the
// package doc comment's derived layout) -- next/child/meta/zlib_meta are
// stream offsets, not sequential positions, so nothing after `name` (the
// trailing parent_index field) needs to be read; every traversal here is
// offset-driven, never sequential.
type rawFileEntry struct {
	next, child, meta, zlibMeta, size uint64
	entryType                         EntryType
	name                              string
}

const FileEntryFixedSize = 48

func readRawFileEntry(sr io.ReaderAt, off int64, limits Limits) (rawFileEntry, error) {
	hdr := make([]byte, FileEntryFixedSize)
	if _, err := sr.ReadAt(hdr, off); err != nil {
		return rawFileEntry{}, fmt.Errorf("%w: reading file entry at %d: %v", ErrCorrupt, off, err)
	}
	e := rawFileEntry{
		next:      binary.LittleEndian.Uint64(hdr[0:8]),
		child:     binary.LittleEndian.Uint64(hdr[8:16]),
		meta:      binary.LittleEndian.Uint64(hdr[16:24]),
		zlibMeta:  binary.LittleEndian.Uint64(hdr[24:32]),
		size:      binary.LittleEndian.Uint64(hdr[32:40]),
		entryType: EntryType(binary.LittleEndian.Uint32(hdr[40:44])),
	}
	nameLen := binary.LittleEndian.Uint32(hdr[44:48])
	if int(nameLen) > limits.MaxNameBytes {
		return rawFileEntry{}, fmt.Errorf("%w: entry name length %d at offset %d exceeds limit %d", ErrLimitExceeded, nameLen, off, limits.MaxNameBytes)
	}
	nameBuf := make([]byte, nameLen)
	if nameLen > 0 {
		if _, err := sr.ReadAt(nameBuf, off+FileEntryFixedSize); err != nil {
			return rawFileEntry{}, fmt.Errorf("%w: reading entry name at %d: %v", ErrCorrupt, off, err)
		}
	}
	e.name = strings.TrimRight(string(nameBuf), "\x00")
	return e, nil
}

// validateEntryName rejects a FileEntry name that isn't a plain single
// path component -- a name containing a path separator (forward or back
// slash), a NUL byte, or that is empty, ".", or ".." would let a
// corrupt-or-hostile AD1 image escape Container.Walk's path-prefix
// construction (e.g. a name of "../../../../etc/passwd" attempting to
// climb out of internal/api's extraction directory once Walk's output
// reaches Extract/extractAD1Entry). Every real name AD1 stores is one
// filename component; anything else fails closed here, the same
// "reject the whole entry rather than silently sanitize it" approach
// internal/archive's safeJoin takes for a zip entry name -- see that
// package's doc comment.
func validateEntryName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("%w: invalid entry name %q", ErrCorrupt, name)
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("%w: entry name %q contains a path separator or NUL byte", ErrCorrupt, name)
	}
	return nil
}

// normalizeCustomContentRootVolume converts an FTK Imager Custom Content drive
// or physical-drive multi-partition volume folder name into a single safe ASCII
// virtual directory component:
//   - Drive roots: `C:\:NONAME [NTFS]`, `D:\:Volume [FAT32]`, `C:\` -> `C`, `D`
//   - Physical drive multi-partition roots:
//     `\\.\PHYSICALDRIVE0:Partition 2 [40095MB]:NONAME [NTFS]` -> `PHYSICALDRIVE0_Partition_2_NONAME`
//     `\\.\PHYSICALDRIVE0:Partition 3 [512MB]:Data [NTFS]`     -> `PHYSICALDRIVE0_Partition_3_Data`
//
// FTK Imager Custom Content images may place these volume folders at depth 0 or
// nested inside a top-level virtual container folder (e.g.
// `Image/C:\:NONAME [NTFS]/Windows/...`). Only strictly matched volume tokens
// without traversal sequences (`..`), additional path separators, or NUL bytes
// are accepted; all other names containing path separators fail closed in
// validateEntryName.
func normalizeCustomContentRootVolume(name string) (string, bool) {
	if strings.HasPrefix(name, `\\.\`) {
		return normalizePhysicalDriveRootVolume(name[4:])
	}
	if len(name) < 3 {
		return "", false
	}
	drive := name[0]
	if !((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')) {
		return "", false
	}
	if name[1] != ':' || name[2] != '\\' {
		return "", false
	}
	rest := name[3:]
	if rest == "" {
		return strings.ToUpper(name[:1]), true
	}
	// FTK Imager Custom Content appends ":<VolumeLabel> [<FS>]" (for example
	// `C:\:NONAME [NTFS]`) after `C:\`. Reject any additional path separators,
	// traversal tokens, or NUL bytes, and require a recognized bracketed
	// filesystem tag at the end.
	if rest[0] != ':' || strings.ContainsAny(rest, "/\\\x00") || strings.Contains(rest, "..") {
		return "", false
	}
	if !hasKnownVolumeFSTag(rest) {
		return "", false
	}
	return strings.ToUpper(name[:1]), true
}

// normalizePhysicalDriveRootVolume validates and normalizes the suffix after
// `\\.\` in an FTK Imager physical-drive multi-partition root directory name.
func normalizePhysicalDriveRootVolume(afterPrefix string) (string, bool) {
	if afterPrefix == "" || strings.ContainsAny(afterPrefix, "/\\\x00") || strings.Contains(afterPrefix, "..") {
		return "", false
	}
	parts := strings.Split(afterPrefix, ":")
	if len(parts) < 1 || len(parts) > 3 {
		return "", false
	}

	device, ok := parsePhysicalDriveToken(parts[0])
	if !ok {
		return "", false
	}
	if len(parts) == 1 {
		return device, true
	}

	if len(parts) == 2 {
		if partSeg, ok := parsePartitionSegment(parts[1]); ok {
			return device + "_" + partSeg, true
		}
		if labelSeg, ok := parseVolumeLabelWithFSTag(parts[1]); ok {
			if labelSeg == "" {
				return device, true
			}
			return device + "_" + labelSeg, true
		}
		return "", false
	}

	// len(parts) == 3: PHYSICALDRIVEn : Partition M [size] : Label [FS]
	partSeg, ok := parsePartitionSegment(parts[1])
	if !ok {
		return "", false
	}
	labelSeg, ok := parseVolumeLabelWithFSTag(parts[2])
	if !ok {
		return "", false
	}
	if labelSeg == "" {
		return device + "_" + partSeg, true
	}
	return device + "_" + partSeg + "_" + labelSeg, true
}

func parsePhysicalDriveToken(tok string) (string, bool) {
	upper := strings.ToUpper(tok)
	const prefix = "PHYSICALDRIVE"
	if !strings.HasPrefix(upper, prefix) {
		return "", false
	}
	digits := upper[len(prefix):]
	if digits == "" {
		return "", false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return "", false
		}
	}
	return prefix + digits, true
}

// parsePartitionSegment matches FTK Imager partition descriptors such as
// `Partition 2 [40095MB]`, `Partition 3 [512MB]`, or `Partition 1`, returning
// `Partition_2`, `Partition_3`, `Partition_1`.
func parsePartitionSegment(seg string) (string, bool) {
	s := strings.TrimSpace(seg)
	if len(s) < len("Partition 0") {
		return "", false
	}
	if !strings.EqualFold(s[:len("Partition ")], "Partition ") {
		return "", false
	}
	rest := strings.TrimSpace(s[len("Partition "):])
	// Optional trailing bracketed size or metadata tag, e.g. `[40095MB]`.
	if open := strings.IndexByte(rest, '['); open >= 0 {
		if !strings.HasSuffix(rest, "]") {
			return "", false
		}
		rest = strings.TrimSpace(rest[:open])
	}
	if rest == "" {
		return "", false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return "", false
		}
	}
	return "Partition_" + rest, true
}

// parseVolumeLabelWithFSTag validates a `<Label> [<FS>]` token using
// hasKnownVolumeFSTag and returns a sanitized ASCII label (empty if unlabeled).
func parseVolumeLabelWithFSTag(seg string) (string, bool) {
	if !hasKnownVolumeFSTag(":" + seg) {
		return "", false
	}
	open := strings.LastIndexByte(seg, '[')
	if open < 0 {
		return "", false
	}
	rawLabel := strings.TrimSpace(seg[:open])
	return sanitizeVirtualSegment(rawLabel), true
}

func sanitizeVirtualSegment(s string) string {
	var b strings.Builder
	prevUnderscore := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
			prevUnderscore = false
			continue
		}
		if b.Len() > 0 && !prevUnderscore {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	return strings.Trim(b.String(), "_")
}

func hasKnownVolumeFSTag(rest string) bool {
	if !strings.HasSuffix(rest, "]") {
		return false
	}
	open := strings.LastIndexByte(rest, '[')
	if open < 1 {
		return false
	}
	tag := strings.ToUpper(strings.TrimSpace(rest[open+1 : len(rest)-1]))
	switch tag {
	case "NTFS", "FAT", "FAT12", "FAT16", "FAT32", "EXFAT",
		"EXT2", "EXT3", "EXT4", "REFS", "XFS", "BTRFS", "APFS", "HFS", "HFS+", "UDF", "CDFS", "ISO9660":
		return true
	}
	return false
}

type rawMeta struct {
	next     uint64
	category uint32
	typ      uint32
	data     []byte
}

const metaFixedSize = 20

func readRawMeta(sr io.ReaderAt, off int64, limits Limits) (rawMeta, error) {
	hdr := make([]byte, metaFixedSize)
	if _, err := sr.ReadAt(hdr, off); err != nil {
		return rawMeta{}, fmt.Errorf("%w: reading metadata at %d: %v", ErrCorrupt, off, err)
	}
	m := rawMeta{
		next:     binary.LittleEndian.Uint64(hdr[0:8]),
		category: binary.LittleEndian.Uint32(hdr[8:12]),
		typ:      binary.LittleEndian.Uint32(hdr[12:16]),
	}
	length := binary.LittleEndian.Uint32(hdr[16:20])
	if int(length) > limits.MaxMetaBytes {
		return rawMeta{}, fmt.Errorf("%w: metadata value length %d at offset %d exceeds limit %d", ErrLimitExceeded, length, off, limits.MaxMetaBytes)
	}
	if length > 0 {
		data := make([]byte, length)
		if _, err := sr.ReadAt(data, off+metaFixedSize); err != nil {
			return rawMeta{}, fmt.Errorf("%w: reading metadata value at %d: %v", ErrCorrupt, off, err)
		}
		m.data = data
	}
	return m, nil
}

// maxMetaChainItems bounds how many linked FileMeta entries are followed
// for a single FileEntry -- deliberately much smaller than
// Limits.MaxEntries (which bounds the whole tree): a real entry carries a
// few dozen metadata items at most, so a chain anywhere near this length
// is either corrupt or hostile (e.g. a cycle crafted to multiply cost by
// MaxEntries per node). See Walk's doc comment for the tree-level cap.
const maxMetaChainItems = 256

// readMetaChain follows a FileEntry's `meta` linked list and returns the
// values found, keyed by type (a later entry with the same type
// overwrites an earlier one, matching the reference implementation's
// dict-building behavior).
func readMetaChain(sr io.ReaderAt, off uint64, streamLen int64, limits Limits) (map[uint32]rawMeta, error) {
	result := map[uint32]rawMeta{}
	visited := 0
	for off != 0 {
		visited++
		if visited > maxMetaChainItems {
			return nil, fmt.Errorf("%w: metadata chain exceeds %d items (possible cycle)", ErrLimitExceeded, maxMetaChainItems)
		}
		if int64(off) < 0 || int64(off) >= streamLen {
			return nil, fmt.Errorf("%w: metadata offset %d out of bounds", ErrCorrupt, off)
		}
		m, err := readRawMeta(sr, int64(off), limits)
		if err != nil {
			return nil, err
		}
		result[m.typ] = m
		off = m.next
	}
	return result, nil
}

// convertTimestamp parses an AD1 timestamp text value
// ("20260115T090000.123456" or "20260115T090000"), assumed UTC per the
// reference implementation. Returns the zero time.Time (never fabricated)
// if data doesn't parse.
func convertTimestamp(data []byte) time.Time {
	s := string(data)
	layout := "20060102T150405"
	if strings.Contains(s, ".") {
		layout = "20060102T150405.000000"
	}
	t, err := time.Parse(layout, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// buildEntry turns a raw file-entry-plus-metadata pair into the public
// Entry the catalog exposes.
func buildEntry(fe rawFileEntry, off int64, meta map[uint32]rawMeta) Entry {
	e := Entry{
		Name:        fe.name,
		IsDir:       fe.entryType == EntryTypeDirectory,
		entryOffset: off,
		zlibMeta:    fe.zlibMeta,
		rawSize:     fe.size,
	}
	if m, ok := meta[MetaFileSize]; ok {
		if n, err := strconv.ParseInt(strings.TrimRight(string(m.data), "\x00"), 10, 64); err == nil {
			e.SizeBytes = n
		}
	}
	if e.SizeBytes == 0 && fe.size != 0 {
		e.SizeBytes = int64(fe.size)
	}
	if m, ok := meta[MetaMD5]; ok {
		e.MD5 = strings.TrimRight(string(m.data), "\x00")
	}
	if m, ok := meta[MetaSHA1]; ok {
		e.SHA1 = strings.TrimRight(string(m.data), "\x00")
	}
	if m, ok := meta[MetaDateAccessed]; ok {
		e.AccessedAt = convertTimestamp(m.data)
	}
	if m, ok := meta[MetaDateCreated]; ok {
		e.CreatedAt = convertTimestamp(m.data)
	}
	if m, ok := meta[MetaDateModified]; ok {
		e.ModifiedAt = convertTimestamp(m.data)
	}
	return e
}

// walkStackItem is one pending directory to descend into: the stream
// offset of its first child and the catalog path prefix its children's
// paths are built from.
type walkStackItem struct {
	firstChild int64
	pathPrefix string
}

// Walk enumerates every entry (file and directory, including entries
// AD1 marks EntryTypeDeleted -- a recovered-deleted-file capture is
// still real acquired content, never silently dropped from the catalog)
// reachable from the image's root, calling fn once per entry in a
// deterministic pre-order (each directory's own entry, if it has one,
// before its children; siblings in on-disk order). fn's error, if any,
// aborts the walk and is returned as-is (not wrapped), so a caller can
// use a sentinel to stop early.
//
// The walk is iterative (an explicit stack, never recursion) with a hard
// cap on total entries visited (Limits.MaxEntries) -- this is what
// prevents a corrupt or hostile image whose next/child offsets form a
// cycle from hanging enumeration forever: every entry dereference, via
// either the sibling chain or a directory descent, counts against the
// same cap, so cycle or not, Walk terminates (with ErrLimitExceeded, not
// an infinite loop) once the cap is reached.
func (c *Container) Walk(fn func(Entry) error) error {
	sr := c.reader()
	root := c.image.firstFileOffset
	stack := []walkStackItem{{int64(root), ""}}
	visited := 0

	for len(stack) > 0 {
		item := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		off := item.firstChild
		for off != 0 {
			visited++
			if visited > c.limits.MaxEntries {
				return fmt.Errorf("%w: more than %d entries in AD1 image", ErrLimitExceeded, c.limits.MaxEntries)
			}
			if off < 0 || off >= c.streamLen {
				return fmt.Errorf("%w: entry offset %d out of bounds", ErrCorrupt, off)
			}

			fe, err := readRawFileEntry(sr, off, c.limits)
			if err != nil {
				return err
			}
			if fe.entryType == EntryTypeDirectory {
				if vol, ok := normalizeCustomContentRootVolume(fe.name); ok {
					fe.name = vol
				}
			}
			if err := validateEntryName(fe.name); err != nil {
				return err
			}

			var meta map[uint32]rawMeta
			if fe.meta != 0 {
				meta, err = readMetaChain(sr, fe.meta, c.streamLen, c.limits)
				if err != nil {
					return err
				}
			}

			fullPath := item.pathPrefix + "/" + fe.name
			if len(fullPath) > c.limits.MaxPathBytes {
				return fmt.Errorf("%w: catalog path exceeds %d bytes", ErrLimitExceeded, c.limits.MaxPathBytes)
			}

			entry := buildEntry(fe, off, meta)
			entry.Path = strings.TrimPrefix(fullPath, "/")

			if err := fn(entry); err != nil {
				return err
			}

			if fe.entryType == EntryTypeDirectory && fe.child != 0 {
				stack = append(stack, walkStackItem{int64(fe.child), entry.Path})
			}
			off = int64(fe.next)
		}
	}
	return nil
}
