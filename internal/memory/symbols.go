package memory

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// A kernel image carries its own identity: the CodeView debug directory of the
// loaded PE points at an "RSDS" record holding the PDB GUID, age and file
// name. Reading that record out of the image is enough to say WHICH symbol
// table an analysis needs, without a working kernel layer and without network
// access. This file does exactly that and nothing else: it never downloads,
// never converts and never executes anything from the image.

// KernelPDB is one distinct kernel module PDB found in an image.
//
// Key is the Volatility 3 ISF identity, "<pdb>/<GUID><AGE>", with the GUID in
// upper-case hex and no hyphens and AGE in upper-case hex. Occurrences counts
// every RSDS record for this identity (a page can appear more than once in a
// dumped image); Offsets samples the first few physical offsets.
type KernelPDB struct {
	Name        string  `json:"pdb_name"`
	GUID        string  `json:"guid"`
	Age         uint32  `json:"age"`
	Key         string  `json:"isf_key"`
	Occurrences int     `json:"occurrences"`
	Offset      int64   `json:"offset"`
	Offsets     []int64 `json:"offsets"`
	// Unvalidated is true when no PE image near the record could be shown to
	// reference it through a CodeView debug directory. Such a record is
	// reported, not discarded: an RSDS byte sequence can occur by chance, and
	// a caller must be able to see that this one was not corroborated.
	Unvalidated          bool   `json:"unvalidated"`
	Validation           string `json:"validation"`
	PEImageOffset        int64  `json:"pe_image_offset,omitempty"`
	DebugDirectoryOffset int64  `json:"debug_directory_offset,omitempty"`
}

const (
	rsdsMagic = "RSDS"
	// scanChunk is the read size used while searching for RSDS records.
	scanChunk = 8 << 20
	// scanOverlap must exceed the largest RSDS record (24-byte header plus a
	// 260-byte PDB name plus a terminator) so a record on a chunk boundary is
	// read whole at least once.
	scanOverlap = 1 << 10
	// maxPDBNameLen bounds the NUL-terminated name read after the age.
	maxPDBNameLen = 260
	// maxSampleOffsets bounds Offsets per identity.
	maxSampleOffsets = 20
	// maxKernelPDBs bounds how many distinct kernel PDBs are tracked. A real
	// image has one or two; the cap stops a crafted image from growing the map
	// without bound.
	maxKernelPDBs = 64
	// maxPEBackSearch bounds how far before a record a PE header is looked for.
	maxPEBackSearch = 64 << 20
	// maxPEDebugEntries bounds the CodeView entries read from one PE.
	maxPEDebugEntries = 64
)

// kernelPDBNames are the binaries a Windows kernel can be built as. The list
// is compared lower-case, and a name without ".pdb" is accepted because the
// three-letter extension is a naming convention rather than part of the id.
var kernelPDBNames = map[string]bool{
	"ntkrnlmp.pdb": true,
	"ntoskrnl.pdb": true,
	"ntkrpamp.pdb": true,
	"ntkrnlpa.pdb": true,
	"ntkrla57.pdb": true,
}

// LocateKernelPDB returns every distinct kernel PDB identity whose CodeView
// RSDS record occurs in extents. Reads never run outside extents, so a sparse
// or partially captured image costs only what was actually captured.
func LocateKernelPDB(img io.ReaderAt, extents []Extent) ([]KernelPDB, error) {
	spans := normalizeExtents(extents)
	if len(spans) == 0 {
		return nil, nil
	}
	byKey := map[string]*KernelPDB{}
	seen := map[int64]bool{}
	for _, e := range spans {
		if err := scanExtentForRSDS(img, e, func(off int64, rec []byte) {
			if seen[off] {
				return
			}
			seen[off] = true
			name, guid, age, ok := parseRSDS(rec)
			if !ok {
				return
			}
			key := isfKey(name, guid, age)
			k, exists := byKey[key]
			if !exists {
				if len(byKey) >= maxKernelPDBs {
					return
				}
				k = &KernelPDB{Name: name, GUID: guid, Age: age, Key: key, Offset: off}
				byKey[key] = k
			}
			k.Occurrences++
			if len(k.Offsets) < maxSampleOffsets {
				k.Offsets = append(k.Offsets, off)
			}
		}); err != nil {
			return nil, err
		}
	}
	out := make([]KernelPDB, 0, len(byKey))
	for _, k := range byKey {
		out = append(out, *k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Offset != out[j].Offset {
			return out[i].Offset < out[j].Offset
		}
		return out[i].Key < out[j].Key
	})
	for i := range out {
		validateKernelPDB(img, spans, &out[i])
	}
	return out, nil
}

// LocateKernelPDBFile scans at most maxBytes from the start of the image at
// path -- a raw file or an entry inside a 7z archive, opened the same way the
// analysis path opens it. It returns the number of bytes it covered so a
// caller can state what was examined instead of implying the whole image was.
func LocateKernelPDBFile(path string, maxBytes int64) ([]KernelPDB, int64, error) {
	img, err := OpenImage(path)
	if err != nil {
		return nil, 0, err
	}
	defer img.Close()
	size := img.Size
	scanned := size
	if maxBytes > 0 && maxBytes < scanned {
		scanned = maxBytes
	}
	if scanned < 0 {
		scanned = 0
	}
	var spans []Extent
	if scanned > 0 {
		spans = []Extent{{Off: 0, Len: scanned}}
	}
	cands, err := LocateKernelPDB(img.Reader, spans)
	return cands, scanned, err
}

// ExtentBytes is the number of bytes a set of extents covers after overlaps
// and adjacent ranges are merged: the bytes a scan actually reads.
func ExtentBytes(extents []Extent) int64 {
	var n int64
	for _, e := range normalizeExtents(extents) {
		n += e.Len
	}
	return n
}

// normalizeExtents drops empty ranges, clamps negative offsets, sorts and
// merges overlapping or touching ranges so no byte is read twice.
func normalizeExtents(in []Extent) []Extent {
	out := make([]Extent, 0, len(in))
	for _, e := range in {
		if e.Len <= 0 {
			continue
		}
		if e.Off < 0 {
			e.Len += e.Off
			e.Off = 0
			if e.Len <= 0 {
				continue
			}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Off < out[j].Off })
	merged := out[:0]
	for _, e := range out {
		if n := len(merged); n > 0 {
			last := &merged[n-1]
			if e.Off <= last.Off+last.Len {
				if end := e.Off + e.Len; end > last.Off+last.Len {
					last.Len = end - last.Off
				}
				continue
			}
		}
		merged = append(merged, e)
	}
	return merged
}

// scanExtentForRSDS reads one extent chunk by chunk. Each RSDS occurrence is
// reported with its absolute image offset and the bytes from that offset to
// the end of the chunk, so the caller can parse it without another read.
func scanExtentForRSDS(img io.ReaderAt, e Extent, fn func(off int64, rec []byte)) error {
	end := e.Off + e.Len
	for pos := e.Off; pos < end; {
		n := int64(scanChunk)
		if rem := end - pos; rem < n {
			n = rem
		}
		buf := make([]byte, n)
		read, err := img.ReadAt(buf, pos)
		if read > 0 {
			buf = buf[:read]
			for i := 0; ; {
				j := bytes.Index(buf[i:], []byte(rsdsMagic))
				if j < 0 {
					break
				}
				at := i + j
				fn(pos+int64(at), buf[at:])
				i = at + len(rsdsMagic)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("memory: reading the image at offset %#x: %w", pos, err)
		}
		if int64(read) < n {
			return nil
		}
		if int64(read) <= scanOverlap {
			return nil
		}
		pos += int64(read) - scanOverlap
	}
	return nil
}

// parseRSDS decodes "RSDS", a 16-byte GUID, an age and a NUL-terminated PDB
// name, and keeps only kernel PDB names.
func parseRSDS(b []byte) (name, guid string, age uint32, ok bool) {
	if len(b) < 24+1+len(".pdb") || string(b[:4]) != rsdsMagic {
		return "", "", 0, false
	}
	limit := 24 + maxPDBNameLen
	if limit > len(b) {
		limit = len(b)
	}
	z := bytes.IndexByte(b[24:limit], 0)
	if z < 0 {
		return "", "", 0, false // the name runs past what was read
	}
	raw := string(b[24 : 24+z])
	guid = formatGUID(b[4:20])
	age = binary.LittleEndian.Uint32(b[20:24])
	name, ok = kernelPDBName(raw)
	if !ok {
		return "", "", 0, false
	}
	return name, guid, age, true
}

// kernelPDBName normalises a debug record's PDB path to the lower-case file
// name of a Windows kernel image.
func kernelPDBName(raw string) (string, bool) {
	base := raw
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	low := strings.ToLower(strings.TrimSpace(base))
	if kernelPDBNames[low] {
		return low, true
	}
	if !strings.Contains(low, ".") && kernelPDBNames[low+".pdb"] {
		return low + ".pdb", true
	}
	return "", false
}

// formatGUID renders a CodeView GUID (three little-endian fields then eight
// bytes) as the 32 upper-case hex characters Volatility uses in an ISF name.
func formatGUID(g []byte) string {
	return fmt.Sprintf("%08X%04X%04X%X",
		binary.LittleEndian.Uint32(g[0:4]),
		binary.LittleEndian.Uint16(g[4:6]),
		binary.LittleEndian.Uint16(g[6:8]),
		g[8:16])
}

// isfKey is the Volatility 3 symbol identity of a PDB: "<pdb>/<GUID><AGE>".
func isfKey(name, guid string, age uint32) string {
	return name + "/" + guid + strings.ToUpper(strconv.FormatUint(uint64(age), 16))
}

// ---- PE corroboration ------------------------------------------------------

type peSection struct {
	virtualAddress uint32
	virtualSize    uint32
	rawOffset      uint32
	rawSize        uint32
}

type peDebugEntry struct {
	typ     uint32
	size    uint32
	addr    uint32
	rawPtr  uint32
	fileOff int64 // where the 28-byte entry itself sits in the image
}

type peImage struct {
	off         int64
	sizeOfImage uint32
	sections    []peSection
	debug       []peDebugEntry
}

// validateKernelPDB decides whether a PE image in the same extent points at
// this record through a CodeView debug directory. Failure to prove that is
// recorded as unvalidated, never as absence: the record was already seen.
func validateKernelPDB(img io.ReaderAt, spans []Extent, k *KernelPDB) {
	k.Unvalidated = true
	k.Validation = "none"
	e, ok := extentContaining(spans, k.Offset)
	if !ok {
		return
	}
	low := e.Off
	if k.Offset-maxPEBackSearch > low {
		low = k.Offset - maxPEBackSearch
	}
	// Walk back a megabyte at a time, checking page-aligned MZ signatures
	// from the end of each block towards its start so the nearest header wins.
	const block = 1 << 20
	for end := k.Offset; end > low; {
		start := end - block
		if start < low {
			start = low
		}
		buf := make([]byte, end-start)
		n, _ := img.ReadAt(buf, start)
		if n > 0 {
			buf = buf[:n]
			// An RSDS record sits inside a section, so its offset is usually
			// NOT page-aligned; the block start therefore is not either. The
			// scan must step on absolute 4 KiB boundaries, not on offsets
			// relative to the block.
			first := int64(0)
			if r := start % 4096; r != 0 {
				first = 4096 - r
			}
			var found []int
			for i := first; i+1 < int64(len(buf)); i += 4096 {
				if buf[i] == 'M' && buf[i+1] == 'Z' {
					found = append(found, int(i))
				}
			}
			for j := len(found) - 1; j >= 0; j-- {
				pe, ok := parsePE(img, start+int64(found[j]))
				if !ok {
					continue
				}
				if dbg, ok := pe.debugPointsAt(img, k); ok {
					k.Unvalidated = false
					k.Validation = "pe_debug_directory"
					k.PEImageOffset = pe.off
					k.DebugDirectoryOffset = dbg
					return
				}
				k.Validation = "pe_header_no_debug_entry"
			}
		}
		end = start
	}
}

func extentContaining(spans []Extent, off int64) (Extent, bool) {
	for _, e := range spans {
		if off >= e.Off && off < e.Off+e.Len {
			return e, true
		}
		if e.Off > off {
			break
		}
	}
	return Extent{}, false
}

// parsePE reads a minimal PE header: enough to find the debug directory and
// map its RVAs onto image offsets. Anything malformed is simply not a PE.
func parsePE(img io.ReaderAt, off int64) (peImage, bool) {
	const headerLen = 16 << 10
	buf := make([]byte, headerLen)
	n, _ := img.ReadAt(buf, off)
	if n < 0x40 {
		return peImage{}, false
	}
	buf = buf[:n]
	if buf[0] != 'M' || buf[1] != 'Z' {
		return peImage{}, false
	}
	lfanew := int64(binary.LittleEndian.Uint32(buf[0x3c:]))
	if lfanew < 0x40 || lfanew+24 > int64(n) || lfanew > 0x10000 {
		return peImage{}, false
	}
	if !bytes.Equal(buf[lfanew:lfanew+4], []byte("PE\x00\x00")) {
		return peImage{}, false
	}
	numSections := int(binary.LittleEndian.Uint16(buf[lfanew+6:]))
	optSize := int(binary.LittleEndian.Uint16(buf[lfanew+20:]))
	if numSections < 1 || numSections > 96 || optSize < 0x70 || optSize > 0x400 {
		return peImage{}, false
	}
	opt := lfanew + 24
	if opt+int64(optSize) > int64(n) {
		return peImage{}, false
	}
	var dirBase int64
	switch binary.LittleEndian.Uint16(buf[opt:]) {
	case 0x10b: // PE32
		dirBase = opt + 0x60
	case 0x20b: // PE32+
		dirBase = opt + 0x70
	default:
		return peImage{}, false
	}
	numDirs := int(binary.LittleEndian.Uint32(buf[opt+108:]))
	if numDirs > 16 {
		numDirs = 16
	}
	pe := peImage{off: off, sizeOfImage: binary.LittleEndian.Uint32(buf[opt+56:])}
	sectOff := opt + int64(optSize)
	for i := 0; i < numSections; i++ {
		s := sectOff + int64(i)*40
		if s+40 > int64(n) {
			return peImage{}, false
		}
		pe.sections = append(pe.sections, peSection{
			virtualSize:    binary.LittleEndian.Uint32(buf[s+8:]),
			virtualAddress: binary.LittleEndian.Uint32(buf[s+12:]),
			rawSize:        binary.LittleEndian.Uint32(buf[s+16:]),
			rawOffset:      binary.LittleEndian.Uint32(buf[s+20:]),
		})
	}
	if numDirs < 7 {
		return pe, true
	}
	debugRVA := binary.LittleEndian.Uint32(buf[dirBase+6*8:])
	debugSize := binary.LittleEndian.Uint32(buf[dirBase+6*8+4:])
	if debugRVA == 0 || debugSize < 28 {
		return pe, true
	}
	dirOff, ok := pe.offsetOfRVA(debugRVA)
	if !ok {
		return pe, true
	}
	count := int(debugSize / 28)
	if count > maxPEDebugEntries {
		count = maxPEDebugEntries
	}
	raw := make([]byte, count*28)
	rn, _ := img.ReadAt(raw, dirOff)
	for i := 0; i+28 <= rn; i += 28 {
		e := raw[i : i+28]
		pe.debug = append(pe.debug, peDebugEntry{
			typ:     binary.LittleEndian.Uint32(e[12:]),
			size:    binary.LittleEndian.Uint32(e[16:]),
			addr:    binary.LittleEndian.Uint32(e[20:]),
			rawPtr:  binary.LittleEndian.Uint32(e[24:]),
			fileOff: dirOff + int64(i),
		})
	}
	return pe, true
}

// offsetOfRVA maps a relative virtual address onto an image offset using the
// section table. A loaded image's raw offsets and virtual addresses usually
// coincide, which is why callers also try the direct mapping.
func (p peImage) offsetOfRVA(rva uint32) (int64, bool) {
	for _, s := range p.sections {
		size := s.virtualSize
		if s.rawSize > size {
			size = s.rawSize
		}
		if rva >= s.virtualAddress && rva < s.virtualAddress+size {
			return p.off + int64(rva-s.virtualAddress) + int64(s.rawOffset), true
		}
	}
	return 0, false
}

// debugPointsAt reports the debug-directory entry that references k, if any.
func (p peImage) debugPointsAt(img io.ReaderAt, k *KernelPDB) (int64, bool) {
	for _, d := range p.debug {
		if d.typ != 2 || d.size < 24 { // IMAGE_DEBUG_TYPE_CODEVIEW
			continue
		}
		var offsets []int64
		if p.sizeOfImage == 0 || d.addr < p.sizeOfImage {
			offsets = append(offsets, p.off+int64(d.addr)) // loaded image, RVA == offset
		}
		if o, ok := p.offsetOfRVA(d.addr); ok {
			offsets = append(offsets, o)
		}
		for _, o := range offsets {
			rec := make([]byte, 24+maxPDBNameLen)
			n, _ := img.ReadAt(rec, o)
			if n < 25 {
				continue
			}
			name, guid, age, ok := parseRSDSAny(rec[:n])
			if ok && isfKey(name, guid, age) == k.Key {
				return d.fileOff, true
			}
		}
	}
	return 0, false
}

// parseRSDSAny decodes an RSDS record without restricting the PDB name to a
// kernel binary: corroboration cares that the bytes are the same record, not
// that the module is one this package reports.
func parseRSDSAny(b []byte) (name, guid string, age uint32, ok bool) {
	if len(b) < 25 || string(b[:4]) != rsdsMagic {
		return "", "", 0, false
	}
	limit := 24 + maxPDBNameLen
	if limit > len(b) {
		limit = len(b)
	}
	z := bytes.IndexByte(b[24:limit], 0)
	if z < 0 {
		return "", "", 0, false
	}
	return string(b[24 : 24+z]), formatGUID(b[4:20]), binary.LittleEndian.Uint32(b[20:24]), true
}

// ---- Installed symbol tables ----------------------------------------------

// SymbolAvailable reports whether an installed ISF table exists for k and
// where it is. Both layouts Volatility 3 accepts are checked: a directory of
// symbol tables (containing windows/<pdb>/...) and a symbol-pack zip
// (windows.zip). No network is used and nothing is downloaded.
//
// File names are accepted as "<GUID><AGE>" (the identity this package reports)
// and as "<GUID>-<AGE>", the hyphenated form symbol packs in the wild use, for
// both .json.xz and plain .json. A caller is told which path matched, so the
// convention in use is never guessed.
func SymbolAvailable(dirs []string, k KernelPDB) (path string, ok bool) {
	pdb := strings.TrimSpace(k.Name)
	if pdb == "" || k.GUID == "" {
		return "", false
	}
	if !strings.HasSuffix(strings.ToLower(pdb), ".pdb") {
		pdb += ".pdb"
	}
	stems := isfStems(k)
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		if st, err := os.Stat(dir); err == nil && !st.IsDir() {
			// A symbol-pack zip named directly.
			if p, ok := symbolInZip(dir, pdb, stems); ok {
				return p, true
			}
			continue
		}
		if p, ok := symbolInDir(filepath.Join(dir, "windows", pdb), stems); ok {
			return p, true
		}
		if p, ok := symbolInDir(filepath.Join(dir, pdb), stems); ok {
			return p, true
		}
		// Symbol directories copied from Windows are not case-consistent.
		if win, ok := childDirFold(dir, "windows"); ok {
			if pdbDir, ok := childDirFold(win, pdb); ok {
				if p, ok := symbolInDirFold(pdbDir, stems); ok {
					return p, true
				}
			}
		}
		if pdbDir, ok := childDirFold(dir, pdb); ok {
			if p, ok := symbolInDirFold(pdbDir, stems); ok {
				return p, true
			}
		}
		if p, ok := symbolInZip(filepath.Join(dir, "windows.zip"), pdb, stems); ok {
			return p, true
		}
	}
	return "", false
}

// isfStems lists the file-name stems an ISF table may use, most authoritative
// first. The first is the identity in KernelPDB.Key.
func isfStems(k KernelPDB) []string {
	ageHex := strings.ToUpper(strconv.FormatUint(uint64(k.Age), 16))
	ageDec := strconv.FormatUint(uint64(k.Age), 10)
	var out []string
	seen := map[string]bool{}
	for _, s := range []string{k.GUID + ageHex, k.GUID + "-" + ageDec, k.GUID + "-" + ageHex} {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

var isfSuffixes = []string{".json.xz", ".json"}

func symbolInDir(dir string, stems []string) (string, bool) {
	for _, stem := range stems {
		for _, ext := range isfSuffixes {
			p := filepath.Join(dir, stem+ext)
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
				return p, true
			}
		}
	}
	return "", false
}

func symbolInDirFold(dir string, stems []string) (string, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	want := map[string]bool{}
	for _, stem := range stems {
		for _, ext := range isfSuffixes {
			want[strings.ToLower(stem+ext)] = true
		}
	}
	for _, e := range entries {
		if e.Type().IsRegular() && want[strings.ToLower(e.Name())] {
			return filepath.Join(dir, e.Name()), true
		}
	}
	return "", false
}

func childDirFold(dir, name string) (string, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		if e.IsDir() && strings.EqualFold(e.Name(), name) {
			return filepath.Join(dir, e.Name()), true
		}
	}
	return "", false
}

// symbolInZip looks for the table inside a Volatility symbol pack. The
// returned path is "<zip>!<entry>" so it is clear the table has not been
// extracted.
func symbolInZip(pack, pdb string, stems []string) (string, bool) {
	zr, err := zip.OpenReader(pack)
	if err != nil {
		return "", false
	}
	defer zr.Close()
	want := map[string]bool{}
	for _, stem := range stems {
		for _, ext := range isfSuffixes {
			want[strings.ToLower("windows/"+pdb+"/"+stem+ext)] = true
		}
	}
	for _, f := range zr.File {
		if want[strings.ToLower(f.Name)] {
			return pack + "!" + f.Name, true
		}
	}
	return "", false
}
