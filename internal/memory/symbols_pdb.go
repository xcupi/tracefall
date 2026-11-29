package memory

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
)

// msfHeaderMagic is the signature every PDB 7.00 (MSF) file starts with. The
// three trailing NUL bytes are part of it: the 32-byte string is what
// Microsoft's tooling writes.
var msfHeaderMagic = []byte("Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00")

const (
	// msfHeaderLen is the fixed part of the MSF superblock this reader needs:
	// the magic, page size, page count, directory size and block-map page.
	msfHeaderLen = 56
	// maxMSFDirectory bounds the stream directory held in memory. A kernel
	// PDB's directory is tens of kilobytes; anything larger is a malformed
	// file and is refused rather than allocated.
	maxMSFDirectory = 64 << 20
	// msfInfoStream and msfDBIStream are the two streams that carry a PDB's
	// symbol identity in PDB 7.00.
	msfInfoStream = 1
	msfDBIStream  = 3
)

// PDBIdentity is the symbol identity a local PDB declares about itself: the
// GUID and age an ISF table is keyed by, and the PDB file name Volatility
// looks the table up under.
type PDBIdentity struct {
	Name string `json:"pdb_name"`
	GUID string `json:"guid"`
	Age  uint32 `json:"age"`
}

// ReadPDBIdentity reads the CodeView identity out of a local PDB 7.00 (MSF)
// file. The file is opened read-only; nothing is downloaded and nothing is
// executed.
//
// GUID and age are read from the two streams Volatility's own converter uses,
// so the values match the ISF it writes and the key the kernel image's RSDS
// record carries: the GUID from the PDB info stream (stream 1, after version
// and signature) and the age from the DBI header (stream 3). The two ages in a
// PDB are not always equal, which is why the age is not taken from the info
// stream. The name is the file's base name: a PDB does not record the name it
// is stored under, and Volatility looks a symbol table up by the module's PDB
// file name. A file without a usable identity is an error, never a guess.
func ReadPDBIdentity(path string) (PDBIdentity, error) {
	f, err := os.Open(path)
	if err != nil {
		return PDBIdentity{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return PDBIdentity{}, err
	}
	if !st.Mode().IsRegular() {
		return PDBIdentity{}, fmt.Errorf("%q is not a regular file", path)
	}
	m, err := openMSF(f, st.Size())
	if err != nil {
		return PDBIdentity{}, fmt.Errorf("%q is not a usable PDB 7.00 (MSF) file: %w", path, err)
	}

	info, err := m.head(msfInfoStream, 28) // version (4), signature (4), age (4), GUID (16)
	if err != nil {
		return PDBIdentity{}, fmt.Errorf("reading the PDB info stream: %w", err)
	}
	guid := formatGUID(info[12:28])
	if guid == "00000000000000000000000000000000" {
		return PDBIdentity{}, fmt.Errorf("%q carries a zero GUID; refusing to name an ISF table after it", path)
	}
	dbi, err := m.head(msfDBIStream, 12) // magic (4), version (4), age (4)
	if err != nil {
		return PDBIdentity{}, fmt.Errorf("reading the PDB DBI header: %w", err)
	}
	return PDBIdentity{
		Name: filepath.Base(path),
		GUID: guid,
		Age:  binary.LittleEndian.Uint32(dbi[8:12]),
	}, nil
}

// msf is the page map of one PDB 7.00 file: the size and page list of every
// stream, read once from the file's directory.
type msf struct {
	f        *os.File
	pageSize int64
	numPages int64
	sizes    []int64
	blocks   [][]int64
}

func openMSF(f *os.File, size int64) (*msf, error) {
	if size < msfHeaderLen {
		return nil, fmt.Errorf("the file is %d bytes, too short for an MSF header", size)
	}
	var hdr [msfHeaderLen]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return nil, fmt.Errorf("reading the header: %w", err)
	}
	if !bytes.Equal(hdr[:len(msfHeaderMagic)], msfHeaderMagic) {
		return nil, fmt.Errorf("the Microsoft C/C++ MSF signature is missing")
	}
	m := &msf{f: f, pageSize: int64(binary.LittleEndian.Uint32(hdr[32:]))}
	m.numPages = int64(binary.LittleEndian.Uint32(hdr[40:]))
	dirBytes := int64(binary.LittleEndian.Uint32(hdr[44:]))
	blockMapPage := int64(binary.LittleEndian.Uint32(hdr[52:]))
	if m.pageSize < 512 || m.pageSize > 1<<16 || m.pageSize&(m.pageSize-1) != 0 {
		return nil, fmt.Errorf("page size %d is not a power of two between 512 and 65536", m.pageSize)
	}
	if m.numPages <= 0 || blockMapPage <= 0 || blockMapPage >= m.numPages {
		return nil, fmt.Errorf("block map page %d is outside the %d-page file", blockMapPage, m.numPages)
	}
	if dirBytes <= 0 || dirBytes > maxMSFDirectory {
		return nil, fmt.Errorf("stream directory size %d is not usable", dirBytes)
	}
	if blockMapPage*m.pageSize+m.pageSize > size {
		return nil, fmt.Errorf("block map page %d lies past the end of the %d-byte file", blockMapPage, size)
	}

	// The block map lists the pages that hold the stream directory.
	dirPages := (dirBytes + m.pageSize - 1) / m.pageSize
	if dirPages*4 > m.pageSize {
		return nil, fmt.Errorf("stream directory needs %d block numbers, more than one %d-byte page holds", dirPages, m.pageSize)
	}
	mapBuf := make([]byte, m.pageSize)
	if _, err := f.ReadAt(mapBuf, blockMapPage*m.pageSize); err != nil {
		return nil, fmt.Errorf("reading the block map: %w", err)
	}
	dir := make([]byte, dirBytes)
	for i := int64(0); i < dirPages; i++ {
		page := int64(binary.LittleEndian.Uint32(mapBuf[i*4:]))
		if page <= 0 || page >= m.numPages {
			return nil, fmt.Errorf("stream directory block %d is outside the file", page)
		}
		off := i * m.pageSize
		n := m.pageSize
		if rem := dirBytes - off; rem < n {
			n = rem
		}
		if _, err := f.ReadAt(dir[off:off+n], page*m.pageSize); err != nil {
			return nil, fmt.Errorf("reading the stream directory: %w", err)
		}
	}

	numStreams := int64(binary.LittleEndian.Uint32(dir[0:]))
	if numStreams <= 0 || 4+4*numStreams > int64(len(dir)) {
		return nil, fmt.Errorf("stream directory declares %d streams but does not list their sizes", numStreams)
	}
	m.sizes = make([]int64, numStreams)
	m.blocks = make([][]int64, numStreams)
	pos := 4 + 4*numStreams
	for i := int64(0); i < numStreams; i++ {
		m.sizes[i] = int64(binary.LittleEndian.Uint32(dir[4+4*i:]))
		count := (m.sizes[i] + m.pageSize - 1) / m.pageSize
		if count == 0 {
			continue
		}
		if pos+4*count > int64(len(dir)) {
			return nil, fmt.Errorf("stream %d needs %d block numbers but the directory is truncated", i, count)
		}
		m.blocks[i] = make([]int64, count)
		for j := int64(0); j < count; j++ {
			page := int64(binary.LittleEndian.Uint32(dir[pos+4*j:]))
			if page <= 0 || page >= m.numPages {
				return nil, fmt.Errorf("stream %d block %d is outside the file", i, page)
			}
			m.blocks[i][j] = page
		}
		pos += 4 * count
	}
	return m, nil
}

// head returns the first n bytes of a stream. Callers only need stream headers,
// which live in the stream's first page, so one page is the most this reads.
func (m *msf) head(stream, n int64) ([]byte, error) {
	if stream < 0 || stream >= int64(len(m.sizes)) {
		return nil, fmt.Errorf("the PDB has no stream %d", stream)
	}
	if m.sizes[stream] < n || len(m.blocks[stream]) == 0 {
		return nil, fmt.Errorf("stream %d is %d bytes, too short to carry %d bytes", stream, m.sizes[stream], n)
	}
	if n > m.pageSize {
		n = m.pageSize
	}
	buf := make([]byte, n)
	if _, err := m.f.ReadAt(buf, m.blocks[stream][0]*m.pageSize); err != nil {
		return nil, fmt.Errorf("reading stream %d: %w", stream, err)
	}
	return buf, nil
}
