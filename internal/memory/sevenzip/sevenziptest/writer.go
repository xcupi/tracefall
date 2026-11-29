// Package sevenziptest builds small 7z archives in Copy (stored) mode so
// the reader can be tested against the format's own rules rather than a
// fixture produced by an external tool that is not installed here.
//
// It is imported by tests only; nothing in the server imports it. The
// writer implements just enough of the 7z container for the shapes the
// reader must accept: one folder per file, a single Copy coder, stored
// bytes, CRCs in the header, and the header itself uncompressed.
package sevenziptest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"unicode/utf16"
)

// File is one file entry to store.
type File struct {
	Name string
	Data []byte
}

// Build returns the bytes of a Copy-mode 7z archive holding files in order.
// The packed streams are the file bytes, laid out one after another at
// offset 32, which is what a Copy coder means.
func Build(files []File) ([]byte, error) { return build(files, nil) }

func build(files []File, filesInfoExtra []byte) ([]byte, error) {
	if len(files) == 0 {
		return nil, fmt.Errorf("sevenziptest: an archive needs at least one file")
	}
	var dataLen int64
	for _, f := range files {
		dataLen += int64(len(f.Data))
	}
	header := buildHeader(files, filesInfoExtra)

	out := make([]byte, 0, 32+dataLen+int64(len(header)))
	var sig [32]byte
	copy(sig[:6], []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c})
	sig[6], sig[7] = 0, 4 // version 0.4
	binary.LittleEndian.PutUint64(sig[12:], uint64(dataLen))
	binary.LittleEndian.PutUint64(sig[20:], uint64(len(header)))
	binary.LittleEndian.PutUint32(sig[28:], crc32.ChecksumIEEE(header))
	binary.LittleEndian.PutUint32(sig[8:], crc32.ChecksumIEEE(sig[12:32]))
	out = append(out, sig[:]...)
	for _, f := range files {
		out = append(out, f.Data...)
	}
	out = append(out, header...)
	return out, nil
}

// BuildSplit returns the archive split into volumes of volumeSize bytes,
// the last one shorter, exactly as `7z a -v` does (a plain byte split).
func BuildSplit(files []File, volumeSize int) ([][]byte, error) {
	if volumeSize <= 32 {
		return nil, fmt.Errorf("sevenziptest: volume size %d is too small for a signature header", volumeSize)
	}
	full, err := Build(files)
	if err != nil {
		return nil, err
	}
	var vols [][]byte
	for off := 0; off < len(full); off += volumeSize {
		end := off + volumeSize
		if end > len(full) {
			end = len(full)
		}
		vols = append(vols, full[off:end])
	}
	return vols, nil
}

// WriteWithFilesInfoExtra stores a single-volume archive whose FilesInfo
// carries filesInfoExtra (already encoded properties) after the names. It
// exists so tests can prove that properties this reader does not interpret --
// times, attributes, 7-Zip's dummy padding -- are skipped by their declared
// length instead of breaking the parse.
func WriteWithFilesInfoExtra(dir, name string, files []File, filesInfoExtra []byte) (string, error) {
	b, err := build(files, filesInfoExtra)
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		return "", err
	}
	return p, nil
}

// Write stores a single-volume archive at path (conventionally *.7z) and
// returns the path.
func Write(dir, name string, files []File) (string, error) {
	b, err := build(files, nil)
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		return "", err
	}
	return p, nil
}

// WriteSplit stores a multi-volume archive as base.001, base.002, ... and
// returns the path of the first volume.
func WriteSplit(dir, base string, files []File, volumeSize int) (string, error) {
	vols, err := BuildSplit(files, volumeSize)
	if err != nil {
		return "", err
	}
	for i, v := range vols {
		p := filepath.Join(dir, fmt.Sprintf("%s.%03d", base, i+1))
		if err := os.WriteFile(p, v, 0o644); err != nil {
			return "", err
		}
	}
	return filepath.Join(dir, base+".001"), nil
}

// Raw is the concatenated file data an archive of files holds: what hashing
// the entries must reproduce.
func Raw(files []File) []byte {
	var b bytes.Buffer
	for _, f := range files {
		b.Write(f.Data)
	}
	return b.Bytes()
}

func buildHeader(files []File, filesInfoExtra []byte) []byte {
	var w hw
	w.b.WriteByte(0x01) // kHeader

	// ---- MainStreamsInfo
	w.b.WriteByte(0x04)

	// PackInfo: one packed stream per file, starting at offset 0 of the
	// data area.
	w.b.WriteByte(0x06)
	w.num(0)
	w.num(uint64(len(files)))
	w.b.WriteByte(0x09) // kSize
	for _, f := range files {
		w.num(uint64(len(f.Data)))
	}
	w.b.WriteByte(0x0A) // kCRC: all defined
	w.b.WriteByte(1)
	for _, f := range files {
		w.u32(crc32.ChecksumIEEE(f.Data))
	}
	w.b.WriteByte(0x00) // end PackInfo

	// UnpackInfo: one folder per file, one Copy coder, one in/out stream.
	w.b.WriteByte(0x07)
	w.b.WriteByte(0x0B) // kFolder
	w.num(uint64(len(files)))
	w.b.WriteByte(0) // not external
	for range files {
		w.num(1)            // coders in this folder
		w.b.WriteByte(0x01) // flags: ID size 1, simple coder
		w.b.WriteByte(0x00) // Copy
	}
	w.b.WriteByte(0x0C) // kCodersUnpackSize
	for _, f := range files {
		w.num(uint64(len(f.Data)))
	}
	w.b.WriteByte(0x0A) // kCRC: unpacked CRCs, all defined
	w.b.WriteByte(1)
	for _, f := range files {
		w.u32(crc32.ChecksumIEEE(f.Data))
	}
	w.b.WriteByte(0x00) // end UnpackInfo

	// No SubStreamsInfo: one stream per folder, sizes already known.
	w.b.WriteByte(0x00) // end StreamsInfo

	// ---- FilesInfo
	w.b.WriteByte(0x05)
	w.num(uint64(len(files)))
	var names bytes.Buffer
	names.WriteByte(0) // not external
	for _, f := range files {
		for _, u := range utf16.Encode([]rune(f.Name)) {
			var b [2]byte
			binary.LittleEndian.PutUint16(b[:], u)
			names.Write(b[:])
		}
		names.Write([]byte{0, 0})
	}
	w.b.WriteByte(0x11) // kName
	w.num(uint64(names.Len()))
	w.b.Write(names.Bytes())
	w.b.Write(filesInfoExtra)
	w.b.WriteByte(0x00) // end FilesInfo
	w.b.WriteByte(0x00) // end Header
	return w.b.Bytes()
}

// hw writes the 7z header encodings the writer needs.
type hw struct{ b bytes.Buffer }

func (w *hw) u32(v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.b.Write(b[:])
}

// num writes a 7z variable-length number.
func (w *hw) num(v uint64) {
	var first byte
	mask := byte(0x80)
	i := 0
	for ; i < 8; i++ {
		if v < uint64(1)<<(7*(i+1)) {
			first |= byte(v >> (8 * i))
			break
		}
		first |= mask
		mask >>= 1
	}
	w.b.WriteByte(first)
	for j := 0; j < i; j++ {
		w.b.WriteByte(byte(v >> (8 * j)))
	}
}
