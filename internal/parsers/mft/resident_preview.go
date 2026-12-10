package mft

import (
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"tracefall/internal/ntfs"
)

const (
	maxResidentPreviewBytes = 1024
	maxResidentPreviewChars = 512
)

// residentPreviewExts lists forensically high-value text, script, shortcut,
// and configuration file extensions whose small resident $DATA attributes are
// safe and valuable to preview on filesystem_created / filesystem_modified
// timeline events.
var residentPreviewExts = map[string]bool{
	".url":  true,
	".ps1":  true,
	".bat":  true,
	".cmd":  true,
	".vbs":  true,
	".vbe":  true,
	".js":   true,
	".jse":  true,
	".hta":  true,
	".wsf":  true,
	".txt":  true,
	".ini":  true,
	".cfg":  true,
	".json": true,
	".xml":  true,
	".py":   true,
	".sh":   true,
	".reg":  true,
}

func isResidentPreviewExtension(fileName string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(fileName)))
	return residentPreviewExts[ext]
}

// residentReader provides bounded random-access reads of individual MFT records
// so the parser can inspect unnamed resident $DATA attributes for eligible
// high-value text/script files without modifying internal/ntfs.
type residentReader struct {
	f      *os.File
	stride int
	size   int64
	owned  bool
	buf    []byte
}

func openResidentReader(absPath string, lim ntfs.Limits) *residentReader {
	f, err := os.Open(absPath)
	if err != nil {
		return nil
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil
	}
	if lim.MaxFileBytes > 0 && st.Size() > lim.MaxFileBytes {
		f.Close()
		return nil
	}
	head := make([]byte, 64<<10)
	n, err := f.ReadAt(head, 0)
	if err != nil && err != io.EOF {
		f.Close()
		return nil
	}
	head = head[:n]
	stride := 0
	for off := 0; off+48 <= len(head); off += 512 {
		if ntfs.Sniff(head[off:]) {
			s, derr := ntfs.DetectRecordSize(head[off:])
			if derr == nil && s > 0 && off%s == 0 {
				stride = s
				break
			}
		}
	}
	if stride <= 0 {
		f.Close()
		return nil
	}
	return &residentReader{
		f:      f,
		stride: stride,
		size:   st.Size(),
		owned:  true,
		buf:    make([]byte, stride),
	}
}

func wrapResidentReader(f *os.File, stride int, size int64) *residentReader {
	if f == nil || stride <= 0 || size <= 0 {
		return nil
	}
	return &residentReader{
		f:      f,
		stride: stride,
		size:   size,
		owned:  false,
		buf:    make([]byte, stride),
	}
}

func (rr *residentReader) close() {
	if rr != nil && rr.owned && rr.f != nil {
		_ = rr.f.Close()
	}
}

// extractPreview returns a bounded sanitized text preview of the unnamed
// resident $DATA attribute for r if r is an eligible non-directory file with
// a high-value text/script/url/config extension and size 1..1024 bytes.
func (rr *residentReader) extractPreview(r ntfs.Record, fileName string) string {
	if rr == nil || r.IsDirectory || !r.HasData || !r.DataResident || !r.SizeKnown {
		return ""
	}
	if r.LogicalSize < 1 || r.LogicalSize > maxResidentPreviewBytes {
		return ""
	}
	if !isResidentPreviewExtension(fileName) {
		return ""
	}
	raw := rr.readUnnamedResidentData(r.RecordNumber)
	if len(raw) == 0 {
		return ""
	}
	return sanitizeResidentPreview(raw)
}

func (rr *residentReader) readUnnamedResidentData(recordNumber uint64) []byte {
	if rr == nil || rr.stride < 48 {
		return nil
	}
	off := int64(recordNumber) * int64(rr.stride)
	if off < 0 || off+int64(rr.stride) > rr.size {
		return nil
	}
	if _, err := rr.f.ReadAt(rr.buf, off); err != nil {
		return nil
	}
	return extractUnnamedResidentDataFromRecord(rr.buf)
}

// extractUnnamedResidentDataFromRecord applies NTFS USA fixups in place on buf
// and returns the raw bytes of the first unnamed resident $DATA (0x80)
// attribute whose length lies within 1..1024 bytes.
func extractUnnamedResidentDataFromRecord(buf []byte) []byte {
	if len(buf) < 48 || string(buf[0:4]) != "FILE" {
		return nil
	}
	applyMFTFixups(buf)

	firstAttr := int(binary.LittleEndian.Uint16(buf[0x14:0x16]))
	usedSize := int(binary.LittleEndian.Uint32(buf[0x18:0x1C]))
	if usedSize <= 0 || usedSize > len(buf) {
		usedSize = len(buf)
	}
	if firstAttr < 42 || firstAttr >= usedSize {
		return nil
	}

	const (
		attrTypeData = 0x80
		attrTypeEnd  = 0xFFFFFFFF
	)
	pos := firstAttr
	for guard := 0; pos+4 <= usedSize && guard <= 512; guard++ {
		attrType := binary.LittleEndian.Uint32(buf[pos : pos+4])
		if attrType == attrTypeEnd {
			break
		}
		if pos+16 > usedSize {
			break
		}
		attrLen := int(binary.LittleEndian.Uint32(buf[pos+4 : pos+8]))
		if attrLen < 16 || pos+attrLen > usedSize {
			break
		}
		nonResident := buf[pos+8] != 0
		nameLen := int(buf[pos+9])
		if attrType == attrTypeData && !nonResident && nameLen == 0 {
			if attrLen < 24 {
				return nil
			}
			valLen := int(binary.LittleEndian.Uint32(buf[pos+16 : pos+20]))
			valOff := int(binary.LittleEndian.Uint16(buf[pos+20 : pos+22]))
			if valOff < 24 || valLen < 1 || valLen > maxResidentPreviewBytes || valOff+valLen > attrLen || pos+valOff+valLen > usedSize {
				return nil
			}
			out := make([]byte, valLen)
			copy(out, buf[pos+valOff:pos+valOff+valLen])
			return out
		}
		pos += attrLen
	}
	return nil
}

func applyMFTFixups(rec []byte) {
	if len(rec) < 8 {
		return
	}
	usaOff := int(binary.LittleEndian.Uint16(rec[0x04:0x06]))
	usaCount := int(binary.LittleEndian.Uint16(rec[0x06:0x08]))
	if usaCount < 2 || usaOff < 0 || usaOff+usaCount*2 > len(rec) {
		return
	}
	sectors := usaCount - 1
	sectorSize := len(rec) / sectors
	if sectorSize < 4 || sectorSize*sectors > len(rec) {
		return
	}
	sig0, sig1 := rec[usaOff], rec[usaOff+1]
	for i := 1; i <= sectors; i++ {
		end := i*sectorSize - 2
		if end < 0 || end+2 > len(rec) {
			continue
		}
		if rec[end] == sig0 && rec[end+1] == sig1 {
			src := usaOff + i*2
			rec[end] = rec[src]
			rec[end+1] = rec[src+1]
		}
	}
}

// sanitizeResidentPreview decodes UTF-8/ASCII or UTF-16LE/BE text, rejects
// non-text/binary payloads whose printable ratio is below 75%, collapses
// control characters and whitespace into single spaces, and truncates to at
// most 512 runes.
func sanitizeResidentPreview(raw []byte) string {
	if len(raw) == 0 || len(raw) > maxResidentPreviewBytes {
		return ""
	}
	runes, ok := decodeResidentRunes(raw)
	if !ok || len(runes) == 0 {
		return ""
	}

	total := len(runes)
	printable := 0
	hasVisible := false
	for _, r := range runes {
		if r == '\t' || r == '\r' || r == '\n' {
			printable++
			continue
		}
		if r != utf8.RuneError && unicode.IsPrint(r) {
			printable++
			if !unicode.IsSpace(r) {
				hasVisible = true
			}
		}
	}
	if !hasVisible || printable*100 < total*75 {
		return ""
	}

	var b strings.Builder
	b.Grow(min(len(runes), maxResidentPreviewChars))
	runeCount := 0
	prevSpace := true // trims leading spaces naturally
	for _, r := range runes {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.IsSpace(r) {
			if !prevSpace {
				if runeCount >= maxResidentPreviewChars {
					break
				}
				b.WriteByte(' ')
				runeCount++
				prevSpace = true
			}
			continue
		}
		if !unicode.IsPrint(r) {
			continue
		}
		if runeCount >= maxResidentPreviewChars {
			break
		}
		b.WriteRune(r)
		runeCount++
		prevSpace = false
	}
	return strings.TrimRight(b.String(), " ")
}

func decodeResidentRunes(raw []byte) ([]rune, bool) {
	switch {
	case len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE:
		return decodeUTF16Runes(raw[2:], true), true
	case len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF:
		return decodeUTF16Runes(raw[2:], false), true
	case len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF:
		return decodeUTF8Runes(raw[3:]), true
	case looksLikeUTF16LE(raw):
		return decodeUTF16Runes(raw, true), true
	default:
		return decodeUTF8Runes(raw), true
	}
}

func looksLikeUTF16LE(raw []byte) bool {
	if len(raw) < 4 || len(raw)%2 != 0 {
		return false
	}
	pairs := len(raw) / 2
	wideASCII := 0
	for i := 0; i < pairs; i++ {
		lo, hi := raw[2*i], raw[2*i+1]
		if hi == 0 && (lo == '\t' || lo == '\r' || lo == '\n' || (lo >= 0x20 && lo <= 0x7E)) {
			wideASCII++
		}
	}
	return wideASCII >= 2 && wideASCII*100 >= pairs*75
}

func decodeUTF16Runes(b []byte, littleEndian bool) []rune {
	n := len(b) / 2
	if n == 0 {
		return nil
	}
	units := make([]uint16, n)
	for i := 0; i < n; i++ {
		if littleEndian {
			units[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		} else {
			units[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		}
	}
	return utf16.Decode(units)
}

func decodeUTF8Runes(b []byte) []rune {
	runes := make([]rune, 0, len(b))
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			// Record invalid byte as RuneError so it counts as non-printable.
			runes = append(runes, utf8.RuneError)
			b = b[1:]
			continue
		}
		runes = append(runes, r)
		b = b[size:]
	}
	return runes
}
