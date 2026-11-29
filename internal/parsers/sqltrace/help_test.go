package sqltrace

import (
	"bytes"
	"encoding/binary"
	"io"
	"unicode/utf16"
)

func newByteReader(b []byte) io.Reader { return bytes.NewReader(b) }

// stringField decodes a UTF-16LE column value, returning "" when absent.
func stringField(r *row, id uint16) string {
	for _, f := range r.Fields {
		if f.ID == id {
			return utf16String(f.Value)
		}
	}
	return ""
}

func utf16String(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}
