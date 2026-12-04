package officedoc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf16"
)

const (
	ovbaSignatureByte = 0x01
	ovbaChunkSigMask  = 0x7000
	ovbaChunkSigValue = 0x3000
	ovbaChunkFlagMask = 0x8000
	ovbaChunkSizeMask = 0x0FFF
	ovbaMaxChunkRaw   = 4096

	maxOVBAOutputBytes = 4 << 20 // 4 MiB per decompressed VBA module stream
)

var (
	// ErrInvalidOVBA indicates the input is not a valid MS-OVBA compressed container.
	ErrInvalidOVBA = errors.New("officedoc: invalid MS-OVBA compressed stream")
	// ErrOVBALimitExceeded indicates decompression exceeded the per-stream output ceiling.
	ErrOVBALimitExceeded = errors.New("officedoc: MS-OVBA decompressed stream exceeds safety limit")
)

// DecompressOVBA implements the MS-OVBA 2.4.1 compressed container RLE
// decompression algorithm. It accepts a CompressedContainer beginning with
// signature byte 0x01 and returns the decompressed bytes, capped at maxOutput.
func DecompressOVBA(src []byte, maxOutput int) ([]byte, error) {
	if maxOutput <= 0 {
		maxOutput = maxOVBAOutputBytes
	}
	if len(src) < 3 || src[0] != ovbaSignatureByte {
		return nil, ErrInvalidOVBA
	}

	out := make([]byte, 0, min(len(src)*2, maxOutput))
	pos := 1

	for pos < len(src) {
		if pos+2 > len(src) {
			return nil, ErrInvalidOVBA
		}
		hdr := binary.LittleEndian.Uint16(src[pos : pos+2])
		pos += 2

		if (hdr & ovbaChunkSigMask) != ovbaChunkSigValue {
			return nil, ErrInvalidOVBA
		}

		chunkDataLen := int(hdr&ovbaChunkSizeMask) + 1
		compressed := (hdr & ovbaChunkFlagMask) != 0

		chunkEnd := pos + chunkDataLen
		if chunkEnd > len(src) {
			return nil, ErrInvalidOVBA
		}

		if !compressed {
			if len(out)+chunkDataLen > maxOutput {
				return nil, ErrOVBALimitExceeded
			}
			out = append(out, src[pos:chunkEnd]...)
			pos = chunkEnd
			continue
		}

		chunkStart := len(out)
		for pos < chunkEnd {
			flagByte := src[pos]
			pos++

			for bit := uint(0); bit < 8 && pos < chunkEnd; bit++ {
				if (flagByte & (1 << bit)) == 0 {
					// LiteralToken: single uncompressed byte.
					if len(out) >= maxOutput {
						return nil, ErrOVBALimitExceeded
					}
					out = append(out, src[pos])
					pos++
					continue
				}

				// CopyToken: 2-byte bit-packed (offset, length) back-reference.
				if pos+2 > chunkEnd {
					return nil, ErrInvalidOVBA
				}
				token := binary.LittleEndian.Uint16(src[pos : pos+2])
				pos += 2

				diff := len(out) - chunkStart
				if diff <= 0 {
					return nil, ErrInvalidOVBA
				}

				bitCount := uint(4)
				for (1<<bitCount) < diff && bitCount < 12 {
					bitCount++
				}

				lengthMask := uint16(0xFFFF >> bitCount)
				offsetMask := ^lengthMask

				copyLen := int(token&lengthMask) + 3
				copyOff := int((token&offsetMask)>>(16-bitCount)) + 1
				if copyOff <= 0 || copyOff > diff {
					return nil, ErrInvalidOVBA
				}
				if len(out)+copyLen > maxOutput {
					return nil, ErrOVBALimitExceeded
				}
				// Byte-by-byte copy handles overlapping RLE repetition correctly.
				for i := 0; i < copyLen; i++ {
					out = append(out, out[len(out)-copyOff])
				}
			}
		}
	}

	return out, nil
}

// ParseDirModuleOffsets decompresses a VBA "dir" stream and extracts
// lowercased module stream name -> TextOffset mappings per MS-OVBA 2.3.4.2.
func ParseDirModuleOffsets(dirStream []byte, maxOutput int) map[string]uint32 {
	raw, err := DecompressOVBA(dirStream, maxOutput)
	if err != nil || len(raw) < 6 {
		return nil
	}

	offsets := make(map[string]uint32)
	var curModuleName string
	var curStreamName string
	var curStreamNameUnicode string

	for i := 0; i+6 <= len(raw); {
		recID := binary.LittleEndian.Uint16(raw[i : i+2])
		recSize := binary.LittleEndian.Uint32(raw[i+2 : i+6])
		dataStart := i + 6

		// MS-OVBA 2.3.4.2.1.11 PROJECTVERSION has fixed Size=4 followed by 6 bytes
		// (VersionMajor uint32 + VersionMinor uint16).
		actualSize := uint64(recSize)
		if recID == 0x0009 && recSize == 4 {
			actualSize = 6
		}
		if actualSize > uint64(len(raw)-dataStart) {
			break
		}
		data := raw[dataStart : dataStart+int(actualSize)]
		i = dataStart + int(actualSize)

		switch recID {
		case 0x0019: // MODULENAME (MBCS)
			curModuleName = strings.TrimSpace(decodeWindows1252(data))
			curStreamName = ""
			curStreamNameUnicode = ""
		case 0x001A: // MODULESTREAMNAME (MBCS)
			curStreamName = strings.TrimSpace(decodeWindows1252(data))
		case 0x0032: // MODULESTREAMNAME (Unicode)
			curStreamNameUnicode = strings.TrimSpace(decodeUTF16LE(data))
		case 0x0031: // MODULEOFFSET
			if len(data) == 4 {
				off := binary.LittleEndian.Uint32(data)
				for _, candidate := range []string{curStreamNameUnicode, curStreamName, curModuleName} {
					if candidate != "" {
						offsets[strings.ToLower(candidate)] = off
					}
				}
			}
		case 0x002B: // MODULETERMINATOR
			curModuleName = ""
			curStreamName = ""
			curStreamNameUnicode = ""
		}
	}

	return offsets
}

// ExtractVBASource decompresses a VBA module stream into source code text.
// It tries the exact TextOffset from the VBA/dir stream first, then offset 0,
// and finally scans for an embedded MS-OVBA compressed container following a
// PerformanceCache prefix.
func ExtractVBASource(stream []byte, textOffset uint32, hasOffset bool, maxOutput int) (string, bool) {
	if len(stream) < 3 {
		return "", false
	}

	if hasOffset && int(textOffset) < len(stream) {
		if dec, err := DecompressOVBA(stream[textOffset:], maxOutput); err == nil && len(dec) > 0 {
			return decodeWindows1252(dec), true
		}
	}

	if stream[0] == ovbaSignatureByte {
		if dec, err := DecompressOVBA(stream, maxOutput); err == nil && looksLikeVBASource(dec) {
			return decodeWindows1252(dec), true
		}
	}

	// Fallback: scan past PerformanceCache p-code for a valid compressed container.
	const maxScanAttempts = 64
	attempts := 0
	for i := 1; i+3 < len(stream) && attempts < maxScanAttempts; i++ {
		if stream[i] != ovbaSignatureByte {
			continue
		}
		hdr := binary.LittleEndian.Uint16(stream[i+1 : i+3])
		if (hdr & ovbaChunkSigMask) != ovbaChunkSigValue {
			continue
		}
		chunkDataLen := int(hdr&ovbaChunkSizeMask) + 1
		if i+3+chunkDataLen > len(stream) {
			continue
		}
		attempts++
		if dec, err := DecompressOVBA(stream[i:], maxOutput); err == nil && looksLikeVBASource(dec) {
			return decodeWindows1252(dec), true
		}
	}

	return "", false
}

func looksLikeVBASource(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	for _, c := range b {
		if c == '\r' || c == '\n' || c == '\t' || (c >= 0x20 && c <= 0x7E) || c >= 0xA0 {
			printable++
		}
	}
	ratio := float64(printable) / float64(len(b))
	if ratio < 0.80 {
		return false
	}
	lower := bytes.ToLower(b)
	for _, kw := range [][]byte{
		[]byte("attribute vb_"),
		[]byte("sub "),
		[]byte("function "),
		[]byte("dim "),
		[]byte("createobject"),
		[]byte("shell"),
		[]byte("declare "),
		[]byte("option "),
		[]byte("end sub"),
		[]byte("end function"),
	} {
		if bytes.Contains(lower, kw) {
			return true
		}
	}
	return len(b) >= 8 && ratio >= 0.92
}

// compressOVBA encodes raw bytes into a valid MS-OVBA 2.4.1 compressed
// container using LZ77-style copy tokens and literal tokens. Used for tests
// and round-trip verification.
func compressOVBA(raw []byte) []byte {
	var out bytes.Buffer
	out.WriteByte(ovbaSignatureByte)
	if len(raw) == 0 {
		return out.Bytes()
	}

	for offset := 0; offset < len(raw); offset += ovbaMaxChunkRaw {
		end := offset + ovbaMaxChunkRaw
		if end > len(raw) {
			end = len(raw)
		}
		chunk := raw[offset:end]
		comp := compressOVBAChunk(chunk)
		if len(comp) < len(chunk) || len(chunk) < ovbaMaxChunkRaw {
			if len(comp) > ovbaMaxChunkRaw {
				// Fallback to raw chunk if compressed representation exceeds 4096 bytes.
				hdr := uint16(len(chunk)-1) | ovbaChunkSigValue
				var hb [2]byte
				binary.LittleEndian.PutUint16(hb[:], hdr)
				out.Write(hb[:])
				out.Write(chunk)
				continue
			}
			hdr := uint16(len(comp)-1) | ovbaChunkSigValue | ovbaChunkFlagMask
			var hb [2]byte
			binary.LittleEndian.PutUint16(hb[:], hdr)
			out.Write(hb[:])
			out.Write(comp)
		} else {
			hdr := uint16(len(chunk)-1) | ovbaChunkSigValue
			var hb [2]byte
			binary.LittleEndian.PutUint16(hb[:], hdr)
			out.Write(hb[:])
			out.Write(chunk)
		}
	}
	return out.Bytes()
}

func compressOVBAChunk(chunk []byte) []byte {
	var out bytes.Buffer
	pos := 0

	for pos < len(chunk) {
		var flagByte byte
		var tokens bytes.Buffer

		for bit := uint(0); bit < 8 && pos < len(chunk); bit++ {
			bestLen := 0
			bestOff := 0

			if pos > 0 {
				bitCount := uint(4)
				for (1<<bitCount) < pos && bitCount < 12 {
					bitCount++
				}
				maxLen := int(uint16(0xFFFF>>bitCount)) + 3
				maxOff := 1 << bitCount
				if maxOff > pos {
					maxOff = pos
				}
				if rem := len(chunk) - pos; maxLen > rem {
					maxLen = rem
				}

				if maxLen >= 3 {
					for off := 1; off <= maxOff; off++ {
						mlen := 0
						for mlen < maxLen && chunk[pos-off+mlen] == chunk[pos+mlen] {
							mlen++
						}
						if mlen >= 3 && mlen > bestLen {
							bestLen = mlen
							bestOff = off
							if bestLen == maxLen {
								break
							}
						}
					}
				}

				if bestLen >= 3 {
					flagByte |= 1 << bit
					lengthMask := uint16(0xFFFF >> bitCount)
					token := (uint16(bestOff-1) << (16 - bitCount)) | (uint16(bestLen-3) & lengthMask)
					var tb [2]byte
					binary.LittleEndian.PutUint16(tb[:], token)
					tokens.Write(tb[:])
					pos += bestLen
					continue
				}
			}

			tokens.WriteByte(chunk[pos])
			pos++
		}

		out.WriteByte(flagByte)
		out.Write(tokens.Bytes())
	}

	return out.Bytes()
}

func decodeWindows1252(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		if c == 0 {
			continue
		}
		sb.WriteRune(rune(c))
	}
	return sb.String()
}

func decodeUTF16LE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	n := len(b) / 2
	units := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		u := binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units))
}
