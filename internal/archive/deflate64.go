package archive

import (
	"archive/zip"
	"bufio"
	"errors"
	"fmt"
	"io"
)

// MethodDeflate64 is ZIP compression method 9 (PKWARE Enhanced Deflate / Deflate64).
const MethodDeflate64 uint16 = 9

const (
	d64WindowSize = 65536
	d64WindowMask = d64WindowSize - 1
	d64MaxBits    = 16
)

var (
	errDeflate64Corrupt = errors.New("deflate64: corrupt compressed stream")
)

// Length base and extra bits for codes 257..285 in Deflate64.
// Code 285 uses base 3 + 16 extra bits (lengths 3..65538), unlike RFC 1951 Deflate.
var d64LenBase = [29]uint16{
	3, 4, 5, 6, 7, 8, 9, 10,
	11, 13, 15, 17, 19, 23, 27, 31,
	35, 43, 51, 59, 67, 83, 99, 115,
	131, 163, 195, 227, 3,
}

var d64LenExtra = [29]uint8{
	0, 0, 0, 0, 0, 0, 0, 0,
	1, 1, 1, 1, 2, 2, 2, 2,
	3, 3, 3, 3, 4, 4, 4, 4,
	5, 5, 5, 5, 16,
}

// Distance base and extra bits for codes 0..31 in Deflate64.
// Codes 30 and 31 extend the match distance window to 64 KiB.
var d64DistBase = [32]uint32{
	1, 2, 3, 4, 5, 7, 9, 13,
	17, 25, 33, 49, 65, 97, 129, 193,
	257, 385, 513, 769, 1025, 1537, 2049, 3073,
	4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
}

var d64DistExtra = [32]uint8{
	0, 0, 0, 0, 1, 1, 2, 2,
	3, 3, 4, 4, 5, 5, 6, 6,
	7, 7, 8, 8, 9, 9, 10, 10,
	11, 11, 12, 12, 13, 13, 14, 14,
}

var d64CodeOrder = [19]int{
	16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
}

type huffDecoder struct {
	counts  [d64MaxBits + 1]int
	symbols []uint16
	maxLen  int
}

func buildHuffDecoder(lengths []int) (*huffDecoder, error) {
	hd := &huffDecoder{}
	total := 0
	for _, l := range lengths {
		if l < 0 || l > d64MaxBits {
			return nil, errDeflate64Corrupt
		}
		if l > 0 {
			hd.counts[l]++
			total++
			if l > hd.maxLen {
				hd.maxLen = l
			}
		}
	}
	if total == 0 {
		return hd, nil
	}

	// Verify tree is not oversubscribed.
	left := 1
	for bits := 1; bits <= hd.maxLen; bits++ {
		left <<= 1
		left -= hd.counts[bits]
		if left < 0 {
			return nil, errDeflate64Corrupt
		}
	}

	var offs [d64MaxBits + 1]int
	for bits := 1; bits < d64MaxBits; bits++ {
		offs[bits+1] = offs[bits] + hd.counts[bits]
	}
	hd.symbols = make([]uint16, total)
	for sym, l := range lengths {
		if l > 0 {
			hd.symbols[offs[l]] = uint16(sym)
			offs[l]++
		}
	}
	return hd, nil
}

var (
	d64FixedLitDec  *huffDecoder
	d64FixedDistDec *huffDecoder
)

func init() {
	litLens := make([]int, 288)
	for i := 0; i <= 143; i++ {
		litLens[i] = 8
	}
	for i := 144; i <= 255; i++ {
		litLens[i] = 9
	}
	for i := 256; i <= 279; i++ {
		litLens[i] = 7
	}
	for i := 280; i <= 287; i++ {
		litLens[i] = 8
	}
	var err error
	if d64FixedLitDec, err = buildHuffDecoder(litLens); err != nil {
		panic(err)
	}
	distLens := make([]int, 32)
	for i := range distLens {
		distLens[i] = 5
	}
	if d64FixedDistDec, err = buildHuffDecoder(distLens); err != nil {
		panic(err)
	}
	zip.RegisterDecompressor(MethodDeflate64, newDeflate64Reader)
}

type deflate64Reader struct {
	br       *bufio.Reader
	bitBuf   uint64
	bitCount uint

	win     [d64WindowSize]byte
	winPos  int
	winFull bool
	outBuf  []byte
	outOff  int

	inBlock   bool
	finalBlk  bool
	blkType   int
	storedRem int
	litDec    *huffDecoder
	distDec   *huffDecoder

	copyDist int
	copyRem  int

	eof bool
	err error
}

func newDeflate64Reader(r io.Reader) io.ReadCloser {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 32<<10)
	}
	return &deflate64Reader{
		br:     br,
		outBuf: make([]byte, 0, 32<<10),
	}
}

func (d *deflate64Reader) Close() error { return nil }

func (d *deflate64Reader) readBits(n uint) (uint32, error) {
	for d.bitCount < n {
		b, err := d.br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		d.bitBuf |= uint64(b) << d.bitCount
		d.bitCount += 8
	}
	val := uint32(d.bitBuf & ((uint64(1) << n) - 1))
	d.bitBuf >>= n
	d.bitCount -= n
	return val, nil
}

func (d *deflate64Reader) alignByte() {
	drop := d.bitCount & 7
	d.bitBuf >>= drop
	d.bitCount -= drop
}

func (d *deflate64Reader) readAlignedUint16() (uint16, error) {
	v, err := d.readBits(16)
	return uint16(v), err
}

func (d *deflate64Reader) decodeSym(hd *huffDecoder) (uint16, error) {
	if hd == nil || hd.maxLen == 0 {
		return 0, errDeflate64Corrupt
	}
	code := 0
	first := 0
	index := 0
	for bits := 1; bits <= hd.maxLen; bits++ {
		b, err := d.readBits(1)
		if err != nil {
			return 0, err
		}
		code |= int(b)
		cnt := hd.counts[bits]
		if code-cnt < first {
			return hd.symbols[index+(code-first)], nil
		}
		index += cnt
		first = (first + cnt) << 1
		code <<= 1
	}
	return 0, errDeflate64Corrupt
}

func (d *deflate64Reader) emitByte(b byte) {
	d.win[d.winPos] = b
	d.winPos++
	if d.winPos == d64WindowSize {
		d.winPos = 0
		d.winFull = true
	}
	d.outBuf = append(d.outBuf, b)
}

func (d *deflate64Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if d.outOff < len(d.outBuf) {
			n := copy(p, d.outBuf[d.outOff:])
			d.outOff += n
			if d.outOff == len(d.outBuf) {
				d.outBuf = d.outBuf[:0]
				d.outOff = 0
			}
			return n, nil
		}
		if d.err != nil {
			return 0, d.err
		}
		if d.eof {
			return 0, io.EOF
		}
		if err := d.step(); err != nil {
			d.err = err
			if d.outOff < len(d.outBuf) {
				n := copy(p, d.outBuf[d.outOff:])
				d.outOff += n
				return n, nil
			}
			return 0, err
		}
	}
}

func (d *deflate64Reader) step() error {
	const targetChunk = 16 << 10
	for len(d.outBuf) < targetChunk {
		if d.copyRem > 0 {
			for d.copyRem > 0 && len(d.outBuf) < targetChunk {
				src := (d.winPos - d.copyDist) & d64WindowMask
				d.emitByte(d.win[src])
				d.copyRem--
			}
			continue
		}

		if !d.inBlock {
			if d.finalBlk {
				d.eof = true
				return nil
			}
			bfinal, err := d.readBits(1)
			if err != nil {
				return err
			}
			btype, err := d.readBits(2)
			if err != nil {
				return err
			}
			d.finalBlk = bfinal == 1
			d.blkType = int(btype)
			switch d.blkType {
			case 0: // stored
				d.alignByte()
				ln, err := d.readAlignedUint16()
				if err != nil {
					return err
				}
				nlen, err := d.readAlignedUint16()
				if err != nil {
					return err
				}
				if uint16(^ln) != nlen {
					return fmt.Errorf("%w: stored block length mismatch", errDeflate64Corrupt)
				}
				d.storedRem = int(ln)
				d.inBlock = true
			case 1: // fixed Huffman
				d.litDec = d64FixedLitDec
				d.distDec = d64FixedDistDec
				d.inBlock = true
			case 2: // dynamic Huffman
				if err := d.readDynamicTables(); err != nil {
					return err
				}
				d.inBlock = true
			default:
				return fmt.Errorf("%w: reserved block type 3", errDeflate64Corrupt)
			}
		}

		if d.blkType == 0 {
			if d.storedRem == 0 {
				d.inBlock = false
				continue
			}
			for d.storedRem > 0 && len(d.outBuf) < targetChunk {
				v, err := d.readBits(8)
				if err != nil {
					return err
				}
				d.emitByte(byte(v))
				d.storedRem--
			}
			if d.storedRem == 0 {
				d.inBlock = false
			}
			continue
		}

		sym, err := d.decodeSym(d.litDec)
		if err != nil {
			return err
		}
		switch {
		case sym < 256:
			d.emitByte(byte(sym))
		case sym == 256:
			d.inBlock = false
		case sym <= 285:
			lidx := int(sym - 257)
			length := int(d64LenBase[lidx])
			if extra := d64LenExtra[lidx]; extra > 0 {
				eb, err := d.readBits(uint(extra))
				if err != nil {
					return err
				}
				length += int(eb)
			}
			dsym, err := d.decodeSym(d.distDec)
			if err != nil {
				return err
			}
			if dsym >= 32 {
				return fmt.Errorf("%w: invalid distance symbol %d", errDeflate64Corrupt, dsym)
			}
			dist := int(d64DistBase[dsym])
			if dextra := d64DistExtra[dsym]; dextra > 0 {
				eb, err := d.readBits(uint(dextra))
				if err != nil {
					return err
				}
				dist += int(eb)
			}
			if dist > d64WindowSize || (!d.winFull && dist > d.winPos) {
				return fmt.Errorf("%w: distance %d exceeds history", errDeflate64Corrupt, dist)
			}
			d.copyDist = dist
			d.copyRem = length
		default:
			return fmt.Errorf("%w: invalid literal/length symbol %d", errDeflate64Corrupt, sym)
		}
	}
	return nil
}

func (d *deflate64Reader) readDynamicTables() error {
	hlitBits, err := d.readBits(5)
	if err != nil {
		return err
	}
	hdistBits, err := d.readBits(5)
	if err != nil {
		return err
	}
	hclenBits, err := d.readBits(4)
	if err != nil {
		return err
	}
	hlit := int(hlitBits) + 257
	hdist := int(hdistBits) + 1
	hclen := int(hclenBits) + 4
	if hlit > 286 || hdist > 32 {
		return fmt.Errorf("%w: dynamic table header out of range (%d/%d)", errDeflate64Corrupt, hlit, hdist)
	}

	codeLens := make([]int, 19)
	for i := 0; i < hclen; i++ {
		v, err := d.readBits(3)
		if err != nil {
			return err
		}
		codeLens[d64CodeOrder[i]] = int(v)
	}
	clDec, err := buildHuffDecoder(codeLens)
	if err != nil {
		return err
	}

	total := hlit + hdist
	lens := make([]int, total)
	for i := 0; i < total; {
		sym, err := d.decodeSym(clDec)
		if err != nil {
			return err
		}
		switch {
		case sym < 16:
			lens[i] = int(sym)
			i++
		case sym == 16:
			if i == 0 {
				return errDeflate64Corrupt
			}
			eb, err := d.readBits(2)
			if err != nil {
				return err
			}
			rep := int(eb) + 3
			if i+rep > total {
				return errDeflate64Corrupt
			}
			prev := lens[i-1]
			for k := 0; k < rep; k++ {
				lens[i] = prev
				i++
			}
		case sym == 17:
			eb, err := d.readBits(3)
			if err != nil {
				return err
			}
			rep := int(eb) + 3
			if i+rep > total {
				return errDeflate64Corrupt
			}
			for k := 0; k < rep; k++ {
				lens[i] = 0
				i++
			}
		case sym == 18:
			eb, err := d.readBits(7)
			if err != nil {
				return err
			}
			rep := int(eb) + 11
			if i+rep > total {
				return errDeflate64Corrupt
			}
			for k := 0; k < rep; k++ {
				lens[i] = 0
				i++
			}
		default:
			return errDeflate64Corrupt
		}
	}

	litDec, err := buildHuffDecoder(lens[:hlit])
	if err != nil {
		return err
	}
	distDec, err := buildHuffDecoder(lens[hlit:])
	if err != nil {
		return err
	}
	d.litDec = litDec
	d.distDec = distDec
	return nil
}
