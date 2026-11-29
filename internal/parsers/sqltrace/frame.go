package sqltrace

// Frame layer: the bytes of a SQL Server default-trace file.
//
// The layout below was derived from ten real files (see REPORT_ID.md); every
// constant is a rule the real bytes obey, not a guess from a document. When a
// file breaks a rule the reader refuses the bytes instead of guessing: a
// misparse of a trace would silently invent a login history.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// headerSize is the fixed file header, and the value the header itself
	// records at offset 2 in every real file.
	headerSize = 0x290
	// maxHeaderBytes bounds a header we are willing to read when the value
	// at offset 2 disagrees with the observed format.
	maxHeaderBytes = 4096
	// maxRecordBytes bounds one record payload. A real TextData is at most
	// 4000 characters; 4 MiB leaves room for a definition container and
	// still refuses a length field that would allocate the file.
	maxRecordBytes = 4 << 20
	// maxDefinitions bounds the per-event column table of one container.
	maxDefinitions = 4096

	recordMarker     = 0xFFF6
	containerEvent   = 0xFFF7
	definitionMarker = 0xFFFC
	settingsMarker   = 0xFFFD
	nullListColumn   = 0xFFF3
	recordVersion    = 0x06

	// productOffset and instanceOffset are where the real files hold the
	// UTF-16LE product string and the UTF-16LE server\instance string.
	productOffset  = 0x006
	instanceOffset = 0x18E
)

var (
	ErrNotTrace       = errors.New("sqltrace: not a SQL Server trace file")
	ErrMalformed      = errors.New("sqltrace: malformed trace record")
	ErrTruncated      = errors.New("sqltrace: trace record truncated")
	ErrRecordTooLarge = errors.New("sqltrace: trace record exceeds the size limit")
)

type traceHeader struct {
	Size     int
	Version  uint16
	Product  string
	Instance string
	// Started is the trace-start SYSTEMTIME carried by the container
	// record, 16 raw bytes. It is kept raw so the event layer decides what
	// an implausible date means.
	Started []byte
	// SettingsLen is the size of the opaque 0xFFFD block between the start
	// time and the column definitions. It is counted, not interpreted.
	SettingsLen int
}

type field struct {
	ID    uint16
	Value []byte // points into the reader's reusable buffer; valid until next()
}

type row struct {
	Offset int64
	Event  uint16
	Fields []field
	Nulls  []uint16 // column ids the definition lists but this row omits
}

type reader struct {
	r    *bufio.Reader
	off  int64
	hdr  traceHeader
	defs map[uint16][]uint16

	buf       []byte // reusable record buffer
	fieldBuf  []field
	nullBuf   []uint16
	trailing  int
	paddingOK bool

	// tail is the offset of an incomplete final record: the start of the
	// record whose bytes the file does not hold in full. Zero when the last
	// read did not end in a short record.
	tail int64

	err error
}

func newReader(r io.Reader) (*reader, error) {
	rd := &reader{r: bufio.NewReaderSize(r, 64<<10), defs: map[uint16][]uint16{}}
	if err := rd.readHeader(); err != nil {
		return nil, err
	}
	if err := rd.readContainer(); err != nil {
		return nil, err
	}
	return rd, nil
}

func (r *reader) header() traceHeader { return r.hdr }
func (r *reader) slack() int          { return r.trailing }

// tailOffset is the start of the record a short read cut short, or 0 when the
// last row read did not stop on one.
func (r *reader) tailOffset() int64 { return r.tail }
func (r *reader) columns(ev uint16) ([]uint16, bool) {
	c, ok := r.defs[ev]
	return c, ok
}

func (r *reader) readFull(n int) ([]byte, error) {
	if cap(r.buf) < n {
		r.buf = make([]byte, n)
	}
	b := r.buf[:n]
	if _, err := io.ReadFull(r.r, b); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return nil, ErrTruncated
		}
		return nil, err
	}
	r.off += int64(n)
	return b, nil
}

func (r *reader) readHeader() error {
	head, err := r.readFull(6)
	if err != nil {
		return fmt.Errorf("%w: header shorter than 6 bytes", ErrNotTrace)
	}
	if head[0] != 0xFF || head[1] != 0xFE {
		return fmt.Errorf("%w: no UTF-16LE byte-order mark", ErrNotTrace)
	}
	size := int(binary.LittleEndian.Uint16(head[2:]))
	r.hdr.Version = binary.LittleEndian.Uint16(head[4:])
	if size < 0x30 || size > maxHeaderBytes || size%2 != 0 {
		return fmt.Errorf("%w: header size %d", ErrNotTrace, size)
	}
	rest, err := r.readFull(size - 6)
	if err != nil {
		return fmt.Errorf("%w: header truncated", ErrNotTrace)
	}
	all := make([]byte, size)
	copy(all, head)
	copy(all[6:], rest)
	product := utf16leString(all[productOffset:min(size, instanceOffset)])
	if product != "Microsoft SQL Server" {
		return fmt.Errorf("%w: product string %q", ErrNotTrace, product)
	}
	if size >= instanceOffset+2 {
		r.hdr.Instance = utf16leString(all[instanceOffset:size])
	}
	r.hdr.Size = size
	r.hdr.Product = product
	return nil
}

// readContainer reads the single 0xFFF7 record that carries the trace start
// time, the settings block and every event's column definition. In all ten
// real files the container's declared length lands exactly on the end of the
// last definition record, which is what lets the row stream start there.
func (r *reader) readContainer() error {
	head, err := r.readFull(9)
	if err != nil {
		return fmt.Errorf("%w: no definition container", ErrNotTrace)
	}
	if binary.LittleEndian.Uint16(head[0:]) != recordMarker || head[2] != recordVersion {
		return fmt.Errorf("%w: no definition container marker", ErrNotTrace)
	}
	if ev := binary.LittleEndian.Uint16(head[3:]); ev != containerEvent {
		return fmt.Errorf("%w: first record is event %d, not the definition container", ErrNotTrace, ev)
	}
	n := int(binary.LittleEndian.Uint32(head[5:]))
	if n <= 0 || n > maxRecordBytes {
		return fmt.Errorf("%w: container length %d", ErrNotTrace, n)
	}
	payload, err := r.readFull(n)
	if err != nil {
		return fmt.Errorf("%w: definition container truncated", ErrNotTrace)
	}
	if err := r.parseContainer(payload); err != nil {
		return err
	}
	return nil
}

func (r *reader) parseContainer(p []byte) error {
	pos := 0
	// The trace start time is the container's first field, column 14.
	if len(p) < 3 || binary.LittleEndian.Uint16(p) != 14 || p[2] != 16 {
		return fmt.Errorf("%w: container does not start with the start time", ErrMalformed)
	}
	pos = 3 + 16
	if pos > len(p) {
		return fmt.Errorf("%w: container start time truncated", ErrMalformed)
	}
	r.hdr.Started = append([]byte(nil), p[3:pos]...)
	if pos+2 > len(p) || binary.LittleEndian.Uint16(p[pos:]) != settingsMarker {
		return fmt.Errorf("%w: container has no settings block", ErrMalformed)
	}
	// The settings block is opaque: fixed shape per SQL Server version, not
	// documented and not needed to read a row. Its extent is the gap before
	// the first definition record, and it is counted so a format change
	// shows up as a different size rather than as silent misparse.
	defStart := pos
	for defStart+2 <= len(p) && binary.LittleEndian.Uint16(p[defStart:]) != definitionMarker {
		defStart += 2
	}
	if defStart+2 > len(p) {
		return fmt.Errorf("%w: container has no column definitions", ErrMalformed)
	}
	r.hdr.SettingsLen = defStart - pos
	pos = defStart
	for pos < len(p) {
		if pos+5 > len(p) || binary.LittleEndian.Uint16(p[pos:]) != definitionMarker {
			return fmt.Errorf("%w: definition record at container offset %d", ErrMalformed, pos)
		}
		declared := int(p[pos+2])
		if declared < 2 || declared%2 != 0 || pos+3+declared > len(p) {
			return fmt.Errorf("%w: definition length %d at container offset %d", ErrMalformed, declared, pos)
		}
		ev := binary.LittleEndian.Uint16(p[pos+3:])
		n := (declared - 2) / 2
		cols := make([]uint16, n)
		for i := 0; i < n; i++ {
			cols[i] = binary.LittleEndian.Uint16(p[pos+5+2*i:])
		}
		if _, dup := r.defs[ev]; dup {
			return fmt.Errorf("%w: duplicate definition for event %d", ErrMalformed, ev)
		}
		if len(r.defs) >= maxDefinitions {
			return fmt.Errorf("%w: more than %d definitions", ErrMalformed, maxDefinitions)
		}
		r.defs[ev] = cols
		pos += 3 + declared
	}
	return nil
}

// next returns the next data row. io.EOF means the row stream ended: either at
// the end of the file or at trailing zero padding, whose size slack reports.
func (r *reader) next() (*row, error) {
	if r.err != nil {
		return nil, r.err
	}
	r.tail = 0
	first, err := r.r.Peek(1)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, err
	}
	if first[0] == 0x00 {
		return nil, r.readPadding()
	}
	// A short read from here to the end of the data is a record the file does
	// not hold in full. Its start is a record boundary, so it is the offset at
	// which the tail -- every unusable byte to the end of the file -- begins.
	start := r.off
	head, err := r.readFull(9)
	if err != nil {
		if errors.Is(err, ErrTruncated) {
			r.tail = start
		}
		return nil, err
	}
	if binary.LittleEndian.Uint16(head[0:]) != recordMarker || head[2] != recordVersion {
		return nil, fmt.Errorf("%w: record marker at offset %d", ErrMalformed, r.off-9)
	}
	ev := binary.LittleEndian.Uint16(head[3:])
	n := int(binary.LittleEndian.Uint32(head[5:]))
	if n > maxRecordBytes {
		return nil, fmt.Errorf("%w: record at offset %d declares %d bytes", ErrRecordTooLarge, r.off-9, n)
	}
	payload, err := r.readFull(n)
	if err != nil {
		if errors.Is(err, ErrTruncated) {
			r.tail = start
		}
		return nil, err
	}
	offset := r.off - int64(n) - 9
	fields := r.fieldBuf[:0]
	nulls := r.nullBuf[:0]
	for pos := 0; pos < len(payload); {
		if pos+3 > len(payload) {
			return nil, fmt.Errorf("%w: field header at record %d offset %d", ErrMalformed, offset, pos)
		}
		id := binary.LittleEndian.Uint16(payload[pos:])
		ln := int(payload[pos+2])
		pos += 3
		if ln == 0xFF {
			if pos+4 > len(payload) {
				return nil, fmt.Errorf("%w: extended length at record %d offset %d", ErrMalformed, offset, pos)
			}
			ln = int(binary.LittleEndian.Uint32(payload[pos:]))
			pos += 4
		}
		if ln < 0 || pos+ln > len(payload) {
			return nil, fmt.Errorf("%w: field %d length %d at record %d", ErrMalformed, id, ln, offset)
		}
		if id == nullListColumn {
			if ln%2 != 0 || pos+ln != len(payload) {
				return nil, fmt.Errorf("%w: null list at record %d", ErrMalformed, offset)
			}
			for i := 0; i < ln; i += 2 {
				nulls = append(nulls, binary.LittleEndian.Uint16(payload[pos+i:]))
			}
			pos += ln
			continue
		}
		fields = append(fields, field{ID: id, Value: payload[pos : pos+ln]})
		pos += ln
	}
	r.fieldBuf, r.nullBuf = fields, nulls
	return &row{Offset: offset, Event: ev, Fields: fields, Nulls: nulls}, nil
}

// readPadding consumes trailing zero bytes to EOF. Any non-zero byte after a
// record boundary is unexplained data and fails the read.
func (r *reader) readPadding() error {
	n := 0
	for {
		b, err := r.r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				r.trailing = n
				r.off += int64(n)
				return io.EOF
			}
			return err
		}
		if b != 0 {
			return fmt.Errorf("%w: non-zero byte %#x after %d padding bytes", ErrMalformed, b, n)
		}
		n++
		if n > 1<<20 {
			return fmt.Errorf("%w: more than 1 MiB of padding", ErrMalformed)
		}
	}
}

// utf16leString decodes UTF-16LE up to the first NUL code unit. Invalid
// surrogate sequences become U+FFFD rather than an error: the field's bytes
// were read exactly, and refusing a whole record over a damaged character
// would lose the framing evidence around it.
func utf16leString(b []byte) string {
	n := 0
	for n+1 < len(b) {
		if b[n] == 0 && b[n+1] == 0 {
			break
		}
		n += 2
	}
	if n == 0 {
		return ""
	}
	u := make([]uint16, n/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return utf16Decode(u)
}
