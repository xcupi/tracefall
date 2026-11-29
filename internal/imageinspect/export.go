package imageinspect

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"tracefall/internal/fsvol"
)

type Selection struct {
	Records  []uint64 `json:"records"`
	Paths    []string `json:"paths"`
	Prefixes []string `json:"prefixes"`
}
type ExportEntry struct {
	ExtentSHA256  string     `json:"extent_bytes_sha256,omitempty"`
	LogicalSHA256 string     `json:"logical_stream_sha256,omitempty"`
	Ranges        [][2]int64 `json:"allocated_ranges,omitempty"`
	Source        Metadata   `json:"source_identity"`
	Record        uint64     `json:"record"`
	Seq           uint16     `json:"seq"`
	Path          string     `json:"path"`
	Stream        string     `json:"stream"`
	Size          int64      `json:"size"`
	SHA256        string     `json:"sha256,omitempty"`
	Output        string     `json:"output,omitempty"`
	Error         string     `json:"error,omitempty"`
	Bytes         int64      `json:"bytes_copied"`
	Deleted       bool       `json:"deleted"`
	Orphan        bool       `json:"orphan"`
}
type exporter struct {
	sel      Selection
	matched  map[string]bool
	out      *Output
	source   Metadata
	vol      fsvol.Volume
	cap      int64
	file     *os.File
	enc      *json.Encoder
	failures int
	index    int
	sparse   bool
}

func newExporter(c Config, out *Output, source Metadata, vol fsvol.Volume) (*exporter, error) {
	f, e := os.Open(c.Selection)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if st.Size() > 4<<20 {
		return nil, fmt.Errorf("selection exceeds 4 MiB")
	}
	var sel Selection
	d := json.NewDecoder(io.LimitReader(f, 4<<20))
	d.DisallowUnknownFields()
	if e = d.Decode(&sel); e != nil {
		return nil, e
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, fmt.Errorf("selection has trailing JSON")
	}
	if len(sel.Records)+len(sel.Paths)+len(sel.Prefixes) == 0 {
		return nil, fmt.Errorf("empty selection")
	}
	mf, e := out.Create("manifest.jsonl")
	if e != nil {
		return nil, e
	}
	cap := c.MaxBytes
	if cap == 0 {
		cap = 64 << 20
	}
	return &exporter{sparse: c.Sparse, sel: sel, matched: map[string]bool{}, out: out, source: source, vol: vol, cap: cap, file: mf, enc: json.NewEncoder(mf)}, nil
}
func (x *exporter) visit(f fsvol.File) error {
	selected := false
	for _, r := range x.sel.Records {
		if r == f.Record {
			selected = true
			x.matched[fmt.Sprintf("record:%d", r)] = true
		}
	}
	for _, p := range x.sel.Paths {
		if p == f.Path {
			selected = true
			x.matched["path:"+p] = true
		}
	}
	for _, p := range x.sel.Prefixes {
		p = strings.TrimRight(p, "/")
		if f.Path == p || strings.HasPrefix(f.Path, p+"/") {
			selected = true
			x.matched["prefix:"+p] = true
		}
	}
	if !selected || f.IsDir {
		return nil
	}
	wof := false
	for _, s := range f.Streams {
		if strings.EqualFold(s.Name, "WofCompressedData") {
			wof = true
		}
	}
	streams := f.Streams
	if len(streams) == 0 {
		streams = []fsvol.Stream{{Size: f.Size}}
	}
	for _, s := range streams {
		m := ExportEntry{Source: x.source, Record: f.Record, Seq: f.Seq, Path: f.Path, Stream: s.Name, Size: s.Size, Deleted: !f.InUse, Orphan: f.Orphan}
		var err error
		switch {
		case wof:
			err = fmt.Errorf("WOF compressed content unsupported")
		case s.Compressed:
			err = fmt.Errorf("compressed content unsupported (LZNT1/WOF)")
		case s.Encrypted:
			err = fmt.Errorf("encrypted content unsupported")
		case s.Size < 0 || (!x.sparse && s.Size > x.cap):
			err = fmt.Errorf("stream size %d exceeds cap %d or invalid", s.Size, x.cap)
		default:
			r, e := x.vol.OpenStream(f.Record, s.Name)
			err = e
			if err == nil && r.Size() != s.Size {
				err = fmt.Errorf("stream size changed: inventory=%d opened=%d", s.Size, r.Size())
			}
			if err == nil {
				x.index++
				name := fmt.Sprintf("record-%d-seq-%d-stream-%d.bin", f.Record, f.Seq, x.index)
				dst, e := x.out.Create(name)
				err = e
				if err == nil {
					if x.sparse {
						m.Ranges = r.AllocatedRanges()
						m.LogicalSHA256 = "NOT performed (extent-only export)"
						m.Bytes, m.ExtentSHA256, err = CopySparse(dst, r, x.cap)
					} else {
						m.Bytes, m.SHA256, err = CopyStream(dst, r, s.Size, x.cap)
					}
					ce := dst.Close()
					if err == nil {
						err = ce
					}
					if err != nil {
						m.SHA256 = ""
						m.ExtentSHA256 = ""
						if e := syscall.Unlinkat(x.out.fd, name); e != nil {
							err = fmt.Errorf("%v; partial cleanup: %w", err, e)
						}
					} else {
						m.Output = name
					}
				}
			}
		}
		if err != nil {
			m.Error = err.Error()
			x.failures++
		}
		if e := x.enc.Encode(m); e != nil {
			return e
		}
	}
	return nil
}
func (x *exporter) finish() error {
	var keys []string
	for _, r := range x.sel.Records {
		keys = append(keys, fmt.Sprintf("record:%d", r))
	}
	for _, p := range x.sel.Paths {
		keys = append(keys, "path:"+p)
	}
	for _, p := range x.sel.Prefixes {
		keys = append(keys, "prefix:"+strings.TrimRight(p, "/"))
	}
	for _, k := range keys {
		if !x.matched[k] {
			x.failures++
			if e := x.enc.Encode(ExportEntry{Source: x.source, Error: "selector not found: " + k}); e != nil {
				return e
			}
		}
	}
	if e := x.file.Sync(); e != nil {
		return e
	}
	if x.failures > 0 {
		return fmt.Errorf("%d export errors; see manifest.jsonl", x.failures)
	}
	return nil
}
