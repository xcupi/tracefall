package imageinspect

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"tracefall/internal/fsvol"
	"tracefall/internal/image"
	"tracefall/internal/ntfsvol"
	"tracefall/internal/partition"
)

type Config struct {
	Image, Output, Selection string
	Partition                int
	Inventory                bool
	Sparse                   bool
	MaxBytes                 int64
}
type SourceSegment struct {
	Path     string    `json:"path"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}
type Metadata struct {
	Source       []SourceSegment     `json:"source"`
	Image        image.Info          `json:"image"`
	Table        partition.Table     `json:"partition_table"`
	Partition    partition.Partition `json:"selected_partition"`
	Volume       ntfsvol.Info        `json:"volume"`
	Verification string              `json:"whole_image_verification"`
	Limitations  []string            `json:"limitations"`
}
type InventoryEntry struct {
	fsvol.File
	Deleted bool `json:"deleted"`
}
type Summary struct {
	Complete         bool            `json:"complete"`
	InventoryEntries int             `json:"inventory_entries"`
	Walk             fsvol.WalkStats `json:"walk"`
	Error            string          `json:"error,omitempty"`
}

func writeJSON(o *Output, name string, v any) error {
	f, e := o.Create(name)
	if e != nil {
		return e
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	e = enc.Encode(v)
	ce := f.Close()
	if e != nil {
		return e
	}
	return ce
}
func Run(c Config) error {
	paths, e := image.FindSegments(c.Image)
	if e != nil {
		return e
	}
	meta := Metadata{Verification: "NOT performed", Limitations: []string{"Inventory covers every named base record returned by native NTFS Walk, including deleted/orphan entries; not every hard-link alias, unnamed/blank/extension record, unallocated carving or VSS.", "Compressed (LZNT1/WOF) and encrypted content unsupported. Deleted content may have been overwritten. Stored acquisition hashes are not independently verified."}}
	for _, p := range paths {
		a, e := filepath.Abs(p)
		if e != nil {
			return e
		}
		st, e := os.Stat(a)
		if e != nil {
			return e
		}
		meta.Source = append(meta.Source, SourceSegment{a, st.Size(), st.ModTime()})
	}
	img, e := image.Open(paths...)
	if e != nil {
		return e
	}
	defer img.Close()
	meta.Image = img.Info()
	tb, e := partition.Read(img, img.Size(), img.Info().SectorSize)
	if e != nil {
		return e
	}
	meta.Table = tb
	found := false
	for _, p := range tb.Partitions {
		if p.Index == c.Partition {
			meta.Partition = p
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("partition index %d not found", c.Partition)
	}
	if meta.Partition.FS != "ntfs" {
		return fmt.Errorf("only NTFS supported, found %s", meta.Partition.FS)
	}
	nt, e := ntfsvol.Open(meta.Partition.Reader(img), meta.Partition.SizeBytes)
	if e != nil {
		return e
	}
	meta.Volume = nt.Info()
	var vol fsvol.Volume = nt.AsVolume()
	out, e := NewOutput(c.Output)
	if e != nil {
		return e
	}
	defer out.Close()
	if e = writeJSON(out, "metadata.json", meta); e != nil {
		return e
	}
	sum := Summary{}
	var ex *exporter
	if c.Selection != "" {
		ex, e = newExporter(c, out, meta, vol)
		if e != nil {
			return e
		}
		defer ex.file.Close()
	}
	var inv *os.File
	var buf *bufio.Writer
	var enc *json.Encoder
	if c.Inventory {
		inv, e = out.Create("inventory.jsonl")
		if e != nil {
			return e
		}
		buf = bufio.NewWriterSize(inv, 256<<10)
		enc = json.NewEncoder(buf)
	}
	if c.Inventory || ex != nil {
		sum.Walk, e = vol.Walk(func(f fsvol.File) error {
			if enc != nil {
				if e := enc.Encode(InventoryEntry{f, !f.InUse}); e != nil {
					return e
				}
				sum.InventoryEntries++
			}
			if ex != nil {
				return ex.visit(f)
			}
			return nil
		})
	}
	if buf != nil {
		be := buf.Flush()
		ce := inv.Close()
		if e == nil {
			e = be
		}
		if e == nil {
			e = ce
		}
	}
	if ex != nil {
		ee := ex.finish()
		if e == nil {
			e = ee
		}
	}
	if e != nil {
		sum.Error = e.Error()
	}
	sum.Complete = e == nil
	se := writeJSON(out, "summary.json", sum)
	if e != nil {
		return e
	}
	return se
}
