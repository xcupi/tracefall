package msdb

// The synthetic MDF used by the unit tests. It is a real file of 8 KiB pages:
// a file header, a boot page, the four catalogue tables and the Agent tables,
// each with records built by the same builder the page tests use. Nothing is
// mocked at the reader boundary -- openDatabase, the catalogue bootstrap and
// scanTable all see ordinary page bytes.

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

const (
	fxSysSchobjsPage    = 100
	fxSysColparsPage    = 101
	fxSysRowsetsPage    = 102
	fxSysAllocUnitsPage = 103
	fxFirstDataPage     = 200
)

// fkTable is one table in the fixture: discovered columns, rows and the page
// that holds them.
type fkTable struct {
	name    string
	id      int32
	auObj   uint32
	cols    []column
	records [][]byte
	// empty marks a table that exists in the catalogue but has no data
	// page at all (an allocation unit that was never used). Its rowsets row
	// exists; its allocation unit has pgfirst = 0.
	empty bool
}

func buildSysSchobjRecord(id int32, name, typ string, nsid int32, created, modified []byte) []byte {
	fixed := append(putInt(id), putInt(nsid)...)
	fixed = append(fixed, 0)            // nsclass
	fixed = append(fixed, putInt(1)...) // status
	fixed = append(fixed, typ[0], typ[1])
	fixed = append(fixed, putInt(0)...) // pid
	fixed = append(fixed, 1)            // pclass
	fixed = append(fixed, putInt(0)...) // intprop
	fixed = append(fixed, created...)
	fixed = append(fixed, modified...)
	fixed = append(fixed, putInt(0)...) // extra
	return buildPrimaryRecord(fixed, 12, nil, [][]byte{putNVarChar(name)})
}

func buildSysColparRecord(id int32, c column) []byte {
	fixed := append(putInt(id), putSmall(0)...)
	fixed = append(fixed, putInt(c.ColID)...)
	fixed = append(fixed, c.XType)
	fixed = append(fixed, putInt(int32(c.XType))...)
	fixed = append(fixed, putSmall(c.Length)...)
	fixed = append(fixed, c.Prec, c.Scale)
	fixed = append(fixed, putInt(0)...)
	fixed = append(fixed, putInt(c.Status)...)
	fixed = append(fixed, putSmall(0)...)
	fixed = append(fixed, putInt(0)...)
	fixed = append(fixed, putInt(0)...)
	fixed = append(fixed, putInt(0)...)
	return buildPrimaryRecord(fixed, 16, nil, [][]byte{putNVarChar(c.Name)})
}

func buildSysRowsetRecord(obj int32, indexID int, rows int64) []byte {
	rowset := int64(indexID)<<56 | int64(obj)<<16
	fixed := make([]byte, 0, 53)
	var b8 [8]byte
	binary.LittleEndian.PutUint64(b8[:], uint64(rowset))
	fixed = append(fixed, b8[:]...)
	fixed = append(fixed, 0) // ownertype
	fixed = append(fixed, putInt(obj)...)
	fixed = append(fixed, putInt(int32(indexID))...)
	fixed = append(fixed, putInt(1)...)   // numpart
	fixed = append(fixed, putInt(0)...)   // status
	fixed = append(fixed, putSmall(0)...) // fgidfs
	binary.LittleEndian.PutUint64(b8[:], uint64(rows))
	fixed = append(fixed, b8[:]...)
	fixed = append(fixed, 0, 0)           // cmprlevel, fillfact
	fixed = append(fixed, putSmall(0)...) // maxnullbit
	fixed = append(fixed, putInt(0)...)   // maxleaf
	fixed = append(fixed, putSmall(0)...) // maxint
	fixed = append(fixed, putSmall(0)...) // minleaf
	fixed = append(fixed, putSmall(0)...) // minint
	fixed = append(fixed, putInt(0)...)   // dbfragid
	return buildPrimaryRecord(fixed, 16, nil, nil)
}

func buildSysAllocRecord(auid, owner int64, pgfirst uint32) []byte {
	var b8 [8]byte
	fixed := make([]byte, 0, 69)
	binary.LittleEndian.PutUint64(b8[:], uint64(auid))
	fixed = append(fixed, b8[:]...)
	fixed = append(fixed, 1) // type: in-row data
	binary.LittleEndian.PutUint64(b8[:], uint64(owner))
	fixed = append(fixed, b8[:]...)
	fixed = append(fixed, putInt(0)...)   // status
	fixed = append(fixed, putSmall(0)...) // fgid
	pg := make([]byte, 6)
	binary.LittleEndian.PutUint32(pg, pgfirst)
	binary.LittleEndian.PutUint16(pg[4:], 1)
	fixed = append(fixed, pg...) // pgfirst
	fixed = append(fixed, pg...) // pgroot
	fixed = append(fixed, pg...) // pgfirstiam
	for i := 0; i < 3; i++ {
		binary.LittleEndian.PutUint64(b8[:], 0)
		fixed = append(fixed, b8[:]...)
	}
	fixed = append(fixed, putInt(0)...) // dbfragid
	return buildPrimaryRecord(fixed, 12, nil, nil)
}

// buildFixtureMDF writes a complete synthetic data file and returns its path.
func buildFixtureMDF(t *testing.T, tables []fkTable) string {
	t.Helper()
	pages := map[int][]byte{}
	empty := func(n int) []byte {
		return buildPage(t, n, 1, 0, 0, 0, 0, nil, 0)
	}
	fileHeader := empty(0)
	fileHeader[1] = 15
	copy(fileHeader[256:], putNVarChar("MSDBData"))
	pages[0] = fileHeader
	pages[1] = buildPage(t, 1, 11, 0, 0, 0, 0, nil, 0)

	boot := make([]byte, 1764)
	binary.LittleEndian.PutUint16(boot[0:], 904) // version
	binary.LittleEndian.PutUint16(boot[2:], 897) // create version
	binary.LittleEndian.PutUint32(boot[32:], 65544)
	binary.LittleEndian.PutUint32(boot[36:], 2073058421)
	copy(boot[40:], putDateTime(15510702, 43730)) // recorded creation
	boot[48] = 'm'
	boot[49] = 0
	boot[50] = 's'
	boot[51] = 0
	boot[52] = 'd'
	boot[53] = 0
	boot[54] = 'b'
	boot[55] = 0
	binary.LittleEndian.PutUint16(boot[308:], 4) // dbid
	pages[9] = buildPage(t, 9, 13, 0, 0, 99, 1768, [][]byte{buildPrimaryRecord(boot, 1, nil, nil)}, 0)

	created := putDateTime(7005000, 45111)
	modified := putDateTime(7005001, 45111)
	var schobjs, colpars, rowsets, allocs [][]byte
	system := []struct {
		id   int32
		name string
	}{
		{3, "sysrscols"}, {5, "sysrowsets"}, {7, "sysallocunits"},
		{34, "sysschobjs"}, {41, "syscolpars"},
	}
	for _, s := range system {
		schobjs = append(schobjs, buildSysSchobjRecord(s.id, s.name, "S ", 4, created, modified))
	}
	for _, tb := range tables {
		schobjs = append(schobjs, buildSysSchobjRecord(tb.id, tb.name, "U ", 1, created, modified))
	}
	schobjs = append(schobjs, buildSysSchobjRecord(9999, "an_unread_table", "U ", 1, created, modified))
	pages[fxSysSchobjsPage] = buildPage(t, fxSysSchobjsPage, 1, 0, 256, 34, 48, schobjs, 0)

	for _, tb := range tables {
		for _, c := range tb.cols {
			colpars = append(colpars, buildSysColparRecord(tb.id, c))
		}
	}
	pages[fxSysColparsPage] = buildPage(t, fxSysColparsPage, 1, 0, 256, 41, 45, colpars, 0)

	nextFreePage := fxFirstDataPage
	for _, tb := range tables {
		rowsets = append(rowsets, buildSysRowsetRecord(tb.id, 1, int64(len(tb.records))))
		auid := int64(1)<<56 | int64(tb.id)<<16
		var pgfirst uint32
		if !tb.empty {
			pminlen := uint16(4 + fixedTotalFor(t, tb.cols))
			// Split records across 8 KiB data pages if needed.
			var chunks [][][]byte
			var cur [][]byte
			used := 96
			for _, rec := range tb.records {
				need := len(rec) + 2
				if len(cur) > 0 && used+need > pageSize {
					chunks = append(chunks, cur)
					cur = nil
					used = 96
				}
				cur = append(cur, rec)
				used += need
			}
			if len(cur) > 0 || len(chunks) == 0 {
				chunks = append(chunks, cur)
			}
			pgfirst = uint32(nextFreePage)
			for ci, chunk := range chunks {
				pg := nextFreePage
				nextFreePage++
				var next uint32
				if ci+1 < len(chunks) {
					next = uint32(nextFreePage)
				}
				pages[pg] = buildPage(t, pg, 1, 0, 1, uint32(tb.id), pminlen, chunk, next)
			}
		}
		allocs = append(allocs, buildSysAllocRecord(auid, int64(1)<<56|int64(tb.id)<<16, pgfirst))
	}
	pages[fxSysRowsetsPage] = buildPage(t, fxSysRowsetsPage, 1, 0, 256, 5, 57, rowsets, 0)
	pages[fxSysAllocUnitsPage] = buildPage(t, fxSysAllocUnitsPage, 1, 0, 256, 7, 73, allocs, 0)

	maxPage := nextFreePage
	for n := 2; n <= maxPage; n++ {
		if _, ok := pages[n]; !ok {
			pages[n] = empty(n)
		}
	}
	path := filepath.Join(t.TempDir(), "MSDBData.mdf")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = f.Truncate(int64(maxPage+1) * pageSize); err != nil {
		t.Fatal(err)
	}
	for n, b := range pages {
		if _, err := f.WriteAt(b, int64(n)*pageSize); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// fixedTotalFor returns the fixed data size a table's columns plan to.
func fixedTotalFor(t *testing.T, cols []column) int {
	t.Helper()
	total := 0
	bits := 0
	for _, c := range cols {
		if c.XType == 104 {
			bits++
			continue
		}
		if isVariableType(c.XType) {
			continue
		}
		w, err := fixedWidth(c)
		if err != nil {
			t.Fatal(err)
		}
		total += w
	}
	if bits > 0 {
		total += (bits + 7) / 8
	}
	return total
}
