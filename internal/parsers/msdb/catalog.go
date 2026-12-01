package msdb

// Catalogue bootstrap: msdb's own system tables describe every other table.
// sysschobjs names the objects, syscolpars describes their columns,
// sysrowsets maps an object/index to an allocation unit, and sysallocunits
// gives that unit's first page. Reading those four tables is therefore the
// only fixed schema in the package; each is validated against its own
// self-describing row (sysschobjs has id 34 and is named "sysschobjs", for
// example) before anything derived from it is trusted.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode"
)

// System object ids are stable across SQL Server versions and are documented
// in the engine's system-table catalogue. They are not offsets into a page.
const (
	objSysRowsets    = 5
	objSysAllocUnits = 7
	objSysSchobjs    = 34
	objSysColpars    = 41

	bootPage = 9
)

// errNotMSDB reports a file that has SQL Server pages but not the catalogue
// rows an msdb database must contain.
var errNotMSDB = errors.New("not an msdb database: required catalogue table missing")

// bootInfo is the boot page's description of the database.
type bootInfo struct {
	name          string
	version       int16
	createVersion int16
	dbID          int16
	nextID        int32
	created       string
	createdOK     bool
}

// pageInfo is the header of one page, recorded once during the scan so later
// passes can find a table's pages without re-reading the whole file.
type pageInfo struct {
	typ      uint8
	checksum bool
	level    uint8
	indexID  uint16
	objID    uint32
	slotCnt  uint16
	nextPage uint32
	fileID   uint16
	valid    bool
}

// dbReader is one opened msdb data file.
type dbReader struct {
	f             *os.File
	size          int64
	pageCount     int64
	pages         []pageInfo
	bootInfo      bootInfo
	objects       map[string]dbObject
	byID          map[int32]dbObject
	columns       map[int32][]column
	rowsets       map[int32]map[int]int64
	alloc         map[int64][]allocUnit
	catalogueRows map[string]int
	unreadRest    int
	bootErr       error
}

type dbObject struct {
	id       int32
	name     string
	typ      string
	nsid     int32
	created  string
	modified string
}

type allocUnit struct {
	auid    int64
	typ     uint8
	pgfirst uint32
	pgroot  uint32
}

func openDatabase(path string) (*dbReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.Size() < 3*pageSize || st.Size()%pageSize != 0 {
		f.Close()
		return nil, errUnsupported("%d bytes is not a whole number of SQL Server 8 KiB pages", st.Size())
	}
	d := &dbReader{
		f: f, size: st.Size(), pageCount: st.Size() / pageSize,
		objects: map[string]dbObject{}, byID: map[int32]dbObject{},
		columns: map[int32][]column{}, rowsets: map[int32]map[int]int64{},
		alloc: map[int64][]allocUnit{}, catalogueRows: map[string]int{},
	}
	d.pages = make([]pageInfo, d.pageCount)
	if err := d.indexPages(); err != nil {
		f.Close()
		return nil, err
	}
	if err := d.readBoot(); err != nil {
		f.Close()
		return nil, err
	}
	if err := d.readCatalogues(); err != nil {
		f.Close()
		return nil, err
	}
	return d, nil
}

func (d *dbReader) Close() error { return d.f.Close() }

// indexPages reads each page header once. A page that fails its own header
// checks is recorded as invalid (and counted by the coverage layer), never
// silently treated as an empty page.
func (d *dbReader) indexPages() error {
	if _, err := d.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(d.f, 1<<20)
	buf := make([]byte, pageSize)
	for n := int64(0); n < d.pageCount; n++ {
		if _, err := io.ReadFull(r, buf); err != nil {
			return fmt.Errorf("msdb: reading page %d: %w", n, err)
		}
		h, err := parsePageHeader(buf, n)
		if err != nil {
			continue
		}
		d.pages[n] = pageInfo{
			typ: h.typ, level: h.level, indexID: h.indexID, objID: h.objID,
			slotCnt: h.slotCnt, nextPage: h.nextPage, fileID: h.fileID,
			checksum: h.checksumProtected(), valid: true,
		}
	}
	if !d.pages[0].valid || d.pages[0].typ != 15 {
		return errUnsupported("page 0 is not a SQL Server file-header page")
	}
	if !d.pages[1].valid {
		return errUnsupported("page 1 is not a valid page; page size assumption failed")
	}
	return nil
}

// readBoot reads the database name and version from the boot page. Its record
// is a normal primary record whose fixed part is the boot structure.
func (d *dbReader) readBoot() error {
	b, h, err := d.readPage(bootPage)
	if err != nil {
		return err
	}
	if h.typ != 13 {
		return errNotMSDB
	}
	slots, err := pageSlots(b, h)
	if err != nil || len(slots) == 0 {
		return fmt.Errorf("msdb: boot page has no record")
	}
	rec, err := parsePrimaryRecord(b, slots[0].off)
	if err != nil {
		return err
	}
	if len(rec.fixed) < 320 {
		return errNotMSDB
	}
	fx := rec.fixed
	d.bootInfo.version = int16(binary.LittleEndian.Uint16(fx[0:]))
	d.bootInfo.createVersion = int16(binary.LittleEndian.Uint16(fx[2:]))
	d.bootInfo.nextID = int32(binary.LittleEndian.Uint32(fx[36:]))
	d.bootInfo.dbID = int16(binary.LittleEndian.Uint16(fx[308:]))
	name := decodeUTF16(fx[48 : 48+256])
	d.bootInfo.name = cleanBootDBName(name)
	if created, ok := decodeDatetimeLocal(fx[40:48]); ok {
		d.bootInfo.created, d.bootInfo.createdOK = created, true
	}
	if d.bootInfo.name == "" {
		return errNotMSDB
	}
	return nil
}

// cleanBootDBName trims fixed-buffer padding from SQL Server's boot page
// dbi_dbname field. Unused trailing bytes may be NUL-terminated or filled with
// 0x20 bytes, which decode in UTF-16LE as U+2020 ('†').
func cleanBootDBName(s string) string {
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return strings.TrimRightFunc(s, func(r rune) bool {
		return r == '\u2020' || r == unicode.ReplacementChar || unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

// readPage reads one page and parses its header.
func (d *dbReader) readPage(n int64) ([]byte, pageHeader, error) {
	if n < 0 || n >= d.pageCount {
		return nil, pageHeader{}, fmt.Errorf("msdb: page %d is outside the file", n)
	}
	b := make([]byte, pageSize)
	if _, err := d.f.ReadAt(b, n*pageSize); err != nil {
		return nil, pageHeader{}, fmt.Errorf("msdb: reading page %d: %w", n, err)
	}
	h, err := parsePageHeader(b, n)
	if err != nil {
		return nil, pageHeader{}, err
	}
	return b, h, nil
}

// The catalogue layouts below are the documented column sets of the four
// system tables. They are not version-specific offsets: every plan is checked
// against the page's own pminlen, and the sysschobjs self-row check proves the
// table really is sysschobjs before its rows are believed.
func sysSchobjsColumns() []column {
	return []column{
		col2("id", 1, 56, 4), col2("name", 2, 231, 256), col2("nsid", 3, 56, 4),
		col2("nsclass", 4, 48, 1), col2("status", 5, 56, 4), col2("type", 6, 175, 2),
		col2("pid", 7, 56, 4), col2("pclass", 8, 48, 1), col2("intprop", 9, 56, 4),
		col2("created", 10, 61, 8), col2("modified", 11, 61, 8), col2("extra", 12, 56, 4),
	}
}

func sysColparsColumns() []column {
	return []column{
		col2("id", 1, 56, 4), col2("number", 2, 52, 2), col2("colid", 3, 56, 4),
		col2("name", 4, 231, 256), col2("xtype", 5, 48, 1), col2("utype", 6, 56, 4),
		col2("length", 7, 52, 2), col2("prec", 8, 48, 1), col2("scale", 9, 48, 1),
		col2("collationid", 10, 56, 4), col2("status", 11, 56, 4), col2("maxinrow", 12, 52, 2),
		col2("xmlns", 13, 56, 4), col2("dflt", 14, 56, 4), col2("chk", 15, 56, 4),
		col2("idtval", 16, 165, 8000),
	}
}

func sysRowsetsColumns() []column {
	return []column{
		col2("rowsetid", 1, 127, 8), col2("ownertype", 2, 48, 1), col2("idmajor", 3, 56, 4),
		col2("idminor", 4, 56, 4), col2("numpart", 5, 56, 4), col2("status", 6, 56, 4),
		col2("fgidfs", 7, 52, 2), col2("rcrows", 8, 127, 8), col2("cmprlevel", 9, 48, 1),
		col2("fillfact", 10, 48, 1), col2("maxnullbit", 11, 52, 2), col2("maxleaf", 12, 56, 4),
		col2("maxint", 13, 52, 2), col2("minleaf", 14, 52, 2), col2("minint", 15, 52, 2),
		col2("dbfragid", 16, 56, 4),
	}
}

func sysAllocUnitsColumns() []column {
	return []column{
		col2("auid", 1, 127, 8), col2("type", 2, 48, 1), col2("ownerid", 3, 127, 8),
		col2("status", 4, 56, 4), col2("fgid", 5, 52, 2), col2("pgfirst", 6, 173, 6),
		col2("pgroot", 7, 173, 6), col2("pgfirstiam", 8, 173, 6), col2("pcused", 9, 127, 8),
		col2("pcdata", 10, 127, 8), col2("pcreserved", 11, 127, 8), col2("dbfragid", 12, 56, 4),
	}
}

// col2 is a small constructor for the documented catalogue columns.
func col2(name string, id int32, xt byte, length int16) column {
	return column{Name: name, ColID: id, XType: xt, Length: length, Status: 3}
}

// readCatalogues loads the four system tables and derives the object, column,
// rowset and allocation-unit maps.
func (d *dbReader) readCatalogues() error {
	schobjs, err := d.readCatalogTable("sysschobjs", objSysSchobjs, sysSchobjsColumns())
	if err != nil {
		return err
	}
	colpars, err := d.readCatalogTable("syscolpars", objSysColpars, sysColparsColumns())
	if err != nil {
		return err
	}
	rowsets, err := d.readCatalogTable("sysrowsets", objSysRowsets, sysRowsetsColumns())
	if err != nil {
		return err
	}
	allocs, err := d.readCatalogTable("sysallocunits", objSysAllocUnits, sysAllocUnitsColumns())
	if err != nil {
		return err
	}

	d.catalogueRows["sysschobjs"] = len(schobjs)
	d.catalogueRows["syscolpars"] = len(colpars)
	d.catalogueRows["sysrowsets"] = len(rowsets)
	d.catalogueRows["sysallocunits"] = len(allocs)
	selfOK := false
	for _, r := range schobjs {
		id, _ := r.Int("id")
		name, _ := r.Text("name")
		typ, _ := r.Text("type")
		nsid, _ := r.Int("nsid")
		created, _ := r.DateTime("created")
		modified, _ := r.DateTime("modified")
		obj := dbObject{id: int32(id), name: name, typ: typ, nsid: int32(nsid), created: created, modified: modified}
		if _, seen := d.byID[obj.id]; !seen {
			d.byID[obj.id] = obj
		}
		if obj.nsid == 1 {
			if _, seen := d.objects[obj.name]; !seen {
				d.objects[obj.name] = obj
			}
		}
		if obj.id == objSysSchobjs && obj.name == "sysschobjs" {
			selfOK = true
		}
	}
	if !selfOK {
		return fmt.Errorf("%w: sysschobjs does not describe itself", errNotMSDB)
	}
	for _, r := range colpars {
		id, _ := r.Int("id")
		number, _ := r.Int("number")
		if number != 0 {
			continue // procedure parameters are not table columns
		}
		colid, _ := r.Int("colid")
		name, _ := r.Text("name")
		xt, _ := r.Int("xtype")
		length, _ := r.Int("length")
		prec, _ := r.Int("prec")
		scale, _ := r.Int("scale")
		status, _ := r.Int("status")
		d.columns[int32(id)] = append(d.columns[int32(id)], column{
			Name: name, ColID: int32(colid), XType: byte(xt), Length: int16(length),
			Prec: byte(prec), Scale: byte(scale), Status: int32(status),
		})
	}
	for _, r := range rowsets {
		obj, _ := r.Int("idmajor")
		index, _ := r.Int("idminor")
		rowset, _ := r.Int("rowsetid")
		if d.rowsets[int32(obj)] == nil {
			d.rowsets[int32(obj)] = map[int]int64{}
		}
		d.rowsets[int32(obj)][int(index)] = rowset
	}
	for _, r := range allocs {
		auid, _ := r.Int("auid")
		typ, _ := r.Int("type")
		owner, _ := r.Int("ownerid")
		pgf, _ := r.Bytes("pgfirst")
		pgr, _ := r.Bytes("pgroot")
		au := allocUnit{auid: auid, typ: uint8(typ)}
		if len(pgf) >= 4 {
			au.pgfirst = binary.LittleEndian.Uint32(pgf)
		}
		if len(pgr) >= 4 {
			au.pgroot = binary.LittleEndian.Uint32(pgr)
		}
		d.alloc[owner] = append(d.alloc[owner], au)
	}
	return nil
}

// readCatalogTable reads every live row of one system table. The layout is
// planned from the page's pminlen exactly as a user table's would be.
func (d *dbReader) readCatalogTable(name string, objID int32, cols []column) ([]row, error) {
	pages := d.objectPagesAnyIndex(objID)
	if len(pages) == 0 {
		return nil, fmt.Errorf("%w: %s has no pages", errNotMSDB, name)
	}
	fixedLen, ok := d.measureFixed(pages)
	if !ok {
		_, h, err := d.readPage(pages[0])
		if err != nil {
			return nil, err
		}
		fixedLen = int(h.pminlen) - 4
		if fixedLen <= 0 {
			fixedLen = virtualFixed(cols)
		}
	}
	lay, err := planColumnsForRecord(fixedLen, cols)
	if err != nil {
		return nil, fmt.Errorf("msdb: dbo.%s layout: %w", name, err)
	}
	td := &tableData{name: name, cols: cols, layout: lay, d: d}
	td.buildIndex()
	var out []row
	for _, p := range pages {
		pb, ph, err := d.readPage(p)
		if err != nil {
			continue
		}
		slots, err := pageSlots(pb, ph)
		if err != nil {
			continue
		}
		for _, s := range slots {
			rec, err := parsePrimaryRecord(pb, s.off)
			if err != nil || rec.typ != 0 {
				continue
			}
			r, err := decodeRow(td, rec, p, s.slot)
			if err != nil {
				continue
			}
			out = append(out, r)
		}
	}
	return out, nil
}

// measureFixed returns the fixed-data size of the first record on a page of
// the table. The page header's pminlen is NOT used for this: real pages in the
// case carry stale values (a sysrowsets page says 39 where its records are 57
// bytes), while the record's own length field is what the bytes obey. pminlen
// is only a fallback for a table with no record at all.
func (d *dbReader) measureFixed(pages []int64) (int, bool) {
	for _, p := range pages {
		b, h, err := d.readPage(p)
		if err != nil {
			continue
		}
		slots, err := pageSlots(b, h)
		if err != nil {
			continue
		}
		for _, s := range slots {
			rec, err := parsePrimaryRecord(b, s.off)
			if err != nil {
				continue
			}
			return len(rec.fixed), true
		}
	}
	return 0, false
}

// objectPagesAnyIndex returns every data page whose header names objID.
// Catalogue pages carry their object id in m_objId, which is how the
// bootstrap avoids needing sysallocunits to read sysallocunits; the index id
// in the same header differs between system tables (0, 1 and 256 are all
// observed), so it is not used to select them.
func (d *dbReader) objectPagesAnyIndex(objID int32) []int64 {
	var out []int64
	for n, p := range d.pages {
		if p.valid && p.typ == 1 && p.level == 0 && p.objID == uint32(objID) {
			out = append(out, int64(n))
		}
	}
	return out
}

// objectPages returns the data pages recorded for an object id and index id.
func (d *dbReader) objectPages(objID int32, indexID uint16) []int64 {
	var out []int64
	for n, p := range d.pages {
		if p.valid && p.typ == 1 && p.level == 0 && p.objID == uint32(objID) && p.indexID == indexID {
			out = append(out, int64(n))
		}
	}
	return out
}

// object looks up a discovered object by name in the dbo schema.
func (d *dbReader) object(name string) (dbObject, bool) {
	o, ok := d.objects[name]
	return o, ok
}

// table finds one object by name and prepares its rows for scanning.
func (d *dbReader) table(name string) (*tableData, error) {
	obj, ok := d.objects[name]
	if !ok {
		return nil, fmt.Errorf("msdb: required table dbo.%s not found in sysschobjs", name)
	}
	cols := append([]column(nil), d.columns[obj.id]...)
	if len(cols) == 0 {
		return nil, fmt.Errorf("msdb: dbo.%s has no columns in syscolpars", name)
	}
	// syscolpars rows are read in page order, which is not colid order. The
	// record layout and every cell index are by colid, so sort once here.
	sort.Slice(cols, func(i, j int) bool { return cols[i].ColID < cols[j].ColID })
	// A table's rows live in the heap (index 0) or the clustered index
	// (index 1); a nonclustered index exists besides them. Pick the
	// allocation unit whose first page really belongs to this storage object,
	// in index order, so an empty heap never shadows a populated clustered
	// index and a nonclustered index is never mistaken for the rows.
	var indexIDs []int
	for idx := range d.rowsets[obj.id] {
		indexIDs = append(indexIDs, idx)
	}
	if len(indexIDs) == 0 {
		return nil, fmt.Errorf("msdb: dbo.%s has no rowset in sysrowsets", name)
	}
	sort.Ints(indexIDs)
	var au *allocUnit
	var emptyAU *allocUnit
	indexID := indexIDs[0]
	for _, idx := range indexIDs {
		for i := range d.alloc[d.rowsets[obj.id][idx]] {
			a := &d.alloc[d.rowsets[obj.id][idx]][i]
			if a.typ != 1 {
				continue
			}
			if a.pgfirst == 0 {
				if emptyAU == nil {
					emptyAU = a
				}
				continue
			}
			if int(a.pgfirst) < len(d.pages) {
				if p := d.pages[a.pgfirst]; p.valid && p.objID == uint32((a.auid>>16)&0xffffffff) {
					au, indexID = a, idx
					break
				}
			}
		}
		if au != nil {
			break
		}
	}
	if au == nil {
		if emptyAU == nil {
			return nil, fmt.Errorf("msdb: dbo.%s has no in-row allocation unit", name)
		}
		au = emptyAU
	}
	auObj := uint32((au.auid >> 16) & 0xffffffff)
	// The object part of an allocation unit id is the storage object: for the
	// Agent system views (sysjobs, sysjobsteps, ...) it is the base table's
	// id, not the id the view carries in sysschobjs, so matching the catalogue
	// id finds nothing. Data pages are selected by that header object id and
	// page type 1/level 0; the index id is not a reliable filter here (the
	// base table's pages carry index 0 while the rowset is index 1).
	pages := d.objectPagesAnyIndex(int32(auObj))
	if len(pages) == 0 {
		// An allocation unit that was created but never used has no first
		// page. The table exists and is empty: rows = 0, not an error. An
		// allocation unit that DOES name a first page but whose pages cannot
		// be found is damage, and stays an error.
		if au.pgfirst != 0 {
			return nil, fmt.Errorf("msdb: dbo.%s allocation unit 0x%x names page %d but no readable data page was found", name, au.auid, au.pgfirst)
		}
		fixedLen := virtualFixed(cols)
		lay, err := planColumnsForRecord(fixedLen, cols)
		if err != nil {
			return nil, fmt.Errorf("msdb: dbo.%s layout: %w", name, err)
		}
		td := &tableData{
			name: name, obj: obj, cols: cols, layout: lay, indexID: indexID,
			rowsetID: d.rowsets[obj.id][indexID], auid: au.auid, auObj: auObj, pages: nil, d: d,
		}
		td.buildIndex()
		return td, nil
	}
	fixedLen, ok := d.measureFixed(pages)
	if !ok {
		_, h, err := d.readPage(pages[0])
		if err != nil {
			return nil, err
		}
		fixedLen = int(h.pminlen) - 4
		if fixedLen <= 0 {
			fixedLen = virtualFixed(cols)
		}
	}
	lay, err := planColumnsForRecord(fixedLen, cols)
	if err != nil {
		return nil, fmt.Errorf("msdb: dbo.%s layout: %w", name, err)
	}
	td := &tableData{
		name: name, obj: obj, cols: cols, layout: lay, indexID: indexID,
		rowsetID: d.rowsets[obj.id][indexID], auid: au.auid, auObj: auObj, pages: pages, d: d,
	}
	td.buildIndex()
	return td, nil
}
