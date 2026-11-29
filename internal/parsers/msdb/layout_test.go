package msdb

import "testing"

func col(name string, id int32, xt byte, length int16, prec byte) column {
	return column{Name: name, ColID: id, XType: xt, Length: length, Prec: prec, Status: 3}
}

func TestPlanColumnsDerivesThePhysicalLayout(t *testing.T) {
	cols := []column{
		col("a", 1, 56, 4, 10),   // int
		col("b", 2, 167, 40, 0),  // varchar -> variable
		col("c", 3, 175, 1, 0),   // char(1) -> fixed, 1 byte
		col("d", 4, 108, 13, 25), // numeric(25,0) -> 13 bytes
		col("e", 5, 231, 100, 0), // nvarchar -> variable
		col("f", 6, 61, 8, 23),   // datetime
		col("g", 7, 104, 1, 3),   // bit
		col("h", 8, 104, 1, 3),   // bit
		col("i", 9, 104, 1, 3),   // bit
		col("j", 10, 104, 1, 3),  // bit
		col("k", 11, 104, 1, 3),  // bit
		col("l", 12, 104, 1, 3),  // bit
		col("m", 13, 104, 1, 3),  // bit
		col("n", 14, 104, 1, 3),  // bit
		col("o", 15, 104, 1, 3),  // bit
		col("p", 16, 104, 1, 3),  // bit
		col("q", 17, 104, 1, 3),  // bit (11 bits -> 2 bytes)
		col("r", 18, 56, 4, 10),  // int
	}
	// fixed: int 4 + char 1 + numeric 13 + datetime 8 + bits 2 + int 4 = 32,
	// plus the 4-byte record header = 36.
	lay, err := planColumns(36, cols)
	if err != nil {
		t.Fatalf("planColumns: %v", err)
	}
	if lay.fixedTotal != 32 {
		t.Fatalf("fixedTotal = %d, want 32", lay.fixedTotal)
	}
	want := map[int32]int{1: 0, 3: 4, 4: 5, 6: 18, 18: 28}
	for id, off := range want {
		got, ok := lay.fixedOffset(id)
		if !ok {
			t.Errorf("column %d has no fixed offset", id)
			continue
		}
		if got != off {
			t.Errorf("column %d at byte %d, want %d", id, got, off)
		}
	}
	if len(lay.varCols) != 2 || cols[lay.varCols[0]].Name != "b" || cols[lay.varCols[1]].Name != "e" {
		t.Fatalf("variable columns = %+v", lay.varCols)
	}
	if len(lay.bitCols) != 11 || lay.bitBytes != 2 || !lay.bitsReadable {
		t.Fatalf("bit plan = %d columns, %d bytes, readable=%v", len(lay.bitCols), lay.bitBytes, lay.bitsReadable)
	}
}

func TestPlanColumnsReadsOneBitAsOneByte(t *testing.T) {
	cols := []column{col("a", 1, 56, 4, 10), col("b", 2, 104, 1, 3)}
	lay, err := planColumns(9, cols)
	if err != nil {
		t.Fatalf("planColumns: %v", err)
	}
	if lay.bitBytes != 1 || !lay.bitsReadable {
		t.Fatalf("bit plan = %d bytes, readable=%v", lay.bitBytes, lay.bitsReadable)
	}
}

func TestPlanColumnsRefusesAMismatchedFixedSize(t *testing.T) {
	cols := []column{col("a", 1, 56, 4, 10)}
	if _, err := planColumns(12, cols); err == nil {
		t.Fatal("a pminlen that cannot hold the columns was accepted")
	}
}

func TestPlanColumnsMarksAnUnknownBitBlockUnreadable(t *testing.T) {
	cols := make([]column, 0, 11)
	for i := 0; i < 11; i++ {
		cols = append(cols, col("b", int32(i+1), 104, 1, 3))
	}
	// 3 bytes cannot be packed eight-per-byte (2) or one-per-bit (11).
	lay, err := planColumns(4+3, cols)
	if err != nil {
		t.Fatalf("planColumns: %v", err)
	}
	if lay.bitsReadable {
		t.Fatal("an unexplained three-byte bit block was treated as readable")
	}
	if lay.bitBytes != 3 {
		t.Fatalf("bitBytes = %d", lay.bitBytes)
	}
}

func TestPlanColumnsRejectsAnUnsupportedType(t *testing.T) {
	cols := []column{col("v", 1, 98, 8000, 0)} // sql_variant: not sized here
	if _, err := planColumns(4, cols); err == nil {
		t.Fatal("an unsupported type was silently sized as zero")
	}
}

func indexOf(cols []column, id int32) int {
	for i, c := range cols {
		if c.ColID == id {
			return i
		}
	}
	return -1
}
