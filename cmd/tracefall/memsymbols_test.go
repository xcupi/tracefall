package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The CLI tests build the same minimal kernel PE as the library tests, but
// independently: package main cannot reach the unexported test helpers of
// internal/memory, and the point is to check what an operator sees on stdout.
const (
	memSymbolsGUID = "3A4B5C6D7E8F90123456789ABCDEF012"
	memSymbolsPDB  = "ntkrnlmp.pdb"
)

func memSymbolsImage(t *testing.T) []byte {
	t.Helper()
	const (
		lfanew  = 0x80
		optSize = 0xF0
		sectOff = lfanew + 24 + optSize
		imgSize = 0x3000
		rsdsAt  = 0x2000
	)
	le16 := func(b []byte, off int, v uint16) { binary.LittleEndian.PutUint16(b[off:], v) }
	le32 := func(b []byte, off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
	b := make([]byte, imgSize)
	copy(b, "MZ")
	le32(b, 0x3c, lfanew)
	copy(b[lfanew:], "PE\x00\x00")
	le16(b, lfanew+4, 0x8664)
	le16(b, lfanew+6, 1)
	le16(b, lfanew+20, optSize)
	opt := lfanew + 24
	le16(b, opt, 0x20b)
	le32(b, opt+56, imgSize)
	le32(b, opt+108, 16)
	le32(b, opt+112+6*8, 0x1000) // debug directory RVA
	le32(b, opt+112+6*8+4, 28)   // debug directory size
	copy(b[sectOff:], ".rdata")
	le32(b, sectOff+8, imgSize)
	le32(b, sectOff+12, 0x1000)
	le32(b, sectOff+16, imgSize)
	le32(b, sectOff+20, 0x1000)
	// One CodeView debug entry at RVA 0x1000 pointing at the RSDS record.
	le32(b, 0x1000+12, 2)
	le32(b, 0x1000+16, uint32(24+len(memSymbolsPDB)+1))
	le32(b, 0x1000+20, rsdsAt)
	le32(b, 0x1000+24, rsdsAt)
	copy(b[rsdsAt:], "RSDS")
	var g [16]byte
	binary.LittleEndian.PutUint32(g[0:], 0x3A4B5C6D)
	binary.LittleEndian.PutUint16(g[4:], 0x7E8F)
	binary.LittleEndian.PutUint16(g[6:], 0x9012)
	copy(g[8:], []byte{0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x12})
	copy(b[rsdsAt+4:], g[:])
	le32(b, rsdsAt+20, 1)
	copy(b[rsdsAt+24:], memSymbolsPDB)
	b[rsdsAt+24+len(memSymbolsPDB)] = 0
	return b
}

func writeMemSymbolsImage(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "mem.raw")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

type memSymbolsDoc struct {
	Schema       string                     `json:"schema"`
	Image        string                     `json:"image"`
	ImageSize    int64                      `json:"image_size"`
	Extents      []struct{ Off, Len int64 } `json:"extents"`
	ScannedBytes int64                      `json:"scanned_bytes"`
	Truncated    bool                       `json:"truncated"`
	Candidates   []struct {
		Name        string   `json:"pdb_name"`
		GUID        string   `json:"guid"`
		Age         uint32   `json:"age"`
		Key         string   `json:"isf_key"`
		Occurrences int      `json:"occurrences"`
		Offset      int64    `json:"offset"`
		Unvalidated bool     `json:"unvalidated"`
		SymbolDirs  []string `json:"symbol_dirs"`
		SymbolFound bool     `json:"symbol_found"`
		SymbolPath  string   `json:"symbol_path"`
	} `json:"candidates"`
	Notes []string `json:"notes"`
}

func runMemSymbolsCmd(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	getenv := func(k string) string { return env[k] }
	var out, errb bytes.Buffer
	code := runMemorySymbols(args, &out, &errb, getenv)
	return code, out.String(), errb.String()
}

func TestMemorySymbolsIdentify_PrintsTheKernelPDBAsJSON(t *testing.T) {
	img := writeMemSymbolsImage(t, memSymbolsImage(t))
	dir := t.TempDir()
	code, stdout, stderr := runMemSymbolsCmd(t, map[string]string{"TRACEFALL_VOLATILITY_SYMBOLS": dir}, "identify", img)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	var doc memSymbolsDoc
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if doc.Schema != "tracefall.memory-symbols/1" || doc.Image != img || doc.ImageSize != int64(len(memSymbolsImage(t))) {
		t.Errorf("header = %+v", doc)
	}
	if len(doc.Candidates) != 1 {
		t.Fatalf("candidates = %+v, want one", doc.Candidates)
	}
	c := doc.Candidates[0]
	if c.Name != memSymbolsPDB || c.GUID != memSymbolsGUID || c.Age != 1 {
		t.Errorf("candidate = %+v", c)
	}
	if c.Key != memSymbolsPDB+"/"+memSymbolsGUID+"1" {
		t.Errorf("isf_key = %q", c.Key)
	}
	if c.Unvalidated {
		t.Error("the CLI marked a debug-directory-backed record unvalidated")
	}
	if c.SymbolFound || c.SymbolPath != "" {
		t.Errorf("symbol_found = %v/%q with an empty symbol directory", c.SymbolFound, c.SymbolPath)
	}
	if len(c.SymbolDirs) != 1 || c.SymbolDirs[0] != dir {
		t.Errorf("symbol_dirs = %v, want [%s]", c.SymbolDirs, dir)
	}
}

func TestMemorySymbolsIdentify_ReportsAnInstalledTable(t *testing.T) {
	img := writeMemSymbolsImage(t, memSymbolsImage(t))
	dir := t.TempDir()
	isf := filepath.Join(dir, "windows", memSymbolsPDB, memSymbolsGUID+"1.json.xz")
	if err := os.MkdirAll(filepath.Dir(isf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(isf, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runMemSymbolsCmd(t, map[string]string{"TRACEFALL_VOLATILITY_SYMBOLS": dir}, "identify", img)
	if code != 0 {
		t.Fatalf("exit = %d, stderr = %s", code, stderr)
	}
	var doc memSymbolsDoc
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Candidates) != 1 || !doc.Candidates[0].SymbolFound || doc.Candidates[0].SymbolPath != isf {
		t.Fatalf("installed table not reported: %+v", doc.Candidates)
	}
}

func TestMemorySymbolsIdentify_NoRecordIsAnHonestNegative(t *testing.T) {
	img := writeMemSymbolsImage(t, make([]byte, 0x4000))
	code, stdout, stderr := runMemSymbolsCmd(t, nil, "identify", img)
	if code != 4 {
		t.Fatalf("exit = %d, want 4 (no kernel PDB record); stderr = %s", code, stderr)
	}
	var doc memSymbolsDoc
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if len(doc.Candidates) != 0 {
		t.Errorf("candidates = %+v, want none", doc.Candidates)
	}
	joined := strings.Join(doc.Notes, " ")
	if !strings.Contains(joined, "not a supported Windows memory image") {
		t.Errorf("notes do not explain the negative: %v", doc.Notes)
	}
	if doc.Truncated {
		t.Errorf("the whole 16 KiB file was scanned but the JSON says truncated=%v", doc.Truncated)
	}
	if doc.ScannedBytes != 0x4000 {
		t.Errorf("scanned_bytes = %d, want the whole 0x4000-byte file", doc.ScannedBytes)
	}
}

func TestMemorySymbolsIdentify_RangeFlagBoundsTheScan(t *testing.T) {
	img := writeMemSymbolsImage(t, memSymbolsImage(t))
	code, stdout, stderr := runMemSymbolsCmd(t, nil, "identify", "--range", "0-4096", img)
	if code != 4 {
		t.Fatalf("exit = %d, want 4 when the range stops short of the record; stdout = %s stderr = %s", code, stdout, stderr)
	}
	var doc memSymbolsDoc
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.ScannedBytes != 4096 || doc.Truncated {
		t.Errorf("scanned/truncated = %d/%v, want 4096/false for an explicit range", doc.ScannedBytes, doc.Truncated)
	}
}

// A PDB 7.00 (MSF) file carries its own symbol identity in its info stream.
// The CLI tests build one independently of internal/memory's test helpers:
// package main cannot reach them, and what matters here is the JSON an
// operator reads.
const testPDBPageSize = 512

func memSymbolsGUIDBytes(t *testing.T, guidHex string) []byte {
	t.Helper()
	if len(guidHex) != 32 {
		t.Fatalf("test GUID %q is not 32 hex characters", guidHex)
	}
	raw, err := hex.DecodeString(guidHex)
	if err != nil {
		t.Fatalf("test GUID %q: %v", guidHex, err)
	}
	g := make([]byte, 16)
	binary.LittleEndian.PutUint32(g[0:], binary.BigEndian.Uint32(raw[0:4]))
	binary.LittleEndian.PutUint16(g[4:], binary.BigEndian.Uint16(raw[4:6]))
	binary.LittleEndian.PutUint16(g[6:], binary.BigEndian.Uint16(raw[6:8]))
	copy(g[8:], raw[8:])
	return g
}

// memSymbolsSyntheticPDB builds a minimal but structurally valid MSF 7.00 file
// whose info stream declares guidHex and whose DBI header declares age. The
// info stream's own age is deliberately different, as it can be in a real PDB,
// so a converter that names its output after the wrong field is caught.
func memSymbolsSyntheticPDB(t *testing.T, guidHex string, age uint32) []byte {
	t.Helper()
	const (
		blockMapPage = 1
		dirPage      = 2
		infoPage     = 3
		dbiPage      = 4
		numPages     = 5
		streamLen    = 64
		dirBytes     = 4 + 4*4 + 2*4
		constInfoAge = 99
	)
	b := make([]byte, numPages*testPDBPageSize)
	copy(b, "Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00")
	le32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
	le32(32, testPDBPageSize)
	le32(36, 0xFFFFFFFF)
	le32(40, numPages)
	le32(44, dirBytes)
	le32(48, 0)
	le32(52, blockMapPage)
	le32(blockMapPage*testPDBPageSize, dirPage)

	dir := dirPage * testPDBPageSize
	le32(dir, 4)            // streams 0..3: old directory, info, unused, DBI
	le32(dir+4, 0)          // stream 0
	le32(dir+8, streamLen)  // stream 1: info
	le32(dir+12, 0)         // stream 2
	le32(dir+16, streamLen) // stream 3: DBI
	le32(dir+20, infoPage)  // stream 1's first block
	le32(dir+24, dbiPage)   // stream 3's first block

	info := infoPage * testPDBPageSize
	le32(info, 20000404)
	le32(info+4, 0x5EED0000)
	le32(info+8, constInfoAge)
	copy(b[info+12:], memSymbolsGUIDBytes(t, guidHex))

	dbi := dbiPage * testPDBPageSize
	le32(dbi, 0xFFFFFFFF)
	le32(dbi+4, 19990903)
	le32(dbi+8, age)
	return b
}

func writeMemSymbolsPDB(t *testing.T, name, guidHex string, age uint32) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, memSymbolsSyntheticPDB(t, guidHex, age), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// memSymbolsFakePdbconv is a stand-in for Volatility's converter that behaves
// like its argparse parser: it accepts -o/--output, -f/--file, -p/--pattern,
// -g/--guid and -k/--keep, and REFUSES anything positional with the same usage
// and error text the real one prints. It writes the output file at exactly the
// path it was given, so a missing parent directory fails the same way the real
// lzma.open does.
func memSymbolsFakePdbconv(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "python3")
	script := `#!/bin/sh
if [ -n "${FAKE_ARGS-}" ]; then printf '%s\n' "$@" > "$FAKE_ARGS"; fi
if [ -n "${FAKE_PYTHONPATH-}" ]; then printf '%s' "${PYTHONPATH-}" > "$FAKE_PYTHONPATH"; fi
# Whatever python this stands in for consumes "-m module" itself.
if [ "${1-}" = "-m" ]; then shift 2; fi
out=""
file=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o|--output) shift; out="${1-}" ;;
    -f|--file) shift; file="${1-}" ;;
    -p|--pattern|-g|--guid) shift ;;
    -k|--keep) ;;
    *)
      printf 'usage: pdbconv.py [-h] [-o OUTPUT] [-f FILE] [-p PATTERN] [-g GUID] [-k]\n' >&2
      printf 'pdbconv.py: error: unrecognized arguments: %s\n' "$1" >&2
      exit 2
      ;;
  esac
  if [ $# -gt 0 ]; then shift; fi
done
if [ -z "$file" ]; then
  printf 'pdbconv.py: error: No GUID/pattern or file provided\n' >&2
  exit 2
fi
if [ -z "$out" ]; then
  printf 'pdbconv.py: error: no output chosen\n' >&2
  exit 2
fi
printf '{"metadata":{"windows":{"pdb":{}}}}' > "$out" || exit 3
printf 'Progress:  100.00		Reading Symbol layer\r'
`
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

type convertDoc struct {
	Schema            string   `json:"schema"`
	PDB               string   `json:"pdb"`
	PDBName           string   `json:"pdb_name"`
	GUID              string   `json:"guid"`
	Age               uint32   `json:"age"`
	Out               string   `json:"out"`
	SymbolDir         string   `json:"symbol_dir"`
	ISF               string   `json:"isf"`
	Interpreter       string   `json:"interpreter"`
	InterpreterSource string   `json:"interpreter_source"`
	ExitCode          int      `json:"exit_code"`
	Produced          []string `json:"produced"`
	SymbolFound       bool     `json:"symbol_found"`
	SymbolPath        string   `json:"symbol_path"`
	Error             string   `json:"error"`
	Notes             []string `json:"notes"`
}

func parseConvertDoc(t *testing.T, stdout string) convertDoc {
	t.Helper()
	var doc convertDoc
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	return doc
}

// flagValues maps each flag in argv to the token that follows it.
func flagValues(t *testing.T, argv []string) map[string]string {
	t.Helper()
	got := map[string]string{}
	for i := 0; i < len(argv); i++ {
		if !strings.HasPrefix(argv[i], "-") {
			// Every bare token must be the value of a flag, never a
			// positional argument: pdbconv's argparse has no positional.
			if i == 0 || !strings.HasPrefix(argv[i-1], "-") {
				t.Errorf("positional argument %q reached pdbconv; its argparse accepts flags only", argv[i])
			}
			continue
		}
		if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
			got[argv[i]] = argv[i+1]
			i++
		}
	}
	return got
}

func TestMemorySymbolsConvert_RunsVolatilitysConverterWithFILEAndOUTPUT(t *testing.T) {
	py := memSymbolsFakePdbconv(t)
	pdb := writeMemSymbolsPDB(t, memSymbolsPDB, memSymbolsGUID, 26)
	out := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args.txt")
	ppFile := filepath.Join(t.TempDir(), "pythonpath.txt")
	t.Setenv("FAKE_ARGS", argsFile)
	t.Setenv("FAKE_PYTHONPATH", ppFile)
	t.Setenv("PYTHONPATH", "/sentinel/vol3")

	code, stdout, stderr := runMemSymbolsCmd(t, map[string]string{"TRACEFALL_VOLATILITY_PYTHON": py}, "convert", "--pdb", pdb, "--out", out)
	if code != 0 {
		t.Fatalf("exit = %d, stdout = %s stderr = %s", code, stdout, stderr)
	}
	doc := parseConvertDoc(t, stdout)
	wantISF := filepath.Join(out, "windows", memSymbolsPDB, memSymbolsGUID+"-26.json.xz")
	if doc.Schema != "tracefall.memory-symbols/1" || doc.PDB != pdb || doc.PDBName != memSymbolsPDB || doc.Out != out {
		t.Errorf("doc = %+v", doc)
	}
	if doc.GUID != memSymbolsGUID || doc.Age != 26 {
		t.Errorf("guid/age = %q/%d, want %q/26 read from the PDB", doc.GUID, doc.Age, memSymbolsGUID)
	}
	if doc.Interpreter != py || doc.InterpreterSource != "TRACEFALL_VOLATILITY_PYTHON" || doc.ExitCode != 0 {
		t.Errorf("interpreter/exit = %q/%q/%d", doc.Interpreter, doc.InterpreterSource, doc.ExitCode)
	}
	if doc.ISF != wantISF {
		t.Errorf("isf = %q, want %q", doc.ISF, wantISF)
	}
	if len(doc.Produced) != 1 || doc.Produced[0] != wantISF {
		t.Errorf("produced = %v, want exactly the file the converter wrote (%s)", doc.Produced, wantISF)
	}
	if !doc.SymbolFound || doc.SymbolPath != wantISF {
		t.Errorf("symbol_found/symbol_path = %v/%q, want true/%q", doc.SymbolFound, doc.SymbolPath, wantISF)
	}

	argv, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(argv); !strings.Contains(got, "-m\nvolatility3.framework.symbols.windows.pdbconv\n") {
		t.Errorf("the converter module was not invoked:\n%s", got)
	}
	flags := flagValues(t, strings.Split(strings.TrimSpace(string(argv)), "\n"))
	if flags["-f"] != pdb {
		t.Errorf("-f = %q, want the PDB %q (pdbconv has no positional argument for it)", flags["-f"], pdb)
	}
	if flags["-o"] != wantISF {
		t.Errorf("-o = %q, want the ISF path %q", flags["-o"], wantISF)
	}

	pp, err := os.ReadFile(ppFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(pp) != "/sentinel/vol3" {
		t.Errorf("the converter saw PYTHONPATH=%q, want the environment passed through unchanged", pp)
	}
}

func TestMemorySymbolsConvert_RefusesAPDBWithoutIdentity(t *testing.T) {
	pdb := filepath.Join(t.TempDir(), "ntkrnlmp.pdb")
	if err := os.WriteFile(pdb, []byte("not a pdb"), 0o644); err != nil {
		t.Fatal(err)
	}
	py := memSymbolsFakePdbconv(t)
	out := t.TempDir()
	code, stdout, stderr := runMemSymbolsCmd(t, map[string]string{"TRACEFALL_VOLATILITY_PYTHON": py}, "convert", "--pdb", pdb, "--out", out)
	if code != 2 {
		t.Fatalf("exit = %d, want 2 for a file that is not a PDB; stdout = %s stderr = %s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "PDB") || !strings.Contains(stderr, "MSF") {
		t.Errorf("stderr does not say the file is not a PDB: %s", stderr)
	}
	if entries, err := os.ReadDir(out); err == nil && len(entries) != 0 {
		t.Errorf("--out was populated (%d entries) for a PDB that carries no identity", len(entries))
	}
}

// TestMemorySymbolsConvert_ReportsAnEmptyISF checks the honesty guard: a
// converter that exits 0 but leaves nothing usable must not be reported as a
// success.
func TestMemorySymbolsConvert_ReportsAnEmptyISF(t *testing.T) {
	py := filepath.Join(t.TempDir(), "python3")
	script := `#!/bin/sh
if [ "${1-}" = "-m" ]; then shift 2; fi
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o|--output) shift; out="${1-}" ;;
    -f|--file) shift ;;
  esac
  if [ $# -gt 0 ]; then shift; fi
done
: > "$out"
`
	if err := os.WriteFile(py, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	pdb := writeMemSymbolsPDB(t, memSymbolsPDB, memSymbolsGUID, 1)
	code, stdout, stderr := runMemSymbolsCmd(t, map[string]string{"TRACEFALL_VOLATILITY_PYTHON": py}, "convert", "--pdb", pdb, "--out", t.TempDir())
	if code != 1 {
		t.Fatalf("exit = %d, want 1 for an empty ISF; stdout = %s stderr = %s", code, stdout, stderr)
	}
	doc := parseConvertDoc(t, stdout)
	if !strings.Contains(doc.Error, "empty") {
		t.Errorf("error = %q, want it to say the ISF is empty", doc.Error)
	}
	if !strings.Contains(stderr, "empty") {
		t.Errorf("stderr does not carry the failure: %s", stderr)
	}
}

// TestMemorySymbolsConvert_UsesThePDBFileNameAsTheSymbolDirectory records the
// case-sensitivity caveat: Volatility matches the directory against the PDB
// name the image records, which for a kernel is lower case.
func TestMemorySymbolsConvert_UsesThePDBFileNameAsTheSymbolDirectory(t *testing.T) {
	py := memSymbolsFakePdbconv(t)
	pdb := writeMemSymbolsPDB(t, "NTKRNLMP.PDB", memSymbolsGUID, 1)
	out := t.TempDir()
	code, stdout, stderr := runMemSymbolsCmd(t, map[string]string{"TRACEFALL_VOLATILITY_PYTHON": py}, "convert", "--pdb", pdb, "--out", out)
	if code != 0 {
		t.Fatalf("exit = %d, stdout = %s stderr = %s", code, stdout, stderr)
	}
	doc := parseConvertDoc(t, stdout)
	if want := filepath.Join(out, "windows", "NTKRNLMP.PDB", memSymbolsGUID+"-1.json.xz"); doc.ISF != want {
		t.Errorf("isf = %q, want %q", doc.ISF, want)
	}
	if joined := strings.Join(doc.Notes, " "); !strings.Contains(joined, "case-sensitively") {
		t.Errorf("notes do not warn that the directory name is matched case-sensitively: %v", doc.Notes)
	}
}

// TestMemorySymbolsConvert_RealPdbconvProducesASymbolAvailableISF runs
// Volatility's own converter against a real Microsoft PDB. It needs a local
// PDB (TRACEFALL_REAL_PDB), an interpreter that has volatility3 installed
// (TRACEFALL_VOLATILITY_PYTHON) and the Volatility 3 checkout on PYTHONPATH;
// without all three it skips. Every proxy variable is forced to a port nothing
// listens on, so a download attempt fails loudly instead of succeeding.
func TestMemorySymbolsConvert_RealPdbconvProducesASymbolAvailableISF(t *testing.T) {
	pdb := os.Getenv("TRACEFALL_REAL_PDB")
	if pdb == "" {
		t.Skip("set TRACEFALL_REAL_PDB to a local Microsoft PDB to run the real converter")
	}
	py := os.Getenv("TRACEFALL_VOLATILITY_PYTHON")
	if py == "" {
		t.Skip("set TRACEFALL_VOLATILITY_PYTHON to the interpreter that has volatility3 installed")
	}
	if os.Getenv("PYTHONPATH") == "" {
		t.Skip("set PYTHONPATH to the Volatility 3 checkout so pdbconv can be imported")
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(k, "http://127.0.0.1:9")
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	out := t.TempDir()
	var stdout, stderr bytes.Buffer
	start := time.Now()
	code := runMemorySymbols([]string{"convert", "--pdb", pdb, "--out", out}, &stdout, &stderr, os.Getenv)
	elapsed := time.Since(start)
	if code != 0 {
		t.Fatalf("exit = %d after %s; stdout = %s stderr = %s",
			code, elapsed.Round(time.Millisecond), stdout.String(), stderr.String())
	}
	doc := parseConvertDoc(t, stdout.String())
	t.Logf("converted in %s: guid=%s age=%d isf=%s produced=%v note=%v",
		elapsed.Round(time.Millisecond), doc.GUID, doc.Age, doc.ISF, doc.Produced, doc.Notes)

	pdbBase := filepath.Base(pdb)
	if doc.PDBName != pdbBase {
		t.Errorf("pdb_name = %q, want %q", doc.PDBName, pdbBase)
	}
	wantISF := filepath.Join(out, "windows", pdbBase, fmt.Sprintf("%s-%d.json.xz", doc.GUID, doc.Age))
	if doc.ISF != wantISF {
		t.Errorf("isf = %q, want %q", doc.ISF, wantISF)
	}
	if doc.SymbolDir != out {
		t.Errorf("symbol_dir = %q, want the --out root %q", doc.SymbolDir, out)
	}
	if len(doc.Produced) != 1 || doc.Produced[0] != wantISF {
		t.Errorf("produced = %v, want exactly [%s]", doc.Produced, wantISF)
	}
	if !doc.SymbolFound || doc.SymbolPath != wantISF {
		t.Errorf("SymbolAvailable does not find the converted table: found=%v path=%q want %q",
			doc.SymbolFound, doc.SymbolPath, wantISF)
	}
	st, err := os.Stat(wantISF)
	if err != nil {
		t.Fatalf("the ISF the tool reported does not exist: %v", err)
	}
	if st.Size() == 0 {
		t.Error("the ISF is empty")
	}

	// Read the identity back out of the ISF pdbconv wrote. That value comes
	// from the PDB's own DBI/info streams, so it is independent of the path
	// this tool chose and of anything it printed.
	const script = `import json, lzma, sys
doc = json.loads(lzma.open(sys.argv[1], "rt").read())
pdb = doc["metadata"]["windows"]["pdb"]
print(pdb["GUID"], pdb["age"])`
	metaCmd := exec.Command(py, "-c", script, wantISF)
	metaCmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	raw, err := metaCmd.Output()
	if err != nil {
		t.Fatalf("reading the ISF metadata: %v", err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		t.Fatalf("ISF metadata identity = %q, want \"GUID age\"", strings.TrimSpace(string(raw)))
	}
	if fields[0] != doc.GUID || fields[1] != strconv.FormatUint(uint64(doc.Age), 10) {
		t.Errorf("tool reported guid/age %s/%d but pdbconv wrote %s/%s into the ISF",
			doc.GUID, doc.Age, fields[0], fields[1])
	}
	if len(doc.GUID) != 32 || strings.ToUpper(doc.GUID) != doc.GUID {
		t.Errorf("guid = %q, want 32 upper-case hex characters", doc.GUID)
	}
}

func TestMemorySymbolsConvert_RefusesRemoteInputAndNamesTheMissingInterpreter(t *testing.T) {
	code, stdout, stderr := runMemSymbolsCmd(t, nil, "convert", "--pdb", "https://example.invalid/ntkrnlmp.pdb", "--out", t.TempDir())
	if code == 0 {
		t.Fatalf("a URL was accepted as a local PDB; stdout = %s", stdout)
	}
	if !strings.Contains(stderr, "local") {
		t.Errorf("stderr does not say the PDB must be a local file: %s", stderr)
	}

	pdb := filepath.Join(t.TempDir(), "ntkrnlmp.pdb")
	if err := os.WriteFile(pdb, []byte("synthetic"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runMemSymbolsCmd(t, nil, "convert", "--pdb", pdb, "--out", t.TempDir())
	if code == 0 {
		t.Fatalf("conversion succeeded with no interpreter configured; stdout = %s", stdout)
	}
	if !strings.Contains(stderr, "TRACEFALL_VOLATILITY_PYTHON") || !strings.Contains(stderr, "TRACEFALL_VOLATILITY") {
		t.Errorf("stderr does not name the variables that configure the interpreter: %s", stderr)
	}
}

func TestMemorySymbols_UsageOnUnknownOrMissingSubcommand(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}} {
		code, stdout, stderr := runMemSymbolsCmd(t, nil, args...)
		if code != 2 {
			t.Errorf("%v: exit = %d, want 2", args, code)
		}
		if !strings.Contains(stdout+stderr, "memory-symbols") {
			t.Errorf("%v: no usage text", args)
		}
	}
}
