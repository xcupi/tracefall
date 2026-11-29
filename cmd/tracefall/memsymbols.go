package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/memory"
)

// `tracefall memory-symbols` answers the question Volatility's ErrSymbols
// leaves open: does this image contain a kernel PDB record, which one is it,
// and is its symbol table installed? It reads the image locally, never
// downloads a symbol and never runs the server.
const memorySymbolsSchema = "tracefall.memory-symbols/1"

const memorySymbolsUsage = `Usage:
  tracefall memory-symbols identify [--range START-END]... [--max-bytes N] <image>
  tracefall memory-symbols convert --pdb <file.pdb> --out <dir>
  tracefall memory-symbols fetch --out <dir> [--symbol-server <url>] [--range START-END]... [--max-bytes N] <image>

identify
  Reads the kernel PDB identity (CodeView RSDS: name, GUID, age) out of the
  image without Volatility, network access or symbol downloads, and says for
  each candidate whether an ISF table is installed. Prints JSON.

  --range START-END   scan only this byte range; repeatable. START and END are
                      bytes, END exclusive, with optional K/M/G/T suffixes
                      (for example --range 0-64G).
  --max-bytes N       with no --range, scan at most N bytes from the start
                      (default 10 GiB). The JSON says whether the scan was
                      truncated.

  Exit status: 0 a kernel PDB was found, 4 none was found, 2 usage, 1 error.

convert
  Runs Volatility's own converter
  (volatility3.framework.symbols.windows.pdbconv) locally, with that module's
  own -f (PDB file) and -o (output file) flags, to turn a local PDB into an
  ISF table. The table is written where Volatility searches for one:
      <out>/windows/<pdb name>/<GUID>-<AGE>.json.xz
  GUID and age are read from the PDB itself, never guessed, so <out> can be
  passed to Volatility as a symbol directory. When pdbconv leaves
  metadata.windows.pdb.database empty or "unknown.pdb" (legacy Windows PDBs),
  the ISF is atomically patched with the PDB's real file name. Nothing is
  downloaded and the PDB must be a local file. The interpreter is taken from
  TRACEFALL_VOLATILITY_PYTHON, or derived from the virtualenv or shebang of
  TRACEFALL_VOLATILITY; it inherits this process's environment, so PYTHONPATH
  reaches the converter unchanged.

fetch
  Explicit operator prep command: identifies the kernel PDB candidate(s) in
  <image> offline, skips any symbol table already installed in <out>, downloads
  missing PDB(s) from --symbol-server (default
  https://msdl.microsoft.com/download/symbols; HTTPS required except loopback
  hosts), converts them locally via the convert pipeline into <out>, and
  removes the temporary PDB. Sandboxed Volatility runs remain strictly offline.

  --out DIR               directory to install offline ISF tables into (required).
  --symbol-server URL     symbol server base URL (HTTPS required except loopback).
  --range START-END       scan only this byte range; repeatable (same as identify).
  --max-bytes N           bytes to scan from the start when no --range is given.

  Exit status: 0 symbols installed/fetched, 4 none found, 2 usage, 1 error.
`

func memorySymbolsCmd(args []string) int {
	return runMemorySymbols(args, os.Stdout, os.Stderr, os.Getenv)
}

func runMemorySymbols(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, memorySymbolsUsage)
		return 2
	}
	switch args[0] {
	case "identify":
		return memorySymbolsIdentify(args[1:], stdout, stderr, getenv)
	case "convert":
		return memorySymbolsConvert(args[1:], stdout, stderr, getenv)
	case "fetch":
		return memorySymbolsFetch(args[1:], stdout, stderr, getenv)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, memorySymbolsUsage)
		return 0
	default:
		fmt.Fprintf(stderr, "tracefall memory-symbols: unknown subcommand %q\n\n%s", args[0], memorySymbolsUsage)
		return 2
	}
}

type rangeList []string

func (r *rangeList) String() string { return strings.Join(*r, ",") }
func (r *rangeList) Set(v string) error {
	*r = append(*r, v)
	return nil
}

type extentJSON struct {
	Off int64 `json:"off"`
	Len int64 `json:"len"`
}

type candidateJSON struct {
	memory.KernelPDB
	SymbolDirs  []string `json:"symbol_dirs"`
	SymbolFound bool     `json:"symbol_found"`
	SymbolPath  string   `json:"symbol_path,omitempty"`
}

type identifyOutput struct {
	Schema       string          `json:"schema"`
	Image        string          `json:"image"`
	ImageSize    int64           `json:"image_size"`
	Extents      []extentJSON    `json:"extents"`
	ScannedBytes int64           `json:"scanned_bytes"`
	Truncated    bool            `json:"truncated"`
	Candidates   []candidateJSON `json:"candidates"`
	Notes        []string        `json:"notes"`
}

const defaultIdentifyScanBytes = 10 << 30

func memorySymbolsIdentify(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet("memory-symbols identify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var ranges rangeList
	fs.Var(&ranges, "range", "byte range START-END (repeatable)")
	maxBytes := fs.Int64("max-bytes", defaultIdentifyScanBytes, "bytes to scan from the start when no --range is given")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "tracefall memory-symbols identify: %v\n\n%s", err, memorySymbolsUsage)
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "tracefall memory-symbols identify: exactly one image path is required\n\n%s", memorySymbolsUsage)
		return 2
	}
	image := fs.Arg(0)

	imgSize, extents, scanned, truncated, cands, code, err := identifyImageCandidates(image, ranges, *maxBytes)
	if err != nil {
		if code == 2 {
			fmt.Fprintf(stderr, "tracefall memory-symbols identify: %v\n\n%s", err, memorySymbolsUsage)
		} else {
			fmt.Fprintf(stderr, "tracefall memory-symbols identify: %v\n", err)
		}
		return code
	}
	dirs := filepath.SplitList(getenv("TRACEFALL_VOLATILITY_SYMBOLS"))
	out := identifyOutput{
		Schema:       memorySymbolsSchema,
		Image:        image,
		ImageSize:    imgSize,
		ScannedBytes: scanned,
		Truncated:    truncated,
		Candidates:   make([]candidateJSON, 0, len(cands)),
	}
	for _, e := range extents {
		out.Extents = append(out.Extents, extentJSON{Off: e.Off, Len: e.Len})
	}
	for _, c := range cands {
		path, ok := memory.SymbolAvailable(dirs, c)
		out.Candidates = append(out.Candidates, candidateJSON{
			KernelPDB:   c,
			SymbolDirs:  dirs,
			SymbolFound: ok,
			SymbolPath:  path,
		})
	}
	out.Notes = append(out.Notes,
		"a kernel PDB record shows the kernel image was present in the dump; it does not show that the kernel was executing",
	)
	if truncated {
		out.Notes = append(out.Notes, fmt.Sprintf(
			"scanned only the first %d bytes of a %d-byte image; use --range to widen the scan", scanned, imgSize))
	}
	if imgSize == 0 {
		out.Notes = append(out.Notes, "the image is empty (0 bytes)")
	}
	if len(cands) == 0 {
		out.Notes = append(out.Notes,
			"no kernel PDB record was found: the image is probably not a supported Windows memory image, or kernel data is not present in the scanned range")
	}
	writeJSON(stdout, stderr, out)
	if len(cands) == 0 {
		return 4
	}
	return 0
}

// identifyImageCandidates opens image read-only and scans it offline for
// Windows kernel RSDS PDB records.
func identifyImageCandidates(image string, ranges []string, maxBytes int64) (imageSize int64, extents []memory.Extent, scanned int64, truncated bool, cands []memory.KernelPDB, exitCode int, err error) {
	f, err := os.Open(image) // read-only: evidence is never written
	if err != nil {
		return 0, nil, 0, false, nil, 1, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, nil, 0, false, nil, 1, err
	}
	if st.IsDir() {
		return 0, nil, 0, false, nil, 1, fmt.Errorf("%q is a directory", image)
	}
	extents, truncated, err = identifyExtents(ranges, maxBytes, st.Size())
	if err != nil {
		return 0, nil, 0, false, nil, 2, err
	}
	scanned = memory.ExtentBytes(extents)
	cands, err = memory.LocateKernelPDB(f, extents)
	if err != nil {
		return 0, nil, 0, false, nil, 1, err
	}
	return st.Size(), extents, scanned, truncated, cands, 0, nil
}

// identifyExtents turns --range/--max-bytes into the byte ranges to scan and
// says whether the scan is narrower than the image.
func identifyExtents(ranges []string, maxBytes, size int64) ([]memory.Extent, bool, error) {
	var extents []memory.Extent
	if len(ranges) > 0 {
		for _, r := range ranges {
			e, err := parseByteRange(r, size)
			if err != nil {
				return nil, false, err
			}
			extents = append(extents, e)
		}
		return extents, false, nil
	}
	if size <= 0 {
		return nil, false, nil
	}
	n := size
	truncated := false
	if maxBytes > 0 && maxBytes < n {
		n = maxBytes
		truncated = true
	}
	return []memory.Extent{{Off: 0, Len: n}}, truncated, nil
}

func parseByteRange(s string, size int64) (memory.Extent, error) {
	start, end, ok := strings.Cut(s, "-")
	if !ok {
		return memory.Extent{}, fmt.Errorf("range %q is not START-END", s)
	}
	off, err := parseByteCount(start)
	if err != nil {
		return memory.Extent{}, fmt.Errorf("range %q: %w", s, err)
	}
	to, err := parseByteCount(end)
	if err != nil {
		return memory.Extent{}, fmt.Errorf("range %q: %w", s, err)
	}
	if off < 0 || to <= off {
		return memory.Extent{}, fmt.Errorf("range %q must have 0 <= START < END", s)
	}
	if size > 0 && off > size {
		return memory.Extent{}, fmt.Errorf("range %q starts past the end of the image (%d bytes)", s, size)
	}
	if size > 0 && to > size {
		to = size
	}
	return memory.Extent{Off: off, Len: to - off}, nil
}

func parseByteCount(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty byte count")
	}
	mult := int64(1)
	switch last := s[len(s)-1]; last {
	case 'k', 'K':
		mult, s = 1<<10, s[:len(s)-1]
	case 'm', 'M':
		mult, s = 1<<20, s[:len(s)-1]
	case 'g', 'G':
		mult, s = 1<<30, s[:len(s)-1]
	case 't', 'T':
		mult, s = 1<<40, s[:len(s)-1]
	}
	base := 10
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		base = 0
	}
	v, err := strconv.ParseInt(s, base, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%q is not a byte count", s)
	}
	if v > (1<<63-1)/mult {
		return 0, errors.New("byte count is too large")
	}
	return v * mult, nil
}

type convertOutput struct {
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
	Existing          []string `json:"existing,omitempty"`
	SymbolFound       bool     `json:"symbol_found"`
	SymbolPath        string   `json:"symbol_path,omitempty"`
	PatchedDatabase   bool     `json:"patched_database,omitempty"`
	Notes             []string `json:"notes"`
	Error             string   `json:"error,omitempty"`
}

func memorySymbolsConvert(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet("memory-symbols convert", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	pdb := fs.String("pdb", "", "local PDB file to convert")
	outDir := fs.String("out", "", "directory to write the ISF table into")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "tracefall memory-symbols convert: %v\n\n%s", err, memorySymbolsUsage)
		return 2
	}
	if *pdb == "" || *outDir == "" || fs.NArg() != 0 {
		fmt.Fprintf(stderr, "tracefall memory-symbols convert: --pdb and --out are required\n\n%s", memorySymbolsUsage)
		return 2
	}
	// Volatility can download symbols; this command must not. A URL is refused
	// before anything is executed.
	if strings.Contains(*pdb, "://") || strings.HasPrefix(strings.ToLower(*pdb), "http") {
		fmt.Fprintf(stderr, "tracefall memory-symbols convert: %q is not a local file; Tracefall never downloads symbols, copy the PDB to this host first\n", *pdb)
		return 2
	}
	st, err := os.Stat(*pdb)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall memory-symbols convert: %v\n", err)
		return 2
	}
	if !st.Mode().IsRegular() {
		fmt.Fprintf(stderr, "tracefall memory-symbols convert: %q is not a regular file\n", *pdb)
		return 2
	}
	py, source, err := volatilityPython(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall memory-symbols convert: %v\n", err)
		return 2
	}
	// The ISF name is decided by the PDB's own identity, the same GUID and age
	// Volatility's converter puts in an ISF's metadata and the kernel image
	// carries in its RSDS record. Guessing here would write a table nothing
	// looks for.
	id, err := memory.ReadPDBIdentity(*pdb)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall memory-symbols convert: %v\n", err)
		return 2
	}
	outRoot, err := filepath.Abs(*outDir)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall memory-symbols convert: %v\n", err)
		return 1
	}

	res, code, mkErr := convertLocalPDBWithID(py, source, *pdb, *outDir, outRoot, id, getenv)
	if mkErr != nil {
		fmt.Fprintf(stderr, "tracefall memory-symbols convert: %v\n", mkErr)
		return 1
	}
	writeJSON(stdout, stderr, res)
	if code != 0 {
		fmt.Fprintf(stderr, "tracefall memory-symbols convert: %s\n", res.Error)
	}
	return code
}

// convertLocalPDBWithID runs pdbconv locally on pdbPath, repairs legacy
// unknown.pdb database metadata if present, and verifies the resulting ISF.
func convertLocalPDBWithID(py, source, pdbPath, outDir, outRoot string, id memory.PDBIdentity, getenv func(string) string) (convertOutput, int, error) {
	// pdbconv writes the file it is given; it does not create a directory. The
	// path is the one vol's symbol search builds: windows/<pdb>/<GUID>-<age>.
	isfDir := filepath.Join(outRoot, "windows", id.Name)
	isfPath := filepath.Join(isfDir, fmt.Sprintf("%s-%d.json.xz", id.GUID, id.Age))
	if err := os.MkdirAll(isfDir, 0o755); err != nil {
		return convertOutput{}, 1, err
	}

	start := time.Now()
	run := runPdbConv(py, pdbPath, isfPath)
	isfSize := int64(-1)
	if st, serr := os.Stat(isfPath); serr == nil && st.Mode().IsRegular() {
		isfSize = st.Size()
	}

	var (
		patched  bool
		patchErr error
	)
	if run.err == nil && run.exitCode == 0 && isfSize > 0 {
		patched, patchErr = patchISFDatabaseName(py, isfPath, id.Name)
		if patchErr == nil {
			if st, serr := os.Stat(isfPath); serr == nil && st.Mode().IsRegular() {
				isfSize = st.Size()
			} else {
				isfSize = -1
			}
		}
	}

	produced, existing := isfFilesSince(outRoot, start)
	if isfSize >= 0 && run.exitCode == 0 {
		produced, existing = noteWritten(produced, existing, isfPath)
	}
	pdbID := memory.KernelPDB{Name: id.Name, GUID: id.GUID, Age: id.Age}
	symPath, symFound := memory.SymbolAvailable([]string{outRoot}, pdbID)

	res := convertOutput{
		Schema:            memorySymbolsSchema,
		PDB:               pdbPath,
		PDBName:           id.Name,
		GUID:              id.GUID,
		Age:               id.Age,
		Out:               outDir,
		SymbolDir:         outRoot,
		ISF:               isfPath,
		Interpreter:       py,
		InterpreterSource: source,
		ExitCode:          run.exitCode,
		Produced:          produced,
		Existing:          existing,
		SymbolFound:       symFound,
		SymbolPath:        symPath,
		PatchedDatabase:   patched,
		Notes: []string{
			"the converter ran locally; no symbol was downloaded",
			"the GUID and age were read from the PDB itself rather than assumed",
			fmt.Sprintf("pass %s to Volatility as a symbol directory: it searches there for windows/%s/%s-%d.json.xz",
				outRoot, id.Name, id.GUID, id.Age),
			"the converter inherits this process's environment, so PYTHONPATH reaches it unchanged",
		},
	}
	if patched {
		res.Notes = append(res.Notes, fmt.Sprintf(
			"patched ISF metadata.windows.pdb.database to %q (pdbconv left it empty or unknown.pdb)", id.Name))
	}
	if strings.TrimSpace(getenv("PYTHONPATH")) == "" {
		res.Notes = append(res.Notes,
			"PYTHONPATH is empty: the interpreter itself must have volatility3 installed")
	}
	if lower := strings.ToLower(id.Name); lower != id.Name {
		res.Notes = append(res.Notes,
			fmt.Sprintf("the PDB file name %q is used verbatim as the symbol directory name; Volatility matches it case-sensitively against the module's PDB name, so the file should be named %q if the image records lower case",
				id.Name, lower))
	}
	code := 0
	switch {
	case run.err != nil:
		res.Error = run.err.Error()
		res.Notes = append(res.Notes, "the configured interpreter could not be started")
		code = 1
	case run.exitCode != 0:
		res.Error = fmt.Sprintf("pdbconv exited with status %d", run.exitCode)
		if t := run.stderrTail; t != "" {
			res.Notes = append(res.Notes, "pdbconv stderr: "+t)
		}
		if strings.Contains(run.stderrTail, "No module named") {
			res.Notes = append(res.Notes, "that interpreter does not have volatility3 installed; point TRACEFALL_VOLATILITY_PYTHON at the interpreter Volatility runs under, or set PYTHONPATH to the Volatility 3 checkout")
		}
		if strings.Contains(run.stderrTail, "unrecognized arguments") {
			res.Notes = append(res.Notes, "pdbconv rejected an argument; this Tracefall build expects a converter that takes -f and -o")
		}
		code = 1
	case isfSize < 0:
		res.Error = fmt.Sprintf("pdbconv exited with status 0 but wrote no ISF at %s", isfPath)
		code = 1
	case isfSize == 0:
		res.Error = fmt.Sprintf("pdbconv exited with status 0 but %s is empty", isfPath)
		code = 1
	case patchErr != nil:
		res.Error = fmt.Sprintf("patching ISF database metadata: %v", patchErr)
		code = 1
	case !symFound:
		res.Error = fmt.Sprintf("the ISF at %s is not found by SymbolAvailable under %s", isfPath, outRoot)
		code = 1
	}
	return res, code, nil
}

var xzMagic = []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}

// patchISFDatabaseName checks metadata.windows.pdb.database inside the ISF
// written by pdbconv. Legacy Windows PDBs (such as Windows 7 SP1 ntkrnlmp.pdb)
// can lack an internal database name stream, causing pdbconv to emit
// "unknown.pdb" (or empty), which Volatility 3 offline mode then rejects.
// When empty or "unknown.pdb" (case-insensitive), the ISF is atomically
// rewritten with database set to pdbName, preserving all other JSON fields.
// ISFs that already have a valid database name are left untouched.
func patchISFDatabaseName(py, isfPath, pdbName string) (bool, error) {
	if strings.TrimSpace(pdbName) == "" {
		return false, nil
	}
	f, err := os.Open(isfPath)
	if err != nil {
		return false, err
	}
	head := make([]byte, 16)
	n, rerr := f.Read(head)
	f.Close()
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return false, rerr
	}
	head = head[:n]
	if len(head) >= len(xzMagic) && bytes.Equal(head[:len(xzMagic)], xzMagic) {
		return patchXZISFDatabaseName(py, isfPath, pdbName)
	}
	trimmed := bytes.TrimSpace(head)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return patchPlainJSONISFDatabaseName(isfPath, pdbName)
	}
	return false, nil
}

const isfDatabasePatchScript = `import json, lzma, os, sys, tempfile

path, pdb_name = sys.argv[1], sys.argv[2]
with lzma.open(path, "rt", encoding="utf-8") as fh:
    doc = json.load(fh)
meta = doc.get("metadata")
if not isinstance(meta, dict):
    sys.stdout.write("unchanged\n")
    sys.exit(0)
win = meta.get("windows")
if not isinstance(win, dict):
    sys.stdout.write("unchanged\n")
    sys.exit(0)
pdb = win.get("pdb")
if not isinstance(pdb, dict):
    sys.stdout.write("unchanged\n")
    sys.exit(0)
cur = pdb.get("database")
if isinstance(cur, str) and cur.strip() and cur.strip().lower() != "unknown.pdb":
    sys.stdout.write("unchanged\n")
    sys.exit(0)
pdb["database"] = pdb_name
parent = os.path.dirname(os.path.abspath(path))
fd, tmp = tempfile.mkstemp(prefix=".isf-patch-", suffix=".json.xz.tmp", dir=parent)
try:
    with os.fdopen(fd, "wb") as raw:
        with lzma.open(raw, "wt", encoding="utf-8") as out:
            json.dump(doc, out, separators=(",", ":"))
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
except Exception:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
sys.stdout.write("patched\n")
`

func patchXZISFDatabaseName(py, isfPath, pdbName string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, py, "-c", isfDatabasePatchScript, isfPath, pdbName)
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	var so, se tailWriter
	cmd.Stdout, cmd.Stderr = &so, &se
	if err := cmd.Run(); err != nil {
		detail := se.String()
		if detail == "" {
			detail = err.Error()
		}
		return false, fmt.Errorf("xz ISF database patch failed: %s", detail)
	}
	return strings.TrimSpace(so.String()) == "patched", nil
}

func patchPlainJSONISFDatabaseName(isfPath, pdbName string) (bool, error) {
	raw, err := os.ReadFile(isfPath)
	if err != nil {
		return false, err
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return false, err
	}
	meta, ok := doc["metadata"].(map[string]any)
	if !ok {
		return false, nil
	}
	win, ok := meta["windows"].(map[string]any)
	if !ok {
		return false, nil
	}
	pdb, ok := win["pdb"].(map[string]any)
	if !ok {
		return false, nil
	}
	if cur, ok := pdb["database"].(string); ok {
		trimmed := strings.TrimSpace(cur)
		if trimmed != "" && !strings.EqualFold(trimmed, "unknown.pdb") {
			return false, nil
		}
	}
	pdb["database"] = pdbName
	encoded, err := json.Marshal(doc)
	if err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(isfPath), ".isf-patch-*.tmp")
	if err != nil {
		return false, err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(encoded); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return false, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return false, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return false, err
	}
	if err := os.Rename(tmpPath, isfPath); err != nil {
		_ = os.Remove(tmpPath)
		return false, err
	}
	return true, nil
}

const (
	defaultSymbolServer   = "https://msdl.microsoft.com/download/symbols"
	symbolServerUserAgent = "Microsoft-Symbol-Server/10.0.10036.206"
	maxPDBDownloadBytes   = 256 << 20
)

type fetchCandidateResult struct {
	PDBName         string   `json:"pdb_name"`
	GUID            string   `json:"guid"`
	Age             uint32   `json:"age"`
	ISFKey          string   `json:"isf_key"`
	Status          string   `json:"status"`
	URL             string   `json:"url,omitempty"`
	ISF             string   `json:"isf,omitempty"`
	SymbolPath      string   `json:"symbol_path,omitempty"`
	PatchedDatabase bool     `json:"patched_database,omitempty"`
	Error           string   `json:"error,omitempty"`
	Notes           []string `json:"notes,omitempty"`
}

type fetchOutput struct {
	Schema       string                 `json:"schema"`
	Image        string                 `json:"image"`
	ImageSize    int64                  `json:"image_size"`
	Out          string                 `json:"out"`
	SymbolDir    string                 `json:"symbol_dir"`
	SymbolServer string                 `json:"symbol_server"`
	ScannedBytes int64                  `json:"scanned_bytes"`
	Truncated    bool                   `json:"truncated"`
	Results      []fetchCandidateResult `json:"results"`
	Notes        []string               `json:"notes"`
	Error        string                 `json:"error,omitempty"`
}

func memorySymbolsFetch(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet("memory-symbols fetch", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	outDir := fs.String("out", "", "directory to install offline ISF tables into")
	symbolServer := fs.String("symbol-server", defaultSymbolServer, "symbol server base URL")
	var ranges rangeList
	fs.Var(&ranges, "range", "byte range START-END (repeatable)")
	maxBytes := fs.Int64("max-bytes", defaultIdentifyScanBytes, "bytes to scan from the start when no --range is given")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "tracefall memory-symbols fetch: %v\n\n%s", err, memorySymbolsUsage)
		return 2
	}
	if *outDir == "" || fs.NArg() != 1 {
		fmt.Fprintf(stderr, "tracefall memory-symbols fetch: --out and one image path are required\n\n%s", memorySymbolsUsage)
		return 2
	}
	serverURL, err := validateSymbolServerURL(*symbolServer)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall memory-symbols fetch: %v\n", err)
		return 2
	}
	outRoot, err := filepath.Abs(*outDir)
	if err != nil {
		fmt.Fprintf(stderr, "tracefall memory-symbols fetch: %v\n", err)
		return 1
	}
	image := fs.Arg(0)

	imgSize, _, scanned, truncated, cands, code, err := identifyImageCandidates(image, ranges, *maxBytes)
	if err != nil {
		if code == 2 {
			fmt.Fprintf(stderr, "tracefall memory-symbols fetch: %v\n\n%s", err, memorySymbolsUsage)
		} else {
			fmt.Fprintf(stderr, "tracefall memory-symbols fetch: %v\n", err)
		}
		return code
	}

	out := fetchOutput{
		Schema:       memorySymbolsSchema,
		Image:        image,
		ImageSize:    imgSize,
		Out:          *outDir,
		SymbolDir:    outRoot,
		SymbolServer: serverURL.String(),
		ScannedBytes: scanned,
		Truncated:    truncated,
		Results:      make([]fetchCandidateResult, 0, len(cands)),
	}
	if truncated {
		out.Notes = append(out.Notes, fmt.Sprintf(
			"scanned only the first %d bytes of a %d-byte image; use --range to widen the scan", scanned, imgSize))
	}
	if len(cands) == 0 {
		out.Notes = append(out.Notes,
			"no kernel PDB record was found: the image is probably not a supported Windows memory image, or kernel data is not present in the scanned range")
		writeJSON(stdout, stderr, out)
		return 4
	}

	selected, skippedUnvalidated := selectFetchCandidates(cands)
	if skippedUnvalidated > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf(
			"skipped %d unvalidated RSDS candidate(s) because corroborated PE debug-directory candidate(s) were found", skippedUnvalidated))
	}

	var (
		py         string
		pySource   string
		pyResolved bool
		pyErr      error
		client     *http.Client
		failures   int
	)
	for _, c := range selected {
		item := fetchCandidateResult{
			PDBName: c.Name,
			GUID:    c.GUID,
			Age:     c.Age,
			ISFKey:  c.Key,
		}
		if symPath, ok := memory.SymbolAvailable([]string{outRoot}, c); ok {
			item.Status = "already_installed"
			item.ISF = symPath
			item.SymbolPath = symPath
			out.Results = append(out.Results, item)
			continue
		}
		if !pyResolved {
			py, pySource, pyErr = volatilityPython(getenv)
			pyResolved = true
		}
		if pyErr != nil {
			item.Status = "failed"
			item.Error = pyErr.Error()
			failures++
			out.Results = append(out.Results, item)
			continue
		}
		if client == nil {
			client = newSymbolHTTPClient(serverURL)
		}
		pdbURL, urlErr := buildSymbolPDBURL(serverURL, c)
		if urlErr != nil {
			item.Status = "failed"
			item.Error = urlErr.Error()
			failures++
			out.Results = append(out.Results, item)
			continue
		}
		item.URL = pdbURL

		conv, convCode, fetchErr := fetchAndConvertCandidate(client, serverURL, pdbURL, c, py, pySource, *outDir, outRoot, getenv)
		if fetchErr != nil {
			item.Status = "failed"
			item.Error = fetchErr.Error()
			failures++
			out.Results = append(out.Results, item)
			continue
		}
		item.ISF = conv.ISF
		item.SymbolPath = conv.SymbolPath
		item.PatchedDatabase = conv.PatchedDatabase
		item.Notes = conv.Notes
		if convCode != 0 {
			item.Status = "failed"
			item.Error = conv.Error
			failures++
		} else {
			item.Status = "fetched"
		}
		out.Results = append(out.Results, item)
	}

	out.Notes = append(out.Notes,
		fmt.Sprintf("add %s to TRACEFALL_VOLATILITY_SYMBOLS; sandboxed Volatility runs remain offline", outRoot))
	if failures > 0 {
		out.Error = fmt.Sprintf("%d of %d symbol candidate(s) failed", failures, len(selected))
	}
	writeJSON(stdout, stderr, out)
	if failures > 0 {
		fmt.Fprintf(stderr, "tracefall memory-symbols fetch: %s\n", out.Error)
		return 1
	}
	return 0
}

func selectFetchCandidates(cands []memory.KernelPDB) ([]memory.KernelPDB, int) {
	var validated []memory.KernelPDB
	for _, c := range cands {
		if !c.Unvalidated {
			validated = append(validated, c)
		}
	}
	if len(validated) > 0 {
		return validated, len(cands) - len(validated)
	}
	return cands, 0
}

func validateSymbolServerURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("--symbol-server must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid --symbol-server %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https", "http":
	default:
		return nil, fmt.Errorf("invalid --symbol-server %q: unsupported scheme %q (want https)", raw, u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid --symbol-server %q: missing host", raw)
	}
	if u.User != nil {
		return nil, fmt.Errorf("invalid --symbol-server %q: embedded credentials are not allowed", raw)
	}
	if scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("refusing non-HTTPS --symbol-server %q (only loopback hosts may use http://)", raw)
	}
	return u, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func buildSymbolPDBURL(serverURL *url.URL, c memory.KernelPDB) (string, error) {
	base := filepath.Base(strings.TrimSpace(c.Name))
	if base == "" || base == "." || base == ".." || base != c.Name || strings.ContainsAny(base, `/\`) {
		return "", fmt.Errorf("invalid PDB name %q", c.Name)
	}
	if len(c.GUID) != 32 {
		return "", fmt.Errorf("invalid PDB GUID %q", c.GUID)
	}
	ageHex := strings.ToUpper(strconv.FormatUint(uint64(c.Age), 16))
	root := strings.TrimRight(serverURL.String(), "/")
	return root + "/" + url.PathEscape(base) + "/" + c.GUID + ageHex + "/" + url.PathEscape(base), nil
}

func newSymbolHTTPClient(origURL *url.URL) *http.Client {
	origHost := strings.ToLower(origURL.Hostname())
	origLoopback := isLoopbackHost(origHost)
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Transport: transport,
		Timeout:   15 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			targetScheme := strings.ToLower(req.URL.Scheme)
			targetHost := strings.ToLower(req.URL.Hostname())
			if targetScheme != "https" && !(origLoopback && targetScheme == "http" && isLoopbackHost(targetHost)) {
				return fmt.Errorf("refusing redirect to non-HTTPS URL %s", req.URL.Redacted())
			}
			if !allowedSymbolRedirectHost(origHost, targetHost) {
				return fmt.Errorf("refusing cross-host redirect from %s to %s", origHost, targetHost)
			}
			req.Header.Set("User-Agent", symbolServerUserAgent)
			return nil
		},
	}
}

func allowedSymbolRedirectHost(origHost, targetHost string) bool {
	if strings.EqualFold(origHost, targetHost) {
		return true
	}
	// Microsoft's public symbol server redirects HTTPS requests to Microsoft/Azure
	// blob storage CDN hosts. Keep redirects strictly confined to those domains
	// and never allow redirects from any custom server to a different host.
	if origHost == "msdl.microsoft.com" {
		for _, suffix := range []string{".microsoft.com", ".blob.core.windows.net", ".msedge.net", ".azureedge.net"} {
			if strings.HasSuffix(targetHost, suffix) {
				return true
			}
		}
	}
	return false
}

func fetchAndConvertCandidate(
	client *http.Client,
	serverURL *url.URL,
	pdbURL string,
	cand memory.KernelPDB,
	py, pySource, outDir, outRoot string,
	getenv func(string) string,
) (convertOutput, int, error) {
	tmpDir, err := os.MkdirTemp("", "tracefall-pdb-fetch-*")
	if err != nil {
		return convertOutput{}, 1, err
	}
	defer os.RemoveAll(tmpDir)

	tmpPDB := filepath.Join(tmpDir, filepath.Base(cand.Name))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if err := downloadSymbolPDB(ctx, client, pdbURL, tmpPDB); err != nil {
		return convertOutput{}, 1, err
	}
	id, err := memory.ReadPDBIdentity(tmpPDB)
	if err != nil {
		return convertOutput{}, 1, fmt.Errorf("downloaded PDB is invalid: %w", err)
	}
	if !strings.EqualFold(id.GUID, cand.GUID) || id.Age != cand.Age {
		return convertOutput{}, 1, fmt.Errorf("downloaded PDB identity %s age %d does not match expected %s age %d",
			id.GUID, id.Age, cand.GUID, cand.Age)
	}
	return convertLocalPDBWithID(py, pySource, tmpPDB, outDir, outRoot, id, getenv)
}

func downloadSymbolPDB(ctx context.Context, client *http.Client, pdbURL, destPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pdbURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", symbolServerUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("symbol server returned HTTP %s", resp.Status)
	}
	if resp.ContentLength > maxPDBDownloadBytes {
		return fmt.Errorf("symbol PDB size %d exceeds %d-byte limit", resp.ContentLength, maxPDBDownloadBytes)
	}
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(resp.Body, maxPDBDownloadBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(destPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(destPath)
		return closeErr
	}
	if n > maxPDBDownloadBytes {
		_ = os.Remove(destPath)
		return fmt.Errorf("symbol PDB download exceeded %d-byte limit", maxPDBDownloadBytes)
	}
	if n == 0 {
		_ = os.Remove(destPath)
		return errors.New("symbol server returned an empty response")
	}
	return nil
}

// noteWritten records path as produced by this run even if the directory scan
// missed it, and keeps it out of the pre-existing list.
func noteWritten(produced, existing []string, path string) ([]string, []string) {
	for _, p := range produced {
		if p == path {
			return produced, existing
		}
	}
	produced = append(produced, path)
	sort.Strings(produced)
	for i, p := range existing {
		if p == path {
			existing = append(existing[:i], existing[i+1:]...)
			break
		}
	}
	return produced, existing
}

type convRun struct {
	exitCode   int
	stdoutTail string
	stderrTail string
	err        error
}

// runPdbConv runs Volatility's converter as a local module, with that module's
// own flags: -f names the PDB and -o the single file it writes. There is no
// network argument, no URL is passed and no download is attempted; a converter
// build without the module is reported as such. The child inherits this
// process's environment so an existing PYTHONPATH keeps working.
func runPdbConv(py, pdb, isfPath string) convRun {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Hour)
	defer cancel()
	cmd := exec.CommandContext(ctx, py, "-m", "volatility3.framework.symbols.windows.pdbconv", "-f", pdb, "-o", isfPath)
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	var so, se tailWriter
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	run := convRun{stdoutTail: so.String(), stderrTail: se.String()}
	if cmd.ProcessState != nil {
		run.exitCode = cmd.ProcessState.ExitCode()
	}
	if err != nil && run.exitCode <= 0 {
		run.err = err
	}
	return run
}

// tailWriter keeps the last 8 KiB written to it: enough for a traceback,
// bounded so a converter that floods stderr cannot exhaust memory.
type tailWriter struct {
	b []byte
}

func (t *tailWriter) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	const keep = 8 << 10
	if len(t.b) > keep {
		t.b = t.b[len(t.b)-keep:]
	}
	return len(p), nil
}

func (t *tailWriter) String() string { return strings.TrimSpace(string(t.b)) }

// volatilityPython resolves the interpreter that has volatility3 installed.
// Tracefall does not guess a system interpreter: a wrong one would run the
// converter against a different library version than the vol it analyses with.
func volatilityPython(getenv func(string) string) (path, source string, err error) {
	if p := strings.TrimSpace(getenv("TRACEFALL_VOLATILITY_PYTHON")); p != "" {
		return p, "TRACEFALL_VOLATILITY_PYTHON", nil
	}
	vol := strings.TrimSpace(getenv("TRACEFALL_VOLATILITY"))
	if vol != "" {
		if !strings.ContainsRune(vol, os.PathSeparator) {
			if found, lerr := exec.LookPath(vol); lerr == nil {
				vol = found
			}
		}
		if strings.ContainsRune(vol, os.PathSeparator) {
			real := vol
			if r, lerr := filepath.EvalSymlinks(vol); lerr == nil {
				real = r
			}
			dir := filepath.Dir(real)
			if filepath.Base(dir) == "bin" {
				cand := filepath.Join(dir, "python")
				if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
					return cand, "TRACEFALL_VOLATILITY (virtualenv interpreter)", nil
				}
			}
			if f, oerr := os.Open(real); oerr == nil {
				head := make([]byte, 256)
				n, _ := f.Read(head)
				f.Close()
				if n > 2 && head[0] == '#' && head[1] == '!' {
					line := strings.TrimSpace(string(head[2:n]))
					if i := strings.IndexAny(line, " \t\r\n"); i >= 0 {
						line = line[:i]
					}
					if line != "" {
						return line, "TRACEFALL_VOLATILITY (shebang)", nil
					}
				}
			}
		}
	}
	return "", "", errors.New("no Volatility interpreter configured: set TRACEFALL_VOLATILITY_PYTHON to the python that has volatility3 installed, or TRACEFALL_VOLATILITY to the vol executable")
}

// isfFilesSince lists ISF tables under root, split into those written since
// the conversion started and those that were already there.
func isfFilesSince(root string, since time.Time) (produced, existing []string) {
	cutoff := since.Add(-time.Second) // filesystem timestamp granularity
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if rel, rerr := filepath.Rel(root, path); rerr == nil && strings.Count(rel, string(os.PathSeparator)) >= 4 {
				return filepath.SkipDir
			}
			return nil
		}
		lower := strings.ToLower(d.Name())
		if !strings.HasSuffix(lower, ".json.xz") && !strings.HasSuffix(lower, ".json") {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		if info.ModTime().After(cutoff) {
			produced = append(produced, path)
		} else {
			existing = append(existing, path)
		}
		return nil
	})
	sort.Strings(produced)
	sort.Strings(existing)
	const maxListed = 200
	if len(produced) > maxListed {
		produced = produced[:maxListed]
	}
	if len(existing) > maxListed {
		existing = existing[:maxListed]
	}
	return produced, existing
}

func writeJSON(w, errW io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(errW, "tracefall memory-symbols: writing JSON: %v\n", err)
	}
}
