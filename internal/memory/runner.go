// Package memory runs Volatility 3 against a memory image in isolation and
// turns what it reports into data Tracefall can analyse.
//
// # Why Volatility is wrapped, not reimplemented
//
// Memory forensics is a large, fast-moving field: kernel structures change
// with every Windows build and are described by symbol tables. Volatility 3
// is the reference implementation and is maintained by people who track
// that. Tracefall's value is in what happens afterwards: normalising what
// Volatility finds, correlating it with disk and log evidence, and
// reporting it. So this package drives Volatility as a separate process and
// consumes its JSON output.
//
// # Why it runs contained
//
// A memory image is untrusted input from a compromised machine, and
// Volatility is a large Python program that parses it. A bug in that parse
// must not become a bug in the examiner's workstation. When bubblewrap is
// available (it is on any modern Linux) every run is made in new user,
// network, PID and IPC namespaces with:
//
//   - no network, so an analysis cannot send anything anywhere;
//   - an empty environment, so tokens and credentials of the parent are
//     not inherited;
//   - a read-only view of the system, of Volatility itself, of the
//     symbol tables and of the image;
//   - one writable directory, Volatility's own cache.
//
// Without bubblewrap the runner refuses to start unless the operator
// explicitly allows an unsandboxed run, in which case the isolation level
// is reported with every result, so a report never implies containment that
// did not exist.
//
// Not provided: a memory cap (Volatility maps the whole image, so an
// address-space limit would break it) and any protection on a host without
// user namespaces. Both are stated here and in docs/memory-analysis.md.
package memory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Isolation says how a run was contained.
type Isolation string

const (
	IsolationSandbox Isolation = "bubblewrap"
	IsolationNone    Isolation = "none"
)

var (
	// ErrNoSandbox means containment is unavailable and was not waived.
	ErrNoSandbox = errors.New("memory analysis requires a sandbox (bubblewrap), which is not usable here; install it, or explicitly allow an unsandboxed run")
	// ErrTimeout means a Volatility run exceeded its time limit.
	ErrTimeout = errors.New("volatility timed out")
	// ErrOutputTooLarge means Volatility produced more output than allowed.
	ErrOutputTooLarge = errors.New("volatility produced more output than the limit")
	// ErrSymbols means Volatility could not match the image to a kernel
	// symbol table. Volatility prints the same message whether the file is
	// not a supported Windows memory image at all or is one whose symbols
	// are simply not installed (the kernel layer cannot be built without
	// them). Identify replaces this with a specific explanation by reading
	// the image's own CodeView RSDS record and checking the configured
	// symbol directories; the wrapped error is kept so callers that classify
	// on ErrSymbols keep working.
	ErrSymbols = errors.New("volatility could not match this image to a kernel symbol table: it is either not a supported Windows memory image, or the symbols for its Windows build are not installed")
	// ErrUnrecognised means Volatility could not make sense of the image
	// (not a Windows memory image, or a format it does not read).
	ErrUnrecognised = errors.New("volatility does not recognise this memory image")
	// ErrBadOutput means the output was not the JSON that was asked for.
	ErrBadOutput = errors.New("volatility output is not valid JSON")
)

// Config describes how to run Volatility.
type Config struct {
	// Vol is the path of the `vol` executable (or a name on PATH).
	Vol string
	// SymbolDirs are extra directories of symbol tables (ISF files).
	SymbolDirs []string
	// CacheDir is Volatility's writable cache. Created if missing.
	CacheDir string
	// ExtraROBinds are further read-only paths the sandbox needs (a
	// Python installation outside /usr, for example).
	ExtraROBinds []string
	// Timeout bounds one run, and the whole plugin sweep in Collect.
	// Default 2 hours. TRACEFALL_VOLATILITY_TIMEOUT sets it.
	Timeout time.Duration
	// PluginTimeout bounds one plugin inside Collect. A plugin that has not
	// finished within it is recorded as timed out and the sweep continues;
	// the alternative is one scanning plugin consuming the budget of every
	// plugin after it. Zero means the smaller of Timeout and 30 minutes.
	PluginTimeout time.Duration
	// MaxOutputBytes bounds one run's output. Default 256 MiB.
	MaxOutputBytes int64
	// DumpMaxFiles bounds how many files are recovered from an image for
	// inspection. Zero means 60; a negative number turns recovery off.
	DumpMaxFiles int
	// DumpMaxBytes bounds one recovered file. Larger ones are not read.
	// Default 32 MiB.
	DumpMaxBytes int64
	// AllowUnsandboxed permits running without bubblewrap.
	AllowUnsandboxed bool
	// Workers bounds how many independent read-only Volatility plugins Collect
	// runs concurrently. Zero or negative defaults to 2; values above 4 are
	// clamped to 4. TRACEFALL_VOLATILITY_WORKERS sets it.
	Workers int
	// Python is the interpreter used when the image is inside a 7z archive;
	// it must be able to import volatility3. Empty means it is discovered
	// from the configured `vol` itself: its shebang, or the interpreter its
	// wrapper execs, together with the PYTHONPATH the wrapper sets.
	Python string
	// PythonPath overrides the PYTHONPATH for that interpreter. Nil means
	// discover it from `vol` and its neighbourhood.
	PythonPath []string
}

// RunInfo describes one run.
type RunInfo struct {
	Isolation Isolation
	Duration  time.Duration
}

// Runner runs Volatility.
type Runner struct {
	cfg       Config
	vol       string
	bwrap     string
	isolation Isolation

	helpOnce sync.Once
	helpOut  string
	helpErr  error

	shimMu sync.Mutex
}

const (
	defaultTimeout       = 2 * time.Hour
	defaultPluginTimeout = 30 * time.Minute
	defaultMaxOutput     = 256 << 20
	defaultWorkers       = 2
	maxWorkers           = 4
	stderrKeep           = 8 << 10
)

// NewRunner validates the configuration and decides the isolation level.
func NewRunner(cfg Config) (*Runner, error) {
	if cfg.Vol == "" {
		return nil, errors.New("memory: the path of the volatility executable is not configured")
	}
	vol := cfg.Vol
	if !strings.ContainsRune(vol, os.PathSeparator) {
		p, err := exec.LookPath(vol)
		if err != nil {
			return nil, fmt.Errorf("memory: %q not found on PATH", cfg.Vol)
		}
		vol = p
	}
	vol, err := filepath.Abs(vol)
	if err != nil {
		return nil, err
	}
	if st, err := os.Stat(vol); err != nil || st.IsDir() {
		return nil, fmt.Errorf("memory: volatility executable %q not found", cfg.Vol)
	}
	if cfg.CacheDir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			base = os.TempDir()
		}
		cfg.CacheDir = filepath.Join(base, "tracefall", "volatility")
	}
	if err := os.MkdirAll(cfg.CacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("memory: cache directory: %w", err)
	}
	if cfg.CacheDir, err = filepath.Abs(cfg.CacheDir); err != nil {
		return nil, err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	if cfg.PluginTimeout <= 0 {
		cfg.PluginTimeout = cfg.Timeout
		if cfg.PluginTimeout > defaultPluginTimeout {
			cfg.PluginTimeout = defaultPluginTimeout
		}
	}
	if cfg.MaxOutputBytes <= 0 {
		cfg.MaxOutputBytes = defaultMaxOutput
	}
	if cfg.Workers <= 0 {
		cfg.Workers = defaultWorkers
	}
	if cfg.Workers > maxWorkers {
		cfg.Workers = maxWorkers
	}
	r := &Runner{cfg: cfg, vol: vol, isolation: IsolationNone}
	if bw, err := exec.LookPath("bwrap"); err == nil && sandboxUsable(bw) {
		r.bwrap, r.isolation = bw, IsolationSandbox
	}
	if r.isolation == IsolationNone && !cfg.AllowUnsandboxed {
		return nil, ErrNoSandbox
	}
	return r, nil
}

// Isolation reports how runs are contained.
func (r *Runner) Isolation() Isolation { return r.isolation }

// Workers reports the bounded concurrency Collect uses for read-only plugins.
func (r *Runner) Workers() int { return r.workers() }

func (r *Runner) workers() int {
	w := r.cfg.Workers
	if w <= 0 {
		return defaultWorkers
	}
	if w > maxWorkers {
		return maxWorkers
	}
	return w
}

// sandboxUsable checks that bubblewrap can actually create the namespaces
// here (user namespaces may be disabled even when bwrap is installed).
func sandboxUsable(bwrap string) bool {
	truePath, err := exec.LookPath("true")
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, bwrap, "--unshare-all", "--ro-bind", "/usr", "/usr", "--proc", "/proc", "--dev", "/dev",
		"--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--", truePath).Run() == nil
}

type tailBuffer struct {
	b []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > stderrKeep {
		t.b = t.b[len(t.b)-stderrKeep:]
	}
	return len(p), nil
}

type capWriter struct {
	buf   bytes.Buffer
	limit int64
	over  bool
	onHit func()
}

func (c *capWriter) Write(p []byte) (int, error) {
	if int64(c.buf.Len())+int64(len(p)) > c.limit {
		if !c.over {
			c.over = true
			c.onHit()
		}
		return len(p), nil // swallow: the process is being killed
	}
	return c.buf.Write(p)
}

// command builds the command line for args, adding containment. For an
// archive the program is the interpreter running the 7z shim, and the
// location argument is a tf7z: URL; for a raw image nothing changes.
func (r *Runner) command(ctx context.Context, t runTarget, args []string) (*exec.Cmd, error) {
	program, argv := r.vol, args
	if t.shim != "" {
		program = t.python
		argv = append([]string{t.shim}, args...)
	}
	pyEnv := ""
	if len(t.pyPath) > 0 {
		pyEnv = strings.Join(t.pyPath, string(os.PathListSeparator))
	}
	cacheDir := t.cacheDir
	if cacheDir == "" {
		cacheDir = r.cfg.CacheDir
	}
	if r.isolation == IsolationNone {
		cmd := exec.CommandContext(ctx, program, argv...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + cacheDir, "LANG=C.UTF-8", "PYTHONDONTWRITEBYTECODE=1"}
		if pyEnv != "" {
			cmd.Env = append(cmd.Env, "PYTHONPATH="+pyEnv)
		}
		return cmd, nil
	}
	b := []string{"--die-with-parent", "--new-session", "--unshare-all", "--clearenv",
		"--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp", "--setenv", "LANG", "C.UTF-8",
		"--setenv", "PYTHONDONTWRITEBYTECODE", "1",
		"--ro-bind", "/usr", "/usr"}
	if pyEnv != "" {
		b = append(b, "--setenv", "PYTHONPATH", pyEnv)
	}
	for _, p := range []string{"/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"} {
		st, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if st.Mode()&os.ModeSymlink != 0 {
			tgt, err := os.Readlink(p)
			if err == nil {
				b = append(b, "--symlink", tgt, p)
			}
		} else {
			b = append(b, "--ro-bind", p, p)
		}
	}
	b = append(b, "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp")
	resolvePath := func(p string) string {
		if p == "" {
			return ""
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		return p
	}
	seen := map[string]bool{"/usr": true}
	ro := func(p string) {
		p = resolvePath(p)
		if p == "" || seen[p] || strings.HasPrefix(p, "/usr/") {
			return
		}
		seen[p] = true
		b = append(b, "--ro-bind", p, p)
	}
	ro(r.volRoot())
	for _, p := range r.cfg.ExtraROBinds {
		ro(p)
	}
	for _, p := range r.pyvenvBinds() {
		ro(p)
	}
	for _, p := range r.cfg.SymbolDirs {
		ro(p)
	}
	// If an evidence file lives in a subdirectory of /tmp, mounting only the
	// file read-only leaves its parent directory writable inside the sandbox's
	// private --tmpfs /tmp. Give each such parent directory its own private
	// tmpfs mount, bind the evidence file(s) inside it, and remount that parent
	// read-only (unless CacheDir itself sits under that same directory).
	cacheReal := resolvePath(cacheDir)
	var tmpEvidenceDirs []string
	tmpEvidenceSeen := map[string]bool{}
	for _, p := range t.binds {
		rp := resolvePath(p)
		dir := filepath.Dir(rp)
		if !strings.HasPrefix(dir, "/tmp/") || tmpEvidenceSeen[dir] {
			continue
		}
		if cacheReal == dir || strings.HasPrefix(cacheReal, dir+"/") {
			continue
		}
		tmpEvidenceSeen[dir] = true
		tmpEvidenceDirs = append(tmpEvidenceDirs, dir)
		b = append(b, "--tmpfs", dir)
	}
	for _, p := range t.binds {
		ro(p)
	}
	for _, dir := range tmpEvidenceDirs {
		b = append(b, "--remount-ro", dir)
	}
	if t.shim != "" {
		ro(filepath.Dir(t.python))
		if resolvePath(cacheDir) != resolvePath(r.cfg.CacheDir) {
			ro(t.shim)
		}
	}
	b = append(b, "--bind", cacheDir, cacheDir, "--remount-ro", "/", "--")
	b = append(b, program)
	b = append(b, argv...)
	return exec.CommandContext(ctx, r.bwrap, b...), nil
}

// volRoot is the directory tree Volatility lives in: the virtualenv or
// install prefix containing bin/vol, else the directory of the executable.
func (r *Runner) volRoot() string {
	real, err := filepath.EvalSymlinks(r.vol)
	if err != nil {
		real = r.vol
	}
	dir := filepath.Dir(real)
	if filepath.Base(dir) == "bin" {
		if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "pyvenv.cfg")); err == nil {
			return filepath.Dir(dir)
		}
	}
	return dir
}

// pyvenvHome returns the interpreter directory named in pyvenv.cfg when
// it lies outside /usr, so the sandbox can still run the virtualenv.
func (r *Runner) pyvenvBinds() []string {
	cfg := filepath.Join(r.volRoot(), "pyvenv.cfg")
	b, err := os.ReadFile(cfg)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) == "home" {
			h := strings.TrimSpace(v)
			if h != "" && !strings.HasPrefix(h, "/usr/") && !strings.HasPrefix(h, "/bin") {
				out = append(out, filepath.Dir(h))
			}
		}
	}
	return out
}

func (r *Runner) run(ctx context.Context, t runTarget, args []string, stdoutLimit int64) ([]byte, RunInfo, error) {
	start := time.Now()
	runCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()

	cmd, err := r.command(runCtx, t, args)
	if err != nil {
		return nil, RunInfo{}, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 3 * time.Second

	out := &capWriter{limit: stdoutLimit, onHit: cancel}
	errTail := &tailBuffer{}
	cmd.Stdout, cmd.Stderr = out, errTail
	runErr := cmd.Run()
	info := RunInfo{Isolation: r.isolation, Duration: time.Since(start)}

	switch {
	case out.over:
		return nil, info, ErrOutputTooLarge
	case errors.Is(ctx.Err(), context.Canceled):
		return nil, info, context.Canceled
	case errors.Is(runCtx.Err(), context.DeadlineExceeded):
		return nil, info, fmt.Errorf("%w after %s", ErrTimeout, r.cfg.Timeout)
	case runErr != nil:
		return nil, info, classify(runErr, string(errTail.b))
	}
	return out.buf.Bytes(), info, nil
}

var (
	symbolRe = regexp.MustCompile(`(?i)symbol_table_name|symbol table requirement|no symbol|symbol tables?`)
	layerRe  = regexp.MustCompile(`(?i)translation layer requirement|kernel\.layer_name|primary\b.*requirement|unable to (?:read|find) the (?:image|banner)`)
)

func classify(runErr error, stderr string) error {
	tail := strings.TrimSpace(stderr)
	if len(tail) > 1500 {
		tail = tail[len(tail)-1500:]
	}
	switch {
	case symbolRe.MatchString(stderr):
		return fmt.Errorf("%w: %s", ErrSymbols, tail)
	case layerRe.MatchString(stderr):
		return fmt.Errorf("%w: %s", ErrUnrecognised, tail)
	}
	return fmt.Errorf("volatility failed (%v): %s", runErr, tail)
}

// symbolScanBytes bounds the image prefix that explainSymbolError examines.
// It is a diagnostic, not a scan of the evidence: the case image this was
// written for holds data in its first ~9.42 GiB and its kernel record sits at
// 4.0 GiB, so a smaller cap would answer "no kernel PDB" about an image that
// has one. The number is stated in the message, so a kernel beyond it is
// reported as not found in that prefix rather than as absent.
const symbolScanBytes = 10 << 30

// explainSymbolError turns ErrSymbols into an answer: which kernel PDB the
// image contains (read from the image itself, no network, no Volatility) and
// whether an ISF table for it is installed. It never converts or downloads
// anything; it points at the offline conversion command instead.
//
// The returned error still wraps err, so errors.Is(err, ErrSymbols) remains
// true for every caller that classifies on it.
func (r *Runner) explainSymbolError(ctx context.Context, image string, err error) error {
	if !errors.Is(err, ErrSymbols) || ctx.Err() != nil {
		return err
	}
	cands, scanned, scanErr := LocateKernelPDBFile(image, symbolScanBytes)
	if scanErr != nil {
		return fmt.Errorf("the image could not be examined for a kernel PDB record (%v), so the failure is unexplained: %w", scanErr, err)
	}
	if len(cands) == 0 {
		return fmt.Errorf("no kernel PDB record was found in the first %d bytes of the image, so it is probably not a supported Windows memory image or kernel data is not present in the image: %w", scanned, err)
	}
	best := bestKernelPDB(cands)
	if path, ok := SymbolAvailable(r.cfg.SymbolDirs, best); ok {
		return fmt.Errorf("the image's kernel PDB %s GUID %s age %d has a symbol table installed at %s, so volatility's failure is not a missing symbol table: %w",
			best.Name, best.GUID, best.Age, path, err)
	}
	looked := "TRACEFALL_VOLATILITY_SYMBOLS is not set"
	if len(r.cfg.SymbolDirs) > 0 {
		looked = "checked " + strings.Join(r.cfg.SymbolDirs, ", ")
	}
	return fmt.Errorf("symbols for %s GUID %s age %d are not installed in TRACEFALL_VOLATILITY_SYMBOLS (%s); convert the PDB offline with `tracefall memory-symbols convert --pdb <path to %s> --out <dir>` (Volatility's own pdbconv, no download) and add <dir> to TRACEFALL_VOLATILITY_SYMBOLS: %w",
		best.Name, best.GUID, best.Age, looked, best.Name, err)
}

// bestKernelPDB picks the candidate an operator should act on: a record that a
// PE debug directory corroborates, then the earliest, so the message does not
// depend on map order.
func bestKernelPDB(cands []KernelPDB) KernelPDB {
	best := cands[0]
	for _, c := range cands[1:] {
		switch {
		case best.Unvalidated && !c.Unvalidated:
			best = c
		case best.Unvalidated == c.Unvalidated && c.Offset < best.Offset:
			best = c
		}
	}
	return best
}

// Run runs one plugin against image and returns its raw JSON output.
func (r *Runner) Run(ctx context.Context, image, plugin string, extra ...string) ([]byte, RunInfo, error) {
	return r.RunInto(ctx, image, "", plugin, extra...)
}

// RunInto is Run for a plugin that writes files. outDir must lie inside the
// runner's cache directory, which is the only writable path the sandbox has.
func (r *Runner) RunInto(ctx context.Context, image, outDir, plugin string, extra ...string) ([]byte, RunInfo, error) {
	return r.runIntoWithCache(ctx, image, outDir, r.cfg.CacheDir, plugin, extra...)
}

func (r *Runner) runWithCache(ctx context.Context, image, cacheDir, plugin string, extra ...string) ([]byte, RunInfo, error) {
	return r.runIntoWithCache(ctx, image, "", cacheDir, plugin, extra...)
}

func (r *Runner) runIntoWithCache(ctx context.Context, image, outDir, cacheDir, plugin string, extra ...string) ([]byte, RunInfo, error) {
	if cacheDir == "" {
		cacheDir = r.cfg.CacheDir
	}
	t, err := r.target(image)
	if err != nil {
		return nil, RunInfo{}, err
	}
	t.cacheDir = cacheDir
	// Auto-discover sibling Volatility 3 ISF symbol tables (.json, .json.gz,
	// .json.xz) placed beside the memory image (common for Linux dumps paired
	// with their kernel ISF JSON) so analysts do not have to manually copy
	// per-case ISF files into a global symbol directory.
	extraSymDirs := siblingISFSymbolDirs(image, r.cfg.SymbolDirs, cacheDir)
	for _, d := range extraSymDirs {
		t.binds = append(t.binds, d)
	}
	args := []string{"-q", "-r", "json", "-f", t.location}
	for _, d := range r.cfg.SymbolDirs {
		args = append(args, "-s", d)
	}
	for _, d := range extraSymDirs {
		args = append(args, "-s", d)
	}
	args = append(args, "--cache-path", cacheDir)
	if outDir != "" {
		rel, err := filepath.Rel(cacheDir, outDir)
		if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
			return nil, RunInfo{}, fmt.Errorf("memory: output directory %q is not inside the cache directory", outDir)
		}
		args = append(args, "-o", outDir)
	}
	args = append(args, plugin)
	args = append(args, extra...)
	return r.run(ctx, t, args, r.cfg.MaxOutputBytes)
}

// prepareWorkerCacheDirs returns one cache directory per parallel worker slot.
// For a single worker the runner's base CacheDir is used directly. For multiple
// workers each slot gets its own subdirectory (<CacheDir>/worker-<slot>)
// pre-seeded with top-level cache files produced by Identify (such as
// Volatility's identifier.cache SQLite DB), preventing concurrent vol processes
// from contending on the same SQLite file while keeping every sandbox write
// confined to a single cache directory.
func prepareWorkerCacheDirs(base string, workers int) ([]string, error) {
	if workers <= 1 {
		return []string{base}, nil
	}
	entries, _ := os.ReadDir(base)
	dirs := make([]string, workers)
	for i := 0; i < workers; i++ {
		dir := filepath.Join(base, fmt.Sprintf("worker-%d", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("memory: worker cache directory: %w", err)
		}
		for _, e := range entries {
			if !e.Type().IsRegular() {
				continue
			}
			name := e.Name()
			if name == "tracefall_vol7z.py" || strings.HasSuffix(name, ".tmp") ||
				strings.HasSuffix(name, "-wal") || strings.HasSuffix(name, "-shm") || strings.HasSuffix(name, "-journal") {
				continue
			}
			info, err := e.Info()
			if err != nil || info.Size() <= 0 || info.Size() > 64<<20 {
				continue
			}
			_ = copyCacheFile(filepath.Join(base, name), filepath.Join(dir, name))
		}
		dirs[i] = dir
	}
	return dirs, nil
}

func copyCacheFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".cache-seed-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (r *Runner) help(ctx context.Context) (string, error) {
	r.helpOnce.Do(func() {
		out, _, err := r.run(ctx, runTarget{}, []string{"-h"}, 4<<20)
		r.helpOut, r.helpErr = string(out), err
	})
	return r.helpOut, r.helpErr
}

var (
	pluginRe  = regexp.MustCompile(`(?m)^\s+([a-z][a-z0-9_]*(?:\.[A-Za-z0-9_]+)+)\b`)
	versionRe = regexp.MustCompile(`Volatility 3 Framework\s+(\S+)`)
)

// Plugins returns the plugin names this Volatility offers.
func (r *Runner) Plugins(ctx context.Context) (map[string]bool, error) {
	h, err := r.help(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, m := range pluginRe.FindAllStringSubmatch(h, -1) {
		out[m[1]] = true
	}
	if len(out) == 0 {
		return nil, errors.New("memory: could not read the plugin list from volatility")
	}
	return out, nil
}

// Version returns the Volatility framework version.
func (r *Runner) Version(ctx context.Context) (string, error) {
	h, err := r.help(ctx)
	if err != nil {
		return "", err
	}
	if m := versionRe.FindStringSubmatch(h); m != nil {
		return m[1], nil
	}
	return "", errors.New("memory: could not read the volatility version")
}

// ResolvePlugin returns the first candidate this Volatility offers.
// Plugins move between versions (malfind is windows.malfind in older
// releases and windows.malware.malfind in newer), so names are looked up
// rather than assumed.
func ResolvePlugin(available map[string]bool, candidates ...string) (string, bool) {
	for _, c := range candidates {
		if available[c] {
			return c, true
		}
	}
	return "", false
}

// ParseRows decodes Volatility's JSON renderer output into flat rows.
// The output is a tree: each node carries its columns and "__children".
// Children are returned after their parent, in order, as ordinary rows.
func ParseRows(raw []byte) ([]map[string]any, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty output", ErrBadOutput)
	}
	var tree []map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&tree); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadOutput, err)
	}
	var out []map[string]any
	var walk func(n []map[string]any, depth int) error
	walk = func(n []map[string]any, depth int) error {
		if depth > 64 {
			return fmt.Errorf("%w: tree is implausibly deep", ErrBadOutput)
		}
		for _, row := range n {
			kids, _ := row["__children"].([]any)
			delete(row, "__children")
			out = append(out, row)
			var sub []map[string]any
			for _, k := range kids {
				if m, ok := k.(map[string]any); ok {
					sub = append(sub, m)
				}
			}
			if err := walk(sub, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(tree, 0); err != nil {
		return nil, err
	}
	// json.Number to plain numbers where they fit, so callers can type-switch.
	for _, row := range out {
		for k, v := range row {
			if n, ok := v.(json.Number); ok {
				if i, err := strconv.ParseInt(string(n), 10, 64); err == nil {
					row[k] = float64(i)
					if i > 1<<53 || i < -(1<<53) {
						row[k] = n // keep precision for huge values
					}
				} else if f, err := n.Float64(); err == nil {
					row[k] = f
				}
			}
		}
	}
	return out, nil
}

var _ = io.Discard

// siblingISFSymbolDirs returns read-only sibling directories next to image
// (image's own directory and optional symbols/ child) that contain Volatility 3
// ISF symbol files (.json, .json.gz, .json.xz) and are not already listed in
// configuredDirs or overlapping cacheDir.
func siblingISFSymbolDirs(image string, configuredDirs []string, cacheDir string) []string {
	if image == "" || LooksLikeArchive(image) {
		return nil
	}
	imgDir := filepath.Dir(image)
	if imgDir == "" || imgDir == "." || imgDir == "/" || imgDir == os.TempDir() {
		return nil
	}
	absImgDir, err := filepath.Abs(imgDir)
	if err != nil {
		return nil
	}
	absCache, _ := filepath.Abs(cacheDir)
	if realCache, err := filepath.EvalSymlinks(absCache); err == nil {
		absCache = realCache
	}
	configured := map[string]bool{}
	for _, d := range configuredDirs {
		if a, err := filepath.Abs(d); err == nil {
			if realD, err := filepath.EvalSymlinks(a); err == nil {
				a = realD
			}
			configured[a] = true
		}
	}

	candidates := []string{absImgDir, filepath.Join(absImgDir, "symbols")}
	var out []string
	for _, dir := range candidates {
		realDir := dir
		if rd, err := filepath.EvalSymlinks(dir); err == nil {
			realDir = rd
		}
		if configured[realDir] {
			continue
		}
		if absCache != "" && (absCache == realDir || strings.HasPrefix(absCache, realDir+string(filepath.Separator))) {
			continue
		}
		if dirContainsISF(realDir) {
			out = append(out, realDir)
			configured[realDir] = true
		}
	}
	return out
}

func dirContainsISF(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		name := strings.ToLower(e.Name())
		if e.IsDir() {
			if name == "linux" || name == "windows" || name == "mac" {
				if sub, err := os.ReadDir(filepath.Join(dir, e.Name())); err == nil {
					for _, se := range sub {
						if !se.IsDir() && looksLikeISFFile(filepath.Join(dir, e.Name(), se.Name()), se.Name()) {
							return true
						}
					}
				}
			}
			continue
		}
		if looksLikeISFFile(filepath.Join(dir, e.Name()), e.Name()) {
			return true
		}
	}
	return false
}

func looksLikeISFFile(path, name string) bool {
	lower := strings.ToLower(name)
	isJSON := strings.HasSuffix(lower, ".json")
	isGZ := strings.HasSuffix(lower, ".json.gz")
	isXZ := strings.HasSuffix(lower, ".json.xz")
	if !isJSON && !isGZ && !isXZ {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var head [512]byte
	n, _ := f.ReadAt(head[:], 0)
	h := head[:n]
	switch {
	case isGZ:
		return len(h) >= 2 && h[0] == 0x1f && h[1] == 0x8b
	case isXZ:
		return len(h) >= 6 && bytes.Equal(h[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00})
	default:
		// Volatility 3 ISF JSON files begin with '{' and contain "metadata",
		// "symbols", or "user_types" near the top.
		trimmed := bytes.TrimSpace(h)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return false
		}
		return bytes.Contains(h, []byte(`"metadata"`)) ||
			bytes.Contains(h, []byte(`"symbols"`)) ||
			bytes.Contains(h, []byte(`"user_types"`))
	}
}
