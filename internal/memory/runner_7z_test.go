package memory

// The archive path of the runner: Volatility cannot open a 7z file itself, so
// for an archive the runner runs Volatility through the embedded shim and
// passes a tf7z: location instead of a file path. These tests fix the command
// line that results, and prove the raw path is untouched.

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"tracefall/internal/memory/sevenzip/sevenziptest"
)

// mustNotRunVol is a `vol` that records being executed. For an archive it
// must never run: the shim is the program then.
func mustNotRunVol(t *testing.T) (volPath, marker string) {
	t.Helper()
	dir := t.TempDir()
	marker = filepath.Join(dir, "vol-ran")
	volPath = filepath.Join(dir, "vol")
	script := "#!/bin/sh\necho \"$@\" > " + marker + "\nexit 9\n"
	if err := os.WriteFile(volPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return volPath, marker
}

// recordingPython stands in for the interpreter: it records its argv into
// outDir (which the caller passes as Config.CacheDir so it remains writable
// even inside the bubblewrap sandbox) and prints an empty JSON result, which
// is what ParseRows accepts.
func recordingPython(t *testing.T, outDir string) (path, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(outDir, "python-args")
	path = filepath.Join(dir, "python")
	script := "#!/bin/sh\n: > " + argsFile + "\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> " + argsFile + "; done\nprintf '[]\\n'\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, argsFile
}

func recordingVol(t *testing.T, outDir string) (volPath, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(outDir, "vol-args")
	volPath = filepath.Join(dir, "vol")
	script := "#!/bin/sh\n: > " + argsFile + "\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> " + argsFile + "; done\nprintf '[]\\n'\n"
	if err := os.WriteFile(volPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return volPath, argsFile
}

// archiveRunner builds a runner that may run unsandboxed: these tests are
// about the command line, and bubblewrap is unavailable in some build
// environments (the sandbox's own behaviour is covered by runner_test.go
// where bwrap exists).
func archiveRunner(t *testing.T, vol string, mut func(*Config)) *Runner {
	t.Helper()
	return newRunner(t, vol, func(c *Config) {
		c.AllowUnsandboxed = true
		if mut != nil {
			mut(c)
		}
	})
}

func readLines(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("reading %s: %v", p, err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func flagValue(t *testing.T, args []string, flag string) string {
	t.Helper()
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	t.Fatalf("flag %q not in %v", flag, args)
	return ""
}

func archiveImage(t *testing.T, data []byte) string {
	t.Helper()
	p, err := sevenziptest.Write(t.TempDir(), "TEST-Memory.7z", []sevenziptest.File{
		{Name: "TEST-Memory.raw", Data: data},
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRun_ArchiveImageIsOpenedThroughTheShim(t *testing.T) {
	vol, volRan := mustNotRunVol(t)
	cacheDir := t.TempDir()
	py, pyArgs := recordingPython(t, cacheDir)
	r := archiveRunner(t, vol, func(c *Config) { c.Python = py; c.CacheDir = cacheDir })

	arch := archiveImage(t, []byte("memory bytes"))
	out, _, err := r.Run(context.Background(), arch, "windows.info.Info")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rows, err := ParseRows(out); err != nil || len(rows) != 0 {
		t.Fatalf("output = %q, rows %v err %v", out, rows, err)
	}
	if _, err := os.Stat(volRan); !os.IsNotExist(err) {
		t.Fatalf("vol ran for an archive image; it must be replaced by the shim")
	}
	args := readLines(t, pyArgs)
	shim := args[0]
	if filepath.Base(shim) != "tracefall_vol7z.py" || !strings.HasPrefix(shim, r.cfg.CacheDir) {
		t.Fatalf("first argument is %q, not the shim in the cache dir", shim)
	}
	if b, err := os.ReadFile(shim); err != nil || !strings.Contains(string(b), "def install(") {
		t.Fatalf("the shim was not written to the cache: %v", err)
	}
	loc := flagValue(t, args, "-f")
	if !strings.HasPrefix(loc, "tf7z:///") || !strings.HasSuffix(loc, "?entry=0") {
		t.Fatalf("-f %q is not a tf7z location for entry 0", loc)
	}
	if loc == arch || !strings.HasPrefix(loc, "tf7z:") {
		t.Fatalf("-f %q is still the plain archive path", loc)
	}
	if !strings.Contains(loc, "TEST-Memory.7z") {
		t.Fatalf("-f %q does not name the archive", loc)
	}
}

func TestRun_RawImageStillRunsVolDirectly(t *testing.T) {
	cacheDir := t.TempDir()
	vol, volArgs := recordingVol(t, cacheDir)
	py, pyArgs := recordingPython(t, cacheDir)
	r := archiveRunner(t, vol, func(c *Config) { c.Python = py; c.CacheDir = cacheDir })

	raw := writeImage(t, t.TempDir(), "rows")
	if _, _, err := r.Run(context.Background(), raw, "windows.pslist.PsList"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pyArgs); !os.IsNotExist(err) {
		t.Fatal("the python shim ran for a raw image")
	}
	if got := flagValue(t, readLines(t, volArgs), "-f"); got != raw {
		t.Fatalf("-f = %q, want the raw path %q", got, raw)
	}
}

func TestRun_ArchiveLocationEscapesThePath(t *testing.T) {
	vol, _ := mustNotRunVol(t)
	cacheDir := t.TempDir()
	py, pyArgs := recordingPython(t, cacheDir)
	r := archiveRunner(t, vol, func(c *Config) { c.Python = py; c.CacheDir = cacheDir })

	dir := filepath.Join(t.TempDir(), "01 - Original Evidence")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p, err := sevenziptest.Write(dir, "HOST-B-Memory.7z", []sevenziptest.File{
		{Name: "HOST-B-Memory.raw", Data: []byte("x")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Run(context.Background(), p, "windows.info.Info"); err != nil {
		t.Fatal(err)
	}
	loc := flagValue(t, readLines(t, pyArgs), "-f")
	if !strings.Contains(loc, "01%20-%20Original%20Evidence") {
		t.Fatalf("a path with spaces was not escaped: %q", loc)
	}
	if strings.ContainsAny(loc, " \t\n") {
		t.Fatalf("the location contains whitespace: %q", loc)
	}
	// The location must parse back to the archive path.
	if unescaped, err := urlPathOf(loc); err != nil || unescaped != p {
		t.Fatalf("location path = %q (%v), want %q", unescaped, err, p)
	}
}

func TestRun_ArchiveWithAMissingVolumeFailsBeforeVolatility(t *testing.T) {
	vol, volRan := mustNotRunVol(t)
	cacheDir := t.TempDir()
	py, pyArgs := recordingPython(t, cacheDir)
	r := archiveRunner(t, vol, func(c *Config) { c.Python = py; c.CacheDir = cacheDir })

	dir := t.TempDir()
	first, err := sevenziptest.WriteSplit(dir, "TEST-Memory.7z", []sevenziptest.File{
		{Name: "img.raw", Data: make([]byte, 5000)},
	}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "TEST-Memory.7z.002")); err != nil {
		t.Fatal(err)
	}
	_, _, err = r.Run(context.Background(), first, "windows.info.Info")
	if err == nil || !strings.Contains(err.Error(), "002") {
		t.Fatalf("err = %v, want the missing volume named", err)
	}
	if _, err := os.Stat(volRan); !os.IsNotExist(err) {
		t.Fatal("vol ran even though the archive could not be opened")
	}
	if _, err := os.Stat(pyArgs); !os.IsNotExist(err) {
		t.Fatal("the shim ran even though the archive could not be opened")
	}
}

func TestRun_NonArchiveWithA7zNameFailsBeforeVolatility(t *testing.T) {
	vol, volRan := mustNotRunVol(t)
	r := archiveRunner(t, vol, nil)
	p := filepath.Join(t.TempDir(), "not-really.7z")
	if err := os.WriteFile(p, []byte("not a seven zip file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Run(context.Background(), p, "windows.info.Info"); err == nil {
		t.Fatal("a .7z file that is not a 7z archive was run as one")
	}
	if _, err := os.Stat(volRan); !os.IsNotExist(err) {
		t.Fatal("vol ran on a file it cannot read as an archive")
	}
}

func TestShimIsWrittenOncePerContent(t *testing.T) {
	vol, _ := mustNotRunVol(t)
	r := archiveRunner(t, vol, nil)
	p1, err := r.shimPath()
	if err != nil {
		t.Fatal(err)
	}
	st1, err := os.Stat(p1)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := r.shimPath()
	if err != nil {
		t.Fatal(err)
	}
	st2, err := os.Stat(p2)
	if err != nil {
		t.Fatal(err)
	}
	if p1 != p2 || !st1.ModTime().Equal(st2.ModTime()) {
		t.Fatalf("the shim was rewritten on the second call")
	}
	if st1.Size() == 0 {
		t.Fatal("the shim is empty")
	}
}

func TestCommand_SandboxBindsEveryVolumeAndTheShim(t *testing.T) {
	vol, _ := mustNotRunVol(t)
	cacheDir := t.TempDir()
	py, _ := recordingPython(t, cacheDir)
	r := archiveRunner(t, vol, func(c *Config) { c.Python = py; c.CacheDir = cacheDir })
	// Build the sandbox command line without running bwrap: what matters is
	// that every volume and the interpreter are visible inside it.
	r.isolation = IsolationSandbox
	r.bwrap = "/usr/bin/bwrap"

	dir := t.TempDir()
	first, err := sevenziptest.WriteSplit(dir, "TEST-Memory.7z", []sevenziptest.File{
		{Name: "img.raw", Data: make([]byte, 3000)},
	}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	target, err := r.target(first)
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := r.command(context.Background(), target, []string{"-f", target.location})
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(cmd.Args, "\n")
	for _, v := range target.binds {
		if !strings.Contains(argv, "--ro-bind\n"+v+"\n"+v) {
			t.Fatalf("volume %s is not bound read-only into the sandbox", v)
		}
	}
	if !strings.Contains(argv, target.shim) {
		t.Fatalf("the shim is not on the sandbox command line")
	}
	if !strings.Contains(argv, "--setenv\nPYTHONPATH\n") && len(target.pyPath) > 0 {
		t.Fatalf("PYTHONPATH %v is not passed into the sandbox", target.pyPath)
	}
	if !strings.Contains(argv, target.location) {
		t.Fatalf("the tf7z location is not on the command line")
	}
}

func urlPathOf(loc string) (string, error) {
	i := strings.Index(loc, "://")
	q := strings.IndexByte(loc, '?')
	if q < 0 {
		q = len(loc)
	}
	p := loc[i+3 : q]
	// Unescape %20 and friends without pulling in net/url's other rules.
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		if p[i] == '%' && i+2 < len(p) {
			v, err := strconv.ParseUint(p[i+1:i+3], 16, 8)
			if err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(p[i])
	}
	return b.String(), nil
}
