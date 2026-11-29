package memory

// The Volatility side of reading an archive in place.
//
// Volatility 3 opens an image through a URL: `-f <location>` is parsed by
// requirements.URIRequirement.location_from_file, which keeps any non-file
// scheme as it is, and layers.physical.FileLayer hands the location to
// resources.ResourceAccessor. That accessor builds a urllib opener from every
// url handler it can find, so a handler for a private scheme is the supported
// way to teach Volatility a container it does not know.
//
// The handler is a Python module (vol7z/tracefall_vol7z.py) embedded here and
// written into the runner's cache directory, because that is the only
// directory the sandbox may write. For an archive the runner executes the
// interpreter that runs Volatility with this module instead of `vol`, and
// passes `tf7z://<archive>?entry=N`. Raw images do not go through any of this.

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"tracefall/internal/memory/sevenzip"
)

//go:embed vol7z/tracefall_vol7z.py
var vol7zShim string

// shimPath returns the shim's path in the cache directory, writing it there
// when it is absent or different from the embedded copy. Rewriting is
// content-addressed rather than mtime-based, so two runs cannot disagree
// about the reader they used.
func (r *Runner) shimPath() (string, error) {
	r.shimMu.Lock()
	defer r.shimMu.Unlock()
	dest := filepath.Join(r.cfg.CacheDir, "tracefall_vol7z.py")
	want := sha256.Sum256([]byte(vol7zShim))
	if b, err := os.ReadFile(dest); err == nil && sha256.Sum256(b) == want {
		return dest, nil
	}
	f, err := os.CreateTemp(r.cfg.CacheDir, "tracefall_vol7z-*.py.tmp")
	if err != nil {
		return "", fmt.Errorf("memory: writing the 7z reader shim into the cache: %w", err)
	}
	tmp := f.Name()
	if _, err := f.WriteString(vol7zShim); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return "", fmt.Errorf("memory: writing the 7z reader shim into the cache: %w", err)
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return "", fmt.Errorf("memory: writing the 7z reader shim into the cache: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("memory: writing the 7z reader shim into the cache: %w", err)
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("memory: installing the 7z reader shim: %w", err)
	}
	return dest, nil
}

// pythonForShim finds the interpreter that can import volatility3, and the
// PYTHONPATH it needs. The configured `vol` is the authority: Tracefall is
// often pointed at a wrapper script that sets PYTHONPATH and execs a specific
// python, so both are read from it. Config.Python and Config.PythonPath
// override the discovery.
func (r *Runner) pythonForShim() (string, []string, error) {
	python := r.cfg.Python
	var scriptPath []string
	if data, err := os.ReadFile(r.vol); err == nil && len(data) < 1<<20 && !bytes.ContainsRune(data, 0) {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if python == "" && strings.HasPrefix(line, "#!") {
				if f := strings.Fields(strings.TrimPrefix(line, "#!")); len(f) > 0 && isPythonExecutable(f[0]) {
					python = f[0]
				}
			}
			if i := strings.Index(line, "PYTHONPATH="); i >= 0 {
				if f := strings.Fields(line[i+len("PYTHONPATH="):]); len(f) > 0 {
					v := strings.Trim(f[0], `"'`)
					scriptPath = append(scriptPath, filepath.SplitList(v)...)
				}
			}
			if python == "" {
				if f := strings.Fields(line); len(f) >= 2 && f[0] == "exec" && isPythonExecutable(f[1]) {
					python = f[1]
				}
			}
		}
	}
	if python == "" {
		p, err := exec.LookPath("python3")
		if err != nil {
			return "", nil, fmt.Errorf("memory: reading a 7z archive needs a python3 that can import volatility3, and none was found from %q: %w", r.vol, err)
		}
		python = p
	}
	if r.cfg.PythonPath != nil {
		return python, r.cfg.PythonPath, nil
	}
	return python, r.pythonPath(scriptPath), nil
}

func isPythonExecutable(p string) bool {
	b := strings.ToLower(filepath.Base(p))
	return strings.HasPrefix(b, "python")
}

// pythonPath returns the directories to put on PYTHONPATH: the ones the vol
// wrapper names, then any directory that actually contains the volatility3
// package near the executable. Empty when volatility3 is installed where the
// interpreter already looks.
func (r *Runner) pythonPath(fromScript []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if p == "" {
			return
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, p := range fromScript {
		add(p)
	}
	hasPkg := func(dir string) bool {
		st, err := os.Stat(filepath.Join(dir, "volatility3", "__init__.py"))
		return err == nil && !st.IsDir()
	}
	for _, p := range fromScript {
		if hasPkg(p) {
			return out
		}
	}
	dir := filepath.Dir(r.vol)
	for i := 0; i < 3 && dir != "" && dir != string(filepath.Separator); i++ {
		if hasPkg(dir) {
			add(dir)
			break
		}
		dir = filepath.Dir(dir)
	}
	return out
}

// runTarget is everything one Volatility invocation needs to reach the image.
type runTarget struct {
	location string   // what -f carries: a path, or a tf7z: URL
	binds    []string // files the sandbox must see (volumes or the raw image)
	shim     string   // shim path when location is a tf7z: URL
	python   string
	pyPath   []string
	cacheDir string // optional per-worker cache directory; empty uses r.cfg.CacheDir
}

// target resolves an image path to the location and files Volatility needs.
// An archive is opened here, before Volatility runs, so a missing volume or a
// compressed coder fails with the reader's reason instead of a Python
// traceback from inside the sandbox.
func (r *Runner) target(image string) (runTarget, error) {
	t := runTarget{location: image}
	if image == "" {
		return t, nil
	}
	if !sevenzip.LooksLikeArchive(image) {
		t.binds = []string{image}
		return t, nil
	}
	a, err := sevenzip.Open(image)
	if err != nil {
		return runTarget{}, err
	}
	e, entryErr := a.ImageEntry()
	vols := a.VolumePaths()
	_ = a.Close()
	if entryErr != nil {
		return runTarget{}, entryErr
	}
	abs, err := filepath.Abs(image)
	if err != nil {
		return runTarget{}, err
	}
	u := &url.URL{Scheme: "tf7z", Path: filepath.ToSlash(abs), RawQuery: "entry=" + strconv.Itoa(e.Index)}
	shim, err := r.shimPath()
	if err != nil {
		return runTarget{}, err
	}
	py, pyPath, err := r.pythonForShim()
	if err != nil {
		return runTarget{}, err
	}
	t.location, t.binds, t.shim, t.python, t.pyPath = u.String(), vols, shim, py, pyPath
	return t, nil
}

// errNoPython is returned when an archive is run and no interpreter was
// found; it exists so callers can classify it like ErrNoSandbox.
var errNoPython = errors.New("memory: reading a 7z archive needs a python interpreter that can import volatility3")
