package memory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// EnvMemProcFSBin optionally points to a local MemProcFS executable.
	// Dual-engine triage is strictly opt-in: when this variable and
	// MemProcFSConfig.Binary are both unset, Tracefall never probes PATH for
	// arbitrary binaries and degrades cleanly to Volatility-only analysis.
	EnvMemProcFSBin = "TRACEFALL_MEMPROCFS_BIN"

	// DefaultMemProcFSTimeout bounds an entire MemProcFS triage invocation.
	DefaultMemProcFSTimeout = 15 * time.Minute

	// DefaultMemProcFSMaxArtifactBytes bounds the size of any single forensic
	// artifact copied out of a MemProcFS directory (256 MiB).
	DefaultMemProcFSMaxArtifactBytes int64 = 256 << 20

	defaultMemProcFSMountWait = 60 * time.Second
	memProcFSPollInterval     = 50 * time.Millisecond
	memProcFSSIGINTGrace      = 2 * time.Second
	memProcFSSIGTERMGrace     = 3 * time.Second
	memProcFSLogCapBytes      = 64 << 10
)

// MemProcFSConfig configures optional MemProcFS forensic triage.
type MemProcFSConfig struct {
	// Binary overrides EnvMemProcFSBin when non-empty.
	Binary string
	// Timeout bounds the full MemProcFS run. Zero defaults to DefaultMemProcFSTimeout.
	Timeout time.Duration
	// MountWait bounds how long RunMemProcFSTriage waits for forensic outputs
	// to appear after starting MemProcFS. Zero defaults to 60 seconds.
	MountWait time.Duration
	// MaxArtifactBytes bounds each copied forensic file. Zero or negative
	// defaults to DefaultMemProcFSMaxArtifactBytes.
	MaxArtifactBytes int64
	// ExtraArgs are appended to the MemProcFS argv slice without shell expansion.
	ExtraArgs []string
}

// MemProcFSTriageResult summarizes an optional MemProcFS dual-engine triage run.
type MemProcFSTriageResult struct {
	Available      bool     `json:"available"`
	Binary         string   `json:"binary,omitempty"`
	ImagePath      string   `json:"image_path,omitempty"`
	OutputDir      string   `json:"output_dir,omitempty"`
	CollectedFiles []string `json:"collected_files,omitempty"`
	Seconds        float64  `json:"seconds,omitempty"`
	SkippedReason  string   `json:"skipped_reason,omitempty"`
	Notes          []string `json:"notes,omitempty"`
}

// MemProcFSArtifacts is the ordered set of high-value relative forensic paths
// collected from a MemProcFS `-forensic 1` tree.
var MemProcFSArtifacts = []string{
	"forensic/findevil/findevil.txt",
	"forensic/csv/process.csv",
	"forensic/csv/net.csv",
	"forensic/csv/services.csv",
	"forensic/csv/timeline_all.csv",
}

var memProcFSReadyMarkers = []string{
	"forensic/findevil/findevil.txt",
	"forensic/csv/process.csv",
}

// ResolveMemProcFSBin resolves an explicitly configured MemProcFS executable.
// It checks cfg.Binary first and then EnvMemProcFSBin. If neither is set, it
// returns ("", false) without probing PATH.
func ResolveMemProcFSBin(cfg MemProcFSConfig) (string, bool) {
	candidate := strings.TrimSpace(cfg.Binary)
	if candidate == "" {
		candidate = strings.TrimSpace(os.Getenv(EnvMemProcFSBin))
	}
	if candidate == "" {
		return "", false
	}

	resolved := candidate
	if !strings.ContainsRune(candidate, os.PathSeparator) && !strings.Contains(candidate, "/") {
		p, err := exec.LookPath(candidate)
		if err != nil {
			return "", false
		}
		resolved = p
	}

	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() || !info.Mode().IsRegular() {
		return "", false
	}
	if info.Mode().Perm()&0o111 == 0 {
		return "", false
	}
	return filepath.Clean(resolved), true
}

// ShouldPreferDualEngine reports whether a memory image is large enough to
// benefit from MemProcFS dual-engine triage (>= 64 GiB) and an explicitly
// configured MemProcFS binary is available.
func ShouldPreferDualEngine(imageSize int64, cfg MemProcFSConfig) bool {
	if imageSize < tierHybridMinBytes {
		return false
	}
	_, ok := ResolveMemProcFSBin(cfg)
	return ok
}

// CollectMemProcFSFromDir copies bounded, non-empty MemProcFSArtifacts from an
// already-mounted or pre-extracted MemProcFS directory srcRoot into outDir,
// preserving canonical relative paths (for example "forensic/findevil/findevil.txt").
//
// Missing artifacts, empty files, symlinks resolving outside srcRoot, and files
// exceeding maxFileBytes are skipped cleanly with transparent notes.
func CollectMemProcFSFromDir(srcRoot, outDir string, maxFileBytes int64) ([]string, []string, error) {
	if strings.TrimSpace(srcRoot) == "" {
		return nil, nil, errors.New("memprocfs source root is empty")
	}
	if strings.TrimSpace(outDir) == "" {
		return nil, nil, errors.New("memprocfs output directory is empty")
	}
	if maxFileBytes <= 0 {
		maxFileBytes = DefaultMemProcFSMaxArtifactBytes
	}

	absSrcRoot, err := filepath.Abs(srcRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve memprocfs source root: %w", err)
	}
	realSrcRoot, err := filepath.EvalSymlinks(absSrcRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("stat memprocfs source root: %w", err)
	}
	srcInfo, err := os.Stat(realSrcRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("stat memprocfs source root: %w", err)
	}
	if !srcInfo.IsDir() {
		return nil, nil, fmt.Errorf("memprocfs source root %q is not a directory", srcRoot)
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, nil, fmt.Errorf("create memprocfs output directory: %w", err)
	}

	var collected []string
	var notes []string

	for _, rel := range MemProcFSArtifacts {
		canonRel := filepath.ToSlash(filepath.Clean(rel))
		srcPath, rejectReason, found, err := resolveArtifactPath(realSrcRoot, canonRel)
		if err != nil {
			notes = append(notes, fmt.Sprintf("skipped %s: %v", canonRel, err))
			continue
		}
		if rejectReason != "" {
			notes = append(notes, rejectReason)
			continue
		}
		if !found {
			notes = append(notes, fmt.Sprintf("missing artifact: %s", canonRel))
			continue
		}

		dstPath := filepath.Join(outDir, filepath.FromSlash(canonRel))
		copied, skipNote, err := copyBoundedArtifact(srcPath, dstPath, canonRel, maxFileBytes)
		if err != nil {
			return collected, notes, fmt.Errorf("copy artifact %s: %w", canonRel, err)
		}
		if skipNote != "" {
			notes = append(notes, skipNote)
		}
		if copied {
			collected = append(collected, canonRel)
		}
	}

	return collected, notes, nil
}

// RunMemProcFSTriage optionally runs MemProcFS in forensic mode against a
// read-only memory image and copies high-value forensic outputs into outDir.
//
// When MemProcFS is not configured or unavailable, RunMemProcFSTriage returns
// MemProcFSTriageResult{Available: false, SkippedReason: ...} and a nil error.
// The memory image is never modified and no files are written beside it.
func RunMemProcFSTriage(ctx context.Context, cfg MemProcFSConfig, imagePath, outDir string) (res MemProcFSTriageResult, err error) {
	start := time.Now()
	res = MemProcFSTriageResult{
		ImagePath: imagePath,
		OutputDir: outDir,
	}
	defer func() {
		res.Seconds = time.Since(start).Seconds()
	}()

	if strings.TrimSpace(imagePath) == "" {
		res.Seconds = time.Since(start).Seconds()
		return res, errors.New("memory image path is empty")
	}
	imgInfo, err := os.Stat(imagePath)
	if err != nil {
		res.Seconds = time.Since(start).Seconds()
		return res, fmt.Errorf("stat memory image: %w", err)
	}
	if imgInfo.IsDir() || !imgInfo.Mode().IsRegular() {
		res.Seconds = time.Since(start).Seconds()
		return res, fmt.Errorf("memory image %q is not a regular file", imagePath)
	}

	bin, ok := ResolveMemProcFSBin(cfg)
	if !ok {
		res.Available = false
		if strings.TrimSpace(cfg.Binary) == "" && strings.TrimSpace(os.Getenv(EnvMemProcFSBin)) == "" {
			res.SkippedReason = fmt.Sprintf("MemProcFS not configured (%s unset)", EnvMemProcFSBin)
		} else {
			res.SkippedReason = "configured MemProcFS binary not found or not executable"
		}
		res.Seconds = time.Since(start).Seconds()
		return res, nil
	}
	res.Available = true
	res.Binary = bin

	if strings.TrimSpace(outDir) == "" {
		tmpOut, err := os.MkdirTemp("", "tracefall-memprocfs-out-*")
		if err != nil {
			res.Seconds = time.Since(start).Seconds()
			return res, fmt.Errorf("create memprocfs output dir: %w", err)
		}
		outDir = tmpOut
	} else if err := os.MkdirAll(outDir, 0o755); err != nil {
		res.Seconds = time.Since(start).Seconds()
		return res, fmt.Errorf("create memprocfs output dir: %w", err)
	}
	res.OutputDir = outDir

	absImage, err := filepath.Abs(imagePath)
	if err != nil {
		res.Seconds = time.Since(start).Seconds()
		return res, fmt.Errorf("resolve memory image path: %w", err)
	}

	mountDir, err := os.MkdirTemp("", "tracefall-memprocfs-mount-*")
	if err != nil {
		res.Seconds = time.Since(start).Seconds()
		return res, fmt.Errorf("create memprocfs mount dir: %w", err)
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultMemProcFSTimeout
	}
	mountWait := cfg.MountWait
	if mountWait <= 0 {
		mountWait = defaultMemProcFSMountWait
	}
	if mountWait > timeout {
		mountWait = timeout
	}
	maxBytes := cfg.MaxArtifactBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMemProcFSMaxArtifactBytes
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := make([]string, 0, 7+len(cfg.ExtraArgs))
	args = append(args,
		"-device", absImage,
		"-forensic", "1",
		"-waitinitialize",
		"-mount", mountDir,
	)
	args = append(args, cfg.ExtraArgs...)

	var procLog limitedBuffer
	procLog.limit = memProcFSLogCapBytes

	cmd := exec.CommandContext(runCtx, bin, args...)
	cmd.Stdout = &procLog
	cmd.Stderr = &procLog
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return signalProcessGroup(cmd, syscall.SIGTERM)
	}
	cmd.WaitDelay = memProcFSSIGTERMGrace

	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(mountDir)
		res.Seconds = time.Since(start).Seconds()
		return res, fmt.Errorf("start memprocfs: %w", err)
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	processExited := false
	var exitErr error
	cleanup := func() {
		if !processExited {
			exitErr = stopMemProcFS(cmd, waitCh)
			processExited = true
		}
		if rmErr := removeMountDir(mountDir); rmErr != nil {
			res.Notes = append(res.Notes, fmt.Sprintf("cleanup mount dir warning: %v", rmErr))
		}
	}
	defer cleanup()

	// Wait until forensic outputs appear and stabilize, the process exits in
	// batch/export mode, mountWait elapses, or the context is cancelled.
	waitDeadline := time.NewTimer(mountWait)
	defer waitDeadline.Stop()

	pollInterval := memProcFSPollInterval
	if mountWait < pollInterval*4 && mountWait > 0 {
		pollInterval = mountWait / 4
		if pollInterval < 5*time.Millisecond {
			pollInterval = 5 * time.Millisecond
		}
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	var (
		readyObserved   bool
		lastFingerprint string
		mountTimedOut   bool
	)

waitLoop:
	for {
		select {
		case err := <-waitCh:
			processExited = true
			exitErr = err
			break waitLoop
		case <-runCtx.Done():
			res.Seconds = time.Since(start).Seconds()
			return res, runCtx.Err()
		case <-waitDeadline.C:
			mountTimedOut = true
			break waitLoop
		case <-ticker.C:
			ready, fp := memProcFSReadySnapshot(mountDir)
			if ready {
				if readyObserved && fp == lastFingerprint {
					break waitLoop
				}
				readyObserved = true
				lastFingerprint = fp
			}
		}
	}

	if mountTimedOut && !readyObserved {
		res.Notes = append(res.Notes, fmt.Sprintf("mount wait (%s) elapsed before readiness markers appeared", mountWait))
	}

	collected, collectNotes, collectErr := CollectMemProcFSFromDir(mountDir, outDir, maxBytes)
	res.CollectedFiles = collected
	res.Notes = append(res.Notes, collectNotes...)

	// Gracefully terminate the mount process before checking final status so
	// exit state and mount cleanup are deterministic before returning.
	if !processExited {
		exitErr = stopMemProcFS(cmd, waitCh)
		processExited = true
	}

	if collectErr != nil {
		res.Seconds = time.Since(start).Seconds()
		return res, collectErr
	}

	if len(res.CollectedFiles) == 0 {
		if runCtx.Err() != nil {
			res.Seconds = time.Since(start).Seconds()
			return res, runCtx.Err()
		}
		if exitErr != nil && !mountTimedOut {
			snippet := strings.TrimSpace(procLog.String())
			if snippet != "" {
				res.Notes = append(res.Notes, fmt.Sprintf("memprocfs output: %s", snippet))
				res.Seconds = time.Since(start).Seconds()
				return res, fmt.Errorf("memprocfs exited without producing forensic artifacts (%w): %s", exitErr, snippet)
			}
			res.Seconds = time.Since(start).Seconds()
			return res, fmt.Errorf("memprocfs exited without producing forensic artifacts: %w", exitErr)
		}
		if mountTimedOut {
			res.Seconds = time.Since(start).Seconds()
			return res, fmt.Errorf("memprocfs did not produce forensic artifacts within %s", mountWait)
		}
	} else if exitErr != nil && !readyObserved {
		// Batch/export process exited non-zero after producing some artifacts.
		res.Notes = append(res.Notes, fmt.Sprintf("memprocfs exited with warning after producing artifacts: %v", exitErr))
	}

	res.Seconds = time.Since(start).Seconds()
	return res, nil
}

// resolveArtifactPath locates rel inside realSrcRoot using an exact-match fast
// path and a case-insensitive per-segment fallback, rejecting any symlink that
// escapes realSrcRoot.
func resolveArtifactPath(realSrcRoot, rel string) (resolvedPath string, rejectedReason string, found bool, err error) {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := realSrcRoot
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Sprintf("rejected invalid relative path: %s", rel), false, nil
		}

		exact := filepath.Join(cur, part)
		var next string
		if _, statErr := os.Lstat(exact); statErr == nil {
			next = exact
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return "", "", false, statErr
		} else {
			entries, readErr := os.ReadDir(cur)
			if readErr != nil {
				if errors.Is(readErr, os.ErrNotExist) || errors.Is(readErr, syscall.ENOTDIR) {
					return "", "", false, nil
				}
				return "", "", false, readErr
			}
			for _, e := range entries {
				if strings.EqualFold(e.Name(), part) {
					next = filepath.Join(cur, e.Name())
					break
				}
			}
			if next == "" {
				return "", "", false, nil
			}
		}

		linfo, lerr := os.Lstat(next)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return "", "", false, nil
			}
			return "", "", false, lerr
		}

		evalPath, evalErr := filepath.EvalSymlinks(next)
		if evalErr != nil {
			if linfo.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Sprintf("rejected broken symlink for %s", rel), false, nil
			}
			if errors.Is(evalErr, os.ErrNotExist) {
				return "", "", false, nil
			}
			return "", "", false, evalErr
		}

		if !isPathWithinRoot(realSrcRoot, evalPath) {
			return "", fmt.Sprintf("rejected symlink outside root for %s", rel), false, nil
		}

		if i < len(parts)-1 {
			dinfo, derr := os.Stat(evalPath)
			if derr != nil || !dinfo.IsDir() {
				return "", "", false, nil
			}
		}
		cur = evalPath
	}

	return cur, "", true, nil
}

func isPathWithinRoot(realRoot, target string) bool {
	rel, err := filepath.Rel(realRoot, target)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || filepath.IsAbs(rel) {
		return false
	}
	if strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return true
}

func copyBoundedArtifact(srcPath, dstPath, canonRel string, maxFileBytes int64) (copied bool, skipNote string, err error) {
	info, err := os.Stat(srcPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, fmt.Sprintf("missing artifact: %s", canonRel), nil
		}
		return false, "", err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Sprintf("skipped non-regular artifact: %s", canonRel), nil
	}
	if info.Size() > maxFileBytes {
		return false, fmt.Sprintf("skipped oversized artifact %s (%d bytes > %d byte limit)", canonRel, info.Size(), maxFileBytes), nil
	}

	in, err := os.Open(srcPath)
	if err != nil {
		return false, "", err
	}
	defer in.Close()

	finfo, err := in.Stat()
	if err != nil {
		return false, "", err
	}
	if !finfo.Mode().IsRegular() {
		return false, fmt.Sprintf("skipped non-regular artifact: %s", canonRel), nil
	}
	if finfo.Size() > maxFileBytes {
		return false, fmt.Sprintf("skipped oversized artifact %s (%d bytes > %d byte limit)", canonRel, finfo.Size(), maxFileBytes), nil
	}

	// Probe the first non-empty chunk before creating destination files so
	// empty artifacts never create stub files in outDir.
	lr := io.LimitReader(in, maxFileBytes+1)
	probeCap := int64(32 << 10)
	if maxFileBytes+1 < probeCap {
		probeCap = maxFileBytes + 1
	}
	probe := make([]byte, probeCap)

	var firstN int
	var readErr error
	for firstN == 0 && readErr == nil {
		firstN, readErr = lr.Read(probe)
	}
	if firstN == 0 {
		if errors.Is(readErr, io.EOF) {
			return false, fmt.Sprintf("skipped empty artifact: %s", canonRel), nil
		}
		return false, "", readErr
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return false, "", readErr
	}
	if int64(firstN) > maxFileBytes {
		return false, fmt.Sprintf("skipped oversized artifact %s (> %d byte limit)", canonRel, maxFileBytes), nil
	}

	dstDir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return false, "", err
	}

	tmp, err := os.CreateTemp(dstDir, ".memprocfs-copy-*")
	if err != nil {
		return false, "", err
	}
	tmpPath := tmp.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	written := int64(firstN)
	if _, err := tmp.Write(probe[:firstN]); err != nil {
		return false, "", err
	}

	if !errors.Is(readErr, io.EOF) {
		n, copyErr := io.Copy(tmp, lr)
		if copyErr != nil {
			return false, "", copyErr
		}
		written += n
	}

	if written > maxFileBytes {
		return false, fmt.Sprintf("skipped oversized artifact %s (> %d byte limit)", canonRel, maxFileBytes), nil
	}

	if err := tmp.Close(); err != nil {
		return false, "", err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return false, "", err
	}
	keepTmp = true
	return true, "", nil
}

func memProcFSReadySnapshot(mountDir string) (bool, string) {
	realRoot, err := filepath.EvalSymlinks(mountDir)
	if err != nil {
		return false, ""
	}
	ready := false
	for _, marker := range memProcFSReadyMarkers {
		p, rejected, found, err := resolveArtifactPath(realRoot, marker)
		if err != nil || rejected != "" || !found {
			continue
		}
		info, err := os.Stat(p)
		if err == nil && info.Mode().IsRegular() && info.Size() > 0 {
			ready = true
			break
		}
	}
	if !ready {
		return false, ""
	}

	var b strings.Builder
	for _, rel := range MemProcFSArtifacts {
		p, rejected, found, err := resolveArtifactPath(realRoot, rel)
		if err != nil || rejected != "" || !found {
			continue
		}
		info, err := os.Stat(p)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		fmt.Fprintf(&b, "%s:%d:%d;", rel, info.Size(), info.ModTime().UnixNano())
	}
	return true, b.String()
}

func stopMemProcFS(cmd *exec.Cmd, waitCh <-chan error) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}

	_ = signalProcessGroup(cmd, syscall.SIGINT)
	timer := time.NewTimer(memProcFSSIGINTGrace)
	defer timer.Stop()

	select {
	case err := <-waitCh:
		return err
	case <-timer.C:
	}

	_ = signalProcessGroup(cmd, syscall.SIGTERM)
	timer.Reset(memProcFSSIGTERMGrace)
	select {
	case err := <-waitCh:
		return err
	case <-timer.C:
	}

	_ = signalProcessGroup(cmd, syscall.SIGKILL)
	_ = cmd.Process.Kill()

	killTimer := time.NewTimer(2 * time.Second)
	defer killTimer.Stop()
	select {
	case err := <-waitCh:
		return err
	case <-killTimer.C:
		return errors.New("timed out waiting for memprocfs process to exit after SIGKILL")
	}
}

func signalProcessGroup(cmd *exec.Cmd, sig syscall.Signal) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	pid := cmd.Process.Pid
	if pid <= 0 {
		return nil
	}
	if err := syscall.Kill(-pid, sig); err == nil {
		return nil
	}
	return cmd.Process.Signal(sig)
}

func removeMountDir(mountDir string) error {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if err := os.RemoveAll(mountDir); err == nil {
			return nil
		} else {
			lastErr = err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return lastErr
}

type limitedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit <= 0 {
		return len(p), nil
	}
	remaining := l.limit - l.buf.Len()
	if remaining > 0 {
		if len(p) <= remaining {
			_, _ = l.buf.Write(p)
		} else {
			_, _ = l.buf.Write(p[:remaining])
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}
