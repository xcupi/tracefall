package memory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestResolveMemProcFSBin(t *testing.T) {
	t.Run("unset returns false", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		got, ok := ResolveMemProcFSBin(MemProcFSConfig{})
		if ok || got != "" {
			t.Fatalf("ResolveMemProcFSBin(unset) = (%q, %v), want (\"\", false)", got, ok)
		}
	})

	t.Run("nonexistent returns false", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		got, ok := ResolveMemProcFSBin(MemProcFSConfig{Binary: missing})
		if ok || got != "" {
			t.Fatalf("ResolveMemProcFSBin(nonexistent) = (%q, %v), want (\"\", false)", got, ok)
		}
	})

	t.Run("directory returns false", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		dir := t.TempDir()
		got, ok := ResolveMemProcFSBin(MemProcFSConfig{Binary: dir})
		if ok || got != "" {
			t.Fatalf("ResolveMemProcFSBin(dir) = (%q, %v), want (\"\", false)", got, ok)
		}
	})

	t.Run("non-executable file returns false", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		nonExec := filepath.Join(t.TempDir(), "memprocfs-nonexec")
		if err := os.WriteFile(nonExec, []byte("#!/bin/sh\nexit 0\n"), 0o644); err != nil {
			t.Fatalf("write non-exec stub: %v", err)
		}
		got, ok := ResolveMemProcFSBin(MemProcFSConfig{Binary: nonExec})
		if ok || got != "" {
			t.Fatalf("ResolveMemProcFSBin(non-exec) = (%q, %v), want (\"\", false)", got, ok)
		}
	})

	t.Run("executable stub via config returns true", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		stub := writeExecutableStub(t, "memprocfs-stub", "#!/bin/sh\nexit 0\n")
		got, ok := ResolveMemProcFSBin(MemProcFSConfig{Binary: stub})
		if !ok || got != filepath.Clean(stub) {
			t.Fatalf("ResolveMemProcFSBin(cfg.Binary) = (%q, %v), want (%q, true)", got, ok, filepath.Clean(stub))
		}
	})

	t.Run("executable stub via env var returns true", func(t *testing.T) {
		stub := writeExecutableStub(t, "memprocfs-env-stub", "#!/bin/sh\nexit 0\n")
		t.Setenv(EnvMemProcFSBin, stub)
		got, ok := ResolveMemProcFSBin(MemProcFSConfig{})
		if !ok || got != filepath.Clean(stub) {
			t.Fatalf("ResolveMemProcFSBin(env) = (%q, %v), want (%q, true)", got, ok, filepath.Clean(stub))
		}
	})

	t.Run("cfg.Binary takes precedence over env var", func(t *testing.T) {
		envStub := writeExecutableStub(t, "memprocfs-env", "#!/bin/sh\nexit 0\n")
		cfgStub := writeExecutableStub(t, "memprocfs-cfg", "#!/bin/sh\nexit 0\n")
		t.Setenv(EnvMemProcFSBin, envStub)
		got, ok := ResolveMemProcFSBin(MemProcFSConfig{Binary: cfgStub})
		if !ok || got != filepath.Clean(cfgStub) {
			t.Fatalf("ResolveMemProcFSBin(precedence) = (%q, %v), want (%q, true)", got, ok, filepath.Clean(cfgStub))
		}
	})
}

func TestShouldPreferDualEngine(t *testing.T) {
	stub := writeExecutableStub(t, "memprocfs-dual-stub", "#!/bin/sh\nexit 0\n")

	t.Run("below 64 GiB returns false even with binary", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, stub)
		if ShouldPreferDualEngine(tierHybridMinBytes-1, MemProcFSConfig{}) {
			t.Fatal("ShouldPreferDualEngine(<64GiB) = true, want false")
		}
		if ShouldPreferDualEngine(16<<30, MemProcFSConfig{Binary: stub}) {
			t.Fatal("ShouldPreferDualEngine(16GiB) = true, want false")
		}
	})

	t.Run("at or above 64 GiB without binary returns false", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		if ShouldPreferDualEngine(tierHybridMinBytes, MemProcFSConfig{}) {
			t.Fatal("ShouldPreferDualEngine(64GiB, no bin) = true, want false")
		}
		if ShouldPreferDualEngine(256<<30, MemProcFSConfig{}) {
			t.Fatal("ShouldPreferDualEngine(256GiB, no bin) = true, want false")
		}
	})

	t.Run("at or above 64 GiB with binary returns true", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		if !ShouldPreferDualEngine(tierHybridMinBytes, MemProcFSConfig{Binary: stub}) {
			t.Fatal("ShouldPreferDualEngine(64GiB, bin) = false, want true")
		}
		t.Setenv(EnvMemProcFSBin, stub)
		if !ShouldPreferDualEngine(128<<30, MemProcFSConfig{}) {
			t.Fatal("ShouldPreferDualEngine(128GiB, env bin) = false, want true")
		}
	})
}

func TestMemProcFSCollectFromDir(t *testing.T) {
	t.Run("copies present artifacts skips missing empty and oversized", func(t *testing.T) {
		src := t.TempDir()
		out := t.TempDir()

		findevilContent := "PID,Process,Type,Address\n4120,lab_agent.exe,PE_INJECT,0x000001a000000000\n"
		processContent := "PID,PPID,Name,User\n4,0,System,SYSTEM\n4120,912,lab_agent.exe,LAB\\analyst\n"
		oversizedContent := strings.Repeat("A", 1024)

		mustWriteFile(t, filepath.Join(src, "forensic", "findevil", "findevil.txt"), findevilContent)
		mustWriteFile(t, filepath.Join(src, "forensic", "csv", "process.csv"), processContent)
		// Empty file should be skipped without creating output.
		mustWriteFile(t, filepath.Join(src, "forensic", "csv", "net.csv"), "")
		// Oversized file should be rejected cleanly.
		mustWriteFile(t, filepath.Join(src, "forensic", "csv", "services.csv"), oversizedContent)
		// timeline_all.csv intentionally omitted (missing).

		collected, notes, err := CollectMemProcFSFromDir(src, out, 256)
		if err != nil {
			t.Fatalf("CollectMemProcFSFromDir returned unexpected error: %v", err)
		}

		wantCollected := []string{
			"forensic/findevil/findevil.txt",
			"forensic/csv/process.csv",
		}
		if !slices.Equal(collected, wantCollected) {
			t.Fatalf("collected = %v, want %v", collected, wantCollected)
		}

		gotFindevil, err := os.ReadFile(filepath.Join(out, "forensic", "findevil", "findevil.txt"))
		if err != nil {
			t.Fatalf("read copied findevil.txt: %v", err)
		}
		if string(gotFindevil) != findevilContent {
			t.Fatalf("copied findevil.txt mismatch: got %q, want %q", string(gotFindevil), findevilContent)
		}

		if _, err := os.Stat(filepath.Join(out, "forensic", "csv", "net.csv")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("empty net.csv should not be copied into outDir, stat err = %v", err)
		}
		if _, err := os.Stat(filepath.Join(out, "forensic", "csv", "services.csv")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("oversized services.csv should not be copied into outDir, stat err = %v", err)
		}

		joinedNotes := strings.Join(notes, "\n")
		if !strings.Contains(joinedNotes, "empty") || !strings.Contains(joinedNotes, "forensic/csv/net.csv") {
			t.Errorf("expected empty-artifact note for net.csv, got notes: %v", notes)
		}
		if !strings.Contains(joinedNotes, "oversized") || !strings.Contains(joinedNotes, "forensic/csv/services.csv") {
			t.Errorf("expected oversized-artifact note for services.csv, got notes: %v", notes)
		}
		if !strings.Contains(joinedNotes, "missing") || !strings.Contains(joinedNotes, "forensic/csv/timeline_all.csv") {
			t.Errorf("expected missing-artifact note for timeline_all.csv, got notes: %v", notes)
		}
	})

	t.Run("case-insensitive fallback and symlink escape rejection", func(t *testing.T) {
		src := t.TempDir()
		outside := t.TempDir()
		out := t.TempDir()

		// Case-varied path inside srcRoot.
		mustWriteFile(t, filepath.Join(src, "Forensic", "FindEvil", "FINDEVIL.TXT"), "synthetic findevil hit\n")

		// Secret file outside srcRoot referenced by a symlink inside srcRoot.
		secretFile := filepath.Join(outside, "outside-secret.csv")
		mustWriteFile(t, secretFile, "should-never-be-copied\n")
		csvDir := filepath.Join(src, "Forensic", "CSV")
		if err := os.MkdirAll(csvDir, 0o755); err != nil {
			t.Fatalf("mkdir csvDir: %v", err)
		}
		if err := os.Symlink(secretFile, filepath.Join(csvDir, "process.csv")); err != nil {
			t.Fatalf("symlink process.csv: %v", err)
		}

		collected, notes, err := CollectMemProcFSFromDir(src, out, DefaultMemProcFSMaxArtifactBytes)
		if err != nil {
			t.Fatalf("CollectMemProcFSFromDir error: %v", err)
		}

		wantCollected := []string{"forensic/findevil/findevil.txt"}
		if !slices.Equal(collected, wantCollected) {
			t.Fatalf("collected = %v, want %v", collected, wantCollected)
		}

		if _, err := os.Stat(filepath.Join(out, "forensic", "csv", "process.csv")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("escaped symlink process.csv must not be copied, stat err = %v", err)
		}

		joinedNotes := strings.Join(notes, "\n")
		if !strings.Contains(joinedNotes, "symlink outside root") {
			t.Errorf("expected symlink rejection note, got notes: %v", notes)
		}
	})
}

func TestMemProcFSRunTriage(t *testing.T) {
	t.Run("gracefully skips when binary unset", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		imgDir := t.TempDir()
		imgPath := filepath.Join(imgDir, "synthetic-host.raw")
		mustWriteFile(t, imgPath, "SYNTHETIC_MEMORY_IMAGE_HEADER_0001")
		outDir := t.TempDir()

		res, err := RunMemProcFSTriage(context.Background(), MemProcFSConfig{}, imgPath, outDir)
		if err != nil {
			t.Fatalf("RunMemProcFSTriage(unset) returned error: %v", err)
		}
		if res.Available {
			t.Fatalf("res.Available = true, want false")
		}
		if res.SkippedReason == "" {
			t.Fatalf("res.SkippedReason is empty, want explanatory reason")
		}
		if len(res.CollectedFiles) != 0 {
			t.Fatalf("res.CollectedFiles = %v, want empty", res.CollectedFiles)
		}
	})

	t.Run("rejects nonexistent image", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		_, err := RunMemProcFSTriage(context.Background(), MemProcFSConfig{}, filepath.Join(t.TempDir(), "missing.raw"), t.TempDir())
		if err == nil {
			t.Fatal("RunMemProcFSTriage(missing image) = nil error, want error")
		}
	})

	t.Run("mount-mode synthetic stub collects artifacts shuts down cleanly and preserves read-only image", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		imgDir := t.TempDir()
		imgPath := filepath.Join(imgDir, "workstation-lab-01.raw")
		imgPayload := bytes.Repeat([]byte("SYNTHETIC-MEM-PAGE-"), 512)
		if err := os.WriteFile(imgPath, imgPayload, 0o444); err != nil {
			t.Fatalf("write synthetic image: %v", err)
		}
		beforeSum := sha256.Sum256(imgPayload)
		beforeInfo, err := os.Stat(imgPath)
		if err != nil {
			t.Fatalf("stat synthetic image: %v", err)
		}

		signalLog := filepath.Join(t.TempDir(), "signal.log")
		argsLog := filepath.Join(t.TempDir(), "args.log")

		stubScript := `#!/usr/bin/env bash
set -euo pipefail

MOUNT_DIR=""
DEVICE_PATH=""
FORENSIC_VAL=""
printf '%s\n' "$@" > "` + argsLog + `"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -mount)
      MOUNT_DIR="$2"
      shift 2
      ;;
    -device)
      DEVICE_PATH="$2"
      shift 2
      ;;
    -forensic)
      FORENSIC_VAL="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done

if [[ -z "$MOUNT_DIR" || -z "$DEVICE_PATH" || "$FORENSIC_VAL" != "1" ]]; then
  echo "missing required memprocfs arguments" >&2
  exit 2
fi

mkdir -p "$MOUNT_DIR/forensic/findevil" "$MOUNT_DIR/forensic/csv"

cat > "$MOUNT_DIR/forensic/findevil/findevil.txt" <<'EOF'
PID,Process,Type,Address,Description
2404,lab_beacon.exe,PRIVATE_RX,0x000001b400000000,Unbacked executable memory region
EOF

cat > "$MOUNT_DIR/forensic/csv/process.csv" <<'EOF'
PID,PPID,Name,Path,User
4,0,System,,NT AUTHORITY\SYSTEM
912,540,services.exe,C:\Windows\System32\services.exe,NT AUTHORITY\SYSTEM
2404,912,lab_beacon.exe,C:\Users\Public\lab_beacon.exe,LAB\testuser
EOF

cat > "$MOUNT_DIR/forensic/csv/net.csv" <<'EOF'
PID,Process,Proto,LocalAddr,LocalPort,RemoteAddr,RemotePort,State
2404,lab_beacon.exe,TCP,192.0.2.15,49812,198.51.100.44,443,ESTABLISHED
912,services.exe,TCP,192.0.2.15,445,203.0.113.10,51200,LISTEN
EOF

cat > "$MOUNT_DIR/forensic/csv/services.csv" <<'EOF'
Ordinal,Name,DisplayName,PID,ImagePath,State
1,SyntheticDiagSvc,Synthetic Diagnostic Service,2404,C:\Users\Public\lab_beacon.exe,RUNNING
EOF

on_stop() {
  echo "graceful-stop" > "` + signalLog + `"
  exit 0
}
trap on_stop INT TERM

while true; do
  sleep 0.1
done
`
		stubBin := writeExecutableStub(t, "fake-memprocfs", stubScript)
		outDir := filepath.Join(t.TempDir(), "memprocfs-out")

		cfg := MemProcFSConfig{
			Binary:    stubBin,
			Timeout:   15 * time.Second,
			MountWait: 5 * time.Second,
			ExtraArgs: []string{"-v", "synthetic;no-shell-interp"},
		}

		res, err := RunMemProcFSTriage(context.Background(), cfg, imgPath, outDir)
		if err != nil {
			t.Fatalf("RunMemProcFSTriage returned error: %v", err)
		}
		if !res.Available {
			t.Fatalf("res.Available = false, want true")
		}
		if res.Binary != stubBin {
			t.Fatalf("res.Binary = %q, want %q", res.Binary, stubBin)
		}
		if res.OutputDir != outDir {
			t.Fatalf("res.OutputDir = %q, want %q", res.OutputDir, outDir)
		}

		wantCollected := []string{
			"forensic/findevil/findevil.txt",
			"forensic/csv/process.csv",
			"forensic/csv/net.csv",
			"forensic/csv/services.csv",
		}
		if !slices.Equal(res.CollectedFiles, wantCollected) {
			t.Fatalf("res.CollectedFiles = %v, want %v (notes: %v)", res.CollectedFiles, wantCollected, res.Notes)
		}

		netBytes, err := os.ReadFile(filepath.Join(outDir, "forensic", "csv", "net.csv"))
		if err != nil {
			t.Fatalf("read collected net.csv: %v", err)
		}
		if !strings.Contains(string(netBytes), "198.51.100.44") {
			t.Fatalf("collected net.csv missing expected RFC 5737 peer IP: %s", string(netBytes))
		}

		// Verify graceful shutdown signal was handled by the stub.
		sigBytes, err := os.ReadFile(signalLog)
		if err != nil {
			t.Fatalf("read signal log (stub did not exit via SIGINT/SIGTERM): %v", err)
		}
		if strings.TrimSpace(string(sigBytes)) != "graceful-stop" {
			t.Fatalf("signal log = %q, want graceful-stop", string(sigBytes))
		}

		// Verify ExtraArgs were passed verbatim (no shell splitting on ';').
		argsBytes, err := os.ReadFile(argsLog)
		if err != nil {
			t.Fatalf("read args log: %v", err)
		}
		if !strings.Contains(string(argsBytes), "synthetic;no-shell-interp") {
			t.Fatalf("args log missing verbatim ExtraArgs value: %s", string(argsBytes))
		}

		// Verify read-only evidence preservation: image unchanged and nothing written beside it.
		afterBytes, err := os.ReadFile(imgPath)
		if err != nil {
			t.Fatalf("read synthetic image after triage: %v", err)
		}
		afterSum := sha256.Sum256(afterBytes)
		if afterSum != beforeSum {
			t.Fatal("synthetic memory image contents were modified")
		}
		afterInfo, err := os.Stat(imgPath)
		if err != nil {
			t.Fatalf("stat synthetic image after triage: %v", err)
		}
		if !afterInfo.ModTime().Equal(beforeInfo.ModTime()) || afterInfo.Size() != beforeInfo.Size() {
			t.Fatalf("synthetic image metadata changed: before=(%d,%v) after=(%d,%v)",
				beforeInfo.Size(), beforeInfo.ModTime(), afterInfo.Size(), afterInfo.ModTime())
		}
		entries, err := os.ReadDir(imgDir)
		if err != nil {
			t.Fatalf("readdir imgDir: %v", err)
		}
		if len(entries) != 1 || entries[0].Name() != "workstation-lab-01.raw" {
			t.Fatalf("unexpected files written beside evidence image: %v", entries)
		}
	})

	t.Run("batch-mode stub exiting cleanly collects artifacts immediately", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		imgPath := filepath.Join(t.TempDir(), "server-lab-02.raw")
		mustWriteFile(t, imgPath, "SYNTHETIC_BATCH_IMAGE")

		stubScript := `#!/usr/bin/env bash
set -euo pipefail
MOUNT_DIR=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == "-mount" ]]; then
    MOUNT_DIR="$2"
    shift 2
  else
    shift
  fi
done
mkdir -p "$MOUNT_DIR/forensic/csv"
printf 'PID,PPID,Name\n100,4,lab_batch.exe\n' > "$MOUNT_DIR/forensic/csv/process.csv"
exit 0
`
		stubBin := writeExecutableStub(t, "fake-memprocfs-batch", stubScript)
		outDir := filepath.Join(t.TempDir(), "batch-out")

		res, err := RunMemProcFSTriage(context.Background(), MemProcFSConfig{
			Binary:    stubBin,
			MountWait: 5 * time.Second,
		}, imgPath, outDir)
		if err != nil {
			t.Fatalf("RunMemProcFSTriage(batch) error: %v", err)
		}
		want := []string{"forensic/csv/process.csv"}
		if !slices.Equal(res.CollectedFiles, want) {
			t.Fatalf("CollectedFiles = %v, want %v", res.CollectedFiles, want)
		}
	})

	t.Run("context cancellation terminates stub cleanly", func(t *testing.T) {
		t.Setenv(EnvMemProcFSBin, "")
		imgPath := filepath.Join(t.TempDir(), "cancel-lab-03.raw")
		mustWriteFile(t, imgPath, "SYNTHETIC_CANCEL_IMAGE")

		stubScript := `#!/usr/bin/env bash
trap 'exit 0' INT TERM
while true; do
  sleep 0.1
done
`
		stubBin := writeExecutableStub(t, "fake-memprocfs-hang", stubScript)

		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()

		_, err := RunMemProcFSTriage(ctx, MemProcFSConfig{
			Binary:    stubBin,
			MountWait: 5 * time.Second,
		}, imgPath, filepath.Join(t.TempDir(), "cancel-out"))
		if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context cancellation error, got: %v", err)
		}
	})
}

func writeExecutableStub(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write stub %s: %v", name, err)
	}
	return path
}

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
