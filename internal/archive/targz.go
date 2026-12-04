package archive

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// IsTarGzName reports whether name carries a standard gzip-compressed tar
// extension (.tar.gz or .tgz).
func IsTarGzName(name string) bool {
	lower := strings.ToLower(filepath.Base(strings.ReplaceAll(name, `\`, "/")))
	return strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz")
}

// IsTarName reports whether name carries an uncompressed tar archive extension
// (.tar).
func IsTarName(name string) bool {
	lower := strings.ToLower(filepath.Base(strings.ReplaceAll(name, `\`, "/")))
	return strings.HasSuffix(lower, ".tar")
}

// SniffTarGzFile reports whether path is a valid gzip-compressed tar archive
// (such as a UAC / CatScale Linux triage package). It checks gzip magic bytes
// and verifies that the decompressed stream opens as a readable tar header.
func SniffTarGzFile(path, name string) bool {
	if !IsTarGzName(name) && !IsTarGzName(path) {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var head [2]byte
	n, _ := f.ReadAt(head[:], 0)
	if n < 2 || head[0] != 0x1f || head[1] != 0x8b {
		return false
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, 1<<20))
	_, err = tr.Next()
	return err == nil
}

// SniffTarFile reports whether path is a valid uncompressed tar archive
// (common for UAC forensic collections). It rejects gzip/ZIP headers and
// verifies that the stream begins with a valid tar header checksum.
func SniffTarFile(path, name string) bool {
	if !IsTarName(name) && !IsTarName(path) {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var head [4]byte
	n, _ := f.ReadAt(head[:], 0)
	if n < 2 {
		return false
	}
	// Reject gzip or ZIP containers misnamed with a .tar suffix.
	if (head[0] == 0x1f && head[1] == 0x8b) || (n >= 4 && head[0] == 'P' && head[1] == 'K') {
		return false
	}
	tr := tar.NewReader(io.LimitReader(f, 1<<20))
	hdr, err := tr.Next()
	return err == nil && hdr != nil && hdr.Name != "" && hdr.Size >= 0
}

// ExtractTarGzFile safely extracts regular files and directories from a
// gzip-compressed tar archive (e.g. UAC uac-*.tar.gz) into destDir.
//
// Security invariants:
//   - Path traversal ("../") and absolute paths ("/...", "C:\...") fail closed
//     with ErrUnsafeEntry (after stripping harmless leading "./" prefixes).
//   - Non-regular entries (symlinks, hardlinks, devices, FIFOs) are NEVER
//     created on disk and are safely skipped so Linux OS triage packages
//     containing /etc/alternatives or systemd symlinks can be ingested cleanly
//     without leaving escaping symlinks in the evidence directory.
//   - Entry count, per-file byte limit, and total extracted byte limit are
//     strictly enforced against actual decompressed bytes.
//   - Extracted files are written with non-executable permissions (0o644).
func ExtractTarGzFile(tarGzPath, destDir string, limits Limits) (Result, error) {
	f, err := os.Open(tarGzPath)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidArchive, err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidArchive, err)
	}
	defer gz.Close()

	return extractTarReader(gz, destDir, limits)
}

// ExtractTarFile safely extracts regular files and directories from an
// uncompressed tar archive (e.g. UAC uac-*.tar) into destDir, enforcing the
// same traversal, symlink-skipping, non-executable permission, and byte/file
// limit invariants as ExtractTarGzFile.
func ExtractTarFile(tarPath, destDir string, limits Limits) (Result, error) {
	f, err := os.Open(tarPath)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidArchive, err)
	}
	defer f.Close()

	return extractTarReader(f, destDir, limits)
}

func extractTarReader(r io.Reader, destDir string, limits Limits) (Result, error) {
	destAbs, err := filepath.Abs(destDir)
	if err != nil {
		return Result{}, fmt.Errorf("resolving destination directory: %w", err)
	}

	tr := tar.NewReader(r)
	var res Result
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrInvalidArchive, err)
		}
		entries++
		if entries > limits.MaxFiles {
			return Result{}, fmt.Errorf("%w: archive contains more than %d entries", ErrLimitExceeded, limits.MaxFiles)
		}

		// Skip PAX global/extended metadata pseudo-headers.
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader ||
			hdr.Typeflag == tar.TypeGNULongName || hdr.Typeflag == tar.TypeGNULongLink {
			continue
		}

		name := strings.ReplaceAll(hdr.Name, `\`, "/")
		// Trim harmless leading "./" segments common in GNU tar archives.
		for strings.HasPrefix(name, "./") {
			name = strings.TrimPrefix(name, "./")
		}
		if name == "" || name == "." || name == "./" {
			continue
		}

		// Safely skip non-regular filesystem objects (symlinks, hardlinks,
		// char/block devices, FIFOs) without writing them to disk.
		switch hdr.Typeflag {
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			res.SkippedSymlinks++
			continue
		}

		target, err := safeJoin(destAbs, name)
		if err != nil {
			return Result{}, fmt.Errorf("%w: %s: %v", ErrUnsafeEntry, hdr.Name, err)
		}

		if hdr.Typeflag == tar.TypeDir || strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return Result{}, fmt.Errorf("creating directory %s: %w", hdr.Name, err)
			}
			continue
		}

		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}

		if hdr.Size < 0 || hdr.Size > limits.MaxFileBytes {
			return Result{}, fmt.Errorf("%w: %s: declared size %d exceeds per-file limit %d",
				ErrLimitExceeded, hdr.Name, hdr.Size, limits.MaxFileBytes)
		}

		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return Result{}, fmt.Errorf("creating parent directory for %s: %w", hdr.Name, err)
		}
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			return Result{}, fmt.Errorf("creating %s: %w", hdr.Name, err)
		}
		n, copyErr := io.Copy(out, io.LimitReader(tr, limits.MaxFileBytes+1))
		closeErr := out.Close()
		if copyErr != nil {
			return Result{}, fmt.Errorf("extracting %s: %w", hdr.Name, copyErr)
		}
		if closeErr != nil {
			return Result{}, fmt.Errorf("closing %s: %w", hdr.Name, closeErr)
		}
		if n > limits.MaxFileBytes {
			return Result{}, fmt.Errorf("%w: %s: decompressed size exceeds per-file limit %d",
				ErrLimitExceeded, hdr.Name, limits.MaxFileBytes)
		}
		res.TotalBytes += n
		if res.TotalBytes > limits.MaxTotalBytes {
			return Result{}, fmt.Errorf("%w: total extracted size exceeds limit %d bytes", ErrLimitExceeded, limits.MaxTotalBytes)
		}
		res.FilesExtracted++
	}
	return res, nil
}
