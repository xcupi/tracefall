package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"tracefall/internal/report"
)

var (
	// maxVerifyManifestBytes bounds manifest.json read into memory. A real
	// manifest is kilobytes; 16 MiB is generous while protecting memory.
	maxVerifyManifestBytes int64 = 16 << 20

	// maxVerifyStreamEntryBytes bounds bytes streamed through SHA-256 for any
	// single zip entry, preventing zip bombs while allowing multi-gigabyte
	// attachments such as cited-events.json to verify in O(1) memory.
	maxVerifyStreamEntryBytes int64 = 64 << 30
)

// verifyReportCmd implements `tracefall verify-report <bundle.zip>`.
//
// It needs no database and no server: whoever receives a report bundle
// can check it against its own manifest. Exit codes distinguish the three
// outcomes an examiner must never confuse:
//
//	0  every file matches the manifest
//	1  at least one file does not match, is missing, or is not listed
//	2  the check could not be performed (bad arguments, unreadable or
//	   corrupt input) -- explicitly NOT a pass
func verifyReportCmd(args []string, out io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(out, "usage: tracefall verify-report <report-bundle.zip>")
		return 2
	}
	manifest, digests, err := scanBundleDigests(args[0])
	if err != nil {
		fmt.Fprintln(out, "cannot verify:", err)
		return 2
	}
	if manifest == nil {
		fmt.Fprintf(out, "cannot verify: the bundle has no %s\n", report.ManifestName)
		return 2
	}
	mismatches, err := report.VerifyDigests(manifest, digests)
	if err != nil {
		fmt.Fprintln(out, "cannot verify:", err)
		return 2
	}
	if len(mismatches) > 0 {
		for _, m := range mismatches {
			fmt.Fprintf(out, "MISMATCH  %s: %s\n", m.Name, m.Reason)
		}
		fmt.Fprintln(out, "The bundle does NOT match its manifest.")
		return 1
	}
	fmt.Fprintf(out, "OK  %d file(s) match %s (SHA-256).\n", len(digests), report.ManifestName)
	fmt.Fprintln(out, "Note: a manifest shows the files are unchanged since it was made; it is not a signature.")
	return 0
}

// scanBundleDigests reads only manifest.json into RAM (bounded by
// maxVerifyManifestBytes) and streams every other zip entry through SHA-256
// with constant memory. Malformed or duplicate zip member names are rejected.
func scanBundleDigests(path string) (manifest []byte, digests map[string]string, err error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, nil, err
	}
	defer zr.Close()

	digests = make(map[string]string, len(zr.File))
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Name == "" || strings.ContainsAny(f.Name, `/\`) || strings.Contains(f.Name, "..") {
			return nil, nil, fmt.Errorf("unsafe bundle member name %q", f.Name)
		}
		if f.Name == report.ManifestName {
			if manifest != nil {
				return nil, nil, fmt.Errorf("duplicate bundle member %q", f.Name)
			}
			rc, err := f.Open()
			if err != nil {
				return nil, nil, fmt.Errorf("reading %s: %w", f.Name, err)
			}
			data, err := io.ReadAll(io.LimitReader(rc, maxVerifyManifestBytes+1))
			rc.Close()
			if err != nil {
				return nil, nil, fmt.Errorf("reading %s: %w", f.Name, err)
			}
			if int64(len(data)) > maxVerifyManifestBytes {
				return nil, nil, fmt.Errorf("%s is larger than the verifier will read", f.Name)
			}
			manifest = data
			continue
		}
		if _, exists := digests[f.Name]; exists {
			return nil, nil, fmt.Errorf("duplicate bundle member %q", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, nil, fmt.Errorf("reading %s: %w", f.Name, err)
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, io.LimitReader(rc, maxVerifyStreamEntryBytes+1))
		closeErr := rc.Close()
		if copyErr != nil {
			return nil, nil, fmt.Errorf("reading %s: %w", f.Name, copyErr)
		}
		if closeErr != nil {
			return nil, nil, fmt.Errorf("closing %s: %w", f.Name, closeErr)
		}
		if n > maxVerifyStreamEntryBytes {
			return nil, nil, fmt.Errorf("%s is larger than the verifier will read", f.Name)
		}
		digests[f.Name] = hex.EncodeToString(h.Sum(nil))
	}
	return manifest, digests, nil
}
