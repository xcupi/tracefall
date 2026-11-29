//go:build linux

package usnjrnl_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/usnjrnl"
)

// Explicit opt-in validation harness: reads only already-exported local sparse
// streams. It never opens an image, imports a database, or contacts an IOC.
//
// TRACEFALL_REAL_USN_ROOT holds one directory per export, TRACEFALL_REAL_USN_HOSTS
// names those directories (comma-separated) and TRACEFALL_REAL_USN_OUTPUT is
// where the JSONL evidence is written.
func TestSparseUSNRealLocalExports(t *testing.T) {
	root, out := os.Getenv("TRACEFALL_REAL_USN_ROOT"), os.Getenv("TRACEFALL_REAL_USN_OUTPUT")
	var hosts []string
	for _, h := range strings.Split(os.Getenv("TRACEFALL_REAL_USN_HOSTS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if root == "" || out == "" || len(hosts) == 0 {
		t.Skip("TRACEFALL_REAL_USN_ROOT, TRACEFALL_REAL_USN_OUTPUT and TRACEFALL_REAL_USN_HOSTS not set")
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		t.Fatal(err)
	}
	for _, host := range hosts {
		t.Run(host, func(t *testing.T) {
			manifest := filepath.Join(root, host, "manifest.jsonl")
			data, err := os.ReadFile(manifest)
			if err != nil {
				t.Fatal(err)
			}
			var entry struct {
				Stream string     `json:"stream"`
				Output string     `json:"output"`
				Size   int64      `json:"size"`
				Ranges [][2]int64 `json:"allocated_ranges"`
				Hash   string     `json:"extent_bytes_sha256"`
			}
			found := false
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				if err = json.Unmarshal([]byte(line), &entry); err != nil {
					t.Fatal(err)
				}
				if entry.Stream == "$J" {
					found = true
					break
				}
			}
			if !found || filepath.Base(entry.Output) != entry.Output {
				t.Fatal("missing/unsafe $J manifest output")
			}
			source := filepath.Join(root, host, entry.Output)
			f, err := os.Open(source)
			if err != nil {
				t.Fatal(err)
			}
			st, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if st.Size() != entry.Size {
				t.Fatal("source size differs from manifest")
			}
			hash := sha256.New()
			for _, r := range entry.Ranges {
				if r[0] < 0 || r[1] < r[0] || r[1] > entry.Size {
					t.Fatal("invalid manifest extent")
				}
				if _, err = io.Copy(hash, io.NewSectionReader(f, r[0], r[1]-r[0])); err != nil {
					t.Fatal(err)
				}
			}
			f.Close()
			actualHash := hex.EncodeToString(hash.Sum(nil))
			if actualHash != entry.Hash {
				t.Fatal("extent hash differs from native export manifest")
			}
			eventsPath := filepath.Join(out, host+"-events.jsonl")
			events, err := os.OpenFile(eventsPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				t.Fatal(err)
			}
			hitsPath := filepath.Join(out, host+"-filename-ioc-hits.jsonl")
			hits, err := os.OpenFile(hitsPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				events.Close()
				t.Fatal(err)
			}
			ew, hw := bufio.NewWriterSize(events, 1<<20), bufio.NewWriterSize(hits, 1<<20)
			enc, henc := json.NewEncoder(ew), json.NewEncoder(hw)
			// Illustrative basenames: this repository publishes no real
			// filenames from an investigation. A name hit is a pivot only; no
			// path, execution, identity, or maliciousness is inferred from it.
			names := []string{"sample1.dat", "netcfg.cfg", "runner1.exe", "sample2.dat", "config3.cfg", "tool1.exe", "run.bat"}
			counts := map[string]int{}
			for _, name := range names {
				counts[name] = 0
			}
			count := 0
			var first, last time.Time
			p := usnjrnl.New()
			p.EnableSparse = true
			started := time.Now()
			cov, scanErr := p.ParseStream(context.Background(), source, parsers.ParseContext{}, func(batch parsers.ParseResult) error {
				for i, e := range batch.Events {
					row := map[string]any{"export_host": host, "event": e, "raw": batch.Raw[i]}
					if err := enc.Encode(row); err != nil {
						return err
					}
					count++
					if first.IsZero() || e.Timestamp.Before(first) {
						first = e.Timestamp
					}
					if last.IsZero() || e.Timestamp.After(last) {
						last = e.Timestamp
					}
					name := strings.ToLower(e.FilePath)
					if _, ok := counts[name]; ok {
						counts[name]++
						if err := henc.Encode(row); err != nil {
							return err
						}
					}
				}
				return nil
			})
			for _, err := range []error{ew.Flush(), hw.Flush(), events.Close(), hits.Close()} {
				if err != nil {
					t.Fatal(err)
				}
			}
			errText := ""
			if scanErr != nil {
				errText = scanErr.Error()
			}
			summary := map[string]any{"host": host, "manifest": manifest, "source": source, "logical_bytes": entry.Size, "native_allocated_ranges": entry.Ranges, "extent_sha256_verified": actualHash, "events_jsonl": eventsPath, "filename_ioc_hits_jsonl": hitsPath, "emitted_jsonl_records": count, "first_timestamp_utc": first, "last_timestamp_utc": last, "elapsed_seconds": time.Since(started).Seconds(), "scan_error": errText, "coverage": cov, "filename_exact_case_insensitive_hits": counts, "name_list_source": "illustrative fixture names; a hit is a pivot, not proof of execution or maliciousness", "whole_image_verification": "not performed"}
			b, err := json.MarshalIndent(summary, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			summaryPath := filepath.Join(out, host+"-summary.json")
			if err = os.WriteFile(summaryPath, append(b, '\n'), 0600); err != nil {
				t.Fatal(err)
			}
			t.Logf("%s", b)
			if scanErr != nil {
				t.Fatalf("strict sparse stream did not reach complete EOF: %v (partial outputs retained)", scanErr)
			}
			if cov.Mapped != count {
				t.Fatal(fmt.Sprintf("JSONL count=%d coverage mapped=%d", count, cov.Mapped))
			}
		})
	}
}
