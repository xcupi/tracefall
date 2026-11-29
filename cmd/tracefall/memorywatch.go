package main

// tracefall memory-watch: client for the durable memory-image watch endpoint.
//
// A watch answers "when this 4.4 TB image finishes being written, verify its
// hash and analyse it" without keeping a shell open. The state lives on the
// server, so this command only has to POST once; the server survives reboots
// and resumes on its own. Use --watch-id to inspect one later, --cancel to
// stop it, --list to see a case's watches.
//
// It talks HTTP to a running Tracefall server. It sends the X-Tracefall-Client
// header every state-changing API request requires.

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const memoryWatchClientHeader = "cli"

func memoryWatchCmd(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("memory-watch", flag.ContinueOnError)
	fs.SetOutput(stdout)
	server := fs.String("server", "http://127.0.0.1:8080", "Tracefall server base URL")
	caseID := fs.String("case", "", "case ID the image belongs to")
	path := fs.String("path", "", "memory image path on the server")
	expectedSHA256 := fs.String("expected-sha256", "", "expected SHA-256 of the whole image (hex)")
	expectedMD5 := fs.String("expected-md5", "", "expected MD5 of the whole image (hex)")
	expectedSHA1 := fs.String("expected-sha1", "", "expected SHA-1 of the whole image (hex)")
	stableMinutes := fs.Int("stable-minutes", 30, "how long size, mtime and allocated blocks must be unchanged (minutes)")
	autoAnalyze := fs.Bool("auto-analyze", true, "import and analyse automatically once hashing finishes")
	analyzeOnMismatch := fs.Bool("analyze-on-mismatch", false, "analyse even when the hash does not match, labelling every result")
	watchID := fs.String("watch-id", "", "inspect (or cancel) this watch instead of creating one")
	cancel := fs.Bool("cancel", false, "cancel the watch named by --watch-id")
	list := fs.Bool("list", false, "list the case's watches")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	base := strings.TrimRight(strings.TrimSpace(*server), "/")
	if base == "" {
		fmt.Fprintln(stdout, "memory-watch: --server is required")
		return 2
	}
	if *list {
		if *caseID == "" {
			fmt.Fprintln(stdout, "memory-watch: --list needs --case")
			return 2
		}
		return memoryWatchRequest(stdout, http.MethodGet, base+"/api/cases/"+url.PathEscape(*caseID)+"/memory-watch", nil)
	}
	if *watchID != "" {
		if *caseID == "" {
			fmt.Fprintln(stdout, "memory-watch: --watch-id needs --case")
			return 2
		}
		endpoint := base + "/api/cases/" + url.PathEscape(*caseID) + "/memory-watch/" + url.PathEscape(*watchID)
		if *cancel {
			return memoryWatchRequest(stdout, http.MethodDelete, endpoint, nil)
		}
		return memoryWatchRequest(stdout, http.MethodGet, endpoint, nil)
	}
	if *caseID == "" || strings.TrimSpace(*path) == "" {
		fmt.Fprintln(stdout, "memory-watch: --case and --path are required to create a watch")
		return 2
	}
	body := map[string]any{
		"path":                *path,
		"expected_sha256":     *expectedSHA256,
		"expected_md5":        *expectedMD5,
		"expected_sha1":       *expectedSHA1,
		"stable_minutes":      *stableMinutes,
		"auto_analyze":        *autoAnalyze,
		"analyze_on_mismatch": *analyzeOnMismatch,
	}
	return memoryWatchRequest(stdout, http.MethodPost, base+"/api/cases/"+url.PathEscape(*caseID)+"/memory-watch", body)
}

func memoryWatchRequest(stdout io.Writer, method, endpoint string, body any) int {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			fmt.Fprintln(stdout, "memory-watch:", err)
			return 2
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, endpoint, reader)
	if err != nil {
		fmt.Fprintln(stdout, "memory-watch:", err)
		return 2
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tracefall-Client", memoryWatchClientHeader)

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(stdout, "memory-watch:", err)
		return 1
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fmt.Fprintf(stdout, "memory-watch: server answered %s: %s\n", resp.Status, strings.TrimSpace(string(raw)))
		return 1
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err != nil {
		_, _ = stdout.Write(raw)
		fmt.Fprintln(stdout)
		return 0
	}
	_, _ = stdout.Write(pretty.Bytes())
	fmt.Fprintln(stdout)
	return 0
}
