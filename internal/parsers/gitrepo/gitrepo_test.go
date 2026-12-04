package gitrepo

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func writeLooseObject(t *testing.T, dir, objType string, payload []byte) (absPath, evPath, objSHA string) {
	t.Helper()
	raw := append([]byte(fmt.Sprintf("%s %d\x00", objType, len(payload))), payload...)
	sum := sha1.Sum(raw)
	objSHA = hex.EncodeToString(sum[:])

	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	rel := filepath.Join("Users", "alice", "dev", "app", ".git", "objects", objSHA[:2], objSHA[2:])
	absPath = filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(absPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(absPath, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	evPath = filepath.ToSlash(rel)
	return absPath, evPath, objSHA
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()
	if p.Name() != "gitrepo@1" || p.ArtifactType() != model.ArtifactGitRepository {
		t.Fatalf("unexpected identity: name=%q type=%q", p.Name(), p.ArtifactType())
	}

	validHex38 := strings.Repeat("a", 38)
	detectCases := []struct {
		path string
		want bool
	}{
		{"Users/alice/repo/.git/objects/ab/" + validHex38, true},
		{`Users\alice\repo\.git\objects\CD\` + strings.ToUpper(validHex38), true},
		{".git/objects/0f/" + validHex38, true},
		{"Users/alice/repo/.git/logs/HEAD", true},
		{`Users\alice\repo\.git\logs\head`, true},
		{".git/logs/HEAD", true},
		{"Users/alice/repo/.git/objects/pack/pack-1234.pack", false},
		{"Users/alice/repo/.git/objects/info/packs", false},
		{"Users/alice/repo/.git/objects/zz/" + validHex38, false},
		{"Users/alice/repo/.git/objects/ab/short", false},
		{"Users/alice/repo/.git/HEAD", false},
		{"Users/alice/repo/src/main.go", false},
	}
	for _, tc := range detectCases {
		if got := p.Detect(tc.path); got != tc.want {
			t.Errorf("Detect(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}

	reflogSample := strings.Repeat("0", 40) + " " + strings.Repeat("1", 40) + " Alice <alice@example.org> 1700000000 +0000\tcommit (initial): init\n"
	confirmCases := []struct {
		name   string
		header []byte
		want   bool
	}{
		{"zlib_01", []byte{0x78, 0x01, 0x00, 0x00}, true},
		{"zlib_5e", []byte{0x78, 0x5e, 0x00, 0x00}, true},
		{"zlib_9c", []byte{0x78, 0x9c, 0x00, 0x00}, true},
		{"zlib_da", []byte{0x78, 0xda, 0x00, 0x00}, true},
		{"reflog", []byte(reflogSample), true},
		{"zlib_invalid_flg", []byte{0x78, 0x02, 0x00, 0x00}, false},
		{"plain_text", []byte("package main\nfunc main() {}\n"), false},
		{"empty", nil, false},
	}
	for _, tc := range confirmCases {
		if got := p.ConfirmContent(tc.header); got != tc.want {
			t.Errorf("ConfirmContent(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseBlobSecretsAndRedaction(t *testing.T) {
	dir := t.TempDir()
	// Synthetic enterprise test secrets (100% generic, non-real).
	snowflakeB64 := base64.RawStdEncoding.EncodeToString([]byte("123456789012345678"))
	discordToken := snowflakeB64 + ".AbCdEf." + "GhIjKlMnOpQrStUvWxYz0123456789abc"
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	// Make a non-placeholder synthetic AWS key so it is not filtered by "example":
	awsKey = "AKIA" + "9X8Y7Z6W5V4U3T2S"
	ghPAT := "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	slackTok := "xoxb-" + "123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx"
	b64Cred := base64.StdEncoding.EncodeToString([]byte("svc_acct:Sup3rS3cr3tP4ss!"))
	b64JSON := base64.StdEncoding.EncodeToString([]byte(`{"scope":"admin","key":"9f8e7d6c"}`))

	blobContent := strings.Join([]string{
		`{`,
		`  "bot_token": "` + discordToken + `",`,
		`  "aws_access": "` + awsKey + `",`,
		`  "github": "` + ghPAT + `",`,
		`  "slack": "` + slackTok + `",`,
		`  "api_key": "` + b64Cred + `",`,
		`  "token": "` + b64JSON + `"`,
		`}`,
		`-----BEGIN RSA PRIVATE KEY-----`,
		`MIIEowIBAAKCAQEAtestkeymaterial`,
		`-----END RSA PRIVATE KEY-----`,
	}, "\n")

	abs, evPath, sha := writeLooseObject(t, dir, "blob", []byte(blobContent))
	res, err := New().ParseWithContext(abs, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 7 {
		t.Fatalf("got %d events, want 7 (deduplicated): %+v", len(res.Events), res.Events)
	}

	kinds := map[string]model.Event{}
	for _, ev := range res.Events {
		if ev.EventType != model.EventGitSecret || ev.ArtifactType != model.ArtifactGitRepository {
			t.Fatalf("unexpected event types: %+v", ev)
		}
		if ev.User != "alice" || ev.Extra["git_object_sha"] != sha || ev.Extra["git_object_type"] != "blob" {
			t.Fatalf("unexpected attribution/sha: user=%q extra=%+v", ev.User, ev.Extra)
		}
		if ev.Extra["repo_path"] != "Users/alice/dev/app/.git" {
			t.Fatalf("repo_path = %q", ev.Extra["repo_path"])
		}
		kinds[ev.Extra["secret_kind"]] = ev
	}

	for _, want := range []string{"discord_bot_token", "aws_access_key", "github_token", "slack_token", "api_key", "generic_token", "pem_private_key"} {
		if _, ok := kinds[want]; !ok {
			t.Errorf("missing expected secret_kind %q", want)
		}
	}
	if kinds["discord_bot_token"].Extra["decoded_format_hint"] != "base64_snowflake_id" {
		t.Errorf("discord decoded_format_hint = %q", kinds["discord_bot_token"].Extra["decoded_format_hint"])
	}
	if kinds["api_key"].Extra["decoded_format_hint"] != "base64_colon_delimited" {
		t.Errorf("api_key decoded_format_hint = %q", kinds["api_key"].Extra["decoded_format_hint"])
	}
	if kinds["generic_token"].Extra["decoded_format_hint"] != "base64_json" {
		t.Errorf("generic_token decoded_format_hint = %q", kinds["generic_token"].Extra["decoded_format_hint"])
	}

	// Verify full raw secrets are redacted and not leaked verbatim.
	serialized, _ := json.Marshal(res)
	for _, rawSecret := range []string{discordToken, awsKey, ghPAT, slackTok, b64Cred, b64JSON} {
		if strings.Contains(string(serialized), rawSecret) {
			t.Errorf("full secret value %q leaked unredacted in output", rawSecret)
		}
	}
}

func TestParseBlobOrdinarySourceAndBinaryZeroNoise(t *testing.T) {
	dir := t.TempDir()

	// Ordinary source file with placeholders, env refs, and error messages.
	sourceCode := strings.Join([]string{
		`package config`,
		`const (`,
		`    token = "your_token_here_replace_me"`,
		`    secret = "changeme_placeholder_secret"`,
		`    api_key = "xxxxxxxxxxxxxxxxxxxx"`,
		`    password = "Invalid password provided by user"`,
		`    envTok = "process.env.SERVICE_TOKEN"`,
		`    tmpl = "${AUTH_TOKEN}"`,
		`)`,
		`var authURL = "https://auth.example.org/oauth2/token"`,
	}, "\n")
	abs, evPath, _ := writeLooseObject(t, dir, "blob", []byte(sourceCode))
	res, err := New().ParseWithContext(abs, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("ordinary source blob produced %d noisy events: %+v", len(res.Events), res.Events)
	}

	// Binary blob (NUL bytes).
	binBlob := append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), []byte("AKIA9X8Y7Z6W5V4U3T2S")...)
	absBin, evBin, _ := writeLooseObject(t, dir, "blob", binBlob)
	resBin, err := New().ParseWithContext(absBin, parsers.ParseContext{EvidencePath: evBin})
	if err != nil {
		t.Fatal(err)
	}
	if len(resBin.Events) != 0 {
		t.Fatalf("binary blob produced %d events, want 0", len(resBin.Events))
	}

	// Tree object.
	absTree, evTree, _ := writeLooseObject(t, dir, "tree", []byte("100644 main.go\x00"+strings.Repeat("x", 20)))
	resTree, err := New().ParseWithContext(absTree, parsers.ParseContext{EvidencePath: evTree})
	if err != nil {
		t.Fatal(err)
	}
	if len(resTree.Events) != 0 {
		t.Fatalf("tree object produced %d events, want 0", len(resTree.Events))
	}
}

func TestParseCommitObjects(t *testing.T) {
	dir := t.TempDir()
	ts := int64(1735689600) // 2025-01-01T00:00:00Z
	commitPayload := fmt.Sprintf(
		"tree %s\nauthor Alice Dev <alice@example.org> %d +0000\ncommitter Alice Dev <alice@example.org> %d +0000\n\nRemove hardcoded api key and cleanup leaked token\n",
		strings.Repeat("1", 40), ts, ts,
	)
	abs, evPath, sha := writeLooseObject(t, dir, "commit", []byte(commitPayload))
	res, err := New().ParseWithContext(abs, parsers.ParseContext{EvidencePath: evPath})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	wantTime := time.Unix(ts, 0).UTC()
	if !ev.Timestamp.Equal(wantTime) {
		t.Fatalf("Timestamp = %v, want %v", ev.Timestamp, wantTime)
	}
	if ev.Extra["secret_kind"] != "secret_removal_commit" ||
		ev.Extra["git_object_type"] != "commit" ||
		ev.Extra["git_object_sha"] != sha ||
		ev.Extra["git_author"] != "Alice Dev <alice@example.org>" {
		t.Fatalf("unexpected commit event extra: %+v", ev.Extra)
	}

	// Routine commit must emit 0 events.
	routinePayload := fmt.Sprintf(
		"tree %s\nauthor Alice Dev <alice@example.org> %d +0000\ncommitter Alice Dev <alice@example.org> %d +0000\n\nRefactor HTTP timeout helper\n",
		strings.Repeat("2", 40), ts, ts,
	)
	absRoutine, evRoutine, _ := writeLooseObject(t, dir, "commit", []byte(routinePayload))
	resRoutine, err := New().ParseWithContext(absRoutine, parsers.ParseContext{EvidencePath: evRoutine})
	if err != nil {
		t.Fatal(err)
	}
	if len(resRoutine.Events) != 0 {
		t.Fatalf("routine commit produced %d events, want 0", len(resRoutine.Events))
	}
}

func TestParseReflogHead(t *testing.T) {
	dir := t.TempDir()
	reflogPath := filepath.Join(dir, "Users", "bob", "repo", ".git", "logs", "HEAD")
	if err := os.MkdirAll(filepath.Dir(reflogPath), 0700); err != nil {
		t.Fatal(err)
	}
	sha0 := strings.Repeat("0", 40)
	sha1 := strings.Repeat("a", 40)
	sha2 := strings.Repeat("b", 40)
	sha3 := strings.Repeat("c", 40)
	sha4 := strings.Repeat("d", 40)

	lines := strings.Join([]string{
		fmt.Sprintf("%s %s Bob <bob@example.org> 1735689600 +0000\tcommit (initial): Initial commit", sha0, sha1),
		fmt.Sprintf("%s %s Bob <bob@example.org> 1735693200 +0000\tcommit: Add healthcheck endpoint", sha1, sha2),
		fmt.Sprintf("%s %s Bob <bob@example.org> 1735696800 +0000\tcommit: Remove leaked secret token from settings", sha2, sha3),
		fmt.Sprintf("%s %s Bob <bob@example.org> 1735700400 +0000\tpull --force: forced-update", sha3, sha4),
	}, "\n") + "\n"
	if err := os.WriteFile(reflogPath, []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(reflogPath, parsers.ParseContext{
		EvidencePath: "Users/bob/repo/.git/logs/HEAD",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 2 {
		t.Fatalf("got %d events, want 2 (only secret-removal and forced-update): %+v", len(res.Events), res.Events)
	}
	if res.Events[0].Extra["secret_kind"] != "reflog_secret_removal" || res.Events[0].Extra["git_object_sha"] != sha3 {
		t.Fatalf("unexpected first reflog event: %+v", res.Events[0].Extra)
	}
	if res.Events[1].Extra["secret_kind"] != "reflog_history_rewrite" || res.Events[1].Extra["git_object_sha"] != sha4 {
		t.Fatalf("unexpected second reflog event: %+v", res.Events[1].Extra)
	}
	if res.Events[0].User != "bob" || res.Events[0].Extra["repo_path"] != "Users/bob/repo/.git" {
		t.Fatalf("unexpected reflog attribution: user=%q repo=%q", res.Events[0].User, res.Events[0].Extra["repo_path"])
	}
}

func TestDecompressedSizeCeiling(t *testing.T) {
	dir := t.TempDir()
	// Create a highly compressible payload exceeding maxDecompressedBytes (2 MiB).
	huge := bytes.Repeat([]byte("A"), maxDecompressedBytes+4096)
	abs, evPath, _ := writeLooseObject(t, dir, "blob", huge)

	if _, err := New().ParseWithContext(abs, parsers.ParseContext{EvidencePath: evPath}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge for >2MiB decompressed object, got %v", err)
	}
}
