// Package gitrepo scans bounded .git loose objects (.git/objects/<2-hex>/<38-hex>)
// and reflogs (.git/logs/HEAD) for committed secrets, tokens, private keys, and
// secret-removal or history-rewrite commits.
//
// Ordinary source blobs, binary blobs, trees, and routine commits produce zero
// events so timeline output stays signal-only.
package gitrepo

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName = "gitrepo@1"

	maxCompressedBytes   = 2 << 20 // 2 MiB
	maxDecompressedBytes = 2 << 20 // 2 MiB
	maxReflogBytes       = 4 << 20 // 4 MiB
	maxSecretsPerBlob    = 50
	maxReflogEvents      = 500
	maxMessageBytes      = 512
	maxLineScanBytes     = 64 << 10
)

var (
	// ErrTooLarge indicates the source file or decompressed git object exceeds the safety bound.
	ErrTooLarge = errors.New("gitrepo: git object or reflog exceeds maximum allowed size")
	// ErrInvalidObject indicates a loose git object has invalid zlib framing or header syntax.
	ErrInvalidObject = errors.New("gitrepo: invalid loose git object")
	// ErrInvalidReflog indicates .git/logs/HEAD could not be recognized as a git reflog.
	ErrInvalidReflog = errors.New("gitrepo: invalid git reflog")
)

var (
	rePEMPrivateKey = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----`)
	reAWSAccessKey  = regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`)
	reGitHubToken   = regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b`)
	reSlackToken    = regexp.MustCompile(`\b(xox[baprs]-[0-9A-Za-z-]{10,})\b`)
	reDiscordToken  = regexp.MustCompile(`\b([A-Za-z0-9_-]{22,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40})\b`)

	// Quoted JSON/JS/YAML/config credential assignments.
	reQuotedCredAssign = regexp.MustCompile(`(?i)["']?\b(bot_token|discord_token|auth_token|access_token|bearer_token|api_key|apikey|api_secret|client_secret|secret_key|private_key|webhook_secret|token|secret|password|passwd)\b["']?\s*[:=]\s*["']([^"'\r\n]{12,256})["']`)
	// Unquoted ENV/INI credential assignments.
	reEnvCredAssign = regexp.MustCompile(`(?i)^\s*(?:export\s+)?([A-Z0-9_]*(?:BOT_TOKEN|DISCORD_TOKEN|AUTH_TOKEN|ACCESS_TOKEN|API_KEY|APIKEY|API_SECRET|CLIENT_SECRET|SECRET_KEY|PRIVATE_KEY|WEBHOOK_SECRET|TOKEN|SECRET|PASSWORD|PASSWD))\s*=\s*([^\s#'"\r\n]{12,256})`)

	// Commit / reflog secret-removal & rewrite indicators.
	reRemovalAction  = regexp.MustCompile(`(?i)\b(remove|removed|removing|delete|deleted|deleting|scrub|scrubbed|scrubbing|strip|stripped|revoke|revoked|rotate|rotated|redact|redacted|clean|cleanup|purge|purged|hide|oops|accidentally|leaked|leak|exposed|hardcoded|hard-coded)\b`)
	reSecretSubject  = regexp.MustCompile(`(?i)\b(secret|secrets|token|tokens|password|passwords|passwd|pwd|credential|credentials|creds|api[_ -]?key|apikey|access[_ -]?key|private[_ -]?key|auth[_ -]?token|bot[_ -]?token|client[_ -]?secret|bearer|jwt|ssh[_ -]?key|pem)\b`)
	reHistoryRewrite = regexp.MustCompile(`(?i)(forced-update|force[- ]push|push\s+--force|\bfilter-branch\b|\bfilter-repo\b|\brewrite\s+history\b|\bhistory\s+rewrite\b)`)
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and parsers.ContentConfirmer.
type Parser struct{}

// New returns a new .git repository loose-object and reflog parser.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactGitRepository }

// Detect matches loose git objects (.git/objects/<2-hex>/<38-hex>) and .git/logs/HEAD.
func (Parser) Detect(relPath string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	if _, _, ok := parseLooseObjectPath(norm); ok {
		return true
	}
	return isReflogHeadPath(norm)
}

// ConfirmContent confirms either a valid zlib header (for loose objects) or
// a valid git reflog line (for .git/logs/HEAD).
func (Parser) ConfirmContent(header []byte) bool {
	return isZlibHeader(header) || isReflogHeader(header)
}

// Parse parses absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a loose git object or .git/logs/HEAD reflog using ctx.EvidencePath.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	evPath := strings.ReplaceAll(strings.TrimSpace(ctx.EvidencePath), `\`, "/")
	checkPath := evPath
	if checkPath == "" {
		checkPath = strings.ReplaceAll(absPath, `\`, "/")
	}

	if isReflogHeadPath(checkPath) {
		return parseReflogHead(absPath, info, evPath)
	}
	if sha, repoPath, ok := parseLooseObjectPath(checkPath); ok {
		return parseLooseObject(absPath, info, evPath, sha, repoPath)
	}

	// Fallback by content when called directly via Parse(absPath) with a non-git temp path.
	hdr, err := readHeader(absPath, parsers.SniffLength)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if isZlibHeader(hdr) {
		return parseLooseObject(absPath, info, evPath, "", "")
	}
	if isReflogHeader(hdr) {
		return parseReflogHead(absPath, info, evPath)
	}
	return parsers.ParseResult{}, ErrInvalidObject
}

func parseLooseObject(absPath string, info os.FileInfo, evPath, pathSHA, repoPath string) (parsers.ParseResult, error) {
	if info.Size() > maxCompressedBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: loose object %d bytes exceeds %d-byte ceiling", ErrTooLarge, info.Size(), maxCompressedBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	compressed, err := io.ReadAll(io.LimitReader(f, maxCompressedBytes+1))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if len(compressed) > maxCompressedBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: loose object exceeds %d-byte ceiling", ErrTooLarge, maxCompressedBytes)
	}
	if !isZlibHeader(compressed) {
		return parsers.ParseResult{}, ErrInvalidObject
	}

	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: zlib open: %v", ErrInvalidObject, err)
	}
	defer zr.Close()

	rawObj, err := io.ReadAll(io.LimitReader(zr, maxDecompressedBytes+1))
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: zlib decompress: %v", ErrInvalidObject, err)
	}
	if len(rawObj) > maxDecompressedBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: decompressed git object exceeds %d-byte ceiling", ErrTooLarge, maxDecompressedBytes)
	}

	nulIdx := bytes.IndexByte(rawObj, 0)
	if nulIdx <= 0 || nulIdx > 64 {
		return parsers.ParseResult{}, fmt.Errorf("%w: missing git object header", ErrInvalidObject)
	}
	hdrParts := strings.SplitN(string(rawObj[:nulIdx]), " ", 2)
	if len(hdrParts) != 2 {
		return parsers.ParseResult{}, fmt.Errorf("%w: malformed git object header", ErrInvalidObject)
	}
	objType := hdrParts[0]
	declaredSize, err := strconv.Atoi(hdrParts[1])
	if err != nil || declaredSize < 0 {
		return parsers.ParseResult{}, fmt.Errorf("%w: invalid object size", ErrInvalidObject)
	}
	payload := rawObj[nulIdx+1:]
	if len(payload) != declaredSize {
		return parsers.ParseResult{}, fmt.Errorf("%w: object size mismatch (%d != %d)", ErrInvalidObject, len(payload), declaredSize)
	}

	objSHA := pathSHA
	if objSHA == "" {
		sum := sha1.Sum(rawObj)
		objSHA = hex.EncodeToString(sum[:])
	}

	switch objType {
	case "commit":
		return scanCommitObject(payload, evPath, objSHA, repoPath), nil
	case "blob":
		return scanBlobObject(payload, evPath, objSHA, repoPath), nil
	case "tree", "tag":
		n := 0
		return parsers.ParseResult{
			Coverage: &model.ParseCoverage{
				RecordsRead:   1,
				Mapped:        0,
				Unmapped:      1,
				EmittedEvents: &n,
				Notes:         []string{"Git " + objType + " object inspected; no secret indicators applicable."},
			},
		}, nil
	default:
		return parsers.ParseResult{}, fmt.Errorf("%w: unknown git object type %q", ErrInvalidObject, objType)
	}
}

func scanCommitObject(payload []byte, evPath, objSHA, repoPath string) parsers.ParseResult {
	text := string(payload)
	headerPart := text
	msgPart := ""
	if idx := strings.Index(text, "\n\n"); idx >= 0 {
		headerPart = text[:idx]
		msgPart = strings.TrimSpace(text[idx+2:])
	}

	var authorStr, committerStr string
	var authorTime, committerTime time.Time
	for _, line := range strings.Split(headerPart, "\n") {
		if strings.HasPrefix(line, "author ") {
			authorStr, authorTime = parseGitIdentityLine(strings.TrimPrefix(line, "author "))
		} else if strings.HasPrefix(line, "committer ") {
			committerStr, committerTime = parseGitIdentityLine(strings.TrimPrefix(line, "committer "))
		}
	}

	indicator, matched := matchSecretRemovalMessage(msgPart)
	if !matched {
		n := 0
		return parsers.ParseResult{
			Coverage: &model.ParseCoverage{
				RecordsRead:   1,
				Mapped:        0,
				Unmapped:      1,
				EmittedEvents: &n,
				Notes:         []string{"Git commit message contained no secret-removal indicators."},
			},
		}
	}

	evTime := committerTime
	if evTime.IsZero() {
		evTime = authorTime
	}
	undated := 0
	if evTime.IsZero() {
		undated = 1
	}

	filePath := evPath
	if filePath == "" {
		filePath = objSHA
	}

	extra := map[string]string{
		"git_object_type":   "commit",
		"git_object_sha":    objSHA,
		"secret_kind":       "secret_removal_commit",
		"commit_message":    boundUTF8(msgPart, maxMessageBytes),
		"matched_indicator": indicator,
	}
	if authorStr != "" {
		extra["git_author"] = boundUTF8(authorStr, 256)
	}
	if committerStr != "" {
		extra["git_committer"] = boundUTF8(committerStr, 256)
	}
	if repoPath != "" {
		extra["repo_path"] = repoPath
	}

	ref := "git_commit:" + objSHA
	ev := model.Event{
		Timestamp:       evTime,
		User:            normalize.UserFromEvidencePath(evPath),
		EventType:       model.EventGitSecret,
		FilePath:        filePath,
		ArtifactType:    model.ArtifactGitRepository,
		Parser:          parserName,
		Confidence:      0.85,
		SourceReference: ref,
		Extra:           extra,
	}
	rawJSON, _ := json.Marshal(map[string]any{
		"git_object_type":   "commit",
		"git_object_sha":    objSHA,
		"secret_kind":       "secret_removal_commit",
		"git_author":        authorStr,
		"git_committer":     committerStr,
		"commit_message":    boundUTF8(msgPart, maxMessageBytes),
		"matched_indicator": indicator,
		"repo_path":         repoPath,
	})

	n := 1
	return parsers.ParseResult{
		Events: []model.Event{ev},
		Raw:    []model.RawEvidence{{SourceReference: ref, Raw: string(rawJSON)}},
		Coverage: &model.ParseCoverage{
			RecordsRead:   1,
			Mapped:        1,
			Undated:       undated,
			EmittedEvents: &n,
			Notes:         []string{"Git commit message matched secret-removal or credential-scrubbing indicator."},
		},
	}
}

type secretMatch struct {
	kind       string
	matchedKey string
	value      string
	lineNum    int
	formatHint string
	confidence float64
}

func scanBlobObject(payload []byte, evPath, objSHA, repoPath string) parsers.ParseResult {
	if !isPrintableText(payload) {
		n := 0
		return parsers.ParseResult{
			Coverage: &model.ParseCoverage{
				RecordsRead:   1,
				Mapped:        0,
				Unmapped:      1,
				EmittedEvents: &n,
				Notes:         []string{"Binary git blob skipped."},
			},
		}
	}

	var matches []secretMatch
	seenPerLine := map[string]bool{}
	addMatch := func(m secretMatch) {
		if len(matches) >= maxSecretsPerBlob {
			return
		}
		key := fmt.Sprintf("%d:%s", m.lineNum, m.value)
		if seenPerLine[key] {
			return
		}
		seenPerLine[key] = true
		matches = append(matches, m)
	}

	scanner := bufio.NewScanner(bytes.NewReader(payload))
	scanner.Buffer(make([]byte, 4096), maxLineScanBytes)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		if len(matches) >= maxSecretsPerBlob {
			break
		}
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}

		// 1. PEM private key header.
		if loc := rePEMPrivateKey.FindString(line); loc != "" {
			addMatch(secretMatch{
				kind:       "pem_private_key",
				value:      loc,
				lineNum:    lineNum,
				formatHint: "pem_private_key",
				confidence: 0.98,
			})
		}

		// 2. AWS Access Key IDs.
		for _, sub := range reAWSAccessKey.FindAllStringSubmatch(line, -1) {
			val := sub[1]
			if !isPlaceholderValue(val) {
				addMatch(secretMatch{
					kind:       "aws_access_key",
					value:      val,
					lineNum:    lineNum,
					confidence: 0.95,
				})
			}
		}

		// 3. GitHub PATs / fine-grained tokens.
		for _, sub := range reGitHubToken.FindAllStringSubmatch(line, -1) {
			val := sub[1]
			if !isPlaceholderValue(val) {
				addMatch(secretMatch{
					kind:       "github_token",
					value:      val,
					lineNum:    lineNum,
					confidence: 0.98,
				})
			}
		}

		// 4. Slack tokens.
		for _, sub := range reSlackToken.FindAllStringSubmatch(line, -1) {
			val := sub[1]
			if !isPlaceholderValue(val) {
				addMatch(secretMatch{
					kind:       "slack_token",
					value:      val,
					lineNum:    lineNum,
					confidence: 0.95,
				})
			}
		}

		// 5. Discord bot tokens (base64 snowflake . timestamp . hmac).
		for _, sub := range reDiscordToken.FindAllStringSubmatch(line, -1) {
			val := sub[1]
			if isValidDiscordSnowflakeToken(val) {
				addMatch(secretMatch{
					kind:       "discord_bot_token",
					value:      val,
					lineNum:    lineNum,
					formatHint: "base64_snowflake_id",
					confidence: 0.95,
				})
			}
		}

		// 6. Quoted JSON/JS/YAML/config credential assignments.
		for _, sub := range reQuotedCredAssign.FindAllStringSubmatch(line, -1) {
			keyName := strings.ToLower(sub[1])
			val := strings.TrimSpace(sub[2])
			if !isHighConfidenceAssignedSecret(keyName, val) {
				continue
			}
			kind, hint := classifyAssignedSecret(keyName, val)
			addMatch(secretMatch{
				kind:       kind,
				matchedKey: keyName,
				value:      val,
				lineNum:    lineNum,
				formatHint: hint,
				confidence: 0.85,
			})
		}

		// 7. Unquoted ENV/INI credential assignments.
		if sub := reEnvCredAssign.FindStringSubmatch(line); len(sub) == 3 {
			keyName := strings.ToLower(sub[1])
			val := strings.TrimSpace(sub[2])
			if isHighConfidenceAssignedSecret(keyName, val) {
				kind, hint := classifyAssignedSecret(keyName, val)
				addMatch(secretMatch{
					kind:       kind,
					matchedKey: keyName,
					value:      val,
					lineNum:    lineNum,
					formatHint: hint,
					confidence: 0.85,
				})
			}
		}
	}

	if len(matches) == 0 {
		n := 0
		return parsers.ParseResult{
			Coverage: &model.ParseCoverage{
				RecordsRead:   1,
				Mapped:        0,
				Unmapped:      1,
				EmittedEvents: &n,
				Notes:         []string{"Printable git blob scanned; no high-confidence secret indicators detected."},
			},
		}
	}

	filePath := evPath
	if filePath == "" {
		filePath = objSHA
	}
	user := normalize.UserFromEvidencePath(evPath)

	var out parsers.ParseResult
	for i, m := range matches {
		preview := redactSecret(m.kind, m.value)
		sum := sha256.Sum256([]byte(m.value))
		secretHash := hex.EncodeToString(sum[:8])

		extra := map[string]string{
			"git_object_type": "blob",
			"git_object_sha":  objSHA,
			"secret_kind":     m.kind,
			"secret_preview":  preview,
			"secret_sha256":   secretHash,
			"line_number":     strconv.Itoa(m.lineNum),
		}
		if m.matchedKey != "" {
			extra["matched_key"] = m.matchedKey
		}
		if m.formatHint != "" {
			extra["decoded_format_hint"] = m.formatHint
		}
		if repoPath != "" {
			extra["repo_path"] = repoPath
		}

		ref := fmt.Sprintf("git_blob:%s:%d", objSHA, i)
		ev := model.Event{
			User:            user,
			EventType:       model.EventGitSecret,
			FilePath:        filePath,
			ArtifactType:    model.ArtifactGitRepository,
			Parser:          parserName,
			Confidence:      m.confidence,
			SourceReference: ref,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"git_object_type":     "blob",
			"git_object_sha":      objSHA,
			"secret_kind":         m.kind,
			"secret_preview":      preview,
			"secret_sha256":       secretHash,
			"matched_key":         m.matchedKey,
			"decoded_format_hint": m.formatHint,
			"line_number":         m.lineNum,
			"repo_path":           repoPath,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
	}

	n := len(out.Events)
	out.Coverage = &model.ParseCoverage{
		RecordsRead:   1,
		Mapped:        1,
		Undated:       n,
		EmittedEvents: &n,
		Notes: []string{
			"High-confidence secret indicators detected in loose git blob; secret values are redacted to bounded previews.",
		},
	}
	return out
}

func parseReflogHead(absPath string, info os.FileInfo, evPath string) (parsers.ParseResult, error) {
	if info.Size() > maxReflogBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: reflog %d bytes exceeds %d-byte ceiling", ErrTooLarge, info.Size(), maxReflogBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxReflogBytes+1))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if len(data) > maxReflogBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: reflog exceeds %d-byte ceiling", ErrTooLarge, maxReflogBytes)
	}

	repoPath := extractRepoPath(evPath)
	filePath := evPath
	if filePath == "" {
		filePath = "HEAD"
	}
	user := normalize.UserFromEvidencePath(evPath)

	var out parsers.ParseResult
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), maxLineScanBytes)
	lineNum := 0
	validLines := 0
	undated := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimRight(scanner.Text(), "\r\n")
		if strings.TrimSpace(line) == "" {
			continue
		}
		oldSHA, newSHA, author, ts, msg, ok := parseReflogLine(line)
		if !ok {
			continue
		}
		validLines++

		if len(out.Events) >= maxReflogEvents {
			continue
		}

		secretKind := ""
		indicator := ""
		if ind, matched := matchSecretRemovalMessage(msg); matched {
			secretKind = "reflog_secret_removal"
			indicator = ind
		} else if ind := reHistoryRewrite.FindString(msg); ind != "" {
			secretKind = "reflog_history_rewrite"
			indicator = strings.ToLower(strings.TrimSpace(ind))
		}
		if secretKind == "" {
			continue
		}

		if ts.IsZero() {
			undated++
		}

		extra := map[string]string{
			"git_object_type":   "reflog",
			"git_object_sha":    newSHA,
			"git_old_sha":       oldSHA,
			"secret_kind":       secretKind,
			"commit_message":    boundUTF8(msg, maxMessageBytes),
			"matched_indicator": indicator,
		}
		if author != "" {
			extra["git_author"] = boundUTF8(author, 256)
		}
		if repoPath != "" {
			extra["repo_path"] = repoPath
		}

		ref := fmt.Sprintf("git_reflog:%d:%s", lineNum, newSHA[:12])
		ev := model.Event{
			Timestamp:       ts,
			User:            user,
			EventType:       model.EventGitSecret,
			FilePath:        filePath,
			ArtifactType:    model.ArtifactGitRepository,
			Parser:          parserName,
			Confidence:      0.85,
			SourceReference: ref,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"git_object_type":   "reflog",
			"git_old_sha":       oldSHA,
			"git_object_sha":    newSHA,
			"git_author":        author,
			"timestamp_utc":     ts.UTC().Format(time.RFC3339),
			"commit_message":    boundUTF8(msg, maxMessageBytes),
			"secret_kind":       secretKind,
			"matched_indicator": indicator,
			"repo_path":         repoPath,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
	}
	if err := scanner.Err(); err != nil {
		return parsers.ParseResult{}, err
	}
	if validLines == 0 && len(bytes.TrimSpace(data)) > 0 {
		return parsers.ParseResult{}, ErrInvalidReflog
	}

	n := len(out.Events)
	out.Coverage = &model.ParseCoverage{
		RecordsRead:   validLines,
		Mapped:        n,
		Unmapped:      validLines - n,
		Undated:       undated,
		EmittedEvents: &n,
		Notes: []string{
			"Git HEAD reflog scanned; only secret-removal and history-rewrite entries are emitted.",
		},
	}
	return out, nil
}

// parseLooseObjectPath checks whether normPath matches .../.git/objects/<2-hex>/<38-hex>
// and returns (full40HexSHA, repoPath, true).
func parseLooseObjectPath(normPath string) (string, string, bool) {
	lower := strings.ToLower(normPath)
	const marker = ".git/objects/"
	idx := strings.LastIndex(lower, marker)
	if idx < 0 {
		return "", "", false
	}
	if idx > 0 && lower[idx-1] != '/' {
		return "", "", false
	}
	rest := normPath[idx+len(marker):]
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 38 {
		return "", "", false
	}
	if !isHexString(parts[0]) || !isHexString(parts[1]) {
		return "", "", false
	}
	sha := strings.ToLower(parts[0] + parts[1])
	repoPath := normPath[:idx+4] // up to ".git"
	return sha, repoPath, true
}

func isReflogHeadPath(normPath string) bool {
	lower := strings.ToLower(normPath)
	return lower == ".git/logs/head" || strings.HasSuffix(lower, "/.git/logs/head")
}

func extractRepoPath(normPath string) string {
	lower := strings.ToLower(normPath)
	if idx := strings.LastIndex(lower, ".git/"); idx >= 0 {
		if idx == 0 || lower[idx-1] == '/' {
			return normPath[:idx+4]
		}
	}
	return ""
}

func isZlibHeader(b []byte) bool {
	if len(b) < 2 || b[0] != 0x78 {
		return false
	}
	switch b[1] {
	case 0x01, 0x5e, 0x9c, 0xda:
		return true
	default:
		return false
	}
}

func isReflogHeader(b []byte) bool {
	if len(b) < 82 {
		return false
	}
	return isHexString(string(b[0:40])) && b[40] == ' ' && isHexString(string(b[41:81])) && b[81] == ' '
}

func isHexString(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func parseGitIdentityLine(s string) (string, time.Time) {
	// Format: Name <email> <unix_ts> <+/-HHMM>
	fields := strings.Fields(s)
	if len(fields) < 3 {
		return strings.TrimSpace(s), time.Time{}
	}
	tsStr := fields[len(fields)-2]
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return strings.TrimSpace(s), time.Time{}
	}
	identity := strings.Join(fields[:len(fields)-2], " ")
	return identity, plausibleGitTime(time.Unix(ts, 0).UTC())
}

func parseReflogLine(line string) (oldSHA, newSHA, author string, ts time.Time, msg string, ok bool) {
	tab := strings.IndexByte(line, '\t')
	if tab < 82 {
		return "", "", "", time.Time{}, "", false
	}
	left := line[:tab]
	msg = strings.TrimSpace(line[tab+1:])
	if len(left) < 82 || !isHexString(left[0:40]) || left[40] != ' ' || !isHexString(left[41:81]) || left[81] != ' ' {
		return "", "", "", time.Time{}, "", false
	}
	oldSHA = strings.ToLower(left[0:40])
	newSHA = strings.ToLower(left[41:81])
	author, ts = parseGitIdentityLine(left[82:])
	return oldSHA, newSHA, author, ts, msg, true
}

func plausibleGitTime(t time.Time) time.Time {
	if t.Year() < 1995 || t.Year() > 2200 {
		return time.Time{}
	}
	return t
}

func matchSecretRemovalMessage(msg string) (string, bool) {
	if strings.TrimSpace(msg) == "" {
		return "", false
	}
	act := reRemovalAction.FindString(msg)
	subj := reSecretSubject.FindString(msg)
	if act != "" && subj != "" {
		return strings.ToLower(act + "+" + subj), true
	}
	return "", false
}

func isPrintableText(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	sample := b
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return false
	}
	if !utf8.Valid(sample) {
		return false
	}
	nonPrint := 0
	for _, r := range string(sample) {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if !unicode.IsPrint(r) {
			nonPrint++
		}
	}
	return float64(nonPrint)/float64(len(sample)) < 0.05
}

func isValidDiscordSnowflakeToken(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	dec, ok := decodeBase64Flexible(parts[0])
	if !ok || len(dec) < 17 || len(dec) > 20 {
		return false
	}
	for _, c := range dec {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isHighConfidenceAssignedSecret(keyName, val string) bool {
	if len(val) < 12 {
		return false
	}
	if isPlaceholderValue(val) {
		return false
	}
	// Skip code expressions, URLs, and template variables.
	lower := strings.ToLower(val)
	for _, skip := range []string{"${", "{{", "}}", "$(", "<", ">", "http://", "https://", "file://", "process.env", "os.getenv", "os.environ", "env."} {
		if strings.Contains(lower, skip) {
			return false
		}
	}
	// Skip prose/error/i18n sentences (multiple spaces).
	if strings.Count(val, " ") >= 2 {
		return false
	}
	// Require reasonable character diversity (rejects repeated-char padding).
	if distinctChars(val) < 4 {
		return false
	}
	// Skip ALL_CAPS_CONST_NAME identifiers without digits.
	if isAllCapsIdentifier(val) {
		return false
	}
	// For explicit bot_token/discord_token, allow >= 20 char high-entropy or base64 values
	// (and >= 12 char non-placeholder secrets generally).
	_ = keyName
	return true
}

func classifyAssignedSecret(keyName, val string) (string, string) {
	hint := detectBase64Hint(val)
	switch {
	case strings.Contains(keyName, "discord") || strings.Contains(keyName, "bot_token"):
		if len(val) >= 20 {
			return "discord_bot_token", hint
		}
		return "generic_token", hint
	case strings.Contains(keyName, "api_key") || strings.Contains(keyName, "apikey"):
		return "api_key", hint
	case strings.Contains(keyName, "client_secret") || strings.Contains(keyName, "api_secret") || strings.Contains(keyName, "secret"):
		return "client_secret", hint
	case strings.Contains(keyName, "private_key"):
		return "private_key_assignment", hint
	case strings.Contains(keyName, "password") || strings.Contains(keyName, "passwd"):
		return "password_assignment", hint
	default:
		return "generic_token", hint
	}
}

func detectBase64Hint(val string) string {
	// Structured 3-part tokens (JWT or Discord snowflake tokens).
	if parts := strings.Split(val, "."); len(parts) == 3 {
		if isValidDiscordSnowflakeToken(val) {
			return "base64_snowflake_id"
		}
		if dec, ok := decodeBase64Flexible(parts[0]); ok && bytes.HasPrefix(bytes.TrimSpace(dec), []byte(`{"`)) {
			return "jwt_token"
		}
	}
	if len(val) < 8 || !isBase64Like(val) {
		return ""
	}
	dec, ok := decodeBase64Flexible(val)
	if !ok || len(dec) < 4 || !isPrintableASCII(dec) {
		return ""
	}
	s := strings.TrimSpace(string(dec))
	switch {
	case strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}"):
		return "base64_json"
	case strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://"):
		return "base64_url"
	case isAllDigits(s):
		return "base64_numeric_id"
	case strings.Contains(s, ":"):
		return "base64_colon_delimited"
	default:
		return "base64_ascii"
	}
}

func decodeBase64Flexible(s string) ([]byte, bool) {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if dec, err := enc.DecodeString(s); err == nil && len(dec) > 0 {
			return dec, true
		}
	}
	return nil, false
}

func isBase64Like(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '-' || c == '_' || c == '=') {
			return false
		}
	}
	return true
}

func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isPlaceholderValue(val string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	placeholders := []string{
		"changeme", "change_me", "change-me",
		"your_token", "your-token", "yourtoken",
		"your_api_key", "your-api-key", "your_apikey",
		"your_secret", "your-secret",
		"your_password", "your-password",
		"example", "sample", "placeholder", "dummy",
		"replace_me", "replace-me", "insert_here", "insert-here",
		"redacted", "todo", "not_set", "undefined",
		"xxxxxx", "000000", "111111", "aaaaaa", "******", "......",
	}
	for _, p := range placeholders {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

func distinctChars(s string) int {
	seen := map[byte]bool{}
	for i := 0; i < len(s); i++ {
		seen[s[i]] = true
	}
	return len(seen)
}

func isAllCapsIdentifier(s string) bool {
	if !strings.Contains(s, "_") {
		return false
	}
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
			continue
		}
		if !((c >= 'A' && c <= 'Z') || c == '_') {
			return false
		}
	}
	return !hasDigit
}

func redactSecret(kind, val string) string {
	if kind == "pem_private_key" {
		return val
	}
	if len(val) <= 8 {
		return "****"
	}
	if len(val) <= 16 {
		return val[:3] + "..." + val[len(val)-2:]
	}
	return val[:6] + "..." + val[len(val)-4:]
}

func readHeader(absPath string, n int) ([]byte, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	got, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:got], nil
}

func boundUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
