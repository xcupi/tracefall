// Package macosusers parses macOS Directory Service local (dslocal) user
// account property lists stored at:
//
//	/private/var/db/dslocal/nodes/Default/users/*.plist
//
// # Forensic and security invariants
//
//   - Zero-secret-leakage guarantee: raw ShadowHashData, KerberosKeys, Password,
//     passwd, salt, entropy, authentication_authority, and raw accountPolicyData
//     blobs (which may carry password history hashes) are NEVER stored, logged,
//     or emitted in Event.Extra or RawEvidence.
//   - ShadowHashData is parsed strictly in memory to extract only the sorted
//     top-level scheme names (e.g. SALTED-SHA512-PBKDF2), immediately discarding
//     all inner entropy, salt, and iteration material.
//   - accountPolicyData is parsed strictly in memory to extract only non-secret
//     account policy metadata (creationTime, passwordLastSetTime, failedLoginCount).
//   - RawEvidence is constructed from an explicit non-secret allowlist so no raw
//     credential bytes, base64, or hex can ever leak into evidence storage.
package macosusers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/appleplist"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName = "macosusers@1"
	provider   = "macOS DirectoryService"
	claimNote  = "macOS dslocal user account plist snapshot; records local account attributes and policy metadata with all credential/hash material stripped."
)

var (
	// ErrTooLarge indicates the plist exceeds appleplist.MaxPlistBytes.
	ErrTooLarge = errors.New("macosusers: plist exceeds maximum supported size")

	// ErrInvalidUserPlist indicates a plist lacking dslocal user fields (name/uid).
	ErrInvalidUserPlist = errors.New("macosusers: plist is not a valid macOS dslocal user account")
)

var sensitiveKeys = []string{
	"ShadowHashData",
	"KerberosKeys",
	"Password",
	"passwd",
	"salt",
	"entropy",
	"authentication_authority",
	"accountPolicyData",
}

// Parser implements parsers.ArtifactParser, parsers.ContentConfirmer, and
// parsers.ContextualParser for macOS dslocal user account plists.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContextualParser = Parser{}
)

// New returns a new macosusers@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactMacOSUsers }

// Detect matches .plist files directly under dslocal/nodes/default/users/
// (case-insensitive), rejecting unrelated plists and AppleDouble resource forks.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"), "/"))
	if norm == "" {
		return false
	}
	p := "/" + norm
	const marker = "/dslocal/nodes/default/users/"
	idx := strings.Index(p, marker)
	if idx < 0 {
		return false
	}
	rest := p[idx+len(marker):]
	if rest == "" || strings.Contains(rest, "/") {
		return false
	}
	if strings.HasPrefix(rest, "._") || !strings.HasSuffix(rest, ".plist") {
		return false
	}
	return true
}

// ConfirmContent verifies that the file begins with a binary (bplist00) or XML
// Apple Property List header.
func (Parser) ConfirmContent(header []byte) bool {
	return appleplist.Sniff(header)
}

// Parse parses a macOS dslocal user plist without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a macOS dslocal user plist and emits one sanitized
// model.EventMacOSUserAccount event with 1:1 sanitized RawEvidence.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	data, err := readBoundedFile(absPath, appleplist.MaxPlistBytes)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	dict, format, err := appleplist.ParseDict(data)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("macosusers: parse plist: %w", err)
	}

	username := strings.TrimSpace(dslocalString(dict, "name"))
	uid := strings.TrimSpace(dslocalString(dict, "uid"))
	if username == "" && uid == "" {
		return parsers.ParseResult{}, fmt.Errorf("%w: missing both name and uid", ErrInvalidUserPlist)
	}

	realname := strings.TrimSpace(dslocalString(dict, "realname"))
	gid := strings.TrimSpace(dslocalString(dict, "gid"))
	home := strings.TrimSpace(dslocalString(dict, "home"))
	shell := strings.TrimSpace(dslocalString(dict, "shell"))
	generatedUID := strings.TrimSpace(dslocalString(dict, "generateduid"))

	isHidden := parseIsHidden(dict)
	isSystem := isSystemAccount(username)

	// Extract ONLY non-secret ShadowHashData scheme names; never retain hash/salt/entropy.
	hasShadowHash, shadowSchemes := inspectShadowHashData(dict["ShadowHashData"])

	// Extract ONLY non-secret accountPolicyData metadata (timestamps & failedLoginCount).
	policy := inspectAccountPolicyData(dict["accountPolicyData"])

	// Timestamp selection: passwordLastSetTime -> creationTime -> zero (undated).
	var ts time.Time
	undated := 0
	switch {
	case !policy.passwordLastSet.IsZero():
		ts = policy.passwordLastSet
	case !policy.creationTime.IsZero():
		ts = policy.creationTime
	default:
		ts = time.Time{}
		undated = 1
	}

	normPath := resolveEvidencePath(absPath, ctx.EvidencePath)

	extra := map[string]string{
		"username":          username,
		"realname":          realname,
		"uid":               uid,
		"gid":               gid,
		"home":              home,
		"shell":             shell,
		"generated_uid":     generatedUID,
		"is_hidden":         strconv.FormatBool(isHidden),
		"is_system_account": strconv.FormatBool(isSystem),
		"has_shadow_hash":   strconv.FormatBool(hasShadowHash),
		"plist_format":      string(format),
		"claim_note":        claimNote,
	}
	if len(shadowSchemes) > 0 {
		extra["shadow_hash_schemes"] = strings.Join(shadowSchemes, ",")
	}
	creationStr := ""
	if !policy.creationTime.IsZero() {
		creationStr = policy.creationTime.UTC().Format(time.RFC3339)
		extra["creation_time"] = creationStr
	}
	pwLastSetStr := ""
	if !policy.passwordLastSet.IsZero() {
		pwLastSetStr = policy.passwordLastSet.UTC().Format(time.RFC3339)
		extra["password_last_set"] = pwLastSetStr
	}
	if policy.hasFailedLoginCount {
		extra["failed_login_count"] = strconv.FormatInt(policy.failedLoginCount, 10)
	}

	// Build an allowlist-only sanitized RawEvidence payload.
	// Sensitive keys (ShadowHashData, KerberosKeys, Password, passwd, salt,
	// entropy, authentication_authority, raw accountPolicyData) are NEVER included.
	redactedFields := collectPresentSensitiveKeys(dict)
	rawObj := map[string]any{
		"source_file":       normPath,
		"plist_format":      string(format),
		"username":          username,
		"realname":          realname,
		"uid":               uid,
		"gid":               gid,
		"home":              home,
		"shell":             shell,
		"generated_uid":     generatedUID,
		"is_hidden":         isHidden,
		"is_system_account": isSystem,
		"has_shadow_hash":   hasShadowHash,
	}
	if len(shadowSchemes) > 0 {
		rawObj["shadow_hash_schemes"] = shadowSchemes
	}
	if creationStr != "" {
		rawObj["creation_time"] = creationStr
	}
	if pwLastSetStr != "" {
		rawObj["password_last_set"] = pwLastSetStr
	}
	if policy.hasFailedLoginCount {
		rawObj["failed_login_count"] = policy.failedLoginCount
	}
	if len(redactedFields) > 0 {
		rawObj["redacted_fields"] = redactedFields
	}
	rawBytes, _ := json.Marshal(rawObj)

	ref := "plist:root"
	ev := model.Event{
		Timestamp:       ts,
		User:            username,
		EventType:       model.EventMacOSUserAccount,
		Provider:        provider,
		FilePath:        normPath,
		ArtifactType:    model.ArtifactMacOSUsers,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}

	cov := &model.ParseCoverage{
		RecordsRead: 1,
		Mapped:      1,
		Undated:     undated,
	}

	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw:      []model.RawEvidence{{SourceReference: ref, Raw: string(rawBytes)}},
	}, nil
}

// ---------- ShadowHashData & accountPolicyData ----------

func inspectShadowHashData(v any) (bool, []string) {
	if v == nil {
		return false, nil
	}

	var blobs [][]byte
	schemeSet := map[string]struct{}{}
	present := false

	switch x := v.(type) {
	case []byte:
		if len(x) > 0 {
			present = true
			blobs = append(blobs, x)
		}
	case []any:
		for _, elem := range x {
			switch e := elem.(type) {
			case []byte:
				if len(e) > 0 {
					present = true
					blobs = append(blobs, e)
				}
			case string:
				if strings.TrimSpace(e) != "" {
					present = true
					blobs = append(blobs, []byte(e))
				}
			case map[string]any:
				if len(e) > 0 {
					present = true
					for k := range e {
						if trimmed := strings.TrimSpace(k); trimmed != "" {
							schemeSet[trimmed] = struct{}{}
						}
					}
				}
			}
		}
	case map[string]any:
		if len(x) > 0 {
			present = true
			for k := range x {
				if trimmed := strings.TrimSpace(k); trimmed != "" {
					schemeSet[trimmed] = struct{}{}
				}
			}
		}
	}

	for _, blob := range blobs {
		if !appleplist.Sniff(blob) {
			continue
		}
		inner, _, err := appleplist.ParseDict(blob)
		if err != nil {
			continue
		}
		// Copy ONLY top-level scheme key names; discard all inner values immediately.
		for k := range inner {
			if trimmed := strings.TrimSpace(k); trimmed != "" {
				schemeSet[trimmed] = struct{}{}
			}
		}
	}

	if !present {
		return false, nil
	}
	schemes := make([]string, 0, len(schemeSet))
	for k := range schemeSet {
		schemes = append(schemes, k)
	}
	sort.Strings(schemes)
	return true, schemes
}

type policyMeta struct {
	creationTime        time.Time
	passwordLastSet     time.Time
	failedLoginCount    int64
	hasFailedLoginCount bool
}

func inspectAccountPolicyData(v any) policyMeta {
	var out policyMeta
	if v == nil {
		return out
	}

	var dicts []map[string]any
	extractPolicyDicts(v, &dicts)

	for _, d := range dicts {
		if out.creationTime.IsZero() {
			if t := parseUnixEpochVal(d["creationTime"]); !t.IsZero() {
				out.creationTime = t
			}
		}
		if out.passwordLastSet.IsZero() {
			if t := parseUnixEpochVal(d["passwordLastSetTime"]); !t.IsZero() {
				out.passwordLastSet = t
			}
		}
		if !out.hasFailedLoginCount {
			if _, ok := d["failedLoginCount"]; ok {
				out.failedLoginCount = appleplist.IntVal(d, "failedLoginCount")
				out.hasFailedLoginCount = true
			}
		}
	}
	return out
}

func extractPolicyDicts(v any, out *[]map[string]any) {
	switch x := v.(type) {
	case map[string]any:
		*out = append(*out, x)
	case []byte:
		if len(x) > 0 && appleplist.Sniff(x) {
			if d, _, err := appleplist.ParseDict(x); err == nil {
				*out = append(*out, d)
			}
		}
	case string:
		b := []byte(strings.TrimSpace(x))
		if len(b) > 0 && appleplist.Sniff(b) {
			if d, _, err := appleplist.ParseDict(b); err == nil {
				*out = append(*out, d)
			}
		}
	case []any:
		for _, elem := range x {
			extractPolicyDicts(elem, out)
		}
	case []string:
		for _, elem := range x {
			extractPolicyDicts(elem, out)
		}
	}
}

func parseUnixEpochVal(v any) time.Time {
	if v == nil {
		return time.Time{}
	}
	switch x := v.(type) {
	case float64:
		return validUnixEpoch(x)
	case int64:
		return validUnixEpoch(float64(x))
	case int:
		return validUnixEpoch(float64(x))
	case uint64:
		return validUnixEpoch(float64(x))
	case time.Time:
		if x.IsZero() {
			return time.Time{}
		}
		return x.UTC()
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return time.Time{}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return validUnixEpoch(f)
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.UTC()
		}
		return time.Time{}
	default:
		return time.Time{}
	}
}

func validUnixEpoch(sec float64) time.Time {
	if sec <= 0 || math.IsNaN(sec) || math.IsInf(sec, 0) {
		return time.Time{}
	}
	return appleplist.UnixTimeFloat(sec)
}

// ---------- Field extraction helpers ----------

// dslocalString reads a dslocal attribute that is typically a 1-element string
// array (e.g. ["alice"]), while also accepting a direct scalar string/int/bool.
func dslocalString(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case []string:
		if len(x) > 0 {
			return x[0]
		}
		return ""
	case []any:
		if len(x) > 0 {
			return scalarToString(x[0])
		}
		return ""
	default:
		return scalarToString(x)
	}
}

func scalarToString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case uint64:
		return strconv.FormatUint(x, 10)
	case bool:
		return strconv.FormatBool(x)
	default:
		return ""
	}
}

func parseIsHidden(m map[string]any) bool {
	v, ok := m["IsHidden"]
	if !ok {
		v, ok = m["ishidden"]
		if !ok {
			return false
		}
	}
	return isTruthyUnwrapped(v)
}

func isTruthyUnwrapped(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case []any:
		if len(x) == 0 {
			return false
		}
		return isTruthyUnwrapped(x[0])
	case []string:
		if len(x) == 0 {
			return false
		}
		return isTruthyUnwrapped(x[0])
	case bool:
		return x
	case int64:
		return x != 0
	case int:
		return x != 0
	case uint64:
		return x != 0
	case float64:
		return x != 0 && !math.IsNaN(x)
	case string:
		s := strings.TrimSpace(x)
		return s == "1" || strings.EqualFold(s, "true") || strings.EqualFold(s, "yes")
	default:
		return false
	}
}

func isSystemAccount(username string) bool {
	u := strings.ToLower(strings.TrimSpace(username))
	if u == "" {
		return false
	}
	if strings.HasPrefix(u, "_") {
		return true
	}
	return u == "root" || u == "daemon" || u == "nobody"
}

func collectPresentSensitiveKeys(dict map[string]any) []string {
	var present []string
	for _, k := range sensitiveKeys {
		if _, ok := dict[k]; ok {
			present = append(present, k)
		}
	}
	// Also check case-insensitive matches for safety.
	known := make(map[string]bool, len(present))
	for _, k := range present {
		known[strings.ToLower(k)] = true
	}
	for k := range dict {
		lk := strings.ToLower(k)
		if known[lk] {
			continue
		}
		if lk == "shadowhashdata" || lk == "kerberoskeys" || lk == "password" ||
			lk == "passwd" || lk == "salt" || lk == "entropy" ||
			lk == "authentication_authority" || lk == "accountpolicydata" {
			present = append(present, k)
			known[lk] = true
		}
	}
	sort.Strings(present)
	return present
}

func readBoundedFile(absPath string, limit int64) ([]byte, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	if st.Size() > limit {
		return nil, fmt.Errorf("%w: %d bytes (limit %d)", ErrTooLarge, st.Size(), limit)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: exceeded %d bytes", ErrTooLarge, limit)
	}
	return data, nil
}

func resolveEvidencePath(absPath, evidencePath string) string {
	if ep := strings.TrimSpace(evidencePath); ep != "" {
		return strings.ReplaceAll(ep, `\`, "/")
	}
	return filepath.ToSlash(absPath)
}
