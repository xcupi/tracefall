package macosusers

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/appleplist"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()

	if p.Name() != "macosusers@1" {
		t.Fatalf("Name() = %q, want macosusers@1", p.Name())
	}
	if p.ArtifactType() != model.ArtifactMacOSUsers {
		t.Fatalf("ArtifactType() = %q, want %q", p.ArtifactType(), model.ArtifactMacOSUsers)
	}

	wantMatch := []string{
		"private/var/db/dslocal/nodes/Default/users/alice.plist",
		"var/db/dslocal/nodes/Default/users/hidden.plist",
		"dslocal/nodes/Default/users/_spotlight.plist",
		`private\var\db\dslocal\nodes\Default\users\bob.plist`,
		"PRIVATE/VAR/DB/DSLOCAL/NODES/DEFAULT/USERS/ADMIN.PLIST",
	}
	for _, rel := range wantMatch {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	wantReject := []string{
		"private/var/db/dslocal/nodes/Default/groups/admin.plist",
		"private/var/db/dslocal/nodes/Default/users/._alice.plist",
		"private/var/db/dslocal/nodes/Default/users/sub/alice.plist",
		"private/var/db/dslocal/nodes/Default/users/readme.txt",
		"Library/LaunchDaemons/com.example.plist",
		"Users/alice/Library/Safari/Downloads.plist",
		"etc/passwd",
		"",
	}
	for _, rel := range wantReject {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	if !p.ConfirmContent([]byte("bplist00\x00\x01")) {
		t.Error("ConfirmContent(bplist00) = false, want true")
	}
	if !p.ConfirmContent([]byte(`<?xml version="1.0"?><plist version="1.0"><dict/></plist>`)) {
		t.Error("ConfirmContent(xml plist) = false, want true")
	}
	if p.ConfirmContent([]byte("root:x:0:0:root:/root:/bin/bash\n")) {
		t.Error("ConfirmContent(passwd) = true, want false")
	}
	if p.ConfirmContent(nil) {
		t.Error("ConfirmContent(nil) = true, want false")
	}
}

func TestParseNormalUserBinary_ShadowHashAndPolicyZeroLeak(t *testing.T) {
	const (
		sentinelEntropy  = "SENTINEL_ENTROPY_SECRET_DO_NOT_LEAK_1111"
		sentinelSalt     = "SENTINEL_SALT_SECRET_DO_NOT_LEAK_2222"
		sentinelSRP      = "SENTINEL_SRP_VERIFIER_DO_NOT_LEAK_3333"
		sentinelKerberos = "SENTINEL_KERBEROS_KEY_DO_NOT_LEAK_4444"
		sentinelHistory  = "SENTINEL_POLICY_HISTORY_HASH_DO_NOT_LEAK_5555"
		sentinelAuthAuth = "SENTINEL_AUTH_AUTHORITY_SECRET_6666"
	)

	// Embedded bplist00 inside ShadowHashData.
	shadowInnerDict := map[string]any{
		"SALTED-SHA512-PBKDF2": map[string]any{
			"entropy":    []byte(sentinelEntropy),
			"salt":       []byte(sentinelSalt),
			"iterations": int64(35000),
		},
		"SRP-RFC5054-4096-SHA512-PBKDF2": map[string]any{
			"verifier": []byte(sentinelSRP),
		},
	}
	shadowBlob, err := appleplist.EncodeBinary(shadowInnerDict)
	if err != nil {
		t.Fatalf("EncodeBinary(shadowInnerDict): %v", err)
	}

	// Embedded XML plist inside accountPolicyData.
	policyXML := `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>creationTime</key>
	<real>1704067200.0</real>
	<key>passwordLastSetTime</key>
	<real>1706745600.0</real>
	<key>failedLoginCount</key>
	<integer>3</integer>
	<key>history</key>
	<array>
		<string>` + sentinelHistory + `</string>
	</array>
</dict>
</plist>`

	userDict := map[string]any{
		"name":                     []any{"alice"},
		"realname":                 []any{"Alice Example"},
		"uid":                      []any{"501"},
		"gid":                      []any{"20"},
		"home":                     []any{"/Users/alice"},
		"shell":                    []any{"/bin/zsh"},
		"generateduid":             []any{"11111111-2222-3333-4444-555555555555"},
		"passwd":                   []any{"********"},
		"ShadowHashData":           []any{shadowBlob},
		"KerberosKeys":             []any{[]byte(sentinelKerberos)},
		"authentication_authority": []any{";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2> " + sentinelAuthAuth},
		"accountPolicyData":        []any{policyXML},
	}

	rawBinary, err := appleplist.EncodeBinary(userDict)
	if err != nil {
		t.Fatalf("EncodeBinary(userDict): %v", err)
	}

	fpath := filepath.Join(t.TempDir(), "alice.plist")
	if err := os.WriteFile(fpath, rawBinary, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	p := New()
	res, err := p.ParseWithContext(fpath, parsers.ParseContext{
		EvidencePath: "private/var/db/dslocal/nodes/Default/users/alice.plist",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}

	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events / %d raw, want 1 / 1", len(res.Events), len(res.Raw))
	}
	if res.Coverage == nil || res.Coverage.RecordsRead != 1 || res.Coverage.Mapped != 1 || res.Coverage.Undated != 0 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	ev := res.Events[0]
	if ev.EventType != model.EventMacOSUserAccount {
		t.Errorf("EventType = %q, want %q", ev.EventType, model.EventMacOSUserAccount)
	}
	if ev.ArtifactType != model.ArtifactMacOSUsers {
		t.Errorf("ArtifactType = %q, want %q", ev.ArtifactType, model.ArtifactMacOSUsers)
	}
	if ev.User != "alice" {
		t.Errorf("User = %q, want alice", ev.User)
	}
	if ev.FilePath != "private/var/db/dslocal/nodes/Default/users/alice.plist" {
		t.Errorf("FilePath = %q", ev.FilePath)
	}

	wantTS := time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)
	if !ev.Timestamp.Equal(wantTS) {
		t.Errorf("Timestamp = %v, want %v", ev.Timestamp, wantTS)
	}

	wantExtra := map[string]string{
		"username":            "alice",
		"realname":            "Alice Example",
		"uid":                 "501",
		"gid":                 "20",
		"home":                "/Users/alice",
		"shell":               "/bin/zsh",
		"generated_uid":       "11111111-2222-3333-4444-555555555555",
		"is_hidden":           "false",
		"is_system_account":   "false",
		"has_shadow_hash":     "true",
		"shadow_hash_schemes": "SALTED-SHA512-PBKDF2,SRP-RFC5054-4096-SHA512-PBKDF2",
		"creation_time":       "2024-01-01T00:00:00Z",
		"password_last_set":   "2024-02-01T00:00:00Z",
		"failed_login_count":  "3",
		"plist_format":        "bplist00",
	}
	for k, want := range wantExtra {
		if got := ev.Extra[k]; got != want {
			t.Errorf("Extra[%q] = %q, want %q", k, got, want)
		}
	}
	if ev.Extra["claim_note"] == "" {
		t.Error("Extra[claim_note] is empty")
	}

	var parsedRaw map[string]any
	if err := json.Unmarshal([]byte(res.Raw[0].Raw), &parsedRaw); err != nil {
		t.Fatalf("RawEvidence is not valid JSON: %v", err)
	}

	// Zero-secret-leakage verification: raw, base64, and hex representations of EVERY sentinel
	// must NEVER appear anywhere in Event.Extra or RawEvidence.
	rawSentinels := []string{
		sentinelEntropy,
		sentinelSalt,
		sentinelSRP,
		sentinelKerberos,
		sentinelHistory,
		sentinelAuthAuth,
	}
	allForbidden := make([]string, 0, len(rawSentinels)*3)
	for _, s := range rawSentinels {
		allForbidden = append(allForbidden,
			s,
			base64.StdEncoding.EncodeToString([]byte(s)),
			hex.EncodeToString([]byte(s)),
		)
	}
	for _, forbidden := range allForbidden {
		for k, v := range ev.Extra {
			if strings.Contains(v, forbidden) {
				t.Errorf("sensitive material %q leaked into Event.Extra[%q]", forbidden, k)
			}
		}
		if strings.Contains(res.Raw[0].Raw, forbidden) {
			t.Errorf("sensitive material %q leaked into RawEvidence", forbidden)
		}
	}
}

func TestParseHiddenBackdoorUserXML(t *testing.T) {
	// Embedded XML accountPolicyData with ONLY creationTime (no passwordLastSetTime)
	// so Timestamp should fall back to creationTime.
	xmlPlist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>name</key>
	<array><string>svcadmin</string></array>
	<key>realname</key>
	<array><string>Service Admin</string></array>
	<key>uid</key>
	<array><string>401</string></array>
	<key>gid</key>
	<array><string>20</string></array>
	<key>home</key>
	<array><string>/var/empty</string></array>
	<key>shell</key>
	<array><string>/bin/zsh</string></array>
	<key>IsHidden</key>
	<array><string>1</string></array>
	<key>accountPolicyData</key>
	<array>
		<string>&lt;?xml version="1.0" encoding="UTF-8"?&gt;&lt;plist version="1.0"&gt;&lt;dict&gt;&lt;key&gt;creationTime&lt;/key&gt;&lt;real&gt;1704067200.0&lt;/real&gt;&lt;/dict&gt;&lt;/plist&gt;</string>
	</array>
</dict>
</plist>`

	fpath := filepath.Join(t.TempDir(), "svcadmin.plist")
	if err := os.WriteFile(fpath, []byte(xmlPlist), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	p := New()
	res, err := p.ParseWithContext(fpath, parsers.ParseContext{
		EvidencePath: "private/var/db/dslocal/nodes/Default/users/svcadmin.plist",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}

	ev := res.Events[0]
	if ev.User != "svcadmin" {
		t.Errorf("User = %q, want svcadmin", ev.User)
	}
	if ev.Extra["uid"] != "401" || ev.Extra["shell"] != "/bin/zsh" {
		t.Errorf("uid/shell = %q/%q, want 401//bin/zsh", ev.Extra["uid"], ev.Extra["shell"])
	}
	if ev.Extra["is_hidden"] != "true" {
		t.Errorf("is_hidden = %q, want true", ev.Extra["is_hidden"])
	}
	if ev.Extra["is_system_account"] != "false" {
		t.Errorf("is_system_account = %q, want false", ev.Extra["is_system_account"])
	}
	if ev.Extra["plist_format"] != "xml" {
		t.Errorf("plist_format = %q, want xml", ev.Extra["plist_format"])
	}
	wantTS := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	if !ev.Timestamp.Equal(wantTS) {
		t.Errorf("Timestamp = %v, want %v", ev.Timestamp, wantTS)
	}
	if res.Coverage.Undated != 0 {
		t.Errorf("Coverage.Undated = %d, want 0", res.Coverage.Undated)
	}
}

func TestParseSystemAccountUndated(t *testing.T) {
	sysDict := map[string]any{
		"name":     []any{"_spotlight"},
		"realname": []any{"Spotlight"},
		"uid":      []any{"89"},
		"gid":      []any{"89"},
		"home":     []any{"/var/empty"},
		"shell":    []any{"/usr/bin/false"},
	}

	raw, err := appleplist.EncodeBinary(sysDict)
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}
	fpath := filepath.Join(t.TempDir(), "_spotlight.plist")
	if err := os.WriteFile(fpath, raw, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	p := New()
	res, err := p.ParseWithContext(fpath, parsers.ParseContext{
		EvidencePath: "private/var/db/dslocal/nodes/Default/users/_spotlight.plist",
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}

	ev := res.Events[0]
	if ev.User != "_spotlight" {
		t.Errorf("User = %q, want _spotlight", ev.User)
	}
	if ev.Extra["is_system_account"] != "true" {
		t.Errorf("is_system_account = %q, want true", ev.Extra["is_system_account"])
	}
	if ev.Extra["is_hidden"] != "false" {
		t.Errorf("is_hidden = %q, want false", ev.Extra["is_hidden"])
	}
	if ev.Extra["has_shadow_hash"] != "false" {
		t.Errorf("has_shadow_hash = %q, want false", ev.Extra["has_shadow_hash"])
	}
	if !ev.Timestamp.IsZero() {
		t.Errorf("Timestamp = %v, want zero", ev.Timestamp)
	}
	if res.Coverage.Undated != 1 {
		t.Errorf("Coverage.Undated = %d, want 1", res.Coverage.Undated)
	}
}

func TestParseRejectsNonUserPlist(t *testing.T) {
	raw, err := appleplist.EncodeBinary(map[string]any{
		"Label":   "com.example.daemon",
		"Program": "/usr/local/bin/example",
	})
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}
	fpath := filepath.Join(t.TempDir(), "not_a_user.plist")
	if err := os.WriteFile(fpath, raw, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	p := New()
	_, err = p.Parse(fpath)
	if !errors.Is(err, ErrInvalidUserPlist) {
		t.Fatalf("Parse(non-user plist) err = %v, want ErrInvalidUserPlist", err)
	}
}
