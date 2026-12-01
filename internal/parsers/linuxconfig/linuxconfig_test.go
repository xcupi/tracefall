package linuxconfig

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func writeFixture(t *testing.T, relPath string, data []byte) string {
	t.Helper()
	full := filepath.Join(t.TempDir(), filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return full
}

// buildSyntheticTZifV2 constructs a valid RFC 8536 TZif v2 binary fixture with
// v1 + v2 blocks and a POSIX TZ footer.
type synthTTInfo struct {
	utoff  int32
	isDST  bool
	abbrev string
}

func buildTZifBlock(version byte, timeSize int, transTimes []int64, transTypes []byte, infos []synthTTInfo) []byte {
	var abbrevs bytes.Buffer
	abbrevIdx := make([]byte, len(infos))
	for i, info := range infos {
		abbrevIdx[i] = byte(abbrevs.Len())
		abbrevs.WriteString(info.abbrev)
		abbrevs.WriteByte(0)
	}

	var buf bytes.Buffer
	// 44-byte header
	buf.WriteString("TZif")
	buf.WriteByte(version)
	buf.Write(make([]byte, 15))                                       // reserved zeros
	_ = binary.Write(&buf, binary.BigEndian, uint32(0))               // isutcnt
	_ = binary.Write(&buf, binary.BigEndian, uint32(0))               // isstdcnt
	_ = binary.Write(&buf, binary.BigEndian, uint32(0))               // leapcnt
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(transTimes))) // timecnt
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(infos)))      // typecnt
	_ = binary.Write(&buf, binary.BigEndian, uint32(abbrevs.Len()))   // charcnt

	// transition times
	for _, ts := range transTimes {
		if timeSize == 4 {
			_ = binary.Write(&buf, binary.BigEndian, int32(ts))
		} else {
			_ = binary.Write(&buf, binary.BigEndian, ts)
		}
	}
	// transition type indices
	buf.Write(transTypes)
	// ttinfo structs (6 bytes each)
	for i, info := range infos {
		_ = binary.Write(&buf, binary.BigEndian, info.utoff)
		if info.isDST {
			buf.WriteByte(1)
		} else {
			buf.WriteByte(0)
		}
		buf.WriteByte(abbrevIdx[i])
	}
	// designation strings
	buf.Write(abbrevs.Bytes())
	return buf.Bytes()
}

func buildSyntheticTZifV2(transTimes []int64, transTypes []byte, infos []synthTTInfo, posixFooter string) []byte {
	var out bytes.Buffer
	out.Write(buildTZifBlock('2', 4, transTimes, transTypes, infos))
	out.Write(buildTZifBlock('2', 8, transTimes, transTypes, infos))
	out.WriteByte('\n')
	out.WriteString(posixFooter)
	out.WriteByte('\n')
	return out.Bytes()
}

func TestDetectAndContentMatching(t *testing.T) {
	p := New()

	positives := []string{
		"etc/passwd",
		"host/etc/passwd",
		"passwd",
		"etc/shadow",
		"shadow",
		"etc/group",
		"group",
		"etc/sudoers",
		"etc/sudoers.d/90-ops",
		"sudoers",
		"etc/ssh/sshd_config",
		"etc/ssh/sshd_config.d/50-hardening.conf",
		"sshd_config",
		"etc/localtime",
		"localtime",
		"etc/timezone",
		"root/etc/timezone",
	}
	for _, rel := range positives {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	negatives := []string{
		"timezone",
		"tmp/timezone",
		"var/log/wtmp",
		"var/log/btmp",
		"etc/hosts",
		"etc/sudoers.d/README",
		"etc/sudoers.d/.hidden",
		"etc/sudoers.d/ops.dpkg-old",
		"etc/ssh/sshd_config.d/notes.txt",
		"etc/passwd-",
	}
	for _, rel := range negatives {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	// DetectContent must match ONLY RFC 8536 TZif binary magic, never generic text.
	tzBytes := buildSyntheticTZifV2(nil, nil, []synthTTInfo{{utoff: 0, isDST: false, abbrev: "UTC"}}, "UTC0")
	if !p.DetectContent(tzBytes) {
		t.Error("DetectContent(TZif) = false, want true")
	}
	for name, sample := range map[string][]byte{
		"passwd text": []byte("root:x:0:0:root:/root:/bin/bash\n"),
		"sshd text":   []byte("PermitRootLogin no\nPort 22\n"),
		"plain text":  []byte("hello world\n"),
		"short TZif":  []byte("TZif"),
		"bad TZif":    append([]byte("TZif9"), make([]byte, 50)...),
	} {
		if p.DetectContent(sample) {
			t.Errorf("DetectContent(%s) = true, want false", name)
		}
	}
}

func TestConfirmContent_PositiveAndNegative(t *testing.T) {
	p := New()

	tzBytes := buildSyntheticTZifV2(nil, nil, []synthTTInfo{{utoff: 25200, isDST: false, abbrev: "WIB"}}, "WIB-7")
	positives := map[string][]byte{
		"passwd":           []byte("root:x:0:0:root:/root:/bin/bash\n"),
		"shadow":           []byte("root:!*:19800:0:99999:7:::\n"),
		"group":            []byte("sudo:x:27:alice,bob\n"),
		"sudoers defaults": []byte("# This file MUST be edited with the 'visudo' command as root.\nDefaults env_reset\n"),
		"sudoers rule":     []byte("alice ALL=(ALL:ALL) NOPASSWD: ALL\n"),
		"sshd active":      []byte("Port 2222\nPermitRootLogin no\n"),
		"sshd commented":   []byte("# $OpenBSD: sshd_config,v 1.104 $\n#Port 22\n"),
		"tzif":             tzBytes,
		"etc_timezone":     []byte("Asia/Jakarta\n"),
		"etc_timezone_utc": []byte("UTC\n"),
	}
	for name, data := range positives {
		if !p.ConfirmContent(data) {
			t.Errorf("ConfirmContent(%s) = false, want true", name)
		}
	}

	negatives := map[string][]byte{
		"empty":         nil,
		"binary nul":    []byte{0x7f, 'E', 'L', 'F', 0x02, 0x00, 0x01, 0x00},
		"json":          []byte(`{"user":"alice","uid":1000}`),
		"html":          []byte("<html><body>passwd</body></html>"),
		"random prose":  []byte("just some arbitrary notes\nnothing like a config\n"),
		"single word":   []byte("hello\n"),
		"bad passwd":    []byte("root:x:notanumber:0:root:/root:/bin/bash\n"),
		"bad colon txt": []byte("foo:bar:baz\n"),
	}
	for name, data := range negatives {
		if p.ConfirmContent(data) {
			t.Errorf("ConfirmContent(%s) = true, want false", name)
		}
	}
}

func TestParse_Passwd(t *testing.T) {
	content := strings.Join([]string{
		"# synthetic passwd fixture",
		"root:x:0:0:root:/root:/bin/bash",
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"sync:x:4:65534:sync:/bin:/bin/sync",
		"svcacct:x:999:999:service:/nonexistent:/bin/false",
		"opsroot:x:0:0:synthetic uid0:/root:/bin/sh",
		"alice:x:1000:1000:Alice Example:/home/alice:/bin/zsh",
	}, "\n") + "\n"

	path := writeFixture(t, "etc/passwd", []byte(content))
	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "etc/passwd"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 6 || len(res.Raw) != 6 {
		t.Fatalf("events=%d raw=%d, want 6/6", len(res.Events), len(res.Raw))
	}

	// Verify static zero timestamp and metadata fields.
	rootEv := res.Events[0]
	if !rootEv.Timestamp.IsZero() {
		t.Errorf("passwd event should have zero timestamp, got %v", rootEv.Timestamp)
	}
	if rootEv.EventType != model.EventLinuxPasswdEntry || rootEv.ArtifactType != model.ArtifactLinuxSystemConfig {
		t.Errorf("type=%q artifact=%q", rootEv.EventType, rootEv.ArtifactType)
	}
	if rootEv.Extra["is_uid0"] != "true" || rootEv.Extra["interactive_shell"] != "true" {
		t.Errorf("root extra = %v", rootEv.Extra)
	}

	// Non-interactive shells
	if res.Events[1].Extra["interactive_shell"] != "false" {
		t.Errorf("daemon nologin should be non-interactive: %v", res.Events[1].Extra)
	}
	if res.Events[2].Extra["interactive_shell"] != "false" {
		t.Errorf("sync shell should be non-interactive: %v", res.Events[2].Extra)
	}
	if res.Events[3].Extra["interactive_shell"] != "false" {
		t.Errorf("false shell should be non-interactive: %v", res.Events[3].Extra)
	}

	// Secondary UID 0 account
	opsRoot := res.Events[4]
	if opsRoot.User != "opsroot" || opsRoot.Extra["is_uid0"] != "true" || opsRoot.Extra["interactive_shell"] != "true" {
		t.Errorf("opsroot extra = %v", opsRoot.Extra)
	}

	// Regular interactive user
	alice := res.Events[5]
	if alice.User != "alice" || alice.Extra["uid"] != "1000" || alice.Extra["home_dir"] != "/home/alice" || alice.Extra["is_uid0"] != "false" || alice.Extra["interactive_shell"] != "true" {
		t.Errorf("alice extra = %v", alice.Extra)
	}
}

func TestParse_Shadow_ZeroRawHashLeakage(t *testing.T) {
	// Synthetic hash strings that MUST NEVER appear in any emitted event or raw record.
	syntheticHashes := []string{
		"$y$j9T$SyntheticSaltToken01$SyntheticYescryptDigestPayloadValueABCDEF0123456789",
		"$6$SyntheticSha512Salt$SyntheticSha512HashDigestPayloadValue0123456789ABCDEFGH",
		"$5$SyntheticSha256Salt$SyntheticSha256HashDigestPayloadValue0123456789",
		"$1$SynthMd5$SyntheticMd5HashValue123",
		"$2b$12$SyntheticBcryptSaltValue0123456789ABCDEFGHIJKLMNO",
		"abSynthDES123",
		"!$6$SyntheticLockedSalt$SyntheticLockedHashDigestShouldNotLeak",
	}

	lines := []string{
		"alice:" + syntheticHashes[0] + ":19850:0:99999:7:::",
		"bob:" + syntheticHashes[1] + ":19851:0:99999:7:::",
		"carol:" + syntheticHashes[2] + ":19852:0:99999:7:::",
		"dave:" + syntheticHashes[3] + ":19853:0:99999:7:::",
		"erin:" + syntheticHashes[4] + ":19854:0:99999:7:::",
		"frank:" + syntheticHashes[5] + ":19855:0:99999:7:::",
		"locked_with_hash:" + syntheticHashes[6] + ":19856:0:99999:7:::",
		"emptypw::19857:0:99999:7:::",
		"disabled_star:*:19858:0:99999:7:::",
		"disabled_bangbang:!!:19859:0:99999:7:::",
	}

	path := writeFixture(t, "etc/shadow", []byte(strings.Join(lines, "\n")+"\n"))
	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "etc/shadow"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != len(lines) || len(res.Raw) != len(lines) {
		t.Fatalf("events=%d raw=%d, want %d", len(res.Events), len(res.Raw), len(lines))
	}

	want := []struct {
		user   string
		status string
		scheme string
		day    string
	}{
		{"alice", "hashed", "yescrypt", "19850"},
		{"bob", "hashed", "sha512", "19851"},
		{"carol", "hashed", "sha256", "19852"},
		{"dave", "hashed", "md5", "19853"},
		{"erin", "hashed", "bcrypt", "19854"},
		{"frank", "hashed", "des", "19855"},
		{"locked_with_hash", "locked", "none", "19856"},
		{"emptypw", "empty", "none", "19857"},
		{"disabled_star", "disabled", "none", "19858"},
		{"disabled_bangbang", "disabled", "none", "19859"},
	}

	for i, w := range want {
		ev := res.Events[i]
		if ev.EventType != model.EventLinuxShadowPosture {
			t.Errorf("row %d: event_type = %q", i, ev.EventType)
		}
		if !ev.Timestamp.IsZero() {
			t.Errorf("row %d: expected zero timestamp, got %v", i, ev.Timestamp)
		}
		if ev.Extra["username"] != w.user || ev.Extra["password_status"] != w.status || ev.Extra["hash_scheme"] != w.scheme || ev.Extra["last_changed_day"] != w.day || ev.Extra["hashes_redacted"] != "true" {
			t.Errorf("row %d: got extra=%v, want user=%s status=%s scheme=%s day=%s", i, ev.Extra, w.user, w.status, w.scheme, w.day)
		}
		rawParts := strings.Split(res.Raw[i].Raw, ":")
		if len(rawParts) < 2 || rawParts[1] != "[REDACTED]" {
			t.Errorf("row %d: raw field 2 not [REDACTED]: %q", i, res.Raw[i].Raw)
		}
	}

	// HARD INVARIANT: ZERO occurrences of any synthetic hash or hash fragment
	// anywhere in serialized events OR raw records.
	allJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	blob := string(allJSON)
	for _, secret := range syntheticHashes {
		if strings.Contains(blob, secret) {
			t.Fatalf("SECURITY VIOLATION: raw shadow hash leaked into ParseResult: %q", secret)
		}
	}
	for _, frag := range []string{"SyntheticSaltToken01", "SyntheticSha512", "SyntheticSha256", "SynthMd5", "SyntheticBcrypt", "abSynthDES123", "SyntheticLocked"} {
		if strings.Contains(blob, frag) {
			t.Fatalf("SECURITY VIOLATION: shadow hash fragment %q leaked into ParseResult", frag)
		}
	}
}

func TestParse_Group(t *testing.T) {
	content := strings.Join([]string{
		"root:x:0:",
		"daemon:x:1:",
		"sudo:x:27:alice,bob",
		"docker:x:998:alice",
		"developers:x:1005:alice,carol",
		"emptygroup:x:1006:",
	}, "\n") + "\n"

	path := writeFixture(t, "etc/group", []byte(content))
	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "etc/group"})
	if err != nil {
		t.Fatal(err)
	}
	// root (privileged, empty), sudo (privileged), docker (privileged), developers (non-empty members) -> 4 emitted.
	// daemon and emptygroup (non-privileged and empty) skipped.
	if len(res.Events) != 4 {
		t.Fatalf("events = %d, want 4", len(res.Events))
	}
	if res.Events[0].Extra["group_name"] != "root" || res.Events[0].Extra["privileged_group"] != "true" {
		t.Errorf("root group = %v", res.Events[0].Extra)
	}
	if res.Events[1].Extra["group_name"] != "sudo" || res.Events[1].Extra["members"] != "alice,bob" {
		t.Errorf("sudo group = %v", res.Events[1].Extra)
	}
	if res.Events[3].Extra["group_name"] != "developers" || res.Events[3].Extra["privileged_group"] != "false" {
		t.Errorf("developers group = %v", res.Events[3].Extra)
	}
}

func TestParse_Sudoers(t *testing.T) {
	content := strings.Join([]string{
		"# Synthetic sudoers fixture",
		"Defaults env_reset",
		"Defaults:svc !authenticate",
		"root ALL=(ALL:ALL) ALL",
		"%sudo ALL=(ALL:ALL) ALL",
		"deploy ALL=(ALL) \\",
		"    NOPASSWD: ALL",
		"dbops ALL=(root) NOPASSWD: /usr/bin/mysql -u admin -pSyntheticDBPass99",
	}, "\n") + "\n"

	path := writeFixture(t, "etc/sudoers.d/90-synthetic", []byte(content))
	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "etc/sudoers.d/90-synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 6 {
		t.Fatalf("events = %d, want 6", len(res.Events))
	}

	// Defaults:svc !authenticate
	if res.Events[1].Extra["rule_type"] != "defaults" || res.Events[1].Extra["nopasswd"] != "true" {
		t.Errorf("defaults:svc = %v", res.Events[1].Extra)
	}
	// %sudo group rule: User should be empty, principal=%sudo
	if res.Events[3].User != "" || res.Events[3].Extra["principal"] != "%sudo" || res.Events[3].Extra["all_commands"] != "true" {
		t.Errorf("sudo rule = user=%q extra=%v", res.Events[3].User, res.Events[3].Extra)
	}
	// Backslash-continued deploy NOPASSWD: ALL
	deploy := res.Events[4]
	if deploy.User != "deploy" || deploy.Extra["nopasswd"] != "true" || deploy.Extra["all_commands"] != "true" {
		t.Errorf("deploy rule = user=%q extra=%v", deploy.User, deploy.Extra)
	}
	// Secret redaction on dbops command via cmdsem.Redact
	dbops := res.Events[5]
	if dbops.Extra["all_commands"] != "false" || dbops.Extra["nopasswd"] != "true" {
		t.Errorf("dbops extra = %v", dbops.Extra)
	}
	if strings.Contains(dbops.CommandLine, "SyntheticDBPass99") || strings.Contains(res.Raw[5].Raw, "SyntheticDBPass99") {
		t.Errorf("password was not redacted by cmdsem.Redact: cmd=%q raw=%q", dbops.CommandLine, res.Raw[5].Raw)
	}
}

func TestParse_SSHDConfig(t *testing.T) {
	content := strings.Join([]string{
		"# Synthetic sshd_config fixture",
		"Port 22",
		"ListenAddress 192.0.2.10",
		"PermitRootLogin=yes",
		"PasswordAuthentication no",
		"PermitEmptyPasswords no",
		"PubkeyAuthentication yes",
		"AuthorizedKeysCommand /usr/local/bin/fetch-keys %u",
		"AuthorizedKeysCommandUser nobody",
		"Subsystem sftp /usr/lib/openssh/sftp-server",
		"Match Address 198.51.100.0/24",
		"    PasswordAuthentication yes",
		"    AllowTcpForwarding yes",
		"Match User deploy",
		"    GatewayPorts clientspecified",
	}, "\n") + "\n"

	path := writeFixture(t, "etc/ssh/sshd_config", []byte(content))
	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "etc/ssh/sshd_config"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 12 {
		t.Fatalf("events = %d, want 12", len(res.Events))
	}

	if res.Events[2].Extra["directive"] != "PermitRootLogin" || res.Events[2].Extra["value"] != "yes" || res.Events[2].Extra["match_block"] != "" {
		t.Errorf("PermitRootLogin = %v", res.Events[2].Extra)
	}
	if res.Events[6].Extra["directive"] != "AuthorizedKeysCommand" || res.Events[6].CommandLine != "/usr/local/bin/fetch-keys %u" {
		t.Errorf("AuthorizedKeysCommand = cmd=%q extra=%v", res.Events[6].CommandLine, res.Events[6].Extra)
	}
	// Inside Match Address block (index 9: PasswordAuthentication, index 10: AllowTcpForwarding)
	matchEv := res.Events[9]
	if matchEv.Extra["directive"] != "PasswordAuthentication" || matchEv.Extra["value"] != "yes" || matchEv.Extra["match_block"] != "Address 198.51.100.0/24" {
		t.Errorf("Match Address directive = %v", matchEv.Extra)
	}
	// Inside Match User deploy block (index 11: GatewayPorts)
	deployEv := res.Events[11]
	if deployEv.Extra["directive"] != "GatewayPorts" || deployEv.Extra["value"] != "clientspecified" || deployEv.Extra["match_block"] != "User deploy" {
		t.Errorf("Match User directive = %v", deployEv.Extra)
	}
}

func TestParse_TZifAndTimezone(t *testing.T) {
	// 1. TZif v2 with historical LMT (+07:07:12) transitioning to modern WIB (+07:00)
	tzWIB := buildSyntheticTZifV2(
		[]int64{-1893456000, -189345600},
		[]byte{0, 1},
		[]synthTTInfo{
			{utoff: 25632, isDST: false, abbrev: "LMT"},
			{utoff: 25200, isDST: false, abbrev: "WIB"},
		},
		"WIB-7",
	)
	info, err := ParseTZif(tzWIB)
	if err != nil {
		t.Fatalf("ParseTZif(WIB) failed: %v", err)
	}
	if info.VersionString != "2" || info.POSIXTZ != "WIB-7" || info.Abbreviation != "WIB" || info.UTCOffsetSeconds != 25200 || info.UTCOffsetString != "+07:00" {
		t.Errorf("ParseTZif(WIB) = %+v", info)
	}

	path := writeFixture(t, "etc/localtime", tzWIB)
	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "etc/localtime"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("localtime events = %d, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventLinuxTimezone || ev.Extra["posix_tz"] != "WIB-7" || ev.Extra["utc_offset"] != "+07:00" || ev.Extra["utc_offset_seconds"] != "25200" || ev.Extra["timezone_abbrev"] != "WIB" {
		t.Errorf("localtime event = %v", ev.Extra)
	}

	// 2. TZif v2 with negative offset + DST (EST -05:00 / EDT -04:00) selects standard EST
	tzEST := buildSyntheticTZifV2(
		[]int64{1700000000, 1710000000},
		[]byte{0, 1},
		[]synthTTInfo{
			{utoff: -18000, isDST: false, abbrev: "EST"},
			{utoff: -14400, isDST: true, abbrev: "EDT"},
		},
		"EST5EDT,M3.2.0,M11.1.0",
	)
	estInfo, err := ParseTZif(tzEST)
	if err != nil {
		t.Fatalf("ParseTZif(EST) failed: %v", err)
	}
	if estInfo.UTCOffsetSeconds != -18000 || estInfo.UTCOffsetString != "-05:00" || estInfo.Abbreviation != "EST" || estInfo.POSIXTZ != "EST5EDT,M3.2.0,M11.1.0" {
		t.Errorf("ParseTZif(EST) = %+v", estInfo)
	}

	// 3. TZif v1 (no second header or footer)
	tzV1 := buildTZifBlock(0, 4, nil, nil, []synthTTInfo{{utoff: 0, isDST: false, abbrev: "UTC"}})
	v1Info, err := ParseTZif(tzV1)
	if err != nil {
		t.Fatalf("ParseTZif(v1) failed: %v", err)
	}
	if v1Info.VersionString != "1" || v1Info.Abbreviation != "UTC" || v1Info.UTCOffsetString != "+00:00" || v1Info.POSIXTZ != "" {
		t.Errorf("ParseTZif(v1) = %+v", v1Info)
	}

	// 4. Malformed TZif returns error
	if _, err := ParseTZif([]byte("not a tzif file")); err == nil {
		t.Error("expected error on invalid TZif")
	}

	// 5. /etc/timezone plain text
	tzTextPath := writeFixture(t, "etc/timezone", []byte("Asia/Jakarta\n"))
	tzRes, err := New().ParseWithContext(tzTextPath, parsers.ParseContext{EvidencePath: "etc/timezone"})
	if err != nil {
		t.Fatal(err)
	}
	if len(tzRes.Events) != 1 || tzRes.Events[0].EventType != model.EventLinuxTimezone || tzRes.Events[0].Extra["timezone_name"] != "Asia/Jakarta" {
		t.Errorf("etc/timezone result = %+v", tzRes.Events)
	}
}
