package api

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/casefiles"
	"tracefall/internal/model"
	"tracefall/internal/store"
)

// openPolicyStore opens a fresh store, the same way newTestService does.
func openPolicyStore(t *testing.T) *store.Store {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "policy.db"))
	if err != nil {
		t.Fatalf("opening test store: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// policyService builds a service with the given policy and one case, and
// returns both. NewService is used directly (not the permissive test helper),
// so the product default is what these tests exercise.
func policyService(t *testing.T, roots []string, allowUnrooted bool) (*Service, model.Case) {
	t.Helper()
	db := openPolicyStore(t)
	svc := NewService(db, casefiles.NewStore(t.TempDir()))
	if err := svc.SetEvidencePathPolicy(roots, allowUnrooted); err != nil {
		t.Fatalf("SetEvidencePathPolicy: %v", err)
	}
	c, err := svc.CreateCase("policy", "")
	if err != nil {
		t.Fatalf("CreateCase: %v", err)
	}
	return svc, c
}

// evidenceFolder creates a folder with one ordinary file and returns its path.
func evidenceFolder(t *testing.T, parent string) string {
	t.Helper()
	dir := filepath.Join(parent, "evidence")
	if err := os.MkdirAll(filepath.Join(dir, "Windows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Windows", "notes.txt"), []byte("plain file"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestServerPathPolicy_DefaultRefusesServerPaths(t *testing.T) {
	svc, c := policyService(t, nil, false)
	dir := evidenceFolder(t, t.TempDir())

	_, err := svc.DiscoverEvidenceFromPath(c.ID, dir)
	if !errors.Is(err, ErrServerPathRefused) {
		t.Fatalf("err = %v; with no roots and no local-operator mode, server paths must be refused", err)
	}
	if cols, _ := svc.ListCollections(c.ID); len(cols) != 0 {
		t.Errorf("a refused path created %d collection(s)", len(cols))
	}
}

func TestServerPathPolicy_LocalOperatorModeAllowsAnyPath(t *testing.T) {
	svc, c := policyService(t, nil, true)
	dir := evidenceFolder(t, t.TempDir())
	if _, err := svc.DiscoverEvidenceFromPath(c.ID, dir); err != nil {
		t.Fatalf("local no-auth mode with no roots must accept a path: %v", err)
	}
}

func TestServerPathPolicy_RootsAcceptInsideAndRefuseOutside(t *testing.T) {
	root := t.TempDir()
	inside := evidenceFolder(t, root)
	outside := evidenceFolder(t, t.TempDir())
	svc, c := policyService(t, []string{root}, false)

	if _, err := svc.DiscoverEvidenceFromPath(c.ID, inside); err != nil {
		t.Fatalf("a folder inside the root must be accepted: %v", err)
	}
	_, err := svc.DiscoverEvidenceFromPath(c.ID, outside)
	if !errors.Is(err, ErrServerPathRefused) {
		t.Fatalf("err = %v; a folder outside the roots must be refused", err)
	}
	// A sibling that shares the root's name as a prefix is not inside it.
	sibling := root + "-evil"
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sibling) })
	if _, err := svc.DiscoverEvidenceFromPath(c.ID, sibling); !errors.Is(err, ErrServerPathRefused) {
		t.Fatalf("err = %v; %q must not count as inside %q", err, sibling, root)
	}
}

func TestServerPathPolicy_SymlinkedRootIsResolved(t *testing.T) {
	realRoot := t.TempDir()
	link := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(realRoot, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	inside := evidenceFolder(t, realRoot)
	// The policy is given the link; the folder is named through the link too.
	svc, c := policyService(t, []string{link}, false)
	if _, err := svc.DiscoverEvidenceFromPath(c.ID, filepath.Join(link, filepath.Base(inside))); err != nil {
		t.Fatalf("a root given through a symlink must still admit its folders: %v", err)
	}
}

func TestServerPathPolicy_SymlinkLeavingTheRootIsRefused(t *testing.T) {
	root := t.TempDir()
	dir := evidenceFolder(t, root)
	secret := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secret, []byte("not part of the evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, "Windows", "shadow.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	svc, c := policyService(t, []string{root}, false)

	_, err := svc.DiscoverEvidenceFromPath(c.ID, dir)
	if !errors.Is(err, ErrEvidenceTreeEscapes) {
		t.Fatalf("err = %v; a link to a file outside the folder must refuse the whole folder", err)
	}
	if !strings.Contains(err.Error(), "shadow.txt") {
		t.Errorf("the refusal must name the link, got %q", err)
	}
	if cols, _ := svc.ListCollections(c.ID); len(cols) != 0 {
		t.Errorf("a refused folder left %d collection(s) behind", len(cols))
	}
}

func TestServerPathPolicy_SymlinkStayingInsideIsAccepted(t *testing.T) {
	root := t.TempDir()
	dir := evidenceFolder(t, root)
	if err := os.Symlink(filepath.Join(dir, "Windows", "notes.txt"), filepath.Join(dir, "alias.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	svc, c := policyService(t, []string{root}, false)
	if _, err := svc.DiscoverEvidenceFromPath(c.ID, dir); err != nil {
		t.Fatalf("a link that stays inside the folder must not block ingest: %v", err)
	}
}

func TestServerPathPolicy_PathItselfThroughALinkOutsideIsRefused(t *testing.T) {
	root := t.TempDir()
	outside := evidenceFolder(t, t.TempDir())
	link := filepath.Join(root, "sneaky")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	svc, c := policyService(t, []string{root}, false)
	_, err := svc.DiscoverEvidenceFromPath(c.ID, link)
	if !errors.Is(err, ErrServerPathRefused) {
		t.Fatalf("err = %v; a path under the root that resolves outside it must be refused", err)
	}
}

func TestSetEvidencePathPolicy_RejectsAMissingRoot(t *testing.T) {
	svc := NewService(openPolicyStore(t), casefiles.NewStore(t.TempDir()))
	if err := svc.SetEvidencePathPolicy([]string{filepath.Join(t.TempDir(), "typo")}, false); err == nil {
		t.Fatal("a root that does not exist must be an error at startup, not a silent refusal of every path")
	}
}

func TestAuditVerify_ChainHoldsAfterRealWorkAndDeletionLeavesATombstone(t *testing.T) {
	root := t.TempDir()
	dir := evidenceFolder(t, root)
	svc, c := policyService(t, []string{root}, false)
	if _, err := svc.DiscoverEvidenceFromPath(c.ID, dir); err != nil {
		t.Fatal(err)
	}

	st, err := svc.VerifyAudit(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Valid || st.Chained == 0 {
		t.Fatalf("status = %+v; the audit chain of a case with real work must verify", st)
	}

	if err := svc.DeleteCase(c.ID); err != nil {
		t.Fatalf("DeleteCase: %v", err)
	}
	events, err := svc.store.ListSecurityLog(50)
	if err != nil {
		t.Fatal(err)
	}
	var tomb *model.AuditEvent
	for i := range events {
		if events[i].Action == "case_deleted" && events[i].CaseID == c.ID {
			tomb = &events[i]
		}
	}
	if tomb == nil {
		t.Fatal("deleting a case must leave a case_deleted tombstone in security_log")
	}
	if !strings.Contains(tomb.Summary, "chain valid=true") {
		t.Errorf("tombstone summary = %q; it must state the chain's state at deletion", tomb.Summary)
	}
}

func TestServerPathPolicy_LinuxEtcTriageSymlinksAreSafelySkippedNotFollowed(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "linux-triage")
	for _, sub := range []string{
		"etc/systemd/system/multi-user.target.wants",
		"etc/apt/trusted.gpg.d",
		"etc/rc2.d",
		"etc/rc.d",
		"etc/init.d",
		"var/log/apache2",
	} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Regular artifacts in the Linux triage tree (including access.log with leading blank line).
	if err := os.WriteFile(filepath.Join(dir, "etc", "crontab"), []byte("*/5 * * * * root /usr/local/bin/check.sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	accessLog := "\n192.0.2.10 - - [01/Apr/2025:11:37:17 +0000] \"GET / HTTP/1.1\" 200 123 \"-\" \"Mozilla/5.0\"\n"
	if err := os.WriteFile(filepath.Join(dir, "var", "log", "apache2", "access.log"), []byte(accessLog), 0o644); err != nil {
		t.Fatal(err)
	}

	links := map[string]string{
		"etc/systemd/system/multi-user.target.wants/ssh.service": "/lib/systemd/system/ssh.service",
		"etc/systemd/system/masked.service":                      "/dev/null",
		"etc/apt/trusted.gpg.d/distro.gpg":                       "/usr/share/keyrings/distro-archive-keyring.gpg",
		"etc/localtime":                                          "/usr/share/zoneinfo/UTC",
		"etc/mtab":                                               "/proc/self/mounts",
		"etc/resolv.conf":                                        "/run/systemd/resolve/stub-resolv.conf",
		"etc/rc2.d/S01cron":                                      "../init.d/cron",        // dangling relative inside tree
		"etc/os-release":                                         "../usr/lib/os-release", // relative OS link inside etc/
		"etc/rc.d/init.d":                                        "../init.d",             // symlink to internal directory
	}
	for rel, target := range links {
		if err := os.Symlink(target, filepath.Join(dir, rel)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}

	svc, c := policyService(t, []string{root}, false)
	d, err := svc.DiscoverEvidenceFromPath(c.ID, dir)
	if err != nil {
		t.Fatalf("Linux /etc triage folder with standard OS symlinks must be admitted safely: %v", err)
	}
	if d.SupportedCount < 2 {
		t.Fatalf("expected regular triage artifacts to be supported, got %+v", d)
	}
	rows, err := svc.store.ListSourceFilesByCollection(d.Collection.ID)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]model.SourceFile{}
	for _, sf := range rows {
		byPath[sf.Path] = sf
	}
	for rel := range links {
		sf, ok := byPath[rel]
		if !ok {
			t.Errorf("symlink %q missing from catalog", rel)
			continue
		}
		if sf.ArtifactType != model.ArtifactFilesystemNonregular || sf.SHA256 != "" || triage(sf).Supported {
			t.Errorf("symlink %q must be cataloged as unsupported nonregular without reading target, got %+v", rel, sf)
		}
	}
	if sf, ok := byPath["var/log/apache2/access.log"]; !ok || sf.ArtifactType != model.ArtifactWebAccessLog {
		t.Errorf("access.log with leading blank line not recognized as web access log: %+v", sf)
	}
	// Integrity re-verification must succeed deterministically without following links.
	check, err := svc.VerifyCollectionIntegrity(c.ID, d.Collection.ID)
	if err != nil || check.Status != IntegrityVerified {
		t.Fatalf("VerifyCollectionIntegrity = %+v, err=%v; want verified", check, err)
	}
}

func TestServerPathPolicy_SensitiveHostSymlinksRemainRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rel    string
		target string
	}{
		{"etc shadow", "etc/shadow-link", "/etc/shadow"},
		{"etc passwd", "etc/passwd-link", "/etc/passwd"},
		{"etc sudoers", "etc/sudoers-link", "/etc/sudoers"},
		{"etc ssh host key", "etc/ssh-key-link", "/etc/ssh/ssh_host_ed25519_key"},
		{"root bash history", "etc/root-hist", "/root/.bash_history"},
		{"proc self environ", "etc/environ-link", "/proc/self/environ"},
		{"relative escape above root", "etc/escape", "../../../../etc/shadow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "triage")
			if err := os.MkdirAll(filepath.Join(dir, "etc"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.target, filepath.Join(dir, tc.rel)); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			svc, c := policyService(t, []string{root}, false)
			if _, err := svc.DiscoverEvidenceFromPath(c.ID, dir); !errors.Is(err, ErrEvidenceTreeEscapes) {
				t.Fatalf("symlink %s -> %s must be refused with ErrEvidenceTreeEscapes, got %v", tc.rel, tc.target, err)
			}
		})
	}
}

func TestServerPathPolicy_AndroidAndBrokenTriageSymlinksAreSkippedWithWarning(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "mobile-and-uac")
	for _, sub := range []string{
		"data/data/com.example.app",
		"etc/alternatives",
		"var/log",
	} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "var/log/auth.log"), []byte("Jan  1 00:00:01 host sshd[10]: Accepted publickey for alice\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	links := map[string]string{
		"data/data/com.example.app/lib":    "/system/framework/core-oj.jar",
		"data/data/com.example.app/vendor": "/vendor/lib64/libdemo.so",
		"data/data/com.example.app/broken": "/nonexistent/triage/target/path",
		"etc/alternatives/awk":             "/usr/bin/gawk",
		"var/log/dangling-rel":             "../../../missing/outside/file.log",
	}
	for rel, target := range links {
		if err := os.Symlink(target, filepath.Join(dir, rel)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}

	svc, c := policyService(t, []string{root}, false)
	res, err := svc.DiscoverEvidenceFromPath(c.ID, dir)
	if err != nil {
		t.Fatalf("Android /data and broken triage symlinks must be skipped cleanly, got: %v", err)
	}
	if res.SkippedSymlinks != len(links) {
		t.Errorf("SkippedSymlinks = %d, want %d", res.SkippedSymlinks, len(links))
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "symlink") {
		t.Errorf("expected symlink warning in DiscoverResult.Warnings, got %+v", res.Warnings)
	}
	if res.SupportedCount < 1 {
		t.Errorf("expected regular artifact to remain supported, got %+v", res)
	}

	rows, err := svc.store.ListSourceFilesByCollection(res.Collection.ID)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]model.SourceFile{}
	for _, sf := range rows {
		byPath[sf.Path] = sf
	}
	for rel := range links {
		sf, ok := byPath[rel]
		if !ok {
			t.Errorf("symlink %q missing from catalog", rel)
			continue
		}
		if sf.ArtifactType != model.ArtifactFilesystemNonregular || sf.SHA256 != "" || sf.Supported {
			t.Errorf("symlink %q must be cataloged as unsupported nonregular without reading target, got %+v", rel, sf)
		}
	}
}
