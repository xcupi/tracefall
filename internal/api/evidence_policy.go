package api

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	posixpath "path"
	"path/filepath"
	"strings"

	"tracefall/internal/store"
)

// Server-path ingest reads a directory or file that already lives on the
// server's disk. Without a policy that means any readable path on the host:
// /etc, another user's home, a mounted volume. The policy below decides which
// paths the server may read.
//
//   - TRACEFALL_EVIDENCE_ROOTS set: a path is accepted only when, after
//     symbolic links are resolved, it lies inside one of the roots.
//   - not set, and the server is in local no-auth mode on a loopback host:
//     any path, because the operator already has a shell on the machine. The
//     startup log says so.
//   - not set, otherwise: server-path ingest is refused. Upload still works.

// ErrServerPathRefused means the server's policy does not allow reading the
// path. It maps to 403.
var ErrServerPathRefused = errors.New("server path is not allowed for ingest")

// ErrEvidenceTreeEscapes means an evidence folder contains a symbolic link
// whose target lies outside the folder. Following it would read files the
// evidence package does not contain. It maps to 422.
var ErrEvidenceTreeEscapes = errors.New("evidence folder contains symbolic links that point outside it")

// evidencePathPolicy is set once at startup (SetEvidencePathPolicy).
type evidencePathPolicy struct {
	roots         []string // absolute, symlink-resolved
	allowUnrooted bool
}

// SetEvidencePathPolicy configures which server paths ingest may read. Roots
// are resolved once here, so a root given through a symlink compares equal to
// the path it names. A root that does not exist is an error: a misspelled root
// would otherwise refuse every path with no clear reason.
func (s *Service) SetEvidencePathPolicy(roots []string, allowUnrooted bool) error {
	rootsOut := make([]string, 0, len(roots))
	for _, r := range roots {
		if strings.TrimSpace(r) == "" {
			continue
		}
		abs, err := filepath.Abs(r)
		if err != nil {
			return fmt.Errorf("evidence root %q: %w", r, err)
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return fmt.Errorf("evidence root %q: %w", r, err)
		}
		info, err := os.Stat(resolved)
		if err != nil {
			return fmt.Errorf("evidence root %q: %w", r, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("evidence root %q is not a directory", r)
		}
		rootsOut = append(rootsOut, resolved)
	}
	s.pathPolicy = evidencePathPolicy{roots: rootsOut, allowUnrooted: allowUnrooted}
	return nil
}

// pathWithin reports whether path is root or lies beneath it. Both must be
// absolute and already symlink-resolved.
func pathWithin(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// resolveServerPath returns the absolute, symlink-resolved form of path. An
// unresolvable path is reported as not found, which is what the user sees for
// a typo.
func resolveServerPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrEvidencePathNotFound, path)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrEvidencePathNotFound, path)
	}
	return resolved, nil
}

// checkServerPath applies the policy to a path before anything reads it.
func (s *Service) checkServerPath(path string) (string, error) {
	p := s.pathPolicy
	if len(p.roots) == 0 {
		if p.allowUnrooted {
			return path, nil
		}
		return "", fmt.Errorf("%w: server-path ingest is disabled; set TRACEFALL_EVIDENCE_ROOTS to the folders Tracefall may read from", ErrServerPathRefused)
	}
	resolved, err := resolveServerPath(path)
	if err != nil {
		return "", err
	}
	for _, root := range p.roots {
		if pathWithin(resolved, root) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("%w: %s is outside the configured evidence roots", ErrServerPathRefused, path)
}

// treeSymlinkReport summarizes benign out-of-tree or broken symlinks skipped
// safely during evidence tree admission without ever following or reading them.
type treeSymlinkReport struct {
	SkippedCount int
	Samples      []string
}

// checkEvidenceTree validates symbolic links inside an evidence directory
// before hashing or cataloging.
//
// Security & resilience contract:
//   - Tracefall NEVER follows or opens symbolic links during hashing,
//     discovery, or import (evidencepath.Open uses O_NOFOLLOW; ingest.Discover
//     catalogs non-regular entries as unsupported without reading them).
//   - Symlinks pointing to sensitive host locations (/etc/shadow, /etc/passwd,
//     /etc/sudoers, /etc/ssh/*, /root/*, /proc/*/environ) or resolving to an
//     existing non-OS host file outside resolvedRoot are refused with
//     ErrEvidenceTreeEscapes.
//   - Symlinks staying within resolvedRoot, broken/dangling symlinks whose
//     target does not exist on the host (and is not sensitive), and standard
//     Linux/Android/macOS OS triage symlinks (e.g. /etc/alternatives/*,
//     /lib/systemd/system/*, /system/framework/*, /data/*, /vendor/*) are
//     admitted safely and counted in treeSymlinkReport so discovery records a
//     warning/counter instead of aborting the pipeline.
func checkEvidenceTree(root string) (treeSymlinkReport, error) {
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return treeSymlinkReport{}, err
	}
	var escapes []string
	var report treeSymlinkReport
	walkErr := filepath.WalkDir(resolvedRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		rel, relErr := filepath.Rel(resolvedRoot, path)
		if relErr != nil {
			rel = path
		}
		relSlash := filepath.ToSlash(rel)

		target, evalErr := filepath.EvalSymlinks(path)
		if evalErr == nil && pathWithin(target, resolvedRoot) {
			return nil
		}
		rawTarget, readErr := os.Readlink(path)
		if readErr == nil && isSafeTriageSymlink(resolvedRoot, path, relSlash, rawTarget, target, evalErr) {
			report.SkippedCount++
			if len(report.Samples) < 5 {
				report.Samples = append(report.Samples, relSlash)
			}
			return nil
		}
		escapes = append(escapes, relSlash)
		return nil
	})
	if walkErr != nil {
		return treeSymlinkReport{}, walkErr
	}
	if len(escapes) == 0 {
		return report, nil
	}
	shown := escapes
	if len(shown) > 5 {
		shown = shown[:5]
	}
	return report, fmt.Errorf("%w: %d link(s), for example %s", ErrEvidenceTreeEscapes, len(escapes), strings.Join(shown, ", "))
}

// osTriageSystemPrefixes are non-sensitive Linux, Android, and macOS OS
// runtime, package, framework, and configuration paths routinely targeted by
// symlinks inside captured forensic triage trees (UAC, CatScale, CyLR,
// Android /data acquisitions, tar). Sensitive host locations (/home, /root,
// /tmp, /etc/shadow, /etc/passwd, /etc/sudoers, /etc/ssh) are intentionally
// excluded.
var osTriageSystemPrefixes = []string{
	// Linux OS / runtime / package / service paths
	"/lib/",
	"/lib32/",
	"/lib64/",
	"/usr/lib/",
	"/usr/lib32/",
	"/usr/lib64/",
	"/usr/libexec/",
	"/usr/share/",
	"/usr/bin/",
	"/usr/sbin/",
	"/usr/include/",
	"/usr/local/",
	"/bin/",
	"/sbin/",
	"/boot/",
	"/srv/",
	"/media/",
	"/mnt/",
	"/run/",
	"/var/run/",
	"/var/lock/",
	"/var/lib/",
	"/var/cache/",
	"/var/log/",
	"/var/spool/",
	"/var/mail/",
	"/var/www/",
	"/var/opt/",
	"/sys/",
	"/opt/",
	"/snap/",
	"/etc/alternatives/",
	"/etc/systemd/",
	"/etc/init.d/",
	"/etc/nginx/",
	"/etc/apache2/",
	"/etc/httpd/",
	"/etc/ssl/",
	"/etc/ca-certificates/",
	"/etc/pki/",
	"/etc/fonts/",
	"/etc/pam.d/",
	"/etc/cron.",
	"/etc/rc",
	"/etc/dbus-1/",
	"/etc/udev/",
	"/etc/apparmor",
	"/etc/resolvconf/",
	"/etc/NetworkManager/",
	"/etc/logrotate",
	"/etc/modprobe",
	"/etc/modules-load",
	"/etc/sysctl",
	"/etc/tmpfiles",
	"/etc/default/",
	"/etc/X11/",
	"/etc/xdg/",
	"/etc/apt/",
	"/etc/dpkg/",
	"/etc/yum",
	"/etc/dnf/",
	"/etc/php/",
	"/etc/mysql/",
	"/etc/postgresql/",
	"/etc/docker/",
	"/etc/kubernetes/",
	"/etc/rsyslog",
	"/etc/audit/",
	"/etc/selinux/",
	"/etc/sysconfig/",
	"/etc/netplan/",
	"/etc/security/",
	"/etc/ufw/",
	"/etc/iptables/",
	"/etc/firewalld/",
	"/etc/postfix/",
	"/etc/exim",
	"/etc/samba/",
	"/etc/kernel/",
	"/etc/grub",
	"/etc/ld.so",
	"/dev/fd/",
	"/proc/self/fd/",
	// Android filesystem & triage paths
	"/system/",
	"/system_ext/",
	"/vendor/",
	"/product/",
	"/apex/",
	"/odm/",
	"/oem/",
	"/data/",
	"/storage/",
	"/sdcard/",
	"/metadata/",
	"/cache/",
	"/efs/",
	"/firmware/",
	"/persist/",
	"/acct/",
	"/linkerconfig/",
	"/config/",
	// macOS OS triage paths
	"/System/",
	"/Library/",
	"/Applications/",
	"/private/var/",
	"/Volumes/",
}

// isSensitiveHostTarget reports whether clean (a normalized POSIX path) names
// a sensitive host credential, key, or process-memory path that must always be
// refused even if the link is dangling on the analyst host.
func isSensitiveHostTarget(clean string) bool {
	if !strings.HasPrefix(clean, "/") {
		return false
	}
	switch clean {
	case "/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/master.passwd",
		"/etc/sudoers", "/root", "/proc/self/environ", "/proc/self/mem", "/proc/kcore":
		return true
	}
	if strings.HasPrefix(clean, "/etc/sudoers.d/") ||
		strings.HasPrefix(clean, "/etc/ssh/") ||
		strings.HasPrefix(clean, "/root/") {
		return true
	}
	if strings.HasPrefix(clean, "/proc/") {
		rest := strings.TrimPrefix(clean, "/proc/")
		if slash := strings.IndexByte(rest, '/'); slash > 0 {
			pid := rest[:slash]
			tail := rest[slash+1:]
			if (pid == "self" || pid == "thread-self" || isAllDigits(pid)) &&
				(tail == "environ" || tail == "mem" || tail == "maps" || tail == "cmdline") {
				return true
			}
		}
	}
	return false
}

// isSensitiveRawTarget checks whether a raw symlink target (absolute or
// relative) points at a sensitive host location.
func isSensitiveRawTarget(rawTarget string) bool {
	if strings.HasPrefix(rawTarget, "/") {
		return isSensitiveHostTarget(posixpath.Clean(rawTarget))
	}
	// Strip leading "../" hops from relative escapes like "../../../../etc/shadow"
	// so sensitive host targets cannot evade detection via relative traversal.
	trimmed := rawTarget
	for strings.HasPrefix(trimmed, "../") {
		trimmed = strings.TrimPrefix(trimmed, "../")
	}
	if trimmed != rawTarget {
		if isSensitiveHostTarget(posixpath.Clean("/" + trimmed)) {
			return true
		}
	}
	return false
}

// isSafeTriageSymlink reports whether a symlink outside resolvedRoot is a
// benign captured OS/mobile triage link or a non-sensitive broken/dangling
// link (never followed or read by Tracefall) rather than an escaping link into
// sensitive or live host files.
func isSafeTriageSymlink(resolvedRoot, absPath, relSlash, rawTarget, resolvedTarget string, evalErr error) bool {
	if rawTarget == "" {
		return false
	}
	if isSensitiveRawTarget(rawTarget) {
		return false
	}
	if evalErr == nil && isSensitiveHostTarget(posixpath.Clean(filepath.ToSlash(resolvedTarget))) {
		return false
	}
	if strings.HasPrefix(rawTarget, "/") {
		cleanRaw := posixpath.Clean(rawTarget)
		if isOSTriageSystemTarget(cleanRaw) {
			if evalErr == nil {
				return isOSTriageSystemTarget(posixpath.Clean(filepath.ToSlash(resolvedTarget)))
			}
			return true
		}
		// A broken/dangling absolute symlink whose target does not exist on the
		// host (and is not a sensitive host path) cannot read any host file and
		// is safely skipped without aborting discovery.
		if evalErr != nil && errors.Is(evalErr, os.ErrNotExist) {
			return true
		}
		return false
	}
	if evalErr != nil {
		lexical := filepath.Clean(filepath.Join(filepath.Dir(absPath), rawTarget))
		if pathWithin(lexical, resolvedRoot) {
			return true
		}
		if vTarget, ok := virtualOSRootTarget(resolvedRoot, relSlash, rawTarget); ok && isOSTriageSystemTarget(vTarget) {
			return true
		}
		// Any other broken/dangling relative symlink whose target does not exist
		// (and is not a sensitive host path) is safely skipped without following.
		if errors.Is(evalErr, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// virtualOSRootTarget resolves a relative symlink located under an extracted
// Linux/Android OS directory (e.g. etc/localtime -> ../usr/share/zoneinfo/UTC
// or system/bin/sh -> ../framework/...) against a virtual OS root "/<dir>/...".
func virtualOSRootTarget(resolvedRoot, relSlash, rawTarget string) (string, bool) {
	parts := strings.Split(relSlash, "/")
	for i, part := range parts {
		if isVirtualOSRootSegment(part) && i+1 < len(parts) {
			virtualDir := posixpath.Dir("/" + strings.Join(parts[i:], "/"))
			return posixpath.Clean(posixpath.Join(virtualDir, rawTarget)), true
		}
	}
	if base := filepath.Base(resolvedRoot); isVirtualOSRootSegment(base) {
		virtualDir := posixpath.Dir("/" + base + "/" + relSlash)
		return posixpath.Clean(posixpath.Join(virtualDir, rawTarget)), true
	}
	return "", false
}

func isVirtualOSRootSegment(seg string) bool {
	switch seg {
	case "etc", "var", "usr", "lib", "lib64", "bin", "sbin", "system", "vendor", "product", "data":
		return true
	}
	return false
}

func isOSTriageSystemTarget(clean string) bool {
	if !strings.HasPrefix(clean, "/") {
		return false
	}
	if isSensitiveHostTarget(clean) {
		return false
	}
	switch clean {
	case "/dev/null", "/dev/zero", "/proc/mounts", "/proc/self/mounts",
		"/etc/os-release", "/etc/lsb-release", "/etc/redhat-release", "/etc/debian_version",
		"/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/etc/timezone", "/etc/localtime",
		"/etc/mtab", "/etc/fstab", "/etc/machine-id":
		return true
	}
	if strings.HasPrefix(clean, "/proc/") && strings.HasSuffix(clean, "/mounts") {
		mid := strings.TrimSuffix(strings.TrimPrefix(clean, "/proc/"), "/mounts")
		if isAllDigits(mid) {
			return true
		}
	}
	for _, prefix := range osTriageSystemPrefixes {
		if strings.HasPrefix(clean, prefix) {
			return true
		}
		if strings.HasSuffix(prefix, "/") && clean == strings.TrimSuffix(prefix, "/") {
			return true
		}
	}
	return false
}

// VerifyAudit checks the audit hash chain of one case and reports the result.
// It returns the status even when the chain is broken: a broken chain is the
// answer, not an error.
func (s *Service) VerifyAudit(caseID string) (store.AuditChainStatus, error) {
	if _, err := s.GetCase(caseID); err != nil {
		return store.AuditChainStatus{}, err
	}
	return s.store.VerifyAuditChain(caseID)
}

// auditChainSummaryForDeletion describes a case's audit chain as it stands,
// before the case's rows are removed. The summary is written into the case's
// existing security_log entry for the deletion, which survives the case. A
// failure to read the chain is recorded as such, not dropped.
func (s *Service) auditChainSummaryForDeletion(caseID string) string {
	st, err := s.store.VerifyAuditChain(caseID)
	if err != nil {
		return fmt.Sprintf("audit chain could not be read before deletion: %v", err)
	}
	return fmt.Sprintf("audit chain held %d row(s): %d chained, %d unchained, head %q, chain valid=%t",
		st.Rows, st.Chained, st.Unchained, st.Head, st.Valid)
}
