package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestLinuxUID0BackdoorAccount(t *testing.T) {
	rule := linuxUID0BackdoorAccount{}
	ts := time.Date(2026, 4, 10, 12, 0, 0, 0, time.UTC)

	events := []model.Event{
		{
			ID: "p-root", CaseID: "case-w1", Host: "web01.example.invalid",
			EventType: eventLinuxPasswdEntry, Timestamp: ts,
			Extra: map[string]string{
				"username": "root", "uid": "0", "gid": "0", "home_dir": "/root",
				"shell": "/bin/bash", "is_uid0": "true", "interactive_shell": "true",
				"config_file": "/etc/passwd",
			},
		},
		{
			ID: "p-toor", CaseID: "case-w1", Host: "web01.example.invalid",
			EventType: eventLinuxPasswdEntry, Timestamp: ts,
			Extra: map[string]string{
				"username": "toor", "uid": "0", "gid": "0", "home_dir": "/root",
				"shell": "/bin/sh", "is_uid0": "true", "interactive_shell": "true",
				"config_file": "/etc/passwd",
			},
		},
		{
			ID: "p-normal", CaseID: "case-w1", Host: "web01.example.invalid",
			EventType: eventLinuxPasswdEntry, Timestamp: ts,
			Extra: map[string]string{
				"username": "alice", "uid": "1000", "gid": "1000", "home_dir": "/home/alice",
				"shell": "/bin/bash", "is_uid0": "false", "interactive_shell": "true",
				"config_file": "/etc/passwd",
			},
		},
		{
			ID: "p-empty", CaseID: "case-w1", Host: "web01.example.invalid",
			EventType: eventLinuxPasswdEntry, Timestamp: ts,
			Extra: map[string]string{
				"username": "", "uid": "0", "is_uid0": "true", "config_file": "/etc/passwd",
			},
		},
		{
			ID: "p-backdoor", CaseID: "case-w1", Host: "web01.example.invalid",
			EventType: eventLinuxPasswdEntry, Timestamp: ts,
			Extra: map[string]string{
				"username": "sysmaint", "uid": "0", "gid": "0", "home_dir": "/tmp",
				"shell": "/bin/bash", "is_uid0": "true", "interactive_shell": "true",
				"config_file": "/etc/passwd",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.Severity != model.SeverityCritical || f.Confidence != model.ConfidenceHigh {
		t.Errorf("unexpected level %s/%s", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Title, "sysmaint") || len(f.SupportingEvents) != 1 || f.SupportingEvents[0] != "p-backdoor" {
		t.Errorf("unexpected finding details: %+v", f)
	}
}

func TestLinuxShadowPostureAnomaly(t *testing.T) {
	rule := linuxShadowPostureAnomaly{}
	ts := time.Date(2026, 4, 10, 12, 5, 0, 0, time.UTC)

	events := []model.Event{
		// Benign locked root and locked service account.
		{
			ID: "s-locked", CaseID: "case-w1", CollectionID: "col-1", Host: "app01.example.invalid",
			EventType: eventLinuxShadowPosture, Timestamp: ts,
			Extra: map[string]string{
				"username": "root", "password_status": "locked", "hash_scheme": "none",
				"hashes_redacted": "true", "config_file": "/etc/shadow",
			},
		},
		{
			ID: "s-disabled", CaseID: "case-w1", CollectionID: "col-1", Host: "app01.example.invalid",
			EventType: eventLinuxShadowPosture, Timestamp: ts,
			Extra: map[string]string{
				"username": "nginx", "password_status": "disabled", "hash_scheme": "none",
				"hashes_redacted": "true", "config_file": "/etc/shadow",
			},
		},
		// Benign normal user with modern yescrypt hash.
		{
			ID: "s-good", CaseID: "case-w1", CollectionID: "col-1", Host: "app01.example.invalid",
			EventType: eventLinuxShadowPosture, Timestamp: ts,
			Extra: map[string]string{
				"username": "bob", "password_status": "hashed", "hash_scheme": "yescrypt",
				"hashes_redacted": "true", "config_file": "/etc/shadow",
			},
		},
		// Positive 1: empty password account.
		{
			ID: "s-empty", CaseID: "case-w1", CollectionID: "col-1", Host: "app01.example.invalid",
			EventType: eventLinuxShadowPosture, Timestamp: ts,
			Extra: map[string]string{
				"username": "ops", "password_status": "empty", "hash_scheme": "none",
				"hashes_redacted": "true", "config_file": "/etc/shadow",
			},
		},
		// Positive 2: legacy MD5 hash scheme.
		{
			ID: "s-md5", CaseID: "case-w1", CollectionID: "col-1", Host: "app01.example.invalid",
			EventType: eventLinuxShadowPosture, Timestamp: ts,
			Extra: map[string]string{
				"username": "legacyuser", "password_status": "hashed", "hash_scheme": "md5",
				"hashes_redacted": "true", "config_file": "/etc/shadow",
			},
		},
		// Positive 3: system service account with active hash + interactive shell in passwd.
		{
			ID: "s-svc", CaseID: "case-w1", CollectionID: "col-1", Host: "app01.example.invalid",
			EventType: eventLinuxShadowPosture, Timestamp: ts,
			Extra: map[string]string{
				"username": "www-data", "password_status": "hashed", "hash_scheme": "sha512",
				"hashes_redacted": "true", "config_file": "/etc/shadow",
			},
		},
		{
			ID: "p-svc", CaseID: "case-w1", CollectionID: "col-1", Host: "app01.example.invalid",
			EventType: eventLinuxPasswdEntry, Timestamp: ts,
			Extra: map[string]string{
				"username": "www-data", "uid": "33", "gid": "33", "shell": "/bin/bash",
				"is_uid0": "false", "interactive_shell": "true", "config_file": "/etc/passwd",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(got), got)
	}
	var sawSvcJoined bool
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("unexpected level %s/%s for %s", f.Severity, f.Confidence, f.Title)
		}
		if !strings.Contains(f.Description, "redacted at read time") {
			t.Errorf("finding description must note read-time hash redaction: %s", f.Description)
		}
		if strings.Contains(f.Title, "www-data") {
			sawSvcJoined = true
			if len(f.SupportingEvents) != 2 {
				t.Errorf("expected cross-joined shadow+passwd supporting events, got %v", f.SupportingEvents)
			}
			if !strings.Contains(f.Description, "interactive login shell") {
				t.Errorf("expected interactive shell mention in %s", f.Description)
			}
		}
	}
	if !sawSvcJoined {
		t.Errorf("missing www-data shadow finding")
	}
}

func TestLinuxSudoersDangerousRule(t *testing.T) {
	rule := linuxSudoersDangerousRule{}
	ts := time.Date(2026, 4, 10, 12, 10, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: root, Defaults, cloud-init default user, safe non-GTFOBin command.
		{
			ID: "su-root", CaseID: "case-w1", Host: "srv01.example.invalid",
			EventType: eventLinuxSudoersRule, Timestamp: ts,
			Extra: map[string]string{
				"principal": "root", "hosts": "ALL", "runas": "ALL:ALL", "tags": "",
				"commands": "ALL", "nopasswd": "false", "all_commands": "true", "config_file": "/etc/sudoers",
			},
		},
		{
			ID: "su-defaults", CaseID: "case-w1", Host: "srv01.example.invalid",
			EventType: eventLinuxSudoersRule, Timestamp: ts,
			Extra: map[string]string{
				"principal": "Defaults", "commands": "env_reset", "config_file": "/etc/sudoers",
			},
		},
		{
			ID: "su-cloudinit", CaseID: "case-w1", Host: "srv01.example.invalid",
			EventType: eventLinuxSudoersRule, Timestamp: ts,
			Extra: map[string]string{
				"principal": "ubuntu", "hosts": "ALL", "runas": "ALL", "tags": "NOPASSWD",
				"commands": "ALL", "nopasswd": "true", "all_commands": "true",
				"config_file": "/etc/sudoers.d/90-cloud-init-users",
			},
		},
		{
			ID: "su-waagent", CaseID: "case-w1", Host: "srv01.example.invalid",
			EventType: eventLinuxSudoersRule, Timestamp: ts,
			Extra: map[string]string{
				"principal": "azureuser", "hosts": "ALL", "runas": "ALL", "tags": "NOPASSWD",
				"commands": "ALL", "nopasswd": "true", "all_commands": "true",
				"config_file": "/etc/sudoers.d/waagent",
			},
		},
		{
			ID: "su-safe-cmd", CaseID: "case-w1", Host: "srv01.example.invalid",
			EventType: eventLinuxSudoersRule, Timestamp: ts,
			Extra: map[string]string{
				"principal": "deployer", "hosts": "ALL", "runas": "root", "tags": "NOPASSWD",
				"commands": "/usr/sbin/shutdown -r now, /usr/bin/systemctl restart myapp",
				"nopasswd": "true", "all_commands": "false", "config_file": "/etc/sudoers.d/deploy",
			},
		},
		// Positives: service account, wildcard ALL, custom NOPASSWD: ALL, and GTFOBins with secret redaction.
		{
			ID: "su-svc", CaseID: "case-w1", Host: "srv01.example.invalid",
			EventType: eventLinuxSudoersRule, Timestamp: ts,
			Extra: map[string]string{
				"principal": "www-data", "hosts": "ALL", "runas": "root", "tags": "NOPASSWD",
				"commands": "ALL", "nopasswd": "true", "all_commands": "true",
				"config_file": "/etc/sudoers.d/90-cloud-init-users", // service accounts never allowlisted even in cloud-init
			},
		},
		{
			ID: "su-wildcard", CaseID: "case-w1", Host: "srv01.example.invalid",
			EventType: eventLinuxSudoersRule, Timestamp: ts,
			Extra: map[string]string{
				"principal": "ALL", "hosts": "ALL", "runas": "ALL", "tags": "NOPASSWD",
				"commands": "ALL", "nopasswd": "true", "all_commands": "true",
				"config_file": "/etc/sudoers.d/backdoor",
			},
		},
		{
			ID: "su-wheel", CaseID: "case-w1", Host: "srv01.example.invalid",
			EventType: eventLinuxSudoersRule, Timestamp: ts,
			Extra: map[string]string{
				"principal": "%wheel", "hosts": "ALL", "runas": "ALL", "tags": "NOPASSWD",
				"commands": "ALL", "nopasswd": "true", "all_commands": "true",
				"config_file": "/etc/sudoers",
			},
		},
		{
			ID: "su-gtfo", CaseID: "case-w1", Host: "srv01.example.invalid",
			EventType: eventLinuxSudoersRule, Timestamp: ts,
			Extra: map[string]string{
				"principal": "analyst", "hosts": "ALL", "runas": "root", "tags": "NOPASSWD",
				"commands": "/usr/bin/python3 /opt/tool.py --password=SyntheticSecretValue99, /usr/bin/find /var/log",
				"nopasswd": "true", "all_commands": "false", "config_file": "/etc/sudoers.d/analyst",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 4 {
		t.Fatalf("expected 4 findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("unexpected level %s/%s for %s", f.Severity, f.Confidence, f.Title)
		}
		if strings.Contains(f.Description, "SyntheticSecretValue99") {
			t.Errorf("expected command secret to be redacted by cmdsem.Redact: %s", f.Description)
		}
	}
}

func TestLinuxSSHDBackdoorConfig(t *testing.T) {
	rule := linuxSSHDBackdoorConfig{}
	ts := time.Date(2026, 4, 10, 12, 15, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: allowlisted helpers, safe PermitRootLogin, standard AuthorizedKeysFile.
		{
			ID: "ssh-sssd", CaseID: "case-w1", Host: "bastion.example.invalid",
			EventType: eventLinuxSSHDConfig, Timestamp: ts,
			Extra: map[string]string{
				"directive": "AuthorizedKeysCommand", "value": "/usr/bin/sss_ssh_authorizedkeys",
				"config_file": "/etc/ssh/sshd_config",
			},
		},
		{
			ID: "ssh-aws", CaseID: "case-w1", Host: "bastion.example.invalid",
			EventType: eventLinuxSSHDConfig, Timestamp: ts,
			Extra: map[string]string{
				"directive": "AuthorizedKeysCommand", "value": "/opt/aws/bin/eic_run_authorized_keys %u %f",
				"config_file": "/etc/ssh/sshd_config",
			},
		},
		{
			ID: "ssh-gcp", CaseID: "case-w1", Host: "bastion.example.invalid",
			EventType: eventLinuxSSHDConfig, Timestamp: ts,
			Extra: map[string]string{
				"directive": "AuthorizedKeysCommand", "value": "/usr/bin/google_authorized_keys",
				"config_file": "/etc/ssh/sshd_config",
			},
		},
		{
			ID: "ssh-root-keyonly", CaseID: "case-w1", Host: "bastion.example.invalid",
			EventType: eventLinuxSSHDConfig, Timestamp: ts,
			Extra: map[string]string{
				"directive": "PermitRootLogin", "value": "prohibit-password",
				"config_file": "/etc/ssh/sshd_config",
			},
		},
		{
			ID: "ssh-root-match", CaseID: "case-w1", Host: "bastion.example.invalid",
			EventType: eventLinuxSSHDConfig, Timestamp: ts,
			Extra: map[string]string{
				"directive": "PermitRootLogin", "value": "yes", "match_block": "Match Address 192.0.2.10",
				"config_file": "/etc/ssh/sshd_config",
			},
		},
		{
			ID: "ssh-akf-normal", CaseID: "case-w1", Host: "bastion.example.invalid",
			EventType: eventLinuxSSHDConfig, Timestamp: ts,
			Extra: map[string]string{
				"directive": "AuthorizedKeysFile", "value": ".ssh/authorized_keys /etc/ssh/authorized_keys/%u",
				"config_file": "/etc/ssh/sshd_config",
			},
		},
		// Positives: 2 CRITICAL + 3 HIGH.
		{
			ID: "ssh-akc-tmp", CaseID: "case-w1", Host: "bastion.example.invalid",
			EventType: eventLinuxSSHDConfig, Timestamp: ts,
			Extra: map[string]string{
				"directive": "AuthorizedKeysCommand", "value": "/tmp/fetch_keys.sh",
				"config_file": "/etc/ssh/sshd_config.d/99-custom.conf",
			},
		},
		{
			ID: "ssh-empty-pw", CaseID: "case-w1", Host: "bastion.example.invalid",
			EventType: eventLinuxSSHDConfig, Timestamp: ts,
			Extra: map[string]string{
				"directive": "PermitEmptyPasswords", "value": "yes",
				"config_file": "/etc/ssh/sshd_config",
			},
		},
		{
			ID: "ssh-akf-hidden", CaseID: "case-w1", Host: "bastion.example.invalid",
			EventType: eventLinuxSSHDConfig, Timestamp: ts,
			Extra: map[string]string{
				"directive": "AuthorizedKeysFile", "value": ".ssh/authorized_keys /etc/ssh/.backdoor_keys",
				"config_file": "/etc/ssh/sshd_config",
			},
		},
		{
			ID: "ssh-akf-global", CaseID: "case-w1", Host: "bastion.example.invalid",
			EventType: eventLinuxSSHDConfig, Timestamp: ts,
			Extra: map[string]string{
				"directive": "AuthorizedKeysFile", "value": "/etc/ssh/global_keys",
				"config_file": "/etc/ssh/sshd_config",
			},
		},
		{
			ID: "ssh-root-yes", CaseID: "case-w1", Host: "bastion.example.invalid",
			EventType: eventLinuxSSHDConfig, Timestamp: ts,
			Extra: map[string]string{
				"directive": "PermitRootLogin", "value": "yes",
				"config_file": "/etc/ssh/sshd_config",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 5 {
		t.Fatalf("expected 5 findings, got %d: %+v", len(got), got)
	}
	sevByEvent := map[string]string{}
	for _, f := range got {
		if f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high confidence, got %s", f.Confidence)
		}
		sevByEvent[f.SupportingEvents[0]] = f.Severity
	}
	if sevByEvent["ssh-akc-tmp"] != model.SeverityCritical || sevByEvent["ssh-empty-pw"] != model.SeverityCritical {
		t.Errorf("expected CRITICAL for AuthorizedKeysCommand and PermitEmptyPasswords, got %+v", sevByEvent)
	}
	if sevByEvent["ssh-akf-hidden"] != model.SeverityHigh || sevByEvent["ssh-akf-global"] != model.SeverityHigh || sevByEvent["ssh-root-yes"] != model.SeverityHigh {
		t.Errorf("expected HIGH for AuthorizedKeysFile and PermitRootLogin yes, got %+v", sevByEvent)
	}
}

func TestLinuxExt4HiddenFileCapability(t *testing.T) {
	rule := linuxExt4HiddenFileCapability{}
	ts := time.Date(2026, 4, 10, 12, 20, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: standard OS package binaries with expected capabilities.
		{
			ID: "cap-ping", CaseID: "case-w1", Host: "node01.example.invalid",
			EventType: eventLinuxExt4Capability, Timestamp: ts,
			Extra: map[string]string{
				"inode": "20410", "file_path": "/usr/bin/ping", "capabilities": "cap_net_raw=ep",
				"cap_version": "2",
			},
		},
		{
			ID: "cap-tcpdump", CaseID: "case-w1", Host: "node01.example.invalid",
			EventType: eventLinuxExt4Capability, Timestamp: ts,
			Extra: map[string]string{
				"inode": "20411", "file_path": "/usr/sbin/tcpdump", "capabilities": "cap_net_raw,cap_net_admin=eip",
				"cap_version": "2",
			},
		},
		{
			ID: "cap-newuidmap", CaseID: "case-w1", Host: "node01.example.invalid",
			EventType: eventLinuxExt4Capability, Timestamp: ts,
			Extra: map[string]string{
				"inode": "20412", "file_path": "/usr/bin/newuidmap", "capabilities": "cap_setuid+ep",
				"cap_version": "2",
			},
		},
		// Positives: interpreter with cap_setuid, temp binary with cap_bpf, tampered ping with cap_setuid.
		{
			ID: "cap-python", CaseID: "case-w1", Host: "node01.example.invalid",
			EventType: eventLinuxExt4Capability, Timestamp: ts,
			Extra: map[string]string{
				"inode": "51200", "file_path": "/usr/bin/python3.11", "capabilities": "cap_setuid+ep",
				"cap_version": "2", "rootid": "0",
			},
		},
		{
			ID: "cap-tmp", CaseID: "case-w1", Host: "node01.example.invalid",
			EventType: eventLinuxExt4Capability, Timestamp: ts,
			Extra: map[string]string{
				"inode": "91000", "file_path": "/dev/shm/loader", "capabilities": "cap_bpf,cap_sys_admin=ep",
				"cap_version": "3", "rootid": "0",
			},
		},
		{
			ID: "cap-ping-tampered", CaseID: "case-w1", Host: "node01.example.invalid",
			EventType: eventLinuxExt4Capability, Timestamp: ts,
			Extra: map[string]string{
				"inode": "20413", "file_path": "/usr/bin/ping", "capabilities": "cap_net_raw,cap_setuid=ep",
				"cap_version": "2",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityCritical || f.Confidence != model.ConfidenceHigh {
			t.Errorf("unexpected level %s/%s for %s", f.Severity, f.Confidence, f.Title)
		}
	}
}

func TestLinuxExt4OutOfSequenceInode(t *testing.T) {
	rule := linuxExt4OutOfSequenceInode{}
	ts := time.Date(2026, 4, 10, 12, 25, 0, 0, time.UTC)

	events := []model.Event{
		// Negatives: non-system dir without timestomp; tiny delta in /usr/bin without timestomp.
		{
			ID: "ino-varlog", CaseID: "case-w1", Host: "node01.example.invalid",
			EventType: eventLinuxInodeAnomaly, Timestamp: ts,
			Extra: map[string]string{
				"inode": "500000", "file_path": "/var/log/app.log", "directory": "/var/log",
				"dir_median_inode": "400000", "inode_delta": "100000", "timestomp_suspect": "false",
			},
		},
		{
			ID: "ino-small", CaseID: "case-w1", Host: "node01.example.invalid",
			EventType: eventLinuxInodeAnomaly, Timestamp: ts,
			Extra: map[string]string{
				"inode": "131215", "file_path": "/usr/bin/ls", "directory": "/usr/bin",
				"dir_median_inode": "131200", "inode_delta": "15", "timestomp_suspect": "false",
			},
		},
		// Positives: timestomp suspect + large delta in /usr/bin; large positive delta in /usr/sbin.
		{
			ID: "ino-trojan", CaseID: "case-w1", Host: "node01.example.invalid",
			EventType: eventLinuxInodeAnomaly, Timestamp: ts,
			Extra: map[string]string{
				"inode": "985432", "file_path": "/usr/bin/ssh", "directory": "/usr/bin",
				"dir_median_inode": "131200", "inode_delta": "854232",
				"mtime": "2022-04-01T00:00:00Z", "ctime": "2026-04-10T11:55:00Z",
				"timestomp_suspect": "true",
			},
		},
		{
			ID: "ino-jump", CaseID: "case-w1", Host: "node01.example.invalid",
			EventType: eventLinuxInodeAnomaly, Timestamp: ts,
			Extra: map[string]string{
				"inode": "650000", "file_path": "/usr/sbin/sshd", "directory": "/usr/sbin",
				"dir_median_inode": "200000", "inode_delta": "450000",
				"mtime": "2026-04-10T11:50:00Z", "ctime": "2026-04-10T11:50:00Z",
				"timestomp_suspect": "false",
			},
		},
	}

	got := rule.Evaluate(events)
	if len(got) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(got), got)
	}
	for _, f := range got {
		if f.Severity != model.SeverityHigh || f.Confidence != model.ConfidenceHigh {
			t.Errorf("unexpected level %s/%s", f.Severity, f.Confidence)
		}
		if !strings.Contains(f.Description, "median") {
			t.Errorf("expected median explanation in %s", f.Description)
		}
	}
}

func TestLinuxBTMPBruteforceBurst(t *testing.T) {
	rule := linuxBTMPBruteforceBurst{}
	base := time.Date(2026, 4, 10, 14, 0, 0, 0, time.UTC)

	var events []model.Event

	// Negative 1: 9 failures from 198.51.100.10 (below threshold of 10).
	for i := 0; i < 9; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("low-%d", i), CaseID: "case-w1", Host: "edge01.example.invalid",
			EventType: model.EventLogonFailure, Timestamp: base.Add(time.Duration(i) * 20 * time.Second),
			User: "root", NetworkSource: "198.51.100.10",
			Extra: map[string]string{"login_source": "btmp"},
		})
	}

	// Negative 2: 15 non-btmp failures from 198.51.100.11.
	for i := 0; i < 15; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("nonbtmp-%d", i), CaseID: "case-w1", Host: "edge01.example.invalid",
			EventType: model.EventLogonFailure, Timestamp: base.Add(time.Duration(i) * 10 * time.Second),
			User: "root", NetworkSource: "198.51.100.11",
			Extra: map[string]string{"login_source": "auth_log"},
		})
	}

	// Negative 3: 12 undated btmp failures (must be ignored safely).
	for i := 0; i < 12; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("undated-%d", i), CaseID: "case-w1", Host: "edge01.example.invalid",
			EventType: model.EventLogonFailure, User: "root", NetworkSource: "198.51.100.12",
			Extra: map[string]string{"login_source": "btmp"},
		})
	}

	// Positive 1 (MEDIUM): 12 btmp failures in 4 minutes from 198.51.100.42.
	for i := 0; i < 12; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("med-%d", i), CaseID: "case-w1", Host: "edge01.example.invalid",
			EventType: model.EventLogonFailure, Timestamp: base.Add(time.Duration(i) * 20 * time.Second),
			User: "admin", NetworkSource: "198.51.100.42",
			Extra: map[string]string{"login_source": "btmp"},
		})
	}

	// Positive 2 (HIGH via volume >= 50): 55 btmp failures in 5 minutes from 203.0.113.77.
	for i := 0; i < 55; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("vol-%d", i), CaseID: "case-w1", Host: "edge01.example.invalid",
			EventType: model.EventLogonFailure, Timestamp: base.Add(time.Duration(i) * 5 * time.Second),
			User: "root", NetworkSource: "203.0.113.77",
			Extra: map[string]string{"login_source": "btmp"},
		})
	}

	// Positive 3 (HIGH via matching logon success within 30 minutes): 12 failures + success from 192.0.2.55.
	for i := 0; i < 12; i++ {
		events = append(events, model.Event{
			ID: fmt.Sprintf("succfail-%d", i), CaseID: "case-w1", Host: "edge01.example.invalid",
			EventType: model.EventLogonFailure, Timestamp: base.Add(time.Duration(i) * 15 * time.Second),
			User: "deploy", NetworkSource: "192.0.2.55",
			Extra: map[string]string{"login_source": "btmp"},
		})
	}
	events = append(events, model.Event{
		ID: "succ-ok", CaseID: "case-w1", Host: "edge01.example.invalid",
		EventType: model.EventLogonSuccess, Timestamp: base.Add(15 * time.Minute),
		User: "deploy", NetworkSource: "192.0.2.55",
		Extra: map[string]string{"login_source": "wtmp"},
	})

	got := rule.Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(got), got)
	}

	sevByIP := map[string]string{}
	for _, f := range got {
		if f.Confidence != model.ConfidenceHigh {
			t.Errorf("expected high confidence, got %s", f.Confidence)
		}
		for _, ip := range []string{"198.51.100.42", "203.0.113.77", "192.0.2.55"} {
			if strings.Contains(f.Title, ip) {
				sevByIP[ip] = f.Severity
			}
		}
	}
	if sevByIP["198.51.100.42"] != model.SeverityMedium {
		t.Errorf("expected MEDIUM for 198.51.100.42, got %q", sevByIP["198.51.100.42"])
	}
	if sevByIP["203.0.113.77"] != model.SeverityHigh {
		t.Errorf("expected HIGH for 203.0.113.77 (>=50 failures), got %q", sevByIP["203.0.113.77"])
	}
	if sevByIP["192.0.2.55"] != model.SeverityHigh {
		t.Errorf("expected HIGH for 192.0.2.55 (followed by logon success), got %q", sevByIP["192.0.2.55"])
	}
}

func TestLinuxDeepWave1_ZeroTimestamps_InputsEquivalence_AndCatalogBands(t *testing.T) {
	base := time.Date(2026, 4, 10, 15, 0, 0, 0, time.UTC)

	// Build a mixed corpus covering every Wave 1 rule in both undated and dated forms,
	// plus unrelated noise events to verify Inputs() equivalence and catalog band containment.
	mixed := []model.Event{
		{
			ID: "u-uid0", CaseID: "case-inv", Host: "h1.example.invalid",
			EventType: eventLinuxPasswdEntry,
			Extra: map[string]string{
				"username": "ghost", "uid": "0", "gid": "0", "is_uid0": "true",
				"interactive_shell": "true", "shell": "/bin/bash", "config_file": "/etc/passwd",
			},
		},
		{
			ID: "u-shadow", CaseID: "case-inv", CollectionID: "c1", Host: "h1.example.invalid",
			EventType: eventLinuxShadowPosture,
			Extra: map[string]string{
				"username": "ops", "password_status": "empty", "hash_scheme": "none",
				"hashes_redacted": "true", "config_file": "/etc/shadow",
			},
		},
		{
			ID: "u-sudo", CaseID: "case-inv", Host: "h1.example.invalid",
			EventType: eventLinuxSudoersRule,
			Extra: map[string]string{
				"principal": "www-data", "commands": "ALL", "nopasswd": "true",
				"all_commands": "true", "config_file": "/etc/sudoers.d/x",
			},
		},
		{
			ID: "u-sshd-high", CaseID: "case-inv", Host: "h1.example.invalid",
			EventType: eventLinuxSSHDConfig,
			Extra: map[string]string{
				"directive": "PermitRootLogin", "value": "yes", "config_file": "/etc/ssh/sshd_config",
			},
		},
		{
			ID: "u-sshd-crit", CaseID: "case-inv", Host: "h1.example.invalid",
			EventType: eventLinuxSSHDConfig,
			Extra: map[string]string{
				"directive": "PermitEmptyPasswords", "value": "yes", "config_file": "/etc/ssh/sshd_config",
			},
		},
		{
			ID: "u-cap", CaseID: "case-inv", Host: "h1.example.invalid",
			EventType: eventLinuxExt4Capability,
			Extra: map[string]string{
				"inode": "42", "file_path": "/usr/bin/python3", "capabilities": "cap_setuid+ep",
			},
		},
		{
			ID: "u-ino", CaseID: "case-inv", Host: "h1.example.invalid",
			EventType: eventLinuxInodeAnomaly,
			Extra: map[string]string{
				"inode": "999999", "file_path": "/usr/bin/id", "directory": "/usr/bin",
				"dir_median_inode": "10000", "inode_delta": "989999",
				"mtime": "0001-01-01T00:00:00Z", "ctime": "0001-01-01T00:00:00Z",
				"timestomp_suspect": "true",
			},
		},
		{
			ID: "noise-1", CaseID: "case-inv", Host: "h1.example.invalid",
			EventType: eventLinuxGroupEntry,
			Extra:     map[string]string{"group_name": "sudo", "gid": "27", "members": "alice"},
		},
	}
	for i := 0; i < 12; i++ {
		mixed = append(mixed, model.Event{
			ID: fmt.Sprintf("b-med-%d", i), CaseID: "case-inv", Host: "h1.example.invalid",
			EventType: model.EventLogonFailure, Timestamp: base.Add(time.Duration(i) * 15 * time.Second),
			User: "root", NetworkSource: "198.51.100.88",
			Extra: map[string]string{"login_source": "btmp"},
		})
	}
	for i := 0; i < 12; i++ {
		mixed = append(mixed, model.Event{
			ID: fmt.Sprintf("b-high-%d", i), CaseID: "case-inv", Host: "h1.example.invalid",
			EventType: model.EventLogonFailure, Timestamp: base.Add(time.Duration(i) * 15 * time.Second),
			User: "admin", NetworkSource: "203.0.113.88",
			Extra: map[string]string{"login_source": "btmp"},
		})
	}
	mixed = append(mixed, model.Event{
		ID: "b-high-succ", CaseID: "case-inv", Host: "h1.example.invalid",
		EventType: model.EventLogonSuccess, Timestamp: base.Add(10 * time.Minute),
		User: "admin", NetworkSource: "203.0.113.88",
	})

	sevRank := map[string]int{
		model.SeverityLow: 1, model.SeverityMedium: 2, model.SeverityHigh: 3, model.SeverityCritical: 4,
	}
	confRank := map[string]int{
		model.ConfidenceLow: 1, model.ConfidenceMedium: 2, model.ConfidenceHigh: 3,
	}

	src := model.SliceSource(mixed)
	for _, r := range linuxDeepWave1Rules() {
		doc, ok := DocFor(r.ID())
		if !ok {
			t.Fatalf("missing catalog entry for %s", r.ID())
		}

		fullFindings := r.Evaluate(mixed)
		if len(fullFindings) == 0 {
			t.Errorf("expected rule %s to fire on wave1 mixed corpus", r.ID())
		}

		in, ok := r.(interface{ Inputs() model.EventFilter })
		if !ok {
			t.Fatalf("rule %s must implement Inputs()", r.ID())
		}
		filtered, err := src.Load(in.Inputs())
		if err != nil {
			t.Fatal(err)
		}
		typedFindings := r.Evaluate(filtered)
		if mustJSON(t, withoutCreatedAt(fullFindings)) != mustJSON(t, withoutCreatedAt(typedFindings)) {
			t.Errorf("rule %s: findings differ between full event set and Inputs() filter", r.ID())
		}

		for _, f := range fullFindings {
			if strings.Contains(f.Title+" "+f.Description, "0001-01-01") {
				t.Errorf("rule %s printed zero year 0001: %s", r.ID(), f.Description)
			}
			if !f.FirstSeen.IsZero() && f.FirstSeen.Year() < 1900 {
				t.Errorf("rule %s produced invalid FirstSeen year %d", r.ID(), f.FirstSeen.Year())
			}
			if sevRank[f.Severity] < sevRank[doc.BaseSeverity] || sevRank[f.Severity] > sevRank[doc.MaxSeverity] {
				t.Errorf("rule %s severity %q outside catalog band %q..%q", r.ID(), f.Severity, doc.BaseSeverity, doc.MaxSeverity)
			}
			if confRank[f.Confidence] < confRank[doc.BaseConfidence] || confRank[f.Confidence] > confRank[doc.MaxConfidence] {
				t.Errorf("rule %s confidence %q outside catalog band %q..%q", r.ID(), f.Confidence, doc.BaseConfidence, doc.MaxConfidence)
			}
		}
	}
}
