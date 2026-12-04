package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWave6_NetworkRedisAbuse_ModuleRCEAndRogueReplication(t *testing.T) {
	base := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			CaseID: "c1", Timestamp: base, EventType: model.EventNetworkRedis,
			ArtifactType: model.ArtifactNetworkCapture, NetworkSource: "10.0.0.50", NetworkDest: "10.0.0.10", NetworkDestPort: 6379,
			Extra: map[string]string{
				"protocol": "redis", "redis_command": "SLAVEOF", "redis_args": "198.51.100.20 21000",
				"redis_indicators": "rogue_replication",
			},
		},
		{
			CaseID: "c1", Timestamp: base.Add(2 * time.Second), EventType: model.EventNetworkRedis,
			ArtifactType: model.ArtifactNetworkCapture, NetworkSource: "10.0.0.50", NetworkDest: "10.0.0.10", NetworkDestPort: 6379,
			Extra: map[string]string{
				"protocol": "redis", "redis_command": "MODULE", "redis_args": "LOAD /tmp/ext.so",
				"redis_indicators": "module_load",
			},
		},
		{
			CaseID: "c1", Timestamp: base.Add(4 * time.Second), EventType: model.EventNetworkRedis,
			ArtifactType: model.ArtifactNetworkCapture, NetworkSource: "10.0.0.50", NetworkDest: "10.0.0.10", NetworkDestPort: 6379,
			Extra: map[string]string{
				"protocol": "redis", "redis_command": "SYSTEM.EXEC", "redis_args": "whoami",
				"redis_indicators": "module_exec",
			},
		},
	}

	findings := (networkRedisAbuseRule{}).Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
	}
	if findings[0].Severity != model.SeverityCritical {
		t.Errorf("got severity %q, want critical", findings[0].Severity)
	}
	if findings[0].RuleID != "network-redis-abuse" {
		t.Errorf("got RuleID %q, want network-redis-abuse", findings[0].RuleID)
	}
}

func TestWave6_NetworkRedisAbuse_ConfigFileOverwriteEscalatesToCritical(t *testing.T) {
	base := time.Date(2026, 3, 1, 11, 0, 0, 0, time.UTC)
	events := []model.Event{
		{
			CaseID: "c1", Timestamp: base, EventType: model.EventNetworkRedis,
			ArtifactType: model.ArtifactNetworkCapture, NetworkSource: "10.0.0.60", NetworkDest: "10.0.0.12", NetworkDestPort: 6379,
			Extra: map[string]string{
				"protocol": "redis", "redis_command": "CONFIG", "redis_args": "SET dir /root/.ssh",
				"redis_indicators": "config_write_path",
			},
		},
		{
			CaseID: "c1", Timestamp: base.Add(time.Second), EventType: model.EventNetworkRedis,
			ArtifactType: model.ArtifactNetworkCapture, NetworkSource: "10.0.0.60", NetworkDest: "10.0.0.12", NetworkDestPort: 6379,
			Extra: map[string]string{
				"protocol": "redis", "redis_command": "SAVE",
				"redis_indicators": "persistence_save",
			},
		},
	}

	findings := (networkRedisAbuseRule{}).Evaluate(events)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	if findings[0].Severity != model.SeverityCritical {
		t.Errorf("got severity %q, want critical", findings[0].Severity)
	}
}

func TestWave6_NetworkRedisAbuse_AuthBruteForceAndAntiNoise(t *testing.T) {
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	// Routine INFO + SLAVEOF NO ONE + 2 AUTH attempts must NOT alert.
	benign := []model.Event{
		{
			CaseID: "c1", Timestamp: base, EventType: model.EventNetworkRedis,
			NetworkSource: "10.0.0.70", NetworkDest: "10.0.0.15", NetworkDestPort: 6379,
			Extra: map[string]string{"redis_command": "INFO", "redis_indicators": "recon_info"},
		},
		{
			CaseID: "c1", Timestamp: base.Add(time.Second), EventType: model.EventNetworkRedis,
			NetworkSource: "10.0.0.70", NetworkDest: "10.0.0.15", NetworkDestPort: 6379,
			Extra: map[string]string{"redis_command": "SLAVEOF", "redis_args": "NO ONE", "redis_indicators": "replication_reset"},
		},
		{
			CaseID: "c1", Timestamp: base.Add(2 * time.Second), EventType: model.EventNetworkRedis,
			NetworkSource: "10.0.0.70", NetworkDest: "10.0.0.15", NetworkDestPort: 6379,
			Extra: map[string]string{"redis_command": "AUTH", "redis_args": "[REDACTED]", "redis_indicators": "auth_attempt"},
		},
	}
	if got := (networkRedisAbuseRule{}).Evaluate(benign); len(got) != 0 {
		t.Fatalf("anti-noise violation on benign Redis traffic: got %d findings (%+v), want 0", len(got), got)
	}

	// 12 AUTH attempts from one source IP must trigger auth_bruteforce.
	var brute []model.Event
	for i := 0; i < 12; i++ {
		brute = append(brute, model.Event{
			CaseID: "c1", Timestamp: base.Add(time.Duration(i) * time.Second), EventType: model.EventNetworkRedis,
			NetworkSource: "10.0.0.99", NetworkDest: "10.0.0.15", NetworkDestPort: 6379,
			Extra: map[string]string{"redis_command": "AUTH", "redis_args": "[REDACTED]", "redis_indicators": "auth_attempt"},
		})
	}
	gotBrute := (networkRedisAbuseRule{}).Evaluate(brute)
	if len(gotBrute) != 1 || gotBrute[0].Severity != model.SeverityMedium {
		t.Fatalf("expected 1 medium AUTH brute-force finding, got %+v", gotBrute)
	}
}
