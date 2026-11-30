package detect

import (
	"testing"

	"tracefall/internal/model"
)

func TestSQLServerSpawnsShellRule(t *testing.T) {
	r := sqlServerSpawnsShellRule{}
	events := []model.Event{
		{
			ID:                "p1",
			CaseID:            "c1",
			Host:              "DB01",
			User:              "NT SERVICE\\MSSQLSERVER",
			EventType:         model.EventProcessCreate,
			ParentProcessName: "sqlservr.exe",
			ProcessName:       "powershell.exe",
			ProcessPath:       `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			CommandLine:       `powershell.exe -enc SQBFAFgA`,
		},
		{
			ID:                "p2",
			CaseID:            "c1",
			Host:              "DB01",
			EventType:         model.EventProcessCreate,
			ParentProcessName: "sqlagent.exe",
			ProcessName:       "cmd.exe",
			CommandLine:       `cmd.exe /c dir D:\backups`,
		},
		{
			// Unrelated parent -> must NOT fire
			ID:                "p3",
			CaseID:            "c1",
			Host:              "DB01",
			EventType:         model.EventProcessCreate,
			ParentProcessName: "explorer.exe",
			ProcessName:       "cmd.exe",
		},
	}

	findings := r.Evaluate(events)
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	if findings[0].Severity != model.SeverityCritical {
		t.Fatalf("expected CRITICAL for sqlservr.exe -> encoded powershell, got %s", findings[0].Severity)
	}
	if findings[1].Severity != model.SeverityMedium {
		t.Fatalf("expected MEDIUM for routine sqlagent.exe -> cmd.exe, got %s", findings[1].Severity)
	}
}

func TestSQLTDSSuspiciousWireCommandRule(t *testing.T) {
	r := sqlTDSSuspiciousWireCommandRule{}
	events := []model.Event{
		{
			ID:              "t1",
			CaseID:          "c1",
			EventType:       model.EventNetworkConnection,
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "10.0.0.20",
			NetworkDestPort: 1433,
			Extra: map[string]string{
				"application":     "mssql_tds",
				"tds_packet_type": "rpc",
				"tds_proc_name":   "xp_cmdshell",
				"tds_statement":   "whoami",
			},
		},
		{
			ID:              "t2",
			CaseID:          "c1",
			EventType:       model.EventNetworkConnection,
			NetworkSource:   "10.0.0.5",
			NetworkDest:     "10.0.0.20",
			NetworkDestPort: 1433,
			Extra: map[string]string{
				"application":     "mssql_tds",
				"tds_packet_type": "sql_batch",
				"tds_statement":   "SELECT @@VERSION",
			},
		},
	}

	findings := r.Evaluate(events)
	if len(findings) != 1 || findings[0].Severity != model.SeverityHigh {
		t.Fatalf("expected 1 HIGH TDS finding, got %+v", findings)
	}
}
