package msdb

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func parseFixture(t *testing.T) (parsers.ParseResult, map[string][]model.Event) {
	t.Helper()
	path := buildFixtureMDF(t, fixtureTables())
	p := New()
	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	byType := map[string][]model.Event{}
	for _, e := range res.Events {
		byType[e.EventType] = append(byType[e.EventType], e)
	}
	return res, byType
}

func TestParseFixtureEmitsOneEventPerRowOfEveryTable(t *testing.T) {
	res, byType := parseFixture(t)
	want := map[string]int{
		model.EventMSDBDatabase:      1,
		model.EventMSDBJobDefinition: 3,
		model.EventMSDBJobStep:       2,
		model.EventMSDBJobRun:        2,
		model.EventMSDBJobSchedule:   1,
		model.EventMSDBSchedule:      1,
		model.EventMSDBJobTarget:     1,
		model.EventMSDBOperator:      1,
		model.EventMSDBProxy:         1,
		model.EventMSDBSSISPackage:   1,
		model.EventMSDBBackup:        1,
		model.EventMSDBBackupMedia:   1,
	}
	for typ, n := range want {
		if len(byType[typ]) != n {
			t.Errorf("%s: %d events, want %d", typ, len(byType[typ]), n)
		}
	}
	if len(res.Events) != 16 {
		t.Fatalf("%d events in total, want 16", len(res.Events))
	}
	for i, e := range res.Events {
		if e.ArtifactType != model.ArtifactMSDB || e.Parser != parserName {
			t.Fatalf("event %d provenance = %s/%s", i, e.ArtifactType, e.Parser)
		}
		if !e.Timestamp.IsZero() {
			t.Fatalf("event %d carries an instant %v; local readings must stay local", i, e.Timestamp)
		}
		if e.SourceReference == "" {
			t.Fatalf("event %d has no source reference", i)
		}
		if e.Extra["msdb_database"] != "msdb" || e.Extra["msdb_database_version"] != "904" {
			t.Fatalf("event %d database = %q/%q", i, e.Extra["msdb_database"], e.Extra["msdb_database_version"])
		}
		if i < len(res.Raw) && res.Raw[i].SourceReference != e.SourceReference {
			t.Fatalf("raw evidence %d is not paired with its event", i)
		}
	}
}

func TestJobEventCarriesOwnerEnabledAndLocalDates(t *testing.T) {
	_, byType := parseFixture(t)
	var job model.Event
	for _, e := range byType[model.EventMSDBJobDefinition] {
		if e.Extra["job_name"] == "BackupFull.Subplan_1" {
			job = e
		}
	}
	if job.EventType == "" {
		t.Fatal("the synthetic backup job is missing")
	}
	if job.Extra["enabled"] != "true" {
		t.Errorf("enabled = %q, want true", job.Extra["enabled"])
	}
	if got := job.Extra["job_id"]; got == "" || strings.Count(got, "-") != 4 {
		t.Errorf("job_id = %q, want a canonical GUID", got)
	}
	if job.Extra["date_created_local"] != "2023-07-06 06:29:10.000" {
		t.Errorf("date_created_local = %q", job.Extra["date_created_local"])
	}
	if job.Extra["timestamp_basis"] != "local time; offset not recorded" {
		t.Errorf("timestamp_basis = %q", job.Extra["timestamp_basis"])
	}
	if job.Extra["description"] != "nightly full backup" {
		t.Errorf("description = %q", job.Extra["description"])
	}
}

func TestJobStepRedactsSecretsAndFlagsExternalPrograms(t *testing.T) {
	_, byType := parseFixture(t)
	steps := byType[model.EventMSDBJobStep]
	if len(steps) != 2 {
		t.Fatalf("%d steps", len(steps))
	}
	var monitor, cmd model.Event
	for _, e := range steps {
		switch e.Extra["step_name"] {
		case "Monitor":
			monitor = e
		case "Cmd":
			cmd = e
		}
	}
	if strings.Contains(monitor.Extra["command"], "SYNTHETIC-SECRET") {
		t.Fatalf("the secret survived redaction: %q", monitor.Extra["command"])
	}
	if !strings.Contains(monitor.Extra["command"], "***REDACTED***") {
		t.Fatalf("the password assignment was not redacted: %q", monitor.Extra["command"])
	}
	if got := monitor.Extra["external_program_indicators"]; got != "" {
		t.Errorf("a TSQL step was flagged as %q", got)
	}
	if got := cmd.Extra["external_program_indicators"]; !strings.Contains(got, "cmd") {
		t.Errorf("CMDSHELL step indicators = %q, want cmd", got)
	}
	if cmd.CommandLine != cmd.Extra["command"] {
		t.Error("the command text is not on the event's command line")
	}
}

func TestJobRunKeepsTheLocalReadingAndServer(t *testing.T) {
	_, byType := parseFixture(t)
	runs := byType[model.EventMSDBJobRun]
	if len(runs) != 2 {
		t.Fatalf("%d runs", len(runs))
	}
	run := runs[0]
	if run.Extra["timestamp_local"] != "2026-07-06 06:29:10" {
		t.Fatalf("timestamp_local = %q", run.Extra["timestamp_local"])
	}
	if run.Extra["run_status"] != "1" || run.Extra["run_status_text"] != "succeeded" {
		t.Fatalf("run status = %q/%q", run.Extra["run_status"], run.Extra["run_status_text"])
	}
	if run.Extra["msdb_server_name"] != "HOST\\INST" {
		t.Fatalf("server = %q", run.Extra["msdb_server_name"])
	}
	if run.Extra["message"] != "The job succeeded." {
		t.Fatalf("message = %q", run.Extra["message"])
	}
	if !run.Timestamp.IsZero() {
		t.Fatal("a local run time was converted to an instant")
	}
}

func TestSSISPackageExtractsOnlyTheTaskCommands(t *testing.T) {
	_, byType := parseFixture(t)
	pkgs := byType[model.EventMSDBSSISPackage]
	if len(pkgs) != 1 {
		t.Fatalf("%d packages", len(pkgs))
	}
	p := pkgs[0]
	if p.Extra["package_name"] != "NightlyLoad" {
		t.Fatalf("package = %q", p.Extra["package_name"])
	}
	if !strings.Contains(p.Extra["ssis_tasks"], "cmd.exe /c whoami") {
		t.Errorf("ExecuteProcess command missing: %q", p.Extra["ssis_tasks"])
	}
	if !strings.Contains(p.Extra["ssis_tasks"], "SELECT 1; EXEC sp_who") {
		t.Errorf("SQL Task statement missing: %q", p.Extra["ssis_tasks"])
	}
	if !strings.Contains(p.Extra["ssis_task_types"], "Microsoft.ExecuteProcess") {
		t.Errorf("task types = %q", p.Extra["ssis_task_types"])
	}
	if strings.Contains(p.Extra["ssis_tasks"], "<DTS:Executable") {
		t.Error("the full package XML leaked into the event")
	}
}

func TestBackupAndMediaEventsCarryPathDatabaseAndType(t *testing.T) {
	_, byType := parseFixture(t)
	backup := byType[model.EventMSDBBackup]
	if len(backup) != 1 {
		t.Fatalf("%d backups", len(backup))
	}
	b := backup[0]
	if b.Extra["database_name"] != "DBAPP" || b.Extra["backup_type"] != "D" {
		t.Fatalf("backup = %q/%q", b.Extra["database_name"], b.Extra["backup_type"])
	}
	if b.Extra["backup_start_local"] != "2023-07-06 06:29:10.000" {
		t.Fatalf("start = %q", b.Extra["backup_start_local"])
	}
	if b.Extra["msdb_server_name"] != "HOST\\INST" {
		t.Fatalf("server = %q", b.Extra["msdb_server_name"])
	}
	media := byType[model.EventMSDBBackupMedia]
	if len(media) != 1 || media[0].Extra["physical_device_name"] != `H:\Backup\DB.bak` {
		t.Fatalf("media = %+v", media)
	}
}

func TestCoverageListsEveryTableAndTheUnreadOne(t *testing.T) {
	res, _ := parseFixture(t)
	cov := res.Coverage
	if cov == nil || cov.EmittedEvents == nil || *cov.EmittedEvents != len(res.Events) {
		t.Fatalf("coverage = %+v", cov)
	}
	seen := map[string]model.CoverageTable{}
	for _, tb := range cov.Tables {
		seen[tb.Table] = tb
	}
	for _, name := range []string{"sysjobs", "sysjobsteps", "sysjobhistory", "sysjobschedules",
		"sysschedules", "sysjobservers", "sysoperators", "sysproxies", "sysssispackages",
		"backupset", "backupmediafamily"} {
		tb, ok := seen[name]
		if !ok {
			t.Errorf("coverage does not list %s", name)
			continue
		}
		if !tb.Interpreted || tb.Event == "" || tb.Rows == 0 {
			t.Errorf("%s coverage = %+v", name, tb)
		}
	}
	if tb, ok := seen["an_unread_table"]; !ok || tb.Interpreted {
		t.Errorf("the unread table is not reported as unread: %+v", tb)
	}
	if cov.RecordsRead == 0 || cov.Mapped != len(res.Events) || cov.Undated != len(res.Events) {
		t.Errorf("counts read=%d mapped=%d undated=%d events=%d", cov.RecordsRead, cov.Mapped, cov.Undated, len(res.Events))
	}
	joined := strings.Join(cov.Notes, " | ")
	if !strings.Contains(joined, "MSDBLog.ldf") {
		t.Errorf("coverage does not say the mdf may be older than the log: %v", cov.Notes)
	}
}

func TestStreamDeliversBatchesAndHonoursCancellation(t *testing.T) {
	path := buildFixtureMDF(t, fixtureTables())
	p := New()
	var events int
	batches := 0
	cov, err := p.ParseStream(context.Background(), path, parsers.ParseContext{}, func(b parsers.ParseResult) error {
		batches++
		events += len(b.Events)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if batches == 0 || events != 16 || cov == nil || *cov.EmittedEvents != 16 {
		t.Fatalf("batches=%d events=%d cov=%+v", batches, events, cov)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cov, err = p.ParseStream(ctx, path, parsers.ParseContext{}, func(parsers.ParseResult) error { return nil })
	if err == nil {
		t.Fatal("a cancelled parse returned no error")
	}
	if cov == nil {
		t.Fatal("a cancelled parse returned no coverage")
	}
}

func TestParseRefusesAFileThatIsNotAnMDF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "MSDBData.mdf")
	if err := os.WriteFile(path, []byte(strings.Repeat("not a database", 1000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if New().ConfirmContent([]byte(strings.Repeat("x", 512))) {
		t.Fatal("arbitrary bytes were confirmed as an msdb data file")
	}
	if _, err := New().Parse(path); err == nil {
		t.Fatal("a non-MDF was parsed without an error")
	}
	if !New().Detect(`C:\MSSQL\DATA\MSDBData.mdf`) || New().Detect(`C:\MSSQL\DATA\model.mdf`) {
		t.Fatal("Detect does not claim exactly MSDBData.mdf")
	}
}

func TestIndicatorsRecordTheSubsystemAsAFact(t *testing.T) {
	ps := externalProgramIndicators("PowerShell", "Get-Item SQLSERVER:\\SQLPolicy\\x")
	if !strings.Contains(strings.Join(ps, ","), "subsystem_powershell") {
		t.Fatalf("a PowerShell step's indicators = %v", ps)
	}
	cmd := externalProgramIndicators("CmdExec", "echo hi")
	if !strings.Contains(strings.Join(cmd, ","), "subsystem_cmdexe") {
		t.Fatalf("a CmdExec step's indicators = %v", cmd)
	}
	if got := externalProgramIndicators("TSQL", "select 1"); len(got) != 0 {
		t.Fatalf("a TSQL step with no external text = %v", got)
	}
}
