package msdb

import (
	"testing"

	"tracefall/internal/model"
)

// fixtureTables is the Agent-table set the unit tests read: every table the
// parser interprets, with a handful of rows whose values exercise the
// interesting cases (nulls, a secret in a command, a bit, an SSIS package).
func fixtureTables() []fkTable {
	created := putDateTime(7005000, 45111)
	modified := putDateTime(7005001, 45111)
	guid20 := putGUID(0x20)

	jobs := []column{
		col("job_id", 1, 36, 16, 0),
		col("name", 2, 231, 256, 0),
		col("enabled", 3, 48, 1, 3),
		col("description", 4, 231, 1024, 0),
		col("date_created", 5, 61, 8, 23),
		col("date_modified", 6, 61, 8, 23),
	}
	jobRow := func(g []byte, name string, enabled byte, desc string, nullDesc bool) []byte {
		fixed := append([]byte(nil), g...)
		fixed = append(fixed, enabled)
		fixed = append(fixed, created...)
		fixed = append(fixed, modified...)
		var nullmap [1]byte
		vars := [][]byte{putNVarChar(name), putNVarChar(desc)}
		if nullDesc {
			nullmap[0] |= 1 << 3
			vars = vars[:1]
		}
		return buildPrimaryRecord(fixed, len(jobs), nullmap[:], vars)
	}
	jobsRows := [][]byte{
		jobRow(putGUID(0x10), "BackupFull.Subplan_1", 1, "nightly full backup", false),
		jobRow(guid20, "DBA - Monitor Queries and Locking", 0, "", false),
		jobRow(putGUID(0x30), "Job with no description", 1, "", true),
	}

	stepsCols := []column{
		col("job_id", 1, 36, 16, 0),
		col("step_id", 2, 56, 4, 10),
		col("step_name", 3, 231, 256, 0),
		col("subsystem", 4, 231, 80, 0),
		col("command", 5, 231, -1, 0),
		col("database_name", 6, 231, 256, 0),
		col("proxy_id", 7, 56, 4, 10),
		col("on_success_action", 8, 48, 1, 3),
		col("on_fail_action", 9, 48, 1, 3),
	}
	stepRow := func(name, subsystem, command, db string) []byte {
		fixed := append([]byte(nil), guid20...)
		fixed = append(fixed, putInt(1)...)
		fixed = append(fixed, putInt(0)...)
		fixed = append(fixed, 1, 2)
		return buildPrimaryRecord(fixed, len(stepsCols), nil,
			[][]byte{putNVarChar(name), putNVarChar(subsystem), putNVarChar(command), putNVarChar(db)})
	}
	stepsRows := [][]byte{
		stepRow("Monitor", "TSQL", "EXEC msdb.dbo.sp_update_job @job_name=N'X', @password=N'SYNTHETIC-SECRET'", "msdb"),
		stepRow("Cmd", "CMDSHELL", "cmd.exe /c whoami", "master"),
	}

	histCols := []column{
		col("instance_id", 1, 56, 4, 10),
		col("job_id", 2, 36, 16, 0),
		col("step_id", 3, 56, 4, 10),
		col("step_name", 4, 231, 256, 0),
		col("message", 5, 231, 8000, 0),
		col("run_status", 6, 56, 4, 10),
		col("run_date", 7, 56, 4, 10),
		col("run_time", 8, 56, 4, 10),
		col("run_duration", 9, 56, 4, 10),
		col("server", 10, 231, 256, 0),
	}
	histRow := func(instance int32, status, date, at, dur int32, msg string) []byte {
		fixed := append(putInt(instance), guid20...)
		fixed = append(fixed, putInt(0)...)
		fixed = append(fixed, putInt(status)...)
		fixed = append(fixed, putInt(date)...)
		fixed = append(fixed, putInt(at)...)
		fixed = append(fixed, putInt(dur)...)
		return buildPrimaryRecord(fixed, len(histCols), nil,
			[][]byte{putNVarChar("(Job outcome)"), putNVarChar(msg), putNVarChar("HOST\\INST")})
	}
	histRows := [][]byte{
		histRow(42, 1, 20260706, 62910, 4, "The job succeeded."),
		histRow(43, 0, 20260706, 70000, 12, "The job failed."),
	}

	schedCols := []column{
		col("schedule_id", 1, 56, 4, 10), col("job_id", 2, 36, 16, 0),
		col("next_run_date", 3, 56, 4, 10), col("next_run_time", 4, 56, 4, 10),
	}
	schedRows := [][]byte{func() []byte {
		fixed := append(putInt(7), guid20...)
		fixed = append(fixed, putInt(20260707)...)
		fixed = append(fixed, putInt(100)...)
		return buildPrimaryRecord(fixed, len(schedCols), nil, nil)
	}()}

	schedulesCols := []column{
		col("schedule_id", 1, 56, 4, 10), col("name", 2, 231, 256, 0),
		col("enabled", 3, 56, 4, 10), col("freq_type", 4, 56, 4, 10),
		col("active_start_date", 5, 56, 4, 10), col("active_start_time", 6, 56, 4, 10),
		col("date_created", 7, 61, 8, 23),
	}
	schedulesRows := [][]byte{func() []byte {
		fixed := append(putInt(7), putInt(1)...)
		fixed = append(fixed, putInt(4)...)
		fixed = append(fixed, putInt(20260101)...)
		fixed = append(fixed, putInt(100)...)
		fixed = append(fixed, created...)
		return buildPrimaryRecord(fixed, len(schedulesCols), nil, [][]byte{putNVarChar("nightly")})
	}()}

	observerCols := []column{
		col("job_id", 1, 36, 16, 0), col("server_id", 2, 56, 4, 10),
		col("last_run_outcome", 3, 48, 1, 3), col("last_run_date", 4, 56, 4, 10),
		col("last_run_time", 5, 56, 4, 10),
	}
	observerRows := [][]byte{func() []byte {
		fixed := append([]byte(nil), guid20...)
		fixed = append(fixed, putInt(0)...)
		fixed = append(fixed, 1)
		fixed = append(fixed, putInt(20260706)...)
		fixed = append(fixed, putInt(62910)...)
		return buildPrimaryRecord(fixed, len(observerCols), nil, [][]byte{putNVarChar("succeeded")})
	}()}

	operatorCols := []column{
		col("id", 1, 56, 4, 10), col("name", 2, 231, 256, 0),
		col("enabled", 3, 48, 1, 3), col("email_address", 4, 231, 200, 0),
	}
	operatorRows := [][]byte{func() []byte {
		fixed := append(putInt(1), 1)
		return buildPrimaryRecord(fixed, len(operatorCols), nil,
			[][]byte{putNVarChar("DBA"), putNVarChar("dba@example.invalid")})
	}()}

	proxyCols := []column{
		col("proxy_id", 1, 56, 4, 10), col("name", 2, 231, 256, 0),
		col("enabled", 3, 48, 1, 3), col("user_sid", 4, 165, 85, 0),
	}
	proxyRows := [][]byte{func() []byte {
		fixed := append(putInt(1), 1)
		return buildPrimaryRecord(fixed, len(proxyCols), nil,
			[][]byte{putNVarChar("proxy"), {0x01, 0x05, 0x00, 0x00}})
	}()}

	ssisCols := []column{
		col("name", 1, 231, 256, 0), col("id", 2, 36, 16, 0),
		col("packagedata", 3, 34, 16, 0), col("packageformat", 4, 56, 4, 10),
		col("isencrypted", 5, 104, 1, 3),
	}
	pkg := `<?xml version="1.0"?><DTS:Executable xmlns:DTS="www.microsoft.com/SqlServer/Dts" DTS:ExecutableType="Microsoft.Package">` +
		`<DTS:Executable DTS:ExecutableType="Microsoft.ExecuteProcess"><DTS:ObjectData>` +
		`<DTS:Property DTS:Name="Executable">cmd.exe</DTS:Property>` +
		`<DTS:Property DTS:Name="Arguments">/c whoami</DTS:Property>` +
		`</DTS:ObjectData></DTS:Executable>` +
		`<DTS:Executable DTS:ExecutableType="Microsoft.ExecuteSQLTask">` +
		`<DTS:Property DTS:Name="SqlStatementSource">SELECT 1; EXEC sp_who</DTS:Property>` +
		`</DTS:Executable></DTS:Executable>`
	ssisRows := [][]byte{func() []byte {
		fixed := append([]byte(nil), putGUID(0x40)...)
		fixed = append(fixed, putInt(1)...)
		fixed = append(fixed, 0) // bit: not encrypted
		return buildPrimaryRecord(fixed, len(ssisCols), nil,
			[][]byte{putNVarChar("NightlyLoad"), putNVarChar(pkg)})
	}()}

	backupCols := []column{
		col("backup_set_id", 1, 56, 4, 10), col("backup_set_uuid", 2, 36, 16, 0),
		col("media_set_id", 3, 56, 4, 10), col("name", 4, 231, 256, 0),
		col("database_name", 5, 231, 256, 0), col("server_name", 6, 231, 256, 0),
		col("machine_name", 7, 231, 256, 0), col("user_name", 8, 231, 256, 0),
		col("type", 9, 175, 1, 0),
		col("backup_start_date", 10, 61, 8, 23), col("backup_finish_date", 11, 61, 8, 23),
	}
	backupRows := [][]byte{func() []byte {
		fixed := append(putInt(1), putGUID(0x50)...)
		fixed = append(fixed, putInt(1)...)
		fixed = append(fixed, 'D')
		fixed = append(fixed, putDateTime(7005000, 45111)...)
		fixed = append(fixed, putDateTime(7005003, 45111)...)
		return buildPrimaryRecord(fixed, len(backupCols), nil, [][]byte{
			putNVarChar("DB_backup_2023"), putNVarChar("DBAPP"),
			putNVarChar("HOST\\INST"), putNVarChar("HOST"), putNVarChar("svc-agent"),
		})
	}()}

	mediaCols := []column{
		col("media_set_id", 1, 56, 4, 10),
		col("physical_device_name", 2, 231, 520, 0),
		col("logical_device_name", 3, 231, 256, 0),
	}
	mediaRows := [][]byte{func() []byte {
		return buildPrimaryRecord(putInt(1), len(mediaCols), nil,
			[][]byte{putNVarChar(`H:\Backup\DB.bak`), putNVarChar("")})
	}()}

	return []fkTable{
		{name: "sysjobs", id: 1001, auObj: 501, cols: jobs, records: jobsRows},
		{name: "sysjobsteps", id: 1002, auObj: 502, cols: stepsCols, records: stepsRows},
		{name: "sysjobhistory", id: 1003, auObj: 503, cols: histCols, records: histRows},
		{name: "sysjobschedules", id: 1004, auObj: 504, cols: schedCols, records: schedRows},
		{name: "sysschedules", id: 1005, auObj: 505, cols: schedulesCols, records: schedulesRows},
		{name: "sysjobservers", id: 1006, auObj: 506, cols: observerCols, records: observerRows},
		{name: "sysoperators", id: 1007, auObj: 507, cols: operatorCols, records: operatorRows},
		{name: "sysproxies", id: 1008, auObj: 508, cols: proxyCols, records: proxyRows},
		{name: "sysssispackages", id: 1009, auObj: 509, cols: ssisCols, records: ssisRows},
		{name: "backupset", id: 1010, auObj: 510, cols: backupCols, records: backupRows},
		{name: "backupmediafamily", id: 1011, auObj: 511, cols: mediaCols, records: mediaRows},
	}
}

func TestFixtureBootstrapsBothCatalogues(t *testing.T) {
	d, err := openDatabase(buildFixtureMDF(t, fixtureTables()))
	if err != nil {
		t.Fatalf("openDatabase: %v", err)
	}
	defer d.Close()
	if d.bootInfo.name != "msdb" || d.bootInfo.version != 904 || d.bootInfo.dbID != 4 {
		t.Fatalf("boot = %+v", d.bootInfo)
	}
	if d.bootInfo.created != "2019-09-24 14:21:42.340" {
		t.Fatalf("boot creation = %q", d.bootInfo.created)
	}
	if _, ok := d.object("sysjobs"); !ok {
		t.Fatal("sysjobs was not discovered")
	}
	if _, ok := d.object("no_such_table"); ok {
		t.Fatal("a missing object was reported as present")
	}
	td, err := d.table("sysjobs")
	if err != nil {
		t.Fatalf("table sysjobs: %v", err)
	}
	if len(td.cols) != 6 || td.layout.fixedTotal != 33 {
		t.Fatalf("sysjobs layout = %d columns, %d fixed bytes", len(td.cols), td.layout.fixedTotal)
	}
	var rows int
	stats, err := d.scanTable(td, func(page int64, slot int, r row) error {
		rows++
		if got, _ := r.Text("name"); got == "" {
			t.Errorf("row %d has no name", slot)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scanTable: %v", err)
	}
	if rows != 3 || stats.rows != 3 || stats.ghosts != 0 || stats.failed != 0 {
		t.Fatalf("rows=%d stats=%+v", rows, stats)
	}
}

func TestFixtureMissingTableIsAnErrorNotZeroEvents(t *testing.T) {
	tables := fixtureTables()
	tables = tables[1:] // drop sysjobs
	d, err := openDatabase(buildFixtureMDF(t, tables))
	if err != nil {
		t.Fatalf("openDatabase: %v", err)
	}
	defer d.Close()
	if _, err := d.table("sysjobs"); err == nil {
		t.Fatal("a missing required table produced no error")
	}
}

func TestFixtureEmptyTableIsZeroRowsNotAnError(t *testing.T) {
	tables := fixtureTables()
	for i := range tables {
		if tables[i].name == "sysoperators" {
			tables[i].records = nil
			tables[i].empty = true
		}
	}
	path := buildFixtureMDF(t, tables)
	d, err := openDatabase(path)
	if err != nil {
		t.Fatalf("openDatabase: %v", err)
	}
	td, err := d.table("sysoperators")
	if err != nil {
		t.Fatalf("an empty table was reported as an error: %v", err)
	}
	if len(td.pages) != 0 {
		t.Fatalf("empty table has %d pages", len(td.pages))
	}
	stats, err := d.scanTable(td, func(int64, int, row) error { return nil })
	if err != nil || stats.rows != 0 || stats.failed != 0 {
		t.Fatalf("scan = %+v, %v", stats, err)
	}
	d.Close()

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	found := false
	for _, tb := range res.Coverage.Tables {
		if tb.Table == "sysoperators" {
			found = true
			if tb.Rows != 0 || !tb.Interpreted || tb.Event != model.EventMSDBOperator {
				t.Fatalf("empty table coverage = %+v", tb)
			}
		}
	}
	if !found {
		t.Fatal("the empty table is missing from coverage")
	}
	for _, e := range res.Events {
		if e.EventType == model.EventMSDBOperator {
			t.Fatal("an event was emitted for an empty table")
		}
	}
}

func TestFixtureCountsGhostRecordsInsteadOfEmittingThem(t *testing.T) {
	tables := fixtureTables()
	ghost := append([]byte(nil), tables[0].records[0]...)
	ghost[0] = 0x10 | (6 << 1)
	tables[0].records = append(tables[0].records, ghost)
	d, err := openDatabase(buildFixtureMDF(t, tables))
	if err != nil {
		t.Fatalf("openDatabase: %v", err)
	}
	defer d.Close()
	td, err := d.table("sysjobs")
	if err != nil {
		t.Fatal(err)
	}
	var rows int
	stats, err := d.scanTable(td, func(int64, int, row) error { rows++; return nil })
	if err != nil {
		t.Fatalf("scanTable: %v", err)
	}
	if rows != 3 || stats.ghosts != 1 {
		t.Fatalf("rows=%d ghosts=%d", rows, stats.ghosts)
	}
}
