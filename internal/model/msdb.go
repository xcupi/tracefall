package model

// An msdb data file (MSDBData.mdf) is the SQL Server Agent's own database:
// it holds the job definitions an attacker can create or alter, the command
// text of every job step, the recorded outcome of each run, the schedules
// that decide when a job runs, the stored SSIS packages, and the backup and
// restore history of every database on the instance.
//
// Tracefall reads the file's pages directly. Nothing here executes SQL,
// attaches the database to a server, or replays the transaction log, so an
// event is a statement about what the msdb database RECORDED, not proof that
// a command ran at the time the Agent says it did. In particular:
//
//   - Job and schedule dates, job-history run_date/run_time and backup dates
//     are SQL Server's LOCAL clock with no zone recorded. They are reported
//     as readings (Extra["timestamp_local"]) and never converted to UTC, so
//     Event.Timestamp stays zero for every event this parser emits.
//   - The .mdf is a checkpoint, not the whole story: writes still in
//     MSDBLog.ldf after the last checkpoint are not in it, and a page torn by
//     the extraction is reported as a coverage failure rather than silently
//     skipped.
//   - A job definition proves the job was CONFIGURED. Only sysjobhistory
//     records an execution, and only the Agent wrote that row.
const (
	// ArtifactMSDB is one SQL Server msdb data file. It is deliberately a
	// single artifact type: the file is the container, and the job, step,
	// history, schedule, package and backup rows are its events.
	ArtifactMSDB = "sql_msdb_database"

	// EventMSDBDatabase describes the database itself: its name, version
	// and recorded creation time from the boot page. One per file.
	EventMSDBDatabase = "sql_msdb_database"

	// EventMSDBJobDefinition is one dbo.sysjobs row: the job's name,
	// owner SID, enabled flag and recorded creation/modification times.
	EventMSDBJobDefinition = "sql_msdb_job_definition"

	// EventMSDBJobStep is one dbo.sysjobsteps row: the step's subsystem,
	// database, proxy and command text. The command is program text, not a
	// record of execution.
	EventMSDBJobStep = "sql_msdb_job_step"

	// EventMSDBJobRun is one dbo.sysjobhistory row: the Agent's recorded
	// outcome of one step or of the job as a whole, with its local
	// run_date/run_time and duration.
	EventMSDBJobRun = "sql_msdb_job_run"

	// EventMSDBJobSchedule is one dbo.sysjobschedules row: the link from a
	// job to a schedule, with the next run reading the Agent stored.
	EventMSDBJobSchedule = "sql_msdb_job_schedule"

	// EventMSDBSchedule is one dbo.sysschedules row: the schedule's own
	// definition and active window.
	EventMSDBSchedule = "sql_msdb_schedule"

	// EventMSDBJobTarget is one dbo.sysjobservers row: which server is
	// responsible for a job and its last recorded outcome there.
	EventMSDBJobTarget = "sql_msdb_job_target"

	// EventMSDBOperator is one dbo.sysoperators row: a notification target
	// with its addresses and last-contact readings.
	EventMSDBOperator = "sql_msdb_operator"

	// EventMSDBProxy is one dbo.sysproxies row: the credential a job step
	// can run under. The credential secret itself is not in msdb and is not
	// read here.
	EventMSDBProxy = "sql_msdb_proxy"

	// EventMSDBSSISPackage is one dbo.sysssispackages row: package
	// metadata plus the command text of its ExecuteProcess and Execute SQL
	// Task executables, extracted as text. The package is NOT executed and
	// its full XML is not emitted.
	EventMSDBSSISPackage = "sql_msdb_ssis_package"

	// EventMSDBBackup is one dbo.backupset row: a recorded backup or
	// restore operation with its database, server, type and local times.
	EventMSDBBackup = "sql_msdb_backup"

	// EventMSDBBackupMedia is one dbo.backupmediafamily row: the device
	// path a backup set was written to or read from.
	EventMSDBBackupMedia = "sql_msdb_backup_media"
)
