package model

// A SQL Server trace file (the always-on default trace, log_*.trc) records the
// engine's own event stream: login attempts with client host, application and
// login name, permission and principal changes, object DDL, server start/stop
// and error-log messages. Its clock is the server's LOCAL clock with no zone,
// so these events keep a zero Timestamp and the reading in Extra; the artifact
// is not proof of completed execution, only of what the engine recorded.
const (
	ArtifactSQLTrace = "sql_trace_file"

	// EventSQLTrace* name the trace's own event classes. They are kept
	// distinct from the ERRORLOG-derived types so two sources that can
	// describe the same attempt are never added together by a count.
	EventSQLTraceLogin           = "sql_trace_login"
	EventSQLTraceLoginFailed     = "sql_trace_login_failed"
	EventSQLTraceLogout          = "sql_trace_logout"
	EventSQLTraceServerStartStop = "sql_trace_server_start_stop"
	EventSQLTraceErrorLog        = "sql_trace_error_log"
	EventSQLTraceObjectCreated   = "sql_trace_object_created"
	EventSQLTraceObjectDeleted   = "sql_trace_object_deleted"
	EventSQLTraceObjectAltered   = "sql_trace_object_altered"
	EventSQLTracePrincipalChange = "sql_trace_principal_change"
	EventSQLTracePermission      = "sql_trace_permission_change"
	EventSQLTraceAuditChange     = "sql_trace_audit_change"
	EventSQLTraceAlterTrace      = "sql_trace_alter_trace"
	EventSQLTraceEvent           = "sql_trace_event"
)
