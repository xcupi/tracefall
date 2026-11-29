package sqltrace

import "tracefall/internal/model"

// The event classes of SQL Trace, from the SQL Server catalogue
// (sp_trace_setevent / sys.trace_events). The ids are the public ones; the
// names are the engine's own. An id outside this table is reported as
// "unknown" and counted unmapped rather than given a guessed name.

var eventNames = map[uint16]string{
	10:  "RPC:Completed",
	11:  "RPC:Starting",
	12:  "SQL:BatchCompleted",
	13:  "SQL:BatchStarting",
	14:  "Audit Login",
	15:  "Audit Logout",
	16:  "Attention",
	17:  "ExistingConnection",
	18:  "Audit Server Starts and Stops",
	19:  "DTCTransaction",
	20:  "Audit Login Failed",
	21:  "EventLog",
	22:  "ErrorLog",
	23:  "Lock:Released",
	24:  "Lock:Acquired",
	25:  "Lock:Deadlock",
	26:  "Lock:Cancel",
	27:  "Lock:Timeout",
	28:  "Degree of Parallelism Event",
	32:  "Reserved",
	33:  "Exception",
	34:  "SP:CacheMiss",
	35:  "SP:CacheInsert",
	36:  "SP:CacheRemove",
	37:  "SP:Recompile",
	38:  "SP:CacheHit",
	39:  "Deprecated",
	40:  "SQL:StmtStarting",
	41:  "SQL:StmtCompleted",
	42:  "SP:Starting",
	43:  "SP:Completed",
	44:  "SP:StmtStarting",
	45:  "SP:StmtCompleted",
	46:  "Object:Created",
	47:  "Object:Deleted",
	48:  "Reserved",
	49:  "Reserved",
	50:  "SQL Transaction",
	51:  "Scan:Started",
	52:  "Scan:Stopped",
	53:  "CursorOpen",
	54:  "TransactionLog",
	55:  "Hash Warning",
	58:  "Auto Stats",
	59:  "Lock:Deadlock Chain",
	60:  "Lock:Escalation",
	61:  "OLE DB Errors",
	67:  "Execution Warnings",
	68:  "Showplan Text (Unencoded)",
	69:  "Sort Warnings",
	70:  "CursorPrepare",
	71:  "Prepare SQL",
	72:  "Exec Prepared SQL",
	73:  "Unprepare SQL",
	74:  "CursorExecute",
	75:  "CursorRecompile",
	76:  "CursorImplicitConversion",
	77:  "CursorUnprepare",
	78:  "CursorClose",
	79:  "Missing Column Statistics",
	80:  "Missing Join Predicate",
	81:  "Server Memory Change",
	92:  "Data File Auto Grow",
	93:  "Log File Auto Grow",
	94:  "Data File Auto Shrink",
	95:  "Log File Auto Shrink",
	96:  "Showplan Text",
	97:  "Showplan All",
	98:  "Showplan Statistics Profile",
	99:  "Reserved",
	100: "RPC Output Parameter",
	101: "Reserved",
	102: "Audit Database Scope GDR",
	103: "Audit Object GDR Event",
	104: "Audit AddLogin Event",
	105: "Audit Login GDR Event",
	106: "Audit Login Change Property Event",
	107: "Audit Login Change Password Event",
	108: "Audit Add Login to Server Role Event",
	109: "Audit Add DB User Event",
	110: "Audit Add Member to DB Role Event",
	111: "Audit Add Role Event",
	112: "Audit App Role Change Password Event",
	113: "Audit Statement Permission Event",
	114: "Audit Schema Object Access Event",
	115: "Audit Backup/Restore Event",
	116: "Audit DBCC Event",
	117: "Audit Change Audit Event",
	118: "Audit Object Derived Permission Event",
	119: "OLEDB Call Event",
	120: "OLEDB QueryInterface Event",
	121: "OLEDB DataRead Event",
	122: "Showplan XML",
	123: "SQL:FullTextQuery",
	124: "Broker:Conversation",
	125: "Deprecation Announcement",
	126: "Deprecation Final Support",
	127: "Exchange Spill Event",
	128: "Audit Database Management Event",
	129: "Audit Database Object Management Event",
	130: "Audit Database Principal Management Event",
	131: "Audit Schema Object Management Event",
	132: "Audit Server Principal Impersonation Event",
	133: "Audit Database Principal Impersonation Event",
	134: "Audit Server Object Take Ownership Event",
	135: "Audit Database Object Take Ownership Event",
	136: "Broker:Conversation Group",
	137: "Blocked Process Report",
	138: "Broker:Connection",
	139: "Broker:Forwarded Message Sent",
	140: "Broker:Forwarded Message Dropped",
	141: "Broker:Message Classify",
	142: "Broker:Transmission",
	143: "Broker:Queue Disabled",
	146: "Showplan XML Statistics Profile",
	148: "Deadlock Graph",
	149: "Broker:Remote Message Acknowledgement",
	150: "Trace File Close",
	151: "Reserved",
	152: "Audit Change Database Owner",
	153: "Audit Schema Object Take Ownership Event",
	154: "Reserved",
	155: "FT:Crawl Started",
	156: "FT:Crawl Stopped",
	157: "FT:Crawl Aborted",
	158: "Audit Broker Conversation",
	159: "Audit Broker Login",
	160: "Broker:Message Undeliverable",
	161: "Broker:Corrupted Message",
	162: "User Error Message",
	163: "Broker:Activation",
	164: "Object:Altered",
	165: "Performance statistics",
	166: "SQL:StmtRecompile",
	167: "Database Mirroring State Change",
	168: "Showplan XML For Query Compile",
	169: "Showplan All For Query Compile",
	170: "Audit Server Scope GDR Event",
	171: "Audit Server Object GDR Event",
	172: "Audit Database Object GDR Event",
	173: "Audit Server Operation Event",
	175: "Audit Server Alter Trace Event",
	176: "Audit Server Object Management Event",
	177: "Audit Server Principal Management Event",
	178: "Audit Database Operation Event",
	180: "Audit Database Object Access Event",
	181: "TM: Begin Tran starting",
	182: "TM: Begin Tran completed",
	183: "TM: Promote Tran starting",
	184: "TM: Promote Tran completed",
	185: "TM: Commit Tran starting",
	186: "TM: Commit Tran completed",
	187: "TM: Rollback Tran starting",
	188: "TM: Rollback Tran completed",
	189: "Lock:Timeout (timeout > 0)",
	190: "Progress Report: Online Index Operation",
	191: "TM: Save Tran starting",
	192: "TM: Save Tran completed",
	193: "Background Job Error",
	194: "OLEDB Provider Information",
	195: "Mount Tape",
	196: "Assembly Load",
	197: "Reserved",
	198: "XQuery Static Type",
	199: "QN: subscription",
	200: "QN: parameter table",
	201: "QN: template",
	202: "QN: dynamics",
	212: "Bitmap Warning",
	213: "Database Suspect Data Page",
	214: "CPU threshold exceeded",
	215: "PreConnect:Starting",
	216: "PreConnect:Completed",
	217: "Plan Guide Successful",
	218: "Plan Guide Unsuccessful",
	235: "Audit Fulltext",
}

// Event classes the parser interprets. Everything else named by the catalogue
// is still emitted, with its own name, as a generic trace event; an id the
// catalogue does not name is emitted as "unknown" and counted unmapped.
var (
	permissionEvents = map[uint16]bool{
		102: true, 103: true, 105: true, 113: true, 114: true, 118: true,
		170: true, 171: true, 172: true, 180: true,
	}
	principalEvents = map[uint16]bool{
		104: true, 106: true, 107: true, 108: true, 109: true, 110: true, 111: true, 112: true,
		128: true, 129: true, 130: true, 131: true, 132: true, 133: true, 134: true, 135: true,
		152: true, 153: true, 173: true, 176: true, 177: true, 178: true,
	}
)

// classify returns the event's recorded name, the Tracefall event type it maps
// to, and whether the catalogue names it. "Reserved" ids are named but not
// interpreted, so they count as unmapped like an unknown id.
func classify(ev uint16) (name, typ string, mapped bool) {
	name, known := eventNames[ev]
	if !known || name == "Reserved" {
		return "unknown", model.EventSQLTraceEvent, false
	}
	switch ev {
	case 14:
		return name, model.EventSQLTraceLogin, true
	case 15:
		return name, model.EventSQLTraceLogout, true
	case 18:
		return name, model.EventSQLTraceServerStartStop, true
	case 20:
		return name, model.EventSQLTraceLoginFailed, true
	case 22:
		return name, model.EventSQLTraceErrorLog, true
	case 46:
		return name, model.EventSQLTraceObjectCreated, true
	case 47:
		return name, model.EventSQLTraceObjectDeleted, true
	case 164:
		return name, model.EventSQLTraceObjectAltered, true
	case 175:
		return name, model.EventSQLTraceAlterTrace, true
	case 117:
		return name, model.EventSQLTraceAuditChange, true
	}
	if permissionEvents[ev] {
		return name, model.EventSQLTracePermission, true
	}
	if principalEvents[ev] {
		return name, model.EventSQLTracePrincipalChange, true
	}
	return name, model.EventSQLTraceEvent, true
}
