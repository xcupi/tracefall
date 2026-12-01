package msdb

// Event layer: one row becomes one model.Event plus a bounded, redacted raw
// rendering. Every date stays a LOCAL READING: Event.Timestamp is left zero
// and the reading lives in Extra with an explicit timestamp_basis, matching the
// sqltrace parser's contract. A job definition is configuration; only a
// sysjobhistory row is the Agent's record of an execution.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	localBasis      = "local time; offset not recorded"
	maxSSISTaskText = 4000
	maxRawBytes     = 8192
)

// eventBuilder carries the two facts every event needs that are not in its
// row: which database file was read and which evidence path it came from.
type eventBuilder struct {
	db           *dbReader
	evidencePath string
}

// build converts one row of the named table into an event. The boolean is
// false when the row has no usable identity (which is counted as unmapped by
// the caller, never dropped silently).
func (b eventBuilder) build(table string, r row) (model.Event, bool, error) {
	extra := map[string]string{
		"msdb_database":         b.db.bootInfo.name,
		"msdb_database_version": strconv.Itoa(int(b.db.bootInfo.version)),
		"msdb_object":           "dbo." + table,
		"source_page":           strconv.FormatInt(r.page, 10),
		"source_slot":           strconv.Itoa(r.slot),
	}
	ev := model.Event{
		FilePath:        b.evidencePath,
		ArtifactType:    model.ArtifactMSDB,
		Parser:          parserName,
		SourceReference: fmt.Sprintf("msdb:%s:page=%d:slot=%d", table, r.page, r.slot),
		Confidence:      0.95,
		Extra:           extra,
	}
	var command string
	var ok bool
	switch table {
	case "sysjobs":
		ev.EventType = model.EventMSDBJobDefinition
		ok = b.job(r, extra)
	case "sysjobsteps":
		ev.EventType = model.EventMSDBJobStep
		command, ok = b.step(r, extra)
		ev.CommandLine = command
	case "sysjobhistory":
		ev.EventType = model.EventMSDBJobRun
		ok = b.history(r, extra)
	case "sysjobschedules":
		ev.EventType = model.EventMSDBJobSchedule
		ok = b.jobSchedule(r, extra)
	case "sysschedules":
		ev.EventType = model.EventMSDBSchedule
		ok = b.schedule(r, extra)
	case "sysjobservers":
		ev.EventType = model.EventMSDBJobTarget
		ok = b.jobTarget(r, extra)
	case "sysoperators":
		ev.EventType = model.EventMSDBOperator
		ok = b.operator(r, extra)
	case "sysproxies":
		ev.EventType = model.EventMSDBProxy
		ok = b.proxy(r, extra)
	case "sysssispackages":
		ev.EventType = model.EventMSDBSSISPackage
		ok = b.ssis(r, extra)
	case "backupset":
		ev.EventType = model.EventMSDBBackup
		ok = b.backup(r, extra)
	case "backupmediafamily":
		ev.EventType = model.EventMSDBBackupMedia
		ok = b.backupMedia(r, extra)
	default:
		return ev, false, fmt.Errorf("msdb: no event builder for %s", table)
	}
	return ev, ok, nil
}

func (b eventBuilder) databaseEvent() model.Event {
	extra := map[string]string{
		"msdb_database":         b.db.bootInfo.name,
		"msdb_database_version": strconv.Itoa(int(b.db.bootInfo.version)),
		"msdb_object":           "boot page",
		"source_page":           strconv.Itoa(bootPage),
		"source_slot":           "0",
		"db_name":               b.db.bootInfo.name,
		"db_version":            strconv.Itoa(int(b.db.bootInfo.version)),
		"create_version":        strconv.Itoa(int(b.db.bootInfo.createVersion)),
		"dbid":                  strconv.Itoa(int(b.db.bootInfo.dbID)),
		"next_object_id":        strconv.FormatInt(int64(b.db.bootInfo.nextID), 10),
	}
	if b.db.bootInfo.createdOK {
		extra["date_created_local"] = b.db.bootInfo.created
		extra["timestamp_basis"] = localBasis
	}
	return model.Event{
		FilePath:        b.evidencePath,
		EventType:       model.EventMSDBDatabase,
		ArtifactType:    model.ArtifactMSDB,
		Parser:          parserName,
		SourceReference: fmt.Sprintf("msdb:boot:page=%d:slot=0", bootPage),
		Confidence:      0.95,
		Extra:           extra,
	}
}

func (b eventBuilder) job(r row, extra map[string]string) bool {
	name, ok := r.Text("name")
	if !ok || name == "" {
		return false
	}
	extra["job_name"] = name
	if v, ok := r.GUID("job_id"); ok {
		extra["job_id"] = v
	}
	if v, ok := r.Bytes("job_id"); ok {
		extra["job_id_hex"] = "0x" + strings.ToUpper(fmt.Sprintf("%x", v))
	}
	if v, ok := r.Int("enabled"); ok {
		extra["enabled"] = strconv.FormatBool(v != 0)
	}
	if v, ok := r.RawHex("owner_sid"); ok {
		extra["owner_sid"] = v
	}
	for _, f := range []string{"originating_server_id", "category_id", "start_step_id", "version_number", "delete_level"} {
		if v, ok := r.Int(f); ok {
			extra[f] = strconv.FormatInt(v, 10)
		}
	}
	if v, ok := r.Text("description"); ok && v != "" {
		extra["description"] = Redact(v)
	}
	b.localDate(extra, "date_created_local", r, "date_created")
	b.localDate(extra, "date_modified_local", r, "date_modified")
	return true
}

func (b eventBuilder) step(r row, extra map[string]string) (string, bool) {
	if v, ok := r.GUID("job_id"); ok {
		extra["job_id"] = v
	}
	if v, ok := r.Int("step_id"); ok {
		extra["step_id"] = strconv.FormatInt(v, 10)
	}
	if v, ok := r.Text("step_name"); ok {
		extra["step_name"] = v
	}
	if v, ok := r.Text("subsystem"); ok {
		extra["subsystem"] = v
	}
	command, _ := r.Text("command")
	command = Redact(command)
	if command != "" {
		extra["command"] = command
	}
	if v, ok := r.Text("database_name"); ok && v != "" {
		extra["database_name"] = v
	}
	if v, ok := r.Text("server"); ok && v != "" {
		extra["server"] = v
	}
	for _, f := range []string{"proxy_id", "flags", "cmdexec_success_code", "on_success_action",
		"on_success_step_id", "on_fail_action", "on_fail_step_id", "retry_attempts",
		"retry_interval", "os_run_priority", "last_run_outcome", "last_run_duration",
		"last_run_retries"} {
		if v, ok := r.Int(f); ok {
			extra[f] = strconv.FormatInt(v, 10)
		}
	}
	if v, ok := r.Text("output_file_name"); ok && v != "" {
		extra["output_file_name"] = v
	}
	if d, ok := r.LocalDate("last_run_date"); ok {
		extra["last_run_date_local"] = d
		extra["timestamp_basis"] = localBasis
	}
	if t, ok := r.LocalTime("last_run_time"); ok {
		extra["last_run_time_local"] = t
	}
	if ind := externalProgramIndicators(extra["subsystem"], command); len(ind) > 0 {
		extra["external_program_indicators"] = strings.Join(ind, ",")
	}
	return command, true
}

func (b eventBuilder) history(r row, extra map[string]string) bool {
	if v, ok := r.Int("instance_id"); ok {
		extra["instance_id"] = strconv.FormatInt(v, 10)
	}
	if v, ok := r.GUID("job_id"); ok {
		extra["job_id"] = v
	}
	if v, ok := r.Int("step_id"); ok {
		extra["step_id"] = strconv.FormatInt(v, 10)
	}
	if v, ok := r.Text("step_name"); ok {
		extra["step_name"] = v
	}
	msg, _ := r.Text("message")
	if msg != "" {
		extra["message"] = Redact(msg)
	}
	if v, ok := r.Int("run_status"); ok {
		extra["run_status"] = strconv.FormatInt(v, 10)
		extra["run_status_text"] = runStatusText(v)
	}
	if v, ok := r.Int("run_duration"); ok {
		extra["run_duration"] = strconv.FormatInt(v, 10)
	}
	if v, ok := r.Int("retries_attempted"); ok {
		extra["retries_attempted"] = strconv.FormatInt(v, 10)
	}
	date, dateOK := r.LocalDate("run_date")
	clock, clockOK := r.LocalTime("run_time")
	if dateOK && clockOK {
		extra["timestamp_local"] = date + " " + clock
		extra["timestamp_basis"] = localBasis
	}
	if v, ok := r.Text("server"); ok && v != "" {
		extra["msdb_server_name"] = v
	}
	return true
}

func (b eventBuilder) jobSchedule(r row, extra map[string]string) bool {
	if v, ok := r.Int("schedule_id"); ok {
		extra["schedule_id"] = strconv.FormatInt(v, 10)
	}
	if v, ok := r.GUID("job_id"); ok {
		extra["job_id"] = v
	}
	date, dateOK := r.LocalDate("next_run_date")
	clock, clockOK := r.LocalTime("next_run_time")
	if dateOK && clockOK {
		extra["next_run_local"] = date + " " + clock
		extra["timestamp_basis"] = localBasis
	}
	return true
}

func (b eventBuilder) schedule(r row, extra map[string]string) bool {
	for _, f := range []string{"schedule_id", "enabled", "freq_type", "freq_interval",
		"freq_subday_type", "freq_subday_interval", "freq_relative_interval",
		"freq_recurrence_factor"} {
		if v, ok := r.Int(f); ok {
			extra[f] = strconv.FormatInt(v, 10)
		}
	}
	if v, ok := r.Text("name"); ok {
		extra["schedule_name"] = v
	}
	if v, ok := r.GUID("schedule_uid"); ok {
		extra["schedule_uid"] = v
	}
	if v, ok := r.RawHex("owner_sid"); ok {
		extra["owner_sid"] = v
	}
	for _, pair := range [][2]string{{"active_start_date", "active_start_date_local"}, {"active_end_date", "active_end_date_local"}} {
		if d, ok := r.LocalDate(pair[0]); ok {
			extra[pair[1]] = d
			extra["timestamp_basis"] = localBasis
		}
	}
	for _, pair := range [][2]string{{"active_start_time", "active_start_time_local"}, {"active_end_time", "active_end_time_local"}} {
		if t, ok := r.LocalTime(pair[0]); ok {
			extra[pair[1]] = t
		}
	}
	b.localDate(extra, "date_created_local", r, "date_created")
	b.localDate(extra, "date_modified_local", r, "date_modified")
	return true
}

func (b eventBuilder) jobTarget(r row, extra map[string]string) bool {
	if v, ok := r.GUID("job_id"); ok {
		extra["job_id"] = v
	}
	for _, f := range []string{"server_id", "last_run_outcome", "last_run_duration"} {
		if v, ok := r.Int(f); ok {
			extra[f] = strconv.FormatInt(v, 10)
		}
	}
	if v, ok := r.Text("last_outcome_message"); ok && v != "" {
		extra["last_outcome_message"] = Redact(v)
	}
	date, dateOK := r.LocalDate("last_run_date")
	clock, clockOK := r.LocalTime("last_run_time")
	if dateOK && clockOK {
		extra["last_run_local"] = date + " " + clock
		extra["timestamp_basis"] = localBasis
	}
	return true
}

func (b eventBuilder) operator(r row, extra map[string]string) bool {
	if v, ok := r.Int("id"); ok {
		extra["operator_id"] = strconv.FormatInt(v, 10)
	}
	if v, ok := r.Text("name"); ok {
		extra["operator_name"] = v
	}
	if v, ok := r.Int("enabled"); ok {
		extra["enabled"] = strconv.FormatBool(v != 0)
	}
	for _, f := range []string{"email_address", "pager_address", "netsend_address"} {
		if v, ok := r.Text(f); ok && v != "" {
			extra[f] = v
		}
	}
	if v, ok := r.Int("category_id"); ok {
		extra["category_id"] = strconv.FormatInt(v, 10)
	}
	for _, pair := range [][2]string{{"last_email_date", "last_email_date_local"}, {"last_pager_date", "last_pager_date_local"}, {"last_netsend_date", "last_netsend_date_local"}} {
		if d, ok := r.LocalDate(pair[0]); ok {
			extra[pair[1]] = d
			extra["timestamp_basis"] = localBasis
		}
	}
	return true
}

func (b eventBuilder) proxy(r row, extra map[string]string) bool {
	if v, ok := r.Int("proxy_id"); ok {
		extra["proxy_id"] = strconv.FormatInt(v, 10)
	}
	if v, ok := r.Text("name"); ok {
		extra["proxy_name"] = v
	}
	if v, ok := r.Int("credential_id"); ok {
		extra["credential_id"] = strconv.FormatInt(v, 10)
	}
	if v, ok := r.Int("enabled"); ok {
		extra["enabled"] = strconv.FormatBool(v != 0)
	}
	if v, ok := r.Text("description"); ok && v != "" {
		extra["description"] = Redact(v)
	}
	if v, ok := r.RawHex("user_sid"); ok {
		extra["user_sid"] = v
	}
	b.localDate(extra, "credential_date_created_local", r, "credential_date_created")
	return true
}

func (b eventBuilder) ssis(r row, extra map[string]string) bool {
	if v, ok := r.Text("name"); ok {
		extra["package_name"] = v
	}
	if v, ok := r.GUID("id"); ok {
		extra["package_id"] = v
	}
	if v, ok := r.Text("description"); ok && v != "" {
		extra["description"] = Redact(v)
	}
	for _, f := range []string{"packageformat", "packagetype", "vermajor", "verminor", "verbuild"} {
		if v, ok := r.Int(f); ok {
			extra[f] = strconv.FormatInt(v, 10)
		}
	}
	if v, ok := r.Bit("isencrypted"); ok {
		extra["isencrypted"] = strconv.FormatBool(v)
	}
	b.localDate(extra, "date_created_local", r, "createdate")
	data, hasData := r.Bytes("packagedata")
	extra["packagedata_length"] = strconv.Itoa(len(data))
	if !hasData || len(data) == 0 {
		extra["ssis_status"] = "no package data recorded"
		return true
	}
	text := decodeUTF16(data)
	text = strings.TrimPrefix(text, "\ufeff")
	if !strings.Contains(text, "<DTS:Executable") {
		extra["ssis_status"] = "package data is not UTF-16 DTS XML (encrypted or a binary format); only metadata is reported"
		return true
	}
	tasks, err := extractSSISTasks(text)
	if err != nil {
		extra["ssis_status"] = "package XML could not be parsed in full: " + err.Error()
	}
	if len(tasks) > 0 {
		for i := range tasks {
			tasks[i].Command = Redact(tasks[i].Command)
		}
		cmds, types := renderSSISTasks(tasks)
		extra["ssis_task_count"] = strconv.Itoa(len(tasks))
		extra["ssis_task_types"] = types
		extra["ssis_tasks"] = cmds
	} else {
		extra["ssis_task_count"] = "0"
	}
	return true
}

func (b eventBuilder) backup(r row, extra map[string]string) bool {
	for _, f := range []string{"backup_set_id", "media_set_id", "position"} {
		if v, ok := r.Int(f); ok {
			extra[f] = strconv.FormatInt(v, 10)
		}
	}
	if v, ok := r.GUID("backup_set_uuid"); ok {
		extra["backup_set_uuid"] = v
	}
	for _, f := range []string{"name", "database_name", "server_name", "machine_name", "user_name"} {
		if v, ok := r.Text(f); ok && v != "" {
			extra[f] = v
		}
	}
	if v, ok := r.Text("server_name"); ok && v != "" {
		extra["msdb_server_name"] = v
	}
	if v, ok := r.Text("type"); ok && v != "" {
		extra["backup_type"] = v
		extra["backup_type_text"] = backupTypeText(v)
	}
	b.localDate(extra, "database_creation_date_local", r, "database_creation_date")
	b.localDate(extra, "backup_start_local", r, "backup_start_date")
	b.localDate(extra, "backup_finish_local", r, "backup_finish_date")
	return true
}

func (b eventBuilder) backupMedia(r row, extra map[string]string) bool {
	if v, ok := r.Int("media_set_id"); ok {
		extra["media_set_id"] = strconv.FormatInt(v, 10)
	}
	if v, ok := r.Int("family_sequence_number"); ok {
		extra["family_sequence_number"] = strconv.FormatInt(v, 10)
	}
	if v, ok := r.Text("physical_device_name"); ok && v != "" {
		extra["physical_device_name"] = v
	}
	if v, ok := r.Text("logical_device_name"); ok && v != "" {
		extra["logical_device_name"] = v
	}
	return extra["physical_device_name"] != "" || extra["logical_device_name"] != ""
}

// localDate stores one datetime column as a local reading and marks the basis.
func (b eventBuilder) localDate(extra map[string]string, key string, r row, column string) {
	if v, ok := r.DateTime(column); ok {
		extra[key] = v
		extra["timestamp_basis"] = localBasis
	}
}

var msdbLocalDateKeys = []string{
	"timestamp_local",
	"backup_start_local",
	"last_run_local",
	"date_modified_local",
	"date_created_local",
	"next_run_local",
	"credential_date_created_local",
}

var msdbLocalLayouts = []string{
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
}

// applyTimeBasis converts an undated MSDB event's primary local reading to UTC
// when the collection's host TimeZoneInformation bias is available.
func applyTimeBasis(ev *model.Event, basis *parsers.TimeBasis) bool {
	if ev == nil || basis == nil || !ev.Timestamp.IsZero() {
		return false
	}
	for _, key := range msdbLocalDateKeys {
		raw := strings.TrimSpace(ev.Extra[key])
		if raw == "" {
			continue
		}
		for _, layout := range msdbLocalLayouts {
			if local, err := time.ParseInLocation(layout, raw, time.UTC); err == nil {
				ev.Timestamp = local.Add(time.Duration(basis.ActiveBiasMinutes) * time.Minute).UTC()
				if ev.Extra == nil {
					ev.Extra = map[string]string{}
				}
				ev.Extra["timestamp_basis"] = "local_converted_via_system_tz"
				if basis.Source != "" {
					ev.Extra["timestamp_zone_source"] = basis.Source
				}
				return true
			}
		}
	}
	return false
}

func runStatusText(v int64) string {
	switch v {
	case 0:
		return "failed"
	case 1:
		return "succeeded"
	case 2:
		return "retry"
	case 3:
		return "canceled"
	case 4:
		return "in progress"
	}
	return "unrecognized status"
}

func backupTypeText(v string) string {
	switch v {
	case "D":
		return "full"
	case "I":
		return "differential"
	case "L":
		return "log"
	case "F":
		return "file or filegroup"
	case "G":
		return "differential file"
	case "P":
		return "partial"
	case "Q":
		return "differential partial"
	}
	return "other"
}

// externalProgramIndicators lists, as a fact about the text, the external
// program or command surfaces a job command names. It does not judge intent
// and does not claim the command ran.
func externalProgramIndicators(subsystem, command string) []string {
	if command == "" && subsystem == "" {
		return nil
	}
	low := strings.ToLower(command)
	var out []string
	add := func(label string, present bool) {
		if present {
			out = append(out, label)
		}
	}
	add("powershell", strings.Contains(low, "powershell") || strings.Contains(low, "pwsh"))
	add("cmd", strings.Contains(low, "cmd.exe") || strings.Contains(low, "cmd /c") ||
		strings.Contains(low, "cmdshell") || strings.Contains(low, "cmd.exe /"))
	add("curl", strings.Contains(low, "curl"))
	add("wget", strings.Contains(low, "wget"))
	add("url", strings.Contains(low, "http://") || strings.Contains(low, "https://") || strings.Contains(low, "ftp://"))
	add("xp_cmdshell", strings.Contains(low, "xp_cmdshell"))
	add("sp_oa", strings.Contains(low, "sp_oa") || strings.Contains(low, "sp_oacreate") ||
		strings.Contains(low, "sp_oamethod"))
	// The subsystem is a stored fact about how the Agent would run the step,
	// independent of whether the command text names an interpreter.
	switch strings.ToLower(subsystem) {
	case "powershell":
		add("subsystem_powershell", true)
	case "cmdexec":
		add("subsystem_cmdexe", true)
	}
	sort.Strings(out)
	return out
}

// renderRaw is the bounded, redacted field dump an analyst can check the event
// against. It is never a hex dump of the record: that would reproduce any
// credential the text carries.
func renderRaw(extra map[string]string) string {
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		v := extra[k]
		if v == "" {
			continue
		}
		fmt.Fprintf(&b, "%s=%q ", k, v)
		if b.Len() > maxRawBytes {
			b.WriteString("…(truncated)")
			break
		}
	}
	return b.String()
}
