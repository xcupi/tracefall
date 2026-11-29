package msdb

// Temporary validation helper (removed before the patch): writes the case's
// per-table CSV extracts from a real msdb file.

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"tracefall/internal/model"
)

func TestCSVExtract(t *testing.T) {
	path := os.Getenv("MSDB_REAL_MDF")
	dir := os.Getenv("MSDB_CSV_DIR")
	host := os.Getenv("MSDB_HOST")
	if path == "" || dir == "" || host == "" {
		t.Skip("set MSDB_REAL_MDF, MSDB_CSV_DIR and MSDB_HOST")
	}
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	byType := map[string][]model.Event{}
	jobName := map[string]string{}
	for _, e := range res.Events {
		byType[e.EventType] = append(byType[e.EventType], e)
		if e.EventType == model.EventMSDBJobDefinition {
			jobName[e.Extra["job_id"]] = e.Extra["job_name"]
		}
	}
	write := func(name string, header []string, rows [][]string) {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		w := csv.NewWriter(f)
		_ = w.Write(header)
		for _, r := range rows {
			_ = w.Write(r)
		}
		w.Flush()
		if err := w.Error(); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	var jobs, steps, schedules, history, backups [][]string
	for _, e := range byType[model.EventMSDBJobDefinition] {
		jobs = append(jobs, []string{host, e.Extra["job_id"], e.Extra["job_name"], e.Extra["enabled"],
			e.Extra["owner_sid"], e.Extra["category_id"], e.Extra["start_step_id"],
			e.Extra["date_created_local"], e.Extra["date_modified_local"], e.Extra["description"]})
	}
	for _, e := range byType[model.EventMSDBJobStep] {
		steps = append(steps, []string{host, e.Extra["job_id"], jobName[e.Extra["job_id"]],
			e.Extra["step_id"], e.Extra["step_name"], e.Extra["subsystem"], e.Extra["database_name"],
			e.Extra["server"], e.Extra["proxy_id"], e.Extra["on_success_action"], e.Extra["on_fail_action"],
			e.Extra["command"], e.Extra["external_program_indicators"]})
	}
	schedName := map[string]string{}
	for _, e := range byType[model.EventMSDBSchedule] {
		schedName[e.Extra["schedule_id"]] = e.Extra["schedule_name"]
		schedules = append(schedules, []string{host, e.Extra["schedule_id"], "", "", e.Extra["schedule_name"],
			e.Extra["enabled"], e.Extra["freq_type"], e.Extra["freq_interval"],
			e.Extra["active_start_date_local"], e.Extra["active_start_time_local"]})
	}
	for _, e := range byType[model.EventMSDBJobSchedule] {
		schedules = append(schedules, []string{host, e.Extra["schedule_id"], e.Extra["job_id"],
			jobName[e.Extra["job_id"]], schedName[e.Extra["schedule_id"]], "", "", "", e.Extra["next_run_local"], ""})
	}
	for _, e := range byType[model.EventMSDBJobRun] {
		history = append(history, []string{host, e.Extra["instance_id"], e.Extra["job_id"],
			jobName[e.Extra["job_id"]], e.Extra["step_id"], e.Extra["step_name"], e.Extra["run_status"],
			e.Extra["run_status_text"], e.Extra["timestamp_local"], e.Extra["run_duration"],
			e.Extra["msdb_server_name"], e.Extra["message"]})
	}
	for _, e := range byType[model.EventMSDBBackup] {
		backups = append(backups, []string{host, e.Extra["backup_set_id"], e.Extra["media_set_id"],
			e.Extra["database_name"], e.Extra["server_name"], e.Extra["machine_name"], e.Extra["user_name"],
			e.Extra["backup_type"], e.Extra["backup_start_local"], e.Extra["backup_finish_local"], e.Extra["name"]})
	}
	write("jobs.csv", []string{"host", "job_id", "name", "enabled", "owner_sid", "category_id", "start_step_id", "date_created_local", "date_modified_local", "description"}, jobs)
	write("jobsteps.csv", []string{"host", "job_id", "job_name", "step_id", "step_name", "subsystem", "database_name", "server", "proxy_id", "on_success_action", "on_fail_action", "command_redacted", "external_program_indicators"}, steps)
	write("schedules.csv", []string{"host", "schedule_id", "job_id", "job_name", "schedule_name", "enabled", "freq_type", "freq_interval", "active_start_date_local", "active_start_time_local"}, schedules)
	write("jobhistory.csv", []string{"host", "instance_id", "job_id", "job_name", "step_id", "step_name", "run_status", "run_status_text", "timestamp_local", "run_duration", "server", "message_redacted"}, history)
	write("backupset.csv", []string{"host", "backup_set_id", "media_set_id", "database_name", "server_name", "machine_name", "user_name", "type", "backup_start_local", "backup_finish_local", "name"}, backups)

	// A machine-readable census for the report.
	type tableRow struct {
		Table string `json:"table"`
		Rows  int    `json:"rows"`
		Event string `json:"event,omitempty"`
	}
	var census []tableRow
	for _, tb := range res.Coverage.Tables {
		census = append(census, tableRow{tb.Table, tb.Rows, tb.Event})
	}
	sort.Slice(census, func(i, j int) bool { return census[i].Table < census[j].Table })
	out := map[string]any{
		"host": host, "file": path, "events": len(res.Events),
		"counts": byTypeCounts(byType), "coverage": res.Coverage, "census": census,
		"job_count": len(jobs), "step_count": len(steps), "history_count": len(history),
		"backup_count": len(backups),
	}
	b, _ := json.MarshalIndent(out, "", " ")
	if err := os.WriteFile(filepath.Join(dir, "summary.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s: jobs=%d steps=%d schedules=%d history=%d backups=%d events=%d",
		dir, len(jobs), len(steps), len(schedules), len(history), len(backups), len(res.Events))
}

func byTypeCounts(m map[string][]model.Event) map[string]int {
	out := map[string]int{}
	for k, v := range m {
		out[k] = len(v)
	}
	return out
}
