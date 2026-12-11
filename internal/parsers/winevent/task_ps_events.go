package winevent

import (
	"sort"
	"strings"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

const taskSchedulerProvider = "Microsoft-Windows-TaskScheduler"
const taskSchedulerChannel = "Microsoft-Windows-TaskScheduler/Operational"
const classicPowerShellProvider = "PowerShell"
const classicPowerShellChannel = "Windows PowerShell"

// Bounds for parsing the classic PowerShell Data strings.
const (
	psMaxValueBytes   = 16 << 10 // bytes of one Data value that are scanned
	psMaxLines        = 64       // lines scanned per Data value
	psMaxFieldBytes   = 512      // bytes kept for general extracted fields
	psMaxCommandBytes = 1536     // bytes kept for HostApplication / CommandLine
)

// normalizeTaskPSEvent maps Task Scheduler and classic PowerShell records.
// These IDs are reserved: on any other provider or channel they are claimed
// but not mapped, so they are never reinterpreted.
func normalizeTaskPSEvent(ev *model.Event, in Input) (handled, mapped bool) {
	p := in.Data
	is := func(channel, provider string) bool {
		return strings.EqualFold(in.Channel, channel) && strings.EqualFold(in.Provider, provider)
	}
	switch in.EventID {
	case 100, 102, 129, 200, 201, 202:
		if !is(taskSchedulerChannel, taskSchedulerProvider) {
			return true, false
		}
		ev.EventType = model.EventScheduledTaskRun
		setExtra(ev, "task_name", p["TaskName"])
		setExtra(ev, "task_instance_id", firstNonEmpty(p["InstanceId"], p["TaskInstanceId"]))
		ev.Extra["outcome"] = "observed"
		var meaning string
		switch in.EventID {
		case 100, 102:
			ev.User = strings.TrimSpace(dashToEmpty(p["UserContext"]))
			setExtra(ev, "user_context", p["UserContext"])
			if in.EventID == 100 {
				ev.Extra["action"] = "task_started"
				meaning = "Task Scheduler recorded that a task instance started."
			} else {
				ev.Extra["action"] = "task_completed"
				meaning = "Task Scheduler recorded that a task instance completed."
			}
		case 129:
			ev.Extra["action"] = "task_process_launched"
			setExtra(ev, "process_id", p["ProcessID"])
			setExtra(ev, "process_path", cmdsem.Redact(p["Path"]))
			setExtra(ev, "priority", p["Priority"])
			meaning = "Task Scheduler recorded that it launched a process for the task."
		case 200, 201:
			setExtra(ev, "action_name", cmdsem.Redact(p["ActionName"]))
			setExtra(ev, "engine_pid", p["EnginePID"])
			if in.EventID == 200 {
				ev.Extra["action"] = "task_action_started"
				meaning = "Task Scheduler recorded that a task action started."
			} else {
				ev.Extra["action"] = "task_action_completed"
				// Completion is the scheduler observation, not proof of program
				// success. Preserve presence and the decoded literal, as for 202.
				if value, recorded := p["ResultCode"]; recorded {
					ev.Extra["result_code"] = value
				}
				meaning = "Task Scheduler recorded that a task action completed, with the result code shown."
			}
		case 202:
			// The event definition reports action failure, independently of the
			// ResultCode literal. Do not decode it as HRESULT or infer success
			// from zero, an unknown code, or an absent field. Preserve even
			// malformed/empty recorded tokens; EnginePID is not a payload PID.
			ev.User = "" // Neither CSV's row user nor the logging SID establishes an actor.
			ev.Extra["action"] = "task_action_failed"
			ev.Extra["outcome"] = "failure"
			delete(ev.Extra, "task_instance_id") // 202 records TaskInstanceId, not InstanceId.
			for src, dst := range map[string]string{"TaskName": "task_name", "TaskInstanceId": "task_instance_id", "EnginePID": "engine_pid", "ResultCode": "result_code"} {
				if value, recorded := p[src]; recorded {
					ev.Extra[dst] = value
				}
			}
			setExtra(ev, "action_name", cmdsem.Redact(p["ActionName"]))
			meaning = "Task Scheduler reported a task action failure. The outcome is scheduler-reported, not inferred from the result code."
		}
		ev.Extra["evidence_meaning"] = meaning
		ev.Extra["limitations"] = "A scheduler-side observation of one record. Records sharing task_instance_id are correlated by that value only and are not merged; a missing record is not proof the step did not happen. Does not show what the launched program did, and a result code is retained as recorded without interpretation. Action text is redacted and may be incomplete. 129 carries no instance id."
		if in.EventID == 202 {
			ev.Extra["limitations"] = "Observation of Task Scheduler-reported action failure only (scheduler-reported outcome). Does not establish task start, process launch, payload effects, causality, maliciousness, actor identity or privilege. ResultCode is retained exactly as recorded without numeric interpretation; missing fields remain unknown. EnginePID identifies the recorded scheduler engine, not a payload process. Action text is redacted and may be incomplete. Instance identifiers do not by themselves prove effects or causality; records are not merged."
		}
	case 106, 140, 141, 142:
		if !is(taskSchedulerChannel, taskSchedulerProvider) {
			return true, false
		}
		ev.EventType = model.EventScheduledTaskChange
		ev.User = strings.TrimSpace(dashToEmpty(p["UserName"]))
		setExtra(ev, "task_name", p["TaskName"])
		ev.Extra["action"] = map[int]string{106: "task_registered", 140: "task_updated", 141: "task_deleted", 142: "task_disabled"}[in.EventID]
		ev.Extra["outcome"] = "observed"
		ev.Extra["evidence_meaning"] = "Task Scheduler recorded a task configuration change: " + ev.Extra["action"] + "."
		ev.Extra["limitations"] = "Configuration only; does not establish that the task ran or what its actions did. The user shown is as recorded by the scheduler."
	case 107, 108, 110, 119, 322:
		if !is(taskSchedulerChannel, taskSchedulerProvider) {
			return true, false
		}
		if strings.TrimSpace(p["TaskName"]) == "" {
			return true, false // no task named: under-specified.
		}
		// Microsoft's message templates: 107 "launched the %2 instance of task
		// %1 due to a time trigger", 108 "...triggered by an event trigger", 110
		// "...for user %3", 119 "launched the %3 instance of task %1 due to user
		// %2 logon", 322 "did not launch task %1 because instance %2 of the same
		// task is already running". These are scheduler launch/trigger records
		// with their own type: only 100/102/129/200/201/202 are run records.
		ev.EventType = model.EventScheduledTaskLaunch
		ev.User = ""
		setExtra(ev, "task_name", p["TaskName"])
		ev.Extra["outcome"] = "observed"
		var meaning string
		switch in.EventID {
		case 107:
			ev.Extra["action"] = "task_launched_time_trigger"
			meaning = "Task Scheduler recorded that it launched an instance of the task due to a time trigger."
		case 108:
			ev.Extra["action"] = "task_launched_event_trigger"
			meaning = "Task Scheduler recorded that it launched an instance of the task because an event trigger fired."
		case 110:
			ev.Extra["action"] = "task_launched_for_user"
			ev.User = strings.TrimSpace(dashToEmpty(p["UserContext"]))
			setRecorded(ev, "user_context", p, "UserContext")
			meaning = "Task Scheduler recorded that it launched an instance of the task for user (the user shown)."
		case 119:
			ev.Extra["action"] = "task_launched_logon_trigger"
			ev.User = strings.TrimSpace(dashToEmpty(p["UserName"]))
			setRecorded(ev, "logon_user", p, "UserName")
			meaning = "Task Scheduler recorded that it launched an instance of the task due to a logon trigger (the user shown logged on)."
		case 322:
			ev.Extra["action"] = "task_launch_ignored_instance_running"
			ev.Extra["outcome"] = "ignored"
			meaning = "Task Scheduler recorded that it did NOT launch the task because an instance of the same task was already running (launch request ignored)."
		}
		if in.EventID == 322 {
			// %2 here is the instance that was already running, not a new run.
			setRecorded(ev, "existing_instance_id", p, "TaskInstanceId")
		} else {
			setRecorded(ev, "task_instance_id", p, "InstanceId")
		}
		ev.Extra["evidence_meaning"] = meaning
		ev.Extra["limitations"] = "A scheduler-side launch or trigger record. It does not establish that the task's action ran, what it did, or that it succeeded: see the run records (100, 129, 200, 201, 202) for those, and a missing one is not proof they did not occur. Instance ids correlate records only by that value; nothing is merged. The user shown, if any, is as recorded by the scheduler and is not an actor finding."
		if in.EventID == 322 {
			ev.Extra["limitations"] = "The scheduler did not launch the task for this request (the launch was ignored), so this record is not a task run and does not establish that any action ran. The instance id is the instance already running at that time, not a new instance. It does not establish why the earlier instance was still running, and missing run records are not proof of anything."
		}
	case 400, 403, 600:
		if !is(classicPowerShellChannel, classicPowerShellProvider) {
			return true, false
		}
		ev.EventType = model.EventPowerShellEngineLifecycle
		fields := psDataFields(p)
		setExtra(ev, "host_name", fields["HostName"])
		setExtra(ev, "host_version", fields["HostVersion"])
		setExtra(ev, "engine_version", fields["EngineVersion"])
		setExtra(ev, "host_application", cmdsem.Redact(fields["HostApplication"]))
		switch in.EventID {
		case 400:
			ev.Extra["action"] = "engine_started"
			setExtra(ev, "new_engine_state", fields["NewEngineState"])
		case 403:
			ev.Extra["action"] = "engine_stopped"
			setExtra(ev, "new_engine_state", fields["NewEngineState"])
		case 600:
			ev.Extra["action"] = "provider_started"
			setExtra(ev, "provider_name", fields["ProviderName"])
			setExtra(ev, "new_provider_state", fields["NewProviderState"])
		}
		ev.Extra["outcome"] = "observed"
		ev.Extra["evidence_meaning"] = "Windows PowerShell recorded an engine lifecycle change: " + ev.Extra["action"] + "."
		ev.Extra["limitations"] = "Engine lifecycle record, not proof of what was executed; it carries no script or command content. HostApplication is the hosting process command line as recorded (redacted, bounded), not a command the engine ran. Fields come from a free-text Data string parsed within fixed size limits."
	case 800:
		if !is(classicPowerShellChannel, classicPowerShellProvider) {
			return true, false
		}
		ev.EventType = model.EventPowerShellScript
		ev.ProcessName = "powershell.exe"
		fields := psDataFields(p)
		cmdLine := firstNonEmpty(fields["CommandLine"], fields["HostApplication"])
		if cmdLine != "" {
			ev.CommandLine = cmdsem.Redact(cmdLine)
		}
		if u := strings.TrimSpace(dashToEmpty(fields["User"])); u != "" && ev.User == "" {
			ev.User = u
		}
		setExtra(ev, "host_name", fields["HostName"])
		setExtra(ev, "host_version", fields["HostVersion"])
		setExtra(ev, "engine_version", fields["EngineVersion"])
		setExtra(ev, "host_application", cmdsem.Redact(fields["HostApplication"]))
		setExtra(ev, "command_name", fields["CommandName"])
		setExtra(ev, "command_type", fields["CommandType"])
		setExtra(ev, "script_name", cmdsem.Redact(fields["ScriptName"]))
		setExtra(ev, "command_path", cmdsem.Redact(fields["CommandPath"]))
		setExtra(ev, "action", "pipeline_execution_details")
		ev.Extra["outcome"] = "observed"
		ev.Extra["evidence_meaning"] = "Windows PowerShell recorded classic pipeline execution details (Event ID 800), including the executed command line and hosting application."
	default:
		return false, false
	}
	return true, true
}

// psDataFields extracts Key=Value lines from the positional Data values of a
// classic PowerShell record, within fixed size limits. The first occurrence of
// a key wins, scanning the Data values in sorted-key order.
func psDataFields(p map[string]string) map[string]string {
	want := map[string]bool{
		"HostName": true, "HostVersion": true, "EngineVersion": true, "HostApplication": true,
		"NewEngineState": true, "ProviderName": true, "NewProviderState": true,
		"CommandName": true, "CommandType": true, "ScriptName": true, "CommandPath": true,
		"CommandLine": true, "User": true,
	}
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]string{}
	for _, k := range keys {
		v := p[k]
		if len(v) > psMaxValueBytes {
			v = v[:psMaxValueBytes]
		}
		for i, line := range strings.Split(v, "\n") {
			if i >= psMaxLines {
				break
			}
			name, val, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok || !want[name] {
				continue
			}
			if _, seen := out[name]; seen {
				continue
			}
			limit := psMaxFieldBytes
			if name == "HostApplication" || name == "CommandLine" {
				limit = psMaxCommandBytes
			}
			out[name] = truncateExtra(strings.TrimSpace(val), limit)
		}
	}
	return out
}
