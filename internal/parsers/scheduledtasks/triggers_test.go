package scheduledtasks

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParse_WeeklyCalendarTriggerExtraction(t *testing.T) {
	xmlText := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2025-04-01T08:00:00Z</Date>
    <Author>CORP\admin</Author>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <Repetition>
        <Interval>PT1H</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2025-04-01T02:30:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByWeek>
        <DaysOfWeek>
          <Monday />
          <Wednesday />
          <Friday />
        </DaysOfWeek>
        <WeeksInterval>2</WeeksInterval>
      </ScheduleByWeek>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Command>
      <Arguments>-NoProfile -File C:\Scripts\maintenance.ps1</Arguments>
    </Exec>
  </Actions>
</Task>`

	path := filepath.Join(t.TempDir(), "WeeklyMaintenance.xml")
	writeUTF16(t, path, xmlText)

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	extra := res.Events[0].Extra
	if extra["trigger_type"] != "CalendarTrigger" {
		t.Errorf("trigger_type = %q, want CalendarTrigger", extra["trigger_type"])
	}
	if extra["start_boundary"] != "2025-04-01T02:30:00" {
		t.Errorf("start_boundary = %q, want 2025-04-01T02:30:00", extra["start_boundary"])
	}
	if extra["days_of_week"] != "Monday, Wednesday, Friday" {
		t.Errorf("days_of_week = %q, want 'Monday, Wednesday, Friday'", extra["days_of_week"])
	}
	if extra["weeks_interval"] != "2" {
		t.Errorf("weeks_interval = %q, want 2", extra["weeks_interval"])
	}
	if extra["repetition_interval"] != "PT1H" {
		t.Errorf("repetition_interval = %q, want PT1H", extra["repetition_interval"])
	}
	if extra["enabled"] != "true" {
		t.Errorf("enabled = %q, want true", extra["enabled"])
	}
}

func TestParse_DailyAndLogonAndMultipleTriggers(t *testing.T) {
	cases := []struct {
		name      string
		xml       string
		wantExtra map[string]string
	}{
		{
			name: "daily_calendar_trigger",
			xml: `<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2025-05-10T04:00:00Z</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Actions Context="Author"><Exec><Command>C:\Windows\System32\defrag.exe</Command></Exec></Actions>
</Task>`,
			wantExtra: map[string]string{
				"trigger_type":   "CalendarTrigger",
				"start_boundary": "2025-05-10T04:00:00Z",
				"days_interval":  "1",
				"enabled":        "true",
			},
		},
		{
			name: "logon_and_boot_disabled",
			xml: `<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger>
      <StartBoundary>2025-05-11T09:00:00</StartBoundary>
      <Enabled>false</Enabled>
      <Repetition>
        <Interval>PT15M</Interval>
      </Repetition>
    </LogonTrigger>
    <BootTrigger>
      <Enabled>false</Enabled>
    </BootTrigger>
  </Triggers>
  <Actions Context="Author"><Exec><Command>C:\Tools\agent.exe</Command></Exec></Actions>
</Task>`,
			wantExtra: map[string]string{
				"trigger_type":        "LogonTrigger, BootTrigger",
				"start_boundary":      "2025-05-11T09:00:00",
				"repetition_interval": "PT15M",
				"enabled":             "false",
			},
		},
		{
			name: "settings_enabled_fallback",
			xml: `<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <TimeTrigger>
      <StartBoundary>2025-06-01T00:00:00Z</StartBoundary>
    </TimeTrigger>
  </Triggers>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>C:\Tools\sync.exe</Command></Exec></Actions>
</Task>`,
			wantExtra: map[string]string{
				"trigger_type":   "TimeTrigger",
				"start_boundary": "2025-06-01T00:00:00Z",
				"enabled":        "true",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), tc.name+".xml")
			if err := os.WriteFile(p, []byte(tc.xml), 0o600); err != nil {
				t.Fatal(err)
			}
			res, err := New().Parse(p)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(res.Events) != 1 {
				t.Fatalf("got %d events, want 1", len(res.Events))
			}
			for k, want := range tc.wantExtra {
				if got := res.Events[0].Extra[k]; got != want {
					t.Errorf("Extra[%q] = %q, want %q", k, got, want)
				}
			}
		})
	}
}
