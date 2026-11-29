package scheduledtasks

import "testing"

// A real case (redacted): SQL Server SSIS task definitions under
// Program Files/Microsoft SQL Server/<ver>/DTS/Tasks/ were catalogued as
// Windows scheduled tasks and failed to parse (10 per host). Only the
// Windows task store (and a collection rooted at Tasks/) holds scheduled tasks.
func TestDetect_OnlyTheWindowsTaskStore(t *testing.T) {
	yes := []string{
		"vol1/Windows/System32/Tasks/Microsoft/Windows/WindowsUpdate/Refresh Group Policy Cache",
		"C/Windows/System32/Tasks/EvilTask",
		"Windows/SysWOW64/Tasks/Updater",
		"Windows/Tasks/legacy.xml",
		"Tasks/MyTask",
	}
	no := []string{
		"vol1/Program Files/Microsoft SQL Server/150/DTS/Tasks/en/Microsoft.SqlServer.TransferDatabasesTask.xml",
		"vol1/Users/bob/Documents/Tasks/todo.xml",
	}
	for _, p := range yes {
		if !(Parser{}).Detect(p) {
			t.Errorf("Detect(%q) = false, want true", p)
		}
	}
	for _, p := range no {
		if (Parser{}).Detect(p) {
			t.Errorf("Detect(%q) = true, want false", p)
		}
	}
}
