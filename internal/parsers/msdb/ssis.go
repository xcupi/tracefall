package msdb

// SSIS package text: msdb stores a package as XML (UTF-16) in
// sysssispackages.packagedata. The parser does NOT keep the package and does
// NOT execute it; it extracts only the command text of ExecuteProcess and
// Execute SQL Task executables, because that is the part that names an
// external program or a statement an analyst needs to read.

import (
	"encoding/xml"
	"io"
	"strings"
)

// ssisTask is one executable of interest: the type, and the command text it
// carries (an executable plus its arguments, or a SQL statement).
type ssisTask struct {
	Type    string
	Command string

	exe, args, sql string
}

// ssisExecutableTypes are the types whose command text is extracted.
var ssisExecutableTypes = map[string]bool{
	"Microsoft.ExecuteProcess": true,
	"Microsoft.ExecuteSQLTask": true,
}

// extractSSISTasks walks the package XML and returns its ExecuteProcess and
// SQL Task commands, in document order. Parsing is streaming and bounded by
// the caller's data size; malformed XML yields the tasks read so far plus an
// error, never a panic.
func extractSSISTasks(data string) ([]ssisTask, error) {
	dec := xml.NewDecoder(strings.NewReader(data))
	var stack []*ssisTask
	var out []ssisTask
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "Executable":
				stack = append(stack, &ssisTask{Type: attrValue(t.Attr, "ExecutableType")})
			case "Property":
				name := attrValue(t.Attr, "Name")
				var text string
				if err := dec.DecodeElement(&text, &t); err != nil {
					return out, err
				}
				if len(stack) == 0 {
					continue
				}
				top := stack[len(stack)-1]
				switch name {
				case "Executable":
					top.exe = text
				case "Arguments":
					top.args = text
				case "SqlStatementSource":
					top.sql = text
				}
			}
		case xml.EndElement:
			if t.Name.Local == "Executable" && len(stack) > 0 {
				done := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				done.Command = strings.TrimSpace(strings.TrimSpace(done.exe + " " + done.args))
				if done.Type == "Microsoft.ExecuteSQLTask" {
					done.Command = strings.TrimSpace(done.sql)
				}
				if ssisExecutableTypes[done.Type] && done.Command != "" {
					out = append(out, *done)
				}
			}
		}
	}
	return out, nil
}

func attrValue(attrs []xml.Attr, local string) string {
	for _, a := range attrs {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

// renderSSISTasks joins the extracted commands for one event, bounded so a
// huge package cannot flood a single event. The caller redacts each task.
func renderSSISTasks(tasks []ssisTask) (commands string, types string) {
	var c, ty []string
	seen := map[string]bool{}
	for _, t := range tasks {
		if !seen[t.Type] {
			seen[t.Type] = true
			ty = append(ty, t.Type)
		}
		c = append(c, t.Type+": "+t.Command)
		if len(strings.Join(c, "\n")) > maxSSISTaskText {
			break
		}
	}
	return strings.Join(c, "\n"), strings.Join(ty, ", ")
}
