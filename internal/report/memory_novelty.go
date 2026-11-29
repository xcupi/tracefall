package report

import (
	"bytes"
	"html/template"
)

// The memory-collection novelty export.
//
// This section belongs ONLY to a memory collection's export. A disk
// collection's report never includes it: the comparison is a statement about
// what the memory image held that the imported disk evidence did not, and
// putting it in a disk report would attribute a memory observation to the disk.
//
// The heading is fixed and the caveat is printed before the table. Both are
// required text; see internal/novelty.Caveat for the same sentence in the API
// response.

// MemoryNoveltyItem is one memory-only observation.
type MemoryNoveltyItem struct {
	Kind     string
	Title    string
	Time     string
	EventIDs string
	Detail   string
}

// MemoryNoveltyData is everything the export prints.
type MemoryNoveltyData struct {
	CaseName         string
	MemoryCollection string
	DiskCollections  []string
	GeneratedAt      string
	StatusCounts     []Count
	Items            []MemoryNoveltyItem
}

const memoryNoveltyCaveat = "ada di memory saat akuisisi dan tidak ditemukan di bukti disk yang diimpor; " +
	"ketiadaan di disk bisa karena log terhapus/tidak dikumpulkan, bukan bukti tersembunyi"

var memoryNoveltyTemplate = template.Must(template.New("memory-novelty").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Temuan baru dari memory (tidak ada di disk) - {{.CaseName}}</title>
<style>
body{font:14px/1.45 system-ui,sans-serif;margin:2rem;max-width:70rem;color:#1b1f24}
h1{font-size:1.35rem;margin:0 0 .25rem}
.meta{color:#555;font-size:.85rem;margin-bottom:1rem}
.caveat{border:1px solid #c9a227;background:#fff8e1;padding:.75rem 1rem;margin:1rem 0}
table{border-collapse:collapse;width:100%}
th,td{border-bottom:1px solid #ddd;text-align:left;padding:.4rem .5rem;vertical-align:top}
th{background:#f4f5f7;font-size:.8rem;text-transform:uppercase;letter-spacing:.03em}
.mono{font-family:ui-monospace,monospace;font-size:.85em}
.small{font-size:.85rem;color:#555}
</style>
</head>
<body>
<h1>Temuan baru dari memory (tidak ada di disk)</h1>
<p class="meta">Case: {{.CaseName}} &middot; Memory collection: <span class="mono">{{.MemoryCollection}}</span> &middot; Compared with disk collection(s): {{range $i, $c := .DiskCollections}}{{if $i}}, {{end}}<span class="mono">{{$c}}</span>{{else}}none{{end}} &middot; Generated {{.GeneratedAt}}</p>
<div class="caveat" role="note"><strong>Batas bukti.</strong> {{.Caveat}}</div>
{{if .StatusCounts}}<p class="small">Status: {{range $i, $c := .StatusCounts}}{{if $i}} &middot; {{end}}{{$c.Name}}: <strong>{{$c.N}}</strong>{{end}}</p>{{end}}
{{if .Items}}
<table>
<thead><tr><th>Kind</th><th>Observation</th><th>Time</th><th>Memory events</th><th>Why it is memory-only</th></tr></thead>
<tbody>
{{range .Items}}<tr><td>{{.Kind}}</td><td><strong>{{.Title}}</strong></td><td class="small">{{.Time}}</td><td class="mono">{{.EventIDs}}</td><td class="small">{{.Detail}}</td></tr>
{{end}}</tbody>
</table>
{{else}}<p>No memory-only observations were found for the compared collections.</p>{{end}}
</body>
</html>
`))

// RenderMemoryNoveltyExport renders the memory-only section as a standalone
// HTML document. It is a memory collection's export; callers must not attach
// it to a disk collection's report.
func RenderMemoryNoveltyExport(data MemoryNoveltyData) []byte {
	var buf bytes.Buffer
	type view struct {
		MemoryNoveltyData
		Caveat string
	}
	if err := memoryNoveltyTemplate.Execute(&buf, view{MemoryNoveltyData: data, Caveat: memoryNoveltyCaveat}); err != nil {
		// The template is a package constant and every field is a string or
		// count; an execution error here is a programming error, and an empty
		// document is safer than a half-written one.
		return []byte("<!doctype html><html><body><p>memory novelty export could not be rendered</p></body></html>")
	}
	return buf.Bytes()
}
