package report

import (
	"fmt"
	stdhtml "html"
	"html/template"
	"math"
	"sort"
	"strings"
	"time"
)

type svgSeverityStyle struct {
	Key       string
	Label     string
	Short     string
	Fill      string
	TextColor string
	LaneY     float64
	Rank      int
}

var svgSeverities = []svgSeverityStyle{
	{Key: "critical", Label: "Critical", Short: "CRIT", Fill: "#6e0b14", TextColor: "#ffffff", LaneY: 138, Rank: 4},
	{Key: "high", Label: "High", Short: "HIGH", Fill: "#cf222e", TextColor: "#ffffff", LaneY: 158, Rank: 3},
	{Key: "medium", Label: "Medium", Short: "MED", Fill: "#d4a017", TextColor: "#1b1f24", LaneY: 178, Rank: 2},
	{Key: "low", Label: "Low", Short: "LOW", Fill: "#1a7f37", TextColor: "#ffffff", LaneY: 198, Rank: 1},
}

func svgStyleFor(severity string) svgSeverityStyle {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return svgSeverities[0]
	case "high":
		return svgSeverities[1]
	case "medium":
		return svgSeverities[2]
	case "low":
		return svgSeverities[3]
	default:
		return svgSeverityStyle{Key: "other", Label: "Other", Short: "INFO", Fill: "#59636e", TextColor: "#ffffff", LaneY: 198, Rank: 0}
	}
}

func parseReportTimestamp(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05 UTC"} {
		if t, err := time.Parse(layout, s); err == nil && t.UTC().Year() > 1 {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func formatSpanDuration(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	days := int(d / (24 * time.Hour))
	rem := d % (24 * time.Hour)
	hours := int(rem / time.Hour)
	mins := int((rem % time.Hour) / time.Minute)
	secs := int((rem % time.Minute) / time.Second)
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %02dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh %02dm", hours, mins)
	case mins > 0:
		return fmt.Sprintf("%dm %02ds", mins, secs)
	default:
		return fmt.Sprintf("%ds", secs)
	}
}

type plottedFinding struct {
	finding Finding
	style   svgSeverityStyle
	start   time.Time
	end     time.Time
}

// RenderOverviewSVG builds a static, self-contained, zero-script inline <svg>
// overview for the Executive Summary showing:
//  1. A proportional severity distribution bar (critical/high/medium/low), and
//  2. A chronological finding timeline plotted along the case time span.
//
// It returns an empty string when the case has zero findings so the section is
// cleanly omitted. Every dynamic text value is escaped with html.EscapeString,
// and no external URLs, namespaces, fonts, or scripts are emitted so the output
// complies with the report's strict Content-Security-Policy and prints cleanly
// in headless Chromium PDF.
func RenderOverviewSVG(d Data) template.HTML {
	total := len(d.Findings)
	if total == 0 {
		return ""
	}

	counts := map[string]int{
		"critical": 0,
		"high":     0,
		"medium":   0,
		"low":      0,
		"other":    0,
	}
	var dated []plottedFinding
	for _, f := range d.Findings {
		st := svgStyleFor(f.Severity)
		counts[st.Key]++
		if t0, ok := parseReportTimestamp(f.FirstSeen); ok {
			t1 := t0
			if parsedEnd, okEnd := parseReportTimestamp(f.LastSeen); okEnd && parsedEnd.After(t0) {
				t1 = parsedEnd
			}
			dated = append(dated, plottedFinding{
				finding: f,
				style:   st,
				start:   t0,
				end:     t1,
			})
		}
	}

	sort.SliceStable(dated, func(i, j int) bool {
		if !dated[i].start.Equal(dated[j].start) {
			return dated[i].start.Before(dated[j].start)
		}
		if dated[i].style.Rank != dated[j].style.Rank {
			return dated[i].style.Rank > dated[j].style.Rank
		}
		return dated[i].finding.Number < dated[j].finding.Number
	})

	const (
		width     = 880.0
		padX      = 20.0
		barX      = 20.0
		barY      = 38.0
		barW      = 840.0
		barH      = 24.0
		axisLeft  = 64.0
		axisRight = 852.0
		axisY     = 216.0
	)
	height := 116.0
	if len(dated) > 0 {
		height = 256.0
	}

	ariaSummary := fmt.Sprintf(
		"Forensic overview chart: %d findings (%d critical, %d high, %d medium, %d low)",
		total, counts["critical"], counts["high"], counts["medium"], counts["low"],
	)

	var b strings.Builder
	fmt.Fprintf(&b,
		`<svg viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="img" aria-label="%s" font-family="-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif">`,
		width, height, width, height, stdhtml.EscapeString(ariaSummary),
	)
	fmt.Fprintf(&b, `<title>%s</title>`, stdhtml.EscapeString(ariaSummary))
	fmt.Fprintf(&b, `<rect x="0.5" y="0.5" width="%.1f" height="%.1f" rx="6" fill="#ffffff" stroke="#d0d7de"/>`, width-1, height-1)

	// ---- Part A: Severity distribution bar ----
	fmt.Fprintf(&b, `<text x="%.0f" y="24" font-size="13" font-weight="700" fill="#1b1f24">Finding Severity Distribution (%d total)</text>`, padX, total)
	fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="3" fill="#f6f8fa" stroke="#d0d7de"/>`, barX, barY, barW, barH)

	order := append([]svgSeverityStyle(nil), svgSeverities...)
	if counts["other"] > 0 {
		order = append(order, svgStyleFor("other"))
	}

	curX := barX
	remaining := total
	for _, st := range order {
		n := counts[st.Key]
		if n == 0 {
			continue
		}
		var segW float64
		if n == remaining {
			segW = (barX + barW) - curX
		} else {
			segW = barW * float64(n) / float64(total)
		}
		if segW < 2 {
			segW = 2
		}
		if curX+segW > barX+barW {
			segW = (barX + barW) - curX
		}
		pct := int(math.Round(100.0 * float64(n) / float64(total)))
		tip := fmt.Sprintf("%s: %d (%d%%)", st.Label, n, pct)
		fmt.Fprintf(&b, `<g><title>%s</title><rect x="%.2f" y="%.1f" width="%.2f" height="%.1f" fill="%s"/>`,
			stdhtml.EscapeString(tip), curX, barY, segW, barH, st.Fill)
		if segW >= 34 {
			fmt.Fprintf(&b, `<text x="%.2f" y="%.1f" text-anchor="middle" font-size="11" font-weight="700" fill="%s">%d</text>`,
				curX+segW/2, barY+16, st.TextColor, n)
		}
		b.WriteString(`</g>`)
		curX += segW
		remaining -= n
	}

	// Severity legend row
	legendX := padX
	const legendY = 82.0
	for _, st := range order {
		n := counts[st.Key]
		pct := int(math.Round(100.0 * float64(n) / float64(total)))
		label := fmt.Sprintf("%s: %d (%d%%)", st.Label, n, pct)
		fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="10" height="10" rx="2" fill="%s"/>`, legendX, legendY-9, st.Fill)
		fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" font-size="11" fill="#1b1f24">%s</text>`, legendX+15, legendY, stdhtml.EscapeString(label))
		legendX += 168.0
	}

	if len(dated) == 0 {
		fmt.Fprintf(&b, `<text x="%.0f" y="104" font-size="11" fill="#59636e">No findings carry a recorded UTC timestamp for chronological plotting.</text>`, padX)
		b.WriteString(`</svg>`)
		return template.HTML(b.String())
	}

	// ---- Part B: Chronological Finding Timeline ----
	minT := dated[0].start
	maxT := dated[0].end
	for _, pf := range dated[1:] {
		if pf.start.Before(minT) {
			minT = pf.start
		}
		if pf.end.After(maxT) {
			maxT = pf.end
		}
	}
	span := maxT.Sub(minT)
	singlePoint := span == 0

	fmt.Fprintf(&b, `<line x1="%.0f" y1="98" x2="%.0f" y2="98" stroke="#d0d7de" stroke-width="1"/>`, padX, width-padX)
	timelineTitle := fmt.Sprintf("Chronological Finding Timeline (%d dated finding(s))", len(dated))
	if singlePoint {
		timelineTitle += " — single UTC timestamp"
	} else {
		timelineTitle += " — UTC span " + formatSpanDuration(span)
	}
	fmt.Fprintf(&b, `<text x="%.0f" y="118" font-size="13" font-weight="700" fill="#1b1f24">%s</text>`, padX, stdhtml.EscapeString(timelineTitle))

	// Horizontal swimlane guides + severity labels
	for _, st := range svgSeverities {
		fmt.Fprintf(&b, `<text x="%.0f" y="%.1f" font-size="10" font-weight="600" fill="#59636e" font-family="ui-monospace, Menlo, Consolas, monospace">%s</text>`,
			padX, st.LaneY+3.5, stdhtml.EscapeString(st.Short))
		fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#eef1f4" stroke-width="1"/>`,
			axisLeft, st.LaneY, axisRight, st.LaneY)
	}

	// Bottom time axis
	axisW := axisRight - axisLeft
	fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#59636e" stroke-width="1.2"/>`,
		axisLeft, axisY, axisRight, axisY)

	timeLabelFmt := "2006-01-02 15:04:05 UTC"
	if span >= 24*time.Hour {
		timeLabelFmt = "2006-01-02 15:04 UTC"
	}

	if singlePoint {
		midX := axisLeft + axisW/2
		fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#59636e" stroke-width="1.2"/>`, midX, axisY-4, midX, axisY+5)
		fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="middle" font-size="10" fill="#1b1f24" font-family="ui-monospace, Menlo, Consolas, monospace">%s</text>`,
			midX, axisY+19, stdhtml.EscapeString(minT.Format(timeLabelFmt)))
	} else {
		midT := minT.Add(span / 2)
		ticks := []struct {
			x      float64
			anchor string
			label  string
		}{
			{axisLeft, "start", minT.Format(timeLabelFmt)},
			{axisLeft + axisW/2, "middle", midT.Format(timeLabelFmt)},
			{axisRight, "end", maxT.Format(timeLabelFmt)},
		}
		for _, tk := range ticks {
			fmt.Fprintf(&b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#59636e" stroke-width="1.2"/>`, tk.x, axisY-4, tk.x, axisY+5)
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="%s" font-size="10" fill="#1b1f24" font-family="ui-monospace, Menlo, Consolas, monospace">%s</text>`,
				tk.x, axisY+19, tk.anchor, stdhtml.EscapeString(tk.label))
		}
	}

	mapX := func(t time.Time) float64 {
		if singlePoint {
			return axisLeft + axisW/2
		}
		frac := float64(t.Sub(minT)) / float64(span)
		if frac < 0 {
			frac = 0
		}
		if frac > 1 {
			frac = 1
		}
		return axisLeft + frac*axisW
	}

	// Track last label x-position per lane so static finding labels never collide.
	lastLabelX := map[string]float64{}
	const minLabelGap = 44.0

	for _, pf := range dated {
		x1 := mapX(pf.start)
		x2 := mapX(pf.end)
		y := pf.style.LaneY

		titleText := fmt.Sprintf("%s (%s): %s — %s", pf.finding.Number, pf.finding.Severity, pf.finding.Title, pf.start.Format(time.RFC3339))
		if pf.end.After(pf.start) {
			titleText += " to " + pf.end.Format(time.RFC3339)
		}

		b.WriteString(`<g>`)
		fmt.Fprintf(&b, `<title>%s</title>`, stdhtml.EscapeString(titleText))
		if x2-x1 >= 2.0 {
			fmt.Fprintf(&b, `<line x1="%.2f" y1="%.1f" x2="%.2f" y2="%.1f" stroke="%s" stroke-width="3" stroke-opacity="0.45" stroke-linecap="round"/>`,
				x1, y, x2, y, pf.style.Fill)
		}
		fmt.Fprintf(&b, `<circle cx="%.2f" cy="%.1f" r="5" fill="%s" stroke="#ffffff" stroke-width="1.5"/>`,
			x1, y, pf.style.Fill)

		// Render short finding ID tag when spacing permits on this swimlane.
		if pf.finding.Number != "" {
			prev, seen := lastLabelX[pf.style.Key]
			if !seen || x1-prev >= minLabelGap {
				anchor := "middle"
				lx := x1
				if lx < axisLeft+20 {
					anchor = "start"
				} else if lx > axisRight-20 {
					anchor = "end"
				}
				fmt.Fprintf(&b, `<text x="%.2f" y="%.1f" text-anchor="%s" font-size="9" fill="#59636e" font-family="ui-monospace, Menlo, Consolas, monospace">%s</text>`,
					lx, y-7.5, anchor, stdhtml.EscapeString(pf.finding.Number))
				lastLabelX[pf.style.Key] = x1
			}
		}
		b.WriteString(`</g>`)
	}

	b.WriteString(`</svg>`)
	return template.HTML(b.String())
}
