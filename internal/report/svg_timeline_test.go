package report

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenderOverviewSVG_OmittedWhenZeroFindings(t *testing.T) {
	d := sampleData()
	d.Findings = nil
	d.Summary.Findings = 0
	if svg := RenderOverviewSVG(d); svg != "" {
		t.Fatalf("expected empty SVG when case has 0 findings, got:\n%s", svg)
	}
	html := render(t, d)
	if strings.Contains(html, "<svg") || strings.Contains(html, `<figure class="overview-chart"`) {
		t.Fatalf("report HTML must omit overview chart when case has 0 findings")
	}
}

func TestRenderOverviewSVG_MultiDaySpanAndSeverityBreakdown(t *testing.T) {
	d := sampleData()
	d.Findings = []Finding{
		{
			Number: "F-001", ID: "f1", Title: "Initial phishing execution", Severity: "critical",
			FirstSeen: "2026-10-01T08:00:00Z", LastSeen: "2026-10-01T10:30:00Z",
		},
		{
			Number: "F-002", ID: "f2", Title: "Credential access attempt", Severity: "high",
			FirstSeen: "2026-10-02T12:00:00Z", LastSeen: "2026-10-02T14:00:00Z",
		},
		{
			Number: "F-003", ID: "f3", Title: "Scheduled task persistence", Severity: "medium",
			FirstSeen: "2026-10-03T18:15:00Z", LastSeen: "2026-10-03T18:15:00Z",
		},
		{
			Number: "F-004", ID: "f4", Title: "Benign tool enumeration", Severity: "low",
			FirstSeen: "2026-10-04T12:00:00Z", LastSeen: "2026-10-04T12:00:00Z",
		},
	}

	svg := string(RenderOverviewSVG(d))
	if !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") {
		t.Fatalf("expected valid inline <svg> element, got:\n%s", svg)
	}
	for _, want := range []string{
		"Finding Severity Distribution (4 total)",
		"Critical: 1 (25%)",
		"High: 1 (25%)",
		"Medium: 1 (25%)",
		"Low: 1 (25%)",
		"Chronological Finding Timeline (4 dated finding(s))",
		"UTC span 3d 04h",
		"2026-10-01 08:00 UTC",
		"2026-10-04 12:00 UTC",
		"F-001", "F-002", "F-003", "F-004",
		`fill="#6e0b14"`, `fill="#cf222e"`, `fill="#d4a017"`, `fill="#1a7f37"`,
	} {
		if !strings.Contains(svg, want) {
			t.Errorf("SVG missing %q\n%s", want, svg)
		}
	}
	for _, forbidden := range []string{"<script", "http://", "https://", "url(", "NaN", "Inf"} {
		if strings.Contains(svg, forbidden) {
			t.Errorf("SVG contains forbidden token %q", forbidden)
		}
	}

	// Deterministic across repeated renders and embedded in Executive summary.
	html1, err := Render(d)
	if err != nil {
		t.Fatal(err)
	}
	html2, err := Render(d)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(html1, html2) {
		t.Fatal("rendered HTML with SVG is not deterministic")
	}
	sHTML := string(html1)
	if !strings.Contains(sHTML, `<figure class="overview-chart"><svg `) {
		t.Fatal("rendered report missing embedded overview SVG in Executive summary")
	}
	if strings.Contains(sHTML, ".overview-chart svg { width: 100%; max-width: 880px;") {
		t.Fatal("overview chart SVG must span full report table width without 880px cap")
	}
}

func TestRenderReport_CleanEmptyEvidenceNameAndUndatedInvestigationPeriod(t *testing.T) {
	d := sampleData()
	d.Evidence = []Evidence{
		{Label: "Collection 1", OriginalName: "", SourceType: "KAPE ZIP upload", Status: "ingested"},
	}
	d.Investigations = []Investigation{
		{Title: "Persistence (host not recorded)", Severity: "high", Confidence: "medium", Score: 60},
	}
	html := render(t, d)
	if strings.Contains(html, "Collection 1 &mdash;</th>") || strings.Contains(html, "Collection 1 &mdash; </th>") {
		t.Fatalf("evidence heading must omit trailing em-dash when OriginalName is empty")
	}
	if !strings.Contains(html, `<th colspan="2">Collection 1</th>`) {
		t.Fatalf("expected clean Collection 1 heading without trailing dash")
	}
	if !strings.Contains(html, `<span class="muted">&mdash;</span>`) {
		t.Fatalf("expected em-dash placeholder for undated investigation period")
	}
}

func TestRenderOverviewSVG_SingleTimestampAndUndated(t *testing.T) {
	t.Run("single timestamp", func(t *testing.T) {
		d := sampleData()
		d.Findings = []Finding{
			{Number: "F-001", Title: "Event A", Severity: "high", FirstSeen: "2026-10-01T07:00:00Z", LastSeen: "2026-10-01T07:00:00Z"},
			{Number: "F-002", Title: "Event B", Severity: "medium", FirstSeen: "2026-10-01T07:00:00Z", LastSeen: "2026-10-01T07:00:00Z"},
		}
		svg := string(RenderOverviewSVG(d))
		for _, want := range []string{
			"single UTC timestamp",
			"2026-10-01 07:00:00 UTC",
			"High: 1 (50%)",
			"Medium: 1 (50%)",
		} {
			if !strings.Contains(svg, want) {
				t.Errorf("single-timestamp SVG missing %q\n%s", want, svg)
			}
		}
		for _, bad := range []string{"NaN", "Inf"} {
			if strings.Contains(svg, bad) {
				t.Errorf("single-timestamp SVG contains %q", bad)
			}
		}
	})

	t.Run("undated findings", func(t *testing.T) {
		d := sampleData()
		d.Findings = []Finding{
			{Number: "F-001", Title: "Undated registry persistence", Severity: "medium"},
		}
		svg := string(RenderOverviewSVG(d))
		if !strings.Contains(svg, "Finding Severity Distribution (1 total)") {
			t.Errorf("expected severity distribution bar for undated finding:\n%s", svg)
		}
		if !strings.Contains(svg, "No findings carry a recorded UTC timestamp") {
			t.Errorf("expected undated note in SVG:\n%s", svg)
		}
		if strings.Contains(svg, "Chronological Finding Timeline") {
			t.Errorf("chronological axis should be omitted when no findings have timestamps")
		}
	})
}

func TestRenderOverviewSVG_EscapesHostileLabelsAndContainsNoScriptOrExternalURLs(t *testing.T) {
	d := sampleData()
	d.Findings = []Finding{
		{
			Number:    `F-001"><script>alert(1)</script>`,
			Title:     `<img src=x onerror=alert(1)> & "quoted"`,
			Severity:  "high",
			FirstSeen: "2026-10-01T07:00:00Z",
			LastSeen:  "2026-10-01T08:00:00Z",
		},
	}
	svg := string(RenderOverviewSVG(d))
	for _, bad := range []string{"<script", "<img", `f-001"><`, "http://", "https://", "url("} {
		if strings.Contains(strings.ToLower(svg), bad) {
			t.Errorf("unescaped/unsafe content %q in SVG:\n%s", bad, svg)
		}
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"&lt;img src=x onerror=alert(1)&gt;",
		"&amp; &#34;quoted&#34;",
	} {
		if !strings.Contains(svg, want) {
			t.Errorf("expected escaped string %q in SVG:\n%s", want, svg)
		}
	}
}

func TestAppendixF_AdditionalAICaseReviewRenderedOnlyWhenUsableAndValueAdd(t *testing.T) {
	t.Run("omitted when absent", func(t *testing.T) {
		html := render(t, sampleData())
		if strings.Contains(html, "Appendix F") {
			t.Fatal("Appendix F must be omitted when no case review exists")
		}
	})

	t.Run("omitted when no_additional_insight", func(t *testing.T) {
		d := sampleData()
		d.CaseReview = CaseReview{
			Requested:           true,
			Usable:              false,
			NoAdditionalInsight: true,
			RequestedAt:         "2026-10-02T10:00:00Z",
			Destination:         "api.deepseek.com",
			Model:               "deepseek-chat",
			PayloadSHA256:       strings.Repeat("ab", 32),
		}
		html := render(t, d)
		if strings.Contains(html, "Appendix F") {
			t.Fatal("Appendix F must be omitted when CaseReview has NoAdditionalInsight=true")
		}
		if !strings.Contains(html, "added no additional insight beyond deterministic findings") {
			t.Fatal("General limitations should disclose no_additional_insight")
		}
	})

	t.Run("rendered and escaped when usable", func(t *testing.T) {
		d := sampleData()
		d.CaseReview = CaseReview{
			Requested:            true,
			Usable:               true,
			NoAdditionalInsight:  false,
			RequestedAt:          "2026-10-02T10:00:00Z",
			Destination:          "llm.example.invalid",
			Model:                "review-model",
			EventsIncluded:       12,
			EventsTotal:          120,
			FindingsIncluded:     1,
			CorrelationsIncluded: 0,
			PayloadSHA256:        strings.Repeat("cd", 32),
			PromptTokens:         400,
			CompletionTokens:     60,
			Sentences: []CaseReviewSentence{
				{Kind: "gap", Text: "Security log lacks Sysmon <script>alert(1)</script> telemetry.", Cites: "F-001; coverage selection"},
			},
		}
		html := render(t, d)
		for _, want := range []string{
			"Appendix F",
			"Additional AI Case Review (not evidence)",
			"review-model",
			"12/120 event(s)",
			"gap",
			"Security log lacks Sysmon &lt;script&gt;alert(1)&lt;/script&gt; telemetry.",
			"[F-001; coverage selection]",
			"Appendix F, which is labelled as non-evidence commentary",
		} {
			if !strings.Contains(html, want) {
				t.Errorf("Appendix F HTML missing %q", want)
			}
		}
		if strings.Contains(html, "<script>alert(1)</script>") {
			t.Fatal("unescaped script tag reached Appendix F")
		}
		if strings.Contains(html, "No artificial intelligence or large language model was used") {
			t.Fatal("must not claim no AI was used when Appendix F is present")
		}
	})
}
