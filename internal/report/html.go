package report

import (
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/cloudbillrescue/mongodigest/internal/digest"
)

type htmlShapeRow struct {
	Rank     int
	NS       string
	Cmd      string
	Count    int64
	CPU      string
	Dur      string
	Avg      string
	P95      string
	Docs     string
	Keys     string
	Read     string
	Plan     string
	IsColl   bool
	Shape    string
}

type htmlFindingRow struct {
	Index          int
	RuleID         string
	Title          string
	Risk           string
	RiskClass      string
	ShapeKey       string
	Impact         string
	Detail         string
	CandidateIndex string
	ValidationNote string
}

type htmlAnalysisData struct {
	Title         string
	Sources       string
	Format        string
	Window        string
	Matched       int64
	Slow          int64
	Lines         int64
	TotalCPU      string
	TotalDur      string
	TotalDocs     string
	TotalRead     string
	Collscans     int64
	Insight       string
	SortBy        string
	Shapes        []htmlShapeRow
	Findings      []htmlFindingRow
	SafeCount     int
	ValCount      int
	HighCount     int
	Footer        string
}

type htmlDiffRow struct {
	Label      string
	Before     string
	After      string
	DeltaPct   string
	BeforeRate string
	AfterRate  string
	RatePct    string
	IsGood     bool
}

type htmlDiffShapeRow struct {
	Status     string
	NS         string
	Cmd        string
	BeforeRate string
	AfterRate  string
	RatePct    string
	Collscan   string
	Shape      string
}

type htmlDiffData struct {
	BeforeLabel string
	AfterLabel  string
	BeforeInfo  string
	AfterInfo   string
	Summary     []htmlDiffRow
	Improved    []htmlDiffShapeRow
	Regressed   []htmlDiffShapeRow
	Footer      string
}

var (
	analysisHTMLTmpl = template.Must(template.New("analysis").Parse(analysisHTMLText))
	diffHTMLTmpl     = template.Must(template.New("diff").Parse(diffHTMLText))
)

// WriteAnalysisHTML renders a single-file offline self-contained HTML diagnostic report.
func WriteAnalysisHTML(w io.Writer, a *digest.Analysis) error {
	window := "N/A"
	if !a.FirstTS.IsZero() && !a.LastTS.IsZero() {
		window = fmt.Sprintf("%s -> %s (%.2fh)",
			a.FirstTS.UTC().Format("2006-01-02 15:04"),
			a.LastTS.UTC().Format("2006-01-02 15:04"),
			a.WindowHours)
	}
	cpuStr := "N/A"
	if a.HasCPU {
		cpuStr = fmt.Sprintf("%.1fs", a.TotalCPUMs/1000)
	}
	shapes := make([]htmlShapeRow, 0, len(a.TopShapes))
	for i, st := range a.TopShapes {
		cpuCell := "-"
		if a.HasCPU {
			cpuCell = fmt.Sprintf("%.1fs", st.TotalCPUMs/1000)
		}
		shapes = append(shapes, htmlShapeRow{
			Rank:   i + 1,
			NS:     st.Namespace,
			Cmd:    st.Command,
			Count:  st.Count,
			CPU:    cpuCell,
			Dur:    fmt.Sprintf("%.1fs", st.TotalDurMs/1000),
			Avg:    fmt.Sprintf("%.1fms", st.AvgDurMs),
			P95:    fmt.Sprintf("%.1fms", st.P95DurMs),
			Docs:   FmtCount(st.TotalDocs),
			Keys:   FmtCount(st.TotalKeys),
			Read:   FmtBytes(st.TotalReadBytes),
			Plan:   ShortPlan(st.PlanSummary),
			IsColl: st.CollscanCount > 0,
			Shape:  st.Shape,
		})
	}
	findings := make([]htmlFindingRow, 0, len(a.Findings))
	for i, f := range a.Findings {
		findings = append(findings, htmlFindingRow{
			Index:          i + 1,
			RuleID:         f.RuleID,
			Title:          f.Title,
			Risk:           string(f.Risk),
			RiskClass:      riskCSSClass(f.Risk),
			ShapeKey:       f.ShapeKey,
			Impact:         f.ImpactSummary,
			Detail:         f.Detail,
			CandidateIndex: f.CandidateIndex,
			ValidationNote: f.ValidationNote,
		})
	}
	safeC, valC, highC := countRisks(a.Findings)
	data := htmlAnalysisData{
		Title:     "mongodigest Diagnostic Report",
		Sources:   strings.Join(a.Sources, ", "),
		Format:    a.ParseStats.SourceFormat,
		Window:    window,
		Matched:   a.TotalCount,
		Slow:      a.ParseStats.SlowEntries,
		Lines:     a.ParseStats.LinesRead,
		TotalCPU:  cpuStr,
		TotalDur:  fmt.Sprintf("%.1fs", a.TotalDurMs/1000),
		TotalDocs: FmtCount(a.TotalDocs),
		TotalRead: FmtBytes(a.TotalReadBytes),
		Collscans: a.CollscanCount,
		Insight:   HeadlineInsight(a),
		SortBy:    string(a.EffectiveSortBy),
		Shapes:    shapes,
		Findings:  findings,
		SafeCount: safeC,
		ValCount:  valC,
		HighCount: highC,
		Footer:    cloudBillRescueFooter,
	}
	return analysisHTMLTmpl.Execute(w, data)
}

// WriteDiffHTML renders a single-file offline HTML before/after comparison report.
func WriteDiffHTML(w io.Writer, d *digest.DiffResult) error {
	summary := make([]htmlDiffRow, 0, len(d.Summary))
	for _, m := range d.Summary {
		summary = append(summary, htmlDiffRow{
			Label:      m.Label,
			Before:     fmt.Sprintf("%.2f %s", m.Before, m.Unit),
			After:      fmt.Sprintf("%.2f %s", m.After, m.Unit),
			DeltaPct:   fmtPct(m.PctChange),
			BeforeRate: fmt.Sprintf("%.2f/h", m.BeforeRate),
			AfterRate:  fmt.Sprintf("%.2f/h", m.AfterRate),
			RatePct:    fmtPct(m.RatePct),
			IsGood:     m.RatePct < 0,
		})
	}
	imp := make([]htmlDiffShapeRow, 0, len(d.Improved))
	for _, s := range d.Improved {
		bRate, aRate := fmtRate(s, d.UseCPU)
		imp = append(imp, htmlDiffShapeRow{
			Status:     strings.ToUpper(s.Status),
			NS:         s.Namespace,
			Cmd:        s.Command,
			BeforeRate: bRate,
			AfterRate:  aRate,
			RatePct:    fmtPct(s.CPURatePct),
			Collscan:   fmt.Sprintf("%d -> %d", s.BeforeCollscan, s.AfterCollscan),
			Shape:      s.Shape,
		})
	}
	reg := make([]htmlDiffShapeRow, 0, len(d.Regressed))
	for _, s := range d.Regressed {
		bRate, aRate := fmtRate(s, d.UseCPU)
		reg = append(reg, htmlDiffShapeRow{
			Status:     strings.ToUpper(s.Status),
			NS:         s.Namespace,
			Cmd:        s.Command,
			BeforeRate: bRate,
			AfterRate:  aRate,
			RatePct:    fmtPct(s.CPURatePct),
			Collscan:   fmt.Sprintf("%d -> %d", s.BeforeCollscan, s.AfterCollscan),
			Shape:      s.Shape,
		})
	}
	data := htmlDiffData{
		BeforeLabel: d.BeforeLabel,
		AfterLabel:  d.AfterLabel,
		BeforeInfo:  fmt.Sprintf("%.2fh window, %d entries", d.Before.WindowHours, d.Before.TotalCount),
		AfterInfo:   fmt.Sprintf("%.2fh window, %d entries", d.After.WindowHours, d.After.TotalCount),
		Summary:     summary,
		Improved:    imp,
		Regressed:   reg,
		Footer:      cloudBillRescueFooter,
	}
	return diffHTMLTmpl.Execute(w, data)
}

func riskCSSClass(r digest.RiskLevel) string {
	switch r {
	case digest.RiskSafe:
		return "safe"
	case digest.RiskNeedsValidation:
		return "val"
	default:
		return "high"
	}
}

const baseCSS = `
:root { --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --muted: #94a3b8; --border: #334155; --accent: #38bdf8; --safe: #22c55e; --val: #eab308; --high: #ef4444; }
@media (prefers-color-scheme: light) { :root { --bg: #f8fafc; --card: #ffffff; --text: #0f172a; --muted: #475569; --border: #e2e8f0; --accent: #0284c7; } }
@media print { :root { --bg: #ffffff; --card: #ffffff; --text: #0f172a; --muted: #475569; --border: #cbd5e1; } body { padding: 0; } .card { break-inside: avoid; } }
* { box-sizing: border-box; }
body { margin: 0; padding: 28px; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; font-size: 14px; }
.wrap { max-width: 1200px; margin: 0 auto; }
h1 { margin: 0 0 6px; font-size: 22px; }
h2 { margin: 28px 0 12px; font-size: 16px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
.meta { color: var(--muted); font-size: 12px; margin-bottom: 16px; }
.pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; border: 1px solid var(--border); margin-right: 6px; }
.insight { background: rgba(234,179,8,0.12); border-left: 4px solid var(--val); padding: 10px 14px; border-radius: 6px; margin-bottom: 18px; font-weight: 500; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }
.kpi { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }
.kpi .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
.kpi .val { font-size: 20px; font-weight: 700; margin-top: 2px; }
.table-wrap { overflow-x: auto; background: var(--card); border: 1px solid var(--border); border-radius: 8px; }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th, td { padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
th { color: var(--muted); font-weight: 600; white-space: nowrap; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
td.nowrap, td.nowrap code { white-space: nowrap; word-break: normal; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; word-break: break-word; }
.badge { display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 700; }
.badge.safe { background: rgba(34,197,94,0.16); color: var(--safe); }
.badge.val { background: rgba(234,179,8,0.16); color: var(--val); }
.badge.high { background: rgba(239,68,68,0.16); color: var(--high); }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }
.card-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; font-weight: 600; }
.idx { margin-top: 8px; padding: 8px 10px; background: rgba(56,189,248,0.08); border-radius: 6px; border: 1px solid var(--border); }
.good { color: var(--safe); font-weight: 600; }
.bad { color: var(--high); font-weight: 600; }
.footer { margin-top: 28px; padding-top: 12px; border-top: 1px solid var(--border); color: var(--muted); font-size: 12px; }
`

const analysisHTMLText = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}}</title>
<style>` + baseCSS + `</style>
</head>
<body>
<div class="wrap">
  <h1>MongoDB Slow Query Diagnostic Report</h1>
  <div class="meta">
    <span class="pill">100% Local Offline Scan</span>
    <span class="pill">Zero Network Calls</span>
    <span class="pill">Query Literals Redacted</span><br><br>
    Sources: <code>{{.Sources}}</code> &middot; Format: <code>{{.Format}}</code> &middot; Window (UTC): <code>{{.Window}}</code> &middot; Entries: {{.Matched}} matched / {{.Slow}} slow / {{.Lines}} lines
  </div>
  {{if .Insight}}<div class="insight">{{.Insight}}</div>{{end}}
  <div class="grid">
    <div class="kpi"><div class="label">Total CPU</div><div class="val">{{.TotalCPU}}</div></div>
    <div class="kpi"><div class="label">Total Duration</div><div class="val">{{.TotalDur}}</div></div>
    <div class="kpi"><div class="label">Docs Examined</div><div class="val">{{.TotalDocs}}</div></div>
    <div class="kpi"><div class="label">Disk Read</div><div class="val">{{.TotalRead}}</div></div>
    <div class="kpi"><div class="label">COLLSCAN Entries</div><div class="val">{{.Collscans}}</div></div>
  </div>

  <h2>Top Query Shapes (sorted by <code>{{.SortBy}}</code>)</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th class="num">#</th><th>Namespace</th><th>Cmd</th><th class="num">Count</th><th class="num">CPU</th><th class="num">Dur</th><th class="num">Avg</th><th class="num">P95</th><th class="num">Docs</th><th class="num">Keys</th><th class="num">Read</th><th>Plan</th><th>Query Shape</th></tr></thead>
      <tbody>
        {{range .Shapes}}
        <tr>
          <td class="num">{{.Rank}}</td>
          <td class="nowrap"><code>{{.NS}}</code></td>
          <td class="nowrap"><code>{{.Cmd}}</code></td>
          <td class="num">{{.Count}}</td>
          <td class="num">{{.CPU}}</td>
          <td class="num">{{.Dur}}</td>
          <td class="num">{{.Avg}}</td>
          <td class="num">{{.P95}}</td>
          <td class="num">{{.Docs}}</td>
          <td class="num">{{.Keys}}</td>
          <td class="num">{{.Read}}</td>
          <td>{{if .IsColl}}<span class="badge high">{{.Plan}}</span>{{else}}<code>{{.Plan}}</code>{{end}}</td>
          <td><code>{{.Shape}}</code></td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </div>

  <h2>Diagnostic Findings &amp; Risk Triage ({{len .Findings}})</h2>
  {{if not .Findings}}<div class="card">No high-impact anti-patterns triggered under current thresholds.</div>{{end}}
  {{range .Findings}}
  <div class="card">
    <div class="card-head"><span class="badge {{.RiskClass}}">{{.Risk}}</span><span>{{.Index}}. {{.Title}}</span><code>{{.RuleID}}</code></div>
    <div><strong>Shape:</strong> <code>{{.ShapeKey}}</code></div>
    <div><strong>Impact:</strong> {{.Impact}}</div>
    <div><strong>Evidence:</strong> {{.Detail}}</div>
    {{if .CandidateIndex}}<div class="idx"><strong>Candidate Index (ESR):</strong> <code>{{.CandidateIndex}}</code></div>{{end}}
    <div style="margin-top:6px;color:var(--muted);"><strong>Validation &amp; Rollout Note:</strong> {{.ValidationNote}}</div>
  </div>
  {{end}}

  <h2>Execution Risk Matrix &amp; Pre-Rollout Validation Checklist</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Risk Tier</th><th class="num">Findings</th><th>Execution Policy</th></tr></thead>
      <tbody>
        <tr><td><span class="badge safe">SAFE</span></td><td class="num">{{.SafeCount}}</td><td>Low-risk hygiene (prune provably unused indexes, tighten projections) after verifying <code>$indexStats</code>.</td></tr>
        <tr><td><span class="badge val">NEEDS VALIDATION</span></td><td class="num">{{.ValCount}}</td><td>Validate <code>.explain("executionStats")</code> on staging with production-like cardinality before rolling index builds.</td></tr>
        <tr><td><span class="badge high">HIGH RISK</span></td><td class="num">{{.HighCount}}</td><td>Write-hot index amplification, bulk-read architectural limits, or lock pressure: verify replica lag, write throughput, and rollback plan first.</td></tr>
      </tbody>
    </table>
  </div>
  <div class="footer">{{.Footer}}</div>
</div>
</body>
</html>`

const diffHTMLText = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>mongodigest Before vs After Diff</title>
<style>` + baseCSS + `</style>
</head>
<body>
<div class="wrap">
  <h1>MongoDB Slow Query Before vs After Comparison</h1>
  <div class="meta">
    <span class="pill">100% Local Offline Scan</span>
    <span class="pill">Rate-Normalized (/hour)</span>
    <span class="pill">Query Literals Redacted</span><br><br>
    Before: <code>{{.BeforeLabel}}</code> ({{.BeforeInfo}}) &middot; After: <code>{{.AfterLabel}}</code> ({{.AfterInfo}})
  </div>

  <h2>Headline Deltas</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Metric</th><th class="num">Before</th><th class="num">After</th><th class="num">Total Delta</th><th class="num">Before/hr</th><th class="num">After/hr</th><th class="num">Rate Delta</th></tr></thead>
      <tbody>
        {{range .Summary}}
        <tr>
          <td>{{.Label}}</td>
          <td class="num">{{.Before}}</td>
          <td class="num">{{.After}}</td>
          <td class="num">{{.DeltaPct}}</td>
          <td class="num">{{.BeforeRate}}</td>
          <td class="num">{{.AfterRate}}</td>
          <td class="num {{if .IsGood}}good{{else}}bad{{end}}">{{.RatePct}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </div>

  {{if .Improved}}
  <h2>Top Improved Query Shapes</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Status</th><th>Namespace</th><th>Cmd</th><th class="num">Before/hr</th><th class="num">After/hr</th><th class="num">Rate Delta</th><th class="num">COLLSCAN</th><th>Query Shape</th></tr></thead>
      <tbody>
        {{range .Improved}}
        <tr>
          <td><span class="badge safe">{{.Status}}</span></td>
          <td class="nowrap"><code>{{.NS}}</code></td>
          <td class="nowrap"><code>{{.Cmd}}</code></td>
          <td class="num">{{.BeforeRate}}</td>
          <td class="num">{{.AfterRate}}</td>
          <td class="num good">{{.RatePct}}</td>
          <td class="num">{{.Collscan}}</td>
          <td><code>{{.Shape}}</code></td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </div>
  {{end}}

  {{if .Regressed}}
  <h2>New or Regressed Hotspots</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Status</th><th>Namespace</th><th>Cmd</th><th class="num">Before/hr</th><th class="num">After/hr</th><th class="num">Rate Delta</th><th>Query Shape</th></tr></thead>
      <tbody>
        {{range .Regressed}}
        <tr>
          <td><span class="badge high">{{.Status}}</span></td>
          <td class="nowrap"><code>{{.NS}}</code></td>
          <td class="nowrap"><code>{{.Cmd}}</code></td>
          <td class="num">{{.BeforeRate}}</td>
          <td class="num">{{.AfterRate}}</td>
          <td class="num bad">{{.RatePct}}</td>
          <td><code>{{.Shape}}</code></td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </div>
  {{end}}

  <div class="footer">{{.Footer}}</div>
</div>
</body>
</html>`
