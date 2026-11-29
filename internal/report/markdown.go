package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/cloudbillrescue/mongodigest/internal/digest"
)

// WriteAnalysisMarkdown writes a redacted Markdown report suitable for Slack, GitHub Issues, or CTO review.
func WriteAnalysisMarkdown(w io.Writer, a *digest.Analysis) error {
	b := &strings.Builder{}
	fmt.Fprintln(b, "# MongoDB Slow Query Diagnostic Report")
	fmt.Fprintln(b)
	fmt.Fprintln(b, "> **100% Local Offline Scan · Zero Network Calls · Query Literals Redacted**")
	fmt.Fprintln(b)

	fmt.Fprintln(b, "## Executive Summary")
	fmt.Fprintln(b)
	fmt.Fprintf(b, "- **Sources:** `%s` (`%s`)\n", strings.Join(a.Sources, "`, `"), a.ParseStats.SourceFormat)
	if !a.FirstTS.IsZero() && !a.LastTS.IsZero() {
		fmt.Fprintf(b, "- **Time Window (UTC):** `%s` -> `%s` (%.2f hours)\n",
			a.FirstTS.UTC().Format(time.RFC3339), a.LastTS.UTC().Format(time.RFC3339), a.WindowHours)
	}
	fmt.Fprintf(b, "- **Entries:** %d matched (%d slow entries out of %d lines)\n", a.TotalCount, a.ParseStats.SlowEntries, a.ParseStats.LinesRead)
	if a.HasCPU {
		fmt.Fprintf(b, "- **Total CPU Time:** %.2fs\n", a.TotalCPUMs/1000)
	}
	fmt.Fprintf(b, "- **Total Duration / Docs / Disk Read:** %.2fs / %s docs / %s\n",
		a.TotalDurMs/1000, FmtCount(a.TotalDocs), FmtBytes(a.TotalReadBytes))
	if headline := HeadlineInsight(a); headline != "" {
		fmt.Fprintf(b, "- **Key Insight:** %s\n", headline)
	}
	fmt.Fprintln(b)

	fmt.Fprintf(b, "## Top %d Query Shapes (sorted by `%s`)\n\n", len(a.TopShapes), a.EffectiveSortBy)
	fmt.Fprintln(b, "| # | Namespace | Cmd | Count | CPU (s) | Dur (s) | Avg (ms) | P95 (ms) | Docs | Keys | Read | Plan | Query Shape |")
	fmt.Fprintln(b, "|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|")
	for i, st := range a.TopShapes {
		cpuCell := "-"
		if a.HasCPU {
			cpuCell = fmt.Sprintf("%.1f", st.TotalCPUMs/1000)
		}
		fmt.Fprintf(b, "| %d | `%s` | `%s` | %d | %s | %.1f | %.1f | %.1f | %s | %s | %s | `%s` | `%s` |\n",
			i+1, escMD(st.Namespace), st.Command, st.Count, cpuCell,
			st.TotalDurMs/1000, st.AvgDurMs, st.P95DurMs,
			FmtCount(st.TotalDocs), FmtCount(st.TotalKeys), FmtBytes(st.TotalReadBytes),
			ShortPlan(st.PlanSummary), escMD(Truncate(st.Shape, 72)))
	}
	fmt.Fprintln(b)

	fmt.Fprintln(b, "## Diagnostic Findings & Risk Triage")
	fmt.Fprintln(b)
	if len(a.Findings) == 0 {
		fmt.Fprintln(b, "No high-impact anti-patterns triggered under current thresholds.")
	}
	for i, f := range a.Findings {
		fmt.Fprintf(b, "### %d. `[%s]` %s (`%s`)\n\n", i+1, f.Risk, f.Title, f.RuleID)
		fmt.Fprintf(b, "- **Shape:** `%s`\n", escMD(f.ShapeKey))
		fmt.Fprintf(b, "- **Impact:** %s\n", f.ImpactSummary)
		fmt.Fprintf(b, "- **Evidence:** %s\n", f.Detail)
		if f.CandidateIndex != "" {
			fmt.Fprintf(b, "- **Candidate Index (ESR):** `%s`\n", f.CandidateIndex)
		}
		fmt.Fprintf(b, "- **Validation & Rollout Note:** %s\n\n", f.ValidationNote)
	}

	writeMarkdownRiskMatrix(b, a.Findings)
	fmt.Fprintf(b, "\n---\n\n*%s*\n", cloudBillRescueFooter)
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteDiffMarkdown writes a redacted before/after optimization Markdown report.
func WriteDiffMarkdown(w io.Writer, d *digest.DiffResult) error {
	b := &strings.Builder{}
	fmt.Fprintln(b, "# MongoDB Slow Query Before vs After Comparison")
	fmt.Fprintln(b)
	fmt.Fprintln(b, "> **100% Local Offline Scan · Rate-Normalized (`/hour`) · Query Literals Redacted**")
	fmt.Fprintln(b)
	fmt.Fprintf(b, "- **Before:** `%s` (%.2fh window, %d entries)\n", d.BeforeLabel, d.Before.WindowHours, d.Before.TotalCount)
	fmt.Fprintf(b, "- **After:** `%s` (%.2fh window, %d entries)\n\n", d.AfterLabel, d.After.WindowHours, d.After.TotalCount)

	fmt.Fprintln(b, "## Headline Deltas")
	fmt.Fprintln(b)
	fmt.Fprintln(b, "| Metric | Before | After | Total Delta | Before/hr | After/hr | Rate Delta |")
	fmt.Fprintln(b, "|---|---:|---:|---:|---:|---:|---:|")
	for _, m := range d.Summary {
		fmt.Fprintf(b, "| %s | %.2f %s | %.2f %s | %s | %.2f/h | %.2f/h | %s |\n",
			m.Label, m.Before, m.Unit, m.After, m.Unit, fmtPct(m.PctChange), m.BeforeRate, m.AfterRate, fmtPct(m.RatePct))
	}
	fmt.Fprintln(b)

	if len(d.Improved) > 0 {
		fmt.Fprintln(b, "## Top Improved Query Shapes")
		fmt.Fprintln(b)
		fmt.Fprintln(b, "| Status | Namespace | Cmd | Before/hr | After/hr | Rate Delta | COLLSCAN (Before -> After) | Query Shape |")
		fmt.Fprintln(b, "|---|---|---|---:|---:|---:|---:|---|")
		for _, s := range d.Improved {
			bRate, aRate := fmtRate(s, d.UseCPU)
			fmt.Fprintf(b, "| `%s` | `%s` | `%s` | %s | %s | %s | %d -> %d | `%s` |\n",
				strings.ToUpper(s.Status), escMD(s.Namespace), s.Command, bRate, aRate, fmtPct(s.CPURatePct), s.BeforeCollscan, s.AfterCollscan, escMD(Truncate(s.Shape, 64)))
		}
		fmt.Fprintln(b)
	}

	if len(d.Regressed) > 0 {
		fmt.Fprintln(b, "## New or Regressed Hotspots")
		fmt.Fprintln(b)
		fmt.Fprintln(b, "| Status | Namespace | Cmd | Before/hr | After/hr | Rate Delta | Query Shape |")
		fmt.Fprintln(b, "|---|---|---|---:|---:|---:|---|")
		for _, s := range d.Regressed {
			bRate, aRate := fmtRate(s, d.UseCPU)
			fmt.Fprintf(b, "| `%s` | `%s` | `%s` | %s | %s | %s | `%s` |\n",
				strings.ToUpper(s.Status), escMD(s.Namespace), s.Command, bRate, aRate, fmtPct(s.CPURatePct), escMD(Truncate(s.Shape, 64)))
		}
		fmt.Fprintln(b)
	}

	fmt.Fprintf(b, "\n---\n\n*%s*\n", cloudBillRescueFooter)
	_, err := io.WriteString(w, b.String())
	return err
}

func writeMarkdownRiskMatrix(b *strings.Builder, findings []digest.Finding) {
	safeCount, valCount, highCount := countRisks(findings)
	fmt.Fprintln(b, "## Execution Risk Matrix & Pre-Rollout Validation Checklist")
	fmt.Fprintln(b)
	fmt.Fprintf(b, "| Risk Tier | Count | Execution Policy |\n")
	fmt.Fprintf(b, "|---|---:|---|\n")
	fmt.Fprintf(b, "| `SAFE` | %d | Low-risk hygiene (prune provably unused indexes, tighten projections) after verifying `$indexStats`. |\n", safeCount)
	fmt.Fprintf(b, "| `NEEDS VALIDATION` | %d | Run `.explain(\"executionStats\")` on staging with realistic dataset cardinality before rolling index builds. |\n", valCount)
	fmt.Fprintf(b, "| `HIGH RISK` | %d | Write-hot index amplification, bulk-read architectural bottlenecks, or lock contention: validate replica lag, write throughput, and rollback steps first. |\n", highCount)
}

func countRisks(findings []digest.Finding) (safe, val, high int) {
	for _, f := range findings {
		switch f.Risk {
		case digest.RiskSafe:
			safe++
		case digest.RiskNeedsValidation:
			val++
		case digest.RiskHigh:
			high++
		}
	}
	return safe, val, high
}

func escMD(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	return s
}
