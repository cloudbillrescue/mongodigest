package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/cloudbillrescue/mongodigest/internal/digest"
)

// WriteAnalysisPrompt emits a ~3-4KB 100% redacted prompt pack ready to paste into any LLM.
func WriteAnalysisPrompt(w io.Writer, a *digest.Analysis) error {
	b := &strings.Builder{}
	fmt.Fprintln(b, "# Principal MongoDB DBA Diagnostic Prompt (Redacted Offline Digest)")
	fmt.Fprintln(b)
	fmt.Fprintln(b, "You are a Principal MongoDB Performance Architect. Review the redacted slow-query digest below (all scalar literals, IDs, and PII have already been stripped to `?`).")
	fmt.Fprintln(b, "For every recommendation, classify risk strictly as `[SAFE]`, `[NEEDS VALIDATION]`, or `[HIGH RISK]`, verify Equality->Sort->Range (ESR) index ordering, call out write amplification or replication lag on write-heavy collections, and include rollback checks.")
	fmt.Fprintln(b)

	fmt.Fprintln(b, "## Log Window & Aggregate Totals")
	if !a.FirstTS.IsZero() && !a.LastTS.IsZero() {
		fmt.Fprintf(b, "- Window (UTC): %s -> %s (%.2fh)\n", a.FirstTS.UTC().Format(time.RFC3339), a.LastTS.UTC().Format(time.RFC3339), a.WindowHours)
	}
	fmt.Fprintf(b, "- Matched Slow Queries: %d (from %d lines, format: %s)\n", a.TotalCount, a.ParseStats.LinesRead, a.ParseStats.SourceFormat)
	if a.HasCPU {
		fmt.Fprintf(b, "- Total CPU: %.1fs | Total Duration: %.1fs | Docs Examined: %s | Disk Read: %s | COLLSCANs: %d\n",
			a.TotalCPUMs/1000, a.TotalDurMs/1000, FmtCount(a.TotalDocs), FmtBytes(a.TotalReadBytes), a.CollscanCount)
	} else {
		fmt.Fprintf(b, "- Total Duration: %.1fs | Docs Examined: %s | Disk Read: %s | COLLSCANs: %d\n",
			a.TotalDurMs/1000, FmtCount(a.TotalDocs), FmtBytes(a.TotalReadBytes), a.CollscanCount)
	}
	if h := HeadlineInsight(a); h != "" {
		fmt.Fprintf(b, "- Headline Insight: %s\n", h)
	}
	fmt.Fprintln(b)

	limit := len(a.TopShapes)
	if limit > 15 {
		limit = 15
	}
	fmt.Fprintf(b, "## Top %d Redacted Query Shapes (sorted by %s)\n\n", limit, a.EffectiveSortBy)
	for i := 0; i < limit; i++ {
		st := a.TopShapes[i]
		cpuPart := ""
		if a.HasCPU {
			cpuPart = fmt.Sprintf("cpu=%.1fs, ", st.TotalCPUMs/1000)
		}
		fmt.Fprintf(b, "%d. `%s` `%s` | count=%d, %sdur=%.1fs (avg=%.1fms, p95=%.1fms, max=%.1fms), docs=%s, keys=%s, returned=%s, read=%s, collscan=%d, ixscan=%d, inMemSort=%d, replanned=%d, flowWait=%d, lockW=%d, maxIn=%d, plan=`%s`\n   shape: `%s`\n",
			i+1, st.Namespace, st.Command, st.Count, cpuPart,
			st.TotalDurMs/1000, st.AvgDurMs, st.P95DurMs, st.MaxDurMs,
			FmtCount(st.TotalDocs), FmtCount(st.TotalKeys), FmtCount(st.TotalReturned), FmtBytes(st.TotalReadBytes),
			st.CollscanCount, st.IxscanCount, st.InMemSortCount, st.ReplannedCount, st.FlowControlWaitCount, st.WriteLockCount, st.MaxInLen,
			ShortPlan(st.PlanSummary), Truncate(st.Shape, 220))
	}
	fmt.Fprintln(b)

	if len(a.Findings) > 0 {
		fmt.Fprintln(b, "## Automated Rule Hits")
		for i, f := range a.Findings {
			if i >= 10 {
				break
			}
			fmt.Fprintf(b, "- [%s] %s (%s) on `%s`: %s", f.Risk, f.Title, f.RuleID, f.Namespace, f.Detail)
			if f.CandidateIndex != "" {
				fmt.Fprintf(b, " | Candidate: `%s`", f.CandidateIndex)
			}
			fmt.Fprintln(b)
		}
		fmt.Fprintln(b)
	}

	fmt.Fprintln(b, "## Questions to Answer")
	fmt.Fprintln(b, "1. Confirm which top 3 query shapes give the highest CPU/I/O relief per unit of rollout risk.")
	fmt.Fprintln(b, "2. Verify ESR key order and selectivity for every candidate index; flag where `$in` + sort or multi-field range predicates weaken an index.")
	fmt.Fprintln(b, "3. Identify shapes where adding indexes is counterproductive (high-write collections or high-return bulk reads) and propose query/pipeline/caching rewrites.")
	fmt.Fprintln(b, "4. Provide a staged validation (`explain`, `$indexStats`, replica lag) and rollback checklist.")

	_, err := io.WriteString(w, b.String())
	return err
}

// WriteDiffPrompt emits a redacted before/after prompt pack for LLM review.
func WriteDiffPrompt(w io.Writer, d *digest.DiffResult) error {
	b := &strings.Builder{}
	fmt.Fprintln(b, "# Principal MongoDB DBA Before/After Verification Prompt (Redacted)")
	fmt.Fprintln(b)
	fmt.Fprintln(b, "Review the rate-normalized (`/hour`) before/after slow-log comparison below and evaluate whether the optimization met production targets or introduced regressions.")
	fmt.Fprintln(b)
	fmt.Fprintf(b, "- Before: `%s` (%.2fh, %d entries)\n", d.BeforeLabel, d.Before.WindowHours, d.Before.TotalCount)
	fmt.Fprintf(b, "- After : `%s` (%.2fh, %d entries)\n\n", d.AfterLabel, d.After.WindowHours, d.After.TotalCount)
	for _, m := range d.Summary {
		fmt.Fprintf(b, "- %s: %.2f -> %.2f %s (rate %.2f/h -> %.2f/h, %s)\n", m.Label, m.Before, m.After, m.Unit, m.BeforeRate, m.AfterRate, fmtPct(m.RatePct))
	}
	if len(d.Regressed) > 0 {
		fmt.Fprintln(b, "\n## New / Regressed Shapes")
		for _, s := range d.Regressed {
			bRate, aRate := fmtRate(s, d.UseCPU)
			fmt.Fprintf(b, "- [%s] `%s` `%s`: %s -> %s (%s) | `%s`\n", strings.ToUpper(s.Status), s.Namespace, s.Command, bRate, aRate, fmtPct(s.CPURatePct), Truncate(s.Shape, 180))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
