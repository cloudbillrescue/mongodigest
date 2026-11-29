package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/cloudbillrescue/mongodigest/internal/digest"
)

const cloudBillRescueFooter = "Generated offline by mongodigest (open-source by Fang He · CloudBillRescue). Planning high-risk production index rollouts, schema splits, or Atlas tier downsizing? Read-only audit methodology & case studies: https://cloudbillrescue.com/database-performance-rescue/"

// WriteJSON writes an Analysis or DiffResult as pretty-printed JSON.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// WriteAnalysisTerminal prints a zero-ad, pipe-friendly diagnostic report to a terminal.
func WriteAnalysisTerminal(w io.Writer, a *digest.Analysis, color bool) error {
	b := &strings.Builder{}
	fmt.Fprintf(b, "%s\n", bold("mongodigest — Offline MongoDB Slow Log Triage", color))
	fmt.Fprintf(b, "Sources: %s | Format: %s\n", strings.Join(a.Sources, ", "), a.ParseStats.SourceFormat)
	if !a.FirstTS.IsZero() && !a.LastTS.IsZero() {
		fmt.Fprintf(b, "Window : %s -> %s (%.2fh) | Matched: %d / Slow: %d / Lines: %d\n",
			a.FirstTS.UTC().Format(time.RFC3339),
			a.LastTS.UTC().Format(time.RFC3339),
			a.WindowHours, a.TotalCount, a.ParseStats.SlowEntries, a.ParseStats.LinesRead)
	} else {
		fmt.Fprintf(b, "Matched: %d / Slow: %d / Lines: %d\n", a.TotalCount, a.ParseStats.SlowEntries, a.ParseStats.LinesRead)
	}

	metricNote := fmt.Sprintf("Total Dur: %.1fs | Docs: %s | Read: %s",
		a.TotalDurMs/1000, FmtCount(a.TotalDocs), FmtBytes(a.TotalReadBytes))
	if a.HasCPU {
		metricNote = fmt.Sprintf("Total CPU: %.1fs | %s", a.TotalCPUMs/1000, metricNote)
	}
	fmt.Fprintln(b, metricNote)

	if headline := HeadlineInsight(a); headline != "" {
		fmt.Fprintf(b, "%s %s\n", colorize("INSIGHT:", ansiYellow, color), headline)
	}
	fmt.Fprintln(b)

	fmt.Fprintf(b, "%s (sorted by %s)\n", bold(fmt.Sprintf("Top %d Query Shapes", len(a.TopShapes)), color), a.EffectiveSortBy)
	rows := make([][]string, 0, len(a.TopShapes)+1)
	rows = append(rows, []string{"#", "Namespace", "Cmd", "Count", "CPU(s)", "Dur(s)", "Avg(ms)", "P95(ms)", "Docs", "Keys", "Read", "Plan", "Query Shape"})
	for i, st := range a.TopShapes {
		cpuCell := "-"
		if a.HasCPU {
			cpuCell = fmt.Sprintf("%.1f", st.TotalCPUMs/1000)
		}
		rows = append(rows, []string{
			fmt.Sprintf("%d", i+1),
			Truncate(st.Namespace, 28),
			st.Command,
			fmt.Sprintf("%d", st.Count),
			cpuCell,
			fmt.Sprintf("%.1f", st.TotalDurMs/1000),
			fmt.Sprintf("%.1f", st.AvgDurMs),
			fmt.Sprintf("%.1f", st.P95DurMs),
			FmtCount(st.TotalDocs),
			FmtCount(st.TotalKeys),
			FmtBytes(st.TotalReadBytes),
			ShortPlan(st.PlanSummary),
			Truncate(st.Shape, 48),
		})
	}
	writeAlignedTable(b, rows, map[int]bool{0: true, 3: true, 4: true, 5: true, 6: true, 7: true, 8: true, 9: true, 10: true})

	fmt.Fprintln(b)
	fmt.Fprintf(b, "%s (%d)\n", bold("Findings & Risk Triage", color), len(a.Findings))
	if len(a.Findings) == 0 {
		fmt.Fprintln(b, "  No high-impact anti-patterns triggered by current thresholds.")
	}
	for i, f := range a.Findings {
		fmt.Fprintf(b, "\n%d. %s %s [%s]\n", i+1, riskBadge(f.Risk, color), bold(f.Title, color), f.RuleID)
		fmt.Fprintf(b, "   Shape : %s\n", Truncate(f.ShapeKey, 110))
		fmt.Fprintf(b, "   Impact: %s\n", f.ImpactSummary)
		fmt.Fprintf(b, "   Why   : %s\n", f.Detail)
		if f.CandidateIndex != "" {
			fmt.Fprintf(b, "   Index : %s\n", f.CandidateIndex)
		}
		fmt.Fprintf(b, "   Check : %s\n", f.ValidationNote)
	}

	_, err := io.WriteString(w, b.String())
	return err
}

// WriteDiffTerminal prints a before/after optimization comparison to a terminal.
func WriteDiffTerminal(w io.Writer, d *digest.DiffResult, color bool) error {
	b := &strings.Builder{}
	fmt.Fprintf(b, "%s\n", bold("mongodigest diff — Before vs After Optimization", color))
	fmt.Fprintf(b, "Before: %s (%.2fh window, %d entries)\n", d.BeforeLabel, d.Before.WindowHours, d.Before.TotalCount)
	fmt.Fprintf(b, "After : %s (%.2fh window, %d entries)\n\n", d.AfterLabel, d.After.WindowHours, d.After.TotalCount)

	rows := make([][]string, 0, len(d.Summary)+1)
	rows = append(rows, []string{"Metric", "Before", "After", "Total Delta", "Before/hr", "After/hr", "Rate Delta"})
	for _, m := range d.Summary {
		rows = append(rows, []string{
			m.Label,
			fmt.Sprintf("%.2f %s", m.Before, m.Unit),
			fmt.Sprintf("%.2f %s", m.After, m.Unit),
			fmtPct(m.PctChange),
			fmt.Sprintf("%.2f/h", m.BeforeRate),
			fmt.Sprintf("%.2f/h", m.AfterRate),
			fmtPct(m.RatePct),
		})
	}
	writeAlignedTable(b, rows, map[int]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true})

	if len(d.Improved) > 0 {
		fmt.Fprintf(b, "\n%s\n", bold("Top Improved Query Shapes (hourly normalized)", color))
		impRows := [][]string{{"Status", "Namespace", "Cmd", "Before/hr", "After/hr", "Rate Change", "COLLSCAN B->A", "Query Shape"}}
		for _, s := range d.Improved {
			bRate, aRate := fmtRate(s, d.UseCPU)
			impRows = append(impRows, []string{
				strings.ToUpper(s.Status),
				Truncate(s.Namespace, 26),
				s.Command,
				bRate,
				aRate,
				fmtPct(s.CPURatePct),
				fmt.Sprintf("%d -> %d", s.BeforeCollscan, s.AfterCollscan),
				Truncate(s.Shape, 44),
			})
		}
		writeAlignedTable(b, impRows, map[int]bool{3: true, 4: true, 5: true, 6: true})
	}

	if len(d.Regressed) > 0 {
		fmt.Fprintf(b, "\n%s\n", bold("New or Regressed Hotspots", color))
		regRows := [][]string{{"Status", "Namespace", "Cmd", "Before/hr", "After/hr", "Rate Change", "Query Shape"}}
		for _, s := range d.Regressed {
			bRate, aRate := fmtRate(s, d.UseCPU)
			regRows = append(regRows, []string{
				strings.ToUpper(s.Status),
				Truncate(s.Namespace, 26),
				s.Command,
				bRate,
				aRate,
				fmtPct(s.CPURatePct),
				Truncate(s.Shape, 48),
			})
		}
		writeAlignedTable(b, regRows, map[int]bool{3: true, 4: true, 5: true})
	}

	_, err := io.WriteString(w, b.String())
	return err
}

// HeadlineInsight produces a crisp one-line summary exposing count-vs-cost traps.
func HeadlineInsight(a *digest.Analysis) string {
	if a.TotalCount == 0 || a.CollscanCount == 0 {
		return ""
	}
	if a.CollscanDocs < 5000 && a.CollscanRead < 10<<20 && a.CollscanCPUMs < 1000 && a.CollscanDurMs < 2000 {
		return ""
	}
	var docsPct, readPct, cpuPct, durPct float64
	if a.TotalDocs > 0 {
		docsPct = float64(a.CollscanDocs) / float64(a.TotalDocs) * 100
	}
	if a.TotalReadBytes > 0 {
		readPct = float64(a.CollscanRead) / float64(a.TotalReadBytes) * 100
	}
	if a.HasCPU && a.TotalCPUMs > 0 {
		cpuPct = a.CollscanCPUMs / a.TotalCPUMs * 100
	}
	if a.TotalDurMs > 0 {
		durPct = a.CollscanDurMs / a.TotalDurMs * 100
	}
	if docsPct < 10 && readPct < 10 && cpuPct < 10 && durPct < 10 {
		return ""
	}

	entryPct := float64(a.CollscanCount) / float64(a.TotalCount) * 100
	var costParts []string
	if docsPct >= 1 {
		costParts = append(costParts, fmt.Sprintf("%.1f%% of examined docs", docsPct))
	}
	if readPct >= 1 {
		costParts = append(costParts, fmt.Sprintf("%.1f%% of disk reads (%s)", readPct, FmtBytes(a.CollscanRead)))
	}
	if a.HasCPU && cpuPct >= 1 {
		costParts = append(costParts, fmt.Sprintf("%.1f%% of CPU", cpuPct))
	} else if !a.HasCPU && durPct >= 1 {
		costParts = append(costParts, fmt.Sprintf("%.1f%% of duration", durPct))
	}
	if len(costParts) == 0 {
		return ""
	}
	return fmt.Sprintf("%d COLLSCAN entries (%.1f%% of log) caused %s.", a.CollscanCount, entryPct, strings.Join(costParts, ", "))
}

// FmtCount formats large counts cleanly.
func FmtCount(n int64) string {
	switch {
	case n >= 1_000_000_000:
		return fmt.Sprintf("%.2fB", float64(n)/1e9)
	case n >= 1_000_000:
		return fmt.Sprintf("%.2fM", float64(n)/1e6)
	case n >= 1_000:
		return fmt.Sprintf("%.1fK", float64(n)/1e3)
	default:
		return fmt.Sprintf("%d", n)
	}
}

// FmtBytes formats byte sizes cleanly.
func FmtBytes(b int64) string {
	const (
		kb = 1024.0
		mb = 1024.0 * kb
		gb = 1024.0 * mb
	)
	fb := float64(b)
	switch {
	case fb >= gb:
		return fmt.Sprintf("%.2f GB", fb/gb)
	case fb >= mb:
		return fmt.Sprintf("%.1f MB", fb/mb)
	case fb >= kb:
		return fmt.Sprintf("%.1f KB", fb/kb)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// ShortPlan compacts a MongoDB planSummary string for table cells.
func ShortPlan(ps string) string {
	if ps == "" {
		return "-"
	}
	if strings.Contains(ps, "COLLSCAN") {
		if strings.Contains(ps, "SORT") {
			return "COLLSCAN+SORT"
		}
		return "COLLSCAN"
	}
	if strings.Contains(ps, "IXSCAN") {
		if strings.Contains(ps, "SORT") {
			return "IXSCAN+SORT"
		}
		return "IXSCAN"
	}
	return Truncate(ps, 16)
}

// Truncate safely shortens strings by rune count.
func Truncate(s string, max int) string {
	if max <= 3 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-3]) + "..."
}

func fmtPct(p float64) string {
	if p > 0 {
		return fmt.Sprintf("+%.1f%%", p)
	}
	return fmt.Sprintf("%.1f%%", p)
}

func fmtRate(s digest.DiffShape, useCPU bool) (string, string) {
	if useCPU {
		return fmt.Sprintf("%.1fs/h", s.BeforeCPUPerHr), fmt.Sprintf("%.1fs/h", s.AfterCPUPerHr)
	}
	return fmt.Sprintf("%.1fs/h", s.BeforeDurPerHr), fmt.Sprintf("%.1fs/h", s.AfterDurPerHr)
}

func writeAlignedTable(b *strings.Builder, rows [][]string, rightAlign map[int]bool) {
	if len(rows) == 0 {
		return
	}
	widths := make([]int, len(rows[0]))
	for _, row := range rows {
		for c, cell := range row {
			if len([]rune(cell)) > widths[c] {
				widths[c] = len([]rune(cell))
			}
		}
	}
	for rIdx, row := range rows {
		for c, cell := range row {
			if c > 0 {
				b.WriteString("  ")
			}
			pad := widths[c] - len([]rune(cell))
			if rightAlign[c] {
				b.WriteString(strings.Repeat(" ", pad))
				b.WriteString(cell)
			} else {
				b.WriteString(cell)
				if c < len(row)-1 {
					b.WriteString(strings.Repeat(" ", pad))
				}
			}
		}
		b.WriteByte('\n')
		if rIdx == 0 {
			for c, w := range widths {
				if c > 0 {
					b.WriteString("  ")
				}
				b.WriteString(strings.Repeat("-", w))
			}
			b.WriteByte('\n')
		}
	}
}

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiRed    = "\033[31m"
)

func bold(s string, color bool) string {
	if !color {
		return s
	}
	return ansiBold + s + ansiReset
}

func colorize(s, code string, color bool) string {
	if !color {
		return s
	}
	return code + s + ansiReset
}

func riskBadge(r digest.RiskLevel, color bool) string {
	txt := "[" + string(r) + "]"
	if !color {
		return txt
	}
	switch r {
	case digest.RiskSafe:
		return ansiGreen + txt + ansiReset
	case digest.RiskNeedsValidation:
		return ansiYellow + txt + ansiReset
	case digest.RiskHigh:
		return ansiRed + txt + ansiReset
	default:
		return txt
	}
}
