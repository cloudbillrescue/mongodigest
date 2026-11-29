package digest

import (
	"fmt"
	"sort"
	"strings"
)

// EvaluateRules runs all 5 production DBA anti-pattern rules against an Analysis.
func EvaluateRules(a *Analysis) []Finding {
	if a == nil || len(a.AllShapes) == 0 {
		return nil
	}

	heavyWriteNS := detectHeavyWriteNamespaces(a)
	var findings []Finding

	for _, st := range a.AllShapes {
		// 1. MONGO-COLLSCAN-001: High-cost / low-count COLLSCAN killer + ESR index + write-risk elevation.
		if st.CollscanCount > 0 && (st.TotalDocs >= 5000 || st.TotalReadBytes >= 10<<20 || st.TotalCPUMs >= 1000 || st.TotalDurMs >= 2000 || (shareOfTotalDocsOrTime(st, a) >= 0.05 && (st.TotalDocs >= 1000 || st.TotalDurMs >= 1000))) {
			risk := RiskNeedsValidation
			writeNote := "Verify cardinality, staging query plan (.explain('executionStats')), and rolling index build impact."
			if heavyWriteNS[st.Namespace] {
				risk = RiskHigh
				writeNote = "ELEVATED RISK: this collection also shows heavy write traffic in the same log. Adding an index causes write amplification and replication lag; audit existing indexes first and roll out with replication-lag monitoring."
			}
			candIdx := buildESRIndexCommand(st)
			findings = append(findings, Finding{
				RuleID:         "MONGO-COLLSCAN-001",
				Title:          "High-Cost COLLSCAN Hotspot",
				Risk:           risk,
				Namespace:      st.Namespace,
				ShapeKey:       st.Key,
				ImpactSummary:  formatShapeImpact(st, a),
				Detail:         fmt.Sprintf("%d COLLSCAN executions scanned %s docs and read %s from disk (scan/return ratio %.1fx).", st.CollscanCount, formatCount(st.TotalDocs), formatBytes(st.TotalReadBytes), st.ScanReturnRatio),
				CandidateIndex: candIdx,
				ValidationNote: writeNote,
				CPUMs:          st.TotalCPUMs,
				DurMs:          st.TotalDurMs,
				ReadBytes:      st.TotalReadBytes,
				DocsExamined:   st.TotalDocs,
			})
		}

		// 2. MONGO-IXSCAN-001: IXSCAN illusion (high key/return ratio, in-memory SORT, or large $in + sort).
		if st.IxscanCount > 0 && st.CollscanCount == 0 {
			largeInWithSort := st.MaxInLen >= 100 && len(st.SortFields) > 0
			broadIxscan := st.TotalKeys >= 10000 && st.KeyReturnRatio >= 20
			blockingSort := st.InMemSortCount > 0 && st.TotalDurMs >= 100
			if largeInWithSort || broadIxscan || blockingSort {
				var reasons []string
				if broadIxscan {
					reasons = append(reasons, fmt.Sprintf("IXSCAN scanned %s index keys for %s returned docs (%.1fx key/return)", formatCount(st.TotalKeys), formatCount(st.TotalReturned), st.KeyReturnRatio))
				}
				if largeInWithSort {
					reasons = append(reasons, fmt.Sprintf("large $in (max %d elements) combined with sort", st.MaxInLen))
				}
				if blockingSort {
					reasons = append(reasons, fmt.Sprintf("%d executions hit in-memory SORT stage", st.InMemSortCount))
				}
				findings = append(findings, Finding{
					RuleID:         "MONGO-IXSCAN-001",
					Title:          "IXSCAN Illusion / Poor Index Selectivity",
					Risk:           RiskNeedsValidation,
					Namespace:      st.Namespace,
					ShapeKey:       st.Key,
					ImpactSummary:  formatShapeImpact(st, a),
					Detail:         strings.Join(reasons, "; ") + ".",
					CandidateIndex: buildESRIndexCommand(st),
					ValidationNote: "An index is used, but field order or $in fan-out still forces excessive key scanning or memory sorting. Reorder keys by Equality -> Sort -> Range or chunk large $in lists.",
					CPUMs:          st.TotalCPUMs,
					DurMs:          st.TotalDurMs,
					ReadBytes:      st.TotalReadBytes,
					DocsExamined:   st.TotalDocs,
				})
			}
		}

		// 3. MONGO-WRITE-001: High-frequency write & lock / flow-control hotspot (skip $cmd batch wrappers).
		if st.IsWrite && !strings.HasSuffix(st.Namespace, ".$cmd") {
			timeShare := shareOfTotalTime(st, a)
			hasFlowWait := st.FlowControlWaitMicros >= 50000 || st.FlowControlWaitCount >= 100
			highVolumeWrite := st.Count >= 100 && (st.TotalDurMs >= 5000 || st.TotalCPUMs >= 2000 || timeShare >= 0.03)
			highCPUWrite := st.TotalCPUMs >= 2000 && timeShare >= 0.05
			highDurWrite := !a.HasCPU && st.TotalDurMs >= 10000 && timeShare >= 0.03
			if hasFlowWait || highVolumeWrite || highCPUWrite || highDurWrite {
				timeMetric := fmt.Sprintf("%.1fs duration", st.TotalDurMs/1000)
				if a.HasCPU {
					timeMetric = fmt.Sprintf("%.1fs CPU", st.TotalCPUMs/1000)
				}
				detail := fmt.Sprintf("%d write operations accumulated %s and %d collection write-lock acquisitions", st.Count, timeMetric, st.WriteLockCount)
				if hasFlowWait {
					detail += fmt.Sprintf(", and %d flow-control waits (%.1fms)", st.FlowControlWaitCount, float64(st.FlowControlWaitMicros)/1000)
				}
				detail += "."
				findings = append(findings, Finding{
					RuleID:         "MONGO-WRITE-001",
					Title:          "Write-Heavy Lock / Flow-Control Hotspot",
					Risk:           RiskHigh,
					Namespace:      st.Namespace,
					ShapeKey:       st.Key,
					ImpactSummary:  formatShapeImpact(st, a),
					Detail:         detail,
					ValidationNote: "Do NOT blindly add indexes to this collection. Audit unused/redundant indexes (using $indexStats), batch high-frequency updates, and verify shard/write-concern pressure.",
					CPUMs:          st.TotalCPUMs,
					DurMs:          st.TotalDurMs,
					ReadBytes:      st.TotalReadBytes,
					DocsExamined:   st.TotalDocs,
				})
			}
		}

		// 4. MONGO-BULK-001: High-return bulk read (adding an index won't fix scanning most returned rows).
		if !st.IsWrite && st.TotalDocs >= 5000 && st.TotalReturned > 0 {
			retRatio := float64(st.TotalReturned) / float64(st.TotalDocs)
			if retRatio >= 0.5 && (st.TotalReadBytes >= 10<<20 || st.TotalDocs >= 50000 || st.TotalDurMs >= 500) {
				findings = append(findings, Finding{
					RuleID:         "MONGO-BULK-001",
					Title:          "High-Return Bulk Read (Index Unlikely to Help)",
					Risk:           RiskHigh,
					Namespace:      st.Namespace,
					ShapeKey:       st.Key,
					ImpactSummary:  formatShapeImpact(st, a),
					Detail:         fmt.Sprintf("Returned %.0f%% of examined documents (%s returned / %s docs examined, %s read).", retRatio*100, formatCount(st.TotalReturned), formatCount(st.TotalDocs), formatBytes(st.TotalReadBytes)),
					ValidationNote: "When a query returns >=50% of scanned rows, adding indexes rarely cuts I/O. Prefer covered projections, application/Redis caching, pagination, secondary read routing, or a slim pre-filtered collection.",
					CPUMs:          st.TotalCPUMs,
					DurMs:          st.TotalDurMs,
					ReadBytes:      st.TotalReadBytes,
					DocsExamined:   st.TotalDocs,
				})
			}
		}

		// 5. MONGO-REPLAN-001: Query plan cache thrashing.
		if st.ReplannedCount >= 5 || (st.ReplannedCount >= 2 && st.Count >= 10) {
			findings = append(findings, Finding{
				RuleID:         "MONGO-REPLAN-001",
				Title:          "Query Plan Cache Thrashing (Replanned)",
				Risk:           RiskNeedsValidation,
				Namespace:      st.Namespace,
				ShapeKey:       st.Key,
				ImpactSummary:  formatShapeImpact(st, a),
				Detail:         fmt.Sprintf("%d of %d executions triggered query replanning.", st.ReplannedCount, st.Count),
				ValidationNote: "Overlapping indexes are competing in the query planner. Run db.collection.getIndexes() and $indexStats to prune redundant prefixes.",
				CPUMs:          st.TotalCPUMs,
				DurMs:          st.TotalDurMs,
				ReadBytes:      st.TotalReadBytes,
				DocsExamined:   st.TotalDocs,
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if a.HasCPU && findings[i].CPUMs != findings[j].CPUMs {
			return findings[i].CPUMs > findings[j].CPUMs
		}
		if findings[i].DurMs != findings[j].DurMs {
			return findings[i].DurMs > findings[j].DurMs
		}
		if findings[i].ReadBytes != findings[j].ReadBytes {
			return findings[i].ReadBytes > findings[j].ReadBytes
		}
		if findings[i].DocsExamined != findings[j].DocsExamined {
			return findings[i].DocsExamined > findings[j].DocsExamined
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	if len(findings) > 25 {
		findings = findings[:25]
	}
	return findings
}

func shareOfTotalTime(st ShapeStats, a *Analysis) float64 {
	if a.HasCPU && a.TotalCPUMs > 0 {
		return st.TotalCPUMs / a.TotalCPUMs
	}
	if a.TotalDurMs > 0 {
		return st.TotalDurMs / a.TotalDurMs
	}
	return 0
}

func shareOfTotalDocsOrTime(st ShapeStats, a *Analysis) float64 {
	best := shareOfTotalTime(st, a)
	if a.TotalDocs > 0 {
		docShare := float64(st.TotalDocs) / float64(a.TotalDocs)
		if docShare > best {
			best = docShare
		}
	}
	return best
}

func detectHeavyWriteNamespaces(a *Analysis) map[string]bool {
	heavy := make(map[string]bool)
	nsCounts := make(map[string]int64)
	nsCPU := make(map[string]float64)
	nsDur := make(map[string]float64)
	nsFlowWait := make(map[string]int64)
	for _, st := range a.AllShapes {
		if !st.IsWrite || strings.HasSuffix(st.Namespace, ".$cmd") {
			continue
		}
		nsCounts[st.Namespace] += st.Count
		nsCPU[st.Namespace] += st.TotalCPUMs
		nsDur[st.Namespace] += st.TotalDurMs
		nsFlowWait[st.Namespace] += st.FlowControlWaitCount
	}
	for ns, cnt := range nsCounts {
		if (cnt >= 100 && (nsDur[ns] >= 5000 || nsCPU[ns] >= 2000)) ||
			nsFlowWait[ns] >= 100 ||
			(a.HasCPU && a.TotalCPUMs > 0 && nsCPU[ns]/a.TotalCPUMs >= 0.05) ||
			(!a.HasCPU && a.TotalDurMs > 0 && nsDur[ns]/a.TotalDurMs >= 0.05) {
			heavy[ns] = true
		}
	}
	return heavy
}

// buildESRIndexCommand builds a candidate compound index following Equality -> Sort -> Range.
func buildESRIndexCommand(st ShapeStats) string {
	if st.IsWrite && len(st.EQFields) == 0 && len(st.RangeFields) == 0 {
		return ""
	}
	seen := make(map[string]bool)
	var keys []string

	addKey := func(field string, dir int) {
		if field == "" || seen[field] {
			return
		}
		seen[field] = true
		keys = append(keys, fmt.Sprintf("%s: %d", quoteIndexField(field), dir))
	}

	// Equality fields first.
	for _, f := range st.EQFields {
		addKey(f, 1)
	}
	// When no sort exists, $in behaves like multi-point equality; with sort, place $in after sort.
	if len(st.SortFields) == 0 {
		for _, f := range st.InFields {
			addKey(f, 1)
		}
	}
	// Sort fields next in query sort direction.
	for _, sf := range st.SortFields {
		addKey(sf.Field, sf.Dir)
	}
	if len(st.SortFields) > 0 {
		for _, f := range st.InFields {
			addKey(f, 1)
		}
	}
	// Range fields last.
	for _, f := range st.RangeFields {
		addKey(f, 1)
	}

	if len(keys) == 0 {
		return ""
	}
	coll := st.Collection
	if coll == "" {
		coll = collectionFromNS(st.Namespace)
	}
	return fmt.Sprintf("db.getCollection(%q).createIndex({ %s })", coll, strings.Join(keys, ", "))
}

func quoteIndexField(f string) string {
	for i := 0; i < len(f); i++ {
		c := f[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return fmt.Sprintf("%q", f)
		}
	}
	return f
}

func formatShapeImpact(st ShapeStats, a *Analysis) string {
	var parts []string
	if a.HasCPU && a.TotalCPUMs > 0 {
		pct := (st.TotalCPUMs / a.TotalCPUMs) * 100
		parts = append(parts, fmt.Sprintf("CPU %.1fs (%.1f%%)", st.TotalCPUMs/1000, pct))
	} else if a.TotalDurMs > 0 {
		pct := (st.TotalDurMs / a.TotalDurMs) * 100
		parts = append(parts, fmt.Sprintf("Dur %.1fs (%.1f%%)", st.TotalDurMs/1000, pct))
	}
	if st.TotalReadBytes > 0 {
		parts = append(parts, "Read "+formatBytes(st.TotalReadBytes))
	}
	if st.TotalDocs > 0 {
		parts = append(parts, "Docs "+formatCount(st.TotalDocs))
	}
	parts = append(parts, fmt.Sprintf("Count %d", st.Count))
	return strings.Join(parts, " | ")
}

func formatCount(n int64) string {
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

func formatBytes(b int64) string {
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
