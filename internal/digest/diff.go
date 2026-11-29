package digest

import "sort"

// Compare computes raw totals and hourly-rate normalized deltas between before and after analyses.
func Compare(before, after *Analysis, beforeLabel, afterLabel string) *DiffResult {
	bHrs := safeHours(before)
	aHrs := safeHours(after)
	useCPU := before.HasCPU && after.HasCPU

	res := &DiffResult{
		BeforeLabel: beforeLabel,
		AfterLabel:  afterLabel,
		Before:      before,
		After:       after,
		UseCPU:      useCPU,
	}

	res.Summary = append(res.Summary, buildDiffMetric("Slow Entries", float64(before.TotalCount), float64(after.TotalCount), bHrs, aHrs, "entries"))
	if useCPU {
		res.Summary = append(res.Summary, buildDiffMetric("CPU Time", before.TotalCPUMs/1000, after.TotalCPUMs/1000, bHrs, aHrs, "sec"))
	}
	res.Summary = append(res.Summary,
		buildDiffMetric("Total Duration", before.TotalDurMs/1000, after.TotalDurMs/1000, bHrs, aHrs, "sec"),
		buildDiffMetric("COLLSCAN Count", float64(before.CollscanCount), float64(after.CollscanCount), bHrs, aHrs, "scans"),
		buildDiffMetric("Docs Examined", float64(before.TotalDocs), float64(after.TotalDocs), bHrs, aHrs, "docs"),
		buildDiffMetric("Disk Read", float64(before.TotalReadBytes)/(1024*1024*1024), float64(after.TotalReadBytes)/(1024*1024*1024), bHrs, aHrs, "GB"),
	)

	bMap := make(map[string]ShapeStats, len(before.AllShapes))
	for _, s := range before.AllShapes {
		bMap[s.Key] = s
	}
	aMap := make(map[string]ShapeStats, len(after.AllShapes))
	for _, s := range after.AllShapes {
		aMap[s.Key] = s
	}

	seen := make(map[string]bool)
	for _, bs := range before.AllShapes {
		seen[bs.Key] = true
		as, ok := aMap[bs.Key]
		ds := buildDiffShape(bs, as, ok, bHrs, aHrs, useCPU)
		if ds.Status == "resolved" || ds.Status == "improved" {
			res.Improved = append(res.Improved, ds)
		} else if ds.Status == "regressed" {
			res.Regressed = append(res.Regressed, ds)
		}
	}
	for _, as := range after.AllShapes {
		if seen[as.Key] {
			continue
		}
		ds := buildDiffShape(ShapeStats{}, as, true, bHrs, aHrs, useCPU)
		ds.Status = "new"
		res.Regressed = append(res.Regressed, ds)
	}

	sort.Slice(res.Improved, func(i, j int) bool {
		di := improvementScore(res.Improved[i], useCPU)
		dj := improvementScore(res.Improved[j], useCPU)
		if di != dj {
			return di > dj
		}
		return res.Improved[i].Key < res.Improved[j].Key
	})
	sort.Slice(res.Regressed, func(i, j int) bool {
		ri := regressionScore(res.Regressed[i], useCPU)
		rj := regressionScore(res.Regressed[j], useCPU)
		if ri != rj {
			return ri > rj
		}
		return res.Regressed[i].Key < res.Regressed[j].Key
	})

	if len(res.Improved) > 15 {
		res.Improved = res.Improved[:15]
	}
	if len(res.Regressed) > 15 {
		res.Regressed = res.Regressed[:15]
	}
	return res
}

func safeHours(a *Analysis) float64 {
	if a == nil || a.WindowHours <= 1e-4 {
		// shortcut: fallback to 1h when log timestamps are missing or span < 0.36s.
		return 1.0
	}
	return a.WindowHours
}

func buildDiffMetric(label string, beforeVal, afterVal, bHrs, aHrs float64, unit string) DiffMetrics {
	bRate := beforeVal / bHrs
	aRate := afterVal / aHrs
	return DiffMetrics{
		Label:      label,
		Before:     beforeVal,
		After:      afterVal,
		Delta:      afterVal - beforeVal,
		PctChange:  pctChange(beforeVal, afterVal),
		BeforeRate: bRate,
		AfterRate:  aRate,
		RateDelta:  aRate - bRate,
		RatePct:    pctChange(bRate, aRate),
		Unit:       unit,
	}
}

func buildDiffShape(bs, as ShapeStats, hasAfter bool, bHrs, aHrs float64, useCPU bool) DiffShape {
	key := bs.Key
	ns := bs.Namespace
	cmd := bs.Command
	shape := bs.Shape
	if key == "" {
		key = as.Key
		ns = as.Namespace
		cmd = as.Command
		shape = as.Shape
	}
	bCPUHr := (bs.TotalCPUMs / 1000) / bHrs
	aCPUHr := (as.TotalCPUMs / 1000) / aHrs
	bDurHr := (bs.TotalDurMs / 1000) / bHrs
	aDurHr := (as.TotalDurMs / 1000) / aHrs
	bReadHr := (float64(bs.TotalReadBytes) / (1024 * 1024 * 1024)) / bHrs
	aReadHr := (float64(as.TotalReadBytes) / (1024 * 1024 * 1024)) / aHrs

	var status string
	switch {
	case !hasAfter:
		status = "resolved"
	case bs.Count == 0:
		status = "new"
	case useCPU:
		if aCPUHr < bCPUHr*0.95 || aReadHr < bReadHr*0.95 {
			status = "improved"
		} else if aCPUHr > bCPUHr*1.05 {
			status = "regressed"
		}
	default:
		if aDurHr < bDurHr*0.95 || aReadHr < bReadHr*0.95 {
			status = "improved"
		} else if aDurHr > bDurHr*1.05 {
			status = "regressed"
		}
	}

	ratePct := pctChange(bDurHr, aDurHr)
	if useCPU && bCPUHr > 0 {
		ratePct = pctChange(bCPUHr, aCPUHr)
	}

	return DiffShape{
		Key:            key,
		Namespace:      ns,
		Command:        cmd,
		Shape:          shape,
		Status:         status,
		BeforeCount:    bs.Count,
		AfterCount:     as.Count,
		BeforeCPUPerHr: bCPUHr,
		AfterCPUPerHr:  aCPUHr,
		CPURatePct:     ratePct,
		BeforeDurPerHr: bDurHr,
		AfterDurPerHr:  aDurHr,
		BeforeReadGBHr: bReadHr,
		AfterReadGBHr:  aReadHr,
		BeforeCollscan: bs.CollscanCount,
		AfterCollscan:  as.CollscanCount,
	}
}

func improvementScore(d DiffShape, useCPU bool) float64 {
	if useCPU {
		return (d.BeforeCPUPerHr - d.AfterCPUPerHr) + (d.BeforeReadGBHr-d.AfterReadGBHr)*10
	}
	return (d.BeforeDurPerHr - d.AfterDurPerHr) + (d.BeforeReadGBHr-d.AfterReadGBHr)*10
}

func regressionScore(d DiffShape, useCPU bool) float64 {
	if useCPU {
		return (d.AfterCPUPerHr - d.BeforeCPUPerHr) + (d.AfterReadGBHr-d.BeforeReadGBHr)*10
	}
	return (d.AfterDurPerHr - d.BeforeDurPerHr) + (d.AfterReadGBHr-d.BeforeReadGBHr)*10
}

func pctChange(before, after float64) float64 {
	if before == 0 {
		if after == 0 {
			return 0
		}
		return 100
	}
	return ((after - before) / before) * 100
}
